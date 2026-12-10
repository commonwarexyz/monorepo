import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.PagedWriterFlush
import Commonware.Glue.SyncHandle

/-!
# The durability bookkeeping of the paged writer: `SyncState`

Proofs about `SyncState` and `Completion` in `runtime/src/utils/buffer/mod.rs`, as extracted.
Each function is first rewritten as an equation of computations that holds for every blob
type and in every world.

```text
 state     wait_for_pending         write_at (after the wait)          sync (after the wait)
 Clean     Ok, Clean                SYNC: one SYNC write, Clean        Ok, nothing issued
                                    else: one write, then Dirty
 Dirty     Ok, Dirty                SYNC: plain write, sync, Clean     blob sync, then Clean
                                    else: one write, then Dirty
 Pending   await the completion     as Clean after an Ok wait          as Clean after an Ok wait
           Ok: Clean.  Err: same
```

A failed step returns the error and leaves the state as it was at that step. The owner must
drop the writer then, so no theorem here says anything about a later use of that state.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedSync

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState Completion)

/-- A result of extracted runtime code. -/
abbrev RErr := commonware_runtime.Error

/-! ## `is_clean` and `wait_for_pending` -/

/-- Whether the state is `Clean`. -/
def cleanB : SyncState → Bool
  | .Clean => true
  | _ => false

/-- `is_clean` is a pure test of the variant. -/
theorem is_clean_eq (s : SyncState) : SyncState.is_clean s = pure (cleanB s) := by
  unfold SyncState.is_clean
  cases s <;> rfl

/-- What `wait_for_pending` does: nothing unless a completion is stored. Then it awaits the
completion. Ok clears it. An error is returned and the state stays `Pending`. Neither this
future nor the one of `Completion::wait` owns a value whose drop runs code: a drop before a
first poll runs nothing. A drop during the wait, and a panic of the wait, run the cleanups
`lent` of the lender on the state as it is there, one stack entry each. -/
def waitPending (s : SyncState) (lent : List (SyncState → M Unit) := []) :
    M (core.result.Result Unit RErr × SyncState) :=
  M.onDrops [] <| match s with
  | .Pending c => do
    let r ← M.unwinding (lent.map fun e => e s)
      (M.withDrops (lent.map fun e => e s) (M.onDrops [] c._0.fut))
    match r with
    | .Ok _ => pure (.Ok (), .Clean)
    | .Err e => pure (.Err e, s)
  | _ => pure (.Ok (), s)

/-- The generated `wait_for_pending` is `waitPending`, for every `lent`. No hypotheses. -/
theorem wait_for_pending_eq (s : SyncState) (lent : List (SyncState → M Unit)) :
    SyncState.wait_for_pending.closure_0 s lent = waitPending s lent := by
  unfold SyncState.wait_for_pending.closure_0 waitPending
  simp only [M.onDrops_pure_bind]
  congr 1
  cases s with
  | Clean => rfl
  | Dirty => rfl
  | Pending c =>
    simp only [Completion.wait, Completion.wait.closure_0, core.clone.Clone.clone,
      futures_util.future.future.shared.Shared.await, pure_bind, bind_assoc, M.onDrops_pure_bind,
      Future.await, M.onDrops_bind, bind_pure, M.unwinding_pure]
    congr 1
    funext r
    cases r with
    | Ok u => simp [core.ops.try_trait.Try.branch]
    | Err e => simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from]

/-- A wait with more cleanups lent: from a world where the wait with fewer does not panic, the
same outcome and only worlds that the wait with fewer passes. The lent ones run only at a panic
of the awaited completion. No hypotheses. -/
theorem waitPending_unwLe (s : SyncState) (l l' : List (SyncState → M Unit)) :
    M.UnwLe (waitPending s l) (waitPending s (l ++ l')) := by
  unfold waitPending
  cases s with
  | Clean => exact .refl _
  | Dirty => exact .refl _
  | Pending c =>
    refine M.UnwLe.onDrops (M.UnwLe.bind ?_ fun _ => .refl _) [] []
    rw [List.map_append, M.unwinding_append]
    exact (M.UnwLe.of_erase
      (M.erase_unwinding_congr (by simp only [M.erase_withDrops]) _)).unwinding_right _

/-- A wait with cleanups lent is the wait without them, whose panics run them on the state `s`:
the same runs, up to marks. No hypotheses. -/
theorem waitPending_erase_unwinding (s : SyncState) (lent : List (SyncState → M Unit)) :
    (waitPending s lent).erase = (M.unwinding (lent.map fun e => e s) (waitPending s)).erase := by
  unfold waitPending
  cases s with
  | Clean =>
    rw [M.erase_unwinding_congr (m' := pure _) (M.erase_onDrops _ _) _, M.unwinding_pure,
      M.erase_onDrops]
  | Dirty =>
    rw [M.erase_unwinding_congr (m' := pure _) (M.erase_onDrops _ _) _, M.unwinding_pure,
      M.erase_onDrops]
  | Pending c =>
    simp only [List.map_nil, M.unwinding_nil]
    rw [M.erase_onDrops, M.erase_bind,
      M.erase_unwinding_congr (m' := M.onDrops [] c._0.fut) (M.erase_withDrops _ _) _,
      M.erase_unwinding_congr (m' := M.onDrops [] c._0.fut >>= fun r => match r with
        | .Ok _ => pure (.Ok (), .Clean)
        | .Err e => pure (.Err e, .Pending c))
        (by simp only [M.erase_onDrops, M.erase_bind, M.erase_withDrops]) _,
      M.unwinding_bind, M.erase_bind]
    congr 1
    funext r
    cases r <;> rfl

/-- `waitPending_erase_unwinding` followed by more code. No hypotheses. -/
theorem waitPending_bind_erase_unwinding {β : Type} (s : SyncState)
    (lent : List (SyncState → M Unit)) (f : core.result.Result Unit RErr × SyncState → M β) :
    (waitPending s lent >>= f).erase =
      (M.unwinding (lent.map fun e => e s) (waitPending s) >>= f).erase := by
  rw [M.erase_bind, M.erase_bind, waitPending_erase_unwinding]

/-- `M.UnwLe.wp_eq` as a step of a proof: a `wp` fact of the run without the lent, where that
run does not panic, is one of the run with it. -/
theorem _root_.M.UnwLe.wp_of {α : Type} {m m' : M α} (h : M.UnwLe m m') {w : World}
    (hp : m.result w ≠ .panic) {Q : Post α} (hm : wp m Q w) : wp m' Q w := by
  rw [h.wp_eq hp]
  exact hm

/-- `waitPending_unwLe` from the wait without a lent. -/
theorem waitPending_unwLe_nil (s : SyncState) (lent : List (SyncState → M Unit)) :
    M.UnwLe (waitPending s) (waitPending s lent) :=
  waitPending_unwLe s [] lent

/-! ## Write options -/

/-- `WriteOptions::SYNC` is bit 0. -/
theorem sync_eq : commonware_runtime.WriteOptions.SYNC = pure ⟨1⟩ := by
  unfold commonware_runtime.WriteOptions.SYNC
  rfl

/-- `WriteOptions::DONT_CACHE` is bit 1. -/
theorem dont_cache_eq : commonware_runtime.WriteOptions.DONT_CACHE = pure ⟨2⟩ := by
  unfold commonware_runtime.WriteOptions.DONT_CACHE
  rfl

/-- `SYNC | DONT_CACHE`. -/
theorem sync_or_dont_cache :
    core.ops.bit.BitOr.bitor (Self := commonware_runtime.WriteOptions)
      (Rhs := commonware_runtime.WriteOptions) ⟨1⟩ ⟨2⟩ = pure ⟨3⟩ := rfl

/-- The options without the SYNC bit. -/
def withoutSync (o : commonware_runtime.WriteOptions) : commonware_runtime.WriteOptions :=
  ⟨o._0 &&& ~~~1⟩

theorem u8_and_one (x : U8) : (x &&& 1 == 1) = (x &&& 1 != 0) := by
  have h : (x &&& 1).toNat = x.toNat % 2 := by simp [Nat.and_one_is_mod]
  rcases Nat.mod_two_eq_zero_or_one x.toNat with h0 | h0
  · have : x &&& 1 = 0 := UInt8.toNat_inj.mp (by rw [h, h0]; rfl)
    rw [this]; rfl
  · have : x &&& 1 = 1 := UInt8.toNat_inj.mp (by rw [h, h0]; rfl)
    rw [this]; rfl

/-- `contains(SYNC)` is the SYNC bit that the model blob reads. -/
theorem contains_sync (o : commonware_runtime.WriteOptions) :
    commonware_runtime.WriteOptions.contains o ⟨1⟩ = pure (syncBit o) := by
  unfold commonware_runtime.WriteOptions.contains syncBit
  simp only [U8.and]
  rw [u8_and_one]

theorem without_sync (o : commonware_runtime.WriteOptions) :
    commonware_runtime.WriteOptions.without o ⟨1⟩ = pure (withoutSync o) := rfl

theorem syncBit_withoutSync (o : commonware_runtime.WriteOptions) :
    syncBit (withoutSync o) = false := by
  unfold syncBit withoutSync
  have h : (o._0 &&& ~~~1 &&& 1) = 0 := by
    rw [UInt8.and_assoc]
    show o._0 &&& 0 = 0
    simp
  rw [h]
  rfl

theorem syncBit_three : syncBit ⟨3⟩ = true := by decide
theorem syncBit_two : syncBit ⟨2⟩ = false := by decide

/-! ## `write_at` -/

section writeAt

variable {Impl0 Impl1 : Type} [core.marker.Destruct Impl1]
  [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs] [commonware_runtime.Blob Impl0]

/-- What `SyncState::write_at` does (buffer/mod.rs:79-106). A SYNC write on a `Dirty` state is
a plain write followed by a blob sync, because the SYNC option is no barrier for earlier
mutations. A failed step returns its error. The future owns `bufs` until it converts them: a
drop of it before its first poll or during the wait drops `bufs`. At each await a drop also
runs the cleanups `lent` of the lender on the state as it is there, one stack entry each.
After the conversion the entry of `bufs` runs nothing (its drop flag is false). A panic runs
the drops of the frame that are live there, then `lent` on the state there: `bufs` before
the conversion, the converted handle at the `unreachable!` of a `Pending` state. -/
def writeAt (s : SyncState) (blob : Impl0) (off : U64) (bufs : Impl1)
    (o : commonware_runtime.WriteOptions) (lent : List (SyncState → M Unit) := []) :
    M (core.result.Result Unit RErr × SyncState) :=
  M.onDrops [core.mem.drop_glue bufs] do
  let x ← waitPending s ((fun _ => core.mem.drop_glue bufs) :: lent)
  match x.1 with
  | .Err e => do
    M.unwinding (lent.map fun d => d x.2) (core.mem.drop_glue bufs)
    pure (.Err e, x.2)
  | .Ok _ => do
    let io ← M.unwinding (lent.map fun d => d x.2)
      (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs)
    if syncBit o then
      match x.2 with
      | .Clean => do
        let fut ← M.unwinding (lent.map fun d => d .Clean)
          (commonware_runtime.Blob.write_at blob off io o)
        let r ← M.unwinding (lent.map fun d => d .Clean)
          (M.withDrops (pure () :: lent.map fun d => d .Clean) fut)
        pure (r, .Clean)
      | .Dirty => do
        let fut ← M.unwinding (lent.map fun d => d .Dirty)
          (commonware_runtime.Blob.write_at blob off io (withoutSync o))
        let r ← M.unwinding (lent.map fun d => d .Dirty)
          (M.withDrops (pure () :: lent.map fun d => d .Dirty) fut)
        match r with
        | .Err e => pure (.Err e, .Dirty)
        | .Ok _ => do
          let fut2 ← M.unwinding (lent.map fun d => d .Dirty) (commonware_runtime.Blob.sync blob)
          let r2 ← M.unwinding (lent.map fun d => d .Dirty)
            (M.withDrops (pure () :: lent.map fun d => d .Dirty) fut2)
          match r2 with
          | .Err e => pure (.Err e, .Dirty)
          | .Ok _ => pure (.Ok (), .Clean)
      | .Pending c =>
        M.unwinding (core.mem.drop_glue io :: lent.map fun d => d (.Pending c)) M.panic
    else do
      let fut ← M.unwinding (lent.map fun d => d x.2)
        (commonware_runtime.Blob.write_at blob off io o)
      let r ← M.unwinding (lent.map fun d => d x.2)
        (M.withDrops (pure () :: lent.map fun d => d x.2) fut)
      match r with
      | .Err e => pure (.Err e, x.2)
      | .Ok _ => pure (.Ok (), .Dirty)

/-- The generated `write_at` is `writeAt`, for every `lent`. No hypotheses. -/
theorem write_at_eq (s : SyncState) (blob : Impl0) (off : U64) (bufs : Impl1)
    (o : commonware_runtime.WriteOptions) (lent : List (SyncState → M Unit)) :
    SyncState.write_at.closure_0 s blob off bufs o lent = writeAt s blob off bufs o lent := by
  unfold SyncState.write_at.closure_0 writeAt
  simp only [M.onDrops_pure_bind, SyncState.wait_for_pending, pure_bind, wait_for_pending_eq,
    core.mem.drop_glue_if, ite_true, List.singleton_append, M.unwinding_pure]
  congr 2
  funext x
  obtain ⟨r, s1⟩ := x
  cases r with
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, core.mem.drop_glue_if, M.unwinding_pure]
  | Ok u =>
    simp only [core.ops.try_trait.Try.branch, pure_bind, sync_eq, contains_sync, M.unwinding_pure,
      core.mem.drop_glue_if, Bool.false_eq_true, ite_false, List.singleton_append,
      M.unwinding_cons_pure]
    congr 1
    funext io
    cases hb : syncBit o
    · simp only [Bool.false_eq_true, ite_false, bind_assoc, Future.await]
      congr 1
      funext fut
      congr 1
      funext r
      cases r <;> simp [core.ops.try_trait.Try.branch,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        core.mem.drop_glue_if, M.unwinding_pure]
    · simp only [ite_true]
      cases s1 with
      | Clean => simp [Future.await]
      | Pending c => simp [core.mem.drop_glue_if]
      | Dirty =>
        simp only [without_sync, pure_bind, bind_assoc, M.unwinding_pure, Future.await,
          M.unwinding_cons_pure]
        congr 1
        funext fut
        congr 1
        funext r
        cases r with
        | Err e => simp [core.ops.try_trait.Try.branch,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
            core.mem.drop_glue_if, M.unwinding_pure]
        | Ok u2 =>
          simp only [core.ops.try_trait.Try.branch, pure_bind, bind_assoc, M.unwinding_pure]
          congr 1
          funext fut2
          congr 1
          funext r2
          cases r2 <;> simp [core.ops.try_trait.Try.branch,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
            core.mem.drop_glue_if, M.unwinding_pure]

/-- A write with cleanups lent: from a world where the write without them does not panic, the
same outcome and only worlds that the write without them passes. The lent ones run only at a
panic. No hypotheses. -/
theorem writeAt_unwLe (s : SyncState) (blob : Impl0) (off : U64) (bufs : Impl1)
    (o : commonware_runtime.WriteOptions) (lent : List (SyncState → M Unit)) :
    M.UnwLe (writeAt s blob off bufs o) (writeAt s blob off bufs o lent) := by
  unfold writeAt
  refine M.UnwLe.onDrops (M.UnwLe.bind (waitPending_unwLe s [_] lent) fun x => ?_) _ _
  rcases x with ⟨r, s1⟩
  cases r with
  | Err e => exact M.UnwLe.bind (M.UnwLe.unwinding_nil_left _ _) fun _ => .refl _
  | Ok u =>
    refine M.UnwLe.bind (M.UnwLe.unwinding_nil_left _ _) fun io => ?_
    dsimp only
    cases hb : syncBit o
    · simp only [Bool.false_eq_true, ite_false]
      exact M.UnwLe.bind (M.UnwLe.unwinding_nil_left _ _) fun fut =>
        M.UnwLe.bind (M.UnwLe.await _ _ _ _) fun _ => .refl _
    · simp only [ite_true]
      cases s1 with
      | Clean =>
        exact M.UnwLe.bind (M.UnwLe.unwinding_nil_left _ _) fun fut =>
          M.UnwLe.bind (M.UnwLe.await _ _ _ _) fun _ => .refl _
      | Dirty =>
        refine M.UnwLe.bind (M.UnwLe.unwinding_nil_left _ _) fun fut =>
          M.UnwLe.bind (M.UnwLe.await _ _ _ _) fun r => ?_
        cases r with
        | Err e => exact .refl _
        | Ok _ =>
          exact M.UnwLe.bind (M.UnwLe.unwinding_nil_left _ _) fun fut2 =>
            M.UnwLe.bind (M.UnwLe.await _ _ _ _) fun _ => .refl _
      | Pending c => exact M.UnwLe.unwinding_append_right [_] _ _

end writeAt

/-! ## `sync`, `resize` and `start_sync` -/

section ops

variable {Impl0 : Type} [commonware_runtime.Blob Impl0]

/-- What `SyncState::sync` does (buffer/mod.rs:117-125): after the wait, a `Clean` state
needs nothing, any other state is one blob sync. A drop of the future before its first poll
runs nothing. A drop at an await, and a panic, run the cleanups `lent` of the lender on the
state as it is there. -/
def syncSt (s : SyncState) (blob : Impl0) (lent : List (SyncState → M Unit) := []) :
    M (core.result.Result Unit RErr × SyncState) :=
  M.onDrops [] do
  let x ← waitPending s lent
  match x.1 with
  | .Err e => pure (.Err e, x.2)
  | .Ok _ =>
    if cleanB x.2 then pure (.Ok (), x.2)
    else do
      let fut ← M.unwinding (lent.map fun d => d x.2) (commonware_runtime.Blob.sync blob)
      let r ← M.unwinding (lent.map fun d => d x.2) (M.withDrops (lent.map fun d => d x.2) fut)
      match r with
      | .Err e => pure (.Err e, x.2)
      | .Ok _ => pure (.Ok (), .Clean)

/-- The generated `sync` is `syncSt`, for every `lent`. No hypotheses. -/
theorem sync_state_eq (s : SyncState) (blob : Impl0) (lent : List (SyncState → M Unit)) :
    SyncState.sync.closure_0 s blob lent = syncSt s blob lent := by
  unfold SyncState.sync.closure_0 syncSt
  simp only [M.onDrops_pure_bind, SyncState.wait_for_pending, pure_bind, wait_for_pending_eq,
    M.unwinding_pure]
  congr 2
  funext x
  obtain ⟨r, s1⟩ := x
  cases r with
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, M.unwinding_pure]
  | Ok u =>
    cases s1 with
    | Clean => simp [core.ops.try_trait.Try.branch, cleanB, M.unwinding_pure]
    | Dirty =>
      simp only [core.ops.try_trait.Try.branch, pure_bind, cleanB, Bool.false_eq_true, ite_false,
        bind_assoc, M.unwinding_pure, Future.await]
      congr 1; funext fut; congr 1; funext r
      cases r <;> simp [core.ops.try_trait.Try.branch,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, M.unwinding_pure]
    | Pending c =>
      simp only [core.ops.try_trait.Try.branch, pure_bind, cleanB, Bool.false_eq_true, ite_false,
        bind_assoc, M.unwinding_pure, Future.await]
      congr 1; funext fut; congr 1; funext r
      cases r <;> simp [core.ops.try_trait.Try.branch,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, M.unwinding_pure]

/-- What `SyncState::resize` does (buffer/mod.rs:109-114). A drop of the future before its
first poll runs nothing. A drop at an await, and a panic, run the cleanups `lent` of the lender
on the state as it is there. -/
def resizeSt (s : SyncState) (blob : Impl0) (len : U64)
    (lent : List (SyncState → M Unit) := []) :
    M (core.result.Result Unit RErr × SyncState) :=
  M.onDrops [] do
  let x ← waitPending s lent
  match x.1 with
  | .Err e => pure (.Err e, x.2)
  | .Ok _ => do
    let fut ← M.unwinding (lent.map fun d => d x.2) (commonware_runtime.Blob.resize blob len)
    let r ← M.unwinding (lent.map fun d => d x.2) (M.withDrops (lent.map fun d => d x.2) fut)
    match r with
    | .Err e => pure (.Err e, x.2)
    | .Ok _ => pure (.Ok (), .Dirty)

/-- The generated `resize` is `resizeSt`, for every `lent`. No hypotheses. -/
theorem resize_state_eq (s : SyncState) (blob : Impl0) (len : U64)
    (lent : List (SyncState → M Unit)) :
    SyncState.resize.closure_0 s blob len lent = resizeSt s blob len lent := by
  unfold SyncState.resize.closure_0 resizeSt
  simp only [M.onDrops_pure_bind, SyncState.wait_for_pending, pure_bind, wait_for_pending_eq,
    M.unwinding_pure]
  congr 2
  funext x
  obtain ⟨r, s1⟩ := x
  cases r with
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, M.unwinding_pure]
  | Ok u =>
    simp only [core.ops.try_trait.Try.branch, pure_bind, bind_assoc, M.unwinding_pure,
      Future.await]
    congr 1; funext fut; congr 1; funext r
    cases r <;> simp [core.ops.try_trait.Try.branch,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, M.unwinding_pure]

/-- The completion that `Completion::from(handle)` stores: the await of the handle, shared. -/
def completionOfHandle (h : commonware_runtime.utils.handle.Handle Unit) : Completion :=
  ⟨⟨commonware_runtime.utils.handle.Handle.await h⟩⟩

/-- What `SyncState::start_sync` does (buffer/mod.rs:128-140). `Clean` returns a ready
handle and issues nothing. `Dirty` starts a blob sync and stores its completion. `Pending`
returns another handle of the stored completion. A drop of the future before its first poll
runs nothing. A drop while the blob sync starts, and a panic there, run the cleanups `lent` of
the lender on the state `Dirty`. -/
def startSyncSt (s : SyncState) (blob : Impl0) (lent : List (SyncState → M Unit) := []) :
    M (commonware_runtime.utils.handle.Handle Unit × SyncState) :=
  M.onDrops [] <| match s with
  | .Clean => pure (⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩, .Clean)
  | .Dirty => do
    let fut ← M.unwinding (lent.map fun d => d .Dirty) (commonware_runtime.Blob.start_sync blob)
    let h ← M.unwinding (lent.map fun d => d .Dirty) (M.withDrops (lent.map fun d => d .Dirty) fut)
    pure (⟨commonware_runtime.utils.handle.Handle.await h⟩, .Pending (completionOfHandle h))
  | .Pending c => pure (⟨c._0.fut⟩, s)

/-- The generated `start_sync` is `startSyncSt`, for every `lent`. No hypotheses. -/
theorem start_sync_state_eq (s : SyncState) (blob : Impl0) (lent : List (SyncState → M Unit)) :
    SyncState.start_sync.closure_0 s blob lent = startSyncSt s blob lent := by
  unfold SyncState.start_sync.closure_0 startSyncSt
  simp only [M.onDrops_pure_bind]
  congr 1
  cases s with
  | Clean => rfl
  | Dirty => rfl
  | Pending c => rfl

/-! With cleanups lent, `syncSt`, `resizeSt` and `startSyncSt` behave as without them from
every world where the run without them does not panic: the same outcome, and only worlds that
run passes. The lent ones run only at a panic. -/

theorem syncSt_unwLe (s : SyncState) (blob : Impl0) (lent : List (SyncState → M Unit)) :
    M.UnwLe (syncSt s blob) (syncSt s blob lent) := by
  unfold syncSt
  refine M.UnwLe.onDrops (M.UnwLe.bind (waitPending_unwLe_nil s lent) fun x => ?_) _ _
  rcases x with ⟨r, s1⟩
  cases r with
  | Err e => exact .refl _
  | Ok u =>
    dsimp only
    split
    · exact .refl _
    · exact M.UnwLe.bind (M.UnwLe.unwinding_nil_left _ _) fun fut =>
        M.UnwLe.bind (M.UnwLe.await _ _ _ _) fun _ => .refl _

theorem resizeSt_unwLe (s : SyncState) (blob : Impl0) (len : U64)
    (lent : List (SyncState → M Unit)) :
    M.UnwLe (resizeSt s blob len) (resizeSt s blob len lent) := by
  unfold resizeSt
  refine M.UnwLe.onDrops (M.UnwLe.bind (waitPending_unwLe_nil s lent) fun x => ?_) _ _
  rcases x with ⟨r, s1⟩
  cases r with
  | Err e => exact .refl _
  | Ok u =>
    exact M.UnwLe.bind (M.UnwLe.unwinding_nil_left _ _) fun fut =>
      M.UnwLe.bind (M.UnwLe.await _ _ _ _) fun _ => .refl _

theorem startSyncSt_unwLe (s : SyncState) (blob : Impl0) (lent : List (SyncState → M Unit)) :
    M.UnwLe (startSyncSt s blob) (startSyncSt s blob lent) := by
  unfold startSyncSt
  refine M.UnwLe.onDrops ?_ _ _
  cases s with
  | Clean => exact .refl _
  | Pending c => exact .refl _
  | Dirty =>
    exact M.UnwLe.bind (M.UnwLe.unwinding_nil_left _ _) fun fut =>
      M.UnwLe.bind (M.UnwLe.await _ _ _ _) fun _ => .refl _

end ops
end Commonware.Proofs.PagedSync
