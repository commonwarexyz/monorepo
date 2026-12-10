import Commonware.Proofs.PagedSealedReplay
import Commonware.Proofs.PagedWriterFootOpsShrink
import Commonware.Runtime.VisitedWithin
import Commonware.Runtime.VisitedWp
import Commonware.Runtime.DeathPoints
import Commonware.Std.BufferLawsAlways

/-!
# Every visited world of `Replay::ensure`

`PagedSealed.ensure_crashSafe` checks crash safety at Ok, Err and crash outcomes. This file proves
that `Replay::ensure` stays within `ReadFoot r.reader.blob.id` (only reads of the blob and waits
for queued read handles), so `SafeAt I` holds in every world the run passes through, for every
fuel, including busy worlds with other pending requests.

```text
 QueueRead q          every queued Inflight holds a started read handle (readHandle t)
 within_ensure        Replay::ensure stays within ReadFoot r.reader.blob.id under QueueRead
 ensure_always        Always (SafeAt I) from QueueRead and SafeAt I at the start alone
 wpv_ensure_crashSafe ensure_crashSafe plus every visited world
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedSealed

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.PagedRead
open Commonware.Proofs.PagedFootOps (until_rustLoop within_of_until within_rustLoop_inv
  within_add within_sub within_mul within_div within_branch within_expect within_from_residual
  within_validate_page within_index_range within_checked_mul
  within_ok_or within_option_expect within_usize_saturating_sub)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.read (PageReader Replay ReplayBuf BufferState Inflight)

/-! ## Footprint of `Replay::ensure` -/

/-- Every queued batch holds the handle of a started read. -/
def QueueRead (q : Deque Inflight) : Prop :=
  ∀ x ∈ items q, ∃ t, x.read = readHandle t

theorem queueRead_empty : QueueRead (deque ([] : List Inflight)) := by
  intro x hx
  simp only [items_deque] at hx
  cases hx

theorem queueRead_push {q : Deque Inflight} (hq : QueueRead q) {x : Inflight}
    (hx : ∃ t, x.read = readHandle t) : QueueRead (deque (items q ++ [x])) := by
  intro y hy
  simp only [items_deque, List.mem_append, List.mem_singleton] at hy
  rcases hy with hy | rfl
  · exact hq y hy
  · exact hx

section leaves

variable {A : Eff → Prop}

theorem within_widen_u64 (x : Usize) :
    (commonware_utils.Widen.widen (Self := Usize) (T := U64) x).Within A := by
  rw [widen_usize_u64]; exact M.within_pure _

theorem within_u64_min (a b : U64) : (core.cmp.Ord.min (Self := U64) a b).Within A :=
  M.within_pure _

theorem within_inflight_end (x : Inflight) : (Inflight.«end» x).Within A := by
  unfold Inflight.«end»
  exact (within_widen_u64 _).bind fun _ => (within_add (T := U64) _ _).bind fun _ => M.within_pure _

theorem within_map_or_end (o : Option Inflight) (d : U64) :
    (core.option.Option.map_or o d Inflight.«end»).Within A := by
  rw [core.option.Option.map_or_eq]
  cases o with
  | none => exact M.within_pure _
  | some x => exact within_inflight_end x

theorem within_vec_pop {T : Type} (v : alloc.vec.Vec T alloc.alloc.Global) :
    (alloc.vec.Vec.pop v).Within A := M.within_pure _

theorem within_range_into_iter (r : core.ops.range.Range Usize) :
    (core.iter.traits.collect.IntoIterator.into_iter r).Within A := M.within_pure _

theorem within_range_next (r : core.ops.range.Range Usize) :
    (core.iter.traits.iterator.Iterator.next r).Within A := by
  rw [range_next]
  split <;> exact M.within_pure _

theorem within_replayBuf_push (b : ReplayBuf) (st : BufferState) (n : Usize) :
    (ReplayBuf.push b st n).Within A := by
  unfold ReplayBuf.push
  simp only [dq_is_empty, dq_push_back, pure_bind, List.map_nil, List.append_nil,
    M.unwinding_pure, core.mem.drop_glue_if, Bool.false_eq_true, ite_false, ↓reduceIte,
    M.unwinding_cons_pure, M.unwinding_nil]
  split <;>
    exact (within_usize_saturating_sub _ _).bind fun _ =>
      (within_add (T := Usize) _ _).bind fun _ => M.within_pure _

end leaves

/-- Starting one read via `start_read_many` + `boxed` + `await` stays in `ReadFoot` and
returns `readHandle t`. -/
theorem until_start_one_bind {α : Type} {Q : α → Prop} (b : Blob) (off : U64) (len : Usize)
    (opts : commonware_runtime.ReadOptions)
    (k : commonware_runtime.utils.handle.Handle ReadBufs → M α)
    (hk : ∀ t, (k (readHandle t)).Until (ReadFoot b.id) (fun _ => False) Q) :
    (do
      let t43 ← commonware_runtime.Blob.start_read_many b #[(off, len)] opts
      let t42 ← futures_util.future.future.FutureExt.boxed t43
      let h ← Future.await t42
      k h).Until (ReadFoot b.id) (fun _ => False) Q := by
  have h1 : (do
      let t43 ← commonware_runtime.Blob.start_read_many b #[(off, len)] opts
      let t42 ← futures_util.future.future.FutureExt.boxed t43
      let h ← Future.await t42
      k h) =
      (do
        let h ← (do
          let t43 ← commonware_runtime.Blob.start_read_many b #[(off, len)] opts
          Future.await t43)
        k h) := by
    simp only [bind_assoc]
    rfl
  rw [h1, blob_start_read_one_await b off len opts]
  simp only [bind_assoc, pure_bind]
  exact M.until_op (.issue (.read b.id off.toNat len.val.toNat)) ⟨_, _, rfl⟩ hk

/-- `PageReader::start_batch` issues at most one read of the blob and returns its read handle. -/
theorem until_start_batch (rd : PageReader Blob) (fp : U64) :
    (PageReader.start_batch.closure_0 rd fp).Until (ReadFoot rd.blob.val.id) (fun _ => False)
      (fun r => ∀ x, r = .Ok (some x) → ∃ t, x.read = readHandle t) := by
  unfold PageReader.start_batch.closure_0
  rw [M.onDrops_pure_bind]
  refine M.until_onDrops_nil ?_
  refine (within_widen_u64 _).until.bind fun _ _ => ?_
  refine (within_checked_mul _ _).until.bind fun _ _ => ?_
  refine (within_ok_or _ _).until.bind fun _ _ => ?_
  refine (within_branch _).until.bind fun cf _ => ?_
  cases cf with
  | Break r =>
    cases r with
    | Ok v => exact nomatch v
    | Err e =>
      simp only [pure_bind, core.ops.try_trait.FromResidual.from_residual, from_self]
      exact M.until_pure _ fun _ h => by cases h
  | Continue start =>
    simp only [pure_bind]
    split
    · exact M.until_pure _ fun _ h => by cases h
    · refine (within_sub (T := U64) _ _).until.bind fun _ _ => ?_
      refine (M.within_massert _).until.bind fun _ _ => ?_
      refine (within_div (T := U64) _ _).until.bind fun _ _ => ?_
      refine (within_widen_u64 _).until.bind fun _ _ => ?_
      refine (within_u64_min _ _).until.bind fun _ _ => ?_
      refine (within_mul (T := Usize) _ _).until.bind fun len _ => ?_
      refine until_start_one_bind rd.blob.val start len rd.read_options _ fun t => ?_
      exact M.until_pure _ fun x hx => by cases hx; exact ⟨t, rfl⟩

/-- `PageReader::top_up` stays in `ReadFoot` and keeps `QueueRead` on the reader. Premise `hl`:
each cleanup of the lender stays in `ReadFoot` on every reader. -/
theorem until_top_up (rd : PageReader Blob) (hq : QueueRead rd.inflight) (ce : U64)
    {lent : List (PageReader Blob → M Unit)}
    (hl : ∀ e ∈ lent, ∀ x, (e x).Within (ReadFoot rd.blob.val.id)) :
    (PageReader.top_up.closure_0 rd ce lent).Until (ReadFoot rd.blob.val.id) (fun _ => False)
      (fun x => x.2 = { rd with inflight := x.2.inflight } ∧ QueueRead x.2.inflight) := by
  unfold PageReader.top_up.closure_0
  rw [M.onDrops_pure_bind]
  refine M.until_onDrops_nil ?_
  simp only [dq_back, pure_bind, M.unwinding_pure]
  refine (M.within_unwinding (M.forall_within_map hl _) (within_map_or_end _ _)).until.bind
    fun next _ => ?_
  refine until_rustLoop
    (fun s => s.2 = { rd with inflight := s.2.inflight } ∧ QueueRead s.2.inflight)
    (fun s hs => ?_) ⟨rfl, hq⟩
  obtain ⟨nx, self⟩ := s
  obtain ⟨hself, hqs⟩ := hs
  obtain ⟨q, rfl⟩ : ∃ q, self = { rd with inflight := q } := ⟨self.inflight, hself⟩
  simp only [dq_len, pure_bind, M.unwinding_pure]
  split
  · simp only [PageReader.start_batch, pure_bind, M.unwinding_pure]
    refine (M.until_unwinding (M.forall_within_map hl _) (M.until_withDrops
      (M.forall_within_map hl _) (until_start_batch { rd with inflight := q } nx))).bind
      fun res hres => ?_
    cases res with
    | Err e =>
      simp only [core.ops.try_trait.Try.branch, pure_bind, M.unwinding_pure,
        core.ops.try_trait.FromResidual.from_residual, from_self]
      exact M.until_pure _ ⟨rfl, hqs⟩
    | Ok opt =>
      cases opt with
      | none =>
        simp only [core.ops.try_trait.Try.branch, pure_bind, M.unwinding_pure]
        exact M.until_pure _ ⟨rfl, hqs⟩
      | some batch =>
        obtain ⟨t, ht⟩ := hres batch rfl
        simp only [core.ops.try_trait.Try.branch, pure_bind, M.unwinding_pure,
          drop_glue_if_inflight ht, List.singleton_append, M.unwinding_cons_pure]
        refine (M.within_unwinding (M.forall_within_map hl _) (within_inflight_end batch)).until.bind
          fun nx' _ => ?_
        simp only [dq_push_back, M.unwinding_pure, pure_bind]
        exact M.until_pure _ ⟨rfl, queueRead_push hqs ⟨t, ht⟩⟩
  · exact M.until_pure _ ⟨rfl, hqs⟩

/-- Awaiting a read handle stays in `ReadFoot`, and its reply holds at most one buffer. -/
theorem until_await_read {B : Eff → Prop} (t id : Nat) :
    (commonware_runtime.utils.handle.Handle.await (readHandle t)).Until (ReadFoot id) B
      (fun res => ∀ v, res = .Ok v → v.size ≤ 1) := by
  show ((readHandle t).fut).Until _ _ _
  unfold readHandle
  dsimp only
  refine M.Until.bind (P := fun _ => True) ((M.ticketOnly_awaitBytes t).mono
    fun _ h => readFoot_of_ticketRead h).until fun r _ => ?_
  cases r with
  | Err e => exact M.until_pure _ fun v h => nomatch h
  | Ok bytes =>
    simp only [Commonware.Glue.oneReply, Commonware.Glue.readsRes, List.mapM_cons,
      List.mapM_nil, bind_assoc, pure_bind]
    exact M.Until.bind (P := fun _ => True) ((Buf.readOut_within _ _).mono
      fun e h => bufEff_readFoot e h).until fun y _ => M.until_pure _ fun v h => by cases h; simp

/-- `Inflight::wait` awaits its read handle, drops it, takes the one buffer of the reply and
drops the vector it leaves, which is empty. It stays in `ReadFoot`. -/
theorem within_inflight_wait {id : Nat} (x : Inflight) (hx : ∃ t, x.read = readHandle t) :
    (Inflight.wait.closure_0 x).Within (ReadFoot id) := by
  obtain ⟨t, ht⟩ := hx
  unfold Inflight.wait.closure_0
  rw [M.onDrops_pure_bind, drop_glue_inflight ht]
  refine M.within_onDrops (M.forall_within_cons (M.within_pure _) M.forall_within_nil) ?_
  dsimp only
  rw [ht]
  refine within_of_until (P := fun _ => True)
    ((until_await_read (B := fun _ => False) t id).bind fun res hres => ?_)
  cases res with
  | Err e =>
    simp only [core.ops.try_trait.Try.branch, pure_bind, M.unwinding_pure]
    exact ((within_from_residual _ fun _ => M.within_pure _).bind fun _ =>
      M.within_pure _).until
  | Ok v =>
    have hv := hres v rfl
    -- The vector after the pop is empty: its drop drops no element.
    have he : Array.pop v = #[] :=
      Array.eq_empty_of_size_eq_zero (by rw [Array.size_pop]; omega)
    have hd : core.mem.drop_glue (Array.pop v) = pure () := by rw [he]; rfl
    simp only [core.ops.try_trait.Try.branch, pure_bind, alloc.vec.Vec.pop, hd,
      M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
    first
      | exact ((within_ok_or _ _).bind fun _ => M.within_pure _).until
      | exact (M.within_pure _).until
      | (simp only [core.option.Option.ok_or_eq, M.unwinding_pure, pure_bind]
         exact (M.within_pure _).until)

/-- A started batch lent to a callee next to the lender's cleanups: every entry stays in
`ReadFoot`. -/
theorem lent_batch {id t : Nat} {x : Inflight} (hx : x.read = readHandle t) (f : Bool)
    {lent : List (PageReader Blob → M Unit)} (hl : ∀ e ∈ lent, ∀ y, (e y).Within (ReadFoot id)) :
    ∀ e ∈ [fun _ : PageReader Blob => core.mem.drop_glue_if f x] ++ lent, ∀ y,
      (e y).Within (ReadFoot id) := by
  intro e he y
  rcases List.mem_append.1 he with he | he
  · rw [List.mem_singleton] at he
    subst he
    show (core.mem.drop_glue_if f x).Within _
    rw [drop_glue_if_inflight hx]
    exact M.within_pure _
  · exact hl e he y

/-- The cleanups of an await that owes a started batch and the lender's cleanups on one
reader stay in `ReadFoot`. -/
theorem cleanups_batch {id t : Nat} {x : Inflight} (hx : x.read = readHandle t) (f : Bool)
    {lent : List (PageReader Blob → M Unit)} (hl : ∀ e ∈ lent, ∀ y, (e y).Within (ReadFoot id))
    (y : PageReader Blob) :
    ∀ c ∈ [core.mem.drop_glue_if f x] ++ lent.map (fun e => e y), c.Within (ReadFoot id) := by
  intro c hc
  rcases List.mem_append.1 hc with hc | hc
  · rw [List.mem_singleton] at hc
    subst hc
    rw [drop_glue_if_inflight hx]
    exact M.within_pure _
  · exact M.forall_within_map hl y c hc

/-- `PageReader::read_batch` stays in `ReadFoot` and keeps `QueueRead`. Premise `hl`: as
`until_top_up`. -/
theorem until_read_batch (rd : PageReader Blob) (hq : QueueRead rd.inflight)
    {lent : List (PageReader Blob → M Unit)}
    (hl : ∀ e ∈ lent, ∀ x, (e x).Within (ReadFoot rd.blob.val.id)) :
    (PageReader.read_batch.closure_0 rd lent).Until (ReadFoot rd.blob.val.id) (fun _ => False)
      (fun x => x.2.blob = rd.blob ∧ QueueRead x.2.inflight) := by
  unfold PageReader.read_batch.closure_0
  rw [M.onDrops_pure_bind]
  refine M.until_onDrops_nil ?_
  extract_lets bb158 bb143 msg t93 tt ff bb56 t8 t7 bb154
  have hdemand : ∀ q : Deque Inflight, QueueRead q →
      (bb56 { rd with inflight := q }).Until (ReadFoot rd.blob.val.id) (fun _ => False)
        (fun x => x.2.blob = rd.blob ∧ QueueRead x.2.inflight) := by
    intro q hq'
    simp only [bb56, bb158, bb143, msg, t93, tt, ff, dq_clear_inflight _ hq', pure_bind,
      PageReader.start_batch]
    refine (M.until_withDrops (M.forall_within_map hl _)
      (until_start_batch { rd with inflight := deque [] } rd.blob_page)).bind fun res hres => ?_
    cases res with
    | Err e =>
      simp only [core.ops.try_trait.Try.branch, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, from_self]
      exact M.until_pure _ ⟨rfl, queueRead_empty⟩
    | Ok opt =>
      cases opt with
      | none =>
        simp only [core.ops.try_trait.Try.branch, pure_bind, core.option.Option.expect]
        exact M.until_panic.bind (P := fun _ => False) fun _ h => h.elim
      | some batch =>
        obtain ⟨tb, hbt⟩ := hres batch rfl
        simp only [core.ops.try_trait.Try.branch, pure_bind, core.option.Option.expect]
        refine (within_inflight_end batch).until.bind fun nx _ => ?_
        simp only [PageReader.top_up, pure_bind]
        refine (until_top_up { rd with inflight := deque [] } queueRead_empty nx
          (lent_batch hbt _ hl)).bind fun top htop => ?_
        obtain ⟨rtop, self1⟩ := top
        obtain ⟨hs1, hq1⟩ := htop
        simp only at hs1
        have hb1 : self1.blob = rd.blob := by rw [hs1]
        cases rtop with
        | Err e =>
          simp only [core.ops.try_trait.Try.branch, pure_bind,
            core.ops.try_trait.FromResidual.from_residual, from_self, drop_glue_if_inflight hbt]
          exact M.until_pure _ ⟨hb1, hq1⟩
        | Ok _ =>
          simp only [core.ops.try_trait.Try.branch, pure_bind, Inflight.wait]
          refine (M.until_withDrops (cleanups_batch hbt _ hl _)
            (within_inflight_wait (id := rd.blob.val.id) batch ⟨tb, hbt⟩).until).bind
            fun rw _ => ?_
          cases rw with
          | Err e =>
            simp only [core.ops.try_trait.Try.branch, pure_bind,
              core.ops.try_trait.FromResidual.from_residual, from_self, drop_glue_if_inflight hbt]
            exact M.until_pure _ ⟨hb1, hq1⟩
          | Ok _ =>
            simp only [core.ops.try_trait.Try.branch, pure_bind]
            exact M.until_pure _ ⟨hb1, hq1⟩
  simp only [t7, t8, bb158]
  rw [dq_pop_front_if]
  cases hitems : items rd.inflight with
  | nil =>
    simp only [pure_bind]
    exact hdemand rd.inflight hq
  | cons x rest =>
    have hx : ∃ t, x.read = readHandle t := hq x (by rw [hitems]; simp)
    obtain ⟨tx, hxt⟩ := hx
    have hrest : QueueRead (deque rest) := fun y hy => by
      simp only [items_deque] at hy
      exact hq y (by rw [hitems]; exact List.mem_cons_of_mem _ hy)
    simp only [PageReader.read_batch.closure_0.closure_0, pure_bind]
    by_cases hfp : (x.first_page == rd.blob_page) = true
    · simp only [hfp, ite_true, pure_bind, PageReader.top_up, Inflight.wait, bb154, tt, ff]
      refine (within_inflight_end x).until.bind fun nx _ => ?_
      refine (until_top_up { rd with inflight := deque rest } hrest nx
        (lent_batch hxt _ hl)).bind fun top htop => ?_
      obtain ⟨rtop, self1⟩ := top
      obtain ⟨hs1, hq1⟩ := htop
      simp only at hs1
      have hb1 : self1.blob = rd.blob := by rw [hs1]
      cases rtop with
      | Err e =>
        simp only [core.ops.try_trait.Try.branch, pure_bind,
          core.ops.try_trait.FromResidual.from_residual, from_self, drop_glue_if_inflight hxt,
          bb158]
        exact M.until_pure _ ⟨hb1, hq1⟩
      | Ok _ =>
        simp only [core.ops.try_trait.Try.branch, pure_bind]
        refine (M.until_withDrops (cleanups_batch hxt _ hl _)
          (within_inflight_wait (id := rd.blob.val.id) x ⟨tx, hxt⟩).until).bind fun rw _ => ?_
        cases rw with
        | Ok _ =>
          simp only [drop_glue_if_inflight hxt, pure_bind, bb158]
          exact M.until_pure _ ⟨hb1, hq1⟩
        | Err _ =>
          dsimp only
          rw [hs1]
          exact hdemand self1.inflight hq1
    · simp only [hfp, ite_false, pure_bind]
      exact hdemand (deque (x :: rest)) fun y hy => hq y (by rw [hitems]; exact hy)

/-- `PageReader::fill` stays in `ReadFoot` and keeps `QueueRead`. Premise `hl`: as
`until_top_up`. -/
theorem until_fill [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (rd : PageReader Blob) (hq : QueueRead rd.inflight)
    {lent : List (PageReader Blob → M Unit)}
    (hl : ∀ e ∈ lent, ∀ x, (e x).Within (ReadFoot rd.blob.val.id)) :
    (PageReader.fill.closure_0 rd lent).Until (ReadFoot rd.blob.val.id) (fun _ => False)
      (fun x => x.2.blob = rd.blob ∧ QueueRead x.2.inflight) := by
  unfold PageReader.fill.closure_0
  rw [M.onDrops_pure_bind]
  refine M.until_onDrops_nil ?_
  extract_lets bb252 t6 t8 t7 t12 retOv t50 retNone lt57 tl0 bb244 t401 retInv bb25 t14 t21 t23
    t25 jpMain
  have hbb25 : ∀ start_offset page_size : U64,
      (bb25 start_offset page_size rd).Until (ReadFoot rd.blob.val.id) (fun _ => False)
        (fun x => x.2.blob = rd.blob ∧ QueueRead x.2.inflight) := by
    intro start_offset page_size
    simp only [bb25, bb252, bb244, retNone, t50, retInv, t401, tl0, lt57]
    split
    · exact M.until_pure _ ⟨rfl, hq⟩
    · simp only [PageReader.read_batch, pure_bind]
      refine (until_read_batch rd hq hl).bind fun rb hrb => ?_
      obtain ⟨res, self1⟩ := rb
      obtain ⟨hb1, hq1⟩ := hrb
      cases res with
      | Err e =>
        simp only [core.ops.try_trait.Try.branch, pure_bind,
          core.ops.try_trait.FromResidual.from_residual, from_self]
        exact M.until_pure _ ⟨hb1, hq1⟩
      | Ok p =>
        simp only [core.ops.try_trait.Try.branch, pure_bind]
        refine ((Buf.coalesce_within _).mono bufEff_readFoot).until.bind fun _ _ => ?_
        refine ((Buf.freeze_within _).mono bufEff_readFoot).until.bind fun _ _ => ?_
        refine ((Buf.into_bytes_within _).mono bufEff_readFoot).until.bind fun _ _ => ?_
        refine (within_range_into_iter _).until.bind fun _ _ => ?_
        refine until_rustLoop
          (fun s => s.2.2.2.2.2.2.blob = rd.blob ∧ QueueRead s.2.2.2.2.2.2.inflight)
          (fun s hs => ?_) ⟨hb1, hq1⟩
        obtain ⟨ps, p2r, pb, tl, ll, it, sf⟩ := s
        obtain ⟨hbs, hqs⟩ := hs
        refine (within_range_next it).until.bind fun nx _ => ?_
        cases nx.1 with
        | none =>
          refine (within_widen_u64 _).until.bind fun _ _ => ?_
          refine (within_add (T := U64) _ _).until.bind fun _ _ => ?_
          simp only [core.num.U64.saturating_mul_eq, core.num.U64.saturating_sub_eq, pure_bind]
          refine (within_sub (T := Usize) _ _).until.bind fun _ _ => ?_
          refine (within_sub (T := Usize) _ _).until.bind fun _ _ => ?_
          exact M.until_pure _ ⟨hbs, hqs⟩
        | some pidx =>
          simp only [pure_bind]
          refine (within_mul (T := Usize) _ _).until.bind fun _ _ => ?_
          refine ((Buf.bytes_as_ref_within _).mono bufEff_readFoot).until.bind fun _ _ => ?_
          refine (within_add (T := Usize) _ _).until.bind fun _ _ => ?_
          refine (within_index_range _ _).until.bind fun _ _ => ?_
          refine (within_validate_page _).until.bind fun v _ => ?_
          cases v with
          | none =>
            simp only [pure_bind, bind_assoc]
            exact ((Buf.bytes_drop_within _).mono bufEff_readFoot).until.bind fun _ _ =>
              M.until_pure _ ⟨hbs, hqs⟩
          | some c =>
            simp only [pure_bind]
            split
            · simp only [pure_bind, bind_assoc]
              exact ((Buf.bytes_drop_within _).mono bufEff_readFoot).until.bind fun _ _ =>
                M.until_pure _ ⟨hbs, hqs⟩
            · refine (within_add (T := Usize) _ _).until.bind fun _ _ => ?_
              exact M.until_pure _ ⟨hbs, hqs⟩
  simp only [t6, t8, t7, t12, retOv, t14, t21, t23, t25, jpMain, bb252, pure_bind]
  refine (within_checked_mul _ _).until.bind fun o _ => ?_
  cases o with
  | none => exact M.until_pure _ ⟨rfl, hq⟩
  | some start_offset =>
    simp only [pure_bind]
    refine (within_widen_u64 _).until.bind fun page_size _ => ?_
    refine (M.within_pure _).until.bind fun stored _ => ?_
    split
    · split
      · cases rd.partial_page with
        | none => exact hbb25 start_offset page_size
        | some pp =>
          simp only [pure_bind]
          refine (within_add (T := U64) _ _).until.bind fun _ _ => ?_
          simp only [Buf.bytes_len_eq, pure_bind]
          refine (within_sub (T := U64) _ _).until.bind fun _ _ => ?_
          refine (M.within_pure _).until.bind fun _ _ => ?_
          refine ((Buf.bytes_clone_within _).mono bufEff_readFoot).until.bind fun _ _ => ?_
          exact M.until_pure _ ⟨rfl, hq⟩
      · exact hbb25 start_offset page_size
    · exact hbb25 start_offset page_size

/-- `Replay::ensure` stays within `ReadFoot r.reader.blob.id` for every queued set of started
read handles (`QueueRead`), with no world premise and no bound on the queue length. Premise
`hl`: each cleanup of the lender stays in `ReadFoot` on every replay. -/
theorem within_ensure [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (r : Replay Blob) (hq : QueueRead r.reader.inflight) (n : Usize)
    {lent : List (Replay Blob → M Unit)}
    (hl : ∀ e ∈ lent, ∀ x, (e x).Within (ReadFoot r.reader.blob.val.id)) :
    (Replay.ensure.closure_0 r n lent).Within (ReadFoot r.reader.blob.val.id) := by
  unfold Replay.ensure.closure_0
  rw [M.onDrops_pure_bind]
  refine M.within_onDrops_nil ?_
  refine within_rustLoop_inv
    (fun s => s.2.reader.blob = r.reader.blob ∧ QueueRead s.2.reader.inflight)
    (fun s hs => ?_) ⟨rfl, hq⟩
  obtain ⟨n', self⟩ := s
  obtain ⟨hb, hqs⟩ := hs
  dsimp only
  split
  · split
    · exact M.until_pure _ trivial
    · simp only [PageReader.fill, pure_bind]
      have hlf : ∀ e ∈ lent.map (fun (e : Replay Blob → M Unit) (t : PageReader Blob) =>
          e { self with reader := t }), ∀ x, (e x).Within (ReadFoot self.reader.blob.val.id) := by
        intro e he x
        obtain ⟨e', he', rfl⟩ := List.mem_map.1 he
        rw [hb]
        exact hl e' he' _
      refine (hb ▸ until_fill self.reader hqs hlf).bind fun fl hfl => ?_
      obtain ⟨res, rd1⟩ := fl
      obtain ⟨hb1, hq1⟩ := hfl
      cases res with
      | Err e =>
        simp only [core.ops.try_trait.Try.branch, pure_bind,
          core.ops.try_trait.FromResidual.from_residual, from_self]
        exact M.until_pure _ trivial
      | Ok opt =>
        cases opt with
        | none =>
          simp only [core.ops.try_trait.Try.branch, pure_bind]
          exact M.until_pure _ ⟨hb1, hq1⟩
        | some p =>
          simp only [core.ops.try_trait.Try.branch, pure_bind]
          refine (within_replayBuf_push _ _ _).until.bind fun _ _ => ?_
          exact M.until_pure _ ⟨hb1, hq1⟩
  · exact M.until_pure _ trivial

/-! ## Prefix-closed crash safety of `Replay::ensure` -/

/--
In every world `Replay::ensure` passes through, for every fuel, every crash state satisfies
`I`, including busy worlds with other pending requests.

Premises: `QueueRead` (every queued batch holds a started read handle) and `SafeAt I w` (`Tame`
and `CrashSafe I` at the start). No other premise.
Outcomes: every visited world satisfies `SafeAt I`.
-/
theorem ensure_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (r : Replay Blob) (n : Usize) (I : Disk → Prop) {w : World}
    (hq : QueueRead r.reader.inflight) (hs : SafeAt I w) :
    (Replay.ensure.closure_0 r n).Always (SafeAt I) w :=
  M.Within.always (stable_crashSafe r.reader.blob.val.id I)
    (within_ensure r hq n fun _ h => nomatch h) hs

/--
`Replay::ensure` keeps every disk invariant `I` over the crash states in every world the run
passes through, for every fuel, together with the outcomes of `ensure_crashSafe`.

Premises: as `ensure_crashSafe` (`ReplayAt` at the bytes of `w`, the replay's handles valid
with any others `hs`, at most 3 batches in flight, `Tame`, `CrashSafe I`, `TicketsOk`,
`Steady`, `BatchOk` for every queued batch). Busy worlds with other pending requests are
covered.
Outcomes.
- ok: `CrashSafe I`, `ReplayAt` at `pos` at the bytes of the world it returns in, the replay's
  handles valid with `hs`, `hs` spared (`Buf.Spared`) and keeping their bytes, and
  `EnsureResult`.
- panic: never.
- crash: `CrashSafe I`, and `SafeAt I` in every visited world.
- div: never.
-/
theorem wpv_ensure_crashSafe [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {g : Geom} {v : Bytes} {hs : List Buf.Handle} (r : Replay Blob)
    (n : Usize) (pos : Nat) (I : Disk → Prop) {w : World} (h : ReplayAt (Buf.bytesIn w) g v r pos)
    (hb : Buf.Bufs w (replayHandles r ++ hs)) (hlen : (items r.reader.inflight).length ≤ 3)
    (htame : Tame w) (hsafe : CrashSafe I w) (ht : w.TicketsOk)
    (hst : Steady r.reader.blob.val.id v w)
    (hq : ∀ x ∈ items r.reader.inflight, BatchOk g r.reader.blob.val.id v w x) :
    wpv (SafeAt I) (Replay.ensure.closure_0 r n)
      { ok := fun x w' => CrashSafe I w' ∧ ReplayAt (Buf.bytesIn w') g v x.2 pos ∧
          Buf.Bufs w' (replayHandles x.2 ++ hs) ∧ Buf.Spared hs w w' ∧
          Buf.Unmoved hs w w' ∧ EnsureResult g v pos n x.2 x.1,
        crash := fun w' => CrashSafe I w' } w :=
  wpv_of_wp (ensure_crashSafe r n pos I h hb hlen htame hsafe ht hst hq)
    (ensure_always r n I (fun x hx => let ⟨t, h1, _⟩ := hq x hx; ⟨t, h1⟩) ⟨htame, hsafe⟩)


/-! ## A death at any point of `Sealed::replay` -/

/--
A death at any point of `Sealed::replay` leaves only disks that a death at its start could
leave: every crash invariant that holds at the start holds in every world the run passes
through, for any fuel and any oracle answers, and at its return and its crash outcome.

Premises: those of `wp_replay` (`Wf s`, the partial page valid with any others `hs`, a live
count of the blob's `Arc` that no handle named here reaches: `Ready` gives the last three for a
handle from `Sealed::new` or a clone) and `CrashSafe I w`. The claim on visited worlds is made
at each visited world whose disk is well formed, as `M.crashSafe_of_wp` asks.

Outcomes. A `wpv` fact, so a run with undefined behaviour does not meet it.
- ok: `I` in every crash state of the world it returns in (`wp_replay`: the disk and the
  requests are those of `w`).
- panic: never.
- crash: `I` in every crash state.
- div: never.
- every visited world: `I` in every crash state.
-/
theorem replay_always {B : Type} {hs : List Buf.Handle} (s : sealed.Sealed B)
    (bufferSize : core.num.nonzero.NonZero Usize) (opts : commonware_runtime.ReadOptions)
    (h : Laws.Wf s) {w : World} (hb : Buf.Bufs w (Laws.partialHandles s ++ hs))
    (ha : s.inner.val.blob.Alive w)
    (ho : s.inner.val.blob.strong.id ∉ Buf.foot w (Laws.partialHandles s ++ hs))
    {I : Disk → Prop} (hsafe : CrashSafe I w) :
    wpv (fun v => v.disk.WellFormed → CrashSafe I v) (sealed.Sealed.replay s bufferSize opts)
      { ok := fun _ w' => CrashSafe I w', crash := CrashSafe I } w := by
  have hst : ∀ τ w', Buf.Stays (s.inner.val.blob.strong.id ::
      Buf.foot (w.withTape τ) (Laws.partialHandles s)) (w.withTape τ) w' →
      CrashSafe I w' := fun τ w' hs' d hd => hsafe d (by
    unfold crashStates inflight at hd ⊢
    rw [hs'.1, hs'.2.1] at hd
    exact hd)
  have hwp : ∀ τ, wp (sealed.Sealed.replay s bufferSize opts)
      { ok := fun _ w' => CrashSafe I w', crash := CrashSafe I } (w.withTape τ) := fun τ =>
    wp_mono (wp_replay (w := w.withTape τ) s bufferSize opts h
      (Buf.frame (w' := w.withTape τ) hb (Buf.keeps_refl _ w)).1
      (by obtain ⟨n, l, hn, h1⟩ := ha; exact ⟨n, l, hn, h1⟩)
      (by rw [Buf.foot_of_cells (w := w) (w' := w.withTape τ) rfl]; exact ho)) (fun res w' hok => by
        dsimp only at hok ⊢
        split at hok
        · obtain ⟨_, _, _, _, _, _, hs', -⟩ := hok
          exact hst τ w' hs'
        · obtain ⟨-, rfl⟩ := hok
          exact hsafe) id (hst τ) id
  refine wpv_of_wp (hwp w.tape) ?_
  intro _ ⟨_, hv⟩ hwfv
  exact M.crashSafe_of_wp hwp (fun _ _ h => h) (fun _ h => h) id id hv hwfv

end Commonware.Proofs.PagedSealed
