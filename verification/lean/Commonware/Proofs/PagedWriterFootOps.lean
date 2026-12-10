import Commonware.Core.Until
import Commonware.Proofs.PagedWriterFoot
import Commonware.Proofs.PagedWriterPathSync

/-!
# Every operation of the paged writer works on its own blob

The generated operations of `Writer` (`runtime/src/utils/buffer/paged/writer.rs`) on the model
blob are within `OwnBlob id`, the footprint of work on blob `id` and buffer memory: requests
on that blob, waits, polls, draws and cell operations. They issue no request on another blob
or name. The steps of `SyncState` that hold no buffer are within `BlobIo id` as well, so they
keep every cell.

```text
 m.Until A B P     every effect of m before its first effect in B is in A, and m returns
                   only values in P on a path without an effect in B   (Core/Until.lean)
 B = False         m is within A, and its results satisfy P
```

The proofs run over the normal forms of `SyncState` (`writeAt`, `syncSt`, ...). A
step that returns a writer passes on that the writer still holds blob `id` and that its sync
state awaits nothing but a ticket (`WOk`), so the next step can be checked. Lemmas are stated
for any `B`, so that `open` can stop at the operation on the id counter.
-/

namespace Commonware.Proofs.PagedFootOps

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState Completion)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.PagedFoot (OwnBlob BlobIo)
open Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv

/-! ## Footprints with results -/

section results

variable {α σ ρ : Type} {A A' B : Eff → Prop} {P : α → Prop}

/-- A larger footprint before the first blocked effect. -/
theorem prog_until_monoA (hA : ∀ e, A e → A' e) {p : Prog α} (h : Prog.Until A B P p) :
    Prog.Until A' B P p := by
  induction h with
  | ret a h => exact .ret a h
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | stop e k he => exact .stop e k he
  | op e k he _ ih => exact .op e k (hA e he) ih
  | mark m p hm _ ih => exact .mark m p (hm.mono hA) ih

theorem until_monoA (hA : ∀ e, A e → A' e) {m : M α} (h : m.Until A B P) : m.Until A' B P :=
  fun n => prog_until_monoA hA (h n)

/-- With no blocked effect, `Until` is a footprint with a claim on the results. -/
theorem prog_within_of_until {p : Prog α} (h : Prog.Until A (fun _ => False) P p) :
    p.Within A := by
  induction h with
  | ret a _ => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | stop e k he => exact absurd he id
  | op e k he _ ih => exact .op e k he ih
  | mark m p hm _ ih => exact .mark m p hm ih

theorem within_of_until {m : M α} (h : m.Until A (fun _ => False) P) : m.Within A :=
  fun n => prog_within_of_until (h n)

/-- A computation equal to `pure a` returns `a` and has no effect. -/
theorem until_of_eq {m : M α} {a : α} (h : m = pure a) (ha : P a) : m.Until A B P := by
  rw [h]; exact M.until_pure a ha

/-- A loop whose body keeps an invariant of the loop state. -/
theorem until_rustLoop {body : σ → M (σ ⊕ ρ)} {Q : ρ → Prop} (I : σ → Prop)
    (h : ∀ s, I s → (body s).Until A B (fun x => match x with
      | .inl s' => I s'
      | .inr r => Q r))
    {init : σ} (hi : I init) : (rustLoop body init).Until A B Q := by
  intro n
  have key : ∀ k s, I s → Prog.Until A B Q (rustLoop.go body n k s) := by
    intro k
    induction k with
    | zero => intro s _; exact .div
    | succ k ih =>
      intro s hs
      refine Prog.Until.bind (h s hs n) fun x hx => ?_
      cases x with
      | inl s' => exact ih s' hx
      | inr r => exact .ret r hx
  exact key n init hi

theorem until_ite (c : Prop) [Decidable c] {t e : M α} (ht : c → t.Until A B P)
    (he : ¬ c → e.Until A B P) : (if c then t else e).Until A B P := by
  split
  · exact ht ‹_›
  · exact he ‹_›

end results

/-! ## The sync state

A stored completion is awaited by `wait_for_pending`. It stays inside the footprint when it is
the completion of a started sync (`SyncRel` says so: `completionOf t`). Every operation of
`SyncState` returns `Clean`, `Dirty`, the state it got, or the completion of the sync it
started, so this premise is kept.
-/

/-- The sync state stores nothing but the completion of a started sync. -/
scoped macro "TkOk " st:term:max : term =>
  `(∀ c, $st = SyncState.Pending c → ∃ t, c = completionOf t)

section syncstate

variable {id : Nat} {B : Eff → Prop}

theorem within_completion (t : Nat) : ((completionOf t)._0.fut).Within (OwnBlob id) :=
  PagedFoot.within_ownBlob_of_io (PagedFoot.within_completion_io t)

theorem tkOk_clean : TkOk SyncState.Clean := fun _ h => nomatch h
theorem tkOk_dirty : TkOk SyncState.Dirty := fun _ h => nomatch h

/-- After a wait that returns `Ok`, no completion is stored. -/
scoped macro "OkClear " x:term:max : term =>
  `(∀ u c, ($x).1 = core.result.Result.Ok u → ($x).2 ≠ SyncState.Pending c)

/-- `wait_for_pending` awaits a stored completion of a started sync, and nothing else. A wait
that returns `Ok` leaves no completion stored. Premise `hl`: each cleanup of the lender stays
in the footprint on every state. -/
theorem until_waitPending_ok {st : SyncState} {lent : List (SyncState → M Unit)} (hst : TkOk st)
    (hl : ∀ e ∈ lent, ∀ x, (e x).Within (OwnBlob id)) :
    (waitPending st lent).Until (OwnBlob id) B (fun x => TkOk x.2 ∧ OkClear x) := by
  unfold waitPending
  refine M.until_onDrops_nil ?_
  cases st with
  | Clean => exact M.until_pure _ ⟨tkOk_clean, fun _ _ _ h => nomatch h⟩
  | Dirty => exact M.until_pure _ ⟨tkOk_dirty, fun _ _ _ h => nomatch h⟩
  | Pending c =>
    obtain ⟨t, rfl⟩ := hst c rfl
    refine (M.until_unwinding (M.forall_within_map hl _) (M.until_withDrops
      (M.forall_within_map hl _)
      (M.until_onDrops_nil (within_completion (id := id) t).until))).bind fun r _ => ?_
    cases r with
    | Ok _ => exact M.until_pure _ ⟨tkOk_clean, fun _ _ _ h => nomatch h⟩
    | Err _ => exact M.until_pure _ ⟨hst, fun _ _ h => nomatch h⟩

/-- `wait_for_pending` awaits a stored completion of a started sync, and nothing else.
Premise `hl`: each cleanup of the lender stays in the footprint on every state. -/
theorem until_waitPending {st : SyncState} {lent : List (SyncState → M Unit)} (hst : TkOk st)
    (hl : ∀ e ∈ lent, ∀ x, (e x).Within (OwnBlob id)) :
    (waitPending st lent).Until (OwnBlob id) B (fun x => TkOk x.2) :=
  (until_waitPending_ok hst hl).mono fun _ h => h.1

end syncstate

section stateops

variable {B : Eff → Prop}

/-- A stored completion of the sync with ticket `t` satisfies the premise. -/
theorem tkOk_pending (t : Nat) (c : Completion) (h : SyncState.Pending (completionOf t) =
    SyncState.Pending c) : ∃ t', c = completionOf t' := by
  injection h with h
  exact ⟨t, h.symm⟩

/-- `SyncState::write_at` on the model blob for any argument: the wait, the write of the bytes
the converted buffers show, and maybe one sync of the blob. Premises: the conversion of the
argument performs buffer effects only, and its drop on the error path of the wait stays in
the footprint, and so does each cleanup of the lender (`hl`). -/
theorem until_writeAt {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 IoBufs] {st : SyncState} {lent : List (SyncState → M Unit)}
    (hst : TkOk st) (b : Blob) (off : U64) (bufs : Impl1)
    (hinto : (core.convert.Into.into (T := IoBufs) bufs).Within Buf.BufEff)
    (hdb : (core.mem.drop_glue bufs).Within (OwnBlob b.id))
    (hl : ∀ e ∈ lent, ∀ x, (e x).Within (OwnBlob b.id))
    (o : commonware_runtime.WriteOptions) :
    (writeAt st b off bufs o lent).Until (OwnBlob b.id) B (fun x => TkOk x.2) := by
  have hcs : ∀ st', ∀ c ∈ (pure () :: lent.map fun e => e st'), c.Within (OwnBlob b.id) :=
    fun st' => M.forall_within_cons (M.within_pure _) (M.forall_within_map hl st')
  unfold writeAt
  refine M.until_onDrops (M.forall_within_cons hdb M.forall_within_nil) ?_
  refine (until_waitPending_ok hst (fun e he x => (List.mem_cons.mp he).elim
    (fun h => h ▸ hdb) (fun h => hl e h x))).bind fun x hx => ?_
  obtain ⟨r, st1⟩ := x
  have hu : ∀ st', ∀ c ∈ lent.map fun e => e st', c.Within (OwnBlob b.id) :=
    fun st' => M.forall_within_map hl st'
  cases r with
  | Err e => exact (M.until_unwinding (hu _) hdb.until).bind fun _ _ => M.until_pure _ hx.1
  | Ok u =>
    simp only [blob_write_at_world, pure_bind, blob_sync, M.unwinding_pure]
    refine (M.until_unwinding (hu _) (PagedFoot.within_ownBlob_of_buf hinto).until).bind
      fun io _ => ?_
    have hw : ∀ o', (writeAtFut b off io o').Within (OwnBlob b.id) :=
      fun o' => PagedFoot.within_writeAtFut off io (PagedFoot.within_into_self io) o'
    cases syncBit o
    · simp only [Bool.false_eq_true, ite_false]
      refine (M.until_unwinding (hu _) (M.until_withDrops (hcs _) (hw o).until)).bind
        fun r _ => ?_
      cases r
      · exact M.until_pure _ tkOk_dirty
      · exact M.until_pure _ hx.1
    · simp only [ite_true]
      cases st1 with
      | Clean =>
        exact (M.until_unwinding (hu _) (M.until_withDrops (hcs _) (hw o).until)).bind
          fun _ _ => M.until_pure _ tkOk_clean
      | Pending c => exact (hx.2 u c rfl rfl).elim
      | Dirty =>
        refine (M.until_unwinding (hu _) (M.until_withDrops (hcs _) (hw _).until)).bind
          fun r _ => ?_
        cases r
        · refine (M.until_unwinding (hu _)
            (M.until_withDrops (hcs _) PagedFoot.within_syncFut.until)).bind fun r2 _ => ?_
          cases r2
          · exact M.until_pure _ tkOk_clean
          · exact M.until_pure _ tkOk_dirty
        · exact M.until_pure _ tkOk_dirty

/-- `SyncState::sync` on the model blob: the wait and maybe one sync of the blob. Premise
`hl`: each cleanup of the lender stays in the footprint on every state. -/
theorem until_syncSt {st : SyncState} {lent : List (SyncState → M Unit)} (hst : TkOk st)
    (b : Blob) (hl : ∀ e ∈ lent, ∀ x, (e x).Within (OwnBlob b.id)) :
    (syncSt st b lent).Until (OwnBlob b.id) B (fun x => TkOk x.2) := by
  unfold syncSt
  refine M.until_onDrops_nil ?_
  refine (until_waitPending hst hl).bind fun x hx => ?_
  obtain ⟨r, st1⟩ := x
  cases r with
  | Err e => exact M.until_pure _ hx
  | Ok _ =>
    simp only [blob_sync, M.unwinding_pure, pure_bind]
    refine until_ite _ (fun _ => M.until_pure _ hx) (fun _ => ?_)
    refine (M.until_unwinding (M.forall_within_map hl _) (M.until_withDrops
      (M.forall_within_map hl _) PagedFoot.within_syncFut.until)).bind fun r _ => ?_
    cases r
    · exact M.until_pure _ tkOk_clean
    · exact M.until_pure _ hx

/-- `SyncState::resize` on the model blob: the wait and one resize of the blob. Premise `hl`:
each cleanup of the lender stays in the footprint on every state. -/
theorem until_resizeSt {st : SyncState} {lent : List (SyncState → M Unit)} (hst : TkOk st)
    (b : Blob) (len : U64) (hl : ∀ e ∈ lent, ∀ x, (e x).Within (OwnBlob b.id)) :
    (resizeSt st b len lent).Until (OwnBlob b.id) B (fun x => TkOk x.2) := by
  unfold resizeSt
  refine M.until_onDrops_nil ?_
  refine (until_waitPending hst hl).bind fun x hx => ?_
  obtain ⟨r, st1⟩ := x
  cases r with
  | Err e => exact M.until_pure _ hx
  | Ok _ =>
    simp only [blob_resize, M.unwinding_pure, pure_bind]
    refine (M.until_unwinding (M.forall_within_map hl _) (M.until_withDrops
      (M.forall_within_map hl _) (PagedFoot.within_resizeFut len).until)).bind fun r _ => ?_
    cases r
    · exact M.until_pure _ tkOk_dirty
    · exact M.until_pure _ hx

/-- `SyncState::start_sync` on the model blob: at most one sync issued on the blob. The
state it stores is the completion of that sync. Premise `hl`: each cleanup of the lender
stays in the footprint on every state. -/
theorem until_startSyncSt {st : SyncState} {lent : List (SyncState → M Unit)} (hst : TkOk st)
    (b : Blob) (hl : ∀ e ∈ lent, ∀ x, (e x).Within (OwnBlob b.id)) :
    (startSyncSt st b lent).Until (OwnBlob b.id) B (fun x => TkOk x.2) := by
  unfold startSyncSt
  refine M.until_onDrops_nil ?_
  cases st with
  | Clean => exact M.until_pure _ tkOk_clean
  | Pending c => exact M.until_pure _ hst
  | Dirty =>
    simp only [blob_start_sync, M.unwinding_pure, pure_bind, startSyncFut_eq, bind_assoc]
    refine (M.until_unwinding (M.forall_within_map hl _) (M.until_withDrops
      (M.forall_within_map hl _)
      (P := fun h => TkOk (SyncState.Pending (completionOfHandle h)))
      ((M.within_issue (A := OwnBlob b.id) (r := .sync b.id) rfl).until.bind fun t _ =>
        M.until_pure _ (tkOk_pending t)))).bind fun h hP => M.until_pure _ hP

end stateops

/-! ## Drops -/

/-- A writer result keeps the blob and a sync state that awaits only tickets. -/
scoped macro "WRet " s:term:max : term =>
  `(fun r => ∀ s', r = core.result.Result.Ok s' →
    s'.blob = ($s).blob ∧ TkOk s'.sync_state)

section drops

variable {α : Type} {id : Nat} {A B : Eff → Prop} {P : α → Prop}

/-- A computation on blob `b` is a computation on any name of its id. -/
theorem until_id {b : Blob} (h : b.id = id) {m : M α} (hm : m.Until (OwnBlob b.id) B P) :
    m.Until (OwnBlob id) B P := h ▸ hm

/-- `Blob.close` closes its own blob: one request, which takes effect at once. -/
theorem within_close (b : Blob) : (Blob.close b).Within (OwnBlob b.id) :=
  (M.within_issue (A := OwnBlob b.id) (r := .close b.id) rfl).bind fun _ => M.within_pure ()

/-- The real destructor of the blob handle (`Glue/Destructors.lean`) stays on its blob. -/
theorem within_drop_close (b : Blob) :
    (@core.mem.drop_glue Blob ⟨Blob.close⟩ b).Within (OwnBlob b.id) :=
  within_close b

/-- Dropping a buffer list performs buffer effects only (`Buf.drop_bufs_within`). -/
theorem within_drop_bufs [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (x : IoBufs) : (core.mem.drop_glue x).Within (OwnBlob id) :=
  PagedFoot.within_ownBlob_of_buf (Buf.drop_bufs_within x)

/-- Dropping a cache reference has no effect. -/
theorem within_drop_cache (x : cache.CacheRef) : (core.mem.drop_glue x).Within A :=
  M.within_pure ()

/-- Dropping a writer releases one reference of the counted `Arc` of its blob handle, and
the release of the last runs the destructor of the blob handle. Then the tip buffer is dropped,
which works on buffer memory only. The cache reference drops nothing. Premise: the destructor of
the blob handle stays on that blob (`within_drop_close` for the real one). -/
theorem within_drop_writer [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [core.marker.Destruct Blob] {Phase : Type}
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (x : Writer Blob Phase) : (core.mem.drop_glue x).Within (OwnBlob x.blob.val.id) := by
  rw [PagedInv.drop_writer_eq]
  refine M.within_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · rw [Std.Arc.drop_glue_eq]
    exact Std.Arc.within_drop x.blob (fun _ => trivial) (hdrop x.blob.val)
  · exact (PagedTip.Laws.within_drop _).mono fun _ h => PagedFoot.ownBlob_of_bufEff h

/-- A writer drop on an error path, with any claim on the error result. -/
theorem until_drop_err [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [core.marker.Destruct Blob] {Phase β : Type}
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (x : Writer Blob Phase) (hid : x.blob.val.id = id) (v : β) {Q : β → Prop} (hv : Q v) :
    (do core.mem.drop_glue x; pure v : M β).Until (OwnBlob id) B Q :=
  (hid ▸ within_drop_writer hdrop x).until.bind fun _ _ => M.until_pure v hv

end drops

/-! ## wait_for_sync (flush, sync and start_sync: PagedWriterFootOpsFlush) -/

section writer

variable [core.marker.Destruct Blob] {Phase : Type} {id : Nat} {B : Eff → Prop}

/-- The generated `Writer::wait_for_sync`: the await of a stored completion, nothing else.
An error drops the writer. Premises: `hdrop`, `hst`. -/
theorem until_wait_for_sync [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (s : Writer Blob Phase) (hst : TkOk s.sync_state) :
    (Writer.wait_for_sync.closure_0 s).Until (OwnBlob s.blob.val.id) B (WRet s) := by
  rw [wait_for_sync_writer_eq]
  unfold waitSyncW
  have hw := within_drop_writer hdrop s
  refine M.until_onDrop hw ((until_waitPending hst fun e he x => by
    rw [List.mem_singleton] at he
    subst he
    exact within_drop_writer hdrop { s with sync_state := x }).bind fun x hx => ?_)
  obtain ⟨r, st1⟩ := x
  cases r with
  | Err e => exact until_drop_err hdrop { s with sync_state := st1 } rfl _ fun _ h => nomatch h
  | Ok _ => exact M.until_pure _ fun s' h => by cases h; exact ⟨rfl, hx⟩

end writer

end Commonware.Proofs.PagedFootOps
