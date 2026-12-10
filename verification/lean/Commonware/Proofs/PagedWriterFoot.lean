import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.PagedWriterSyncRules
import Commonware.Std.BufferLawsAlways

/-!
# The footprint of work on one blob

`OwnBlob id` is the set of effects of a computation that works on blob `id` and on buffer
memory: requests on that blob, waits, polls, oracle draws and cell operations. It contains no
request on another blob or on a name. Buffer code reads and writes the cells of its handles
and creates cells, so a step of the writer that holds buffers is within `OwnBlob` and not
within `BlobIo`.

`BlobIo id` is `OwnBlob id` without cell operations: the steps that hold no buffer (a wait,
a resize, a sync, a close, the write of bytes the step already has). A computation within it
leaves the cells as they are (`wp_cells`), so a fact about a lock, an atomic or the bytes of
a buffer survives it.

```text
 effect                                   OwnBlob id               BlobIo id
 issue read / write / resize / sync /     when the request         when the request
       close                              names blob id            names blob id
 issue open / remove / scan               no                       no
 wait, poll, draw, emit                   yes                      yes
 cell operation                           yes                      no
 weak access, fork, join                  no                       no
```

Neither footprint has a weak effect, so a computation within either keeps the weak memory
and the views (`World.stable_sameWeak`): a weak counter survives it.

Which cells a run changes depends on the world: a cell that `new` creates gets an index the
code learns from the answer, so a footprint over effects cannot name the cells of other
handles. That fact is part of the `wp` rules instead. A buffer law hands over
`Keeps (foot w hs) w w'` for the handles `hs` the call does not take, and a step within
`BlobIo` keeps every cell (`wp_bufs_io`):

```text
 step                          footprint     the handles hs the step does not take
 blob request, wait, poll      BlobIo id     wp_bufs_io: Bufs w' hs, Keeps (foot w hs) w w'
 buffer call                   OwnBlob id    its law: Bufs w' hs, Keeps (foot w hs) w w'
 SyncState::write_at           OwnBlob id    PagedSync.Laws.wp_writeAt
```
-/

namespace Commonware.Proofs.PagedFoot

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.PagedSync

/-- The effects of work on blob `id` and on buffer memory. -/
def OwnBlob (id : Nat) : Eff → Prop
  | .issue (.read i _ _) => i = id
  | .issue (.write i _ _ _) => i = id
  | .issue (.resize i _) => i = id
  | .issue (.sync i) => i = id
  | .issue (.close i) => i = id
  | .issue _ => False
  | .weak _ _ => False
  | _ => True

/-- The effects of a computation that only reads blob `id`: `OwnBlob id` without writes,
resizes, syncs and closes. A crash at any of them leaves nothing new on the disk. -/
def ReadOwn (id : Nat) : Eff → Prop
  | .issue (.read i _ _) => i = id
  | .issue _ => False
  | .weak _ _ => False
  | _ => True

/-- The effects of work on blob `id` that holds no buffer: `OwnBlob id` without cell
operations. -/
def BlobIo (id : Nat) : Eff → Prop
  | .issue r => OwnBlob id (.issue r)
  | .cell _ => False
  | .weak _ _ => False
  | _ => True

theorem noWeak_of_ownBlob {id : Nat} {e : Eff} (h : OwnBlob id e) : ¬ e.IsWeak := by
  cases e with
  | weak _ _ => exact h.elim
  | _ => exact fun h' => h'

theorem noWeak_of_readOwn {id : Nat} {e : Eff} (h : ReadOwn id e) : ¬ e.IsWeak := by
  cases e with
  | weak _ _ => exact h.elim
  | _ => exact fun h' => h'

theorem noWeak_of_blobIo {id : Nat} {e : Eff} (h : BlobIo id e) : ¬ e.IsWeak := by
  cases e with
  | weak _ _ => exact h.elim
  | _ => exact fun h' => h'

theorem ownBlob_of_blobIo {id : Nat} {e : Eff} (h : BlobIo id e) : OwnBlob id e := by
  cases e with
  | issue r => exact h
  | cell c => exact h.elim
  | _ => trivial

/-- Every effect of buffer code is in the footprint of every blob. -/
theorem ownBlob_of_bufEff {id : Nat} {e : Eff} (h : Buf.BufEff e) : OwnBlob id e := by
  cases e with
  | issue r => exact h.elim
  | _ => trivial

theorem within_ownBlob_of_io {α : Type} {id : Nat} {m : M α} (h : m.Within (BlobIo id)) :
    m.Within (OwnBlob id) :=
  h.mono fun _ he => ownBlob_of_blobIo he

/-- Buffer code is within the footprint of every blob. -/
theorem within_ownBlob_of_buf {α : Type} {id : Nat} {m : M α} (h : m.Within Buf.BufEff) :
    m.Within (OwnBlob id) :=
  h.mono fun _ he => ownBlob_of_bufEff he

theorem ownBlob_of_readOwn {id : Nat} {e : Eff} (h : ReadOwn id e) : OwnBlob id e := by
  cases e with
  | issue r => cases r <;> first | exact h | exact h.elim
  | _ => trivial

/-- Every effect of buffer code is in the read footprint of every blob. -/
theorem readOwn_of_bufEff {id : Nat} {e : Eff} (h : Buf.BufEff e) : ReadOwn id e := by
  cases e with
  | issue r => exact h.elim
  | _ => trivial

open Lean Elab Tactic in
/-- Fails while the goal has a metavariable, so that `bufeff` never picks the footprint. -/
elab "bufeff_known" : tactic => do
  let t ← instantiateMVars (← getMainTarget)
  if t.hasExprMVar then throwError "bufeff: the footprint is not known"

/-- One way to close `∀ e, Buf.BufEff e → A e`. Extended by `macro_rules` for the footprints
of later files. -/
syntax "bufeff_leaf" : tactic

macro_rules | `(tactic| bufeff_leaf) => `(tactic| with_reducible exact fun _ h => h)
macro_rules | `(tactic| bufeff_leaf) => `(tactic|
  with_reducible exact fun _ h => Commonware.Proofs.PagedFoot.readOwn_of_bufEff h)
macro_rules | `(tactic| bufeff_leaf) => `(tactic|
  with_reducible exact fun _ h => Commonware.Proofs.PagedFoot.ownBlob_of_bufEff h)
macro_rules | `(tactic| bufeff_leaf) => `(tactic| with_reducible assumption)

/-- Closes `∀ e, Buf.BufEff e → A e` from a hypothesis, or for `A` a footprint that holds
every buffer effect. A footprint lemma of a buffer call takes it as an automatic argument. -/
macro "bufeff" : tactic => `(tactic| (bufeff_known; bufeff_leaf))

/-- Every effect of a footprint without cell operations keeps the cells. -/
theorem stable_cells {A : Eff → Prop} (hA : ∀ c, ¬ A (.cell c)) (cs : List CellSlot) :
    World.Stable A (fun w => w.cells = cs) :=
  ⟨fun e he w r w' hw hx => by
      rw [World.exec_cells (fun c hc => hA c (hc ▸ he)) hx]; exact hw,
    fun e _ w w' hw hx => by rw [World.exec_crash_cells hx]; exact hw⟩

/--
A computation on one blob that holds no buffer leaves the cells as they are: to prove a
postcondition it is enough to prove it for worlds with the cells of the start, at a return
and at a crash.
-/
theorem wp_cells {α : Type} {id : Nat} {m : M α} (hm : m.Within (BlobIo id)) {Q : Post α}
    {w : World}
    (h : wp m { ok := fun a w' => w'.cells = w.cells → Q.ok a w', panic := Q.panic,
                crash := fun w' => w'.cells = w.cells → Q.crash w', div := Q.div } w) :
    wp m Q w :=
  wp_mono (wp_and_within (stable_cells (fun _ h => h) w.cells) hm rfl h)
    (fun _ _ h' => h'.1 h'.2) (fun h' => h') (fun _ h' => h'.1 h'.2) (fun h' => h')

/--
A computation on one blob that holds no buffer keeps every handle valid and its cells, at a
return and at a crash. Premise: the handles `hs` are valid at the start.
-/
theorem wp_bufs_io {α : Type} {id : Nat} {m : M α} (hm : m.Within (BlobIo id)) {Q : Post α}
    {w : World} {hs : List Buf.Handle} (hb : Buf.Bufs w hs)
    (h : wp m { ok := fun a w' => Buf.Bufs w' hs → Buf.Keeps (Buf.foot w hs) w w' → Q.ok a w',
                panic := Q.panic,
                crash := fun w' => Buf.Bufs w' hs → Buf.Keeps (Buf.foot w hs) w w' → Q.crash w',
                div := Q.div } w) :
    wp m Q w :=
  wp_cells hm (wp_mono h
    (fun a w' hq hc => hq (Buf.frame hb (Buf.keeps_of_cells hc)).1 (Buf.keeps_of_cells hc))
    (fun h => h) (fun w' hq hc => hq (Buf.frame hb (Buf.keeps_of_cells hc)).1
      (Buf.keeps_of_cells hc)) (fun h => h))

/-! ## A cell step changes nothing a storage predicate sees -/

theorem held_setCell {id : Nat} {f : File} {nm : BlobName} {w : World} (h : Held id f nm w)
    (i : Nat) (c : CellSlot) : Held id f nm (w.setCell i c) :=
  ⟨⟨h.fresh.done, h.fresh.pending⟩, h.wf, h.plain⟩

theorem syncRel_setCell {id : Nat} {f : File} {w : World} {st : SyncState}
    (h : SyncRel id f w st) (i : Nat) (c : CellSlot) : SyncRel id f (w.setCell i c) st := by
  cases h with
  | clean hi hp => exact .clean hi hp
  | dirty hi => exact .dirty hi
  | busy t hb hn => exact .busy t hb hn
  | done t r hi hr hne hlog => exact .done t r hi hr hne hlog

/-- After a cell is set it holds the value that was stored. -/
theorem holds_setCell {T : Type} [Cell T] {w : World} {i : Nat} {x y : T} {l : LockState}
    (h : w.Holds i x l) : (w.setCell i ⟨Cell.enc y, l⟩).Holds i y l := by
  show (w.cells.set i _)[i]? = some _
  rw [List.getElem?_set_self]
  exact (List.getElem?_eq_some_iff.mp h).1

/-- A world with the cells of another holds the same cell values. -/
theorem holds_of_cells {T : Type} [Cell T] {w w' : World} {i : Nat} {x : T} {l : LockState}
    (hc : w'.cells = w.cells) (h : w.Holds i x l) : w'.Holds i x l := by
  show w'.cells[i]? = _
  rw [hc]; exact h

/-! ## The blob operations of the model -/

/-! ## The wait for a started sync -/

/-- A sync state related to the world stores nothing but the completion of a started sync. -/
theorem tkOk_of_rel {id : Nat} {f : File} {w : World} {s : SyncState} (h : SyncRel id f w s) :
    ∀ c, s = SyncState.Pending c → ∃ t, c = completionOf t := by
  intro c hc
  cases h with
  | clean _ _ => cases hc
  | dirty _ => cases hc
  | busy t _ _ => exact ⟨t, by injection hc with hc; exact hc.symm⟩
  | done t _ _ _ _ _ => exact ⟨t, by injection hc with hc; exact hc.symm⟩

/-- A stored completion of a started sync only waits for its ticket. -/
theorem within_completion_io {id : Nat} (t : Nat) :
    ((completionOf t)._0.fut).Within (BlobIo id) := by
  show (commonware_runtime.utils.handle.Handle.await (syncHandle t)).Within _
  rw [handle_await_sync]
  exact (within_awaitUnit trivial).bind fun _ => M.within_pure _

/-- `wait_for_pending` holds no buffer: it keeps every cell. -/
theorem within_waitPending_io {id : Nat} {st : SyncState}
    (hst : ∀ c, st = SyncState.Pending c → ∃ t, c = completionOf t) :
    (waitPending st).Within (BlobIo id) := by
  unfold waitPending
  refine M.within_onDrops_nil ?_
  cases st with
  | Clean => exact M.within_pure _
  | Dirty => exact M.within_pure _
  | Pending c =>
    obtain ⟨t, rfl⟩ := hst c rfl
    simp only [List.map_nil, M.unwinding_nil]
    refine (M.within_onDrops_nil (within_completion_io (id := id) t)).bind fun r => ?_
    cases r <;> exact M.within_pure _

/-- `wait_for_pending` with the cleanups `lent` of a lender: within every footprint that
holds the waits of blob `id` (`hA`) and each cleanup on every state (`hl`). -/
theorem within_waitPending_lent {A : Eff → Prop} {id : Nat} {st : SyncState}
    {lent : List (SyncState → M Unit)} (hA : ∀ e, BlobIo id e → A e)
    (hst : ∀ c, st = SyncState.Pending c → ∃ t, c = completionOf t)
    (hl : ∀ e ∈ lent, ∀ x, (e x).Within A) : (waitPending st lent).Within A := by
  unfold waitPending
  refine M.within_onDrops_nil ?_
  cases st with
  | Clean => exact M.within_pure _
  | Dirty => exact M.within_pure _
  | Pending c =>
    obtain ⟨t, rfl⟩ := hst c rfl
    refine (M.within_unwinding (M.forall_within_map hl _) (M.within_withDrops
      (M.forall_within_map hl _)
      ((M.within_onDrops_nil (within_completion_io (id := id) t)).mono hA))).bind fun r => ?_
    cases r <;> exact M.within_pure _

variable {b : Blob}

theorem within_writeFut_io (offset : U64) (bytes : Array U8) (sync : Bool) :
    (writeFut b offset bytes sync).Within (BlobIo b.id) :=
  (within_write_at (A := BlobIo b.id) b _ _ _ rfl fun _ => trivial).bind fun _ => M.within_pure _

theorem within_writeFut (offset : U64) (bytes : Array U8) (sync : Bool) :
    (writeFut b offset bytes sync).Within (OwnBlob b.id) :=
  within_ownBlob_of_io (within_writeFut_io offset bytes sync)

theorem within_resizeFut_io (len : U64) : (resizeFut b len).Within (BlobIo b.id) :=
  (within_resize (A := BlobIo b.id) b _ rfl fun _ => trivial).bind fun _ => M.within_pure _

theorem within_resizeFut (len : U64) : (resizeFut b len).Within (OwnBlob b.id) :=
  within_ownBlob_of_io (within_resizeFut_io len)

theorem within_syncFut_io : (syncFut b).Within (BlobIo b.id) :=
  (within_sync (A := BlobIo b.id) b rfl fun _ => trivial).bind fun _ => M.within_pure _

theorem within_syncFut : (syncFut b).Within (OwnBlob b.id) :=
  within_ownBlob_of_io within_syncFut_io

/-- `Blob::resize` on the model blob, called and awaited. -/
theorem within_blob_resize (len : U64) :
    (do let fut ← commonware_runtime.Blob.resize b len; Future.await fut).Within
      (BlobIo b.id) := by
  rw [blob_resize, pure_bind]; exact within_resizeFut_io len

/-- `Blob::sync` on the model blob, called and awaited. -/
theorem within_blob_sync :
    (do let fut ← commonware_runtime.Blob.sync b; Future.await fut).Within (BlobIo b.id) := by
  rw [blob_sync, pure_bind]; exact within_syncFut_io

/-- `SyncState::sync` on the model blob holds no buffer: the wait and maybe one sync. -/
theorem within_syncSt_io {st : SyncState}
    (hst : ∀ c, st = SyncState.Pending c → ∃ t, c = completionOf t) :
    (syncSt st b).Within (BlobIo b.id) := by
  unfold syncSt
  refine M.within_onDrops_nil ((within_waitPending_io hst).bind fun x => ?_)
  obtain ⟨r, st1⟩ := x
  cases r with
  | Err e => exact M.within_pure _
  | Ok _ =>
    simp only [blob_sync, pure_bind, List.map_nil, M.withDrops_nil, M.unwinding_nil]
    split
    · exact M.within_pure _
    · exact within_syncFut_io.bind fun r => by cases r <;> exact M.within_pure _

/-- `SyncState::resize` on the model blob holds no buffer: the wait and one resize. -/
theorem within_resizeSt_io {st : SyncState}
    (hst : ∀ c, st = SyncState.Pending c → ∃ t, c = completionOf t) (len : U64) :
    (resizeSt st b len).Within (BlobIo b.id) := by
  unfold resizeSt
  refine M.within_onDrops_nil ((within_waitPending_io hst).bind fun x => ?_)
  obtain ⟨r, st1⟩ := x
  cases r with
  | Err e => exact M.within_pure _
  | Ok _ =>
    simp only [blob_resize, pure_bind, List.map_nil, M.withDrops_nil, M.unwinding_nil]
    exact (within_resizeFut_io len).bind fun r => by cases r <;> exact M.within_pure _

/-- `SyncState::start_sync` on the model blob holds no buffer: at most one sync issued. -/
theorem within_startSyncSt_io (st : SyncState) : (startSyncSt st b).Within (BlobIo b.id) := by
  unfold startSyncSt
  refine M.within_onDrops_nil ?_
  cases st with
  | Clean => exact M.within_pure _
  | Pending c => exact M.within_pure _
  | Dirty =>
    simp only [blob_start_sync, pure_bind, startSyncFut_eq, bind_assoc, List.map_nil,
      M.withDrops_nil, M.unwinding_nil]
    exact (M.within_issue (A := BlobIo b.id) (r := .sync b.id) rfl).bind fun _ =>
      M.within_pure _

/-! ## Storage calls through buffer memory

A write reads the bytes it sends from the buffers it is given (`Buf.ioBytes`), and a read
hands back a new buffer (`Buf.readOut`). Both are buffer code, within buffer effects by the
laws `Buf.ioBytes_within` and `Buf.readOut_within`.
-/

/-- The conversion of buffers into themselves (`From<T> for T` of `core`) has no effect. -/
theorem within_into_self {A : Eff → Prop} (x : IoBufs) :
    (core.convert.Into.into (T := IoBufs) x).Within A := by
  show (pure x : M IoBufs).Within A
  exact M.within_pure _

/-- The conversion of a `Vec<u8>` into buffers (`From<Vec<u8>> for IoBufs`) performs buffer
effects only. -/
theorem within_into_vec [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (v : alloc.vec.Vec U8 alloc.alloc.Global) :
    (core.convert.Into.into (T := IoBufs) v).Within Buf.BufEff :=
  Buf.bufs_from_vec_within v

/-- The future of `Blob::write_at` on the model blob. Premise: the conversion of the
argument performs buffer effects only. -/
theorem within_writeAtFut {Impl1 : Type} [core.convert.Into Impl1 IoBufs]
    (offset : U64) (bufs : Impl1)
    (hinto : (core.convert.Into.into (T := IoBufs) bufs).Within Buf.BufEff)
    (o : commonware_runtime.WriteOptions) :
    (writeAtFut b offset bufs o).Within (OwnBlob b.id) := by
  unfold writeAtFut
  exact (within_ownBlob_of_buf hinto).bind fun io =>
    (within_ownBlob_of_buf (Buf.ioBytes_within io)).bind fun _ => within_writeFut _ _ _

/-- `Blob::write_at` on the model blob, called and awaited. Premises: as
`within_writeAtFut`. -/
theorem within_blob_write {Impl1 : Type} [core.convert.Into Impl1 IoBufs]
    (offset : U64) (bufs : Impl1)
    (hinto : (core.convert.Into.into (T := IoBufs) bufs).Within Buf.BufEff)
    (o : commonware_runtime.WriteOptions) :
    (do let fut ← commonware_runtime.Blob.write_at b offset bufs o; Future.await fut).Within
      (OwnBlob b.id) := by
  rw [blob_write_at_world, pure_bind]
  exact within_writeAtFut offset bufs hinto o

/-- The reply of a read as extracted code receives it. -/
theorem within_readRes {A : Eff → Prop} (hA : ∀ e, Buf.BufEff e → A e)
    (r : Res Bytes) : (readRes r).Within A := by
  cases r with
  | Ok bytes => exact ((Buf.readOut_within _ _).mono hA).bind fun _ => M.within_pure _
  | Err e => exact M.within_pure _

/-- The future of `Blob::read_at` on the model blob. -/
theorem within_readAtFut (offset : U64) (len : Usize) :
    (readAtFut b offset len).Within (OwnBlob b.id) :=
  (within_read_at (A := OwnBlob b.id) b _ _ rfl fun _ => trivial).bind fun r =>
    within_readRes (fun _ => ownBlob_of_bufEff) r

/-- The future of `Blob::read_at` on the model blob only reads it. -/
theorem within_readAtFut_ro (offset : U64) (len : Usize) :
    (readAtFut b offset len).Within (ReadOwn b.id) :=
  (within_read_at (A := ReadOwn b.id) b _ _ rfl fun _ => trivial).bind fun r =>
    within_readRes (fun e he => by cases e with | issue r => exact he.elim | _ => trivial) r

end Commonware.Proofs.PagedFoot
