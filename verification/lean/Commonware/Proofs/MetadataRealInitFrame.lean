import Commonware.Proofs.MetadataRealStore
import Commonware.Proofs.FixedJournalLawsWriterBacked
import Commonware.Proofs.Glue.JournalEnv
import Commonware.Runtime.VisitedWithin

/-!
# The frame of `init`: what it leaves alone

`Metadata::init` (metadata/storage.rs 638) opens the two blobs of its own partition, reads
them, may reset one of them and closes them on an error. It issues no other request. Its cell
operations are buffer calls on the buffers it reads into and the empty buffers of a reset,
which are new memory. So every other partition keeps its objects and its listing, nothing is
in flight inside its fence, and every cell of the world before keeps its value, in every world
the run passes through.

```text
 InitFramed part w0 w    for every q != part: Framed q (objects of q in w0) w0.disk w
                         every cell of w0 holds in w what it held
 initFoot part w0        the requests that keep it: none inside any such fence
 buffer calls            keep it when their cells are new since w0: the walk of init tracks
                         that its buffers reach only such cells (InitBufs, FootFrom)
```

`init_frame` is the walk of `init` (`init_v`) with `V := InitFramed`. `initFrame_store` is
the frame the journal proofs ask for (`InitFrame` of FixedJournalR3PubInit.lean): no backing
of the journal blobs is lost, every other partition is framed, every cell is kept. It needs
the blob partition to differ from the partition of the store.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)
open Commonware.Proofs.FixedJournal.LawsW (Geom Backed)
open Commonware.Proofs.Journal (BackedKept Post.and)

/-- The frame of `init` on the store in partition `part` from world `w0`, in world `w`: the
other partitions, the cells, the weak memory and the views. -/
def InitFramed (part : String) (w0 w : World) : Prop :=
  (∀ q, q ≠ part → Framed q (w0.disk.partIdx q) w0.disk w) ∧
    (∀ (i : Nat) (x : CellSlot), w0.cells[i]? = some x → w.cells[i]? = some x) ∧
    w.weak = w0.weak ∧ w.views = w0.views

/-- The request effects that keep `InitFramed`: no request inside the fence of another
partition, no cell operation, no weak effect. -/
def initFoot (part : String) (w0 : World) (e : Eff) : Prop :=
  (∀ q, q ≠ part → Outside q (w0.disk.partIdx q) e) ∧ (∀ c, e ≠ .cell c) ∧ ¬ e.IsWeak

variable {part : String} {w0 w : World}

/-- Every effect of the footprint keeps the frame, when it returns and when the process dies. -/
theorem initFramed_stable (part : String) (w0 : World) :
    World.Stable (initFoot part w0) (InitFramed part w0) where
  next e he w r w' hw hx :=
    ⟨fun q hq => (framed_stable q _ w0.disk).next e (he.1 q hq) w r w' (hw.1 q hq) hx,
      fun i x hi => by rw [World.exec_cells he.2.1 hx]; exact hw.2.1 i x hi,
      (World.exec_sameWeak he.2.2 hx).1.trans hw.2.2.1,
      (World.exec_sameWeak he.2.2 hx).2.trans hw.2.2.2⟩
  crash e he w w' hw hx :=
    ⟨fun q hq => (framed_stable q _ w0.disk).crash e (he.1 q hq) w w' (hw.1 q hq) hx,
      fun i x hi => by rw [World.exec_crash_cells hx]; exact hw.2.1 i x hi,
      (World.exec_crash_sameWeak hx).1.trans hw.2.2.1,
      (World.exec_crash_sameWeak hx).2.trans hw.2.2.2⟩

/-- A wait is in the footprint. -/
theorem initFoot_wait (t : Nat) : initFoot part w0 (.wait t) :=
  ⟨fun _ _ => trivial, fun _ h => (nomatch h), fun h => h⟩

/-- A handle whose object is named in `part` is behind no fence of another partition. -/
theorem InitFramed.not_fenced {b : Blob} (h : InitFramed part w0 w)
    (ho : OwnIdx part w.disk b.id) : ∀ q, q ≠ part → ¬ w0.disk.partIdx q b.id := by
  intro q hq hx
  obtain ⟨f, hf, hall⟩ := (h.1 q hq).fenced.guards b.id hx
  obtain ⟨g, n, hg, hn, hp⟩ := ho
  rw [hf] at hg
  cases hg
  exact hq (hall part (.inl ⟨n, hn, hp⟩)).symm

/-- A blob request on such a handle is in the footprint. -/
theorem initFoot_blob {b : Blob} (h : InitFramed part w0 w) (ho : OwnIdx part w.disk b.id)
    {r : Request} (hr : r.blob? = some b.id) : initFoot part w0 (.issue r) := by
  refine ⟨fun q hq => ?_, fun _ h => (nomatch h), fun h => h⟩
  have hn := h.not_fenced ho q hq
  cases r <;> simp_all [Request.blob?, Outside, Request.Outside]

/-- The open of a blob of `part` is in the footprint. -/
theorem within_open_part (s : Storage) (name : Bytes) :
    (s.open part name).Within (initFoot part w0) := by
  have hi : initFoot part w0 (.issue (.open part name 0 0)) :=
    ⟨fun q hq => fun h => hq h.symm, fun _ h => (nomatch h), fun h => h⟩
  refine (M.within_ite _ M.within_panic
    ((M.within_issue hi).bind fun _ => within_awaitOpened (initFoot_wait _))).bind fun r => ?_
  cases r with
  | Ok x => exact M.within_pure _
  | Err e => exact M.within_pure _

/-- `InitFramed` meets `InitSteps`: every request of `init` is in the footprint. -/
theorem InitSteps.framed (part : String) (w0 : World) : InitSteps (InitFramed part w0) part w0 where
  open_ s i w _ _ _ hv := M.Within.always (initFramed_stable part w0) (within_open_part s _) hv
  read b off len w _ ho hv := M.Within.always (initFramed_stable part w0)
    (within_read_at b off len (initFoot_blob hv ho rfl) fun _ => initFoot_wait _) hv
  close b w _ ho hv := M.Within.always (initFramed_stable part w0)
    ((M.within_issue (initFoot_blob hv ho rfl)).bind fun _ => M.within_pure ()) hv
  sync b w _ ho _ hv := M.Within.always (initFramed_stable part w0)
    (within_sync b (initFoot_blob hv ho rfl) fun _ => initFoot_wait _) hv
  reset _ _ b _ _ _ w _ _ hi _ _ _ _ _ hv := M.Within.always (initFramed_stable part w0)
    (within_resize b 0 (initFoot_blob hv hi.own rfl) fun _ => initFoot_wait _) hv
  fresh fp w w' hfp hs hv := ⟨fun q hq => Framed.congr hs.1 hs.2.1 (hv.1 q hq),
    fun i x hi => hs.slot (fun hm => by
      have h1 := hfp i hm
      have h2 : i < w0.cells.length := by
        rcases Nat.lt_or_ge i w0.cells.length with h | h
        · exact h
        · rw [List.getElem?_eq_none h] at hi; exact nomatch hi
      omega) (hv.2.1 i x hi), hs.2.2.2.2.2.2.1.trans hv.2.2.1, hs.2.2.2.2.2.2.2.1.trans hv.2.2.2⟩

/-- A world at rest with a disk of reachable shape is framed by itself. -/
theorem InitFramed.start (ho : Openable part w) : InitFramed part w w :=
  ⟨fun q _ => Framed.of_idle (Disk.fenced_partIdx ho.wf.links q) ho.idle, fun _ _ h => h, rfl,
    rfl⟩

/--
`Metadata::init` leaves every other partition, every cell, the weak memory and the views
alone, in every world it passes through.

Premises: `Openable`: nothing pending, a well formed disk, each copy shorter than 2^64
bytes, no copy of version `u64::MAX`.

* Ok `s`, Err: the post of `init_safe` (`initPostSafe`).
* panic: none.
* crash: wherever the run is, also when it never returns: for every partition `q` other than
  `cfg.partition` the objects of `q` in the world before fence it, the objects behind that
  fence and the listing of `q` are those of the disk before, and nothing in flight is inside
  the fence (`Framed`). Every cell of the world before holds what it held, and the weak
  memory and the views are those of the world before.
* divergence: none.
-/
theorem init_frame (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : Openable cfg.partition w) :
    wpv (InitFramed cfg.partition w) (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg)
      (initPostSafe cfg w) w :=
  init_v ctx cfg w ho (InitSteps.framed _ w) (InitFramed.start ho)

/-! ## The frame the journal proofs ask for -/

/-- Backing of the journal blobs is a fact about the blob partition only. -/
theorem backed_local (G : Geom) (lo : Nat) (n : U64) :
    Disk.LocalTo G.part fun d => Backed G lo d n := by
  rintro d d' hs h b h1 h2
  obtain ⟨id, g, hg, hn, hq⟩ := h b h1 h2
  exact ⟨id, g, hs.left id g hg (.inl ⟨_, hn, rfl⟩), hn, hq⟩

/-- A framed world keeps the backing of the journal blobs, for a blob partition other than
`part`. -/
theorem InitFramed.backedKept {G : Geom} {lo : Nat} (hpart : G.part ≠ part)
    (hw0 : InitFramed part w0 w0) (h : InitFramed part w0 w) : BackedKept (Backed G lo) w0 w :=
  fun n hs => (hw0.1 _ hpart).crashSafe (h.1 _ hpart) (backed_local G lo n) hs

/--
`Metadata::init` of the checkpoint store loses no backing of the journal blobs and leaves
every other partition and every cell alone. The statement of `InitFrame`
(FixedJournalR3PubInit.lean) with the premise `hpart`: without it `InitFrame` is false, since
a blob partition equal to the partition of the store can name a copy that `init` resets.

Premises: `hpart`: the blob partition is not the partition of the store. The world admits an
open at `storeContract n` (`Openable`, room for `n` commits).

* Ok `s`, Err: every backing of the journal blobs that every crash state had before, every
  crash state has (`BackedKept`). Every partition `q` other than `home.partition` is framed by
  the disk before (`Framed`), every cell of the world before holds what it held, and the weak
  memory and the views are as before.
* panic: none.
* crash: no backing is lost (`BackedKept`).
* divergence: none.
-/
theorem initFrame_store
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (hpart : G.part ≠ home.partition) (ctx : Storage) (w : World)
    (ho : (storeContract n).Openable home w) :
    wp ((storeContract n).initF ctx home) (Post.and (Journal.framePost _ (Backed G lo) w)
      { ok := fun _ w' => (∀ q, q ≠ home.partition → Framed q (w.disk.partIdx q) w.disk w') ∧
          (∀ (i : Nat) (x : CellSlot), w.cells[i]? = some x → w'.cells[i]? = some x) ∧
          w'.weak = w.weak ∧ w'.views = w.views
        panic := False, crash := fun _ => True, div := False }) w := by
  have h0 : InitFramed home.partition w w := InitFramed.start ho.1
  refine wp_mono (wpv.wp_v (init_frame ctx home w ho.1)) ?_ False.elim ?_ False.elim
  · rintro r w' ⟨-, hv⟩
    exact ⟨InitFramed.backedKept hpart h0 hv, hv⟩
  · rintro w' ⟨-, hv⟩
    exact ⟨InitFramed.backedKept hpart h0 hv, trivial⟩

/--
`initFrame_store` in every visited world: wherever the run of `Metadata::init` is, also when
it never returns, no backing of the journal blobs is lost, every other partition is framed by
the disk before and every cell of the world before holds what it held.

Premises: as `initFrame_store`.

* Ok, Err: as `initFrame_store`.
* panic: none.
* crash: in every world the run passes through, also when it never returns, no backing is
  lost and every other partition is framed by the disk before (`InitFramed`).
* divergence: none.
-/
theorem initFrame_store_always
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (hpart : G.part ≠ home.partition) (ctx : Storage) (w : World)
    (ho : (storeContract n).Openable home w) :
    wpv (fun w' => BackedKept (Backed G lo) w w' ∧ InitFramed home.partition w w')
      ((storeContract n).initF ctx home) (Post.and (Journal.framePost _ (Backed G lo) w)
      { ok := fun _ w' => (∀ q, q ≠ home.partition → Framed q (w.disk.partIdx q) w.disk w') ∧
          (∀ (i : Nat) (x : CellSlot), w.cells[i]? = some x → w'.cells[i]? = some x) ∧
          w'.weak = w.weak ∧ w'.views = w.views
        panic := False, crash := fun _ => True, div := False }) w :=
  wpv_of_wp (initFrame_store n G lo home hpart ctx w ho)
    ((init_frame ctx home w ho.1).always.mono fun _ hv =>
      ⟨InitFramed.backedKept hpart (InitFramed.start ho.1) hv, hv⟩)

end Commonware.Proofs.Metadata.Real
