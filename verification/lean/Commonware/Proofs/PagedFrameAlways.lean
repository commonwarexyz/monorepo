import Commonware.Proofs.PagedWriterAlways
import Commonware.Proofs.PagedWriterFootOpsFrame

/-!
# The writer keeps a frame in every visited world

`flush_internal` and `start_sync` of a writer issue requests on the writer's blob only. So a
world predicate that every effect outside a fence keeps (`Framed`, or the journal's frame of
its checkpoint store) and that looks at no cell holds in every world these calls pass through,
when the blob is outside the fence. The walks are those of `PagedWriterAlways`
(`flush_always_gen`, `start_sync_always_gen`). The buffers they drop are the run's own, valid
in the visited world (`Bufs`), so no premise on the destructors of other owners is needed.

```text
 step of the walk                 its effects                  why V holds after it
 buffer calls, waits              no issue                     V is stable under Outside P X
 drops of the run's buffers       cells of those buffers       V looks at no cell
 write, sync, close of the blob   requests on the blob         the blob is outside the fence
```
-/

namespace Commonware.Prog

/-- A tree that issues nothing keeps, in every world it passes through, a predicate that every
effect other than an issue keeps. -/
theorem NoIssue.visits_stable {α : Type} {S : World → Prop}
    (hS : World.Stable (fun e => ∀ r, e ≠ .issue r) S) {p : Prog α} (hp : p.NoIssue)
    {w w' : World} (hw : S w) (hv : p.Visits w w') : S w' := by
  induction hv with
  | here p w => exact hw
  | @next e k w w₁ w₂ x hx _ ih =>
    exact ih ((noIssue_op.mp hp).2 x) (hS.next e (noIssue_op.mp hp).1 w x w₁ hw hx)
  | @crash e k w w₁ hx => exact hS.crash e (noIssue_op.mp hp).1 w w₁ hw hx
  | mark _ ih => exact ih hp.2 hw

end Commonware.Prog

namespace Commonware.Proofs.PagedAlways

open Commonware Commonware.Runtime

/-- A computation that issues nothing keeps, in every world it passes through, a predicate
that every effect other than an issue keeps. -/
theorem always_of_noIssue_stable {α : Type} {S : World → Prop}
    (hS : World.Stable (fun e => ∀ r, e ≠ .issue r) S) {m : M α} (hm : m.NoIssue) {w : World}
    (hw : S w) : m.Always S w :=
  fun _ ⟨n, hv⟩ => (hm n).visits_stable hS hw hv

/-- A predicate that every effect outside a fence keeps is kept by every effect that is no
issue. -/
theorem stable_quiet_of_outside {P : String} {X : Nat → Prop} {S : World → Prop}
    (hS : World.Stable (Outside P X) S) : World.Stable (fun e => ∀ r, e ≠ .issue r) S :=
  hS.mono fun e he => by
    cases e with
    | issue r => exact absurd rfl (he r)
    | _ => trivial

/-- The frame invariant looks at the disk and the pending requests only. -/
theorem framed_cellBlind {P : String} {X : Nat → Prop} {d0 : Disk} :
    Buf.CellBlind (Framed P X d0) :=
  fun _ _ hd hp _ _ _ _ h => h.congr hd hp

end Commonware.Proofs.PagedAlways

namespace Commonware.Proofs.PagedSync.Laws

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open Commonware.Buf (Handle Bufs)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.PagedFoot (wp_cells within_waitPending_io tkOk_of_rel OwnBlob)

variable {w : World} {f : File} {nm : BlobName}

/--
`SyncState::write_at` of a buffer handle on blob `b` in every visited world: a predicate that every
effect outside a fence keeps and that looks at no cell holds throughout, when `b` is outside the
fence. The wait for a stored sync issues nothing. On its error the handle is dropped, which
changes only the handle's cells. Otherwise the write and a sync are requests on `b`.

Premises: `Held` and `SyncRel` (the invariant of the blob), the handle `io` valid with the
handles `hs`, and `V` at the start. Outcomes: the claim covers every visited world of every
outcome (ok, Err, panic, crash, divergence), for every fuel.
-/
theorem writeAt_always_outside {P : String} {X : Nat → Prop} {V : World → Prop}
    (hS : World.Stable (Outside P X) V) (hcb : Buf.CellBlind V) {b : Blob} (hX : ¬ X b.id)
    {s : SyncState} (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) {io : IoBufs}
    {hs : List Handle} (hb : Bufs w (.bufs io :: hs)) (offset : U64)
    (o : commonware_runtime.WriteOptions) (hv : V w) :
    (writeAt s b offset io o).Always V w := by
  have hO : World.Stable (OwnBlob b.id) V := hS.mono (PagedFootOps.outside_of_ownBlob hX)
  unfold writeAt
  rw [M.always_onDrops]
  refine M.UnwLe.always_bind (waitPending_unwLe_nil _ _) (waitPending_noPanic hh hrel) ?_
  simp only [List.map_nil, M.unwinding_nil]
  -- The await of a stored sync issues nothing and changes no cell.
  refine PagedAlways.always_bind_safe
    (PagedAlways.always_of_noIssue_stable (PagedAlways.stable_quiet_of_outside hS)
      (noIssue_waitPending hrel) hv)
    (wp_cells (within_waitPending_io (id := b.id) (tkOk_of_rel hrel))
      (Q := {
        ok := fun x w' => (∃ e, x = (.Err e, s) ∧ w'.cells = w.cells) ∨ x = (.Ok (), waited s)
        panic := True, crash := fun _ => True, div := True })
      (wp_waitPending hh hrel _ (fun _ _ _ => trivial) (fun e _ _ _ _ hc => .inl ⟨e, rfl, hc⟩)
        (fun _ _ _ _ _ _ => .inr rfl))) ?_
  rintro x w1 hv1 (⟨e, rfl, hc1⟩ | rfl)
  · -- The wait failed: the handle is dropped, which changes only its cells.
    have hd := (Buf.drop_bufs_always io (Buf.frame hb (Buf.keeps_of_cells hc1)).1).mono
      fun _ h => Buf.staysStable_of_cellBlind hcb _ _ h hv1
    exact M.always_bind.mpr ⟨hd, fun _ _ hr => M.always_pure.mpr (hd.result_ok hr)⟩
  · -- The wait returned: the conversion is the identity, then requests on `b` only.
    refine M.Within.always hO ?_ hv1
    have hw : ∀ (x : IoBufs) o', (writeAtFut b offset x o').Within (OwnBlob b.id) :=
      fun x o' => PagedFoot.within_writeAtFut offset x (PagedFoot.within_into_self x) o'
    have hcs : ∀ c ∈ ([pure ()] : List (M Unit)), c.Within (OwnBlob b.id) := by
      intro c hc
      rw [List.mem_singleton] at hc
      subst hc
      exact M.within_pure _
    simp only [blob_write_at_world, pure_bind, blob_sync]
    refine (PagedFoot.within_into_self (A := OwnBlob b.id) io).bind fun io' => ?_
    cases hsb : syncBit o with
    | false =>
      simp only [Bool.false_eq_true, ite_false]
      exact (M.within_withDrops hcs (hw io' o)).bind fun r => by cases r <;> exact M.within_pure _
    | true =>
      simp only [ite_true]
      cases s with
      | Clean => exact (M.within_withDrops hcs (hw io' o)).bind fun _ => M.within_pure _
      | Pending c => exact (M.within_withDrops hcs (hw io' o)).bind fun _ => M.within_pure _
      | Dirty =>
        dsimp only [waited]
        refine (M.within_withDrops hcs (hw io' _)).bind fun r => ?_
        cases r with
        | Err e => exact M.within_pure _
        | Ok u =>
          refine (M.within_withDrops hcs PagedFoot.within_syncFut).bind fun r2 => ?_
          cases r2 <;> exact M.within_pure _

end Commonware.Proofs.PagedSync.Laws

namespace Commonware.Proofs.PagedAlways

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedJournal
open Commonware.Proofs.PagedFoot (OwnBlob)

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}
variable {P : String} {X : Nat → Prop} {V : World → Prop}

/-- The write of the partial page in every visited world, for a predicate that every effect
outside a fence keeps and that looks at no cell, when the blob is outside the fence
(`PagedSync.Laws.writeAt_always_outside`). Premises: `Ready`, the page handle `io` valid
with the handles `hs`, and `V` at the start. -/
theorem ready_write_outside (hS : World.Stable (Outside P X) V) (hcb : Buf.CellBlind V)
    (hX : ¬ X s.blob.val.id) (h : Ready s w g) (sync : Bool) {io : IoBufs}
    {hs : List Buf.Handle} (hio : Buf.Bufs w (.bufs io :: hs)) (hv : V w) :
    (writeAt s.sync_state s.blob (offOf s) io (optOf sync)).Always V w := by
  have hw := PagedSync.Laws.writeAt_always_outside hS hcb hX h.inv.held h.inv.rel hio (offOf s)
    (optOf sync) hv
  exact hw

/--
`flush_internal` with less than one page buffered keeps, in every world it passes through, a
predicate that every effect outside a fence keeps and that looks at no cell, when the blob of
the writer is outside the fence (`flush_always_gen` with `ready_write_outside`).

Premises: `Inv s w g`, `SmallTip s`, `Fits s`, the blob outside the fence, `V` at the start.
Outcomes: the claim covers every visited world of every outcome (ok, Err, panic, crash,
divergence).
-/
theorem flush_always_outside (hS : World.Stable (Outside P X) V) (hcb : Buf.CellBlind V)
    (hX : ¬ X s.blob.val.id) (hinv : Inv s w g) (hsm : SmallTip s) (hfit : Fits s)
    (wpp sync : Bool) {lent : List (Writer Blob Phase → M Unit)} (hv : V w) :
    (Writer.flush_internal.closure_0 s wpp sync lent).Always V w :=
  flush_always_gen (fun _ _ h hw => always_of_noIssue_stable (stable_quiet_of_outside hS) h hw)
    (fun _ => Buf.staysStable_of_cellBlind hcb) hinv hsm hfit wpp sync hv
    fun _ _ _ _ hv5 hr5 _ _ _ hb _ => ready_write_outside (s := waitedW s) hS hcb hX hr5 sync hb hv5

/--
`Writer::start_sync` with less than one page buffered keeps, in every world it passes through,
a predicate that every effect outside a fence keeps and that looks at no cell, when the blob of
the writer is outside the fence (`start_sync_always_gen`): the flush, then the start of the
blob's sync, or on an error the drop of the writer, whose blob handle closes with a request on
its blob.

Premises: `hdropW` and `hdrop` (the destructor of the blob handle issues requests on its blob only
and adds no crash state: `Blob.close` meets both), `Inv s w g`, `Fits s`, `SmallTip s`, the
blob outside the fence, `V` at the start. Outcomes: the claim covers every visited world of
every outcome (ok, Err, panic, crash, divergence).
-/
theorem start_sync_always_outside [core.marker.Destruct Blob]
    (hdropW : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id)) (hdrop : BlobDropSafe)
    (hS : World.Stable (Outside P X) V) (hcb : Buf.CellBlind V) (hX : ¬ X s.blob.val.id)
    (hinv : Inv s w g) (hfit : Fits s) (hsm : SmallTip s) (hv : V w) :
    (Writer.start_sync.closure_0 s).Always V w := by
  have hO : World.Stable (OwnBlob s.blob.val.id) V :=
    hS.mono (PagedFootOps.outside_of_ownBlob hX)
  refine start_sync_always_gen
    (fun _ _ h hw => always_of_noIssue_stable (stable_quiet_of_outside hS) h hw)
    (fun _ => Buf.staysStable_of_cellBlind hcb) hdrop (fun _ h => (hdropW s.blob.val).always hO h)
    (fun st _ h => ((PagedFoot.within_startSyncSt_io st).mono fun e he => ?_).always hO h)
    hinv hfit hsm hv fun _ _ _ _ hv5 hr5 _ _ _ hb _ =>
      ready_write_outside (s := waitedW s) hS hcb hX hr5 false hb hv5
  cases e with
  | issue r => exact he
  | cell op => exact he.elim
  | weak q o => exact he.elim
  | _ => trivial

end Commonware.Proofs.PagedAlways
