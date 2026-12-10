import Commonware.Proofs.PagedWriterFootOpsFlush
import Commonware.Runtime.WorldFrameLaws

/-!
# What the work of a writer on its blob leaves to everyone else

`OwnBlob id` allows requests on blob `id` only, so it lies inside the frame footprint
`Outside P X` of every fence `X` of a partition `P` that does not contain `id`. Every world
predicate that the effects of the footprint keep holds after the operation, wherever it stops.

```text
 OwnBlob id  ⊆  Outside P X           when  ¬ X id                      outside_of_ownBlob
 S stable under OwnBlob id            S holds at Ok, Err and crash      wp_sync_keeps, ...
 Framed P X d0 (another partition)    kept by open and sync, next to    open_spec_framed,
                                      their contracts                   sync_spec_framed
```
-/

namespace Commonware.Proofs.PagedFootOps

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.PagedFoot (OwnBlob)
open Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv Commonware.Proofs.PagedOpen
open Commonware.Proofs.PagedBuild Commonware.Proofs.Paged

/-! ## (a) The footprint of one blob is outside every fence without it -/

section outside

variable {α : Type} {P : String} {X : Nat → Prop} {id : Nat}

/-- Every effect on blob `id` alone is outside a fence `X` that does not hold `id`, for every
partition `P`. The side condition is `¬ X id` only: `OwnBlob` has no open, remove or scan. -/
theorem outside_of_ownBlob (hX : ¬ X id) : ∀ e, OwnBlob id e → Outside P X e := by
  intro e he
  cases e with
  | issue r =>
    cases r <;> simp only [OwnBlob] at he <;>
      first | exact he.elim | (subst he; exact hX)
  | _ => trivial

/-- A cell operation is outside every fence. -/
theorem outside_cell (c : CellOp) : Outside P X (.cell c) := trivial

/-- A computation on blob `id` alone is within the frame footprint of a fence without `id`. -/
theorem within_outside {m : M α} (hX : ¬ X id) (hm : m.Within (OwnBlob id)) :
    m.Within (Outside P X) :=
  hm.mono (outside_of_ownBlob hX)

/-- A handle of a named file of partition `q` is not behind a fence of another partition. -/
theorem not_fenced_of_plain {d : Disk} {f : File} {nm : BlobName} (h : Paged.Plain d id f nm)
    (hF : d.Fenced P X) (hP : nm.partition ≠ P) : ¬ X id := by
  intro hx
  obtain ⟨g, hg, hq⟩ := hF.guards id hx
  rw [h.file] at hg
  cases hg
  exact hP (hq _ (Or.inl ⟨nm, h.name, rfl⟩))

end outside

/-! ## (b) Predicates every effect on the blob keeps -/

section keeps

variable {Phase : Type} {S : World → Prop} {w : World}

/-- The sync state of a writer invariant stores only the completion of a started sync. -/
theorem tkOk_of_syncRel {id : Nat} {f : File} {st : SyncState} (h : SyncRel id f w st) :
    TkOk st := by
  cases h with
  | clean => exact tkOk_clean
  | dirty => exact tkOk_dirty
  | busy t => exact tkOk_pending t
  | done t r => exact tkOk_pending t

variable [core.marker.Destruct Blob]
  (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))

include hdrop

/-- `Writer::sync` keeps every world predicate that every effect on its blob keeps, on top of
any other `wp` fact. Premises: `hdrop`, `Shape`, `SmallTip`, `hst`. -/
theorem wp_sync_keeps [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Phase) {w0 : World} (hs : Shape s w0) (hsm : SmallTip s)
    (hst : TkOk s.sync_state) (hS : World.Stable (OwnBlob s.blob.val.id) S) (hw : S w)
    {Q : Post (RRes (Writer Blob Phase))} (h : wp (Writer.sync.closure_0 s) Q w) :
    wp (Writer.sync.closure_0 s) ⟨fun r w' => Q.ok r w' ∧ S w', Q.panic,
      fun w' => Q.crash w' ∧ S w', Q.div⟩ w :=
  wp_and_within hS (within_of_until (until_sync (B := fun _ => False) hdrop s hs.fields hsm
    hst)) hw h

/-- `Writer::start_sync` keeps every world predicate that every effect on its blob keeps.
Premises: as `wp_sync_keeps`. -/
theorem wp_start_sync_keeps [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Phase) {w0 : World} (hs : Shape s w0)
    (hsm : SmallTip s) (hst : TkOk s.sync_state) (hS : World.Stable (OwnBlob s.blob.val.id) S)
    (hw : S w) {Q : Post _} (h : wp (Writer.start_sync.closure_0 s) Q w) :
    wp (Writer.start_sync.closure_0 s) ⟨fun r w' => Q.ok r w' ∧ S w', Q.panic,
      fun w' => Q.crash w' ∧ S w', Q.div⟩ w :=
  wp_and_within hS
    (within_of_until (until_start_sync (B := fun _ => False) hdrop s hs.fields hsm hst)) hw h

/-- `Writer::wait_for_sync` keeps every world predicate that every effect on its blob keeps.
Premises: `hdrop`, `hst`. -/
theorem wp_wait_for_sync_keeps [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Phase) (hst : TkOk s.sync_state)
    (hS : World.Stable (OwnBlob s.blob.val.id) S) (hw : S w) {Q : Post _}
    (h : wp (Writer.wait_for_sync.closure_0 s) Q w) :
    wp (Writer.wait_for_sync.closure_0 s) ⟨fun r w' => Q.ok r w' ∧ S w',
      Q.panic, fun w' => Q.crash w' ∧ S w', Q.div⟩ w :=
  wp_and_within hS (within_of_until (until_wait_for_sync (B := fun _ => False) hdrop s hst))
    hw h

/-- `Recovery::open` keeps every world predicate that every effect on its blob and the
`fetch_add` on the id counter keep. Premise: `hdrop`. -/
theorem wp_open_keeps [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef)
    (hS : World.Stable (fun e => OwnBlob b.id e ∨ CounterOp (OpenEnv.counter cr).id e) S)
    (hw : S w) {Q : Post _} (h : wp (Writer_Recovering.«open».closure_0 b size cap cr) Q w) :
    wp (Writer_Recovering.«open».closure_0 b size cap cr) ⟨fun r w' => Q.ok r w' ∧ S w',
      Q.panic, fun w' => Q.crash w' ∧ S w', Q.div⟩ w :=
  wp_and_within hS (within_open hdrop b size cap cr) hw h

end keeps

/-! ## (c) A blob of another partition is not touched: open and sync, next to their contracts -/

section framed

variable {P : String} {X : Nat → Prop} {d0 : Disk} {w : World}

/--
`Recovery::open` with the real destructor (`Blob.close`) keeps the frame of every other
partition `P`, wherever it stops, next to its contract `openPost` (`open_spec`). The frame
`Framed P X d0` holds the objects of `P`, its listing and every crash invariant local to `P`.
Premises: those of `open_spec`, `hP` (the blob is named in a partition other than `P`) and
`hw` (the world is framed for `P` at the start).
-/
theorem open_spec_framed [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {b : Blob} {f : File} {nm : BlobName} (hi : w.pending = [])
    (hh : Held b.id f nm w) (hlog : f.log = []) (size : U64) (hsize : size.toNat = f.durable.size)
    (cap : Usize) (cr : cache.CacheRef) (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : PagedTip.nextMul (PagedTip.un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) (hP : nm.partition ≠ P)
    (hw : Framed P X d0 w) :
    wp (letI : core.marker.Destruct Blob := ⟨Blob.close⟩;
        Writer_Recovering.«open».closure_0 b size cap cr)
      ⟨fun r w' => (openPost b nm cr f.durable x).ok r w' ∧ Framed P X d0 w',
        (openPost b nm cr f.durable x).panic,
        fun w' => (openPost b nm cr f.durable x).crash w' ∧ Framed P X d0 w',
        (openPost b nm cr f.durable x).div⟩ w := by
  have hX : ¬ X b.id := not_fenced_of_plain hh.plain hw.fenced hP
  letI : core.marker.Destruct Blob := ⟨Blob.close⟩
  have hm : (Writer_Recovering.«open».closure_0 b size cap cr).Within (Outside P X) :=
    (within_open_close b size cap cr).mono fun e he =>
    Or.elim he (outside_of_ownBlob hX e) fun ⟨_, h⟩ => h ▸ trivial
  exact wp_and_frame hm hw
    (@open_spec ⟨Blob.close⟩ blobDropSafe_close w b f nm hi hh hlog size hsize cap cr hps0 hcap
      hfit x hid)

/--
`Writer::sync` with the real destructor keeps the frame of every other partition `P`,
wherever it stops, next to its contract `syncPost` (`sync_spec`). Premises: those of
`sync_spec` (`Inv`, `Fits`, `SmallTip`), `hP`, `hw`.
-/
theorem sync_spec_framed [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {Phase : Type} (s : Writer Blob Phase) (g : Ghost)
    (hinv : @Inv Phase s w g) (hfit : Fits s) (hsm : SmallTip s) (hP : g.nm.partition ≠ P)
    (hw : Framed P X d0 w) :
    wp (letI : core.marker.Destruct Blob := ⟨Blob.close⟩;
        Writer.sync.closure_0 s)
      ⟨fun r w' => (syncPost w s g).ok r w' ∧ Framed P X d0 w', (syncPost w s g).panic,
        fun w' => (syncPost w s g).crash w' ∧ Framed P X d0 w', (syncPost w s g).div⟩ w := by
  have hX : ¬ X s.blob.val.id := not_fenced_of_plain hinv.held.plain hw.fenced hP
  letI : core.marker.Destruct Blob := ⟨Blob.close⟩
  have hm := within_outside (P := P) hX (within_of_until (until_sync (B := fun _ => False)
    within_drop_close s hinv.shape.fields hsm (tkOk_of_syncRel hinv.rel)))
  exact wp_and_frame hm hw (sync_spec blobDropSafe_close s w g hinv hfit hsm)

end framed

end Commonware.Proofs.PagedFootOps
