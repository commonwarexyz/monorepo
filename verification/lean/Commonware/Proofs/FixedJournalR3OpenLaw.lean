import Commonware.Proofs.FixedJournalR3OpenClear

/-!
# `Recovery::open` at the model storage: the statement `Inner::init` uses

`R3Pub.OpenLaw` is the statement of `Recovery::open` without a size bound that `Inner::init`
uses. `openLaw_model` proves it at the model storage for the precondition `OpenReadyJ`:

```text
 checkpoint stages      walk                                  precondition
 no clear               open_walk, then readyM_of_opened      OpenReadyM and the bridge premises
 a clear target t       open_clear_m                          ClearReadyM: t blob aligned and
                                                              at most the first item of blob lo
```
-/

namespace Commonware.Proofs.FixedJournal.R3Open

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W Commonware.Proofs.FixedJournal.R3R
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked Backed)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

section law

variable [commonware_codec.codec.FixedSize A]

/--
What `Recovery::open` without a size bound needs at the model storage, for the checkpoint `cp`
in world `w`. When `cp` stages no clear: `OpenReadyM` with the blobs the open trusts without a
scan as `PF` (`OldBlob`), no mid-blob boundary recorded, some blob at or below `lo` linked
whenever any blob is, room for a commit, and the keys 1, 2 and 3. When `cp` stages a clear
target: `ClearReadyM`.
-/
def OpenReadyJ
    [commonware_codec.codec.FixedSize A] (n : Nat) (G : Geom) (lo : Nat)
    (home : Config Unit) (_ctx : Storage) (cfg : R3Pub.JCfg) (cp : Checkpoint Storage)
    (w : World) : Prop :=
  (∃ H, OpenReadyM (A := A) n G lo home H (OldBlob G w.disk (wmBlob n cfg cp)) (wm0 n cp) cfg cp w ∧
    (∀ h : U64, hintOf (st0 n cp) = some h → h.toNat % G.perBlob = 0) ∧
    (∀ k j f, Linked w.disk j f (nmOf G k) →
      ∃ k' : U64, k'.toNat ≤ lo ∧ ∃ j' f', Linked w.disk j' f' (nmOf G k')) ∧
    0 < ((storeContract n).abs cp.metadata).headroom ∧ CpKeys (st0 n cp)) ∨
  ∃ H t, ClearReadyM (A := A) n G lo home H cfg cp t w

/-- Every crash state of the open walk meets the journal invariant: it shows the staged
entries, reopens the store and backs the staged watermark. -/
theorem ci_inv {cp : Checkpoint Storage} {w : World}
    (h : CI n G lo home (wm0 n cp) cp w) : R3Pub.Safe n G lo home w := by
  refine ⟨⟨wm0 n cp, fun d hd x hx => ?_, h.2⟩, fun d hd => (h.1 d hd).2⟩
  rw [(h.1 d hd).1] at hx
  simp only [wm0, hx, Option.getD_some]
  exact Int.le_refl _

/--
`Recovery::open` without a size bound meets `R3Pub.OpenLaw` at the model storage for the
precondition `OpenReadyJ`: the generated walk of the recovery path (`open_walk`, then
`readyM_of_opened`) and of the clear path (`open_clear_m`).

Premises: none. `Supervisor::child` is the runtime model (`R3Pub.child_blobs`). Outcomes, for
every checkpoint and world that meet `OpenReadyJ`. Ok r: `R3Pub.JSafeOr`: every crash state,
exempt or not, backs one position `b` and the floor of the entries `cp` stages
(`R3Pub.floorOf`), and meets the journal invariant at `b` or shows a torn image of the
`finish_clear` commit that verifies and is chosen at reopen. The checkpoint is a safe
under-estimate, `Opened` with `ReadyM`, and `R3R.OpenTail` of the tail blob of an unbounded
repair. Err: the same `JSafeOr`. Panic: never. Crash: the same `JSafeOr`. Divergence: never.
-/
theorem openLaw_model [LawProof.OwnerDropsRun RawBytes.callerOwners] :
    R3Pub.OpenLaw (A := A) n G lo home (ReadyM n G lo home) (OpenReadyJ (A := A) n G lo home) := by
  intro ctx cfg cp w hr _
  rcases hr with ⟨H, ho, hal, hlo, hroom, hkeys⟩ | ⟨H, t, hc⟩
  · have hinv : ∀ w', CI n G lo home (wm0 n cp) cp w' →
        R3Pub.JSafeOr n G lo home (R3Pub.OpenTorn n cfg cp w) (R3Pub.floorOf (st0 n cp)) w' :=
      fun w' hci => (ci_inv hci).jSafeOr _ (by
        rw [R3Pub.floorOf_noClear ho.no_clear]
        exact hci.2)
    refine wp_mono (open_walk ctx cfg cp ho) ?_ id ?_ id
    · rintro res w' ⟨hrest, hci, hop⟩
      refine ⟨hinv w' hci, fun r hres => ?_⟩
      have hO := hop r hres
      have hready := readyM_of_opened ho.item_pos ho (fun _ h => h) hal hlo hroom hkeys hrest
        hci hO
      refine ⟨ci_inv hci, ⟨⟨H, hready⟩, ?_, hO.bounded, ?_, ?_, ?_, fun _ => hO.checkpoint,
        hready.live, by rw [hO.checkpoint]; exact Nat.le_succ _,
        fun h => by rw [hO.checkpoint]; exact h⟩,
        by rw [hO.cache]; exact ho.page_pos, by rw [hO.wbuf]; exact ho.cap,
        hO.room _, hO.empty _, hO.cnt⟩
      · rw [hO.cfg_eq, toInt_eq_toNat]
        have := ho.per_blob_pos
        rw [ho.per_blob] at this
        omega
      · rw [hO.checkpoint]
        exact ho.no_clear
      · intro x hx
        rw [← hO.wm_eq x hx]
        exact hO.wm_le
      · intro t ht
        have h := ho.no_clear
        simp only [st0] at h
        rw [h] at ht
        cases ht
    · intro w' hci
      exact hinv w' hci
  · exact open_clear_m ctx cfg cp t hc

end law

end Commonware.Proofs.FixedJournal.R3Open
