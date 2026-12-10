import Commonware.Proofs.FixedJournalR3Repair
import Commonware.Proofs.FixedJournalR3PubPublish
import Commonware.Proofs.FixedJournalR3RebootClose

/-!
# `Recovery::repair_to` at the model storage: the statement `publish` takes

`R3Pub.RepairLaw` (`FixedJournalR3PubPublish.lean`) is the statement of `repair_to` that the
proof of `Recovery::publish` takes. `repairLaw_model` proves it from the walk
(`repair_spec`), for the precondition `ReadyM`: `RepairReadyM` for some ids of the objects
of the checkpoint store.

```text
 repairPostM                          RepairLaw
 WeakT size b                    ->   SafeOr RepTorn (witness b, floor size), BackedKeptBelow size
 Repaired, writers, cover        ->   Safe, RepairDone (Tailed with WrOf of every writer)
```
-/

namespace Commonware.Proofs.FixedJournal.R3R

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked Backed)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-- The precondition of `repair_to` that `publish` passes on: `RepairReadyM` for some ids
`H` of the objects of the checkpoint store. -/
def ReadyM
    [commonware_codec.codec.FixedSize A] (n : Nat) (G : Geom) (lo : Nat)
    (home : Config Unit) (r : Recovery Storage A) (max_size : U64) (w : World) : Prop :=
  ∃ H, RepairReadyM n G lo home H r max_size w

/-- The retained size of the walk is the one of `publish`. -/
theorem retained_eq (r : Recovery Storage A) (max_size : U64) :
    retained r max_size = repairSize r max_size := by
  unfold retained repairSize umin
  by_cases h : RInt.toInt r.bounds.«end» ≤ RInt.toInt max_size
  · simp only [show ¬ RInt.toInt max_size < RInt.toInt r.bounds.«end» by omega, h, ↓reduceIte]
  · simp only [show RInt.toInt max_size < RInt.toInt r.bounds.«end» by omega, h, ↓reduceIte]

/-- The exception of the walk is that of the statement. -/
theorem repairTorn_eq
    (r : Recovery Storage A) (max_size : U64) (w : World) :
    repairTorn n r max_size w = R3Pub.RepTorn n r max_size w := by
  funext e
  unfold repairTorn R3Pub.RepTorn loweredWm repairWm
  rw [retained_eq]

/-- `WeakT` is a safe under-estimate up to its views, above the floor `size`. -/
theorem WeakT.safeOr
    {size b : U64} {T : Bytes × Bytes → Prop} {w : World}
    (h : WeakT n G lo home size b T w) : R3Pub.SafeOr n G lo home T size w :=
  ⟨⟨b, fun d hd => (h d hd).1, fun d hd => (h d hd).2.1⟩, fun d hd => (h d hd).2.2.2,
    fun d hd => (h d hd).2.2.1⟩

/-- `WeakT` keeps every backing below `size`. -/
theorem WeakT.keptBelow
    {size b : U64} {T : Bytes × Bytes → Prop} {w w' : World}
    (h : WeakT n G lo home size b T w') : BackedKeptBelow (Backed G lo) size w w' := by
  intro k hk _ d hd
  refine (h d hd).2.2.1.mono ?_
  rw [toInt_eq_toNat, toInt_eq_toNat] at hk
  omega

/-- `Weak` is a safe under-estimate. -/
theorem Weak.safe
    {size b : U64} {w : World} (h : Weak n G lo home size b w) :
    R3Pub.Safe n G lo home w :=
  ⟨⟨b, fun d hd => (h d hd).1, fun d hd => (h d hd).2.1⟩, fun d hd => (h d hd).2.2.2⟩

/-- `Weak` keeps every backing below `size`. -/
theorem Weak.keptBelow
    {size b : U64} {w w' : World} (h : Weak n G lo home size b w') :
    BackedKeptBelow (Backed G lo) size w w' := by
  intro k hk _ d hd
  refine (h d hd).2.2.1.mono ?_
  rw [toInt_eq_toNat, toInt_eq_toNat] at hk
  omega

/--
`Recovery::repair_to`, the generated `Recovery.repair_to.closure_0`, meets the statement that
`publish` takes (`R3Pub.RepairLaw`) at the model storage, for the precondition `ReadyM`.

Premises: an item size that is not zero. `ReadyM` requires a start that is not inside the tail blob
(`RepairReadyM.aligned`). No checksum proviso.

Outcomes. Ok or Err: the checkpoint is a safe under-estimate except in a crash state that shows
a torn image of the commit that verifies and is chosen at reopen (`SafeOr RepTorn`), and no
backing below the retained
size was lost. Ok: `Safe` and `RepairDone`. Panic: never. Crash: `SafeOr RepTorn` and no
backing below the retained size lost. Divergence: never. A death between two waits:
`R3MainAlways.repairLaw_model_always`.
-/
theorem repairLaw_model [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [commonware_codec.codec.FixedSize A]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) :
    R3Pub.RepairLaw (A := A) n G lo home (ReadyM n G lo home) := by
  rintro r max_size w ⟨H, hr⟩ ⟨⟨b0, hwm0, hbk0⟩, hop0⟩
  have hsz := retained_eq r max_size
  refine wp_mono (repair_spec hA r max_size hr
    (b0 := b0) fun d hd => ⟨hwm0 d hd, hbk0 d hd, hop0 d hd⟩).1 ?_ False.elim ?_ False.elim
  · rintro res w' ⟨hr', ⟨b, hw⟩, hok⟩
    rw [hsz, repairTorn_eq] at hw
    refine ⟨⟨hw.safeOr, hw.keptBelow⟩, fun r' he => ?_⟩
    obtain ⟨hrep, hd, hwr, hc, hap, hot, hts, hlen, hso, hsrt⟩ := hok r' he
    have hwm : WmLe (repairEntries n r max_size) (retained r max_size) := by
      intro x hx
      unfold repairEntries at hx
      rw [wmOf_persisted] at hx
      cases hx
      unfold loweredWm
      rw [toInt_umin]
      omega
    have hsafe := (weak_of (backed_of_full hc fun x hx => (hwr x hx).backed) hd hwm).safe
    refine ⟨hsafe, ?_, fun h0 => by rw [← hsz] at h0 ⊢; exact hot h0⟩
    rw [hsz] at hc
    have htail : (blobOf (repairSize r max_size) r.cfg.items_per_blob.val).toNat =
        (repairSize r max_size).toNat / G.perBlob := by
      have h := toInt_blobOf (repairSize r max_size) r.cfg.items_per_blob.val
      simp only [toInt_eq_toNat] at h
      rw [hr.per_blob]
      exact_mod_cast h
    exact {
      rest := hr'.restJ
      bounds := by rw [hrep.bounds, hsz]
      cfg_eq := hrep.cfg_eq
      bounded := hrep.bounded
      live := hrep.live
      home_eq := hrep.home_eq
      room := hrep.room
      wm := by
        rw [hrep.staged]
        unfold repairEntries loweredWm repairWm
        rw [wmOf_persisted, hsz]
      clear_eq := by
        rw [hrep.staged]
        unfold repairEntries
        rw [R3Reboot.clearOf_persisted]
      settled := by
        rw [hrep.staged]
        exact fun d h => (hd d h).1
      tailed := {
        backed := fun d hd => (hw d hd).2.2.1
        name := by rw [hrep.partition]; exact hr.part
        page := by rw [hrep.partition]; exact hr.page
        key := hr.key _
        per_blob := hr.per_blob_pos
        tail_eq := htail
        writers := fun x hx => (hwr x hx).wrOf
        sealable := fun x hx => (hwr x hx).sealable
        holds := hc }
      exact := ⟨by unfold repairTail at hts; rw [hsz] at hts; exact hts, hlen⟩
      counts := hap
      store_out := hso
      sorted := hsrt
      keys := fun h => by
        rw [hrep.staged]
        exact h.persisted _ _ _ }
  · rintro w' ⟨b, hw⟩
    rw [hsz, repairTorn_eq] at hw
    exact ⟨hw.safeOr, hw.keptBelow⟩


/--
`Recovery::repair_to` in every world it passes through: a crash state that shows the torn image of
its commit (`RepTorn`, the exception of `repairLaw_model`) holds a copy of the store that
passes the check of a reopen and that no whole crash of that world leaves (`CopyTornIn`).

Premises: those of `repairLaw_model`: an item size that is not zero, `ReadyM`, and `Safe` in the
world of the call. Outcomes: the claim covers every visited world of every outcome (Ok, Err,
crash; never a panic or divergence). Before the commit no crash state shows the image, during
it the pin is that of the store (`sync_pin_real`), and after it every crash state shows the
copies the commit left.
-/
theorem repairPin_model [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [commonware_codec.codec.FixedSize A]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) (r : Recovery Storage A)
    (max_size : U64) {w : World} (hr : ReadyM n G lo home r max_size w)
    (hs : R3Pub.Safe n G lo home w) :
    (Recovery.repair_to.closure_0 r max_size).Always
      (Interface.Journal.Real.CopyPin
        (fun d => R3Pub.RepTorn n r max_size w (copiesView home.partition d))
        home.partition) w := by
  obtain ⟨H, hr'⟩ := hr
  obtain ⟨⟨b0, hwm0, hbk0⟩, hop0⟩ := hs
  have h := (repair_spec hA r max_size hr' (b0 := b0)
    fun d hd => ⟨hwm0 d hd, hbk0 d hd, hop0 d hd⟩).2
  rw [repairTorn_eq] at h
  exact h

end Commonware.Proofs.FixedJournal.R3R
