import Commonware.Proofs.JournalFields
import Commonware.Proofs.FixedJournalR3TornDisk

/-!
# `repair_to` and `Inner::sync` at a death at any point

`R3R.repairLaw_model` and `Journal.Model.sync_safe` state their claims at the return and at
each wait or yield where the run can die (`wp`), with one position for every crash state of
that world. A death between two waits leaves a world the run passes through.
`M.crashSafe_of_wp` lifts a predicate on each crash state to every such world, from the
`wp` statement at every oracle tape. The premises of both statements and the exception of
the repair do not read the oracle (`readyM_withTape`, `syncReady_withTape`,
`syncCrc_withTape`, `repTorn_withTape`), so one predicate serves every tape.

```text
 theorem                 each crash state of each visited world
 repairLaw_model_always  reopens the store with a durable watermark at most some b and backs
                         b, or shows the torn image of the commit of repair_to (RepTorn of
                         the world of the call), and backs the retained size and every
                         position up to it that every crash state of the world of the call
                         backed
 sync_safe_always        reopens the store with a durable watermark at most some b and backs
                         b, and backs k, the position the blob set knew durable before the
                         call
```

In a visited world the position `b` is chosen for each crash state. One position for every
crash state of a world is claimed at the outcomes only. The floor, the retained size of the
repair and `k` of the sync, is common to all. Both start from a well formed disk (`RestH`,
`Rest`), so every visited world has one (`R3Main.always_wellFormed`).
`repairLaw_model_always` and the tape lemmas it needs are in `FixedJournalR3RepairAlways.lean`,
below `R3Pub.publish_spec`, which uses them.
-/

namespace Commonware.Proofs.FixedJournal.R3MainAlways

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W Commonware.Proofs.FixedJournal.R3R
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model (Backed Holds SyncReady SyncCrc TailAt Knows)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-! ## What does not read the oracle

The tape lemmas of `repair_to` are in `FixedJournalR3RepairAlways.lean`.
-/

section tape

variable {w : World} (τ : Nat → Nat)

/-- The precondition of `Inner::sync` does not read the oracle. -/
theorem syncReady_withTape
    {j : Inner Storage A} {k : U64} (h : SyncReady G lo home j k w) :
    SyncReady G lo home j k (w.withTape τ) := by
  obtain ⟨hn, hf, hs, hhist, hout, hta, g, ht, hk⟩ := h.holds
  exact ⟨⟨⟨h.rest.rest.idle, ⟨h.rest.rest.fresh.done, h.rest.rest.fresh.pending⟩,
      h.rest.rest.links⟩, h.rest.wf, h.rest.out⟩, h.part,
    storeLive_withTape τ h.live h.rest.rest.fresh, h.home, h.room, h.keys,
    ⟨hn, hf, hs, hhist.of_cells rfl, hout, hta.of_cells rfl, g,
      { ht with inv := inv_withTape τ ht.inv }, hk⟩,
    h.apart.keep (Buf.CellsOut.of_cells rfl) rfl rfl rfl hhist.pages⟩

/-- The checksum proviso of the commit of `Inner::sync` does not read the oracle. -/
theorem syncCrc_withTape
    {j : Inner Storage A} {k : U64} (hr : SyncReady G lo home j k w)
    (h : SyncCrc j w) : SyncCrc j (w.withTape τ) := by
  have he : ∀ i, i < 2 → copiesOf (w.withTape τ)
      (persistS (storeContract 0) j.checkpoint j.perBlob j.bounds.start
        j.bounds.«end»).metadata._0 i =
      copiesOf w (persistS (storeContract 0) j.checkpoint j.perBlob j.bounds.start
        j.bounds.«end»).metadata._0 i := fun i hi => by
    rw [(R3TornDisk.persistS_copies (n := 0) _ _ _ _ (w.withTape τ)).2,
      (R3TornDisk.persistS_copies (n := 0) _ _ _ _ w).2]
    exact copiesOf_withTape τ hr.live hi
  intro d hd
  refine h d ?_
  have ht := tgt_lt_two (persistS (storeContract 0) j.checkpoint j.perBlob
    j.bounds.start j.bounds.«end»).metadata._0
  have h1 : 1 - tgt (persistS (storeContract 0) j.checkpoint j.perBlob
    j.bounds.start j.bounds.«end»).metadata._0 < 2 := by omega
  revert hd
  simp only [storeContract_torn]
  show CollisionAt _ _ d → CollisionAt _ _ d
  simp only [CollisionAt, he _ ht, he _ h1]
  exact id

end tape

/-! ## The lift -/

/-- A `wp` statement whose two clauses agree, at every oracle tape, lifts to a death at any
point: from a world with a well formed disk, each crash state of each visited world meets
`I` (`R3Pub.always_of_tapes`). -/
theorem always_of_tapes {α : Type} {m : M α} {I : Disk → Prop} {w : World}
    {R : (Nat → Nat) → World → Prop}
    (hwp : ∀ τ, wp m { ok := fun _ w' => R τ w', crash := R τ } (w.withTape τ))
    (hR : ∀ τ w', R τ w' → CrashSafe I w') (hwf : w.disk.WellFormed) :
    M.Always m (CrashSafe I) w :=
  R3Pub.always_of_tapes hwp hR hwf

/-! ## `Inner::sync` under the checksum proviso -/

/--
The generated `Inner::sync`, awaited, with the checksum proviso of its commit: wherever it
stops, and at a death at any point, every crash state reopens the checkpoint store with a
durable watermark at most a position its blobs back.

Premises: those of `Journal.Model.sync_safe`. `SyncReady`, the checksum proviso
`SyncCrc` of the one commit, a durable watermark of at most `k` in every crash state of
the starting world, and every crash state of the starting world reopens the store. The size
clause of the reopen premise, each copy shorter than 2^63 bytes, holds on every crash state of
a reachable disk (`opens_iff_of_sizeOk`).
Outcomes. Ok or Err: `Safe` (one position for every crash state) in the world of the return,
and every crash state backs `k`, the position the blob set knew durable before the call.
Panic: never. Crash: the same in the world of the crash. Divergence: never. A death at any
point, also between two waits: each crash state of each visited world reopens the store with a
durable watermark at most some position it backs, and backs `k`. There the position is chosen
for each crash state, `k` is common to all. No crash state is exempt, so the position bounds
the watermark of each. A disk without the journal's blobs fails this claim once an item lies
below `k` (`wipedDisk_floor`).
-/
theorem sync_safe_always
    (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) (hcrc : SyncCrc j w)
    (hwm : CrashSafe (fun d => WmLe ((storeContract 0).durable home d) k) w)
    (hop : CrashSafe (Opens home.partition) w) :
    wp (do let fut ← Inner.sync j; Future.await fut)
      { ok := fun _ w' =>
          Journal.Model.Safe G lo home w' ∧ CrashSafe (fun d => Backed G lo d k) w',
        crash := fun w' =>
          Journal.Model.Safe G lo home w' ∧ CrashSafe (fun d => Backed G lo d k) w' } w ∧
    M.Always (do let fut ← Inner.sync j; Future.await fut)
      (CrashSafe (fun d => Opens home.partition d ∧ Backed G lo d k ∧
        ∃ b : U64, WmLe ((storeContract 0).durable home d) b ∧ Backed G lo d b)) w := by
  refine ⟨Journal.Model.sync_safe j k hr hcrc hwm hop, always_of_tapes
    (fun τ => Journal.Model.sync_safe j k (syncReady_withTape τ hr) (syncCrc_withTape τ hr hcrc)
      hwm hop) ?_ hr.rest.wf⟩
  rintro τ w' ⟨⟨⟨b, hwm', hbk⟩, hop'⟩, hk⟩ d hd
  exact ⟨hop' d hd, hk d hd, b, hwm' d hd, hbk d hd⟩

/-- A disk whose journal was wiped: the two checkpoint copies are empty and no blob of the
journal is linked. -/
def wipedDisk (part : String) : Disk := diskWith2 part #[] #[]

/--
The floor `k` of `sync_safe_always` is what rejects a disk that lost the journal. On the
wiped disk (`wipedDisk`) the store reopens with no watermark, so the claim without the
floor holds with the position 0. The claim with the floor fails as soon as an item of blob
`lo` lies below `k`: that blob is not on the disk.

Premises: the blob partition is not the partition of the store (`SyncReady` asks it), and
`lo * perBlob < k`. Outcomes: a statement about one disk, no run.
-/
theorem wipedDisk_floor
    (hpart : G.part ≠ home.partition) {k : U64}
    (hk : lo * G.perBlob < k.toNat) :
    (Opens home.partition (wipedDisk home.partition) ∧
      ∃ b : U64, WmLe ((storeContract 0).durable home (wipedDisk home.partition)) b ∧
        Backed G lo (wipedDisk home.partition) b) ∧
    ¬(Opens home.partition (wipedDisk home.partition) ∧
      Backed G lo (wipedDisk home.partition) k ∧
      ∃ b : U64, WmLe ((storeContract 0).durable home (wipedDisk home.partition)) b ∧
        Backed G lo (wipedDisk home.partition) b) := by
  obtain ⟨h0, h1⟩ := copyBytes_diskWith2 home.partition #[] #[]
  have hop : Opens home.partition (wipedDisk home.partition) := by
    refine ⟨by rw [wipedDisk, h0, h1]; simp [reopenOf, image_empty], fun i hi => ?_⟩
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
    · rw [wipedDisk, h0, copyOf_empty]; exact ⟨by decide, by decide⟩
    · rw [wipedDisk, h1, copyOf_empty]; exact ⟨by decide, by decide⟩
  refine ⟨⟨hop, 0, fun wm hwm => ?_, R3Pub.backed_zero _⟩, fun ⟨_, hb, _⟩ => ?_⟩
  · rw [R3Reboot.durable_store] at hwm
    simp only [Metadata.Real.durableOf, wipedDisk, h0, h1, copyOf_empty, Metadata.Real.pick,
      Checkpoint.wmOf, Checkpoint.u64Of, Commonware.Std.Collections.lookup] at hwm
    cases hwm
  · obtain ⟨id, g, hg, hn, -⟩ := hb lo (Nat.le_refl _) hk
    have hmem : g ∈ (wipedDisk home.partition).files := List.mem_of_getElem? hg
    simp only [wipedDisk, diskWith2, List.mem_cons, List.not_mem_nil, or_false] at hmem
    rcases hmem with rfl | rfl <;> simp at hn <;> exact hpart hn.1.symm

end Commonware.Proofs.FixedJournal.R3MainAlways
