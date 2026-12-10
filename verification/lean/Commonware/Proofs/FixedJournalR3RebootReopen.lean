import Commonware.Proofs.MetadataRealReopen
import Commonware.Proofs.FixedJournalR3Reboot
import Commonware.Proofs.FixedJournalR3PubInit
import Commonware.Proofs.Glue.JournalModelSync

/-!
# The reboot predicate and the journal invariants ask that the checkpoint store reopens

`Metadata::init` returns `Error::Corruption` when both copies fail validation
(storage.rs:109-113), and `durableOf` shows no entries on such a disk
(`durableOf_not_reopen`). The store part `StoreD` of the reboot predicate, the journal
invariant `R3Pub.InvD` and the predicates `R3Pub.Safe` and `Journal.Model.Safe` ask `Opens`:
a reopen of the store returns a handle. So a disk on which both copies fail validation meets
none of them, though it shows no watermark.

```text
 disk                         reopenOf  StoreD  Reboot  InvD  R3Pub.Safe  Model.Safe
 both copies fail validation  corrupt   no      no      no    no          no
                                        corrupt_not_storeD  corrupt_not_invD_safe
```

The commits and the open of the checkpoint keep `Opens` in every crash state up to their
exceptions (`sync_opens`, `opens_commit`, `opens_open`), because a live handle keeps two
copies that load (`ValidAt.loads`) and a commit rewrites one of them. Steps that write no
copy keep the bytes of both copies (`QuietStep`, `HomeKept`).
-/

namespace Commonware.Proofs.FixedJournal.R3Reboot

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata.Real

/--
A disk on which both copies of the checkpoint store fail validation, where a reopen returns
`Error::Corruption`, meets neither the store part nor the reboot predicate.

Premises: none.
-/
theorem corrupt_not_storeD (n : Nat) (part : String) :
    ∃ d : Disk, reopenOf (copyBytes d part 0) (copyBytes d part 1) = .corrupt ∧
      ¬StoreD n part d ∧ ∀ Bk, ¬RebootWith Bk n part d := by
  obtain ⟨h0, h1⟩ := copyBytes_diskWith2 part #[0] #[0]
  have hc : reopenOf (copyBytes (diskWith2 part #[0] #[0]) part 0)
      (copyBytes (diskWith2 part #[0] #[0]) part 1) = .corrupt := by
    rw [h0, h1]
    simp [reopenOf, image_short]
  exact ⟨_, hc, fun h => h.opens.1 hc, fun _ h => h.1.opens.1 hc⟩

/--
The journal invariants say that the checkpoint store reopens. A disk on which both copies
fail validation, where a reopen returns `Error::Corruption`, does not meet `R3Pub.InvD`, and
the world that reboots from it meets neither `R3Pub.Safe` nor `Journal.Model.Safe`, though
the disk shows no watermark.

Premises: none.
-/
theorem corrupt_not_invD_safe
    (n : Nat) (G : LawsW.Geom) (lo : Nat)
    (home : commonware_storage.metadata.Config Unit) (tape : Nat → Nat) :
    ∃ d : Disk, reopenOf (copyBytes d home.partition 0) (copyBytes d home.partition 1) =
        .corrupt ∧ ¬R3Pub.InvD n G lo home d ∧ ¬R3Pub.Safe n G lo home (reboot d tape) ∧
        ¬Journal.Model.Safe G lo home (reboot d tape) := by
  let d := diskWith2 home.partition #[0] #[0]
  obtain ⟨h0, h1⟩ := copyBytes_diskWith2 home.partition #[0] #[0]
  have hcor : reopenOf (copyBytes d home.partition 0) (copyBytes d home.partition 1) =
      .corrupt := by
    rw [h0, h1]
    simp [reopenOf, image_short]
  have hcb : ∀ d', crashStates (reboot d tape) d' → ∀ i,
      copyBytes d' home.partition i = copyBytes d home.partition i := by
    intro d' hd' i
    rcases hd' with ⟨r, c, cuts, pick, bare, parts, hperm, rfl⟩
    have hnil : r = [] :=
      (List.Perm.nil_eq (by simpa [reboot, inflight] using hperm.symm)).symm
    subst hnil
    have hfiles : (Disk.crash cuts pick bare parts
        (Disk.interruptAll [] c (reboot d tape).disk)).files = d.files := by
      simp [Disk.crash, Disk.interruptAll, reboot, Disk.reboot, Disk.mapFiles, d, diskWith2,
        File.crash, File.resolve, File.bare, List.mapIdx, List.mapIdx.go]
    simp [copyBytes, Disk.find, Disk.lookup, hfiles]
  have hnot : ¬CrashSafe (Opens home.partition) (reboot d tape) := fun h => by
    obtain ⟨d1, hd1⟩ := crashed_exists (reboot d tape).disk
    have hc1 : crashStates (reboot d tape) d1 := (crashStates_idle rfl _).mpr hd1
    have ho := (h d1 hc1).1
    rw [hcb d1 hc1 0, hcb d1 hc1 1] at ho
    exact ho hcor
  exact ⟨d, hcor, fun h => h.1.1 hcor, fun h => hnot h.2, fun h => hnot h.2⟩

end Commonware.Proofs.FixedJournal.R3Reboot
