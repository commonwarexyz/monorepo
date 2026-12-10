import Commonware.Proofs.FixedJournalR3Main
import Commonware.Proofs.FixedJournalR3RebootReopen
import Commonware.Runtime.ErrorExactLaws

/-!
# The exceptions of the journal statements are facts about the crash disk

A journal statement exempts the crash states that show an exception of one of its commits:
a torn image of the commit that verifies (`TornView`), or a stopped reset of a copy
(`StopView`). An exception is a predicate on the two checkpoint copies of the crash disk
itself, never on the entries a reopen loads from it.

```text
 exception     the copies of the exempt crash disk
 TornView s w  target copy: a torn image of the next commit of s that verifies, no copy,
               and decides the reopen (does not decode, or wins the version race)
               other copy: the bytes s keeps for it in w (the commit does not write it)
 StopView      a copy that failed validation cut to a prefix that verifies, the other copy
               unchanged, from a crash state of the world before the open
```

So a crash state differs from an old or new one of the commit only in the target copy.
`SafeOr` and `JSafeOr` never exempt the blobs of the journal: they ask that they back one
position in every crash state, at least the durable watermark of every crash state that is
not exempt and records no clear (`JSafeOr.backed_wm`), and the floor that the statement
names from the world before its step. So a disk with no journal blob is exempt at no floor
above the first item of blob `lo` (`jSafeOr_no_blob_fails`, `jCrashAbove_no_blob_fails`).
The per-disk `JCrash` claims nothing of an exempt crash state, its blobs included: the
statements state `JCrashAbove`, which adds the floor. A disk that fails `JCrash` is a crash
state of no world that meets `JSafeOr` (`not_jSafeOr`). The
exceptions of recovery are commits of the run itself, so a run from a world that records no
clear target is exempt by no torn `finish_clear` commit (`initTorn_no_clear`), and a run from
a world none of whose crash states pairs an empty copy 1 with a copy 0 that fails validation
(a fresh store, or one that has written copy 1) is exempt at no disk whose copy 1 is empty
(`initTorn_empty1`), the last two disks below among them (`initTorn_worst_disks`). A copy
shorter than 12 bytes never verifies, so a disk whose two copies are short is exempt by no
exception. The tests take three disks:

```text
 disk                                     Opens  exempt by           fails
 both copies #[0]                         no     nothing             JCrash, SafeOr, SyncD,
 (reopen: Error::Corruption)                                         JSafeOr for every exception
                                                                     (corrupt_fails)
 copy 0 claims watermark 999999999,       yes    a commit of a       JCrash, SafeOr of
 copy 1 empty, no journal blob                   handle that is not  every other commit
                                                 well formed and     (fake_fails)
                                                 keeps an empty
                                                 copy 1
 copy 0 of version u64::MAX, copy 1       no     nothing             InvD, R3Pub.Safe,
 empty (Metadata::init panics)                                       Model.Safe (vermax_fails)
```

`worst_disks_fail` restates the first two rows for a commit whose torn image collides and
decides a reopen, the case in which every disk met these predicates while the exception was
read from the loaded entries. `initTorn_nontrivial` and `pubTorn_nontrivial` do the same for
the exceptions of recovery and of an unbounded `publish`.
-/

namespace Commonware.Proofs.FixedJournal.R3TornDisk

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal (WmLe)
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.R3Pub
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-! ## Short copies show no exception -/

theorem not_verifies_short {b : Bytes} (h : b.size < 12) : ¬Verifies b :=
  fun hv => absurd hv.1 (by omega)

/-- Copies that both fail the checksum test show the torn image of no commit. -/
theorem tornView_short {s : Store} {w : World} {c : Bytes × Bytes}
    (h0 : ¬Verifies c.1) (h1 : ¬Verifies c.2) : ¬TornView s w c := by
  rintro ⟨hc, -⟩
  have hv := hc.verifies
  unfold copyIn at hv
  split at hv
  · exact h0 hv
  · exact h1 hv

/-- Copies that both fail the checksum test are no stopped reset. -/
theorem stopView_short {part : String} {w : World} {c : Bytes × Bytes}
    (h0 : ¬Verifies c.1) (h1 : ¬Verifies c.2) : ¬StopView part w c := by
  rintro ⟨d, d', -, ⟨i, hi, -, m, -, -, -, hv, -⟩, rfl⟩
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
  · exact h0 hv
  · exact h1 hv

theorem openTorn_short
    {cfg : JCfg} {cp : Checkpoint Storage} {w : World} {c : Bytes × Bytes}
    (h0 : ¬Verifies c.1) (h1 : ¬Verifies c.2) : ¬OpenTorn n cfg cp w c :=
  fun ⟨_, _, h⟩ => tornView_short h0 h1 h

theorem repTorn_short
    {r : Recovery Storage A} {ms : U64} {w : World} {c : Bytes × Bytes}
    (h0 : ¬Verifies c.1) (h1 : ¬Verifies c.2) : ¬RepTorn n r ms w c :=
  tornView_short h0 h1

theorem pubTorn_short
    [commonware_codec.codec.FixedSize A] {r : Recovery Storage A} {ms : U64}
    {w : World} {c : Bytes × Bytes}
    (h0 : ¬Verifies c.1) (h1 : ¬Verifies c.2) : ¬PubTorn n G lo home r ms w c := by
  rintro (h | ⟨-, _, _, -, -, h⟩)
  · exact repTorn_short h0 h1 h
  · exact tornView_short h0 h1 h

theorem initTorn_short
    [commonware_codec.codec.FixedSize A]
    {ctx : Storage} {cfg : JCfg} {w : World}
    {c : Bytes × Bytes} (h0 : ¬Verifies c.1) (h1 : ¬Verifies c.2) :
    ¬InitTorn (A := A) n home ctx cfg w c := by
  rintro (h | ⟨_, _, _, -, -, -, h⟩ | ⟨_, _, _, _, _, -, -, -, -, -, h⟩)
  · exact stopView_short h0 h1 h
  · exact openTorn_short h0 h1 h
  · exact repTorn_short h0 h1 h

/-! ## A reboot of a disk with two copies -/

/-- Every crash state of the reboot of the disk with two copies has its files. -/
theorem reboot_files {part : String} {c0 c1 : Bytes} {tape : Nat → Nat} {d' : Disk}
    (hd : crashStates (reboot (diskWith2 part c0 c1) tape) d') :
    d'.files = (diskWith2 part c0 c1).files := by
  rcases hd with ⟨r, c, cuts, pick, bare, parts, hperm, rfl⟩
  have hnil : r = [] :=
    (List.Perm.nil_eq (by simpa [reboot, inflight] using hperm.symm)).symm
  subst hnil
  simp [Disk.crash, Disk.interruptAll, reboot, Disk.reboot, Disk.mapFiles, diskWith2,
    File.crash, File.resolve, File.bare, List.mapIdx, List.mapIdx.go]

theorem copyBytes_files {part : String} {d d' : Disk} (h : d'.files = d.files) (i : Nat) :
    copyBytes d' part i = copyBytes d part i := by
  simp [copyBytes, Disk.find, Disk.lookup, h]

/-- The reboot of the disk with two copies has a crash state, with the files of that disk. -/
theorem reboot_crash (part : String) (c0 c1 : Bytes) (tape : Nat → Nat) :
    ∃ d', crashStates (reboot (diskWith2 part c0 c1) tape) d' ∧
      d'.files = (diskWith2 part c0 c1).files := by
  obtain ⟨d1, hd1⟩ := crashed_exists (reboot (diskWith2 part c0 c1) tape).disk
  have hc1 : crashStates (reboot (diskWith2 part c0 c1) tape) d1 :=
    (crashStates_idle rfl _).mpr hd1
  exact ⟨d1, hc1, reboot_files hc1⟩

theorem copiesView_files {part : String} {d d' : Disk} (h : d'.files = d.files) :
    copiesView part d' = copiesView part d := by
  simp only [copiesView, copyBytes_files h]

/-! ## Predicates that an exception does not satisfy for a disk -/

/-- A disk that does not reopen, whose copies show no exception of `T`, meets no journal
invariant up to `T`. -/
theorem not_invDOr
    {T : Bytes × Bytes → Prop} {d : Disk} (ho : ¬Opens home.partition d)
    (hT : ¬T (copiesView home.partition d)) : ¬InvDOr n G lo home T d :=
  fun h => h.elim (fun h => ho h.1) hT

/-- The reboot of a disk with two copies that does not reopen, whose copies show no
exception of `T`, is no world where the checkpoint is safe up to `T`, above any floor. -/
theorem not_safeOr_reboot
    {T : Bytes × Bytes → Prop} {c0 c1 : Bytes} {p : U64} (tape : Nat → Nat)
    (ho : ¬Opens home.partition (diskWith2 home.partition c0 c1))
    (hT : ¬T (copiesView home.partition (diskWith2 home.partition c0 c1))) :
    ¬SafeOr n G lo home T p (reboot (diskWith2 home.partition c0 c1) tape) := by
  rintro ⟨-, hop, -⟩
  obtain ⟨d1, hc1, hf⟩ := reboot_crash home.partition c0 c1 tape
  have he := copiesView_files (part := home.partition) hf
  rcases hop d1 hc1 with h | h
  · exact ho ((opens_copies he).mp h)
  · exact hT (he ▸ h)

/-! ## Both copies fail validation -/

/-- The disk of partition `part` whose two copies are the byte 0: both fail validation, and
a reopen returns `Error::Corruption` (storage.rs:109-113). -/
def corruptDisk (part : String) : Disk := diskWith2 part #[0] #[0]

theorem corrupt_reopen (part : String) :
    reopenOf (copyBytes (corruptDisk part) part 0) (copyBytes (corruptDisk part) part 1) =
      .corrupt := by
  obtain ⟨h0, h1⟩ := copyBytes_diskWith2 part #[0] #[0]
  unfold corruptDisk
  rw [h0, h1]
  simp [reopenOf, image_short]

theorem corrupt_short (part : String) :
    ¬Verifies (copiesView part (corruptDisk part)).1 ∧
      ¬Verifies (copiesView part (corruptDisk part)).2 := by
  obtain ⟨h0, h1⟩ := copyBytes_diskWith2 part #[0] #[0]
  unfold corruptDisk copiesView
  rw [h0, h1]
  exact ⟨not_verifies_short (by decide), not_verifies_short (by decide)⟩

/--
A disk on which both checkpoint copies fail validation is exempt by no exception, so it meets
no crash predicate of the journal statements, whatever commit they name, also one whose torn
image collides.

Premises: none. The disk is `corruptDisk`: copies `#[0]` and `#[0]`, a reopen returns
`Error::Corruption`. It fails `JCrash` up to `TornView` (sync) and up to `InitTorn`
(recovery), and `SyncD` (every visited world of `sync_model`). The world that reboots from
it fails `SafeOr` up to `TornView` (sync, `Recovery::sync`) and up to `PubTorn` (`publish`).
-/
theorem corrupt_fails
    [commonware_codec.codec.FixedSize A]
    (tape : Nat → Nat) :
    reopenOf (copyBytes (corruptDisk home.partition) home.partition 0)
        (copyBytes (corruptDisk home.partition) home.partition 1) = .corrupt ∧
      (∀ s w, ¬R3Main.JCrash n G lo home (TornView s w) (corruptDisk home.partition)) ∧
      (∀ s w p, ¬SafeOr n G lo home (TornView s w) p
        (reboot (corruptDisk home.partition) tape)) ∧
      (∀ ctx cfg w, ¬R3Main.JCrash n G lo home (InitTorn (A := A) n home ctx cfg w)
        (corruptDisk home.partition)) ∧
      (∀ (r : Recovery Storage A) ms w p, ¬SafeOr n G lo home (PubTorn n G lo home r ms w) p
        (reboot (corruptDisk home.partition) tape)) ∧
      (∀ (j : Inner Storage A) k w,
        ¬R3Always.SyncD G lo home j k w (corruptDisk home.partition)) := by
  have hc := corrupt_reopen home.partition
  have ho : ¬Opens home.partition (corruptDisk home.partition) := fun h => h.1 hc
  obtain ⟨h0, h1⟩ := corrupt_short home.partition
  refine ⟨hc, fun s w => not_invDOr ho (tornView_short h0 h1),
    fun s w _ => not_safeOr_reboot tape ho (tornView_short h0 h1),
    fun ctx cfg w => not_invDOr ho (initTorn_short h0 h1),
    fun r ms w _ => not_safeOr_reboot tape ho (pubTorn_short h0 h1), fun j k w h => ?_⟩
  exact h.2.2.elim ho (tornView_short h0 h1)

/-! ## A store that loads a watermark no journal blob backs -/

/-- The disk of partition `part` whose copy 0 holds the entry watermark 999999999 at
version 1 and whose copy 1 is empty. A reopen loads that watermark. It has no journal blob. -/
def fakeDisk (part : String) : Disk := diskWith2 part (encCopy 1 [(3, ⟨999999999⟩)]) #[]

theorem fake_copies (part : String) :
    copyBytes (fakeDisk part) part 0 = encCopy 1 [(3, ⟨999999999⟩)] ∧
      copyBytes (fakeDisk part) part 1 = #[] :=
  copyBytes_diskWith2 part _ _

theorem fake_opens (part : String) : Opens part (fakeDisk part) := by
  obtain ⟨h0, h1⟩ := fake_copies part
  refine ⟨by rw [h0, h1]; simp [reopenOf, image_encCopy, image_empty], fun i hi => ?_⟩
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
  · rw [h0, copyOf_encCopy 1 [(3, ⟨999999999⟩)] (by simp), encCopy_size]
    exact ⟨by decide, by decide⟩
  · rw [h1, copyOf_empty]
    exact ⟨by decide, by decide⟩

theorem fake_durable (part : String) :
    durableOf part (fakeDisk part) = fun k => Commonware.Std.Collections.lookup k
      [((3 : U64), (⟨999999999⟩ : V64))] := by
  obtain ⟨h0, h1⟩ := fake_copies part
  funext k
  unfold Real.durableOf
  rw [h0, h1, copyOf_encCopy 1 [(3, ⟨999999999⟩)] (by simp), copyOf_empty]
  simp [pick]

theorem fake_wm (part : String) : wmOf (durableOf part (fakeDisk part)) = some 999999999 := by
  rw [fake_durable]
  unfold wmOf u64Of
  simp [Commonware.Std.Collections.lookup]
  decide

theorem fake_clear (part : String) : clearOf (durableOf part (fakeDisk part)) = none := by
  rw [fake_durable]
  unfold clearOf u64Of
  simp [Commonware.Std.Collections.lookup]
  decide

/-- A disk with the files of a disk with two copies of another partition backs no item. -/
theorem not_backed_two {part : String} {c0 c1 : Bytes} (hp : G.part ≠ part) {d : Disk}
    (hf : d.files = (diskWith2 part c0 c1).files) {b : U64} (hb1 : 1 ≤ b.toNat) :
    ¬Journal.Model.Backed G 0 d b := by
  intro hb
  obtain ⟨id, g, hg, hn, -⟩ := hb 0 (Nat.le_refl 0) (by simp; omega)
  have hmem := List.mem_of_getElem? hg
  rw [hf] at hmem
  simp only [diskWith2, List.mem_cons, List.not_mem_nil, or_false] at hmem
  rcases hmem with rfl | rfl <;>
    · simp only [Option.some.injEq, BlobName.mk.injEq] at hn
      exact hp hn.1.symm

/-- A disk with the files of a disk with two copies of another partition backs no position
above the first item of blob `lo`: that blob does not exist. -/
theorem not_backed_two_at {part : String} {c0 c1 : Bytes} (hp : G.part ≠ part) {d : Disk}
    (hf : d.files = (diskWith2 part c0 c1).files) {b : U64} (hb : lo * G.perBlob < b.toNat) :
    ¬Journal.Model.Backed G lo d b := by
  intro hbk
  obtain ⟨id, g, hg, hn, -⟩ := hbk lo (Nat.le_refl lo) hb
  have hmem := List.mem_of_getElem? hg
  rw [hf] at hmem
  simp only [diskWith2, List.mem_cons, List.not_mem_nil, or_false] at hmem
  rcases hmem with rfl | rfl <;>
    · simp only [Option.some.injEq, BlobName.mk.injEq] at hn
      exact hp hn.1.symm

/-! ## The floor is not exempt -/

/--
An exempt crash state keeps the floor: the reboot of a disk with no journal blob meets
`JSafeOr` and `SafeOr` above no floor past the first item of blob `lo`, whatever the
exception `T` and whatever the copies. The floor of `sync_safe_model` is `k`, the position
the journal knew durable, the floor of `journal_recovery` the durable watermark the rebooted
disk shows.

Premises: the journal blobs lie in a partition other than the checkpoint's, and the floor `p`
lies past the first item of blob `lo`. A statement about predicates, no outcomes.
-/
theorem jSafeOr_no_blob_fails
    (hp : G.part ≠ home.partition) {T : Bytes × Bytes → Prop}
    (c0 c1 : Bytes) (tape : Nat → Nat) {p : U64} (hlo : lo * G.perBlob < p.toNat) :
    ¬JSafeOr n G lo home T p (reboot (diskWith2 home.partition c0 c1) tape) ∧
      ¬SafeOr n G lo home T p (reboot (diskWith2 home.partition c0 c1) tape) := by
  obtain ⟨d1, hc1, hf⟩ := reboot_crash home.partition c0 c1 tape
  exact ⟨fun h => not_backed_two_at hp hf hlo (h.2 d1 hc1),
    fun h => not_backed_two_at hp hf hlo (h.2.2 d1 hc1)⟩

/-- The per-disk form: a disk with no journal blob meets `JCrashAbove` at no floor past the
first item of blob `lo`, whatever the exception. Premises as `jSafeOr_no_blob_fails`. -/
theorem jCrashAbove_no_blob_fails
    (hp : G.part ≠ home.partition) {T : Bytes × Bytes → Prop}
    (c0 c1 : Bytes) {p : U64} (hlo : lo * G.perBlob < p.toNat) :
    ¬R3Main.JCrashAbove n G lo home T p (diskWith2 home.partition c0 c1) :=
  fun h => not_backed_two_at hp rfl hlo h.1

/-- A watermark at most `b` of the fake disk puts `b` at 999999999 or above. -/
theorem fake_wmLe {part : String} {b : U64} (h : WmLe (durableOf part (fakeDisk part)) b) :
    1 ≤ b.toNat := by
  have := h _ (fake_wm part)
  simp only [R3Reboot.toInt_u64] at this
  have h9 : (999999999 : U64).toNat = 999999999 := rfl
  omega

theorem fake_view (part : String) :
    copiesView part (fakeDisk part) = (encCopy 1 [(3, ⟨999999999⟩)], #[]) := by
  obtain ⟨h0, h1⟩ := fake_copies part
  simp only [copiesView, h0, h1]

/-- The fake disk meets no journal invariant when the journal blobs are in another partition:
no blob backs its watermark and it records no clear. -/
theorem fake_not_invD
    (hp : G.part ≠ home.partition) :
    ¬InvD n G 0 home (fakeDisk home.partition) := by
  intro hi
  rcases hi.2 with ⟨b, hwm, hbk⟩ | ⟨t, ht, -⟩
  · exact not_backed_two hp rfl (fake_wmLe hwm) hbk
  · rw [show dur n home (fakeDisk home.partition) = durableOf home.partition _ from rfl,
      fake_clear] at ht
    cases ht

/-- Copies whose copy 1 is empty show the torn image of no commit of a handle that keeps a
nonempty copy 1: an empty copy does not verify, so it is not the target, and it is not the
copy the handle keeps. -/
theorem not_tornView_empty1 {s : Store} {w : World} {c0 : Bytes}
    (hun : copiesOf w s._0 1 ≠ #[]) : ¬TornView s w (c0, #[]) := by
  rintro ⟨hc, ho, -⟩
  rcases (by have := tgt_lt_two s._0; omega : tgt s._0 = 0 ∨ tgt s._0 = 1) with h | h
  · rw [h] at ho
    exact hun (by simpa [copyIn] using ho.symm)
  · have hv := hc.verifies
    rw [h] at hv
    simp [copyIn] at hv
    exact not_verifies_short (by decide) hv

/-- Copies whose copy 1 is empty show the torn image of no commit of a handle `s` that has the
target and the copy 1 of a handle `s'` well formed in `w`. An empty copy does not verify, so
it is not the target. A nonempty copy 1 of `s'` is not the copy 1 shown. An empty one loads as
version 0, so the cursor of `s'` is copy 0 (a tie keeps copy 0) and copy 1 is the target. -/
theorem not_tornView_valid_empty1 {s : Store} {s' : InnerS} {w : World} {c0 : Bytes}
    (hv : Valid w s') (ht : tgt s._0 = tgt s') (hc : copiesOf w s._0 1 = copiesOf w s' 1) :
    ¬TornView s w (c0, #[]) := by
  by_cases hun : copiesOf w s' 1 = #[]
  · rintro ⟨hcol, -, -⟩
    have h0 : (copy s' 1).version = 0 := by
      rw [← hv.ver 1 (by decide), hun, copyOf_empty]
    have hcur : cur s' = 0 := by
      have hw := hv.wins
      by_cases hne : cur s' = 0
      · exact hne
      · rw [if_neg hne, h0] at hw
        exact absurd hw (by simp [UInt64.lt_iff_toNat_lt])
    have hver := hcol.verifies
    rw [ht] at hver
    unfold tgt at hver
    rw [hcur] at hver
    simp [copyIn] at hver
    exact not_verifies_short (by decide) hver
  · exact not_tornView_empty1 (by rw [hc]; exact hun)

/-- Copies whose copy 1 is empty show the torn image of no commit of a handle that is well
formed in `w` or keeps a nonempty copy 1 there. -/
theorem not_tornView_empty1_or {s : Store} {w : World} {c0 : Bytes}
    (h : Valid w s._0 ∨ copiesOf w s._0 1 ≠ #[]) : ¬TornView s w (c0, #[]) :=
  h.elim (fun hv => not_tornView_valid_empty1 hv rfl rfl) not_tornView_empty1

/--
A store that reopens with watermark 999999999 over no journal blob meets the crash predicates
of a commit only if the handle of the commit is not well formed and keeps an empty copy 1: it
is exempt by no other commit.

Premises: the journal blobs are in a partition other than the checkpoint's, and the store
handle of the commit is well formed in `w` (`Valid`: every handle the store contract calls
live is) or keeps nonempty bytes for copy 1 there. The disk is `fakeDisk`. It reopens
(`fake_opens`) and loads watermark 999999999 (`fake_wm`), with no journal blob. It fails
`JCrash` up to the torn image of that commit, and the world that reboots from it fails
`SafeOr` up to it.
-/
theorem fake_fails
    (hp : G.part ≠ home.partition) (tape : Nat → Nat) (s : Store) (w : World)
    (hun : Valid w s._0 ∨ copiesOf w s._0 1 ≠ #[]) :
    ¬R3Main.JCrash n G 0 home (TornView s w) (fakeDisk home.partition) ∧
      ∀ p, ¬SafeOr n G 0 home (TornView s w) p (reboot (fakeDisk home.partition) tape) := by
  have hT : ¬TornView s w (copiesView home.partition (fakeDisk home.partition)) := by
    rw [fake_view]
    exact not_tornView_empty1_or hun
  refine ⟨fun h => h.elim (fake_not_invD hp) hT, ?_⟩
  · rintro p ⟨⟨b, hwm, hbk⟩, -⟩
    obtain ⟨d1, hc1, hf⟩ :=
      reboot_crash home.partition (encCopy 1 [(3, ⟨999999999⟩)]) #[] tape
    have he := copiesView_files (part := home.partition) hf
    rcases hwm d1 hc1 with h | h
    · have hd : Real.durableOf home.partition d1 =
          Real.durableOf home.partition (fakeDisk home.partition) := durableOf_copies he
      have h' : WmLe (Real.durableOf home.partition (fakeDisk home.partition)) b := by
        rw [← hd]; exact h
      exact not_backed_two hp hf (fake_wmLe h') (hbk d1 hc1)
    · exact hT (he ▸ h)

/-! ## A copy of version u64::MAX -/

/-- The disk of partition `part` whose copy 0 has version `u64::MAX` and no entry, and whose
copy 1 is empty. `Metadata::init` loads copy 0 and panics on `next_version`
(storage.rs:126). -/
def vermaxDisk (part : String) : Disk :=
  diskWith2 part (encCopy (UInt64.ofNat (2 ^ 64 - 1)) []) #[]

/--
A disk on which `Metadata::init` panics, because the copy it loads has version `u64::MAX`,
does not reopen, so it meets neither the journal invariant nor the reboot predicate, and the
world that reboots from it meets neither `R3Pub.Safe` nor `Journal.Model.Safe`. Its copies
decode, so `Error::Corruption` is not why.

Premises: none. The disk is `vermaxDisk`.
-/
theorem vermax_fails (tape : Nat → Nat) :
    reopenOf (copyBytes (vermaxDisk home.partition) home.partition 0)
        (copyBytes (vermaxDisk home.partition) home.partition 1) ≠ .corrupt ∧
      ¬Opens home.partition (vermaxDisk home.partition) ∧
      ¬InvD n G lo home (vermaxDisk home.partition) ∧
      ¬R3Reboot.StoreD n home.partition (vermaxDisk home.partition) ∧
      ¬Safe n G lo home (reboot (vermaxDisk home.partition) tape) ∧
      ¬Journal.Model.Safe G lo home (reboot (vermaxDisk home.partition) tape) := by
  obtain ⟨h0, h1⟩ := copyBytes_diskWith2 home.partition
    (encCopy (UInt64.ofNat (2 ^ 64 - 1)) []) #[]
  have ho : ¬Opens home.partition (vermaxDisk home.partition) := by
    intro h
    have hr := (h.2 0 (by decide)).2
    unfold vermaxDisk at hr
    rw [h0, copyOf_encCopy _ [] (by simp)] at hr
    exact absurd hr (by decide)
  have hnot : ¬CrashSafe (Opens home.partition) (reboot (vermaxDisk home.partition) tape) := by
    intro h
    obtain ⟨d1, hc1, hf⟩ := reboot_crash home.partition
      (encCopy (UInt64.ofNat (2 ^ 64 - 1)) []) #[] tape
    exact ho ((opens_copies (copiesView_files (part := home.partition) hf)).mp (h d1 hc1))
  refine ⟨?_, ho, fun h => ho h.1, fun h => ho h.opens, fun h => hnot h.2, fun h => hnot h.2⟩
  unfold vermaxDisk
  rw [h0, h1]
  simp [reopenOf, image_encCopy, image_empty]

/-! ## The exceptions of recovery are commits of this run -/

/--
A run of `Inner::init` from a world none of whose crash states records a clear target is
exempt by no torn `finish_clear` commit: the checkpoint that its own `Checkpoint::open`
returns stages no clear target. A crash state of such a run is exempt only by a stopped
reset or by a torn commit of `repair_to` on the recovery that its own `Recovery::open`
returns, which meets `Opened`.

Premises: those of `Checkpoint::open` (`checkpoint_open_all`): room for two commits, a store
that admits an open (`Openable`), a world at rest, a blob partition other than the store's.
No crash state of `w` records a clear target (`fakeDisk` records none: `fake_clear`).
-/
theorem initTorn_no_clear
    [commonware_codec.codec.FixedSize A]
    (hn : 2 ≤ n) {cfg : JCfg} {ctx : Storage}
    {w : World} (hpart : G.part ≠ (homeOf cfg.partition).partition)
    (ho : (storeContract n).Openable (homeOf cfg.partition) w)
    (hr : Journal.Model.Rest (homeOf cfg.partition) w)
    (hnc : CrashSafe (fun d => clearOf (dur n (homeOf cfg.partition) d) = none) w)
    {c : Bytes × Bytes} (h : InitTorn (A := A) n (homeOf cfg.partition) ctx cfg w c) :
    StopView (homeOf cfg.partition).partition w c ∨
      ∃ ctx' cp w₁, ∃ (r : Recovery Storage A) (w₂ : World),
        commonware_runtime.Supervisor.child ctx "meta" = pure ctx' ∧
        (Checkpoint.«open».closure_0 ctx' cfg.partition).result w = .ok (.Ok cp) w₁ ∧
        (Recovery.«open».closure_0 (A := A) ctx cfg cp none).result w₁ = .ok (.Ok r) w₂ ∧
        Opened n (fun _ _ _ => True) cp r w₂ ∧ RepTorn n r (18446744073709551615 : U64) w₂ c := by
  rcases h with h | ⟨ctx', cp, w₁, -, hres, -, t, ht, -⟩ |
    ⟨ctx', cp, w₁, r, w₂, hc, h1, h2, -, hop, h⟩
  · exact .inl h
  · exfalso
    have hok := wp_ok_of_result
      (checkpoint_open_all (G := G) (lo := 0) hpart ctx' w ho hr) hres
    obtain ⟨⟨⟨⟨hopened, -⟩, -⟩, -⟩, -⟩ := hok
    obtain ⟨-, -, -, -, d₀, hd₀, hst⟩ := hopened
    have hn₀ : clearOf ((storeContract n).durable (homeOf cfg.partition) d₀) = none :=
      hnc d₀ hd₀
    rw [hst, hn₀] at ht
    cases ht
  · exact .inr ⟨ctx', cp, w₁, r, w₂, hc, h1, h2, hop, h⟩

/-! ## The audit's worst disks, for a commit whose torn image collides -/

/--
For a commit whose torn image collides and decides a reopen, the exception is not empty, and
still neither the disk whose two copies fail validation nor the disk that claims watermark
999999999 over no journal blob meets the crash predicates of the sync statements up to it.

Premises: a torn image `t` of the next commit of `s` that verifies and is neither copy (the
case `collision_of_affine` shows for every commit that changes 34 or more body bytes), and
that decides a reopen against the copy `s` keeps (`TakesReopen`: it does not decode, or its
version wins), the journal blobs in a partition other than the checkpoint's, and a handle `s`
that is well formed in `w` (`Valid`) or keeps nonempty bytes for copy 1 there.
-/
theorem worst_disks_fail
    (hp : G.part ≠ home.partition) (tape : Nat → Nat) (s : Store)
    (w : World) {t : Bytes} (ht : Collides (oldBytes w s._0) (newBytes s._0) t)
    (hw : TakesReopen (tgt s._0) t (copiesOf w s._0 (1 - tgt s._0)))
    (hun : Valid w s._0 ∨ copiesOf w s._0 1 ≠ #[]) :
    (∃ c, TornView s w c) ∧
      ¬R3Main.JCrash n G 0 home (TornView s w) (corruptDisk home.partition) ∧
      (∀ p, ¬SafeOr n G 0 home (TornView s w) p (reboot (corruptDisk home.partition) tape)) ∧
      ¬R3Main.JCrash n G 0 home (TornView s w) (fakeDisk home.partition) ∧
      ∀ p, ¬SafeOr n G 0 home (TornView s w) p (reboot (fakeDisk home.partition) tape) := by
  have ho : ¬Opens home.partition (corruptDisk home.partition) :=
    fun h => h.1 (corrupt_reopen home.partition)
  obtain ⟨h0, h1⟩ := corrupt_short home.partition
  obtain ⟨hf1, hf2⟩ := fake_fails (n := n) hp tape s w hun
  refine ⟨?_, not_invDOr ho (tornView_short h0 h1), fun _ => not_safeOr_reboot tape ho
    (tornView_short h0 h1), hf1, hf2⟩
  rcases (by have := tgt_lt_two s._0; omega : tgt s._0 = 0 ∨ tgt s._0 = 1) with h | h
  · rw [h] at hw
    exact ⟨(t, copiesOf w s._0 1), by simpa [TornView, copyIn, h] using And.intro ht hw⟩
  · rw [h] at hw
    exact ⟨(copiesOf w s._0 0, t), by simpa [TornView, copyIn, h] using And.intro ht hw⟩

/-! ## The size bound of a reopen -/

/--
A copy of 2^63 bytes or more cannot be read whole, which is why `InitRoom` bounds each copy
below 2^63 bytes. `Metadata::load` reads the whole copy (storage.rs:172-176). For a length of
2^63 bytes or more the read replies `OffsetOverflow`: the length is above `isize::MAX`
(`iouring.rs` physical_offset, `tokio/blob.rs` read_at), so `init` would return that error.
No copy of a reachable disk is that long (`Metadata.Real.copyBytes_size_lt`), so the bound
excludes no crash state of a reachable disk.

Premises: a handle `id` of the disk. A statement about the model storage, no outcomes.
-/
theorem initRoom_size_unreadable {d : Disk} {id : Nat} {f : File} (hf : d.handle? id = some f)
    {len : Nat} (hlen : 2 ^ 63 ≤ len) (mark : Nat) (inflight : List Request)
    (choice : Nat → Nat) :
    d.complete (.read id 0 len) mark none inflight choice = (.bytes (.Err .offsetOverflow), d, 0) :=
  read_offsetOverflow hf (.inr (by unfold bufMax; omega))

/-! ## The exceptions of recovery on a store that keeps copy 1 -/

/-- The store handle whose next commit is the commit of `repair_to` on `r` (`RepTorn`). -/
noncomputable abbrev repStore
    (n : Nat) (r : Recovery Storage A) (ms : U64) : Store :=
  (persistS (storeContract n) r.checkpoint r.cfg.items_per_blob.val r.bounds.start
    (Journal.repairWm r ms)).metadata

/-- Staging `persist` keeps the handle well formed for the same bytes of the copies. -/
theorem persistS_validAt
    (cp : Checkpoint Storage) (ipb b wm : U64) {cb : Copies}
    (hv : ValidAt cp.metadata._0 cb) :
    ValidAt (persistS (storeContract n) cp ipb b wm).metadata._0 cb := by
  have hh : ValidAt (hintS (storeContract n) cp ipb b).metadata._0 cb := by
    unfold hintS
    by_cases hm : isMultiple b ipb = true
    · simp only [hm, ite_true]
      split
      · exact valid_removeS _ _ hv
      · exact hv
    · simp only [hm, Bool.false_eq_true, ite_false]
      split
      · exact valid_putS _ _ _ hv
      · exact hv
  unfold persistS wmS
  split
  · exact valid_putS _ _ _ hh
  · exact hh

theorem vermax_view (part : String) :
    copiesView part (vermaxDisk part) = (encCopy (UInt64.ofNat (2 ^ 64 - 1)) [], #[]) := by
  obtain ⟨h0, h1⟩ := copyBytes_diskWith2 part (encCopy (UInt64.ofNat (2 ^ 64 - 1)) []) #[]
  simp only [copiesView, vermaxDisk, h0, h1]

/-- A stopped reset cuts a copy to a nonempty prefix, so copies with an empty copy 1 are a
stopped reset only of copy 0 of a crash state of `w` whose copy 0 failed validation and whose
copy 1 is empty. A world without such a crash state shows none. -/
theorem not_stopView_empty1 {part : String} {w : World} {c0 : Bytes}
    (hs : CrashSafe (fun d => copyBytes d part 1 = #[] → image (copyBytes d part 0) ≠ .invalid) w) :
    ¬StopView part w (c0, #[]) := by
  rintro ⟨d, d', hd, ⟨i, hi, himg, m, -, -, -, hver, hother⟩, hc⟩
  have hc1 : copyBytes d' part 1 = #[] := congrArg Prod.snd hc
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
  · exact hs d hd (hother.symm.trans hc1) himg
  · rw [hc1] at hver
    exact not_verifies_short (by decide) hver

/-- A crash state whose copy 1 loads with a version other than 0 has a nonempty copy 1. -/
theorem empty1_ok_of_ver {part : String} {w : World}
    (h1 : CrashSafe (fun d => (copyOf (copyBytes d part 1)).1 ≠ 0) w) :
    CrashSafe (fun d => copyBytes d part 1 = #[] → image (copyBytes d part 0) ≠ .invalid) w :=
  fun d hd he => absurd (by rw [he, copyOf_empty]) (h1 d hd)

/--
A run of `Inner::init` from a world none of whose crash states pairs an empty copy 1 of the
store with a copy 0 that fails validation is exempt at no crash state whose copy 1 is empty,
whatever its copy 0. This covers a fresh store (both copies empty) and every store whose
copy 1 loads with a version other than 0 (`empty1_ok_of_ver`):

```text
 StopView   a stopped reset cuts a copy to a nonempty prefix, so it can show an empty copy 1
            only next to a reset copy 0 of a crash state of w with an empty copy 1 and a copy 0
            that failed validation: none (not_stopView_empty1)
 OpenTorn   no clear target is staged: empty (initTorn_no_clear)
 RepTorn    the target copy verifies, so it is not empty. The commit has the target and the
            copies of the checkpoint of the recovery, usable in w2 (Opened.live). If its copy 1
            is empty it loads as version 0, the cursor is copy 0 and copy 1 is the target.
            Otherwise the kept copy 1 is not empty (not_tornView_valid_empty1)
```

Premises: those of `Checkpoint::open` (`checkpoint_open_all`): room for two commits, a store
that admits an open (`Openable`), a world at rest, a blob partition other than the store's.
No crash state of `w` records a clear target. No crash state of `w` has an empty copy 1 and a
copy 0 that fails validation.
-/
theorem initTorn_empty1
    [commonware_codec.codec.FixedSize A]
    (hn : 2 ≤ n) {cfg : JCfg} {ctx : Storage}
    {w : World} (hpart : G.part ≠ (homeOf cfg.partition).partition)
    (ho : (storeContract n).Openable (homeOf cfg.partition) w)
    (hr : Journal.Model.Rest (homeOf cfg.partition) w)
    (hnc : CrashSafe (fun d => clearOf (dur n (homeOf cfg.partition) d) = none) w)
    (hs1 : CrashSafe (fun d => copyBytes d (homeOf cfg.partition).partition 1 = #[] →
      image (copyBytes d (homeOf cfg.partition).partition 0) ≠ .invalid) w)
    (c0 : Bytes) : ¬InitTorn (A := A) n (homeOf cfg.partition) ctx cfg w (c0, #[]) := by
  intro h
  rcases initTorn_no_clear (G := G) hn hpart ho hr hnc h with hst |
    ⟨ctx', cp, w₁, r, w₂, -, -, -, hop, hrep⟩
  · exact not_stopView_empty1 hs1 hst
  · have hl : (storeContract n).Live r.checkpoint.metadata w₂ := hop.live
    obtain ⟨ht, hc⟩ := persistS_copies (n := n) r.checkpoint r.cfg.items_per_blob.val
      r.bounds.start (Journal.repairWm r (18446744073709551615 : U64)) w₂
    exact not_tornView_valid_empty1 hl.1.valid ht (by rw [hc]) hrep

/--
Under the premises of `initTorn_empty1`, neither the disk that claims watermark 999999999
over no journal blob nor the disk whose copy 0 has version `u64::MAX` meets the crash
predicate of recovery up to `InitTorn`: both have an empty copy 1. So neither is a crash state
of a world that meets `JSafeOr` up to `InitTorn` (`not_jSafeOr`), the outcome of
`R3Main.journal_recovery`. This holds for a fresh store and for a store that has written
copy 1 alike.

Premises: those of `initTorn_empty1`. The journal blobs are in a partition other than the
checkpoint's.
-/
theorem initTorn_worst_disks
    [commonware_codec.codec.FixedSize A]
    (hn : 2 ≤ n) {cfg : JCfg} {ctx : Storage}
    {w : World} (hpart : G.part ≠ (homeOf cfg.partition).partition)
    (ho : (storeContract n).Openable (homeOf cfg.partition) w)
    (hr : Journal.Model.Rest (homeOf cfg.partition) w)
    (hnc : CrashSafe (fun d => clearOf (dur n (homeOf cfg.partition) d) = none) w)
    (hs1 : CrashSafe (fun d => copyBytes d (homeOf cfg.partition).partition 1 = #[] →
      image (copyBytes d (homeOf cfg.partition).partition 0) ≠ .invalid) w) :
    ¬R3Main.JCrash n G 0 (homeOf cfg.partition)
        (InitTorn (A := A) n (homeOf cfg.partition) ctx cfg w)
        (fakeDisk (homeOf cfg.partition).partition) ∧
      ¬R3Main.JCrash n G lo (homeOf cfg.partition)
        (InitTorn (A := A) n (homeOf cfg.partition) ctx cfg w)
        (vermaxDisk (homeOf cfg.partition).partition) := by
  have hT := initTorn_empty1 (A := A) (G := G) hn hpart ho hr hnc hs1 (ctx := ctx)
  refine ⟨fun h => h.elim (fake_not_invD hpart) fun ht => ?_, fun h => h.elim
    (fun hi => (vermax_fails (n := n) (G := G) (lo := lo) (fun _ => 0)).2.2.1 hi)
    fun ht => ?_⟩
  · rw [fake_view] at ht
    exact hT _ ht
  · rw [vermax_view] at ht
    exact hT _ ht

/--
The exception `InitTorn` of recovery (`R3Main.journal_recovery`), taken over the runs of all
oracle answers, is the union of their exceptions. With the premises of `initTorn_empty1` for
every tape, it covers neither the disk that claims watermark 999999999 over no journal blob nor
the disk whose copy 0 has version `u64::MAX`.

Premises: those of `initTorn_empty1` at `w.withTape τ` for every `τ`. The journal blobs are in
a partition other than the checkpoint's.
-/
theorem initTorn_tapes_worst_disks
    [commonware_codec.codec.FixedSize A]
    (hn : 2 ≤ n) {cfg : JCfg} {ctx : Storage}
    {w : World} (hpart : G.part ≠ (homeOf cfg.partition).partition)
    (ho : ∀ τ, (storeContract n).Openable (homeOf cfg.partition) (w.withTape τ))
    (hr : ∀ τ, Journal.Model.Rest (homeOf cfg.partition) (w.withTape τ))
    (hnc : ∀ τ, CrashSafe (fun d => clearOf (dur n (homeOf cfg.partition) d) = none)
      (w.withTape τ))
    (hs1 : ∀ τ, CrashSafe (fun d => copyBytes d (homeOf cfg.partition).partition 1 = #[] →
      image (copyBytes d (homeOf cfg.partition).partition 0) ≠ .invalid) (w.withTape τ)) :
    ¬R3Main.JCrash n G 0 (homeOf cfg.partition)
        (fun c => ∃ τ, InitTorn (A := A) n (homeOf cfg.partition) ctx cfg (w.withTape τ) c)
        (fakeDisk (homeOf cfg.partition).partition) ∧
      ¬R3Main.JCrash n G lo (homeOf cfg.partition)
        (fun c => ∃ τ, InitTorn (A := A) n (homeOf cfg.partition) ctx cfg (w.withTape τ) c)
        (vermaxDisk (homeOf cfg.partition).partition) := by
  have hT : ∀ c0, ¬∃ τ, InitTorn (A := A) n (homeOf cfg.partition) ctx cfg (w.withTape τ)
      (c0, #[]) := fun c0 ⟨τ, h⟩ =>
    initTorn_empty1 (A := A) (G := G) hn hpart (ho τ) (hr τ) (hnc τ) (hs1 τ) c0 h
  refine ⟨fun h => h.elim (fake_not_invD hpart) fun ht => ?_, fun h => h.elim
    (fun hi => (vermax_fails (n := n) (G := G) (lo := lo) (fun _ => 0)).2.2.1 hi)
    fun ht => ?_⟩
  · rw [fake_view] at ht
    exact hT _ ht
  · rw [vermax_view] at ht
    exact hT _ ht

/--
The exception of recovery is not empty, and still excludes the worst disks: when the run of
`Inner::init` from `w` reaches `repair_to` and the commit of `repair_to` has a torn image
that verifies and decides a reopen, some copies satisfy `InitTorn`, while the disk that claims
watermark 999999999 over no journal blob and the disk with a copy of version `u64::MAX` meet
no crash predicate up to it.

Premises: those of `initTorn_worst_disks`. The run's `Supervisor::child`,
`Checkpoint::open` and `Recovery::open` return `ctx'`, `cp` in `w₁` and `r` in `w₂`, and
`r` meets `Opened` (what `init_spec` proves of it, by `R3Open.openLaw_model`). A torn image
`t` of the commit of `repair_to` on `r` verifies, is neither copy (`Collides`) and decides a
reopen against the copy kept (`TakesReopen`).
-/
theorem initTorn_nontrivial
    [commonware_codec.codec.FixedSize A]
    (hn : 2 ≤ n) {cfg : JCfg} {ctx : Storage}
    {w : World} (hpart : G.part ≠ (homeOf cfg.partition).partition)
    (ho : (storeContract n).Openable (homeOf cfg.partition) w)
    (hr : Journal.Model.Rest (homeOf cfg.partition) w)
    (hnc : CrashSafe (fun d => clearOf (dur n (homeOf cfg.partition) d) = none) w)
    (hs1 : CrashSafe (fun d => copyBytes d (homeOf cfg.partition).partition 1 = #[] →
      image (copyBytes d (homeOf cfg.partition).partition 0) ≠ .invalid) w)
    {ctx' : Storage} {cp : Checkpoint Storage} {w₁ : World} {r : Recovery Storage A}
    {w₂ : World} (hc : commonware_runtime.Supervisor.child ctx "meta" = pure ctx')
    (hres₁ : (Checkpoint.«open».closure_0 ctx' cfg.partition).result w = .ok (.Ok cp) w₁)
    (hres₂ : (Recovery.«open».closure_0 (A := A) ctx cfg cp none).result w₁ = .ok (.Ok r) w₂)
    (hop : Opened n (fun _ _ _ => True) cp r w₂) {t : Bytes}
    (ht : Collides (oldBytes w₂ (repStore n r (18446744073709551615 : U64))._0)
      (newBytes (repStore n r (18446744073709551615 : U64))._0) t)
    (hw : TakesReopen (tgt (repStore n r (18446744073709551615 : U64))._0) t
      (copiesOf w₂ (repStore n r (18446744073709551615 : U64))._0
        (1 - tgt (repStore n r (18446744073709551615 : U64))._0))) :
    (∃ c, InitTorn (A := A) n (homeOf cfg.partition) ctx cfg w c) ∧
      ¬R3Main.JCrash n G 0 (homeOf cfg.partition)
        (InitTorn (A := A) n (homeOf cfg.partition) ctx cfg w)
        (fakeDisk (homeOf cfg.partition).partition) ∧
      ¬R3Main.JCrash n G lo (homeOf cfg.partition)
        (InitTorn (A := A) n (homeOf cfg.partition) ctx cfg w)
        (vermaxDisk (homeOf cfg.partition).partition) := by
  refine ⟨?_, initTorn_worst_disks hn hpart ho hr hnc hs1⟩
  have hok := wp_ok_of_result
    (checkpoint_open_all (G := G) (lo := 0) hpart ctx' w ho hr) hres₁
  obtain ⟨⟨⟨⟨hopened, hrm⟩, -⟩, -⟩, -⟩ := hok
  obtain ⟨hlive, hhome, hidle, hset, -⟩ := hopened
  have hcp : CpOpened n (homeOf cfg.partition) cp w₁ :=
    ⟨hlive, hhome, hidle, hset, Nat.le_trans hn (hrm cp rfl)⟩
  have hex : ∃ c, TornView (repStore n r (18446744073709551615 : U64)) w₂ c := by
    rcases (by have := tgt_lt_two (repStore n r (18446744073709551615 : U64))._0; omega :
        tgt (repStore n r (18446744073709551615 : U64))._0 = 0 ∨
          tgt (repStore n r (18446744073709551615 : U64))._0 = 1) with h | h
    · rw [h] at hw
      exact ⟨(t, copiesOf w₂ (repStore n r (18446744073709551615 : U64))._0 1), by
        simpa [TornView, copyIn, h] using And.intro ht hw⟩
    · rw [h] at hw
      exact ⟨(copiesOf w₂ (repStore n r (18446744073709551615 : U64))._0 0, t), by
        simpa [TornView, copyIn, h] using And.intro ht hw⟩
  obtain ⟨c, hcv⟩ := hex
  have hrep : RepTorn n r (18446744073709551615 : U64) w₂ c := hcv
  exact ⟨c, .inr (.inr ⟨ctx', cp, w₁, r, w₂, hc, hres₁, hres₂, hcp, hop, hrep⟩)⟩

/--
The exception of an unbounded `publish` is not empty, and still excludes the worst disks:
when the commit of its `repair_to` has a torn image that verifies and decides a reopen, some
copies satisfy `PubTorn`, while neither the disk whose two copies fail validation nor the disk
that claims watermark 999999999 over no journal blob is a crash state of a world that meets
`SafeOr` up to it.

Premises: an unbounded recovery `r` (`Inner::init` makes this call), whose checkpoint handle
is well formed in `w` (`Valid`) or keeps a nonempty copy 1 there, a torn image `t` of the
commit of `repair_to` that verifies, is neither copy and decides a reopen, the journal blobs
in a partition other than the checkpoint's.
-/
theorem pubTorn_nontrivial
    [commonware_codec.codec.FixedSize A]
    (hp : G.part ≠ home.partition) (tape : Nat → Nat) {r : Recovery Storage A} {ms : U64}
    {w : World} (hb : r.bounded = false)
    (hun : Valid w r.checkpoint.metadata._0 ∨ copiesOf w r.checkpoint.metadata._0 1 ≠ #[])
    {t : Bytes} (ht : Collides (oldBytes w (repStore n r ms)._0) (newBytes (repStore n r ms)._0) t)
    (hw : TakesReopen (tgt (repStore n r ms)._0) t
      (copiesOf w (repStore n r ms)._0 (1 - tgt (repStore n r ms)._0))) :
    (∃ c, PubTorn n G 0 home r ms w c) ∧
      (∀ p, ¬SafeOr n G 0 home (PubTorn n G 0 home r ms w) p
        (reboot (corruptDisk home.partition) tape)) ∧
      ∀ p, ¬SafeOr n G 0 home (PubTorn n G 0 home r ms w) p
        (reboot (fakeDisk home.partition) tape) := by
  have he : ∀ c, PubTorn n G 0 home r ms w c → TornView (repStore n r ms) w c := by
    rintro c (h | ⟨hb', -⟩)
    · exact h
    · rw [hb] at hb'
      cases hb'
  have hun' : Valid w (repStore n r ms)._0 ∨ copiesOf w (repStore n r ms)._0 1 ≠ #[] := by
    rcases hun with hv | hun
    · refine .inl ?_
      show ValidAt _ (copiesOf w _)
      rw [(persistS_copies (n := n) _ _ _ _ w).2]
      exact persistS_validAt _ _ _ _ hv
    · rw [(persistS_copies _ _ _ _ w).2]
      exact .inr hun
  obtain ⟨⟨c, hcv⟩, -, hc, -, hf⟩ := worst_disks_fail (n := n) hp tape _ w ht hw hun'
  exact ⟨⟨c, .inl hcv⟩, fun p h => hc p (h.mono he), fun p h => hf p (h.mono he)⟩

/-! ## A stopped reset of a copy that never validated -/

/--
An example of the scope, a checksum coincidence that the owner's rule puts out of scope: the
copy 0 below fails validation but starts with a copy that passes it, whose last four bytes
are the CRC-32C of the bytes before them. A stopped reset exempts the copies of `fakeDisk`
when the world before the open has a crash state whose copy 1 is empty and whose copy 0
fails validation and extends the copy 0 of `fakeDisk`. `Metadata::init` truncates a copy
that fails validation, and a crash during the truncation leaves any prefix of it
(`ResetStop`). A first commit of a fresh store that tears leaves such a disk. So `StopView`
stays a fact about the crash disk with no premise of its own, and the statements that exclude
the worst disks from the exception of recovery take the premise that no crash state pairs an
empty copy 1 with a copy 0 that fails validation (`initTorn_nontrivial`). Under that premise
this witness fails (`stopView_fake_fails`).

Premises: copy 0 fails validation, is longer than the copy 0 of `fakeDisk` and starts with
it. A statement about predicates, no outcomes.
-/
theorem stopView_exempts_fake (part : String) (tape : Nat → Nat) (bad0 : Bytes)
    (hbad : image bad0 = .invalid)
    (hgt : (encCopy 1 [(3, ⟨999999999⟩)]).size < bad0.size)
    (hpre : bad0.extract 0 (encCopy 1 [(3, ⟨999999999⟩)]).size = encCopy 1 [(3, ⟨999999999⟩)]) :
    R3Pub.StopView part (reboot (diskWith2 part bad0 #[]) tape)
      (copiesView part (fakeDisk part)) := by
  obtain ⟨d1, hc1, hf1⟩ := reboot_crash part bad0 #[] tape
  obtain ⟨h0, h1⟩ := copyBytes_diskWith2 part bad0 #[]
  obtain ⟨hf0, hf1'⟩ := fake_copies part
  have hd1_0 : copyBytes d1 part 0 = bad0 := by rw [copyBytes_files hf1, h0]
  have hd1_1 : copyBytes d1 part 1 = #[] := by rw [copyBytes_files hf1, h1]
  refine ⟨d1, fakeDisk part, hc1, ⟨0, by decide, by rw [hd1_0]; exact hbad,
    (encCopy 1 [(3, ⟨999999999⟩)]).size, ?_, by rw [hd1_0]; exact hgt, ?_, ?_, ?_⟩, rfl⟩
  · rw [encCopy_size]; decide
  · rw [hf0, hd1_0, hpre]
  · rw [hf0]; exact verifies_encCopy 1 [(3, ⟨999999999⟩)]
  · rw [hf1', hd1_1]

/--
A stopped reset exempts copies with an empty copy 1 only from a crash state whose copy 1 is
empty and whose copy 0 fails validation. A reset keeps the other copy, and a reset of copy 1
stops at a nonempty prefix.

Premises: no crash state of `w` pairs an empty copy 1 with a copy 0 that fails validation
(the premise `hs1` of `initTorn_nontrivial`). A statement about predicates, no outcomes.
-/
theorem stopView_copy1_ne {part : String} {w : World} {c : Bytes × Bytes}
    (hs1 : CrashSafe (fun d => copyBytes d part 1 = #[] → image (copyBytes d part 0) ≠ .invalid) w)
    (h : R3Pub.StopView part w c) : c.2 ≠ #[] := by
  obtain ⟨d, d', hd, ⟨i, hi, hbad, m, hm, hlt, hpre, -, hkeep⟩, rfl⟩ := h
  intro he
  have he' : copyBytes d' part 1 = #[] := he
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
  · exact hs1 d hd (by rw [← hkeep]; exact he') hbad
  · have hsz := congrArg Array.size hpre
    rw [he', Array.size_extract] at hsz
    simp at hsz
    omega

/--
The witness of `stopView_exempts_fake` fails once the premise `hs1` holds: no stopped reset
then leaves the copies of `fakeDisk`, the disk that loads a watermark no blob backs.

Premises: those of `stopView_copy1_ne`. A statement about predicates, no outcomes.
-/
theorem stopView_fake_fails {part : String} {w : World}
    (hs1 : CrashSafe
      (fun d => copyBytes d part 1 = #[] → image (copyBytes d part 0) ≠ .invalid) w) :
    ¬R3Pub.StopView part w (copiesView part (fakeDisk part)) := fun h =>
  stopView_copy1_ne hs1 h (fake_copies part).2

end Commonware.Proofs.FixedJournal.R3TornDisk
