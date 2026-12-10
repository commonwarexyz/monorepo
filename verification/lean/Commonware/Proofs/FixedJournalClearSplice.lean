import Commonware.Proofs.FixedJournalR3Main
import Commonware.Proofs.MetadataRealCut

/-!
# A stopped reset of the checkpoint stages a clear that no call staged

An example of the scope of the journal's clauses, not a finding: the state below is reached
only through a checksum coincidence (a cut copy whose bytes end in their own CRC-32C, here for a
chosen size), which is out of scope by the owner's rule. In it a committed item of the fixed
journal is lost after two crashes, with public calls only. The checkpoint of the journal is a `Metadata<E, u64, VecU64>` store: key 1 holds a
mid-blob pruning boundary, key 2 the target of a clear in progress, key 3 the recovery
watermark. Each entry takes 17 bytes (key, length byte 8, value) and a copy is the version, the
entries in key order and the CRC-32C of the bytes before it. A commit rewrites the copy that
is not the last durable one, and a shorter copy is written, then shrunk, then synced.

The run, with `T = spliceT` (6491786220) and four items per blob:

```text
 call or crash                   copy 0 (left)                       copy 1 (right)
 run 1  Journal::init, fresh                                         v1 {3: 0}
 run 2  init_at_size(T)          v2 {2: T, 3: 0}  stage_clear         v3 {3: T}  finish_clear
        append x, commit         x at position T is durable: synced = T + 1
        sync: persist            v4 {3: T + 1} over copy 0: 29 bytes over 46
        crash                    only byte 7 (the version) lands: fails the checksum
 run 3  Journal::init            Metadata::init resets copy 0, a crash stops resize(0) at
                                 29 bytes: v4, {2: T}, then 00 00 00 00, the high bytes of
                                 key 3, which are the CRC-32C of the 25 bytes before them
 run 4  Journal::init            copy 0 verifies and wins (4 > 3): it loads {2: T} and
                                 completes a clear to T: every blob is removed, bounds T..T
```

The entries that run 4 loads were never the entries of a commit of version 4: the clear
target comes from the copy of version 2, which `finish_clear` had already completed. The cut
verifies because `T`, a value the caller of `init_at_size` chooses, makes the CRC-32C of
the first 25 bytes zero. For a `T` the caller does not choose, one crash sequence of this
shape verifies with probability about 2^-32.

What is proved here, every byte computed by the kernel: the copies of the run, the crash
content of the commit (`torn_crash`), the cut of the reset (`cut_of_torn`), what each disk
loads (`durable_torn`, `durable_cut`). With the premises of `R3Main.journal_recovery` the
open of run 4 returns, if Ok, a journal whose bounds are empty at `T` (`init_clears`). Of those
premises, the checkpoint parts hold (`rebootWith_cut`, `openBytes_entries`). The rest is a well
formed disk, the layout of the blob partition and the counter of the page cache.
-/

namespace Commonware.Proofs.FixedJournal.ClearSplice

open Commonware Commonware.Runtime
open Commonware.Proofs.Metadata.Real
open Commonware.Proofs.Checkpoint (clearOf wmOf)

/-- The size the caller passes to `init_at_size`: a multiple of four whose big-endian bytes,
after the version 4, the key 2 and the length byte 8, make a CRC-32C of zero. -/
def spliceT : U64 := 6491786220

/-- Copy 0 after `init_at_size(T)` staged its clear: version 2, the clear target and the
watermark 0 that the open of run 1 recorded. -/
def stagedCopy : Bytes := encCopy 2 [(2, ⟨spliceT⟩), (3, ⟨0⟩)]

/-- Copy 1 after `finish_clear`: version 3, the watermark `T`. -/
def finishedCopy : Bytes := encCopy 3 [(3, ⟨spliceT⟩)]

/-- The copy that the persist of the next sync writes over copy 0: version 4, the watermark
`T + 1`. -/
def syncCopy : Bytes := encCopy 4 [(3, ⟨spliceT + 1⟩)]

/-- The crash that lands byte 7 of the write of the commit and nothing of its resize. -/
def versionOnly : Nat → Cut := fun i => if i = 0 then ⟨fun j => j == 7, 0⟩ else Cut.none

/-- Copy 0 after that crash. -/
def tornCopy : Bytes := crashLog versionOnly stagedCopy (commitLog stagedCopy syncCopy)

/-- Copy 0 after the reset of run 3 stopped at 29 bytes. -/
def cutCopy : Bytes := tornCopy.extract 0 29

/-- The bytes of the run. The commit shrinks copy 0. The torn copy fails the checksum. The cut
verifies, carries version 4 and holds the clear target alone. Copy 1 holds the watermark `T`.
`T` is a multiple of four. -/
theorem splice_bytes : syncCopy.size < stagedCopy.size ∧ tornCopy.size = 46 ∧
    image tornCopy = .invalid ∧ image cutCopy = .valid 4 [(2, ⟨spliceT⟩)] ∧
    image finishedCopy = .valid 3 [(3, ⟨spliceT⟩)] ∧ spliceT.toNat % 4 = 0 := by
  decide +kernel

/-- The torn copy is a crash content of the log of the commit: the write of the new copy, then
the resize of a shrinking commit. -/
theorem torn_crash : crashContents stagedCopy (commitLog stagedCopy syncCopy) tornCopy :=
  ⟨versionOnly, rfl⟩

/-- A disk with the cut in place of the torn copy is a cut of the disk with the torn copy: the
reset of a copy that fails validation, stopped at 29 bytes. -/
theorem cut_of_torn {part : String} {d d' : Disk} (h0 : copyBytes d part 0 = tornCopy)
    (h1 : copyBytes d part 1 = finishedCopy) (h0' : copyBytes d' part 0 = cutCopy)
    (h1' : copyBytes d' part 1 = finishedCopy) : CutC part d d' := by
  intro j hj
  rcases (by omega : j = 0 ∨ j = 1) with rfl | rfl
  · refine .inr ⟨by rw [h0]; exact splice_bytes.2.2.1, 29, ?_, by rw [h0', h0]; rfl⟩
    rw [h0, splice_bytes.2.1]
    decide
  · exact .inl (by rw [h1', h1])

/-- The disk of the first crash loads the watermark `T` of copy 1 and no clear target: the
checkpoint of the last commit that completed. -/
theorem durable_torn {part : String} {d : Disk} (h0 : copyBytes d part 0 = tornCopy)
    (h1 : copyBytes d part 1 = finishedCopy) :
    wmOf (durableOf part d) = some spliceT ∧ clearOf (durableOf part d) = none := by
  unfold wmOf clearOf Checkpoint.u64Of durableOf
  rw [h0, h1]
  decide +kernel

/-- The disk of the second crash loads the clear target `T` and no watermark. -/
theorem durable_cut {part : String} {d : Disk} (h0 : copyBytes d part 0 = cutCopy)
    (h1 : copyBytes d part 1 = finishedCopy) :
    clearOf (durableOf part d) = some spliceT ∧ wmOf (durableOf part d) = none := by
  unfold wmOf clearOf Checkpoint.u64Of durableOf
  rw [h0, h1]
  decide +kernel

/-! ## The open of run 4 -/

section init

open Commonware.Proofs.Checkpoint (CpKeys)
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.R3Pub
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3Reboot (RebootWith StoreD JournalD ClearWm rebootCells)
open Commonware.Proofs.Journal.Model (Backed)
open Commonware.Proofs.PagedInv (PathEnv)
open commonware_storage.journal.contiguous.fixed (Inner)

/-- The entries a reopen keeps of the two copies of the second crash: the clear target alone. -/
theorem pick_cut : pick (copyOf cutCopy) (copyOf finishedCopy) = [(2, ⟨spliceT⟩)] := by
  decide +kernel

/-- The checkpoint part of the reboot predicate holds on the disk of the second crash: the
store reopens, its copies leave room for `n` commits, it uses key 2 only, and it records a
clear. Only the well-formedness of the whole disk is a premise. -/
theorem rebootWith_cut {n : Nat} {G : Geom} {lo : Nat} {part : String} {d : Disk}
    (hwf : d.WellFormed) (h0 : copyBytes d part 0 = cutCopy)
    (h1 : copyBytes d part 1 = finishedCopy) (hn : n < 2 ^ 32) :
    RebootWith (Backed G lo) n part d := by
  have hd : ∀ k, durableOf part d k = Std.Collections.lookup k [((2 : U64), (⟨spliceT⟩ : V64))] :=
    fun k => by unfold durableOf; rw [h0, h1, pick_cut]
  have hcl := durable_cut h0 h1
  refine ⟨⟨hwf, fun i hi => ?_, fun i hi => ?_, fun k hk => ?_, ?_⟩, ?_, .inr ⟨spliceT, hcl.1⟩⟩
  · rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
    · rw [h0]; decide +kernel
    · rw [h1]; decide +kernel
  · rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
    · rw [h0]
      have : (copyOf cutCopy).1.toNat = 4 := by decide +kernel
      omega
    · rw [h1]
      have : (copyOf finishedCopy).1.toNat = 3 := by decide +kernel
      omega
  · right; left
    refine Classical.byContradiction fun hne => hk ?_
    rw [hd, Std.CollectionsLaws.lookup_u64]
    exact Std.CollectionsLaws.lookup_none_of_not_mem (by simpa using hne)
  · refine ⟨?_, fun i hi => ?_⟩
    · rw [h0, h1]; decide +kernel
    · rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
      · rw [h0]; decide +kernel
      · rw [h1]; decide +kernel
  · intro t ht x hx
    rw [hcl.2] at hx
    cases hx

/-- The fields of `OpenBytes` that are about the loaded checkpoint entries hold on the disk of
the second crash, for the oldest blob `lo = T / 4` of a layout with four items per blob: keys
1 to 3 only, a clear target that bounds the watermark, no watermark, no boundary, a clear
target at the first item of blob `lo`. The other fields are about the blob partition and the
page cache counter. -/
theorem openBytes_entries {part : String} {d : Disk} (h0 : copyBytes d part 0 = cutCopy)
    (h1 : copyBytes d part 1 = finishedCopy) {G : Geom} (hpb : G.perBlob = 4) :
    let e := durableOf part d
    let lo := spliceT.toNat / 4
    CpKeys e ∧ (∀ t, clearOf e = some t → Journal.WmLe e t) ∧
      (((wmOf e).getD 0).toNat = 0 ∨ lo * G.perBlob ≤ ((wmOf e).getD 0).toNat) ∧
      (∀ h : U64, Checkpoint.hintOf e = some h → h.toNat % G.perBlob = 0) ∧
      (∀ t : U64, clearOf e = some t → t.toNat ≤ lo * G.perBlob ∧ t.toNat % G.perBlob = 0) := by
  intro e lo
  have hd : ∀ k, e k = Std.Collections.lookup k [((2 : U64), (⟨spliceT⟩ : V64))] :=
    fun k => by show durableOf part d k = _; unfold durableOf; rw [h0, h1, pick_cut]
  have hcl := durable_cut h0 h1
  have hhint : Checkpoint.hintOf e = none := by
    unfold Checkpoint.hintOf Checkpoint.u64Of
    rw [hd]
    decide +kernel
  have hT := splice_bytes.2.2.2.2.2
  refine ⟨fun k hk => ?_, fun t ht x hx => ?_, .inl (by rw [hcl.2]; rfl), fun h hh => ?_,
    fun t ht => ?_⟩
  · right; left
    refine Classical.byContradiction fun hne => hk ?_
    rw [hd, Std.CollectionsLaws.lookup_u64]
    exact Std.CollectionsLaws.lookup_none_of_not_mem (by simpa using hne)
  · rw [hcl.2] at hx
    cases hx
  · rw [hhint] at hh
    cases hh
  · rw [hcl.1] at ht
    cases ht
    rw [hpb]
    omega

variable {A : Type} [PathEnv] [commonware_codec.codec.FixedSize A] {n : Nat} {G : Geom}
  {lo : Nat}

/--
An example of the scope, a checksum coincidence that the owner's rule puts out of scope. The
open of run 4 completes a clear that no call of the run staged: on the disk of the second
crash `Journal::init` (`Inner::init`) returns, if Ok, a journal whose bounds are empty at
`spliceT`. The item committed at `spliceT` in run 2 is gone.

Premises: `d` is a crash state whose checkpoint copies are those of the second crash (the cut
of copy 0, `cut_of_torn`, and copy 1 of `finish_clear`), and the premises of
`R3Main.journal_recovery` on it: the reboot predicate (`rebootWith_cut` reduces it to a
well formed disk) and the layout of the blob partition and the page cache counter
(`OpenBytes`; its checkpoint fields hold for the loaded entries with `lo = T / 4`).
- Ok j: `j.bounds = T..T`.
- Err, panic, crash, divergence: nothing claimed here (those of `journal_recovery`).
-/
theorem init_clears [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (cfg : JCfg) (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hn : 2 ≤ n) (ctx : Storage) {w₀ : World} {d : Disk} (hd : crashStates w₀ d)
    (h0 : copyBytes d (homeOf cfg.partition).partition 0 = cutCopy)
    (h1 : copyBytes d (homeOf cfg.partition).partition 1 = finishedCopy)
    (hreb : RebootWith (Backed G lo) n (homeOf cfg.partition).partition d) (tape : Nat → Nat)
    (cs : R3Reboot.CallerMem)
    (hbytes : R3Open.OpenBytes (A := A) n G lo (homeOf cfg.partition) cfg
      (durableOf (homeOf cfg.partition).partition d) (rebootCells d tape cs)) :
    wp (Inner.init.closure_0 (A := A) ctx cfg)
      { ok := fun r _ => ∀ j, r = .Ok j → j.bounds = ⟨spliceT, spliceT⟩
        panic := True, crash := fun _ => True, div := True }
      (rebootCells d tape cs) := by
  refine wp_mono (R3Main.journal_recovery cfg hA hn ctx hd hreb tape cs hbytes) ?_
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro r w' ⟨-, hok⟩ j rfl
  obtain ⟨-, d0, hd0, hrec⟩ := hok j rfl
  have he : dur n (homeOf cfg.partition) d0 = durableOf (homeOf cfg.partition).partition d := by
    show (storeContract n).durable _ d0 = _
    rw [R3Reboot.durable_store, (R3Reboot.sameView_reboot (tape := tape) hd hd0).durable]
  exact hrec.cleared spliceT (by rw [he]; exact (durable_cut h0 h1).1)

end init

end Commonware.Proofs.FixedJournal.ClearSplice
