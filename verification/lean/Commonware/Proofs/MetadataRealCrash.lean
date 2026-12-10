import Commonware.Proofs.MetadataRealDisk
import Commonware.Proofs.MetadataRealCodecLaws2

/-!
# Crash states while a commit of the store is under way

A commit replaces the bytes `old` of the target blob by `new`, the staged entries under the
next version. The blob at the cursor is not touched.

```text
 target blob in a crash state   what a reopen loads                       why
 old                            the copy at the cursor                    Valid.pick_cur
 new                            the staged entries                        version = next_version
 torn, fails the checksum       the copy at the cursor                    it counts as version 0
 torn, passes, decodes, loses   the copy at the cursor                    pick_of_not_takes
 torn, passes, otherwise        no claim: a checksum collision (CollisionOn)
```

`MidCommit w s d` says that disk `d` is at some point of such a commit: every crash content of the
target blob is a crash content of the commit log over `old`. It does not say which requests
ran or with which options, so it also covers a commit whose sync is still pending.
`MidCommit.crashed_or` (MetadataRealCollision.lean) is the table above for every crash state of
such a disk.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime
open Commonware.Std.Collections (lookup)

/-- The bytes the buffer of the target copy shows in `w`: the bytes of the target blob before a
commit that starts in `w`. -/
noncomputable abbrev oldBytes (w : World) (s : InnerS) : Bytes := copiesOf w s (tgt s)

/-- A log on the target blob that leaves no crash content the commit log could not leave. -/
def Allowed (w : World) (s : InnerS) (ms : List Mutation) : Prop :=
  crashWithin (oldBytes w s) ms (oldBytes w s) (commitLog (oldBytes w s) (newBytes s))

/-! ## Torn images of the target copy -/

variable {w : World} {s : InnerS} {cb : Copies}

/-- Bytes that fail the checksum test count as the empty copy of version 0. -/
theorem copyOf_torn {t : Bytes} (h : ¬Verifies t) : copyOf t = (0, []) := by
  by_cases h0 : t.size = 0
  · rw [Array.eq_empty_of_size_eq_zero h0]
    exact copyOf_empty
  · exact copyOf_of_not_verifies h0 h

theorem ValidAt.cur_cases (hv : ValidAt s cb) :
    (cur s = 0 ∧ tgt s = 1) ∨ (cur s = 1 ∧ tgt s = 0) := by
  have := hv.cursor
  unfold tgt
  omega

/-- For a well formed handle the copy other than the target is the copy at the cursor. -/
theorem ValidAt.other_eq_cur (hv : ValidAt s cb) : 1 - tgt s = cur s := by
  rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h0, h1⟩ <;> omega

/-- The next version is above the version of the copy at the cursor. -/
theorem ValidAt.cur_lt_next (hv : ValidAt s cb) :
    (copy s (cur s)).version < s.state.next_version := by
  rw [UInt64.lt_iff_toNat_lt, hv.next]
  exact Nat.lt_succ_self _

/-- A reopen of the new copy reads the next version and the staged entries. -/
theorem ValidAt.copyOf_new (hv : ValidAt s cb) :
    copyOf (newBytes s) = (s.state.next_version, s.map.entries) :=
  copyOf_encCopy _ _ hv.sorted

/-- With a target copy of version 0 a reopen keeps the copy at the cursor. -/
theorem ValidAt.pick_zero (hv : ValidAt s cb) {b : Nat → Bytes}
    (hc : b (cur s) = cb (cur s)) (ht : copyOf (b (tgt s)) = (0, [])) :
    pick (copyOf (b 0)) (copyOf (b 1)) = entriesAt cb (cur s) := by
  have hw := hv.wins
  rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h1, h0⟩
  · rw [h0] at hc hw ⊢
    rw [h1] at ht
    rw [hc, ht, pick_left (by simp)]
    rfl
  · rw [h1] at hc hw ⊢
    rw [h0] at ht
    simp only [Nat.succ_ne_zero, ite_false] at hw
    have hpos : (0 : U64) < (copy s 1).version :=
      UInt64.lt_iff_toNat_lt.mpr (by
        have := UInt64.lt_iff_toNat_lt.mp hw
        simp only [UInt64.toNat_zero]
        omega)
    rw [hc, ht, pick_right (by rw [hv.ver 1 (by decide)]; exact hpos)]
    rfl

/-- With the new copy on the target blob a reopen takes the staged entries. -/
theorem ValidAt.pick_new (hv : ValidAt s cb) {b : Nat → Bytes}
    (hc : b (cur s) = cb (cur s)) (ht : b (tgt s) = newBytes s) :
    pick (copyOf (b 0)) (copyOf (b 1)) = s.map.entries := by
  have hlt := hv.cur_lt_next
  rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h1, h0⟩
  · rw [h0] at hc hlt
    rw [h1] at ht
    rw [hc, ht, hv.copyOf_new, pick_right (by rw [hv.ver 0 (by decide)]; exact hlt)]
  · rw [h1] at hc hlt
    rw [h0] at ht
    rw [hc, ht, hv.copyOf_new,
      pick_left (by rw [hv.ver 1 (by decide)]; exact UInt64.lt_asymm hlt)]

/-- With the old bytes on the target blob a reopen keeps the copy at the cursor. -/
theorem ValidAt.pick_old (hv : ValidAt s cb) {b : Nat → Bytes}
    (hc : b (cur s) = cb (cur s)) (ht : b (tgt s) = cb (tgt s)) :
    pick (copyOf (b 0)) (copyOf (b 1)) = entriesAt cb (cur s) := by
  have h01 : b 0 = cb 0 ∧ b 1 = cb 1 := by
    rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h1, h0⟩
    · rw [h0] at hc; rw [h1] at ht; exact ⟨hc, ht⟩
    · rw [h1] at hc; rw [h0] at ht; exact ⟨ht, hc⟩
  rw [h01.1, h01.2]
  exact hv.pick_cur

/-! ## Disks part way through a commit -/

/-- The entries of the copy at the cursor, from the bytes its buffer shows in `w`, as the
durable entries of a disk. -/
noncomputable def curEntries (w : World) (s : InnerS) : Entries U64 V64 := fun k =>
  lookup k (entriesOf w s (cur s))

/-- The durable entries of `d` are those of the copy at the cursor or the staged entries. -/
def OldNew (w : World) (s : InnerS) (d : Disk) : Prop :=
  durableOf s.partition d = (fun k => lookup k (entriesOf w s (cur s))) ∨
    durableOf s.partition d = stagedOf s

/--
Disk `d` is part way through the next commit of `s`.

```text
 blob at the cursor   in place, log of SYNC writes, shows the bytes the handle keeps
 target blob          in place, every crash content is one of the commit log over old
```
-/
structure MidCommit (w : World) (s : InnerS) (d : Disk) : Prop where
  kept : ∃ f, Named d s.partition (cur s) (copy s (cur s)).blob.id f ∧ AllPinned f.log ∧
    f.visible = copiesOf w s (cur s)
  torn : ∃ f, Named d s.partition (tgt s) (copy s (tgt s)).blob.id f ∧
    crashWithin f.durable f.log (oldBytes w s) (commitLog (oldBytes w s) (newBytes s))

theorem tgt_lt_two (s : InnerS) : tgt s < 2 := by
  unfold tgt
  omega

/-- The two blobs of a live handle are two files: the cursor one is not the target one. -/
theorem LiveIdle.cur_ne_tgt {s : Store} {w : World} (hl : LiveIdle s w) :
    (copy s._0 (cur s._0)).blob.id ≠ (copy s._0 (tgt s._0)).blob.id := by
  have h := hl.blob_ne
  rcases hl.valid.cur_cases with ⟨h0, h1⟩ | ⟨h1, h0⟩ <;> rw [h0, h1]
  · exact h
  · exact h.symm

/--
The disk of a live idle handle with an allowed log appended to the target blob is part way
through the commit.
-/
theorem LiveIdle.mid {s : Store} {w : World} (hl : LiveIdle s w) {ms : List Mutation}
    (ha : Allowed w s._0 ms) :
    MidCommit w s._0 (w.disk.logMuts (copy s._0 (tgt s._0)).blob.id ms) := by
  obtain ⟨fc, hfc, hpc, hbc, -⟩ := hl.named (cur s._0) hl.valid.cursor
  obtain ⟨ft, hft, hpt, hbt, -⟩ := hl.named (tgt s._0) (tgt_lt_two _)
  refine ⟨⟨fc, hfc.other_logMuts hl.cur_ne_tgt.symm ms, hpc, hbc⟩, ⟨_, hft.logMuts ms, ?_⟩⟩
  intro c hc
  have h := crashContents_pinned_append hpt hc
  rw [show applyLog ft.durable ft.log = oldBytes w s._0 from hbt] at h
  exact ha c h

/-! ## Leases

A crash state does not show who holds a blob, so a close changes no crash state.
-/

theorem any_set_of_eq {α : Type} (p : α → Bool) (a : α) :
    ∀ (l : List α) (i : Nat), (∀ b, l[i]? = some b → p a = p b) → (l.set i a).any p = l.any p
  | [], _, _ => rfl
  | x :: xs, 0, h => by simp only [List.set_cons_zero, List.any_cons, h x rfl]
  | x :: xs, i + 1, h => by
    simp only [List.set_cons_succ, List.any_cons]
    rw [any_set_of_eq p a xs i (fun b hb => h b (by simpa using hb))]

/-- Replacing a file by one with the same name and link keeps every claimed name. -/
theorem claimed_setFile {d : Disk} {id : Nat} {f g : File} (hf : d.files[id]? = some f)
    (hn : g.name = f.name) (hl : g.link = f.link) (n : BlobName) :
    (d.setFile id g).claimed n = d.claimed n := by
  unfold Disk.claimed Disk.setFile
  apply any_set_of_eq
  intro b hb
  rw [hf] at hb
  cases hb
  rw [hn, hl]

/-- The crash of a file does not depend on its lease. -/
theorem crash_resolve_lease (cuts : Nat → Cut) (keep bare : Bool) (f : File) (l : Lease) :
    (({ f with lease := l } : File).resolve keep bare).crash cuts =
      (f.resolve keep bare).crash cuts := by
  obtain ⟨name, version, durable, log, base, link, tentative, lease⟩ := f
  cases link <;> cases keep <;> cases tentative <;> cases bare <;> cases name <;> rfl

/-- The crash of a disk does not depend on the lease of a file. -/
theorem crash_setLease {d : Disk} {id : Nat} {f : File} (hf : d.files[id]? = some f) (l : Lease)
    (cuts : Nat → Nat → Cut) (pick : BlobName → Nat) (bare : BlobName → Bool)
    (parts : List String) :
    (d.setFile id { f with lease := l }).crash cuts pick bare parts =
      d.crash cuts pick bare parts := by
  have hcl : ∀ n, (d.setFile id { f with lease := l }).claimed n = d.claimed n :=
    fun n => claimed_setFile (g := { f with lease := l }) hf rfl rfl n
  have hext : ∀ a b : Disk, a.files = b.files → a.parts = b.parts → a = b := by
    intro a b h1 h2
    cases a
    cases b
    simp_all
  refine hext _ _ (List.ext_getElem? fun i => ?_) rfl
  rw [Disk.crash_getElem?, Disk.crash_getElem?]
  by_cases hi : i = id
  · subst hi
    rw [Disk.files_setFile_self hf, hf]
    simp only [Option.map_some, hcl]
    exact congrArg some (crash_resolve_lease _ _ _ f l)
  · rw [Disk.files_setFile_of_ne hi]
    simp only [hcl]

/-- A disk and the same disk with another lease on one file have the same crash states. -/
theorem crashed_setLease {d : Disk} {id : Nat} {f : File} (hf : d.files[id]? = some f)
    (l : Lease) (d2 : Disk) : (d.setFile id { f with lease := l }).crashed d2 ↔ d.crashed d2 := by
  simp only [Disk.crashed, crash_setLease hf]

end Commonware.Proofs.Metadata.Real
