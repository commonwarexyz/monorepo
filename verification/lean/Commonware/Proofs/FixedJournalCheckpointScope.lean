import Commonware.Proofs.FixedJournalR3Main
import Commonware.Proofs.MetadataRealCut
import Commonware.Proofs.MetadataRealCheckpointAlways

/-!
# The checkpoint of the fixed journal in the scope of its interface

The checkpoint is a `Metadata` store with the keys 1 (a mid-blob pruning boundary), 2 (the
target of a clear in progress) and 3 (the recovery watermark). On a journal whose checkpoint
holds the watermark only, with a pruning boundary at a multiple of the items per blob, every
copy that a commit writes has 29 bytes (`newBytes_syncStore`), and a sync of the store keeps
every copy in every crash state of every world it passes through at most 29 bytes long
(`sync_copiesLe_always`): no commit shrinks a copy.

```text
 copy            | version (8) | 00..03 (8) | 08 | watermark (8) | crc32 (4) |     29 bytes
 proper prefix   12 bytes: version, crc32       passes the check only if CRC-32C(version) is
                                                the 4 bytes after it, and loads no entry
                 13 .. 28 bytes                 passes the check only by a collision, and
                                                then no entry decodes: Error::Corruption
```

`Metadata::init` resets a copy that fails validation, and a crash can stop the reset at any
length (a cut, `CutC`). A cut of a disk whose copies have at most 29 bytes reopens to the
entries the disk reopens to or to no entry (`durable_cut`), and a cut reopens as the disk does
unless a cut copy passes the checksum test (`opens_cut`). So a cut keeps every item that the
disk kept, or the store does not reopen after it and a prefix of a copy passes the CRC-32C
check, a collision (`cut_keeps_or_collision`). With no entry the watermark claims nothing and
recovery reads the blobs, which a cut does not touch. No cut loads an entry: outside the scope a
29 byte prefix of a 46 byte copy loads a clear target and the next open drops committed items
(`FixedJournalClearSplice.lean`).

What the public calls leave in the checkpoint, read from checkpoint.rs and fixed.rs:

```text
 the watermark only, at a        Journal::init of such a disk, append, append_many,
 blob-aligned boundary            prepare_append, append_prepared, sync, commit, start_sync,
                                  prune, snapshot, size, pruning_boundary, init_at_most, and
                                  Inner::truncate (the rewind of merkle::persisted::full)
 other keys: out of the scope     Journal::init_at_size (a clear target, and a hint when the
                                  size is mid-blob: 46 or 63 bytes), Journal::destroy stopped
                                  by a crash (the clear target 0 first), Inner::clear_to_size
                                  (the reset of merkle::persisted::full), and a reopen of a
                                  disk that one of them wrote
```

`Inner::sync` keeps every copy at most 29 bytes long in every crash state of every world it
passes through (`sync_copiesLe_inner`), and `Inner::commit` and the fast path of `Inner::append`
write no copy. The handle of the journal interface carries the bound and the entries with the
watermark only (`RepI.scope`, `JournalRealClauses.lean`), so every crash state of every world a
script of the interface passes through meets `ScopeD`, and the cut lemmas of the journal
(`keeps_cut`, `cut_keeps_or_collision`) are stated there. `Journal::init` does not establish it
yet: `rep_of_init` takes it as a premise. These lemmas serve the documented behaviour of
`Journal::init` on a disk that an open stopped part way
("Recovery scans the two newest blobs, skipping blobs and pages the checkpoint watermark already
acknowledges"), and so of `Journal::sync` and `Journal::commit` ("guaranteeing the current
state will survive a crash") across such an open.
-/

namespace Commonware.Proofs.FixedJournal.Scope

open Commonware Commonware.Runtime
open Commonware.Proofs.Metadata.Real
open Commonware.Std (beValue)
open Commonware.Proofs.Metadata (setKey setKey_same setKey_other)
open Commonware.Proofs.Checkpoint (CpEntries persisted hintFor isMultiple persistS staged_persistS)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

/-! ## The bytes of one copy -/

/-- A copy of at most 28 bytes that passes the checksum test holds no entry: it is the 12 bytes
of a version and its checksum, or no entry decodes from it (`Error::Corruption`). -/
theorem image_short {c : Bytes} (hn : c.size ≠ 0) (hs : c.size < 29) (hv : Verifies c) :
    image c = .valid (UInt64.ofNat (beValue (c.extract 0 8))) [] ∨ image c = .corrupt := by
  have h12 := hv.1
  have hb : (c.extract 8 (c.size - 4)).size = c.size - 12 := by
    simp only [Array.size_extract]
    omega
  unfold image
  rw [ite_eq_right hn, ite_eq_left hv]
  by_cases h0 : c.size = 12
  · left
    have hd : decBody (c.extract 8 (c.size - 4)) = some [] := by
      rw [decBody, ite_eq_left (by omega)]
    rw [hd]
  · right
    have hd : decBody (c.extract 8 (c.size - 4)) = none := by
      rw [decBody, ite_eq_right (by omega), dite_eq_right (by omega)]
    rw [hd]

/-- A copy that fails validation reopens as the empty copy of version 0. -/
theorem copyOf_invalid {c : Bytes} (h : image c = .invalid) : copyOf c = (0, []) := by
  simp only [copyOf, h]

/-- The empty copy reopens as the empty copy of version 0. -/
theorem copyOf_empty {c : Bytes} (h : c.size = 0) : copyOf c = (0, []) := by
  have hi : image c = .valid 0 [] := by simp only [image, ite_eq_left h]
  simp only [copyOf, hi]
  rfl

/--
What a reopen takes from a prefix of a copy of at most 29 bytes that fails validation: the
empty copy of version 0, as from the copy itself, or, when the prefix passes the checksum test,
no entry at the version it shows, or the prefix does not decode (`Error::Corruption`).
-/
theorem copyOf_cut {c : Bytes} (hs : c.size ≤ 29) (hi : image c = .invalid) {m : Nat}
    (hm : m ≤ c.size) :
    (image (c.extract 0 m) ≠ .corrupt ∧ copyOf (c.extract 0 m) = (0, [])) ∨
      (Verifies (c.extract 0 m) ∧
        ((∃ v, copyOf (c.extract 0 m) = (v, [])) ∨ image (c.extract 0 m) = .corrupt)) := by
  have hsz : (c.extract 0 m).size = m := by simp only [Array.size_extract]; omega
  have hc : c.size ≠ 0 ∧ ¬Verifies c := by
    unfold image at hi
    by_cases h0 : c.size = 0
    · rw [ite_eq_left h0] at hi; cases hi
    · by_cases hv : Verifies c
      · rw [ite_eq_right h0, ite_eq_left hv] at hi
        split at hi <;> cases hi
      · exact ⟨h0, hv⟩
  by_cases hm0 : m = 0
  · left
    have he : (c.extract 0 m).size = 0 := by omega
    have hi' : image (c.extract 0 m) = .valid 0 [] := by simp only [image, ite_eq_left he]
    exact ⟨(by rw [hi']; exact fun h => nomatch h), copyOf_empty he⟩
  · by_cases hv : Verifies (c.extract 0 m)
    · right
      refine ⟨hv, ?_⟩
      have hlt : m < c.size := by
        rcases Nat.lt_or_eq_of_le hm with h | h
        · exact h
        · exfalso
          apply hc.2
          have : c.extract 0 m = c := by rw [h]; exact Array.extract_size
          rw [← this]
          exact hv
      rcases image_short (c := c.extract 0 m) (by omega) (by omega) hv with h | h
      · exact .inl ⟨_, by simp only [copyOf, h]; rfl⟩
      · exact .inr h
    · left
      have hi' : image (c.extract 0 m) = .invalid := by
        simp only [image, ite_eq_right (show ¬(c.extract 0 m).size = 0 by omega), ite_eq_right hv]
      exact ⟨(by rw [hi']; exact fun h => nomatch h), copyOf_invalid hi'⟩

/-- `pick` with a left copy that a cut took from a copy loading nothing. -/
theorem pick_cut_left {l' r : U64 × List KV} (h : l' = (0, []) ∨ ∃ v, l' = (v, [])) :
    pick l' r = pick (0, []) r ∨ pick l' r = [] := by
  rcases h with rfl | ⟨v, rfl⟩
  · exact .inl rfl
  · unfold pick
    by_cases hv : v < r.1
    · left
      have h0 : (0 : U64) < r.1 := by
        rw [UInt64.lt_iff_toNat_lt] at hv ⊢
        simp only [UInt64.toNat_zero]
        omega
      rw [ite_eq_left hv, ite_eq_left h0]
    · right
      rw [ite_eq_right hv]

/-- `pick` with a right copy that a cut took from a copy loading nothing. -/
theorem pick_cut_right {l r' : U64 × List KV} (h : r' = (0, []) ∨ ∃ v, r' = (v, [])) :
    pick l r' = pick l (0, []) ∨ pick l r' = [] := by
  have h0 : ¬l.1 < (0 : U64) := by
    rw [UInt64.lt_iff_toNat_lt]
    simp only [UInt64.toNat_zero]
    omega
  rcases h with rfl | ⟨v, rfl⟩
  · exact .inl rfl
  · unfold pick
    rw [ite_eq_right h0]
    by_cases hv : l.1 < v
    · right
      rw [ite_eq_left hv]
    · left
      rw [ite_eq_right hv]

/-- A cut copy of a copy of at most 29 bytes that does not make the reopen fail loads no entry:
the empty copy of version 0, or no entry at the version it shows. -/
theorem copyOf_cut_opens {c c' : Bytes} (hs : c.size ≤ 29)
    (h : image c = .invalid ∧ ∃ m, m ≤ c.size ∧ c' = c.extract 0 m)
    (hn : image c' ≠ .corrupt) : copyOf c' = (0, []) ∨ ∃ v, copyOf c' = (v, []) := by
  obtain ⟨hi, m, hm, rfl⟩ := h
  rcases copyOf_cut hs hi hm with ⟨-, h⟩ | ⟨-, h | h⟩
  · exact .inl h
  · exact .inr h
  · exact absurd h hn

/--
A cut of a disk whose checkpoint copies have at most 29 bytes, which the store reopens, loads
what the disk loads, or no entry.

Premises: the store in `part` reopens on `d` and on its cut `d'` (`CutC`), and each copy on
`d` has at most 29 bytes.
-/
theorem durable_cut {part : String} {d d' : Disk} (ho : Opens part d) (hc : CutC part d d')
    (hs : ∀ i, i < 2 → (copyBytes d part i).size ≤ 29) (ho' : Opens part d') :
    durableOf part d' = durableOf part d ∨ durableOf part d' = fun _ => none := by
  have hpick : pick (copyOf (copyBytes d' part 0)) (copyOf (copyBytes d' part 1)) =
      pick (copyOf (copyBytes d part 0)) (copyOf (copyBytes d part 1)) ∨
      pick (copyOf (copyBytes d' part 0)) (copyOf (copyBytes d' part 1)) = [] := by
    have hn0 : image (copyBytes d' part 0) ≠ .corrupt := fun h => ho'.1 (by
      unfold reopenOf; rw [ite_eq_left (.inl h)])
    have hn1 : image (copyBytes d' part 1) ≠ .corrupt := fun h => ho'.1 (by
      unfold reopenOf; rw [ite_eq_left (.inr (.inl h))])
    rcases hc 0 (by omega) with e0 | c0 <;> rcases hc 1 (by omega) with e1 | c1
    · rw [e0, e1]; exact .inl rfl
    · rw [e0, copyOf_invalid c1.1]
      exact pick_cut_right (copyOf_cut_opens (hs 1 (by omega)) c1 hn1)
    · rw [e1, copyOf_invalid c0.1]
      exact pick_cut_left (copyOf_cut_opens (hs 0 (by omega)) c0 hn0)
    · exact absurd (by unfold reopenOf; rw [ite_eq_left (.inr (.inr ⟨c0.1, c1.1⟩))]) ho.1
  rcases hpick with h | h
  · left
    funext k
    simp only [durableOf, h]
  · right
    funext k
    simp only [durableOf, h]
    rfl

/-- A copy that fails the checksum test is empty or fails validation. -/
theorem empty_or_invalid {c : Bytes} (hv : ¬Verifies c) : c.size = 0 ∨ image c = .invalid := by
  by_cases h0 : c.size = 0
  · exact .inl h0
  · right
    simp only [image, ite_eq_right h0, ite_eq_right hv]

/-- The empty copy loads as the empty copy of version 0. -/
theorem image_empty {c : Bytes} (h0 : c.size = 0) : image c = .valid 0 [] := by
  simp only [image, ite_eq_left h0]

/--
A cut whose cut copies fail the checksum test or are empty reopens as the disk does. So a cut
that reopens to other entries, or does not reopen, shows a nonempty proper prefix of a copy that
passes the checksum test: a CRC-32C collision.

Premises: the store in `part` reopens on `d`, `d'` is a cut of `d` (`CutC`), and each copy of
`d'` that differs from the copy of `d` fails the checksum test.
-/
theorem opens_cut {part : String} {d d' : Disk} (ho : Opens part d) (hc : CutC part d d')
    (hv : ∀ i, i < 2 → copyBytes d' part i ≠ copyBytes d part i →
      ¬Verifies (copyBytes d' part i)) :
    Opens part d' ∧ durableOf part d' = durableOf part d := by
  -- Each copy of the cut reopens as the copy of the disk, and is no longer and no newer.
  have hcopy : ∀ i, i < 2 → copyOf (copyBytes d' part i) = copyOf (copyBytes d part i) ∧
      (image (copyBytes d' part i) = .corrupt → image (copyBytes d part i) = .corrupt) ∧
      (image (copyBytes d' part i) = .invalid → image (copyBytes d part i) = .invalid) ∧
      (copyBytes d' part i).size ≤ (copyBytes d part i).size := by
    intro i hi
    rcases hc i hi with e | hcut
    · rw [e]; exact ⟨rfl, id, id, Nat.le_refl _⟩
    · by_cases he : copyBytes d' part i = copyBytes d part i
      · rw [he]; exact ⟨rfl, id, id, Nat.le_refl _⟩
      · obtain ⟨m, hm, hx⟩ := hcut.2
        have hsz : (copyBytes d' part i).size ≤ (copyBytes d part i).size := by
          rw [hx, Array.size_extract]; omega
        rcases empty_or_invalid (hv i hi he) with h0 | hinv
        · have hi0 := image_empty h0
          refine ⟨by rw [copyOf_empty h0, copyOf_invalid hcut.1], fun h => ?_, fun h => ?_, hsz⟩
          · rw [hi0] at h; cases h
          · rw [hi0] at h; cases h
        · refine ⟨by rw [copyOf_invalid hinv, copyOf_invalid hcut.1], fun h => ?_,
            fun _ => hcut.1, hsz⟩
          rw [hinv] at h; cases h
  obtain ⟨c0, k0, i0, s0⟩ := hcopy 0 (by omega)
  obtain ⟨c1, k1, i1, s1⟩ := hcopy 1 (by omega)
  refine ⟨⟨?_, fun i hi => ?_⟩, ?_⟩
  · intro h
    apply ho.1
    unfold reopenOf at h ⊢
    by_cases hb : image (copyBytes d' part 0) = .corrupt ∨
        image (copyBytes d' part 1) = .corrupt ∨
        (image (copyBytes d' part 0) = .invalid ∧ image (copyBytes d' part 1) = .invalid)
    · rw [ite_eq_left (by
        rcases hb with hb | hb | ⟨hb0, hb1⟩
        · exact .inl (k0 hb)
        · exact .inr (.inl (k1 hb))
        · exact .inr (.inr ⟨i0 hb0, i1 hb1⟩))]
    · rw [ite_eq_right hb] at h
      cases h
  · obtain ⟨hlt, hver⟩ := ho.2 i hi
    rcases Nat.lt_or_ge i 1 with h | h
    · have : i = 0 := by omega
      subst this
      exact ⟨Nat.lt_of_le_of_lt s0 hlt, by rw [c0]; exact hver⟩
    · have : i = 1 := by omega
      subst this
      exact ⟨Nat.lt_of_le_of_lt s1 hlt, by rw [c1]; exact hver⟩
  · funext k
    simp only [durableOf, c0, c1]

/-! ## The commits of the checkpoint in scope -/

/-- The entries of the checkpoint hold the watermark and nothing else. -/
def WmOnly (e : CpEntries) : Prop := ∀ k, k ≠ 3 → e k = none

/-- `persist` with a boundary at a multiple of the items per blob keeps the entries with the
watermark only: the boundary hint is removed or absent (`hintFor`). -/
theorem wmOnly_persisted {e : CpEntries} (h : WmOnly e) {ipb b : U64}
    (hb : isMultiple b ipb = true) (wm : U64) : WmOnly (persisted e ipb b wm) := by
  intro k hk
  unfold persisted
  rw [setKey_other _ _ _ _ hk]
  by_cases h1 : k = 1
  · subst h1
    rw [setKey_same]
    simp only [hintFor, hb, ite_true]
  · rw [setKey_other _ _ _ _ h1]
    exact h k hk

/-- A copy of one entry has 29 bytes: the version, the entry and the checksum. -/
theorem encCopy_one (ver : U64) (e : KV) : (encCopy ver [e]).size = 29 := by
  rw [encCopy_size]
  rfl

/-- A commit whose copy is no shorter than the copy it replaces writes it and resizes nothing. -/
theorem commitLog_grow {old new : Bytes} (h : old.size ≤ new.size) :
    commitLog old new = [.write 0 new false] := by
  unfold commitLog
  rw [ite_eq_right (by omega)]

/-- A crash in a commit of 29 bytes over a copy of at most 29 bytes leaves at most 29. -/
theorem crash_commit_le {old new t : Bytes} (ho : old.size ≤ 29) (hn : new.size = 29)
    (h : crashContents old (commitLog old new) t) : t.size ≤ 29 := by
  rw [commitLog_grow (by omega)] at h
  have := (crashContents_unsynced_write_size old 0 new t h).2
  omega

/-- The commit of a store whose staged entries hold the watermark and nothing else writes 29
bytes. -/
theorem newBytes_wmOnly {s : InnerS} {cb : Copies} (hv : ValidAt s cb)
    (hw : WmOnly (stagedOf s)) (h3 : stagedOf s 3 ≠ none) : (newBytes s).size = 29 := by
  have hl : ∀ k, stagedOf s k = s.map.entries.lookup k := fun k => by
    simp only [stagedOf, Std.CollectionsLaws.lookup_u64]
  have hnd : (s.map.entries.map Prod.fst).Nodup :=
    hv.sorted.imp fun h => Nat.ne_of_lt h ∘ fun e => by rw [e]
  have hsub : s.map.entries.map Prod.fst ⊆ [(3 : U64)] := by
    intro k hk
    obtain ⟨⟨k', v⟩, hm, rfl⟩ := List.mem_map.mp hk
    have hs : stagedOf s k' = some v := by rw [hl]; exact lookup_of_mem hv.sorted hm
    by_cases h : k' = 3
    · exact List.mem_singleton.mpr h
    · rw [hw k' h] at hs
      cases hs
  have hle := List.Nodup.length_le_of_subset hnd hsub
  have hpos : 0 < (s.map.entries.map Prod.fst).length := by
    cases h : stagedOf s 3 with
    | none => exact absurd h h3
    | some v =>
      rw [hl] at h
      exact List.length_pos_of_mem (List.mem_map.mpr ⟨(3, v), mem_of_lookup h, rfl⟩)
  rw [List.length_map] at hle hpos
  simp only [List.length_singleton] at hle
  rw [newBytes, encCopy_size]
  omega

/-! ## A commit keeps the copies short -/

/-- The copies of the store in partition `part` on disk `d` have at most `B` bytes. -/
def CopiesLe (part : String) (B : Nat) (d : Disk) : Prop :=
  ∀ i, i < 2 → (copyBytes d part i).size ≤ B

/-- Part way through a commit each copy in every crash state has at most `B` bytes, when the
copies the handle keeps and the new copy have at most `B`: the commit writes the new copy over
the target copy and keeps the other one. -/
theorem crashOf_copy_le {s : Store} {w v : World} (hl : LiveIdle s w)
    (h : CrashOf s w v (Allowed w s._0)) {B : Nat}
    (hB : ∀ i, i < 2 → (copiesOf w s._0 i).size ≤ B) (hnew : (newBytes s._0).size ≤ B)
    {d : Disk} (hd : crashStates v d) {i : Nat} (hi : i < 2) :
    (copyBytes d s._0.partition i).size ≤ B := by
  obtain ⟨l, ha, hc⟩ := h d hd
  have hm := hl.mid ha
  have hv := hl.valid
  have hct : i = cur s._0 ∨ i = tgt s._0 := by
    rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h0, h1⟩ <;> omega
  rcases hct with rfl | rfl
  · obtain ⟨f, hN, hp, hb⟩ := hm.kept
    rw [hN.crashed_pinned hp hc, hb]
    exact hB _ hi
  · obtain ⟨f, hN, hin⟩ := hm.torn
    obtain ⟨c, hcc, hb⟩ := hN.crashed hc
    have hsz := commitLog_size_le (hin c hcc)
    have hold : (oldBytes w s._0).size ≤ B := hB _ hi
    rw [hb]
    omega

/--
`Metadata::sync` keeps every copy at most `B` bytes long in every crash state of every world it
passes through, when the copies are before the call and the copy it writes has at most `B`
bytes. A commit of the watermark only writes 29 bytes (`newBytes_wmOnly`): so no commit of the
checkpoint in scope leaves a copy longer than 29 bytes, and none shrinks a copy.

Premises: a live handle (idle, busy or failed) with room for one more version, a store that
fits one blob page, a tame start world whose crash states meet `CopiesLe`, and a new copy of
at most `B` bytes.
-/
theorem sync_copiesLe_always
    (s : Store) (w : World) (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) (ht : Tame w) {B : Nat}
    (hnew : (newBytes s._0).size ≤ B) (hst : CrashSafe (CopiesLe s._0.partition B) w) :
    (Metadata.sync.closure_0 s).Always (SafeAt (CopiesLe s._0.partition B)) w := by
  refine sync_live_always s w hl hroom hs ht hst ?_
  rintro s1 w1 hs1 hi hsh - v - hc d hd j hj
  have hp : s1._0.partition = s._0.partition := by rcases hs1 with rfl | rfl <;> rfl
  have hn : newBytes s1._0 = newBytes s._0 := by rcases hs1 with rfl | rfl <;> rfl
  obtain ⟨d1, hd1⟩ := crashStates_nonempty w1
  have hB : ∀ i, i < 2 → (copiesOf w1 s1._0 i).size ≤ B := fun i hi' => by
    rw [← hi.copyBytes_crash hd1 hi', hp]
    exact hst d1 (hsh d1 hd1) i hi'
  rw [← hp]
  exact crashOf_copy_le hi hc hB (by rw [hn]; exact hnew) hd hj

/--
`Checkpoint::persist` keeps every checkpoint copy at most `B` bytes long in every crash state of
every world it passes through, when the copies are before the call and the copy its commit writes
has at most `B` bytes (`sync_copiesLe_always` at the store that `persist` stages).

Premises: a usable store under `home` with room for one commit, entries that fit one commit, a
tame start world whose crash states meet `CopiesLe`, and a new copy of at most `B` bytes.
-/
theorem copiesLe_persist_always
    {home : Config Unit} (cp : Checkpoint Storage) (ipb b wm : U64)
    {w : World} (hlive : (storeContract 0).Live cp.metadata w)
    (hroom : 0 < ((storeContract 0).abs cp.metadata).headroom)
    (hfit : (storeContract 0).Fits (persistS (storeContract 0) cp ipb b wm).metadata)
    (hhome : ((storeContract 0).abs cp.metadata).home = home) (ht : Tame w) {B : Nat}
    (hnew : (newBytes (persistS (storeContract 0) cp ipb b wm).metadata._0).size ≤ B)
    (hst : CrashSafe (CopiesLe home.partition B) w) :
    (Checkpoint.persist.closure_0 cp ipb b wm).Always (SafeAt (CopiesLe home.partition B)) w := by
  have hv := (storeContract 0).valid_of_live _ _ hlive
  have hs := staged_persistS (storeContract 0) cp ipb b wm
  have habs := hs.1 hv
  have hl' := hs.2.1 w hlive
  have hpart : (persistS (storeContract 0) cp ipb b wm).metadata._0.partition = home.partition := by
    have h1 : ((storeContract 0).abs (persistS (storeContract 0) cp ipb b wm).metadata).home =
        home := by rw [habs]; exact hhome
    exact congrArg (fun c : Config Unit => c.partition) h1
  have hroom' : 0 < (absOf (persistS (storeContract 0) cp ipb b wm).metadata).headroom := by
    have h1 : ((storeContract 0).abs (persistS (storeContract 0) cp ipb b wm).metadata).headroom =
        ((storeContract 0).abs cp.metadata).headroom := by rw [habs]
    exact h1 ▸ hroom
  have h := sync_copiesLe_always _ w hl'.1 hroom' hfit ht hnew (by rw [hpart]; exact hst)
  rw [hpart] at h
  rw [M.always_congr_erase (Proofs.Checkpoint.persist_erase (storeContract 0) cp ipb b wm hv),
    M.always_congr_erase (Proofs.Checkpoint.sync_closure_erase (storeContract 0) _)]
  exact M.always_bind.mpr ⟨h, fun r w1 hr => M.always_pure.mpr (h.result_ok hr)⟩

/-! ## The scope of the interface on a crash state -/

/-- The checkpoint store in partition `part` on disk `d` is in the scope of the journal
interface: a reopen loads the watermark only, and each copy has at most 29 bytes. -/
def ScopeD (part : String) (d : Disk) : Prop := WmOnly (durableOf part d) ∧ CopiesLe part 29 d

/-- `CopiesLe` is a function of the two copies. -/
theorem copiesLe_of_view {part : String} {B : Nat} {d d₀ : Disk}
    (he : copiesView part d = copiesView part d₀) (h : CopiesLe part B d₀) :
    CopiesLe part B d := by
  intro i hi
  rw [← copyIn_copiesView hi, he, copyIn_copiesView hi]
  exact h i hi

/-- `ScopeD` is a function of the two copies. -/
theorem ScopeD.of_view {part : String} {d d₀ : Disk}
    (he : copiesView part d = copiesView part d₀) (h : ScopeD part d₀) : ScopeD part d := by
  have h0 : copyBytes d part 0 = copyBytes d₀ part 0 := congrArg Prod.fst he
  have h1 : copyBytes d part 1 = copyBytes d₀ part 1 := congrArg Prod.snd he
  have hd : durableOf part d = durableOf part d₀ := by
    funext k
    simp only [durableOf, h0, h1]
  exact ⟨hd ▸ h.1, copiesLe_of_view he h.2⟩

/-- A step whose crash states show the copies of crash states of the world before keeps
`ScopeD` in every crash state. -/
theorem ScopeD.old {part : String} {w w' : World}
    (ho : Commonware.Proofs.Metadata.Old (copiesView part) w w')
    (h : CrashSafe (ScopeD part) w) : CrashSafe (ScopeD part) w' := by
  intro d hd
  obtain ⟨d₀, hd₀, he⟩ := ho d hd
  exact ScopeD.of_view he (h d₀ hd₀)

/-- A cut keeps every copy at most `B` bytes long: it keeps a copy or takes a prefix of it. -/
theorem copiesLe_cut {part : String} {B : Nat} {d d' : Disk} (hc : CutC part d d')
    (h : CopiesLe part B d) : CopiesLe part B d' := by
  intro i hi
  have hb := h i hi
  rcases hc i hi with he | ⟨-, m, hm, he⟩
  · rw [he]
    exact hb
  · rw [he, Array.size_extract]
    omega

/-- A cut that reopens keeps `ScopeD`: it loads what the disk loads or no entry
(`durable_cut`), and its copies are no longer. -/
theorem ScopeD.cut {part : String} {d d' : Disk} (h : ScopeD part d) (ho : Opens part d)
    (hc : CutC part d d') (ho' : Opens part d') : ScopeD part d' := by
  refine ⟨?_, copiesLe_cut hc h.2⟩
  rcases durable_cut ho hc h.2 ho' with he | he
  · rw [he]
    exact h.1
  · rw [he]
    intro _ _
    rfl

/-! ## `Inner::sync` in the scope -/

section sync

open Commonware.Glue Commonware.Proofs.Metadata Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model
open Commonware.Proofs.FixedJournal.R3Always
open Commonware.Proofs.Durability
open commonware_storage.journal.contiguous.fixed (Inner)

variable {A : Type} {G : Geom} {lo : Nat} {home : Config Unit}

/-- The commit that `Inner::sync` makes on a checkpoint that holds the watermark only, from a
pruning boundary at a multiple of the items per blob, writes 29 bytes: `persist` stages the
watermark and no boundary hint. -/
theorem newBytes_syncStore
    {j : Inner Storage A} {w : World}
    (hl : (storeContract 0).Live j.checkpoint.metadata w)
    (hw : WmOnly ((storeContract 0).abs j.checkpoint.metadata).staged)
    (hb : isMultiple j.bounds.start j.perBlob = true) :
    (newBytes (R3Always.syncStore j)._0).size = 29 := by
  have hv : (storeContract 0).Valid j.checkpoint.metadata := (storeContract 0).valid_of_live _ _ hl
  have hst := staged_persistS (storeContract 0) j.checkpoint j.perBlob j.bounds.start
    j.bounds.«end»
  have he : stagedOf (R3Always.syncStore j)._0 =
      persisted ((storeContract 0).abs j.checkpoint.metadata).staged j.perBlob j.bounds.start
        j.bounds.«end» :=
    congrArg Commonware.Proofs.Metadata.State.staged (hst.1 hv)
  have hl' : Live (R3Always.syncStore j) w := (hst.2.1 w hl).1
  refine newBytes_wmOnly hl'.valid ?_ ?_
  · rw [he]
    exact wmOnly_persisted hw hb _
  · rw [he]
    simp [persisted]

/-- The entries that `Inner::sync` commits hold the watermark only, from a checkpoint that
holds the watermark only and a pruning boundary at a multiple of the items per blob. -/
theorem wmOnly_syncEntries {j : Inner Storage A}
    (hw : WmOnly ((storeContract 0).abs j.checkpoint.metadata).staged)
    (hb : isMultiple j.bounds.start j.perBlob = true) : WmOnly (syncEntries j) :=
  wmOnly_persisted hw hb _

/--
`Inner::sync` keeps every checkpoint copy at most 29 bytes long in every crash state of every
world it passes through, also when the run never returns: the sync of the blobs writes no copy
(`StopD`: the copies of a crash state of the start), the wait writes nothing, and the commit
of `persist` writes a copy of 29 bytes over one of at most 29 (`copiesLe_persist_always`).
This serves `Journal::sync`: "guaranteeing the current state will survive a crash", across a
stopped reset of the checkpoint in the next open.

Premises: `SyncReady` (as `R3Always.sync_always`), a checkpoint that stages the watermark only,
a pruning boundary at a multiple of the items per blob, and copies of at most 29 bytes in every
crash state of the start.
-/
theorem sync_copiesLe_inner
    [PagedInv.PathEnv] (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w)
    (hw : WmOnly ((storeContract 0).abs j.checkpoint.metadata).staged)
    (hb : isMultiple j.bounds.start j.perBlob = true)
    (hc : CrashSafe (CopiesLe home.partition 29) w) :
    (Inner.sync.closure_0 j).Always (SafeAt (CopiesLe home.partition 29)) w := by
  refine sync_walk j k hr ((start_sync_always hr.part j.blobs j.bounds.«end» hr.rest
      hr.holds).mono fun _ h => h.mono fun d hd => ?_) fun _ w₂ hpost hv₂ => ?_
  · obtain ⟨⟨d₀, hd₀, he⟩, -⟩ := hd
    exact copiesLe_of_view he (hc d₀ hd₀)
  obtain ⟨hkept₂, hkeep₂, hrest₂, -⟩ := hpost
  have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
    (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
  exact copiesLe_persist_always j.checkpoint j.perBlob j.bounds.start j.bounds.«end»
    hlive₂ hr.room (FixedJournal.Real.fits_persist_la hlive₂ hr.keys
      j.perBlob j.bounds.start j.bounds.«end») hr.home (tame_of_rest hrest₂)
    (B := 29) (Nat.le_of_eq (newBytes_syncStore hlive₂ hw hb)) hv₂.2


end sync

end Commonware.Proofs.FixedJournal.Scope
