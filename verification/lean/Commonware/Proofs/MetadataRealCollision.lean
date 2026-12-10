import Commonware.Proofs.MetadataRealCrash
import Commonware.Proofs.MetadataContract

/-!
# The checksum collision of one commit

A commit replaces the bytes `old` of the target blob by `new`. A crash can leave any torn
image of the commit on that blob. The store tells a torn image from a copy by the checksum
alone (`storage.rs:181-199`), so one event is beyond its reach:

```text
 Collides old new t     t is a crash content of the commit log over old   a torn image
                        Verifies t                                        crc32 of its body is
                                                                          its trailer
                        t ≠ old,  t ≠ new                                 it is neither copy
```

`Collides` speaks of the two copies of this commit, of one byte string and of `crc32`, the
checksum the generated code calls. It is a checksum collision and nothing else.
`CollisionOn w s d` says that disk `d` shows such an image on the target blob of the next
commit of `s`, on the other blob the copy the handle keeps, which the commit does not write,
and that the image decides the reopen (`TakesReopen`). A crash state part way through a
commit that shows the collision is such a disk (`MidCommit.crashed_or`), so the exception of
a commit is a fact about the actual crash disk.

```text
 target blob in a crash state          a reopen loads                 lemma
 old                                   the copy at the cursor         Valid.pick_torn_or
 new                                   the staged entries
 torn, fails the checksum              the copy at the cursor
 torn, passes, decodes, loses race     the copy at the cursor
 torn, passes, no decode or wins       no claim: CollisionOn holds
```

`MidCommit.crashed_or` is this table for every crash state of a disk part way through a
commit. It has no premise about the checksum. `CrcOk w s`, the proviso of the guarded
statements, says that no disk shows the event. It is `TornFree` of the two copies
(`crcOk_iff_tornFree`), and it is false for a commit that changes 34 or more body bytes: the
checksum is affine (`not_crcOk_of_affine`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime
open Commonware.Std.Collections (lookup)

/--
`t` is a torn image of the commit that replaces `old` by `new`, it passes the checksum test
of `load`, and it is neither copy.
-/
structure Collides (old new t : Bytes) : Prop where
  /-- A crash can leave `t` on the blob: a crash content of the commit log over `old`. -/
  torn : crashContents old (commitLog old new) t
  /-- The last four bytes of `t` are `crc32` of the bytes before them. -/
  verifies : Verifies t
  ne_old : t ≠ old
  ne_new : t ≠ new

/-- The commit that replaces `old` by `new` has a torn image that collides. -/
def Collision (old new : Bytes) : Prop := ∃ t, Collides old new t

/-- The CRC proviso of a commit is the absence of a colliding torn image. -/
theorem tornFree_iff_not_collision (old new : Bytes) :
    TornFree old new ↔ ¬Collision old new := by
  constructor
  · rintro h ⟨t, ht⟩
    rcases h t ht.torn ht.verifies with h | h
    · exact ht.ne_old h
    · exact ht.ne_new h
  · intro h t ht hv
    by_cases ho : t = old
    · exact .inl ho
    · by_cases hn : t = new
      · exact .inr hn
      · exact (h ⟨t, ht, hv, ho, hn⟩).elim

/--
Bytes `t` on blob `i` decide a reopen against bytes `k` on the other blob: `t` passes the
checksum and does not decode, so `init` returns `Error::Corruption`, or the version of `t`
wins the race of `pick` (storage.rs:117-125).

```text
 blob of t   t wins when
 0           version t >= version k     a tie keeps blob 0
 1           version t >  version k
```
-/
def TakesReopen (i : Nat) (t k : Bytes) : Prop :=
  image t = .corrupt ∨
    if i = 0 then ¬(copyOf t).1 < (copyOf k).1 else (copyOf k).1 < (copyOf t).1

/-- Bytes on blob `i` that do not decide the reopen decode, have a version at most that of the
other blob, and a reopen loads the other blob. -/
theorem pick_of_not_takes {i : Nat} {b : Nat → Bytes} (hi : i < 2)
    (h : ¬TakesReopen i (b i) (b (1 - i))) :
    pick (copyOf (b 0)) (copyOf (b 1)) = (copyOf (b (1 - i))).2 ∧
      image (b i) ≠ .corrupt ∧ (copyOf (b i)).1 ≤ (copyOf (b (1 - i))).1 := by
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
  · have h0 : ¬(image (b 0) = .corrupt ∨ ¬(copyOf (b 0)).1 < (copyOf (b 1)).1) := h
    rw [not_or, Decidable.not_not] at h0
    exact ⟨pick_right h0.2, h0.1, UInt64.le_of_lt h0.2⟩
  · have h1 : ¬(image (b 1) = .corrupt ∨ (copyOf (b 0)).1 < (copyOf (b 1)).1) := h
    rw [not_or] at h1
    exact ⟨pick_left h1.2, h1.1, UInt64.not_lt.mp h1.2⟩

variable {w : World} {s : InnerS}

/-- Disk `d` shows, on the target blob of the next commit of `s`, a torn image of that commit
that passes the checksum test and is neither the old copy, the bytes the target buffer shows in
`w`, nor the new copy. The other blob, the copy at the cursor of a well formed handle, shows
the bytes its buffer shows in `w`: the commit does not write it. The torn image decides a
reopen of `d` (`TakesReopen`): a torn image that decodes and loses the version race leaves
the copy at the cursor in charge, and is no exception. -/
def CollisionOn (w : World) (s : InnerS) (d : Disk) : Prop :=
  Collides (oldBytes w s) (newBytes s) (copyBytes d s.partition (tgt s)) ∧
    copyBytes d s.partition (1 - tgt s) = copiesOf w s (1 - tgt s) ∧
    TakesReopen (tgt s) (copyBytes d s.partition (tgt s)) (copyBytes d s.partition (1 - tgt s))

theorem CollisionOn.collision {d : Disk} (h : CollisionOn w s d) :
    Collision (oldBytes w s) (newBytes s) := ⟨_, h.1⟩

/--
The CRC proviso of the next commit of `s` from world `w`: no torn image of it other than the
two copies passes the checksum test. Then no disk shows the collision
(`CrcOk.not_collisionOn`). It is false for large commits: the checksum is affine
(`not_crcOk_of_affine`).
-/
def CrcOk (w : World) (s : InnerS) : Prop := ¬Collision (oldBytes w s) (newBytes s)

/-- Under the CRC proviso no disk shows the collision. -/
theorem CrcOk.not_collisionOn (h : CrcOk w s) (d : Disk) : ¬CollisionOn w s d :=
  fun hc => h hc.collision

/-- The disk whose only blob is copy `i` of partition `part`, holding `t`. -/
def diskWith (part : String) (i : Nat) (t : Bytes) : Disk :=
  ⟨[⟨some ⟨part, nameOf i⟩, some 0, t, [], 0, .settled, false, .absent⟩], [part]⟩

theorem copyBytes_diskWith (part : String) (i : Nat) (t : Bytes) :
    copyBytes (diskWith part i t) part i = t := by
  simp [copyBytes, diskWith, Disk.find, Disk.lookup, File.visible, applyLog]

/-- The disk whose partition holds two copies with the bytes `c0` and `c1`. -/
def diskWith2 (part : String) (c0 c1 : Bytes) : Disk :=
  ⟨[⟨some ⟨part, nameOf 0⟩, some 0, c0, [], 0, .settled, false, .absent⟩,
    ⟨some ⟨part, nameOf 1⟩, some 0, c1, [], 0, .settled, false, .absent⟩], [part]⟩

theorem copyBytes_diskWith2 (part : String) (c0 c1 : Bytes) :
    copyBytes (diskWith2 part c0 c1) part 0 = c0 ∧
      copyBytes (diskWith2 part c0 c1) part 1 = c1 := by
  have hne : nameOf 1 ≠ nameOf 0 := by decide
  constructor
  · simp [copyBytes, diskWith2, Disk.find, Disk.lookup, File.visible, applyLog,
      List.findIdx?_cons]
  · simp [copyBytes, diskWith2, Disk.find, Disk.lookup, File.visible, applyLog,
      List.findIdx?_cons, hne.symm]

/-- A disk whose partition holds `a` in copy `i` and `b` in the other copy. -/
theorem exists_copies (part : String) {i : Nat} (hi : i < 2) (a b : Bytes) :
    ∃ d, copyBytes d part i = a ∧ copyBytes d part (1 - i) = b := by
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
  · exact ⟨diskWith2 part a b, copyBytes_diskWith2 part a b⟩
  · exact ⟨diskWith2 part b a, (copyBytes_diskWith2 part b a).symm⟩

/-- The CRC proviso is `TornFree` of the bytes the commit replaces and the bytes it writes. -/
theorem crcOk_iff_tornFree : CrcOk w s ↔ TornFree (oldBytes w s) (newBytes s) :=
  (tornFree_iff_not_collision _ _).symm

/--
Whatever crash content of the commit log the target blob shows, a reopen loads the copy at the
cursor or the staged entries, or the content is a colliding torn image that decides the reopen.
No premise about the checksum.
-/
theorem Valid.pick_torn_or (hv : Valid w s) {b : Nat → Bytes}
    (hc : b (cur s) = copiesOf w s (cur s))
    (ht : crashContents (oldBytes w s) (commitLog (oldBytes w s) (newBytes s)) (b (tgt s))) :
    pick (copyOf (b 0)) (copyOf (b 1)) = entriesOf w s (cur s) ∨
      pick (copyOf (b 0)) (copyOf (b 1)) = s.map.entries ∨
      Collides (oldBytes w s) (newBytes s) (b (tgt s)) ∧
        TakesReopen (tgt s) (b (tgt s)) (b (1 - tgt s)) := by
  by_cases hver : Verifies (b (tgt s))
  · by_cases hold : b (tgt s) = oldBytes w s
    · exact .inl (hv.pick_old hc hold)
    · by_cases hnew : b (tgt s) = newBytes s
      · exact .inr (.inl (hv.pick_new hc hnew))
      · by_cases hw : TakesReopen (tgt s) (b (tgt s)) (b (1 - tgt s))
        · exact .inr (.inr ⟨⟨ht, hver, hold, hnew⟩, hw⟩)
        · refine .inl ?_
          rw [(pick_of_not_takes (tgt_lt_two s) hw).1, hv.other_eq_cur, hc]
          rfl
  · exact .inl (hv.pick_zero hc (copyOf_torn hver))

/--
Every crash state of a disk part way through a commit shows the entries of the copy at the
cursor or the staged entries, or shows the collision on the target blob.
-/
theorem MidCommit.crashed_or {d d2 : Disk} (hv : Valid w s) (hm : MidCommit w s d)
    (hc : d.crashed d2) : OldNew w s d2 ∨ CollisionOn w s d2 := by
  obtain ⟨fc, hfc, hp, hb⟩ := hm.kept
  obtain ⟨ft, hft, hin⟩ := hm.torn
  obtain ⟨c, hcc, hbt⟩ := hft.crashed hc
  have hcur : copyBytes d2 s.partition (cur s) = copiesOf w s (cur s) := by
    rw [hfc.crashed_pinned hp hc, hb]
  have htgt := hin c hcc
  rw [← hbt] at htgt
  rcases hv.pick_torn_or (b := copyBytes d2 s.partition) hcur htgt with h | h | h
  · exact .inl (.inl (by unfold durableOf; rw [h]))
  · exact .inl (.inr (by unfold durableOf; rw [h]; rfl))
  · exact .inr ⟨h.1, by rw [hv.other_eq_cur]; exact hcur, h.2⟩

/-- A crash state of a disk part way through a commit whose target blob shows a colliding torn
image that decides the reopen shows the collision: the blob at the cursor keeps its bytes. -/
theorem MidCommit.collisionOn_of {d d2 : Disk} (hv : Valid w s) (hm : MidCommit w s d)
    (hc : d.crashed d2)
    (ht : Collides (oldBytes w s) (newBytes s) (copyBytes d2 s.partition (tgt s)))
    (hw : TakesReopen (tgt s) (copyBytes d2 s.partition (tgt s))
      (copyBytes d2 s.partition (1 - tgt s))) :
    CollisionOn w s d2 := by
  obtain ⟨f, hf, hp, hb⟩ := hm.kept
  refine ⟨ht, ?_, hw⟩
  rw [hv.other_eq_cur, hf.crashed_pinned hp hc, hb]

/-! ## The post of `sync` without a proviso -/

/--
What `sync` on a handle without a started sync can leave. Ok: the returned handle is live,
stages the same entries, and every crash state shows them. Error or crash: every crash state
shows old entries, or the staged entries, or the collision on the target blob of this commit.
-/
def syncPostU (s : Store) (w : World) : Post (core.result.Result Store MError) where
  ok r w' :=
    match r with
    | .Ok s' =>
      LiveIdle s' w' ∧ s'._0.map = s._0.map ∧ s'._0.partition = s._0.partition ∧
        (absOf s).headroom ≤ (absOf s').headroom + 1 ∧
        CrashSafe (fun d => durableOf s._0.partition d = stagedOf s._0) w'
    | .Err _ =>
      OldOrNewOr (durableOf s._0.partition) w w' (stagedOf s._0) (CollisionOn w s._0)
  crash w' := OldOrNewOr (durableOf s._0.partition) w w' (stagedOf s._0) (CollisionOn w s._0)

end Commonware.Proofs.Metadata.Real
