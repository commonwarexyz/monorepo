import Commonware.Proofs.MetadataRealCollision
import Commonware.Std.BufferLaws

/-!
# The bytes of the two copies, apart from the buffers that keep them

A handle keeps the bytes of each copy in an `IoBufMut` (`Wrapper.data`, storage.rs:30-37). The
generated buffer keeps its bytes in the heap of the world, so the bytes of a copy are a fact
about a world, read through `Std/BufferLaws.lean`. `cb : Copies` names the bytes of copy 0 and
copy 1. The facts of the handle are stated over the handle and `cb`, with no buffer and no
world, and one predicate ties `cb` to a world.

```text
 statement             reads                           says
 ValidAt s cb          handle fields, cb               the handle is well formed, its copies
                                                       hold the bytes cb
 BufShows w s hs cb    the buffers of the copies in w  they are valid with hs and show cb
 HoldsCopy d .. b f    disk d                          the blob of a copy shows the bytes b
 entriesAt cb i        cb                              what a reopen loads from copy i
 CollisionAt s cb d    cb, disk d                      a torn image of the next commit on d
                                                       passes the checksum, is no copy and
                                                       is chosen at reopen
```

A step of another task and a frame keep the bytes (`BufShows.rely`, `BufShows.frame`): the
bytes of a copy change only through the store's own buffer operations. `copiesOf w s` are the
bytes the buffers show in `w`, so a statement about a live handle in a world needs no `cb` of
its own.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Buf
open Commonware.Std.Collections (lookup find)

variable {w w' : World} {s : InnerS} {hs : List Handle} {cb : Copies}

/-! ## The handle with the bytes of its copies -/

/-- The entries a handle with a started sync has in flight: those of the copy at the cursor,
which the sync makes durable. -/
noncomputable def inflightAt (s : Store) (cb : Copies) : Option (Entries U64 V64) :=
  if s._0.state.pending.isSome then some fun k => lookup k (entriesAt cb (cur s._0)) else none

/-! ## The checksum collision of the next commit -/

/-- Disk `d` shows, on the target blob of the next commit of `s`, a torn image of that commit
that passes the checksum test and is neither the old copy `cb (tgt s)` nor the new one, and on
the other blob, the copy at the cursor of a well formed handle, the bytes `cb` of that copy:
the commit does not write it. The torn image decides a reopen of `d` (`TakesReopen`). -/
def CollisionAt (s : InnerS) (cb : Copies) (d : Disk) : Prop :=
  Collides (cb (tgt s)) (newBytes s) (copyBytes d s.partition (tgt s)) ∧
    copyBytes d s.partition (1 - tgt s) = cb (1 - tgt s) ∧
    TakesReopen (tgt s) (copyBytes d s.partition (tgt s)) (copyBytes d s.partition (1 - tgt s))

theorem CollisionAt.collision {d : Disk} (h : CollisionAt s cb d) :
    Collision (cb (tgt s)) (newBytes s) := ⟨_, h.1⟩

/-- The CRC proviso of the next commit of `s` with copies `cb`: no torn image of it other than
the two copies passes the checksum test. Then no disk shows its collision. It is false for large
commits: the checksum is affine (`not_crcOk_of_affine`). -/
def CrcOkAt (s : InnerS) (cb : Copies) : Prop := ¬Collision (cb (tgt s)) (newBytes s)

/-- The CRC proviso is `TornFree` of the bytes the commit replaces and the bytes it writes. -/
theorem crcOkAt_iff_tornFree : CrcOkAt s cb ↔ TornFree (cb (tgt s)) (newBytes s) :=
  (tornFree_iff_not_collision _ _).symm

/--
Whatever crash content of the commit log the target blob shows, a reopen loads the copy at the
cursor or the staged entries, or the content is a colliding torn image. No premise about the
checksum.
-/
theorem ValidAt.pick_torn_or (hv : ValidAt s cb) {b : Nat → Bytes}
    (hc : b (cur s) = cb (cur s))
    (ht : crashContents (cb (tgt s)) (commitLog (cb (tgt s)) (newBytes s)) (b (tgt s))) :
    pick (copyOf (b 0)) (copyOf (b 1)) = entriesAt cb (cur s) ∨
      pick (copyOf (b 0)) (copyOf (b 1)) = s.map.entries ∨
      Collides (cb (tgt s)) (newBytes s) (b (tgt s)) ∧
        TakesReopen (tgt s) (b (tgt s)) (b (1 - tgt s)) := by
  by_cases hver : Verifies (b (tgt s))
  · by_cases hold : b (tgt s) = cb (tgt s)
    · exact .inl (hv.pick_old hc hold)
    · by_cases hnew : b (tgt s) = newBytes s
      · exact .inr (.inl (hv.pick_new hc hnew))
      · by_cases hw : TakesReopen (tgt s) (b (tgt s)) (b (1 - tgt s))
        · exact .inr (.inr ⟨⟨ht, hver, hold, hnew⟩, hw⟩)
        · refine .inl ?_
          rw [(pick_of_not_takes (tgt_lt_two s) hw).1, hv.other_eq_cur, hc]
          rfl
  · exact .inl (hv.pick_zero hc (copyOf_torn hver))

/-! ## The entries in flight and the exception of a commit, in a world

The fields `inflight` and `Torn` of `realContract` read the bytes that the buffers of the
copies show in a world. They read nothing else of the world, so a step of another task and an
own effect that keeps the cells of the buffers keep them.
-/

/-- The entries a started sync that was not observed writes, read from the bytes the buffer of
the copy at the cursor shows in `w`. -/
noncomputable abbrev inflightIn (x : Store) (w : World) : Option (Entries U64 V64) :=
  inflightAt x (copiesOf w x._0)

/-- Disk `d` shows, on the target blob of the next commit of `x`, a torn image of that commit
that passes the checksum test and is neither the copy the target buffer shows in `w` nor the
new copy. -/
noncomputable abbrev tornAt (x : Store) (w : World) (d : Disk) : Prop :=
  CollisionAt x._0 (copiesOf w x._0) d

/-- A step of another task keeps the entries in flight of a handle whose cursor names a copy. -/
theorem inflightIn_rely {x : Store} (h : BufShows w x._0 hs cb)
    (hr : Rely (bufsOf x._0 ++ hs) w w') (hc : cur x._0 < 2) :
    inflightIn x w' = inflightIn x w := by
  simp only [inflightIn, inflightAt, entriesAt, (h.rely hr).copiesOf hc, h.copiesOf hc]

/-- An effect that keeps the cells the buffers read keeps the entries in flight. -/
theorem inflightIn_frame {x : Store} (h : BufShows w x._0 hs cb)
    (hk : Keeps (foot w (bufsOf x._0 ++ hs)) w w') (hc : cur x._0 < 2) :
    inflightIn x w' = inflightIn x w := by
  simp only [inflightIn, inflightAt, entriesAt, (h.frame hk).copiesOf hc, h.copiesOf hc]

/-- A step of another task keeps the exception of the next commit. -/
theorem tornAt_rely {x : Store} (h : BufShows w x._0 hs cb) (hr : Rely (bufsOf x._0 ++ hs) w w')
    (d : Disk) : tornAt x w' d ↔ tornAt x w d := by
  have ho : 1 - tgt x._0 < 2 := by omega
  simp only [tornAt, CollisionAt, (h.rely hr).copiesOf (tgt_lt_two _), h.copiesOf (tgt_lt_two _),
    (h.rely hr).copiesOf ho, h.copiesOf ho]

/-- An effect that keeps the cells the buffers read keeps the exception of the next commit. -/
theorem tornAt_frame {x : Store} (h : BufShows w x._0 hs cb)
    (hk : Keeps (foot w (bufsOf x._0 ++ hs)) w w') (d : Disk) : tornAt x w' d ↔ tornAt x w d := by
  have ho : 1 - tgt x._0 < 2 := by omega
  simp only [tornAt, CollisionAt, (h.frame hk).copiesOf (tgt_lt_two _), h.copiesOf (tgt_lt_two _),
    (h.frame hk).copiesOf ho, h.copiesOf ho]

/-! ## The posts of the store in the words of the contract

The posts of the store read the copies in a world (`inflightOf`, `CollisionOn`), as the contract
does. Between two worlds they agree where the steps kept the cells of the copies' buffers
(`inflightIn_frame`, `tornAt_frame`).
-/

theorem inflightIn_eq (x : Store) (w : World) : inflightIn x w = inflightOf x w := rfl

theorem tornAt_iff (x : Store) (w : World) (d : Disk) : tornAt x w d ↔ CollisionOn w x._0 d :=
  Iff.rfl

end Commonware.Proofs.Metadata.Real
