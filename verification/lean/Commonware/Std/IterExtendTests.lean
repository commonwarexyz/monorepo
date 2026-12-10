import Commonware.Core.Wp
import Commonware.Std.Deque
import Commonware.Core.DropList

/-!
# `BTreeMap::extend` from an iterator

std's `extend` is `iter.into_iter().for_each(move |(k, v)| { self.insert(k, v); })`: it asks
the iterator for an item, inserts it and drops the value it replaced, and only then asks for
the next item. The test extends a map from a `Map` whose closure writes a note per item, at
values whose destructor writes a note, and states the order of the notes:

```text
 map {0: v0}, items (0, v1), (1, v2)
 next   -> closure note "next 1"
 insert -> replaces v0: note "drop 0"
 next   -> closure note "next 2"
 insert -> fresh key
 next   -> None, the exhausted iterator is dropped (nothing left)
```
-/

namespace Commonware.Std.IterExtendTests

open Commonware core.iter.traits.collect core.iter.traits.iterator

/-- A value whose destructor appends the note `drop [tag]` to the trace. -/
structure Noisy where
  tag : Nat

instance _root_.Commonware.Std.IterExtendTests.instDestructNoisy : core.marker.Destruct Noisy := ⟨fun x => M.emit (.note "drop" [x.tag])⟩

/-- The closure of the `Map`: a note `next [tag]`, then the item. -/
def tagged (x : U64 × Noisy) : M (U64 × Noisy) := do
  M.emit (.note "next" [x.2.tag])
  pure x

variable (w : World) (Q : Post (Unit × alloc.collections.btree.map.BTreeMap U64 Noisy
  alloc.alloc.Global))

/-- The insert of each item, and the drop of the value it replaces, come before the next item
is asked for. -/
theorem extend_interleaves :
    wp (do
      let it : alloc.vec.into_iter.IntoIter (U64 × Noisy) alloc.alloc.Global ←
        IntoIterator.into_iter (Self := alloc.vec.Vec (U64 × Noisy) alloc.alloc.Global)
          #[((0 : U64), ⟨1⟩), ((1 : U64), ⟨2⟩)]
      let m ← Iterator.map it tagged
      Extend.extend (T := U64 × Noisy)
        (⟨[((0 : U64), ⟨0⟩)]⟩ : alloc.collections.btree.map.BTreeMap U64 Noisy alloc.alloc.Global)
        m) Q w =
      Q.ok ((), ⟨[((0 : U64), ⟨1⟩), ((1 : U64), ⟨2⟩)]⟩)
        (((w.emit (.note "next" [1])).emit (.note "drop" [0])).emit (.note "next" [2])) := by
  have h0 : Commonware.Std.Collections.insertEntry (0 : U64) (⟨1⟩ : Noisy) [((0 : U64), ⟨0⟩)] =
      (some ⟨0⟩, [((0 : U64), ⟨1⟩)]) := rfl
  have h1 : Commonware.Std.Collections.insertEntry (1 : U64) (⟨2⟩ : Noisy) [((0 : U64), ⟨1⟩)] =
      (none, [((0 : U64), ⟨1⟩), ((1 : U64), ⟨2⟩)]) := rfl
  simp only [IntoIterator.into_iter, Iterator.map, Extend.extend, Commonware.Std.IntoItems.items,
    bind_assoc, pure_bind, wp_bind]
  rw [wp_rustLoop_unfold]
  simp [Commonware.Std.Iter.forEachStep, Iterator.next, tagged, Commonware.Std.TypeEq.cast,
    Extend.extend_items, Commonware.Std.Collections.extendOne, h0, core.mem.drop_glue,
    core.marker.Destruct.drop_glue, Commonware.Std.dropParts_emit_cons, Commonware.Std.dropParts_emit_bind, M.unwinding_bind,
    Commonware.Std.Iter.unwindingAt]
  rw [wp_rustLoop_unfold]
  simp [Commonware.Std.Iter.forEachStep, Iterator.next, tagged, Commonware.Std.TypeEq.cast,
    Extend.extend_items, Commonware.Std.Collections.extendOne, h1, Commonware.Std.dropParts_emit_cons, Commonware.Std.dropParts_emit_bind, M.unwinding_bind,
    Commonware.Std.Iter.unwindingAt]
  rw [wp_rustLoop_unfold]
  simp [Commonware.Std.Iter.forEachStep, Iterator.next, core.mem.drop_glue,
    core.marker.Destruct.drop_glue, Commonware.Std.dropAll, Commonware.Std.dropParts_emit_cons, Commonware.Std.dropParts_emit_bind, M.unwinding_bind,
    Commonware.Std.Iter.unwindingAt]

end Commonware.Std.IterExtendTests

/-- Extending a deque with `xs ++ ys` is extending it with `xs`, then with `ys`. It is stated
here, outside the modules the differential mutants rebuild, since a mutant of the deque's
`extend` makes it false. -/
theorem alloc.collections.vec_deque.VecDeque.extend_items_append {T A : Type}
    (q : alloc.collections.vec_deque.VecDeque T A) (xs ys : List T) :
    core.iter.traits.collect.Extend.extend_items q (xs ++ ys) = (do
      let q' ← core.iter.traits.collect.Extend.extend_items q xs
      core.iter.traits.collect.Extend.extend_items q' ys) := by
  simp [core.iter.traits.collect.Extend.extend_items, List.append_assoc]
