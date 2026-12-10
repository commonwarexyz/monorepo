import Commonware.Core.Wp
import Commonware.Std.IterPinned

/-!
# Iterators over shared references drop nothing

An iterator over `&T` hands out references. Dropping it, or dropping an item it handed out,
runs no destructor of a `T`. Lean writes `&T` as `T`, so each borrowing iterator has a type of
its own whose drop runs nothing (Std/Iter.lean, `IntoIterator.Ref` and `ItemDrop`). Each test
runs a model at an element whose destructor writes a note, and states the trace.

```text
 Rust                                      drops of elements
 first(q.iter())          q: &VecDeque     none
 first_into(q)            q: &VecDeque     none          (impl IntoIterator for &VecDeque)
 first_into(v)            v: &Vec          none          (impl IntoIterator for &Vec)
 first_into(v)            v: Vec           the rest      (impl IntoIterator for Vec)
 q.iter().filter(p)       rejected items   none
 v.into_iter().filter(p)  rejected items   each, before the next item
```

`first` and `firstInto` have the shape the extractor emits for the Rust functions in their
docs, so the tests check the models at the instances a call of such a function uses.
-/

namespace Commonware.Std.IterRefTests

open Commonware core.iter.traits.collect core.iter.traits.iterator

/-- An element whose destructor appends the note `drop [tag]` to the trace. -/
structure Noisy where
  tag : Nat

instance _root_.Commonware.Std.IterRefTests.instDestructNoisy : core.marker.Destruct Noisy := ⟨fun x => M.emit (.note "drop" [x.tag])⟩

/-- The note the destructor of a value with this tag writes. -/
def dropped (tag : Nat) : Event := .note "drop" [tag]

/-- `fn first<I: Iterator>(mut it: I) -> Option<I::Item> { it.next() }`: the first item, then
the drop of the iterator. -/
def first {I : Type} [Iterator I] [core.marker.Destruct I] (it : I) :
    M (Option (Iterator.Item I)) := do
  let (x, it) ← Iterator.next it
  core.mem.drop_glue it
  pure x

/-- `fn first_into(xs: impl IntoIterator<Item = T>) -> Option<T> { xs.into_iter().next() }`. -/
def firstInto {Impl0 : Type} [IntoIterator.Pinned Impl0 Noisy] (items : Impl0) :
    M (Option Noisy) := do
  let it ← IntoIterator.into_iter (Self := Impl0) items
  let (x, it) ← Iterator.next (Self := IntoIterator.IntoIter Impl0) it
  core.mem.drop_glue it
  pure x

/-- A deque of `Noisy` elements. -/
abbrev Deque := alloc.collections.vec_deque.VecDeque Noisy alloc.alloc.Global

/-- The deque `[1, 2, 3]`. -/
def deque : Deque := ⟨[⟨1⟩, ⟨2⟩, ⟨3⟩]⟩

/-- The vector `[1, 2, 3]`. -/
def vec : Array Noisy := #[⟨1⟩, ⟨2⟩, ⟨3⟩]

variable (w : World) (Q : Post (Option Noisy))

/-- `first(q.iter())`: the first element, and no element dropped. -/
theorem first_deque_iter :
    wp (do first (← alloc.collections.vec_deque.VecDeque.iter deque)) Q w =
      Q.ok (some ⟨1⟩) w := by
  simp [first, deque, alloc.collections.vec_deque.VecDeque.iter, Iterator.next,
    core.mem.drop_glue, core.marker.Destruct.drop_glue]

/-- `first(v.iter())`: the first element, and no element dropped. -/
theorem first_slice_iter :
    wp (do first (← core.slice.Slice.iter vec)) Q w = Q.ok (some ⟨1⟩) w := by
  simp [first, vec, core.slice.Slice.iter, Iterator.next, core.mem.drop_glue,
    core.marker.Destruct.drop_glue]

/-- `first_into(q)` for `q: &VecDeque`: the impl for `&VecDeque` drops nothing. -/
theorem firstInto_deque_ref :
    wp (letI : IntoIterator.Pinned Deque Noisy := IntoIterator.Pinned.ofRef; firstInto deque) Q w =
      Q.ok (some ⟨1⟩) w := by
  simp [firstInto, deque, IntoIterator.into_iter, IntoIterator.Pinned.into_iter,
    IntoIterator.Ref.into_iter, Iterator.next, Iterator.Pinned.next, core.mem.drop_glue,
    core.marker.Destruct.drop_glue]

/-- `first_into(v)` for `v: &Vec`: the impl for `&Vec` drops nothing. -/
theorem firstInto_vec_ref :
    wp (letI : IntoIterator.Pinned (Array Noisy) Noisy := IntoIterator.Pinned.ofRef; firstInto vec)
      Q w = Q.ok (some ⟨1⟩) w := by
  simp [firstInto, vec, IntoIterator.into_iter, IntoIterator.Pinned.into_iter,
    IntoIterator.Ref.into_iter, Iterator.next, Iterator.Pinned.next, core.mem.drop_glue,
    core.marker.Destruct.drop_glue]

/-- `first_into(v)` for `v: Vec`, by value: the elements not yet yielded drop in order. -/
theorem firstInto_vec :
    wp (firstInto vec) Q w = Q.ok (some ⟨1⟩) ((w.emit (dropped 2)).emit (dropped 3)) := by
  simp [firstInto, vec, IntoIterator.into_iter, IntoIterator.Pinned.into_iter,
    Iterator.next, Iterator.Pinned.next, Commonware.Std.dropSlice,
    Commonware.Std.dropParts_emit_cons, core.mem.drop_glue,
    core.marker.Destruct.drop_glue, dropped]

/-- The predicate `|x| x.tag != 1`. -/
def notOne (x : Noisy) : M Bool := pure (x.tag != 1)

/-- `q.iter().filter(p).next()`: the item 1 is rejected and not dropped. -/
theorem filter_deque_iter :
    wp (do
      let f ← Iterator.filter (← alloc.collections.vec_deque.VecDeque.iter deque) notOne
      let (x, _) ← Iterator.next f
      pure x) Q w = Q.ok (some ⟨2⟩) w := by
  simp only [deque, alloc.collections.vec_deque.VecDeque.iter, Iterator.filter, Iterator.next,
    Commonware.Std.TypeEq.cast, bind_assoc, pure_bind, wp_bind]
  rw [wp_rustLoop_unfold]
  simp [notOne, Iterator.next, Commonware.Std.Iter.filterCheck, Commonware.Std.Iter.filterStep,
    Commonware.Std.ItemDrop.drop_item]
  rw [wp_rustLoop_unfold]
  simp [notOne, Iterator.next, Commonware.Std.Iter.filterCheck, Commonware.Std.Iter.filterStep]

/-- `v.into_iter().filter(p).next()`: the item 1 is owned, rejected and dropped before the next
item is asked for. -/
theorem filter_vec_into_iter :
    wp (do
      let it : alloc.vec.into_iter.IntoIter Noisy alloc.alloc.Global ←
        IntoIterator.into_iter (Self := alloc.vec.Vec Noisy alloc.alloc.Global) vec
      let f ← Iterator.filter it notOne
      let (x, _) ← Iterator.next f
      pure x) Q w = Q.ok (some ⟨2⟩) (w.emit (dropped 1)) := by
  simp only [vec, IntoIterator.into_iter, Iterator.filter, Iterator.next,
    Commonware.Std.TypeEq.cast, bind_assoc, pure_bind, wp_bind]
  rw [wp_rustLoop_unfold]
  simp [notOne, Iterator.next, Commonware.Std.Iter.filterCheck, Commonware.Std.Iter.filterStep,
    Commonware.Std.ItemDrop.drop_item, core.mem.drop_glue, core.marker.Destruct.drop_glue,
    dropped]
  rw [wp_rustLoop_unfold]
  simp [notOne, Iterator.next, Commonware.Std.Iter.filterCheck, Commonware.Std.Iter.filterStep]

end Commonware.Std.IterRefTests
