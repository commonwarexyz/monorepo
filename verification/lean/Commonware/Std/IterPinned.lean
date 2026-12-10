import Commonware.Std.Adapters
import Commonware.Std.Deque

/-!
# The bound `I: Iterator<Item = T>` for any item type

A generated definition with the bound `I: Iterator<Item = T>` takes the instance binder
`[Iterator.Pinned I T]`. Inside the definition `I` is an iterator whose items have type `T`.
At a call the instance comes from the iterator instance of the argument, whose items must be
`T` up to definitional unfolding, as rustc checked.

```text
 Rust   fn f(chunks: impl Iterator<Item = IoBuf>)
 Lean   def f {Impl0 : Type} [core.iter.traits.iterator.Iterator.Pinned Impl0 IoBuf] ...
```
-/

/-- The bound `Iterator<Item = T>`: an iterator whose items have type `T`. -/
class core.iter.traits.iterator.Iterator.Pinned (Self : Type) (Item : outParam Type) where
  /-- The drops of the caller's unwind edge come as `lent`, as for `Iterator.next`. -/
  next : Self → (lent : optParam (List (Self → M Unit)) []) → M (Option Item × Self)
  size_hint : Self → M (Usize × Option Usize)

/-- A type under the bound is an iterator with items of type `T`. -/
instance (priority := low) _root_.instIteratorOfPinned {Self T : Type} [core.iter.traits.iterator.Iterator.Pinned Self T] :
    core.iter.traits.iterator.Iterator Self where
  Item := T
  next s lent := core.iter.traits.iterator.Iterator.Pinned.next s lent
  size_hint := core.iter.traits.iterator.Iterator.Pinned.size_hint

/-- Every iterator meets the bound for its own item type. -/
instance _root_.instPinnedItem {I : Type} [core.iter.traits.iterator.Iterator I] :
    core.iter.traits.iterator.Iterator.Pinned I (core.iter.traits.iterator.Iterator.Item I) where
  next s lent := core.iter.traits.iterator.Iterator.next s lent
  size_hint := core.iter.traits.iterator.Iterator.size_hint

/-! ## The bound `IntoIterator<Item = T>` -/

/--
The bound `I: IntoIterator<Item = T>`: a value that `into_iter` turns into an iterator whose
items have type `T`. The iterator type stays open, so the class carries it with the bound
the trait declares on it (`IntoIter: Iterator<Item = Self::Item>`), its destructor, and the
destructor of an item. Lean writes `&T` as `T`, so the impl rustc chose decides the drop of an
item: an owned item drops as a `T`, a borrowed one drops nothing.

```text
 Rust   fn f(chunks: impl IntoIterator<Item = IoBuf>)
 Lean   def f {Impl0 : Type} [core.iter.traits.collect.IntoIterator.Pinned Impl0 IoBuf] ...
```
-/
class core.iter.traits.collect.IntoIterator.Pinned (Self : Type) (Item : outParam Type) where
  IntoIter : Type
  iter : core.iter.traits.iterator.Iterator.Pinned IntoIter Item
  drop : core.marker.Destruct IntoIter
  drop_item : Item → M Unit
  into_iter : Self → M IntoIter

/-- A type under the bound is `IntoIterator` with its pinned iterator. -/
instance (priority := low) instIntoIteratorOfPinned {S T : Type}
    [p : core.iter.traits.collect.IntoIterator.Pinned S T] :
    core.iter.traits.collect.IntoIterator S where
  Item := T
  IntoIter := p.IntoIter
  into_iter := p.into_iter

/-- Under the bound, the iterator of `into_iter` yields items of type `T`. -/
instance instIteratorIntoIterPinned {S T : Type}
    [p : core.iter.traits.collect.IntoIterator.Pinned S T] :
    core.iter.traits.iterator.Iterator (core.iter.traits.collect.IntoIterator.IntoIter S) where
  Item := T
  next s lent := p.iter.next s lent
  size_hint := p.iter.size_hint

/-- Under the bound, the iterator of `into_iter` drops as the bound says. -/
instance instDestructIntoIterPinned {S T : Type}
    [p : core.iter.traits.collect.IntoIterator.Pinned S T] :
    core.marker.Destruct (core.iter.traits.collect.IntoIterator.IntoIter S) := p.drop

/-- Under the bound, an item of the iterator of `into_iter` drops as the bound says: as a `T`
for an impl by value, not at all for the impl for `&C`. Instance search does not reduce
`Iterator.Item`, so this states it for the projection. -/
instance instDestructItemIntoIterPinned {S T : Type}
    [p : core.iter.traits.collect.IntoIterator.Pinned S T] :
    core.marker.Destruct (core.iter.traits.iterator.Iterator.Item
      (core.iter.traits.collect.IntoIterator.IntoIter S)) :=
  ⟨p.drop_item⟩

/-- Rust: "impl<I: Iterator> IntoIterator for I". An iterator meets the bound for its own
item type, with its own destructor. -/
instance instIntoIteratorPinnedIter {I : Type} [core.iter.traits.iterator.Iterator I]
    [core.marker.Destruct I] [Commonware.Std.ItemDrop I] :
    core.iter.traits.collect.IntoIterator.Pinned I (core.iter.traits.iterator.Iterator.Item I) where
  IntoIter := I
  iter := inferInstance
  drop := inferInstance
  drop_item := Commonware.Std.ItemDrop.drop_item (I := I)
  into_iter it := pure it

/-- `impl IntoIterator for [T; N]` and `for Vec<T>`, by value: the elements from first to last.
A `Vec` is an `Array` in Lean, and both iterators yield the same elements in the same order
and drop the elements not yet yielded. The impls for `&[T]`, `&Vec<T>` and `&[T; N]` are
`IntoIterator.Pinned.ofRef`. -/
instance instIntoIteratorPinnedArray {T : Type} [core.marker.Destruct T] :
    core.iter.traits.collect.IntoIterator.Pinned (Array T) T where
  IntoIter := Commonware.Std.ArrayIter T
  iter := inferInstance
  drop := inferInstance
  drop_item := core.mem.drop_glue
  into_iter a := pure ⟨a.toList⟩

/-- `impl IntoIterator for VecDeque`, by value: the elements front to back (Std/Deque.lean). The
impl for `&VecDeque` is `IntoIterator.Pinned.ofRef`. -/
instance instIntoIteratorPinnedVecDeque {T A : Type} [core.marker.Destruct T] :
    core.iter.traits.collect.IntoIterator.Pinned (alloc.collections.vec_deque.VecDeque T A) T where
  IntoIter := alloc.collections.vec_deque.into_iter.IntoIter T A
  iter := inferInstance
  drop := inferInstance
  drop_item := core.mem.drop_glue
  into_iter q := pure ⟨q.items⟩

/-- The impl of `IntoIterator` for `&C` (`IntoIterator.Ref`, Std/Iter.lean) under the bound: its
iterator borrows, and drops as its own type does. Its items are references and drop nothing.
Lean's search never chooses it for `C`: a use where rustc chose the impl for `&C` binds it in
place of the impl by value. -/
@[reducible] def core.iter.traits.collect.IntoIterator.Pinned.ofRef {C I T : Type}
    [core.iter.traits.collect.IntoIterator.Ref C I] [core.iter.traits.iterator.Iterator.Pinned I T]
    [core.marker.Destruct I] :
    core.iter.traits.collect.IntoIterator.Pinned C T where
  IntoIter := I
  iter := inferInstance
  drop := inferInstance
  drop_item _ := pure ()
  into_iter := core.iter.traits.collect.IntoIterator.Ref.into_iter
