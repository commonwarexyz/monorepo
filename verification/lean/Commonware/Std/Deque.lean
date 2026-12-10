import Commonware.Std.CoreTraits
import Commonware.Std.CoreNum
import Commonware.Std.Alloc
import Commonware.Std.Iter
import Commonware.Std.Adapters

/-!
# `VecDeque`

`alloc::collections::VecDeque<T>`: "A double-ended queue implemented with a growable ring
buffer." The model is the list of its elements, front first. Capacity is not modelled, and a
failed allocation is not modelled. `with_capacity` panics where Rust's capacity overflows.
Each operation has one equation lemma (`_eq`).

A shared reference is a frozen copy (DESIGN.md 4.3), so `&VecDeque<T>` and `VecDeque<T>` have
one Lean type. The iterator of a shared deque has a type of its own, which owns no element:

```text
 Rust                                   Lean                                 its drop
 q.iter()                 Iter<'_, T>   vec_deque.iter.Iter T                nothing
 for x in &q              Iter<'_, T>   the same, by IntoIterator.Ref         nothing
 for x in q / q.into_iter()             vec_deque.into_iter.IntoIter T A     the elements left
 q.front_mut()            &mut T        the front, and a write-back that replaces it
```
-/

/-- `VecDeque<T, A>`: the elements, front first. -/
structure alloc.collections.vec_deque.VecDeque (T : Type) (A : Type) where
  items : List T

namespace alloc.collections.vec_deque

variable {T A : Type}

/-- `VecDeque::new`: "Creates an empty deque." -/
def VecDeque_Global.new : M (VecDeque T alloc.alloc.Global) :=
  pure ⟨[]⟩

theorem VecDeque_Global.new_eq : VecDeque_Global.new (T := T) = pure ⟨[]⟩ := rfl

/--
`VecDeque::with_capacity`: "Creates an empty deque with space for at least `capacity`
elements." Its buffer is `RawVec::with_capacity`, which panics with "capacity overflow" when
`capacity` elements of `T` take more than `isize::MAX` bytes, as `Vec::with_capacity` does
(Std/WriteBack.lean). `MemSize` is the size of `T`. The capacity is not part of the model, and
a failed allocation is not modelled.
-/
def VecDeque_Global.with_capacity [Commonware.Std.MemSize T] (capacity : Usize) :
    M (VecDeque T alloc.alloc.Global) :=
  if capacity.val.toNat * Commonware.Std.MemSize.bytes T < 2 ^ 63 then pure ⟨[]⟩ else M.panic

theorem VecDeque_Global.with_capacity_eq [Commonware.Std.MemSize T] (capacity : Usize) :
    VecDeque_Global.with_capacity (T := T) capacity
      = if capacity.val.toNat * Commonware.Std.MemSize.bytes T < 2 ^ 63 then pure ⟨[]⟩
        else M.panic := rfl

/-- `VecDeque::len`: "Returns the number of elements in the deque." -/
def VecDeque.len (self : VecDeque T A) : M Usize :=
  pure ⟨self.items.length.toUInt64⟩

theorem VecDeque.len_eq (self : VecDeque T A) :
    VecDeque.len self = pure ⟨self.items.length.toUInt64⟩ := rfl

/-- `VecDeque::is_empty`: "Returns `true` if the deque is empty." -/
def VecDeque.is_empty (self : VecDeque T A) : M Bool :=
  pure self.items.isEmpty

theorem VecDeque.is_empty_eq (self : VecDeque T A) :
    VecDeque.is_empty self = pure self.items.isEmpty := rfl

/--
`VecDeque::front`: "Provides a reference to the front element, or `None` if the deque is
empty."
-/
def VecDeque.front (self : VecDeque T A) : M (Option T) :=
  pure self.items.head?

theorem VecDeque.front_eq (self : VecDeque T A) :
    VecDeque.front self = pure self.items.head? := rfl

/--
`VecDeque::front_mut`: "Provides a mutable reference to the front element, or `None` if the
deque is empty." The front, and a write-back that puts a new value in its place (DESIGN.md
4.4). The write-back of an empty deque changes nothing.
-/
def VecDeque.front_mut (self : VecDeque T A) : M (Option T × (T → M (VecDeque T A))) :=
  match self.items with
  | [] => pure (none, fun _ => pure self)
  | x :: rest => pure (some x, fun v => pure ⟨v :: rest⟩)

theorem VecDeque.front_mut_eq (self : VecDeque T A) :
    VecDeque.front_mut self
      = (match self.items with
        | [] => pure (none, fun _ => pure self)
        | x :: rest => pure (some x, fun v => pure ⟨v :: rest⟩)) := rfl

/--
`VecDeque::back`: "Provides a reference to the back element, or `None` if the deque is
empty."
-/
def VecDeque.back (self : VecDeque T A) : M (Option T) :=
  pure self.items.getLast?

theorem VecDeque.back_eq (self : VecDeque T A) :
    VecDeque.back self = pure self.items.getLast? := rfl

/-- `VecDeque::push_back`: "Appends an element to the back of the deque." -/
def VecDeque.push_back (self : VecDeque T A) (value : T) : M (Unit × VecDeque T A) :=
  pure ((), ⟨self.items ++ [value]⟩)

theorem VecDeque.push_back_eq (self : VecDeque T A) (value : T) :
    VecDeque.push_back self value = pure ((), ⟨self.items ++ [value]⟩) := rfl

/--
`VecDeque::pop_front`: "Removes the first element and returns it, or `None` if the deque is
empty."
-/
def VecDeque.pop_front (self : VecDeque T A) : M (Option T × VecDeque T A) :=
  pure (self.items.head?, ⟨self.items.tail⟩)

theorem VecDeque.pop_front_eq (self : VecDeque T A) :
    VecDeque.pop_front self = pure (self.items.head?, ⟨self.items.tail⟩) := rfl

/--
`VecDeque::pop_front_if`: "Removes and returns the first element from the deque if the
predicate returns `true`, or `None` if the predicate returns false or the deque is empty (the
predicate will not be called in that case)." The predicate takes `&mut T`, so it returns the
element next to its answer.
-/
def VecDeque.pop_front_if (self : VecDeque T A) (predicate : T → M (Bool × T)) :
    M (Option T × VecDeque T A) :=
  match self.items with
  | [] => pure (none, self)
  | x :: rest => do
    let (b, x') ← predicate x
    if b then pure (some x', ⟨rest⟩) else pure (none, ⟨x' :: rest⟩)

theorem VecDeque.pop_front_if_eq (self : VecDeque T A) (predicate : T → M (Bool × T)) :
    VecDeque.pop_front_if self predicate
      = (match self.items with
        | [] => pure (none, self)
        | x :: rest => do
          let (b, x') ← predicate x
          if b then pure (some x', ⟨rest⟩) else pure (none, ⟨x' :: rest⟩)) := rfl

/--
`VecDeque::clear`: "Clears the deque, removing all values." It is `truncate(0)`, which drops
the values front to back.
-/
def VecDeque.clear [core.marker.Destruct T] (self : VecDeque T A) : M (Unit × VecDeque T A) := do
  Commonware.Std.dropSlice self.items
  pure ((), ⟨[]⟩)

theorem VecDeque.clear_eq_drop [core.marker.Destruct T] (self : VecDeque T A) :
    VecDeque.clear self = (do Commonware.Std.dropSlice self.items; pure ((), ⟨[]⟩)) := rfl

theorem VecDeque.clear_eq [core.marker.Destruct T] [Commonware.Std.QuietDrop T]
    (self : VecDeque T A) : VecDeque.clear self = pure ((), ⟨[]⟩) := by
  simp [VecDeque.clear]

end alloc.collections.vec_deque

/-- A deque drops its elements, front first. -/
instance _root_.instDestructVecDeque {T A : Type} [core.marker.Destruct T] :
    core.marker.Destruct (alloc.collections.vec_deque.VecDeque T A) where
  drop_glue q := Commonware.Std.dropSlice q.items

instance {T A : Type} [core.marker.Destruct T] [Commonware.Std.QuietDrop T] :
    Commonware.Std.QuietDrop (alloc.collections.vec_deque.VecDeque T A) :=
  ⟨fun q => Commonware.Std.dropSlice_quiet q.items⟩

/-- A cell holds a deque as the list of its elements, front first. -/
instance {T A : Type} [Commonware.Cell T] :
    Commonware.Cell (alloc.collections.vec_deque.VecDeque T A) where
  enc q := Commonware.Cell.enc q.items
  dec v := (Commonware.Cell.dec (T := List T) v).map fun items => ⟨items⟩
  dec_enc q := by cases q; simp

/-! ## Iterators -/

/-- `vec_deque::IntoIter<T, A>`: "An owning iterator over the elements of a `VecDeque`." The
elements not yet yielded, front first. -/
structure alloc.collections.vec_deque.into_iter.IntoIter (T : Type) (A : Type) where
  items : List T

/-- `vec_deque::IntoIter::next`: the elements front first, then `None` for good. -/
instance instIteratorVecDequeIntoIter {T A : Type} :
    core.iter.traits.iterator.Iterator (alloc.collections.vec_deque.into_iter.IntoIter T A) where
  Item := T
  next it _ := pure (it.items.head?, ⟨it.items.tail⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.items.length

/-- Dropping a `vec_deque::IntoIter` drops the deque it owns: the elements not yet yielded,
front first. -/
instance instDestructVecDequeIntoIter {T A : Type} [core.marker.Destruct T] :
    core.marker.Destruct (alloc.collections.vec_deque.into_iter.IntoIter T A) where
  drop_glue it := Commonware.Std.dropSlice it.items

instance {T A : Type} [core.marker.Destruct T] :
    Commonware.Std.ItemDrop (alloc.collections.vec_deque.into_iter.IntoIter T A) :=
  ⟨core.mem.drop_glue⟩

instance instQuietDropVecDequeIntoIter {T A : Type} [core.marker.Destruct T]
    [Commonware.Std.QuietDrop T] :
    Commonware.Std.QuietDrop (alloc.collections.vec_deque.into_iter.IntoIter T A) :=
  ⟨fun it => Commonware.Std.dropSlice_quiet it.items⟩

/--
`vec_deque::Iter<'a, T>`: "An iterator over the elements of a `VecDeque`." The elements not
yet yielded, front first, each a shared reference into the deque. It owns no element, so its
drop runs nothing.
-/
structure alloc.collections.vec_deque.iter.Iter (T : Type) where
  items : List T

/-- `vec_deque::Iter::next`: the elements front first, then `None` for good. -/
instance instIteratorVecDequeIter {T : Type} :
    core.iter.traits.iterator.Iterator (alloc.collections.vec_deque.iter.Iter T) where
  Item := T
  next it _ := pure (it.items.head?, ⟨it.items.tail⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.items.length

instance instDestructVecDequeIter {T : Type} :
    core.marker.Destruct (alloc.collections.vec_deque.iter.Iter T) :=
  ⟨fun _ => pure ()⟩

instance {T : Type} : Commonware.Std.QuietDrop (alloc.collections.vec_deque.iter.Iter T) :=
  ⟨fun _ => rfl⟩

instance {T : Type} : Commonware.Std.ItemDrop (alloc.collections.vec_deque.iter.Iter T) :=
  ⟨fun _ => pure ()⟩

/-- `VecDeque::iter`: "Returns a front-to-back iterator." -/
def alloc.collections.vec_deque.VecDeque.iter {T A : Type}
    (self : alloc.collections.vec_deque.VecDeque T A) :
    M (alloc.collections.vec_deque.iter.Iter T) :=
  pure ⟨self.items⟩

theorem alloc.collections.vec_deque.VecDeque.iter_eq {T A : Type}
    (self : alloc.collections.vec_deque.VecDeque T A) :
    alloc.collections.vec_deque.VecDeque.iter self = pure ⟨self.items⟩ := rfl

/-- `impl IntoIterator for VecDeque`: "Consumes the deque into a front-to-back iterator yielding
elements by value." -/
instance instIntoIteratorVecDeque {T A : Type} :
    core.iter.traits.collect.IntoIterator (alloc.collections.vec_deque.VecDeque T A) where
  Item := T
  IntoIter := alloc.collections.vec_deque.into_iter.IntoIter T A
  into_iter q := pure ⟨q.items⟩

theorem alloc.collections.vec_deque.VecDeque.into_iter_eq {T A : Type}
    (q : alloc.collections.vec_deque.VecDeque T A) :
    core.iter.traits.collect.IntoIterator.into_iter q
      = (pure ⟨q.items⟩ : M (alloc.collections.vec_deque.into_iter.IntoIter T A)) := rfl

/-- `impl IntoIterator for &VecDeque`: `self.iter()`. -/
instance _root_.instRefVecDequeIter {T A : Type} :
    core.iter.traits.collect.IntoIterator.Ref (alloc.collections.vec_deque.VecDeque T A)
      (alloc.collections.vec_deque.iter.Iter T) :=
  ⟨fun q => pure ⟨q.items⟩⟩


/-- `impl Extend<T> for VecDeque<T, A>`: "Extends a collection with the contents of an
iterator." std pushes each item to the back in iteration order (`SpecExtend`). -/
instance instExtendVecDeque {T A : Type} :
    core.iter.traits.collect.Extend (alloc.collections.vec_deque.VecDeque T A) T where
  extend_items q xs := pure ⟨q.items ++ xs⟩

theorem instExtendVecDeque_eq {T A : Type}
    (q : alloc.collections.vec_deque.VecDeque T A) (xs : List T) :
    core.iter.traits.collect.Extend.extend_items q xs
      = (pure ⟨q.items ++ xs⟩ : M (alloc.collections.vec_deque.VecDeque T A)) := rfl

/-! ## Indexing -/

/-- The element `i` places behind the front, or a panic past the back. -/
def Commonware.Std.dequeAt {T A : Type} (q : alloc.collections.vec_deque.VecDeque T A) (i : Usize) :
    M T :=
  match q.items[i.val.toNat]? with
  | some x => pure x
  | none => M.panic

/--
`impl Index<usize> for VecDeque`: `deque[i]` is the element at index `i`, where "Element at
index 0 is the front of the queue". It is `self.get(index).expect("Out of bounds access")`, so
it panics when `i` is not below the length.
-/
instance instIndexVecDequeUsize {T A : Type} :
    core.ops.index.Index (alloc.collections.vec_deque.VecDeque T A) Usize where
  Output := T
  index q i := Commonware.Std.dequeAt q i

/-- `impl IndexMut<usize> for VecDeque`: `&mut deque[i]`, the element and a write-back that
puts a new value at index `i` (DESIGN.md 4.4). It panics as `Index` does. -/
instance instIndexMutVecDequeUsize {T A : Type} :
    core.ops.index.IndexMut (alloc.collections.vec_deque.VecDeque T A) Usize where
  index_mut q i := do
    let x ← Commonware.Std.dequeAt q i
    pure (x, fun v => pure ⟨q.items.set i.val.toNat v⟩)

theorem alloc.collections.vec_deque.VecDeque.index_eq {T A : Type}
    (q : alloc.collections.vec_deque.VecDeque T A) (i : Usize) :
    core.ops.index.Index.index q i = Commonware.Std.dequeAt q i := rfl

theorem alloc.collections.vec_deque.VecDeque.index_mut_eq {T A : Type}
    (q : alloc.collections.vec_deque.VecDeque T A) (i : Usize) :
    core.ops.index.IndexMut.index_mut q i = (do
      let x ← Commonware.Std.dequeAt q i
      pure (x, fun v => pure ⟨q.items.set i.val.toNat v⟩)) := rfl

