import Commonware.Std.Iter
import Commonware.Std.Deque

/-!
# Mutable iterators of slices and deques

`<[T]>::iter_mut` and `VecDeque::iter_mut` give an iterator whose items are mutable
references into the collection. The model of such an iterator holds the whole collection and
the position of the next item. `next` returns the item at that position by value. The
extractor (DESIGN.md 4.4, mutable iterators) makes the write-back of each item from the
iterator right after its `next`, and reads the collection back from the iterator:

```text
 Rust                           Lean
 let mut it = v.iter_mut();     let it ← core.slice.Slice.iter_mut v
                                let v ← Lends.lends it
 let x = it.next();             let (x, it) ← Iterator.next it
                                let v ← Lends.lends it
                                let wb := LendsItem.back it
 *x = 7;                        let it ← wb 7
                                let v ← Lends.lends it
```

The write-back is only applied while the iterator has not moved on: the extractor rejects a
write through an item after a later `next`, a move or a new value of the iterator.
-/

/--
`back h v` puts `v` where the last `next` of the mutable iterator `h` took its item from.
The item type is fixed by the iterator type.
-/
class Commonware.Std.LendsItem (H : Type) (T : outParam Type) where
  back : H → T → M H

/-! ## `core::slice::IterMut` -/

/-- `core::slice::IterMut<T>`: "Mutable slice iterator." The slice and the next position. -/
structure core.slice.iter.IterMut (T : Type) where
  items : Array T
  pos : Nat

namespace core.slice.iter.IterMut

variable {T : Type}

/-- The item at the position and the iterator past it, or none at the end. -/
def step (it : IterMut T) : Option T × IterMut T :=
  match it.items[it.pos]? with
  | some x => (some x, { it with pos := it.pos + 1 })
  | none => (none, it)

/-- The slice with `v` at the position of the last item lent. Nothing was lent at position 0. -/
def put (it : IterMut T) (v : T) : IterMut T :=
  match it.pos with
  | 0 => it
  | k + 1 => { it with items := it.items.set! k v }

end core.slice.iter.IterMut

/-- `[T]::iter_mut`: "Returns an iterator that allows modifying each value." From the start. -/
def core.slice.Slice.iter_mut {T : Type} (self : Array T) : M (core.slice.iter.IterMut T) :=
  pure ⟨self, 0⟩

theorem core.slice.Slice.iter_mut_eq {T : Type} (self : Array T) :
    core.slice.Slice.iter_mut self = pure ⟨self, 0⟩ := rfl

/-- `impl Iterator for IterMut`: the items from first to last, then `None` for good. -/
instance _root_.instIteratorIterMut {T : Type} : core.iter.traits.iterator.Iterator (core.slice.iter.IterMut T) where
  Item := T
  next it _ := pure it.step
  size_hint it := Commonware.Std.Iter.exactHint (it.items.size - it.pos)

instance {T : Type} : Commonware.Std.Lends (core.slice.iter.IterMut T) (Array T) where
  lends it := pure it.items

/-- A mutable iterator hands out mutable references and owns no element: its drop and the
drop of an item run nothing. The same holds for the mutable iterator of a deque below. -/
instance _root_.instDestructIterMut {T : Type} : core.marker.Destruct (core.slice.iter.IterMut T) := ⟨fun _ => pure ()⟩

instance {T : Type} : Commonware.Std.QuietDrop (core.slice.iter.IterMut T) := ⟨fun _ => rfl⟩

instance {T : Type} : Commonware.Std.ItemDrop (core.slice.iter.IterMut T) := ⟨fun _ => pure ()⟩

instance {T : Type} : Commonware.Std.LendsItem (core.slice.iter.IterMut T) T where
  back it v := pure (it.put v)

theorem core.slice.iter.IterMut.next_eq {T : Type} (it : core.slice.iter.IterMut T) :
    core.iter.traits.iterator.Iterator.next it = pure it.step := rfl

theorem core.slice.iter.IterMut.lends_eq {T : Type} (it : core.slice.iter.IterMut T) :
    Commonware.Std.Lends.lends it = pure it.items := rfl

theorem core.slice.iter.IterMut.back_eq {T : Type} (it : core.slice.iter.IterMut T) (v : T) :
    Commonware.Std.LendsItem.back it v = pure (it.put v) := rfl

/-- A loop that writes each item back unchanged leaves the slice as it was. -/
theorem core.slice.iter.IterMut.put_step {T : Type} (it : core.slice.iter.IterMut T) (x : T)
    (it' : core.slice.iter.IterMut T) (h : it.step = (some x, it')) : (it'.put x).items = it.items := by
  unfold step at h
  split at h
  · rename_i y hy
    cases h
    simp only [put]
    rw [Array.getElem?_eq_some_iff] at hy
    obtain ⟨hlt, hx⟩ := hy
    simp only [← hx, Array.set!_eq_setIfInBounds, Array.setIfInBounds, hlt, dite_true]
    exact Array.set_getElem_self hlt
  · cases h

/-! ## `alloc::collections::vec_deque::IterMut` -/

/-- `vec_deque::IterMut<T>`: the elements front first and the next position. -/
structure alloc.collections.vec_deque.iter_mut.IterMut (T : Type) where
  items : List T
  pos : Nat

namespace alloc.collections.vec_deque.iter_mut.IterMut

variable {T : Type}

/-- The item at the position and the iterator past it, or none at the end. -/
def step (it : IterMut T) : Option T × IterMut T :=
  match it.items[it.pos]? with
  | some x => (some x, { it with pos := it.pos + 1 })
  | none => (none, it)

/-- The elements with `v` at the position of the last item lent. -/
def put (it : IterMut T) (v : T) : IterMut T :=
  match it.pos with
  | 0 => it
  | k + 1 => { it with items := it.items.set k v }

end alloc.collections.vec_deque.iter_mut.IterMut

/--
`VecDeque::iter_mut`: "Returns a front-to-back iterator that returns mutable references." The
iterator type names no allocator, so the deque it gives back is one of the global allocator,
the only one the extracted crates use. Another allocator does not elaborate.
-/
def alloc.collections.vec_deque.VecDeque.iter_mut {T A : Type}
    (self : alloc.collections.vec_deque.VecDeque T A) :
    M (alloc.collections.vec_deque.iter_mut.IterMut T) :=
  pure ⟨self.items, 0⟩

theorem alloc.collections.vec_deque.VecDeque.iter_mut_eq {T A : Type}
    (self : alloc.collections.vec_deque.VecDeque T A) :
    alloc.collections.vec_deque.VecDeque.iter_mut self = pure ⟨self.items, 0⟩ := rfl

/-- `impl Iterator for IterMut`: the elements front first, then `None` for good. -/
instance _root_.instIteratorIterMut_1 {T : Type} :
    core.iter.traits.iterator.Iterator (alloc.collections.vec_deque.iter_mut.IterMut T) where
  Item := T
  next it _ := pure it.step
  size_hint it := Commonware.Std.Iter.exactHint (it.items.length - it.pos)

instance _root_.instDestructIterMut_1 {T : Type} : core.marker.Destruct (alloc.collections.vec_deque.iter_mut.IterMut T) :=
  ⟨fun _ => pure ()⟩

instance {T : Type} : Commonware.Std.QuietDrop (alloc.collections.vec_deque.iter_mut.IterMut T) :=
  ⟨fun _ => rfl⟩

instance {T : Type} : Commonware.Std.ItemDrop (alloc.collections.vec_deque.iter_mut.IterMut T) :=
  ⟨fun _ => pure ()⟩

instance {T : Type} : Commonware.Std.Lends (alloc.collections.vec_deque.iter_mut.IterMut T)
    (alloc.collections.vec_deque.VecDeque T alloc.alloc.Global) where
  lends it := pure ⟨it.items⟩

instance {T : Type} :
    Commonware.Std.LendsItem (alloc.collections.vec_deque.iter_mut.IterMut T) T where
  back it v := pure (it.put v)

theorem alloc.collections.vec_deque.iter_mut.IterMut.next_eq {T : Type}
    (it : alloc.collections.vec_deque.iter_mut.IterMut T) :
    core.iter.traits.iterator.Iterator.next it = pure it.step := rfl

theorem alloc.collections.vec_deque.iter_mut.IterMut.lends_eq {T : Type}
    (it : alloc.collections.vec_deque.iter_mut.IterMut T) :
    Commonware.Std.Lends.lends it =
      pure (⟨it.items⟩ : alloc.collections.vec_deque.VecDeque T alloc.alloc.Global) := rfl

theorem alloc.collections.vec_deque.iter_mut.IterMut.back_eq {T : Type}
    (it : alloc.collections.vec_deque.iter_mut.IterMut T) (v : T) :
    Commonware.Std.LendsItem.back it v = pure (it.put v) := rfl
