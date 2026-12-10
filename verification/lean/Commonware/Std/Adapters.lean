import Commonware.Std.Sets
import Commonware.Std.Futures

/-!
# Hand models of iterator adapters

```text
 [T; N]::into_iter   the elements not yet yielded. The length is not part of the Lean type
 Map<I, F>           the iterator and the function. next calls the function on one item
 Filter<I, P>        the iterator and the predicate. next drops the items it rejects
 Chain<A, B>         the first iterator until it ends, then the second
```

`Chain` needs two types to be the same type. `TypeEq` states that as an instance problem,
which Lean solves by unfolding both sides.
-/

namespace Commonware.Std

/-- The values of `α` as values of `β`. The one instance is the identity. -/
class TypeEq (α : Type) (β : Type) where
  cast : α → β

instance {α : Type} : TypeEq α α := ⟨id⟩

/-- An iterator that owns its remaining elements. -/
structure ArrayIter (T : Type) where
  rest : List T

instance _root_.Commonware.Std.instIteratorArrayIter {T : Type} : core.iter.traits.iterator.Iterator (ArrayIter T) where
  Item := T
  next it _ := pure (it.rest.head?, ⟨it.rest.tail⟩)
  size_hint it := Iter.exactHint it.rest.length

end Commonware.Std

/-- `core::array::IntoIter<T, N>`: "A by-value array iterator." -/
abbrev core.array.iter.IntoIter (T : Type) (_N : Usize) := Commonware.Std.ArrayIter T

/-- `array::IntoIter::next`: the first element not yet yielded. -/
instance _root_.instIteratorIntoIter_2 {T : Type} {N : Usize} : core.iter.traits.iterator.Iterator (core.array.iter.IntoIter T N) :=
  inferInstanceAs (core.iter.traits.iterator.Iterator (Commonware.Std.ArrayIter T))

/--
`impl IntoIterator for [T; N]`: the elements from first to last. The priority is low because
a `Vec` is an `Array` too and has its own iterator type.
-/
instance (priority := low) core.array.instIntoIteratorArray {T : Type} : core.iter.traits.collect.IntoIterator (Array T) where
  Item := T
  IntoIter := Commonware.Std.ArrayIter T
  into_iter a := pure ⟨a.toList⟩

/-- `core::iter::Map<I, F>`: "An iterator that maps the values of `iter` with `f`." -/
structure core.iter.adapters.map.Map (I : Type) (F : Type) where
  iter : I
  f : F

/-- `Iterator::map`: "Takes a closure and creates an iterator which calls that closure on
each element." The closure runs when an item is asked for. -/
def core.iter.traits.iterator.Iterator.map {Self : Type} {B : Type}
    [core.iter.traits.iterator.Iterator Self] (self : Self)
    (f : core.iter.traits.iterator.Iterator.Item Self → M B) :
    M (core.iter.adapters.map.Map Self (core.iter.traits.iterator.Iterator.Item Self → M B)) :=
  pure ⟨self, f⟩

/-- `Map::next`: the next item of the inner iterator, passed through the closure
(`self.iter.next().map(&mut self.f)`). The closure runs under `lent` on the `Map` with the
advanced iterator. -/
instance _root_.instIteratorMapForallMOfTypeEqItem {I : Type} {A : Type} {B : Type} [core.iter.traits.iterator.Iterator I]
    [Commonware.Std.TypeEq (core.iter.traits.iterator.Iterator.Item I) A] :
    core.iter.traits.iterator.Iterator (core.iter.adapters.map.Map I (A → M B)) where
  Item := B
  next self lent := do
    let (x, iter) ← core.iter.traits.iterator.Iterator.next self.iter
      (lent := lent.map fun l i => l { self with iter := i })
    match x with
    | none => pure (none, { self with iter })
    | some v =>
      let y ← Commonware.Std.Iter.unwindingAt lent { self with iter }
        (self.f (Commonware.Std.TypeEq.cast v))
      pure (some y, { self with iter })
  size_hint self := core.iter.traits.iterator.Iterator.size_hint self.iter

/-- `Clone for Map<I, F>` (core/src/iter/adapters/map.rs 60-65, derived): the clone of the
iterator, then of the closure. When the closure's clone panics, the iterator's clone drops while
the panic unwinds. -/
instance _root_.instCloneMap {I F : Type} [core.clone.Clone I] [core.clone.Clone F]
    [core.marker.Destruct I] : core.clone.Clone (core.iter.adapters.map.Map I F) where
  clone m := do
    let iter ← core.clone.Clone.clone m.iter
    let f ← M.unwinding [core.mem.drop_glue iter] (core.clone.Clone.clone m.f)
    pure ⟨iter, f⟩

/-- `core::iter::Enumerate<I>`: "An iterator that yields the current count and the element
during iteration." The iterator and the count of the items it yielded. -/
structure core.iter.adapters.enumerate.Enumerate (I : Type) where
  iter : I
  count : Usize

/-- `Iterator::enumerate`: "Creates an iterator which gives the current iteration count as well
as the next value." The count starts at 0. -/
def core.iter.traits.iterator.Iterator.enumerate {Self : Type}
    [core.iter.traits.iterator.Iterator Self] (self : Self) :
    M (core.iter.adapters.enumerate.Enumerate Self) :=
  pure ⟨self, 0⟩

/-- `Enumerate::next` (core/src/iter/adapters/enumerate.rs:77-84): the next item of the inner
iterator with the count, and the count plus one. The addition inherits the overflow checks of
the caller, which the extracted build has on: past `usize::MAX` it panics after the inner
`next` returned the item, under `lent` on the advanced iterator with the old count.
`size_hint` is the inner one (87-89). -/
instance core.iter.adapters.enumerate.instIteratorEnumerate {I : Type}
    [core.iter.traits.iterator.Iterator I] :
    core.iter.traits.iterator.Iterator (core.iter.adapters.enumerate.Enumerate I) where
  Item := Usize × core.iter.traits.iterator.Iterator.Item I
  next e lent := do
    let (a, iter) ← core.iter.traits.iterator.Iterator.next e.iter
      (lent := lent.map fun l i => l { e with iter := i })
    match a with
    | none => pure (none, { e with iter })
    | some a =>
      if e.count.val.toNat + 1 < 2 ^ 64 then pure (some (e.count, a), ⟨iter, e.count + 1⟩)
      else Commonware.Std.Iter.unwindingAt lent ⟨iter, e.count⟩ M.panic
  size_hint e := core.iter.traits.iterator.Iterator.size_hint e.iter

/-- The drop of an `Enumerate` drops its iterator. -/
instance core.iter.adapters.enumerate.instDestructEnumerate {I : Type} [core.marker.Destruct I] :
    core.marker.Destruct (core.iter.adapters.enumerate.Enumerate I) where
  drop_glue e := core.mem.drop_glue e.iter

/-- An item of an `Enumerate` is a count and an item of the inner iterator, which drops as that
iterator's items do. -/
instance core.iter.adapters.enumerate.instItemDropEnumerate {I : Type}
    [core.iter.traits.iterator.Iterator I] [Commonware.Std.ItemDrop I] :
    Commonware.Std.ItemDrop (core.iter.adapters.enumerate.Enumerate I) :=
  ⟨fun p => Commonware.Std.ItemDrop.drop_item (I := I) p.2⟩

/-- `core::iter::Filter<I, P>`: "An iterator that filters the elements of `iter` with
`predicate`." The iterator, and the check that `find` runs on each item with the predicate
(`Iterator.filter`). -/
structure core.iter.adapters.filter.Filter (I : Type) (P : Type) where
  iter : I
  predicate : P

namespace Commonware.Std.Iter

open core.iter.traits.iterator in
/-- The check `find` runs on one item for `Filter::next`: the predicate, and the drop of an item
it rejects, before `find` asks for the next item. The drop is `ItemDrop` of the iterator: an
item of a borrowing iterator is a reference and drops nothing. `find` holds the item while the
predicate runs, so a panic of the predicate drops it. -/
def filterCheck {I : Type} [Iterator I] [Commonware.Std.ItemDrop I]
    (predicate : Iterator.Item I → M Bool) (a : Iterator.Item I) : M Bool := do
  if ← M.unwinding [Commonware.Std.ItemDrop.drop_item (I := I) a] (predicate a) then pure true
  else do
    Commonware.Std.ItemDrop.drop_item (I := I) a
    pure false

end Commonware.Std.Iter

/-- `Iterator::filter`: "Creates an iterator which uses a closure to determine if an element
should be yielded." The closure runs when an item is asked for. The `Filter` holds the check
that `find` runs with the closure (`filterCheck`), which drops a rejected item as the iterator
`Self` hands it out. -/
def core.iter.traits.iterator.Iterator.filter {Self : Type}
    [core.iter.traits.iterator.Iterator Self] [Commonware.Std.ItemDrop Self] (self : Self)
    (predicate : core.iter.traits.iterator.Iterator.Item Self → M Bool) :
    M (core.iter.adapters.filter.Filter Self
      (core.iter.traits.iterator.Iterator.Item Self → M Bool)) :=
  pure ⟨self, Commonware.Std.Iter.filterCheck predicate⟩

theorem core.iter.traits.iterator.Iterator.filter_eq {Self : Type}
    [core.iter.traits.iterator.Iterator Self] [Commonware.Std.ItemDrop Self] (self : Self)
    (predicate : core.iter.traits.iterator.Iterator.Item Self → M Bool) :
    core.iter.traits.iterator.Iterator.filter self predicate =
      pure ⟨self, Commonware.Std.Iter.filterCheck predicate⟩ := rfl

namespace Commonware.Std.Iter

open core.iter.traits.iterator in
/-- One step of `Filter::next`, which is `self.iter.find(&mut self.predicate)`: the next item of
the inner iterator. An item the check accepts ends the search. The check of a `Filter` drops an
item it rejects (`filterCheck`). `lent` holds the drops of the caller of `Filter::next` as
functions of the inner iterator: the inner `next` and the check run them on the iterator as the
search left it. -/
def filterStep {I : Type} [Iterator I]
    (p : Iterator.Item I → M Bool) (lent : List (I → M Unit)) (it : I) :
    M (I ⊕ (Option (Iterator.Item I) × I)) := do
  let (x, it) ← Iterator.next it (lent := lent)
  match x with
  | none => pure (.inr (none, it))
  | some a => if ← unwindingAt lent it (p a) then pure (.inr (some a, it)) else pure (.inl it)

end Commonware.Std.Iter

/-- `Filter::next`: "The returned iterator will yield only the elements for which the closure
returns true." It searches the inner iterator (`filterStep`), and loops forever when that
iterator never ends and never yields an accepted item, as in Rust. -/
instance instIteratorFilter {I P : Type} [core.iter.traits.iterator.Iterator I]
    [Commonware.Std.TypeEq P (core.iter.traits.iterator.Iterator.Item I → M Bool)] :
    core.iter.traits.iterator.Iterator (core.iter.adapters.filter.Filter I P) where
  Item := core.iter.traits.iterator.Iterator.Item I
  next self lent := do
    let p : core.iter.traits.iterator.Iterator.Item I → M Bool :=
      Commonware.Std.TypeEq.cast self.predicate
    let (x, iter) ← rustLoop
      (Commonware.Std.Iter.filterStep p (lent.map fun l i => l { self with iter := i })) self.iter
    pure (x, { self with iter })
  size_hint self := do
    let (_, hi) ← core.iter.traits.iterator.Iterator.size_hint self.iter
    pure (0, hi)

/-- The bound `I: Iterator<Item = &[u8]>`: an iterator whose items are byte slices. A shared
reference is a frozen copy (DESIGN.md 4.3), so an item is the bytes. -/
class core.iter.traits.iterator.Iterator.Item__Array_U8_ (Self : Type) where
  /-- The drops of the caller's unwind edge come as `lent`, as for `Iterator.next`. -/
  next : Self → (lent : optParam (List (Self → M Unit)) []) → M (Option (Array U8) × Self)
  size_hint : Self → M (Usize × Option Usize)

/-- A type under the bound is an iterator of byte slices. -/
instance (priority := low) _root_.instIteratorOfItem__Array_U8_ {Self : Type} [core.iter.traits.iterator.Iterator.Item__Array_U8_ Self] :
    core.iter.traits.iterator.Iterator Self where
  Item := Array U8
  next s lent := core.iter.traits.iterator.Iterator.Item__Array_U8_.next s lent
  size_hint := core.iter.traits.iterator.Iterator.Item__Array_U8_.size_hint

/-- An iterator whose items are byte slices meets the bound. -/
instance _root_.instItem__Array_U8_OfTypeEqItemArrayU8 {I : Type} [core.iter.traits.iterator.Iterator I]
    [Commonware.Std.TypeEq (core.iter.traits.iterator.Iterator.Item I) (Array U8)] :
    core.iter.traits.iterator.Iterator.Item__Array_U8_ I where
  next it lent := do
    let (x, it) ← core.iter.traits.iterator.Iterator.next it (lent := lent)
    pure (x.map Commonware.Std.TypeEq.cast, it)
  size_hint := core.iter.traits.iterator.Iterator.size_hint

/-- A `Map` borrows what its inner iterator borrows, and leaves what that iterator leaves. -/
instance {I F S : Type} [Commonware.Std.Lends I S] :
    Commonware.Std.Lends (core.iter.adapters.map.Map I F) S where
  lends m := Commonware.Std.Lends.lends m.iter

theorem core.iter.adapters.map.Map.lends_eq {I F S : Type} [Commonware.Std.Lends I S]
    (m : core.iter.adapters.map.Map I F) :
    Commonware.Std.Lends.lends m = Commonware.Std.Lends.lends (S := S) m.iter := rfl

/-! ## `Extend` -/

/-- `core::iter::Extend<T>`, as `extend` uses it. Rust: "Extends a collection with the
contents of an iterator." `extend_items` adds the items of a list in order, one at a time:
each model is a fold over the list, so adding `xs ++ ys` is adding `xs`, then `ys`
(`extend_items_append` below and in Std/IterExtendTests.lean). -/
class core.iter.traits.collect.Extend (Self : Type) (T : Type) where
  extend_items : Self → List T → M Self

namespace Commonware.Std

open core.iter.traits.iterator in
/-- One step of `for_each` over an iterator: the item `next` returns goes to `f` before the
iterator is asked for the next one. At `None` the exhausted iterator is dropped, as
`for_each` drops it when it returns. `for_each` owns the iterator (iterator.rs `fold`): a panic
of `next` drops it as `next` left it (`lent`), a panic of `f` drops it while it unwinds. -/
def Iter.forEachStep {I S T : Type} [Iterator I] [TypeEq (Iterator.Item I) T]
    [core.marker.Destruct I] (f : S → List T → M S) (st : S × I) : M ((S × I) ⊕ S) := do
  let (x, it) ← Iterator.next st.2 (lent := [core.mem.drop_glue])
  match x with
  | none => do
    core.mem.drop_glue it
    pure (.inr st.1)
  | some a => pure (.inl (← M.unwinding [core.mem.drop_glue it] (f st.1 [TypeEq.cast a]), it))

/-- How `extend` consumes its argument, as std does with `iter.into_iter().for_each(..)`:
`items c s f` hands the items of `c` to `f` in iteration order, threading `s`. `f` adds the
items of a list in order (`Extend.extend_items`). -/
class IntoItems (C : Type) (T : Type) where
  items : {S : Type} → C → S → (S → List T → M S) → M S

/-- An iterator is its own `into_iter`. Each item goes to `f` as soon as `next` returns it, so
the effects of `next` and of adding an item (such as the drop of a replaced value) interleave
as in Rust. The loop runs forever when the iterator never ends, as in Rust. -/
instance (priority := low) {I : Type} {T : Type} [core.iter.traits.iterator.Iterator I]
    [TypeEq (core.iter.traits.iterator.Iterator.Item I) T] [core.marker.Destruct I] :
    IntoItems I T where
  items it s f := rustLoop (Iter.forEachStep f) (s, it)

/-- A `Vec` or an array: `into_iter` yields its elements from first to last. Its `next` has no
effect and the exhausted iterator owns nothing, so adding the elements as one list is adding
them one at a time (`Extend.extend_items` is a fold). -/
instance {T : Type} : IntoItems (Array T) T where
  items a s f := f s a.toList

end Commonware.Std

/-- `Extend::extend`: the items of the argument in iteration order, added to the collection.
Takes `&mut self`, so the collection comes back. -/
def core.iter.traits.collect.Extend.extend {Self : Type} {T : Type} {I : Type}
    [core.iter.traits.collect.Extend Self T] [Commonware.Std.IntoItems I T]
    (self : Self) (iter : I) : M (Unit × Self) := do
  let s ← Commonware.Std.IntoItems.items (T := T) iter self
    core.iter.traits.collect.Extend.extend_items
  pure ((), s)

theorem core.iter.traits.collect.Extend.extend_eq {Self : Type} {T : Type} {I : Type}
    [core.iter.traits.collect.Extend Self T] [Commonware.Std.IntoItems I T]
    (self : Self) (iter : I) :
    core.iter.traits.collect.Extend.extend (T := T) self iter = (do
      let s ← Commonware.Std.IntoItems.items (T := T) iter self
        core.iter.traits.collect.Extend.extend_items
      pure ((), s)) := rfl

namespace Commonware.Std.Collections

/-- `BTreeMap::insert` of one item inside `extend`, with the drops Rust runs there. When the
key is present the map keeps its stored key and drops the new one (`entry` drops it,
map.rs 1515-1545), then `extend` drops the value that `insert` returns. `insert` still owns
the new value while the new key drops, so a panic there drops the value too. -/
def extendOne {K V : Type} [Ord K] [core.marker.Destruct K] [core.marker.Destruct V]
    (es : List (K × V)) (kv : K × V) : M (List (K × V)) := do
  let (old, es') := insertEntry kv.1 kv.2 es
  match old with
  | some o => do
    M.unwinding [core.marker.Destruct.drop_glue kv.2] (core.marker.Destruct.drop_glue kv.1)
    core.marker.Destruct.drop_glue o
    pure es'
  | none => pure es'

end Commonware.Std.Collections

/-- `impl Extend<(K, V)> for BTreeMap`: "`iter.into_iter().for_each(move |(k, v)| {
self.insert(k, v); })`". A later value for a present key replaces the stored value. -/
instance alloc.collections.btree.map.instExtendBTreeMap {K V A : Type} [Ord K] [core.marker.Destruct K] [core.marker.Destruct V] :
    core.iter.traits.collect.Extend (alloc.collections.btree.map.BTreeMap K V A) (K × V) where
  extend_items m xs := do
    pure ⟨← xs.foldlM Commonware.Std.Collections.extendOne m.entries⟩

theorem alloc.collections.btree.map.BTreeMap.extend_items_eq {K V A : Type} [Ord K]
    [core.marker.Destruct K] [core.marker.Destruct V]
    (m : alloc.collections.btree.map.BTreeMap K V A) (xs : List (K × V)) :
    core.iter.traits.collect.Extend.extend_items m xs =
      (do pure ⟨← xs.foldlM Commonware.Std.Collections.extendOne m.entries⟩ :
        M (alloc.collections.btree.map.BTreeMap K V A)) := rfl

/-- Extending a map with `xs ++ ys` is extending it with `xs`, then with `ys`. -/
theorem alloc.collections.btree.map.BTreeMap.extend_items_append {K V A : Type} [Ord K]
    [core.marker.Destruct K] [core.marker.Destruct V]
    (m : alloc.collections.btree.map.BTreeMap K V A) (xs ys : List (K × V)) :
    core.iter.traits.collect.Extend.extend_items m (xs ++ ys) = (do
      let m' ← core.iter.traits.collect.Extend.extend_items m xs
      core.iter.traits.collect.Extend.extend_items m' ys) := by
  simp [core.iter.traits.collect.Extend.extend_items, List.foldlM_append]

namespace Commonware.Std.Collections

/-- The entries after inserting every item in order, as `insert` leaves them. -/
def insertAll {K V : Type} [Ord K] (es : List (K × V)) (xs : List (K × V)) : List (K × V) :=
  xs.foldl (fun es kv => (insertEntry kv.1 kv.2 es).2) es

/-- Every item has a key that the entries do not hold when its turn comes, so no insert
replaces a value and nothing is dropped. -/
def Fresh {K V : Type} [Ord K] : List (K × V) → List (K × V) → Prop
  | _, [] => True
  | es, kv :: t => (insertEntry kv.1 kv.2 es).1 = none ∧ Fresh (insertEntry kv.1 kv.2 es).2 t

/-- Extending with fresh keys runs no destructor and has no effect. -/
theorem foldlM_extendOne_fresh {K V : Type} [Ord K] [core.marker.Destruct K]
    [core.marker.Destruct V] :
    ∀ (xs es : List (K × V)), Fresh es xs → xs.foldlM extendOne es = pure (insertAll es xs)
  | [], _, _ => rfl
  | kv :: t, es, h => by
    obtain ⟨h1, h2⟩ := h
    have ih := foldlM_extendOne_fresh t _ h2
    rcases hins : insertEntry kv.1 kv.2 es with ⟨old, es'⟩
    rw [hins] at h1 h2 ih
    subst h1
    simp only [List.foldlM_cons, extendOne, hins, pure_bind, ih, insertAll, List.foldl_cons]

/-- Extending runs no effect when dropping a key and dropping a value run none. -/
theorem foldlM_extendOne_quiet {K V : Type} [Ord K] [core.marker.Destruct K]
    [core.marker.Destruct V] (hk : ∀ k : K, core.marker.Destruct.drop_glue k = pure ())
    (hv : ∀ v : V, core.marker.Destruct.drop_glue v = pure ()) :
    ∀ (xs es : List (K × V)), xs.foldlM extendOne es = pure (insertAll es xs)
  | [], _ => rfl
  | kv :: t, es => by
    have ih := foldlM_extendOne_quiet hk hv t
    rcases hins : insertEntry kv.1 kv.2 es with ⟨old, es'⟩
    cases old <;>
      simp only [List.foldlM_cons, extendOne, hins, pure_bind, hk, hv, ih, insertAll,
        List.foldl_cons, M.unwinding_cons_pure, M.unwinding_nil]

end Commonware.Std.Collections

/--
`map.extend(v)` for a `Vec` of fresh entries: the map with each entry inserted in order.
Premises: no item's key is in the map when its turn comes (`Fresh`).
Outcomes: always ok with that map. No panic, no world effect, no divergence.
-/
theorem alloc.collections.btree.map.BTreeMap.extend_eq_of_fresh {K V A : Type} [Ord K]
    [core.marker.Destruct K] [core.marker.Destruct V]
    (m : alloc.collections.btree.map.BTreeMap K V A) (v : Array (K × V))
    (h : Commonware.Std.Collections.Fresh m.entries v.toList) :
    core.iter.traits.collect.Extend.extend (T := K × V) m v =
      pure ((), ⟨Commonware.Std.Collections.insertAll m.entries v.toList⟩) := by
  simp only [core.iter.traits.collect.Extend.extend, Commonware.Std.IntoItems.items,
    core.iter.traits.collect.Extend.extend_items,
    Commonware.Std.Collections.foldlM_extendOne_fresh _ _ h, pure_bind]

/--
`map.extend(v)` for a `Vec` when dropping keys and values has no effect: the map with each
entry inserted in order, a later value for a present key replacing the stored one.
Premises: the destructors of `K` and `V` are `pure ()`.
Outcomes: always ok with that map. No panic, no world effect, no divergence.
-/
theorem alloc.collections.btree.map.BTreeMap.extend_eq_of_quiet {K V A : Type} [Ord K]
    [core.marker.Destruct K] [core.marker.Destruct V]
    (hk : ∀ k : K, core.marker.Destruct.drop_glue k = pure ())
    (hv : ∀ v : V, core.marker.Destruct.drop_glue v = pure ())
    (m : alloc.collections.btree.map.BTreeMap K V A) (v : Array (K × V)) :
    core.iter.traits.collect.Extend.extend (T := K × V) m v =
      pure ((), ⟨Commonware.Std.Collections.insertAll m.entries v.toList⟩) := by
  simp only [core.iter.traits.collect.Extend.extend, Commonware.Std.IntoItems.items,
    core.iter.traits.collect.Extend.extend_items,
    Commonware.Std.Collections.foldlM_extendOne_quiet hk hv, pure_bind]

/-- `core::iter::Chain<A, B>`: "An iterator that links two iterators together, in a chain."
The first iterator is dropped once it has ended. -/
structure core.iter.adapters.chain.Chain (A : Type) (B : Type) where
  a : Option A
  b : B

/-- `Iterator::chain`: "Takes two iterators and creates a new iterator over both in
sequence." -/
def core.iter.traits.iterator.Iterator.chain {Self : Type} {U : Type}
    [core.iter.traits.collect.IntoIterator U] (self : Self) (other : U) :
    M (core.iter.adapters.chain.Chain Self (core.iter.traits.collect.IntoIterator.IntoIter U)) := do
  pure ⟨some self, ← core.iter.traits.collect.IntoIterator.into_iter other⟩

/-- `Chain::next`: the first iterator until it returns `None`, then the second. The first
iterator is dropped when it returns `None` (`and_then_or_clear` sets it to `None`), before the
second is asked for an item: `lent` runs on the `Chain` that holds `None` there. -/
instance _root_.instIteratorChainOfTypeEqItemOfDestruct {A : Type} {B : Type} [core.iter.traits.iterator.Iterator A]
    [core.iter.traits.iterator.Iterator B]
    [Commonware.Std.TypeEq (core.iter.traits.iterator.Iterator.Item B)
      (core.iter.traits.iterator.Iterator.Item A)] [core.marker.Destruct A] :
    core.iter.traits.iterator.Iterator (core.iter.adapters.chain.Chain A B) where
  Item := core.iter.traits.iterator.Iterator.Item A
  next self lent := do
    let second (b : B) := do
      let (y, b) ← core.iter.traits.iterator.Iterator.next b
        (lent := lent.map fun l b' => l ⟨none, b'⟩)
      pure (y.map Commonware.Std.TypeEq.cast, (⟨none, b⟩ : core.iter.adapters.chain.Chain A B))
    match self.a with
    | none => second self.b
    | some a =>
      let (x, a) ← core.iter.traits.iterator.Iterator.next a
        (lent := lent.map fun l a' => l { self with a := some a' })
      match x with
      | some v => pure (some v, { self with a := some a })
      | none => do
        Commonware.Std.Iter.unwindingAt lent ⟨none, self.b⟩ (core.mem.drop_glue a)
        second self.b
  size_hint self := do
    match self.a with
    | none => core.iter.traits.iterator.Iterator.size_hint self.b
    | some a =>
      let (alo, ahi) ← core.iter.traits.iterator.Iterator.size_hint a
      let (blo, bhi) ← core.iter.traits.iterator.Iterator.size_hint self.b
      let lo := alo.val.toNat + blo.val.toNat
      pure (if lo < 2 ^ 64 then Commonware.Std.Iter.usz lo else ⟨UInt64.ofNat (2 ^ 64 - 1)⟩,
        match ahi, bhi with
        | some x, some y =>
          if x.val.toNat + y.val.toNat < 2 ^ 64 then
            some (Commonware.Std.Iter.usz (x.val.toNat + y.val.toNat))
          else none
        | _, _ => none)

/-! ## Destructors of iterators

An iterator drops what it owns, field by field as Rust drops a struct. A closure is a Lean
function and drops nothing: the extractor refuses a closure that captures a value whose drop
has a model (extractor/src/drops.rs).

```text
 array::IntoIter   the elements not yet yielded, first to last (impl Drop for IntoIter)
 Map<I, F>         the iterator, then the closure
 Filter<I, P>      the iterator, then the closure
 Chain<A, B>       the first iterator while it has not ended, then the second
```
-/

instance instDestructArrayIter {T : Type} [core.marker.Destruct T] :
    core.marker.Destruct (Commonware.Std.ArrayIter T) where
  drop_glue it := Commonware.Std.dropSlice it.rest

instance instQuietDropArrayIter {T : Type} [core.marker.Destruct T]
    [Commonware.Std.QuietDrop T] : Commonware.Std.QuietDrop (Commonware.Std.ArrayIter T) :=
  ⟨fun it => Commonware.Std.dropSlice_quiet it.rest⟩

instance instDestructMap {I F : Type} [core.marker.Destruct I] :
    core.marker.Destruct (core.iter.adapters.map.Map I F) where
  drop_glue m := core.mem.drop_glue m.iter

instance instDestructFilter {I P : Type} [core.marker.Destruct I] :
    core.marker.Destruct (core.iter.adapters.filter.Filter I P) where
  drop_glue f := core.mem.drop_glue f.iter

/-- A `Chain` drops its fields in order, `a` then `b`, each its own stack entry: it has no
`Drop` impl (core/src/iter/adapters/chain.rs), so its drop glue drops `b` also after the drop of
`a` panicked. -/
instance instDestructChain {A B : Type} [core.marker.Destruct A] [core.marker.Destruct B] :
    core.marker.Destruct (core.iter.adapters.chain.Chain A B) where
  drop_glue c := M.dropParts
    [match c.a with
      | some a => core.mem.drop_glue a
      | none => pure (),
     core.mem.drop_glue c.b]

/-- A `Filter` hands out items of its iterator, which drop as that iterator's do. -/
instance {I P : Type} [core.iter.traits.iterator.Iterator I]
    [Commonware.Std.TypeEq P (core.iter.traits.iterator.Iterator.Item I → M Bool)]
    [Commonware.Std.ItemDrop I] :
    Commonware.Std.ItemDrop (core.iter.adapters.filter.Filter I P) :=
  ⟨Commonware.Std.ItemDrop.drop_item (I := I)⟩

/-- A `Chain` hands out items of the type of its first iterator's items. Rust requires one item
type for both, so both borrow or both own. -/
instance {A B : Type} [core.iter.traits.iterator.Iterator A]
    [core.iter.traits.iterator.Iterator B]
    [Commonware.Std.TypeEq (core.iter.traits.iterator.Iterator.Item B)
      (core.iter.traits.iterator.Iterator.Item A)] [core.marker.Destruct A]
    [Commonware.Std.ItemDrop A] :
    Commonware.Std.ItemDrop (core.iter.adapters.chain.Chain A B) :=
  ⟨Commonware.Std.ItemDrop.drop_item (I := A)⟩

/-! ## Borrowing iterators of maps and sets

`btree_map::Keys` and `btree_set::Iter` hand out shared references and own no element: their
drop and the drop of an item run nothing.
-/

instance instDestructBTreeKeys {K V : Type} :
    core.marker.Destruct (alloc.collections.btree.map.Keys K V) :=
  ⟨fun _ => pure ()⟩

instance {K V : Type} : Commonware.Std.QuietDrop (alloc.collections.btree.map.Keys K V) :=
  ⟨fun _ => rfl⟩

instance {K V : Type} : Commonware.Std.ItemDrop (alloc.collections.btree.map.Keys K V) :=
  ⟨fun _ => pure ()⟩

instance instDestructBTreeSetIter {T : Type} :
    core.marker.Destruct (alloc.collections.btree.set.Iter T) :=
  ⟨fun _ => pure ()⟩

instance {T : Type} : Commonware.Std.QuietDrop (alloc.collections.btree.set.Iter T) :=
  ⟨fun _ => rfl⟩

instance {T : Type} : Commonware.Std.ItemDrop (alloc.collections.btree.set.Iter T) :=
  ⟨fun _ => pure ()⟩

/-- `impl IntoIterator for &BTreeSet<T>`: `self.iter()`. -/
instance _root_.instRefBTreeSetIter {T A : Type} :
    core.iter.traits.collect.IntoIterator.Ref (alloc.collections.btree.set.BTreeSet T A)
      (alloc.collections.btree.set.Iter T) :=
  ⟨fun s => pure ⟨s.items⟩⟩

/-! ## Slice iterators, `once`, `all` and ranges -/

/-- `core::slice::Iter<T>`: "Immutable slice iterator." The elements not yet yielded, each a
shared reference into the slice. It owns no element, so its drop runs nothing. -/
structure core.slice.iter.Iter (T : Type) where
  rest : List T

/-- `[T]::iter`: "Returns an iterator over the slice. The iterator yields all items from start to end." -/
def core.slice.Slice.iter {T : Type} (self : Array T) : M (core.slice.iter.Iter T) :=
  pure ⟨self.toList⟩

theorem core.slice.Slice.iter_eq {T : Type} (self : Array T) :
    core.slice.Slice.iter self = pure ⟨self.toList⟩ := rfl

/-- `slice::from_ref` (core/src/slice/raw.rs 203-205, `array::from_ref(s)`): "Converts a reference
to T into a slice of length 1 (without copying)", the one element. -/
def core.slice.raw.from_ref {T : Type} (s : T) : M (Array T) := pure #[s]

/-- `slice::Iter::next`: the elements first to last, then `None` for good. -/
instance instIteratorSliceIter {T : Type} :
    core.iter.traits.iterator.Iterator (core.slice.iter.Iter T) where
  Item := T
  next it _ := pure (it.rest.head?, ⟨it.rest.tail⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.rest.length

instance instDestructSliceIter {T : Type} : core.marker.Destruct (core.slice.iter.Iter T) :=
  ⟨fun _ => pure ()⟩

instance {T : Type} : Commonware.Std.QuietDrop (core.slice.iter.Iter T) := ⟨fun _ => rfl⟩

instance {T : Type} : Commonware.Std.ItemDrop (core.slice.iter.Iter T) := ⟨fun _ => pure ()⟩

/-- `impl IntoIterator for &[T]`, `for &Vec<T>` and `for &[T; N]`: `self.iter()`, the slice
iterator over the elements. A `Vec` and an array are `Array` in Lean. -/
instance _root_.instRefArrayIter {T : Type} : core.iter.traits.collect.IntoIterator.Ref (Array T) (core.slice.iter.Iter T) :=
  ⟨fun a => pure ⟨a.toList⟩⟩

/-- `impl Clone for slice::Iter`: a second iterator at the same position over the same
elements. -/
instance instCloneSliceIter {T : Type} : core.clone.Clone (core.slice.iter.Iter T) :=
  ⟨fun it => pure it⟩

namespace Commonware.Std

/--
The chunks of `a` of `n` elements each, in order, for a positive `n`. The last chunk holds
what is left, so it is shorter when `n` does not divide the length.
-/
def chunksOf {T : Type} (n : Nat) (a : Array T) : List (Array T) :=
  (List.range ((a.size + n - 1) / n)).map fun i => a.extract (i * n) (min ((i + 1) * n) a.size)

/-- The full chunks of `a` of `n` elements each, in order, for a positive `n`. -/
def chunksExactOf {T : Type} (n : Nat) (a : Array T) : List (Array T) :=
  (List.range (a.size / n)).map fun i => a.extract (i * n) ((i + 1) * n)

end Commonware.Std

/-- `core::slice::Chunks<T>`: the chunks not yet yielded. -/
structure core.slice.iter.Chunks (T : Type) where
  rest : List (Array T)

/-- `core::slice::ChunksExact<T>`: the chunks not yet yielded. -/
structure core.slice.iter.ChunksExact (T : Type) where
  rest : List (Array T)

/--
`[T]::chunks`: "Returns an iterator over `chunk_size` elements of the slice at a time, starting
at the beginning of the slice. The chunks are slices and do not overlap. If `chunk_size` does
not divide the length of the slice, then the last chunk will not have length `chunk_size`."
"Panics if `chunk_size` is zero."
-/
def core.slice.Slice.chunks {T : Type} (self : Array T) (chunk_size : Usize) :
    M (core.slice.iter.Chunks T) :=
  if chunk_size.val = 0 then M.panic
  else pure ⟨Commonware.Std.chunksOf chunk_size.val.toNat self⟩

theorem core.slice.Slice.chunks_eq {T : Type} (self : Array T) (chunk_size : Usize) :
    core.slice.Slice.chunks self chunk_size
      = if chunk_size.val = 0 then M.panic
        else pure ⟨Commonware.Std.chunksOf chunk_size.val.toNat self⟩ := rfl

/--
`[T]::chunks_exact`: "Returns an iterator over `chunk_size` elements of the slice at a time,
starting at the beginning of the slice. The chunks are slices and do not overlap. If
`chunk_size` does not divide the length of the slice, then the last up to `chunk_size-1`
elements will be omitted". "Panics if `chunk_size` is zero."
-/
def core.slice.Slice.chunks_exact {T : Type} (self : Array T) (chunk_size : Usize) :
    M (core.slice.iter.ChunksExact T) :=
  if chunk_size.val = 0 then M.panic
  else pure ⟨Commonware.Std.chunksExactOf chunk_size.val.toNat self⟩

theorem core.slice.Slice.chunks_exact_eq {T : Type} (self : Array T) (chunk_size : Usize) :
    core.slice.Slice.chunks_exact self chunk_size
      = if chunk_size.val = 0 then M.panic
        else pure ⟨Commonware.Std.chunksExactOf chunk_size.val.toNat self⟩ := rfl

/-- `Chunks::next`: the first chunk not yet yielded. -/
instance _root_.instIteratorChunks {T : Type} : core.iter.traits.iterator.Iterator (core.slice.iter.Chunks T) where
  Item := Array T
  next it _ := pure (it.rest.head?, ⟨it.rest.tail⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.rest.length

theorem core.slice.iter.Chunks.next_eq {T : Type} (it : core.slice.iter.Chunks T) :
    core.iter.traits.iterator.Iterator.next it = pure (it.rest.head?, ⟨it.rest.tail⟩) := rfl

/-- `ChunksExact::next`: the first chunk not yet yielded. -/
instance _root_.instIteratorChunksExact {T : Type} : core.iter.traits.iterator.Iterator (core.slice.iter.ChunksExact T) where
  Item := Array T
  next it _ := pure (it.rest.head?, ⟨it.rest.tail⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.rest.length

theorem core.slice.iter.ChunksExact.next_eq {T : Type} (it : core.slice.iter.ChunksExact T) :
    core.iter.traits.iterator.Iterator.next it = pure (it.rest.head?, ⟨it.rest.tail⟩) := rfl

/-- `Chunks` and `ChunksExact` hand out shared subslices and own no element: their drop and
the drop of an item run nothing. -/
instance instDestructChunks {T : Type} : core.marker.Destruct (core.slice.iter.Chunks T) :=
  ⟨fun _ => pure ()⟩

instance instDestructChunksExact {T : Type} : core.marker.Destruct (core.slice.iter.ChunksExact T) :=
  ⟨fun _ => pure ()⟩

instance {T : Type} : Commonware.Std.ItemDrop (core.slice.iter.Chunks T) := ⟨fun _ => pure ()⟩

instance {T : Type} : Commonware.Std.ItemDrop (core.slice.iter.ChunksExact T) :=
  ⟨fun _ => pure ()⟩

/-- `core::iter::Once<T>`: "An iterator that yields an element exactly once." -/
structure core.iter.sources.once.Once (T : Type) where
  item : Option T

/-- The drop of a `Once<T>` drops its `option::IntoIter<T>`: the element if it was not
yielded. -/
instance instDestructOnce {T : Type} [core.marker.Destruct T] :
    core.marker.Destruct (core.iter.sources.once.Once T) where
  drop_glue o := core.mem.drop_glue o.item

/-- `core::iter::once`: "Creates an iterator that yields an element exactly once." -/
def core.iter.sources.once.once {T : Type} (value : T) : M (core.iter.sources.once.Once T) :=
  pure ⟨some value⟩

theorem core.iter.sources.once.once_eq {T : Type} (value : T) :
    core.iter.sources.once.once value = pure ⟨some value⟩ := rfl

/-- `Once::next`: the element the first time, `None` after it. -/
instance _root_.instIteratorOnce {T : Type} : core.iter.traits.iterator.Iterator (core.iter.sources.once.Once T) where
  Item := T
  next it _ := pure (it.item, ⟨none⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.item.toList.length

/-- `Clone for Once<T>` (core/src/iter/sources/once.rs 63-66, derived over its
`option::IntoIter<T>`): the clone of the element if it was not yielded. -/
instance _root_.instCloneOnce {T : Type} [core.clone.Clone T] :
    core.clone.Clone (core.iter.sources.once.Once T) where
  clone it := do pure ⟨← core.clone.Clone.clone it.item⟩

theorem core.iter.sources.once.Once.next_eq {T : Type} (it : core.iter.sources.once.Once T) :
    core.iter.traits.iterator.Iterator.next it = pure (it.item, ⟨none⟩) := rfl

open core.iter.traits.iterator in
/-- One step of `all`: stop at the first item the predicate rejects, or at the end. -/
def Commonware.Std.Iter.allStep {I : Type} [Iterator I] (f : Iterator.Item I → M Bool) (it : I) :
    M (I ⊕ (Bool × I)) := do
  let (x, it) ← Iterator.next it
  match x with
  | none => pure (.inr (true, it))
  | some a => if ← f a then pure (.inl it) else pure (.inr (false, it))

/--
`Iterator::all`: "Tests if every element of the iterator matches a predicate." "`all()` is
short-circuiting; in other words, it will stop processing as soon as it finds a `false`".
"An empty iterator returns `true`." Takes `&mut self`, so the iterator comes back.
-/
def core.iter.traits.iterator.Iterator.all {Self : Type} [core.iter.traits.iterator.Iterator Self]
    (self : Self) (f : core.iter.traits.iterator.Iterator.Item Self → M Bool) :
    M (Bool × Self) :=
  rustLoop (Commonware.Std.Iter.allStep f) self

theorem core.iter.traits.iterator.Iterator.all_eq {Self : Type}
    [core.iter.traits.iterator.Iterator Self] (self : Self)
    (f : core.iter.traits.iterator.Iterator.Item Self → M Bool) :
    core.iter.traits.iterator.Iterator.all self f
      = rustLoop (Commonware.Std.Iter.allStep f) self := rfl

/-- `Step for usize`: `None` exactly when `start + count` exceeds `usize::MAX`. The
overflowing step wraps and says whether it did. -/
instance _root_.instStepUsize : core.iter.range.Step Usize where
  forward_checked start count :=
    pure (if start.val.toNat + count.val.toNat < 2 ^ 64 then some ⟨start.val + count.val⟩ else none)
  steps_between start «end» :=
    if start.val ≤ «end».val then
      (⟨«end».val - start.val⟩, some ⟨«end».val - start.val⟩)
    else (0, none)
  forward_overflowing start count :=
    pure (⟨start.val + count.val⟩, decide (2 ^ 64 ≤ start.val.toNat + count.val.toNat))

/-- `Step for u32` (core/src/iter/range.rs 308-360, an unsigned type no wider than `usize`):
`forward_checked` is `None` exactly when `start + count` passes `u32::MAX`, also for a count that
does not fit a `u32`. The overflowing step wraps the sum and says whether it passed.
`steps_between` is `end - start` both ways when `start <= end`, else `(0, None)`. -/
instance _root_.instStepU32 : core.iter.range.Step U32 where
  forward_checked start count :=
    pure (if start.toNat + count.val.toNat < 2 ^ 32 then some (start + count.val.toUInt32)
      else none)
  steps_between start «end» :=
    if start ≤ «end» then
      (⟨(«end» - start).toUInt64⟩, some ⟨(«end» - start).toUInt64⟩)
    else (0, none)
  forward_overflowing start count :=
    pure (start + count.val.toUInt32, decide (2 ^ 32 ≤ start.toNat + count.val.toNat))

/-- `Step for u16` (range.rs 308-360), as `Step for u32` at `u16::MAX`. -/
instance _root_.instStepU16 : core.iter.range.Step U16 where
  forward_checked start count :=
    pure (if start.toNat + count.val.toNat < 2 ^ 16 then some (start + count.val.toUInt16)
      else none)
  steps_between start «end» :=
    if start ≤ «end» then
      (⟨(«end» - start).toUInt64⟩, some ⟨(«end» - start).toUInt64⟩)
    else (0, none)
  forward_overflowing start count :=
    pure (start + count.val.toUInt16, decide (2 ^ 16 ≤ start.toNat + count.val.toNat))

/-- `Step for u8` (range.rs 308-360), as `Step for u32` at `u8::MAX`. -/
instance _root_.instStepU8 : core.iter.range.Step U8 where
  forward_checked start count :=
    pure (if start.toNat + count.val.toNat < 2 ^ 8 then some (start + count.val.toUInt8)
      else none)
  steps_between start «end» :=
    if start ≤ «end» then
      (⟨(«end» - start).toUInt64⟩, some ⟨(«end» - start).toUInt64⟩)
    else (0, none)
  forward_overflowing start count :=
    pure (start + count.val.toUInt8, decide (2 ^ 8 ≤ start.toNat + count.val.toNat))

/--
`Iterator for Range<A>`: "The range `start..end` contains all values with `start <= x < end`.
It is empty if `start >= end`." The step happens only below `end`, so it never overflows. `next`
leaves `lent` unused: the step of no model of `Step` can panic.
-/
instance _root_.instIteratorRangeOfOrdOfStep {A : Type} [Ord A] [core.iter.range.Step A] :
    core.iter.traits.iterator.Iterator (core.ops.range.Range A) where
  Item := A
  next r _ :=
    if compare r.start r.«end» == .lt then do
      match ← core.iter.range.Step.forward_checked r.start ⟨1⟩ with
      | some n => pure (some r.start, { r with start := n })
      | none => M.unreachable
    else pure (none, r)
  size_hint r :=
    if compare r.start r.«end» == .lt then
      pure (core.iter.range.Step.steps_between r.start r.«end»)
    else pure (0, some 0)

theorem core.ops.range.Range.next_eq {A : Type} [Ord A] [core.iter.range.Step A]
    (r : core.ops.range.Range A) :
    core.iter.traits.iterator.Iterator.next r
      = (if compare r.start r.«end» == .lt then do
          match ← core.iter.range.Step.forward_checked r.start ⟨1⟩ with
          | some n => pure (some r.start, { r with start := n })
          | none => M.unreachable
        else pure (none, r)) := rfl


/-- The order of two `usize` values is the order of their numbers. -/
theorem Commonware.Std.usize_compare_lt (a b : Usize) :
    (compare a b == Ordering.lt) = decide (a.val.toNat < b.val.toNat) := by
  show (compare a.val b.val == Ordering.lt) = _
  by_cases h : a.val.toNat < b.val.toNat
  · have h' : a.val < b.val := UInt64.lt_iff_toNat_lt.mpr h
    simp [compare, compareOfLessAndEq, h', h]
  · have h' : ¬ a.val < b.val := fun hh => h (UInt64.lt_iff_toNat_lt.mp hh)
    simp only [compare, compareOfLessAndEq, h', h, ite_false, decide_false]
    split <;> simp

/-- `Iterator for Range<usize>`: yields `start` and steps by one while `start < end`. -/
theorem core.ops.range.Range.next_usize (r : core.ops.range.Range Usize) :
    core.iter.traits.iterator.Iterator.next r
      = pure (if r.start.val.toNat < r.end.val.toNat
          then (some r.start, ⟨⟨(r.start.val.toNat + 1).toUInt64⟩, r.«end»⟩) else (none, r)) := by
  rw [core.ops.range.Range.next_eq, Commonware.Std.usize_compare_lt]
  by_cases h : r.start.val.toNat < r.end.val.toNat
  · have hs : r.start.val.toNat + (1 : Nat) < 2 ^ 64 := by
      have := r.«end».val.toNat_lt
      omega
    simp [h, core.iter.range.Step.forward_checked, hs]
  · simp [h]


/-! ## `futures::future::join` -/

/-- Awaiting a shared future awaits the future it holds. -/
instance {Fut : Type} [Commonware.Std.Awaitable Fut] :
    Commonware.Std.Awaitable (futures_util.future.future.shared.Shared Fut) where
  Output := Commonware.Std.Awaitable.Output Fut
  await s := Commonware.Std.Awaitable.await s.fut

/-- The output of a shared future drops as the output of the future it holds. -/
instance instDestructSharedOutput {Fut : Type} [Commonware.Std.Awaitable Fut]
    [core.marker.Destruct (Commonware.Std.Awaitable.Output Fut)] :
    core.marker.Destruct
      (Commonware.Std.Awaitable.Output (futures_util.future.future.shared.Shared Fut)) :=
  inferInstanceAs (core.marker.Destruct (Commonware.Std.Awaitable.Output Fut))

/-- `futures::future::Join<Fut1, Fut2>`: "Future for the `join` function." The two futures,
not yet polled. -/
structure futures_util.future.join.Join (Fut1 : Type) (Fut2 : Type) where
  fut1 : Fut1
  fut2 : Fut2

/-- The drop of a `Join` drops its fields in order: `fut1`, then `fut2`, each its own stack
entry (drop glue), so `fut2` drops also after the drop of `fut1` panicked. Each is a
`MaybeDone` that has not been polled, so it drops the future. -/
instance instDestructJoin {Fut1 Fut2 : Type} [core.marker.Destruct Fut1]
    [core.marker.Destruct Fut2] :
    core.marker.Destruct (futures_util.future.join.Join Fut1 Fut2) where
  drop_glue j := M.dropParts [core.mem.drop_glue j.fut1, core.mem.drop_glue j.fut2]

/--
`futures::future::join`: "Joins the result of two futures, waiting for them both to
complete." "This function will return a new future which awaits both futures to complete. The
returned future will finish with a tuple of both results." Making the join polls nothing.
-/
def futures_util.future.join.join {Fut1 : Type} {Fut2 : Type} (future1 : Fut1) (future2 : Fut2) :
    M (futures_util.future.join.Join Fut1 Fut2) :=
  pure ⟨future1, future2⟩

theorem futures_util.future.join.join_eq {Fut1 : Type} {Fut2 : Type} (future1 : Fut1)
    (future2 : Fut2) :
    futures_util.future.join.join future1 future2 = pure ⟨future1, future2⟩ := rfl

/--
The await of a `Join`: every poll polls each future that has not returned once
(`Future.join` of Core), and the result is the pair of their outputs. `S` is the pair type as
the caller writes it, which `TypeEq` checks by unfolding the two output types. A join dropped
while one future has returned drops that output with the destructor of its type.

The await is a poll loop: after a `Pending` the task sleeps, and the model may never wake it
(`M.sleep`). A child that waits on a ticket is polled again after a sleep that returns, and the
oracle may answer pending at each poll. So the await of a join can diverge in the model, where
tokio wakes the task when the request completes. A statement that awaits a `Join` is partial
unless its first poll is ready.
-/
def futures_util.future.join.Join.await {Fut1 : Type} {Fut2 : Type} {S : Type}
    [Commonware.Std.Awaitable Fut1] [Commonware.Std.Awaitable Fut2]
    [core.marker.Destruct (Commonware.Std.Awaitable.Output Fut1)]
    [core.marker.Destruct (Commonware.Std.Awaitable.Output Fut2)]
    [Commonware.Std.TypeEq
      (Commonware.Std.Awaitable.Output Fut1 × Commonware.Std.Awaitable.Output Fut2) S]
    (h : futures_util.future.join.Join Fut1 Fut2) : M S := do
  pure (Commonware.Std.TypeEq.cast
    (← Future.join core.marker.Destruct.drop_glue core.marker.Destruct.drop_glue
      (Commonware.Std.Awaitable.await h.fut1) (Commonware.Std.Awaitable.await h.fut2)))

theorem futures_util.future.join.Join.await_eq {Fut1 : Type} {Fut2 : Type}
    [Commonware.Std.Awaitable Fut1] [Commonware.Std.Awaitable Fut2]
    [core.marker.Destruct (Commonware.Std.Awaitable.Output Fut1)]
    [core.marker.Destruct (Commonware.Std.Awaitable.Output Fut2)]
    (h : futures_util.future.join.Join Fut1 Fut2) :
    futures_util.future.join.Join.await
        (S := Commonware.Std.Awaitable.Output Fut1 × Commonware.Std.Awaitable.Output Fut2) h
      = Future.join core.marker.Destruct.drop_glue core.marker.Destruct.drop_glue
          (Commonware.Std.Awaitable.await h.fut1) (Commonware.Std.Awaitable.await h.fut2) := by
  simp [futures_util.future.join.Join.await, Commonware.Std.TypeEq.cast]

/-! ## Items of owning iterators

An iterator that owns its elements hands each one out by value, and an item drops by the
destructor of its type. `Map` hands out what its closure returns.
-/

instance {T : Type} [core.marker.Destruct T] : Commonware.Std.ItemDrop (Commonware.Std.ArrayIter T) :=
  ⟨core.mem.drop_glue⟩

instance {T A : Type} [core.marker.Destruct T] :
    Commonware.Std.ItemDrop (alloc.vec.into_iter.IntoIter T A) :=
  ⟨core.mem.drop_glue⟩

instance {K V A : Type} [core.marker.Destruct K] [core.marker.Destruct V] :
    Commonware.Std.ItemDrop (alloc.collections.btree.map.IntoIter K V A) :=
  ⟨fun (kv : K × V) => core.mem.drop_glue kv⟩

instance {T : Type} [core.marker.Destruct T] :
    Commonware.Std.ItemDrop (core.iter.sources.once.Once T) :=
  ⟨core.mem.drop_glue⟩

instance {A : Type} [Ord A] [core.iter.range.Step A] [core.marker.Destruct A] :
    Commonware.Std.ItemDrop (core.ops.range.Range A) :=
  ⟨core.mem.drop_glue⟩

instance {A : Type} [Ord A] [core.iter.range.Step A] [core.marker.Destruct A] :
    Commonware.Std.ItemDrop (core.ops.range.RangeInclusive A) :=
  ⟨core.mem.drop_glue⟩

instance {I A B : Type} [core.iter.traits.iterator.Iterator I]
    [Commonware.Std.TypeEq (core.iter.traits.iterator.Iterator.Item I) A] [core.marker.Destruct B] :
    Commonware.Std.ItemDrop (core.iter.adapters.map.Map I (A → M B)) :=
  ⟨core.mem.drop_glue⟩
