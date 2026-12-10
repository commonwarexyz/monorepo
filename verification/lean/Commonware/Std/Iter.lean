import Commonware.Std.CoreTraits
import Commonware.Std.CoreInst
import Commonware.Std.Alloc
import Commonware.Std.WriteBack
import Commonware.Std.Lends
import Commonware.Core.Unwind

/-!
# Hand models of `core::iter`

A shared reference is a frozen copy (DESIGN.md 4.3), so an iterator over `&T` yields `T`
and `copied` changes nothing. An iterator method that takes `&mut self` returns the new
iterator after its result (DESIGN.md 4.4).

```text
 Rust                                   Lean
 it.next()            -> Option<Item>   Iterator.next it  : M (Option Item × Self)
 it.next_back()       -> Option<Item>   DoubleEndedIterator.next_back it
 it.rev().take(n).copied()              Copied (Take (Rev it)), plain wrappers
 it.collect::<Vec<_>>()                 drain every item with next, then build the Vec
```

Adapter methods (rev, take, copied, collect, any) are provided methods of `Iterator` in
Rust. They are plain definitions here, written from their documented behaviour, because
no impl in the extracted code overrides them with other behaviour. Comparisons use the
Lean `Ord` of the element type, the convention of `ordOf` in `CoreInst.lean`: it is the
Rust order for every integer type.
-/

/--
`core::iter::Iterator`. Rust: "Advances the iterator and returns the next value. Returns
`None` when iteration is finished."

`next` takes the drops of its caller's unwind edge as `lent` (DESIGN.md 4.5). Rust drops a value
the caller borrowed to `next` as `next` left it, so a caller whose edge at the call drops a value
that reads the iterator hands those drops to `next`. At each panic of `next`, each entry runs on
the iterator as Rust has it there, the first first. With `[]` it is the plain `next`. An instance
whose `next` cannot panic leaves the list unused. An adapter hands it to the iterator it wraps,
around the adapter with the new inner iterator, and runs it around its own closures.

```text
 Rust                                Lean
 it.next()    edge drops it          Iterator.next it (lent := [fun it' => drop_glue it'])
 Map::next    inner next, then f     inner next under lent on <it', f>, f under lent on <it', f>
```
-/
class core.iter.traits.iterator.Iterator (Self : Type) where
  Item : Type
  next : Self → (lent : optParam (List (Self → M Unit)) []) → M (Option Item × Self)
  /-- `Iterator::size_hint`: "Returns the bounds on the remaining length of the iterator", a
  lower bound and an upper bound or `None`. The trait's default is `(0, None)`. The trait
  allows a wrong answer: "A buggy iterator may yield less than the lower bound or more than
  the upper bound of elements." Each model answers as its type does in std. -/
  size_hint : Self → M (Usize × Option Usize) := fun _ => pure (0, none)

/-- A `usize` from a length. -/
def Commonware.Std.Iter.usz (n : Nat) : Usize := ⟨UInt64.ofNat n⟩

/-- The size hint of an iterator with exactly `n` items left: `(n, Some(n))`. -/
def Commonware.Std.Iter.exactHint (n : Nat) : M (Usize × Option Usize) :=
  pure (Commonware.Std.Iter.usz n, some (Commonware.Std.Iter.usz n))

/--
`core::iter::DoubleEndedIterator`, indexed by the `Iterator` instance it extends. Rust:
"Removes and returns an element from the end of the iterator. Returns `None` when there
are no more elements."
-/
class core.iter.traits.double_ended.DoubleEndedIterator (Self : Type)
    [core.iter.traits.iterator.Iterator Self] where
  /-- The drops of the caller's unwind edge come as `lent`, as for `Iterator.next`. -/
  next_back : Self → (lent : optParam (List (Self → M Unit)) []) →
    M (Option (core.iter.traits.iterator.Iterator.Item Self) × Self)

namespace Commonware.Std.Iter

/-- `m` under the drops `lent` of the caller of `next`, run on `s`, the iterator as Rust has it
while `m` runs. With no drops it is `m` itself, by definition. -/
def unwindingAt {S α : Type} (lent : List (S → M Unit)) (s : S) (m : M α) : M α :=
  match lent with
  | [] => m
  | _ :: _ => M.unwinding (lent.map (· s)) m

@[simp] theorem unwindingAt_nil {S α : Type} (s : S) (m : M α) : unwindingAt [] s m = m := rfl

end Commonware.Std.Iter

/-- `core::iter::IntoIterator`. Rust: "Creates an iterator from a value." -/
class core.iter.traits.collect.IntoIterator (Self : Type) where
  Item : Type
  IntoIter : Type
  into_iter : Self → M IntoIter

/-! ## Iterators over shared references

A shared reference is its referent in Lean (DESIGN.md 4.3). So `&C` and `C` have one Lean type,
and the instance of `IntoIterator` that Lean finds at `C` is the impl for `C` by value, whose
iterator owns the elements. The impl for `&C` has an iterator of its own type that borrows:

```text
 Rust                     iterator           Lean type of the iterator   its drop
 for x in v   (Vec<T>)    vec::IntoIter<T>   alloc.vec.into_iter.IntoIter   the elements left
 for x in &v              slice::Iter<T>     core.slice.iter.Iter T         nothing
```

`IntoIterator.Ref C Iter` is the impl for `&C`. Lean's search never chooses it for `C`: a use
where rustc chose the impl for `&C` binds `IntoIterator.ofRef` in place of the impl by value.
-/

/-- `impl IntoIterator for &C`: `into_iter` gives the iterator `Iter` over shared references
to the elements of `C`, the iterator that `C::iter` gives. -/
class core.iter.traits.collect.IntoIterator.Ref (C : Type) (Iter : outParam Type) where
  into_iter : C → M Iter

/-- The impl of `IntoIterator` for `&C` as an instance at the Lean type `C`. -/
@[reducible] def core.iter.traits.collect.IntoIterator.ofRef {C I : Type}
    [core.iter.traits.collect.IntoIterator.Ref C I] [core.iter.traits.iterator.Iterator I] :
    core.iter.traits.collect.IntoIterator C where
  Item := core.iter.traits.iterator.Iterator.Item I
  IntoIter := I
  into_iter := core.iter.traits.collect.IntoIterator.Ref.into_iter

/--
What dropping an item of the iterator `I` runs. An iterator that borrows (over shared or
mutable references) hands out references, and the drop of a reference runs nothing. Lean
writes a reference as its referent, so the destructor of the Lean item type would drop the
referent: each borrowing iterator has an instance here that drops nothing. Any other iterator
hands out owned items, which drop by the destructor of their type.
-/
class Commonware.Std.ItemDrop (I : Type) [core.iter.traits.iterator.Iterator I] where
  drop_item : core.iter.traits.iterator.Iterator.Item I → M Unit

/-- An owned item drops by the destructor of its type. -/
instance (priority := low) Commonware.Std.instItemDropOwned {I : Type}
    [core.iter.traits.iterator.Iterator I]
    [core.marker.Destruct (core.iter.traits.iterator.Iterator.Item I)] :
    Commonware.Std.ItemDrop I :=
  ⟨core.mem.drop_glue⟩

/--
`core::iter::FromIterator<A>`, as `collect` uses it. Rust: "Creates a value from an
iterator." `from_items` receives every item the iterator produced, in order. Every
modelled implementation consumes its iterator to the end, so building from the list of
items is the same as building while iterating.
-/
class core.iter.traits.collect.FromIterator (Self : Type) (A : Type) where
  from_items : List A → M Self

/--
`core::iter::Step`, the part range iteration uses. Rust (`forward_checked`): "Returns the
value that would be obtained by taking the successor of `self` `count` times. If this would
overflow the range of values supported by `Self`, returns `None`." (`forward_overflowing`):
the same value "along with a boolean tracking whether overflow occurred". On overflow the
value is unspecified: the integer impls wrap (iter/range.rs, `overflowing_add`).
-/
class core.iter.range.Step (Self : Type) where
  forward_checked : Self → Usize → M (Option Self)
  /-- `Step::steps_between`: "Returns the bounds on the number of successor steps required to
  get from `start` to `end`", as a size hint. -/
  steps_between : Self → Self → Usize × Option Usize
  forward_overflowing : Self → Usize → M (Self × Bool)

/-- `Step for u64`: `None` exactly when `start + count` exceeds `u64::MAX`. The overflowing
step wraps and says whether it did. On a 64-bit target `steps_between` is `end - start` both
ways when `start <= end`, else `(0, None)` (core/src/iter/range.rs:322-330). -/
instance _root_.instStepU64 : core.iter.range.Step U64 where
  forward_checked start count :=
    pure (if start.toNat + count.val.toNat < 2 ^ 64 then some (start + count.val) else none)
  steps_between start «end» :=
    if start ≤ «end» then (⟨«end» - start⟩, some ⟨«end» - start⟩) else (0, none)
  forward_overflowing start count :=
    pure (start + count.val, decide (2 ^ 64 ≤ start.toNat + count.val.toNat))

/-- `core::option::IntoIter<A>`: "An iterator over the value in `Some` variant of an
`Option`." The value not yet yielded. -/
structure core.option.IntoIter (A : Type) where
  inner : Option A

/-- `option::IntoIter::next`: the value once, then `None` for good. -/
instance instIteratorOptionIntoIter {A : Type} :
    core.iter.traits.iterator.Iterator (core.option.IntoIter A) where
  Item := A
  next it _ := pure (it.inner, ⟨none⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.inner.toList.length

/-- `impl IntoIterator for Option<T>`: "Returns a consuming iterator over the possibly
contained value." -/
instance instIntoIteratorOption {T : Type} :
    core.iter.traits.collect.IntoIterator (Option T) where
  Item := T
  IntoIter := core.option.IntoIter T
  into_iter o := pure ⟨o⟩

theorem core.option.Option.into_iter_eq {T : Type} (o : Option T) :
    core.iter.traits.collect.IntoIterator.into_iter o
      = (pure ⟨o⟩ : M (core.option.IntoIter T)) := rfl

/-- Dropping an `option::IntoIter` drops the value not yet yielded. -/
instance instDestructOptionIntoIter {A : Type} [core.marker.Destruct A] :
    core.marker.Destruct (core.option.IntoIter A) where
  drop_glue it := match it.inner with
    | some a => core.mem.drop_glue a
    | none => pure ()

instance {A : Type} [core.marker.Destruct A] :
    Commonware.Std.ItemDrop (core.option.IntoIter A) :=
  ⟨core.mem.drop_glue⟩

/-- `core::option::Iter<'a, A>`: "An iterator over a reference to the `Some` variant of an
`Option`." The value not yet yielded. It holds a reference, so its drop runs nothing. -/
structure core.option.Iter (A : Type) where
  inner : Option A

/-- `option::Iter::next`: the value once, then `None` for good. -/
instance instIteratorOptionIter {A : Type} :
    core.iter.traits.iterator.Iterator (core.option.Iter A) where
  Item := A
  next it _ := pure (it.inner, ⟨none⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.inner.toList.length

instance instDestructOptionIter {A : Type} : core.marker.Destruct (core.option.Iter A) :=
  ⟨fun _ => pure ()⟩

instance {A : Type} : Commonware.Std.QuietDrop (core.option.Iter A) := ⟨fun _ => rfl⟩

instance {A : Type} : Commonware.Std.ItemDrop (core.option.Iter A) := ⟨fun _ => pure ()⟩

/-- `impl IntoIterator for &Option<T>`: `self.iter()`. -/
instance _root_.instRefOptionIter {T : Type} : core.iter.traits.collect.IntoIterator.Ref (Option T) (core.option.Iter T) :=
  ⟨fun o => pure ⟨o⟩⟩

/-- Rust: "impl<I: Iterator> IntoIterator for I". An iterator is its own iterator. -/
instance core.iter.instIntoIteratorIter {I : Type} [core.iter.traits.iterator.Iterator I] : core.iter.traits.collect.IntoIterator I where
  Item := (core.iter.traits.iterator.Iterator.Item I)
  IntoIter := I
  into_iter it := pure it

/-! ## Ranges -/

/-- `RangeInclusive::new`. Rust: "Creates a new inclusive range. Equivalent to writing
`start..=end`." -/
def core.ops.range.RangeInclusive.new {Idx : Type} (start «end» : Idx) :
    M (core.ops.range.RangeInclusive Idx) :=
  pure ⟨start, «end», false⟩

/--
`RangeInclusive<A>` as an iterator, as `core` implements `next` (iter/range.rs):

```text
 exhausted or start > end   -> None, range unchanged
 otherwise                  -> Some(start), (start, exhausted) := forward_overflowing(start, 1)

 1..=3        yields 1, 2, 3     ends at  4..=3                 end_bound Included(3)
 MAX-1..=MAX  yields MAX-1, MAX  ends at  0..=MAX, exhausted    end_bound Excluded(0)
```

Rust: "The `RangeInclusive` `start..=end` contains all values with `x >= start` and
`x <= end`. It is empty unless `start <= end`." `next` steps past `end`, and only a step
that overflows sets `exhausted`.

The provided methods that `core` runs through `try_fold` (`any`, `all`, `find`,
`position`, `Filter::next`, a `collect` or `fold` through `&mut`) end a range at
`start = end` with `exhausted` set. Their models walk with `next`: on a range they give the
same items and effects and another final state, which `start` and `end_bound` show. The
extractor refuses every such walk where the range can be read afterwards: an iterator method
other than `next`, `next_back`, `size_hint` and `into_iter` that borrows the range mutably,
and any call given a mutable borrow of a range inside a type argument (extractor/src/exact.rs,
range_walk). A range walked by value is consumed, so no code reads its final state.
`next` leaves `lent` unused: the step of no model of `Step` (a trait only `core` implements)
can panic.
-/
instance _root_.instIteratorRangeInclusiveOfOrdOfStep {A : Type} [Ord A] [core.iter.range.Step A] : core.iter.traits.iterator.Iterator (core.ops.range.RangeInclusive A) where
  Item := A
  next r _ :=
    if r.exhausted || compare r.start r.«end» == .gt then pure (none, r)
    else do
      let (n, o) ← core.iter.range.Step.forward_overflowing r.start ⟨1⟩
      pure (some r.start, { r with start := n, exhausted := o })
  size_hint r :=
    if r.exhausted || compare r.start r.«end» == .gt then pure (0, some 0)
    else
      let (lo, hi) := core.iter.range.Step.steps_between r.start r.«end»
      pure (if lo.val.toNat + 1 < 2 ^ 64 then lo + 1 else lo,
        hi.bind fun s => if s.val.toNat + 1 < 2 ^ 64 then some (s + 1) else none)

/-! ## Options of references -/

/-- `Option<&T>::copied`. Rust: "Maps an `Option<&T>` to an `Option<T>` by copying the
contents of the option." A shared reference is already a copy of the value. -/
def core.option.Option_RefT.copied {T : Type} (self : Option T) : M (Option T) :=
  pure self

/-! ## Adapters -/

/-- `core::iter::Rev`: "A double-ended iterator with the direction inverted." -/
structure core.iter.adapters.rev.Rev (T : Type) where
  iter : T

/-- `core::iter::Take`: "An iterator that only iterates over the first `n` iterations of
`iter`." -/
structure core.iter.adapters.take.Take (I : Type) where
  iter : I
  n : Usize

/-- The drop of a `Take` drops its iterator. -/
instance instDestructTake {I : Type} [core.marker.Destruct I] :
    core.marker.Destruct (core.iter.adapters.take.Take I) where
  drop_glue t := core.mem.drop_glue t.iter

/-- `core::iter::Copied`: "An iterator that copies the elements of an underlying
iterator." -/
structure core.iter.adapters.copied.Copied (I : Type) where
  it : I

/-- `Rev::next` is the inner `next_back`. -/
instance _root_.instIteratorRevOfDoubleEndedIterator {I : Type} [core.iter.traits.iterator.Iterator I] [core.iter.traits.double_ended.DoubleEndedIterator I] : core.iter.traits.iterator.Iterator (core.iter.adapters.rev.Rev I) where
  Item := (core.iter.traits.iterator.Iterator.Item I)
  next r lent := do
    let (x, it) ← core.iter.traits.double_ended.DoubleEndedIterator.next_back r.iter
      (lent := lent.map fun l i => l ⟨i⟩)
    pure (x, ⟨it⟩)
  size_hint r := core.iter.traits.iterator.Iterator.size_hint r.iter

/-- `Take::next`: no item once `n` items were taken, else one more item from `iter`. Rust counts
the item before it asks `iter` (take.rs), so the drops of the caller see `n` less one. -/
instance _root_.instIteratorTake {I : Type} [core.iter.traits.iterator.Iterator I] : core.iter.traits.iterator.Iterator (core.iter.adapters.take.Take I) where
  Item := (core.iter.traits.iterator.Iterator.Item I)
  next t lent :=
    if t.n.val = 0 then pure (none, t)
    else do
      let (x, it) ← core.iter.traits.iterator.Iterator.next t.iter
        (lent := lent.map fun l i => l ⟨i, ⟨t.n.val - 1⟩⟩)
      pure (x, ⟨it, ⟨t.n.val - 1⟩⟩)
  size_hint t :=
    if t.n.val = 0 then pure (0, some 0)
    else do
      let (lo, hi) ← core.iter.traits.iterator.Iterator.size_hint t.iter
      pure (if lo.val ≤ t.n.val then lo else t.n,
        match hi with
        | some x => if x.val < t.n.val then some x else some t.n
        | none => some t.n)

/-- `Copied::next` is the inner `next`: the copy of a frozen reference is the value. -/
instance _root_.instIteratorCopied {I : Type} [core.iter.traits.iterator.Iterator I] : core.iter.traits.iterator.Iterator (core.iter.adapters.copied.Copied I) where
  Item := (core.iter.traits.iterator.Iterator.Item I)
  next c lent := do
    let (x, it) ← core.iter.traits.iterator.Iterator.next c.it
      (lent := lent.map fun l i => l ⟨i⟩)
    pure (x, ⟨it⟩)
  size_hint c := core.iter.traits.iterator.Iterator.size_hint c.it

/-- `Clone for Copied<I>` (core/src/iter/adapters/copied.rs 18-21, derived): the clone of the
inner iterator. -/
instance _root_.instCloneCopied {I : Type} [core.clone.Clone I] :
    core.clone.Clone (core.iter.adapters.copied.Copied I) where
  clone c := do pure ⟨← core.clone.Clone.clone c.it⟩

/-- The drop of a `Rev` drops its iterator. -/
instance instDestructRev {I : Type} [core.marker.Destruct I] :
    core.marker.Destruct (core.iter.adapters.rev.Rev I) where
  drop_glue r := core.mem.drop_glue r.iter

/-- The drop of a `Copied` drops its iterator. -/
instance instDestructCopied {I : Type} [core.marker.Destruct I] :
    core.marker.Destruct (core.iter.adapters.copied.Copied I) where
  drop_glue c := core.mem.drop_glue c.it

/-- `Rev` and `Take` hand out the items of their iterator, which drop as that iterator's do. -/
instance {I : Type} [core.iter.traits.iterator.Iterator I]
    [core.iter.traits.double_ended.DoubleEndedIterator I] [Commonware.Std.ItemDrop I] :
    Commonware.Std.ItemDrop (core.iter.adapters.rev.Rev I) :=
  ⟨Commonware.Std.ItemDrop.drop_item (I := I)⟩

instance {I : Type} [core.iter.traits.iterator.Iterator I] [Commonware.Std.ItemDrop I] :
    Commonware.Std.ItemDrop (core.iter.adapters.take.Take I) :=
  ⟨Commonware.Std.ItemDrop.drop_item (I := I)⟩

/-- `Copied` requires `T: Copy` of its items, and a `Copy` type has no destructor. -/
instance {I : Type} [core.iter.traits.iterator.Iterator I] :
    Commonware.Std.ItemDrop (core.iter.adapters.copied.Copied I) :=
  ⟨fun _ => pure ()⟩


/-! ## Provided methods of `Iterator` -/

/-- `Iterator::rev`: "Reverses an iterator's direction." -/
def core.iter.traits.iterator.Iterator.rev {Self : Type} (self : Self) :
    M (core.iter.adapters.rev.Rev Self) :=
  pure ⟨self⟩

/-- `Iterator::take`: "Creates an iterator that yields the first `n` elements, or fewer if
the underlying iterator ends sooner." -/
def core.iter.traits.iterator.Iterator.take {Self : Type} (self : Self) (n : Usize) :
    M (core.iter.adapters.take.Take Self) :=
  pure ⟨self, n⟩

set_option linter.unusedVariables false in
/-- `Iterator::copied`: "Creates an iterator which copies all of its elements." -/
def core.iter.traits.iterator.Iterator.copied {Self : Type} {T : Type} (self : Self) :
    M (core.iter.adapters.copied.Copied Self) :=
  pure ⟨self⟩

namespace Commonware.Std.Iter

open core.iter.traits.iterator in
/-- One step of `drain`: stop with the items in order at the first `None`. -/
def drainStep {I : Type} [Iterator I] (s : List (Iterator.Item I) × I) :
    M ((List (Iterator.Item I) × I) ⊕ (List (Iterator.Item I) × I)) := do
  let (x, it) ← Iterator.next s.2
  match x with
  | none => pure (.inr (s.1.reverse, it))
  | some a => pure (.inl (a :: s.1, it))

open core.iter.traits.iterator in
/-- Call `next` until it returns `None`. The items in order, and the final iterator. An
iterator that never ends makes this loop forever, as in Rust. -/
def drain {I : Type} [Iterator I] (it : I) : M (List (Iterator.Item I) × I) :=
  rustLoop drainStep ([], it)

open core.iter.traits.iterator in
/-- One step of `any`: stop at the first item the predicate accepts, or at the end. -/
def anyStep {I : Type} [Iterator I] (f : Iterator.Item I → M Bool) (it : I) :
    M (I ⊕ (Bool × I)) := do
  let (x, it) ← Iterator.next it
  match x with
  | none => pure (.inr (false, it))
  | some a => if ← f a then pure (.inr (true, it)) else pure (.inl it)

open core.iter.traits.iterator in
/-- One step of `fold`: the accumulator and the iterator at the first `None`, else the
operation on the item. -/
def foldStep {I B : Type} [Iterator I] (f : B → Iterator.Item I → M B) (s : B × I) :
    M ((B × I) ⊕ (B × I)) := do
  let (x, it) ← Iterator.next s.2
  match x with
  | none => pure (.inr (s.1, it))
  | some a => pure (.inl (← f s.1 a, it))

end Commonware.Std.Iter

/--
`Iterator::fold`: "Folds every element into an accumulator by applying an operation,
returning the final result." The default body (core/src/iter/traits/iterator.rs) takes `self`
by value, calls `next` until `None`, applies the operation to each item in order, and drops
`self` at its end: an adapter drops what it still holds there, such as the elements a `Take`
did not reach. The impls of core that replace `fold` for the iterators modelled here
(vec::IntoIter, Take, Chain, Map, Filter, Rev, Copied, Enumerate, the slice iterators) call
`next` in the same order and drop the rest at their end. An iterator that never ends makes it
loop forever, as in Rust. The operation is a closure: the extractor refuses one whose captures
have a destructor that runs code (discards.rs), so its drop runs nothing.
-/
def core.iter.traits.iterator.Iterator.fold {Self : Type} {B : Type}
    [core.iter.traits.iterator.Iterator Self] [core.marker.Destruct Self] (self : Self)
    (init : B) (f : B → core.iter.traits.iterator.Iterator.Item Self → M B) : M B := do
  let (b, it) ← rustLoop (Commonware.Std.Iter.foldStep f) (init, self)
  core.mem.drop_glue it
  pure b

theorem core.iter.traits.iterator.Iterator.fold_eq {Self : Type} {B : Type}
    [core.iter.traits.iterator.Iterator Self] [core.marker.Destruct Self] (self : Self)
    (init : B) (f : B → core.iter.traits.iterator.Iterator.Item Self → M B) :
    core.iter.traits.iterator.Iterator.fold self init f
      = (do
        let (b, it) ← rustLoop (Commonware.Std.Iter.foldStep f) (init, self)
        core.mem.drop_glue it
        pure b) := rfl

/-- `Iterator::collect`: "Transforms an iterator into a collection." It drains the
iterator and hands the items in order to `FromIterator`. -/
def core.iter.traits.iterator.Iterator.collect {Self : Type} {B : Type}
    [core.iter.traits.iterator.Iterator Self]
    [core.iter.traits.collect.FromIterator B (core.iter.traits.iterator.Iterator.Item Self)]
    (self : Self) : M B := do
  let (xs, _) ← Commonware.Std.Iter.drain self
  core.iter.traits.collect.FromIterator.from_items xs

/-- `Iterator::collect` of an iterator that keeps a mutable borrow (DESIGN.md 4.4). The
collection, and the iterator as `collect` drops it, from which the caller reads the borrowed
place back. -/
def core.iter.traits.iterator.Iterator.collect'lend {Self : Type} {B : Type}
    [core.iter.traits.iterator.Iterator Self]
    [core.iter.traits.collect.FromIterator B (core.iter.traits.iterator.Iterator.Item Self)]
    (self : Self) : M (B × Self) := do
  let (xs, it) ← Commonware.Std.Iter.drain self
  let b ← core.iter.traits.collect.FromIterator.from_items xs
  pure (b, it)

theorem core.iter.traits.iterator.Iterator.collect'lend_eq {Self : Type} {B : Type}
    [core.iter.traits.iterator.Iterator Self]
    [core.iter.traits.collect.FromIterator B (core.iter.traits.iterator.Iterator.Item Self)]
    (self : Self) :
    core.iter.traits.iterator.Iterator.collect'lend (B := B) self = (do
      let (xs, it) ← Commonware.Std.Iter.drain self
      let b ← core.iter.traits.collect.FromIterator.from_items xs
      pure (b, it)) := rfl

/-- `Iterator::any`: "Tests if any element of the iterator matches a predicate. ... `any()`
is short-circuiting; in other words, it will stop processing as soon as it finds a
`true`, given that no matter what else happens, the result will also be `true`. An empty
iterator returns `false`." Takes `&mut self`, so the iterator comes back. -/
def core.iter.traits.iterator.Iterator.any {Self : Type} [core.iter.traits.iterator.Iterator Self]
    (self : Self) (f : core.iter.traits.iterator.Iterator.Item Self → M Bool) :
    M (Bool × Self) :=
  rustLoop (Commonware.Std.Iter.anyStep f) self

/-- `impl<T> FromIterator<T> for Vec<T>`: the items in iteration order. -/
instance alloc.vec.instFromIteratorVec {T : Type} : core.iter.traits.collect.FromIterator (alloc.vec.Vec T alloc.alloc.Global) T where
  from_items xs := pure xs.toArray

/-! ## Strings -/

/-- `impl From<&str> for String`. Rust: "Converts a `&str` into a `String`. The result is
allocated on the heap." Both are Lean strings, so this copies nothing and never fails. -/
instance alloc.string.String.instFromStr : core.convert.From alloc.string.String String where
  «from» s := pure s

