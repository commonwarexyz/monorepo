import Commonware.Std.Adapters
import Commonware.Core.Loop

/-!
# `Iterator::flat_map`

```text
 Rust (nightly-2026-11-12 core/src/iter)       Lean
 iter.flat_map(f)  (traits/iterator.rs,        FlatMap: the fuse over Map(iter, f), no front and
   adapters/flatten.rs 17-24, 357-375)           no back inner iterator. Nothing runs
 FlatMap::next = FlattenCompat::next           the front inner iterator until it ends, which
   (flatten.rs 513-532, 755-761)                 drops it, then the fuse's next value as the new
                                                 front, the back inner iterator once the fuse ends
 Fuse::next  (adapters/fuse.rs 307-310,        when the mapped iterator ends: drops it, unless it
   424-432)                                      is a FusedIterator, which it keeps and asks again
 FlatMap::size_hint  (flatten.rs 534-556)      the front and back hints added, an upper bound
                                                 only when the fuse has nothing left
 drop of a FlatMap  (no Drop impl)             the mapped iterator, the front, the back
```

FlattenCompat keeps `<U as IntoIterator>::IntoIter` as its inner iterator, and core
specializes its `next` for an inner iterator that is `OneShot` (flatten.rs 770-860). The
model keeps the value the closure returns: it holds for an inner type that is an iterator, whose
`into_iter` returns it (`impl<I: Iterator> IntoIterator for I`), and that is no `OneShot` type.
The extractor refuses `Iterator::flat_map` at any other inner type (exact.rs, flat_map_inner).

Whether the mapped iterator `Map<I, F>` is a `FusedIterator` is a fact of the Rust type `I`
(map.rs: it is one exactly when `I` is), which its Lean type does not carry. `Iter.Fused I`
leaves it open, so a statement about a `FlatMap` holds for both answers. The answers differ in when
the mapped iterator drops after it ended, and in the calls of its `next` after that.
-/

namespace Commonware.Std.Iter

/-- Whether the Rust type that `I` stands for implements `core::iter::FusedIterator`, which
specializes `Fuse` (fuse.rs 424-432). Left open: a Lean type does not carry the impls of its
Rust type. A run of the model takes the answer `false`. -/
opaque Fused (I : Type) : Bool

open core.iter.traits.iterator in
/-- `Fuse::next` over the iterator `it` that the fuse holds (fuse.rs 307-310, 424-432): its
next item. When the iterator ends, a fuse over one that is no `FusedIterator` drops it and holds
`none` (`and_then_or_clear`, fuse.rs 542-548), and `lent` runs on `none` if that drop panics: the
assignment stores `None` also then. A fused one keeps it. `and_then_or_clear` of FlattenCompat
(flatten.rs 755-761) is this at `fused = false`. -/
def fuseNext {J : Type} [Iterator J] [core.marker.Destruct J] (fused : Bool) (it : Option J)
    (lent : List (Option J → M Unit)) : M (Option (Iterator.Item J) × Option J) :=
  match it with
  | none => pure (none, none)
  | some j => do
    let (x, j) ← Iterator.next j (lent := lent.map fun l j' => l (some j'))
    match x with
    | some v => pure (some v, some j)
    | none =>
      if fused then pure (none, some j)
      else do
        unwindingAt lent none (core.mem.drop_glue j)
        pure (none, none)

/-- `usize::saturating_add`. -/
def saturatingAdd (a b : Usize) : Usize :=
  if a.val.toNat + b.val.toNat < 2 ^ 64 then usz (a.val.toNat + b.val.toNat)
  else ⟨UInt64.ofNat (2 ^ 64 - 1)⟩

/-- `usize::checked_add`. -/
def checkedAdd (a b : Usize) : Option Usize :=
  if a.val.toNat + b.val.toNat < 2 ^ 64 then some (usz (a.val.toNat + b.val.toNat)) else none

end Commonware.Std.Iter

/-- `core::iter::FlatMap<I, U, F>`, which is `FlattenCompat<Map<I, F>, U>` (flatten.rs 17-19,
357-362): the fuse over the mapped iterator, `none` once the fuse dropped it, and the front and
the back inner iterators. -/
structure core.iter.adapters.flatten.FlatMap (I : Type) (U : Type) (F : Type) where
  iter : Option (core.iter.adapters.map.Map I F)
  frontiter : Option U
  backiter : Option U

/-- `Iterator::flat_map` (`FlatMap::new`, flatten.rs 22-24 and 365-369): the fuse over
`self.map(f)`, no inner iterator yet. Nothing runs. -/
def core.iter.traits.iterator.Iterator.flat_map {Self : Type} {U : Type}
    [core.iter.traits.iterator.Iterator Self] (self : Self)
    (f : core.iter.traits.iterator.Iterator.Item Self → M U) :
    M (core.iter.adapters.flatten.FlatMap Self U
      (core.iter.traits.iterator.Iterator.Item Self → M U)) :=
  pure ⟨some ⟨self, f⟩, none, none⟩

namespace Commonware.Std.Iter

open core.iter.traits.iterator core.iter.adapters.flatten core.iter.adapters.map

/-- One turn of the loop of `FlattenCompat::next` (flatten.rs 521-531), with `fused` the answer
for the mapped iterator: the next item of the front inner iterator, else the fuse's next value as
the new front (a back edge), else the answer of the back inner iterator. The front is `none`
when the new one is stored, so that assignment drops nothing. `lent` runs on the `FlatMap` as
Rust has it at a panic. -/
def flatStep {I U A : Type} [Iterator I] [Iterator U] [TypeEq (Iterator.Item I) A]
    [core.marker.Destruct I] [core.marker.Destruct U] (fused : Bool)
    (lent : List (FlatMap I U (A → M U) → M Unit)) (fm : FlatMap I U (A → M U)) :
    M (FlatMap I U (A → M U) ⊕ (Option (Iterator.Item U) × FlatMap I U (A → M U))) := do
  let (x, front) ← fuseNext false fm.frontiter (lent.map fun l f => l { fm with frontiter := f })
  let fm := { fm with frontiter := front }
  match x with
  | some v => pure (.inr (some v, fm))
  | none =>
    let (y, it) ← fuseNext fused fm.iter (lent.map fun l i => l { fm with iter := i })
    let fm := { fm with iter := it }
    match y with
    | some inner => pure (.inl { fm with frontiter := some inner })
    | none =>
      let (z, back) ← fuseNext false fm.backiter
        (lent.map fun l b => l { fm with backiter := b })
      pure (.inr (z, { fm with backiter := back }))

/-- `FlattenCompat::size_hint` (flatten.rs 534-556): the hints of the front and back inner
iterators added (saturating), and their sum as the upper bound when the fuse has nothing left,
else no upper bound. Its `ConstSizeIntoIterator` branch is for an inner type that is an array or a
reference to one, which is no iterator. The fuse's hint is its iterator's, `(0, Some(0))` once it
dropped it (fuse.rs 80-85). -/
def flatHint {I U F : Type} [Iterator U] [Iterator (Map I F)] (fm : FlatMap I U F) :
    M (Usize × Option Usize) := do
  let (flo, fhi) ← match fm.frontiter with
    | none => pure ((0 : Usize), some (0 : Usize))
    | some u => Iterator.size_hint u
  let (blo, bhi) ← match fm.backiter with
    | none => pure ((0 : Usize), some (0 : Usize))
    | some u => Iterator.size_hint u
  let (ilo, ihi) ← match fm.iter with
    | none => pure ((0 : Usize), some (0 : Usize))
    | some m => Iterator.size_hint m
  let lo := saturatingAdd flo blo
  match ihi, fhi, bhi with
  | some h, some a, some b =>
    pure (lo, if ilo.val = 0 ∧ h.val = 0 then checkedAdd a b else none)
  | _, _, _ => pure (lo, none)

end Commonware.Std.Iter

/-- `impl Iterator for FlatMap<I, U, F>` (flatten.rs 56-72): `next` loops `flatStep` at the open
answer `Iter.Fused I`, and an empty inner iterator is one more turn. An outer iterator that never
ends with empty inner iterators makes it loop forever, as in Rust. The items are the inner
iterator's. Rust's bounds are `I: Iterator, U: IntoIterator, F: FnMut(I::Item) -> U`: the closure
is a Lean function, and the inner type is an iterator (the module doc). -/
instance core.iter.adapters.flatten.instIteratorFlatMap {I U A : Type}
    [core.iter.traits.iterator.Iterator I] [core.iter.traits.iterator.Iterator U]
    [Commonware.Std.TypeEq (core.iter.traits.iterator.Iterator.Item I) A]
    [core.marker.Destruct I] [core.marker.Destruct U] :
    core.iter.traits.iterator.Iterator (core.iter.adapters.flatten.FlatMap I U (A → M U)) where
  Item := core.iter.traits.iterator.Iterator.Item U
  next fm lent := rustLoop (Commonware.Std.Iter.flatStep (Commonware.Std.Iter.Fused I) lent) fm
  size_hint := Commonware.Std.Iter.flatHint

/-- The drop of a `FlatMap`, which has no `Drop` impl: its fields in order, each its own stack
entry, so a part that panics does not stop the later ones. The mapped iterator drops its iterator,
then its closure, which drops nothing. Then the front and the back inner iterators. -/
instance core.iter.adapters.flatten.FlatMap.instDestruct {I U F : Type} [core.marker.Destruct I]
    [core.marker.Destruct U] : core.marker.Destruct (core.iter.adapters.flatten.FlatMap I U F) where
  drop_glue fm := M.dropParts
    [core.mem.drop_glue fm.iter, core.mem.drop_glue fm.frontiter, core.mem.drop_glue fm.backiter]

/-- A `FlatMap` hands out the items of its inner iterators, which drop as theirs do. -/
instance core.iter.adapters.flatten.instItemDropFlatMap {I U A : Type}
    [core.iter.traits.iterator.Iterator I] [core.iter.traits.iterator.Iterator U]
    [Commonware.Std.TypeEq (core.iter.traits.iterator.Iterator.Item I) A]
    [core.marker.Destruct I] [core.marker.Destruct U] [Commonware.Std.ItemDrop U] :
    Commonware.Std.ItemDrop (core.iter.adapters.flatten.FlatMap I U (A → M U)) :=
  ⟨Commonware.Std.ItemDrop.drop_item (I := U)⟩
