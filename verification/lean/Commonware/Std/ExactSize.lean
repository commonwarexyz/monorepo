import Commonware.Std.Adapters
import Commonware.Std.Panicking

/-!
# `ExactSizeIterator`

`core::iter::ExactSizeIterator` (core/src/iter/traits/exact_size.rs 86-150), the subtrait of
`Iterator` for an iterator that knows how many items it has left. Its stable method `len` has a
default that the impls of std for ranges keep (core/src/iter/range.rs 973-977, 1270) and that the
impls for slice iterators override with the count of the items left (core/src/slice/iter/macros.rs
140-144).

```text
 Rust                                   Lean
 trait ExactSizeIterator: Iterator      a class that takes the Iterator instance of its type,
                                        the one rustc chose for the supertrait
 fn len(&self) -> usize (provided)      lenOfHint: size_hint, then assert_eq!(upper, Some(lower)),
                                        which panics through assert_failed when the hint of the
                                        iterator is not exact, else the lower bound
```

`is_empty` is unstable (`exact_size_is_empty`), so the class has no field for it: a call of it is
refused where the extractor finds no field.
-/

/-- The provided `ExactSizeIterator::len` (core/src/iter/traits/exact_size.rs 116-124): the size
hint of the iterator, then `assert_eq!(upper, Some(lower))`. A failed assert panics through
`core::panicking::assert_failed`, whose hook formats the two `Option<usize>` values. Otherwise the
lower bound. -/
def Commonware.Std.Iter.lenOfHint {Self : Type} [core.iter.traits.iterator.Iterator Self]
    (self : Self) : M Usize := do
  let (lower, upper) ← core.iter.traits.iterator.Iterator.size_hint self
  if upper = some lower then pure lower
  else do
    let e ← core.panicking.assert_failed .Eq upper (some lower) none
    nomatch e

/-- `core::iter::ExactSizeIterator`, indexed by the `Iterator` instance it extends, as
`DoubleEndedIterator` is. An impl that keeps the default of `len` runs `lenOfHint`. -/
class core.iter.traits.exact_size.ExactSizeIterator (Self : Type)
    [core.iter.traits.iterator.Iterator Self] where
  len : Self → M Usize := Commonware.Std.Iter.lenOfHint

/-- `ExactSizeIterator for slice::Iter<T>` (core/src/slice/iter/macros.rs 140-144): `len!(self)`,
the number of items left. The size hint of the iterator is exact (Std/Adapters.lean), so this is
`lenOfHint` without its panic. -/
instance _root_.instExactSizeIteratorSliceIter {T : Type} :
    core.iter.traits.exact_size.ExactSizeIterator (core.slice.iter.Iter T) where
  len it := pure (Commonware.Std.Iter.usz it.rest.length)

/-- The provided `len` of an iterator whose size hint is exact, `(n, Some(n))`, is `n`. -/
theorem Commonware.Std.Iter.lenOfHint_of_exact {Self : Type}
    [core.iter.traits.iterator.Iterator Self] (self : Self) (n : Usize)
    (h : core.iter.traits.iterator.Iterator.size_hint self = pure (n, some n)) :
    Commonware.Std.Iter.lenOfHint self = pure n := by
  unfold Commonware.Std.Iter.lenOfHint
  rw [h, pure_bind]
  simp

/-- The impl for `slice::Iter` is the provided `len` without its panic: the size hint of the
iterator is exact. -/
theorem instExactSizeIteratorSliceIter_len {T : Type} (it : core.slice.iter.Iter T) :
    core.iter.traits.exact_size.ExactSizeIterator.len it = Commonware.Std.Iter.lenOfHint it :=
  (Commonware.Std.Iter.lenOfHint_of_exact it _ rfl).symm
