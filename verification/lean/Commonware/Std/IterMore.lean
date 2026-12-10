import Commonware.Std.Adapters
import Commonware.Core.Loop

/-!
# `Iterator::step_by` and `Iterator::sum`

```text
 Rust (nightly-2026-11-12 core/src/iter)      Lean
 iter.step_by(step)  (adapters/step_by.rs   StepBy: the iterator, the step less one, whether the
   14-29, 32-41)                              first item is still to take. A step of 0 panics
                                              (assert!) and drops the iterator while it unwinds
 StepBy::next  (step_by.rs 229-233)         nth(0) the first time, nth(step - 1) after it
 StepBy::size_hint  (step_by.rs 236-257)    the inner hint mapped as std maps it
 Iterator::nth  (traits/iterator.rs,        n skips (next, the item dropped when next returns it),
   default)                                   then next; step_by takes the drop from ItemDrop
 iter.sum::<S>()  (traits/iterator.rs,      Sum::sum(iter), for the impls of Sum that fold the
   traits/accum.rs)                           items (SumFold). For usize (integer_sum_product!)
                                              iter.fold(0, |a, b| a + b) with the caller's overflow
                                              check, which is on (DESIGN.md)
```

std sets up a step over a range of integers in place (step_by.rs 466-472, 481-495: the end of
the range becomes the count of items left). That changes how a `StepBy<Range<usize>>` stores its
state, not the items it yields, the order of its effects, or its size hint: a range has no effect.

`nth` is the trait's default for every iterator this library models: the class has no field for
it, so no model overrides it. `sum` runs `next` in a loop, as the trait's `fold` does. An
iterator whose own `fold` drops its parts in another order while a panic unwinds (`Map::fold`
drops its closure before its inner iterator) differs from the loop only in that order.
-/

/-- `core::iter::StepBy<I>` (core/src/iter/adapters/step_by.rs 14-29): the inner iterator, the
step less one, and whether the first item is still to take. `skip` is one step of `advance_by` on
the inner iterator: `next`, under the drops of the caller, and the drop of the item it returns,
with whether there was one. `Iterator::step_by` makes it from the iterator's `ItemDrop`, as
`Iterator::filter` makes the check of a `Filter`. -/
structure core.iter.adapters.step_by.StepBy (I : Type) where
  iter : I
  stepMinusOne : Usize
  firstTake : Bool
  skip : I → List (I → M Unit) → M (Bool × I)

/-- A `StepBy` drops its inner iterator. -/
instance _root_.instDestructStepBy {I : Type} [core.marker.Destruct I] :
    core.marker.Destruct (core.iter.adapters.step_by.StepBy I) where
  drop_glue s := core.mem.drop_glue s.iter

/-- `Clone for StepBy<I>` (step_by.rs 14, derived): the clone of the inner iterator, the step and
the flag. -/
instance _root_.instCloneStepBy {I : Type} [core.clone.Clone I] :
    core.clone.Clone (core.iter.adapters.step_by.StepBy I) where
  clone s := do pure { s with iter := ← core.clone.Clone.clone s.iter }

namespace Commonware.Std.Iter

open core.iter.traits.iterator

/-- One step of `advance_by` (core/src/iter/traits/iterator.rs, the trait's default): `next` under
the drops `lent` of the caller, and the drop of the item it returns as soon as it returns it. -/
def skipOne {I : Type} [Iterator I] [ItemDrop I] (it : I) (lent : List (I → M Unit)) :
    M (Bool × I) := do
  let (x, it) ← Iterator.next it (lent := lent)
  match x with
  | none => pure (false, it)
  | some a => do
    unwindingAt lent it (ItemDrop.drop_item a)
    pure (true, it)

/-- `Iterator::nth`, the trait's default (`self.advance_by(n).ok()?; self.next()`): `n` skips,
then `next`. A skip that finds no item ends it with `None`. -/
def nthBy {I : Type} [Iterator I] (skip : I → List (I → M Unit) → M (Bool × I)) (it : I)
    (lent : List (I → M Unit)) : Nat → M (Option (Iterator.Item I) × I)
  | 0 => Iterator.next it (lent := lent)
  | n + 1 => do
    let (found, it) ← skip it lent
    if found then nthBy skip it lent n else pure (none, it)

/-- The size hint of a `StepBy` from the hint `n` of its inner iterator (step_by.rs 236-257):
`1 + (n - 1) / step` items, or none for 0, while the first item is still to take, else
`n / step`. -/
def stepCount (firstTake : Bool) (step n : Nat) : Nat :=
  if firstTake then (if n = 0 then 0 else 1 + (n - 1) / step) else n / step

end Commonware.Std.Iter

/-- `Iterator::step_by` (core/src/iter/traits/iterator.rs, `StepBy::new`, step_by.rs 32-41):
`assert!(step != 0)`, whose panic drops the iterator that `new` owns while it unwinds, else the
iterator with the step less one and its first item still to take. -/
def core.iter.traits.iterator.Iterator.step_by {Self : Type}
    [core.iter.traits.iterator.Iterator Self] [Commonware.Std.ItemDrop Self]
    [core.marker.Destruct Self] (self : Self) (step : Usize) :
    M (core.iter.adapters.step_by.StepBy Self) :=
  if step.val = 0 then M.unwinding [core.mem.drop_glue self] M.panic
  else pure ⟨self, ⟨step.val - 1⟩, true, Commonware.Std.Iter.skipOne⟩

/-- `StepBy::next` (step_by.rs 229-233): `nth(0)` of the inner iterator the first time and
`nth(step - 1)` after it, with the first item marked taken before the call. A panic of the inner
iterator leaves the `StepBy` with it as `next` left it, for the drops `lent` of the caller. -/
instance _root_.instIteratorStepBy {I : Type} [core.iter.traits.iterator.Iterator I] :
    core.iter.traits.iterator.Iterator (core.iter.adapters.step_by.StepBy I) where
  Item := core.iter.traits.iterator.Iterator.Item I
  next s lent := do
    let n := if s.firstTake then 0 else s.stepMinusOne.val.toNat
    let s := { s with firstTake := false }
    let (x, it) ← Commonware.Std.Iter.nthBy s.skip s.iter
      (lent.map fun l i => l { s with iter := i }) n
    pure (x, { s with iter := it })
  size_hint s := do
    let (lo, hi) ← core.iter.traits.iterator.Iterator.size_hint s.iter
    let step := s.stepMinusOne.val.toNat + 1
    let f := fun (n : Usize) => Commonware.Std.Iter.usz
      (Commonware.Std.Iter.stepCount s.firstTake step n.val.toNat)
    pure (f lo, hi.map f)

/-! ## `Sum` -/

/-- The impls of `core::iter::Sum<A>` (core/src/iter/traits/accum.rs) that are a fold of the items:
the value of the empty sum and the addition of one item. A Lean class that Lean's search picks: a
call of `Iterator::sum` at an impl of `Sum` without an instance here does not elaborate, so
generated code that makes one does not build. -/
class Commonware.Std.SumFold (S : Type) (A : outParam Type) where
  zero : S
  add : S → A → M S

/-- `Sum for usize` (core/src/iter/traits/accum.rs, `integer_sum_product!`): `iter.fold(0, |a, b|
a + b)`, whose addition inherits the overflow check of the caller, which is on (DESIGN.md): an
overflow panics. -/
instance Commonware.Std.instSumFoldUsize : Commonware.Std.SumFold Usize Usize :=
  ⟨⟨0⟩, Usize.add⟩

/-- `Sum for u8`, `u16`, `u32` and `u64`: the same fold from 0 with the overflow check. -/
instance Commonware.Std.instSumFoldU8 : Commonware.Std.SumFold U8 U8 := ⟨0, U8.add⟩
instance Commonware.Std.instSumFoldU16 : Commonware.Std.SumFold U16 U16 := ⟨0, U16.add⟩
instance Commonware.Std.instSumFoldU32 : Commonware.Std.SumFold U32 U32 := ⟨0, U32.add⟩
instance Commonware.Std.instSumFoldU64 : Commonware.Std.SumFold U64 U64 := ⟨0, U64.add⟩

namespace Commonware.Std.Iter

open core.iter.traits.iterator

/-- One step of `iter.fold(zero, add)`: the next item added. `fold` owns the iterator: a panic of
`next` drops it as `next` left it, a panic of the addition drops it while it unwinds, and at
`None` it drops before `fold` returns. -/
def sumStep {I S A : Type} [Iterator I] [core.marker.Destruct I] [SumFold S A]
    [TypeEq (Iterator.Item I) A] (st : S × I) : M ((S × I) ⊕ S) := do
  let (x, it) ← Iterator.next st.2 (lent := [core.mem.drop_glue])
  match x with
  | none => do
    core.mem.drop_glue it
    pure (.inr st.1)
  | some a =>
    pure (.inl (← M.unwinding [core.mem.drop_glue it] (SumFold.add st.1 (TypeEq.cast a)), it))

end Commonware.Std.Iter

/-- `Iterator::sum` (core/src/iter/traits/iterator.rs): `Sum::sum(self)`, for an impl of `Sum`
that is a fold. -/
def core.iter.traits.iterator.Iterator.sum {Self S A : Type}
    [core.iter.traits.iterator.Iterator Self] [core.marker.Destruct Self]
    [Commonware.Std.SumFold S A] [Commonware.Std.TypeEq (core.iter.traits.iterator.Iterator.Item Self) A]
    (self : Self) : M S :=
  rustLoop Commonware.Std.Iter.sumStep (Commonware.Std.SumFold.zero (S := S) (A := A), self)
