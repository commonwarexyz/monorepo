import Commonware.Std.ExactSize
import Commonware.Std.HashTableOps
import Commonware.Std.Arc
import Commonware.Std.IterMore
import Commonware.Std.VecClone

/-!
# Kernel tests: models of std impls that generated code binds by name

Each model stands for an impl of std that generated code reaches (Std/CoreInst.lean, Std/Arc.lean,
Std/ExactSize.lean, Std/HashTableOps.lean). Each case runs the model in the kernel, and the
panicking cases tell a model with another order of effects or without the drop on the unwind path
from the model.

```text
 model                              case                                 outcome
 Default for (U, T)                 (u64, u64)                           ok (0, 0)
                                    the second default panics, the       crash: the first drops
                                      first one's drop aborts
                                    the first default panics, the        panic: the second never
                                      second one aborts                    runs
 Default for the counted Weak<T>    Weak::new()                          ok, upgrade answers none
 ExactSizeIterator::len (provided)  0..5, 7..3, 0..usize::MAX            ok 5, 0, usize::MAX
                                    a hint (3, Some(4)), (3, None),      panic (assert_eq!)
                                      the trait's default hint (0, None)
 ExactSizeIterator for slice::Iter  three items left                     ok 3
 HashTable::with_capacity           u64 items, capacity 4, at the        8 buckets, growth 7
                                      target the model leaves open
                                    u8 items, capacity 1, SSE2 / NEON    16 / 8 buckets
```
-/

namespace Commonware.Std.StdImplTests

open Commonware Commonware.Runtime

/-- The result of `m` on `w` is its run with no fuel when that run ends. -/
theorem result_of {α : Type} {m : M α} {w : World} {o : Outcome α} (h : m.run 0 w = o)
    (hnd : o ≠ .div) : m.result w = o :=
  (M.result_eq_run m w 0 (h ▸ hnd)).trans h

/-- The same with the fuel `n`, for a loop of fewer than `n` turns. -/
theorem result_at {α : Type} {m : M α} {w : World} {o : Outcome α} (n : Nat) (h : m.run n w = o)
    (hnd : o ≠ .div) : m.result w = o :=
  (M.result_eq_run m w n (h ▸ hnd)).trans h

/-! ## `Default for (U, T)` -/

/-- A value whose default is plain and whose drop aborts the process. -/
structure AbortDrop where
  id : Nat

instance : core.default.Default AbortDrop := ⟨pure ⟨1⟩⟩
instance : core.marker.Destruct AbortDrop := ⟨fun _ => M.abort⟩

/-- A value whose default panics. -/
structure PanicDefault where
  id : Nat

instance : core.default.Default PanicDefault := ⟨M.panic⟩
instance : core.marker.Destruct PanicDefault := ⟨fun _ => pure ()⟩

/-- A value whose default aborts the process. -/
structure AbortDefault where
  id : Nat

instance : core.default.Default AbortDefault := ⟨M.abort⟩
instance : core.marker.Destruct AbortDefault := ⟨fun _ => pure ()⟩

/-- `<(u64, u64)>::default()` is `(0, 0)`. -/
theorem default_pair_u64 (w : World) :
    (core.default.Default.default (Self := U64 × U64)).result w = .ok (0, 0) w :=
  result_of rfl (by intro h; cases h)

/-- `<(A, P)>::default()` where `P::default()` panics: the first element drops while the panic
unwinds, and its drop aborts. -/
theorem default_pair_drops_first_when_second_panics (w : World) :
    (core.default.Default.default (Self := AbortDrop × PanicDefault)).result w = .crash w :=
  result_of rfl (by intro h; cases h)

/-- `<(P, X)>::default()` where `P::default()` panics: the second default never runs. -/
theorem default_pair_first_panic_stops (w : World) :
    (core.default.Default.default (Self := PanicDefault × AbortDefault)).result w = .panic :=
  result_of rfl (by intro h; cases h)

/-! ## `Default for Weak<T>` of the counted `Arc` -/

/-- `Weak::<T>::default()` holds no allocation, and its upgrade answers none. -/
theorem default_weak_upgrades_to_none (w : World) :
    (do
      let x ← core.default.Default.default (Self := Arc.Weak U64)
      Arc.Weak.upgrade x).result w = .ok none w :=
  result_of rfl (by intro h; cases h)

/-! ## `ExactSizeIterator::len` -/

/-- An iterator with no items and the size hint it is given. -/
structure Hint where
  lo : Nat
  hi : Option Nat

instance : core.iter.traits.iterator.Iterator Hint where
  Item := U8
  next h _ := pure (none, h)
  size_hint h := pure (Iter.usz h.lo, h.hi.map Iter.usz)

/-- An iterator with no items and the trait's default size hint, `(0, None)`. -/
structure NoHint where
  id : Nat

instance : core.iter.traits.iterator.Iterator NoHint where
  Item := U8
  next h _ := pure (none, h)

/-- The range `a..b` of `usize`. -/
def range (a b : Nat) : core.ops.range.Range Usize := ⟨Iter.usz a, Iter.usz b⟩

/-- `(0..5).len()` is 5. -/
theorem len_range (w : World) : (Iter.lenOfHint (range 0 5)).result w = .ok (Iter.usz 5) w :=
  result_of rfl (by intro h; cases h)

/-- `(7..3).len()` is 0: the range is empty. -/
theorem len_range_empty (w : World) : (Iter.lenOfHint (range 7 3)).result w = .ok (Iter.usz 0) w :=
  result_of rfl (by intro h; cases h)

/-- `(0..usize::MAX).len()` is `usize::MAX`. -/
theorem len_range_max (w : World) :
    (Iter.lenOfHint (range 0 (2 ^ 64 - 1))).result w = .ok (Iter.usz (2 ^ 64 - 1)) w :=
  result_of rfl (by intro h; cases h)

/-- A hint `(3, Some(3))` gives 3. -/
theorem len_exact_hint (w : World) : (Iter.lenOfHint (Hint.mk 3 (some 3))).result w =
    .ok (Iter.usz 3) w :=
  result_of rfl (by intro h; cases h)

set_option maxRecDepth 20000 in
/-- A hint `(3, Some(4))` fails the `assert_eq!`. The hook formats both numbers. -/
theorem len_loose_hint_panics (w : World) :
    (Iter.lenOfHint (Hint.mk 3 (some 4))).result w = .panic :=
  result_of rfl (by intro h; cases h)

/-- A hint `(3, None)` fails the `assert_eq!`. -/
theorem len_open_hint_panics (w : World) :
    (Iter.lenOfHint (Hint.mk 3 none)).result w = .panic :=
  result_of rfl (by intro h; cases h)

/-- The trait's default hint `(0, None)` fails the `assert_eq!`. -/
theorem len_default_hint_panics (w : World) :
    (Iter.lenOfHint (NoHint.mk 0)).result w = .panic :=
  result_of rfl (by intro h; cases h)

/-- `[1, 2, 3].iter().len()` is 3, through the impl for `slice::Iter`. -/
theorem len_slice_iter (w : World) :
    (core.iter.traits.exact_size.ExactSizeIterator.len
      (Self := core.slice.iter.Iter U8) ⟨[1, 2, 3]⟩).result w = .ok (Iter.usz 3) w :=
  result_of rfl (by intro h; cases h)

/-! ## `HashTable::with_capacity` at the target the model leaves open -/

/-- A table of `u64` items for 4 has 8 buckets and room for 7 on every target: the run does not
need the uninterpreted target. -/
theorem with_capacity_u64_any_target :
    (letI : MemSize U64 := ⟨8⟩
     hashbrown.table.HashTable_Global.with_capacity (T := U64) (Iter.usz 4)) =
      pure ⟨Array.replicate 8 .empty, Iter.usz 7⟩ := rfl

/-- A table of `u8` items for 1 has 16 buckets with SSE2 groups and 8 with NEON groups: the model
keeps the target where hashbrown's choice depends on it. -/
theorem with_capacity_u8_by_target :
    (letI : MemSize U8 := ⟨1⟩
     HashTable.withCapacity (T := U8) (A := hashbrown.alloc.inner.Global) .sse2 1) =
      pure ⟨Array.replicate 16 .empty, Iter.usz 14⟩ ∧
    (letI : MemSize U8 := ⟨1⟩
     HashTable.withCapacity (T := U8) (A := hashbrown.alloc.inner.Global) .neon 1) =
      pure ⟨Array.replicate 8 .empty, Iter.usz 7⟩ := ⟨rfl, rfl⟩

/-! ## `TryFrom<usize> for u16`, clones of adapters, `from_ref`, `Option::get_or_insert` -/

/-- `u16::try_from(65535usize)` is the value, `u16::try_from(65536usize)` the error. -/
theorem try_from_u16 (w : World) :
    (core.convert.TryFrom.try_from (Self := U16) (Iter.usz 65535)).result w = .ok (.Ok 65535) w ∧
    (core.convert.TryFrom.try_from (Self := U16) (Iter.usz 65536)).result w =
      .ok (.Err ⟨.PosOverflow⟩) w :=
  ⟨result_of rfl (by intro h; cases h), result_of rfl (by intro h; cases h)⟩

/-- A value whose clone panics. -/
structure PanicClone where
  id : Nat

instance : core.clone.Clone PanicClone := ⟨fun _ => M.panic⟩
instance : core.marker.Destruct PanicClone := ⟨fun _ => pure ()⟩

/-- A value whose clone is plain and whose drop aborts the process. -/
structure AbortClone where
  id : Nat

instance : core.clone.Clone AbortClone := ⟨fun x => pure x⟩
instance : core.marker.Destruct AbortClone := ⟨fun _ => M.abort⟩

/-- The clone of a `Map` whose closure's clone panics drops the clone of the iterator. -/
theorem clone_map_drops_iter_when_f_panics (w : World) :
    (core.clone.Clone.clone (core.iter.adapters.map.Map.mk (AbortClone.mk 1) (PanicClone.mk 2))).result
      w = .crash w :=
  result_of rfl (by intro h; cases h)

/-- A value whose clone panics or whose drop aborts, as its flags say. -/
structure Noisy where
  id : Nat
  panicsOnClone : Bool
  abortsOnDrop : Bool

instance : core.clone.Clone Noisy := ⟨fun x => if x.panicsOnClone then M.panic else pure x⟩
instance : core.marker.Destruct Noisy := ⟨fun x => if x.abortsOnDrop then M.abort else pure ()⟩

/-- The clone of `a..=b` whose end's clone panics drops the clone of the start. -/
theorem clone_range_inclusive_drops_start (w : World) :
    (core.clone.Clone.clone (core.ops.range.RangeInclusive.mk (Noisy.mk 1 false true)
      (Noisy.mk 2 true false) false)).result w = .crash w :=
  result_of rfl (by intro h; cases h)

/-- The clone of a `Once` clones the element not yet yielded. -/
theorem clone_once (w : World) :
    ((core.clone.Clone.clone (core.iter.sources.once.Once.mk (some (AbortClone.mk 7)))) >>=
      fun o => pure (o.item.map (·.id))).result w = .ok (some 7) w :=
  result_of rfl (by intro h; cases h)

/-- `Option::get_or_insert` on `Some` drops the argument before it returns. -/
theorem get_or_insert_some_drops_value (w : World) :
    (core.option.Option.get_or_insert (some (AbortClone.mk 1)) (AbortClone.mk 2)).result w =
      .crash w :=
  result_of rfl (by intro h; cases h)

/-- `Option::get_or_insert` on `None` gives the argument and drops nothing. -/
theorem get_or_insert_none (w : World) :
    ((core.option.Option.get_or_insert (none : Option AbortClone) (AbortClone.mk 2)) >>=
      fun p => pure p.1.id).result w = .ok 2 w :=
  result_of rfl (by intro h; cases h)

/-! ## `StepBy` and `Sum` -/

/-- The items of an iterator, in order, with fuel. -/
def drain {I : Type} [core.iter.traits.iterator.Iterator I] :
    Nat → I → M (List (core.iter.traits.iterator.Iterator.Item I))
  | 0, _ => M.div
  | n + 1, it => do
    let (x, it) ← core.iter.traits.iterator.Iterator.next it
    match x with
    | none => pure []
    | some a => do pure (a :: (← drain n it))

/-- `(0..10).step_by(3)` yields 0, 3, 6, 9, as Rust does. -/
theorem step_by_range (w : World) :
    (do
      let s ← core.iter.traits.iterator.Iterator.step_by (range 0 10) (Iter.usz 3)
      drain 10 s).result w = .ok [Iter.usz 0, Iter.usz 3, Iter.usz 6, Iter.usz 9] w :=
  result_of rfl (by intro h; cases h)

/-- The size hint of `(0..10).step_by(3)` is exact, 4, and 3 after one item. -/
theorem step_by_hint (w : World) :
    (do
      let s ← core.iter.traits.iterator.Iterator.step_by (range 0 10) (Iter.usz 3)
      let h0 ← core.iter.traits.iterator.Iterator.size_hint s
      let (_, s) ← core.iter.traits.iterator.Iterator.next s
      let h1 ← core.iter.traits.iterator.Iterator.size_hint s
      pure (h0, h1)).result w =
      .ok ((Iter.usz 4, some (Iter.usz 4)), (Iter.usz 3, some (Iter.usz 3))) w :=
  result_of rfl (by intro h; cases h)

/-- An iterator with no items whose drop aborts the process. -/
structure AbortIter where
  id : Nat

instance : core.iter.traits.iterator.Iterator AbortIter where
  Item := U8
  next h _ := pure (none, h)

instance : core.marker.Destruct AbortIter := ⟨fun _ => M.abort⟩

/-- `step_by(0)` panics, and drops the iterator while it unwinds. -/
theorem step_by_zero_drops (w : World) :
    (core.iter.traits.iterator.Iterator.step_by (AbortIter.mk 1) (Iter.usz 0)).result w =
      .crash w :=
  result_of rfl (by intro h; cases h)

/-- `(1..5).sum::<usize>()` is 10. -/
theorem sum_range (w : World) :
    (core.iter.traits.iterator.Iterator.sum (S := Usize) (range 1 5)).result w =
      .ok (Iter.usz 10) w :=
  result_at 8 rfl (by intro h; cases h)

/-- A sum past `usize::MAX` panics (the overflow check is on). -/
theorem sum_overflow_panics (w : World) :
    (core.iter.traits.iterator.Iterator.sum (S := Usize)
      (ArrayIter.mk [Iter.usz (2 ^ 64 - 1), Iter.usz 1])).result w = .panic :=
  result_at 8 rfl (by intro h; cases h)

end Commonware.Std.StdImplTests
