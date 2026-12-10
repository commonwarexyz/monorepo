import Commonware.Std.Arc
import Commonware.Std.Collections
import Commonware.Core.Unwind

/-!
# `Clone` of `Vec` and `Range`, and `Arc<[T]>` from a `Vec`

```text
 Rust                                        Lean
 v.clone()   (alloc vec/mod.rs, slice.rs     each element cloned in order. When a clone panics,
              to_vec)                        the clones made so far drop in order while the
                                             panic unwinds
 r.clone()   (derive(Clone) of Range)        start, then end. When the end's clone panics, the
                                             clone of the start drops while it unwinds
 Arc::<[T]>::from(v)   (alloc rcs/arc.rs)    counted: a new count cell holding 1 around the
                                             elements. Erased (a content whose drop is quiet):
                                             the elements themselves (core.convert.instFromSelf)
 Arc::<[T]>::from(s)   (alloc rcs/arc.rs,        counted: each element cloned in order, then a new
 Rc::<[T]>::from(s)     rcs/rc.rs, s: &[T])  count cell holding 1 around the clones. When a clone
                                             panics, the clones made so far drop in order while
                                             the panic unwinds, and no count cell is made
```

`Vec::clone` at a `T: Copy` copies the elements without calling `Clone::clone` (the
specialization of `ConvertVec`). The model calls it: the two agree for every type that keeps the
rule of `Copy` that its clone is a copy. Every allocation succeeds (TRUST.md, Allocation).
-/

namespace Commonware.Std.VecClone

/-- The clones of `rest` after those already `made`, in order (`<[T]>::to_vec`). A panic of a
clone drops the clones made so far, first to last, each its own stack entry (the vector's drop
glue, after `DropGuard` set its length), and goes on. -/
def cloneAll {T : Type} [core.clone.Clone T] [core.marker.Destruct T] :
    List T → List T → M (List T)
  | made, [] => pure made
  | made, x :: rest => do
    let y ← M.unwinding [M.dropParts (made.map core.mem.drop_glue)] (core.clone.Clone.clone x)
    cloneAll (made ++ [y]) rest

end Commonware.Std.VecClone

/-- `Clone for Vec<T, A>`: `<[T]>::to_vec_in(&**self, alloc)`, a new vector of the clones of
the elements in order. -/
instance alloc.vec.instCloneVec {T A : Type} [core.clone.Clone T] [core.marker.Destruct T] :
    core.clone.Clone (alloc.vec.Vec T A) where
  clone v := do pure (← Commonware.Std.VecClone.cloneAll [] v.toList).toArray

theorem alloc.vec.Vec.clone_eq {T A : Type} [core.clone.Clone T] [core.marker.Destruct T]
    (v : alloc.vec.Vec T A) :
    core.clone.Clone.clone v =
      (do pure (← Commonware.Std.VecClone.cloneAll [] v.toList).toArray) := rfl

/-- `Clone for RangeInclusive<Idx>` (core/src/ops/range.rs 359-373, derived): the clone of the
start, then of the end, then the exhausted flag. When the end's clone panics, the clone of the start
drops while the panic unwinds. -/
instance core.ops.range.instCloneRangeInclusive {Idx : Type} [core.clone.Clone Idx]
    [core.marker.Destruct Idx] : core.clone.Clone (core.ops.range.RangeInclusive Idx) where
  clone r := do
    let s ← core.clone.Clone.clone r.start
    let e ← M.unwinding [core.mem.drop_glue s] (core.clone.Clone.clone r.end)
    pure ⟨s, e, r.exhausted⟩

/-- `Clone for Range<Idx>` (derived): the clone of the start, then of the end. -/
instance core.ops.range.instCloneRange {Idx : Type} [core.clone.Clone Idx]
    [core.marker.Destruct Idx] : core.clone.Clone (core.ops.range.Range Idx) where
  clone r := do
    let s ← core.clone.Clone.clone r.start
    let e ← M.unwinding [core.mem.drop_glue s] (core.clone.Clone.clone r.end)
    pure ⟨s, e⟩

/-- `From<Vec<T, A>> for Arc<[T], A>`: "Allocates a reference-counted slice and moves `v`'s items
into it." A counted `Arc` with a new count cell that holds 1. -/
instance Commonware.Std.instFromArcSliceVec {T A : Type} :
    core.convert.From (Commonware.Std.Arc (Array T)) (alloc.vec.Vec T A) :=
  ⟨fun v => Commonware.Std.Arc.new v⟩

theorem Commonware.Std.Arc.from_vec_eq {T A : Type} (v : alloc.vec.Vec T A) :
    (core.convert.From.from v : M (Commonware.Std.Arc (Array T))) = Commonware.Std.Arc.new v :=
  rfl

/--
`From<&[T]> for Arc<[T]>` and `From<&[T]> for Rc<[T]>` at `T: Clone` (alloc rcs/arc.rs and
rcs/rc.rs: `from_slice` of `ArcFromSlice` and `RcFromSlice`, through `from_iter_exact`):
"Allocates a reference-counted slice and fills it by cloning `v`'s items." A counted `Arc` or
`Rc` (Std/Arc.lean) around the clones of the elements, made in order. When a clone panics, the
clones made so far drop in order while the panic unwinds (the `Guard` of `from_iter_exact`
drops the written elements first to last), and no count cell is made. The allocation succeeds
(TRUST.md, Allocation), and its place among the clones is not observable.

At `T: TrivialClone` std copies the elements without calling `Clone::clone`: the model calls
it, and the two agree for every type that keeps the rule that a trivial clone is a copy. Its
head is that of `instFromArcSliceVec`, of lower priority: a use names it (the table NAMED of
the extractor, overlap.rs).
-/
instance (priority := low) Commonware.Std.instFromArcSliceClone {T : Type} [core.clone.Clone T]
    [core.marker.Destruct T] : core.convert.From (Commonware.Std.Arc (Array T)) (Array T) :=
  ⟨fun s => do Commonware.Std.Arc.new (← Commonware.Std.VecClone.cloneAll [] s.toList).toArray⟩

theorem Commonware.Std.Arc.from_slice_clone_eq {T : Type} [core.clone.Clone T]
    [core.marker.Destruct T] (s : Array T) :
    @core.convert.From.from (Commonware.Std.Arc (Array T)) (Array T)
        Commonware.Std.instFromArcSliceClone s =
      (do Commonware.Std.Arc.new (← Commonware.Std.VecClone.cloneAll [] s.toList).toArray) :=
  rfl

/-! ## `vec![elem; n]` -/

namespace Commonware.Std.VecFromElem

/-- The clones of `elem` that `extend_with` writes before the last element (alloc
vec/spec_extend_with.rs 25-46), `k` more after those already `made`, in order. A panic of a clone
drops `elem`, the argument the loop still owns, then the clones made so far, first to last
(`SetLenOnDrop` keeps their count, and the vector's drop glue drops them). -/
def cloneN {T : Type} [core.clone.Clone T] [core.marker.Destruct T] (elem : T) :
    Nat → List T → M (List T)
  | 0, made => pure made
  | k + 1, made => do
    let y ← M.unwinding [core.mem.drop_glue elem, M.dropParts (made.map core.mem.drop_glue)]
      (core.clone.Clone.clone elem)
    cloneN elem k (made ++ [y])

end Commonware.Std.VecFromElem

/-- `vec![elem; n]`, `alloc::vec::from_elem_global` (alloc vec/mod.rs 3963-3965,
vec/spec_from_elem.rs 12-17, vec/spec_extend_with.rs 13-58): a vector with capacity for `n`
elements, then `n - 1` clones of `elem` in order and `elem` itself last. For `n = 0` it drops
`elem` and returns the empty vector.

The capacity panics as `Vec::with_capacity` does, past `isize::MAX` bytes, and that panic drops
`elem`. A panic of a clone drops `elem`, then the clones made so far (`cloneN`).

std specializes the call for some element types: a zero integer, `bool`, `char`, `None` of a
`NonZero` and the like allocate zeroed memory, and `u8`, `i8` and `()` write without a clone
(spec_from_elem.rs 20-77). Each of them has a `Clone` that copies, never panics and has no effect,
so the vector is the same. -/
def alloc.vec.from_elem_global {T : Type} [core.clone.Clone T] [core.marker.Destruct T]
    [Commonware.Std.MemSize T] (elem : T) (n : Usize) : M (alloc.vec.Vec T alloc.alloc.Global) :=
  do
  let _ ← M.unwinding [core.mem.drop_glue elem] (alloc.vec.Vec_Global.with_capacity (T := T) n)
  match n.val.toNat with
  | 0 => do core.mem.drop_glue elem; pure #[]
  | k + 1 => do
    let made ← Commonware.Std.VecFromElem.cloneN elem k []
    pure (made ++ [elem]).toArray
