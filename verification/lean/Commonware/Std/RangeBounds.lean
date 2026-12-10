import Commonware.Std.CoreOps

/-!
# `RangeBounds` of `Range`, `RangeTo` and `RangeFrom`

Rust (library/core/src/ops/range.rs:1085-1130), each a pair of constant answers:

```text
 impl          start_bound            end_bound
 RangeFrom     Included(&self.start)  Unbounded
 RangeTo       Unbounded              Excluded(&self.end)
 Range         Included(&self.start)  Excluded(&self.end)
```

A shared reference is its referent in Lean, so `Bound<&T>` is `Bound T`. The impls for
`Range<&T>` and the others over `&T` give the same answers and have the same Lean heads.
-/

/-- `RangeBounds for Range`: `start..end` includes its start and excludes its end. -/
instance core.ops.range.instRangeBoundsRange {T : Type} : core.ops.range.RangeBounds (core.ops.range.Range T) T where
  start_bound r := pure (.Included r.start)
  end_bound r := pure (.Excluded r.end)

/-- `RangeBounds for RangeTo`: `..end` has no start and excludes its end. -/
instance core.ops.range.instRangeBoundsRangeTo {T : Type} : core.ops.range.RangeBounds (core.ops.range.RangeTo T) T where
  start_bound _ := pure .Unbounded
  end_bound r := pure (.Excluded r.end)

/-- `RangeBounds for RangeFrom`: `start..` includes its start and has no end. -/
instance core.ops.range.instRangeBoundsRangeFrom {T : Type} : core.ops.range.RangeBounds (core.ops.range.RangeFrom T) T where
  start_bound r := pure (.Included r.start)
  end_bound _ := pure .Unbounded

namespace core.ops.range

theorem Range.start_bound_eq {T : Type} (r : Range T) :
    RangeBounds.start_bound (T := T) r = pure (.Included r.start) := rfl

theorem Range.end_bound_eq {T : Type} (r : Range T) :
    RangeBounds.end_bound (T := T) r = pure (.Excluded r.end) := rfl

theorem RangeTo.start_bound_eq {T : Type} (r : RangeTo T) :
    RangeBounds.start_bound (T := T) r = pure .Unbounded := rfl

theorem RangeTo.end_bound_eq {T : Type} (r : RangeTo T) :
    RangeBounds.end_bound (T := T) r = pure (.Excluded r.end) := rfl

theorem RangeFrom.start_bound_eq {T : Type} (r : RangeFrom T) :
    RangeBounds.start_bound (T := T) r = pure (.Included r.start) := rfl

theorem RangeFrom.end_bound_eq {T : Type} (r : RangeFrom T) :
    RangeBounds.end_bound (T := T) r = pure .Unbounded := rfl

end core.ops.range
