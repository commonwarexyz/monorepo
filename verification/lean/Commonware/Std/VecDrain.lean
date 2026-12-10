import Commonware.Std.Collections
import Commonware.Std.Lends
import Commonware.Core.Unwind

/-!
# `Vec::drain` and `vec::Drain`

`Vec::drain`: "Removes the subslice indicated by the given range from the vector, returning a
double-ended iterator over the removed subslice. If the iterator is dropped before being fully
consumed, it drops the remaining removed elements. The returned iterator keeps a mutable borrow
on the vector." (alloc vec/mod.rs `drain`, vec/drain.rs).

```text
 Rust                          Lean
 v.drain(r)                    start_bound r, end_bound r, the check of slice::range, the drop
                               of r, then the Drain of v[..a], v[a..b], v[b..]. A panic of a
                               bound or of the check drops r while it unwinds
 d.next() / d.next_back()      the first / last removed element not yet yielded
 the vector d leaves (Lends)   v[..a] ++ v[b..]
 drop(d)                       the removed elements not yet yielded, first to last, each its
                               own stack entry (drop_in_place of the slice), then the tail
                               moves back
```

The tail moves back in the drop of the Drain (drain.rs, `DropGuard`), also while a panic of an
element's drop unwinds. Nothing reaches the vector while the Drain lives, so the vector that
`Lends.lends` gives back is the one Rust holds once the Drain is dropped. A Drain that does not
end in its drop leaves the vector shorter in Rust. `mem::forget(d)` is the opaque
`core.mem.forget'lend`, which has no model, so the vector comes back from a value no proof can
read. The extractor refuses every other way to keep a Drain from its drop (borrows.rs).
-/

/-- `vec::Drain<'a, T, A>`: the vector cut at the drained range. `kept` holds the elements
before it, `rest` the removed elements not yet yielded, `tail` the elements after it. -/
structure alloc.vec.drain.Drain (T : Type) (A : Type) where
  kept : List T
  rest : List T
  tail : List T

namespace Commonware.Std.VecDrain

/-- The end of the range that the end bound gives in a slice of length `len`, or `none` where
`try_into_slice_range` (core/src/slice/index.rs) fails: an end past the length. -/
def sliceStop (len : Nat) : core.ops.range.Bound Usize → Option Nat
  | .Included e => if len ≤ e.val.toNat then none else some (e.val.toNat + 1)
  | .Excluded e => if len < e.val.toNat then none else some e.val.toNat
  | .Unbounded => some len

/-- The start of the range that the start bound gives before the end `stop`, or `none` where
`try_into_slice_range` fails: a start past the end. -/
def sliceStart (stop : Nat) : core.ops.range.Bound Usize → Option Nat
  | .Excluded s => if stop ≤ s.val.toNat then none else some (s.val.toNat + 1)
  | .Included s => if stop < s.val.toNat then none else some s.val.toNat
  | .Unbounded => some 0

/-- `core::slice::index::try_into_slice_range`: the range `start..end` that two bounds give in a
slice of length `len`, or `none` where `slice::range` panics. The end is resolved first. -/
def sliceRange (len : Nat) (lo hi : core.ops.range.Bound Usize) : Option (Nat × Nat) := do
  let stop ← sliceStop len hi
  let start ← sliceStart stop lo
  pure (start, stop)

theorem sliceStop_le {len stop : Nat} {hi : core.ops.range.Bound Usize}
    (h : sliceStop len hi = some stop) : stop ≤ len := by
  cases hi with
  | Included e => simp only [sliceStop] at h; split at h <;> simp at h <;> omega
  | Excluded e => simp only [sliceStop] at h; split at h <;> simp at h <;> omega
  | Unbounded => simp [sliceStop] at h; omega

theorem sliceStart_le {stop a : Nat} {lo : core.ops.range.Bound Usize}
    (h : sliceStart stop lo = some a) : a ≤ stop := by
  cases lo with
  | Included s => simp only [sliceStart] at h; split at h <;> simp at h <;> omega
  | Excluded s => simp only [sliceStart] at h; split at h <;> simp at h <;> omega
  | Unbounded => simp [sliceStart] at h; omega

/-- A range that `sliceRange` accepts lies inside the slice. -/
theorem sliceRange_le {len a b : Nat} {lo hi : core.ops.range.Bound Usize}
    (h : sliceRange len lo hi = some (a, b)) : a ≤ b ∧ b ≤ len := by
  unfold sliceRange at h
  cases hs : sliceStop len hi with
  | none => simp [hs] at h
  | some stop =>
    cases ht : sliceStart stop lo with
    | none => simp [hs, ht] at h
    | some start =>
      simp [hs, ht] at h
      obtain ⟨rfl, rfl⟩ := h
      exact ⟨sliceStart_le ht, sliceStop_le hs⟩

end Commonware.Std.VecDrain

namespace Commonware.Std.VecDrain

/-- `slice::range(range, ..len)` (core/src/slice/index.rs 896-902) before its drop of `range`:
the start bound, then the end bound, then the check of `try_into_slice_range`, which panics
where `sliceRange` is `none`. -/
def bounds {R : Type} [core.ops.range.RangeBounds R Usize] (len : Nat) (range : R) :
    M (Nat × Nat) := do
  let lo ← core.ops.range.RangeBounds.start_bound range
  let hi ← core.ops.range.RangeBounds.end_bound range
  match sliceRange len lo hi with
  | some ab => pure ab
  | none => M.panic

end Commonware.Std.VecDrain

/-- `Vec::drain`: "Panics if the range has `start_bound > end_bound`, or, if the range is
bounded on either end and past the length of the vector." `slice::range` takes the range by
value: it reads the bounds and checks them (`VecDrain.bounds`), then drops the range at its
end. A panic of either bound or of the check drops the range while it unwinds. -/
def alloc.vec.Vec.drain {T : Type} {A : Type} {R : Type} [core.ops.range.RangeBounds R Usize]
    [core.marker.Destruct R] (self : alloc.vec.Vec T A) (range : R) :
    M (alloc.vec.drain.Drain T A) := do
  let (a, b) ← M.unwinding [core.mem.drop_glue range]
    (Commonware.Std.VecDrain.bounds self.size range)
  core.mem.drop_glue range
  pure ⟨self.toList.take a, (self.toList.take b).drop a, self.toList.drop b⟩

theorem alloc.vec.Vec.drain_eq {T A R : Type} [core.ops.range.RangeBounds R Usize]
    [core.marker.Destruct R] (self : alloc.vec.Vec T A) (range : R) :
    alloc.vec.Vec.drain self range = (do
      let (a, b) ← M.unwinding [core.mem.drop_glue range]
        (Commonware.Std.VecDrain.bounds self.size range)
      core.mem.drop_glue range
      pure ⟨self.toList.take a, (self.toList.take b).drop a, self.toList.drop b⟩) := rfl

/-- "If the iterator is dropped before being fully consumed, it drops the remaining removed
elements": first to last, each its own stack entry, so a panic of one does not stop the later
ones (`ptr::drop_in_place` of the slice, drain.rs `impl Drop`). -/
def alloc.vec.drain.Drain.drop {T A : Type} [core.marker.Destruct T]
    (d : alloc.vec.drain.Drain T A) : M Unit :=
  M.dropParts (d.rest.map core.mem.drop_glue)

instance _root_.instDestructVecDrain {T A : Type} [core.marker.Destruct T] :
    core.marker.Destruct (alloc.vec.drain.Drain T A) :=
  ⟨alloc.vec.drain.Drain.drop⟩

/-- The vector a Drain leaves: the elements before and after the drained range. -/
instance _root_.instLendsVecDrain {T A : Type} :
    Commonware.Std.Lends (alloc.vec.drain.Drain T A) (alloc.vec.Vec T A) where
  lends d := pure (d.kept ++ d.tail).toArray

theorem alloc.vec.drain.Drain.lends_eq {T A : Type} (d : alloc.vec.drain.Drain T A) :
    Commonware.Std.Lends.lends d = pure ((d.kept ++ d.tail).toArray : alloc.vec.Vec T A) := rfl

/-- `Drain::next`: the first removed element not yet yielded, moved out. -/
instance _root_.instIteratorVecDrain {T A : Type} :
    core.iter.traits.iterator.Iterator (alloc.vec.drain.Drain T A) where
  Item := T
  next d _ := pure (d.rest.head?, { d with rest := d.rest.tail })
  size_hint d := Commonware.Std.Iter.exactHint d.rest.length

/-- `Drain::next_back`: the last removed element not yet yielded, moved out. -/
instance _root_.instDoubleEndedIteratorVecDrain {T A : Type} :
    core.iter.traits.double_ended.DoubleEndedIterator (alloc.vec.drain.Drain T A) where
  next_back d _ := pure (d.rest.getLast?, { d with rest := d.rest.dropLast })
