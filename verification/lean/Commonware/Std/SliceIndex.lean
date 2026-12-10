import Commonware.Std.WriteBack

/-!
# `SliceIndex`, `<[T]>::get` and `<[T]>::get_mut`

`core::slice::SliceIndex<T>`: "A helper trait used for indexing operations." The class keeps
the associated type and the two checked accessors of the trait. In std, `<[T]>::get(index)`
is `index.get(self)` and `<[T]>::get_mut(index)` is `index.get_mut(self)`. The instances
cover the index types the extracted code uses on slices. `get_mut` returns the referent and
a write-back (DESIGN.md 4.4).

```text
 index on a slice of length n   Some when          Output
 i : usize                      i < n              T
 a..b                           a <= b <= n        [T]
 ..b                            b <= n             [T]
 a..                            a <= n             [T]
 ..                             always             [T]
 ..=b                           b < n              [T]
```
-/

/-- `core::slice::SliceIndex<T>`: the referent type, and the checked shared and mutable
access. `get_mut` returns the write-back of the referent, and `None` with a write-back that
changes nothing. -/
class core.slice.index.SliceIndex (Self : Type) (T : Type) where
  Output : Type
  get : Self → T → M (Option Output)
  get_mut : Self → T → M (Option Output × (Output → M T))

namespace Commonware.Std.Slice

/-- A checked range access on a slice: the window `first..stop` when `ok`, else `None`. -/
def window {T : Type} (a : Array T) (ok : Bool) (first stop : Nat) : M (Option (Array T)) :=
  pure (if ok then some (a.extract first stop) else none)

/-- The mutable form of `window`: the window and a write-back that puts a window of the
same length back in place (`spliceBack`), or `None` and a write-back that changes nothing. -/
def windowMut {T : Type} (a : Array T) (ok : Bool) (first stop : Nat) :
    M (Option (Array T) × (Array T → M (Array T))) :=
  if ok then pure (some (a.extract first stop), Commonware.Std.spliceBack a first stop)
  else pure (none, fun _ => pure a)

theorem window_eq {T : Type} (a : Array T) (ok : Bool) (first stop : Nat) :
    window a ok first stop = pure (if ok then some (a.extract first stop) else none) := rfl

theorem windowMut_eq {T : Type} (a : Array T) (ok : Bool) (first stop : Nat) :
    windowMut a ok first stop
      = if ok then pure (some (a.extract first stop), Commonware.Std.spliceBack a first stop)
        else pure (none, fun _ => pure a) := rfl

/-- The mutable access to position `i`: the element and a write-back that replaces it, or
`None` past the end with a write-back that changes nothing. -/
def atMut {T : Type} (a : Array T) (i : Usize) : M (Option T × (T → M (Array T))) :=
  match a[i.val.toNat]? with
  | some x => pure (some x, fun v => pure (a.setIfInBounds i.val.toNat v))
  | none => pure (none, fun _ => pure a)

theorem atMut_eq {T : Type} (a : Array T) (i : Usize) :
    atMut a i
      = (match a[i.val.toNat]? with
        | some x => pure (some x, fun v => pure (a.setIfInBounds i.val.toNat v))
        | none => pure (none, fun _ => pure a)) := rfl

end Commonware.Std.Slice

/-- `impl SliceIndex<[T]> for usize`: "If given a position, returns a reference to the
element at that position or `None` if out of bounds." -/
instance instSliceIndexUsize {T : Type} : core.slice.index.SliceIndex Usize (Array T) where
  Output := T
  get i a := pure a[i.val.toNat]?
  get_mut i a := Commonware.Std.Slice.atMut a i

open Commonware.Std.Slice in
/-- `impl SliceIndex<[T]> for Range<usize>`: "If given a range, returns the subslice
corresponding to that range, or `None` if out of bounds." A reversed range is out of
bounds. -/
instance instSliceIndexRange {T : Type} :
    core.slice.index.SliceIndex (core.ops.range.Range Usize) (Array T) where
  Output := Array T
  get r a := window a (r.start.val ≤ r.end.val && r.end.val.toNat ≤ a.size)
    r.start.val.toNat r.end.val.toNat
  get_mut r a := windowMut a (r.start.val ≤ r.end.val && r.end.val.toNat ≤ a.size)
    r.start.val.toNat r.end.val.toNat

open Commonware.Std.Slice in
/-- `impl SliceIndex<[T]> for RangeTo<usize>`: `..end` is `0..end`. -/
instance instSliceIndexRangeTo {T : Type} :
    core.slice.index.SliceIndex (core.ops.range.RangeTo Usize) (Array T) where
  Output := Array T
  get r a := window a (r.end.val.toNat ≤ a.size) 0 r.end.val.toNat
  get_mut r a := windowMut a (r.end.val.toNat ≤ a.size) 0 r.end.val.toNat

open Commonware.Std.Slice in
/-- `impl SliceIndex<[T]> for RangeFrom<usize>`: `start..` is `start..len`. -/
instance instSliceIndexRangeFrom {T : Type} :
    core.slice.index.SliceIndex (core.ops.range.RangeFrom Usize) (Array T) where
  Output := Array T
  get r a := window a (r.start.val.toNat ≤ a.size) r.start.val.toNat a.size
  get_mut r a := windowMut a (r.start.val.toNat ≤ a.size) r.start.val.toNat a.size

open Commonware.Std.Slice in
/-- `impl SliceIndex<[T]> for RangeFull`: `..` is the whole slice, never out of bounds. -/
instance instSliceIndexRangeFull {T : Type} :
    core.slice.index.SliceIndex core.ops.range.RangeFull (Array T) where
  Output := Array T
  get _ a := window a true 0 a.size
  get_mut _ a := windowMut a true 0 a.size

open Commonware.Std.Slice in
/-- `impl SliceIndex<[T]> for RangeToInclusive<usize>`: `..=end` is `0..end + 1`, out of
bounds when `end` is not an index of the slice (also at `usize::MAX`). -/
instance instSliceIndexRangeToInclusive {T : Type} :
    core.slice.index.SliceIndex (core.ops.range.RangeToInclusive Usize) (Array T) where
  Output := Array T
  get r a := window a (r.end.val.toNat < a.size) 0 (r.end.val.toNat + 1)
  get_mut r a := windowMut a (r.end.val.toNat < a.size) 0 (r.end.val.toNat + 1)

/-- `<[T]>::get`: "Returns a reference to an element or subslice depending on the type of
index." It is `index.get(self)`. -/
def core.slice.Slice.get {T : Type} {I : Type} [core.slice.index.SliceIndex I (Array T)]
    (self : Array T) (index : I) :
    M (Option (core.slice.index.SliceIndex.Output I (Array T))) :=
  core.slice.index.SliceIndex.get index self

theorem core.slice.Slice.get_eq {T : Type} {I : Type} [core.slice.index.SliceIndex I (Array T)]
    (self : Array T) (index : I) :
    core.slice.Slice.get self index = core.slice.index.SliceIndex.get index self := rfl

/-- `<[T]>::get` at a position: the element, or `None` past the end. -/
theorem core.slice.Slice.get_usize_eq {T : Type} (self : Array T) (i : Usize) :
    core.slice.Slice.get (I := Usize) self i = pure self[i.val.toNat]? := rfl

/-- `<[T]>::get_mut`: "Returns a mutable reference to an element or subslice depending on
the type of index, or `None` if the index is out of bounds." It is `index.get_mut(self)`. -/
def core.slice.Slice.get_mut {T : Type} {I : Type} [core.slice.index.SliceIndex I (Array T)]
    (self : Array T) (index : I) :
    M (Option (core.slice.index.SliceIndex.Output I (Array T)) ×
      (core.slice.index.SliceIndex.Output I (Array T) → M (Array T))) :=
  core.slice.index.SliceIndex.get_mut index self

theorem core.slice.Slice.get_mut_eq {T : Type} {I : Type}
    [core.slice.index.SliceIndex I (Array T)] (self : Array T) (index : I) :
    core.slice.Slice.get_mut self index = core.slice.index.SliceIndex.get_mut index self := rfl

/-- `<[T]>::get_mut` at a position is `atMut`. -/
theorem core.slice.Slice.get_mut_usize_eq {T : Type} (self : Array T) (i : Usize) :
    core.slice.Slice.get_mut (I := Usize) self i = Commonware.Std.Slice.atMut self i := rfl
