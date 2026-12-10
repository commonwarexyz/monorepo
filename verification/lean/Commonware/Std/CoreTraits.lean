import Commonware.Std.CoreData
import Commonware.Std.CoreNum

/-!
# Hand models of `core` traits

A trait is a class with `Self` first. Associated types are fields. Extracted calls name the
class method and pass `Self` and the trait parameters by name.
-/

/-- `core::cmp::PartialEq<Rhs>`. -/
class core.cmp.PartialEq (Self : Type) (Rhs : Type) where
  eq : Self → Rhs → M Bool
  ne : Self → Rhs → M Bool := fun a b => do pure (!(← eq a b))

/-- `core::cmp::Ord`. `max` and `min` return the second argument on a tie, like Rust. -/
class core.cmp.Ord (Self : Type) where
  cmp : Self → Self → M core.cmp.Ordering
  max : Self → Self → M Self
  min : Self → Self → M Self

/-- `core::clone::Clone`. -/
class core.clone.Clone (Self : Type) where
  clone : Self → M Self

/--
`impl Clone for &T` of core: cloning a reference copies it. A reference is its referent in
Lean, so this instance is at the referent's type and returns its argument. Lean's search never
finds it: generated code binds it with `letI` around the head of a call where rustc chose
that impl, so the referent's own clone is not taken in its place.
-/
@[reducible] def core.clone.Clone.ofRef {T : Type} : core.clone.Clone T := ⟨fun x => pure x⟩

/-- `core::convert::From<T>`. -/
class core.convert.From (Self : Type) (T : Type) where
  «from» : T → M Self

instance core.convert.instFromSelf {T : Type} : core.convert.From T T := ⟨fun x => pure x⟩

/-- `core::convert::TryFrom<T>`. -/
class core.convert.TryFrom (Self : Type) (T : Type) where
  Error : Type
  try_from : T → M (core.result.Result Self Error)

/-- `core::ops::Try`. -/
class core.ops.try_trait.Try (Self : Type) where
  Output : Type
  Residual : Type
  branch : Self → M (core.ops.control_flow.ControlFlow Residual Output)

/-- `core::ops::FromResidual<R>`. -/
class core.ops.try_trait.FromResidual (Self : Type) (R : Type) where
  from_residual : R → M Self

/-- `core::ops::Index<Idx>`. -/
class core.ops.index.Index (Self : Type) (Idx : Type) where
  Output : Type
  index : Self → Idx → M Output

instance _root_.instTryResult {T E : Type} : core.ops.try_trait.Try (core.result.Result T E) where
  Output := T
  Residual := core.result.Result Empty E
  branch
    | .Ok v => pure (.Continue v)
    | .Err e => pure (.Break (.Err e))

/-- The `?` operator on `Result` converts the error with `From`. -/
instance _root_.instFromResidualResultEmptyOfFrom {T E F : Type} [core.convert.From F E] :
    core.ops.try_trait.FromResidual (core.result.Result T F) (core.result.Result Empty E) where
  from_residual
    | .Err e => do pure (.Err (← core.convert.From.from e))
    | .Ok v => nomatch v

/-- `?` on an `Option`: the content, or an early exit with `None`. -/
instance _root_.instTryOption {T : Type} : core.ops.try_trait.Try (Option T) where
  Output := T
  Residual := Option Empty
  branch
    | some v => pure (.Continue v)
    | none => pure (.Break none)

/-- The early exit of `?` on an `Option` returns `None`. -/
instance _root_.instFromResidualOptionEmpty {T : Type} : core.ops.try_trait.FromResidual (Option T) (Option Empty) where
  from_residual _ := pure none

/-- On a 64-bit target every `u64` is a `usize`. -/
instance _root_.instTryFromUsizeU64 : core.convert.TryFrom Usize U64 where
  Error := core.num.error.TryFromIntError
  try_from x := pure (.Ok ⟨x⟩)

/-- `&a[start..]`. Panics when `start` is past the end. -/
instance core.slice.instIndexRangeFrom {T : Type} : core.ops.index.Index (Array T) (core.ops.range.RangeFrom Usize) where
  Output := Array T
  index a r :=
    if r.start.val.toNat ≤ a.size then pure (a.extract r.start.val.toNat a.size) else M.panic

/-- `&a[..end]`. Panics when `end` is past the end. -/
instance core.slice.instIndexRangeTo {T : Type} : core.ops.index.Index (Array T) (core.ops.range.RangeTo Usize) where
  Output := Array T
  index a r :=
    if r.end.val.toNat ≤ a.size then pure (a.extract 0 r.end.val.toNat) else M.panic

/-- `&a[start..end]`. Panics when the range is reversed or ends past the end. -/
instance core.slice.instIndexRange {T : Type} : core.ops.index.Index (Array T) (core.ops.range.Range Usize) where
  Output := Array T
  index a r :=
    if r.start.val.toNat ≤ r.end.val.toNat ∧ r.end.val.toNat ≤ a.size then
      pure (a.extract r.start.val.toNat r.end.val.toNat)
    else M.panic

/-- `core::convert::Into<T>`. Every `From` gives the matching `Into`. -/
class core.convert.Into (Self : Type) (T : Type) where
  into : Self → M T

instance _root_.instIntoOfFrom {T U : Type} [core.convert.From U T] : core.convert.Into T U where
  into x := core.convert.From.from x

/-- `core::ops::Deref`. A shared reference is its referent, so `deref` returns a value. -/
class core.ops.deref.Deref (Self : Type) where
  Target : Type
  deref : Self → M Target

/-- `core::convert::AsRef<T>`. A shared reference is its referent, so the result is a value. -/
class core.convert.AsRef (Self : Type) (T : Type) where
  as_ref : Self → M T

/-- `core::convert::TryInto<T>`. Every `TryFrom` gives the matching `TryInto`. -/
class core.convert.TryInto (Self : Type) (T : Type) where
  Error : Type
  try_into : Self → M (core.result.Result T Error)

instance _root_.instTryIntoOfTryFrom {T U : Type} [core.convert.TryFrom U T] : core.convert.TryInto T U where
  Error := core.convert.TryFrom.Error U T
  try_into x := core.convert.TryFrom.try_from x

/-- `core::array::TryFromSliceError`. -/
structure core.array.TryFromSliceError where
  deriving DecidableEq, Repr

/-- `TryFromSliceError` (core/src/array/mod.rs) is `Copy`: its drop runs no code. -/
instance _root_.instDestructTryFromSliceError : core.marker.Destruct core.array.TryFromSliceError :=
  ⟨fun _ => pure ()⟩


/--
`<[T; N]>::try_from(&[T])` for a known `N`: "Tries to create an array `[T; N]` by copying
from a slice `&[T]`. Succeeds if `slice.len() == N`." The length `N` is not part of the Lean
type, so a call where `N` is a generic parameter has no model: `[T]`, `[T; N]` and `Vec<T>`
are one Lean type, and one instance at it would give every `N` one answer.
-/
def core.array.try_from_slice {T : Type} (n : Usize) (s : Array T) :
    core.result.Result (Array T) core.array.TryFromSliceError :=
  if s.size = n.val.toNat then .Ok s else .Err ⟨⟩

/--
`<[T; N]>::try_from(Vec<T, A>)` (alloc/src/vec/mod.rs, `impl TryFrom<Vec<T, A>> for [T; N]`):
"Gets the entire contents of the `Vec<T>` as an array, if its size exactly matches that of the
requested array." Otherwise it returns the vector unchanged as the error. On success the
elements move into the array and the emptied vector frees its buffer: no element is cloned or
dropped on either path. A vector is the `Array` of its elements in Lean (Std/WriteBack.lean),
and the allocator is not part of that type. The length `N` is not part of it either, so the
caller passes it: a number, or the const parameter that stands for it (extractor peephole.rs
array_conversions).
-/
def core.array.try_from_vec {T : Type} (n : Usize) (v : Array T) :
    core.result.Result (Array T) (Array T) :=
  if v.size = n.val.toNat then .Ok v else .Err v

/-- `core::ops::BitOr<Rhs>`. -/
class core.ops.bit.BitOr (Self : Type) (Rhs : Type) where
  Output : Type
  bitor : Self → Rhs → M Output

/-- `core::default::Default`. -/
class core.default.Default (Self : Type) where
  default : M Self

/--
`core::convert::AsMut<T>`. The referent, and a write-back that stores a new referent
(DESIGN.md 4.4).
-/
class core.convert.AsMut (Self : Type) (T : Type) where
  as_mut : Self → M (T × (T → M Self))

/--
`core::ops::Drop`: "Custom code within the destructor." The new value of `self` comes back
after the result, as for any `&mut self` method.
-/
class core.ops.drop.Drop (Self : Type) where
  drop : Self → M (Unit × Self)

/--
`core::mem::take`: "Replaces `dest` with the default value of `T`, returning the previous
`dest` value." The new value of `dest` comes back after the result.
-/
def core.mem.take {T : Type} [core.default.Default T] (dest : T) : M (T × T) := do
  pure (dest, ← core.default.Default.default)

/--
`core::mem::replace`: "Moves `src` into the referenced `dest`, returning the previous `dest`
value." The new value of `dest` comes back after the result.
-/
def core.mem.replace {T : Type} (dest : T) (src : T) : M (T × T) :=
  pure (dest, src)

/--
`core::mem::swap`: "Swaps the values at two mutable locations, without deinitializing either
one." The new values of `x` and `y` come back after the result.
-/
def core.mem.swap {T : Type} (x : T) (y : T) : M (Unit × T × T) :=
  pure ((), y, x)

theorem core.mem.swap_eq {T : Type} (x y : T) : core.mem.swap x y = pure ((), y, x) := rfl

/-- `&a[..]`: the whole slice. -/
instance core.slice.instIndexRangeFull {T : Type} : core.ops.index.Index (Array T) core.ops.range.RangeFull where
  Output := Array T
  index a _ := pure a

/-- `&a[..=end]`. Panics when `end` is not an index of the slice. -/
instance core.slice.instIndexRangeToInclusive {T : Type} : core.ops.index.Index (Array T) (core.ops.range.RangeToInclusive Usize) where
  Output := Array T
  index a r :=
    if r.end.val.toNat < a.size then pure (a.extract 0 (r.end.val.toNat + 1)) else M.panic
