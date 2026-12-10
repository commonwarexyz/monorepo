import Commonware.Std.CoreTraits
import Commonware.Std.FnState

/-!
# More hand models of `core`: operator traits, ranges, integer helpers

These are items of the standard library that extracted generic code reaches: the codec
reads and writes integers through traits such as `PartialOrd` and `ShrAssign`. Each model
follows the documentation of the item it stands for. The impls for the primitive integers
are compiler built-ins or macro expansions over them, so they are written here.
-/

/-- `core::cmp::PartialOrd`: the four comparison methods. -/
class core.cmp.PartialOrd (Self : Type) (Rhs : Type) where
  lt : Self → Rhs → M Bool
  le : Self → Rhs → M Bool
  gt : Self → Rhs → M Bool
  ge : Self → Rhs → M Bool

instance _root_.instPartialOrdU8 : core.cmp.PartialOrd U8 U8 :=
  ⟨fun a b => pure (U8.lt a b), fun a b => pure (U8.le a b), fun a b => pure (U8.gt a b), fun a b => pure (U8.ge a b)⟩
instance _root_.instPartialOrdU16 : core.cmp.PartialOrd U16 U16 :=
  ⟨fun a b => pure (U16.lt a b), fun a b => pure (U16.le a b), fun a b => pure (U16.gt a b), fun a b => pure (U16.ge a b)⟩
instance _root_.instPartialOrdU32 : core.cmp.PartialOrd U32 U32 :=
  ⟨fun a b => pure (U32.lt a b), fun a b => pure (U32.le a b), fun a b => pure (U32.gt a b), fun a b => pure (U32.ge a b)⟩
instance _root_.instPartialOrdU64 : core.cmp.PartialOrd U64 U64 :=
  ⟨fun a b => pure (U64.lt a b), fun a b => pure (U64.le a b), fun a b => pure (U64.gt a b), fun a b => pure (U64.ge a b)⟩
instance _root_.instPartialOrdUsize : core.cmp.PartialOrd Usize Usize :=
  ⟨fun a b => pure (Usize.lt a b), fun a b => pure (Usize.le a b), fun a b => pure (Usize.gt a b), fun a b => pure (Usize.ge a b)⟩

/-- `core::ops::BitOrAssign`: `a |= b`. The new value comes back after the result. -/
class core.ops.bit.BitOrAssign (Self : Type) (Rhs : Type) where
  bitor_assign : Self → Rhs → M (Unit × Self)

instance _root_.instBitOrAssignU16 : core.ops.bit.BitOrAssign U16 U16 := ⟨fun a b => pure ((), U16.or a b)⟩
instance _root_.instBitOrAssignU32 : core.ops.bit.BitOrAssign U32 U32 := ⟨fun a b => pure ((), U32.or a b)⟩
instance _root_.instBitOrAssignU64 : core.ops.bit.BitOrAssign U64 U64 := ⟨fun a b => pure ((), U64.or a b)⟩

/-- `core::ops::ShrAssign`: `a >>= s`. A shift by the width of the type or more panics. -/
class core.ops.bit.ShrAssign (Self : Type) (Rhs : Type) where
  shr_assign : Self → Rhs → M (Unit × Self)

instance _root_.instShrAssignU16Usize : core.ops.bit.ShrAssign U16 Usize := ⟨fun a s => do pure ((), ← U16.shr a s)⟩
instance _root_.instShrAssignU32Usize : core.ops.bit.ShrAssign U32 Usize := ⟨fun a s => do pure ((), ← U32.shr a s)⟩
instance _root_.instShrAssignU64Usize : core.ops.bit.ShrAssign U64 Usize := ⟨fun a s => do pure ((), ← U64.shr a s)⟩

/-- `core::ops::Shl`: `a << s`. A shift by the width of the type or more panics. -/
class core.ops.bit.Shl (Self : Type) (Rhs : Type) where
  Output : Type
  shl : Self → Rhs → M Output

instance _root_.instShlU16Usize : core.ops.bit.Shl U16 Usize := ⟨U16, fun a s => U16.shl a s⟩
instance _root_.instShlU32Usize : core.ops.bit.Shl U32 Usize := ⟨U32, fun a s => U32.shl a s⟩
instance _root_.instShlU64Usize : core.ops.bit.Shl U64 Usize := ⟨U64, fun a s => U64.shl a s⟩

/--
The bound `Shl<Rhs, Output = Self>`. A definition under that bound takes this class, so that
Lean sees the result type. A type that shifts into itself has an instance of it.
-/
class core.ops.bit.Shl.Output_Self (Self : Type) (Rhs : Type) where
  shl : Self → Rhs → M Self

/-- A type under the bound `Shl<Rhs, Output = Self>` has `Shl`. -/
instance (priority := low) _root_.instShlOfOutput_Self {Self Rhs : Type} [core.ops.bit.Shl.Output_Self Self Rhs] :
    core.ops.bit.Shl Self Rhs where
  Output := Self
  shl := core.ops.bit.Shl.Output_Self.shl

instance _root_.instOutput_SelfU16Usize : core.ops.bit.Shl.Output_Self U16 Usize := ⟨fun a s => U16.shl a s⟩
instance _root_.instOutput_SelfU32Usize : core.ops.bit.Shl.Output_Self U32 Usize := ⟨fun a s => U32.shl a s⟩
instance _root_.instOutput_SelfU64Usize : core.ops.bit.Shl.Output_Self U64 Usize := ⟨fun a s => U64.shl a s⟩

/-- `core::ops::Bound`: "An endpoint of a range of keys." -/
inductive core.ops.range.Bound (T : Type) where
  | Included (_0 : T)
  | Excluded (_0 : T)
  | Unbounded

/-- `Bound<&T>::cloned`: "Map a `Bound<&T>` to a `Bound<T>` by cloning the contents of the bound." -/
def core.ops.range.Bound_RefT.cloned {T : Type} [core.clone.Clone T] (self : core.ops.range.Bound T) :
    M (core.ops.range.Bound T) :=
  match self with
  | .Included x => do pure (.Included (← core.clone.Clone.clone x))
  | .Excluded x => do pure (.Excluded (← core.clone.Clone.clone x))
  | .Unbounded => pure .Unbounded

/-- `core::ops::RangeBounds`: the two endpoints of a range. -/
class core.ops.range.RangeBounds (Self : Type) (T : Type) where
  start_bound : Self → M (core.ops.range.Bound T)
  end_bound : Self → M (core.ops.range.Bound T)

/-- `RangeBounds for RangeInclusive` (ops/range.rs): `Included(start)`, and `Included(end)`
unless the range is exhausted. An exhausted range may have wrapped, so it answers
`Excluded(start)`: "bounds which are always empty". -/
instance core.ops.range.instRangeBoundsRangeInclusive {T : Type} : core.ops.range.RangeBounds (core.ops.range.RangeInclusive T) T where
  start_bound r := pure (.Included r.start)
  end_bound r := pure (if r.exhausted then .Excluded r.start else .Included r.end)

/-- `RangeBounds for RangeFull`: both ends unbounded. -/
instance _root_.instRangeBoundsRangeFull {T : Type} : core.ops.range.RangeBounds core.ops.range.RangeFull T where
  start_bound _ := pure .Unbounded
  end_bound _ := pure .Unbounded

/-- `u32::try_from(usize)` (core/src/convert/num.rs 372-392, 557-561,
`impl_try_from_upper_bounded!(usize => u32)`): the value when it fits in 32 bits, else
`Err(TryFromIntError(IntErrorKind::PosOverflow))`. -/
instance _root_.instTryFromU32Usize : core.convert.TryFrom U32 Usize where
  Error := core.num.error.TryFromIntError
  try_from x := pure (if x.val.toNat < 2 ^ 32 then .Ok x.val.toUInt32 else .Err ⟨.PosOverflow⟩)

/-- `usize::try_from(u32)`: always the value on a 64-bit target. -/
instance _root_.instTryFromUsizeU32 : core.convert.TryFrom Usize U32 where
  Error := core.num.error.TryFromIntError
  try_from x := pure (.Ok ⟨x.toUInt64⟩)

/-- `u16::try_from(usize)` (core/src/convert/num.rs 372-392, 561,
`impl_try_from_upper_bounded!(usize => u8, u16, u32)` on a 64-bit target): the value when it fits
in 16 bits, else `Err(TryFromIntError(IntErrorKind::PosOverflow))`. -/
instance _root_.instTryFromU16Usize : core.convert.TryFrom U16 Usize where
  Error := core.num.error.TryFromIntError
  try_from x := pure (if x.val.toNat < 2 ^ 16 then .Ok x.val.toUInt16 else .Err ⟨.PosOverflow⟩)

/-- `u32::leading_zeros`: "Returns the number of leading zeros in the binary representation". -/
def core.num.U32.leading_zeros (self : U32) : M U32 :=
  pure (if self.toNat = 0 then 32 else UInt32.ofNat (31 - Nat.log2 self.toNat))

/-- `u8::leading_zeros`. -/
def core.num.U8.leading_zeros (self : U8) : M U32 :=
  pure (if self.toNat = 0 then 8 else UInt32.ofNat (7 - Nat.log2 self.toNat))

/-- `usize::checked_mul`: `None` on overflow. -/
def core.num.Usize.checked_mul (self rhs : Usize) : M (Option Usize) :=
  let p := self.val.toNat * rhs.val.toNat
  pure (if p < 2 ^ 64 then some ⟨p.toUInt64⟩ else none)

/-- `usize::checked_sub`: `None` when the result would be negative. -/
def core.num.Usize.checked_sub (self rhs : Usize) : M (Option Usize) :=
  pure (if rhs.val ≤ self.val then some ⟨self.val - rhs.val⟩ else none)

/-- `usize::wrapping_add`: "Wrapping (modular) addition. Computes `self + rhs`, wrapping
around at the boundary of the type." -/
def core.num.Usize.wrapping_add (self rhs : Usize) : M Usize :=
  pure ⟨self.val + rhs.val⟩

theorem core.num.Usize.wrapping_add_eq (self rhs : Usize) :
    core.num.Usize.wrapping_add self rhs = pure ⟨self.val + rhs.val⟩ := rfl

/-- `usize::wrapping_sub`: "Wrapping (modular) subtraction. Computes `self - rhs`, wrapping
around at the boundary of the type." -/
def core.num.Usize.wrapping_sub (self rhs : Usize) : M Usize :=
  pure ⟨self.val - rhs.val⟩

theorem core.num.Usize.wrapping_sub_eq (self rhs : Usize) :
    core.num.Usize.wrapping_sub self rhs = pure ⟨self.val - rhs.val⟩ := rfl

/-- The number of trailing zero bits of a 64-bit value: the first set bit, or 64 for zero. -/
def Commonware.Std.trailingZeros64 (n : Nat) : Nat :=
  ((List.range 64).find? fun i => n.testBit i).getD 64

/-- `usize::trailing_zeros`: "Returns the number of trailing zeros in the binary
representation of `self`." Zero has 64. -/
def core.num.Usize.trailing_zeros (self : Usize) : M U32 :=
  pure (UInt32.ofNat (Commonware.Std.trailingZeros64 self.val.toNat))

theorem core.num.Usize.trailing_zeros_eq (self : Usize) :
    core.num.Usize.trailing_zeros self
      = pure (UInt32.ofNat (Commonware.Std.trailingZeros64 self.val.toNat)) := rfl

/-- A power of two `2 ^ k` below `2 ^ 64` has `k` trailing zeros. -/
theorem Commonware.Std.trailingZeros64_pow (k : Nat) (h : k < 64) :
    Commonware.Std.trailingZeros64 (2 ^ k) = k := by
  revert k
  decide

/-- `Option::unwrap`: "Returns the contained `Some` value". "Panics if the self value equals `None`." -/
def core.option.Option.unwrap {T : Type} (self : Option T) : M T :=
  match self with
  | some v => pure v
  | none => M.panic

/-- `Result::map`: applies the function to an `Ok` value and leaves an `Err` as it is. -/
def core.result.Result.map {T E U : Type} (self : core.result.Result T E) (op : T → M U) :
    M (core.result.Result U E) :=
  match self with
  | .Ok x => do pure (.Ok (← op x))
  | .Err e => pure (.Err e)


/-! ## More methods of `Option` and `bool`

A value that such a method does not return is dropped by Rust, and the model runs its
destructor there (`QuietDrop` in `CoreData.lean`).
-/

/-- `Option::unwrap_or`: "Returns the contained `Some` value or a provided default." Rust
drops `default` when it returns the contained value. -/
def core.option.Option.unwrap_or {T : Type} [core.marker.Destruct T] (self : Option T)
    (default : T) : M T :=
  match self with
  | some x => do core.mem.drop_glue default; pure x
  | none => pure default

theorem core.option.Option.unwrap_or_eq_drop {T : Type} [core.marker.Destruct T]
    (self : Option T) (default : T) :
    core.option.Option.unwrap_or self default
      = (match self with
        | some x => do core.mem.drop_glue default; pure x
        | none => pure default) := rfl

/-- `Option::get_or_insert` (core/src/option.rs 1753-1758, 1807-1834:
`self.get_or_insert_with(|| value)`): "Inserts
`value` into the option if it is `None`, then returns a mutable reference to the contained value."
The reference is the contained value with a write-back that stores a new one. When the option
holds a value, the closure that owns `value` drops without being called, so `value` drops before
the call returns. -/
def core.option.Option.get_or_insert {T : Type} [core.marker.Destruct T] (self : Option T)
    (value : T) : M (T × (T → M (Option T))) :=
  match self with
  | some x => do core.mem.drop_glue value; pure (x, fun v => pure (some v))
  | none => pure (value, fun v => pure (some v))

theorem core.option.Option.unwrap_or_eq {T : Type} [core.marker.Destruct T]
    [Commonware.Std.QuietDrop T] (self : Option T) (default : T) :
    core.option.Option.unwrap_or self default = pure (self.getD default) := by
  cases self <;> simp [core.option.Option.unwrap_or]

/--
`Option::unwrap_or_default`: "Returns the contained `Some` value or a default." "If `Some`,
returns the contained value, otherwise if `None`, returns the default value for that type."
-/
def core.option.Option.unwrap_or_default {T : Type} [core.default.Default T] (self : Option T) :
    M T :=
  match self with
  | some x => pure x
  | none => core.default.Default.default

theorem core.option.Option.unwrap_or_default_eq {T : Type} [core.default.Default T]
    (self : Option T) :
    core.option.Option.unwrap_or_default self
      = (match self with
        | some x => pure x
        | none => core.default.Default.default) := rfl

/--
`Option::and_then`: "Returns `None` if the option is `None`, otherwise calls `f` with the
wrapped value and returns the result."
-/
def core.option.Option.and_then {T U : Type} (self : Option T) (f : T → M (Option U)) :
    M (Option U) :=
  match self with
  | some x => f x
  | none => pure none

theorem core.option.Option.and_then_eq {T U : Type} (self : Option T) (f : T → M (Option U)) :
    core.option.Option.and_then self f
      = (match self with
        | some x => f x
        | none => pure none) := rfl

/--
`Option::filter`: "Returns `None` if the option is `None`, otherwise calls `predicate` with
the wrapped value and returns: `Some(t)` if `predicate` returns `true` (where `t` is the wrapped
value), and `None` if `predicate` returns `false`." `filter` owns the value (core/src/option.rs
1576-1587): it drops it after a `predicate` that returns `false`, and while a panic of
`predicate` unwinds.
-/
def core.option.Option.filter {T : Type} [core.marker.Destruct T] (self : Option T)
    (predicate : T → M Bool) : M (Option T) :=
  match self with
  | some x => do
    if ← M.unwinding [core.mem.drop_glue x] (predicate x) then pure (some x)
    else do core.mem.drop_glue x; pure none
  | none => pure none

theorem core.option.Option.filter_eq_drop {T : Type} [core.marker.Destruct T] (self : Option T)
    (predicate : T → M Bool) :
    core.option.Option.filter self predicate
      = (match self with
        | some x => do
          if ← M.unwinding [core.mem.drop_glue x] (predicate x) then pure (some x)
          else do core.mem.drop_glue x; pure none
        | none => pure none) := rfl

theorem core.option.Option.filter_eq {T : Type} [core.marker.Destruct T]
    [Commonware.Std.QuietDrop T] (self : Option T) (predicate : T → M Bool) :
    core.option.Option.filter self predicate
      = (match self with
        | some x => do
          if ← predicate x then pure (some x) else pure none
        | none => pure none) := by
  cases self <;> simp [core.option.Option.filter, Commonware.Std.QuietDrop.drop_eq]

/--
`Option::ok_or_else`: "Transforms the `Option<T>` into a `Result<T, E>`, mapping `Some(v)` to
`Ok(v)` and `None` to `Err(err())`."
-/
def core.option.Option.ok_or_else {T E : Type} (self : Option T) (err : Unit → M E) :
    M (core.result.Result T E) :=
  match self with
  | some x => pure (.Ok x)
  | none => do pure (.Err (← err ()))

theorem core.option.Option.ok_or_else_eq {T E : Type} (self : Option T) (err : Unit → M E) :
    core.option.Option.ok_or_else self err
      = (match self with
        | some x => pure (.Ok x)
        | none => do pure (.Err (← err ()))) := rfl

/-- `Option::map_or_else`: "Computes a default function result (if none), or applies a
different function to the contained value (if any)." -/
def core.option.Option.map_or_else {T U : Type} (self : Option T) (default : Unit → M U)
    (f : T → M U) : M U :=
  match self with
  | some x => f x
  | none => default ()

theorem core.option.Option.map_or_else_eq {T U : Type} (self : Option T) (default : Unit → M U)
    (f : T → M U) :
    core.option.Option.map_or_else self default f
      = (match self with
        | some x => f x
        | none => default ()) := rfl

/-- `Option::unwrap_or_else`: "Returns the contained `Some` value or computes it from a
closure." The closure is a callable without state (`Std/FnState.lean` `Callable`): with `Some` it
is dropped uncalled (core/src/option.rs, the end of `unwrap_or_else`), with `None` its call uses
it up. A panic of that drop leaves the value undropped, as Rust leaves its return value. -/
def core.option.Option.unwrap_or_else {T : Type} (self : Option T)
    (f : Commonware.Std.Callable (Unit → M T)) : M T :=
  match self with
  | some x => do f.drop; pure x
  | none => f.call ()

theorem core.option.Option.unwrap_or_else_eq {T : Type} (self : Option T)
    (f : Commonware.Std.Callable (Unit → M T)) :
    core.option.Option.unwrap_or_else self f
      = (match self with
        | some x => do f.drop; pure x
        | none => f.call ()) := rfl

/-- `unwrap_or_else` of a callable that owns nothing whose drop runs code. -/
@[simp] theorem core.option.Option.unwrap_or_else_plain {T : Type} (self : Option T)
    (f : Unit → M T) :
    core.option.Option.unwrap_or_else self (Commonware.Std.Callable.plain f)
      = (match self with
        | some x => pure x
        | none => f ()) := by
  cases self <;> simp [core.option.Option.unwrap_or_else, Commonware.Std.Callable.plain]

/-- `Result::ok`: "Converts `self` into an `Option<T>`, consuming `self`, and converting the
error to `None`, if any." Rust drops the error there. -/
def core.result.Result.ok {T E : Type} [core.marker.Destruct E] (self : core.result.Result T E) :
    M (Option T) :=
  match self with
  | .Ok x => pure (some x)
  | .Err e => do core.mem.drop_glue e; pure none

theorem core.result.Result.ok_eq_drop {T E : Type} [core.marker.Destruct E]
    (self : core.result.Result T E) :
    core.result.Result.ok self
      = (match self with
        | .Ok x => pure (some x)
        | .Err e => do core.mem.drop_glue e; pure none) := rfl

/-- `Result::ok` of a result whose error drops without effect. -/
theorem core.result.Result.ok_eq {T E : Type} [core.marker.Destruct E] [Commonware.Std.QuietDrop E]
    (self : core.result.Result T E) :
    core.result.Result.ok self
      = pure (match self with
        | .Ok x => some x
        | .Err _ => none) := by
  cases self <;> simp [core.result.Result.ok]

/-- `Result::unwrap_or_else`: "Returns the contained `Ok` value or computes it from a
closure." The closure takes the error. -/
def core.result.Result.unwrap_or_else {T E : Type} (self : core.result.Result T E)
    (op : E → M T) : M T :=
  match self with
  | .Ok x => pure x
  | .Err e => op e

theorem core.result.Result.unwrap_or_else_eq {T E : Type} (self : core.result.Result T E)
    (op : E → M T) :
    core.result.Result.unwrap_or_else self op
      = (match self with
        | .Ok x => pure x
        | .Err e => op e) := rfl

/-- `Result::unwrap_or`: "Returns the contained [`Ok`] value or a provided default." Its body is
`match self { Ok(t) => t, Err(_) => default }`: Rust drops `default` when it returns the
contained value, and the error when it returns `default`. -/
def core.result.Result.unwrap_or {T E : Type} [core.marker.Destruct T] [core.marker.Destruct E]
    (self : core.result.Result T E) (default : T) : M T :=
  match self with
  | .Ok x => do core.mem.drop_glue default; pure x
  | .Err e => do core.mem.drop_glue e; pure default

theorem core.result.Result.unwrap_or_eq_drop {T E : Type} [core.marker.Destruct T]
    [core.marker.Destruct E] (self : core.result.Result T E) (default : T) :
    core.result.Result.unwrap_or self default
      = (match self with
        | .Ok x => do core.mem.drop_glue default; pure x
        | .Err e => do core.mem.drop_glue e; pure default) := rfl

/--
`Option::take`: "Takes the value out of the option, leaving a `None` in its place." The
option as it is left comes back after the result.
-/
def core.option.Option.take {T : Type} (self : Option T) : M (Option T × Option T) :=
  pure (self, none)

theorem core.option.Option.take_eq {T : Type} (self : Option T) :
    core.option.Option.take self = pure (self, none) := rfl

/-- `bool::then_some`: "Returns `Some(t)` if the `bool` is `true`, or `None` otherwise."
Rust drops `t` when it returns `None`. -/
def core.bool.Bool.then_some {T : Type} [core.marker.Destruct T] (self : Bool) (t : T) :
    M (Option T) :=
  if self then pure (some t) else do core.mem.drop_glue t; pure none

theorem core.bool.Bool.then_some_eq_drop {T : Type} [core.marker.Destruct T] (self : Bool)
    (t : T) :
    core.bool.Bool.then_some self t
      = (if self then pure (some t) else do core.mem.drop_glue t; pure none) := rfl

theorem core.bool.Bool.then_some_eq {T : Type} [core.marker.Destruct T]
    [Commonware.Std.QuietDrop T] (self : Bool) (t : T) :
    core.bool.Bool.then_some self t = pure (if self then some t else none) := by
  cases self <;> simp [core.bool.Bool.then_some]

/-- `bool::then`: "Returns `Some(f())` if the `bool` is `true`, or `None` otherwise." -/
def core.bool.Bool.«then» {T : Type} (self : Bool) (f : Unit → M T) : M (Option T) :=
  if self then do pure (some (← f ())) else pure none

theorem core.bool.Bool.then_eq {T : Type} (self : Bool) (f : Unit → M T) :
    core.bool.Bool.«then» self f = (if self then do pure (some (← f ())) else pure none) := rfl
