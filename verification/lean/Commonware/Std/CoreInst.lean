import Commonware.Std.CoreTraits

/-!
# Instances of `core` traits for primitive types
-/

namespace Commonware.Std

/-- `Ord` for a type whose Lean order is its Rust order. -/
def ordOf {T : Type} [_root_.Ord T] : core.cmp.Ord T where
  cmp a b :=
    pure (match compare a b with
      | .lt => .Less
      | .eq => .Equal
      | .gt => .Greater)
  max a b := pure (if compare a b == .gt then a else b)
  min a b := pure (if compare a b == .gt then b else a)

/-- `PartialEq` for a type whose Lean equality is its Rust equality. -/
def eqOf {T : Type} [BEq T] : core.cmp.PartialEq T T where
  eq a b := pure (a == b)

end Commonware.Std

instance _root_.instOrdU8 : core.cmp.Ord U8 := Commonware.Std.ordOf
instance _root_.instOrdU16 : core.cmp.Ord U16 := Commonware.Std.ordOf
instance _root_.instOrdU32 : core.cmp.Ord U32 := Commonware.Std.ordOf
instance _root_.instOrdU64 : core.cmp.Ord U64 := Commonware.Std.ordOf
instance _root_.instOrdUsize_1 : core.cmp.Ord Usize := Commonware.Std.ordOf

instance _root_.instPartialEqBool : core.cmp.PartialEq Bool Bool := Commonware.Std.eqOf
instance _root_.instPartialEqU8 : core.cmp.PartialEq U8 U8 := Commonware.Std.eqOf
instance _root_.instPartialEqU16 : core.cmp.PartialEq U16 U16 := Commonware.Std.eqOf
instance _root_.instPartialEqU32 : core.cmp.PartialEq U32 U32 := Commonware.Std.eqOf
instance _root_.instPartialEqU64 : core.cmp.PartialEq U64 U64 := Commonware.Std.eqOf
instance _root_.instPartialEqUsize : core.cmp.PartialEq Usize Usize := Commonware.Std.eqOf

/-- Tuples compare field by field, left to right. -/
instance _root_.instPartialEqProd {A B : Type} [core.cmp.PartialEq A A] [core.cmp.PartialEq B B] :
    core.cmp.PartialEq (A × B) (A × B) where
  eq x y := do
    if ← core.cmp.PartialEq.eq x.1 y.1 then core.cmp.PartialEq.eq x.2 y.2 else pure false

instance _root_.instPartialEqOption {T : Type} [core.cmp.PartialEq T T] : core.cmp.PartialEq (Option T) (Option T) where
  eq
    | some a, some b => core.cmp.PartialEq.eq a b
    | none, none => pure true
    | _, _ => pure false

/-- Lossless integer widening, as `From` does it in Rust. -/
instance _root_.instFromU16U8 : core.convert.From U16 U8 := ⟨fun x => pure x.toUInt16⟩
instance _root_.instFromU32U8 : core.convert.From U32 U8 := ⟨fun x => pure x.toUInt32⟩
instance _root_.instFromU32U16 : core.convert.From U32 U16 := ⟨fun x => pure x.toUInt32⟩
instance _root_.instFromU64U8 : core.convert.From U64 U8 := ⟨fun x => pure x.toUInt64⟩
instance _root_.instFromU64U16 : core.convert.From U64 U16 := ⟨fun x => pure x.toUInt64⟩
instance _root_.instFromU64U32 : core.convert.From U64 U32 := ⟨fun x => pure x.toUInt64⟩
instance _root_.instFromUsizeU8 : core.convert.From Usize U8 := ⟨fun x => pure ⟨x.toUInt64⟩⟩
instance _root_.instFromUsizeU16 : core.convert.From Usize U16 := ⟨fun x => pure ⟨x.toUInt64⟩⟩

/-- `From<bool>` for an unsigned integer: `true` is 1 and `false` is 0. -/
instance _root_.instFromU8Bool : core.convert.From U8 Bool := ⟨fun b => pure (if b then 1 else 0)⟩
instance _root_.instFromU16Bool : core.convert.From U16 Bool := ⟨fun b => pure (if b then 1 else 0)⟩
instance _root_.instFromU32Bool : core.convert.From U32 Bool := ⟨fun b => pure (if b then 1 else 0)⟩
instance _root_.instFromU64Bool : core.convert.From U64 Bool := ⟨fun b => pure (if b then 1 else 0)⟩
instance _root_.instFromUsizeBool : core.convert.From Usize Bool := ⟨fun b => pure (if b then 1 else 0)⟩

/-- `Default` for the unsigned integers: "Returns the default value of `0`". -/
instance _root_.instDefaultU8 : core.default.Default U8 := ⟨pure 0⟩
instance _root_.instDefaultU16 : core.default.Default U16 := ⟨pure 0⟩
instance _root_.instDefaultU32 : core.default.Default U32 := ⟨pure 0⟩
instance _root_.instDefaultU64 : core.default.Default U64 := ⟨pure 0⟩
instance _root_.instDefaultUsize : core.default.Default Usize := ⟨pure ⟨0⟩⟩

/-- `Default for (U, T)` (core/src/tuple.rs 116-121): the tuple of
`{ let x: U = Default::default(); x }` and `{ let x: T = Default::default(); x }`, the first
element's default, then the second's. When the second one panics, the first drops while the panic
unwinds. -/
instance _root_.instDefaultProd {U T : Type} [core.default.Default U] [core.default.Default T]
    [core.marker.Destruct U] : core.default.Default (U × T) where
  default := do
    let u ← core.default.Default.default (Self := U)
    let t ← M.unwinding [core.mem.drop_glue u] (core.default.Default.default (Self := T))
    pure (u, t)

/-- `Clone for Option<T>`: the clone of the content, or `None`. -/
instance _root_.instCloneOption {T : Type} [core.clone.Clone T] : core.clone.Clone (Option T) where
  clone
    | some x => do pure (some (← core.clone.Clone.clone x))
    | none => pure none

/-- `Clone for Result<T, E>`: the clone of the content of either variant. -/
instance _root_.instCloneResult {T : Type} {E : Type} [core.clone.Clone T] [core.clone.Clone E] :
    core.clone.Clone (core.result.Result T E) where
  clone
    | .Ok x => do pure (.Ok (← core.clone.Clone.clone x))
    | .Err e => do pure (.Err (← core.clone.Clone.clone e))

/-- `Clone for ()`. -/
instance _root_.instCloneUnit : core.clone.Clone Unit := ⟨fun x => pure x⟩

/-- `Clone for NonZero<T>`: the impl in `core` is `*self`, a copy. -/
instance instCloneNonZero {T : Type} [OfNat T 0] : core.clone.Clone (core.num.nonzero.NonZero T) :=
  ⟨fun x => pure x⟩

/-- A clone of a `NonZero` is the value. -/
theorem core.num.nonzero.NonZero.clone_eq {T : Type} [OfNat T 0]
    (x : core.num.nonzero.NonZero T) :
    core.clone.Clone.clone x = pure x := rfl


/--
`core::cmp::min`: "Compares and returns the minimum of two values. Returns the first argument
if the comparison determines them to be equal." It calls `Ord::min`.
-/
def core.cmp.min {T : Type} [core.cmp.Ord T] (v1 v2 : T) : M T :=
  core.cmp.Ord.min v1 v2

theorem core.cmp.min_eq {T : Type} [core.cmp.Ord T] (v1 v2 : T) :
    core.cmp.min v1 v2 = core.cmp.Ord.min v1 v2 := rfl

/-- `AsRef<[T]> for [T]`: the body is `self`. A slice reference is its elements. -/
instance core.slice.instAsRefSlice {T : Type} : core.convert.AsRef (Array T) (Array T) := ⟨fun s => pure s⟩

theorem core.convert.AsRef.as_ref_slice_eq {T : Type} (s : Array T) :
    core.convert.AsRef.as_ref (Self := Array T) (T := Array T) s = pure s := rfl
