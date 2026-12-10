import Commonware.Core.Int

/-!
# The ten Rust integer types and their `RInt` instances
-/

abbrev U8 := UInt8
abbrev U16 := UInt16
abbrev U32 := UInt32
abbrev U64 := UInt64
abbrev I8 := Int8
abbrev I16 := Int16
abbrev I32 := Int32
abbrev I64 := Int64

/-- Rust `usize` on a 64-bit target. A structure, so that it is not `U64` to instance search. -/
structure Usize where
  val : UInt64
  deriving DecidableEq, Hashable, Inhabited, Repr

/-- Rust `isize` on a 64-bit target. A structure, so that it is not `I64` to instance search. -/
structure Isize where
  val : Int64
  deriving DecidableEq, Hashable, Inhabited, Repr

namespace Commonware

open Lean in
/-- `RInt` instance of an unsigned Lean fixed-width type. -/
local macro "unsigned_rint " T:ident C:ident bits:num : command => do
  let ofInt := mkIdent (C.getId ++ `ofInt)
  let toNatOfNat := mkIdent (C.getId ++ `toNat_ofNat')
  let toNatInj := mkIdent (C.getId ++ `toNat_inj)
  `(instance : RInt $T where
      bits := $bits
      signed := false
      toInt x := (x.toNat : Int)
      ofInt i := $ofInt i
      bits_pos := by decide
      lo_le_toInt x := by simp [RInt.lo]
      toInt_le_hi x := by have := x.toNat_lt; simp [RInt.hi]; omega
      toInt_ofInt i := by
        simp only [RInt.wrap, $ofInt:ident, $toNatOfNat:ident, Bool.false_eq_true, ite_false]
        omega
      ofInt_toInt x := by
        apply ($toNatInj).mp
        have := x.toNat_lt
        simp only [$ofInt:ident, $toNatOfNat:ident]
        omega)

open Lean in
/-- `RInt` instance of a signed Lean fixed-width type. -/
local macro "signed_rint " T:ident C:ident bits:num : command => do
  let ofInt := mkIdent (C.getId ++ `ofInt)
  let toIntOfInt := mkIdent (C.getId ++ `toInt_ofInt)
  let ofIntToInt := mkIdent (C.getId ++ `ofInt_toInt)
  `(instance : RInt $T where
      bits := $bits
      signed := true
      toInt x := x.toInt
      ofInt i := $ofInt i
      bits_pos := by decide
      lo_le_toInt x := by have := x.le_toInt; simp [RInt.lo]; omega
      toInt_le_hi x := by have := x.toInt_lt; simp [RInt.hi]; omega
      toInt_ofInt i := by simp [RInt.wrap, $toIntOfInt:ident]
      ofInt_toInt x := $ofIntToInt x)

unsigned_rint U8 UInt8 8
unsigned_rint U16 UInt16 16
unsigned_rint U32 UInt32 32
unsigned_rint U64 UInt64 64
signed_rint I8 Int8 8
signed_rint I16 Int16 16
signed_rint I32 Int32 32
signed_rint I64 Int64 64

instance : RInt Usize where
  bits := 64
  signed := false
  toInt x := RInt.toInt x.val
  ofInt i := ⟨RInt.ofInt i⟩
  bits_pos := by decide
  lo_le_toInt x := RInt.lo_le_toInt x.val
  toInt_le_hi x := RInt.toInt_le_hi x.val
  toInt_ofInt i := RInt.toInt_ofInt (T := U64) i
  ofInt_toInt x := by cases x; simp [RInt.ofInt_toInt]

instance : RInt Isize where
  bits := 64
  signed := true
  toInt x := RInt.toInt x.val
  ofInt i := ⟨RInt.ofInt i⟩
  bits_pos := by decide
  lo_le_toInt x := RInt.lo_le_toInt x.val
  toInt_le_hi x := RInt.toInt_le_hi x.val
  toInt_ofInt i := RInt.toInt_ofInt (T := I64) i
  ofInt_toInt x := by cases x; simp [RInt.ofInt_toInt]

end Commonware

/-! Operators and literals for `Usize` and `Isize`. Arithmetic operators wrap. -/

instance : OfNat Usize n := ⟨⟨OfNat.ofNat n⟩⟩
instance : OfNat Isize n := ⟨⟨OfNat.ofNat n⟩⟩
instance : Neg Isize := ⟨fun x => ⟨-x.val⟩⟩
instance : Add Usize := ⟨fun x y => ⟨x.val + y.val⟩⟩
instance : Sub Usize := ⟨fun x y => ⟨x.val - y.val⟩⟩
instance : Mul Usize := ⟨fun x y => ⟨x.val * y.val⟩⟩
instance : Div Usize := ⟨fun x y => ⟨x.val / y.val⟩⟩
instance : Mod Usize := ⟨fun x y => ⟨x.val % y.val⟩⟩
instance : Add Isize := ⟨fun x y => ⟨x.val + y.val⟩⟩
instance : Sub Isize := ⟨fun x y => ⟨x.val - y.val⟩⟩
instance : Mul Isize := ⟨fun x y => ⟨x.val * y.val⟩⟩
instance : Div Isize := ⟨fun x y => ⟨x.val / y.val⟩⟩
instance : Mod Isize := ⟨fun x y => ⟨x.val % y.val⟩⟩
instance : AndOp Usize := ⟨fun x y => ⟨x.val &&& y.val⟩⟩
instance : OrOp Usize := ⟨fun x y => ⟨x.val ||| y.val⟩⟩
instance : XorOp Usize := ⟨fun x y => ⟨x.val ^^^ y.val⟩⟩
instance : Complement Usize := ⟨fun x => ⟨~~~x.val⟩⟩
instance : AndOp Isize := ⟨fun x y => ⟨x.val &&& y.val⟩⟩
instance : OrOp Isize := ⟨fun x y => ⟨x.val ||| y.val⟩⟩
instance : XorOp Isize := ⟨fun x y => ⟨x.val ^^^ y.val⟩⟩
instance : Complement Isize := ⟨fun x => ⟨~~~x.val⟩⟩
instance : LT Usize := ⟨fun x y => x.val < y.val⟩
instance : LE Usize := ⟨fun x y => x.val ≤ y.val⟩
instance : LT Isize := ⟨fun x y => x.val < y.val⟩
instance : LE Isize := ⟨fun x y => x.val ≤ y.val⟩
instance (x y : Usize) : Decidable (x < y) := inferInstanceAs (Decidable (x.val < y.val))
instance (x y : Usize) : Decidable (x ≤ y) := inferInstanceAs (Decidable (x.val ≤ y.val))
instance (x y : Isize) : Decidable (x < y) := inferInstanceAs (Decidable (x.val < y.val))
instance (x y : Isize) : Decidable (x ≤ y) := inferInstanceAs (Decidable (x.val ≤ y.val))
instance : Ord Usize := ⟨fun x y => compare x.val y.val⟩
instance : Ord Isize := ⟨fun x y => compare x.val y.val⟩
instance : ToString Usize := ⟨fun x => toString x.val⟩
instance : ToString Isize := ⟨fun x => toString x.val⟩
