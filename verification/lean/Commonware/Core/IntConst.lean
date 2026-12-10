import Commonware.Core.IntLemmas

/-!
# Constants and literals of each integer type

These rules evaluate `minVal`, `maxVal`, `bits`, `signed` and the value of a numeric literal,
so that range facts become inequalities between `RInt.toInt` terms and numerals.
-/

namespace Commonware.RInt

@[rint_simps] theorem inRange_iff (T : Type) [RInt T] (i : Int) :
    InRange T i ↔ minVal T ≤ i ∧ i ≤ maxVal T := Iff.rfl

open Lean in
/-- Range constants of one type. The numerals are computed here and checked by `decide`. -/
local macro "rint_consts " T:ident bits:num signed:ident : command => do
  let b := bits.getNat
  let s := signed.getId == `true
  let loLit : TSyntax `term ←
    if s then `(-$(Syntax.mkNumLit (toString (2 ^ (b - 1)))))
    else `(0)
  let hiLit := Syntax.mkNumLit (toString (if s then 2 ^ (b - 1) - 1 else 2 ^ b - 1))
  let n := T.getId
  let mk (p : String) := mkIdent (Name.mkSimple s!"{p}_{n}")
  `(@[simp, rint_simps] theorem $(mk "minVal") : minVal $T = $loLit := by decide
    @[simp, rint_simps] theorem $(mk "maxVal") : maxVal $T = $hiLit := by decide
    @[simp, rint_simps] theorem $(mk "bits") : bits $T = $bits := rfl
    @[simp, rint_simps, wp_simps] theorem $(mk "signed") : signed $T = $signed := rfl)

rint_consts U8 8 false
rint_consts U16 16 false
rint_consts U32 32 false
rint_consts U64 64 false
rint_consts Usize 64 false
rint_consts I8 8 true
rint_consts I16 16 true
rint_consts I32 32 true
rint_consts I64 64 true
rint_consts Isize 64 true

open Lean in
/-- The value of a literal of an unsigned type. -/
local macro "unsigned_lit " T:ident C:ident bits:num : command => do
  let size := Syntax.mkNumLit (toString (2 ^ bits.getNat))
  let ofNat := mkIdent (C.getId ++ `ofNat)
  let toNatOfNat := mkIdent (C.getId ++ `toNat_ofNat')
  let name := mkIdent (Name.mkSimple s!"toInt_ofNat_{T.getId}")
  `(@[simp, rint_simps] theorem $name (n : Nat) :
      toInt (no_index (OfNat.ofNat n) : $T) = ((n % $size : Nat) : Int) := by
    show ((($ofNat n).toNat : Nat) : Int) = _
    rw [$toNatOfNat:ident])

open Lean in
/-- The value of a literal and of a negation of a signed type. -/
local macro "signed_lit " T:ident C:ident bits:num : command => do
  let size := Syntax.mkNumLit (toString (2 ^ bits.getNat))
  let toInt := mkIdent (C.getId ++ `toInt)
  let toIntOfNat := mkIdent (C.getId ++ `toInt_ofNat)
  let toIntNeg := mkIdent (C.getId ++ `toInt_neg)
  let name := mkIdent (Name.mkSimple s!"toInt_ofNat_{T.getId}")
  let nameNeg := mkIdent (Name.mkSimple s!"toInt_neg_{T.getId}")
  `(@[simp, rint_simps] theorem $name (n : Nat) :
      toInt (no_index (OfNat.ofNat n) : $T) = (n : Int).bmod $size := by
      show $toInt (OfNat.ofNat n) = _
      rw [$toIntOfNat:ident]
    @[simp, rint_simps] theorem $nameNeg (x : $T) :
      toInt (-x) = (-(toInt x)).bmod $size := by
      show $toInt (-x) = _
      rw [$toIntNeg:ident]; rfl)

unsigned_lit U8 UInt8 8
unsigned_lit U16 UInt16 16
unsigned_lit U32 UInt32 32
unsigned_lit U64 UInt64 64
signed_lit I8 Int8 8
signed_lit I16 Int16 16
signed_lit I32 Int32 32
signed_lit I64 Int64 64

@[simp, rint_simps] theorem toInt_ofNat_Usize (n : Nat) :
    toInt (no_index (OfNat.ofNat n) : Usize) = ((n % 18446744073709551616 : Nat) : Int) :=
  toInt_ofNat_U64 n

@[simp, rint_simps] theorem toInt_ofNat_Isize (n : Nat) :
    toInt (no_index (OfNat.ofNat n) : Isize) = (n : Int).bmod 18446744073709551616 :=
  toInt_ofNat_I64 n

@[simp, rint_simps] theorem toInt_neg_Isize (x : Isize) :
    toInt (-x) = (-(toInt x)).bmod 18446744073709551616 := toInt_neg_I64 x.val

/-- `Usize` reads through its field. -/
theorem toInt_Usize_val (x : Usize) : toInt x.val = toInt x := rfl

/-- `Isize` reads through its field. -/
theorem toInt_Isize_val (x : Isize) : toInt x.val = toInt x := rfl

end Commonware.RInt
