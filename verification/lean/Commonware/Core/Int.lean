import Commonware.Core.Monad

/-!
# Rust integers

```text
 Rust            Lean     carrier
 u8 .. u64       U8..U64  UInt8..UInt64          (abbrev)
 i8 .. i64       I8..I64  Int8..Int64            (abbrev)
 usize, isize    Usize, Isize   structure over UInt64, Int64 (64-bit target)
```

Every type is an instance of `Commonware.RInt`, which maps it to the mathematical integers.
Checked operations compute in `Int` and panic when the result leaves the range of the type.
Proofs reason about `RInt.toInt` with `omega`.
-/

namespace Commonware

/-- Smallest value of an integer type with the given sign and width. -/
def RInt.lo (signed : Bool) (bits : Nat) : Int := if signed then -(2 ^ (bits - 1)) else 0

/-- Largest value of an integer type with the given sign and width. -/
def RInt.hi (signed : Bool) (bits : Nat) : Int :=
  if signed then 2 ^ (bits - 1) - 1 else 2 ^ bits - 1

/-- Reduction of an integer into the range of a type, as a Rust `as` cast does. -/
def RInt.wrap (signed : Bool) (bits : Nat) (i : Int) : Int :=
  if signed then i.bmod (2 ^ bits) else i % 2 ^ bits

/--
A Rust integer type.

`toInt` is the value. `ofInt` wraps into the range. The laws make `toInt` a bijection with
the interval `[lo, hi]`.
-/
class RInt (T : Type) where
  bits : Nat
  signed : Bool
  toInt : T → Int
  ofInt : Int → T
  bits_pos : 0 < bits
  lo_le_toInt : ∀ x, RInt.lo signed bits ≤ toInt x
  toInt_le_hi : ∀ x, toInt x ≤ RInt.hi signed bits
  toInt_ofInt : ∀ i, toInt (ofInt i) = RInt.wrap signed bits i
  ofInt_toInt : ∀ x, ofInt (toInt x) = x

namespace RInt

variable {T : Type} [RInt T]

/-- Smallest value of `T`. -/
def minVal (T : Type) [RInt T] : Int := lo (signed T) (bits T)

/-- Largest value of `T`. -/
def maxVal (T : Type) [RInt T] : Int := hi (signed T) (bits T)

/-- Whether an integer is a value of `T`. -/
def InRange (T : Type) [RInt T] (i : Int) : Prop := minVal T ≤ i ∧ i ≤ maxVal T

instance (T : Type) [RInt T] (i : Int) : Decidable (InRange T i) :=
  inferInstanceAs (Decidable (_ ∧ _))

/-- The value `i` as a `T`, or a panic when it is out of range. -/
def check (i : Int) : M T := if InRange T i then pure (ofInt i) else M.panic

/-- Checked addition. Panics on overflow. -/
def add (x y : T) : M T := check (toInt x + toInt y)

/-- Checked subtraction. Panics on overflow. -/
def sub (x y : T) : M T := check (toInt x - toInt y)

/-- Checked multiplication. Panics on overflow. -/
def mul (x y : T) : M T := check (toInt x * toInt y)

/-- Checked negation. Panics on overflow. -/
def neg (x : T) : M T := check (-toInt x)

/-- Division rounding toward zero. Panics on a zero divisor and on `MIN / -1`. -/
def div (x y : T) : M T :=
  if toInt y = 0 then M.panic else check (Int.tdiv (toInt x) (toInt y))

/-- Remainder with the sign of the dividend. Panics on a zero divisor and on `MIN % -1`. -/
def rem (x y : T) : M T :=
  if toInt y = 0 then M.panic
  else if toInt x = minVal T ∧ toInt y = -1 then M.panic
  else pure (ofInt (Int.tmod (toInt x) (toInt y)))

/-- Shift left. Panics when the amount is negative or at least the width. High bits drop. -/
def shl {S : Type} [RInt S] (x : T) (s : S) : M T :=
  if 0 ≤ toInt s ∧ toInt s < bits T then pure (ofInt (toInt x * 2 ^ (toInt s).toNat))
  else M.panic

/-- Shift right, arithmetic for signed types. Panics like `shl`. -/
def shr {S : Type} [RInt S] (x : T) (s : S) : M T :=
  if 0 ≤ toInt s ∧ toInt s < bits T then pure (ofInt (toInt x / 2 ^ (toInt s).toNat))
  else M.panic

/-- A Rust `as` cast between integer types: truncate or sign extend. -/
def cast {U : Type} [RInt U] (x : T) : U := ofInt (toInt x)

def eq (x y : T) : Bool := decide (toInt x = toInt y)
def ne (x y : T) : Bool := decide (toInt x ≠ toInt y)
def lt (x y : T) : Bool := decide (toInt x < toInt y)
def le (x y : T) : Bool := decide (toInt x ≤ toInt y)
def gt (x y : T) : Bool := decide (toInt x > toInt y)
def ge (x y : T) : Bool := decide (toInt x ≥ toInt y)

/-- Three-way comparison, as `Ord::cmp` on integers. -/
def cmp (x y : T) : Ordering := compare (toInt x) (toInt y)

theorem toInt_inj {x y : T} : toInt x = toInt y ↔ x = y :=
  ⟨fun h => by rw [← ofInt_toInt x, ← ofInt_toInt y, h], fun h => h ▸ rfl⟩

theorem inRange_toInt (x : T) : InRange T (toInt x) := ⟨lo_le_toInt x, toInt_le_hi x⟩

end RInt

end Commonware
