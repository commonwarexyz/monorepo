import Commonware.Extracted.commonware_runtime.Funs
import Commonware.Core.Tactics

/-!
# Paged tip buffer: integers as natural numbers, and the operations of `Std`

Proofs about `tip.rs` read every `usize` as a natural number.

```text
 un x   the natural number of a usize        uz n   the usize of a natural number below 2^64
 Usize.add a b = pure (uz (un a + un b))     when the sum fits, and so on for sub, mul, div, rem
```

The operations of `core` that the extracted tip buffer calls have models in `Std`. The
namespace `TipEnv` restates each one over natural numbers, as a theorem. The buffer types are
read through the buffer laws of `Std/BufferLaws*.lean`.
-/

namespace Commonware.Proofs.PagedTip

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- The natural number a `usize` stands for. -/
abbrev un (x : Usize) : Nat := x.val.toNat

/-- The `usize` of a natural number. Only used below `2^64`. -/
abbrev uz (n : Nat) : Usize := ⟨n.toUInt64⟩

theorem toInt_un (x : Usize) : RInt.toInt x = (un x : Int) := rfl

theorem un_lt (x : Usize) : un x < 2 ^ 64 := x.val.toNat_lt

theorem un_uz (n : Nat) (h : n < 2 ^ 64) : un (uz n) = n := by
  simp only [un, Nat.toUInt64_eq, UInt64.toNat_ofNat', Nat.reducePow]
  omega

theorem uz_un (x : Usize) : uz (un x) = x := by
  cases x; simp [un, uz]

theorem un_inj {x y : Usize} (h : un x = un y) : x = y := by
  rw [← uz_un x, ← uz_un y, h]

@[simp] theorem un_zero : un (0 : Usize) = 0 := rfl

theorem inRange_iff (i : Int) : RInt.InRange Usize i ↔ 0 ≤ i ∧ i < 2 ^ 64 := by
  have hs : RInt.signed Usize = false := rfl
  have hb : RInt.bits Usize = 64 := rfl
  simp only [RInt.InRange, RInt.minVal, RInt.maxVal, RInt.lo, RInt.hi, hs, hb,
    Bool.false_eq_true, ite_false]
  omega

/-- A range check on a natural number below `2^64` returns its `usize`. -/
theorem check_nat (n : Nat) (h : n < 2 ^ 64) :
    (RInt.check (n : Int) : M Usize) = pure (uz n) := by
  have hr : RInt.InRange Usize (n : Int) := (inRange_iff _).2 ⟨by omega, by omega⟩
  simp only [RInt.check, hr, ite_true]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange hr, toInt_un, un_uz n h]

/-- A range check on an integer outside `0 .. 2^64` panics. -/
theorem check_out (i : Int) (h : ¬(0 ≤ i ∧ i < 2 ^ 64)) : (RInt.check i : M Usize) = M.panic := by
  have hr : ¬RInt.InRange Usize i := by rw [inRange_iff]; exact h
  simp only [RInt.check, hr, ite_false]

theorem uadd (a b : Usize) (h : un a + un b < 2 ^ 64) :
    Usize.add a b = pure (uz (un a + un b)) := by
  show RInt.check (RInt.toInt a + RInt.toInt b) = _
  rw [toInt_un, toInt_un, ← Int.natCast_add, check_nat _ h]

theorem uadd_panic (a b : Usize) (h : 2 ^ 64 ≤ un a + un b) : Usize.add a b = M.panic := by
  show RInt.check (RInt.toInt a + RInt.toInt b) = _
  rw [toInt_un, toInt_un]; exact check_out _ (by omega)

theorem usub (a b : Usize) (h : un b ≤ un a) : Usize.sub a b = pure (uz (un a - un b)) := by
  have := un_lt a
  show RInt.check (RInt.toInt a - RInt.toInt b) = _
  rw [toInt_un, toInt_un, ← Int.ofNat_sub h, check_nat _ (by omega)]

theorem usub_panic (a b : Usize) (h : un a < un b) : Usize.sub a b = M.panic := by
  show RInt.check (RInt.toInt a - RInt.toInt b) = _
  rw [toInt_un, toInt_un]; exact check_out _ (by omega)

theorem umul (a b : Usize) (h : un a * un b < 2 ^ 64) :
    Usize.mul a b = pure (uz (un a * un b)) := by
  show RInt.check (RInt.toInt a * RInt.toInt b) = _
  rw [toInt_un, toInt_un, ← Int.natCast_mul, check_nat _ h]

theorem udiv (a b : Usize) (h : un b ≠ 0) : Usize.div a b = pure (uz (un a / un b)) := by
  have ha := un_lt a
  have hb : RInt.toInt b ≠ 0 := by rw [toInt_un]; omega
  show RInt.div a b = _
  simp only [RInt.div, hb, ite_false]
  rw [toInt_un, toInt_un, Int.tdiv_eq_ediv_of_nonneg (by omega), ← Int.natCast_ediv]
  exact check_nat _ (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) ha)

theorem urem (a b : Usize) (h : un b ≠ 0) : Usize.rem a b = pure (uz (un a % un b)) := by
  have ha := un_lt a
  have hb : RInt.toInt b ≠ 0 := by rw [toInt_un]; omega
  have hmin : ¬(RInt.toInt a = RInt.minVal Usize ∧ RInt.toInt b = -1) := by
    rw [toInt_un b]; omega
  have hlt : un a % un b < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.mod_le _ _) ha
  have hmod : Int.tmod (RInt.toInt a) (RInt.toInt b) = ((un a % un b : Nat) : Int) := by
    rw [toInt_un a, toInt_un b, Int.tmod_eq_emod_of_nonneg (by omega), Int.natCast_emod]
  show RInt.rem a b = _
  simp only [RInt.rem, hb, hmin, ite_false, hmod]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange ((inRange_iff _).2 ⟨by omega, by omega⟩), toInt_un,
    un_uz _ hlt]

theorem ult (a b : Usize) : Usize.lt a b = decide (un a < un b) := by
  simp [Usize.lt, RInt.lt, toInt_un]

theorem ugt (a b : Usize) : Usize.gt a b = decide (un b < un a) := by
  simp [Usize.gt, RInt.gt, toInt_un]

theorem ule (a b : Usize) : Usize.le a b = decide (un a ≤ un b) := by
  simp [Usize.le, RInt.le, toInt_un]

theorem ubeq (a b : Usize) : (a == b) = decide (un a = un b) := by
  by_cases h : a = b
  · subst h; simp
  · have : un a ≠ un b := fun h' => h (un_inj h')
    simp [h, this]

/-- The cast `usize as u64` keeps the number. -/
theorem toU64_toNat (a : Usize) : (Usize.toU64 a).toNat = un a := by
  show (RInt.ofInt (RInt.toInt a) : U64).toNat = un a
  have h : (RInt.ofInt (RInt.toInt a) : U64) = a.val := RInt.ofInt_toInt (T := U64) a.val
  rw [h]

theorem toU64_eq (a : Usize) : Usize.toU64 a = a.val :=
  RInt.ofInt_toInt (T := U64) a.val

/-- The length of a slice of fewer than `2^64` elements. -/
theorem un_raw_len {T : Type} (a : Array T) (h : a.size < 2 ^ 64) :
    un (core.slice.raw_len a) = a.size := un_uz _ h


/-- A panic ends the computation: nothing bound after it runs. -/
@[simp] theorem panic_bind {α β : Type} (f : α → M β) : (M.panic : M α) >>= f = M.panic :=
  M.ext fun _ => rfl

@[simp] theorem panic_map {α β : Type} (f : α → β) : f <$> (M.panic : M α) = M.panic :=
  M.ext fun _ => rfl

/-- The least multiple of `b` that is at least `a`, for `b > 0`. -/
def nextMul (a b : Nat) : Nat := if a % b = 0 then a else a + (b - a % b)

theorem le_nextMul (a b : Nat) : a ≤ nextMul a b := by
  unfold nextMul; split <;> omega

theorem nextMul_mod (a b : Nat) (hb : 0 < b) : nextMul a b % b = 0 := by
  unfold nextMul
  split
  · assumption
  · have hlt := Nat.mod_lt a hb
    have h1 : a + (b - a % b) = (a - a % b) + b := by have := Nat.mod_le a b; omega
    rw [h1, Nat.add_mod_right]
    have h2 : a - a % b = b * (a / b) := by have := Nat.div_add_mod a b; omega
    rw [h2, Nat.mul_mod_right]

theorem nextMul_lt (a b : Nat) (hb : 0 < b) : nextMul a b < a + b := by
  unfold nextMul
  split
  · omega
  · have := Nat.mod_lt a hb; omega

/-- A multiple of `b` that is at least `a` is at least `nextMul a b`. -/
theorem nextMul_le (a b c : Nat) (hb : 0 < b) (hc : c % b = 0) (hac : a ≤ c) :
    nextMul a b ≤ c := by
  have hm := nextMul_mod a b hb
  have hlt := nextMul_lt a b hb
  rcases Nat.lt_or_ge c (nextMul a b) with h | h
  · exfalso
    have h1 := Nat.div_add_mod c b
    have h2 := Nat.div_add_mod (nextMul a b) b
    rw [hc] at h1; rw [hm] at h2
    have h3 : c / b < nextMul a b / b := by
      apply Nat.lt_of_mul_lt_mul_left (a := b); omega
    have h4 : b * (c / b + 1) ≤ b * (nextMul a b / b) := Nat.mul_le_mul_left b h3
    rw [Nat.mul_add, Nat.mul_one] at h4
    omega
  · exact h

/-! ## Operations with a model in `Std`, in the form the proofs use -/

namespace TipEnv

/-- `usize::checked_add` is `None` on overflow. -/
theorem checked_add (a b : Usize) : core.num.Usize.checked_add a b =
    pure (if un a + un b < 2 ^ 64 then some (uz (un a + un b)) else none) := rfl

/-- `usize::is_multiple_of`. Zero is a multiple only of zero. -/
theorem is_multiple_of (a b : Usize) : core.num.Usize.is_multiple_of a b =
    pure (if un b = 0 then decide (un a = 0) else decide (un a % un b = 0)) := by
  have h0 : (b.val = 0) ↔ un b = 0 := by
    constructor
    · intro h; show b.val.toNat = 0; rw [h]; rfl
    · intro h; exact UInt64.toNat_inj.mp h
  have ha : (a.val == 0) = decide (un a = 0) := by
    by_cases h : a.val = 0
    · have : un a = 0 := by show a.val.toNat = 0; rw [h]; rfl
      simp [h, this]
    · have : ¬un a = 0 := fun hc => h (UInt64.toNat_inj.mp hc)
      simp [h, this]
  have hm : (a.val % b.val == 0) = decide (un a % un b = 0) := by
    have hmod : (a.val % b.val).toNat = un a % un b := UInt64.toNat_mod a.val b.val
    by_cases h : a.val % b.val = 0
    · have : un a % un b = 0 := by rw [← hmod, h]; rfl
      simp [h, this]
    · have : ¬un a % un b = 0 := fun hc => h (UInt64.toNat_inj.mp (by rw [hmod, hc]; rfl))
      simp [h, this]
  unfold core.num.Usize.is_multiple_of
  by_cases hb : un b = 0
  · simp only [h0.2 hb, hb, ite_true, ha]
  · have hb' : ¬b.val = 0 := fun hc => hb (h0.1 hc)
    simp only [hb', hb, ite_false, hm]

/-- `usize::saturating_sub` stops at zero. -/
theorem saturating_sub (a b : Usize) :
    core.num.Usize.saturating_sub a b = pure (uz (un a - un b)) := by
  unfold core.num.Usize.saturating_sub
  congr 1
  apply un_inj
  have ha := un_lt a
  rw [un_uz _ (by omega)]
  by_cases h : b.val ≤ a.val
  · have hle := UInt64.le_iff_toNat_le.mp h
    simp only [h, ite_true]
    show (a.val - b.val).toNat = _
    rw [UInt64.toNat_sub_of_le _ _ h]
  · have hlt : ¬b.val.toNat ≤ a.val.toNat := fun hc => h (UInt64.le_iff_toNat_le.mpr hc)
    simp only [h, ite_false]
    show (a.val - a.val).toNat = _
    have : un a - un b = 0 := by show a.val.toNat - b.val.toNat = 0; omega
    rw [this]; simp

/-- `usize::checked_next_multiple_of`: the least multiple of `rhs` at or above `self`.
`None` when `rhs` is zero or the result overflows. -/
theorem checked_next_multiple_of (a b : Usize) :
    core.num.Usize.checked_next_multiple_of a b =
      pure (if un b = 0 then none
        else if nextMul (un a) (un b) < 2 ^ 64 then some (uz (nextMul (un a) (un b)))
        else none) := by
  have h0 : (b.val = 0) ↔ un b = 0 := by
    constructor
    · intro h; show b.val.toNat = 0; rw [h]; rfl
    · intro h; exact UInt64.toNat_inj.mp h
  unfold core.num.Usize.checked_next_multiple_of
  by_cases hb : un b = 0
  · simp only [h0.2 hb, hb, ite_true]
  · have hb' : ¬b.val = 0 := fun hc => hb (h0.1 hc)
    simp only [hb', hb, ite_false]
    rfl

/-- `<[T]>::split_at` panics when `mid > len`. -/
theorem split_at {T : Type} (a : Array T) (mid : Usize) : core.slice.Slice.split_at a mid =
    if un mid ≤ a.size then pure (a.extract 0 (un mid), a.extract (un mid) a.size)
    else M.panic := rfl

end TipEnv


/-- `mem::replace` returns the old value and stores the new one. -/
theorem replace_eq' {T : Type} (dest src : T) : core.mem.replace dest src = pure (dest, src) :=
  rfl

end Commonware.Proofs.PagedTip

