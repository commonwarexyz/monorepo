import Commonware.Extracted.commonware_runtime.Funs
import Commonware.Core.Tactics

/-!
# Integer facts for the paged reader proofs

Checked operations of extracted code as equations over natural numbers.

```text
 Usize.add x y = pure (usz (x + y))        when x + y < 2^64      (values read as Nat)
 Usize.sub x y = pure (usz (x - y))        when y <= x
 Usize.mul x y = pure (usz (x * y))        when x * y < 2^64
 U64.div x y   = pure (u64 (x / y))        when y != 0
```

An equation says more than a `wp` fact: the operation does not panic, has no effect and returns
this value. Every lemma here is about `Core` definitions only.
-/

namespace Commonware.Proofs.PagedRead

open Commonware

/-- A natural number as a `usize`. Exact below `2^64`. -/
def usz (n : Nat) : Usize := ⟨n.toUInt64⟩

/-- The value of a `usize`. -/
abbrev Usize.n (x : Usize) : Nat := x.val.toNat

theorem toNat_toUInt64 {n : Nat} (h : n < 2 ^ 64) : n.toUInt64.toNat = n := by
  simp [Nat.toUInt64]
  omega

@[simp] theorem usz_n {n : Nat} (h : n < 2 ^ 64) : (usz n).val.toNat = n := toNat_toUInt64 h

theorem usize_lt (x : Usize) : x.val.toNat < 2 ^ 64 := x.val.toNat_lt

@[simp] theorem u64_zero_n : (0 : U64).toNat = 0 := rfl
@[simp] theorem u64_one_n : (1 : U64).toNat = 1 := rfl
@[simp] theorem usize_zero_n : (0 : Usize).val.toNat = 0 := rfl
@[simp] theorem usize_one_n : (1 : Usize).val.toNat = 1 := rfl

theorem usize_ext {x y : Usize} (h : x.val.toNat = y.val.toNat) : x = y := by
  cases x; cases y
  simp only [Usize.mk.injEq]
  exact UInt64.toNat_inj.mp h

@[simp] theorem usz_val (x : Usize) : usz x.val.toNat = x := usize_ext (usz_n (usize_lt x))

theorem u64_ext {x y : U64} (h : x.toNat = y.toNat) : x = y := UInt64.toNat_inj.mp h

@[simp] theorem u64_toNat_toUInt64 (x : U64) : x.toNat.toUInt64 = x :=
  u64_ext (toNat_toUInt64 x.toNat_lt)

theorem toInt_usize (x : Usize) : RInt.toInt x = (x.val.toNat : Int) := rfl
theorem toInt_u64 (x : U64) : RInt.toInt x = (x.toNat : Int) := rfl

/-- A range check of a natural number below `2^64` returns that number. -/
theorem check_usize {i : Int} {n : Nat} (hi : i = n) (h : n < 2 ^ 64) :
    (RInt.check i : M Usize) = pure (usz n) := by
  subst hi
  have hr : RInt.InRange Usize (n : Int) := by
    show (0 : Int) ≤ (n : Int) ∧ (n : Int) ≤ 2 ^ 64 - 1
    omega
  rw [RInt.check, ite_eq_left hr]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange hr, toInt_usize, usz_n h]

theorem check_u64 {i : Int} {n : Nat} (hi : i = n) (h : n < 2 ^ 64) :
    (RInt.check i : M U64) = pure n.toUInt64 := by
  subst hi
  have hr : RInt.InRange U64 (n : Int) := by
    show (0 : Int) ≤ (n : Int) ∧ (n : Int) ≤ 2 ^ 64 - 1
    omega
  rw [RInt.check, ite_eq_left hr]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange hr, toInt_u64, toNat_toUInt64 h]

/-- A range check of a number outside the type panics. -/
theorem check_usize_panic {i : Int} (h : i < 0 ∨ 2 ^ 64 ≤ i) :
    (RInt.check i : M Usize) = M.panic := by
  have hr : ¬ RInt.InRange Usize i := by
    show ¬ ((0 : Int) ≤ i ∧ i ≤ 2 ^ 64 - 1)
    omega
  rw [RInt.check, ite_eq_right hr]

theorem check_u64_panic {i : Int} (h : i < 0 ∨ 2 ^ 64 ≤ i) :
    (RInt.check i : M U64) = M.panic := by
  have hr : ¬ RInt.InRange U64 i := by
    show ¬ ((0 : Int) ≤ i ∧ i ≤ 2 ^ 64 - 1)
    omega
  rw [RInt.check, ite_eq_right hr]

/-! ## Checked operations on `usize` -/

theorem usize_add_eq {x y : Usize} (h : x.val.toNat + y.val.toNat < 2 ^ 64) :
    Usize.add x y = pure (usz (x.val.toNat + y.val.toNat)) :=
  check_usize (by simp only [toInt_usize]; omega) h

theorem usize_add_panic {x y : Usize} (h : 2 ^ 64 ≤ x.val.toNat + y.val.toNat) :
    Usize.add x y = M.panic :=
  check_usize_panic (by simp only [toInt_usize]; omega)

theorem usize_sub_eq {x y : Usize} (h : y.val.toNat ≤ x.val.toNat) :
    Usize.sub x y = pure (usz (x.val.toNat - y.val.toNat)) :=
  check_usize (by simp only [toInt_usize]; omega) (by have := usize_lt x; omega)

theorem usize_sub_panic {x y : Usize} (h : x.val.toNat < y.val.toNat) :
    Usize.sub x y = M.panic :=
  check_usize_panic (by simp only [toInt_usize]; omega)

theorem usize_mul_eq {x y : Usize} (h : x.val.toNat * y.val.toNat < 2 ^ 64) :
    Usize.mul x y = pure (usz (x.val.toNat * y.val.toNat)) :=
  check_usize (by simp only [toInt_usize]; exact (Int.natCast_mul _ _).symm) h

theorem usize_div_eq {x y : Usize} (h : y.val.toNat ≠ 0) :
    Usize.div x y = pure (usz (x.val.toNat / y.val.toNat)) := by
  have hy : ¬ RInt.toInt y = 0 := by simp only [toInt_usize]; omega
  show (if RInt.toInt y = 0 then M.panic else RInt.check _) = _
  rw [ite_eq_right hy]
  refine check_usize ?_ (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) (usize_lt x))
  simp only [toInt_usize]
  exact (Int.natCast_ediv _ _ ▸ Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg _))

/-! ## Checked operations on `u64` -/

theorem u64_add_eq {x y : U64} (h : x.toNat + y.toNat < 2 ^ 64) :
    U64.add x y = pure (x.toNat + y.toNat).toUInt64 :=
  check_u64 (by simp only [toInt_u64]; omega) h

theorem u64_sub_eq {x y : U64} (h : y.toNat ≤ x.toNat) :
    U64.sub x y = pure (x.toNat - y.toNat).toUInt64 :=
  check_u64 (by simp only [toInt_u64]; omega) (by have := x.toNat_lt; omega)

theorem u64_sub_panic {x y : U64} (h : x.toNat < y.toNat) : U64.sub x y = M.panic :=
  check_u64_panic (by simp only [toInt_u64]; omega)

theorem u64_div_eq {x y : U64} (h : y.toNat ≠ 0) :
    U64.div x y = pure (x.toNat / y.toNat).toUInt64 := by
  have hy : ¬ RInt.toInt y = 0 := by simp only [toInt_u64]; omega
  show (if RInt.toInt y = 0 then M.panic else RInt.check _) = _
  rw [ite_eq_right hy]
  refine check_u64 ?_ (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) x.toNat_lt)
  simp only [toInt_u64]
  exact (Int.natCast_ediv _ _ ▸ Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg _))

theorem u64_rem_eq {x y : U64} (h : y.toNat ≠ 0) :
    U64.rem x y = pure (x.toNat % y.toNat).toUInt64 := by
  have hy : ¬ RInt.toInt y = 0 := by simp only [toInt_u64]; omega
  have hm : ¬ (RInt.toInt x = RInt.minVal U64 ∧ RInt.toInt y = -1) := by
    simp only [toInt_u64]; omega
  show (if RInt.toInt y = 0 then M.panic
    else if RInt.toInt x = RInt.minVal U64 ∧ RInt.toInt y = -1 then M.panic
    else pure (RInt.ofInt (Int.tmod (RInt.toInt x) (RInt.toInt y)))) = _
  rw [ite_eq_right hy, ite_eq_right hm]
  congr 1
  apply RInt.toInt_inj.mp
  have hlt : x.toNat % y.toNat < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.mod_le _ _) x.toNat_lt
  have hr : RInt.InRange U64 (Int.tmod (RInt.toInt x) (RInt.toInt y)) := by
    simp only [toInt_u64, Int.tmod_eq_emod_of_nonneg (Int.natCast_nonneg _)]
    show (0 : Int) ≤ (x.toNat : Int) % (y.toNat : Int) ∧
      (x.toNat : Int) % (y.toNat : Int) ≤ 2 ^ 64 - 1
    omega
  rw [RInt.toInt_ofInt_of_inRange hr]
  show (x.toNat : Int).tmod (y.toNat : Int) = (((x.toNat % y.toNat).toUInt64).toNat : Int)
  rw [toNat_toUInt64 hlt, Int.tmod_eq_emod_of_nonneg (Int.natCast_nonneg _)]
  omega

/-! ## Comparisons and casts -/

theorem usize_lt_eq (x y : Usize) : Usize.lt x y = decide (x.val.toNat < y.val.toNat) := by
  simp only [Usize.lt, RInt.lt, toInt_usize, Int.ofNat_lt]

theorem usize_ge_eq (x y : Usize) : Usize.ge x y = decide (y.val.toNat ≤ x.val.toNat) := by
  simp only [Usize.ge, RInt.ge, toInt_usize, ge_iff_le, Int.ofNat_le]

theorem usize_gt_eq (x y : Usize) : Usize.gt x y = decide (y.val.toNat < x.val.toNat) := by
  simp only [Usize.gt, RInt.gt, toInt_usize, gt_iff_lt, Int.ofNat_lt]

theorem u64_ge_eq (x y : U64) : U64.ge x y = decide (y.toNat ≤ x.toNat) := by
  simp only [U64.ge, RInt.ge, toInt_u64, ge_iff_le, Int.ofNat_le]

theorem u64_gt_eq (x y : U64) : U64.gt x y = decide (y.toNat < x.toNat) := by
  simp only [U64.gt, RInt.gt, toInt_u64, gt_iff_lt, Int.ofNat_lt]

theorem usize_beq_eq (x y : Usize) : (x == y) = decide (x.val.toNat = y.val.toNat) := by
  by_cases h : x = y
  · subst h; simp
  · have : x.val.toNat ≠ y.val.toNat := fun e => h (usize_ext e)
    simp [h, this]

theorem u64_beq_eq (x y : U64) : (x == y) = decide (x.toNat = y.toNat) := by
  by_cases h : x = y
  · subst h; simp
  · have : x.toNat ≠ y.toNat := fun e => h (u64_ext e)
    simp [h, this]

@[simp] theorem usize_toU64 (x : Usize) : Usize.toU64 x = x.val := by
  apply u64_ext
  have h := RInt.toInt_cast_of_inRange (U := U64) x (RInt.inRange_toInt (T := Usize) x)
  simp only [toInt_usize, toInt_u64] at h
  exact Int.ofNat_inj.mp h

@[simp] theorem u64_toUsize (x : U64) : U64.toUsize x = ⟨x⟩ := by
  apply usize_ext
  have h := RInt.toInt_cast_of_inRange (U := Usize) x (RInt.inRange_toInt (T := U64) x)
  simp only [toInt_usize, toInt_u64] at h
  exact Int.ofNat_inj.mp h

theorem u16_toUsize (x : U16) : (U16.toUsize x).val.toNat = x.toNat := by
  have hr : RInt.InRange Usize (RInt.toInt x) := by
    have := x.toNat_lt
    show (0 : Int) ≤ (x.toNat : Int) ∧ (x.toNat : Int) ≤ 2 ^ 64 - 1
    omega
  have h := RInt.toInt_cast_of_inRange (U := Usize) x hr
  simp only [toInt_usize] at h
  exact Int.ofNat_inj.mp h

/-- `compare` on `u64` is greater exactly when the number is. -/
theorem u64_compare_gt (a b : U64) :
    (compare a b == Ordering.gt) = decide (b.toNat < a.toNat) := by
  simp only [compare, compareOfLessAndEq, UInt64.lt_iff_toNat_lt]
  by_cases h1 : a.toNat < b.toNat
  · simp [h1]; omega
  · by_cases h2 : a = b
    · subst h2; simp
    · have : a.toNat ≠ b.toNat := fun e => h2 (UInt64.toNat_inj.mp e)
      simp [h1, h2]; omega

/-- `Ord::max` on `usize` is the larger number. -/
theorem usize_max_eq (a b : Usize) :
    core.cmp.Ord.max (Self := Usize) a b = pure (usz (max a.val.toNat b.val.toNat)) := by
  show pure (if (compare a b == Ordering.gt) = true then a else b) = _
  congr 1
  have hc : (compare a b == Ordering.gt) = decide (b.val.toNat < a.val.toNat) :=
    u64_compare_gt a.val b.val
  rw [hc]
  apply usize_ext
  have ha := usize_lt a
  have hb := usize_lt b
  by_cases h : b.val.toNat < a.val.toNat
  · rw [usz_n (by omega)]
    simp [h]; omega
  · rw [usz_n (by omega)]
    simp [h]; omega

/-- `Ord::min` on `u64` is the smaller number. -/
theorem u64_min_eq (a b : U64) :
    core.cmp.Ord.min (Self := U64) a b = pure (min a.toNat b.toNat).toUInt64 := by
  show pure (if (compare a b == Ordering.gt) = true then b else a) = _
  congr 1
  rw [u64_compare_gt]
  apply u64_ext
  have ha := a.toNat_lt
  have hb := b.toNat_lt
  by_cases h : b.toNat < a.toNat
  · rw [toNat_toUInt64 (by omega)]
    simp [h]; omega
  · rw [toNat_toUInt64 (by omega)]
    simp [h]; omega

/-- Wrapping operations on `u64` that do not wrap. -/
theorem u64_add_val {a b : U64} (h : a.toNat + b.toNat < 2 ^ 64) :
    a + b = (a.toNat + b.toNat).toUInt64 := by
  apply u64_ext
  rw [toNat_toUInt64 h, UInt64.toNat_add]
  exact Nat.mod_eq_of_lt h

theorem u64_mul_val {a b : U64} (h : a.toNat * b.toNat < 2 ^ 64) :
    a * b = (a.toNat * b.toNat).toUInt64 := by
  apply u64_ext
  rw [toNat_toUInt64 h, UInt64.toNat_mul]
  exact Nat.mod_eq_of_lt h

/-! ## Operations of `Std` in the form the proofs use -/

open commonware_runtime.iobuf.buf (IoBuf)

/-- `From<T> for T` is the identity. The error conversion of `?` reaches it. -/
theorem from_self {T : Type} (x : T) : core.convert.From.«from» (Self := T) (T := T) x = pure x :=
  rfl

/-- `usize::saturating_sub` is subtraction of natural numbers. -/
@[simp] theorem usize_saturating_sub (a b : Usize) :
    core.num.Usize.saturating_sub a b = pure (usz (a.val.toNat - b.val.toNat)) := by
  unfold core.num.Usize.saturating_sub
  congr 1
  apply usize_ext
  have ha := usize_lt a
  rw [usz_n (by omega)]
  by_cases h : b.val ≤ a.val
  · have h' : b.val.toNat ≤ a.val.toNat := UInt64.le_iff_toNat_le.mp h
    simp only [h, ite_true]
    rw [UInt64.toNat_sub_of_le _ _ h]
  · have h' : ¬ b.val.toNat ≤ a.val.toNat := fun hle => h (UInt64.le_iff_toNat_le.mpr hle)
    simp only [h, ite_false]
    rw [UInt64.sub_self]
    show (0 : UInt64).toNat = _
    simp
    omega

/-- The quotient rounded up, in the two forms the proofs use. -/
theorem nat_div_ceil (a b : Nat) (hb : 0 < b) :
    (a + b - 1) / b = a / b + (if a % b = 0 then 0 else 1) := by
  have hd := Nat.div_add_mod a b
  have hm := Nat.mod_lt a hb
  have hc : a / b * b = b * (a / b) := Nat.mul_comm _ _
  by_cases hr : a % b = 0
  · rw [ite_eq_left hr, Nat.add_zero]
    exact Nat.div_eq_of_lt_le (by omega) (by rw [Nat.succ_mul]; omega)
  · rw [ite_eq_right hr]
    exact Nat.div_eq_of_lt_le (by rw [Nat.succ_mul]; omega)
      (by rw [Nat.succ_mul, Nat.succ_mul]; omega)

/-- `usize::div_ceil` panics on a zero divisor and rounds the quotient up. -/
theorem usize_div_ceil (a b : Usize) :
    core.num.Usize.div_ceil a b =
      if b.val.toNat = 0 then M.panic
      else pure (usz ((a.val.toNat + b.val.toNat - 1) / b.val.toNat)) := by
  unfold core.num.Usize.div_ceil
  have ha := usize_lt a
  by_cases hz : b.val = 0
  · have hz' : b.val.toNat = 0 := by rw [hz]; rfl
    rw [ite_eq_left hz, ite_eq_left hz']
  · have hz' : ¬ b.val.toNat = 0 := fun h => hz (UInt64.toNat_inj.mp h)
    rw [ite_eq_right hz, ite_eq_right hz']
    congr 1
    apply usize_ext
    have hpos : 0 < b.val.toNat := Nat.pos_of_ne_zero hz'
    have hdle := Nat.div_le_self a.val.toNat b.val.toNat
    have hceil := nat_div_ceil a.val.toNat b.val.toNat hpos
    by_cases hr : a.val.toNat % b.val.toNat = 0
    · have hr' : a.val % b.val = 0 := UInt64.toNat_inj.mp (by rw [UInt64.toNat_mod]; exact hr)
      rw [ite_eq_left hr] at hceil
      rw [usz_n (by omega), hceil, Nat.add_zero, ite_eq_left hr', UInt64.add_zero,
        UInt64.toNat_div]
    · have hr' : ¬ a.val % b.val = 0 := fun h => hr (by
        have := congrArg UInt64.toNat h
        rwa [UInt64.toNat_mod] at this)
      have hb2 : 2 ≤ b.val.toNat := by
        rcases Nat.lt_or_ge b.val.toNat 2 with h | h
        · have : b.val.toNat = 1 := by omega
          rw [this, Nat.mod_one] at hr
          exact absurd rfl hr
        · exact h
      have hhalf : a.val.toNat / b.val.toNat ≤ a.val.toNat / 2 :=
        Nat.div_le_div_left hb2 (by decide)
      rw [ite_eq_right hr] at hceil
      rw [usz_n (by omega), hceil, ite_eq_right hr', UInt64.toNat_add, UInt64.toNat_div]
      show (a.val.toNat / b.val.toNat + 1) % 2 ^ 64 = _
      exact Nat.mod_eq_of_lt (by omega)

/-- `&a[..]` is the whole slice. -/
@[simp] theorem index_full (a : Array U8) (r : core.ops.range.RangeFull) :
    core.ops.index.Index.index (Self := Array U8) (Idx := core.ops.range.RangeFull) a r =
      pure a := rfl

end Commonware.Proofs.PagedRead
