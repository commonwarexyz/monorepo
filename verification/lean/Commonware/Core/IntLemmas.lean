import Commonware.Core.Prelude
import Commonware.Core.Wp

/-!
# Integer lemmas

Every rule states its side conditions over `RInt.toInt` in `Int`, so that `omega` closes
overflow goals once the bounds of the operands are in the context (see `rint_omega`).

```text
 wp (T.add x y) Q w   =   if lo <= x + y <= hi then (forall z, z = x + y -> Q.ok z w)
                          else Q.panic                      (values read through toInt)
```
-/

namespace Commonware

namespace RInt

variable {T : Type} [RInt T]

theorem wrap_of_range (signed : Bool) (bits : Nat) (hb : 0 < bits) (i : Int)
    (h1 : lo signed bits ≤ i) (h2 : i ≤ hi signed bits) : wrap signed bits i = i := by
  obtain ⟨k, rfl⟩ : ∃ k, bits = k + 1 := ⟨bits - 1, by omega⟩
  cases signed
  · simp only [wrap, lo, hi, Bool.false_eq_true, ite_false] at *
    exact Int.emod_eq_of_lt h1 (by omega)
  · simp only [wrap, lo, hi, ite_true, Nat.add_sub_cancel] at *
    apply Int.bmod_eq_of_le
    · rw [Nat.pow_succ]; push_cast; omega
    · rw [Nat.pow_succ]; push_cast; omega

/-- `ofInt` does not wrap a value that is in range. -/
theorem toInt_ofInt_of_inRange {i : Int} (h : InRange T i) : toInt (ofInt i : T) = i := by
  rw [toInt_ofInt]; exact wrap_of_range _ _ bits_pos i h.1 h.2

/-- The value of a cast is the wrapped value of the source. -/
theorem toInt_cast {U : Type} [RInt U] (x : T) :
    toInt (cast x : U) = wrap (signed U) (bits U) (toInt x) := toInt_ofInt _

/-- A cast keeps a value that fits the target type. -/
theorem toInt_cast_of_inRange {U : Type} [RInt U] (x : T) (h : InRange U (toInt x)) :
    toInt (cast x : U) = toInt x := toInt_ofInt_of_inRange h

@[simp, rint_simps] theorem eq_iff (x y : T) : RInt.eq x y = true ↔ toInt x = toInt y := by
  simp [RInt.eq]
@[simp, rint_simps] theorem ne_iff (x y : T) : RInt.ne x y = true ↔ toInt x ≠ toInt y := by
  simp [RInt.ne]
@[simp, rint_simps] theorem lt_iff (x y : T) : RInt.lt x y = true ↔ toInt x < toInt y := by
  simp [RInt.lt]
@[simp, rint_simps] theorem le_iff (x y : T) : RInt.le x y = true ↔ toInt x ≤ toInt y := by
  simp [RInt.le]
@[simp, rint_simps] theorem gt_iff (x y : T) : RInt.gt x y = true ↔ toInt y < toInt x := by
  simp [RInt.gt]
@[simp, rint_simps] theorem ge_iff (x y : T) : RInt.ge x y = true ↔ toInt y ≤ toInt x := by
  simp [RInt.ge]
@[simp, rint_simps] theorem eq_false_iff (x y : T) :
    RInt.eq x y = false ↔ toInt x ≠ toInt y := by simp [RInt.eq]
@[simp, rint_simps] theorem ne_false_iff (x y : T) :
    RInt.ne x y = false ↔ toInt x = toInt y := by simp [RInt.ne]
@[simp, rint_simps] theorem lt_false_iff (x y : T) :
    RInt.lt x y = false ↔ toInt y ≤ toInt x := by simp [RInt.lt]
@[simp, rint_simps] theorem le_false_iff (x y : T) :
    RInt.le x y = false ↔ toInt y < toInt x := by simp [RInt.le]
@[simp, rint_simps] theorem gt_false_iff (x y : T) :
    RInt.gt x y = false ↔ toInt x ≤ toInt y := by simp [RInt.gt]
@[simp, rint_simps] theorem ge_false_iff (x y : T) :
    RInt.ge x y = false ↔ toInt x < toInt y := by simp [RInt.ge]

end RInt

namespace RInt

variable {T : Type} [RInt T] {Q : Post T} {w : World}

/-- A range check returns the unique value with the given integer, or panics. -/
@[wp_simps] theorem wp_check (i : Int) :
    wp (check i : M T) Q w =
      ((InRange T i → ∀ z : T, toInt z = i → Q.ok z w) ∧ (¬InRange T i → Q.panic)) := by
  unfold check
  by_cases h : InRange T i
  · simp only [h, ite_true, wp_pure, true_implies, not_true_eq_false, false_implies, and_true]
    apply propext
    constructor
    · intro hq z hz
      have : z = ofInt i := by rw [← hz, ofInt_toInt]
      rw [this]; exact hq
    · intro hq; exact hq _ (toInt_ofInt_of_inRange h)
  · simp [h]

@[wp_simps] theorem wp_add (x y : T) :
    wp (RInt.add x y) Q w =
      ((InRange T (toInt x + toInt y) → ∀ z : T, toInt z = toInt x + toInt y → Q.ok z w) ∧
        (¬InRange T (toInt x + toInt y) → Q.panic)) := wp_check _

@[wp_simps] theorem wp_sub (x y : T) :
    wp (RInt.sub x y) Q w =
      ((InRange T (toInt x - toInt y) → ∀ z : T, toInt z = toInt x - toInt y → Q.ok z w) ∧
        (¬InRange T (toInt x - toInt y) → Q.panic)) := wp_check _

@[wp_simps] theorem wp_mul (x y : T) :
    wp (RInt.mul x y) Q w =
      ((InRange T (toInt x * toInt y) → ∀ z : T, toInt z = toInt x * toInt y → Q.ok z w) ∧
        (¬InRange T (toInt x * toInt y) → Q.panic)) := wp_check _

@[wp_simps] theorem wp_neg (x : T) :
    wp (RInt.neg x) Q w =
      ((InRange T (-toInt x) → ∀ z : T, toInt z = -toInt x → Q.ok z w) ∧
        (¬InRange T (-toInt x) → Q.panic)) := wp_check _

end RInt

end Commonware
