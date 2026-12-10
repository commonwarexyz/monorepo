import Commonware.Core.IntConst

/-!
# Division, remainder and shifts

```text
 unsigned x / y   panics iff y = 0.  Result z with  z = x / y   (floor, no overflow)
 unsigned x % y   panics iff y = 0.  Result z with  z = x % y,  0 <= z < y
 signed           Int.tdiv and Int.tmod, plus the MIN / -1 and MIN % -1 panics
```
-/

namespace Commonware.RInt

variable {T : Type} [RInt T] {Q : Post T} {w : World}

/-- The values of an unsigned type are not negative. -/
theorem toInt_nonneg (hs : signed T = false) (x : T) : 0 ≤ toInt x := by
  have h := lo_le_toInt x
  simpa [lo, hs] using h

theorem wp_div (x y : T) :
    wp (RInt.div x y) Q w =
      ((toInt y = 0 → Q.panic) ∧
        (toInt y ≠ 0 → wp (check (Int.tdiv (toInt x) (toInt y)) : M T) Q w)) := by
  unfold RInt.div
  by_cases h : toInt y = 0 <;> simp [h]

theorem wp_rem (x y : T) :
    wp (RInt.rem x y) Q w =
      ((toInt y = 0 → Q.panic) ∧
        (toInt y ≠ 0 →
          ((toInt x = minVal T ∧ toInt y = -1 → Q.panic) ∧
            (¬(toInt x = minVal T ∧ toInt y = -1) →
              Q.ok (ofInt (Int.tmod (toInt x) (toInt y))) w)))) := by
  unfold RInt.rem
  by_cases h : toInt y = 0
  · simp [h]
  · by_cases h' : toInt x = minVal T ∧ toInt y = -1 <;> simp [h, h']

/-- Unsigned division: the only panic is a zero divisor. -/
theorem wp_div_unsigned (hs : signed T = false) (x y : T) :
    wp (RInt.div x y) Q w =
      ((toInt y = 0 → Q.panic) ∧
        (toInt y ≠ 0 → ∀ z : T, toInt z = toInt x / toInt y → Q.ok z w)) := by
  have hx := toInt_nonneg hs x
  have hy := toInt_nonneg hs y
  have hhi := toInt_le_hi x
  have hrange : InRange T (toInt x / toInt y) := by
    refine ⟨?_, Int.le_trans (Int.ediv_le_self _ hx) hhi⟩
    have : lo (signed T) (bits T) = 0 := by simp [lo, hs]
    show lo (signed T) (bits T) ≤ _
    rw [this]; exact Int.ediv_nonneg hx hy
  rw [wp_div, Int.tdiv_eq_ediv_of_nonneg hx, wp_check]
  simp [hrange]

/-- Unsigned remainder: the only panic is a zero divisor. -/
theorem wp_rem_unsigned (hs : signed T = false) (x y : T) :
    wp (RInt.rem x y) Q w =
      ((toInt y = 0 → Q.panic) ∧
        (toInt y ≠ 0 → ∀ z : T, toInt z = toInt x % toInt y → Q.ok z w)) := by
  have hx := toInt_nonneg hs x
  have hy := toInt_nonneg hs y
  have hmin : minVal T = 0 := by simp [minVal, lo, hs]
  rw [wp_rem]
  apply propext
  refine and_congr Iff.rfl (imp_congr_right fun h0 => ?_)
  have hpos : 0 < toInt y := by omega
  have hrange : InRange T (toInt x % toInt y) := by
    refine ⟨?_, ?_⟩
    · rw [hmin]; exact Int.emod_nonneg _ h0
    · have := Int.emod_lt_of_pos (toInt x) hpos
      have := toInt_le_hi y
      show _ ≤ hi (signed T) (bits T)
      omega
  have hne : ¬(toInt x = minVal T ∧ toInt y = -1) := by omega
  rw [Int.tmod_eq_emod_of_nonneg hx]
  constructor
  · intro h z hz
    have : z = ofInt (toInt x % toInt y) := by rw [← hz, ofInt_toInt]
    rw [this]; exact h.2 hne
  · intro h
    exact ⟨fun h' => absurd h' hne, fun _ => h _ (toInt_ofInt_of_inRange hrange)⟩

theorem wp_shl {S : Type} [RInt S] (x : T) (s : S) :
    wp (RInt.shl x s) Q w =
      ((0 ≤ toInt s ∧ toInt s < bits T → Q.ok (ofInt (toInt x * 2 ^ (toInt s).toNat)) w) ∧
        (¬(0 ≤ toInt s ∧ toInt s < bits T) → Q.panic)) := by
  unfold RInt.shl
  by_cases h : 0 ≤ toInt s ∧ toInt s < bits T <;> simp [h]

theorem wp_shr {S : Type} [RInt S] (x : T) (s : S) :
    wp (RInt.shr x s) Q w =
      ((0 ≤ toInt s ∧ toInt s < bits T → Q.ok (ofInt (toInt x / 2 ^ (toInt s).toNat)) w) ∧
        (¬(0 ≤ toInt s ∧ toInt s < bits T) → Q.panic)) := by
  unfold RInt.shr
  by_cases h : 0 ≤ toInt s ∧ toInt s < bits T <;> simp [h]

attribute [wp_simps] wp_shl wp_shr wp_rem

-- Division steps to the unsigned rule when the type is unsigned, else to the general one.
attribute [wp_simps high] wp_div_unsigned wp_rem_unsigned
attribute [wp_simps] wp_div

end Commonware.RInt
