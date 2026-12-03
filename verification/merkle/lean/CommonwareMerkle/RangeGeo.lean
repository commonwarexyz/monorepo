module

public import CommonwareMerkle.RangeWalk

/-! # Where the peaks lie

Facts about valid peak lists, and the search in `extract_range` for the peak that holds a
location. -/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

/-- The peak holds location `l`. -/
def HoldsLoc (p : element.Peak) (l : Nat) : Prop :=
  p.height.val < 64 ∧ p.start.val ≤ l ∧ l - p.start.val < 2 ^ p.height.val

theorem validFrom_le : ∀ (ps : List element.Peak) (x n : Nat), ValidFrom ps x n → x ≤ n
  | [], x, n, h => by simp only [ValidFrom] at h; omega
  | p :: ps, x, n, h => by
    simp only [ValidFrom] at h
    have := validFrom_le ps _ n h.2.2.2
    have := Nat.two_pow_pos p.height.val
    omega

/-- Each peak of a valid list lies between `x` and `n`. -/
theorem validFrom_get : ∀ (ps : List element.Peak) (x n : Nat), ValidFrom ps x n →
    ∀ j (h : j < ps.length), x ≤ ps[j].start.val ∧ ps[j].height.val < 64 ∧
      ps[j].start.val + 2 ^ ps[j].height.val ≤ n
  | [], _, _, _, j, h => by simp at h
  | p :: ps, x, n, h, j, hj => by
    simp only [ValidFrom] at h
    cases j with
    | zero =>
      have := validFrom_le ps _ n h.2.2.2
      simp only [List.getElem_cons_zero]
      omega
    | succ j =>
      have := validFrom_get ps _ n h.2.2.2 j (by simpa using hj)
      have := Nat.two_pow_pos p.height.val
      simp only [List.getElem_cons_succ]
      omega

/-- A later peak of a valid list starts after an earlier one ends. -/
theorem validFrom_mono : ∀ (ps : List element.Peak) (x n : Nat), ValidFrom ps x n →
    ∀ j k (hj : j < ps.length) (hk : k < ps.length), j < k →
      ps[j].start.val + 2 ^ ps[j].height.val ≤ ps[k].start.val
  | [], _, _, _, j, k, hj, _, _ => by simp at hj
  | p :: ps, x, n, h, j, k, hj, hk, hjk => by
    simp only [ValidFrom] at h
    cases k with
    | zero => omega
    | succ k =>
      cases j with
      | zero =>
        have := validFrom_get ps _ n h.2.2.2 k (by simpa using hk)
        simp only [List.getElem_cons_zero, List.getElem_cons_succ]
        omega
      | succ j =>
        simp only [List.getElem_cons_succ]
        exact validFrom_mono ps _ n h.2.2.2 j k _ _ (by omega)

/-- Some peak of a valid list holds each location from `x` to `n`. -/
theorem validFrom_cover : ∀ (ps : List element.Peak) (x n : Nat), ValidFrom ps x n →
    ∀ l, x ≤ l → l < n → ∃ j, ∃ h : j < ps.length, HoldsLoc ps[j] l
  | [], x, n, h, l, h1, h2 => by simp only [ValidFrom] at h; omega
  | p :: ps, x, n, h, l, h1, h2 => by
    simp only [ValidFrom] at h
    by_cases hl : l < x + 2 ^ p.height.val
    · exact ⟨0, by simp, by simp only [List.getElem_cons_zero, HoldsLoc]; omega⟩
    · obtain ⟨j, hj, hh⟩ := validFrom_cover ps _ n h.2.2.2 l (by omega) h2
      exact ⟨j + 1, by simpa using hj, by simpa using hh⟩

/-- Only one peak of a valid list holds a location. -/
theorem validFrom_unique (ps : List element.Peak) (x n : Nat) (v : ValidFrom ps x n)
    (l j k : Nat) (hj : j < ps.length) (hk : k < ps.length)
    (a : HoldsLoc ps[j] l) (b : HoldsLoc ps[k] l) : j = k := by
  simp only [HoldsLoc] at a b
  rcases Nat.lt_trichotomy j k with h | h | h
  · have := validFrom_mono ps x n v j k hj hk h; omega
  · exact h
  · have := validFrom_mono ps x n v k j hk hj h; omega

/-- The search stops at the first peak from `k` on that holds `location`. -/
@[step] theorem extract_range_loop.spec (location : Std.U64) (peaks : alloc.vec.Vec element.Peak)
    (k : Std.Usize) (le : k.val ≤ peaks.length) :
    extract_range_loop location peaks k ⦃ r => k.val ≤ r.val ∧ r.val ≤ peaks.length ∧
      (∀ j (h : j < peaks.length), k.val ≤ j → j < r.val → ¬HoldsLoc peaks.val[j] location.val) ∧
      (∀ h : r.val < peaks.length, HoldsLoc peaks.val[r.val] location.val) ⦄ := by
  unfold extract_range_loop
  step*
  all_goals try (have hp : peaks.val[k.val]'(by scalar_tac) = p := by rw [p_post])
  · refine ⟨le_refl _, le, fun j _ h1 h2 => absurd h2 (by omega), fun _ => ?_⟩
    rw [hp]; simp only [HoldsLoc]
    have := one_shl_eq p.height ‹_›
    scalar_tac
  all_goals try (
    refine ⟨by scalar_tac, r_post1, fun j h hi hj => ?_, r_post3⟩
    by_cases hji : j = k.val
    · subst hji; rw [hp]; simp only [HoldsLoc]
      first
        | (have := one_shl_eq p.height ‹_›; scalar_tac)
        | scalar_tac
    · exact r_post2 j h (by scalar_tac) hj)
  · exact ⟨le_refl _, le, fun j _ h1 h2 => absurd h2 (by omega),
      fun h => absurd h (by scalar_tac)⟩
termination_by peaks.length - k.val
decreasing_by all_goals scalar_decr_tac

end commonware_verification_merkle.spec
