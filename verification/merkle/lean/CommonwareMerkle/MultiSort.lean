module

public import CommonwareMerkle.MultiBase

/-! # Binary searches on sorted lists

On a strictly ascending list, `splitN` is the partition point of a bound and `findN` finds only
the value it is asked for. Checked; nothing here is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

/-- The list is strictly ascending. -/
def Sorted (l : List Std.U64) : Prop :=
  ∀ i j (hi : i < j) (hj : j < l.length), (l[i]'(by omega)).val < l[j].val

theorem sorted_of_asc (l : List Std.U64) (h : AscFrom l 0) : Sorted l := by
  have h0 := h
  have step : ∀ i d (h : i + d + 1 < l.length), (l[i]'(by omega)).val < (l[i + d + 1]'h).val := by
    intro i d
    induction d with
    | zero => intro h; exact h0 i h (by omega)
    | succ d ih =>
      intro h
      have a := ih (by omega)
      have b := h0 (i + d + 1) (by omega) (by omega)
      have e : i + (d + 1) + 1 = i + d + 1 + 1 := by omega
      simp only [e]
      omega
  intro i j hij hj
  have e : j = i + (j - i - 1) + 1 := by omega
  have := step i (j - i - 1) (by omega)
  simp only [← e] at this
  exact this

theorem sorted_mono (l : List Std.U64) (s : Sorted l) {i j : Nat} (h : i ≤ j) (hj : j < l.length) :
    (l[i]'(by omega)).val ≤ (l[j]'hj).val := by
  by_cases e : i = j
  · subst e; exact Nat.le_refl _
  · exact Nat.le_of_lt (s i j (by omega) hj)

/-- `splitN` stays within `lo` and `hi`, on any list. -/
theorem splitN_bounds (l : List Std.U64) (lo hi b : Nat) (le : lo ≤ hi) :
    lo ≤ splitN l lo hi b ∧ splitN l lo hi b ≤ hi := by
  induction hn : hi - lo using Nat.strong_induction_on generalizing lo hi with
  | _ n ih =>
    rw [splitN]
    split_ifs with h1 h2
    · have := ih (hi - (lo + (hi - lo) / 2 + 1)) (by omega) (lo + (hi - lo) / 2 + 1) hi (by omega) rfl
      omega
    · have := ih ((lo + (hi - lo) / 2) - lo) (by omega) lo (lo + (hi - lo) / 2) (by omega) rfl
      omega
    · omega

/-- On a sorted list, `splitN` is the partition point of `b` in `lo..hi`. -/
theorem splitN_part (l : List Std.U64) (s : Sorted l) (lo hi b : Nat) (le : lo ≤ hi)
    (hl : hi ≤ l.length) :
    (∀ i (h : i < l.length), lo ≤ i → i < splitN l lo hi b → l[i].val < b) ∧
      (∀ i (h : i < l.length), splitN l lo hi b ≤ i → i < hi → b ≤ l[i].val) := by
  induction hn : hi - lo using Nat.strong_induction_on generalizing lo hi with
  | _ n ih =>
    rw [splitN]
    by_cases h1 : lo < hi ∧ hi ≤ l.length
    · rw [dif_pos h1]
      have hm : lo + (hi - lo) / 2 < l.length := by omega
      by_cases h2 : (l[lo + (hi - lo) / 2]'hm).val < b
      · simp only [h2, if_true]
        obtain ⟨p1, p2⟩ := ih (hi - (lo + (hi - lo) / 2 + 1)) (by omega) (lo + (hi - lo) / 2 + 1) hi (by omega) hl rfl
        have bd := splitN_bounds l (lo + (hi - lo) / 2 + 1) hi b (by omega)
        refine ⟨fun i hi' hlo hs => ?_, fun i hi' hs hh => p2 i hi' hs hh⟩
        by_cases hc : i ≤ lo + (hi - lo) / 2
        · have := sorted_mono l s hc hm
          have e : (l[i]'hi').val ≤ (l[lo + (hi - lo) / 2]'hm).val := by
            exact sorted_mono l s hc hm
          omega
        · exact p1 i hi' (by omega) hs
      · simp only [h2, if_false]
        obtain ⟨p1, p2⟩ := ih ((lo + (hi - lo) / 2) - lo) (by omega) lo (lo + (hi - lo) / 2) (by omega) (by omega) rfl
        refine ⟨fun i hi' hlo hs => p1 i hi' hlo hs, fun i hi' hs hh => ?_⟩
        by_cases hc : i < lo + (hi - lo) / 2
        · exact p2 i hi' hs hc
        · have e : (l[lo + (hi - lo) / 2]'hm).val ≤ (l[i]'hi').val :=
            sorted_mono l s (by omega) hi'
          omega
    · rw [dif_neg h1]
      refine ⟨fun i hi' hlo hs => by omega, fun i hi' hs hh => by omega⟩

/-- On a sorted list, the partition point does not depend on where the search starts, as long as
it starts at or before it. -/
theorem splitN_from (l : List Std.U64) (s : Sorted l) (lo lo' hi b : Nat) (h1 : lo ≤ lo')
    (h2 : lo' ≤ splitN l lo hi b) (le : lo ≤ hi) (hl : hi ≤ l.length) :
    splitN l lo' hi b = splitN l lo hi b := by
  have bd := splitN_bounds l lo hi b le
  have bd' := splitN_bounds l lo' hi b (by omega)
  have P := splitN_part l s lo hi b le hl
  have P' := splitN_part l s lo' hi b (by omega) hl
  by_cases hc : splitN l lo' hi b < splitN l lo hi b
  · have a := P.1 (splitN l lo' hi b) (by omega) (by omega) hc
    have c := P'.2 (splitN l lo' hi b) (by omega) (Nat.le_refl _) (by omega)
    omega
  · by_cases hd : splitN l lo hi b < splitN l lo' hi b
    · have a := P'.1 (splitN l lo hi b) (by omega) h2 hd
      have c := P.2 (splitN l lo hi b) (by omega) (Nat.le_refl _) (by omega)
      omega
    · omega

/-- On a sorted list, an index lies before the partition point exactly when its entry lies
below the bound. -/
theorem splitN_index (l : List Std.U64) (s : Sorted l) (lo hi b k : Nat) (le : lo ≤ hi)
    (hl : hi ≤ l.length) (hk : lo ≤ k) (hkh : k < hi) :
    k < splitN l lo hi b ↔ (l[k]'(by omega)).val < b := by
  have P := splitN_part l s lo hi b le hl
  constructor
  · intro h; exact P.1 k (by omega) hk h
  · intro h
    by_contra hc
    have := P.2 k (by omega) (by omega) hkh
    omega

/-- `findN` returns only an index of the value. -/
theorem findN_some (l : List Std.U64) (v lo hi i : Nat) (h : findN l v lo hi = some i) :
    lo ≤ i ∧ i < hi ∧ ∃ hi' : i < l.length, (l[i]'hi').val = v := by
  induction hn : hi - lo using Nat.strong_induction_on generalizing lo hi i with
  | _ n ih =>
    rw [findN] at h
    by_cases h1 : lo < hi ∧ hi ≤ l.length
    · rw [dif_pos h1] at h
      by_cases h2 : (l[lo + (hi - lo) / 2]'(by omega)).val = v
      · simp only [h2, if_true] at h
        have : lo + (hi - lo) / 2 = i := Option.some.inj h
        subst this
        exact ⟨by omega, by omega, by omega, h2⟩
      · simp only [h2, if_false] at h
        by_cases h3 : (l[lo + (hi - lo) / 2]'(by omega)).val < v
        · simp only [h3, if_true] at h
          have := ih (hi - (lo + (hi - lo) / 2 + 1)) (by omega) (lo + (hi - lo) / 2 + 1) hi i h rfl
          obtain ⟨a, b, c, d⟩ := this
          exact ⟨by omega, b, c, d⟩
        · simp only [h3, if_false] at h
          have := ih ((lo + (hi - lo) / 2) - lo) (by omega) lo (lo + (hi - lo) / 2) i h rfl
          obtain ⟨a, b, c, d⟩ := this
          exact ⟨a, by omega, c, d⟩
    · rw [dif_neg h1] at h
      exact absurd h (by simp)

end commonware_verification_merkle.spec
