module

public import CommonwareMerkle.MultiSort
public import CommonwareMerkle.MultiRebuild

/-! # The peak list of a multi-proof

`multiPeaksN` over valid peaks lists one digest per peak, splits the selected locations at the
peaks' bounds, and lists the rebuilt digest of every peak that holds selected elements.
Checked; nothing here is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

omit law ae in
/-- `splitN` is monotone in the bound, on a sorted list. -/
theorem splitN_mono (l : List Std.U64) (s : Sorted l) (lo hi b b' : Nat) (le : lo ≤ hi)
    (hl : hi ≤ l.length) (hb : b ≤ b') : splitN l lo hi b ≤ splitN l lo hi b' := by
  have P := splitN_part l s lo hi b le hl
  have P' := splitN_part l s lo hi b' le hl
  have bd := splitN_bounds l lo hi b le
  have bd' := splitN_bounds l lo hi b' le
  by_contra hc
  have a := P.1 (splitN l lo hi b') (by omega) (by omega) (by omega)
  have c := P'.2 (splitN l lo hi b') (by omega) (Nat.le_refl _) (by omega)
  omega

include law in
/-- A selection that is non-empty and yields a digest yields the rebuilt digest. -/
theorem pickN_false_some (inputs : multi.Multi E D) (p : Std.U64) (r : Option D) (sib : Bool)
    (d : D) (h : pickN law inputs p false r sib = some d) : r = some d := by
  unfold pickN at h
  simp only [Bool.false_eq_true, if_false] at h
  cases r with
  | none => simp at h
  | some d' =>
    simp only at h
    cases sib
    · simp at h; rw [h]
    · simp only [if_true] at h
      split at h
      · split at h
        · cases h; rfl
        · cases h
      · cases h

include law ae in
/-- One step of `multiPeaksN` at the peak `k`. -/
theorem multiPeaksN_step (inputs : multi.Multi E D) (peaks : List element.Peak) (k lo : Nat)
    (hk : k < peaks.length) (ds : List D)
    (h : multiPeaksN law ae inputs peaks k lo = some ds) :
    ∃ d ds', ds = d :: ds' ∧
      childMN law ae inputs peaks[k].position peaks[k].height.val peaks[k].start.val lo
        (splitN inputs.locations.val lo inputs.locations.length
          (peaks[k].start.val + 2 ^ peaks[k].height.val))
        (decide (splitN inputs.locations.val lo inputs.locations.length
          (peaks[k].start.val + 2 ^ peaks[k].height.val) - lo ≠ inputs.locations.length)) =
        some d ∧
      multiPeaksN law ae inputs peaks (k + 1)
        (splitN inputs.locations.val lo inputs.locations.length
          (peaks[k].start.val + 2 ^ peaks[k].height.val)) = some ds' := by
  rw [multiPeaksN, dif_neg (by omega)] at h
  split at h
  · cases h
  · rename_i d hd
    split at h
    · cases h
    · rename_i ds' hds'
      cases h
      exact ⟨d, ds', rfl, hd, hds'⟩

/-- `multiPeaksN` lists one digest per peak from `k` on. -/
theorem multiPeaksN_length (inputs : multi.Multi E D) (peaks : List element.Peak) (k lo : Nat)
    (ds : List D) (h : multiPeaksN law ae inputs peaks k lo = some ds) :
    ds.length = peaks.length - k := by
  induction hn : peaks.length - k using Nat.strong_induction_on generalizing k lo ds with
  | _ n ih =>
  by_cases hk : peaks.length ≤ k
  · rw [multiPeaksN_nil law ae inputs peaks k lo hk] at h
    split_ifs at h
    · cases h; simp only [List.length_nil]; omega
  · obtain ⟨d, ds', rfl, -, hrest⟩ := multiPeaksN_step law ae inputs peaks k lo (by omega) ds h
    have := ih (peaks.length - (k + 1)) (by omega) (k + 1) _ ds' hrest rfl
    simp only [List.length_cons]
    omega

/-- Over valid peaks and sorted locations, the peak `j` of a successful `multiPeaksN` from
`k` gets the selected elements from the partition point of its start to that of its end, and
the list holds its rebuilt digest when it holds selected elements. The search starts at the
partition point of `peaks[k]`'s start `x`. -/
theorem multiPeaksN_get (inputs : multi.Multi E D) (peaks : List element.Peak) (k x n : Nat)
    (ds : List D) (s : Sorted inputs.locations.val) (v : ValidFrom (peaks.drop k) x n)
    (h : multiPeaksN law ae inputs peaks k
      (splitN inputs.locations.val 0 inputs.locations.length x) = some ds)
    (j : Nat) (hkj : k ≤ j) (hj : j < peaks.length) :
    ∃ d, ds[j - k]? = some d ∧
      (splitN inputs.locations.val 0 inputs.locations.length peaks[j].start.val <
          splitN inputs.locations.val 0 inputs.locations.length
            (peaks[j].start.val + 2 ^ peaks[j].height.val) →
        rebuildMN law ae inputs peaks[j].position peaks[j].height.val peaks[j].start.val
          (splitN inputs.locations.val 0 inputs.locations.length peaks[j].start.val)
          (splitN inputs.locations.val 0 inputs.locations.length
            (peaks[j].start.val + 2 ^ peaks[j].height.val)) = some d) := by
  have hc : inputs.locations.length ≤ inputs.locations.val.length := Nat.le_refl _
  induction hn : j - k using Nat.strong_induction_on generalizing k x ds with
  | _ m ih =>
  have hk : k < peaks.length := by omega
  obtain ⟨hs, ht, hmax, hv'⟩ := validFrom_head peaks k x n hk v
  obtain ⟨d, ds', rfl, hcd, hrest⟩ := multiPeaksN_step law ae inputs peaks k _ hk ds h
  have hle : splitN inputs.locations.val 0 inputs.locations.length x ≤
      splitN inputs.locations.val 0 inputs.locations.length (x + 2 ^ peaks[k].height.val) :=
    splitN_mono _ s 0 _ _ _ (Nat.zero_le _) hc (Nat.le_add_right _ _)
  have e : splitN inputs.locations.val
      (splitN inputs.locations.val 0 inputs.locations.length x) inputs.locations.length
      (x + 2 ^ peaks[k].height.val) =
      splitN inputs.locations.val 0 inputs.locations.length (x + 2 ^ peaks[k].height.val) :=
    splitN_from _ s 0 _ _ _ (Nat.zero_le _) hle (Nat.zero_le _) hc
  rw [hs, e] at hcd hrest
  by_cases hjk : j = k
  · subst hjk
    have hm0 : m = 0 := by omega
    subst hm0
    refine ⟨d, rfl, fun hlt => ?_⟩
    rw [hs] at hlt ⊢
    have hd : decide (splitN inputs.locations.val 0 inputs.locations.length
        (x + 2 ^ peaks[j].height.val) ≤
        splitN inputs.locations.val 0 inputs.locations.length x) = false := by
      simp only [decide_eq_false_iff_not]; omega
    unfold childMN at hcd
    rw [hd] at hcd
    exact pickN_false_some law inputs _ _ _ d hcd
  · have := ih (j - (k + 1)) (by omega) (k + 1) (x + 2 ^ peaks[k].height.val) ds' hv' hrest
      (by omega) rfl
    obtain ⟨d', hd', hr⟩ := this
    refine ⟨d', ?_, hr⟩
    have e2 : m = (j - (k + 1)) + 1 := by omega
    rw [e2]
    simpa using hd'

/-- Over valid peaks and sorted locations, a successful `multiPeaksN` from `k` places every
selected location from `lo` on below the end `n` of the peaks. -/
theorem multiPeaksN_lt (inputs : multi.Multi E D) (peaks : List element.Peak) (k x n lo : Nat)
    (ds : List D) (s : Sorted inputs.locations.val) (v : ValidFrom (peaks.drop k) x n)
    (h : multiPeaksN law ae inputs peaks k lo = some ds)
    (i : Nat) (hlo : lo ≤ i) (hi : i < inputs.locations.length) :
    (inputs.locations.val[i]'(by simp only [Slice.length] at hi; exact hi)).val < n := by
  have hc : inputs.locations.length ≤ inputs.locations.val.length := Nat.le_refl _
  induction hn : peaks.length - k using Nat.strong_induction_on generalizing k x lo ds with
  | _ m ih =>
  by_cases hk : peaks.length ≤ k
  · rw [multiPeaksN_nil law ae inputs peaks k lo hk] at h
    split_ifs at h with hl
    · omega
  · have hk' : k < peaks.length := by omega
    obtain ⟨hs, ht, hmax, hv'⟩ := validFrom_head peaks k x n hk' v
    obtain ⟨d, ds', rfl, -, hrest⟩ := multiPeaksN_step law ae inputs peaks k lo hk' ds h
    rw [hs] at hrest
    have hle := validFrom_le _ _ _ hv'
    by_cases hlt : i < splitN inputs.locations.val lo inputs.locations.length
        (x + 2 ^ peaks[k].height.val)
    · have P := splitN_part inputs.locations.val s lo inputs.locations.length
        (x + 2 ^ peaks[k].height.val) (by omega) hc
      have := P.1 i (by omega) hlo hlt
      omega
    · exact ih (peaks.length - (k + 1)) (by omega) (k + 1) (x + 2 ^ peaks[k].height.val) _ ds'
        hv' hrest (by omega) rfl

end commonware_verification_merkle.spec
