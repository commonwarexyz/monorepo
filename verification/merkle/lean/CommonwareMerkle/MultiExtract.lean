module

public import CommonwareMerkle.MultiWalk
public import CommonwareMerkle.MultiPeaks

/-! # Two multi-proofs that select a location with different elements under one root collide -/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

/-- What a successful `multiListN` checked. -/
theorem multiListN_some (leaves : Std.U64) (inputs : multi.Multi E D) (l : List D)
    (h : multiListN law ae leaves inputs = some l) :
    0 < inputs.locations.length ∧ inputs.locations.length = inputs.elements.length ∧
      Sorted inputs.locations.val ∧
      ∃ peaks, peaksF law leaves = some peaks ∧ peaks.length ≤ 64 ∧
        ValidFrom peaks.val 0 leaves.val ∧ multiPeaksN law ae inputs peaks.val 0 0 = some l := by
  unfold multiListN at h
  by_cases h1 : inputs.locations.length = 0 ∨ inputs.locations.length ≠ inputs.elements.length ∨
      inputs.positions.length ≠ inputs.digests.length ∨ ¬AscFrom inputs.locations.val 0 ∨
      ¬AscFrom inputs.positions.val 0
  · rw [if_pos h1] at h; cases h
  · rw [if_neg h1] at h
    simp only [not_or, not_not] at h1
    obtain ⟨h1, h2, h3, h4, h5⟩ := h1
    refine ⟨by omega, h2, sorted_of_asc _ h4, ?_⟩
    obtain ⟨peaks, hp⟩ : ∃ p, peaksF law leaves = some p := by
      cases e : peaksF law leaves with
      | none => rw [e] at h; cases h
      | some q => exact ⟨q, rfl⟩
    rw [hp] at h
    simp only at h
    by_cases h6 : peaks.length ≤ 64 ∧ ValidFrom peaks.val 0 leaves.val
    · rw [if_pos h6] at h
      exact ⟨peaks, hp, h6.1, h6.2, h⟩
    · rw [if_neg h6] at h; cases h

set_option maxHeartbeats 8000000 in
include law ae in
/-- `extract_multi` finds a collision for two multi-proofs that are listed and folded to roots
of the same bytes and select a location with different elements. -/
theorem extract_multi.spec (location na nb : Std.U64) (ia ib : Std.Usize)
    (a b : multi.Multi E D) (la lb : List D) (fa fb : D)
    (hla : multiListN law ae na a = some la) (hlb : multiListN law ae nb b = some lb)
    (hfa : foldPeaksN law la ia.val = some fa) (hfb : foldPeaksN law lb ib.val = some fb)
    (same_root : viewF law (commitF law na ia fa) = viewF law (commitF law nb ib fb))
    (ka kb : Nat)
    (hka : ∃ h : ka < a.locations.length, (a.locations.val[ka]'h).val = location.val)
    (hkb : ∃ h : kb < b.locations.length, (b.locations.val[kb]'h).val = location.val)
    (differ : ∀ h1 h2, elemF ae (a.elements.val[ka]'h1) ≠ elemF ae (b.elements.val[kb]'h2)) :
    extract_multi H AE A nodes location na ia a nb ib b ⦃ r => ∀ h1 h2, ∃ c, r = some c ∧
      Collides law (elemF ae (a.elements.val[ka]'h1)) (elemF ae (b.elements.val[kb]'h2)) c ⦄ := by
  unfold extract_multi
  step*
  all_goals try (rw [hla] at o_post)
  all_goals try (rw [hlb] at o1_post)
  all_goals first
    | (exfalso; rw [‹o = none›] at o_post; cases o_post)
    | (exfalso; rw [‹o1 = none›] at o1_post; cases o1_post)
    | skip
  all_goals
    have el : list.val = la := by
      rw [‹o = some list›] at o_post; exact Option.some.inj o_post
    have el1 : list1.val = lb := by
      rw [‹o1 = some list1›] at o1_post; exact Option.some.inj o1_post
  all_goals try (rw [deref_val, el, hfa] at o2_post)
  all_goals try (rw [deref_val, el1, hfb] at o3_post)
  all_goals first
    | (exfalso; rw [‹o2 = none›] at o2_post; cases o2_post)
    | (exfalso; rw [‹o3 = none›] at o3_post; cases o3_post)
    | skip
  all_goals
    have e1 : folded = fa := by rw [‹o2 = some folded›] at o2_post; exact Option.some.inj o2_post
    have e2 : folded1 = fb := by rw [‹o3 = some folded1›] at o3_post; exact Option.some.inj o3_post
    subst e1 e2
  -- Different sizes or folds: the commitments collide.
  all_goals first
    | (intro _ _; refine ⟨_, rfl, ?_⟩; simp only [Collides]
       exact ⟨fun h => ‹¬na = nb› h.1, same_root⟩)
    | (intro _ _; refine ⟨_, rfl, ?_⟩; simp only [Collides]
       exact ⟨fun h => ‹¬ia = ib› h.2.1, by subst_vars; exact same_root⟩)
    | (intro _ _; refine ⟨_, rfl, ?_⟩; simp only [Collides]
       exact ⟨fun h => ‹¬b1 = true› (b1_post.mpr h.2.2), by subst_vars; exact same_root⟩)
    | skip
  -- Both proofs list the peaks of one structure.
  obtain rfl : na = nb := ‹_›
  obtain rfl : ia = ib := ‹_›
  obtain ⟨_, alen, asorted, pk, hpk, h64, hv, hma⟩ := multiListN_some law ae _ _ _ hla
  obtain ⟨_, blen, bsorted, pkb, hpkb, _, _, hmb⟩ := multiListN_some law ae _ _ _ hlb
  have epk : pk = pkb := by rw [hpk] at hpkb; exact Option.some.inj hpkb
  subst epk
  have hla_len := multiPeaksN_length law ae _ _ _ _ _ hma
  have hlb_len := multiPeaksN_length law ae _ _ _ _ _ hmb
  step with walk_peaks.spec law ia list.deref list1.deref folded folded1
    (by simp only [Slice.length, deref_val]; rw [el, el1]; omega)
    (by rw [deref_val, el]; exact hfa) (by rw [deref_val, el1]; exact hfb)
  rename_i found
  subst o4_post
  cases found with
  | some c =>
    step*
    try (intro _ _; exact ⟨c, rfl, o4_post1 c rfl _ _⟩)
  | none =>
  have hviews : la.map (viewF law) = lb.map (viewF law) := by
    by_contra hne
    exact o4_post2 (by simpa only [deref_val, el, el1] using hne) (b1_post.mp ‹_›) rfl
  -- The location lies below the leaf count, so some peak holds it.
  obtain ⟨hka1, hka2⟩ := hka
  obtain ⟨hkb1, hkb2⟩ := hkb
  have hloc : location.val < na.val := by
    have := multiPeaksN_lt law ae _ _ 0 0 _ 0 _ asorted (by simpa using hv) hma ka (Nat.zero_le _)
      hka1
    rw [hka2] at this; exact this
  obtain ⟨kk, hk, hold⟩ := validFrom_cover pk.val 0 _ hv location.val (Nat.zero_le _) hloc
  step*
  all_goals
    have hpe : peaks = pk := by
      rw [‹o6 = some peaks›, hpk] at o6_post; exact Option.some.inj o6_post
    subst hpe
  · intro _ _
    exfalso
    simp only [deref_val] at k_post2
    exact k_post2 kk (by simpa [deref_val] using hk) (Nat.zero_le _) (by simp only [Slice.length, deref_val] at *; scalar_tac) (by simpa using hold)
  all_goals
    have hkl : k.val < peaks.val.length := by simp only [Slice.length, deref_val] at *; scalar_tac
    have hkk : k.val = kk := validFrom_unique _ 0 _ hv _ _ _ hkl hk
      (by simpa [deref_val] using k_post3 (by simpa [deref_val] using hkl)) hold
    have hg := validFrom_get peaks.val 0 _ hv kk hk
    have hpeak : peak = peaks.val[kk] := by rw [peak_post]; simp only [hkk]
    have hholds := hold
    rw [← hpeak] at hg hholds
    simp only [HoldsLoc] at hholds
  · exact hg.2.1
  · rw [i1_post]; have := na.hmax; scalar_tac
  · -- Both proofs select the location in the peak.
    have ha_len : a.locations.len.val = a.locations.length := rfl
    have hb_len : b.locations.len.val = b.locations.length := rfl
    rw [ha_len] at alo_post ahi_post
    rw [hb_len] at blo_post bhi_post
    have hend : «end».val = peak.start.val + 2 ^ peak.height.val := by rw [end_post, i1_post]
    have shA : SelectsAt a location.val alo.val ahi.val ka := by
      refine ⟨?_, ?_, ?_, by simpa [Slice.length] using alen, asorted, by simpa using hka1, hka2⟩
      · rw [alo_post]
        by_contra hc
        have := (splitN_index a.locations.val asorted 0 a.locations.length peak.start.val ka
          (Nat.zero_le _) (le_refl _) (Nat.zero_le _) hka1).mp (by omega)
        rw [hka2] at this; omega
      · rw [ahi_post, hend]
        exact (splitN_index a.locations.val asorted 0 a.locations.length _ ka
          (Nat.zero_le _) (le_refl _) (Nat.zero_le _) hka1).mpr (by rw [hka2]; omega)
      · rw [ahi_post]
        exact (splitN_bounds a.locations.val 0 a.locations.length _ (Nat.zero_le _)).2
    have shB : SelectsAt b location.val blo.val bhi.val kb := by
      refine ⟨?_, ?_, ?_, by simpa [Slice.length] using blen, bsorted, by simpa using hkb1, hkb2⟩
      · rw [blo_post]
        by_contra hc
        have := (splitN_index b.locations.val bsorted 0 b.locations.length peak.start.val kb
          (Nat.zero_le _) (le_refl _) (Nat.zero_le _) hkb1).mp (by omega)
        rw [hkb2] at this; omega
      · rw [bhi_post, hend]
        exact (splitN_index b.locations.val bsorted 0 b.locations.length _ kb
          (Nat.zero_le _) (le_refl _) (Nat.zero_le _) hkb1).mpr (by rw [hkb2]; omega)
      · rw [bhi_post]
        exact (splitN_bounds b.locations.val 0 b.locations.length _ (Nat.zero_le _)).2
    step with walk_multi.spec law ae peak.position peak.height peak.start location a alo ahi b
      blo bhi ka kb shA shB ⟨hholds.2.1, by omega⟩
    -- The walked digests are the listed ones.
    have z0 : ∀ (l : List Std.U64) (s : Sorted l) (n : Nat), n ≤ l.length → splitN l 0 n 0 = 0 := by
      intro l s n hn
      have bd := splitN_bounds l 0 n 0 (Nat.zero_le _)
      by_contra hc
      have := (splitN_part l s 0 n 0 (Nat.zero_le _) hn).1 0 (by omega) (le_refl _) (by omega)
      omega
    have hma' : multiPeaksN law ae a peaks.val 0
        (splitN a.locations.val 0 a.locations.length 0) = some la := by
      rw [z0 a.locations.val asorted a.locations.length (le_refl _)]; exact hma
    have hmb' : multiPeaksN law ae b peaks.val 0
        (splitN b.locations.val 0 b.locations.length 0) = some lb := by
      rw [z0 b.locations.val bsorted b.locations.length (le_refl _)]; exact hmb
    obtain ⟨dA, gA, rA⟩ := multiPeaksN_get law ae a peaks.val 0 0 _ la asorted (by simpa using hv)
      hma' kk (Nat.zero_le _) hk
    obtain ⟨dB, gB, rB⟩ := multiPeaksN_get law ae b peaks.val 0 0 _ lb bsorted (by simpa using hv)
      hmb' kk (Nat.zero_le _) hk
    rw [← hpeak, ← alo_post, ← hend, ← ahi_post] at rA
    rw [← hpeak, ← blo_post, ← hend, ← bhi_post] at rB
    have rA := rA (by have := shA.1; have := shA.2.1; omega)
    have rB := rB (by have := shB.1; have := shB.2.1; omega)
    simp only [Nat.sub_zero] at gA gB
    rcases o7 with _ | ⟨da, db, found⟩
    · simp only at o7_post
      rcases o7_post with h | h
      · rw [rA] at h; cases h
      · rw [rB] at h; cases h
    · obtain ⟨ha, hb, hc1, hc2⟩ := o7_post
      rw [rA] at ha
      rw [rB] at hb
      cases ha
      cases hb
      have hv' : viewF law dA = viewF law dB := by
        have := congrArg (fun l => l[kk]?) hviews
        simp only [List.getElem?_map, gA, gB, Option.map_some] at this
        exact Option.some.inj this
      step*
      intro h1 h2
      cases found with
      | some c => exact ⟨c, rfl, hc1 c rfl⟩
      | none => exact absurd rfl (hc2 (differ h1 h2) hv')


end commonware_verification_merkle.spec
