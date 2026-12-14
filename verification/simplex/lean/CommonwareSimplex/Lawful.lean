import CommonwareSimplex.EpochBinding

/-! # Laws of the fault model and the epoch strategy

Proves every law of `LawfulFaults` for the `3f + 1` model and of `LawfulEpocher` for the fixed
strategy, whose methods call the arithmetic that production's `N3f1` and `FixedEpocher` call.
`#check_lawful` requires these theorems. Checked; nothing here is trusted.
-/

open Aeneas Aeneas.Std
open commonware_verification_simplex impl_spec

namespace CommonwareSimplex.LawfulProof

/-- The `3f + 1` model returns `f = (n - 1) / 3` and the quorum `n - f`. -/
theorem faults_spec (n : U32) (pos : n ≠ 0#u32) :
    ∃ f q : U32,
      formal.environment.harness.ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults.max_faults n = .ok f ∧
      formal.environment.harness.ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults.quorum n = .ok q ∧
      f.val = (n.val - 1) / 3 ∧ q.val = n.val - f.val := by
  have pos' : 0 < n.val := by scalar_tac
  have hf : threshold.max_faults_3f1 n ⦃ f => f.val = (n.val - 1) / 3 ⦄ := by
    unfold threshold.max_faults_3f1
    step*
  obtain ⟨f, ef, vf⟩ := spec_result hf
  have hq : threshold.quorum_size n f ⦃ q => q.val = n.val - f.val ⦄ := by
    unfold threshold.quorum_size
    step*
  obtain ⟨q, eq, vq⟩ := spec_result hq
  exact ⟨f, q, by simp [formal.environment.harness.ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults.max_faults, ef],
    by simp [formal.environment.harness.ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults.quorum, ef, eq], vf, vq⟩

/-- A lookup of the fixed strategy returns the quotient's interval, which contains the height. -/
theorem containing_spec (self : formal.environment.harness.FixedEpochs) (height : U64) :
    ∃ r, formal.environment.harness.FixedEpochs.Insts.Commonware_verification_simplexImpl_specLawfulEpocher.containing self height = .ok r ∧
      ∀ epoch first last, r = some (epoch, first, last) →
        1 < self.length.val ∧ epoch.val = height.val / self.length.val ∧
        first.val = epoch.val * self.length.val ∧ last.val = first.val + (self.length.val - 1) ∧
        first.val ≤ height.val ∧ height.val ≤ last.val := by
  unfold formal.environment.harness.FixedEpochs.Insts.Commonware_verification_simplexImpl_specLawfulEpocher.containing
  split
  · exact ⟨none, rfl, by simp⟩
  · have hlen : 1 < self.length.val := by scalar_tac
    obtain ⟨r, hr, hs⟩ := spec_result (fixed_epoch_containing_spec self.length height hlen)
    refine ⟨r, hr, ?_⟩
    rintro epoch first last rfl
    exact ⟨hlen, hs.1, hs.2.2.1, hs.2.2.2.1, hs.2.2.2.2.1, hs.2.2.2.2.2⟩

/-- The fixed strategy returns the bounds of an epoch exactly when its last height fits. -/
theorem epoch_bounds_spec (self : formal.environment.harness.FixedEpochs) (epoch : U64) :
    ∃ r, formal.environment.harness.FixedEpochs.Insts.Commonware_verification_simplexImpl_specLawfulEpocher.bounds self epoch = .ok r ∧
      (r = none → self.length.val ≤ 1 ∨
        U64.max < epoch.val * self.length.val + (self.length.val - 1)) ∧
      ∀ first last, r = some (first, last) →
        1 < self.length.val ∧ first.val = epoch.val * self.length.val ∧
        last.val = first.val + (self.length.val - 1) := by
  unfold formal.environment.harness.FixedEpochs.Insts.Commonware_verification_simplexImpl_specLawfulEpocher.bounds
  split
  · exact ⟨none, rfl, fun _ => .inl (by scalar_tac), by simp⟩
  · have hlen : 1 < self.length.val := by scalar_tac
    obtain ⟨r, hr, hs⟩ := spec_result (bounds_spec self.length epoch hlen)
    refine ⟨r, hr, ?_, ?_⟩
    · rintro rfl; exact .inr hs
    · rintro first last rfl; exact ⟨hlen, hs.2.1, hs.2.2⟩

/-- Applies the checked laws at a successful admission: for an admission whose `binds_epoch`
law holds over a strategy whose `contains_height` law holds, as `#check_lawful` establishes for
each implementation, the signed epoch has the bounds of the height's lookup, which contain the
height. -/
theorem admitted_height_in_epoch {A E : Type _} (inst : LawfulEpochAdmission A E)
    (admission : A) (strategy : E) (height epoch : U64)
    (binds : LawfulEpochAdmission.binds_epoch.default inst admission height epoch = .ok true)
    (contains : LawfulEpocher.contains_height.default inst.LawfulEpocherInst strategy height
      = .ok true)
    (configured : inst.epocher admission = .ok strategy)
    (admitted : inst.admits admission height epoch = .ok true) :
    ∃ first last,
      inst.LawfulEpocherInst.containing strategy height = .ok (some (epoch, first, last)) ∧
      inst.LawfulEpocherInst.bounds strategy epoch = .ok (some (first, last)) ∧
      first.val ≤ height.val ∧ height.val ≤ last.val := by
  unfold LawfulEpochAdmission.binds_epoch.default at binds
  unfold LawfulEpocher.contains_height.default at contains
  simp only [configured, admitted, bind_ok] at binds
  obtain ⟨row, lookup⟩ : ∃ row, inst.LawfulEpocherInst.containing strategy height = .ok row := by
    cases h : inst.LawfulEpocherInst.containing strategy height using Result.cases <;> simp_all
  rcases row with _ | ⟨found, first, last⟩
  · simp [lookup, admission_binds_epoch] at binds
  · simp [lookup, admission_binds_epoch] at binds
    have same : found = epoch := by scalar_tac
    subst same
    simp only [lookup, bind_ok] at contains
    obtain ⟨pair, range⟩ : ∃ pair, inst.LawfulEpocherInst.bounds strategy found = .ok pair := by
      cases h : inst.LawfulEpocherInst.bounds strategy found using Result.cases <;>
        first | exact ⟨_, rfl⟩ | (simp [h] at contains; try (split_ifs at contains <;> simp_all))
    rcases pair with _ | ⟨low, high⟩
    · simp [range] at contains
    · simp [range] at contains
      split_ifs at contains <;> simp_all

/-- For the fixed strategy, an admission whose `binds_epoch` law holds admits a certificate
only for the quotient of the block's height by the configured length. -/
theorem fixed_admitted_epoch {A : Type _}
    (inst : LawfulEpochAdmission A formal.environment.harness.FixedEpochs)
    (fixed : inst.LawfulEpocherInst =
      formal.environment.harness.FixedEpochs.Insts.Commonware_verification_simplexImpl_specLawfulEpocher)
    (admission : A) (strategy : formal.environment.harness.FixedEpochs) (height epoch : U64)
    (binds : LawfulEpochAdmission.binds_epoch.default inst admission height epoch = .ok true)
    (configured : inst.epocher admission = .ok strategy)
    (admitted : inst.admits admission height epoch = .ok true) :
    1 < strategy.length.val ∧ epoch.val = height.val / strategy.length.val := by
  unfold LawfulEpochAdmission.binds_epoch.default at binds
  simp only [configured, admitted, bind_ok, fixed] at binds
  obtain ⟨r, hr, hs⟩ := containing_spec strategy height
  rcases r with _ | ⟨found, first, last⟩
  · simp [hr, admission_binds_epoch] at binds
  · simp [hr, admission_binds_epoch] at binds
    exact ⟨(hs _ _ _ rfl).1, by rw [← binds]; exact (hs _ _ _ rfl).2.1⟩

end CommonwareSimplex.LawfulProof

open CommonwareSimplex CommonwareSimplex.LawfulProof

namespace commonware_verification_simplex.formal.environment.harness

namespace ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults

theorem quorum_within.holds :
    lawful% ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults quorum_within := by
  intro n
  by_cases zero : n = 0#u32
  · simp [LawfulFaults.quorum_within.default, zero]
  · obtain ⟨f, q, ef, eq, vf, vq⟩ := faults_spec n zero
    simp [LawfulFaults.quorum_within.default, zero, eq]
    scalar_tac

theorem quorum_complements_faults.holds :
    lawful% ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults quorum_complements_faults := by
  intro n
  by_cases zero : n = 0#u32
  · simp [LawfulFaults.quorum_complements_faults.default, zero]
  · obtain ⟨f, q, ef, eq, vf, vq⟩ := faults_spec n zero
    obtain ⟨d, ed, vd, _⟩ := spec_result (U32.sub_spec (x := n) (y := f) (by scalar_tac))
    simp [LawfulFaults.quorum_complements_faults.default, zero, ef, eq, ed]
    scalar_tac

theorem quorum_exceeds_faults.holds :
    lawful% ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults quorum_exceeds_faults := by
  intro n
  by_cases zero : n = 0#u32
  · simp [LawfulFaults.quorum_exceeds_faults.default, zero]
  · obtain ⟨f, q, ef, eq, vf, vq⟩ := faults_spec n zero
    simp [LawfulFaults.quorum_exceeds_faults.default, zero, ef, eq]
    scalar_tac

theorem quorums_share_honest.holds :
    lawful% ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults quorums_share_honest := by
  intro n
  by_cases zero : n = 0#u32
  · simp [LawfulFaults.quorums_share_honest.default, zero]
  · obtain ⟨f, q, ef, eq, vf, vq⟩ := faults_spec n zero
    have cq : (UScalar.cast .U64 q).val = q.val := by scalar_tac
    have cn : (UScalar.cast .U64 n).val = n.val := by scalar_tac
    have cf : (UScalar.cast .U64 f).val = f.val := by scalar_tac
    obtain ⟨l, el, vl⟩ := spec_result (U64.mul_spec (x := 2#u64) (y := UScalar.cast .U64 q) (by scalar_tac))
    obtain ⟨r, er, vr⟩ := spec_result (U64.add_spec (x := UScalar.cast .U64 n) (y := UScalar.cast .U64 f) (by scalar_tac))
    simp [LawfulFaults.quorums_share_honest.default, zero, ef, eq, lift, el, er]
    scalar_tac

theorem quorum_honest_exceeds_faults.holds :
    lawful% ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults quorum_honest_exceeds_faults := by
  intro n
  by_cases zero : n = 0#u32
  · simp [LawfulFaults.quorum_honest_exceeds_faults.default, zero]
  · obtain ⟨f, q, ef, eq, vf, vq⟩ := faults_spec n zero
    have cq : (UScalar.cast .U64 q).val = q.val := by scalar_tac
    have cf : (UScalar.cast .U64 f).val = f.val := by scalar_tac
    obtain ⟨r, er, vr⟩ := spec_result (U64.mul_spec (x := 2#u64) (y := UScalar.cast .U64 f) (by scalar_tac))
    simp [LawfulFaults.quorum_honest_exceeds_faults.default, zero, ef, eq, lift, er]
    scalar_tac

end ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults

namespace FixedEpochs.Insts.Commonware_verification_simplexImpl_specLawfulEpocher

theorem contains_height.holds :
    lawful% FixedEpochs.Insts.Commonware_verification_simplexImpl_specLawfulEpocher contains_height := by
  intro self height
  obtain ⟨r, hr, hs⟩ := containing_spec self height
  cases r with
  | none => simp [LawfulEpocher.contains_height.default, hr]
  | some row =>
    obtain ⟨epoch, first, last⟩ := row
    obtain ⟨hlen, he, hf, hl, lo, hi⟩ := hs epoch first last rfl
    obtain ⟨b, hb, absent, present⟩ := epoch_bounds_spec self epoch
    cases b with
    | none => have := absent rfl; scalar_tac
    | some pair =>
      obtain ⟨low, high⟩ := pair
      obtain ⟨_, bl, bh⟩ := present low high rfl
      have el : low = first := by scalar_tac
      have eh : high = last := by scalar_tac
      simp [LawfulEpocher.contains_height.default, hr, hb, el, eh]
      scalar_tac

theorem monotone.holds :
    lawful% FixedEpochs.Insts.Commonware_verification_simplexImpl_specLawfulEpocher monotone := by
  intro self low high
  obtain ⟨a, ha, sa⟩ := containing_spec self low
  obtain ⟨b, hb, sb⟩ := containing_spec self high
  by_cases order : low > high
  · simp [LawfulEpocher.monotone.default, order]
  · rcases a with _ | ⟨ea, fa, la⟩ <;> rcases b with _ | ⟨eb, fb, lb⟩ <;>
      simp [LawfulEpocher.monotone.default, order, ha, hb]
    have qa := (sa ea fa la rfl).2.1
    have qb := (sb eb fb lb rfl).2.1
    have : low.val / self.length.val ≤ high.val / self.length.val :=
      Nat.div_le_div_right (by scalar_tac)
    scalar_tac

theorem adjacent.holds :
    lawful% FixedEpochs.Insts.Commonware_verification_simplexImpl_specLawfulEpocher adjacent := by
  intro self epoch
  have spec := U64.checked_add_bv_spec epoch 1#u64
  cases h : epoch.checked_add 1#u64 with
  | none => simp [LawfulEpocher.adjacent.default, h, lift]
  | some next =>
    simp [h] at spec
    obtain ⟨a, ha, _, sa⟩ := epoch_bounds_spec self epoch
    obtain ⟨b, hb, _, sb⟩ := epoch_bounds_spec self next
    rcases a with _ | ⟨fa, la⟩ <;> rcases b with _ | ⟨fb, lb⟩ <;>
      simp [LawfulEpocher.adjacent.default, h, ha, hb, lift]
    obtain ⟨hlen, va, wa⟩ := sa fa la rfl
    obtain ⟨_, vb, wb⟩ := sb fb lb rfl
    have step : fb.val = la.val + 1 := by
      have hn : next.val = epoch.val + 1 := by scalar_tac
      rw [vb, wa, va, hn, Nat.add_mul]; omega
    have sum := U64.checked_add_bv_spec la 1#u64
    cases s : la.checked_add 1#u64 with
    | none => simp [s] at sum; scalar_tac
    | some succ =>
      simp [s] at sum
      have : succ = fb := by scalar_tac
      simp [core.option.Option.Insts.CoreCmpPartialEqOption.eq, this]

end FixedEpochs.Insts.Commonware_verification_simplexImpl_specLawfulEpocher

end commonware_verification_simplex.formal.environment.harness
