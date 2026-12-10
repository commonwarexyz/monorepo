
/-! Theorems about the generated programs of raw/programs.rs, checked by raw/check.sh after the
runner (runner.lean) in the same file. The wrong translations run without them, so that each is
judged by the cases alone. -/

namespace Commonware.Differential.Raw

open Commonware Commonware.Differential Commonware.Differential.Pure

/-- A capacity below `isize::MAX` compares with zero as the number does. -/
theorem usize_ofNat_beq_zero (c : Nat) (hb : c ≤ 2 ^ 63 - 1) :
    (({ val := c.toUInt64 } : Usize) == 0) = (c == 0) := by
  have hc : c.toUInt64.toNat = c := by simp; omega
  by_cases h : c = 0
  · subst h; decide
  · have hne : ({ val := c.toUInt64 } : Usize) ≠ 0 := by
      intro e
      have := congrArg (fun u : Usize => u.val.toNat) e
      simp only [hc] at this
      exact h this
    rw [beq_eq_false_iff_ne.mpr hne]
    simp [h]

/-- A capacity below `isize::MAX` is positive as the number is. -/
theorem usize_ofNat_gt_zero (c : Nat) (hb : c ≤ 2 ^ 63 - 1) :
    (({ val := c.toUInt64 } : Usize).gt 0) = decide (0 < c) := by
  have hc : c.toUInt64.toNat = c := by simp; omega
  have h0 : (Usize.val 0).toNat = 0 := rfl
  simp only [Usize.gt, RInt.gt, RInt.toInt, hc, h0]
  simp

/--
`From<Vec<u8>>` for an adopting buffer cannot panic on an empty vector.

Premises: none. The vector is empty, its capacity is any answer of the oracle, the world is any.
Outcomes: returns normally. Never a panic: the capacity read of `from_vec` is the one
`adopt_vec` uses (the extractor passes it on), so its assert holds when it runs, and every
capacity fits a layout. Never undefined behaviour, never a crash or divergence.
-/
theorem from_vec_empty_ok (w : World) :
    wp (raw_programs.from_vec #[]) ⟨fun _ _ => True, False, fun _ => False, False⟩ w := by
  simp only [raw_programs.from_vec, raw_programs.adopt_vec, alloc.vec.Vec.capacity_eq,
    alloc.vec.Vec.len, Post.bind, wp_simps]
  have hb := Commonware.Std.vecCapacity_u8 0 w.draw.1 (by decide)
  generalize Commonware.Std.vecCapacity 0 1 w.draw.1 = c at hb ⊢
  have hc : c.toUInt64.toNat = c := by simp; omega
  simp only [usize_ofNat_beq_zero c hb.2, usize_ofNat_gt_zero c hb.2, hc]
  by_cases hz : c = 0
  · simp [hz]
  · have hl : Raw.Layout.arrayU8 c = .Ok ⟨c, 1⟩ := by
      simp only [Raw.Layout.arrayU8, Raw.Layout.fromSizeAlign, Raw.Layout.valid, Raw.isizeMax]
      simp
      omega
    simp only [hz, beq_iff_eq, hl, core.result.Result.expect, Raw.adoptVec, Raw.fresh,
      Raw.Ptr.nonNullUnchecked, Raw.Ptr.isNull, Raw.Ptr.address, wp_simps]
    have hp : ∀ k, Raw.place ⟨c, 1⟩ k + 0 ≠ 0 := by
      intro k; simp [Raw.place]
    have hp' : ∀ k, Raw.place ⟨c, 1⟩ k ≠ 0 := fun k => by simpa using hp k
    simp [hp', hz, hb.2, Raw.isizeMax]

end Commonware.Differential.Raw
