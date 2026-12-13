import CommonwareSimplex.Gen.Funs
import CommonwareVerification.Check

/-! # Fixed epoch binding

The extracted lookup is the arithmetic called by `FixedEpocher::containing`.
An implementor proves that successful ingestion requires the lookup to return
the certificate's epoch. The corollary then binds that epoch to the block height.
-/

open Aeneas Aeneas.Std
open commonware_verification_simplex

namespace CommonwareSimplex

private theorem spec_result {run : Result α} {post : α → Prop} (h : WP.spec run post) :
    ∃ value, run = .ok value ∧ post value := by
  cases run using Result.cases <;> simp_all

private theorem bounds_spec (length epoch : U64) (hlen : 1 < length.val) :
    fixed_epoch.bounds length epoch ⦃
      fun result => match result with
      | none => U64.max < epoch.val * length.val + (length.val - 1)
      | some (first, last) =>
          U64.checked_mul epoch length = some first ∧
          first.val = epoch.val * length.val ∧ last.val = first.val + (length.val - 1)
    ⦄ := by
  unfold fixed_epoch.bounds
  have mulSpec := U64.checked_mul_bv_spec epoch length
  cases hm : U64.checked_mul epoch length with
  | none =>
    simp only [hm, lift, bind_ok, WP.spec_ok] at *
    omega
  | some first =>
    simp only [hm, lift, bind_ok] at *
    have hsub := U64.sub_spec (x := length) (y := 1#u64) (by scalar_tac)
    obtain ⟨delta, hd, hdv, _⟩ := CommonwareSimplex.spec_result hsub
    rw [hd]
    simp only [bind_ok]
    have addSpec := U64.checked_add_bv_spec first delta
    cases ha : U64.checked_add first delta with
    | none =>
      simp only [ha, WP.spec_ok] at *
      scalar_tac
    | some last =>
      simp only [ha, WP.spec_ok] at *
      scalar_tac

/-- A configured fixed strategy returns the quotient's full interval when its last
height fits, and returns `none` when that interval would overflow. -/
theorem fixed_epoch_containing_spec (length height : U64) (hlen : 1 < length.val) :
    fixed_epoch.containing length height ⦃
      fun result => match result with
      | none => U64.max < (height.val / length.val) * length.val + (length.val - 1)
      | some (epoch, first, last) =>
          epoch.val = height.val / length.val ∧
          U64.checked_mul epoch length = some first ∧
          first.val = epoch.val * length.val ∧ last.val = first.val + (length.val - 1) ∧
          first.val ≤ height.val ∧ height.val ≤ last.val
    ⦄ := by
  obtain ⟨epoch, hdiv, hepoch⟩ := UScalar.div_spec height (y := length) (by omega)
  obtain ⟨bounds, hbounds, hb⟩ := CommonwareSimplex.spec_result (bounds_spec length epoch hlen)
  unfold fixed_epoch.containing
  rw [hdiv]
  simp only [bind_ok]
  rw [hbounds]
  cases bounds with
  | none => simpa only [bind_ok, WP.spec_ok, ← hepoch] using hb
  | some bounds =>
    obtain ⟨first, last⟩ := bounds
    obtain ⟨hmul, hfirst, hlast⟩ := hb
    simp only [bind_ok]
    change WP.spec (Result.ok (some (epoch, first, last))) _
    rw [WP.spec_ok]
    have hmod := Nat.mod_lt height.val (show 0 < length.val by omega)
    have hdecomp := Nat.mod_add_div height.val length.val
    rw [Nat.mul_comm length.val, ← hepoch, ← hfirst] at hdecomp
    exact ⟨hepoch, hmul, hfirst, hlast, by omega, by omega⟩

/-- Compose the implementor's ingestion obligation with the production fixed
epoch lookup. The implementor supplies the success relation for its own
block-certificate pair, and proves success requires the supplied lookup to
yield the signed epoch. The lookup uses that block's actual height. -/
theorem accepted_certificate_epoch
    (ingested : Option U64 → U64 → Prop)
    (checks_epoch : ∀ block_epoch certificate_epoch,
      ingested block_epoch certificate_epoch → block_epoch = some certificate_epoch)
    (length height certificate_epoch : U64) (hlen : 1 < length.val)
    (accepted : (do
      let range ← fixed_epoch.containing length height
      pure (range.map Prod.fst)) ⦃
        fun block_epoch => ingested block_epoch certificate_epoch ⦄) :
    certificate_epoch.val = height.val / length.val := by
  obtain ⟨range, hlookup, hspec⟩ := CommonwareSimplex.spec_result (fixed_epoch_containing_spec length height hlen)
  rw [hlookup] at accepted
  simp only [bind_ok, pure, WP.spec_ok] at accepted
  have hchecked := checks_epoch _ _ accepted
  cases range with
  | none => simp at hchecked
  | some range =>
    obtain ⟨epoch, first, last⟩ := range
    have heq : epoch = certificate_epoch := Option.some.inj hchecked
    exact heq ▸ hspec.1

end CommonwareSimplex

namespace commonware_verification_simplex.formal.claims

theorem fixed_epoch_contains_height.holds : claim% fixed_epoch_contains_height := by
  intro length height
  unfold fixed_epoch_contains_height
  split
  · rfl
  · rename_i hlen
    have hlen' : 1 < length.val := by scalar_tac
    obtain ⟨range, hrange, hspec⟩ :=
      CommonwareSimplex.spec_result (CommonwareSimplex.fixed_epoch_containing_spec length height hlen')
    rw [hrange]
    cases range with
    | none => simp [bind_ok]
    | some range =>
      obtain ⟨epoch, first, last⟩ := range
      obtain ⟨_, hmul, _, hlast, hfirst_ok, hlast_ok⟩ := hspec
      have hsub := U64.sub_spec (x := last) (y := first) (by omega)
      have hdelta := U64.sub_spec (x := length) (y := 1#u64) (by scalar_tac)
      obtain ⟨span, hspan, hspanv, _⟩ := CommonwareSimplex.spec_result hsub
      obtain ⟨delta, hd, hdv, _⟩ := CommonwareSimplex.spec_result hdelta
      have hs : span = delta := by scalar_tac
      simp [bind_ok, lift, hmul, hfirst_ok, hlast_ok, hspan, hd, hs]

end commonware_verification_simplex.formal.claims
