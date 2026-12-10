import Commonware.Core.Tactics

/-!
# Worked examples

Each definition has the shape the extractor emits. Each theorem shows the intended proof style.
-/

namespace Commonware.Example

/-- Straight-line code: `(x + y) / 2` when `x + y` stays under a bound. -/
def midpoint (x y : U64) : M U64 := do
  let s ← U64.add x y
  massert (U64.lt s 1000)
  U64.div s 2

/-- `midpoint` does not panic on small inputs and returns the floor of the mean. -/
theorem midpoint_spec (x y : U64) (w : World)
    (hx : RInt.toInt x < 500) (hy : RInt.toInt y < 500) :
    wp (midpoint x y)
      { ok := fun r w' => w' = w ∧ RInt.toInt r = (RInt.toInt x + RInt.toInt y) / 2 } w := by
  unfold midpoint
  wp_run
  all_goals rint_omega

/-- A loop: add `step` to an accumulator `n` times. -/
def repeatAdd (n step : U32) : M U32 :=
  rustLoop (fun (s : U32 × U32) => do
    let (i, acc) := s
    if U32.lt i n then do
      let acc ← U32.add acc step
      let i ← U32.add i 1
      pure (.inl (i, acc))
    else
      pure (.inr acc)) (0, 0)

/-- `repeatAdd` terminates without overflow when the product fits, and returns the product. -/
theorem repeatAdd_spec (n step : U32) (w : World)
    (h : RInt.toInt n * RInt.toInt step ≤ 4294967295) :
    wp (repeatAdd n step)
      { ok := fun r w' => w' = w ∧ RInt.toInt r = RInt.toInt n * RInt.toInt step } w := by
  unfold repeatAdd
  refine wp_rustLoop_variant
    (fun s w' => w' = w ∧ RInt.toInt s.1 ≤ RInt.toInt n ∧
      RInt.toInt s.2 = RInt.toInt s.1 * RInt.toInt step)
    (fun s _ => (RInt.toInt n - RInt.toInt s.1).toNat) ?_ ?_
  · rintro ⟨i, acc⟩ w' ⟨rfl, hi, hacc⟩
    simp only at hi hacc
    -- The one nonlinear fact: the next partial product stays under the final product.
    have hs := RInt.toInt_nonneg (T := U32) rfl step
    have hstep : RInt.toInt i < RInt.toInt n →
        RInt.toInt i * RInt.toInt step + RInt.toInt step ≤ RInt.toInt n * RInt.toInt step := by
      intro hlt
      have := Int.mul_le_mul_of_nonneg_right (show RInt.toInt i + 1 ≤ RInt.toInt n by omega) hs
      rwa [Int.add_mul, Int.one_mul] at this
    wp_run
    all_goals (try rint_omega)
    all_goals rint_norm
    · rename_i z1 hz1 z _ _ _ hz
      rw [hz1, hz, hacc, Int.add_mul, Int.one_mul]
    · rename_i hge
      have : RInt.toInt i = RInt.toInt n := by omega
      rw [hacc, this]
  · simp only [true_and]
    rint_omega

end Commonware.Example
