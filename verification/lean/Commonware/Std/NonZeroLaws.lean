import Commonware.Std.CoreData

/-!
# Laws of the `NonZero` model

`NonZero::new` answers `None` exactly for 0, and a `Some` answer holds the value given.
-/

/-- `NonZero::new` of a value that is not zero. -/
theorem core.num.nonzero.NonZero.new_of_ne {T : Type} [DecidableEq T] [OfNat T 0] {n : T}
    (h : n ≠ 0) : core.num.nonzero.NonZero.new n = pure (some ⟨n, h⟩) := by
  simp [core.num.nonzero.NonZero.new, h]

/-- The value of a `Some` answer of `NonZero::new n` is `n`. -/
theorem core.num.nonzero.NonZero.dite_eq_some {T : Type} [OfNat T 0] {n : T} [Decidable (n = 0)]
    {v : core.num.nonzero.NonZero T} :
    ((if h : n = 0 then none else some (⟨n, h⟩ : core.num.nonzero.NonZero T)) = some v) ↔
      v.val = n := by
  obtain ⟨x, hx⟩ := v
  by_cases h : n = 0
  · subst h
    simp only [dite_true, reduceCtorEq, false_iff]
    exact hx
  · simp only [h, dite_false, Option.some.injEq, core.num.nonzero.NonZero.mk.injEq]
    exact eq_comm

/-- `NonZero::new(0)` is `None`. -/
theorem core.num.nonzero.NonZero.new_zero {T : Type} [DecidableEq T] [OfNat T 0] :
    core.num.nonzero.NonZero.new (0 : T) = pure none := by
  simp [core.num.nonzero.NonZero.new]
