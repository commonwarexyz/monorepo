
/-! ## The value of the generated f, against the Rust program -/

/-- The value f returns in a world where SLOT was never used. -/
def fValue : Option Nat :=
  match (rdx_cl_take.f).run 400 (World.init []) with
  | .ok v _ => some v.toNat
  | _ => none

-- Rust (tests/droplogs): the slot is empty, so take calls create, which gives 3.
example : fValue = some 3 := by rfl
