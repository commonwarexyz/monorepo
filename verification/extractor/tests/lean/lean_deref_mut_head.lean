
/-! ## The value of the generated f, against Rust -/

/-- The value f returns from 1. -/
def fValue : Option Nat :=
  match (lean_deref_mut_head.f 1).run 400 (World.init []) with
  | .ok v _ => some v.toNat
  | _ => none

-- Rust: 1 read, then 5 written through the guard and read: 1 + 5.
example : fValue = some 6 := by rfl
