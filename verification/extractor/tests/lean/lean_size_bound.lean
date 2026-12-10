
abbrev run (x : M Usize) : Option Usize :=
  match x.run 10 (World.init []) with | .ok v _ => some v | _ => none

-- 2^59 elements of 16 bytes reach 2^63 bytes: Rust panics, and so does the model. Half as many
-- fit.
example : run (lean_size_bound.f (576460752303423488 : Usize)) = none := by rfl
example : run (lean_size_bound.f (288230376151711744 : Usize)) = some (0 : Usize) := by rfl
