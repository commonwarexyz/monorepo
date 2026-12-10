
-- The impls of NAMED are bound by name and compute as Rust does: the conversion copies the
-- string, and the loop over the option visits its value once.
abbrev run (x : M (String × U8)) : Option (String × U8) :=
  match x.run 10 (World.init []) with | .ok v _ => some v | _ => none

example : run (lean_strict_named.f "ab" (some 7)) = some ("ab", 7) := by rfl
example : run (lean_strict_named.f "" none) = some ("", 0) := by rfl
