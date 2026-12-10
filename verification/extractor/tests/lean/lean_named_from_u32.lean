
-- u64::from of a u32 keeps its value, the largest one included.
abbrev run (x : M U64) : Option U64 :=
  match x.run 10 (World.init []) with | .ok v _ => some v | _ => none

example : run (lean_named_from_u32.f 7) = some 7 := by rfl
example : run (lean_named_from_u32.f 0xFFFFFFFF) = some 0xFFFFFFFF := by rfl
