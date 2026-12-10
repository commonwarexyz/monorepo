
abbrev run (x : M U8) : Option U8 :=
  match x.run 10 (World.init []) with | .ok v _ => some v | _ => none

example : run (lean_strict_index.f #[1, 2] #[3, 4] #[5, 6, 7, 8]) = some 12 := by rfl
