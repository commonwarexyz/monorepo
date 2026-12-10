
-- Rust: f() = 210 (inc 1 = 2, dbl 5 = 10).
example : (match (lean_fnptr_field.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (210 : U64) := by rfl
