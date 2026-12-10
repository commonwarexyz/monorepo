
-- Rust: f(true) = 13 (the closure), f(false) = 8 (dbl).
example : (match (lean_fnptr_closure.f true).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (13 : U64) := by rfl

example : (match (lean_fnptr_closure.f false).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (8 : U64) := by rfl
