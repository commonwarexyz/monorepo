
-- Rust: f() = 11 (add 3, then twice 4).
example : (match (lean_fnptr_cycle.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (11 : U64) := by rfl
