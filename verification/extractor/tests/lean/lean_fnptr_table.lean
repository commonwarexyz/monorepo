
-- Rust: f() = 16 (((1 + 1) * 2) squared).
example : (match (lean_fnptr_table.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (16 : U64) := by rfl
