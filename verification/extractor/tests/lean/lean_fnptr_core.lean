
-- Rust: f() = 2 (u64::MAX wrapping_add 3 = 2, 3 saturating_sub 5 = 0, pick gives 2 then 0).
example : (match (lean_fnptr_core.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (2 : U64) := by rfl
