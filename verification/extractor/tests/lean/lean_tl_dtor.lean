
-- Rust: f() = 122 (the drops of 1 and 10, then 100 inside a with, read before and after).
example : (match (lean_tl_dtor.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (122 : U64) := by rfl
