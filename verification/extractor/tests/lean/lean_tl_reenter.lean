
-- Rust: f() = 10 (the inner with adds the outer value 5).
example : (match (lean_tl_reenter.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (10 : U64) := by rfl
