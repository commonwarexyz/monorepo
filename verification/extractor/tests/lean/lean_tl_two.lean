
-- Rust: f() = 11102 (A = 11 and B = 102: two keys of one type, two slots).
example : (match (lean_tl_two.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (11102 : U64) := by rfl
