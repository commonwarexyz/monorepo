
-- Rust: f() = 42 (xfn_a::inc 41).
example : (match (xfn_b.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (42 : U64) := by rfl
