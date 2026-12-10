
-- Rust: f() = 2 (the RefMut writes 2 at its drop, the Ref reads it).
example : (match (lean_refcell_local.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (2 : U64) := by rfl
