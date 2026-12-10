
-- Rust: f() = 3 (inc 2). The type of the pointer also lists triple, which only set makes.
example : (match (lean_fnptr_unseen.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (3 : U64) := by rfl
