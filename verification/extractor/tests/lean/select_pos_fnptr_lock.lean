
-- Rust: f() = 271 (inc 1 = 2, then triple 2 = 6 and the old inc 10 = 11).
example : (match (select_cases.pos_fnptr_lock.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (271 : U64) := by rfl
