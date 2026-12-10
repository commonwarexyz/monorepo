
-- Rust: f() = 9121 (values[1] = 9 written through the slot, index 1, prior 2, one hit).
example : (match (lean_carrier_struct.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (9121 : U64) := by rfl
