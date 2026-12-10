-- Rust: f() = 9992110. Heads 0 and 1 after slot 1 moved from blob 7 to blob 8, pops 1 then 2,
-- then blob 8 has no list (9), and after unlink blob 7 has none (9).
example : (match (select_cases.pos_residency.f).run 2000 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (9992110 : U64) := by rfl
