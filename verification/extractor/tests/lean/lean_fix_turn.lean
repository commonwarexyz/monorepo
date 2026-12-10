
-- Rust: 4231423142042031: each nested call writes back to the places its caller passed.
example : lean_fix_turn.f.run 20 (World.init []) =
    .ok (4231423142042031 : U64) (World.init []) := by
  rfl
