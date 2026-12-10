
-- Rust: f() = 22 (B's items 10..12 = 21, A's base 1).
example : (lean_rpitit_default.f).run 100 (World.init []) = .ok (22 : U64) (World.init []) := by
  rfl
