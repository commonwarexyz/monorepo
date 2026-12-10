
-- Rust: f() = 6181 (0 + 1, (5 + 6 + 7) * 10, (10 + 20 + 30) * 100).
example : (lean_rpitit_two.f).run 100 (World.init []) = .ok (6181 : U64) (World.init []) := by
  rfl
