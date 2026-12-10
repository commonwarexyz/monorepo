
-- Rust: f() = 910000 (get = 9, items(3) of Wrap (Wrap Base) is Base's 0..5).
example : (lean_rpitit.f).run 100 (World.init []) = .ok (910000 : U64) (World.init []) := by
  rfl
