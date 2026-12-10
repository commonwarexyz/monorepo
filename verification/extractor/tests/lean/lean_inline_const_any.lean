
-- Rust: f() = 961 (A.plus() = 9, B.plus() = 61): the block runs at the instance of each call.
example : (lean_inline_const_any.f).run 20 (World.init []) = .ok (961 : U64) (World.init []) := by
  rfl
