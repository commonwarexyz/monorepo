
-- Rust: f() = 1217171258200010. Each block runs at the instance of its use: pick is 1 at Small
-- (8 <= 128) and 2 at Big (200 > 128).
example : (match lean_inline_const.f.run 100 (World.init []) with
    | .ok v _ => some v | _ => none) = some (1217171258200010 : U64) := by rfl

example : (lean_inline_const.pick (T := lean_inline_const.Small)).run 10 (World.init []) =
    .ok (1 : U64) (World.init []) := by rfl
example : (lean_inline_const.pick (T := lean_inline_const.Big)).run 10 (World.init []) =
    .ok (2 : U64) (World.init []) := by rfl

-- An instance of size 0, which Rust rejects at compile time (E0080: the block's unwrap panics):
-- the Lean constant panics when it runs there, a behaviour of no compiled program.
instance zeroWidth : lean_inline_const.ext.Width Unit := ⟨0⟩
example : (lean_inline_const.nonzero.const_0 (T := Unit)).run 10 (World.init []) = .panic := by
  rfl
example : (lean_inline_const.nonzero (T := Unit)).run 10 (World.init []) = .panic := by rfl
