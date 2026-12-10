
-- 4 + 3 + 2 + 1 through four nested calls.
example : (lean_fix_mut.f (4 : U64)).run 20 (World.init []) = .ok (10 : U64) (World.init []) := by
  rfl
