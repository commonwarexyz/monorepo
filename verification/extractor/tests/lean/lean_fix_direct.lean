
-- f n 0 = 2 n while the depth stays within 3, and a panic of the call nested at depth 4.
example : (lean_fix_direct.f (3 : U64) (0 : U64)).run 20 (World.init []) =
    .ok (6 : U64) (World.init []) := by rfl

example : (lean_fix_direct.f (5 : U64) (0 : U64)).run 20 (World.init []) = .panic := by rfl

-- With fuel for two nested calls only, the third is cut off: div, which more fuel unfolds.
example : (lean_fix_direct.f (3 : U64) (0 : U64)).run 2 (World.init []) = .div := by rfl

