
-- Rust: g(3) * 100 + sum_to(3) = 308. The nested calls of g go through the Option::map model.
example : (lean_fix_item.f (3 : U64)).run 40 (World.init []) =
    .ok (308 : U64) (World.init []) := by
  rfl
