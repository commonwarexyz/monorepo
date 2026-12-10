
-- 2 from the slice, 3 + 1 from the vector.
example :
    (match (lean_overlap_bound.f #[1, 2] #[1, 2, 3]).run 10 (World.init []) with
      | .ok v _ => some v | _ => none) = some 6 := by rfl
