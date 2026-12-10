
-- 0 + 1 + 2 + 3 = 6, as Rust returns it.
example :
    (match (select_cases.pos_std_range_u32.f 4).run 20 (World.init []) with
      | .ok v _ => some v.toNat
      | _ => none) = some 6 := by rfl
