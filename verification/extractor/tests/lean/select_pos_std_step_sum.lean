
-- 0 + 3 + 6 + 9 = 18 below 10, as Rust returns it.
example :
    (match (select_cases.pos_std_step_sum.f ⟨10⟩).run 20 (World.init []) with
      | .ok v _ => some v.val.toNat
      | _ => none) = some 18 := by rfl
