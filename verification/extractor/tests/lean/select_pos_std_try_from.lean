
-- 65535 fits in a u16, 65536 does not, as in Rust.
example :
    (match (select_cases.pos_std_try_from.f ⟨65535⟩).run 0 (World.init []) with
      | .ok v _ => some v.toNat
      | _ => none) = some 65535 := by rfl

example :
    (match (select_cases.pos_std_try_from.f ⟨65536⟩).run 0 (World.init []) with
      | .ok v _ => some v.toNat
      | _ => none) = some 7 := by rfl
