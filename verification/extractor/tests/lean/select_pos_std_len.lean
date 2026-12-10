
-- (2..7).len() is 5 and (7..2).len() is 0, as Rust returns them.
example :
    (match (select_cases.pos_std_len.f ⟨2⟩ ⟨7⟩).run 0 (World.init []) with
      | .ok v _ => some v.val.toNat
      | _ => none) = some 5 := by rfl

example :
    (match (select_cases.pos_std_len.f ⟨7⟩ ⟨2⟩).run 0 (World.init []) with
      | .ok v _ => some v.val.toNat
      | _ => none) = some 0 := by rfl
