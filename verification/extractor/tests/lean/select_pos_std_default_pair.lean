
-- The pair of defaults, as Rust returns it.
example :
    (match select_cases.pos_std_default_pair.f.run 0 (World.init []) with
      | .ok v _ => some (v.1.toNat, v.2.toNat)
      | _ => none) = some (0, 0) := by rfl
