
-- The third item, 21, as Rust returns it.
example :
    (match select_cases.pos_std_flat_map_map.f.run 20 (World.init []) with
      | .ok v _ => some (v.map fun x => x.val.toNat)
      | _ => none) = some (some 21) := by rfl
