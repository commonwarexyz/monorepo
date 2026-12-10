
-- The second page of the buffers, (1, [2, 3]), as Rust returns it.
example :
    (match select_cases.pos_std_flat_map.f.run 20 (World.init []) with
      | .ok v _ => some (v.map fun (i, b) => (i.val.toNat, b.toNat))
      | _ => none) = some (some (1, 2)) := by rfl
