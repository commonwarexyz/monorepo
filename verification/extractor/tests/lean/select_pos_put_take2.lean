
instance : Commonware.RawBytes.OwnerDrops := ⟨fun _ _ => pure ()⟩

-- The two bytes of the inner Take, and the slice after them, as the Rust test takes_two.
example : (match (do
      let (b, s) ← select_cases.pos_put_take2.f #[1, 2, 3, 4]
      pure (← Commonware.RawBytes.Bytes.asRef b, s)).run 20 (World.init []) with
    | .ok r _ => some r | _ => none) = some (#[1, 2], #[3, 4]) := by rfl
