
-- f awaits sum of two ready futures that are a data type: 7, as block_on gives in Rust
-- (tests/futures/src/lib.rs).
example :
    (match (do
        let fut ← futures_cases.pos_embed_items.f
        Future.await fut).run 50 (World.init []) with
      | .ok v _ => some v.toNat | _ => none) = some 7 := by rfl
