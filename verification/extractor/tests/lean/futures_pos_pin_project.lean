
-- Awaited, the future of f returns what Rust's block_on returns (tests/futures/src/lib.rs): the
-- 7 of the async fn the projection polls, tagged with the index 3 it reads.
example :
    (match (do
        let fut ← futures_cases.pos_pin_project.f
        Future.await fut).run 20 (World.init []) with
      | .ok v _ => some (v.1.val.toNat, v.2.toNat) | _ => none) = some (3, 7) := by rfl
