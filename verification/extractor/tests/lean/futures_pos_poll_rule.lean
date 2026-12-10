
-- Awaited, the future of f returns what Rust's block_on returns (tests/futures/src/lib.rs):
-- the inner future's 7, tagged with the index 3.
example :
    (match (do
        let fut ← futures_cases.pos_poll_rule.f
        Future.await fut).run 20 (World.init []) with
      | .ok v _ => some (v.1.val.toNat, v.2.toNat) | _ => none) = some (3, 7) := by rfl
