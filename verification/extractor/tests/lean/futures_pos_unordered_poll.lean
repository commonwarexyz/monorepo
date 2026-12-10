
-- Awaited, f [1, 2, 3] sums the outputs of the three futures of the set: 6, as Rust's
-- block_on returns (tests/futures/src/lib.rs). The oracle picks which future each poll of the
-- set polls: here the first of the set, whose head is the last one pushed.
example :
    (match (do
        let fut ← futures_cases.pos_unordered_poll.f #[(1 : U64), 2, 3]
        Future.await fut).run 40 (World.init [1, 1, 1]) with
      | .ok v _ => some v.toNat | _ => none) = some 6 := by rfl

-- Polled in the order they were pushed, as the ready queue of futures-util polls them first.
example :
    (match (do
        let fut ← futures_cases.pos_unordered_poll.f #[(1 : U64), 2, 3]
        Future.await fut).run 40 (World.init [3, 2, 1]) with
      | .ok v _ => some v.toNat | _ => none) = some 6 := by rfl
