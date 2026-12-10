
-- Awaited, f [1, 2, 3] returns 2, as Rust's block_on does (tests/futures/src/lib.rs): the
-- output of the future pushed first, plus one. The first poll of the set is pending (oracle
-- answer 0). The poll of First hands that Pending on, the await yields (0: the process goes
-- on) and polls again, and the set then polls the future pushed first (3).
example :
    (match (do
        let fut ← futures_cases.pos_poll_pending.f #[(1 : U64), 2, 3]
        Future.await fut).run 40 (World.init [0, 0, 3]) with
      | .ok v _ => some v.toNat | _ => none) = some 2 := by rfl

-- Without the pending poll the same value comes at the first poll.
example :
    (match (do
        let fut ← futures_cases.pos_poll_pending.f #[(1 : U64), 2, 3]
        Future.await fut).run 40 (World.init [3]) with
      | .ok v _ => some v.toNat | _ => none) = some 2 := by rfl
