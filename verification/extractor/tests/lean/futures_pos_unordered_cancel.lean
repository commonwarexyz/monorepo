
-- The log of Rust's run (tests/futures/src/lib.rs): f polled once, then dropped. The set polls
-- each future once in the order they were pushed, each time the last of its list (the oracle's
-- draws 3, 3, 3), and links it at its head again. Its poll ends Pending after three polls. The
-- drop of the frame drops the set from its head (3), then the next, which panics in its drop
-- (2): the one pushed first is not dropped. The frame's local drops while that panic unwinds
-- (9).
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← futures_cases.pos_unordered_cancel.f log M.yield M.yield M.yield
        let r ← M.catchPanic (do
          let (_, rest) ← M.pollOnce fut
          M.cancel rest)
        let v ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
        pure (r.isNone, v.val.toNat)).run 200 (World.init [3, 3, 3]) with
      | .ok r _ => some r
      | _ => none) = some (true, 329) := by rfl
