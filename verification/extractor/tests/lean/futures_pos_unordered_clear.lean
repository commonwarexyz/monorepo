
-- The log of Rust's run (tests/futures/src/lib.rs): f polled once. clear drops the old set from
-- its head, the future pushed last (3), then the next, which panics in its drop (2): the one
-- pushed first is not dropped. The empty set is moved in before the unwind goes on (clear_out of
-- HANDS_BACK_MODELS), and the frame drops the collector, its value (7), then its local (9).
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← futures_cases.pos_unordered_clear.f log
        let r ← M.catchPanic (do
          let (_, rest) ← M.pollOnce fut
          M.cancel rest)
        let v ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
        pure (r.isNone, v.val.toNat)).run 200 (World.init []) with
      | .ok r _ => some r
      | _ => none) = some (true, 3279) := by rfl
