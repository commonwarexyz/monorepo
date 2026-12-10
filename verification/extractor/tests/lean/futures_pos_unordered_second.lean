
-- The log of Rust's run (tests/futures/src/lib.rs): f polled once. The set polls the future
-- pushed first, the last of its list (the oracle's draw 2): it waits and is linked at the head
-- again. Then the second, now the last of the list (draw 2): its generated poll moves a field
-- out and panics: it drops what it moved (3), the set drops it at once (4), the collector hands
-- back its state, and the frame drops it, the waiting future left in the set (12), then its
-- local (9).
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← futures_cases.pos_unordered_second.f log M.yield M.yield
        let r ← M.catchPanic (do
          let (_, rest) ← M.pollOnce fut
          M.cancel rest)
        let v ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
        pure (r.isNone, v.val.toNat)).run 200 (World.init [2, 2]) with
      | .ok r _ => some r
      | _ => none) = some (true, 34129) := by rfl
