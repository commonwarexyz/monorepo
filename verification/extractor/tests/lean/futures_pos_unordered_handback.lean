
-- The log of Rust's run (tests/futures/src/lib.rs): f polled once. The set polls the future
-- pushed first, the last of its list (the oracle's draw 2). Its generated poll moves a field
-- out and panics: it drops what it moved (1), the set drops it at once (2), the collector hands
-- back its state, and the frame drops it, the future left in the set (34), then its local (9).
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← futures_cases.pos_unordered_handback.f log
        let r ← M.catchPanic (do
          let (_, rest) ← M.pollOnce fut
          M.cancel rest)
        let v ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
        pure (r.isNone, v.val.toNat)).run 200 (World.init [2]) with
      | .ok r _ => some r
      | _ => none) = some (true, 12349) := by rfl
