
-- The log of Rust's run (tests/futures/src/lib.rs): f polled once. The set polls the future
-- pushed first, the last of its list (the oracle's draw 2). Its generated poll moves a field out
-- and is ready with a value: the moved field drops as the poll returns (5), the set drops the
-- finished future at once and its field panics in its drop (6). The value leaks: 8 is never
-- logged. The collector hands back its state, and the frame drops it, the future left in the
-- set (34), then its local (9).
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← futures_cases.pos_unordered_ready.f log
        let r ← M.catchPanic (do
          let (_, rest) ← M.pollOnce fut
          M.cancel rest)
        let v ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
        pure (r.isNone, v.val.toNat)).run 200 (World.init [2]) with
      | .ok r _ => some r
      | _ => none) = some (true, 56349) := by rfl
