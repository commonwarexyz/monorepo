
-- The logs of Rust's runs (tests/select/src/lib.rs). A select! keeps its branch futures in one
-- tuple, which the select owns: it drops the tuple once, as the polls left it, after its await,
-- at a panic as the first entry of the unwind, or when the frame is dropped while it waits.

-- f polled once: branch 1 is pending, the generated poll of branch 2 moves a field out and
-- panics: it drops what it moved (1) and hands back its state, the select hands back its tuple,
-- and the frame drops the tuple as the polls left it, branch 1 (3) then the state of branch 2
-- (2), then its local (9). The panic ends the poll with the log 1329.
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← select_cases.pos_select_handback.f log M.yield
        let r ← M.catchPanic (do
          let (_, rest) ← M.pollOnce fut
          M.cancel rest)
        let v ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
        pure (r.isNone, v.val.toNat)).run 200 (World.init []) with
      | .ok r _ => some r
      | _ => none) = some (true, 1329) := by rfl

-- g awaited: branch 1 wins at its first poll. The select drops the tuple after its await, the
-- unpolled branch 2 with the value it holds (3), the handler returns 5, and the frame drops its
-- local at its end (9): 39.
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← select_cases.pos_select_handback.g log M.yield
        let r ← Future.await fut
        let v ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
        pure (r.val.toNat, v.val.toNat)).run 200 (World.init []) with
      | .ok r _ => some r
      | _ => none) = some (5, 39) := by rfl

-- h polled once, both branches pending, then dropped: the frame drops the tuple as the polls
-- left it (3, 4), then its local (9): 349.
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← select_cases.pos_select_handback.h log M.yield M.yield
        let (_, rest) ← M.pollOnce fut
        M.cancel rest
        let v ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
        pure v.val.toNat).run 200 (World.init []) with
      | .ok r _ => some r
      | _ => none) = some 349 := by rfl

-- k polled once: the middle branch panics after it moved a field out (1), then the tuple drops
-- as the polls left it (3, 2, 5), then the local (9): 13259.
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← select_cases.pos_select_handback.k log M.yield M.yield
        let r ← M.catchPanic (do
          let (_, rest) ← M.pollOnce fut
          M.cancel rest)
        let v ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
        pure (r.isNone, v.val.toNat)).run 200 (World.init []) with
      | .ok r _ => some r
      | _ => none) = some (true, 13259) := by rfl

-- m awaited: the generated branch wins, its poll drops what it moved (1). The select drops the
-- tuple after its await, the pending branch (3) and the winner as its poll left it (2), the
-- handler returns 1, and the frame drops its local at its end (9): 1329.
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← select_cases.pos_select_handback.m log M.yield
        let r ← Future.await fut
        let v ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
        pure (r.val.toNat, v.val.toNat)).run 200 (World.init []) with
      | .ok r _ => some r
      | _ => none) = some (1, 1329) := by rfl
