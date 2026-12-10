
-- Both bombs share one cell. Cancelled while other waits, _b drops first (adds 2), then _a
-- (adds 10). The other order would give 11.
example :
    (match (do
        let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← lean_fut_drop_order.f c c M.yield
        let (_, rest) ← M.pollOnce fut
        M.cancel rest
        core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 20
          (World.init []) with
      | .ok v _ => some v.val | _ => none) = some 12 := by rfl

-- Run to the end, the scope drops them in the same order.
example :
    (match (do
        let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← lean_fut_drop_order.f c c (pure ())
        Future.await fut
        core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 20
          (World.init []) with
      | .ok v _ => some v.val | _ => none) = some 12 := by rfl

-- Dropped before its first poll, it made no bomb.
example :
    (match (do
        let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← lean_fut_drop_order.f c c M.yield
        M.cancel fut
        core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 20
          (World.init []) with
      | .ok v _ => some v.val | _ => none) = some 0 := by rfl
