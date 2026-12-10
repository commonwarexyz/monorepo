
-- Dropped before its first poll, the future of f drops its captures only: no Bomb exists yet.
example :
    (match (do
        let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← lean_fut_unpolled.f c (pure ())
        M.cancel fut
        core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 20
          (World.init []) with
      | .ok v _ => some v.val | _ => none) = some 0 := by rfl

-- Run to the end, it builds the Bomb and drops it once.
example :
    (match (do
        let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← lean_fut_unpolled.f c (pure ())
        Future.await fut
        core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 20
          (World.init []) with
      | .ok v _ => some v.val | _ => none) = some 1 := by rfl

-- Dropped while it waits inside inner, it drops the Bomb once.
example :
    (match (do
        let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← lean_fut_unpolled.f c M.yield
        let (_, rest) ← M.pollOnce fut
        M.cancel rest
        core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 20
          (World.init []) with
      | .ok v _ => some v.val | _ => none) = some 1 := by rfl
