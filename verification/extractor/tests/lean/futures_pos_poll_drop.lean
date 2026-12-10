
-- The log of Rust's run (tests/futures/src/lib.rs): the Noisy inside the awaited future drops
-- when its await ends (2), before the local dropped after the await (1). The result is 5.
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← futures_cases.pos_poll_drop.f log
        let v ← Future.await fut
        let l ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
        pure (v, l)).run 40 (World.init []) with
      | .ok r _ => some (r.1.toNat, r.2.val.toNat) | _ => none) = some (5, 21) := by rfl

-- Dropped before its first poll, f made nothing that logs.
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← futures_cases.pos_poll_drop.f log
        M.cancel fut
        core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed).run 40
          (World.init []) with
      | .ok v _ => some v.val.toNat | _ => none) = some 0 := by rfl
