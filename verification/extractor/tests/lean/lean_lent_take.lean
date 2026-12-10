
-- f lends s by &mut to inner, and inner takes s.a out before it waits. The Rust program (each D appends its number to the
-- log when it is dropped), with a future w that is pending at its first poll, logs 132 when
-- the future of f is dropped while w waits, and 312 when it runs to its end.

/-- The log after the future of f is polled once and dropped while w waits. -/
def lean_lent_take.cancelled : Option Nat :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let fut ← lean_lent_take.f c M.yield
      let (_, rest) ← M.pollOnce fut
      M.cancel rest
      core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 40
        (World.init []) with
  | .ok v _ => some v.val.toNat
  | _ => none

/-- The log after the future of f runs to its end. -/
def lean_lent_take.finished : Option Nat :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let fut ← lean_lent_take.f c M.yield
      Future.await fut
      core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 40
        (World.init []) with
  | .ok v _ => some v.val.toNat
  | _ => none

example : lean_lent_take.cancelled = some 132 := by rfl

example : lean_lent_take.finished = some 312 := by rfl
