
-- f lends s by &mut to inner, and inner changes nothing before it waits. The Rust program (each D appends its number to the
-- log when it is dropped), with a future w that is pending at its first poll, logs 312 when
-- the future of f is dropped while w waits, and 314 when it runs to its end.

/-- The log after the future of f is polled once and dropped while w waits. -/
def lean_lent_keep.cancelled : Option Nat :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let fut ← lean_lent_keep.f c M.yield
      let (_, rest) ← M.pollOnce fut
      M.cancel rest
      core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 40
        (World.init []) with
  | .ok v _ => some v.val.toNat
  | _ => none

/-- The log after the future of f runs to its end. -/
def lean_lent_keep.finished : Option Nat :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let fut ← lean_lent_keep.f c M.yield
      Future.await fut
      core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 40
        (World.init []) with
  | .ok v _ => some v.val.toNat
  | _ => none

example : lean_lent_keep.cancelled = some 312 := by rfl

example : lean_lent_keep.finished = some 314 := by rfl
