
-- f lends s by &mut to inner, and inner takes a counted Arc out of s before it waits, and f keeps another clone. The Rust program (each D appends its number to the
-- log when it is dropped), with a future w that is pending at its first poll, logs 321 when
-- the future of f is dropped while w waits, and 321 when it runs to its end.

/-- The log after the future of f is polled once and dropped while w waits. -/
def arc_lent_arc.cancelled : Option Nat :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let fut ← arc_lent_arc.f c M.yield
      let (_, rest) ← M.pollOnce fut
      M.cancel rest
      core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 40
        (World.init []) with
  | .ok v _ => some v.val.toNat
  | _ => none

/-- The log after the future of f runs to its end. -/
def arc_lent_arc.finished : Option Nat :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let fut ← arc_lent_arc.f c M.yield
      Future.await fut
      core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 40
        (World.init []) with
  | .ok v _ => some v.val.toNat
  | _ => none

example : arc_lent_arc.cancelled = some 321 := by rfl

example : arc_lent_arc.finished = some 321 := by rfl
