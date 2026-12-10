-- The Rust program (with a noop waker) prints 2 11, then 5, then Ready(10) 5: f drops one
-- stored future before its first poll (its Bomb adds 10) and awaits the other (1 * 2, its Bomb
-- adds 1 when its body ends). A future of make c 5 dropped unpolled adds 5. Polled once, it
-- runs to its end (Ready 10, the Bomb adds 5), and the drop of the finished future adds nothing.

/-- The result of f and the counter afterwards. -/
def lean_dyn_local.runF : Option (Nat × Nat) :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let fut ← lean_dyn_local.f c
      let r ← Future.await fut
      let n ← core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed
      pure (r, n)).run 30 (World.init []) with
  | .ok (r, n) _ => some (r.val.toNat, n.val.toNat)
  | _ => none

example : lean_dyn_local.runF = some (2, 11) := by rfl

/-- A stored future dropped before its first poll drops its captures. -/
example :
    (match (do
        let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let s ← lean_dyn_local.make c (5 : Usize)
        Commonware.DynFut.drop s
        core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 30
          (World.init []) with
      | .ok v _ => some v.val.toNat | _ => none) = some 5 := by rfl

/-- Polled once, the body runs to its end, and the finished future owes nothing. -/
example :
    (match (do
        let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let s ← lean_dyn_local.make c (5 : Usize)
        let (p, s) ← Commonware.DynFut.poll s
        Commonware.DynFut.drop s
        let n ← core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed
        pure (p, n)).run 30 (World.init []) with
      | .ok (.Ready v, n) _ => some (v.val.toNat, n.val.toNat) | _ => none) = some (10, 5) := by rfl
