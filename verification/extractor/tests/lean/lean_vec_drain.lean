
-- The value of a run, or none when it panics or stops otherwise.
abbrev runVal {α : Type} (m : M α) : Option α :=
  match m.run 20 (World.init []) with
    | .ok v _ => some v | _ => none

-- The value of a run and the count of drops of B after it: every B of the input shares one
-- counter.
abbrev drainDrops (f : lean_vec_drain.B → M Usize) : Option (Nat × Nat) :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let n ← f ⟨c⟩
      let d ← core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed
      pure (n, d)).run 20 (World.init []) with
    | .ok (n, d) _ => some (n.val.toNat, d.val.toNat) | _ => none

-- 1..=2 of [1, 2, 3, 4, 5]: the vector keeps 1, 4, 5.
example : runVal (lean_vec_drain.keep_ends #[1, 2, 3, 4, 5] ⟨1⟩ ⟨2⟩) = some (⟨3⟩, #[1, 4, 5]) := by
  rfl

-- 1..=2 of a vector of two: the end is past the length, so drain panics.
example : runVal (lean_vec_drain.keep_ends #[1, 2] ⟨1⟩ ⟨2⟩) = none := by rfl

-- 2..=1 of a vector of three: the start is past the end, so drain panics.
example : runVal (lean_vec_drain.keep_ends #[1, 2, 3] ⟨2⟩ ⟨0⟩) = none := by rfl

-- 1.. of three B: the drain drops two at the end of its statement, the vector the third at the
-- end of cut, and the length between is 1.
example : drainDrops (fun b => lean_vec_drain.cut #[b, b, b] ⟨1⟩) = some (1, 3) := by rfl
