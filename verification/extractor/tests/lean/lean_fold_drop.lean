
-- The count of drops of B after a run: every B of the input shares one counter.
abbrev foldDrops (f : lean_fold_drop.B → M Usize) : Option Nat :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let _ ← f ⟨c⟩
      core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 20
        (World.init []) with
    | .ok v _ => some v.val.toNat | _ => none

-- take(0): no item reaches the closure, and the end of fold drops both through the Take.
example : foldDrops (fun b => lean_fold_drop.fold_taken #[b, b] 0) = some 2 := by rfl

-- take(1): the closure drops the first, and the end of fold drops the other.
example : foldDrops (fun b => lean_fold_drop.fold_taken #[b, b] 1) = some 2 := by rfl
