
-- The reference is dropped and B::drop does not run: the count stays 0.
example :
    (match (do
        let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        lean_destruct_ref.f ⟨c⟩
        core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10
          (World.init []) with
      | .ok v _ => some v.val | _ => none) = some 0 := by rfl
