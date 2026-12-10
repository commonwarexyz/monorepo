
-- Dropping an A runs A::drop, then the destructor of its field b, which is B::drop.
example :
    (match (do
        let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        lean_wired_drop_order.f ⟨⟨c⟩⟩
        core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10
          (World.init []) with
      | .ok v _ => some v.val | _ => none) = some 1 := by rfl
