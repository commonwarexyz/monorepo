
-- The count of drops of B after a run: every B of the input shares one counter.
abbrev drops (f : lean_iter_ref_drop.B → M Usize) : Option Nat :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let _ ← f ⟨c⟩
      core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10
        (World.init []) with
    | .ok v _ => some v.val.toNat | _ => none

-- Through a borrowed Vec or VecDeque no B is dropped.
example : drops (fun b => lean_iter_ref_drop.entry_vec #[b, b]) = some 0 := by rfl
example : drops (fun b => lean_iter_ref_drop.entry_deque ⟨[b, b]⟩) = some 0 := by rfl

-- By value both are dropped: the one taken and the one left in the iterator.
example : drops (fun b => lean_iter_ref_drop.first_owned #[b, b]) = some 2 := by rfl
