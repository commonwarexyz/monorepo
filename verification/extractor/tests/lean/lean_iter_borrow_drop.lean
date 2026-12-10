
-- The value and the count of drops of B after a run: every B of the input shares one counter.
abbrev run (f : core.sync.atomic.Atomic Usize → M U32) : Option (Nat × Nat) :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let r ← f c
      let n ← core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed
      pure (r, n)).run 20 (World.init []) with
    | .ok (r, n) _ => some (r.toNat, n.val.toNat) | _ => none

-- Borrowing iterators drop no B, also when one is dropped with items left.
example : run (fun c => lean_iter_borrow_drop.entry_deque ⟨[⟨1, c⟩, ⟨2, c⟩]⟩) =
    some (1, 0) := by rfl
example : run (fun c => lean_iter_borrow_drop.entry_slice #[⟨1, c⟩, ⟨2, c⟩]) =
    some (1, 0) := by rfl
example : run (fun c => lean_iter_borrow_drop.entry_for #[⟨1, c⟩, ⟨5, c⟩, ⟨2, c⟩]) =
    some (1, 0) := by rfl
