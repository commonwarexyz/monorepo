
-- The value and the count of drops of B after a run: every B of the input shares one counter.
abbrev run (f : core.sync.atomic.Atomic Usize → M U32) : Option (Nat × Nat) :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let r ← f c
      let n ← core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed
      pure (r, n)).run 20 (World.init []) with
    | .ok (r, n) _ => some (r.toNat, n.val.toNat) | _ => none

-- Over references nothing is dropped: the rejected 1 and the kept 2 and 3 are borrowed.
example : run (fun c => lean_filter_ref_item.filter_refs #[⟨1, c⟩, ⟨2, c⟩, ⟨3, c⟩]) =
    some (5, 0) := by rfl
example : run (fun c => lean_filter_ref_item.filter_slice #[⟨1, c⟩, ⟨2, c⟩, ⟨3, c⟩]) =
    some (5, 0) := by rfl
-- By value every B is dropped: the rejected one by filter, the kept ones in the loop.
example : run (fun c => lean_filter_ref_item.filter_owned #[⟨1, c⟩, ⟨2, c⟩, ⟨3, c⟩]) =
    some (5, 3) := by rfl
