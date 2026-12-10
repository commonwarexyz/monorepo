
-- The count of drops of B after a run: every B of the input shares one counter.
abbrev drops {R : Type} (f : core.sync.atomic.Atomic Usize → M R) : Option Nat :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let _ ← f c
      core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 20
        (World.init []) with
    | .ok n _ => some n.val.toNat | _ => none

-- The field b is dropped, the B that r points to is not.
example : drops (fun c => lean_drop_ref_field.drop_s ⟨⟨1, c⟩, ⟨2, c⟩⟩) = some 1 := by rfl
-- A Vec of references drops no B.
example : drops (fun c => lean_drop_ref_field.drop_refs #[⟨1, c⟩, ⟨2, c⟩]) = some 0 := by rfl
