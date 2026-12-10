
-- The else branch of conv returns x by the reflexive impl. The impl of the crate behind the
-- binder of conv, whose goal is the same in Lean, would panic.
abbrev run (x : M lean_local_binder_hand.Bomb) : Option U32 :=
  match x.run 10 (World.init []) with | .ok v _ => some v._0 | _ => none

example : run (lean_local_binder_hand.f ⟨5⟩ ⟨7⟩) = some 5 := by rfl
