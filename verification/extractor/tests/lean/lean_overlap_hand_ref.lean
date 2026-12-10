
-- f converts S by the reflexive impl, which returns its argument, and g converts &S by the impl
-- of the crate, which adds 1: the two instances share the head From S S in Lean.
abbrev run (x : M lean_overlap_hand_ref.S) : Option U32 :=
  match x.run 10 (World.init []) with | .ok v _ => some v._0 | _ => none

example : run (lean_overlap_hand_ref.f ⟨5⟩) = some 5 := by rfl
example : run (lean_overlap_hand_ref.g ⟨5⟩) = some 6 := by rfl
