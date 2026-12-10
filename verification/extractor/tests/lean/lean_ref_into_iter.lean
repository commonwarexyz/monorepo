
-- Each loop over a borrowed collection reads every element once, in order.
abbrev run (x : M U64) : Option U64 :=
  match x.run 10 (World.init []) with | .ok v _ => some v | _ => none

example : run (lean_ref_into_iter.sum_vec #[1, 2, 3]) = some 6 := by rfl
example : run (lean_ref_into_iter.sum_slice #[1, 2, 3]) = some 6 := by rfl
example : run (lean_ref_into_iter.sum_deque ⟨[1, 2, 3]⟩) = some 6 := by rfl
example : run (lean_ref_into_iter.sum_map ⟨[(1, 10), (2, 20)]⟩) = some 30 := by rfl
example : run (lean_ref_into_iter.sum_opt (some 7)) = some 7 := by rfl
example : run (lean_ref_into_iter.sum_chain #[1, 2] #[3, 4]) = some 10 := by rfl
