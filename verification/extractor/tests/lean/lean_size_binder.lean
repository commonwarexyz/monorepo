
-- The size that f binds is the one of Pair<u64>: the run panics at a capacity of 2^59.
example : (lean_size_binder.f ⟨576460752303423488⟩).run 10 (World.init []) = .panic := by rfl
example : (match (lean_size_binder.f ⟨288230376151711744⟩).run 10 (World.init []) with
    | .ok v _ => some v | _ => none) = some ⟨0⟩ := by rfl
