
-- len reads the number of futures in the set.
example :
    (match (futures_cases.pos_unordered_len.f
        ⟨⟨[futures_cases.common.Now.mk 1, futures_cases.common.Now.mk 2]⟩⟩).run 5 (World.init []) with
      | .ok v _ => some v.val.toNat | _ => none) = some 2 := by rfl
