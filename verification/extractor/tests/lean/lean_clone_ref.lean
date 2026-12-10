
-- The three references read 5 each. The clone of the value reads 6.
example :
    (match (lean_clone_ref.f (lean_clone_ref.Counted.mk 5)).run 10 (World.init []) with
      | .ok v _ => some v | _ => none) = some 21 := by rfl
