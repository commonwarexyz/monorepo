-- The Rust program returns (6, 0, 42) for f: Y's a runs the default body over Y's base
-- ((2 + 1) * 2), X's a its own (0 * 2), W(Y)'s a the default body over W's base, which calls
-- Y's base ((2 * 10 + 1) * 2).

/-- The results of f. -/
def lean_default_super.runF : Option (Nat × Nat × Nat) :=
  match lean_default_super.f.run 10 (World.init []) with
  | .ok (x, y, z) _ => some (x.toNat, y.toNat, z.toNat)
  | _ => none

example : lean_default_super.runF = some (6, 0, 42) := by rfl

/-- Y's instance sets a from the generated default body, with Y's instance of Base by name. -/
example : (lean_default_super.«lean_default_super::{impl#4}»).a =
    (letI : lean_default_super.Base lean_default_super.Y :=
      lean_default_super.«lean_default_super::{impl#1}»
    lean_default_super.T.a.default (Self := lean_default_super.Y)) := rfl
