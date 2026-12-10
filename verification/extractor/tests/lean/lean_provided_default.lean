
-- The Rust program returns ((7, 4), (31, 8)) for f 3 3: A's plus runs the default bodies of plus
-- and twice (3 * 2 + 1), its room the default body (an empty vector of capacity 4, then 0 + 4).
-- B's plus runs the default plus over B's twice (3 * 10 + 1), its room B's own (4 * 2).

/-- The results of f 3 3. -/
def lean_provided_default.run33 : Option ((Nat × Nat) × (Nat × Nat)) :=
  match (lean_provided_default.f (3 : U64) (3 : U64)).run 10 (World.init []) with
  | .ok ((x, y), (z, w)) _ => some ((x.toNat, y.val.toNat), (z.toNat, w.val.toNat))
  | _ => none

example : lean_provided_default.run33 = some ((7, 4), (31, 8)) := by rfl

/-- A's instance sets twice from the generated default body over A's base. -/
example : (lean_provided_default.«lean_provided_default::{impl#0}»).twice =
    lean_provided_default.Count.twice.default (Self := lean_provided_default.A)
      (base := lean_provided_default.A.Count.base) := rfl
