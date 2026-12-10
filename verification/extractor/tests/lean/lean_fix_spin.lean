
-- spin never returns: div at every fuel tried, and the value of the branch without the call.
example : (lean_fix_spin.f (1 : U64)).run 3 (World.init []) = .div := by rfl
example : (lean_fix_spin.f (1 : U64)).run 60 (World.init []) = .div := by rfl
example : (lean_fix_spin.f (7 : U64)).run 3 (World.init []) = .ok (3 : U64) (World.init []) := by
  rfl

/-- Whether count on a fresh log has the outcome div at fuel n. -/
def countDiv (n : Nat) : Bool :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 10 (World.init []) with
  | .ok c w0 =>
    match (lean_fix_spin.count c).run n w0 with
    | .div => true
    | _ => false
  | _ => false

-- count never returns either, whatever it wrote before the fuel ran out.
example : countDiv 5 = true := by rfl
example : countDiv 40 = true := by rfl
