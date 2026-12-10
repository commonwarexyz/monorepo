
/-! ## The end of a run of the generated code, against the Rust program -/

/-- How a program ends, and the world it ends in. -/
def runEnd {α : Type} : Commonware.Prog α → World → Option (String × World)
  | .ret _, w => some ("ret", w)
  | .panic, w => some ("panic", w)
  | .abort, w => some ("abort", w)
  | .op e k, w =>
    match w.exec e with
    | .next r w' => runEnd (k r) w'
    | _ => none
  | .mark _ p, w => runEnd p w
  | _, _ => none

/-- How a run of f on the branch b ends and the log it leaves. -/
def logOf (b : Bool) : Option (String × Nat) :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 40 (World.init []) with
  | .ok a w0 =>
    match runEnd ((rdx_rr_branch_local.f a b).tree 80) w0 with
    | some (e, w1) =>
      match (core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok n _ => some (e, n.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: P 92 on either branch.
example : logOf true = some ("panic", 92) := by rfl
example : logOf false = some ("panic", 92) := by rfl
