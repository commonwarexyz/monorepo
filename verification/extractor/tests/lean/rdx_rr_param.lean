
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

/-- How a run of f on the pair (false, some D 9) and the branch b ends and the log it leaves. A
panic outcome carries no value of the pair. -/
def logOf (b : Bool) : Option (String × Nat) :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 40 (World.init []) with
  | .ok a w0 =>
    match runEnd ((rdx_rr_param.f (false, some (rdx_rr_param.D.mk a 9)) b a).tree 80) w0 with
    | some (e, w1) =>
      match (core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok n _ => some (e, n.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust (tests/droplogs): P 95 on either branch, the pair then holds the new part 2.
example : logOf true = some ("panic", 95) := by rfl
example : logOf false = some ("panic", 95) := by rfl
