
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

/-- How a run of f ends and the log it leaves. -/
def logOf (f : core.sync.atomic.Atomic Usize → M Unit) : Option (String × Nat) :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 40 (World.init []) with
  | .ok a w0 =>
    match runEnd ((f a).tree 80) w0 with
    | some (e, w1) =>
      match (core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok n _ => some (e, n.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: P 12 with the panic, 12 without.
example : logOf (fun a => rdx_rr_live_local.f a true) = some ("panic", 12) := by rfl
example : logOf (fun a => rdx_rr_live_local.f a false) = some ("ret", 12) := by rfl
