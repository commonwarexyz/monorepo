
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

/-- A cell that holds (false, some D old) and the log 0, then a run of f on the branch b:
how it ends, what the cell holds then (its flag and the id of its part), and the log. -/
def cellAfter (old : Usize) (b : Bool) : Option (String × (Bool × Option Nat) × Nat) :=
  match (do
      let a ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let c ← core.cell.RefCell.new (T := Bool × Option rdx_rr_lent_branch.D)
        (false, some (rdx_rr_lent_branch.D.mk a old))
      pure (a, c)).run 40 (World.init []) with
  | .ok (a, c) w0 =>
    match runEnd ((rdx_rr_lent_branch.f c b a).tree 80) w0 with
    | some (e, w1) =>
      match (do
          let v ← Commonware.Sync.readCell (T := Bool × Option rdx_rr_lent_branch.D) c.id
          let n ← core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed
          pure (v, n)).run 10 w1 with
      | .ok (v, n) _ => some (e, (v.1, v.2.map (fun d => d.id.val.toNat)), n.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust (tests/droplogs): on either branch an old part that panics (9) in the callee leaves the
-- new part in the cell: panic, (false, some 2), log 9. Without a panic: 2, log 1.
example : cellAfter 9 true = some ("panic", (false, some 2), 9) := by rfl
example : cellAfter 9 false = some ("panic", (false, some 2), 9) := by rfl
example : cellAfter 1 true = some ("ret", (false, some 2), 1) := by rfl
example : cellAfter 1 false = some ("ret", (false, some 2), 1) := by rfl
