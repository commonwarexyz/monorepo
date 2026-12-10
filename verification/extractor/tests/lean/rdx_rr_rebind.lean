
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

/-- A cell that holds (false, some D old) and the log 0, then a run of f with n turns of the loop:
how it ends, what the cell holds then (its flag and the id of its part), and the log. -/
def cellAfter (old : Usize) (n : Usize) : Option (String × (Bool × Option Nat) × Nat) :=
  match (do
      let a ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let c ← core.cell.RefCell.new (T := Bool × Option rdx_rr_rebind.D)
        (false, some (rdx_rr_rebind.D.mk a old))
      pure (a, c)).run 40 (World.init []) with
  | .ok (a, c) w0 =>
    match runEnd ((rdx_rr_rebind.f c n a).tree 80) w0 with
    | some (e, w1) =>
      match (do
          let v ← Commonware.Sync.readCell (T := Bool × Option rdx_rr_rebind.D) c.id
          let n ← core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed
          pure (v, n)).run 10 w1 with
      | .ok (v, n) _ => some (e, (v.1, v.2.map (fun d => d.id.val.toNat)), n.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust (tests/droplogs): after no turn and after two an old part that panics (9) leaves the new
-- part in the cell: panic, (false, some 2), log 9.
example : cellAfter 9 0 = some ("panic", (false, some 2), 9) := by rfl
example : cellAfter 9 2 = some ("panic", (false, some 2), 9) := by rfl
