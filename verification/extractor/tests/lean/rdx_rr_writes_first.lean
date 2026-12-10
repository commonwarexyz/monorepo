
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

/-- A cell that holds (false, some D 9, 0) and the log 0, then a run of f: how it ends, what the
cell holds then, and the log. -/
def cellAfter : Option (String × (Bool × Option Nat × Nat) × Nat) :=
  match (do
      let a ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let c ← core.cell.RefCell.new (T := Bool × Option rdx_rr_writes_first.D × Usize)
        (false, some (rdx_rr_writes_first.D.mk a 9), 0)
      pure (a, c)).run 40 (World.init []) with
  | .ok (a, c) w0 =>
    match runEnd ((rdx_rr_writes_first.f c a).tree 80) w0 with
    | some (e, w1) =>
      match (do
          let v ← Commonware.Sync.readCell (T := Bool × Option rdx_rr_writes_first.D × Usize)
            c.id
          let n ← core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed
          pure (v, n)).run 10 w1 with
      | .ok (v, n) _ =>
        some (e, (v.1, v.2.1.map (fun d => d.id.val.toNat), v.2.2.val.toNat), n.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust (tests/droplogs): panic, the cell holds both writes and the new part, log 9.
example : cellAfter = some ("panic", (true, some 2, 5), 9) := by rfl
