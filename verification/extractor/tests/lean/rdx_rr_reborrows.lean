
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

/-- A cell that holds (false, some D 9) and the log 0, then a run of f: how it ends, what the cell
holds then, and the log. -/
def cellAfter : Option (String × (Bool × Option Nat) × Nat) :=
  match (do
      let a ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let c ← core.cell.RefCell.new (T := Bool × Option rdx_rr_reborrows.D)
        (false, some (rdx_rr_reborrows.D.mk a 9))
      pure (a, c)).run 40 (World.init []) with
  | .ok (a, c) w0 =>
    match runEnd ((rdx_rr_reborrows.f c a).tree 80) w0 with
    | some (e, w1) =>
      match (do
          let v ← Commonware.Sync.readCell (T := Bool × Option rdx_rr_reborrows.D) c.id
          let n ← core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed
          pure (v, n)).run 10 w1 with
      | .ok (v, n) _ => some (e, (v.1, v.2.map (fun d => d.id.val.toNat)), n.val.toNat)
      | _ => none
    | none => none
  | _ => none

/-- Whether a panic ended body, and the log it leaves. -/
def logOf (body : core.sync.atomic.Atomic Usize → M Unit) : Option (String × Nat) :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 40 (World.init []) with
  | .ok c w0 =>
    match runEnd ((body c).tree 80) w0 with
    | some (e, w1) =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok v _ => some (e, v.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust (tests/droplogs): f panics, the cell holds the new part 2, log 9.
example : cellAfter = some ("panic", (false, some 2), 9) := by rfl
-- Rust: g panics (9), and x drops the new part (2): P 92.
example : logOf (fun c => rdx_rr_reborrows.g c) = some ("panic", 92) := by rfl
