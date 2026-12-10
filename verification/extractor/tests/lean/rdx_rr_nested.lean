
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

/-- An outer cell that holds n = 0 and an inner cell of (false, some D 9), and the log 0, then a
run of f: how it ends, the n of the outer cell, what the inner cell holds then, and the log. -/
def nestedAfter : Option (String × Nat × (Bool × Option Nat) × Nat) :=
  match (do
      let a ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let i ← core.cell.RefCell.new (T := Bool × Option rdx_rr_nested.D)
        (false, some (rdx_rr_nested.D.mk a 9))
      let c ← core.cell.RefCell.new (rdx_rr_nested.Outer.mk 0 i)
      pure (a, i, c)).run 40 (World.init []) with
  | .ok (a, i, c) w0 =>
    match runEnd ((rdx_rr_nested.f c a).tree 80) w0 with
    | some (e, w1) =>
      match (do
          let o ← Commonware.Sync.readCell (T := rdx_rr_nested.Outer) c.id
          let v ← Commonware.Sync.readCell (T := Bool × Option rdx_rr_nested.D) i.id
          let n ← core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed
          pure (o, v, n)).run 10 w1 with
      | .ok (o, v, n) _ =>
        some (e, o.n.val.toNat, (v.1, v.2.map (fun d => d.id.val.toNat)), n.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust (tests/droplogs): panic, the outer cell holds n = 1, the inner one the new part 2, log 9.
example : nestedAfter = some ("panic", 1, (false, some 2), 9) := by rfl
