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

/-- Two cells that hold (false, some D 9) and (false, some D 5), then a run of f: how it ends,
what each cell holds then, and the log. -/
def cellsAfter : Option (String × (Bool × Option Nat) × (Bool × Option Nat) × Nat) :=
  match (do
      let a ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let c ← core.cell.RefCell.new (T := Bool × Option rdx_rr_two_guards.D)
        (false, some (rdx_rr_two_guards.D.mk a 9))
      let d ← core.cell.RefCell.new (T := Bool × Option rdx_rr_two_guards.D)
        (false, some (rdx_rr_two_guards.D.mk a 5))
      pure (a, c, d)).run 40 (World.init []) with
  | .ok (a, c, d) w0 =>
    match runEnd ((rdx_rr_two_guards.f c d a).tree 80) w0 with
    | some (e, w1) =>
      match (do
          let v ← Commonware.Sync.readCell (T := Bool × Option rdx_rr_two_guards.D) c.id
          let u ← Commonware.Sync.readCell (T := Bool × Option rdx_rr_two_guards.D) d.id
          let n ← core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed
          pure (v, u, n)).run 10 w1 with
      | .ok (v, u, n) _ => some (e, (v.1, v.2.map (fun x => x.id.val.toNat)),
          (u.1, u.2.map (fun x => x.id.val.toNat)), n.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: panic, c holds (false, some 2), d holds (true, some 5), log 9.
example : cellsAfter = some ("panic", (false, some 2), (true, some 5), 9) := by rfl
