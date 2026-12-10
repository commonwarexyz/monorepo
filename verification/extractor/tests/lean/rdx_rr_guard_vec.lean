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

/-- A cell that holds the value init and the log 0, then a run of f: how it ends, what the cell
holds then, and the log. -/
def cellAfter : Option (String × List Nat × Nat) :=
  match (do
      let a ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let c ← core.cell.RefCell.new (T := alloc.vec.Vec rdx_rr_guard_vec.D alloc.alloc.Global)
        (#[rdx_rr_guard_vec.D.mk a 9])
      pure (a, c)).run 40 (World.init []) with
  | .ok (a, c) w0 =>
    match runEnd ((rdx_rr_guard_vec.f c a).tree 80) w0 with
    | some (e, w1) =>
      match (do
          let v ← Commonware.Sync.readCell
            (T := alloc.vec.Vec rdx_rr_guard_vec.D alloc.alloc.Global) c.id
          let n ← core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed
          pure (v, n)).run 10 w1 with
      | .ok (v, n) _ => some (e, v.toList.map (fun d => d.id.val.toNat), n.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: the old element panics (9), the cell holds [2].
example : cellAfter = some ("panic", [2], 9) := by rfl
