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

/-- A cell of a pane whose leaf holds (0, some D old) and whose mark is D 8, and a cell that
holds (0, some D 6), then a run of f: how it ends, what each cell holds then (the flag, the tag,
the slot and the mark of the pane, the number and the part of the pair), and the log. -/
def cellsAfter (old : Usize) :
    Option (String × (Bool × Nat × Option Nat × Nat) × (Nat × Option Nat) × Nat) :=
  match (do
      let a ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let leaf := rdx_rr_two_guards_field2.Leaf.mk 0 (some (rdx_rr_two_guards_field2.D.mk a old))
      let pane := rdx_rr_two_guards_field2.Pane.mk (rdx_rr_two_guards_field2.Inner.mk false leaf)
        (rdx_rr_two_guards_field2.D.mk a 8)
      let c ← core.cell.RefCell.new (T := rdx_rr_two_guards_field2.Pane) pane
      let d ← core.cell.RefCell.new (T := Usize × Option rdx_rr_two_guards_field2.D)
        (0, some (rdx_rr_two_guards_field2.D.mk a 6))
      pure (a, c, d)).run 40 (World.init []) with
  | .ok (a, c, d) w0 =>
    match runEnd ((rdx_rr_two_guards_field2.f c d a).tree 80) w0 with
    | some (e, w1) =>
      match (do
          let v ← Commonware.Sync.readCell (T := rdx_rr_two_guards_field2.Pane) c.id
          let u ← Commonware.Sync.readCell (T := Usize × Option rdx_rr_two_guards_field2.D) d.id
          let n ← core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed
          pure (v, u, n)).run 10 w1 with
      | .ok (v, u, n) _ => some (e,
          (v.inner.flag, v.inner.leaf.tag.val.toNat,
            v.inner.leaf.slot.map (fun x => x.id.val.toNat), v.mark.id.val.toNat),
          (u.1.val.toNat, u.2.map (fun x => x.id.val.toNat)), n.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: the old 9 panics, the new 2 lands in the leaf, both guards release: panic, the pane
-- holds (true, 5, some 2, 8), the pair (4, some 6), log 9.
example : cellsAfter 9 = some ("panic", (true, 5, some 2, 8), (4, some 6), 9) := by rfl
-- Rust: the old 1 drops: ret, the same cells, log 1.
example : cellsAfter 1 = some ("ret", (true, 5, some 2, 8), (4, some 6), 1) := by rfl
