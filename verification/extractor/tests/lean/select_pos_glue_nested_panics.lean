
-- The log of Rust's run (tests/select/src/lib.rs). The inner struct is one entry of the outer
-- one and runs its own entries: a logs and panics, b logs and panics while that panic unwinds, and
-- the process aborts before the outer glue drops y. The log at the abort is 12.
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        select_cases.pos_glue_nested_panics.f log).run 200 (World.init []) with
      | .crash w => ((w.cells[0]?).bind fun s => (Commonware.Cell.dec s.value : Option Usize)).map
          fun (v : Usize) => v.val.toNat
      | _ => none) = some 12 := by rfl
