
-- The log of Rust's run (tests/select/src/lib.rs). The struct drops as one value, one stack entry
-- per field: a logs and panics, b logs and panics while that panic unwinds, and the process aborts
-- before c drops. The log at the abort is 12. A sequence of the field drops would stop at a (1).
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        select_cases.pos_glue_panics.f log).run 200 (World.init []) with
      | .crash w => ((w.cells[0]?).bind fun s => (Commonware.Cell.dec s.value : Option Usize)).map
          fun (v : Usize) => v.val.toNat
      | _ => none) = some 12 := by rfl
