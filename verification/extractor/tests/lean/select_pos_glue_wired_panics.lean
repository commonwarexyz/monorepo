
-- The log of Rust's run (tests/select/src/lib.rs). The drop method panics, then the fields drop,
-- one stack entry each: a logs, b logs and panics while that panic unwinds, and the process aborts
-- before c drops. The log at the abort is 12. A sequence of the method and the field drops would
-- stop at the method (0).
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        select_cases.pos_glue_wired_panics.f log).run 200 (World.init []) with
      | .crash w => ((w.cells[0]?).bind fun s => (Commonware.Cell.dec s.value : Option Usize)).map
          fun (v : Usize) => v.val.toNat
      | _ => none) = some 12 := by rfl
