
-- The log of Rust's run (tests/select/src/lib.rs): f polled once, every branch pending, then
-- dropped. The tuple of branches drops as one value, one stack entry per branch: Loud 1 logs,
-- Loud 2 logs and panics, Loud 3 logs and panics while that panic unwinds, and the process
-- aborts before Loud 4 drops. The log at the abort is 123. Branches nested in pairs would drop
-- Loud 4 first (1234).
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← select_cases.pos_select_drops4.f log M.yield M.yield M.yield M.yield
        let (_, rest) ← M.pollOnce fut
        M.cancel rest).run 200 (World.init []) with
      | .crash w => ((w.cells[0]?).bind fun s => (Commonware.Cell.dec s.value : Option Usize)).map
          fun (v : Usize) => v.val.toNat
      | _ => none) = some 123 := by rfl
