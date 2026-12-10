
-- The logs of Rust's runs (tests/select/src/lib.rs). The select owns its tuple of branch futures
-- and drops it once, as the polls left it, one entry per branch.

/-- The log after body, and whether a panic ended it. -/
def logOf (body : core.sync.atomic.Atomic Usize → M Unit) : Option (Bool × Nat) :=
  match (do
      let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let r ← M.catchPanic (body log)
      let v ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
      pure (r.isNone, v.val.toNat)).run 200 (World.init []) with
  | .ok r _ => some r
  | _ => none

-- f awaited: the first branch wins, the tuple drops after the await (3), the handler panics,
-- and the frame drops its local (9).
example : logOf (fun log => do
    let fut ← select_cases.pos_select_attack.f log M.yield
    let _ ← Future.await fut
    pure ()) = some (true, 39) := by rfl

-- g awaited: the first branch wins, the drop of the second logs and panics (3), the third
-- still drops (4), and the frame drops its local while the panic unwinds (9).
example : logOf (fun log => do
    let fut ← select_cases.pos_select_attack.g log M.yield M.yield
    let _ ← Future.await fut
    pure ()) = some (true, 349) := by rfl

-- h awaited: each turn of the loop drops its tuple (5, 6), then the frame panics (9).
example : logOf (fun log => do
    let fut ← select_cases.pos_select_attack.h log
    let _ ← Future.await fut
    pure ()) = some (true, 569) := by rfl

-- k awaited: the second branch wins, the first drops in one entry, its inner tuple logs and
-- panics (5) and still drops its second branch (6), then the frame drops its local (9).
example : logOf (fun log => do
    let fut ← select_cases.pos_select_attack.k log M.yield M.yield
    let _ ← Future.await fut
    pure ()) = some (true, 569) := by rfl

-- m polled once: the generated poll drops what it moved (1), then the tuple drops as one entry of
-- the unwind: the first branch logs and panics (3), the later branch still drops (2), and the
-- process aborts with the log 132, as Rust's does.
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← select_cases.pos_select_attack.m log M.yield
        let (_, rest) ← M.pollOnce fut
        M.cancel rest).run 200 (World.init []) with
      | .crash w => ((w.cells[0]?).bind fun s => (Commonware.Cell.dec s.value : Option Usize)).map
          fun (v : Usize) => v.val.toNat
      | _ => none) = some 132 := by rfl

-- n polled once: the generated poll drops what it moved (1). While that panic unwinds the tuple
-- drops: the pair of the first branch drops its a, which logs and panics (3). The drop glue of
-- Pair, Rust's and the generated one (M.dropParts), then drops its later part b, which panics too
-- (4), and the process aborts with the log 134, as Rust's does.
example :
    (match (do
        let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
        let fut ← select_cases.pos_select_attack.n log M.yield
        let (_, rest) ← M.pollOnce fut
        M.cancel rest).run 200 (World.init []) with
      | .crash w => ((w.cells[0]?).bind fun s => (Commonware.Cell.dec s.value : Option Usize)).map
          fun (v : Usize) => v.val.toNat
      | _ => none) = some 134 := by rfl

-- p awaited: the computation of the first branch drops its local inside its poll (5) and is
-- spent. The tuple drops as the first entry of the unwind, the spent branch with nothing and the
-- second branch (3), then the frame's local (9).
example : logOf (fun log => do
    let fut ← select_cases.pos_select_attack.p log M.yield
    let _ ← Future.await fut
    pure ()) = some (true, 539) := by rfl
