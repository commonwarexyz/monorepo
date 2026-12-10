import Commonware.Core.DynFut
import Commonware.Core.Run

/-!
# Tests of futures kept as data in a cell (Core/DynFut.lean)

These check Core's semantics of a stored future on a small table written here: one async body
with one capture, which owes a cleanup until its first poll and stops once at a yield. They are
tests of Core, not models of any Rust code.

1. `stored_then_awaited`: a future put in a cell, taken out, polled once (pending at its yield),
   put back, then taken out again and awaited: it returns its result, and the cell held data at
   every step.
2. `unpolled_drop_runs_cleanup`: a future never polled, dropped: its body's entry cleanup runs.
3. `polled_drop_skips_cleanup`: a future dropped after a poll passed its entry: nothing runs.
-/

namespace Commonware.Core.DynFutTests

open Commonware

/-- The body of code "k": owes the note "drop" until its first poll, yields once, returns u + 1. -/
def body (u : Nat) : M Nat :=
  M.onDrop (M.emit (.note "drop" [u])) (do M.yield; pure (u + 1))

instance table : DynTable Nat where
  body code env :=
    if code = "k" then
      match Cell.dec (T := Nat) env with
      | some u => body u
      | none => M.unreachable
    else M.unreachable

/-- Put f in a new cell, and return the cell's index. -/
def store (f : DynFut Nat) : M Nat := M.cell (.new (Cell.enc f))

/-- The stored future of cell id. -/
def load (id : Nat) : M (DynFut Nat) := do
  match (← M.cell (.get id)) with
  | some v =>
    match Cell.dec (T := DynFut Nat) v with
    | some f => pure f
    | none => M.unreachable
  | none => M.unreachable

/-- Write f back into cell id. -/
def put (id : Nat) (f : DynFut Nat) : M Unit := do
  let _ ← M.cell (.upd id (.put (Cell.enc f)))
  pure ()

/-- One task stores the future, another polls it once and puts it back, a third awaits it. -/
def scenario : M (core.task.poll.Poll Nat × Nat) := do
  let id ← store (DynFut.mk "k" (Cell.enc (41 : Nat)))
  let f ← load id
  let (r, f') ← f.poll
  put id f'
  let g ← load id
  let v ← g.await
  pure (r, v)

private def result {α : Type} : Outcome α → Option α
  | .ok a _ => some a
  | _ => none

private def trace {α : Type} : Outcome α → List Event
  | .ok _ w => w.trace
  | _ => []

/-- The first poll stops at the yield. The await of the stored rest returns 42. -/
theorem stored_then_awaited :
    result ((scenario).run 8 (World.init [])) = some (.Pending, 42) := by decide

/-- A future never polled, dropped, runs its entry cleanup. -/
theorem unpolled_drop_runs_cleanup :
    trace ((DynFut.drop (DynFut.mk "k" (Cell.enc (41 : Nat)) : DynFut Nat)).run 8
      (World.init [])) = [.note "drop" [41]] := by decide

/-- A future dropped after its first poll passed the entry runs nothing. -/
theorem polled_drop_skips_cleanup :
    trace ((do
      let (_, f') ← (DynFut.mk "k" (Cell.enc (41 : Nat)) : DynFut Nat).poll
      f'.drop).run 8 (World.init [])) = [] := by decide

end Commonware.Core.DynFutTests
