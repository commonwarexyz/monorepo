import Commonware.Core.Conc
import Commonware.Core.Run

/-!
# Kernel-checked tests: the order in which `select!` drops its branches

Rust (tokio-1.52.3 src/macros/select.rs:635-750) drops the tuple of branch futures after the
winning poll, in field order, the winner in its place. Each branch below is a `Tick`: a future
with a hand-written poll that is pending a number of times, then ready with its id, and whose
drop logs its id. Its state after `Ready` is still there and drops with the tuple.

```text
 branches                      winner   Rust drops    selectWith    select of ofPoll futures
 a (pending), b (ready)        b        a, b          a, b          b, a
 a, b (pending), c (ready)     c        a, b, c       a, b, c       c, b, a
 a (ready), b (not polled)     a        a, b          a, b          a, b
```

The last column is `Future.select` over `Future.ofPoll` futures, nested to the right, the
shape the extractor writes for a select of data-type futures: each `Future.ofPoll` runs its
state drop inside the poll that returned `Ready`, and a nested select drops its own pair
there too. The extractor admits only branches whose drop runs no code (extractor/src/select.rs),
where the two orders cannot be told apart.
-/

namespace Commonware.Core.SelectOrderTests

open Commonware

/-- A future that is pending `left` times, then ready with `id`. -/
private structure Tick where
  id : Nat
  left : Nat

/-- One poll of a `Tick`. The state after `Ready` is the same `Tick`. -/
private def Tick.poll : PollFn Tick Nat := fun t =>
  match t.left with
  | 0 => pure (.Ready t.id, t)
  | k + 1 => pure (.Pending, { t with left := k })

/-- The drop of a `Tick` logs its id. -/
private def Tick.drop (t : Tick) : M Unit := M.emit (.note "d" [t.id])

/-- The trace of a run from the empty world, or `none` when it does not return. -/
private def traceOf {α : Type} (m : M α) : Option (List Event) :=
  match m.run 40 (World.init []) with
  | .ok _ w => some w.trace
  | _ => none

/-- The drop log of ids. -/
private def drops (ids : List Nat) : Option (List Event) := some (ids.map fun i => .note "d" [i])

/-- Two branches, the second wins: the first drops first, as in Rust. -/
theorem selectWith_second_wins :
    traceOf (Future.selectWith Tick.poll Tick.drop Tick.poll Tick.drop ⟨0, 5⟩ ⟨1, 0⟩) =
      drops [0, 1] := by rfl

/-- Three branches in one flat tuple, the last wins: field order, as in Rust. -/
theorem selectWith_third_wins :
    traceOf (Future.selectWith Tick.poll Tick.drop
      (Future.selectPollWith Tick.poll Tick.poll) (Future.selectDropWith Tick.drop Tick.drop)
      ⟨0, 5⟩ (⟨1, 5⟩, ⟨2, 1⟩)) = drops [0, 1, 2] := by rfl

/-- Two branches, the first wins: the second is not polled and drops after it. -/
theorem selectWith_first_wins :
    traceOf (Future.selectWith Tick.poll Tick.drop Tick.poll Tick.drop ⟨0, 0⟩ ⟨1, 0⟩) =
      drops [0, 1] := by rfl

/-- The await of a `Tick`: its state drops in the poll that returned `Ready`. -/
private def tickAwait (t : Tick) : Future Nat := Future.ofPoll Tick.drop Tick.poll t

/-- `Future.select` of two awaits of data-type futures: the winner's state drops first. -/
theorem select_ofPoll_second_wins :
    traceOf (Future.select (tickAwait ⟨0, 5⟩) (tickAwait ⟨1, 0⟩)) = drops [1, 0] := by rfl

/-- Nested to the right, the last wins: the reverse of the order of the tuple. -/
theorem select_ofPoll_third_wins :
    traceOf (Future.select (tickAwait ⟨0, 5⟩)
      (Future.select (tickAwait ⟨1, 5⟩) (tickAwait ⟨2, 1⟩))) = drops [2, 1, 0] := by rfl

/-! ## A branch drop that panics

Rust drops the tuple field after field. A drop that panics unwinds through the fields after
it, and a second panic aborts the process (`M.dropBoth`). The trees are compared without the
marks where an unwind starts (`Prog.erase`), which have no effect on a run.
-/

/-- The first branch's drop panics: the second branch's drop still runs, then the panic. -/
theorem selectDropWith_panic_runs_second (ev : Event) :
    ((Future.selectDropWith (fun (_ : Unit) => M.panic) (fun (_ : Unit) => M.emit ev)
      ((), ())).tree 1).erase = .op (.emit ev) (fun _ => .panic) := rfl

/-- Both branch drops panic: the process aborts. -/
theorem selectDropWith_double_panic_aborts :
    ((Future.selectDropWith (fun (_ : Unit) => M.panic) (fun (_ : Unit) => M.panic)
      ((), ())).tree 1).erase = .abort := rfl

/-- The children of a join drop the same way. -/
theorem joinDrop_double_panic_aborts :
    ((Future.joinDrop (fun (_ : Unit) => M.panic) (fun (_ : Unit) => M.panic)
      (.inl (), .inl ())).tree 1).erase = .abort := rfl

end Commonware.Core.SelectOrderTests
