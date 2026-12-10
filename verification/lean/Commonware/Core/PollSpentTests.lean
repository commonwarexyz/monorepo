import Commonware.Core.PollLaws
import Commonware.Core.DynFut

/-!
# Kernel-checked tests: a future that returned is spent

Rust: a poll of a finished `async` block panics ("`async fn` resumed after completion"), and so
does a second poll of `std::future::Ready`, of a `Shared` future and of a oneshot receiver. A
poll of the model leaves the spent future after it returned (`M.pollRest`): a second poll
panics, and a drop of it runs nothing.

```text
 future                          poll 1          poll 2     drop after poll 1
 pure 7                          Ready 7         panic      nothing
 select (pure 7, pure 8)         Ready (inl 7)   panic      the loser where it stands
 a branch of select!             Ready 7         panic      nothing
 an async body with a capture    Ready 7         panic      nothing: the body dropped it
 a stored future (DynFut)        Ready 1         panic      nothing
```
-/

namespace Commonware.Core.PollSpentTests

open Commonware

/-- A computation polled again after it returned panics (`Future.poll`, `now_or_never` on
`&mut fut`). -/
theorem poll_finished_panics (Q : Post (Option Nat × Option Nat)) (w : World) :
    wp (do
      let x ← Future.poll (pure (7 : Nat) : Future Nat)
      let y ← Future.poll x.2
      pure (x.1, y.1)) Q w ↔ Q.panic := by
  simp [wp_bind]

/-- The poll of a computation that returned, caught: it returned. -/
private theorem catch_poll_pure (a : Nat) :
    M.catchPanic (M.pollOnce (pure a : Future Nat)) = pure (some (some a, M.unreachable)) :=
  M.ext fun _ => rfl

/-- The poll of a spent computation, caught: it panicked. -/
private theorem catch_poll_spent :
    M.catchPanic (M.pollOnce (M.unreachable : Future Nat)) = pure none :=
  M.ext fun _ => rfl

/-- A computation polled again as a branch of `select!` panics, and the poll hands the panic
back to the select (`PollOut.Panicked`). -/
theorem branchPoll_finished_panics
    (Q : Post (PollOut Nat × PollOut Nat)) (w : World) :
    wp (do
      let x ← Future.branchPoll (pure (7 : Nat) : Future Nat)
      let y ← Future.branchPoll x.2
      pure (x.1, y.1)) Q w ↔ Q.ok (.Ready 7, .Panicked) w := by
  simp [Future.branchPoll, wp_bind, catch_poll_pure, catch_poll_spent]

/-- The state of a select keeps the winner spent: a poll of that state panics, handed back to
the owner of the select. -/
theorem selectPoll_finished_panics
    (Q : Post (PollOut (Nat ⊕ Nat) × PollOut (Nat ⊕ Nat)))
    (w : World) :
    wp (do
      let x ← Future.selectPoll ((pure (7 : Nat) : Future Nat), (pure (8 : Nat) : Future Nat))
      let y ← Future.selectPoll x.2
      pure (x.1, y.1)) Q w ↔ Q.ok (.Ready (.inl 7), .Panicked) w := by
  simp [Future.selectPoll, Future.branchPoll, wp_bind, catch_poll_pure, catch_poll_spent]

private def trace {α : Type} : Outcome α → List Event
  | .ok _ w => w.trace
  | _ => []

private def panics {α : Type} : Outcome α → Bool
  | .panic => true
  | _ => false

/-- An async body that owns a capture: its drop logs "drop" until the first poll, its body logs
"body" and returns 7. -/
private def body : Future Nat :=
  M.onDrop (M.emit (.note "drop" [])) (do M.emit (.note "body" []); pure 7)

/-- After the poll that returned, a drop of the future runs nothing. -/
theorem drop_after_ready_runs_nothing :
    trace ((do
      let x ← Future.poll body
      M.cancel x.2).run 4 (World.init [])) = [.note "body" []] := by decide

/-- After the poll that returned, a second poll panics. -/
theorem poll_after_ready_panics :
    panics ((do
      let x ← Future.poll body
      Future.poll x.2).run 4 (World.init [])) = true := by decide

/-- Stored futures of output `Unit`: code "y" yields once, then returns. -/
private instance table : DynTable Unit where
  body _ _ := do M.yield; pure ()

/-- A stored future polled until it returned, then polled again, panics. -/
theorem dynFut_poll_after_ready_panics :
    panics ((do
      let (_, f1) ← (DynFut.mk "y" (Val.ctor 0 []) : DynFut Unit).poll
      let (_, f2) ← f1.poll
      f2.poll).run 4 (World.init [])) = true := by decide

/-- A stored future that returned is spent, and a drop of it runs nothing. -/
theorem dynFut_drop_after_ready_runs_nothing :
    trace ((do
      let (_, f1) ← (DynFut.mk "y" (Val.ctor 0 []) : DynFut Unit).poll
      let (r, f2) ← f1.poll
      f2.drop
      pure r).run 4 (World.init [])) = [] := by decide

end Commonware.Core.PollSpentTests
