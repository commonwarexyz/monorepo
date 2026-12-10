import Commonware.Core.OfPoll
import Commonware.Core.Sync
import Commonware.Core.Tactics

/-!
# Permanent tests for `Eff.yield` and `Future.ofPoll`

Exercises the yield effect on single polls and concurrent interleavings:

1. `pollOnce_ofPoll_cell_pending`: polling an `ofPoll` future reading an empty cell returns
   `none` and keeps the future; writing the cell lets the next poll return `some v`.
2. `now_or_never_pending_panics`: polling a pending `ofPoll` future and panicking on `none`
   actually reaches `Outcome.panic` (not `Outcome.div`), refuting a false no-panic theorem.
3. `barrier_observe_keeps_pending`: a `Barrier::observe`-shaped single poll of a pending
   sync future keeps the pending slot populated, refuting "observe always clears pending".
4. `abort_during_pending_poll`: an `Abortable`-shaped wrapper around an inner `ofPoll` future
   (which it drops when it returns) yields on `Pending` so a concurrent `abort()` can land
   and produce `Err ()`.
5. `await_ofPoll_is_loop`: awaiting `Future.ofPoll` loops and interleaves at `M.yield` with a
   concurrent writer under `M.both`.
6. `pure_pending_then_ready_yields`: a pure two-step `ofPoll` future (no cell or storage
   effects) yields `none` on poll 1 and `some ()` on poll 2.
9. `await_polled_ticket_can_spin`: awaiting a hand-written future that polls a pending ticket
   runs forever on the oracle that answers 2 everywhere. Rust parks the task until the
   request completes, so the await of a `Shared` or a generated `Handle` is not total in
   Core as it stands.
-/

namespace Commonware.Core.PollTests

open Commonware

/-- A simple world with a given oracle answer list and cell store. -/
private def mkWorld (answers : List Nat) (cells : List CellSlot) : World :=
  { World.init answers with cells := cells }

/-- The poll states below hold nothing with a destructor. -/
private def noDrop {S : Type} : S → M Unit := fun _ => pure ()

/-- A poll function that reads an `Option Nat` cell: `some v` is Ready, `none` is Pending. -/
private def cellPoll (id : Nat) : PollFn Unit Nat := fun () => do
  match ← Sync.readCell (T := Option Nat) id with
  | some v => pure (.Ready v, ())
  | none => pure (.Pending, ())

/--
Test 1: `Future.poll` of an `ofPoll` future whose poll answers `Pending` returns `none` and
keeps the future. After the cell is populated, polling the remaining future returns `some v`.
-/
theorem pollOnce_ofPoll_cell_pending (answers : List Nat) (v : Nat) :
    let w0 := mkWorld answers [⟨Cell.enc (none : Option Nat), .free⟩]
    ∃ rest : Future Nat,
      (Future.poll (Future.ofPoll noDrop (cellPoll 0) ())).result w0 = .ok (none, rest) w0 ∧
      M.CofinalEq rest (M.withDrop (noDrop ()) (pure ()) >>= fun _ =>
        Future.ofPoll noDrop (cellPoll 0) ()) ∧
      ∃ rest2 : Future Nat,
        (Future.poll rest).result (mkWorld answers [⟨Cell.enc (some v : Option Nat), .free⟩]) =
          .ok (some v, rest2) (mkWorld answers [⟨Cell.enc (some v : Option Nat), .free⟩]) := by
  intro w0
  have hp : (((cellPoll 0) ()).tree 0).pollTree w0 =
      .ok (some (.Pending, ()), .ret (.Pending, ())) w0 := by
    simp [cellPoll, Sync.readCell, Sync.decode, M.cell, Prog.pollTree, World.exec,
      CellOp.step, w0, mkWorld]
  obtain ⟨rest, hres, heq⟩ := pollOnce_ofPoll_pending (drop := noDrop) hp
  refine ⟨rest, hres, heq, ?_⟩
  let w1 := mkWorld answers [⟨Cell.enc (some v : Option Nat), .free⟩]
  have hp1 : (((cellPoll 0) ()).tree 0).pollTree w1 =
      .ok (some (.Ready v, ()), .ret (.Ready v, ())) w1 := by
    simp [cellPoll, Sync.readCell, Sync.decode, M.cell, Prog.pollTree, World.exec,
      CellOp.step, w1, mkWorld]
  have hres2 := pollOnce_ofPoll_ready (drop := noDrop) hp1 rfl
  exact M.CofinalEq.poll_behind_scope heq hres2

/--
Test 2: `now_or_never` on a pending `ofPoll` future returns `none` and reaches the panic
branch (not `div`), so a partial-correctness theorem claiming `panic := False` is unprovable.
-/
theorem now_or_never_pending_panics (answers : List Nat) :
    let w0 := mkWorld answers [⟨Cell.enc (none : Option Nat), .free⟩]
    let prog : M Unit := do
      let (out, _) ← Future.poll (Future.ofPoll noDrop (cellPoll 0) ())
      if out.isNone then M.panic else pure ()
    prog.result w0 = .panic ∧
      ¬ wp prog
        { ok := fun _ _ => True, panic := False, crash := fun _ => True, div := True } w0 := by
  intro w0 prog
  obtain ⟨rest, hres, -, -⟩ := pollOnce_ofPoll_cell_pending answers 0
  have hprog : prog.result w0 = .panic := by
    show ((Future.poll (Future.ofPoll noDrop (cellPoll 0) ())) >>= _).result w0 = .panic
    rw [M.result_bind, hres]
    simp
  exact ⟨hprog, fun hwp => by simp [wp, hprog, Post.holds] at hwp⟩

/--
Test 3: a `Barrier::observe`-shaped single poll of a pending `ofPoll` future keeps `pending`
populated instead of clearing it.
-/
theorem barrier_observe_keeps_pending (answers : List Nat) :
    let w0 := mkWorld answers [⟨Cell.enc (none : Option Nat), .free⟩]
    let observe : M Bool := do
      let (out, _) ← Future.poll (Future.ofPoll noDrop (cellPoll 0) ())
      match out with
      | some _ => pure true
      | none => pure false
    observe.result w0 = .ok false w0 ∧
      ¬ wp observe { ok := fun cleared _ => cleared = true, div := True } w0 := by
  intro w0 observe
  obtain ⟨rest, hres, -, -⟩ := pollOnce_ofPoll_cell_pending answers 0
  have hobs : observe.result w0 = .ok false w0 := by
    show ((Future.poll (Future.ofPoll noDrop (cellPoll 0) ())) >>= _).result w0 = .ok false w0
    rw [M.result_bind, hres]
    simp [w0]
  exact ⟨hobs, fun hwp => by simp [wp, hobs, Post.holds] at hwp⟩

/-- An `Abortable`-shaped poll: checks an abort flag cell, polls an inner `Future`, checks again. -/
private def abortablePoll (flagId : Nat) : PollFn (Future Nat) (Option Nat) := fun inner => do
  if ← Sync.readCell (T := Bool) flagId then
    pure (.Ready none, inner)
  else
    let (out, rest) ← Future.poll inner
    match out with
    | some v => pure (.Ready (some v), rest)
    | none =>
      if ← Sync.readCell (T := Bool) flagId then
        pure (.Ready none, rest)
      else
        pure (.Pending, rest)

/-- Project the return value of an `Outcome` for concrete run checks. -/
private def outcomeVal? {α : Type} : Outcome α → Option α
  | .ok a _ => some a
  | _ => none

/--
Test 4: concurrent `abort()` while an inner `ofPoll` future is pending lands at the yield point
and causes the outer `Abortable` future to resolve to `none` (aborted), refuting any theorem
that the wrapper always resolves to the inner output.
-/
theorem abort_during_pending_poll :
    let w0 := mkWorld [0, 0, 0, 1]
      [⟨Cell.enc (none : Option Nat), .free⟩, ⟨Cell.enc false, .free⟩]
    let inner : Future Nat := Future.ofPoll noDrop (cellPoll 0) ()
    let task1 : M (Option Nat) := Future.ofPoll M.cancel (abortablePoll 1) inner
    let task2 : M Unit := do let _ ← Sync.swapCell (T := Bool) 1 true; pure ()
    let prog := M.join task1 task2
    ∃ w1, prog.result w0 = .ok (none, ()) w1 ∧
      ¬ wp prog { ok := fun r _ => r.1.isSome = true, div := True } w0 := by
  intro w0 inner task1 task2 prog
  have hval : outcomeVal? (prog.run 3 w0) = some (none, ()) := rfl
  cases hrun : prog.run 3 w0 with
  | ok r w1 =>
    rw [hrun] at hval
    have hr : r = (none, ()) := Option.some.inj hval
    subst hr
    have hres : prog.result w0 = .ok (none, ()) w1 :=
      (M.result_eq_run prog w0 3 (by rw [hrun]; simp)).trans hrun
    exact ⟨w1, hres, fun hwp => by simp [wp, hres, Post.holds] at hwp⟩
  | panic => rw [hrun] at hval; simp [outcomeVal?] at hval
  | ub => rw [hrun] at hval; simp [outcomeVal?] at hval
  | crash _ => rw [hrun] at hval; simp [outcomeVal?] at hval
  | div => rw [hrun] at hval; simp [outcomeVal?] at hval

/--
Test 5: awaiting `Future.ofPoll` is the loop it was and interleaves with a concurrent task at
`M.yield` under `M.join`, completing once the writer populates the cell.
-/
theorem await_ofPoll_is_loop :
    let w0 := mkWorld [0, 1] [⟨Cell.enc (none : Option Nat), .free⟩]
    let reader : M Nat := Future.ofPoll noDrop (cellPoll 0) ()
    let writer : M Unit := do let _ ← Sync.swapCell (T := Option Nat) 0 (some 42); pure ()
    let prog := M.join reader writer
    ∃ w1, prog.result w0 = .ok (42, ()) w1 := by
  intro w0 reader writer prog
  have hval : outcomeVal? (prog.run 3 w0) = some (42, ()) := rfl
  cases hrun : prog.run 3 w0 with
  | ok r w1 =>
    rw [hrun] at hval
    have hr : r = (42, ()) := Option.some.inj hval
    subst hr
    exact ⟨w1, (M.result_eq_run prog w0 3 (by rw [hrun]; simp)).trans hrun⟩
  | panic => rw [hrun] at hval; simp [outcomeVal?] at hval
  | ub => rw [hrun] at hval; simp [outcomeVal?] at hval
  | crash _ => rw [hrun] at hval; simp [outcomeVal?] at hval
  | div => rw [hrun] at hval; simp [outcomeVal?] at hval

/-- A pure two-step poll function (like `reschedule()`): Pending on false, Ready on true. -/
private def pureTwoStepPoll : PollFn Bool Unit := fun done =>
  if done then pure (.Ready (), true) else pure (.Pending, true)

/--
Test 6: a pure `ofPoll` future whose first poll returns `Pending` without any cell or storage
effect still yields `none` on its first `Future.poll`, and returns `some ()` on its second.
-/
theorem pure_pending_then_ready_yields (answers : List Nat) :
    let w0 := World.init answers
    ∃ rest : Future Unit,
      (Future.poll (Future.ofPoll noDrop pureTwoStepPoll false)).result w0 = .ok (none, rest) w0 ∧
      ∃ rest2 : Future Unit,
        (Future.poll rest).result w0 = .ok (some (), rest2) w0 := by
  intro w0
  have hp0 : ((pureTwoStepPoll false).tree 0).pollTree w0 =
      .ok (some (.Pending, true), .ret (.Pending, true)) w0 := rfl
  obtain ⟨rest, hres0, heq⟩ := pollOnce_ofPoll_pending (drop := noDrop) hp0
  refine ⟨rest, hres0, ?_⟩
  have hp1 : ((pureTwoStepPoll true).tree 0).pollTree w0 =
      .ok (some (.Ready (), true), .ret (.Ready (), true)) w0 := rfl
  have hres1 := pollOnce_ofPoll_ready (drop := noDrop) hp1 rfl
  exact M.CofinalEq.poll_behind_scope heq hres1

/-! ## Crash points and the task budget -/

/-- A hand-written poll over a ticket: ready with the stored reply, pending while there is none. -/
private def ticketPoll (t : Nat) : PollFn Unit Runtime.Reply := fun () => do
  match ← M.poll t with
  | some r => pure (.Ready r, ())
  | none => pure (.Pending, ())

/-- Start a sync and await a hand-written poll of its ticket, as a generated handle is awaited. -/
private def syncThenAwaitPoll : M Runtime.Reply := do
  let t ← M.issue (.sync 0)
  Future.ofPoll noDrop (ticketPoll t) ()

/--
Test 7: awaiting a hand-written poll can be the point where the process dies, with the request
it waits for still pending. Oracle: the poll completes nothing (0), the yield after the
Pending dies (1). Awaiting the ticket directly (`M.wait`) has the same crash point.
-/
theorem await_ofPoll_can_crash_pending :
    ∃ w', syncThenAwaitPoll.result (World.init [0, 1]) = .crash w' ∧
      w'.reply? 0 = none ∧ w'.pending.length = 1 := by
  obtain ⟨w', hrun, h1, h2⟩ : ∃ w', syncThenAwaitPoll.run 2 (World.init [0, 1]) = .crash w' ∧
      w'.reply? 0 = none ∧ w'.pending.length = 1 := ⟨_, rfl, rfl, rfl⟩
  exact ⟨w', (M.result_eq_run _ _ 2 (by rw [hrun]; intro h; cases h)).trans hrun, h1, h2⟩

/-- The same start, awaiting the ticket directly. -/
private def syncThenWait : M Runtime.Reply := do
  let t ← M.issue (.sync 0)
  M.wait t

/-- Test 7, the reference: `wait` dies at its first answer 1 with the request pending. -/
theorem await_wait_can_crash_pending :
    ∃ w', syncThenWait.result (World.init [1]) = .crash w' ∧
      w'.reply? 0 = none ∧ w'.pending.length = 1 := by
  obtain ⟨w', hrun, h1, h2⟩ : ∃ w', syncThenWait.run 0 (World.init [1]) = .crash w' ∧
      w'.reply? 0 = none ∧ w'.pending.length = 1 := ⟨_, rfl, rfl, rfl⟩
  exact ⟨w', (M.result_eq_run _ _ 0 (by rw [hrun]; intro h; cases h)).trans hrun, h1, h2⟩

/-- A world in which the request of ticket 0 completed with Ok, and whose next answer is 1. -/
private def doneWorld : World := { World.init [1] with done := [(0, .unit (.Ok ()))], next := 1 }

/--
Test 8: a single poll of a future that awaits a ticket whose reply is stored can be Pending.
The scheduling draw in front of a polled ticket read stands for the task budget of the oneshot
receiver every storage backend hands out. Oracle: the draw is 1.
-/
theorem poll_wait_done_can_pend :
    doneWorld.reply? 0 = some (.unit (.Ok ())) ∧
      wp (Future.poll (M.wait 0)) { ok := fun x w' => x.1 = none ∧ w' = doneWorld.draw.2 }
        doneWorld := by
  refine ⟨rfl, ?_⟩
  have h := wp_poll_wait_bind (w := doneWorld) 0 pure
    { ok := fun x w' => x.1 = none ∧ w' = doneWorld.draw.2 }
  rw [bind_pure] at h
  rw [h]
  have hd : doneWorld.draw.1 = 1 := rfl
  simp only [hd, Nat.one_ne_zero, ↓reduceIte]
  exact ⟨trivial, trivial⟩

/-- A poll that polls a ticket future once, as `Handle::poll` polls its oneshot receiver. -/
private def pollTicket (t : Nat) : PollFn Unit Unit := fun u => do
  let r ← M.pollOnce (M.wait t)
  match r.1 with
  | some _ => pure (.Ready (), u)
  | none => pure (.Pending, u)

/-- Every oracle answer is 2: no scheduling draw is 0, and nothing wakes a sleeping task. -/
private def spinWorld : World := { World.init with tape := fun _ => 2 }

/-- On a world whose answers are all 2, the first poll is Pending and nothing wakes the task. -/
private theorem spin_go (t n k : Nat) (w : World) (hw : w.tape = fun _ => 2) :
    (rustLoop.go (ofPollStep noDrop (pollTicket t)) n k ()).run w = .div := by
  cases k with
  | zero => rfl
  | succ k =>
    have hb : ((ofPollStep noDrop (pollTicket t) ()).tree n).run w = .div := by
      simp [ofPollStep, pollTicket, M.pollOnce, M.wait, Prog.pollGo, M.withDrop, M.sleep,
        noDrop, Prog.run, World.exec, World.draw, hw, M.after, Prog.follow, Prog.bind,
        Functor.map, M.bind, M.pure]
    simp only [rustLoop.go, Prog.run_bind, hb]

/--
Test 9: awaiting a hand-written future that polls a pending ticket can run forever in the
model, although Rust parks the task until the request completes and the oneshot sender wakes
it. On the oracle that answers 2 everywhere, the scheduling draw of the first poll says
Pending, and the sleep after it is never woken. No total post holds across a Pending of a
poll loop: Core does not know which Pending registered a waker that fires.
-/
theorem await_polled_ticket_can_spin :
    (do let t ← M.issue (.sync 0); Future.await (Future.ofPoll noDrop (pollTicket t) ())).result
      spinWorld = .div := by
  apply M.result_eq_div
  intro n
  simp only [M.run, M.tree_bind, M.issue, M.tree_lift, Prog.bind_op, Prog.run_op,
    Prog.bind_ret]
  simp only [World.exec, World.background, spinWorld, World.init, List.length_nil]
  simp only [Future.ofPoll, M.onDrop, Prog.run_mark, rustLoop_tree]
  exact spin_go _ _ _ _ rfl

end Commonware.Core.PollTests
