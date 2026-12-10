import Commonware.Core.OfPoll
import Commonware.Core.Sync

/-!
# Permanent tests for in-task join and select of futures

`Future.join` and `Future.select` poll their futures the way Rust does: every poll of the
join polls each child that has not returned once, and a select drops the future that did not
win only between two polls. The children below are async blocks with one `yield_now().await`:

```text
 counted id out   =   bump id; yield; bump id; return out      (bump: counter id + 1)
```

1. `join_polls_every_child`: the first poll of `join(counted 0 1, counted 1 2)` runs both
   children to their yield (counters 1 and 1), the second returns `(1, 2)` (counters 2 and 2).
   Interleaving the two children effect by effect (`M.join`) cannot return at the second poll
   after both counters reached 1: only one of the two yields is passed in the first poll.
2. `select_drops_loser_between_polls`: the loser runs its whole poll (two increments, no await
   between them) before the winner is seen, and is dropped after that poll.
3. `select_drop_runs_guard`: `select!` of a pending `AbortOnDrop::join` shape against a ready
   future drops the loser, and the drop runs the guard's destructor once: its counter is 1
   when the select returns. Without cancellation it would stay 0.
4. `drop_unstarted_runs_guard`: a future that never polled drops what it captured, once.
5. `select_drop_join_runs_guard`: the loser is an in-task join whose first child waits with the
   guard. Dropping the join drops its state, which drops the pending child where it stands:
   the counter is 1 when the select returns. Without the drop of the state it would stay 0.

The guards below count their destructor runs, so a destructor that runs twice shows as 2. A
`select!` owns its branch futures (`Future.select`), and the tests 6 to 8 check that each
branch's destructor runs exactly once wherever the select is dropped:

```text
 test                                       dropped                       counters
 6 select_drop_pending_drops_each_once      after a pending poll          1 1
 7 select_ready_drops_each_once             after the first branch won    1 1
 8 select_drop_unstarted_drops_each_once    before the first poll         1 1
 9 select_owed_twice                        a scope that also owes the    2 2
                                            branch futures (wrong shape)
```

Test 9 is the shape an await would have if the enclosing body also owed the tuple of branch
futures that `select!` moved into the select: every destructor runs twice. The extractor
therefore never owes that tuple at the await of a select.
-/

namespace Commonware.Core.PollJoinTests

open Commonware

/-- Add one to a counter cell. -/
private def bump (id : Nat) : M Unit := do
  let n ← Sync.readCell (T := Nat) id
  let _ ← Sync.swapCell (T := Nat) id (n + 1)
  pure ()

/-- Count a poll, be pending once, count again, return `out`. -/
private def counted (id out : Nat) : Future Nat := do
  bump id
  M.yield
  bump id
  pure out

/-- The outputs below hold nothing with a destructor. -/
private def noDrop : Nat → M Unit := fun _ => pure ()

/-- Two counter cells. -/
private def counters (a b : Nat) : World :=
  { World.init [] with cells := [⟨Cell.enc a, .free⟩, ⟨Cell.enc b, .free⟩] }

/-- The answers a child receives in its first poll: the read, the write, the yield. -/
private def pathOf (id n : Nat) : List Prog.Answer :=
  [⟨.cell (.get id), some (Cell.enc n)⟩, ⟨.cell (.upd id (.put (Cell.enc (n + 1)))),
    some (Cell.enc n)⟩, ⟨.yield, ()⟩]

/-- Test 1: both children are polled in every poll of the join. -/
theorem join_polls_every_child :
    ∃ rest, (Future.poll (Future.join noDrop noDrop (counted 0 1) (counted 1 2))).result
        (counters 0 0) =
        .ok (none, rest) (counters 1 1) ∧
      ∃ rest', (Future.poll rest).result (counters 1 1) =
        .ok (some (1, 2), rest') (counters 2 2) := by
  have hp : ((Future.joinPoll (.inr (counted 0 1), .inr (counted 1 2))).tree 0).pollTree
      (counters 0 0) =
      .ok (some (.Pending, (.inr ((counted 0 1).after (pathOf 0 0)),
        .inr ((counted 1 2).after (pathOf 1 0)))), .ret (.Pending, (.inr ((counted 0 1).after
        (pathOf 0 0)), .inr ((counted 1 2).after (pathOf 1 0))))) (counters 1 1) := by
    simp [Future.branchPoll, M.catchPanic, Prog.catchPanic,
        Future.joinPoll, Future.Child.poll, M.pollOnce, counted, bump, Sync.readCell,
      Sync.swapCell, Sync.decode, M.cell, M.yield, Prog.pollGo, Prog.pollTree, World.exec,
      CellOp.step, counters, pathOf, CellUpd.apply]
  obtain ⟨rest, hres, heq⟩ := pollOnce_ofPoll_pending hp
  refine ⟨rest, hres, ?_⟩
  have hp2 : ((Future.joinPoll (.inr ((counted 0 1).after (pathOf 0 0)),
      .inr ((counted 1 2).after (pathOf 1 0)))).tree 0).pollTree (counters 1 1) =
      .ok (some (.Ready (1, 2), (.inr Future.taken, .inr Future.taken)),
        .ret (.Ready (1, 2), (.inr Future.taken, .inr Future.taken))) (counters 2 2) := by
    simp [Future.branchPoll, M.catchPanic, Prog.catchPanic,
        Future.joinPoll, Future.Child.poll, M.pollOnce, M.after, counted, bump, Sync.readCell,
      Sync.swapCell, Sync.decode, M.cell, M.yield, Prog.pollGo, Prog.pollTree, Prog.follow,
      World.exec, CellOp.step, counters, pathOf, CellUpd.apply]
  have hres2 := pollOnce_ofPoll_ready (drop := Future.joinDrop noDrop noDrop)
      (w'' := counters 2 2) hp2 (by
    simp [Future.joinDrop, Future.Child.drop, Future.taken, M.cancel, M.unreachable, noDrop,
      Prog.cancel,
      Prog.runAll, Prog.pollTree, Prog.toCleanup])
  exact M.CofinalEq.poll_behind_scope heq hres2

/-- Be pending once, then return 1. -/
private def lateOne : Future Nat := do
  M.yield
  pure 1

/-- Count twice with no await between, be pending once, then return 2. -/
private def twice : Future Nat := do
  bump 1
  bump 1
  M.yield
  pure 2

/-- The answers `twice` receives in its first poll. -/
private def twicePath : List Prog.Answer :=
  [⟨.cell (.get 1), some (Cell.enc 0)⟩, ⟨.cell (.upd 1 (.put (Cell.enc 1))), some (Cell.enc 0)⟩,
    ⟨.cell (.get 1), some (Cell.enc 1)⟩, ⟨.cell (.upd 1 (.put (Cell.enc 2))), some (Cell.enc 1)⟩,
    ⟨.yield, ()⟩]

/--
Test 2: `select!(lateOne, twice)`. The first poll runs all of `twice`'s poll (counter 2), the
second returns `lateOne`'s 1 without polling `twice` again. The counter is never 1 when the
select returns: the loser is not dropped inside its poll.
-/
theorem select_drops_loser_between_polls :
    ∃ rest, (Future.poll (Future.select lateOne twice)).result (counters 0 0) =
        .ok (none, rest) (counters 0 2) ∧
      ∃ rest', (Future.poll rest).result (counters 0 2) = .ok (some (.inl 1), rest')
        (counters 0 2) := by
  have hp : ((Future.selectPoll (lateOne, twice)).tree 0).pollTree (counters 0 0) =
      .ok (some (.Pending, (lateOne.after [⟨.yield, ()⟩], twice.after twicePath)),
        .ret (.Pending, (lateOne.after [⟨.yield, ()⟩], twice.after twicePath))) (counters 0 2) := by
    simp [Future.branchPoll, M.catchPanic, Prog.catchPanic,
        Future.selectPoll, M.pollOnce, lateOne, twice, bump, Sync.readCell, Sync.swapCell,
      Sync.decode, M.cell, M.yield, Prog.pollGo, Prog.pollTree, World.exec, CellOp.step, counters,
      twicePath, CellUpd.apply]
  obtain ⟨rest, hres, heq⟩ := pollOnce_ofPoll_pending hp
  refine ⟨rest, hres, ?_⟩
  have hp2 : ((Future.selectPoll (lateOne.after [⟨.yield, ()⟩], twice.after twicePath)).tree 0
      ).pollTree (counters 0 2) =
      .ok (some (.Ready (.inl 1), (M.unreachable,
        twice.after twicePath)), .ret (.Ready (.inl 1), (M.unreachable,
        twice.after twicePath))) (counters 0 2) := by
    simp [Future.branchPoll, M.catchPanic, Prog.catchPanic,
        Future.selectPoll, M.pollOnce, M.after, lateOne, M.yield, Prog.pollGo, Prog.follow,
      twice, twicePath, bump, Sync.readCell, Sync.swapCell, M.cell, Sync.decode, Prog.pollTree,
      World.exec, CellOp.step, CellUpd.apply, counters]
  have hres2 := pollOnce_ofPoll_ready (drop := Future.selectDrop)
      (w'' := counters 0 2) hp2 (by
    simp [Future.selectDrop, M.cancel, M.after, lateOne, M.yield, Prog.follow, Prog.cancel,
      Prog.runAll, twice, twicePath, bump, Sync.readCell, Sync.swapCell, Sync.decode, M.cell,
      Prog.pollTree, Prog.toCleanup])
  exact M.CofinalEq.poll_behind_scope heq hres2

/--
`async fn join(mut self) { (&mut self.0).await }` of `AbortOnDrop` (handle.rs) in the shape the
extractor gives an async body. The guard's destructor adds one to the counter `flag`, as
`Drop for AbortOnDrop` calls `abort`. The body owns the guard from its creation
(`M.onDrop`), owes the guard's drop while it waits on the handle (`M.withDrop`), and drops
the guard at its end. The handle here is pending once, then ready with 7.
-/
private def guardedJoin (flag : Nat) : Future Nat :=
  M.onDrop (bump flag) do
    let r ← M.withDrop (bump flag) (do M.yield; pure 7)
    bump flag
    pure r

/-- Test 3: the loser of a select is dropped where it waits, and its guard's drop runs. -/
theorem select_drop_runs_guard :
    ∃ rest, (Future.poll (Future.select (guardedJoin 0) (pure 1))).result (counters 0 0) =
      .ok (some (.inr 1), rest) (counters 1 0) := by
  have hp : ((Future.selectPoll (guardedJoin 0, (pure 1 : Future Nat))).tree 0).pollTree
      (counters 0 0) =
      .ok (some (.Ready (.inr 1), ((guardedJoin 0).after [⟨.yield, ()⟩],
        M.unreachable)), .ret (.Ready (.inr 1), ((guardedJoin 0).after
        [⟨.yield, ()⟩], M.unreachable))) (counters 0 0) := by
    simp [Future.branchPoll, M.catchPanic, Prog.catchPanic,
        Future.selectPoll, M.pollOnce, guardedJoin, bump, Sync.readCell, M.onDrop, M.withDrop,
      M.yield,
      Prog.pollGo, Prog.pollTree]
  have hres := pollOnce_ofPoll_ready (drop := Future.selectDrop)
      (w'' := counters 1 0) hp (by
    simp [Future.selectDrop, guardedJoin, bump, Sync.readCell, M.onDrop, M.withDrop, M.yield,
      Prog.pollTree, World.exec,
      CellOp.step, counters, CellUpd.apply, M.cancel, Prog.cancel, Prog.runAll, Prog.follow,
      M.after, Sync.swapCell, Sync.decode, M.cell, Prog.toCleanup, Cleanup.toProg])
  exact ⟨_, hres⟩

/--
Test 5: a select drops the in-task join that lost, and the join drops its pending child where
it stands. The join polled both children: the guarded one waits at its await, the other at its
yield. When the select returns the other future's 1, the guard's drop has run.
-/
theorem select_drop_join_runs_guard :
    ∃ rest, (Future.poll (Future.select (Future.join noDrop noDrop (guardedJoin 0) lateOne)
        (pure 1))).result (counters 0 0) = .ok (some (.inr 1), rest) (counters 1 0) := by
  have hp : ((Future.selectPoll (Future.join noDrop noDrop (guardedJoin 0) lateOne,
      (pure 1 : Future Nat))).tree 1).pollTree (counters 0 0) =
      .ok (some (.Ready (.inr 1), ((Future.join noDrop noDrop (guardedJoin 0) lateOne).after
        [⟨.task .sleep, ()⟩], M.unreachable)), .ret (.Ready (.inr 1),
        ((Future.join noDrop noDrop (guardedJoin 0) lateOne).after [⟨.task .sleep, ()⟩],
        M.unreachable))) (counters 0 0) := by
    simp [Future.branchPoll, M.catchPanic, Prog.catchPanic,
        Future.selectPoll, M.pollOnce, Future.join, Future.ofPoll, M.onDrop, rustLoop,
      rustLoop.go, ofPollStep, Future.joinPoll, Future.Child.poll, guardedJoin, lateOne,
      bump, Sync.readCell, M.withDrop, M.yield, M.sleep, Prog.pollGo, Prog.pollTree]
  have hres := pollOnce_ofPoll_ready (drop := Future.selectDrop)
    (w'' := counters 1 0) hp (by
      simp [Future.branchPoll, M.catchPanic, Prog.catchPanic,
          Future.selectDrop, Future.join, Future.ofPoll, M.onDrop, rustLoop, rustLoop.go,
        ofPollStep, Future.joinPoll, Future.joinDrop, Future.Child.poll, Future.Child.drop,
        noDrop, guardedJoin, lateOne, bump, Sync.readCell, M.withDrop, M.yield, M.sleep, M.pollOnce,
        Prog.pollGo,
        M.cancel, Prog.cancel, Prog.runAll, Prog.follow, M.after, Prog.toCleanup,
        Cleanup.toProg, Sync.swapCell, Sync.decode, M.cell, Prog.pollTree, World.exec,
        CellOp.step, counters, CellUpd.apply])
  exact ⟨_, hres⟩

/-- Test 4: a future dropped before its first poll runs the drop of what it captured. -/
theorem drop_unstarted_runs_guard :
    (M.cancel (guardedJoin 0)).result (counters 0 0) = .ok () (counters 1 0) := by
  refine M.result_of_run fun n => ?_
  simp [M.run, M.cancel, guardedJoin, bump, Sync.readCell, M.onDrop, Prog.cancel, Prog.runAll,
    Prog.toCleanup, Cleanup.toProg, Sync.swapCell, Sync.decode, M.cell, World.exec,
    CellOp.step, counters, CellUpd.apply, Prog.run]

/-- An async block that owns a guard and returns 5 in its first poll, dropping the guard. -/
private def guardedNow (flag : Nat) : Future Nat :=
  M.onDrop (bump flag) do
    bump flag
    pure 5

/-- Test 6: a select dropped after a pending poll drops each branch future once. -/
theorem select_drop_pending_drops_each_once :
    ∃ rest, (Future.poll (Future.select (guardedJoin 0) (guardedJoin 1))).result
        (counters 0 0) = .ok (none, rest) (counters 0 0) ∧
      (M.cancel rest).result (counters 0 0) = .ok () (counters 1 1) := by
  have hp : ((Future.selectPoll (guardedJoin 0, guardedJoin 1)).tree 0).pollTree
      (counters 0 0) =
      .ok (some (.Pending, ((guardedJoin 0).after [⟨.yield, ()⟩],
        (guardedJoin 1).after [⟨.yield, ()⟩])), .ret (.Pending, ((guardedJoin 0).after
        [⟨.yield, ()⟩], (guardedJoin 1).after [⟨.yield, ()⟩]))) (counters 0 0) := by
    simp [Future.branchPoll, M.catchPanic, Prog.catchPanic,
        Future.selectPoll, M.pollOnce, guardedJoin, bump, Sync.readCell, M.onDrop,
      M.withDrop, M.yield, Prog.pollGo, Prog.pollTree]
  obtain ⟨rest, hres, heq⟩ := pollOnce_ofPoll_pending hp
  refine ⟨rest, hres, ?_⟩
  rw [heq.cancel.result_eq]
  refine M.result_of_run fun n => ?_
  simp [M.run, M.cancel, M.withDrop, Future.ofPoll, M.onDrop, Future.selectDrop, guardedJoin,
    M.after, M.yield, Prog.follow, Prog.cancel, Prog.runAll, Prog.toCleanup, Cleanup.toProg,
    bump, Sync.readCell, Sync.swapCell, Sync.decode, M.cell, World.exec, CellOp.step, counters,
    CellUpd.apply, Prog.run]

/-- Test 7: a select whose first branch wins drops the winner's guard in its body and the loser. -/
theorem select_ready_drops_each_once :
    ∃ rest, (Future.poll (Future.select (guardedNow 0) (guardedJoin 1))).result
        (counters 0 0) = .ok (some (.inl 5), rest) (counters 1 1) := by
  have hp : ((Future.selectPoll (guardedNow 0, guardedJoin 1)).tree 0).pollTree
      (counters 0 0) =
      .ok (some (.Ready (.inl 5), (M.unreachable,
        guardedJoin 1)), .ret (.Ready (.inl 5), (M.unreachable,
        guardedJoin 1))) (counters 1 0) := by
    simp [Future.branchPoll, M.catchPanic, Prog.catchPanic,
        Future.selectPoll, M.pollOnce, guardedNow, bump, Sync.readCell, Sync.swapCell,
      Sync.decode, M.cell, M.onDrop, Prog.pollGo, Prog.pollTree, World.exec, CellOp.step,
      counters, CellUpd.apply, pathOf]
  have hres := pollOnce_ofPoll_ready (drop := Future.selectDrop)
    (w'' := counters 1 1) hp (by
      simp [Future.selectDrop, guardedNow, guardedJoin, bump, Sync.readCell, Sync.swapCell,
        Sync.decode, M.cell, M.onDrop, M.withDrop, M.yield, M.cancel, M.after, Prog.follow,
        Prog.cancel, Prog.runAll, Prog.toCleanup, Cleanup.toProg, Prog.pollTree, World.exec,
        CellOp.step, counters, CellUpd.apply, pathOf])
  exact ⟨_, hres⟩

/-- Test 8: a select dropped before its first poll drops each branch future once. -/
theorem select_drop_unstarted_drops_each_once :
    (M.cancel (Future.select (guardedJoin 0) (guardedJoin 1))).result (counters 0 0) =
      .ok () (counters 1 1) := by
  refine M.result_of_run fun n => ?_
  simp [M.run, M.cancel, Future.select, Future.ofPoll, Future.selectDrop, guardedJoin,
    M.onDrop, Prog.cancel, Prog.runAll, Prog.toCleanup, Cleanup.toProg, bump, Sync.readCell,
    Sync.swapCell, Sync.decode, M.cell, World.exec, CellOp.step, counters, CellUpd.apply,
    Prog.run]

/--
Test 9: a scope that owes the tuple of branch futures around a select that owns them runs
every branch destructor twice. This is the shape the extractor must not emit for the await of
a `select!`.
-/
theorem select_owed_twice :
    (M.cancel (M.withDrop (Future.selectDrop (guardedJoin 0, guardedJoin 1))
      (Future.select (guardedJoin 0) (guardedJoin 1)))).result (counters 0 0) =
      .ok () (counters 2 2) := by
  refine M.result_of_run fun n => ?_
  simp [M.run, M.cancel, M.withDrop, Future.select, Future.ofPoll, Future.selectDrop,
    guardedJoin, M.onDrop, Prog.cancel, Prog.runAll, Prog.toCleanup, Cleanup.toProg, bump,
    Sync.readCell, Sync.swapCell, Sync.decode, M.cell, World.exec, CellOp.step, counters,
    CellUpd.apply, Prog.run]

end Commonware.Core.PollJoinTests

