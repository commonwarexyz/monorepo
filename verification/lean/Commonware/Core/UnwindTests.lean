import Commonware.Core.DropList

/-!
# Drops while a panic unwinds, against Rust's logs

Each test is a program whose destructors log a number and some then panic. It ran in Rust with
`panic = "unwind"`, and Core gives the same log by `rfl`. The marks where an unwind starts have
no effect on a run, and the tests compare the trees without them (`Prog.erase`).

Rust's rule. std lets a panic start while another one unwinds. rustc calls every drop of an
unwind path with `UnwindAction::Terminate`, so the process aborts when an unwind LEAVES such a
drop ("panic in a destructor during cleanup"). Inside that drop the value's glue runs as a
function: its later parts still drop first. In Core one stack entry is one such call
(`Prog.runAll`, `Prog.unwindAll`), and a value with parts is one entry (`M.dropParts`).

```text
 Rust program (b: logs then panics, n: logs)        Rust log        Core
 a tuple (b1, b2, n3), three locals, a struct       1 2 abort       dropParts [b1, b2, n3]
 a tuple (b1, (b2, n3))                             1 2 3 abort     (b2, n3) is one entry
 locals s = (b1, n2), x = b0: x drops first         0 1 2 abort     s is one entry
 panic!() while (b1, n2) lives                      1 2 abort       unwindAll [the pair]
 select! of b1, b2, n3 dropped while pending        1 2 abort       Future.selectAll
 select! of b1 and a select! of b2, n3              1 2 3 abort     the inner select one entry
 (b0, a pending select! of b1, n2) dropped          0 1 2 abort     M.cancel of the select
 select! of n1, b2, b3, n4                          1 2 3 abort     n4 never drops
 join of two pending futures owing b1 / b2, n3      1 2 3 abort     Future.join
 panic!() while a pending future owing n1, b2 lives 2 1 abort       unwindAll [M.cancel]
```
-/

namespace Commonware.UnwindTests

open Commonware

/-- A destructor that logs `i`. -/
def logs (i : Nat) : M Unit := M.emit (.note "drop" [i])

/-- A destructor that logs `i`, then panics. -/
def booms (i : Nat) : M Unit := logs i *> M.panic

/-- The log `is`, then `p`. -/
def logThen : List Nat → Prog Unit → Prog Unit
  | [], p => p
  | i :: is, p => .op (.emit (.note "drop" [i])) fun _ => logThen is p

/-- A branch that is always pending. -/
def pendPoll : PollFn Unit Unit := fun () => pure (.Pending, ())

/-! ## Values with parts -/

/-- A tuple, three locals or a struct dropped normally: the second panic aborts at once. -/
theorem flat_second_panic_aborts (n : Nat) :
    ((M.dropParts [booms 1, booms 2, logs 3]).tree n).erase = logThen [1, 2] .abort := rfl

/-- A tuple inside a tuple: the inner pair is one call and drops its rest before the abort. -/
theorem nested_value_drops_its_rest (n : Nat) :
    ((M.dropParts [booms 1, M.dropParts [booms 2, logs 3]]).tree n).erase =
      logThen [1, 2, 3] .abort := rfl

/-- A value dropped while an earlier drop of the same chain unwinds drops all its parts. -/
theorem value_after_panic_drops_all (n : Nat) :
    ((M.dropParts [booms 0, M.dropParts [booms 1, logs 2]]).tree n).erase =
      logThen [0, 1, 2] .abort := rfl

/-- A panic while a pair lives: the unwind drops the pair, which drops its second part. -/
theorem unwind_drops_pair (n : Nat) :
    (Prog.unwindAll [((M.dropParts [booms 1, logs 2]).tree n).toCleanup]).erase =
      logThen [1, 2] .abort := rfl

/-! ## `select!` and `join` -/

/-- `select!` of three branches dropped while pending: one flat tuple. -/
theorem select_three_flat (n : Nat) :
    ((M.cancel (Future.selectAll (Future.selectPollWith pendPoll
        (Future.selectPollWith pendPoll pendPoll))
      (fun _ => [booms 1, booms 2, logs 3]) ((), ((), ())))).tree n).erase =
      logThen [1, 2] .abort := rfl

/-- A `select!` in a branch of a `select!`: the inner tuple drops inside its branch's entry. -/
theorem select_in_branch (n : Nat) :
    let inner : Future (Unit ⊕ Unit) :=
      Future.selectAll (Future.selectPollWith pendPoll pendPoll) (fun _ => [booms 2, logs 3])
        ((), ())
    ((M.cancel (Future.selectAll (Future.selectPollWith pendPoll Future.branchPoll)
      (fun s => [booms 1, M.cancel s.2]) ((), inner))).tree n).erase =
      logThen [1, 2, 3] .abort := rfl

/-- A pending `select!` dropped while an earlier drop of the same chain unwinds. -/
theorem select_dropped_while_unwinding (n : Nat) :
    let f12 : Future (Unit ⊕ Unit) :=
      Future.selectAll (Future.selectPollWith pendPoll pendPoll) (fun _ => [booms 1, logs 2])
        ((), ())
    ((M.cancel (M.onDrops [booms 0, M.cancel f12] (M.yield : M Unit))).tree n).erase =
      logThen [0, 1, 2] .abort := rfl

/-- `select!` of four branches: the fourth never drops. -/
theorem select_four_flat (n : Nat) :
    ((M.cancel (Future.selectAll (Future.selectPollWith pendPoll (Future.selectPollWith pendPoll
        (Future.selectPollWith pendPoll pendPoll)))
      (fun _ => [logs 1, booms 2, booms 3, logs 4]) ((), ((), ((), ()))))).tree n).erase =
      logThen [1, 2, 3] .abort := rfl

/-- A join of two pending futures: each is one entry, the second drops its rest. -/
theorem join_drops_second_rest (n : Nat) :
    let f1 : Future Unit := M.onDrops [booms 1] (M.yield : M Unit)
    let f2 : Future Unit := M.onDrops [booms 2, logs 3] (M.yield : M Unit)
    ((M.cancel (Future.join (fun _ => pure ()) (fun _ => pure ()) f1 f2)).tree n).erase =
      logThen [1, 2, 3] .abort := rfl

/-- A panic while a pending future lives: the unwind drops the future, which drops its rest. -/
theorem unwind_drops_future (n : Nat) :
    let inner : Future Unit := M.onDrops [booms 2, logs 1] (M.yield : M Unit)
    (Prog.unwindAll [((M.cancel inner).tree n).toCleanup]).erase = logThen [2, 1] .abort := rfl

/-! ## The two witnesses of the ninth audit

Both runs are what Rust does. The first is a select whose second branch is a select of two:
one nested value, which drops its rest. A `select!` of three branches is one flat tuple, which
the extractor writes as `Future.selectAll` (`select_three_flat`). -/

/-- Branch 1 panics, then branch 2 panics inside the nested pair, which still drops branch 3. -/
theorem audit9_nested_select (n : Nat) :
    let d3 : Unit → M Unit := fun _ => M.emit (.note "drop3" [])
    let d2 : Unit → M Unit := fun _ => M.panic
    let d1 : Unit → M Unit := fun _ => M.panic
    let f123 := Future.selectWith pendPoll d1 (Future.selectPollWith pendPoll pendPoll)
      (Future.selectDropWith d2 d3) () ((), ())
    ((M.cancel f123).tree n).erase = .op (.emit (.note "drop3" [])) (fun _ => .abort) := rfl

/-- A select dropped while a panic unwinds drops its second branch after its first panics. -/
theorem audit9_select_while_unwinding (n : Nat) :
    let f12 := Future.selectWith pendPoll (fun () => M.panic) pendPoll
      (fun () => M.emit (.note "drop2" [])) () ()
    ((M.cancel (M.onDrops [M.panic, M.cancel f12] (M.yield : M Unit))).tree n).erase =
      .op (.emit (.note "drop2" [])) (fun _ => .abort) := rfl

end Commonware.UnwindTests
