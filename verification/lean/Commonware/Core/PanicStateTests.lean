import Commonware.Core.UnwindTests
import Commonware.Core.Unwind

/-!
# A poll that panics after it changed its state, against Rust's logs

A poll gets its future as `Pin<&mut Self>`, so the future keeps what the poll wrote before it
panicked. Its owner drops it on its own unwind path, as the poll left it. In Core the poll hands
that state back (`PollOut.Panicked`), and the owner drops it (`ofPollStep`,
`Future.selectPollWith`).

Each test is a program that ran in Rust (tokio-1.52.3, futures-0.3.34, nightly-2026-11-12,
`panic = "unwind"`). A hand-written future `W` holds a value: each poll drops the value it
held, which logs it, and holds the next one, then is pending or panics. Core gives the same log
by `rfl`, up to the locals of the awaiting function (x below), which that function's unwind
drops after the awaitee.

```text
 Rust program                                       Rust log                     values here
 select!(a pending, b panics at poll 1, c)          a0 b0 PANIC a1 b1 c0 x       a 10, b 20, c 30
 select!(a, b): b pending at poll 1, panics at 2    a0 b0 | a1 b1 PANIC a2 b2 x  the same
 H::poll: let t = self.a.take(); panic!()           PANIC a b x                  a 1, b 2
 the same with self.b = b2 first                    b PANIC a b2 x               b2 3
```
-/

namespace Commonware.PanicStateTests

open Commonware Commonware.UnwindTests

/-- The log `is`, then `p`, at any result type. -/
def logTo {α : Type} : List Nat → Prog α → Prog α
  | [], p => p
  | i :: is, p => .op (.emit (.note "drop" [i])) fun _ => logTo is p

/-- The poll of `W` that is pending: it drops the value it held and holds the next one. -/
def wPend : PollFn Nat Unit := fun v => do
  logs v
  pure (.Pending, v + 1)

/-- The poll of `W` that panics after its write: it hands back the state with the new value. -/
def wPanic : PollFn Nat Unit := fun v => do
  logs v
  pure (.Panicked, v + 1)

/-- The poll of `W` that is pending at its first poll and panics at its second. -/
def wPanicSecond : PollFn Nat Unit := fun v => do
  logs v
  if v % 10 = 0 then pure (.Pending, v + 1) else pure (.Panicked, v + 1)

/-- A select of three `W` branches: b panics at its first poll, after a was polled. The tuple
drops as the polls left it, in field order. -/
theorem select_branch_panics_after_write :
    ((Future.selectAll (Future.selectPollWith wPend (Future.selectPollWith wPanic wPend))
      (fun s => [logs s.1, logs s.2.1, logs s.2.2]) (10, (20, 30))).tree 1).erase =
      logTo [10, 20, 11, 21, 30] .panic := rfl

/-- A select of two `W` branches: both pending at the first poll, b panics at the second. -/
theorem select_branch_panics_at_second_poll :
    ((Future.selectAll (Future.selectPollWith wPend wPanicSecond)
      (fun s => [logs s.1, logs s.2]) (10, 20)).tree 2).erase =
      logTo [10, 20] (.op (.task .sleep) fun _ => logTo [11, 21, 12, 22] .panic) := rfl

/-- The drop of an `Option` of a logged value. -/
def dropOpt : Option Nat → M Unit
  | none => pure ()
  | some v => logs v

/-- The drop of `H { a, b }`: its fields in order. -/
def hDrop (h : Option Nat × Nat) : M Unit := M.dropParts [dropOpt h.1, logs h.2]

/-- `H::poll` of the Rust run: `let t = self.a.take(); panic!()`, with `self.b = b2` first when
`replace` holds. Its unwind drops `t`, and it hands `H` back as it left it. -/
def hPoll (replace : Bool) : PollFn (Option Nat × Nat) Unit := fun h => do
  let h ← if replace then do logs h.2; pure (h.1, 3) else pure h
  M.unwindRun [dropOpt h.1]
  pure (.Panicked, (none, h.2))

/-- An await of `H`: the poll's local, then `H` as left (a moved out, b). -/
theorem moves_field_then_panics :
    ((Future.ofPoll hDrop (hPoll false) (some 1, 2)).tree 1).erase = logThen [1, 2] .panic := rfl

/-- The same after `self.b = b2`: the old b drops at the write, the new one with `H`. -/
theorem replaces_field_moves_field_then_panics :
    ((Future.ofPoll hDrop (hPoll true) (some 1, 2)).tree 1).erase = logThen [2, 1, 3] .panic :=
  rfl

/-- The await of `H` in the scope of the awaiting frame, whose local `x` (9) the cleanup chain
at the await drops, leaving the awaited future out (`M.unwinding_unwindRun_panic`): the poll's
local, `H` as left, then `x`, as Rust logs `a b x`. -/
theorem await_in_frame_moves_field_then_panics :
    ((M.unwinding [logs 9] (Future.ofPoll hDrop (hPoll false) (some 1, 2))).tree 1).erase =
      logThen [1, 2, 9] .panic := rfl

/-! ## Computations polled by a select

A branch that is a computation (an `async` block) runs the drops of its unwind inside its
poll, and is spent after the panic: Rust's coroutine is poisoned and drops nothing. The select
hands back its tuple with that branch spent (`Future.branchPoll`), and its owner drops the
other branches as they stand. A Rust run of the same program gives the same log.

```text
 Rust program                                         Rust log           values here
 select!(a pending, b panics, c not started)          PANIC b a c x      a 1, b 2, c 3
```
-/

/-- A future that is pending forever and wakes nothing. -/
def neverF : Future Unit := Future.ofPoll (fun () => pure ()) (fun () => pure (.Pending, ())) ()

/-- An `async` block whose local `i` lives across an await that never returns. -/
def pendC (i : Nat) : Future Nat := M.withDrop (logs i) neverF >>= fun _ => pure i

/-- An `async` block whose local `i` is live at a panic: its unwind drops it. -/
def boomC (i : Nat) : Future Nat := M.unwinding [logs i] M.panic

/-- An `async` block not yet started that captured a value `i`. -/
def capC (i : Nat) : Future Nat := M.onDrop (logs i) (pendC i)

/-- A select of three computations: b panics at its first poll, after a was polled. -/
theorem select_computation_panics :
    ((Future.selectAll (Future.selectPollWith Future.branchPoll
        (Future.selectPollWith Future.branchPoll Future.branchPoll))
      (fun s => [M.cancel s.1, M.cancel s.2.1, M.cancel s.2.2])
      (pendC 1, (boomC 2, capC 3))).tree 2).erase = logTo [2, 1, 3] .panic := rfl

/-! ## Computations joined by `futures::future::join`

The join polls its children in order. At a child's panic it hands back its state with that
child spent (`Future.joinPoll`), and its owner drops the state in field order: an unfinished
child where it stands, the output of a finished one. The awaiting frame's local x (9) drops
after the join.

```text
 Rust program                                         Rust log              values here
 join(a pending, b panics)                            PANIC b a x           a 1, b 2
 join(a panics, c not started)                        PANIC a c x           a 1, c 3
 join(v ready with vout, b panics)                    v PANIC b vout x      v 1, vout 10, b 2
 join(a pending, b pending, then b panics at poll 2)  | PANIC b a x         a 1, b 2
 select!(join(a pending, b panics), c not started)    PANIC b a c x         a 1, b 2, c 3
```
-/

/-- An `async` block that drops its local `i`, then returns `o`. -/
def readyC (i o : Nat) : Future Nat := logs i *> pure o

/-- A join whose second child panics at its first poll, after the first one was polled. -/
theorem join_computation_panics :
    ((M.unwinding [logs 9] (Future.join logs logs (pendC 1) (boomC 2))).tree 2).erase =
      logTo [2, 1, 9] .panic := rfl

/-- A join whose first child panics: the second one, not started, drops where it stands. -/
theorem join_first_computation_panics :
    ((M.unwinding [logs 9] (Future.join logs logs (boomC 1) (capC 3))).tree 2).erase =
      logTo [1, 3, 9] .panic := rfl

/-- A join whose first child returned when the second one panics: the join drops its output. -/
theorem join_ready_then_computation_panics :
    ((M.unwinding [logs 9] (Future.join logs logs (readyC 1 10) (boomC 2))).tree 2).erase =
      logTo [1, 2, 10, 9] .panic := rfl

/-- A future that is pending at its first poll and ready at its second, waking nothing. -/
def yieldOnceF : Future Unit :=
  Future.ofPoll (fun _ => pure ()) (fun b => pure (if b then .Ready () else .Pending, true)) false

/-- An `async` block whose local `i` lives across one pending await and is live at the panic
after it. -/
def boomSecondC (i : Nat) : Future Nat := do
  M.withDrop (logs i) yieldOnceF
  M.unwinding [logs i] M.panic

/-- A join whose second child panics at the second poll: the task sleeps between the polls. -/
theorem join_computation_panics_at_second_poll :
    ((M.unwinding [logs 9] (Future.join logs logs (pendC 1) (boomSecondC 2))).tree 3).erase =
      .op (.task .sleep) (fun _ => logTo [2, 1, 9] .panic) := rfl

set_option maxHeartbeats 1000000 in
/-- A join that is a branch of a select: the join drops its state, then the select its tuple. -/
theorem select_of_join_computation_panics :
    ((M.unwinding [logs 9] (Future.selectAll
        (Future.selectPollWith Future.branchPoll Future.branchPoll)
        (fun s => [M.cancel s.1, M.cancel s.2])
        (Future.join logs logs (pendC 1) (boomC 2), capC 3))).tree 2).erase =
      logTo [2, 1, 3, 9] .panic := rfl

end Commonware.PanicStateTests
