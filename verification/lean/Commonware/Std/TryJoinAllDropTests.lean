import Commonware.Std.TryJoinAll
import Commonware.Core.UnwindTests

/-!
# Drops of `try_join_all` and `FuturesOrdered`, against Rust's logs

Each test is a state of the model of `futures::future::try_join_all` or of `FuturesOrdered`
whose elements own values that log a number when dropped, and some then panic. The same
program ran in Rust (futures-0.3.34, `panic = "unwind"`), and the model gives Rust's log by
`rfl`. A drop of a value with parts is its drop glue: each part one stack entry, so a part that
panics does not stop the later parts (`M.dropParts`). The set of futures of a `FuturesOrdered`
stops at a panic and leaks the futures it did not reach: its `Drop` leaves its loop.

```text
 Rust program (eN: a pending future owning a value, vN: a collected value)  Rust log
 Big kind: v1 collected, e2 pending (panics), dropped                    2 1 panic
 the same, dropped while x panics (a pair (x, t))                        0 2 1 abort
 Big kind: v0 collected, e1, e2 pending (both panic): e1 leaks           2 0 panic
 FuturesOrdered: e1 pending (panics), v2 ready and queued, dropped       1 2 panic
 Small kind: e1 (panics), e2, e3 pending, dropped                        1 2 3 panic
 Small kind, a poll: e0 pending (panics), element 1 fails, e2 pending    0 2 panic
```
-/

namespace Commonware.Std.TryJoinAllDropTests

open Commonware Commonware.UnwindTests futures_util.future.try_join_all
open futures_util.stream.futures_ordered (FuturesOrdered OrderWrapper)

/-- The log `is`, then `p`, in a program of any type. -/
def logsThen {α : Type} : List Nat → Prog α → Prog α
  | [], p => p
  | i :: is, p => .op (.emit (.note "drop" [i])) fun _ => logsThen is p

/-- A value whose drop logs `i`, then panics when `boom` is set. -/
structure Lg where
  i : Nat
  boom : Bool

instance instDestructLg : core.marker.Destruct Lg :=
  ⟨fun x => if x.boom then booms x.i else logs x.i⟩

/-- The futures of the tests: their output is `Result<Lg, ()>`. -/
abbrev Fx := Future (core.result.Result Lg Unit)

/-- A future whose hand-written poll is always pending, with state `x`. -/
def pend (x : Lg) : Fx := Future.ofPoll core.mem.drop_glue (fun s => pure (.Pending, s)) x

/-- A future that fails at once. -/
def fail : Fx := pure (.Err ())

/-- A state of the Big kind: the futures `fs` in the set, the head first, no queued output,
the values `vs` collected. -/
def big (fs : List Fx) (vs : Array Lg) : TryJoinAll Fx :=
  ⟨.Big ⟨⟨fs.map fun f => ⟨f, 1⟩⟩, #[], 3, 1⟩ vs⟩

/-- Case 1: the set's future panics, the collected value still drops. -/
theorem big_values_drop_after_panic (n : Nat) :
    ((core.mem.drop_glue (big [pend ⟨2, true⟩] #[⟨1, false⟩])).tree n).erase =
      logThen [2, 1] .panic := rfl

/-- Case 2: the same while a panic unwinds: the TryJoinAll is one value and drops its rest
before the abort. -/
theorem big_dropped_while_unwinding (n : Nat) :
    ((M.dropParts [booms 0, core.mem.drop_glue (big [pend ⟨2, true⟩] #[⟨1, false⟩])]).tree
      n).erase = logThen [0, 2, 1] .abort := rfl

/-- Case 6: the set stops at the panic of its head and leaks the next future, the value
drops. -/
theorem big_set_leaks_rest (n : Nat) :
    ((core.mem.drop_glue (big [pend ⟨2, true⟩, pend ⟨1, true⟩] #[⟨0, false⟩])).tree n).erase =
      logThen [2, 0] .panic := rfl

/-- Case 3: a `FuturesOrdered` whose pending future panics still drops its queued output. -/
theorem ordered_queued_drop_after_panic (n : Nat) :
    ((core.mem.drop_glue (⟨⟨[⟨pend ⟨1, true⟩, 0⟩]⟩, #[⟨⟨2, false⟩, 1⟩], 2, 0⟩ :
        FuturesOrdered Fx Lg)).tree n).erase = logThen [1, 2] .panic := rfl

/-- Case 5: the slice of the Small kind drops every element after a panic. -/
theorem small_elements_drop_after_panic (n : Nat) :
    ((core.mem.drop_glue (⟨.Small [.Future (pend ⟨1, true⟩), .Future (pend ⟨2, false⟩),
        .Future (pend ⟨3, false⟩)]⟩ : TryJoinAll Fx)).tree n).erase =
      logThen [1, 2, 3] .panic := rfl

/-- Case 4: a poll of the Small kind whose second element fails drops the slice, and the
element after a panicking one still drops. The pass hands back the panic with the slice that
`mem::replace` left, which is empty. -/
theorem small_err_drops_slice (n : Nat) :
    ((pollElems Future.branchPoll [.Future (pend ⟨0, true⟩), .Future fail,
        .Future (pend ⟨2, false⟩)] [] false).tree (n + 1)).erase =
      logsThen [0, 2] (.ret (.panicked [])) := rfl

/-! ## A poll of the Small kind that panics

The pass hands back the slice as it left it (`pollElems`, `PassOut.panicked`), and the owner of
the `TryJoinAll` drops it, first to last. Rust runs agree, with elements that are `async`
blocks and with elements that are a hand-written future `W` whose poll drops the value it
held and holds the next one.

```text
 Rust program                                                  Rust log
 [v ready (local v), p panics (local p), e not started]        v PANIC p vout e x
 [W v ready at poll 1, W p panics at poll 1, W e]              v0 v1 p0 PANIC vout p1 e0 x
```
-/

/-- An `async` block with a local 10 that is ready with the value 11. -/
def vC : Fx := do
  logs 10
  pure (.Ok ⟨11, false⟩)

/-- An `async` block whose local 20 is live at a panic. -/
def pC : Fx := M.unwinding [logs 20] M.panic

/-- An `async` block not yet started that captured a value 30. -/
def eC : Fx :=
  M.onDrop (logs 30) ((Future.ofPoll (fun () => pure ()) (fun () => pure (.Pending, ())) () :
    Future Unit) >>= fun _ => pure (.Err ()))

/-- Case 13 of droplog4: the slice as the pass left it drops after the panic. -/
theorem small_computation_panics :
    ((Future.ofPoll core.mem.drop_glue (TryJoinAll.poll Future.branchPoll)
      (⟨.Small [.Future vC, .Future pC, .Future eC]⟩ : TryJoinAll Fx)).tree 1).erase =
      logsThen [10, 20, 11, 30] .panic := rfl

/-- The hand-written future of the Rust run: the number of the value it holds. -/
structure W where
  n : Nat

instance : core.marker.Destruct W := ⟨fun w => logs w.n⟩
instance : Commonware.Std.TryOutput W Lg Unit := ⟨⟩
instance : Commonware.Std.TryOutputDrops W Lg Unit := ⟨instDestructLg, inferInstance⟩

/-- The poll of `W`: it drops the value it held and holds the next one. The one holding 0 is
then ready with 100, the one holding 10 panics, the others are pending. -/
def wPoll : PollFn W (core.result.Result Lg Unit) := fun w => do
  logs w.n
  if w.n = 0 then pure (.Ready (.Ok ⟨100, false⟩), ⟨w.n + 1⟩)
  else if w.n = 10 then pure (.Panicked, ⟨w.n + 1⟩)
  else pure (.Pending, ⟨w.n + 1⟩)

/-- Case 2 of droplog3: v0 v1 p0, then the slice as left: vout p1 e0. -/
theorem small_hand_written_panics :
    ((Future.ofPoll core.mem.drop_glue (TryJoinAll.poll wPoll)
      (⟨.Small [.Future ⟨0⟩, .Future ⟨10⟩, .Future ⟨20⟩]⟩ : TryJoinAll W)).tree 1).erase =
      logsThen [0, 1, 10, 100, 11, 20] .panic := rfl

/-- At the maximum of `i64` the increment of `next_outgoing_index` panics before the top of the
heap is popped (futures_ordered.rs:213-216): the poll hands back the state with the heap as it
was, and the owner drops the output there (5). Rust cannot reach the index in a run. -/
theorem ordered_top_at_max_hands_back (n : Nat) :
    ((FuturesOrdered.pollNextWith (Fut := Fx) Future.branchPoll core.mem.drop_glue
        core.mem.drop_glue ⟨⟨[]⟩, #[⟨.Ok ⟨5, false⟩, Int64.maxValue⟩], 0, Int64.maxValue⟩) >>=
      fun r => match r.1 with
        | .Panicked => core.mem.drop_glue r.2
        | _ => pure ()).tree n = logThen [5] (.ret ()) := rfl

/-- At the maximum of `i64` an output that the set gives at the next outgoing index is a local of
the poll (futures_ordered.rs:224-227): it drops as an entry of the unwind (6), and the poll hands
back the set without its future and the heap as it was. -/
theorem ordered_set_output_at_max_drops :
    (match (FuturesOrdered.pollNextWith (Fut := Fx) Future.branchPoll core.mem.drop_glue
        core.mem.drop_glue ⟨⟨[⟨pure (.Ok ⟨6, false⟩), Int64.maxValue⟩]⟩, #[], 0,
          Int64.maxValue⟩).run 20 (World.init [1]) with
      | .ok r w => some (match r.1 with | .Panicked => true | _ => false,
          r.2.in_progress.items.length, r.2.queued.size, w.trace)
      | _ => none) = some (true, 0, 0, [.note "drop" [6]]) := by rfl

end Commonware.Std.TryJoinAllDropTests
