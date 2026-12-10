import Commonware.Core.OfPoll
import Commonware.Core.CellRules
import Commonware.Std.Handle
import Commonware.Extracted.commonware_utils.Funs

/-!
# Permanent tests: a poll loop may never be woken

Rust polls a task again only after a waker it gave is woken. The poll loop of the model
(`Future.ofPoll`) sleeps after every `Pending` (`M.sleep`), and the oracle answer 2 leaves the
task asleep. So a future whose `Pending` registered nothing that fires has a run that diverges,
whatever its next poll would do, and no total post holds across it.

```text
 HungOnce { polled: false, inner }        inner never wakes the task
 poll 1   polled := true, inner Pending   -> Pending
 Rust     nothing wakes the task: it is never polled again, on every executor
 model    sleep, answer 2: the run diverges. Any other answer: poll 2, Ready 42
```

Each test shows, for the world whose every oracle answer is 2, that the run diverges or that
no post rejecting divergence holds. The programs: a hand-built HungOnce
and HungOnce inside the generated `try_join_all` (the extracted HungOnce crate is checked
in extractor/tests/lean/futures_pos_poll_hung_once.lean), then programs of the same class: a
poll that counts its polls, a poll that reads a flag cell first, a poll that drops the child
that woke it, HungOnce inside HungOnce, a select of a sleeping branch and HungOnce, a join of
HungOnce and a ready future, and HungOnce behind the awaits of two `async fn`s. A budget yield
(`Handle::ready`) still ends in every world: the task woke itself.
-/

namespace Commonware.Core.WakeTests

open Commonware

/-- Every oracle answer is 2: no scheduling draw is 0, and nothing wakes a sleeping task. -/
def sleepWorld : World := { World.init with tape := fun _ => 2 }

/-- One poll that ends `Pending` in a world whose next answer is 2: the await of the poll loop
diverges there, so every post it meets accepts divergence. -/
theorem sleeps_forever {S T : Type} {drop : S → M Unit} {poll : PollFn S T} {s s' : S}
    {w w' : World} (n : Nat) (hp : (poll s).run n w = .ok (.Pending, s') w')
    (h2 : w'.draw.1 = 2) {Q : Post T} (h : wp (Future.ofPoll drop poll s) Q w) : Q.div :=
  wp_ofPoll_pending_div ((M.result_eq_run _ w n (by rw [hp]; intro hc; cases hc)).trans hp) h2 h

/-- The post of a total statement that the output is `v`. -/
def total {T : Type} (v : T) : Post T :=
  { ok := fun r _ => r = v, panic := False, crash := fun _ => True, div := False }

/-! ## A future that never wakes its task -/

/-- A future that is never ready and never wakes its task: `std::future::pending()`. -/
def neverFuture {T : Type} : Future T :=
  Future.ofPoll (fun () => pure ()) (fun () => pure (.Pending, ())) ()

/-- HungOnce, built by hand: on its first poll it marks itself polled and hands on the
`Pending` of its inner future, on its next poll it is `Ready (Ok 42)` without polling the inner
future again. -/
def hungOncePoll :
    PollFn (Bool × Future (core.result.Result U32 U32)) (core.result.Result U32 U32) := fun s =>
  if s.1 then pure (.Ready (.Ok 42), s)
  else do
    let (r, f') ← Future.branchPoll s.2
    match r with
    | .Ready v => pure (.Ready v, (true, f'))
    | .Pending => pure (.Pending, (true, f'))
    | .Panicked => pure (.Panicked, (true, f'))

def hungOnceFuture : Future (core.result.Result U32 U32) :=
  Future.ofPoll (fun s => M.cancel s.2) hungOncePoll (false, neverFuture)

/-- The hand-built HungOnce, for which the model proved termination with `Ok 42`: its run
diverges where nothing wakes the task, as Rust hangs. -/
theorem hungOnce_never_woken :
    ¬ wp (Future.await hungOnceFuture) (total (.Ok 42)) sleepWorld :=
  fun h => sleeps_forever 3 rfl rfl h

/-- HungOnce inside the generated `try_join_all`. -/
def tryJoinHungOnce : M (core.result.Result (alloc.vec.Vec U32 alloc.alloc.Global) U32) := do
  let fut ←
    (letI : core.marker.Destruct U32 := instDestructU32
     commonware_utils.futures.try_join_all.try_join_all (T := U32) (E := U32)
       (Impl3 := Array (Future (core.result.Result U32 U32))) #[hungOnceFuture])
  Future.await fut

/-- The await of the generated `try_join_all` over HungOnce: one poll, `Pending`, a sleep,
then `Ok [42]` if the task is ever woken. -/
theorem tryJoinHungOnce_tree :
    (tryJoinHungOnce.tree 10).erase = .op (.task .sleep) (fun _ => .ret (.Ok #[42])) := by
  rfl

/-- HungOnce inside the generated `try_join_all`, for which the model proved termination with
`Ok [42]`: its run diverges where nothing wakes the task. -/
theorem tryJoinHungOnce_never_woken : tryJoinHungOnce.result sleepWorld = .div :=
  M.result_eq_div_of_sleep tryJoinHungOnce_tree rfl

theorem tryJoinHungOnce_not_total :
    ¬ wp tryJoinHungOnce (total (.Ok #[42])) sleepWorld := by
  intro h
  unfold wp at h
  rw [tryJoinHungOnce_never_woken] at h
  exact h

/-! ## Programs of the same class -/

/-- Attack 1: a poll that counts its polls and is `Ready` on the third, handing on the
`Pending` of its inner future before that. -/
def countingPoll : PollFn (Nat × Future U32) U32 := fun s =>
  if 2 ≤ s.1 then pure (.Ready 7, s)
  else do
    let (r, f') ← Future.branchPoll s.2
    match r with
    | .Ready v => pure (.Ready v, (s.1, f'))
    | .Pending => pure (.Pending, (s.1 + 1, f'))
    | .Panicked => pure (.Panicked, (s.1, f'))

theorem counting_never_woken :
    ¬ wp (Future.await (Future.ofPoll (fun s => M.cancel s.2) countingPoll (0, neverFuture)))
      (total 7) sleepWorld :=
  fun h => sleeps_forever 3 rfl rfl h

/-- Attack 2: a poll that reads a flag cell that another task may set, and else hands on the
`Pending` of a future that never wakes it. In Rust a flag set without a wake is a lost
wake-up. -/
def flagPoll (id : Nat) : PollFn (Future U32) U32 := fun s => do
  let set ← Sync.readCell (T := Bool) id
  if set then pure (.Ready 1, s)
  else do
    let (r, f') ← Future.branchPoll s
    match r with
    | .Ready v => pure (.Ready v, f')
    | .Pending => pure (.Pending, f')
    | .Panicked => pure (.Panicked, f')

theorem flag_never_woken :
    ¬ wp (do
        let id ← Sync.newCell false
        Future.await (Future.ofPoll M.cancel (flagPoll id) neverFuture))
      (total 1) sleepWorld := by
  intro h
  rw [wp_bind, wp_newCell, Post.bind_ok] at h
  exact sleeps_forever 3 rfl rfl h

/-- A future that wakes its own task once (a yield) and is then ready. -/
def selfWaking : Future U32 := do
  M.yield
  pure 3

/-- Attack 3: a poll that polls a child that woke the task, drops that child, and hands on the
`Pending` of a child that never wakes it. The wake left with the dropped child. -/
def dropWokenPoll : PollFn (Future U32 × Future U32) U32 := fun s => do
  let (_, a') ← Future.branchPoll s.1
  M.cancel a'
  let (r, b') ← Future.branchPoll s.2
  match r with
  | .Ready v => pure (.Ready v, (Future.taken, b'))
  | .Pending => pure (.Pending, (Future.taken, b'))
  | .Panicked => pure (.Panicked, (Future.taken, b'))

theorem dropWoken_never_woken :
    ∀ v, ¬ wp (Future.await (Future.ofPoll (fun s => M.cancel s.2) dropWokenPoll
      (selfWaking, neverFuture))) (total v) sleepWorld :=
  fun _ h => sleeps_forever 3 rfl rfl h

/-- Attack 4: HungOnce inside HungOnce. -/
theorem hungOnce_twice_never_woken :
    ¬ wp (Future.await (Future.ofPoll (fun s => M.cancel s.2) hungOncePoll
      (false, hungOnceFuture))) (total (.Ok 42)) sleepWorld :=
  fun h => sleeps_forever 4 rfl rfl h

/-- Attack 5: `select!` of a branch that never wakes the task and of HungOnce. -/
theorem select_hungOnce_never_woken :
    ¬ wp (Future.await (Future.select (neverFuture : Future U32) hungOnceFuture))
      (total (.inr (.Ok 42))) sleepWorld :=
  fun h => sleeps_forever 4 rfl rfl h

/-- Attack 6: an in-task join (`futures::future::join`) of HungOnce and a future that is ready
at once: the join's first poll is `Pending`, and nothing wakes the task. -/
theorem join_hungOnce_never_woken :
    ¬ wp (Future.await (Future.join (fun _ => pure ()) (fun _ => pure ()) hungOnceFuture
      (pure (7 : U32) : Future U32))) (total (.Ok 42, 7)) sleepWorld :=
  fun h => sleeps_forever 4 rfl rfl h

/-- Attack 7: an `async fn` that awaits an `async fn` that awaits HungOnce: an await of a
computation runs it in the same task, so the sleep of the inner poll loop is the task's. -/
theorem nested_await_hungOnce_never_woken :
    ¬ wp (Future.await ((do
        let r ← Future.await ((do
          let r ← Future.await hungOnceFuture
          pure r) : Future (core.result.Result U32 U32))
        pure r) : Future (core.result.Result U32 U32))) (total (.Ok 42)) sleepWorld := by
  intro h
  simp only [Future.await, bind_pure] at h
  exact sleeps_forever 3 rfl rfl h

/-! ## A budget yield wakes its own task -/

/-- The await of `Handle::ready` ends in every world: its budget check yields once, and a
yield is polled again (the task woke itself). -/
theorem ready_handle_ends (w : World) :
    wp (Future.await (commonware_runtime.utils.handle.Handle.readyFut (T := Unit) (.Ok ())))
      { ok := fun r _ => r = .Ok (), panic := False, crash := fun _ => True, div := False } w := by
  simp only [Future.await, commonware_runtime.utils.handle.Handle.readyFut, wp_onDrop, wp_bind,
    wp_withDrop, commonware_runtime.utils.handle.Handle.coopYield, wp_draw, Post.bind_ok]
  by_cases hd : w.draw.1 = 0
  · simp [hd]
  · simp only [hd, ↓reduceIte, wp_yield]
    split <;> simp

end Commonware.Core.WakeTests
