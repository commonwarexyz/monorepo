import Commonware.Std.Futures
import Commonware.Std.Adapters
import Commonware.Core.Tactics

/-!
# Permanent counterexample tests for async dependency contracts

Tests the referee counterexamples on `tokio::sync::oneshot`, the cell-backed
`futures::future::Shared` and `FuturesUnordered`. `AtomicWaker` (no effect) and upstream
`try_join_all` have no test here:

1. `oneshot_drop_rx_makes_send_err`: dropping `Receiver` makes `Sender::send` return `Err v`,
   so `assert!(tx.send(1).is_ok())` panics (neon B2, opus B3c).
2. `oneshot_drop_rx_drops_value`: dropping `Receiver` after `Sender::send` runs
   `Destruct.drop_glue` on the unconsumed value (opus B3c).
3. `oneshot_concurrent_send_drop_no_lost_update`: on one racing schedule of `Sender::send` and
   `Receiver::drop`, the drop wins the CAS, the send retries and returns `Err v` (neon B2).
   One schedule, not every schedule.
4. `oneshot_repoll_after_ready_panics`: polling a completed `Receiver` reaches `Outcome.panic`
   (neon B2, opus m5).
5. `oneshot_coop_spurious_pending`: a ready `Receiver` returns `Pending` on a nonzero coop draw,
   so a `Handle::select`-style loop over two ready receivers can pick index 1 instead of index 0
   (opus B4).
6. `shared_consuming_oneshot_both_ok`: two clones of `SharedCell` over a consuming `oneshot`
   receiver both resolve to `Ok v` (not `Ok v` then `Err Closed`), and repolling a completed
   clone panics (opus B1, neon B2).
7. `futures_unordered_drops_and_spurious_pending`: `FuturesUnordered::poll_next_unpin` drops
   completed futures immediately, `clear` drops all remaining futures, and a nonzero-or-zero
   draw yields spurious `Pending` even when a future is ready (opus M5, neon Q5).
8. `ticket_receiver_coop_then_ready`: a storage backend's receiver over a completed request is
   `Pending` on a nonzero budget draw and `Ready` with the mapped reply on a zero one. Its
   payload type has no `Cell` instance: polling a receiver needs none.
9. `ticket_receiver_drop_leaves_pending`: dropping a backend's receiver while its request is
   pending leaves the request pending.
10. `once_runs_closure_once`: `Once::call_once` called twice runs its closure once.
11. `futures_unordered_clear_drops_from_head`: `FuturesUnordered` pushes at the head and clears
    from the head: pushing 1, 2, 3 then clearing drops 3, 2, 1.
-/

namespace Commonware.Core.PollDepTests

open Commonware
open tokio.sync.oneshot
open Commonware.Std

/-- Project the return value of an `Outcome` for concrete run checks. -/
private def outcomeVal? {α : Type} : Outcome α → Option α
  | .ok a _ => some a
  | _ => none

/-- A value whose `Destruct` increments a counter cell (models `CountDrop`). -/
private structure DropCounter where
  cellId : Nat
  deriving Repr, Inhabited, DecidableEq

private instance : Cell DropCounter where
  enc d := Cell.enc d.cellId
  dec v := (Cell.dec v).map DropCounter.mk
  dec_enc d := by simp

private instance : core.marker.Destruct DropCounter where
  drop_glue d := do
    let n ← Sync.readCell (T := Nat) d.cellId
    let _ ← Sync.swapCell (T := Nat) d.cellId (n + 1)
    pure ()

private instance : core.clone.Clone Nat := ⟨fun x => pure x⟩
private instance {A B : Type} [core.clone.Clone A] [core.clone.Clone B] :
    core.clone.Clone (core.result.Result A B) where
  clone
    | .Ok a => do pure (.Ok (← core.clone.Clone.clone a))
    | .Err b => do pure (.Err (← core.clone.Clone.clone b))
private instance : core.clone.Clone error.RecvError := ⟨fun x => pure x⟩

/--
Test 1 (neon B2, opus B3c): dropping `oneshot::Receiver` causes `Sender::send` to return
`Err 1`, so `assert!(tx.send(1).is_ok())` panics.
-/
theorem oneshot_drop_rx_makes_send_err :
    let prog : M Unit := do
      let (tx, rx) ← channel (T := Nat)
      core.marker.Destruct.drop_glue rx
      let r ← Sender.send tx 1
      match r with
      | .Ok () => pure ()
      | .Err _ => M.panic
    prog.result (World.init []) = .panic ∧
      ¬ wp prog { ok := fun _ _ => True, panic := False, div := True } (World.init []) := by
  intro prog
  have hrun : prog.run 4 (World.init []) = .panic := rfl
  have hres : prog.result (World.init []) = .panic :=
    (M.result_eq_run prog (World.init []) 4 (by rw [hrun]; simp)).trans hrun
  exact ⟨hres, fun hwp => by simp [wp, hres, Post.holds] at hwp⟩

/--
Test 2 (opus B3c): sending a value then dropping `oneshot::Receiver` runs `Destruct.drop_glue`
on the unconsumed value.
-/
theorem oneshot_drop_rx_drops_value :
    let prog : M Nat := do
      let cnt ← Sync.newCell (0 : Nat)
      let (tx, rx) ← channel (T := DropCounter)
      let _ ← Sender.send tx ⟨cnt⟩
      core.marker.Destruct.drop_glue rx
      Sync.readCell (T := Nat) cnt
    ∃ w1, prog.result (World.init []) = .ok 1 w1 := by
  intro prog
  have hval : outcomeVal? (prog.run 4 (World.init [])) = some 1 := rfl
  cases hrun : prog.run 4 (World.init []) with
  | ok v w1 =>
    rw [hrun] at hval
    have hv : v = 1 := Option.some.inj hval
    subst hv
    exact ⟨w1, (M.result_eq_run prog (World.init []) 4 (by rw [hrun]; simp)).trans hrun⟩
  | panic => rw [hrun] at hval; simp [outcomeVal?] at hval
  | ub => rw [hrun] at hval; simp [outcomeVal?] at hval
  | crash _ => rw [hrun] at hval; simp [outcomeVal?] at hval
  | div => rw [hrun] at hval; simp [outcomeVal?] at hval

/--
Test 3 (neon B2.2): `Sender::send` and `Receiver::drop` interleaved after `send` read the cell.
On this schedule `drop` wins the CAS, and `send` retries and returns `Err ⟨cnt⟩` rather than
writing its stale state over the `receiverAlive := false` of the drop. One schedule only.
-/
theorem oneshot_concurrent_send_drop_no_lost_update :
    let prog : M (core.result.Result Unit DropCounter × Nat) := do
      let cnt ← Sync.newCell (0 : Nat)
      let (tx, rx) ← channel (T := DropCounter)
      let (res, ()) ← M.join (Sender.send tx ⟨cnt⟩) (core.marker.Destruct.drop_glue rx)
      let drops ← Sync.readCell (T := Nat) cnt
      pure (res, drops)
    -- Schedule [0, 1, 1, 0]: send reads, drop wins CAS, send CAS fails and retries.
    ∃ w1, prog.result (World.init [0, 1, 1, 0]) = .ok (.Err ⟨0⟩, 0) w1 := by
  intro prog
  have hval : outcomeVal? (prog.run 6 (World.init [0, 1, 1, 0])) = some (.Err ⟨0⟩, 0) := rfl
  cases hrun : prog.run 6 (World.init [0, 1, 1, 0]) with
  | ok v w1 =>
    rw [hrun] at hval
    have hv : v = (.Err ⟨0⟩, 0) := Option.some.inj hval
    subst hv
    exact ⟨w1,
      (M.result_eq_run prog (World.init [0, 1, 1, 0]) 6 (by rw [hrun]; simp)).trans hrun⟩
  | panic => rw [hrun] at hval; simp [outcomeVal?] at hval
  | ub => rw [hrun] at hval; simp [outcomeVal?] at hval
  | crash _ => rw [hrun] at hval; simp [outcomeVal?] at hval
  | div => rw [hrun] at hval; simp [outcomeVal?] at hval

/--
Test 4 (neon B2.3, opus m5): polling a `oneshot::Receiver` again after it returned `Ready`
reaches `Outcome.panic` ("called after complete").
-/
theorem oneshot_repoll_after_ready_panics :
    let prog : M Unit := do
      let (tx, rx) ← channel (T := Nat)
      let _ ← Sender.send tx 7
      let (_, rx1) ← Receiver.poll rx
      let _ ← Receiver.poll rx1
      pure ()
    prog.result (World.init [0]) = .panic := by
  intro prog
  have hrun : prog.run 4 (World.init [0]) = .panic := rfl
  exact (M.result_eq_run prog (World.init [0]) 4 (by rw [hrun]; simp)).trans hrun

/--
Test 5 (opus B4): Tokio cooperative budget (`coop::poll_proceed`) lets a ready `oneshot::Receiver`
answer `Pending`. A `Handle::select`-style loop over two ready handles can therefore return
handle 1 instead of handle 0, refuting "select always returns the lowest-index ready handle".
-/
theorem oneshot_coop_spurious_pending :
    let prog : M Nat := do
      let (tx0, rx0) ← channel (T := Nat)
      let (tx1, rx1) ← channel (T := Nat)
      let _ ← Sender.send tx0 10
      let _ ← Sender.send tx1 20
      let (p0, _) ← Receiver.poll rx0
      match p0 with
      | .Ready (.Ok v) => pure v
      | _ =>
        let (p1, _) ← Receiver.poll rx1
        match p1 with
        | .Ready (.Ok v) => pure v
        | _ => pure 0
    -- First coop draw is 1 (budget spent -> Pending on rx0), second is 0 (Ready 20 on rx1).
    ∃ w1, prog.result (World.init [1, 0]) = .ok 20 w1 ∧
      ¬ wp prog { ok := fun v _ => v = 10, div := True } (World.init [1, 0]) := by
  intro prog
  have hval : outcomeVal? (prog.run 4 (World.init [1, 0])) = some 20 := rfl
  cases hrun : prog.run 4 (World.init [1, 0]) with
  | ok v w1 =>
    rw [hrun] at hval
    have hv : v = 20 := Option.some.inj hval
    subst hv
    have hres : prog.result (World.init [1, 0]) = .ok 20 w1 :=
      (M.result_eq_run prog (World.init [1, 0]) 4 (by rw [hrun]; simp)).trans hrun
    exact ⟨w1, hres, fun hwp => by simp [wp, hres, Post.holds] at hwp⟩
  | panic => rw [hrun] at hval; simp [outcomeVal?] at hval
  | ub => rw [hrun] at hval; simp [outcomeVal?] at hval
  | crash _ => rw [hrun] at hval; simp [outcomeVal?] at hval
  | div => rw [hrun] at hval; simp [outcomeVal?] at hval

/--
Test 6 (opus B1, neon B2.4): two clones of `SharedCell` over a consuming `oneshot::Receiver`
both resolve to `Ok 99` (the second reads the cached output instead of re-polling the consumed
oneshot), and repolling a completed clone panics.
-/
theorem shared_consuming_oneshot_both_ok :
    let prog : M (core.result.Result Nat error.RecvError ×
        core.result.Result Nat error.RecvError) := do
      let (tx, rx) ← channel (T := Nat)
      let _ ← Sender.send tx 99
      let s1 ← SharedCell.new (Receiver.await rx)
      let s2 ← core.clone.Clone.clone s1
      let a ← SharedCell.await s1
      let b ← SharedCell.await s2
      pure (a, b)
    ∃ w1, prog.result (World.init [0]) = .ok (.Ok 99, .Ok 99) w1 := by
  intro prog
  have hval : outcomeVal? (prog.run 6 (World.init [0])) = some (.Ok 99, .Ok 99) := rfl
  cases hrun : prog.run 6 (World.init [0]) with
  | ok v w1 =>
    rw [hrun] at hval
    have hv : v = (.Ok 99, .Ok 99) := Option.some.inj hval
    subst hv
    exact ⟨w1, (M.result_eq_run prog (World.init [0]) 6 (by rw [hrun]; simp)).trans hrun⟩
  | panic => rw [hrun] at hval; simp [outcomeVal?] at hval
  | ub => rw [hrun] at hval; simp [outcomeVal?] at hval
  | crash _ => rw [hrun] at hval; simp [outcomeVal?] at hval
  | div => rw [hrun] at hval; simp [outcomeVal?] at hval

/--
Test 6b: polling a `SharedCell` handle again after it already returned `Ready` panics.
-/
theorem shared_repoll_after_ready_panics :
    let prog : M Unit := do
      let s ← SharedCell.new (pure (7 : Nat))
      let (_, s1) ← SharedCell.poll s
      let _ ← SharedCell.poll s1
      pure ()
    prog.result (World.init []) = .panic := by
  intro prog
  have hrun : prog.run 4 (World.init []) = .panic := rfl
  exact (M.result_eq_run prog (World.init []) 4 (by rw [hrun]; simp)).trans hrun

/-- A future carrying a `DropCounter` that returns `Ready` immediately or stays `Pending`. -/
private structure WatchedFut where
  readyVal : Option Nat
  guard : DropCounter

private instance : core.marker.Destruct WatchedFut where
  drop_glue f := core.marker.Destruct.drop_glue f.guard

private instance : Pollable WatchedFut where
  Output := Nat
  poll_step f :=
    match f.readyVal with
    | some v => pure (.Ready v, f)
    | none => pure (.Pending, f)

/--
Test 7 (opus M5, neon Q5 CE3): `FuturesUnordered` can return spurious `Pending` even when a
future is ready (draw 0), drops a completed future immediately upon `Ready`, and `clear` drops
every remaining pending future.
-/
theorem futures_unordered_drops_and_spurious_pending :
    let prog : M (Bool × Nat × Nat) := do
      let cnt ← Sync.newCell (0 : Nat)
      let fu : futures_util.stream.futures_unordered.FuturesUnordered WatchedFut :=
        ⟨[⟨some 1, ⟨cnt⟩⟩, ⟨none, ⟨cnt⟩⟩]⟩
      -- Draw 0: spurious Pending even though item 0 is Ready.
      let (p0, fu1) ← futures_util.stream.futures_unordered.FuturesUnordered.poll_next_unpin fu
      let wasPending := match p0 with | .Pending => true | _ => false
      -- Draw 1 -> idx 0: item 0 returns Ready(Some 1) and is dropped immediately (drops = 1).
      let (_, fu2) ← futures_util.stream.futures_unordered.FuturesUnordered.poll_next_unpin fu1
      let dropsAfterReady ← Sync.readCell (T := Nat) cnt
      -- clear() drops the remaining pending future (drops = 2).
      let (_, _) ← futures_util.stream.futures_unordered.FuturesUnordered.clear fu2
      let dropsAfterClear ← Sync.readCell (T := Nat) cnt
      pure (wasPending, dropsAfterReady, dropsAfterClear)
    ∃ w1, prog.result (World.init [0, 1]) = .ok (true, 1, 2) w1 := by
  intro prog
  have hval : outcomeVal? (prog.run 4 (World.init [0, 1])) = some (true, 1, 2) := rfl
  cases hrun : prog.run 4 (World.init [0, 1]) with
  | ok v w1 =>
    rw [hrun] at hval
    have hv : v = (true, 1, 2) := Option.some.inj hval
    subst hv
    exact ⟨w1, (M.result_eq_run prog (World.init [0, 1]) 4 (by rw [hrun]; simp)).trans hrun⟩
  | panic => rw [hrun] at hval; simp [outcomeVal?] at hval
  | ub => rw [hrun] at hval; simp [outcomeVal?] at hval
  | crash _ => rw [hrun] at hval; simp [outcomeVal?] at hval
  | div => rw [hrun] at hval; simp [outcomeVal?] at hval

/-- A payload with no `Cell` encoding: a backend's receiver needs none. -/
private abbrev Fn := Nat → Nat

/--
Test 8: a storage backend's receiver over a completed request answers `Pending` on a nonzero
budget draw and `Ready` with the mapped reply on a zero one. Its payload type has no `Cell`
instance. Answers: the wait completes the request (0), then the budget draw.
-/
theorem ticket_receiver_coop_then_ready :
    let prog : M (Option Nat) := do
      let t ← M.issue (.sync 0)
      let _ ← M.wait t
      let rx := Receiver.ofTicket (T := Fn) t fun _ => pure (· + 1)
      let (p, _) ← Receiver.poll rx
      match p with
      | .Ready (.Ok g) => pure (some (g 1))
      | _ => pure none
    outcomeVal? (prog.run 3 (World.init [0, 1])) = some none ∧
      outcomeVal? (prog.run 3 (World.init [0, 0])) = some (some 2) := by
  intro prog
  exact ⟨rfl, rfl⟩

/--
Test 9: dropping a backend's receiver while its request is pending leaves the request pending:
the drop runs no I/O of its own and the request may complete later. Answers: the drop's
background pass completes nothing (0).
-/
theorem ticket_receiver_drop_leaves_pending :
    let prog : M Unit := do
      let t ← M.issue (.sync 0)
      core.marker.Destruct.drop_glue (Receiver.ofTicket (T := Nat) t fun _ => pure 0)
    ∃ w', prog.run 3 (World.init [0]) = .ok () w' ∧ w'.pending.map (·.ticket) = [0] := by
  intro prog
  exact ⟨_, rfl, rfl⟩

/--
Test 10: `Once::call_once` runs its closure once. `MetricHandle::finish` (handle.rs:549-554)
decrements its gauge through it, so the completion and the abort path of a task handle
decrement it once together. Two calls with a closure that counts: the count is 1. The closure
captures a cell index, so its drop runs nothing (`Destruct.none`).
-/
theorem once_runs_closure_once :
    let prog : M Nat := do
      let cnt ← Sync.newCell (0 : Nat)
      let once ← std.sync.once.Once.new
      let bump : Unit → M Unit := fun _ => do
        let n ← Sync.readCell (T := Nat) cnt
        let _ ← Sync.swapCell (T := Nat) cnt (n + 1)
      std.sync.once.Once.call_once once bump (fd := core.marker.Destruct.none)
      std.sync.once.Once.call_once once bump (fd := core.marker.Destruct.none)
      Sync.readCell (T := Nat) cnt
    outcomeVal? (prog.run 2 (World.init [])) = some 1 := by
  intro prog
  rfl

/-- A pending future whose drop appends its id to a log cell (log * 10 + id). -/
private structure LoggedFut where
  id : Nat
  log : Nat

private instance : core.marker.Destruct LoggedFut where
  drop_glue f := do
    let n ← Sync.readCell (T := Nat) f.log
    let _ ← Sync.swapCell (T := Nat) f.log (n * 10 + f.id)

/--
Test 11: `FuturesUnordered` keeps its futures in the order of the `head_all` list: `push` links
at the head (mod.rs:304-312) and `clear` releases from the head (mod.rs:581-608). Pushing 1, 2,
3 and clearing drops 3, 2, 1: the log reads 321.
-/
theorem futures_unordered_clear_drops_from_head :
    let prog : M Nat := do
      let log ← Sync.newCell (0 : Nat)
      let fu ← futures_util.stream.futures_unordered.FuturesUnordered.new (Fut := LoggedFut)
      let fu ← futures_util.stream.futures_unordered.FuturesUnordered.push fu ⟨1, log⟩
      let fu ← futures_util.stream.futures_unordered.FuturesUnordered.push fu ⟨2, log⟩
      let fu ← futures_util.stream.futures_unordered.FuturesUnordered.push fu ⟨3, log⟩
      let (_, _) ← futures_util.stream.futures_unordered.FuturesUnordered.clear fu
      Sync.readCell (T := Nat) log
    outcomeVal? (prog.run 2 (World.init [])) = some 321 := by
  intro prog
  rfl

/-- `FuturesUnordered::clear` is its hand-back companion `clear_out` (extractor poll.rs
HANDS_BACK_MODELS), then the panic that the companion handed back. -/
theorem clear_eq_out {Fut : Type} [core.marker.Destruct Fut]
    (self : futures_util.stream.futures_unordered.FuturesUnordered Fut) :
    futures_util.stream.futures_unordered.FuturesUnordered.clear self = (do
      let (o, s) ← futures_util.stream.futures_unordered.FuturesUnordered.clear_out self
      let r ← M.rethrow o
      pure (r, s)) := by
  simp only [futures_util.stream.futures_unordered.FuturesUnordered.clear,
    futures_util.stream.futures_unordered.FuturesUnordered.clear_out, bind_assoc, pure_bind]
  rw [← M.catchPanic_bind_rethrow (Commonware.Std.dropAll self.items)]
  congr 1
  funext o
  cases o <;> rfl

end Commonware.Core.PollDepTests
