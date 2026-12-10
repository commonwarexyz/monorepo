import Commonware.Core.WeakCoreLitmus

/-!
# Tasks over weak memory: why an interleaving of tasks forks the views

```text
 M.bothInTask  both run at path []: they share one view, so each sees every event of the other
               the moment it happens. Right for futures that one task polls
 M.join        tasks that make no weak access. A weak access there is undefined behaviour
 M.parJoin     fork: each task starts with a copy of the parent's view, at its own path
               join: the parent gains the views of the tasks that returned
```

Each check below runs over every schedule (a tape of 0 and 1) and every choice of each access,
by the kernel:

- `shared_misses_mp`: two tasks that share a view miss an outcome that RC11 allows
  (`rc11_has_mp`): message passing with Relaxed accesses, where the reader sees the flag and
  then the old data. `par_has_mp`: the forking interleaving has it. `join_weak_ub`: under
  `M.join` the same two tasks reach undefined behaviour on every run, so no fact about them
  can be proved there.
- `parDrop_runs_cleanup`: a task that `M.par` drops runs the cleanup it owes, at its own
  path. The parent does not gain its view, so it may still read the old value.
- `fork_reads_parent`: a task started by a fork never reads a value older than a store its
  parent made before the fork. `noFork_ub`: a task that starts from the empty view has not
  seen the creation of the location, an undefined access.
- `join_reads_child`: after the join the parent reads the value a joined task stored.
  `noJoin_stale`: without the join it may still read the old value.
- `parJoin_not_within_draw` and `parJoin_views`: the fork and the join are effects. A law that
  bounds the effects of an interleaving by its sides and the draws, or that states the final
  world exactly, fails for `M.parJoin` (see `M.Within.par`, `M.wp_par_iff`).
-/

namespace Commonware.Weak.ForkTests

open Commonware Commonware.Weak Commonware.Weak.Litmus Commonware.Weak.CoreLitmus Instr
open Commonware.Weak.Ord

/-! ## Two tasks that share one view -/

/-- One run of two corpus tasks under one view (`M.bothInTask`): both at path []. -/
def sharedOnce (inits : List Nat) (p q : List Instr) (kp kq tape : List Nat) :
    Option (List (List Nat) × List Nat) :=
  match (M.bothInTask (fun _ => false) (fun _ => false) (task p kp [0, 0, 0])
      (task q kq [0, 0, 0])).run 1 (start inits tape) with
  | .ok (some a, some b) w => some ([a, b], finals w.weak)
  | _ => none

/-- Every outcome under one view over every schedule and choice, without repeats. -/
def sharedOutcomes (inits : List Nat) (p q : List Instr) :
    List (Option (List (List Nat) × List Nat)) :=
  let all := (words 3 p.length).flatMap fun kp => (words 3 q.length).flatMap fun kq =>
    (words 2 (p.length + q.length)).map fun t => sharedOnce inits p q kp kq t
  all.foldl (fun acc o => if acc.contains o then acc else acc ++ [o]) []

/-- Every outcome of `M.join` of two corpus tasks: none returns. -/
def joinOutcomes (inits : List Nat) (p q : List Instr) :
    List (Option (List (List Nat) × List Nat)) :=
  let all := (words 3 p.length).flatMap fun kp => (words 3 q.length).flatMap fun kq =>
    (words 2 (p.length + q.length)).map fun t =>
      match (M.join (task p kp [0, 0, 0]) (task q kq [0, 0, 0])).run 1 (start inits t) with
      | .ok (a, b) w => some ([a, b], finals w.weak)
      | _ => none
  all.foldl (fun acc o => if acc.contains o then acc else acc ++ [o]) []

/-- The writer of message passing: data, then flag, both Relaxed. -/
def mpWriter : List Instr := [store 0 1 rlx, store 1 1 rlx]

/-- The reader: flag, then data, both Relaxed. -/
def mpReader : List Instr := [load 1 rlx 0, load 0 rlx 1]

/-- The reader saw the flag and then the old data. Both locations end at 1. -/
def mpStale : Option (List (List Nat) × List Nat) := some ([[0, 0, 0], [1, 0, 0]], [1, 1])

theorem rc11_has_mp :
    (corpusOutcomes [0, 0] [mpWriter, mpReader]).contains mpStale = true := by decide +kernel

theorem par_has_mp : (coreOutcomes [0, 0] mpWriter mpReader).contains mpStale = true := by
  decide +kernel

theorem shared_misses_mp : (sharedOutcomes [0, 0] mpWriter mpReader).contains mpStale = false := by
  decide +kernel

/-- The shared view has outcomes: the check above is not empty. -/
theorem shared_has_outcomes :
    (sharedOutcomes [0, 0] mpWriter mpReader).contains (some ([[0, 0, 0], [1, 1, 0]], [1, 1])) =
      true := by
  decide +kernel

theorem join_weak_ub : joinOutcomes [0, 0] mpWriter mpReader = [none] := by decide +kernel

/-! ## The fork and the join -/

/-- Every result of a program over choices a, b from 0 to 2 and every tape of length n, run
from the corpus world: none when the run does not return. -/
def results (prog : Nat → Nat → M Nat) (inits : List Nat) (n : Nat) : List (Option Nat) :=
  let all := (List.range 3).flatMap fun a => (List.range 3).flatMap fun b =>
    (words 2 n).map fun t => match (prog a b).run 1 (start inits t) with
      | .ok r _ => some r
      | _ => none
  all.foldl (fun acc o => if acc.contains o then acc else acc ++ [o]) []

/-- A Relaxed store of 1 to location 0 with choice k. -/
def store1 (k : Nat) : Prog (Option (Option Val)) :=
  .op (.weak [] (.access (.store 0 (.int 1) .rlx) k)) .ret

/-- A Relaxed load of location 0 with choice k: the value read. -/
def load0 (k : Nat) : Prog Nat :=
  .op (.weak [] (.access (.load 0 .rlx) k)) fun
    | some (some (.int n)) => .ret n.toNat
    | _ => .ub

/-- The parent stores 1, then forks a task that loads the location. -/
def forkRead (a b : Nat) : M Nat := do
  let _ ← M.lift (store1 a)
  let (r, _) ← M.parJoin (M.lift (load0 b)) (pure ())
  pure r

theorem fork_reads_parent : results forkRead [0] 3 = [some 1] := by decide +kernel

/-- As `forkRead`, without the fork node: the tasks start from the empty view. -/
def noForkRead (a b : Nat) : M Nat := M.lift <|
  .op (.weak [] (.access (.store 0 (.int 1) .rlx) a)) fun _ =>
    (Prog.both (fun _ => false) (fun _ => false) ((load0 b).retag false) (.ret ())).bind fun
      | (some r, _) => .ret r
      | _ => .panic

theorem noFork_ub : results noForkRead [0] 3 = [none] := by decide +kernel

/-- A forked task stores 1, then the parent loads the location after the join. -/
def joinRead (a b : Nat) : M Nat := do
  let _ ← M.parJoin (M.lift (store1 a)) (pure ())
  M.lift (load0 b)

theorem join_reads_child : results joinRead [0] 3 = [some 1] := by decide +kernel

/-- As `joinRead`, without the join node: the parent keeps its own view. -/
def noJoinRead (a b : Nat) : M Nat := M.lift <|
  .op (.weak [] .fork) fun _ =>
    (Prog.both (fun _ => false) (fun _ => false) ((store1 a).retag false) (.ret ())).bind
      fun _ => load0 b

theorem noJoin_stale : (results noJoinRead [0] 3).contains (some 0) = true := by decide +kernel

/-- A task dropped before its first poll that owes a Relaxed store of 1 to location 0. -/
def owesStore (a : Nat) : M Unit := M.onDrop (M.lift (store1 a) >>= fun _ => pure ()) (pure ())

/-- The left task returns at once and stops the run: `M.par` drops the right one, then the
parent loads the location. -/
def parDrop (a b : Nat) : M Nat := do
  let _ ← M.par (fun _ => true) (fun _ => true) (pure ()) (owesStore a)
  M.lift (load0 b)

theorem parDrop_runs_cleanup :
    (results parDrop [0] 3).contains (some 1) = true ∧
      (results parDrop [0] 3).contains (some 0) = true := by
  decide +kernel

/-! ## Laws that do not survive the fork -/

/-- The fork is no draw: the effects of `M.parJoin` are not bounded by the draws. -/
theorem parJoin_not_within_draw :
    ¬ (M.parJoin (pure ()) (pure ()) : M (Unit × Unit)).Within (· = .draw) := by
  intro h
  have h0 := h 0
  simp only [M.parJoin, M.par, M.tree_bind] at h0
  cases h0 with
  | op _ _ he _ => cases he

/-- The views of the world after `M.parJoin` of two pure sides from the initial world: the fork
added an entry for each side and the join one for the parent. The world is not the one it
started from, so a law that states the final world of a join exactly fails. -/
theorem parJoin_views :
    (match (M.parJoin (pure ()) (pure ()) : M (Unit × Unit)).run 1 World.init with
      | .ok _ w => w.views.length
      | _ => 0) = 3 := by decide +kernel

end Commonware.Weak.ForkTests
