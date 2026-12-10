import Commonware.Core.WeakRobust

/-!
# Weak runs that no interleaving of cells has

A transfer theorem from cells to the weak memory would say: every outcome of a program on the
weak memory is an outcome of the same program on SeqCst cells, one step per access, in some
interleaving. It holds for the RMWs of an RMW-only location (`Weak.Robust.rmw_ok`). These runs
show where it fails: a load of a location that only RMWs write, and a load of a location
written once by a compare-exchange, each next to an access to a second location. Both are
the store-buffering shape, with RMWs as the writes.

```text
 counts   x = y = 2       T0: fetch_sub(x, 1, Release); r0 = load(y, Acquire)
                          T1: fetch_sub(y, 1, Release); r1 = load(x, Acquire)
          weak: r0 = r1 = 2          cells: the later load reads 1
 publish  c = 0, y = 0    T0: compare_exchange(c, 0, 1, Release, Acquire); r0 = load(y, Acquire)
                          T1: fetch_add(y, 1, Relaxed); r1 = load(c, Acquire)
          weak: r0 = 0, r1 = 0       cells: r0 = 0 puts T1's load after T0's exchange: r1 = 1
```

The weak runs are steps of Core/Weak.lean with chosen choices. The cell side runs every
interleaving that keeps the program order of each task (`merges`).
-/

namespace Commonware.Weak.Transfer

open Commonware.Weak

/-- Two locations, 0 and 1, created with values a and b by events 0 and 1. -/
def two (a b : Nat) : Mem Nat :=
  ⟨[some ⟨[⟨a, 0, [0], false, []⟩], false, 0, [], []⟩,
    some ⟨[⟨b, 1, [1], false, []⟩], false, 1, [], []⟩], [], 2⟩

/-- A task that saw both creations and nothing else. -/
def sawBoth : TView := ⟨[0, 1], [], [], [0, 1], [], []⟩

/-- One step that is not undefined: the value read, the view and the memory after it. -/
def run1 (m : Mem Nat) (t : TView) (op : Op Nat) (k : Nat) :
    Option (Option Nat × TView × Mem Nat) :=
  match Op.step m t op k with
  | .ok r t' m' => some (r, t', m')
  | .ub => none

/-- The counts: both RMWs, then both loads, each load reading the creation message. -/
def countsWeak : Option (Option Nat × Option Nat) := do
  let (_, t0, m) ← run1 (two 2 2) sawBoth (.rmw 0 (· - 1) .rel) 0
  let (_, t1, m) ← run1 m sawBoth (.rmw 1 (· - 1) .rel) 0
  let (r0, _, m) ← run1 m t0 (.load 1 .acq) 0
  let (r1, _, _) ← run1 m t1 (.load 0 .acq) 0
  pure (r0, r1)

theorem counts_weak : countsWeak = some (some 2, some 2) := by decide

/-- The publication: the exchange, the RMW, then both loads reading the creation messages. -/
def publishWeak : Option (Option Nat × Option Nat) := do
  let (_, t0, m) ← run1 (two 0 0) sawBoth (.cas 0 0 1 .rel .acq) 0
  let (_, t1, m) ← run1 m sawBoth (.rmw 1 (· + 1) .rlx) 0
  let (r0, _, m) ← run1 m t0 (.load 1 .acq) 0
  let (r1, _, _) ← run1 m t1 (.load 0 .acq) 0
  pure (r0, r1)

theorem publish_weak : publishWeak = some (some 0, some 0) := by decide

/-! ## The same programs on cells -/

/-- An access of task 0 or 1 to cell 0 or 1: an RMW by a function, or a load. -/
inductive CAcc where
  | rmw (task cell : Nat) (f : Nat → Nat)
  | load (task cell : Nat)

/-- Every interleaving of two lists that keeps the order of each: the first k elements of the
second list, the head of the first, then an interleaving of the rest. -/
def merges {β : Type} : List β → List β → List (List β)
  | [], ys => [ys]
  | x :: xs, ys =>
    (List.range (ys.length + 1)).flatMap fun k =>
      (merges xs (ys.drop k)).map fun l => ys.take k ++ x :: l

/-- Runs accesses on two cells: the value each task's load read (0 if none). -/
def runCells (c : Nat × Nat) : List CAcc → Nat × Nat → Nat × Nat
  | [], r => r
  | .rmw _ i f :: rest, r =>
    runCells (if i = 0 then (f c.1, c.2) else (c.1, f c.2)) rest r
  | .load t i :: rest, r =>
    let v := if i = 0 then c.1 else c.2
    runCells c rest (if t = 0 then (v, r.2) else (r.1, v))

/-- The outcomes of two tasks on cells over every interleaving. -/
def cellOutcomes (c : Nat × Nat) (t0 t1 : List CAcc) : List (Nat × Nat) :=
  (merges t0 t1).map fun l => runCells c l (0, 0)

/-- The enumeration is not empty: two tasks of two accesses have six interleavings, and the
cells give the outcomes of the loads in both orders. -/
theorem merges_six : (merges [0, 1] [2, 3]).length = 6 := by decide +kernel

theorem counts_cells_some :
    (2, 1) ∈ cellOutcomes (2, 2) [.rmw 0 0 (· - 1), .load 0 1] [.rmw 1 1 (· - 1), .load 1 0] ∧
      (1, 2) ∈ cellOutcomes (2, 2) [.rmw 0 0 (· - 1), .load 0 1] [.rmw 1 1 (· - 1), .load 1 0] := by
  decide +kernel

/-- No interleaving of the counts on cells reads 2 twice. -/
theorem counts_cells :
    (2, 2) ∉ cellOutcomes (2, 2) [.rmw 0 0 (· - 1), .load 0 1] [.rmw 1 1 (· - 1), .load 1 0] := by
  decide +kernel

/-- The exchange on a cell holding 0 is a store of 1. No interleaving reads 0 twice. -/
theorem publish_cells :
    (0, 0) ∉ cellOutcomes (0, 0) [.rmw 0 0 (fun v => if v = 0 then 1 else v), .load 0 1]
      [.rmw 1 1 (· + 1), .load 1 0] := by
  decide +kernel

end Commonware.Weak.Transfer
