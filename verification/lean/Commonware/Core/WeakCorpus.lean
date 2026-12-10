import Commonware.Core.Weak

/-!
# Litmus programs for the weak atomic semantics

A small language of litmus tasks (Instr), an interpreter that runs every interleaving of them
over the rules of Core/Weak.lean, and the programs of the corpus. Core/WeakLitmus.lean states
what each program may and may not do. Core/WeakRC11.lean compares the interpreter with an
axiomatic RC11 on the same programs.

Locations 0, 1, 2 are atomic and start at the value given, created by event 0, which every
task has seen. Allocations p0, p1 are plain memory written by event 0. Each task has
registers r0, r1, r2.
-/

namespace Commonware.Weak.Litmus

open Commonware.Weak

/-- An instruction of a litmus task. Results go to register r. -/
inductive Instr where
  | load (x : Nat) (o : Ord) (r : Nat)
  | store (x v : Nat) (o : Ord)
  | faa (x d : Nat) (o : Ord) (r : Nat)
  | fsub (x d : Nat) (o : Ord) (r : Nat)
  | cas (x a b : Nat) (os of : Ord) (r : Nat)
  | fence (o : Ord)
  | create (x v : Nat)
  | naRead (x r : Nat)
  | naWrite (x v : Nat)
  | read (p : Nat)
  | write (p : Nat)
  | free (p : Nat)
  | whenEq (r v : Nat) (i : Instr)
  deriving DecidableEq, Repr

/-- The instruction accesses location x with ordering SeqCst. -/
def Instr.scAt (x : Nat) : Instr → Bool
  | .load y o _ | .store y _ o | .faa y _ o _ | .fsub y _ o _ => y == x && o == .sc
  | .cas y _ _ os of _ => y == x && (os == .sc || of == .sc)
  | .whenEq _ _ i => i.scAt x
  | _ => false

/-- The operation of an instruction and the register that takes its answer. -/
def Instr.toOp : Instr → Op Nat × Option Nat
  | .load x o r => (.load x o, some r)
  | .store x v o => (.store x v o, none)
  | .faa x d o r => (.rmw x (· + d) o, some r)
  | .fsub x d o r => (.rmw x (· - d) o, some r)
  | .cas x a b os of r => (.cas x a b os of, some r)
  | .fence o => (.fence o, none)
  | .create x v => (.create x v false, none)
  | .naRead x r => (.naRead x, some r)
  | .naWrite x v => (.naWrite x v, none)
  | .read p => (.read p, none)
  | .write p => (.write p, none)
  | .free p => (.free p, none)
  | .whenEq _ _ _ => (.fence .rlx, none)

/-- A task: its view, registers and the instructions left. -/
structure Th where
  tv : TView
  regs : List Nat
  prog : List Instr
  deriving DecidableEq, Repr

/-- Every way one instruction can run: the new task and memory, or none for ub. -/
def stepInstr (m : Mem Nat) (t : Th) : Instr → List (Option (Th × Mem Nat))
  | .whenEq r v i => if t.regs.getD r 0 = v then stepInstr m t i else [some (t, m)]
  | ins =>
    let (op, reg) := ins.toOp
    (op.options m t.tv).map fun c => match op.stepAt m t.tv c with
      | .ub => none
      | .ok val tv m' =>
        let regs := match reg, val with
          | some r, some v => t.regs.set r v
          | _, _ => t.regs
        some ({ t with tv := tv, regs := regs }, m')

/-- An outcome: every task's registers, the last value of each location, whether ub happened.
A run stops at its first ub. -/
abbrev Outcome := List (List Nat) × List Nat × Bool

/-- The last value of each location, 0 for one never created. -/
def finals (m : Mem Nat) : List Nat :=
  m.locs.map fun l => (((l.map (·.hist)).getD []).getLast?.map (·.val)).getD 0

/-- Every outcome of every interleaving, with fuel for the number of instructions. -/
def runs : Nat → Mem Nat → List Th → List Outcome
  | 0, m, ths => [(ths.map (·.regs), finals m, false)]
  | fuel + 1, m, ths =>
    let movers := (List.range ths.length).filter fun i =>
      !((ths[i]?.map (·.prog.isEmpty)).getD true)
    if movers.isEmpty then [(ths.map (·.regs), finals m, false)] else
    movers.flatMap fun i => match ths[i]? with
      | none => []
      | some t => match t.prog with
        | [] => []
        | ins :: rest => (stepInstr m { t with prog := rest } ins).flatMap fun
          | none => [(ths.map (·.regs), finals m, true)]
          | some (t', m') => runs fuel m' (ths.set i t')

/-- The distinct outcomes of a program. inits: the start value of each location, none for one
that a task creates. A location is in SeqCst mode when sc is set or some instruction accesses
it with SeqCst. plains: the number of allocations. -/
def outcomes (inits : List (Option Nat)) (progs : List (List Instr)) (sc : Bool := false)
    (plains : Nat := 0) : List Outcome :=
  let m : Mem Nat :=
    { locs := inits.zipIdx.map fun (v, x) => v.map fun v =>
        ⟨[⟨v, 0, [0], false, []⟩], sc || progs.any (·.any (·.scAt x)), 0, [], []⟩
      plains := List.replicate plains (some ⟨true, 0, []⟩)
      next := 1 }
  let ths := progs.map fun p => (⟨⟨[0], [], [], [0], [], []⟩, [0, 0, 0], p⟩ : Th)
  (runs (progs.foldl (· + ·.length) 1) m ths).foldl
    (fun acc o => if acc.contains o then acc else acc ++ [o]) []

/-- Locations that all exist from the start. -/
def sm (l : List Nat) : List (Option Nat) := l.map some

/-- Some run ends with these registers. -/
def can (inits : List Nat) (progs : List (List Instr)) (regs : List (List Nat))
    (sc : Bool := false) : Bool :=
  (outcomes (sm inits) progs sc).any (·.1 == regs)

/-- Some run ends with these registers and these final values. -/
def canF (inits : List Nat) (progs : List (List Instr)) (regs : List (List Nat))
    (fin : List Nat) : Bool :=
  (outcomes (sm inits) progs).any fun o => o.1 == regs && o.2.1 == fin

/-- No run ends with task i holding these registers. -/
def never (inits : List Nat) (progs : List (List Instr)) (i : Nat) (regs : List Nat) : Bool :=
  (outcomes (sm inits) progs).all fun o => o.1.getD i [] != regs

/-- Some run reaches ub: a race, or another undefined access. -/
def racy (inits : List (Option Nat)) (progs : List (List Instr)) (plains : Nat := 0)
    (sc : Bool := false) : Bool :=
  (outcomes inits progs sc plains).any (·.2.2)

open Instr Commonware.Weak.Ord

/-! ## The programs of the corpus -/

/-- Store buffering: write one location, read the other. -/
def sb (o : Ord) : List (List Instr) := [[store 0 1 o, load 1 o 0], [store 1 1 o, load 0 o 0]]

/-- Message passing: data then flag, read flag then data. -/
def mp (w r : Ord) : List (List Instr) :=
  [[store 0 1 rlx, store 1 1 w], [load 1 r 0, load 0 rlx 1]]

/-- Load buffering: each task reads what the other writes after its read. -/
def lb : List (List Instr) := [[load 0 rlx 0, store 1 1 rlx], [load 1 rlx 0, store 0 1 rlx]]

/-- Read-read coherence: two writes, two reads of one location. -/
def corr : List (List Instr) := [[store 0 1 rlx, store 0 2 rlx], [load 0 rlx 0, load 0 rlx 1]]

/-- 2+2W: each task writes both locations in opposite orders. -/
def ww2 : List (List Instr) := [[store 0 1 rlx, store 1 2 rlx], [store 1 1 rlx, store 0 2 rlx]]

/-- IRIW: two readers see two independent writes in opposite orders. -/
def iriw : List (List Instr) :=
  [[store 0 1 rel], [store 1 1 rel], [load 0 acq 0, load 1 acq 1], [load 1 acq 0, load 0 acq 1]]

/-- Two Relaxed increments of one counter. -/
def ids : List (List Instr) := [[faa 0 1 rlx 0], [faa 0 1 rlx 0]]

/-- Two holders of a count of 2 read the payload, drop with a Release decrement, and the one
that finds 1 frees the payload, after an Acquire fence when fence is true. -/
def drop2 (fence : Bool) : List (List Instr) :=
  let last := if fence then [whenEq 0 1 (Instr.fence acq), whenEq 0 1 (free 0)]
    else [whenEq 0 1 (free 0)]
  let one := [read 0, fsub 0 1 rel 0] ++ last
  [one, one]

/-- owner.rs drop_unless_unique for two handles: a load that finds 1 frees at once, else a
Release decrement, and the one that finds 1 fences (when fence is true) and frees. -/
def ownerDrop (fast : Ord) (fence : Bool) : List (List Instr) :=
  let slow := [whenEq 0 2 (fsub 0 1 rel 1)] ++
    (if fence then [whenEq 1 1 (Instr.fence acq)] else []) ++ [whenEq 1 1 (free 0)]
  let one := [read 0, load 0 fast 0] ++ slow ++ [whenEq 0 1 (free 0)]
  [one, one]

/-- L1: message passing through a release fence and an acquire fence. -/
def mpFence : List (List Instr) :=
  [[store 0 1 rlx, Instr.fence rel, store 1 1 rlx],
   [load 1 rlx 0, Instr.fence acq, load 0 rlx 1]]

/-- L2: the same without the acquire fence. -/
def mpFenceNoAcq : List (List Instr) :=
  [[store 0 1 rlx, Instr.fence rel, store 1 1 rlx], [load 1 rlx 0, load 0 rlx 1]]

/-- L3: a release sequence through another task's Relaxed RMW. -/
def relSeqRmw : List (List Instr) :=
  [[store 2 1 rlx, store 0 1 rel], [faa 0 1 rlx 0], [load 0 acq 0, load 2 rlx 1]]

/-- L4: a Relaxed store after a Release store of the same task. -/
def relSeqStore : List (List Instr) :=
  [[store 2 1 rlx, store 0 1 rel, store 0 2 rlx], [load 0 acq 0, load 2 rlx 1]]

/-- L5: WRC with release and acquire. -/
def wrcRA : List (List Instr) :=
  [[store 0 1 rel], [load 0 acq 0, store 1 1 rel], [load 1 acq 0, load 0 rlx 1]]

/-- L6: WRC with a Relaxed middle read, and data written before the first Release store. -/
def wrcRlx : List (List Instr) :=
  [[store 2 1 rlx, store 0 1 rel], [load 0 rlx 0, store 1 1 rel], [load 1 acq 0, load 2 rlx 1]]

/-- L6b: as L5 with the middle read Relaxed. -/
def wrcCoh : List (List Instr) :=
  [[store 0 1 rel], [load 0 rlx 0, store 1 1 rel], [load 1 acq 0, load 0 rlx 1]]

/-- L7: CoWR. -/
def coWR : List (List Instr) := [[store 0 1 rlx, load 0 rlx 0], [store 0 2 rlx]]

/-- L8: CoRW. -/
def coRW : List (List Instr) := [[load 0 rlx 0, store 0 2 rlx], [store 0 1 rlx]]

/-- L9: an RMW against a store. -/
def rmwAtom : List (List Instr) := [[faa 0 1 rlx 0], [store 0 5 rlx]]

/-- L10: store buffering with release and acquire fences. -/
def sbFences : List (List Instr) :=
  [[store 0 1 rlx, Instr.fence rel, Instr.fence acq, load 1 rlx 0],
   [store 1 1 rlx, Instr.fence rel, Instr.fence acq, load 0 rlx 0]]

/-- L11: a fence-headed release sequence through another task's RMW. -/
def relSeqFence : List (List Instr) :=
  [[store 2 1 rlx, Instr.fence rel, store 0 1 rlx], [faa 0 1 rlx 0],
   [load 0 rlx 0, Instr.fence acq, load 2 rlx 1]]

/-- O1, O2: is_unique (owner.rs:1124) then a payload write, while the other holder reads the
payload and drops with a Release decrement. -/
def uniq (o : Ord) : List (List Instr) :=
  [[load 0 o 0, whenEq 0 1 (write 0)], [read 0, fsub 0 1 rel 0]]

/-- A slow drop: Release decrement into register r, then on 1 an optional Acquire fence and
the free. -/
def slowDrop (r : Nat) (fence : Bool) : List Instr :=
  [fsub 0 1 rel r] ++ (if fence then [whenEq r 1 (Instr.fence acq)] else []) ++
    [whenEq r 1 (free 0)]

/-- O4, O5: task 0 clones its handle (owner.rs:950, Relaxed) and drops both, task 1 drops
its own. -/
def cloneDrops (fence : Bool) : List (List Instr) :=
  [[faa 0 1 rlx 0, read 0] ++ slowDrop 1 fence ++ slowDrop 2 fence, [read 0] ++ slowDrop 0 fence]

/-- I1 to I3: task 0 creates location 0 and publishes it with a flag at location 1, task 1
sees the flag and adds to the new location. -/
def publish (w r : Ord) : List (List Instr) :=
  [[create 0 0, store 1 1 w], [load 1 r 0, whenEq 0 1 (faa 0 1 rlx 1)]]

/-- A Relaxed store, and a task that reads it with ordering r and then does the non-atomic
access na. The read synchronizes with nothing, so the store and the access race. -/
def naAfter (r : Ord) (na : Instr) : List (List Instr) :=
  [[store 0 1 rlx], [load 0 r 0, whenEq 0 1 na]]

/-- A non-atomic read after a Relaxed read of a racing Relaxed store. -/
def naReadRlx : List (List Instr) := naAfter rlx (naRead 0 1)

/-- A non-atomic write after a Relaxed read of a racing Relaxed store. -/
def naWriteRlx : List (List Instr) := naAfter rlx (naWrite 0 2)

/-- A non-atomic write after an Acquire read of a racing Relaxed store. -/
def naWriteAcq : List (List Instr) := naAfter acq (naWrite 0 2)

/-- The Relaxed store reaches the last task through a Relaxed read and a Release-Acquire pair.
The pair orders the middle task's read, not the first task's store. -/
def naTransitive : List (List Instr) :=
  [[store 0 1 rlx], [load 0 rlx 0, whenEq 0 1 (store 1 1 rel)],
   [load 1 acq 0, whenEq 0 1 (naWrite 0 2)]]

/-- A Relaxed store after a Release fence, read by an Acquire load, then a non-atomic write.
The fence synchronizes with the load, the store after it does not. -/
def naAfterFence : List (List Instr) :=
  [[Instr.fence rel, store 0 1 rlx], [load 0 acq 0, whenEq 0 1 (naWrite 0 2)]]

/-- SeqCst locations 0 and 2 beside a Relaxed location 1. Task 0 writes 0 and then 1, task 1
passes 1 on to 2, task 2 reads 2 and then 0. -/
def scWeak : List (List Instr) :=
  [[store 0 1 sc, store 1 1 rlx], [load 1 rlx 0, whenEq 0 1 (store 2 1 sc)],
   [load 2 sc 0, whenEq 0 1 (load 0 sc 1)]]

/-- scWeak with Release and Acquire accesses, and an SeqCst fence after task 0's first store,
before task 1's store and between task 2's loads: what an SeqCst access becomes when it joins a
global SeqCst view. -/
def scWeakFenced : List (List Instr) :=
  [[store 0 1 rel, Instr.fence sc, store 1 1 rlx],
   [load 1 rlx 0, whenEq 0 1 (Instr.fence sc), whenEq 0 1 (store 2 1 rel)],
   [load 2 acq 0, whenEq 0 1 (Instr.fence sc), whenEq 0 1 (load 0 acq 1)]]

end Commonware.Weak.Litmus
