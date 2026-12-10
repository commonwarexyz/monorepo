import Commonware.Core.WeakRC11

/-!
# A generated litmus corpus

Every program of a few small shapes runs under the view rules of Core/Weak.lean and under the
axiomatic RC11 of Core/WeakRC11.lean, and `agree` compares the two. A rule that misses a race
or an outcome on one of these programs fails the build. Locations x = 0 and y = 1 start at 0,
each in one mode: SeqCst (every atomic access SeqCst) or weak (Relaxed, Release, Acquire).
Stores write 1, a second store writes 2. Register r0 takes the first load of a task.

```text
 family  tasks                                                      programs  check
 K       one location. t0: one or two writes of 1, the first may    269       kernel
         be a Release fence. t1: a load, then if it read 1 a use
         (load, store of 2, non-atomic read or write) or an Acquire
         fence
 W       x SeqCst, y weak. t0: SeqCst store of x, store of y.       8         kernel
         t1: load of y, then if 1 an SeqCst load or store of x
 P       two locations. t0: two of {Release fence (first only),     4524      #guard
         store, non-atomic write}. t1 as in K, any location
 S       each task two of {store, load, non-atomic read and write} 44832     #guard
         (Core/WeakGenS.lean)
 T       three tasks. t0: a write. t1: a load, then if 1 a write.   11924     #guard
         t2: a load, then if 1 a use (Core/WeakGenT.lean)
 R       t0: two of {write, RMW, compare-exchange}. t1: an RMW or   75744     #guard
         compare-exchange, then if r0 = 1 a use (Core/WeakGenR.lean)
 C       location 0 uncreated, its creation published by a flag     168       #guard
         store, then a use (Core/WeakGenC.lean)
 D       a second creation, a creation of a location that exists,   86        #guard
         an access with no slot (Core/WeakGenD.lean)
```

Every family is taken over the four modes of x and y. Two kinds of check. A theorem by
`decide +kernel` for K and W (Core/WeakGenK.lean). `#guard` for P, S, T and R: the Lean
interpreter evaluates `agree` on every program when the module builds, and the build fails on
a disagreement. That is a test, not a proof: it trusts Lean's compiler as `#eval` does.

`agree` uses RC11 with the SeqCst assumption of the view rules (sb + rf + psc acyclic). Under
plain RC11 the two disagree on 6 programs of W and on 12 of P, each the two-task form of
scWeak: task 0 stores x (SeqCst) and then y, task 1 reads y = 1 without a Release-Acquire
pair and then reads 0 from x or stores 2 to x (final x = 1). RC11 allows it, the view rules
do not.
-/

namespace Commonware.Weak.Gen

open Commonware.Weak Commonware.Weak.Litmus Commonware.Weak.RC11 Instr Commonware.Weak.Ord

/-- The modes of x and y: true is SeqCst. -/
def modes : List (List Bool) := [[false, false], [true, false], [false, true], [true, true]]

/-- Writes of 1 to x in its mode. -/
def writes (sc : Bool) (x : Nat) : List Instr :=
  if sc then [store x 1 .sc, naWrite x 1] else [store x 1 rlx, store x 1 rel, naWrite x 1]

/-- Loads of x into register r in its mode. -/
def loads (sc : Bool) (x r : Nat) : List Instr :=
  if sc then [load x .sc r] else [load x rlx r, load x acq r]

/-- What a task does with x after a load: a load into r1, a store of 2, a non-atomic read or
write. -/
def uses (sc : Bool) (x : Nat) : List Instr :=
  loads sc x 1 ++ (if sc then [store x 2 .sc] else [store x 2 rlx, store x 2 rel]) ++
    [naRead x 1, naWrite x 2]

/-- RMWs and compare-exchanges of x into r0 in its mode. -/
def rmws (sc : Bool) (x : Nat) : List Instr :=
  if sc then [faa x 1 .sc 0, cas x 0 1 .sc .sc 0]
  else [faa x 1 rlx 0, faa x 1 acq 0, faa x 1 rel 0, faa x 1 acqRel 0, cas x 0 1 acqRel acq 0,
    cas x 1 2 rel rlx 0]

/-- An instruction of each kind for both locations, in their modes. -/
def both (m : List Bool) (f : Bool → Nat → List Instr) : List Instr :=
  [0, 1].flatMap fun x => f (m.getD x false) x

/-- The programs whose verdicts differ. -/
def bad (inits : List (Option Nat)) (joint : Bool) (ps : List (List (List Instr))) :
    List (List (List Instr)) :=
  ps.filter fun p => !agree inits p (joint := joint)

/-- Family K for one location in mode sc. -/
def famK (sc : Bool) : List (List (List Instr)) :=
  let w := writes sc 0
  let t0 := (Instr.fence rel :: w).flatMap fun a => ([] :: w.map ([·])).map (a :: ·)
  t0.flatMap fun p => (loads sc 0 0).flatMap fun c =>
    (uses sc 0 ++ [Instr.fence acq]).map fun d => [p, [c, whenEq 0 1 d]]

/-- Family W. -/
def famW : List (List (List Instr)) :=
  [rlx, rel].flatMap fun o => [rlx, acq].flatMap fun o' =>
    [load 0 .sc 1, store 0 2 .sc].map fun d =>
      [[store 0 1 .sc, store 1 1 o], [load 1 o' 0, whenEq 0 1 d]]

/-- Shape P for modes m. -/
def shapeP (m : List Bool) : List (List (List Instr)) :=
  let w := both m writes
  (Instr.fence rel :: w).flatMap fun a => w.flatMap fun b => both m (loads · · 0) |>.flatMap
    fun c => (both m uses ++ [Instr.fence acq]).map fun d => [[a, b], [c, whenEq 0 1 d]]

/-- Shape S for modes m. -/
def shapeS (m : List Bool) : List (List (List Instr)) :=
  let acc := [0, 1].flatMap fun x =>
    let sc := m.getD x false
    writes sc x ++ loads sc x 0 ++ [naRead x 0]
  acc.flatMap fun a => acc.flatMap fun b => acc.flatMap fun c => acc.map fun d =>
    [[a, b], [c, d]]

/-- Shape T for modes m. -/
def shapeT (m : List Bool) : List (List (List Instr)) :=
  let w := both m writes
  let l := both m (loads · · 0)
  w.flatMap fun a => l.flatMap fun b => w.flatMap fun c => l.flatMap fun d =>
    (both m uses).map fun e => [[a], [b, whenEq 0 1 c], [d, whenEq 0 1 e]]

/-- Shape R for modes m. -/
def shapeR (m : List Bool) : List (List (List Instr)) :=
  let w := both m writes ++ both m rmws
  w.flatMap fun a => w.flatMap fun b => (both m rmws).flatMap fun c =>
    (both m uses).map fun d => [[a, b], [c, whenEq 0 1 d]]

/-! ## Checked by the interpreter -/

#guard (famK false).length == 224 && (famK true).length == 45
#guard (modes.map fun m => (shapeP m).length) == [2184, 990, 990, 360]
#guard modes.all fun m => (bad (sm [0, 0]) true (shapeP m)).isEmpty
#guard (modes.map fun m => (bad (sm [0, 0]) false (shapeP m)).length) == [0, 6, 6, 0]

end Commonware.Weak.Gen
