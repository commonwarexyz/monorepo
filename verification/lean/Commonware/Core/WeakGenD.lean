import Commonware.Core.WeakGen

/-!
# Generated litmus corpus: family D, creation as allocation and locations with no slot

Creation is allocation: a real run never creates a location that is live, so a second
creation of one location, or a creation of a location that exists from the start, is
undefined. An access of a location the program has no slot for is undefined too. Family D
puts each kind of access on each kind of location, after each prefix.

```text
 D1  one task. Atomic location 0 starts uncreated or at 0, location 1 has no slot.
     Allocation 0 is live, allocation 1 has no slot.
     prefix: nothing, or a creation of location 0
     then one of: load, store, RMW, compare-exchange, non-atomic read and write, creation of
     location 0, of location 1, and a load, store and non-atomic write of location 1, a plain
     read, write and free of allocation 0 and of allocation 1     34 programs, both starts
 D2  two tasks. Location 0 starts uncreated, location 1 is a flag at 0. Task 0 creates
     location 0 and stores 1 to the flag, Relaxed or Release. Task 1 loads the flag, Relaxed
     or Acquire, and if it read 1: creates location 0 again, creates the flag, stores to or
     loads location 0. Then the two creations with no flag, in either task order     18 programs
```

Every program agrees under the view rules and RC11. Core/WeakGen.lean says what `#guard`
checks: a test run by the interpreter at build time, not a proof.
-/

namespace Commonware.Weak.Gen

open Commonware.Weak.Litmus Instr Commonware.Weak.Ord

/-- The programs of a family that disagree, with `plains` allocations. -/
def badWith (inits : List (Option Nat)) (plains : Nat) (ps : List (List (List Instr))) :
    List (List (List Instr)) :=
  ps.filter fun p => !RC11.agree inits p plains

/-- Family D1, for location 0 in state `s`. -/
def famD1 : List (List (List Instr)) :=
  let ops : List Instr :=
    [load 0 rlx 0, store 0 2 rlx, faa 0 1 rlx 0, cas 0 0 1 acqRel acq 0, naRead 0 0,
      naWrite 0 2, create 0 2, create 1 2, load 1 rlx 0, store 1 2 rlx, naWrite 1 2,
      read 0, write 0, free 0, read 1, write 1, free 1]
  [[], [create 0 1]].flatMap fun pre => ops.map fun i => [pre ++ [i]]

/-- Family D2. -/
def famD2 : List (List (List Instr)) :=
  let uses : List Instr := [create 0 2, create 1 2, store 0 2 rlx, load 0 rlx 1]
  ([rlx, rel].flatMap fun o => [rlx, acq].flatMap fun o' => uses.map fun i =>
    [[create 0 1, store 1 1 o], [load 1 o' 0, whenEq 0 1 i]]) ++
    [[[create 0 1], [create 0 2]], [[create 0 2], [create 0 1]]]

#guard famD1.length == 34 && famD2.length == 18
#guard (badWith [none] 1 famD1).isEmpty
#guard (badWith [some 0] 1 famD1).isEmpty
#guard (badWith [none, some 0] 0 famD2).isEmpty

end Commonware.Weak.Gen
