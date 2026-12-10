import Commonware.Core.WeakGen

/-!
# Generated litmus corpus: family C, creation

Location 0 starts uncreated and location 1 is a flag at 0, both weak. Task 0 runs a prefix on
location 0 and then stores 1 to the flag, Relaxed or Release. Task 1 loads the flag, Relaxed or
Acquire, and if it read 1 uses location 0.

```text
 prefix of task 0                         what it tests
 nothing                                  every use of task 1 is of a location never created
 create                                   creation published by the flag store: with Release
                                          and Acquire the use is ordered after it, else a race
 create, store of 1                       the same, with a later write task 1 may read
 store of 1, create                       a write before the creation in the same task
 non-atomic write, RMW                    a write of a location never created
```

Every program agrees under the view rules and RC11. Core/WeakGen.lean says what `#guard`
checks: a test run by the interpreter at build time, not a proof.
-/

namespace Commonware.Weak.Gen

open Commonware.Weak.Litmus Instr Commonware.Weak.Ord

/-- Family C. -/
def famC : List (List (List Instr)) :=
  let pre : List (List Instr) :=
    [[], [create 0 0], [create 0 0, store 0 1 rlx], [store 0 1 rlx, create 0 0],
      [naWrite 0 1], [faa 0 1 rlx 0]]
  pre.flatMap fun a => [rlx, rel].flatMap fun o => [rlx, acq].flatMap fun o' =>
    (uses false 0 ++ [faa 0 1 rlx 1]).map fun d =>
      [a ++ [store 1 1 o], [load 1 o' 0, whenEq 0 1 d]]

#guard famC.length == 168
#guard (bad [none, some 0] true famC).isEmpty

end Commonware.Weak.Gen
