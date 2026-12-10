import Commonware.Runtime.Blob
import Commonware.Core.Wp
import Commonware.Core.PendingLaws

/-!
# Reboot and crash states of a world

```text
 world w  = disk + pending requests + ...
 crash    : every pending request is in flight. crashStates w is every disk the crash can
            leave: Disk.crashStates with the pending requests and their marks.
 reboot   : a new run on one of those disks. Nothing is pending, no old handle is valid.
            The cells are process memory: the new run starts without any.
```

`crashStates` is defined for every world, not only for the world of an `Outcome.crash`: a
process can also die right after an operation returned.
-/

namespace Commonware.Runtime

open Commonware

/-- The file object behind a handle. -/
def _root_.World.file? (w : World) (id : Nat) : Option File := w.disk.files[id]?

/-- The requests in flight in a world, with their marks. -/
def inflight (w : World) : List (Request × Nat) := w.pending.map fun p => (p.req, p.mark)

/-- The disks a crash at world `w` can leave behind. -/
def crashStates (w : World) (d : Disk) : Prop := w.disk.crashStates (inflight w) d

/--
The world of a new run on disk `d` with oracle `tape`. Contract of `Storage`: "Runtimes must
ensure that no operation issued by a previous run against the same storage is still in flight
when a new run begins." The cells of the previous run are gone.
-/
def reboot (d : Disk) (tape : Nat → Nat) : World :=
  { disk := d.reboot, pending := [], done := [], next := 0, tape := tape, pos := 0, trace := [],
    cells := [] }

/-- `reboot` with an oracle that answers `choices`, then 0 forever. For replaying traces. -/
def rebootWith (d : Disk) (choices : List Nat) : World := reboot d fun i => choices.getD i 0

/--
Every disk a crash at `w` can leave satisfies `I`. Recovery theorems ask for this in every
world an operation can leave: after it returned Ok, after it returned an error, and at every
`Outcome.crash`.
-/
def CrashSafe (I : Disk → Prop) (w : World) : Prop := ∀ d, crashStates w d → I d

/-- The postcondition "the world is crash safe for `I` and `ok` holds", for partial correctness. -/
def crashSafePost {α : Type} (I : Disk → Prop) (ok : α → World → Prop) : Post α where
  ok a w := CrashSafe I w ∧ ok a w
  panic := False
  crash w := CrashSafe I w
  div := True

end Commonware.Runtime
