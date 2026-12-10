import Commonware.Glue.Perform
import Commonware.Runtime.CrashStateLaws
import Commonware.Runtime.BlobLaws

/-!
# Crash states around one request on an idle world

```text
 world                 requests in flight      crash states
 w (idle)              none                    Disk.crashed w.disk
 w.cutAt req           req                     crash of w.disk after req took effect in part
 w.after req           none                    Disk.crashed of the disk the completion left
```

A read, sync, scan or close leaves nothing when a crash interrupts it, so the cut world has
the crash states of `w`. A request whose completion returns the disk unchanged (every read,
every scan) leaves the crash states of `w` as well. With these two facts `CrashSafe I` goes
through read-only code unchanged, for every invariant `I`.
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

variable {w : World}

/-- The crash states of an idle world are the crashes of its disk. -/
theorem crashStates_idle (hi : w.pending = []) (d : Disk) :
    crashStates w d ↔ w.disk.crashed d := by
  unfold crashStates inflight
  rw [hi]
  exact Disk.crashStates_nil _ _

/-- At a cut the one request in flight took effect in part, then the disk crashed. -/
theorem crashStates_cutAt (hi : w.pending = []) (req : Request) (d : Disk) :
    crashStates (w.cutAt req) d ↔ ∃ choice, (w.disk.interrupt req choice).crashed d := by
  unfold crashStates inflight
  rw [World.cutAt_pending, hi]
  exact Disk.crashStates_singleton _ _ _ _

/-- After the completion nothing is in flight: the crash states are those of the new disk. -/
theorem crashStates_after (hi : w.pending = []) (req : Request) (d : Disk) :
    crashStates (w.after req) d ↔ (w.completion req).2.1.crashed d := by
  unfold crashStates inflight
  rw [World.after_pending, hi]
  exact Disk.crashStates_nil _ _

/-- A request that leaves nothing when interrupted adds no crash state at its cut. -/
theorem crashStates_cutAt_of_leavesNothing (hi : w.pending = []) {req : Request}
    (h : req.leavesNothing = true) (d : Disk) :
    crashStates (w.cutAt req) d ↔ crashStates w d := by
  rw [crashStates_cutAt hi, crashStates_idle hi]
  simp only [Disk.interrupt_of_leavesNothing h, exists_const]

/-- A completion that returns the disk unchanged leaves the crash states unchanged. -/
theorem crashStates_after_of_disk_eq (hi : w.pending = []) {req : Request}
    (h : (w.completion req).2.1 = w.disk) (d : Disk) :
    crashStates (w.after req) d ↔ crashStates w d := by
  rw [crashStates_after hi, crashStates_idle hi, h]

/-- `CrashSafe` survives the cut of a request that leaves nothing when interrupted. -/
theorem CrashSafe.cutAt {I : Disk → Prop} (hs : CrashSafe I w) (hi : w.pending = [])
    {req : Request} (h : req.leavesNothing = true) : CrashSafe I (w.cutAt req) :=
  fun d hd => hs d ((crashStates_cutAt_of_leavesNothing hi h d).mp hd)

/-- `CrashSafe` survives a completion that returns the disk unchanged. -/
theorem CrashSafe.after {I : Disk → Prop} (hs : CrashSafe I w) (hi : w.pending = [])
    {req : Request} (h : (w.completion req).2.1 = w.disk) : CrashSafe I (w.after req) :=
  fun d hd => hs d ((crashStates_after_of_disk_eq hi h d).mp hd)

/-- A read returns the disk unchanged, whatever its fate. -/
theorem completion_read_disk (w : World) (id off len : Nat) :
    (w.completion (.read id off len)).2.1 = w.disk :=
  complete_read_disk _ _ _ _ _ _ _ _

/-- A scan returns the disk unchanged, whatever its fate. -/
theorem completion_scan_disk (w : World) (p : String) :
    (w.completion (.scan p)).2.1 = w.disk := by
  simp only [World.completion, Disk.complete, Disk.completeScan]
  repeat' split
  all_goals rfl

end Commonware.Glue
