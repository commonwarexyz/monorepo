import Commonware.Glue.CrashStep
import Commonware.Glue.Reach
import Commonware.Runtime.ClosureLaws
import Commonware.Runtime.SizeLaws

/-!
# The closure law on an idle world

```text
 crash states of w.after req     (the request completed, with any fate)
        are crash states of
 crash states of w.cutAt req     (the request in flight)
```

This is `Disk.complete_crashStates_subset` of `Runtime/ClosureLaws.lean` read through
`World.completion`. So a crash invariant of a mutating operation needs one proof: for the
crash states with the request in flight. `CrashSafe.after_of_cut` carries it to the world
after the completion, whether the reply is Ok or an error.

The law needs a well formed disk, which every reachable disk is (`stable_wellFormed`), and
a request kind that `Request.closes` accepts: every kind but an Ok open.
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

variable {w : World}

/--
The closure law for one request on an idle world: every crash state after its completion is
a crash state with the request in flight.
-/
def CompletionWithin (w : World) (req : Request) : Prop :=
  ∀ d, (w.completion req).2.1.crashed d → ∃ choice, (w.disk.interrupt req choice).crashed d

/-- The closure law holds on a well formed disk for every request kind that closes. -/
theorem completionWithin_of_wellFormed (hwf : w.disk.WellFormed) (req : Request)
    (hc : req.closes (World.fateOf (w.tape w.pos)) = true) : CompletionWithin w req := by
  intro d hd
  have h := Disk.complete_crashStates_subset_of_closes hwf hc (w.disk.mark req) []
    (fun j => w.tape (w.pos + 1 + j)) [] ((Disk.crashStates_nil _ d).mpr hd)
  exact (Disk.crashStates_singleton req _ w.disk d).mp h

/--
An invariant of every crash state with the request in flight is an invariant of every crash
state after the completion of the request.
-/
theorem CrashSafe.after_of_cut {I : Disk → Prop} (hi : w.pending = []) {req : Request}
    (hclos : CompletionWithin w req) (hpre : CrashSafe I (w.cutAt req)) :
    CrashSafe I (w.after req) := by
  intro d hd
  obtain ⟨choice, hc⟩ := hclos d ((crashStates_after hi req d).mp hd)
  exact hpre d ((crashStates_cutAt hi req d).mpr ⟨choice, hc⟩)

/-- Every completion keeps a disk well formed. -/
theorem diskStable_wellFormed : DiskStable Disk.WellFormed :=
  fun _ req mark fate inflight choice h => h.complete req mark fate inflight choice

/-- A well formed disk stays well formed in every world a run reaches. -/
theorem stable_wellFormed : Stable fun w => w.disk.WellFormed :=
  stable_of_diskStable diskStable_wellFormed

/-- Every completion keeps every blob within the largest file length. -/
theorem diskStable_sizeOk : DiskStable Disk.SizeOk :=
  fun _ req mark fate inflight choice h => h.complete req mark fate inflight choice

/--
Every blob stays within the largest file length in every world a run reaches: its durable
bytes, its visible bytes and its logged mutations (`Disk.SizeOk`).
-/
theorem stable_sizeOk : Stable fun w => w.disk.SizeOk :=
  stable_of_diskStable diskStable_sizeOk

end Commonware.Glue
