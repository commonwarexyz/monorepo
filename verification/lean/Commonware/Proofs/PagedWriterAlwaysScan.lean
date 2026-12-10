import Commonware.Proofs.PagedWriterAlways
import Commonware.Proofs.PagedWriterFootOpsScan
import Commonware.Proofs.PagedWriterScanJournal
import Commonware.Runtime.VisitedWithin

/-!
# Every visited world of the read only parts of the writer

`recoverable_prefix_len` and `read_last_valid_page` only read the blob of the writer
(`PagedFoot.ReadOwn`). A read leaves nothing on the disk when a crash interrupts it, and a
wait only removes crash states. So every invariant of the crash states that holds at the start
holds in every world the run passes through, for every fuel.

```text
 m.Within (ReadOwn id)      every issue is a read of blob id
 SafeAt I w                 the start is safe
 ----------------------------------------------   always_of_readOwn
 m.Always (SafeAt I) w
```
-/

namespace Commonware.Proofs.PagedAlways

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.PagedFoot (ReadOwn)
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedOpen (NoNewCrash)

/-! ## Reads keep every crash invariant -/

/-- An effect that only reads blob `id` keeps `SafeAt I`, when it returns and when the
process dies at it. -/
theorem safeAt_stable_readOwn (id : Nat) (I : Disk → Prop) :
    World.Stable (ReadOwn id) (SafeAt I) where
  next e he w r w' hs hx := by
    cases e with
    | issue q =>
      cases q <;> first
        | exact hs.exec_issue_leavesNothing rfl hx
        | exact he.elim
    | cell c => exact hs.exec_next (by intro _ h; cases h) hx
    | draw => exact hs.exec_next (by intro _ h; cases h) hx
    | emit _ => exact hs.exec_next (by intro _ h; cases h) hx
    | wait _ => exact hs.exec_next (by intro _ h; cases h) hx
    | poll _ => exact hs.exec_next (by intro _ h; cases h) hx
    | yield => exact hs.exec_next (by intro _ h; cases h) hx
    | task op => exact hs.exec_next (by intro _ h; cases h) hx
    | weak q o => exact hs.exec_next (by intro _ h; cases h) hx
    | tls key put => exact hs.exec_next (by intro _ h; cases h) hx
  crash e he w w' hs hx := by
    cases e with
    | issue q => exact absurd hx (exec_issue_ne_crash w w' q)
    | cell c => exact hs.exec_crash (by intro _ h; cases h) hx
    | draw => exact hs.exec_crash (by intro _ h; cases h) hx
    | emit _ => exact hs.exec_crash (by intro _ h; cases h) hx
    | wait _ => exact hs.exec_crash (by intro _ h; cases h) hx
    | poll _ => exact hs.exec_crash (by intro _ h; cases h) hx
    | yield => exact hs.exec_crash (by intro _ h; cases h) hx
    | task op => exact hs.exec_crash (by intro _ h; cases h) hx
    | weak q o => exact hs.exec_crash (by intro _ h; cases h) hx
    | tls key put => exact hs.exec_crash (by intro _ h; cases h) hx

/-- A computation that only reads blob `id` keeps every crash invariant of its start in
every world it passes through. -/
theorem always_of_readOwn {α : Type} {m : M α} {id : Nat} {I : Disk → Prop} {w : World}
    (hm : m.Within (ReadOwn id)) (hs : SafeAt I w) : m.Always (SafeAt I) w :=
  M.Within.always (safeAt_stable_readOwn id I) hm hs

/-! ## The scan and the read of the last page -/

section scan

variable {Phase : Type} {I : Disk → Prop} {w : World}

/-- In every world the generated `recoverable_prefix_len_at_most` passes through, for every
fuel, every crash state satisfies each invariant that held at the start. Premise: `SafeAt I`
at the start, for any `I`. Every argument and every outcome, including a run that does not
end. -/
theorem scan_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Phase) (proven maxSize : U64)
    (bs : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (hs : SafeAt I w) :
    (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize bs o).Always
      (SafeAt I) w :=
  always_of_readOwn (PagedFootOps.within_recoverable_prefix_len_at_most_ro s proven maxSize bs o)
    hs

/-- `scan_always` for the generated `recoverable_prefix_len`. -/
theorem scan_unbounded_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Phase) (proven : U64)
    (bs : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (hs : SafeAt I w) :
    (Writer.recoverable_prefix_len.closure_0 s proven bs o).Always (SafeAt I) w :=
  always_of_readOwn (PagedFootOps.within_recoverable_prefix_len_ro s proven bs o) hs

/-- `scan_always` for the generated `read_last_valid_page`, the scan of `Recovery::open`. -/
theorem read_last_valid_page_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : Blob) (size ps : U64) (hs : SafeAt I w) :
    (Writer_Append.read_last_valid_page.closure_0 b size ps).Always (SafeAt I) w :=
  always_of_readOwn (PagedFootOps.within_read_last_valid_page_world b size ps) hs

/--
`recoverable_prefix_len_at_most` under the writer invariant in an idle world: `scan_spec`
and every visited world.

Premises: `Inv`, idle world, `current_page + 1` fits a `u64`.
- Ok or Err: as `scan_spec`. The invariant holds again, the world is idle, no crash state is
  new, and an Ok result is `scanOf` of the visible bytes.
- Panic: never. Divergence: never.
- Crash: no new crash state. In every visited world every crash state satisfies `okI s g`,
  the crash invariant of the writer.
-/
theorem wpv_scan [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {s : Writer Blob Phase} {g : Ghost} (hinv : Inv s w g) (hi : w.pending = [])
    (hcp : PagedInv.cpOf s + 1 < 2 ^ 64) (proven maxSize : U64)
    (bs : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    wpv (SafeAt (okI s g)) (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize bs o)
      { ok := fun r w' => Inv s w' g ∧ w'.pending = [] ∧ NoNewCrash w w' ∧
          ∀ n, r = .Ok n → n.toNat = PagedScan.scanOf s g.f.visible proven.toNat maxSize.toNat
        panic := False
        crash := fun w' => NoNewCrash w w'
        div := False } w :=
  wpv_of_wp (PagedScan.scan_spec hinv hi hcp proven maxSize bs o)
    (scan_always s proven maxSize bs o (safeAt_of_inv hinv))

end scan

end Commonware.Proofs.PagedAlways
