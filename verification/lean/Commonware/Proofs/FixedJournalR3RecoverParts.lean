import Commonware.Proofs.FixedJournalR3PubRecover
import Commonware.Proofs.FixedJournalR3RepairSteps
import Commonware.Proofs.PagedSealSpec
import Commonware.Proofs.PagedPartitionOpenSpec

/-!
# Steps of the walk of `Writable::recover`

Facts about the steps of the generated `Writable.recover.closure_0` (blobs.rs 212-279) that
are not the writer, the join or the open of the tail.

```text
 step                                   fact                                 name
 blobs::Metrics::new (blobs.rs 30-37)   no effect, the erased fields         metrics_new_eq
 the seal of a writer of the map        no flush work for the partial page   dirtyB_of_flushed
 the tail writer, once nothing is       its invariant again                  Inv.after_others
   pending after the seals and the
   join of the other blobs
```
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged.writer

/--
`blobs::Metrics::new` (blobs.rs 30-37) registers a gauge and two counters with the context.
The extraction erases telemetry, so the generated body returns the erased fields. It has no
effect: it returns at once, it never panics, crashes or diverges. No hypotheses.
-/
theorem metrics_new_eq {E : Type} (ctx : E) :
    commonware_storage.journal.contiguous.blobs.Metrics.new ctx =
      pure ⟨Commonware.Erased.mk, Commonware.Erased.mk, Commonware.Erased.mk⟩ := rfl

/-- A writer whose buffered bytes all reached the blob has no flush work for its partial page.
This is the converse of `PagedInv.flushed_of_clean`. No other hypotheses. -/
theorem dirtyB_of_flushed {Phase : Type} {s : Writer Blob Phase} (h : PagedInv.Flushed s) :
    PagedBuild.dirtyB 0 s.buffer.len s.partial_page_state = false := by
  by_cases h0 : s.buffer.len = 0
  · simp [PagedBuild.dirtyB, h0]
  · have hne : PagedTip.un s.buffer.len ≠ 0 := fun h1 => h0 (PagedTip.un_inj (by rw [h1]; rfl))
    obtain ⟨a, ha, hl⟩ := h hne
    have h0' : (s.buffer.len != 0) = true := bne_iff_ne.mpr h0
    have heq : U16.toUsize a.len = s.buffer.len := PagedTip.un_inj
      ((Commonware.Proofs.Paged.toNat_cast_U16_Usize a.len).trans hl)
    simp [PagedBuild.dirtyB, h0', ha, heq]

/--
The invariant of a writer holds again after steps on other handles that end with nothing in
flight. Premises: the invariant in `w` with the state `Clean` or `Dirty` (so `SyncRel` asks
only that nothing is pending, and for `Clean` a pinned log of the own file, which the
writer's ghost keeps), the cells of the tip's handles and the count cell kept from `w` to
`w'`, the own file the plain handle of the blob in a fresh and well formed `w'`, and nothing
pending in `w'`. Requests of other handles may have been in flight between `w` and `w'`,
where the invariant is not asked.
-/
theorem Inv.after_others {Phase : Type} {s : Writer Blob Phase} {w w' : World}
    {g : PagedInv.Ghost} (h : PagedInv.Inv s w g)
    (hst : s.sync_state = .Clean ∨ s.sync_state = .Dirty)
    (hk : Buf.Keeps (Buf.foot w (PagedInv.handles s)) w w') (hcnt : PagedInv.CountKept s w w')
    (hh : PagedSync.Held s.blob.val.id g.f g.nm w') (hp : w'.pending = []) :
    PagedInv.Inv s w' g := by
  refine h.frame hk hh ?_ hcnt
  have hr := h.rel
  rcases hst with hc | hc
  · rw [hc] at hr ⊢
    cases hr with
    | clean _ hl => exact .clean hp hl
  · rw [hc]
    exact .dirty hp

end Commonware.Proofs.FixedJournal.R3Pub
