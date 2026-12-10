import Commonware.Proofs.FixedJournalR3RebootClose
import Commonware.Proofs.FixedJournalLawsReal

/-!
# From `Reboot` to the premises of the next recovery

```text
 premise of recovery           from Reboot d at storeContract n      theorem
 Openable (rebootCells ..)     store part: bytes, room, well formed  reboot_openable
 Start (rebootCells ..)        journal part, a reboot keeps views    start_of_reboot
 a recorded clear bounds wm    ClearWm                               clear_wm_of_reboot
 Fits of the next commits      keys 1, 2, 3, for a live handle       fits_finish_live,
                                                                     fits_persist_live
```

`Fits` of the extracted store needs a valid handle (`small_of_staged`), so the two `Fits`
theorems speak about a live one.
-/

namespace Commonware.Proofs.FixedJournal.R3Reboot

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal.LawsW Commonware.Proofs.Journal
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {n : Nat} {home : Config Unit} {w₀ : World} {d : Disk}

theorem durable_store
    (n : Nat) (home : Config Unit) (d : Disk) :
    (storeContract n).durable home d = durableOf home.partition d := rfl

/-- The memory a caller holds when it calls `Inner::init` in a new run: the cells, the weak
memory and the views of what it built before. The page cache keeps its id counter, an atomic, in
the weak memory (`PagedInv.OpenEnv.counter`). -/
structure CallerMem where
  cells : List CellSlot
  weak : Commonware.Weak.Mem Commonware.Val
  views : Commonware.Weak.Views

/-- The world of a new run on disk `d` with oracle `tape` once the caller built the memory
`cs`. `reboot` has none: a caller builds the page cache, with its id counter, before
`Inner::init`. -/
def rebootCells (d : Disk) (tape : Nat → Nat) (cs : CallerMem) : World :=
  { reboot d tape with cells := cs.cells, weak := cs.weak, views := cs.views }

theorem fresh_rebootCells (d : Disk) (tape : Nat → Nat) (cs : CallerMem) :
    (rebootCells d tape cs).Fresh :=
  ⟨by simp [rebootCells, reboot], by simp [rebootCells, reboot]⟩

/-- The store admits an open with room for `n` commits on the reboot of a crash state that
meets the store part, with any cells. -/
theorem reboot_openable
    (hd : crashStates w₀ d) (hs : StoreD n home.partition d)
    (tape : Nat → Nat) (cs : CallerMem) :
    (storeContract n).Openable home (rebootCells d tape cs) := by
  rw [storeContract_openable_iff]
  have hv : ∀ d2, crashStates (rebootCells d tape cs) d2 → ∀ i,
      copyBytes d2 home.partition i = copyBytes d home.partition i :=
    fun d2 hd2 i => (sameView_reboot (tape := tape) hd hd2).copyBytes home.partition i
  refine ⟨?_, fun d2 hd2 i hi => ?_⟩
  · show Openable home.partition (rebootCells d tape cs)
    refine ⟨rfl, fresh_rebootCells d tape cs, hs.wf.reboot, fun d2 hd2 i hi => ?_,
      fun d2 hd2 i hi => ?_⟩
    · rw [hv d2 hd2]
      exact hs.fits i hi
    · rw [hv d2 hd2]
      have := hs.room i hi
      omega
  · rw [hv d2 hd2]
    exact hs.room i hi

/-- What recovery starts from, for a backing predicate `Bk`: the shape of `Start`. -/
def StartW (C : Contract (realOps Storage U64 V64 Unit)) (home : Config Unit)
    (Bk : Disk → U64 → Prop) (w : World) : Prop :=
  ((∃ b : U64, CrashSafe (fun d => WmLe (C.durable home d) b) w ∧
    CrashSafe (fun d => Bk d b) w) ∧ CrashSafe (Opens home.partition) w) ∨
  (∃ t : U64, CrashSafe (fun d => clearOf (C.durable home d) = some t ∧
    WmLe (C.durable home d) t) w) ∧ CrashSafe (Opens home.partition) w

/-- The reboot of a crash state that meets the predicate, with any cells, is a world recovery
starts from. -/
theorem start_of_reboot
    {Bk : Disk → U64 → Prop} (hB : ViewStable Bk) (hd : crashStates w₀ d)
    (hr : RebootWith Bk n home.partition d) (tape : Nat → Nat) (cs : CallerMem) :
    StartW (storeContract n) home Bk (rebootCells d tape cs) := by
  obtain ⟨hs, hc, hj⟩ := hr
  have hop : CrashSafe (Opens home.partition) (rebootCells d tape cs) := fun d2 hd2 => by
    exact hs.opens.of_bytes ((sameView_reboot (tape := tape) hd hd2).copyBytes _)
  rcases hj with ⟨p, hwm, hb⟩ | ⟨t, ht⟩
  · refine Or.inl ⟨⟨p, fun d2 hd2 => ?_,
      fun d2 hd2 => hB d d2 p (sameView_reboot (tape := tape) hd hd2) hb⟩, hop⟩
    show WmLe ((storeContract n).durable home d2) p
    rw [durable_store, (sameView_reboot (tape := tape) hd hd2).durable]
    exact hwm
  · refine Or.inr ⟨⟨t, fun d2 hd2 => ?_⟩, hop⟩
    show clearOf ((storeContract n).durable home d2) = some t ∧
      WmLe ((storeContract n).durable home d2) t
    rw [durable_store, (sameView_reboot (tape := tape) hd hd2).durable]
    exact ⟨ht, hc t ht⟩

/-- A recorded clear target bounds the watermark of the disk. -/
theorem clear_wm_of_reboot
    {Bk : Disk → U64 → Prop} (hr : RebootWith Bk n home.partition d) :
    ∀ t, clearOf ((storeContract n).durable home d) = some t →
      WmLe ((storeContract n).durable home d) t :=
  hr.2.1

/-- `Fits` for the commit of `finish_clear` on a live handle that stages the entries of a
disk that meets the store part. -/
theorem fits_finish_live
    (hs : StoreD n home.partition d) {cp : Checkpoint Storage}
    {w : World} (hl : (storeContract n).Live cp.metadata w)
    (hst : ((storeContract n).abs cp.metadata).staged = (storeContract n).durable home d)
    (ipb t : U64) : (storeContract n).Fits (finishS (storeContract n) cp ipb t).metadata := by
  have hk : CpKeys (realContract.abs cp.metadata).staged := by
    show CpKeys ((storeContract n).abs cp.metadata).staged
    rw [hst]
    exact hs.keys
  exact FixedJournal.Real.fits_finish hl.1 hk ipb t

/-- `Fits` for the commit of `persist` on a live handle that stages the entries of the disk,
or those entries after a finished clear. -/
theorem fits_persist_live
    (hs : StoreD n home.partition d) {cp : Checkpoint Storage}
    {w : World} (hl : (storeContract n).Live cp.metadata w)
    (hst : ((storeContract n).abs cp.metadata).staged = (storeContract n).durable home d ∨
      ∃ ipb t, ((storeContract n).abs cp.metadata).staged =
        clearFinished ((storeContract n).durable home d) ipb t)
    (ipb b wm : U64) :
    (storeContract n).Fits (persistS (storeContract n) cp ipb b wm).metadata := by
  have hk : CpKeys (realContract.abs cp.metadata).staged := by
    show CpKeys ((storeContract n).abs cp.metadata).staged
    rcases hst with h | ⟨i, t, h⟩
    · rw [h]
      exact hs.keys
    · rw [h]
      exact hs.keys.clearFinished i t
  exact FixedJournal.Real.fits_persist hl.1 hk ipb b wm



