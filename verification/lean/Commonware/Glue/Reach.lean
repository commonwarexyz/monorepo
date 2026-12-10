import Commonware.Glue.Fresh
import Commonware.Runtime.StorageCrashLaws

/-!
# Disk invariants of every reachable world

A predicate on disks that every completion keeps holds in every world a run can reach from a
world where it holds: effects change the disk only through `Disk.complete`.

```text
 P d  and  P kept by Disk.complete      ==>      Stable (fun w => P w.disk)
```

`Disk.linksAgree` is such a predicate. The crash laws of removal need it
(`removed_blob_stays_removed`).
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- Every completion keeps `P`. -/
def DiskStable (P : Disk → Prop) : Prop :=
  ∀ (d : Disk) (req : Request) (mark : Nat) (fate : Option Nat) (inflight : List Request)
    (choice : Nat → Nat), P d → P (d.complete req mark fate inflight choice).2.1

section

variable {P : Disk → Prop}

theorem diskStable_completeAt (hP : DiskStable P) {w : World} (h : P w.disk) (i : Nat)
    (fate : Option Nat) : P (w.completeAt i fate).disk := by
  unfold World.completeAt
  split
  · exact h
  · exact hP _ _ _ _ _ _ h

theorem diskStable_background (hP : DiskStable P) (allow : Pending → Bool) (budget : Nat)
    {w : World} (h : P w.disk) : P (w.background allow budget).disk := by
  induction budget generalizing w with
  | zero => exact h
  | succ n ih =>
    unfold World.background
    simp only
    split
    · exact h
    · split
      · exact h
      · exact ih (diskStable_completeAt hP (w := w.draw.2.draw.2) h _ _)

theorem diskStable_completeNow (hP : DiskStable P) {w : World} (h : P w.disk) (t : Nat)
    (fate : Option Nat) : P (w.completeNow t fate).disk := by
  unfold World.completeNow
  split
  · exact diskStable_completeAt hP h _ _
  · exact h

theorem diskStable_drain (hP : DiskStable P) {w : World} (h : P w.disk) (sel : Pending → Bool) :
    P (w.drain sel).disk :=
  World.foldl_preserves (fun v : World => P v.disk) _
    (fun _ q hv => diskStable_completeNow hP hv q.ticket none) _ w h

theorem diskStable_completeTicket (hP : DiskStable P) {w : World} (h : P w.disk) (t : Nat)
    (fate : Option Nat) : P (w.completeTicket t fate).disk := by
  unfold World.completeTicket
  split
  · exact h
  · exact diskStable_completeNow hP
      (diskStable_drain hP (diskStable_background hP _ _ h) _) _ _

/-- A disk predicate that every completion keeps is kept by every effect. -/
theorem stable_of_diskStable (hP : DiskStable P) : Stable fun w => P w.disk := by
  intro e w h
  cases e with
  | draw => exact h
  | emit ev => exact h
  | issue r =>
    simp only [World.exec]
    split
    · exact diskStable_completeAt (w := w.issuedAt r) hP (diskStable_background hP _ _ h) _ _
    · exact diskStable_background hP _ _ h
  | wait t =>
    have hb : P ((w.background (fun p => p.ticket != t) w.pending.length).draw.2).disk :=
      diskStable_background hP _ _ h
    simp only [World.exec]
    split
    · exact hb
    · split
      · exact diskStable_completeTicket hP hb _ _
      · trivial
  | poll t => exact diskStable_background hP _ _ h
  | cell c =>
    rw [World.exec_cell]
    cases c.step w.cells with
    | none => trivial
    | some x => exact h
  | yield => simp only [World.exec]; split <;> exact h
  | task op =>
    cases op with
    | sleep =>
      simp only [World.exec]
      split
      · exact h
      · split
        · trivial
        · exact h
    | panicking => simp only [World.exec]; exact h
  | weak p op =>
    obtain ⟨_, _, hw⟩ := w.weakStep_eq p op
    simp only [World.exec, hw]
    exact h
  | tls key put => cases put <;> exact h

end

/-- Every completion keeps the shape of unsettled directory entries. -/
theorem diskStable_linksAgree : DiskStable Disk.linksAgree :=
  fun _ req mark fate inflight choice h => Disk.linksAgree_complete h req mark fate inflight choice

/-- `Disk.linksAgree` holds in every world a run reaches from a world where it holds. -/
theorem stable_linksAgree : Stable fun w => w.disk.linksAgree :=
  stable_of_diskStable diskStable_linksAgree

/-- The first world of a run on a crash state has `Disk.linksAgree`. -/
theorem linksAgree_reboot_of_crashStates {d d' : Disk} {inflight : List (Request × Nat)}
    (h : d.crashStates inflight d') (tape : Nat → Nat) : (reboot d' tape).disk.linksAgree :=
  Disk.linksAgree_reboot (Disk.linksAgree_crashStates h)

end Commonware.Glue
