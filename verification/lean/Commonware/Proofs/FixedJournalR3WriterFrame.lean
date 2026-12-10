import Commonware.Proofs.FixedJournalLawsRealOpsSum
import Commonware.Proofs.PagedWriterSyncRules

/-!
# The frame of a step on one blob, at the model storage

A paged writer issues requests on the handle of its own blob only. This file states what
such a computation keeps of every other object of the disk, and of a checkpoint store in
another partition.

```text
 OnBlob id            the footprint: every issued request is a blob request on handle id
 Beside id d0 w       every object of d0 other than the one behind id is the same object in
                      w, and every pending request of w is a blob request on handle id
 beside_stable        every effect of the footprint keeps Beside          (World.Stable)
 Beside.crashSafe     a plain file of d0 other than id shows one of its own crash contents
                      in every crash state of w
 Kept, KeptCrash      what a step on the objects in X keeps: at a return and at a crash
```

The partition frame of `Runtime/WorldFrameLaws.lean` separates partitions. The blobs of one
journal share a partition, so the frame here is by object.
-/

namespace Commonware.Proofs.FixedJournal.R3W

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Paged (Plain)
open Commonware.Proofs.PagedSync (FileIn Cuts)

/-- The footprint of a computation that stays on the blob behind handle `id`: every request
it issues is a read, write, resize, sync or close of that handle. -/
def OnBlob (id : Nat) : Eff → Prop
  | .issue r => r.blob? = some id
  | _ => True

/-- Every object of `d0` other than the one behind `id` is the same object in `w`, and
every pending request of `w` is a blob request on handle `id`. -/
structure Beside (id : Nat) (d0 : Disk) (w : World) : Prop where
  kept : ∀ j f, j ≠ id → d0.files[j]? = some f → w.disk.files[j]? = some f
  pending : ∀ p ∈ w.pending, p.req.blob? = some id

variable {id : Nat} {d0 : Disk} {w w' : World}

/-- A world with nothing pending is beside its own disk. -/
theorem Beside.init (hi : w.pending = []) : Beside id w.disk w :=
  ⟨fun _ _ _ h => h, by simp [hi]⟩

theorem Beside.congr (hd : w'.disk = w.disk) (hp : w'.pending = w.pending)
    (h : Beside id d0 w) : Beside id d0 w' :=
  ⟨hd ▸ h.kept, hp ▸ h.pending⟩

/-- Completing a pending request, with any fate, keeps `Beside`. -/
theorem Beside.completeAt (h : Beside id d0 w) (i : Nat) (fate : Option Nat) :
    Beside id d0 (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    refine ⟨fun j f hj hf => ?_, fun q hq => ?_⟩
    · rw [hd, Disk.complete_other_handle _ _ _ _ _ (h.pending p (List.mem_of_getElem? hp)) hj]
      exact h.kept j f hj hf
    · rw [hpend] at hq
      exact h.pending q (List.mem_of_mem_eraseIdx hq)

/-- Every effect of the footprint keeps `Beside`: when it returns and when the process
dies at it. -/
theorem beside_stable (id : Nat) (d0 : Disk) : World.Stable (OnBlob id) (Beside id d0) where
  next := by
    intro e he w r w' hw hx
    have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
        Beside id d0 v → Beside id d0 v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), Beside id d0 v →
        Beside id d0 (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
    cases e with
    | issue q =>
      refine exec_issue_preserves (P := Beside id d0) hx ?_ hstep
      have hb := background_preserves (Beside id d0) hcongr hstep (fun _ => true)
        w.pending.length w hw
      refine ⟨hb.kept, fun p hpm => ?_⟩
      rcases List.mem_append.mp hpm with hpm | hpm
      · exact hb.pending p hpm
      · rw [List.mem_singleton.mp hpm]
        exact he
    | draw => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | emit ev => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | wait t => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | poll t => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | cell c => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | yield => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | task op => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | weak q o => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | tls key put => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
  crash := by
    intro e _ w w' hw hx
    have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
        Beside id d0 v → Beside id d0 v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), Beside id d0 v →
        Beside id d0 (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
    cases e with
    | issue q => exact absurd hx (exec_issue_ne_crash w w' q)
    | draw => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | emit ev => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | wait t => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | poll t => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | cell c => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | yield => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | task op => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | weak q o => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | tls key put => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw

/-- Interrupting blob requests on handle `id` leaves every other object as it is. -/
theorem interruptAll_other (order : List Request) (choices : Nat → Nat → Nat) (d : Disk)
    (h : ∀ r ∈ order, r.blob? = some id) {j : Nat} (hj : j ≠ id) :
    (Disk.interruptAll order choices d).files[j]? = d.files[j]? := by
  induction order generalizing d choices with
  | nil => rfl
  | cons r rest ih =>
    simp only [Disk.interruptAll]
    rw [ih _ _ fun q hq => h q (List.mem_cons_of_mem _ hq)]
    exact Disk.interrupt_untouched d r _ fun ht =>
      hj (Request.touches_blob (h r List.mem_cons_self) ht)

/-- In a world beside `d0`, a plain file of `d0` other than `id` shows one of its own crash
contents, under its name, in every crash state. -/
theorem Beside.crashSafe (h : Beside id d0 w) {j : Nat} {f : File} {nm : BlobName}
    (hj : j ≠ id) (hf : d0.files[j]? = some f) (hn : f.name = some nm)
    (hl : f.link = .settled) (ht : f.tentative = false) :
    CrashSafe (FileIn j nm (Cuts f)) w := by
  intro d hd
  obtain ⟨order, choices, cuts, pick, bare, parts, hperm, rfl⟩ := hd
  have hall : ∀ r ∈ order, r.blob? = some id := by
    intro r hr
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp (hperm.mem_iff.mp hr)
    obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hx
    exact h.pending p hp
  have hfile : (Disk.interruptAll order choices w.disk).files[j]? = some f := by
    rw [interruptAll_other order choices _ hall hj]
    exact h.kept j f hj hf
  obtain ⟨c, hc, h2⟩ := Disk.crashed_settled_file ⟨cuts, pick, bare, parts, rfl⟩ hfile hn hl ht
  exact ⟨_, h2, rfl, hc⟩

/-- The frame rule by object. A computation that stays on the blob behind `id`, started
with nothing pending, keeps `Beside` wherever it stops, on top of any other fact. -/
theorem wp_beside {α : Type} {m : M α} (hm : m.Within (OnBlob id)) (hi : w.pending = [])
    {Q : Post α} (h : wp m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ Beside id w.disk w', panic := Q.panic,
           crash := fun w' => Q.crash w' ∧ Beside id w.disk w', div := Q.div } w :=
  wp_and_within (beside_stable id w.disk) hm (Beside.init hi) h

/-- A request on a handle outside a fence is outside the fence. -/
theorem OnBlob.outside {P : String} {X : Nat → Prop} (hX : ¬ X id) :
    ∀ e, OnBlob id e → Outside P X e := by
  intro e he
  cases e with
  | issue r =>
    cases r <;> simp_all [OnBlob, Outside, Request.Outside, Request.blob?]
  | _ => trivial

end Commonware.Proofs.FixedJournal.R3W

