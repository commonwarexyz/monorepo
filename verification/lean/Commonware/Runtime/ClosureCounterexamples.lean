import Commonware.Runtime.ClosureLaws

/-!
# Where the closure law is false

`Disk.complete_crashStates_subset` assumes `Disk.StaysWithin`. This file shows that the
hypothesis of `StaysWithin` cannot be dropped: a counterexample for the Ok open. The theorem
names a disk that a run reaches, a completion and a crash state after it that is no crash
state before it.

```text
 completion                              crash state that only exists afterwards
 open Ok, write on the new handle        the blob holds the written byte: before the open
 index already in flight                 returns the handle is invalid and the write is void
```
-/

namespace Commonware.Runtime

/-! ## Disks without bytes and without handles -/

/-- No object has bytes, a pending mutation or a lease. -/
def Disk.blank (d : Disk) : Prop :=
  ∀ (i : Nat) (f : File), d.files[i]? = some f →
    f.durable = #[] ∧ f.log = [] ∧ f.lease = .absent

theorem Disk.blank_empty : Disk.empty.blank := by
  intro i f hf
  simp [Disk.empty] at hf

/-- A request interrupted on a blank disk leaves it blank: no handle is valid. -/
theorem Disk.blank_interrupt {d : Disk} (h : d.blank) (req : Request) (c : Nat → Nat) :
    (d.interrupt req c).blank := by
  have hnone : ∀ id, d.handle? id = none := by
    intro id
    unfold Disk.handle?
    split
    · rename_i f hf
      simp [(h id f hf).2.2]
    · rfl
  have hset : ∀ (id : Nat) (f g : File), d.files[id]? = some f → g.durable = f.durable →
      g.log = f.log → g.lease = f.lease → (d.setFile id g).blank := by
    intro id f g hf h1 h2 h3 i x hx
    simp only [Disk.setFile, List.getElem?_set] at hx
    split at hx
    · split at hx
      · cases hx
        rw [h1, h2, h3]
        exact h id f hf
      · cases hx
    · exact h i x hx
  have hadd : ∀ (e : Disk) (g : File), e.files = d.files → g.durable = #[] → g.log = [] →
      g.lease = .absent → (e.addFile g).blank := by
    intro e g he h1 h2 h3 i x hx
    simp only [Disk.addFile, he, List.getElem?_append] at hx
    split at hx
    · exact h i x hx
    · rw [List.getElem?_singleton] at hx
      split at hx
      · cases hx
        exact ⟨h1, h2, h3⟩
      · cases hx
  cases req with
  | write id off bytes sync => rw [Disk.interrupt_logs rfl, hnone]; exact h
  | resize id len => rw [Disk.interrupt_logs rfl, hnone]; exact h
  | «open» p n vlo vhi =>
    simp only [Disk.interrupt, Disk.failOpen]
    split
    · exact h
    · split
      · split
        · exact h
        · exact fun i f hf => h i f (Disk.storage_addPart_files d p ▸ hf)
        · exact hadd _ _ (Disk.storage_addPart_files d p) rfl rfl rfl
        · exact hadd _ _ (Disk.storage_addPart_files d p) rfl rfl rfl
      · rename_i id f hfind
        split
        · split
          · exact h
          · exact hset id f _ (Disk.find_some hfind).1 rfl rfl rfl
        · exact h
  | remove p name =>
    simp only [Disk.interrupt]
    split
    · intro i x hx
      simp only [Disk.ghostFiles, List.getElem?_mapIdx, Option.map_eq_some_iff] at hx
      obtain ⟨f, hf, rfl⟩ := hx
      simpa using h i f hf
    · exact h
  | read _ _ _ => exact h
  | sync _ => exact h
  | close _ => exact h
  | scan _ => exact h

theorem Disk.blank_interruptAll {d : Disk} (h : d.blank) (order : List Request)
    (choices : Nat → Nat → Nat) : (Disk.interruptAll order choices d).blank := by
  induction order generalizing d choices with
  | nil => exact h
  | cons r rest ih => exact ih (Disk.blank_interrupt h r (choices 0)) _

/-- An object without bytes and without pending mutations has no bytes after a crash. -/
theorem Disk.crashFile_durable_blank (d : Disk) (cuts : Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (i : Nat) {f : File} (hd : f.durable = #[]) (hl : f.log = []) :
    (d.crashFile cuts pick bare i f).durable = #[] := by
  unfold Disk.crashFile
  split
  · rfl
  · simp [hd, hl]

/-- Every crash state of a blank disk, whatever is in flight, holds no byte at all. -/
theorem Disk.blank_crashStates {d d' : Disk} (h : d.blank) {inflight : List (Request × Nat)}
    (hc : d.crashStates inflight d') (i : Nat) (g : File) (hg : d'.files[i]? = some g) :
    g.durable = #[] := by
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := hc
  rw [Disk.crash_getElem?_crashFile, Option.map_eq_some_iff] at hg
  obtain ⟨f, hf, rfl⟩ := hg
  obtain ⟨hd, hl, -⟩ := Disk.blank_interruptAll h order choices i f hf
  exact Disk.crashFile_durable_blank _ _ _ _ _ hd hl

/-! ## The witness disk -/

/-- The disk after the first open of a run returned Ok: one empty blob with a handle. -/
def Disk.oneBlob : Disk :=
  ⟨[File.fresh ⟨"p", #[0]⟩ (some 0) .settled false .held], ["p"]⟩

/-- The name of the witness blob is within the limits of `Storage`. -/
theorem namesFit_p0 : namesFit "p" (some #[0]) = true := by decide

theorem Disk.oneBlob_eq :
    (Disk.empty.complete (.open "p" #[0] 0 0) 0 none [] fun _ => 0).2.1 = Disk.oneBlob := by
  simp [Disk.complete, Disk.completeOpen, validPartition, namesFit_p0, Disk.find, Disk.lookup,
    Disk.empty,
    Disk.claim, Disk.mapFiles, Disk.addPart, Disk.addFile, Disk.oneBlob]

/-! ## An open that returns while a write on its handle index is in flight

```text
 after    open returned Ok with handle 0, write(0, [1]) in flight
          crash: the write landed                        blob p/"" = [1]
 before   open and write(0, [1]) both in flight: no object has a lease, in either order,
          so the write is void                           blob p/"" = [] or no blob
```
-/

/--
The closure law is false for an Ok open when a write on the handle index it returns is
already in flight. Rust code cannot issue such a write: it gets the handle from the open.
-/
theorem Disk.closure_fails_open_before_write :
    ∃ d', (Disk.empty.complete (.open "p" #[0] 0 0) 0 none [] fun _ => 0).2.1.crashStates
        [(.write 0 0 #[1] false, 0)] d' ∧
      ¬Disk.empty.crashStates [(.open "p" #[0] 0 0, 0), (.write 0 0 #[1] false, 0)] d' := by
  rw [Disk.oneBlob_eq]
  refine ⟨(Disk.oneBlob.logMuts 0 [.write 0 #[1] false]).crash (fun _ _ => Cut.all) (fun _ => 0)
    (fun _ => false) [], ?_, fun hc => ?_⟩
  · refine (Disk.crashStates_singleton _ _ _ _).mpr
      ⟨fun _ => 0, fun _ _ => Cut.all, fun _ => 0, fun _ => false, [], ?_⟩
    simp [Disk.interrupt, Disk.handle?, Disk.oneBlob, File.fresh, fileMax, dataOffset]
  · have hfile : ((Disk.oneBlob.logMuts 0 [.write 0 #[1] false]).crash (fun _ _ => Cut.all)
        (fun _ => 0) (fun _ => false) []).files[0]? = some
          { name := some ⟨"p", #[0]⟩, version := some 0, durable := applyWrite #[] 0 #[1],
            log := [], base := 0, link := .settled, tentative := false, lease := .absent } := by
      rw [Disk.crash_getElem?_crashFile]
      simp [Disk.logMuts, Disk.oneBlob, Disk.setFile, File.fresh, Disk.crashFile, Disk.crashName,
        crashLog_cons, Mutation.crash, Cut.all, applyWrite]
    have hd := congrArg Array.size (Disk.blank_crashStates Disk.blank_empty hc 0 _ hfile)
    simp [writeEnd] at hd

/-- The hypothesis of `StaysWithin` fails in that case, as it must. -/
theorem Disk.not_staysWithin_open_before_write :
    ¬Disk.empty.StaysWithin (.open "p" #[0] 0 0) none (fun _ => 0) [.write 0 0 #[1] false] := by
  intro hw
  obtain ⟨d', h1, h2⟩ := Disk.closure_fails_open_before_write
  exact h2 (Disk.complete_crashStates_subset Disk.WellFormed.empty _ _ _ _ _ _ hw h1)

end Commonware.Runtime
