import Commonware.Runtime.NamesLaws
import Commonware.Runtime.PermuteLaws

/-!
# Every blob ends at or below the largest file length

```text
 physical file   [ header ][ blob bytes ................................. ]
                 0         dataOffset                                       end <= fileMax
 SizeOk          the durable bytes end at or below fileMax, and so does every logged
                 mutation: a write at its last byte, a resize at its length
```

`Disk.SizeOk` holds on the empty disk and every step of the model keeps it: completion,
interrupted request, crash and reboot (`Disk.Reachable.sizeOk`). Each branch that logs a
mutation checks it against `fileMax` first. Contract of `Blob::write_at`: "Returns
[`Error::OffsetOverflow`] if the write is not empty and its end is not an offset a blob can
have." A resize, a failed write and a failed resize meet the same limit
(`Disk.completeWrite`, `Disk.completeResize`, `Disk.interrupt`).

Replaying or cutting a log never moves the end past the largest end in it
(`size_applyLog_le`, `size_crashLog_le`). So the visible bytes, every view of a read and
every crash state of a reachable disk fit in a file too.
-/

namespace Commonware.Runtime

/-- The end of the range a mutation covers: a write ends after its last byte, a resize at its
length. -/
def Mutation.endOf : Mutation → Nat
  | .write off bytes _ => off + bytes.size
  | .resize len => len

/-- The durable bytes and every logged mutation of the blob end at or below `fileMax` once the
header is counted. -/
def File.SizeOk (f : File) : Prop :=
  f.durable.size + dataOffset ≤ fileMax ∧ ∀ m ∈ f.log, m.endOf + dataOffset ≤ fileMax

/-- Every blob object of the disk fits in a file, with its logged mutations. -/
def Disk.SizeOk (d : Disk) : Prop := ∀ f ∈ d.files, f.SizeOk

/-! ## Byte arrays -/

/-- One mutation never moves the end past the larger of the old end and its own end. -/
theorem Mutation.size_apply_le (c : Bytes) (m : Mutation) :
    (m.apply c).size ≤ max c.size m.endOf := by
  cases m with
  | write off bytes synced =>
    simp only [Mutation.apply, size_applyWrite, Mutation.endOf]
    unfold writeEnd
    split <;> omega
  | resize len => simp only [Mutation.apply, size_applyResize, Mutation.endOf]; omega

/-- A cut mutation never moves the end past the larger of the old end and its own end. -/
theorem Mutation.size_crash_le (cut : Cut) (c : Bytes) (m : Mutation) :
    (m.crash cut c).size ≤ max c.size m.endOf := by
  cases m with
  | write off bytes synced =>
    cases synced
    · exact writeMasked_size_le ..
    · simp only [Mutation.crash, size_applyWrite, Mutation.endOf]
      unfold writeEnd
      split <;> omega
  | resize len =>
    simp only [Mutation.crash, size_applyResize, Mutation.endOf]
    have := resizeReach_bounds c.size len cut.tail
    split <;> omega

/-- Bytes within a bound stay within it under a log of mutations within it. -/
theorem size_applyLog_le {B : Nat} (c : Bytes) (log : List Mutation) (hc : c.size ≤ B)
    (hl : ∀ m ∈ log, m.endOf ≤ B) : (applyLog c log).size ≤ B := by
  induction log generalizing c with
  | nil => exact hc
  | cons m rest ih =>
    have h1 := Mutation.size_apply_le c m
    have h2 := hl m (List.mem_cons_self ..)
    exact ih (m.apply c) (by omega) (fun m' hm' => hl m' (List.mem_cons_of_mem _ hm'))

/-- Every crash state of bytes within a bound, under a log within it, is within it. -/
theorem size_crashLog_le {B : Nat} (cuts : Nat → Cut) (c : Bytes) (log : List Mutation)
    (hc : c.size ≤ B) (hl : ∀ m ∈ log, m.endOf ≤ B) : (crashLog cuts c log).size ≤ B := by
  induction log generalizing cuts c with
  | nil => exact hc
  | cons m rest ih =>
    rw [crashLog_cons]
    have h1 := Mutation.size_crash_le (cuts 0) c m
    have h2 := hl m (List.mem_cons_self ..)
    exact ih _ _ (by omega) (fun m' hm' => hl m' (List.mem_cons_of_mem _ hm'))

/-- The bytes a failed write lands end within the write. -/
theorem tornWrites_endOf (offset : Nat) (bytes : Bytes) (mask n : Nat) :
    ∀ m ∈ tornWrites offset bytes mask n, m.endOf ≤ offset + n := by
  induction n with
  | zero => intro m hm; cases hm
  | succ n ih =>
    intro m hm
    rcases List.mem_append.mp hm with hm | hm
    · have := ih m hm; omega
    · split at hm
      · simp only [List.mem_singleton] at hm
        subst hm
        (simp [Mutation.endOf]) <;> omega
      · cases hm

/-- Everything a failed write may log ends within the write. -/
theorem failedWrite_endOf (visible : Bytes) (offset : Nat) (bytes : Bytes) (mask tail : Nat) :
    ∀ m ∈ failedWrite visible offset bytes mask tail, m.endOf ≤ offset + bytes.size := by
  intro m hm
  unfold failedWrite at hm
  rcases List.mem_append.mp hm with hm | hm
  · exact tornWrites_endOf offset bytes mask _ m hm
  · split at hm
    · simp only [List.mem_singleton] at hm
      subst hm
      simp only [Mutation.endOf]
      unfold writeEnd
      split <;> omega
    · cases hm

/-! ## One blob -/

theorem dataOffset_le_fileMax : dataOffset ≤ fileMax := by
  unfold dataOffset fileMax; omega

/-- What a read with nothing in flight observes fits in a file. -/
theorem File.SizeOk.visible {f : File} (h : f.SizeOk) :
    f.visible.size + dataOffset ≤ fileMax := by
  have := size_applyLog_le (B := fileMax - dataOffset) f.durable f.log (by have := h.1; omega)
    (fun m hm => by have := h.2 m hm; omega)
  unfold File.visible
  have := dataOffset_le_fileMax
  omega

/-- A blob with no bytes and no log fits. -/
theorem File.SizeOk.of_empty {f : File} (hd : f.durable = #[]) (hl : f.log = []) : f.SizeOk :=
  ⟨by rw [hd]; exact dataOffset_le_fileMax, by rw [hl]; intro m hm; cases hm⟩

/-- A change that keeps the bytes and the log keeps the bound. -/
theorem File.SizeOk.of_eq {f g : File} (h : f.SizeOk) (hd : g.durable = f.durable)
    (hl : g.log = f.log) : g.SizeOk := by
  rw [File.SizeOk, hd, hl]; exact h

/-- A sync that makes a prefix of the log durable keeps the bound. -/
theorem File.SizeOk.settle {f : File} (h : f.SizeOk) (k : Nat) : (f.settle k).SizeOk := by
  refine ⟨?_, fun m hm => h.2 m (List.mem_of_mem_drop hm)⟩
  have := size_applyLog_le (B := fileMax - dataOffset) f.durable (f.log.take k)
    (by have := h.1; omega) (fun m hm => by have := h.2 m (List.mem_of_mem_take hm); omega)
  have := dataOffset_le_fileMax
  simp only [File.settle]
  omega

/-- A crash cut of the log, made durable, fits. -/
theorem File.SizeOk.crashLog {f : File} (h : f.SizeOk) (cuts : Nat → Cut) :
    (Commonware.Runtime.crashLog cuts f.durable f.log).size + dataOffset ≤ fileMax := by
  have := size_crashLog_le (B := fileMax - dataOffset) cuts f.durable f.log
    (by have := h.1; omega) (fun m hm => by have := h.2 m hm; omega)
  have := dataOffset_le_fileMax
  omega

/-- A later open of the same run keeps the bound. -/
theorem File.SizeOk.reopen {f : File} (h : f.SizeOk) (cuts : Nat → Cut) :
    (f.reopen cuts).SizeOk :=
  ⟨h.crashLog cuts, by intro m hm; cases hm⟩

/-- Settling a directory entry keeps the bound. -/
theorem File.SizeOk.resolve {f : File} (h : f.SizeOk) (keep bare : Bool) :
    (f.resolve keep bare).SizeOk := by
  unfold File.resolve
  cases (f.tentative && bare)
  · simp only [Bool.false_eq_true, ↓reduceIte]
    split <;> (try split) <;> exact h.of_eq rfl rfl
  · simp only [↓reduceIte]
    split <;> (try split) <;> exact File.SizeOk.of_empty rfl rfl

/-- A crash of one blob keeps the bound. -/
theorem File.SizeOk.crash {f : File} (h : f.SizeOk) (cuts : Nat → Cut) :
    (f.crash cuts).SizeOk := by
  unfold File.crash
  split
  · exact ⟨h.crashLog cuts, by intro m hm; cases hm⟩
  · exact File.SizeOk.of_empty rfl rfl

theorem File.SizeOk.ghost {f : File} (h : f.SizeOk) (t : BlobName → Bool) :
    (f.ghost t).SizeOk := by
  unfold File.ghost
  split
  · split
    · exact h.of_eq rfl rfl
    · exact h
  · exact h

theorem File.SizeOk.remove {f : File} (h : f.SizeOk) (t : BlobName → Bool) :
    (f.remove t).SizeOk := by
  unfold File.remove
  split
  · split
    · exact h.of_eq rfl rfl
    · exact h
  · split
    · exact h.of_eq rfl rfl
    · exact h
  · exact h

/--
What a read observes fits in a file: the visible bytes, or those with the in-flight mutations
of the blob ordered and cut (`readView`).
-/
theorem File.SizeOk.readView {f : File} (h : f.SizeOk) (id : Nat) (inflight : List Request)
    (choice : Nat → Nat) :
    (Commonware.Runtime.readView f id inflight choice).1.size + dataOffset ≤ fileMax := by
  unfold Commonware.Runtime.readView
  dsimp only
  split
  · exact h.visible
  · dsimp only
    have hv := h.visible
    have hm : ∀ m ∈ permute (choice 0) (inflight.filterMap (Request.mutationOn id)),
        m.endOf ≤ fileMax - dataOffset := by
      intro m hm
      rw [(permute_perm _ _).mem_iff, List.mem_filterMap] at hm
      obtain ⟨r, -, hr⟩ := hm
      unfold Request.mutationOn at hr
      split at hr
      · split at hr
        · cases hr; simp only [Mutation.endOf]; omega
        · cases hr
      · split at hr
        · cases hr; simp only [Mutation.endOf]; omega
        · cases hr
      · cases hr
    have := size_crashLog_le (choiceCuts choice 1) f.visible _ (by omega) hm
    have := dataOffset_le_fileMax
    omega

/-! ## Disk updates -/

section
variable {d : Disk}

theorem Disk.SizeOk.of_getElem? (h : d.SizeOk) {i : Nat} {f : File}
    (hf : d.files[i]? = some f) : f.SizeOk :=
  h f (List.mem_of_getElem? hf)

theorem Disk.SizeOk.handle (h : d.SizeOk) {id : Nat} {f : File} (hf : d.handle? id = some f) :
    f.SizeOk := by
  unfold Disk.handle? at hf
  split at hf
  · split at hf
    · cases hf
    · cases hf; exact h.of_getElem? (by assumption)
  · cases hf

theorem Disk.SizeOk.setFile (h : d.SizeOk) (id : Nat) {f : File} (hf : f.SizeOk) :
    (d.setFile id f).SizeOk := by
  intro g hg
  rcases List.mem_or_eq_of_mem_set hg with hg | rfl
  · exact h g hg
  · exact hf

theorem Disk.SizeOk.logMuts (h : d.SizeOk) (id : Nat) {ms : List Mutation}
    (hm : ∀ m ∈ ms, m.endOf + dataOffset ≤ fileMax) : (d.logMuts id ms).SizeOk := by
  unfold Disk.logMuts
  split
  · rename_i f hf
    refine h.setFile id ⟨(h.of_getElem? hf).1, fun m hm' => ?_⟩
    rcases List.mem_append.mp hm' with hm' | hm'
    · exact (h.of_getElem? hf).2 m hm'
    · exact hm m hm'
  · exact h

theorem Disk.SizeOk.logOne (h : d.SizeOk) (id : Nat) {m : Mutation}
    (hm : m.endOf + dataOffset ≤ fileMax) : (d.logMuts id [m]).SizeOk :=
  h.logMuts id fun m' hm' => by
    simp only [List.mem_singleton] at hm'
    subst hm'
    exact hm

theorem Disk.SizeOk.addFile (h : d.SizeOk) {f : File} (hf : f.SizeOk) :
    (d.addFile f).SizeOk := by
  intro g hg
  rcases List.mem_append.mp hg with hg | hg
  · exact h g hg
  · simp only [List.mem_singleton] at hg
    subst hg
    exact hf

theorem Disk.SizeOk.addPart (h : d.SizeOk) (p : String) : (d.addPart p).SizeOk := by
  unfold Disk.addPart
  split
  · exact h
  · exact h

theorem Disk.SizeOk.dropPart (h : d.SizeOk) (p : String) : (d.dropPart p).SizeOk := h

theorem Disk.SizeOk.mapFiles (h : d.SizeOk) {g : File → File}
    (hg : ∀ f, f.SizeOk → (g f).SizeOk) : (d.mapFiles g).SizeOk := by
  intro x hx
  simp only [Disk.mapFiles, List.mem_map] at hx
  obtain ⟨f, hf, rfl⟩ := hx
  exact hg f (h f hf)

private theorem mem_mapIdx_of {l : List File} {g : Nat → File → File} {x : File}
    (hx : x ∈ l.mapIdx g) : ∃ i f, l[i]? = some f ∧ x = g i f := by
  obtain ⟨i, hi⟩ := List.mem_iff_getElem?.mp hx
  rw [List.getElem?_mapIdx, Option.map_eq_some_iff] at hi
  obtain ⟨f, hf, rfl⟩ := hi
  exact ⟨i, f, hf, rfl⟩

theorem Disk.SizeOk.ghostFiles (h : d.SizeOk) (t : BlobName → Bool) (pick : Nat → Bool) :
    (d.ghostFiles t pick).SizeOk := by
  intro x hx
  obtain ⟨i, f, hf, rfl⟩ := mem_mapIdx_of hx
  have := h.of_getElem? hf
  show (if pick i then f.ghost t else f).SizeOk
  split
  · exact this.ghost t
  · exact this

theorem Disk.SizeOk.claim (h : d.SizeOk) (key : BlobName) : (d.claim key).SizeOk :=
  h.mapFiles fun f hf => by
    split
    · exact hf.of_eq rfl rfl
    · exact hf

theorem Disk.SizeOk.failOpen (h : d.SizeOk) (partition : String) (name : Bytes)
    (vlo vhi : Nat) (choice : Nat → Nat) :
    (d.failOpen partition name vlo vhi choice).1.SizeOk := by
  unfold Disk.failOpen
  dsimp only
  repeat' split
  all_goals first
    | exact h
    | exact h.addPart _
    | exact (h.addPart _).addFile (File.SizeOk.of_empty rfl rfl)
    | exact h.setFile _
        (File.SizeOk.of_eq (h.of_getElem? (Disk.find_some ‹d.find _ = some _›).1) (by rfl)
          (by rfl))

end

/-! ## The steps of the model -/

/-- Every completion keeps the bound. -/
theorem Disk.SizeOk.complete {d : Disk} (h : d.SizeOk) (req : Request) (mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    (d.complete req mark fate inflight choice).2.1.SizeOk := by
  cases req with
  | read id offset len =>
    simp only [Disk.complete, Disk.completeRead]
    repeat' split
    all_goals exact h
  | write id offset bytes sync =>
    simp only [Disk.complete, Disk.completeWrite]
    repeat' split
    all_goals first
      | exact h
      | exact h.logOne id (by simp only [Mutation.endOf]; omega)
      | exact h.logMuts id fun m hm => by
          have := failedWrite_endOf _ offset bytes _ _ m hm; omega
  | resize id len =>
    simp only [Disk.complete, Disk.completeResize]
    repeat' split
    all_goals first
      | exact h
      | exact h.logOne id (by simp only [Mutation.endOf]; omega)
  | sync id =>
    simp only [Disk.complete, Disk.completeSync]
    repeat' split
    all_goals first
      | exact h
      | exact h.setFile id ((h.handle (by assumption)).settle _)
  | close id =>
    simp only [Disk.complete, Disk.completeClose]
    repeat' split
    all_goals first
      | exact h
      | exact h.setFile id
          (File.SizeOk.of_eq (h.of_getElem? ‹d.files[_]? = some _›) (by rfl) (by rfl))
  | «open» p n vlo vhi =>
    simp only [Disk.complete, Disk.completeOpen]
    cases fate with
    | some c => exact h.failOpen p n vlo vhi choice
    | none =>
      dsimp only
      repeat' split
      all_goals first
        | exact h
        | exact ((h.claim _).addPart _).addFile (File.SizeOk.of_empty rfl rfl)
        | exact ((h.claim _).addPart _).setFile _ (File.SizeOk.of_empty rfl rfl)
        | exact (h.claim _).setFile _
            ((h.of_getElem? (Disk.find_some (by assumption)).1).reopen _)
  | remove p name =>
    simp only [Disk.complete, Disk.completeRemove]
    repeat' split
    all_goals first
      | exact h
      | exact (h.ghostFiles _ _).addPart _
      | exact h.ghostFiles _ _
      | exact (h.ghostFiles _ _).dropPart _
      | exact (h.mapFiles fun f hf => hf.remove _).addPart _
      | exact (h.mapFiles fun f hf => hf.remove _).dropPart _
  | scan p =>
    simp only [Disk.complete, Disk.completeScan]
    repeat' split
    all_goals exact h

/-- A request that a crash interrupts keeps the bound. -/
theorem Disk.SizeOk.interrupt {d : Disk} (h : d.SizeOk) (req : Request) (choice : Nat → Nat) :
    (d.interrupt req choice).SizeOk := by
  cases req with
  | write id offset bytes sync =>
    simp only [Disk.interrupt]
    repeat' split
    all_goals first
      | exact h
      | exact h.logOne id (by
          simp only [Mutation.endOf]
          try simp only [Bool.and_eq_true, decide_eq_true_eq] at *
          omega)
  | resize id len =>
    simp only [Disk.interrupt]
    repeat' split
    all_goals first
      | exact h
      | exact h.logOne id (by simp only [Mutation.endOf]; omega)
  | «open» p n vlo vhi => exact h.failOpen p n vlo vhi choice
  | remove p name =>
    simp only [Disk.interrupt]
    split
    · exact h.ghostFiles _ _
    · exact h
  | read _ _ _ => exact h
  | sync _ => exact h
  | close _ => exact h
  | scan _ => exact h

/-- Any list of interrupted requests keeps the bound. -/
theorem Disk.SizeOk.interruptAll {d : Disk} (h : d.SizeOk) (order : List Request)
    (choices : Nat → Nat → Nat) : (Disk.interruptAll order choices d).SizeOk := by
  induction order generalizing choices d with
  | nil => exact h
  | cons req rest ih => exact ih (h.interrupt req (choices 0)) _

/-- A crash keeps the bound. -/
theorem Disk.SizeOk.crash {d : Disk} (h : d.SizeOk) (cuts : Nat → Nat → Cut)
    (pick : BlobName → Nat) (bare : BlobName → Bool) (parts : List String) :
    (d.crash cuts pick bare parts).SizeOk := by
  intro x hx
  obtain ⟨i, f, hf, rfl⟩ := mem_mapIdx_of hx
  exact ((h.of_getElem? hf).resolve _ _).crash _

/-- Every crash state of a disk within the bound is within it, whatever was in flight. -/
theorem Disk.SizeOk.crashStates {d d' : Disk} (h : d.SizeOk) {inflight : List (Request × Nat)}
    (hc : d.crashStates inflight d') : d'.SizeOk := by
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := hc
  exact (h.interruptAll order choices).crash cuts pick bare parts

/-- A new run keeps the bound. -/
theorem Disk.SizeOk.reboot {d : Disk} (h : d.SizeOk) : d.reboot.SizeOk :=
  h.mapFiles fun _ hf => hf.of_eq rfl rfl

/-- The empty disk is within the bound. -/
theorem Disk.SizeOk.empty : Disk.empty.SizeOk := by
  intro f hf; cases hf

/--
Every blob of a reachable disk fits in a file: its durable bytes, its visible bytes and each of
its logged mutations end at or below `fileMax` once the header is counted.
-/
theorem Disk.Reachable.sizeOk {d : Disk} (h : d.Reachable) : d.SizeOk := by
  induction h with
  | empty => exact Disk.SizeOk.empty
  | complete _ req mark fate inflight choice ih => exact ih.complete req mark fate inflight choice
  | crash _ _ hc ih => exact ih.crashStates hc
  | reboot _ ih => exact ih.reboot

/-- The visible bytes of every blob of a disk within the bound fit in a file. -/
theorem Disk.SizeOk.visible {d : Disk} (h : d.SizeOk) {f : File} (hf : f ∈ d.files) :
    f.visible.size + dataOffset ≤ fileMax :=
  (h f hf).visible

end Commonware.Runtime
