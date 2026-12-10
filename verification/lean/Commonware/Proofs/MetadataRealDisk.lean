import Commonware.Proofs.MetadataRealDrops
import Commonware.Runtime.CrashContentLaws
import Commonware.Runtime.CrashStateLaws
import Commonware.Runtime.CrashOpLaws
import Commonware.Runtime.BlobLaws
import Commonware.Glue.CrashStep

/-!
# The two blobs of a store on a disk and in its crash states

```text
 Named d part i id f     file id of d is the blob of copy i: linked under part/name i,
                         settled, and no other file can get that name in a crash

 crash of d              file id keeps its name, its bytes are a crash content of its log
 log of SYNC writes      the only crash content is the visible bytes
```

With both blobs `Named` and both logs made of SYNC writes, every crash state shows the same
durable entries: those of the visible bytes (`durableOf_crashed`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime
open Commonware.Std.Collections (lookup)

/-- File `id` of `d` is the blob of copy `i` of the store in partition `part`. -/
structure Named (d : Disk) (part : String) (i id : Nat) (f : File) : Prop where
  file : d.files[id]? = some f
  name : f.name = some ⟨part, nameOf i⟩
  link : f.link = .settled
  tentative : f.tentative = false
  alone : ∀ j g, j ≠ id → d.files[j]? = some g →
    g.name ≠ some ⟨part, nameOf i⟩ ∧ g.link ≠ .unsettled ⟨part, nameOf i⟩

theorem HoldsCopy.named {d : Disk} {part : String} {i : Nat} {wr : Wrap} {b : Bytes} {f : File}
    (h : HoldsCopy d part i wr b f) : Named d part i wr.blob.id f :=
  ⟨h.file, h.name, h.link, h.tentative, h.alone⟩

theorem nameOf_ne : nameOf 0 ≠ nameOf 1 := by decide

variable {d : Disk} {part : String} {i id : Nat} {f : File}

/-- A lookup of the name finds the file. -/
theorem Named.find (h : Named d part i id f) : d.find ⟨part, nameOf i⟩ = some (id, f) := by
  have hlt : id < d.files.length := (List.getElem?_eq_some_iff.mp h.file).1
  have hget : d.files[id] = f := (List.getElem?_eq_some_iff.mp h.file).2
  have hl : d.lookup ⟨part, nameOf i⟩ = some id := by
    unfold Disk.lookup
    rw [List.findIdx?_eq_some_iff_getElem]
    refine ⟨hlt, by simp [hget, h.name], ?_⟩
    intro j hj
    have hj' : j < d.files.length := Nat.lt_trans hj hlt
    have := (h.alone j d.files[j] (Nat.ne_of_lt hj) (List.getElem?_eq_getElem hj')).1
    simpa using this
  simp [Disk.find, hl, h.file]

/-- The bytes of the copy on the disk are the visible bytes of the file. -/
theorem Named.copyBytes (h : Named d part i id f) : copyBytes d part i = f.visible := by
  simp [Real.copyBytes, h.find]

theorem Named.claimed (h : Named d part i id f) : d.claimed ⟨part, nameOf i⟩ = true := by
  unfold Disk.claimed
  rw [List.any_eq_true]
  exact ⟨f, List.mem_of_getElem? h.file, by simp [h.link, h.name]⟩

/-- Two different copies live in two different files. -/
theorem Named.ne {a b : Nat} {g : File} (h0 : Named d part 0 a f) (h1 : Named d part 1 b g) :
    a ≠ b := by
  intro hab
  subst hab
  have := h0.file.symm.trans h1.file
  cases this
  have hn := h0.name.symm.trans h1.name
  simp only [Option.some.injEq, BlobName.mk.injEq, true_and] at hn
  exact nameOf_ne hn

/-! ## Crash states -/

/-- The file a crash leaves of a settled file linked under `n`. -/
def crashFile (n : BlobName) (cuts : Nat → Cut) (f : File) : File :=
  { name := some n, version := f.version, durable := crashLog cuts f.durable f.log, log := [],
    base := 0, link := .settled, tentative := false, lease := .absent }

theorem File.crash_link (cuts : Nat → Cut) (g : File) : (g.crash cuts).link = .settled := by
  unfold File.crash; split <;> rfl

/-- A crash keeps the blob of a copy under its name and cuts its log. -/
theorem Named.crash (h : Named d part i id f) (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) :
    Named (d.crash cuts pick bare parts) part i id
      (crashFile ⟨part, nameOf i⟩ (cuts id) f) where
  file := by
    rw [Disk.crash_getElem?, h.file]
    exact congrArg some (File.crash_resolve_settled _ _ _ f _ h.name h.link h.tentative)
  name := rfl
  link := rfl
  tentative := rfl
  alone := by
    intro j g hj hg
    rw [Disk.crash_getElem?] at hg
    cases hf : d.files[j]? with
    | none => simp [hf] at hg
    | some f' =>
      simp only [hf, Option.map_some, Option.some.injEq] at hg
      subst hg
      obtain ⟨hn, hu⟩ := h.alone j f' hj hf
      refine ⟨?_, by rw [File.crash_link]; exact fun h => nomatch h⟩
      rw [File.crash_name]
      cases hl : f'.link with
      | settled =>
        have hb : ∀ c : Bool, (if c = true then f'.bare else f').name = f'.name := by
          intro c; cases c <;> rfl
        simp only [File.resolve, hl]
        rw [hb]
        exact hn
      | unsettled m =>
        simp only [File.resolve, hl]
        split
        · intro hm
          have hm' : m = ⟨part, nameOf i⟩ := by simpa using hm
          exact hu (by rw [hl, hm'])
        · simp

/-- The bytes of the copy in a crash state are a crash content of the log of its file. -/
theorem Named.crashed {d2 : Disk} (h : Named d part i id f) (hc : d.crashed d2) :
    ∃ c, crashContents f.durable f.log c ∧ Real.copyBytes d2 part i = c := by
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := hc
  exact ⟨_, ⟨cuts id, rfl⟩, (h.crash cuts pick bare parts).copyBytes⟩

/-- Every mutation of the log is a write with the SYNC option. -/
def AllPinned (log : List Mutation) : Prop := ∀ m ∈ log, m.pinned = true

theorem crashLog_pinned (cuts : Nat → Cut) (c : Bytes) (log : List Mutation)
    (h : AllPinned log) : crashLog cuts c log = applyLog c log := by
  induction log generalizing cuts c with
  | nil => rfl
  | cons m rest ih =>
    rw [crashLog_cons, ih _ _ (fun m' hm' => h m' (List.mem_cons_of_mem _ hm'))]
    have hm := h m (List.mem_cons_self ..)
    cases m with
    | write off bytes synced =>
      cases synced
      · simp [Mutation.pinned] at hm
      · rfl
    | resize len => simp [Mutation.pinned] at hm

/-- A log of SYNC writes has one crash content: the visible bytes. -/
theorem crashContents_pinned {c c' : Bytes} {log : List Mutation} (h : AllPinned log)
    (hc : crashContents c log c') : c' = applyLog c log := by
  obtain ⟨cuts, rfl⟩ := hc
  exact crashLog_pinned cuts c log h

/-- The crash contents of a log of SYNC writes followed by more mutations start from the
visible bytes of the first part. -/
theorem crashContents_pinned_append {c c' : Bytes} {log ms : List Mutation} (h : AllPinned log)
    (hc : crashContents c (log ++ ms) c') : crashContents (applyLog c log) ms c' := by
  obtain ⟨c1, hc1, hm⟩ := (crashContents_append c log ms c').mp hc
  rw [crashContents_pinned h hc1] at hm
  exact hm

/-- With a log of SYNC writes every crash state shows the visible bytes of the copy. -/
theorem Named.crashed_pinned {d2 : Disk} (h : Named d part i id f) (hp : AllPinned f.log)
    (hc : d.crashed d2) : Real.copyBytes d2 part i = f.visible := by
  obtain ⟨c, hcc, hb⟩ := h.crashed hc
  rw [hb, crashContents_pinned hp hcc]
  rfl

/-! ## Updates of the disk -/

/-- Logging mutations on the blob of a copy keeps it in place. -/
theorem Named.logMuts (h : Named d part i id f) (ms : List Mutation) :
    Named (d.logMuts id ms) part i id { f with log := f.log ++ ms } where
  file := Disk.logMuts_file h.file ms
  name := h.name
  link := h.link
  tentative := h.tentative
  alone := by
    intro j g hj hg
    rw [Disk.logMuts_other d (Ne.symm hj) ms] at hg
    exact h.alone j g hj hg

theorem setFile_other (d : Disk) {id j : Nat} (hne : j ≠ id) (g : File) :
    (d.setFile id g).files[j]? = d.files[j]? := by
  simp [Disk.setFile, List.getElem?_set_ne (Ne.symm hne)]

/-- Replacing the blob of a copy by a file with its name, settled, keeps it in place. -/
theorem Named.setFile (h : Named d part i id f) {g : File} (hn : g.name = f.name)
    (hl : g.link = .settled) (ht : g.tentative = false) : Named (d.setFile id g) part i id g where
  file := Disk.setFile_file h.file g
  name := hn.trans h.name
  link := hl
  tentative := ht
  alone := by
    intro j g' hj hg
    rw [setFile_other d hj g] at hg
    exact h.alone j g' hj hg

/-- Replacing another file by one with the same name and link keeps the blob of a copy. -/
theorem Named.other_setFile (h : Named d part i id f) {id2 : Nat} {g0 g : File}
    (hne : id2 ≠ id) (h0 : d.files[id2]? = some g0) (hn : g.name = g0.name)
    (hl : g.link = g0.link) : Named (d.setFile id2 g) part i id f where
  file := by rw [setFile_other d (Ne.symm hne) g]; exact h.file
  name := h.name
  link := h.link
  tentative := h.tentative
  alone := by
    intro j g' hj hg
    by_cases hj2 : j = id2
    · subst hj2
      rw [Disk.setFile_file h0 g] at hg
      cases hg
      rw [hn, hl]
      exact h.alone j g0 hj h0
    · rw [setFile_other d hj2 g] at hg
      exact h.alone j g' hj hg

/-- Logging mutations on another file keeps the blob of a copy. -/
theorem Named.other_logMuts (h : Named d part i id f) {id2 : Nat} (hne : id2 ≠ id)
    (ms : List Mutation) : Named (d.logMuts id2 ms) part i id f := by
  cases h0 : d.files[id2]? with
  | none => simpa [Disk.logMuts, h0] using h
  | some g0 =>
    have := h.other_setFile (g := { g0 with log := g0.log ++ ms }) hne h0 rfl rfl
    simpa [Disk.logMuts, h0] using this

/-! ## The durable entries of a disk with both blobs in place -/

variable {a b : Nat} {f0 f1 : File}

/-- The durable entries are those of the visible bytes of the two blobs. -/
theorem durableOf_named (h0 : Named d part 0 a f0) (h1 : Named d part 1 b f1) :
    durableOf part d = fun k => lookup k (pick (copyOf f0.visible) (copyOf f1.visible)) := by
  unfold durableOf
  rw [h0.copyBytes, h1.copyBytes]

/-- The durable entries of a crash state are those of one crash content per blob. -/
theorem durableOf_crashed {d2 : Disk} (h0 : Named d part 0 a f0) (h1 : Named d part 1 b f1)
    (hc : d.crashed d2) :
    ∃ c0 c1, crashContents f0.durable f0.log c0 ∧ crashContents f1.durable f1.log c1 ∧
      durableOf part d2 = fun k => lookup k (pick (copyOf c0) (copyOf c1)) := by
  obtain ⟨c0, hc0, hb0⟩ := h0.crashed hc
  obtain ⟨c1, hc1, hb1⟩ := h1.crashed hc
  refine ⟨c0, c1, hc0, hc1, ?_⟩
  unfold durableOf
  rw [hb0, hb1]

/-- Every disk has a crash state. -/
theorem crashed_exists (d : Disk) : ∃ d2, d.crashed d2 :=
  ⟨_, fun _ _ => Cut.all, fun _ => 0, fun _ => false, [], rfl⟩

/-! ## A live handle -/

/-- A reopen of the two copies picks the copy at the cursor. -/
theorem ValidAt.pick_cur {s : InnerS} {cb : Copies} (hv : ValidAt s cb) :
    pick (copyOf (cb 0)) (copyOf (cb 1)) = entriesAt cb (cur s) := by
  have h0 := hv.ver 0 (by decide)
  have h1 := hv.ver 1 (by decide)
  have hw := hv.wins
  have hc := hv.cursor
  unfold pick entriesAt
  rw [h0, h1]
  by_cases hz : cur s = 0
  · rw [hz] at hw ⊢
    simp only [ite_true] at hw
    simp only [UInt64.not_lt.mpr hw, ite_false]
  · have h1' : cur s = 1 := by omega
    rw [h1'] at hw ⊢
    simp only [Nat.succ_ne_zero, ite_false] at hw
    simp only [hw, ite_true]

theorem LiveIdle.named {s : Store} {w : World} (hl : LiveIdle s w) (i : Nat) (hi : i < 2) :
    ∃ f, Named w.disk s._0.partition i (copy s._0 i).blob.id f ∧ AllPinned f.log ∧
      f.visible = copiesOf w s._0 i ∧ f.lease = .held := by
  obtain ⟨f, hf⟩ := hl.copies i hi
  exact ⟨f, hf.named, hf.pinned, hf.bytes, hf.held⟩

/-- In a live idle world every crash state shows the entries of the copy at the cursor. -/
theorem LiveIdle.durable {s : Store} {w : World} (hl : LiveIdle s w) {d2 : Disk}
    (hc : crashStates w d2) :
    durableOf s._0.partition d2 = fun k => lookup k (entriesOf w s._0 (cur s._0)) := by
  have hc' := (Commonware.Glue.crashStates_idle hl.idle d2).mp hc
  obtain ⟨f0, h0, p0, b0, -⟩ := hl.named 0 (by decide)
  obtain ⟨f1, h1, p1, b1, -⟩ := hl.named 1 (by decide)
  unfold durableOf
  rw [h0.crashed_pinned p0 hc', h1.crashed_pinned p1 hc', b0, b1, hl.valid.pick_cur]
  rfl

/-- A live idle world has a crash state. -/
theorem LiveIdle.crashState {s : Store} {w : World} (hl : LiveIdle s w) :
    ∃ d, crashStates w d := by
  obtain ⟨d, hd⟩ := crashed_exists w.disk
  exact ⟨d, (Commonware.Glue.crashStates_idle hl.idle d).mpr hd⟩

/-- The two copies of a live handle are two different files. -/
theorem LiveIdle.blob_ne {s : Store} {w : World} (hl : LiveIdle s w) :
    (copy s._0 0).blob.id ≠ (copy s._0 1).blob.id := by
  obtain ⟨f0, h0, -⟩ := hl.named 0 (by decide)
  obtain ⟨f1, h1, -⟩ := hl.named 1 (by decide)
  exact h0.ne h1

end Commonware.Proofs.Metadata.Real
