import Commonware.Proofs.MetadataRealDisk
import Commonware.Proofs.MetadataRealCodecLaws
import Commonware.Runtime.StorageCrashLaws

/-!
# Removing the blobs of a store: names on the disk and in crash states

```text
 NameGone d part i        no file holds the name of copy i, and no crash gives it to one
 NameGhost d part i id f  file id lost the name of copy i to a remove that did not return
                          Ok: a crash links it again with its bytes, or leaves the name free

 copy i before a remove of its name    after Ok     after an error, or at a cut
 Named                                 NameGone     Named or NameGhost
```

A remove of one name keeps `Named` for every other name. Every remove keeps `NameGone`.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime
open Commonware.Std.Collections (lookup)

/-- No file of `d` holds the name of copy `i`, now or after a crash. -/
def NameGone (d : Disk) (part : String) (i : Nat) : Prop :=
  ∀ (j : Nat) (g : File), d.files[j]? = some g →
    g.name ≠ some ⟨part, nameOf i⟩ ∧ g.link ≠ .unsettled ⟨part, nameOf i⟩

/-- File `id` of `d` is the blob of copy `i` after a remove that did not return Ok. -/
structure NameGhost (d : Disk) (part : String) (i id : Nat) (f : File) : Prop where
  file : d.files[id]? = some f
  name : f.name = none
  link : f.link = .unsettled ⟨part, nameOf i⟩
  tentative : f.tentative = false
  alone : ∀ (j : Nat) (g : File), j ≠ id → d.files[j]? = some g →
    g.name ≠ some ⟨part, nameOf i⟩ ∧ g.link ≠ .unsettled ⟨part, nameOf i⟩

variable {d d2 : Disk} {part : String} {i id : Nat} {f : File}

/-! ## Crash states -/

/-- Every file of a crash state is settled. -/
theorem crash_settled {cuts : Nat → Nat → Cut} {pick : BlobName → Nat} {bare : BlobName → Bool}
    {parts : List String} {j : Nat} {g : File}
    (hg : (d.crash cuts pick bare parts).files[j]? = some g) : g.link = .settled := by
  rw [Disk.crash_getElem?, Option.map_eq_some_iff] at hg
  obtain ⟨f, -, rfl⟩ := hg
  exact File.crash_link _ _

/-- A crash gives a name only to a file that holds it or may get it back. -/
theorem crash_name_ne {cuts : Nat → Nat → Cut} {pick : BlobName → Nat} {bare : BlobName → Bool}
    {parts : List String} {k : BlobName} {j : Nat} {g : File}
    (hg : (d.crash cuts pick bare parts).files[j]? = some g)
    (h : ∀ f, d.files[j]? = some f → f.name ≠ some k ∧ f.link ≠ .unsettled k) :
    g.name ≠ some k := by
  obtain ⟨f, hf, hn⟩ := Disk.storage_crash_name hg
  obtain ⟨h1, h2⟩ := h f hf
  rw [hn]
  cases hl : f.link with
  | settled => exact h1
  | unsettled k' =>
    dsimp only
    split
    · intro he
      cases he
      exact h2 hl
    · exact fun h => nomatch h

/-- A copy whose name no file holds reads empty in every crash state. -/
theorem NameGone.crashed (h : NameGone d part i) (hc : d.crashed d2) :
    copyBytes d2 part i = #[] := by
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := hc
  have hl : (d.crash cuts pick bare parts).lookup ⟨part, nameOf i⟩ = none := by
    rw [Disk.storage_lookup_eq_none_iff]
    intro j g hg
    exact crash_name_ne hg fun f hf => h j f hf
  simp [copyBytes, Disk.find, hl]

/-- The bytes of a crash file whose log holds only SYNC writes are the visible bytes. -/
theorem crashFile_visible (n : BlobName) (cuts : Nat → Cut) (hp : AllPinned f.log) :
    (crashFile n cuts f).visible = f.visible := by
  simp only [File.visible, crashFile, applyLog, List.foldl_nil]
  exact crashLog_pinned cuts f.durable f.log hp

/--
A copy that lost its name to a remove that did not return Ok reads its old bytes or empty in
every crash state: the crash links the file again or leaves the name free.
-/
theorem NameGhost.crashed (h : NameGhost d part i id f) (hp : AllPinned f.log)
    (hc : d.crashed d2) : copyBytes d2 part i = f.visible ∨ copyBytes d2 part i = #[] := by
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := hc
  have hother : ∀ (j : Nat) (g : File), j ≠ id → (d.crash cuts pick bare parts).files[j]? = some g →
      g.name ≠ some ⟨part, nameOf i⟩ := fun j g hj hg =>
    crash_name_ne hg fun f' hf' => h.alone j f' hj hf'
  have hfile := Disk.crash_getElem? cuts pick bare parts d id
  rw [h.file] at hfile
  simp only [h.link, Option.map_some] at hfile
  by_cases hk : (!d.claimed ⟨part, nameOf i⟩ && pick ⟨part, nameOf i⟩ == id) = true
  · left
    have hf' : (d.crash cuts pick bare parts).files[id]? =
        some (crashFile ⟨part, nameOf i⟩ (cuts id) f) := by
      rw [hfile, hk]
      simp [File.resolve, h.link, h.tentative, File.crash, crashFile]
    have hn : Named (d.crash cuts pick bare parts) part i id
        (crashFile ⟨part, nameOf i⟩ (cuts id) f) :=
      ⟨hf', rfl, rfl, rfl, fun j g hj hg => ⟨hother j g hj hg, by
        rw [crash_settled hg]; exact fun h => nomatch h⟩⟩
    rw [hn.copyBytes, crashFile_visible _ _ hp]
  · right
    have hl : (d.crash cuts pick bare parts).lookup ⟨part, nameOf i⟩ = none := by
      rw [Disk.storage_lookup_eq_none_iff]
      intro j g hg
      by_cases hj : j = id
      · subst hj
        rw [hfile] at hg
        simp only [Bool.not_eq_true] at hk
        simp only [hk, Option.some.injEq] at hg
        subst hg
        rw [File.crash_name]
        simp [File.resolve, h.link, h.tentative]
      · exact hother j g hj hg
    simp [copyBytes, Disk.find, hl]

/-! ## Removes -/

/-- A file that neither holds a name nor may get it back keeps both after a durable remove. -/
theorem File.remove_not {t : BlobName → Bool} {g : File} {k : BlobName}
    (h : g.name ≠ some k ∧ g.link ≠ .unsettled k) :
    (g.remove t).name ≠ some k ∧ (g.remove t).link ≠ .unsettled k := by
  unfold File.remove
  split <;> (try split) <;> simp_all

/-- A file that neither holds a name nor may get it back keeps both after an unlink. -/
theorem File.ghost_not {t : BlobName → Bool} {g : File} {k : BlobName}
    (h : g.name ≠ some k ∧ g.link ≠ .unsettled k) :
    (g.ghost t).name ≠ some k ∧ (g.ghost t).link ≠ .unsettled k := by
  unfold File.ghost
  split <;> (try split) <;> simp_all

theorem mapFiles_getElem? (d : Disk) (g : File → File) (j : Nat) :
    (d.mapFiles g).files[j]? = d.files[j]?.map g := by
  simp [Disk.mapFiles]

theorem ghostFiles_getElem? (d : Disk) (t : BlobName → Bool) (p : Nat → Bool) (j : Nat) :
    (d.ghostFiles t p).files[j]? = d.files[j]?.map fun f => if p j then f.ghost t else f := by
  simp [Disk.ghostFiles, List.getElem?_mapIdx]

theorem Named.of_files {d' : Disk} (he : d'.files = d.files) (h : Named d part i id f) :
    Named d' part i id f :=
  ⟨by rw [he]; exact h.file, h.name, h.link, h.tentative,
    fun j g hj hg => h.alone j g hj (by rw [← he]; exact hg)⟩

theorem NameGone.of_files {d' : Disk} (he : d'.files = d.files) (h : NameGone d part i) :
    NameGone d' part i :=
  fun j g hg => h j g (by rw [← he]; exact hg)

theorem NameGhost.of_files {d' : Disk} (he : d'.files = d.files) (h : NameGhost d part i id f) :
    NameGhost d' part i id f :=
  ⟨by rw [he]; exact h.file, h.name, h.link, h.tentative,
    fun j g hj hg => h.alone j g hj (by rw [← he]; exact hg)⟩

/-- A durable remove keeps a name free. -/
theorem NameGone.remove (h : NameGone d part i) (t : BlobName → Bool) :
    NameGone (d.mapFiles (File.remove t)) part i := by
  intro j g hg
  rw [mapFiles_getElem?, Option.map_eq_some_iff] at hg
  obtain ⟨g0, hg0, rfl⟩ := hg
  exact File.remove_not (h j g0 hg0)

/-- An unlink keeps a name free. -/
theorem NameGone.ghost (h : NameGone d part i) (t : BlobName → Bool) (p : Nat → Bool) :
    NameGone (d.ghostFiles t p) part i := by
  intro j g hg
  rw [ghostFiles_getElem?, Option.map_eq_some_iff] at hg
  obtain ⟨g0, hg0, rfl⟩ := hg
  split
  · exact File.ghost_not (h j g0 hg0)
  · exact h j g0 hg0

/-- A durable remove of other names keeps the blob of a copy. -/
theorem Named.remove_other (h : Named d part i id f) {t : BlobName → Bool}
    (ht : t ⟨part, nameOf i⟩ = false) : Named (d.mapFiles (File.remove t)) part i id f := by
  refine ⟨?_, h.name, h.link, h.tentative, ?_⟩
  · rw [mapFiles_getElem?, h.file]
    simp [File.remove, h.name, ht]
  · intro j g hj hg
    rw [mapFiles_getElem?, Option.map_eq_some_iff] at hg
    obtain ⟨g0, hg0, rfl⟩ := hg
    exact File.remove_not (h.alone j g0 hj hg0)

/-- An unlink of other names keeps the blob of a copy. -/
theorem Named.ghost_other (h : Named d part i id f) {t : BlobName → Bool}
    (ht : t ⟨part, nameOf i⟩ = false) (p : Nat → Bool) : Named (d.ghostFiles t p) part i id f := by
  refine ⟨?_, h.name, h.link, h.tentative, ?_⟩
  · rw [ghostFiles_getElem?, h.file]
    simp [File.ghost, h.name, ht]
  · intro j g hj hg
    rw [ghostFiles_getElem?, Option.map_eq_some_iff] at hg
    obtain ⟨g0, hg0, rfl⟩ := hg
    split
    · exact File.ghost_not (h.alone j g0 hj hg0)
    · exact h.alone j g0 hj hg0

/-- A durable remove of the name of a copy frees it for good. -/
theorem Named.remove_self (h : Named d part i id f) {t : BlobName → Bool}
    (ht : t ⟨part, nameOf i⟩ = true) : NameGone (d.mapFiles (File.remove t)) part i := by
  intro j g hg
  rw [mapFiles_getElem?, Option.map_eq_some_iff] at hg
  obtain ⟨g0, hg0, rfl⟩ := hg
  by_cases hj : j = id
  · subst hj
    rw [h.file] at hg0
    cases hg0
    simp [File.remove, h.name, ht]
  · exact File.remove_not (h.alone j g0 hj hg0)

/-- An unlink of the name of a copy leaves its blob a ghost. -/
theorem Named.ghost_self (h : Named d part i id f) {t : BlobName → Bool}
    (ht : t ⟨part, nameOf i⟩ = true) :
    NameGhost (d.ghostFiles t fun _ => true) part i id
      { f with name := none, link := .unsettled ⟨part, nameOf i⟩ } := by
  refine ⟨?_, rfl, rfl, h.tentative, ?_⟩
  · rw [ghostFiles_getElem?, h.file]
    simp [File.ghost, h.name, ht]
  · intro j g hj hg
    rw [ghostFiles_getElem?, Option.map_eq_some_iff] at hg
    obtain ⟨g0, hg0, rfl⟩ := hg
    exact File.ghost_not (h.alone j g0 hj hg0)


/-! ## The disks a remove leaves -/

theorem removeTarget_self (part : String) (i : Nat) :
    removeTarget part (some (nameOf i)) ⟨part, nameOf i⟩ = true := by
  simp [removeTarget]

theorem removeTarget_other (p part : String) {i j : Nat} (hi : i < 2) (hj : j < 2)
    (hne : i ≠ j) : removeTarget p (some (nameOf j)) ⟨part, nameOf i⟩ = false := by
  have : (i = 0 ∧ j = 1) ∨ (i = 1 ∧ j = 0) := by omega
  rcases this with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> simp [removeTarget, nameOf]

/--
The files a remove of one name leaves: unchanged, unlinked without durability, or durably
removed. Only the last one replies Ok.
-/
theorem completeRemove_one (d : Disk) (p : String) (nm : Bytes) (fate : Option Nat)
    (choice : Nat → Nat) :
    ((d.completeRemove p (some nm) fate choice).2.1.files = d.files ∨
      (d.completeRemove p (some nm) fate choice).2.1.files =
        (d.ghostFiles (removeTarget p (some nm)) fun _ => true).files ∨
      (d.completeRemove p (some nm) fate choice).2.1.files =
        (d.mapFiles (File.remove (removeTarget p (some nm)))).files) ∧
    ((d.completeRemove p (some nm) fate choice).1 = .unit (.Ok ()) →
      (d.completeRemove p (some nm) fate choice).2.1.files =
        (d.mapFiles (File.remove (removeTarget p (some nm)))).files) := by
  unfold Disk.completeRemove
  cases fate <;> simp only <;> (repeat' split) <;> simp_all [Disk.storage_addPart_files]

/-- The disk a remove in flight leaves at a crash: unchanged, or its names unlinked. -/
theorem interrupt_remove (d : Disk) (p : String) (nm : Option Bytes) (choice : Nat → Nat) :
    d.interrupt (.remove p nm) choice = d ∨
      d.interrupt (.remove p nm) choice = d.ghostFiles (removeTarget p nm) fun _ => true := by
  simp only [Disk.interrupt]
  split
  · exact .inr rfl
  · exact .inl rfl

/-- Every remove keeps a name free, whatever it replies. -/
theorem NameGone.completeRemove (h : NameGone d part i) (p : String) (nm : Option Bytes)
    (fate : Option Nat) (choice : Nat → Nat) :
    NameGone (d.completeRemove p nm fate choice).2.1 part i := by
  unfold Disk.completeRemove
  cases fate <;> simp only <;> (repeat' split) <;>
    first
    | exact h
    | exact (h.ghost _ _).of_files (Disk.storage_addPart_files _ _)
    | exact (h.remove _).of_files (Disk.storage_addPart_files _ _)
    | exact (h.ghost _ _).of_files rfl
    | exact (h.remove _).of_files rfl

/-- A remove in flight keeps a name free. -/
theorem NameGone.interrupt (h : NameGone d part i) (p : String) (nm : Option Bytes)
    (choice : Nat → Nat) : NameGone (d.interrupt (.remove p nm) choice) part i := by
  rcases interrupt_remove d p nm choice with he | he <;> rw [he]
  · exact h
  · exact h.ghost _ _


end Commonware.Proofs.Metadata.Real
