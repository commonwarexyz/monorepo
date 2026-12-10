import Commonware.Proofs.FixedJournalLawsWriterStore
import Commonware.Runtime.ClosureSim
import Commonware.Glue.Closure
import Commonware.Glue.CrashStep

/-!
# Laws of the repair path: a remove keeps the blobs under other names

The blobs of one journal share a partition, so the frame of a partition does not separate
them. This file is the frame of a name: a remove of one blob, or of a set of names, changes
no crash content of a blob that is linked under a name outside that set.

```text
 NamedHas nm P d        some object of d is linked under nm and its durable bytes satisfy P

 d                      | .. | f (name nm) | .. | h (name k, removed) | .. |
 remove in flight       | .. | f           | .. | h (no name, link unsettled k) | .. |
 crash                  f is cut the same way on both disks: its name is settled, or it is
                        decided by the settled objects that claim nm, and no such object is
                        touched by the remove                          ghost_crash_named
```

`remove_keeps_named` is the rule for `Storage::remove`, awaited, at the model storage: an
invariant `NamedHas nm P` of every crash state survives the remove of other names, at its
return and at a crash inside it.
-/

namespace Commonware.Proofs.FixedJournal.LawsW

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Journal

/-- Some object of the disk is linked under `nm` and its durable bytes satisfy `P`. On a
crash state the durable bytes are what a reopen reads. -/
def NamedHas (nm : BlobName) (P : Bytes → Prop) (d : Disk) : Prop :=
  ∃ (id : Nat) (g : File), d.files[id]? = some g ∧ g.name = some nm ∧ P g.durable

theorem NamedHas.mono {nm : BlobName} {P Q : Bytes → Prop} (h : ∀ c, P c → Q c) {d : Disk}
    (hd : NamedHas nm P d) : NamedHas nm Q d := by
  obtain ⟨id, g, h1, h2, h3⟩ := hd
  exact ⟨id, g, h1, h2, h _ h3⟩

variable {tgt : BlobName → Bool}

/-- An object whose name is not selected is not unlinked. -/
theorem ghost_self {f : File} (h : ∀ m, f.name = some m → tgt m = false) : f.ghost tgt = f := by
  unfold File.ghost
  cases hn : f.name with
  | none => rfl
  | some m => simp [h m hn]

/-- An unlinked object that is still settled under a name was not touched. -/
theorem ghost_settled {f : File} (hl : (f.ghost tgt).link = .settled) : f.ghost tgt = f := by
  unfold File.ghost at hl ⊢
  cases hn : f.name with
  | none => rfl
  | some m =>
    rw [hn] at hl
    by_cases ht : tgt m = true
    · simp [ht] at hl
    · simp [ht]

/-- A name outside the selection is claimed by the same settled objects after the unlink. -/
theorem claimed_ghostFiles (d : Disk) (pk : Nat → Bool) {n : BlobName} (hn : tgt n = false) :
    (d.ghostFiles tgt pk).claimed n = d.claimed n := by
  apply Bool.eq_iff_iff.mpr
  rw [Disk.claimed_iff, Disk.claimed_iff]
  constructor
  · rintro ⟨j, f', hf', hl, hnm⟩
    simp only [Disk.ghostFiles, List.getElem?_mapIdx, Option.map_eq_some_iff] at hf'
    obtain ⟨f, hf, rfl⟩ := hf'
    by_cases hp : pk j = true
    · simp only [hp, ite_true] at hl hnm
      have hg := ghost_settled hl
      rw [hg] at hl hnm
      exact ⟨j, f, hf, hl, hnm⟩
    · simp only [hp] at hl hnm
      exact ⟨j, f, hf, hl, hnm⟩
  · rintro ⟨j, f, hf, hl, hnm⟩
    refine ⟨j, f, ?_, hl, hnm⟩
    have hg : f.ghost tgt = f := ghost_self fun m hm => by
      rw [hnm] at hm
      cases hm
      exact hn
    simp [Disk.ghostFiles, List.getElem?_mapIdx, hf, hg]

/-- The name of object `i` after a crash, in closed form. -/
theorem crashFile_name (d : Disk) (c : Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (i : Nat) (f : File) :
    (d.crashFile c pick bare i f).name = d.crashName pick i f := by
  unfold Disk.crashFile
  cases d.crashName pick i f <;> rfl

/--
An object that a crash of `d` leaves under a name outside the selection is left the same,
at the same index, by the same crash of `d` with the selected names unlinked.
-/
theorem ghost_crash_named {d : Disk} (hl : d.linksAgree) (pk : Nat → Bool) {nm : BlobName}
    (hnm : tgt nm = false) (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) {i : Nat} {g : File}
    (hg : (d.crash cuts pick bare parts).files[i]? = some g) (hname : g.name = some nm) :
    ((d.ghostFiles tgt pk).crash cuts pick bare parts).files[i]? = some g := by
  rw [Disk.crash_getElem?_crashFile, Option.map_eq_some_iff] at hg
  obtain ⟨f, hf, rfl⟩ := hg
  rw [crashFile_name] at hname
  -- The object is not unlinked, and its name after the crash is decided the same way.
  have key : f.ghost tgt = f ∧
      (d.ghostFiles tgt pk).crashName pick i f = d.crashName pick i f := by
    unfold Disk.crashName at hname ⊢
    cases hlk : f.link with
    | settled =>
      rw [hlk] at hname
      have hn : f.name = some nm := hname
      exact ⟨ghost_self fun m hm => by rw [hn] at hm; cases hm; exact hnm, rfl⟩
    | unsettled k =>
      rw [hlk] at hname
      have hn : (if (!d.claimed k && pick k == i) = true then some k else none) = some nm :=
        hname
      have hk : k = nm := by
        split at hn
        · exact Option.some.inj hn
        · cases hn
      subst hk
      refine ⟨ghost_self fun m hm => ?_, ?_⟩
      · rcases hl i f k hf hlk with h | h
        · rw [h] at hm
          cases hm
        · rw [h] at hm
          cases hm
          exact hnm
      · dsimp only
        rw [claimed_ghostFiles d pk hnm]
  rw [Disk.crash_getElem?_crashFile]
  have hgf : (d.ghostFiles tgt pk).files[i]? = some f := by
    simp only [Disk.ghostFiles, List.getElem?_mapIdx, hf, Option.map_some]
    by_cases hp : pk i = true
    · simp [hp, key.1]
    · simp [hp]
  rw [hgf, Option.map_some]
  unfold Disk.crashFile
  rw [key.2]

/-! ## The rule for `Storage::remove` -/

/-- The remove of one blob does not select another name. -/
theorem removeTarget_other {p : String} {k : Bytes} {nm : BlobName}
    (h : nm.partition ≠ p ∨ nm.name ≠ k) : removeTarget p (some k) nm = false := by
  unfold removeTarget
  rcases h with h | h <;> simp [h]

/-- With a remove in flight, a crash leaves a blob under a name the remove does not select
with bytes that a crash without the remove leaves. -/
theorem namedHas_interrupt_remove {d : Disk} (hl : d.linksAgree) {p : String}
    {name : Option Bytes} {nm : BlobName} (hnm : removeTarget p name nm = false)
    {P : Bytes → Prop} (h : ∀ d', d.crashed d' → NamedHas nm P d') (choice : Nat → Nat)
    {d2 : Disk} (h2 : (d.interrupt (.remove p name) choice).crashed d2) : NamedHas nm P d2 := by
  unfold Disk.interrupt at h2
  dsimp only at h2
  split at h2
  · obtain ⟨cuts, pick, bare, parts, rfl⟩ := h2
    obtain ⟨id, g, hg, hn, hP⟩ := h _ ⟨cuts, pick, bare, parts, rfl⟩
    exact ⟨id, g, ghost_crash_named hl _ hnm cuts pick bare parts hg hn, hn, hP⟩
  · exact h _ h2

variable {w : World}

/-- The world of a crash at the wait of a remove, for a name the remove does not select. -/
theorem namedHas_cutAt_remove {p : String} {name : Option Bytes} {nm : BlobName}
    (hnm : removeTarget p name nm = false) {P : Bytes → Prop} (hi : w.pending = [])
    (hl : w.disk.linksAgree) (hs : CrashSafe (NamedHas nm P) w) :
    CrashSafe (NamedHas nm P) (w.cutAt (.remove p name)) := by
  intro d hd
  obtain ⟨choice, hc⟩ := (crashStates_cutAt hi _ d).mp hd
  refine namedHas_interrupt_remove hl hnm (fun d' hd' => hs d' ?_) choice hc
  unfold crashStates inflight
  rw [hi]
  exact (Disk.crashStates_nil _ _).mpr hd'

/-- The world after a remove completed, for a name the remove does not select. -/
theorem namedHas_after_remove {p : String} {name : Option Bytes} {nm : BlobName}
    (hnm : removeTarget p name nm = false) {P : Bytes → Prop} (hi : w.pending = [])
    (hwf : w.disk.WellFormed) (hs : CrashSafe (NamedHas nm P) w) :
    CrashSafe (NamedHas nm P) (w.after (.remove p name)) :=
  CrashSafe.after_of_cut hi (completionWithin_of_wellFormed hwf _
    (by cases World.fateOf (w.tape w.pos) <;> rfl)) (namedHas_cutAt_remove hnm hi hwf.links hs)

/--
`Storage::remove`, awaited, at the model storage keeps every crash invariant of the form
"a blob is linked under `nm` and its bytes satisfy `P`" for a name `nm` the remove does
not select: at its return and at a crash inside it. It does not panic. It assumes an idle
world with fresh tickets and a well formed disk.
-/
theorem remove_keeps_named (ctx : Storage) (p : String) (name : Option (Array U8))
    {nm : BlobName} (hnm : removeTarget p name nm = false) {P : Bytes → Prop}
    (hi : w.pending = []) (hf : w.Fresh) (hwf : w.disk.WellFormed)
    (hs : CrashSafe (NamedHas nm P) w) :
    wp (do let f ← commonware_runtime.Storage.remove ctx p name; Future.await f)
      (stepPost (fun _ w' => CrashSafe (NamedHas nm P) w') w fun _ w' =>
        w' = w.after (.remove p name)) w := by
  have hcut := namedHas_cutAt_remove hnm hi hwf.links hs
  simp only [storage_remove, pure_bind]
  unfold removeFut
  rw [wp_bind, wp_remove hi hf]
  split
  · exact hcut
  · intro r _
    simp only [Post.bind_ok, wp_pure]
    exact ⟨namedHas_after_remove hnm hi hwf hs, rfl⟩

end Commonware.Proofs.FixedJournal.LawsW
