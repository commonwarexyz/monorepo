import Commonware.Proofs.FixedJournalLawsWriterStore
import Commonware.Proofs.MetadataRealExamples

/-!
# Laws of the repair path: `StoreKept` at the extracted store

`StoreKept C home w w'` (`Glue/JournalEnv.lean`) says: every store handle that is live in
`w` is live in `w'`, and crash states of `w'` show old entries of `home`. The journal
proofs ask it of every step, at a return and at a crash (`stepPost`). At `realContract`:

```text
 return of a foreign step     StoreKept holds when no live store is in a touched partition
                                                                  ForeignKept.storeKept
 crash inside any awaited     StoreKept fails for every live store: the request is pending
 request                      and Live asks for a quiet world     remove_crash_not_storeKept
 close of a blob handle of    the handle is not live afterwards: Live asks for the lease
 the store itself                                                 close_own_not_live
```
-/

namespace Commonware.Proofs.FixedJournal.LawsW

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal
open commonware_storage.metadata (Config)

variable {T : String → Prop} {w w' : World}

/-! ## The relations compose -/

theorem ForeignKept.crash (h : ForeignKept T w w') : ForeignCrash T w w' := h.2.1

theorem ForeignKept.trans {w'' : World} (h₁ : ForeignKept T w w') (h₂ : ForeignKept T w' w'') :
    ForeignKept T w w'' :=
  ⟨fun s hs hl => h₂.1 s hs (h₁.1 s hs hl),
    fun P hP => Journal.Old.trans (h₁.2.1 P hP) (h₂.2.1 P hP), h₂.2.2.1,
    fun P hP => (h₁.2.2.2.1 P hP).trans (h₂.2.2.2.1 P hP),
    fun t x h => h₂.2.2.2.2 t x (h₁.2.2.2.2 t x h)⟩

/-- Completed steps followed by a step that dies. -/
theorem ForeignKept.then_crash {w'' : World} (h₁ : ForeignKept T w w')
    (h₂ : ForeignCrash T w' w'') : ForeignCrash T w w'' :=
  fun P hP => Journal.Old.trans (h₁.2.1 P hP) (h₂ P hP)

theorem ForeignKept.rest (h : ForeignKept T w w') : Rest w' := h.2.2.1

/-! ## The return clause -/

/--
A completed step that touches only partitions in `T` is a `StoreKept` step of the extracted
store, when `home` is outside `T` and no store of a partition in `T` is live before it.
-/
theorem ForeignKept.storeKept
    (h : ForeignKept T w w') (home : Config Unit)
    (hhome : ¬ T home.partition) (hno : ∀ s : Store, Live s w → ¬ T s._0.partition) :
    StoreKept realContract home w w' :=
  ⟨fun s hl => h.1 s (hno s hl) hl, (h.2.1 home.partition hhome).copies_durable⟩

/-- The crash clause for the entries of `home` alone. -/
theorem ForeignCrash.old
    (h : ForeignCrash T w w') (home : Config Unit)
    (hhome : ¬ T home.partition) : Old (realContract.durable home) w w' :=
  (h home.partition hhome).copies_durable

/-! ## The crash clause of `stepPost (StoreKept ..)` is false -/

/--
`Storage::remove`, awaited, does not meet `stepPost (StoreKept realContract home)` in a
world with a live store handle whose next oracle answer is a crash: the crash world has the
request pending, so the handle is not live there.
-/
theorem remove_crash_not_storeKept
    (ctx : Storage) (p : String) (name : Option (Array U8))
    (home : Config Unit) {s : Store} (hl : Live s w) (hi : w.pending = [])
    (hc : w.tape w.pos = 1) (ok : RRes Unit → World → Prop) :
    ¬ wp (do let f ← commonware_runtime.Storage.remove ctx p name; Future.await f)
      (stepPost (StoreKept realContract home) w ok) w := by
  intro h
  simp only [storage_remove, pure_bind] at h
  unfold removeFut at h
  rw [wp_bind, wp_remove hi (fresh_of_live hl)] at h
  simp only [hc, ↓reduceIte] at h
  have h' : StoreKept realContract home w (w.cutAt (.remove p name)) := h
  exact cutAt_not_live hi (fun id he => by cases he) (h'.1 s hl)

/-- A live handle does not depend on the oracle. -/
theorem live_tape {s : Store} (hl : Live s w) (tape : Nat → Nat) :
    Live s { w with tape := tape } := by
  have hf := fresh_of_live hl
  exact hl.congr rfl rfl ⟨hf.done, hf.pending⟩ rfl fun _ => rfl

/--
The premises of `remove_crash_not_storeKept` hold together: some store handle is live in an
idle world whose next oracle answer is a crash. So no awaited remove meets
`stepPost (StoreKept realContract home)` in every world with a live handle.
-/
theorem storeKept_crash_clause_false :
    ∃ (s : Store) (w : World), Live s w ∧ w.pending = [] ∧
      ∀ (ctx : Storage) (p : String) (name : Option (Array U8)) (home : Config Unit)
        (ok : RRes Unit → World → Prop),
        ¬ wp (do let f ← commonware_runtime.Storage.remove ctx p name; Future.await f)
          (stepPost (StoreKept realContract home) w ok) w :=
  ⟨liveStore, { liveWorld with tape := fun _ => 1 }, live_tape (.inl liveStore_idle) _,
    liveStore_idle.idle, fun ctx p name home ok =>
      remove_crash_not_storeKept ctx p name home (live_tape (.inl liveStore_idle) (fun _ => 1))
        liveStore_idle.idle rfl ok⟩

/-! ## Closing a blob handle of the store itself -/

/--
Closing one of the two blob handles of an idle live store ends its life as a handle. `Live`
asks that the store holds the lease of both blobs, and the close releases it. So the drop of
a checkpoint store is not a step that keeps every live handle live.
-/
theorem close_own_not_live {s : Store} (hl : LiveIdle s w) {i : Nat} (hi : i < 2) :
    ¬ Live s (w.closed (copy s._0 i).blob.id) := by
  obtain ⟨f, hf⟩ := hl.copies i hi
  have hd := closed_disk_held hf.file hf.held
  rintro (h | ⟨t, g, hb⟩ | ⟨t, g, e, hx⟩)
  · obtain ⟨g, hg⟩ := h.copies i hi
    have hfile := hg.file
    rw [hd, Disk.setFile_file hf.file] at hfile
    have hheld := hg.held
    rw [← Option.some.inj hfile] at hheld
    cases hheld
  · have hp := hb.inflight
    rw [World.closed_pending, hl.idle] at hp
    cases hp
  · have hp := hx.started.stored
    rw [hl.quiet] at hp
    cases hp

/-- `Blob.close` on a blob handle of an idle live store does not meet
`stepPost (StoreKept realContract home)`: the close releases the lease at once. -/
theorem close_own_not_storeKept
    (home : Config Unit) {s : Store} (hl : LiveIdle s w) {i : Nat}
    (hi : i < 2) (ok : Unit → World → Prop) :
    ¬ wp (copy s._0 i).blob.close (stepPost (StoreKept realContract home) w ok) w := by
  intro h
  rw [wp_close hl.idle hl.fresh] at h
  have h' : StoreKept realContract home w (w.closed (copy s._0 i).blob.id) := h.1
  exact close_own_not_live hl hi (h'.1 s (.inl hl))

/-! ## A close adds no crash state -/

/-- Every crash state of `w'` is a crash state of `w`. -/
def CrashSub (w w' : World) : Prop := ∀ d', crashStates w' d' → crashStates w d'

theorem CrashSub.old (h : CrashSub w w') {X : Type} (view : Disk → X) : Old view w w' :=
  fun d' hd' => ⟨d', h d' hd', rfl⟩

theorem CrashSub.crashSafe (h : CrashSub w w') {I : Disk → Prop} (hs : CrashSafe I w) :
    CrashSafe I w' := fun d' hd' => hs d' (h d' hd')

theorem CrashSub.backedKept (h : CrashSub w w') (Backed : Disk → U64 → Prop) :
    BackedKept Backed w w' := fun _ hs => h.crashSafe hs

/-- The world after a close in an idle world with a well formed disk has no new crash
state. -/
theorem crashSub_after_close (hi : w.pending = []) (hwf : w.disk.WellFormed) (id : Nat) :
    CrashSub w (w.after (.close id)) := by
  intro d' h
  unfold crashStates inflight at h ⊢
  rw [World.after_pending, hi] at h
  rw [hi]
  exact (crashStates_skip_close id _ [] w.disk d').mp
    (Disk.complete_crashStates_subset_of_closes hwf rfl _ _ _ [] h)

/-- The world of a crash at a close in an idle world has no new crash state. -/
theorem crashSub_cutAt_close (hi : w.pending = []) (id : Nat) :
    CrashSub w (w.cutAt (.close id)) := by
  intro d' h
  unfold crashStates inflight at h ⊢
  rw [World.cutAt_pending, hi] at h
  rw [hi]
  exact (crashStates_skip_close id _ [] w.disk d').mp h

/-- The world after a drop in an idle world with a well formed disk has no new crash state. -/
theorem crashSub_closed (hi : w.pending = []) (hwf : w.disk.WellFormed) (id : Nat) :
    CrashSub w (w.closed id) := fun d' h =>
  crashSub_after_close hi hwf id d' ((World.crashStates_closed w id d').mp h)

/--
`Blob.close` on any blob handle, of any partition, adds no crash state: every crash state
after it is a crash state from before, and the process cannot die inside it. So every view of
the crash states is old and no backing is lost (`CrashSub.old`, `CrashSub.backedKept`). It
assumes an idle world with fresh tickets and a well formed disk. It says nothing about `Live`.
-/
theorem close_quiet (b : Blob) (hi : w.pending = []) (hf : w.Fresh)
    (hwf : w.disk.WellFormed) :
    wp b.close (stepPost CrashSub w fun _ w' => w' = w.closed b.id) w := by
  rw [wp_close hi hf]
  exact ⟨crashSub_closed hi hwf b.id, rfl⟩

end Commonware.Proofs.FixedJournal.LawsW
