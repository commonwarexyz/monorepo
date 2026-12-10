import Commonware.Proofs.FixedJournalR3RepairSteps

/-!
# `Recovery::repair_to` at the model storage: the anchor blob

When nothing is retained and a blob above the tail exists, `repair_to` opens the tail blob
after the commit, so that a blob holds the start before the blobs above it are removed. The
open needs what `R3W.open_recovery_m` needs of the world (`AnchorEnv`). The commit before it
keeps that: it keeps the weak counter of the cache and every object of the blob partition, and
links no new object there. It keeps `OpenTail` too, and so does every later step of the walk:
a remove keeps room for one more page under every name (`room_after_remove`).

```text
 Metadata::sync        keeps a weak counter (no weak effect)          sync_weakCounter
 Checkpoint::persist   keeps a weak counter                           persist_weakCounter
 AnchorEnv, OpenTail   kept by the commit                     persist_anchor, persist_openTail
 the anchor open       Partition::open_recovery of the tail blob      anchor_open
```

`OpenTail` is what the open of the tail blob needs when no writer holds it: `repair_to`
opens it as the anchor blob, and `Writable::recover` opens it when it is absent. The walks of
`Recovery::open` and `repair_to` hand it on to their returns.

`sync_weakCounter` is a fact about the metadata store: `sync_keeps` keeps a predicate in every
world of the generated `sync` that buffer code keeps, and the requests of its plan perform no
weak operation.
-/

namespace Commonware.Proofs.FixedJournal.R3R

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked Backed)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

variable {n : Nat} {G : Geom} {home : Config Unit} {H : Nat → Prop}

/-! ## A commit of the metadata store keeps the weak counter of the cache -/

/-- A footprint without cell operations has no weak effect either. -/
theorem noWeak_of_noCell {e : Eff} (h : NoCell e) : ¬ e.IsWeak := by
  cases e <;> first | exact h.elim | exact fun h' => h'

/-- `Metadata::sync` on a live handle with room for one more version keeps a weak counter: its
footprint has no weak effect, and a buffer call keeps the weak memory and the views. -/
theorem sync_weakCounter {s : Store} {w : World} (hl : Real.Live s w)
    (hroom : 0 < (absOf s).headroom) (hfit : Small s._0) {id : Nat} {x : U64}
    (hx : w.WeakCounter id x) :
    wp (Metadata.sync.closure_0 s) (keepPost fun w' => w'.WeakCounter id x) w :=
  sync_keeps (World.stable_weakCounter (A := fun e => ¬ e.IsWeak) (fun _ h => h) id x)
    (fun _ _ _ _ hst h => h.congr hst.2.2.2.2.2.2.1 hst.2.2.2.2.2.2.2.1) hl hroom hfit
    ((noCell_wholeOps _ _ _).mono fun _ => noWeak_of_noCell)
    ((noCell_shrinkOps _ _ _).mono fun _ => noWeak_of_noCell)
    (fun _ _ _ _ => (noCell_close _).mono fun _ => noWeak_of_noCell)
    (fun t => (noCell_completion t).mono fun _ => noWeak_of_noCell) hx

/-- `Checkpoint::persist` on a usable store with room for one more commit that fits keeps a
weak counter (as `sync_weakCounter`). -/
theorem persist_weakCounter
    (cp : Checkpoint Storage) (ipb b0 wm : U64) {w : World}
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b0 wm).metadata)
    {id : Nat} {x : U64} (hx : w.WeakCounter id x) :
    wp (Checkpoint.persist.closure_0 cp ipb b0 wm) (keepPost fun w' => w'.WeakCounter id x) w := by
  have hv := (storeContract n).valid_of_live _ _ hlive
  rw [persist_eq (storeContract n) _ _ _ _ hv, sync_closure_eq (storeContract n), wp_bind]
  have hs := staged_persistS (storeContract n) cp ipb b0 wm
  have habs := hs.1 hv
  have hl := hs.2.1 w hlive
  have hroom' : 0 < ((storeContract n).abs
      (persistS (storeContract n) cp ipb b0 wm).metadata).headroom := by rw [habs]; exact hroom
  refine wp_mono (sync_weakCounter hl.1 hroom' hfit hx) ?_ (fun _ => trivial) (fun _ h => h)
    (fun _ => trivial)
  intro r w' hc
  simp only [Post.bind_ok, wp_pure]
  exact hc

/-! ## The anchor blob -/

/-- What the open of the anchor blob `tail` needs of the world it starts in: a page size that
is not zero, a write buffer whose page multiple fits in `u64`, room for one more page in the
blob (`Room`), and the id counter of the page cache. -/
structure AnchorEnv (G : Geom) (p : Partition Storage) (tail : U64) (w : World) : Prop where
  ps0 : (PagedBuild.WriterEnv.pageSizeOf p.page_cache).val ≠ 0
  cap : PagedTip.nextMul (PagedTip.un p.write_buffer.val)
    (PagedBuild.WriterEnv.pageSizeOf p.page_cache).val.toNat < 2 ^ 64
  room : Room (PagedBuild.WriterEnv.pageSizeOf p.page_cache).val.toNat (nmOf G tail) w
  cnt : ∃ x : U64, w.WeakCounter (PagedOpen.OpenEnv.counter p.page_cache).id x

/--
What an open of the tail blob `tail` through the partition handle `part` needs in world `w`,
for the writers `p`: a page size that is not zero, a write buffer whose page multiple fits in
`u64`, and, when no writer of `p` holds the blob, room for one more page in it (`Room`) and
no byte in any object under its name (`Empty`), so the open returns an empty tail. And the id
counter of the page cache (`World.WeakCounter`). `CacheRef::new` is not generated, so the
counter is a fact about the world the caller made.
-/
structure OpenTail (G : Geom) (part : Partition Storage) (p : FixedRecovery.Pending Storage)
    (tail : U64) (w : World) : Prop where
  page_pos : (PagedBuild.WriterEnv.pageSizeOf part.page_cache).val ≠ 0
  cap : PagedTip.nextMul (PagedTip.un part.write_buffer.val) G.ps < 2 ^ 64
  room : (∀ x ∈ p.entries, x.1 ≠ tail) → Room G.ps (nmOf G tail) w
  empty : (∀ x ∈ p.entries, x.1 ≠ tail) → Empty (nmOf G tail) w
  cnt : ∃ x : U64, w.WeakCounter (PagedOpen.OpenEnv.counter part.page_cache).id x

/-- `OpenTail` holds what the open of the tail blob needs (`AnchorEnv`) when no writer holds
it, for a partition handle with the page size of the layout. -/
theorem OpenTail.anchor {part : Partition Storage} {p : FixedRecovery.Pending Storage}
    {tail : U64} {w : World} (h : OpenTail G part p tail w)
    (hps : (PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat = G.ps)
    (htail : ∀ x ∈ p.entries, x.1 ≠ tail) : AnchorEnv G part tail w :=
  ⟨h.page_pos, by rw [hps]; exact h.cap, by rw [hps]; exact h.room htail, h.cnt⟩

/-- `Checkpoint::persist` keeps `AnchorEnv`: it keeps the cells of its start world, the objects of
the blob partition and links no other object there. -/
theorem persist_anchor
    {p : Partition Storage} {tail : U64} {w : World}
    (hpart : G.part ≠ home.partition) (cp : Checkpoint Storage) (ipb b0 wm : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hhome : ((storeContract n).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b0 wm).metadata)
    (ha : AnchorEnv G p tail w) :
    wp (Checkpoint.persist.closure_0 cp ipb b0 wm)
      { ok := fun _ w' => AnchorEnv G p tail w', panic := True, crash := fun _ => True,
        div := True } w := by
  obtain ⟨x, hx⟩ := ha.cnt
  refine wp_mono (wp_and (persist_files (n := n) hpart cp ipb b0 wm hlive hhome hroom hfit)
    (persist_weakCounter cp ipb b0 wm hlive hroom hfit hx)) ?_ (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)
  rintro r w' ⟨hF, hc⟩
  refine ⟨ha.ps0, ha.cap, ⟨ha.room.1, fun j f hf hn c hcc => ?_⟩, x, hc⟩
  have hin : w.disk.partIdx G.part j := hF.fenced.inside j f hf (.inl ⟨_, hn, rfl⟩)
  have hk := hF.kept j hin
  rw [hf] at hk
  exact ha.room.2 j f hk.symm hn c hcc

/-- A quiet step that keeps room in the tail blob and its objects empty keeps `OpenTail`. -/
theorem OpenTail.step {part : Partition Storage} {p : FixedRecovery.Pending Storage} {tail : U64}
    {w w' : World} (h : OpenTail G part p tail w)
    (hroom : Room G.ps (nmOf G tail) w → Room G.ps (nmOf G tail) w')
    (hempty : Empty (nmOf G tail) w → Empty (nmOf G tail) w') (hq : StepQuiet w w') :
    OpenTail G part p tail w' :=
  ⟨h.page_pos, h.cap, fun hno => hroom (h.room hno), fun hno => hempty (h.empty hno),
    let ⟨x, hx⟩ := h.cnt; ⟨x, hq.cnt hx⟩⟩

/-- `OpenTail` for writers `p'` that hold no writer of the tail only when `p` holds none. -/
theorem OpenTail.sub {part : Partition Storage} {p p' : FixedRecovery.Pending Storage}
    {tail : U64} {w : World} (h : OpenTail G part p tail w)
    (hs : (∀ x ∈ p'.entries, x.1 ≠ tail) → ∀ x ∈ p.entries, x.1 ≠ tail) :
    OpenTail G part p' tail w :=
  ⟨h.page_pos, h.cap, fun hno => h.room (hs hno), fun hno => h.empty (hs hno), h.cnt⟩

/-- `Checkpoint::persist` keeps `OpenTail`: it keeps the weak memory, the objects of the blob
partition and links no other object there. -/
theorem persist_openTail
    {part : Partition Storage} {p : FixedRecovery.Pending Storage}
    {tail : U64} {w : World}
    (hpart : G.part ≠ home.partition) (cp : Checkpoint Storage) (ipb b0 wm : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hhome : ((storeContract n).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b0 wm).metadata)
    (ha : OpenTail G part p tail w) :
    wp (Checkpoint.persist.closure_0 cp ipb b0 wm)
      { ok := fun _ w' => OpenTail G part p tail w', panic := True, crash := fun _ => True,
        div := True } w := by
  obtain ⟨x, hx⟩ := ha.cnt
  refine wp_mono (wp_and (persist_files (n := n) hpart cp ipb b0 wm hlive hhome hroom hfit)
    (persist_weakCounter cp ipb b0 wm hlive hroom hfit hx)) ?_ (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)
  rintro r w' ⟨hF, hc⟩
  have hkf : ∀ (j : Nat) (f : File), w'.disk.files[j]? = some f →
      f.name = some (nmOf G tail) → w.disk.files[j]? = some f := fun j f hf hn => by
    have hin : w.disk.partIdx G.part j := hF.fenced.inside j f hf (.inl ⟨_, hn, rfl⟩)
    have hk := hF.kept j hin
    rw [hf] at hk
    exact hk.symm
  exact ⟨ha.page_pos, ha.cap, fun hno => ⟨(ha.room hno).1, fun j f hf hn c hcc =>
    (ha.room hno).2 j f (hkf j f hf hn) hn c hcc⟩,
    fun hno j f hf hn c hcc => ha.empty hno j f (hkf j f hf hn) hn c hcc, x, hc⟩

/--
`Partition::open_recovery` of the anchor blob `tail`, which has no writer, next to an open
store. Premises: the layout names the blobs of the
partition handle `p` by their eight byte names with its page size, a world at rest, guarded
writers on other blobs, and `AnchorEnv`.

Outcomes. Ok or Err: a world at rest, the store usable with old copies in every crash state,
the writers guarded, and the cells change as `OpenCells` says. Ok: the returned writer is a
writer of the blob, tracked with nothing known, and the id counter of the page cache exists.
Panic: never. Crash: old copies in every crash state, and the writers back their bytes.
Divergence: never.
-/
theorem anchor_open [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hkey : ∀ x : U64, G.key x.toNat = blobKey x)
    (hpart : G.part ≠ home.partition) (p : Partition Storage) (hname : p.name = G.part)
    (hps : (PagedBuild.WriterEnv.pageSizeOf p.page_cache).val.toNat = G.ps)
    (tail : U64) {tl : U64} {c : Nat} {l : List (U64 × Wr Storage)} {w : World}
    (hr : RestH H (· = G.part) home w) (hw : Writers G H tl c l w) (hno : ∀ x ∈ l, x.1 ≠ tail)
    (ha : AnchorEnv G p tail w) :
    wp (Partition.open_recovery.closure_0 p tail)
      { ok := fun r w' => RestH H (· = G.part) home w' ∧ HomeKept n home w w' ∧
          Writers G H tl c l w' ∧ (∀ wa, r = .Ok wa → WrT G H w' wa tail 0) ∧
          OpenCells w r w' ∧ (∀ wa, r = .Ok wa →
            ∃ x : U64, w'.WeakCounter (PagedOpen.OpenEnv.counter p.page_cache).id x)
        panic := False
        crash := fun w' => Old (copiesView home.partition) w w' ∧
          ∀ x ∈ l, CrashSafe (BlobBacked G.ps (nmOf G x.1) (need tl c x.1 x.2)) w'
        div := False } w := by
  obtain ⟨x, hcnt⟩ := ha.cnt
  have hnm : (⟨p.name, Commonware.Std.beBytes 8 tail.toNat⟩ : BlobName) = nmOf G tail := by
    rw [hname, nmOf, hkey]
    rfl
  have hroom : Room (PagedBuild.WriterEnv.pageSizeOf p.page_cache).val.toNat
      ⟨p.name, Commonware.Std.beBytes 8 tail.toNat⟩ w := hnm ▸ ha.room
  have hY : ∀ y ∈ l, ¬ (Request.open p.name (Commonware.Std.beBytes 8 tail.toNat) 0 0).touches
      w.disk y.2.blob.val.id := by
    intro y hy
    rw [hname]
    exact (hw y hy).untouched_open hkey (hno y hy) 0 0
  refine wp_mono (open_recovery_m (n := n) (fun h => hpart h.symm) p hname tail hr ha.ps0
    ha.cap hroom hcnt) ?_ id ?_ id
  · rintro r w' ⟨hk, -, hok, hcells⟩
    refine ⟨hk.rest, hk.home, hw.kept_cells hY hk hcells.1 (outsideW_nil _ _), fun wa he => ?_,
      hcells, fun wa he => ⟨_, (hok wa he).2.2.1⟩⟩
    obtain ⟨hid, -, -, g, f, hat, -⟩ := hok wa he
    rw [hnm, hps] at hat
    exact ⟨hid, g, hat.tracked_zero⟩
  · rintro w' ⟨hk, -⟩
    exact ⟨hk.old, hw.backed_crash hY hk⟩

/-! ## Removes keep room under every name -/

/-- The object a remove leaves at an index: the object there before, with its bytes, under
its name or under none. -/
theorem file_remove_name (t : BlobName → Bool) (f : File) :
    ((f.remove t).name = none ∨ (f.remove t).name = f.name) ∧
      (f.remove t).durable = f.durable ∧ (f.remove t).log = f.log := by
  unfold File.remove
  split
  · split <;> simp
  · split <;> simp
  · simp

theorem file_ghost_name (t : BlobName → Bool) (f : File) :
    ((f.ghost t).name = none ∨ (f.ghost t).name = f.name) ∧
      (f.ghost t).durable = f.durable ∧ (f.ghost t).log = f.log := by
  unfold File.ghost
  split
  · split <;> simp
  · simp

theorem files_completeRemove (d : Disk) (p : String) (name : Option Bytes) (fate : Option Nat)
    (choice : Nat → Nat) (j : Nat) (f : File)
    (hf : (d.completeRemove p name fate choice).2.1.files[j]? = some f) :
    ∃ f0, d.files[j]? = some f0 ∧ (f.name = none ∨ f.name = f0.name) ∧
      f.durable = f0.durable ∧ f.log = f0.log := by
  have hg : ∀ (pick : Nat → Bool),
      (d.ghostFiles (removeTarget p name) pick).files[j]? = some f →
      ∃ f0, d.files[j]? = some f0 ∧ (f.name = none ∨ f.name = f0.name) ∧
        f.durable = f0.durable ∧ f.log = f0.log := by
    intro pick h
    simp only [Disk.ghostFiles, List.getElem?_mapIdx] at h
    cases h0 : d.files[j]? with
    | none => simp [h0] at h
    | some f0 =>
      simp only [h0, Option.map_some, Option.some.injEq] at h
      subst h
      refine ⟨f0, rfl, ?_⟩
      split
      · exact file_ghost_name _ f0
      · simp
  have hm : (d.mapFiles (File.remove (removeTarget p name))).files[j]? = some f →
      ∃ f0, d.files[j]? = some f0 ∧ (f.name = none ∨ f.name = f0.name) ∧
        f.durable = f0.durable ∧ f.log = f0.log := by
    intro h
    simp only [Disk.mapFiles, List.getElem?_map] at h
    cases h0 : d.files[j]? with
    | none => simp [h0] at h
    | some f0 =>
      simp only [h0, Option.map_some, Option.some.injEq] at h
      subst h
      exact ⟨f0, rfl, file_remove_name _ f0⟩
  have hid : d.files[j]? = some f → ∃ f0, d.files[j]? = some f0 ∧
      (f.name = none ∨ f.name = f0.name) ∧ f.durable = f0.durable ∧ f.log = f0.log :=
    fun h => ⟨f, h, .inr rfl, rfl, rfl⟩
  unfold Disk.completeRemove at hf
  repeat' split at hf
  all_goals first
    | exact hid hf
    | exact hm (by simpa [Disk.addPart, Disk.dropPart, apply_ite Disk.files] using hf)
    | exact hg _ (by simpa [Disk.addPart, Disk.dropPart, apply_ite Disk.files] using hf)

/-- A remove keeps the objects under every name empty. -/
theorem empty_after_remove {nm : BlobName} {w : World} (p : String) (name : Option Bytes)
    (h : Empty nm w) : Empty nm (w.after (.remove p name)) := by
  intro j f hf hn c hc
  obtain ⟨f0, hf0, hn0, hd, hl⟩ := files_completeRemove w.disk p name
    (World.fateOf (w.tape w.pos)) (fun i => w.tape (w.pos + 1 + i)) j f hf
  have hn0' : f0.name = some nm := by
    rcases hn0 with h0 | h0
    · rw [hn] at h0
      cases h0
    · rw [← h0]
      exact hn
  rw [hd, hl] at hc
  exact h j f0 hf0 hn0' c hc

/-- A remove keeps room for one more page under every name. -/
theorem room_after_remove {ps : Nat} {nm : BlobName} {w : World} (p : String)
    (name : Option Bytes) (h : Room ps nm w) : Room ps nm (w.after (.remove p name)) := by
  refine ⟨h.1, fun j f hf hn c hc => ?_⟩
  obtain ⟨f0, hf0, hn0, hd, hl⟩ := files_completeRemove w.disk p name
    (World.fateOf (w.tape w.pos)) (fun i => w.tape (w.pos + 1 + i)) j f hf
  have hn0' : f0.name = some nm := by
    rcases hn0 with h0 | h0
    · rw [hn] at h0
      cases h0
    · rw [← h0]
      exact hn
  rw [hd, hl] at hc
  exact h.2 j f0 hf0 hn0' c hc

end Commonware.Proofs.FixedJournal.R3R
