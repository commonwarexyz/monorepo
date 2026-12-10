import Commonware.Proofs.FixedJournalLawsRealOpsRest

/-!
# Law fields at the model storage for a store that is already open

`RestJ J home` (`FixedJournalLawsRealOps.lean`) tracks a fixed set `J` of journal handle
ids. The handle that an open returns is not in it, so the guard of `RepairLaws.open_blob_spec`
cannot be `JBlob J`. This file tracks the other side: a fixed set `H` of ids that holds
every object of the partition of `home`.

```text
 RestH H BlobPart home w   nothing pending, fresh tickets, linksAgree, well formed disk
                           every object of home.partition has its id in H        HomeIn
                           every id in H names an object that exists and is in
                           no blob partition                                     OutOf
 JBlobH H b                the id of handle b is not in H
```

`OutOf` is kept by every run. `HomeIn` is kept by every request that is not an open in
the partition of `home`: the steps of the blob layer, a close, and a commit of the store
(`sync_calm_rest`). An open of the store may create its two blobs, so `OpenRest` is not a
theorem for `RestH`. It fits the paths that start with an open store: the repair.

A caller gets `RestH` in any world at rest with `H` the ids of the objects of the
partition of `home` (`RestH.init`). A handle the caller starts with has `JBlobH` when its
object is not in that partition. A handle that an open of a blob partition returns has it
with no further premise (`opened_notH`).
-/

namespace Commonware.Proofs.FixedJournal.RealOps

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open commonware_storage.metadata (Config)

/-! ## The two disk predicates -/

/-- Every object of partition `P` has its id in `H`. -/
def HomeIn (H : Nat → Prop) (P : String) (d : Disk) : Prop :=
  ∀ i f, d.files[i]? = some f → f.inPart P → H i

/-- A request that is not an open in `P` adds no object to `P`. -/
theorem homeIn_complete {H : Nat → Prop} {P : String} {d : Disk} (h : HomeIn H P d)
    (req : Request) (mark : Nat) (fate : Option Nat) (inflight : List Request)
    (choice : Nat → Nat) (hreq : ∀ n vlo vhi, req ≠ .open P n vlo vhi) :
    HomeIn H P (d.complete req mark fate inflight choice).2.1 := by
  intro i f' hf' hin
  rcases (d.complete_evolves req mark fate inflight choice).backward hf' with
    ⟨f, hf, hs⟩ | ⟨-, hg⟩
  · exact h i f hf (hs.inPart_back hin)
  · obtain ⟨p, n, vlo, vhi, rfl, hgn, hgl⟩ := hg.name
    exfalso
    rcases hin with ⟨m, hm, hp⟩ | ⟨m, hl, hp⟩
    · rw [hgn] at hm
      cases hm
      exact hreq n vlo vhi (congrArg (fun q => Request.open q n vlo vhi) hp)
    · rcases hgl with h1 | h1
      · rw [h1] at hl
        cases hl
      · rw [h1] at hl
        cases hl
        exact hreq n vlo vhi (congrArg (fun q => Request.open q n vlo vhi) hp)

theorem keptByBlobOps_homeIn (H : Nat → Prop) (P : String) : KeptByBlobOps (HomeIn H P) :=
  fun _ req mark fate inflight choice hreq h =>
    homeIn_complete h req mark fate inflight choice fun n vlo vhi => hreq P n vlo vhi

/-- Every id in `H` names an object that exists and is in no partition of `T`. -/
def OutOf (H : Nat → Prop) (T : String → Prop) (d : Disk) : Prop :=
  ∀ i, H i → ∃ f, d.files[i]? = some f ∧ ∀ P, T P → ¬ f.inPart P

/-- No request moves an object into a partition, so every run keeps `OutOf`. -/
theorem diskStable_outOf (H : Nat → Prop) (T : String → Prop) : DiskStable (OutOf H T) := by
  intro d req mark fate inflight choice h i hi
  obtain ⟨f, hf, hn⟩ := h i hi
  rcases d.complete_evolves req mark fate inflight choice with hp | ⟨D₀, g, hp, hfiles, -⟩
  · obtain ⟨f', hf', hs⟩ := (hp i).1 f hf
    exact ⟨f', hf', fun P hP hin => hn P hP (hs.inPart_back hin)⟩
  · obtain ⟨f', hf', hs⟩ := (hp i).1 f hf
    refine ⟨f', ?_, fun P hP hin => hn P hP (hs.inPart_back hin)⟩
    rw [hfiles, List.getElem?_append_left (List.getElem?_eq_some_iff.mp hf').1]
    exact hf'

/-! ## Worlds at rest -/

variable {N : Nat} {H : Nat → Prop} {BlobPart : String → Prop} {home : Config Unit} {w : World}

/--
The world is at rest for a journal whose checkpoint store is open: nothing is pending,
tickets are fresh, the disk is well formed, every object of the partition of `home` has
its id in `H`, and every id in `H` names an object that exists and is in no blob partition.
-/
structure RestH (H : Nat → Prop) (BlobPart : String → Prop) (home : Config Unit) (w : World) :
    Prop where
  rest : LawsW.Rest w
  wf : w.disk.WellFormed
  homeIn : HomeIn H home.partition w.disk
  outOf : OutOf H BlobPart w.disk

/-- `b` is a handle of a journal blob: its id is not in `H`. -/
def JBlobH (H : Nat → Prop) (b : SBlob Storage) : Prop := ¬ H b.id

theorem RestH.restJ (h : RestH H BlobPart home w) : RestJ (fun _ => False) home w :=
  ⟨h.rest, h.wf, fun _ hf => hf.elim⟩

/-- A world at rest is `RestH` with `H` the ids of the objects of the partition of `home`,
when that partition is no blob partition. -/
theorem RestH.init (hr : LawsW.Rest w) (hwf : w.disk.WellFormed)
    (hhome : ¬ BlobPart home.partition) :
    RestH (w.disk.partIdx home.partition) BlobPart home w := by
  refine ⟨hr, hwf, fun i f hf hin => ⟨f, hf, hin⟩, ?_⟩
  rintro i ⟨f, hf, hin⟩
  refine ⟨f, hf, fun P hP hin' => hhome ?_⟩
  rw [← hr.links.inPart_unique hf hin hin']
  exact hP

/-- `RestH` holds in the world after a request that is not an open in the partition of
`home` was issued and awaited. -/
theorem RestH.after (h : RestH H BlobPart home w) (req : Request)
    (hreq : ∀ n vlo vhi, req ≠ .open home.partition n vlo vhi) :
    RestH H BlobPart home (w.after req) :=
  ⟨h.rest.after req, diskStable_wellFormed _ _ _ _ _ _ h.wf,
    homeIn_complete h.homeIn _ _ _ _ _ hreq, diskStable_outOf H BlobPart _ _ _ _ _ _ h.outOf⟩

/-- A step that is proved for `RestJ` with no handle id and that names its request is a
step for `RestH`, when the request is not an open in the partition of `home`. -/
theorem upgrade {α : Type} {m : M α} {Lr Lc : World → World → Prop} {req : Request}
    {ok : α → World → Prop} (hr : RestH H BlobPart home w)
    (hreq : ∀ n vlo vhi, req ≠ .open home.partition n vlo vhi)
    (hat : ∀ a w', ok a w' → w' = w.after req)
    (h : wp m (stepPost2 (AtRest (RestJ (fun _ => False) home) Lr) Lc w ok) w) :
    wp m (stepPost2 (AtRest (RestH H BlobPart home) Lr) Lc w ok) w := by
  refine wp_mono h ?_ False.elim (fun _ h => h) False.elim
  rintro a w' ⟨⟨hl, -⟩, hok⟩
  have he := hat a w' hok
  subst he
  exact ⟨⟨hl, hr.after req hreq⟩, hok⟩

/-- `RestH` holds in the world after the drop of a blob handle. -/
theorem RestH.closed (h : RestH H BlobPart home w) (id : Nat) :
    RestH H BlobPart home (w.closed id) := by
  have ha := h.after (.close id) fun _ _ _ he => by cases he
  refine ⟨h.rest.closed id, ?_, ?_, ?_⟩ <;> rw [World.closed_disk_eq_after]
  · exact ha.wf
  · exact ha.homeIn
  · exact ha.outOf

/-- `upgrade` for a step that returns in `w.closed id`: the drop of a blob handle. -/
theorem upgrade_closed {α : Type} {m : M α} {Lr Lc : World → World → Prop} {id : Nat}
    {ok : α → World → Prop} (hr : RestH H BlobPart home w)
    (hat : ∀ a w', ok a w' → w' = w.closed id)
    (h : wp m (stepPost2 (AtRest (RestJ (fun _ => False) home) Lr) Lc w ok) w) :
    wp m (stepPost2 (AtRest (RestH H BlobPart home) Lr) Lc w ok) w := by
  refine wp_mono h ?_ False.elim (fun _ h => h) False.elim
  rintro a w' ⟨⟨hl, -⟩, hok⟩
  have he := hat a w' hok
  subst he
  exact ⟨⟨hl, hr.closed id⟩, hok⟩

/-- The handle that an open of a blob of a blob partition returns is not in `H`. -/
theorem opened_notH {w' : World} (hr : RestH H BlobPart home w') {p : String}
    (hb : BlobPart p) {key : Array U8} {r : RRes (SBlob Storage × U64)}
    (ho : Opened p key r w') (h : SBlob Storage) (sz : U64) (he : r = .Ok (h, sz)) :
    JBlobH H h := by
  intro hH
  obtain ⟨f, hf, hn, -, -⟩ := ho h sz he
  obtain ⟨g, hg, hout⟩ := hr.outOf _ hH
  rw [hf] at hg
  cases hg
  exact hout p hb (.inl ⟨_, hn, rfl⟩)

/-! ## Fields of `ClearLaws` -/

/-- `ClearLaws.remove_spec` (`key = none`) and the remove of one blob, for `RestH`. -/
theorem remove_h (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String)
    (key : Option (Array U8)) (w : World) (hr : RestH H BlobPart home w) (hb : BlobPart name) :
    wp (do let f ← (journalOps Storage).remove ctx name key; Future.await f)
      (stepPost2 (AtRest (RestH H BlobPart home) (HomeKept N home))
        (Old (copiesView home.partition)) w fun _ _ => True) w :=
  step_mono2 (upgrade hr (fun _ _ _ h => by cases h) (fun _ _ h => h)
    (remove_la hhome ctx name key w hr.restJ hb)) (fun _ h => h) (fun _ h => h)
    (fun _ _ _ => trivial)

/-- `Storage::open` of a blob of a blob partition, for `RestH`: `open_la` with a world at
rest for the open store on return. -/
theorem open_h (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String)
    (key : Array U8) (w : World) (hr : RestH H BlobPart home w) (hb : BlobPart name) :
    wp (do let f ← (journalOps Storage).openBlob ctx name key; Future.await f)
      (stepPost2 (AtRest (RestH H BlobPart home) (HomeKept N home))
        (Old (copiesView home.partition)) w fun r w' =>
          w' = w.after (.open name key 0 0) ∧ Opened name key r w') w :=
  upgrade hr (fun _ _ _ h => hhome ((Request.open.inj h).1 ▸ hb)) (fun _ _ h => h.1)
    (open_la hhome ctx name key w hr.restJ hb)

/-- `ClearLaws.open_spec` for `RestH`. -/
theorem open_spec_h (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String)
    (key : Array U8) (w : World) (hr : RestH H BlobPart home w) (hb : BlobPart name) :
    wp (do let f ← (journalOps Storage).openBlob ctx name key; Future.await f)
      (stepPost2 (AtRest (RestH H BlobPart home) (HomeKept N home))
        (Old (copiesView home.partition)) w fun _ _ => True) w :=
  step_mono2 (open_h hhome ctx name key w hr hb) (fun _ h => h) (fun _ h => h)
    (fun _ _ _ => trivial)

variable (Backed : Disk → U64 → Prop)

/-- `ClearLaws.drop_ctx` for `RestH`. -/
theorem drop_ctx_h (x : Storage) (w : World) (hr : RestH H BlobPart home w) :
    wp ((journalOps Storage).drop x) (stepPost2 (AtRest (RestH H BlobPart home)
      (HomeStep N home Backed)) (QuietStep home Backed) w
        fun _ _ => True) w := by
  show wp (pure ()) _ w
  rw [wp_pure]
  exact ⟨⟨HomeStep.refl N home Backed w, hr⟩, trivial⟩

/-- `ClearLaws.drop_blob` for `RestH`, for every backing predicate. -/
theorem drop_blob_h (x : SBlob Storage) (w : World) (hr : RestH H BlobPart home w) :
    wp ((journalOps Storage).drop x) (stepPost2 (AtRest (RestH H BlobPart home)
      (QuietStep home Backed)) (QuietStep home Backed) w
        fun _ _ => True) w :=
  step_mono2 (upgrade_closed hr (fun _ _ h => h)
    (drop_blob_at Backed x w hr.restJ)) (fun _ h => h) (fun _ h => h) (fun _ _ _ => trivial)

/-- `ClearLaws.drop_jblob` for `RestH`, for every backing predicate: the destructor of a
handle whose id is not in `H` keeps every store opened with `home` usable. -/
theorem drop_jblob_h (x : SBlob Storage) (w : World) (hr : RestH H BlobPart home w)
    (hx : JBlobH H x) :
    wp ((journalOps Storage).drop x) (stepPost2 (AtRest (RestH H BlobPart home)
      (HomeStep N home Backed)) (QuietStep home Backed) w
        fun _ _ => True) w := by
  have hin : LawsW.BlobIn (fun P => P ≠ home.partition) w.disk x := by
    intro g hg P hP hPe
    subst hPe
    exact hx (hr.homeIn _ g hg hP)
  exact step_mono2 (upgrade_closed hr (fun _ _ h => h)
    (drop_blobIn Backed x w hr.restJ hin)) (fun _ h => h) (fun _ h => h)
    (fun _ _ _ => trivial)

/-! ## Fields of `RepairLaws` in the reading of `repair_order` -/

variable (G : Guards Storage)

/-- `RepairLaws.remove_blob_spec` for `RestH`, for every guard. -/
theorem remove_blob_spec_h (hhome : ¬ BlobPart home.partition) (ctx : Storage)
    (name : String) (b : U64) (w : World) (hr : RestH H BlobPart home w) (hb : BlobPart name)
    (_ : G.remove b) :
    wp (do let f ← (journalOps Storage).remove ctx name (some (blobKey b)); Future.await f)
      (stepPost2 (AtRest (RestH H BlobPart home) (HomeKept N home))
        (Old (copiesView home.partition)) w fun _ _ => True) w :=
  remove_h hhome ctx name (some (blobKey b)) w hr hb

/--
`RepairLaws.open_blob_spec` for `RestH`, for guards that hold of every handle whose id is
not in `H` (`Guards.journal (JBlobH H) JWr` is one). The handle an open of a blob partition
returns is a journal handle: its object is in a blob partition, and no id in `H` names such
an object.
-/
theorem open_blob_spec_h (hG : ∀ h b, JBlobH H h → G.blob h b)
    (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String) (b : U64) (w : World)
    (hr : RestH H BlobPart home w) (hb : BlobPart name) (_ : G.open b) :
    wp (do let f ← (journalOps Storage).openBlob ctx name (blobKey b); Future.await f)
      (stepPost2 (AtRest (RestH H BlobPart home) (HomeKept N home))
        (Old (copiesView home.partition)) w fun r _ => ∀ h sz, r = .Ok (h, sz) → G.blob h b)
      w := by
  refine wp_mono (open_h (N := N) hhome ctx name (blobKey b) w hr hb) ?_ False.elim (fun _ h => h)
    False.elim
  rintro r w' ⟨⟨hl, hr'⟩, -, ho⟩
  exact ⟨⟨hl, hr'⟩, fun h sz he => hG h b (opened_notH hr' hb ho h sz he)⟩

/-- A step on a cell keeps a world at rest for an open store: `RestH` reads the requests,
the tickets and the disk, never a cell. -/
theorem RestH.setCell (h : RestH H BlobPart home w) (i : Nat) (s : CellSlot) :
    RestH H BlobPart home (w.setCell i s) :=
  ⟨⟨by simpa using h.rest.idle, ArcBlob.fresh_setCell h.rest.fresh i s,
    by simpa using h.rest.links⟩, by simpa using h.wf, by simpa using h.homeIn,
    by simpa using h.outOf⟩

/-- `RepairLaws.drop_blob_spec` for `RestH`, for guards that give `JBlobH` of the blob of
a guarded writer (`Guards.journal (JBlobH H) JWr` is one). The release of a reference is a
step on the count cell. At the last one the blob handle is dropped (`drop_jblob_h`).
Premise `ha`: the count cell holds a reference. -/
theorem drop_blob_spec_h (hG : ∀ wr b, G.writer wr b → JBlobH H wr.blob.val) (wr : Wr Storage)
    (b : U64) (w : World) (hr : RestH H BlobPart home w) (hg : G.writer wr b)
    (ha : wr.blob.Alive w) :
    wp ((journalOps Storage).drop wr.blob) (stepPost2 (AtRest (RestH H BlobPart home)
      (HomeKept N home)) (Old (copiesView home.partition)) w fun _ _ => True) w := by
  -- The count step leaves the partition of the checkpoint store alone: the disk and the
  -- replies are the same, and every crash state is one from before.
  have hk : ∀ s : CellSlot, HomeKept N home w (w.setCell wr.blob.strong.id s) := fun s =>
    ⟨⟨Disk.SameOn.refl _ _, fun _ _ h => by simpa [World.reply?] using h⟩,
      fun d' hd => ⟨d', by rwa [ArcBlob.crashStates_setCell] at hd, rfl⟩⟩
  change wp (core.mem.drop_glue wr.blob) _ w
  rw [Std.Arc.drop_glue_eq]
  refine Std.Arc.wp_drop_alive wr.blob ha _ (fun n l _ _ => ?_) (fun n l _ _ => ?_)
  · exact wp_mono (drop_jblob_h (fun _ _ => True) wr.blob.val _ (hr.setCell _ _) (hG wr b hg))
      (fun _ _ h => ⟨⟨(hk _).trans h.1.1.1, h.1.2⟩, trivial⟩) False.elim
      (fun _ h => Real.Old.trans (hk _).2 h.1) False.elim
  · exact ⟨⟨hk _, hr.setCell _ _⟩, trivial⟩

/-! ## A commit -/

/--
`CommitRest` for `RestH` at the extracted store on the model storage, with no hypothesis:
a commit of a live handle returns in a world at rest for the open store, with Ok or with
an error. A commit opens no blob, so it adds no object to the partition of `home`.
-/
theorem commitRest_h
    (H : Nat → Prop) (BlobPart : String → Prop) (home : Config Unit) :
    CommitRest (storeContract N) home (RestH H BlobPart home) := by
  intro s w hl _ hroom hfit hr
  have h := wp_with_stable (stable_of_diskStable (diskStable_outOf H BlobPart)) hr.outOf
    (wp_with_stable stable_wellFormed hr.wf (wp_with_stable stable_linksAgree hl.2
      (sync_calm_rest (keptByBlobOps_homeIn H home.partition)
        writeRule hl.1 hr.rest.idle hroom hfit hr.homeIn)))
  refine wp_mono h ?_ (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro r w' ⟨⟨⟨⟨hi, hf, hin⟩, hla⟩, hwf⟩, hout⟩
  exact ⟨⟨hi, hf, hla⟩, hwf, hin, hout⟩

end Commonware.Proofs.FixedJournal.RealOps
