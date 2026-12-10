import Commonware.Proofs.FixedJournalLawsWriterLive
import Commonware.Proofs.FixedJournalLawsFrame
import Commonware.Proofs.FixedJournalRepairEnv
import Commonware.Glue.Closure

/-!
# Fields of the law bundles of the fixed journal at the model storage

`ClearLaws` and `RepairLaws` (`FixedJournalEnv.lean`, `FixedJournalRepairEnv.lean`) state
what the recovery proofs assume of the operations they call. This file proves the fields
about the storage context and its blob handles, for the model storage, the store contract
`storeContract N` and the operations `journalOps Storage`. Each theorem has the statement of the
field, so it is the field proof of an instance.

```text
 RestJ J home w     nothing pending, fresh tickets, linksAgree       LawsW.Rest
                    the disk is well formed                          close_quiet needs it
                    every handle id in J names an object that
                    exists and is not in the partition of home       NotIn, kept by every run
 JBlob J b          the id of handle b is in J

 field                        theorem                 premise
 ClearLaws.remove_spec        remove_spec_la          home.partition is no blob partition
 ClearLaws.open_spec          open_spec_la            the same
 ClearLaws.drop_ctx           drop_ctx_la             none
 ClearLaws.drop_blob          drop_blob_la            none, every Backed
 ClearLaws.drop_jblob         drop_jblob_la           none, every Backed
 RepairLaws.remove_blob_spec  remove_blob_spec_la     home.partition is no blob partition
 RepairLaws.open_blob_spec    open_blob_spec_la       the same, and a guard that every handle has
 RepairLaws.drop_blob_spec    drop_blob_spec_la       the guard of a writer gives JBlob, and the
                                                      count of its Arc holds a reference
```

`J` is a set of handle ids that the caller fixes before the run. A handle is in it only
if its object exists when the run starts: the handles of the pending writers. The handle
that an open returns during the run has a new id, so no fixed `J` holds it. What is true
of it is a fact about the world it is returned in (`Opened`, `Opened.notIn`), and
`drop_notIn` drops a handle from that fact. `FixedJournalLawsRealOpsHome.lean` has a
second world predicate, for a store that is already open, whose guard holds of every
handle an open returns.

`remove_la`, `open_la`, `drop_blob_at` and `drop_blobIn` are the same steps with the name
of the world they return in.
-/

namespace Commonware.Proofs.FixedJournal.RealOps

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open commonware_storage.metadata (Config)

/-! ## Objects outside a partition -/

/-- The object behind handle id `i` exists and is not an object of partition `P`. -/
def NotIn (P : String) (d : Disk) (i : Nat) : Prop :=
  ∃ f, d.files[i]? = some f ∧ ¬ f.inPart P

/-- An object that is not in `P` never becomes an object of `P`: no request renames an
object, and an open of a missing name makes a new object. -/
theorem diskStable_notIn (P : String) (J : Nat → Prop) :
    DiskStable fun d => ∀ i, J i → NotIn P d i := by
  intro d req mark fate inflight choice h i hi
  obtain ⟨f, hf, hn⟩ := h i hi
  rcases d.complete_evolves req mark fate inflight choice with hp | ⟨D₀, g, hp, hfiles, -⟩
  · obtain ⟨f', hf', hs⟩ := (hp i).1 f hf
    exact ⟨f', hf', fun hin => hn (hs.inPart_back hin)⟩
  · obtain ⟨f', hf', hs⟩ := (hp i).1 f hf
    refine ⟨f', ?_, fun hin => hn (hs.inPart_back hin)⟩
    rw [hfiles, List.getElem?_append_left (List.getElem?_eq_some_iff.mp hf').1]
    exact hf'

/-! ## Worlds at rest -/

variable {N : Nat} {J : Nat → Prop} {home : Config Unit} {w : World}

/--
The world is at rest for the journal whose checkpoint store has the configuration `home`:
nothing is pending, tickets are fresh, the disk is well formed, and every handle id in `J`
names an object that exists and is not in the partition of `home`.
-/
structure RestJ (J : Nat → Prop) (home : Config Unit) (w : World) : Prop where
  rest : LawsW.Rest w
  wf : w.disk.WellFormed
  out : ∀ i, J i → NotIn home.partition w.disk i

/-- `b` is a handle of a journal blob: its id is in `J`. -/
def JBlob (J : Nat → Prop) (b : SBlob Storage) : Prop := J b.id

/-- The part of `RestJ` that every run keeps, wherever it stops. -/
def Kept (J : Nat → Prop) (home : Config Unit) (w : World) : Prop :=
  w.disk.WellFormed ∧ ∀ i, J i → NotIn home.partition w.disk i

theorem stable_kept (J : Nat → Prop) (home : Config Unit) : Stable (Kept J home) :=
  stable_of_diskStable (P := fun d => d.WellFormed ∧ ∀ i, J i → NotIn home.partition d i)
    fun d req mark fate inflight choice h =>
      ⟨diskStable_wellFormed d req mark fate inflight choice h.1,
        diskStable_notIn home.partition J d req mark fate inflight choice h.2⟩

theorem RestJ.kept (h : RestJ J home w) : Kept J home w := ⟨h.wf, h.out⟩

theorem RestJ.of_kept (hr : LawsW.Rest w) (hk : Kept J home w) : RestJ J home w :=
  ⟨hr, hk.1, hk.2⟩

/-- With no handle id to track, a world at rest with a well formed disk is `RestJ`. -/
theorem RestJ.empty (hr : LawsW.Rest w) (hwf : w.disk.WellFormed) :
    RestJ (fun _ => False) home w := ⟨hr, hwf, fun _ h => h.elim⟩

/-! ## From the facts about the model storage to the shape of the bundles -/

/--
A step that touches only partitions in `T`, in the shape of the law bundles. When the
partition of `home` is outside `T`, a return keeps the stores opened with `home` usable and
hands back a world at rest, and every crash state shows old store copies of `home`.
-/
theorem foreign_home {α : Type} {m : M α} {T : String → Prop} {okp : α → World → Prop}
    (hhome : ¬ T home.partition) (hr : RestJ J home w)
    (h : wp m (LawsW.stepPost2 (LawsW.ForeignKept T) (LawsW.ForeignCrash T) w okp) w) :
    wp m (stepPost2 (AtRest (RestJ J home) (HomeKept N home))
      (Old (copiesView home.partition)) w okp) w := by
  refine wp_mono (wp_with_stable (stable_kept J home) hr.kept h) ?_ False.elim ?_ False.elim
  · rintro a w' ⟨⟨hk, hok⟩, hinv⟩
    exact ⟨⟨⟨⟨hk.2.2.2.1 home.partition hhome, hk.2.2.2.2⟩, hk.2.1 home.partition hhome⟩,
      RestJ.of_kept hk.2.2.1 hinv⟩, hok⟩
  · rintro w' ⟨hc, -⟩
    exact hc home.partition hhome

variable {BlobPart : String → Prop}

/--
`Storage::remove` of a blob or of a whole partition `name`, awaited, at the model storage.
It does not panic and does not diverge. A return keeps every store opened with `home`
usable and hands back a world at rest, the world `w.after` of the request. Wherever it
stops, every crash state shows entries of `home` that a crash state before showed. It
assumes that `name` is a blob partition, that the partition of `home` is not one, and a
world at rest.
-/
theorem remove_la (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String)
    (key : Option (Array U8)) (w : World) (hr : RestJ J home w) (hb : BlobPart name) :
    wp (do let f ← (journalOps Storage).remove ctx name key; Future.await f)
      (stepPost2 (AtRest (RestJ J home) (HomeKept N home))
        (Old (copiesView home.partition)) w fun _ w' => w' = w.after (.remove name key)) w :=
  step_mono2 (foreign_home hhome hr (LawsW.remove_foreign ctx name key hb hr.rest))
    (fun _ h => h) (fun _ h => h) (fun _ _ h => h.1)

/-- `ClearLaws.remove_spec` at the model storage: `remove_la` for a whole partition. -/
theorem remove_spec_la (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String)
    (w : World) (hr : RestJ J home w) (hb : BlobPart name) :
    wp (do let f ← (journalOps Storage).remove ctx name none; Future.await f)
      (stepPost2 (AtRest (RestJ J home) (HomeKept N home))
        (Old (copiesView home.partition)) w fun _ _ => True) w :=
  step_mono2 (remove_la hhome ctx name none w hr hb) (fun _ h => h) (fun _ h => h)
    (fun _ _ _ => trivial)

/-! ## Open -/

/-- What an Ok result of `Storage::open` of the blob `key` of partition `p` says about the
world it is returned in: the handle names an object that is linked under that name, with a
settled link, and holds its lease. -/
def Opened (p : String) (key : Array U8) (r : RRes (SBlob Storage × U64)) (w' : World) :
    Prop :=
  ∀ h sz, r = .Ok (h, sz) → ∃ f, w'.disk.files[h.id]? = some f ∧ f.name = some ⟨p, key⟩ ∧
    f.link = .settled ∧ f.lease = .held

/-- The object an open of a blob of `p` returns is not an object of another partition. -/
theorem Opened.notIn {p : String} {key : Array U8} {r : RRes (SBlob Storage × U64)}
    {w' : World} (ho : Opened p key r w') {P : String} (hP : p ≠ P) (h : SBlob Storage)
    (sz : U64) (hr : r = .Ok (h, sz)) : NotIn P w'.disk h.id := by
  obtain ⟨f, hf, hn, hl, -⟩ := ho h sz hr
  refine ⟨f, hf, ?_⟩
  rintro (⟨n, hn', rfl⟩ | ⟨n, hl', -⟩)
  · rw [hn] at hn'
    cases hn'
    exact hP rfl
  · rw [hl] at hl'
    cases hl'

theorem opened_of_reply {p : String} {key : Array U8} {r0 : Res (Blob × Nat × Nat)}
    (h0 : (w.completion (.open p key 0 0)).1 = .opened r0) :
    Opened p key (LawsW.openedAs r0) (w.after (.open p key 0 0)) := by
  intro h sz hr
  cases r0 with
  | Err e => cases hr
  | Ok x =>
    obtain ⟨b, size, v⟩ := x
    have hb : b = h := congrArg Prod.fst (core.result.Result.Ok.inj hr)
    subst hb
    have hc : w.disk.complete (.open p key 0 0) (w.disk.mark (.open p key 0 0))
        (World.fateOf (w.tape w.pos)) [] (fun j => w.tape (w.pos + 1 + j)) =
        (.opened (.Ok (b, size, v)), (w.completion (.open p key 0 0)).2.1,
          (w.completion (.open p key 0 0)).2.2) := by
      rw [← h0]
      rfl
    obtain ⟨-, -, f, hf, hn, -, -, -, -, -, hl, -, hlease⟩ := complete_open_ok hc
    exact ⟨f, hf, hn, hl, hlease⟩

/--
`Storage::open` of the blob `key` of partition `name`, awaited, at the model storage. It
does not panic and does not diverge. A return keeps every store opened with `home` usable
and hands back a world at rest, and an Ok result is a handle of an object linked under that
name in that world (`Opened`). Wherever it stops, every crash state shows entries of `home`
that a crash state before showed. It assumes that `name` is a blob partition, that the
partition of `home` is not one, and a world at rest.
-/
theorem open_la (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String)
    (key : Array U8) (w : World) (hr : RestJ J home w) (hb : BlobPart name) :
    wp (do let f ← (journalOps Storage).openBlob ctx name key; Future.await f)
      (stepPost2 (AtRest (RestJ J home) (HomeKept N home))
        (Old (copiesView home.partition)) w fun r w' =>
          w' = w.after (.open name key 0 0) ∧ Opened name key r w') w := by
  refine step_mono2 (foreign_home hhome hr (LawsW.open_foreign ctx name key hb hr.rest))
    (fun _ h => h) (fun _ h => h) ?_
  rintro r w' ⟨rfl, r0, h0, rfl⟩
  exact ⟨rfl, opened_of_reply h0⟩

/-- `ClearLaws.open_spec` at the model storage: `open_la` without the fact about the
handle. -/
theorem open_spec_la (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String)
    (key : Array U8) (w : World) (hr : RestJ J home w) (hb : BlobPart name) :
    wp (do let f ← (journalOps Storage).openBlob ctx name key; Future.await f)
      (stepPost2 (AtRest (RestJ J home) (HomeKept N home))
        (Old (copiesView home.partition)) w fun _ _ => True) w :=
  step_mono2 (open_la hhome ctx name key w hr hb) (fun _ h => h) (fun _ h => h)
    (fun _ _ _ => trivial)

/-! ## Destructors -/

variable (Backed : Disk → U64 → Prop)

/-- `ClearLaws.drop_ctx` at the model storage: the context holds no resource, so its
destructor does nothing. -/
theorem drop_ctx_la (x : Storage) (w : World) (hr : RestJ J home w) :
    wp ((journalOps Storage).drop x) (stepPost2 (AtRest (RestJ J home)
      (HomeStep N home Backed)) (QuietStep home Backed) w
        fun _ _ => True) w := by
  show wp (pure ()) _ w
  rw [wp_pure]
  exact ⟨⟨HomeStep.refl N home Backed w, hr⟩, trivial⟩

/-- A step that adds no crash state is a quiet step, for every backing predicate. -/
theorem quiet_of_crashSub {w' : World} (h : LawsW.CrashSub w w') :
    QuietStep home Backed w w' :=
  ⟨h.old _, h.backedKept Backed⟩

/--
`ClearLaws.drop_blob` at the model storage, for every backing predicate. The destructor of
a blob handle is a close. It does not panic and does not diverge, it returns in a world at
rest, and every crash state after it is a crash state from before. It cannot die. The handle
may be one of the checkpoint store. The world it returns in is `w.closed` of the handle. It
assumes a world at rest.
-/
theorem drop_blob_at (x : SBlob Storage) (w : World) (hr : RestJ J home w) :
    wp ((journalOps Storage).drop x) (stepPost2 (AtRest (RestJ J home)
      (QuietStep home Backed)) (QuietStep home Backed) w
        fun _ w' => w' = w.closed x.id) w := by
  have hq := wp_with_stable (stable_kept J home) hr.kept
    (LawsW.close_quiet x hr.rest.idle hr.rest.fresh hr.wf)
  refine wp_mono hq ?_ False.elim ?_ False.elim
  · rintro _ w' ⟨⟨hs, rfl⟩, hk⟩
    exact ⟨⟨quiet_of_crashSub Backed hs, RestJ.of_kept (hr.rest.closed _) hk⟩, rfl⟩
  · rintro w' ⟨hs, -⟩
    exact quiet_of_crashSub Backed hs

/-- `ClearLaws.drop_blob` at the model storage, for every backing predicate: `drop_blob_at`
without the name of the world. -/
theorem drop_blob_la (x : SBlob Storage) (w : World) (hr : RestJ J home w) :
    wp ((journalOps Storage).drop x) (stepPost2 (AtRest (RestJ J home)
      (QuietStep home Backed)) (QuietStep home Backed) w
        fun _ _ => True) w :=
  step_mono2 (drop_blob_at Backed x w hr) (fun _ h => h) (fun _ h => h) (fun _ _ _ => trivial)

/--
The destructor of a handle whose object, if it exists, is not in the partition of `home`,
at the model storage. It is `drop_blob_at` and on return it also keeps every store opened
with `home` usable. The premise is about the disk of the world of the drop.
-/
theorem drop_blobIn (x : SBlob Storage) (w : World) (hr : RestJ J home w)
    (hin : LawsW.BlobIn (fun P => P ≠ home.partition) w.disk x) :
    wp ((journalOps Storage).drop x) (stepPost2 (AtRest (RestJ J home)
      (HomeStep N home Backed)) (QuietStep home Backed) w
        fun _ w' => w' = w.closed x.id) w := by
  have hf := foreign_home (N := N) (J := J) (home := home) (T := fun P => P ≠ home.partition)
    (fun h => h rfl) hr (LawsW.drop_blob_foreign x hin hr.rest)
  refine wp_mono (wp_and hf (drop_blob_at (J := J) (home := home) Backed x w hr)) ?_
    (fun h => h.1.elim) ?_ (fun h => h.1.elim)
  · rintro _ w' ⟨⟨⟨hk, hrest⟩, -⟩, ⟨hq, -⟩, he⟩
    exact ⟨⟨⟨hk, hq.2⟩, hrest⟩, he⟩
  · rintro w' ⟨-, hq⟩
    exact hq

/--
The destructor of a handle whose object exists and is not in the partition of `home`. The
premise is about the world of the drop, so it also covers a handle that an open returned
during the run (`Opened.notIn`, and `diskStable_notIn` for the steps between the open and
the drop).
-/
theorem drop_notIn (x : SBlob Storage) (w : World) (hr : RestJ J home w)
    (hx : NotIn home.partition w.disk x.id) :
    wp ((journalOps Storage).drop x) (stepPost2 (AtRest (RestJ J home)
      (HomeStep N home Backed)) (QuietStep home Backed) w
        fun _ _ => True) w := by
  have hin : LawsW.BlobIn (fun P => P ≠ home.partition) w.disk x := by
    obtain ⟨f, hf, hn⟩ := hx
    intro g hg P hP hPe
    rw [hf] at hg
    cases hg
    exact hn (hPe ▸ hP)
  exact step_mono2 (drop_blobIn Backed x w hr hin) (fun _ h => h) (fun _ h => h)
    (fun _ _ _ => trivial)

/-- `ClearLaws.drop_jblob` at the model storage, for every backing predicate: the
destructor of a handle whose id is in `J` keeps every store opened with `home` usable. -/
theorem drop_jblob_la (x : SBlob Storage) (w : World) (hr : RestJ J home w)
    (hx : JBlob J x) :
    wp ((journalOps Storage).drop x) (stepPost2 (AtRest (RestJ J home)
      (HomeStep N home Backed)) (QuietStep home Backed) w
        fun _ _ => True) w :=
  drop_notIn Backed x w hr (hr.out x.id hx)

/-! ## Fields of `RepairLaws` in the reading of `repair_order` -/

variable (G : Guards Storage)

/-- `RepairLaws.remove_blob_spec` at the model storage, with the return relation
`HomeKept` and the crash relation `Old`, for every guard: `remove_la` for one blob. -/
theorem remove_blob_spec_la (hhome : ¬ BlobPart home.partition) (ctx : Storage)
    (name : String) (b : U64) (w : World) (hr : RestJ J home w) (hb : BlobPart name)
    (_ : G.remove b) :
    wp (do let f ← (journalOps Storage).remove ctx name (some (blobKey b)); Future.await f)
      (stepPost2 (AtRest (RestJ J home) (HomeKept N home))
        (Old (copiesView home.partition)) w fun _ _ => True) w :=
  step_mono2 (remove_la hhome ctx name (some (blobKey b)) w hr hb) (fun _ h => h)
    (fun _ h => h) (fun _ _ _ => trivial)

/--
`RepairLaws.open_blob_spec` at the model storage, with the return relation `HomeKept` and
the crash relation `Old`, for guards that hold of every handle. The guard of a handle is
a predicate without a world, and the handle an open returns is new, so nothing that depends
on the disk can be said in it. `open_la` has the fact about the handle.
-/
theorem open_blob_spec_la (hG : ∀ h b, G.blob h b) (hhome : ¬ BlobPart home.partition)
    (ctx : Storage) (name : String) (b : U64) (w : World) (hr : RestJ J home w)
    (hb : BlobPart name) (_ : G.open b) :
    wp (do let f ← (journalOps Storage).openBlob ctx name (blobKey b); Future.await f)
      (stepPost2 (AtRest (RestJ J home) (HomeKept N home))
        (Old (copiesView home.partition)) w fun r _ => ∀ h sz, r = .Ok (h, sz) → G.blob h b)
          w :=
  step_mono2 (open_la hhome ctx name (blobKey b) w hr hb) (fun _ h => h) (fun _ h => h)
    (fun _ _ _ h _ _ => hG h b)

/-! ## The drop of a writer: a step on the count cell of its `Arc` -/

/-- A step on a cell keeps a world at rest: `RestJ` reads the requests, the tickets and the
disk, never a cell. -/
theorem RestJ.setCell (h : RestJ J home w) (i : Nat) (s : CellSlot) :
    RestJ J home (w.setCell i s) :=
  ⟨⟨by simpa using h.rest.idle, ArcBlob.fresh_setCell h.rest.fresh i s,
    by simpa using h.rest.links⟩, by simpa using h.wf, by simpa using h.out⟩

/-- No drop law of a writer holds without a live count: from a world whose count cell of the
writer's `Arc` holds 0, its drop is undefined behaviour, so it meets no postcondition. -/
theorem drop_blob_spec_needs_live (wr : Wr Storage) {l : LockState}
    (h0 : w.Holds wr.blob.strong.id (⟨0⟩ : Usize) l) (Q : Post Unit) :
    ¬ wp ((journalOps Storage).drop wr.blob) Q w := fun h => by
  change wp (core.mem.drop_glue wr.blob) Q w at h
  rw [Std.Arc.drop_glue_eq, Std.Arc.wp_drop_of_holds wr.blob h0] at h
  simp at h

/-- `RepairLaws.drop_blob_spec` at the model storage, with the return relation `HomeKept`
and the crash relation `Old`, for guards that give `JBlob` of the blob of a guarded
writer (`Guards.journal (JBlob J) JWr` is one). The release of a reference is a step on the
count cell. At the last one the blob handle is dropped (`drop_jblob_la`). Premise `ha`: the
count cell holds a reference. -/
theorem drop_blob_spec_la (hG : ∀ wr b, G.writer wr b → JBlob J wr.blob.val) (wr : Wr Storage)
    (b : U64) (w : World) (hr : RestJ J home w) (hg : G.writer wr b) (ha : wr.blob.Alive w) :
    wp ((journalOps Storage).drop wr.blob) (stepPost2 (AtRest (RestJ J home)
      (HomeKept N home)) (Old (copiesView home.partition)) w fun _ _ => True) w := by
  -- The count step leaves the partition of the checkpoint store alone: the disk and the
  -- replies are the same, and every crash state is one from before.
  have hk : ∀ s : CellSlot, HomeKept N home w (w.setCell wr.blob.strong.id s) := fun s =>
    ⟨⟨Disk.SameOn.refl _ _, fun _ _ h => by simpa [World.reply?] using h⟩,
      fun d' hd => ⟨d', by rwa [ArcBlob.crashStates_setCell] at hd, rfl⟩⟩
  change wp (core.mem.drop_glue wr.blob) _ w
  rw [Std.Arc.drop_glue_eq]
  refine Std.Arc.wp_drop_alive wr.blob ha _ (fun n l _ _ => ?_) (fun n l _ _ => ?_)
  · exact wp_mono (drop_jblob_la (fun _ _ => True) wr.blob.val _ (hr.setCell _ _) (hG wr b hg))
      (fun _ _ h => ⟨⟨(hk _).trans h.1.1.1, h.1.2⟩, trivial⟩) False.elim
      (fun _ h => Real.Old.trans (hk _).2 h.1) False.elim
  · exact ⟨⟨hk _, hr.setCell _ _⟩, trivial⟩

/-- The guards of `repair_order` give `JBlob` of the blob of a guarded writer. -/
theorem journal_writer_jblob (JWr : Wr Storage → Prop) (wr : Wr Storage) (b : U64)
    (h : (Guards.journal (JBlob J) JWr).writer wr b) : JBlob J wr.blob.val := h.1

end Commonware.Proofs.FixedJournal.RealOps
