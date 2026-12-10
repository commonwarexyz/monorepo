import Commonware.Proofs.FixedJournalLawsRealOpsHome
import Commonware.Proofs.FixedJournalLawsWriterSize

/-!
# The law bundles of the fixed journal at the model storage: what is proved, what is left

`ClearLaws` and `RepairLaws` become instances at the model storage, the store contract
`storeContract N` and the operations `journalOps Storage`, from the fields that have no proof
yet. Those fields are the structures `ClearOpen` and `RepairOpen`. Every other field is a
theorem of `FixedJournalLawsRealOps.lean` and `FixedJournalLawsRealOpsHome.lean`.

```text
 bundle       theorem          world at rest   handle guard   fields left
 ClearLaws    clearLaws_la     RestJ J home    JBlob J        ClearOpen
 ClearLaws    clearLaws_h      RestH H ..      JBlobH H       ClearOpen
 RepairLaws   repairLaws_h     RestH H ..      JBlobH H       RepairOpen
 CommitRest   commitRest_la, commitRest_h                     none
```

`ClearOpen`: the destructor of the page cache handle, the clone of the page cache handle and
`Option::unwrap_or` are opaque constants of the generated declarations.
`Writer::<Recovering>::open` is extracted and has no theorem yet.

`RepairOpen`: `bool::then_some` is an opaque constant of the generated declarations.
`Writer::size`, `Writer::<Recovering>::open`, `Writer::sync` and
`Writer::<Recovering>::truncate` are extracted and wait on the paged writer proofs.

There is no `RepairLaws` instance for `RestJ`: the guard of a handle has no world, and no
fixed set of journal handle ids holds the handle that an open returns
(`open_blob_spec_la` needs a guard that every handle has).
-/

namespace Commonware.Proofs.FixedJournal.RealOps

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open commonware_storage.metadata (Config)

/-- The fields of `ClearLaws` with no proof at the model storage, for a world predicate
`Rest`. Each field is the field of `ClearLaws` at `storeContract N` and `journalOps Storage`. -/
structure ClearOpen (Rest : World → Prop) (home : Config Unit) (Backed : Disk → U64 → Prop) :
    Prop where
  /-- The destructor of the page cache handle: an opaque type. -/
  drop_cache : ∀ (x : Cache) (w : World), Rest w →
    wp ((journalOps Storage).drop x) (stepPost2 (AtRest Rest (HomeStep N home Backed))
      (QuietStep home Backed) w fun _ _ => True) w
  /-- The clone of the page cache handle: an opaque constant. -/
  clone_pure : ∀ c : Cache, ∃ c', (journalOps Storage).cloneCache c = pure c'
  /-- `Option::unwrap_or`: an opaque constant. -/
  unwrap_or_eq : ∀ (o : Option U64) (d : U64),
    (journalOps Storage).unwrapOr o d = pure (o.getD d)
  /-- `Writer::<Recovering>::open`: extracted, no theorem yet. -/
  writer_open_spec : ∀ (blob : SBlob Storage) (size : U64) (wb : Usize) (cache : Cache)
    (w : World), Rest w →
    wp (do let f ← (journalOps Storage).writerOpen blob size wb cache; Future.await f)
      (stepPost2 (AtRest Rest (HomeKept N home)) (Old (copiesView home.partition)) w
        fun _ _ => True) w

variable {N : Nat} {J H : Nat → Prop} {BlobPart : String → Prop} {home : Config Unit}
  {Backed : Disk → U64 → Prop}

/--
`ClearLaws` at the model storage for a fixed set `J` of journal handle ids, from the
fields of `ClearOpen`. It assumes that the partition of `home` is no blob partition.
-/
theorem clearLaws_la (hhome : ¬ BlobPart home.partition)
    (O : ClearOpen (RestJ J home) home Backed) :
    ClearLaws N home Backed (RestJ J home) BlobPart (JBlob J) (journalOps Storage) where
  drop_ctx := drop_ctx_la Backed
  drop_cache := O.drop_cache
  drop_blob := drop_blob_la Backed
  drop_jblob := drop_jblob_la Backed
  clone_pure := O.clone_pure
  unwrap_or_eq := O.unwrap_or_eq
  remove_spec := remove_spec_la hhome
  open_spec := open_spec_la hhome
  writer_open_spec := O.writer_open_spec

/--
`ClearLaws` at the model storage for an open store, from the fields of `ClearOpen`. It
assumes that the partition of `home` is no blob partition.
-/
theorem clearLaws_h (hhome : ¬ BlobPart home.partition)
    (O : ClearOpen (RestH H BlobPart home) home Backed) :
    ClearLaws N home Backed (RestH H BlobPart home) BlobPart (JBlobH H)
      (journalOps Storage) where
  drop_ctx := drop_ctx_h Backed
  drop_cache := O.drop_cache
  drop_blob := drop_blob_h Backed
  drop_jblob := drop_jblob_h Backed
  clone_pure := O.clone_pure
  unwrap_or_eq := O.unwrap_or_eq
  remove_spec := fun ctx name w hr hb => remove_h hhome ctx name none w hr hb
  open_spec := open_spec_h hhome
  writer_open_spec := O.writer_open_spec

/-! ## The repair bundle -/

/-- The fields of `RepairLaws` with no proof at the model storage, for a world predicate
`Rest`, relations `L` and `Lc` and guards `G`. Each field is the field of `RepairLaws` at
`journalOps Storage`. -/
structure RepairOpen (Rest : World → Prop) (L Lc : World → World → Prop) (G : Guards Storage) :
    Prop where
  /-- `bool::then_some`: an opaque constant. -/
  then_some_eq : ∀ (b : Bool) (x : U64),
    (journalOps Storage).thenSome b x = pure (if b then some x else none)
  /-- `Writer::<Recovering>::open`: extracted, no theorem yet. -/
  writer_open_spec : ∀ (h : SBlob Storage) (b size : U64) (wb : Usize) (cache : Cache)
    (w : World), Rest w → G.blob h b →
    wp (do let f ← (journalOps Storage).writerOpen h size wb cache; Future.await f)
      (stepPost2 (AtRest Rest L) Lc w fun r _ => ∀ wr, r = .Ok wr → G.writer wr b) w
  /-- `Writer::sync`: extracted, no theorem yet. -/
  sync_spec : ∀ (wr : Wr Storage) (b : U64) (w : World), Rest w → G.writer wr b →
    wp (do let f ← (journalOps Storage).writerSync wr; Future.await f)
      (stepPost2 (AtRest Rest L) Lc w fun r _ => ∀ wr', r = .Ok wr' → G.writer wr' b) w
  /-- `Writer::<Recovering>::truncate`: extracted, no theorem yet. -/
  truncate_spec : ∀ (wr : Wr Storage) (bytes : U64) (w : World), Rest w → G.trunc wr bytes →
    wp (do let f ← (journalOps Storage).writerTruncate wr bytes; Future.await f)
      (stepPost2 (AtRest Rest L) Lc w fun _ _ => True) w

/-- `RepairLaws.size_pure` at the model storage, for guards that say that the end of the
tip buffer of a guarded writer fits a `u64`. `Writer::size` panics otherwise. -/
theorem size_pure_la (G : Guards Storage) (hG : ∀ wr b, G.writer wr b → LawsW.SizeFits wr)
    (wr : Wr Storage) (b : U64) (hg : G.writer wr b) :
    ∃ n, (journalOps Storage).writerSize wr = pure n :=
  ⟨_, LawsW.writer_size_pure (hG wr b hg)⟩

/--
`RepairLaws` at the model storage for an open store, in the reading of `repair_order`
(return relation `HomeKept`, crash relation `Old`), from the fields of `RepairOpen`. It
assumes that the partition of `home` is no blob partition, that the guard of a handle
holds of every handle whose id is not in `H`, and that the guard of a writer gives such a
handle and a tip buffer whose end fits a `u64`.
-/
theorem repairLaws_h (hhome : ¬ BlobPart home.partition) (G : Guards Storage)
    (hGb : ∀ h b, JBlobH H h → G.blob h b) (hGw : ∀ wr b, G.writer wr b → JBlobH H wr.blob.val)
    (hGs : ∀ wr b, G.writer wr b → LawsW.SizeFits wr)
    (O : RepairOpen (RestH H BlobPart home) (HomeKept N home)
      (Old (copiesView home.partition)) G) :
    RepairLaws (RestH H BlobPart home) (HomeKept N home)
      (Old (copiesView home.partition)) G BlobPart (journalOps Storage) where
  then_some_eq := O.then_some_eq
  size_pure := size_pure_la G hGs
  drop_blob_spec := drop_blob_spec_h G hGw
  remove_blob_spec := remove_blob_spec_h G hhome
  open_blob_spec := open_blob_spec_h G hGb hhome
  writer_open_spec := O.writer_open_spec
  sync_spec := O.sync_spec
  truncate_spec := O.truncate_spec

/-- `repairLaws_h` for the guards of `repair_order`: a handle is guarded when its id is not
in `H`, a writer when its blob is such a handle and the end of its tip buffer fits a
`u64`. -/
theorem repairLaws_journal (hhome : ¬ BlobPart home.partition)
    (O : RepairOpen (RestH H BlobPart home) (HomeKept N home)
      (Old (copiesView home.partition)) (Guards.journal (JBlobH H) LawsW.SizeFits)) :
    RepairLaws (RestH H BlobPart home) (HomeKept N home)
      (Old (copiesView home.partition)) (Guards.journal (JBlobH H) LawsW.SizeFits) BlobPart
      (journalOps Storage) :=
  repairLaws_h hhome _ (fun _ _ h => h) (fun _ _ h => h.1) (fun _ _ h => h.2) O

/-! ## The world predicates hold somewhere -/

/-- A world that admits an open of a store is at rest, with no handle id to track. -/
theorem restJ_of_openable
    {cfg : Config Unit} {w : World} (home : Config Unit)
    (ho : realContract.Openable cfg w) : RestJ (fun _ => False) home w :=
  RestJ.empty ⟨ho.idle, ho.fresh, ho.wf.links⟩ ho.wf

/-- The first world of a run is at rest. -/
theorem restJ_init
    (home : Config Unit) : RestJ (fun _ => False) home World.init :=
  restJ_of_openable home (realContract_openable home []).1

/-- The first world of a run is at rest for an open store, with `H` the ids of the objects
of the partition of `home`. -/
theorem restH_init
    (hhome : ¬ BlobPart home.partition) :
    RestH (World.init.disk.partIdx home.partition) BlobPart home World.init :=
  RestH.init (restJ_init home).rest (restJ_init home).wf hhome

/-! ## No fixed set of journal handle ids holds a new handle -/

/-- In a world at rest for `J`, a handle whose object does not exist yet is not in `J`. -/
theorem not_jblob_of_new {w : World} (hr : RestJ J home w) (b : SBlob Storage)
    (hnew : w.disk.files.length ≤ b.id) : ¬ JBlob J b := by
  intro hj
  obtain ⟨f, hf, -⟩ := hr.out b.id hj
  have := (List.getElem?_eq_some_iff.mp hf).1
  omega

/--
`RepairLaws.open_blob_spec` with the guard `JBlob J` is false at the model storage, for
every pair of relations: in a world at rest where the open creates the blob and does not
die, the handle it returns is not in `J`.
-/
theorem open_guard_false {w : World} (hr : RestJ J home w) (ctx : Storage) (name : String)
    (key : Array U8) {b : Blob} {size v : Nat}
    (h0 : (w.completion (.open name key 0 0)).1 = .opened (.Ok (b, size, v)))
    (hnew : w.disk.files.length ≤ b.id) (hc : w.tape w.pos ≠ 1)
    (Lr Lc : World → World → Prop) :
    ¬ wp (do let f ← (journalOps Storage).openBlob ctx name key; Future.await f)
      (stepPost2 Lr Lc w fun r _ => ∀ h sz, r = .Ok (h, sz) → JBlob J h) w := by
  intro h
  have h1 : wp (do let f ← commonware_runtime.Storage.«open» ctx name key; Future.await f)
      (stepPost2 Lr Lc w fun r _ => ∀ h sz, r = .Ok (h, sz) → JBlob J h) w := h
  simp only [storage_open, pure_bind] at h1
  unfold openFut at h1
  rw [wp_bind, wp_open hr.rest.idle hr.rest.fresh] at h1
  simp only [hc, ↓reduceIte] at h1
  have h2 := h1 _ h0
  simp only [Post.bind_ok, wp_pure, openResult, resOf] at h2
  exact not_jblob_of_new hr b hnew (h2.2 b _ rfl)

/-- The first open of a run creates its blob: the reply is Ok with handle id 0. -/
theorem open_first : (World.init.completion (.open "p" #[0] 0 0)).1 =
    .opened (.Ok (⟨0⟩, 0, 0)) := by
  simp [World.completion, World.init, World.fateOf, Disk.complete, Disk.completeOpen,
    validPartition, show namesFit "p" (some #[0]) = true by decide, Disk.find, Disk.lookup,
    Disk.empty, Disk.claim, Disk.mapFiles, Disk.addPart, Disk.addFile]

/-- The premises of `open_guard_false` hold in the first world of a run: there the law
with the guard `JBlob` of the empty set fails. -/
theorem open_guard_false_init
    (home : Config Unit) (ctx : Storage)
    (Lr Lc : World → World → Prop) :
    ¬ wp (do let f ← (journalOps Storage).openBlob ctx "p" #[0]; Future.await f)
      (stepPost2 Lr Lc World.init fun r _ => ∀ h sz, r = .Ok (h, sz) →
        JBlob (fun _ => False) h) World.init :=
  open_guard_false (restJ_init home) ctx "p" #[0] open_first (Nat.zero_le _)
    (by simp [World.init]) Lr Lc

end Commonware.Proofs.FixedJournal.RealOps
