import Commonware.Proofs.Glue.JournalEnv
import Commonware.Proofs.FixedJournalBasic
import Commonware.Proofs.FixedJournalLawsStep
import Commonware.Proofs.CheckpointAsync
import Commonware.Proofs.FixedRecoveryBounds
import Commonware.Proofs.MetadataRealStore
import Commonware.Proofs.FixedJournalLawsWriterFrame

/-!
# Recovery of the fixed journal: opaque operations and hypotheses

The recovery paths of `storage/src/journal/contiguous/fixed.rs` call code that has no Lean
definition: the storage context, the paged writer in its recovering phase and a few `core`
functions. This file names these operations (`RecOps`), gives the constants that extracted
code calls (`journalOps`), and states what the proofs assume of them.

Every law of a step has one shape. It takes a world at rest and gives two relations between
that world and the world the step stops in: one for a return and one for a crash
(`stepPost2` and `AtRest` in `FixedJournalLawsStep.lean`).

```text
 Rest w  ->  wp step (stepPost2 (AtRest Rest Lr) Lc w ok) w

 return relation Lr    checkpoint copies of crash states    backing       handles at home
 HomeStep              old                                  never lost    usable if cells kept
 HomeKept              old                                  may be lost   usable if cells kept
 QuietStep             old                                  never lost    no promise

 crash relation Lc     checkpoint copies of crash states    backing       used after
 QuietStep             old                                  never lost    HomeStep, QuietStep
 Old (copiesView ..)   old                                  may be lost   HomeKept

 checkpoint commit     old or new, given Crc (commitPost)   never lost (SyncFrame)
                       at rest when it returns (CommitRest)
```

Two relations are needed. A handle of the store is usable in a quiet world only, and the
crash world of an awaited request has that request in flight. So a crash relation promises
no usable handle. It speaks about crash states: the copies a reopen reads and the backing.

The handles kept are those of the stores opened with the configuration `home`, the
checkpoint store of the journal, and only where the step kept the cells their buffers read
(`HomeKept.live`): the relations speak about the disk, the replies and the crash states. A store opened with another configuration may live in a
blob partition of the journal, and a removal there breaks it.

`Rest` is a world predicate that the reader picks. The facts about the model storage hold in
a world at rest: nothing pending, fresh tickets, links that agree (`Rest` in
`FixedJournalLawsWriterFrame.lean`). Every law takes `Rest w` and gives `Rest` of the world
it returns in. With `Rest := fun _ => True` the premise is trivial, `CommitRest` holds for
every contract (`commitRest_satisfiable`), and each law and theorem is the statement
without a rest premise.

A destructor is generated code: the drop glue of a type is a Lean definition that drops the
fields in order. Only its leaves are assumed: the destructor of the context, of a blob handle
and of the page cache handle (`ClearLaws.drop_ctx`, `drop_blob`, `drop_jblob`,
`drop_cache`). `FixedJournalLawsDrop.lean` derives the rest.

Every hypothesis is a field of `ClearLaws` (this file) or of a structure in a later file.
Each field quotes the Rust sentence or names the line it is read from. The structures take
the operations as a parameter, so each one is shown satisfiable by operations that do
nothing. That shows the hypotheses are consistent. It does not show that the real
operations meet them.
-/

namespace Commonware.Proofs.FixedJournal

open Commonware Commonware.Runtime Commonware.Proofs.Metadata Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open Commonware.Proofs.Metadata.Real (storeContract copiesView)
open scoped Commonware.Proofs.Metadata.Real

/-- `commonware_runtime::Error`. -/
abbrev RErr := commonware_runtime.Error

/-- The page cache handle of a journal. -/
abbrev Cache := commonware_runtime.utils.buffer.paged.cache.CacheRef

/-- A blob handle of the storage context `E`. -/
abbrev SBlob (E : Type) [commonware_runtime.Storage E] : Type := commonware_runtime.Storage.Blob E

/-- The names a scan returns. -/
abbrev Names := alloc.vec.Vec (alloc.vec.Vec U8 alloc.alloc.Global) alloc.alloc.Global

/--
The operations without a Lean definition that the recovery paths call. A field is a class
method of the storage context or an opaque constant of the generated declarations.
-/
structure RecOps (E : Type) [commonware_runtime.Storage E] where
  /-- `core.mem.drop_glue`: the destructor of a value, given by its `Destruct` instance. -/
  drop : {T : Type} → [core.marker.Destruct T] → T → M Unit
  /-- `CacheRef::clone`. -/
  cloneCache : Cache → M Cache
  /-- `Option::<u64>::unwrap_or`. -/
  unwrapOr : Option U64 → U64 → M U64
  /-- `Storage::remove`. -/
  remove : E → String → Option (Array U8) → M (Future (core.result.Result Unit RErr))
  /-- `Storage::open`. -/
  openBlob : E → String → Array U8 → M (Future (core.result.Result (SBlob E × U64) RErr))
  /-- `Storage::scan`. -/
  scan : E → String → M (Future (core.result.Result Names RErr))
  /-- `Writer::<Recovering>::open` of the paged buffer. -/
  writerOpen : SBlob E → U64 → Usize → Cache → M (Future (core.result.Result (Wr E) RErr))
  /-- `Writer::size`. -/
  writerSize : Wr E → M U64
  /-- `Writer::sync`. -/
  writerSync : Wr E → M (Future (core.result.Result (Wr E) RErr))
  /-- `Writer::<Recovering>::truncate`. -/
  writerTruncate : Wr E → U64 → M (Future (core.result.Result (Wr E) RErr))
  /-- The write-back of a `btree_map::Entry` that was matched and not used: the map it
  borrowed. The extractor emits it as an opaque constant. -/
  lends : alloc.collections.btree.map.entry.Entry U64 (Wr E) alloc.alloc.Global →
    M (FixedRecovery.Pending E)
  /-- `bool::then_some`. -/
  thenSome : Bool → U64 → M (Option U64)

variable {E : Type} [commonware_runtime.Storage E]

/-- The constants extracted code calls. The destructor instances are those of the caller. -/
def journalOps (E : Type) [commonware_runtime.Storage E]
    [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
    [core.marker.Destruct (commonware_runtime.Storage.Blob E)] : RecOps E where
  drop := core.mem.drop_glue
  cloneCache := core.clone.Clone.clone
  unwrapOr := core.option.Option.unwrap_or
  remove := commonware_runtime.Storage.remove
  openBlob := commonware_runtime.Storage.«open»
  scan := commonware_runtime.Storage.scan
  writerOpen := commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.«open»
  writerSize := commonware_runtime.utils.buffer.paged.writer.Writer.size
  writerSync := commonware_runtime.utils.buffer.paged.writer.Writer.sync
  writerTruncate := commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate
  lends := Commonware.Std.Lends.lends
  thenSome := core.bool.Bool.then_some

/-- The map an entry borrows. -/
def entryMap (e : alloc.collections.btree.map.entry.Entry U64 (Wr E) alloc.alloc.Global) :
    FixedRecovery.Pending E :=
  match e with
  | .Vacant v => v.map
  | .Occupied o => o.map

/-- Operations that do nothing: every call returns at once and changes no world. -/
def idleOps (E : Type) [commonware_runtime.Storage E] : RecOps E where
  drop _ := pure ()
  cloneCache c := pure c
  unwrapOr o d := pure (o.getD d)
  remove _ _ _ := pure (pure (.Ok ()))
  openBlob _ _ _ := pure (pure (.Err .Closed))
  scan _ _ := pure (pure (.Err .Closed))
  writerOpen _ _ _ _ := pure (pure (.Err .Closed))
  writerSize _ := pure 0
  writerSync w := pure (pure (.Ok w))
  writerTruncate w _ := pure (pure (.Ok w))
  lends e := pure (entryMap e)
  thenSome b x := pure (if b then some x else none)

/-! ## Hypotheses of the clear path -/

/--
The frame of a checkpoint commit on the journal blobs. The store of the checkpoint lives in
the partition `{prefix}-metadata` (checkpoint.rs:54-60) and a commit writes only the two
blobs of that partition (metadata/storage.rs:385-401). So wherever a commit stops, no backing
of the journal blobs is lost. This is a hypothesis on the store contract `C`. Like the frame
of a commit in the contract, it is stated for a commit that fits (`Fits`). It speaks about
the stores opened with the configuration `home` only, the checkpoint store of the journal.
-/
def SyncFrame {S H K V Cc : Type} [DecidableEq K] {ops : Ops S H E K V Cc} (C : Contract ops)
    (home : Config Cc) (Backed : Disk → U64 → Prop) : Prop :=
  ∀ (s : S) (w : World), C.Live s w → (C.abs s).home = home → 0 < (C.abs s).headroom →
    C.Fits s → wp (C.syncF s) (framePost _ Backed w) w

omit [commonware_runtime.Storage E] in
/-- `SyncFrame` holds for every contract when backing is the trivial predicate. -/
theorem syncFrame_satisfiable {S H K V Cc : Type} [DecidableEq K] {ops : Ops S H E K V Cc}
    (C : Contract ops) (home : Config Cc) : SyncFrame C home (fun _ _ => True) := by
  intro s w hl _ hr hf
  have h₀ := C.sync_spec s w hl hr hf
  unfold wp at h₀ ⊢
  cases hres : (C.syncF s).result w <;> rw [hres] at h₀ <;>
    simp [Post.holds, framePost, BackedKept, CrashSafe] at h₀ ⊢

/--
A checkpoint commit hands back a world at rest. The laws of the blob layer hold in a world
at rest only, and every recovery path calls the blob layer or a destructor after a commit, so
each commit must return such a world, with Ok or with an error. Like `SyncFrame` this is a
hypothesis on the store contract `C`, for a commit that fits, of the stores opened with the
configuration `home`. It says nothing about a commit that dies, panics or diverges.
-/
def CommitRest {S H K V Cc : Type} [DecidableEq K] {ops : Ops S H E K V Cc} (C : Contract ops)
    (home : Config Cc) (Rest : World → Prop) : Prop :=
  ∀ (s : S) (w : World), C.Live s w → (C.abs s).home = home → 0 < (C.abs s).headroom →
    C.Fits s → Rest w → wp (C.syncF s) (restPost _ Rest) w

omit [commonware_runtime.Storage E] in
/-- `CommitRest` holds for every contract when every world counts as a world at rest. -/
theorem commitRest_satisfiable {S H K V Cc : Type} [DecidableEq K] {ops : Ops S H E K V Cc}
    (C : Contract ops) (home : Config Cc) : CommitRest C home (fun _ => True) := by
  intro s w hl _ hr hf _
  have h₀ := C.sync_spec s w hl hr hf
  unfold wp at h₀ ⊢
  cases hres : (C.syncF s).result w <;> rw [hres] at h₀ <;> simp [Post.holds, restPost] at h₀ ⊢

section laws

variable (N : Nat) (home : Config Unit)

/--
A step that leaves the partition of the checkpoint store of the journal alone. The objects of
the partition of `home` and the stored replies are those of `w`, and every crash state shows
the bytes of the two checkpoint copies that a crash state before the step showed: the same
entries and the same answer to a reopen. A handle of a store opened with `home` stays usable
when the step also kept the cells its buffers read (`HomeKept.live`). The relation names no
buffer: a step that writes a cell of the buffers of a store is a step of it too, and breaks
that store. Nothing is said about a store opened with another configuration: its partition may
be a blob partition of the journal, and a removal there breaks it. `N` is the room for commits
that `storeContract N` asks at open: it does not change what a step keeps.
-/
def HomeKept (N : Nat) (home : Config Unit) (w w' : World) : Prop :=
  (w.disk.SameOn home.partition w'.disk ∧ ∀ t x, w.reply? t = some x → w'.reply? t = some x) ∧
    Old (copiesView home.partition) w w'

/-- A step that leaves the checkpoint store of the journal alone and loses no backing. -/
def HomeStep (Backed : Disk → U64 → Prop) (w w' : World) : Prop :=
  HomeKept N home w w' ∧ BackedKept Backed w w'

theorem HomeKept.refl (w : World) : HomeKept N home w w :=
  ⟨⟨Disk.SameOn.refl _ _, fun _ _ h => h⟩, Old.refl _ w⟩

theorem HomeStep.refl (Backed : Disk → U64 → Prop) (w : World) : HomeStep N home Backed w w :=
  ⟨HomeKept.refl N home w, BackedKept.refl Backed w⟩

variable {N home} in
theorem HomeKept.trans {w₁ w₂ w₃ : World} (h₁ : HomeKept N home w₁ w₂)
    (h₂ : HomeKept N home w₂ w₃) : HomeKept N home w₁ w₃ :=
  ⟨⟨h₁.1.1.trans h₂.1.1, fun t x h => h₂.1.2 t x (h₁.1.2 t x h)⟩, Old.trans h₁.2 h₂.2⟩

variable {N home} in
/-- A handle of a store opened with `home`, usable in an idle world, is usable after a home
step into an idle world with fresh tickets and well formed links that kept the cells its
buffers read, and its two copies show the same bytes (`LawsW.live_of_keeps`). -/
theorem HomeKept.live
    {w w' : World} (h : HomeKept N home w w') {s : Store Storage}
    (hl : (storeContract N).Live s w) (hh : ((storeContract N).abs s).home = home)
    (hi : w.pending = []) (hi' : w'.pending = []) (hf' : w'.Fresh)
    (hlk : w'.disk.linksAgree)
    (hk : Buf.Keeps (Buf.foot w ((storeContract N).handles s)) w w') :
    (storeContract N).Live s w' ∧
      ∀ i, i < 2 → Metadata.Real.copiesOf w' s._0 i = Metadata.Real.copiesOf w s._0 i := by
  subst hh
  obtain ⟨hl', he⟩ := LawsW.live_of_keeps hl.1 hi (by rw [List.append_nil]; exact hk) h.1.1
    hi' hf' h.1.2
  exact ⟨⟨hl', hlk⟩, he⟩

variable {N home} in
/-- `HomeKept.live` between two worlds at rest. -/
theorem HomeKept.liveRest
    {w w' : World} (h : HomeKept N home w w') {s : Store Storage}
    (hl : (storeContract N).Live s w) (hh : ((storeContract N).abs s).home = home)
    (hr : LawsW.Rest w) (hr' : LawsW.Rest w')
    (hk : Buf.Keeps (Buf.foot w ((storeContract N).handles s)) w w') :
    (storeContract N).Live s w' ∧
      ∀ i, i < 2 → Metadata.Real.copiesOf w' s._0 i = Metadata.Real.copiesOf w s._0 i :=
  h.live hl hh hr.idle hr'.idle hr'.fresh hr'.links hk

variable {N home} in
theorem HomeStep.trans {Backed : Disk → U64 → Prop} {w₁ w₂ w₃ : World}
    (h₁ : HomeStep N home Backed w₁ w₂) (h₂ : HomeStep N home Backed w₂ w₃) :
    HomeStep N home Backed w₁ w₃ :=
  ⟨h₁.1.trans h₂.1, h₁.2.trans h₂.2⟩

variable {N home} in
/-- A home step shows old checkpoint entries. -/
theorem HomeKept.old
    {w w' : World} (h : HomeKept N home w w') :
    Old ((storeContract N).durable home) w w' :=
  h.2.copies_durable

/--
A step that writes nothing. Every crash state shows the bytes of the two checkpoint copies
that a crash state before the step showed, and no backing is lost. It makes no promise about
the handles of the store. The destructor of a value that owns a blob handle is such a step:
the handle may be one of the store, and then the store is closed. It is also what a crash
inside a step that writes nothing leaves: it speaks about crash states only.
-/
def QuietStep (Backed : Disk → U64 → Prop) (w w' : World) : Prop :=
  Old (copiesView home.partition) w w' ∧ BackedKept Backed w w'

theorem QuietStep.refl (Backed : Disk → U64 → Prop) (w : World) : QuietStep home Backed w w :=
  ⟨Old.refl _ w, BackedKept.refl Backed w⟩

variable {N home} in
theorem QuietStep.trans {Backed : Disk → U64 → Prop} {w₁ w₂ w₃ : World}
    (h₁ : QuietStep home Backed w₁ w₂) (h₂ : QuietStep home Backed w₂ w₃) :
    QuietStep home Backed w₁ w₃ :=
  ⟨Old.trans h₁.1 h₂.1, h₁.2.trans h₂.2⟩

variable {N home} in
/-- A quiet step shows old checkpoint entries. -/
theorem QuietStep.old
    {Backed : Disk → U64 → Prop} {w w' : World}
    (h : QuietStep home Backed w w') : Old ((storeContract N).durable home) w w' :=
  h.1.copies_durable

variable {N home} in
/-- A home step is a quiet step. -/
theorem HomeStep.quiet {Backed : Disk → U64 → Prop} {w w' : World}
    (h : HomeStep N home Backed w w') : QuietStep home Backed w w' :=
  ⟨h.1.2, h.2⟩

/--
What the clear path assumes of the operations it calls. `BlobPart name` says that `name` is
a partition that holds blobs of the journal: `cfg.partition` or `{cfg.partition}-blobs`
(fixed.rs "Partition"). The partition of the checkpoint is not one of them. `JBlob x` says
that `x` is a handle of a blob of the journal, not of a blob of the checkpoint store.

Each step law assumes a world at rest (`Rest w`). It promises that the step does not panic
and does not diverge, that a return is a step of the return relation into a world at rest,
and that a crash is a step of the crash relation. Only the return relation keeps the handles
of the stores opened with `home` usable.

The four destructor laws are about the leaves of the drop glue: values whose destructor has
no Lean definition. The destructor of every other value the recovery paths drop is generated
code, and what it does is a theorem (`FixedJournalLawsDrop.lean`). Each law is stated for the
instance that the generated code uses: the instances of the context and of its blob handle
are those of the caller, the page cache handle has the uninterpreted fallback.
-/
structure ClearLaws (Backed : Disk → U64 → Prop) (Rest : World → Prop)
    (BlobPart : String → Prop) (JBlob : SBlob Storage → Prop) (ops : RecOps Storage) : Prop where
  /-- Dropping a storage context releases a label and a reference. It does no I/O and closes
  no blob. -/
  drop_ctx : ∀ (x : Storage) (w : World), Rest w →
    wp (ops.drop x) (stepPost2 (AtRest Rest (HomeStep N home Backed))
      (QuietStep home Backed) w fun _ _ => True) w
  /-- Dropping a page cache handle releases a reference to memory. It does no I/O and closes
  no blob. `CacheRef` is an opaque type, so its destructor is uninterpreted and this
  stays a hypothesis until `cache.rs` is extracted. -/
  drop_cache : ∀ (x : Cache) (w : World), Rest w →
    wp (ops.drop x) (stepPost2 (AtRest Rest (HomeStep N home Backed))
      (QuietStep home Backed) w fun _ _ => True) w
  /-- Dropping a blob handle writes nothing. `Blob` (runtime lib.rs:924-926): "When a blob
  is dropped, any unsynced changes may be discarded. Dropping does not synchronize the blob."
  So every crash state after the drop, or of a crash inside it, is one from before. The handle
  may be a blob of the checkpoint store, so nothing is said about the handles of the store. -/
  drop_blob : ∀ (x : SBlob Storage) (w : World), Rest w →
    wp (ops.drop x) (stepPost2 (AtRest Rest (QuietStep home Backed))
      (QuietStep home Backed) w fun _ _ => True) w
  /-- Dropping a handle of a journal blob writes nothing and leaves the checkpoint store
  usable when it returns: its blobs live in another partition. -/
  drop_jblob : ∀ (x : SBlob Storage) (w : World), Rest w → JBlob x →
    wp (ops.drop x) (stepPost2 (AtRest Rest (HomeStep N home Backed))
      (QuietStep home Backed) w fun _ _ => True) w
  /-- Cloning the page cache handle copies a reference. It does no I/O. -/
  clone_pure : ∀ c : Cache, ∃ c', ops.cloneCache c = pure c'
  /-- `Option::unwrap_or` returns the value or the default. -/
  unwrap_or_eq : ∀ (o : Option U64) (d : U64), ops.unwrapOr o d = pure (o.getD d)
  /-- `Storage::remove` of a whole blob partition of the journal (blobs.rs
  `Partition::remove_all`). It may lose backing. It does not touch the partition of the
  checkpoint: when it returns the store opened with `home` is usable, and wherever it stops
  every crash state shows old checkpoint copies. -/
  remove_spec : ∀ (ctx : Storage) (name : String) (w : World), Rest w → BlobPart name →
    wp (do let f ← ops.remove ctx name none; Future.await f)
      (stepPost2 (AtRest Rest (HomeKept N home)) (Old (copiesView home.partition)) w fun _ _ =>
        True) w
  /-- `Storage::open` of a blob in a blob partition of the journal. It may create the blob.
  It does not touch the partition of the checkpoint, in the sense of `remove_spec`. -/
  open_spec : ∀ (ctx : Storage) (name : String) (key : Array U8) (w : World), Rest w →
    BlobPart name →
    wp (do let f ← ops.openBlob ctx name key; Future.await f)
      (stepPost2 (AtRest Rest (HomeKept N home)) (Old (copiesView home.partition)) w fun _ _ =>
        True) w
  /-- `Writer::<Recovering>::open` (paged writer.rs) reads the blob it is given and sizes it
  by its last valid page. It touches no other blob. -/
  writer_open_spec : ∀ (blob : SBlob Storage) (size : U64) (wb : Usize) (cache : Cache) (w : World),
    Rest w →
    wp (do let f ← ops.writerOpen blob size wb cache; Future.await f)
      (stepPost2 (AtRest Rest (HomeKept N home)) (Old (copiesView home.partition)) w fun _ _ =>
        True) w

/-- `ClearLaws` holds for the operations that do nothing, for every contract, every backing
predicate, every world predicate `Rest`, every set of partition names and every set of blob
handles. -/
theorem clearLaws_satisfiable (Backed : Disk → U64 → Prop) (Rest : World → Prop)
    (BlobPart : String → Prop) (JBlob : SBlob Storage → Prop) :
    ClearLaws N home Backed Rest BlobPart JBlob (idleOps Storage) where
  drop_ctx _ w hr := by
    show wp (pure ()) _ w
    rw [wp_pure]
    exact ⟨⟨HomeStep.refl N home Backed w, hr⟩, trivial⟩
  drop_cache _ w hr := by
    show wp (pure ()) _ w
    rw [wp_pure]
    exact ⟨⟨HomeStep.refl N home Backed w, hr⟩, trivial⟩
  drop_blob _ w hr := by
    show wp (pure ()) _ w
    rw [wp_pure]
    exact ⟨⟨QuietStep.refl home Backed w, hr⟩, trivial⟩
  drop_jblob _ w hr _ := by
    show wp (pure ()) _ w
    rw [wp_pure]
    exact ⟨⟨HomeStep.refl N home Backed w, hr⟩, trivial⟩
  clone_pure c := ⟨c, rfl⟩
  unwrap_or_eq _ _ := rfl
  remove_spec _ _ w hr _ := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨⟨HomeKept.refl N home w, hr⟩, trivial⟩
  open_spec _ _ _ w hr _ := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨⟨HomeKept.refl N home w, hr⟩, trivial⟩
  writer_open_spec _ _ _ _ w hr := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨⟨HomeKept.refl N home w, hr⟩, trivial⟩

end laws

end Commonware.Proofs.FixedJournal
