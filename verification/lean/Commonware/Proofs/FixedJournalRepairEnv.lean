import Commonware.Proofs.FixedJournalSteps
import Commonware.Proofs.MetadataRealStore

/-!
# Repair of the fixed journal: hypotheses and small steps

`Recovery::repair_to` persists the lowered watermark and then removes and truncates blobs.
The removals and the truncate are steps of the opaque blob layer. This file states what the
proofs assume of them, for a world predicate `Rest`, two step relations `L` and `Lc` and
guards `G` that the reader picks.

```text
 Rest         the worlds a step of the blob layer may start in, and returns in
 L            what one step of the blob layer does to the world when it returns
 Lc           what one step of the blob layer does to the world when the process dies in it
 G.remove b   blob b may be removed            G.open b      blob b may be opened or created
 G.blob h b   handle h is blob b               G.writer w b  writer w is on blob b
 G.trunc w n  writer w may be truncated to n bytes
```

Every step law has the shape `Rest w -> wp step (stepPost2 (AtRest Rest L) Lc w ok) w`.
Two readings are used.

```text
 reading        L                                   Lc
 repair_order   HomeKept                            Old (C.durable home)
 repair_safe    HomeKept and BackedKeptBelow size   Old and BackedKeptBelow size
```

In the first, with guards that say only which handles are blobs of the journal
(`Guards.journal`), the laws say that the blob layer never touches the checkpoint store.
That is all the ordering claim needs. In the second the guards must say which blobs lie at
or above `size`, and the laws then say that removing those and truncating the tail to the
prefix below `size` keeps every item below `size`. In both, `Lc` keeps no handle usable:
a crash relation speaks about crash states only.

A guard on the writer is needed even for the first reading. A writer or a blob handle is a
value of a type that a blob of the checkpoint store has too, and syncing, truncating or
dropping such a handle does touch the store. The guard also carries what `Writer::size`
needs: it panics when the end of the tip buffer overflows a `u64`, so `size_pure` is
stated for guarded writers only.

The repair drops writers between its steps: the value a map insert or remove returns. The
drop glue of a writer is generated code: the counted `Arc` of the blob handle
(`RepairLaws.drop_blob_spec`, guarded), then the tip buffer, whose release the buffer laws
describe. The page cache handle drops nothing.
-/

namespace Commonware.Proofs.FixedJournal

open Commonware Commonware.Runtime Commonware.Proofs.Metadata Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open Commonware.Proofs.Metadata.Real (storeContract)
open scoped Commonware.Proofs.Metadata.Real

variable {E : Type} [commonware_runtime.Storage E]
  [core.marker.Destruct E] [core.marker.Destruct (commonware_runtime.Storage.Blob E)]

/-- The guards of the repair laws. -/
structure Guards (E : Type) [commonware_runtime.Storage E] where
  remove : U64 → Prop
  «open» : U64 → Prop
  blob : SBlob E → U64 → Prop
  writer : Wr E → U64 → Prop
  trunc : Wr E → U64 → Prop

/-- The guards that say only which handles are blobs of the journal: every blob may be
removed or opened, a handle is guarded when it is a journal blob, and a writer is guarded
when its blob is a journal blob and the writer is well formed (`JWr`). `JWr` is what
`Writer::size` needs: the end of the tip buffer fits a `u64`. -/
def Guards.journal {E : Type} [commonware_runtime.Storage E] (JBlob : SBlob E → Prop)
    (JWr : Wr E → Prop) : Guards E where
  remove _ := True
  «open» _ := True
  blob h _ := JBlob h
  writer wr _ := JBlob wr.blob.val ∧ JWr wr
  trunc wr _ := JBlob wr.blob.val ∧ JWr wr

/-- The key of blob `b` in its partition: `b.to_be_bytes()` (blobs.rs). -/
def blobKey (b : U64) : Array U8 := Commonware.Std.beBytes 8 b.toNat

/--
What the repair path assumes of the operations it calls, for a world predicate `Rest`, a
return relation `L`, a crash relation `Lc` and guards `G`. Each step law assumes a world at
rest and the guard of its argument. It promises that the step does not panic and does not
diverge, that a return is a step of `L` into a world at rest, and that a crash is a step of
`Lc`. The first three laws are about pure functions.
-/
structure RepairLaws (Rest : World → Prop) (L Lc : World → World → Prop) (G : Guards E)
    (BlobPart : String → Prop) (ops : RecOps E) : Prop where
  /-- `bool::then_some`: "Returns `Some(t)` if the `bool` is `true`, or `None` otherwise." -/
  then_some_eq : ∀ (b : Bool) (x : U64), ops.thenSome b x = pure (if b then some x else none)
  /-- `Writer::size` of a guarded writer returns a value and has no effect. It adds the
  offset and the length of the tip buffer with a checked add and panics on overflow, so the
  law holds only for a writer whose guard says that the sum fits a `u64`
  (`writer_size_total_iff` in `FixedJournalLawsWriterSize.lean`). -/
  size_pure : ∀ (wr : Wr E) (b : U64), G.writer wr b → ∃ n, ops.writerSize wr = pure n
  /-- Dropping the counted `Arc` of the blob handle of a writer that is on a blob of the
  journal: one reference less, and the drop of the blob handle at the release of the last.
  `Blob` (runtime lib.rs:924-926): "When a blob is dropped, any unsynced changes may be
  discarded. Dropping does not synchronize the blob." The guard matters: a handle of a blob of
  the checkpoint store would close the store. The count cell holds a reference: the writer is
  one the caller holds, and from a count of 0 the release is undefined behaviour
  (`RealOps.drop_blob_spec_needs_live`). The drop glue of a writer runs it first, then
  releases the tip buffer. -/
  drop_blob_spec : ∀ (wr : Wr E) (b : U64) (w : World), Rest w → G.writer wr b →
    wr.blob.Alive w → wp (ops.drop wr.blob) (stepPost2 (AtRest Rest L) Lc w fun _ _ => True) w
  /-- `Storage::remove` of one blob of a blob partition (blobs.rs `Partition::remove`). -/
  remove_blob_spec : ∀ (ctx : E) (name : String) (b : U64) (w : World), Rest w →
    BlobPart name → G.remove b →
    wp (do let f ← ops.remove ctx name (some (blobKey b)); Future.await f)
      (stepPost2 (AtRest Rest L) Lc w fun _ _ => True) w
  /-- `Storage::open` of one blob of a blob partition. It may create the blob. -/
  open_blob_spec : ∀ (ctx : E) (name : String) (b : U64) (w : World), Rest w →
    BlobPart name → G.open b →
    wp (do let f ← ops.openBlob ctx name (blobKey b); Future.await f)
      (stepPost2 (AtRest Rest L) Lc w fun r _ => ∀ h sz, r = .Ok (h, sz) → G.blob h b) w
  /-- `Writer::<Recovering>::open` on a blob handle. -/
  writer_open_spec : ∀ (h : SBlob E) (b size : U64) (wb : Usize) (cache : Cache) (w : World),
    Rest w → G.blob h b →
    wp (do let f ← ops.writerOpen h size wb cache; Future.await f)
      (stepPost2 (AtRest Rest L) Lc w fun r _ => ∀ wr, r = .Ok wr → G.writer wr b) w
  /-- `Writer::sync` (paged writer.rs): flush and make the blob durable. The writer stays on
  its blob. -/
  sync_spec : ∀ (wr : Wr E) (b : U64) (w : World), Rest w → G.writer wr b →
    wp (do let f ← ops.writerSync wr; Future.await f)
      (stepPost2 (AtRest Rest L) Lc w fun r _ => ∀ wr', r = .Ok wr' → G.writer wr' b) w
  /-- `Writer::<Recovering>::truncate` (paged writer.rs): cut the blob to a byte length and
  make the cut durable. -/
  truncate_spec : ∀ (wr : Wr E) (bytes : U64) (w : World), Rest w → G.trunc wr bytes →
    wp (do let f ← ops.writerTruncate wr bytes; Future.await f)
      (stepPost2 (AtRest Rest L) Lc w fun _ _ => True) w

omit [core.marker.Destruct E] in
/-- `RepairLaws` holds for the operations that do nothing, for every world predicate
`Rest`, every reflexive return relation, every crash relation, all guards and every set of
partition names. -/
theorem repairLaws_satisfiable (Rest : World → Prop) (L Lc : World → World → Prop)
    (hL : ∀ w, L w w) (G : Guards E) (BlobPart : String → Prop) :
    RepairLaws Rest L Lc G BlobPart (idleOps E) where
  then_some_eq _ _ := rfl
  size_pure _ _ _ := ⟨0, rfl⟩
  drop_blob_spec _ _ w hr _ _ := by
    show wp (pure ()) _ w
    rw [wp_pure]
    exact ⟨⟨hL w, hr⟩, trivial⟩
  remove_blob_spec _ _ _ w hr _ _ := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨⟨hL w, hr⟩, trivial⟩
  open_blob_spec _ _ _ w hr _ _ := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨⟨hL w, hr⟩, fun _ _ he => nomatch he⟩
  writer_open_spec _ _ _ _ _ w hr _ := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨⟨hL w, hr⟩, fun _ he => nomatch he⟩
  sync_spec wr b w hr hg := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨⟨hL w, hr⟩, fun wr' he => by cases he; exact hg⟩
  truncate_spec _ _ w hr _ := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨⟨hL w, hr⟩, trivial⟩

/-! ## Lists of map entries -/

section lists

open Commonware.Std.Collections Commonware.Std.CollectionsLaws

variable {V : Type}

/-- An entry that survives a remove was there before. -/
theorem mem_removeEntry (q : U64) {l : List (U64 × V)} {x : U64 × V}
    (h : x ∈ (removeEntry q l).2) : x ∈ l := by
  induction l with
  | nil => simp [removeEntry] at h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold removeEntry at h
    split at h
    · exact List.mem_cons_of_mem _ h
    · rcases List.mem_cons.mp h with h | h
      · exact h ▸ List.mem_cons_self
      · exact List.mem_cons_of_mem _ (ih h)

/-- The value a remove returns was stored under the removed key. -/
theorem removeEntry_some (q : U64) {l : List (U64 × V)} {v : V}
    (h : (removeEntry q l).1 = some v) : (q, v) ∈ l := by
  induction l with
  | nil => simp [removeEntry] at h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold removeEntry at h
    split at h
    · rename_i hh
      rw [hits_u64] at hh
      have hk : q = k' := by simpa using hh
      cases h
      exact hk ▸ List.mem_cons_self
    · exact List.mem_cons_of_mem _ (ih h)

/-- A remove that returns a value makes the list shorter. -/
theorem removeEntry_length (q : U64) {l : List (U64 × V)}
    (h : ((removeEntry q l).1).isSome) : (removeEntry q l).2.length < l.length := by
  induction l with
  | nil => simp [removeEntry] at h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold removeEntry at h ⊢
    split
    · exact Nat.lt_succ_self _
    · rename_i hh
      simp only [hh, Bool.false_eq_true, ite_false] at h
      exact Nat.succ_lt_succ (ih h)

/-- A key that is stored is found by a remove. -/
theorem removeEntry_of_mem {q : U64} {v : V} {l : List (U64 × V)} (h : (q, v) ∈ l) :
    ((removeEntry q l).1).isSome := by
  induction l with
  | nil => cases h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold removeEntry
    split
    · rfl
    · rename_i hh
      rcases List.mem_cons.mp h with h | h
      · cases h
        rw [hits_u64] at hh
        simp at hh
      · exact ih h

/-- An entry after an insert was there before or is the inserted one. -/
theorem mem_insertEntry (k : U64) (v : V) {l : List (U64 × V)} {x : U64 × V}
    (h : x ∈ (insertEntry k v l).2) : x ∈ l ∨ x = (k, v) := by
  induction l with
  | nil =>
    simp only [insertEntry, List.mem_singleton] at h
    exact Or.inr h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold insertEntry at h
    split at h
    · rcases List.mem_cons.mp h with h | h
      · exact Or.inr h
      · exact Or.inl h
    · rename_i hc
      have hk : k = k' := Std.compare_eq_iff_eq.mp hc
      rcases List.mem_cons.mp h with h | h
      · exact Or.inr (by rw [h, hk])
      · exact Or.inl (List.mem_cons_of_mem _ h)
    · rcases List.mem_cons.mp h with h | h
      · exact Or.inl (h ▸ List.mem_cons_self)
      · rcases ih h with h | h
        · exact Or.inl (List.mem_cons_of_mem _ h)
        · exact Or.inr h

/-- The value an insert returns was stored under the inserted key. -/
theorem insertEntry_some (k : U64) (v : V) {l : List (U64 × V)} {v' : V}
    (h : (insertEntry k v l).1 = some v') : (k, v') ∈ l := by
  induction l with
  | nil => simp [insertEntry] at h
  | cons e t ih =>
    obtain ⟨k', v''⟩ := e
    unfold insertEntry at h
    split at h
    · cases h
    · rename_i hc
      have hk : k = k' := Std.compare_eq_iff_eq.mp hc
      cases h
      exact hk ▸ List.mem_cons_self
    · exact List.mem_cons_of_mem _ (ih h)

end lists

/-! ## Steps under a kept predicate -/

section keep

variable {Rest : World → Prop} {L Lc : World → World → Prop} {P Pc : World → Prop}

variable {G : Guards Storage} {BlobPart : String → Prop}

/--
`Partition::remove` (blobs.rs): one `Storage::remove` of the blob. A predicate `P` that
return steps keep, and that implies a world at rest, holds when it returns. At a crash `Pc`
holds, which crash steps reach from `P`.
-/
theorem partition_remove_keep (R : RepairLaws Rest L Lc G BlobPart (journalOps Storage))
    (hP : ∀ w₂ w₃, P w₂ → AtRest Rest L w₂ w₃ → P w₃)
    (hPc : ∀ w₂ w₃, P w₂ → Lc w₂ w₃ → Pc w₃) (hPr : ∀ w, P w → Rest w) (p : Partition Storage)
    (b : U64) {w : World} (hn : BlobPart p.name) (hg : G.remove b) (hw : P w) :
    wp (Partition.remove.closure_0 p b)
      { ok := fun _ w' => P w', crash := fun w' => Pc w' } w := by
  unfold Partition.remove.closure_0
  simp only [core.ops.deref.Deref.deref, core.num.U64.to_be_bytes, pure_bind]
  refine call_keep2 hP hPc (R.remove_blob_spec p.context p.name b w (hPr w hw) hn hg) hw _ _
    (fun _ h => h) fun r w' hw' _ => ?_
  cases r with
  | Ok u =>
    simp only [branch_ok, pure_bind, wp_pure]
    exact hw'
  | Err e =>
    simp only [branch_err, pure_bind, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, commonware_storage.journal.Error.From_commonware_runtime_Error.from,
      wp_pure]
    exact hw'

end keep

section recovery_steps

variable {Rest : World → Prop} {L Lc : World → World → Prop} {P Pc : World → Prop}
  {G : Guards Storage}
  {BlobPart : String → Prop}

/--
`Partition::open_recovery` (blobs.rs) under guards: `Storage::open` of the blob, then
`Writer::<Recovering>::open` on it. A predicate `P` that return steps keep, and that implies
a world at rest, holds when it returns, and the writer it returns is on the blob. At a crash
`Pc` holds, which crash steps reach from `P`.
-/
theorem open_recovery_keep (R : RepairLaws Rest L Lc G BlobPart (journalOps Storage))
    (hclone : ∀ c : Cache, ∃ c', core.clone.Clone.clone c = pure c')
    (hP : ∀ w₂ w₃, P w₂ → AtRest Rest L w₂ w₃ → P w₃)
    (hPc : ∀ w₂ w₃, P w₂ → Lc w₂ w₃ → Pc w₃) (hPr : ∀ w, P w → Rest w) (p : Partition Storage)
    (b : U64) {w : World} (hn : BlobPart p.name) (hg : G.open b) (hw : P w) :
    wp (Partition.open_recovery.closure_0 p b)
      { ok := fun r w' => P w' ∧ ∀ wr, r = .Ok wr → G.writer wr b
        crash := fun w' => Pc w' } w := by
  unfold Partition.open_recovery.closure_0
  simp only [core.ops.deref.Deref.deref, core.num.U64.to_be_bytes, pure_bind]
  refine call_keep2 hP hPc (R.open_blob_spec p.context p.name b w (hPr w hw) hn hg) hw _ _
    (fun _ h => h) fun r w₁ hw₁ hb => ?_
  cases r with
  | Err e =>
    simp only [branch_err, pure_bind, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, commonware_storage.journal.Error.From_commonware_runtime_Error.from,
      wp_pure]
    exact ⟨hw₁, fun wr he => nomatch he⟩
  | Ok v =>
    obtain ⟨c', hc⟩ := hclone p.page_cache
    simp only [branch_ok, pure_bind, core.num.nonzero.NonZero.get, hc]
    refine call_keep2 hP hPc
      (R.writer_open_spec v.1 b v.2 _ c' w₁ (hPr w₁ hw₁) (hb v.1 v.2 rfl)) hw₁ _ _
      (fun _ h => h) fun r₂ w₂ hw₂ hwr => ?_
    cases r₂ with
    | Err e =>
      simp only [branch_err, pure_bind, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from, wp_pure]
      exact ⟨hw₂, fun wr he => nomatch he⟩
    | Ok wr =>
      simp only [branch_ok, pure_bind, wp_pure]
      exact ⟨hw₂, fun wr' he => by cases he; exact hwr wr rfl⟩

end recovery_steps

end Commonware.Proofs.FixedJournal
