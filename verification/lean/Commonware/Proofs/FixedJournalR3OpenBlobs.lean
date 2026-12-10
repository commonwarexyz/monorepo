import Commonware.Proofs.FixedJournalR3OpenSteps
import Commonware.Proofs.FixedJournalR3OpenCut

/-!
# `Recovery::open` at the model storage: the blob steps with their bytes

The steps of the recovery path of `Recovery::open` that read or open blobs, at the model
storage `Storage` next to the checkpoint store of `storeContract n`, with what each keeps
of the bytes of the blobs.

```text
 cuts_of_crashSafe     a fact every crash state shows under the name of a settled object
                       holds of each crash content of that object
 scan_names_m          Partition::scan_names: same disk, the names of the partition
 select_m              Partition::select: the partition with blobs and its names
```
-/

namespace Commonware.Proofs.FixedJournal.R3Open

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W
open Commonware.Proofs.FixedJournal.LawsW (BlobBacked NamedHas)
open Commonware.Proofs.FixedJournal.Recover (Names)
open Commonware.Proofs.PagedSync (FileIn Cuts)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.metadata (Config)

/-! ## Scans -/

/-- A scan that finds no partition finds no name in it. -/
theorem scan_missing {w : World} {p : String}
    (h : (w.completion (.scan p)).1 = .names (.Err .partitionMissing)) :
    w.disk.names p = [] := by
  simp only [World.completion, Disk.complete, Disk.completeScan] at h
  repeat' split at h
  all_goals first
    | (cases h; done)
    | (unfold nameError at h; split at h <;> cases h)
    | skip
  all_goals (rename_i h1 h2; simp_all [Disk.hasPartition])

/-- Code sees `PartitionMissing` only for the model's missing partition: an injected failure
reaches it under another variant. -/
theorem ofModel_partitionMissing {e : Error} {s : alloc.string.String}
    (h : ofModel e = commonware_runtime.Error.PartitionMissing s) : e = .partitionMissing := by
  cases e <;> simp [ofModel, errorOfTag] at h ⊢
  split at h
  · rename_i c hc
    generalize ht : tagOfCode c = t at hc h
    cases t <;> simp at h
    simp [Error.ofRust] at hc
  · cases h


section scans

variable {H : Nat → Prop} {BlobPart : String → Prop} {home : Config Unit} {w : World}

/--
`Partition::scan_names` (blobs.rs) of a partition other than the one of the store, at the
model storage: one `Storage::scan`, a missing partition read as no names.

Premises: a world at rest for the open store `home`, whose partition is not `BlobPart`, and
a `BlobPart` name.

Outcomes. Ok or Err: the world after the scan request, at rest, with the same disk, cells,
weak memory and views, a step that keeps the store usable and loses no backing. Ok: the names
linked in the partition, in some order. A failed scan whose error is a missing partition reads
as no names, and the model reports that error only for a partition with no name
(`scan_missing`). Panic: never. Crash: a step that writes nothing. Divergence: never.
-/
theorem scan_names_m (n : Nat) (Bk : Disk → U64 → Prop) (hhome : ¬ BlobPart home.partition)
    (ctx : Storage) (name : String) (hr : RestH H BlobPart home w) (hb : BlobPart name) :
    wp (Partition.scan_names.closure_0 ctx name)
      { ok := fun r w' => RestH H BlobPart home w' ∧ HomeStep n home Bk w w' ∧
          w'.disk = w.disk ∧ (w'.cells = w.cells ∧ w'.weak = w.weak ∧ w'.views = w.views) ∧
          ∀ names, r = .Ok names → names.toList.Perm (w.disk.names name)
        crash := fun w' => QuietStep home Bk w w' } w := by
  have hex : wp (do let f ← commonware_runtime.Storage.scan ctx name; Future.await f)
      (LawsW.exactPost w (.scan name) fun r =>
        ∃ r0, (w.completion (.scan name)).1 = .names r0 ∧ r = resOf List.toArray r0) w := by
    simp only [storage_scan, pure_bind]
    exact scan_exact hr.rest ctx name
  unfold Partition.scan_names.closure_0
  simp only [← bind_assoc]
  rw [wp_bind]
  refine wp_mono (wp_and (scan_m n Bk hhome ctx name w hr hb) hex) ?_ (fun h => h.1.elim) ?_
    (fun h => h.1.elim)
  · rintro r w' ⟨⟨⟨hst, hr'⟩, hd, hperm⟩, hw', r0, h0, hr0⟩
    subst hw'
    have hcells : (w.after (.scan name)).cells = w.cells ∧
        (w.after (.scan name)).weak = w.weak ∧ (w.after (.scan name)).views = w.views :=
      ⟨rfl, rfl, rfl⟩
    cases r with
    | Ok names =>
      simp only [Post.bind_ok, pure_bind, wp_pure]
      exact ⟨hr', hst, hd, hcells, fun names' he => by cases he; exact hperm names rfl⟩
    | Err e =>
      simp only [Post.bind_ok, pure_bind]
      split
      · simp only [alloc.vec.Vec_Global.new, pure_bind, wp_pure]
        refine ⟨hr', hst, hd, hcells, fun names' hn => ?_⟩
        cases hn
        rename_i s _
        cases r0 with
        | Ok l => cases hr0
        | Err e' =>
          simp only [resOf_err, core.result.Result.Err.injEq] at hr0
          have he' := ofModel_partitionMissing hr0.symm
          subst he'
          rw [scan_missing h0]
      · simp only [wp_pure]
        exact ⟨hr', hst, hd, hcells, fun names' hn => nomatch hn⟩
  · rintro w' ⟨h, -⟩
    exact h

/--
`Partition::select` (blobs.rs) at the model storage, for a journal whose legacy partition
`pre` links no blob: it scans `pre` and `{pre}-blobs` and picks `{pre}-blobs`.

Premises: a world at rest for the open store `home`, whose partition is not `BlobPart`, both
names are `BlobPart`, and the legacy partition links no name.

Outcomes. Ok or Err: a world at rest with the same disk, cells, weak memory and views, a step
that keeps the store usable and loses no backing. Ok: the partition `{pre}-blobs` with the
names linked in it, in some order (`scan_names_m`). Panic: never. Crash: a step that writes
nothing. Divergence: never.
-/
theorem select_m (n : Nat) (Bk : Disk → U64 → Prop) (hhome : ¬ BlobPart home.partition)
    (ctx : Storage) (pre : String) (hr : RestH H BlobPart home w) (h₁ : BlobPart pre)
    (h₂ : BlobPart (blobsName pre)) (hleg : w.disk.names pre = []) :
    wp (Partition.select.closure_0 ctx pre)
      { ok := fun r w' => RestH H BlobPart home w' ∧ HomeStep n home Bk w w' ∧
          w'.disk = w.disk ∧ (w'.cells = w.cells ∧ w'.weak = w.weak ∧ w'.views = w.views) ∧
          ∀ p names, r = .Ok (p, names) →
            p = blobsName pre ∧
              names.toList.Perm (w.disk.names (blobsName pre))
        crash := fun w' => QuietStep home Bk w w' } w := by
  unfold Partition.select.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, M.onDrop_pure_bind, wp_onDrop,
    Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new,
    Commonware.Std.Fmt.format_blobs, core.hint.must_use, pure_bind, Partition.scan_names]
  rw [wp_bind]
  refine wp_mono (scan_names_m n Bk hhome ctx pre hr h₁) ?_ False.elim (fun _ h => h)
    False.elim
  rintro r₁ w₁ ⟨hr₁, hs₁, hd₁, hc₁, hn₁⟩
  simp only [Post.bind_ok]
  cases r₁ with
  | Err e =>
    simp only [branch_err, pure_bind, FixedRecovery.from_residual_err, wp_pure]
    exact ⟨hr₁, hs₁, hd₁, hc₁, fun _ _ he => nomatch he⟩
  | Ok legacy =>
    have hl0 : legacy = #[] := by
      have h := hn₁ legacy rfl
      rw [hleg] at h
      exact Array.toList_eq_nil_iff.mp (List.Perm.eq_nil h)
    subst hl0
    simp only [FixedRecovery.branch_ok, pure_bind, core.ops.deref.Deref.deref]
    rw [wp_bind]
    refine wp_mono (scan_names_m n Bk hhome ctx _ hr₁ h₂) ?_ False.elim
      (fun w₂ h => hs₁.quiet.trans h) False.elim
    rintro r₂ w₂ ⟨hr₂, hs₂, hd₂, hc₂, hn₂⟩
    simp only [Post.bind_ok]
    cases r₂ with
    | Err e =>
      simp only [branch_err, pure_bind, FixedRecovery.from_residual_err, wp_pure]
      exact ⟨hr₂, hs₁.trans hs₂, hd₂.trans hd₁,
        ⟨hc₂.1.trans hc₁.1, hc₂.2.1.trans hc₁.2.1, hc₂.2.2.trans hc₁.2.2⟩,
        fun _ _ he => nomatch he⟩
    | Ok fresh =>
      simp only [FixedRecovery.branch_ok, pure_bind, alloc.vec.Vec.is_empty, Array.size_empty,
        beq_self_eq_true, ↓reduceIte, wp_pure]
      refine ⟨hr₂, hs₁.trans hs₂, hd₂.trans hd₁,
        ⟨hc₂.1.trans hc₁.1, hc₂.2.1.trans hc₁.2.1, hc₂.2.2.trans hc₁.2.2⟩,
        fun p names he => ?_⟩
      cases he
      refine ⟨rfl, ?_⟩
      rw [← hd₁]
      exact hn₂ _ rfl

end scans

/-! ## The prefix scan of a recovering writer -/

section scan

variable {n : Nat} {H : Nat → Prop} {BlobPart : String → Prop} {home : Config Unit} {w : World}

/-- A step that only reads keeps the world at rest, the objects of the partition of `home`,
the stored replies, every crash state and every object. -/
theorem kept_of_quiet {w' : World} (hr : RestH H BlobPart home w)
    (hq : Commonware.Proofs.PagedScan.Quiet w w') :
    Kept n H BlobPart home (fun _ => False) w w' := by
  have hd := hq.ro.disk
  refine ⟨⟨⟨hq.ro.idle, hq.ro.fresh, hd ▸ hr.rest.links⟩, hd ▸ hr.wf, hd ▸ hr.homeIn,
    hd ▸ hr.outOf⟩, ⟨⟨by rw [hd]; exact Disk.SameOn.refl _ _, hq.replies⟩,
      fun d' h => ⟨d', (hq.ro.noNew hr.rest.idle) d' h, rfl⟩⟩,
    fun j f _ hf => by rw [hd]; exact hf⟩

/--
`PagedRecovery::recoverable_prefix_len_at_most` of a tracked writer next to an open store.

Premises: a world at rest for the store and a writer tracked with some cut.

Outcomes. Ok or Err: the scan only reads: the world is at rest on the same disk and every
object and crash state is kept (`Kept` with no touched object). Ok: the scanned length
`scanOf` of what the writer shows. Panic: never. Crash: no new crash state. Divergence:
never.
-/
theorem scan_tracked_m {ps T D : Nat} {nm : BlobName} {wr : FixedRecovery.Wr Storage}
    {g : PagedInv.Ghost}
    (hr : RestH H BlobPart home w) (ht : TrackedG ps nm T D wr g w) (proven maxSize : U64)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    wp (commonware_runtime.utils.buffer.paged.writer.Writer.recoverable_prefix_len_at_most.closure_0
        wr proven maxSize buf o)
      { ok := fun r w' => Kept n H BlobPart home (fun _ => False) w w' ∧ (∀ v, r = .Ok v →
          v.toNat = Commonware.Proofs.PagedScan.scanOf wr g.f.visible proven.toNat
            maxSize.toNat) ∧ Buf.CellsOut [] w w'
        panic := False
        crash := fun w' => Commonware.Proofs.PagedOpen.NoNewCrash w w'
        div := False } w := by
  have hinv := ht.att.inv
  have hcp : PagedInv.cpOf wr + (if wr.partial_page_state.isSome then 1 else 0) < 2 ^ 64 := by
    have h1 := Commonware.Proofs.PagedShrink.fits_cp ht.att.fits
    have h2 : PagedInv.cpOf wr + 1 ≤ (PagedInv.cpOf wr + 1) * (PagedInv.psOf wr + 12) :=
      Nat.le_mul_of_pos_right _ (by omega)
    unfold fileMax dataOffset at h1
    split <;> omega
  refine wp_mono (Commonware.Proofs.PagedScan.recoverable_prefix_len_at_most_spec
    hr.rest.idle hr.rest.fresh hinv.held.plain.handle hinv.shape.ps_pos hcp proven maxSize buf o)
    ?_ False.elim (fun _ h => h) False.elim
  rintro r w' ⟨hq, hn⟩
  exact ⟨kept_of_quiet hr hq, hn, PagedInv.cellsOut_of_keepsRange hq.ro.keeps⟩

end scan

end Commonware.Proofs.FixedJournal.R3Open
