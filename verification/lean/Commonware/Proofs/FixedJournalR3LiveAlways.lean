import Commonware.Proofs.JournalFields
import Commonware.Proofs.FixedJournalR3Live
import Commonware.Proofs.FixedJournalR3Pub
import Commonware.Proofs.MetadataRealInitFrame
import Commonware.Proofs.FixedJournalR3RebootStore
import Commonware.Proofs.PagedWriterClient
import Commonware.Proofs.PagedWriterFootOpsFrame
import Commonware.Runtime.VisitedWithin
import Commonware.Proofs.FixedJournalDropAlways
import Commonware.Proofs.FixedJournalR3PubPublish

/-!
# The live journal in every visited world

The crash statements of `Inner::sync` and `Inner::commit` for every world the run passes
through, also a run that never returns. Each is `SafeAt` of a predicate on crash states, so
the proof owes it at the start and right after each issue (`M.always_safeAt_iff`).

```text
 piece                       issues                    what keeps the crash predicate
 Writer::wait_for_sync       none (a wait)             wait_tail_always
 Writer::start_sync          writes of the tail page   PagedAlways.start_sync_always (okI),
                                                       the fence of the store partition
 Handle::await               none (a wait)             Calm
 Checkpoint::persist         writes of the store       checkpoint_persist_always,
                                                       sync_frame_always for the blobs
 drops on the error exits    closes, buffer releases   exit_always, history_always
```

The walks `start_sync_walk`, `commit_walk` and `sync_walk` hold every crash invariant that
the writing calls keep. The drops of their error exits release buffers that are valid in the
world of the exit, which the `wp` laws of the calls before it give.
-/

namespace Commonware.Proofs.FixedJournal.R3Always

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedFootOps Commonware.Proofs.PagedClient
open commonware_runtime.utils.buffer.paged.writer (Writer Append)
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.fixed (Inner)
open Commonware.Proofs.Durability
open Commonware.Proofs.FixedJournal.R3Pub (dur TornView)
open Commonware.Proofs.FixedJournal.R3Reboot (sync_frame_always)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

/-! ## Calls that keep every crash invariant -/

/-- `m` keeps every crash invariant: from a world safe for `I`, every world its run passes
through is safe for `I`. Waits, reads, syncs and closes do. -/
def Calm {α : Type} (m : M α) : Prop :=
  ∀ (I : Disk → Prop) (w : World), SafeAt I w → m.Always (SafeAt I) w

theorem calm_pure {α : Type} (a : α) : Calm (pure a : M α) :=
  fun _ _ hs => M.always_pure.mpr hs

theorem Calm.bind {α β : Type} {m : M α} {f : α → M β} (hm : Calm m)
    (hf : ∀ a, Calm (f a)) : Calm (m >>= f) := fun I w hs =>
  M.always_bind.mpr ⟨hm I w hs, fun a _ hr => hf a I _ ((hm I w hs).result_ok hr)⟩

theorem calm_ctx (x : Storage) : Calm (core.mem.drop_glue x) := calm_pure ()

theorem calm_cache (c : Cache) : Calm (core.mem.drop_glue c) := calm_pure ()

theorem calm_blob (x : SBlob Storage) : Calm (core.mem.drop_glue x) :=
  fun _ _ hs => Blob.always_close x hs

theorem calm_dropAll {T : Type} [core.marker.Destruct T] {l : List T}
    (h : ∀ x ∈ l, Calm (core.mem.drop_glue x)) : Calm (Std.dropAll l) := by
  induction l with
  | nil => exact calm_pure ()
  | cons x rest ih =>
    exact (h x (.head _)).bind fun _ => ih fun y hy => h y (.tail _ hy)

/-- The drop of a counted `Arc` keeps every crash invariant when the drop of its content does:
a step on the count cell, then at the release of the last reference the content's destructor.
No liveness premise: a release from a count of 0 visits no further world. -/
theorem calm_arc {T : Type} [core.marker.Destruct T] (a : Std.Arc T)
    (h : Calm (core.mem.drop_glue a.val)) : Calm (core.mem.drop_glue a) := by
  rw [Std.Arc.drop_glue_eq]
  refine Calm.bind (fun _ _ hs => (M.Within.noIssue
    (A := fun e => ∃ u, e = .cell (.upd a.strong.id u))
    (fun _ ⟨_, he⟩ r h => by rw [he] at h; cases h)
    (Std.Arc.within_release a.strong fun u => ⟨u, rfl⟩)).always hs) fun b => ?_
  cases b
  · exact calm_pure ()
  · exact h

/-- A computation that issues nothing keeps every crash invariant. -/
theorem calm_of_noIssue {α : Type} {m : M α} (h : m.NoIssue) : Calm m :=
  fun _ _ hs => h.always hs

/-- The drop of the partial page of a sealed blob is a buffer release, which issues nothing. -/
theorem calm_page [LawProof.OwnerDropsRun RawBytes.callerOwners] (x : Sealed (SBlob Storage)) :
    Calm (core.mem.drop_glue x.inner.val.partial_page) := by
  cases x.inner.val.partial_page with
  | none => exact calm_pure ()
  | some p => exact calm_of_noIssue (Buf.drop_buf_noIssue p)

/-- The drop of a value with parts keeps every crash invariant when each part does: a world
it passes through is one a part passes through (`M.always_dropParts`). -/
theorem calm_dropParts {cs : List (M Unit)} (h : ∀ c ∈ cs, Calm c) : Calm (M.dropParts cs) :=
  fun I _ hs => M.always_dropParts (fun c hc _ hs' => h c hc I _ hs') hs

/-- The drop of a slice keeps every crash invariant when each element's drop does. -/
theorem calm_dropSlice {T : Type} [core.marker.Destruct T] {l : List T}
    (h : ∀ x ∈ l, Calm (core.mem.drop_glue x)) : Calm (Std.dropSlice l) :=
  calm_dropParts fun c hc => by
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hc
    exact h x hx

/-- `calm_dropParts` for a value of two parts. -/
theorem calm_dropParts_pair {a b : M Unit} (ha : Calm a) (hb : Calm b) :
    Calm (M.dropParts [a, b]) := calm_dropParts fun c hc => by
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · exact ha
  · exact hb

/-- A sealed blob drops its `Arc`, whose content drops the `Arc` of the blob handle, then the
partial page, one stack entry each. -/
theorem calm_sealed [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (x : Sealed (SBlob Storage)) : Calm (core.mem.drop_glue x) :=
  calm_arc x.inner (calm_dropParts_pair (calm_arc x.inner.val.blob (calm_blob _)) (calm_page x))

/-- A paged writer drops the `Arc` of its blob handle, then releases its tip, which issues
nothing. -/
theorem calm_writer [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {Phase : Type} (x : Writer (SBlob Storage) Phase) :
    Calm (core.mem.drop_glue x) := by
  rw [PagedInv.drop_writer_eq]
  exact calm_dropParts_pair (calm_arc x.blob (calm_blob _))
    (calm_of_noIssue (Buf.noIssue_of_within (PagedTip.Laws.within_drop _)))

/-- The generated destructor of a `Writable` closes blob handles and releases buffers only. -/
theorem calm_writable [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (blobs : Writable Storage) : Calm (core.mem.drop_glue blobs) := by
  show Calm (M.dropParts [core.mem.drop_glue blobs.partition, core.mem.drop_glue blobs.tail,
    core.mem.drop_glue blobs.sealed, core.mem.drop_glue blobs.sealed_snapshot])
  refine calm_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl | rfl | rfl
  · exact calm_dropParts_pair (calm_ctx blobs.partition.context)
      (calm_cache blobs.partition.page_cache)
  · exact calm_writer blobs.tail
  · exact calm_dropSlice fun x _ => calm_sealed x
  · cases blobs.sealed_snapshot with
    | none => exact calm_pure ()
    | some a => exact calm_arc a (calm_dropSlice fun x _ => calm_sealed x)

/-- The generated destructor of a `Checkpoint`: each wrapper of the store closes its blob and
releases its buffer, which issues nothing (`Buf.drop_mut_within`). -/
theorem calm_checkpoint [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (cp : Checkpoint Storage) : Calm (core.mem.drop_glue cp) := by
  show Calm (core.mem.drop_glue cp.metadata)
  rw [drop_glue_store_wraps]
  refine fun I w hs => M.always_erase.mpr (calm_dropSlice (fun x _ => ?_) I w hs)
  rw [drop_glue_wrapper]
  exact (calm_blob x.blob).bind fun _ I _ hs =>
    M.always_erase.mpr (Buf.always_of_within (Buf.drop_mut_within _) (Buf.safeAt_cellBlind I) hs)

theorem calm_drop_if {T : Type} [core.marker.Destruct T] {x : T}
    (h : Calm (core.mem.drop_glue x)) (flag : Bool) : Calm (core.mem.drop_glue_if flag x) := by
  cases flag
  · exact calm_pure ()
  · exact h

/-- `always_bind` with the facts of the first part in the world the second starts in. -/
theorem always_then {α β : Type} {m : M α} {f : α → M β} {V : World → Prop} {w : World}
    {Q : Post α} (hm : m.Always V w) (hw : wp m Q w)
    (hf : ∀ a w₁, Q.ok a w₁ → V w₁ → (f a).Always V w₁) : (m >>= f).Always V w :=
  M.always_bind.mpr ⟨hm, fun a w₁ hr => hf a w₁ (wp_ok_of_result hw hr) (hm.result_ok hr)⟩

/-! ## `Writable::start_sync` -/

section start

variable {G : Geom} {lo : Nat} {home : Config Unit} {k : U64} {w₀ : World}

/-- `Stopped` in one crash state: the checkpoint copies that a crash state of `w0` showed, and
the bytes of every item below `k` in valid pages. -/
def StopD (G : Geom) (lo : Nat) (home : Config Unit) (k : U64) (w₀ : World) (d : Disk) : Prop :=
  (∃ d₀, crashStates w₀ d₀ ∧ copiesView home.partition d = copiesView home.partition d₀) ∧
    Backed G lo d k

theorem stopD_iff {w : World} :
    CrashSafe (StopD G lo home k w₀) w ↔ Stopped G lo home k w₀ w :=
  ⟨fun h => ⟨fun d hd => (h d hd).1, fun d hd => (h d hd).2⟩,
    fun h d hd => ⟨h.1 d hd, h.2 d hd⟩⟩

/-- A world at rest is tame. -/
theorem tame_of_rest {w : World} (hr : Rest home w) : Tame w :=
  Tame.of_pending_nil hr.wf hr.rest.idle

/-- The error exit of `Writable::start_sync` in every visited world: the partition drops
without effect, then the sealed blobs and their snapshot (`history_always`). Premises: a world
at rest where the history holds its counts and can drop (`HistoryHeld`), and `SafeAt I`
there. Outcomes: the claim covers every visited world of every outcome. -/
theorem blobs_exit_always {α : Type} (blobs : Writable Storage) (ret : α) {I : Disk → Prop}
    {w : World} (hr : Rest home w) (hh : HistoryHeld blobs w) (hs : SafeAt I w) :
    (do
      core.mem.drop_glue blobs.partition
      core.mem.drop_glue blobs.sealed
      core.mem.drop_glue blobs.sealed_snapshot
      pure ret).Always (SafeAt I) w := by
  rw [partition_glue, pure_bind, ← bind_assoc]
  have hH := history_always blobs hr hh hs
  exact M.always_bind.mpr ⟨hH, fun _ _ hr₁ => M.always_pure.mpr (hH.result_ok hr₁)⟩

/--
`Writer::wait_for_sync` on the tail in every visited world. The wait issues nothing and does
not panic, so the drop of the writer it lends never runs. On an error the writer drops in a
world with the cells of the start, where its tip is valid and apart from the count cell of its
blob handle (`PagedAlways.drop_writer_always_bufs`).

Premises: `TailAt` and `SafeAt I` at the start. Outcomes: the claim covers every visited world
of every outcome (ok, panic, crash, divergence).
-/
theorem wait_tail_always {s : Writer Blob Append} {g : Ghost} {n : U64} {w : World}
    (t : TailAt G lo s g n w) {I : Disk → Prop} (hs : SafeAt I w) :
    (Writer.wait_for_sync.closure_0 s).Always (SafeAt I) w := by
  rw [wait_for_sync_writer_eq]
  unfold waitSyncW
  rw [M.always_onDrop, M.always_congr_erase (waitPending_bind_erase_unwinding _ _ _)]
  have hw := (noIssue_waitPending t.inv.rel).always hs
  -- An error returns with nothing pending, in a fresh world with the cells of the start.
  have hwp : wp (waitPending s.sync_state)
      { ok := fun x w₁ => ∀ e, x.1 = .Err e → w₁.pending = [] ∧ w₁.Fresh ∧ w₁.cells = w.cells
        panic := False, crash := fun _ => True, div := True } w :=
    PagedFoot.wp_cells (PagedFoot.within_waitPending_io (id := s.blob.val.id)
      (PagedFoot.tkOk_of_rel t.inv.rel)) (wp_waitPending t.inv.held t.inv.rel _
      (fun _ _ _ => trivial) (fun _ _ hi hh _ hcl _ _ => ⟨hi, hh.fresh, hcl⟩)
      (fun _ _ _ _ _ _ _ h => nomatch h))
  refine M.always_bind.mpr ⟨LawProof.always_unwinding_of_wp (fun h => h) hwp hw,
    fun x w₁ hr => ?_⟩
  have hr' := M.result_ok_of_unwinding hr
  have hs₁ := hw.result_ok hr'
  obtain ⟨r, st₁⟩ := x
  cases r with
  | Err e =>
    obtain ⟨hi, hf, hcl⟩ := wp_ok_of_result hwp hr' e rfl
    refine (M.always_safeAt_bind_noIssue fun _ => M.noIssue_pure _).mpr ?_
    refine PagedAlways.drop_writer_always_bufs PagedAlways.blobDropAlways_close
      PagedInv.blobDropSafe_close _ hi hf (alive_of_cells t.inv.alive hcl) (hs := []) ?_ ?_ hs₁
    · rw [List.append_nil]
      exact (Buf.frame t.inv.shape.tip.bufs (Buf.keeps_of_cells hcl)).1
    · rw [List.append_nil, Buf.foot_of_cells hcl]
      exact t.inv.out
  | Ok _ => exact M.always_pure.mpr hs₁

/--
`Writable::start_sync` in every visited world, for every crash invariant `I` that holds at
the start and that the start of the sync of the tail keeps (`htail`). The wait on the tail
keeps `I` (`wait_tail_always`), and the error exits drop the history of the blob set
(`blobs_exit_always`), from the facts `wait_tail` and `start_tail` give of their worlds.

Premises: the blob partition is not the partition of the store, a world at rest, `Holds`,
`SafeAt I` at the start, and `htail` for every world the wait returns the waited tail in.
Outcomes: the claim covers every visited world of every outcome (ok, panic, crash, divergence).
-/
theorem start_sync_walk
    (hpart : G.part ≠ home.partition) (blobs : Writable Storage) (n : U64) {w : World}
    (hr : Rest home w) (hh : Holds G lo blobs n k w) {I : Disk → Prop} (h0 : SafeAt I w)
    (htail : ∀ g₁ w₁, (Writer.wait_for_sync.closure_0 blobs.tail).result w =
        .ok (.Ok { blobs.tail with sync_state := waited blobs.tail.sync_state }) w₁ →
      TailAt G lo { blobs.tail with sync_state := waited blobs.tail.sync_state } g₁ n w₁ →
      Synced G lo { blobs.tail with sync_state := waited blobs.tail.sync_state } g₁ k →
      FrameOf home w w₁ → SafeAt I w₁ →
      (Writer.start_sync.closure_0
        { blobs.tail with sync_state := waited blobs.tail.sync_state }).Always (SafeAt I) w₁) :
    (Writable.start_sync.closure_0 blobs).Always (SafeAt I) w := by
  obtain ⟨hpred, hfit, hsm, hhist, hout, hta, g, t, hk⟩ := hh
  have hb := t.outside hpart
  -- The drop of the tail by a failing writer method leaves the history able to drop.
  have hkeep : ∀ {w' : World},
      Buf.CellsOut (blobs.tail.blob.strong.id :: Buf.foot w (handles blobs.tail)) w w' →
      HistoryHeld blobs w' := fun hc => (hhist.keep hc (fun c hc' hm => by
        rcases List.mem_cons.mp hm with he | hm
        · exact hout (he ▸ hc')
        · exact hta.hist c hc' hm)
      fun c hc' hm => by
        obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hc'
        rcases List.mem_cons.mp hm with he | hm
        · exact (hta.pages x hx).1 (he ▸ hcx)
        · exact (hta.pages x hx).2 c hm hcx).1
  have hW := wait_tail hr t hk (FrameOf.refl hr)
    { ok := fun r w' => (∀ e, r = .Err e → Rest home w' ∧ HistoryHeld blobs w') ∧
        ∀ s', r = .Ok s' → s' = { blobs.tail with sync_state := waited blobs.tail.sync_state } ∧
          ∃ g', TailAt G lo s' g' n w' ∧ Synced G lo s' g' k ∧ FrameOf home w w' ∧
            w'.cells = w.cells
      panic := True, crash := fun _ => True, div := True }
    (fun _ _ => trivial)
    (fun _ _ hr' _ hc' => ⟨fun _ _ => ⟨hr', hkeep hc'⟩, fun _ h => nomatch h⟩)
    (fun _ g' t' hs' hF' hcl => ⟨(fun _ h => nomatch h),
      fun _ h => by cases h; exact ⟨rfl, g', t', hs', hF', hcl⟩⟩)
  have hA := wait_tail_always t h0
  unfold Writable.start_sync.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, M.onDrops_pure_bind, M.always_onDrops,
    M.always_withDrops_bind, M.onDrop_pure_bind, M.always_onDrop, M.always_withDrop_bind,
    Writer.wait_for_sync,
    Writer.start_sync, pure_bind, Future.await]
  refine M.always_bind.mpr ⟨hA, fun r w₁ hr₁ => ?_⟩
  have hv := hA.result_ok hr₁
  obtain ⟨herr, hq⟩ := wp_ok_of_result hW hr₁
  cases r with
  | Err e =>
    obtain ⟨hr₁', hh₁⟩ := herr e rfl
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
      commonware_storage.journal.Error.From_commonware_runtime_Error.from]
    exact blobs_exit_always _ _ hr₁' hh₁ hv
  | Ok s₁ =>
    obtain ⟨rfl, g₁, t₁, hs₁, hF₁, hcl₁⟩ := hq s₁ rfl
    simp only [core.ops.try_trait.Try.branch, pure_bind, M.always_withDrop_bind,
      M.always_withDrops_bind]
    have hB := htail g₁ w₁ hr₁ t₁ hs₁ hF₁ hv
    have hfe₁ : Buf.foot w₁ (handles blobs.tail) = Buf.foot w (handles blobs.tail) :=
      Buf.foot_of_cells hcl₁
    -- An error of the start of the tail's sync drops the tail: the history can drop after it.
    have hT := start_tail hr t₁ hb hk.1 hs₁ hfit hsm hF₁
      { ok := fun r w' => ∀ e, r = .Err e → Rest home w' ∧ HistoryHeld blobs w'
        panic := True, crash := fun _ => True, div := True }
      (fun _ _ => trivial)
      (fun _ w' hr' _ hc' => by
        have hc'' : Buf.CellsOut (blobs.tail.blob.strong.id :: Buf.foot w₁ (handles blobs.tail))
            w₁ w' := hc'
        rw [hfe₁] at hc''
        exact fun _ _ => ⟨hr', hkeep ((Buf.CellsOut.of_cells hcl₁).trans hc'' fun _ _ h => h)⟩)
      (fun _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ h => nomatch h)
    refine M.always_bind.mpr ⟨hB, fun r w₂ hr₂ => ?_⟩
    have hv₂ := hB.result_ok hr₂
    cases r with
    | Err e =>
      obtain ⟨hr₂', hh₂⟩ := wp_ok_of_result hT hr₂ e rfl
      simp only [pure_bind, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact blobs_exit_always _ _ hr₂' hh₂ hv₂
    | Ok x =>
      simp only [pure_bind, hpred, core.clone.Clone.clone,
        commonware_runtime.utils.handle.Handle.from_future_eq, handle_eq]
      exact M.always_pure.mpr hv₂

/-- `Writer::start_sync` on the tail in every visited world: the crash states keep the copies
of `w0` (the writes go to the tail blob, outside the fence of the store) and the backing of
`k` (`okI` of the writer with a ghost whose last sync covers `k`). -/
theorem tail_start_always
    {s : Writer Blob Append} {g : Ghost} {n : U64} {w : World}
    (hr : Rest home w₀) (t : TailAt G lo s g n w)
    (hb : ¬ w₀.disk.partIdx home.partition s.blob.val.id)
    (hkle : k.toNat ≤ (lo + 1) * G.perBlob) (hs : Synced G lo s g k) (hfit : Fits s)
    (hsm : SmallTip s) (hF : FrameOf home w₀ w) :
    (Writer.start_sync.closure_0 s).Always (SafeAt (StopD G lo home k w₀)) w := by
  have h1 := PagedAlways.start_sync_always PagedAlways.blobDropAlways_close
    PagedInv.blobDropSafe_close t.inv hfit hsm
  have h2 := PagedAlways.start_sync_always_outside PagedFootOps.within_drop_close
    PagedInv.blobDropSafe_close (framed_stable _ _ _)
    PagedAlways.framed_cellBlind hb t.inv hfit hsm hF.1
  refine (h1.and h2).mono fun w' h => ⟨h.1.tame, stopD_iff.mpr
    ⟨LawsW.old_of_framed (hr.rest.framed home.partition) h.2,
      t.backed_crashOk hkle hs h.1.crashSafe⟩⟩

/--
From a world at rest, `Writable::start_sync` in every visited world: every crash state shows
the checkpoint copies that a crash state of the world of the call showed, and backs `k`. Premises as
`Journal.Model.start_sync_spec`.
-/
theorem start_sync_always
    (hpart : G.part ≠ home.partition) (blobs : Writable Storage)
    (n : U64) {w : World} (hr : Rest home w) (hh : Holds G lo blobs n k w) :
    (Writable.start_sync.closure_0 blobs).Always (SafeAt (StopD G lo home k w)) w := by
  obtain ⟨-, hfit, hsm, -, -, -, g, t, hk⟩ := id hh
  exact start_sync_walk hpart blobs n hr hh
    ⟨tame_of_rest hr, stopD_iff.mpr ⟨Old.refl _ w, t.backed hk⟩⟩
    fun _ _ _ t₁ hs₁ hF₁ _ => tail_start_always hr t₁ (t.outside hpart) hk.1 hs₁ hfit hsm hF₁

/-- The await of the handle of a started sync waits for a ticket or returns at once: it
issues nothing. -/
theorem calm_await
    {st : Store} {blobs : Writable Storage} {h : Handle Unit} {n : U64}
    {w : World} (hs : SyncOf G lo home st blobs h n k w₀ w) :
    Calm (commonware_runtime.utils.handle.Handle.await h) := by
  obtain ⟨-, -, -, ⟨-, -, -, -, -, -, g, t, -⟩, -, ⟨h, hh, rfl⟩, -⟩ := hs
  suffices hc : Calm (commonware_runtime.utils.handle.Handle.await h) from
    fun I w' hs' => M.always_onDrop.mpr (hc I w' hs')
  have hrel := t.inv.rel
  cases hst : blobs.tail.sync_state with
  | Dirty =>
    rw [hst] at hh
    exact hh.elim
  | Clean =>
    rw [hst] at hh
    have hh' : h = ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩ := hh
    subst hh'
    exact fun _ _ hs => (M.Within.noIssue (fun _ he _ hr => by subst hr; exact he)
      (commonware_runtime.utils.handle.Handle.ticketOnly_ready (.Ok ()))).always hs
  | Pending c =>
    rw [hst] at hh hrel
    have hh' : h = ⟨c._0.fut⟩ := hh
    subst hh'
    obtain ⟨tk, rfl⟩ := ticketState_of_rel hrel
    exact fun _ _ hs => (noIssue_syncHandle_fut tk).always hs

end start

/-! ## `Inner::commit` -/

section commit

variable {A : Type} {G : Geom} {lo : Nat} {home : Config Unit}

/--
`Inner::commit` in every visited world, for every crash invariant `I` that the start of the
sync of the blob set keeps (`hS`). The await of its handle issues nothing (`calm_await`). The
error exits drop the checkpoint, after the await also the blob set (`exit_always`), from the
facts of `start_sync_spec` and `await_spec`.

Premises: a world at rest, the blob partition is not the store partition, `Holds`, `Apart`,
a store of two copies, and `hS`. Outcomes: the claim covers every visited world of every
outcome (ok, panic, crash, divergence).
-/
theorem commit_walk
    (j : Inner Storage A) (k : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hh : Holds G lo j.blobs j.bounds.«end» k w)
    (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2) {I : Disk → Prop}
    (hS : (Writable.start_sync.closure_0 j.blobs).Always (SafeAt I) w) :
    (Inner.commit.closure_0 j).Always (SafeAt I) w := by
  unfold Inner.commit.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, M.onDrops_pure_bind, M.always_onDrops,
    M.always_withDrops_bind, M.onDrop_pure_bind, M.always_onDrop, M.always_withDrop_bind,
    start_sync_call,
    pure_bind]
  refine always_then hS
    (start_sync_spec hpart j.blobs j.bounds.«end» k hr hh j.checkpoint.metadata hap) ?_
  rintro r w₁ ⟨-, hres⟩ hv₁
  cases r with
  | Err e =>
    obtain ⟨-, hrest₁, hbuf₁⟩ := hres
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    exact exit_always _ _ _ false true hrest₁ (fun h => nomatch h) (fun _ => h2)
      (fun _ => by rw [List.append_nil]; exact hbuf₁) hv₁
  | Ok x =>
    obtain ⟨blobs', hd⟩ := x
    have hdq := hres.drop
    simp only [core.ops.try_trait.Try.branch, pure_bind, M.always_withDrop_bind,
      M.always_withDrops_bind]
    refine always_then (calm_await hres _ _ hv₁) (await_spec hres) ?_
    rintro r₂ w₂ ⟨-, -, hrest₂, -, -, -, hwh₂, hap₂⟩ hv₂
    cases r₂ with
    | Err e =>
      simp only [pure_bind, hdq, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from, commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact exit_always _ _ _ true true hrest₂ (fun _ => ⟨hwh₂, fun _ => hap₂.out⟩) (fun _ => h2)
        (fun _ => by rw [List.append_nil]; exact bufs_left hap₂.bufs) hv₂
    | Ok u =>
      simp only [pure_bind, hdq, mark_durable_eq]
      exact M.always_pure.mpr hv₂

/--
From a world at rest, `Inner::commit` in every visited world: every crash state shows
the checkpoint copies that a crash state of the world of the call showed, and backs `k`. Premises as
`R3Live.commit_model`.
-/
theorem commit_always
    (j : Inner Storage A) (k : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hh : Holds G lo j.blobs j.bounds.«end» k w)
    (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2) :
    (Inner.commit.closure_0 j).Always (SafeAt (StopD G lo home k w)) w :=
  commit_walk j k hr hpart hh hap h2 (start_sync_always hpart j.blobs j.bounds.«end» hr hh)

end commit

/-! ## `Checkpoint::persist` and `Inner::sync` -/

section sync

variable {A : Type} {G : Geom} {lo : Nat} {home : Config Unit}

/--
`Checkpoint::persist` in every visited world: every crash state shows the entries a crash
state of `w` showed, the persisted entries, or a torn image of this commit whose checksum
verifies, and meets every predicate `I` of the blob partition that every crash state of `w`
met. Premises: a usable store under `home` with room for one commit and the keys 1, 2 and 3,
a tame world, a blob partition other than the partition of the store.
-/
theorem persist_always
    (hpart : G.part ≠ home.partition) (cp : Checkpoint Storage)
    (ipb b wm : U64) {w : World} (hlive : (storeContract 0).Live cp.metadata w)
    (hhome : ((storeContract 0).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract 0).abs cp.metadata).headroom)
    (hkeys : CpKeys ((storeContract 0).abs cp.metadata).staged) (ht : Tame w)
    {I : Disk → Prop} (hI : Disk.LocalTo G.part I) (hs : CrashSafe I w) :
    (Checkpoint.persist.closure_0 cp ipb b wm).Always (SafeAt fun d => I d ∧
      ((∃ d₀, crashStates w d₀ ∧ dur 0 home d = dur 0 home d₀) ∨
        dur 0 home d = persisted ((storeContract 0).abs cp.metadata).staged ipb b wm ∨
        TornView (persistS (storeContract 0) cp ipb b wm).metadata w
          (copiesView home.partition d))) w := by
  have hfit := FixedJournal.Real.fits_persist_la hlive hkeys ipb b wm
  have hst := staged_persistS (storeContract 0) cp ipb b wm
  have habs := hst.1 ((storeContract 0).valid_of_live _ _ hlive)
  have hl' := hst.2.1 w hlive
  have hroom' : 0 < ((storeContract 0).abs
      (persistS (storeContract 0) cp ipb b wm).metadata).headroom := by
    rw [habs]; exact hroom
  have hhome' : ((storeContract 0).abs
      (persistS (storeContract 0) cp ipb b wm).metadata).home = home := by
    rw [habs]; exact hhome
  have hstaged : ((storeContract 0).abs (persistS (storeContract 0) cp ipb b wm).metadata).staged =
      persisted ((storeContract 0).abs cp.metadata).staged ipb b wm := by rw [habs]
  have a2 := cp_sync_always (Staged.refl realContract _) hl'.1 hroom' hfit ht
  have a3 := sync_frame_always 0 _ hl' hroom' hfit (hhome' ▸ hpart) hI ht hs
  rw [persist_body (storeContract 0) _ _ _ _ ((storeContract 0).valid_of_live _ _ hlive),
    M.always_onDrop]
  refine (a2.and a3).mono fun v ⟨⟨htv, h2⟩, _, h3⟩ => ⟨htv, fun d hd => ⟨h3 d hd, ?_⟩⟩
  rcases h2 d hd with ⟨d0, hd0, he⟩ | he | hb
  · change Checkpoint.durableOf (storeContract 0) _ d =
      Checkpoint.durableOf (storeContract 0) _ d0 at he
    rw [durableOf_home hhome'] at he
    exact .inl ⟨d0, hd0, he⟩
  · change Checkpoint.durableOf (storeContract 0) _ d = _ at he
    rw [durableOf_home hhome'] at he
    exact .inr (.inl (he.trans hstaged))
  · exact .inr (.inr (R3Pub.tornView_of (n := 0) hb (R3Pub.home_staged (n := 0) hst
      ((storeContract 0).valid_of_live _ _ hlive) hhome)))

/-- The store handle whose commit `Inner::sync` makes: the checkpoint of `j` with the boundary
and the end staged as watermark. -/
noncomputable def syncStore
    (j : Inner Storage A) : Store :=
  (persistS (storeContract 0) j.checkpoint j.perBlob j.bounds.start
    j.bounds.«end»).metadata

/--
The crash predicate of `Inner::sync` called in world `w`, in one crash state: the bytes of
every item below `k` in valid pages, and checkpoint entries that a crash state of `w` showed,
or the bytes of every item below `bounds.end` in valid pages together with the committed
entries or a torn image of the commit whose checksum verifies, over the copies of `w`. And
the checkpoint store reopens, or the crash state shows that torn image.
-/
def SyncD
    (G : Geom) (lo : Nat) (home : Config Unit) (j : Inner Storage A) (k : U64)
    (w : World) (d : Disk) : Prop :=
  Backed G lo d k ∧ ((∃ d₀, crashStates w d₀ ∧ dur 0 home d = dur 0 home d₀) ∨
    Backed G lo d j.bounds.«end» ∧
      (dur 0 home d = syncEntries j ∨ TornView (syncStore j) w (copiesView home.partition d))) ∧
    (Opens home.partition d ∨ TornView (syncStore j) w (copiesView home.partition d))

theorem syncD_of_stopD
    {j : Inner Storage A} {k : U64} {w : World} {d : Disk}
    (hop : CrashSafe (Opens home.partition) w) (h : StopD G lo home k w d) :
    SyncD G lo home j k w d :=
  let ⟨⟨d₀, hd₀, he⟩, hk⟩ := h
  ⟨hk, .inl ⟨d₀, hd₀, durableOf_copies he⟩, .inl ((opens_copies he).mpr (hop d₀ hd₀))⟩

/--
`Inner::sync` in every visited world, for every crash invariant `I` that the start of the sync
of the blob set keeps (`hS`) and that `Checkpoint::persist` keeps after the await (`hP`). The
await issues nothing (`calm_await`). The error exits drop the checkpoint, after the await the
blob set and the checkpoint, after the persist the blob set (`exit_always`), from the facts of
`start_sync_spec`, `await_spec`, `R3Pub.persist_both_safe` and `R3Pub.persist_holds`.

Premises: `SyncReady`, `hS`, and `hP` from every world the await returns Ok in.
Outcomes: the claim covers every visited world of every outcome (ok, panic, crash, divergence).
-/
theorem sync_walk
    (j : Inner Storage A) (k : U64) {w : World} (hr : SyncReady G lo home j k w)
    {I : Disk → Prop} (hS : (Writable.start_sync.closure_0 j.blobs).Always (SafeAt I) w)
    (hP : ∀ blobs' w₂,
      (awaitPost G lo home j.checkpoint.metadata blobs' j.bounds.«end» k w).ok (.Ok ()) w₂ →
      SafeAt I w₂ →
      (Checkpoint.persist.closure_0 j.checkpoint j.perBlob j.bounds.start
        j.bounds.«end»).Always (SafeAt I) w₂) :
    (Inner.sync.closure_0 j).Always (SafeAt I) w := by
  have h2 : j.checkpoint.metadata._0.state.blobs.size = 2 := hr.live.1.valid.two
  unfold Inner.sync.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, M.onDrops_pure_bind, M.always_onDrops,
    M.always_withDrops_bind, M.onDrop_pure_bind, M.always_onDrop, M.always_withDrop_bind,
    start_sync_call,
    pure_bind]
  refine always_then hS
    (start_sync_spec hr.part j.blobs j.bounds.«end» k hr.rest hr.holds j.checkpoint.metadata
      hr.apart) ?_
  rintro r w₁ ⟨-, hres⟩ hv₁
  cases r with
  | Err e =>
    obtain ⟨-, hrest₁, hbuf₁⟩ := hres
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    exact exit_always _ _ _ false true hrest₁ (fun h => nomatch h) (fun _ => h2)
      (fun _ => by rw [List.append_nil]; exact hbuf₁) hv₁
  | Ok x =>
    obtain ⟨blobs', hd⟩ := x
    have hdq := hres.drop
    simp only [core.ops.try_trait.Try.branch, pure_bind, M.always_withDrop_bind,
      M.always_withDrops_bind]
    refine always_then (calm_await hres _ _ hv₁) (await_spec hres) ?_
    rintro r₂ w₂ hpost hv₂
    cases r₂ with
    | Err e =>
      obtain ⟨-, -, hrest₂, -, -, -, hwh₂, hap₂⟩ := hpost
      simp only [pure_bind, hdq, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from, commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact exit_always _ _ _ true true hrest₂ (fun _ => ⟨hwh₂, fun _ => hap₂.out⟩) (fun _ => h2)
        (fun _ => by rw [List.append_nil]; exact bufs_left hap₂.bufs) hv₂
    | Ok u =>
      cases u
      have hA := hP blobs' w₂ hpost hv₂
      obtain ⟨hkept₂, hkeep₂, hrest₂, -, -, hholds, -, hap₂⟩ := hpost
      have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
        (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
      have hfit := FixedJournal.Real.fits_persist_la hlive₂ hr.keys j.perBlob j.bounds.start
        j.bounds.«end»
      -- An error of the persist returns at rest with the blob set able to drop.
      have hW := Journal.wp_and (R3Pub.persist_both_safe (n := 0) (lo := lo) hr.part
        j.checkpoint j.perBlob j.bounds.start j.bounds.«end» hlive₂ hr.home hr.room hfit hrest₂)
        (R3Pub.persist_holds (n := 0) hr.part j.checkpoint j.perBlob j.bounds.start
          j.bounds.«end» hlive₂ hr.home hr.room hfit hrest₂ (hholds rfl) hap₂)
      simp only [pure_bind, mark_durable_eq, core.num.nonzero.NonZero.get, persist_call,
        Future.await]
      rw [M.always_withDrops_bind]
      refine always_then hA hW ?_
      rintro r₃ w₃ ⟨⟨-, hrest₃⟩, hholds₃, -⟩ hv₃
      cases r₃ with
      | Ok cp' =>
        simp only [pure_bind]
        exact M.always_pure.mpr hv₃
      | Err e =>
        simp only [pure_bind, core.ops.try_trait.FromResidual.from_residual,
          core.convert.From.from]
        exact exit_always _ _ _ _ false hrest₃ (fun _ => ⟨hholds₃.held, fun h => nomatch h⟩)
          (fun h => nomatch h) (fun h => nomatch h) hv₃

/--
From a world at rest, `Inner::sync` in every visited world, also when the run never returns:
every crash state meets `SyncD`. Premises as `R3Main.sync_model`: `SyncReady` (a world at
rest, a usable store with room and the keys 1, 2 and 3, a blob set that holds `bounds.end` in
its tail blob and knows `k` durable), and every crash state of `w` reopens the store.
-/
theorem sync_always
    (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) (hop : CrashSafe (Opens home.partition) w) :
    (Inner.sync.closure_0 j).Always (SafeAt (SyncD G lo home j k w)) w := by
  refine sync_walk j k hr ((start_sync_always hr.part j.blobs j.bounds.«end» hr.rest
      hr.holds).mono fun _ h => h.mono fun _ => syncD_of_stopD hop) fun _ w₂ hpost hv₂ => ?_
  obtain ⟨hkept₂, hkeep₂, hrest₂, hk₂, hback, -⟩ := hpost
  have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
    (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
  have hpf := Journal.Model.persist_frame j.checkpoint j.perBlob j.bounds.start
    j.bounds.«end» (bufs_left hr.apart.bufs) hkeep₂
  have hback₂ := hback rfl
  have hP := persist_always hr.part j.checkpoint j.perBlob
    j.bounds.start j.bounds.«end» hlive₂ hr.home hr.room hr.keys (tame_of_rest hrest₂)
    (I := fun d => Backed G lo d k ∧ Backed G lo d j.bounds.«end»)
    (fun d d' hs h => ⟨backed_local G lo k d d' hs h.1, backed_local G lo _ d d' hs h.2⟩)
    (fun d hd => ⟨hk₂ d hd, hback₂ d hd⟩)
  have hO := (opens_persist_v (n := 0) j.checkpoint j.perBlob j.bounds.start
    j.bounds.«end» hlive₂ hr.room (FixedJournal.Real.fits_persist_la hlive₂ hr.keys
      j.perBlob j.bounds.start j.bounds.«end») hr.home (tame_of_rest hrest₂)
    (hkept₂.2.copies_opens hop)).always
  have hps := R3Pub.home_staged (staged_persistS (storeContract 0) j.checkpoint
    j.perBlob j.bounds.start j.bounds.«end»)
    ((storeContract 0).valid_of_live _ _ hlive₂) hr.home
  have hA := (hP.and hO).mono (V' := SafeAt (SyncD G lo home j k w)) fun v hv =>
    ⟨hv.1.1, fun d hd => by
      obtain ⟨⟨hkd, hed⟩, ho⟩ := hv.1.2 d hd
      refine ⟨hkd, ?_, R3Pub.opensOr_tornView (w := w) (hv.2.2 d hd) hps hpf.1 hpf.2⟩
      rcases ho with ⟨d₀, hd₀, he⟩ | he | hb
      · obtain ⟨d₁, hd₁, he₁⟩ := hkept₂.old d₀ hd₀
        exact .inl ⟨d₁, hd₁, he.trans he₁⟩
      · exact .inr ⟨hed, .inl he⟩
      · exact .inr ⟨hed, .inr ((R3Pub.tornView_frame hpf.1 hpf.2).mp hb)⟩⟩
  exact hA

end sync

end Commonware.Proofs.FixedJournal.R3Always
