import Commonware.Proofs.FixedJournalR3OpenModel

/-!
# `Recovery::open` at the model storage: the clear path

When the checkpoint stages a clear target `t`, `Recovery::open` completes the clear before it
opens any stored blob (`complete_clear`, fixed.rs 597). The walk of the generated code:

```text
 remove_all(p)             legacy partition     remove_all_m
 remove_all(p-blobs)       blob partition       remove_all_m
 open_recovery(tail)       blob of t            R3W.open_recovery_m
 finish_clear(ipb, t)      commit               finish_m: no clear target, boundary and
                                                watermark t, or a torn image that verifies
```

Every crash state shows a `ClearView`: the staged clear with a watermark of at most `t`, the
finished clear, or a torn image of its commit that verifies. The finished clear backs `t` in
`LawsW.Backed G lo` only when no blob from `lo` holds an item below `t` (`t <= lo * perBlob`),
and `repair_to` asks a blob-aligned `t`. Both are the blob-aligned start of `LawsW.Backed`
(`ClearReadyM.below`, `ClearReadyM.aligned`).
-/

namespace Commonware.Proofs.FixedJournal.R3Open

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W Commonware.Proofs.FixedJournal.R3R
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked Backed)
open Commonware.Proofs.FixedJournal.Recover (blobKey)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit} {H : Nat → Prop}

variable {BP : String → Prop}

/-- `Partition::remove_all` (blobs.rs) of partition `p`, next to an open store: one
`Storage::remove` of the whole partition, where a missing partition counts as removed. It
keeps every object it does not touch and returns in the world after the remove. It does not
panic and ends. -/
theorem remove_all_m (hhome : ¬ BP home.partition) (ctx : Storage) (p : String) (hb : BP p)
    {w : World} (hr : RestH H BP home w) :
    wp (Partition.remove_all.closure_0 ctx p)
      { ok := fun _ w' => Kept n H BP home ((Request.remove p none).touches w.disk) w w' ∧
          w' = w.after (.remove p none)
        panic := False
        crash := fun w' => KeptCrash n home ((Request.remove p none).touches w.disk) w w'
        div := False } w := by
  have h2 : wp (do let f ← commonware_runtime.Storage.remove ctx p none; Future.await f)
      (LawsW.exactPost w (.remove p none) fun _ => True) w := by
    simp only [storage_remove, pure_bind]
    exact LawsW.remove_exact hr.rest ctx p none
  unfold Partition.remove_all.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, wp_withDrops, M.onDrop_pure_bind, wp_onDrop,
    wp_call_await]
  refine wp_mono (wp_and (remove_kept (n := n) hhome ctx p none hr hb) h2) ?_ (fun h => h.1) ?_
    (fun h => h.1)
  · rintro r w' ⟨⟨hk, -⟩, hw, -⟩
    simp only [Post.bind_ok]
    cases r with
    | Ok u =>
      simp only [wp_pure]
      exact ⟨hk, hw⟩
    | Err e =>
      by_cases hm : ∃ s, e = .PartitionMissing s
      · obtain ⟨s, rfl⟩ := hm
        simp only [pure_bind, wp_pure]
        exact ⟨hk, hw⟩
      · cases e <;> first
          | exact (hm ⟨_, rfl⟩).elim
          | (simp only [pure_bind, wp_pure]
             exact ⟨hk, hw⟩)
  · rintro w' ⟨hk, -⟩
    exact hk

/-- `Checkpoint::finish_clear` next to the journal: the commit post with no proviso, a world at
rest on return, and every object of partition `q`, which is not the one of the store, kept
(`Framed` by the disk before). -/
theorem finish_m
    {q : String} (hq : q ≠ home.partition) (cp : Checkpoint Storage) (ipb t : U64)
    {w : World} (hlive : (storeContract n).Live cp.metadata w)
    (hhome : ((storeContract n).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (finishS (storeContract n) cp ipb t).metadata)
    (hr : RestH H BP home w) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb t)
      (Post.and (Post.and (commitPostSafe (storeContract n) cp w
        (clearFinished ((storeContract n).abs cp.metadata).staged ipb t)
          ((storeContract n).Torn (finishS (storeContract n) cp ipb t).metadata w))
        (restPost _ (RestH H BP home)))
        { ok := fun _ w' => Framed q (w.disk.partIdx q) w.disk w'
          panic := True, crash := fun _ => True, div := True }) w := by
  have hv := (storeContract n).valid_of_live _ _ hlive
  have hs := staged_finishS (storeContract n) cp ipb t
  refine wp_and (wp_and (finish_clear_safe (storeContract n) cp ipb t hlive hroom hfit) ?_) ?_
  · rw [finish_clear_eq (storeContract n) _ _ _ hv]
    exact commit_rest (commitRest_h H BP home) hs hlive hhome hroom hfit hr
  · rw [finish_clear_eq (storeContract n) _ _ _ hv, sync_closure_eq (storeContract n), wp_bind]
    have habs := hs.1 hv
    have hl := hs.2.1 w hlive
    have hhome' : ((storeContract n).abs (finishS (storeContract n) cp ipb t).metadata).home =
        home := by rw [habs]; exact hhome
    have hroom' : 0 < ((storeContract n).abs
        (finishS (storeContract n) cp ipb t).metadata).headroom := by rw [habs]; exact hroom
    have hq' : q ≠ (finishS (storeContract n) cp ipb t).metadata._0.partition := by
      rw [← hhome'] at hq
      exact hq
    obtain ⟨hX, hf⟩ := hl.1.framed hl.2 hq'
    have hframe := sync_framed writeRule hl.1 hroom' hfit hX hf
    refine wp_mono hframe ?_ (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
    intro r w' hf'
    simp only [Post.bind_ok, wp_pure]
    exact hf'

/-- `Checkpoint::finish_clear` keeps a weak counter (as `R3R.persist_weakCounter`). -/
theorem finish_weakCounter
    (cp : Checkpoint Storage) (ipb t : U64) {w : World}
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (finishS (storeContract n) cp ipb t).metadata)
    {id : Nat} {x : U64} (hx : w.WeakCounter id x) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb t) (keepPost fun w' => w'.WeakCounter id x) w := by
  have hv := (storeContract n).valid_of_live _ _ hlive
  have hs := staged_finishS (storeContract n) cp ipb t
  rw [finish_clear_eq (storeContract n) _ _ _ hv, sync_closure_eq (storeContract n), wp_bind]
  have habs := hs.1 hv
  have hl := hs.2.1 w hlive
  have hroom' : 0 < ((storeContract n).abs
      (finishS (storeContract n) cp ipb t).metadata).headroom := by rw [habs]; exact hroom
  refine wp_mono (sync_weakCounter hl.1 hroom' hfit hx) ?_ (fun _ => trivial) (fun _ h => h)
    (fun _ => trivial)
  intro r w' hc
  simp only [Post.bind_ok, wp_pure]
  exact hc

/-- The staging of `finish_clear` keeps the store's buffers. -/
theorem handles_finishS
    (cp : Checkpoint Storage) (ipb t : U64) :
    (storeContract n).handles (finishS (storeContract n) cp ipb t).metadata =
      (storeContract n).handles cp.metadata := by
  unfold finishS
  rw [Model.handles_persistS]
  show bufsOf ((storeContract n).removeS cp.metadata 2)._0 = bufsOf cp.metadata._0
  exact Model.bufsOf_removeS _ _

/-- The checkpoint that `finish_clear` stages has the buffers of `cp` (`handles_finishS`): their
validity and a run that kept their cells carry over. -/
theorem finish_frame
    (cp : Checkpoint Storage) (ipb t : U64) {w w' : World}
    (hb : Buf.Bufs w ((storeContract n).handles cp.metadata))
    (hk : Buf.Keeps (Buf.foot w ((storeContract n).handles cp.metadata)) w w') :
    Buf.Bufs w (bufsOf (finishS (storeContract n) cp ipb t).metadata._0 ++ []) ∧
    Buf.Keeps (Buf.foot w (bufsOf (finishS (storeContract n) cp ipb t).metadata._0 ++ [])) w w' := by
  have hhx := handles_finishS (n := n) cp ipb t
  rw [List.append_nil]
  exact ⟨(congrArg (Buf.Bufs w) hhx).mpr hb,
    (congrArg (fun hs => Buf.Keeps (Buf.foot w hs) w w') hhx).mpr hk⟩

/-- `Checkpoint::finish_clear` changes, of the cells of `w`, only cells of the store's
buffers, on every return. On Ok the buffers of the checkpoint it returns are valid and reach
those cells or new ones. Premises: those of the commit in `finish_m`, and the store's buffers
are valid. -/
theorem finish_cells
    (cp : Checkpoint Storage) (ipb t : U64) {w : World}
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (finishS (storeContract n) cp ipb t).metadata)
    (hb : Buf.Bufs w ((storeContract n).handles cp.metadata)) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb t)
      { ok := fun r w' =>
          Buf.CellsOut (Buf.foot w ((storeContract n).handles cp.metadata)) w w' ∧
          ∀ cp', r = .Ok cp' → Buf.Bufs w' ((storeContract n).handles cp'.metadata) ∧
            Buf.FootFrom (Buf.foot w ((storeContract n).handles cp.metadata)) w w'
              ((storeContract n).handles cp'.metadata)
        panic := True, crash := fun _ => True, div := True } w := by
  have hs := staged_finishS (storeContract n) cp ipb t
  have hv := (storeContract n).valid_of_live _ _ hlive
  have hh := handles_finishS (n := n) cp ipb t
  rw [finish_clear_eq (storeContract n) _ _ _ hv, sync_closure_eq (storeContract n), wp_bind]
  have h := (storeContract n).sync_bufs _ w [] (hs.2.1 w hlive) (by rw [hs.1 hv]; exact hroom)
    hfit (by rw [hh, List.append_nil]; exact hb)
  refine wp_mono h ?_ id (fun _ _ => trivial) id
  intro r w' hr'
  simp only [Post.bind_ok, wp_pure]
  rw [← hh]
  refine ⟨hr'.2.2.2.1, fun cp' he => ?_⟩
  cases r with
  | Ok m =>
    cases he
    have hb' := hr'.1
    simp only [resOwn, List.append_nil] at hb'
    exact ⟨hb', hr'.2.2.2.2⟩
  | Err e => cases he

/-! ## The clear path -/

/-- What a crash state of the clear path shows, as entries `e`: the staged clear, the finished
clear, or a torn image of the commit of `finish_clear` that verifies, over the copies `cp`
keeps in `w`, the world of the call. -/
def ClearView
    (n : Nat) (home : Config Unit) (cfg : R3Pub.JCfg) (cp : Checkpoint Storage)
    (t : U64) (w : World) (d : Disk) : Prop :=
  R3Pub.dur n home d = st0 n cp ∨
    R3Pub.dur n home d = clearFinished (st0 n cp) cfg.items_per_blob.val t ∨
    R3Pub.TornView (finishS (storeContract n) cp cfg.items_per_blob.val t).metadata w
      (copiesView home.partition d)

/-- A crash state of the clear path: it shows a `ClearView`, and it reopens the store unless it
shows the torn image of the commit of `finish_clear`. -/
def ClearD
    (n : Nat) (home : Config Unit) (cfg : R3Pub.JCfg) (cp : Checkpoint Storage)
    (t : U64) (w : World) (d : Disk) : Prop :=
  ClearView n home cfg cp t w d ∧
    (Opens home.partition d ∨
      R3Pub.TornView (finishS (storeContract n) cp cfg.items_per_blob.val t).metadata w
        (copiesView home.partition d))

/-- A disk with the copies of a disk of the clear path is one. -/
theorem ClearD.copies
    {cfg : R3Pub.JCfg} {cp : Checkpoint Storage} {t : U64} {w : World}
    {d d' : Disk} (he : copiesView home.partition d' = copiesView home.partition d)
    (h : ClearD n home cfg cp t w d) : ClearD n home cfg cp t w d' := by
  have hdur : R3Pub.dur n home d' = R3Pub.dur n home d := durableOf_copies he
  unfold ClearD ClearView
  rw [hdur, he]
  exact ⟨h.1, h.2.imp_left (opens_copies he).mpr⟩

/--
What the clear path of `Recovery::open` needs at the model storage, for the clear target `t`
that the checkpoint stages. The checkpoint is usable, stored under `home`, has room for two
commits, uses the keys 1, 2 and 3, and every crash state shows what it stages, a watermark of
at most `t`. The world is at rest for the store with ids `H`. The blobs are in `{p}-blobs`
with the layout `G`. There is room for one more page under the name of the blob of `t` and
the id counter of the page cache exists. The target is a multiple of `items_per_blob` and at
most the first item of blob `lo`: the blob-aligned start of `LawsW.Backed`. The buffers of
the checkpoint store are valid.
-/
structure ClearReadyM
    [commonware_codec.codec.FixedSize A] (n : Nat) (G : Geom) (lo : Nat)
    (home : Config Unit) (H : Nat → Prop) (cfg : R3Pub.JCfg) (cp : Checkpoint Storage) (t : U64)
    (w : World) : Prop where
  live : (storeContract n).Live cp.metadata w
  home_eq : ((storeContract n).abs cp.metadata).home = home
  clear : clearOf (st0 n cp) = some t
  clear_wm : WmLe (st0 n cp) t
  settled : CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w
  room2 : 2 ≤ ((storeContract n).abs cp.metadata).headroom
  keys : CpKeys (st0 n cp)
  rest : RestH H (Bo home) home w
  part : G.part = blobsName cfg.partition
  hpart : G.part ≠ home.partition
  legacy : cfg.partition ≠ home.partition
  key : ∀ x : U64, G.key x.toNat = blobKey x
  per_blob : G.perBlob = cfg.items_per_blob.val.toNat
  per_blob_pos : 0 < G.perBlob
  item : G.item = (chunk A).toNat
  page : (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat = G.ps
  page_pos : (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val ≠ 0
  cap : PagedTip.nextMul (PagedTip.un cfg.write_buffer.val) G.ps < 2 ^ 64
  room : Room G.ps (nmOf G (blobOf t cfg.items_per_blob.val)) w
  cnt : ∃ x : U64, w.WeakCounter (PagedOpen.OpenEnv.counter cfg.page_cache).id x
  below : t.toNat ≤ lo * G.perBlob
  aligned : t.toNat % G.perBlob = 0
  store_bufs : Buf.Bufs w ((storeContract n).handles cp.metadata)

/-- What `complete_clear` returns on Ok: an empty recovery at `t` with one writer, at the blob
of `t`, that holds no byte, and a checkpoint that stages the finished clear, which every crash
state shows and reopens. The writer holds its count (`WApart`), the buffers of the checkpoint
are valid, and the count cell of the writer and the cells its handles reach are no cells of
those buffers. The partition handle has the write buffer of the configuration and the id
counter of the page cache exists. -/
structure ClearedM
    (n : Nat) (G : Geom) (home : Config Unit) (H : Nat → Prop) (cfg : R3Pub.JCfg)
    (cp : Checkpoint Storage) (t : U64) (r : Recovery Storage A) (w' : World) : Prop where
  cfg_eq : r.cfg = cfg
  partition : r.partition.name = blobsName cfg.partition
  cache : r.partition.page_cache = cfg.page_cache
  bounds : r.bounds = ⟨t, t⟩
  watermark : r.watermark = t
  bounded : r.bounded = false
  discarded : r.discarded = #[]
  pending : ∃ wr, r.pending = ⟨[(blobOf t cfg.items_per_blob.val, wr)]⟩ ∧
    WrT G H w' wr (blobOf t cfg.items_per_blob.val) 0
  live : (storeContract n).Live r.checkpoint.metadata w'
  home_eq : ((storeContract n).abs r.checkpoint.metadata).home = home
  staged : ((storeContract n).abs r.checkpoint.metadata).staged =
    clearFinished (st0 n cp) cfg.items_per_blob.val t
  room : ((storeContract n).abs cp.metadata).headroom ≤
    ((storeContract n).abs r.checkpoint.metadata).headroom + 1
  durable : CrashSafe (fun d => R3Pub.dur n home d =
    clearFinished (st0 n cp) cfg.items_per_blob.val t ∧ Opens home.partition d) w'
  counts : WApart r.pending.entries w'
  store_bufs : Buf.Bufs w' ((storeContract n).handles r.checkpoint.metadata)
  store_apart : OutsideW (Buf.foot w' ((storeContract n).handles r.checkpoint.metadata))
    r.pending.entries w'
  wbuf : r.partition.write_buffer = cfg.write_buffer
  cnt : ∃ x : U64, w'.WeakCounter (PagedOpen.OpenEnv.counter r.partition.page_cache).id x

/-- The postcondition of `complete_clear`: every crash state meets `ClearD` wherever it
stops, a return is at rest, and an Ok result is `ClearedM`. -/
def clearPostM
    (n : Nat) (G : Geom) (home : Config Unit) (H : Nat → Prop) (cfg : R3Pub.JCfg)
    (cp : Checkpoint Storage) (t : U64) (w : World) :
    Post (core.result.Result (Recovery Storage A) JError) where
  ok res w' := RestH H (Bo home) home w' ∧
    CrashSafe (ClearD n home cfg cp t w) w' ∧
    ∀ r, res = .Ok r → ClearedM n G home H cfg cp t r w'
  crash w' := CrashSafe (ClearD n home cfg cp t w) w'

section clear

variable [commonware_codec.codec.FixedSize A]

/--
`Recovery::complete_clear` at the model storage: the clear to `t` that the checkpoint stages is
completed before any stored blob is opened.

Premises: `ClearReadyM`. Outcomes. Ok r: at rest, every crash state shows a
`ClearView`, and `ClearedM`: an empty recovery at `t` with one writer at the blob of `t`, whose
checkpoint stages the finished clear that every crash state shows. Err: at rest and every
crash state shows a `ClearView`. Panic: never. Crash: every crash state shows a `ClearView`.
Divergence: never.
-/
theorem complete_clear_m [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (ctx : Storage) (cfg : R3Pub.JCfg)
    (cp : Checkpoint Storage) (t : U64) {w : World}
    (hr : ClearReadyM (A := A) n G lo home H cfg cp t w) :
    wp (Recovery.complete_clear.closure_0 (A := A) ctx cfg cp t)
      (clearPostM n G home H cfg cp t w) w := by
  have hS : ∀ w₂ w₃,
      CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w₂ →
      QuietStep home (Backed G lo) w₂ w₃ →
      CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w₃ :=
    fun _ _ h hq => durable_kept h hq.1
  have hV : ∀ w₂ w₃,
      CrashSafe (ClearD n home cfg cp t w) w₂ →
      QuietStep home (Backed G lo) w₂ w₃ →
      CrashSafe (ClearD n home cfg cp t w) w₃ :=
    fun _ _ h hq => hq.1.copies_keep (fun _ _ he hd => ClearD.copies he hd) h
  have hSV : ∀ w',
      CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w' →
      CrashSafe (ClearD n home cfg cp t w) w' :=
    fun _ h d hd => ⟨.inl (h d hd).1, .inl (h d hd).2⟩
  unfold Recovery.complete_clear.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, wp_withDrops, M.onDrop_pure_bind, wp_onDrop,
    wp_withDrop, core.num.nonzero.NonZero.get,
    Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new, Commonware.Std.Fmt.format_blobs,
    core.hint.must_use, core.ops.deref.Deref.deref,
    Partition.remove_all, pure_bind, wp_bind, wp_await]
  have hper : RInt.toInt cfg.items_per_blob.val ≠ 0 := by
    have := hr.per_blob_pos
    rw [hr.per_blob] at this
    rw [toInt_eq_toNat]
    omega
  have hx144 : ∀ (P' : World → Prop),
      (∀ w₂ w₃, P' w₂ → QuietStep home (Backed G lo) w₂ w₃ → P' w₃) →
      (∀ w', P' w' →
        CrashSafe (ClearD n home cfg cp t w) w') →
      ∀ (e : JError) (flag : Bool) (w₁ : World), RestH H (Bo home) home w₁ → P' w₁ →
        (flag = true → Buf.Bufs w₁ ((storeContract n).handles cp.metadata)) →
        wp (do
          core.mem.drop_glue_if flag cp
          core.mem.drop_glue cfg
          core.mem.drop_glue ctx
          pure (core.result.Result.Err e : core.result.Result (Recovery Storage A) JError))
          (clearPostM (A := A) n G home H cfg cp t w) w₁ := by
    intro P' hP' hPV e flag w₁ hr₁ hw₁ hck
    refine checkpoint_if_then cp flag _ _ P' hP' hr₁ (fun h => ⟨hr.live.1.valid.two, hck h⟩) hw₁
      hPV fun w₂ hr₂ h₂ => ?_
    refine drop_then (home_cfg (n := n) cfg).quiet _ _ P' hP' hr₂ h₂ hPV fun w₃ hr₃ h₃ => ?_
    refine drop_then (home_ctx (n := n) ctx).quiet _ _ P' hP' hr₃ h₃ hPV fun w₄ hr₄ h₄ => ?_
    rw [wp_pure]
    exact ⟨hr₄, hPV w₄ h₄, fun r hr => nomatch hr⟩
  have hx134 : ∀ (P' : World → Prop),
      (∀ w₂ w₃, P' w₂ → QuietStep home (Backed G lo) w₂ w₃ → P' w₃) →
      (∀ w', P' w' →
        CrashSafe (ClearD n home cfg cp t w) w') →
      ∀ (e : JError) (pend : FixedRecovery.Pending Storage) (pt : Partition Storage)
        (flag : Bool) (w₁ : World), RestH H (Bo home) home w₁ → P' w₁ →
        WApart pend.entries w₁ →
        (flag = true → Buf.Bufs w₁ ((storeContract n).handles cp.metadata) ∧
          CountsOut n cp pend.entries w₁) →
        wp (do
          core.mem.drop_glue pend
          core.mem.drop_glue pt
          core.mem.drop_glue_if flag cp
          core.mem.drop_glue cfg
          core.mem.drop_glue ctx
          pure (core.result.Result.Err e : core.result.Result (Recovery Storage A) JError))
          (clearPostM (A := A) n G home H cfg cp t w) w₁ := by
    intro P' hP' hPV e pend pt flag w₁ hr₁ hw₁ hh₁ hck
    refine Model.drop_then_on (quiet_pending pend (dropCells (pend.entries.map (·.2)) w₁)) _ _
      P' hP' hr₁ ⟨hh₁, fun _ h => h⟩ hw₁ hPV fun w₂ hr₂ h₂ hc₂ => ?_
    rw [Model.partition_glue, pure_bind]
    refine hx144 P' hP' hPV e flag w₂ hr₂ h₂ fun h3 => ?_
    obtain ⟨hb, ho⟩ := hck h3
    exact ho.bufs_of_counts hb hc₂ fun _ h => h
  refine wp_mono (remove_all_m (n := n) (fun h => h rfl) ctx cfg.partition hr.legacy hr.rest)
    ?_ False.elim ?_ False.elim
  · rintro r₁ w₁ ⟨k₁, rfl⟩
    have hs₁ := durable_kept hr.settled k₁.home.2
    have hl₁ :=
      (k₁.home.liveRest hr.live hr.home_eq hr.rest.rest k₁.rest.rest (Buf.keeps_of_cells rfl)).1
    cases r₁ with
    | Err e =>
      simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind,
        FixedRecovery.from_residual_err]
      exact hx144 _ hS hSV _ true _ k₁.rest hs₁
        fun _ => live_bufs hl₁
    | Ok u =>
      simp only [wp_withDrops, Post.bind_ok, FixedRecovery.branch_ok, pure_bind, wp_bind,
        wp_withDrop]
      have hb₂ : Bo home (blobsName cfg.partition) := by rw [← hr.part]; exact hr.hpart
      refine wp_mono (remove_all_m (n := n) (fun h => h rfl) ctx (blobsName cfg.partition) hb₂
        k₁.rest) ?_ False.elim ?_ False.elim
      · rintro r₂ w₂ ⟨k₂, rfl⟩
        have hs₂ := durable_kept hs₁ k₂.home.2
        have hl₂ :=
          (k₂.home.liveRest hl₁ hr.home_eq k₁.rest.rest k₂.rest.rest (Buf.keeps_of_cells rfl)).1
        cases r₂ with
        | Err e =>
          simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind,
            FixedRecovery.from_residual_err]
          exact hx144 _ hS hSV _ true _ k₂.rest hs₂
            fun _ => live_bufs hl₂
        | Ok u₂ =>
          obtain ⟨c, hchild⟩ : ∃ c, commonware_runtime.Supervisor.child ctx "blobs" = pure c :=
            ⟨ctx, R3Pub.child_blobs ctx⟩
          have hcache' : core.clone.Clone.clone cfg.page_cache = pure cfg.page_cache := rfl
          simp only [wp_withDrops, Post.bind_ok, FixedRecovery.branch_ok, pure_bind, hchild,
            hcache',
            Partition.new, position_to_blob_eq _ _ hper,
            alloc.collections.btree.map.BTreeMap_Global.new, Partition.open_recovery, wp_bind,
            wp_withDrop, wp_await]
          obtain ⟨x0, hcnt⟩ := hr.cnt
          have hnm : (⟨blobsName cfg.partition,
              Commonware.Std.beBytes 8 (blobOf t cfg.items_per_blob.val).toNat⟩ : BlobName) =
              nmOf G (blobOf t cfg.items_per_blob.val) := by
            rw [nmOf, hr.key, hr.part]
            rfl
          have hroom : Room (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat
              ⟨blobsName cfg.partition,
                Commonware.Std.beBytes 8 (blobOf t cfg.items_per_blob.val).toNat⟩
              ((w.after (.remove cfg.partition none)).after
                (.remove (blobsName cfg.partition) none)) := by
            rw [hr.page, hnm]
            exact room_after_remove _ _ (room_after_remove _ _ hr.room)
          refine wp_mono (open_recovery_m (n := n) (fun h => h rfl)
            ⟨c, blobsName cfg.partition, cfg.page_cache, cfg.write_buffer⟩ hb₂
            (blobOf t cfg.items_per_blob.val) k₂.rest hr.page_pos (by rw [hr.page]; exact hr.cap)
            hroom (x := x0) hcnt) ?_ False.elim ?_ False.elim
          · rintro r₃ w₃ ⟨k₃, -, hok₃, hcells₃⟩
            have hs₃ := durable_kept hs₂ k₃.home.2
            have hl₃ := k₃.live k₂.rest hl₂ hr.home_eq hcells₃.1 (fun _ h => nomatch h)
            have hk₃ : Buf.Keeps (Buf.foot w ((storeContract n).handles cp.metadata)) w w₃ :=
              ⟨hcells₃.1.1, fun c hm => hcells₃.1.2 c (Buf.foot_lt (live_bufs hr.live) c hm)
                List.not_mem_nil⟩
            simp only [Post.bind_ok]
            cases r₃ with
            | Err e =>
              simp only [FixedRecovery.branch_err, pure_bind, FixedRecovery.from_residual_err]
              exact hx134 _ hS hSV _ _ _ true _ k₃.rest hs₃ (WApart.nil _) fun _ =>
                  ⟨live_bufs hl₃, fun _ h => nomatch h⟩
            | Ok wr =>
              obtain ⟨hid, -, hcnt₃, g, f0, hatt, -⟩ := hok₃ wr rfl
              have hwr₃ : WrT G H w₃ wr (blobOf t cfg.items_per_blob.val) 0 := by
                refine ⟨hid, g, ?_⟩
                have h := hatt.tracked_zero
                rw [hr.page, hnm] at h
                exact h
              have hnone : ∀ (k : U64) (v : Wr Storage),
                  (Commonware.Std.Collections.insertEntry k v []).1 = none := fun _ _ => rfl
              have hdrop : core.mem.drop_glue (none : Option (Wr Storage)) = pure () := rfl
              simp only [FixedRecovery.branch_ok, pure_bind,
                alloc.collections.btree.map.BTreeMap.insert, hnone, hdrop]
              have hlive₃ : (storeContract n).Live cp.metadata w₃ := hl₃
              have hfx := finish_frame cp cfg.items_per_blob.val t (live_bufs hr.live) hk₃
              have hview : ∀ w₅, OldOrNewOr (durableOf (storeContract n) cp) w₃ w₅
                  (clearFinished (st0 n cp) cfg.items_per_blob.val t)
                  ((storeContract n).Torn
                    (finishS (storeContract n) cp cfg.items_per_blob.val t).metadata w₃) →
                  CrashSafe (fun d => Opens home.partition d ∨ (storeContract n).Torn
                    (finishS (storeContract n) cp cfg.items_per_blob.val t).metadata w₃ d) w₅ →
                  CrashSafe (ClearD n home cfg cp t w) w₅ := by
                intro w₅ h hop d' hd'
                rw [durableOf_home hr.home_eq] at h
                have hps := R3Pub.home_staged (staged_finishS (storeContract n) cp
                  cfg.items_per_blob.val t) ((storeContract n).valid_of_live _ _ hr.live)
                  hr.home_eq
                refine ⟨?_, R3Pub.opensOr_tornView (w := w) (hop d' hd') hps hfx.1 hfx.2⟩
                rcases h d' hd' with ⟨d, hd, he⟩ | he | hb
                · exact .inl (he.trans (hs₃ d hd).1)
                · exact .inr (.inl he)
                · exact .inr (.inr ((R3Pub.tornView_frame hfx.1 hfx.2).mp
                    (R3Pub.tornView_of hb hps)))
              simp only [wp_withDrops, finish_clear_call, pure_bind, wp_bind, wp_withDrop, wp_await]
              have hroom₃ : 0 < ((storeContract n).abs cp.metadata).headroom := by
                have := hr.room2; omega
              have hfit₃ := FixedJournal.Real.fits_finish_la hr.live hr.keys
                cfg.items_per_blob.val t
              have hopens := opens_finish_clear (n := n) cp cfg.items_per_blob.val t hlive₃
                hroom₃ hfit₃ hr.home_eq fun d hd => (hs₃ d hd).2

              -- The removes and the open changed no cell of `w`, and the writer's count cell
              -- and the cells its handles reach are new: none is a cell of the store's buffers.
              have hoc := OpenCells.of_cells (w := w) (by rfl) hcells₃
              obtain ⟨hnew, hff⟩ := hoc.2 wr rfl
              have hsf₃ := PagedInv.foot_of_cellsOut_nil hr.store_bufs hoc.1
              have hsb₃ : Buf.Bufs w₃ ((storeContract n).handles cp.metadata) :=
                (Buf.frame hr.store_bufs ⟨hoc.1.1, fun c hm =>
                  hoc.1.2 c (Buf.foot_lt hr.store_bufs c hm) List.not_mem_nil⟩).1
              have hout₃ : wr.blob.strong.id ∉
                  Buf.foot w₃ ((storeContract n).handles cp.metadata) := fun hm => by
                rw [hsf₃] at hm
                have := Buf.foot_lt hr.store_bufs _ hm
                omega
              have hfo₃ : ∀ c ∈ Buf.foot w₃ (PagedInv.handles wr),
                  c ∉ Buf.foot w₃ ((storeContract n).handles cp.metadata) := fun c hc hm => by
                rw [hsf₃] at hm
                have := Buf.foot_lt hr.store_bufs _ hm
                rcases hff c hc with h1 | h1
                · exact absurd h1 List.not_mem_nil
                · omega
              have hlt₃ : wr.blob.strong.id < w₃.cells.length := by
                obtain ⟨n', l', hh, -⟩ := hwr₃.alive
                exact PagedInv.lt_of_holds hh

              -- The commit changes only cells of the store's buffers: the writer keeps its count.
              refine wp_mono (wp_and (wp_and (wp_and (finish_m (n := n) (H := H) (BP := Bo home)
                hr.hpart cp cfg.items_per_blob.val t hlive₃ hr.home_eq hroom₃ hfit₃ k₃.rest) hopens)
                (finish_cells (n := n) cp cfg.items_per_blob.val t hlive₃ hroom₃ hfit₃ hsb₃))
                (finish_weakCounter (n := n) cp cfg.items_per_blob.val t hlive₃ hroom₃ hfit₃ hcnt₃))
                ?_ (fun h => h.1.1.1.1.1.elim) ?_ (fun h => h.1.1.1.1.1.elim)
              · rintro r₅ w₅ ⟨⟨⟨⟨⟨hcm, hr₅⟩, hf₅⟩, hop₅⟩, hcl₅, hcp₅⟩, hcnt₅⟩
                have hck := countKept_of_cellsOut hcl₅ hwr₃.bufs hout₃ hfo₃
                obtain ⟨hal₅, hou₅⟩ := hck hwr₃.alive hwr₃.out
                have hk₅ : Buf.Keeps (Buf.foot w₃ (PagedInv.handles wr)) w₃ w₅ :=
                  ⟨hcl₅.1, fun c hm => hcl₅.2 c (Buf.foot_lt hwr₃.bufs c hm) (hfo₃ c hm)⟩
                have hheld : WApart [(blobOf t cfg.items_per_blob.val, wr)] w₅ :=
                  WApart.single hal₅ (Buf.frame hwr₃.bufs hk₅).1 hou₅
                cases r₅ with
                | Ok cp' =>
                  obtain ⟨hl, hst, hh, -, hroom', hdur⟩ := hcm
                  rw [durableOf_home hr.home_eq] at hdur
                  obtain ⟨hsb₅, hsff₅⟩ := hcp₅ cp' rfl
                  have hwf₅ : Buf.foot w₅ (PagedInv.handles wr) =
                      Buf.foot w₃ (PagedInv.handles wr) :=
                    Buf.foot_keeps hwr₃.bufs hk₅
                  have hap₅ : OutsideW (Buf.foot w₅ ((storeContract n).handles cp'.metadata))
                      [(blobOf t cfg.items_per_blob.val, wr)] w₅ := fun x hx => by
                    rw [List.mem_singleton.mp hx]
                    refine ⟨hsff₅.not_mem hout₃ hlt₃, fun c hc => ?_⟩
                    rw [hwf₅] at hc
                    exact hsff₅.not_mem (hfo₃ c hc) (Buf.foot_lt hwr₃.bufs c hc)
                  simp only [Post.bind_ok, FixedRecovery.branch_ok, pure_bind,
                    alloc.vec.Vec_Global.new, wp_pure]
                  refine ⟨hr₅, fun d hd => ⟨.inr (.inl (hdur d hd)), .inl (hop₅ d hd)⟩,
                    fun r hr' => ?_⟩
                  cases hr'
                  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl,
                    ⟨wr, rfl, hwr₃.kept_files hf₅.kept hr₅ hk₅ hck⟩, hl, hh.trans hr.home_eq,
                    hst,
                    hroom', fun d hd => ⟨hdur d hd, hop₅ d hd⟩, hheld, hsb₅, hap₅, rfl,
                    ⟨_, hcnt₅⟩⟩
                | Err e =>
                  simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind,
                    FixedRecovery.from_residual_err]
                  exact hx134 _ hV (fun _ h => h) _ _ _ false _ hr₅ (hview w₅ hcm hop₅) hheld
                    fun h => by cases h
              · rintro w₅ ⟨⟨⟨⟨⟨hcm, -⟩, -⟩, hop₅⟩, -⟩, -⟩
                exact hview w₅ hcm hop₅
          · rintro w₃ ⟨kc, -⟩
            exact hSV _ (durable_kept hs₂ kc.old)
      · intro w₂ hk₂
        exact hSV _ (durable_kept hs₁ hk₂.old)
  · intro w₁ hk₁
    exact hSV _ (durable_kept hr.settled hk₁.old)

/-- A crash state of the clear path backs the target `t`, because no blob from `lo` holds an
item below `t`, and meets the journal invariant at `t`, up to a torn image of the
`finish_clear` commit that verifies. -/
theorem clearView_inv
    {cfg : R3Pub.JCfg} {cp : Checkpoint Storage} {t : U64} {w : World}
    (hr : ClearReadyM (A := A) n G lo home H cfg cp t w) {d : Disk}
    (h : ClearD n home cfg cp t w d) :
    Backed G lo d t ∧ ((Opens home.partition d ∧ (WmLe (R3Pub.dur n home d) t ∨
      ∃ t' : U64, clearOf (R3Pub.dur n home d) = some t' ∧ WmLe (R3Pub.dur n home d) t')) ∨
      R3Pub.OpenTorn n cfg cp w (copiesView home.partition d)) := by
  refine ⟨fun b hb hlt => ?_, ?_⟩
  · have := Nat.mul_le_mul_right G.perBlob hb
    have := hr.below
    omega
  obtain ⟨h, ho | ho⟩ := h
  rotate_left
  · exact .inr ⟨t, hr.clear, ho⟩
  rcases h with h | h | h
  · exact .inl ⟨ho, .inr ⟨t, by rw [h]; exact hr.clear, by rw [h]; exact hr.clear_wm⟩⟩
  · refine .inl ⟨ho, .inl fun x hx => ?_⟩
    rw [h, wmOf_clearFinished] at hx
    cases hx
    exact Int.le_refl _
  · exact .inr ⟨t, hr.clear, h⟩

/-- The empty recovery that the clear path returns is ready for an unbounded `repair_to`, and
the checkpoint is a safe under-estimate: nothing from blob `lo` is claimed. A statement about
values, no outcomes. -/
theorem opened_of_cleared
    {cfg : R3Pub.JCfg} {cp : Checkpoint Storage} {t : U64} {w w' : World}
    {r : Recovery Storage A} (hr : ClearReadyM (A := A) n G lo home H cfg cp t w)
    (hrest : RestH H (Bo home) home w') (hc : ClearedM n G home H cfg cp t r w') :
    R3Pub.Safe n G lo home w' ∧ R3Pub.Opened n (ReadyM n G lo home) cp r w' := by
  have hpos := hr.per_blob_pos
  have hpbG : G.perBlob = r.cfg.items_per_blob.val.toNat := by rw [hc.cfg_eq]; exact hr.per_blob
  have hend : r.bounds.«end» = t := by rw [hc.bounds]
  have hret : retained r 18446744073709551615 = t := by
    unfold retained
    rw [hend]
    exact umin_max _
  have htail : (repairTail r 18446744073709551615).toNat = t.toNat / G.perBlob := by
    unfold repairTail
    rw [hret]
    have h := toInt_blobOf t r.cfg.items_per_blob.val
    simp only [toInt_eq_toNat] at h
    rw [hpbG]
    exact_mod_cast h
  have htailEq : repairTail r 18446744073709551615 = blobOf t cfg.items_per_blob.val := by
    unfold repairTail
    rw [hret, hc.cfg_eq]
  have hmul : t.toNat / G.perBlob * G.perBlob = t.toNat := Nat.div_mul_cancel
    (Nat.dvd_of_mod_eq_zero hr.aligned)
  have hc0 : G.bytesBelow (repairTail r 18446744073709551615).toNat
      (retained r 18446744073709551615).toNat = 0 := by
    unfold Geom.bytesBelow
    rw [htail, hret, hmul]
    simp
  obtain ⟨wr, hpend, hwr⟩ := hc.pending
  have hsafe : R3Pub.Safe n G lo home w' := by
    refine ⟨⟨t, fun d hd x hx => ?_, fun d hd b hb hlt => ?_⟩, fun d hd => (hc.durable d hd).2⟩
    · rw [(hc.durable d hd).1, wmOf_clearFinished] at hx
      cases hx
      exact Int.le_refl _
    · have := Nat.mul_le_mul_right G.perBlob hb
      have := hr.below
      omega
  refine ⟨hsafe, ⟨H, ?_⟩, ?_, hc.bounded, ?_, ?_, ?_,
    fun h => absurd (hr.clear.symm.trans h) (by simp), hc.live, hc.room,
    fun h => by rw [hc.staged]; exact h.clearFinished _ _⟩
  · refine { live := hc.live
             home_eq := hc.home_eq
             room := by have := hc.room; have := hr.room2; omega
             settled := by rw [hc.staged]; exact fun d hd => (hc.durable d hd).1
             fits := FixedJournal.Real.fits_persist_la hc.live
               (by rw [hc.staged]; exact hr.keys.clearFinished _ _) _ _ _
             rest := ⟨hrest.rest, hrest.wf, hrest.homeIn, fun i hi => ?_⟩
             hpart := hr.hpart
             part := hc.partition.trans hr.part.symm
             key := hr.key
             per_blob := hpbG
             per_blob_pos := hpos
             item := hr.item
             page := by rw [hc.cache]; exact hr.page
             aligned := ?_
             sorted := by rw [hpend]; simp
             writers := ?_
             cover := fun b hb hlt => ?_
             disc := fun b hb => absurd hb (by rw [hc.discarded]; simp)
             apart := fun b hb => absurd hb (by rw [hc.discarded]; simp)
             anchor := fun _ hne _ => ?_
             counts := hc.counts
             store_bufs := hc.store_bufs
             store_apart := hc.store_apart
             cover_start := fun b hb hlt => ?_
             len := by rw [hpend]; show 1 < 2 ^ 56; decide }
    · obtain ⟨f, hf, hP⟩ := hrest.outOf i hi
      refine ⟨f, hf, fun P hp => hP P ?_⟩
      subst hp
      exact hr.hpart
    · rw [htail, hc.bounds]
      exact Nat.le_of_eq hmul.symm
    · intro x hx
      rw [hpend] at hx
      simp only [List.mem_singleton] at hx
      subst hx
      rw [hc0]
      have hneed : need (repairTail r 18446744073709551615) 0 (blobOf t cfg.items_per_blob.val)
          wr = 0 := by
        unfold need
        rw [htailEq]
        simp
      simp only
      rw [hneed]
      exact hwr
    · rw [hret] at hlt
      have := Nat.mul_le_mul_right G.perBlob hb
      have := hr.below
      omega
    · exact absurd htailEq.symm (hne (blobOf t cfg.items_per_blob.val, wr) (by rw [hpend]; simp))
    · have hb' : t.toNat / G.perBlob ≤ b := by simpa [hc.bounds] using hb
      rw [hret] at hlt
      have := Nat.mul_le_mul_right G.perBlob hb'
      omega
  · rw [hc.cfg_eq, toInt_eq_toNat]
    have := hr.per_blob
    omega
  · rw [hc.staged]
    exact clearOf_clearFinished _ _ _
  · intro x hx
    rw [hend]
    exact hr.clear_wm x hx
  · intro t' ht'
    have : some t' = some t := ht'.symm.trans hr.clear
    cases this
    exact hc.bounds

/-- The postcondition `R3Pub.OpenLaw` asks of `Recovery::open` without a size bound. -/
def openLawPost
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (cfg : R3Pub.JCfg)
    (cp : Checkpoint Storage) (w : World) :
    Post (core.result.Result (Recovery Storage A) JError) where
  ok res w' := R3Pub.JSafeOr n G lo home (R3Pub.OpenTorn n cfg cp w) (R3Pub.floorOf (st0 n cp)) w' ∧
    ∀ r, res = .Ok r → R3Pub.Safe n G lo home w' ∧ R3Pub.Opened n (ReadyM n G lo home) cp r w' ∧
      OpenTail G r.partition r.pending
        (blobOf (repairSize r (18446744073709551615 : U64)) r.cfg.items_per_blob.val) w'
  crash w' := R3Pub.JSafeOr n G lo home (R3Pub.OpenTorn n cfg cp w) (R3Pub.floorOf (st0 n cp)) w'

omit [commonware_codec.codec.FixedSize A] in
theorem complete_clear_call (ctx : Storage) (cfg : R3Pub.JCfg) (cp : Checkpoint Storage)
    (t : U64) : Recovery.complete_clear (A := A) ctx cfg cp t =
      pure (Recovery.complete_clear.closure_0 ctx cfg cp t) := rfl

/--
`Recovery::open` without a size bound on its clear path: it completes the clear that the
checkpoint stages and returns an empty recovery at the target.

Premises: `ClearReadyM`, with a target that is blob aligned and at most the
first item of blob `lo`. Outcomes. Ok r: `R3Pub.JSafeOr` at the target: every crash state,
exempt or not, backs `t` (the floor of entries that record a clear is zero: the clear drops
every item below its target), and meets the journal invariant at `t` or shows a torn image of the
`finish_clear` commit that verifies (`OpenTorn`). The checkpoint is a safe under-estimate,
and `Opened` with `ReadyM`, and the open of the tail blob has what it needs (`OpenTail`).
Err: the same `JSafeOr`. Panic: never. Crash: the same `JSafeOr`. Divergence: never.
-/
theorem open_clear_m [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (ctx : Storage) (cfg : R3Pub.JCfg)
    (cp : Checkpoint Storage) (t : U64) {w : World}
    (hr : ClearReadyM (A := A) n G lo home H cfg cp t w) :
    wp (Recovery.«open».closure_0 (A := A) ctx cfg cp none)
      (openLawPost n G lo home cfg cp w) w := by
  have hu : ∀ (o : Option U64) (d : U64), core.option.Option.unwrap_or o d = pure (o.getD d) :=
    fun o d => core.option.Option.unwrap_or_eq o d
  have hv := (storeContract n).valid_of_live _ _ hr.live
  have hcl := hr.clear
  unfold Recovery.«open».closure_0
  extract_lets bb535 bb531 ttrue c3 c4 c5 ms t8 t11 tfalse t136 t137 bb526 jp3 t169 t177 t182
    t181 bb518 t207 t208 bb511 jp8 phantom smsg smsg2 l21 l20 l19 l18 l17 l16 l15 l14 l13 l12
    l11 l10 l9 l8 l7 tmpl tmpl2 bb326 bb281 bb256 zero bb187 jp43
  simp only [M.onDrops_pure_bind, wp_onDrops, wp_withDrops, M.onDrop_pure_bind, wp_onDrop, hu, t8,
    ms, clear_target_eq (storeContract n) _ hv,
    t11, c5, hcl, pure_bind]
  simp only [t136, t137, c3, c4, complete_clear_call, pure_bind, wp_bind, wp_withDrops,
    wp_await]
  have hinv : ∀ w', CrashSafe (ClearD n home cfg cp t w) w' →
      R3Pub.JSafeOr n G lo home (R3Pub.OpenTorn n cfg cp w) (R3Pub.floorOf (st0 n cp)) w' :=
    fun _ h => ⟨⟨t, fun d hd => clearView_inv hr (h d hd)⟩, fun d _ => by
      rw [R3Pub.floorOf_clear hcl]
      exact R3Pub.backed_zero d⟩
  refine wp_mono (complete_clear_m ctx cfg cp t hr) ?_ False.elim ?_ False.elim
  · rintro res w' ⟨hrest, hview, hok⟩
    cases res with
    | Err e =>
      simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind, jp3, bb531, bb535,
        core.mem.drop_glue_if, tfalse, Bool.false_eq_true, ite_false,
        FixedRecovery.from_residual_err, wp_pure]
      exact ⟨hinv w' hview, fun r hr' => nomatch hr'⟩
    | Ok r =>
      have hlt : (Option.getD none (18446744073709551615 : U64)).lt t = false := by
        simp only [Option.getD_none]
        exact decide_eq_false (by rint_omega)
      simp only [Post.bind_ok, FixedRecovery.branch_ok, pure_bind, hlt, Bool.false_eq_true,
        ite_false, bb526, bb531, bb535, core.mem.drop_glue_if, tfalse, wp_pure]
      refine ⟨hinv w' hview, fun r' hr' => ?_⟩
      cases hr'
      have hc := hok r rfl
      obtain ⟨wr, hpend, -⟩ := hc.pending
      refine ⟨(opened_of_cleared hr hrest hc).1, (opened_of_cleared hr hrest hc).2,
        by rw [hc.cache]; exact hr.page_pos, by rw [hc.wbuf]; exact hr.cap, fun hno => ?_,
        fun hno => ?_, hc.cnt⟩
      all_goals
        refine absurd ?_ (hno (blobOf t cfg.items_per_blob.val, wr) (by rw [hpend]; simp))
        rw [R3Pub.repairSize_max, hc.bounds, hc.cfg_eq]
  · intro w' hview
    exact hinv w' hview

end clear

end Commonware.Proofs.FixedJournal.R3Open
