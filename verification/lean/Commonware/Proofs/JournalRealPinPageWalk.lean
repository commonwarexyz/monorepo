import Commonware.Proofs.JournalRealPinPage

set_option linter.unusedSimpArgs false

/-!
# The worlds of the sync of the tail writer have the shape of the page pin

The writer's `start_sync` with less than one page buffered writes the image of the partial
page, then starts a sync of the blob when the write returned Ok. Every world it passes through
has the shape `TailW` (`JournalRealPinPage.lean`), from a world of that shape at rest:

```text
 step                                   why the shape holds after it
 waits, buffer calls                    no issue: completions keep it (tailW_stable)
 the write of the page image            in flight and after its reply (TailW.cutWrite,
                                        TailW.after)
 the drop of the writer on an error     a close keeps it (TailW.close)
 the start of the blob sync             only after the write returned Ok: the visible page is
                                        whole and claims at most the buffered bytes
                                        (TailW.cutSync)
```

`Inner::sync` and `Inner::commit` from a handle at rest keep the shape through
`Writable::start_sync`, the await of the blob sync and their exits (`blobs_start_tailW`,
`await_tailW`, `exit_tailW`). Once the blob sync returned Ok every crash state shows a good tail
page (`RecJ`), which the commit of the checkpoint keeps, and no crash state there holds a slot
that claims too much (`pinJ_of_good`). So the pin holds in every world of both calls
(`sync_pinJ`, `commit_pinJ`).
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedJournal
open Commonware.Proofs.PagedTip (un)
open Commonware.Proofs.PagedFoot (wp_cells within_waitPending_io tkOk_of_rel)

section writer

variable {id : Nat} {nm : BlobName} {ps cp l : Nat}

/-- Code that issues nothing keeps the shape in every world it passes through. -/
theorem always_tailW_noIssue {β : Type} {m : M β} (hm : m.NoIssue) {v : World}
    (h : TailW id nm ps cp l v) : m.Always (TailW id nm ps cp l) v :=
  PagedAlways.always_of_noIssue_stable tailW_stable hm h

/-- The drop of a blob handle, a close, keeps the shape in every world it passes through. -/
theorem always_tailW_close (b : Blob) {v : World} (h : TailW id nm ps cp l v) :
    b.close.Always (TailW id nm ps cp l) v :=
  Metadata.Real.always_close_V h fun _ _ hx => h.close hx

/-- The page visible in the blob of a writer is whole or past the end, and its record claims at
most the buffered bytes (`Vis`). -/
theorem pageGood_visible {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}
    (hinv : Inv s w g) : PageGood (psOf s) (cpOf s) (un s.buffer.len) g.f.visible := by
  have hsz := hinv.shape.tip_size
  have hv := hinv.vis
  have hvs := hv.size
  cases hp : s.partial_page_state with
  | none =>
    rw [hp] at hvs
    simp at hvs
    exact ⟨.inl (by omega), recordLe_past (by omega) _⟩
  | some a =>
    rw [hp] at hvs
    simp at hvs
    obtain ⟨hr, -, hi, hle, -⟩ := hv.part a hp
    refine ⟨.inr (by omega), fun o => ?_⟩
    have := recordLe_of_inert hr hi o
    omega

/--
`Blob::write_at` of a page image at page `cp` from an idle world of the shape, then `k`: the
start, the write in flight, the world of its reply, and the worlds of `k`.

Premises: an idle fresh world of the shape, the handle `io` valid and showing the image, a good
image, the offset of page `cp` and the blob of the tail, no SYNC option, and `k` keeps the
shape. Outcomes: the claim covers every visited world of every outcome.
-/
theorem always_blob_write_tailW {β : Type} {b : Blob} {io : IoBufs} {hs : List Buf.Handle}
    {v : World} {img : Bytes} (hi : v.pending = []) (hf : v.Fresh)
    (hio : Buf.Bufs v (.bufs io :: hs)) (hv : Buf.view v (.bufs io) = some img)
    (himg : ImgOk ps l img) {offset : U64} (hoff : offset.toNat = cp * (ps + 12))
    (hid : b.id = id) (o : commonware_runtime.WriteOptions) (hsb : syncBit o = false)
    (h : TailW id nm ps cp l v) {k : RRes Unit → M β}
    (hk : ∀ r v', TailW id nm ps cp l v' → (k r).Always (TailW id nm ps cp l) v') :
    (do
      let r ← (← commonware_runtime.Blob.write_at b offset io o)
      k r).Always (TailW id nm ps cp l) v := by
  have hc := h.cutWrite hi himg
  have hw : (writeFut b offset img (syncBit o)).Always (TailW id nm ps cp l) v := by
    rw [Metadata.Real.always_writeFut_V tailW_cellBlind hi hf, hsb, hoff, hid]
    exact ⟨h, hc, fun _ => TailW.after hi hc⟩
  rw [blob_write_at_world, pure_bind]
  show ((do let a ← Buf.ioBytes io; writeFut b offset a (syncBit o)) >>= k).Always _ v
  rw [bind_assoc]
  refine M.always_bind_of_wp (Buf.always_of_within (Buf.ioBytes_within io) tailW_cellBlind h)
    (Buf.ioBytes_spec hio) ?_
  rintro a v1 ⟨rfl, hv'⟩
  rw [hv, Option.some.injEq] at hv'
  subst hv'
  exact M.always_bind.mpr ⟨hw, fun r v' hres => hk r v' (hw.result_ok hres)⟩

/--
`SyncState::write_at` of the page image of a ready writer, in every visited world: the shape
holds throughout. The wait for a stored sync issues nothing, an error drops the handle, which
changes its cells only, and the write is `always_blob_write_tailW`.

Premises: `Ready`, the handle `io` valid and showing the page image, the shape at the start,
and the tail of the shape is the blob of the writer at page `cp` of `ps` bytes with `l`
buffered. Outcomes: the claim covers every visited world of every outcome.
-/
theorem ready_write_tailW {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}
    (hr : Ready s w g) {io : IoBufs} {hs : List Buf.Handle}
    (hio : Buf.Bufs w (.bufs io :: hs))
    (hv : Buf.view w (.bufs io) = some (imgOf s (tipOf w s) s.durable_page_state))
    (h : TailW id nm ps cp l w) (hid : s.blob.val.id = id) (hps : psOf s = ps)
    (hcp : cpOf s = cp) (hl : un s.buffer.len = l) :
    (writeAt s.sync_state s.blob (offOf s) io (optOf false)).Always (TailW id nm ps cp l) w := by
  have hh := hr.inv.held
  have hrel := hr.inv.rel
  have himg : ImgOk ps l (imgOf s (tipOf w s) s.durable_page_state) := by
    refine ⟨by rw [← hps]; exact hr.img_size _, ?_⟩
    have := recordLe_img hr
    rwa [hr.inv.shape.tip_size, hl] at this
  have hoff : (offOf s).toNat = cp * (ps + 12) := by
    rw [offOf_toNat s hr.fits.off_lt, hcp, hps]
  unfold writeAt
  rw [M.always_onDrops]
  refine M.UnwLe.always_bind (waitPending_unwLe_nil _ _) (waitPending_noPanic hh hrel) ?_
  simp only [List.map_nil, M.unwinding_nil]
  refine PagedAlways.always_bind_safe (always_tailW_noIssue (noIssue_waitPending hrel) h)
    (wp_cells (within_waitPending_io (id := s.blob.val.id) (tkOk_of_rel hrel))
      (Q := {
        ok := fun x w' =>
          (∃ e, x = (.Err e, s.sync_state) ∧ w'.cells = w.cells) ∨
          (∃ f', x = (.Ok (), waited s.sync_state) ∧ Held s.blob.val.id f' g.nm w' ∧
            SyncRel s.blob.val.id f' w' (waited s.sync_state) ∧ w'.cells = w.cells)
        panic := True, crash := fun _ => True, div := True })
      (wp_waitPending hh hrel _ (fun _ _ _ => trivial)
        (fun e w' _ _ _ hc => .inl ⟨e, rfl, hc⟩)
        (fun w' f' hh' hrel' _ hc => .inr ⟨f', rfl, hh', hrel', hc⟩))) ?_
  rintro x w1 hv1 hx
  rcases hx with ⟨e, rfl, hc1⟩ | ⟨f1, rfl, hh1, hrel1, hc1⟩
  · -- The wait failed: the handle is dropped, which changes only its cells.
    have hd := (Buf.drop_bufs_always io (Buf.frame hio (Buf.keeps_of_cells hc1)).1).mono
      fun _ hst => Buf.staysStable_of_cellBlind tailW_cellBlind _ _ hst hv1
    exact M.always_bind.mpr ⟨hd, fun _ _ hres => M.always_pure.mpr (hd.result_ok hres)⟩
  · -- The wait returned: the conversion is the identity, then the write in an idle world.
    obtain ⟨hb1, hu1⟩ := Buf.frame hio (Buf.keeps_of_cells hc1)
    have hi1 : w1.pending = [] := hrel1.idle_waited
    dsimp only
    rw [show core.convert.Into.into (T := IoBufs) io = (pure io : M IoBufs) from rfl, pure_bind]
    simp only [show syncBit (optOf false) = false from rfl, Bool.false_eq_true, ite_false]
    rw [M.always_bind_withDrops]
    exact always_blob_write_tailW hi1 hh1.fresh hb1 (by rw [hu1 _ (by simp), hv]) himg hoff hid
      _ rfl hv1 fun r v' h' => by cases r <;> exact M.always_pure.mpr h'

end writer

section start

variable {id : Nat} {nm : BlobName} {ps cp l : Nat}

/-- The issue of a blob sync in an idle world of the shape whose visible tail is good: the
start and the world with the sync in flight. -/
theorem always_blob_start_sync_tailW (b : Blob) {v : World} (hi : v.pending = [])
    (h : TailW id nm ps cp l v) (hid : b.id = id)
    (hg : ∀ f, v.disk.files[id]? = some f → PageGood ps cp l f.visible) :
    (Blob.start_sync b).Always (TailW id nm ps cp l) v := by
  have hx := World.exec_issue_idle hi (.sync b.id) rfl
  have hv := Metadata.Real.cellBlind_issue_cutAt (V := TailW id nm ps cp l) tailW_cellBlind hi hx
    rfl
  have hc : TailW id nm ps cp l (v.cutAt (.sync b.id)) := by rw [hid]; exact h.cutSync hi hg
  simp only [Blob.start_sync, Blob.startSyncTicket, bind_assoc, pure_bind]
  rw [M.always_bind]
  refine ⟨?_, fun a w1 ha => ?_⟩
  · change (M.lift (.op (.issue (.sync b.id)) .ret) : M Nat).Always _ v
    rw [M.always_op, hx]
    exact ⟨h, hv.mpr hc⟩
  · have ha' : (M.lift (.op (.issue (.sync b.id)) .ret) : M Nat).result v = .ok a w1 := ha
    rw [M.result_op_ok, hx, Exec.next.injEq] at ha'
    obtain ⟨rfl, rfl⟩ := ha'
    exact M.always_pure.mpr (hv.mpr hc)

/--
`Writer::start_sync` with less than one page buffered, in every world it passes through, from a
world of the shape whose tail is the blob of the writer: the shape holds throughout. The flush
keeps it (`PagedAlways.flush_always_gen` with `ready_write_tailW`), its error drops the writer
(closes and buffer releases), and only after the flush returned Ok does a blob sync start: the
page the write left visible is whole and claims at most the buffered bytes.

Premises: `Inv`, `Fits`, `SmallTip`, the shape at the start, and the tail of the shape is the
blob of the writer at page `cp` of `ps` bytes with `l` buffered. Outcomes: the claim covers
every visited world of every outcome (ok, panic, crash, divergence).
-/
theorem start_sync_tailW {Phase : Type} {s : Writer Blob Phase}
    {w : World} {g : Ghost} (hdropV : ∀ v, TailW id nm ps cp l v →
      (core.mem.drop_glue s.blob.val).Always (TailW id nm ps cp l) v)
    (hinv : Inv s w g) (hfit : Fits s) (hsm : SmallTip s) (h : TailW id nm ps cp l w)
    (hid : s.blob.val.id = id) (hps : psOf s = ps) (hcp : cpOf s = cp)
    (hl : un s.buffer.len = l) :
    (Writer.start_sync.closure_0 s).Always (TailW id nm ps cp l) w := by
  have hq : ∀ {β : Type} (m : M β) (v : World), m.NoIssue → TailW id nm ps cp l v →
      m.Always (TailW id nm ps cp l) v := by
    intro β m v hm hv
    exact always_tailW_noIssue hm hv
  have hkst : ∀ fp, Buf.StaysStable fp (TailW id nm ps cp l) :=
    fun _ => Buf.staysStable_of_cellBlind tailW_cellBlind
  have hwrite : ∀ (g1 : Ghost) (w₅ : World) (io : IoBufs) (hs' : List Buf.Handle),
      TailW id nm ps cp l w₅ → Ready (waitedW s) w₅ g1 → g1.nm = g.nm →
      Settled g.f g1.f →
      (∀ c, Dur (psOf s) g1 c → Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) →
      Buf.Bufs w₅ (.bufs io :: hs') →
      Buf.view w₅ (.bufs io) =
        some (imgOf (waitedW s) (tipOf w₅ (waitedW s)) (waitedW s).durable_page_state) →
      (writeAt (waitedW s).sync_state (waitedW s).blob (offOf (waitedW s)) io
        (optOf false)).Always (TailW id nm ps cp l) w₅ :=
    fun _ _ _ _ hv5 hr5 _ _ _ hb hv =>
      ready_write_tailW hr5 hb hv hv5 hid hps hcp hl
  rw [start_sync_writer_eq]
  unfold startSyncW
  rw [M.always_onDrop]
  refine PagedAlways.always_bind_safe
    (PagedAlways.flush_always_gen hq hkst hinv hsm hfit true false h hwrite)
    (wp_with_stable stable_wellFormed hinv.held.wf (wp_with_stable stable_fresh
      hinv.held.fresh (Buf.wp_and (flush_small_spec s w g hinv hfit hsm true false _)
        (flush_partial_keeps s w g hinv hsm hfit true false)))) fun x w1 hs1 hx => ?_
  obtain ⟨r, s1⟩ := x
  obtain ⟨⟨⟨hx, hfp, hblob0, hbuf0, hbw0, hkr⟩, hf1⟩, hwf1⟩ := hx
  have hblob : s1.blob = s.blob := hblob0
  have hh1 : handles s1 = handles s := by unfold handles; rw [hbuf0]
  cases r with
  | Err e =>
    obtain ⟨-, hi1, ha1⟩ := hx
    have hout1 : s1.blob.strong.id ∉ Buf.foot w1 (handles s1) := by
      rw [hh1, PagedInv.foot_handles_keeps hinv.shape.tip.bufs hkr, hblob0]; exact hinv.out
    have hd := PagedAlways.drop_writer_always_gen hq hkst PagedInv.blobDropSafe_close s1
      (by rw [hblob]; exact hdropV) (hs := []) hi1 hf1 hwf1 ha1 (by simpa using hbw0)
      (by simpa using hout1) hs1
    exact M.always_bind.mpr ⟨hd, fun _ _ hr => M.always_pure.mpr (hd.result_ok hr)⟩
  | Ok b =>
    obtain ⟨⟨g', hinv', -, -, -, -, -⟩, -, hcache', hbuf', hcp', -, -, -⟩ := hfp
    have hp : (startSyncSt s1.sync_state s1.blob).result w1 ≠ .panic :=
      startSyncSt_noPanic_any s1.sync_state s1.blob.val w1
    refine M.UnwLe.always_bind (startSyncSt_unwLe _ _ _) hp (M.always_bind_pure.mpr ?_)
    -- The state is Clean or Pending: nothing is issued. Dirty: a blob sync over a good page.
    have hid1 : s1.blob.val.id = id := by rw [hblob]; exact hid
    have hg : ∀ f, w1.disk.files[id]? = some f → PageGood ps cp l f.visible := by
      intro f hf
      rw [← hid1, hinv'.held.plain.file] at hf
      cases hf
      have := pageGood_visible hinv'
      have hps1 : psOf s1 = psOf s := by unfold psOf; rw [hcache']
      rwa [hps1, show cpOf s1 = cpOf s by unfold cpOf; rw [hcp'], hbuf', hps, hcp, hl] at this
    unfold startSyncSt
    simp only [List.map_nil, M.unwinding_nil]
    rw [M.always_onDrops]
    cases hst : s1.sync_state with
    | Clean => exact M.always_pure.mpr hs1
    | Pending c => exact M.always_pure.mpr hs1
    | Dirty =>
      have hrel := hinv'.rel
      rw [hst] at hrel
      have hi1 : w1.pending = [] := by cases hrel; assumption
      simp only [blob_start_sync, pure_bind]
      exact M.always_bind_pure.mpr (M.always_bind_pure.mpr
        (always_blob_start_sync_tailW s1.blob.val hi1 hs1 hid1 hg))

end start

/-! ## The journal: `Writable::start_sync`, `Inner::sync` and `Inner::commit` -/

section journal

open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3Always
open Commonware.Proofs.Journal.Model
open Commonware.Proofs.Durability (mark_durable_eq)
open commonware_runtime.utils.buffer.paged.writer (Writer Append)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {id : Nat} {nm : BlobName} {ps cp l : Nat} {G : Geom} {lo : Nat} {home : Config Unit}
  {k : U64}

/-- A world at rest whose tail meets `RecJ` has the shape, with no log after the base. -/
theorem tailW_of_rest {s : Writer Blob Append} {g : Ghost} {n : U64} {w : World}
    (t : TailAt G lo s g n w) (hr : Rest home w)
    (hrec : CrashSafe (FileIn s.blob.val.id ⟨G.part, G.key lo⟩
      (PageGood G.ps (cpOf s) (un s.buffer.len))) w) :
    TailW s.blob.val.id ⟨G.part, G.key lo⟩ G.ps (cpOf s) (un s.buffer.len) w := by
  have hp := t.inv.held.plain
  have hgood := (t.inv.rel.crashSafe_iff hp).mp (by rw [t.name]; exact hrec)
  refine ⟨tame_of_rest hr, g.f, [], by rw [List.append_nil]; exact hp.file,
    by rw [hp.name, t.name], hp.settled, hp.committed, (by rw [hp.held]; exact fun h => nomatch h),
    hgood, (fun _ h => nomatch h), .inl (by simp [inflight, hr.rest.idle])⟩

/-- `Writer::wait_for_sync` on the tail keeps the shape: the wait issues nothing, and on an
error the writer drops, which closes and releases buffers. -/
theorem wait_tail_tailW {s : Writer Blob Append} {g : Ghost} {n : U64} {w : World}
    (t : TailAt G lo s g n w) (h : TailW id nm ps cp l w) :
    (Writer.wait_for_sync.closure_0 s).Always (TailW id nm ps cp l) w := by
  rw [wait_for_sync_writer_eq]
  unfold waitSyncW
  rw [M.always_onDrop, M.always_congr_erase (waitPending_bind_erase_unwinding _ _ _)]
  have hw := always_tailW_noIssue (noIssue_waitPending t.inv.rel) h
  have hwp : wp (waitPending s.sync_state)
      { ok := fun x w₁ => ∀ e, x.1 = .Err e →
          w₁.pending = [] ∧ w₁.Fresh ∧ w₁.cells = w.cells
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
    have hd := PagedAlways.drop_writer_always_gen (fun _ _ hm hv => always_tailW_noIssue hm hv)
      (fun _ => Buf.staysStable_of_cellBlind tailW_cellBlind) PagedInv.blobDropSafe_close _
      (fun _ hv => always_tailW_close _ hv) hi hf hs₁.1.disk (alive_of_cells t.inv.alive hcl)
      (hs := []) (by rw [List.append_nil]
                     exact (Buf.frame t.inv.shape.tip.bufs (Buf.keeps_of_cells hcl)).1)
      (by rw [List.append_nil, Buf.foot_of_cells hcl]; exact t.inv.out) hs₁
    exact M.always_bind.mpr ⟨hd, fun _ _ hr => M.always_pure.mpr (hd.result_ok hr)⟩
  | Ok _ => exact M.always_pure.mpr hs₁

/-- The error exit of `Writable::start_sync` keeps the shape: the partition drops without
effect, the sealed blobs and their snapshot close blobs and release buffers. -/
theorem blobs_exit_tailW [LawProof.OwnerDropsRun RawBytes.callerOwners] {α : Type}
    (blobs : Writable Storage) (ret : α) {w : World} (h : TailW id nm ps cp l w) :
    (do
      core.mem.drop_glue blobs.partition
      core.mem.drop_glue blobs.sealed
      core.mem.drop_glue blobs.sealed_snapshot
      pure ret).Always (TailW id nm ps cp l) w := by
  refine M.Within.always tailW_closeStable ?_ h
  rw [Journal.Model.partition_glue]
  refine M.Within.bind (M.within_pure ()) fun _ => M.Within.bind ?_ fun _ =>
    M.Within.bind ?_ fun _ => M.within_pure _
  · change (Std.dropSlice blobs.sealed.toList).Within CloseEff
    exact Std.within_dropSlice fun x _ => sealed_within x
  · generalize blobs.sealed_snapshot = sn
    cases sn with
    | none => exact M.within_pure ()
    | some a =>
      show (core.mem.drop_glue a).Within CloseEff
      rw [Std.Arc.drop_glue_eq]
      refine Std.Arc.within_drop a (fun _ => .inl trivial) ?_
      change (Std.dropSlice a.val.toList).Within CloseEff
      exact Std.within_dropSlice fun x _ => sealed_within x

/--
`Writable::start_sync` from a world at rest of the shape, in every world it passes through:
the shape holds throughout (`wait_tail_tailW`, `start_sync_tailW`, `blobs_exit_tailW`).

Premises: a world at rest, `Holds`, the shape at the start for the tail blob at its page and
buffered length. Outcomes: the claim covers every visited world of every outcome (ok, panic,
crash, divergence).
-/
theorem blobs_start_tailW [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (blobs : Writable Storage) (n : U64) {w : World}
    (hr : Rest home w) (hh : Holds G lo blobs n k w)
    (h : TailW blobs.tail.blob.val.id nm G.ps (cpOf blobs.tail) (un blobs.tail.buffer.len) w) :
    (Writable.start_sync.closure_0 blobs).Always
      (TailW blobs.tail.blob.val.id nm G.ps (cpOf blobs.tail) (un blobs.tail.buffer.len)) w := by
  obtain ⟨hpred, hfit, hsm, hhist, hout, hta, g, t, hk⟩ := hh
  have hA := wait_tail_tailW t h
  unfold Writable.start_sync.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, M.onDrops_pure_bind, M.always_onDrops,
    M.always_withDrops_bind, M.onDrop_pure_bind, M.always_onDrop, M.always_withDrop_bind,
    Writer.wait_for_sync, Writer.start_sync, pure_bind, Future.await]
  have hW := wait_tail hr t hk (FrameOf.refl hr)
    { ok := fun r w' => ∀ s', r = .Ok s' →
          s' = { blobs.tail with sync_state := waited blobs.tail.sync_state } ∧
          ∃ g', TailAt G lo s' g' n w'
      panic := True, crash := fun _ => True, div := True }
    (fun _ _ => trivial) (fun _ _ _ _ _ => fun _ h => nomatch h)
    (fun _ g' t' _ _ _ => fun _ h => by cases h; exact ⟨rfl, g', t'⟩)
  refine M.always_bind.mpr ⟨hA, fun r w₁ hr₁ => ?_⟩
  have hv := hA.result_ok hr₁
  cases r with
  | Err e =>
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
      commonware_storage.journal.Error.From_commonware_runtime_Error.from]
    exact blobs_exit_tailW _ _ hv
  | Ok s₁ =>
    obtain ⟨rfl, g₁, t₁⟩ := wp_ok_of_result hW hr₁ s₁ rfl
    simp only [core.ops.try_trait.Try.branch, pure_bind, M.always_withDrop_bind,
      M.always_withDrops_bind]
    have hB := start_sync_tailW (fun _ hv' => always_tailW_close _ hv') t₁.inv hfit hsm hv rfl
      (by rw [t₁.ps]) rfl rfl
    refine M.always_bind.mpr ⟨hB, fun r w₂ hr₂ => ?_⟩
    have hv₂ := hB.result_ok hr₂
    cases r with
    | Err e =>
      simp only [pure_bind, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact blobs_exit_tailW _ _ hv₂
    | Ok x =>
      simp only [pure_bind, hpred, core.clone.Clone.clone,
        commonware_runtime.utils.handle.Handle.from_future_eq, handle_eq]
      exact M.always_pure.mpr hv₂

end journal

/-! ## `Inner::sync` and `Inner::commit` -/

section inner

open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3Always
open Commonware.Proofs.Journal.Model
open Commonware.Proofs.Durability (mark_durable_eq)
open commonware_runtime.utils.buffer.paged.writer (Writer Append)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {A : Type} {id : Nat} {nm : BlobName} {ps cp l : Nat} {G : Geom} {lo : Nat}
  {home : Config Unit} {k : U64}

/-- A world whose crash states all show a good tail page holds the pin: no crash state there
has a slot that claims more than `l` bytes. -/
theorem pinJ_of_good {v : World} {id' : Nat} (ht : Tame v)
    (h : CrashSafe (FileIn id' nm (PageGood ps cp l)) v) : PinJ nm ps cp l v := by
  intro d hd ⟨hsz, x, hx, hlt⟩
  exfalso
  obtain ⟨f, hf, hn, hg⟩ := h d hd
  have hnd := Disk.namesDistinct_crashStates ht.disk.names hd
  have hb : bytesAt d nm = f.durable := by
    unfold bytesAt
    rw [Disk.find_of_named hnd hf hn]
    simp [File.visible, (crashStates_clean hd hf).1, applyLog]
  rw [hb] at hx
  have := hg.2 x.slot
  rw [slotOf_of_pageResult hx] at this
  simp only at this
  omega

/-- Two tails at rest that hold the items below the same position with less than a page
buffered are at the same page with the same buffered bytes. -/
theorem tail_same_page {s s' : Writer Blob Append} {g g' : Ghost} {n : U64} {w w' : World}
    (t : TailAt G lo s g n w) (t' : TailAt G lo s' g' n w') (hsm : SmallTip s)
    (hsm' : SmallTip s') : cpOf s' = cpOf s ∧ un s'.buffer.len = un s.buffer.len := by
  have h1 := t.size
  have h2 := t'.size
  have hps := t.inv.shape.ps_pos
  have hps' := t'.inv.shape.ps_pos
  have hl : un s.buffer.len < psOf s := hsm
  have hl' : un s'.buffer.len < psOf s' := hsm'
  unfold PagedInv.sizeOf at h1 h2
  rw [t.ps] at h1 hps hl
  rw [t'.ps] at h2 hps' hl'
  have he : cpOf s' * G.ps + un s'.buffer.len = cpOf s * G.ps + un s.buffer.len := by omega
  have hd := congrArg (· / G.ps) he
  have hm := congrArg (· % G.ps) he
  simp only [Nat.mul_comm _ G.ps, Nat.mul_add_div hps, Nat.div_eq_of_lt hl, Nat.div_eq_of_lt hl',
    Nat.add_zero, Nat.mul_add_mod, Nat.mod_eq_of_lt hl, Nat.mod_eq_of_lt hl'] at hd hm
  exact ⟨hd, hm⟩

/-- The await of the handle of a started sync keeps the shape: it waits for a ticket or
returns at once, and issues nothing. -/
theorem await_tailW {st : Store} {blobs : Writable Storage}
    {h : commonware_runtime.utils.handle.Handle Unit} {n : U64} {w₀ w : World}
    (hs : SyncOf G lo home st blobs h n k w₀ w) {v : World} (hv : TailW id nm ps cp l v) :
    (commonware_runtime.utils.handle.Handle.await h).Always (TailW id nm ps cp l) v := by
  obtain ⟨-, -, -, ⟨-, -, -, -, -, -, g, t, -⟩, -, ⟨h, hh, rfl⟩, -⟩ := hs
  refine M.always_onDrop.mpr ?_
  have hrel := t.inv.rel
  cases hst : blobs.tail.sync_state with
  | Dirty =>
    rw [hst] at hh
    exact hh.elim
  | Clean =>
    rw [hst] at hh
    have hh' : h = ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩ := hh
    subst hh'
    exact always_tailW_noIssue (M.Within.noIssue (fun _ he _ hr => by subst hr; exact he)
      (commonware_runtime.utils.handle.Handle.ticketOnly_ready (.Ok ()))) hv
  | Pending c =>
    rw [hst] at hh hrel
    have hh' : h = ⟨c._0.fut⟩ := hh
    subst hh'
    obtain ⟨tk, rfl⟩ := ticketState_of_rel hrel
    exact always_tailW_noIssue (noIssue_syncHandle_fut tk) hv

/-- The exits of a journal method keep the shape: the blob set drops when `f1` (closes and
buffer releases), the checkpoint when `f2` (closes of its blobs, releases of its buffers).
Premises as `Journal.Model.exit_always`. -/
theorem exit_tailW [LawProof.OwnerDropsRun RawBytes.callerOwners] {α : Type}
    (blobs : Writable Storage) (cpt : Checkpoint Storage) (ret : α) (f1 f2 : Bool) {w : World}
    (hr : FixedJournal.RealOps.RestJ (fun _ => False) home w)
    (hb : f1 = true → WritableHeld blobs w ∧ (f2 = true →
      ∀ c ∈ writableCells blobs ++ dropFoot blobs w, c ∉ Buf.foot w (bufsOf cpt.metadata._0)))
    (h2 : f2 = true → cpt.metadata._0.state.blobs.size = 2)
    (hcp : f2 = true → Buf.Bufs w (bufsOf cpt.metadata._0 ++ []))
    (hs : TailW id nm ps cp l w) :
    (do
      let _ ← core.mem.drop_glue_if f1 blobs
      let _ ← core.mem.drop_glue_if f2 cpt
      pure ret).Always (TailW id nm ps cp l) w := by
  have hcpA : ∀ v, TailW id nm ps cp l v →
      (f2 = true → Buf.Bufs v (bufsOf cpt.metadata._0 ++ [])) →
      (do
        let _ ← core.mem.drop_glue_if f2 cpt
        pure ret).Always (TailW id nm ps cp l) v := by
    intro v hv hb2
    cases f2 with
    | false => exact M.always_bind.mpr ⟨M.always_pure.mpr hv, fun _ _ hr₁ => by
        rw [show (core.mem.drop_glue_if false cpt) = pure () from rfl, M.result_pure] at hr₁
        cases hr₁
        exact M.always_pure.mpr hv⟩
    | true =>
      have hc : (core.mem.drop_glue cpt).Always (TailW id nm ps cp l) v := by
        show (core.mem.drop_glue cpt.metadata).Always _ v
        rw [drop_glue_store_wraps]
        refine M.always_erase.mpr (dropWraps_keeps
          (fun _ _ => Buf.staysStable_of_cellBlind tailW_cellBlind) _
          (fun wr _ _ hv' => always_tailW_close wr.blob hv') ?_ hv)
        rw [dataOf_blobs (h2 rfl)]
        simpa only [List.append_nil] using hb2 rfl
      exact M.always_bind.mpr ⟨hc, fun _ _ hr₁ => M.always_pure.mpr (hc.result_ok hr₁)⟩
  cases f1 with
  | false =>
    refine M.always_bind.mpr ⟨M.always_pure.mpr hs, fun _ w₁ hr₁ => ?_⟩
    rw [show (core.mem.drop_glue_if false blobs) = pure () from rfl, M.result_pure] at hr₁
    cases hr₁
    exact hcpA w hs hcp
  | true =>
    obtain ⟨hh, hout⟩ := hb rfl
    have hA : (core.mem.drop_glue blobs).Always (TailW id nm ps cp l) w :=
      M.Within.always tailW_closeStable (writable_within blobs) hs
    have hW := drop_writable (home := home) (Backed := fun _ _ => True) blobs (dropFoot blobs w)
      w hr ⟨hh, fun _ h => h⟩
    refine M.always_bind.mpr
      ⟨hA, fun _ w₁ hr₁ => hcpA w₁ (hA.result_ok hr₁) fun h => ?_⟩
    obtain ⟨⟨-, hc₁⟩, -⟩ := wp_ok_of_result hW hr₁
    have hcpb := hcp h
    have hk : Buf.Keeps (Buf.foot w (bufsOf cpt.metadata._0 ++ [])) w w₁ :=
      ⟨hc₁.1, fun c hm => hc₁.2 c (Buf.foot_lt hcpb c hm) fun h' => hout h c h' (by
        simpa only [List.append_nil] using hm)⟩
    exact (Buf.frame hcpb hk).1

/--
`Inner::sync` from a world at rest, in every world it passes through, also a run that never
returns: every crash state whose tail page, page `current_page` of blob `lo`, validates to a
slot that claims more than the buffered bytes holds that slot torn in that world (`PinJ`).

Premises: `SyncReady`, `RecJ` in every crash state of `w`, and a blob name of eight bytes.
Outcomes: the claim covers every visited world of every outcome (ok, panic, crash, divergence).
-/
theorem sync_pinJ [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (j : Inner Storage A) {w : World} (hr : SyncReady G lo home j k w)
    (hrec : CrashSafe (RecJ G lo j.blobs) w) (hn : (G.key lo).size = 8) :
    (Inner.sync.closure_0 j).Always
      (PinJ ⟨G.part, G.key lo⟩ G.ps (cpOf j.blobs.tail) (un j.blobs.tail.buffer.len)) w := by
  have h2 : j.checkpoint.metadata._0.state.blobs.size = 2 := hr.live.1.valid.two
  obtain ⟨-, -, hsm, -, -, -, g, t, -⟩ := id hr.holds
  have h0 := tailW_of_rest t hr.rest hrec
  have hP : ∀ v, TailW j.blobs.tail.blob.val.id ⟨G.part, G.key lo⟩ G.ps (cpOf j.blobs.tail)
      (un j.blobs.tail.buffer.len) v →
      PinJ ⟨G.part, G.key lo⟩ G.ps (cpOf j.blobs.tail) (un j.blobs.tail.buffer.len) v :=
    fun _ hv => hv.pinJ hn
  have hS := blobs_start_tailW j.blobs j.bounds.«end» hr.rest hr.holds h0
  have hSS := start_sync_spec hr.part j.blobs j.bounds.«end» k hr.rest hr.holds
    j.checkpoint.metadata hr.apart
  unfold Inner.sync.closure_0
  simp only [M.onDrops_singleton, M.always_withDrops_bind, M.onDrop_pure_bind, M.always_onDrop,
    start_sync_call, pure_bind]
  refine M.always_bind.mpr ⟨hS.mono hP, fun r w₁ hr₁ => ?_⟩
  have hv₁ := hS.result_ok hr₁
  obtain ⟨-, hres⟩ := wp_ok_of_result hSS hr₁
  cases r with
  | Err e =>
    obtain ⟨-, hrest₁, hbuf₁⟩ := hres
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    exact (exit_tailW _ _ _ false true hrest₁ (fun h => nomatch h) (fun _ => h2)
      (fun _ => by rw [List.append_nil]; exact hbuf₁) hv₁).mono hP
  | Ok x =>
    obtain ⟨blobs', hd⟩ := x
    have hdq := hres.drop
    simp only [core.ops.try_trait.Try.branch, pure_bind, M.always_withDrops_bind]
    have hA₂ := await_tailW hres hv₁
    refine M.always_bind.mpr ⟨hA₂.mono hP, fun r₂ w₂ hr₂ => ?_⟩
    have hv₂ := hA₂.result_ok hr₂
    have hpost := wp_ok_of_result (Journal.wp_and (await_spec hres)
      (Journal.Model.await_tailOk hres)) hr₂
    cases r₂ with
    | Err e =>
      obtain ⟨⟨-, -, hrest₂, -, -, -, hwh₂, hap₂⟩, -⟩ := hpost
      simp only [pure_bind, hdq, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact (exit_tailW _ _ _ true true hrest₂ (fun _ => ⟨hwh₂, fun _ => hap₂.out⟩)
        (fun _ => h2) (fun _ => by rw [List.append_nil]; exact bufs_left hap₂.bufs) hv₂).mono hP
    | Ok u =>
      cases u
      obtain ⟨⟨hkept₂, hkeep₂, hrest₂, -, -, hholds, -, hap₂⟩, htok⟩ := hpost
      -- The blob sync returned Ok: every crash state shows a good tail page, at the same page
      -- and buffered length, and the commit of the checkpoint writes no blob of the partition.
      obtain ⟨-, -, hsm₂, -, -, -, g₂, t₂, -⟩ := hholds rfl
      have hrec₂ : CrashSafe (RecJ G lo blobs') w₂ :=
        recJ_of_rest hrest₂.rest.idle t₂ (htok rfl) (notDirty_of_syncOf hres)
      obtain ⟨hcp₂, hl₂⟩ := tail_same_page t t₂ hsm hsm₂
      have hQ : ∀ v, SafeAt (RecJ G lo blobs') v →
          PinJ ⟨G.part, G.key lo⟩ G.ps (cpOf j.blobs.tail) (un j.blobs.tail.buffer.len) v := by
        intro v hv
        refine pinJ_of_good (id' := blobs'.tail.blob.val.id) hv.1 fun d hd => ?_
        have := hv.2 d hd
        unfold RecJ at this
        rwa [hcp₂, hl₂] at this
      have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
        (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
      have hfit := FixedJournal.Real.fits_persist_la hlive₂ hr.keys j.perBlob j.bounds.start
        j.bounds.«end»
      have hA := persist_always hr.part j.checkpoint j.perBlob j.bounds.start j.bounds.«end»
        hlive₂ hr.home hr.room hr.keys (tame_of_rest hrest₂) (recJ_local G lo blobs') hrec₂
      have hW := Journal.wp_and (R3Pub.persist_both_safe (n := 0) (lo := lo) hr.part
        j.checkpoint j.perBlob j.bounds.start j.bounds.«end» hlive₂ hr.home hr.room hfit
        hrest₂)
        (R3Pub.persist_holds (n := 0) hr.part j.checkpoint j.perBlob j.bounds.start
          j.bounds.«end» hlive₂ hr.home hr.room hfit hrest₂ (hholds rfl) hap₂)
      simp only [pure_bind, mark_durable_eq, core.num.nonzero.NonZero.get, persist_call,
        Future.await]
      rw [M.always_withDrops_bind]
      refine (always_then hA hW ?_).mono fun v hv => hQ v (hv.mono fun _ h => h.1)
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
`Inner::commit` from a world at rest, in every world it passes through, also a run that never
returns: every crash state whose tail page validates to a slot that claims more than the
buffered bytes holds that slot torn in that world (`PinJ`).

Premises: a world at rest, the blob partition is not the store partition, `Holds`, `Apart`, a
store of two copies, `RecJ` in every crash state of `w`, and a blob name of eight bytes.
Outcomes: the claim covers every visited world of every outcome.
-/
theorem commit_pinJ [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (j : Inner Storage A) {w : World} (hr : Rest home w) (hpart : G.part ≠ home.partition)
    (hh : Holds G lo j.blobs j.bounds.«end» k w) (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2)
    (hrec : CrashSafe (RecJ G lo j.blobs) w) (hn : (G.key lo).size = 8) :
    (Inner.commit.closure_0 j).Always
      (PinJ ⟨G.part, G.key lo⟩ G.ps (cpOf j.blobs.tail) (un j.blobs.tail.buffer.len)) w := by
  obtain ⟨-, -, -, -, -, -, g, t, -⟩ := id hh
  have h0 := tailW_of_rest t hr hrec
  have hP : ∀ v, TailW j.blobs.tail.blob.val.id ⟨G.part, G.key lo⟩ G.ps (cpOf j.blobs.tail)
      (un j.blobs.tail.buffer.len) v →
      PinJ ⟨G.part, G.key lo⟩ G.ps (cpOf j.blobs.tail) (un j.blobs.tail.buffer.len) v :=
    fun _ hv => hv.pinJ hn
  have hS := blobs_start_tailW j.blobs j.bounds.«end» hr hh h0
  refine M.Always.mono ?_ hP
  unfold Inner.commit.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, M.onDrops_pure_bind, M.always_onDrops,
    M.always_withDrops_bind, M.onDrop_pure_bind, M.always_onDrop, M.always_withDrop_bind,
    start_sync_call, pure_bind]
  refine always_then hS (start_sync_spec hpart j.blobs j.bounds.«end» k hr hh
    j.checkpoint.metadata
    hap) ?_
  rintro r w₁ ⟨-, hres⟩ hv₁
  cases r with
  | Err e =>
    obtain ⟨-, hrest₁, hbuf₁⟩ := hres
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    exact exit_tailW _ _ _ false true hrest₁ (fun h => nomatch h) (fun _ => h2)
      (fun _ => by rw [List.append_nil]; exact hbuf₁) hv₁
  | Ok x =>
    obtain ⟨blobs', hd⟩ := x
    have hdq := hres.drop
    simp only [core.ops.try_trait.Try.branch, pure_bind, M.always_withDrop_bind,
      M.always_withDrops_bind]
    refine always_then (await_tailW hres hv₁) (await_spec hres) ?_
    rintro r₂ w₂ ⟨-, -, hrest₂, -, -, -, hwh₂, hap₂⟩ hv₂
    cases r₂ with
    | Err e =>
      simp only [pure_bind, hdq, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact exit_tailW _ _ _ true true hrest₂ (fun _ => ⟨hwh₂, fun _ => hap₂.out⟩)
        (fun _ => h2)
        (fun _ => by rw [List.append_nil]; exact bufs_left hap₂.bufs) hv₂
    | Ok u =>
      simp only [pure_bind, hdq, mark_durable_eq]
      exact M.always_pure.mpr hv₂

end inner

end Commonware.Proofs.Interface.Journal.Real

