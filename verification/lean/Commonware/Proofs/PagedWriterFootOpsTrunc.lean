import Commonware.Proofs.PagedWriterFootOpsShrink
import Commonware.Proofs.PagedWriterFootOpsFrame

/-!
# `truncate` keeps what every effect on its blob keeps

`truncate` is `shrink` then `sync` of the writer that `shrink` returns. The footprint of that
second `sync` needs a tip of less than one page, which `shrink_spec` gives for the returned
writer only through the world. So the frame of `truncate` is proved from the footprints of
`shrink` and `sync` and the contract of `shrink`, with the real destructor. It holds where
the code has a meaning (`wpd`): `truncate_spec_framed` adds it to the contract of `truncate`,
a `wp` fact, which rules undefined behaviour out.
-/

namespace Commonware.Proofs.PagedFootOps

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.PagedFoot (OwnBlob)
open Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv Commonware.Proofs.PagedOpen
open Commonware.Proofs.PagedShrink Commonware.Proofs.Paged

section trunc

variable {S : World → Prop} {w : World}

/--
`Recovery::truncate` with the real destructor keeps every world predicate `S` that every
effect on its blob keeps, at Ok, Err and crash, where it has a meaning. Premises: those of
`truncate_spec` (`Inv`, `SmallTip`, `Fits`), `hS` and `S` at the start.
-/
theorem truncate_keeps [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (g : Ghost) (size : U64)
    (hinv : Inv s w g) (hsmall : SmallTip s) (hfits : Fits s)
    (hS : World.Stable (OwnBlob s.blob.val.id) S) (hw : S w) :
    wpd (letI : core.marker.Destruct Blob := ⟨Blob.close⟩;
        Writer_Recovering.truncate.closure_0 s size)
      ⟨fun _ w' => S w', True, fun w' => S w', True⟩ w := by
  letI : core.marker.Destruct Blob := ⟨Blob.close⟩
  have hsyncW : ∀ (s2 : Writer Blob Recovering) (w2 : World) (g2 : Ghost), Inv s2 w2 g2 →
      SmallTip s2 → Fits s2 → s2.blob = s.blob → S w2 →
      wpd (Writer.sync.closure_0 s2) ⟨fun _ w' => S w', True, fun w' => S w', True⟩ w2 := by
    intro s2 w2 g2 hI2 hsm2 hft2 hb2 hS2
    have hst : World.Stable (OwnBlob s2.blob.val.id) S := by rw [hb2]; exact hS
    exact wpd_mono (wpd_within hst (within_of_until (until_sync (B := fun _ => False)
      within_drop_close s2 hI2.shape.fields hsm2 (tkOk_of_syncRel hI2.rel))) hS2)
      (fun _ _ h => h) id (fun _ h => h) id
  obtain ⟨v, hv, hvn⟩ := size_eq_sizeOf hinv.shape hsmall hfits
  rw [truncate_eq]
  unfold truncateM
  rw [wpd_onDrop, hv, pure_bind, u64_lt, hvn]
  by_cases hlt : size.toNat < PagedInv.sizeOf s
  · simp only [hlt, decide_true, ite_true]
    rw [wpd_bind]
    refine wpd_mono (wpd_of_wp (wp_and_within hS (within_of_until (until_shrink
      (B := fun _ => False) within_drop_close s hinv.shape hsmall
      (tkOk_of_syncRel hinv.rel) size)) hw
      (shrink_spec blobDropSafe_close size hinv hsmall hfits hlt))) (fun r w1 h => ?_)
      (fun _ => trivial) (fun _ h => h.2) (fun _ => trivial)
    cases r with
    | Err e =>
      exact (wpd_pure _).mpr h.2
    | Ok s2 =>
      obtain ⟨⟨g2, hI2, hnm2, hb2, hc2, hsz2, hd2, hsm2, hft2, hcp2, hpg2, hcr2⟩, hS1⟩ := h
      exact hsyncW s2 w1 g2 hI2 hsm2 hft2 hb2 hS1
  · simp only [hlt, decide_false, Bool.false_eq_true, ite_false]
    exact hsyncW s w g hinv hsmall hfits rfl hw

end trunc

/--
`Recovery::truncate` with the real destructor keeps the frame of every other partition `P`,
wherever it stops, next to its contract `truncatePost` (`truncate_spec`). Premises: those of
`truncate_spec`, `hP` (the blob is named in a partition other than `P`), `hw`.
-/
theorem truncate_spec_framed [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {P : String} {X : Nat → Prop} {d0 : Disk} {w : World}
    (s : Writer Blob Recovering) (g : Ghost) (size : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) (hP : g.nm.partition ≠ P) (hw : Framed P X d0 w) :
    wp (letI : core.marker.Destruct Blob := ⟨Blob.close⟩;
        Writer_Recovering.truncate.closure_0 s size)
      ⟨fun r w' => (truncatePost w s g size).ok r w' ∧ Framed P X d0 w',
        (truncatePost w s g size).panic ∧ True,
        fun w' => (truncatePost w s g size).crash w' ∧ Framed P X d0 w',
        (truncatePost w s g size).div ∧ True⟩ w := by
  have hX : ¬ X s.blob.val.id := not_fenced_of_plain hinv.held.plain hw.fenced hP
  exact wp_and_wpd (@truncate_spec ⟨Blob.close⟩ blobDropSafe_close s w g size hinv hsmall hfits)
    (truncate_keeps s g size hinv hsmall hfits
      ((framed_stable P X d0).mono (outside_of_ownBlob hX)) hw)

/-! ## Pure footprint of `Recovery::truncate` (no world premise) -/

section pureTrunc

variable {B : Eff → Prop} [core.marker.Destruct Blob]

omit [core.marker.Destruct Blob] in
/-- `SyncState::sync` on the model blob ends `Clean` on `Ok`. Premise `hl`: each cleanup of
the lender stays on the blob on every state. -/
theorem until_syncSt_quiet {st : SyncState} {lent : List (SyncState → M Unit)} (hst : TkOk st)
    (b : Blob) (hl : ∀ e ∈ lent, ∀ x, (e x).Within (OwnBlob b.id)) :
    (syncSt st b lent).Until (OwnBlob b.id) B
      (fun x => TkOk x.2 ∧ (x.1 = .Ok () → x.2 = .Clean)) := by
  unfold syncSt
  refine M.until_onDrops_nil ?_
  refine (until_waitPending_quiet hst hl).bind fun x hx => ?_
  obtain ⟨r, st1⟩ := x
  cases r with
  | Err e => exact M.until_pure _ ⟨hx.1, fun h => by cases h⟩
  | Ok _ =>
    simp only [blob_sync, M.unwinding_pure, pure_bind]
    refine until_ite _
      (fun hcl => M.until_pure _ ⟨hx.1, fun _ => cleanB_eq hcl⟩)
      (fun _ => (M.until_unwinding (M.forall_within_map hl _) (M.until_withDrops
        (M.forall_within_map hl _) PagedFoot.within_syncFut.until)).bind fun r _ => by
        cases r
        · exact M.until_pure _ ⟨tkOk_clean, fun _ => rfl⟩
        · exact M.until_pure _ ⟨hx.1, fun h => by cases h⟩)

omit [core.marker.Destruct Blob] in
/-- `SyncState::resize` on the model blob ends `Dirty` on `Ok`. Premise `hl`: as
`until_syncSt_quiet`. -/
theorem until_resizeSt_quiet {st : SyncState} {lent : List (SyncState → M Unit)} (hst : TkOk st)
    (b : Blob) (len : U64) (hl : ∀ e ∈ lent, ∀ x, (e x).Within (OwnBlob b.id)) :
    (resizeSt st b len lent).Until (OwnBlob b.id) B
      (fun x => TkOk x.2 ∧ (x.1 = .Ok () → x.2 = .Dirty)) := by
  unfold resizeSt
  refine M.until_onDrops_nil ?_
  refine (until_waitPending_quiet hst hl).bind fun x hx => ?_
  obtain ⟨r, st1⟩ := x
  cases r with
  | Err e => exact M.until_pure _ ⟨hx.1, fun h => by cases h⟩
  | Ok _ =>
    simp only [blob_resize, M.unwinding_pure, pure_bind]
    refine (M.until_unwinding (M.forall_within_map hl _) (M.until_withDrops
      (M.forall_within_map hl _) (PagedFoot.within_resizeFut len).until)).bind fun r _ => ?_
    cases r
    · exact M.until_pure _ ⟨tkOk_dirty, fun _ => rfl⟩
    · exact M.until_pure _ ⟨hx.1, fun h => by cases h⟩

/-- The writer's destructor, lent to a callee, stays on the blob of every writer with that
blob. -/
theorem lent_drop_writer [LawProof.OwnerDropsRun RawBytes.callerOwners] {Phase : Type}
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id)) (s : Writer Blob Phase) :
    ∀ e ∈ [fun s' : Writer Blob Phase => core.mem.drop_glue s'], ∀ x : Writer Blob Phase,
      x.blob = s.blob → (e x).Within (OwnBlob s.blob.val.id) := by
  intro e he x hx
  rw [List.mem_singleton] at he
  subst he
  have h := within_drop_writer hdrop x
  rwa [hx] at h

/-- Structural postcondition of an `Ok` return of `Writer::sync`. A footprint states no world,
so of the shape it keeps the fields. -/
def SyncRet {Phase : Type} (s : Writer Blob Phase) (r : RRes (Writer Blob Phase)) : Prop :=
  ∀ s', r = .Ok s' →
    s'.blob = s.blob ∧ s'.cache_ref = s.cache_ref ∧ Fields s' ∧ SmallTip s' ∧ Fits s' ∧
    s'.sync_state = .Clean ∧ cpOf s' = cpOf s ∧ PagedInv.sizeOf s' = PagedInv.sizeOf s

/-- `Writer::sync` stays on its blob and keeps `Fields`, `SmallTip`, `Fits` and `Clean` on
`Ok`. -/
theorem until_sync_shape [LawProof.OwnerDropsRun RawBytes.callerOwners] {Phase : Type}
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (s : Writer Blob Phase) (hs : Fields s) (hsm : SmallTip s) (hfit : Fits s)
    (hst : TkOk s.sync_state) :
    (Writer.sync.closure_0 s).Until (OwnBlob s.blob.val.id) B (SyncRet s) := by
  rw [sync_writer_eq]
  unfold syncW
  refine M.until_onDrop (within_drop_writer hdrop s) ((until_flush_internal s hs hsm hst true true
    (lent_drop_writer hdrop s)).bind fun x hx => ?_)
  obtain ⟨r, s1⟩ := x
  obtain ⟨hb, hc, hbuf, hcp, hk, hok⟩ := hx
  have hid : s1.blob.val.id = s.blob.val.id := by rw [hb]
  cases r with
  | Err e => exact until_drop_err hdrop s1 hid _ fun _ h => nomatch h
  | Ok v =>
    cases v with
    | true =>
      obtain ⟨hcl, hds⟩ := hok rfl
      refine M.until_pure _ fun s' h => ?_
      cases h
      cases s1
      dsimp only at hb hc hbuf hcp hcl hds ⊢
      subst hb hc hbuf hcp
      exact ⟨rfl, rfl, ⟨hs.ps_pos, hs.tip_ps, hs.tip_off, fun hp => hds.trans hp⟩,
        hsm, hfit, hcl, rfl, rfl⟩
    | false =>
      refine (until_id hid (until_syncSt_quiet hk s1.blob.val fun e he st => by
        rw [List.mem_singleton] at he
        subst he
        exact within_drop_writer hdrop { s1 with sync_state := st })).bind fun y hy => ?_
      obtain ⟨r2, st2⟩ := y
      cases r2 with
      | Err e =>
        exact until_drop_err hdrop { s1 with sync_state := st2 } hid _ fun _ h => nomatch h
      | Ok _ =>
        have hcl : st2 = .Clean := hy.2 rfl
        refine M.until_pure _ fun s' h => ?_
        cases h
        cases s1
        dsimp only at hb hc hbuf hcp ⊢
        subst hb hc hbuf hcp
        exact ⟨rfl, rfl, ⟨hs.ps_pos, hs.tip_ps, hs.tip_off, fun hp => hp⟩,
          hsm, hfit, hcl, rfl, rfl⟩

/-- Structural postcondition of an `Ok` return of `shrink`. The tip it returns is new memory,
so of its shape a footprint states the fields. `shrink_spec` states the shape in the world
it returns. -/
def ShrinkRet (s : Writer Blob Recovering) (r : RRes (Writer Blob Recovering)) : Prop :=
  ∀ s', r = .Ok s' →
    s'.blob = s.blob ∧ Fields s' ∧ SmallTip s' ∧ Fits s' ∧ Quiet s'.sync_state

omit [core.marker.Destruct Blob] in
/-- `sync_shrunk_page` keeps the writer's blob, cache, page and tip, and leaves a quiet sync
state on `Ok`. Premise `hl`: as `until_shrunkPage`. -/
theorem until_shrunkPage_keep [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (hst : Quiet s.sync_state)
    (page ps : U64) (newLen : U16) (newCrc : U32) (old : ActiveChecksum)
    {lent : List (Writer Blob Recovering → M Unit)}
    (hl : ∀ e ∈ lent, ∀ x : Writer Blob Recovering, x.blob = s.blob →
      (e x).Within (OwnBlob s.blob.val.id)) :
    (shrunkPage s page ps newLen newCrc old lent).Until (OwnBlob s.blob.val.id) B
      (fun x => x.2.blob = s.blob ∧ x.2.cache_ref = s.cache_ref ∧
        x.2.current_page = s.current_page ∧ x.2.buffer = s.buffer ∧
        (∀ a, x.1 = .Ok a → Quiet x.2.sync_state)) := by
  have hrl : ∀ e ∈ lent.map (fun (e : Writer Blob Recovering → M Unit) (st : SyncState) =>
      e { s with sync_state := st }), ∀ st, (e st).Within (OwnBlob s.blob.val.id) := by
    intro e he st
    obtain ⟨e', he', rfl⟩ := List.mem_map.1 he
    exact hl e' he' _ rfl
  unfold shrunkPage
  refine M.until_onDrops_nil ?_
  split
  · exact M.until_pure _ ⟨rfl, rfl, rfl, rfl, fun _ h => by cases h⟩
  · split
    · exact M.until_pure _ ⟨rfl, rfl, rfl, rfl, fun _ h => by cases h⟩
    · refine (until_writeAt_quiet (tkOk_of_quiet hst) s.blob.val _ _ (PagedFoot.within_into_vec _)
        (within_drop_vec _) hrl _).bind fun x1 h1 => ?_
      obtain ⟨r1, st1⟩ := x1
      cases r1 with
      | Err e => exact M.until_pure _ ⟨rfl, rfl, rfl, rfl, fun _ h => by cases h⟩
      | Ok _ =>
        refine (until_writeAt_quiet h1.1 s.blob.val _ _ (PagedFoot.within_into_vec _)
          (within_drop_vec _) hrl _).bind fun x2 h2 => ?_
        obtain ⟨r2, st2⟩ := x2
        cases r2 with
        | Err e => exact M.until_pure _ ⟨rfl, rfl, rfl, rfl, fun _ h => by cases h⟩
        | Ok _ =>
          dsimp only
          split
          · exact M.until_pure _ ⟨rfl, rfl, rfl, rfl, fun _ h => by cases h⟩
          · refine (until_writeAt_quiet h2.1 s.blob.val _ _ (PagedFoot.within_into_vec _)
              (within_drop_vec _) hrl _).bind fun x3 h3 => ?_
            obtain ⟨r3, st3⟩ := x3
            cases r3 with
            | Err e => exact M.until_pure _ ⟨rfl, rfl, rfl, rfl, fun _ h => by cases h⟩
            | Ok _ => exact M.until_pure _ ⟨rfl, rfl, rfl, rfl, fun _ _ => (h3.2 rfl).1⟩

omit [core.marker.Destruct Blob] in
theorem fits_of_cp_le {s s' : Writer Blob Recovering} (hfit : Fits s) (hsm' : SmallTip s')
    (hps : psOf s' = psOf s) (hcp : cpOf s' ≤ cpOf s) : Fits s' := by
  refine fits_of_small hsm' ?_
  have h1 := fits_cp hfit
  have h2 : (cpOf s' + 1) * (psOf s + 12) ≤ (cpOf s + 1) * (psOf s + 12) :=
    Nat.mul_le_mul_right _ (by omega)
  rw [hps]
  omega

/-- The end of `shrink`: the tip is rebuilt by `Buffer::replace` from the first `r` bytes of
the last page, read in place, or empty. The returned writer has the fields of a shape
(`ShrinkRet`): the replaced tip takes the offset `tail` and counts the bytes it was given
(`until_replace`). -/
theorem until_shrinkFinish_shape [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (s : Writer Blob Recovering) (hs : Fields s) (hfit : Fits s)
    (hst : Quiet s.sync_state)
    (q r ps tail : U64) (_hps : ps.toNat = psOf s) (hr : r.toNat < psOf s)
    (hq : q.toNat ≤ cpOf s) (htail : tail.toNat = q.toNat * psOf s) :
    (shrinkFinish s q r ps tail).Until (OwnBlob s.blob.val.id) B (ShrinkRet s) := by
  have hlw := lent_drop_writer hdrop s
  unfold shrinkFinish
  refine until_ite _ (fun _ => ?_) (fun _ => ?_)
  · unfold shrinkToPartial
    rw [M.onDrops_bind]
    refine M.until_onDrops_nil ?_
    simp only [get_page_with_checksum_from_blob, pure_bind, bind_assoc, ArcBlob.get_page_eq]
    refine (M.until_withDrops (fun c hc => by
        obtain ⟨e, he, rfl⟩ := List.mem_map.1 hc
        exact hlw e he _ rfl)
      (within_get_page s.blob.val q ps _).until).bind fun res _ => ?_
    cases res with
    | Err e =>
      simp only [pure_bind]
      exact until_drop_err hdrop (s.withPage q) rfl _ fun _ h => nomatch h
    | Ok p =>
      obtain ⟨buf, old⟩ := p
      dsimp only
      rw [Buf.buf_len'_eq, pure_bind]
      by_cases hltb : U64.lt (Usize.toU64 ⟨(Buf.blen buf).toUInt64⟩) r = true
      · simp only [hltb, ite_true, bind_assoc]
        refine (within_drop_iobuf buf).until.bind fun _ _ => ?_
        simp only [pure_bind]
        exact until_drop_err hdrop (s.withPage q) rfl _ fun _ h => nomatch h
      · simp only [hltb, Bool.false_eq_true, ite_false, bind_assoc]
        refine (within_as_ref buf).until.bind fun page _ => ?_
        have hidx_eq : core.ops.index.Index.index (Self := Array U8)
            (Idx := core.ops.range.RangeTo Usize) page ⟨U64.toUsize r⟩ =
            if r.toNat ≤ page.size then pure (page.extract 0 r.toNat) else M.panic := by
          show (if (RInt.cast r : Usize).val.toNat ≤ page.size then
            pure (page.extract 0 (RInt.cast r : Usize).val.toNat) else M.panic) = _
          rw [toNat_cast_U64_Usize]
        rw [hidx_eq]
        by_cases hle : r.toNat ≤ page.size
        · simp only [hle, ite_true, pure_bind]
          have hdsz : (page.extract 0 r.toNat).size = r.toNat := by
            rw [Array.size_extract]; omega
          refine (until_replace s.buffer tail (page.extract 0 r.toNat)
            fun _ h => PagedFoot.ownBlob_of_bufEff h).bind fun x hx => ?_
          obtain ⟨hoff', -, hps', hlen'⟩ := hx
          refine (until_shrunkPage_keep (s.withPageBuf q x.2) hst q ps _ _
            old fun e he x hx => (List.mem_cons.1 he).elim (fun h => h ▸ within_drop_iobuf buf)
              (fun h => hlw e h x hx)).bind fun y hy => ?_
          obtain ⟨ry, sy⟩ := y
          obtain ⟨hb, hc, hcp, hbuf, hq'⟩ := hy
          cases ry with
          | Err e =>
            simp only [bind_assoc]
            refine (within_drop_iobuf buf).until.bind fun _ _ => ?_
            simp only [pure_bind]
            exact until_drop_err hdrop sy (by rw [hb]) _ fun _ h => nomatch h
          | Ok a =>
            simp only [bind_assoc]
            refine (within_drop_iobuf buf).until.bind fun _ _ => ?_
            simp only [pure_bind]
            refine M.until_pure _ fun s' h => ?_
            cases h
            let s3 : Writer Blob Recovering :=
              { sy with partial_page_state := some a, durable_page_state := some a }
            have hpsS : psOf s3 = psOf s := by unfold psOf; rw [hc]
            have hlen3 : PagedTip.un s3.buffer.len = r.toNat := by
              show PagedTip.un sy.buffer.len = _
              rw [hbuf, hlen', PagedTip.un_raw_len _ (by rw [hdsz]; exact r.toNat_lt), hdsz]
            have hsh : Fields s3 := by
              refine ⟨?_, ?_, ?_, fun h => by cases h⟩
              · rw [hpsS]; exact hs.ps_pos
              · show PagedTip.un sy.buffer.page_size = _; rw [hbuf, hps', hs.tip_ps, hpsS]
              · show sy.buffer.offset.toNat = cpOf s3 * _
                rw [hbuf, hoff', htail, hpsS]; unfold cpOf; rw [hcp]
            have hsm' : SmallTip s3 := by
              show PagedTip.un s3.buffer.len < psOf s3
              rw [hlen3, hpsS]; exact hr
            have hfit' : Fits s3 :=
              fits_of_cp_le hfit hsm' hpsS (by unfold cpOf; rw [hcp]; exact hq)
            exact ⟨hb, hsh, hsm', hfit', hq' a rfl⟩
        · simp only [hle, ite_false]
          exact M.until_panic.bind (P := fun _ => False) fun _ h => h.elim
  · refine (until_replace s.buffer tail #[] fun _ h => PagedFoot.ownBlob_of_bufEff h).bind
      fun x hx => ?_
    obtain ⟨hoff', -, hps', hlen'⟩ := hx
    refine M.until_pure _ fun s' h => ?_
    cases h
    let s3 : Writer Blob Recovering := s.atBoundary q x.2
    have hsh : Fields s3 :=
      ⟨hs.ps_pos, by rw [hps', hs.tip_ps]; rfl, by rw [hoff', htail]; rfl, fun _ => rfl⟩
    have hsm' : SmallTip s3 := by
      show PagedTip.un x.2.len < psOf s
      rw [hlen', PagedTip.un_raw_len _ (by decide)]
      exact hs.ps_pos
    have hfit' : Fits s3 := fits_of_cp_le hfit hsm' rfl hq
    exact ⟨rfl, hsh, hsm', hfit', hst⟩

theorem until_shrinkResize_shape [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (s : Writer Blob Recovering) (hs : Fields s) (hfit : Fits s)
    (hst : Quiet s.sync_state)
    (q r ps tail newSize cur : U64) (hps : ps.toNat = psOf s) (hr : r.toNat < psOf s)
    (hq : q.toNat ≤ cpOf s) (htail : tail.toNat = q.toNat * psOf s) :
    (shrinkResize s q r ps tail newSize cur).Until (OwnBlob s.blob.val.id) B (ShrinkRet s) := by
  unfold shrinkResize
  refine until_ite _ (fun _ => ?_) (fun _ =>
    until_shrinkFinish_shape hdrop s hs hfit hst q r ps tail hps hr hq htail)
  refine (until_resizeSt_quiet (tkOk_of_quiet hst) s.blob.val newSize fun e he st => by
    rw [List.mem_singleton] at he
    subst he
    exact within_drop_writer hdrop { s with sync_state := st }).bind fun x hx => ?_
  obtain ⟨rx, sx⟩ := x
  cases rx with
  | Err e => exact until_drop_err hdrop { s with sync_state := sx } rfl _ fun _ h => nomatch h
  | Ok _ =>
    have hsd : sx = .Dirty := hx.2 rfl
    have hs' : Fields { s with sync_state := sx } :=
      ⟨hs.ps_pos, hs.tip_ps, hs.tip_off, hs.ds_none⟩
    exact until_shrinkFinish_shape hdrop { s with sync_state := sx } hs' hfit (Or.inr hsd)
      q r ps tail hps hr hq htail

/-- `shrink` below the writer's length stays on its blob and keeps `Fields`, `SmallTip`, `Fits`
and a quiet sync state on `Ok`. -/
theorem until_shrink_shape [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (s : Writer Blob Recovering) (hs : Fields s) (hsm : SmallTip s) (hfit : Fits s)
    (hst : TkOk s.sync_state) (target : U64) (hlt : target.toNat < PagedInv.sizeOf s) :
    (Writer_Recovering.shrink.closure_0 s target).Until (OwnBlob s.blob.val.id) B
      (ShrinkRet s) := by
  rw [shrink_eq]
  unfold shrinkM
  refine M.until_onDrop (within_drop_writer hdrop s) ?_
  dsimp only
  split
  · exact until_drop_err hdrop s rfl _ fun _ h => nomatch h
  · refine (M.until_withDrops (M.forall_within_cons (M.within_pure _) M.forall_within_nil)
      (until_sync_shape hdrop s hs hsm hfit hst)).bind fun r1 h1 => ?_
    cases r1 with
    | Err e => exact M.until_pure _ fun _ h => nomatch h
    | Ok s1 =>
      obtain ⟨hb, hc, hs1, hsm1, hfit1, hcl1, hcp1, hsz1⟩ := h1 s1 rfl
      let psU : U64 := (PagedBuild.WriterEnv.pageSizeOf s.cache_ref).val.toUInt64
      have hps : psU.toNat = psOf s1 := by
        unfold psU psOf; rw [hc]; simp
      have hpos : 0 < psOf s1 := hs1.ps_pos
      have hq : (target / psU).toNat ≤ cpOf s1 := by
        rw [UInt64.toNat_div, hps]
        exact div_le_cp hsm1 (by rw [hsz1]; exact Nat.le_of_lt hlt)
      have hr : (target % psU).toNat < psOf s1 := by
        rw [UInt64.toNat_mod, hps]
        exact Nat.mod_lt _ hpos
      refine until_id (b := s1.blob.val) (by rw [hb]) ?_
      unfold shrinkSynced
      dsimp only
      split
      · exact M.until_panic
      · split
        · exact until_drop_err hdrop s1 rfl _ fun _ h => nomatch h
        · split
          · exact until_drop_err hdrop s1 rfl _ fun _ h => nomatch h
          · split
            · exact until_drop_err hdrop s1 rfl _ fun _ h => nomatch h
            · rename_i tail htm
              have htail : tail.toNat = (target / psU).toNat * psOf s1 := by
                change cmul (target / psU) psU = some tail at htm
                unfold cmul at htm
                split at htm
                · cases htm
                  rw [UInt64.toNat_mul, Nat.mod_eq_of_lt ‹_›, hps]
                · cases htm
              split
              · exact until_drop_err hdrop s1 rfl _ fun _ h => nomatch h
              · exact (until_shrinkResize_shape hdrop s1 hs1 hfit1 (Or.inl hcl1) _ _ _ tail _ _
                  hps hr hq htail).mono fun _ h s' hs' =>
                    let ⟨hb', hsh', hsm', hft', hq'⟩ := h s' hs'
                    ⟨hb'.trans hb, hsh', hsm', hft', hq'⟩

/--
The generated `Recovery::truncate` on the model blob stays on its blob, with no world premise.
Premises: `hdrop` (the destructor of the blob handle stays on its blob), `Shape`, `SmallTip`,
`Fits`, `TkOk`.
-/
theorem within_truncate [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (s : Writer Blob Recovering) {w0 : World} (hs : Shape s w0) (hsm : SmallTip s) (hfit : Fits s)
    (hst : TkOk s.sync_state) (size : U64) :
    (Writer_Recovering.truncate.closure_0 s size).Within (OwnBlob s.blob.val.id) := by
  obtain ⟨v, hv, hvn⟩ := size_eq_sizeOf hs hsm hfit
  rw [truncate_eq]
  unfold truncateM
  refine M.within_onDrop (within_drop_writer hdrop s) ?_
  rw [hv, pure_bind, u64_lt, hvn]
  by_cases hlt : size.toNat < PagedInv.sizeOf s
  · simp only [hlt, decide_true, ite_true]
    refine within_of_until ((until_shrink_shape (B := fun _ => False) hdrop s hs.fields hsm hfit
      hst size hlt).bind (P' := fun _ => True) fun r hr => ?_)
    cases r with
    | Err e => exact M.until_pure _ trivial
    | Ok s1 =>
      obtain ⟨hb, hs1, hsm1, hfit1, hq1⟩ := hr s1 rfl
      exact (until_id (by rw [hb])
        (until_sync hdrop s1 hs1 hsm1 (tkOk_of_quiet hq1))).mono fun _ _ => trivial
  · simp only [hlt, decide_false, Bool.false_eq_true, ite_false]
    exact within_of_until (until_sync (B := fun _ => False) hdrop s hs.fields hsm hst)

omit [core.marker.Destruct Blob] in
/-- `within_truncate` at the real destructor `Blob.close`. -/
theorem within_truncate_close [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) {w0 : World} (hs : Shape s w0)
    (hsm : SmallTip s)
    (hfit : Fits s) (hst : TkOk s.sync_state) (size : U64) :
    (letI : core.marker.Destruct Blob := ⟨Blob.close⟩;
      Writer_Recovering.truncate.closure_0 s size).Within
      (OwnBlob s.blob.val.id) :=
  @within_truncate ⟨Blob.close⟩ _ within_drop_close s w0 hs hsm hfit hst size

end pureTrunc

end Commonware.Proofs.PagedFootOps
