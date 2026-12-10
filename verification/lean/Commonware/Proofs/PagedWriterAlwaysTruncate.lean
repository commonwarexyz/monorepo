import Commonware.Proofs.PagedWriterAlwaysScan
import Commonware.Proofs.PagedWriterFootOpsShrink
import Commonware.Proofs.PagedWriterPathTruncateSync
import Commonware.Proofs.PagedReadAlways

/-!
# Every visited world of `Recovery::truncate`

`truncate_sync_spec` and `truncate_keeps_synced_prefix` check crash safety at Ok, Err and crash
outcomes. This file proves the prefix closed form: in every world the run passes through, for
every fuel, every crash state satisfies `TruncCut` (and `PrefixHeld` of the synced prefix under
`FullBelow` and `LastCovers`).

```text
 step                        what is owed right after its issues
 Writer::size                nothing: pure
 shrink: first sync          sync_always (okI s g inside TruncCut)
 shrink: resize              crashSafe_cut_resize -> Resized -> Trunc -> TruncCut
 shrink: page read           nothing: reads only (get_page_always)
 shrink: sync_shrunk_page    three SYNC writes via writeAt_vec_always (ShrinkStep -> KeepsPrefix)
 shrink: fail drop           drop_writer_always (BlobDropAlways)
 final sync                  sync_always (okI s2 g2 inside TruncCut via shrink_spec)
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedAlways

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedBuild Commonware.Proofs.PagedOpen Commonware.Proofs.PagedShrink
open Commonware.Proofs.PagedJournal (synced PrefixHeld)
open Commonware.Proofs.PagedTip (un)

/-! ## `sync_shrunk_page` and `shrink_to_partial` -/

section shrinkSteps

variable {w : World} {f : File} {nm : BlobName}

/--
In every world `shrunkPage` (`sync_shrunk_page`) passes through, every crash state holds a
crash content of before with page `page` swapped for a `ShrinkStep` image of one of the three
slot writes, for every `lent`. Premises: as `wp_shrunkPage`.
-/
theorem shrunkPage_always
    {s : Writer Blob Recovering} {d0 : Bytes} {c : ActiveChecksum}
    {lent : List (Writer Blob Recovering → M Unit)} (page ps : U64) (newLen : U16) (newCrc : U32)
    (hh : Held s.blob.val.id f nm w) (hrel : SyncRel s.blob.val.id f w s.sync_state)
    (hfit : page.toNat * (ps.toNat + 12) + (ps.toNat + 12) + dataOffset ≤ fileMax)
    (hd0 : d0.size = ps.toNat + 12)
    (hpre : ∀ c1, Cuts f c1 →
      (page.toNat + 1) * (ps.toNat + 12) ≤ c1.size ∧ pageAt ps.toNat c1 page.toNat = d0) :
    (shrunkPage s page ps newLen newCrc c lent).Always
      (SafeAt (FileIn s.blob.val.id nm
        (ShrunkCut f ps.toNat page.toNat (ShrinkStep d0 c newLen newCrc)))) w := by
  refine (shrunkPage_unwLe s page ps newLen newCrc c lent).always
    (M.result_ne_panic (wp_shrunkPage (hs := []) (ks := []) page ps newLen newCrc hh hrel
      (Buf.bufs_nil w) (fun _ h => nomatch h) hfit hd0 hpre _ (fun _ _ => trivial)
      (fun _ _ _ _ _ _ _ _ _ => trivial) (fun _ _ _ _ _ _ _ _ => trivial))) ?_
  obtain ⟨cs, hcs, hcsn⟩ := crcStart_fits page ps hfit
  obtain ⟨offO, hoO, hoOn⟩ := slotOff_fits page ps cs (otherSlot c.slot) hfit hcsn
  obtain ⟨offS, hoS, hoSn⟩ := slotOff_fits page ps cs c.slot hfit hcsn
  rw [show slotAt (ps.toNat + 12) (otherSlot c.slot) = slotAt d0.size (otherSlot c.slot) by
    rw [hd0]] at hoOn
  rw [show slotAt (ps.toNat + 12) c.slot = slotAt d0.size c.slot by rw [hd0]] at hoSn
  have h6o := slotIndex_le (otherSlot c.slot)
  have h6s := slotIndex_le c.slot
  have h12 : 12 ≤ d0.size := by omega
  have hkO : ∀ b : Bytes, b.size ≤ 6 →
      slotAt d0.size (otherSlot c.slot) + b.size ≤ ps.toNat + 12 := by
    intro b hb; simp only [slotAt]; omega
  have hkS : ∀ b : Bytes, b.size ≤ 6 → slotAt d0.size c.slot + b.size ≤ ps.toNat + 12 := by
    intro b hb; simp only [slotAt]; omega
  have hw3 : written ⟨3⟩ = .Clean := by simp [written, syncBit_three]
  have hv := hpre _ (Cuts.visible f)
  have hT1 : ∀ c', Torn f offO.toNat (slotBytes 0 newCrc) c' →
      ShrunkCut f ps.toNat page.toNat (ShrinkStep d0 c newLen newCrc) c' := by
    intro c' ht
    rw [hoOn] at ht
    obtain ⟨c1, hc1, hsw⟩ := torn_pageSwap (fun c1 h1 => (hpre c1 h1).1) (hkO _ (by simp)) ht
    rw [(hpre c1 hc1).2] at hsw
    exact ⟨c1, hc1, hsw.mono fun m hm => Or.inl hm⟩
  have hfitO1 : offO.toNat + dataOffset + (slotBytes 0 newCrc).size ≤ fileMax := by
    rw [hoOn]; have := hkO (slotBytes 0 newCrc) (by simp); simp at this ⊢; omega
  have hfitO2 :
      offO.toNat + dataOffset + ((slotBytes newLen newCrc).extract 0 2).size ≤ fileMax := by
    rw [hoOn]; have := hkO (slotBytes 0 newCrc) (by simp); simp at this ⊢; omega
  have hfitS : offS.toNat + dataOffset + (slotBytes 0 0).size ≤ fileMax := by
    rw [hoSn]; have := hkS (slotBytes 0 0) (by simp); simp at this ⊢; omega
  unfold shrunkPage
  rw [M.always_onDrops]
  simp only [hcs, hoO, hoS, List.map_nil]

  -- Write 1: stage the new CRC with length 0 in the other slot.
  have ha1 := always_file_mono (PagedSync.Laws.writeAt_vec_always_bufs hh hrel
    (slotBytes 0 newCrc : alloc.vec.Vec U8 alloc.alloc.Global) (by simp) offO hfitO1 ⟨3⟩) hT1
  have hw1 := PagedSync.Laws.wp_writeAt (hs := []) (ks := []) (lent := []) hh hrel
    (slotBytes 0 newCrc : alloc.vec.Vec U8 alloc.alloc.Global)
    (PagedSync.Laws.vec_into_spec _ (Buf.bufs_nil _) (by simp) (fun _ h => nomatch h))
    (PagedSync.Laws.vec_drop_spec _ (Buf.bufs_nil _)) (fun _ h => h) (by simp) offO hfitO1 ⟨3⟩
    { ok := fun x w1 => ∀ u, x.1 = .Ok u → x.2 = .Clean ∧ ∃ f1, Held s.blob.val.id f1 nm w1 ∧
          SyncRel s.blob.val.id f1 w1 .Clean ∧
          f1.visible = applyWrite f.visible offO.toNat (slotBytes 0 newCrc)
      panic := False
      crash := fun _ => True
      div := False }
    (fun _ _ => trivial) (fun _ _ _ _ _ _ _ _ _ _ h => nomatch h)
    (fun w1 f1 _ _ _ hh1 hrel1 hv1 _ _ _ => ⟨hw3, f1, hh1, hw3 ▸ hrel1, hv1⟩)
  refine always_bind_safe ha1 hw1 fun x1 w1 hs1 hx1 => ?_
  obtain ⟨r1, st1⟩ := x1
  cases r1 with
  | Err e => exact M.always_pure.mpr hs1
  | Ok _ =>
    obtain ⟨hst1, f1, hh1, hrel1, hv1⟩ := hx1 () rfl
    subst hst1
    have hsw1 : PageSwap ps.toNat page.toNat (Staged d0 c newCrc) f.visible f1.visible := by
      rw [hv1, hoOn]
      have h := pageSwap_applyWrite ps.toNat page.toNat f.visible
        (slotAt d0.size (otherSlot c.slot)) (slotBytes 0 newCrc) hv.1 (hkO _ (by simp))
      rw [hv.2] at h
      exact h.mono fun m hm => staged_of_overlaid h12 hm
    have hsz1 : (page.toNat + 1) * (ps.toNat + 12) ≤ f1.visible.size := by
      rw [hsw1.1]; exact hv.1
    have hT2 : ∀ c', Torn f1 offO.toNat ((slotBytes newLen newCrc).extract 0 2) c' →
        ShrunkCut f ps.toNat page.toNat (ShrinkStep d0 c newLen newCrc) c' := by
      intro c' ht
      rw [hoOn] at ht
      have h := torn_clean_pageSwap hrel1 hsz1 (hkO _ (by simp)) ht
      exact ⟨f.visible, Cuts.visible f,
        hsw1.trans (h.mono fun m hm => Or.inr (Or.inl ⟨_, hsw1.2.2, hm⟩))⟩

    -- Write 2: publish the new length into the other slot.
    have ha2 := always_file_mono (PagedSync.Laws.writeAt_vec_always_bufs hh1 hrel1
      ((slotBytes newLen newCrc).extract 0 2 : alloc.vec.Vec U8 alloc.alloc.Global) (by simp)
      offO hfitO2 ⟨3⟩) hT2
    have hw2 := PagedSync.Laws.wp_writeAt (hs := []) (ks := []) (lent := []) hh1 hrel1
      ((slotBytes newLen newCrc).extract 0 2 : alloc.vec.Vec U8 alloc.alloc.Global)
      (PagedSync.Laws.vec_into_spec _ (Buf.bufs_nil _) (by simp) (fun _ h => nomatch h))
      (PagedSync.Laws.vec_drop_spec _ (Buf.bufs_nil _)) (fun _ h => h) (by simp) offO hfitO2 ⟨3⟩
      { ok := fun x w2 => ∀ u, x.1 = .Ok u → x.2 = .Clean ∧ ∃ f2, Held s.blob.val.id f2 nm w2 ∧
            SyncRel s.blob.val.id f2 w2 .Clean ∧
            f2.visible = applyWrite f1.visible offO.toNat ((slotBytes newLen newCrc).extract 0 2)
        panic := False
        crash := fun _ => True
        div := False }
      (fun _ _ => trivial) (fun _ _ _ _ _ _ _ _ _ _ h => nomatch h)
      (fun w2 f2 _ _ _ hh2 hrel2 hv2 _ _ _ => ⟨hw3, f2, hh2, hw3 ▸ hrel2, hv2⟩)
    refine always_bind_safe ha2 hw2 fun x2 w2 hs2 hx2 => ?_
    obtain ⟨r2, st2⟩ := x2
    cases r2 with
    | Err e => exact M.always_pure.mpr hs2
    | Ok _ =>
      obtain ⟨hst2, f2, hh2, hrel2, hv2⟩ := hx2 () rfl
      subst hst2
      have hsw2 : PageSwap ps.toNat page.toNat (Published d0 c newLen newCrc) f1.visible
          f2.visible := by
        rw [hv2, hoOn]
        exact (pageSwap_applyWrite ps.toNat page.toNat f1.visible
          (slotAt d0.size (otherSlot c.slot)) _ hsz1 (hkO _ (by simp))).mono
          fun m hm => published_of_overlaid h12 hsw1.2.2 hm
      have hsz2 : (page.toNat + 1) * (ps.toNat + 12) ≤ f2.visible.size := by
        rw [hsw2.1]; exact hsz1
      have hT3 : ∀ c', Torn f2 offS.toNat (slotBytes 0 0) c' →
          ShrunkCut f ps.toNat page.toNat (ShrinkStep d0 c newLen newCrc) c' := by
        intro c' ht
        rw [hoSn] at ht
        have h := torn_clean_pageSwap hrel2 hsz2 (hkS _ (by simp)) ht
        exact ⟨f.visible, Cuts.visible f,
          (hsw1.trans hsw2).trans (h.mono fun m hm => Or.inr (Or.inr ⟨_, hsw2.2.2, hm⟩))⟩

      -- Write 3: retire the old slot with zeros.
      have ha3 := always_file_mono (PagedSync.Laws.writeAt_vec_always_bufs hh2 hrel2
        (slotBytes 0 0 : alloc.vec.Vec U8 alloc.alloc.Global) (by simp) offS hfitS ⟨3⟩) hT3
      refine M.always_bind.mpr ⟨ha3, fun x3 w3 hres3 => ?_⟩
      have hs3 := ha3.result_ok hres3
      obtain ⟨r3, st3⟩ := x3
      cases r3 <;> exact M.always_pure.mpr hs3

/--
In every world `shrinkToPartial` passes through, every crash state holds a crash content of
before with page `q` swapped for a page that keeps the first `r` bytes of `d0` and validates
far enough if `d0` did (`KeepsPrefix`), for every `lent`. Premises: as `wp_shrinkToPartial`.
-/
theorem shrinkToPartial_always
    {s : Writer Blob Recovering} {d0 : Bytes}
    {lent : List (Writer Blob Recovering → M Unit)} (q r ps tail : U64)
    (hh : Held s.blob.val.id f nm w) (hrel : SyncRel s.blob.val.id f w s.sync_state)
    (hns : ∀ c, s.sync_state ≠ .Pending c)
    (hfit : q.toNat * (ps.toNat + 12) + (ps.toNat + 12) + dataOffset ≤ fileMax)
    (hpre : ∀ c1, Cuts f c1 →
      (q.toNat + 1) * (ps.toNat + 12) ≤ c1.size ∧ pageAt ps.toNat c1 q.toNat = d0)
    (hr0 : 0 < r.toNat) (hrps : r.toNat < ps.toNat)
    (htip : PagedTip.Laws.Inv w [] s.buffer) (htps : un s.buffer.page_size = ps.toNat) :
    (shrinkToPartial s q r ps tail lent).Always
      (SafeAt (FileIn s.blob.val.id nm
        (ShrunkCut f ps.toNat q.toNat (KeepsPrefix d0 r.toNat)))) w := by
  have hi := syncRel_idle hrel hns
  have hv := hpre _ (Cuts.visible f)
  have hd0 : d0.size = ps.toNat + 12 := by rw [← hv.2]; exact pageAt_size _ _ _ hv.1
  have hholds : ∀ c1, Cuts f c1 → ShrunkCut f ps.toNat q.toNat (KeepsPrefix d0 r.toNat) c1 :=
    fun c1 h1 => ⟨c1, h1, rfl, fun _ _ => rfl, by
      rw [(hpre c1 h1).2]; exact KeepsPrefix.refl _ _⟩
  have hs0 : SafeAt (FileIn s.blob.val.id nm
      (ShrunkCut f ps.toNat q.toNat (KeepsPrefix d0 r.toNat))) w :=
    safeAt_of_rel hh hrel hholds
  unfold shrinkToPartial
  rw [M.always_onDrops]
  simp only [get_page_with_checksum_from_blob, pure_bind, M.always_withDrops_bind]

  -- Page read: read-only, keeps SafeAt and returns PageOutcome.
  have haRead : (get_page_with_checksum_from_blob.closure_0 s.blob q ps ⟨1⟩).Always
      (SafeAt (FileIn s.blob.val.id nm
        (ShrunkCut f ps.toNat q.toNat (KeepsPrefix d0 r.toNat)))) w :=
    get_page_always hi hh.fresh (by rw [hh.plain.handle]; exact fun h => nomatch h) q ps ⟨1⟩
      (safeAt_stable_readOwn _ _) (fun fp => Buf.safeAt_staysStable fp _) hs0
  have hwRead := wp_readPage hh hi q ps ⟨1⟩ htip.bufs
    { ok := fun res w1 => Held s.blob.val.id f nm w1 ∧ w1.pending = [] ∧
          Commonware.Proofs.Glue.Laws.PageOutcome w1 f.visible q ps res ∧
          Buf.Bufs w1 (Commonware.Proofs.Glue.Laws.pageHandles res ++
            [.bufs s.buffer.«prefix», .mut s.buffer.tail]) ∧
          Buf.Keeps (Buf.foot w [.bufs s.buffer.«prefix», .mut s.buffer.tail]) w w1
      panic := False
      crash := fun _ => True
      div := False }
    (fun _ _ => trivial) (fun res w1 hh1 hi1 hout hb1 hk1 _ _ => ⟨hh1, hi1, hout, hb1, hk1⟩)
  simp only [get_page_with_checksum_from_blob, pure_bind] at hwRead
  refine always_bind_safe haRead hwRead fun res w1 hs1 hres1 => ?_
  obtain ⟨hh1, hi1, hout, hb1, hk1⟩ := hres1
  have hrel1 := syncRel_transfer hrel hi1 hns
  cases res with
  | Err e => exact M.always_pure.mpr hs1
  | Ok p =>
    obtain ⟨buf, old⟩ := p
    have hpg : f.visible.extract (q.toNat * (ps.toNat + 12))
        (q.toNat * (ps.toNat + 12) + (ps.toNat + 12)) = d0 := by
      rw [← page_end]; exact hv.2
    obtain ⟨hres, hbuf⟩ := pageOutcome_ok hpg hout
    -- The read keeps the tip's cells: the tip keeps its invariant beside the page buffer.
    have hbb : Buf.Bufs w1 (.buf buf :: .bufs s.buffer.«prefix» :: .mut s.buffer.tail :: []) :=
      hb1
    obtain ⟨htip1, -, -⟩ := htip.frame hk1
    have htipB := htip1.with (PagedTip.Laws.bufs_unrot hbb)
    obtain ⟨⟨h12, _, hlen0, _⟩, hsl⟩ := pageResult_sound d0 old hres
    rw [hsl] at hlen0
    have hlen : old.len.toNat ≤ d0.size - 12 := hlen0
    have h16 := old.len.toNat_lt
    obtain ⟨a, ha, has⟩ := Buf.buf_view hbb
    rw [hbuf, Option.some.injEq] at ha
    have hbs : Buf.blen buf = old.len.toNat := by
      rw [← has, ← ha, Array.size_extract]; omega
    have hcond : U64.lt (Usize.toU64 ⟨(Buf.blen buf).toUInt64⟩) r =
        decide (old.len.toNat < r.toNat) := by
      rw [u64_lt, PagedTip.toU64_toNat]
      show decide (un (PagedTip.uz (Buf.blen buf)) < r.toNat) = _
      rw [hbs, PagedTip.un_uz _ (by omega)]
    dsimp only
    rw [Buf.buf_len'_eq, pure_bind]
    simp only [hcond]
    by_cases hshort : old.len.toNat < r.toNat
    · simp only [hshort, decide_true, ite_true]
      -- A page shorter than r: its buffer is dropped, valid where it drops.
      have hd := Buf.always_of_stays (Buf.drop_buf_always buf hbb) (Buf.safeAt_staysStable _ _) hs1
      exact M.always_bind.mpr ⟨hd, fun _ w' hr' => M.always_pure.mpr (hd.result_ok hr')⟩
    · have hle : r.toNat ≤ old.len.toNat := Nat.le_of_not_lt hshort
      have hn16 : (U64.toU16 r).toNat = r.toNat := toU16_toNat r (by omega)
      have hconv : ∀ c', ShrunkCut f ps.toNat q.toNat
          (ShrinkStep d0 old (U64.toU16 r) (Std.crc32 (d0.extract 0 r.toNat))) c' →
          ShrunkCut f ps.toNat q.toNat (KeepsPrefix d0 r.toNat) c' := by
        intro c' hc'
        have hh' := ShrunkCut.holds hres (by omega) (by omega) (by rw [hn16]) hc'
        obtain ⟨c1, h1, hsw⟩ := hh'
        exact ⟨c1, h1, hsw.mono fun m hm => hn16 ▸ hm.keeps⟩
      simp only [hshort, decide_false, Bool.false_eq_true, ite_false]
      -- The page bytes, read in place: no storage request.
      refine always_bind_safe
        ((Buf.noIssue_of_within (PagedFootOps.within_as_ref buf)).always hs1)
        (Buf.buf_as_ref hbb) fun page w1' hs1' hpage => ?_
      obtain ⟨rfl, hpage⟩ := hpage
      rw [hbuf, Option.some.injEq] at hpage
      subst hpage
      rw [index_prefix d0 old.len.toNat r hle (by omega), pure_bind]
      -- The tip seeded with the first `r` bytes: buffer calls only.
      refine always_bind_safe
        (PagedTip.Laws.replace_always htipB _ _ (by rw [Array.size_extract]; have := hd0; omega)
          (Buf.safeAt_cellBlind _) hs1)
        (PagedTip.Laws.replace_spec htipB tail (d0.extract 0 r.toNat)
          (by rw [Array.size_extract]; have := hd0; omega)) fun x w2 hs2 hx => ?_
      obtain ⟨hinv2, -, -, -, -, -, -, -, hr2, -⟩ := hx
      have hbuf2 : Buf.Bufs w2 [.buf buf] := PagedTip.Laws.bufs_sub hinv2.bufs (by simp)
      have haS := always_file_mono
        (shrunkPage_always (s := s.withPageBuf q x.2)
          (lent := (fun _ => core.mem.drop_glue buf) :: lent) q ps (U64.toU16 r)
          (Std.crc32 (d0.extract 0 r.toNat)) (held_rest hh1 hr2) (syncRel_rest hrel1 hr2) hfit
          hd0 hpre) hconv
      -- The publication keeps the page buffer valid: it drops where it is valid.
      have hwS := wp_shrunkPage (s := s.withPageBuf q x.2) (c := old) (hs := [.buf buf])
        (ks := []) (lent := (fun _ => core.mem.drop_glue buf) :: lent) q ps (U64.toU16 r)
        (Std.crc32 (d0.extract 0 r.toNat)) (held_rest hh1 hr2) (syncRel_rest hrel1 hr2) hbuf2
        (fun _ h => nomatch h) hfit hd0 hpre
        { ok := fun _ w3 => Buf.Bufs w3 [.buf buf], crash := fun _ => True }
        (fun _ _ => trivial) (fun _ _ _ hb3 _ _ _ _ _ => hb3) (fun _ _ hb3 _ _ _ _ _ => hb3)
      refine always_bind_safe haS hwS fun y w3 hs3 hb3 => ?_
      have hd := Buf.always_of_stays (Buf.drop_buf_always buf hb3) (Buf.safeAt_staysStable _ _) hs3
      obtain ⟨ry, sy⟩ := y
      cases ry <;>
        exact M.always_bind.mpr ⟨hd, fun _ w' hr' => M.always_pure.mpr (hd.result_ok hr')⟩

end shrinkSteps

/-! ## `shrinkFinish`, `shrinkSynced`, `shrink` and `truncate` -/

section truncate

variable [core.marker.Destruct Blob] {w : World} {nm : BlobName} {v : Bytes}

/-- In every world `shrinkFinish` passes through, every crash state is `Trunc`. -/
theorem shrinkFinish_always
    (hdropA : BlobDropAlways) (hdrop : BlobDropSafe) {s : Writer Blob Recovering} {f2 : File}
    (q r psU tail : U64) (_hps : psU.toNat = psOf s) (_htail : tail.toNat = q.toNat * psU.toNat)
    (hT : TailFacts psU.toNat v q.toNat r.toNat)
    (hk : Keeps psU.toNat v (q.toNat + if r.toNat = 0 then 0 else 1) f2)
    (hh2 : Held s.blob.val.id f2 nm w) (hrel2 : SyncRel s.blob.val.id f2 w s.sync_state)
    (hns : ∀ c, s.sync_state ≠ .Pending c) (htip : PagedTip.Laws.Inv w [] s.buffer)
    (htps : un s.buffer.page_size = psU.toNat) (ha : s.blob.Alive w)
    (hcnt : s.blob.strong.id ∉ Buf.foot w (handles s)) :
    (shrinkFinish s q r psU tail).Always
      (SafeAt (FileIn s.blob.val.id nm (Trunc psU.toNat v q.toNat r.toNat))) w := by
  unfold shrinkFinish
  rw [u64_gt]
  by_cases hr : r.toNat = 0
  · have hg : decide ((0 : U64).toNat < r.toNat) = false := by rw [hr]; rfl
    simp only [hg, Bool.false_eq_true, ite_false]
    simp only [hr, ite_true, Nat.add_zero] at hk
    refine (M.always_safeAt_bind_noIssue fun _ => M.noIssue_pure _).mpr
      (PagedTip.Laws.replace_always htip _ _ (by simp) (Buf.safeAt_cellBlind _)
        (safeAt_of_rel hh2 hrel2 fun c1 hc1 => ?_))
    have h1 := hk.cuts c1 hc1
    exact ⟨h1.2, fun hne => absurd hr hne⟩
  · have hg : decide ((0 : U64).toNat < r.toNat) = true :=
      decide_eq_true (Nat.pos_of_ne_zero hr)
    simp only [hg, ite_true, M.always_withDrop_bind]
    simp only [hr, ite_false] at hk
    have hfit := hT.fit
    have hconv : ∀ c', ShrunkCut f2 psU.toNat q.toNat
        (KeepsPrefix (pageAt psU.toNat v q.toNat) r.toNat) c' →
        Trunc psU.toNat v q.toNat r.toNat c' := by
      rintro c' ⟨c1, hc1, hsz, hbel, hhold⟩
      have hk1 := hk.cuts c1 hc1
      exact ⟨fun i hi => (hbel i hi).trans (hk1.2 i (by omega)),
        fun _ => ⟨by rw [hsz]; exact hk1.1, hhold⟩⟩
    have haP := always_file_mono
      (shrinkToPartial_always (d0 := pageAt psU.toNat v q.toNat)
        (lent := [fun s' => core.mem.drop_glue s']) q r psU tail hh2 hrel2 hns
        (by rw [page_end] at hfit; exact hfit)
        (fun c1 h1 => ⟨(hk.cuts c1 h1).1, (hk.cuts c1 h1).2 _ (by omega)⟩)
        (by omega) hT.r_lt htip htps) hconv
    -- On an error the writer is dropped with its tip valid (wp_shrinkToPartial).
    refine always_bind_safe haP (wp_shrinkToPartial (d0 := pageAt psU.toNat v q.toNat)
        (lent := [fun s' => core.mem.drop_glue s']) q r psU tail hh2 hrel2 hns
        (by rw [page_end] at hfit; exact hfit)
        (fun c1 h1 => ⟨(hk.cuts c1 h1).1, (hk.cuts c1 h1).2 _ (by omega)⟩)
        (by omega) hT.r_lt htip htps ha hcnt (Q := {
          ok := fun x w1 => ∀ e, x.1 = .Err e → w1.pending = [] ∧ w1.Fresh ∧
            x.2.blob = s.blob ∧ s.blob.Alive w1 ∧ Buf.Bufs w1 (handles x.2) ∧
            s.blob.strong.id ∉ Buf.foot w1 (handles x.2)
          panic := True, crash := fun _ => True, div := True })
        (fun _ _ => trivial)
        (fun _ _ _ hi hf hb _ ha' _ _ hB' hO _ _ _ => ⟨hi, hf, hb, ha', hB', hO⟩)
        (fun _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ he => nomatch he)) fun x w1 hs1 hx => ?_
    obtain ⟨rx, sx⟩ := x
    cases rx with
    | Ok _ => exact M.always_pure.mpr hs1
    | Err e =>
      obtain ⟨hi1, hf1, hb1, ha1, hB1, hO1⟩ := hx e rfl
      exact (M.always_safeAt_bind_noIssue fun _ => M.noIssue_pure _).mpr
        (drop_writer_always_bufs hdropA hdrop sx (hs := []) hi1 hf1 (by rw [hb1]; exact ha1)
          (by rw [List.append_nil]; exact hB1) (by rw [List.append_nil, hb1]; exact hO1) hs1)

/-- In every world `shrinkSynced` passes through, every crash state is `Trunc`. -/
theorem shrinkSynced_always
    (hdropA : BlobDropAlways) (hdrop : BlobDropSafe) {s : Writer Blob Recovering} {g : Ghost}
    (target psU ppsU : U64) (hinv : Inv s w g) (hcl : cleanB s.sync_state = true)
    (hfl : Flushed s) (hfits : Fits s) (hlt : target.toNat < PagedInv.sizeOf s)
    (hps : psU.toNat = psOf s) (hpps : ppsU.toNat = psOf s + 12) :
    (shrinkSynced s target psU ppsU).Always
      (SafeAt (FileIn s.blob.val.id g.nm
        (Trunc (psOf s) g.f.visible (target.toNat / psOf s) (target.toNat % psOf s)))) w := by
  obtain ⟨hT, hq⟩ := tailFacts_of_inv hinv hfl hfits hlt
  have hst := cleanB_eq hcl
  have hrelC : SyncRel s.blob.val.id g.f w .Clean := hst ▸ hinv.rel
  have hi : w.pending = [] := by cases hrelC; assumption
  have hcuts : ∀ c1, Cuts g.f c1 → c1 = g.f.visible := fun c1 h1 => hrelC.cuts_clean h1
  obtain ⟨pages, newSize, tail, cur, hpe, hne, hte, hce, hnn, htn, hcn⟩ :=
    shrink_sizes hinv hfits target psU ppsU hps hpps hq
  have hqn : (target / psU).toNat = target.toNat / psOf s := by rw [UInt64.toNat_div, hps]
  have hrn : (target % psU).toNat = target.toNat % psOf s := by rw [UInt64.toNat_mod, hps]
  have hz : (psU == 0) = false := by
    have : psU ≠ 0 := fun h => by
      rw [h] at hps; exact absurd hps.symm (Nat.ne_of_gt hinv.shape.ps_pos)
    simp [this]
  have hT' : TailFacts psU.toNat g.f.visible (target / psU).toNat (target % psU).toNat := by
    rw [hps, hqn, hrn]; exact hT
  have hnle : (target.toNat / psOf s + if target.toNat % psOf s = 0 then 0 else 1) *
      (psOf s + 12) ≤ g.f.visible.size := by
    by_cases h0 : target.toNat % psOf s = 0
    · simp only [h0, ite_true, Nat.add_zero]; exact hT.size
    · simp only [h0, ite_false]; exact hT.page h0
  have hres : ∀ c, Resized g.f newSize.toNat c →
      Trunc psU.toNat g.f.visible (target / psU).toNat (target % psU).toNat c := by
    intro c hc
    rw [hps, hqn, hrn]
    rw [hnn] at hc
    exact trunc_of_keeps (resized_keeps hcuts rfl hnle hc)
  have htail : tail.toNat = (target / psU).toNat * psU.toNat := by rw [htn, hqn, hps]
  have htps : un s.buffer.page_size = psU.toNat := by rw [hinv.shape.tip_ps, hps]
  rw [← hqn, ← hrn, ← hps]
  unfold shrinkSynced
  simp only [hz, Bool.false_eq_true, ite_false, hpe, hne, hte, hce]
  unfold shrinkResize
  by_cases hneq : newSize = cur
  · have hb : (newSize != cur) = false := by simp [hneq]
    simp only [hb, Bool.false_eq_true, ite_false]
    refine shrinkFinish_always hdropA hdrop (target / psU) (target % psU) psU tail hps htail hT'
      ⟨?_, fun c hc => ?_⟩ hinv.held hinv.rel (by rw [hst]; intro c h; cases h)
      hinv.shape.tip htps hinv.alive hinv.out
    · rw [hqn, hrn, hps, ← hnn, hneq, hcn]
    · rw [hcuts c hc, hqn, hrn, hps]
      exact ⟨hnle, fun _ _ => rfl⟩
  · have hb : (newSize != cur) = true := by simp [hneq]
    have h2 : (target.toNat / psOf s + if target.toNat % psOf s = 0 then 0 else 1) *
        (psOf s + 12) ≤ (target.toNat / psOf s + 1) * (psOf s + 12) :=
      Nat.mul_le_mul_right _ (by split <;> omega)
    have hfit := hT.fit
    simp only [hb, ite_true, M.always_withDrop_bind]
    have hs0 : SafeAt (FileIn s.blob.val.id g.nm
        (Trunc psU.toNat g.f.visible (target / psU).toNat (target % psU).toNat)) w := by
      refine safeAt_of_rel hinv.held hinv.rel fun c hc => ?_
      rw [hcuts c hc, hps, hqn, hrn]
      exact trunc_of_keeps ⟨hnle, fun _ _ => rfl⟩
    -- Resize debt: cutAt of resize keeps a Resized cut, which is Trunc.
    have haR : (resizeSt s.sync_state s.blob newSize
        [fun st => core.mem.drop_glue { s with sync_state := st }]).Always
        (SafeAt (FileIn s.blob.val.id g.nm
          (Trunc psU.toNat g.f.visible (target / psU).toNat (target % psU).toNat))) w := by
      -- The resize does not panic, so the drop of the writer on its unwind edge never runs.
      refine (resizeSt_unwLe _ _ _ _).always
        (resizeSt_noPanic hinv.held hinv.rel newSize (by rw [hnn]; omega)) ?_
      unfold resizeSt
      rw [hst, M.always_onDrops]
      simp only [waitPending, M.onDrops_bind, M.always_onDrops, pure_bind, ArcBlob.resize_eq,
        blob_resize, M.unwinding_pure, List.map_nil]
      have hfut : (resizeFut s.blob.val newSize).Always (SafeAt (FileIn s.blob.val.id g.nm
          (Trunc psU.toNat g.f.visible (target / psU).toNat (target % psU).toNat))) w :=
        (always_resizeFut_idle hi).mpr ⟨hs0, safeAt_cutAt hs0
          (issuable_resize (by rw [hinv.held.plain.handle]; rfl) _)
          (CrashSafe.file_mono hres (crashSafe_cut_resize hi hinv.held.plain _))⟩
      refine M.always_bind_unwinding_of_cleanups (fun _ hc => by simp at hc)
        (M.always_withDrops.mpr hfut) fun r w1 _ hs1 => ?_
      cases r <;> exact M.always_pure.mpr hs1
    -- The resize holds no buffer, so it keeps the cells and with them the tip.
    have hwR : wp (resizeSt s.sync_state s.blob newSize
        [fun st => core.mem.drop_glue { s with sync_state := st }])
        { ok := fun x w2 => (∀ u, x.1 = .Ok u → x.2 = .Dirty ∧ w2.cells = w.cells ∧
              ∃ f2, Held s.blob.val.id f2 g.nm w2 ∧ SyncRel s.blob.val.id f2 w2 .Dirty ∧
              f2.visible = applyResize g.f.visible newSize.toNat ∧
              ∀ c, Cuts f2 c → Resized g.f newSize.toNat c) ∧
            (∀ e, x.1 = .Err e → w2.pending = [] ∧ w2.Fresh ∧ w2.cells = w.cells)
          panic := False
          crash := fun _ => True
          div := False } w := by
      refine M.UnwLe.wp_of (resizeSt_unwLe _ _ _ _)
        (resizeSt_noPanic hinv.held hinv.rel newSize (by rw [hnn]; omega)) ?_
      exact PagedFoot.wp_cells
        (PagedFoot.within_resizeSt_io (PagedFoot.tkOk_of_rel hinv.rel) newSize)
        (wp_resizeSt hinv.held hinv.rel newSize (by rw [hnn]; omega) _
          (fun _ _ _ => trivial)
          (fun _ _ _ hi2 hf2 _ hc => ⟨(fun _ h => nomatch h), fun _ _ => ⟨hi2, hf2, hc⟩⟩)
          (fun w2 f2 hh2 hrel2 hv2 hc2 hcl =>
            ⟨fun _ _ => ⟨rfl, hcl, f2, hh2, hrel2, hv2, hc2⟩, fun _ h => nomatch h⟩))
    refine always_bind_safe haR hwR fun x w2 hs2 hx2 => ?_
    obtain ⟨rx, sx⟩ := x
    cases rx with
    | Err e =>
      -- The resize keeps the cells: the writer is dropped with its tip valid.
      obtain ⟨hi2, hf2, hc2'⟩ := hx2.2 e rfl
      obtain ⟨ha2, ho2⟩ := CountKept.of_cells hc2' hinv.alive hinv.out
      exact (M.always_safeAt_bind_noIssue fun _ => M.noIssue_pure _).mpr
        (drop_writer_always_bufs hdropA hdrop { s with sync_state := sx } (hs := []) hi2 hf2 ha2
          (Buf.frame hinv.shape.tip.bufs (Buf.keeps_of_cells hc2')).1
          (by simpa [handles] using ho2) hs2)
    | Ok _ =>
      obtain ⟨hsx, hcl, f2, hh2, hrel2, hv2, hc2⟩ := hx2.1 () rfl
      subst hsx
      refine shrinkFinish_always hdropA hdrop (s := { s with sync_state := .Dirty })
        (target / psU) (target % psU) psU tail hps htail hT' ⟨?_, fun c hc => ?_⟩ hh2 hrel2
        (by intro c h; cases h) (hinv.shape.of_cells hcl).1.tip htps
        (CountKept.of_cells hcl hinv.alive hinv.out).1
        (CountKept.of_cells hcl hinv.alive hinv.out).2
      · rw [hv2, size_applyResize, hnn, hqn, hrn, hps]
      · have := resized_keeps hcuts rfl hnle (by rw [← hnn]; exact hc2 c hc)
        rw [hqn, hrn, hps]
        exact this

/--
In every world `Recovery::shrink` passes through, for every fuel, every crash state holds the
blob under its name with bytes that satisfy `TruncCut`. Premises: as `shrink_spec`, plus
`hdropA` (`BlobDropAlways`).
-/
theorem shrink_always
    (hdrop : BlobDropSafe) (hdropA : BlobDropAlways)
    {s : Writer Blob Recovering} {g : Ghost} (target : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) (hlt : target.toNat < PagedInv.sizeOf s) :
    (Writer_Recovering.shrink.closure_0 s target).Always
      (SafeAt (FileIn s.blob.val.id g.nm (TruncCut w s g target.toNat))) w := by
  have hps : ((WriterEnv.pageSizeOf s.cache_ref).val.toUInt64).toNat = psOf s :=
    UInt16.toNat_toUInt64 _
  have h16 := (WriterEnv.pageSizeOf s.cache_ref).val.toNat_lt
  have h12 : (12 : U64).toNat = 12 := rfl
  obtain ⟨ppsU, hpe, hpn⟩ := cadd_some (a := (WriterEnv.pageSizeOf s.cache_ref).val.toUInt64)
    (b := 12) (by rw [hps, h12]; unfold psOf; omega)
  rw [hps, h12] at hpn
  rw [shrink_eq]
  unfold shrinkM
  rw [M.always_onDrop]
  simp only [hpe]
  rw [M.always_withDrops_bind]
  have haS0 := sync_always hdropA hdrop hinv hfits hsmall
  unfold okI at haS0
  have haSync : (Writer.sync.closure_0 s).Always
      (SafeAt (FileIn s.blob.val.id g.nm (TruncCut w s g target.toNat))) w :=
    always_file_mono haS0 fun _ hc => Or.inl hc
  refine always_bind_safe haSync (sync_spec hdrop s w g hinv hfits hsmall) fun r w1 hs1 hr1 => ?_
  cases r with
  | Err e => exact M.always_pure.mpr hs1
  | Ok s1 =>
    obtain ⟨⟨g1, hI1, hnm1, hdata1, _, _, hpg1⟩, hcl1, hfl1, hb1, hc1, hsz1⟩ := hr1
    have hps1 : psOf s1 = psOf s := by unfold psOf; rw [hc1]
    have ht1 : SmallTip s1 := by
      unfold SmallTip; rw [← hI1.shape.tip_size]; exact flushed_tip_lt hI1 hfl1
    obtain ⟨hcp1, _⟩ := sync_keeps_cp hc1 hsz1 hsmall ht1
    have hlt1 : target.toNat < PagedInv.sizeOf s1 := by rw [hsz1]; exact hlt
    have hfits1 := fits_of_sync hc1 hsz1 hsmall ht1 hfits
    obtain ⟨_, hq1⟩ := tailFacts_of_inv hI1 hfl1 hfits1 hlt1
    have hpV : ∀ i, i < cpOf s1 →
        pageAt (psOf s1) g1.f.visible i = pageAt (psOf s1) g.f.visible i := by
      intro i hi; rw [hps1]; exact hpg1 i (by rw [← hcp1]; exact hi)
    have hconv : ∀ c, Trunc (psOf s1) g1.f.visible (target.toNat / psOf s1)
        (target.toNat % psOf s1) c → TruncCut w s g target.toNat c := by
      intro c hc
      have hth := truncHeld_of_trunc hI1 hfl1 hlt1 hq1 hpV hc
      rw [hdata1, hps1, hcp1] at hth
      exact Or.inr hth
    have haS := shrinkSynced_always hdropA hdrop target _ ppsU hI1 hcl1 hfl1 hfits1 hlt1
      (by rw [hps, hps1]) (by rw [hpn, hps1])
    rw [hb1, hnm1] at haS
    exact always_file_mono haS hconv

/--
In every world `Recovery::truncate` passes through, for every fuel, every crash state holds the
blob under its name with bytes that satisfy `TruncCut`. Premises: as `truncate_sync_spec`, plus
`hdropA` (`BlobDropAlways`).
-/
theorem truncate_always
    (hdrop : BlobDropSafe) (hdropA : BlobDropAlways)
    {s : Writer Blob Recovering} {g : Ghost} (size : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) :
    (Writer_Recovering.truncate.closure_0 s size).Always
      (SafeAt (FileIn s.blob.val.id g.nm
        (TruncCut w s g (min size.toNat (PagedInv.sizeOf s))))) w := by
  obtain ⟨v, hv, hvn⟩ := size_eq_sizeOf hinv.shape hsmall hfits
  rw [truncate_eq]
  unfold truncateM
  rw [M.always_onDrop, hv, pure_bind, u64_lt, hvn]
  by_cases hlt : size.toNat < PagedInv.sizeOf s
  · have hmin : min size.toNat (PagedInv.sizeOf s) = size.toNat := Nat.min_eq_left (by omega)
    simp only [hlt, decide_true, ite_true, hmin]
    refine always_bind_safe (shrink_always hdrop hdropA size hinv hsmall hfits hlt)
      (shrink_spec hdrop size hinv hsmall hfits hlt) fun r w1 hs1 hr1 => ?_
    cases r with
    | Err e => exact M.always_pure.mpr hs1
    | Ok s2 =>
      obtain ⟨g2, hI2, hnm2, hb2, hc2, hsz2, hd2, hsm2, hft2, hcp2, hpg2, hcr2⟩ := hr1
      have haS := sync_always hdropA hdrop hI2 hft2 hsm2
      unfold okI at haS
      rw [hb2, hnm2] at haS
      exact always_file_mono haS fun c hc => Or.inr (hcr2 c hc)
  · have hmin : min size.toNat (PagedInv.sizeOf s) = PagedInv.sizeOf s :=
      Nat.min_eq_right (by omega)
    simp only [hlt, decide_false, Bool.false_eq_true, ite_false, hmin]
    have haS0 := sync_always hdropA hdrop hinv hfits hsmall
    unfold okI at haS0
    exact always_file_mono haS0 fun _ hc => Or.inl hc

omit [core.marker.Destruct Blob] in
/--
`Recovery::truncate` at the real destructor `Blob.close`: `truncatePost` and, in every world
the run passes through, for every fuel, every crash state holds `TruncCut`.

Premises: `Inv`, `SmallTip` (less than one page buffered), `Fits` (file limit).
Outcomes.
- Ok: `truncatePost` (invariant at `min size length`, `Clean`, `Flushed`).
- Err: every crash state holds `TruncCut`.
- Panic: never.
- Crash: `TruncCut`, and in every visited world `SafeAt (FileIn ... TruncCut)`.
- Divergence: never.
-/
theorem wpv_truncate
    {s : Writer Blob Recovering} {g : Ghost} (size : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) :
    wpv (SafeAt (FileIn s.blob.val.id g.nm (TruncCut w s g (min size.toNat (PagedInv.sizeOf s)))))
      (letI : core.marker.Destruct Blob := ⟨Blob.close⟩;
        Writer_Recovering.truncate.closure_0 s size)
      (truncatePost w s g size) w :=
  wpv_of_wp (@truncate_sync_spec ⟨Blob.close⟩ blobDropSafe_close s w g size hinv hsmall hfits)
    (@truncate_always ⟨Blob.close⟩ w blobDropSafe_close blobDropAlways_close s g size hinv hsmall
      hfits)

omit [core.marker.Destruct Blob] in
/--
`Recovery::truncate(size)` at the real destructor `Blob.close` keeps the synced bytes below
`size` in every visited world, for every fuel.

Premises: `Inv`, `SmallTip` (less than one page buffered), `Fits` (file limit), and `hfullB`,
`hlastB` (the old pages below `min size length` were valid).
Outcomes.
- Ok: `truncatePost` (invariant at `min size length`, `Clean`, `Flushed`).
- Err: every crash state holds the first `min size syncedLen` synced bytes as a recoverable
  prefix (`PrefixHeld`).
- Panic: never.
- Crash: as Err, and in every visited world `SafeAt` for that `PrefixHeld` invariant.
- Divergence: never.
-/
theorem wpv_truncate_keeps_synced_prefix
    {s : Writer Blob Recovering} {g : Ghost} (size : U64)
    (hinv : Inv s w g) (hsmall : SmallTip s) (hfits : Fits s)
    (hfullB : FullBelow (psOf s) g.f.visible (min size.toNat (PagedInv.sizeOf s)))
    (hlastB : LastCovers (psOf s) g.f.visible (cpOf s) (min size.toNat (PagedInv.sizeOf s))) :
    wpv (SafeAt (FileIn s.blob.val.id g.nm fun c => PrefixHeld (psOf s) c
        ((synced (psOf s) g).extract 0 (min size.toNat (syncedLen (psOf s) g)))))
      (letI : core.marker.Destruct Blob := ⟨Blob.close⟩;
        Writer_Recovering.truncate.closure_0 s size)
      { ok := fun r w' =>
          match r with
          | .Ok s' => (truncatePost w s g size).ok (.Ok s') w'
          | .Err _ => CrashSafe (FileIn s.blob.val.id g.nm fun c => PrefixHeld (psOf s) c
              ((synced (psOf s) g).extract 0 (min size.toNat (syncedLen (psOf s) g)))) w'
        panic := False
        crash := fun w' => CrashSafe (FileIn s.blob.val.id g.nm fun c => PrefixHeld (psOf s) c
          ((synced (psOf s) g).extract 0 (min size.toNat (syncedLen (psOf s) g)))) w'
        div := False } w := by
  have hle := (Commonware.Proofs.PagedJournal.Inv.synced_prefix hinv).2
  refine wpv_of_wp
    (@truncate_keeps_synced_prefix ⟨Blob.close⟩ blobDropSafe_close s w g size hinv hsmall hfits
      hfullB hlastB)
    (always_file_mono (@truncate_always ⟨Blob.close⟩ w blobDropSafe_close blobDropAlways_close s g
      size hinv hsmall hfits) fun c hc => ?_)
  have := truncCut_durable_below hinv (Nat.min_le_right _ _) hfullB hlastB hc
  rwa [show min (min size.toNat (PagedInv.sizeOf s)) (syncedLen (psOf s) g) =
    min size.toNat (syncedLen (psOf s) g) by omega] at this

end truncate

end Commonware.Proofs.PagedAlways
