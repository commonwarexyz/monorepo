import Commonware.Proofs.PagedRecoverHealthyScan
import Commonware.Proofs.PagedWriterPathTruncate
import Commonware.Proofs.PagedWriterScanJournal

/-!
# `Recovery::truncate` on a healthy run

The healthy twins of the shrink path of `Recovery::truncate`: on a healthy run (`M.Healthy`:
no storage request fails, the process is not killed) each call returns Ok. A twin states only
that, and the safety lemma says with what (`wph_and_wp`).

```text
 lemma                 program                              on a healthy run
 wph_getPage           get_page_with_checksum_from_blob     Ok: a page in the file that validates
 wph_shrunkPage        sync_shrunk_page                     Ok: three SYNC writes in the file
 wph_shrinkToPartial   shrink_to_partial                    Ok: the page covers the target
 wph_shrinkFinish      the last step of shrink              Ok
 wph_shrinkSynced      shrink after its sync                Ok: a resize in the file
 wph_shrinkM           shrink                               Ok, no failure stored
 wph_truncate          Recovery::truncate                   Ok
```

A shrink returns `InvalidChecksum` when the page that holds the target does not validate or
covers less than the target. So the twins of a shrink to a target inside a page take that the
page validates far enough: below `current_page` the premise `LastCovers` (a forward scan up
to the target establishes it), the page `current_page` itself by the writer's own record.
-/

namespace Commonware.Proofs.PagedRecover

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.Glue.Laws (stays_fresh_trans footFrom_trans)
open Commonware.Proofs.PagedTip (un uz)

/-! ## The page read -/

section getPage

variable {w : World}

/--
`get_page_with_checksum_from_blob`, awaited, on a healthy run (`Glue.Laws.get_page_spec`): Ok.

Premises: nothing in flight, a fresh world, the handle open on the file `f`, the handles `hs`
valid, the physical page `q` inside the visible bytes and inside the file limit, and that page
validates.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_getPage (hi : w.pending = []) (hf : w.Fresh) {b : Blob} {f : File}
    (hh : w.disk.handle? b.id = some f) (q ps : U64) (o : commonware_runtime.ReadOptions)
    {hs : List Buf.Handle} (hb : Buf.Bufs w hs)
    (hin : q.toNat * (ps.toNat + 12) + (ps.toNat + 12) ≤ f.visible.size)
    (hfit : q.toNat * (ps.toNat + 12) + (ps.toNat + 12) + dataOffset ≤ fileMax)
    {x : ActiveChecksum}
    (hval : pageResult (f.visible.extract (q.toNat * (ps.toNat + 12))
      (q.toNat * (ps.toNat + 12) + (ps.toNat + 12))) = some x) :
    wph (do
      let fut ← get_page_with_checksum_from_blob b q ps o
      Future.await fut) { ok := fun r _ => ∃ y, r = .Ok y } w := by
  have hfit' : ps.toNat + 12 < 2 ^ 64 ∧ q.toNat * (ps.toNat + 12) < 2 ^ 64 := by
    unfold fileMax dataOffset at hfit; omega
  unfold get_page_with_checksum_from_blob
  simp only [pure_bind]
  unfold get_page_with_checksum_from_blob.closure_0
  rw [M.onDrops_pure_bind]
  show wph (M.onDrops [] _) _ w
  rw [wph_onDrops]
  refine wph_bind_wp (physical_page_spec q ps w) (fun r w' hpost => ?_) False.elim
    (fun _ h => h.elim) False.elim
  obtain ⟨rfl, hr⟩ := hpost
  simp only [hfit', and_self, ite_true] at hr
  obtain ⟨off, len, rfl, hoff, hlen⟩ := hr
  simp only [core.ops.try_trait.Try.branch, pure_bind, blob_read_at_world]
  refine wph_bind (wph_readAtFut hi hf hh off len hb ?_ ?_ ?_
    fun y w2 hb2 hv2 hs2 hf2 _ hu2 => ?_)
  · rw [hoff, hlen]; exact hin
  · rw [hlen]; unfold bufMax; unfold fileMax dataOffset at hfit; omega
  · rw [hoff, hlen]; unfold u64Max dataOffset; unfold fileMax dataOffset at hfit; omega
  dsimp only [Post.bindH]
  simp only [pure_bind, core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte,
    M.unwinding_cons_pure, M.unwinding_nil]
  have hsize : (f.visible.extract off.toNat (off.toNat + len.val.toNat)).size =
      ps.toNat + 12 := by
    rw [Array.size_extract, hoff, hlen]; omega
  generalize hd : f.visible.extract off.toNat (off.toNat + len.val.toNat) = data at hv2 hsize
  have hn : ∀ v, Buf.view w2 (.muts y) = some v → v.size < 2 ^ 63 := fun _ hv => by
    rw [hv2] at hv; cases hv; unfold fileMax dataOffset at hfit; omega
  refine wph_bind_wp (Buf.coalesce hb2 hn) (fun m w3 hm => ?_) (fun h => h.elim)
    (fun _ h => h.elim) (fun h => h.elim)
  obtain ⟨hb3, hv3, -, -⟩ := hm
  refine wph_bind_wp (Commonware.Proofs.Glue.Laws.wp_validate_physical_page hb3 (hv3.trans hv2)
    (by rw [hsize]; exact hfit'.1)) (fun res w4 hres => ?_) False.elim (fun _ h => h.elim)
    False.elim
  obtain ⟨hpi, -⟩ := hres
  refine wph_pure ?_
  cases res with
  | Ok p => exact ⟨p, rfl⟩
  | Err e =>
    exfalso
    have hdata : data = f.visible.extract (q.toNat * (ps.toNat + 12))
        (q.toNat * (ps.toNat + 12) + (ps.toNat + 12)) := by rw [← hd, hoff, hlen]
    rw [hdata] at hpi
    exact absurd (hpi.2.symm.trans hval) (by simp)

end getPage


/-! ## The three slot writes and the resize -/

section writes

variable {w : World} {f : File} {nm : BlobName}

/--
`sync_shrunk_page` on a healthy run (`wp_shrunkPage`): Ok, a state that is not `Pending`, and
the handles `hs` still valid.

Premises: `Held` and `SyncRel` of the blob, no sync in flight, the handles `hs` valid, and the
page inside the file limit: no offset overflows and every write lies in the file.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_shrunkPage {s : Writer Blob Recovering} {c : ActiveChecksum} {hs : List Buf.Handle}
    (page ps : U64) (newLen : U16) (newCrc : U32)
    (hh : Held s.blob.val.id f nm w) (hrel : SyncRel s.blob.val.id f w s.sync_state)
    (hns : ∀ c, s.sync_state ≠ .Pending c) (hb : Buf.Bufs w hs)
    (hfit : page.toNat * (ps.toNat + 12) + (ps.toNat + 12) + dataOffset ≤ fileMax)
    {lent : List (Writer Blob Recovering → M Unit)} :
    wph (PagedShrink.shrunkPage s page ps newLen newCrc c lent)
      { ok := fun y w' => (∃ a, y.1 = .Ok a) ∧ (∀ c, y.2.sync_state ≠ .Pending c) ∧
          Buf.Bufs w' hs } w := by
  obtain ⟨cs, hcs, hcsn⟩ := PagedShrink.crcStart_fits page ps hfit
  obtain ⟨offO, hoO, hoOn⟩ := PagedShrink.slotOff_fits page ps cs (otherSlot c.slot) hfit hcsn
  obtain ⟨offS, hoS, hoSn⟩ := PagedShrink.slotOff_fits page ps cs c.slot hfit hcsn
  have h6o := slotIndex_le (otherSlot c.slot)
  have h6s := slotIndex_le c.slot
  have hO : offO.toNat + dataOffset + 6 ≤ fileMax := by
    rw [hoOn]; simp only [slotAt]; omega
  have hS : offS.toNat + dataOffset + 6 ≤ fileMax := by
    rw [hoSn]; simp only [slotAt]; omega
  have hnone : ∀ {v : World}, ∀ k ∈ ([] : List Nat),
      k < v.cells.length ∧ k ∉ Buf.foot v [] := fun _ h => nomatch h
  unfold PagedShrink.shrunkPage
  simp only [hcs, hoO, hoS]
  rw [wph_onDrops]
  refine wph_bind (Laws.wph_writeAt (ks := []) hh hrel (noFailSt_of_ne hns w) _
    (Laws.vec_into_spec _ hb (by simp) hnone) (by simp) offO (by simp; omega) ⟨3⟩ _
    fun w1 f1 hb1 _ _ hh1 hrel1 _ _ => ?_)
  dsimp only [Post.bindH]
  refine wph_bind (Laws.wph_writeAt (ks := []) hh1 hrel1 (noFailSt_written _ w1) _
    (Laws.vec_into_spec _ hb1 (by simp) hnone) (by simp) offO (by simp; omega) ⟨3⟩ _
    fun w2 f2 hb2 _ _ hh2 hrel2 _ _ => ?_)
  dsimp only [Post.bindH]
  refine wph_bind (Laws.wph_writeAt (ks := []) hh2 hrel2 (noFailSt_written _ w2) _
    (Laws.vec_into_spec _ hb2 (by simp) hnone) (by simp) offS (by simp; omega) ⟨3⟩ _
    fun w3 f3 hb3 _ _ _ _ _ _ => ?_)
  dsimp only [Post.bindH]
  refine wph_pure ⟨⟨_, rfl⟩, fun c' h => ?_, hb3⟩
  have hw : written ⟨3⟩ = .Clean := by simp [written, syncBit_three]
  simp only [hw] at h
  cases h

/--
`SyncState::resize` on a healthy run (`wp_resizeSt`): Ok.

Premises: `Held` and `SyncRel` of the blob, no stored failure, a length inside the file limit.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_resizeSt {b : Blob} {s : SyncState} (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w s) (hnf : NoFailSt s w) (len : U64)
    (hr : len.toNat + dataOffset ≤ fileMax) :
    wph (resizeSt s b len) { ok := fun x _ => x.1 = .Ok () } w := by
  unfold resizeSt
  simp only [List.map_nil, M.unwinding_nil]
  rw [wph_onDrops]
  refine wph_bind (wph_waitPending_cps hh hrel hnf _ fun w₁ f₁ hh₁ hrel₁ _ _ => ?_)
  have hi₁ := hrel₁.idle_waited
  dsimp only [Post.bindH]
  rw [wph_call_await_drops]
  refine wph_bind (PagedRecover.wph_blob_resize hi₁ hh₁ len hr _ fun w₂ _ _ _ => ?_)
  exact wph_pure rfl

end writes

/-! ## The shrink -/

section shrink

variable {w : World} {f : File} {nm : BlobName}

/-- The cleanups an await owes are marks: they change no healthy run. -/
theorem wph_withDrops_bind {β γ : Type} (cs : List (M Unit)) (m : M β) (k : β → M γ)
    (Q : Post γ) : wph (M.withDrops cs m >>= k) Q w ↔ wph (m >>= k) Q w :=
  wph_congr_erase (by simp only [M.erase_bind, M.erase_withDrops]) Q w

set_option maxHeartbeats 1000000 in
/--
`shrink_to_partial` on a healthy run (`wp_shrinkToPartial`): Ok, a state that is not `Pending`.

Premises: those of `wp_shrinkToPartial` for its Ok path: `Held`, `SyncRel`, no sync in flight,
the page inside the file limit, `d0` page `q` in every crash content, `r` below the page size,
the tip buffer and its page size. And `d0` validates to a checksum that covers `r` bytes.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_shrinkToPartial {s : Writer Blob Recovering} {d0 : Bytes} (q r ps tail : U64)
    (hh : Held s.blob.val.id f nm w) (hrel : SyncRel s.blob.val.id f w s.sync_state)
    (hns : ∀ c, s.sync_state ≠ .Pending c)
    (hfit : q.toNat * (ps.toNat + 12) + (ps.toNat + 12) + dataOffset ≤ fileMax)
    (hpre : ∀ c1, Cuts f c1 →
      (q.toNat + 1) * (ps.toNat + 12) ≤ c1.size ∧ pageAt ps.toNat c1 q.toNat = d0)
    (hrps : r.toNat < ps.toNat)
    (htip : PagedTip.Laws.Inv w [] s.buffer) (htps : un s.buffer.page_size = ps.toNat)
    {x : ActiveChecksum} (hx : pageResult d0 = some x) (hxr : r.toNat ≤ x.len.toNat)
    {lent : List (Writer Blob Recovering → M Unit)} :
    wph (PagedShrink.shrinkToPartial s q r ps tail lent)
      { ok := fun y _ => y.1 = .Ok () ∧ ∀ c, y.2.sync_state ≠ .Pending c } w := by
  have hi := PagedShrink.syncRel_idle hrel hns
  have hv := hpre _ (Cuts.visible f)
  have hd0 : d0.size = ps.toNat + 12 := by rw [← hv.2]; exact pageAt_size _ _ _ hv.1
  have hpg : f.visible.extract (q.toNat * (ps.toNat + 12))
      (q.toNat * (ps.toNat + 12) + (ps.toNat + 12)) = d0 := by
    rw [← PagedShrink.page_end]; exact hv.2
  have hin : q.toNat * (ps.toNat + 12) + (ps.toNat + 12) ≤ f.visible.size := by
    rw [← PagedShrink.page_end]; exact hv.1
  unfold PagedShrink.shrinkToPartial
  rw [wph_onDrops, wph_call_await_drops]
  refine wph_bind (wph_mono (wph_and_wp
    (Commonware.Proofs.Glue.Laws.get_page_spec hi hh.fresh hh.plain.handle q ps ⟨1⟩ htip.bufs)
    (wph_getPage hi hh.fresh hh.plain.handle q ps ⟨1⟩ htip.bufs hin hfit
      (by rw [hpg]; exact hx)))
    (fun res w1 h => ?_) (fun h => h.2) (fun _ h => h.2) (fun h => h.2))
  obtain ⟨⟨hout, hd1, hi1, hf1, hb1, hk1, -, -, -, -⟩, ⟨buf, old⟩, rfl⟩ := h
  have hh1 : Held s.blob.val.id f nm w1 :=
    ⟨hf1, by rw [hd1]; exact hh.wf, by rw [hd1]; exact hh.plain⟩
  dsimp only [Post.bindH]
  obtain ⟨hres, hbuf⟩ := PagedShrink.pageOutcome_ok hpg hout
  obtain rfl : old = x := Option.some.inj (hres.symm.trans hx)
  have hbb : Buf.Bufs w1 (.buf buf :: .bufs s.buffer.«prefix» :: .mut s.buffer.tail :: []) := hb1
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
    rw [PagedShrink.u64_lt, PagedTip.toU64_toNat]
    show decide (un (uz (Buf.blen buf)) < r.toNat) = _
    rw [hbs, PagedTip.un_uz _ (by omega)]
  have hshort : ¬ old.len.toNat < r.toNat := by omega
  have hseed : PagedTip.SeedOk (d0.extract 0 r.toNat) s.buffer.page_size := by
    refine ⟨by rw [Array.size_extract, htps]; omega, Or.inr ?_⟩
    rw [htps]; unfold fileMax dataOffset at hfit; omega
  rw [Buf.buf_len'_eq, pure_bind]
  simp only [hcond, hshort, decide_false, Bool.false_eq_true, ite_false]
  refine wph_bind_wp (Buf.buf_as_ref hbb) (fun page w1' hpage => ?_) False.elim
    (fun _ h => h.elim) False.elim
  obtain ⟨rfl, hpage⟩ := hpage
  rw [hbuf, Option.some.injEq] at hpage
  subst hpage
  rw [PagedShrink.index_prefix d0 old.len.toNat r hxr (by omega), pure_bind]
  refine wph_bind_wp (PagedTip.Laws.replace_spec htipB tail (d0.extract 0 r.toNat)
    (by rw [Array.size_extract]; omega)) (fun ub w2 hrep => ?_) (fun hp => (hp hseed).elim)
    (fun _ h => h.elim) (fun h => h.elim)
  obtain ⟨u, b'⟩ := ub
  obtain ⟨hinv2, -, -, -, -, -, -, -, hr2, -, -⟩ := hrep
  have hrel1 := PagedShrink.syncRel_transfer hrel hi1 hns
  refine wph_bind (wph_mono (wph_shrunkPage (s := s.withPageBuf q b') q ps (U64.toU16 r)
    (Std.crc32 (d0.extract 0 r.toNat)) (held_rest hh1 hr2) (syncRel_rest hrel1 hr2) hns
    hinv2.bufs hfit) (fun y w3 hy => ?_) False.elim (fun _ h => h.elim) False.elim)
  obtain ⟨⟨a3, ha3⟩, hns3, hb3⟩ := hy
  dsimp only [Post.bindH]
  simp only [ha3]
  have hb3' : Buf.Bufs w3 (.buf buf :: [.bufs b'.«prefix», .mut b'.tail]) :=
    Buf.perm hb3 (by
      have h := List.perm_middle (l₁ := [Buf.Handle.bufs b'.«prefix», Buf.Handle.mut
        b'.tail]) (a := Buf.Handle.buf buf) (l₂ := [])
      simpa using h)
  refine wph_bind_wp (Buf.drop_buf hb3') (fun _ w4 _ => wph_pure ⟨rfl, hns3⟩)
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)

/--
The last step of `shrink` on a healthy run (`wp_shrinkFinish`): Ok, a state that is not
`Pending`.

Premises: those of `wp_shrinkFinish` for its Ok path, and, when the target ends inside page
`q`, that page of the synced file `v` validates to a checksum that covers the rest `r`.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_shrinkFinish {s : Writer Blob Recovering} {f2 : File} {v : Bytes}
    (q r psU tail : U64) (hT : PagedShrink.TailFacts psU.toNat v q.toNat r.toNat)
    (hk : PagedShrink.Keeps psU.toNat v (q.toNat + if r.toNat = 0 then 0 else 1) f2)
    (hh2 : Held s.blob.val.id f2 nm w) (hrel2 : SyncRel s.blob.val.id f2 w s.sync_state)
    (hns : ∀ c, s.sync_state ≠ .Pending c) (htip : PagedTip.Laws.Inv w [] s.buffer)
    (htps : un s.buffer.page_size = psU.toNat)
    (hval : r.toNat ≠ 0 → ∃ x, pageResult (pageAt psU.toNat v q.toNat) = some x ∧
      r.toNat ≤ x.len.toNat) :
    wph (PagedShrink.shrinkFinish s q r psU tail)
      { ok := fun y _ => ∃ s', y = .Ok s' ∧ ∀ c, s'.sync_state ≠ .Pending c } w := by
  unfold PagedShrink.shrinkFinish
  rw [PagedShrink.u64_gt]
  by_cases hr : r.toNat = 0
  · have hg : decide ((0 : U64).toNat < r.toNat) = false := by rw [hr]; rfl
    simp only [hg, Bool.false_eq_true, ite_false]
    have hseed : PagedTip.SeedOk #[] s.buffer.page_size :=
      ⟨by rw [htps]; exact hT.ps_pos, Or.inl rfl⟩
    exact wph_bind_wp (PagedTip.Laws.replace_spec htip tail #[] (by simp))
      (fun _ _ _ => wph_pure ⟨_, rfl, hns⟩) (fun hp => (hp hseed).elim) (fun _ h => h.elim)
      (fun h => h.elim)
  · have hg : decide ((0 : U64).toNat < r.toNat) = true :=
      decide_eq_true (Nat.pos_of_ne_zero hr)
    simp only [hg, ite_true]
    simp only [hr, ite_false] at hk
    obtain ⟨x, hx, hxr⟩ := hval hr
    have hfit := hT.fit
    rw [PagedShrink.page_end] at hfit
    refine wph_bind (wph_mono (wph_shrinkToPartial (d0 := pageAt psU.toNat v q.toNat) q r psU
      tail hh2 hrel2 hns hfit
      (fun c1 h1 => ⟨(hk.cuts c1 h1).1, (hk.cuts c1 h1).2 _ (by omega)⟩) hT.r_lt htip htps hx
      hxr) (fun y w3 hy => ?_) False.elim (fun _ h => h.elim) False.elim)
    obtain ⟨h1, h2⟩ := hy
    dsimp only [Post.bindH]
    simp only [h1]
    exact wph_pure ⟨_, rfl, h2⟩

set_option maxHeartbeats 1000000 in
/--
`shrink` after its sync on a healthy run (`wp_shrinkSynced`): Ok, a state that is not
`Pending`.

Premises: those of `wp_shrinkSynced` (the writer `Clean` and `Flushed`, a target below its
length), and, when the target ends inside a page, that page of the visible file validates to a
checksum that covers the rest of the target.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_shrinkSynced {s : Writer Blob Recovering} {g : Ghost} (target psU ppsU : U64)
    (hinv : Inv s w g) (hcl : cleanB s.sync_state = true) (hfl : Flushed s) (hfits : Fits s)
    (hlt : target.toNat < PagedInv.sizeOf s) (hps : psU.toNat = psOf s)
    (hpps : ppsU.toNat = psOf s + 12)
    (hval : target.toNat % psOf s ≠ 0 → ∃ x, pageResult (pageAt (psOf s) g.f.visible
      (target.toNat / psOf s)) = some x ∧ target.toNat % psOf s ≤ x.len.toNat) :
    wph (PagedShrink.shrinkSynced s target psU ppsU)
      { ok := fun y _ => ∃ s', y = .Ok s' ∧ ∀ c, s'.sync_state ≠ .Pending c } w := by
  obtain ⟨hT, hq⟩ := PagedShrink.tailFacts_of_inv hinv hfl hfits hlt
  have hst := cleanB_eq hcl
  have hns : ∀ c, s.sync_state ≠ .Pending c := by rw [hst]; intro c h; cases h
  have hcuts : ∀ c1, Cuts g.f c1 → c1 = g.f.visible := fun c1 h1 =>
    (hst ▸ hinv.rel : SyncRel _ _ _ .Clean).cuts_clean h1
  obtain ⟨pages, newSize, tail, cur, hpe, hne, hte, hce, hnn, htn, hcn⟩ :=
    PagedShrink.shrink_sizes hinv hfits target psU ppsU hps hpps hq
  have hqn : (target / psU).toNat = target.toNat / psOf s := by rw [UInt64.toNat_div, hps]
  have hrn : (target % psU).toNat = target.toNat % psOf s := by rw [UInt64.toNat_mod, hps]
  have hz : (psU == 0) = false := by
    have : psU ≠ 0 := fun h => by
      rw [h] at hps
      exact absurd hps.symm (Nat.ne_of_gt hinv.shape.ps_pos)
    simp [this]
  have hT' : PagedShrink.TailFacts psU.toNat g.f.visible (target / psU).toNat
      (target % psU).toNat := by
    rw [hps, hqn, hrn]; exact hT
  have hval' : (target % psU).toNat ≠ 0 → ∃ x, pageResult (pageAt psU.toNat g.f.visible
      (target / psU).toNat) = some x ∧ (target % psU).toNat ≤ x.len.toNat := by
    rw [hps, hqn, hrn]; exact hval
  have hnle : (target.toNat / psOf s + if target.toNat % psOf s = 0 then 0 else 1) *
      (psOf s + 12) ≤ g.f.visible.size := by
    by_cases h0 : target.toNat % psOf s = 0
    · simp only [h0, ite_true, Nat.add_zero]
      exact hT.size
    · simp only [h0, ite_false]
      exact hT.page h0
  have htps : un s.buffer.page_size = psU.toNat := by rw [hinv.shape.tip_ps, hps]
  unfold PagedShrink.shrinkSynced
  simp only [hz, Bool.false_eq_true, ite_false, hpe, hne, hte, hce]
  unfold PagedShrink.shrinkResize
  by_cases hneq : newSize = cur
  · have hb : (newSize != cur) = false := by simp [hneq]
    simp only [hb, Bool.false_eq_true, ite_false]
    refine wph_shrinkFinish (target / psU) (target % psU) psU tail hT' ⟨?_, fun c hc => ?_⟩
      hinv.held hinv.rel hns hinv.shape.tip htps hval'
    · rw [hqn, hrn, hps, ← hnn, hneq, hcn]
    · rw [hcuts c hc, hqn, hrn, hps]
      exact ⟨hnle, fun _ _ => rfl⟩
  · have hb : (newSize != cur) = true := by simp [hneq]
    have hfit := hT.fit
    have h2 : (target.toNat / psOf s + if target.toNat % psOf s = 0 then 0 else 1) *
        (psOf s + 12) ≤ (target.toNat / psOf s + 1) * (psOf s + 12) :=
      Nat.mul_le_mul_right _ (by split <;> omega)
    have hrz : newSize.toNat + dataOffset ≤ fileMax := by rw [hnn]; omega
    simp only [hb, ite_true]
    refine wph_bind ?_
    refine (resizeSt_unwLe _ _ _ _).wph (fun h => h) ?_
    have hfacts : wp (resizeSt s.sync_state s.blob newSize)
        { ok := fun x w2 => x.1 = .Ok () → x.2 = .Dirty ∧
            ∃ f2, Held s.blob.val.id f2 g.nm w2 ∧ SyncRel s.blob.val.id f2 w2 .Dirty ∧
            f2.visible = applyResize g.f.visible newSize.toNat ∧
            (∀ c, Cuts f2 c → Resized g.f newSize.toNat c) ∧ w2.cells = w.cells
          crash := fun _ => True } w :=
      PagedFoot.wp_cells (PagedFoot.within_resizeSt_io (PagedFoot.tkOk_of_rel hinv.rel) _)
        (wp_resizeSt hinv.held hinv.rel newSize hrz _ (fun _ _ _ => trivial)
          (fun e s' w' _ _ _ _ h => by simp at h)
          (fun w2 f2 hh2 hrel2 hv2 hc2 hcl2 _ => ⟨rfl, f2, hh2, hrel2, hv2, hc2, hcl2⟩))
    refine wph_mono (wph_and_wp hfacts (wph_resizeSt hinv.held hinv.rel (noFailSt_of_ne hns w)
      newSize hrz)) (fun x w2 hx => ?_) (fun h => h.2) (fun _ h => h.2) (fun h => h.2)
    obtain ⟨hf, hok⟩ := hx
    obtain ⟨hd, f2, hh2, hrel2, hv2, hc2, hcl2⟩ := hf hok
    obtain ⟨x1, x2⟩ := x
    simp only at hok hd
    subst hok hd
    dsimp only [Post.bindH]
    refine wph_shrinkFinish (s := s.withSyncState .Dirty) (target / psU) (target % psU) psU
      tail hT' ⟨?_, fun c hc => ?_⟩ hh2 hrel2 (by intro c h; cases h)
      (hinv.shape.of_cells hcl2).1.tip htps hval'
    · rw [hv2, size_applyResize, hnn, hqn, hrn, hps]
    · have := PagedShrink.resized_keeps hcuts rfl hnle (by rw [← hnn]; exact hc2 c hc)
      rw [hqn, hrn, hps]
      exact this

set_option maxHeartbeats 1000000 in
/--
`shrink` on a healthy run (`wp_shrinkM`): Ok, a state that is not `Pending`.

Premises: `Inv`, `SmallTip`, `Fits`, a target below the length, no stored failure, and
`LastCovers` of the visible file at the target: when the target ends inside a page below
`current_page`, that page validates to a checksum that covers the rest of the target. The page
`current_page` is the writer's own: the sync makes it validate far enough.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_shrinkM {s : Writer Blob Recovering} {g : Ghost} (target : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) (hlt : target.toNat < PagedInv.sizeOf s)
    (hnf : NoFailSt s.sync_state w)
    (hlast : PagedShrink.LastCovers (psOf s) g.f.visible (cpOf s) target.toNat) :
    wph (PagedShrink.shrinkM s target)
      { ok := fun y _ => ∃ s', y = .Ok s' ∧ ∀ c, s'.sync_state ≠ .Pending c } w := by
  have hps : ((WriterEnv.pageSizeOf s.cache_ref).val.toUInt64).toNat = psOf s :=
    UInt16.toNat_toUInt64 _
  have h16 := (WriterEnv.pageSizeOf s.cache_ref).val.toNat_lt
  have h12 : (12 : U64).toNat = 12 := rfl
  obtain ⟨ppsU, hpe, hpn⟩ := PagedShrink.cadd_some
    (a := (WriterEnv.pageSizeOf s.cache_ref).val.toUInt64) (b := 12)
    (by rw [hps, h12]; unfold psOf; omega)
  rw [hps, h12] at hpn
  unfold PagedShrink.shrinkM
  rw [wph_onDrop]
  simp only [hpe]
  rw [wph_withDrops_bind]
  refine wph_bind (wph_mono (wph_and_wp
    (sync_cells_spec PagedInv.blobDropSafe_close s w g hinv hfits hsmall)
    (wph_sync s g hinv hsmall hfits hnf)) (fun r w1 h => ?_) (fun h => h.2) (fun _ h => h.2)
    (fun h => h.2))
  obtain ⟨⟨hpost, -⟩, s1, rfl, -⟩ := h
  obtain ⟨⟨g1, hI1, -, -, -, -, hpg1⟩, hcl1, hfl1, -, hc1, hsz1⟩ := hpost
  dsimp only [Post.bindH]
  have hps1 : psOf s1 = psOf s := by unfold psOf; rw [hc1]
  have ht1 : SmallTip s1 := by
    unfold SmallTip; rw [← hI1.shape.tip_size]; exact PagedShrink.flushed_tip_lt hI1 hfl1
  obtain ⟨hcp1, _⟩ := PagedShrink.sync_keeps_cp hc1 hsz1 hsmall ht1
  have hlt1 : target.toNat < PagedInv.sizeOf s1 := by rw [hsz1]; exact hlt
  have hfits1 := PagedShrink.fits_of_sync hc1 hsz1 hsmall ht1 hfits
  obtain ⟨_, hq1⟩ := PagedShrink.tailFacts_of_inv hI1 hfl1 hfits1 hlt1
  refine wph_shrinkSynced target _ ppsU hI1 hcl1 hfl1 hfits1 hlt1 (by rw [hps, hps1])
    (by rw [hpn, hps1]) fun hr => ?_
  rcases Nat.lt_or_ge (target.toNat / psOf s1) (cpOf s1) with hq | hq
  · rw [hps1] at hr hq ⊢
    rw [hcp1] at hq
    obtain ⟨c0, hc0, hle⟩ := hlast hr hq
    exact ⟨c0, by rw [hpg1 _ hq]; exact hc0, hle⟩
  · have hqe : target.toNat / psOf s1 = cpOf s1 := by omega
    obtain ⟨c0, hc0, hle⟩ := PagedShrink.tip_page_valid hI1 hfl1 hlt1 hqe
    exact ⟨c0, by rw [hqe]; exact hc0, by omega⟩

/--
`Recovery::truncate` on a healthy run (`truncate_cells_spec`): Ok.

Premises: `Inv`, `SmallTip`, `Fits`, a sync state that is not `Pending` (no stored failure),
and, when the size is below the length, `LastCovers` of the visible file at the size: a page
below `current_page` that holds the end of the size validates to a checksum that covers it. A
forward scan up to the size establishes it (`scanOf_premises`).
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_truncate {s : Writer Blob Recovering} {g : Ghost} (size : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) (hns : ∀ c, s.sync_state ≠ .Pending c)
    (hlast : size.toNat < PagedInv.sizeOf s →
      PagedShrink.LastCovers (psOf s) g.f.visible (cpOf s) size.toNat) :
    wph (Writer_Recovering.truncate.closure_0 s size)
      { ok := fun r _ => ∃ s', r = .Ok s' } w := by
  obtain ⟨v, hv, hvn⟩ := PagedShrink.size_eq_sizeOf hinv.shape hsmall hfits
  rw [PagedShrink.truncate_eq]
  unfold PagedShrink.truncateM
  rw [wph_onDrop, hv, pure_bind, PagedShrink.u64_lt, hvn]
  by_cases hlt : size.toNat < PagedInv.sizeOf s
  · simp only [hlt, decide_true, ite_true]
    have hsh : wph (Writer_Recovering.shrink.closure_0 s size)
        { ok := fun y _ => ∃ s', y = .Ok s' ∧ ∀ c, s'.sync_state ≠ .Pending c } w := by
      rw [PagedShrink.shrink_eq]
      exact wph_shrinkM size hinv hsmall hfits hlt (noFailSt_of_ne hns w) (hlast hlt)
    refine wph_bind (wph_mono (wph_and_wp
      (PagedShrink.shrink_cells_spec PagedInv.blobDropSafe_close size hinv hsmall hfits hlt) hsh)
      (fun r w1 h => ?_) (fun h => h.2) (fun _ h => h.2) (fun h => h.2))
    obtain ⟨⟨hpost, -⟩, s2, rfl, hns2⟩ := h
    obtain ⟨g2, hI2, -, -, -, -, -, hsm2, hft2, -, -, -⟩ := hpost
    dsimp only [Post.bindH]
    exact wph_mono (wph_sync s2 g2 hI2 hsm2 hft2 (noFailSt_of_ne hns2 w1))
      (fun _ _ ⟨s', h1, _⟩ => ⟨s', h1⟩) id (fun _ h => h) id
  · simp only [hlt, decide_false, Bool.false_eq_true, ite_false]
    exact wph_mono (wph_sync s g hinv hsmall hfits (noFailSt_of_ne hns w))
      (fun _ _ ⟨s', h1, _⟩ => ⟨s', h1⟩) id (fun _ h => h) id

end shrink

end Commonware.Proofs.PagedRecover
