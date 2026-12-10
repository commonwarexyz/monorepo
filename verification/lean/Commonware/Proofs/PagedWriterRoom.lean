import Commonware.Proofs.PagedWriterAlwaysTruncate
import Commonware.Proofs.PagedWriterAlwaysOpen
import Commonware.Proofs.PagedWriterSessionBytes

/-!
# The length of the writer's blob in every crash state

The crash parts of the writer's theorems bound a crash state from below: it holds the synced
bytes. A new run also needs a bound from above, because `Recovery::open` asks for room for one
more page below the file limit. Every call of the writer keeps every crash state of every world
it passes through at most `B` bytes long, when every crash content of its blob is at the start
and the page `current_page` ends at or before `B`.

```text
 call                 what can lengthen the blob             why it stays at or below B
 flush, sync,         one write of page current_page         it ends at
 start_sync                                                  (current_page + 1) * (ps + 12)
 truncate             a resize to a shorter length, then     a cut resize ends between the old
                      rewrites inside the new last page      and the new length, a rewrite
                                                             keeps the length
 open                 a resize of the tail, a write inside   OpenSafe: never longer than the
                      the last valid page                    blob it opened
 the rest             nothing: waits, reads, buffer calls    no new crash state
```
-/

namespace Commonware.Proofs.PagedAlways

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedBuild Commonware.Proofs.PagedOpen Commonware.Proofs.PagedShrink
open Commonware.Proofs.PagedJournal (synced)
open Commonware.Proofs.PagedTip (un)

/-- Bytes at most `B` long. -/
def LenLe (B : Nat) (c : Bytes) : Prop := c.size ≤ B

/-- A torn write that ends at or before `B`, into a file whose crash contents are at most `B`
bytes long, leaves crash contents at most `B` bytes long. -/
theorem lenLe_torn {f : File} {off B : Nat} {bytes c : Bytes} (hc : Torn f off bytes c)
    (hf : ∀ c1, Cuts f c1 → LenLe B c1) (hw : off + bytes.size ≤ B) : LenLe B c := by
  obtain ⟨c1, keep, tail, h1, rfl⟩ := hc
  have h2 := writeMasked_size_le c1 off bytes keep tail
  have h3 := hf c1 h1
  unfold LenLe at h3 ⊢
  omega

/-- A resize to a length at or below `B`, of a file whose crash contents are at most `B` bytes
long, leaves crash contents at most `B` bytes long at every point a crash can cut it. -/
theorem lenLe_resized {f : File} {len B : Nat} {c : Bytes} (hc : Resized f len c)
    (hf : ∀ c1, Cuts f c1 → LenLe B c1) (hl : len ≤ B) : LenLe B c := by
  obtain ⟨c1, r, h1, rfl, -, h3⟩ := hc
  have h4 := hf c1 h1
  have h5 := hf _ (Cuts.visible f)
  unfold LenLe at h4 h5 ⊢
  rw [size_applyResize]
  omega

/-! ## `flush_internal`, `sync`, `start_sync` -/

section flush

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/-- The write of the partial page keeps every crash state at most `B` bytes long when every
crash content of the blob at the start is and the page `current_page` ends at or before `B`:
the write ends there (`ready_torn_write`). -/
theorem write_lenLe
    {B : Nat} (hB : ∀ c, Cuts g.f c → LenLe B c)
    (hcp : (cpOf s + 1) * (psOf s + 12) ≤ B) (sync : Bool) (g1 : Ghost) (w₅ : World)
    (io : IoBufs) (hs' : List Buf.Handle) (hr5 : Ready (waitedW s) w₅ g1) (hnm : g1.nm = g.nm)
    (hset : Settled g.f g1.f)
    (_hdur : ∀ c, Dur (psOf s) g1 c →
      Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c)
    (hb : Buf.Bufs w₅ (.bufs io :: hs'))
    (hv : Buf.view w₅ (.bufs io) =
      some (imgOf (waitedW s) (tipOf w₅ (waitedW s)) (waitedW s).durable_page_state)) :
    (writeAt (waitedW s).sync_state (waitedW s).blob (offOf (waitedW s)) io
      (optOf sync)).Always (SafeAt (FileIn s.blob.val.id g.nm (LenLe B))) w₅ := by
  have hw := ready_torn_write hr5 sync hb hv
  have himg := hr5.img_size (waitedW s).durable_page_state
  rw [hnm] at hw
  refine always_file_mono hw fun c hc => lenLe_torn hc (fun c1 h1 => hB c1 (hset.2 c1 h1)) ?_
  rw [himg]
  show cpOf s * (psOf s + 12) + (psOf s + 12) ≤ B
  rw [← Nat.succ_mul]
  exact hcp

/-- In every world `flush_internal` passes through with less than one page buffered, every crash
state is at most `B` bytes long. Premises: as `flush_always`, every crash content of the blob at
the start is at most `B` bytes long, and the page `current_page` ends at or before `B`. -/
theorem flush_lenLe
    (hinv : Inv s w g) (hsm : SmallTip s) (hfit : Fits s) (wpp sync : Bool)
    {lent : List (Writer Blob Phase → M Unit)} {B : Nat} (hB : ∀ c, Cuts g.f c → LenLe B c)
    (hcp : (cpOf s + 1) * (psOf s + 12) ≤ B) :
    (Writer.flush_internal.closure_0 s wpp sync lent).Always
      (SafeAt (FileIn s.blob.val.id g.nm (LenLe B))) w :=
  flush_always_of hinv hsm hfit wpp sync (safeAt_of_rel hinv.held hinv.rel hB)
    (write_lenLe hB hcp sync)

/-- `flush_lenLe` for `Writer::sync`. -/
theorem sync_lenLe
    [core.marker.Destruct Blob] (hdropA : BlobDropAlways) (hdrop : BlobDropSafe)
    (hinv : Inv s w g)
    (hfit : Fits s) (hsm : SmallTip s) {B : Nat} (hB : ∀ c, Cuts g.f c → LenLe B c)
    (hcp : (cpOf s + 1) * (psOf s + 12) ≤ B) :
    (Writer.sync.closure_0 s).Always (SafeAt (FileIn s.blob.val.id g.nm (LenLe B))) w :=
  sync_always_of hdropA hdrop hinv hfit hsm (safeAt_of_rel hinv.held hinv.rel hB)
    (write_lenLe hB hcp true)

/-- `flush_lenLe` for `Writer::start_sync`. -/
theorem start_sync_lenLe
    [core.marker.Destruct Blob] (hdropA : BlobDropAlways) (hdrop : BlobDropSafe)
    (hinv : Inv s w g) (hfit : Fits s) (hsm : SmallTip s) {B : Nat}
    (hB : ∀ c, Cuts g.f c → LenLe B c) (hcp : (cpOf s + 1) * (psOf s + 12) ≤ B) :
    (Writer.start_sync.closure_0 s).Always (SafeAt (FileIn s.blob.val.id g.nm (LenLe B))) w :=
  start_sync_always_of hdropA hdrop hinv hfit hsm (safeAt_of_rel hinv.held hinv.rel hB)
    (write_lenLe hB hcp false)

end flush

/-! ## `Recovery::truncate` -/

section truncate

variable [core.marker.Destruct Blob] {w : World} {nm : BlobName} {v : Bytes}

/-- In every world `shrinkFinish` passes through, every crash state is at most `B` bytes
long. Premises: as `shrinkFinish_always`, and every crash content of the file at the start is at
most `B` bytes long. -/
theorem shrinkFinish_lenLe
    (hdropA : BlobDropAlways) (hdrop : BlobDropSafe) {s : Writer Blob Recovering} {f2 : File}
    (q r psU tail : U64) (hT : TailFacts psU.toNat v q.toNat r.toNat)
    (hk : Keeps psU.toNat v (q.toNat + if r.toNat = 0 then 0 else 1) f2)
    (hh2 : Held s.blob.val.id f2 nm w) (hrel2 : SyncRel s.blob.val.id f2 w s.sync_state)
    (hns : ∀ c, s.sync_state ≠ .Pending c) (htip : PagedTip.Laws.Inv w [] s.buffer)
    (htps : un s.buffer.page_size = psU.toNat) {B : Nat} (hB : ∀ c, Cuts f2 c → LenLe B c)
    (ha : s.blob.Alive w) (hcnt : s.blob.strong.id ∉ Buf.foot w (handles s)) :
    (shrinkFinish s q r psU tail).Always (SafeAt (FileIn s.blob.val.id nm (LenLe B))) w := by
  unfold shrinkFinish
  rw [u64_gt]
  by_cases hr : r.toNat = 0
  · have hg : decide ((0 : U64).toNat < r.toNat) = false := by rw [hr]; rfl
    simp only [hg, Bool.false_eq_true, ite_false]
    exact (M.always_safeAt_bind_noIssue fun _ => M.noIssue_pure _).mpr
      (PagedTip.Laws.replace_always htip _ _ (by simp) (Buf.safeAt_cellBlind _)
        (safeAt_of_rel hh2 hrel2 hB))
  · have hg : decide ((0 : U64).toNat < r.toNat) = true :=
      decide_eq_true (Nat.pos_of_ne_zero hr)
    simp only [hg, ite_true]
    simp only [hr, ite_false] at hk
    have hfit := hT.fit
    have haP := always_file_mono
      (shrinkToPartial_always (d0 := pageAt psU.toNat v q.toNat)
        (lent := [fun s' => core.mem.drop_glue s']) q r psU tail hh2 hrel2 hns
        (by rw [page_end] at hfit; exact hfit)
        (fun c1 h1 => ⟨(hk.cuts c1 h1).1, (hk.cuts c1 h1).2 _ (by omega)⟩)
        (by omega) hT.r_lt htip htps)
      (fun c' hc' => by
        obtain ⟨c1, hc1, hsz, -, -⟩ := hc'
        show c'.size ≤ B
        rw [hsz]
        exact hB c1 hc1)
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

/-- In every world `shrinkSynced` passes through, every crash state is at most `B` bytes
long. Premises: as `shrinkSynced_always`, and every crash content of the blob at the start is
at most `B` bytes long. -/
theorem shrinkSynced_lenLe
    (hdropA : BlobDropAlways) (hdrop : BlobDropSafe) {s : Writer Blob Recovering} {g : Ghost}
    (target psU ppsU : U64) (hinv : Inv s w g) (hcl : cleanB s.sync_state = true)
    (hfl : Flushed s) (hfits : Fits s) (hlt : target.toNat < PagedInv.sizeOf s)
    (hps : psU.toNat = psOf s) (hpps : ppsU.toNat = psOf s + 12) {B : Nat}
    (hB : ∀ c, Cuts g.f c → LenLe B c) :
    (shrinkSynced s target psU ppsU).Always
      (SafeAt (FileIn s.blob.val.id g.nm (LenLe B))) w := by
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
  have hvB : g.f.visible.size ≤ B := hB _ (Cuts.visible g.f)
  have hnB : newSize.toNat ≤ B := by rw [hnn]; omega
  have htail : tail.toNat = (target / psU).toNat * psU.toNat := by rw [htn, hqn, hps]
  have htps : un s.buffer.page_size = psU.toNat := by rw [hinv.shape.tip_ps, hps]
  have hs0 : SafeAt (FileIn s.blob.val.id g.nm (LenLe B)) w :=
    safeAt_of_rel hinv.held hinv.rel hB
  unfold shrinkSynced
  simp only [hz, Bool.false_eq_true, ite_false, hpe, hne, hte, hce]
  unfold shrinkResize
  by_cases hneq : newSize = cur
  · have hb : (newSize != cur) = false := by simp [hneq]
    simp only [hb, Bool.false_eq_true, ite_false]
    refine shrinkFinish_lenLe hdropA hdrop (target / psU) (target % psU) psU tail hT'
      ⟨?_, fun c hc => ?_⟩ hinv.held hinv.rel (by rw [hst]; intro c h; cases h)
      hinv.shape.tip htps hB hinv.alive hinv.out
    · rw [hqn, hrn, hps, ← hnn, hneq, hcn]
    · rw [hcuts c hc, hqn, hrn, hps]
      exact ⟨hnle, fun _ _ => rfl⟩
  · have hb : (newSize != cur) = true := by simp [hneq]
    have h2 : (target.toNat / psOf s + if target.toNat % psOf s = 0 then 0 else 1) *
        (psOf s + 12) ≤ (target.toNat / psOf s + 1) * (psOf s + 12) :=
      Nat.mul_le_mul_right _ (by split <;> omega)
    have hfit := hT.fit
    simp only [hb, ite_true]
    -- The resize: a cut of it ends between the old length and the new one.
    have haR : (resizeSt s.sync_state s.blob newSize
        [fun st => core.mem.drop_glue { s with sync_state := st }]).Always
        (SafeAt (FileIn s.blob.val.id g.nm (LenLe B))) w := by
      -- The resize does not panic, so the drop of the writer on its unwind edge never runs.
      refine (resizeSt_unwLe _ _ _ _).always
        (resizeSt_noPanic hinv.held hinv.rel newSize (by rw [hnn]; omega)) ?_
      unfold resizeSt
      rw [hst, M.always_onDrops]
      simp only [waitPending, M.onDrops_bind, M.always_onDrops, pure_bind, blob_resize,
        M.unwinding_pure, List.map_nil]
      have hfut : (resizeFut s.blob.val newSize).Always
          (SafeAt (FileIn s.blob.val.id g.nm (LenLe B))) w :=
        (always_resizeFut_idle hi).mpr ⟨hs0, safeAt_cutAt hs0
          (issuable_resize (by rw [hinv.held.plain.handle]; rfl) _)
          (CrashSafe.file_mono (fun c hc => lenLe_resized hc hB hnB)
            (crashSafe_cut_resize hi hinv.held.plain _))⟩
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
      refine shrinkFinish_lenLe hdropA hdrop (s := { s with sync_state := .Dirty })
        (target / psU) (target % psU) psU tail hT' ⟨?_, fun c hc => ?_⟩ hh2 hrel2
        (by intro c h; cases h) (hinv.shape.of_cells hcl).1.tip htps
        (fun c hc => lenLe_resized (hc2 c hc) hB hnB)
        (CountKept.of_cells hcl hinv.alive hinv.out).1
        (CountKept.of_cells hcl hinv.alive hinv.out).2
      · rw [hv2, size_applyResize, hnn, hqn, hrn, hps]
      · have := resized_keeps hcuts rfl hnle (by rw [← hnn]; exact hc2 c hc)
        rw [hqn, hrn, hps]
        exact this

/-- In every world `Recovery::shrink` passes through, every crash state is at most `B` bytes
long. Premises: as `shrink_always`, every crash content of the blob at the start is at most
`B` bytes long, and the page `current_page` ends at or before `B`. -/
theorem shrink_lenLe
    (hdrop : BlobDropSafe) (hdropA : BlobDropAlways)
    {s : Writer Blob Recovering} {g : Ghost} (target : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) (hlt : target.toNat < PagedInv.sizeOf s) {B : Nat}
    (hB : ∀ c, Cuts g.f c → LenLe B c) (hcp : (cpOf s + 1) * (psOf s + 12) ≤ B) :
    (Writer_Recovering.shrink.closure_0 s target).Always
      (SafeAt (FileIn s.blob.val.id g.nm (LenLe B))) w := by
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
  refine always_bind_safe (sync_lenLe hdropA hdrop hinv hfits hsmall hB hcp)
    (sync_spec hdrop s w g hinv hfits hsmall) fun r w1 hs1 hr1 => ?_
  cases r with
  | Err e => exact M.always_pure.mpr hs1
  | Ok s1 =>
    obtain ⟨⟨g1, hI1, hnm1, -, -, -, -⟩, hcl1, hfl1, hb1, hc1, hsz1⟩ := hr1
    have hps1 : psOf s1 = psOf s := by unfold psOf; rw [hc1]
    have ht1 : SmallTip s1 := by
      unfold SmallTip; rw [← hI1.shape.tip_size]; exact flushed_tip_lt hI1 hfl1
    have hlt1 : target.toNat < PagedInv.sizeOf s1 := by rw [hsz1]; exact hlt
    have hfits1 := fits_of_sync hc1 hsz1 hsmall ht1 hfits
    -- The crash contents of the synced blob are the crash states of the world sync returned in.
    have hB1 : ∀ c, Cuts g1.f c → LenLe B c := by
      have h1 := hs1.2
      rw [← hb1, ← hnm1] at h1
      exact (hI1.rel.crashSafe_iff hI1.held.plain).mp h1
    have haS := shrinkSynced_lenLe hdropA hdrop target _ ppsU hI1 hcl1 hfl1 hfits1 hlt1
      (by rw [hps, hps1]) (by rw [hpn, hps1]) hB1
    rw [hb1, hnm1] at haS
    exact haS

/-- In every world `Recovery::truncate` passes through, every crash state is at most `B` bytes
long. Premises: as `truncate_always`, every crash content of the blob at the start is at most
`B` bytes long, and the page `current_page` ends at or before `B`. -/
theorem truncate_lenLe
    (hdrop : BlobDropSafe) (hdropA : BlobDropAlways)
    {s : Writer Blob Recovering} {g : Ghost} (size : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) {B : Nat} (hB : ∀ c, Cuts g.f c → LenLe B c)
    (hcp : (cpOf s + 1) * (psOf s + 12) ≤ B) :
    (Writer_Recovering.truncate.closure_0 s size).Always
      (SafeAt (FileIn s.blob.val.id g.nm (LenLe B))) w := by
  obtain ⟨v, hv, hvn⟩ := size_eq_sizeOf hinv.shape hsmall hfits
  rw [truncate_eq]
  unfold truncateM
  rw [M.always_onDrop, hv, pure_bind, u64_lt, hvn]
  by_cases hlt : size.toNat < PagedInv.sizeOf s
  · simp only [hlt, decide_true, ite_true]
    refine always_bind_safe (shrink_lenLe hdrop hdropA size hinv hsmall hfits hlt hB hcp)
      (shrink_spec hdrop size hinv hsmall hfits hlt) fun r w1 hs1 hr1 => ?_
    cases r with
    | Err e => exact M.always_pure.mpr hs1
    | Ok s2 =>
      obtain ⟨g2, hI2, hnm2, hb2, hc2, -, -, hsm2, hft2, hcpq, -, -⟩ := hr1
      have hB2 : ∀ c, Cuts g2.f c → LenLe B c := by
        have h1 := hs1.2
        rw [← hb2, ← hnm2] at h1
        exact (hI2.rel.crashSafe_iff hI2.held.plain).mp h1
      -- The shrunk writer holds fewer bytes, so its last page is no later.
      have hps2 : psOf s2 = psOf s := by unfold psOf; rw [hc2]
      have hcp2 : cpOf s2 ≤ cpOf s := by
        rw [hcpq]
        have h2 : size.toNat < (cpOf s + 1) * psOf s := by
          unfold PagedInv.sizeOf at hlt
          unfold SmallTip at hsmall
          rw [Nat.succ_mul]
          omega
        exact Nat.lt_succ_iff.mp ((Nat.div_lt_iff_lt_mul hinv.shape.ps_pos).mpr h2)
      have hcp2' : (cpOf s2 + 1) * (psOf s2 + 12) ≤ B := by
        rw [hps2]
        exact Nat.le_trans (Nat.mul_le_mul_right _ (Nat.succ_le_succ hcp2)) hcp
      have haS := sync_lenLe hdropA hdrop hI2 hft2 hsm2 hB2 hcp2'
      rw [hb2, hnm2] at haS
      exact haS
  · simp only [hlt, decide_false, Bool.false_eq_true, ite_false]
    exact sync_lenLe hdropA hdrop hinv hfits hsmall hB hcp

end truncate

/-! ## `Recovery::open` -/

/-- In every world `Recovery::open` passes through, every crash state is at most as long as the
blob it opened: a cut of its tail or a write inside its last valid page (`openSafe_size_le`).
Premises: as `wpv_open`. -/
theorem open_lenLe
    {w : World} {b : Blob} {f : File} {nm : BlobName} (hi : w.pending = [])
    (hh : Held b.id f nm w) (hlog : f.log = []) (size : U64)
    (hsize : size.toNat = f.durable.size) (cap : Usize) (cr : cache.CacheRef)
    (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : PagedTip.nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    (letI : core.marker.Destruct Blob := ⟨Blob.close⟩;
      Writer_Recovering.«open».closure_0 b size cap cr).Always
      (SafeAt (FileIn b.id nm (LenLe f.durable.size))) w :=
  always_file_mono (wpv_open hi hh hlog size hsize cap cr hps0 hcap hfit hid).always
    fun _ hc => PagedSession.openSafe_size_le hc

end Commonware.Proofs.PagedAlways
