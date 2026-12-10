import Commonware.Proofs.PagedWriterPathFlushSpec
import Commonware.Proofs.PagedWriterSyncLaws
import Commonware.Proofs.PagedWriterBuildLaws
import Commonware.Proofs.PagedTipLawsDrain

/-!
# The flush of a partial page through buffer memory

`flush_internal` with less than one page buffered (`SmallTip`), walked through the generated
code with the laws of the buffer types. The page it writes is a handle that
`to_physical_pages` allocates, and the bytes it holds are what the tip's handles show in the
world (`tipOf w s`).

```text
 has_flush_work          no work: Ok(false), nothing touched
 wait_for_pending        no cell operation (wp_cells)
 drain_full_pages        less than one page: an empty IoBufs, the tip as it was
 Buffer::partial         the bytes tipOf w s, the world unchanged
 to_physical_pages       a new handle io showing imgOf s (tipOf w s) durable
 write_at(io)            PagedSync.Laws.wp_writeAt: the handles the caller holds keep their
                         cells, so the tip shows the same bytes after the write
```

Every handle the caller holds next to the writer (`hs`) stays valid with the writer's, keeps
its cells and its bytes: the frame of the flush.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedImage
open Commonware.Proofs.PagedTip (un uz)
open Commonware.Buf (Bufs Keeps Spared Unmoved foot keeps_of_cells keeps_mono foot_mono
  spared_of_keeps spared_refl)

/-! ## The write of the partial page -/

section step

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/-- A step that keeps the cells of the tip's handles, the count cell and the rest of the
world keeps `Ready`. -/
theorem Ready.frame (h : Ready s w g) {w' : World} (hk : Keeps (foot w (handles s)) w w')
    (hr : PagedTip.Laws.Rest w w') (hcnt : CountKept s w w') : Ready s w' g := by
  obtain ⟨-, ht⟩ := h.inv.shape.frame hk
  exact ⟨h.inv.frame hk (held_rest h.inv.held hr) (syncRel_rest h.inv.rel hr) hcnt, h.ds,
    h.small, h.fits, by rw [ht]; exact h.pos, by rw [ht]; exact h.dirty⟩

/-- A step after which the tip's handles are valid and show the same bytes, and that leaves
the count cell and the rest of the world, keeps `Ready`. -/
theorem Ready.move (h : Ready s w g) {w' : World} (hb : Bufs w' (handles s))
    (hu : Unmoved (handles s) w w') (hr : PagedTip.Laws.Rest w w') (hcnt : CountKept s w w') :
    Ready s w' g := by
  obtain ⟨-, ht⟩ := h.inv.shape.move hb hu
  exact ⟨h.inv.move hb hu (held_rest h.inv.held hr) (syncRel_rest h.inv.rel hr) hcnt, h.ds,
    h.small, h.fits, by rw [ht]; exact h.pos, by rw [ht]; exact h.dirty⟩

/--
The `write_at` of the page handle `io` in the three outcomes. Crash or error: every crash
content still satisfies `Dur` of the ghost, whatever part of the page landed. Ok: the
invariant holds for the state `wrote s (tipOf w s) sync`, with the same ghost after a write
without SYNC and with the visible file as ghost after a SYNC write. The writer holds the same
logical bytes, the durable length did not drop, the pages below `current_page` keep their
bytes, and every crash content still satisfies `Dur` of the old ghost. On every return the
handles `hs` are valid. They keep their cells on Ok and are spared (`Spared`) on Err, where
the page is dropped. The count cell of the blob stays live on every return. It never panics.

Premises: `Ready`, `io` is valid with `hs`, shows the page image of the buffered bytes and
does not reach the count cell of the blob (`hio_out`), and the tip's handles are among `hs`
(`hown`).
-/
theorem Ready.wp_write (h : Ready s w g) (sync : Bool) {io : IoBufs} {hs : List Buf.Handle}
    (hio : Bufs w (.bufs io :: hs))
    (hv : Buf.view w (.bufs io) = some (imgOf s (tipOf w s) s.durable_page_state))
    (hio_out : s.blob.strong.id ∉ foot w [.bufs io]) {ks : List Nat}
    (hks : ∀ c ∈ ks, c < w.cells.length ∧ c ∉ foot w [.bufs io])
    (hown : ∀ x ∈ handles s, x ∈ hs) (Q : Post (RRes Unit × SyncState))
    (hcrash : ∀ w', CrashSafe (FileIn s.blob.val.id g.nm (Dur (psOf s) g)) w' → Q.crash w')
    (herr : ∀ e st' w', Bufs w' hs → Spared hs w w' → Unmoved hs w w' → w'.pending = [] →
      w'.Fresh →
      CrashSafe (FileIn s.blob.val.id g.nm (Dur (psOf s) g)) w' → s.blob.Alive w' →
      Keeps ks w w' → Q.ok (.Err e, st') w')
    (hok : ∀ w2 g2, Bufs w2 hs → Keeps (foot w hs) w w2 → Keeps ks w w2 →
      Inv (wrote s (tipOf w s) sync) w2 g2 → g2.nm = g.nm →
      dataOf w2 (wrote s (tipOf w s) sync) g2.f = dataOf w s g.f →
      syncedLen (psOf s) g ≤ syncedLen (psOf s) g2 →
      (AllFull s g.f.visible → AllFull (wrote s (tipOf w s) sync) g2.f.visible) →
      (∀ i, i < cpOf s → pageAt (psOf s) g2.f.visible i = pageAt (psOf s) g.f.visible i) →
      CrashSafe (FileIn s.blob.val.id g.nm (Dur (psOf s) g)) w2 →
      Q.ok (.Ok (), (wrote s (tipOf w s) sync).sync_state) w2)
    {lent : List (SyncState → M Unit)} :
    wp (writeAt s.sync_state s.blob (offOf s) io (optOf sync) lent) Q w := by
  have hoff : (offOf s).toNat = cpOf s * (psOf s + 12) := offOf_toNat s h.fits.off_lt
  have himg := h.img_size s.durable_page_state
  have hin := h.in_file
  have hmono : ∀ {w' : World},
      CrashSafe (FileIn s.blob.val.id g.nm
        (Torn g.f (offOf s).toNat (imgOf s (tipOf w s) s.durable_page_state))) w' →
      CrashSafe (FileIn s.blob.val.id g.nm (Dur (psOf s) g)) w' :=
    fun hc => CrashSafe.file_mono (fun c hc' => h.dur_torn (hoff ▸ hc')) hc
  have hkt : ∀ {w2 : World}, Keeps (foot w hs) w w2 → Keeps (foot w (handles s)) w w2 :=
    fun hk => keeps_mono hk (foot_mono hown)
  have hlt : s.blob.strong.id < w.cells.length := by
    obtain ⟨_, _, hh, -⟩ := h.inv.alive
    exact lt_of_holds hh
  -- The count cell of the blob is among the cells the write keeps.
  refine PagedSync.Laws.wp_writeAt (ks := s.blob.strong.id :: ks)
    (E := fun w' => Spared hs w w' ∧ Unmoved hs w w')
    h.inv.held h.inv.rel io
    (fun w₁ h1 => ?_) (fun w₁ h1 => ?_)
    (fun w' hk => ⟨spared_of_keeps hk, (Buf.frame (Buf.forget hio) hk).2⟩)
    (by rw [himg]; omega) (offOf s)
    (by rw [hoff, himg]; exact hin) (optOf sync) _ (fun w' hc => hcrash w' (hmono hc))
    (fun e st' w' hb hk hks hi hf hc => herr e st' w' hb hk.1 hk.2 hi hf (hmono hc)
      (alive_of_keeps h.inv.alive (keeps_mono hks fun _ hc => by simp_all))
      (keeps_mono hks fun _ hc => List.mem_cons_of_mem _ hc))
    (fun w2 f2 hb2 hk2 hks2 hh2 hrel2 hv2 hcuts => ?_)
  · -- The conversion into `IoBufs` is the identity.
    show wp (pure io) _ w₁
    rw [wp_pure]
    obtain ⟨hb₁, hu₁⟩ := Buf.frame hio (keeps_of_cells h1)
    exact ⟨hb₁, by rw [hu₁ _ (by simp), hv], keeps_of_cells h1, keeps_of_cells h1,
      PagedTip.Laws.Rest.refl w₁⟩
  · -- The drop of the page on the error path of the wait.
    obtain ⟨hb₁, -⟩ := Buf.frame hio (keeps_of_cells h1)
    show wp (core.marker.Destruct.drop_glue io) _ w₁
    refine wp_mono (Buf.wp_and (Buf.drop_bufs hb₁) (Buf.drop_bufs_stays io w₁ hb₁))
      (fun _ w₂ h2 => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
    obtain ⟨⟨hb₂, hk₂, hu₂⟩, hs₂⟩ := h2
    have hk₀ : Keeps (foot w hs) w w₁ := keeps_mono (keeps_of_cells h1) (fun _ h => h)
    have hu₀ := (Buf.frame (Buf.forget hio) hk₀).2
    have hks : Keeps (s.blob.strong.id :: ks) w₁ w₂ :=
      ⟨(Buf.CellsOut.of_stays hs₂).1, fun c hc => by
        rcases List.mem_cons.mp hc with rfl | hc
        · exact (Buf.CellsOut.of_stays hs₂).2 _ (by rw [h1]; exact hlt)
            (by rw [Buf.foot_of_cells h1]; exact hio_out)
        · exact (Buf.CellsOut.of_stays hs₂).2 _ (by rw [h1]; exact (hks c hc).1)
            (by rw [Buf.foot_of_cells h1]; exact (hks c hc).2)⟩
    refine ⟨hb₂, ⟨(spared_of_keeps hk₀).trans hk₂, fun x hx => (hu₂ x hx).trans (hu₀ x hx)⟩,
      ?_, PagedTip.Laws.Stays.rest hs₂⟩
    unfold Keeps at hks ⊢
    rw [h1] at hks
    exact hks
  · rw [hoff] at hv2 hcuts
    have hk2' := hkt hk2
    have hcnt : CountKept s w w2 := CountKept.of_cell h.inv.shape.tip.bufs hk2'
      (keeps_mono hks2 fun _ hc => by simp_all)
    have hks2' : Keeps ks w w2 := keeps_mono hks2 fun _ hc => List.mem_cons_of_mem _ hc
    cases sync with
    | false =>
      rw [written_unsync] at hrel2 ⊢
      have hc2 : ∀ c, Cuts f2 c →
          Torn g.f (cpOf s * (psOf s + 12)) (imgOf s (tipOf w s) s.durable_page_state) c := by
        intro c hc
        have := hcuts c hc
        rwa [show syncBit (optOf false) = false from syncBit_two] at this
      exact hok w2 { g with f := f2 } hb2 hk2 hks2' (h.inv_unsynced hk2' hcnt hh2 hrel2 hv2 hc2) rfl
        (h.data_wrote false hk2' hv2) (Nat.le_refl _)
        (fun hfull => by
          show AllFull (wrote s (tipOf w s) false) f2.visible
          rw [hv2]
          exact h.full_wrote _ false hfull)
        (h.pages_wrote hv2)
        ((hrel2.crashSafe_iff hh2.plain).mpr fun c hc => h.dur_torn (hc2 c hc))
    | true =>
      rw [written_sync] at hrel2 ⊢
      have hc2 : ∀ c, Cuts f2 c →
          Torn g.f (cpOf s * (psOf s + 12)) (imgOf s (tipOf w s) s.durable_page_state) c := by
        intro c hc
        have := hcuts c hc
        rw [show syncBit (optOf true) = true from syncBit_three] at this
        exact this.torn
      exact hok w2 _ hb2 hk2 hks2' (h.inv_synced hk2' hcnt hh2 hrel2 hv2) rfl
        (h.data_wrote true hk2' hv2)
        (h.synced_wrote f2)
        (fun hfull => by
          show AllFull (wrote s (tipOf w s) true) f2.visible
          rw [hv2]
          exact h.full_wrote _ true hfull)
        (h.pages_wrote hv2)
        ((hrel2.crashSafe_iff hh2.plain).mpr fun c hc => h.dur_torn (hc2 c hc))

end step

/-! ## The flush -/

section flush

variable {Phase : Type}

/--
`flush_internal` with less than one page buffered keeps the invariant of the writer, for
every sync state, ghost and write option (writer.rs:907-1003), and leaves the handles the
caller holds next to the writer alone.

Premises: `Inv s w g`, `SmallTip s` (no full page is buffered), `Fits s` (the page stays
inside the file limit of the storage model), and the writer's handles and the other handles
`hs` are valid together (`hb`). Not covered: a flush with full pages.
Outcomes.
- ok: `flushPost` (Ok: `Inv` again with the same ghost after a flush without SYNC or without
  work, the visible file after a SYNC flush or after a started sync completed in the wait.
  Err: every crash state satisfies `crashOk` and nothing is pending). On both, the returned
  writer's handles and `hs` are valid together, `hs` are spared (`Spared`: their cells but
  shared counts are unchanged) and show the same bytes, and every cell of `w` keeps its slot: the
  page image reaches new cells only.
- panic: never. crash: at the wait or anywhere in the write, `crashOk` of the start.
- div: never.
-/
theorem flush_partial_wp (s : Writer Blob Phase) (w : World) (g : Ghost) (hinv : Inv s w g)
    (hsm : SmallTip s) (hfit : Fits s) (wpp sync : Bool) {hs : List Buf.Handle}
    (hb : Bufs w (handles s ++ hs)) {lent : List (Writer Blob Phase → M Unit)} :
    wp (Writer.flush_internal.closure_0 s wpp sync lent)
      { ok := fun x w' => (flushPost w s g wpp).ok x w' ∧ x.2.blob = s.blob ∧
          x.2.buffer = s.buffer ∧ Bufs w' (handles x.2 ++ hs) ∧ Spared hs w w' ∧
          Unmoved hs w w' ∧ Keeps (List.range w.cells.length) w w'
        panic := False
        crash := fun w' => crashOk s g w'
        div := False } w := by
  have hsh := hinv.shape
  have hlt := hsm.len_lt hsh
  unfold Writer.flush_internal.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, has_flush_work_eq s wpp hsh.ps_pos, pure_bind,
    M.unwinding_pure]
  cases hw : workB s wpp with
  | false =>
    simp only [Bool.false_eq_true, ite_false, wp_pure]
    refine ⟨⟨⟨g, hinv, rfl, rfl, Nat.le_refl _, fun h => h, fun _ _ => rfl⟩, rfl, rfl, rfl,
      rfl, fun hwpp => ?_, (fun hb => nomatch hb), hinv.crashOk⟩, trivial, trivial, hb,
      spared_refl _ _, fun _ _ => rfl, keeps_of_cells rfl⟩
    subst hwpp
    rw [workB_small hsh hsm, Bool.true_and] at hw
    exact flushed_of_clean hw
  | true =>
    rw [workB_small hsh hsm, Bool.and_eq_true] at hw
    obtain ⟨rfl, hd⟩ := hw
    obtain ⟨hpos, hdirty⟩ := dirtyB_small hsh hd
    simp only [ite_true, SyncState.wait_for_pending, pure_bind, wait_for_pending_eq,
      Future.await, M.unwinding_pure]
    rw [wp_bind, (waitPending_unwLe_nil _ _).wp_eq (waitPending_noPanic hinv.held hinv.rel)]
    refine PagedFoot.wp_cells (PagedFoot.within_waitPending_io (id := s.blob.val.id)
      (PagedFoot.tkOk_of_rel hinv.rel)) (wp_waitPending hinv.held hinv.rel _
      (fun w' hc _ => CrashSafe.file_mono (fun c hc' => Or.inl (hinv.dur c hc')) hc)
      (fun e w' hi' hh' hrel' hcl => ?_) (fun w1 f1 hh1 hrel1 hset hcl1 => ?_))
    · rw [Post.bind_ok]
      simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from]
      obtain ⟨hb', hu'⟩ := Buf.frame hb (keeps_of_cells hcl)
      exact ⟨⟨(hrel'.crashSafe_iff hh'.plain).mpr fun c hc => Or.inl (hinv.dur c hc), hi',
        (CountKept.of_cells hcl hinv.alive hinv.out).1⟩, hb',
        spared_of_keeps (keeps_of_cells hcl), fun x hx => hu' x (List.mem_append_right _ hx),
        keeps_of_cells hcl⟩
    · rw [Post.bind_ok]
      obtain ⟨g1, hr, hnm, hvis, hdur, hsl⟩ :=
        ready_after_wait hinv hsm hfit hpos hdirty hh1 hrel1 hset hcl1
      have hcr : ∀ {w' : World},
          CrashSafe (FileIn s.blob.val.id g1.nm (Dur (psOf s) g1)) w' → crashOk s g w' :=
        fun hc => by
          rw [hnm] at hc
          exact CrashSafe.file_mono hdur hc
      have hpsU : (⟨(WriterEnv.pageSizeOf s.cache_ref).val.toUInt64⟩ : Usize) = psU s := rfl
      have hne := psU_ne_zero s hsh.ps_pos
      have hdiv : Usize.div s.buffer.len (psU s) = pure (0 : Usize) := by
        rw [PagedTip.udiv _ _ (by rw [un_psU]; exact Nat.ne_of_gt hsh.ps_pos), un_psU,
          Nat.div_eq_of_lt hlt]
        rfl
      simp only [core.ops.try_trait.Try.branch, pure_bind, is_clean_eq, M.unwinding_pure]
      cases hc : cleanB (waited s.sync_state) <;>
        simp only [Bool.false_eq_true, ite_false, ite_true, WriterEnv.page_size, widen_usize_eq,
          pure_bind, PagedTip.len_eq, hpsU, hne, massert, Bool.not_false, hdiv, PathEnv.as_ref,
          M.unwinding_pure]
      all_goals (
        obtain ⟨hsh1, -⟩ := hsh.of_cells hcl1
        obtain ⟨hb1, hu1⟩ := Buf.frame hb (keeps_of_cells hcl1)
        have hti := hsh1.tip.with hb1
        refine PagedTip.Laws.wp_seq (PagedTip.Laws.drain_small_wp hti
          (by rw [hsh.tip_ps]; exact hlt)) ?_ False.elim (fun _ => False.elim) False.elim
        rintro ⟨d, b'⟩ w₂ ⟨hb', hb₂, hvd, hk₂, hu₂, hr₂, hS₂, hFd⟩
        dsimp only at hb' hb₂ hvd
        subst hb'
        obtain ⟨hti₂, hc₂, -⟩ := hti.frame hk₂
        refine M.wp_seq_unw (PagedTip.Laws.partial_spec hti₂) ?_
          (fun hp => by dsimp only at hp; rw [hsh.tip_ps] at hp; omega) (fun _ => False.elim)
          False.elim
        rintro t w₃ ⟨hw₃, -, rfl⟩
        subst w₃
        have hraw : core.slice.raw_len (PagedTip.Laws.content w₂ s.buffer) = s.buffer.len := by
          show uz (PagedTip.Laws.content w₂ s.buffer).size = _
          rw [hti₂.content_size, PagedTip.uz_un]
        refine M.wp_seq_unw (to_physical_pages_partial_wp _ d _ _ _ hb₂ hvd
          (by rw [hti₂.content_size]; exact hlt) (by rw [hraw]; exact hd)) ?_
          False.elim (fun _ => False.elim) False.elim
        rintro ⟨io, a⟩ w₄ ⟨ha, hb₄, hv₄, hk₄, hu₄, hr₄, hS₄, hF₄⟩
        dsimp only at ha hb₄ hv₄
        subst ha
        refine M.wp_seq_unw' (Buf.bufs_is_empty hb₄) ?_
        rintro e w₅ ⟨rfl, x, hx, rfl⟩
        rw [hv₄, Option.some.injEq] at hx
        subst hx
        have hle : (PagedTip.Laws.content w₂ s.buffer).size ≤ psOf s := by
          rw [hti₂.content_size]; exact Nat.le_of_lt hlt
        have himg : (pageImage (psOf s) (PagedTip.Laws.content w₂ s.buffer) (oldP
            (durOf s (waited s.sync_state)))).size ≠ 0 := by
          rw [pageImage_size _ _ _ hle]; omega
        simp only [durOf, hc, ite_true, ite_false, Bool.false_eq_true] at himg
        have hgt0 : Usize.gt (0 : Usize) 0 = false := by decide
        simp only [beq_iff_eq, himg, decide_false, Bool.false_eq_true, ite_false, hgt0,
          step_add, step_off s hfit, step_cp, widen_u64_eq, step_assert s hsh, beq_self_eq_true,
          ite_true, sync_eq, dont_cache_eq, sync_or_dont_cache, SyncState.write_at, write_at_eq,
          pure_bind, M.unwinding_pure]
        have hle' : (PagedTip.Laws.content w₂ s.buffer).size ≤
            (WriterEnv.pageSizeOf s.cache_ref).val.toNat := hle
        rw [pageImage_size _ _ _ hle']
        simp only [Nat.add_eq_zero_iff, show (12 : Nat) ≠ 0 by decide, and_false, ite_false]
        -- The tip's handles among those that stay valid across the write.
        have hown : ∀ x ∈ handles s, x ∈ (Buf.Handle.bufs s.buffer.«prefix» ::
            Buf.Handle.mut s.buffer.tail :: hs) := by
          intro x hx
          simp only [handles, List.mem_cons, List.not_mem_nil, or_false] at hx
          rcases hx with rfl | rfl <;> simp
        have hown' : ∀ x ∈ handles s, x ∈ (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
            Buf.Handle.mut s.buffer.tail :: hs) := fun x hx => List.mem_cons_of_mem _ (hown x hx)
        have hbw : Bufs w₅ (handles s) := by
          have h3 : Bufs w₅ ([Buf.Handle.bufs s.buffer.«prefix», Buf.Handle.mut s.buffer.tail]
              ++ hs) := Buf.forget (Buf.forget hb₄)
          exact PagedTip.Laws.forget_all (Buf.perm h3 List.perm_append_comm)
        have huw : Unmoved (handles s) w1 w₅ := fun x hx =>
          (hu₄ x (hown' x hx)).trans (hu₂ x (hown x hx))
        -- The run from the wait to the write changed no cell of `w1` and spared the tip, so
        -- the count cell of the blob is live, and the page handle does not reach it.
        have hSt := hS₂.step (Buf.FootFrom.nil _ w1 w₂) hS₄
        have hcntR : CountKept (waitedW s) w1 w₅ := CountKept.of_stays_spared
          hSt hsh1.tip.bufs
          ((spared_of_keeps (keeps_mono hk₂ (foot_mono hown))).trans (hk₄.mono hown'))
        have hlt₂ : s.blob.strong.id < w₂.cells.length := by
          obtain ⟨_, _, hh, -⟩ := hinv.alive
          exact Nat.lt_of_lt_of_le (by rw [hcl1]; exact lt_of_holds hh)
            (Buf.CellsOut.of_stays hS₂).1
        have hio5 : s.blob.strong.id ∉ foot w₅ [.bufs io] :=
          hF₄.not_mem (by rw [Buf.foot_nil]; exact List.not_mem_nil) hlt₂
        -- The page handle reaches new cells only, so the write keeps every cell of `w`.
        have hks5 : ∀ c ∈ List.range w.cells.length,
            c < w₅.cells.length ∧ c ∉ foot w₅ [.bufs io] := fun c hc => by
          have hc1 : c < w1.cells.length := by rw [hcl1]; exact List.mem_range.mp hc
          have hc2 : c < w₂.cells.length :=
            Nat.lt_of_lt_of_le hc1 (Buf.CellsOut.of_stays hS₂).1
          exact ⟨Nat.lt_of_lt_of_le hc1 (Buf.CellsOut.of_stays hSt).1,
            hF₄.not_mem (by rw [Buf.foot_nil]; exact List.not_mem_nil) hc2⟩
        have hkr0 : Keeps (List.range w.cells.length) w w₅ := by
          have hc := Buf.CellsOut.of_stays hSt
          rw [Buf.foot_nil] at hc
          refine ⟨by rw [← hcl1]; exact hc.1, fun i hi => ?_⟩
          rw [← hcl1]
          exact hc.2 i (by rw [hcl1]; exact List.mem_range.mp hi) (fun hm => nomatch hm)
        have hr5 : Ready (waitedW s) w₅ g1 := hr.move hbw huw (hr₂.trans hr₄) hcntR
        have htc : tipOf w₅ (waitedW s) = PagedTip.Laws.content w₂ s.buffer :=
          (hti₂.of_views (Buf.forget (Buf.forget hb₄)) (hu₄ _ (by simp))
            (hu₄ _ (by simp))).2
        have hvw : Buf.view w₅ (.bufs io) =
            some (imgOf (waitedW s) (tipOf w₅ (waitedW s)) (waitedW s).durable_page_state) := by
          rw [hv₄, htc]
          simp only [imgOf, waitedW, durOf, hc, ite_true, ite_false, Bool.false_eq_true]
          rfl
        -- The frame of the whole call, from the frame of the write.
        have hfr : ∀ {w' : World},
            Bufs w' (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
            Buf.Handle.mut s.buffer.tail :: hs) →
            Spared (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
              Buf.Handle.mut s.buffer.tail :: hs) w₅ w' →
            Unmoved (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
              Buf.Handle.mut s.buffer.tail :: hs) w₅ w' →
            Keeps (List.range w.cells.length) w₅ w' →
            Bufs w' (handles s ++ hs) ∧ Spared hs w w' ∧ Unmoved hs w w' ∧
              Keeps (List.range w.cells.length) w w' := by
          intro w' hb' hk' hu5 hkr
          have hm : ∀ x ∈ hs, x ∈ (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
              Buf.Handle.mut s.buffer.tail :: hs) := by intro x hx; simp [hx]
          have hm2 : ∀ x ∈ hs, x ∈ (Buf.Handle.bufs s.buffer.«prefix» ::
              Buf.Handle.mut s.buffer.tail :: hs) := by intro x hx; simp [hx]
          have hm3 : ∀ x ∈ hs, x ∈ handles s ++ hs := fun x hx => List.mem_append_right _ hx
          refine ⟨Buf.forget hb', ?_, fun x hx => ?_, Laws.keeps_trans' hkr0 hkr⟩
          · exact ((spared_of_keeps (Buf.keeps_trans_foot
              (keeps_mono (keeps_of_cells hcl1) (foot_mono hm3))
              (keeps_mono hk₂ (foot_mono hm2)))).trans (hk₄.mono hm)).trans (hk'.mono hm)
          · rw [hu5 x (hm x hx), hu₄ x (hm x hx), hu₂ x (hm2 x hx), hu1 x (hm3 x hx)]
        -- The empty chunk list `d` reaches new cells only, so its drop at the end of the
        -- flush keeps every cell of `w`.
        have hdn : ∀ c ∈ foot w₅ [.bufs d], w.cells.length ≤ c := fun c hc => by
          have he : foot w₅ [.bufs d] = foot w₂ [.bufs d] :=
            (hk₄.mono fun x hx => by simp at hx; simp [hx]).foot
              (PagedTip.Laws.bufs_sub hb₂ (by simp))
          rw [he] at hc
          rcases hFd c hc with h | h
          · rw [Buf.foot_nil] at h; exact absurd h List.not_mem_nil
          · rw [hcl1] at h; exact h
        have hdrop : ∀ {w' : World} {Q : Post Unit},
            Bufs w' (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
              Buf.Handle.mut s.buffer.tail :: hs) →
            Spared (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
              Buf.Handle.mut s.buffer.tail :: hs) w₅ w' →
            Keeps (List.range w.cells.length) w₅ w' →
            (∀ w'', Buf.Stays (foot w' [.bufs d]) w' w'' →
              Keeps (List.range w.cells.length) w' w'' → Bufs w'' (handles s ++ hs) →
              Spared (handles s ++ hs) w' w'' → Unmoved (handles s ++ hs) w' w'' →
              Q.ok () w'') →
            wp (core.mem.drop_glue d) Q w' := by
          intro w' Q hb' hk' hkr hQ
          refine wp_mono (Buf.wp_and (Buf.drop_bufs hb') (Buf.drop_bufs_stays d w' hb'))
            (fun _ w'' h => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
          obtain ⟨⟨hb'', hk'', hu''⟩, hs''⟩ := h
          have he : foot w' [.bufs d] = foot w₅ [.bufs d] :=
            (hk'.mono fun x hx => by simp at hx; simp [hx]).foot
              (PagedTip.Laws.bufs_sub hb₄ (by simp))
          have hN : w.cells.length ≤ w'.cells.length := Nat.le_trans hkr0.1 hkr.1
          have hkr' : Keeps (List.range w.cells.length) w' w'' :=
            ⟨hs''.2.2.2.2.2.2.2.2.2.1, fun c hc => hs''.2.2.2.2.2.2.2.2.2.2 c
              (Nat.lt_of_lt_of_le (List.mem_range.mp hc) hN) fun hm => by
                have h1 := hdn c (he ▸ hm)
                have h2 := List.mem_range.mp hc
                omega⟩
          exact hQ w'' hs'' hkr' hb'' hk'' hu''
        have hcN : s.blob.strong.id < w.cells.length := by
          obtain ⟨_, _, hh, -⟩ := hinv.alive
          exact lt_of_holds hh
        have hbw : Bufs w (handles s) := PagedTip.Laws.bufs_sub hb (List.sublist_append_left _ _)
        -- After the flush the tip reaches the cells it reached in `w`, all of them cells of
        -- `w`, so the drop of `d` keeps them and the count cell.
        have hkeep : ∀ {w2 w'' : World}, Keeps (List.range w.cells.length) w w2 →
            Keeps (List.range w.cells.length) w2 w'' → Keeps (foot w2 (handles s)) w2 w'' :=
          fun h1 h2 => by
            rw [Buf.foot_keeps hbw
              (keeps_mono h1 fun c hc => List.mem_range.mpr (Buf.foot_lt hbw c hc))]
            exact keeps_mono h2 fun c hc => List.mem_range.mpr (Buf.foot_lt hbw c hc)
        have hcount : ∀ {s' : Writer Blob Phase} {w2 w'' : World}, s'.blob = s.blob →
            handles s' = handles s → Keeps (List.range w.cells.length) w w2 →
            Keeps (List.range w.cells.length) w2 w'' → CountKept s' w2 w'' := by
          intro s' w2 w'' hbl hh h1 h2 ha ho
          refine ⟨alive_of_keeps ha (keeps_mono h2 (by rw [hbl]; simp [hcN])), ?_⟩
          rw [hh] at ho ⊢
          rw [Buf.foot_keeps (Buf.frame hbw (keeps_mono h1 fun c hc =>
            List.mem_range.mpr (Buf.foot_lt hbw c hc))).1 (hkeep h1 h2)]
          exact ho
        -- The data of a writer with the tip of `s` is read through the tip's handles.
        have hdat : ∀ {s' : Writer Blob Phase} {w2 w'' : World} {f : File},
            s'.buffer = s.buffer →
            Unmoved (handles s) w2 w'' → dataOf w'' s' f = dataOf w2 s' f := by
          intro s' w2 w'' f hbuf hu
          unfold dataOf tipOf PagedTip.Laws.content PagedTip.Laws.prefixBytes
            PagedTip.Laws.tailView
          rw [hbuf, hu (.bufs s.buffer.«prefix») (by simp [handles]),
            hu (.mut s.buffer.tail) (by simp [handles])]
        -- The frame of the whole call after the drop of `d`.
        have hfin : ∀ {w' w'' : World},
            Bufs w' (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
              Buf.Handle.mut s.buffer.tail :: hs) →
            Spared (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
              Buf.Handle.mut s.buffer.tail :: hs) w₅ w' →
            Unmoved (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
              Buf.Handle.mut s.buffer.tail :: hs) w₅ w' →
            Keeps (List.range w.cells.length) w₅ w' → Bufs w'' (handles s ++ hs) →
            Spared (handles s ++ hs) w' w'' → Unmoved (handles s ++ hs) w' w'' →
            Keeps (List.range w.cells.length) w' w'' →
            Bufs w'' (handles s ++ hs) ∧ Spared hs w w'' ∧ Unmoved hs w w'' ∧
              Keeps (List.range w.cells.length) w w'' := by
          intro w' w'' hb' hk' hu' hkr hb'' hk'' hu'' hkr'
          obtain ⟨-, h2, h3, h4⟩ := hfr hb' hk' hu' hkr
          exact ⟨hb'', h2.trans (hk''.mono fun x hx => List.mem_append_right _ hx),
            fun x hx => (hu'' x (List.mem_append_right _ hx)).trans (h3 x hx),
            Laws.keeps_trans' h4 hkr'⟩
        have htc2 : PagedTip.Laws.content w₅ s.buffer = PagedTip.Laws.content w₂ s.buffer := htc
        have ht1 : PagedTip.Laws.content w1 s.buffer = PagedTip.Laws.content w s.buffer :=
          (hinv.shape.of_cells hcl1).2
        have hd1 : dataOf w₅ (waitedW s) g1.f = dataOf w s g.f := by
          show payload (psOf s) g1.f.visible (cpOf s) ++ tipOf w₅ (waitedW s) = _
          rw [hvis, htc, hc₂, ht1]
          rfl
        have hf1 : AllFull s g.f.visible → AllFull (waitedW s) g1.f.visible := fun hfull => by
          rw [hvis]
          exact fun i hi => hfull i hi
        have hp1 : ∀ i, pageAt (psOf s) g1.f.visible i = pageAt (psOf s) g.f.visible i :=
          fun i => by rw [hvis]
        have hnl : (activeOf (newLen (PagedTip.Laws.content w₂ s.buffer))
            (Std.crc32 (PagedTip.Laws.content w₂ s.buffer))
            (durOf s (waited s.sync_state))).len.toNat
            = un s.buffer.len := by
          have := psOf_lt s
          rw [activeOf_len, newLen_toNat _ (by rw [hti₂.content_size]; omega), hti₂.content_size]
        simp only [durOf, hc, ite_true, ite_false, Bool.false_eq_true] at hnl
        cases sync
        · simp only [Bool.false_eq_true, ite_false]
          rw [wp_bind]
          refine hr5.wp_write false hb₄ hvw hio5 hks5 (fun x hx => hown' x hx) _
            (fun w' hc' => hcr hc') (fun e st' w' hb' hk' hu' hi hf hc' ha' hkr => ?_)
            (fun w2 g2 hb2 hk2 hkr2 hinv2 hnm2 hdata hsl2 hfull2 hpg2 hc2 => ?_)
          · rw [Post.bind_ok]
            simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
              core.convert.From.from]
            refine M.wp_unwinding _ _ _ _ (fun h => h)
              (hdrop hb' hk' hkr fun w'' hst hkr' hb'' hk'' hu'' => ?_)
            rw [Post.withOk_ok]
            exact ⟨⟨crashSafe_of_stays (hcr hc') hst, by rw [hst.2.1]; exact hi,
              alive_of_keeps ha' (keeps_mono hkr' (by simp [hcN]))⟩, hfin hb' hk' hu' hkr hb'' hk''
              hu'' hkr'⟩
          · rw [Post.bind_ok]
            simp only [core.ops.try_trait.Try.branch, pure_bind, M.unwinding_pure]
            rw [wp_bind]
            have hk2' := spared_of_keeps hk2
            refine M.wp_unwinding _ _ _ _ (fun h => h)
              (hdrop hb2 hk2' hkr2 fun w'' hst hkr' hb'' hk'' hu'' => ?_)
            rw [Post.bind_ok, wp_pure]
            have hkw2 := (hfr hb2 hk2' (Buf.frame (Buf.forget hb₄) hk2).2 hkr2).2.2.2
            have hinv3 := hinv2.frame (hkeep hkw2 hkr')
              (held_rest hinv2.held (PagedTip.Laws.Stays.rest hst))
              (syncRel_rest hinv2.rel (PagedTip.Laws.Stays.rest hst))
              (hcount rfl rfl hkw2 hkr')
            refine ⟨⟨⟨g2, hinv3.congr_state _ rfl rfl rfl rfl ?_ rfl ?_ ?_, hnm2.trans hnm,
              (hdat rfl fun x hx => hu'' x (List.mem_append_left _ hx)).trans (hdata.trans hd1),
              Nat.le_trans hsl hsl2, fun hfull => hfull2 (hf1 hfull),
              fun i hi => (hpg2 i hi).trans (hp1 i)⟩, rfl, rfl, rfl, rfl,
              fun _ _ => ⟨_, rfl, hnl⟩, fun hb => Bool.noConfusion hb,
              crashSafe_of_stays (hcr hc2) hst⟩, rfl, rfl,
                hfin hb2 hk2' (Buf.frame (Buf.forget hb₄) hk2).2 hkr2 hb'' hk'' hu'' hkr'⟩
            · simp only [wrote, newOf, waitedW, durOf, hc, tipOf, htc2, ite_true, ite_false,
                Bool.false_eq_true]
            · intro _
              simp only [wrote, newOf, waitedW, durOf, hc, tipOf, htc2, ite_true, ite_false,
                Bool.false_eq_true]
            · intro hn
              simp at hn
        · simp only [Bool.false_eq_true, ite_true]
          rw [wp_bind]
          refine hr5.wp_write true hb₄ hvw hio5 hks5 (fun x hx => hown' x hx) _
            (fun w' hc' => hcr hc') (fun e st' w' hb' hk' hu' hi hf hc' ha' hkr => ?_)
            (fun w2 g2 hb2 hk2 hkr2 hinv2 hnm2 hdata hsl2 hfull2 hpg2 hc2 => ?_)
          · rw [Post.bind_ok]
            simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
              core.convert.From.from]
            refine M.wp_unwinding _ _ _ _ (fun h => h)
              (hdrop hb' hk' hkr fun w'' hst hkr' hb'' hk'' hu'' => ?_)
            rw [Post.withOk_ok]
            exact ⟨⟨crashSafe_of_stays (hcr hc') hst, by rw [hst.2.1]; exact hi,
              alive_of_keeps ha' (keeps_mono hkr' (by simp [hcN]))⟩, hfin hb' hk' hu' hkr hb'' hk''
              hu'' hkr'⟩
          · rw [Post.bind_ok]
            simp only [core.ops.try_trait.Try.branch, pure_bind, M.unwinding_pure]
            rw [wp_bind]
            have hk2' := spared_of_keeps hk2
            refine M.wp_unwinding _ _ _ _ (fun h => h)
              (hdrop hb2 hk2' hkr2 fun w'' hst hkr' hb'' hk'' hu'' => ?_)
            rw [Post.bind_ok, wp_pure]
            have hkw2 := (hfr hb2 hk2' (Buf.frame (Buf.forget hb₄) hk2).2 hkr2).2.2.2
            have hinv3 := hinv2.frame (hkeep hkw2 hkr')
              (held_rest hinv2.held (PagedTip.Laws.Stays.rest hst))
              (syncRel_rest hinv2.rel (PagedTip.Laws.Stays.rest hst))
              (hcount rfl rfl hkw2 hkr')
            refine ⟨⟨⟨g2, hinv3.congr_state _ rfl rfl rfl rfl ?_ rfl ?_ ?_, hnm2.trans hnm,
              (hdat rfl fun x hx => hu'' x (List.mem_append_left _ hx)).trans (hdata.trans hd1),
              Nat.le_trans hsl hsl2, fun hfull => hfull2 (hf1 hfull),
              fun i hi => (hpg2 i hi).trans (hp1 i)⟩, rfl, rfl, rfl, rfl,
              fun _ _ => ⟨_, rfl, hnl⟩, fun _ => rfl,
              crashSafe_of_stays (hcr hc2) hst⟩, rfl, rfl,
                hfin hb2 hk2' (Buf.frame (Buf.forget hb₄) hk2).2 hkr2 hb'' hk'' hu'' hkr'⟩
            · simp only [wrote, newOf, waitedW, durOf, hc, tipOf, htc2, ite_true, ite_false,
                Bool.false_eq_true]
            · intro _
              simp only [wrote, newOf, waitedW, durOf, hc, tipOf, htc2, ite_true, ite_false,
                Bool.false_eq_true]
            · intro hn
              simp at hn
)

/--
`flush_internal` with less than one page buffered keeps the invariant of the writer, for
every sync state, ghost and write option (writer.rs:907-1003).

Ok: `Inv` holds again (same ghost after a flush without SYNC or without work, the visible
file after a SYNC flush or after a started sync completed in the wait), with the facts of
`flushPost`. Error or crash, at the wait or anywhere in the write: every crash state
satisfies `Dur` of the starting ghost, or `Dur` of the visible file at the start when a
started sync completed in the wait. It never panics and ends.

Hypotheses: `Inv s w g`, `SmallTip s` (no full page is buffered), `Fits s` (the page stays
inside the file limit of the storage model). Not covered: a flush with full pages.
-/
theorem flush_partial_spec (s : Writer Blob Phase) (w : World) (g : Ghost) (hinv : Inv s w g)
    (hsm : SmallTip s) (hfit : Fits s) (wpp sync : Bool)
    {lent : List (Writer Blob Phase → M Unit)} :
    wp (Writer.flush_internal.closure_0 s wpp sync lent) (flushPost w s g wpp) w :=
  wp_mono (flush_partial_wp s w g hinv hsm hfit wpp sync (hs := []) hinv.shape.tip.bufs)
    (fun _ _ h => h.1) id (fun _ h => h) id

/--
The flush of a tip of less than one page changes no cell of the world it starts in: on every
return the cells of `w` keep their slots and the writer holds the same blob and the same tip
buffer, whose handles are valid, next to `flushPost`. So a count cell outside the writer, such
as the `Arc` of another blob, keeps its count. Premises as in `flush_partial_spec`. Panic and
divergence: never. Crash: `crashOk` of the start.
-/
theorem flush_partial_keeps (s : Writer Blob Phase) (w : World) (g : Ghost) (hinv : Inv s w g)
    (hsm : SmallTip s) (hfit : Fits s) (wpp sync : Bool)
    {lent : List (Writer Blob Phase → M Unit)} :
    wp (Writer.flush_internal.closure_0 s wpp sync lent)
      { ok := fun x w' => (flushPost w s g wpp).ok x w' ∧ x.2.blob = s.blob ∧
          x.2.buffer = s.buffer ∧ Bufs w' (handles x.2) ∧ Keeps (List.range w.cells.length) w w'
        panic := False
        crash := fun w' => crashOk s g w'
        div := False } w :=
  wp_mono (flush_partial_wp s w g hinv hsm hfit wpp sync (hs := []) hinv.shape.tip.bufs)
    (fun _ _ h => ⟨h.1, h.2.1, h.2.2.1, by simpa using h.2.2.2.1, h.2.2.2.2.2.2⟩) id
    (fun _ h => h) id

end flush

section contract

variable {Phase : Type}

/-- The flush of a tip of less than one page meets the contract `FlushSpec`. -/
theorem flush_small_spec : FlushSpec (Phase := Phase) SmallTip := by
  intro s w g hinv hfit hsm wpp sync lent
  refine wp_mono (flush_partial_spec s w g hinv hsm hfit wpp sync (lent := lent))
    (fun x w' hx => ?_) id
    (fun _ h => h) id
  obtain ⟨r, s1⟩ := x
  cases r with
  | Err e => exact hx
  | Ok b =>
    obtain ⟨hg, hblob, hcache, hbuf, hcp, hfl, hcl, hck⟩ := hx
    exact ⟨hg, hblob, hcache, sizeOf_congr hcp hcache hbuf, hfl, hcl, hck⟩

end contract

end Commonware.Proofs.PagedInv


