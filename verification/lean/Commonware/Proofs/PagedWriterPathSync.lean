import Commonware.Proofs.PagedWriterPathFlushLaws

/-!
# `Writer::sync`, `start_sync` and `wait_for_sync` keep the invariant of the paged writer

Proofs about the extracted `sync`, `start_sync` and `wait_for_sync` of
`runtime/src/utils/buffer/paged/writer.rs`, for a tip buffer of less than one page.

```text
 sync            flush_internal(true, true)
                   Err        drop the writer, return the error
                   Ok(true)   the SYNC write made everything durable: done
                   Ok(false)  nothing to write: SyncState::sync, then
                              durable_page_state := partial_page_state
 start_sync      flush_internal(true, false), then SyncState::start_sync (never fails)
 wait_for_sync   SyncState::wait_for_pending, the writer is dropped on an error
```

An error path drops the writer: the destructor of the blob handle runs (`BlobDropSafe`),
then the one of the cache reference (`PathEnv.drop_cache`).
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedTip (un uz)

/-! ## `sync` as an equation -/

section eqn

variable {Phase : Type} [core.marker.Destruct Blob]

/-- What `Writer::sync` does (writer.rs:1297-1311). The future owns the writer: a drop of it
before its first poll drops the writer. At an await the writer is lent to the callee, which
holds it there: a drop drops the writer as the callee left it (`lent` of the callee). -/
def syncW (s : Writer Blob Phase) : M (RRes (Writer Blob Phase)) :=
  M.onDrop (core.mem.drop_glue s) do
  let x ← Writer.flush_internal.closure_0 s true true [fun s' => core.mem.drop_glue s']
  match x.1 with
  | .Err e => do
    core.mem.drop_glue x.2
    pure (.Err e)
  | .Ok true => pure (.Ok x.2)
  | .Ok false => do
    let y ← syncSt x.2.sync_state x.2.blob
      [fun st => core.mem.drop_glue { x.2 with sync_state := st }]
    match y.1 with
    | .Err e => do
      core.mem.drop_glue { x.2 with sync_state := y.2 }
      pure (.Err e)
    | .Ok _ => pure (.Ok { x.2 with
        sync_state := y.2
        durable_page_state := x.2.partial_page_state })

/-- The generated `sync` is `syncW`. No hypotheses. -/
theorem sync_writer_eq (s : Writer Blob Phase) : Writer.sync.closure_0 s = syncW s := by
  unfold Writer.sync.closure_0 syncW
  simp only [M.onDrops_pure_bind, M.onDrops_singleton, M.onDrop_pure_bind,
    Writer.flush_internal, pure_bind, Future.await, M.unwinding_pure]
  congr 2
  funext x
  obtain ⟨r, s1⟩ := x
  cases r with
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, core.mem.drop_glue_if]
  | Ok b =>
    cases b with
    | true => simp [core.ops.try_trait.Try.branch, core.mem.drop_glue_if]
    | false =>
      simp only [core.ops.try_trait.Try.branch, pure_bind, Bool.false_eq_true, ite_false,
        SyncState.sync, sync_state_eq, Future.await, M.unwinding_pure]
      congr 1
      funext y
      obtain ⟨r2, st2⟩ := y
      cases r2 <;> simp [core.ops.try_trait.Try.branch,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        core.mem.drop_glue_if]

end eqn

/-! ## Helpers: stable facts and the drop of a writer -/

section helpers

/-- A fresh, well formed world stays so wherever a computation stops, so a proof of a normal
return may use both. -/
theorem wp_stable2 {α : Type} {m : M α} {Q : Post α} {w : World} (hf : w.Fresh)
    (hwf : w.disk.WellFormed)
    (hq : wp m { ok := fun a w' => w'.Fresh → w'.disk.WellFormed → Q.ok a w',
                 panic := Q.panic, crash := Q.crash, div := Q.div } w) : wp m Q w :=
  wp_mono (wp_with_stable stable_wellFormed hwf (wp_with_stable stable_fresh hf hq))
    (fun _ _ h => h.1.1 h.1.2 h.2) id (fun _ h => h.1.1) id

variable {Phase : Type} [core.marker.Destruct Blob]

omit [core.marker.Destruct Blob] in
/-- The durable length of the ghost of a `Clean` state is everything that was flushed. -/
theorem syncedLen_cleanGhost (s : Writer Blob Phase) (f : File) (nm : BlobName) :
    syncedLen (psOf s) (cleanGhost s f nm) = cpOf s * psOf s + partLen s := by
  cases hp : s.partial_page_state <;> simp [syncedLen, cleanGhost, partLen, hp]

end helpers

/-! ## `sync` -/

section sync

variable {Phase : Type} [core.marker.Destruct Blob]

/-- What `Writer::sync` leaves of the cells of the world `w` it starts in. Ok: no cell of
`w` changed and the writer keeps its tip buffer. Err: the writer was dropped, and of the
cells of `w` only the count cell of the blob's `Arc` and the cells of the tip buffer
changed. -/
def syncCells (w : World) (s : Writer Blob Phase) (r : RRes (Writer Blob Phase))
    (w' : World) : Prop :=
  match r with
  | .Ok s' => Buf.CellsOut [] w w' ∧ s'.buffer = s.buffer
  | .Err _ => Buf.CellsOut (s.blob.strong.id :: Buf.foot w (handles s)) w w'

/--
`Writer::sync` with less than one page buffered meets its contract `syncPost`
(writer.rs:1297-1311) and leaves the cells as `syncCells` says.

Premises: `hdrop` (`BlobDropSafe`, the destructor of the blob handle, run on the error
paths), and per call `Inv`, `Fits`, `SmallTip`. A tip buffer with a full page is not covered.

Outcomes.
- Ok: the invariant holds again, the state is `Clean`, every buffered byte reached the blob,
  the logical bytes are the same, the durable length did not drop and `AllFull` is kept. No
  cell of the start changed and the tip buffer is the same.
  Err (the writer is dropped): `crashOk` of the starting ghost, and of the cells of the
  start only the count cell and the cells of the tip buffer changed.
- Panic: never.
- Crash at any await: `crashOk` of the starting ghost.
- Divergence: never.
-/
theorem sync_cells_spec (hdrop : BlobDropSafe) (s : Writer Blob Phase) (w : World) (g : Ghost)
    (hinv : Inv s w g) (hfit : Fits s) (hsm : SmallTip s) :
    wp (Writer.sync.closure_0 s)
      { ok := fun r w' => (syncPost w s g).ok r w' ∧ syncCells w s r w'
        panic := False
        crash := (syncPost w s g).crash
        div := False } w := by
  rw [sync_writer_eq]
  unfold syncW
  rw [wp_onDrop, wp_bind]
  refine wp_stable2 hinv.held.fresh hinv.held.wf ?_
  refine wp_mono (flush_partial_keeps s w g hinv hsm hfit true true)
    (fun x w' hx hf' hwf' => ?_) id (fun _ h => h) id
  obtain ⟨r, s1⟩ := x
  obtain ⟨hx, hblob0, hbuf0, hbw0, hkr⟩ := hx
  have hc0 : Buf.CellsOut [] w w' := ⟨hkr.1, fun c hc _ => hkr.2 c (List.mem_range.mpr hc)⟩
  -- The writer after the flush holds the tip of `s`, which reaches the cells it reached in `w`.
  have hh1 : handles s1 = handles s := by unfold handles; rw [hbuf0]
  have hfe : ∀ {w₁ : World}, w₁.cells = w'.cells →
      Buf.foot w₁ (handles s1) = Buf.foot w (handles s) := fun h => by
    rw [hh1, Buf.foot_of_cells h]; exact foot_handles_keeps hinv.shape.tip.bufs hkr
  have hcnt : ∀ {w₁ w₂ : World}, Buf.CellsOut [] w w₁ → w₁.cells = w'.cells →
      Buf.CellsOut (s1.blob.strong.id :: Buf.foot w₁ (handles s1)) w₁ w₂ →
      Buf.CellsOut (s.blob.strong.id :: Buf.foot w (handles s)) w w₂ :=
    fun h₁ he h₂ => (h₁.mono fun _ h => absurd h List.not_mem_nil).trans
      (by rw [hfe he, hblob0] at h₂; exact h₂) fun _ _ h => h
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    obtain ⟨hc, hi, ha⟩ := hx
    show wp (core.mem.drop_glue s1 >>= fun _ => pure (core.result.Result.Err e)) _ w'
    rw [wp_bind]
    exact wp_drop_writer hdrop s1 hi hf' hwf' hc ha hbw0
      (by rw [hfe rfl, hblob0]; exact hinv.out) _
      (fun w'' h hc'' => by rw [Post.bind_ok, wp_pure]; exact ⟨h, hcnt hc0 rfl hc''⟩)
      (fun _ h => h)
  | Ok b =>
    obtain ⟨⟨g', hinv', hnm, hdata, hsl, hfull', hpg'⟩, hblob, hcache, hbuf, hcp, hfl, hcl,
      hck⟩ := hx
    have hblob' : s1.blob = s.blob := hblob
    have hcache' : s1.cache_ref = s.cache_ref := hcache
    have hbuf' : s1.buffer = s.buffer := hbuf
    have hsize : sizeOf s1 = sizeOf s := sizeOf_congr hcp hcache hbuf
    cases b with
    | true =>
      show wp (pure (core.result.Result.Ok s1)) _ w'
      rw [wp_pure]
      exact ⟨⟨⟨g', hinv', hnm, hdata, hsl, hfull', hpg'⟩, hcl rfl, hfl rfl, hblob', hcache',
        hsize⟩, hc0, hbuf'⟩
    | false =>
      have hck' : CrashSafe (FileIn s1.blob.val.id g'.nm fun c =>
          Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) w' := by
        rw [hblob', hnm]
        exact hck
      have hcuts := (hinv'.rel.crashSafe_iff hinv'.held.plain).mp hck'
      have hsub : ∀ {w'' : World}, CrashSafe (FileIn s1.blob.val.id g'.nm (Cuts g'.f)) w'' →
          crashOk s g w'' := fun h => by
        have h2 := CrashSafe.file_mono hcuts h
        rw [hblob', hnm] at h2
        exact h2
      show wp (syncSt s1.sync_state s1.blob _ >>= _) _ w'
      rw [wp_bind]
      refine M.UnwLe.wp_of (syncSt_unwLe _ _ _) (syncSt_noPanic hinv'.held hinv'.rel) ?_
      refine wp_stable2 hf' hwf' ?_
      refine PagedFoot.wp_cells (PagedFoot.within_syncSt_io (PagedFoot.tkOk_of_rel hinv'.rel))
        (wp_syncSt hinv'.held hinv'.rel _ (fun _ h _ => hsub h)
        (fun e st' w'' hi _ h hcl2 hf2 hwf2 => ?_) (fun w'' f'' hh'' hrel'' hv _ hcl _ _ => ?_))
      · rw [Post.bind_ok]
        show wp (core.mem.drop_glue { s1 with sync_state := st' } >>=
          fun _ => pure (core.result.Result.Err e)) _ w''
        rw [wp_bind]
        exact wp_drop_writer hdrop _ hi hf2 hwf2 (hsub h)
          (CountKept.of_cells hcl2 hinv'.alive hinv'.out).1
          (Buf.frame hinv'.shape.tip.bufs (Buf.keeps_of_cells hcl2)).1
          (CountKept.of_cells hcl2 hinv'.alive hinv'.out).2 _
          (fun w3 h3 hc3 => by
            rw [Post.bind_ok, wp_pure]
            exact ⟨h3, hcnt (hc0.trans (Buf.CellsOut.of_cells hcl2) fun _ _ h => h) hcl2 hc3⟩)
          (fun _ h3 => h3)
      · rw [Post.bind_ok]
        show wp (pure (core.result.Result.Ok { s1 with
          sync_state := .Clean
          durable_page_state := s1.partial_page_state })) _ w''
        rw [wp_pure]
        obtain ⟨hs1, ht⟩ := hinv'.shape.of_cells hcl
        obtain ⟨ha2, ho2⟩ := CountKept.of_cells hcl hinv'.alive hinv'.out
        have hs2 : Shape ({ s1 with sync_state := .Clean
                                    durable_page_state := s1.partial_page_state } :
            Writer Blob Phase) w'' :=
          ⟨hs1.ps_pos, hs1.tip, hs1.tip_ps, hs1.tip_off, fun hp => hp⟩
        have hv2 : Vis ({ s1 with sync_state := .Clean
                                  durable_page_state := s1.partial_page_state } :
            Writer Blob Phase) (tipOf w'' s1) f''.visible := by
          rw [hv, ht]
          exact ⟨hinv'.vis.size, hinv'.vis.part⟩
        refine ⟨⟨⟨_, Inv.of_clean hh'' hrel'' rfl hs2 hv2 ha2 ho2, hnm, ?_, ?_, fun hfull => ?_,
          fun i hi => ?_⟩, rfl, hfl rfl, hblob', hcache', hsize⟩,
          hc0.trans (Buf.CellsOut.of_cells hcl) (fun _ _ h => h), hbuf'⟩
        · show payload (psOf s1) f''.visible (cpOf s1) ++ tipOf w'' s1 = _
          rw [hv, ht]
          exact hdata
        · rw [syncedLen_cleanGhost]
          exact Nat.le_trans hsl hinv'.synced_le
        · have h1 := hfull' hfull
          show AllFull _ f''.visible
          rw [hv]
          exact fun i hi => h1 i hi
        · show pageAt (psOf s) f''.visible i = _
          rw [hv]
          exact hpg' i hi

/-- `Writer::sync` with less than one page buffered meets its contract `SyncSpec`
(`sync_cells_spec` without the cells). -/
theorem sync_spec (hdrop : BlobDropSafe) : SyncSpec (Phase := Phase) SmallTip :=
  fun s w g hinv hfit hsm => wp_mono (sync_cells_spec hdrop s w g hinv hfit hsm)
    (fun _ _ h => h.1) id (fun _ h => h) id

end sync

/-! ## `start_sync` and `wait_for_sync` as equations -/

section eqn2

variable {Phase : Type} [core.marker.Destruct Blob]

/-- What `Writer::start_sync` does (writer.rs:1319-1324). The future owns the writer: a drop
of it before its first poll drops the writer. At an await the writer is lent to the callee: a
drop drops the writer as the callee left it (`lent` of the callee). -/
def startSyncW (s : Writer Blob Phase) :
    M (RRes (Writer Blob Phase × commonware_runtime.utils.handle.Handle Unit)) :=
  M.onDrop (core.mem.drop_glue s) do
  let x ← Writer.flush_internal.closure_0 s true false [fun s' => core.mem.drop_glue s']
  match x.1 with
  | .Err e => do
    core.mem.drop_glue x.2
    pure (.Err e)
  | .Ok _ => do
    let y ← startSyncSt x.2.sync_state x.2.blob
      [fun st => core.mem.drop_glue { x.2 with sync_state := st }]
    pure (.Ok ({ x.2 with sync_state := y.2 }, y.1))

/-- The generated `start_sync` is `startSyncW`. No hypotheses. -/
theorem start_sync_writer_eq (s : Writer Blob Phase) :
    Writer.start_sync.closure_0 s = startSyncW s := by
  unfold Writer.start_sync.closure_0 startSyncW
  simp only [M.onDrops_pure_bind, M.onDrops_singleton, M.onDrop_pure_bind,
    Writer.flush_internal, pure_bind, Future.await, M.unwinding_pure]
  congr 2
  funext x
  obtain ⟨r, s1⟩ := x
  cases r with
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from]
  | Ok b =>
    simp only [core.ops.try_trait.Try.branch, pure_bind, SyncState.start_sync,
      start_sync_state_eq, Future.await, M.unwinding_pure]

/-- What `Writer::wait_for_sync` does (writer.rs:1422-1425). The future owns the writer: a drop
of it before its first poll drops the writer. During the wait the sync state is lent to
`wait_for_pending`: a drop drops the writer with the state the wait left (`lent`). -/
def waitSyncW (s : Writer Blob Phase) : M (RRes (Writer Blob Phase)) :=
  M.onDrop (core.mem.drop_glue s) do
  let x ← waitPending s.sync_state [fun st => core.mem.drop_glue { s with sync_state := st }]
  match x.1 with
  | .Err e => do
    core.mem.drop_glue { s with sync_state := x.2 }
    pure (.Err e)
  | .Ok _ => pure (.Ok { s with sync_state := x.2 })

/-- The generated `wait_for_sync` is `waitSyncW`. No hypotheses. -/
theorem wait_for_sync_writer_eq (s : Writer Blob Phase) :
    Writer.wait_for_sync.closure_0 s = waitSyncW s := by
  unfold Writer.wait_for_sync.closure_0 waitSyncW
  simp only [M.onDrops_pure_bind, M.onDrops_singleton, M.onDrop_pure_bind,
    SyncState.wait_for_pending, pure_bind, wait_for_pending_eq, Future.await, M.unwinding_pure]
  congr 2
  funext x
  obtain ⟨r, st⟩ := x
  cases r <;> simp [core.ops.try_trait.Try.branch,
    core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, M.unwinding_pure]

end eqn2

/-! ## The invariant under a change of the sync state -/

section state

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/--
The invariant after a step that changed only the sync state and left the file as it is, such
as `SyncState::start_sync`. If the new state is `Clean` the ghost is the visible file, else
it is the old ghost. `hmono`: a `Clean` state stays `Clean`.
-/
theorem Inv.with_state (h : Inv s w g) {w2 : World} {st' : SyncState}
    (hh : Held s.blob.val.id g.f g.nm w2) (hrel : SyncRel s.blob.val.id g.f w2 st')
    (hmono : s.sync_state = .Clean → st' = .Clean) (hcl : w2.cells = w.cells) :
    ∃ g2, Inv { s with sync_state := st' } w2 g2 ∧ g2.nm = g.nm ∧ g2.f = g.f ∧
      syncedLen (psOf s) g ≤ syncedLen (psOf s) g2 := by
  obtain ⟨hs1, ht⟩ := h.shape.of_cells hcl
  obtain ⟨ha2, ho2⟩ := CountKept.of_cells hcl h.alive h.out
  have ht' : tipOf w2 ({ s with sync_state := st' } : Writer Blob Phase) = tipOf w s := ht
  have hs2 : Shape ({ s with sync_state := st' } : Writer Blob Phase) w2 :=
    ⟨hs1.ps_pos, hs1.tip, hs1.tip_ps, hs1.tip_off, hs1.ds_none⟩
  have hv2 : Vis ({ s with sync_state := st' } : Writer Blob Phase)
      (tipOf w2 ({ s with sync_state := st' } : Writer Blob Phase)) g.f.visible := by
    rw [ht']
    exact ⟨h.vis.size, h.vis.part⟩
  cases hcl : cleanB st' with
  | true =>
    refine ⟨_, Inv.of_clean hh hrel hcl hs2 hv2 ha2 ho2, rfl, rfl, ?_⟩
    exact Nat.le_trans h.synced_le (Nat.le_of_eq (syncedLen_cleanGhost _ _ _).symm)
  | false =>
    have hcs : cleanB s.sync_state = false := by
      cases hc0 : cleanB s.sync_state with
      | false => rfl
      | true =>
        rw [hmono (cleanB_eq hc0)] at hcl
        cases hcl
    exact ⟨g, ⟨hh, hrel, hs2, hv2, h.K_le, h.snap_eq, h.dur, by rw [ht']; exact h.dur_part,
      fun _ => h.ds_dirty hcs, fun hc => absurd hc (by rw [hcl]; simp), ha2, ho2⟩, rfl, rfl,
      Nat.le_refl _⟩

/--
The invariant after an Ok `wait_for_pending`. From `Clean` or `Dirty` the ghost is the old
one on the settled file. From `Pending` the started sync completed and the ghost is the
visible file. A crash content that satisfies `Dur` of the new ghost satisfies `Dur` of the
old one or of the visible file at the start, and the durable length did not drop.
-/
theorem Inv.after_wait (hinv : Inv s w g) {w1 : World} {f1 : File}
    (hh1 : Held s.blob.val.id f1 g.nm w1)
    (hrel1 : SyncRel s.blob.val.id f1 w1 (waited s.sync_state))
    (hset : Settled g.f f1) (hcl : w1.cells = w.cells) :
    ∃ g1, Inv { s with sync_state := waited s.sync_state } w1 g1 ∧ g1.nm = g.nm ∧
      g1.f.visible = g.f.visible ∧
      (∀ c, Dur (psOf s) g1 c →
        Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) ∧
      syncedLen (psOf s) g ≤ syncedLen (psOf s) g1 := by
  by_cases hpend : ∃ c, s.sync_state = .Pending c
  · obtain ⟨c, hst⟩ := hpend
    have hcl' : cleanB (waited s.sync_state) = true := by rw [hst]; rfl
    obtain ⟨hs1, ht⟩ := hinv.shape.of_cells hcl
    obtain ⟨ha1, ho1⟩ := CountKept.of_cells hcl hinv.alive hinv.out
    have hv : Vis ({ s with sync_state := waited s.sync_state } : Writer Blob Phase)
        (tipOf w1 ({ s with sync_state := waited s.sync_state } : Writer Blob Phase))
        f1.visible := by
      show Vis _ (tipOf w1 s) _
      rw [hset.1, ht]
      exact ⟨hinv.vis.size, hinv.vis.part⟩
    refine ⟨_, Inv.of_clean hh1 hrel1 hcl' ⟨hinv.shape.ps_pos, hs1.tip,
      hinv.shape.tip_ps, hinv.shape.tip_off, hinv.shape.ds_none⟩ hv ha1 ho1, rfl, hset.1,
      fun c hc => Or.inr ?_, ?_⟩
    · refine hc.congr rfl hset.1.symm ?_
      show s.partial_page_state.map _ = s.partial_page_state.map _
      rw [hset.1]
      rfl
    · exact Nat.le_trans hinv.synced_le (Nat.le_of_eq (syncedLen_cleanGhost _ _ _).symm)
  · have hw : waited s.sync_state = s.sync_state := by
      cases hst : s.sync_state with
      | Clean => rfl
      | Dirty => rfl
      | Pending c => exact absurd ⟨c, hst⟩ hpend
    have hrel0 : SyncRel s.blob.val.id f1 w1 s.sync_state := by
      rw [hw] at hrel1
      exact hrel1
    exact ⟨_, (hinv.settled hh1 hrel0 hset hcl).congr_state _ rfl rfl rfl rfl rfl hw
      (fun _ => rfl) hinv.shape.ds_none, rfl, hset.1,
      fun c hc => Or.inl (hc.congr rfl rfl rfl), Nat.le_refl _⟩

end state

/-! ## `start_sync` -/

section startSync

variable {Phase : Type} [core.marker.Destruct Blob]

/--
The postcondition of `Writer::start_sync` started with ghost `g`. Ok: the invariant holds
for some ghost of the same blob, every buffered byte reached the blob, the handle is the one
of the new sync state (`HandleOf`, so `wp_completion` says what its await does), the writer
holds the same logical bytes, the durable length did not drop and the pages below
`current_page` keep their bytes (so `AllFull` is kept). No cell of `w` changed. Error or crash:
`crashOk`.
-/
def startSyncPost (w : World) (s : Writer Blob Phase) (g : Ghost) :
    Post (RRes (Writer Blob Phase × commonware_runtime.utils.handle.Handle Unit)) where
  ok r w' :=
    match r with
    | .Ok x =>
      (∃ g', Inv x.1 w' g' ∧ g'.nm = g.nm ∧ dataOf w' x.1 g'.f = dataOf w s g.f ∧
        syncedLen (psOf s) g ≤ syncedLen (psOf x.1) g' ∧
        (AllFull s g.f.visible → AllFull x.1 g'.f.visible) ∧
        ∀ i, i < cpOf s → pageAt (psOf s) g'.f.visible i = pageAt (psOf s) g.f.visible i) ∧
        Flushed x.1 ∧ HandleOf x.2 x.1.sync_state ∧ x.1.blob = s.blob ∧
        x.1.cache_ref = s.cache_ref ∧ sizeOf x.1 = sizeOf s ∧ crashOk s g w' ∧
        Buf.CellsOut [] w w'
    | .Err _ => crashOk s g w'
  panic := False
  crash w' := crashOk s g w'
  div := False

/--
`Writer::start_sync` with less than one page buffered keeps the invariant
(writer.rs:1319-1324): it flushes without SYNC, then starts a blob sync or returns a handle
of the one in flight.

Premises: `hdrop` (`BlobDropSafe`), `Inv`, `Fits`, `SmallTip`. Not covered: a tip buffer
with a full page, and what other tasks do while the sync is in flight.

Outcomes: see `startSyncPost`. It never panics and ends.
-/
theorem start_sync_spec (hdrop : BlobDropSafe) (s : Writer Blob Phase) (w : World) (g : Ghost)
    (hinv : Inv s w g) (hfit : Fits s) (hsm : SmallTip s) :
    wp (Writer.start_sync.closure_0 s) (startSyncPost w s g) w := by
  rw [start_sync_writer_eq]
  unfold startSyncW
  rw [wp_onDrop, wp_bind]
  refine wp_stable2 hinv.held.fresh hinv.held.wf ?_
  refine wp_mono (Buf.wp_and (flush_small_spec s w g hinv hfit hsm true false _)
    (flush_partial_keeps s w g hinv hsm hfit true false))
    (fun x w' hx hf' hwf' => ?_) (fun h => h.1) (fun _ h => h.1) (fun h => h.1)
  obtain ⟨r, s1⟩ := x
  obtain ⟨hx, -, hblob0, hbuf0, hbw0, hkr⟩ := hx
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    obtain ⟨hc, hi, ha⟩ := hx
    have hh1 : handles s1 = handles s := by unfold handles; rw [hbuf0]
    show wp (core.mem.drop_glue s1 >>= fun _ => pure (core.result.Result.Err e)) _ w'
    rw [wp_bind]
    exact wp_drop_writer hdrop s1 hi hf' hwf' hc ha hbw0
      (by rw [hh1, foot_handles_keeps hinv.shape.tip.bufs hkr, hblob0]; exact hinv.out) _
      (fun w'' h _ => by rw [Post.bind_ok, wp_pure]; exact h) (fun _ h => h)
  | Ok b =>
    obtain ⟨⟨g', hinv', hnm, hdata, hsl, hfull', hpg'⟩, hblob, hcache, hsize, hfl, _,
      hck⟩ := hx
    have hblob' : s1.blob = s.blob := hblob
    have hcache' : s1.cache_ref = s.cache_ref := hcache
    have hsize : sizeOf s1 = sizeOf s := hsize
    have hck' : CrashSafe (FileIn s1.blob.val.id g'.nm fun c =>
        Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) w' := by
      rw [hblob', hnm]
      exact hck
    have hcuts := (hinv'.rel.crashSafe_iff hinv'.held.plain).mp hck'
    show wp (startSyncSt s1.sync_state s1.blob _ >>= _) _ w'
    rw [wp_bind]
    refine M.UnwLe.wp_of (startSyncSt_unwLe _ _ _) (startSyncSt_noPanic hinv'.held hinv'.rel) ?_
    refine PagedFoot.wp_cells (PagedFoot.within_startSyncSt_io _)
      (wp_startSyncSt hinv'.held hinv'.rel _ (fun w'' h st' hh'' hrel'' hho hmono hcl => ?_))
    rw [Post.bind_ok, wp_pure]
    obtain ⟨g2, hinv2, hnm2, hf2, hsl2⟩ := hinv'.with_state hh'' hrel'' hmono hcl
    have hc2 : crashOk s g w'' := by
      have h2 := (hrel''.crashSafe_iff hh''.plain).mpr hcuts
      rw [hblob', hnm] at h2
      exact h2
    have hc0 : Buf.CellsOut [] w w' := ⟨hkr.1, fun c hc _ => hkr.2 c (List.mem_range.mpr hc)⟩
    refine ⟨⟨g2, hinv2, hnm2.trans hnm, ?_, Nat.le_trans hsl hsl2, fun hfull => ?_,
      fun i hi => ?_⟩, hfl rfl, hho, hblob', hcache', hsize, hc2,
      hc0.trans (Buf.CellsOut.of_cells hcl) fun _ _ h => h⟩
    · show payload (psOf s1) g2.f.visible (cpOf s1) ++ tipOf w'' s1 = _
      rw [hf2, (hinv'.shape.of_cells hcl).2]
      exact hdata
    · have h1 := hfull' hfull
      show AllFull _ g2.f.visible
      rw [hf2]
      exact fun i hi => h1 i hi
    · rw [hf2]
      exact hpg' i hi

end startSync

/-! ## `wait_for_sync` -/

section waitSync

variable {Phase : Type} [core.marker.Destruct Blob]

/--
The postcondition of `Writer::wait_for_sync` started with ghost `g`. Ok: only the sync state
changed, to `waited` (a `Pending` state became `Clean`), the invariant holds for some ghost
of the same blob, the writer holds the same logical bytes, the durable length did not drop
and the pages below `current_page` keep their bytes (so `AllFull` is kept), and no cell of `w`
changed. Error (the writer is dropped) or crash: `crashOk`.
-/
def waitSyncPost (w : World) (s : Writer Blob Phase) (g : Ghost) :
    Post (RRes (Writer Blob Phase)) where
  ok r w' :=
    match r with
    | .Ok s' =>
      s' = { s with sync_state := waited s.sync_state } ∧
        (∃ g', Inv s' w' g' ∧ g'.nm = g.nm ∧ dataOf w' s' g'.f = dataOf w s g.f ∧
          syncedLen (psOf s) g ≤ syncedLen (psOf s') g' ∧
          (AllFull s g.f.visible → AllFull s' g'.f.visible) ∧
          ∀ i, i < cpOf s → pageAt (psOf s) g'.f.visible i = pageAt (psOf s) g.f.visible i) ∧
        crashOk s g w' ∧ Buf.CellsOut [] w w'
    | .Err _ => crashOk s g w'
  panic := False
  crash w' := crashOk s g w'
  div := False

/--
`Writer::wait_for_sync` keeps the invariant (writer.rs:1422-1425), for every tip size: it
awaits a started sync and touches nothing else. See `waitSyncPost`. It never panics.

Hypotheses: `BlobDropSafe`, `Inv`. Not covered: what other tasks do meanwhile.
-/
theorem wait_for_sync_spec (hdrop : BlobDropSafe) (s : Writer Blob Phase) (w : World)
    (g : Ghost) (hinv : Inv s w g) :
    wp (Writer.wait_for_sync.closure_0 s) (waitSyncPost w s g) w := by
  rw [wait_for_sync_writer_eq]
  unfold waitSyncW
  rw [wp_onDrop, wp_bind,
    (waitPending_unwLe_nil _ _).wp_eq (waitPending_noPanic hinv.held hinv.rel)]
  refine PagedFoot.wp_cells (PagedFoot.within_waitPending_io (id := s.blob.val.id)
    (PagedFoot.tkOk_of_rel hinv.rel)) (wp_waitPending hinv.held hinv.rel _
    (fun w' hc _ => CrashSafe.file_mono (fun c hc' => Or.inl (hinv.dur c hc')) hc)
    (fun e w' hi' hh' hrel' hcl' => ?_) (fun w1 f1 hh1 hrel1 hset hcl => ?_))
  · rw [Post.bind_ok]
    show wp (core.mem.drop_glue { s with sync_state := s.sync_state } >>=
      fun _ => pure (core.result.Result.Err e)) _ w'
    rw [wp_bind]
    exact wp_drop_writer hdrop _ hi' hh'.fresh hh'.wf
      ((hrel'.crashSafe_iff hh'.plain).mpr fun c hc => Or.inl (hinv.dur c hc))
      (CountKept.of_cells hcl' hinv.alive hinv.out).1
      (Buf.frame hinv.shape.tip.bufs (Buf.keeps_of_cells hcl')).1
      (CountKept.of_cells hcl' hinv.alive hinv.out).2 _
      (fun w'' h _ => by rw [Post.bind_ok, wp_pure]; exact h) (fun _ h => h)
  · rw [Post.bind_ok]
    show wp (pure (core.result.Result.Ok { s with sync_state := waited s.sync_state })) _ w1
    rw [wp_pure]
    obtain ⟨g1, hinv1, hnm, hvis, _, hsl⟩ := hinv.after_wait hh1 hrel1 hset hcl
    refine ⟨rfl, ⟨g1, hinv1, hnm, ?_, hsl, fun hfull => ?_, fun i _ => by rw [hvis]⟩,
      (hrel1.crashSafe_iff hh1.plain).mpr fun c hc => Or.inl (hinv.dur c (hset.2 c hc)),
      Buf.CellsOut.of_cells hcl⟩
    · show payload (psOf s) g1.f.visible (cpOf s) ++ tipOf w1 s = _
      rw [hvis, (hinv.shape.of_cells hcl).2]
      rfl
    · show AllFull _ g1.f.visible
      rw [hvis]
      exact fun i hi => hfull i hi

end waitSync
end Commonware.Proofs.PagedInv
