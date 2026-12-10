import Commonware.Proofs.PagedSnapshot
import Commonware.Proofs.PagedRealHealthy
import Commonware.Std.HandleLaws

/-!
# Awaiting the handle that start_sync or seal returns

`Writer::start_sync`: "Awaiting the returned [Handle] waits for the same durability guarantee as
[Self::sync] for the state flushed by this call." `Writer::seal`: "Returns an immutable Sealed read
handle plus a completion handle for the started sync. ... Durability isn't guaranteed until the
sync handle completes." From a writer that stands for a view, `start_sync` or `seal`, then an
await of the handle it returns (`Spec.startAwait`, `Spec.sealAwait`): Ok of the await makes every
byte of the view durable, an error or a crash keeps the synced bytes, and no call panics or
diverges (`startAwait_clause`, `sealAwait_clause`).

```text
 start_sync leaves   the handle it returns        the await
 Clean               ready with Ok                Ok after the budget check: every byte was
                                                  already durable
 Pending c           a handle of c                the wait of the started sync. Ok: the log
                                                  is durable, every byte with it. An error or
                                                  a crash: the file as it was
 Dirty               never (start_sync starts a sync on a Dirty state)
```

`seal` waits for a started sync, then runs `start_sync` and returns its handle, so both handles
are the handle of the state `start_sync` leaves (`PagedSnapshot.seal_erase`). The await reads the
disk, the requests in flight and their replies only. `seal` drops the writer before it returns:
its await runs in a world that is the world `start_sync` returned in outside buffer memory
(`Rest`), where the file and the sync are as they were (`await_live`).

On a healthy run (no storage request fails, the process is not killed), from a writer with no
failed sync, both calls and the await return Ok (`startAwait_healthy_clause`,
`sealAwait_healthy_clause`): the handle is ready with Ok, or the wait of a sync that completes.
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.Metadata.Real (bytesAt)
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedClient (Live Recoverable livePost)
open Commonware.Proofs.PagedSession (validData)
open Commonware.Proofs.PagedJournal (IsPre synced)
open Commonware.Proofs.PagedTip.Laws (Rest)
open commonware_runtime.utils.buffer (SyncState)

/-! ## The file of a blob outside buffer memory -/

/-- A world that is `w` outside buffer memory holds the plain handle that `w` holds. -/
theorem held_rest {id : Nat} {f : File} {nm : BlobName} {w w' : World} (h : Held id f nm w)
    (hr : Rest w w') : Held id f nm w' := by
  obtain ⟨hd, hp, hdn, hn, -, -, -⟩ := hr
  refine ⟨⟨?_, ?_⟩, ?_, ?_⟩
  · rw [hdn, hn]
    exact h.fresh.done
  · rw [hp, hn]
    exact h.fresh.pending
  · rw [hd]
    exact h.wf
  · rw [hd]
    exact h.plain

/-- A world that is `w` outside buffer memory relates a sync state to the file as `w` does. -/
theorem syncRel_rest {id : Nat} {f : File} {st : SyncState} {w w' : World}
    (h : SyncRel id f w st) (hr : Rest w w') : SyncRel id f w' st := by
  obtain ⟨-, hp, hdn, -, -, -, -⟩ := hr
  have hrep : ∀ t, w'.reply? t = w.reply? t := fun t => by
    unfold World.reply?
    rw [hdn]
  cases h with
  | clean hi hl => exact .clean (hp.trans hi) hl
  | dirty hi => exact .dirty (hp.trans hi)
  | busy t hb hn => exact .busy t (hp.trans hb) ((hrep t).trans hn)
  | done t r hi hr' hne hok => exact .done t r (hp.trans hi) ((hrep t).trans hr') hne hok

/-- Moving the oracle on keeps the world outside buffer memory. -/
theorem rest_skip (w : World) (n : Nat) : Rest w (w.skip n) :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_add_right _ _⟩

/-- A world with other cells is the world outside buffer memory, both ways. -/
theorem rest_cells (v : World) (c : List CellSlot) :
    Rest v { v with cells := c } ∧ Rest { v with cells := c } v :=
  ⟨⟨rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _⟩,
    ⟨rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _⟩⟩

/-- Every crash state of a world where writer `s` keeps its invariant with ghost `g` recovers
bytes that start with any prefix `T` of the synced bytes of `g`. -/
theorem keeps_of_inv {s : Writer Blob Append} {w : World} {g : Ghost} {nm : BlobName} {T : Bytes}
    (hi : Inv s w g) (hnm : g.nm = nm) (hpos : 0 < psOf s) (hfull : AllFull s g.f.visible)
    (hT : IsPre T (synced (psOf s) g)) : CrashSafe (Keeps validData nm (psOf s) T) w := by
  have h0 := (PagedAlways.safeAt_of_inv hi).2
  unfold PagedAlways.okI at h0
  have h1 : CrashSafe (Recoverable s.blob.val.id g.nm (psOf s) T) w :=
    CrashSafe.file_mono (fun c hc => (PagedJournal.Inv.prefixHeld hi hfull hc).pre hT) h0
  rw [hnm] at h1
  exact keeps_of_recoverable hi.held.wf hpos h1

/-! ## The await of the handle of a sync state -/

/--
The await of the handle `hd` of the sync state of a writer `s` that stands for the bytes `A`
with the synced bytes `S` in world `w`, run in a world `w0` that is `w` outside buffer memory:
`w` itself, or a world that dropped the writer since, as `seal` does.

Premises: `Live s w nm A S`, every buffered byte reached the blob (`Flushed`), `hd` is the
handle of the sync state of `s` (`HandleOf`): what `start_sync` returns.
Outcomes. Ok: every crash state recovers bytes that start with `A`. Err (the started sync
failed) and crash: they start with `S`. Panic, divergence: never. Each part speaks of a world
whose disk is well formed.
-/
theorem await_live {s : Writer Blob Append} {hd : commonware_runtime.utils.handle.Handle Unit}
    {w w0 : World} {nm : BlobName} {A S : Bytes} (h : Live s w nm A S) (hfl : Flushed s)
    (hho : HandleOf hd s.sync_state) (hr : Rest w w0) :
    wp (commonware_runtime.utils.handle.Handle.await hd)
      (awaitPost validData ⟨nm, psOf s, A, S⟩) w0 := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hpos : 0 < psOf s := live_ps_pos h
  have hkS := PagedSync.Laws.crashSafe_rest (keeps_of_inv hi hnm hpos hfull hS) hr
  cases hst : s.sync_state with
  | Dirty =>
    rw [hst] at hho
    exact (hho : False).elim
  | Clean =>
    rw [hst] at hho
    have hx : hd = ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩ := hho
    rw [hx]
    have hAll : IsPre A (synced (psOf s) g) := by
      rw [PagedClient.synced_clean hi (by rw [hst]; rfl) hfl, hA]
      exact PagedJournal.IsPre.refl _
    have hkA := PagedSync.Laws.crashSafe_rest (keeps_of_inv hi hnm hpos hfull hAll) hr
    exact commonware_runtime.utils.handle.Handle.wp_await_ready_of
      (fun _ _ => ⟨hkS, fun _ => hkA⟩) (fun _ _ => hkS)
  | Pending c =>
    rw [hst] at hho
    have hx : hd = ⟨c._0.fut⟩ := hho
    rw [hx, commonware_runtime.utils.handle.Handle.await_mk]
    obtain ⟨t, rfl⟩ := PagedFoot.tkOk_of_rel hi.rel c hst
    have hrel : SyncRel s.blob.val.id g.f w (.Pending (completionOf t)) := hst ▸ hi.rel

    -- A crash state of a cut of the file keeps the synced bytes.
    have hcut : ∀ v, v.disk.WellFormed →
        CrashSafe (FileIn s.blob.val.id g.nm (Cuts g.f)) v →
        CrashSafe (Keeps validData nm (psOf s) S) v := fun v hwf hc => by
      have h1 : CrashSafe (Recoverable s.blob.val.id g.nm (psOf s) S) v :=
        CrashSafe.file_mono (fun c hc' =>
          (PagedJournal.Inv.prefixHeld hi hfull (Or.inl (hi.dur c hc'))).pre hS) hc
      rw [hnm] at h1
      exact keeps_of_recoverable hwf hpos h1
    refine PagedFoot.wp_cells (PagedFoot.within_completion_io (id := s.blob.val.id) t) ?_
    refine wp_completion (held_rest hi.held hr) (syncRel_rest hrel hr) _
      (fun v hc _ hwf => hcut v hwf hc)
      (fun e v _ hh hrel' _ hwf => ⟨hcut v hwf ((hrel'.crashSafe_iff hh.plain).mpr
        fun _ hc => hc), fun h => nomatch h⟩)
      (fun v f' hp hh _ hlog hd _ hwf => ?_)

    -- Ok: the log is durable. The writer, had it awaited the sync itself, would be Clean and
    -- hold every byte: its invariant in the world of the await with the cells of `w`.
    have hset : Settled g.f f' := ⟨by rw [File.visible, hlog, ← hd]; rfl, fun c hc => by
      rw [(cuts_of_log_nil hlog c).mp hc, hd]
      exact Cuts.visible g.f⟩
    obtain ⟨hto, hfrom⟩ := rest_cells v w.cells
    have hrel1 : SyncRel s.blob.val.id f' { v with cells := w.cells } (waited s.sync_state) := by
      rw [hst]
      exact syncRel_rest (.clean hp (by simp [hlog])) hto
    obtain ⟨g1, hinv1, hnm1, hvis, -, -⟩ := hi.after_wait (held_rest hh hto) hrel1 hset rfl
    have hd1 : dataOf { v with cells := w.cells } (s.withSyncState (waited s.sync_state)) g1.f =
        A := by
      show dataOf { v with cells := w.cells } s g1.f = _
      unfold dataOf
      rw [hvis, (hi.shape.of_cells (w' := { v with cells := w.cells }) rfl).2]
      exact hA
    have hAll : IsPre A (synced (psOf (s.withSyncState (waited s.sync_state))) g1) := by
      rw [PagedClient.synced_clean hinv1 (by rw [hst]; rfl) hfl, hd1]
      exact PagedJournal.IsPre.refl _
    have hfull1 : AllFull (s.withSyncState (waited s.sync_state)) g1.f.visible := by
      show AllFull s g1.f.visible
      rw [hvis]
      exact hfull
    have hk1 : CrashSafe (Keeps validData nm (psOf (s.withSyncState (waited s.sync_state))) S)
        { v with cells := w.cells } :=
      keeps_of_inv hinv1 (hnm1.trans hnm) hpos hfull1 (h.isPre.trans hAll)
    have hk2 : CrashSafe (Keeps validData nm (psOf (s.withSyncState (waited s.sync_state))) A)
        { v with cells := w.cells } :=
      keeps_of_inv hinv1 (hnm1.trans hnm) hpos hfull1 hAll
    exact ⟨PagedSync.Laws.crashSafe_rest hk1 hfrom,
      fun _ => PagedSync.Laws.crashSafe_rest hk2 hfrom⟩

/-- `Writer::start_sync` of a live writer (`PagedClient.live_start_sync`), with what the await of
its handle needs: every buffered byte reached the blob, and the handle is the handle of the sync
state of the writer it returns. -/
theorem live_start_sync_handle {s : Writer Blob Append} {w : World} {nm : BlobName}
    {A S : Bytes} (h : Live s w nm A S) :
    wp (Writer.start_sync.closure_0 s)
      (livePost s.blob.val.id nm (psOf s) S fun x w' => Live x.1 w' nm A S ∧
        x.1.blob = s.blob ∧ x.1.cache_ref = s.cache_ref ∧ Flushed x.1 ∧
        HandleOf x.2 x.1.sync_state) w := by
  obtain ⟨g, hi, -, -, -, -⟩ := h.inv
  refine wp_mono (Buf.wp_and (PagedClient.live_start_sync h).1
    (PagedInv.start_sync_spec blobDropSafe_close s w g hi h.fits h.small))
    (fun r w' hr => ?_) (fun hp => hp.1) (fun _ hc => hc.1) (fun hd => hd.1)
  cases r with
  | Err e => exact hr.1
  | Ok x =>
    obtain ⟨⟨hl, hb, hcr⟩, -, hfl, hho, -⟩ := hr
    exact ⟨hl, hb, hcr, hfl, hho⟩

/-! ## The clauses -/

/-- `Writer::start_sync`, then an await of the handle it returns, from a writer that stands for
view `a`. Ok of the await: every crash state recovers bytes that start with all the bytes of
`a`. An error of either call, and a crash: they start with the synced bytes. Never a panic,
never divergence. -/
theorem startAwait_clause (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    wp (Spec.startAwait realOps s) (awaitPost validData a) w := by
  obtain ⟨hl, hps⟩ := h
  have hpos : 0 < psOf s := live_ps_pos hl
  unfold Spec.startAwait
  show wp (Writer.start_sync.closure_0 s >>= _) _ w
  rw [wp_bind]
  refine wp_mono (live_start_sync_handle hl) (fun r w' hr => ?_) (fun h => h.elim)
    (fun w' hc hwf => hps ▸ keeps_of_recoverable hwf hpos hc) (fun h => h.elim)
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    show wp (pure (core.result.Result.Err e)) _ w'
    rw [wp_pure]
    exact fun hwf => ⟨hps ▸ keeps_of_recoverable hwf hpos hr, fun h => nomatch h⟩
  | Ok x =>
    obtain ⟨hl', -, hcr, hfl, hho⟩ := hr
    show wp (commonware_runtime.utils.handle.Handle.await x.2) _ w'
    have hps' : psOf x.1 = a.ps := by
      rw [← hps]
      unfold psOf
      rw [hcr]
    have h' := await_live hl' hfl hho (Rest.refl w')
    rw [hps'] at h'
    exact h'

/-- `Writer::seal`, then an await of the handle it returns, from a writer that stands for view
`a`. Ok of the await: every crash state recovers bytes that start with all the bytes of `a`.
An error of either call, and a crash: they start with the synced bytes. Never a panic, never
divergence. -/
theorem sealAwait_clause (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    wp (Spec.sealAwait realOps s) (awaitPost validData a) w := by
  obtain ⟨hl, hps⟩ := h
  have hpos : 0 < psOf s := live_ps_pos hl
  have hkS : ∀ v, v.disk.WellFormed →
      CrashSafe (Recoverable s.blob.val.id a.name (psOf s) a.synced) v →
      CrashSafe (Keeps validData a.name a.ps a.synced) v :=
    fun v hwf hv => hps ▸ keeps_of_recoverable hwf hpos hv
  unfold Spec.sealAwait
  show wp (Writer_Append.seal.closure_0 s >>= _) _ w
  rw [wp_bind, wp_congr_erase (PagedSnapshot.seal_erase s), wp_bind]

  -- wait_for_sync: the writer keeps its bytes and its synced bytes.
  refine wp_mono (PagedClient.live_wait_for_sync hl).1 (fun r w1 hr => ?_) (fun h => h.elim)
    (fun w1 hc hwf => hkS w1 hwf hc) (fun h => h.elim)
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    show wp (pure (core.result.Result.Err e)) _ w1
    rw [wp_pure, Post.bind_ok]
    show wp (pure (core.result.Result.Err e)) _ w1
    rw [wp_pure]
    exact fun hwf => ⟨hkS w1 hwf hr, fun h => nomatch h⟩
  | Ok s1 =>
    obtain ⟨hl1, rfl⟩ := hr
    show wp (Writer.start_sync.closure_0 _ >>= PagedSnapshot.sealTailK) _ w1
    rw [wp_bind]

    -- start_sync: the writer it returns and the handle of its sync state.
    refine wp_mono (live_start_sync_handle hl1) (fun r2 w2 hr2 => ?_) (fun h => h.elim)
      (fun w2 hc hwf => hkS w2 hwf hc) (fun h => h.elim)
    rw [Post.bind_ok]
    cases r2 with
    | Err e =>
      show wp (pure (core.result.Result.Err e)) _ w2
      rw [wp_pure, Post.bind_ok]
      show wp (pure (core.result.Result.Err e)) _ w2
      rw [wp_pure]
      exact fun hwf => ⟨hkS w2 hwf hr2, fun h => nomatch h⟩
    | Ok x =>
      obtain ⟨s2, hd⟩ := x
      obtain ⟨hl2, hb2, hcr2, hfl, hho⟩ := hr2
      have hps2 : psOf s2 = a.ps := by
        rw [← hps]
        unfold psOf
        rw [hcr2]
      have hsafe2 : CrashSafe (Recoverable s.blob.val.id a.name (psOf s) a.synced) w2 := by
        have h0 := hl2.safeAt.2
        rw [hb2] at h0
        rw [← hps2.trans hps.symm]
        exact h0

      -- The sealed handle and the writer's drop, then the await of the same handle.
      refine wp_mono (PagedSnapshot.live_seal_tail hl2) (fun r3 w3 hr3 => ?_) (fun h => h.elim)
        (fun w3 hc hwf => hkS w3 hwf (PagedSync.Laws.crashSafe_rest hsafe2 hc.1))
        (fun h => h.elim)
      obtain ⟨hrest, x, rfl, -⟩ := hr3
      rw [Post.bind_ok]
      show wp (commonware_runtime.utils.handle.Handle.await hd) _ w3
      have h' := await_live hl2 hfl hho hrest
      rw [hps2] at h'
      exact h'

/-! ## The handles on a healthy run -/

/-- The await of the handle of the sync state of a live writer, on a healthy run, in a world
that is the writer's world outside buffer memory: Ok. Premises: `Live s w nm A S`, `hd` is the
handle of the sync state of `s`, a reply stored for its ticket is Ok (`NoFailSt`), `Rest w w0`.
Outcomes: Ok on a healthy run. Err, panic, crash, divergence: never there. -/
theorem await_live_wph {s : Writer Blob Append} {hd : commonware_runtime.utils.handle.Handle Unit}
    {w w0 : World} {nm : BlobName} {A S : Bytes} (h : Live s w nm A S)
    (hho : HandleOf hd s.sync_state) (hnf : NoFailSt s.sync_state w) (hr : Rest w w0) :
    wph (commonware_runtime.utils.handle.Handle.await hd) (okWith fun _ _ => True) w0 := by
  obtain ⟨g, hi, -, -, -, -⟩ := h.inv
  have hrep : ∀ t, w0.reply? t = w.reply? t := fun t => by
    obtain ⟨-, -, hdn, -, -, -, -⟩ := hr
    unfold World.reply?
    rw [hdn]
  have he : (commonware_runtime.utils.handle.Handle.await
      ⟨M.onDrop (pure ()) hd.fut⟩).erase =
      (commonware_runtime.utils.handle.Handle.await hd).erase := by
    simp only [commonware_runtime.utils.handle.Handle.await_mk, M.erase_onDrop]
    rfl
  refine (wph_congr_erase he _ _).mp (wph_mono (PagedSync.wph_await_handle hho
    (held_rest hi.held hr) (syncRel_rest hi.rel hr)
    fun t r ht hrt => hnf t r ht (by rw [← hrep]; exact hrt))
    (fun r _ hok => ⟨(), hok, trivial⟩) id (fun _ h => h) id)

/-- `Writer::start_sync`, then the await of the handle it returns, on a healthy run, from a
writer with no failed sync: Ok. -/
theorem startAwait_healthy_clause (a : View) (s : Writer Blob Append) (w : World)
    (h : RealUnfailed a s w) :
    wph (Spec.startAwait realOps s) (okWith fun _ _ => True) w := by
  obtain ⟨⟨hl, -⟩, hnf, -⟩ := h
  obtain ⟨g, hi, -, -, -, -⟩ := hl.inv
  unfold Spec.startAwait
  show wph (Writer.start_sync.closure_0 s >>= _) _ w
  refine wph_bind (wph_mono (wph_and_wp (live_start_sync_handle hl)
    (PagedInv.wph_start_sync s g hi hl.small hl.fits hnf)) (fun r w' hr => ?_)
    (fun h => h.2) (fun _ h => h.2) (fun h => h.2))
  obtain ⟨hr1, x, rfl, hnf'⟩ := hr
  obtain ⟨hl', -, -, -, hho⟩ := hr1
  dsimp only [Post.bindH]
  exact await_live_wph hl' hho hnf' (Rest.refl w')

/-- `Writer::seal`, then the await of the handle it returns, on a healthy run, from a writer
with no failed sync: Ok. The seal waits for a started sync, starts one and seals the tail
(`PagedSnapshot.seal_erase`), as `wph_seal` follows it, and its handle is the handle of the
sync it started. -/
theorem sealAwait_healthy_clause (a : View) (s : Writer Blob Append) (w : World)
    (h : RealUnfailed a s w) :
    wph (Spec.sealAwait realOps s) (okWith fun _ _ => True) w := by
  obtain ⟨⟨hl, -⟩, hnf, hso⟩ := h
  obtain ⟨g, hi, -⟩ := hl.inv
  unfold Spec.sealAwait
  show wph (Writer_Append.seal.closure_0 s >>= _) _ w
  refine wph_bind ((wph_congr_erase (PagedSnapshot.seal_erase s) _ _).mpr ?_)

  -- wait_for_sync: Ok, and no failure stored.
  have hw := Buf.wp_and (PagedClient.live_wait_for_sync hl).1
    (PagedInv.wait_for_sync_spec PagedInv.blobDropSafe_close s w g hi)
  refine wph_bind (wph_mono (wph_and_wp hw (PagedInv.wph_wait_for_sync s hi.held hi.rel hnf))
    (fun r w1 hr => ?_) (fun h => h.2) (fun _ h => h.2.elim) (fun h => h.2))
  obtain ⟨⟨hr1, hr3⟩, rfl⟩ := hr
  obtain ⟨h1, -⟩ := hr1
  obtain ⟨-, -, -, hc1⟩ := hr3
  have hso1 := hso.of_cellsOut hc1 List.not_mem_nil
  obtain ⟨g1, hi1, -⟩ := h1.inv
  dsimp only [Post.bindH]

  -- start_sync: Ok, the handle of the sync state it leaves, and no failure stored.
  have hs := Buf.wp_and (live_start_sync_handle h1)
    (PagedInv.start_sync_spec PagedInv.blobDropSafe_close _ w1 g1 hi1 h1.fits h1.small)
  refine wph_bind (wph_mono (wph_and_wp hs
    (PagedInv.wph_start_sync _ g1 hi1 h1.small h1.fits (noFailSt_waited _ _)))
    (fun r2 w2 hr => ?_) (fun h => h.2) (fun _ h => h.2.elim) (fun h => h.2))
  obtain ⟨⟨hr1', hr3'⟩, ⟨s2, hd⟩, rfl, hnf2⟩ := hr
  obtain ⟨h2, hb2, -, -, hho⟩ := hr1'
  obtain ⟨-, -, -, -, -, -, -, hc2⟩ := hr3'
  have hso2 : Sole s2 w2 := (hso1.of_cellsOut hc2 List.not_mem_nil).of_blob hb2
  dsimp only [Post.bindH]

  -- The sealed handle, then the await of the same handle.
  refine wph_of_wp (wp_mono (PagedSnapshot.live_seal_tail h2) (fun r w3 hr => ?_) id
    (fun w' hc => hso2.not_countOver hc.2) id)
  obtain ⟨hrest, x, rfl, -⟩ := hr
  dsimp only [Post.bindH]
  exact await_live_wph h2 hho hnf2 hrest

end Commonware.Proofs.Interface.Paged.Real
