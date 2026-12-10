import Commonware.Proofs.PagedRealClauses
import Commonware.Std.HandleLaws

/-!
# Awaiting the handle that start_sync returns

`Writer::start_sync`: "Awaiting the returned [Handle] waits for the same durability guarantee as
[Self::sync] for the state flushed by this call." From a writer that stands for a view,
`start_sync` and then an await of the handle it returns (`Spec.startAwait`): Ok of the await
makes every byte of the view durable, an error or a crash keeps the synced bytes, and neither
call panics or diverges (`startAwait_clause`).

```text
 start_sync leaves   the handle it returns        the await
 Clean               ready with Ok                Ok after the budget check: every byte was
                                                  already durable
 Pending c           a handle of c                the wait of the started sync. Ok: the log
                                                  is durable, every byte with it. An error or
                                                  a crash: the file as it was
 Dirty               never (start_sync starts a sync on a Dirty state)
```
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.Metadata.Real (bytesAt)
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedClient (Live Recoverable)
open Commonware.Proofs.PagedSession (validData)
open Commonware.Proofs.PagedJournal (IsPre synced)
open commonware_runtime.utils.buffer (SyncState)

/-- Every crash state of a world where writer `s` keeps its invariant with ghost `g` recovers
bytes that start with any prefix `T` of the synced bytes of `g`. -/
theorem keeps_of_inv {s : Writer Blob Append} {w : World} {g : Ghost} {a : View} {T : Bytes}
    (hi : Inv s w g) (hnm : g.nm = a.name) (hps : psOf s = a.ps) (hpos : 0 < a.ps)
    (hfull : AllFull s g.f.visible) (hT : IsPre T (synced (psOf s) g)) :
    CrashSafe (Keeps validData a.name a.ps T) w := by
  have h0 := (PagedAlways.safeAt_of_inv hi).2
  unfold PagedAlways.okI at h0
  have h1 : CrashSafe (Recoverable s.blob.val.id g.nm (psOf s) T) w :=
    CrashSafe.file_mono (fun c hc => (PagedJournal.Inv.prefixHeld hi hfull hc).pre hT) h0
  rw [hnm, hps] at h1
  exact keeps_of_recoverable hi.held.wf hpos h1

/-- `Writer::start_sync`, then an await of the handle it returns, from a writer that stands for
view `a`. Ok of the await: every crash state recovers bytes that start with all the bytes of
`a`. An error of either call, and a crash: they start with the synced bytes. Never a panic,
never divergence. -/
theorem startAwait_clause (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    wp (Spec.startAwait realOps s) (awaitPost validData a) w := by
  obtain ⟨hl, hps⟩ := h
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := hl.inv
  have hpos : 0 < a.ps := hps ▸ live_ps_pos hl
  have hkS : ∀ v, v.disk.WellFormed → CrashSafe (Recoverable s.blob.val.id a.name (psOf s)
      a.synced) v → CrashSafe (Keeps validData a.name a.ps a.synced) v := fun v hwf hv => by
    rw [hps] at hv
    exact keeps_of_recoverable hwf hpos hv
  unfold Spec.startAwait
  show wp (Writer.start_sync.closure_0 s >>= _) _ w
  rw [wp_bind]
  refine wp_mono (PagedInv.start_sync_spec blobDropSafe_close s w g hi hl.fits hl.small)
    (fun r w' hr => ?_) (fun h => h.elim)
    (fun w' hc hwf => hkS w' hwf (PagedClient.crashOk_recoverable hi hnm hfull hS hc))
    (fun h => h.elim)
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    show wp (pure (core.result.Result.Err e)) _ w'
    rw [wp_pure]
    exact fun hwf => ⟨hkS w' hwf (PagedClient.crashOk_recoverable hi hnm hfull hS hr),
      fun h => nomatch h⟩
  | Ok x =>
    obtain ⟨⟨g', hi', hnm', hdata, hsl, hfull', -⟩, hfl, hho, -, hcr, -, -, -⟩ := hr
    show wp (commonware_runtime.utils.handle.Handle.await x.2) _ w'
    have hps' : psOf x.1 = a.ps := by
      rw [← hps]
      unfold psOf
      rw [hcr]
    have hnm'' : g'.nm = a.name := hnm'.trans hnm
    have hfull'' := hfull' hfull

    -- The synced bytes of the writer start_sync returned start with those of `a`.
    have hS' : IsPre a.synced (synced (psOf x.1) g') := by
      have h1 := PagedClient.synced_isPre hi
      have h2 := PagedClient.synced_isPre hi'
      rw [hA] at h1
      rw [hdata, hA] at h2
      exact hS.trans (PagedClient.isPre_of_common h1 h2
        (by rw [PagedClient.synced_size hi, PagedClient.synced_size hi']; exact hsl))
    have hkS' := keeps_of_inv hi' hnm'' hps' hpos hfull'' hS'

    -- The await of the handle of each state start_sync leaves.
    cases hst : x.1.sync_state with
    | Dirty =>
      rw [hst] at hho
      exact (hho : False).elim
    | Clean =>
      rw [hst] at hho
      have hx : x.2 = ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩ := hho
      rw [hx]
      have hAll : IsPre a.bytes (synced (psOf x.1) g') := by
        rw [PagedClient.synced_clean hi' (by rw [hst]; rfl) hfl, hdata, hA]
        exact PagedJournal.IsPre.refl _
      have hkA := keeps_of_inv hi' hnm'' hps' hpos hfull'' hAll
      exact commonware_runtime.utils.handle.Handle.wp_await_ready_of
        (fun _ _ => ⟨hkS', fun _ => hkA⟩) (fun _ _ => hkS')
    | Pending c =>
      rw [hst] at hho
      have hx : x.2 = ⟨c._0.fut⟩ := hho
      rw [hx, commonware_runtime.utils.handle.Handle.await_mk]
      obtain ⟨t, rfl⟩ := PagedFoot.tkOk_of_rel hi'.rel c hst
      have hrel : SyncRel x.1.blob.val.id g'.f w' (.Pending (completionOf t)) := hst ▸ hi'.rel
      -- A crash state of a cut of the file keeps the synced bytes.
      have hcut : ∀ v, v.disk.WellFormed →
          CrashSafe (FileIn x.1.blob.val.id g'.nm (Cuts g'.f)) v →
          CrashSafe (Keeps validData a.name a.ps a.synced) v := fun v hwf hc => by
        have h1 : CrashSafe (Recoverable x.1.blob.val.id g'.nm (psOf x.1) a.synced) v :=
          CrashSafe.file_mono (fun c hc' =>
            (PagedJournal.Inv.prefixHeld hi' hfull'' (Or.inl (hi'.dur c hc'))).pre hS') hc
        rw [hnm'', hps'] at h1
        exact keeps_of_recoverable hwf hpos h1
      refine PagedFoot.wp_cells (PagedFoot.within_completion_io (id := x.1.blob.val.id) t) ?_
      refine wp_completion hi'.held hrel _ (fun v hc _ hwf => hcut v hwf hc)
        (fun e v _ hh hrel' _ hwf => ⟨hcut v hwf ((hrel'.crashSafe_iff hh.plain).mpr
          fun _ hc => hc), fun h => nomatch h⟩)
        (fun v f' hp hh _ hlog hd hcl hwf => ?_)
      -- Ok: the log is durable. The writer that observed it is Clean and keeps every byte.
      have hset : Settled g'.f f' := ⟨by rw [File.visible, hlog, ← hd]; rfl, fun c hc => by
        rw [(cuts_of_log_nil hlog c).mp hc, hd]
        exact Cuts.visible g'.f⟩
      have hrel1 : SyncRel x.1.blob.val.id f' v (waited x.1.sync_state) := by
        rw [hst]
        exact .clean hp (by simp [hlog])
      obtain ⟨g1, hinv1, hnm1, hvis, -, -⟩ := hi'.after_wait hh hrel1 hset hcl
      have hd1 : dataOf v { x.1 with sync_state := waited x.1.sync_state } g1.f = a.bytes := by
        show dataOf v x.1 g1.f = _
        unfold dataOf
        rw [hvis, (hi'.shape.of_cells hcl).2]
        exact hdata.trans hA
      have hAll : IsPre a.bytes
          (synced (psOf { x.1 with sync_state := waited x.1.sync_state }) g1) := by
        rw [PagedClient.synced_clean hinv1 (by rw [hst]; rfl) hfl, hd1]
        exact PagedJournal.IsPre.refl _
      have hfull1 : AllFull { x.1 with sync_state := waited x.1.sync_state } g1.f.visible := by
        show AllFull x.1 g1.f.visible
        rw [hvis]
        exact hfull''
      exact ⟨keeps_of_inv hinv1 (hnm1.trans hnm'') hps' hpos hfull1 (hl.isPre.trans hAll),
        fun _ => keeps_of_inv hinv1 (hnm1.trans hnm'') hps' hpos hfull1 hAll⟩

end Commonware.Proofs.Interface.Paged.Real
