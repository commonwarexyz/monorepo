import Commonware.Proofs.PagedWriterPathTruncate

/-!
# What `sync`, `start_sync` and `truncate` return, in the world where they run

The footprint facts `PagedFootOps.until_sync_shape`, `PagedClient.until_start_sync_keeps` and
`PagedClient.until_truncate_shape` state the shape of the writer that the call returns, for
every world. So they rest on the destructors of the owner types a caller may hand to
`From<Bytes> for IoBuf` (`LawProof.OwnerDropsRun`). The forms below state the same shapes from
a world where the writer invariant holds, next to the contracts of the calls, and take no
premise on the owners.

```text
 call         shape of an Ok return                                  from
 sync         less than one page buffered, flush inside the limit,  sync_cells_spec
              Clean                                                   (sync_ret_shape)
 start_sync   the same tip buffer, current_page and cache            start_sync_keeps_spec
 truncate     less than one page buffered, flush inside the limit   truncate_shape_spec
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync

variable {Phase : Type} [core.marker.Destruct Blob]

omit [core.marker.Destruct Blob] in
/-- An `Ok` return of `Writer::sync` as `sync_cells_spec` states it, from a writer with less than
one page buffered and its flush inside the file limit: so is the writer it returns, and it is
`Clean`. -/
theorem sync_ret_shape {s s' : Writer Blob Phase} {w w' : World} {g : Ghost} (hps : 0 < psOf s)
    (hsm : SmallTip s) (hfit : Fits s)
    (h : (syncPost w s g).ok (.Ok s') w' ∧ syncCells w s (.Ok s') w') :
    SmallTip s' ∧ Fits s' ∧ s'.sync_state = .Clean := by
  obtain ⟨⟨-, hcl, -, -, hcr, hsz⟩, -, hbuf⟩ := h
  have hpsE : psOf s' = psOf s := by unfold psOf; rw [hcr]
  have hcp : cpOf s' = cpOf s := by
    unfold PagedInv.sizeOf at hsz
    rw [hbuf, hpsE] at hsz
    exact Nat.eq_of_mul_eq_mul_right hps (by omega)
  refine ⟨?_, ?_, ?_⟩
  · unfold SmallTip
    rw [hbuf, hpsE]
    exact hsm
  · unfold Fits
    rw [hcp, hbuf, hpsE]
    exact hfit
  · cases hq : s'.sync_state <;> rw [hq] at hcl <;> first | rfl | simp [cleanB] at hcl

/--
`Writer::start_sync` with less than one page buffered: `startSyncPost`, and an `Ok` return keeps
the tip buffer, `current_page` and the cache of the writer. The form of
`PagedClient.until_start_sync_keeps` for one world.
Premises: those of `start_sync_spec`. Outcomes: those of `start_sync_spec`.
-/
theorem start_sync_keeps_spec (hdrop : BlobDropSafe) (s : Writer Blob Phase) (w : World)
    (g : Ghost) (hinv : Inv s w g) (hfit : Fits s) (hsm : SmallTip s) :
    wp (Writer.start_sync.closure_0 s)
      { ok := fun r w' => (startSyncPost w s g).ok r w' ∧ ∀ x, r = .Ok x →
          x.1.buffer = s.buffer ∧ x.1.current_page = s.current_page ∧
            x.1.cache_ref = s.cache_ref
        panic := False
        crash := (startSyncPost w s g).crash
        div := False } w := by
  rw [start_sync_writer_eq]
  unfold startSyncW
  rw [wp_onDrop, wp_bind]
  refine wp_stable2 hinv.held.fresh hinv.held.wf ?_
  refine wp_mono (Buf.wp_and (flush_small_spec s w g hinv hfit hsm true false _)
    (flush_partial_keeps s w g hinv hsm hfit true false))
    (fun x w' hx hf' hwf' => ?_) (fun h => h.1) (fun _ h => h.1) (fun h => h.1)
  obtain ⟨r, s1⟩ := x
  obtain ⟨hx, hfp, hblob0, hbuf0, hbw0, hkr⟩ := hx
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    obtain ⟨hc, hi, ha⟩ := hx
    have hh1 : handles s1 = handles s := by unfold handles; rw [hbuf0]
    show wp (core.mem.drop_glue s1 >>= fun _ => pure (core.result.Result.Err e)) _ w'
    rw [wp_bind]
    exact wp_drop_writer hdrop s1 hi hf' hwf' hc ha hbw0
      (by rw [hh1, foot_handles_keeps hinv.shape.tip.bufs hkr, hblob0]; exact hinv.out) _
      (fun w'' h _ => by rw [Post.bind_ok, wp_pure]; exact ⟨h, fun _ h => nomatch h⟩)
      (fun _ h => h)
  | Ok b =>
    obtain ⟨⟨g', hinv', hnm, hdata, hsl, hfull', hpg'⟩, hblob, hcache, hsize, hfl, _,
      hck⟩ := hx
    have hcp0 : s1.current_page = s.current_page := hfp.2.2.2.2.1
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
    refine M.UnwLe.wp_of (startSyncSt_unwLe _ _ _) (startSyncSt_noPanic_any _ _ w') ?_
    refine PagedFoot.wp_cells (PagedFoot.within_startSyncSt_io _)
      (wp_startSyncSt hinv'.held hinv'.rel _ (fun w'' h st' hh'' hrel'' hho hmono hcl => ?_))
    rw [Post.bind_ok, wp_pure]
    obtain ⟨g2, hinv2, hnm2, hf2, hsl2⟩ := hinv'.with_state hh'' hrel'' hmono hcl
    have hc2 : crashOk s g w'' := by
      have h2 := (hrel''.crashSafe_iff hh''.plain).mpr hcuts
      rw [hblob', hnm] at h2
      exact h2
    have hc0 : Buf.CellsOut [] w w' := ⟨hkr.1, fun c hc _ => hkr.2 c (List.mem_range.mpr hc)⟩
    refine ⟨⟨⟨g2, hinv2, hnm2.trans hnm, ?_, Nat.le_trans hsl hsl2, fun hfull => ?_,
      fun i hi => ?_⟩, hfl rfl, hho, hblob', hcache', hsize, hc2,
      hc0.trans (Buf.CellsOut.of_cells hcl) fun _ _ h => h⟩, fun x hx => ?_⟩
    · show payload (psOf s1) g2.f.visible (cpOf s1) ++ tipOf w'' s1 = _
      rw [hf2, (hinv'.shape.of_cells hcl).2]
      exact hdata
    · have h1 := hfull' hfull
      show AllFull _ g2.f.visible
      rw [hf2]
      exact fun i hi => h1 i hi
    · rw [hf2]
      exact hpg' i hi
    · cases hx
      exact ⟨hbuf0, hcp0, hcache'⟩

end Commonware.Proofs.PagedInv

namespace Commonware.Proofs.PagedShrink

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv

variable [core.marker.Destruct Blob]

/--
`Recovery::truncate` with less than one page buffered: an `Ok` return holds less than one page
and its flush fits the file limit. The form of `PagedClient.until_truncate_shape` for one world.
Premises: those of `truncate_cells_spec`. Outcomes: a panic or divergence never, as
`truncate_cells_spec` says, and nothing is claimed of an error or a crash.
-/
theorem truncate_shape_spec (hdrop : BlobDropSafe) {s : Writer Blob Recovering} {w : World}
    {g : Ghost} (size : U64) (hinv : Inv s w g) (hsmall : SmallTip s) (hfits : Fits s) :
    wp (Writer_Recovering.truncate.closure_0 s size)
      { ok := fun r _ => ∀ s', r = .Ok s' → SmallTip s' ∧ Fits s'
        panic := False
        crash := fun _ => True
        div := False } w := by
  obtain ⟨v, hv, hvn⟩ := size_eq_sizeOf hinv.shape hsmall hfits
  rw [truncate_eq]
  unfold truncateM
  rw [wp_onDrop, hv, pure_bind, u64_lt, hvn]
  by_cases hlt : size.toNat < PagedInv.sizeOf s
  · simp only [hlt, decide_true, ite_true]
    rw [wp_bind]
    refine wp_mono (shrink_cells_spec hdrop size hinv hsmall hfits hlt) (fun r w1 h => ?_)
      False.elim (fun _ _ => trivial) False.elim
    cases r with
    | Err e =>
      simp only [Post.bind_ok, wp_pure]
      exact fun _ h => nomatch h
    | Ok s2 =>
      obtain ⟨⟨g2, hI2, -, -, -, -, -, hsm2, hft2, -⟩, -⟩ := h
      simp only [Post.bind_ok]
      refine wp_mono (sync_cells_spec hdrop s2 w1 g2 hI2 hft2 hsm2) (fun r' w2 h' => ?_)
        False.elim (fun _ _ => trivial) False.elim
      rintro s' rfl
      have h3 := sync_ret_shape hI2.shape.ps_pos hsm2 hft2 h'
      exact ⟨h3.1, h3.2.1⟩
  · simp only [hlt, decide_false, Bool.false_eq_true, ite_false]
    refine wp_mono (sync_cells_spec hdrop s w g hinv hfits hsmall) (fun r w1 h => ?_) False.elim
      (fun _ _ => trivial) False.elim
    rintro s' rfl
    have h3 := sync_ret_shape hinv.shape.ps_pos hsmall hfits h
    exact ⟨h3.1, h3.2.1⟩

end Commonware.Proofs.PagedShrink
