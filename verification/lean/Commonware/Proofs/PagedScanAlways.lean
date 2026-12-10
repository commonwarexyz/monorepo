import Commonware.Proofs.PagedWriterAlwaysScan
import Commonware.Proofs.PagedReadLastAlways

/-!
# The scan of the writer, in every visited world

`recoverable_prefix_len_at_most` reads the pages of the blob in batches and drops each batch
buffer at every exit of the loop over its pages (`wp_scan`). The batch buffer is one it made,
valid where it drops (`Buf.Bufs`): such a drop reaches no destructor of a foreign owner. So the
forms below need no premise on the owners. `wpv_scan` is `wp_scan` with each step proved for
every visited world as well.

```text
 step of a batch               every visited world keeps V
 read of the batch             V is kept by the reads of the blob
 coalesce, as_ref              V is kept by Stays of the buffers' cells
 the pages of the batch        no effect: the world of the as_ref
 drop of the batch buffer      Bufs of the buffer where it drops
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedScan

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedRead
open Commonware.Proofs.PagedBuild (WriterEnv)
open Commonware.Proofs.PagedOpen (ReadOnly NoNewCrash ScanKept)
open Commonware.Proofs.Glue.Laws (stays_fresh_trans)
open Commonware.Buf (StaysStable wpv_buf)
open Commonware.Proofs.PagedAlways (wpv_bind_safe wpv_buf_unw)

/-- A scope that owns nothing changes neither the outcomes nor the visited worlds. -/
theorem wpv_onDrops {α : Type} (cs : List (M Unit)) (m : M α) (V : World → Prop) (Q : Post α)
    (w : World) : wpv V (M.onDrops cs m) Q w = wpv V m Q w := by
  simp only [wpv, wp_onDrops, M.always_onDrops]

section loop

open Commonware.Proofs.PagedShrink (u64_lt)

variable {Phase : Type}

set_option maxHeartbeats 1000000 in
/--
`recoverable_prefix_len_at_most` on the model blob, in an idle fresh world: `wp_scan` together
with every visited world. Each predicate `V` kept by the reads of the blob and by `Stays` holds
in every world the scan passes through, for every fuel.

Premises: those of `wp_scan` (`hi`, `hf`, `hh`: an idle fresh world and the blob of the writer
open; `hps`: a page size that is not zero; `hcp`: `current_page` plus the flag of a flushed
partial page fits a `u64`), and `V` stable under the reads of the blob and `Stays`, true at the
start.
Outcomes: as `wp_scan`. Never a panic or divergence. A crash adds no crash state. An error or
Ok leaves a `Quiet` world, and Ok returns `scanLen` of the visible bytes. The claim on the
visited worlds covers every outcome.
-/
theorem wpv_scan {w : World} {s : Writer Blob Phase} {f : File} (hi : w.pending = [])
    (hf : w.Fresh) (hh : w.disk.handle? s.blob.val.id = some f) (hps : 0 < psOf s)
    (hcp : cpOf s + (if s.partial_page_state.isSome then 1 else 0) < 2 ^ 64)
    (proven maxSize : U64) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) {V : World → Prop}
    (hR : World.Stable (PagedFoot.ReadOwn s.blob.val.id) V) (hS : ∀ fp, StaysStable fp V)
    (hv : V w) (Q : Post (RRes U64))
    (hcrash : ∀ w', NoNewCrash w w' → Q.crash w')
    (herr : ∀ e w', Quiet w w' → Q.ok (.Err e) w')
    (hok : ∀ w', Quiet w w' → Q.ok (.Ok (scanLen (psOf s) f.visible (cpOf s)
      s.partial_page_state.isSome proven.toNat maxSize.toNat).toUInt64) w') :
    wpv V (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize buf o) Q w := by
  obtain ⟨lps, hlps⟩ : ∃ lps : U64, lps = UInt16.toUInt64 (WriterEnv.pageSizeOf s.cache_ref).val :=
    ⟨_, rfl⟩
  have hlpsN : lps.toNat = psOf s := by rw [hlps]; exact u16_u64_n _
  have h16 : psOf s < 2 ^ 16 := (WriterEnv.pageSizeOf s.cache_ref).val.toNat_lt
  have h12 : (12 : U64).toNat = 12 := rfl
  have hne : lps.toNat ≠ 0 := by omega
  have hadd : lps.toNat + UInt64.toNat 12 < 2 ^ 64 := by rw [h12]; omega
  have hppsN : (lps + 12).toNat = psOf s + 12 := by
    rw [u64_add_val hadd, toNat_toUInt64 hadd, hlpsN, h12]
  have hppsN' : (lps + 12).toNat = lps.toNat + 12 := by rw [hppsN, hlpsN]
  have hcp' : s.current_page.toNat +
      (if s.partial_page_state.isSome = true then (1 : U64) else 0).toNat < 2 ^ 64 := by
    rw [flag_n]; exact hcp
  have hnz : ((⟨lps + 12⟩ : Usize) == 0) = false := by
    rw [usize_beq_eq]; simp only [usize_zero_n, hppsN]; simp
  have hnz2 : (lps == 0) = false := by rw [u64_beq_eq]; simp [hne]
  rw [← hlpsN] at hok hps
  obtain ⟨tot, htot⟩ : ∃ tot : Nat,
      tot = scanTotal lps.toNat (cpOf s) s.partial_page_state.isSome maxSize.toNat := ⟨_, rfl⟩
  obtain ⟨st, hst⟩ : ∃ st : Nat, st = scanStart lps.toNat (cpOf s)
      s.partial_page_state.isSome proven.toNat maxSize.toNat := ⟨_, rfl⟩
  have hlen : scanLen lps.toNat f.visible (cpOf s) s.partial_page_state.isSome proven.toNat
      maxSize.toNat = min (fwdLen lps.toNat f.visible (tot - st) st) maxSize.toNat := by
    rw [htot, hst]; rfl
  rw [hlen] at hok
  have hflag := flag_n s.partial_page_state.isSome
  have hdc := dceil_le maxSize.toNat hps
  have hmx := maxSize.toNat_lt
  have hpv : proven.toNat / lps.toNat < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.div_le_self _ _) proven.toNat_lt
  have hP := toNat_toUInt64 hpv
  have hB : (s.current_page.toNat +
      if s.partial_page_state.isSome = true then 1 else 0).toUInt64.toNat = _ :=
    toNat_toUInt64 hcp
  have hC := toNat_toUInt64 (show dceil maxSize.toNat lps.toNat < 2 ^ 64 by omega)
  have hTot0 : min (s.current_page.toNat + if s.partial_page_state.isSome = true then 1 else 0)
      (dceil maxSize.toNat lps.toNat) = tot := by rw [htot]; rfl
  have htl : tot < 2 ^ 64 := by
    rw [← hTot0]; exact Nat.lt_of_le_of_lt (Nat.min_le_right _ _) (by omega)
  have hTotN := toNat_toUInt64 htl
  have hD := toNat_toUInt64 (show min (proven.toNat / lps.toNat) s.current_page.toNat < 2 ^ 64
    from Nat.lt_of_le_of_lt (Nat.min_le_left _ _) hpv)
  have hSt0 : min (min (proven.toNat / lps.toNat) s.current_page.toNat) tot = st := by
    rw [hst, htot]; rfl
  have hstl : st ≤ tot := by rw [← hSt0]; exact Nat.min_le_right _ _
  have hStN := toNat_toUInt64 (Nat.lt_of_le_of_lt hstl htl)
  unfold Writer.recoverable_prefix_len_at_most.closure_0
  simp only [M.onDrops_pure_bind, wpv_onDrops, pure_bind, WriterEnv.page_size, widen_u64_eq,
    core.option.Option.is_some,
    core.convert.From.from, u64_min_eq, core.num.U64.checked_add, core.option.Option.ok_or_eq,
    core.ops.try_trait.Try.branch, core.convert.TryFrom.try_from, core.result.Result.map_err,
    core.num.nonzero.NonZero.get, usize_max_eq, widen_usize_u64_eq,
    core.num.U64.checked_mul, ← hlps, u64_add_eq hcp', u64_div_ceil_eq maxSize lps hne,
    hadd, ite_true, hnz, hnz2, massert, Bool.not_false,
    usize_div_eq (x := buf.val) (y := ⟨lps + 12⟩) (by rw [hppsN]; omega),
    u64_div_eq (x := proven) (y := lps) hne, hflag, hP, hB, hC, hTot0, hTotN, hD, hSt0, hStN]
  by_cases hov : st * lps.toNat < 2 ^ 64
  · simp only [hov, ite_true, pure_bind]
    refine wpv_rustLoop_variant
      (fun x w' => x.1 = s ∧ x.2.1 = maxSize ∧ x.2.2.2.1 = lps ∧ x.2.2.2.2.1 = tot.toUInt64 ∧
        x.2.2.2.2.2.1 = lps + 12 ∧ x.2.2.2.2.2.2.1 = ⟨lps + 12⟩ ∧
        1 ≤ x.2.2.2.2.2.2.2.1.toNat ∧ V w' ∧ Quiet w w' ∧
        ∃ p, x.2.2.2.2.2.2.2.2.2.toNat = p ∧ st ≤ p ∧ p ≤ tot ∧
          x.2.2.2.2.2.2.2.2.1.toNat = p * lps.toNat ∧
          fwdLen lps.toNat f.visible (tot - st) st = fwdLen lps.toNat f.visible (tot - p) p)
      (fun x _ => tot - x.2.2.2.2.2.2.2.2.2.toNat) ?_ ?_
    · rintro ⟨s', max', o', lps', tot', pps', ppsU', mb, vl, page⟩ w1
        ⟨e1, e2, e3, e4, e5, e6, hmb, hv1, hq, p, hp, hsp, hpt, hvl, hfw⟩
      simp only at e1 e2 e3 e4 e5 e6 hmb hp hvl
      subst s' max' lps' tot' pps' ppsU'
      simp only [u64_lt, hTotN, hp]
      by_cases hlt : p < tot
      · obtain ⟨bt, hbt⟩ : ∃ bt : Nat, bt = min mb.toNat (tot - p) := ⟨_, rfl⟩
        have hbt1 : 1 ≤ bt := by rw [hbt]; exact Nat.le_min.mpr ⟨hmb, by omega⟩
        have hbt2 : bt ≤ tot - p := by rw [hbt]; exact Nat.min_le_right _ _
        have hsubN := toNat_toUInt64 (show tot - p < 2 ^ 64 by omega)
        have hbtN := toNat_toUInt64 (show bt < 2 ^ 64 by omega)
        have hsum : p + bt < 2 ^ 64 := by omega
        simp only [hlt, decide_true, ite_true,
          u64_sub_eq (x := tot.toUInt64) (y := page) (by rw [hTotN, hp]; omega), hTotN, hp,
          pure_bind, hsubN, ← hbt, hbtN, hsum, hppsN']
        by_cases hov1 : p * (lps.toNat + 12) < 2 ^ 64
        · by_cases hov2 : bt * (lps.toNat + 12) < 2 ^ 64
          · simp only [hov1, hov2, ite_true, pure_bind, ArcBlob.read_at_eq, blob_read_at_world]
            have hhandle : w1.disk.handle? s.blob.val.id ≠ none := by
              rw [hq.ro.disk, hh]; exact fun h => nomatch h
            have hoff : (page * (lps + 12)).toNat = p * (lps.toNat + 12) := by
              rw [u64_mul_val (by rw [hp, hppsN']; exact hov1), hp, hppsN', toNat_toUInt64 hov1]
            have hlenN : (bt.toUInt64 * (lps + 12)).toNat = bt * (lps.toNat + 12) := by
              rw [u64_mul_val (by rw [hbtN, hppsN']; exact hov2), hbtN, hppsN',
                toNat_toUInt64 hov2]
            -- The read of the batch: it only reads the blob.
            refine wpv_bind_safe (wpv_of_wp (wp_readAtFut (Q := {
                ok := fun r wy => (∀ e, r = .Err e → Quiet w wy) ∧ ∀ y, r = .Ok y →
                  ∃ data, (w1.completion (.read s.blob.val.id (page * (lps + 12)).toNat
                    (⟨bt.toUInt64 * (lps + 12)⟩ : Usize).val.toNat)).1 = .bytes (.Ok data) ∧
                  Buf.Bufs wy [.muts y] ∧ Buf.view wy (.muts y) = some data ∧
                  Buf.Stays [] (w1.after (.read s.blob.val.id (page * (lps + 12)).toNat
                    (⟨bt.toUInt64 * (lps + 12)⟩ : Usize).val.toNat)) wy ∧
                  Buf.FootFrom [] (w1.after (.read s.blob.val.id (page * (lps + 12)).toNat
                    (⟨bt.toUInt64 * (lps + 12)⟩ : Usize).val.toNat)) wy [.muts y]
                panic := False
                crash := fun w' => Q.crash w'
                div := False })
              hq.ro.idle hq.ro.fresh hhandle _ _ (Buf.bufs_nil w1)
              (fun _ => hcrash _ (hq.ro.noNew_cut hi _ _ _))
              (fun _ e _ => ⟨(fun _ he => by cases he; exact hq.after _ _ _),
                (fun _ h => nomatch h)⟩)
              (fun _ data hr y wy hby hvy hsy hfy _ _ => ⟨(fun _ h => nomatch h),
                (fun _ hy => by cases hy; exact ⟨data, hr, hby, hvy, hsy, hfy⟩)⟩))
              ((PagedFoot.within_readAtFut_ro _ _).always hR hv1)) ?_ (fun h => h.elim)
              (fun _ h => h) (fun h => h.elim)
            rintro r wy hvy0 ⟨herr', hok'⟩
            rcases r with y | e
            rotate_left
            · simp only [pure_bind, wpv_pure, core.ops.try_trait.FromResidual.from_residual,
                core.convert.From.from, Post.loop_ok_inr]
              exact ⟨herr _ _ (herr' _ rfl), hvy0⟩
            obtain ⟨data, hr, hby, hvy, hsy, hfy⟩ := hok' y rfl
            rw [hoff, hlenN] at hr
            have hh1 : w1.disk.handle? s.blob.val.id = some f := by rw [hq.ro.disk]; exact hh
            obtain ⟨hdata, -⟩ := completion_read_ok hh1 hr
            have hsize : data.size = bt * (lps.toNat + 12) := completion_read_size hh1 hr
            have hdsz : data.size / (lps.toNat + 12) = bt := by
              rw [hsize]; exact Nat.mul_div_cancel _ (by omega)

            -- The reply as a buffer: coalesce it, then borrow its bytes.
            simp only [pure_bind]
            have hn : ∀ v, Buf.view wy (.muts y) = some v → v.size < 2 ^ 63 := fun _ hv => by
              rw [hvy] at hv; cases hv; exact completion_read_size_lt hr
            refine wpv_buf (Buf.wp_and (Buf.wp_and (Buf.coalesce hby hn)
              (Buf.coalesce_stays y wy hby)) (Buf.coalesce_fresh y wy hby))
              (Buf.coalesce_always y hby) (hS _) hvy0 ?_
              (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
            rintro m wm ⟨⟨⟨hbm, hvm, -, -⟩, hsm⟩, hfm⟩ _ hvm0
            have hsym := stays_fresh_trans hsy hfy hsm
            have hq' : Quiet w wm := hq.step hsym
            -- The buffer `m` reached new cells only: its drop at every exit of the loop over
            -- its pages keeps the scan quiet.
            have hfmA := Commonware.Proofs.Glue.Laws.footFrom_trans hfy hfm
              hsy.2.2.2.2.2.2.2.2.2.1
            have hdropm : ∀ {β : Type} (k : Unit → M β) (Q' : Post β),
                (∀ w6, Quiet w w6 → V w6 → wpv V (k ()) Q' w6) →
                  wpv V (core.mem.drop_glue m >>= k) Q' wm := by
              intro β k Q' hk
              refine wpv_buf (Buf.wp_and (Buf.drop_mut hbm) (Buf.drop_mut_stays m wm hbm))
                (Buf.drop_mut_always m hbm) (hS _) hvm0
                (fun _ w6 hd _ hv6 => hk w6 (hq.step (stays_fresh_trans hsym hfmA hd.2)) hv6)
                (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
            refine wpv_buf_unw (Buf.as_ref hbm) id (Buf.as_ref_always m hbm) (hS _) hvm0 ?_
              (fun _ h => h.elim) (fun h => h.elim)
            rintro a0 w5 ⟨hw5, ha0⟩ _ _
            subst hw5
            rw [hvm, hvy, Option.some.injEq] at ha0
            subst ha0
            obtain ⟨it, hit, hrest⟩ :=
              ScanEnv.chunks_exact data ⟨lps + 12⟩ (by rw [hppsN']; omega)
            rw [hppsN'] at hrest
            simp only [pure_bind, hit, core.iter.traits.collect.IntoIterator.into_iter]
            refine wpv_rustLoop_variant
              (fun x w' => x.1 = s ∧ x.2.1 = maxSize ∧ x.2.2.2.1 = lps ∧
                x.2.2.2.2.1 = tot.toUInt64 ∧ x.2.2.2.2.2.1 = lps + 12 ∧
                x.2.2.2.2.2.2.1 = ⟨lps + 12⟩ ∧ x.2.2.2.2.2.2.2.1 = mb ∧
                x.2.2.2.2.2.2.2.2.2.1 = page + bt.toUInt64 ∧
                x.2.2.2.2.2.2.2.2.2.2.1 = m ∧ w' = w5 ∧ Quiet w w' ∧
                ∃ j, j ≤ bt ∧ ScanEnv.rest x.2.2.2.2.2.2.2.2.2.2.2 =
                    (exactChunks data (lps.toNat + 12)).drop j ∧
                  x.2.2.2.2.2.2.2.2.1.toNat = (p + j) * lps.toNat ∧
                  fwdLen lps.toNat f.visible (tot - st) st =
                    fwdLen lps.toNat f.visible (tot - (p + j)) (p + j))
              (fun x _ => (ScanEnv.rest x.2.2.2.2.2.2.2.2.2.2.2).length) ?_ ?_
            · rintro ⟨s', max', o'', lps', tot', pps', ppsU', mb', vl', bend, ph', it'⟩ w2
                ⟨e1, e2, e3, e4, e5, e6, e7, e8, eph, ew2, ew, j, hj, hrj, hvj, hfj⟩
              simp only at e1 e2 e3 e4 e5 e6 e7 e8 eph hrj hvj
              subst s' max' lps' tot' pps' ppsU' mb' bend ph' ew2
              obtain ⟨it2, hnext, hrest2⟩ := ScanEnv.next it'
              simp only [hnext, M.unwinding_pure, pure_bind, hrj, exactChunks_drop_head, hdsz]
              by_cases hjb : j < bt
              · have hchunk : data.extract (j * (lps.toNat + 12))
                    ((j + 1) * (lps.toNat + 12)) = pageAt lps.toNat f.visible (p + j) := by
                  rw [hdata]; exact chunk_page _ _ _ _ _ hjb
                have hcsz : (pageAt lps.toNat f.visible (p + j)).size < 2 ^ 64 :=
                  Nat.lt_of_le_of_lt
                    (Commonware.Proofs.PagedJournal.pageAt_size_le _ _ _) (by omega)
                have hk : tot - (p + j) = (tot - (p + j) - 1) + 1 := by omega
                simp only [hjb, ite_true]
                rw [hchunk, Checksum.validate_page_eq _ hcsz, M.unwinding_pure, pure_bind]
                cases hres : pageResult (pageAt lps.toNat f.visible (p + j)) with
                | none =>
                  simp only [bind_assoc]
                  refine hdropm _ _ fun w6 ew6 hv6 => ?_
                  simp only [pure_bind, wpv_pure, Post.loop_ok_inr]
                  have h := hok _ ew6
                  rw [hfj, hk, fwdLen_none _ hres, ← hvj] at h
                  exact ⟨h, hv6⟩
                | some a =>
                  have han := u16_u64_n a.len
                  simp only [han]
                  by_cases hov3 : vl'.toNat + a.len.toNat < 2 ^ 64
                  · have hx : (vl' + UInt16.toUInt64 a.len).toNat =
                        vl'.toNat + a.len.toNat := by
                      rw [u64_add_val (by rw [han]; exact hov3), han, toNat_toUInt64 hov3]
                    simp only [hov3, ite_true, M.unwinding_pure, pure_bind]
                    by_cases hl : a.len.toNat < lps.toNat
                    · simp only [hl, decide_true, ite_true, hx, bind_assoc, M.unwinding_pure]
                      refine hdropm _ _ fun w6 ew6 hv6 => ?_
                      simp only [pure_bind, wpv_pure, Post.loop_ok_inr]
                      have h := hok _ ew6
                      rw [hfj, hk, fwdLen_part _ hres hl, ← hvj] at h
                      exact ⟨h, hv6⟩
                    · simp only [hl, decide_false, Bool.false_eq_true, ite_false, wpv_pure,
                        Post.loop_ok_inl, M.unwinding_pure]
                      have hal : a.len.toNat = lps.toNat := by
                        obtain ⟨a', ha', hl'⟩ := fullPage_of_not_lt hres hl
                        rw [hres] at ha'
                        cases ha'
                        exact hl'
                      refine ⟨⟨⟨trivial, trivial, trivial, trivial, trivial, trivial, trivial,
                        trivial, by trivial, by trivial, ew, j + 1, by omega, ?_, ?_, ?_⟩, ?_⟩,
                        hvm0⟩
                      · show ScanEnv.rest it2 = _
                        rw [hrest2, hrj, List.tail_drop]
                      · show (vl' + UInt16.toUInt64 a.len).toNat = _
                        rw [hx, hvj, hal, ← Nat.add_assoc, Nat.succ_mul]
                      · rw [hfj, hk, fwdLen_full _ hres hl]
                        congr 1
                      · show (ScanEnv.rest it2).length < _
                        rw [hrest2, hrj, List.length_tail, List.length_drop,
                          exactChunks_length, hdsz]
                        omega
                  · simp only [hov3, ite_false, M.unwinding_pure, pure_bind,
                      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
                      bind_assoc]
                    refine hdropm _ _ fun w6 ew6 hv6 => ?_
                    simp only [M.unwinding_pure, pure_bind, wpv_pure, Post.loop_ok_inr]
                    exact ⟨herr _ _ ew6, hv6⟩
              · have hje : j = bt := by omega
                subst hje
                have hpe : (page + j.toUInt64).toNat = p + j := by
                  rw [u64_add_val (by rw [hp, hbtN]; exact hsum), hp, hbtN,
                    toNat_toUInt64 hsum]
                simp only [hjb, ite_false, bind_assoc]
                refine hdropm _ _ fun w6 ew6 hv6 => ?_
                simp only [M.unwinding_pure, pure_bind, wpv_pure, Post.loop_ok_inr,
                  Post.loop_ok_inl]
                exact ⟨⟨⟨trivial, trivial, trivial, trivial, trivial, trivial, hmb, hv6, ew6,
                  p + j, hpe, by omega, by omega, hvj, hfj⟩, by rw [hpe]; omega⟩, hv6⟩
            · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hq', 0, Nat.zero_le _,
                by rw [hrest]; rfl, by rw [Nat.add_zero]; exact hvl,
                by rw [Nat.add_zero]; exact hfw⟩
          · simp only [hov1, hov2, ite_true, ite_false, M.unwinding_pure, pure_bind, wpv_pure,
              core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
              Post.loop_ok_inr]
            exact ⟨herr _ _ hq, hv1⟩
        · simp only [hov1, ite_false, M.unwinding_pure, pure_bind, wpv_pure,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
            Post.loop_ok_inr]
          exact ⟨herr _ _ hq, hv1⟩
      · have hpe : p = tot := by omega
        subst hpe
        simp only [hlt, decide_false, Bool.false_eq_true, ite_false, wpv_pure, Post.loop_ok_inr]
        have h := hok w1 hq
        rw [hfw, Nat.sub_self] at h
        simp only [fwdLen] at h
        rw [← hvl] at h
        exact ⟨h, hv1⟩
    · refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, hv, Quiet.refl hi hf, st, hStN, Nat.le_refl _, hstl,
        ?_, rfl⟩
      · show 1 ≤ (usz (max _ 1)).val.toNat
        rw [usz_n (Nat.max_lt.mpr ⟨usize_lt _, by decide⟩)]
        exact Nat.le_max_right _ _
      · show (st.toUInt64 * lps).toNat = _
        rw [u64_mul_val (by rw [hStN]; exact hov), hStN, toNat_toUInt64 hov]
  · simp only [hov, ite_false, pure_bind, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, wpv_pure]
    exact ⟨herr _ _ (Quiet.refl hi hf), hv⟩


/--
`recoverable_prefix_len_at_most` on the model blob: every world it passes through keeps each
predicate that the reads of the blob and `Stays` keep. The form of
`within_recoverable_prefix_len_at_most_ro` for one world.
Premises: those of `wp_scan`, and `V` stable under the reads of the blob and `Stays`, true at
the start. Outcomes: the claim covers every visited world of every outcome and every fuel.
-/
theorem scan_always_of {w : World} {s : Writer Blob Phase} {f : File} (hi : w.pending = [])
    (hf : w.Fresh) (hh : w.disk.handle? s.blob.val.id = some f) (hps : 0 < psOf s)
    (hcp : cpOf s + (if s.partial_page_state.isSome then 1 else 0) < 2 ^ 64)
    (proven maxSize : U64) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) {V : World → Prop}
    (hR : World.Stable (PagedFoot.ReadOwn s.blob.val.id) V) (hS : ∀ fp, StaysStable fp V)
    (hv : V w) :
    (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize buf o).Always V w :=
  (wpv_scan hi hf hh hps hcp proven maxSize buf o hR hS hv
    { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True }
    (fun _ _ => trivial) (fun _ _ _ => trivial) (fun _ _ => trivial)).2

end loop

section inv

variable {Phase : Type}

/--
The unbounded scan `recoverable_prefix_len` under the invariant of the writer, in an idle world:
every world it passes through keeps each crash invariant that holds at the start. The form of
`PagedAlways.scan_unbounded_always` without a premise on the owners.
Premises: `Inv`, nothing in flight, `current_page + 1` fits a `u64`, `SafeAt I` at the start.
Outcomes: the claim covers every visited world of every outcome and every fuel.
-/
theorem scan_unbounded_always_inv {s : Writer Blob Phase} {w : World} {g : Ghost}
    (hinv : Inv s w g) (hi : w.pending = []) (hcp : cpOf s + 1 < 2 ^ 64) (proven : U64)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    {I : Disk → Prop} (hs : SafeAt I w) :
    (Writer.recoverable_prefix_len.closure_0 s proven buf o).Always (SafeAt I) w := by
  have hcp' : cpOf s + (if s.partial_page_state.isSome then 1 else 0) < 2 ^ 64 := by
    split <;> omega
  rw [recoverable_prefix_len_eq, M.always_onDrops]
  exact scan_always_of hi hinv.held.fresh hinv.held.plain.handle hinv.shape.ps_pos hcp' proven _
    buf o (PagedAlways.safeAt_stable_readOwn _ _) (fun fp => Buf.safeAt_staysStable fp _) hs

end inv

end Commonware.Proofs.PagedScan
