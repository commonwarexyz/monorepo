import Commonware.Proofs.PagedRecoverHealthy
import Commonware.Proofs.PagedWriterScanLoop
import Commonware.Proofs.PagedWriterClientRecover

/-!
# The forward scan of the paged writer on a healthy run

`Writer::recoverable_prefix_len_at_most` reads whole pages of the blob in batches and checks each
page's checksum. On a healthy run every read of a page that lies in the file returns its bytes,
and the checked arithmetic of the scan does not overflow when the pages it reads lie in the file
(`wph_scan`). The safety lemma `wp_scan` says what it returns.
-/

namespace Commonware.Proofs.PagedRecover

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedRead
open Commonware.Proofs.PagedBuild (WriterEnv)
open Commonware.Proofs.PagedOpen (ReadOnly NoNewCrash ScanKept)
open Commonware.Proofs.Glue.Laws (stays_fresh_trans)
open Commonware.Proofs.PagedScan
open Commonware.Proofs.PagedShrink (u64_lt)

section scan

variable {Phase : Type}

set_option maxHeartbeats 1000000 in
/--
`recoverable_prefix_len_at_most` on a healthy run (`wp_scan`): Ok.

Premises: those of `wp_scan`, and the pages up to `current_page`, with the partial page when
one is flushed, lie in the visible bytes of the blob, inside the file limit: every read of the scan
is a range of the file and no checked operation overflows.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_scan {w : World} {s : Writer Blob Phase} {f : File} (hi : w.pending = [])
    (hf : w.Fresh) (hh : w.disk.handle? s.blob.val.id = some f) (hps : 0 < psOf s)
    (hcp : cpOf s + (if s.partial_page_state.isSome then 1 else 0) < 2 ^ 64)
    (hvis : (cpOf s + (if s.partial_page_state.isSome then 1 else 0)) * (psOf s + 12) ≤
      f.visible.size)
    (hfit : f.visible.size + dataOffset ≤ fileMax)
    (proven maxSize : U64) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) :
    wph (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize buf o)
      { ok := fun r _ => ∃ n, r = .Ok n } w := by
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
  rw [← hlpsN] at hps hvis
  obtain ⟨tot, htot⟩ : ∃ tot : Nat,
      tot = scanTotal lps.toNat (cpOf s) s.partial_page_state.isSome maxSize.toNat := ⟨_, rfl⟩
  obtain ⟨st, hst⟩ : ∃ st : Nat, st = scanStart lps.toNat (cpOf s)
      s.partial_page_state.isSome proven.toNat maxSize.toNat := ⟨_, rfl⟩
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
  -- Every page the scan reads lies in the file.
  have htotle : tot ≤ cpOf s + (if s.partial_page_state.isSome then 1 else 0) := by
    rw [← hTot0]; exact Nat.min_le_left _ _
  have hT : tot * (lps.toNat + 12) ≤ f.visible.size :=
    Nat.le_trans (Nat.mul_le_mul_right _ htotle) hvis
  have hV : f.visible.size < 2 ^ 63 := by unfold fileMax dataOffset at hfit; omega
  have hTl : tot * lps.toNat ≤ tot * (lps.toNat + 12) := Nat.mul_le_mul_left _ (by omega)
  unfold Writer.recoverable_prefix_len_at_most.closure_0
  simp only [M.onDrops_pure_bind, wph_onDrops, pure_bind, WriterEnv.page_size, widen_u64_eq,
    core.option.Option.is_some,
    core.convert.From.from, u64_min_eq, core.num.U64.checked_add, core.option.Option.ok_or_eq,
    core.ops.try_trait.Try.branch, core.convert.TryFrom.try_from, core.result.Result.map_err,
    core.num.nonzero.NonZero.get, usize_max_eq, widen_usize_u64_eq,
    core.num.U64.checked_mul, ← hlps, u64_add_eq hcp', u64_div_ceil_eq maxSize lps hne,
    hadd, ite_true, hnz, hnz2, massert, Bool.not_false,
    usize_div_eq (x := buf.val) (y := ⟨lps + 12⟩) (by rw [hppsN]; omega),
    u64_div_eq (x := proven) (y := lps) hne, hflag, hP, hB, hC, hTot0, hTotN, hD, hSt0, hStN]
  have hov : st * lps.toNat < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.mul_le_mul_right _ hstl) (by omega)
  simp only [hov, ite_true, pure_bind]
  refine wph_rustLoop_variant
    (fun x w' => x.1 = s ∧ x.2.1 = maxSize ∧ x.2.2.2.1 = lps ∧ x.2.2.2.2.1 = tot.toUInt64 ∧
      x.2.2.2.2.2.1 = lps + 12 ∧ x.2.2.2.2.2.2.1 = ⟨lps + 12⟩ ∧
      1 ≤ x.2.2.2.2.2.2.2.1.toNat ∧ Quiet w w' ∧
      ∃ p, x.2.2.2.2.2.2.2.2.2.toNat = p ∧ st ≤ p ∧ p ≤ tot ∧
        x.2.2.2.2.2.2.2.2.1.toNat = p * lps.toNat)
    (fun x _ => tot - x.2.2.2.2.2.2.2.2.2.toNat) ?_ ?_
  · rintro ⟨s', max', o', lps', tot', pps', ppsU', mb, vl, page⟩ w1
      ⟨e1, e2, e3, e4, e5, e6, hmb, hq, p, hp, hsp, hpt, hvl⟩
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
      have hpb : (p + bt) * (lps.toNat + 12) ≤ f.visible.size :=
        Nat.le_trans (Nat.mul_le_mul_right _ (by omega)) hT
      have hpbs : p * (lps.toNat + 12) + bt * (lps.toNat + 12) = (p + bt) * (lps.toNat + 12) :=
        (Nat.add_mul _ _ _).symm
      have hpl : p * (lps.toNat + 12) ≤ (p + bt) * (lps.toNat + 12) :=
        Nat.mul_le_mul_right _ (Nat.le_add_right _ _)
      have hbl : bt * (lps.toNat + 12) ≤ (p + bt) * (lps.toNat + 12) :=
        Nat.mul_le_mul_right _ (Nat.le_add_left _ _)
      have hov1 : p * (lps.toNat + 12) < 2 ^ 64 := by omega
      have hov2 : bt * (lps.toNat + 12) < 2 ^ 64 := by omega
      simp only [hov1, hov2, ite_true, pure_bind, ArcBlob.read_at_eq, blob_read_at_world]
      have hh1 : w1.disk.handle? s.blob.val.id = some f := by rw [hq.ro.disk]; exact hh
      have hoff : (page * (lps + 12)).toNat = p * (lps.toNat + 12) := by
        rw [u64_mul_val (by rw [hp, hppsN']; exact hov1), hp, hppsN', toNat_toUInt64 hov1]
      have hlenN : (bt.toUInt64 * (lps + 12)).toNat = bt * (lps.toNat + 12) := by
        rw [u64_mul_val (by rw [hbtN, hppsN']; exact hov2), hbtN, hppsN',
          toNat_toUInt64 hov2]
      refine wph_bind (wph_readAtFut hq.ro.idle hq.ro.fresh hh1 _ _ (Buf.bufs_nil w1) ?_ ?_ ?_
        fun y wy hby hvy hsy hfy _ _ => ?_)
      · show (page * (lps + 12)).toNat + (bt.toUInt64 * (lps + 12)).toNat ≤ _
        rw [hoff, hlenN]; omega
      · show (bt.toUInt64 * (lps + 12)).toNat ≤ bufMax
        rw [hlenN]; unfold bufMax; omega
      · show (page * (lps + 12)).toNat + dataOffset + (bt.toUInt64 * (lps + 12)).toNat ≤ u64Max
        rw [hoff, hlenN]; unfold u64Max; unfold fileMax at hfit; omega
      have hdata : f.visible.extract ((page * (lps + 12)).toNat)
          ((page * (lps + 12)).toNat + (bt.toUInt64 * (lps + 12)).toNat) =
          f.visible.extract (p * (lps.toNat + 12)) (p * (lps.toNat + 12) + bt * (lps.toNat + 12)) :=
        by rw [hoff, hlenN]
      rw [hdata] at hvy
      generalize hgd : f.visible.extract (p * (lps.toNat + 12))
        (p * (lps.toNat + 12) + bt * (lps.toNat + 12)) = data at hvy
      have hsize : data.size = bt * (lps.toNat + 12) := by
        rw [← hgd, Array.size_extract]; omega
      have hdsz : data.size / (lps.toNat + 12) = bt := by
        rw [hsize]; exact Nat.mul_div_cancel _ (by omega)
      -- The reply as a buffer: coalesce it, then borrow its bytes.
      dsimp only [Post.bindH]
      simp only [pure_bind]
      have hn : ∀ v, Buf.view wy (.muts y) = some v → v.size < 2 ^ 63 := fun _ hv => by
        rw [hvy] at hv; cases hv; rw [hsize]; omega
      refine wph_bind_wp (Buf.wp_and (Buf.wp_and (Buf.coalesce hby hn)
        (Buf.coalesce_stays y wy hby)) (Buf.coalesce_fresh y wy hby)) ?_
        (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
      rintro m wm ⟨⟨⟨hbm, hvm, -, -⟩, hsm⟩, hfm⟩
      have hsym := stays_fresh_trans hsy hfy hsm
      have hq' : Quiet w wm := hq.step hsym
      -- The buffer `m` reached new cells only: its drop at every exit of the loop over its
      -- pages keeps the scan quiet.
      have hfmA := Commonware.Proofs.Glue.Laws.footFrom_trans hfy hfm
        hsy.2.2.2.2.2.2.2.2.2.1
      have hdropm : ∀ {β : Type} (k : Unit → M β) (Q' : Post β),
          (∀ w6, Quiet w w6 → wph (k ()) Q' w6) → wph (core.mem.drop_glue m >>= k) Q' wm := by
        intro β k Q' hk
        refine wph_bind_wp (Buf.wp_and (Buf.drop_mut hbm) (Buf.drop_mut_stays m wm hbm))
          (fun _ w6 hd => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim)
          (fun h => h.1.elim)
        exact hk w6 (hq.step (stays_fresh_trans hsym hfmA hd.2))
      refine wph_bind_wp (M.wp_unwinding _ _ _ _ (fun h => h) (Buf.as_ref hbm)) ?_ False.elim
        (fun _ => False.elim) False.elim
      rintro a0 w5 ⟨hw5, ha0⟩
      subst hw5
      rw [hvm, hvy, Option.some.injEq] at ha0
      subst ha0
      obtain ⟨it, hit, hrest⟩ :=
        ScanEnv.chunks_exact data ⟨lps + 12⟩ (by rw [hppsN']; omega)
      rw [hppsN'] at hrest
      simp only [pure_bind, hit, core.iter.traits.collect.IntoIterator.into_iter]
      refine wph_rustLoop_variant
        (fun x w' => x.1 = s ∧ x.2.1 = maxSize ∧ x.2.2.2.1 = lps ∧
          x.2.2.2.2.1 = tot.toUInt64 ∧ x.2.2.2.2.2.1 = lps + 12 ∧
          x.2.2.2.2.2.2.1 = ⟨lps + 12⟩ ∧ x.2.2.2.2.2.2.2.1 = mb ∧
          x.2.2.2.2.2.2.2.2.2.1 = page + bt.toUInt64 ∧
          x.2.2.2.2.2.2.2.2.2.2.1 = m ∧ w' = w5 ∧ Quiet w w' ∧
          ∃ j, j ≤ bt ∧ ScanEnv.rest x.2.2.2.2.2.2.2.2.2.2.2 =
              (exactChunks data (lps.toNat + 12)).drop j ∧
            x.2.2.2.2.2.2.2.2.1.toNat = (p + j) * lps.toNat)
        (fun x _ => (ScanEnv.rest x.2.2.2.2.2.2.2.2.2.2.2).length) ?_ ?_
      · rintro ⟨s', max', o'', lps', tot', pps', ppsU', mb', vl', bend, ph', it'⟩ w2
          ⟨e1, e2, e3, e4, e5, e6, e7, e8, eph, ew2, ew, j, hj, hrj, hvj⟩
        simp only at e1 e2 e3 e4 e5 e6 e7 e8 eph hrj hvj
        subst s' max' lps' tot' pps' ppsU' mb' bend ph' ew2
        obtain ⟨it2, hnext, hrest2⟩ := ScanEnv.next it'
        simp only [hnext, pure_bind, hrj, exactChunks_drop_head, hdsz, M.unwinding_pure]
        by_cases hjb : j < bt
        · have hcsz : (data.extract (j * (lps.toNat + 12)) ((j + 1) * (lps.toNat + 12))).size <
              2 ^ 64 := by
            rw [Array.size_extract]; omega
          simp only [hjb, ite_true]
          simp only [Checksum.validate_page_eq _ hcsz, M.unwinding_pure, pure_bind]
          cases hres : pageResult (data.extract (j * (lps.toNat + 12))
              ((j + 1) * (lps.toNat + 12))) with
          | none =>
            simp only [bind_assoc]
            refine hdropm _ _ fun w6 _ => ?_
            simp only [pure_bind]
            exact wph_pure ⟨_, rfl⟩
          | some a =>
            have han := u16_u64_n a.len
            have hal := (Commonware.Proofs.PagedJournal.pageResult_len hres).2
            simp only [han]
            have hjl : (p + j + 1) * lps.toNat ≤ tot * lps.toNat :=
              Nat.mul_le_mul_right _ (by omega)
            have hcs : (data.extract (j * (lps.toNat + 12))
                ((j + 1) * (lps.toNat + 12))).size ≤ lps.toNat + 12 := by
              have : (j + 1) * (lps.toNat + 12) = j * (lps.toNat + 12) + (lps.toNat + 12) :=
                Nat.succ_mul _ _
              rw [Array.size_extract]; omega
            have hov3 : vl'.toNat + a.len.toNat < 2 ^ 64 := by
              rw [hvj]
              have : (p + j) * lps.toNat + lps.toNat = (p + j + 1) * lps.toNat :=
                (Nat.succ_mul _ _).symm
              omega
            have hx : (vl' + UInt16.toUInt64 a.len).toNat = vl'.toNat + a.len.toNat := by
              rw [u64_add_val (by rw [han]; exact hov3), han, toNat_toUInt64 hov3]
            simp only [hov3, ite_true, pure_bind]
            by_cases hl : a.len.toNat < lps.toNat
            · simp only [hl, decide_true, ite_true, hx, bind_assoc]
              refine hdropm _ _ fun w6 _ => ?_
              simp only [pure_bind]
              exact wph_pure ⟨_, rfl⟩
            · simp only [hl, decide_false, Bool.false_eq_true, ite_false]
              refine wph_pure ?_
              simp only [Post.loop_ok_inl]
              have hal' : a.len.toNat = lps.toNat := by omega
              refine ⟨⟨trivial, trivial, trivial, trivial, trivial, trivial, trivial,
                trivial, by trivial, by trivial, ew, j + 1, by omega, ?_, ?_⟩, ?_⟩
              · show ScanEnv.rest it2 = _
                rw [hrest2, hrj, List.tail_drop]
              · show (vl' + UInt16.toUInt64 a.len).toNat = _
                rw [hx, hvj, hal', ← Nat.add_assoc, Nat.succ_mul]
              · show (ScanEnv.rest it2).length < _
                rw [hrest2, hrj, List.length_tail, List.length_drop,
                  exactChunks_length, hdsz]
                omega
        · have hje : j = bt := by omega
          subst hje
          have hpe : (page + j.toUInt64).toNat = p + j := by
            rw [u64_add_val (by rw [hp, hbtN]; exact hsum), hp, hbtN,
              toNat_toUInt64 hsum]
          simp only [hjb, ite_false]
          refine hdropm _ _ fun w6 ew6 => ?_
          refine wph_pure ?_
          simp only [Post.loop_ok_inr, Post.loop_ok_inl]
          exact ⟨⟨trivial, trivial, trivial, trivial, trivial, trivial, hmb, ew6,
            p + j, hpe, by omega, by omega, hvj⟩, by rw [hpe]; omega⟩
      · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hq', 0, Nat.zero_le _,
          by rw [hrest]; rfl, by rw [Nat.add_zero]; exact hvl⟩
    · have hpe : p = tot := by omega
      subst hpe
      simp only [hlt, decide_false, Bool.false_eq_true, ite_false]
      exact wph_pure ⟨_, rfl⟩
  · refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, Quiet.refl hi hf, st, hStN, Nat.le_refl _, hstl,
      ?_⟩
    · show 1 ≤ (usz (max _ 1)).val.toNat
      rw [usz_n (Nat.max_lt.mpr ⟨usize_lt _, by decide⟩)]
      exact Nat.le_max_right _ _
    · show (st.toUInt64 * lps).toNat = _
      rw [u64_mul_val (by rw [hStN]; exact hov), hStN, toNat_toUInt64 hov]

/-- `recoverable_prefix_len` from 0 on a healthy run, on what `Recovery::open` left: Ok. Premise:
`Reopened` (`live_open`). Every page the scan reads lies in the file the open left.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there. -/
theorem wph_scan_reopened {s : Writer Blob Recovering} {w : World} {nm : BlobName} {c0 : Bytes}
    (h : PagedClient.Reopened s w nm c0) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) :
    wph (Writer.recoverable_prefix_len.closure_0 s 0 buf o)
      { ok := fun r _ => ∃ n, r = .Ok n } w := by
  obtain ⟨g, hinv, -⟩ := h.inv
  have hfc := Commonware.Proofs.PagedShrink.fits_cp h.fits
  have hvs := hinv.vis.size
  have hle : (cpOf s + (if s.partial_page_state.isSome then 1 else 0)) * (psOf s + 12) ≤
      (cpOf s + 1) * (psOf s + 12) := Nat.mul_le_mul_right _ (by split <;> omega)
  have h1 : cpOf s + 1 ≤ (cpOf s + 1) * (psOf s + 12) := Nat.le_mul_of_pos_right _ (by omega)
  have hcp : cpOf s + (if s.partial_page_state.isSome then 1 else 0) < 2 ^ 64 := by
    unfold fileMax dataOffset at hfc
    split <;> omega
  rw [recoverable_prefix_len_eq, wph_onDrops]
  exact wph_scan h.idle hinv.held.fresh hinv.held.plain.handle hinv.shape.ps_pos hcp
    (Nat.le_of_eq hvs.symm) (by rw [hvs]; omega) 0 _ buf o

end scan

end Commonware.Proofs.PagedRecover
