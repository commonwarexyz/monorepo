import Commonware.Proofs.PagedReadRange

/-!
# `Writer::read_range` past the end of the bytes recovery keeps

`read_range(blob, logical_page_size, offset, len, read_options)` returns
`BlobInsufficientLength` "when valid page contents do not cover the whole range" (writer.rs).
This file proves it for a range that ends past the longest recoverable prefix `L` of a file
whose pages all lie in the pages of `L`: the run returns an error, never `Ok`.

```text
 pages of L   | full | ... | full | last page of L |        the file ends here
 L                                                 ^ |L|
 range                         [off ......................... off + len)
 page p in the file   p ps < |L|: its checksum covers exactly min |L| ((p + 1) ps) - p ps
                      bytes (L is the longest prefix), the loop appends L[.., min end ..)
 page p past the file the page read fails: Err
 exit                 out shows L[off, min end |L|), shorter than len: Err
```
-/

namespace Commonware.Proofs.PagedReadRange

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Buf (Handle Bufs Keeps Unmoved FootFrom foot view)
open Commonware.Proofs.Glue (PageFits pageRequest)
open Commonware.Proofs.Glue.Laws (PageOutcome pageHandles)
open Commonware.Proofs.PagedRead (widen_usize_u64 widen_nz16_u64 massert_true u64_div_eq u64_sub_eq)
open Commonware.Proofs.PagedInv (pageAt FullPage pageAt_size)
open Commonware.Proofs.Paged (pageResult)
open Commonware.Proofs.PagedJournal (ValidPrefix PrefixHeld Agree prefixHeld_iff pageAt_get
  get_extract pageResult_len)

/-- `Writer::read_page` of a page that does not lie in the file: an error, the world as
`Glue.Laws.get_page_spec` leaves it. -/
theorem wp_readPage_out {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob} {f : File}
    (hh : w.disk.handle? b.id = some f) (page ps : U64) (o : commonware_runtime.ReadOptions)
    {hs : List Handle} (hb : Bufs w hs)
    (hout : f.visible.size < (page.toNat + 1) * (ps.toNat + 12)) :
    wp (readPage b page ps o)
      { ok := fun r w' => (∃ e, r = .Err e) ∧ w'.disk = w.disk ∧ w'.pending = [] ∧
          w'.Fresh ∧ Bufs w' hs ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
        crash := fun w' => PageFits page ps ∧ w' = w.cutAt (pageRequest b page ps) } w := by
  unfold readPage
  rw [wp_onDrops, wp_bind]
  refine wp_mono (Glue.Laws.get_page_spec hi hf hh page ps o hb) (fun r0 w' h => ?_) id
    (fun _ h => h) id
  obtain ⟨hpo, hd, hi', hf', hb', hk, hu, -, -, -⟩ := h
  rw [Post.bind_ok]
  cases r0 with
  | Err e =>
    simp only [wp_pure]
    exact ⟨⟨e, rfl⟩, hd, hi', hf', by simpa using hb', hk, hu⟩
  | Ok p =>
    exfalso
    rcases hpo with ⟨hin, -⟩ | ⟨_, hne, -⟩
    · rw [Nat.succ_mul] at hout
      omega
    · cases hne

/-- The page of a longest recoverable prefix `L` that holds byte `p ps` of it: its checksum
covers exactly the bytes of `L` in the page, up to the end of `L` or of the page. -/
theorem page_end_exact {ps : Nat} {c L : Bytes} (hps : 0 < ps) (hL : PrefixHeld ps c L)
    (hmax : ∀ m, ValidPrefix ps c m → m ≤ L.size) {p : Nat} (hp : p * ps < L.size)
    {x : ActiveChecksum} (hx : pageResult (pageAt ps c p) = some x)
    (hxL : min L.size ((p + 1) * ps) ≤ p * ps + x.len.toNat) (hxps : x.len.toNat ≤ ps)
    (hin : (p + 1) * (ps + 12) ≤ c.size) :
    p * ps + x.len.toNat = min L.size ((p + 1) * ps) := by
  have hsucc : (p + 1) * ps = p * ps + ps := Nat.succ_mul _ _
  by_cases hfull : (p + 1) * ps ≤ L.size
  · omega
  · -- the page holds the end of L: a longer checksum would give a longer valid prefix
    have hLp : L.size / ps = p := by
      apply Nat.div_eq_of_lt_le <;> omega
    have hv := hL.valid
    rcases Nat.lt_or_ge (p * ps + x.len.toNat) (L.size + 1) with hle | hgt
    · omega
    · exfalso
      by_cases hxf : x.len.toNat = ps
      · have hm : ValidPrefix ps c ((p + 1) * ps) := by
          refine ⟨fun i hi => ?_, fun h => ?_⟩
          · rw [Nat.mul_div_cancel _ hps] at hi
            rcases Nat.lt_or_ge i p with hi' | hi'
            · exact hv.1 i (by rw [hLp]; exact hi')
            · have : i = p := by omega
              subst this
              exact ⟨hin, x, hx, hxf⟩
          · exact absurd (by simp : (p + 1) * ps % ps = 0) h
        have := hmax _ hm
        omega
      · have hlt : x.len.toNat < ps := by omega
        have hm : ValidPrefix ps c (p * ps + x.len.toNat) := by
          have hdiv : (p * ps + x.len.toNat) / ps = p := by
            apply Nat.div_eq_of_lt_le <;> first | omega | (rw [Nat.succ_mul]; omega)
          have hmod : (p * ps + x.len.toNat) % ps = x.len.toNat := by
            rw [Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hlt]
          refine ⟨fun i hi => ?_, fun _ => ?_⟩
          · rw [hdiv] at hi
            exact hv.1 i (by rw [hLp]; exact hi)
          · rw [hdiv, hmod]
            exact ⟨hin, x, hx, Nat.le_refl _⟩
        have := hmax _ hm
        omega

/-- An extract that ends past the array ends at its end. -/
theorem extract_min_size (L : Bytes) (a b : Nat) :
    L.extract a (min b L.size) = L.extract a b := by
  apply Array.ext
  · simp only [Array.size_extract]; omega
  · intro i _ _
    simp only [Array.getElem_extract]

open Commonware.Buf (Spared) in
/-- `Writer::read_range` of a range that ends past the longest recoverable prefix `L` of the
file, when the file holds no page past the pages of `L`: an error, never Ok.

Premises: an idle world with fresh tickets, `b` a handle of the file `f`, the buffers `hs`
valid, a page size above 0, the valid pages of `f.visible` hold `L` and no longer prefix is
recoverable (`hmax`), the file is no longer than the pages that hold `L` (`hpages`), a range of
at least one byte that ends past `L`, a file shorter than `2 ^ 64` bytes.

Outcomes: Err, `hs` still valid, the disk unchanged, nothing in flight, fresh tickets, `hs`
spared and unmoved. Never Ok, no panic, no divergence. A crash (a read in flight, or the abort
of a slice whose share count would overflow) leaves the disk unchanged and only reads in flight
(`CrashKept`). -/
theorem wp_read_range_past {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    {f : File} (hh : w.disk.handle? b.id = some f) (ps : core.num.nonzero.NonZero U16)
    (off : U64) (len : Usize) (o : commonware_runtime.ReadOptions) {hs : List Handle}
    (hb : Bufs w hs) (hps : 0 < UInt16.toNat ps.val)
    {L : Bytes} (hL : PrefixHeld (UInt16.toNat ps.val) f.visible L)
    (hmax : ∀ m, ValidPrefix (UInt16.toNat ps.val) f.visible m → m ≤ L.size)
    (hpages : f.visible.size ≤
      (L.size + UInt16.toNat ps.val - 1) / UInt16.toNat ps.val * (UInt16.toNat ps.val + 12))
    (hlen : 0 < len.val.toNat) (hpast : L.size < off.toNat + len.val.toNat)
    (hsz : f.visible.size < 2 ^ 64) :
    wp (do let fut ← Writer_Append.read_range b ps off len o; Future.await fut)
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = [] ∧ w'.Fresh ∧
          Spared hs w w' ∧ Unmoved hs w w' ∧ Bufs w' hs ∧ ∃ e, r = .Err e
        crash := fun w' => CrashKept w w' } w := by
  unfold Writer_Append.read_range Writer_Append.read_range.closure_0
  simp only [pure_bind, Future.await, M.onDrops_pure_bind, core.num.U64.checked_add_eq,
    core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch, widen_usize_u64,
    widen_nz16_u64, wp_onDrops]
  by_cases hov : 2 ^ 64 ≤ off.toNat + len.val.toNat
  · -- the end of the range overflows: OffsetOverflow, nothing read
    have hnfit : ¬ (off.toNat + len.val.toNat < 2 ^ 64) := by omega
    simp only [hnfit, ite_false, pure_bind, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, wp_pure]
    exact ⟨by simp, hi, hf, Buf.spared_refl hs w, fun _ _ => rfl, hb, by simp⟩
  have hfit : off.toNat + len.val.toNat < 2 ^ 64 := by omega
  have hl0 : (len == 0) = false := by
    cases hc : len == 0
    · rfl
    · have : len = 0 := by simpa using hc
      subst this
      exact absurd hlen (by decide)
  have hp0 : (UInt16.toUInt64 ps.val == 0) = false := by
    cases hc : UInt16.toUInt64 ps.val == 0
    · rfl
    · have h0 : UInt16.toUInt64 ps.val = 0 := by simpa using hc
      have : (UInt16.toUInt64 ps.val).toNat = 0 := by rw [h0]; rfl
      simp only [UInt16.toNat_toUInt64] at this
      omega
  have hps64 : (UInt16.toUInt64 ps.val).toNat = UInt16.toNat ps.val := UInt16.toNat_toUInt64 _
  have hend : (off + len.val).toNat = off.toNat + len.val.toNat := by
    rw [UInt64.toNat_add]; exact Nat.mod_eq_of_lt hfit
  simp only [hfit, ite_true, pure_bind, hl0, Bool.false_eq_true, ite_false, hp0, Bool.not_false,
    massert_true, u64_div_eq (x := off) (show (UInt16.toUInt64 ps.val).toNat ≠ 0 by omega),
    u64_sub_eq (x := off + len.val) (y := 1) (by rw [hend]; simp; omega),
    u64_div_eq (y := UInt16.toUInt64 ps.val) (show (UInt16.toUInt64 ps.val).toNat ≠ 0 by omega)]
  -- names of the run's constants
  obtain ⟨psN, hpsN⟩ : ∃ n, UInt16.toNat ps.val = n := ⟨_, rfl⟩
  obtain ⟨eN, heN⟩ : ∃ n, off.toNat + len.val.toNat = n := ⟨_, rfl⟩
  obtain ⟨lastN, hlastN⟩ : ∃ n, (eN - 1) / psN = n := ⟨_, rfl⟩
  rw [hpsN] at hps hL hps64 hmax hpages
  rw [heN] at hpast hfit hend
  have hs64 : UInt64.size = 2 ^ 64 := rfl
  have hlastE : ((UInt64.toNat (off + len.val) - UInt64.toNat 1).toUInt64.toNat /
      (UInt16.toUInt64 ps.val).toNat).toUInt64 = lastN.toUInt64 := by
    rw [hend, hps64, ← hlastN]
    congr 1
    have h1 : UInt64.toNat (1 : U64) = 1 := rfl
    rw [h1, Nat.toUInt64, UInt64.toNat_ofNat_of_lt' (by rw [hs64]; omega)]
  have hlastlt : lastN + 1 < 2 ^ 64 := by
    have : (eN - 1) / psN ≤ eN - 1 := Nat.div_le_self _ _
    omega
  have hfirst : (UInt64.toNat off / (UInt16.toUInt64 ps.val).toNat).toUInt64.toNat =
      off.toNat / psN := by
    rw [hps64, Nat.toUInt64, UInt64.toNat_ofNat_of_lt' (by
      have := Nat.div_le_self (UInt64.toNat off) psN; have := off.toNat_lt; rw [hs64]; omega)]
  rw [hlastE]
  -- the output list
  rw [wp_bind]
  refine wp_mono (Buf.wp_and (Buf.bufs_default hb) (Buf.bufs_default_stays w)) ?_
    (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
  intro out w1 ⟨⟨hb1, hv1, hk1, hu1⟩, hst1⟩
  rw [Post.bind_ok]
  simp only [Std.IterLaws.range_new, Std.IterLaws.range_into_iter, M.unwinding_pure, pure_bind]
  have hid1 : Idle w w1 := Idle.stays ⟨rfl, hi, hf⟩ hst1
  have hsp1 : Spared hs w w1 := Buf.spared_of_keeps hk1
  refine wp_rustLoop_variant
    (Inv := fun s w' => ∃ (out : IoBufs) (p : U64),
      s = (b, off, len, o, off + len.val, UInt16.toUInt64 ps.val, out,
        ⟨p, lastN.toUInt64, false⟩) ∧
      off.toNat / psN ≤ p.toNat ∧ p.toNat ≤ lastN + 1 ∧ Bufs w' (.bufs out :: hs) ∧
      view w' (.bufs out) = some (L.extract off.toNat (min eN (p.toNat * psN))) ∧
      Idle w w' ∧ Spared hs w w' ∧ Unmoved hs w w')
    (measure := fun s _ => lastN + 1 - s.2.2.2.2.2.2.2.start.toNat) ?_ ?_
  · intro st w' ⟨out', p, hst, hp1, hp2, hbo, hvo, hid, hsp, hun⟩
    subst hst
    simp only [Std.IterLaws.range_next, Std.IterLaws.rangeStep, M.unwinding_pure, pure_bind]
    have hlastT : (lastN.toUInt64).toNat = lastN := by
      rw [Nat.toUInt64, UInt64.toNat_ofNat_of_lt' (by rw [hs64]; omega)]
    have hdm := Nat.div_add_mod' (eN - 1) psN
    have hml := Nat.mod_lt (eN - 1) hps
    by_cases hlt : lastN.toUInt64 < p
    · -- the pages are done: the list holds less than the range, an error
      have hpe : p.toNat = lastN + 1 := by
        have := UInt64.lt_iff_toNat_lt.mp hlt
        omega
      simp only [hlt, or_true, ite_true]
      rw [wp_bind]
      refine M.wp_unwinding _ _ _ _ id ?_
      refine wp_mono (Buf.bufs_len hbo) ?_ (fun h => h) (fun _ h => h.elim) (fun h => h)
      intro n w2 ⟨hw2, a, ha, hn⟩
      subst hw2
      have hmin : min eN (p.toNat * psN) = eN := by
        rw [hpe]
        have : eN ≤ (lastN + 1) * psN := by rw [Nat.succ_mul, ← hlastN]; omega
        omega
      rw [hvo, hmin] at ha
      obtain rfl := Option.some.inj ha
      have hszlt : (L.extract off.toNat eN).size < len.val.toNat := by
        simp only [Array.size_extract]; omega
      rw [hn (by have := len.val.toNat_lt; omega)]
      have hne : ((⟨(L.extract off.toNat eN).size.toUInt64⟩ : Usize) != len) = true := by
        rw [bne_iff_ne]
        intro h
        have h2 := congrArg (fun u : Usize => u.val.toNat) h
        simp only at h2
        rw [PagedRead.toNat_toUInt64 (by have := len.val.toNat_lt; omega)] at h2
        omega
      rw [Post.bind_ok]
      simp only [hne, ite_true, bind_assoc]
      rw [wp_bind]
      refine wp_mono (Buf.wp_and (Buf.drop_bufs hbo) (Buf.drop_bufs_stays _ _ hbo)) ?_
        (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
      intro _ w3 ⟨⟨hb3, hsp3, hun3⟩, hst3⟩
      rw [Post.bind_ok, pure_bind, wp_pure]
      have hid3 : Idle w w3 := Idle.stays hid hst3
      exact ⟨hid3.1, hid3.2.1, hid3.2.2, hsp.trans hsp3,
        fun h hm => (hun3 h hm).trans (hun h hm), hb3, _, rfl⟩
    · -- page p: read it, append its part of the range, go on with p + 1
      have hple : p.toNat ≤ lastN := by
        have h1 : ¬ lastN.toUInt64.toNat < p.toNat := fun h => hlt (UInt64.lt_iff_toNat_lt.mpr h)
        omega
      have hex : decide (2 ^ 64 ≤ UInt64.toNat p + 1) = false := by
        simp only [decide_eq_false_iff_not, Nat.not_le]; omega
      simp only [hlt, or_false, Bool.false_eq_true, ite_false, hex]
      have hrp := read_page_eq b p (UInt16.toUInt64 ps.val) o
      simp only [Writer_Append.read_page, pure_bind, Future.await] at hrp
      simp only [Writer_Append.read_page, M.unwinding_pure, pure_bind]
      rw [wp_bind]
      refine M.wp_unwinding _ _ _ _ id ?_
      rw [wp_withDrops, hrp]
      have hh' : w'.disk.handle? b.id = some f := by rw [hid.1]; exact hh
      by_cases hpastf : f.visible.size < (p.toNat + 1) * (psN + 12)
      · -- the page lies past the file: its read fails, the list is dropped
        refine wp_mono (wp_readPage_out hid.2.1 hid.2.2 hh' p (UInt16.toUInt64 ps.val) o hbo
          (by rw [hps64]; omega)) ?_ (fun h => h)
          (fun w2 h => by rw [h.2]; exact crashKept_cutAt hi hid b _ _) (fun h => h)
        intro r w2 ⟨⟨e, hr⟩, hd2, hi2, hf2, hb2, hk2, hu2⟩
        subst hr
        rw [Post.bind_ok]
        simp only [M.unwinding_pure, pure_bind, core.ops.try_trait.FromResidual.from_residual,
          core.convert.From.from, bind_assoc]
        rw [wp_bind]
        refine wp_mono (Buf.wp_and (Buf.drop_bufs hb2) (Buf.drop_bufs_stays out' w2 hb2)) ?_
          (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
        intro _ w3 ⟨⟨hb3, hsp3, hun3⟩, hst3⟩
        rw [Post.bind_ok, wp_pure]
        have hid3 : Idle w w3 := Idle.stays ⟨hd2.trans hid.1, hi2, hf2⟩ hst3
        exact ⟨hid3.1, hid3.2.1, hid3.2.2,
          (hsp.trans (Buf.spared_of_keeps hk2).tail).trans hsp3,
          fun h hm => (hun3 h hm).trans ((hu2 h (List.mem_cons_of_mem _ hm)).trans (hun h hm)),
          hb3, _, rfl⟩
      -- the page lies in the file, so in the pages of L
      have hinf : (p.toNat + 1) * (psN + 12) ≤ f.visible.size := by omega
      have hpL : p.toNat * psN < L.size := by
        have h12 : 0 < psN + 12 := by omega
        have h1 : p.toNat + 1 ≤ (L.size + psN - 1) / psN :=
          Nat.le_of_mul_le_mul_right (Nat.le_trans hinf hpages) h12
        have h2 := (Nat.le_div_iff_mul_le hps).mp h1
        rw [Nat.succ_mul] at h2
        omega
      obtain ⟨-, x, hx, hxL, hxps⟩ := prefix_page hps hL hpL
      have hpend := page_end_exact hps hL hmax hpL hx hxL hxps hinf
      have hroom : (p.toNat + 1) * ((UInt16.toUInt64 ps.val).toNat + 12) < 2 ^ 64 := by
        rw [hps64]; omega
      refine wp_mono (wp_readPage hid.2.1 hid.2.2 hh' p (UInt16.toUInt64 ps.val) o hbo hroom) ?_
        (fun h => h) (fun w2 h => by rw [h.2]; exact crashKept_cutAt hi hid b _ _) (fun h => h)
      intro r w2 ⟨r0, hout, hd2, hi2, hf2, hb2, hk2, hu2, hr⟩
      rw [Post.bind_ok]
      cases r0 with
      | Err e =>
        -- a failed page read: the list is dropped and the error returned
        subst hr
        simp only [M.unwinding_pure, pure_bind, core.ops.try_trait.FromResidual.from_residual,
          core.convert.From.from, bind_assoc]
        rw [wp_bind]
        have hb2' : Bufs w2 (.bufs out' :: hs) := by simpa using hb2
        refine wp_mono (Buf.wp_and (Buf.drop_bufs hb2') (Buf.drop_bufs_stays out' w2 hb2')) ?_
          (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
        intro _ w3 ⟨⟨hb3, hsp3, hun3⟩, hst3⟩
        rw [Post.bind_ok, wp_pure]
        have hid3 : Idle w w3 := Idle.stays ⟨hd2.trans hid.1, hi2, hf2⟩ hst3
        exact ⟨hid3.1, hid3.2.1, hid3.2.2,
          (hsp.trans (Buf.spared_of_keeps hk2).tail).trans hsp3,
          fun h hm => (hun3 h hm).trans ((hu2 h (List.mem_cons_of_mem _ hm)).trans (hun h hm)),
          hb3, _, rfl⟩
      | Ok pr =>
        obtain ⟨buf, x0⟩ := pr
        obtain ⟨hr, -⟩ := hr
        subst hr
        -- the page is valid and the buffer shows its first x bytes
        have hpage : f.visible.extract (p.toNat * ((UInt16.toUInt64 ps.val).toNat + 12))
            (p.toNat * ((UInt16.toUInt64 ps.val).toNat + 12) +
              ((UInt16.toUInt64 ps.val).toNat + 12)) = pageAt psN f.visible p.toNat := by
          rw [hps64]; unfold pageAt; rw [Nat.succ_mul]
        obtain ⟨hres, hview⟩ : pageResult (pageAt psN f.visible p.toNat) = some x0 ∧
            view w2 (.buf buf) = some ((pageAt psN f.visible p.toNat).extract 0 x0.len.toNat) := by
          rcases hout with ⟨-, hin2⟩ | ⟨me, hme, -⟩
          · rw [hpage] at hin2; exact hin2
          · exact absurd hme (fun h => nomatch h)
        have hx0 : x0 = x := Option.some.inj (hres.symm.trans hx)
        subst hx0
        have hb2' : Bufs w2 (.buf buf :: .bufs out' :: hs) := by simpa using hb2
        have hbl : LawProof.blen buf = x0.len.toNat := by
          obtain ⟨a, ha, hsz2⟩ := Buf.buf_view hb2'
          rw [hview] at ha
          obtain rfl := Option.some.inj ha
          rw [← hsz2, Array.size_extract, pageAt_size psN f.visible p.toNat hinf]
          omega
        -- the overlap of the page with the range: inside the page and inside L
        have hpsucc : (p.toNat + 1) * psN = p.toNat * psN + psN := Nat.succ_mul _ _
        have hbig : p.toNat * psN + psN < 2 ^ 64 := by
          have := Nat.mul_le_mul (Nat.le_refl (p.toNat + 1)) (Nat.le_add_right psN 12)
          omega
        have hS0 : (p * UInt16.toUInt64 ps.val).toNat = p.toNat * psN := by
          rw [UInt64.toNat_mul, hps64]
          exact Nat.mod_eq_of_lt (by omega)
        have hxlt : x0.len.toNat < 2 ^ 64 := by have := x0.len.toNat_lt; omega
        have hE0 : (p * UInt16.toUInt64 ps.val + (LawProof.blen buf).toUInt64).toNat =
            p.toNat * psN + x0.len.toNat := by
          rw [UInt64.toNat_add, hS0, hbl, PagedRead.toNat_toUInt64 hxlt]
          exact Nat.mod_eq_of_lt (by omega)
        have hS0e : p.toNat * psN < eN := by
          have h1 : p.toNat * psN ≤ lastN * psN := Nat.mul_le_mul_right _ hple
          have h2 : lastN * psN ≤ eN - 1 := by rw [← hlastN]; exact Nat.div_mul_le_self _ _
          omega
        simp only [M.unwinding_pure, pure_bind, u64_max_eq, PagedRead.u64_min_eq, hS0, hE0, hend]
        -- names of the overlap
        obtain ⟨os, hos⟩ : ∃ n, max off.toNat (p.toNat * psN) = n := ⟨_, rfl⟩
        obtain ⟨oe, hoe'⟩ : ∃ n, min eN (p.toNat * psN + x0.len.toNat) = n := ⟨_, rfl⟩
        have hosT : os.toUInt64.toNat = os := PagedRead.toNat_toUInt64 (by omega)
        have hoeT : oe.toUInt64.toNat = oe := PagedRead.toNat_toUInt64 (by omega)
        rw [hos, hoe', PagedRead.u64_ge_eq, hosT, hoeT]
        by_cases hemp : oe ≤ os
        · -- no byte of the range in the page: BlobInsufficientLength, both buffers dropped
          simp only [show decide (oe ≤ os) = true from decide_eq_true hemp, ite_true,
            bind_assoc, pure_bind]
          rw [wp_bind]
          refine M.wp_unwinding _ _ _ _ id ?_
          refine wp_mono (Buf.wp_and (Buf.drop_buf hb2') (Buf.drop_buf_stays buf w2 hb2')) ?_
            (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
          intro _ w4 ⟨⟨hb4, hsp4, hun4⟩, hst4⟩
          rw [Post.bind_ok, wp_bind]
          refine wp_mono (Buf.wp_and (Buf.drop_bufs hb4) (Buf.drop_bufs_stays out' w4 hb4)) ?_
            (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
          intro _ w5 ⟨⟨hb5, hsp5, hun5⟩, hst5⟩
          rw [Post.bind_ok, wp_pure]
          have hid5 : Idle w w5 :=
            Idle.stays (Idle.stays ⟨hd2.trans hid.1, hi2, hf2⟩ hst4) hst5
          exact ⟨hid5.1, hid5.2.1, hid5.2.2,
            ((hsp.trans (Buf.spared_of_keeps hk2).tail).trans hsp4.tail).trans hsp5,
            fun h hm => (hun5 h hm).trans ((hun4 h (List.mem_cons_of_mem _ hm)).trans
              ((hu2 h (List.mem_cons_of_mem _ hm)).trans (hun h hm))),
            hb5, _, rfl⟩
        simp only [show decide (oe ≤ os) = false from decide_eq_false hemp,
          Bool.false_eq_true, ite_false]
        rw [PagedRead.u64_sub_eq (by rw [hosT, hS0]; omega),
          PagedRead.u64_sub_eq (by rw [hoeT, hS0]; omega), hosT, hoeT, hS0]
        simp only [M.unwinding_pure, pure_bind]
        -- the part of the page in the range: slice it, append it, drop the page
        obtain ⟨i0, hi0⟩ : ∃ u : Usize, U64.toUsize (os - p.toNat * psN).toUInt64 = u :=
          ⟨_, rfl⟩
        obtain ⟨j0, hj0⟩ : ∃ u : Usize, U64.toUsize (oe - p.toNat * psN).toUInt64 = u :=
          ⟨_, rfl⟩
        have hi0T : i0.val.toNat = os - p.toNat * psN := by
          rw [← hi0, PagedRead.u64_toUsize]
          exact PagedRead.toNat_toUInt64 (by omega)
        have hj0T : j0.val.toNat = oe - p.toNat * psN := by
          rw [← hj0, PagedRead.u64_toUsize]
          exact PagedRead.toNat_toUInt64 (by omega)
        rw [hi0, hj0, wp_bind]
        refine M.wp_unwinding _ _ _ _ id ?_
        refine wp_mono (Buf.wp_and (Buf.slice (s := .Included i0) (e := .Excluded j0)
            (core.ops.range.Range.mk i0 j0) rfl rfl rfl hb2')
            (Buf.slice_stays buf (core.ops.range.Range.mk i0 j0) w2 rfl rfl rfl hb2')) ?_
          (fun h => h.1 ⟨i0.val.toNat, j0.val.toNat, rfl, rfl, by omega, by omega⟩)
          (fun w3 h => by
            obtain ⟨-, -, -, -, -, -, hst⟩ := h.1
            exact crashKept_of_idle hi ⟨hd2.trans hid.1, hi2, hf2⟩ hst.1 hst.2.1)
          (fun h => h.1)
        intro c3 w3 ⟨⟨i', j', hi', hj', hij, hjb, hb3, hv3, hsp3, hun3⟩, hst3⟩
        cases hi'
        cases hj'
        rw [Post.bind_ok, wp_bind]
        have hb3' : Bufs w3 (.bufs out' :: .buf c3 :: .buf buf :: hs) :=
          Buf.perm hb3 (by
            exact ((List.Perm.swap _ _ _).cons _).trans (List.Perm.swap _ _ _))
        refine wp_mono (Buf.wp_and (Buf.append hb3') (Buf.append_stays out' c3 w3 hb3')) ?_
          (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
        intro r w4 ⟨⟨hb4, hv4, hsp4, hun4⟩, hst4⟩
        rw [Post.bind_ok, wp_bind]
        refine M.wp_unwinding _ _ _ _ id ?_
        have hb4' : Bufs w4 (.buf buf :: .bufs r.2 :: hs) := Buf.perm hb4 (List.Perm.swap _ _ _)
        refine wp_mono (Buf.wp_and (Buf.drop_buf hb4') (Buf.drop_buf_stays buf w4 hb4')) ?_
          (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
        intro _ w5 ⟨⟨hb5, hsp5, hun5⟩, hst5⟩
        rw [Post.bind_ok, wp_pure]
        -- the next state: page p + 1, the list with the part of page p
        have hp1T : (p + 1).toNat = p.toNat + 1 := by
          rw [UInt64.toNat_add]
          exact Nat.mod_eq_of_lt (by have : (1 : U64).toNat = 1 := rfl; rw [this]; omega)
        have hpart : ((pageAt psN f.visible p.toNat).extract 0 x0.len.toNat).extract
            (os - p.toNat * psN) (oe - p.toNat * psN) = L.extract os oe :=
          prefix_page_bytes hps hL hinf (by omega) (by omega) (by omega) (by omega) (by omega)
        have hfirstpart :
            L.extract off.toNat (min eN (p.toNat * psN)) = L.extract off.toNat os := by
          by_cases h : p.toNat * psN ≤ off.toNat
          · have e1 : os = off.toNat := by omega
            subst e1
            apply Array.ext_getElem?
            intro k
            rw [Array.getElem?_eq_none (by simp only [Array.size_extract]; omega),
              Array.getElem?_eq_none (by simp only [Array.size_extract]; omega)]
          · rw [show min eN (p.toNat * psN) = os by omega]
        have hoe2 : oe = min (min eN ((p.toNat + 1) * psN)) L.size := by omega
        have hv5 : view w5 (.bufs r.2) =
            some (L.extract off.toNat (min eN ((p + 1).toNat * psN))) := by
          rw [hun5 _ (List.mem_cons_self ..), hv4,
            hun3 _ (List.mem_cons_of_mem _ (List.mem_cons_self ..)), hu2 _ (List.mem_cons_self ..),
            hvo, hv3, hview, hi0T, hj0T]
          simp only [Option.map_some, Option.bind_some]
          rw [hpart, hfirstpart, extract_join L (by omega) (by omega), hp1T, hoe2,
            extract_min_size]
        refine ⟨⟨r.2, p + 1, rfl, by rw [hp1T]; omega, by rw [hp1T]; omega, hb5, hv5,
          Idle.stays (Idle.stays (Idle.stays ⟨hd2.trans hid.1, hi2, hf2⟩ hst3) hst4) hst5,
          ((((hsp.trans (Buf.spared_of_keeps hk2).tail).trans hsp3.tail).trans hsp4.tail).trans
            hsp5.tail),
          fun h hm => (hun5 h (List.mem_cons_of_mem _ hm)).trans ((hun4 h
            (List.mem_cons_of_mem _ hm)).trans ((hun3 h (List.mem_cons_of_mem _
            (List.mem_cons_of_mem _ hm))).trans ((hu2 h (List.mem_cons_of_mem _ hm)).trans
            (hun h hm))))⟩, ?_⟩
        show lastN + 1 - (p + 1).toNat < lastN + 1 - p.toNat
        rw [hp1T]
        omega
  · refine ⟨out, _, rfl, by rw [hfirst]; exact Nat.le_refl _, ?_, hb1, ?_, hid1, hsp1, hu1⟩
    · have h1 : UInt64.toNat off ≤ eN - 1 := by omega
      have := Nat.div_le_div_right (c := psN) h1
      rw [hfirst, ← hlastN]
      omega
    · rw [hv1, hfirst]
      congr 1
      have h1 := Nat.div_mul_le_self (UInt64.toNat off) psN
      apply Array.ext_getElem?
      intro k
      rw [Array.getElem?_eq_none (by simp),
        Array.getElem?_eq_none (by simp only [Array.size_extract]; omega)]

end Commonware.Proofs.PagedReadRange
