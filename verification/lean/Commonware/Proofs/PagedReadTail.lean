import Commonware.Proofs.PagedReadRangePast
import Commonware.Proofs.PagedReadRangeHealthy

/-!
# `Writer::read_tail` over the generated code

`read_tail(blob, physical_size, logical_page_size, len, read_options)` reads the last
physical page of a blob of whole pages, whose checksum length fixes the logical end, and
returns that end with the last `len` logical bytes. Bytes before the last page come from
`read_range`. This file proves, on a file whose pages are exactly the pages of its longest
recoverable prefix `L`, that it returns `|L|` and `L[|L| - len, |L|)`.

```text
 pages      | page 0 | ... | page q - 1 | page q: the last, it holds the end of L |
 L          [0 ........................................................ |L|)
 range                     [off = |L| - len ............................ |L|)
 off < q ps     read_range(off, q ps - off), then the last page from q ps
 off >= q ps    the last page from off
 end            the list holds L[off, |L|): the length check passes, Ok (|L|, list)
```

The end of the run (the slice of the last page, the append, the length check) is one block of
the generated function, which both walks below share (`htail`).
-/

namespace Commonware.Proofs.PagedReadRange

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Buf (Handle Bufs Keeps Unmoved Spared FootFrom foot view)
open Commonware.Proofs.Glue (PageFits pageRequest)
open Commonware.Proofs.Glue.Laws (PageOutcome pageHandles)
open Commonware.Proofs.PagedRead (widen_usize_u64 widen_nz16_u64 massert_true u64_div_eq
  u64_sub_eq)
open Commonware.Proofs.PagedInv (pageAt pageAt_size)
open Commonware.Proofs.Paged (pageResult)
open Commonware.Proofs.PagedJournal (ValidPrefix PrefixHeld pageResult_len get_extract)

/-- What `read_tail` leaves: the disk, nothing in flight, fresh tickets, `hs` spared and
unmoved. Ok: the logical end `|L|` and a list valid with `hs` that shows the last `len`
bytes of `L`. Err: `hs` still valid. A crash leaves the disk unchanged and only reads in flight
(`CrashKept`). -/
def tailPost (w : World) (hs : List Handle) (L : Bytes) (len : Usize) :
    Post (RRes (U64 × IoBufs)) where
  ok r w' := w'.disk = w.disk ∧ w'.pending = [] ∧ w'.Fresh ∧ Spared hs w w' ∧ Unmoved hs w w' ∧
    match r with
    | .Ok (n, out) => n.toNat = L.size ∧ Bufs w' (.bufs out :: hs) ∧
        view w' (.bufs out) = some (L.extract (L.size - len.val.toNat) L.size)
    | .Err _ => Bufs w' hs
  crash w' := CrashKept w w'

/-- What `read_tail` returns on a healthy run: Ok with the logical end `|L|` and a list
valid with `hs` that shows the last `len` bytes of `L`. No other outcome. -/
def tailHealthy (hs : List Handle) (L : Bytes) (len : Usize) : Post (RRes (U64 × IoBufs)) where
  ok r w' := ∃ n out, r = .Ok (n, out) ∧ n.toNat = L.size ∧ Bufs w' (.bufs out :: hs) ∧
    view w' (.bufs out) = some (L.extract (L.size - len.val.toNat) L.size)

/-- What `read_tail` leaves for a range longer than the logical bytes: an error, the disk
unchanged, nothing in flight. A crash leaves the disk unchanged and only reads in flight
(`CrashKept`). -/
def pastPost (w : World) : Post (RRes (U64 × IoBufs)) where
  ok r w' := w'.disk = w.disk ∧ w'.pending = [] ∧ ∃ e, r = .Err e
  crash w' := CrashKept w w'

/-- A length of no byte is 0. -/
theorem usize_beq_zero {n : Usize} (h : n.val.toNat = 0) : (n == 0) = true := by
  have : n.val = 0 := UInt64.toNat_inj.mp (by rw [show UInt64.toNat 0 = 0 from rfl]; omega)
  obtain ⟨v⟩ := n
  simp only at this
  subst this
  rfl

/-- A range of a range. -/
theorem extract_shift (L : Bytes) {a b c : Nat} (hab : a ≤ b) (hbc : b ≤ c) (hc : c ≤ L.size) :
    (L.extract a c).extract (b - a) (c - a) = L.extract b c := by
  apply Array.ext_getElem?
  intro k
  by_cases hk : k < c - b
  · rw [get_extract _ _ _ k (by omega) (by simp only [Array.size_extract]; omega),
      get_extract _ _ _ _ (by omega) (by omega), get_extract L b c k (by omega) (by omega)]
    congr 1
    omega
  · rw [Array.getElem?_eq_none (by simp only [Array.size_extract]; omega),
      Array.getElem?_eq_none (by simp only [Array.size_extract]; omega)]

/-- The last page `q` of a file whose pages are those of its longest recoverable prefix `L`:
a read of it that returns Ok gives a buffer of the bytes of `L` from the start of the page to
the end of `L`, with the logical start `q ps` and end `|L|` it reports. -/
theorem last_page_view {w : World} {f : File} {ps : core.num.nonzero.NonZero U16} {psN : Nat}
    (hps64 : (UInt16.toUInt64 ps.val).toNat = psN) (hps : 0 < psN) {L : Bytes}
    (hL : PrefixHeld psN f.visible L) (hmax : ∀ m, ValidPrefix psN f.visible m → m ≤ L.size)
    {q : Nat} (hqT : q.toUInt64.toNat = q) (hqL : q * psN < L.size)
    (hLq : L.size ≤ (q + 1) * psN) {buf : IoBuf} {x0 : ActiveChecksum} {hs : List Handle}
    (hout : PageOutcome w f.visible q.toUInt64 (UInt16.toUInt64 ps.val) (.Ok (buf, x0)))
    (hb : Bufs w (.buf buf :: hs)) (hsz : f.visible.size < 2 ^ 64) :
    view w (.buf buf) = some (L.extract (q * psN) L.size) ∧
      (q.toUInt64 * UInt16.toUInt64 ps.val).toNat = q * psN ∧
      (q.toUInt64 * UInt16.toUInt64 ps.val + (LawProof.blen buf).toUInt64).toNat = L.size := by
  obtain ⟨hinf, x, hx, hxL, hxps⟩ := prefix_page hps hL hqL
  have hpage : f.visible.extract (q.toUInt64.toNat * ((UInt16.toUInt64 ps.val).toNat + 12))
      (q.toUInt64.toNat * ((UInt16.toUInt64 ps.val).toNat + 12) +
        ((UInt16.toUInt64 ps.val).toNat + 12)) = pageAt psN f.visible q := by
    rw [hqT, hps64]; unfold pageAt; rw [Nat.succ_mul]
  obtain ⟨hres, hview⟩ : pageResult (pageAt psN f.visible q) = some x0 ∧
      view w (.buf buf) = some ((pageAt psN f.visible q).extract 0 x0.len.toNat) := by
    rcases hout with ⟨-, hin2⟩ | ⟨me, hme, -⟩
    · rw [hpage] at hin2; exact hin2
    · exact absurd hme (fun h => nomatch h)
  have hx0 : x0 = x := Option.some.inj (hres.symm.trans hx)
  subst hx0
  have hend := page_end_exact hps hL hmax hqL hres hxL hxps hinf
  have hqs : (q + 1) * psN = q * psN + psN := Nat.succ_mul _ _
  have hxe : q * psN + x0.len.toNat = L.size := by omega
  have hbl : LawProof.blen buf = x0.len.toNat := by
    obtain ⟨a, ha, hsz2⟩ := Buf.buf_view hb
    rw [hview] at ha
    obtain rfl := Option.some.inj ha
    rw [← hsz2, Array.size_extract, pageAt_size psN f.visible q hinf]
    omega
  have hcs := prefix_size_le hps hL
  have hPST : (q.toUInt64 * UInt16.toUInt64 ps.val).toNat = q * psN := by
    rw [UInt64.toNat_mul, hqT, hps64]
    exact Nat.mod_eq_of_lt (by omega)
  refine ⟨?_, hPST, ?_⟩
  · rw [hview]
    congr 1
    have h := prefix_page_bytes hps hL hinf (a := q * psN) (b := L.size) (n := x0.len.toNat)
      (Nat.le_refl _) (by omega) (Nat.le_refl _) hLq (by omega)
    rw [Nat.sub_self] at h
    have hBs : ((pageAt psN f.visible q).extract 0 x0.len.toNat).size = L.size - q * psN := by
      rw [Array.size_extract, pageAt_size psN f.visible q hinf]
      omega
    rw [← h, ← hBs, Array.extract_size]
  · rw [UInt64.toNat_add, hPST, hbl, PagedRead.toNat_toUInt64 (by omega),
      Nat.mod_eq_of_lt (by omega)]
    exact hxe

/-- `Writer::read_tail` returns the logical end and the last `len` bytes of a file whose pages
are those of its longest recoverable prefix `L`, or the error of a page read; on a healthy run,
Ok.

Premises: an idle world with fresh tickets, `b` a handle of the file `f`, the buffers `hs`
valid, a page size above 0, `L` the longest recoverable prefix of `f.visible`, `sz` the length of
the file, which is the pages of `L` (whole physical pages, the last one holding the end of `L`),
and at most `|L|` bytes. The healthy walk also takes a file inside the file limit.

Outcomes: `tailPost` (Ok: `|L|` and `L[|L| - len, |L|)`; Err: a page read failed), and on a
healthy run `tailHealthy` (Ok). No panic: the length check holds. No divergence. A crash (a
read in flight, or the abort of a slice whose share count would overflow) leaves the disk
unchanged. A healthy run has no crash: the buffer of the last page is the only handle of its
allocation when it is sliced (`Glue.Laws.get_page_lone`), as `read_range` changes no cell
that existed before it (`wp_read_range_cells`). -/
theorem read_tail_walks {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob} {f : File}
    (hh : w.disk.handle? b.id = some f) (sz : U64) (ps : core.num.nonzero.NonZero U16)
    (len : Usize) (o : commonware_runtime.ReadOptions) {hs : List Handle} (hb : Bufs w hs)
    (hps : 0 < UInt16.toNat ps.val) {L : Bytes} (hL : PrefixHeld (UInt16.toNat ps.val) f.visible L)
    (hmax : ∀ m, ValidPrefix (UInt16.toNat ps.val) f.visible m → m ≤ L.size)
    (hszv : sz.toNat = f.visible.size)
    (hpages : f.visible.size =
      (L.size + UInt16.toNat ps.val - 1) / UInt16.toNat ps.val * (UInt16.toNat ps.val + 12)) :
    (len.val.toNat ≤ L.size →
      wp (Writer_Append.read_tail.closure_0 b sz ps len o) (tailPost w hs L len) w) ∧
    (len.val.toNat ≤ L.size → f.visible.size + dataOffset ≤ fileMax →
      wph (Writer_Append.read_tail.closure_0 b sz ps len o) (tailHealthy hs L len) w) ∧
    (L.size < len.val.toNat →
      wp (Writer_Append.read_tail.closure_0 b sz ps len o) (pastPost w) w) := by
  have hv64 : f.visible.size < 2 ^ 64 := by rw [← hszv]; exact sz.toNat_lt
  have hcs := prefix_size_le hps hL
  unfold Writer_Append.read_tail.closure_0
  extract_lets bb141 blob3 psz lps len6 ro7 t10 t9 t13 t12 t16 ret t18 t24 t50 t53 bb131 t144
    lentE0 bb99 t100 jp jp2 jp3
  -- The end of the run: the last page from the start of the range, appended to the list of the
  -- pages before it, the length check, the result. Both walks end here. The slice of the last
  -- page crashes only when its buffer is not the only handle of its allocation.
  have htail : ∀ (buf : IoBuf) (PS LS off : U64) (out : IoBufs) (w2 : World)
      (R : Post (RRes (U64 × IoBufs))), len.val.toNat ≤ L.size →
      Bufs w2 (.bufs out :: .buf buf :: hs) →
      view w2 (.bufs out) = some (L.extract off.toNat (max off.toNat PS.toNat)) →
      view w2 (.buf buf) = some (L.extract PS.toNat L.size) → PS.toNat ≤ L.size →
      off.toNat = L.size - len.val.toNat → Idle w w2 → Spared hs w w2 → Unmoved hs w w2 →
      ¬ R.panic → (¬ LawProof.Lone w2 buf → ∀ w', CrashKept w w' → R.crash w') →
      (∀ out' w', Bufs w' (.bufs out' :: hs) →
        view w' (.bufs out') = some (L.extract (L.size - len.val.toNat) L.size) →
        Idle w w' → Spared hs w w' → Unmoved hs w w' → R.ok (.Ok (LS, out')) w') →
      wp (bb99 len buf PS LS off out) R w2 := by
    intro buf PS LS off out w2 R hlen hb2 hv2 hvb hPSL hoffT hid2 hsp2 hun2 hRp hRc hRo
    simp only [bb99, bb141, bb131]
    have hbB : Bufs w2 (.buf buf :: .bufs out :: hs) := Buf.perm hb2 (List.Perm.swap _ _ _)
    have hbl2 : LawProof.blen buf = L.size - PS.toNat := by
      obtain ⟨a, ha, hsz2⟩ := Buf.buf_view hbB
      rw [hvb] at ha
      obtain rfl := Option.some.inj ha
      rw [← hsz2, Array.size_extract]
      omega
    obtain ⟨st, hst⟩ : ∃ n, max off.toNat PS.toNat = n := ⟨_, rfl⟩
    rw [hst] at hv2
    have hstT : st.toUInt64.toNat = st := PagedRead.toNat_toUInt64 (by omega)
    simp only [u64_max_eq, M.unwinding_pure, pure_bind, hst]
    rw [u64_sub_eq (by rw [hstT]; omega)]
    simp only [M.unwinding_pure, pure_bind, hstT, core.ops.try_trait.Try.branch,
      show ∀ x : U64, core.convert.TryFrom.try_from (Self := Usize) (T := U64) x =
        pure (.Ok ⟨x⟩) from fun _ => rfl, core.result.Result.map_err_eq]
    -- the part of the last page from st: slice it
    obtain ⟨i0, hi0⟩ : ∃ u : Usize, (⟨(st - PS.toNat).toUInt64⟩ : Usize) = u := ⟨_, rfl⟩
    have hi0T : i0.val.toNat = st - PS.toNat := by
      rw [← hi0]; exact PagedRead.toNat_toUInt64 (by omega)
    rw [hi0, wp_bind]
    refine M.wp_unwinding _ _ _ _ hRp ?_
    refine wp_mono (Buf.wp_and (Buf.slice (s := .Included i0) (e := .Unbounded)
        (core.ops.range.RangeFrom.mk i0) rfl rfl rfl hbB)
        (Buf.slice_stays buf (core.ops.range.RangeFrom.mk i0) w2 rfl rfl rfl hbB)) ?_
      (fun h => (h.1 ⟨i0.val.toNat, LawProof.blen buf, rfl, rfl, by omega, Nat.le_refl _⟩).elim)
      (fun w3 h => by
        obtain ⟨-, -, -, -, -, hnl, hst3⟩ := h.1
        exact hRc hnl _ (crashKept_of_idle hi hid2 hst3.1 hst3.2.1))
      (fun h => h.1.elim)
    intro c3 w3 ⟨⟨i', j', hi', hj', hij, hjb, hb3, hv3, hsp3, hun3⟩, hst3⟩
    cases hi'
    cases hj'
    -- append it to the list
    rw [Post.bind_ok, wp_bind]
    have hb3' : Bufs w3 (.bufs out :: .buf c3 :: .buf buf :: hs) :=
      Buf.perm hb3 (((List.Perm.swap _ _ _).cons _).trans (List.Perm.swap _ _ _))
    refine wp_mono (Buf.wp_and (Buf.append hb3') (Buf.append_stays out c3 w3 hb3')) ?_
      (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
    intro r w4 ⟨⟨hb4, hv4, hsp4, hun4⟩, hst4⟩
    have hvr : view w4 (.bufs r.2) = some (L.extract off.toNat L.size) := by
      rw [hv4, hun3 _ (List.mem_cons_of_mem _ (List.mem_cons_self ..)), hv2, hv3, hvb, hi0T,
        hbl2]
      simp only [Option.map_some, Option.bind_some]
      rw [extract_shift L (by omega) (by omega) (Nat.le_refl _)]
      exact congrArg some (extract_join L (by omega) (by omega))
    -- the length check passes
    rw [Post.bind_ok, wp_bind]
    refine M.wp_unwinding _ _ _ _ hRp ?_
    refine wp_mono (Buf.bufs_len hb4) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    intro n w5 ⟨hw5, a, ha, hn⟩
    rw [hw5]
    rw [hvr] at ha
    obtain rfl := Option.some.inj ha
    have hsz5 : (L.extract off.toNat L.size).size = len.val.toNat := by
      simp only [Array.size_extract]; omega
    rw [hn (by rw [hsz5]; exact len.val.toNat_lt)]
    have heq : ((⟨(L.extract off.toNat L.size).size.toUInt64⟩ : Usize) == len) = true := by
      rw [hsz5]
      simp [Nat.toUInt64]
    rw [Post.bind_ok]
    simp only [heq, ite_true]
    -- drop the last page and return the list
    rw [wp_bind]
    have hb4' : Bufs w4 (.buf buf :: .bufs r.2 :: hs) := Buf.perm hb4 (List.Perm.swap _ _ _)
    refine wp_mono (Buf.wp_and (Buf.drop_buf hb4') (Buf.drop_buf_stays buf w4 hb4')) ?_
      (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
    intro _ w6 ⟨⟨hb6, hsp6, hun6⟩, hst6⟩
    rw [Post.bind_ok, wp_pure]
    refine hRo _ _ hb6 (by rw [hun6 _ (List.mem_cons_self ..), hvr, hoffT])
      (Idle.stays (Idle.stays (Idle.stays hid2 hst3) hst4) hst6)
      (((hsp2.trans hsp3.tail).trans hsp4.tail).trans hsp6.tail) ?_
    intro h hm
    exact (hun6 h (List.mem_cons_of_mem _ hm)).trans ((hun4 h (List.mem_cons_of_mem _
      hm)).trans ((hun3 h (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hm))).trans
      (hun2 h hm)))
  by_cases hz : sz = 0
  · -- an empty blob: L is empty; an empty range is Ok with nothing read, any other an error
    have hv0 : f.visible.size = 0 := by rw [← hszv, hz]; rfl
    have hL0 : L.size = 0 := by omega
    have hext : L.extract (L.size - len.val.toNat) L.size = #[] := by
      apply Array.ext_getElem?
      intro k
      rw [Array.getElem?_eq_none (by simp only [Array.size_extract]; omega),
        Array.getElem?_eq_none (by simp)]
    subst hz
    refine ⟨fun hlen => ?_, fun hlen _ => wph_of_wp ?_, fun hpast => ?_⟩
    rotate_right
    · have hl0 : (len == 0) = false := by
        cases hc : len == 0
        · rfl
        · have : len = 0 := by simpa using hc
          subst this
          exact absurd hpast (by rw [hL0]; decide)
      simp only [M.onDrops_pure_bind, wp_onDrops, t9, t10, psz, t12, t13, len6, t16, ret,
        show ((0 : U64) == 0) = true from rfl, hl0, Bool.false_eq_true, ite_true, ite_false,
        bb141, wp_pure]
      exact ⟨rfl, hi, _, rfl⟩
    all_goals
      simp only [M.onDrops_pure_bind, wp_onDrops, t9, t10, psz, t12, t13, len6,
        show ((0 : U64) == 0) = true from rfl, usize_beq_zero (n := len) (by omega), ite_true,
        bb141]
      rw [wp_bind]
      refine wp_mono (Buf.wp_and (Buf.bufs_default hb) (Buf.bufs_default_stays w)) ?_
        (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
      intro out w1 ⟨⟨hb1, hv1, hk1, hu1⟩, hst1⟩
      rw [Post.bind_ok, wp_pure]
    · have hid1 : Idle w w1 := Idle.stays ⟨rfl, hi, hf⟩ hst1
      exact ⟨hid1.1, hid1.2.1, hid1.2.2, Buf.spared_of_keeps hk1, hu1, by rw [hL0]; rfl, hb1,
        by rw [hv1, hext]⟩
    · exact ⟨0, out, rfl, by rw [hL0]; rfl, hb1, by rw [hv1, hext]⟩
  -- a blob of whole pages: the last one, page q, holds the end of L
  have hzf : (sz == 0) = false := by
    cases hc : sz == 0
    · rfl
    · exact absurd (by simpa using hc) hz
  obtain ⟨psN, hpsN⟩ : ∃ n, UInt16.toNat ps.val = n := ⟨_, rfl⟩
  have hps64 : (UInt16.toUInt64 ps.val).toNat = psN := by rw [UInt16.toNat_toUInt64, hpsN]
  have hpsP := hps
  have hLP := hL
  rw [hpsN] at hps hL hmax hpages
  have hpsLt : psN < 2 ^ 16 := by rw [← hpsN]; exact ps.val.toNat_lt
  have h12 : (UInt16.toUInt64 ps.val).toNat + UInt64.toNat 12 < 2 ^ 64 := by
    rw [hps64, show UInt64.toNat 12 = 12 from rfl]; omega
  have hP : (UInt16.toUInt64 ps.val + 12).toNat = psN + 12 := by
    rw [UInt64.toNat_add, hps64, show UInt64.toNat 12 = 12 from rfl]
    exact Nat.mod_eq_of_lt (by omega)
  obtain ⟨nP, hnP⟩ : ∃ n, (L.size + psN - 1) / psN = n := ⟨_, rfl⟩
  rw [hnP] at hpages
  have hszN : sz.toNat = nP * (psN + 12) := by rw [hszv, hpages]
  have hnP0 : 0 < nP := by
    rcases Nat.eq_zero_or_pos nP with h | h
    · exact absurd (UInt64.toNat_inj.mp (by rw [hszN, h, Nat.zero_mul]; rfl)) hz
    · exact h
  have hP0 : (UInt16.toUInt64 ps.val + 12 == 0) = false := by
    cases hc : UInt16.toUInt64 ps.val + 12 == 0
    · rfl
    · have h0 : UInt16.toUInt64 ps.val + 12 = 0 := by simpa using hc
      have := congrArg UInt64.toNat h0
      rw [hP] at this
      exact absurd this (by simp)
  have hmod : sz % (UInt16.toUInt64 ps.val + 12) = 0 := by
    apply UInt64.toNat_inj.mp
    rw [UInt64.toNat_mod, hP, hszN, Nat.mul_mod_left]
    rfl
  have hnP64 : nP < 2 ^ 64 := by
    have h1 := sz.toNat_lt
    have h2 := Nat.le_mul_of_pos_right nP (show 0 < psN + 12 by omega)
    rw [hszN] at h1
    omega
  have hdiv : (sz.toNat / (UInt16.toUInt64 ps.val + 12).toNat).toUInt64.toNat = nP := by
    rw [hP, hszN, Nat.mul_div_cancel _ (by omega)]
    exact PagedRead.toNat_toUInt64 hnP64
  have hsub := u64_sub_eq (x := (sz.toNat / (UInt16.toUInt64 ps.val + 12).toNat).toUInt64)
    (y := 1) (by rw [hdiv]; show 1 ≤ nP; omega)
  rw [hdiv] at hsub
  obtain ⟨q, hq⟩ : ∃ n, nP - UInt64.toNat 1 = n := ⟨_, rfl⟩
  rw [hq] at hsub
  have hq1 : q + 1 = nP := by rw [← hq]; show nP - 1 + 1 = nP; omega
  have hqT : q.toUInt64.toNat = q := PagedRead.toNat_toUInt64 (by omega)
  have hdm := Nat.div_add_mod' (L.size + psN - 1) psN
  have hml := Nat.mod_lt (L.size + psN - 1) hps
  rw [hnP] at hdm
  have hqs' : (q + 1) * psN = q * psN + psN := Nat.succ_mul _ _
  have hqs : nP * psN = q * psN + psN := by rw [← hq1]; exact hqs'
  have hLpos : 0 < L.size := by
    rcases Nat.eq_zero_or_pos L.size with h | h
    · rw [h] at hnP
      have : (0 + psN - 1) / psN = 0 := Nat.div_eq_of_lt (by omega)
      omega
    · exact h
  have hqL : q * psN < L.size := by omega
  have hLq : L.size ≤ (q + 1) * psN := by omega
  obtain ⟨hinf, x, hx, -, -⟩ := prefix_page hps hL hqL
  have hroom : (q.toUInt64.toNat + 1) * ((UInt16.toUInt64 ps.val).toNat + 12) < 2 ^ 64 := by
    rw [hqT, hps64, hq1, ← hszN]; exact sz.toNat_lt
  have hrp := read_page_eq b q.toUInt64 (UInt16.toUInt64 ps.val) o
  simp only [Writer_Append.read_page, pure_bind, Future.await] at hrp
  have hle : ∀ LS : U64, LS.toNat = L.size → len.val.toNat ≤ L.size → len.val ≤ LS :=
    fun LS h hlen => UInt64.le_iff_toNat_le.mpr (by rw [h]; exact hlen)
  have hltE : ∀ off PS : U64, U64.lt off PS = decide (off.toNat < PS.toNat) := fun _ _ => by
    simp [U64.lt, RInt.lt, PagedRead.toInt_u64]
  have hU : ∀ x : U64, core.convert.TryFrom.try_from (Self := Usize) (T := U64) x =
      pure (.Ok ⟨x⟩) := fun _ => rfl
  refine ⟨fun hlen => ?_, fun hlen hfile => ?_, fun hpast => ?_⟩
  · -- every run
    simp only [M.onDrops_pure_bind, wp_onDrops, t9, t10, psz, hzf, Bool.false_eq_true, ite_false,
      t18, lps, t24, t50, blob3, t53, ro7, jp, jp2, jp3, t100, bb131, bb141, len6, t12, t13, t16,
      ret, widen_nz16_u64, core.num.U64.checked_add_eq, h12, ite_true, pure_bind,
      core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch, core.num.U64.is_multiple_of_eq,
      hP0, hmod, show ((0 : U64) == 0) = true from rfl, Bool.not_false, massert_true,
      u64_div_eq (x := sz) (show (UInt16.toUInt64 ps.val + 12).toNat ≠ 0 by rw [hP]; omega),
      hsub, Writer_Append.read_page, Future.await, widen_usize_u64]
    rw [hrp, wp_bind]
    refine wp_mono (wp_readPage hi hf hh q.toUInt64 (UInt16.toUInt64 ps.val) o hb hroom) ?_
      (fun h => h) (fun w2 h => by rw [h.2]; exact crashKept_cutAt hi ⟨rfl, hi, hf⟩ b _ _)
      (fun h => h)
    intro r w1 ⟨r0, hout, hd1, hi1, hf1, hb1, hk1, hu1, hr⟩
    rw [Post.bind_ok]
    cases r0 with
    | Err e =>
      -- a failed read of the last page: its error
      subst hr
      simp only [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, pure_bind,
        wp_pure]
      exact ⟨hd1, hi1, hf1, Buf.spared_of_keeps hk1, hu1, by simpa using hb1⟩
    | Ok pr =>
      obtain ⟨buf, x0⟩ := pr
      obtain ⟨hr, -⟩ := hr
      subst hr
      have hb1' : Bufs w1 (.buf buf :: hs) := by simpa using hb1
      obtain ⟨hview, hPST, hLST⟩ :=
        last_page_view hps64 hps hL hmax hqT hqL hLq hout hb1' hv64
      obtain ⟨PS, hPS⟩ : ∃ u, q.toUInt64 * UInt16.toUInt64 ps.val = u := ⟨_, rfl⟩
      obtain ⟨LS, hLS⟩ : ∃ u, PS + (LawProof.blen buf).toUInt64 = u := ⟨_, rfl⟩
      rw [hPS] at hPST hLST
      rw [hLS] at hLST
      rw [← hPST] at hview
      rw [hPS, hLS]
      simp only [pure_bind, M.unwinding_pure, core.num.U64.checked_sub_eq, hle LS hLST hlen,
        ite_true]
      obtain ⟨off, hoff⟩ : ∃ u, LS - len.val = u := ⟨_, rfl⟩
      have hoffT : off.toNat = L.size - len.val.toNat := by
        rw [← hoff, UInt64.toNat_sub_of_le _ _ (hle LS hLST hlen), hLST]
      rw [hoff]
      have hun1 : Unmoved (.buf buf :: hs) w1 w1 := fun _ _ => rfl
      have hRo : ∀ out' w', Bufs w' (.bufs out' :: hs) →
          view w' (.bufs out') = some (L.extract (L.size - len.val.toNat) L.size) →
          Idle w w' → Spared hs w w' → Unmoved hs w w' →
          (tailPost w hs L len).ok (.Ok (LS, out')) w' := fun out' w' hb' hv' hid' hsp' hun' =>
        ⟨hid'.1, hid'.2.1, hid'.2.2, hsp', hun', hLST, hb', hv'⟩
      by_cases hlt : off.toNat < PS.toNat
      · -- the range starts before the last page: read_range reads the pages before it
        simp only [hltE, hlt, decide_true, ite_true]
        rw [u64_sub_eq (by omega)]
        simp only [M.unwinding_pure, pure_bind, hU, core.result.Result.map_err_eq,
          Writer_Append.read_range]
        obtain ⟨pl, hpl⟩ : ∃ u : Usize, (⟨(PS.toNat - off.toNat).toUInt64⟩ : Usize) = u :=
          ⟨_, rfl⟩
        have hplT : pl.val.toNat = PS.toNat - off.toNat := by
          rw [← hpl]; exact PagedRead.toNat_toUInt64 (by omega)
        rw [hpl, wp_bind]
        refine M.wp_unwinding _ _ _ _ id ?_
        rw [wp_withDrops]
        have hh1 : w1.disk.handle? b.id = some f := by rw [hd1]; exact hh
        have hrr := wp_read_range hi1 hf1 hh1 ps off pl o hb1' hpsP hLP (by omega)
          (by rw [hplT]; omega) hv64
        simp only [Writer_Append.read_range, pure_bind, Future.await] at hrr
        refine wp_mono hrr ?_ (fun h => h) (fun w2 h => CrashKept.of_idle hi ⟨hd1, hi1, hf1⟩ h)
          (fun h => h)
        intro r w2 ⟨hd2, hi2, hf2, hsp2, hun2, hr2⟩
        rw [Post.bind_ok]
        cases r with
        | Err e =>
          -- a failed read of a page before the last one: drop the last page, return the error
          simp only [M.unwinding_pure, pure_bind, core.ops.try_trait.FromResidual.from_residual,
            core.convert.From.from]
          rw [wp_bind]
          refine wp_mono (Buf.wp_and (Buf.drop_buf hr2) (Buf.drop_buf_stays buf w2 hr2)) ?_
            (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
          intro _ w3 ⟨⟨hb3, hsp3, hun3⟩, hst3⟩
          rw [Post.bind_ok, wp_pure]
          have hid3 : Idle w w3 := Idle.stays ⟨hd2.trans hd1, hi2, hf2⟩ hst3
          exact ⟨hid3.1, hid3.2.1, hid3.2.2,
            ((Buf.spared_of_keeps hk1).trans hsp2.tail).trans hsp3,
            fun h hm => (hun3 h hm).trans ((hun2 h (List.mem_cons_of_mem _ hm)).trans
              (hu1 h hm)), hb3⟩
        | Ok out =>
          obtain ⟨hb2, hv2⟩ := hr2
          simp only [M.unwinding_pure, pure_bind]
          refine htail buf PS LS off out w2 _ hlen hb2 ?_
            (by rw [hun2 _ (List.mem_cons_self ..)]; exact hview) (by omega) hoffT
            ⟨hd2.trans hd1, hi2, hf2⟩ ((Buf.spared_of_keeps hk1).trans hsp2.tail)
            (fun h hm => (hun2 h (List.mem_cons_of_mem _ hm)).trans (hu1 h hm)) id
            (fun _ _ h => h) hRo
          rw [hv2, hplT, show max off.toNat PS.toNat = PS.toNat by omega]
          congr 2
          omega
      · -- the range starts in the last page: no other page is read
        simp only [hltE, hlt, decide_false, Bool.false_eq_true, ite_false]
        rw [wp_bind]
        refine M.wp_unwinding _ _ _ _ id ?_
        refine wp_mono (Buf.wp_and (Buf.bufs_default hb1') (Buf.bufs_default_stays w1)) ?_
          (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
        intro out w2 ⟨⟨hb2, hv2, hk2, hu2⟩, hst2⟩
        rw [Post.bind_ok]
        refine htail buf PS LS off out w2 _ hlen hb2 ?_
          (by rw [hu2 _ (List.mem_cons_self ..)]; exact hview) (by omega) hoffT
          (Idle.stays ⟨hd1, hi1, hf1⟩ hst2)
          ((Buf.spared_of_keeps hk1).trans (Buf.spared_of_keeps hk2).tail)
          (fun h hm => (hu2 h (List.mem_cons_of_mem _ hm)).trans (hu1 h hm)) id
          (fun _ _ h => h) hRo
        rw [hv2, show max off.toNat PS.toNat = off.toNat by omega]
        congr 1
        apply Array.ext_getElem?
        intro k
        rw [Array.getElem?_eq_none (by simp),
          Array.getElem?_eq_none (by simp only [Array.size_extract]; omega)]
  · -- a healthy run
    simp only [M.onDrops_pure_bind, t9, t10, psz, hzf, Bool.false_eq_true, ite_false,
      t18, lps, t24, t50, blob3, t53, ro7, jp, jp2, jp3, t100, bb131, bb141, len6, t12, t13, t16,
      ret, widen_nz16_u64, core.num.U64.checked_add_eq, h12, ite_true, pure_bind,
      core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch, core.num.U64.is_multiple_of_eq,
      hP0, hmod, show ((0 : U64) == 0) = true from rfl, Bool.not_false, massert_true,
      u64_div_eq (x := sz) (show (UInt16.toUInt64 ps.val + 12).toNat ≠ 0 by rw [hP]; omega),
      hsub, Writer_Append.read_page, Future.await, widen_usize_u64]
    rw [wph_onDrops, hrp]
    refine wph_bind (wph_mono (wph_readPage hi hf hh q.toUInt64 (UInt16.toUInt64 ps.val) o hb
      (by rw [hqT, hps64]; exact hinf) hfile (by rw [hps64, hqT]; exact hx)) ?_
      (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim))
    intro r w1 ⟨buf, x0, hr, hout, hd1, hi1, hf1, hb1, hk1, hu1, hlone1⟩
    subst hr
    show wph _ _ w1
    obtain ⟨hview, hPST, hLST⟩ :=
      last_page_view hps64 hps hL hmax hqT hqL hLq hout hb1 hv64
    obtain ⟨PS, hPS⟩ : ∃ u, q.toUInt64 * UInt16.toUInt64 ps.val = u := ⟨_, rfl⟩
    obtain ⟨LS, hLS⟩ : ∃ u, PS + (LawProof.blen buf).toUInt64 = u := ⟨_, rfl⟩
    rw [hPS] at hPST hLST
    rw [hLS] at hLST
    rw [← hPST] at hview
    rw [hPS, hLS]
    simp only [pure_bind, M.unwinding_pure, core.num.U64.checked_sub_eq, hle LS hLST hlen, ite_true]
    obtain ⟨off, hoff⟩ : ∃ u, LS - len.val = u := ⟨_, rfl⟩
    have hoffT : off.toNat = L.size - len.val.toNat := by
      rw [← hoff, UInt64.toNat_sub_of_le _ _ (hle LS hLST hlen), hLST]
    rw [hoff]
    have hRo : ∀ out' w', Bufs w' (.bufs out' :: hs) →
        view w' (.bufs out') = some (L.extract (L.size - len.val.toNat) L.size) →
        Idle w w' → Spared hs w w' → Unmoved hs w w' →
        (tailHealthy hs L len).ok (.Ok (LS, out')) w' := fun out' w' hb' hv' _ _ _ =>
      ⟨LS, out', rfl, hLST, hb', hv'⟩
    by_cases hlt : off.toNat < PS.toNat
    · -- the range starts before the last page: read_range reads the pages before it
      simp only [hltE, hlt, decide_true, ite_true]
      rw [u64_sub_eq (by omega)]
      simp only [M.unwinding_pure, pure_bind, hU, core.result.Result.map_err_eq,
        Writer_Append.read_range]
      obtain ⟨pl, hpl⟩ : ∃ u : Usize, (⟨(PS.toNat - off.toNat).toUInt64⟩ : Usize) = u :=
        ⟨_, rfl⟩
      have hplT : pl.val.toNat = PS.toNat - off.toNat := by
        rw [← hpl]; exact PagedRead.toNat_toUInt64 (by omega)
      rw [hpl]
      refine wph_bind (wph_unwinding _ id ?_)
      rw [wph_congr_erase (M.erase_withDrops _ _)]
      have hh1 : w1.disk.handle? b.id = some f := by rw [hd1]; exact hh
      have hrr := wp_read_range_cells hi1 hf1 hh1 ps off pl o hb1 hpsP hLP (by omega)
        (by rw [hplT]; omega) hv64
      have hrh := wph_read_range hi1 hf1 hh1 ps off pl o hb1 hpsP hLP (by omega)
        (by rw [hplT]; omega) hfile
      simp only [Writer_Append.read_range, pure_bind, Future.await] at hrr hrh
      refine wph_mono (wph_and_wp hrr hrh) ?_ (fun h => h.1.elim) (fun _ h => h.2.elim)
        (fun h => h.1.elim)
      intro r w2 ⟨⟨hco2, hd2, hi2, hf2, hsp2, hun2, _⟩, ⟨out, hro, hb2, hv2⟩⟩
      subst hro
      show wph _ _ w2
      simp only [M.unwinding_pure, pure_bind]
      -- read_range changed no cell that existed: the last page's buffer is still alone
      have hlone2 : LawProof.Lone w2 buf := LawProof.lone_cellsOut hlone1 hco2
      refine wph_of_wp (htail buf PS LS off out w2 _ hlen hb2 ?_
        (by rw [hun2 _ (List.mem_cons_self ..)]; exact hview) (by omega) hoffT
        ⟨hd2.trans hd1, hi2, hf2⟩ ((Buf.spared_of_keeps hk1).trans hsp2.tail)
        (fun h hm => (hun2 h (List.mem_cons_of_mem _ hm)).trans (hu1 h hm)) id
        (fun hn => absurd hlone2 hn) hRo)
      rw [hv2, hplT, show max off.toNat PS.toNat = PS.toNat by omega]
      congr 2
      omega
    · -- the range starts in the last page: no other page is read
      simp only [hltE, hlt, decide_false, Bool.false_eq_true, ite_false]
      refine wph_bind_wp (M.wp_unwinding _ _ _ _ ?_ (Buf.wp_and (Buf.bufs_default hb1)
        (Buf.bufs_default_stays w1))) ?_ (fun h => h.1.elim) (fun _ h => h.1.elim)
        (fun h => h.1.elim)
      · exact fun h => h.1
      intro out w2 ⟨⟨hb2, hv2, hk2, hu2⟩, hst2⟩
      have hlone2 : LawProof.Lone w2 buf :=
        LawProof.lone_cellsOut hlone1 (Buf.CellsOut.of_stays hst2)
      refine wph_of_wp (htail buf PS LS off out w2 _ hlen hb2 ?_
        (by rw [hu2 _ (List.mem_cons_self ..)]; exact hview) (by omega) hoffT
        (Idle.stays ⟨hd1, hi1, hf1⟩ hst2)
        ((Buf.spared_of_keeps hk1).trans (Buf.spared_of_keeps hk2).tail)
        (fun h hm => (hu2 h (List.mem_cons_of_mem _ hm)).trans (hu1 h hm)) id
        (fun hn => absurd hlone2 hn) hRo)
      rw [hv2, show max off.toNat PS.toNat = off.toNat by omega]
      congr 1
      apply Array.ext_getElem?
      intro k
      rw [Array.getElem?_eq_none (by simp),
        Array.getElem?_eq_none (by simp only [Array.size_extract]; omega)]

  · -- a range longer than the logical bytes: an error
    simp only [M.onDrops_pure_bind, wp_onDrops, t9, t10, psz, hzf, Bool.false_eq_true, ite_false,
      t18, lps, t24, t50, blob3, t53, ro7, jp, jp2, jp3, t100, bb131, bb141, len6, t12, t13, t16,
      ret, widen_nz16_u64, core.num.U64.checked_add_eq, h12, ite_true, pure_bind,
      core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch, core.num.U64.is_multiple_of_eq,
      hP0, hmod, show ((0 : U64) == 0) = true from rfl, Bool.not_false, massert_true,
      u64_div_eq (x := sz) (show (UInt16.toUInt64 ps.val + 12).toNat ≠ 0 by rw [hP]; omega),
      hsub, Writer_Append.read_page, Future.await, widen_usize_u64]
    rw [hrp, wp_bind]
    refine wp_mono (wp_readPage hi hf hh q.toUInt64 (UInt16.toUInt64 ps.val) o hb hroom) ?_
      (fun h => h) (fun w2 h => by rw [h.2]; exact crashKept_cutAt hi ⟨rfl, hi, hf⟩ b _ _)
      (fun h => h)
    intro r w1 ⟨r0, hout, hd1, hi1, hf1, hb1, hk1, hu1, hr⟩
    rw [Post.bind_ok]
    cases r0 with
    | Err e =>
      subst hr
      simp only [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, pure_bind,
        wp_pure]
      exact ⟨hd1, hi1, e, rfl⟩
    | Ok pr =>
      -- the logical end is |L|, shorter than the range: checked_sub fails
      obtain ⟨buf, x0⟩ := pr
      obtain ⟨hr, -⟩ := hr
      subst hr
      have hb1' : Bufs w1 (.buf buf :: hs) := by simpa using hb1
      obtain ⟨-, -, hLST⟩ := last_page_view hps64 hps hL hmax hqT hqL hLq hout hb1' hv64
      have hnle : ¬ (len.val ≤ q.toUInt64 * UInt16.toUInt64 ps.val +
          (LawProof.blen buf).toUInt64) := fun h => by
        have := UInt64.le_iff_toNat_le.mp h
        omega
      simp only [pure_bind, M.unwinding_pure, core.num.U64.checked_sub_eq, hnle, ite_false,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
      rw [wp_bind]
      refine wp_mono (Buf.wp_and (Buf.drop_buf hb1') (Buf.drop_buf_stays buf w1 hb1')) ?_
        (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
      intro _ w2 ⟨_, hst2⟩
      rw [Post.bind_ok, wp_pure]
      exact ⟨hst2.1.trans hd1, hst2.2.1.trans hi1, _, rfl⟩


/-- `Writer::read_tail` of a blob whose length is not a whole number of physical pages returns
an error before any I/O: "The blob must contain only complete physical pages."

Premise: `sz` is not a multiple of the physical page size (`ps + 12` bytes).

Outcomes: Err with the world unchanged. Never Ok, a panic, a crash or divergence. -/
theorem wp_read_tail_torn (b : Blob) (sz : U64) (ps : core.num.nonzero.NonZero U16)
    (len : Usize) (o : commonware_runtime.ReadOptions) (w : World)
    (htorn : sz.toNat % (UInt16.toNat ps.val + 12) ≠ 0) :
    wp (Writer_Append.read_tail.closure_0 b sz ps len o)
      { ok := fun r w' => w' = w ∧ ∃ e, r = .Err e } w := by
  have hzf : (sz == 0) = false := by
    cases hc : sz == 0
    · rfl
    · have h0 : sz = 0 := by simpa using hc
      exact absurd (by rw [h0]; rfl) htorn
  have hps64 : (UInt16.toUInt64 ps.val).toNat = UInt16.toNat ps.val := UInt16.toNat_toUInt64 _
  have hpsLt := ps.val.toNat_lt
  have h12 : (UInt16.toUInt64 ps.val).toNat + UInt64.toNat 12 < 2 ^ 64 := by
    rw [hps64, show UInt64.toNat 12 = 12 from rfl]; omega
  have hP : (UInt16.toUInt64 ps.val + 12).toNat = UInt16.toNat ps.val + 12 := by
    rw [UInt64.toNat_add, hps64, show UInt64.toNat 12 = 12 from rfl]
    exact Nat.mod_eq_of_lt (by omega)
  have hP0 : (UInt16.toUInt64 ps.val + 12 == 0) = false := by
    cases hc : UInt16.toUInt64 ps.val + 12 == 0
    · rfl
    · have h0 : UInt16.toUInt64 ps.val + 12 = 0 := by simpa using hc
      have := congrArg UInt64.toNat h0
      rw [hP] at this
      exact absurd this (by simp)
  have hmod : (sz % (UInt16.toUInt64 ps.val + 12) == 0) = false := by
    cases hc : sz % (UInt16.toUInt64 ps.val + 12) == 0
    · rfl
    · have h0 : sz % (UInt16.toUInt64 ps.val + 12) = 0 := by simpa using hc
      have := congrArg UInt64.toNat h0
      rw [UInt64.toNat_mod, hP] at this
      exact absurd this htorn
  unfold Writer_Append.read_tail.closure_0
  simp only [pure_bind, M.onDrops_pure_bind, wp_onDrops, hzf, Bool.false_eq_true, ite_false,
    widen_nz16_u64, core.num.U64.checked_add_eq, h12, ite_true, core.option.Option.ok_or_eq,
    core.ops.try_trait.Try.branch, core.num.U64.is_multiple_of_eq, hP0, hmod, wp_pure]
  exact ⟨trivial, _, rfl⟩

end Commonware.Proofs.PagedReadRange
