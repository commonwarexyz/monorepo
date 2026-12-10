import Commonware.Proofs.PagedReadRangePast
import Commonware.Proofs.PagedRecoverHealthyTrunc

/-!
# `Writer::read_range` on a healthy run

On a healthy run (`M.Healthy`: no storage request fails, the process is not killed) a range
inside the recoverable prefix `L` of the file comes back as `Ok` with exactly the bytes of `L`
there. The walk is the one of `wp_read_range`, with each page read answered Ok
(`PagedRecover.wph_getPage`): every page the range spans lies in the pages that hold `L`, so it
lies in the file and validates.

```text
 page p of the range   inside the pages of L: in the file, valid, its checksum covers the
                       bytes of the range in it: the read is Ok, the overlap is not empty
 exit                  out shows L[off, off + len): the length check passes, Ok(out)
```

The calls under the cleanups of a panic (`M.unwinding`) run as their bodies do on a healthy run
that does not panic (`healthy_of_unwinding`).
-/

namespace Commonware.Prog

variable {α : Type}

/-- A run whose panics are replaced is healthy where the run itself is: the replaced panics end
the run, so they add no step. -/
theorem stepsOk_of_onPanic (p h : Prog α) (w : World) (hs : (p.onPanic h).StepsOk w) :
    p.StepsOk w := by
  induction p generalizing w with
  | op e k ih =>
    simp only [onPanic, StepsOk] at hs ⊢
    refine ⟨hs.1, ?_⟩
    have h2 := hs.2
    revert h2
    cases w.exec e with
    | next r w' => exact ih r w'
    | _ => intro _; trivial
  | mark m p ih => exact ih w hs
  | _ => trivial

/-- A run whose panics are replaced misses at least the polls of the run itself. -/
theorem misses_le_onPanic (p h : Prog α) (w : World) : p.misses w ≤ (p.onPanic h).misses w := by
  induction p generalizing w with
  | op e k ih =>
    simp only [onPanic, misses]
    cases w.exec e with
    | next r w' => dsimp only; have := ih r w'; omega
    | _ => dsimp only; omega
  | mark m p ih => exact ih w
  | _ => exact Nat.zero_le _

end Commonware.Prog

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
open Commonware.Proofs.PagedRecover (wph_rustLoop_variant wph_getPage)

variable {α β : Type}

/-- A healthy run of `m` under the cleanups of its panics is a healthy run of `m`. -/
theorem healthy_of_unwinding {cs : List (M Unit)} {m : M α} {w : World}
    (h : (M.unwinding cs m).Healthy w) : m.Healthy w := by
  obtain ⟨hs, B, hb⟩ := h
  refine ⟨fun n => Prog.stepsOk_of_onPanic _ _ w (by simpa using hs n), B, fun n => ?_⟩
  have h1 := Prog.misses_le_onPanic (m.tree n) (Prog.unwindThen (M.stackAt cs n)) w
  have h2 := hb n
  rw [M.tree_unwinding] at h2
  omega

/-- A `wph` fact that rules out a panic holds with any cleanups on the unwind path. -/
theorem wph_unwinding (cs : List (M Unit)) {m : M α} {Q : Post α} {w : World} (hQ : ¬ Q.panic)
    (h : wph m Q w) : wph (M.unwinding cs m) Q w :=
  fun hH => M.wp_unwinding cs m Q w hQ (h (healthy_of_unwinding hH))

/-- A first step under the cleanups of its panics, crossed by its `wp` fact with no panic, then
a healthy run of the rest. -/
theorem wph_unwind_seq (cs : List (M Unit)) {m : M α} {f : α → M β} {P : Post α} {Q : Post β}
    {w : World} (h : wp m P w) (hk : ∀ a w', P.ok a w' → wph (f a) Q w')
    (hp : P.panic → False) (hc : ∀ w', P.crash w' → Q.crash w') (hd : P.div → Q.div) :
    wph (M.unwinding cs m >>= f) Q w :=
  wph_bind_wp (M.wp_unwinding cs m { P with panic := False } w id
    (wp_mono h (fun _ _ h => h) hp (fun _ h => h) (fun h => h))) hk False.elim hc hd

/-- `Writer::read_page` on a healthy run, of a page that lies in the file and validates: Ok,
with what `wp_readPage` says of an Ok page read. -/
theorem wph_readPage {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob} {f : File}
    (hh : w.disk.handle? b.id = some f) (page ps : U64) (o : commonware_runtime.ReadOptions)
    {hs : List Handle} (hb : Bufs w hs)
    (hin : (page.toNat + 1) * (ps.toNat + 12) ≤ f.visible.size)
    (hfile : f.visible.size + dataOffset ≤ fileMax) {x : ActiveChecksum}
    (hval : pageResult (pageAt ps.toNat f.visible page.toNat) = some x) :
    wph (readPage b page ps o)
      { ok := fun r w' => ∃ buf chk,
          r = .Ok (buf, page * ps, page * ps + (LawProof.blen buf).toUInt64) ∧
          PageOutcome w' f.visible page ps (.Ok (buf, chk)) ∧ w'.disk = w.disk ∧
          w'.pending = [] ∧ w'.Fresh ∧ Bufs w' (.buf buf :: hs) ∧
          Keeps (foot w hs) w w' ∧ Unmoved hs w w' ∧ LawProof.Lone w' buf } w := by
  have hsucc : (page.toNat + 1) * (ps.toNat + 12) =
      page.toNat * (ps.toNat + 12) + (ps.toNat + 12) := Nat.succ_mul _ _
  have hroom : (page.toNat + 1) * (ps.toNat + 12) < 2 ^ 64 := by
    unfold fileMax dataOffset at hfile; omega
  unfold readPage
  rw [wph_onDrops]
  refine wph_bind (wph_mono (wph_and_wp (Buf.wp_and (Glue.Laws.get_page_spec hi hf hh page ps o hb)
    (Glue.Laws.get_page_lone hi hf hh page ps o hb))
    (wph_getPage hi hf hh page ps o hb (by omega) (by omega)
      (by rw [← hsucc]; exact hval))) ?_ (fun h => h.2.elim) (fun _ h => h.2.elim)
      (fun h => h.2.elim))
  intro r0 w' ⟨⟨h, hlone⟩, ⟨y, hy⟩⟩
  subst hy
  obtain ⟨hout, hd, hi', hf', hb', hk, hu, -, -, -⟩ := h
  obtain ⟨buf, chk⟩ := y
  show wph _ _ w'
  have hmul := Nat.mul_le_mul_left page.toNat (Nat.le_add_right ps.toNat 12)
  have h1 : page.toNat * ps.toNat < 2 ^ 64 := by omega
  obtain ⟨a, ha, hsz⟩ := Buf.buf_view (b := buf) (hs := hs) (by simpa using hb')
  have hlen : LawProof.blen buf ≤ ps.toNat + 12 := by
    simp only [PageOutcome, Glue.Laws.PageIn] at hout
    rcases hout with ⟨-, hin2⟩ | ⟨_, hne, -⟩
    · obtain ⟨-, hv⟩ := hin2
      rw [ha] at hv
      cases hv
      rw [← hsz, Array.size_extract, Array.size_extract]
      omega
    · cases hne
  have hb64 : LawProof.blen buf < 2 ^ 64 := by omega
  have h2 : (page * ps).toNat + (LawProof.blen buf).toUInt64.toNat < 2 ^ 64 := by
    have hm : (page * ps).toNat = page.toNat * ps.toNat := by
      rw [UInt64.toNat_mul]; exact Nat.mod_eq_of_lt h1
    have hv : (LawProof.blen buf).toUInt64.toNat = LawProof.blen buf := by
      simp [Nat.mod_eq_of_lt hb64]
    rw [hm, hv]
    omega
  simp only [h1, ite_true, Buf.buf_len'_eq, pure_bind, h2]
  exact wph_pure ⟨buf, chk, rfl, hout, hd, hi', hf', by simpa using hb', hk, hu, hlone buf chk rfl⟩

open Commonware.Buf (Spared) in
/-- `Writer::read_range` on a healthy run returns Ok with the logical bytes of a range inside
the recoverable prefix `L` of the file it reads.

Premises: those of `wp_read_range`, and a file inside the file limit of the storage.

Outcomes on a healthy run: Ok with a list valid with `hs` that shows `L[off, off + len)`.
Never an error, a panic, a crash or divergence. The buffer a page read returns is the only
handle of its allocation (`Glue.Laws.get_page_lone`), so its slice does not abort. -/
theorem wph_read_range {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob} {f : File}
    (hh : w.disk.handle? b.id = some f) (ps : core.num.nonzero.NonZero U16) (off : U64)
    (len : Usize) (o : commonware_runtime.ReadOptions) {hs : List Handle} (hb : Bufs w hs)
    (hps : 0 < UInt16.toNat ps.val)
    {L : Bytes} (hL : PrefixHeld (UInt16.toNat ps.val) f.visible L)
    (hlen : 0 < len.val.toNat) (hin : off.toNat + len.val.toNat ≤ L.size)
    (hfile : f.visible.size + dataOffset ≤ fileMax) :
    wph (do let fut ← Writer_Append.read_range b ps off len o; Future.await fut)
      { ok := fun r w' => ∃ out, r = .Ok out ∧ Bufs w' (.bufs out :: hs) ∧
          view w' (.bufs out) = some (L.extract off.toNat (off.toNat + len.val.toNat)) } w := by
  have hfit : off.toNat + len.val.toNat < 2 ^ 64 := by
    have := prefix_size_le hps hL
    unfold fileMax dataOffset at hfile
    omega
  unfold Writer_Append.read_range Writer_Append.read_range.closure_0
  simp only [pure_bind, Future.await, M.onDrops_pure_bind, core.num.U64.checked_add_eq,
    core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch, widen_usize_u64,
    widen_nz16_u64, wph_onDrops]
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
  rw [hpsN] at hps hL hps64
  rw [heN] at hin hfit hend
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
  refine wph_bind_wp (Buf.wp_and (Buf.bufs_default hb) (Buf.bufs_default_stays w)) ?_
    (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
  intro out w1 ⟨⟨hb1, hv1, hk1, hu1⟩, hst1⟩
  simp only [Std.IterLaws.range_new, Std.IterLaws.range_into_iter, M.unwinding_pure, pure_bind]
  have hid1 : Idle w w1 := Idle.stays ⟨rfl, hi, hf⟩ hst1
  have hsp1 : Spared hs w w1 := Buf.spared_of_keeps hk1
  refine wph_rustLoop_variant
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
    · -- the pages are done: the list holds the whole range, Ok
      have hpe : p.toNat = lastN + 1 := by
        have := UInt64.lt_iff_toNat_lt.mp hlt
        omega
      simp only [hlt, or_true, ite_true]
      refine wph_unwind_seq _ (Buf.bufs_len hbo) ?_ (fun h => h) (fun _ h => h.elim) (fun h => h)
      intro n w2 ⟨hw2, a, ha, hn⟩
      subst hw2
      have hmin : min eN (p.toNat * psN) = eN := by
        rw [hpe]
        have : eN ≤ (lastN + 1) * psN := by rw [Nat.succ_mul, ← hlastN]; omega
        omega
      rw [hvo, hmin] at ha
      obtain rfl := Option.some.inj ha
      have hsz : (L.extract off.toNat eN).size = len.val.toNat := by
        simp only [Array.size_extract]; omega
      rw [hn (by rw [hsz]; exact len.val.toNat_lt)]
      have hne : ((⟨(L.extract off.toNat eN).size.toUInt64⟩ : Usize) != len) = false := by
        rw [hsz]
        simp [Nat.toUInt64]
      simp only [hne, Bool.false_eq_true, ite_false]
      exact wph_pure ⟨_, rfl, hbo, by rw [hvo, hmin, heN]⟩
    · -- page p: read it (Ok on a healthy run), append its part of the range, go on
      have hple : p.toNat ≤ lastN := by
        have h1 : ¬ lastN.toUInt64.toNat < p.toNat := fun h => hlt (UInt64.lt_iff_toNat_lt.mpr h)
        omega
      have hex : decide (2 ^ 64 ≤ UInt64.toNat p + 1) = false := by
        simp only [decide_eq_false_iff_not, Nat.not_le]; omega
      simp only [hlt, or_false, Bool.false_eq_true, ite_false, hex]
      have hrp := read_page_eq b p (UInt16.toUInt64 ps.val) o
      simp only [Writer_Append.read_page, pure_bind, Future.await] at hrp
      simp only [Writer_Append.read_page, M.unwinding_pure, pure_bind]
      have hpL : p.toNat * psN < L.size := by
        have h1 : p.toNat * psN ≤ lastN * psN := Nat.mul_le_mul_right _ hple
        have h2 : lastN * psN ≤ eN - 1 := by rw [← hlastN]; exact Nat.div_mul_le_self _ _
        omega
      obtain ⟨hinf, x, hx, hxL, hxps⟩ := prefix_page hps hL hpL
      have hh' : w'.disk.handle? b.id = some f := by rw [hid.1]; exact hh
      refine wph_bind (wph_unwinding _ id ?_)
      rw [wph_congr_erase (M.erase_withDrops _ _), hrp]
      refine wph_mono (wph_readPage hid.2.1 hid.2.2 hh' p (UInt16.toUInt64 ps.val) o hbo
        (by rw [hps64]; exact hinf) hfile (by rw [hps64]; exact hx)) ?_ (fun h => h.elim)
        (fun _ h => h.elim) (fun h => h.elim)
      intro r w2 ⟨buf, x0, hr, hout, hd2, hi2, hf2, hb2, hk2, hu2, hlone⟩
      subst hr
      show wph _ _ w2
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
      have hb2' : Bufs w2 (.buf buf :: .bufs out' :: hs) := hb2
      have hbl : LawProof.blen buf = x0.len.toNat := by
        obtain ⟨a, ha, hsz2⟩ := Buf.buf_view hb2'
        rw [hview] at ha
        obtain rfl := Option.some.inj ha
        rw [← hsz2, Array.size_extract, pageAt_size psN f.visible p.toNat hinf]
        omega
      -- the overlap of the page with the range: nonempty, inside the page and inside L
      have hpsucc : (p.toNat + 1) * psN = p.toNat * psN + psN := Nat.succ_mul _ _
      have hbig : p.toNat * psN + psN < 2 ^ 64 := by
        have := Nat.mul_le_mul (Nat.le_refl (p.toNat + 1)) (Nat.le_add_right psN 12)
        unfold fileMax dataOffset at hfile
        omega
      have hS0 : (p * UInt16.toUInt64 ps.val).toNat = p.toNat * psN := by
        rw [UInt64.toNat_mul, hps64]
        exact Nat.mod_eq_of_lt (by omega)
      have hxlt : x0.len.toNat < 2 ^ 64 := by have := x0.len.toNat_lt; omega
      have hE0 : (p * UInt16.toUInt64 ps.val + (LawProof.blen buf).toUInt64).toNat =
          p.toNat * psN + x0.len.toNat := by
        rw [UInt64.toNat_add, hS0, hbl, PagedRead.toNat_toUInt64 hxlt]
        exact Nat.mod_eq_of_lt (by omega)
      have hoff1 : off.toNat < (p.toNat + 1) * psN := by
        have h1 := Nat.div_add_mod' off.toNat psN
        have h2 := Nat.mod_lt off.toNat hps
        have h3 := Nat.mul_le_mul_right psN hp1
        omega
      have hS0e : p.toNat * psN < eN := by
        have h1 : p.toNat * psN ≤ lastN * psN := Nat.mul_le_mul_right _ hple
        have h2 : lastN * psN ≤ eN - 1 := by rw [← hlastN]; exact Nat.div_mul_le_self _ _
        omega
      have hoe : min eN (p.toNat * psN + x0.len.toNat) = min eN ((p.toNat + 1) * psN) := by
        omega
      have hlt2 : max off.toNat (p.toNat * psN) < min eN (p.toNat * psN + x0.len.toNat) := by
        omega
      simp only [M.unwinding_pure, pure_bind, u64_max_eq, PagedRead.u64_min_eq, hS0, hE0, hend]
      -- names of the overlap
      obtain ⟨os, hos⟩ : ∃ n, max off.toNat (p.toNat * psN) = n := ⟨_, rfl⟩
      obtain ⟨oe, hoe'⟩ : ∃ n, min eN (p.toNat * psN + x0.len.toNat) = n := ⟨_, rfl⟩
      rw [hos, hoe'] at hlt2
      rw [hoe'] at hoe
      have hosT : os.toUInt64.toNat = os := PagedRead.toNat_toUInt64 (by omega)
      have hoeT : oe.toUInt64.toNat = oe := PagedRead.toNat_toUInt64 (by omega)
      rw [hos, hoe', PagedRead.u64_ge_eq, hosT, hoeT]
      simp only [show decide (oe ≤ os) = false from decide_eq_false (by omega),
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
      rw [hi0, hj0]
      refine wph_unwind_seq _ (Buf.wp_and (Buf.slice (s := .Included i0) (e := .Excluded j0)
          (core.ops.range.Range.mk i0 j0) rfl rfl rfl hb2')
          (Buf.slice_stays buf (core.ops.range.Range.mk i0 j0) w2 rfl rfl rfl hb2')) ?_
        (fun h => h.1 ⟨i0.val.toNat, j0.val.toNat, rfl, rfl, by omega, by omega⟩)
        (fun w3 h => by
          obtain ⟨_, _, -, -, -, hnl, -⟩ := h.1
          exact absurd hlone hnl)
        (fun h => h.1)
      intro c3 w3 ⟨⟨i', j', hi', hj', hij, hjb, hb3, hv3, hsp3, hun3⟩, hst3⟩
      cases hi'
      cases hj'
      have hb3' : Bufs w3 (.bufs out' :: .buf c3 :: .buf buf :: hs) :=
        Buf.perm hb3 (by
          exact ((List.Perm.swap _ _ _).cons _).trans (List.Perm.swap _ _ _))
      refine wph_bind_wp (Buf.wp_and (Buf.append hb3') (Buf.append_stays out' c3 w3 hb3')) ?_
        (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
      intro r w4 ⟨⟨hb4, hv4, hsp4, hun4⟩, hst4⟩
      have hb4' : Bufs w4 (.buf buf :: .bufs r.2 :: hs) := Buf.perm hb4 (List.Perm.swap _ _ _)
      refine wph_unwind_seq _ (Buf.wp_and (Buf.drop_buf hb4') (Buf.drop_buf_stays buf w4 hb4'))
        ?_ (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
      intro _ w5 ⟨⟨hb5, hsp5, hun5⟩, hst5⟩
      apply wph_pure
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
      have hv5 : view w5 (.bufs r.2) =
          some (L.extract off.toNat (min eN ((p + 1).toNat * psN))) := by
        rw [hun5 _ (List.mem_cons_self ..), hv4,
          hun3 _ (List.mem_cons_of_mem _ (List.mem_cons_self ..)), hu2 _ (List.mem_cons_self ..),
          hvo, hv3, hview, hi0T, hj0T]
        simp only [Option.map_some, Option.bind_some]
        rw [hpart, hfirstpart, extract_join L (by omega) (by omega), hp1T, ← hoe]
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
