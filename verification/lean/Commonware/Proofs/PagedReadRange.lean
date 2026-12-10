import Commonware.Proofs.Glue.PagedRead
import Commonware.Proofs.PagedPageCells
import Commonware.Proofs.PagedReadNew
import Commonware.Proofs.PagedWriterSessionBytes
import Commonware.Std.IterLaws

/-!
# `Writer::read_range` over the generated code

`read_range(blob, logical_page_size, offset, len, read_options)` reads every page that holds a
byte of the range, validates its checksum, and appends the part of the page that lies in the
range to an output list. This file proves that, on a file whose valid pages hold the logical
bytes `L` as a recoverable prefix (`PrefixHeld`), a range inside `L` comes back as exactly
the bytes of `L` there, or as the error of a page read.

```text
 pages      | page first | ... | page p | ... | page last |
 range              [off ...................... off + len)
 loop       out shows L[off, min (off + len) (p * ps))  before page p
 page p     read_page p: buf shows its first x logical bytes (x = the checksum's length)
            out.append(buf.slice(max off (p ps) - p ps .. min end (p ps + x) - p ps))
 exit       out shows L[off, off + len): the length check passes, Ok(out)
```

`read_page` (`readPage`, `read_page_eq`, `wp_readPage`) reads one page through
`Glue.Laws.get_page_spec`. The append of each part runs under the drops of the page and of the
list (`lent`), which `Buf.append` admits.
-/

namespace Commonware.Proofs.PagedReadRange

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Buf (Handle Bufs Keeps Unmoved FootFrom CellsOut foot view)
open Commonware.Proofs.Glue (PageFits pageRequest)
open Commonware.Proofs.Glue.Laws (PageOutcome pageHandles)
open Commonware.Proofs.PagedRead (widen_usize_u64 widen_nz16_u64 massert_true u64_div_eq u64_sub_eq)
open Commonware.Proofs.PagedInv (pageAt FullPage pageAt_size)
open Commonware.Proofs.Paged (pageResult)
open Commonware.Proofs.PagedJournal (ValidPrefix PrefixHeld Agree prefixHeld_iff pageAt_get
  get_extract pageResult_len)

/-- Page `p` of a file that holds `L` as a recoverable prefix, when `L` reaches into the
page: the page lies in the file, its checksum covers at most `ps` bytes, and at least those of
`L` in the page. -/
theorem prefix_page {ps : Nat} {c L : Bytes} (hps : 0 < ps) (hL : PrefixHeld ps c L) {p : Nat}
    (hp : p * ps < L.size) :
    (p + 1) * (ps + 12) ≤ c.size ∧ ∃ x, pageResult (pageAt ps c p) = some x ∧
      min L.size ((p + 1) * ps) ≤ p * ps + x.len.toNat ∧ x.len.toNat ≤ ps := by
  have hv := hL.valid
  have hdm := Nat.div_add_mod' L.size ps
  have hml := Nat.mod_lt L.size hps
  by_cases hfull : p < L.size / ps
  · obtain ⟨hin, a, ha, hal⟩ := hv.1 p hfull
    refine ⟨hin, a, ha, ?_, by omega⟩
    rw [Nat.succ_mul]
    omega
  · have hle : p ≤ L.size / ps := by
      rcases Nat.lt_or_ge p (L.size / ps + 1) with h | h
      · omega
      · have : (L.size / ps + 1) * ps ≤ p * ps := Nat.mul_le_mul_right _ h
        rw [Nat.succ_mul] at this
        omega
    have hq : p = L.size / ps := by omega
    have hm : L.size % ps ≠ 0 := by
      intro h0
      rw [hq] at hp
      omega
    obtain ⟨hin, x, hx, hl⟩ := hv.2 hm
    rw [← hq] at hin hx
    have h2 := pageResult_len hx
    have hsz := pageAt_size ps c p hin
    refine ⟨hin, x, hx, ?_, by omega⟩
    have : (p + 1) * ps = p * ps + ps := Nat.succ_mul _ _
    rw [hq] at this ⊢
    omega

/-- The logical bytes of page `p` that a buffer of its first `n` bytes shows, between `a` and
`b` of the logical offsets, are those of `L`, when the range lies in the page and in `L`. -/
theorem prefix_page_bytes {ps : Nat} {c L : Bytes} (hps : 0 < ps) (hL : PrefixHeld ps c L)
    {p : Nat} (hin : (p + 1) * (ps + 12) ≤ c.size) {a b n : Nat} (ha : p * ps ≤ a)
    (hab : a ≤ b) (hbL : b ≤ L.size) (hbp : b ≤ (p + 1) * ps) (hn : b - p * ps ≤ n) :
    ((pageAt ps c p).extract 0 n).extract (a - p * ps) (b - p * ps) = L.extract a b := by
  have hag := ((prefixHeld_iff hps).mp hL).2
  have hsz := pageAt_size ps c p hin
  have hpp : (p + 1) * ps = p * ps + ps := Nat.succ_mul _ _
  apply Array.ext_getElem?
  intro k
  by_cases hk : k < b - a
  · rw [get_extract _ _ _ k (by omega) (by simp only [Array.size_extract, hsz]; omega),
      get_extract _ 0 n _ (by omega) (by rw [hsz]; omega), Nat.zero_add,
      pageAt_get ps c p _ (by omega), get_extract L a b k (by omega) (by omega)]
    have h := hag p (a - p * ps + k) (by omega) (by omega)
    rw [show p * ps + (a - p * ps + k) = a + k by omega] at h
    exact h
  · rw [Array.getElem?_eq_none (by simp only [Array.size_extract]; omega),
      Array.getElem?_eq_none (by simp only [Array.size_extract]; omega)]

section eqn

variable {B : Type} [commonware_runtime.Blob B]

/-- `Writer::read_page`, awaited: the page read, then the logical start and end of the
bytes it validated. An overflow of the start or the end drops the page buffer. -/
def readPage (b : B) (page ps : U64) (o : commonware_runtime.ReadOptions) :
    M (RRes (IoBuf × U64 × U64)) :=
  M.onDrops [] do
  match ← (do let fut ← get_page_with_checksum_from_blob b page ps o; Future.await fut) with
  | .Err e => pure (.Err e)
  | .Ok (buf, _) =>
    if page.toNat * ps.toNat < 2 ^ 64 then do
      let n ← IoBuf.len' buf
      if (page * ps).toNat + n.val.toNat < 2 ^ 64 then
        pure (.Ok (buf, page * ps, page * ps + n.val))
      else do
        core.mem.drop_glue buf
        pure (.Err .OffsetOverflow)
    else do
      core.mem.drop_glue buf
      pure (.Err .OffsetOverflow)

theorem read_page_eq (b : B) (page ps : U64) (o : commonware_runtime.ReadOptions) :
    (do let fut ← Writer_Append.read_page b page ps o; Future.await fut) =
      readPage b page ps o := by
  unfold Writer_Append.read_page Writer_Append.read_page.closure_0 readPage
  simp only [M.onDrops_pure_bind, pure_bind, Future.await, bind_assoc]
  congr 1
  congr 1
  funext fut
  congr 1
  funext res
  cases res with
  | Err e => simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from]
  | Ok p =>
    obtain ⟨buf, chk⟩ := p
    simp only [core.ops.try_trait.Try.branch, pure_bind, core.num.U64.checked_mul_eq,
      M.unwinding_pure, core.option.Option.ok_or_eq, Buf.buf_len'_eq,
      PagedRead.widen_usize_u64, core.num.U64.checked_add_eq]
    have e2 : (page * ps).toNat + (LawProof.blen buf).toUInt64.toNat =
        page.toNat * ps.toNat % 2 ^ 64 + LawProof.blen buf % 2 ^ 64 := by
      simp [UInt64.toNat_mul]
    by_cases h1 : page.toNat * ps.toNat < 2 ^ 64
    · by_cases h2 : page.toNat * ps.toNat % 2 ^ 64 + LawProof.blen buf % 2 ^ 64 < 2 ^ 64
      · simp [h1, h2, core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
      · simp [h1, h2, core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    · simp [h1, core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]

end eqn

/-- `Writer::read_page` on the model storage, in an idle fresh world, for a page whose end in
the file fits a `u64`: the outcome of the page read (`Glue.Laws.get_page_spec`), and on Ok
the logical start `page * ps`, the end after the bytes the buffer shows, and the buffer as the
only handle of its allocation (`Glue.Laws.get_page_lone`). -/
theorem wp_readPage {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob} {f : File}
    (hh : w.disk.handle? b.id = some f) (page ps : U64) (o : commonware_runtime.ReadOptions)
    {hs : List Handle} (hb : Bufs w hs)
    (hroom : (page.toNat + 1) * (ps.toNat + 12) < 2 ^ 64) :
    wp (readPage b page ps o)
      { ok := fun r w' => ∃ r0, PageOutcome w' f.visible page ps r0 ∧ w'.disk = w.disk ∧
          w'.pending = [] ∧ w'.Fresh ∧ Bufs w' (pageHandles r0 ++ hs) ∧
          Keeps (foot w hs) w w' ∧ Unmoved hs w w' ∧
          match r0 with
          | .Ok (buf, _) =>
            r = .Ok (buf, page * ps, page * ps + (LawProof.blen buf).toUInt64) ∧
              LawProof.Lone w' buf
          | .Err e => r = .Err e
        crash := fun w' => PageFits page ps ∧ w' = w.cutAt (pageRequest b page ps) } w := by
  unfold readPage
  rw [wp_onDrops, wp_bind]
  refine wp_mono (Buf.wp_and (Glue.Laws.get_page_spec hi hf hh page ps o hb)
    (Glue.Laws.get_page_lone hi hf hh page ps o hb)) (fun r0 w' h => ?_) (fun h => h.1)
    (fun _ h => h.1) (fun h => h.1)
  obtain ⟨⟨hout, hd, hi', hf', hb', hk, hu, -, -, -⟩, hlone⟩ := h
  rw [Post.bind_ok]
  cases r0 with
  | Err e =>
    simp only [wp_pure]
    exact ⟨.Err e, hout, hd, hi', hf', hb', hk, hu, rfl⟩
  | Ok p =>
    obtain ⟨buf, chk⟩ := p
    have hmul := Nat.mul_le_mul_left page.toNat (Nat.le_add_right ps.toNat 12)
    have hroom' : page.toNat * (ps.toNat + 12) + (ps.toNat + 12) < 2 ^ 64 := by
      rw [← Nat.succ_mul]; exact hroom
    have h1 : page.toNat * ps.toNat < 2 ^ 64 := by omega
    obtain ⟨a, ha, hsz⟩ := Buf.buf_view (b := buf) (hs := hs) (by simpa using hb')
    have hlen : LawProof.blen buf ≤ ps.toNat + 12 := by
      simp only [PageOutcome, Glue.Laws.PageIn] at hout
      rcases hout with ⟨-, hin⟩ | ⟨_, hne, -⟩
      · obtain ⟨-, hv⟩ := hin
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
    have h2' : (page * ps).toNat + (⟨(LawProof.blen buf).toUInt64⟩ : Usize).val.toNat < 2 ^ 64 :=
      h2
    simp only [h1, ite_true, Buf.buf_len'_eq, pure_bind, h2, wp_pure]
    exact ⟨.Ok (buf, chk), hout, hd, hi', hf', hb', hk, hu, rfl, hlone buf chk rfl⟩

/-- `Writer::read_page` touches no cell that existed before it: every such cell keeps its slot,
and the buffer of an Ok result reaches only new cells (`Glue.Laws.get_page_cells`). The post
admits every other outcome: `wp_readPage` states them. -/
theorem readPage_cells {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob} {f : File}
    (hh : w.disk.handle? b.id = some f) (page ps : U64) (o : commonware_runtime.ReadOptions) :
    wp (readPage b page ps o)
      { ok := fun r w' => CellsOut [] w w' ∧
          ∀ buf s e, r = .Ok (buf, s, e) → FootFrom [] w w' [.buf buf]
        panic := True, crash := fun _ => True, div := True } w := by
  unfold readPage
  rw [wp_onDrops, wp_bind]
  refine wp_mono (Buf.wp_and (Glue.Laws.get_page_cells hi hf hh page ps o)
    (Glue.Laws.get_page_spec hi hf hh page ps o (Buf.bufs_nil w))) (fun r0 w' h => ?_)
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  obtain ⟨⟨hco, hft⟩, ⟨-, -, -, -, hb', -⟩⟩ := h
  rw [Post.bind_ok]
  cases r0 with
  | Err e =>
    simp only [wp_pure]
    exact ⟨hco, fun _ _ _ h => by cases h⟩
  | Ok p =>
    obtain ⟨buf, chk⟩ := p
    have hfb := hft buf chk rfl
    have hb1 : Bufs w' [.buf buf] := by simpa using hb'
    simp only [Buf.buf_len'_eq, pure_bind]
    split
    · split
      · rw [wp_pure]
        exact ⟨hco, fun b' s e h => by cases h; exact hfb⟩
      · -- an overflow of the end: the page buffer is dropped
        rw [wp_bind]
        refine wp_mono (Buf.drop_buf_stays buf w' hb1) (fun _ w2 h2 => ?_) (fun _ => trivial)
          (fun _ _ => trivial) (fun _ => trivial)
        simp only [Buf.staysPost] at h2
        rw [Post.bind_ok, wp_pure]
        exact ⟨hco.step hfb (Buf.CellsOut.of_stays h2), fun _ _ _ h => by cases h⟩
    · -- an overflow of the start: the page buffer is dropped
      rw [wp_bind]
      refine wp_mono (Buf.drop_buf_stays buf w' hb1) (fun _ w2 h2 => ?_) (fun _ => trivial)
        (fun _ _ => trivial) (fun _ => trivial)
      simp only [Buf.staysPost] at h2
      rw [Post.bind_ok, wp_pure]
      exact ⟨hco.step hfb (Buf.CellsOut.of_stays h2), fun _ _ _ h => by cases h⟩


/-- A recoverable prefix is no longer than the file: each page of logical bytes costs more
physical bytes. -/
theorem prefix_size_le {ps : Nat} {c L : Bytes} (hps : 0 < ps) (hL : PrefixHeld ps c L) :
    L.size ≤ c.size := by
  rcases Nat.eq_zero_or_pos L.size with h0 | hpos
  · omega
  · have hp : (L.size - 1) / ps * ps < L.size := by
      have := Nat.div_mul_le_self (L.size - 1) ps
      omega
    obtain ⟨hin, -⟩ := prefix_page hps hL hp
    have h1 := Nat.div_add_mod' (L.size - 1) ps
    have h2 := Nat.mod_lt (L.size - 1) hps
    have h3 := Nat.mul_le_mul (Nat.le_refl ((L.size - 1) / ps + 1)) (Nat.le_add_right ps 12)
    have h4 : ((L.size - 1) / ps + 1) * ps = (L.size - 1) / ps * ps + ps := Nat.succ_mul _ _
    omega

/-- `Ord::max` on `u64` is the larger number. -/
theorem u64_max_eq (a b : U64) :
    core.cmp.Ord.max (Self := U64) a b = pure (max a.toNat b.toNat).toUInt64 := by
  show pure (if (compare a b == Ordering.gt) = true then a else b) = _
  congr 1
  rw [PagedRead.u64_compare_gt]
  apply PagedRead.u64_ext
  have ha := a.toNat_lt
  have hb := b.toNat_lt
  by_cases h : b.toNat < a.toNat
  · rw [PagedRead.toNat_toUInt64 (by omega)]
    simp [h]; omega
  · rw [PagedRead.toNat_toUInt64 (by omega)]
    simp [h]; omega

/-- Two ranges of `L` laid end to end. -/
theorem extract_join (L : Bytes) {a m c : Nat} (h1 : a ≤ m) (h2 : m ≤ c) :
    L.extract a m ++ L.extract m c = L.extract a c := by
  rw [Array.extract_append_extract, Nat.min_eq_left h1, Nat.max_eq_right h2]

/-- What the loop of `read_range` keeps of the world: the disk, nothing in flight, fresh
tickets. -/
def Idle (w w' : World) : Prop := w'.disk = w.disk ∧ w'.pending = [] ∧ w'.Fresh

theorem Idle.stays {w w1 w2 : World} {fp : List Nat} (h : Idle w w1) (hs : Buf.Stays fp w1 w2) :
    Idle w w2 :=
  ⟨hs.1.trans h.1, hs.2.1.trans h.2.1,
    ⟨by rw [hs.2.2.1, hs.2.2.2.1]; exact h.2.2.done,
      by rw [hs.2.1, hs.2.2.2.1]; exact h.2.2.pending⟩⟩

/-- What a reader that started in `w` leaves where it crashes: the disk of `w`, and no disk a
crash there leaves that a crash at `w` does not leave. Only reads are in flight. -/
def CrashKept (w w' : World) : Prop :=
  w'.disk = w.disk ∧ ∀ d, crashStates w' d → crashStates w d

/-- A world with the disk and the requests in flight of an idle world of the run. -/
theorem crashKept_of_idle {w w1 w' : World} (hi : w.pending = []) (h : Idle w w1)
    (hd : w'.disk = w1.disk) (hp : w'.pending = w1.pending) : CrashKept w w' := by
  refine ⟨hd.trans h.1, fun d hc => ?_⟩
  rw [crashStates_idle (hp.trans h.2.1), hd, h.1] at hc
  exact (crashStates_idle hi d).mpr hc

/-- The cut of a page read in an idle world of the run. -/
theorem crashKept_cutAt {w w1 : World} (hi : w.pending = []) (h : Idle w w1) (b : Blob)
    (page ps : U64) : CrashKept w (w1.cutAt (pageRequest b page ps)) :=
  ⟨h.1, fun d hc => (crashKept_of_idle hi h rfl rfl).2 d
    ((crashStates_cutAt_of_leavesNothing h.2.1 rfl d).mp hc)⟩

/-- `CrashKept` of a call that starts in an idle world of the run. -/
theorem CrashKept.of_idle {w w1 w' : World} (hi : w.pending = []) (h : Idle w w1)
    (h' : CrashKept w1 w') : CrashKept w w' :=
  ⟨h'.1.trans h.1, fun d hc => (crashKept_of_idle hi h rfl rfl).2 d (h'.2 d hc)⟩

open Commonware.Buf (Spared) in
/-- `Writer::read_range` returns the logical bytes of a range inside the recoverable prefix `L`
of the file it reads, or the error of a page read, and touches no cell that existed before it.

Premises: an idle world with fresh tickets, `b` a handle of the file `f`, the buffers `hs`
valid, a page size above 0, the valid pages of `f.visible` hold `L` (`PrefixHeld`), a range of
at least one byte that ends inside `L`, a file shorter than `2 ^ 64` bytes.

Outcomes: Ok with a list valid with `hs` that shows `L[off, off + len)`. Err: the error of a page
read, `hs` still valid. Both with every cell that existed in its slot (`CellsOut []`), the disk
unchanged, nothing in flight, fresh tickets, and `hs` spared and unmoved. No panic, no
divergence. A crash (a read in flight, or the abort of a slice whose share count would
overflow) leaves the disk unchanged and only reads in flight (`CrashKept`). -/
theorem wp_read_range_cells {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob} {f : File}
    (hh : w.disk.handle? b.id = some f) (ps : core.num.nonzero.NonZero U16) (off : U64)
    (len : Usize) (o : commonware_runtime.ReadOptions) {hs : List Handle} (hb : Bufs w hs)
    (hps : 0 < UInt16.toNat ps.val)
    {L : Bytes} (hL : PrefixHeld (UInt16.toNat ps.val) f.visible L)
    (hlen : 0 < len.val.toNat) (hin : off.toNat + len.val.toNat ≤ L.size)
    (hsz : f.visible.size < 2 ^ 64) :
    wp (do let fut ← Writer_Append.read_range b ps off len o; Future.await fut)
      { ok := fun r w' => CellsOut [] w w' ∧ w'.disk = w.disk ∧ w'.pending = [] ∧ w'.Fresh ∧
          Spared hs w w' ∧ Unmoved hs w w' ∧
          match r with
          | .Ok out => Bufs w' (.bufs out :: hs) ∧
              view w' (.bufs out) = some (L.extract off.toNat (off.toNat + len.val.toNat))
          | .Err _ => Bufs w' hs
        crash := fun w' => CrashKept w w' } w := by
  have hfit : off.toNat + len.val.toNat < 2 ^ 64 := by
    have := prefix_size_le hps hL
    omega
  unfold Writer_Append.read_range Writer_Append.read_range.closure_0
  simp only [pure_bind, Future.await, M.onDrops_pure_bind, core.num.U64.checked_add_eq,
    core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch, widen_usize_u64,
    widen_nz16_u64, wp_onDrops]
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
  rw [wp_bind]
  refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.bufs_default hb) (Buf.bufs_default_stays w))
      (Buf.bufs_default_fresh w)) ?_
    (fun h => h.1.1) (fun _ h => h.1.1.elim) (fun h => h.1.1)
  intro out w1 ⟨⟨⟨hb1, hv1, hk1, hu1⟩, hst1⟩, hfr1⟩
  simp only [Buf.staysPost, Buf.freshPost] at hst1 hfr1
  have hco1 : CellsOut [] w w1 := Buf.CellsOut.of_stays hst1
  have hfo1 : FootFrom [] w w1 [.bufs out] := hfr1
  rw [Post.bind_ok]
  simp only [Std.IterLaws.range_new, Std.IterLaws.range_into_iter, M.unwinding_pure, pure_bind]
  have hid1 : Idle w w1 := Idle.stays ⟨rfl, hi, hf⟩ hst1
  have hsp1 : Spared hs w w1 := Buf.spared_of_keeps hk1
  refine wp_rustLoop_variant
    (Inv := fun s w' => ∃ (out : IoBufs) (p : U64),
      s = (b, off, len, o, off + len.val, UInt16.toUInt64 ps.val, out, ⟨p, lastN.toUInt64, false⟩) ∧
      off.toNat / psN ≤ p.toNat ∧ p.toNat ≤ lastN + 1 ∧ Bufs w' (.bufs out :: hs) ∧
      view w' (.bufs out) = some (L.extract off.toNat (min eN (p.toNat * psN))) ∧
      Idle w w' ∧ Spared hs w w' ∧ Unmoved hs w w' ∧ CellsOut [] w w' ∧
      FootFrom [] w w' [.bufs out])
    (measure := fun s _ => lastN + 1 - s.2.2.2.2.2.2.2.start.toNat) ?_ ?_
  · intro st w' ⟨out', p, hst, hp1, hp2, hbo, hvo, hid, hsp, hun, hco, hfo⟩
    subst hst
    simp only [Std.IterLaws.range_next, Std.IterLaws.rangeStep, M.unwinding_pure, pure_bind]
    have hlastT : (lastN.toUInt64).toNat = lastN := by
      rw [Nat.toUInt64, UInt64.toNat_ofNat_of_lt' (by rw [hs64]; omega)]
    have hdm := Nat.div_add_mod' (eN - 1) psN
    have hml := Nat.mod_lt (eN - 1) hps
    by_cases hlt : lastN.toUInt64 < p
    · -- the pages are done: the list holds the whole range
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
      have hsz : (L.extract off.toNat eN).size = len.val.toNat := by
        simp only [Array.size_extract]; omega
      rw [hn (by rw [hsz]; exact len.val.toNat_lt)]
      have hne : ((⟨(L.extract off.toNat eN).size.toUInt64⟩ : Usize) != len) = false := by
        rw [hsz]
        simp [Nat.toUInt64]
      rw [Post.bind_ok]
      simp only [hne, Bool.false_eq_true, ite_false, wp_pure]
      exact ⟨hco, hid.1, hid.2.1, hid.2.2, hsp, hun, hbo, by rw [hvo, hmin, heN]⟩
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
      have hpL : p.toNat * psN < L.size := by
        have h1 : p.toNat * psN ≤ lastN * psN := Nat.mul_le_mul_right _ hple
        have h2 : lastN * psN ≤ eN - 1 := by rw [← hlastN]; exact Nat.div_mul_le_self _ _
        omega
      obtain ⟨hinf, x, hx, hxL, hxps⟩ := prefix_page hps hL hpL
      have hroom : (p.toNat + 1) * ((UInt16.toUInt64 ps.val).toNat + 12) < 2 ^ 64 := by
        rw [hps64]; omega
      have hh' : w'.disk.handle? b.id = some f := by rw [hid.1]; exact hh
      refine wp_mono (Buf.wp_and
          (wp_readPage hid.2.1 hid.2.2 hh' p (UInt16.toUInt64 ps.val) o hbo hroom)
          (readPage_cells hid.2.1 hid.2.2 hh' p (UInt16.toUInt64 ps.val) o)) ?_
        (fun h => h.1) (fun w2 h => by rw [h.1.2]; exact crashKept_cutAt hi hid b _ _)
        (fun h => h.1)
      intro r w2 ⟨⟨r0, hout, hd2, hi2, hf2, hb2, hk2, hu2, hr⟩, hco2, hft2⟩
      -- no cell of w changed, and the list still reaches only new cells
      have hcoW2 : CellsOut [] w w2 := hco.trans hco2 (fun _ _ h => h)
      have hfoW2 : FootFrom [] w w2 [.bufs out'] :=
        Buf.FootFrom.keeps hfo (Buf.keeps_mono hk2 (Buf.foot_mono (fun x hx => by
          rw [List.mem_singleton] at hx; rw [hx]; exact List.mem_cons_self ..)))
          (LawProof.bufs_first hbo)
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
        exact ⟨hcoW2.step hfoW2 (Buf.CellsOut.of_stays hst3), hid3.1, hid3.2.1, hid3.2.2,
          (hsp.trans (Buf.spared_of_keeps hk2).tail).trans hsp3,
          fun h hm => (hun3 h hm).trans ((hu2 h (List.mem_cons_of_mem _ hm)).trans (hun h hm)),
          hb3⟩
      | Ok pr =>
        obtain ⟨buf, x0⟩ := pr
        obtain ⟨hr, -⟩ := hr
        subst hr
        have hfb : FootFrom [] w w2 [.buf buf] := LawProof.FootFrom.earlier (hft2 buf _ _ rfl) hco.1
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
        have hxpos := (pageResult_len hx).1
        have hbl : LawProof.blen buf = x0.len.toNat := by
          obtain ⟨a, ha, hsz2⟩ := Buf.buf_view hb2'
          rw [hview] at ha
          obtain rfl := Option.some.inj ha
          rw [← hsz2, Array.size_extract, pageAt_size psN f.visible p.toNat hinf]
          omega
        -- the overlap of the page with the range: nonempty, inside the page and inside L
        have hroom2 : (p.toNat + 1) * (psN + 12) < 2 ^ 64 := by omega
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
        obtain ⟨i0, hi0⟩ : ∃ u : Usize, U64.toUsize (os - p.toNat * psN).toUInt64 = u := ⟨_, rfl⟩
        obtain ⟨j0, hj0⟩ : ∃ u : Usize, U64.toUsize (oe - p.toNat * psN).toUInt64 = u := ⟨_, rfl⟩
        have hi0T : i0.val.toNat = os - p.toNat * psN := by
          rw [← hi0, PagedRead.u64_toUsize]
          exact PagedRead.toNat_toUInt64 (by omega)
        have hj0T : j0.val.toNat = oe - p.toNat * psN := by
          rw [← hj0, PagedRead.u64_toUsize]
          exact PagedRead.toNat_toUInt64 (by omega)
        rw [hi0, hj0, wp_bind]
        refine M.wp_unwinding _ _ _ _ id ?_
        refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.wp_and
            (Buf.slice (s := .Included i0) (e := .Excluded j0)
              (core.ops.range.Range.mk i0 j0) rfl rfl rfl hb2')
            (Buf.slice_stays buf (core.ops.range.Range.mk i0 j0) w2 rfl rfl rfl hb2'))
            (Buf.slice_fresh buf (core.ops.range.Range.mk i0 j0) w2 rfl rfl rfl hb2'))
            (Buf.slice_foot buf (core.ops.range.Range.mk i0 j0) w2 rfl rfl rfl hb2')) ?_
          (fun h => h.1.1.1 ⟨i0.val.toNat, j0.val.toNat, rfl, rfl, by omega, by omega⟩)
          (fun w3 h => by
            obtain ⟨-, -, -, -, -, -, hst⟩ := h.1.1.1
            exact crashKept_of_idle hi ⟨hd2.trans hid.1, hi2, hf2⟩ hst.1 hst.2.1)
          (fun h => h.1.1.1)
        intro c3 w3 ⟨⟨⟨⟨i', j', hi', hj', hij, hjb, hb3, hv3, hsp3, hun3⟩, hst3⟩, hfr3⟩, hft3⟩
        simp only [Buf.freshPost] at hfr3 hft3
        cases hi'
        cases hj'
        -- the slice changed only cells of the page, which are new
        have hcoW3 : CellsOut [] w w3 := hcoW2.step hfb (Buf.CellsOut.of_stays hst3)
        have hfcW3 : FootFrom [] w w3 [.buf c3] := hfb.trans hcoW2.1 hfr3
        have hfbW3 : FootFrom [] w w3 [.buf buf] := hfb.trans hcoW2.1 hft3
        have hfoW3 : FootFrom [] w w3 [.bufs out'] :=
          LawProof.FootFrom.spared hfoW2 hsp3 (Buf.forget hb2')
        rw [Post.bind_ok, wp_bind]
        have hb3' : Bufs w3 (.bufs out' :: .buf c3 :: .buf buf :: hs) :=
          Buf.perm hb3 (by
            exact ((List.Perm.swap _ _ _).cons _).trans (List.Perm.swap _ _ _))
        refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.append hb3')
            (Buf.append_stays out' c3 w3 hb3')) (Buf.append_fresh out' c3 w3 hb3')) ?_
          (fun h => h.1.1) (fun _ h => h.1.1.elim) (fun h => h.1.1)
        intro r w4 ⟨⟨⟨hb4, hv4, hsp4, hun4⟩, hst4⟩, hfr4⟩
        simp only [Buf.freshPost] at hfr4
        -- the append changed only cells of the list and the part, which are new
        have hfoc : FootFrom [] w w3 [.bufs out', .buf c3] := hfoW3.append hfcW3
        have hcoW4 : CellsOut [] w w4 := hcoW3.step hfoc (Buf.CellsOut.of_stays hst4)
        have hfrW4 : FootFrom [] w w4 [.bufs r.2] := hfoc.trans hcoW3.1 hfr4
        have hfbW4 : FootFrom [] w w4 [.buf buf] :=
          LawProof.FootFrom.spared hfbW3 hsp4 (Buf.forget (Buf.forget hb3'))
        rw [Post.bind_ok, wp_bind]
        refine M.wp_unwinding _ _ _ _ id ?_
        have hb4' : Bufs w4 (.buf buf :: .bufs r.2 :: hs) := Buf.perm hb4 (List.Perm.swap _ _ _)
        refine wp_mono (Buf.wp_and (Buf.drop_buf hb4') (Buf.drop_buf_stays buf w4 hb4')) ?_
          (fun h => h.1) (fun _ h => h.1.elim) (fun h => h.1)
        intro _ w5 ⟨⟨hb5, hsp5, hun5⟩, hst5⟩
        rw [Post.bind_ok, wp_pure]
        have hcoW5 : CellsOut [] w w5 := hcoW4.step hfbW4 (Buf.CellsOut.of_stays hst5)
        have hfoW5 : FootFrom [] w w5 [.bufs r.2] :=
          LawProof.FootFrom.spared hfrW4 hsp5 (Buf.forget hb4')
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
            (hun h hm)))), hcoW5, hfoW5⟩, ?_⟩
        show lastN + 1 - (p + 1).toNat < lastN + 1 - p.toNat
        rw [hp1T]
        omega
  · refine ⟨out, _, rfl, by rw [hfirst]; exact Nat.le_refl _, ?_, hb1, ?_, hid1, hsp1, hu1, hco1,
      hfo1⟩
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

open Commonware.Buf (Spared) in
/-- `Writer::read_range` returns the logical bytes of a range inside the recoverable prefix `L`
of the file it reads, or the error of a page read. Premises and outcomes: those of
`wp_read_range_cells`, without the cells. -/
theorem wp_read_range {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob} {f : File}
    (hh : w.disk.handle? b.id = some f) (ps : core.num.nonzero.NonZero U16) (off : U64)
    (len : Usize) (o : commonware_runtime.ReadOptions) {hs : List Handle} (hb : Bufs w hs)
    (hps : 0 < UInt16.toNat ps.val)
    {L : Bytes} (hL : PrefixHeld (UInt16.toNat ps.val) f.visible L)
    (hlen : 0 < len.val.toNat) (hin : off.toNat + len.val.toNat ≤ L.size)
    (hsz : f.visible.size < 2 ^ 64) :
    wp (do let fut ← Writer_Append.read_range b ps off len o; Future.await fut)
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = [] ∧ w'.Fresh ∧
          Spared hs w w' ∧ Unmoved hs w w' ∧
          match r with
          | .Ok out => Bufs w' (.bufs out :: hs) ∧
              view w' (.bufs out) = some (L.extract off.toNat (off.toNat + len.val.toNat))
          | .Err _ => Bufs w' hs
        crash := fun w' => CrashKept w w' } w :=
  wp_mono (wp_read_range_cells hi hf hh ps off len o hb hps hL hlen hin hsz)
    (fun _ _ h => h.2) id (fun _ h => h) id

end Commonware.Proofs.PagedReadRange
