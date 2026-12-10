import Commonware.Proofs.PagedReadBuf

/-!
# Building a page reader and a replay (`PageReader::new`, `Replay::new` of `read.rs`)

`PageReader::new` checks its arguments with three assertions and returns a reader positioned
at page 0 with nothing in flight.

```text
 assert  physical_blob_size % (page_size + 12) == 0
 assert  physical_blob_size / (page_size + 12) == ceil(logical_blob_size / page_size)
 assert  frozen tail, when given: not empty and of length logical_blob_size % page_size
 then    the frozen tail is not read from storage: physical_blob_size -= page_size + 12
```

When the assertions hold (`NewOk`) the frozen tail becomes a new `Bytes` (`Bytes::from`, a
buffer law) and the reader is `readerOf` of it (`wp_reader_new`). When one fails the call
drops the arguments it owns, the frozen tail and then the blob `Arc`, and panics
(`reader_new_fail`). No other path panics: the arithmetic cannot overflow. The assertions read
only the length field of the tail (`IoBuf::len`, `IoBuf::is_empty`).

```text
 an assertion fails    drop frozen tail    drop blob Arc            panic leaves
                                           (last one: blob's drop)
```

Hypothesis: `0 < page_size`, which every `NonZeroU16` meets (`NonZero.ne`).
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedRead

open Commonware
open commonware_runtime.iobuf.buf (IoBuf)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.read (PageReader Replay ReplayBuf BufferState)

theorem u64_beq_zero (x : U64) : (x == 0) = decide (x.toNat = 0) := by
  rw [u64_beq_eq]; rfl

theorem massert_true : massert true = pure () := rfl
theorem massert_false : massert false = (M.panic : M Unit) := rfl

/-- `Widen<u64> for usize` keeps the value. -/
theorem widen_usize_u64 (x : Usize) :
    commonware_utils.Widen.widen (Self := Usize) (T := U64) x = pure x.val := by
  first
    | rfl
    | exact (congrArg pure (usize_toU64 x) : (pure (Usize.toU64 x) : M U64) = pure x.val)

/-- `Widen<u64> for NonZeroU16` keeps the value. -/
theorem widen_nz16_u64 (x : core.num.nonzero.NonZero U16) :
    commonware_utils.Widen.widen (Self := core.num.nonzero.NonZero U16) (T := U64) x =
      pure (UInt16.toUInt64 x.val) := by
  first
    | rfl
    | simp [commonware_utils.Widen.widen, core.convert.From.«from»]

/-- The number of logical pages as `PageReader::new` computes it: the pages that hold `lbs`
bytes at `p` bytes each. -/
def logicalPages (lbs p : Nat) : Nat := if lbs = 0 then 0 else (lbs - 1) / p + 1

/-- `logicalPages` counts the full pages and one more for a partial page. -/
theorem logicalPages_eq (lbs p : Nat) (hp : 0 < p) :
    logicalPages lbs p = lbs / p + (if lbs % p = 0 then 0 else 1) := by
  unfold logicalPages
  have hd := Nat.div_add_mod lbs p
  have hr := Nat.mod_lt lbs hp
  generalize lbs / p = q at hd ⊢
  generalize lbs % p = r at hd hr ⊢
  by_cases h0 : lbs = 0
  · subst h0
    have hq : q = 0 := by
      rcases Nat.eq_zero_or_pos q with h | h
      · exact h
      · have := Nat.le_mul_of_pos_right p h
        omega
    have hr0 : r = 0 := by omega
    simp [hq, hr0]
  · simp only [h0, ite_false]
    by_cases hm : r = 0
    · subst hm
      cases q with
      | zero => simp at hd; omega
      | succ q' =>
        rw [Nat.mul_succ] at hd
        have hc : q' * p = p * q' := Nat.mul_comm _ _
        have hdiv : (lbs - 1) / p = q' :=
          Nat.div_eq_of_lt_le (by omega) (by rw [Nat.succ_mul]; omega)
        simp [hdiv]
    · have hc : q * p = p * q := Nat.mul_comm _ _
      have hdiv : (lbs - 1) / p = q :=
        Nat.div_eq_of_lt_le (by omega) (by rw [Nat.succ_mul]; omega)
      simp [hdiv, hm]

section

variable {B : Type}

/-- The handles a frozen tail given to `PageReader::new` stands for. -/
def tailHandles (partialPage : Option IoBuf) : List Buf.Handle :=
  (partialPage.map Buf.Handle.buf).toList

/-- `IoBuf::len`: "Number of bytes remaining in the buffer." It reads the length field. -/
theorem iobuf_len (b : IoBuf) : IoBuf.len' b = pure (usz (Buf.blen b)) :=
  Buf.buf_len'_eq b

/-- `IoBuf::is_empty`: "Whether the buffer is empty." It reads the length field. -/
theorem iobuf_is_empty (b : IoBuf) : IoBuf.is_empty b = pure (decide (Buf.blen b = 0)) := by
  rw [Buf.buf_is_empty_eq]
  congr 1

/-- The reader `PageReader::new` returns when the frozen tail it made is `tail`. The physical
size leaves out the frozen tail page. The replay ends at the end of the blob: its logical end is
the logical size and its physical end the physical size. -/
def readerOf (blob : Std.Arc B) (pbs lbs : U64) (tail : Option RBytes)
    (bufferPages : Usize)
    (ps : core.num.nonzero.NonZero U16) (opts : commonware_runtime.ReadOptions) : PageReader B :=
  ⟨blob, usz (ps.val.toNat + 12), U16.toUsize ps.val,
    match tail with
    | none => pbs
    | some _ => (pbs.toNat - (ps.val.toNat + 12)).toUInt64,
    lbs, tail, 0, usz ((bufferPages.val.toNat + 3) / 4), deque [], opts, lbs,
    match tail with
    | none => pbs
    | some _ => (pbs.toNat - (ps.val.toNat + 12)).toUInt64⟩

/-- The assertions of `PageReader::new`. They read the length of the frozen tail only. -/
def NewOk (pbs lbs : U64) (partialPage : Option IoBuf) (ps : core.num.nonzero.NonZero U16) :
    Prop :=
  pbs.toNat % (ps.val.toNat + 12) = 0 ∧
    pbs.toNat / (ps.val.toNat + 12) = logicalPages lbs.toNat ps.val.toNat ∧
    ∀ p, partialPage = some p → 0 < Buf.blen p ∧ Buf.blen p = lbs.toNat % ps.val.toNat

/-- What `PageReader::new` runs when an assertion fails. A panic drops the arguments the
function owns: the frozen tail, then the blob `Arc`, whose drop runs the destructor of the blob
when it is the last reference. Then the panic leaves the function. -/
def newFail [core.marker.Destruct B] (blob : Std.Arc B) (partialPage : Option IoBuf) :
    M (PageReader B) :=
  M.unwinding [core.mem.drop_glue partialPage, core.mem.drop_glue blob] M.panic

/-- A failed assertion of the generated code, whose drop flags still say it owns both
arguments, is `newFail`. -/
theorem newFail_eq [core.marker.Destruct B] (blob : Std.Arc B) (partialPage : Option IoBuf) :
    M.unwinding [core.mem.drop_glue_if true partialPage, core.mem.drop_glue_if true blob]
      (M.panic : M (PageReader B)) = newFail blob partialPage :=
  rfl

/--
`PageReader::new` up to the conversion of the frozen tail: when one of its three assertions
fails it drops its arguments and panics (`newFail`). Otherwise it converts the tail with
`Bytes::from`, whose panic would drop the blob `Arc` first, and returns `readerOf` of the
result. The assertions read only the length field of the tail. `hsz` says the frozen tail is a
Rust buffer (its length fits a `usize`).
-/
theorem reader_new_norm [core.marker.Destruct B] (blob : Std.Arc B) (pbs lbs : U64)
    (partialPage : Option IoBuf)
    (bufferPages : Usize) (ps : core.num.nonzero.NonZero U16)
    (opts : commonware_runtime.ReadOptions) (hps : 0 < ps.val.toNat)
    (hsz : ∀ p, partialPage = some p → Buf.blen p < 2 ^ 64) :
    PageReader.new blob pbs lbs partialPage bufferPages ps opts =
      if pbs.toNat % (ps.val.toNat + 12) = 0 ∧
          pbs.toNat / (ps.val.toNat + 12) = logicalPages lbs.toNat ps.val.toNat then
        match partialPage with
        | none => pure (readerOf blob pbs lbs none bufferPages ps opts)
        | some p =>
          if 0 < Buf.blen p ∧ Buf.blen p = lbs.toNat % ps.val.toNat then
            (do
              let y ← M.unwinding [core.mem.drop_glue blob]
                (core.convert.From.«from» (Self := RBytes) p)
              pure (readerOf blob pbs lbs (some y) bufferPages ps opts))
          else newFail blob partialPage
      else newFail blob partialPage := by
  unfold PageReader.new
  extract_lets z0 z1 zf bb31 bb27 bb9 tt t10 t15 t21 t20
  have hp := u16_toUsize ps.val
  have hlt := ps.val.toNat_lt
  have hpbs := pbs.toNat_lt
  have hlbs := lbs.toNat_lt
  have e12 : (12 : Usize).val.toNat = 12 := rfl
  have hadd : Usize.add (U16.toUsize ps.val) 12 = pure (usz (ps.val.toNat + 12)) := by
    rw [usize_add_eq (by rw [hp, e12]; omega), hp, e12]
  have e1 : (usz (ps.val.toNat + 12)).val.toNat = ps.val.toNat + 12 := usz_n (by omega)
  have hdiv : U64.div pbs (usz (ps.val.toNat + 12)).val =
      pure (pbs.toNat / (ps.val.toNat + 12)).toUInt64 := by
    rw [u64_div_eq (by rw [e1]; omega), e1]
  have hrem : U64.rem pbs (usz (ps.val.toNat + 12)).val =
      pure (pbs.toNat % (ps.val.toNat + 12)).toUInt64 := by
    rw [u64_rem_eq (by rw [e1]; omega), e1]
  have hrem2 : U64.rem lbs (U16.toUsize ps.val).val = pure (lbs.toNat % ps.val.toNat).toUInt64 := by
    rw [u64_rem_eq (by rw [hp]; omega), hp]
  have h34 : Usize.add 3 1 = pure 4 := rfl
  have hdc : core.num.Usize.div_ceil bufferPages 4 =
      pure (usz ((bufferPages.val.toNat + 3) / 4)) := by
    rw [usize_div_ceil]; rfl
  have em : (pbs.toNat % (ps.val.toNat + 12)).toUInt64.toNat = pbs.toNat % (ps.val.toNat + 12) :=
    toNat_toUInt64 (Nat.lt_of_le_of_lt (Nat.mod_le _ _) hpbs)
  have ed : (pbs.toNat / (ps.val.toNat + 12)).toUInt64.toNat = pbs.toNat / (ps.val.toNat + 12) :=
    toNat_toUInt64 (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hpbs)
  have er : (lbs.toNat % ps.val.toNat).toUInt64.toNat = lbs.toNat % ps.val.toNat :=
    toNat_toUInt64 (Nat.lt_of_le_of_lt (Nat.mod_le _ _) hlbs)
  -- The frozen tail page is inside the physical size once the assertions hold.
  have hge : pbs.toNat % (ps.val.toNat + 12) = 0 →
      pbs.toNat / (ps.val.toNat + 12) = logicalPages lbs.toNat ps.val.toNat →
      lbs.toNat % ps.val.toNat ≠ 0 → ps.val.toNat + 12 ≤ pbs.toNat := by
    intro hA hB hC
    have hd := Nat.div_add_mod pbs.toNat (ps.val.toNat + 12)
    rw [hA, hB, logicalPages_eq _ _ hps, ite_eq_right hC, Nat.mul_add, Nat.mul_one] at hd
    omega
  -- The part after the logical page count is known: the three assertions and the result.
  have hbb9 : ∀ lp : U64, lp.toNat = logicalPages lbs.toNat ps.val.toNat →
      bb9 blob pbs lbs partialPage bufferPages opts (U16.toUsize ps.val)
        (usz (ps.val.toNat + 12)) (pbs.toNat / (ps.val.toNat + 12)).toUInt64 lp tt tt =
      if pbs.toNat % (ps.val.toNat + 12) = 0 ∧
          pbs.toNat / (ps.val.toNat + 12) = logicalPages lbs.toNat ps.val.toNat then
        match partialPage with
        | none => pure (readerOf blob pbs lbs none bufferPages ps opts)
        | some p =>
          if 0 < Buf.blen p ∧ Buf.blen p = lbs.toNat % ps.val.toNat then
            (do
              let y ← M.unwinding [core.mem.drop_glue blob]
                (core.convert.From.«from» (Self := RBytes) p)
              pure (readerOf blob pbs lbs (some y) bufferPages ps opts))
          else newFail blob partialPage
      else newFail blob partialPage := by
    intro lp hlp
    simp only [bb9, bb31, bb27, z0, z1, zf, tt, newFail, core.mem.drop_glue_if, eq_self_iff_true,
      ite_true, Bool.false_eq_true, ite_false, M.unwinding_cons_pure, M.unwinding_cons_cons_pure,
      M.unwinding_cons_cons_cons_pure, M.unwinding_pure, pure_bind, usize_toU64, e1, hrem, hrem2,
      widen_usize_u64, h34, hdc, dq_new, iobuf_is_empty, iobuf_len, hp,
      show ¬ (ps.val.toNat + 12 = 0) by omega, show ¬ (ps.val.toNat = 0) by omega,
      decide_false, Bool.not_false, massert_true, em, ed, u64_beq_eq, er, u64_zero_n, hlp]
    by_cases hA : pbs.toNat % (ps.val.toNat + 12) = 0
    · by_cases hB : pbs.toNat / (ps.val.toNat + 12) = logicalPages lbs.toNat ps.val.toNat
      · simp only [hA, hB, decide_true, ite_true, and_self]
        cases partialPage with
        | none => simp only [core.option.Option.map, M.unwinding_pure, pure_bind, readerOf]
        | some p =>
          have eu : (usz (Buf.blen p)).val.toNat = Buf.blen p := usz_n (hsz p rfl)
          simp only [eu]
          by_cases hz : Buf.blen p = 0
          · simp only [hz, decide_true, ite_true, Nat.lt_irrefl, false_and, ite_false]
          · by_cases hC : Buf.blen p = lbs.toNat % ps.val.toNat
            · have hge' := hge hA hB (by omega)
              have hne : ¬ (lbs.toNat % ps.val.toNat = 0) := by omega
              have hpos : 0 < lbs.toNat % ps.val.toNat := by omega
              simp only [hC, hne, hpos, decide_false, Bool.false_eq_true, ite_false, decide_true,
                ite_true, and_self]
              rw [u64_sub_eq (by rw [e1]; exact hge'), e1]
              simp only [core.option.Option.map, M.unwinding_bind, M.unwinding_pure, pure_bind,
                bind_assoc, readerOf]
            · simp only [hz, decide_false, Bool.false_eq_true, ite_false, hC, and_false]
      · simp only [hA, hB, decide_true, ite_true, decide_false, Bool.false_eq_true, ite_false,
          and_false]
    · simp only [hA, decide_false, Bool.false_eq_true, ite_false, false_and]
  simp only [t10, t15, t21, t20, tt, core.num.nonzero.NonZero.get, M.unwinding_pure, pure_bind,
    hadd, usize_toU64, e1, hdiv, u64_beq_eq, u64_zero_n, show ¬ (ps.val.toNat + 12 = 0) by omega,
    show ¬ (ps.val.toNat = 0) by omega, decide_false, Bool.not_false, massert_true, hp]
  by_cases h0 : lbs.toNat = 0
  · simp only [decide_eq_true h0, ite_true]
    exact hbb9 z0 (by simp [z0, logicalPages, h0])
  · have ea : (lbs.toNat - 1).toUInt64.toNat = lbs.toNat - 1 := toNat_toUInt64 (by omega)
    have hq : (lbs.toNat - 1) / ps.val.toNat < 2 ^ 64 - 1 :=
      Nat.lt_of_le_of_lt (Nat.div_le_self _ _) (by omega)
    have eb : ((lbs.toNat - 1) / ps.val.toNat).toUInt64.toNat = (lbs.toNat - 1) / ps.val.toNat :=
      toNat_toUInt64 (by omega)
    simp only [decide_eq_false h0, Bool.false_eq_true, ite_false]
    rw [u64_sub_eq (by rw [u64_one_n]; omega), u64_one_n]
    simp only [M.unwinding_pure, pure_bind]
    rw [u64_div_eq (by rw [hp]; omega), ea, hp]
    simp only [pure_bind]
    rw [u64_add_eq (by rw [eb, u64_one_n]; omega), eb, u64_one_n]
    simp only [M.unwinding_pure, pure_bind]
    exact hbb9 _ (by rw [toNat_toUInt64 (by omega)]; simp [logicalPages, h0])

/--
`PageReader::new` with arguments that pass its assertions returns a reader positioned at page 0
with nothing in flight, holding a new `Bytes` of the frozen tail.

Premises: the three assertions hold (`NewOk`; when one fails the call drops its arguments and
panics, `reader_new_fail`), a page size that is not zero (every `NonZeroU16` is,
`NonZero.ne`), the frozen tail a Rust buffer (`hsz`), and the frozen tail valid in `w` with
any other handles `hs`.

Outcomes.
- ok: the reader is `readerOf` of the frozen tail `t` the call made: `Bytes::from` of the
  given page, which shows the bytes the page showed and is valid with `hs`. The given page is
  consumed. `hs` are spared (`Buf.Spared`) and keep their bytes, and the world changed only
  at cells the given page reached (`Stays`: disk, requests and trace as in `w`). Without a
  frozen tail the world is unchanged.
- panic: never.
- crash: only an abort of `Bytes::from` when it clones an external `Bytes` whose shared
  count would overflow, in a world that changed only at cells the given page reached.
- div: never.
-/
theorem wp_reader_new [core.marker.Destruct B] {w : World} {hs : List Buf.Handle}
    (blob : Std.Arc B) (pbs lbs : U64) (partialPage : Option IoBuf) (bufferPages : Usize)
    (ps : core.num.nonzero.NonZero U16) (opts : commonware_runtime.ReadOptions)
    (hok : NewOk pbs lbs partialPage ps) (hps : 0 < ps.val.toNat)
    (hsz : ∀ p, partialPage = some p → Buf.blen p < 2 ^ 64)
    (hb : Buf.Bufs w (tailHandles partialPage ++ hs)) :
    wp (PageReader.new blob pbs lbs partialPage bufferPages ps opts)
      { ok := fun r w' =>
          ∃ t, r = readerOf blob pbs lbs t bufferPages ps opts ∧
            (partialPage = none → t = none ∧ w' = w) ∧
            (∀ p, partialPage = some p →
              ∃ y, t = some y ∧ Buf.view w' (.bytes y) = Buf.view w (.buf p)) ∧
            Buf.Bufs w' ((t.map Buf.Handle.bytes).toList ++ hs) ∧
            Buf.Spared hs w w' ∧ Buf.Unmoved hs w w' ∧
            Buf.Stays (Buf.foot w (tailHandles partialPage)) w w'
        crash := fun w' => Buf.Stays (Buf.foot w (tailHandles partialPage)) w w' } w := by
  rw [reader_new_norm blob pbs lbs partialPage bufferPages ps opts hps hsz,
    ite_eq_left ⟨hok.1, hok.2.1⟩]
  cases partialPage with
  | none =>
    rw [wp_pure]
    exact ⟨none, rfl, fun _ => ⟨rfl, rfl⟩, fun p hp => (nomatch hp), hb, Buf.spared_refl _ _,
      fun _ _ => rfl, Buf.stays_refl _ _⟩
  | some p =>
    dsimp only
    rw [ite_eq_left (hok.2.2 p rfl), wp_bind]
    have hb' : Buf.Bufs w (.buf p :: hs) := hb
    refine M.wp_unwinding_of_noPanic _ _ _ _ (wp_mono (Buf.wp_and (Buf.into_bytes_view hb')
      (Buf.into_bytes_stays p w hb')) ?_ (fun h => h.1.elim) (fun _ h => h.1) (fun h => h.1.elim))
    rintro y w' ⟨⟨hb1, hv1, hk1, hu1⟩, hst1⟩
    show wp _ _ w'
    rw [wp_pure]
    exact ⟨some y, rfl, fun h => (nomatch h), fun q hq => by cases hq; exact ⟨y, rfl, hv1⟩, hb1,
      hk1, hu1, hst1⟩

/--
When one of its assertions fails, `PageReader::new` drops the frozen tail, then the blob `Arc`
(the blob's destructor runs when that `Arc` is the last reference), then panics. Rust drops
the arguments a function owns on the unwind edge of a failed assertion.

Premises: a page size that is not zero, the frozen tail a Rust buffer (`hsz`), and an
assertion that fails (`h`). The outcomes of `newFail` are those of the two drops followed
by a panic.
-/
theorem reader_new_fail [core.marker.Destruct B] (blob : Std.Arc B) (pbs lbs : U64)
    (partialPage : Option IoBuf) (bufferPages : Usize) (ps : core.num.nonzero.NonZero U16)
    (opts : commonware_runtime.ReadOptions) (hps : 0 < ps.val.toNat)
    (hsz : ∀ p, partialPage = some p → Buf.blen p < 2 ^ 64)
    (h : ¬ NewOk pbs lbs partialPage ps) :
    PageReader.new blob pbs lbs partialPage bufferPages ps opts = newFail blob partialPage := by
  rw [reader_new_norm blob pbs lbs partialPage bufferPages ps opts hps hsz]
  by_cases hAB : pbs.toNat % (ps.val.toNat + 12) = 0 ∧
      pbs.toNat / (ps.val.toNat + 12) = logicalPages lbs.toNat ps.val.toNat
  · rw [ite_eq_left hAB]
    cases partialPage with
    | none => exact absurd ⟨hAB.1, hAB.2, fun p hp => nomatch hp⟩ h
    | some p =>
      have hC : ¬ (0 < Buf.blen p ∧ Buf.blen p = lbs.toNat % ps.val.toNat) := by
        intro hC
        exact h ⟨hAB.1, hAB.2, fun q hq => by cases hq; exact hC⟩
      simp only [if_neg hC]
  · rw [ite_eq_right hAB]

/-- Without a frozen tail the drops of a failed assertion start with the drop of the blob
`Arc`, an atomic step on its count: the call is no bare panic. -/
theorem newFail_ne_panic [core.marker.Destruct B] (blob : Std.Arc B) :
    newFail blob none ≠ (M.panic : M (PageReader B)) := by
  intro h
  have h1 : (newFail blob none).tree 1 = Prog.panic := by rw [h]; rfl
  change Prog.mark .unwind _ = Prog.panic at h1
  cases h1

/--
FINDING. A failed assertion of `PageReader::new` is no bare panic: the call first drops the
frozen tail and the blob `Arc`, and the drop of the last `Arc` runs the blob's destructor
before the panic leaves (`reader_new_fail`). Here a physical size of one byte, which no
physical page divides, and no frozen tail.

Premise: a page size that is not zero. Outcome: an inequality of computations.
-/
theorem reader_new_not_panic [core.marker.Destruct B] (blob : Std.Arc B) (lbs : U64)
    (bufferPages : Usize) (ps : core.num.nonzero.NonZero U16)
    (opts : commonware_runtime.ReadOptions) (hps : 0 < ps.val.toNat) :
    PageReader.new blob 1 lbs none bufferPages ps opts ≠ M.panic := by
  have hfail : ¬ NewOk 1 lbs none ps := by
    intro hok
    have h1 := hok.1
    rw [show (1 : U64).toNat = 1 from rfl, Nat.mod_eq_of_lt (by omega)] at h1
    exact absurd h1 (by omega)
  rw [reader_new_fail blob 1 lbs none bufferPages ps opts hps (fun _ h => nomatch h) hfail]
  exact newFail_ne_panic blob

/-- The premise `NewOk` of `wp_reader_new` holds for the reader of an empty blob without a
frozen tail, at every page size. -/
theorem newOk_empty (ps : core.num.nonzero.NonZero U16) : NewOk 0 0 none ps :=
  ⟨by simp, by simp [logicalPages], fun _ h => nomatch h⟩

/-- The accessors of the reader read a field. -/
theorem reader_blob_size (r : PageReader B) : PageReader.blob_size r = pure r.logical_blob_size :=
  rfl

/-- `Replay::new`: the reader with an empty replay buffer for its page sizes. -/
theorem replay_new_eq [core.marker.Destruct B] (r : PageReader B) :
    Replay.new r =
      pure ⟨r, ⟨r.physical_page_size, r.page_size, deque [], 0, 0, 0⟩, false⟩ := by
  unfold Replay.new PageReader.physical_page_size' PageReader.page_size'
  simp only [pure_bind, new_eq, M.unwinding_pure]

/-- `Replay::blob_size`: "Returns the size of the blob." -/
theorem replay_blob_size (r : Replay B) : Replay.blob_size r = pure r.reader.logical_blob_size :=
  rfl

/-- `Replay::is_exhausted` reads the flag. -/
theorem replay_is_exhausted (r : Replay B) : Replay.is_exhausted r = pure r.exhausted := rfl

/-- Where the reads of a replay that ends at logical offset `e` stop (`PageReader::seek_to_page`):
`e.div_ceil(page_size).saturating_mul(physical_page_size).min(physical_blob_size)`, the end of
the stored page that holds the last byte before `e`, at most the physical size. -/
def physEnd (r : PageReader B) (e : U64) : U64 :=
  let c : U64 := e / r.page_size.val + (if e % r.page_size.val = 0 then 0 else 1)
  let m : U64 := if c.toNat * r.physical_page_size.val.toNat < 2 ^ 64 then
    c * r.physical_page_size.val else 18446744073709551615
  (min m.toNat r.physical_blob_size.toNat).toUInt64

/-- The replay after a successful `seek_to offset`: nothing buffered, nothing in flight, the
reader at the page of the offset and the offset inside that page kept for the next fill. The
replay ends at the end of the blob (`seek_to_range(offset..blob_size)`), and it is exhausted
when the offset is the end. -/
def sought (r : Replay B) (offset : U64) : Replay B :=
  ⟨{ r.reader with
      blob_page := (offset.toNat / r.reader.page_size.val.toNat).toUInt64
      logical_end := r.reader.logical_blob_size
      physical_end := physEnd r.reader r.reader.logical_blob_size
      inflight := deque [] },
    ⟨r.buffer.physical_page_size, r.buffer.page_size, deque [], 0,
      usz (offset.toNat % r.reader.page_size.val.toNat), 0⟩,
    decide (r.reader.logical_blob_size.toNat ≤ offset.toNat)⟩

/--
`Replay::seek_to`, completely: "returning `Err(BlobInsufficientLength)` if `offset` exceeds the
blob size". Then nothing changes, the world included. Otherwise it returns `sought r offset`:
the buffer and the read-ahead queue are emptied, the position is set and the replay ends at the
end of the blob. Emptying the buffer drops its batches (`wp_clear`): the other handles `hs` stay
valid, are spared (`Buf.Spared`) and show the same bytes, and the world changes only at cells
the batches reached in `w`. Emptying the queue drops the read handle of each queued batch,
which runs nothing and leaves its read pending. It issues no request (`Stays` keeps requests,
disk and trace).

Premises: a page size that is not zero, the buffer's handles valid in `w` with `hs`, and every
queued batch holds the handle of a started read, as `start_batch` makes it. Outcomes: ok as
stated. Never a panic, a crash or divergence.
-/
theorem wp_seek_to {w : World} {hs : List Buf.Handle} (r : Replay B) (offset : U64)
    (hps : r.reader.page_size.val.toNat ≠ 0) (hb : Buf.Bufs w (handlesOf r.buffer ++ hs))
    (hq : ∀ x ∈ items r.reader.inflight, ∃ t, x.read = Commonware.Glue.readHandle t) :
    wp (Replay.seek_to r offset)
      { ok := fun res w' =>
          if r.reader.logical_blob_size.toNat < offset.toNat then
            res = (.Err .BlobInsufficientLength, r) ∧ w' = w
          else res = (.Ok (), sought r offset) ∧ Buf.Bufs w' hs ∧
            Buf.Spared hs w w' ∧ Buf.Unmoved hs w w' ∧
            Buf.Stays (Buf.foot w (handlesOf r.buffer)) w w' } w := by
  unfold Replay.seek_to Replay.seek_to_range
  have hlt := offset.toNat_lt
  have hps0 : r.reader.page_size.val ≠ 0 := fun h => hps (by rw [h]; rfl)
  have hd : U64.div offset r.reader.page_size.val =
      pure (offset.toNat / r.reader.page_size.val.toNat).toUInt64 := u64_div_eq hps
  have hm : U64.rem offset r.reader.page_size.val =
      pure (offset.toNat % r.reader.page_size.val.toNat).toUInt64 := u64_rem_eq hps
  simp only [reader_blob_size, pure_bind, bind_assoc, u64_gt_eq, Nat.lt_irrefl, decide_false,
    Bool.false_eq_true, ite_false]
  by_cases hgt : r.reader.logical_blob_size.toNat < offset.toNat
  · simp only [hgt, decide_true, ite_true, pure_bind, wp_pure]
    exact ⟨trivial, trivial⟩
  · simp only [hgt, decide_false, Bool.false_eq_true, ite_false, bind_assoc, pure_bind]
    rw [wp_bind]
    refine wp_mono (wp_clear r.buffer hb) ?_ id (fun _ => id) id
    rintro ⟨_, rb'⟩ w' ⟨hrb, hb', hk, hu, hst⟩
    simp only at hrb
    subst hrb
    show wp _ _ w'
    simp only [pure_bind, usize_toU64, u64_beq_eq, u64_zero_n, hps, decide_false,
      Bool.not_false, massert_true, hd, hm, PageReader.seek_to_page, widen_usize_u64,
      core.num.U64.div_ceil, hps0, ite_false, core.num.U64.saturating_mul, u64_min_eq,
      dq_clear_inflight _ hq, u64_toUsize, u64_ge_eq, wp_pure]
    exact ⟨rfl, hb', hk, hu, hst⟩
end

end Commonware.Proofs.PagedRead

