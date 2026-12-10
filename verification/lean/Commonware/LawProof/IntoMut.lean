import Commonware.LawProof.FreezeAlways
import Commonware.LawProof.DropBufAlways
import Commonware.LawProof.VocabMore
import Commonware.LawProof.ShareRelease

/-!
# `From<IoBuf> for IoBufMut` over the generated code

The generated conversion first tries to reuse the buffer (`IoBuf::try_into_mut`): a descriptor
word, or a native record that this handle alone counts, gives an `IoBufMut` of the same block.
Otherwise it copies the readable bytes into a new buffer (`From<&[u8]>`, which is
`with_capacity` and `put_slice`) and drops the `IoBuf`.

```text
 owner word                     try_into_mut           then
 null, len 0                    Ok (Default), drop b   return
 null, len > 0 (static view)    Err b                  copy, drop b
 descriptor                     Ok (same block)        return
 native record, count 1         Ok (same record)       return
 native record, count > 1       Err b                  copy, drop b
 external record                Err b                  copy, drop b
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- A sequence that returns had a first part that returned. -/
theorem result_bind_ok {α β : Type} {m : M α} {f : α → M β} {w w2 : World} {y : β}
    (h : (m >>= f).result w = .ok y w2) :
    ∃ a w1, m.result w = .ok a w1 ∧ (f a).result w1 = .ok y w2 := by
  rw [M.result_bind] at h
  cases hm : m.result w with
  | ok a w1 => rw [hm] at h; exact ⟨a, w1, rfl, h⟩
  | panic => rw [hm] at h; cases h
  | ub => rw [hm] at h; cases h
  | crash _ => rw [hm] at h; cases h
  | div => rw [hm] at h; cases h

/-! ## The copy -/

/-- `From<&[u8]> for IoBufMut` writes no cell of its start. Premises: `Bufs w hs`, and `data` has
fewer than `2 ^ 63` bytes, so the copy fits the new buffer and its lent drop never runs. -/
theorem from_slice_always {w : World} {hs : List Handle} (data : Array U8) (hb : Bufs w hs)
    (hdata : data.size < 2 ^ 63) :
    (IoBufMut.From_RefSlice.«from» data).Always (Stays [] w) w := by
  show (IoBufMut.From_RefSlice.«from» data).Always _ w
  unfold IoBufMut.From_RefSlice.«from»
  dsimp only
  rw [core.slice.Slice.len_eq, pure_bind]
  refine M.always_bind.mpr ⟨(with_capacity_always _ hb).mono fun _ h => by rwa [foot_nil] at h,
    fun b1 w1 hr1 => ?_⟩
  have hB1 := wp_ok_of_result (with_capacity (core.slice.raw_len data) hb) hr1
  have hS1 : Stays (foot w []) w w1 := wp_ok_of_result (with_capacity_stays _ w) hr1
  have hF1 := fresh_cells (wp_ok_of_result (with_capacity_fresh _ w) hr1)
  rw [foot_nil] at hS1
  have hnp := put_slice_fit_noPanic hB1.1 hdata hB1.2.1 hB1.2.2.1
  rw [put_slice_lent]
  refine M.always_bind.mpr ⟨always_unwinding hnp
      ((put_always b1 data hB1.1).mono fun _ h => stays_fresh hS1 hF1 h),
    fun r2 w2 hr2' => ?_⟩
  have hr2 := (M.result_unwinding _ _ _ hnp).symm.trans hr2'
  have hp := (put_always b1 data hB1.1).result_ok hr2
  obtain ⟨t5, b2⟩ := r2
  exact M.always_pure.mpr (stays_fresh hS1 hF1 hp)

/-- What a return of `From<&[u8]> for IoBufMut` gives: a valid new handle of the bytes, the
others kept. -/
theorem from_slice_result {w w2 : World} {hs : List Handle} {data : Array U8} {m : IoBufMut}
    (hb : Bufs w hs) (hdata : data.size < 2 ^ 63)
    (hr : (IoBufMut.From_RefSlice.«from» data).result w =
      .ok m w2) :
    Bufs w2 (.mut m :: hs) ∧ view w2 (.mut m) = some data ∧ len m = data.size ∧
      Stays [] w w2 ∧ Keeps (foot w hs) w w2 ∧ Unmoved hs w w2 := by
  have hk : (core.slice.raw_len data).val.toNat = data.size :=
    raw_len_toNat (by unfold isizeMax; omega)
  change (IoBufMut.From_RefSlice.«from» data).result w = .ok m w2 at hr
  unfold IoBufMut.From_RefSlice.«from» at hr
  dsimp only at hr
  rw [core.slice.Slice.len_eq, pure_bind] at hr
  obtain ⟨b1, w1, h1, h2⟩ := result_bind_ok hr
  obtain ⟨r2, w2', h3, h4⟩ := result_bind_ok h2
  obtain ⟨t5, b2⟩ := r2
  simp only [M.result_pure, Outcome.ok.injEq] at h4
  obtain ⟨rfl, rfl⟩ := h4
  have hB1 := wp_ok_of_result (with_capacity (core.slice.raw_len data) hb) h1
  have hnp := put_slice_fit_noPanic hB1.1 hdata hB1.2.1 hB1.2.2.1
  rw [put_slice_lent, M.result_unwinding _ _ _ hnp] at h3
  obtain ⟨hb1, hlen1, -, -, hk1, hu1⟩ := hB1
  have hB2 := wp_ok_of_result (put_slice data hb1 hdata) h3
  obtain ⟨hb2, hv2, hl2, -, hk2, hu2⟩ := hB2
  have hS1 : Stays (foot w []) w w1 := wp_ok_of_result (with_capacity_stays _ w) h1
  have hF1 := fresh_cells (wp_ok_of_result (with_capacity_fresh _ w) h1)
  have hS2 := wp_ok_of_result (put_stays data hb1 hdata) h3
  rw [foot_nil] at hS1
  refine ⟨hb2, ?_, ?_, stays_fresh hS1 hF1 hS2, keeps_trans_foot hk1 hk2,
    fun h hh => (hu2 h hh).trans (hu1 h hh)⟩
  · rw [hv2, view_mut_empty hlen1]
    simp
  · simp only at hl2
    rw [hl2, hlen1]
    omega

/-- A valid `IoBuf` shows at most `isize::MAX` bytes. -/
theorem blen_lt {w : World} {b : IoBuf} {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    blen b < 2 ^ 63 := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  obtain ⟨word, -, hrb⟩ := any_some_of (show (Rep.cellAs (T := Ptr) (lessOf w g)
    b.owner._0.id).any (repBuf D (lessOf w g) b.ptr b.len.val.toNat) = true from hrep)
  have h := (repBuf_fits hrb).1.nonnull.2
  unfold isizeMax at h
  unfold blen
  omega

/-- Two `wp` facts of one computation hold together. `Buf.wp_and` of `Std/BufferLawsGuar.lean`
states the same. This module is below that file in the imports. -/
theorem wp_and {α : Type} {m : M α} {Q Q' : Post α} {w : World} (h : wp m Q w)
    (h' : wp m Q' w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ Q'.ok a w'
           panic := Q.panic ∧ Q'.panic
           crash := fun w' => Q.crash w' ∧ Q'.crash w'
           div := Q.div ∧ Q'.div } w := by
  unfold wp at h h' ⊢
  cases hm : m.result w with
  | ok a w' => rw [hm] at h h'; exact ⟨h, h'⟩
  | panic => rw [hm] at h h'; exact ⟨h, h'⟩
  | ub => rw [hm] at h; exact h.elim
  | crash w' => rw [hm] at h h'; exact ⟨h, h'⟩
  | div => rw [hm] at h h'; exact ⟨h, h'⟩


/-- `From<&[u8]> for IoBufMut`: a valid new handle of a copy of `data`, the others kept, and the
handle reaches new cells only.
Premises: `Bufs w hs`, `data` has fewer than `2 ^ 63` bytes. Outcomes: ok only. -/
theorem from_slice_wp {w : World} {hs : List Handle} (data : Array U8) (hb : Bufs w hs)
    (hdata : data.size < 2 ^ 63) :
    wp (IoBufMut.From_RefSlice.«from» data)
      { ok := fun m w' => Bufs w' (.mut m :: hs) ∧ view w' (.mut m) = some data
          ∧ len m = data.size ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
          ∧ FootFrom (foot w []) w w' [.mut m] } w := by
  have hk : (core.slice.raw_len data).val.toNat = data.size :=
    raw_len_toNat (by unfold isizeMax; omega)
  show wp (IoBufMut.From_RefSlice.«from» data) _ w
  unfold IoBufMut.From_RefSlice.«from»
  rw [wp_bind, core.slice.Slice.len_eq, wp_pure]
  simp only [Post.bind_ok]
  rw [wp_bind]
  refine wp_mono (wp_and (with_capacity (core.slice.raw_len data) hb)
    (with_capacity_fresh (core.slice.raw_len data) w)) ?_ ?_ (fun _ h => h.1.elim)
    (fun h => h.1.elim)
  · rintro b1 w1 ⟨⟨hb1, hlen1, hcap1, -, hk1, hu1⟩, hf1⟩
    simp only [Post.bind_ok]
    rw [wp_bind, put_slice_lent]
    refine M.wp_unwinding _ _ _ _ (by simp) ?_
    refine wp_mono (wp_and (put_slice data hb1 hdata) (put_fresh data hb1 hdata)) ?_ ?_
      (fun _ h => h.1.elim) (fun h => h.1.elim)
    · rintro ⟨t5, b2⟩ w2 ⟨⟨hb2, hv2, hl2, -, hk2, hu2⟩, hf2⟩
      simp only at hb2 hv2 hl2 hf2
      simp only [Post.bind_ok, wp_pure]
      refine ⟨hb2, ?_, ?_, keeps_trans_foot hk1 hk2, fun h hh => (hu2 h hh).trans (hu1 h hh),
        FootFrom.trans hf1 hk1.1 hf2⟩
      · rw [hv2, view_mut_empty hlen1]
        simp
      · rw [hl2, hlen1]
        omega
    · intro hp
      rw [hcap1, hlen1, hk] at hp
      omega
  · intro hp
    rw [hk] at hp
    exact hp.1 (by omega)


/-- The copy of `From<IoBuf> for IoBufMut`: the bytes of `b` into a new buffer, then the drop of
`b`. A panic of the copy drops `b` as it unwinds, as Rust does, but a valid `b` makes no copy
panic. Every world it passes through differs from the start only in the cells of `b`'s foot, new
cells and the oracle position. Premise: `Bufs w (.buf b :: hs)`. Outcomes: all. -/
theorem copy_path_always {w : World} {hs : List Handle} (b : IoBuf)
    (hb : Bufs w (.buf b :: hs)) :
    (M.unwinding [core.mem.drop_glue b] (core.convert.AsRef.as_ref (T := Array U8) b) >>= fun t7 =>
      M.unwinding [core.mem.drop_glue b] (IoBufMut.From_RefSlice.«from» t7) >>= fun ret =>
        core.mem.drop_glue b >>= fun _ => pure ret).Always (Stays (foot w [.buf b]) w) w := by
  obtain ⟨a, hva, hsa⟩ := buf_view hb
  have hfit : a.size < 2 ^ 63 := by rw [hsa]; exact blen_lt hb
  refine M.always_bind_of_wp (always_unwinding_of_wp id (buf_as_ref hb) (buf_as_ref_always b hb))
    (M.wp_unwinding _ _ _ _ id (buf_as_ref hb)) ?_
  rintro a' w1 ⟨hw1, hva'⟩
  subst w1
  rw [hva] at hva'
  cases hva'
  have hne : (IoBufMut.From_RefSlice.«from» a).result w ≠ .panic := fun e => by
    have h := from_slice_wp a hb hfit
    unfold wp at h
    rw [e] at h
    exact h
  refine M.always_bind.mpr ⟨always_unwinding hne ((from_slice_always a hb hfit).mono
    (fun _ h => h.mono fun c hc => by cases hc)), fun m w2 hr => ?_⟩
  rw [M.result_unwinding _ _ _ hne] at hr
  obtain ⟨hb2, -, -, hS2, hk2, -⟩ := from_slice_result hb hfit hr
  have hb2' : Bufs w2 (.buf b :: .mut m :: hs) := perm hb2 (List.Perm.swap _ _ _)
  have hfoot : foot w2 [.buf b] = foot w [.buf b] :=
    foot_keeps (bufs_head hb) (keeps_mono hk2 (foot_mono fun h hh => by
      simp only [List.mem_singleton] at hh
      subst hh
      exact List.mem_cons_self ..))
  have hd := drop_buf_always b hb2'
  rw [hfoot] at hd
  have hS2' : Stays (foot w [.buf b]) w w2 := hS2.mono fun c hc => by cases hc
  exact M.always_bind.mpr ⟨hd.mono fun _ h => hS2'.trans h,
    fun _ w3 hr3 => M.always_pure.mpr (hS2'.trans (hd.result_ok hr3))⟩

/-- The generated `OwnerCell::get` of a cell that holds `word`, whatever its unwind edge drops:
the word and the cell, one ok outcome for every post. -/
theorem wp_ownerCell_get {w : World} {c : OwnerCell} {word : Ptr}
    (lent : List (OwnerCell → M Unit)) (hcw : cellAs (T := Ptr) w c._0.id = some word)
    (Q : Post (Owner × OwnerCell)) :
    wp (OwnerCell.get c lent) Q w = Q.ok (⟨word⟩, c) w := by
  unfold OwnerCell.get Atomic.get_mut
  rw [wp_bind, wp_unwinding_of_ok (fun Q => by
    rw [wp_bind, wp_readCell]; unfold cellAs at hcw; rw [hcw]; simp only [Post.bind_ok, wp_pure]
    rfl)]
  simp only [Post.bind_ok, wp_pure]

/-! ## The companion `into_mut_always` -/

theorem ite_bind' {α β : Type} (c : Prop) [Decidable c] (x y : M α) (f : α → M β) :
    (if c then x else y) >>= f = if c then x >>= f else y >>= f := by
  split <;> rfl

theorem panic_bind_eq {α β : Type} (f : α → M β) : (M.panic : M α) >>= f = M.panic :=
  M.ext fun _ => rfl

set_option maxHeartbeats 1000000 in
/--
`into_mut_always` of `Std/BufferLawsAlways.lean` over the generated `From<IoBuf> for IoBufMut`:
every world the conversion passes through differs from the start only in the cells of `b`'s
foot, new cells and the oracle position.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: all. The reuse paths read only. The copy writes new cells, then drops `b`.
-/
theorem into_mut_always {w : World} {hs : List Handle} (b : IoBuf)
    (hb : Bufs w (.buf b :: hs)) :
    (core.convert.From.«from» (Self := IoBufMut) b).Always (Stays (foot w [.buf b]) w) w := by
  have hb0 := hb
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  obtain ⟨word, hcw, hcase⟩ := clone_word_cases hbg
  show (IoBufMut.From_commonware_runtime_iobuf_buf_IoBuf.«from» b).Always _ w
  unfold IoBufMut.From_commonware_runtime_iobuf_buf_IoBuf.«from» IoBuf.try_into_mut OwnerCell.get
    Atomic.get_mut
  simp only [bind_assoc, pure_bind]
  refine always_unwinding_bind_eq (always_stays_read (by within_walk) _ _) (fun Q => by
    rw [wp_bind, wp_readCell]; unfold cellAs at hcw; rw [hcw]; simp only [Post.bind_ok, wp_pure]
    rfl) ?_
  dsimp only
  rcases hcase with h0 | ⟨d, a, bb, s, o, x, slot, hw, -, hd, -⟩ | ⟨r, rv, u, lk, hrec, hk⟩
  · subst h0
    simp only [descriptor_eq, is_empty_eq, Ptr.address, pure_bind, Nat.zero_mod, Nat.zero_ne_one,
      ↓reduceIte, beq_self_eq_true, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
    by_cases hl : (b.len == 0) = true
    · simp only [hl, ↓reduceIte, bind_assoc, pure_bind, core.mem.drop_glue_if, Bool.false_eq_true,
        M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
      refine always_bind_eq (always_stays_read (by within_walk) _ _)
        (fun Q => wp_default_mut Q w) ?_
      exact always_bind_pure_of (drop_buf_always b hb0)
    · simp only [hl, ↓reduceIte, Bool.false_eq_true, bind_assoc, pure_bind,
        core.mem.drop_glue_if, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
      exact copy_path_always b hb0
  · subst hw
    simp only [descriptor_eq, Ptr.address, hd, ↓reduceIte, pure_bind, bind_assoc,
      core.mem.drop_glue_if, Bool.false_eq_true, M.unwinding_pure, M.unwinding_cons_pure,
      M.unwinding_nil]
    exact always_stays_read (by within_walk) _ _
  · obtain ⟨b0, x, val, rg, rfl, hx, hl, hb, hh, hy, hc, hd, hrefs, -⟩ := record_val hrec
    have gs : ∀ Q : Post Storage, wp (Ref.get (Ref.field (Ref.ofPtr (R := Record)
        RECORD_TAG (.into r b0 40 0)) fun v => v.storage)) Q w = Q.ok rg.storage w :=
      fun Q => by rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
    have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
        wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b0 40 0))
          fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
      rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
    rw [← hrefs] at hk
    have hu : cellAs (T := Usize) w rg.refs.id = some u := by
      unfold cellAs; rw [hk]; simp [Cell.dec_enc]
    simp only [descriptor_record hrec, is_empty_record hrec, pure_bind, Bool.false_eq_true,
      ↓reduceIte, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
    unfold Owner.storage Owner.record
    simp only [is_empty_record hrec, pure_bind, Bool.false_eq_true, ↓reduceIte, bind_assoc,
      M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
    refine always_bind_eq (always_stays_read (by within_walk) _ _) gs ?_
    cases hs' : rg.storage with
    | External bs =>
      simp only [core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte, pure_bind, bind_assoc,
        M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
      exact copy_path_always b hb0
    | Native base lay =>
      simp only [bind_assoc]
      refine always_bind_eq (always_stays_read (by within_walk) _ _) gs ?_
      simp only [hs', bind_assoc]
      refine always_bind_eq (always_stays_read (by within_walk) _ _) gs ?_
      simp only [hs', bind_assoc]
      unfold Owner.is_unique Owner.refs Owner.record
      simp only [pure_bind, bind_assoc]
      refine always_unwinding_bind_eq (always_stays_read (by within_walk) _ _) (fun Q => by
        rw [wp_bind, gf]; simp only [Post.bind_ok]; rw [wp_bind, wp_load_usize _ hu _ rfl]
        simp only [Post.bind_ok, wp_pure]
        rfl) ?_
      by_cases h1 : u = 1
      · subst h1
        simp only [beq_self_eq_true, ↓reduceIte, ite_bind', panic_bind_eq, bind_assoc,
          pure_bind, core.mem.drop_glue_if, Bool.false_eq_true, M.unwinding_pure,
          M.unwinding_cons_pure, M.unwinding_nil]
        exact always_stays_read (by within_walk) _ _
      · have hf : (u == 1) = false := by simpa using h1
        simp only [hf, Bool.false_eq_true, ↓reduceIte, core.mem.drop_glue_if, pure_bind,
          bind_assoc, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
        exact copy_path_always b hb0

/-! ## The copy and the empty buffer, as `into_mut_spared` and `into_mut_fresh` state them -/

/-- What `From<IoBuf> for IoBufMut` returns, as `into_mut_spared` and `into_mut_fresh` state it:
a valid `IoBufMut` of the bytes of `b`, the others spared and unmoved, and the new handle
reaches cells of `b` or new cells. Ok only. -/
def intoMutPost (w : World) (b : IoBuf) (hs : List Handle) : Post IoBufMut where
  ok m w' := Bufs w' (.mut m :: hs) ∧ view w' (.mut m) = view w (.buf b) ∧ len m = blen b ∧
    Spared hs w w' ∧ Unmoved hs w w' ∧ FootFrom (foot w [.buf b]) w w' [.mut m]

/-- The copy of `From<IoBuf> for IoBufMut`: a new `IoBufMut` of the bytes of `b`, then the drop
of `b`, which a panic of the copy would run as it unwinds. Premise: `Bufs w (.buf b :: hs)`.
Outcomes: ok only. -/
theorem copy_path_wp {w : World} {hs : List Handle} (b : IoBuf) (hb : Bufs w (.buf b :: hs)) :
    wp (M.unwinding [core.mem.drop_glue b] (core.convert.AsRef.as_ref (T := Array U8) b) >>=
      fun t7 => M.unwinding [core.mem.drop_glue b] (IoBufMut.From_RefSlice.«from» t7) >>=
        fun ret => core.mem.drop_glue b >>= fun _ => pure ret) (intoMutPost w b hs) w := by
  obtain ⟨a, hva, hsa⟩ := buf_view hb
  have hfit : a.size < 2 ^ 63 := by rw [hsa]; exact blen_lt hb
  rw [wp_bind]
  refine M.wp_unwinding _ _ _ _ id (wp_mono (buf_as_ref hb) ?_ (fun h => h.elim)
    (fun _ h => h.elim) (fun h => h.elim))
  rintro a' w1 ⟨hw1, hva'⟩
  subst w1
  rw [hva] at hva'
  cases hva'
  simp only [Post.bind_ok]
  rw [wp_bind]
  refine M.wp_unwinding _ _ _ _ id (wp_mono (from_slice_wp a hb hfit) ?_ (fun h => h.elim)
    (fun _ h => h.elim) (fun h => h.elim))
  rintro m w2 ⟨hb2, hv2, hl2, hk2, hu2, hf2⟩
  simp only [Post.bind_ok]
  rw [wp_bind]
  have hb2' : Bufs w2 (.buf b :: .mut m :: hs) := perm hb2 (List.Perm.swap _ _ _)
  refine wp_mono (drop_buf_law hb2') ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro _ w3 ⟨hb3, hs3, hu3⟩
  simp only [Post.bind_ok, wp_pure]
  refine ⟨hb3, ?_, by rw [hl2, hsa], ?_, ?_, ?_⟩
  · rw [hu3 _ (List.mem_cons_self ..), hv2, hva]
  · exact (spared_of_keeps (keeps_tail hk2)).trans hs3.tail
  · intro h hh
    rw [hu3 h (List.mem_cons_of_mem _ hh), hu2 h (List.mem_cons_of_mem _ hh)]
  · have hfm : foot w3 [.mut m] = foot w2 [.mut m] :=
      (hs3.mono fun x hx => by rw [List.mem_singleton.mp hx]; exact List.mem_cons_self ..).foot
        (bufs_head hb2)
    intro c hc
    rw [hfm] at hc
    exact .inr (fresh_cells hf2 c hc)

/-- The empty-buffer path of `From<IoBuf> for IoBufMut` (a null owner word and no readable byte):
the empty `IoBufMut`, which reaches no cell, then the drop of `b`.
Premises: `Bufs w (.buf b :: hs)`, `blen b = 0`. Outcomes: ok only. -/
theorem default_path_wp {w : World} {hs : List Handle} (b : IoBuf)
    (hb : Bufs w (.buf b :: hs)) (hl : blen b = 0) :
    wp (core.default.Default.default (Self := IoBufMut) >>= fun t33 =>
        core.mem.drop_glue b >>= fun _ => pure t33) (intoMutPost w b hs) w := by
  have hd : wp (core.default.Default.default (Self := IoBufMut))
      { ok := fun d _ => d = ⟨Ptr.dangling 1, 0, 0, ⟨Ptr.null⟩⟩ } w := by
    rw [wp_default_mut]
  rw [wp_bind]
  refine wp_mono (wp_and (default_mut hb) hd) ?_ (fun h => h.1.elim) (fun _ h => h.1.elim)
    (fun h => h.1.elim)
  rintro d w1 ⟨⟨hb1, hl1, -, hk1, hu1⟩, rfl⟩
  simp only [Post.bind_ok]
  rw [wp_bind]
  have hb1' : Bufs w1 (.buf b :: .mut ⟨Ptr.dangling 1, 0, 0, ⟨Ptr.null⟩⟩ :: hs) :=
    perm hb1 (List.Perm.swap _ _ _)
  refine wp_mono (drop_buf_law hb1') ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro _ w3 ⟨hb3, hs3, hu3⟩
  simp only [Post.bind_ok, wp_pure]
  have h0 : foot w3 [Handle.mut ⟨Ptr.dangling 1, 0, 0, ⟨Ptr.null⟩⟩] = [] := rfl
  refine ⟨hb3, ?_, by rw [hl1, hl], ?_, ?_, fun c hc => by rw [h0] at hc; cases hc⟩
  · rw [hu3 _ (List.mem_cons_self ..), view_mut_empty hl1, view_buf, hl]
    rfl
  · exact (spared_of_keeps (keeps_tail hk1)).trans hs3.tail
  · intro h hh
    rw [hu3 h (List.mem_cons_of_mem _ hh), hu1 h (List.mem_cons_of_mem _ hh)]

end Commonware.LawProof
