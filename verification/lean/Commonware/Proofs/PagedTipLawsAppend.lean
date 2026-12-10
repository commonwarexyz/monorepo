import Commonware.Proofs.PagedTipLaws

/-!
# Paged tip buffer through the buffer laws: `append` and `try_append`

```text
 append(data), data fits the spare room of the tail:
   prefix | tail ........ spare |      ->   prefix | tail data .. spare |

 append(data), data does not fit:
   prefix | tail .. spare |            ->   prefix  tail first | rest ........ |
                                            (old tail is full and joins the prefix,
                                             the new tail is a fresh allocation of whole pages)
```

Both keep the invariant and add exactly `data` at the end of the content. No existing byte
moves to another position. The facts are `wp` facts proved from the buffer laws: `put_slice`,
`with_capacity`, `freeze` and `IoBufs::append` write or allocate buffer memory.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedTip.Laws

open Commonware Commonware.Buf
open Commonware.Proofs.PagedTip (un uz un_lt un_uz uz_un un_inj un_raw_len usub uadd ult ugt ule ubeq toU64_eq SeedOk growRequest le_growRequest growRequest_mod growRequest_lt growRequest_le_budget compare_gt umax umin nextMul le_nextMul)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-! ## `allocate_growth` and `retire_tail` -/

/--
`Buffer::allocate_growth` computes the capacity `growRequest` and allocates it. Its two
asserts hold under the premises: more bytes arrive than the tail has room for, and the
filled tail ends on a page boundary. It panics when the request overflows `usize`.
No hypothesis beyond the stated premises.
-/
theorem allocate_growth_req (b : tip.Buffer) (additional spare : Usize)
    (hps : 0 < un b.page_size) (hgt : un spare < un additional)
    (hfill : un b.len + un spare < 2 ^ 64)
    (hmul : (un b.len + un spare) % un b.page_size = 0) :
    tip.Buffer.allocate_growth b additional spare =
      if growRequest (un b.len) (un spare) (un additional) (un b.capacity)
          (un b.page_size) < 2 ^ 64
      then IoBufMut.with_capacity (uz (growRequest (un b.len) (un spare) (un additional)
        (un b.capacity) (un b.page_size)))
      else M.panic := by
  have hne : un b.page_size ≠ 0 := by omega
  have ha := un_lt additional
  have hc := un_lt b.capacity
  have hp := un_lt b.page_size
  unfold tip.Buffer.allocate_growth
  simp only [ugt, hgt, decide_true, ite_true, TipEnv.checked_add, hfill, pure_bind,
    core.option.Option.expect, TipEnv.is_multiple_of, un_uz _ hfill, hne, ite_false, hmul]
  rw [usub _ _ (Nat.le_of_lt hgt)]
  simp only [pure_bind, TipEnv.saturating_sub, un_uz _ hfill]
  rw [umin, pure_bind, umax, pure_bind, umax, pure_bind]
  have h1 : un b.capacity - (un b.len + un spare) < 2 ^ 64 := by omega
  have h2 : un additional - un spare < 2 ^ 64 := by omega
  simp only [un_uz _ h1, un_uz _ h2, un_uz _ hfill]
  have h3 : min (un b.len + un spare) (un b.capacity - (un b.len + un spare)) < 2 ^ 64 := by
    omega
  simp only [un_uz _ h3]
  have h4 : max (un b.page_size)
      (min (un b.len + un spare) (un b.capacity - (un b.len + un spare))) < 2 ^ 64 := by omega
  simp only [un_uz _ h4]
  have h5 : max (un additional - un spare) (max (un b.page_size)
      (min (un b.len + un spare) (un b.capacity - (un b.len + un spare)))) < 2 ^ 64 := by omega
  simp only [TipEnv.checked_next_multiple_of, un_uz _ h5, hne, ite_false]
  show _ = if nextMul (max (un additional - un spare) (max (un b.page_size)
      (min (un b.len + un spare) (un b.capacity - (un b.len + un spare)))))
      (un b.page_size) < 2 ^ 64 then _ else _
  by_cases h64 : nextMul (max (un additional - un spare) (max (un b.page_size)
      (min (un b.len + un spare) (un b.capacity - (un b.len + un spare)))))
      (un b.page_size) < 2 ^ 64
  · simp only [h64, ite_true, pure_bind, bind_pure]
    rfl
  · simp only [h64, ite_false, pure_bind, panic_bind]

/--
`Buffer::retire_tail` of a tail of whole pages freezes the old tail, appends its readable bytes
to the prefix and installs `next` as the tail, under any cleanups `lent` of the caller: the
call does not panic, so they never run.

Premises: the old tail, the prefix, `next` and `hs` are valid together, with readable bytes
`T` and `P`, and `T` is a whole number of pages. Outcomes: ok with a new prefix handle
showing `P ++ T`, valid with `next` and `hs`, whose cells and bytes are unchanged. Of the
cells that existed only those of the old tail and the prefix changed (`Stays`), and the new
prefix reaches those or new cells (`FootFrom`). No panic, crash or divergence.
-/
theorem retire_tail_whole {w : World} {hs : List Handle} {b : tip.Buffer} {next : IoBufMut}
    {P T : Array U8} {lent : List (tip.Buffer → M Unit)}
    (hb : Bufs w (.mut b.tail :: .bufs b.«prefix» :: .mut next :: hs))
    (hp : view w (.bufs b.«prefix») = some P) (ht : view w (.mut b.tail) = some T)
    (hps : 0 < un b.page_size) (hT : T.size < 2 ^ 64) (hm : T.size % un b.page_size = 0) :
    wp (tip.Buffer.retire_tail b next lent)
      { ok := fun r w' => ∃ p', r = ((), { b with «prefix» := p', tail := next })
          ∧ Bufs w' (.bufs p' :: .mut next :: hs) ∧ view w' (.bufs p') = some (P ++ T)
          ∧ Unmoved (.mut next :: hs) w w' ∧ Rest w w' ∧ Spared (.mut next :: hs) w w'
          ∧ Stays (foot w [.mut b.tail, .bufs b.«prefix»]) w w'
          ∧ FootFrom (foot w [.mut b.tail, .bufs b.«prefix»]) w w' [.bufs p'] } w := by
  have hne : un b.page_size ≠ 0 := by omega
  unfold tip.Buffer.retire_tail
  simp only [Commonware.Proofs.PagedTip.replace_eq', M.unwinding_pure, pure_bind]
  -- The freeze cannot panic, so the caller's cleanups around it never run.
  refine wp_seq (M.wp_unwinding _ _ _ _ ?_ (wp_and (wp_and (Buf.freeze hb)
    (freeze_stays _ w hb)) (freeze_fresh _ w hb))) ?_
    (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  · exact fun h => h.1.1.elim
  intro y w₁ ⟨⟨⟨hb₁, hv₁, hk₁, hu₁⟩, hs₁⟩, hf₁⟩
  obtain ⟨a, ha, hsz⟩ := buf_view hb₁
  rw [hv₁, ht, Option.some.injEq] at ha
  subst ha
  simp only [buf_len'_eq, M.unwinding_pure, pure_bind, TipEnv.is_multiple_of, hne, ite_false]
  have hbl : un (⟨(blen y).toUInt64⟩ : Usize) = T.size := by
    show un (uz (blen y)) = _
    rw [← hsz]; exact un_uz _ hT
  rw [hbl]
  simp only [hm, decide_true, ite_true]
  refine wp_seq (wp_and (wp_and (Buf.append (bufs_swap hb₁))
    (append_stays _ _ w₁ (bufs_swap hb₁))) (append_fresh _ _ w₁ (bufs_swap hb₁))) ?_
    (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  intro r w₂ ⟨⟨⟨hb₂, hv₂, hk₂, hu₂⟩, hs₂⟩, hf₂⟩
  rw [wp_pure]
  have hp₁ : view w₁ (.bufs b.«prefix») = some P := by rw [unmoved_head hu₁, hp]
  -- The frozen tail reaches cells of the old tail or new ones, the prefix its own.
  have hpre : FootFrom (foot w [.mut b.tail, .bufs b.«prefix»]) w w₁ [.bufs b.«prefix»] :=
    footFrom_own (by simp) (by simp) (forget hb) hk₁
  have hx : FootFrom (foot w [.mut b.tail, .bufs b.«prefix»]) w w₁ [.bufs b.«prefix», .buf y] :=
    hpre.append (hf₁.widen (foot_mono (by simp)))
  obtain ⟨hS, hF⟩ := frame_step (hs₁.mono (foot_mono (by simp))) hx hs₂ hf₂
  refine ⟨r.2, rfl, hb₂, ?_, unmoved_trans (unmoved_tail hu₁) hu₂,
    (Stays.rest hs₁).trans (Stays.rest hs₂), (spared_of_keeps (keeps_tail hk₁)).trans hk₂,
    hS, hF⟩
  rw [hv₂, hp₁, hv₁, ht]
  rfl

/--
`Buffer::retire_tail` freezes the old tail, appends its readable bytes to the prefix and
installs `next` as the tail.

Premises: the old tail, the prefix, `next` and `hs` are valid together, with readable bytes
`T` and `P`. Outcomes: ok with a new prefix handle showing `P ++ T`, valid with `next` and
`hs`, whose cells and bytes are unchanged. Of the cells that existed only those of the old
tail and the prefix changed (`Stays`), and the new prefix reaches those or new cells
(`FootFrom`). Panic exactly when `T` is not a whole number of pages, after the drop of the
frozen tail. No crash or divergence.
-/
theorem retire_tail_spec {w : World} {hs : List Handle} {b : tip.Buffer} {next : IoBufMut}
    {P T : Array U8} (hb : Bufs w (.mut b.tail :: .bufs b.«prefix» :: .mut next :: hs))
    (hp : view w (.bufs b.«prefix») = some P) (ht : view w (.mut b.tail) = some T)
    (hps : 0 < un b.page_size) (hT : T.size < 2 ^ 64) :
    wp (tip.Buffer.retire_tail b next)
      { ok := fun r w' => ∃ p', r = ((), { b with «prefix» := p', tail := next })
          ∧ Bufs w' (.bufs p' :: .mut next :: hs) ∧ view w' (.bufs p') = some (P ++ T)
          ∧ Unmoved (.mut next :: hs) w w' ∧ Rest w w' ∧ Spared (.mut next :: hs) w w'
          ∧ Stays (foot w [.mut b.tail, .bufs b.«prefix»]) w w'
          ∧ FootFrom (foot w [.mut b.tail, .bufs b.«prefix»]) w w' [.bufs p']
        panic := T.size % un b.page_size ≠ 0 } w := by
  by_cases hm : T.size % un b.page_size = 0
  · exact wp_mono (retire_tail_whole hb hp ht hps hT hm) (fun _ _ h => h) False.elim
      (fun _ => id) id
  have hne : un b.page_size ≠ 0 := by omega
  unfold tip.Buffer.retire_tail
  simp only [List.map_nil, List.append_nil, M.unwinding_nil,
    Commonware.Proofs.PagedTip.replace_eq', pure_bind]
  refine wp_seq (wp_and (wp_and (Buf.freeze hb) (freeze_stays _ w hb)) (freeze_fresh _ w hb)) ?_
    (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  intro y w₁ ⟨⟨⟨hb₁, hv₁, hk₁, hu₁⟩, hs₁⟩, hf₁⟩
  obtain ⟨a, ha, hsz⟩ := buf_view hb₁
  rw [hv₁, ht, Option.some.injEq] at ha
  subst ha
  simp only [buf_len'_eq, M.unwinding_pure, pure_bind, TipEnv.is_multiple_of, hne, ite_false]
  have hbl : un (⟨(blen y).toUInt64⟩ : Usize) = T.size := by
    show un (uz (blen y)) = _
    rw [← hsz]; exact un_uz _ hT
  rw [hbl]
  -- The failed assert drops the frozen tail on its unwind edge, then panics.
  simp only [hm, decide_false, Bool.false_eq_true, ite_false, core.mem.drop_glue_if, ite_true]
  refine M.wp_unwinding_panic_cons (wp_mono (Buf.drop_buf hb₁) ?_ False.elim
    (fun _ => False.elim) False.elim)
  intro _ _ _
  dsimp only
  rw [M.wp_unwinding_nil_panic]
  exact hm


/-! ## `append` -/

/-- The filled tail ends on a page boundary: the assert of `allocate_growth`. -/
theorem Inv.filled_mod {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    (un b.len + spare b) % un b.page_size = 0 := by
  have h1 := h.tail_fit
  have h2 : un b.len + spare b = (prefixBytes w b).size + cap b.tail := by
    rw [h.len_eq, spare]; omega
  rw [h2, Nat.add_mod, h.prefix_whole, h.tail_whole]; rfl

/-- The buffer after an append: the prefix and the tail allocation. When the data fits the
spare room, both are unchanged. Otherwise the filled old tail joined the prefix and the new
tail has `growRequest` bytes, at most `isize::MAX`. -/
def AppendShape (w : World) (b : tip.Buffer) (data : Array U8) (w' : World) (b' : tip.Buffer) :
    Prop :=
  if data.size ≤ spare b then prefixBytes w' b' = prefixBytes w b ∧ cap b'.tail = cap b.tail
  else prefixBytes w' b' = content w b ++ data.extract 0 (spare b)
    ∧ cap b'.tail = growRequest (un b.len) (spare b) data.size (un b.capacity) (un b.page_size)
    ∧ growRequest (un b.len) (spare b) data.size (un b.capacity) (un b.page_size) < 2 ^ 63

/--
`Buffer::append` adds `data` after the buffered bytes and keeps every buffered byte at its
logical position.

Premises: the invariant with the other handles `hs`. `hend`: the new length fits `usize`,
else the call panics before it touches a buffer (`append_overflow`).

Outcomes. A `wp` fact, not an equation: the call writes and allocates buffer memory.
- ok: returns whether the new length exceeds the flush threshold. The new buffer satisfies
  `Inv` with `hs`, its content is the old content followed by `data`, its length grew by
  `data.size`, `offset`, `capacity` and `page_size` are unchanged, its prefix and tail
  allocation are as `AppendShape` says, and `hs` are spared (`Spared`: their cells but shared
  counts are unchanged) and show the same bytes. Of the cells that existed only those of the
  old prefix and tail changed (`Stays`), and the new prefix and tail reach those or new cells
  (`FootFrom`). No `Err`.
- panic: exactly when the data does not fit the tail and the new tail would exceed
  `isize::MAX` bytes. The asserts of `allocate_growth` and `retire_tail` never fire.
- crash, div: none. The call runs no I/O and no loop.
-/
theorem append_spec {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (data : Array U8) (hend : un b.len + data.size < 2 ^ 64) :
    wp (tip.Buffer.append b data)
      { ok := fun r w' => r.1 = decide (un b.capacity < un b.len + data.size)
          ∧ Inv w' hs r.2 ∧ content w' r.2 = content w b ++ data ∧ r.2.offset = b.offset
          ∧ r.2.capacity = b.capacity ∧ r.2.page_size = b.page_size
          ∧ un r.2.len = un b.len + data.size ∧ AppendShape w b data w' r.2 ∧ Unmoved hs w w'
          ∧ Rest w w' ∧ Spared hs w w' ∧ Stays (foot w [.bufs b.«prefix», .mut b.tail]) w w'
          ∧ FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w'
              [.bufs r.2.«prefix», .mut r.2.tail]
        panic := spare b < data.size ∧ ¬ growRequest (un b.len) (spare b) data.size
          (un b.capacity) (un b.page_size) < 2 ^ 63 } w := by
  have hfit := h.tail_fit
  have hlim := h.tail_lim
  have hsp : spare b < 2 ^ 64 := by unfold spare; omega
  have hspd : spare b = cap b.tail - len b.tail := rfl
  have hdata : data.size < 2 ^ 64 := by omega
  have hT := h.tail_view
  have hTs := h.tailView_size
  have hP := h.prefix_view
  unfold tip.Buffer.append
  simp only [List.map_nil, List.append_nil, M.unwinding_nil, M.unwinding_pure,
    core.slice.Slice.len, pure_bind, TipEnv.checked_add, un_raw_len data hdata,
    core.option.Option.expect, hend, ite_true, tail_spare_eq h, ule, un_uz _ hsp,
    decide_eq_true_eq]
  by_cases hle : data.size ≤ spare b
  · -- The data fits the spare room of the tail.
    simp only [hle, ite_true, bind_assoc, pure_bind]
    have hsz : data.size < 2 ^ 63 := by unfold spare at hle; omega
    refine wp_seq (wp_and (wp_and (Buf.put_slice data h.tail_bufs hsz)
      (put_stays data h.tail_bufs hsz)) (put_fresh data h.tail_bufs hsz)) ?_
      (fun hp => absurd hp.1.1 (by unfold spare at hle; omega))
      (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    rintro ⟨⟨⟩, t⟩ w₁ ⟨⟨⟨hb₁, hv₁, hl₁, hc₁, hk₁, hu₁⟩, hs₁⟩, hf₁⟩
    rw [wp_pure]
    have hp₁ : prefixBytes w₁ { b with tail := t, len := uz (un b.len + data.size) }
        = prefixBytes w b := by
      simp only [prefixBytes]; rw [unmoved_head hu₁]
    have ht₁ : tailView w₁ { b with tail := t, len := uz (un b.len + data.size) }
        = tailView w b ++ data := by
      simp only [tailView]; rw [hv₁, hT]; rfl
    refine ⟨by simp [ugt, un_uz _ hend],
      ⟨bufs_swap hb₁, h.ps_pos, h.cap_whole, h.cap_page, ?_, ?_, ?_, ?_⟩,
      ?_, rfl, rfl, rfl, un_uz _ hend, ?_, unmoved_tail hu₁,
      Stays.rest hs₁, spared_of_keeps (keeps_tail hk₁), hs₁.mono (foot_mono (by simp)),
      (footFrom_own (hs := [.bufs b.«prefix»]) (by simp) (by simp) (forget h.tail_bufs)
        hk₁).append (hf₁.widen (foot_mono (by simp)))⟩
    · rw [hp₁]; exact h.prefix_whole
    · show cap t % _ = 0
      rw [hc₁]; exact h.tail_whole
    · show cap t < _
      rw [hc₁]; exact hlim
    · show un (uz (un b.len + data.size)) = _ + len t
      rw [un_uz _ hend, hp₁, hl₁, h.len_eq]; omega
    · simp only [content, hp₁, ht₁, Array.append_assoc]
    · simp only [AppendShape, hle, ite_true]
      exact ⟨hp₁, hc₁⟩
  · -- The data does not fit: grow.
    have hgt : spare b < data.size := by omega
    have hmul := h.filled_mod
    simp only [hle, ite_false]
    rw [allocate_growth_req b (core.slice.raw_len data) (uz (spare b)) h.ps_pos
      (by rw [un_uz _ hsp, un_raw_len data hdata]; exact hgt) (by rw [un_uz _ hsp]; omega)
      (by rw [un_uz _ hsp]; exact hmul)]
    simp only [un_uz _ hsp, un_raw_len data hdata]
    have hle_req := le_growRequest (un b.len) (spare b) data.size (un b.capacity)
      (un b.page_size)
    have hmod_req := growRequest_mod (un b.len) (spare b) data.size (un b.capacity)
      (un b.page_size) h.ps_pos
    have hfst : (data.extract 0 (spare b)).size = spare b := by
      simp only [Array.size_extract]; omega
    have hrest : (data.extract (spare b) data.size).size = data.size - spare b := by
      simp only [Array.size_extract]; omega
    have hsplit : data.extract 0 (spare b) ++ data.extract (spare b) data.size = data := by
      rw [Array.extract_append_extract]; simp; right; omega
    by_cases h64 : growRequest (un b.len) (spare b) data.size (un b.capacity) (un b.page_size)
        < 2 ^ 64
    · simp only [h64, ite_true]
      -- Allocate the next tail.
      refine wp_seq (wp_and (wp_and (with_capacity _ h.bufs) (with_capacity_stays _ w))
        (with_capacity_fresh _ w)) ?_
        (fun hp => ⟨hgt, by
        have hp := hp.1.1
        have hval : (uz (growRequest (un b.len) (spare b) data.size (un b.capacity)
          (un b.page_size))).val.toNat = growRequest (un b.len) (spare b) data.size
          (un b.capacity) (un b.page_size) := un_uz _ h64
        simp only [hval] at hp; exact hp⟩)
        (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
      intro nx w₁ ⟨⟨⟨hb₁, hl₁, hc₁, h63, hk₁, hu₁⟩, hs₁⟩, hf₁⟩
      have hval : (uz (growRequest (un b.len) (spare b) data.size (un b.capacity)
          (un b.page_size))).val.toNat = growRequest (un b.len) (spare b) data.size
          (un b.capacity) (un b.page_size) := un_uz _ h64
      rw [hval] at hc₁ h63
      simp only [TipEnv.split_at, un_uz _ hsp, Nat.le_of_lt hgt, ite_true, M.unwinding_pure,
        pure_bind, bind_assoc]
      -- Fill the old tail with the first part.
      have hsz₁ : (data.extract 0 (spare b)).size < 2 ^ 63 := by rw [hfst]; unfold spare; omega
      -- The write cannot panic, so the drop of the next tail around it never runs.
      rw [Commonware.LawProof.put_slice_lent _ _ [_]]
      simp only [List.map_cons, List.map_nil]
      refine wp_seq (M.wp_unwinding _ _ _ _ ?_ (wp_and (wp_and
        (Buf.put_slice (data.extract 0 (spare b)) (bufs_rot hb₁) hsz₁)
        (put_stays _ (bufs_rot hb₁) hsz₁)) (put_fresh _ (bufs_rot hb₁) hsz₁))) ?_
        (fun hp => absurd hp.1.1 (by rw [hfst]; unfold spare; omega)) (fun _ h => h.1.1.elim)
        (fun h => h.1.1.elim)
      · exact fun hp => absurd hp.1.1 (by rw [hfst]; unfold spare; omega)
      rintro ⟨⟨⟩, t₁⟩ w₂ ⟨⟨⟨hb₂, hv₂, hl₂, hc₂, hk₂, hu₂⟩, hs₂⟩, hf₂⟩
      -- Write the rest into the next tail.
      have hsz₂ : (data.extract (spare b) data.size).size < 2 ^ 63 := by rw [hrest]; omega
      rw [Commonware.LawProof.put_slice_lent _ _ [_]]
      simp only [List.map_cons, List.map_nil]
      refine wp_seq (M.wp_unwinding _ _ _ _ ?_ (wp_and (wp_and
        (Buf.put_slice (data.extract (spare b) data.size) (bufs_swap hb₂) hsz₂)
        (put_stays _ (bufs_swap hb₂) hsz₂)) (put_fresh _ (bufs_swap hb₂) hsz₂))) ?_
        (fun hp => absurd hp.1.1 (by rw [hrest, hc₁, hl₁]; omega)) (fun _ h => h.1.1.elim)
        (fun h => h.1.1.elim)
      · exact fun hp => absurd hp.1.1 (by rw [hrest, hc₁, hl₁]; omega)
      rintro ⟨⟨⟩, n₁⟩ w₃ ⟨⟨⟨hb₃, hv₃, hl₃, hc₃, hk₃, hu₃⟩, hs₃⟩, hf₃⟩
      try simp only [pure_bind, bind_assoc]
      -- Retire the full old tail into the prefix.
      have hP₃ : view w₃ (.bufs b.«prefix») = some (prefixBytes w b) := by
        rw [hu₃ _ (by simp), hu₂ _ (by simp), hu₁ _ (by simp), hP]
      have hT₃ : view w₃ (.mut t₁) = some (tailView w b ++ data.extract 0 (spare b)) := by
        rw [unmoved_head hu₃, hv₂, hu₁ _ (by simp), hT]; rfl
      have hTsz : (tailView w b ++ data.extract 0 (spare b)).size = cap b.tail := by
        rw [Array.size_append, hTs, hfst]; unfold spare; omega
      refine wp_seq (retire_tail_whole (b := { b with tail := t₁ }) (bufs_unrot hb₃) hP₃ hT₃
        h.ps_pos (by rw [hTsz]; omega) (by rw [hTsz]; exact h.tail_whole)) ?_
        False.elim (fun _ => False.elim) False.elim
      rintro r w₄ ⟨p', rfl, hb₄, hv₄, hu₄, hs₄, hk₄, hS₄, hF₄⟩
      dsimp only
      rw [wp_pure]
      -- The cell frame: of the cells of `w` only the old prefix's and tail's changed.
      have hS₁ : Stays (foot w [.bufs b.«prefix», .mut b.tail]) w w₁ :=
        hs₁.mono (foot_mono (by simp))
      have hP₁ : FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w₁ [.bufs b.«prefix»] :=
        footFrom_own (by simp) (by simp) h.bufs hk₁
      have hX₁ : FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w₁ [.mut b.tail] :=
        footFrom_own (by simp) (by simp) h.bufs hk₁
      have hN₁ : FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w₁ [.mut nx] :=
        hf₁.widen (foot_mono (by simp))
      obtain ⟨hS₂, hT₁⟩ := frame_step hS₁ hX₁ hs₂ hf₂
      have hN₂ := footFrom_keeps hN₁ (by simp) (forget (bufs_rot hb₁)) hk₂
      obtain ⟨hS₃, hM₁⟩ := frame_step hS₂ hN₂ hs₃ hf₃
      have hx₃ := (footFrom_keeps hT₁ (by simp) (forget (bufs_swap hb₂)) hk₃).append
        (footFrom_keeps (footFrom_keeps hP₁ (by simp) (forget (bufs_rot hb₁)) hk₂) (by simp)
          (forget (bufs_swap hb₂)) hk₃)
      obtain ⟨hS₄', hQ⟩ := frame_step hS₃ hx₃ hS₄ hF₄
      have hM₂ := footFrom_spared hM₁ (by simp) (bufs_sub hb₃ (by simp)) hk₄
      have hn₄ : view w₄ (.mut n₁) = some (data.extract (spare b) data.size) := by
        rw [unmoved_head hu₄, hv₃, unmoved_head hu₂, view_empty hb₁ hl₁]; simp
      have hp₄ : prefixBytes w₄ (⟨p', n₁, uz (un b.len + data.size), b.offset, b.capacity,
            b.page_size⟩ : tip.Buffer)
          = content w b ++ data.extract 0 (spare b) := by
        simp only [prefixBytes, content, hv₄, Option.getD_some, Array.append_assoc]
      have ht₄ : tailView w₄ (⟨p', n₁, uz (un b.len + data.size), b.offset, b.capacity,
            b.page_size⟩ : tip.Buffer)
          = data.extract (spare b) data.size := by
        simp only [tailView, hn₄, Option.getD_some]
      have hcsz : (content w b ++ data.extract 0 (spare b)).size
          = (prefixBytes w b).size + cap b.tail := by
        simp only [content, Array.size_append, hTs, hfst]; unfold spare; omega
      refine ⟨by simp [ugt, un_uz _ hend],
        ⟨hb₄, h.ps_pos, h.cap_whole, h.cap_page, ?_, ?_, ?_, ?_⟩, ?_, rfl,
        rfl, rfl, un_uz _ hend, ?_, ?_,
        (Stays.rest hs₁).trans
          ((Stays.rest hs₂).trans ((Stays.rest hs₃).trans hs₄)),
        (spared_of_keeps (keeps_trans_foot (keeps_trans_foot (keeps_tail (keeps_tail hk₁))
          (keeps_tail (keeps_tail hk₂))) (keeps_tail (keeps_tail hk₃)))).trans hk₄.tail,
        hS₄', hQ.append hM₂⟩
      · rw [hp₄, hcsz, Nat.add_mod, h.prefix_whole, h.tail_whole]; rfl
      · show cap n₁ % _ = 0
        rw [hc₃, hc₁]; exact hmod_req
      · show cap n₁ < _
        rw [hc₃, hc₁]; omega
      · show un (uz (un b.len + data.size)) = _ + len n₁
        rw [un_uz _ hend, hp₄, hcsz, hl₃, hl₁, hrest, h.len_eq]; omega
      · simp only [content, hp₄, ht₄, Array.append_assoc, hsplit]
      · simp only [AppendShape, hle, ite_false]
        exact ⟨hp₄, by show cap n₁ = _; rw [hc₃, hc₁], h63⟩
      · intro x hx
        rw [hu₄ x (by simp [hx]), hu₃ x (by simp [hx]), hu₂ x (by simp [hx]),
          hu₁ x (by simp [hx])]
    · have h63 : ¬growRequest (un b.len) (spare b) data.size (un b.capacity)
          (un b.page_size) < 2 ^ 63 := by omega
      simp only [h64, ite_false, panic_bind, wp_panic]
      exact ⟨hgt, h63⟩


/-- `Buffer::append` panics when the new length overflows `usize`: "buffer length overflow".
It touches no buffer before. Hypothesis: `hdata`. -/
theorem append_overflow (b : tip.Buffer) (data : Array U8) (hdata : data.size < 2 ^ 64)
    (hov : 2 ^ 64 ≤ un b.len + data.size) : tip.Buffer.append b data = M.panic := by
  have hn : ¬un b.len + data.size < 2 ^ 64 := by omega
  unfold tip.Buffer.append
  simp [core.slice.Slice.len, TipEnv.checked_add, un_raw_len data hdata, hn,
    core.option.Option.expect]

/-- A sufficient form of the room premise: the buffered length, the data and two pages stay
within `isize::MAX`. -/
theorem room_of_small {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (data : Array U8) (hsmall : un b.len + data.size + 2 * un b.page_size ≤ 2 ^ 63) :
    data.size ≤ spare b ∨ growRequest (un b.len) (spare b) data.size (un b.capacity)
      (un b.page_size) < 2 ^ 63 := by
  by_cases hle : data.size ≤ spare b
  · exact Or.inl hle
  · have := growRequest_lt (un b.len) (spare b) data.size (un b.capacity) (un b.page_size)
      h.ps_pos (by omega)
    exact Or.inr (by omega)

/--
Within the flush threshold the backing stays within it: if the backing and the new length do
not exceed `capacity` before an append, the backing does not exceed it after. This is the
cap "by the remaining flush budget" of `allocate_growth`.
-/
theorem backing_of_shape {w w' : World} {hs : List Handle} {b b' : tip.Buffer}
    {data : Array U8} (h : Inv w hs b) (hsh : AppendShape w b data w' b')
    (hback : backing w b ≤ un b.capacity) (hfit : un b.len + data.size ≤ un b.capacity) :
    backing w' b' ≤ un b.capacity := by
  have hf := h.tail_fit
  have hl := h.len_eq
  have hspd : spare b = cap b.tail - len b.tail := rfl
  unfold AppendShape at hsh
  by_cases hle : data.size ≤ spare b
  · simp only [hle, ite_true] at hsh
    unfold backing; rw [hsh.1, hsh.2]; exact hback
  · simp only [hle, ite_false] at hsh
    have hgt : spare b < data.size := by omega
    have hb := growRequest_le_budget (un b.len) (spare b) data.size (un b.capacity)
      (un b.page_size) h.ps_pos h.filled_mod h.cap_whole hgt hfit
    have hfst : (data.extract 0 (spare b)).size = spare b := by
      simp only [Array.size_extract]; omega
    unfold backing
    rw [hsh.1, hsh.2.1, Array.size_append, h.content_size, hfst]
    omega

/-! ## `try_append` -/

/-- The common part of `try_append_spec` and `try_append_small`: the premise `hgrow` that a
request to grow the tail stays below `isize::MAX` in place of a bound on the threshold. -/
theorem try_append_grow {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (data : Array U8) (hfit : un b.len + data.size ≤ un b.capacity)
    (hsize : b.offset.toNat + un b.len < 2 ^ 64)
    (hgrow : spare b < data.size →
      growRequest (un b.len) (spare b) data.size (un b.capacity) (un b.page_size) < 2 ^ 63) :
    wp (tip.Buffer.try_append b data)
      { ok := fun r w' => r.1 = some (b.offset + b.len.val) ∧ Inv w' hs r.2
          ∧ content w' r.2 = content w b ++ data ∧ r.2.offset = b.offset
          ∧ r.2.capacity = b.capacity ∧ r.2.page_size = b.page_size
          ∧ un r.2.len = un b.len + data.size
          ∧ (backing w b ≤ un b.capacity → backing w' r.2 ≤ un b.capacity)
          ∧ AppendShape w b data w' r.2 ∧ Unmoved hs w w'
          ∧ Stays (foot w [.bufs b.«prefix», .mut b.tail]) w w'
          ∧ FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w'
              [.bufs r.2.«prefix», .mut r.2.tail] } w := by
  have hc64 := un_lt b.capacity
  have hdata : data.size < 2 ^ 64 := by omega
  have hend : un b.len + data.size < 2 ^ 64 := by omega
  rw [Commonware.Proofs.PagedTip.try_append_eq b data hdata hfit]
  simp only [hsize, ite_true]
  refine wp_seq (append_spec h data hend) ?_ (fun ⟨hgt, hn⟩ => absurd (hgrow hgt) hn)
    (fun _ => False.elim) False.elim
  rintro ⟨r1, b'⟩ w' ⟨_, hi, hc, ho, hca, hp, hl, hsh, hu, -, -, hS, hF⟩
  rw [wp_pure]
  exact ⟨rfl, hi, hc, ho, hca, hp, hl, fun hb => backing_of_shape h hsh hb hfit, hsh, hu, hS, hF⟩

/--
`Buffer::try_append` under the invariant, when the data fits the flush threshold. It returns
the logical offset of the first appended byte, `offset + len`.

Premises: the invariant with the other handles `hs`, `hfit` (the data fits the threshold),
`hsize` (`offset + len` fits `u64`, else the call panics: `try_append_size_panic`), `hcap`
(the threshold is at most `isize::MAX`, so the new tail can be allocated).

Outcomes. A `wp` fact: the call writes and allocates buffer memory.
- ok: `some (offset + len)`. The new buffer satisfies `Inv` with `hs`, its content is the old
  content followed by `data`, its length grew by `data.size`, offset, capacity and page size
  are unchanged, its backing stays within the threshold when it was within it before, its
  shape is `AppendShape`, and the bytes of `hs` are unchanged. Of the cells that existed only
  those of the old prefix and tail changed (`Stays`), and the new prefix and tail reach those
  or new cells (`FootFrom`).
- panic, crash, div: none under the premises.
When the data does not fit the threshold the call returns `none` and changes nothing
(`PagedTip.try_append_none`, an equation: that path touches no buffer).
-/
theorem try_append_spec {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (data : Array U8) (hfit : un b.len + data.size ≤ un b.capacity)
    (hsize : b.offset.toNat + un b.len < 2 ^ 64) (hcap : un b.capacity < 2 ^ 63) :
    wp (tip.Buffer.try_append b data)
      { ok := fun r w' => r.1 = some (b.offset + b.len.val) ∧ Inv w' hs r.2
          ∧ content w' r.2 = content w b ++ data ∧ r.2.offset = b.offset
          ∧ r.2.capacity = b.capacity ∧ r.2.page_size = b.page_size
          ∧ un r.2.len = un b.len + data.size
          ∧ (backing w b ≤ un b.capacity → backing w' r.2 ≤ un b.capacity)
          ∧ AppendShape w b data w' r.2 ∧ Unmoved hs w w'
          ∧ Stays (foot w [.bufs b.«prefix», .mut b.tail]) w w'
          ∧ FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w'
              [.bufs r.2.«prefix», .mut r.2.tail] } w :=
  try_append_grow h data hfit hsize fun hgt => by
    have hb := growRequest_le_budget (un b.len) (spare b) data.size (un b.capacity)
      (un b.page_size) h.ps_pos h.filled_mod h.cap_whole hgt hfit
    omega

/-- `try_append_spec` when the buffered bytes and the data take less than a page and the page
size is small: the request to grow the tail stays below three pages, with no bound on the
threshold. -/
theorem try_append_small {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (data : Array U8) (hfit : un b.len + data.size ≤ un b.capacity)
    (hsize : b.offset.toNat + un b.len < 2 ^ 64)
    (hsmall : un b.len + data.size + 2 * un b.page_size < 2 ^ 63) :
    wp (tip.Buffer.try_append b data)
      { ok := fun r w' => r.1 = some (b.offset + b.len.val) ∧ Inv w' hs r.2
          ∧ content w' r.2 = content w b ++ data ∧ r.2.offset = b.offset
          ∧ r.2.capacity = b.capacity ∧ r.2.page_size = b.page_size
          ∧ un r.2.len = un b.len + data.size
          ∧ (backing w b ≤ un b.capacity → backing w' r.2 ≤ un b.capacity)
          ∧ AppendShape w b data w' r.2 ∧ Unmoved hs w w'
          ∧ Stays (foot w [.bufs b.«prefix», .mut b.tail]) w w'
          ∧ FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w'
              [.bufs r.2.«prefix», .mut r.2.tail] } w :=
  try_append_grow h data hfit hsize fun hgt => by
    have hb := growRequest_lt (un b.len) (spare b) data.size (un b.capacity) (un b.page_size)
      h.ps_pos hgt
    omega

/--
`Buffer::try_append` within the flush threshold leaves the rest of the world: of the world it
changes only buffer memory and the oracle position. Of the cells that existed only those of the
tip's prefix and tail changed, and the new prefix and tail reach those or new cells. Premises: as
for `try_append_spec`, without the bound on the threshold (a panic is allowed here:
`try_append_spec` rules it out).
-/
theorem try_append_rest {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (data : Array U8) (hfit : un b.len + data.size ≤ un b.capacity)
    (hsize : b.offset.toNat + un b.len < 2 ^ 64) :
    wp (tip.Buffer.try_append b data)
      { ok := fun r w' => Rest w w' ∧ Stays (foot w [.bufs b.«prefix», .mut b.tail]) w w'
          ∧ FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w'
              [.bufs r.2.«prefix», .mut r.2.tail]
        panic := True } w := by
  have hc64 := un_lt b.capacity
  have hdata : data.size < 2 ^ 64 := by omega
  have hend : un b.len + data.size < 2 ^ 64 := by omega
  rw [Commonware.Proofs.PagedTip.try_append_eq b data hdata hfit]
  simp only [hsize, ite_true]
  refine wp_seq (append_spec h data hend) ?_ (fun _ => trivial) (fun _ => False.elim) False.elim
  rintro ⟨r1, b'⟩ w' ⟨-, -, -, -, -, -, -, -, -, hr, -, hS, hF⟩
  rw [wp_pure]
  exact ⟨hr, hS, hF⟩

/-! ## Logical positions -/

/-- The buffered byte at logical blob offset `pos` in `w`, if the buffer holds that offset. -/
def byteAt (w : World) (b : tip.Buffer) (pos : Nat) : Option U8 :=
  if b.offset.toNat ≤ pos then (content w b)[pos - b.offset.toNat]? else none

/-- An append keeps every buffered byte at its logical offset. -/
theorem byteAt_append {w w' : World} {b b' : tip.Buffer} {data : Array U8}
    (hc : content w' b' = content w b ++ data) (ho : b'.offset = b.offset) (pos : Nat) (x : U8)
    (hx : byteAt w b pos = some x) : byteAt w' b' pos = some x := by
  unfold byteAt at hx ⊢
  rw [ho, hc]
  by_cases hle : b.offset.toNat ≤ pos
  · simp only [hle, ite_true] at hx ⊢
    obtain ⟨hlt, hget⟩ := Array.getElem?_eq_some_iff.mp hx
    rw [Array.getElem?_append_left hlt]; exact hx
  · simp [hle] at hx

end Commonware.Proofs.PagedTip.Laws
