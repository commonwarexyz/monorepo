import Commonware.Proofs.PagedTipLawsAppend
import Commonware.Proofs.PagedTipDrain

/-!
# Paged tip buffer through the buffer laws: `drain_full_pages`

```text
 before   offset                                             offset + len
          | prefix (whole pages) | tail: full pages | partial |  spare  |
          |<---------------- full ---------------->|

 after    drained = the first `full` bytes          offset + full
                                                    | partial |  spare  |   (at most one page)
```

The drained bytes are exactly the full pages. The partial page keeps its logical position:
`offset` advances by `full`.

`drain_full_pages` ends with an assertion that every drained chunk is a whole number of
pages: it walks the chunks of the drained `IoBufs` (`chunkCheck`). The buffer laws see an
`IoBufs` as its bytes, not its chunks, so they cannot decide that walk. The fact here is a
rule: everything `drain_full_pages` does up to the walk is described (`DrainedAt`), and the
caller supplies what the walk and the offset update do from there. `finish_of_check` is that
step when the walk returns true without an effect.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedTip.Laws

open Commonware Commonware.Buf
open Commonware.Proofs.PagedTip (un uz un_lt un_uz uz_un un_inj un_raw_len usub uadd udiv umul urem ult ugt ule ubeq toU64_eq fullLen fullLen_zero_iff full_split sub_mod_self two_le_of_mod chunkCheck)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- The readable bytes of the tail beyond its last page boundary. -/
def partialLen (b : tip.Buffer) : Nat := len b.tail % un b.page_size

/-- The readable bytes of the tail in full pages. -/
def tailFull (b : tip.Buffer) : Nat := len b.tail - partialLen b

/-- Whether `drain_full_pages` detaches the partial page into a new allocation: the tail
contributes full pages or owns more than one page of backing. -/
def Detach (b : tip.Buffer) : Prop := 0 < tailFull b ∨ un b.page_size < cap b.tail

instance (b : tip.Buffer) : Decidable (Detach b) := inferInstanceAs (Decidable (_ ∨ _))

/-- The buffer `drain_full_pages` leaves, with the prefix and tail handles it built. -/
def drained (b : tip.Buffer) (p : IoBufs) (t : IoBufMut) : tip.Buffer :=
  ⟨p, t, uz (partialLen b), b.offset + (uz (fullLen b)).val, b.capacity, b.page_size⟩

/--
What `drain_full_pages` has done when it reaches its chunk assertion, from a buffer `b` that
satisfied the invariant in `w`: the drained handle `d` shows the full pages, and the buffer
left, with prefix `p` and tail `t`, satisfies the invariant with `d` and `hs`, holds the rest
of the content, has an empty prefix and at most one page of backing. The bytes of `hs` are
unchanged, and of the world outside buffer memory only the oracle position advanced.
-/
structure DrainedAt (w : World) (hs : List Handle) (b : tip.Buffer) (d p : IoBufs)
    (t : IoBufMut) (w₁ : World) : Prop where
  inv : Inv w₁ (.bufs d :: hs) (drained b p t)
  drained_view : view w₁ (.bufs d) = some ((content w b).extract 0 (fullLen b))
  rest : content w₁ (drained b p t) = (content w b).extract (fullLen b) (un b.len)
  prefix_empty : prefixBytes w₁ (drained b p t) = #[]
  tail_small : cap t ≤ un b.page_size
  unmoved : Unmoved hs w w₁
  outside : Rest w w₁

theorem Inv.partialLen_eq {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    partialLen b = un b.len % un b.page_size := by
  unfold partialLen
  rw [h.len_eq, Nat.add_mod, h.prefix_whole, Nat.zero_add, Nat.mod_mod]

theorem Inv.fullLen_eq {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    fullLen b = (prefixBytes w b).size + tailFull b := by
  unfold fullLen tailFull partialLen
  rw [h.len_eq]
  exact full_split _ _ _ h.ps_pos h.prefix_whole

theorem bufs_swap23 {w : World} {a b c : Handle} {hs : List Handle}
    (h : Bufs w (a :: b :: c :: hs)) : Bufs w (a :: c :: b :: hs) :=
  perm h (List.Perm.cons a (List.Perm.swap _ _ _))

theorem bufs_rev3 {w : World} {a b c : Handle} {hs : List Handle}
    (h : Bufs w (a :: b :: c :: hs)) : Bufs w (c :: b :: a :: hs) :=
  bufs_swap23 (bufs_rot h)

theorem bufs_fourth {w : World} {a b c d : Handle} {hs : List Handle}
    (h : Bufs w (a :: b :: c :: d :: hs)) : Bufs w (d :: a :: b :: c :: hs) :=
  perm h (List.perm_middle (l₁ := [a, b, c]) (a := d) (l₂ := hs))

/-- The end of `drain_full_pages` after the length check: the chunk walk and the new offset,
which panics when it overflows `u64`. Each step runs in the scope of the drop of the drained
handle `d`: a panic there drops `d` first, as the unwind edge of the step does in Rust. -/
theorem chunk_tail_eq (d x : IoBufs) (tl : IoBufMut) (plU fullU : Usize) (b : tip.Buffer) :
    (do
      let t84 ← M.unwinding [core.mem.drop_glue d] (IoBufs.iter d)
      let r ← M.unwinding [core.mem.drop_glue d] (core.iter.traits.iterator.Iterator.all t84
        (tip.Buffer.drain_full_pages.closure_0 b.page_size))
      if r.fst = true then do
          let t93 ← M.unwinding [core.mem.drop_glue d]
            (core.num.U64.checked_add b.offset fullU.toU64)
          let t92 ← M.unwinding [core.mem.drop_glue d]
            (core.option.Option.expect t93 "buffer offset overflow")
          pure (d, (⟨x, tl, plU, t92, b.capacity, b.page_size⟩ : tip.Buffer))
        else M.unwinding [core.mem.drop_glue d] M.panic) =
      (do
        let ok ← M.unwinding [core.mem.drop_glue d] (chunkCheck b.page_size d)
        if ok then
          (if b.offset.toNat + un fullU < 2 ^ 64 then
            pure (d, (⟨x, tl, plU, b.offset + fullU.val, b.capacity, b.page_size⟩ :
              tip.Buffer))
          else M.unwinding [core.mem.drop_glue d] M.panic)
        else M.unwinding [core.mem.drop_glue d] M.panic) := by
  simp only [chunkCheck, bind_assoc, pure_bind, M.unwinding_bind, M.unwinding_pure]
  congr 1; funext t84; congr 1; funext r
  cases r.fst
  · simp
  · by_cases hoff : b.offset.toNat + un fullU < 2 ^ 64 <;>
      simp [core.num.U64.checked_add, toU64_eq, core.option.Option.expect, hoff,
        M.unwinding_panic_bind, M.unwinding_panic_map]

/-- The drop of a valid `IoBufs` handle, then a panic: the outcome is that panic. The drop
ends normally (`Buf.drop_bufs`), so no crash, divergence or second panic comes first. -/
theorem wp_drop_bufs_panic {α : Type} {w : World} {d : IoBufs} {hs : List Handle}
    {Q : Post α} (hd : Bufs w (.bufs d :: hs)) :
    wp (M.unwinding [core.mem.drop_glue d] (M.panic : M α)) Q w ↔ Q.panic := by
  have hdrop := Buf.drop_bufs hd
  rw [wp_def] at hdrop
  obtain ⟨w', hr⟩ : ∃ w', (core.mem.drop_glue d).result w = .ok () w' := by
    show ∃ w', (core.marker.Destruct.drop_glue d).result w = .ok () w'
    generalize (core.marker.Destruct.drop_glue d).result w = r at hdrop
    cases r with
    | ok a w' => exact ⟨w', rfl⟩
    | panic => exact hdrop.elim
    | ub => exact hdrop.elim
    | crash w' => exact hdrop.elim
    | div => exact hdrop.elim
  rw [wp_def, M.result_unwinding_panic_cons _ _ _ (by rw [hr]; intro h; cases h), M.result_bind,
    hr]
  simp [M.unwinding_nil, M.result_panic, Post.holds]

/--
The last step of `drain_full_pages` when the chunk walk returns true without an effect: the
drained handle and the buffer left, or, when the new offset overflows `u64`, the drop of the
drained handle and a panic.

Premises: the walk returns true in `w₁` and leaves it (`hck`), the drained handle is valid
with others (`hd`). Outcome: an equivalence of the `wp` fact with its two cases.
-/
theorem finish_of_check {w₁ : World} {hs : List Handle} {b : tip.Buffer} {d p : IoBufs}
    {t : IoBufMut} {Q : Post (IoBufs × tip.Buffer)}
    (hck : (chunkCheck b.page_size d).result w₁ = .ok true w₁) (hd : Bufs w₁ (.bufs d :: hs)) :
    wp (do
        let ok ← M.unwinding [core.mem.drop_glue d] (chunkCheck b.page_size d)
        if ok then
          (if b.offset.toNat + fullLen b < 2 ^ 64 then pure (d, drained b p t)
            else M.unwinding [core.mem.drop_glue d] M.panic)
        else M.unwinding [core.mem.drop_glue d] M.panic) Q w₁ ↔
      (b.offset.toNat + fullLen b < 2 ^ 64 → Q.ok (d, drained b p t) w₁)
        ∧ (¬b.offset.toNat + fullLen b < 2 ^ 64 → Q.panic) := by
  have hck' : (M.unwinding [core.mem.drop_glue d] (chunkCheck b.page_size d)).result w₁ =
      .ok true w₁ := by
    rw [M.result_unwinding _ _ _ (by rw [hck]; intro h; cases h), hck]
  rw [wp_def, M.result_bind, hck']
  simp only [ite_true]
  by_cases hoff : b.offset.toNat + fullLen b < 2 ^ 64
  · simp [hoff, M.result_pure, Post.holds]
  · simp only [hoff, ite_false, false_implies, true_and, not_false_eq_true, forall_const]
    rw [← wp_def]
    exact wp_drop_bufs_panic hd

/--
`drain_full_pages` with at least one full page buffered, as a rule.

Premises: the invariant with the other handles `hs`, at least one page buffered (`hfull`),
and `hQ`: for every state the call can reach at its chunk assertion (`DrainedAt`), the rest
of the call meets `Q`: the chunk walk, then the new offset, each in the scope of the drop of
the drained handle, which runs before a panic of either leaves the call.

Outcome: the call meets `Q`. Up to the chunk walk it neither panics, crashes nor diverges:
its asserts on the page size and on the drained length hold, and a page of backing for the
partial page can be allocated. The walk itself is the caller's: the buffer laws do not
describe the chunks of an `IoBufs`. With `finish_of_check`, a walk that returns true gives
ok with `drained b p t`, or the drop of the drained handle and a panic when the new offset
overflows `u64`.
-/
theorem drain_full_pages_wp {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (hfull : un b.page_size ≤ un b.len) {Q : Post (IoBufs × tip.Buffer)}
    (hQ : ∀ d p t w₁, DrainedAt w hs b d p t w₁ → wp (do
        let ok ← M.unwinding [core.mem.drop_glue d] (chunkCheck b.page_size d)
        if ok then
          (if b.offset.toNat + fullLen b < 2 ^ 64 then pure (d, drained b p t)
            else M.unwinding [core.mem.drop_glue d] M.panic)
        else M.unwinding [core.mem.drop_glue d] M.panic) Q w₁) :
    wp (tip.Buffer.drain_full_pages b) Q w := by
  have hps := h.ps_pos
  have hne : un b.page_size ≠ 0 := by omega
  have hp64 := un_lt b.page_size
  have hl64 := un_lt b.len
  have hfit := h.tail_fit
  have hlim := h.tail_lim
  have hv64 : len b.tail < 2 ^ 64 := by omega
  have hpl : partialLen b < un b.page_size := Nat.mod_lt _ hps
  have hple : partialLen b ≤ len b.tail := Nat.mod_le _ _
  have hfl := h.fullLen_eq
  have hfle : fullLen b ≤ un b.len := Nat.div_mul_le_self _ _
  have hf64 : fullLen b < 2 ^ 64 := by omega
  have hdiv64 : un b.len / un b.page_size < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hl64
  have hpm64 : len b.tail % un b.page_size < 2 ^ 64 := by
    have : len b.tail % un b.page_size = partialLen b := rfl
    omega
  have hnz : ¬fullLen b = 0 := by rw [fullLen_zero_iff b hps]; omega
  have hP := h.prefix_view
  have hT := h.tail_view
  have hTs := h.tailView_size
  have hlen := h.len_eq
  have htf : tailFull b = len b.tail - partialLen b := rfl
  unfold tip.Buffer.drain_full_pages
  simp only [List.map_nil, List.append_nil, M.unwinding_nil, ubeq,
    Commonware.Proofs.PagedTip.un_zero, hne, decide_false, Bool.not_false, massert, ite_true,
    pure_bind, udiv _ _ hne]
  rw [umul _ _ (by rw [un_uz _ hdiv64]; exact hf64)]
  simp only [pure_bind, un_uz _ hdiv64]
  generalize hFU : uz (un b.len / un b.page_size * un b.page_size) = fullU
  have hfu : un fullU = fullLen b := by rw [← hFU]; exact un_uz _ hf64
  simp only [decide_eq_true_eq, hfu, hnz, ite_false, mut_len'_eq, pure_bind]
  rw [urem _ _ hne, pure_bind]
  have hlu : un (⟨(len b.tail).toUInt64⟩ : Usize) = len b.tail := un_uz _ hv64
  rw [hlu]
  generalize hPL : uz (len b.tail % un b.page_size) = plU
  have hplu : un plU = partialLen b := by rw [← hPL]; exact un_uz _ hpm64
  rw [usub _ _ (by rw [hlu, hplu]; exact hple)]
  simp only [pure_bind, hlu, hplu]
  generalize hTF : uz (len b.tail - partialLen b) = tfU
  have htfu : un tfU = tailFull b := by
    rw [← hTF]; exact un_uz _ (by omega)
  simp only [core.mem.take, bind_assoc, pure_bind, ugt, Commonware.Proofs.PagedTip.un_zero,
    htfu, decide_eq_true_eq]
  -- The new empty prefix.
  refine wp_seq (wp_and (bufs_default h.bufs) (bufs_default_stays w)) ?_ (fun h => h.1.elim)
    (fun _ h => h.1.elim) (fun h => h.1.elim)
  intro x w₁ ⟨⟨hb₁, hx₁, _, hu₁⟩, hs₁⟩
  have hP₁ : view w₁ (.bufs b.«prefix») = some (prefixBytes w b) := by
    rw [hu₁ _ (by simp), hP]
  have hT₁ : view w₁ (.mut b.tail) = some (tailView w b) := by
    rw [hu₁ _ (by simp), hT]
  simp only [capacity_eq, M.unwinding_pure, pure_bind]
  have hcu : un (⟨(cap b.tail).toUInt64⟩ : Usize) = cap b.tail := un_uz _ (by omega)
  rw [hcu]
  -- Every branch ends with the length check and the chunk walk, in the scope of the drop of
  -- the drained handle.
  simp only [chunk_tail_eq]
  have hfin : ∀ (d : IoBufs) (tl : IoBufMut) (w₅ : World), DrainedAt w hs b d x tl w₅ →
      wp (do
        let t63 ← M.unwinding [core.mem.drop_glue d] (IoBufs.len d)
        if un t63 = fullLen b then (do
          let ok ← M.unwinding [core.mem.drop_glue d] (chunkCheck b.page_size d)
          if ok then
            (if b.offset.toNat + un fullU < 2 ^ 64 then
              pure (d, (⟨x, tl, plU, b.offset + fullU.val, b.capacity, b.page_size⟩ :
                tip.Buffer))
            else M.unwinding [core.mem.drop_glue d] M.panic)
          else M.unwinding [core.mem.drop_glue d] M.panic)
        else M.unwinding [core.mem.drop_glue d] M.panic) Q w₅ := by
    intro d tl w₅ hD
    refine wp_seq' (M.wp_unwinding _ _ _ _ id (bufs_len (bufs_rot hD.inv.bufs))) ?_
    rintro n w' ⟨rfl, a, ha, hna⟩
    rw [hD.drained_view, Option.some.injEq] at ha
    have hasz : a.size = fullLen b := by
      rw [← ha, Array.size_extract, h.content_size]; omega
    rw [hna (by rw [hasz]; exact hf64)]
    have hn : un (⟨a.size.toUInt64⟩ : Usize) = fullLen b := by
      rw [← hasz]; exact un_uz _ (by rw [hasz]; exact hf64)
    rw [if_pos hn, hfu]
    subst hPL hFU
    exact hQ d x tl w' hD
  have hpre₁ : view w₁ (.bufs x) = some #[] := hx₁
  have hps63 : Detach b → partialLen b ≠ 0 → un b.page_size < 2 ^ 63 := by
    intro hdet hp0
    have h2 : 2 * un b.page_size ≤ cap b.tail := by
      apply two_le_of_mod _ _ h.tail_whole
      rcases hdet with ht | hl
      · have hm : tailFull b % un b.page_size = 0 := sub_mod_self _ _
        have hge : un b.page_size ≤ tailFull b := by
          rcases Nat.lt_or_ge (tailFull b) (un b.page_size) with hlt | hge
          · rw [Nat.mod_eq_of_lt hlt] at hm; omega
          · exact hge
        omega
      · exact hl
    omega
  by_cases hdet : Detach b
  · rw [Commonware.Proofs.PagedTip.ite_ite_same _ _ _ _ hdet]
    -- A page of backing for the partial page, none when it is empty. No step below panics
    -- before the length check, so the drops on their unwind edges never run.
    refine wp_seq (M.wp_unwinding _ _ _ _
      (by exact fun ⟨hn0, hn⟩ => absurd (hps63 hdet (by rw [← hplu]; exact hn0)) hn)
      (allocate_page_spec b.page_size plU hb₁)) ?_
      (fun ⟨hn0, hn⟩ => absurd (hps63 hdet (by rw [← hplu]; exact hn0)) hn)
      (fun _ => False.elim) False.elim
    intro r w₂ ⟨hb₂, hl₂, hc₂, _, hu₂, hr₂, _, _⟩
    rw [hplu] at hc₂
    have hT₂ : view w₂ (.mut b.tail) = some (tailView w b) := by rw [hu₂ _ (by simp), hT₁]
    rw [hplu]
    -- The old tail, cut to its full pages, frozen and appended to the old prefix.
    have hret : ∀ (r' : IoBufMut) (w₃ : World),
        Bufs w₃ (.mut r' :: .bufs x :: .bufs b.«prefix» :: .mut b.tail :: hs) →
        view w₃ (.mut r') = some ((tailView w b).extract (tailFull b) (tailView w b).size) →
        len r' = partialLen b → cap r' ≤ un b.page_size → cap r' < 2 ^ 63 →
        cap r' % un b.page_size = 0 →
        view w₃ (.bufs b.«prefix») = some (prefixBytes w b) →
        view w₃ (.mut b.tail) = some (tailView w b) → view w₃ (.bufs x) = some #[] →
        Unmoved hs w w₃ → Rest w w₃ →
        wp (do
          let __x ← M.unwinding [core.mem.drop_glue_if false r', core.mem.drop_glue b.«prefix»]
            (core.mem.replace b.tail r')
          let __x_1 ← __x.fst.truncate tfU [fun t102 => core.mem.drop_glue_if true t102,
            fun _ => core.mem.drop_glue_if false r', fun _ => core.mem.drop_glue b.«prefix»]
          let t58 ← M.unwinding [core.mem.drop_glue_if false __x_1.snd,
            core.mem.drop_glue_if false r', core.mem.drop_glue b.«prefix»] __x_1.snd.freeze
          let __x_2 ← b.«prefix».append t58 [fun _ => core.mem.drop_glue_if false __x_1.snd,
            fun _ => core.mem.drop_glue_if false r', fun t105 => core.mem.drop_glue t105]
          let t63 ← M.unwinding [core.mem.drop_glue __x_2.snd] __x_2.snd.len
          if un t63 = fullLen b then (do
            let ok ← M.unwinding [core.mem.drop_glue __x_2.snd] (chunkCheck b.page_size __x_2.snd)
            if ok then
              (if b.offset.toNat + un fullU < 2 ^ 64 then
                pure (__x_2.snd, (⟨x, __x.snd, plU, b.offset + fullU.val, b.capacity,
                  b.page_size⟩ : tip.Buffer))
              else M.unwinding [core.mem.drop_glue __x_2.snd] M.panic)
            else M.unwinding [core.mem.drop_glue __x_2.snd] M.panic)
          else M.unwinding [core.mem.drop_glue __x_2.snd] M.panic) Q w₃ := by
      intro r' w₃ hb₃ hv₃ hl₃ hc₃ hc63 hm₃ hP₃ hT₃ hx₃ hu₃ hr₃
      simp only [Commonware.Proofs.PagedTip.replace_eq', M.unwinding_pure, pure_bind,
        Buf.truncate_eq, htfu]
      obtain ⟨hbt, hvt, _⟩ := truncTo_ok (tailFull b) (bufs_fourth hb₃)
      refine wp_seq (M.wp_unwinding _ _ _ _ (by exact fun h => h.1.elim)
        (wp_and (Buf.freeze hbt) (freeze_stays _ w₃ hbt))) ?_ (fun h => h.1.elim)
        (fun _ h => h.1.elim) (fun h => h.1.elim)
      intro y w₄ ⟨⟨hb₄, hv₄, _, hu₄⟩, hs₄⟩
      refine wp_seq (wp_and (Buf.append (bufs_fourth hb₄))
        (append_stays _ _ w₄ (bufs_fourth hb₄))) ?_
        (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
      intro r₅ w₅ ⟨⟨hb₅, hv₅, _, hu₅⟩, hs₅⟩
      have hmin : min (len b.tail) (tailFull b) = tailFull b := Nat.min_eq_right (Nat.sub_le _ _)
      have hy : view w₄ (.buf y) = some ((tailView w b).extract 0 (tailFull b)) := by
        rw [hv₄, hvt, hT₃, hmin]; rfl
      have hP₄ : view w₄ (.bufs b.«prefix») = some (prefixBytes w b) := by
        rw [hu₄ _ (by simp), hP₃]
      have hd₅ : view w₅ (.bufs r₅.2)
          = some (prefixBytes w b ++ (tailView w b).extract 0 (tailFull b)) := by
        rw [hv₅, hP₄, hy]; rfl
      have hr₅ : view w₅ (.mut r') = some ((tailView w b).extract (tailFull b)
          (tailView w b).size) := by
        rw [hu₅ _ (by simp), hu₄ _ (by simp), hv₃]
      have hx₅ : view w₅ (.bufs x) = some #[] := by
        rw [hu₅ _ (by simp), hu₄ _ (by simp), hx₃]
      have htle : tailFull b ≤ (tailView w b).size := by rw [hTs]; exact Nat.sub_le _ _
      have hpb : prefixBytes w₅ (drained b x r') = #[] := by
        simp only [prefixBytes, drained, hx₅, Option.getD_some]
      have htv : tailView w₅ (drained b x r')
          = (tailView w b).extract (tailFull b) (tailView w b).size := by
        simp only [tailView, drained, hr₅, Option.getD_some]
      refine hfin r₅.2 r' w₅ ⟨⟨bufs_rev3 hb₅, hps, h.cap_whole, h.cap_page, ?_, hm₃,
        hc63, ?_⟩, ?_, ?_, hpb, hc₃, ?_, ?_⟩
      · rw [hpb]; simp
      · show un (uz (partialLen b)) = _ + len r'
        rw [hpb, hl₃, un_uz _ (by omega)]; simp
      · rw [hd₅, hfl]
        show _ = some ((prefixBytes w b ++ tailView w b).extract 0 _)
        rw [extract_append_front]
      · simp only [content, hpb, htv, Array.empty_append]
        rw [hfl, hlen, ← hTs, extract_append_back]
      · intro z hz
        rw [hu₅ z (by simp [hz]), hu₄ z (by simp [hz]), hu₃ z hz]
      · exact hr₃.trans ((Stays.rest hs₄).trans (Stays.rest hs₅))
    by_cases hp0 : partialLen b = 0
    · -- No partial page: the empty allocation is the new tail.
      have hlt : ¬0 < partialLen b := by omega
      simp only [hlt, ite_false]
      simp only [hp0, ite_true] at hc₂
      refine hret r w₂ hb₂ ?_ (by rw [hl₂, hp0]) (by rw [hc₂]; omega) (by rw [hc₂]; simp [hp0])
        (by rw [hc₂]; simp)
        (by rw [hu₂ _ (by simp), hP₁]) hT₂ (by rw [hu₂ _ (by simp), hpre₁])
        (fun z hz => by rw [hu₂ z (by simp [hz]), hu₁ z (by simp [hz])])
        ((Stays.rest hs₁).trans hr₂)
      rw [view_empty hb₂ hl₂]
      congr 1
      symm
      apply Array.extract_empty_of_size_le_start
      rw [hTs, htf, hp0]; omega
    · -- The partial page is copied into the new allocation.
      have hpp : 0 < partialLen b := by omega
      simp only [hpp, ite_true]
      simp only [hp0, ite_false] at hc₂
      refine wp_seq' (M.wp_unwinding _ _ _ _ id (as_ref (bufs_fourth hb₂))) ?_
      intro a w₂' ⟨hw, ha⟩
      subst hw
      rw [hT₂, Option.some.injEq] at ha
      subst ha
      have hidx : tailFull b ≤ (tailView w b).size := by rw [hTs]; exact Nat.sub_le _ _
      simp only [core.ops.index.Index.index, hidx, ite_true, M.unwinding_pure, pure_bind, htfu,
        bind_assoc]
      have hsrc : ((tailView w b).extract (tailFull b) (tailView w b).size).size
          = partialLen b := by
        rw [Array.size_extract, Nat.min_self, hTs, htf]; omega
      rw [Commonware.LawProof.put_slice_lent _ _ [_, _]]
      refine wp_seq (M.wp_unwinding _ _ _ _
        (by exact fun hpn => by have hpn := hpn.1; simp only [hc₂, hl₂, hsrc] at hpn; omega)
        (wp_and
        (Buf.put_slice ((tailView w b).extract (tailFull b) (tailView w b).size) hb₂
          (by rw [Array.size_extract, Nat.min_self, hTs]; have := h.tail_fit; omega))
        (put_stays _ hb₂
          (by rw [Array.size_extract, Nat.min_self, hTs]; have := h.tail_fit; omega)))) ?_
        (fun hpn => by exfalso; have hpn := hpn.1; simp only [hc₂, hl₂, hsrc] at hpn; omega)
        (fun _ h => h.1.elim) (fun h => h.1.elim)
      rintro ⟨⟨⟩, r'⟩ w₃ ⟨⟨hb₃, hv₃, hl₃, hc₃, _, hu₃⟩, hs₃⟩
      rw [view_empty hb₂ hl₂] at hv₃
      simp only [Option.map_some, Array.empty_append] at hv₃
      refine hret r' w₃ hb₃ hv₃ (by rw [hl₃, hl₂, hsrc]; simp)
        (by rw [hc₃, hc₂]; exact Nat.le_refl _) (by rw [hc₃, hc₂]; exact hps63 hdet (by omega))
        (by rw [hc₃, hc₂]; simp)
        (by rw [hu₃ _ (by simp), hu₂ _ (by simp), hP₁])
        (by rw [hu₃ _ (by simp), hT₂]) (by rw [hu₃ _ (by simp), hu₂ _ (by simp), hpre₁])
        (fun z hz => by
          rw [hu₃ z (by simp [hz]), hu₂ z (by simp [hz]), hu₁ z (by simp [hz])])
        ((Stays.rest hs₁).trans (hr₂.trans (Stays.rest hs₃)))
  · -- No full page in the tail and one page of backing: the tail stays.
    have h1 : ¬0 < tailFull b := fun ht => hdet (Or.inl ht)
    have h2 : ¬un b.page_size < cap b.tail := fun hl => hdet (Or.inr hl)
    simp only [h1, h2, ite_false]
    have htf0 : tailFull b = 0 := by omega
    have hpart : partialLen b = len b.tail := by omega
    have hpb : prefixBytes w₁ (drained b x b.tail) = #[] := by
      simp only [prefixBytes, drained, hpre₁, Option.getD_some]
    have htv : tailView w₁ (drained b x b.tail) = tailView w b := by
      simp only [tailView, drained, hT₁, Option.getD_some]
    refine hfin b.«prefix» b.tail w₁ ⟨⟨bufs_swap23 hb₁, hps, h.cap_whole, h.cap_page, ?_,
      h.tail_whole, hlim,
      ?_⟩, ?_, ?_, hpb, by omega, fun z hz => hu₁ z (by simp [hz]), Stays.rest hs₁⟩
    · rw [hpb]; simp
    · show un (uz (partialLen b)) = _ + len b.tail
      rw [hpb, un_uz _ (by omega), hpart]; simp
    · rw [hP₁, hfl, htf0]
      show _ = some ((prefixBytes w b ++ tailView w b).extract 0 _)
      rw [extract_append_front]; simp
    · simp only [content, hpb, htv, Array.empty_append]
      rw [hfl, htf0, hlen, ← hTs, extract_append_back]; simp


/--
`drain_full_pages` with less than one page buffered returns a handle without bytes and
leaves the buffer as it was, under any cleanups `lent` of the caller: the call does not panic,
so they never run.

Premises: the invariant with the other handles `hs`, `hlt`. Outcomes: ok with the empty
drained handle joining `hs`, the same buffer, its invariant and content, the bytes of `hs`
unchanged, and of the world outside buffer memory only the oracle position advanced. No
panic, crash or divergence.
-/
theorem drain_full_pages_small {w : World} {hs : List Handle} {b : tip.Buffer}
    {lent : List (tip.Buffer → M Unit)} (h : Inv w hs b) (hlt : un b.len < un b.page_size) :
    wp (tip.Buffer.drain_full_pages b lent)
      { ok := fun r w' => r.2 = b ∧ Inv w' (.bufs r.1 :: hs) b ∧ view w' (.bufs r.1) = some #[]
          ∧ content w' b = content w b ∧ Unmoved hs w w' ∧ Rest w w' } w := by
  have hps := h.ps_pos
  have hne : un b.page_size ≠ 0 := by omega
  have hl64 := un_lt b.len
  have hdiv : un b.len / un b.page_size = 0 := Nat.div_eq_of_lt hlt
  unfold tip.Buffer.drain_full_pages
  simp only [ubeq, Commonware.Proofs.PagedTip.un_zero, hne, decide_false, Bool.not_false,
    massert, ite_true, M.unwinding_pure, pure_bind, udiv _ _ hne, hdiv]
  rw [umul _ _ (by rw [un_uz _ (by omega)]; simp)]
  simp only [M.unwinding_pure, pure_bind, un_uz _ (show (0 : Nat) < 2 ^ 64 by omega),
    Nat.zero_mul, decide_true, ite_true]
  refine wp_seq (M.wp_unwinding _ _ _ _ (by exact fun h => h.1.elim)
    (wp_and (bufs_default h.bufs) (bufs_default_stays w))) ?_ (fun h => h.1.elim)
    (fun _ h => h.1.elim) (fun h => h.1.elim)
  intro d w' ⟨⟨hb', hd', _, hu'⟩, hs'⟩
  rw [wp_pure]
  have hp' : view w' (.bufs b.«prefix») = view w (.bufs b.«prefix») := hu' _ (by simp)
  have ht' : view w' (.mut b.tail) = view w (.mut b.tail) := hu' _ (by simp)
  have hpb : prefixBytes w' b = prefixBytes w b := by simp only [prefixBytes, hp']
  have htv : tailView w' b = tailView w b := by simp only [tailView, ht']
  refine ⟨rfl, ⟨bufs_unrot hb', hps, h.cap_whole, h.cap_page, ?_, h.tail_whole, h.tail_lim, ?_⟩,
    hd', ?_,
    fun z hz => hu' z (by simp [hz]), Stays.rest hs'⟩
  · rw [hpb]; exact h.prefix_whole
  · rw [hpb]; exact h.len_eq
  · simp only [content, hpb, htv]

/-! ## Logical positions -/

/-- A drain keeps every byte it leaves at its logical offset. -/
theorem byteAt_drain {w w' : World} {b b' : tip.Buffer} {full : Nat}
    (hc : content w' b' = (content w b).extract full (content w b).size)
    (ho : b'.offset.toNat = b.offset.toNat + full) (pos : Nat)
    (hpos : b'.offset.toNat ≤ pos) : byteAt w' b' pos = byteAt w b pos := by
  have hle : b.offset.toNat ≤ pos := by omega
  have hpos' : b.offset.toNat + full ≤ pos := by omega
  unfold byteAt
  simp only [hpos', hle, ite_true, hc, ho]
  rw [Array.getElem?_extract]
  have h1 : full + (pos - (b.offset.toNat + full)) = pos - b.offset.toNat := by omega
  by_cases hin : pos - b.offset.toNat < (content w b).size
  · have h2 : pos - (b.offset.toNat + full)
        < min (content w b).size (content w b).size - full := by omega
    simp only [h2, ite_true, h1]
  · have h2 : ¬pos - (b.offset.toNat + full)
        < min (content w b).size (content w b).size - full := by omega
    simp only [h2, ite_false]
    rw [Array.getElem?_eq_none (by omega)]


/-! ## The chunk walk -/

/-- The predicate of the chunk assertion accepts a chunk that is a whole number of pages. -/
theorem chunk_closure_true (ps : Usize) (c : IoBuf) (hps : un ps ≠ 0)
    (hc : blen c < 2 ^ 64) (hm : blen c % un ps = 0) :
    tip.Buffer.drain_full_pages.closure_0 ps c = pure true := by
  unfold tip.Buffer.drain_full_pages.closure_0
  have hu : un (⟨(blen c).toUInt64⟩ : Usize) = blen c := un_uz _ hc
  simp only [buf_len'_eq, pure_bind, TipEnv.is_multiple_of, hps, ite_false, hu, hm,
    decide_true]

open Commonware.Std.IterLaws in
/--
The chunk walk returns true without an effect when `IoBufs::iter` returns an iterator that
walks the chunks and every chunk is a whole number of pages. The first is a fact about the
bodies of `IoBufs::iter` and of `next` of its iterator. The statement names the iterator type
only as the type of `it`, so it reads the same whatever type `IoBufs::iter` returns. This is
the step `drain_full_pages_wp` leaves to its caller.
-/
theorem chunkCheck_of_walk (ps : Usize) (d : IoBufs) (hps : un ps ≠ 0) (it : _)
    (hiter : IoBufs.iter d = pure it) (items : type_of% it → List IoBuf)
    (hnext : PureNext items)
    (hall : ∀ c ∈ items it, blen c < 2 ^ 64 ∧ blen c % un ps = 0) (w : World) :
    (chunkCheck ps d).result w = .ok true w := by
  obtain ⟨it', hr⟩ := Commonware.Proofs.PagedTip.result_all_true hnext
    (tip.Buffer.drain_full_pages.closure_0 ps) it
    (fun c hc => chunk_closure_true ps c hps (hall c hc).1 (hall c hc).2) w
  unfold chunkCheck
  rw [hiter, pure_bind, M.result_bind, hr]
  simp only [M.result_pure]

/--
`Buffer::drain_full_pages` with less than one page buffered drains nothing: it returns an empty
`IoBufs` and the buffer as it was, under any cleanups `lent` of the caller: the call does not
panic, so they never run.

Premises: the invariant with the other handles `hs`, less than one page buffered (`hlt`).
Outcomes. A `wp` fact: the empty chunk list is a new handle.
- ok: `(d, b)`, with `d` showing no byte and valid together with the tip's handles and `hs`.
  Their cells and bytes are unchanged, and so is the rest of the world. No cell that existed
  changed (`Stays`), and `d` reaches new cells only (`FootFrom`).
- panic, crash, div: none.
-/
theorem drain_small_wp {w : World} {hs : List Handle} {b : tip.Buffer}
    {lent : List (tip.Buffer → M Unit)} (h : Inv w hs b) (hlt : un b.len < un b.page_size) :
    wp (tip.Buffer.drain_full_pages b lent)
      { ok := fun r w' => r.2 = b
          ∧ Bufs w' (.bufs r.1 :: .bufs b.«prefix» :: .mut b.tail :: hs)
          ∧ view w' (.bufs r.1) = some #[]
          ∧ Keeps (foot w (.bufs b.«prefix» :: .mut b.tail :: hs)) w w'
          ∧ Unmoved (.bufs b.«prefix» :: .mut b.tail :: hs) w w' ∧ Rest w w'
          ∧ Stays (foot w []) w w' ∧ FootFrom (foot w []) w w' [.bufs r.1] } w := by
  have hps := h.ps_pos
  have hne : (b.page_size == (0 : Usize)) = false := by
    rw [ubeq, PagedTip.un_zero]
    exact decide_eq_false (by omega)
  have hdiv : Usize.div b.len b.page_size = pure (0 : Usize) := by
    rw [udiv _ _ (by omega), Nat.div_eq_of_lt hlt]
    rfl
  have hmul : Usize.mul (0 : Usize) b.page_size = pure (0 : Usize) := by
    rw [umul _ _ (by rw [PagedTip.un_zero, Nat.zero_mul]; decide), PagedTip.un_zero,
      Nat.zero_mul]
    rfl
  unfold tip.Buffer.drain_full_pages
  simp only [hne, massert, Bool.not_false, ite_true, M.unwinding_pure, pure_bind, hdiv, hmul,
    beq_self_eq_true]
  refine wp_seq (M.wp_unwinding _ _ _ _ (by exact fun h => h.1.1.elim)
    (wp_and (wp_and (bufs_default h.bufs) (bufs_default_stays w)) (bufs_default_fresh w))) ?_
    (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  rintro d w' ⟨⟨⟨hb', hv, hk, hu⟩, hs'⟩, hf'⟩
  rw [wp_pure]
  exact ⟨rfl, hb', hv, hk, hu, Stays.rest hs', hs', hf'⟩

end Commonware.Proofs.PagedTip.Laws
