import Commonware.LawProof.DropMutAlways
import Commonware.LawProof.FreezeLaw
import Commonware.LawProof.CopyFromSlice
import Commonware.LawProof.AlwaysLaws

/-!
# `freeze_always` and `copy_from_slice_always` over the generated code

`IoBufMut::freeze` of an empty buffer drops it (`drop_mut_always`) and makes an empty
`IoBuf`, a new owner cell. Of a nonempty buffer it reads no cell: it computes the frozen owner
word, which may make a new record (`Descriptor::into_record`), and a new owner cell. So that
branch writes no cell of the start. Its unwind edge drops the handle, which would write cells of
the start, but `Owner::frozen` of a valid handle returns (`frozen_ok`), so that drop never
runs (`always_unwinding`).

`IoBuf::copy_from_slice` makes a new buffer (`with_capacity`), writes its block (`put_slice`)
and freezes it. Every cell it writes is a cell of the new buffer, which the start did not have:

```text
 step             visited worlds                       the new buffer's foot
 with_capacity    Stays [] w                           new cells (with_capacity_fresh)
 put_slice        Stays (foot w1 [b1]) w1              new cells (put_fresh)
 freeze           Stays (foot w2 [b2]) w2              (freeze_always)
 so every one     Stays [] w                           (stays_fresh)
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The generated `Owner::frozen` of a valid handle with readable bytes returns at `w`, one
outcome for every post: every cell it reads decodes. -/
theorem frozen_ok {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs))
    (h0 : 0 < b.len.val.toNat) :
    ∃ o w', ∀ Q : Post Owner, wp (Owner.frozen b.owner b.ptr b.len b.cap) Q w = Q.ok o w' := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  rcases freeze_word_cases hrep h0 with ⟨r, bw, s, o, hw⟩ | ⟨d, a, bb, s, o, hw, hd, hpp⟩
  · rw [hw] at hrep
    have hev := (mut_record hrep).2
    rw [← hw] at hev
    exact ⟨b.owner, w, fun Q => by rw [frozen_noDesc hev, wp_pure]⟩
  · rw [hw, hpp] at hrep
    obtain ⟨hnc, -, hd64, ht0, hhb, -, hoe, -⟩ := repMut_desc hrep hd
    have ho : b.owner = ⟨.addr d⟩ := by rw [← hw]
    by_cases hfit : b.cap.val.toNat - b.len.val.toNat < 2 ^ 17
    · exact ⟨_, w, fun Q => by rw [ho, frozen_fit hd hd64 ht0 _ hnc hfit, wp_pure]⟩
    · obtain ⟨x, bl, hx, hlv, -, -, -, -, -, hv, -⟩ := heapBlock_spec hhb
      have hx' : allocOf w a = some x := by
        rw [← allocOf_cellsLess D w g.over a]; exact hx
      exact ⟨_, _, fun Q => by
        rw [ho, hpp]
        exact wp_frozen_big hd hd64 hx' hlv (by omega) hv hnc (Nat.le_of_not_lt hfit) Q⟩

/--
`freeze_always` of `Std/BufferLawsAlways.lean` over the generated `IoBufMut::freeze`: every
world the freeze passes through differs from the start only in the cells of `b`'s foot, new cells
and the oracle position.
Premise: `Bufs w (.mut b :: hs)`.
Outcomes: all (an empty buffer is dropped first, `drop_mut_always`).
-/
theorem freeze_always {w : World} {hs : List Handle} (b : IoBufMut)
    (hb : Bufs w (.mut b :: hs)) :
    (IoBufMut.freeze b).Always (Stays (foot w [.mut b]) w) w := by
  by_cases h0 : b.len.val.toNat = 0
  · rw [freeze_zero h0]
    refine M.always_bind_of_wp (Q := staysPost (foot w [.mut b]) w) (drop_mut_always b hb)
      (drop_mut_stays b w hb) ?_
    intro _ w1 h1
    exact always_stays_of_within (by within_walk) h1
  · obtain ⟨_, _, hf⟩ := frozen_ok hb (Nat.pos_of_ne_zero h0)
    have hm : (M.unwinding [core.mem.drop_glue b] (Owner.frozen b.owner b.ptr b.len b.cap)).Always
        (Stays (foot w [.mut b]) w) w :=
      always_unwinding (result_ne_panic_of_ok hf) (always_stays_read (by within_walk) _ _)
    rw [freeze_pos (Nat.pos_of_ne_zero h0)]
    exact M.always_bind.mpr
      ⟨hm, fun _ _ hr => always_stays_of_within (by within_walk) (hm.result_ok hr)⟩

/-- A world that `Stays fp1` of `w1`, where `w1` `Stays []` of `w` and `fp1` holds only cells
that `w` did not have, `Stays []` of `w`. -/
theorem stays_fresh {w w1 w2 : World} {fp1 : List Nat} (h1 : Stays [] w w1)
    (hfp : ∀ c ∈ fp1, w.cells.length ≤ c) (h2 : Stays fp1 w1 w2) : Stays [] w w2 := by
  obtain ⟨a1, b1, c1, d1, e1, f1, x1, y1, g1, l1, k1⟩ := h1
  obtain ⟨a2, b2, c2, d2, e2, f2, x2, y2, g2, l2, k2⟩ := h2
  refine ⟨a2.trans a1, b2.trans b1, c2.trans c1, d2.trans d1, e2.trans e1, f2.trans f1,
    x2.trans x1, y2.trans y1, Nat.le_trans g1 g2, Nat.le_trans l1 l2, fun c hc hcn => ?_⟩
  rw [k2 c (Nat.lt_of_lt_of_le hc l1) (fun hf => absurd (hfp c hf) (Nat.not_le.mpr hc)),
    k1 c hc hcn]

/-- The cells of a foot that `FootFrom (foot w []) w` allows are cells that `w` did not have. -/
theorem fresh_cells {w w1 : World} {xs : List Handle} (h : FootFrom (foot w []) w w1 xs) :
    ∀ c ∈ foot w1 xs, w.cells.length ≤ c := fun c hc =>
  (h c hc).elim (fun hf => by rw [foot_nil] at hf; cases hf) id

/--
`copy_from_slice_always` of `Std/BufferLawsAlways.lean` over the generated
`IoBuf::copy_from_slice`: every world the call passes through has every cell of the start
unchanged, as well as everything but cells and the oracle position.
Premises: `Bufs w hs`, and `data` has fewer than `2 ^ 63` bytes, as every Rust slice and as the
law `copy_from_slice`.
Outcomes: all. The call returns (`copy_from_slice`), and every world before is such a world.
-/
theorem copy_from_slice_always {w : World} {hs : List Handle} (data : Array U8)
    (hb : Bufs w hs) (hdata : data.size < 2 ^ 63) :
    (IoBuf.copy_from_slice data).Always (Stays (foot w []) w) w := by
  have hnil : foot w [] = [] := foot_nil w
  unfold IoBuf.copy_from_slice
  dsimp only
  show (IoBufMut.From_RefSlice.«from» data >>= fun t2 => IoBufMut.freeze t2).Always _ w
  unfold IoBufMut.From_RefSlice.«from»
  dsimp only
  rw [core.slice.Slice.len_eq, pure_bind]
  simp only [bind_assoc]
  refine M.always_bind.mpr ⟨with_capacity_always _ hb, fun b1 w1 hr1 => ?_⟩
  have hB1 := wp_ok_of_result (with_capacity (core.slice.raw_len data) hb) hr1
  have hS1 : Stays (foot w []) w w1 := wp_ok_of_result (with_capacity_stays _ w) hr1
  have hF1 := fresh_cells (wp_ok_of_result (with_capacity_fresh _ w) hr1)
  rw [hnil] at hS1 ⊢
  -- The copy fits the capacity, so put_slice does not panic and the drop it is lent never runs.
  have hk : (core.slice.raw_len data).val.toNat = data.size :=
    raw_len_toNat (by unfold isizeMax; omega)
  have hnp : (IoBufMut.BufMut.put_slice b1 data []).result w1 ≠ .panic := by
    intro e
    have h : wp (IoBufMut.BufMut.put_slice b1 data []) _ w1 := put_slice data hB1.1 hdata
    unfold wp at h
    rw [e] at h
    change cap b1 < len b1 + data.size at h
    rw [hB1.2.2.1, hB1.2.1, hk] at h
    omega
  rw [put_slice_lent]
  refine M.always_bind.mpr ⟨always_unwinding hnp
      ((put_always b1 data hB1.1).mono fun _ h => stays_fresh hS1 hF1 h),
    fun r2 w2 hr2' => ?_⟩
  have hr2 : (IoBufMut.BufMut.put_slice b1 data []).result w1 = .ok r2 w2 :=
    (M.result_unwinding _ _ _ hnp).symm.trans hr2'
  obtain ⟨t5, b2⟩ := r2
  have hB2 := wp_ok_of_result (put_slice data hB1.1 hdata) hr2
  have hS2 : Stays (foot w1 [.mut b1]) w1 w2 := wp_ok_of_result (put_stays data hB1.1 hdata) hr2
  have hF2 : FootFrom (foot w1 [.mut b1]) w1 w2 [.mut b2] :=
    wp_ok_of_result (put_fresh data hB1.1 hdata) hr2
  have hS12 : Stays [] w w2 := stays_fresh hS1 hF1 hS2
  have hF12 : ∀ c ∈ foot w2 [.mut b2], w.cells.length ≤ c := by
    have hF := FootFrom.trans (wp_ok_of_result (with_capacity_fresh _ w) hr1)
      hS1.2.2.2.2.2.2.2.2.2.1
      hF2
    exact fresh_cells hF
  dsimp only
  simp only [pure_bind]
  exact (freeze_always b2 hB2.1).mono fun _ h => stays_fresh hS12 hF12 h

end Commonware.LawProof
