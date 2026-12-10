import Commonware.Proofs.PagedWriterPathAppend
import Commonware.Proofs.PagedWriterPathFlush
import Commonware.Proofs.PagedWriterFootOpsShrink
import Commonware.Proofs.PagedBufsAlways

/-!
# `Writer::append` of data that leaves less than a page buffered

`append_buffered_spec` covers an append that stays under the flush threshold of the tip
buffer. The threshold is a field of the buffer that the contracts of `open` and `truncate` do
not expose. This file removes the premise for small data: when less than one page is buffered
after the append, `append` runs no I/O on either side of the threshold.

```text
 too_big_for_buffer        false: the data is shorter than a page, so no full page follows
 Buffer::append            grows the tip, reports whether the threshold is crossed
 flush_internal(false, _)  no full page is buffered and the partial page is not asked for:
                           has_flush_work is false, it returns Ok(false) at once
```
-/

namespace Commonware.Proofs.PagedSession

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedBuild
open Commonware.Proofs.PagedOpen (OpenEnv)
open Commonware.Proofs.PagedTip (un uz nextMul)

theorem uge (a b : Usize) : Usize.ge a b = decide (un b ≤ un a) := by
  simp [Usize.ge, RInt.ge, PagedTip.toInt_un]

/-- `too_big_for_buffer` is false, and does not panic, when the data is shorter than a page
(writer.rs:98-109): no full page follows the fill of the current one. The threshold does not
matter. -/
theorem too_big_small (len cap n ps : Usize) (hps : un ps ≠ 0) (hps62 : un ps < 2 ^ 62)
    (hlen : un len < 2 ^ 62) (hn : un n < un ps) :
    too_big_for_buffer len cap n ps = pure false := by
  have hlt := PagedTip.nextMul_lt (un len) (un ps) (Nat.pos_of_ne_zero hps)
  have hle := PagedTip.le_nextMul (un len) (un ps)
  have h1 := OpenEnv.next_multiple_of len ps hps (by omega)
  have hN : un (uz (nextMul (un len) (un ps))) = nextMul (un len) (un ps) :=
    PagedTip.un_uz _ (by omega)
  have h2 : Usize.sub (uz (nextMul (un len) (un ps))) len =
      pure (uz (nextMul (un len) (un ps) - un len)) := by
    rw [PagedTip.usub _ _ (by rw [hN]; exact hle), hN]
  have h3 : Usize.add len n = pure (uz (un len + un n)) := PagedTip.uadd _ _ (by omega)
  have hF : un (uz (nextMul (un len) (un ps) - un len)) = nextMul (un len) (un ps) - un len :=
    PagedTip.un_uz _ (by omega)
  have h5 : Usize.add (uz (nextMul (un len) (un ps) - un len)) ps =
      pure (uz (nextMul (un len) (un ps) - un len + un ps)) := by
    rw [PagedTip.uadd _ _ (by rw [hF]; omega), hF]
  have h6 : Usize.ge n (uz (nextMul (un len) (un ps) - un len + un ps)) = false := by
    rw [uge, PagedTip.un_uz _ (by omega)]
    exact decide_eq_false (by omega)
  unfold too_big_for_buffer
  simp only [h1, pure_bind, h2, h3, h5, h6]
  split <;> rfl

section append

variable {Phase : Type} [core.marker.Destruct Blob]

omit [core.marker.Destruct Blob] in
/-- `flush_internal` without the partial page on a tip of less than one page has no work: it
returns `Ok(false)` and the same writer, without I/O. Its future owns nothing. For every
`lent`: no await is reached. -/
theorem flush_none_small (s : Writer Blob Phase) (sync : Bool) {w : World} (hs : Shape s w)
    (hsm : SmallTip s) (_hfit : Fits s) {lent : List (Writer Blob Phase → M Unit)} :
    Writer.flush_internal.closure_0 s false sync lent = M.onDrops [] (pure (.Ok false, s)) := by
  unfold Writer.flush_internal.closure_0
  simp only [M.onDrops_pure_bind, has_flush_work_eq s false hs.ps_pos, workB_small hs hsm false,
    Bool.false_and, pure_bind, Bool.false_eq_true, ite_false, M.unwinding_pure]

/--
`Writer::append` of data that leaves less than one page buffered: Ok with the old length,
and the tip holds the old bytes and then the data, on either side of the flush threshold.

Premises: `Inv`, `hsm` (less than one page is buffered after the append), `Fits` (the file
limit of the model, which also bounds the length), `hb` (the writer's handles and the other
handles `hs` of the caller are valid together), and a property `V` of worlds that ignores
buffer memory (`CellBlind`) and holds at the start. No premise on the threshold.

Outcomes. A `wpv` fact: the call writes and allocates buffer memory and runs no I/O.
- ok: `Ok` with the logical offset of the first appended byte (the length before) and the
  writer with a new tip buffer. The invariant holds in the new world with the same ghost. The
  tip shows the old bytes and then `data`, the logical bytes and the length grew by `data`,
  `AllFull` is kept. The handles `hs` stay valid with the new tip's, are spared
  (`Buf.Spared`) and show the same bytes (`Buf.Unmoved`). Outside buffer memory the world is
  as before (`Rest`). Of the cells of `w` only those the tip reached changed.
- Err, panic, crash, divergence: never.
- Every visited world satisfies `V`.
-/
theorem append_small
    (s : Writer Blob Phase) (w : World) (g : Ghost) (hinv : Inv s w g)
    (data : Array U8) (hsm : (tipOf w s).size + data.size < psOf s) (hfits : Fits s)
    {hs : List Buf.Handle} (hb : Buf.Bufs w (handles s ++ hs)) {V : World → Prop}
    (hV : Buf.CellBlind V) (hv : V w) :
    wpv V (Writer.append.closure_0 s data)
      { ok := fun r w' => ∃ (v : U64) (b' : tip.Buffer),
          r = .Ok ({ s with buffer := b' }, v) ∧ v.toNat = PagedInv.sizeOf s ∧
          Inv ({ s with buffer := b' } : Writer Blob Phase) w' g ∧
          tipOf w' ({ s with buffer := b' } : Writer Blob Phase) = tipOf w s ++ data ∧
          dataOf w' ({ s with buffer := b' } : Writer Blob Phase) g.f = dataOf w s g.f ++ data ∧
          PagedInv.sizeOf ({ s with buffer := b' } : Writer Blob Phase) =
            PagedInv.sizeOf s + data.size ∧
          (AllFull s g.f.visible →
            AllFull ({ s with buffer := b' } : Writer Blob Phase) g.f.visible) ∧
          Buf.Bufs w' (handles ({ s with buffer := b' } : Writer Blob Phase) ++ hs) ∧
          Buf.Spared hs w w' ∧ Buf.Unmoved hs w w' ∧ PagedTip.Laws.Rest w w' ∧
          Buf.CellsOut (Buf.foot w (handles s)) w w' } w := by
  have hs0 := hinv.shape
  have hps16 := psOf_lt s
  have hcl : un s.buffer.len = (tipOf w s).size := hs0.tip_size.symm
  have hlen : s.buffer.offset.toNat + un s.buffer.len = PagedInv.sizeOf s := by
    rw [PagedInv.sizeOf, hs0.tip_off]
  have hoff := Fits.off_lt hfits
  have hsz : s.buffer.offset.toNat + un s.buffer.len < 2 ^ 64 := by
    rw [hs0.tip_off, hcl]
    have : cpOf s * psOf s ≤ cpOf s * (psOf s + 12) := Nat.mul_le_mul_left _ (by omega)
    unfold Fits fileMax dataOffset at hfits
    have h2 : cpOf s * (psOf s + 12) ≤
        (cpOf s + un s.buffer.len / psOf s + 1) * (psOf s + 12) :=
      Nat.mul_le_mul_right _ (Nat.le_trans (Nat.le_add_right _ _) (Nat.le_add_right _ _))
    omega
  have hdata : data.size < 2 ^ 64 := by omega
  have hend : un s.buffer.len + data.size < 2 ^ 64 := by omega
  have hroom : ¬ (PagedTip.Laws.spare s.buffer < data.size ∧
      ¬ PagedTip.growRequest (un s.buffer.len) (PagedTip.Laws.spare s.buffer) data.size
        (un s.buffer.capacity) (un s.buffer.page_size) < 2 ^ 63) := by
    rintro ⟨hgt, hn⟩
    have hb := PagedTip.growRequest_lt (un s.buffer.len) (PagedTip.Laws.spare s.buffer)
      data.size (un s.buffer.capacity) (un s.buffer.page_size) hs0.tip.ps_pos hgt
    rw [hs0.tip_ps] at hb
    exact hn (by rw [hs0.tip_ps]; omega)
  have hpsU : (⟨(WriterEnv.pageSizeOf s.cache_ref).val.toUInt64⟩ : Usize) = psU s := rfl
  have htb : too_big_for_buffer s.buffer.len s.buffer.capacity (core.slice.raw_len data)
      (psU s) = pure false :=
    too_big_small _ _ _ _ (by rw [un_psU]; exact Nat.ne_of_gt hs0.ps_pos)
      (by rw [un_psU]; omega) (by omega)
      (by rw [PagedTip.un_raw_len data hdata, un_psU]; omega)
  unfold Writer.append.closure_0
  simp only [M.onDrops_pure_bind, wpv_onDrops, WriterEnv.page_size, widen_usize_eq, pure_bind,
    PagedTip.len_eq, hpsU,
    core.slice.Slice.len, htb, Bool.false_eq_true, ite_false, PagedTip.size_eq, hsz, ite_true]
  refine Buf.wpv_bind_always (PagedTip.Laws.append_spec (hs0.tip.with hb) data hend)
    (PagedTip.Laws.append_always (hs0.tip.with hb) data hend hV hv) (fun _ h => h) ?_
    (fun hp => absurd hp hroom) (fun _ h => h) id
  rintro ⟨flag, b'⟩ w' ⟨-, hi, hc, ho, -, hps, hl, -, hu, hrest, hk, hS, hF⟩ hv'
  have hinv' := hinv.append_tip b' data hi.forget hc ho hps (held_rest hinv.held hrest)
    (syncRel_rest hinv.rel hrest) hS hF
  have hsm' : SmallTip ({ s with buffer := b' } : Writer Blob Phase) := by
    show un b'.len < psOf s
    rw [hl, hcl]
    exact hsm
  have hfits' : Fits ({ s with buffer := b' } : Writer Blob Phase) := by
    have h0 : un s.buffer.len / psOf s = 0 := Nat.div_eq_of_lt (by omega)
    have h1 : un b'.len / psOf s = 0 := Nat.div_eq_of_lt hsm'
    unfold Fits at hfits ⊢
    show (cpOf s + un b'.len / psOf s + 1) * (psOf s + 12) + dataOffset ≤ fileMax
    rw [h1]
    rw [h0] at hfits
    exact hfits
  have hpost : ∃ (v : U64) (b'' : tip.Buffer),
      (.Ok ({ s with buffer := b' }, s.buffer.offset + s.buffer.len.val) :
        core.result.Result (Writer Blob Phase × U64) commonware_runtime.Error) =
        .Ok ({ s with buffer := b'' }, v) ∧ v.toNat = PagedInv.sizeOf s ∧
      Inv ({ s with buffer := b'' } : Writer Blob Phase) w' g ∧
      tipOf w' ({ s with buffer := b'' } : Writer Blob Phase) = tipOf w s ++ data ∧
      dataOf w' ({ s with buffer := b'' } : Writer Blob Phase) g.f = dataOf w s g.f ++ data ∧
      PagedInv.sizeOf ({ s with buffer := b'' } : Writer Blob Phase) =
        PagedInv.sizeOf s + data.size ∧
      (AllFull s g.f.visible →
        AllFull ({ s with buffer := b'' } : Writer Blob Phase) g.f.visible) ∧
      Buf.Bufs w' (handles ({ s with buffer := b'' } : Writer Blob Phase) ++ hs) ∧
      Buf.Spared hs w w' ∧ Buf.Unmoved hs w w' ∧ PagedTip.Laws.Rest w w' ∧
      Buf.CellsOut (Buf.foot w (handles s)) w w' := by
    refine ⟨_, b', rfl, ?_, hinv', hc, ?_, ?_, fun hfull => hfull, hi.bufs, hk, hu, hrest,
      Buf.CellsOut.of_stays hS⟩
    · rw [PagedTip.size_toNat _ hsz, hlen]
    · show payload (psOf s) g.f.visible (cpOf s) ++ PagedTip.Laws.content w' b' = _
      rw [hc, dataOf, Array.append_assoc]
      rfl
    · show cpOf s * psOf s + un b'.len = _
      rw [hl, PagedInv.sizeOf]
      omega
  have hflush := fun lent => flush_none_small (lent := lent) _ false hinv'.shape hsm' hfits'
  cases flag with
  | false =>
    simp only [Bool.false_eq_true, ite_false, wpv_pure]
    exact ⟨hpost, hv'⟩
  | true =>
    simp only [ite_true, Writer.flush_internal, Future.await, hflush, pure_bind,
      M.onDrops_bind, wpv_onDrops, core.ops.try_trait.Try.branch, wpv_pure]
    exact ⟨hpost, hv'⟩

end append

end Commonware.Proofs.PagedSession
