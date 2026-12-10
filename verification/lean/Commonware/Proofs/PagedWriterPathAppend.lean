import Commonware.Proofs.PagedWriterPathSync

/-!
# Appends that only buffer keep the invariant of the paged writer

`Writer::try_append` and the path of `Writer::append` on which `Buffer::append` reports
that no flush is due (`runtime/src/utils/buffer/paged/writer.rs`). Both run no I/O: the
world, the blob and the ghost stay as they are, and the tip buffer grows by the data.

```text
 before   | full pages on the blob | tip: content            |
 after    | full pages on the blob | tip: content ++ data    |     same file, same ghost
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedTip (un uz)
open Commonware.Proofs.PagedOpen (OpenEnv)

/-! ## `try_append` -/

section tryAppend

variable {Phase : Type}

/--
`Writer::try_append` returns `None` and changes nothing when the data does not fit the flush
threshold of the tip buffer (writer.rs:759-761). It runs no I/O. Hypothesis: `hdata` (a
slice has fewer than `2^64` bytes).
-/
theorem try_append_none_spec (s : Writer Blob Phase) (data : Array U8)
    (hdata : data.size < 2 ^ 64)
    (hbig : un s.buffer.capacity < un s.buffer.len + data.size) :
    Writer.try_append s data = pure (none, s) := by
  simp only [Writer.try_append, PagedTip.try_append_none s.buffer data hdata hbig, pure_bind]

end tryAppend

/-! ## `append` that only buffers -/

section tooBig


/-- `too_big_for_buffer` is false, and does not panic, when the data fits the flush
threshold (writer.rs:98-109). -/
theorem too_big_fits (len cap n ps : Usize) (hps : un ps ≠ 0) (hps62 : un ps < 2 ^ 62)
    (hfit : un len + un n ≤ un cap) (hcap : un cap < 2 ^ 63) :
    too_big_for_buffer len cap n ps = pure false := by
  have hlt := PagedTip.nextMul_lt (un len) (un ps) (Nat.pos_of_ne_zero hps)
  have hle := PagedTip.le_nextMul (un len) (un ps)
  have h1 := OpenEnv.next_multiple_of len ps hps (by omega)
  have hN : un (uz (PagedTip.nextMul (un len) (un ps))) = PagedTip.nextMul (un len) (un ps) :=
    PagedTip.un_uz _ (by omega)
  have h2 : Usize.sub (uz (PagedTip.nextMul (un len) (un ps))) len =
      pure (uz (PagedTip.nextMul (un len) (un ps) - un len)) := by
    rw [PagedTip.usub _ _ (by rw [hN]; exact hle), hN]
  have h3 : Usize.add len n = pure (uz (un len + un n)) := PagedTip.uadd _ _ (by omega)
  have h4 : Usize.gt (uz (un len + un n)) cap = false := by
    rw [PagedTip.ugt, PagedTip.un_uz _ (by omega)]
    exact decide_eq_false (by omega)
  have hF : un (uz (PagedTip.nextMul (un len) (un ps) - un len)) =
      PagedTip.nextMul (un len) (un ps) - un len := PagedTip.un_uz _ (by omega)
  have h5 : Usize.add (uz (PagedTip.nextMul (un len) (un ps) - un len)) ps =
      pure (uz (PagedTip.nextMul (un len) (un ps) - un len + un ps)) := by
    rw [PagedTip.uadd _ _ (by rw [hF]; omega), hF]
  unfold too_big_for_buffer
  simp only [h1, pure_bind, h2, h3, h4, h5, Bool.false_eq_true, ite_false]

end tooBig

section append

variable {Phase : Type} [core.marker.Destruct Blob]

/--
`Writer::append` when the data fits the flush threshold of the tip buffer, so that
`Buffer::append` reports that no flush is due (writer.rs:734-752).

Premises: `Inv`, `hfit` (the data fits the threshold), `h64` (the length fits `u64`),
`hcap` (the threshold is at most `isize::MAX`), `hb` (the writer's handles and the other
handles `hs` of the caller are valid together). Not covered: an append that crosses the
threshold (it flushes full pages) and `append_owned`.

Outcomes. A `wp` fact: the call writes and allocates buffer memory.
- ok: `Ok` with the logical offset of the first appended byte, which is the length before,
  and the writer with a new tip buffer and nothing else changed. The invariant holds in the
  new world with the same ghost: the blob, its file and its crash contents are as before.
  The tip shows the old bytes and then `data`, so the logical bytes and the length grew by
  `data`. The threshold is unchanged and `AllFull` is kept (the file is the same). The
  handles `hs` stay valid with the new tip's, are spared (`Buf.Spared`: their cells but
  shared counts are unchanged) and show the same bytes.
- panic, crash, div: none. The call runs no I/O and no loop.
-/
theorem append_buffered_spec (s : Writer Blob Phase) (w : World) (g : Ghost)
    (hinv : Inv s w g) (data : Array U8)
    (hfit : un s.buffer.len + data.size ≤ un s.buffer.capacity) (h64 : sizeOf s < 2 ^ 64)
    (hcap : un s.buffer.capacity < 2 ^ 63) {hs : List Buf.Handle}
    (hb : Buf.Bufs w (handles s ++ hs)) :
    wp (Writer.append.closure_0 s data)
      { ok := fun r w' => ∃ (v : U64) (b' : tip.Buffer),
          r = .Ok ({ s with buffer := b' }, v) ∧ v.toNat = sizeOf s ∧
          Inv ({ s with buffer := b' } : Writer Blob Phase) w' g ∧
          tipOf w' ({ s with buffer := b' } : Writer Blob Phase) = tipOf w s ++ data ∧
          dataOf w' ({ s with buffer := b' } : Writer Blob Phase) g.f = dataOf w s g.f ++ data ∧
          sizeOf ({ s with buffer := b' } : Writer Blob Phase) = sizeOf s + data.size ∧
          b'.capacity = s.buffer.capacity ∧
          (AllFull s g.f.visible →
            AllFull ({ s with buffer := b' } : Writer Blob Phase) g.f.visible) ∧
          Buf.Bufs w' (handles ({ s with buffer := b' } : Writer Blob Phase) ++ hs) ∧
          Buf.Spared hs w w' ∧ Buf.Unmoved hs w w'
        panic := False
        crash := fun _ => False
        div := False } w := by
  have hs := hinv.shape
  have hdata : data.size < 2 ^ 64 := by omega
  have hend : un s.buffer.len + data.size < 2 ^ 64 := by omega
  have hlen : s.buffer.offset.toNat + un s.buffer.len = sizeOf s := by
    rw [sizeOf, hs.tip_off]
  have hsz : s.buffer.offset.toNat + un s.buffer.len < 2 ^ 64 := by rw [hlen]; exact h64
  have hroom : data.size ≤ PagedTip.Laws.spare s.buffer ∨
      PagedTip.growRequest (un s.buffer.len) (PagedTip.Laws.spare s.buffer) data.size
        (un s.buffer.capacity) (un s.buffer.page_size) < 2 ^ 63 := by
    by_cases hle : data.size ≤ PagedTip.Laws.spare s.buffer
    · exact Or.inl hle
    · have hb := PagedTip.growRequest_le_budget (un s.buffer.len) (PagedTip.Laws.spare s.buffer)
        data.size (un s.buffer.capacity) (un s.buffer.page_size) hs.tip.ps_pos
        hs.tip.filled_mod hs.tip.cap_whole (by omega) hfit
      exact Or.inr (by omega)
  have hflag : decide (un s.buffer.capacity < un s.buffer.len + data.size) = false :=
    decide_eq_false (by omega)
  have hpsU : (⟨(WriterEnv.pageSizeOf s.cache_ref).val.toUInt64⟩ : Usize) = psU s := rfl
  have htb : too_big_for_buffer s.buffer.len s.buffer.capacity (core.slice.raw_len data)
      (psU s) = pure false :=
    too_big_fits _ _ _ _ (by rw [un_psU]; exact Nat.ne_of_gt hs.ps_pos)
      (by rw [un_psU]; have := psOf_lt s; omega)
      (by rw [PagedTip.un_raw_len data hdata]; exact hfit) hcap
  unfold Writer.append.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, WriterEnv.page_size, widen_usize_eq, pure_bind,
    PagedTip.len_eq, hpsU,
    core.slice.Slice.len, htb, Bool.false_eq_true, ite_false, PagedTip.size_eq, hsz, ite_true]
  refine PagedTip.Laws.wp_seq (PagedTip.Laws.append_spec (hs.tip.with hb) data hend) ?_
    (fun hp => by rcases hroom with h | h <;> omega) (fun _ h => h) id
  rintro ⟨flag, b'⟩ w' ⟨hr1, hi, hc, ho, hca, hps, hl, -, hu, hrest, hk, hS, hF⟩
  rw [hflag] at hr1
  subst hr1
  simp only [Bool.false_eq_true, ite_false, wp_pure]
  refine ⟨s.buffer.offset + s.buffer.len.val, b', rfl, ?_,
    hinv.append_tip b' data hi.forget hc ho hps (held_rest hinv.held hrest)
      (syncRel_rest hinv.rel hrest) hS hF, hc, ?_, ?_, hca, fun hfull => hfull, hi.bufs, hk, hu⟩
  · rw [PagedTip.size_toNat _ hsz, hlen]
  · show payload (psOf s) g.f.visible (cpOf s) ++ PagedTip.Laws.content w' b' = _
    rw [hc, dataOf, Array.append_assoc]
    rfl
  · show cpOf s * psOf s + un b'.len = _
    rw [hl, sizeOf]
    omega

end append

end Commonware.Proofs.PagedInv
