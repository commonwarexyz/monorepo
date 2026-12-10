import Commonware.Proofs.PagedViewSetLen
import Commonware.Proofs.PagedViewLaws
import Commonware.LawProof.SpareWrite
import Commonware.LawProof.CopyFromSlice

/-!
# Paged view: `read_up_to` over the generated read path

`read_up_to` clears the caller's buffer, lends the first `available` bytes of its spare
capacity to `View::fill` as a write-only region, and makes them readable after `fill`
returns `Ok`:

```text
 read_up_to(offset, len, bufs)   buf = bufs.into()   clear   chunk_mut()[..available]
                                 fill(region, offset).await   advance_mut(available)
```

The region is `&mut chunk_mut()[..available]`, so a buffer with less capacity panics at the
index. No byte becomes readable before `fill` wrote it, so the tail theorem needs no premise
about the bytes of the buffer. The laws of the spare capacity are those of
`LawProof/SpareWrite.lean`.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedView.Laws

open Commonware Commonware.Buf
open Commonware.Proofs.PagedTip (un uz un_lt un_uz ubeq un_zero panic_bind)
open Commonware.Proofs.PagedView (available available_val widen_usize_u64)
open Commonware.Proofs.PagedTip.Laws (wp_seq')
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf

/-- What `read_up_to` does after `clear`: lend the first `n` bytes of the spare capacity of
`b` to `fill`, then on `Ok` make them readable and give the buffer and `n`. On `Err` the
buffer is dropped. A drop of the future inside `fill` drops the buffer. -/
def readUpToFill {B : Type} [commonware_runtime.Blob B] (v : view.View B) (offset : U64)
    (n : Nat) (b : IoBufMut) :
    M (core.result.Result (IoBufMut × Usize) commonware_runtime.Error) := do
  let (r, b) ← bytes.buf.buf_mut.BufMut.chunk_mut b
  let r ← Raw.UninitSlice.index r 0 n
  let fut ← view.View.fill v r offset
  let res ← M.withDrops [core.mem.drop_glue b] (Future.await fut)
  match res with
  | .Ok _ => do
    let (_, b) ← bytes.buf.buf_mut.BufMut.advance_mut b (uz n)
    pure (.Ok (b, uz n))
  | .Err e => do
    core.mem.drop_glue b
    pure (.Err e)

/--
`read_up_to`, exactly. With `len = 0` it returns the buffer truncated to no readable byte.
With nothing available at `offset` it drops the buffer and returns `BlobInsufficientLength`.
Otherwise it is `readUpToFill` on the cleared buffer. A drop of the future before its first
poll drops `bufs`.
Hypothesis: `hinto` (the buffer argument converts to `b` without an effect).
-/
theorem read_up_to_eq {B Impl2 : Type} [core.marker.Destruct Impl2]
    [core.convert.Into Impl2 IoBufMut] [commonware_runtime.Blob B] (v : view.View B)
    (offset : U64) (len : Usize) (bufs : Impl2)
    (b : IoBufMut) (hinto : core.convert.Into.into (T := IoBufMut) bufs = pure b) :
    view.View.read_up_to.closure_0 v offset len bufs = M.onDrops [core.mem.drop_glue bufs]
      (if un len = 0 then pure (.Ok (truncTo b 0, 0))
      else if available v offset len = 0 then do
        core.mem.drop_glue b
        pure (.Err commonware_runtime.Error.BlobInsufficientLength)
      else readUpToFill v offset (available v offset len) (truncTo b 0)) := by
  have hsat : core.num.U64.saturating_sub v.size offset =
      pure (if offset ≤ v.size then v.size - offset else 0) := rfl
  have hw := widen_usize_u64 len
  have hmin : ∀ a b : U64, core.cmp.Ord.min (Self := U64) a b =
      pure (if compare a b == .gt then b else a) := fun _ _ => rfl
  have ha64 : available v offset len < 2 ^ 64 := by
    have := un_lt len; unfold available; omega
  unfold view.View.read_up_to.closure_0
  simp only [M.onDrops_pure_bind, hinto, pure_bind, ubeq, un_zero, decide_eq_true_eq]
  congr 1
  by_cases h0 : un len = 0
  · simp [h0, Buf.truncate_eq, core.mem.drop_glue_if]
  · simp only [h0, ite_false]
    simp only [hsat, hw, hmin, pure_bind, available_val, un_uz _ ha64]
    by_cases hz : available v offset len = 0
    · simp [hz, core.mem.drop_glue_if]
    · simp only [hz, ite_false, readUpToFill, Buf.clear_eq, pure_bind, bind_assoc,
        core.ops.try_trait.Try.branch]
      congr 1; funext x; congr 1; funext y; congr 1; funext f; congr 1; funext res
      cases res <;>
        simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
          core.mem.drop_glue_if]

/-- `read_up_to` with `len = 0` returns the buffer truncated to no readable byte and reads
nothing. -/
theorem read_up_to_zero {B Impl2 : Type} [core.marker.Destruct Impl2]
    [core.convert.Into Impl2 IoBufMut] [commonware_runtime.Blob B] (v : view.View B)
    (offset : U64) (len : Usize) (bufs : Impl2)
    (b : IoBufMut) (hinto : core.convert.Into.into (T := IoBufMut) bufs = pure b)
    (h0 : un len = 0) :
    view.View.read_up_to.closure_0 v offset len bufs =
      M.onDrops [core.mem.drop_glue bufs] (pure (.Ok (truncTo b 0, 0))) := by
  rw [read_up_to_eq v offset len bufs b hinto]
  simp only [h0, ite_true]

/-- `read_up_to` at or after the end of the view drops the buffer and returns
`BlobInsufficientLength`. -/
theorem read_up_to_eof {B Impl2 : Type} [core.marker.Destruct Impl2]
    [core.convert.Into Impl2 IoBufMut] [commonware_runtime.Blob B] (v : view.View B)
    (offset : U64) (len : Usize) (bufs : Impl2)
    (b : IoBufMut) (hinto : core.convert.Into.into (T := IoBufMut) bufs = pure b)
    (hlen : 0 < un len) (heof : v.size.toNat ≤ offset.toNat) :
    view.View.read_up_to.closure_0 v offset len bufs = M.onDrops [core.mem.drop_glue bufs]
      (do core.mem.drop_glue b; pure (.Err commonware_runtime.Error.BlobInsufficientLength)) := by
  have h0 : ¬un len = 0 := by omega
  have hz : available v offset len = 0 := by unfold available; omega
  rw [read_up_to_eq v offset len bufs b hinto]
  simp only [h0, hz, ite_true, ite_false]

/--
`read_up_to` panics when the caller's buffer has less capacity than the bytes available: the
index `chunk_mut()[..available]` of the spare capacity fails.
Premises: `hinto`, the buffer is valid with `hs` (`chunk_mut` of an invalid buffer is
undefined behaviour), `hsmall`.
Outcomes: panic, nothing else. No UB, crash or divergence.
-/
theorem read_up_to_small_buffer_panics {B Impl2 : Type} [core.marker.Destruct Impl2]
    [core.convert.Into Impl2 IoBufMut] [commonware_runtime.Blob B] {w : World}
    (v : view.View B) (offset : U64) (len : Usize) (bufs : Impl2)
    (b : IoBufMut) (hinto : core.convert.Into.into (T := IoBufMut) bufs = pure b)
    {hs : List Handle} (hb : Bufs w (.mut b :: hs))
    (hsmall : cap b < available v offset len) :
    wp (view.View.read_up_to.closure_0 v offset len bufs) { ok := fun _ _ => False, panic := True }
      w := by
  have h0 : ¬un len = 0 := by unfold available at hsmall; omega
  have hz : ¬available v offset len = 0 := by omega
  rw [read_up_to_eq v offset len bufs b hinto, wp_onDrops]
  simp only [h0, hz, ite_false]
  obtain ⟨hb0, -, -⟩ := truncTo_ok 0 hb
  have hl0 : LawProof.len (truncTo b 0) = 0 := by rw [LawProof.len_truncTo]; simp
  have hc0 : cap (truncTo b 0) = cap b := rfl
  unfold readUpToFill
  by_cases hc : cap b = 0
  · -- No capacity: the region is empty, and the index panics.
    rw [wp_bind, LawProof.chunk_mut_empty hb0 (by rw [hc0]; exact hc)]
    simp [Raw.UninitSlice.index, massert, hz, wp_bind]
  · obtain ⟨a, base, s, o, x, bl, slot, hp, hslot, hx, hl, hw, hcx, hbl, hos, hsz, hch⟩ :=
      LawProof.chunk_mut_spare hb0 (by rw [hl0, hc0]; omega)
    rw [wp_bind, hch]
    simp only [Post.bind_ok, hl0, Nat.add_zero, Nat.sub_zero, hc0]
    have hn : ¬available v offset len ≤ cap b := by omega
    simp [Raw.UninitSlice.index, massert, hn, wp_bind]

/--
`read_up_to` for a range in the in-memory tail, when the caller's buffer has room: `Ok` with
`available` and a valid buffer whose readable bytes are exactly the tail bytes of the range,
the same capacity, the other handles keep their cells and bytes.
Premises: the view invariant in `w` (with the view's handles `vs`), `hinto`, `hlen`,
`hcap`, the range starts in `[tail_offset, size)` and in the last chunk of the tail, the
buffer is valid with `hs`.
Outcomes: ok as above. Panic, UB, crash, divergence: none.
-/
theorem read_up_to_tail {B Impl2 : Type} [core.marker.Destruct Impl2]
    [core.convert.Into Impl2 IoBufMut] [commonware_runtime.Blob B] {w : World} {vs : List Handle}
    (v : view.View B)
    (hv : ViewInv w vs v)
    (offset : U64) (len : Usize) (bufs : Impl2) (b : IoBufMut)
    (hinto : core.convert.Into.into (T := IoBufMut) bufs = pure b) (hlen : 0 < un len)
    (hcap : available v offset len ≤ cap b)
    (hlo : v.tail_offset.toNat ≤ offset.toNat) (hin : offset.toNat < v.size.toNat)
    (hchunk : lastChunkStart w v.tail ≤ offset.toNat - v.tail_offset.toNat)
    {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (view.View.read_up_to.closure_0 v offset len bufs)
      { ok := fun r w' => ∃ b', r = .Ok (b', uz (available v offset len))
          ∧ Bufs w' (.mut b' :: hs)
          ∧ view w' (.mut b') = some (tailRange w v offset (available v offset len))
          ∧ Buf.len b' = available v offset len ∧ cap b' = cap b
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  have h0 : ¬un len = 0 := by omega
  have hz : ¬available v offset len = 0 := by unfold available; omega
  have ha64 : available v offset len < 2 ^ 64 := by
    have := un_lt len; unfold available; omega
  have hend : offset.toNat + available v offset len ≤ v.size.toNat := by
    unfold available; omega
  have hts := tailRange_size v hv offset (available v offset len) hlo hend
  rw [read_up_to_eq v offset len bufs b hinto, wp_onDrops]
  simp only [h0, hz, ite_false]
  generalize available v offset len = n at *
  obtain ⟨hb0, -, -⟩ := truncTo_ok 0 hb
  have hl0 : LawProof.len (truncTo b 0) = 0 := by rw [LawProof.len_truncTo]; simp
  have hc0 : cap (truncTo b 0) = cap b := rfl
  obtain ⟨a, base, s, o, x, bl, slot, hp, hslot, hx, hl, hw, hcx, hbl, hos, hsz, hch⟩ :=
    LawProof.chunk_mut_spare hb0 (by rw [hl0, hc0]; omega)
  unfold readUpToFill
  rw [wp_bind, hch]
  simp only [Post.bind_ok, hl0, Nat.add_zero, Nat.sub_zero, hc0]
  have hidx : Raw.UninitSlice.index ⟨.into a base s o, cap b⟩ 0 n =
      pure ⟨.into a base s o, n⟩ := by
    have hn : n ≤ cap b := hcap
    simp [Raw.UninitSlice.index, massert, Raw.add, hn]
  rw [wp_bind, hidx]
  simp only [Post.bind_ok, wp_pure, view.View.fill, wp_bind, wp_withDrops, wp_await]
  refine fill_tail v hv ⟨.into a base s o, n⟩ offset (by simp; omega) (by simp; omega) hlo
    (by simpa using hend) hchunk ?_
  simp only []
  -- The copy of the tail bytes into the block, right after no readable byte.
  have hn0 : (tailRange w v offset n).size ≠ 0 := by rw [hts]; omega
  have hfit : o + (tailRange w v offset n).size ≤ bl.length := by
    rw [hts, hbl, ← hos, hc0]; omega
  have hcp := LawProof.wp_copyFromSlice_block (base := base) (s := s) hx hslot hl hw hcx
    (tailRange w v offset n) hn0 hfit
  rw [hts] at hcp
  rw [wp_bind, hcp]
  -- advance_mut(n): the handle of put_slice.
  have hcb : n < 2 ^ 63 := by unfold Raw.isizeMax at hsz; rw [hc0] at hos; omega
  have hun : (uz n).val.toNat = n := un_uz n (by omega)
  have hadv := LawProof.advance_mut_eq (truncTo b 0) (uz n) (by rw [hl0]; omega)
    (by rw [hun, hl0, hc0]; omega)
  have hsp := LawProof.spare_put (tailRange w v offset n) hb0 hp hslot hx hcx
    (by rw [hts]; omega) hn0 (by rw [hl0, hts, hc0]; omega)
  rw [hl0, hts, LawProof.view_mut_empty hl0, Nat.add_zero, Nat.zero_add] at hsp
  obtain ⟨hb', hview, hk, hu⟩ := hsp
  simp only [Post.bind_ok, wp_pure, hadv, hl0, Nat.zero_add, hun,
    Functor.map, bind_pure_comp, pure_bind, Option.map_some, Array.empty_append] at hview ⊢
  show wp (pure (core.result.Result.Ok (setLen (truncTo b 0) n, uz n))) _ _
  rw [wp_pure]
  exact ⟨_, rfl, hb', hview, LawProof.setLen_len _ (by omega), rfl, hk, hu⟩

end Commonware.Proofs.PagedView.Laws
