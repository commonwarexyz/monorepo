import Commonware.Proofs.PagedTipDrain

/-!
# Paged view: the in-memory tail

A `View` (`runtime/src/utils/buffer/paged/view.rs`) reads a paged blob for a writer or a
sealed blob.

```text
 logical offset   0                      tail_offset                    size
                  | page cache, then blob |  in-memory tail (Tail)      |
                                          | Buffered: the writer's tip buffer (prefix chunks, tail)
                                          | Sealed:   the copied partial last page
```

This file has the facts about views that read no buffer memory: two slice operations of `Std`
and comparisons of `u64` in the form the proofs use, the clones of `Tail` and `View`, and
`Writer::view` exactly. `Proofs/PagedViewLaws.lean` reads the tail through the buffer laws, in a
world: the tail as one byte sequence (`tailBytes`), the invariant that it holds exactly the
logical bytes `[tail_offset, size)` (`ViewInv`), and the copies of `Tail::copy_into`.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedView

open Commonware
open Commonware.Proofs.PagedTip
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-! ## Two slice operations of `Std`, in the form the proofs use -/

namespace ViewEnv

/-- `<[T]>::copy_from_slice` replaces the contents and panics when the lengths differ. -/
theorem copy_from_slice {T : Type} (dst src : Array T) :
    core.slice.Slice.copy_from_slice dst src =
      if dst.size = src.size then pure ((), src) else M.panic := rfl

/-- `<[T]>::is_empty`. -/
theorem is_empty {T : Type} (a : Array T) :
    core.slice.Slice.is_empty a = pure (decide (a.size = 0)) := by
  unfold core.slice.Slice.is_empty
  congr 1

end ViewEnv

theorem u64gt (a b : U64) : U64.gt a b = decide (b.toNat < a.toNat) := by
  have ha : RInt.toInt a = (a.toNat : Int) := rfl
  have hb : RInt.toInt b = (b.toNat : Int) := rfl
  simp [U64.gt, RInt.gt, ha, hb]

theorem u64le (a b : U64) : U64.le a b = decide (a.toNat ≤ b.toNat) := by
  have ha : RInt.toInt a = (a.toNat : Int) := rfl
  have hb : RInt.toInt b = (b.toNat : Int) := rfl
  simp [U64.le, RInt.le, ha, hb]

/-- The shared end of `Tail::copy_into`: `dst.copy_from_slice(&tail[offset..offset + len])`. -/
theorem copy_slice_eq (t dst : Array U8) (off : Usize) (hdst : dst.size < 2 ^ 64)
    (ht : t.size < 2 ^ 64) :
    (do let t41 ← core.slice.Slice.len (T := U8) dst
        let t46 ← Usize.add off t41
        let t35 ← core.ops.index.Index.index (Self := Array U8)
          (Idx := core.ops.range.Range Usize) t (core.ops.range.Range.mk off t46)
        let r ← core.slice.Slice.copy_from_slice (T := U8) dst t35
        pure ((), r.2)) =
      if un off + dst.size ≤ t.size
      then (pure ((), t.extract (un off) (un off + dst.size)) : M (Unit × Array U8))
      else M.panic := by
  simp only [core.slice.Slice.len, pure_bind]
  by_cases hadd : un off + dst.size < 2 ^ 64
  · rw [uadd _ _ (by rw [un_raw_len dst hdst]; exact hadd), pure_bind, un_raw_len dst hdst]
    generalize hE : uz (un off + dst.size) = e
    have he : e.val.toNat = un off + dst.size := by rw [← hE]; exact un_uz _ hadd
    have ho : off.val.toNat = un off := rfl
    simp only [core.ops.index.Index.index, he, ho]
    by_cases hin : un off + dst.size ≤ t.size
    · have hsz : dst.size = (t.extract (un off) (un off + dst.size)).size := by
        rw [Array.size_extract]; omega
      simp only [hin, and_true, Nat.le_add_right, ite_true, pure_bind, ViewEnv.copy_from_slice,
        ← hsz]
    · simp [hin]
  · have hn : ¬un off + dst.size ≤ t.size := by omega
    rw [uadd_panic _ _ (by rw [un_raw_len dst hdst]; omega)]
    simp [hn]

/-- `Clone for Tail` (derived, the type is `Copy`): the same tail. -/
theorem tail_clone_eq (t : view.Tail) : view.Tail.Clone.clone t = pure t := rfl

/-- `Clone for View`: `*self`, the same view. -/
theorem view_clone_eq {B : Type} (v : view.View B) : view.View.Clone.clone v = pure v := rfl

/--
`Writer::view`, exactly: the view of a writer has the size `Buffer::size`, starts its tail at
the buffer offset and borrows the tip buffer. It panics when `offset + len` overflows `u64`,
the panic of `Buffer::size`. No hypotheses.
-/
theorem writer_view_eq {B Phase : Type} (w : writer.Writer B Phase) :
    writer.Writer.view w =
      if w.buffer.offset.toNat + un w.buffer.len < 2 ^ 64 then
        pure ⟨w.blob, w.cache_ref, w.id, w.buffer.offset + w.buffer.len.val, w.buffer.offset,
          .Buffered w.buffer⟩
      else M.panic := by
  unfold writer.Writer.view
  simp only [size_eq]
  split <;> simp

end Commonware.Proofs.PagedView

