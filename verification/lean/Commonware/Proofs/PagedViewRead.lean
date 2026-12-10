import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.PagedViewTail
import Commonware.Proofs.PagedReadArith

/-!
# Paged view: `read_into` and `try_read_sync_into`

```text
 read_into(buf, offset)            end = offset + buf.len (View::checked_end)
   end overflows u64               Err(OffsetOverflow)            buf untouched, no effect
   buf not empty and end > size    Err(BlobInsufficientLength)    buf untouched, no effect
   buf empty                       Ok, at any offset              no cache access, no I/O
   tail_offset <= offset           Ok, buf = tail bytes           no cache access, no I/O
   otherwise                       tail part from memory, the rest from the page cache or blob
```

The last row is not covered here: the generated `CacheRef::read_cached` looks pages up in the
hashbrown table of the page cache, whose functions are uninterpreted declarations, and
`CacheRef::read_after_miss` reaches `CacheRef::read_after_page_fault`, which is not generated.
The third row goes through the generated `View::copy_tail_overlap`.

The facts here read no buffer memory: the arithmetic of the end of a range and the two cases
of `try_read_sync_into` that return before any copy. `Proofs/PagedViewLaws.lean` proves the
reads that copy bytes, through the buffer laws, in a world.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedView

open Commonware
open Commonware.Proofs.PagedTip
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- The end of a range that does not overflow `u64`. -/
theorem end_toNat (offset : U64) (buf : Array U8) (hbuf : buf.size < 2 ^ 64)
    (hend : offset.toNat + buf.size < 2 ^ 64) :
    (offset + Usize.toU64 (core.slice.raw_len buf)).toNat = offset.toNat + buf.size := by
  rw [UInt64.toNat_add, toU64_toNat, un_raw_len buf hbuf]
  exact Nat.mod_eq_of_lt hend

/-- The end of a range that does not overflow `u64`, as `View::checked_end` returns it. -/
theorem end_val_toNat (offset : U64) (buf : Array U8) (hbuf : buf.size < 2 ^ 64)
    (hend : offset.toNat + buf.size < 2 ^ 64) :
    (offset + (core.slice.raw_len buf).val).toNat = offset.toNat + buf.size := by
  have hl : (core.slice.raw_len buf).val.toNat = buf.size := un_raw_len buf hbuf
  rw [UInt64.toNat_add, hl]
  exact Nat.mod_eq_of_lt hend

/-- `Ord::max` on `u64` returns the second argument when the first is at most it. -/
theorem u64_max_right {a b : U64} (h : a.toNat ≤ b.toNat) :
    core.cmp.Ord.max (Self := U64) a b = pure b := by
  have hcmp := compare_gt ⟨a⟩ ⟨b⟩
  have ha : un (⟨a⟩ : Usize) = a.toNat := rfl
  have hb : un (⟨b⟩ : Usize) = b.toNat := rfl
  rw [ha, hb] at hcmp
  show pure (if compare a b == .gt then a else b) = pure b
  rw [hcmp]
  have hn : ¬b.toNat < a.toNat := by omega
  simp [hn]

/-- Checked `U64.sub` when the minuend is at least the subtrahend. -/
theorem u64_sub_eq {a b : U64} (h : b.toNat ≤ a.toNat) :
    U64.sub a b = pure (a - b) := by
  have ha : RInt.toInt a = (a.toNat : Int) := rfl
  have hb : RInt.toInt b = (b.toNat : Int) := rfl
  have hin : RInt.InRange U64 ((a.toNat : Int) - (b.toNat : Int)) := by
    have := a.toNat_lt
    simp [RInt.InRange, RInt.lo, RInt.hi, RInt.minVal, RInt.maxVal, RInt.signed, RInt.bits]
    omega
  have hof : (RInt.ofInt ((a.toNat : Int) - (b.toNat : Int)) : U64) = a - b := by
    have h2 : (a - b).toNat = a.toNat - b.toNat :=
      UInt64.toNat_sub_of_le a b (UInt64.le_iff_toNat_le.mpr h)
    have hsub : ((a.toNat : Int) - (b.toNat : Int)) = RInt.toInt (a - b) := by
      show (a.toNat : Int) - (b.toNat : Int) = ((a - b).toNat : Int)
      rw [h2]; omega
    rw [hsub, RInt.ofInt_toInt]
  simp only [U64.sub, RInt.sub, RInt.check, ha, hb, hin, ite_true, hof]

/-- `Widen<u64> for usize` keeps the value. -/
theorem widen_usize_val (x : Usize) :
    commonware_utils.Widen.widen (Self := Usize) (T := U64) x = pure x.val := by
  first
    | rfl
    | exact (congrArg pure (Commonware.Proofs.PagedRead.usize_toU64 x) :
        (pure (Usize.toU64 x) : M U64) = pure x.val)

/-- `View::checked_end`: the end `offset + len` when it fits in `u64` and the range is empty or
ends within the size of the view, `BlobInsufficientLength` for a range that is not empty and
ends past it, `OffsetOverflow` when the end overflows `u64`. No premise. No panic, no effect,
no crash or divergence. -/
theorem checked_end_eq {B : Type} (v : view.View B) (offset : U64) (len : Usize) :
    view.View.checked_end v offset len =
      pure (if offset.toNat + un len < 2 ^ 64 then
          (if un len ≠ 0 ∧ v.size.toNat < offset.toNat + un len then
            core.result.Result.Err commonware_runtime.Error.BlobInsufficientLength
          else core.result.Result.Ok (offset + len.val))
        else core.result.Result.Err commonware_runtime.Error.OffsetOverflow) := by
  unfold view.View.checked_end
  have hdrop : core.mem.drop_glue commonware_runtime.Error.OffsetOverflow = (pure () : M Unit) :=
    rfl
  have hne : (len != 0) = decide (un len ≠ 0) := by
    rw [bne, Commonware.Proofs.PagedRead.usize_beq_eq]
    simp [un]
  by_cases hend : offset.toNat + un len < 2 ^ 64
  · have hadd : (offset + len.val).toNat = offset.toNat + un len := by
      rw [UInt64.toNat_add]; exact Nat.mod_eq_of_lt hend
    simp only [widen_usize_val, core.num.U64.checked_add, pure_bind, hend, ite_true,
      core.option.Option.ok_or, core.ops.try_trait.Try.branch, bind_assoc, hdrop, hne, u64gt,
      hadd]
    by_cases h0 : un len = 0
    · simp [h0]
    · by_cases hp : v.size.toNat < offset.toNat + un len
      · simp [h0, hp]
      · simp [h0, hp]
  · simp only [widen_usize_val, core.num.U64.checked_add, pure_bind, hend, ite_false,
      core.option.Option.ok_or, core.ops.try_trait.Try.branch, bind_assoc]
    first
      | rfl
      | simp [core.ops.try_trait.FromResidual.from_residual]

/-- `U64.toUsize` preserves the numeric value. -/
theorem un_u64_toUsize (x : U64) : un (U64.toUsize x) = x.toNat := by
  show (RInt.ofInt (RInt.toInt x) : U64).toNat = x.toNat
  rw [RInt.ofInt_toInt]

/-! ## `try_read_sync_into` -/

/-- `try_read_sync_into` returns false, with the buffer as it was, when the buffer is not empty
and the end of the range overflows `u64` or lies after the size of the view. Premises: `hbuf`,
`h0`, `hout`. No panic, no effect. -/
theorem try_read_sync_out_of_range {B : Type} [commonware_runtime.Blob B] (v : view.View B)
    (buf : Array U8) (offset : U64) (hbuf : buf.size < 2 ^ 64) (h0 : buf.size ≠ 0)
    (hout : v.size.toNat < offset.toNat + buf.size) :
    view.View.try_read_sync_into v buf offset = pure (false, buf) := by
  unfold view.View.try_read_sync_into
  simp only [core.slice.Slice.len, pure_bind, checked_end_eq, un_raw_len buf hbuf]
  by_cases hend : offset.toNat + buf.size < 2 ^ 64
  · simp only [hend, ite_true, h0, hout, ne_eq, not_false_eq_true, and_self]
  · simp only [hend, ite_false]

/-- `try_read_sync_into` with an empty buffer returns true at any offset, without touching the
cache. Premise: `h0`. No panic, no effect. -/
theorem try_read_sync_empty {B : Type} [commonware_runtime.Blob B] (v : view.View B)
    (buf : Array U8) (offset : U64) (h0 : buf.size = 0) :
    view.View.try_read_sync_into v buf offset = pure (true, buf) := by
  have hbuf : buf.size < 2 ^ 64 := by omega
  have hemp : decide (buf.size = 0) = true := by simp [h0]
  have hlt : offset.toNat < 2 ^ 64 := offset.toNat_lt
  unfold view.View.try_read_sync_into
  simp only [core.slice.Slice.len, pure_bind, checked_end_eq, un_raw_len buf hbuf, h0,
    Nat.add_zero, hlt, ite_true, ne_eq, not_true_eq_false, false_and, ite_false,
    ViewEnv.is_empty, hemp, decide_true]

end Commonware.Proofs.PagedView
