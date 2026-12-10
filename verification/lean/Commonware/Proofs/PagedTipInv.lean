import Commonware.Proofs.PagedTipEnv

/-!
# Paged tip buffer: the invariant and the simple methods

`tip::Buffer` (`runtime/src/utils/buffer/paged/tip.rs`) holds the bytes a paged writer has
accepted and not yet written to the blob.

```text
 blob offset   offset                                   offset + len
               |  prefix: frozen chunks, whole pages  |  tail: one allocation, whole pages  |
               |<------------- content: len readable bytes ------------->|<---- spare ---->|
```

`Inv` is the invariant the module docs state: the prefix is a whole number of pages, every tail
allocation is a whole number of pages, and `len` counts the readable bytes of both. The model
of `IoBufs` is a byte sequence without chunk layout, so "each chunk is a whole number of
pages" appears as "the prefix is a whole number of pages".
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedTip

open Commonware
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-! ## Methods without a precondition -/

/-- `Buffer::len` returns the field. -/
theorem len_eq (b : tip.Buffer) : tip.Buffer.len' b = pure b.len := rfl

/-- `Buffer::is_empty` is true exactly when no byte is buffered. -/
theorem is_empty_eq (b : tip.Buffer) : tip.Buffer.is_empty b = pure (decide (un b.len = 0)) := by
  simp only [tip.Buffer.is_empty, ubeq, un_zero]

/-- `Buffer::size`: the logical end of the buffered bytes, `offset + len`. It panics exactly
when that sum does not fit a `u64`. -/
theorem size_eq (b : tip.Buffer) :
    tip.Buffer.size b =
      if b.offset.toNat + un b.len < 2 ^ 64 then pure (b.offset + b.len.val) else M.panic := by
  by_cases h : b.offset.toNat + un b.len < 2 ^ 64 <;>
    simp [tip.Buffer.size, core.num.U64.checked_add, toU64_eq, core.option.Option.expect, h]

/-- The value `Buffer::size` returns, as a natural number. -/
theorem size_toNat (b : tip.Buffer) (h : b.offset.toNat + un b.len < 2 ^ 64) :
    (b.offset + b.len.val).toNat = b.offset.toNat + un b.len := by
  rw [UInt64.toNat_add]; exact Nat.mod_eq_of_lt h

/-! ## Tail allocations -/

/-! ## `Buffer::from` and `Buffer::replace` -/

/-- When `from` and `replace` accept their arguments: the data is less than one page, and a
page of backing can be allocated when there is data. -/
def SeedOk (data : Array U8) (ps : Usize) : Prop :=
  data.size < un ps ∧ (data.size = 0 ∨ un ps < 2 ^ 63)

instance (data : Array U8) (ps : Usize) : Decidable (SeedOk data ps) :=
  inferInstanceAs (Decidable (_ ∧ _))

end Commonware.Proofs.PagedTip
