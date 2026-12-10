import Commonware.Proofs.Glue.JournalEnv
import Commonware.Extracted.commonware_runtime.Funs

/-!
# Laws of the repair path: `Writer::size`

`Writer::size` (paged writer.rs) returns `buffer.offset + buffer.len` through
`tip::Buffer::size`. The addition is checked and an overflow panics with
"buffer size overflow".

```text
 Writer.size wr = Buffer.size wr.buffer = checked_add offset len, then expect

 offset + len < 2^64     pure (offset + len)     writer_size_pure
 otherwise               panic                   writer_size_panic
```

So "for every writer there is an `n` with `Writer.size wr = pure n`" is false of the
extracted function (`writer_size_total_iff`). The bound is an invariant of the paged writer.
The same facts are in `FixedJournalRecoverSize.lean` in terms of `RInt.toInt`.
-/

namespace Commonware.Proofs.FixedJournal.LawsW

open Commonware
open commonware_runtime.utils.buffer.paged

variable {B Phase : Type}

/-- The end of the tip buffer of the writer fits a `u64`. -/
def SizeFits (wr : writer.Writer B Phase) : Prop :=
  wr.buffer.offset.toNat + (Usize.toU64 wr.buffer.len).toNat < 2 ^ 64

/-- The logical size of the writer: `offset + len` of its tip buffer. -/
def sizeOfW (wr : writer.Writer B Phase) : U64 := wr.buffer.offset + Usize.toU64 wr.buffer.len

/--
`Writer::size` returns `buffer.offset + buffer.len` and has no effect. It assumes that the
sum fits a `u64`. Proved from the extracted `Writer::size` and `tip::Buffer::size`.
-/
theorem writer_size_pure {wr : writer.Writer B Phase} (h : SizeFits wr) :
    writer.Writer.size wr = pure (sizeOfW wr) := by
  have h' : wr.buffer.offset.toNat + (Usize.toU64 wr.buffer.len).toNat < 2 ^ 64 := h
  unfold writer.Writer.size tip.Buffer.size core.num.U64.checked_add
  simp only [pure_bind, h', ↓reduceIte, core.option.Option.expect]
  rfl

/-- `Writer::size` panics when `buffer.offset + buffer.len` does not fit a `u64`. -/
theorem writer_size_panic {wr : writer.Writer B Phase} (h : ¬ SizeFits wr) :
    writer.Writer.size wr = M.panic := by
  have h' : ¬ wr.buffer.offset.toNat + (Usize.toU64 wr.buffer.len).toNat < 2 ^ 64 := h
  unfold writer.Writer.size tip.Buffer.size core.num.U64.checked_add
  simp only [pure_bind, h', ↓reduceIte, core.option.Option.expect]

/--
`Writer::size` returns a value without effect exactly when the end of the tip buffer fits a
`u64`. So the size law cannot be stated for every writer value.
-/
theorem writer_size_total_iff (wr : writer.Writer B Phase) :
    (∃ n, writer.Writer.size wr = pure n) ↔ SizeFits wr := by
  refine ⟨fun ⟨n, hn⟩ => Classical.byContradiction fun h => ?_, fun h => ⟨_, writer_size_pure h⟩⟩
  have hp := writer_size_panic h
  rw [hn] at hp
  have hw := congrArg (fun m => wp m ({ ok := fun _ _ => True } : Post U64) (World.init [])) hp
  simp only [wp_pure, wp_panic] at hw
  exact hw.mp trivial

end Commonware.Proofs.FixedJournal.LawsW
