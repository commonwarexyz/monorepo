import Commonware.Proofs.FixedRecoveryBounds

/-!
# The size of a recovered writer

`Writer::size` (paged writer.rs) is extracted. It returns `buffer.offset + buffer.len` through
`tip::Buffer::size`, which checks the addition and panics with "buffer size overflow".

```text
 Writer.size wr = Buffer.size wr.buffer = checked_add offset len, then expect
```

So the size law of `FixedRecoveryFill.lean` for every writer value (`WriterSize`) is false of
the extracted function. This file proves the law for a writer whose buffer end fits a `u64`
(`SizeOk`), and from it the law for the writers stored in a map (`SizedIn`).

`SizeOk` is an invariant of the paged writer: every method that returns a writer must
establish it. `Recovery::open` gets its writers from `Writer::open` and `Writer::truncate`.
-/

namespace Commonware.Proofs.FixedJournal

open Commonware Commonware.Proofs.FixedRecovery
open commonware_runtime.utils.buffer.paged

variable {B Phase : Type}

/-- The buffer end of the writer fits a `u64`: `offset + len <= u64::MAX`. -/
def SizeOk (wr : writer.Writer B Phase) : Prop :=
  RInt.toInt wr.buffer.offset + RInt.toInt (Usize.toU64 wr.buffer.len) ≤ U64MAX

/-- The logical size of the writer: `offset + len` of its buffer. -/
def szOf (wr : writer.Writer B Phase) : U64 :=
  RInt.ofInt (RInt.toInt wr.buffer.offset + RInt.toInt (Usize.toU64 wr.buffer.len))

/-- `Writer::size` returns the logical size and has no effect, for a writer whose buffer end
fits a `u64`. Proved from the extracted `Writer::size` and `tip::Buffer::size`. -/
theorem writer_size_eq {wr : writer.Writer B Phase} (h : SizeOk wr) :
    writer.Writer.size wr = pure (szOf wr) := by
  have h' : RInt.toInt wr.buffer.offset + RInt.toInt (Usize.toU64 wr.buffer.len) ≤ U64MAX := h
  unfold writer.Writer.size tip.Buffer.size
  simp only [checked_add_eq, pure_bind, h', ↓reduceIte]
  rfl

/-- `Writer::size` panics for a writer whose buffer end does not fit a `u64`. This is why the
size law cannot be stated for every writer value. -/
theorem writer_size_panics {wr : writer.Writer B Phase} (h : ¬ SizeOk wr) (Q : Post U64)
    (w : World) : wp (writer.Writer.size wr) Q w = Q.panic := by
  have h' : ¬ RInt.toInt wr.buffer.offset + RInt.toInt (Usize.toU64 wr.buffer.len) ≤ U64MAX := h
  unfold writer.Writer.size tip.Buffer.size
  simp only [checked_add_eq, pure_bind, h', ↓reduceIte, core.option.Option.expect, wp_panic]

/-- The size of a sized writer as an integer. -/
theorem toInt_szOf {wr : writer.Writer B Phase} (h : SizeOk wr) :
    RInt.toInt (szOf wr) =
      RInt.toInt wr.buffer.offset + RInt.toInt (Usize.toU64 wr.buffer.len) :=
  toInt_ofInt_u64 (Int.add_nonneg (toInt_nonneg _) (toInt_nonneg _)) h

section map

variable {E : Type} [commonware_runtime.Storage E]

/-- A map whose stored writers are all sized meets the size law `SizedIn` with `szOf`. -/
theorem sizedIn_of_ok {pending : FixedRecovery.Pending E}
    (h : ∀ b wr, Commonware.Std.BTreeMapModel.lookup pending b = some wr → SizeOk wr) :
    SizedIn pending szOf :=
  fun b wr hl => writer_size_eq (h b wr hl)

end map

end Commonware.Proofs.FixedJournal
