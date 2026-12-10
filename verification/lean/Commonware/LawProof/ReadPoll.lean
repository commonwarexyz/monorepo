import Commonware.LawProof.LiftCalc
import Commonware.LawProof.IO

/-!
# A poll of the buffer of a read

`readOut_poll_bind` of `Std/BufferLawsIO.lean`: a poll of `readOut bytes c >>= g` makes the
buffer of the read as an await does, then polls `g`. Over the runtime model of
`Std/BufferIO.lean` the buffer is made by the generated `with_capacity`, the fill, `set_len` and
`From<IoBufMut>`: no loop, no mark and no effect that stops a poll, so `readOut` is one program at
every fuel (`readOut_lifted`), and the rule of `Core/Footprint.lean` for such a first part gives
the law.
-/

namespace Commonware.LawProof

open Commonware commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner
open commonware_runtime.iobuf.bufs

lift_lemma commonware_runtime.iobuf.owner.OwnerCell.new
lift_lemma commonware_runtime.iobuf.owner.OwnerCell.empty
lift_lemma commonware_runtime.iobuf.owner.Owner.empty
lift_lemma Owner.From_commonware_runtime_iobuf_owner_Descriptor.«from»
lift_lemma commonware_runtime.iobuf.panic_advance
lift_lemma commonware_runtime.iobuf.owner.FORMAT_64
lift_lemma commonware_runtime.iobuf.owner.FORMAT
lift_lemma commonware_runtime.iobuf.owner.Format.tail_shift
lift_lemma commonware_runtime.iobuf.owner.Format.size_shift
lift_lemma commonware_runtime.iobuf.owner.Format.tail_mask
lift_lemma commonware_runtime.iobuf.owner.Owner.allocate.closure_0
lift_lemma commonware_runtime.iobuf.owner.Format.tail_field
lift_lemma commonware_runtime.iobuf.owner.Format.pack
lift_lemma commonware_runtime.iobuf.owner.Descriptor.new
lift_lemma commonware_runtime.iobuf.owner.Owner.with_refs
lift_lemma commonware_runtime.iobuf.owner.Owner.new
lift_lemma commonware_runtime.iobuf.owner.native_record
lift_lemma commonware_runtime.iobuf.owner.Owner.native.closure_0
lift_lemma commonware_runtime.iobuf.owner.Owner.native
lift_lemma commonware_runtime.iobuf.owner.Owner.allocate
lift_lemma commonware_runtime.iobuf.buf.IoBufMut.try_with_alignment
lift_lemma commonware_runtime.iobuf.buf.IoBufMut.with_alignment
lift_lemma commonware_runtime.iobuf.buf.IoBufMut.with_capacity
lift_lemma commonware_runtime.iobuf.buf.IoBufMut.set_len

/-- The buffer of a read is one program at every fuel, without marks, whose effects never stop
a poll. -/
theorem readOut_lifted (bytes : Array U8) (capacity : Nat) :
    Lifted NoStop (readOut bytes capacity) := by
  show Lifted NoStop (Buf.readOut bytes capacity)
  unfold Buf.readOut
  lift_walk

/-- `readOut_poll_bind` of `Std/BufferLawsIO.lean` over the runtime model: a poll makes the buffer
of a read to its end, as an await does, then goes on in `g`. Premise: the run of `readOut` meets,
at each outcome, what the poll of `g` needs. Outcomes: those of `readOut` (ok, or a panic for a
read of `2 ^ 63` bytes or more), then those of the poll of `g`. -/
theorem readOut_poll_bind {β : Type} {bytes : Array U8} {capacity : Nat}
    {g : IoBufsMut → Future β} {Q : Post (Option β × Future β)} {w : World}
    (h : wp (readOut bytes capacity)
      { ok := fun y w' => wp (Future.poll (g y)) Q w', panic := Q.panic, crash := Q.crash,
        div := Q.div } w) :
    wp (Future.poll (readOut bytes capacity >>= g)) Q w := by
  obtain ⟨p, hp, hn, hw⟩ := readOut_lifted bytes capacity
  rw [hp] at h ⊢
  exact M.wp_poll_lift_bind_of_within hn hw h

end Commonware.LawProof
