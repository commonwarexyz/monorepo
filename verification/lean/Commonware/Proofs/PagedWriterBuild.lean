import Commonware.Std.WrapperLaws
import Commonware.Proofs.PagedWriterTorn

/-!
# The pieces of the page that the extracted writer builds for a partial page

Proofs about `Writer::build_crc_record` and `Writer::partial_page_dirty`
(`runtime/src/utils/buffer/paged/writer.rs`), as extracted, and the checked arithmetic of
`Writer::to_physical_pages`.

```text
 to_physical_pages(full_pages = empty, partial_page, include_partial_page = true,
                   flushed, durable)
   = ( PagedImage.pageImage page_size partial_page durable ,   the bytes submitted
       Some(new checksum in the slot durable does not use) )   the new partial_page_state
```

The page itself is a handle into the memory of the world: `Proofs/PagedWriterBuildLaws.lean`
states it through the buffer laws (`to_physical_pages_partial_wp`).
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedBuild

open Commonware
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs
open Commonware.Proofs.PagedImage Commonware.Proofs.Paged

/-- The page size of a cache: its field `page_size`. -/
def WriterEnv.pageSizeOf (cr : cache.CacheRef) : core.num.nonzero.NonZero U16 := cr.page_size

/-- `CacheRef::page_size` (cache.rs:680) returns the field. It is pure and cannot panic. -/
theorem WriterEnv.page_size (cr : cache.CacheRef) :
    cache.CacheRef.page_size' cr = pure (WriterEnv.pageSizeOf cr) := rfl

/-- Empty namespace anchor kept only until `FixedJournal*` drops `open ... (WriterEnv)`. -/
class WriterEnv : Prop

/-! ## Equations of the operations of `core` the page builder calls -/

/-- `Option::is_none_or` is true for `None` and the predicate for `Some`. -/
theorem WriterEnv.is_none_or {T : Type} (o : Option T) (f : T → M Bool) :
    core.option.Option.is_none_or o f =
      match o with
      | none => pure true
      | some x => f x := by
  cases o <;> rfl

/-- `Widen<usize> for NonZeroU16` is `usize::from(self.get())`, by the model in `Std`. -/
theorem widen_usize_eq (x : core.num.nonzero.NonZero U16) :
    commonware_utils.Widen.widen (Self := core.num.nonzero.NonZero U16) (T := Usize) x =
      pure ⟨x.val.toUInt64⟩ := rfl

/-! ## `build_crc_record` -/

/-- The record `build_crc_record` returns: an old checksum stays in its slot and the new one
takes the other slot. Without an old checksum the new one takes the first slot. -/
def recordOf (len : U16) (crc : U32) : Option ActiveChecksum → Checksum
  | none => ⟨len, crc, 0, 0⟩
  | some o =>
    match o.slot with
    | .First => ⟨o.len, o.crc, len, crc⟩
    | .Second => ⟨len, crc, o.len, o.crc⟩

/-- The active checksum `build_crc_record` returns: the new checksum and its slot. -/
def activeOf (len : U16) (crc : U32) : Option ActiveChecksum → ActiveChecksum
  | none => ⟨.First, len, crc⟩
  | some o => ⟨otherSlot o.slot, len, crc⟩

/-- `build_crc_record` never panics. It keeps an old checksum in its original slot, puts the
new checksum in the other slot and reports the new checksum as active. No hypotheses. -/
theorem build_crc_record_eq {B Phase : Type} (len : U16) (crc : U32)
    (old : Option ActiveChecksum) :
    Writer.build_crc_record (B := B) (Phase := Phase) len crc old =
      pure (recordOf len crc old, activeOf len crc old) := by
  unfold Writer.build_crc_record
  cases old with
  | none => simp [Checksum.new, ActiveChecksum.new, recordOf, activeOf]
  | some o =>
    cases hs : o.slot <;>
      simp [hs, Slot.other_eq, ActiveChecksum.new, recordOf, activeOf, otherSlot]

/-- An optional old checksum in the form `PagedImage.pageImage` takes. -/
def oldP : Option ActiveChecksum → Option (Bool × U16 × U32)
  | none => none
  | some o => oldOf o

/-- The bytes of the record `build_crc_record` returns are `PagedImage.recordImage`. -/
theorem to_bytes_recordOf (len : U16) (crc : U32) (old : Option ActiveChecksum) :
    Checksum.to_bytes (recordOf len crc old) = pure (recordImage (oldP old) len crc) := by
  rw [Checksum.to_bytes_eq]
  cases old with
  | none => rfl
  | some o =>
    cases hs : o.slot <;>
      simp [recordOf, oldP, oldOf, hs, isSecond, recordImage, recordBytes, slotImage_eq]

/-! ## `partial_page_dirty` -/

/-- What `partial_page_dirty` returns: the partial page is not empty, and a full page precedes
it in this flush or its length differs from the flushed one. -/
def dirtyB (fullPages partialLen : Usize) (flushed : Option ActiveChecksum) : Bool :=
  partialLen != 0 &&
    (Usize.gt fullPages 0 ||
      match flushed with
      | none => true
      | some s => U16.toUsize s.len != partialLen)

/-- `partial_page_dirty` computes `dirtyB` and never panics. -/
theorem partial_page_dirty_eq {B Phase : Type} (fullPages partialLen : Usize)
    (flushed : Option ActiveChecksum) :
    Writer.partial_page_dirty (B := B) (Phase := Phase) fullPages partialLen flushed =
      pure (dirtyB fullPages partialLen flushed) := by
  unfold Writer.partial_page_dirty dirtyB
  by_cases h0 : partialLen != 0 <;> by_cases h1 : Usize.gt fullPages 0 <;>
    cases flushed <;>
    simp [h0, h1, WriterEnv.is_none_or, Writer.partial_page_dirty.closure_0]

/-! ## Checked arithmetic with a known result -/

theorem usize_add_eq (a b c : Usize) (h : RInt.toInt c = RInt.toInt a + RInt.toInt b) :
    Usize.add a b = pure c := by
  simp only [Usize.add, RInt.add, RInt.check, ← h, RInt.inRange_toInt, ite_true, RInt.ofInt_toInt]

theorem usize_sub_eq (a b c : Usize) (h : RInt.toInt c = RInt.toInt a - RInt.toInt b) :
    Usize.sub a b = pure c := by
  simp only [Usize.sub, RInt.sub, RInt.check, ← h, RInt.inRange_toInt, ite_true, RInt.ofInt_toInt]

theorem usize_div_eq (a b c : Usize) (hb : RInt.toInt b ≠ 0)
    (h : RInt.toInt c = Int.tdiv (RInt.toInt a) (RInt.toInt b)) : Usize.div a b = pure c := by
  simp only [Usize.div, RInt.div, RInt.check, hb, ite_false, ← h, RInt.inRange_toInt, ite_true,
    RInt.ofInt_toInt]

theorem toInt_usize_ofNat (n : Nat) (h : n < 2 ^ 64) :
    RInt.toInt (⟨n.toUInt64⟩ : Usize) = (n : Int) := by
  show ((n.toUInt64).toNat : Int) = n
  simp
  omega

end Commonware.Proofs.PagedBuild
