import Commonware.Std.Prelude
import Commonware.Std.Bytes
import Commonware.Std.RuntimeItems

/-!
# The physical page of a partial-page rewrite, as plain bytes

`Writer::to_physical_pages` and `Writer::build_crc_record` in
`runtime/src/utils/buffer/paged/writer.rs` assemble the page that a flush submits for a
partial last page. This file defines that page with no reference to extracted code.

```text
 pageImage pageSize payload old
 | payload | zeros up to pageSize | first slot (6 bytes) | second slot (6 bytes) |

 old = none                 first slot = new checksum, second slot = zero
 old = some (false, l, c)   first slot = (l, c) kept, second slot = new checksum
 old = some (true, l, c)    first slot = new checksum, second slot = (l, c) kept
 new checksum               (payload length as u16, crc32 payload)
```

The Boolean names the slot of the old checksum: `false` is `Slot::First`, `true` is
`Slot::Second`.

This module imports neither extracted tree. The two trees define the same Lean names, so no
module can import both. The proofs about the extracted writer (preview tree) and the proofs
about validation and the storage model (main tree) both state their results in the terms of
this file. That shared term is the only link between them: see `PagedWriterBuild.lean` and
`PagedWriterTorn.lean`.
-/

namespace Commonware.Proofs.PagedImage

open Commonware.Std (beBytes)

/-- The storage form of one slot: `[len: u16][crc: u32]`, big-endian. -/
def slotImage (len : U16) (crc : U32) : Array U8 := beBytes 2 len.toNat ++ beBytes 4 crc.toNat

/-- The 12 byte record of a rewrite. The old checksum stays in its slot and the new one takes
the other slot. Without an old checksum the new one takes the first slot. -/
def recordImage (old : Option (Bool × U16 × U32)) (len : U16) (crc : U32) : Array U8 :=
  match old with
  | none => slotImage len crc ++ slotImage 0 0
  | some (false, ol, oc) => slotImage ol oc ++ slotImage len crc
  | some (true, ol, oc) => slotImage len crc ++ slotImage ol oc

/-- Whether the new checksum of a rewrite sits in the second slot. -/
def newInSecond (old : Option (Bool × U16 × U32)) : Bool :=
  match old with
  | none => false
  | some (second, _, _) => !second

/-- The length field of the new checksum: `partial_len as u16`. -/
def newLen (payload : Array U8) : U16 := UInt16.ofNat payload.size

/-- The physical page a flush submits for a partial page: the payload, zero padding up to the
logical page size, and the record. -/
def pageImage (pageSize : Nat) (payload : Array U8) (old : Option (Bool × U16 × U32)) :
    Array U8 :=
  payload ++ Array.replicate (pageSize - payload.size) 0 ++
    recordImage old (newLen payload) (Commonware.Std.crc32 payload)

@[simp] theorem slotImage_size (len : U16) (crc : U32) : (slotImage len crc).size = 6 := by
  simp [slotImage, beBytes]

@[simp] theorem recordImage_size (old : Option (Bool × U16 × U32)) (len : U16) (crc : U32) :
    (recordImage old len crc).size = 12 := by
  unfold recordImage
  split <;> simp

/-- A page image has the physical page size. -/
theorem pageImage_size (pageSize : Nat) (payload : Array U8) (old : Option (Bool × U16 × U32))
    (h : payload.size ≤ pageSize) : (pageImage pageSize payload old).size = pageSize + 12 := by
  simp [pageImage]
  omega

/-- The payload sits at the start of the page image. -/
theorem pageImage_payload (pageSize : Nat) (payload : Array U8)
    (old : Option (Bool × U16 × U32)) (i : Nat) (hi : i < payload.size) :
    (pageImage pageSize payload old)[i]? = payload[i]? := by
  unfold pageImage
  rw [Array.append_assoc, Array.getElem?_append_left hi]

/-- The record is the last 12 bytes of the page image. -/
theorem pageImage_footer (pageSize : Nat) (payload : Array U8)
    (old : Option (Bool × U16 × U32)) (h : payload.size ≤ pageSize) :
    (pageImage pageSize payload old).extract pageSize (pageSize + 12) =
      recordImage old (newLen payload) (Commonware.Std.crc32 payload) := by
  unfold pageImage
  have hs : (payload ++ Array.replicate (pageSize - payload.size) (0 : U8)).size = pageSize := by
    simp; omega
  rw [Array.extract_append]
  simp only [hs, Nat.sub_self, Nat.add_sub_cancel_left]
  rw [Array.extract_eq_empty_of_le (by omega), Array.empty_append]
  exact Array.extract_eq_self_of_le (by simp)

/-- The padding between the payload and the record is zero. -/
theorem pageImage_padding (pageSize : Nat) (payload : Array U8)
    (old : Option (Bool × U16 × U32)) (i : Nat) (h1 : payload.size ≤ i) (h2 : i < pageSize) :
    (pageImage pageSize payload old)[i]? = some 0 := by
  unfold pageImage
  rw [Array.append_assoc, Array.getElem?_append_right h1,
    Array.getElem?_append_left (by simp; omega), Array.getElem?_replicate]
  simp
  omega

/-- The first slot of the record. -/
theorem recordImage_first (old : Option (Bool × U16 × U32)) (len : U16) (crc : U32) :
    (recordImage old len crc).extract 0 6 =
      match old with
      | none => slotImage len crc
      | some (false, ol, oc) => slotImage ol oc
      | some (true, _, _) => slotImage len crc := by
  unfold recordImage
  split <;> simp [Array.extract_append, Array.extract_eq_self_of_le, Array.extract_eq_empty_of_le]

/-- The second slot of the record. -/
theorem recordImage_second (old : Option (Bool × U16 × U32)) (len : U16) (crc : U32) :
    (recordImage old len crc).extract 6 12 =
      match old with
      | none => slotImage 0 0
      | some (false, _, _) => slotImage len crc
      | some (true, ol, oc) => slotImage ol oc := by
  unfold recordImage
  split <;> simp [Array.extract_append, Array.extract_eq_self_of_le, Array.extract_eq_empty_of_le]

end Commonware.Proofs.PagedImage
