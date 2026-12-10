import Commonware.Std.BufferLawsGuar

/-!
# Laws of `bytes::Bytes` values

`Std/Bytes.lean` models a `Bytes` as its byte sequence. In the heap form (`Std/BytesRaw.lean`)
a `Bytes` is a pointer, a length and a kind with a shared count, and its bytes are cells of the
world. Proofs name a `Bytes` as the handle `.bytes b` of `Std/BufferLaws.lean` and know its
bytes through `view`, with the same rules as the buffer types: an operation that reads no cell
has an equation, one that reads or writes cells or makes or ends a handle has a `wp` law.

```text
 law                 operation (Rust)              heap form (Std/BytesRaw.lean)
 bytesIn w b         the bytes b shows in w        Rep.viewBytes w (.bytes b)
 bytes_len_eq        Bytes::len                    length: the field len
 bytes_view_size     the view of a valid handle    asRef reads len cells at ptr
 bytes_as_ref        AsRef<[u8]> for Bytes         asRef: fromRawParts, a read in place
 bytes_clone         Clone for Bytes               clone: fetch_add on the shared count,
                                                     abort past the limit
 bytes_drop          Drop for Bytes                drop: fetch_sub, the owner drops last
 bytes_drop_stays    Drop for Bytes, the rest      the cells its handle reaches, nothing else
 into_bytes_view     From<IoBuf> for Bytes         fromOwner over the IoBuf
```
-/

namespace Commonware.Buf

open Commonware
open commonware_runtime.iobuf.buf

/-- The number of bytes of a `Bytes`. -/
@[irreducible] def bytesLen (b : RawBytes.Bytes) : Nat := b.len

open Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes in
/-- `Bytes::len`. -/
theorem bytes_len_eq (b : RawBytes.Bytes) : RawBytes.Bytes.length b = usize b.len := by
  first
  | exact Commonware.LawProof.bytes_len_eq
  | (apply Commonware.LawProof.bytes_len_eq <;> assumption)
  | (apply Commonware.LawProof.bytes_len_eq; done)

open Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes in
/-- A valid `Bytes` shows `bytesLen` bytes. -/
theorem bytes_view_size {w : World} {b : RawBytes.Bytes} {hs : List Handle}
    (hb : Bufs w (.bytes b :: hs)) : ∃ a, view w (.bytes b) = some a ∧ a.size = b.len := by
  first
  | exact Commonware.LawProof.bytes_view_size
  | (apply Commonware.LawProof.bytes_view_size <;> assumption)
  | (apply Commonware.LawProof.bytes_view_size; done)

/-- The bytes a `Bytes` shows in `w`, empty when it shows none. -/
def bytesIn (w : World) (b : RawBytes.Bytes) : Array U8 := (view w (.bytes b)).getD #[]

/-- A valid `Bytes` shows `bytesIn`. -/
theorem view_bytesIn {w : World} {b : RawBytes.Bytes} {hs : List Handle}
    (hb : Bufs w (.bytes b :: hs)) : view w (.bytes b) = some (bytesIn w b) := by
  first
  | exact Commonware.LawProof.view_bytesIn
  | (apply Commonware.LawProof.view_bytesIn <;> assumption)
  | (apply Commonware.LawProof.view_bytesIn; done)

/-- A `Bytes` among handles that keep their bytes keeps `bytesIn`. -/
theorem bytesIn_unmoved {w w' : World} {b : RawBytes.Bytes} {hs : List Handle}
    (hu : Unmoved hs w w') (hm : Handle.bytes b ∈ hs) : bytesIn w' b = bytesIn w b := by
  first
  | exact Commonware.LawProof.bytesIn_unmoved
  | (apply Commonware.LawProof.bytesIn_unmoved <;> assumption)
  | (apply Commonware.LawProof.bytesIn_unmoved; done)

open Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes in
/-- `AsRef<[u8]> for Bytes`: the bytes, read in place, nothing changed. Outcomes: ok only. -/
theorem bytes_as_ref {w : World} {b : RawBytes.Bytes} {hs : List Handle}
    (hb : Bufs w (.bytes b :: hs)) :
    wp (RawBytes.Bytes.asRef b) { ok := fun a w' => w' = w ∧ view w (.bytes b) = some a } w := by
  first
  | exact Commonware.LawProof.bytes_as_ref
  | (apply Commonware.LawProof.bytes_as_ref <;> assumption)
  | (apply Commonware.LawProof.bytes_as_ref; done)

open Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes in
/-- `Clone for Bytes`: a second handle of the same bytes, the other handles spared (the clone
moves the shared count). Outcomes: ok as stated, or an abort when the shared count would
overflow, in a world that differs from the start only in the cells of `b`. -/
theorem bytes_clone {w : World} {b : RawBytes.Bytes} {hs : List Handle}
    (hb : Bufs w (.bytes b :: hs)) :
    wp (RawBytes.Bytes.clone b)
      { ok := fun c w' => Bufs w' (.bytes c :: .bytes b :: hs)
          ∧ view w' (.bytes c) = view w (.bytes b)
          ∧ Spared hs w w' ∧ Unmoved (.bytes b :: hs) w w'
        crash := fun w' => Stays (foot w [.bytes b]) w w' } w := by
  first
  | exact Commonware.LawProof.bytes_clone_law
  | (apply Commonware.LawProof.bytes_clone_law <;> assumption)
  | (apply Commonware.LawProof.bytes_clone_law; done)

/-- `Drop for Bytes`: the other handles stay valid, keep their bytes and are spared (the drop
moves the shared count). Outcomes: ok only. -/
theorem bytes_drop {w : World} {b : RawBytes.Bytes} {hs : List Handle}
    (hb : Bufs w (.bytes b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.bytes_drop_law
  | (apply Commonware.LawProof.bytes_drop_law <;> assumption)
  | (apply Commonware.LawProof.bytes_drop_law; done)

/-- `Drop for Bytes` changes, of the cells that existed, only those its handle reaches, and
nothing else of the world (no target yet: `fetch_sub` on the shared count, the owner drops
last). Premise: `b` is valid with the handles `hs`. Outcomes: ok only. -/
theorem bytes_drop_stays (b : RawBytes.Bytes) (w : World) {hs : List Handle}
    (_hb : Bufs w (.bytes b :: hs)) :
    wp (core.marker.Destruct.drop_glue b) (staysPost (foot w [.bytes b]) w) w := by
  first
  | exact Commonware.LawProof.bytes_drop_stays
  | (apply Commonware.LawProof.bytes_drop_stays <;> assumption)
  | (apply Commonware.LawProof.bytes_drop_stays; done)

/-- `From<IoBuf> for Bytes`: a new handle of the readable bytes, valid with the others, and the
`IoBuf` is consumed (a view of an external `Bytes` clones it and drops the `IoBuf`, so the
others are spared). Premise: `b` is valid with `hs`. Outcomes: ok as stated, or an abort
when the clone of an external `Bytes` would overflow its shared count, in a world that
differs from the start only in the cells of `b`. Never an error, a panic or divergence. -/
theorem into_bytes_view {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b)
      { ok := fun y w' => Bufs w' (.bytes y :: hs) ∧ view w' (.bytes y) = view w (.buf b)
          ∧ Spared hs w w' ∧ Unmoved hs w w'
        crash := fun w' => Stays (foot w [.buf b]) w w' } w := by
  first
  | exact Commonware.LawProof.into_bytes_view
  | (apply Commonware.LawProof.into_bytes_view <;> assumption)
  | (apply Commonware.LawProof.into_bytes_view; done)

end Commonware.Buf
