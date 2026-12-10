import Commonware.Extracted.commonware_runtime.Funs

/-!
# The memory side of storage I/O over the generated buffers

A storage read hands back a buffer that holds the bytes read, and a storage write sends the
readable bytes of the buffers it is given. With the buffer types generated from
`runtime/src/iobuf` over raw memory, both act on cells of the world. These two steps are the
runtime model of that memory side: `readOut` and `ioBytes`, over which
`Std/BufferLawsIO.lean` states its laws.

```text
 step              the runtime                                here
 readOut bytes c   IoBufMut::with_capacity, the read writes   with_capacity (generated) of
                   the bytes into the spare capacity,         readCap bytes c, the bytes stored
                   set_len, IoBufsMut::from                   at the pointer (Raw.copyFromValue),
                                                              set_len and From (generated)
 ioBytes io        the write reads the readable bytes of      Raw.fromRawParts of each chunk,
                   each chunk, in chunk order                 laid end to end
```

`Blob::read_at`: "Read exactly `len` bytes at `offset`." `Blob::write_at`: "Write every
remaining byte in `bufs` to the blob at `offset`. The buffers are treated as one logical byte
sequence in chunk order."
-/

namespace Commonware.Buf

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- The capacity of the buffer of a read: room for at least `capacity` bytes, or exactly the
bytes read when no buffer can have that room. `IoBufMut::with_capacity` panics above
`isize::MAX`, so a read of `2 ^ 63` bytes or more asks for `2 ^ 63` and panics there. -/
def readCap (bytes : Array U8) (capacity : Nat) : Nat :=
  if max bytes.size capacity < 2 ^ 63 then max bytes.size capacity else min bytes.size (2 ^ 63)

/-- The buffer a storage read hands back: a new buffer of capacity `readCap bytes capacity`
(the generated `IoBufMut::with_capacity`), the bytes read stored at its pointer, its length
set to their number (the generated `IoBufMut::set_len`), as an `IoBufsMut` (the generated
`From<IoBufMut>`). -/
def readOut (bytes : Array U8) (capacity : Nat) : M IoBufsMut := do
  let m ← IoBufMut.with_capacity ⟨(readCap bytes capacity).toUInt64⟩
  Raw.copyFromValue bytes m.ptr bytes.size
  let (_, m) ← IoBufMut.set_len m ⟨bytes.size.toUInt64⟩
  core.convert.From.«from» (Self := IoBufsMut) m

/-- The chunks of an `IoBufs`, in order. -/
def chunksOf (io : IoBufs) : List IoBuf :=
  match io.inner with
  | .Single x => [x]
  | .Pair a => a.toList
  | .Triple a => a.toList
  | .Chunked d => d.items

/-- The bytes a storage write sends for `io`: the readable cells of each chunk, read in place
(a cell that holds no byte is undefined behaviour, as for a slice), laid end to end. -/
def ioBytes (io : IoBufs) : M (Array U8) := do
  let vs ← (chunksOf io).mapM fun x => Raw.fromRawParts x.ptr x.len.val.toNat
  pure (vs.map Array.toList).flatten.toArray

end Commonware.Buf
