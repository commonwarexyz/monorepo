import Commonware.Std.BytesRep
import Commonware.Std.CoreTraits
import Commonware.Std.Opaque

/-!
# Hand models of the `bytes` crate

`bytes` is a dependency. Its buffer traits are safe to call, but their provided methods and
the impls for slices sit on unsafe code, so they are written here after the source of
`bytes` 1.12 (`src/buf/buf_impl.rs`, `src/buf/buf_mut.rs`). Integers are big-endian on the
wire, as in `Buf::get_u16` and `BufMut::put_u16`.

```text
 Buf      remaining, chunk, advance       given by each impl (extracted for our types)
          try_copy_to_slice, copy_to_slice provided: the default bodies below, or the impl's own
          try_get_u8 .. try_get_u64        provided: functions over any instance
 BufMut   remaining_mut, chunk_mut,        given by each impl
          advance_mut
          put_slice, put_bytes, put        provided: the default bodies below, or the impl's own
          put_u8 .. put_u64                provided: functions over any instance
```
-/

/-- `bytes::TryGetError`: what a `try_get_` method asked for and what was there. -/
structure bytes.TryGetError where
  requested : Usize
  available : Usize
  deriving DecidableEq, Repr

/--
`bytes::Bytes`: "A cheaply cloneable and sliceable chunk of contiguous memory." The model is
its byte sequence. Sharing is not observable.
-/
structure bytes.bytes.Bytes where
  data : Array U8

namespace Commonware.Std

/--
The loop of `Buf::try_copy_to_slice`: copy chunk after chunk into `dst` until it is full.
The state is the buffer, the number of bytes filled, and `dst`.
-/
def bufFill {Self : Type} (chunk : Self → M (Array U8)) (advance : Self → Usize → M (Unit × Self))
    (self : Self) (dst : Array U8) : M (Self × Array U8) :=
  rustLoop (S := Self × Nat × Array U8) (R := Self × Array U8) (fun s => do
    let (self, filled, dst) := s
    if dst.size ≤ filled then pure (.inr (self, dst))
    else do
      let src ← chunk self
      let cnt := min src.size (dst.size - filled)
      let dst := dst.extract 0 filled ++ src.extract 0 cnt ++ dst.extract (filled + cnt) dst.size
      let (_, self) ← advance self ⟨cnt.toUInt64⟩
      pure (.inl (self, filled + cnt, dst))) (self, 0, dst)

/-- The default body of `Buf::try_copy_to_slice`. -/
def bufTryCopy {Self : Type} (remaining : Self → M Usize) (chunk : Self → M (Array U8))
    (advance : Self → Usize → M (Unit × Self)) (self : Self) (dst : Array U8) :
    M (core.result.Result Unit bytes.TryGetError × Self × Array U8) := do
  let have_ ← remaining self
  if have_.val.toNat < dst.size then
    let available ← remaining self
    pure (.Err ⟨⟨dst.size.toUInt64⟩, available⟩, self, dst)
  else do
    let (self, dst) ← bufFill chunk advance self dst
    pure (.Ok (), self, dst)

/-- The default body of `Buf::copy_to_slice`: `try_copy_to_slice`, and a panic on its error. -/
def bufCopy {Self : Type}
    (try_copy : Self → Array U8 → M (core.result.Result Unit bytes.TryGetError × Self × Array U8))
    (self : Self) (dst : Array U8) : M (Unit × Self × Array U8) := do
  let (r, self, dst) ← try_copy self dst
  match r with
  | .Ok _ => pure ((), self, dst)
  | .Err _ => M.panic

end Commonware.Std

/-- `std::io::IoSlice`: "A buffer type used for writes of the vectored I/O". It wraps a `&[u8]`,
a frozen copy of the bytes (DESIGN.md 4.3). -/
structure core.io.io_slice.IoSlice where
  bytes : Array U8
  deriving Inhabited

namespace Commonware.Std

/-- The default body of `Buf::chunks_vectored` (buf_impl.rs 212-223): nothing for an empty
`dst`, else the first chunk into `dst[0]` when bytes remain. The count of slices written
comes first, then `dst`. -/
def bufChunksVectored {Self : Type} (has_remaining : Self → M Bool)
    (chunk : Self → M (Array U8)) (self : Self) (dst : Array core.io.io_slice.IoSlice) :
    M (Usize × Array core.io.io_slice.IoSlice) :=
  if dst.size = 0 then pure (⟨0⟩, dst)
  else do
    if ← has_remaining self then
      let c ← chunk self
      pure (⟨1⟩, dst.set! 0 ⟨c⟩)
    else pure (⟨0⟩, dst)

/-- The default body of `Buf::copy_to_bytes` (buf_impl.rs 2363-2376): a panic when fewer than
`len` bytes remain, after a second `remaining` for its message. Otherwise
`BytesMut::with_capacity(len)`, which panics with "capacity overflow" when `len` passes
`isize::MAX` (`Vec::with_capacity` of bytes, raw_vec), then `put(self.take(len))` and
`freeze`. `BytesMut::put` (bytes_mut.rs 1295-1320) returns at once when the `Take` has nothing
left, else asks its `remaining` once more to reserve, then appends chunk after chunk, each cut
at the limit, and advances by its length, until the `Take` has nothing left. A `Take` asks
`remaining` of the buffer for each of its own. The bytes appended come back. The vector keeps
capacity `len`: `put` appends at most `len` bytes. Its branch for a vector of capacity 0 is
not reached: the capacity is 0 only when `len` is, and then the `Take` has nothing left. -/
def bufCopyToBytes {Self : Type} (remaining : Self → M Usize) (chunk : Self → M (Array U8))
    (advance : Self → Usize → M (Unit × Self)) (self : Self) (len : Usize) :
    M (bytes.bytes.Bytes × Self) := do
  let have_ ← remaining self
  if have_.val.toNat < len.val.toNat then
    let _ ← remaining self
    M.panic
  else if 2 ^ 63 ≤ len.val.toNat then M.panic
  else do
    let r ← remaining self
    if min r.val.toNat len.val.toNat = 0 then pure (⟨#[]⟩, self)
    else do
      let _ ← remaining self
      let (self, acc) ← rustLoop (S := Self × Nat × Array U8) (R := Self × Array U8)
        (fun s => do
        let (self, limit, acc) := s
        let r ← remaining self
        if min r.val.toNat limit = 0 then pure (.inr (self, acc))
        else do
          let c ← chunk self
          let n := min c.size limit
          let (_, self) ← advance self ⟨n.toUInt64⟩
          pure (.inl (self, limit - n, acc ++ c.extract 0 n))) (self, len.val.toNat, #[])
      pure (⟨acc⟩, self)

end Commonware.Std

/-- `IoSlice::new`: "Creates a new `IoSlice` wrapping a byte slice." It panics only on Windows,
for a slice longer than 4 GiB. -/
def core.io.io_slice.IoSlice.new (buf : Array U8) : M core.io.io_slice.IoSlice :=
  pure ⟨buf⟩

theorem core.io.io_slice.IoSlice.new_eq (buf : Array U8) :
    core.io.io_slice.IoSlice.new buf = pure ⟨buf⟩ := rfl

/--
`bytes::Buf`: "Read bytes from a buffer." The three required methods come from each impl. A
provided method that some impl of ours replaces is a field with the default body of `bytes`.
-/
class bytes.buf.buf_impl.Buf (Self : Type) where
  remaining : Self → M Usize
  /-- `Buf::has_remaining`: "Returns true if there are any more bytes to consume". -/
  has_remaining : Self → M Bool := fun self => do
    pure (decide (0 < (← remaining self).val.toNat))
  chunk : Self → M (Array U8)
  /-- `Buf::chunks_vectored`: fills `dst` with views of the unread bytes. -/
  chunks_vectored : Self → Array core.io.io_slice.IoSlice →
      M (Usize × Array core.io.io_slice.IoSlice) :=
    Commonware.Std.bufChunksVectored has_remaining chunk
  advance : Self → Usize → M (Unit × Self)
  try_copy_to_slice : Self → (Array U8) → M ((core.result.Result Unit bytes.TryGetError) × Self × (Array U8)) := Commonware.Std.bufTryCopy remaining chunk advance
  copy_to_slice : Self → (Array U8) → M (Unit × Self × (Array U8)) := Commonware.Std.bufCopy try_copy_to_slice
  /-- `Buf::copy_to_bytes` as `bytes` provides it: the next `len` bytes copied into a new
  `BytesMut` of capacity `len`, then frozen. The bytes and the calls are those of
  `bufCopyToBytes`. The result is `From<Vec<u8>>` of a vector of capacity `len`: a counted view
  of a heap block of `len` bytes, also when fewer bytes came (a buffer whose `remaining` says
  more than its chunks hold), and `Bytes::new` only for `len = 0`. -/
  copy_to_bytes : Self → Usize → M (Commonware.RawBytes.Bytes × Self) := fun self len => do
    let (b, self) ← Commonware.Std.bufCopyToBytes remaining chunk advance self len
    pure (← Commonware.RawBytes.Bytes.fromVecCap b.data len.val.toNat, self)

/--
`impl Buf for &[u8]`: the slice is the unread bytes. Advancing drops bytes from its front and
panics past the end. `copy_to_slice` is the impl's own: it panics when the slice is too short.
-/
instance _root_.instBufArrayU8 : bytes.buf.buf_impl.Buf (Array U8) where
  remaining self := pure ⟨self.size.toUInt64⟩
  chunk self := pure self
  advance self cnt :=
    if self.size < cnt.val.toNat then M.panic else pure ((), self.extract cnt.val.toNat self.size)
  copy_to_slice self dst :=
    if self.size < dst.size then M.panic
    else pure ((), self.extract dst.size self.size, self.extract 0 dst.size)

/--
`Buf::try_get_u8`: "Gets an unsigned 8 bit integer from `self`. The current position is
advanced by 1." An empty buffer is the error, and the buffer is left as it was.
-/
def bytes.buf.buf_impl.Buf.try_get_u8 {Self : Type} [bytes.buf.buf_impl.Buf Self] (self : Self) :
    M (core.result.Result U8 bytes.TryGetError × Self) := do
  let have_ ← bytes.buf.buf_impl.Buf.remaining self
  if have_.val.toNat < 1 then
    let available ← bytes.buf.buf_impl.Buf.remaining self
    pure (.Err ⟨⟨1⟩, available⟩, self)
  else do
    let src ← bytes.buf.buf_impl.Buf.chunk self
    match src[0]? with
    | none => M.panic
    | some byte => do
      let (_, self) ← bytes.buf.buf_impl.Buf.advance self ⟨1⟩
      pure (.Ok byte, self)

namespace Commonware.Std

/-- Big-endian bytes of the low `n` bytes of a number. -/
def beBytes (n : Nat) (x : Nat) : Array U8 :=
  (Array.range n).map fun i => UInt8.ofNat (x >>> (8 * (n - 1 - i)))

/-- The number a big-endian byte string denotes. -/
def beValue (bytes : Array U8) : Nat :=
  bytes.foldl (fun acc b => acc * 256 + b.toNat) 0

/--
The body of the `try_get_` methods for a big-endian integer of `n` bytes
(`buf_try_get_impl` in `bytes`). With fewer than `n` bytes left it is the error and the
buffer is left as it was. When the first chunk holds `n` bytes they are read from it and the
buffer advances. Otherwise the bytes are gathered with `copy_to_slice`.
-/
def bufTryGet {Self T : Type} [bytes.buf.buf_impl.Buf Self] (n : Nat) (ofNat : Nat → T)
    (self : Self) : M (core.result.Result T bytes.TryGetError × Self) := do
  let have_ ← bytes.buf.buf_impl.Buf.remaining self
  if have_.val.toNat < n then
    let available ← bytes.buf.buf_impl.Buf.remaining self
    pure (.Err ⟨⟨n.toUInt64⟩, available⟩, self)
  else do
    let src ← bytes.buf.buf_impl.Buf.chunk self
    if n ≤ src.size then
      let (_, self) ← bytes.buf.buf_impl.Buf.advance self ⟨n.toUInt64⟩
      pure (.Ok (ofNat (beValue (src.extract 0 n))), self)
    else do
      let (_, self, buf) ← bytes.buf.buf_impl.Buf.copy_to_slice self (Array.replicate n (0 : U8))
      pure (.Ok (ofNat (beValue buf)), self)

/-- The body of the `get_` methods: the `try_get_` method, and a panic on its error. -/
def bufGet {Self T : Type} (r : M (core.result.Result T bytes.TryGetError × Self)) : M (T × Self) := do
  match ← r with
  | (.Ok v, self) => pure (v, self)
  | (.Err _, _) => M.panic

end Commonware.Std

/-- `Buf::try_get_u16`: "Gets an unsigned 16 bit integer from `self` in big-endian byte order." -/
def bytes.buf.buf_impl.Buf.try_get_u16 {Self : Type} [bytes.buf.buf_impl.Buf Self] (self : Self) :
    M (core.result.Result U16 bytes.TryGetError × Self) :=
  Commonware.Std.bufTryGet 2 UInt16.ofNat self

/-- `Buf::try_get_u32`: "Gets an unsigned 32 bit integer from `self` in the big-endian byte order." -/
def bytes.buf.buf_impl.Buf.try_get_u32 {Self : Type} [bytes.buf.buf_impl.Buf Self] (self : Self) :
    M (core.result.Result U32 bytes.TryGetError × Self) :=
  Commonware.Std.bufTryGet 4 UInt32.ofNat self

/-- `Buf::try_get_u64`: "Gets an unsigned 64 bit integer from `self` in big-endian byte order." -/
def bytes.buf.buf_impl.Buf.try_get_u64 {Self : Type} [bytes.buf.buf_impl.Buf Self] (self : Self) :
    M (core.result.Result U64 bytes.TryGetError × Self) :=
  Commonware.Std.bufTryGet 8 UInt64.ofNat self

/-- `Buf::get_u8` (buf_impl.rs 320-331): "panics if there is no more remaining data in
`self`". Unlike `try_get_u8` it asks `remaining` once: its panic message writes 0 for what is
available. Then the first byte of `chunk`, and `advance(1)`. -/
def bytes.buf.buf_impl.Buf.get_u8 {Self : Type} [bytes.buf.buf_impl.Buf Self] (self : Self) :
    M (U8 × Self) := do
  let have_ ← bytes.buf.buf_impl.Buf.remaining self
  if have_.val.toNat < 1 then M.panic
  else do
    let src ← bytes.buf.buf_impl.Buf.chunk self
    match src[0]? with
    | none => M.panic
    | some byte => do
      let (_, self) ← bytes.buf.buf_impl.Buf.advance self ⟨1⟩
      pure (byte, self)

/-- `Buf::get_u16`: the integer, and a panic when fewer than 2 bytes are left. -/
def bytes.buf.buf_impl.Buf.get_u16 {Self : Type} [bytes.buf.buf_impl.Buf Self] (self : Self) :
    M (U16 × Self) :=
  Commonware.Std.bufGet (bytes.buf.buf_impl.Buf.try_get_u16 self)

/-- `Buf::get_u32`: the integer, and a panic when fewer than 4 bytes are left. -/
def bytes.buf.buf_impl.Buf.get_u32 {Self : Type} [bytes.buf.buf_impl.Buf Self] (self : Self) :
    M (U32 × Self) :=
  Commonware.Std.bufGet (bytes.buf.buf_impl.Buf.try_get_u32 self)

/-- `Buf::get_u64`: the integer, and a panic when fewer than 8 bytes are left. -/
def bytes.buf.buf_impl.Buf.get_u64 {Self : Type} [bytes.buf.buf_impl.Buf Self] (self : Self) :
    M (U64 × Self) :=
  Commonware.Std.bufGet (bytes.buf.buf_impl.Buf.try_get_u64 self)

/-- `u64::to_be_bytes`: the eight bytes, most significant first. -/
def core.num.U64.to_be_bytes (x : U64) : M (Array U8) :=
  pure (Commonware.Std.beBytes 8 x.toNat)

/-- `u64::from_be_bytes`: the number that eight big-endian bytes denote. -/
def core.num.U64.from_be_bytes (bytes : Array U8) : M U64 :=
  pure (UInt64.ofNat (Commonware.Std.beValue bytes))

/-- `u32::from_be_bytes`: the number that four big-endian bytes denote. -/
def core.num.U32.from_be_bytes (bytes : Array U8) : M U32 :=
  pure (UInt32.ofNat (Commonware.Std.beValue bytes))

namespace Commonware.Std

open Commonware.Raw

/-- The provided `BufMut::put_slice` of `bytes` (buf_mut.rs 246-264): chunk by chunk through
`chunk_mut` and `advance_mut`, after a panic when `src` does not fit. The panic's message
asks `remaining_mut` a second time. -/
def putSliceDefault {Self : Type} (remaining_mut : Self → M Usize)
    (advance_mut : Self → Usize → M (Unit × Self)) (chunk_mut : Self → M (UninitSlice × Self))
    (self : Self) (src : Array U8) : M (Unit × Self) := do
  let room ← remaining_mut self
  if room.val.toNat < src.size then do
    let _ ← remaining_mut self
    M.panic
  else
    rustLoop (S := Self × Array U8) (R := Unit × Self) (fun s => do
      let (self, src) := s
      if src.size = 0 then pure (.inr ((), self))
      else do
        let (dst, self) ← chunk_mut self
        let cnt := min src.size dst.len
        let d ← dst.index 0 cnt
        d.copyFromSlice (src.extract 0 cnt)
        let (_, self) ← advance_mut self (usize cnt)
        pure (.inl (self, src.extract cnt src.size))) (self, src)

/-- The provided `BufMut::put_bytes` of `bytes` (buf_mut.rs 292-309): `write_bytes` into each
chunk, after a panic when `cnt` bytes do not fit, whose message asks `remaining_mut` again. -/
def putBytesDefault {Self : Type} (remaining_mut : Self → M Usize)
    (advance_mut : Self → Usize → M (Unit × Self)) (chunk_mut : Self → M (UninitSlice × Self))
    (self : Self) (val : U8) (cnt : Usize) : M (Unit × Self) := do
  let room ← remaining_mut self
  if room.val.toNat < cnt.val.toNat then do
    let _ ← remaining_mut self
    M.panic
  else
    rustLoop (S := Self × Nat) (R := Unit × Self) (fun s => do
      let (self, cnt) := s
      if cnt = 0 then pure (.inr ((), self))
      else do
        let (dst, self) ← chunk_mut self
        let n := min dst.len cnt
        writeBytes dst.ptr val n
        let (_, self) ← advance_mut self (usize n)
        pure (.inl (self, cnt - n))) (self, cnt.val.toNat)

/-- The provided `BufMut::put` of `bytes` (buf_mut.rs 202-224): copy chunk after chunk of
`src`, then drop it. When `src` does not fit, the panic's message asks `src.remaining()`, then
`remaining_mut`, again. `put` owns `src`, so a panic of any call before its drop, and the
panic when it does not fit, drop `src` while they unwind, as the last call left it. -/
def putDefault {Self T : Type} [bytes.buf.buf_impl.Buf T] [core.marker.Destruct T]
    (remaining_mut : Self → M Usize) (advance_mut : Self → Usize → M (Unit × Self))
    (chunk_mut : Self → M (UninitSlice × Self)) (self : Self) (src : T) : M (Unit × Self) := do
  let (room, need) ← M.unwinding [core.mem.drop_glue src] (do
    let room ← remaining_mut self
    let need ← bytes.buf.buf_impl.Buf.remaining src
    pure (room, need))
  if room.val.toNat < need.val.toNat then
    M.unwinding [core.mem.drop_glue src] (do
      let _ ← bytes.buf.buf_impl.Buf.remaining src
      let _ ← remaining_mut self
      M.panic)
  else do
    let (self, src) ← rustLoop (S := Self × T) (R := Self × T) (fun s => do
      let (self, src) := s
      M.unwinding [core.mem.drop_glue src] (do
        if !(← bytes.buf.buf_impl.Buf.has_remaining src) then pure (.inr (self, src))
        else do
          let chunk ← bytes.buf.buf_impl.Buf.chunk src
          let (dst, self) ← chunk_mut self
          let cnt := min chunk.size dst.len
          let d ← dst.index 0 cnt
          d.copyFromSlice (chunk.extract 0 cnt)
          let (_, self) ← advance_mut self (usize cnt)
          let (_, src) ← bytes.buf.buf_impl.Buf.advance src (usize cnt)
          pure (.inl (self, src)))) (self, src)
    core.mem.drop_glue src
    pure ((), self)

end Commonware.Std

/--
`bytes::BufMut`: "A trait for values that provide sequential write access to bytes." The
three required methods come from each impl, and a `&mut self` method returns the new buffer
after its result. `chunk_mut` lends a region of memory. Writes through it go to memory, so
the buffer comes back as it was. A provided method that some impl overrides is a field with
the default body of `bytes` 1.12.1 over the required methods.
-/
class bytes.buf.buf_mut.BufMut (Self : Type) where
  remaining_mut : Self → M Usize
  advance_mut : Self → Usize → M (Unit × Self)
  chunk_mut : Self → M (Commonware.Raw.UninitSlice × Self)
  put_slice : Self → Array U8 → M (Unit × Self) :=
    Commonware.Std.putSliceDefault remaining_mut advance_mut chunk_mut
  put_bytes : Self → U8 → Usize → M (Unit × Self) :=
    Commonware.Std.putBytesDefault remaining_mut advance_mut chunk_mut
  put : {T : Type} → [bytes.buf.buf_impl.Buf T] → [core.marker.Destruct T] → Self → T →
    M (Unit × Self) := Commonware.Std.putDefault remaining_mut advance_mut chunk_mut

/-- `BufMut::put_u8`: "Writes an unsigned 8 bit integer to `self`." -/
def bytes.buf.buf_mut.BufMut.put_u8 {Self : Type} [bytes.buf.buf_mut.BufMut Self] (self : Self)
    (n : U8) : M (Unit × Self) :=
  bytes.buf.buf_mut.BufMut.put_slice self #[n]

/-- `BufMut::put_u16`: "Writes an unsigned 16 bit integer to `self` in big-endian byte order." -/
def bytes.buf.buf_mut.BufMut.put_u16 {Self : Type} [bytes.buf.buf_mut.BufMut Self] (self : Self)
    (n : U16) : M (Unit × Self) :=
  bytes.buf.buf_mut.BufMut.put_slice self (Commonware.Std.beBytes 2 n.toNat)

/-- `BufMut::put_u32`: "Writes an unsigned 32 bit integer to `self` in big-endian byte order." -/
def bytes.buf.buf_mut.BufMut.put_u32 {Self : Type} [bytes.buf.buf_mut.BufMut Self] (self : Self)
    (n : U32) : M (Unit × Self) :=
  bytes.buf.buf_mut.BufMut.put_slice self (Commonware.Std.beBytes 4 n.toNat)

/-- `BufMut::put_u64`: "Writes an unsigned 64 bit integer to `self` in the big-endian byte
order." -/
def bytes.buf.buf_mut.BufMut.put_u64 {Self : Type} [bytes.buf.buf_mut.BufMut Self] (self : Self)
    (n : U64) : M (Unit × Self) :=
  bytes.buf.buf_mut.BufMut.put_slice self (Commonware.Std.beBytes 8 n.toNat)

namespace Commonware.Std

open Commonware.Raw

/-- `put_slice` of `&mut [u8]`: copy into the front of the window, then move past it. -/
def mutSlicePutSlice (self : core.slice.MutSlice U8) (src : Array U8) :
    M (Unit × core.slice.MutSlice U8) :=
  if self.backing.size - self.start < src.size then M.panic
  else
    pure ((), { backing := self.backing.extract 0 self.start ++ src
                  ++ self.backing.extract (self.start + src.size) self.backing.size,
                start := self.start + src.size })

/--
The provided `BufMut::put` of `bytes` (buf_mut.rs 202-224) at `&mut [u8]`, whose impl keeps
the default. Its `remaining_mut` and `chunk_mut` are the window, so they run no code of the
caller. The calls on `src`, in Rust's order:

```text
 room < src.remaining()      src.remaining() again for the message, then a panic
 while src.has_remaining()   s = src.chunk(), cnt = min(s.len(), room), the first cnt bytes of
                             s to the front of the window (advance_mut moves past them), then
                             src.advance(cnt)
 at the end                  src is dropped
```

A chunk longer than the room is cut: only `cnt` bytes are written and `src` advances by
`cnt`. A chunk that stays empty while bytes remain loops forever, as in Rust. `put` owns `src`:
a panic before its drop drops `src` while it unwinds, as the last call left it.
-/
def mutSlicePut {T : Type} [bytes.buf.buf_impl.Buf T] [core.marker.Destruct T]
    (self : core.slice.MutSlice U8) (src : T) : M (Unit × core.slice.MutSlice U8) := do
  let need ← M.unwinding [core.mem.drop_glue src] (bytes.buf.buf_impl.Buf.remaining src)
  if self.backing.size - self.start < need.val.toNat then
    M.unwinding [core.mem.drop_glue src] (do
      let _ ← bytes.buf.buf_impl.Buf.remaining src
      M.panic)
  else do
    let (self, src) ← rustLoop (S := core.slice.MutSlice U8 × T)
      (R := core.slice.MutSlice U8 × T) (fun s => do
        let (self, src) := s
        M.unwinding [core.mem.drop_glue src] (do
          if !(← bytes.buf.buf_impl.Buf.has_remaining src) then pure (.inr (self, src))
          else do
            let chunk ← bytes.buf.buf_impl.Buf.chunk src
            let cnt := min chunk.size (self.backing.size - self.start)
            let (_, self) ← mutSlicePutSlice self (chunk.extract 0 cnt)
            let (_, src) ← bytes.buf.buf_impl.Buf.advance src (usize cnt)
            pure (.inl (self, src)))) (self, src)
    core.mem.drop_glue src
    pure ((), self)

end Commonware.Std

/--
`impl BufMut for &mut [u8]`: the unwritten window `backing[start..]`. `advance_mut` moves the
start and panics past the end. Its own `put_slice` and `put_bytes` write the front of the
window. `put` is the default of `bytes` over the window (`mutSlicePut`). The window is a value, not memory, so it
has no region to lend: the extractor refuses `chunk_mut` at `&mut [u8]`, and its field is
`M.ub`, which no generated code reaches.
-/
instance _root_.instBufMutMutSliceU8 : bytes.buf.buf_mut.BufMut (core.slice.MutSlice U8) where
  remaining_mut self := pure ⟨(self.backing.size - self.start).toUInt64⟩
  advance_mut self cnt :=
    if self.backing.size - self.start < cnt.val.toNat then M.panic
    else pure ((), { self with start := self.start + cnt.val.toNat })
  chunk_mut _ := M.ub
  put_slice := Commonware.Std.mutSlicePutSlice
  put_bytes self val cnt := Commonware.Std.mutSlicePutSlice self (Array.replicate cnt.val.toNat val)
  put := Commonware.Std.mutSlicePut


/-- `Bytes::len`: "Returns the number of bytes contained in this `Bytes`." -/
def bytes.bytes.Bytes.len (self : bytes.bytes.Bytes) : M Usize :=
  pure ⟨self.data.size.toUInt64⟩

theorem bytes.bytes.Bytes.len_eq (self : bytes.bytes.Bytes) :
    bytes.bytes.Bytes.len self = pure ⟨self.data.size.toUInt64⟩ := rfl

/-- `AsRef<[u8]> for Bytes`: the byte sequence. -/
instance _root_.instAsRefBytesArrayU8 : core.convert.AsRef bytes.bytes.Bytes (Array U8) := ⟨fun b => pure b.data⟩

theorem bytes.bytes.Bytes.as_ref_eq (self : bytes.bytes.Bytes) :
    core.convert.AsRef.as_ref (T := Array U8) self = pure self.data := rfl

/-- `Clone for Bytes`: a handle to the same bytes. -/
instance _root_.instCloneBytes : core.clone.Clone bytes.bytes.Bytes := ⟨fun b => pure b⟩

theorem bytes.bytes.Bytes.clone_eq (self : bytes.bytes.Bytes) :
    core.clone.Clone.clone self = pure self := rfl

/-- Dropping a `Bytes` releases memory. -/
instance _root_.instDestructBytes : core.marker.Destruct bytes.bytes.Bytes := ⟨fun _ => pure ()⟩
