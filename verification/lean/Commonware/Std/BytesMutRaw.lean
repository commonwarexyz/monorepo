import Commonware.Std.BytesRaw
import Commonware.Std.CoreData
import Commonware.Core.Unwind

/-!
# `bytes::BytesMut`: its bytes and its capacity

A `BytesMut` is a vector: its bytes, the capacity after them and the bytes of the vector
before them (bytes 1.12.1, bytes_mut.rs `from_vec`, kind `KIND_VEC`, `get_vec_pos`). Four
methods have rows. Any other method is a hard error of the extractor (raw_bytes.rs, test
mem_neg_bytes_mut).

```text
 Rust                         Lean                            capacity after
 BytesMut::with_capacity(c)   BytesMut.withCapacity c         c, a panic above isize::MAX
 b.extend_from_slice(s)       BytesMut.extendFromSlice b s    kept when s fits, else the
                                                              front reclaimed or the vector
                                                              grown (reserved), a panic
                                                              above isize::MAX
 b.freeze()                   BytesMut.freeze b               Bytes.fromVecCap, then the view
                                                              moved past the front
 b.put(src)                   BytesMut.put b src              see put'lend
```

`with_capacity(c)` is `from_vec(Vec::with_capacity(c))`, a vector of exactly `c` bytes (raw_vec
`with_capacity_in`). `extend_from_slice` reserves first (bytes_mut.rs 610-686): when the spare
capacity is short and the front holds at least as many bytes as the view and room enough, the
bytes move to the start of the vector. Otherwise `Vec::reserve` grows the whole vector to
`max(2 * cap, len + additional)` and to at least 8 bytes (raw_vec `grow_amortized`,
`min_non_zero_cap`). `freeze` is `From<Vec<u8>>` of the whole vector, advanced past the front
(`rebuild_vec`, `into`, `advance`, bytes_mut.rs 254-276). Only `try_into_mut` of a view at an
offset makes a front.

Rust allocates the vector at `with_capacity` and at each growth, and `try_into_mut` keeps the
buffer of the `Bytes` it takes. The model holds no block for a `BytesMut`: `try_into_mut`
frees the block and keeps its bytes, and `freeze` makes a block with the same capacity and
bytes. So only the addresses of the blocks differ. A failed allocation aborts the process in
Rust and has no outcome here (TRUST.md, Allocation). A growth to a capacity past
`isize::MAX` bytes panics in Rust ("capacity overflow", raw_vec `layout_array`) before
anything changes, and so it does here, in `reserve` and in `extend_from_slice`, which
reserves first: the model holds the capacity, so it panics wherever Rust does.
-/

namespace Commonware.RawBytes

/-- A `BytesMut`: the bytes written so far, the capacity after its first byte, and the bytes
of its vector before the first byte (`get_vec_pos` bytes). -/
structure BytesMut where
  data : Array U8
  cap : Nat
  front : Array U8 := #[]

namespace BytesMut

/-- `BytesMut::with_capacity`: "Creates a new `BytesMut` with the specified capacity." A vector
of exactly that capacity. `Vec::<u8>::with_capacity` panics with "capacity overflow" when the
capacity passes `isize::MAX` bytes (alloc raw_vec, `layout_array`). -/
def withCapacity (capacity : Usize) : M BytesMut :=
  if Commonware.Raw.isizeMax < capacity.val.toNat then M.panic
  else pure { data := #[], cap := capacity.val.toNat }

/-- The vector after `reserve(additional)` that does not overflow (bytes_mut.rs 610-686): kept
when `additional` fits, the front reclaimed when it holds the view and the room, else the whole
vector grown by `Vec::reserve`. -/
def reserved (b : BytesMut) (additional : Nat) : BytesMut :=
  let len := b.data.size
  let off := b.front.size
  if additional ≤ b.cap - len then b
  else if additional ≤ b.cap - len + off ∧ len ≤ off then
    { b with cap := b.cap + off, front := #[] }
  else { b with cap := max (max (2 * (b.cap + off)) (off + len + additional)) 8 - off }

/-- `BytesMut::reserve`: "Reserves capacity for at least `additional` more bytes". `Vec::reserve`
panics with "capacity overflow" when the length of the whole vector plus `additional` passes
`usize::MAX`, or the new capacity passes `isize::MAX` (raw_vec `grow_amortized`). -/
def reserve (b : BytesMut) (additional : Usize) : M BytesMut :=
  let add := additional.val.toNat
  let len := b.data.size
  let off := b.front.size
  if add ≤ b.cap - len then pure b
  else if add ≤ b.cap - len + off ∧ len ≤ off then pure (b.reserved add)
  else if Commonware.Raw.usizeMax < off + len + add then M.panic
  else if Commonware.Raw.isizeMax < max (max (2 * (b.cap + off)) (off + len + add)) 8 then M.panic
  else pure (b.reserved add)


/-- `BytesMut::extend_from_slice`: "Appends given bytes to this `BytesMut`." `reserve(s.len())`,
then the bytes (bytes_mut.rs 678-692). The reserve panics with "capacity overflow" before any
byte is written where `Vec::reserve` does (see `reserve`). -/
def extendFromSlice (b : BytesMut) (s : Array U8) : M (Unit × BytesMut) := do
  let b ← b.reserve (Commonware.Raw.usize s.size)
  pure ((), { b with data := b.data ++ s })

/-- `BytesMut::freeze`: "Converts `self` into an immutable `Bytes`." `From<Vec<u8>>` of its
vector, then advanced past the front: `Bytes::new` at capacity 0, else a counted view of a
block of the vector's capacity. -/
def freeze (b : BytesMut) : M Bytes :=
  if b.front.size = 0 then Bytes.fromVecCap b.data b.cap
  else do
    let v ← Bytes.fromVecCap (b.front ++ b.data) (b.cap + b.front.size)
    let p ← Commonware.Raw.add v.ptr b.front.size
    pure { v with ptr := p, len := b.data.size }

end BytesMut

/-- Dropping a `BytesMut` frees its vector in Rust. The model holds no block for it before
`freeze`, so the drop does nothing. -/
instance _root_.Commonware.RawBytes.instDestructBytesMut : core.marker.Destruct BytesMut :=
  ⟨fun _ => pure ()⟩

/-- `bytes_mut.rs` `MAX_VEC_POS`: the largest front a vector `BytesMut` records. -/
def maxVecPos : Nat := 2 ^ 59 - 1

/--
`Bytes::try_into_mut` (bytes.rs 618): "Attempts to convert `self` into `BytesMut`", when
`is_unique`. A static view and an owner are never unique. A heap view is unique when its count
is 1 (`promotable_is_unique`, `shared_is_unique`). Then `From<Bytes> for BytesMut` keeps the
buffer: the bytes of the view, the capacity after its first byte, and the bytes before it as the
front (`promotable_to_mut`, `shared_to_mut_impl`). The model frees the block (module doc). A
front above `MAX_VEC_POS` makes a shared `BytesMut` in Rust (`advance_unchecked`), which the model
does not have: it is undefined here, so no proof passes it. It needs a buffer of more than
`2 ^ 59` bytes.
-/
def Bytes.tryIntoMut (b : Bytes) : M (core.result.Result BytesMut Bytes) :=
  match b.kind with
  | .heap base l c => do
    let n ← c.load
    if n.val.toNat = 1 then do
      let off := match b.ptr with
        | .into _ _ _ o => o
        | .addr _ => 0
      if maxVecPos < off then M.ub
      else do
        let front ← Commonware.Raw.fromRawParts base off
        let data ← Commonware.Raw.fromRawParts b.ptr b.len
        Commonware.Raw.dealloc base l
        pure (.Ok { data := data, cap := l.size - off, front := front })
    else pure (.Err b)
  | _ => pure (.Err b)

/--
`<BytesMut as BufMut>::put` (bytes_mut.rs 1295-1321), with `src` as it is at its drop. Nothing
when `src` has nothing left. At capacity 0 it takes `src.copy_to_bytes(src.remaining())`,
drops `src`, and becomes the copy's buffer when `try_into_mut` succeeds, else appends the copy and
drops it. Otherwise it reserves `src.remaining()` and appends chunk after chunk, advancing `src` by
each chunk's length, while `src.has_remaining()`. A panic of a method of `src` or of the
reserve drops `src` as it was before the call, a panic of its drop the copy. A caller whose `src`
wraps mutable references reads them back from the `src` it returns (borrows.rs).
-/
def BytesMut.put'lend {T : Type} [bytes.buf.buf_impl.Buf T] [core.marker.Destruct T] [OwnerDrops]
    (self : BytesMut) (src : T) : M (Unit × BytesMut × T) := do
  if !(← M.unwinding [core.mem.drop_glue src] (bytes.buf.buf_impl.Buf.has_remaining src)) then do
    core.mem.drop_glue src
    pure ((), self, src)
  else if self.cap = 0 then do
    let n ← M.unwinding [core.mem.drop_glue src] (bytes.buf.buf_impl.Buf.remaining src)
    let (copy, src) ←
      M.unwinding [core.mem.drop_glue src] (bytes.buf.buf_impl.Buf.copy_to_bytes src n)
    M.unwinding [core.mem.drop_glue copy] (core.mem.drop_glue src)
    match ← Bytes.tryIntoMut copy with
    | .Ok bm => pure ((), bm, src)
    | .Err b => do
      let v ← Bytes.asRef b
      let ((), self) ← M.unwinding [core.mem.drop_glue b] (self.extendFromSlice v)
      core.mem.drop_glue b
      pure ((), self, src)
  else do
    let n ← M.unwinding [core.mem.drop_glue src] (bytes.buf.buf_impl.Buf.remaining src)
    let self ← M.unwinding [core.mem.drop_glue src] (self.reserve n)
    let (self, src) ← rustLoop (S := BytesMut × T) (R := BytesMut × T) (fun s => do
      let (self, src) := s
      if !(← M.unwinding [core.mem.drop_glue src] (bytes.buf.buf_impl.Buf.has_remaining src)) then
        pure (.inr (self, src))
      else do
        let c ← M.unwinding [core.mem.drop_glue src] (bytes.buf.buf_impl.Buf.chunk src)
        let ((), self) ← M.unwinding [core.mem.drop_glue src] (self.extendFromSlice c)
        let ((), src) ← M.unwinding [core.mem.drop_glue src]
          (bytes.buf.buf_impl.Buf.advance src (Commonware.Raw.usize c.size))
        pure (.inl (self, src))) (self, src)
    core.mem.drop_glue src
    pure ((), self, src)

/-- `<BytesMut as BufMut>::put` of a `src` that wraps no mutable reference: `put'lend`
without the `src` it returns. -/
def BytesMut.put {T : Type} [bytes.buf.buf_impl.Buf T] [core.marker.Destruct T] [OwnerDrops]
    (self : BytesMut) (src : T) : M (Unit × BytesMut) := do
  let (r, self, _) ← BytesMut.put'lend self src
  pure (r, self)

end Commonware.RawBytes
