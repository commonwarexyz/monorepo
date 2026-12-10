import Commonware.Std.Bytes
import Commonware.Std.CoreNum

/-!
# Buffers over other buffers: `Limit`, `Chain`, `Take` and `&mut T` of `bytes`

`bytes` 1.12.1 `src/buf/limit.rs`, `src/buf/chain.rs`, `src/buf/take.rs`, `src/buf/buf_mut.rs`
and `src/buf/buf_impl.rs` (`limit`, `chain_mut`, `take`, `deref_forward_bufmut!`,
`deref_forward_buf!`). An adapter holds its inner buffers in fields and has no `Drop` impl. A
mutable reference is its referent in Lean, so an adapter around `&mut B` holds the value of `B`,
and the extractor reads each borrowed place back from the field that holds it after every write
to the adapter, and from the adapter that a model which uses it up returns (DESIGN.md 4.4,
wrapped references).

```text
 Rust                          Lean
 w.limit(n)                    { inner := w, limit := n }
 a.chain_mut(b)                { a := a, b := b }
 Limit   remaining_mut         min (inner.remaining_mut) limit
         chunk_mut             inner.chunk_mut, cut to at most limit bytes
         advance_mut cnt       panic when cnt > limit, inner.advance_mut cnt, limit - cnt
 Chain   remaining_mut         a.remaining_mut + b.remaining_mut, saturating
         chunk_mut             a.chunk_mut when a.remaining_mut > 0, else b.chunk_mut
         advance_mut cnt       a takes what it has room for, b the rest
 &mut T  remaining_mut,        those of T
         chunk_mut,
         advance_mut,
         put_slice
         put_bytes, put        the defaults of bytes over the three forwarded methods
```

The provided `put_slice`, `put_bytes` and `put` of `Limit` and `Chain` are the defaults of
`bytes` over their own three methods, as in Rust, where neither overrides them.

```text
 Rust                          Lean
 r.take(n)                     { inner := r, limit := n }
 Take    remaining             min (inner.remaining) limit
         chunk                 inner.chunk, cut to at most limit bytes
         advance cnt           panic when cnt > limit, inner.advance cnt, limit - cnt
         copy_to_bytes len     panic when len > remaining, inner.copy_to_bytes len,
                               limit - len
         chunks_vectored       nothing at limit 0, else inner's into 16 slots, cut at limit
 &mut T  every method          that of T (deref_forward_buf! forwards each one)
```

The other methods of `Take` are the defaults of `bytes` over its own, as in Rust.
-/

open Commonware.Raw

/-- `bytes::buf::Limit`: "A `BufMut` adapter which limits the amount of bytes that can be
written to an underlying buffer." The fields of limit.rs. -/
structure bytes.buf.limit.Limit (T : Type) where
  inner : T
  limit : Usize

/-- `bytes::buf::Chain`: "A `Chain` sequences two buffers." The fields of chain.rs. -/
structure bytes.buf.chain.Chain (T U : Type) where
  a : T
  b : U

/-- `BufMut::limit` (buf_mut.rs 1285): `limit::new(self, limit)`, the two fields. -/
def bytes.buf.buf_mut.BufMut.limit {Self : Type} [bytes.buf.buf_mut.BufMut Self] (self : Self)
    (limit : Usize) : M (bytes.buf.limit.Limit Self) :=
  pure ⟨self, limit⟩

theorem bytes.buf.buf_mut.BufMut.limit_eq {Self : Type} [bytes.buf.buf_mut.BufMut Self]
    (self : Self) (limit : Usize) :
    bytes.buf.buf_mut.BufMut.limit self limit = pure ⟨self, limit⟩ := rfl

/-- `BufMut::chain_mut` (buf_mut.rs 1345): `Chain::new(self, next)`, the two fields. -/
def bytes.buf.buf_mut.BufMut.chain_mut {Self U : Type} [bytes.buf.buf_mut.BufMut Self]
    [bytes.buf.buf_mut.BufMut U] (self : Self) (next : U) : M (bytes.buf.chain.Chain Self U) :=
  pure ⟨self, next⟩

theorem bytes.buf.buf_mut.BufMut.chain_mut_eq {Self U : Type} [bytes.buf.buf_mut.BufMut Self]
    [bytes.buf.buf_mut.BufMut U] (self : Self) (next : U) :
    bytes.buf.buf_mut.BufMut.chain_mut self next = pure ⟨self, next⟩ := rfl

/-- `impl<T: BufMut> BufMut for Limit<T>` (limit.rs 59-75). `chunk_mut` indexes the region of
the inner writer with `..end`, `end` the smaller of its length and the limit. -/
instance bytes.buf.limit.Limit.instBufMut {T : Type} [i : bytes.buf.buf_mut.BufMut T] :
    bytes.buf.buf_mut.BufMut (bytes.buf.limit.Limit T) where
  remaining_mut self := do
    let r ← i.remaining_mut self.inner
    pure (if r.val ≤ self.limit.val then r else self.limit)
  chunk_mut self := do
    let (bytes, inner) ← i.chunk_mut self.inner
    let s ← bytes.index 0 (min bytes.len self.limit.val.toNat)
    pure (s, { self with inner := inner })
  advance_mut self cnt := do
    massert (decide (cnt.val ≤ self.limit.val))
    let ((), inner) ← i.advance_mut self.inner cnt
    pure ((), { inner := inner, limit := ⟨self.limit.val - cnt.val⟩ })

/-- `impl<T: BufMut, U: BufMut> BufMut for Chain<T, U>` (chain.rs 191-227). `has_remaining_mut`
of `a` is the provided one of bytes, `remaining_mut() > 0`. -/
instance bytes.buf.chain.Chain.instBufMut {T U : Type} [i : bytes.buf.buf_mut.BufMut T]
    [j : bytes.buf.buf_mut.BufMut U] : bytes.buf.buf_mut.BufMut (bytes.buf.chain.Chain T U) where
  remaining_mut self := do
    let x ← i.remaining_mut self.a
    let y ← j.remaining_mut self.b
    core.num.Usize.saturating_add x y
  chunk_mut self := do
    let r ← i.remaining_mut self.a
    if 0 < r.val then do
      let (s, a) ← i.chunk_mut self.a
      pure (s, { self with a := a })
    else do
      let (s, b) ← j.chunk_mut self.b
      pure (s, { self with b := b })
  advance_mut self cnt := do
    let aRem ← i.remaining_mut self.a
    if aRem.val ≠ 0 then
      if cnt.val ≤ aRem.val then do
        let ((), a) ← i.advance_mut self.a cnt
        pure ((), { self with a := a })
      else do
        let ((), a) ← i.advance_mut self.a aRem
        let ((), b) ← j.advance_mut self.b ⟨cnt.val - aRem.val⟩
        pure ((), { a := a, b := b })
    else do
      let ((), b) ← j.advance_mut self.b cnt
      pure ((), { self with b := b })

/-- `impl<T: BufMut + ?Sized> BufMut for &mut T` (buf_mut.rs 1353-1478, `deref_forward_bufmut!`):
`remaining_mut`, `chunk_mut`, `advance_mut` and `put_slice` are those of `**self`. The macro
does not forward `put_bytes` and `put`, so they are the defaults of bytes over the forwarded
three, whatever `T` overrides. The reference is its referent in Lean: the instance is at `T`.
The `put_u8` to `put_u64` of the macro are `T`'s, and `T`'s are `put_slice` (Std/Bytes.lean). -/
instance (priority := low) bytes.buf.buf_mut.instBufMutRefMut {T : Type} [i : bytes.buf.buf_mut.BufMut T] :
    bytes.buf.buf_mut.BufMut T where
  remaining_mut := i.remaining_mut
  advance_mut := i.advance_mut
  chunk_mut := i.chunk_mut
  put_slice := i.put_slice

/-- Dropping a `Limit` drops its inner writer: it has no `Drop` impl. -/
instance bytes.buf.limit.Limit.instDestruct {T : Type} [core.marker.Destruct T] :
    core.marker.Destruct (bytes.buf.limit.Limit T) where
  drop_glue l := core.mem.drop_glue l.inner

/-- Dropping a `Chain` drops `a`, then `b`, each its own stack entry: it has no `Drop` impl,
so its drop glue drops the fields in order, and `b` still drops after the drop of `a`
panicked (`M.dropParts`). -/
instance bytes.buf.chain.Chain.instDestruct {T U : Type} [core.marker.Destruct T]
    [core.marker.Destruct U] : core.marker.Destruct (bytes.buf.chain.Chain T U) where
  drop_glue c := M.dropParts [core.mem.drop_glue c.a, core.mem.drop_glue c.b]

/-- `bytes::buf::Take`: "A `Buf` adapter which limits the bytes read from an underlying buffer."
The fields of take.rs. -/
structure bytes.buf.take.Take (T : Type) where
  inner : T
  limit : Usize

/-- `Buf::take` (buf_impl.rs 1066): `take::new(self, limit)`, the two fields. -/
def bytes.buf.buf_impl.Buf.take {Self : Type} [bytes.buf.buf_impl.Buf Self] (self : Self)
    (limit : Usize) : M (bytes.buf.take.Take Self) :=
  pure ⟨self, limit⟩

theorem bytes.buf.buf_impl.Buf.take_eq {Self : Type} [bytes.buf.buf_impl.Buf Self] (self : Self)
    (limit : Usize) : bytes.buf.buf_impl.Buf.take self limit = pure ⟨self, limit⟩ := rfl

namespace Commonware.Std

/-- The loop of `Take::chunks_vectored` (take.rs 167-190) over the `cnt` slices the inner
buffer reported in its 16 slots: each slot goes to `dst` whole until the one that reaches the
limit, which goes cut and ends it. `dst[..cnt]` panics when `cnt` passes the length of `dst`.
The pairs of `dst[..cnt]` and the slots end at the shorter. -/
def takeChunksVectored (limit cnt : Nat) (slots dst : Array core.io.io_slice.IoSlice) :
    M (Usize × Array core.io.io_slice.IoSlice) :=
  if dst.size < cnt then M.panic
  else pure (go 0 limit dst (min cnt slots.size))
where
  go (i limit : Nat) (dst : Array core.io.io_slice.IoSlice) :
      Nat → Usize × Array core.io.io_slice.IoSlice
    | 0 => (Commonware.Raw.usize cnt, dst)
    | k + 1 =>
      let s := (slots.getD i ⟨#[]⟩).bytes
      if limit ≤ s.size then (Commonware.Raw.usize (i + 1), dst.set! i ⟨s.extract 0 limit⟩)
      else go (i + 1) (limit - s.size) (dst.set! i ⟨s⟩) k

end Commonware.Std

/-- `impl<T: Buf> Buf for Take<T>` (take.rs 135-190). `chunks_vectored` hands the inner buffer
the first `min(dst.len(), 16)` of 16 empty slots. -/
instance bytes.buf.take.Take.instBuf {T : Type} [i : bytes.buf.buf_impl.Buf T] :
    bytes.buf.buf_impl.Buf (bytes.buf.take.Take T) where
  remaining self := do
    let r ← i.remaining self.inner
    pure (if r.val ≤ self.limit.val then r else self.limit)
  chunk self := do
    let bytes ← i.chunk self.inner
    pure (bytes.extract 0 (min bytes.size self.limit.val.toNat))
  advance self cnt := do
    massert (decide (cnt.val ≤ self.limit.val))
    let ((), inner) ← i.advance self.inner cnt
    pure ((), { inner := inner, limit := ⟨self.limit.val - cnt.val⟩ })
  copy_to_bytes self len := do
    let r ← i.remaining self.inner
    massert (decide (len.val ≤ (if r.val ≤ self.limit.val then r else self.limit).val))
    let (b, inner) ← i.copy_to_bytes self.inner len
    pure (b, { inner := inner, limit := ⟨self.limit.val - len.val⟩ })
  chunks_vectored self dst := do
    if self.limit.val = 0 then pure (⟨0⟩, dst)
    else do
      let k := min dst.size 16
      let (cnt, got) ← i.chunks_vectored self.inner (Array.replicate k ⟨#[]⟩)
      let slots := (Array.range 16).map fun j => if j < k then got.getD j ⟨#[]⟩ else ⟨#[]⟩
      Commonware.Std.takeChunksVectored self.limit.val.toNat cnt.val.toNat slots dst

/-- `impl<T: Buf + ?Sized> Buf for &mut T` (buf_impl.rs 2886, `deref_forward_buf!`): every
method of the class is that of `**self`. The reference is its referent in Lean: the instance
is at `T`. -/
instance (priority := low) bytes.buf.buf_impl.instBufRefMut {T : Type}
    [i : bytes.buf.buf_impl.Buf T] : bytes.buf.buf_impl.Buf T where
  remaining := i.remaining
  has_remaining := i.has_remaining
  chunk := i.chunk
  chunks_vectored := i.chunks_vectored
  advance := i.advance
  try_copy_to_slice := i.try_copy_to_slice
  copy_to_slice := i.copy_to_slice
  copy_to_bytes := i.copy_to_bytes

/-- Dropping a `Take` drops its inner buffer: it has no `Drop` impl. -/
instance bytes.buf.take.Take.instDestruct {T : Type} [core.marker.Destruct T] :
    core.marker.Destruct (bytes.buf.take.Take T) where
  drop_glue t := core.mem.drop_glue t.inner
