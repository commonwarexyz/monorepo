import Commonware.Std.Bytes
import Commonware.Std.WriteBack
import Commonware.Core.Unwind

/-!
# `impl BufMut for Vec<u8>`

bytes 1.12.1 src/buf/buf_mut.rs 1599-1667. A vector is its bytes (`alloc.vec.Vec U8` is
`Array U8`): it holds no capacity in the model (Std/WriteBack.lean), so its growth panics where
`Vec::reserve` does under the trust page's Allocation assumption, when the length plus the
request passes `isize::MAX` bytes.

```text
 Rust                        Lean
 remaining_mut               isize::MAX - len
 put_slice(src)              extend_from_slice: reserve(src.len()), then the bytes
 put_bytes(val, cnt)         resize(len.saturating_add(cnt), val): reserve, then cnt copies
 put(src)                    reserve(src.remaining()), then while src.has_remaining(): its
                             chunk appended, src advanced past it; then src drops. put owns
                             src, so a panic before that drop drops src while it unwinds
 put_u8 .. put_u64           put_slice of the bytes (the provided methods of bytes)
 chunk_mut, advance_mut      a region of memory the value has none of: the extractor refuses
                             them and the adapters over a Vec (raw_bytes.rs value_region), and
                             their fields are M.ub, which no generated code reaches
```
-/

namespace Commonware.Std.VecBufMut

open Commonware.Raw

/-- The bytes of `v` after `v.reserve(additional)` of `Vec<u8>`: a panic ("capacity overflow")
where the length plus `additional` passes `isize::MAX` bytes (`Vec::reserve`, Std/WriteBack.lean),
else nothing changes in the model. -/
def reserve (v : alloc.vec.Vec U8 alloc.alloc.Global) (additional : Nat) : M Unit :=
  if 2 ^ 63 ≤ v.size + additional then M.panic else pure ()

/-- `Vec::<u8>::extend_from_slice(src)`, the `put_slice` of `Vec<u8>`: `reserve(src.len())`, then
the bytes. -/
def extendFromSlice (self : alloc.vec.Vec U8 alloc.alloc.Global) (src : Array U8) :
    M (Unit × alloc.vec.Vec U8 alloc.alloc.Global) := do
  reserve self src.size
  pure ((), self ++ src)

/-- The `put_bytes` of `Vec<u8>`: `resize(len.saturating_add(cnt), val)`, which reserves the
`cnt` bytes, then writes them. A sum past `usize::MAX` saturates and the reserve panics. -/
def putBytes (self : alloc.vec.Vec U8 alloc.alloc.Global) (val : U8) (cnt : Usize) :
    M (Unit × alloc.vec.Vec U8 alloc.alloc.Global) := do
  reserve self cnt.val.toNat
  pure ((), self ++ Array.replicate cnt.val.toNat val)

/-- The `put` of `Vec<u8>`, which replaces the provided one: `reserve(src.remaining())`, then
chunk after chunk of `src`, each appended and `src` advanced past it, then the drop of `src`.
Each call before that drop runs under the drop of `src` as it is there. -/
def put {T : Type} [bytes.buf.buf_impl.Buf T] [core.marker.Destruct T]
    (self : alloc.vec.Vec U8 alloc.alloc.Global) (src : T) :
    M (Unit × alloc.vec.Vec U8 alloc.alloc.Global) := do
  M.unwinding [core.mem.drop_glue src] (do
    let n ← bytes.buf.buf_impl.Buf.remaining src
    reserve self n.val.toNat)
  let (self, src) ← rustLoop (S := alloc.vec.Vec U8 alloc.alloc.Global × T)
    (R := alloc.vec.Vec U8 alloc.alloc.Global × T) (fun s => do
      let (self, src) := s
      M.unwinding [core.mem.drop_glue src] (do
        if !(← bytes.buf.buf_impl.Buf.has_remaining src) then pure (.inr (self, src))
        else do
          let c ← bytes.buf.buf_impl.Buf.chunk src
          let ((), self) ← extendFromSlice self c
          let ((), src) ← bytes.buf.buf_impl.Buf.advance src (usize c.size)
          pure (.inl (self, src)))) (self, src)
  core.mem.drop_glue src
  pure ((), self)

end Commonware.Std.VecBufMut

/-- `unsafe impl BufMut for Vec<u8>` (bytes 1.12.1 buf_mut.rs 1599-1667): see the module doc. -/
instance alloc.vec.instBufMutVecU8 :
    bytes.buf.buf_mut.BufMut (alloc.vec.Vec U8 alloc.alloc.Global) where
  remaining_mut self := pure ⟨UInt64.ofNat (2 ^ 63 - 1 - self.size)⟩
  advance_mut _ _ := M.ub
  chunk_mut _ := M.ub
  put_slice := Commonware.Std.VecBufMut.extendFromSlice
  put_bytes := Commonware.Std.VecBufMut.putBytes
  put := Commonware.Std.VecBufMut.put

theorem alloc.vec.instBufMutVecU8.put_slice_eq (self : alloc.vec.Vec U8 alloc.alloc.Global)
    (src : Array U8) (h : self.size + src.size < 2 ^ 63) :
    bytes.buf.buf_mut.BufMut.put_slice self src = pure ((), self ++ src) := by
  have h' : ¬ 2 ^ 63 ≤ self.size + src.size := by omega
  simp [bytes.buf.buf_mut.BufMut.put_slice, Commonware.Std.VecBufMut.extendFromSlice,
    Commonware.Std.VecBufMut.reserve, h']
