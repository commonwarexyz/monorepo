import Commonware.Proofs.Interface.BufSpec

/-!
# The interface of the buffer types IoBuf and IoBufs

What a caller of `IoBuf` and `IoBufs` may rely on, stated over their public functions and
the bytes those return (`Interface/BufSpec.lean`). The buffers a caller holds stand for byte
strings through `Own`, a field of `Spec`: a statement that uses `Own` cannot look inside a
buffer, so a refactor of the buffer types changes the instance, not the statements. The
instance at the generated functions is `Interface/BufReal.lean`.

```text
 held buffers   Own [b1 x1, b2 x2, ...]: the caller holds these buffers together, each
                standing for its bytes, each list fewer than 2^63 bytes. Each shows them:
                AsRef<[u8]> of an IoBuf, IoBufs::coalesce then AsRef<[u8]> of a list
                return them (own_shows). Nothing held: Own [] (own_nil). The order does
                not matter (own_perm)
 IoBuf
   copy_from_slice d   a new buffer for d
   len                 returns |x|, nothing changed
   slice i..j          i <= j <= |x|: a new buffer for x[i..j], the sliced one kept
   Drop                the buffer is gone
 IoBufs
   Default             a list for no byte
   From<IoBuf>         a list for the bytes of the buffer, which it takes
   append c            the list stands for x ++ y, c is taken
   len                 returns |x|, the list kept
   Drop                the list is gone
 every call            every other held buffer still stands for its bytes
```

A crash is allowed only of `slice`: its least member is the abort of the reference count of
the block when more than `isize::MAX` handles share it. Every other call returns: no
error, panic, crash or divergence in the scope of its clause.
-/

namespace Commonware.Proofs.Interface.Buf

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

-- No size lemmas: they would read the representation of the buffer types.
set_option genSizeOfSpec false in
/-- A buffer a caller holds, with the bytes it stands for. -/
inductive Held where
  | buf (b : IoBuf) (x : Array U8)
  | bufs (b : IoBufs) (x : Array U8)

/-- What a held buffer shows through its public functions: its bytes. -/
def Held.Shows : Held → World → Prop
  | .buf b x, w => HoldsBuf b x w
  | .bufs b x, w => Holds b x w

set_option genSizeOfSpec false in
/-- The public functions the interface states. -/
structure Ops where
  /-- `IoBuf::copy_from_slice`. -/
  copyFromSlice : Array U8 → M IoBuf
  /-- `IoBuf::len`. -/
  len : IoBuf → M Usize
  /-- `IoBuf::slice` of a range `i..j`. -/
  slice : IoBuf → core.ops.range.Range Usize → M IoBuf
  /-- `Drop for IoBuf`. -/
  dropBuf : IoBuf → M Unit
  /-- `Default for IoBufs`. -/
  empty : M IoBufs
  /-- `From<IoBuf> for IoBufs`. -/
  fromBuf : IoBuf → M IoBufs
  /-- `IoBufs::append`. -/
  append : IoBufs → IoBuf → M (Unit × IoBufs)
  /-- `IoBufs::len`. -/
  bufsLen : IoBufs → M Usize
  /-- `Drop for IoBufs`. -/
  dropBufs : IoBufs → M Unit

/--
What a caller of the buffer types with public functions `ops` may rely on. `Own hs w`: the
caller holds the buffers of `hs` together in world `w`, each standing for its bytes. Opaque to
every statement. Every field after it is a clause.
-/
structure Spec (ops : Ops) where
  Own : List Held → World → Prop
  /-- Every held buffer shows its bytes through its public functions. -/
  own_shows : ∀ hs w h, Own hs w → h ∈ hs → h.Shows w
  /-- The order of the held buffers does not matter. -/
  own_perm : ∀ hs hs' w, Own hs w → hs.Perm hs' → Own hs' w
  /-- A caller that holds nothing holds it in every world. -/
  own_nil : ∀ w, Own [] w
  /-- `IoBuf::copy_from_slice` of fewer than `2 ^ 63` bytes, as every Rust slice: "Create a
  buffer by copying data from a slice." A new buffer for the bytes. -/
  copy_spec : ∀ hs w d, Own hs w → d.size < 2 ^ 63 →
    wp (ops.copyFromSlice d) { ok := fun b w' => Own (.buf b d :: hs) w' } w
  /-- `IoBuf::len`: "Number of bytes remaining in the buffer." No effect. -/
  len_spec : ∀ hs w b x, Own (.buf b x :: hs) w → ∃ n, ops.len b = pure n ∧ n.val.toNat = x.size
  /-- `IoBuf::slice` of `i..j` inside the bytes: "Returns a slice of self for the provided range
  (zero-copy)." A new buffer for the bytes
  `[i, j)`, the sliced buffer kept. A crash: the reference count of the block would pass
  `isize::MAX`. -/
  slice_spec : ∀ hs w b x (i j : Usize), Own (.buf b x :: hs) w → i.val.toNat ≤ j.val.toNat →
    j.val.toNat ≤ x.size →
    wp (ops.slice b ⟨i, j⟩)
      { ok := fun c w' => Own (.buf c (x.extract i.val.toNat j.val.toNat) :: .buf b x :: hs) w'
        crash := fun _ => True } w
  /-- `Drop for IoBuf`: the others are kept. -/
  dropBuf_spec : ∀ hs w b x, Own (.buf b x :: hs) w →
    wp (ops.dropBuf b) { ok := fun _ w' => Own hs w' } w
  /-- `Default for IoBufs`: a list for no byte. -/
  empty_spec : ∀ hs w, Own hs w → wp ops.empty { ok := fun y w' => Own (.bufs y #[] :: hs) w' } w
  /-- `From<IoBuf> for IoBufs`: a list for the bytes of the buffer, which it takes. -/
  fromBuf_spec : ∀ hs w b x, Own (.buf b x :: hs) w →
    wp (ops.fromBuf b) { ok := fun y w' => Own (.bufs y x :: hs) w' } w
  /-- `IoBufs::append` of a buffer, below `2 ^ 63` bytes in all: "Append a buffer to the back."
  The list stands for its bytes and then those of the buffer, which it takes. -/
  append_spec : ∀ hs w b c x y, Own (.bufs b x :: .buf c y :: hs) w → x.size + y.size < 2 ^ 63 →
    wp (ops.append b c) { ok := fun r w' => Own (.bufs r.2 (x ++ y) :: hs) w' } w
  /-- `IoBufs::len`: "Number of bytes remaining across all buffers." The list is kept. -/
  bufsLen_spec : ∀ hs w b x, Own (.bufs b x :: hs) w →
    wp (ops.bufsLen b) { ok := fun n w' => n.val.toNat = x.size ∧ Own (.bufs b x :: hs) w' } w
  /-- `Drop for IoBufs`: the others are kept. -/
  dropBufs_spec : ∀ hs w b x, Own (.bufs b x :: hs) w →
    wp (ops.dropBufs b) { ok := fun _ w' => Own hs w' } w

end Commonware.Proofs.Interface.Buf
