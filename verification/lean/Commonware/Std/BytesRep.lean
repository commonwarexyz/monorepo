import Commonware.Core.RawUninit

/-!
# What a `bytes::Bytes` stores

The representation of `bytes::Bytes` over raw memory, with `Bytes::new` and the view of a
vector's buffer that `From<Vec<u8>>` makes. It lies below `Std/Bytes.lean`, so that the `Buf`
class there can name them. `Std/BytesRaw.lean` gives the other operations and their meaning.
-/

namespace Commonware.RawBytes

open Commonware Commonware.Raw Commonware.Sync

/-- What keeps the bytes of a `Bytes` alive. See the docs of `Std/BytesRaw.lean`. -/
inductive Kind where
  | static
  | heap (base : Ptr) (layout : Layout) (count : Atomic Usize)
  | owner (tag : Nat) (value : Val) (count : Atomic Usize)
  deriving DecidableEq, Repr, Inhabited

/-- `bytes::Bytes`: the first byte, the length and the kind of storage. -/
structure Bytes where
  ptr : Ptr
  len : Nat
  kind : Kind
  deriving DecidableEq, Repr, Inhabited

namespace Bytes

/-- `Bytes::new`: `from_static` of an empty slice. -/
def new : Bytes := ⟨Ptr.dangling 1, 0, .static⟩

/--
`From<Vec<u8>>` of a vector of capacity `cap` that holds `v` (bytes 1.12.1, bytes.rs
947-1013). A vector without capacity owns no buffer and gives `Bytes::new`. Any other vector
gives the view of its `v.size` bytes at the start of its buffer, counted from 1, whose last
drop frees the buffer with `Layout(cap, 1)`.

```text
 len = cap = 0    into_boxed_slice is empty            Bytes::new
 len = cap > 0    the boxed slice, promotable vtable   view (buffer, len), count 1
 len < cap        Shared { buf, cap, ref_cnt: 1 }      view (buffer, len), count 1, also at len 0
```

`bytes` counts a promotable buffer only from its first clone. Both forms free the buffer at
the last drop, and the count is private to the `Bytes` and its clones. A capacity below the
length or above `isize::MAX` names no vector, and `adoptVec` is undefined there.
-/
def fromVecCap (v : Array U8) (cap : Nat) : M Bytes := do
  if v.size = 0 ∧ cap = 0 then pure new
  else
    let p ← adoptVec v cap
    let c ← Atomic.new (⟨1⟩ : Usize)
    pure ⟨p, v.size, .heap p ⟨cap, 1⟩ c⟩

end Bytes

end Commonware.RawBytes
