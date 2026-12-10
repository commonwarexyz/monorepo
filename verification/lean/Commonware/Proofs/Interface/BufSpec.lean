import Commonware.Extracted.commonware_runtime.Funs

/-!
# The bytes a buffer holds, through its public functions

A statement of the interface layer that hands a buffer to a caller, or takes one from it, names
the buffer's bytes through the buffer's own public functions: what any caller of the buffer can
observe, never its fields. The observation of each type:

```text
 type        the bytes it holds in world w                       public functions it runs
 IoBuf       what AsRef<[u8]> returns                            as_ref
 IoBufMut    what AsRef<[u8]> returns                            as_ref
 IoBufs      what AsRef<[u8]> returns of the IoBuf that          IoBufs::coalesce, as_ref
             IoBufs::coalesce returns
 IoBufsMut   what AsRef<[u8]> returns of the IoBufMut that       IoBufsMut::coalesce, as_ref
             IoBufsMut::coalesce returns
```

A chunk list is observed whole: `IoBufs::coalesce` is documented as "Coalesce all remaining
bytes into a single contiguous IoBuf", zero-copy when the list has one chunk. It takes the list
by value, so the observation says what a caller that coalesced the list in `w` would read. It is
a definition of what the list holds, not a call the code makes.

A world fixes the outcome of every call (the oracle is part of the world), so a buffer holds at
most one byte string in a world (`holds_unique`). A buffer whose observation does not return
holds none: `coalesce` of a list of `2 ^ 63` bytes or more panics in `IoBufMut::with_capacity`.
-/

namespace Commonware.Proofs.Interface.Buf

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- The `IoBuf` `b` holds the bytes `x` in world `w`: `AsRef<[u8]>` of `b` returns `x`. -/
def HoldsBuf (b : IoBuf) (x : Array U8) (w : World) : Prop :=
  wp (IoBuf.AsRef_Slice.as_ref b) { ok := fun r _ => r = x } w

/-- The `IoBufMut` `b` holds the bytes `x` in world `w`: `AsRef<[u8]>` of `b` returns `x`. -/
def HoldsMut (b : IoBufMut) (x : Array U8) (w : World) : Prop :=
  wp (IoBufMut.AsRef_Slice.as_ref b) { ok := fun r _ => r = x } w

/-- The chunk list `b` holds the bytes `x` in world `w`: `IoBufs::coalesce` of `b`, then
`AsRef<[u8]>` of the `IoBuf` it returns, returns `x`. -/
def Holds (b : IoBufs) (x : Array U8) (w : World) : Prop :=
  wp (IoBufs.coalesce b >>= IoBuf.AsRef_Slice.as_ref) { ok := fun r _ => r = x } w

/-- The chunk list `b` holds the bytes `x` in world `w`: `IoBufsMut::coalesce` of `b`, then
`AsRef<[u8]>` of the `IoBufMut` it returns, returns `x`. -/
def HoldsMuts (b : IoBufsMut) (x : Array U8) (w : World) : Prop :=
  wp (IoBufsMut.coalesce b >>= IoBufMut.AsRef_Slice.as_ref) { ok := fun r _ => r = x } w

/-- An observation that returns, returns one value in a world. -/
theorem wp_ok_unique {α : Type} {m : M α} {x y : α} {w : World}
    (hx : wp m { ok := fun r _ => r = x } w) (hy : wp m { ok := fun r _ => r = y } w) :
    x = y := by
  unfold wp at hx hy
  cases h : m.result w with
  | ok r w' =>
    rw [h] at hx hy
    exact hx.symm.trans hy
  | _ => rw [h] at hx; exact hx.elim

/-- A chunk list holds at most one byte string in a world. -/
theorem holds_unique {b : IoBufs} {x y : Array U8} {w : World} (hx : Holds b x w)
    (hy : Holds b y w) : x = y :=
  wp_ok_unique hx hy

/-- A chunk list of `IoBufMut` holds at most one byte string in a world. -/
theorem holdsMuts_unique {b : IoBufsMut} {x y : Array U8} {w : World} (hx : HoldsMuts b x w)
    (hy : HoldsMuts b y w) : x = y :=
  wp_ok_unique hx hy

/-- An `IoBuf` holds at most one byte string in a world. -/
theorem holdsBuf_unique {b : IoBuf} {x y : Array U8} {w : World} (hx : HoldsBuf b x w)
    (hy : HoldsBuf b y w) : x = y :=
  wp_ok_unique hx hy

/-- An `IoBufMut` holds at most one byte string in a world. -/
theorem holdsMut_unique {b : IoBufMut} {x y : Array U8} {w : World} (hx : HoldsMut b x w)
    (hy : HoldsMut b y w) : x = y :=
  wp_ok_unique hx hy

end Commonware.Proofs.Interface.Buf
