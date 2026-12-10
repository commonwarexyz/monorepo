import Commonware.Glue.ErrorConv
import Commonware.Glue.OpLaws
import Commonware.Std.BufferLawsIO

/-!
# The model operations in the types of extracted code

Extracted code calls `Blob::read_at(&self, offset: u64, len: usize, ..)` and awaits the
future it returns. The model has `Runtime.Blob.read_at b (offset len : Nat) : M (Res Bytes)`.
This file is the conversion between the two, one future per trait method:

```text
 extracted argument          model argument          extracted result        model result
 U64, Usize                  Nat (toNat)             IoBufsMut               Bytes (Buf.readOut)
 Array U8, IoBufs bytes      Bytes (same type)       U64 length              Nat (toUInt64)
 WriteOptions SYNC bit       Bool                    BlobVersion             Nat (toUInt16)
 RangeInclusive BlobVersion  vlo vhi : Nat           commonware_runtime.Error  Error (ofModel)
```

Calling a trait method runs nothing. It returns the future, and awaiting the future runs the
model operation. The class instances in `Glue/Instances.lean` are `pure` of these futures.

A read returns a buffer in the memory of the world: `readAtFut` hands the bytes read to
`Buf.readOut` of `Std/BufferLawsIO.lean`, and proofs know its result through the laws of that
file.
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- A result of extracted storage code. -/
abbrev RRes (α : Type) := core.result.Result α commonware_runtime.Error

/-- A model result as extracted code receives it. -/
def resOf {α β : Type} (f : α → β) : Res α → RRes β
  | .Ok a => .Ok (f a)
  | .Err e => .Err (ofModel e)

@[simp] theorem resOf_ok {α β : Type} (f : α → β) (a : α) : resOf f (.Ok a) = .Ok (f a) := rfl
@[simp] theorem resOf_err {α β : Type} (f : α → β) (e : Error) :
    resOf f (.Err e : Res α) = .Err (ofModel e) := rfl

/-- The capacity of the buffer a read returns. The contract fixes it only from below. -/
opaque readCapacity (bytes : Bytes) : Nat

/-- What extracted code receives for the reply of a read: a new buffer of the bytes read
(`Buf.readOut`), or the error. Contract of `Blob::read_at`: "Read exactly `len` bytes at
`offset`." -/
def readRes : Res Bytes → M (RRes commonware_runtime.iobuf.bufs.IoBufsMut)
  | .Ok bytes => do
    let y ← Buf.readOut bytes (readCapacity bytes)
    pure (.Ok y)
  | .Err e => pure (.Err (ofModel e))

/-- The future of `Blob::read_at`: the read, then its reply as a buffer in memory. -/
def readAtFut (b : Blob) (offset : U64) (len : Usize) :
    Future (RRes commonware_runtime.iobuf.bufs.IoBufsMut) := do
  let r ← b.read_at offset.toNat len.val.toNat
  readRes r

/--
The bytes of an Ok read, which `readRes` makes a buffer of, are fewer than 2^63. Premise: the
completion of the read replied Ok with `data`.
-/
theorem completion_read_size_lt {w : World} {id off len : Nat} {data : Bytes}
    (h : (w.completion (.read id off len)).1 = .bytes (.Ok data)) : data.size < 2 ^ 63 :=
  (read_ok_size (d' := (w.completion (.read id off len)).2.1)
    (used := (w.completion (.read id off len)).2.2) (by
      show (w.completion (.read id off len)) = _
      rw [← h])).2

/-- The future of `Blob::write_at`. `sync` is the SYNC bit of the write options. -/
def writeFut (b : Blob) (offset : U64) (bytes : Array U8) (sync : Bool) : Future (RRes Unit) := do
  let r ← b.write_at offset.toNat bytes sync
  pure (resOf id r)

/-- The future of `Blob::resize`. -/
def resizeFut (b : Blob) (len : U64) : Future (RRes Unit) := do
  let r ← b.resize len.toNat
  pure (resOf id r)

/-- The future of `Blob::sync`. -/
def syncFut (b : Blob) : Future (RRes Unit) := do
  let r ← b.sync
  pure (resOf id r)

/-- The future a sync handle holds: it awaits the ticket of the accepted sync. -/
def syncHandleFut (ticket : Future (Res Unit)) : Future (RRes Unit) := do
  let r ← ticket
  pure (resOf id r)

/-- The handle, length and version of an open as extracted code receives them. -/
def openedOf (x : Blob × Nat × Nat) : Blob × U64 × commonware_runtime.BlobVersion :=
  (x.1, x.2.1.toUInt64, ⟨x.2.2.toUInt16⟩)

/--
The future of `Storage::open_versioned`. "`versions` must be non-empty": an exhausted or
reversed range panics.
-/
def openVersionedFut (s : Storage) (partition : String) (name : Array U8)
    (versions : core.ops.range.RangeInclusive commonware_runtime.BlobVersion) :
    Future (RRes (Blob × U64 × commonware_runtime.BlobVersion)) := do
  if versions.exhausted then M.panic
  else
    let r ← s.open_versioned partition name versions.start._0.toNat versions.end._0.toNat
    pure (resOf openedOf r)

/-- The future of `Storage::open`: the default version is the only one allowed. -/
def openFut (s : Storage) (partition : String) (name : Array U8) : Future (RRes (Blob × U64)) := do
  let r ← s.open partition name
  pure (resOf (fun x => (x.1, x.2.toUInt64)) r)

/-- The future of `Storage::remove`. -/
def removeFut (s : Storage) (partition : String) (name : Option (Array U8)) :
    Future (RRes Unit) := do
  let r ← s.remove partition name
  pure (resOf id r)

/-- The future of `Storage::scan`. The names come back as a vector. -/
def scanFut (s : Storage) (partition : String) : Future (RRes (Array (Array U8))) := do
  let r ← s.scan partition
  pure (resOf List.toArray r)

end Commonware.Glue
