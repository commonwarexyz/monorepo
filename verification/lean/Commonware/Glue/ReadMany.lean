import Commonware.Glue.Model
import Commonware.Runtime.ReadMany
import Commonware.Std.Handle

/-!
# `Blob::start_read_many` in the types of extracted code

Extracted code calls `Blob::start_read_many(&self, ranges: &[(u64, usize)], options)`, awaits
the future it returns and keeps the `Handle<Vec<IoBufsMut>>`. The model has
`Runtime.Blob.start_read_many`, which takes the ranges as a list of pairs of naturals and
returns a future of `Res (List Bytes)` (`Runtime/ReadMany.lean`). This file is the conversion,
as in `Glue/Model.lean`:

```text
 extracted                         model
 ranges : array of (U64, Usize)    rangesOf ranges: a list of pairs of naturals   (toNat)
 options : ReadOptions             ignored, as for read_at
 Handle (Vec IoBufsMut)            the handle of readsHandleFut fut          (Std/Handle.lean)
 Ok bufs : Vec IoBufsMut           readsRes: one new buffer per range, in range order
 Err e                             ofModel e
```

Each buffer of a reply is new memory (`Buf.readOut`), made when the handle is awaited. The
class instance in `Glue/Instances.lean` is `pure` of `startReadManyAtFut`. The laws are in
`Glue/ReadManyLaws.lean`.
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- The ranges of a batch as the model takes them. -/
def rangesOf (ranges : Array (U64 × Usize)) : List (Nat × Nat) :=
  ranges.toList.map fun r => (r.1.toNat, r.2.val.toNat)

/--
What extracted code receives for the reply of a batch: one new buffer per range, in range
order (`Buf.readOut`), or the error. `Blob::start_read_many`: "Awaiting the handle yields
the bytes of every range, in range order."
-/
def readsRes : Res (List Bytes) → M (RRes (Array commonware_runtime.iobuf.bufs.IoBufsMut))
  | .Ok bs => do
    let ys ← bs.mapM fun bytes => Buf.readOut bytes (readCapacity bytes)
    pure (.Ok ys.toArray)
  | .Err e => pure (.Err (ofModel e))

/-- The future a read handle holds: the handle future of the model, then its reply as
buffers in memory. -/
def readsHandleFut (fut : Future (Res (List Bytes))) :
    Future (RRes (Array commonware_runtime.iobuf.bufs.IoBufsMut)) := do
  let r ← fut
  readsRes r

/-- The handle of the batch with tickets `ts` and start position `k`, as extracted code holds it. -/
def readsHandle (k : Nat) (ts : List Nat) :
    commonware_runtime.utils.handle.Handle (Array commonware_runtime.iobuf.bufs.IoBufsMut) :=
  ⟨readsHandleFut (readsFut k ts)⟩

/-- The reply of one ticket as the reply of a batch of that one range. -/
def oneReply : Res Bytes → Res (List Bytes)
  | .Ok bytes => .Ok [bytes]
  | .Err e => .Err e

/--
The handle of a batch of one range with ticket `t`: it awaits the ticket and returns the one
new buffer. `readsHandle k [t]` is this handle for every `k` (`readsHandle_single`).
-/
def readHandle (t : Nat) :
    commonware_runtime.utils.handle.Handle (Array commonware_runtime.iobuf.bufs.IoBufsMut) :=
  ⟨do
    let r ← awaitBytes t
    readsRes (oneReply r)⟩

/--
The future of `Blob::start_read_many`. Awaiting it issues one read per range and returns the
handle. "Awaiting this future waits until the runtime accepts responsibility for the reads.
They then proceed whether or not the returned `Handle` is polled."
-/
def startReadManyAtFut (b : Blob) (ranges : Array (U64 × Usize)) :
    Future (commonware_runtime.utils.handle.Handle
      (Array commonware_runtime.iobuf.bufs.IoBufsMut)) := do
  let fut ← b.start_read_many (rangesOf ranges)
  pure ⟨readsHandleFut fut⟩

end Commonware.Glue
