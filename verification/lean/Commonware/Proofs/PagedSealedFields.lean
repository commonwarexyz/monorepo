import Commonware.Extracted.commonware_runtime.Funs

/-!
# The fields of the generated sealed handle, named in one place

Proofs about a sealed read handle read its private fields. This file is the one place where a
new proof meets their names: a refactor that renames a field changes the bodies below, not the
proofs that use them.

```text
 proofs write     this file gives
 x.blobArc        the Arc of the blob the handle reads (SealedInner::blob)
 x.blobId         the id of that blob on the model storage
 x.logicalSize    the number of logical bytes the handle stands for (SealedInner::size)
 r.bufferedN      the bytes a replay buffers from its position (ReplayBuf::remaining)
 r.done           whether a replay read up to its end (Replay::exhausted)
 r.blobId         the id of the blob a replay reads
 r.queue          the batches a replay has in flight (PageReader::inflight)
 r.withDone b     the replay with its exhausted flag set to b
```
-/

namespace commonware_runtime.utils.buffer.paged.sealed

/-- The `Arc` of the blob a sealed handle reads. -/
abbrev Sealed.blobArc {B : Type} (x : Sealed B) : Commonware.Std.Arc B := x.inner.val.blob

/-- The id of the model blob a sealed handle reads. -/
abbrev Sealed.blobId (x : Sealed Commonware.Runtime.Blob) : Nat := x.blobArc.val.id

/-- The number of logical bytes a sealed handle stands for. -/
abbrev Sealed.logicalSize {B : Type} (x : Sealed B) : U64 := x.inner.val.size

end commonware_runtime.utils.buffer.paged.sealed

namespace commonware_runtime.utils.buffer.paged.read

/-- How many bytes a replay buffers from its position on (`ReplayBuf::remaining`). -/
abbrev Replay.bufferedN {B : Type} (r : Replay B) : Nat := r.buffer.remaining.val.toNat

/-- Whether a replay read up to its end (`Replay::exhausted`). -/
abbrev Replay.done {B : Type} (r : Replay B) : Bool := r.exhausted

/-- The id of the model blob a replay reads. -/
abbrev Replay.blobId (r : Replay Commonware.Runtime.Blob) : Nat := r.reader.blob.val.id

/-- The replay with its exhausted flag set to `b`. -/
abbrev Replay.withDone {B : Type} (r : Replay B) (b : Bool) : Replay B := { r with exhausted := b }

/-- The batches a replay has in flight, oldest first (`PageReader::inflight`). -/
abbrev Replay.queue {B : Type} (r : Replay B) := r.reader.inflight

end commonware_runtime.utils.buffer.paged.read
