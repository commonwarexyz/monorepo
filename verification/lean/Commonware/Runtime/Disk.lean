import Commonware.Core.SorryGuard
/-!
# Disk state

Pure data for the storage model. A blob is a file object: durable bytes plus the log of
mutations that completed after the last completed sync.

```text
 Disk.files   index = handle id
 +---------------------------------------------------------------------------+
 | File 0: name = some p/a  durable = [..]  log = [w, r, w]  settled    held  |
 | File 1: name = none      durable = [..]  log = []         settled  (removed)|
 | File 2: name = none      durable = [..]  log = []         unsettled p/b     |
 +---------------------------------------------------------------------------+
 Disk.parts   the partitions that exist in this run
 visible bytes = durable with the whole log applied
```

`durable` is a guaranteed baseline: every crash state holds it. The log is uncertainty: a
crash keeps any part of it. The model does not say which logged bytes an implementation has
already written back.

This file has no dependency on the monad. The crash semantics are in
`Commonware/Runtime/Crash.lean` and `Commonware/Runtime/DiskCrash.lean`.
-/

namespace Commonware.Runtime

/-- Blob contents and write payloads. Equal to `Array U8` in extracted code. -/
abbrev Bytes := Array UInt8

/-- The name of a blob: a partition and a name inside it. -/
structure BlobName where
  partition : String
  name : Bytes
  deriving DecidableEq, Repr, Inhabited

/--
A mutation that completed and that no completed sync covers.

`synced` marks a write issued with `WriteOptions::SYNC`. Contract: "Durably persist the
submitted bytes before returning."
-/
inductive Mutation where
  | write (offset : Nat) (bytes : Bytes) (synced : Bool)
  | resize (len : Nat)
  deriving DecidableEq, Repr, Inhabited

/--
What a crash does to the directory entry of a blob object.

Contract of `Storage::open_versioned`: "An Ok result indicates the blob is durably created (or
already exists)." Contract of `Storage::remove`: "An Ok result indicates the blob is durably
removed." An open or remove that did not return Ok promises neither. The backends unlink and
create before the directory sync (`tokio/mod.rs` remove, `iouring.rs` remove), so the entry this
run sees and the durable entry can differ until a later Ok or a crash settles it.
-/
inductive Link where
  /-- The entry is durable as this run sees it: a linked name survives, no name stays gone. -/
  | settled
  /-- A crash leaves the object linked under `name` or not at all. -/
  | unsettled (name : BlobName)
  deriving DecidableEq, Repr, Inhabited

/--
The open of this run that owns a blob object.

Contract of `Storage::open_versioned`: "An otherwise valid open returns `Error::BlobAlreadyOpen`
if a handle from an earlier open of the blob is still alive and the blob has not been removed
since."
-/
inductive Lease where
  /-- No open of this run returned the object. No handle to it is valid. -/
  | absent
  /-- A handle of an open of this run is alive. -/
  | held
  /-- The last handle was dropped. Requests issued through it may still complete. -/
  | released
  deriving DecidableEq, Repr, Inhabited

/--
One blob object.

- `name` is the name this run sees. It is `none` once the blob is unlinked. Open handles keep
  reading the object.
- `version` is the committed blob version. It is `none` for a linked name whose creation never
  completed: `header.rs` resolve treats a short or torn header as new.
- `durable` survives every crash.
- `log` holds the mutations since the last completed sync, oldest first.
- `base` counts the mutations already folded into `durable`. Mutation number `base + i` is
  `log[i]`. A pending sync stores such a number.
- `link` says what a crash does to the directory entry.
- `tentative` marks a version written by an open that did not return Ok. A crash may leave the
  name without it.
- `lease` is the open of this run that owns the object.
-/
structure File where
  name : Option BlobName
  version : Option Nat
  durable : Bytes
  log : List Mutation
  base : Nat
  link : Link
  tentative : Bool
  lease : Lease
  deriving DecidableEq, Repr, Inhabited

/--
Every blob object of this run and the partitions that exist. A handle is an index into `files`.
A partition with a linked blob exists whether or not `parts` lists it.
-/
structure Disk where
  files : List File
  parts : List String
  deriving DecidableEq, Repr, Inhabited

/-- The disk with no blobs and no partitions. -/
def Disk.empty : Disk := ⟨[], []⟩

/-! ## Byte-level effects of mutations

Positions past the end of a byte array read as zero through `getD _ 0`. With that convention
each operation has a closed pointwise form, see `getD_writeMasked` and `getD_applyResize`.
-/

/-- One past the largest index below `n` that `keep` selects, or 0 when it selects none. -/
def keptEnd (keep : Nat → Bool) : Nat → Nat
  | 0 => 0
  | n + 1 => if keep n then n + 1 else keptEnd keep n

/-- The end of the range a write of `n` bytes at `off` covers. An empty write covers nothing. -/
def writeEnd (off n : Nat) : Nat := if n = 0 then 0 else off + n

/--
Length after a write of `n` bytes at `off` of which only the positions selected by `keep`
landed. The blob never shrinks. It reaches at least the last landed byte and at most the end
of the write. `tail` picks the length in between.
-/
def writeMaskedSize (size off n : Nat) (keep : Nat → Bool) (tail : Nat) : Nat :=
  max size
    (min (writeEnd off n) (max (if keptEnd keep n = 0 then 0 else off + keptEnd keep n) tail))

/--
Contents after a write of `bytes` at `off` of which only the positions selected by `keep`
landed. Other positions keep their value. New positions that received no byte are zero.
-/
def writeMasked (c : Bytes) (off : Nat) (bytes : Bytes) (keep : Nat → Bool) (tail : Nat) :
    Bytes :=
  Array.ofFn (n := writeMaskedSize c.size off bytes.size keep tail) fun i =>
    if off ≤ i.val ∧ i.val < off + bytes.size ∧ keep (i.val - off) = true then
      bytes.getD (i.val - off) 0
    else c.getD i.val 0

/--
Contents after a complete write. Contract of `Blob::write_at`: "Write every remaining byte in
`bufs` to the blob at `offset`." A write past the end extends the blob and zero-fills the gap.
-/
def applyWrite (c : Bytes) (off : Nat) (bytes : Bytes) : Bytes :=
  writeMasked c off bytes (fun _ => true) 0

/--
Contents after a resize. Contract of `Blob::resize`: "If the length is greater than the
current length, the blob is extended with zeros. If the length is less than the current length,
the blob is resized."
-/
def applyResize (c : Bytes) (len : Nat) : Bytes :=
  Array.ofFn (n := len) fun i => c.getD i.val 0

/-- Contents after one completed mutation. -/
def Mutation.apply (c : Bytes) : Mutation → Bytes
  | .write off bytes _ => applyWrite c off bytes
  | .resize len => applyResize c len

/-- Contents after a sequence of completed mutations, oldest first. -/
def applyLog (c : Bytes) (log : List Mutation) : Bytes := log.foldl Mutation.apply c

/--
What a read observes. Contract of `Blob`: "A read observes every write and resize that
completed before the read began."
-/
def File.visible (f : File) : Bytes := applyLog f.durable f.log

end Commonware.Runtime
