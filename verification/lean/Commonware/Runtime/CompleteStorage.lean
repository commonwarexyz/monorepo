import Commonware.Runtime.CompleteBlob
import Commonware.Runtime.ErrorProjection

/-!
# Completion of storage requests

```text
 open, name free            a new blob, durably linked, with a version of this call's range
 open, name without version the same: an interrupted creation is completed by this call
 open, known blob           version check, lease check, then the log is cut and made durable
 open, fate = some c        the name is created or not, with or without a version, unsettled
 remove                     names durably unlinked, objects stay for open handles
 remove, fate = some c      names unlinked or not, unsettled
 scan                       the names this run sees, in any order
 names the storage refuses  the error of the name rule, no change (open, remove, scan)
```

A namespace change of a request that did not return Ok is visible at once and stays unsettled:
`Link.unsettled`. A later open or remove of the same name that returns Ok settles it, and so
does a crash.
-/

namespace Commonware.Runtime

/-- A blob object that an open creates. -/
def File.fresh (key : BlobName) (version : Option Nat) (link : Link) (tentative : Bool)
    (lease : Lease) : File :=
  { name := some key, version := version, durable := #[], log := [], base := 0, link := link,
    tentative := tentative, lease := lease }

/--
The reply to names the storage refuses, in the order of `storage/mod.rs` validate_names, the
first statement of open, remove and scan on every backend: `partitionNameInvalid` for a
partition name with characters the contract does not allow (`validPartition`), else Rust's
`Error::Io` for a name beyond the limits (`namesFit`), which the model has as the injected
error of its code (`Error.ofRust`).
-/
def nameError (partition : String) : Error :=
  if validPartition partition then .injected RustError.io.code else .partitionNameInvalid

/-- Every unlinked object that a crash could link under `key` is gone for good. -/
def Disk.claim (d : Disk) (key : BlobName) : Disk :=
  d.mapFiles fun f => if f.name.isNone && f.link == .unsettled key then { f with link := .settled }
    else f

/--
What an open that did not return Ok may leave, and the answers that took.

The filesystem backends create the partition directory, then the file, then sync the
directories, then write the header (`tokio/mod.rs` and `iouring.rs` open_versioned). A failure
or a crash can stop after each step. Answer 0 picks the step for a free name: 0 nothing, 1 the
partition, 2 the name without a version, 3 or more the name with a version of this call's
range that answer 1 picks. For a name without a version: 0 nothing, else a version. A known
blob is left as it is. Names the storage refuses change nothing: every backend checks them
first.
-/
def Disk.failOpen (partition : String) (name : Bytes) (vlo vhi : Nat) (choice : Nat → Nat)
    (d : Disk) : Disk × Nat :=
  let key : BlobName := ⟨partition, name⟩
  let version := vlo + choice 1 % (vhi - vlo + 1)
  if !validPartition partition || !namesFit partition (some name) || vhi < vlo then (d, 0)
  else
    match d.find key with
    | none =>
      match choice 0 with
      | 0 => (d, 1)
      | 1 => (d.addPart partition, 1)
      | 2 => ((d.addPart partition).addFile (.fresh key none (.unsettled key) false .absent), 1)
      | _ =>
        ((d.addPart partition).addFile
          (.fresh key (some version) (.unsettled key) true .absent), 2)
    | some (id, f) =>
      if f.version.isNone then
        if choice 0 = 0 then (d, 1)
        else (d.setFile id { f with version := some version, tentative := true }, 2)
      else (d, 0)

/--
`Storage::open_versioned`: "Open an existing blob in a given partition or create a new one,
returning the blob and its length." The reply holds the handle, the length and the version.

Without an injected failure, in this order:
- `nameError` for names the storage refuses (`storage/mod.rs` validate_names, first statement
  of every backend): `partitionNameInvalid` for an invalid partition name, else Rust's
  `Error::Io` for a partition name over 255 bytes, an empty blob name or one over 127 bytes:
  "An open, remove, or scan given an empty blob name or a name beyond these limits returns
  [Error::Io] with [std::io::ErrorKind::InvalidInput] before changing the namespace".
- A free name, or a name without a committed version: "An Ok result indicates the blob is
  durably created". The docs do not say which version a new blob gets, so answer 0 picks one
  in `[vlo, vhi]`. `header.rs` create stamps the highest.
- `blobVersionMismatch`: "If the blob's version is not in `versions`".
- `blobAlreadyOpen`: "if a handle from an earlier open of the blob is still alive and the blob
  has not been removed since". Both backends check the version first (`tokio/mod.rs`
  resolve_header before `pending.admit`, `memory/open.rs` inner open first).
- Otherwise the blob is reopened: "Opening waits for outstanding operations from the previous
  open to finish and ensures that any data readable when it returns is crash-durable." Answers
  `2 i` and `2 i + 1` cut log entry `i`, see `File.reopen`. The interpreter completes every
  request that `Disk.drains` selects first. If one is still in `inflight` the open cannot
  return Ok yet and the model lets it fail with `injected 0`.

An Ok settles the name: no other object can get it in a crash.

`versions` must be non-empty. Rust panics in `header.rs` create for an empty range. The
interpreter must not issue such a request. The model answers `injected 0`.
-/
def Disk.completeOpen (partition : String) (name : Bytes) (vlo vhi : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) (d : Disk) : Reply × Disk × Nat :=
  let key : BlobName := ⟨partition, name⟩
  let version := vlo + choice 0 % (vhi - vlo + 1)
  match fate with
  | some c =>
    let (d', used) := d.failOpen partition name vlo vhi choice
    (.opened (.Err (.injected c)), d', used)
  | none =>
    if !validPartition partition || !namesFit partition (some name) then
      (.opened (.Err (nameError partition)), d, 0)
    else
      match d.find key with
      | none =>
        if vhi < vlo then (.opened (.Err (.injected 0)), d, 0)
        else
          (.opened (.Ok (⟨d.files.length⟩, 0, version)),
            ((d.claim key).addPart partition).addFile
              (.fresh key (some version) .settled false .held), 1)
      | some (id, f) =>
        match f.version with
        | none =>
          if vhi < vlo then (.opened (.Err (.injected 0)), d, 0)
          else
            (.opened (.Ok (⟨id⟩, 0, version)),
              ((d.claim key).addPart partition).setFile id
                (.fresh key (some version) .settled false .held), 1)
        | some v =>
          if v < vlo ∨ vhi < v then (.opened (.Err .blobVersionMismatch), d, 0)
          else if f.lease = .held then (.opened (.Err .blobAlreadyOpen), d, 0)
          else if inflight.any (fun r => r.blob? == some id) then
            (.opened (.Err (.injected 0)), d, 0)
          else
            let g := f.reopen (choiceCuts choice 0)
            (.opened (.Ok (⟨id⟩, g.durable.size, v)), (d.claim key).setFile id g,
              2 * f.log.length)

/-- The names a remove works on: one blob, or the whole partition when `name` is `none`. -/
def removeTarget (partition : String) (name : Option Bytes) : BlobName → Bool := fun n =>
  n.partition == partition &&
    (match name with
    | some nm => n.name == nm
    | none => true)

/-- Unlink, without durability, every selected file whose index `pick` selects. -/
def Disk.ghostFiles (d : Disk) (target : BlobName → Bool) (pick : Nat → Bool) : Disk :=
  { d with files := d.files.mapIdx fun i f => if pick i then f.ghost target else f }

/--
`Storage::remove`: "Remove a blob from a given partition. If no `name` is provided, the entire
partition is removed. An Ok result indicates the blob is durably removed."

"Removal unlinks the blob's name but does not invalidate previously opened handles": the file
object stays in the disk without a name, with its lease.

Without an injected failure:
- `nameError` for names the storage refuses: an invalid partition name, or names beyond the
  limits (`namesFit`).
- A linked name is unlinked durably. Its partition stays.
- A name that is not linked returns `blobMissing`, also when its partition does not exist.
  `Storage::remove`: "Returns [`Error::BlobMissing`] if `name` is `Some` and no such blob is
  stored, whether or not its partition exists."
- Removing a partition that exists unlinks all of its names durably. A partition that does not
  exist returns `partitionMissing`. `Storage::remove`: "Returns [`Error::PartitionMissing`]
  if `name` is `None` and the partition does not exist."

With an injected failure the change is not durable (`iouring.rs` remove unlinks before
`sync_dir`):
- One blob: answer 0 is 0 for no effect, anything else for the name unlinked and unsettled.
  The reply is `injected c`: the filesystem backends report `blobMissing` only for an unlink
  that finds no file (`tokio/mod.rs`, `iouring.rs` remove: `NotFound`), which is the
  reply without a failure.
- A partition: bit `i` of answer 0 unlinks file `i` when it belongs to the partition. A nonzero
  answer 1 also removes the directory when no name is left.
- Names the storage refuses change nothing.
-/
def Disk.completeRemove (partition : String) (name : Option Bytes) (fate : Option Nat)
    (choice : Nat → Nat) (d : Disk) : Reply × Disk × Nat :=
  let target := removeTarget partition name
  match fate with
  | some c =>
    if !validPartition partition || !namesFit partition name then
      (.unit (.Err (.injected c)), d, 0)
    else
      match name with
      | some _ =>
        if choice 0 = 0 then (.unit (.Err (.injected c)), d, 1)
        else
          (.unit (.Err (.injected c)),
            if d.hasPartition partition then (d.ghostFiles target fun _ => true).addPart partition
            else d, 1)
      | none =>
        let d₁ := d.ghostFiles target fun i => (choice 0).testBit i
        (.unit (.Err (.injected c)),
          if choice 1 ≠ 0 ∧ (d₁.names partition).isEmpty then d₁.dropPart partition
          else if d.hasPartition partition then d₁.addPart partition
          else d₁, 2)
  | none =>
    if !validPartition partition || !namesFit partition name then
      (.unit (.Err (nameError partition)), d, 0)
    else
      match name with
      | some nm =>
        match d.lookup ⟨partition, nm⟩ with
        | some _ => (.unit (.Ok ()), (d.mapFiles (File.remove target)).addPart partition, 0)
        | none => (.unit (.Err .blobMissing), d, 0)
      | none =>
        if d.hasPartition partition then
          (.unit (.Ok ()), (d.mapFiles (File.remove target)).dropPart partition, 0)
        else (.unit (.Err .partitionMissing), d, 0)

/--
`Storage::scan`: "Return all blobs in a given partition." The docs promise no order, so answer
0 picks one. The names are those this run sees, including a name whose creation never
completed.

`partitionMissing` exactly when the partition does not exist in this run (`memory/mod.rs` scan,
`tokio/mod.rs` scan: `NotFound` from `read_dir`). An existing empty partition scans as `[]`.
A scan makes nothing durable. Names the storage refuses return `nameError`: an invalid
partition name, or one over 255 bytes.
-/
def Disk.completeScan (partition : String) (fate : Option Nat) (choice : Nat → Nat) (d : Disk) :
    Reply × Disk × Nat :=
  match fate with
  | some c => (.names (.Err (.injected c)), d, 0)
  | none =>
    if !validPartition partition || !namesFit partition none then
      (.names (.Err (nameError partition)), d, 0)
    else if !d.hasPartition partition then (.names (.Err .partitionMissing), d, 0)
    else (.names (.Ok (permute (choice 0) (d.names partition))), d, 1)

end Commonware.Runtime
