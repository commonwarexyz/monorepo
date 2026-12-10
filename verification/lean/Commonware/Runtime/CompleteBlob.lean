import Commonware.Runtime.Request
import Commonware.Runtime.FileOps

/-!
# Completion of blob requests

```text
 request    fate = none                              fate = some c: Err (injected c) and
 read       the visible range, see `readView`        no effect
 write      log += write                             any byte subset landed, unsynced
 resize     log += resize                            any length in between
 sync       the log below the mark becomes durable   no effect, the log stays
 close      the lease is released                    (a drop cannot fail)
```

Every function returns the reply, the new disk and the number of oracle answers it consumed.
Answer `i` is `choice i`. A request on an index that no open of this run returned replies
`invalidHandle` and changes nothing.

Typed errors come from the arguments and the disk alone, never from the oracle, except where
the contract leaves the reply open. On a removed blob a sync and a SYNC write that passes the
offset checks reply Ok or `blobMissing` (see `completeSync` and `completeWrite`). A
nonempty read past the end whose physical end
passes `fileMax` replies `blobInsufficientLength` or `offsetOverflow` (`completeRead`).
-/

namespace Commonware.Runtime

/-- The blob a request works on. -/
def Request.blob? : Request → Option Nat
  | .read id _ _ | .write id _ _ _ | .resize id _ | .sync id | .close id => some id
  | .open .. | .remove .. | .scan .. => none

/--
The mutation an in-flight request may be applying to blob `id`. Contract of `Blob`: "A read
that overlaps a write or resize is not an atomic snapshot and may observe different stages of
that mutation."

- A write that fails its range check never touches the blob, and an empty write changes
  nothing (`Disk.completeWrite`).
- A resize moves the length toward its target. Past the largest length a file can have it
  fails, and a failing resize may still stop at any representable length on the way
  (`Disk.completeResize`): it is a resize to the largest length.
-/
def Request.mutationOn (id : Nat) : Request → Option Mutation
  | .write i off bytes _ =>
    if i = id ∧ bytes.size ≠ 0 ∧ off + dataOffset + bytes.size ≤ fileMax then
      some (.write off bytes false)
    else none
  | .resize i len => if i = id then some (.resize (min len (fileMax - dataOffset))) else none
  | _ => none

/--
What a read may observe and how many answers that took.

Contract of `Blob`: "A read observes every write and resize that completed before the read
began. A read that overlaps a write or resize is not an atomic snapshot and may observe
different stages of that mutation." Also: "Mutations that are pending at the same time may take
effect in any order".

With no mutation of the blob in flight the read sees the visible bytes and consumes nothing.
Otherwise answer 0 orders the in-flight mutations and two answers each cut them like a crash
cuts a logged mutation: any byte subset of a write, any length on the way of a resize.
-/
def readView (f : File) (id : Nat) (inflight : List Request) (choice : Nat → Nat) :
    Bytes × Nat :=
  let ms := inflight.filterMap (Request.mutationOn id)
  if ms.isEmpty then (f.visible, 0)
  else (crashLog (choiceCuts choice 1) f.visible (permute (choice 0) ms), 1 + 2 * ms.length)

/--
`Blob::read_at`: "Read exactly `len` bytes at `offset`."

- `offsetOverflow` when the physical start `offset + dataOffset` exceeds `u64::MAX` (all
  backends), when the physical end does (`memory/mod.rs` read_at_buf, `iouring.rs`
  physical_offset), or when `len` exceeds `isize::MAX` (`iouring.rs` physical_offset).
- A nonempty range past the end returns `blobInsufficientLength`. `Blob::read_at_buf`:
  "Returns [`Error::BlobInsufficientLength`] if `len` is not zero and the range ends past the
  end of the blob."
- A nonempty range past the end whose physical end passes `fileMax` may return
  `offsetOverflow` instead: answer `used`, after those of the view, picks it when nonzero.
  `Blob::read_at_buf`: "A range whose end is not an offset a blob can have may fail with
  another error instead." `tokio/blob.rs` replies `OffsetOverflow` to an uncached read whose
  physical start passes `i64::MAX` (read_exact_at). Its other errors there, and those of
  `iouring.rs`, are injected errors.
- An empty range past the end succeeds. Every backend returns before any end check
  (`memory/mod.rs` read_at_buf, `tokio/blob.rs`, `iouring.rs`). One whose physical start
  passes `fileMax` ends at an offset no blob can have, so by the sentence above it may fail
  with `offsetOverflow` instead: answer `used` picks it when nonzero.
-/
def Disk.completeRead (id offset len : Nat) (fate : Option Nat) (inflight : List Request)
    (choice : Nat → Nat) (d : Disk) : Reply × Disk × Nat :=
  match d.handle? id with
  | none => (.bytes (.Err .invalidHandle), d, 0)
  | some f =>
    match fate with
    | some c => (.bytes (.Err (.injected c)), d, 0)
    | none =>
      if u64Max < offset + dataOffset + len ∨ bufMax < len then
        (.bytes (.Err .offsetOverflow), d, 0)
      else
        let (view, used) := readView f id inflight choice
        if offset + len ≤ view.size then
          (.bytes (.Ok (view.extract offset (offset + len))), d, used)
        else if len = 0 then
          if fileMax < offset + dataOffset then
            (.bytes (if choice used = 0 then .Ok #[] else .Err .offsetOverflow), d, used + 1)
          else (.bytes (.Ok #[]), d, used)
        else if fileMax < offset + dataOffset + len then
          (.bytes (.Err (if choice used = 0 then .blobInsufficientLength else .offsetOverflow)),
            d, used + 1)
        else (.bytes (.Err .blobInsufficientLength), d, used)

/--
`Blob::write_at`: "Write every remaining byte in `bufs` to the blob at `offset`." `sync` is
`WriteOptions::SYNC`: "Durably persist the submitted bytes before returning."
`WriteOptions::DONT_CACHE` has no parameter: "It does not change visibility or durability".

On a removed blob the contract of `Storage::remove` decides: "[`Blob::write_at`] without
[`WriteOptions::SYNC`] [...] act[s] on the removed blob as [it does] on a stored one", and
"[`Blob::write_at`] with [`WriteOptions::SYNC`] either succeed[s] or return[s]
[`Error::BlobMissing`]. The bytes of such a write are visible to the removed blob's handles in
both cases. A write whose offsets [`Blob::write_at`] rejects returns [`Error::OffsetOverflow`]
instead, as it does on a stored blob." One answer picks the reply of a SYNC write there: 0 is Ok.

`Blob::write_at`: "Returns [`Error::OffsetOverflow`] if `offset` is not an offset a blob can
have, or if the write is not empty and its end is not one." An offset a blob can have is one
whose physical offset, the offset plus `dataOffset`, is at most `fileMax` (`i64::MAX`).

A nonempty write:
- `offsetOverflow` when the physical end `offset + dataOffset + len` exceeds `fileMax`, on a
  removed blob too: there its bytes could not be visible, as the paragraph of
  `Storage::remove` requires of a write that replies Ok or `blobMissing`.
- Otherwise the write is logged, pinned when `sync` is set. A SYNC write that replies
  `blobMissing` logs its bytes unpinned (`memory/mod.rs` sync_range_inner, ensure_current).
- A failed write leaves any subset of its bytes visible and unsynced and replies the injected
  error, on a removed blob too: answers 0 and 1 are the mask and the tail of `failedWrite`.
  `blobMissing` there would come with only part of the bytes visible, which the contract
  rules out (`faulty.rs` write_at keeps the injected error when its kept bytes meet a removed
  blob).

An empty write has no effect, with or without SYNC. `Blob::write_at`: "An empty write
changes nothing, even past the end of the blob."
- `offsetOverflow` when the physical start `offset + dataOffset` exceeds `fileMax`, on a
  live or removed blob, with or without SYNC, before any other reply.
- Otherwise Ok. A SYNC write to a removed blob may also reply `blobMissing`, as the paragraph of
  `Storage::remove` allows: answer 0 picks Ok (0) or `blobMissing` (any other). No backend
  replies `blobMissing` to an empty write.
- `faulty.rs` forwards an empty write without a fault. The model still lets an injected
  failure reply, and that changes nothing either.
-/
def Disk.completeWrite (id offset : Nat) (bytes : Bytes) (sync : Bool) (fate : Option Nat)
    (choice : Nat → Nat) (d : Disk) : Reply × Disk × Nat :=
  match d.handle? id with
  | none => (.unit (.Err .invalidHandle), d, 0)
  | some f =>
    if bytes.size = 0 then
      match fate with
      | some c => (.unit (.Err (.injected c)), d, 0)
      | none =>
        if fileMax < offset + dataOffset then (.unit (.Err .offsetOverflow), d, 0)
        else if sync && f.name.isNone then
          (.unit (if choice 0 = 0 then .Ok () else .Err .blobMissing), d, 1)
        else (.unit (.Ok ()), d, 0)
    else if fileMax < offset + dataOffset + bytes.size then
      match fate with
      | some c => (.unit (.Err (.injected c)), d, 0)
      | none => (.unit (.Err .offsetOverflow), d, 0)
    else
      match fate with
      | some c =>
        (.unit (.Err (.injected c)),
          d.logMuts id (failedWrite f.visible offset bytes (choice 0) (choice 1)), 2)
      | none =>
        if sync && f.name.isNone then
          if choice 0 = 0 then (.unit (.Ok ()), d.logMuts id [.write offset bytes true], 1)
          else (.unit (.Err .blobMissing), d.logMuts id [.write offset bytes false], 1)
        else (.unit (.Ok ()), d.logMuts id [.write offset bytes sync], 0)

/--
`Blob::resize`: "If the length is greater than the current length, the blob is extended with
zeros. If the length is less than the current length, the blob is resized."

- `offsetOverflow` when `len + dataOffset` exceeds `i64::MAX` (`memory/mod.rs`,
  `tokio/blob.rs`, `iouring.rs` resize).
- A failed resize stops at any representable length between the current one and the target
  (`faulty.rs` resize, try_partial). Answer 0 picks it.
- A removed blob is no exception. Contract of `Storage::remove`: "[`Blob::resize`] act[s] on
  the removed blob as [it does] on a stored one".
-/
def Disk.completeResize (id len : Nat) (fate : Option Nat) (choice : Nat → Nat) (d : Disk) :
    Reply × Disk × Nat :=
  match d.handle? id with
  | none => (.unit (.Err .invalidHandle), d, 0)
  | some f =>
    match fate with
    | some c =>
      let cur := f.visible.size
      let low := min cur len
      let reached := low + choice 0 % (max cur len - low + 1)
      (.unit (.Err (.injected c)),
        if reached ≠ cur ∧ reached + dataOffset ≤ fileMax then d.logMuts id [.resize reached]
        else d, 1)
    | none =>
      if fileMax < len + dataOffset then (.unit (.Err .offsetOverflow), d, 0)
      else (.unit (.Ok ()), d.logMuts id [.resize len], 0)

/--
`Blob::sync`: "Make every write and resize that completed before this call durable."
`Blob::start_sync`: "Awaiting that handle waits for the same durability guarantee".

`mark` is `Disk.mark` at the issue: the number of the first mutation the call does not cover.
Exactly the mutations below it become durable. An implementation may flush later ones too.
They stay in the log, where every crash state that keeps them is still a crash state. When a
later open already settled the covered mutations the completion changes nothing.

A failed sync promises nothing: the log stays. On a removed blob a sync may return
`blobMissing` (`memory/mod.rs` ensure_current) or succeed (`tokio/blob.rs`, `iouring.rs`). One
answer decides: 0 is Ok. Contract of `Storage::remove`: "Nothing written to a removed blob can
become durable. [`Blob::sync`] [...] either succeed[s] or return[s] [`Error::BlobMissing`]."
-/
def Disk.completeSync (id mark : Nat) (fate : Option Nat) (choice : Nat → Nat) (d : Disk) :
    Reply × Disk × Nat :=
  match d.handle? id with
  | none => (.unit (.Err .invalidHandle), d, 0)
  | some f =>
    match fate with
    | some c => (.unit (.Err (.injected c)), d, 0)
    | none =>
      if f.name.isNone then
        if choice 0 = 0 then (.unit (.Ok ()), d.setFile id (f.settle (mark - f.base)), 1)
        else (.unit (.Err .blobMissing), d, 1)
      else (.unit (.Ok ()), d.setFile id (f.settle (mark - f.base)), 0)

/--
The drop of the last handle of an open. It releases the lease and nothing else. `pending.rs`:
"Dropping a handle performs no I/O." A drop cannot fail, so the fate is not consulted. It
completes at its issue (`Request.instant`). Requests issued through the handle stay in
flight.
-/
def Disk.completeClose (id : Nat) (d : Disk) : Reply × Disk × Nat :=
  match d.files[id]? with
  | some f =>
    if f.lease = .held then (.unit (.Ok ()), d.setFile id { f with lease := .released }, 0)
    else (.unit (.Ok ()), d, 0)
  | none => (.unit (.Ok ()), d, 0)

@[simp] theorem Disk.completeClose_reply (d : Disk) (id : Nat) :
    (d.completeClose id).1 = .unit (.Ok ()) := by
  unfold Disk.completeClose; split <;> (try split) <;> rfl

@[simp] theorem Disk.completeClose_used (d : Disk) (id : Nat) : (d.completeClose id).2.2 = 0 := by
  unfold Disk.completeClose; split <;> (try split) <;> rfl

end Commonware.Runtime
