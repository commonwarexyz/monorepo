import Commonware.Core.Prelude

/-!
# Blob and storage operations

Every operation issues one request and awaits its ticket. The drop of a handle issues a
close, which takes effect at its issue and is not awaited.

```text
 Blob.write_at b off bytes sync   =   t <- issue (write ..), then wait t
 Blob.start_sync b                =   t <- issue (sync ..), then return the future (wait t)
 Blob.close b                     =   issue (close ..)
```

What the request does to the disk when it completes is `Disk.complete`. When it completes is
up to the interpreter: at the `wait` at the latest, earlier if the oracle says so, and also
after the task that issued it was dropped. A `start_sync` handle is a ticket: every poll and
every await of it reads the one reply the completion stored. Every backend hands out a handle
over a tokio oneshot receiver, so a single poll may be pending although the reply is stored
(`Prog.pollGo`, `Glue.syncHandle_poll_can_pend`). An await reads the reply.
-/

namespace Commonware.Runtime

/--
Await a ticket. A reply `invalidHandle` means the request named a handle that no open of this
run returned, which extracted code cannot do, so it is unreachable.
-/
def awaitReply (t : Nat) : M Reply := do
  let reply ← M.wait t
  if reply.error? = some .invalidHandle then M.unreachable else pure reply

/-- Await a ticket whose reply is a unit result. -/
def awaitUnit (t : Nat) : M (Res Unit) := do
  match ← awaitReply t with
  | .unit r => pure r
  | _ => M.unreachable

/-- Await a ticket whose reply carries bytes. -/
def awaitBytes (t : Nat) : M (Res Bytes) := do
  match ← awaitReply t with
  | .bytes r => pure r
  | _ => M.unreachable

/-- Await the ticket of an open. -/
def awaitOpened (t : Nat) : M (Res (Blob × Nat × Nat)) := do
  match ← awaitReply t with
  | .opened r => pure r
  | _ => M.unreachable

/-- Await the ticket of a scan. -/
def awaitNames (t : Nat) : M (Res (List Bytes)) := do
  match ← awaitReply t with
  | .names r => pure r
  | _ => M.unreachable

/-- Poll a ticket whose reply is a unit result. `none` while the request is pending. -/
def pollUnit (t : Nat) : M (Option (Res Unit)) := do
  match ← M.poll t with
  | none => pure none
  | some (.unit r) => pure (some r)
  | some _ => M.unreachable

/-- `Blob::read_at`: "Read exactly `len` bytes at `offset`." -/
def Blob.read_at (b : Blob) (offset len : Nat) : M (Res Bytes) := do
  awaitBytes (← M.issue (.read b.id offset len))

/--
`Blob::write_at`: "Write every remaining byte in `bufs` to the blob at `offset`." `sync` is
`WriteOptions::SYNC`.
-/
def Blob.write_at (b : Blob) (offset : Nat) (bytes : Bytes) (sync : Bool) : M (Res Unit) := do
  awaitUnit (← M.issue (.write b.id offset bytes sync))

/-- `Blob::resize`: "Resize the blob to the given length." -/
def Blob.resize (b : Blob) (len : Nat) : M (Res Unit) := do
  awaitUnit (← M.issue (.resize b.id len))

/-- `Blob::sync`: "Make every write and resize that completed before this call durable." -/
def Blob.sync (b : Blob) : M (Res Unit) := do
  awaitUnit (← M.issue (.sync b.id))

/--
The ticket of an accepted sync. `Blob::start_sync`: "Awaiting this future waits until the
runtime accepts responsibility for the sync. It continues even if the returned `Handle` is
dropped."
-/
def Blob.startSyncTicket (b : Blob) : M Nat := M.issue (.sync b.id)

/--
`Blob::start_sync`: "Request that every write and resize that completed before this call is
durable." The returned future awaits the ticket: "Awaiting that handle waits for the same
durability guarantee as `Blob::sync`."
-/
def Blob.start_sync (b : Blob) : M (Future (Res Unit)) := do
  pure (awaitUnit (← b.startSyncTicket))

/--
Drop of the last handle of an open. Releases the lease of the blob at once, so that a later
open does not reply `blobAlreadyOpen`. A drop cannot suspend: the close takes effect at its
issue (`Request.instant`), with no wait, no oracle answer and no crash point. Requests issued
through the handle stay in flight.
-/
def Blob.close (b : Blob) : M Unit := do
  let _ ← M.issue (.close b.id)

/--
`Storage::open_versioned`. Returns the handle, the length and the version. "`versions` must
be non-empty": an empty range panics.
-/
def Storage.open_versioned (_s : Storage) (partition : String) (name : Bytes) (vlo vhi : Nat) :
    M (Res (Blob × Nat × Nat)) := do
  if vhi < vlo then M.panic
  else awaitOpened (← M.issue (.open partition name vlo vhi))

/-- `Storage::open`: `open_versioned` with the default version as the only one allowed. -/
def Storage.open (s : Storage) (partition : String) (name : Bytes) : M (Res (Blob × Nat)) := do
  match ← s.open_versioned partition name 0 0 with
  | .Ok (blob, size, _) => pure (.Ok (blob, size))
  | .Err e => pure (.Err e)

/-- `Storage::remove`: "Remove a blob from a given partition." -/
def Storage.remove (_s : Storage) (partition : String) (name : Option Bytes) : M (Res Unit) := do
  awaitUnit (← M.issue (.remove partition name))

/-- `Storage::scan`: "Return all blobs in a given partition." -/
def Storage.scan (_s : Storage) (partition : String) : M (Res (List Bytes)) := do
  awaitNames (← M.issue (.scan partition))

end Commonware.Runtime
