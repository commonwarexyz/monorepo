import Commonware.Runtime.CompleteStorage

/-!
# Issue, completion and crash of storage requests

A request is issued, stays in flight, and completes later. This file is the disk side of
that life cycle, with every oracle answer passed in.

```text
 issue       Disk.mark req d            the log position a sync covers, 0 for other requests
 complete    Disk.complete req mark fate inflight choice d = (reply, disk, answers used)
               fate = none      no injected failure
               fate = some c    the runtime reports Error.injected c
               inflight         the other requests in flight (what a read may also observe)
               choice i         oracle answer i of this completion
 before Ok   Disk.drains req d other    an open waits for `other`: complete it first
 crash       Disk.crashStates inflight d d'
 new run     Disk.reboot d              no handle of the old run is valid
```

Answers a completion consumes, in order. `fate = some c` rows start with "failed".

```text
 read          none, or with a mutation of the blob in flight: 1 (order) + 2 per in-flight
               mutation of the blob (mask, tail).    failed read: none
 write         SYNC on a removed blob, empty or not: 1 (0 = Ok, else blobMissing).
               Otherwise none
 failed write  nonempty in range: 2 (mask, tail). Empty or out of range: none
 resize        none.                 failed resize: 1 (the reached length)
 sync          1 on a removed blob (0 = Ok), else none.     failed sync: none
 close         none
 open          new or unfinished name: 1 (version). Known blob: 2 per log entry (mask, tail)
 failed open   free name: 1 (step), plus 1 (version) when the step is 3 or more
               unfinished name: 1 (0 = nothing), plus 1 (version) otherwise
 remove        none
 failed remove named: 1 (0 = nothing, else unlinked). Partition: 2 (mask, dir)
 scan          1 (order).            failed scan: none
```
A request with an invalid handle, an invalid partition name or a range overflow consumes none.
-/

namespace Commonware.Runtime

/--
Captured when a request is issued. For a sync it is the number of the first mutation of the
blob that completes after the call: `Blob::sync` covers "every write and resize that completed
before this call". 0 for every other request.
-/
def Disk.mark (req : Request) (d : Disk) : Nat :=
  match req with
  | .sync id =>
    match d.files[id]? with
    | some f => f.base + f.log.length
    | none => 0
  | _ => 0

/--
Whether the completion of `req` waits for `other`. Contract of `Storage`: "Opening waits for
outstanding operations from the previous open to finish". An open waits for every request on
the blob linked under its name. The interpreter completes those first, each with a fate and
answers of its own, so each keeps its reply.
-/
def Disk.drains (req : Request) (d : Disk) (other : Request) : Bool :=
  match req with
  | .open partition name _ _ =>
    match d.lookup ⟨partition, name⟩ with
    | some id => other.blob? == some id
    | none => false
  | _ => false

/--
The completion of one request: the reply, the disk after it and the number of answers used.
See the table at the top of this file and the definition for each kind of request.
-/
def Disk.complete (req : Request) (mark : Nat) (fate : Option Nat) (inflight : List Request)
    (choice : Nat → Nat) (d : Disk) : Reply × Disk × Nat :=
  match req with
  | .read id offset len => d.completeRead id offset len fate inflight choice
  | .write id offset bytes sync => d.completeWrite id offset bytes sync fate choice
  | .resize id len => d.completeResize id len fate choice
  | .sync id => d.completeSync id mark fate choice
  | .close id => d.completeClose id
  | .open partition name vlo vhi => d.completeOpen partition name vlo vhi fate inflight choice
  | .remove partition name => d.completeRemove partition name fate choice
  | .scan partition => d.completeScan partition fate choice

/--
What a request in flight may have issued when the process dies.

- A write is in the log, unsynced even with the SYNC option, so the crash keeps any subset of
  its bytes. An empty write changes nothing. `Blob::write_at`: "An empty write changes
  nothing, even past the end of the blob."
- A resize moved the length to any point a failed resize can stop at (`Disk.completeResize`),
  and that move is in the log, so the crash stops it at any length on the way. Answer 0 picks
  the point: any representable length between the current one and the target (`faulty.rs`
  resize, try_partial). The target is one of them when it is within the file limit. When it
  is past the limit the representable lengths on the way remain. A removed blob is no
  exception (`Disk.completeResize`).
- An open took any of the steps of a failed open (`Disk.failOpen`).
- A remove unlinked its names without durability, so the crash restores any of them. A remove
  of names the storage refuses changed nothing.
- A read, a sync, a scan and a close leave nothing. A sync that completed before the crash
  is covered: the crash that keeps the covered log entries whole is one of the crash states.
-/
def Disk.interrupt (req : Request) (choice : Nat → Nat) (d : Disk) : Disk :=
  match req with
  | .write id offset bytes _ =>
    match d.handle? id with
    | none => d
    | some _ =>
      if bytes.size = 0 then d
      else if fileMax < offset + dataOffset + bytes.size then d
      else d.logMuts id [.write offset bytes false]
  | .resize id len =>
    match d.handle? id with
    | none => d
    | some f =>
      let cur := f.visible.size
      let low := min cur len
      let reached := low + choice 0 % (max cur len - low + 1)
      if reached ≠ cur ∧ reached + dataOffset ≤ fileMax then d.logMuts id [.resize reached]
      else d
  | .open partition name vlo vhi => (d.failOpen partition name vlo vhi choice).1
  | .remove partition name =>
    if validPartition partition && namesFit partition name then
      d.ghostFiles (removeTarget partition name) fun _ => true
    else d
  | _ => d

/-- `Disk.interrupt` for a list of requests, in list order. `choices i` serves request `i`. -/
def Disk.interruptAll : List Request → (Nat → Nat → Nat) → Disk → Disk
  | [], _, d => d
  | req :: rest, choices, d =>
    Disk.interruptAll rest (fun i => choices (i + 1)) (d.interrupt req (choices 0))

/--
Every disk a crash can leave when the listed requests, with their marks, were issued and not
completed. The requests in flight take effect in any order after the completed ones, each in
part (`Disk.interrupt`), then the crash cuts every log and settles every directory entry
(`Disk.crash`).

Contract of `Blob`: "After a crash, a write not covered by a completed `Blob::sync` may be
torn: any subset of its bytes may be durable. Bytes outside the written range remain
unchanged." Also: "Mutations that are pending at the same time may take effect in any order".
-/
def Disk.crashStates (inflight : List (Request × Nat)) (d : Disk) (d' : Disk) : Prop :=
  ∃ order choices cuts pick bare parts,
    order.Perm (inflight.map (·.1)) ∧
      d' = (Disk.interruptAll order choices d).crash cuts pick bare parts

/--
What a new run sees. No lease survives, so no handle of the old run is valid: a request on one
replies `invalidHandle`. Contract of `Storage`: "Runtimes must ensure that no operation issued
by a previous run against the same storage is still in flight when a new run begins."
-/
def Disk.reboot (d : Disk) : Disk := d.mapFiles fun f => { f with lease := .absent }

/-- Without requests in flight the crash states are those of `Disk.crash`. -/
theorem Disk.crashStates_nil (d d' : Disk) : d.crashStates [] d' ↔ d.crashed d' := by
  constructor
  · rintro ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩
    have : order = [] := by simpa using hp
    subst this
    exact ⟨cuts, pick, bare, parts, rfl⟩
  · rintro ⟨cuts, pick, bare, parts, rfl⟩
    exact ⟨[], fun _ _ => 0, cuts, pick, bare, parts, by simp, rfl⟩

end Commonware.Runtime
