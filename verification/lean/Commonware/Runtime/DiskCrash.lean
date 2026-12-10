import Commonware.Runtime.CrashLaws

/-!
# Crash states of a whole disk

```text
 before the crash                               one crash state
 name = some n, settled, durable, log      -->  name = some n, crashLog (cuts i) durable log
 name = none, settled (removed)            -->  an empty tombstone
 unsettled n (linked or not in this run)   -->  linked under n if `pick n` names this object
                                                and no settled object holds n, else a tombstone
```

At most one unsettled object gets a name, so a crash state has at most one blob per name as
long as the settled names are distinct. A crash keeps every index, so facts about file `i`
before the crash transfer to file `i` after it. No lease survives: a new run only reaches
blobs by name.
-/

namespace Commonware.Runtime

/-- What is left of a removed blob after a crash: nothing. -/
def File.tombstone : File :=
  { name := none, version := none, durable := #[], log := [], base := 0, link := .settled,
    tentative := false, lease := .absent }

/--
One blob after a crash, for a blob whose directory entry is settled. A linked blob keeps its
name and version. Contract of `Storage::remove`: "An Ok result indicates the blob is durably
removed."
-/
def File.crash (cuts : Nat → Cut) (f : File) : File :=
  match f.name with
  | some n =>
    { name := some n, version := f.version, durable := crashLog cuts f.durable f.log,
      log := [], base := 0, link := .settled, tentative := false, lease := .absent }
  | none => File.tombstone

/-- The name without a committed version: what an interrupted creation leaves. -/
def File.bare (f : File) : File := { f with version := none, durable := #[], log := [] }

/--
The file with its directory entry settled the way a crash settles it.

- An unsettled object keeps its name when `keep` says so. Otherwise it is gone.
- A tentative version survives or not (`bare`). `header.rs` resolve: a file too short to hold a
  header, or a torn V1 header, is recreated by the next open.
-/
def File.resolve (keep bare : Bool) (f : File) : File :=
  let g : File := if f.tentative && bare then f.bare else f
  match f.link with
  | .settled => g
  | .unsettled n => if keep then { g with name := some n, link := .settled } else
      { g with name := none, link := .settled }

/-- Whether a settled object of the disk holds the name. -/
def Disk.claimed (d : Disk) (n : BlobName) : Bool :=
  d.files.any fun f => f.link == .settled && f.name == some n

/--
The disk after a crash.

- `cuts i` cuts the log of file `i`.
- `pick n` is the index of the unsettled object that keeps the name `n`. It only wins when no
  settled object holds `n`.
- `bare n` drops a tentative version of the blob named `n`.
- `parts` are the partitions the new run finds. A partition with a blob exists in any case. The
  model does not say which empty partitions survive.
-/
def Disk.crash (cuts : Nat → Nat → Cut) (pick : BlobName → Nat) (bare : BlobName → Bool)
    (parts : List String) (d : Disk) : Disk :=
  { files := d.files.mapIdx fun i f =>
      let n := match f.link with
        | .settled => f.name
        | .unsettled n => some n
      let keep := match n with
        | some n => !d.claimed n && pick n == i
        | none => false
      let drop := match n with
        | some n => bare n
        | none => false
      (f.resolve keep drop).crash (cuts i)
    parts := parts }

/-- The disks a crash can leave behind when no request is in flight. -/
def Disk.crashed (d d' : Disk) : Prop := ∃ cuts pick bare parts, d' = d.crash cuts pick bare parts

/-- The handle of the blob linked under this name in this run, if any. -/
def Disk.lookup (d : Disk) (n : BlobName) : Option Nat :=
  d.files.findIdx? fun f => f.name == some n

/-- The names linked in a partition in this run, in handle order. -/
def Disk.names (d : Disk) (partition : String) : List Bytes :=
  d.files.filterMap fun f =>
    match f.name with
    | some n => if n.partition == partition then some n.name else none
    | none => none

/--
Whether the partition exists in this run. `memory/mod.rs` scan and `tokio/mod.rs` scan return
`PartitionMissing` only when the partition directory is absent. An existing empty partition
scans as an empty list.
-/
def Disk.hasPartition (d : Disk) (partition : String) : Bool :=
  d.parts.contains partition || !(d.names partition).isEmpty

@[simp] theorem File.crash_log (cuts : Nat → Cut) (f : File) : (f.crash cuts).log = [] := by
  unfold File.crash; split <;> rfl

@[simp] theorem File.crash_name (cuts : Nat → Cut) (f : File) : (f.crash cuts).name = f.name := by
  unfold File.crash; split <;> simp_all [File.tombstone]

@[simp] theorem File.crash_lease (cuts : Nat → Cut) (f : File) :
    (f.crash cuts).lease = .absent := by
  unfold File.crash; split <;> rfl

/-- A settled linked blob with a committed version is cut by a crash and nothing else. -/
theorem File.crash_resolve_settled (cuts : Nat → Cut) (keep bare : Bool) (f : File) (n : BlobName)
    (hn : f.name = some n) (hl : f.link = .settled) (ht : f.tentative = false) :
    (f.resolve keep bare).crash cuts =
      { name := some n, version := f.version, durable := crashLog cuts f.durable f.log,
        log := [], base := 0, link := .settled, tentative := false, lease := .absent } := by
  simp [File.resolve, hl, ht, File.crash, hn]

/-- File `i` of a crash state. -/
theorem Disk.crash_getElem? (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) (d : Disk) (i : Nat) :
    (d.crash cuts pick bare parts).files[i]? = d.files[i]?.map fun f =>
      let n := match f.link with
        | .settled => f.name
        | .unsettled n => some n
      let keep := match n with
        | some n => !d.claimed n && pick n == i
        | none => false
      let drop := match n with
        | some n => bare n
        | none => false
      (f.resolve keep drop).crash (cuts i) := by
  simp [Disk.crash, List.getElem?_mapIdx]

end Commonware.Runtime
