import Commonware.Runtime.DiskCrash

/-!
# File and disk updates used by request completion

```text
 settle k    the first k log entries become durable                  (sync)
 reopen      the log is cut like a crash, the result is durable      (open of a known blob)
 remove      the name is durably gone, also for a later crash        (remove returned Ok)
 ghost       the name is gone in this run, a crash may restore it    (remove did not return Ok)
```
-/

namespace Commonware.Runtime

/-- `u64::MAX`. Offsets and lengths are `u64` in Rust. -/
def u64Max : Nat := 18446744073709551615

/--
`i64::MAX`, the largest physical file length. `tokio/blob.rs` write_at and resize, and
`iouring.rs` write_at and resize: "Validate the signed file extent before mutation accounting".
-/
def fileMax : Nat := 9223372036854775807

/-- `isize::MAX`, the largest buffer. `iouring.rs` physical_offset rejects a longer read. -/
def bufMax : Nat := 9223372036854775807

/--
The physical offset of logical offset 0: the header region of layout V1 (`header.rs`
data_offset). Blobs of the deprecated layout V0, with data offset 8, are outside the model.
-/
def dataOffset : Nat := 4096

/--
Contract of `Storage`: "Partition names must be non-empty and contain only ASCII alphanumeric
characters, dashes (`-`), or underscores (`_`)."
-/
def validPartition (partition : String) : Bool :=
  !partition.isEmpty && partition.all fun c => c.isAlphanum || c == '-' || c == '_'

/--
Contract of `Storage`: "A partition name can have at most 255 bytes and a blob name at most 127
bytes. An open, remove, or scan given an empty blob name or a name beyond these limits returns
[Error::Io] with [std::io::ErrorKind::InvalidInput] before changing the namespace." The bytes of
a partition name are those of its UTF-8 encoding, what `str::len` counts. `name` is the blob name
of an open or a remove, `none` for a scan or the remove of a whole partition.
-/
def namesFit (partition : String) (name : Option Bytes) : Bool :=
  decide (partition.utf8ByteSize ≤ 255) &&
    match name with
    | none => true
    | some n => decide (n.size ≠ 0) && decide (n.size ≤ 127)

/-- Names within the limits of `Storage`: a partition of at most 255 bytes and a blob name of 1
to 127 bytes. -/
theorem namesFit_some {p : String} {n : Bytes} (hp : p.utf8ByteSize ≤ 255) (h0 : n.size ≠ 0)
    (h1 : n.size ≤ 127) : namesFit p (some n) = true := by
  simp [namesFit, hp, h0, h1]

/-- A partition of at most 255 bytes, for a scan or the remove of the partition. -/
theorem namesFit_none {p : String} (hp : p.utf8ByteSize ≤ 255) : namesFit p none = true := by
  simp [namesFit, hp]

/-- The list with `a` placed in one of its positions, picked by `code`. -/
def permute {α : Type} (code : Nat) : List α → List α
  | [] => []
  | a :: rest =>
    (permute (code / (rest.length + 1)) rest).insertIdx (code % (rest.length + 1)) a

/-- The cuts read from oracle answers: entry `i` uses answers `k + 2 i` and `k + 2 i + 1`. -/
def choiceCuts (choice : Nat → Nat) (k : Nat) : Nat → Cut := fun i =>
  Cut.ofNat (choice (k + 2 * i)) (choice (k + 2 * i + 1))

/--
The bytes of a failed write that landed, as one-byte unsynced writes. Bit `i` of `mask` lands
byte `i`. `n` is the number of payload bytes considered.

The contract does not say what a failed write leaves behind. Each landed byte is its own
mutation, so a crash or a later open can keep any subset of them.
-/
def tornWrites (offset : Nat) (bytes : Bytes) (mask : Nat) : Nat → List Mutation
  | 0 => []
  | n + 1 =>
    tornWrites offset bytes mask n ++
      (if mask.testBit n then [.write (offset + n) #[bytes.getD n 0] false] else [])

/-- Everything a failed write may leave in the log: landed bytes, then a zero-filled tail. -/
def failedWrite (visible : Bytes) (offset : Nat) (bytes : Bytes) (mask tail : Nat) :
    List Mutation :=
  let landed := tornWrites offset bytes mask bytes.size
  let size := (applyLog visible landed).size
  let target := min (writeEnd offset bytes.size) tail
  landed ++ (if size < target then [.resize target] else [])

/--
The file after the first `k` logged mutations became durable. Contract of `Blob::sync`: "Make
every write and resize that completed before this call durable."
-/
def File.settle (f : File) (k : Nat) : File :=
  { f with
    durable := applyLog f.durable (f.log.take k)
    log := f.log.drop k
    base := f.base + min k f.log.length }

/--
The file as a later open of the same run returns it. Every logged mutation is cut like a crash
cuts it, writes with the SYNC option stay, and nothing is pending afterwards.

Contract of `Blob`: "When a blob is dropped, any unsynced changes may be discarded." Contract of
`Storage`: "Opening waits for outstanding operations from the previous open to finish and
ensures that any data readable when it returns is crash-durable." Neither sentence makes a
whole write the unit of discard, so the cuts are byte level.
-/
def File.reopen (cuts : Nat → Cut) (f : File) : File :=
  { f with
    durable := crashLog cuts f.durable f.log
    log := []
    base := f.base + f.log.length
    link := .settled
    tentative := false
    lease := .held }

/--
The file after a remove that returned Ok selected its name. A linked name is unlinked and an
unsettled entry is gone for good. The object stays for open handles.
-/
def File.remove (target : BlobName → Bool) (f : File) : File :=
  match f.name, f.link with
  | some n, _ => if target n then { f with name := none, link := .settled } else f
  | none, .unsettled n => if target n then { f with link := .settled } else f
  | none, .settled => f

/--
The file after an unlink that no directory sync followed. The name is gone in this run. A
crash may restore it. `iouring.rs` remove unlinks before `sync_dir`.
-/
def File.ghost (target : BlobName → Bool) (f : File) : File :=
  match f.name with
  | some n => if target n then { f with name := none, link := .unsettled n } else f
  | none => f

/-- The file object behind an index. -/
def Disk.file? (d : Disk) (id : Nat) : Option File := d.files[id]?

/--
The file object behind a handle of this run. `none` for an index that no open of this run
returned.
-/
def Disk.handle? (d : Disk) (id : Nat) : Option File :=
  match d.files[id]? with
  | some f => if f.lease = .absent then none else some f
  | none => none

/-- Replace the file object behind an index. -/
def Disk.setFile (d : Disk) (id : Nat) (f : File) : Disk := { d with files := d.files.set id f }

/-- Append mutations to the log of a file. No effect on an unknown index. -/
def Disk.logMuts (d : Disk) (id : Nat) (ms : List Mutation) : Disk :=
  match d.files[id]? with
  | some f => d.setFile id { f with log := f.log ++ ms }
  | none => d

/-- Add a file object. Its index is the old number of files. -/
def Disk.addFile (d : Disk) (f : File) : Disk := { d with files := d.files ++ [f] }

/-- The partition exists from now on. -/
def Disk.addPart (d : Disk) (partition : String) : Disk :=
  if d.parts.contains partition then d else { d with parts := partition :: d.parts }

/-- The partition directory is gone. -/
def Disk.dropPart (d : Disk) (partition : String) : Disk :=
  { d with parts := d.parts.filter (· != partition) }

/-- Apply `g` to every file object. -/
def Disk.mapFiles (d : Disk) (g : File → File) : Disk := { d with files := d.files.map g }

/-- The linked blob of a name with its index. -/
def Disk.find (d : Disk) (n : BlobName) : Option (Nat × File) :=
  match d.lookup n with
  | some id => d.files[id]?.map fun f => (id, f)
  | none => none

end Commonware.Runtime
