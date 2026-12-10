import Commonware.Runtime.ErrorLaws

/-!
# Typed errors are returned when their condition holds

The converse of `ErrorLaws.lean`: without an injected failure, a request whose arguments meet
the condition of a typed error replies that error, changes nothing and consumes no answer.
`scan_missing_partition` and `second_open_blobAlreadyOpen` in `StorageLaws.lean` are the laws
of this kind for `partitionMissing` of a scan and for `blobAlreadyOpen`.

```text
 read    physical end past u64::MAX, or len past isize::MAX     offsetOverflow
 read    nonempty range past the end, end at most i64::MAX      blobInsufficientLength
 read    nonempty range past the end, end past i64::MAX         either, answer 0 decides
 write   nonempty, physical end past i64::MAX                   offsetOverflow
 resize  physical length past i64::MAX                          offsetOverflow
 open, remove, scan with an invalid partition name              partitionNameInvalid
 open, remove, scan with a partition name over 255 bytes, an    Error::Io (injected io)
   empty blob name or a blob name over 127 bytes
 open of a blob whose version is out of range                   blobVersionMismatch
 remove of a partition that does not exist                      partitionMissing
```
-/

namespace Commonware.Runtime

variable {d : Disk} {mark : Nat} {inflight : List Request} {choice : Nat → Nat}

/-- A read whose physical range is not representable replies `offsetOverflow`. -/
theorem read_offsetOverflow {id off len : Nat} {f : File} (hf : d.handle? id = some f)
    (h : u64Max < off + dataOffset + len ∨ bufMax < len) :
    d.complete (.read id off len) mark none inflight choice =
      (.bytes (.Err .offsetOverflow), d, 0) := by
  simp [Disk.complete, Disk.completeRead, hf, h]

/--
A nonempty read past the end replies `blobInsufficientLength` when no mutation of the blob is
in flight and the physical end is an offset a blob can have.
-/
theorem read_past_end {id off len : Nat} {f : File} (hf : d.handle? id = some f)
    (hr : off + dataOffset + len ≤ fileMax) (hl : len ≠ 0)
    (hq : inflight.filterMap (Request.mutationOn id) = []) (h : f.visible.size < off + len) :
    d.complete (.read id off len) mark none inflight choice =
      (.bytes (.Err .blobInsufficientLength), d, 0) := by
  have h1 : ¬(u64Max < off + dataOffset + len ∨ bufMax < len) := by
    unfold u64Max bufMax; unfold fileMax at hr; omega
  have h2 : ¬(off + len ≤ f.visible.size) := by omega
  have h3 : ¬(fileMax < off + dataOffset + len) := by omega
  simp [Disk.complete, Disk.completeRead, hf, h1, readView, hq, h2, hl, h3]

/--
A nonempty read past the end whose physical end passes `fileMax` but not `u64::MAX` may reply
`offsetOverflow`: with no mutation of the blob in flight, a nonzero answer 0 picks it.
`Blob::read_at_buf`: "A range whose end is not an offset a blob can have may fail with another
error instead." `tokio/blob.rs` does so for an uncached read whose physical start passes
`i64::MAX`.
-/
theorem read_far_offsetOverflow {id off len : Nat} {f : File} (hf : d.handle? id = some f)
    (hr : off + dataOffset + len ≤ u64Max) (hb : len ≤ bufMax) (hl : len ≠ 0)
    (hfar : fileMax < off + dataOffset + len)
    (hq : inflight.filterMap (Request.mutationOn id) = []) (h : f.visible.size < off + len) :
    d.complete (.read id off len) mark none inflight (fun _ => 1) =
      (.bytes (.Err .offsetOverflow), d, 1) := by
  have h1 : ¬(u64Max < off + dataOffset + len ∨ bufMax < len) := by omega
  have h2 : ¬(off + len ≤ f.visible.size) := by omega
  simp [Disk.complete, Disk.completeRead, hf, h1, readView, hq, h2, hl, hfar]

/-- A nonempty write whose physical end is not representable replies `offsetOverflow`. -/
theorem write_offsetOverflow {id off : Nat} {bytes : Bytes} {sync : Bool} {f : File}
    (hf : d.handle? id = some f) (hn : bytes.size ≠ 0)
    (h : fileMax < off + dataOffset + bytes.size) :
    d.complete (.write id off bytes sync) mark none inflight choice =
      (.unit (.Err .offsetOverflow), d, 0) := by
  simp [Disk.complete, Disk.completeWrite, hf, hn, h]

/-- A resize to a length that no file can have replies `offsetOverflow`. -/
theorem resize_offsetOverflow {id len : Nat} {f : File} (hf : d.handle? id = some f)
    (h : fileMax < len + dataOffset) :
    d.complete (.resize id len) mark none inflight choice =
      (.unit (.Err .offsetOverflow), d, 0) := by
  simp [Disk.complete, Disk.completeResize, hf, h]

/-- An open with an invalid partition name replies `partitionNameInvalid`. -/
theorem open_invalid_partition {p : String} {n : Bytes} {vlo vhi : Nat}
    (h : validPartition p = false) :
    d.complete (.open p n vlo vhi) mark none inflight choice =
      (.opened (.Err .partitionNameInvalid), d, 0) := by
  simp [Disk.complete, Disk.completeOpen, nameError, h]

/--
An open of names beyond the limits, with a valid partition name, replies Rust's `Error::Io`
and changes nothing: "An open, remove, or scan given an empty blob name or a name beyond these
limits returns [Error::Io] with [std::io::ErrorKind::InvalidInput] before changing the
namespace".
-/
theorem open_names_refused {p : String} {n : Bytes} {vlo vhi : Nat}
    (hp : validPartition p = true) (h : namesFit p (some n) = false) :
    d.complete (.open p n vlo vhi) mark none inflight choice =
      (.opened (.Err (.injected RustError.io.code)), d, 0) := by
  simp [Disk.complete, Disk.completeOpen, nameError, hp, h]

/-- A remove with an invalid partition name replies `partitionNameInvalid`. -/
theorem remove_invalid_partition {p : String} {name : Option Bytes}
    (h : validPartition p = false) :
    d.complete (.remove p name) mark none inflight choice =
      (.unit (.Err .partitionNameInvalid), d, 0) := by
  simp [Disk.complete, Disk.completeRemove, nameError, h]

/-- A remove of names beyond the limits, with a valid partition name, replies Rust's
`Error::Io` and changes nothing. -/
theorem remove_names_refused {p : String} {name : Option Bytes}
    (hp : validPartition p = true) (h : namesFit p name = false) :
    d.complete (.remove p name) mark none inflight choice =
      (.unit (.Err (.injected RustError.io.code)), d, 0) := by
  simp [Disk.complete, Disk.completeRemove, nameError, hp, h]

/-- A scan with an invalid partition name replies `partitionNameInvalid`. -/
theorem scan_invalid_partition {p : String} (h : validPartition p = false) :
    d.complete (.scan p) mark none inflight choice =
      (.names (.Err .partitionNameInvalid), d, 0) := by
  simp [Disk.complete, Disk.completeScan, nameError, h]

/-- A scan of a valid partition name over 255 bytes replies Rust's `Error::Io` and changes
nothing. -/
theorem scan_names_refused {p : String} (hp : validPartition p = true)
    (h : namesFit p none = false) :
    d.complete (.scan p) mark none inflight choice =
      (.names (.Err (.injected RustError.io.code)), d, 0) := by
  simp [Disk.complete, Disk.completeScan, nameError, hp, h]

/-- An open of a blob whose version is outside the range replies `blobVersionMismatch`. -/
theorem open_version_mismatch {p : String} {n : Bytes} {vlo vhi id v : Nat} {f : File}
    (hp : validPartition p = true) (hn : namesFit p (some n) = true)
    (hf : d.find ⟨p, n⟩ = some (id, f)) (hv : f.version = some v) (h : v < vlo ∨ vhi < v) :
    d.complete (.open p n vlo vhi) mark none inflight choice =
      (.opened (.Err .blobVersionMismatch), d, 0) := by
  simp [Disk.complete, Disk.completeOpen, hp, hn, hf, hv, h]

/-- A remove of a partition that does not exist replies `partitionMissing`. -/
theorem remove_missing_partition {p : String} (hp : validPartition p = true)
    (hn : namesFit p none = true) (h : d.hasPartition p = false) :
    d.complete (.remove p none) mark none inflight choice =
      (.unit (.Err .partitionMissing), d, 0) := by
  simp [Disk.complete, Disk.completeRemove, hp, hn, h]

/--
A remove of a name that is not linked, in a partition that exists, replies `blobMissing`.
-/
theorem remove_missing_blob {p : String} {nm : Bytes} (hp : validPartition p = true)
    (hn : namesFit p (some nm) = true) (hl : d.lookup ⟨p, nm⟩ = none)
    (h : d.hasPartition p = true) :
    d.complete (.remove p (some nm)) mark none inflight choice =
      (.unit (.Err .blobMissing), d, 0) := by
  simp [Disk.complete, Disk.completeRemove, hp, hn, hl, h]

/-! ## The least names beyond the limits

The limits are exact: a partition name of 255 bytes and a blob name of 1 or 127 bytes are
accepted, one more byte or an empty blob name is refused.

```text
 name                                        namesFit   reply without an injected failure
 partition letters 254 (255 bytes)           true       as for any accepted name
 partition letters 255 (256 bytes)           false      Error::Io
 blob name of 127 bytes                      true       as for any accepted name
 blob name of 128 bytes                      false      Error::Io
 empty blob name                             false      Error::Io
```
-/

/-- `n + 1` letters `a`: a partition name of characters the contract allows. -/
def letters : Nat → String
  | 0 => "a"
  | n + 1 => letters n ++ "a"

/-- `letters n` has `n + 1` bytes. -/
theorem letters_size : ∀ n, (letters n).utf8ByteSize = n + 1
  | 0 => by decide
  | n + 1 => by
    show (letters n ++ "a").utf8ByteSize = n + 1 + 1
    rw [String.utf8ByteSize_append, letters_size n]
    have h : "a".utf8ByteSize = 1 := by decide
    rw [h]

/-- `letters n` is a valid partition name. -/
theorem letters_valid : ∀ n, validPartition (letters n) = true
  | 0 => by simp [validPartition, letters]
  | n + 1 => by
    have h := letters_valid n
    show validPartition (letters n ++ "a") = true
    unfold validPartition at h ⊢
    rw [Bool.and_eq_true] at h ⊢
    obtain ⟨-, h2⟩ := h
    refine ⟨?_, ?_⟩
    · have he : (letters n ++ "a").isEmpty = false := by
        rw [String.isEmpty_eq_false_iff]
        exact fun h => absurd (String.append_eq_empty_iff.mp h).2 (by decide)
      rw [he]
      rfl
    · rw [String.all_bool_eq] at h2 ⊢
      rw [String.toList_append, List.all_append, h2]
      rfl

/-- A partition name of 255 bytes is within the limits. -/
theorem namesFit_letters254 : namesFit (letters 254) none = true :=
  namesFit_none (by rw [letters_size]; decide)

/-- A scan of a valid partition name of 256 bytes replies Rust's `Error::Io` and changes
nothing. -/
theorem scan_letters255_refused :
    d.complete (.scan (letters 255)) mark none inflight choice =
      (.names (.Err (.injected RustError.io.code)), d, 0) :=
  scan_names_refused (letters_valid 255) (by simp [namesFit, letters_size])

/-- An open of a 1-byte blob name in a valid partition name of 256 bytes replies Rust's
`Error::Io` and changes nothing. -/
theorem open_letters255_refused {vlo vhi : Nat} :
    d.complete (.open (letters 255) #[0] vlo vhi) mark none inflight choice =
      (.opened (.Err (.injected RustError.io.code)), d, 0) :=
  open_names_refused (letters_valid 255) (by simp [namesFit, letters_size])

/-- An open of the empty blob name replies Rust's `Error::Io` and changes nothing. -/
theorem open_empty_name_refused {vlo vhi : Nat} :
    d.complete (.open "p" #[] vlo vhi) mark none inflight choice =
      (.opened (.Err (.injected RustError.io.code)), d, 0) :=
  open_names_refused (by simp [validPartition]) (by decide)

/-- An open of a blob name of 128 bytes replies Rust's `Error::Io` and changes nothing. -/
theorem open_name128_refused {vlo vhi : Nat} :
    d.complete (.open "p" (Array.replicate 128 0) vlo vhi) mark none inflight choice =
      (.opened (.Err (.injected RustError.io.code)), d, 0) :=
  open_names_refused (by simp [validPartition]) (by simp [namesFit])

/-- A blob name of 127 bytes is within the limits. -/
theorem namesFit_name127 : namesFit "p" (some (Array.replicate 127 0)) = true := by
  decide +kernel

/-- A remove of the empty blob name replies Rust's `Error::Io` and changes nothing. -/
theorem remove_empty_name_refused :
    d.complete (.remove "p" (some #[])) mark none inflight choice =
      (.unit (.Err (.injected RustError.io.code)), d, 0) :=
  remove_names_refused (by simp [validPartition]) (by decide)

end Commonware.Runtime
