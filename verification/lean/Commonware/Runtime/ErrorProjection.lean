import Commonware.Runtime.Request

/-!
# From `commonware_runtime::Error` to the model

```text
 Rust variant            model constructor         replied by the model exactly when
 PartitionNameInvalid    partitionNameInvalid      the partition name is invalid
 PartitionMissing        partitionMissing          scan or remove of a partition that does not exist
 BlobMissing             blobMissing               remove of a name that is not linked,
                                                   sync or SYNC write on a removed blob,
                                                   failed unlink of a named remove
 BlobInsufficientLength  blobInsufficientLength    read of a range past the end
 OffsetOverflow          offsetOverflow            the physical range is not representable,
                                                   or a nonempty read past the end ends
                                                   past i64::MAX (one answer decides)
 BlobVersionMismatch     blobVersionMismatch       open of a blob whose version is out of range
 BlobAlreadyOpen         blobAlreadyOpen           open of a blob whose handle is alive
 every other variant     injected code             fate = some code
```

Storage code matches on the first seven. `ErrorLaws.lean` proves the third column: the oracle
cannot produce one of them where no backend does.
-/

namespace Commonware.Runtime

/-- The variants of `commonware_runtime::Error` (`runtime/src/lib.rs`), payloads dropped. -/
inductive RustError where
  | exited | closed | aborted | timeout | bindFailed | connectionFailed | writeFailed
  | readFailed | sendFailed | recvFailed | resolveFailed
  | partitionNameInvalid | partitionCreationFailed | partitionMissing | partitionCorrupt
  | blobAlreadyOpen | blobOpenFailed | blobMissing | blobResizeFailed | blobSyncFailed
  | blobInsufficientLength | blobCorrupt | blobLayoutMismatch | blobVersionMismatch
  | invalidChecksum | offsetOverflow | io
  deriving DecidableEq, Repr, Inhabited

/-- The code under which a variant without a constructor of its own is injected. -/
def RustError.code (e : RustError) : Nat := e.ctorIdx

/--
The model error that stands for a Rust error.

Seven variants keep a constructor because storage code tells them apart and the backends
return them under conditions that depend only on the arguments and the storage state. Every
other variant is a failure the runtime may report at will: `Io`, `Closed`, `ReadFailed`,
`WriteFailed`, `BlobOpenFailed`, `BlobSyncFailed`, `BlobResizeFailed`,
`PartitionCreationFailed`, `PartitionCorrupt`, `BlobCorrupt`, `InvalidChecksum` and
`BlobLayoutMismatch` (the model has one layout). They map to `injected`.

Two backend differences are visible through this projection. Tokio reports a short nonempty
read as `Io(UnexpectedEof)` where the other backends return `BlobInsufficientLength`. The
filesystem backends report every failed unlink of a named remove as `BlobMissing`.

No Rust error maps to `Error.invalidHandle`.
-/
def Error.ofRust : RustError → Error
  | .partitionNameInvalid => .partitionNameInvalid
  | .partitionMissing => .partitionMissing
  | .blobMissing => .blobMissing
  | .blobInsufficientLength => .blobInsufficientLength
  | .offsetOverflow => .offsetOverflow
  | .blobVersionMismatch => .blobVersionMismatch
  | .blobAlreadyOpen => .blobAlreadyOpen
  | e => .injected e.code

/-- No Rust error is an invalid handle. -/
theorem Error.ofRust_ne_invalidHandle (e : RustError) : Error.ofRust e ≠ .invalidHandle := by
  cases e <;> simp [Error.ofRust]

/-- Every Rust error is injected under its code, except the seven typed variants. -/
theorem Error.ofRust_injected_or_typed (e : RustError) :
    Error.ofRust e = .injected e.code ∨
      e ∈ [.partitionNameInvalid, .partitionMissing, .blobMissing, .blobInsufficientLength,
        .offsetOverflow, .blobVersionMismatch, .blobAlreadyOpen] := by
  cases e <;> simp [Error.ofRust]

end Commonware.Runtime
