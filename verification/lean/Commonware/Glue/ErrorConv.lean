import Commonware.Runtime.ErrorProjection
import Commonware.Std.Prelude
import Commonware.Extracted.commonware_runtime.Types

/-!
# Errors between extracted code and the model

```text
 commonware_runtime.Error  --tag-->  Runtime.RustError  --Error.ofRust-->  Runtime.Error
        (payloads)                    (variant only)                       (7 typed + injected)

 toModel  = Error.ofRust after tag
 ofModel  : Runtime.Error -> commonware_runtime.Error        what extracted code receives
```

`ofModel` is a right inverse of `toModel` wherever one exists: a typed error keeps its
variant, and `injected c` becomes the variant whose code is `c`. A code that no variant has
becomes `Io`. So every variant that `Error.ofRust` sends to `injected` is a reply of some
oracle answer, and no typed variant is ever injected.

Payloads are not modelled. Strings are one uninterpreted text, an `io::Error` is one
uninterpreted error, and the version a mismatch reports is uninterpreted. No theorem may
depend on a payload.
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- The variant of an extracted error, payloads dropped. -/
def errorTag : commonware_runtime.Error → RustError
  | .Exited => .exited
  | .Closed => .closed
  | .Aborted => .aborted
  | .Timeout => .timeout
  | .BindFailed => .bindFailed
  | .ConnectionFailed => .connectionFailed
  | .WriteFailed => .writeFailed
  | .ReadFailed => .readFailed
  | .SendFailed => .sendFailed
  | .RecvFailed => .recvFailed
  | .ResolveFailed _ => .resolveFailed
  | .PartitionNameInvalid _ => .partitionNameInvalid
  | .PartitionCreationFailed _ => .partitionCreationFailed
  | .PartitionMissing _ => .partitionMissing
  | .PartitionCorrupt _ => .partitionCorrupt
  | .BlobAlreadyOpen _ _ => .blobAlreadyOpen
  | .BlobOpenFailed _ _ _ => .blobOpenFailed
  | .BlobMissing _ _ => .blobMissing
  | .BlobResizeFailed _ _ _ => .blobResizeFailed
  | .BlobSyncFailed _ _ _ => .blobSyncFailed
  | .BlobInsufficientLength => .blobInsufficientLength
  | .BlobCorrupt _ _ _ => .blobCorrupt
  | .BlobLayoutMismatch _ _ => .blobLayoutMismatch
  | .BlobVersionMismatch _ _ => .blobVersionMismatch
  | .InvalidChecksum => .invalidChecksum
  | .OffsetOverflow => .offsetOverflow
  | .Io _ => .io

/-- The model error that stands for an extracted error. -/
def toModel (e : commonware_runtime.Error) : Error := Error.ofRust (errorTag e)

/-- The text of an error payload. The model does not determine it. -/
opaque payloadText : String

/-- The I/O error a backend's error carries. The model does not determine it. -/
opaque ioPayload : core.io.error.Error := ⟨0⟩

/-- The version a `BlobVersionMismatch` reports as found. The model does not determine it. -/
opaque foundVersion : commonware_runtime.BlobVersion := ⟨0⟩

/-- The version range a `BlobVersionMismatch` reports as expected. Not determined. -/
opaque expectedVersions : core.ops.range.RangeInclusive commonware_runtime.BlobVersion :=
  ⟨⟨0⟩, ⟨0⟩, false⟩

/-- An extracted error of the given variant. Payloads are uninterpreted. -/
def errorOfTag : RustError → commonware_runtime.Error
  | .exited => .Exited
  | .closed => .Closed
  | .aborted => .Aborted
  | .timeout => .Timeout
  | .bindFailed => .BindFailed
  | .connectionFailed => .ConnectionFailed
  | .writeFailed => .WriteFailed
  | .readFailed => .ReadFailed
  | .sendFailed => .SendFailed
  | .recvFailed => .RecvFailed
  | .resolveFailed => .ResolveFailed payloadText
  | .partitionNameInvalid => .PartitionNameInvalid payloadText
  | .partitionCreationFailed => .PartitionCreationFailed payloadText
  | .partitionMissing => .PartitionMissing payloadText
  | .partitionCorrupt => .PartitionCorrupt payloadText
  | .blobAlreadyOpen => .BlobAlreadyOpen payloadText payloadText
  | .blobOpenFailed => .BlobOpenFailed payloadText payloadText ioPayload
  | .blobMissing => .BlobMissing payloadText payloadText
  | .blobResizeFailed => .BlobResizeFailed payloadText payloadText ioPayload
  | .blobSyncFailed => .BlobSyncFailed payloadText payloadText ioPayload
  | .blobInsufficientLength => .BlobInsufficientLength
  | .blobCorrupt => .BlobCorrupt payloadText payloadText payloadText
  | .blobLayoutMismatch => .BlobLayoutMismatch ⟨.V1, .V1, false⟩ .V1
  | .blobVersionMismatch => .BlobVersionMismatch expectedVersions foundVersion
  | .invalidChecksum => .InvalidChecksum
  | .offsetOverflow => .OffsetOverflow
  | .io => .Io ioPayload

@[simp] theorem errorTag_errorOfTag (t : RustError) : errorTag (errorOfTag t) = t := by
  cases t <;> rfl

/-- The variant with the given code. A code that no variant has gives `io`. -/
def tagOfCode : Nat → RustError
  | 0 => .exited | 1 => .closed | 2 => .aborted | 3 => .timeout | 4 => .bindFailed
  | 5 => .connectionFailed | 6 => .writeFailed | 7 => .readFailed | 8 => .sendFailed
  | 9 => .recvFailed | 10 => .resolveFailed | 11 => .partitionNameInvalid
  | 12 => .partitionCreationFailed | 13 => .partitionMissing | 14 => .partitionCorrupt
  | 15 => .blobAlreadyOpen | 16 => .blobOpenFailed | 17 => .blobMissing
  | 18 => .blobResizeFailed | 19 => .blobSyncFailed | 20 => .blobInsufficientLength
  | 21 => .blobCorrupt | 22 => .blobLayoutMismatch | 23 => .blobVersionMismatch
  | 24 => .invalidChecksum | 25 => .offsetOverflow | _ => .io

theorem tagOfCode_code (t : RustError) : tagOfCode t.code = t := by
  cases t <;> rfl

/--
The extracted error that code receives for a model error.

`invalidHandle` has no Rust variant. The model operations never return it to extracted code
(`Runtime.awaitReply` makes it unreachable), so its image does not matter.
-/
def ofModel : Error → commonware_runtime.Error
  | .injected c =>
    if Error.ofRust (tagOfCode c) = .injected c then errorOfTag (tagOfCode c) else errorOfTag .io
  | .partitionNameInvalid => errorOfTag .partitionNameInvalid
  | .partitionMissing => errorOfTag .partitionMissing
  | .blobMissing => errorOfTag .blobMissing
  | .blobInsufficientLength => errorOfTag .blobInsufficientLength
  | .offsetOverflow => errorOfTag .offsetOverflow
  | .blobVersionMismatch => errorOfTag .blobVersionMismatch
  | .blobAlreadyOpen => errorOfTag .blobAlreadyOpen
  | .invalidHandle => errorOfTag .closed

/-- No extracted error stands for an invalid handle. -/
theorem toModel_ne_invalidHandle (e : commonware_runtime.Error) : toModel e ≠ .invalidHandle :=
  Error.ofRust_ne_invalidHandle _

/-- From Rust to the model and back keeps the variant. -/
theorem errorTag_ofModel_toModel (e : commonware_runtime.Error) :
    errorTag (ofModel (toModel e)) = errorTag e := by
  cases e <;> rfl

/-- An injected error stays injected, under the code of the variant code receives. -/
theorem toModel_ofModel_injected (c : Nat) :
    ∃ c', toModel (ofModel (.injected c)) = .injected c' := by
  by_cases h : Error.ofRust (tagOfCode c) = .injected c
  · exact ⟨c, by simp only [ofModel, toModel, h, ite_true, errorTag_errorOfTag]⟩
  · refine ⟨RustError.io.code, ?_⟩
    simp only [ofModel, toModel, h, ite_false, errorTag_errorOfTag]
    rfl

/-- The code of a variant that `Error.ofRust` injects comes back as that variant. -/
theorem toModel_ofModel_of_ofRust {t : RustError} {c : Nat} (h : Error.ofRust t = .injected c) :
    toModel (ofModel (.injected c)) = .injected c ∧ errorTag (ofModel (.injected c)) = t := by
  have hc : c = t.code := by
    cases t <;> simp [Error.ofRust] at h <;> exact h.symm
  subst hc
  simp only [ofModel, toModel, tagOfCode_code, h, ite_true, errorTag_errorOfTag, and_self]

/--
Every model error that is not `injected` or `invalidHandle` is one of the seven typed
errors, and comes back unchanged.
-/
theorem toModel_ofModel_typed {m : Error} (hi : ∀ c, m ≠ .injected c) (hh : m ≠ .invalidHandle) :
    toModel (ofModel m) = m := by
  cases m with
  | injected c => exact absurd rfl (hi c)
  | invalidHandle => exact absurd rfl hh
  | _ => rfl

/-- The typed errors are exactly the variants storage code matches on. -/
theorem ofModel_typed :
    ofModel .partitionMissing = .PartitionMissing payloadText ∧
      ofModel .blobMissing = .BlobMissing payloadText payloadText ∧
      ofModel .blobInsufficientLength = .BlobInsufficientLength ∧
      ofModel .offsetOverflow = .OffsetOverflow ∧
      ofModel .partitionNameInvalid = .PartitionNameInvalid payloadText ∧
      ofModel .blobAlreadyOpen = .BlobAlreadyOpen payloadText payloadText ∧
      ofModel .blobVersionMismatch = .BlobVersionMismatch expectedVersions foundVersion :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

end Commonware.Glue
