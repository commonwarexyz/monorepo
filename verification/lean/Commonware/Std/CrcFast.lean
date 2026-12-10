import Commonware.Std.RuntimeItems
import Commonware.Extracted.commonware_cryptography.Stubs

/-!
# `crc_fast`

`crc_fast::checksum(algorithm, data)` of the `crc-fast` crate: "Computes the CRC checksum for
the given data using the specified algorithm." It returns the checksum in a `u64`, of which a
32-bit algorithm uses the low 32 bits. The generated Stubs.lean of commonware_cryptography
declares the type `CrcAlgorithm` from its Rust definition. Generated Types.lean imports
this module, so the generated code calls this model.

Only `Crc32Iscsi` (CRC-32C) has a meaning here, the uninterpreted `Commonware.Std.crc32`. Every
other algorithm is uninterpreted as a whole.
-/

namespace Commonware.Std

/-- The checksum of an algorithm other than `Crc32Iscsi`. Uninterpreted. -/
opaque crcOther : crc_fast.CrcAlgorithm → Array U8 → U64

end Commonware.Std

/-- `crc_fast::checksum`. -/
def crc_fast.checksum (algorithm : crc_fast.CrcAlgorithm) (data : Array U8) : M U64 :=
  match algorithm with
  | .Crc32Iscsi => pure (Commonware.Std.crc32 data).toUInt64
  | other => pure (Commonware.Std.crcOther other data)

theorem crc_fast.checksum_iscsi_eq (data : Array U8) :
    crc_fast.checksum .Crc32Iscsi data = pure (Commonware.Std.crc32 data).toUInt64 := rfl
