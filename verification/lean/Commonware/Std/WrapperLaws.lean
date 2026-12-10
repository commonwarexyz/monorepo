import Commonware.Core.IntLemmas
import Commonware.Extracted.commonware_cryptography.Funs
import Commonware.Extracted.commonware_formatting.Funs

/-!
# Generated wrappers around a dependency

`Crc32::checksum` and `commonware_formatting::hex` are generated from their Rust bodies. Each
calls one function of a dependency, whose model is in Std (CrcFast.lean, Hex.lean). These
lemmas state the result of the generated function. A proof rewrites with them.
-/

/-- Widening a `u32` to `u64` and casting back gives the value. -/
theorem Commonware.Std.u32_to_u64_to_u32 (c : U32) : U64.toU32 (UInt32.toUInt64 c) = c := by
  apply Commonware.RInt.toInt_inj.mp
  rw [U64.toU32, Commonware.RInt.toInt_cast_of_inRange]
  · rfl
  · exact Commonware.RInt.inRange_toInt c

/--
`Crc32::checksum` returns the CRC-32C of its input. The body is
`crc_fast::checksum(Crc32Iscsi, data) as u32`.
Premises: none.
Outcomes: always `ok (Commonware.Std.crc32 data)`. It does not panic, touch the world or
diverge.
-/
theorem commonware_cryptography.crc32.Crc32.checksum_eq (data : Array U8) :
    commonware_cryptography.crc32.Crc32.checksum data = pure (Commonware.Std.crc32 data) := by
  simp [commonware_cryptography.crc32.Crc32.checksum, commonware_cryptography.crc32.ALGORITHM,
    crc_fast.checksum_iscsi_eq, Commonware.Std.u32_to_u64_to_u32]

/--
`hex` returns the lowercase hex text of its input, two digits per byte. The body is
`const_hex::encode(bytes)`.
Premises: none.
Outcomes: always `ok (Commonware.Std.hexEncode bytes)`. It does not panic, touch the world
or diverge.
-/
theorem commonware_formatting.hex_eq (bytes : Array U8) :
    commonware_formatting.hex bytes = pure (Commonware.Std.hexEncode bytes) := by
  simp [commonware_formatting.hex, const_hex.encode_ref_eq]

/-- The fact that journal proofs take as the field `hex_pure`, now a theorem. -/
theorem commonware_formatting.hex_pure (a : Array U8) :
    ∃ s, commonware_formatting.hex a = pure s :=
  ⟨_, commonware_formatting.hex_eq a⟩
