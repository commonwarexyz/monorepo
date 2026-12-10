import Commonware.Std.Bytes

/-!
# CRC-32C

The CRC-32C (Castagnoli) checksum that `crc_fast::checksum` computes for
`CrcAlgorithm::Crc32Iscsi` (Std/CrcFast.lean). `crc_fast` picks a SIMD routine per machine,
so the model states the function, not the routine.
-/

namespace Commonware.Std

/-- The table of CRC-32C (Castagnoli, reflected polynomial `0x82F63B78`), one entry per byte. -/
def crc32cTable : Array UInt32 :=
  (Array.range 256).map fun n =>
    (List.range 8).foldl
      (fun c _ => if c &&& 1 = 1 then (c >>> 1) ^^^ 0x82F63B78 else c >>> 1) n.toUInt32

/-- CRC-32C of a byte string. The check value of `"123456789"` is `0xE3069283`. -/
def crc32cImpl (bytes : Array U8) : U32 :=
  let step (crc : UInt32) (b : UInt8) : UInt32 :=
    (crc >>> 8) ^^^ crc32cTable[((crc ^^^ b.toUInt32) &&& 0xFF).toNat]!
  bytes.foldl step (0xFFFFFFFF : UInt32) ^^^ 0xFFFFFFFF

/--
CRC32 of a byte string: the CRC-32C that the Rust computes, by its definition `crc32cImpl`.
No theorem may assume collision freedom. It is affine in the bytes (`byteAffine_crc32`).
-/
def crc32 (bytes : Array U8) : U32 := crc32cImpl bytes

end Commonware.Std
