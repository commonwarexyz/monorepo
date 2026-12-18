//! CRC32C implementation of the `Hasher` trait.
//!
//! RFC 3720 specifies the Castagnoli polynomial (0x1EDC6F41). The digest stores the checksum as
//! four bytes in big-endian order.
//!
//! # Warning
//!
//! CRC32 is not a cryptographic hash function. It is designed for error
//! detection, not security. Use SHA-256 or Blake3 for cryptographic purposes.
//!
//! # Example
//!
//! ```rust
//! use commonware_cryptography_crc::Crc32;
//! use commonware_cryptography_traits::Hasher;
//!
//! // One-shot checksum (returns u32 directly)
//! let checksum: u32 = Crc32::checksum(b"hello world");
//!
//! // Using the Hasher trait
//! let mut hasher = Crc32::default();
//! hasher.update(b"hello ");
//! hasher.update(b"world");
//! let (_hasher, digest) = hasher.finalize();
//!
//! // Convert digest to u32
//! assert_eq!(digest.as_u32(), checksum);
//! ```

use crate::{checksum as crc32c, checksum_parts, extend};
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedArray, FixedSize, Read, ReadExt, Write};
use commonware_cryptography_traits::Hasher;
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_parallel::Strategy;
use commonware_utils::{Array, Span};
use core::{
    fmt::{Debug, Display},
    ops::Deref,
};
use rand_core::CryptoRng;

/// Size of a CRC32 checksum in bytes.
const SIZE: usize = 4;

/// Extend a CRC-32C checksum one bit at a time for differential testing.
#[cfg(any(test, all(feature = "fuzz", not(commonware_stability_BETA))))]
#[doc(hidden)]
pub fn bitwise(checksum: u32, data: &[u8]) -> u32 {
    let mut crc = !checksum;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82F6_3B78 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// Incremental CRC-32C hasher. Finalizing a stream resets the checksum to zero.
#[derive(Debug, Default)]
pub struct Crc32 {
    checksum: u32,
}

impl Crc32 {
    /// Compute the CRC-32C checksum of `data`.
    #[inline]
    pub fn checksum(data: &[u8]) -> u32 {
        crc32c(data)
    }

    /// Continue a stream from its finalized CRC-32C checksum.
    pub const fn resume(checksum: u32) -> Self {
        Self { checksum }
    }
}

impl Hasher for Crc32 {
    type Digest = Digest;

    #[inline]
    fn hash(parts: &[&[u8]]) -> Self::Digest {
        checksum_parts(parts).into()
    }

    fn hash_pair(
        left: &[&[u8]],
        right: &[&[u8]],
        _strategy: &impl Strategy,
    ) -> (Self::Digest, Self::Digest) {
        (Self::hash(left), Self::hash(right))
    }

    #[inline]
    fn update(&mut self, message: &[u8]) -> &mut Self {
        self.checksum = extend(self.checksum, message);
        self
    }

    #[inline]
    fn finalize(self) -> (Self, Self::Digest) {
        (Self::default(), self.checksum.into())
    }
}

/// Digest of a CRC32 hashing operation (4 bytes).
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, FixedArray)]
#[fixed_array(infallible)]
#[repr(transparent)]
pub struct Digest(pub [u8; SIZE]);

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Digest {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        // Generate random bytes and compute their CRC32 checksum
        let len = u.int_in_range(0..=256)?;
        let data = u.bytes(len)?;
        Ok(Crc32::hash(&[data]))
    }
}

impl Digest {
    /// Get the digest as a `u32` value.
    #[inline]
    pub const fn as_u32(&self) -> u32 {
        u32::from_be_bytes(self.0)
    }
}

impl Write for Digest {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
    }
}

impl Read for Digest {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let array = <[u8; SIZE]>::read(buf)?;
        Ok(Self(array))
    }
}

impl FixedSize for Digest {
    const SIZE: usize = SIZE;
}

impl Span for Digest {}

impl Array for Digest {}

impl From<u32> for Digest {
    fn from(value: u32) -> Self {
        Self(value.to_be_bytes())
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for Digest {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Debug for Digest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.0))
    }
}

impl Display for Digest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.0))
    }
}

impl commonware_cryptography_traits::Digest for Digest {
    const EMPTY: Self = Self([0u8; SIZE]);
}

impl Random for Digest {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut array = [0u8; SIZE];
        rng.fill_bytes(&mut array);
        Self(array)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, DecodeExt, Encode};
    use commonware_cryptography_traits::Hasher;

    fn verify(data: &[u8], expected: u32) {
        assert_eq!(bitwise(0, data), expected);
        assert_eq!(Crc32::checksum(data), expected);
    }

    /// Generate deterministic test data: sequential bytes wrapping at 256.
    fn sequential_data(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i & 0xFF) as u8).collect()
    }

    /// Test vectors from RFC 3720 Appendix B.4 "CRC Examples".
    /// https://datatracker.ietf.org/doc/html/rfc3720#appendix-B.4
    #[test]
    fn rfc3720_test_vectors() {
        // 32 bytes of zeros -> CRC = aa 36 91 8a
        verify(&[0x00; 32], 0x8A9136AA);

        // 32 bytes of 0xFF -> CRC = 43 ab a8 62
        verify(&[0xFF; 32], 0x62A8AB43);

        // 32 bytes ascending (0x00..0x1F) -> CRC = 4e 79 dd 46
        let ascending: Vec<u8> = (0x00..0x20).collect();
        verify(&ascending, 0x46DD794E);

        // 32 bytes descending (0x1F..0x00) -> CRC = 5c db 3f 11
        let descending: Vec<u8> = (0x00..0x20).rev().collect();
        verify(&descending, 0x113FDB5C);

        // iSCSI SCSI Read (10) Command PDU -> CRC = 56 3a 96 d9
        let iscsi_read_pdu: [u8; 48] = [
            0x01, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x14,
            0x00, 0x00, 0x00, 0x18, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        verify(&iscsi_read_pdu, 0xD9963A56);
    }

    /// Additional test vectors from external sources.
    /// https://reveng.sourceforge.io/crc-catalogue/17plus.htm#crc.cat.crc-32c
    /// https://github.com/ICRAR/crc32c/blob/master/test/test_crc32c.py
    /// https://github.com/google/leveldb/blob/main/util/crc32c_test.cc
    #[test]
    fn external_test_vectors() {
        // CRC catalogue test vector
        verify(b"", 0x00000000);
        verify(b"123456789", 0xE3069283);

        // ICRAR test vectors
        verify(b"23456789", 0xBFE92A83);
        verify(b"The quick brown fox jumps over the lazy dog", 0x22620404);

        // LevelDB test vector: sequential 0x01-0xF0 (240 bytes)
        let sequential_240: Vec<u8> = (0x01..=0xF0).collect();
        verify(&sequential_240, 0x24C5D375);
    }

    /// Reference checksums for the repeating byte sequence 0, 1, ..., 255.
    #[test]
    fn simd_boundaries() {
        const EXPECTED: &[(usize, u32)] = &[
            (0, 0x00000000),
            (1, 0x527D5351),
            (2, 0x030AF4D1),
            (3, 0x92FD4BFA),
            (4, 0xD9331AA3),
            (7, 0xA359ED4C),
            (8, 0x8A2CBC3B),
            (9, 0x7144C5A8),
            (15, 0x68EF03F6),
            (16, 0xD9C908EB),
            (17, 0x38435E17),
            (31, 0xE95CABCB),
            (32, 0x46DD794E), // Matches RFC 3720
            (33, 0x9F85A26D),
            (63, 0x7A873004),
            (64, 0xFB6D36EB),
            (65, 0x694420FA),
            (127, 0x6C31BD0C),
            (128, 0x30D9C515),
            (129, 0xF514629F),
            (255, 0x8953C482),
            (256, 0x9C44184B),
            (257, 0x8A13A1CE),
            (511, 0x35348950),
            (512, 0xAE10EE5A),
            (513, 0x6814B154),
            (1023, 0x0C8F24D0),
            (1024, 0x2CDF6E8F),
            (1025, 0x8EB48B63),
            (4095, 0xBCB5BD82),
            (4096, 0x9C71FE32),
            (4097, 0x83391BE9),
        ];

        for &(size, expected) in EXPECTED {
            let data = sequential_data(size);
            verify(&data, expected);
        }
    }

    /// Verify incremental hashing produces the same result regardless of chunk size.
    #[test]
    fn chunk_size_independence() {
        let data = sequential_data(1024);
        let expected = bitwise(0, &data);

        // Test chunk sizes from 1 to 64 bytes
        for chunk_size in 1..=64 {
            let mut hasher = Crc32::default();
            for chunk in data.chunks(chunk_size) {
                hasher.update(chunk);
            }
            assert_eq!(hasher.finalize().1.as_u32(), expected);
        }
    }

    /// Test with unaligned data by processing at different offsets within a buffer.
    #[test]
    fn alignment_independence() {
        let data = sequential_data(4096 + 16);
        for offset in 0..16 {
            let window = &data[offset..offset + 4096];
            assert_eq!(Crc32::checksum(window), bitwise(0, window));
        }
    }

    #[test]
    fn test_crc32_hasher_trait() {
        let msg = b"hello world";

        // Generate initial hash using Hasher trait
        let mut hasher = Crc32::default();
        hasher.update(msg);
        let (hasher, digest) = hasher.finalize();
        assert!(Digest::decode(Copying(&digest)).is_ok());

        // Verify against reference
        let expected = bitwise(0, msg);
        assert_eq!(digest.as_u32(), expected);

        // Reuse the reset hasher returned by finalize
        let mut hasher = hasher;
        hasher.update(msg);
        let (_, digest2) = hasher.finalize();
        assert_eq!(digest, digest2);

        // Test Hasher::hash convenience method
        let hash = Crc32::hash(&[msg]);
        assert_eq!(hash.as_u32(), expected);

        // Test multi-part one-shot
        let hash = Crc32::hash(&[b"hello", b" world"]);
        assert_eq!(hash.as_u32(), expected);
    }

    /// Verify a resumed hasher continues the original stream and that finalize returns
    /// a hasher reset to the default state, not the resumed state.
    #[test]
    fn resumed_hasher_resets_after_finalize() {
        let prefix = b"durable prefix";
        let suffix = b"new suffix";
        let mut hasher = Crc32::resume(Crc32::checksum(prefix));
        hasher.update(suffix);

        let (mut hasher, digest) = hasher.finalize();
        assert_eq!(
            digest.as_u32(),
            Crc32::hash(&[prefix.as_slice(), suffix.as_slice()]).as_u32()
        );

        hasher.update(suffix);
        let (_, digest) = hasher.finalize();
        assert_eq!(digest.as_u32(), Crc32::checksum(suffix));
    }

    /// Verify a resumed stream matches the one-shot checksum for every split point.
    ///
    /// Suffix lengths sweep 0..=4097, including both empty-prefix and
    /// empty-suffix edges.
    #[test]
    fn resume_split_independence() {
        let data = sequential_data(4097);
        let expected = bitwise(0, &data);
        let mut prefix = 0;
        for split in 0..=data.len() {
            let mut hasher = Crc32::resume(prefix);
            hasher.update(&data[split..]);
            assert_eq!(hasher.finalize().1.as_u32(), expected);
            if let Some(byte) = data.get(split) {
                prefix = bitwise(prefix, core::slice::from_ref(byte));
            }
        }
    }

    /// Verify finalizing a resumed hasher without updates returns the resumed checksum,
    /// including values that never came from hashing data.
    #[test]
    fn resume_finalize_round_trip() {
        for checksum in [
            0x00000000,
            0xFFFFFFFF,
            0xDEADBEEF,
            Crc32::checksum(b"resume"),
        ] {
            assert_eq!(Crc32::resume(checksum).finalize().1.as_u32(), checksum);
        }
    }

    #[test]
    fn test_crc32_len() {
        assert_eq!(Digest::SIZE, SIZE);
        assert_eq!(SIZE, 4);
    }

    #[test]
    fn test_codec() {
        let digest = Crc32::hash(&[b"123456789"]);
        let encoded = digest.encode();
        assert_eq!(encoded.as_ref(), &[0xe3, 0x06, 0x92, 0x83]);

        let decoded = Digest::decode(encoded).unwrap();
        assert_eq!(digest, decoded);
    }

    #[test]
    fn test_digest_from_u32() {
        let value: u32 = 0xDEADBEEF;
        let digest = Digest::from(value);
        assert_eq!(digest.as_u32(), value);
        assert_eq!(digest.0, [0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn test_checksum_returns_u32() {
        // Verify the one-shot checksum returns u32 directly
        let checksum: u32 = Crc32::checksum(b"test");
        let expected = bitwise(0, b"test");
        assert_eq!(checksum, expected);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Digest>,
        }
    }
}
