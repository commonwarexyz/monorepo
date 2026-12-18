//! SHA3-256 (FIPS 202) using Commonware Keccak-f.
//!
//! SHA3-256 and [Keccak256](crate::native::Keccak256) use different domain suffixes.
//! Their digests have the same length and distinct types.
//!
//! ```
//! use commonware_cryptography_keccak::Sha3_256;
//! use commonware_cryptography_traits::Hasher;
//!
//! let mut state = Sha3_256::default();
//! state.update(b"a").update(b"bc");
//! let (fresh, digest) = state.finalize();
//! assert_eq!(digest, Sha3_256::hash(&[b"abc"]));
//! assert_eq!(fresh.finalize().1, Sha3_256::hash(&[]));
//! ```

use crate::native as keccak;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography_traits::{Hasher, StridedLayout, hash_many_bytes, strided};
use commonware_parallel::Strategy;

commonware_cryptography_traits::define_digest!("SHA3-256", 32, Sha3_256);

/// The underlying incremental SHA3-256 implementation.
pub type CoreSha3_256 = keccak::Hasher;

/// SHA3-256 with a 32-byte digest.
#[derive(Debug, Default)]
pub struct Sha3_256(CoreSha3_256);

impl Hasher for Sha3_256 {
    type Digest = Digest;

    #[inline]
    fn hash(parts: &[&[u8]]) -> Digest {
        Digest(keccak::hash_parts(parts))
    }

    #[inline]
    fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Digest, Digest) {
        let (a, b) = keccak::hash_pair_parts(left, right);
        (Digest(a), Digest(b))
    }

    fn hash_many<M: AsRef<[u8]> + Sync>(messages: &[M], strategy: &impl Strategy) -> Vec<Digest> {
        hash_many_bytes(messages, 1, strategy, keccak::hash_many)
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        keccak::WIDTH.layout(len, 2)
    }

    fn strided_pair_layout(len: usize) -> Option<StridedLayout> {
        // A pair can absorb its parts directly without packing them into slots.
        keccak::WIDTH.layout(len, 3)
    }

    fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Digest]) {
        strided::hash_bytes::<Self, 8, 32>(buffer, stride, len, out, keccak::hash_many);
    }

    #[inline]
    fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    #[inline]
    fn finalize(self) -> (Self, Digest) {
        (Self::default(), Digest(self.0.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::Keccak256;
    use commonware_codec::{Copying, DecodeExt, Encode};
    use commonware_cryptography_traits::Digest as _;
    use commonware_formatting::hex;
    use commonware_parallel::mocks::explore;
    use core::array;
    use sha3::Digest as _;
    use zeroize::Zeroize;

    #[test]
    fn sha3_padding_and_digest_encoding() {
        // SHA3-256 and Keccak-256 share the permutation and rate but select different domains.
        let empty = hex!("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        let abc = hex!("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        assert_eq!(Sha3_256::hash(&[]), Digest(empty));
        let mut digest = Sha3_256::hash(&[b"a", b"", b"bc"]);
        assert_eq!(digest, Digest(abc));
        assert_ne!(digest.as_ref(), Keccak256::hash(&[b"abc"]).as_ref());

        // Every 32-byte string is a digest. Short and trailing encodings must fail.
        assert_eq!(digest.encode().as_ref(), abc);
        assert_eq!(Digest::decode(Copying(&abc[..])).unwrap(), digest);
        assert!(Digest::decode(Copying(&abc[..31])).is_err());
        assert!(Digest::decode(Copying(&[0u8; 33][..])).is_err());
        digest.zeroize();
        assert_eq!(digest, Digest::EMPTY);
    }

    #[test]
    fn strategy_preserves_independent_messages() {
        // Mix empty, aliased, short and multi-block messages in one batch.
        let bytes: [u8; 4200] = array::from_fn(|i| (i % 251) as u8);
        let mut messages: [&[u8]; 65] = array::from_fn(|i| &bytes[i..i + 72]);
        messages[15] = &bytes[..4096];
        messages[33] = &[];
        let expected: Vec<_> = messages
            .iter()
            .map(|m| Digest(sha3::Sha3_256::digest(m).into()))
            .collect();

        // The caller can split the batch at any message boundary.
        let parts = [&bytes[..135], &[], &bytes[135..4096]];
        explore(|strategy| {
            assert_eq!(Sha3_256::hash_across(&parts, strategy), expected[15]);
            assert_eq!(
                Sha3_256::hash_pair(&parts, &[], strategy),
                (expected[15], expected[33])
            );
            assert_eq!(Sha3_256::hash_many(&messages, strategy), expected);
            assert!(Sha3_256::hash_many::<&[u8]>(&[], strategy).is_empty());
        });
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
