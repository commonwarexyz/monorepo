//! SHA3-256 (FIPS 202) with a fixed-size digest.
//!
//! SHA3-256 and [Keccak256](crate::Keccak256) use different domain suffixes.
//! Their digests have the same length and distinct types.
//!
//! ```
//! use commonware_cryptography::Hasher;
//! use commonware_cryptography_keccak::Sha3_256;
//!
//! let mut state = Sha3_256::default();
//! state.update(b"a").update(b"bc");
//! let (fresh, digest) = state.finalize();
//! assert_eq!(digest, Sha3_256::hash(&[b"abc"]));
//! assert_eq!(fresh.finalize().1, Sha3_256::hash(&[]));
//! ```

use crate::sha3_256::{LANES, strided_layout};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedArray, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{Hasher, StridedLayout, hash::hash_many_bytes, strided};
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_parallel::Strategy;
use commonware_utils::{Array, Span, sequence::FixedBytes};
use core::{
    cmp::Ordering,
    fmt::{Debug, Display},
    num::NonZeroUsize,
    ops::Deref,
};
use rand_core::CryptoRng;
use zeroize::Zeroize;

/// SHA3-256 with a 32-byte digest.
#[derive(Debug, Default)]
pub struct Sha3_256(crate::Hasher);

impl Hasher for Sha3_256 {
    type Digest = Digest;

    #[inline]
    fn hash(parts: &[&[u8]]) -> Digest {
        Digest(crate::hash_parts(parts))
    }

    #[inline]
    fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Digest, Digest) {
        let (a, b) = crate::hash_pair_parts(left, right);
        (Digest(a), Digest(b))
    }

    fn hash_many<M: AsRef<[u8]> + Sync>(messages: &[M], strategy: &impl Strategy) -> Vec<Digest> {
        hash_many_bytes(messages, NonZeroUsize::MIN, strategy, crate::hash_many)
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        strided_layout(len, 2)
    }

    fn strided_pair_layout(len: usize) -> Option<StridedLayout> {
        // A pair can absorb its parts directly without packing them into slots.
        strided_layout(len, 3)
    }

    fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Digest]) {
        strided::hash_bytes::<Self, LANES, 32>(buffer, stride, len, out, crate::hash_many);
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

/// The 32 output bytes of SHA3-256 in digest order.
#[derive(Clone, Copy, Eq, PartialEq, Hash, FixedArray, Zeroize)]
#[fixed_array(infallible)]
#[repr(transparent)]
pub struct Digest(pub [u8; 32]);

impl Ord for Digest {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        FixedBytes::new(self.0).cmp(&FixedBytes::new(other.0))
    }
}

impl PartialOrd for Digest {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Digest {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let len = u.int_in_range(0..=256)?;
        let data = u.bytes(len)?;
        Ok(Sha3_256::hash(&[data]))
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
        let array = <[u8; 32]>::read(buf)?;
        Ok(Self(array))
    }
}

impl FixedSize for Digest {
    const SIZE: usize = 32;
}

impl Span for Digest {}

impl Array for Digest {}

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

impl commonware_cryptography::Digest for Digest {
    type Raw = [u8; 32];

    const EMPTY: Self = Self([0u8; 32]);

    fn raw(&self) -> &Self::Raw {
        &self.0
    }
}

impl Random for Digest {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut array = [0u8; 32];
        rng.fill_bytes(&mut array);
        Self(array)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Keccak256;
    use commonware_codec::{Copying, DecodeExt, Encode};
    use commonware_cryptography::{Digest as _, test};
    use commonware_formatting::hex;
    use commonware_parallel::mocks::explore;
    use core::array;
    use sha3::Digest as _;

    #[test]
    fn streaming_and_strided() {
        test::hasher_multiple_runs::<Sha3_256>();
        assert_eq!(Sha3_256::strided_layout(72), strided_layout(72, 2));
        assert_eq!(Sha3_256::strided_pair_layout(72), strided_layout(72, 3));
        test::hash_strided::<Sha3_256>();
    }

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
