//! BLAKE3 implementation of the [Hasher] trait.
//!
//! [Hasher::hash_across] lets the [Strategy] partition complete BLAKE3 chunks.
//! The final batch also hashes any trailing bytes. This type uses the `blake3` crate.
//!
//! # Example
//! ```rust
//! use commonware_cryptography::{Hasher, blake3::Blake3};
//! use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
//! use commonware_utils::NZUsize;
//!
//! // Hash data in a single shot
//! let digest = Blake3::hash(&[b"hello,", b"world!"]);
//! println!("digest: {:?}", digest);
//!
//! // Or stream data incrementally
//! let mut hasher = Blake3::default();
//! hasher.update(b"hello,");
//! hasher.update(b"world!");
//! let (_hasher, digest) = hasher.finalize();
//! println!("digest: {:?}", digest);
//!
//! // Hash a long message across a thread pool
//! let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
//! let message = vec![7u8; 1 << 20];
//! assert_eq!(
//!     Blake3::hash_across(&[&message], &strategy),
//!     Blake3::hash(&[&message]),
//! );
//! ```

use crate::Hasher;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use blake3::{
    Hash,
    hazmat::{HasherExt as _, Mode, merge_subtrees_non_root, merge_subtrees_root},
};
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedArray, FixedSize, Read, ReadExt, Write};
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

mod transcript;
mod tree;

pub use transcript::XofReader;
pub use tree::{Backend, hash_across, hash_many};

/// Re-export [blake3::Hasher] as `CoreBlake3` for external use if needed.
pub type CoreBlake3 = blake3::Hasher;

const DIGEST_LENGTH: usize = blake3::OUT_LEN;

/// BLAKE3 hasher.
///
/// This type does not yet meet the wiping requirements of [crate::SecretHasher] and
/// [crate::transcript::Hasher]. A snapshot leaves copies of the key or chaining value and the last
/// input block in memory. Deriving noise and starting a forked or resumed transcript leave copies
/// of the derived state, which is keyed with the parent summary.
/// `commonware_cryptography_blake3::Blake3` computes the same digests and wipes these buffers.
#[derive(Clone, Debug, Default, Zeroize)]
pub struct Blake3 {
    hasher: CoreBlake3,
}

impl Backend for Blake3 {
    // The `blake3` crate hashes up to 16 inputs at once. Thirty-two chunks fill that width twice,
    // and their 16 parents fill it again.
    const MAX_GATHER_CHUNKS: NonZeroUsize = NonZeroUsize::new(32).unwrap();

    fn start(offset: u64) -> Self {
        let mut state = Self::default();
        state.hasher.set_input_offset(offset);
        state
    }

    fn finish(self) -> [u8; 32] {
        self.hasher.finalize_non_root()
    }

    fn hash_subtree(input: &[u8], offset: u64) -> [u8; 32] {
        let mut hasher = Self::start(offset);
        hasher.update(input);
        hasher.finish()
    }

    fn merge(left: &[u8; 32], right: &[u8; 32], root: bool) -> [u8; 32] {
        if root {
            *merge_subtrees_root(left, right, Mode::Hash).as_bytes()
        } else {
            merge_subtrees_non_root(left, right, Mode::Hash)
        }
    }
}

impl Hasher for Blake3 {
    type Digest = Digest;

    fn hash(parts: &[&[u8]]) -> Self::Digest {
        let mut hasher = CoreBlake3::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }

    fn hash_across(parts: &[&[u8]], strategy: &impl Strategy) -> Self::Digest {
        hash_across::<Self>(parts, strategy)
    }

    fn hash_pair(
        left: &[&[u8]],
        right: &[&[u8]],
        strategy: &impl Strategy,
    ) -> (Self::Digest, Self::Digest) {
        (
            Self::hash_across(left, strategy),
            Self::hash_across(right, strategy),
        )
    }

    fn hash_many<M: AsRef<[u8]> + Sync>(
        messages: &[M],
        strategy: &impl Strategy,
    ) -> Vec<Self::Digest> {
        hash_many::<Self, _>(
            messages,
            |batch| batch.iter().map(|m| Self::hash(&[m.as_ref()])).collect(),
            strategy,
        )
    }

    fn update(&mut self, message: &[u8]) -> &mut Self {
        self.hasher.update(message);
        self
    }

    fn finalize(self) -> (Self, Self::Digest) {
        let digest = self.hasher.finalize().into();
        (Self::default(), digest)
    }
}

/// Digest of a BLAKE3 hashing operation.
#[derive(Clone, Copy, Eq, PartialEq, Hash, FixedArray)]
#[fixed_array(infallible)]
#[repr(transparent)]
pub struct Digest(pub [u8; DIGEST_LENGTH]);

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
        // Generate random bytes and compute their Blake3 hash
        let len = u.int_in_range(0..=256)?;
        let data = u.bytes(len)?;
        Ok(Blake3::hash(&[data]))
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
        let array = <[u8; DIGEST_LENGTH]>::read(buf)?;
        Ok(Self(array))
    }
}

impl FixedSize for Digest {
    const SIZE: usize = DIGEST_LENGTH;
}

impl Span for Digest {}

impl Array for Digest {}

impl From<Hash> for Digest {
    fn from(value: Hash) -> Self {
        Self(value.into())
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

impl crate::Digest for Digest {
    const EMPTY: Self = Self([0u8; DIGEST_LENGTH]);
}

impl Random for Digest {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut array = [0u8; DIGEST_LENGTH];
        rng.fill_bytes(&mut array);
        Self(array)
    }
}

impl Zeroize for Digest {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blake3::CHUNK_LEN;
    use commonware_codec::{Copying, DecodeExt, Encode};
    use commonware_parallel::{
        Rayon,
        mocks::{Explorer, explore, inline},
        rayon::{ThreadPoolBuilder, Yield},
    };
    use commonware_utils::{NZUsize, TestRng};
    use rand::Rng as _;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc,
    };

    const HELLO_DIGEST: [u8; DIGEST_LENGTH] = commonware_formatting::hex!(
        "d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24"
    );

    /// Return `len` random bytes, distinct per `seed`.
    fn random(len: usize, seed: u64) -> Vec<u8> {
        let mut bytes = vec![0; len];
        TestRng::new(seed).fill_bytes(&mut bytes);
        bytes
    }

    #[test]
    fn test_blake3() {
        let msg = b"hello world";

        // Generate initial hash
        let mut hasher = Blake3::default();
        hasher.update(msg);
        let (hasher, digest) = hasher.finalize();
        assert!(Digest::decode(Copying(&digest)).is_ok());
        assert_eq!(digest.as_ref(), HELLO_DIGEST);

        // Reuse the reset hasher
        let mut hasher = hasher;
        hasher.update(msg);
        let (_, digest) = hasher.finalize();
        assert!(Digest::decode(Copying(&digest)).is_ok());
        assert_eq!(digest.as_ref(), HELLO_DIGEST);

        // Test one-shot hasher
        let hash = Blake3::hash(&[msg]);
        assert_eq!(hash.as_ref(), HELLO_DIGEST);

        // Test multi-part one-shot hasher
        let hash = Blake3::hash(&[b"hello", b" world"]);
        assert_eq!(hash.as_ref(), HELLO_DIGEST);
    }

    /// Official BLAKE3 test vectors. Hashing 16 KiB or more in one update reaches the 16-way
    /// AVX-512 chunk kernel, and 32 KiB or more also reaches the 16-way parent kernel.
    #[test]
    fn test_official_vectors() {
        const VECTORS: [(usize, [u8; DIGEST_LENGTH]); 3] = [
            (
                16384,
                commonware_formatting::hex!(
                    "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4"
                ),
            ),
            (
                31744,
                commonware_formatting::hex!(
                    "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47"
                ),
            ),
            (
                102400,
                commonware_formatting::hex!(
                    "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085"
                ),
            ),
        ];
        for (len, expected) in VECTORS {
            // The official input repeats the bytes 0 through 250.
            let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut hasher = Blake3::default();
            hasher.update(&input);
            let (_, digest) = hasher.finalize();
            assert_eq!(digest.as_ref(), expected, "len {len}");
        }
    }

    /// Part, chunk and subtree boundaries must not change the digest.
    #[test]
    fn test_hash_long_messages() {
        /// Size in bytes of a complete 16-chunk subtree.
        const GROUP: usize = 16 * CHUNK_LEN;

        let data = random((1 << 20) + 5000, 0);
        for len in [
            0,
            1,
            CHUNK_LEN,
            CHUNK_LEN + 1,
            3 * CHUNK_LEN + 7,
            GROUP - 1,
            GROUP,
            GROUP + 1,
            GROUP + CHUNK_LEN,
            2 * GROUP - 1,
            2 * GROUP,
            2 * GROUP + 1,
            2 * GROUP + 3 * CHUNK_LEN + 7,
            3 * GROUP + 17,
            128 * CHUNK_LEN - 1,
            128 * CHUNK_LEN,
            128 * CHUNK_LEN + GROUP + 1,
            384 * CHUNK_LEN + 17,
            (1 << 20) - 1,
            (1 << 20) + 1,
            (1 << 20) + 5000,
        ] {
            // Include empty parts on both sides of an aligned subtree boundary.
            let message = &data[..len];
            let expected: Digest = blake3::hash(message).into();
            let (a, b) = (len / 3, len / 3 + GROUP.min(len - len / 3));
            let (left, right) = message.split_at(GROUP.min(len));
            let splits: [Vec<&[u8]>; 4] = [
                vec![message],
                vec![&message[..a], &message[a..b], &message[b..]],
                vec![&[], left, &[], &[], right, &[]],
                message.chunks(1000).collect(),
            ];

            // Compare every partition with a single hash of the contiguous message.
            for parts in &splits {
                assert_eq!(Blake3::hash(parts), expected, "len={len}");
                assert_eq!(
                    explore(|strategy| Blake3::hash_across(parts, strategy)),
                    expected,
                    "len={len}"
                );
            }
        }
    }

    #[test]
    fn hash_many_splits_large_messages() {
        // Four equal batches split both long messages. Empty inputs sit on the cuts.
        let strategy = Explorer::parallel(&inline(NZUsize!(4)));
        let data = random(16 * CHUNK_LEN + 5, 9);
        let messages = [&data[..0], &data, &[], &[], &data[1..], &[]];
        let digests = hash_many::<Blake3, _>(
            &messages,
            |batch| {
                assert!(batch.iter().all(|m| m.is_empty()));
                batch.iter().map(|m| Blake3::hash(&[m])).collect()
            },
            &strategy,
        );

        // The two trees overlap in memory but have independent chunk counters.
        let expected = messages.map(|m| Digest::from(blake3::hash(m)));
        assert_eq!(digests, expected);
    }

    #[test]
    fn hash_many_preserves_message_order() {
        // Mix empty messages and multi-chunk inputs across uneven batch boundaries.
        let data = random(33 * CHUNK_LEN + 17, 7);
        let messages = [&data[..0], &data[..64], &data, &data[..32], &data[1..]];
        for batch in [&messages[..0], &messages[2..3], &messages[..]] {
            let expected: Vec<Digest> = batch.iter().map(|m| blake3::hash(m).into()).collect();
            assert_eq!(explore(|s| Blake3::hash_many(batch, s)), expected);
        }
    }

    /// A forced parallel plan submits one job once there are two complete
    /// chunks. The final batch handles any partial chunk.
    #[test]
    fn test_hash_splits_long_messages() {
        // One worker counts jobs while the strategy plans for four.
        let pool = Arc::new(ThreadPoolBuilder::new(NZUsize!(1)).build().unwrap());
        let strategy =
            Explorer::parallel(&Rayon::with_pool(pool.clone()).with_parallelism(NZUsize!(4)));
        let data = random(257 * CHUNK_LEN, 0);
        for (len, jobs) in [
            (CHUNK_LEN, 0),
            (CHUNK_LEN + 1, 0),
            (2 * CHUNK_LEN, 1),
            (2 * CHUNK_LEN + 1, 1),
            (17 * CHUNK_LEN, 1),
            (data.len(), 1),
        ] {
            let done = Arc::new(AtomicBool::new(false));
            let (started, ready) = mpsc::channel();
            let (sender, receiver) = mpsc::channel();
            pool.spawn({
                let done = done.clone();
                let pool = pool.clone();
                move || {
                    started.send(()).unwrap();
                    let mut jobs = 0;
                    while !done.load(Relaxed) {
                        if pool.yield_now() == Some(Yield::Executed) {
                            jobs += 1;
                        }
                    }
                    sender.send(jobs).unwrap();
                }
            });
            ready.recv().unwrap();

            // Hash, then release the worker and compare its job count.
            let message = &data[..len];
            let digest = Blake3::hash_across(&[message], &strategy);
            done.store(true, Relaxed);
            assert_eq!(digest, blake3::hash(message).into(), "len={len}");
            assert_eq!(receiver.recv().unwrap(), jobs, "len={len}");
        }
    }

    #[test]
    fn test_blake3_len() {
        assert_eq!(Digest::SIZE, DIGEST_LENGTH);
    }

    #[test]
    fn test_codec() {
        let msg = b"hello world";
        let mut hasher = Blake3::default();
        hasher.update(msg);
        let (_, digest) = hasher.finalize();

        let encoded = digest.encode();
        assert_eq!(encoded.len(), DIGEST_LENGTH);
        assert_eq!(encoded, digest.as_ref());

        let decoded = Digest::decode(encoded).unwrap();
        assert_eq!(digest, decoded);
    }

    #[test]
    fn test_digest_ord() {
        let a = Digest([0; DIGEST_LENGTH]);
        let mut b = a;
        b.0[DIGEST_LENGTH - 1] = 1;

        // The first byte decides even when the remaining bytes order the other way.
        let mut c = a;
        c.0[0] = 0x7f;
        c.0[1..].fill(0xff);
        let mut d = a;
        d.0[0] = 0x80;
        for (a, b, expected) in [
            (a, a, Ordering::Equal),
            (a, b, Ordering::Less),
            (b, a, Ordering::Greater),
            (c, d, Ordering::Less),
            (d, c, Ordering::Greater),
        ] {
            assert_eq!(a.cmp(&b), expected);
            assert_eq!(a.partial_cmp(&b), Some(expected));
        }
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
