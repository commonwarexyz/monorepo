//! BLAKE3 implementation of the [Hasher] trait.
//!
//! This implementation uses the [blake3] crate to generate BLAKE3 digests. [Hasher::hash_across]
//! splits a message of at least 128 KiB along the BLAKE3 tree and hashes the subtrees across the
//! given strategy.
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
#[cfg(all(not(feature = "std"), target_arch = "x86_64"))]
use alloc::vec::Vec;
use blake3::{
    CHUNK_LEN, Hash,
    hazmat::{ChainingValue, HasherExt as _, Mode, merge_subtrees_non_root, merge_subtrees_root},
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
    ops::Deref,
};
use rand_core::CryptoRng;
use zeroize::Zeroize;

#[commonware_macros::stability(ALPHA)]
#[cfg(target_arch = "x86_64")]
mod simd;

/// Re-export [blake3::Hasher] as `CoreBlake3` for external use if needed.
pub type CoreBlake3 = blake3::Hasher;

/// Word-major 16-lane state for keyed zero-prefix 64-byte WOTS+C BLAKE3 hash chains:
/// `blake3::keyed_hash(key, [0u8; 44] || val[16] || pos_le[4])[..16]`.
#[commonware_macros::stability(ALPHA)]
#[repr(C, align(64))]
#[derive(Clone, Debug, Default)]
pub struct WotsLanesX16 {
    /// Little-endian 32-byte per-chain key `K_chain` across 16 lanes.
    pub key: [[u32; 16]; 8],
    /// Little-endian `m[11..15]` (16-byte current chain value) across 16 lanes.
    pub val: [[u32; 16]; 4],
    /// Little-endian `m[15]` (step position counter) across 16 lanes.
    pub pos: [u32; 16],
}

const DIGEST_LENGTH: usize = blake3::OUT_LEN;

/// Minimum number of tasks a split message spreads across: [`Hasher::hash_across`] bounds the
/// subtree that each task hashes by the message's length divided by this.
const SUBTREES: usize = 8;

/// Lower clamp, in bytes, on the subtree bound: 16 chunks, the widest batch the SIMD kernels
/// compress at once.
const MIN_SUBTREE_LEN: usize = 16 * CHUNK_LEN;

/// Upper clamp, in bytes, on the subtree bound: 64 chunks, enough to amortize the cost of a fork.
const MAX_SUBTREE_LEN: usize = 64 * CHUNK_LEN;

/// Length, in bytes, of the shortest message [`Hasher::hash_across`] splits: [`SUBTREES`]
/// subtrees of [`MIN_SUBTREE_LEN`] bytes.
const MIN_SPLIT_LEN: usize = SUBTREES * MIN_SUBTREE_LEN;

/// Hash the `len`-byte concatenation of `parts`, which spans more than one chunk, across `strategy`
/// as subtrees of at most `len / SUBTREES` bytes, clamped to [`MIN_SUBTREE_LEN`] and
/// [`MAX_SUBTREE_LEN`].
fn hash_subtrees(parts: &[&[u8]], len: usize, strategy: &impl Strategy) -> Digest {
    let root = Node {
        parts,
        skip: 0,
        offset: 0,
        len,
        task_len: (len / SUBTREES).clamp(MIN_SUBTREE_LEN, MAX_SUBTREE_LEN),
    };
    let (left, right) = root.children(strategy);
    merge_subtrees_root(&left, &right, Mode::Hash).into()
}

/// A node of a message's BLAKE3 tree: the `len` bytes at byte `offset` of the message, which
/// start `skip` bytes into the first of `parts`. Subtrees of at most `task_len` bytes hash as one
/// task.
///
/// `parts` holds every byte of the node, and `skip` is at most the length of its first part.
#[derive(Clone, Copy)]
struct Node<'a> {
    parts: &'a [&'a [u8]],
    skip: usize,
    offset: usize,
    len: usize,
    task_len: usize,
}

impl Node<'_> {
    /// Hash the chaining values of the children of a node that spans more than one chunk, in
    /// parallel across `strategy`.
    fn children(self, strategy: &impl Strategy) -> (ChainingValue, ChainingValue) {
        // The left child is the largest power-of-two number of chunks that leaves the right
        // child nonempty, which for a node of more than one chunk is the largest power of two
        // below its length. The right child starts in the first part that extends past it.
        let left_len = 1 << (self.len - 1).ilog2();
        let mut skip = self.skip + left_len;
        let mut index = 0;
        while skip >= self.parts[index].len() {
            skip -= self.parts[index].len();
            index += 1;
        }
        let left = Node {
            parts: &self.parts[..=index],
            len: left_len,
            ..self
        };
        let right = Node {
            parts: &self.parts[index..],
            skip,
            offset: self.offset + left_len,
            len: self.len - left_len,
            task_len: self.task_len,
        };
        strategy.join(
            || left.chaining_value(strategy),
            || right.chaining_value(strategy),
        )
    }

    /// Hash the node's chaining value, splitting it until every subtree fits in `task_len` bytes.
    fn chaining_value(self, strategy: &impl Strategy) -> ChainingValue {
        if self.len > self.task_len {
            let (left, right) = self.children(strategy);
            return merge_subtrees_non_root(&left, &right, Mode::Hash);
        }

        // Feed the node's bytes, which start `skip` bytes into the first part.
        let mut hasher = CoreBlake3::new();
        hasher.set_input_offset(self.offset as u64);
        let mut skip = self.skip;
        let mut remaining = self.len;
        for part in self.parts {
            let bytes = &part[skip..];
            let take = bytes.len().min(remaining);
            hasher.update(&bytes[..take]);
            remaining -= take;
            if remaining == 0 {
                break;
            }
            skip = 0;
        }
        hasher.finalize_non_root()
    }
}

/// BLAKE3 hasher.
#[derive(Debug, Default)]
pub struct Blake3 {
    hasher: CoreBlake3,
}

impl Blake3 {
    /// Derives all 16 per-chain 32-byte BLAKE3 keys
    /// `K_chain[i] = BLAKE3(label[16] || counter_le[8] || i[1])` for `i = 0..16`
    /// into word-major `out_keys` using AVX-512 (or AVX2 / scalar fallback).
    #[commonware_macros::stability(ALPHA)]
    #[inline]
    pub fn derive_chain_keys_x16(prefix: &[u32; 6], out_keys: &mut [[u32; 16]; 8]) {
        #[cfg(target_arch = "x86_64")]
        if simd::derive_chain_keys_x16(prefix, out_keys) {
            return;
        }
        let mut buf = [0u8; 25];
        for w in 0..6 {
            buf[w * 4..w * 4 + 4].copy_from_slice(&prefix[w].to_le_bytes());
        }
        for lane in 0..16 {
            buf[24] = lane as u8;
            let h = blake3::hash(&buf);
            let bytes = h.as_bytes();
            for (w, dst) in out_keys.iter_mut().enumerate() {
                dst[lane] = u32::from_le_bytes([
                    bytes[w * 4],
                    bytes[w * 4 + 1],
                    bytes[w * 4 + 2],
                    bytes[w * 4 + 3],
                ]);
            }
        }
    }

    /// Runs `steps` chained keyed zero-prefix 64-byte WOTS+C BLAKE3 hashes on one buffer
    /// (`[0u8; 44] || val[16] || pos_le[4]`), writing the 16-byte truncated digest into
    /// `buf[44..60]` and incrementing the little-endian `u32` at `buf[60..64]`.
    #[commonware_macros::stability(ALPHA)]
    #[inline]
    pub fn step_chain_single(key: &[u8; 32], buf: &mut [u8; 64], steps: usize) {
        let mut pos = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]);
        for _ in 0..steps {
            let h = blake3::keyed_hash(key, buf);
            buf[44..60].copy_from_slice(&h.as_bytes()[..16]);
            pos = pos.wrapping_add(1);
            buf[60..64].copy_from_slice(&pos.to_le_bytes());
        }
    }

    /// Runs `steps` register-resident word-major keyed zero-prefix 64-byte WOTS+C BLAKE3
    /// chain steps across 16 lanes using AVX-512 (or AVX2 / scalar fallback).
    #[commonware_macros::stability(ALPHA)]
    #[inline]
    pub fn step_wots_x16(lanes: &mut WotsLanesX16, steps: usize) {
        if steps == 0 {
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if simd::step_wots_x16(lanes, steps) {
            return;
        }
        for lane in 0..16 {
            let mut key = [0u8; 32];
            for w in 0..8 {
                key[w * 4..w * 4 + 4].copy_from_slice(&lanes.key[w][lane].to_le_bytes());
            }
            let mut buf = [0u8; 64];
            for w in 0..4 {
                buf[44 + w * 4..48 + w * 4].copy_from_slice(&lanes.val[w][lane].to_le_bytes());
            }
            buf[60..64].copy_from_slice(&lanes.pos[lane].to_le_bytes());
            Self::step_chain_single(&key, &mut buf, steps);
            lanes.pos[lane] = lanes.pos[lane].wrapping_add(steps as u32);
            for w in 0..4 {
                lanes.val[w][lane] = u32::from_le_bytes([
                    buf[44 + w * 4],
                    buf[45 + w * 4],
                    buf[46 + w * 4],
                    buf[47 + w * 4],
                ]);
            }
        }
    }
}

/// Maximum multi-part message size copied into a stack buffer to bypass the
/// 1,912-byte streaming `CoreBlake3` state. Covers MMR nodes (72 B), BMT nodes
/// (64 B), AccountRecord leaves (133 B), and StorageSlot leaves (73 B).
const MAX_STACK_PARTS_LEN: usize = 256;

#[inline(always)]
fn hash_parts_fast(parts: &[&[u8]]) -> Digest {
    match parts {
        [single] => blake3::hash(single).into(),
        [p, l, r] if p.len() == 8 && l.len() == 32 && r.len() == 32 => {
            let mut buf = [0u8; 72];
            buf[..8].copy_from_slice(p);
            buf[8..40].copy_from_slice(l);
            buf[40..72].copy_from_slice(r);
            blake3::hash(&buf).into()
        }
        [a, b] if a.len() == 32 && b.len() == 32 => {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(a);
            buf[32..64].copy_from_slice(b);
            blake3::hash(&buf).into()
        }
        [p, d] if p.len() == 8 && d.len() == 32 => {
            let mut buf = [0u8; 40];
            buf[..8].copy_from_slice(p);
            buf[8..40].copy_from_slice(d);
            blake3::hash(&buf).into()
        }
        [p, d] if p.len() == 4 && d.len() == 32 => {
            let mut buf = [0u8; 36];
            buf[..4].copy_from_slice(p);
            buf[4..36].copy_from_slice(d);
            blake3::hash(&buf).into()
        }
        _ => hash_parts_general(parts),
    }
}

#[inline(never)]
fn hash_parts_general(parts: &[&[u8]]) -> Digest {
    let mut buf = [0u8; MAX_STACK_PARTS_LEN];
    let mut len = 0usize;
    let mut iter = parts.iter();
    loop {
        match iter.next() {
            Some(part) if len + part.len() <= MAX_STACK_PARTS_LEN => {
                buf[len..len + part.len()].copy_from_slice(part);
                len += part.len();
            }
            Some(part) => {
                let mut hasher = CoreBlake3::new();
                hasher.update(&buf[..len]);
                hasher.update(part);
                for rest in iter {
                    hasher.update(rest);
                }
                return hasher.finalize().into();
            }
            None => return blake3::hash(&buf[..len]).into(),
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn hash_batch<M: AsRef<[u8]>>(messages: &[M]) -> Vec<Digest> {
    let Some(minimum) = simd::minimum_x16_batch_len() else {
        return messages
            .iter()
            .map(|m| blake3::hash(m.as_ref()).into())
            .collect();
    };
    let mut out = Vec::with_capacity(messages.len());
    let mut i = 0usize;
    while i < messages.len() {
        let len = messages[i].as_ref().len();
        if len > simd::MAX_SHORT_LEN {
            out.push(blake3::hash(messages[i].as_ref()).into());
            i += 1;
            continue;
        }
        let mut end = i + 1;
        while end < messages.len() && messages[end].as_ref().len() == len {
            end += 1;
        }
        let run = &messages[i..end];
        if run.len() < minimum {
            for m in run {
                out.push(blake3::hash(m.as_ref()).into());
            }
        } else {
            let mut pos = 0usize;
            while pos < run.len() {
                let rem = run.len() - pos;
                if rem >= simd::X16_LANES {
                    let batch: [&[u8]; simd::X16_LANES] =
                        core::array::from_fn(|lane| run[pos + lane].as_ref());
                    let digests = simd::hash_x16_short(batch).expect("equal length <= 1024");
                    out.extend_from_slice(&digests);
                    pos += simd::X16_LANES;
                } else if rem >= minimum {
                    let batch: [&[u8]; simd::X16_LANES] = core::array::from_fn(|lane| {
                        if lane < rem {
                            run[pos + lane].as_ref()
                        } else {
                            run[pos].as_ref()
                        }
                    });
                    let digests = simd::hash_x16_short(batch).expect("equal length <= 1024");
                    out.extend_from_slice(&digests[..rem]);
                    pos += rem;
                } else {
                    for m in &run[pos..] {
                        out.push(blake3::hash(m.as_ref()).into());
                    }
                    break;
                }
            }
        }
        i = end;
    }
    out
}

impl Hasher for Blake3 {
    type Digest = Digest;

    #[inline]
    fn hash(parts: &[&[u8]]) -> Self::Digest {
        hash_parts_fast(parts)
    }

    #[cfg(target_arch = "x86_64")]
    fn hash_many<M: AsRef<[u8]> + Sync>(
        messages: &[M],
        strategy: &impl Strategy,
    ) -> Vec<Self::Digest> {
        // Use 16-lane shares for short messages (<= 1024 B); large messages already
        // saturate AVX-512 inside blake3::hash so split 1 message per share.
        let lanes = if simd::minimum_x16_batch_len().is_some()
            && messages
                .first()
                .is_some_and(|m| m.as_ref().len() <= simd::MAX_SHORT_LEN)
        {
            simd::X16_LANES
        } else {
            1
        };
        crate::hash_batches(messages, lanes, strategy, hash_batch)
    }

    fn hash_across(parts: &[&[u8]], strategy: &impl Strategy) -> Self::Digest {
        // A message shorter than `MIN_SPLIT_LEN` hashes on the calling thread. A total that
        // overflows `usize` (possible only when parts alias) hashes serially, since the streaming
        // hasher counts bytes in a `u64`.
        match parts
            .iter()
            .try_fold(0usize, |len, part| len.checked_add(part.len()))
        {
            Some(len) if len >= MIN_SPLIT_LEN => strategy.run(
                len,
                || Self::hash(parts),
                || hash_subtrees(parts, len, strategy),
            ),
            _ => Self::hash(parts),
        }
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

    fn update(&mut self, message: &[u8]) -> &mut Self {
        self.hasher.update(message);
        self
    }

    fn finalize(mut self) -> (Self, Self::Digest) {
        let finalized = self.hasher.finalize();
        self.hasher.reset();
        let array: [u8; DIGEST_LENGTH] = finalized.into();
        (self, Self::Digest::from(array))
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
    use commonware_codec::{Copying, DecodeExt, Encode};
    use commonware_parallel::{
        Rayon, Sequential,
        mocks::{Explorer, explore},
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

    /// Messages around multiples of [`MIN_SUBTREE_LEN`] and around [`MIN_SPLIT_LEN`], given whole,
    /// cut inside chunks and subtrees, padded with empty parts, and paged, hash to the reference
    /// digest on the calling thread and across workers. Splitting into subtrees on the calling
    /// thread also matches, down to two chunks.
    #[test]
    fn test_hash_long_messages() {
        let data = random((1 << 20) + 5000, 0);
        for len in [
            0,
            1,
            CHUNK_LEN,
            CHUNK_LEN + 1,
            3 * CHUNK_LEN + 7,
            MIN_SUBTREE_LEN - 1,
            MIN_SUBTREE_LEN,
            MIN_SUBTREE_LEN + 1,
            MIN_SUBTREE_LEN + CHUNK_LEN,
            2 * MIN_SUBTREE_LEN - 1,
            2 * MIN_SUBTREE_LEN,
            2 * MIN_SUBTREE_LEN + 1,
            2 * MIN_SUBTREE_LEN + 3 * CHUNK_LEN + 7,
            3 * MIN_SUBTREE_LEN + 17,
            MIN_SPLIT_LEN - 1,
            MIN_SPLIT_LEN,
            MIN_SPLIT_LEN + MIN_SUBTREE_LEN + 1,
            3 * MIN_SPLIT_LEN + 17,
            (1 << 20) + 5000,
        ] {
            let message = &data[..len];
            let expected: Digest = blake3::hash(message).into();
            let (a, b) = (len / 3, len / 3 + MIN_SUBTREE_LEN.min(len - len / 3));
            let splits: [Vec<&[u8]>; 4] = [
                vec![message],
                vec![&message[..a], &message[a..b], &message[b..]],
                vec![&[], message, &[]],
                message.chunks(1000).collect(),
            ];
            for parts in &splits {
                assert_eq!(Blake3::hash(parts), expected, "len={len}");
                assert_eq!(
                    explore(|strategy| Blake3::hash_across(parts, strategy)),
                    expected,
                    "len={len}"
                );
                if len > CHUNK_LEN {
                    assert_eq!(
                        hash_subtrees(parts, len, &Sequential),
                        expected,
                        "len={len}"
                    );
                }
            }
        }
    }

    /// A message of at least [`MIN_SPLIT_LEN`] bytes is hashed across the strategy's pool, and a
    /// shorter one on the calling thread.
    #[test]
    fn test_hash_splits_long_messages() {
        // One worker, planned as four, counts the jobs it runs while looping. Splitting a message
        // from outside the pool hands it one job, whose nested forks stay on the worker.
        let pool = Arc::new(ThreadPoolBuilder::new(NZUsize!(1)).build().unwrap());
        let strategy =
            Explorer::parallel(&Rayon::with_pool(pool.clone()).with_parallelism(NZUsize!(4)));
        let data = random(2 * MIN_SPLIT_LEN, 0);
        for (len, jobs) in [
            (MIN_SPLIT_LEN - 1, 0),
            (MIN_SPLIT_LEN, 1),
            (2 * MIN_SPLIT_LEN, 1),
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
    fn test_step_wots_x16_matches_scalar() {
        let label = [0x37u8; 16];
        let counter = 0x0102_0304_0506_0708u64.to_le_bytes();
        let prefix = [
            u32::from_le_bytes(label[0..4].try_into().unwrap()),
            u32::from_le_bytes(label[4..8].try_into().unwrap()),
            u32::from_le_bytes(label[8..12].try_into().unwrap()),
            u32::from_le_bytes(label[12..16].try_into().unwrap()),
            u32::from_le_bytes(counter[0..4].try_into().unwrap()),
            u32::from_le_bytes(counter[4..8].try_into().unwrap()),
        ];

        let mut lanes = WotsLanesX16::default();
        Blake3::derive_chain_keys_x16(&prefix, &mut lanes.key);

        let mut expected = [[0u8; 16]; 16];
        for lane in 0..16 {
            let mut k_in = [0u8; 25];
            k_in[0..16].copy_from_slice(&label);
            k_in[16..24].copy_from_slice(&counter);
            k_in[24] = lane as u8;
            let k_ref = *blake3::hash(&k_in).as_bytes();
            let mut k_got = [0u8; 32];
            for w in 0..8 {
                k_got[w * 4..w * 4 + 4].copy_from_slice(&lanes.key[w][lane].to_le_bytes());
            }
            assert_eq!(k_got, k_ref, "derived chain key mismatch at lane {lane}");

            let val = [(lane as u8).wrapping_mul(29).wrapping_add(7); 16];
            for w in 0..4 {
                lanes.val[w][lane] = u32::from_le_bytes(val[w * 4..w * 4 + 4].try_into().unwrap());
            }
            lanes.pos[lane] = 5 + lane as u32;

            let mut buf = [0u8; 64];
            buf[44..60].copy_from_slice(&val);
            buf[60..64].copy_from_slice(&(5 + lane as u32).to_le_bytes());
            Blake3::step_chain_single(&k_ref, &mut buf, 127);
            expected[lane].copy_from_slice(&buf[44..60]);
        }

        Blake3::step_wots_x16(&mut lanes, 127);
        for lane in 0..16 {
            let mut got = [0u8; 16];
            for w in 0..4 {
                got[w * 4..w * 4 + 4].copy_from_slice(&lanes.val[w][lane].to_le_bytes());
            }
            assert_eq!(got, expected[lane], "lane {lane}");
            assert_eq!(lanes.pos[lane], 5 + lane as u32 + 127);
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

    #[test]
    fn test_hash_many_and_parts_fast_match_reference() {
        let lens = [
            0usize, 1, 7, 36, 40, 63, 64, 65, 72, 127, 128, 133, 255, 256, 331, 512, 1023, 1024,
            1025, 2048,
        ];
        for len in lens {
            let msgs: Vec<Vec<u8>> = (0..37u64)
                .map(|i| random(len, i.wrapping_mul(1009).wrapping_add(len as u64)))
                .collect();
            let got = Blake3::hash_many(&msgs, &Sequential);
            assert_eq!(got.len(), msgs.len());
            for (m, d) in msgs.iter().zip(&got) {
                let expected: Digest = blake3::hash(m).into();
                assert_eq!(*d, expected, "hash_many mismatch for len={len}");
            }
        }
        // Mixed lengths in a single batch
        let mixed: Vec<Vec<u8>> = (0..64)
            .map(|i| random(if i % 7 == 0 { 1300 } else if i < 20 { 72 } else { 133 }, i as u64 + 7))
            .collect();
        let got_mixed = Blake3::hash_many(&mixed, &Sequential);
        for (m, d) in mixed.iter().zip(&got_mixed) {
            assert_eq!(*d, Digest::from(blake3::hash(m)));
        }
        // Multi-part specialized & general shapes
        let p8 = [1u8; 8];
        let p4 = [2u8; 4];
        let a32 = [3u8; 32];
        let b32 = [4u8; 32];
        let big = vec![5u8; 300];
        for parts in [
            vec![p8.as_slice(), a32.as_slice(), b32.as_slice()],
            vec![a32.as_slice(), b32.as_slice()],
            vec![p8.as_slice(), a32.as_slice()],
            vec![p4.as_slice(), a32.as_slice()],
            vec![p8.as_slice(), &big[..125]],
            vec![p8.as_slice(), big.as_slice()],
        ] {
            let mut h = CoreBlake3::new();
            for p in &parts {
                h.update(p);
            }
            let expected: Digest = h.finalize().into();
            assert_eq!(Blake3::hash(&parts), expected);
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
