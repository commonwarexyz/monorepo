//! SHA-256 implementation of the `Hasher` trait.
//!
//! This implementation uses the `sha2` crate to generate SHA-256 digests.
//!
//! # Example
//! ```rust
//! use commonware_cryptography::{Hasher, Sha256};
//! use commonware_parallel::Sequential;
//!
//! // Hash data in a single shot (fastest path)
//! let digest = Sha256::hash(&[b"hello,", b"world!"]);
//! println!("digest: {:?}", digest);
//!
//! // Or stream data incrementally
//! let mut hasher = Sha256::default();
//! hasher.update(b"hello,");
//! hasher.update(b"world!");
//! let (_hasher, digest) = hasher.finalize();
//! println!("digest: {:?}", digest);
//!
//! // Hash independent messages with SIMD acceleration when available.
//! // Batching is most effective for messages of the same length.
//! let messages: [[u8; 32]; 16] = core::array::from_fn(|lane| [lane as u8; 32]);
//! let digests = Sha256::hash_many(&messages, &Sequential);
//! assert_eq!(digests[3], Sha256::hash(&[messages[3].as_slice()]));
//! ```

use crate::Hasher;
#[cfg(not(feature = "std"))]
use alloc::vec;
#[cfg(all(not(feature = "std"), target_arch = "x86_64"))]
use alloc::vec::Vec;
use bytes::BufMut;
use commonware_codec::{
    Buf, DecodeExt, Error as CodecError, FixedArray, FixedSize, Read, ReadExt, Write,
};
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
use sha2::{Digest as _, Sha256 as ISha256, block_api::compress256};
use zeroize::Zeroize;

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
mod simd;

/// Re-export `sha2::Sha256` as `CoreSha256` for external use if needed.
pub type CoreSha256 = ISha256;

const DIGEST_LENGTH: usize = 32;

/// The SHA-256 block size in bytes.
const BLOCK_LENGTH: usize = 64;

/// Maximum message length, in bytes, that the fixed-size fast path can handle.
///
/// SHA-256 padding appends a single `0x80` byte and an 8-byte length suffix.
/// Within two blocks (128 bytes), at most `128 - 9 = 119` bytes of message can
/// be hashed without spilling into a third block, which is the range we
/// specialize for.
const MAX_FIXED: usize = 2 * BLOCK_LENGTH - 9;

/// The SHA-256 initial hash values (FIPS 180-4, section 5.3.3).
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Serialize the SHA-256 state words into a big-endian digest.
#[inline]
fn digest_from_state(state: [u32; 8]) -> [u8; DIGEST_LENGTH] {
    let mut out = [0u8; DIGEST_LENGTH];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    out
}

/// Pad and compress `scratch[..len]` (where `len <= MAX_FIXED`) directly from
/// the IV, assuming `scratch[len..]` is already zeroed (i.e. fresh scratch).
///
/// This avoids the streaming hasher's buffering and the redundant zero-fill of
/// the padding region, which is the bulk of the one-shot speedup.
#[inline]
fn finalize_fixed_fresh(scratch: &mut [u8; 2 * BLOCK_LENGTH], len: usize) -> [u8; DIGEST_LENGTH] {
    assert!(len <= MAX_FIXED);
    let bit_len = ((len as u64) * 8).to_be_bytes();
    scratch[len] = 0x80;
    let mut state = IV;
    if len < BLOCK_LENGTH - 8 {
        // Message + padding fit in a single block.
        scratch[BLOCK_LENGTH - 8..BLOCK_LENGTH].copy_from_slice(&bit_len);
        let (blocks, _) = scratch[..BLOCK_LENGTH].as_chunks::<BLOCK_LENGTH>();
        compress256(&mut state, blocks);
    } else {
        // Padding spills into a second block.
        scratch[2 * BLOCK_LENGTH - 8..].copy_from_slice(&bit_len);
        let (blocks, _) = scratch.as_chunks::<BLOCK_LENGTH>();
        compress256(&mut state, blocks);
    }
    digest_from_state(state)
}

/// Specialize the hot merkle shapes: constant offsets let the compiler inline
/// the copies and drop the runtime-length bookkeeping. The general case is
/// outlined into [`hash_general`] so this stays small enough to inline.
#[inline(always)]
fn hash_specialized(parts: &[&[u8]]) -> Digest {
    match parts {
        [p, l, r] if p.len() == 8 && l.len() == 32 && r.len() == 32 => {
            let mut scratch = [0u8; 2 * BLOCK_LENGTH];
            scratch[..8].copy_from_slice(p);
            scratch[8..40].copy_from_slice(l);
            scratch[40..72].copy_from_slice(r);
            Digest(finalize_fixed_fresh(&mut scratch, 72))
        }
        [a, b] if a.len() == 32 && b.len() == 32 => {
            let mut scratch = [0u8; 2 * BLOCK_LENGTH];
            scratch[..32].copy_from_slice(a);
            scratch[32..64].copy_from_slice(b);
            Digest(finalize_fixed_fresh(&mut scratch, 64))
        }
        [p, d] if p.len() == 8 && d.len() == 32 => {
            let mut scratch = [0u8; 2 * BLOCK_LENGTH];
            scratch[..8].copy_from_slice(p);
            scratch[8..40].copy_from_slice(d);
            Digest(finalize_fixed_fresh(&mut scratch, 40))
        }
        [p, d] if p.len() == 4 && d.len() == 32 => {
            let mut scratch = [0u8; 2 * BLOCK_LENGTH];
            scratch[..4].copy_from_slice(p);
            scratch[4..36].copy_from_slice(d);
            Digest(finalize_fixed_fresh(&mut scratch, 36))
        }
        _ => hash_general(parts),
    }
}

/// General-purpose assembly + streaming fallback for shapes that miss the
/// specialized arms (e.g. single-part messages and variable-length leaves).
/// Outlined so it never bloats callers.
#[inline(never)]
fn hash_general(parts: &[&[u8]]) -> Digest {
    let mut scratch = [0u8; 2 * BLOCK_LENGTH];
    let mut len = 0usize;
    let mut parts = parts.iter();
    loop {
        match parts.next() {
            Some(part) if len + part.len() <= MAX_FIXED => {
                scratch[len..len + part.len()].copy_from_slice(part);
                len += part.len();
            }
            Some(part) => {
                let mut hasher = ISha256::new();
                hasher.update(&scratch[..len]);
                hasher.update(part);
                for part in parts {
                    hasher.update(part);
                }
                let array: [u8; DIGEST_LENGTH] = hasher.finalize().into();
                return Digest(array);
            }
            None => break,
        }
    }
    Digest(finalize_fixed_fresh(&mut scratch, len))
}

/// Word-major 16-lane state for 42-byte WOTS+C hash chains:
/// `label[16] || counter_be[8] || chain_idx[1] || pos[1] || val[16]`.
#[commonware_macros::stability(ALPHA)]
#[repr(C, align(64))]
#[derive(Clone, Debug, Default)]
pub struct WotsLanesX16 {
    /// Big-endian `W[0..6]` (label[0..16] + counter[0..8]) across 16 lanes.
    pub prefix: [[u32; 16]; 6],
    /// `(chain_idx << 24) | (pos << 16)` across 16 lanes.
    pub w6_hi: [u32; 16],
    /// Big-endian 16-byte current chain value `h0..h3` across 16 lanes.
    pub val: [[u32; 16]; 4],
}

/// SHA-256 hasher.
#[derive(Debug, Default)]
pub struct Sha256 {
    hasher: ISha256,
}

impl Sha256 {
    /// Convenience function for testing that creates an easily recognizable digest by repeating a
    /// single byte.
    pub fn fill(b: u8) -> <Self as Hasher>::Digest {
        <Self as Hasher>::Digest::decode(vec![b; DIGEST_LENGTH]).unwrap()
    }

    /// Runs `steps` chained single-block (64-byte) SHA-256 compressions on one pre-padded block,
    /// writing the 16-byte truncated big-endian digest into `block[val_offset..val_offset + 16]`
    /// and incrementing `block[pos_offset]` on each step.
    #[commonware_macros::stability(ALPHA)]
    #[inline]
    pub fn step_chain_single(
        block: &mut [u8; 64],
        pos_offset: usize,
        val_offset: usize,
        steps: usize,
    ) {
        assert!(pos_offset < BLOCK_LENGTH && val_offset + 16 <= BLOCK_LENGTH);
        for _ in 0..steps {
            let mut state = IV;
            compress256(&mut state, &[*block]);
            block[val_offset..val_offset + 4].copy_from_slice(&state[0].to_be_bytes());
            block[val_offset + 4..val_offset + 8].copy_from_slice(&state[1].to_be_bytes());
            block[val_offset + 8..val_offset + 12].copy_from_slice(&state[2].to_be_bytes());
            block[val_offset + 12..val_offset + 16].copy_from_slice(&state[3].to_be_bytes());
            block[pos_offset] = block[pos_offset].wrapping_add(1);
        }
    }

    /// Runs `steps` chained single-block (64-byte) SHA-256 compressions across 16 pre-padded
    /// blocks using the 16-lane AVX-512 kernel when available (or falling back to per-lane
    /// SHA-NI / hardware SHA2 compression).
    #[commonware_macros::stability(ALPHA)]
    #[inline]
    pub fn step_chain_x16(
        blocks: &mut [[u8; 64]; 16],
        pos_offset: usize,
        val_offset: usize,
        steps: usize,
    ) {
        if steps == 0 {
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if simd::step_chain_x16(blocks, pos_offset, val_offset, steps) {
            return;
        }
        for block in blocks.iter_mut() {
            Self::step_chain_single(block, pos_offset, val_offset, steps);
        }
    }

    /// Runs `steps` register-resident word-major 42-byte WOTS+C SHA-256 chain steps
    /// across 16 lanes using AVX-512 when available (or per-lane SHA-NI fallback).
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
            let mut blk = [0u8; 64];
            for w in 0..6 {
                blk[w * 4..w * 4 + 4].copy_from_slice(&lanes.prefix[w][lane].to_be_bytes());
            }
            blk[24] = (lanes.w6_hi[lane] >> 24) as u8;
            blk[25] = (lanes.w6_hi[lane] >> 16) as u8;
            for w in 0..4 {
                blk[26 + w * 4..30 + w * 4].copy_from_slice(&lanes.val[w][lane].to_be_bytes());
            }
            blk[42] = 0x80;
            blk[62] = 0x01;
            blk[63] = 0x50;
            Self::step_chain_single(&mut blk, 25, 26, steps);
            lanes.w6_hi[lane] = lanes.w6_hi[lane].wrapping_add((steps as u32) << 16);
            for w in 0..4 {
                lanes.val[w][lane] =
                    u32::from_be_bytes(blk[26 + w * 4..30 + w * 4].try_into().unwrap());
            }
        }
    }
}

impl Hasher for Sha256 {
    type Digest = Digest;

    #[inline]
    fn hash(parts: &[&[u8]]) -> Self::Digest {
        // Merkle-shaped parts take a single-message kernel when the CPU has one.
        #[cfg(target_arch = "x86_64")]
        if let Some(digest) = simd::hash_single(parts) {
            return digest;
        }
        hash_specialized(parts)
    }

    #[inline]
    fn hash_pair(
        left: &[&[u8]],
        right: &[&[u8]],
        _strategy: &impl Strategy,
    ) -> (Self::Digest, Self::Digest) {
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        if let Some(pair) = simd::hash_pair(left, right) {
            return pair;
        }
        (Self::hash(left), Self::hash(right))
    }

    #[cfg(target_arch = "x86_64")]
    fn hash_many<M: AsRef<[u8]> + Sync>(
        messages: &[M],
        strategy: &impl Strategy,
    ) -> Vec<Self::Digest> {
        // Where the x16 kernel exists but SHA-NI does not, the kernel costs the same however few
        // lanes are active, so shares hold whole sixteen-message batches: when the messages share
        // a length, only the last kernel call can run with idle lanes. Without the kernel, every
        // message hashes alone, and with SHA-NI, a share too small for the kernel hashes on SHA-NI
        // instead, so the strategy may split the messages one at a time across more workers.
        let lanes = if simd::minimum_x16_batch_len().is_some() && !simd::supports_sha_ni() {
            simd::X16_LANES
        } else {
            1
        };
        crate::hash_batches(messages, lanes, strategy, hash_batch)
    }

    #[inline]
    fn update(&mut self, message: &[u8]) -> &mut Self {
        self.hasher.update(message);
        self
    }

    #[inline]
    fn finalize(mut self) -> (Self, Self::Digest) {
        let finalized = self.hasher.finalize_reset();
        let array: [u8; DIGEST_LENGTH] = finalized.into();
        (self, Digest(array))
    }
}

/// Hash independent messages in order on the calling thread. Where the AVX-512 kernel is
/// available, it takes adjacent equal-length messages up to sixteen at a time, and batches below
/// its minimum size hash one message at a time.
#[cfg(target_arch = "x86_64")]
fn hash_batch<M: AsRef<[u8]>>(messages: &[M]) -> Vec<Digest> {
    let Some(minimum) = simd::minimum_x16_batch_len() else {
        return messages
            .iter()
            .map(|message| hash_specialized(&[message.as_ref()]))
            .collect();
    };

    // Adjacent equal-length runs satisfy the kernel's length requirement and
    // keep the resulting digests in input order.
    let mut digests = Vec::with_capacity(messages.len());
    for run in messages.chunk_by(|left, right| left.as_ref().len() == right.as_ref().len()) {
        for batch in run.chunks(simd::X16_LANES) {
            if batch.len() >= minimum {
                // Spare lanes borrow the first input; only active lanes contribute output.
                let mut inputs = [batch[0].as_ref(); simd::X16_LANES];
                for (input, message) in inputs[1..].iter_mut().zip(&batch[1..]) {
                    *input = message.as_ref();
                }
                if let Some(batch_digests) = simd::hash_x16(inputs) {
                    digests.extend_from_slice(&batch_digests[..batch.len()]);
                    continue;
                }
            }
            digests.extend(
                batch
                    .iter()
                    .map(|message| hash_specialized(&[message.as_ref()])),
            );
        }
    }
    digests
}

/// Digest of a SHA-256 hashing operation.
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
        // Generate random bytes and compute their Sha256 hash
        let len = u.int_in_range(0..=256)?;
        let data = u.bytes(len)?;
        Ok(Sha256::hash(&[data]))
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
    use commonware_parallel::{Sequential, mocks::explore};

    const HELLO_DIGEST: [u8; DIGEST_LENGTH] = commonware_formatting::hex!(
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );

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

    /// Anchor the streaming and one-shot paths to a known SHA-256 digest,
    /// which the differential fuzz tests (comparing paths against each
    /// other) cannot do.
    #[test]
    fn test_sha256() {
        let msg = b"hello world";

        // Generate hash via streaming
        let mut hasher = Sha256::default();
        hasher.update(msg);
        let (_, digest) = hasher.finalize();
        assert!(Digest::decode(Copying(&digest)).is_ok());
        assert_eq!(digest.as_ref(), HELLO_DIGEST);

        // Test one-shot hasher
        let hash = Sha256::hash(&[msg]);
        assert_eq!(hash.as_ref(), HELLO_DIGEST);

        // Test multi-part one-shot hasher
        let hash = Sha256::hash(&[b"hello", b" world"]);
        assert_eq!(hash.as_ref(), HELLO_DIGEST);
    }

    /// Exhaustively sweep every total length across the block-padding and
    /// `MAX_FIXED` boundaries, checking the one-shot path against the
    /// streaming implementation. Fuzzing only hits specific off-by-one
    /// lengths probabilistically, while this sweep guarantees them all.
    #[test]
    fn test_sha256_hash_parts_boundaries() {
        for total in 0..=300usize {
            let data: Vec<u8> = (0..total).map(|i| i as u8).collect();
            // Split into a few parts of varying sizes.
            let mid = total / 3;
            let parts: [&[u8]; 3] = [&data[..mid], &data[mid..2 * mid], &data[2 * mid..]];

            let oneshot = Sha256::hash(&parts);

            let mut hasher = Sha256::default();
            for part in &parts {
                hasher.update(part);
            }
            let (_, streamed) = hasher.finalize();

            assert_eq!(oneshot, streamed, "mismatch for total={total}");
        }
    }

    /// Pin every specialized fast-path arm against the streaming implementation.
    ///
    /// The arms are also called directly because [Sha256::hash] can hand these
    /// shapes to a single-message kernel.
    #[test]
    fn test_sha256_hash_specialized_arms() {
        // Split one counting buffer into each specialized shape.
        let data: Vec<u8> = (0u8..72).collect();
        let shapes: [&[&[u8]]; 4] = [
            &[&data[..8], &data[8..40], &data[40..72]],
            &[&data[..32], &data[32..64]],
            &[&data[..8], &data[8..40]],
            &[&data[..4], &data[4..36]],
        ];
        for parts in shapes {
            let oneshot = Sha256::hash(parts);
            let streamed = stream(parts);

            // The one-shot hash and the arm alone both match streaming.
            assert_eq!(oneshot, streamed, "mismatch for shape {parts:?}");
            assert_eq!(
                hash_specialized(parts),
                streamed,
                "arm mismatch for shape {parts:?}"
            );
        }
    }

    #[test]
    fn test_sha256_len() {
        assert_eq!(Digest::SIZE, DIGEST_LENGTH);
    }

    /// Deterministically exercise the pair (assembly) kernel with the MMR
    /// node shape (position || left || right) that motivates it, regardless
    /// of what the fuzz generators happen to sample.
    #[test]
    fn test_hash_pair_mmr_node_shape_matches_streaming() {
        fn node(position: u64, fill: u8) -> Vec<Vec<u8>> {
            vec![
                position.to_be_bytes().to_vec(),
                vec![fill; 32],
                vec![fill + 1; 32],
            ]
        }
        crate::fuzz::Plan::<Sha256>::new(node(42, 0x11), node(43, 0x33)).run();
    }

    /// Deterministically exercise the pair (assembly) kernel with the BMT
    /// node shape (left || right, no position) that motivates it, regardless
    /// of what the fuzz generators happen to sample.
    #[test]
    fn test_hash_pair_bmt_node_shape_matches_streaming() {
        fn assert_pair(left: [&[u8]; 2], right: [&[u8]; 2]) {
            let expected = |parts: &[&[u8]]| {
                let mut hasher = Sha256::default();
                for part in parts {
                    hasher.update(part);
                }
                hasher.finalize().1
            };
            let (left_digest, right_digest) = Sha256::hash_pair(&left, &right, &Sequential);
            let expected_left = expected(&left);
            let expected_right = expected(&right);
            assert_eq!(Sha256::hash(&left), expected_left);
            assert_eq!(Sha256::hash(&right), expected_right);
            assert_eq!(left_digest, expected_left);
            assert_eq!(right_digest, expected_right);
        }

        let zero = [0u8; 32];
        let ff = [0xff; 32];
        let ascending: [u8; 32] = core::array::from_fn(|i| i as u8);
        let descending: [u8; 32] = core::array::from_fn(|i| 0xff - i as u8);
        assert_pair([&zero, &zero], [&zero, &zero]);
        assert_pair([&ff, &ff], [&ff, &ff]);
        assert_pair([&ascending, &descending], [&ff, &zero]);

        let backing: Vec<u8> = (0..96).map(|i| i as u8).collect();
        assert_pair(
            [&backing[1..33], &backing[17..49]],
            [&backing[2..34], &backing[18..50]],
        );
    }

    /// Split `message` into consecutive parts of `lengths`.
    fn split<'a>(message: &'a [u8], lengths: &[usize]) -> Vec<&'a [u8]> {
        let mut rest = message;
        lengths
            .iter()
            .map(|&len| {
                let (part, tail) = rest.split_at(len);
                rest = tail;
                part
            })
            .collect()
    }

    /// Hash `parts` one part at a time through the streaming hasher.
    fn stream(parts: &[&[u8]]) -> Digest {
        let mut hasher = Sha256::default();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().1
    }

    /// Whether this build runs the SHA-NI kernels on this CPU.
    #[cfg(target_arch = "x86_64")]
    fn kernels_enabled() -> bool {
        let enabled = cfg!(all(
            target_feature = "sha",
            target_feature = "avx2",
            target_feature = "ssse3",
            target_feature = "sse4.1",
        ));
        let detected = cfg!(feature = "std")
            && std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("sse4.1");
        enabled || detected
    }

    /// Check every merkle shape the single-message kernels take against
    /// streaming its parts, with fixed inputs.
    #[rstest::rstest]
    // MMR node: position, left digest, right digest.
    #[case::mmr_node(&[8, 32, 32])]
    // BMT node: left digest, right digest.
    #[case::bmt_node(&[32, 32])]
    // MMR leaf: 8-byte position, digest.
    #[case::mmr_leaf(&[8, 32])]
    // BMT leaf: 4-byte position, digest.
    #[case::bmt_leaf(&[4, 32])]
    fn test_hash_single_shape_matches_streaming(#[case] lengths: &[usize]) {
        // Uniform messages set every word to an extreme, and counting messages
        // give each byte a distinct value so a byte-order mistake changes the
        // digest. The last message starts one byte into its allocation to
        // exercise unaligned loads.
        let total: usize = lengths.iter().sum();
        let messages: [Vec<u8>; 5] = [
            vec![0; total],
            vec![0xff; total],
            (0..total).map(|i| i as u8).collect(),
            (0..total).map(|i| 0xff - i as u8).collect(),
            (0..=total).map(|i| (i as u8).wrapping_mul(31)).collect(),
        ];
        let messages = [
            &messages[0][..],
            &messages[1][..],
            &messages[2][..],
            &messages[3][..],
            &messages[4][1..],
        ];

        // The one-shot digest of the shape matches streaming its parts, and
        // a kernel produces it wherever the kernels are enabled.
        for message in messages {
            let parts = split(message, lengths);
            let expected = stream(&parts);
            assert_eq!(Sha256::hash(&parts), expected);
            #[cfg(target_arch = "x86_64")]
            assert_eq!(
                simd::hash_single(&parts),
                kernels_enabled().then_some(expected)
            );
        }
    }

    /// A message that misses every single-message kernel shape by a byte or by
    /// its split takes no kernel and still matches streaming.
    #[rstest::rstest]
    // The MMR leaf's position, one byte short.
    #[case::position_7(&[7, 32])]
    // The MMR leaf's position, one byte long.
    #[case::position_9(&[9, 32])]
    // The BMT leaf's position, one byte short.
    #[case::position_3(&[3, 32])]
    // The BMT leaf's position, one byte long.
    #[case::position_5(&[5, 32])]
    // A leaf's digest, one byte short.
    #[case::digest_31(&[8, 31])]
    // A BMT node's right digest, one byte long.
    #[case::digest_33(&[32, 33])]
    // An MMR node's right digest, one byte short.
    #[case::node_short(&[8, 32, 31])]
    // An MMR node followed by a fourth part.
    #[case::node_extra(&[8, 32, 32, 1])]
    // An MMR node passed as one part.
    #[case::contiguous_node(&[72])]
    // An MMR leaf passed as one part.
    #[case::contiguous_leaf(&[40])]
    fn test_hash_single_near_miss_matches_streaming(#[case] lengths: &[usize]) {
        // Split a counting message into the near-miss shape.
        let total: usize = lengths.iter().sum();
        let message: Vec<u8> = (0..total).map(|i| i as u8).collect();
        let parts = split(&message, lengths);

        // No single-message kernel takes the shape.
        #[cfg(target_arch = "x86_64")]
        assert!(simd::hash_single(&parts).is_none());

        // The one-shot digest still matches streaming its parts.
        assert_eq!(Sha256::hash(&parts), stream(&parts));
    }

    /// Checks [Sha256::hash_many] on `strategy` against hashing each message alone.
    fn check_hash_many(messages: &[&[u8]], strategy: &impl Strategy) {
        let expected = messages
            .iter()
            .map(|&message| Sha256::hash(&[message]))
            .collect::<Vec<_>>();
        assert_eq!(Sha256::hash_many(messages, strategy), expected);
    }

    #[test]
    fn test_hash_many_boundaries_match_individual_hashes() {
        explore(|strategy| {
            for len in (0..=129).chain([255, 256, 1024, 12_634, 50_534]) {
                let messages: [Vec<u8>; 33] = core::array::from_fn(|lane| {
                    (0..len)
                        .map(|i| (i as u8).wrapping_add(lane as u8))
                        .collect()
                });
                let refs = messages.each_ref().map(Vec::as_slice);
                for count in [0, 1, 2, 6, 7, 15, 16, 17, 31, 32, 33] {
                    check_hash_many(&refs[..count], strategy);
                }
            }
        });

        let messages: [Vec<u8>; 16] = core::array::from_fn(|lane| vec![lane as u8; 64]);
        let mut refs = messages.each_ref().map(Vec::as_slice);
        refs[9] = &messages[9][..63];
        explore(|strategy| check_hash_many(&refs, strategy));
        #[cfg(target_arch = "x86_64")]
        assert!(simd::hash_x16(refs).is_none());
    }

    #[test]
    fn test_hash_many_aliased_unaligned_inputs_match_individual_hashes() {
        let backing: Vec<u8> = (0..160).map(|i| i as u8).collect();
        let messages: [&[u8]; 16] = core::array::from_fn(|lane| &backing[lane..lane + 129]);
        explore(|strategy| {
            for count in 1..=messages.len() {
                check_hash_many(&messages[..count], strategy);
            }
            check_hash_many(&[&backing[1..130]; 16], strategy);
        });
    }

    #[test]
    fn test_codec() {
        let msg = b"hello world";
        let mut hasher = Sha256::default();
        hasher.update(msg);
        let (_, digest) = hasher.finalize();

        let encoded = digest.encode();
        assert_eq!(encoded.len(), DIGEST_LENGTH);
        assert_eq!(encoded, digest.as_ref());

        let decoded = Digest::decode(encoded).unwrap();
        assert_eq!(digest, decoded);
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
