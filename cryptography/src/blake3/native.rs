//! BLAKE3 implementation of [Hasher] built on `commonware-simd`.
//!
//! All multi-core parallelism goes through the caller-supplied [Strategy] via
//! [Hasher::hash_across] and [Hasher::hash_many].

use super::Digest;
use crate::Hasher;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_cryptography_blake3::{
    CHUNK_LEN, Hasher as NativeHasher, hash_many as simd_hash_many, hash_parts as simd_hash_parts,
    hazmat::{
        ChainingValue, HasherExt as _, Mode, hash_subtree_non_root, merge_subtrees_non_root,
        merge_subtrees_root,
    },
};
use commonware_parallel::Strategy;
#[cfg(feature = "std")]
use std::{vec, vec::Vec};

/// Target number of power-of-two subtree leaves before clamping.
const SUBTREES: usize = 8;

/// Lower clamp on subtree leaf size. Matches 32-way AVX-512 width on x86_64 and
/// 16-chunk (two 8-chunk batches) granularity on narrower SIMD targets.
#[cfg(target_arch = "x86_64")]
const MIN_SUBTREE_LEN: usize = 32 * CHUNK_LEN;
#[cfg(not(target_arch = "x86_64"))]
const MIN_SUBTREE_LEN: usize = 16 * CHUNK_LEN;

/// Upper clamp on subtree leaf size. On x86_64, 256 KiB leaves match one full
/// lookahead-prefetched tile and fit in private L2 while giving 8 tasks per core on 16 MiB.
#[cfg(target_arch = "x86_64")]
const MAX_SUBTREE_LEN: usize = 256 * CHUNK_LEN;
#[cfg(not(target_arch = "x86_64"))]
const MAX_SUBTREE_LEN: usize = 64 * CHUNK_LEN;

/// Shortest message length, in bytes, that [Hasher::hash_across] considers splitting.
/// On x86_64, splitting at 128 KiB gives four 32 KiB full-width AVX-512 leaves.
#[cfg(target_arch = "x86_64")]
const MIN_SPLIT_LEN: usize = 128 * CHUNK_LEN;
#[cfg(not(target_arch = "x86_64"))]
const MIN_SPLIT_LEN: usize = 4 * MIN_SUBTREE_LEN;

#[derive(Clone, Copy)]
struct Node<'a> {
    parts: &'a [&'a [u8]],
    skip: usize,
    offset: usize,
    len: usize,
    task_len: usize,
}

impl Node<'_> {
    fn split(self) -> (Self, Self) {
        let left_len = 1usize << (self.len - 1).ilog2();
        let mut skip = self.skip + left_len;
        let mut index = 0usize;
        while skip >= self.parts[index].len() {
            skip -= self.parts[index].len();
            index += 1;
        }
        (
            Node {
                parts: &self.parts[..=index],
                len: left_len,
                ..self
            },
            Node {
                parts: &self.parts[index..],
                skip,
                offset: self.offset + left_len,
                len: self.len - left_len,
                task_len: self.task_len,
            },
        )
    }

    fn chaining_value(self, strategy: &impl Strategy) -> ChainingValue {
        if self.len > self.task_len {
            let (left, right) = self.split();
            // Keep recursive join at a distinct #[track_caller] site from hash_subtrees's root
            // join so Rayon's per-site placement policy does not conflate outer and inner forks.
            let (l, r) = strategy.join(
                || left.chaining_value(strategy),
                || right.chaining_value(strategy),
            );
            return merge_subtrees_non_root(&l, &r, Mode::Hash);
        }
        let first = &self.parts[0][self.skip..];
        if first.len() >= self.len {
            return hash_subtree_non_root(&first[..self.len], self.offset as u64, Mode::Hash);
        }
        let mut hasher = NativeHasher::new();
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

/// Hash the `len`-byte concatenation of `parts` across `strategy`.
fn hash_subtrees(parts: &[&[u8]], len: usize, strategy: &impl Strategy) -> Digest {
    let root = Node {
        parts,
        skip: 0,
        offset: 0,
        len,
        task_len: (len / SUBTREES).clamp(MIN_SUBTREE_LEN, MAX_SUBTREE_LEN),
    };
    let (left, right) = root.split();
    let (l, r) = strategy.join(
        || left.chaining_value(strategy),
        || right.chaining_value(strategy),
    );
    Digest(*merge_subtrees_root(&l, &r, Mode::Hash).as_bytes())
}

/// BLAKE3 hasher backed by `commonware-cryptography-blake3` (`commonware-simd`).
#[derive(Debug, Default)]
pub struct Blake3 {
    hasher: NativeHasher,
}

impl Hasher for Blake3 {
    type Digest = Digest;

    #[inline]
    fn hash(parts: &[&[u8]]) -> Self::Digest {
        Digest(*simd_hash_parts(parts).as_bytes())
    }

    fn hash_across(parts: &[&[u8]], strategy: &impl Strategy) -> Self::Digest {
        match parts
            .iter()
            .try_fold(0usize, |len, part| len.checked_add(part.len()))
        {
            Some(len) if len >= MIN_SPLIT_LEN => hash_subtrees(parts, len, strategy),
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

    fn hash_many<M: AsRef<[u8]> + Sync>(
        messages: &[M],
        strategy: &impl Strategy,
    ) -> Vec<Self::Digest> {
        // Batch short single-chunk messages (min 16) for full-width SIMD. Multi-chunk
        // messages saturate SIMD internally, so split them at granularity 1 across workers.
        let min_batch = if messages
            .first()
            .is_some_and(|m| m.as_ref().len() > CHUNK_LEN)
        {
            1
        } else {
            16
        };
        crate::hash_batches(messages, min_batch, strategy, |batch| {
            let mut raw = vec![[0u8; 32]; batch.len()];
            simd_hash_many(batch, &mut raw);
            raw.into_iter().map(Digest).collect()
        })
    }

    #[inline]
    fn update(&mut self, message: &[u8]) -> &mut Self {
        self.hasher.update(message);
        self
    }

    #[inline]
    fn finalize(mut self) -> (Self, Self::Digest) {
        let finalized = self.hasher.finalize();
        self.hasher.reset();
        (self, Digest(*finalized.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake3::Blake3 as RefBlake3;
    use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
    use commonware_utils::NZUsize;

    #[test]
    fn native_hasher_matches_reference() {
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8))).unwrap();
        for &len in &[
            32 * CHUNK_LEN,
            32 * CHUNK_LEN + 1,
            33 * CHUNK_LEN + 555,
            128 * CHUNK_LEN,
            256 * CHUNK_LEN,
            256 * CHUNK_LEN + 777,
            3 * 64 * CHUNK_LEN + 5,
            (1 << 20),
            (1 << 20) + 123,
        ] {
            let big: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            assert_eq!(
                Blake3::hash_across(&[&big], &strategy),
                RefBlake3::hash_across(&[&big], &strategy),
                "single-part mismatch at len={len}"
            );
            let split1 = len / 3;
            let split2 = (2 * len) / 3;
            assert_eq!(
                Blake3::hash_across(
                    &[&big[..split1], &big[split1..split2], &big[split2..]],
                    &strategy
                ),
                RefBlake3::hash_across(
                    &[&big[..split1], &big[split1..split2], &big[split2..]],
                    &strategy
                ),
                "multi-part mismatch at len={len}"
            );
        }

        let msgs: Vec<Vec<u8>> = (0..67)
            .map(|i| (0..72).map(|j| ((i * 19 + j * 7) & 0xff) as u8).collect())
            .collect();
        assert_eq!(
            Blake3::hash_many(&msgs, &Sequential),
            RefBlake3::hash_many(&msgs, &Sequential)
        );
        assert_eq!(
            Blake3::hash_many(&msgs, &strategy),
            RefBlake3::hash_many(&msgs, &strategy)
        );
    }
}
