//! BLAKE3 implementation of [Hasher] built on `commonware-simd`.
//!
//! All multi-core parallelism goes through the caller-supplied [Strategy] via
//! [Hasher::hash_across] and [Hasher::hash_many].

use super::Digest;
use crate::Hasher;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography_blake3::{
    CHUNK_LEN, Hasher as NativeHasher, hash_many as simd_hash_many,
    hash_pair_parts as simd_hash_pair_parts, hash_parts as simd_hash_parts,
    hazmat::{
        ChainingValue, HasherExt as _, Mode, hash_subtree_non_root, merge_subtrees_non_root,
        merge_subtrees_root, subtree_split_limits,
    },
};
use commonware_parallel::Strategy;
#[cfg(feature = "std")]
use std::vec::Vec;

/// Target number of power-of-two subtree leaves before clamping.
const SUBTREES: usize = 8;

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
fn hash_subtrees(
    parts: &[&[u8]],
    len: usize,
    min_subtree_len: usize,
    max_subtree_len: usize,
    strategy: &impl Strategy,
) -> Digest {
    let root = Node {
        parts,
        skip: 0,
        offset: 0,
        len,
        task_len: (len / SUBTREES).clamp(min_subtree_len, max_subtree_len),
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
        let (min_subtree_len, max_subtree_len, min_split_len) = subtree_split_limits();
        match parts
            .iter()
            .try_fold(0usize, |len, part| len.checked_add(part.len()))
        {
            Some(len) if len >= min_split_len => strategy.run(
                len,
                || Self::hash(parts),
                || hash_subtrees(parts, len, min_subtree_len, max_subtree_len, strategy),
            ),
            _ => Self::hash(parts),
        }
    }

    fn hash_pair(
        left: &[&[u8]],
        right: &[&[u8]],
        strategy: &impl Strategy,
    ) -> (Self::Digest, Self::Digest) {
        let l_len = left
            .iter()
            .try_fold(0usize, |acc, p| acc.checked_add(p.len()));
        let r_len = right
            .iter()
            .try_fold(0usize, |acc, p| acc.checked_add(p.len()));
        if let (Some(l), Some(r)) = (l_len, r_len)
            && ((l <= 64 && r <= 64) || (l > 64 && l <= 128 && r > 64 && r <= 128))
        {
            let (dl, dr) = simd_hash_pair_parts(left, right);
            return (Digest(*dl.as_bytes()), Digest(*dr.as_bytes()));
        }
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
        let min_batch = match messages.first().map(|m| m.as_ref().len()) {
            Some(len) if len > 4 * CHUNK_LEN => 1,
            Some(len) if len > CHUNK_LEN => 8,
            Some(len) if len <= 64 => 128,
            _ => 16,
        };
        crate::hash_batches(messages, min_batch, strategy, |batch| {
            let mut out = Vec::with_capacity(batch.len());
            let mut scratch = [[0u8; 32]; 64];
            let mut offset = 0usize;
            while offset < batch.len() {
                let take = (batch.len() - offset).min(scratch.len());
                simd_hash_many(&batch[offset..offset + take], &mut scratch[..take]);
                out.extend(scratch[..take].iter().copied().map(Digest));
                offset += take;
            }
            out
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

        let msgs_4k: Vec<Vec<u8>> = (0..19)
            .map(|i| {
                (0..4096)
                    .map(|j| ((i * 23 + j * 11) & 0xff) as u8)
                    .collect()
            })
            .collect();
        assert_eq!(
            Blake3::hash_many(&msgs_4k, &Sequential),
            RefBlake3::hash_many(&msgs_4k, &Sequential)
        );
        assert_eq!(
            Blake3::hash_many(&msgs_4k, &strategy),
            RefBlake3::hash_many(&msgs_4k, &strategy)
        );

        let p4 = [0x11u8; 4];
        let p8_a = [0x22u8; 8];
        let p8_b = [0x33u8; 8];
        let d1 = [0x44u8; 32];
        let d2 = [0x55u8; 32];
        let d3 = [0x66u8; 32];
        let d4 = [0x77u8; 32];
        let big = vec![0xABu8; 1 << 18];
        for (l, r) in [
            (&[&d1[..], &d2[..]][..], &[&d3[..], &d4[..]][..]),
            (
                &[&p8_a[..], &d1[..], &d2[..]][..],
                &[&p8_b[..], &d3[..], &d4[..]][..],
            ),
            (&[&p4[..], &d1[..]][..], &[&p8_a[..], &d2[..]][..]),
            (&[&d1[..]][..], &[&p8_a[..], &d2[..], &d3[..]][..]),
            (&[&big[..]][..], &[&big[..1000], &big[1000..]][..]),
        ] {
            assert_eq!(
                Blake3::hash_pair(l, r, &Sequential),
                RefBlake3::hash_pair(l, r, &Sequential)
            );
            assert_eq!(
                Blake3::hash_pair(l, r, &strategy),
                RefBlake3::hash_pair(l, r, &strategy)
            );
        }
    }
}
