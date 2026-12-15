//! BLAKE3 implementation of [Hasher] built on `commonware-simd`.
//!
//! All multi-core parallelism goes through the caller-supplied [Strategy] via
//! [Hasher::hash_across] and [Hasher::hash_many].

use super::{Digest, tree};
use crate::Hasher;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_cryptography_blake3::{
    Hasher as NativeHasher, hash_many as simd_hash_many, hash_pair_parts as simd_hash_pair_parts,
    hash_parts as simd_hash_parts,
    hazmat::{
        ChainingValue, HasherExt as _, Mode, hash_subtree_non_root, merge_subtrees_non_root,
        merge_subtrees_root,
    },
};
use commonware_parallel::Strategy;
#[cfg(feature = "std")]
use std::vec::Vec;

/// BLAKE3 hasher backed by `commonware-cryptography-blake3` (`commonware-simd`).
#[derive(Debug, Default)]
pub struct Blake3 {
    hasher: NativeHasher,
}

impl tree::Backend for Blake3 {
    fn subtree<'a>(offset: u64, parts: impl Iterator<Item = &'a [u8]>) -> ChainingValue {
        // A contiguous subtree needs only one SIMD dispatch.
        let mut parts = parts.peekable();
        let first = parts
            .next()
            .expect("a subtree must contain at least one input part");
        if parts.peek().is_none() {
            return hash_subtree_non_root(first, offset, Mode::Hash);
        }

        // Stream the fragments at their original offset without concatenating them first.
        let mut hasher = NativeHasher::new();
        hasher.set_input_offset(offset).update(first);
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize_non_root()
    }

    fn merge(left: &ChainingValue, right: &ChainingValue, root: bool) -> ChainingValue {
        if root {
            *merge_subtrees_root(left, right, Mode::Hash).as_bytes()
        } else {
            merge_subtrees_non_root(left, right, Mode::Hash)
        }
    }
}

impl Hasher for Blake3 {
    type Digest = Digest;

    #[inline]
    fn hash(parts: &[&[u8]]) -> Self::Digest {
        Digest(*simd_hash_parts(parts).as_bytes())
    }

    fn hash_across(parts: &[&[u8]], strategy: &impl Strategy) -> Self::Digest {
        tree::hash_across::<Self>(parts, strategy)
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
        if let [message] = messages {
            return Vec::from([Self::hash_across(&[message.as_ref()], strategy)]);
        }

        // Give the SIMD kernel the entire batch chosen by the strategy.
        crate::hash_batches(messages, 1, strategy, |batch| {
            let mut hashes = vec![[0; 32]; batch.len()];
            simd_hash_many(batch, &mut hashes);
            hashes.into_iter().map(Digest).collect()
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
    use commonware_cryptography_blake3::CHUNK_LEN;
    use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
    use commonware_utils::NZUsize;

    #[test]
    fn root_split_at_part_boundary() {
        // Empty parts straddle the exact split. The right child can be a single byte.
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
        let data = (0..512 * CHUNK_LEN)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let (left, right) = data.split_at(256 * CHUNK_LEN);
        for len in [1, CHUNK_LEN, right.len()] {
            let parts = &[&[][..], left, &[], &[], &right[..len], &[]];
            let expected = RefBlake3::hash(&[&data[..left.len() + len]]);
            assert_eq!(Blake3::hash_across(parts, &Sequential), expected);
            assert_eq!(Blake3::hash_across(parts, &strategy), expected);
        }
    }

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
                "single-part hash must match the reference for {len} bytes"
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
                "multipart hash must match the reference for {len} bytes"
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
