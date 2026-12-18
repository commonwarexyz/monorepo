use super::{
    CHUNK_LEN, hash_many, hash_many_equal, hash_pair_parts, hash_parts,
    hazmat::{HasherExt as _, Mode, merge_subtrees_non_root, merge_subtrees_root},
};
use crate::{Digest, parallel};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography_traits::{Hasher, StridedLayout, hash_many_bytes, strided};
use commonware_parallel::Strategy;

/// Commonware BLAKE3, including the scalar and short-batch paths.
#[derive(Debug, Default)]
pub struct Blake3 {
    hasher: super::Hasher,
}

impl parallel::Backend for Blake3 {
    fn start(offset: u64) -> Self {
        let mut state = Self::default();
        state.hasher.set_input_offset(offset);
        state
    }

    fn finish(self) -> [u8; 32] {
        self.hasher.finalize_non_root()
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

    fn hash(parts: &[&[u8]]) -> Digest {
        Digest(*hash_parts(parts).as_bytes())
    }

    fn hash_across(parts: &[&[u8]], strategy: &impl Strategy) -> Digest {
        parallel::hash_across::<Self>(parts, strategy)
    }

    fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Digest, Digest) {
        let (a, b) = hash_pair_parts(left, right);
        (Digest(*a.as_bytes()), Digest(*b.as_bytes()))
    }

    fn hash_many<M: AsRef<[u8]> + Sync>(messages: &[M], strategy: &impl Strategy) -> Vec<Digest> {
        if let [one] = messages {
            return Vec::from([Self::hash_across(&[one.as_ref()], strategy)]);
        }
        hash_many_bytes(messages, 1, strategy, hash_many)
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        if len > CHUNK_LEN {
            return None;
        }

        // AVX-512 interleaves two groups of sixteen. Armv9 pairs two vectors with a scalar.
        strided::Width {
            x86_v4c: 32,
            arm_v9: 9,
        }
        .layout(len, 4)
    }

    fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Digest]) {
        strided::hash_bytes::<Self, 32, 32>(buffer, stride, len, out, |messages, hashes| {
            hash_many_equal(messages, len, hashes);
        });
    }

    fn update(&mut self, message: &[u8]) -> &mut Self {
        self.hasher.update(message);
        self
    }

    fn finalize(mut self) -> (Self, Digest) {
        let digest = Digest(*self.hasher.finalize().as_bytes());
        self.hasher.reset();
        (self, digest)
    }
}
