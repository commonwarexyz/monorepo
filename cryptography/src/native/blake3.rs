use super::hash_many_bytes;
use crate::{
    Hasher, StridedLayout,
    blake3::{Digest, tree},
    strided,
};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography_blake3 as blake3;
use commonware_parallel::Strategy;

/// Commonware BLAKE3 with parallel subtrees and batched messages up to one chunk long.
#[derive(Debug, Default)]
pub struct Blake3 {
    hasher: blake3::Hasher,
}

tree::impl_backend!(Blake3, blake3);

impl Hasher for Blake3 {
    type Digest = Digest;

    fn hash(parts: &[&[u8]]) -> Digest {
        Digest(*blake3::hash_parts(parts).as_bytes())
    }

    fn hash_across(parts: &[&[u8]], strategy: &impl Strategy) -> Digest {
        tree::hash_across::<Self>(parts, strategy)
    }

    fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Digest, Digest) {
        let (a, b) = blake3::hash_pair_parts(left, right);
        (Digest(*a.as_bytes()), Digest(*b.as_bytes()))
    }

    fn hash_many<M: AsRef<[u8]> + Sync>(messages: &[M], strategy: &impl Strategy) -> Vec<Digest> {
        if let [one] = messages {
            return Vec::from([Self::hash_across(&[one.as_ref()], strategy)]);
        }
        hash_many_bytes(messages, 1, strategy, blake3::hash_many)
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        if len > blake3::CHUNK_LEN {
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
            blake3::hash_many_equal(messages, len, hashes);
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
