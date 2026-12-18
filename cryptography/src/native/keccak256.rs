use super::hash_many_bytes;
use crate::{Hasher, StridedLayout, keccak256::Digest, strided};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography_keccak::{self as keccak, keccak256_many};
use commonware_parallel::Strategy;

/// Keccak-256 with the original domain suffix (`0x01`).
#[derive(Debug, Default)]
pub struct Keccak256(keccak::Hasher);

impl Hasher for Keccak256 {
    type Digest = Digest;

    fn hash(parts: &[&[u8]]) -> Digest {
        let mut state = Self::default();
        for part in parts {
            state.update(part);
        }
        state.finalize().1
    }

    fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Digest, Digest) {
        (Self::hash(left), Self::hash(right))
    }

    fn hash_many<M: AsRef<[u8]> + Sync>(messages: &[M], strategy: &impl Strategy) -> Vec<Digest> {
        hash_many_bytes(messages, 1, strategy, keccak256_many)
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        strided::KECCAK.layout(len, 2)
    }

    fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Digest]) {
        strided::hash_bytes::<Self, 8, 32>(buffer, stride, len, out, keccak256_many);
    }

    fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    fn finalize(self) -> (Self, Digest) {
        (Self::default(), Digest(self.0.finalize_keccak256()))
    }
}
