use crate::{
    SHAKE256, keccak256_many,
    sha3_256::{LANES, strided_layout},
};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography::{
    Hasher, SecretHasher, StridedLayout, hash::hash_many_bytes, keccak256::Digest, secret::Stack,
    strided, transcript,
};
use commonware_parallel::Strategy;
use core::num::NonZeroUsize;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Keccak-256 with the original domain suffix (`0x01`).
#[derive(Clone, Debug, Default, Zeroize)]
pub struct Keccak256(crate::Hasher);

impl SecretHasher for Keccak256 {
    fn stack(len: usize) -> Stack {
        if len < SHAKE256 {
            Stack::bytes::<{ 12 << 10 }>()
        } else {
            // Absorbing a whole block permutes the state in another frame.
            Stack::bytes::<{ 14 << 10 }>()
        }
    }

    fn snapshot(&self) -> Self::Digest {
        Digest(self.0.finalize_keccak256())
    }
}

impl transcript::Hasher for Keccak256 {
    fn derive_stack(_: usize) -> Stack {
        Stack::bytes::<{ 15 << 10 }>()
    }

    fn noise(
        tag: u8,
        parent: &[u8; 32],
        [label, length]: [&[u8]; 2],
    ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<> {
        crate::sha3_256::noise(&[&[tag], parent, label, length])
    }
}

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
        hash_many_bytes(messages, NonZeroUsize::MIN, strategy, keccak256_many)
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        strided_layout(len, 2)
    }

    fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Digest]) {
        strided::hash_bytes::<Self, LANES, 32>(buffer, stride, len, out, keccak256_many);
    }

    fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    fn finalize(self) -> (Self, Digest) {
        (Self::default(), Digest(self.0.finalize_keccak256()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::test;

    #[test]
    fn matches_reference() {
        test::same_digest::<Keccak256, commonware_cryptography::Keccak256>();
        test::secret_hasher::<Keccak256>();
        assert_eq!(Keccak256::strided_pair_layout(72), strided_layout(72, 2));
        test::hash_strided::<Keccak256>();
    }
}
