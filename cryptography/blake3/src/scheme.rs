use crate::hazmat::{HasherExt as _, Mode, merge_subtrees_non_root, merge_subtrees_root};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography::{
    Hasher, StridedLayout,
    blake3::{self, Digest},
    hash::hash_many_bytes,
    strided,
};
use commonware_parallel::Strategy;
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};
use core::num::NonZeroUsize;

// Two independent vectors share each round. Armv9 also runs one scalar compression.
struct Layout(usize);

impl<S: Simd> Operation<S> for Layout {
    type Output = Option<StridedLayout>;

    #[inline(always)]
    fn portable(self, _: S) -> Self::Output {
        None
    }

    #[inline(always)]
    fn x86_v4c(self, _: S) -> Self::Output
    where
        S: X86V4C,
    {
        strided::layout(self.0, 2 * S::U32_LANES, 4)
    }

    #[inline(always)]
    fn arm_v9(self, _: S) -> Self::Output
    where
        S: ArmV9,
    {
        strided::layout(self.0, 2 * S::U32_LANES + 1, 4)
    }
}

/// Commonware BLAKE3 with parallel subtrees and batched messages up to one chunk long.
#[derive(Debug, Default)]
pub struct Blake3 {
    hasher: crate::Hasher,
}

impl blake3::Backend for Blake3 {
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
        Digest(*crate::hash_parts(parts).as_bytes())
    }

    fn hash_across(parts: &[&[u8]], strategy: &impl Strategy) -> Digest {
        blake3::hash_across::<Self>(parts, strategy)
    }

    fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Digest, Digest) {
        let (a, b) = crate::hash_pair_parts(left, right);
        (Digest(*a.as_bytes()), Digest(*b.as_bytes()))
    }

    fn hash_many<M: AsRef<[u8]> + Sync>(messages: &[M], strategy: &impl Strategy) -> Vec<Digest> {
        // A single message can split its subtrees across workers.
        if let [one] = messages {
            return Vec::from([Self::hash_across(&[one.as_ref()], strategy)]);
        }

        // Otherwise each worker owns a batch of independent messages.
        hash_many_bytes(messages, NonZeroUsize::MIN, strategy, crate::hash_many)
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        if len > crate::CHUNK_LEN {
            return None;
        }

        dispatch(Layout(len))
    }

    fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Digest]) {
        const MAX_BATCH: usize = 2 * crate::simd::MAX_LANES;
        strided::hash_bytes::<Self, MAX_BATCH, 32>(buffer, stride, len, out, |messages, hashes| {
            crate::hash_many_equal(messages, len, hashes);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CHUNK_LEN;
    use commonware_cryptography::test;
    use commonware_parallel::mocks::explore;
    use commonware_simd::emulated::{
        EmulatedArmV9, EmulatedNeon, EmulatedScalar, EmulatedX86V3, EmulatedX86V4C,
    };

    #[test]
    fn strided_layouts() {
        // Check every profile even on hosts without native vector instructions.
        test::strided_layout(EmulatedX86V4C.execute(Layout(72)), 72, 32, 4);
        test::strided_layout(EmulatedArmV9.execute(Layout(72)), 72, 9, 4);
        assert_eq!(EmulatedNeon.execute(Layout(72)), None);
        assert_eq!(EmulatedX86V3.execute(Layout(72)), None);
        assert_eq!(EmulatedScalar.execute(Layout(72)), None);

        // The batch kernel cannot cross a BLAKE3 chunk boundary.
        assert_eq!(
            Blake3::strided_pair_layout(CHUNK_LEN),
            dispatch(Layout(CHUNK_LEN))
        );
        assert!(Blake3::strided_layout(CHUNK_LEN + 1).is_none());
    }

    #[test]
    fn matches_reference() {
        test::same_digest::<Blake3, commonware_cryptography::Blake3>();
        test::hash_strided::<Blake3>();
    }

    #[test]
    fn parallel_subtrees() {
        // Empty parts and uneven boundaries force offsets into the middle of a part.
        let data: Vec<_> = (0..33 * CHUNK_LEN + 1).map(|i| (i % 251) as u8).collect();
        for size in [2, 3, 15, 16, 17, 32, 33] {
            for tail in [0, 1] {
                let input = &data[..size * CHUNK_LEN + tail];
                let parts = [&input[..1], &[], &input[1..1111], &input[1111..]];
                let expected = commonware_cryptography::Blake3::hash(&[input]);
                assert_eq!(explore(|s| Blake3::hash_across(&parts, s)), expected);
                assert_eq!(explore(|s| Blake3::hash_many(&[input], s)), [expected]);
            }
        }
    }
}
