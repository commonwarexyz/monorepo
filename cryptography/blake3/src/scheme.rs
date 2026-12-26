use crate::hazmat::{
    HasherExt as _, Mode, hash_subtree_non_root, merge_subtrees_non_root, merge_subtrees_root,
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_cryptography::{
    Hasher, SecretHasher, StridedLayout,
    blake3::{self, Digest, XofReader},
    hash::hash_many_bytes,
    strided, transcript,
};
use commonware_parallel::Strategy;
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};
use core::num::NonZeroUsize;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

/// Commonware BLAKE3 with parallel subtrees and batched independent messages.
#[derive(Clone, Debug, Default, Zeroize)]
pub struct Blake3 {
    hasher: crate::Hasher,
}

impl SecretHasher for Blake3 {
    fn snapshot(&self) -> Self::Digest {
        Digest(*self.hasher.finalize().as_bytes())
    }
}

impl transcript::Hasher for Blake3 {
    fn derive(tag: u8, parent: &[u8; 32]) -> Self {
        // BLAKE3 keys each branch with its parent and absorbs the operation tag first.
        let mut state = Self {
            hasher: crate::Hasher::new_keyed(parent),
        };
        state.update(&[tag]);
        state
    }

    fn noise(
        tag: u8,
        parent: &[u8; 32],
        [label, length]: [&[u8]; 2],
    ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<> {
        let mut state = Zeroizing::new(Self::derive(tag, parent));
        state.update(label).update(length);
        state.hasher.finalize_xof().into_rng()
    }
}

impl XofReader for crate::OutputReader {
    fn fill(&mut self, dest: &mut [u8]) {
        Self::fill(self, dest);
    }
}

impl blake3::Backend for Blake3 {
    // The widest kernel reduces two full vectors of chunks in one pass.
    const MAX_GATHER_CHUNKS: NonZeroUsize = NonZeroUsize::new(2 * crate::simd::MAX_LANES).unwrap();

    fn start(offset: u64) -> Self {
        let mut state = Self::default();
        state.hasher.set_input_offset(offset);
        state
    }

    fn finish(self) -> [u8; 32] {
        self.hasher.finalize_non_root()
    }

    fn hash_subtree(input: &[u8], offset: u64) -> [u8; 32] {
        hash_subtree_non_root(input, offset, Mode::Hash)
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
        // Planning and hashing must see the same slices, even when AsRef changes on a later call.
        if let [message] = messages {
            return vec![Self::hash_across(&[message.as_ref()], strategy)];
        }
        let messages: Vec<_> = messages.iter().map(AsRef::as_ref).collect();
        let messages = messages.as_slice();

        // A single chunk cannot split. Each message is one unit with a known byte cost.
        if let Some(first) = messages.first()
            && first.len() <= crate::CHUNK_LEN
            && messages.iter().all(|m| m.len() == first.len())
        {
            let hash = |batch: &[&[u8]]| {
                let mut out = vec![[0; crate::OUT_LEN]; batch.len()];
                crate::simd::hash_many_equal_single_chunk(batch, first.len(), &mut out);
                out.into_iter().map(Digest).collect::<Vec<_>>()
            };
            return strategy.run_batches(
                messages.len(),
                NonZeroUsize::MIN,
                first.len(),
                |batches| {
                    if batches.is_whole() {
                        return hash(messages);
                    }
                    batches
                        .map_collect_vec(|ranges| ranges, |range| hash(&messages[range]))
                        .concat()
                },
            );
        }

        // Keep four-chunk groups intact. Independent trees can split at any message.
        if let Some(first) = messages.first()
            && let Some(width) = dispatch(crate::simd::BatchWidth(first.len()))
            && messages.iter().all(|m| m.len() == first.len())
        {
            return hash_many_bytes(messages, width, strategy, crate::hash_slices);
        }

        // Mixed runs and large messages can split inside a message at a chunk boundary.
        blake3::hash_many::<Self, _>(
            messages,
            |batch| {
                let mut out = vec![[0; crate::OUT_LEN]; batch.len()];
                crate::hash_slices(batch, &mut out);
                out.into_iter().map(Digest).collect()
            },
            strategy,
        )
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        if len > crate::CHUNK_LEN {
            return None;
        }

        dispatch(Layout(len))
    }

    fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Digest]) {
        const MAX_BATCH: usize = 2 * crate::simd::MAX_LANES;

        // Packed parents already have the input layout of the full-block kernel.
        if len == crate::BLOCK_LEN && stride == len {
            let (pairs, tail) = buffer.as_chunks::<{ crate::BLOCK_LEN }>();
            assert!(
                tail.is_empty() && pairs.len() == out.len(),
                "each digest requires one complete block"
            );
            let mut hashes = [[0; crate::OUT_LEN]; MAX_BATCH];
            for (group, dst) in pairs.chunks(MAX_BATCH).zip(out.chunks_mut(MAX_BATCH)) {
                crate::hash_pairs(group, &mut hashes[..group.len()]);
                for (digest, &bytes) in dst.iter_mut().zip(&hashes) {
                    *digest = Digest(bytes);
                }
            }
            return;
        }

        // Other slots may include scratch bytes after the message.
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
    use crate::{BLOCK_LEN, CHUNK_LEN, simd::BatchWidth};
    use commonware_cryptography::{
        test,
        transcript::{Transcript, Version},
    };
    use commonware_parallel::mocks::explore;
    use commonware_simd::emulated::{
        EmulatedArmV9, EmulatedNeon, EmulatedScalar, EmulatedX86V3, EmulatedX86V4C,
    };
    use rand_core::Rng as _;
    use rstest::rstest;

    /// Both BLAKE3 backends must produce interchangeable summaries and noise in each framing.
    #[rstest]
    fn transcript_matches_reference(#[values(Version::V0, Version::V1)] version: Version) {
        // A pending packet spans several chunks and needs a multi-byte length.
        const DATA: &[u8] = &[0x42; 3 * CHUNK_LEN + 1];
        const LABEL: &[u8] = &[0xa5; 128];
        let mut native = Transcript::<Blake3>::new(b"ns", version);
        native.append(&DATA[..17]).append(&DATA[17..]);
        let mut reference: Transcript = Transcript::new(b"ns", version);
        reference.commit(DATA);
        assert_eq!(native.summarize(), reference.summarize());

        // Fork with a framed label and hash several chunks under the parent key.
        let branch = native.fork(LABEL).commit(DATA).summarize();
        let expected = reference.fork(LABEL).commit(DATA).summarize();
        assert_eq!(branch, expected);

        // Each backend can resume the other's summary.
        let resumed = Transcript::<Blake3>::resume(expected, version);
        let reference: Transcript = Transcript::resume(branch, version);
        assert_eq!(resumed.summarize(), reference.summarize());

        // A word straddles the first output block. The final read also includes whole blocks.
        let mut expected = [0; 4 * BLOCK_LEN + 1];
        reference.noise(LABEL).fill_bytes(&mut expected);
        let mut rng = resumed.noise(LABEL);
        let mut actual = [0; 4 * BLOCK_LEN + 1];
        rng.fill_bytes(&mut actual[..61]);
        actual[61..65].copy_from_slice(&rng.next_u32().to_le_bytes());
        rng.fill_bytes(&mut []);
        actual[65..73].copy_from_slice(&rng.next_u64().to_le_bytes());
        rng.fill_bytes(&mut actual[73..]);
        assert_eq!(actual, expected);
    }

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
    #[should_panic(expected = "each digest requires one complete block")]
    fn packed_slots_reject_trailing_bytes() {
        Blake3::hash_strided(&mut [0; 65], 64, 64, &mut [Digest([0; 32])]);
    }

    #[test]
    fn matches_reference() {
        test::same_digest::<Blake3, commonware_cryptography::Blake3>();
        test::secret_hasher::<Blake3>();
        test::hash_strided::<Blake3>();
    }

    #[test]
    fn independent_tree_batch_widths() {
        // The single-chunk and wide subtree paths retain their own scheduling.
        for len in [CHUNK_LEN, 16 * CHUNK_LEN, 16 * CHUNK_LEN + 1] {
            assert_eq!(EmulatedX86V4C.execute(BatchWidth(len)), None);
            assert_eq!(EmulatedArmV9.execute(BatchWidth(len)), None);
        }
        assert_eq!(EmulatedArmV9.execute(BatchWidth(4 * CHUNK_LEN)), None);

        // Only profiles that combine independent trees request whole messages.
        for len in [
            CHUNK_LEN + 1,
            4 * CHUNK_LEN - 1,
            4 * CHUNK_LEN + 1,
            16 * CHUNK_LEN - 1,
        ] {
            let one = Some(NonZeroUsize::MIN);
            assert_eq!(EmulatedX86V4C.execute(BatchWidth(len)), one);
            assert_eq!(EmulatedArmV9.execute(BatchWidth(len)), one);
            assert_eq!(EmulatedX86V3.execute(BatchWidth(len)), None);
            assert_eq!(EmulatedNeon.execute(BatchWidth(len)), None);
            assert_eq!(EmulatedScalar.execute(BatchWidth(len)), None);
        }
    }

    #[test]
    fn uneven_four_chunk_batches() {
        // Give each message a distinct starting byte so reordering changes the result.
        let data: Vec<_> = (0..4 * CHUNK_LEN + 62).map(|i| (i % 251) as u8).collect();
        let messages: [_; 62] = core::array::from_fn(|i| &data[i..i + 4 * CHUNK_LEN]);
        let expected = messages.map(|m| commonware_cryptography::Blake3::hash(&[m]));
        assert_eq!(explore(|s| Blake3::hash_many(&messages, s)), expected);
    }

    #[test]
    fn parallel_subtrees() {
        // Empty parts and uneven boundaries force offsets into the middle of a part.
        let data: Vec<_> = (0..512 * CHUNK_LEN + 1).map(|i| (i % 251) as u8).collect();
        for size in [2, 3, 15, 16, 17, 32, 33, 512] {
            for tail in [0, 1] {
                let input = &data[..size * CHUNK_LEN + tail];
                let parts = [&input[..1], &[], &input[1..1111], &input[1111..]];
                let expected = commonware_cryptography::Blake3::hash(&[input]);
                assert_eq!(explore(|s| Blake3::hash_across(&parts, s)), expected);
                assert_eq!(explore(|s| Blake3::hash_many(&[input], s)), [expected]);

                // A split message can share a batch with whole messages and another split.
                let messages = [input, &[], &input[..64], &input[1..]];
                let digests = messages.map(|m| commonware_cryptography::Blake3::hash(&[m]));
                assert_eq!(explore(|s| Blake3::hash_many(&messages, s)), digests);
            }
        }
    }
}
