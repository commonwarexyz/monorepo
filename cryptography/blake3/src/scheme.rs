use crate::hazmat::{
    HasherExt as _, Mode, hash_subtree_non_root, merge_subtrees_non_root, merge_subtrees_root,
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_cryptography::{
    Hasher, SecretHasher, StridedLayout,
    blake3::{self, Digest, XofReader},
    hash::hash_many_bytes,
    secret::{Scrub, Stack, updates},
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
    fn stack(len: usize) -> Stack {
        // Kernels for more chunks at once keep more chaining values on the stack.
        match len {
            0..=1024 => Stack::bytes::<{ 10 << 10 }>(),
            1025..=32768 => Stack::bytes::<{ 18 << 10 }>(),
            _ => Stack::bytes::<{ 42 << 10 }>(),
        }
    }

    fn snapshot(&self, _: Scrub<'_>) -> Self::Digest {
        Digest(*self.hasher.finalize().as_bytes())
    }
}

impl transcript::Hasher for Blake3 {
    fn label_stack(len: usize) -> Stack {
        match len {
            0..=1024 => Stack::bytes::<{ 15 << 10 }>(),
            _ => Stack::bytes::<{ 42 << 10 }>(),
        }
    }

    fn derive(_: Scrub<'_>, tag: u8, parent: &[u8; 32]) -> Self {
        // BLAKE3 keys each branch with its parent and absorbs the operation tag first.
        let mut state = Self {
            hasher: crate::Hasher::new_keyed(parent),
        };
        state.update(&[tag]);
        state
    }

    fn noise(
        scrub: Scrub<'_>,
        tag: u8,
        parent: &[u8; 32],
        [label, length]: [&[u8]; 2],
    ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<> {
        let mut state = Zeroizing::new(Self::derive(scrub, tag, parent));
        for piece in updates(&[label, length]) {
            state.update(piece);
        }
        state.hasher.finalize_xof().into_rng(scrub)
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
        // Keep a kernel group together so only the last group can be short.
        if messages.len() > 1
            && messages
                .iter()
                .all(|m| m.as_ref().len() == 4 * crate::CHUNK_LEN)
            && let Some(width) = dispatch(crate::simd::FourChunkWidth)
        {
            return hash_many_bytes(messages, width, strategy, crate::hash_many);
        }

        blake3::hash_many::<Self, _>(
            messages,
            |batch| {
                let mut out = vec![[0; crate::OUT_LEN]; batch.len()];
                crate::hash_many(batch, &mut out);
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
    use crate::{BLOCK_LEN, CHUNK_LEN};
    use commonware_cryptography::{
        secret::{MAX_UPDATE, scrubbed},
        test,
        transcript::{Transcript, Version},
    };
    use commonware_parallel::mocks::explore;
    use commonware_simd::emulated::{
        EmulatedArmV9, EmulatedNeon, EmulatedScalar, EmulatedX86V3, EmulatedX86V4C,
    };
    use core::marker::PhantomData;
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
        let resumed = Transcript::<Blake3>::resume(&expected, version);
        let reference: Transcript = Transcript::resume(&branch, version);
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

    /// Splitting a label into bounded updates must not change the stream.
    #[rstest]
    #[case(PhantomData::<commonware_cryptography::Blake3>)]
    #[case(PhantomData::<Blake3>)]
    fn long_label_matches_reference<H: transcript::Hasher>(#[case] _hasher: PhantomData<H>) {
        let label: Vec<_> = (0..MAX_UPDATE + 1).map(|i| (i % 251) as u8).collect();
        let mut reference = ::blake3::Hasher::new_keyed(&[9; 32]);
        reference.update(&[3]).update(&label).update(b"length");
        let mut expected = [0; 100];
        reference.finalize_xof().fill(&mut expected);
        let mut actual = [0; 100];
        scrubbed(H::label_stack(label.len()), |scrub| {
            H::noise(scrub, 3, &[9; 32], [&label, b"length"]).fill_bytes(&mut actual);
        });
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
    fn matches_reference() {
        test::same_digest::<Blake3, commonware_cryptography::Blake3>();
        test::secret_hasher::<Blake3>();
        test::hash_strided::<Blake3>();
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
