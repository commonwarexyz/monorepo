use crate::hazmat::{
    HasherExt as _, Mode, hash_subtree_non_root, merge_subtrees_non_root, merge_subtrees_root,
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_cryptography::{
    Hasher, SecretHasher, StridedLayout,
    blake3::{self, Digest, XofReader},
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
        // A pair of chunks can be the only work a partition receives.
        if input.len() > crate::CHUNK_LEN && input.len() <= 2 * crate::CHUNK_LEN {
            let base = crate::hazmat::subtree_counter(input, offset);
            return crate::simd::hash_partition_pair(input, base);
        }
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

// The strategy splits whole kernel groups. Each worker writes its own
// slice of the output, clipping the final group to the input.
//
//   width = 2          worker 0   worker 1
//   groups              0 .. 2     2 .. 4
//   messages           A B C D | E F G
//   output slots       0 1 2 3 | 4 5 6
fn whole_messages(
    count: usize,
    bytes: usize,
    width: NonZeroUsize,
    strategy: &impl Strategy,
    hash: impl Fn(usize, &mut [[u8; crate::OUT_LEN]]) + Sync,
) -> Vec<Digest> {
    // Price the final partial group proportionally. For a run starting with a
    // full block, the estimate covers the prefix and the worker plans the rest.
    let units = count.div_ceil(width.get());
    let work = count.saturating_mul(bytes).div_ceil(units);

    // A whole batch can write the result directly.
    strategy.run_batches(units, NonZeroUsize::MIN, work, |batches| {
        let mut out = vec![[0; crate::OUT_LEN]; count];
        if batches.is_whole() {
            hash(0, &mut out);
        } else {
            batches.map_collect_vec(
                |ranges| {
                    let mut remaining = out.as_mut_slice();
                    ranges.into_iter().map(move |range| {
                        let start = range.start * width.get();
                        let end = range.end.saturating_mul(width.get()).min(count);
                        let slots = remaining.split_off_mut(..end - start).unwrap();
                        (start, slots)
                    })
                },
                |(start, slots)| hash(start, slots),
            );
        }
        out.into_iter().map(Digest).collect()
    })
}

// Keep the original borrows through planning and hashing. Short runs keep their views on the stack.
fn with_views<M: AsRef<[u8]>, R>(first: &[u8], rest: &[M], run: impl FnOnce(&[&[u8]]) -> R) -> R {
    let remaining = rest.iter().map(AsRef::as_ref);
    if rest.len() < crate::simd::BLOCK_GROUP {
        let mut group = [first; crate::simd::BLOCK_GROUP];
        for (slot, view) in group[1..].iter_mut().zip(remaining) {
            *slot = view;
        }
        run(&group[..=rest.len()])
    } else {
        let views: Vec<_> = core::iter::once(first).chain(remaining).collect();
        run(&views)
    }
}

// Hash each worker's leading run of full blocks directly from its inputs.
fn write_blocks<M: AsRef<[u8]>>(
    first: &[u8],
    rest: &[M],
    out: &mut [[u8; crate::OUT_LEN]],
    strategy: &impl Strategy,
    handoff: bool,
) {
    // Consume each complete group before collecting any remaining views.
    let (done, next) = crate::block_prefix(first, rest, out, handoff);
    let Some(next) = next else { return };

    // A lone input can split across workers without building a list of views.
    if let [slot] = &mut out[done..] {
        *slot = Blake3::hash_across(&[next], strategy).0;
        return;
    }

    // A larger message can split at full chunks. When only one can split, plan
    // its chunks independently so the surrounding blocks do not shift the cuts.
    let out = &mut out[done..];
    with_views(next, &rest[done..], |messages| {
        let mut trees = messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.len() >= 2 * crate::CHUNK_LEN);
        match (trees.next(), trees.next()) {
            (None, _) => crate::hash_slices(messages, out),
            (Some((i, input)), None) => {
                crate::hash_slices(&messages[..i], &mut out[..i]);
                out[i] = Blake3::hash_across(&[input], strategy).0;
                crate::hash_slices(&messages[i + 1..], &mut out[i + 1..]);
            }
            (Some((i, _)), Some(_)) => {
                crate::hash_slices(&messages[..i], &mut out[..i]);
                for (slot, digest) in out[i..]
                    .iter_mut()
                    .zip(hash_views(&messages[i..], strategy))
                {
                    *slot = digest.0;
                }
            }
        }
    });
}

// Use the same views to choose the group width and to hash each input.
fn hash_views(messages: &[&[u8]], strategy: &impl Strategy) -> Vec<Digest> {
    // A single chunk cannot split. Keep groups of full blocks together.
    if let Some(first) = messages.first()
        && first.len() <= crate::CHUNK_LEN
        && messages.iter().all(|m| m.len() == first.len())
    {
        // Keep a prepared group of full blocks together. Longer block runs
        // gather directly from the source in each worker's native groups.
        let width = if first.len() == crate::BLOCK_LEN {
            NonZeroUsize::new(crate::simd::BLOCK_GROUP).unwrap()
        } else {
            NonZeroUsize::MIN
        };
        return whole_messages(
            messages.len(),
            first.len(),
            width,
            strategy,
            |start, out| {
                let inputs = &messages[start..start + out.len()];
                crate::simd::hash_many_equal_single_chunk(inputs, first.len(), out);
            },
        );
    }

    // Keep four-chunk groups intact. Independent trees can split at any message.
    if let Some(first) = messages.first()
        && let Some(width) = dispatch(crate::simd::BatchWidth(first.len()))
        && messages.iter().all(|m| m.len() == first.len())
    {
        return whole_messages(
            messages.len(),
            first.len(),
            width,
            strategy,
            |start, out| {
                crate::hash_slices(&messages[start..start + out.len()], out);
            },
        );
    }

    // Mixed runs and large messages can split inside a message at a chunk boundary.
    blake3::hash_many::<Blake3, _>(
        messages,
        |batch| {
            let mut out = vec![[0; crate::OUT_LEN]; batch.len()];
            crate::hash_slices(batch, &mut out);
            out.into_iter().map(Digest).collect()
        },
        strategy,
    )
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
        // A single message can use the entire pool.
        let Some((message, rest)) = messages.split_first() else {
            return Vec::new();
        };
        let first = message.as_ref();
        if rest.is_empty() {
            return Vec::from([Self::hash_across(&[first], strategy)]);
        }

        // The pair kernel consumes both views without a group of temporary slots.
        if let [other] = rest
            && let Ok(left) = first.try_into()
        {
            let second = other.as_ref();
            if let Ok(right) = second.try_into() {
                let (a, b) = crate::simd::hash_pair_1_block(left, right, 64, 64);
                return Vec::from([Digest(a), Digest(b)]);
            }
            return hash_views(&[first, second], strategy);
        }

        // A full native group can borrow blocks directly. Smaller batches use
        // the ordinary planner, which can split a large input between workers.
        let count = messages.len();
        let width = (first.len() == crate::BLOCK_LEN && count >= crate::simd::MIN_BLOCKS)
            .then(|| dispatch(crate::simd::BatchWidth(crate::BLOCK_LEN)))
            .flatten();
        let Some(width) = width.filter(|n| count >= n.get()) else {
            return with_views(first, rest, |views| hash_views(views, strategy));
        };

        // A short run fits in one gather. Keep its pointers in the form the
        // full-block kernel loads. A length change needs the complete work plan.
        if count < crate::simd::BLOCK_GROUP {
            let mut blocks: [&[u8; crate::BLOCK_LEN]; crate::simd::BLOCK_GROUP] =
                [first.try_into().unwrap(); crate::simd::BLOCK_GROUP];
            for (i, item) in rest.iter().enumerate() {
                let view = item.as_ref();
                let Ok(block) = view.try_into() else {
                    let mut views = blocks.map(|b| b.as_slice());
                    views[i + 1] = view;
                    for (dst, input) in views[i + 2..].iter_mut().zip(&rest[i + 1..]) {
                        *dst = input.as_ref();
                    }
                    return hash_views(&views[..count], strategy);
                };
                blocks[i + 1] = block;
            }

            // The complete group is a single unit of work.
            let mut out = vec![[0; crate::OUT_LEN]; count];
            let done = crate::simd::hash_many_64_as_ref(&blocks[..count], &mut out);
            assert_eq!(done, count);
            return out.into_iter().map(Digest).collect();
        }

        // Only the first batch already has its leading view.
        let hash = |start: usize, out: &mut [[u8; crate::OUT_LEN]]| {
            let head = if start == 0 {
                first
            } else {
                messages[start].as_ref()
            };
            let tail = &messages[start + 1..start + out.len()];
            let handoff = out.len() != messages.len();
            write_blocks(head, tail, out, strategy, handoff);
        };
        whole_messages(messages.len(), crate::BLOCK_LEN, width, strategy, hash)
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        if len > crate::CHUNK_LEN {
            return None;
        }

        dispatch(Layout(len))
    }

    fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Digest]) {
        const MAX_BATCH: usize = crate::simd::BLOCK_GROUP;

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
        // Only full blocks use the single-block transpose.
        assert_eq!(
            EmulatedX86V4C.execute(BatchWidth(64)),
            NonZeroUsize::new(32)
        );
        assert_eq!(EmulatedX86V3.execute(BatchWidth(64)), NonZeroUsize::new(8));
        assert_eq!(EmulatedArmV9.execute(BatchWidth(64)), NonZeroUsize::new(4));
        assert_eq!(EmulatedNeon.execute(BatchWidth(64)), NonZeroUsize::new(4));
        assert_eq!(EmulatedScalar.execute(BatchWidth(64)), None);

        // Other single-chunk messages and wide subtrees retain their own scheduling.
        for len in [63, 65, CHUNK_LEN, 16 * CHUNK_LEN, 16 * CHUNK_LEN + 1] {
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
    fn worker_subtrees_match_reference() {
        // Use an unaligned slice and carry the high word of the chunk counter.
        let data: Vec<_> = (0..=2 * CHUNK_LEN + 1).map(|i| (i % 251) as u8).collect();
        for chunks in [0, 2, (1u64 << 32) + 4] {
            let offset = chunks * CHUNK_LEN as u64;
            for len in [1024, 1025, 1537, 1984, 1985, 2047, 2048, 2049] {
                if chunks == 2 && len > 2 * CHUNK_LEN {
                    continue;
                }
                let input = &data[1..=len];
                let expected = <commonware_cryptography::Blake3 as blake3::Backend>::hash_subtree(
                    input, offset,
                );
                assert_eq!(
                    <Blake3 as blake3::Backend>::hash_subtree(input, offset),
                    expected
                );
            }
        }
    }

    #[test]
    #[should_panic(expected = "max_subtree_len")]
    fn worker_pair_requires_aligned_offset() {
        <Blake3 as blake3::Backend>::hash_subtree(&[0; 2 * CHUNK_LEN], CHUNK_LEN as u64);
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
