//! SHA3-256 and Keccak-256 share the same rate and use distinct domain suffixes.

use crate::{
    Permute, SHAKE256, Shake, Squeeze, WORDS, permute_hybrid, permute_many,
    sponge::{SHA3_SUFFIX, copy_bytes},
};
use commonware_cryptography::{StridedLayout, strided};
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};
use core::{convert::Infallible, fmt};
use rand_core::{CryptoRng, TryCryptoRng, TryRng, utils::next_word_via_fill};
use zeroize::{Zeroize, ZeroizeOnDrop};

// SHA3-256 and SHAKE256 absorb 136 bytes per permutation. Their suffixes differ.
const RATE: usize = SHAKE256;

/// Original Keccak appends the first padding bit without the SHA-3 domain bits.
pub(super) const KECCAK_SUFFIX: u8 = 0x01;

/// Incremental SHA3-256 or Keccak-256. The state is cleared on drop.
#[derive(Clone, Default)]
pub struct Hasher(Shake<RATE>);

impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hasher").finish_non_exhaustive()
    }
}

impl Zeroize for Hasher {
    fn zeroize(&mut self) {
        self.reset();
    }
}

impl ZeroizeOnDrop for Hasher {}

impl Hasher {
    /// Starts an empty message.
    pub const fn new() -> Self {
        Self(Shake::new())
    }

    /// Clears the current message and starts an empty one.
    pub fn reset(&mut self) -> &mut Self {
        *self = Self::new();
        self
    }

    /// Appends bytes to the current message.
    pub fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    /// Returns the SHA3-256 digest without changing the current state.
    pub fn finalize(&self) -> [u8; 32] {
        self.clone().finish(SHA3_SUFFIX)
    }

    /// Returns the Keccak-256 digest with Ethereum's original padding, leaving the state open.
    pub fn finalize_keccak256(&self) -> [u8; 32] {
        self.clone().finish(KECCAK_SUFFIX)
    }

    /// Pads the state in place. Callers must discard it after reading the digest.
    pub(super) fn finish(&mut self, suffix: u8) -> [u8; 32] {
        let mut out = [0; 32];
        self.0.digest(suffix, &mut out, |a| dispatch(Permute(a)));
        out
    }
}

pub(super) fn noise(parts: &[&[u8]]) -> impl CryptoRng + ZeroizeOnDrop + use<> {
    let mut shake = Shake::<SHAKE256>::new();
    for part in parts {
        shake.update(part);
    }
    Noise(shake.finish())
}

#[derive(ZeroizeOnDrop)]
struct Noise(Squeeze<RATE>);

impl TryRng for Noise {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(dest);
        Ok(())
    }
}

impl TryCryptoRng for Noise {}

/// Computes SHA3-256 over one byte slice.
pub fn hash(input: &[u8]) -> [u8; 32] {
    // A rotated state can absorb the padding before returning to word order.
    let mut out = [0; 32];
    if crate::permutation::ROTATED_LANES && input.len() >= RATE {
        dispatch(crate::Sha3 {
            parts: &[input],
            output: &mut out,
        });
    } else {
        let mut state = Shake::<RATE>::new();
        state.update(input);
        state.digest(SHA3_SUFFIX, &mut out, |a| dispatch(Permute(a)));
    }
    out
}

/// Hashes two independent multipart messages with SHA3-256, in order.
pub fn hash_pair_parts(left: &[&[u8]], right: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
    hash_pair(left, right, SHA3_SUFFIX)
}

pub(super) fn hash_pair(left: &[&[u8]], right: &[&[u8]], suffix: u8) -> ([u8; 32], [u8; 32]) {
    dispatch(Pair {
        left,
        right,
        suffix,
    })
}

/// Hashes independent messages in order. Messages may overlap or have different lengths.
///
/// # Panics
///
/// Panics if the input and output counts differ.
pub fn hash_many<M: AsRef<[u8]>>(inputs: &[M], out: &mut [[u8; 32]]) {
    assert_eq!(inputs.len(), out.len(), "each message requires one digest");
    dispatch(Many {
        inputs,
        out,
        suffix: SHA3_SUFFIX,
    });
}

/// Hashes independent Keccak-256 messages with Ethereum's original padding.
///
/// # Panics
///
/// Panics if the input and output counts differ.
pub fn keccak256_many<M: AsRef<[u8]>>(inputs: &[M], out: &mut [[u8; 32]]) {
    assert_eq!(inputs.len(), out.len(), "each message requires one digest");
    dispatch(Many {
        inputs,
        out,
        suffix: KECCAK_SUFFIX,
    });
}

// One independent message per 64-bit lane of the widest backend.
pub(super) const LANES: usize = 8;

// Armv9 advances a vector pair and one scalar state in the same permutation.
const HYBRID_STATES: usize = 3;

struct Layout {
    len: usize,
    minimum: usize,
}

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
        strided::layout(self.len, S::U64_LANES, self.minimum)
    }

    #[inline(always)]
    fn arm_v9(self, _: S) -> Self::Output
    where
        S: ArmV9,
    {
        strided::layout(self.len, HYBRID_STATES, self.minimum)
    }
}

pub(super) fn strided_layout(len: usize, minimum: usize) -> Option<StridedLayout> {
    dispatch(Layout { len, minimum })
}

#[derive(Clone, Copy)]
struct Pair<'a> {
    left: &'a [&'a [u8]],
    right: &'a [&'a [u8]],
    suffix: u8,
}

impl<S: Simd> Operation<S> for Pair<'_> {
    type Output = ([u8; 32], [u8; 32]);

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        // Each message has its own part boundaries and buffered byte count.
        let mut states = [const { Shake::<RATE>::new() }; 2];
        for (state, parts) in states.iter_mut().zip([self.left, self.right]) {
            for part in parts {
                state.absorb(simd, part);
            }
        }

        // Short messages need only this permutation.
        for state in &mut states {
            state.pad_block(self.suffix);
        }

        // With two lanes, keep both states in vectors and extract only their digests.
        if S::U64_LANES == 2 {
            let mut columns = core::array::from_fn(
                #[inline(always)]
                |i| simd.u64_load(&[states[0].state[i], states[1].state[i]]),
            );
            permute_many(simd, &mut columns);
            let mut out = [[0; 32]; 2];
            write_digests::<_, 2>(simd, &columns, None, &mut out);
            return (out[0], out[1]);
        }

        for chunk in states.chunks_mut(S::U64_LANES) {
            PermuteGroup(chunk).run(simd);
        }
        let mut left = [0; 32];
        let mut right = [0; 32];
        copy_bytes(&states[0].state, 0, &mut left);
        copy_bytes(&states[1].state, 0, &mut right);
        (left, right)
    }
}

struct PermuteGroup<'a>(&'a mut [Shake<RATE>]);

impl PermuteGroup<'_> {
    #[inline(always)]
    fn run<S: Simd>(self, simd: S) {
        // With all eight states present, the gather can store whole rows without a mask.
        if self.0.len() == LANES {
            permute_group(simd, self.0);
        } else {
            simd.execute(self);
        }
    }
}

impl<S: Simd> Operation<S> for PermuteGroup<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        permute_group(simd, self.0);
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        if let [a, b] = self.0 {
            crate::permutation::permute_narrow(simd, &mut a.state, Some(&mut b.state));
        } else {
            permute_group(simd, self.0);
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        const { assert!(S::U64_LANES == 2) };

        // Run a third message on the integer pipeline alongside the vector pair.
        let [a, b, c] = self.0 else {
            return permute_group(simd, self.0);
        };
        let mut pair = core::array::from_fn(
            #[inline(always)]
            |i| simd.u64_load(&[a.state[i], b.state[i]]),
        );
        permute_hybrid(simd, &mut pair, &mut c.state);
        for (i, vector) in pair.into_iter().enumerate() {
            a.state[i] = simd.u64_extract::<0>(vector);
            b.state[i] = simd.u64_extract::<1>(vector);
        }
    }
}

struct Many<'a, M> {
    inputs: &'a [M],
    out: &'a mut [[u8; 32]],
    suffix: u8,
}

impl<S: Simd, M: AsRef<[u8]>> Operation<S> for Many<'_, M> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.run::<S, LANES>(
            simd,
            S::U64_LANES,
            #[inline(always)]
            |a, _| permute_many(simd, a),
        );
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        const { assert!(S::U64_LANES + 1 == HYBRID_STATES) };
        self.run::<S, HYBRID_STATES>(
            simd,
            HYBRID_STATES,
            #[inline(always)]
            |a, b| permute_hybrid(simd, a, b),
        );
    }
}

impl<M: AsRef<[u8]>> Many<'_, M> {
    #[inline(always)]
    fn run<S: Simd, const N: usize>(
        self,
        simd: S,
        width: usize,
        mut permute: impl FnMut(&mut [S::U64; WORDS], &mut [u64; WORDS]),
    ) {
        for (inputs, out) in self.inputs.chunks(width).zip(self.out.chunks_mut(width)) {
            if let [input] = inputs {
                let mut state = Shake::<RATE>::new();
                state.absorb(simd, input.as_ref());
                state.digest(
                    self.suffix,
                    &mut out[0],
                    #[inline(always)]
                    |a| simd.execute(Permute(a)),
                );
                continue;
            }

            // Borrow once so the length check and the kernel see the same bytes.
            let mut sources: [&[u8]; N] = [&[]; N];
            for (source, input) in sources.iter_mut().zip(inputs) {
                *source = input.as_ref();
            }
            let active = &mut sources[..inputs.len()];
            let len = active[0].len();

            // Keep a full vector pair in lanes across blocks, including a pair
            // left over after the Armv9 groups of three.
            if S::U64_LANES == 2
                && let [a, b] = active
                && a.len() == b.len()
            {
                equal::<S, 2>(
                    simd,
                    &[*a, *b],
                    out,
                    self.suffix,
                    #[inline(always)]
                    |columns, _| permute_many(simd, columns),
                );
                continue;
            }
            if width == N && active.len() > 2 && active.iter().all(|s| s.len() == len) {
                let first = sources[0];
                sources[inputs.len()..].fill(first);
                equal(simd, &sources, out, self.suffix, &mut permute);
                continue;
            }

            // Unequal lengths and short groups on wider backends use separate states.
            let mut states = [const { Shake::<RATE>::new() }; N];
            let states = &mut states[..inputs.len()];
            let sources = active;
            while sources.iter().all(|input| input.len() >= RATE) {
                for (state, input) in states.iter_mut().zip(sources.iter_mut()) {
                    state
                        .absorb_block(input)
                        .expect("each input has a full block");
                }
                PermuteGroup(states).run(simd);
            }

            // Finish longer messages individually before sharing the padded permutation.
            for (state, input) in states.iter_mut().zip(sources) {
                state.absorb(simd, input);
            }
            for state in states.iter_mut() {
                state.pad_block(self.suffix);
            }
            PermuteGroup(states).run(simd);

            // The digest occupies the first four words in little-endian order.
            for (state, dst) in states.iter().zip(out) {
                copy_bytes(&state.state, 0, dst);
            }
        }
    }
}

/// Keep corresponding words in the same vector across all rate blocks.
/// Armv9 carries one extra message in the scalar state.
///
/// ```text
///             lane 0       lane 1       ...
/// vector 0    A[0..8]      B[0..8]
/// vector 1    A[8..16]     B[8..16]
/// ```
#[inline(always)]
fn equal<S: Simd, const N: usize>(
    simd: S,
    inputs: &[&[u8]; N],
    out: &mut [[u8; 32]],
    suffix: u8,
    mut permute: impl FnMut(&mut [S::U64; WORDS], &mut [u64; WORDS]),
) {
    // The final block includes padding even when the last input block was full.
    let hybrid = N > S::U64_LANES;
    let mut state = [simd.u64_splat(0); WORDS];
    let mut third = [0; WORDS];
    let len = inputs[0].len();
    for block in 0..=len / RATE {
        // Take one little-endian word from each message.
        let start = block * RATE;
        let bytes = (len - start).min(RATE);
        for i in 0..bytes / 8 {
            let pos = start + i * 8;
            let row = core::array::from_fn::<_, N, _>(
                #[inline(always)]
                |lane| {
                    let input = inputs[lane];
                    u64::from_le_bytes(input[pos..pos + 8].try_into().unwrap())
                },
            );
            state[i] = simd.u64_xor(state[i], simd.u64_load(&row));
            if hybrid {
                third[i] ^= row[N - 1];
            }
        }

        // The domain suffix and the final bit can occupy the same word.
        if bytes < RATE {
            let i = bytes / 8;
            let rem = bytes % 8;
            let mut row = [u64::from(suffix); N];
            if rem != 0 {
                for (word, input) in row.iter_mut().zip(inputs) {
                    let mut tail = [0; 8];
                    tail[..rem].copy_from_slice(&input[start + i * 8..]);
                    tail[rem] = suffix;
                    *word = u64::from_le_bytes(tail);
                }
            }
            const LAST: usize = RATE / 8 - 1;
            state[i] = simd.u64_xor(state[i], simd.u64_load(&row));
            state[LAST] = simd.u64_xor(state[LAST], simd.u64_splat(1 << 63));
            if hybrid {
                third[i] ^= row[N - 1];
                third[LAST] ^= 1 << 63;
            }
        }

        // Advance all states once per rate block.
        permute(&mut state, &mut third);
    }

    // Return the first 32 bytes of each state in message order.
    write_digests::<_, N>(simd, &state, hybrid.then_some(&third), out);
}

/// The hybrid kernel keeps its last message in integer registers.
#[inline(always)]
fn write_digests<S: Simd, const N: usize>(
    simd: S,
    state: &[S::U64; WORDS],
    third: Option<&[u64; WORDS]>,
    out: &mut [[u8; 32]],
) {
    for i in 0..4 {
        let mut row = [0; N];
        simd.u64_store(state[i], &mut row);
        if let Some(third) = third {
            row[N - 1] = third[i];
        }
        for (dst, word) in out.iter_mut().zip(row) {
            dst[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
    }
}

#[inline(always)]
fn gather_word<S: Simd>(
    simd: S,
    states: &[Shake<RATE>],
    row: &mut [u64; LANES],
    i: usize,
) -> S::U64 {
    for (word, state) in row.iter_mut().zip(states) {
        *word = state.state[i];
    }
    simd.u64_load(row)
}

/// Each vector holds one word from every message. Ignore the unused lanes of the last group.
#[inline(always)]
fn permute_group<S: Simd>(simd: S, states: &mut [Shake<RATE>]) {
    const { assert!(S::U64_LANES <= LANES) };

    // Gather each row at a fixed word index so the loads stay in the SIMD kernel.
    let mut row = [0; LANES];
    macro_rules! gather {
        ($($i:literal),*) => {
            [$(gather_word(simd, states, &mut row, $i)),*]
        };
    }
    let mut vectors = gather!(
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24
    );
    permute_many(simd, &mut vectors);

    // Restore each state for the next block or digest extraction.
    for (i, vector) in vectors.into_iter().enumerate() {
        simd.u64_store(vector, &mut row);
        for (state, word) in states.iter_mut().zip(row) {
            state.state[i] = word;
        }
    }
    row.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Hasher as _, test};
    use commonware_parallel::Sequential;
    use commonware_simd::{
        check_consistent, check_dispatch,
        emulated::{EmulatedArmV9, EmulatedNeon, EmulatedScalar, EmulatedX86V3, EmulatedX86V4C},
    };
    use core::array;
    use sha3::{Digest as _, Keccak256, Sha3_256};

    fn reference(input: &[u8]) -> [u8; 32] {
        Sha3_256::digest(input).into()
    }

    #[test]
    fn strided_layouts() {
        // Batching replaces a direct pair starting at three messages.
        for minimum in [2, 3] {
            let layout = || Layout { len: 72, minimum };
            test::strided_layout(EmulatedX86V4C.execute(layout()), 72, 8, minimum);
            test::strided_layout(EmulatedArmV9.execute(layout()), 72, 3, minimum);
            assert_eq!(EmulatedNeon.execute(layout()), None);
            assert_eq!(EmulatedX86V3.execute(layout()), None);
            assert_eq!(EmulatedScalar.execute(layout()), None);
        }
    }

    #[test]
    fn pairs_with_independent_parts_and_padding() {
        // Use overlapping inputs at different offsets so either lane can differ.
        let data: [u8; 3 * RATE + 17] = array::from_fn(|i| (i % 251) as u8);
        for ((left_len, left_split), (right_len, right_split)) in [
            ((0, 0), (0, 0)),
            ((0, 0), (RATE - 1, 8)),
            ((RATE - 1, RATE - 2), (RATE, 1)),
            ((RATE, 1), (RATE, RATE - 1)),
            ((RATE, 8), (RATE + 1, RATE)),
            ((RATE + 1, 7), (3 * RATE, 3)),
            ((2 * RATE - 1, RATE - 1), (2 * RATE, RATE)),
            ((3 * RATE + 1, RATE - 1), (7, 3)),
        ] {
            // Split each message independently, even when both fill the rate.
            let a = &data[1..1 + left_len];
            let b = &data[9..9 + right_len];
            let left = [&a[..left_split], &[], &a[left_split..]];
            let left = if a.is_empty() { &left[..0] } else { &left[..] };
            let right = [&b[..right_split], &b[right_split..], &[]];
            let sha3 = (reference(a), reference(b));
            let keccak = (Keccak256::digest(a).into(), Keccak256::digest(b).into());

            // Check the digest in each lane on all profiles, then through the public types.
            for (suffix, expected) in [(SHA3_SUFFIX, sha3), (KECCAK_SUFFIX, keccak)] {
                let pair = Pair {
                    left,
                    right: &right,
                    suffix,
                };
                assert_eq!(check_dispatch(pair), expected);
            }
            let (a, b) = crate::Sha3_256::hash_pair(left, &right, &Sequential);
            assert_eq!((a.0, b.0), sha3);
            let (a, b) = crate::Keccak256::hash_pair(left, &right, &Sequential);
            assert_eq!((a.0, b.0), keccak);
        }
    }

    #[test]
    fn snapshots_and_reset_at_rate_boundaries() {
        // Use one input long enough to cross three full rate blocks.
        let input: [u8; 3 * RATE + 1] = array::from_fn(|i| i as u8);

        // A suffix in the last byte shares that byte with the final padding bit.
        for len in [0, 1, 7, 8, 9, 135, 136, 137, 271, 272, 273, 409] {
            let bytes = &input[..len];
            let expected = reference(bytes);
            let keccak: [u8; 32] = Keccak256::digest(bytes).into();
            assert_eq!(hash(bytes), expected);

            // A snapshot leaves the prefix open for both continuations.
            for split in 0..=len {
                let (left, right) = bytes.split_at(split);
                let mut h = Hasher::new();
                h.update(left);
                let mut prefix = h.clone();
                assert_eq!(h.finalize(), reference(left));
                assert_eq!(h.update(&[]).update(right).finalize(), expected);
                assert_eq!(h.finalize_keccak256(), keccak);
                assert_eq!(h.finalize(), expected);
                assert_eq!(prefix.update(right).finalize(), expected);
                assert_eq!(h.reset().finalize(), reference(&[]));
            }
        }
    }

    struct Check<'a>(&'a [&'a [u8]]);

    impl<S: Simd> Operation<S> for Check<'_> {
        type Output = (Vec<[u8; 32]>, Vec<[u8; 32]>);

        fn portable(self, simd: S) -> Self::Output {
            // Use the same messages to check both suffixes on every backend.
            let mut out = vec![[0xa5; 32]; self.0.len()];
            simd.execute(Many {
                suffix: SHA3_SUFFIX,
                inputs: self.0,
                out: &mut out,
            });

            let mut keccak = vec![[0xa5; 32]; self.0.len()];
            simd.execute(Many {
                suffix: KECCAK_SUFFIX,
                inputs: self.0,
                out: &mut keccak,
            });
            (out, keccak)
        }
    }

    fn compare(messages: &[&[u8]]) {
        // Compare the scalar result with the reference, then check every backend against it.
        let sha3: Vec<_> = messages.iter().map(|m| reference(m)).collect();
        let keccak: Vec<[u8; 32]> = messages
            .iter()
            .map(|m| Keccak256::digest(m).into())
            .collect();
        let expected = (sha3, keccak);
        assert_eq!(check_consistent(|| Check(messages)), expected);

        // Check the selected hardware profile and the public output order.
        let mut out = vec![[0xa5; 32]; messages.len()];
        hash_many(messages, &mut out);
        assert_eq!(out, expected.0);
        keccak256_many(messages, &mut out);
        assert_eq!(out, expected.1);
        assert_eq!(dispatch(Check(messages)), expected);
    }

    #[test]
    fn independent_messages_and_partial_groups() {
        // Overlapping inputs exercise unaligned loads on either side of the rate boundary.
        let data: [u8; 640] = array::from_fn(|i| (i % 251) as u8);
        for len in [
            0, 1, 32, 36, 64, 72, 135, 136, 137, 138, 139, 140, 141, 142, 143, 272, 511,
        ] {
            let messages: [&[u8]; 17] = array::from_fn(|i| &data[i..i + len]);
            for count in [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17] {
                compare(&messages[..count]);
            }
        }

        // Some lanes finish early, others have more full blocks after the shared prefix.
        let lengths = [136, 137, 271, 272, 409, 511, 138, 543, 1, 0, 8, 136, 272];
        compare(&lengths.map(|n| &data[..n]));
    }

    #[test]
    #[should_panic(expected = "each message requires one digest")]
    fn output_count_must_match() {
        hash_many(&[b"abc"], &mut []);
    }
}
