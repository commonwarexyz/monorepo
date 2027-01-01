//! SHA3-256 and Keccak-256 share the same rate and use distinct domain suffixes.

use crate::{
    Permute, SHAKE256, Shake, Squeeze, hash_parts, permute_hybrid, permute_many,
    sponge::{SHA3_SUFFIX, Sponge, copy_bytes},
};
use commonware_cryptography::{Secret, StridedLayout, secret::WipeOnDrop, strided};
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};
use core::{convert::Infallible, fmt, mem::ManuallyDrop};
use rand_core::{CryptoRng, TryCryptoRng, TryRng, utils::next_word_via_fill};
use zeroize::{Zeroize, ZeroizeOnDrop};

// SHA3-256 and SHAKE256 absorb 136 bytes per permutation. Their suffixes differ.
const RATE: usize = SHAKE256;

/// Original Keccak appends the first padding bit without the SHA-3 domain bits.
pub(super) const KECCAK_SUFFIX: u8 = 0x01;

/// Incremental SHA3-256 or Keccak-256.
///
/// Public hashing uses this type, so it has no destructor. Clear a secret message with [Zeroize].
#[derive(Clone)]
pub struct Hasher(Sponge<RATE>);

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hasher").finish_non_exhaustive()
    }
}

impl Zeroize for Hasher {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Hasher {
    /// Starts an empty message.
    pub const fn new() -> Self {
        Self(Sponge::new())
    }

    /// Starts an empty message.
    pub const fn reset(&mut self) -> &mut Self {
        *self = Self::new();
        self
    }

    /// Appends bytes to the current message.
    pub fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update_open(bytes);
        self
    }

    /// Returns the SHA3-256 digest without changing the current state.
    pub fn finalize(&self) -> [u8; 32] {
        self.finish(SHA3_SUFFIX)
    }

    /// Returns the Keccak-256 digest with Ethereum's original padding, leaving the state open.
    pub fn finalize_keccak256(&self) -> [u8; 32] {
        self.finish(KECCAK_SUFFIX)
    }

    fn finish(&self, suffix: u8) -> [u8; 32] {
        let mut out = [0; 32];
        self.0
            .clone()
            .digest(suffix, &mut out, |a| dispatch(Permute(a)));
        out
    }

    /// Returns the digest like [Self::finalize] and clears the state that it was computed in.
    pub(super) fn snapshot(&self, suffix: u8) -> [u8; 32] {
        let mut sponge = self.0.clone();
        let mut sponge = WipeOnDrop::new(&mut sponge);
        let mut out = [0; 32];
        sponge.digest(suffix, &mut out, |a| dispatch(Permute(a)));
        out
    }
}

pub(super) fn noise(parts: &[&[u8]]) -> impl CryptoRng + ZeroizeOnDrop + use<> {
    let mut shake = Shake::<SHAKE256>::new();
    for part in parts {
        shake.update(part);
    }
    let mut noise = Secret::new(ManuallyDrop::new(Squeeze::empty()));
    noise.expose_mut(|squeeze| shake.finish_in(squeeze));
    Noise(noise)
}

/// The [Secret] wipes the block, so the destructor of [Squeeze] would only clear it a second time.
#[derive(ZeroizeOnDrop)]
struct Noise(Secret<ManuallyDrop<Squeeze<RATE>>>);

impl TryRng for Noise {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.expose_mut(|squeeze| squeeze.read(dest));
        Ok(())
    }
}

impl TryCryptoRng for Noise {}

/// Computes SHA3-256 over one byte slice.
pub fn hash(input: &[u8]) -> [u8; 32] {
    hash_parts(&[input])
}

/// Hashes two independent multipart messages in order.
pub fn hash_pair_parts(left: &[&[u8]], right: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
    let mut out = [[0; 32]; 2];
    dispatch(Pair {
        left,
        right,
        out: &mut out,
    });
    (out[0], out[1])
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

struct Pair<'a> {
    left: &'a [&'a [u8]],
    right: &'a [&'a [u8]],
    out: &'a mut [[u8; 32]; 2],
}

impl<S: Simd> Operation<S> for Pair<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.run(
            simd,
            #[inline(always)]
            |states| {
                for chunk in states.chunks_mut(S::U64_LANES) {
                    permute_group(simd, chunk);
                }
            },
        );
    }

    #[inline(always)]
    fn wasm(self, simd: S) {
        self.run(
            simd,
            #[inline(always)]
            |[a, b]| permute_pair(simd, a, b),
        );
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        self.run(
            simd,
            #[inline(always)]
            |[a, b]| crate::permutation::permute_narrow(simd, &mut a.state, Some(&mut b.state)),
        );
    }
}

impl Pair<'_> {
    #[inline(always)]
    fn run<S: Simd>(self, simd: S, permute: impl FnOnce(&mut [Sponge<RATE>; 2])) {
        // Each message has its own part boundaries and buffered byte count.
        let mut states = [const { Sponge::<RATE>::new() }; 2];
        for (state, parts) in states.iter_mut().zip([self.left, self.right]) {
            for part in parts {
                state.absorb_open(simd, part);
            }
        }

        // Short messages need only this permutation.
        for state in states.iter_mut() {
            state.pad_block(SHA3_SUFFIX);
        }
        permute(&mut states);
        for (state, dst) in states.iter().zip(self.out.iter_mut()) {
            copy_bytes(&state.state, 0, dst);
        }
    }
}

struct PermuteGroup<'a>(&'a mut [Sponge<RATE>]);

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
    fn wasm(self, simd: S) {
        let [a, b] = self.0 else {
            unreachable!("a Wasm permutation group must contain two states");
        };
        permute_pair(simd, a, b);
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
        self.run::<S, LANES>(simd, S::U64_LANES);
    }

    // Size the array for a pair to avoid initializing unused states.
    #[inline(always)]
    fn wasm(self, simd: S) {
        self.run::<S, 2>(simd, 2);
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        const { assert!(S::U64_LANES + 1 == HYBRID_STATES) };
        self.run::<S, HYBRID_STATES>(simd, HYBRID_STATES);
    }
}

impl<M: AsRef<[u8]>> Many<'_, M> {
    #[inline(always)]
    fn run<S: Simd, const N: usize>(self, simd: S, width: usize) {
        for (inputs, out) in self.inputs.chunks(width).zip(self.out.chunks_mut(width)) {
            if let [input] = inputs {
                let mut state = Sponge::<RATE>::new();
                state.absorb_open(simd, input.as_ref());
                state.digest(
                    self.suffix,
                    &mut out[0],
                    #[inline(always)]
                    |a| simd.execute(Permute(a)),
                );
                continue;
            }

            // Absorb complete blocks together while every message has one.
            let mut sources: [&[u8]; N] = [&[]; N];
            let mut states = [const { Sponge::<RATE>::new() }; N];
            let sources = &mut sources[..inputs.len()];
            let states = &mut states[..inputs.len()];
            for (source, input) in sources.iter_mut().zip(inputs) {
                *source = input.as_ref();
            }
            while sources.iter().all(|input| input.len() >= RATE) {
                for (state, input) in states.iter_mut().zip(sources.iter_mut()) {
                    state
                        .absorb_block_open(input)
                        .expect("each input has a full block");
                }
                PermuteGroup(states).run(simd);
            }

            // Finish longer messages individually before sharing the padded permutation.
            for (state, input) in states.iter_mut().zip(sources) {
                state.absorb_open(simd, input);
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

#[inline(always)]
fn gather_word<S: Simd>(
    simd: S,
    states: &[Sponge<RATE>],
    row: &mut [u64; LANES],
    i: usize,
) -> S::U64 {
    for (word, state) in row.iter_mut().zip(states) {
        *word = state.state[i];
    }
    simd.u64_load(row)
}

/// Permutes two states on a backend with exactly two `u64` lanes.
#[inline(never)]
fn permute_pair<S: Simd>(simd: S, a: &mut Sponge<RATE>, b: &mut Sponge<RATE>) {
    let mut pair = core::array::from_fn(|i| simd.u64_load(&[a.state[i], b.state[i]]));
    permute_many(simd, &mut pair);
    for (i, vector) in pair.into_iter().enumerate() {
        a.state[i] = simd.u64_extract::<0>(vector);
        b.state[i] = simd.u64_extract::<1>(vector);
    }
}

/// Each vector holds one word from every message. Ignore the unused lanes of the last group.
#[inline(always)]
fn permute_group<S: Simd>(simd: S, states: &mut [Sponge<RATE>]) {
    const { assert!(S::U64_LANES <= LANES) };

    // Gather the same word from each state directly into the array without zeroing it first or
    // going through core::array::try_from_fn (which can stay out of line on aarch64).
    let mut row = [0; LANES];
    let mut vectors = [
        gather_word(simd, states, &mut row, 0),
        gather_word(simd, states, &mut row, 1),
        gather_word(simd, states, &mut row, 2),
        gather_word(simd, states, &mut row, 3),
        gather_word(simd, states, &mut row, 4),
        gather_word(simd, states, &mut row, 5),
        gather_word(simd, states, &mut row, 6),
        gather_word(simd, states, &mut row, 7),
        gather_word(simd, states, &mut row, 8),
        gather_word(simd, states, &mut row, 9),
        gather_word(simd, states, &mut row, 10),
        gather_word(simd, states, &mut row, 11),
        gather_word(simd, states, &mut row, 12),
        gather_word(simd, states, &mut row, 13),
        gather_word(simd, states, &mut row, 14),
        gather_word(simd, states, &mut row, 15),
        gather_word(simd, states, &mut row, 16),
        gather_word(simd, states, &mut row, 17),
        gather_word(simd, states, &mut row, 18),
        gather_word(simd, states, &mut row, 19),
        gather_word(simd, states, &mut row, 20),
        gather_word(simd, states, &mut row, 21),
        gather_word(simd, states, &mut row, 22),
        gather_word(simd, states, &mut row, 23),
        gather_word(simd, states, &mut row, 24),
    ];
    permute_many(simd, &mut vectors);

    // Restore each state for the next block or digest extraction.
    for (i, vector) in vectors.into_iter().enumerate() {
        simd.u64_store(vector, &mut row);
        for (state, word) in states.iter_mut().zip(row) {
            state.state[i] = word;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::test;
    use commonware_simd::{
        check_consistent,
        emulated::{EmulatedArmV9, EmulatedNeon, EmulatedScalar, EmulatedX86V3, EmulatedX86V4C},
    };
    use core::array;
    use sha3::{Digest as _, Keccak256, Sha3_256};

    fn reference(input: &[u8]) -> [u8; 32] {
        Sha3_256::digest(input).into()
    }

    #[test]
    fn strided_layouts() {
        // The pair threshold changes when batching replaces a direct SHA3-256 pair.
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
            // Keep the chosen backend for both the batch and the multipart pair.
            let mut out = vec![[0xa5; 32]; self.0.len()];
            simd.execute(Many {
                suffix: SHA3_SUFFIX,
                inputs: self.0,
                out: &mut out,
            });

            // Compare each complete pair with its two batch digests.
            let (pairs, _) = self.0.as_chunks::<2>();
            let (digests, _) = out.as_chunks::<2>();
            for (&[left, right], expected) in pairs.iter().zip(digests) {
                let (a, b) = left.split_at(left.len() / 3);
                let mut pair = [[0; 32]; 2];
                simd.execute(Pair {
                    left: &[a, &[], b],
                    right: &[right],
                    out: &mut pair,
                });
                assert_eq!(&pair, expected);
            }

            // Use the same messages to check the original Keccak suffix on every backend.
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
        for len in [0, 1, 32, 135, 136, 137, 272, 511] {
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
