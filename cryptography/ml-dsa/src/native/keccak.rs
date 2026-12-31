//! Batched SHAKE expansion for ML-DSA (FIPS 202).
//!
//! A SHAKE function keeps a state of 25 words of 64 bits, which FIPS 202 calls lanes. It adds its
//! input to the first `RATE` bytes of the state and permutes the state after every block of input.
//! It then reads its output from the same bytes, and permutes the state again before every further
//! block of output.
//!
//! [Batch] hashes several short inputs together. Vector `i` holds word `i` of each state, one state
//! per SIMD lane. [HashState] handles a single input of any length.
//!
//! Public inputs use both types too, so neither has a destructor. The owner of a state with a
//! secret input zeroizes it.
//!
//! On Armv9 a group of three uses a vector pair and one scalar state. Matrix expansion can use that
//! scalar state to absorb a block of the public key.

use commonware_cryptography_keccak::{self as keccak, WORDS};
pub use commonware_cryptography_keccak::{SHAKE128, SHAKE256, Sponge};
use commonware_simd::{ArmV9, Operation, Simd};
use zeroize::optimization_barrier;

/// Number of streams of a [Batch]: the most lanes of 64 bits that a vector has on any backend.
pub const STREAMS: usize = 8;

/// The state of one SHAKE256 computation and a buffer for the bytes that go through it.
pub struct HashState {
    pub sponge: Sponge<SHAKE256>,

    /// Holds a block of output or the 192 bytes of the longest encoding that a hash absorbs.
    pub buffer: [u8; Self::BUFFER],
}

impl HashState {
    /// Length in bytes of the buffer.
    pub const BUFFER: usize = 192;

    /// A computation with no input and a buffer of zeros.
    pub const ZERO: Self = Self {
        sponge: Sponge::new(),
        buffer: [0; Self::BUFFER],
    };

    /// Returns whether this equals [Self::ZERO].
    #[cfg(test)]
    pub fn is_zero(&self) -> bool {
        self.buffer == [0; Self::BUFFER] && is_new(&self.sponge)
    }
}

/// Returns whether a computation has absorbed nothing. Any other state gives another output.
#[cfg(test)]
pub fn is_new(sponge: &Sponge<SHAKE256>) -> bool {
    let [output, expected] = [sponge.clone(), Sponge::new()].map(|mut sponge| {
        let mut output = [0; 32];
        sponge.finish().read(&mut output);
        output
    });
    output == expected
}

/// Permutes the first `streams` states. Each row holds one word across all states. The last vector
/// may also overwrite unused columns.
struct PermuteStreams<'a> {
    state: &'a mut [[u64; STREAMS]; WORDS],
    streams: usize,
}

impl PermuteStreams<'_> {
    /// Returns the vectors that hold the states from `first` on, one state in each lane.
    #[inline(always)]
    fn load<S: Simd>(&self, simd: S, first: usize) -> [S::U64; WORDS] {
        let mut a = [simd.u64_splat(0); WORDS];
        for (vector, lanes) in a.iter_mut().zip(self.state.iter()) {
            *vector = simd.u64_load(&lanes[first..]);
        }
        a
    }

    /// Writes back the vectors that [Self::load] returned for the states from `first` on.
    #[inline(always)]
    fn store<S: Simd>(&mut self, simd: S, first: usize, a: &[S::U64; WORDS]) {
        for (lanes, vector) in self.state.iter_mut().zip(a) {
            simd.u64_store(*vector, &mut lanes[first..]);
        }
    }

    /// Returns state `stream` as words.
    #[inline(always)]
    fn words(&self, stream: usize) -> [u64; WORDS] {
        core::array::from_fn(|word| self.state[word][stream])
    }

    /// Writes back the words that [Self::words] returned for state `stream`.
    #[inline(always)]
    fn set_words(&mut self, stream: usize, words: &[u64; WORDS]) {
        for (lanes, word) in self.state.iter_mut().zip(words) {
            lanes[stream] = *word;
        }
    }
}

impl<S: Simd> Operation<S> for PermuteStreams<'_> {
    type Output = ();

    /// Permutes the streams a vector at a time.
    #[inline(always)]
    fn portable(mut self, simd: S) {
        for first in (0..self.streams).step_by(S::U64_LANES) {
            let mut a = self.load(simd, first);
            keccak::permute_many(simd, &mut a);
            self.store(simd, first, &a);
        }
    }

    #[inline(always)]
    fn arm_v9(mut self, simd: S)
    where
        S: ArmV9,
    {
        const { assert!(S::U64_LANES == 2 && STREAMS == 8) };

        // At most two triples fit in a batch. Both start at fixed columns.
        if self.streams >= 3 {
            keccak::permute_three::<0, _, _>(simd, self.state);
        }
        if self.streams >= 6 {
            keccak::permute_three::<3, _, _>(simd, self.state);
        }

        // A tail of one or two states needs only the registers or the vector.
        let first = self.streams / 3 * 3;
        match self.streams - first {
            1 => {
                let mut words = self.words(first);
                keccak::permute(&mut words);
                self.set_words(first, &words);

                // Only secret inputs leave a tail, because the matrix has a kernel of its own.
                words = [0; WORDS];
                optimization_barrier(&words);
            }
            2 => {
                let mut pair = self.load(simd, first);
                keccak::permute_many(simd, &mut pair);
                self.store(simd, first, &pair);
                pair = [simd.u64_splat(0); WORDS];
                optimization_barrier(&pair);
            }
            _ => {}
        }
    }
}

/// Up to [STREAMS] SHAKE computations with a rate of `RATE` bytes that squeeze side by side.
///
/// Each input is a prefix that every stream shares, followed by two bytes of its own. ML-DSA
/// expands each polynomial from such an input: a seed, and the index of the polynomial.
#[cfg_attr(test, derive(PartialEq))]
pub struct Batch<const RATE: usize> {
    /// `state[i][j]` is word `i` of the state of stream `j`.
    state: [[u64; STREAMS]; WORDS],

    /// Number of streams in use.
    streams: usize,
}

impl<const RATE: usize> Batch<RATE> {
    /// A batch with no streams.
    pub const EMPTY: Self = Self {
        state: [[0; STREAMS]; WORDS],
        streams: 0,
    };

    /// Returns a batch that has absorbed public inputs with [Self::absorb].
    pub fn new(prefix: &[u8], suffixes: &[[u8; 2]]) -> Self {
        let mut batch = Self::EMPTY;
        batch.absorb(prefix, suffixes);
        batch
    }

    /// Absorbs `prefix` followed by `suffixes[j]` as the whole input of stream `j` of an
    /// [empty](Self::EMPTY) batch.
    ///
    /// # Panics
    ///
    /// Panics if there are more than [STREAMS] suffixes or if an input does not fit in one block
    /// with its padding.
    pub fn absorb(&mut self, prefix: &[u8], suffixes: &[[u8; 2]]) {
        assert!(suffixes.len() <= STREAMS);
        const { assert!(RATE == SHAKE128 || RATE == SHAKE256) };
        assert!(prefix.len() + 2 < RATE);

        // Broadcast the shared prefix directly into the batch. The private
        // seeds and matrix seed all occupy whole words.
        self.streams = suffixes.len();
        let state = &mut self.state;
        let (words, tail) = prefix.as_chunks::<8>();
        for (row, bytes) in state.iter_mut().zip(words) {
            row.fill(u64::from_le_bytes(*bytes));
        }
        for (i, byte) in tail.iter().enumerate() {
            for word in &mut state[words.len()] {
                *word |= u64::from(*byte) << (8 * i);
            }
        }

        // Append each two-byte index and the SHAKE padding. The suffix can
        // straddle a word boundary and both padding bits can share one byte.
        for (stream, suffix) in suffixes.iter().enumerate() {
            for (pos, byte) in (prefix.len()..).zip(suffix) {
                state[pos / 8][stream] |= u64::from(*byte) << (8 * (pos % 8));
            }
        }
        let end = prefix.len() + 2;
        for word in &mut state[end / 8] {
            *word |= 0x1f << (8 * (end % 8));
        }
        for word in &mut state[RATE / 8 - 1] {
            *word |= 1 << 63;
        }
    }

    /// Writes the next `RATE` bytes of the output of stream `j` to
    /// `outputs[j][offset..offset + RATE]`.
    ///
    /// # Panics
    ///
    /// Panics if `outputs` holds fewer buffers than there are streams, or if a buffer ends before
    /// `offset + RATE`.
    pub fn squeeze<S: Simd, const LEN: usize>(
        &mut self,
        simd: S,
        outputs: &mut [[u8; LEN]],
        offset: usize,
    ) {
        // Advance every active state by one permutation.
        const { assert!(STREAMS.is_multiple_of(S::U64_LANES)) };
        simd.execute(PermuteStreams {
            state: &mut self.state,
            streams: self.streams,
        });

        // Each stream receives a full block at the same offset.
        for (stream, output) in outputs[..self.streams].iter_mut().enumerate() {
            let block = &mut output[offset..offset + RATE];
            for (bytes, lanes) in block.as_chunks_mut::<8>().0.iter_mut().zip(&self.state) {
                *bytes = lanes[stream].to_le_bytes();
            }
        }
    }
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the SHAKE functions against the `sha3` crate.

    use super::*;
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::{Operation, check_dispatch};
    use sha3::digest::{ExtendableOutput as _, Update as _, XofReader as _};

    /// Returns `len` bytes of SHAKE with a rate of `RATE` bytes from the `sha3` crate.
    fn reference<const RATE: usize>(input: &[u8], len: usize) -> Vec<u8> {
        let mut output = vec![0; len];
        match RATE {
            SHAKE128 => {
                let mut shake = sha3::Shake128::default();
                shake.update(input);
                shake.finalize_xof().read(&mut output);
            }
            SHAKE256 => {
                let mut shake = sha3::Shake256::default();
                shake.update(input);
                shake.finalize_xof().read(&mut output);
            }
            _ => unreachable!("the rate must be that of SHAKE128 or SHAKE256"),
        }
        output
    }

    /// Absorbs an input in pieces and squeezes the output in pieces.
    #[derive(Debug)]
    struct Stream<const RATE: usize> {
        absorbs: Vec<Vec<u8>>,
        squeezes: Vec<usize>,
    }

    impl<const RATE: usize> Stream<RATE> {
        /// Draws pieces that end before, at, and after the end of a block.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            let absorbs = (0..u.int_in_range(0..=4)?)
                .map(|_| {
                    let len = u.int_in_range(0..=2 * RATE + 1)?;
                    Ok(u.bytes(len)?.to_vec())
                })
                .collect::<arbitrary::Result<_>>()?;
            let squeezes = (0..u.int_in_range(1..=4)?)
                .map(|_| u.int_in_range(0..=2 * RATE + 1))
                .collect::<arbitrary::Result<_>>()?;
            Ok(Self { absorbs, squeezes })
        }

        /// Checks the output on every backend against the reference.
        fn check(self) {
            let output = check_dispatch(&self);
            assert_eq!(
                output,
                reference::<RATE>(&self.absorbs.concat(), output.len())
            );
        }
    }

    impl<S: Simd, const RATE: usize> Operation<S> for &Stream<RATE> {
        type Output = Vec<u8>;

        fn portable(self, simd: S) -> Vec<u8> {
            let mut shake = Sponge::<RATE>::new();
            for input in &self.absorbs {
                shake.absorb(simd, input);
            }
            let mut squeeze = shake.finish();
            let mut output = vec![0; self.squeezes.iter().sum()];
            let mut rest = output.as_mut_slice();
            for &len in &self.squeezes {
                let (next, after) = rest.split_at_mut(len);
                squeeze.squeeze(simd, next);
                rest = after;
            }
            output
        }
    }

    /// Squeezes blocks from a batch of streams.
    #[derive(Debug)]
    struct Streams<const RATE: usize> {
        prefix: Vec<u8>,
        suffixes: Vec<[u8; 2]>,
        blocks: usize,
    }

    impl<const RATE: usize> Streams<RATE> {
        /// Draws a prefix of any length that fits and any number of streams.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            let len = u.int_in_range(0..=RATE - 3)?;
            let prefix = u.bytes(len)?.to_vec();
            let suffixes = (0..u.int_in_range(0..=STREAMS)?)
                .map(|_| u.arbitrary())
                .collect::<arbitrary::Result<_>>()?;
            let blocks = u.int_in_range(1..=3)?;
            Ok(Self {
                prefix,
                suffixes,
                blocks,
            })
        }

        /// Checks every stream on every backend against its own reference computation.
        fn check(self) {
            let output = check_dispatch(&self);
            assert_eq!(output.len(), self.suffixes.len());
            for (output, suffix) in output.iter().zip(&self.suffixes) {
                let input = [self.prefix.as_slice(), suffix].concat();
                assert_eq!(output, &reference::<RATE>(&input, self.blocks * RATE));
            }
        }
    }

    impl<S: Simd, const RATE: usize> Operation<S> for &Streams<RATE> {
        type Output = Vec<Vec<u8>>;

        fn portable(self, simd: S) -> Vec<Vec<u8>> {
            let mut batch = Batch::<RATE>::new(&self.prefix, &self.suffixes);
            let mut output = vec![Vec::new(); self.suffixes.len()];
            for _ in 0..self.blocks {
                let mut blocks = [[0; RATE]; STREAMS];
                batch.squeeze(simd, &mut blocks, 0);
                for (output, block) in output.iter_mut().zip(blocks) {
                    output.extend_from_slice(&block);
                }
            }
            output
        }
    }

    /// A check of the SHAKE functions on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check [Sponge] and [keccak::SpongeReader] against the `sha3` crate.
        Shake,
        /// Check every stream of a [Batch] against the `sha3` crate.
        Batch,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            let shake128 = u.arbitrary()?;
            match (self, shake128) {
                (Self::Shake, true) => Stream::<SHAKE128>::arbitrary(u)?.check(),
                (Self::Shake, false) => Stream::<SHAKE256>::arbitrary(u)?.check(),
                (Self::Batch, true) => Streams::<SHAKE128>::arbitrary(u)?.check(),
                (Self::Batch, false) => Streams::<SHAKE256>::arbitrary(u)?.check(),
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::Plan;
        use commonware_invariants::minifuzz;

        #[test]
        fn minifuzz_shake() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(256)
                .test(|u| Plan::Shake.run(u));
        }

        #[test]
        fn minifuzz_batch() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(256)
                .test(|u| Plan::Batch.run(u));
        }
    }
}
