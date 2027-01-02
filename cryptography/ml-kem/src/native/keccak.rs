//! Batched SHA-3 and SHAKE states for ML-KEM (FIPS 202).
//!
//! Each of these functions keeps a state of 25 words of 64 bits, which FIPS 202 calls lanes. It
//! adds its input to the first bytes of the state, as many as its rate, and permutes the state
//! after every block of input. It then reads its output from the same bytes, and permutes the
//! state again before every further block of output. The functions differ in their rate and in the
//! bits that they append to their input:
//!
//! ```text
//!   function   rate in bytes   appended bits
//!   --------   -------------   -------------
//!   SHA3-256             136   01
//!   SHA3-512              72   01
//!   SHAKE128             168   1111
//!   SHAKE256             136   1111
//! ```
//!
//! [States] holds up to eight independent computations. Vector `i` holds word `i` of each state in
//! a group. All four functions use the same permutation, so [super::stream] can mix them in a
//! batch.

use commonware_cryptography_keccak::{self as keccak, WORDS};
pub use commonware_cryptography_keccak::{SHAKE128, SHAKE256};
use commonware_simd::{ArmV9, Operation, Simd, X86V4C};
use zeroize::Zeroize;

/// Rate in bytes of SHA3-256.
pub const SHA3_256: usize = 136;

/// The domain separation bits 1111 that a SHAKE function appends to its input, followed by the
/// first one bit of the padding, as one byte.
pub const SHAKE: u8 = 0x1f;

/// The domain separation bits 01 that a SHA-3 function appends to its input, followed by the
/// first one bit of the padding, as one byte.
pub const SHA3: u8 = 0x06;

/// Number of states of a [States]: the most lanes of 64 bits that a vector has on any backend.
pub const STATES: usize = 8;

/// Advances the states marked in `active`. A vector operation can also overwrite inactive states in
/// the same group.
struct Permute<'a> {
    words: &'a mut [[u64; STATES]; WORDS],
    /// Holds one state while it is permuted outside a vector.
    single: &'a mut [u64; WORDS],
    active: u8,
}

impl Permute<'_> {
    /// Permutes the states of the vector that starts at state `first`, as the lanes of 25
    /// vectors.
    #[inline(always)]
    fn vector<S: Simd>(&mut self, simd: S, first: usize) {
        let mut a = [simd.u64_splat(0); WORDS];
        for (vector, states) in a.iter_mut().zip(self.words.iter()) {
            *vector = simd.u64_load(&states[first..]);
        }
        keccak::permute_many(simd, &mut a);
        for (states, vector) in self.words.iter_mut().zip(a) {
            simd.u64_store(vector, &mut states[first..]);
        }
    }

    /// Permutes state `state` in 64-bit registers.
    fn registers(&mut self, state: usize) {
        self.gather(state);
        keccak::permute(self.single);
        self.scatter(state);
    }

    /// Copies the words of state `state` to `single`.
    #[inline(always)]
    fn gather(&mut self, state: usize) {
        for (word, states) in self.single.iter_mut().zip(self.words.iter()) {
            *word = states[state];
        }
    }

    /// Copies `single` back to the words of state `state`.
    #[inline(always)]
    fn scatter(&mut self, state: usize) {
        for (states, word) in self.words.iter_mut().zip(self.single.iter()) {
            states[state] = *word;
        }
    }

    /// Returns the bits of `active` for the states of the vector that starts at state `first`.
    const fn lanes<S: Simd>(&self, first: usize) -> u32 {
        (self.active as u32 >> first) & ((1 << S::U64_LANES) - 1)
    }
}

impl<S: Simd> Operation<S> for Permute<'_> {
    type Output = ();

    /// Permutes a lone active state in scalar registers. Use the vector kernel when two or more
    /// lanes in the group are active.
    #[inline(always)]
    fn portable(mut self, simd: S) {
        for first in (0..STATES).step_by(S::U64_LANES) {
            let lanes = self.lanes::<S>(first);
            if lanes.is_power_of_two() {
                self.registers(first + lanes.trailing_zeros() as usize);
            } else if lanes != 0 {
                self.vector(simd, first);
            }
        }
    }

    /// Processes triples with two vector lanes and one scalar state. The first three slots can use
    /// [keccak::permute_three] directly. For sparse masks, gather active pairs and use
    /// [keccak::permute_hybrid] when a third state is available.
    #[inline(always)]
    fn arm_v9(mut self, simd: S)
    where
        S: ArmV9,
    {
        const { assert!(S::U64_LANES == 2) };

        // A full scheduler batch occupies slots 0 through 2 and needs no gather or scatter.
        if self.active == 0b111 {
            keccak::permute_three::<0, _, _>(simd, self.words);
            return;
        }

        // Gather the remaining active states even when there are gaps.
        let mut active = self.active;
        while active != 0 {
            // Take the first two active states, or finish the last one alone.
            let first = active.trailing_zeros() as usize;
            active &= active - 1;
            if active == 0 {
                self.registers(first);
                break;
            }
            let second = active.trailing_zeros() as usize;
            active &= active - 1;
            let mut vectors = [simd.u64_splat(0); WORDS];
            for (dst, row) in vectors.iter_mut().zip(self.words.iter()) {
                *dst = simd.u64_load(&[row[first], row[second]]);
            }

            // If a third state is available, advance it alongside the vector pair.
            if active == 0 {
                keccak::permute_many(simd, &mut vectors);
            } else {
                let third = active.trailing_zeros() as usize;
                active &= active - 1;
                self.gather(third);
                keccak::permute_hybrid(simd, &mut vectors, self.single);
                self.scatter(third);
            }

            // Finished streams leave holes, so write each lane back to its own slot.
            for (word, vector) in self.words.iter_mut().zip(vectors) {
                word[first] = simd.u64_extract::<0>(vector);
                word[second] = simd.u64_extract::<1>(vector);
            }
        }
    }

    /// Each AVX-512 vector holds one word from each of the eight states. If any state is active,
    /// the permutation advances all eight.
    #[inline(always)]
    fn x86_v4c(mut self, simd: S)
    where
        S: X86V4C,
    {
        const { assert!(S::U64_LANES == STATES) };
        if self.active != 0 {
            self.vector(simd, 0);
        }
    }
}

/// Storage for eight Keccak states. The backend determines how many states [States::permute] can
/// advance at once.
///
/// Public inputs use this type too, so it has no destructor. The owner of a state with a secret
/// input zeroizes it. The alignment lets every vector load and store touch a single cache line.
#[repr(align(64))]
pub struct States {
    /// `words[i][j]` is word `i` of state `j`.
    words: [[u64; STATES]; WORDS],

    /// The copy of a state that [Self::permute] works on when it permutes the state alone.
    single: [u64; WORDS],
}

impl Zeroize for States {
    fn zeroize(&mut self) {
        // Assign zeros to all the words, which the compiler stores as whole vectors, and pass
        // them to the barrier so that the compiler keeps the store. The implementation of
        // `zeroize` for a slice would store one word at a time.
        *self = Self::new();
        zeroize::optimization_barrier(self);
    }
}

impl States {
    /// Returns eight states of zeros.
    pub const fn new() -> Self {
        Self {
            words: [[0; STATES]; WORDS],
            single: [0; WORDS],
        }
    }

    /// Returns whether this equals [Self::new].
    #[cfg(test)]
    pub fn is_zero(&self) -> bool {
        self.words == [[0; STATES]; WORDS] && self.single == [0; WORDS]
    }

    /// Replaces one state with a SHAKE input that fits in the first five words.
    /// `suffix` includes the domain byte and the first padding bit.
    #[inline(always)]
    pub fn seed(&mut self, state: usize, prefix: &[u8; 32], suffix: u64, rate: usize) {
        // Overwrite the seed and suffix in the occupied words.
        for (row, bytes) in self.words.iter_mut().zip(prefix.as_chunks::<8>().0) {
            row[state] = u64::from_le_bytes(*bytes);
        }
        self.words[4][state] = suffix;

        // Clear the rest of the previous stream and close the padding.
        for word in &mut self.words[5..] {
            word[state] = 0;
        }
        self.words[rate / 8 - 1][state] = 1 << 63;
    }

    /// Sets state `state` to zeros, the state of a function before any input.
    pub fn clear(&mut self, state: usize) {
        for word in &mut self.words {
            word[state] = 0;
        }
    }

    /// Adds `bytes` to the bytes of state `state` that start at `offset`, one byte at a time.
    fn add_few_bytes(&mut self, state: usize, offset: usize, bytes: &[u8]) {
        for (position, &byte) in (offset..).zip(bytes) {
            self.words[position / 8][state] ^= u64::from(byte) << (8 * (position % 8));
        }
    }

    /// Adds `bytes` to the bytes of state `state` that start at `offset`. The bytes must end
    /// within the 200 bytes of the state.
    pub fn add_bytes(&mut self, state: usize, offset: usize, bytes: &[u8]) {
        // Split off the bytes that complete the word at `offset`, then add whole words.
        let (head, bytes) = bytes.split_at(bytes.len().min(offset.wrapping_neg() % 8));
        let (words, tail) = bytes.as_chunks::<8>();
        self.add_few_bytes(state, offset, head);
        let offset = offset + head.len();
        for (word, bytes) in self.words[offset / 8..].iter_mut().zip(words) {
            word[state] ^= u64::from_le_bytes(*bytes);
        }
        self.add_few_bytes(state, offset + 8 * words.len(), tail);
    }

    /// Pads the last block of the input of state `state`, for a function with a rate of `rate`
    /// bytes. The block holds `absorbed` bytes of the input, fewer than `rate`: an input that
    /// fills its last block leaves the padding to a block of its own.
    ///
    /// `end` holds the bits that the function appends to its input, followed by a one bit: [SHA3]
    /// or [SHAKE]. The sponge pads the block with that one bit, zero bits, and a one bit in its
    /// last position.
    pub fn pad(&mut self, state: usize, absorbed: usize, rate: usize, end: u8) {
        debug_assert!(absorbed < rate);
        self.add_few_bytes(state, absorbed, &[end]);
        self.add_few_bytes(state, rate - 1, &[0x80]);
    }

    /// Copies the first words of state `state` to `words`, as many as `words` holds, which must
    /// be at most 25.
    pub fn read_words(&self, state: usize, words: &mut [u64]) {
        for (output, word) in words.iter_mut().zip(&self.words) {
            *output = word[state];
        }
    }

    /// Copies the first bytes of state `state` to `bytes`, as many as `bytes` holds, which must
    /// be at most 200.
    pub fn read_bytes(&self, state: usize, bytes: &mut [u8]) {
        for (chunk, word) in bytes.chunks_mut(8).zip(&self.words) {
            chunk.copy_from_slice(&word[state].to_le_bytes()[..chunk.len()]);
        }
    }

    /// Applies `Keccak-f[1600]` to state `j` if bit `j` of `active` is set. Inactive states can
    /// share a vector with an active state, so their contents must be disposable.
    pub fn permute<S: Simd>(&mut self, simd: S, active: u8) {
        const { assert!(STATES.is_multiple_of(S::U64_LANES)) };
        simd.execute(Permute {
            words: &mut self.words,
            single: &mut self.single,
            active,
        })
    }
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the SHA-3 and SHAKE functions against the `sha3` crate.

    use super::*;
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::{Operation, check_dispatch};
    use sha3::digest::{Digest as _, ExtendableOutput as _, Update as _, XofReader as _};

    /// Rate in bytes of SHA3-512.
    const SHA3_512: usize = 72;

    /// Returns `len` bytes of the function with a rate of `rate` bytes whose input ends with
    /// `end`, from the `sha3` crate.
    pub fn reference(rate: usize, end: u8, input: &[u8], len: usize) -> Vec<u8> {
        let mut output = vec![0; len];
        match (rate, end) {
            (SHAKE128, SHAKE) => {
                let mut shake = sha3::Shake128::default();
                shake.update(input);
                shake.finalize_xof().read(&mut output);
            }
            (SHAKE256, SHAKE) => {
                let mut shake = sha3::Shake256::default();
                shake.update(input);
                shake.finalize_xof().read(&mut output);
            }
            (SHA3_256, SHA3) => output.copy_from_slice(&sha3::Sha3_256::digest(input)[..len]),
            (SHA3_512, SHA3) => output.copy_from_slice(&sha3::Sha3_512::digest(input)[..len]),
            _ => unreachable!("the function must be one that ML-KEM uses"),
        }
        output
    }

    /// The functions that ML-KEM uses, as a rate and the byte that ends the input.
    pub const FUNCTIONS: [(usize, u8); 4] = [
        (SHA3_256, SHA3),
        (SHA3_512, SHA3),
        (SHAKE128, SHAKE),
        (SHAKE256, SHAKE),
    ];

    /// Draws the length of an input of a function with a rate of `rate` bytes, at most two
    /// blocks and a byte.
    ///
    /// One draw in two chooses a length at or next to the end of a block, where the padding
    /// fills the last byte of a block, starts a block of its own, or follows one byte of input.
    pub fn length(u: &mut Unstructured<'_>, rate: usize) -> arbitrary::Result<usize> {
        if u.arbitrary()? {
            let blocks = u.int_in_range(1..=2)?;
            Ok(blocks * rate + u.int_in_range(0..=2)? - 1)
        } else {
            u.int_in_range(0..=2 * rate + 1)
        }
    }

    /// One computation in a state of a [States].
    #[derive(Debug)]
    struct Sponge {
        rate: usize,
        end: u8,
        input: Vec<u8>,
        /// Number of bytes of each block that the first of two calls to [States::add_bytes] adds.
        split: usize,
        /// Number of blocks of output to read. A SHA-3 function reads its digest from one block.
        blocks: usize,
    }

    /// Up to [STATES] computations of different functions and lengths that share permutations.
    #[derive(Debug)]
    struct Sponges(Vec<Sponge>);

    impl Sponges {
        /// Draws up to [STATES] computations, each with an input whose length [length] draws.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            let sponges = (0..u.int_in_range(1..=STATES)?)
                .map(|_| {
                    let (rate, end) = *u.choose(&FUNCTIONS)?;
                    let split = u.int_in_range(0..=rate)?;
                    let blocks = if end == SHAKE {
                        u.int_in_range(1..=3)?
                    } else {
                        1
                    };
                    let len = length(u, rate)?;
                    Ok(Sponge {
                        rate,
                        end,
                        input: u.bytes(len)?.to_vec(),
                        split,
                        blocks,
                    })
                })
                .collect::<arbitrary::Result<_>>()?;
            Ok(Self(sponges))
        }

        /// Checks every computation on every backend against its own reference computation.
        fn check(self) {
            let outputs = check_dispatch(&self);
            for (sponge, output) in self.0.iter().zip(outputs) {
                // The digest of a SHA-3 function is half as long as the part of the state that
                // its rate leaves out.
                let len = if sponge.end == SHAKE {
                    sponge.blocks * sponge.rate
                } else {
                    (200 - sponge.rate) / 2
                };
                assert_eq!(
                    output[..len],
                    reference(sponge.rate, sponge.end, &sponge.input, len)
                );
            }
        }
    }

    impl<S: Simd> Operation<S> for &Sponges {
        type Output = Vec<Vec<u8>>;

        fn portable(self, simd: S) -> Vec<Vec<u8>> {
            let mut states = States::new();
            let mut outputs = vec![Vec::new(); self.0.len()];
            let mut absorbed = vec![0; self.0.len()];
            let mut padded = vec![false; self.0.len()];
            loop {
                // Give every state that has more to do its next block of input, or nothing if it
                // only has output left to read.
                let mut active = 0;
                for (state, sponge) in self.0.iter().enumerate() {
                    if outputs[state].len() == sponge.blocks * sponge.rate {
                        continue;
                    }
                    active |= 1 << state;
                    if padded[state] {
                        continue;
                    }
                    let rest = &sponge.input[absorbed[state]..];
                    let block = &rest[..rest.len().min(sponge.rate)];
                    let (first, second) = block.split_at(sponge.split.min(block.len()));
                    states.add_bytes(state, 0, first);
                    states.add_bytes(state, first.len(), second);
                    absorbed[state] += block.len();
                    if block.len() < sponge.rate {
                        states.pad(state, block.len(), sponge.rate, sponge.end);
                        padded[state] = true;
                    }
                }
                if active == 0 {
                    return outputs;
                }
                states.permute(simd, active);
                for (state, sponge) in self.0.iter().enumerate() {
                    if active & (1 << state) != 0 && padded[state] {
                        // Read half of the block as bytes and half as words.
                        let mut block = vec![0; sponge.rate];
                        let (bytes, words) = block.split_at_mut(sponge.rate / 16 * 8);
                        states.read_bytes(state, bytes);
                        let mut all = [0; WORDS];
                        states.read_words(state, &mut all[..sponge.rate / 8]);
                        for (chunk, word) in words
                            .as_chunks_mut::<8>()
                            .0
                            .iter_mut()
                            .zip(&all[sponge.rate / 16..])
                        {
                            *chunk = word.to_le_bytes();
                        }
                        outputs[state].extend_from_slice(&block);
                    }
                }
            }
        }
    }

    /// A check of [States] on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check computations that share permutations against the `sha3` crate.
        Sponges,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::Sponges => Sponges::arbitrary(u)?.check(),
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use commonware_invariants::minifuzz;
        use commonware_simd::emulated::EmulatedScalar;

        #[test]
        fn states_zeroize_the_copy_of_a_single_state() {
            let mut states = States::new();
            states.permute(EmulatedScalar, 1);
            assert_ne!(states.single, [0; WORDS]);
            assert!(!states.is_zero());
            states.zeroize();
            assert!(states.is_zero());
        }

        #[test]
        fn minifuzz_sponges() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(512)
                .test(|u| Plan::Sponges.run(u));
        }
    }
}
