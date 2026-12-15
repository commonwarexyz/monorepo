//! `Keccak-f[1600]` and the states of the SHA-3 and SHAKE functions built on it (FIPS 202).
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
//! [States] holds eight states. Vector `i` holds word `i` of several of them, one state in each of
//! its lanes, so a backend whose vectors have `n` lanes of 64 bits permutes `n` states in the time
//! of one. The permutation is the same for every function, so the eight states can belong to
//! different functions. [super::stream] gives a state to each computation of ML-KEM.
use commonware_cryptography_keccak::{self as keccak, WORDS};
pub use commonware_cryptography_keccak::{SHAKE128, SHAKE256};
use commonware_simd::{ArmV9, Operation, Simd, X86V4C};
use zeroize::ZeroizeOnDrop;

/// Rate in bytes of SHA3-256.
pub const SHA3_256: usize = 136;

/// Rate in bytes of SHA3-512.
pub const SHA3_512: usize = 72;

/// The domain separation bits 1111 that a SHAKE function appends to its input, followed by the
/// first one bit of the padding, as one byte.
pub const SHAKE: u8 = 0x1f;

/// The domain separation bits 01 that a SHA-3 function appends to its input, followed by the
/// first one bit of the padding, as one byte.
pub const SHA3: u8 = 0x06;

/// Number of states of a [States]: the most lanes of 64 bits that a vector has on any backend.
pub const STATES: usize = 8;

/// Applies `Keccak-f[1600]` to the states of `words` whose bit is set in `active`, and to any
/// other state that shares a vector with one of them.
struct Permute<'a> {
    words: &'a mut [[u64; STATES]; WORDS],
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
        let mut a = self.state(state);
        keccak::permute(&mut a);
        self.set_state(state, a);
    }

    /// Returns the words of state `state`.
    #[inline(always)]
    fn state(&self, state: usize) -> [u64; WORDS] {
        core::array::from_fn(|word| self.words[word][state])
    }

    /// Sets the words of state `state`.
    #[inline(always)]
    fn set_state(&mut self, state: usize, words: [u64; WORDS]) {
        for (states, word) in self.words.iter_mut().zip(words) {
            states[state] = word;
        }
    }

    /// Returns vectors that hold word `i` of state `states[j]` in lane `j` of vector `i`. The
    /// lanes past the end of `states` hold zeros.
    #[inline(always)]
    fn gather<S: Simd>(&self, simd: S, states: &[usize]) -> [S::U64; WORDS] {
        let mut a = [simd.u64_splat(0); WORDS];
        if let Some(first) = Self::adjacent::<S>(states) {
            for (vector, words) in a.iter_mut().zip(self.words.iter()) {
                *vector = simd.u64_load(&words[first..]);
            }
            return a;
        }
        for (vector, words) in a.iter_mut().zip(self.words.iter()) {
            let mut lanes = [0; STATES];
            for (lane, &state) in lanes.iter_mut().zip(states) {
                *lane = words[state];
            }
            *vector = simd.u64_load(&lanes);
        }
        a
    }

    /// Writes lane `j` of the vectors `a` back to state `states[j]`, the inverse of
    /// [Self::gather].
    #[inline(always)]
    fn scatter<S: Simd>(&mut self, simd: S, states: &[usize], a: [S::U64; WORDS]) {
        if let Some(first) = Self::adjacent::<S>(states) {
            for (vector, words) in a.into_iter().zip(self.words.iter_mut()) {
                simd.u64_store(vector, &mut words[first..]);
            }
            return;
        }
        for (vector, words) in a.into_iter().zip(self.words.iter_mut()) {
            let mut lanes = [0; STATES];
            simd.u64_store(vector, &mut lanes);
            for (lane, &state) in lanes.iter().zip(states) {
                words[state] = *lane;
            }
        }
    }

    /// Returns the first of `states` if they follow one another and a whole vector from the first
    /// fits in the eight states, so that [Self::gather] and [Self::scatter] can load and store whole
    /// vectors. The lanes past the end of `states` then belong to states that are not active.
    #[inline(always)]
    fn adjacent<S: Simd>(states: &[usize]) -> Option<usize> {
        let first = states[0];
        let adjacent = states
            .iter()
            .zip(first..)
            .all(|(&state, next)| state == next);
        (adjacent && first + S::U64_LANES <= STATES).then_some(first)
    }

    /// Returns the bits of `active` for the states of the vector that starts at state `first`.
    const fn lanes<S: Simd>(&self, first: usize) -> u32 {
        (self.active as u32 >> first) & ((1 << S::U64_LANES) - 1)
    }
}

impl<S: Simd> Operation<S> for Permute<'_> {
    type Output = ();

    /// Permutes each vector of states that holds an active state. The kernel permutes a state
    /// that is active alone in its vector in 64-bit registers. Measured with 256-bit vectors,
    /// the registers take less time than a vector whose other lanes hold nothing.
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

    /// Permutes the active states in groups of a vector and one state in registers, with
    /// [keccak::permute_hybrid]. The last states take a vector alone if more than one is left, or
    /// registers alone if one is. A vector need not hold adjacent states.
    #[inline(always)]
    fn arm_v9(mut self, simd: S)
    where
        S: ArmV9,
    {
        let mut active = [0; STATES];
        let mut count = 0;
        for state in 0..STATES {
            if self.active & (1 << state) != 0 {
                active[count] = state;
                count += 1;
            }
        }
        let mut active = &active[..count];
        while !active.is_empty() {
            if active.len() == 1 {
                self.registers(active[0]);
                active = &[];
            } else if active.len() <= S::U64_LANES {
                let mut a = self.gather(simd, active);
                keccak::permute_many(simd, &mut a);
                self.scatter(simd, active, a);
                active = &[];
            } else {
                let (vector, rest) = active.split_at(S::U64_LANES);
                let mut a = self.gather(simd, vector);
                let mut words = self.state(rest[0]);
                keccak::permute_hybrid(simd, &mut a, &mut words);
                self.scatter(simd, vector, a);
                self.set_state(rest[0], words);
                active = &rest[1..];
            }
        }
    }

    /// Permutes all eight states as one vector, however many of them are active. With AVX-512
    /// that takes less time than 64-bit registers take for one state.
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

/// Eight Keccak states, which [States::permute] permutes side by side.
///
/// The states are zeroized on drop, since some inputs and outputs are secret.
pub struct States {
    /// `words[i][j]` is word `i` of state `j`.
    words: [[u64; STATES]; WORDS],
}

impl Drop for States {
    fn drop(&mut self) {
        // Assign zeros to all the words, which the compiler stores as whole vectors, and pass
        // them to the barrier so that the compiler keeps the store. The implementation of
        // `zeroize` for a slice would store one word at a time.
        self.words = [[0; STATES]; WORDS];
        zeroize::optimization_barrier(self);
    }
}

impl ZeroizeOnDrop for States {}

impl States {
    /// Returns eight states of zeros.
    pub const fn new() -> Self {
        Self {
            words: [[0; STATES]; WORDS],
        }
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

    /// Applies `Keccak-f[1600]` to every state whose bit is set in `active`, where bit `j`
    /// stands for state `j`.
    ///
    /// The kernel permutes whole vectors, so it may also permute the states that share a vector
    /// with an active state. A state that `active` does not name must hold nothing that the
    /// caller needs.
    pub fn permute<S: Simd>(&mut self, simd: S, active: u8) {
        const { assert!(STATES.is_multiple_of(S::U64_LANES)) };
        simd.execute(Permute {
            words: &mut self.words,
            active,
        })
    }
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the SHA-3 and SHAKE functions against the `sha3` crate.

    use super::*;
    use crate::native::backends;
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::Operation;
    use sha3::digest::{Digest as _, ExtendableOutput as _, Update as _, XofReader as _};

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
            let outputs = backends::run!(&self);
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
        use super::Plan;
        use commonware_invariants::minifuzz;

        #[test]
        fn minifuzz_sponges() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(512)
                .test(|u| Plan::Sponges.run(u));
        }
    }
}
