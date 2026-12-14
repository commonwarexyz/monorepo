//! Keccak-p[1600, 24] and the states of the SHA-3 and SHAKE functions built on it (FIPS 202).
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
use commonware_simd::{Operation, Simd, X86V4C};
use zeroize::ZeroizeOnDrop;

/// Rate in bytes of SHAKE128.
pub const SHAKE128: usize = 168;

/// Rate in bytes of SHAKE256.
pub const SHAKE256: usize = 136;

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

/// Number of 64-bit words of a Keccak state.
const WORDS: usize = 25;

/// The constants that the iota step adds in each round (`RC` of FIPS 202, Algorithm 6).
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// The operations on words that a round is made of.
///
/// [Vectors] applies each to the same word of several states at once, and [Registers] to a word
/// of one state.
trait Words: Copy {
    /// The same word of every state that a round permutes.
    type Word: Copy;

    /// Returns `value` as the word of every state.
    fn constant(self, value: u64) -> Self::Word;

    /// Returns `a ^ b`.
    fn xor(self, a: Self::Word, b: Self::Word) -> Self::Word;

    /// Returns `a ^ b ^ c`.
    fn xor3(self, a: Self::Word, b: Self::Word, c: Self::Word) -> Self::Word;

    /// Returns `a & !b`.
    fn andnot(self, a: Self::Word, b: Self::Word) -> Self::Word;

    /// Returns `a` rotated left by `N` bits.
    fn rotate_left<const N: u32>(self, a: Self::Word) -> Self::Word;
}

/// Words of as many states as a vector of the backend `S` has lanes.
#[derive(Clone, Copy)]
struct Vectors<S>(S);

impl<S: Simd> Words for Vectors<S> {
    type Word = S::U64;

    #[inline(always)]
    fn constant(self, value: u64) -> S::U64 {
        self.0.u64_splat(value)
    }

    #[inline(always)]
    fn xor(self, a: S::U64, b: S::U64) -> S::U64 {
        self.0.u64_xor(a, b)
    }

    #[inline(always)]
    fn xor3(self, a: S::U64, b: S::U64, c: S::U64) -> S::U64 {
        self.0.u64_xor3(a, b, c)
    }

    #[inline(always)]
    fn andnot(self, a: S::U64, b: S::U64) -> S::U64 {
        self.0.u64_andnot(a, b)
    }

    #[inline(always)]
    fn rotate_left<const N: u32>(self, a: S::U64) -> S::U64 {
        self.0.u64_rotate_left::<N>(a)
    }
}

/// Words of one state, in 64-bit registers.
#[derive(Clone, Copy)]
struct Registers;

impl Words for Registers {
    type Word = u64;

    #[inline(always)]
    fn constant(self, value: u64) -> u64 {
        value
    }

    #[inline(always)]
    fn xor(self, a: u64, b: u64) -> u64 {
        a ^ b
    }

    #[inline(always)]
    fn xor3(self, a: u64, b: u64, c: u64) -> u64 {
        a ^ b ^ c
    }

    #[inline(always)]
    fn andnot(self, a: u64, b: u64) -> u64 {
        a & !b
    }

    #[inline(always)]
    fn rotate_left<const N: u32>(self, a: u64) -> u64 {
        a.rotate_left(N)
    }
}

/// Applies one round of Keccak-p to the states in `a` (the function `Rnd` of FIPS 202,
/// Section 3.3).
///
/// `a[x + 5 * y]` holds word `(x, y)` of every state.
#[inline(always)]
fn round<W: Words>(words: W, a: &mut [W::Word; WORDS], constant: u64) {
    // Theta: add to each word the parity of the column before its own, and the parity of the
    // column after it rotated by one bit.
    let mut c = [a[0]; 5];
    for x in 0..5 {
        let low = words.xor3(a[x], a[x + 5], a[x + 10]);
        c[x] = words.xor3(low, a[x + 15], a[x + 20]);
    }
    // Each parity can leave its register after the second sum that reads it. This order keeps the
    // state and both sets of sums within the 32 registers of AVX-512.
    let mut d = c;
    for x in [0, 2, 4, 1, 3] {
        d[x] = words.xor(c[(x + 4) % 5], words.rotate_left::<1>(c[(x + 1) % 5]));
    }

    // Rho and pi: rotate each word by its offset and move it to word `(y, (2x + 3y) mod 5)`.
    let mut b = *a;
    macro_rules! rho_pi {
        ($($from:literal => $to:literal, $offset:literal;)*) => {$(
            b[$to] = words.rotate_left::<$offset>(words.xor(a[$from], d[$from % 5]));
        )*};
    }
    rho_pi! {
        0 => 0, 0; 1 => 10, 1; 2 => 20, 62; 3 => 5, 28; 4 => 15, 27;
        5 => 16, 36; 6 => 1, 44; 7 => 11, 6; 8 => 21, 55; 9 => 6, 20;
        10 => 7, 3; 11 => 17, 10; 12 => 2, 43; 13 => 12, 25; 14 => 22, 39;
        15 => 23, 41; 16 => 8, 45; 17 => 18, 15; 18 => 3, 21; 19 => 13, 8;
        20 => 14, 18; 21 => 24, 2; 22 => 9, 61; 23 => 19, 56; 24 => 4, 14;
    }

    // Chi: in each row, `a[x] = b[x] ^ (!b[x + 1] & b[x + 2])`, with the indices modulo 5.
    for row in (0..WORDS).step_by(5) {
        for x in 0..5 {
            let unmasked = words.andnot(b[row + (x + 2) % 5], b[row + (x + 1) % 5]);
            a[row + x] = words.xor(b[row + x], unmasked);
        }
    }

    // Iota: add the round constant to word `(0, 0)`.
    a[0] = words.xor(a[0], words.constant(constant));
}

/// Applies Keccak-p[1600, 24] to the states in `a` (FIPS 202, Algorithm 7).
#[inline(always)]
fn rounds<W: Words>(words: W, a: &mut [W::Word; WORDS]) {
    for constant in ROUND_CONSTANTS {
        round(words, a, constant);
    }
}

/// Applies Keccak-p[1600, 24] to the states of `words` whose bit is set in `active`, and to any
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
        let words = Vectors(simd);
        let mut a = [words.constant(0); WORDS];
        for (vector, states) in a.iter_mut().zip(self.words.iter()) {
            *vector = simd.u64_load(&states[first..]);
        }
        rounds(words, &mut a);
        for (states, vector) in self.words.iter_mut().zip(a) {
            simd.u64_store(vector, &mut states[first..]);
        }
    }

    /// Permutes state `state` in 64-bit registers.
    fn registers(&mut self, state: usize) {
        let mut a = [0; WORDS];
        for (word, states) in a.iter_mut().zip(self.words.iter()) {
            *word = states[state];
        }
        rounds(Registers, &mut a);
        for (states, word) in self.words.iter_mut().zip(a) {
            states[state] = word;
        }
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

    /// Applies Keccak-p[1600, 24] to every state whose bit is set in `active`, where bit `j`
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
