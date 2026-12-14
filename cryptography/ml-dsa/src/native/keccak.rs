//! Keccak-p[1600, 24] and the SHAKE functions built on it (FIPS 202).
//!
//! A SHAKE function keeps a state of 25 words of 64 bits, which FIPS 202 calls lanes. It adds its
//! input to the first `RATE` bytes of the state and permutes the state after every block of input.
//! It then reads its output from the same bytes, and permutes the state again before every further
//! block of output.
//!
//! Vector `i` holds word `i` of several states, one state in each of its lanes. A backend whose
//! vectors have `n` lanes of 64 bits therefore permutes `n` states in the time of one. ML-DSA
//! expands its matrix and its vectors from many short inputs, which [Batch] hashes side by side.
//! [Shake] hashes a single input of any length, and permutes its state alone: in 64-bit registers
//! with 256-bit vectors and on Armv9, and in every lane of a vector on the other backends.
//!
//! On Armv9, a vector of two states and a third state in 64-bit registers permute in the same
//! rounds, in about the time that the vector alone takes. [Batch] permutes its streams in such
//! groups of three. [Batch::squeeze_alongside] lets a [Shake] absorb a long input in the same
//! permutations, which on Armv9 fills the registers that a group of two streams leaves free.
use commonware_simd::{ArmV9, Neon, Operation, Simd, X86V4C};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Rate in bytes of SHAKE128.
pub const SHAKE128: usize = 168;

/// Rate in bytes of SHAKE256.
pub const SHAKE256: usize = 136;

/// Number of streams of a [Batch]: the most lanes of 64 bits that a vector has on any backend.
pub const STREAMS: usize = 8;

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

    /// Returns `a ^ b` rotated left by `LEFT` bits, which is `RIGHT = (64 - LEFT) % 64` bits to
    /// the right.
    #[inline(always)]
    fn xor_rotate_left<const LEFT: u32, const RIGHT: u32>(
        self,
        a: Self::Word,
        b: Self::Word,
    ) -> Self::Word {
        self.rotate_left::<LEFT>(self.xor(a, b))
    }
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

/// Words of as many states as a vector of an Armv9 backend `S` has lanes, rotated by XAR.
///
/// XAR, BCAX, and EOR3 each replace several instructions, but Neoverse V2 issues them to one
/// pipeline only, where it issues the plain logical instructions to four. Only the rotations of rho
/// use XAR, which replaces an exclusive or and the two shifts of a rotation. The other operations
/// stay plain, so the four pipelines share them.
#[derive(Clone, Copy)]
struct Xar<S>(S);

impl<S: ArmV9> Words for Xar<S> {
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
        self.0.u64_xor(self.0.u64_xor(a, b), c)
    }

    #[inline(always)]
    fn andnot(self, a: S::U64, b: S::U64) -> S::U64 {
        self.0.u64_andnot(a, b)
    }

    #[inline(always)]
    fn rotate_left<const N: u32>(self, a: S::U64) -> S::U64 {
        self.0.u64_rotate_left::<N>(a)
    }

    #[inline(always)]
    fn xor_rotate_left<const LEFT: u32, const RIGHT: u32>(self, a: S::U64, b: S::U64) -> S::U64 {
        self.0.u64_xor_rotate_right::<RIGHT>(a, b)
    }
}

/// The words of [Words] `W` and the words of one more state in 64-bit registers.
///
/// A round on these words interleaves the vector instructions of one with the integer instructions
/// of the other. The two kinds run on separate pipelines, so the extra state costs less than a
/// permutation of its own.
#[derive(Clone, Copy)]
struct Hybrid<W>(W);

impl<W: Words> Words for Hybrid<W> {
    type Word = (W::Word, u64);

    #[inline(always)]
    fn constant(self, value: u64) -> Self::Word {
        (self.0.constant(value), value)
    }

    #[inline(always)]
    fn xor(self, a: Self::Word, b: Self::Word) -> Self::Word {
        (self.0.xor(a.0, b.0), a.1 ^ b.1)
    }

    #[inline(always)]
    fn xor3(self, a: Self::Word, b: Self::Word, c: Self::Word) -> Self::Word {
        (self.0.xor3(a.0, b.0, c.0), a.1 ^ b.1 ^ c.1)
    }

    #[inline(always)]
    fn andnot(self, a: Self::Word, b: Self::Word) -> Self::Word {
        (self.0.andnot(a.0, b.0), a.1 & !b.1)
    }

    #[inline(always)]
    fn rotate_left<const N: u32>(self, a: Self::Word) -> Self::Word {
        (self.0.rotate_left::<N>(a.0), a.1.rotate_left(N))
    }

    #[inline(always)]
    fn xor_rotate_left<const LEFT: u32, const RIGHT: u32>(
        self,
        a: Self::Word,
        b: Self::Word,
    ) -> Self::Word {
        (
            self.0.xor_rotate_left::<LEFT, RIGHT>(a.0, b.0),
            (a.1 ^ b.1).rotate_left(LEFT),
        )
    }
}

/// Applies one round of Keccak-p to the states in `a` (the function `Rnd` of FIPS 202,
/// Section 3.3).
///
/// `a[x + 5 * y]` holds word `(x, y)` of every state.
#[inline(always)]
fn round<W: Words>(words: W, a: &mut [W::Word; WORDS], constant: u64) {
    // Theta: add to each word the parities of two neighboring columns.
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

    // Rho and pi: rotate each word by its offset and move it to word `(y, 2x + 3y)`.
    let mut b = *a;
    macro_rules! rho_pi {
        ($($from:literal => $to:literal, $offset:literal;)*) => {$(
            b[$to] = words.xor_rotate_left::<$offset, { (64 - $offset) % 64 }>(a[$from], d[$from % 5]);
        )*};
    }
    rho_pi! {
        0 => 0, 0; 1 => 10, 1; 2 => 20, 62; 3 => 5, 28; 4 => 15, 27;
        5 => 16, 36; 6 => 1, 44; 7 => 11, 6; 8 => 21, 55; 9 => 6, 20;
        10 => 7, 3; 11 => 17, 10; 12 => 2, 43; 13 => 12, 25; 14 => 22, 39;
        15 => 23, 41; 16 => 8, 45; 17 => 18, 15; 18 => 3, 21; 19 => 13, 8;
        20 => 14, 18; 21 => 24, 2; 22 => 9, 61; 23 => 19, 56; 24 => 4, 14;
    }

    // Chi: in each row, `a[x] = b[x] ^ (!b[x + 1] & b[x + 2])`.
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

/// Applies Keccak-p[1600, 24] with [Xar] to the states in the lanes of `vectors`.
///
/// The compiler must not inline this kernel into an Armv9 kernel. There it would enable SVE2 and
/// merge the plain exclusive ors, rotations, and bit clears of the round into EOR3, XAR, and BCAX,
/// which issue to one pipeline only. Compiled on its own with the baseline features of the target,
/// the kernel keeps them plain and uses XAR only where [Xar] asks for it.
#[inline(never)]
fn rounds_xar<S: ArmV9>(simd: S, vectors: &mut [S::U64; WORDS]) {
    rounds(Xar(simd), vectors);
}

/// Applies Keccak-p[1600, 24] with [Xar] to the states in the lanes of `vectors`, and with
/// [Registers] to the state in `registers`, in the same rounds. The compiler must not inline it,
/// for the reason that [rounds_xar] gives.
#[inline(never)]
fn rounds_xar_hybrid<S: ArmV9>(
    simd: S,
    vectors: &mut [S::U64; WORDS],
    registers: &mut [u64; WORDS],
) {
    let mut a = [(simd.u64_splat(0), 0); WORDS];
    for ((word, vector), register) in a.iter_mut().zip(vectors.iter()).zip(registers.iter()) {
        *word = (*vector, *register);
    }
    rounds(Hybrid(Xar(simd)), &mut a);
    for ((word, vector), register) in a.iter().zip(vectors.iter_mut()).zip(registers.iter_mut()) {
        (*vector, *register) = *word;
    }
}

/// Applies Keccak-p[1600, 24] to one state.
struct Permute<'a>(&'a mut [u64; WORDS]);

impl Permute<'_> {
    /// Fills every lane of vector `i` with word `i` of the state, permutes the vectors, and reads
    /// each word back from lane 0.
    #[inline(always)]
    fn vectors<S: Simd>(self, simd: S) {
        let words = Vectors(simd);
        let mut a = [words.constant(0); WORDS];
        for (vector, word) in a.iter_mut().zip(self.0.iter()) {
            *vector = words.constant(*word);
        }
        rounds(words, &mut a);
        for (word, vector) in self.0.iter_mut().zip(a) {
            *word = simd.u64_extract::<0>(vector);
        }
    }
}

impl<S: Simd> Operation<S> for Permute<'_> {
    type Output = ();

    /// Permutes the state in 64-bit registers if a vector has more than one lane of 64 bits.
    /// Measured with 256-bit vectors, the registers take less time than a vector whose other lanes
    /// hold copies of the state. A vector of scalar words holds one lane of 64 bits, and measured
    /// slightly faster than the registers.
    #[inline(always)]
    fn portable(self, simd: S) {
        if S::U64_LANES == 1 {
            self.vectors(simd);
        } else {
            rounds(Registers, self.0);
        }
    }

    /// Permutes the state in every lane of a vector. With AVX-512 that takes less time than
    /// 64-bit registers take.
    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        self.vectors(simd);
    }

    /// Permutes the state in 64-bit registers. On Neoverse V2 that takes less time than a vector
    /// does.
    #[inline(always)]
    fn arm_v9(self, _: S)
    where
        S: ArmV9,
    {
        rounds(Registers, self.0);
    }

    /// Permutes the state in every lane of a vector. This kernel has not been measured against
    /// 64-bit registers on NEON without SVE2.
    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        self.vectors(simd);
    }
}

/// Applies Keccak-p[1600, 24] to one state.
fn permute<S: Simd>(simd: S, state: &mut [u64; WORDS]) {
    simd.execute(Permute(state));
}

/// Applies Keccak-p[1600, 24] to the first `streams` states of `state`, where `state[i][j]` is word
/// `i` of state `j`, and to the state `alongside` if there is one.
///
/// A vector permutes every one of its lanes, so the kernel may also permute states past `streams`
/// that share a vector with an earlier state.
struct PermuteStreams<'a> {
    state: &'a mut [[u64; STREAMS]; WORDS],
    streams: usize,
    alongside: Option<&'a mut [u64; WORDS]>,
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
    fn store<S: Simd>(&mut self, simd: S, first: usize, a: [S::U64; WORDS]) {
        for (lanes, vector) in self.state.iter_mut().zip(a) {
            simd.u64_store(vector, &mut lanes[first..]);
        }
    }

    /// Returns state `stream` as words.
    #[inline(always)]
    fn words(&self, stream: usize) -> [u64; WORDS] {
        core::array::from_fn(|word| self.state[word][stream])
    }

    /// Writes back the words that [Self::words] returned for state `stream`.
    #[inline(always)]
    fn set_words(&mut self, stream: usize, words: [u64; WORDS]) {
        for (lanes, word) in self.state.iter_mut().zip(words) {
            lanes[stream] = word;
        }
    }
}

impl<S: Simd> Operation<S> for PermuteStreams<'_> {
    type Output = ();

    /// Permutes the streams a vector at a time, and the state alongside them as [Shake] would.
    #[inline(always)]
    fn portable(mut self, simd: S) {
        for first in (0..self.streams).step_by(S::U64_LANES) {
            let mut a = self.load(simd, first);
            rounds(Vectors(simd), &mut a);
            self.store(simd, first, a);
        }
        if let Some(alongside) = self.alongside {
            simd.execute(Permute(alongside));
        }
    }

    /// Permutes the states in groups of a vector and one state in registers, with
    /// [rounds_xar_hybrid]. The state alongside the streams, if there is one, takes the registers of
    /// the first group. The last streams take a vector alone if more than one is left, or registers
    /// alone if one is.
    #[inline(always)]
    fn arm_v9(mut self, simd: S)
    where
        S: ArmV9,
    {
        let mut alongside = self.alongside.take();
        let mut first = 0;
        while first < self.streams || alongside.is_some() {
            let left = self.streams - first;
            if left == 0 {
                rounds(Registers, alongside.take().expect("a state must be left"));
            } else if let Some(alongside) = alongside.take() {
                let mut a = self.load(simd, first);
                rounds_xar_hybrid(simd, &mut a, alongside);
                self.store(simd, first, a);
                first += left.min(S::U64_LANES);
            } else if left == 1 {
                let mut words = self.words(first);
                rounds(Registers, &mut words);
                self.set_words(first, words);
                first += 1;
            } else if left <= S::U64_LANES {
                let mut a = self.load(simd, first);
                rounds_xar(simd, &mut a);
                self.store(simd, first, a);
                first += left;
            } else {
                let mut a = self.load(simd, first);
                let mut words = self.words(first + S::U64_LANES);
                rounds_xar_hybrid(simd, &mut a, &mut words);
                self.store(simd, first, a);
                self.set_words(first + S::U64_LANES, words);
                first += S::U64_LANES + 1;
            }
        }
    }
}

/// Applies Keccak-p[1600, 24] to the first `streams` states of `state`, and to `alongside` if it
/// is a state.
fn permute_streams<S: Simd>(
    simd: S,
    state: &mut [[u64; STREAMS]; WORDS],
    streams: usize,
    alongside: Option<&mut [u64; WORDS]>,
) {
    const { assert!(STREAMS.is_multiple_of(S::U64_LANES)) };
    simd.execute(PermuteStreams {
        state,
        streams,
        alongside,
    })
}

/// Adds `bytes` to the bytes of `state` that start at `offset`, one byte at a time.
fn add_few_bytes(state: &mut [u64; WORDS], offset: usize, bytes: &[u8]) {
    for (position, &byte) in (offset..).zip(bytes) {
        state[position / 8] ^= u64::from(byte) << (8 * (position % 8));
    }
}

/// Adds `bytes` to the bytes of `state` that start at `offset`.
fn add_bytes(state: &mut [u64; WORDS], offset: usize, bytes: &[u8]) {
    // Split off the bytes that complete the word at `offset`, then add whole words.
    let (head, bytes) = bytes.split_at(bytes.len().min(offset.wrapping_neg() % 8));
    let (words, tail) = bytes.as_chunks::<8>();
    add_few_bytes(state, offset, head);
    let offset = offset + head.len();
    for (word, bytes) in state[offset / 8..].iter_mut().zip(words) {
        *word ^= u64::from_le_bytes(*bytes);
    }
    add_few_bytes(state, offset + 8 * words.len(), tail);
}

/// Copies the bytes of `state` that start at `offset` to `bytes`, one byte at a time.
fn copy_few_bytes(state: &[u64; WORDS], offset: usize, bytes: &mut [u8]) {
    for (position, byte) in (offset..).zip(bytes) {
        *byte = (state[position / 8] >> (8 * (position % 8))) as u8;
    }
}

/// Copies the bytes of `state` that start at `offset` to `bytes`.
fn copy_bytes(state: &[u64; WORDS], offset: usize, bytes: &mut [u8]) {
    // Split off the bytes that complete the word at `offset`, then copy whole words.
    let (head, bytes) = bytes.split_at_mut(bytes.len().min(offset.wrapping_neg() % 8));
    let (words, tail) = bytes.as_chunks_mut::<8>();
    copy_few_bytes(state, offset, head);
    let offset = offset + head.len();
    for (word, bytes) in state[offset / 8..].iter().zip(words.iter_mut()) {
        *bytes = word.to_le_bytes();
    }
    copy_few_bytes(state, offset + 8 * words.len(), tail);
}

/// Pads the last block of an input. The block holds `absorbed` bytes of the input.
///
/// SHAKE appends the bits 1111 to its input, and the sponge pads the block with a one bit, zero
/// bits, and a one bit in its last position.
fn pad<const RATE: usize>(state: &mut [u64; WORDS], absorbed: usize) {
    add_few_bytes(state, absorbed, &[0x1f]);
    add_few_bytes(state, RATE - 1, &[0x80]);
}

/// A SHAKE computation that absorbs its input, with a rate of `RATE` bytes.
///
/// The state is zeroized on drop, since some inputs are secret.
pub struct Shake<const RATE: usize> {
    state: [u64; WORDS],

    /// Number of bytes absorbed since the last permutation, below `RATE`.
    absorbed: usize,
}

impl<const RATE: usize> Drop for Shake<RATE> {
    fn drop(&mut self) {
        self.state.as_mut_slice().zeroize();
    }
}

impl<const RATE: usize> ZeroizeOnDrop for Shake<RATE> {}

impl<const RATE: usize> Shake<RATE> {
    /// Starts a computation with no input.
    pub const fn new() -> Self {
        Self {
            state: [0; WORDS],
            absorbed: 0,
        }
    }

    /// Absorbs `input` after the bytes absorbed so far.
    pub fn absorb<S: Simd>(&mut self, simd: S, mut input: &[u8]) {
        while !input.is_empty() {
            let (block, rest) = input.split_at(input.len().min(RATE - self.absorbed));
            add_bytes(&mut self.state, self.absorbed, block);
            self.absorbed += block.len();
            input = rest;
            if self.absorbed == RATE {
                permute(simd, &mut self.state);
                self.absorbed = 0;
            }
        }
    }

    /// Absorbs the bytes of `input` up to the end of the current block, and advances `input` past
    /// them. Returns the state if they fill the block, and the caller then permutes it before this
    /// computation absorbs or finishes. [Batch::squeeze_alongside] permutes it with its streams.
    pub fn absorb_block(&mut self, input: &mut &[u8]) -> Option<&mut [u64; WORDS]> {
        let (block, rest) = input.split_at(input.len().min(RATE - self.absorbed));
        add_bytes(&mut self.state, self.absorbed, block);
        self.absorbed += block.len();
        *input = rest;
        (self.absorbed == RATE).then(|| {
            self.absorbed = 0;
            &mut self.state
        })
    }

    /// Ends the input and returns the state that squeezes the output.
    pub fn finish(mut self) -> Squeeze<RATE> {
        pad::<RATE>(&mut self.state, self.absorbed);
        Squeeze {
            state: self.state,
            squeezed: RATE,
        }
    }
}

/// The output of a SHAKE computation with a rate of `RATE` bytes.
///
/// The state is zeroized on drop, since some outputs are secret.
pub struct Squeeze<const RATE: usize> {
    state: [u64; WORDS],

    /// Number of bytes returned since the last permutation. When it is `RATE`, [Squeeze::squeeze]
    /// permutes the state before it returns the next byte.
    squeezed: usize,
}

impl<const RATE: usize> Drop for Squeeze<RATE> {
    fn drop(&mut self) {
        self.state.as_mut_slice().zeroize();
    }
}

impl<const RATE: usize> ZeroizeOnDrop for Squeeze<RATE> {}

impl<const RATE: usize> Squeeze<RATE> {
    /// Fills `output` with the next bytes of the output.
    pub fn squeeze<S: Simd>(&mut self, simd: S, mut output: &mut [u8]) {
        while !output.is_empty() {
            if self.squeezed == RATE {
                permute(simd, &mut self.state);
                self.squeezed = 0;
            }
            let (block, rest) = output.split_at_mut(output.len().min(RATE - self.squeezed));
            copy_bytes(&self.state, self.squeezed, block);
            self.squeezed += block.len();
            output = rest;
        }
    }
}

/// Up to [STREAMS] SHAKE computations with a rate of `RATE` bytes that squeeze side by side.
///
/// Each input is a prefix that every stream shares, followed by two bytes of its own. ML-DSA
/// expands each polynomial from such an input: a seed, and the index of the polynomial. The state
/// is zeroized on drop, since some seeds are secret.
pub struct Batch<const RATE: usize> {
    /// `state[i][j]` is word `i` of the state of stream `j`.
    state: [[u64; STREAMS]; WORDS],

    /// Number of streams in use.
    streams: usize,
}

impl<const RATE: usize> Drop for Batch<RATE> {
    fn drop(&mut self) {
        self.state.as_flattened_mut().zeroize();
    }
}

impl<const RATE: usize> ZeroizeOnDrop for Batch<RATE> {}

impl<const RATE: usize> Batch<RATE> {
    /// Absorbs `prefix` followed by `suffixes[j]` as the whole input of stream `j`.
    ///
    /// # Panics
    ///
    /// Panics if there are more than [STREAMS] suffixes or if an input does not fit in one block
    /// with its padding.
    pub fn new(prefix: &[u8], suffixes: &[[u8; 2]]) -> Self {
        assert!(suffixes.len() <= STREAMS);
        assert!(prefix.len() + 2 < RATE);
        // Build once the part of the block that every stream shares, the prefix and the padding.
        // Each stream copies it and adds its suffix.
        let mut batch = Self {
            state: [[0; STREAMS]; WORDS],
            streams: suffixes.len(),
        };
        let mut shared = Zeroizing::new([0; WORDS]);
        add_bytes(&mut shared, 0, prefix);
        pad::<RATE>(&mut shared, prefix.len() + 2);
        for (stream, suffix) in suffixes.iter().enumerate() {
            for (lanes, word) in batch.state.iter_mut().zip(shared.iter()) {
                lanes[stream] = *word;
            }
            for (position, byte) in (prefix.len()..).zip(suffix) {
                batch.state[position / 8][stream] ^= u64::from(*byte) << (8 * (position % 8));
            }
        }
        batch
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
        self.squeeze_alongside(simd, outputs, offset, None);
    }

    /// Does what [Self::squeeze] does, and permutes `alongside`, if it is a state, in the same
    /// kernel. Where the streams leave a vector or registers idle, that permutation costs little.
    ///
    /// # Panics
    ///
    /// Panics as [Self::squeeze] does.
    pub fn squeeze_alongside<S: Simd, const LEN: usize>(
        &mut self,
        simd: S,
        outputs: &mut [[u8; LEN]],
        offset: usize,
        alongside: Option<&mut [u64; WORDS]>,
    ) {
        permute_streams(simd, &mut self.state, self.streams, alongside);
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
    use crate::native::backends;
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::Operation;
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
            let output = backends::run!(&self);
            assert_eq!(
                output,
                reference::<RATE>(&self.absorbs.concat(), output.len())
            );
        }
    }

    impl<S: Simd, const RATE: usize> Operation<S> for &Stream<RATE> {
        type Output = Vec<u8>;

        fn portable(self, simd: S) -> Vec<u8> {
            let mut shake = Shake::<RATE>::new();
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
            let output = backends::run!(&self);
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
        /// Check [Shake] and [Squeeze] against the `sha3` crate.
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
