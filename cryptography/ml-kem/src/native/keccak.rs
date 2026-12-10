//! Keccak-p[1600, 24] and the SHA-3 and SHAKE functions built on it (FIPS 202).
//!
//! Each of these functions keeps a state of 25 words of 64 bits, which FIPS 202 calls lanes. It
//! adds its input to the first `RATE` bytes of the state and permutes the state after every block
//! of input. It then reads its output from the same bytes, and permutes the state again before
//! every further block of output. The functions differ in their rate and in the bits that they
//! append to their input:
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
//! Vector `i` holds word `i` of several states, one state in each of its lanes. A backend whose
//! vectors have `n` lanes of 64 bits therefore permutes `n` states in the time of one. ML-KEM
//! expands its matrix and its noise from many short inputs, which [Batch] hashes side by side.
//! [Sponge] hashes a single input of any length.
use commonware_simd::Simd;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Rate in bytes of SHAKE128.
pub const SHAKE128: usize = 168;

/// Rate in bytes of SHAKE256.
pub const SHAKE256: usize = 136;

/// Rate in bytes of SHA3-256.
pub const SHA3_256: usize = 136;

/// Rate in bytes of SHA3-512.
pub const SHA3_512: usize = 72;

/// The byte that ends the input of a SHAKE function: the bits 1111 that the function appends,
/// and then the first one bit of the padding.
pub const SHAKE: u8 = 0x1f;

/// The byte that ends the input of a SHA-3 function: the bits 01 that the function appends, and
/// then the first one bit of the padding.
pub const SHA3: u8 = 0x06;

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

/// Applies one round of Keccak-p to the states in `a` (the function `Rnd` of FIPS 202,
/// Section 3.3).
///
/// `a[x + 5 * y]` holds word `(x, y)` of every state, one state per lane.
#[inline(always)]
fn round<S: Simd>(simd: S, a: &mut [S::U64; WORDS], constant: u64) {
    // Theta: add to each word the parities of two neighboring columns.
    let mut c = [a[0]; 5];
    for x in 0..5 {
        let low = simd.u64_xor3(a[x], a[x + 5], a[x + 10]);
        c[x] = simd.u64_xor3(low, a[x + 15], a[x + 20]);
    }
    // Each parity can leave its register after the second sum that reads it. This order keeps the
    // state and both sets of sums within the 32 registers of AVX-512.
    let mut d = c;
    for x in [0, 2, 4, 1, 3] {
        d[x] = simd.u64_xor(c[(x + 4) % 5], simd.u64_rotate_left::<1>(c[(x + 1) % 5]));
    }

    // Rho and pi: rotate each word by its offset and move it to word `(y, 2x + 3y)`.
    let mut b = *a;
    macro_rules! rho_pi {
        ($($from:literal => $to:literal, $offset:literal;)*) => {$(
            b[$to] = simd.u64_rotate_left::<$offset>(simd.u64_xor(a[$from], d[$from % 5]));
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
            let unmasked = simd.u64_andnot(b[row + (x + 2) % 5], b[row + (x + 1) % 5]);
            a[row + x] = simd.u64_xor(b[row + x], unmasked);
        }
    }

    // Iota: add the round constant to word `(0, 0)`.
    a[0] = simd.u64_xor(a[0], simd.u64_splat(constant));
}

/// Applies Keccak-p[1600, 24] to the states in `a` (FIPS 202, Algorithm 7).
#[inline(always)]
fn rounds<S: Simd>(simd: S, a: &mut [S::U64; WORDS]) {
    for constant in ROUND_CONSTANTS {
        round(simd, a, constant);
    }
}

/// Applies Keccak-p[1600, 24] to one state.
fn permute<S: Simd>(simd: S, state: &mut [u64; WORDS]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            // Fill every lane of vector `i` with word `i` of the state, and read each word back
            // from lane 0.
            let mut a = [simd.u64_splat(0); WORDS];
            for (vector, word) in a.iter_mut().zip(state.iter()) {
                *vector = simd.u64_splat(*word);
            }
            rounds(simd, &mut a);
            for (word, vector) in state.iter_mut().zip(a) {
                *word = simd.u64_extract::<0>(vector);
            }
        },
    )
}

/// Applies Keccak-p[1600, 24] to the first `streams` states of `state`, where `state[i][j]` is word
/// `i` of state `j`.
///
/// A vector permutes every one of its lanes, so the kernel also permutes the states past `streams`
/// that share a vector with an earlier state.
fn permute_streams<S: Simd>(simd: S, state: &mut [[u64; STREAMS]; WORDS], streams: usize) {
    const { assert!(STREAMS.is_multiple_of(S::U64_LANES)) };
    simd.execute(
        #[inline(always)]
        |simd: S| {
            for first in (0..streams).step_by(S::U64_LANES) {
                let mut a = [simd.u64_splat(0); WORDS];
                for (vector, lanes) in a.iter_mut().zip(state.iter()) {
                    *vector = simd.u64_load(&lanes[first..]);
                }
                rounds(simd, &mut a);
                for (lanes, vector) in state.iter_mut().zip(a) {
                    simd.u64_store(vector, &mut lanes[first..]);
                }
            }
        },
    )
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
/// `end` holds the bits that the function appends to its input, followed by a one bit. The sponge
/// pads the block with that one bit, zero bits, and a one bit in its last position.
fn pad<const RATE: usize>(state: &mut [u64; WORDS], absorbed: usize, end: u8) {
    add_few_bytes(state, absorbed, &[end]);
    add_few_bytes(state, RATE - 1, &[0x80]);
}

/// A SHA-3 or SHAKE computation that absorbs its input, with a rate of `RATE` bytes. `END` is
/// [SHA3] or [SHAKE].
///
/// The state is zeroized on drop, since some inputs are secret.
pub struct Sponge<const RATE: usize, const END: u8> {
    state: [u64; WORDS],

    /// Number of bytes absorbed since the last permutation, below `RATE`.
    absorbed: usize,
}

impl<const RATE: usize, const END: u8> Drop for Sponge<RATE, END> {
    fn drop(&mut self) {
        self.state.as_mut_slice().zeroize();
    }
}

impl<const RATE: usize, const END: u8> ZeroizeOnDrop for Sponge<RATE, END> {}

impl<const RATE: usize, const END: u8> Sponge<RATE, END> {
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

    /// Ends the input and returns the state that squeezes the output.
    pub fn finish(mut self) -> Squeeze<RATE> {
        pad::<RATE>(&mut self.state, self.absorbed, END);
        Squeeze {
            state: self.state,
            squeezed: RATE,
        }
    }
}

/// The output of a SHA-3 or SHAKE computation with a rate of `RATE` bytes.
///
/// A SHA-3 function has a fixed output length, at most `RATE`, and its caller reads no more than
/// that. The state is zeroized on drop, since some outputs are secret.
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
/// Each input is a prefix that every stream shares, followed by a few bytes of its own. ML-KEM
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
    pub fn new<const SUFFIX: usize>(prefix: &[u8], suffixes: &[[u8; SUFFIX]]) -> Self {
        assert!(suffixes.len() <= STREAMS);
        assert!(prefix.len() + SUFFIX < RATE);
        // Build once the part of the block that every stream shares, the prefix and the padding.
        // Each stream copies it and adds its suffix.
        let mut batch = Self {
            state: [[0; STREAMS]; WORDS],
            streams: suffixes.len(),
        };
        let mut shared = Zeroizing::new([0; WORDS]);
        add_bytes(&mut shared, 0, prefix);
        pad::<RATE>(&mut shared, prefix.len() + SUFFIX, SHAKE);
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
        permute_streams(simd, &mut self.state, self.streams);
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
    //! Checks of the SHA-3 and SHAKE functions against the `sha3` crate.

    use super::*;
    use crate::native::backends;
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::Operation;
    use sha3::digest::{Digest as _, ExtendableOutput as _, Update as _, XofReader as _};

    /// Returns `len` bytes of the function with a rate of `RATE` bytes whose input ends with
    /// `END`, from the `sha3` crate.
    fn reference<const RATE: usize, const END: u8>(input: &[u8], len: usize) -> Vec<u8> {
        let mut output = vec![0; len];
        match (RATE, END) {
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

    /// Absorbs an input in pieces and squeezes the output in pieces.
    #[derive(Debug)]
    struct Stream<const RATE: usize, const END: u8> {
        absorbs: Vec<Vec<u8>>,
        squeezes: Vec<usize>,
    }

    impl<const RATE: usize, const END: u8> Stream<RATE, END> {
        /// Draws pieces that end before, at, and after the end of a block. A SHAKE function
        /// squeezes up to several blocks, and a SHA-3 function squeezes up to the length of its
        /// digest.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            let absorbs = (0..u.int_in_range(0..=4)?)
                .map(|_| {
                    let len = u.int_in_range(0..=2 * RATE + 1)?;
                    Ok(u.bytes(len)?.to_vec())
                })
                .collect::<arbitrary::Result<_>>()?;
            let mut available = if END == SHAKE {
                8 * RATE
            } else {
                (200 - RATE) / 2
            };
            let squeezes = (0..u.int_in_range(1..=4)?)
                .map(|_| {
                    let len = u.int_in_range(0..=available.min(2 * RATE + 1))?;
                    available -= len;
                    Ok(len)
                })
                .collect::<arbitrary::Result<_>>()?;
            Ok(Self { absorbs, squeezes })
        }

        /// Checks the output on every backend against the reference.
        fn check(self) {
            let output = backends::run!(&self);
            assert_eq!(
                output,
                reference::<RATE, END>(&self.absorbs.concat(), output.len())
            );
        }
    }

    impl<S: Simd, const RATE: usize, const END: u8> Operation<S> for &Stream<RATE, END> {
        type Output = Vec<u8>;

        fn portable(self, simd: S) -> Vec<u8> {
            let mut sponge = Sponge::<RATE, END>::new();
            for input in &self.absorbs {
                sponge.absorb(simd, input);
            }
            let mut squeeze = sponge.finish();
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

    /// Squeezes blocks from a batch of streams whose suffixes hold `SUFFIX` bytes.
    #[derive(Debug)]
    struct Streams<const RATE: usize, const SUFFIX: usize> {
        prefix: Vec<u8>,
        suffixes: Vec<[u8; SUFFIX]>,
        blocks: usize,
    }

    impl<const RATE: usize, const SUFFIX: usize> Streams<RATE, SUFFIX> {
        /// Draws a prefix of any length that fits and any number of streams.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            let len = u.int_in_range(0..=RATE - SUFFIX - 1)?;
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
                assert_eq!(
                    output,
                    &reference::<RATE, SHAKE>(&input, self.blocks * RATE)
                );
            }
        }
    }

    impl<S: Simd, const RATE: usize, const SUFFIX: usize> Operation<S> for &Streams<RATE, SUFFIX> {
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

    /// A check of the SHA-3 and SHAKE functions on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check [Sponge] and [Squeeze] as SHA3-256 against the `sha3` crate.
        Sha3_256,
        /// Check [Sponge] and [Squeeze] as SHA3-512 against the `sha3` crate.
        Sha3_512,
        /// Check [Sponge] and [Squeeze] as SHAKE128 against the `sha3` crate.
        Shake128,
        /// Check [Sponge] and [Squeeze] as SHAKE256 against the `sha3` crate.
        Shake256,
        /// Check every stream of a [Batch] of SHAKE128, with the suffixes of the matrix, against
        /// the `sha3` crate.
        Batch128,
        /// Check every stream of a [Batch] of SHAKE256, with the suffixes of the noise, against
        /// the `sha3` crate.
        Batch256,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::Sha3_256 => Stream::<SHA3_256, SHA3>::arbitrary(u)?.check(),
                Self::Sha3_512 => Stream::<SHA3_512, SHA3>::arbitrary(u)?.check(),
                Self::Shake128 => Stream::<SHAKE128, SHAKE>::arbitrary(u)?.check(),
                Self::Shake256 => Stream::<SHAKE256, SHAKE>::arbitrary(u)?.check(),
                Self::Batch128 => Streams::<SHAKE128, 2>::arbitrary(u)?.check(),
                Self::Batch256 => Streams::<SHAKE256, 1>::arbitrary(u)?.check(),
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::Plan;
        use commonware_invariants::minifuzz;

        /// Runs `plan` on inputs drawn from a fixed seed.
        fn run(plan: fn() -> Plan) {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(256)
                .test(|u| plan().run(u));
        }

        #[test]
        fn minifuzz_sha3_256() {
            run(|| Plan::Sha3_256);
        }

        #[test]
        fn minifuzz_sha3_512() {
            run(|| Plan::Sha3_512);
        }

        #[test]
        fn minifuzz_shake128() {
            run(|| Plan::Shake128);
        }

        #[test]
        fn minifuzz_shake256() {
            run(|| Plan::Shake256);
        }

        #[test]
        fn minifuzz_batch128() {
            run(|| Plan::Batch128);
        }

        #[test]
        fn minifuzz_batch256() {
            run(|| Plan::Batch256);
        }
    }
}
