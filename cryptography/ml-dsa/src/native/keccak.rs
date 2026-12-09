//! Keccak-p[1600, 24] and the SHAKE functions built on it (FIPS 202).
//!
//! A vector holds the same lane of several Keccak states, one state per 64-bit lane of the
//! vector, so a backend with `n` such lanes permutes `n` states in the time of one. ML-DSA
//! expands its matrix and its vectors from many short inputs, which [Batch] hashes side by side.
//! [Shake] hashes a single input of any length.

use commonware_simd::Simd;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Rate in bytes of SHAKE128.
pub const SHAKE128: usize = 168;

/// Rate in bytes of SHAKE256.
pub const SHAKE256: usize = 136;

/// Number of streams of a [Batch], which is the most 64-bit lanes of a vector on any backend.
pub const STREAMS: usize = 8;

/// Number of 64-bit lanes of a Keccak state.
const LANES: usize = 25;

/// The constants that the iota step adds in each round (FIPS 202, Algorithm 5).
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

/// Applies one round of Keccak-p to every state in the lanes of `a` (FIPS 202, Algorithm 7).
///
/// Lane `(x, y)` of a state is `a[x + 5 * y]`.
#[inline(always)]
fn round<S: Simd>(simd: S, a: &mut [S::U64; LANES], constant: u64) {
    // Theta: add to each lane the parities of two neighboring columns.
    let mut c = [a[0]; 5];
    for x in 0..5 {
        let low = simd.u64_xor3(a[x], a[x + 5], a[x + 10]);
        c[x] = simd.u64_xor3(low, a[x + 15], a[x + 20]);
    }
    // The order frees a parity after its second use, which keeps the state and both sets of
    // sums within the 32 registers of AVX-512.
    let mut d = c;
    for x in [0, 2, 4, 1, 3] {
        d[x] = simd.u64_xor(c[(x + 4) % 5], simd.u64_rotate_left::<1>(c[(x + 1) % 5]));
    }

    // Rho and pi: rotate each lane by its offset and move it to lane `(y, 2x + 3y)`.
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

    // Chi: add to each lane the lanes of its row that the next lane does not mask.
    for row in (0..LANES).step_by(5) {
        for x in 0..5 {
            let unmasked = simd.u64_andnot(b[row + (x + 2) % 5], b[row + (x + 1) % 5]);
            a[row + x] = simd.u64_xor(b[row + x], unmasked);
        }
    }

    // Iota: add the round constant to lane `(0, 0)`.
    a[0] = simd.u64_xor(a[0], simd.u64_splat(constant));
}

/// Applies Keccak-p[1600, 24] to every state in the lanes of `a`.
#[inline(always)]
fn rounds<S: Simd>(simd: S, a: &mut [S::U64; LANES]) {
    for constant in ROUND_CONSTANTS {
        round(simd, a, constant);
    }
}

/// Applies Keccak-p[1600, 24] to one state.
fn permute<S: Simd>(simd: S, state: &mut [u64; LANES]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            let mut a = [simd.u64_splat(0); LANES];
            for (vector, lane) in a.iter_mut().zip(state.iter()) {
                *vector = simd.u64_splat(*lane);
            }
            rounds(simd, &mut a);
            for (lane, vector) in state.iter_mut().zip(a) {
                *lane = simd.u64_extract::<0>(vector);
            }
        },
    )
}

/// Applies Keccak-p[1600, 24] to the first `streams` states of `state`, where `state[i][j]` is
/// lane `i` of state `j`.
///
/// States past `streams` that share a vector with one of them are permuted as well.
fn permute_streams<S: Simd>(simd: S, state: &mut [[u64; STREAMS]; LANES], streams: usize) {
    const { assert!(STREAMS.is_multiple_of(S::U64_LANES)) };
    simd.execute(
        #[inline(always)]
        |simd: S| {
            for first in (0..streams).step_by(S::U64_LANES) {
                let mut a = [simd.u64_splat(0); LANES];
                for (vector, lane) in a.iter_mut().zip(state.iter()) {
                    *vector = simd.u64_load(&lane[first..]);
                }
                rounds(simd, &mut a);
                for (lane, vector) in state.iter_mut().zip(a) {
                    simd.u64_store(vector, &mut lane[first..]);
                }
            }
        },
    )
}

/// Adds `bytes` to the bytes of `state` that start at `offset`, one byte at a time.
fn add_few_bytes(state: &mut [u64; LANES], offset: usize, bytes: &[u8]) {
    for (position, &byte) in (offset..).zip(bytes) {
        state[position / 8] ^= u64::from(byte) << (8 * (position % 8));
    }
}

/// Adds `bytes` to the bytes of `state` that start at `offset`.
fn add_bytes(state: &mut [u64; LANES], offset: usize, bytes: &[u8]) {
    // Split off the bytes that complete the lane at `offset`, then add whole lanes.
    let (head, bytes) = bytes.split_at(bytes.len().min(offset.wrapping_neg() % 8));
    let (lanes, tail) = bytes.as_chunks::<8>();
    add_few_bytes(state, offset, head);
    let offset = offset + head.len();
    for (lane, bytes) in state[offset / 8..].iter_mut().zip(lanes) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
    add_few_bytes(state, offset + 8 * lanes.len(), tail);
}

/// Copies the bytes of `state` that start at `offset` to `bytes`, one byte at a time.
fn copy_few_bytes(state: &[u64; LANES], offset: usize, bytes: &mut [u8]) {
    for (position, byte) in (offset..).zip(bytes) {
        *byte = (state[position / 8] >> (8 * (position % 8))) as u8;
    }
}

/// Copies the bytes of `state` that start at `offset` to `bytes`.
fn copy_bytes(state: &[u64; LANES], offset: usize, bytes: &mut [u8]) {
    // Split off the bytes that complete the lane at `offset`, then copy whole lanes.
    let (head, bytes) = bytes.split_at_mut(bytes.len().min(offset.wrapping_neg() % 8));
    let (lanes, tail) = bytes.as_chunks_mut::<8>();
    copy_few_bytes(state, offset, head);
    let offset = offset + head.len();
    for (lane, bytes) in state[offset / 8..].iter().zip(lanes.iter_mut()) {
        *bytes = lane.to_le_bytes();
    }
    copy_few_bytes(state, offset + 8 * lanes.len(), tail);
}

/// Ends an input of which the current block holds `absorbed` bytes.
///
/// SHAKE appends the bits 1111 to its input, and the sponge pads the block with a one bit, zero
/// bits, and a one bit in its last position.
fn pad<const RATE: usize>(state: &mut [u64; LANES], absorbed: usize) {
    add_few_bytes(state, absorbed, &[0x1f]);
    add_few_bytes(state, RATE - 1, &[0x80]);
}

/// A SHAKE computation that absorbs its input, with a rate of `RATE` bytes.
///
/// The state is zeroized on drop, since some inputs are secret.
pub struct Shake<const RATE: usize> {
    state: [u64; LANES],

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
            state: [0; LANES],
            absorbed: 0,
        }
    }

    /// Appends `input` to the input.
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

    /// Ends the input and returns the output.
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
    state: [u64; LANES],

    /// Number of bytes returned since the last permutation. `RATE` when the next byte needs a
    /// permutation first.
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
/// The inputs share a prefix and end in two bytes of their own, as the seed and the index that
/// ML-DSA expands each of its polynomials from. The state is zeroized on drop, since some
/// seeds are secret.
pub struct Batch<const RATE: usize> {
    /// `state[i][j]` is lane `i` of stream `j`.
    state: [[u64; STREAMS]; LANES],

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
    /// Panics if there are more than [STREAMS] suffixes or if an input does not fit in one
    /// block with its padding.
    pub fn new(prefix: &[u8], suffixes: &[[u8; 2]]) -> Self {
        assert!(suffixes.len() <= STREAMS);
        assert!(prefix.len() + 2 < RATE);
        // Build the block of one stream at a time: the prefix and the padding, which every
        // stream shares, and then its suffix.
        let mut batch = Self {
            state: [[0; STREAMS]; LANES],
            streams: suffixes.len(),
        };
        let mut shared = Zeroizing::new([0; LANES]);
        add_bytes(&mut shared, 0, prefix);
        pad::<RATE>(&mut shared, prefix.len() + 2);
        for (stream, suffix) in suffixes.iter().enumerate() {
            for (lanes, lane) in batch.state.iter_mut().zip(shared.iter()) {
                lanes[stream] = *lane;
            }
            for (position, byte) in (prefix.len()..).zip(suffix) {
                batch.state[position / 8][stream] ^= u64::from(*byte) << (8 * (position % 8));
            }
        }
        batch
    }

    /// Writes the next `RATE` bytes of the output of stream `j` to `outputs[j]`, from `offset` on.
    ///
    /// # Panics
    ///
    /// Panics if `outputs` holds fewer buffers than there are streams, or if a buffer ends
    /// before `offset + RATE`.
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
    //! Checks of the SHAKE functions against the `sha3` crate.

    use super::*;
    use crate::native::backends::{self, Kernel};
    use arbitrary::{Arbitrary, Unstructured};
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
            let output = backends::run(&self);
            assert_eq!(
                output,
                reference::<RATE>(&self.absorbs.concat(), output.len())
            );
        }
    }

    impl<const RATE: usize> Kernel for Stream<RATE> {
        type Output = Vec<u8>;

        fn run<S: Simd>(&self, simd: S) -> Vec<u8> {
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
            let output = backends::run(&self);
            assert_eq!(output.len(), self.suffixes.len());
            for (output, suffix) in output.iter().zip(&self.suffixes) {
                let input = [self.prefix.as_slice(), suffix].concat();
                assert_eq!(output, &reference::<RATE>(&input, self.blocks * RATE));
            }
        }
    }

    impl<const RATE: usize> Kernel for Streams<RATE> {
        type Output = Vec<Vec<u8>>;

        fn run<S: Simd>(&self, simd: S) -> Vec<Vec<u8>> {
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
