//! Single-state SHA-3 and SHAKE operations.

use super::permutation::{WORDS, permute, permute_many};
use commonware_simd::{ArmV9, Neon, Operation, Simd, X86V4C, dispatch};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// SHAKE128 rate in bytes.
pub const SHAKE128: usize = 168;

/// SHAKE256 rate in bytes.
pub const SHAKE256: usize = 136;

/// Permutes a single state using the caller's SIMD profile.
///
/// `simd.execute(Permute(&mut state))` keeps the backend of an enclosing operation.
/// Use [dispatch] at an entry point without a backend.
pub struct Permute<'a>(pub &'a mut [u64; WORDS]);

impl Permute<'_> {
    /// Fills every lane of vector `i` with word `i` of the state, permutes the vectors, and reads
    /// each word back from lane 0.
    #[inline(always)]
    fn vectors<S: Simd>(self, simd: S) {
        // Replicate the state so the vector kernel can use the full instruction set.
        let mut a = [simd.u64_splat(0); WORDS];
        for (vector, word) in a.iter_mut().zip(self.0.iter()) {
            *vector = simd.u64_splat(*word);
        }
        permute_many(simd, &mut a);

        // Every lane holds the same result.
        for (word, vector) in self.0.iter_mut().zip(a) {
            *word = simd.u64_extract::<0>(vector);
        }
    }
}

impl<S: Simd> Operation<S> for Permute<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        if S::U64_LANES == 1 {
            self.vectors(simd);
        } else {
            permute(self.0);
        }
    }

    // AVX-512 can use ternary logic and single-instruction rotates even for one state.
    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        self.vectors(simd);
    }

    // Leave the vector pipelines free when there is only one state on Armv9.
    #[inline(always)]
    fn arm_v9(self, _: S)
    where
        S: ArmV9,
    {
        permute(self.0);
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        self.vectors(simd);
    }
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

/// Absorbs a SHAKE128 or SHAKE256 input. Use [SHAKE128] or [SHAKE256] for `RATE`.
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
    /// Starts a computation with no input. Only the two FIPS 202 rates are supported.
    pub const fn new() -> Self {
        const { assert!(RATE == SHAKE128 || RATE == SHAKE256) };
        Self::empty()
    }

    const fn empty() -> Self {
        Self {
            state: [0; WORDS],
            absorbed: 0,
        }
    }

    /// Absorbs another part of the input.
    pub fn update(&mut self, input: &[u8]) {
        self.absorb_with(input, |state| dispatch(Permute(state)));
    }

    /// Absorbs another part of the input on the caller's SIMD backend.
    #[inline]
    pub fn absorb<S: Simd>(&mut self, simd: S, input: &[u8]) {
        self.absorb_with(input, |state| simd.execute(Permute(state)));
    }

    #[inline]
    fn absorb_with(&mut self, mut input: &[u8], mut permute: impl FnMut(&mut [u64; WORDS])) {
        // Complete any block left by the preceding input.
        if self.absorbed != 0 {
            let Some(state) = self.absorb_block(&mut input) else {
                return;
            };
            permute(state);
        }

        // Every full block starts at word zero and has a fixed number of words.
        let (blocks, rest) = input.as_chunks::<RATE>();
        for block in blocks {
            for (word, bytes) in self.state.iter_mut().zip(block.as_chunks::<8>().0) {
                *word ^= u64::from_le_bytes(*bytes);
            }
            permute(&mut self.state);
        }

        // A partial block stays open for more input or padding.
        add_bytes(&mut self.state, 0, rest);
        self.absorbed = rest.len();
    }

    /// Absorbs through the next block boundary for batching with other states.
    ///
    /// Advances `input` past the absorbed bytes. If a block fills, the caller must
    /// permute the returned state exactly once before absorbing more or finishing.
    #[inline]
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
    #[inline]
    pub fn finish(self) -> Squeeze<RATE> {
        self.pad(0x1f)
    }

    fn pad(mut self, suffix: u8) -> Squeeze<RATE> {
        // The suffix includes the first padding bit. The final bit can share its byte.
        add_few_bytes(&mut self.state, self.absorbed, &[suffix]);
        add_few_bytes(&mut self.state, RATE - 1, &[0x80]);

        // Defer the permutation until the first read.
        Squeeze {
            state: self.state,
            squeezed: RATE,
        }
    }
}

impl<const RATE: usize> Default for Shake<RATE> {
    fn default() -> Self {
        Self::new()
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
    pub fn read(&mut self, output: &mut [u8]) {
        self.read_with(output, |state| dispatch(Permute(state)));
    }

    /// Fills `output` on the caller's SIMD backend.
    #[inline]
    pub fn squeeze<S: Simd>(&mut self, simd: S, output: &mut [u8]) {
        self.read_with(output, |state| simd.execute(Permute(state)));
    }

    #[inline(always)]
    fn read_with(&mut self, mut output: &mut [u8], mut next: impl FnMut(&mut [u64; WORDS])) {
        while !output.is_empty() {
            if self.squeezed == RATE {
                next(&mut self.state);
                self.squeezed = 0;
            }
            let (block, rest) = output.split_at_mut(output.len().min(RATE - self.squeezed));
            copy_bytes(&self.state, self.squeezed, block);
            self.squeezed += block.len();
            output = rest;
        }
    }
}

/// Writes the SHAKE256 output for the concatenation of `parts`.
pub fn shake256(parts: &[&[u8]], output: &mut [u8]) {
    let mut shake = Shake::<SHAKE256>::new();
    for part in parts {
        shake.update(part);
    }
    shake.finish().read(output);
}

/// Computes SHA3-256 or SHA3-512 over the concatenation of `parts` on the
/// caller's SIMD backend. The output length selects the function.
pub struct Sha3<'a, const N: usize> {
    /// Input slices in message order.
    pub parts: &'a [&'a [u8]],
    /// Receives 32 bytes for SHA3-256 or 64 bytes for SHA3-512.
    pub output: &'a mut [u8; N],
}

impl<const N: usize> Sha3<'_, N> {
    #[inline(always)]
    fn hash<S: Simd, const RATE: usize>(self, simd: S) {
        // SHA-3 reserves twice the digest length as capacity (FIPS 202, Section 6.1).
        const { assert!(RATE + 2 * N == 8 * WORDS) };
        let mut state = Shake::<RATE>::empty();
        for part in self.parts {
            state.absorb(simd, part);
        }

        // The suffix 01 and the first padding bit occupy the three low bits.
        state.pad(0x06).squeeze(simd, self.output);
    }
}

impl<S: Simd> Operation<S> for Sha3<'_, 32> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.hash::<S, 136>(simd);
    }
}

impl<S: Simd> Operation<S> for Sha3<'_, 64> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.hash::<S, 72>(simd);
    }
}

/// Computes SHA3-256 over the concatenation of `parts`.
pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut output = [0; 32];
    dispatch(Sha3 {
        parts,
        output: &mut output,
    });
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::digest::{Digest as _, ExtendableOutput as _, Update as _, XofReader as _};

    #[test]
    fn domain_padding_and_stream_boundaries() {
        let input = core::array::from_fn::<_, 337, _>(|i| i as u8);
        for len in [
            0, 1, 7, 8, 9, 71, 72, 73, 135, 136, 137, 143, 144, 145, 167, 168, 169, 271, 272, 335,
            336, 337,
        ] {
            // Leave an empty part between two possibly unaligned slices.
            let bytes = &input[..len];
            let (left, right) = bytes.split_at(len / 3);
            let parts: &[&[u8]] = &[left, &[], right];
            let expected: [u8; 32] = sha3::Sha3_256::digest(bytes).into();
            assert_eq!(sha3_256(parts), expected);
            let mut digest = [0; 64];
            dispatch(Sha3 {
                parts,
                output: &mut digest,
            });
            assert_eq!(digest[..], sha3::Sha3_512::digest(bytes)[..]);

            // Cross an output block boundary after a partial word.
            let mut reference = sha3::Shake128::default();
            reference.update(bytes);
            let mut expected = [0; 337];
            reference.finalize_xof().read(&mut expected);
            let mut shake = Shake::<SHAKE128>::new();
            for part in parts {
                shake.update(part);
            }
            let mut reader = shake.finish();
            let mut got = [0; 337];
            reader.read(&mut got[..7]);
            reader.read(&mut []);
            reader.read(&mut got[7..168]);
            reader.read(&mut got[168..]);
            assert_eq!(got, expected);

            // The same input has different padding under SHA3-256 and SHAKE256.
            let mut reference = sha3::Shake256::default();
            reference.update(bytes);
            reference.finalize_xof().read(&mut expected);
            shake256(parts, &mut got);
            assert_eq!(got, expected);
        }
    }
}
