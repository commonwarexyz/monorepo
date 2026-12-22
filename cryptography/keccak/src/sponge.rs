//! Single-state SHA-3 and SHAKE operations.

use super::permutation::{WORDS, permute, permute_many};
use commonware_simd::{ArmV9, Neon, Operation, Simd, X86V4C, dispatch};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// SHAKE128 rate in bytes.
pub const SHAKE128: usize = 168;

/// SHAKE256 rate in bytes.
pub const SHAKE256: usize = 136;

/// The two SHA-3 suffix bits followed by the first padding bit.
pub(super) const SHA3_SUFFIX: u8 = 0x06;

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

/// XORs an unaligned byte range into the state starting at `offset`.
fn add_few_bytes(state: &mut [u64; WORDS], offset: usize, bytes: &[u8]) {
    for (position, &byte) in (offset..).zip(bytes) {
        state[position / 8] ^= u64::from(byte) << (8 * (position % 8));
    }
}

/// XORs the input into the state starting at byte `offset`.
fn add_bytes(state: &mut [u64; WORDS], offset: usize, bytes: &[u8]) {
    // Finish the word at `offset` before absorbing whole words.
    let (head, bytes) = bytes.split_at(bytes.len().min(offset.wrapping_neg() % 8));
    let (words, tail) = bytes.as_chunks::<8>();
    add_few_bytes(state, offset, head);
    let offset = offset + head.len();
    for (word, bytes) in state[offset / 8..].iter_mut().zip(words) {
        *word ^= u64::from_le_bytes(*bytes);
    }
    add_few_bytes(state, offset + 8 * words.len(), tail);
}

/// Copies a byte range from the state one byte at a time.
fn copy_few_bytes(state: &[u64; WORDS], offset: usize, bytes: &mut [u8]) {
    for (position, byte) in (offset..).zip(bytes) {
        *byte = (state[position / 8] >> (8 * (position % 8))) as u8;
    }
}

/// Copies state bytes starting at `offset` into `bytes`.
#[inline]
pub(super) fn copy_bytes(state: &[u64; WORDS], offset: usize, bytes: &mut [u8]) {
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

/// Absorbs a message at rate [SHAKE128] or [SHAKE256] and clears the state on drop.
///
/// If `SECRET`, no permutation leaves a copy of the state in a buffer. Use [Shake::new] for a
/// public message and [Shake::with_secrecy] for a secret one.
#[derive(Clone)]
pub struct Shake<const RATE: usize, const SECRET: bool = false> {
    /// Keccak state after XORing the buffered input into the rate portion.
    pub(super) state: [u64; WORDS],

    /// Number of bytes absorbed since the last permutation, below `RATE`.
    absorbed: usize,
}

impl<const RATE: usize, const SECRET: bool> Drop for Shake<RATE, SECRET> {
    fn drop(&mut self) {
        self.state.as_mut_slice().zeroize();
    }
}

impl<const RATE: usize, const SECRET: bool> ZeroizeOnDrop for Shake<RATE, SECRET> {}

impl<const RATE: usize> Shake<RATE> {
    /// Starts a computation with no input. Only the two FIPS 202 rates are supported.
    pub const fn new() -> Self {
        Self::with_secrecy()
    }
}

impl<const RATE: usize, const SECRET: bool> Shake<RATE, SECRET> {
    /// Starts a computation with no input, on a secret message if `SECRET`. Only the two FIPS 202
    /// rates are supported.
    pub const fn with_secrecy() -> Self {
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
        if input.len() < RATE - self.absorbed {
            add_bytes(&mut self.state, self.absorbed, input);
            self.absorbed += input.len();
            return;
        }
        dispatch(Absorb { shake: self, input });
    }

    /// Absorbs another part of the input on the caller's SIMD backend.
    #[inline]
    pub fn absorb<S: Simd>(&mut self, simd: S, input: &[u8]) {
        simd.execute(Absorb { shake: self, input });
    }

    #[inline(always)]
    fn absorb_with<S: Simd, const VECTORS: bool>(&mut self, simd: S, mut input: &[u8]) {
        // Complete any block left by the preceding input.
        if self.absorbed != 0 {
            let Some(state) = self.absorb_block(&mut input) else {
                return;
            };
            if VECTORS {
                Permute(state).vectors(simd);
            } else {
                permute(state);
            }
        }

        // Every full block starts at word zero and has a fixed number of words.
        let (blocks, rest) = input.as_chunks::<RATE>();
        for block in blocks {
            for (word, bytes) in self.state.iter_mut().zip(block.as_chunks::<8>().0) {
                *word ^= u64::from_le_bytes(*bytes);
            }
            if VECTORS {
                Permute(&mut self.state).vectors(simd);
            } else {
                permute(&mut self.state);
            }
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
    pub fn finish(mut self) -> Squeeze<RATE, SECRET> {
        // Defer the permutation until the first read.
        self.pad_block(0x1f);
        Squeeze {
            state: self.state,
            squeezed: RATE,
        }
    }

    /// The final padding bit can share a byte with the suffix.
    pub(super) fn pad_block(&mut self, suffix: u8) {
        add_few_bytes(&mut self.state, self.absorbed, &[suffix]);
        add_few_bytes(&mut self.state, RATE - 1, &[0x80]);
    }

    /// SHA-3 reserves twice the digest length as capacity (FIPS 202, Section 6.1).
    /// The digest fits in the first output block.
    #[inline(always)]
    pub(super) fn digest<const N: usize>(
        mut self,
        suffix: u8,
        out: &mut [u8; N],
        permute: impl FnOnce(&mut [u64; WORDS]),
    ) {
        const { assert!(RATE + 2 * N == 8 * WORDS && N <= RATE) };
        self.pad_block(suffix);
        permute(&mut self.state);
        copy_bytes(&self.state, 0, out);
    }
}

impl<const RATE: usize> Default for Shake<RATE> {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads SHAKE output in blocks of `RATE` bytes and clears the state on drop.
///
/// `SECRET` is that of the [Shake] that absorbed the message.
pub struct Squeeze<const RATE: usize, const SECRET: bool = false> {
    /// Keccak state whose rate portion contains the current output block.
    state: [u64; WORDS],

    /// Number of bytes returned since the last permutation. When it is `RATE`, [Squeeze::squeeze]
    /// permutes the state before it returns the next byte.
    squeezed: usize,
}

impl<const RATE: usize, const SECRET: bool> Drop for Squeeze<RATE, SECRET> {
    fn drop(&mut self) {
        self.state.as_mut_slice().zeroize();
    }
}

impl<const RATE: usize, const SECRET: bool> ZeroizeOnDrop for Squeeze<RATE, SECRET> {}

struct Absorb<'a, const RATE: usize, const SECRET: bool> {
    shake: &'a mut Shake<RATE, SECRET>,
    input: &'a [u8],
}

impl<S: Simd, const RATE: usize, const SECRET: bool> Operation<S> for Absorb<'_, RATE, SECRET> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        // The vectors of one lane would be a second copy of the state, so a secret one stays in
        // place.
        if S::U64_LANES == 1 && !SECRET {
            self.shake.absorb_with::<S, true>(simd, self.input);
        } else {
            self.shake.absorb_with::<S, false>(simd, self.input);
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        self.shake.absorb_with::<S, true>(simd, self.input);
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        self.shake.absorb_with::<S, false>(simd, self.input);
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        self.shake.absorb_with::<S, true>(simd, self.input);
    }
}

struct Read<'a, const RATE: usize, const SECRET: bool> {
    squeeze: &'a mut Squeeze<RATE, SECRET>,
    output: &'a mut [u8],
}

impl<S: Simd, const RATE: usize, const SECRET: bool> Operation<S> for Read<'_, RATE, SECRET> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        if S::U64_LANES == 1 && !SECRET {
            self.squeeze.read_with::<S, true>(simd, self.output);
        } else {
            self.squeeze.read_with::<S, false>(simd, self.output);
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        self.squeeze.read_with::<S, true>(simd, self.output);
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        self.squeeze.read_with::<S, false>(simd, self.output);
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        self.squeeze.read_with::<S, true>(simd, self.output);
    }
}

impl<const RATE: usize, const SECRET: bool> Squeeze<RATE, SECRET> {
    /// Fills `output` from the current position in the SHAKE stream.
    pub fn read(&mut self, output: &mut [u8]) {
        if output.len() <= RATE - self.squeezed {
            copy_bytes(&self.state, self.squeezed, output);
            self.squeezed += output.len();
            return;
        }
        dispatch(Read {
            squeeze: self,
            output,
        });
    }

    /// Fills `output` on the caller's SIMD backend.
    #[inline]
    pub fn squeeze<S: Simd>(&mut self, simd: S, output: &mut [u8]) {
        simd.execute(Read {
            squeeze: self,
            output,
        });
    }

    #[inline(always)]
    fn read_with<S: Simd, const VECTORS: bool>(&mut self, simd: S, mut output: &mut [u8]) {
        while !output.is_empty() {
            if self.squeezed == RATE {
                if VECTORS {
                    Permute(&mut self.state).vectors(simd);
                } else {
                    permute(&mut self.state);
                }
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
///
/// If `SECRET`, no permutation leaves a copy of the state in a buffer.
pub struct Sha3<'a, const N: usize, const SECRET: bool = false> {
    /// Input slices in message order.
    pub parts: &'a [&'a [u8]],
    /// Receives 32 bytes for SHA3-256 or 64 bytes for SHA3-512.
    pub output: &'a mut [u8; N],
}

impl<const N: usize, const SECRET: bool> Sha3<'_, N, SECRET> {
    #[inline(always)]
    fn hash<S: Simd, const RATE: usize>(self, simd: S) {
        let mut state = Shake::<RATE, SECRET>::empty();
        for part in self.parts {
            state.absorb(simd, part);
        }
        state.digest(
            SHA3_SUFFIX,
            self.output,
            #[inline(always)]
            |a| {
                if S::U64_LANES == 1 && SECRET {
                    permute(a);
                } else {
                    simd.execute(Permute(a));
                }
            },
        );
    }
}

impl<S: Simd, const SECRET: bool> Operation<S> for Sha3<'_, 32, SECRET> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.hash::<S, 136>(simd);
    }
}

impl<S: Simd, const SECRET: bool> Operation<S> for Sha3<'_, 64, SECRET> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.hash::<S, 72>(simd);
    }
}

/// Computes SHA3-256 over the concatenation of `parts`.
pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut output = [0; 32];
    dispatch(Sha3::<_, false> {
        parts,
        output: &mut output,
    });
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::{check_consistent, test_dispatch};
    use core::array;
    use sha3::digest::{Digest as _, ExtendableOutput as _, Update as _, XofReader as _};

    #[test]
    fn domain_padding_and_stream_boundaries() {
        // Cover word boundaries and the different rates used by SHA3 and SHAKE.
        let input = array::from_fn::<_, 337, _>(|i| i as u8);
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
            dispatch(Sha3::<_, false> {
                parts,
                output: &mut digest,
            });
            assert_eq!(digest[..], sha3::Sha3_512::digest(bytes)[..]);

            // A secret message takes another path on the scalar backend.
            let mut digest = [0; 64];
            test_dispatch(Sha3::<_, true> {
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

    struct ShakeStreamOp<'a, const RATE: usize, const OUT: usize> {
        input: &'a [u8],
        write_chunks: &'a [usize],
        read_chunks: &'a [usize],
    }

    impl<S: Simd, const RATE: usize, const OUT: usize> Operation<S> for ShakeStreamOp<'_, RATE, OUT> {
        type Output = ([u8; OUT], [u8; OUT]);

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let mut contiguous = Shake::<RATE>::new();
            contiguous.absorb(simd, self.input);
            let mut reader = contiguous.finish();
            let mut full = [0; OUT];
            reader.squeeze(simd, &mut full);

            // Both kinds of state compute the same function.
            let mut split = Shake::<RATE, true>::with_secrecy();
            let mut rest = self.input;
            for &chunk in self.write_chunks {
                let (part, tail) = rest.split_at(chunk.min(rest.len()));
                split.absorb(simd, part);
                rest = tail;
            }
            if !rest.is_empty() {
                split.absorb(simd, rest);
            }
            let mut reader = split.finish();
            let mut pieced = [0; OUT];
            let mut dst = &mut pieced[..];
            for &chunk in self.read_chunks {
                let (part, tail) = dst.split_at_mut(chunk.min(dst.len()));
                reader.squeeze(simd, part);
                dst = tail;
            }
            if !dst.is_empty() {
                reader.squeeze(simd, dst);
            }
            (full, pieced)
        }
    }

    fn check_shake_boundaries<const RATE: usize, const OUT: usize>(
        reference: impl Fn(&[u8], &mut [u8; OUT]),
    ) {
        let input = array::from_fn::<_, 345, _>(|i| (i.wrapping_mul(37) ^ (i >> 2)) as u8);
        let read_chunks = [0, 7, RATE - 8, 1, 0, 1, RATE + 5, 0, 3];
        let write_patterns: &[&[usize]] = &[
            &[0, RATE - 1, 0, 1, 0, 1, 0, RATE - 1, 1, 0],
            &[0, 8, 0, 8, RATE - 16, 0, RATE, 0, 1],
            &[0, RATE, 0, RATE, 0],
        ];
        for len in [
            0,
            1,
            7,
            8,
            RATE - 1,
            RATE,
            RATE + 1,
            2 * RATE - 1,
            2 * RATE,
            2 * RATE + 1,
        ] {
            let bytes = &input[..len];
            let mut expected = [0; OUT];
            reference(bytes, &mut expected);

            for &write_chunks in write_patterns {
                let op = || ShakeStreamOp::<RATE, OUT> {
                    input: bytes,
                    write_chunks,
                    read_chunks: &read_chunks,
                };
                check_consistent(op);
                let (full, pieced) = dispatch(op());
                assert_eq!(full, expected);
                assert_eq!(pieced, expected);

                // Exercise the buffered fast paths in Shake::update and Squeeze::read.
                let mut split = Shake::<RATE>::new();
                let mut rest = bytes;
                for &chunk in write_chunks {
                    let (part, tail) = rest.split_at(chunk.min(rest.len()));
                    split.update(part);
                    rest = tail;
                }
                if !rest.is_empty() {
                    split.update(rest);
                }
                let mut reader = split.finish();
                let mut got = [0; OUT];
                let mut dst = &mut got[..];
                for &chunk in &read_chunks {
                    let (part, tail) = dst.split_at_mut(chunk.min(dst.len()));
                    reader.read(part);
                    dst = tail;
                }
                if !dst.is_empty() {
                    reader.read(dst);
                }
                assert_eq!(got, expected);
            }
        }
    }

    #[test]
    fn shake_stream_boundaries_consistent_across_profiles() {
        check_shake_boundaries::<SHAKE128, { 2 * SHAKE128 + 9 }>(|bytes, out| {
            let mut reference = sha3::Shake128::default();
            reference.update(bytes);
            reference.finalize_xof().read(out);
        });
        check_shake_boundaries::<SHAKE256, { 2 * SHAKE256 + 9 }>(|bytes, out| {
            let mut reference = sha3::Shake256::default();
            reference.update(bytes);
            reference.finalize_xof().read(out);
        });
    }
}
