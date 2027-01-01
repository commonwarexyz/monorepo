//! Single-state SHA-3 and SHAKE operations.

use super::permutation::{WORDS, permute};
use commonware_simd::{Neon, Operation, Simd, X86V4C, dispatch};
use zeroize::{Zeroize, ZeroizeOnDrop, optimization_barrier};

/// SHAKE128 rate in bytes.
pub const SHAKE128: usize = 168;

/// SHAKE256 rate in bytes.
pub const SHAKE256: usize = 136;

/// The two SHA-3 suffix bits followed by the first padding bit.
pub(super) const SHA3_SUFFIX: u8 = 0x06;

/// The four SHAKE suffix bits followed by the first padding bit.
const SHAKE_SUFFIX: u8 = 0x1f;

/// Permutes a single state using the caller's SIMD profile.
///
/// `simd.execute(Permute(&mut state))` keeps the backend of an enclosing operation.
/// Use [dispatch] at an entry point without a backend.
pub struct Permute<'a>(pub &'a mut [u64; WORDS]);

impl<S: Simd> Operation<S> for Permute<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, _: S) {
        permute(self.0);
    }

    // AVX-512 can use ternary logic and single-instruction rotates even for one state.
    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        super::permutation::permute_narrow(simd, self.0, None);
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        // Reuse the 136-byte absorb kernel for padding and squeezing at every rate.
        super::permutation::arm_blocks::<S, SHAKE256>(simd, self.0, &[]);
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

/// A Keccak state that absorbs a message at rate `RATE` and then squeezes its output.
///
/// Public hashing uses this type, so it has no destructor. The owner of a secret message wipes it,
/// for example with [WipeOnDrop](commonware_cryptography::secret::WipeOnDrop). [Shake] wipes
/// itself.
///
/// ```
/// use commonware_cryptography_keccak::{SHAKE256, Shake, Sponge};
///
/// let mut sponge = Sponge::<SHAKE256>::new();
/// sponge.update(b"message");
/// let mut output = [0; 32];
/// sponge.finish().read(&mut output);
///
/// let mut shake = Shake::<SHAKE256>::new();
/// shake.update(b"message");
/// let mut expected = [0; 32];
/// shake.finish().read(&mut expected);
/// assert_eq!(output, expected);
/// ```
///
/// A sponge takes input until [Self::finish]. After that, more input or another finish panics until
/// [Self::new] or [Zeroize] starts over:
///
/// ```should_panic
/// # use commonware_cryptography_keccak::{SHAKE256, Sponge};
/// let mut sponge = Sponge::<SHAKE256>::new();
/// sponge.finish();
/// sponge.update(b"late");
/// ```
///
/// `RATE` must be a positive multiple of eight and at most [SHAKE128]. Any other rate does not
/// compile:
///
/// ```compile_fail,E0080
/// # use commonware_cryptography_keccak::Sponge;
/// Sponge::<0>::new();
/// ```
///
/// ```compile_fail,E0080
/// # use commonware_cryptography_keccak::Sponge;
/// Sponge::<9>::default();
/// ```
///
/// ```compile_fail,E0080
/// # use commonware_cryptography_keccak::Sponge;
/// Sponge::<176>::new();
/// ```
#[derive(Clone)]
pub struct Sponge<const RATE: usize> {
    /// Keccak state after XORing the buffered input into the rate portion.
    pub(super) state: [u64; WORDS],

    /// Number of bytes absorbed since the last permutation, below `RATE`. It is `RATE` once
    /// [Self::finish] has padded the input.
    absorbed: usize,
}

impl<const RATE: usize> Zeroize for Sponge<RATE> {
    fn zeroize(&mut self) {
        *self = Self::new();
        optimization_barrier(self);
    }
}

impl<const RATE: usize> Sponge<RATE> {
    /// Starts a computation with no input.
    pub const fn new() -> Self {
        const { assert!(RATE != 0 && RATE.is_multiple_of(8) && RATE <= SHAKE128) };
        Self {
            state: [0; WORDS],
            absorbed: 0,
        }
    }

    /// Absorbs another part of the input.
    ///
    /// # Panics
    ///
    /// Panics after [Self::finish].
    pub fn update(&mut self, input: &[u8]) {
        self.assert_open();
        self.update_open(input);
    }

    /// Works like [Self::update] for a sponge that is known to be unfinished.
    pub(super) fn update_open(&mut self, input: &[u8]) {
        if input.len() < RATE - self.absorbed {
            add_bytes(&mut self.state, self.absorbed, input);
            self.absorbed += input.len();
            return;
        }
        dispatch(Absorb {
            sponge: self,
            input,
        });
    }

    /// Absorbs another part of the input on the caller's SIMD backend.
    ///
    /// # Panics
    ///
    /// Panics after [Self::finish].
    #[inline]
    pub fn absorb<S: Simd>(&mut self, simd: S, input: &[u8]) {
        self.assert_open();
        self.absorb_open(simd, input);
    }

    /// Works like [Self::absorb] for a sponge that is known to be unfinished.
    #[inline]
    pub(super) fn absorb_open<S: Simd>(&mut self, simd: S, input: &[u8]) {
        simd.execute(Absorb {
            sponge: self,
            input,
        });
    }

    /// Absorbs through the next block boundary for batching with other states.
    ///
    /// Advances `input` past the absorbed bytes. If a block fills, the caller must
    /// permute the returned state exactly once before absorbing more or finishing.
    ///
    /// # Panics
    ///
    /// Panics after [Self::finish].
    #[inline]
    pub fn absorb_block(&mut self, input: &mut &[u8]) -> Option<&mut [u64; WORDS]> {
        self.assert_open();
        self.absorb_block_open(input)
    }

    /// Works like [Self::absorb_block] for a sponge that is known to be unfinished.
    #[inline]
    pub(super) fn absorb_block_open(&mut self, input: &mut &[u8]) -> Option<&mut [u64; WORDS]> {
        let (block, rest) = input.split_at(input.len().min(RATE - self.absorbed));
        add_bytes(&mut self.state, self.absorbed, block);
        self.absorbed += block.len();
        *input = rest;
        (self.absorbed == RATE).then(|| {
            self.absorbed = 0;
            &mut self.state
        })
    }

    /// Panics if [Self::finish] has padded the input.
    #[inline(always)]
    const fn assert_open(&self) {
        assert!(self.absorbed < RATE, "the sponge must not be finished");
    }

    /// Ends a SHAKE input and returns a reader of the output, which squeezes in the same state.
    ///
    /// The output cannot be read again once the reader is dropped.
    ///
    /// # Panics
    ///
    /// Panics if the input has ended before.
    #[inline]
    pub fn finish(&mut self) -> SpongeReader<'_, RATE> {
        const { assert!(RATE == SHAKE128 || RATE == SHAKE256) };
        self.assert_open();
        // Defer the permutation until the first read.
        self.pad_block(SHAKE_SUFFIX);
        self.absorbed = RATE;
        SpongeReader {
            state: &mut self.state,
            squeezed: RATE,
        }
    }

    /// The final padding bit can share a byte with the suffix.
    pub(super) fn pad_block(&mut self, suffix: u8) {
        add_few_bytes(&mut self.state, self.absorbed, &[suffix]);
        add_few_bytes(&mut self.state, RATE - 1, &[0x80]);
    }

    /// Pads the state in place and writes the digest from the first output block.
    /// SHA-3 reserves twice the digest length as capacity (FIPS 202, Section 6.1).
    #[inline(always)]
    pub(super) fn digest<const N: usize>(
        &mut self,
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

impl<const RATE: usize> Default for Sponge<RATE> {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads the SHAKE output of a [Sponge] in blocks of `RATE` bytes.
pub struct SpongeReader<'a, const RATE: usize> {
    /// Keccak state whose rate portion contains the current output block.
    state: &'a mut [u64; WORDS],

    /// Number of bytes returned since the last permutation, as in [Squeeze].
    squeezed: usize,
}

impl<const RATE: usize> SpongeReader<'_, RATE> {
    /// Fills `output` from the current position in the SHAKE stream.
    pub fn read(&mut self, output: &mut [u8]) {
        Read::<RATE> {
            state: self.state,
            squeezed: &mut self.squeezed,
            output,
        }
        .dispatch();
    }

    /// Fills `output` on the caller's SIMD backend.
    #[inline]
    pub fn squeeze<S: Simd>(&mut self, simd: S, output: &mut [u8]) {
        simd.execute(Read::<RATE> {
            state: self.state,
            squeezed: &mut self.squeezed,
            output,
        });
    }
}

/// Absorbs a message at rate [SHAKE128] or [SHAKE256] and clears the state on drop.
#[derive(Clone)]
pub struct Shake<const RATE: usize>(Sponge<RATE>);

impl<const RATE: usize> Drop for Shake<RATE> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<const RATE: usize> ZeroizeOnDrop for Shake<RATE> {}

impl<const RATE: usize> Shake<RATE> {
    /// Starts a computation with no input. Only the two FIPS 202 rates are supported.
    pub const fn new() -> Self {
        const { assert!(RATE == SHAKE128 || RATE == SHAKE256) };
        Self(Sponge::new())
    }

    /// Absorbs another part of the input.
    #[inline]
    pub fn update(&mut self, input: &[u8]) {
        self.0.update_open(input);
    }

    /// Absorbs another part of the input on the caller's SIMD backend.
    #[inline]
    pub fn absorb<S: Simd>(&mut self, simd: S, input: &[u8]) {
        self.0.absorb_open(simd, input);
    }

    /// Absorbs through the next block boundary for batching with other states.
    ///
    /// Advances `input` past the absorbed bytes. If a block fills, the caller must
    /// permute the returned state exactly once before absorbing more or finishing.
    #[inline]
    pub fn absorb_block(&mut self, input: &mut &[u8]) -> Option<&mut [u64; WORDS]> {
        self.0.absorb_block_open(input)
    }

    /// Ends the input and returns the state that squeezes the output.
    #[inline]
    pub fn finish(mut self) -> Squeeze<RATE> {
        let mut squeeze = Squeeze::empty();
        self.finish_in(&mut squeeze);
        squeeze
    }

    /// Works like [Self::finish] and writes the state to the place where its owner keeps it.
    #[inline]
    pub(super) fn finish_in(&mut self, squeeze: &mut Squeeze<RATE>) {
        // Defer the permutation until the first read.
        self.0.pad_block(SHAKE_SUFFIX);
        squeeze.state = self.0.state;
        squeeze.squeezed = RATE;
    }
}

impl<const RATE: usize> Default for Shake<RATE> {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads SHAKE output in blocks of `RATE` bytes and clears the state on drop.
pub struct Squeeze<const RATE: usize> {
    /// Keccak state whose rate portion contains the current output block.
    state: [u64; WORDS],

    /// Number of bytes returned since the last permutation. At `RATE`, the next read
    /// that requests bytes starts with a permutation.
    squeezed: usize,
}

impl<const RATE: usize> Drop for Squeeze<RATE> {
    fn drop(&mut self) {
        self.state = [0; WORDS];
        optimization_barrier(&self.state);
    }
}

impl<const RATE: usize> ZeroizeOnDrop for Squeeze<RATE> {}

struct Absorb<'a, const RATE: usize> {
    sponge: &'a mut Sponge<RATE>,
    input: &'a [u8],
}

impl<S: Simd, const RATE: usize> Operation<S> for Absorb<'_, RATE> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let Self { sponge, mut input } = self;

        // Complete any block left by the preceding input.
        if sponge.absorbed != 0 {
            let Some(state) = sponge.absorb_block_open(&mut input) else {
                return;
            };
            simd.execute(Permute(state));
        }

        // Keep the state in the backend's preferred layout across complete blocks.
        let (blocks, rest) = input.as_chunks::<RATE>();
        if !blocks.is_empty() {
            simd.execute(AbsorbBlocks {
                state: &mut sponge.state,
                blocks,
            });
        }

        // A partial block stays open for more input or padding.
        add_bytes(&mut sponge.state, 0, rest);
        sponge.absorbed = rest.len();
    }
}

struct AbsorbBlocks<'a, const RATE: usize> {
    state: &'a mut [u64; WORDS],
    blocks: &'a [[u8; RATE]],
}

impl<S: Simd, const RATE: usize> Operation<S> for AbsorbBlocks<'_, RATE> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        for block in self.blocks {
            for (word, bytes) in self.state.iter_mut().zip(block.as_chunks::<8>().0) {
                *word ^= u64::from_le_bytes(*bytes);
            }
            simd.execute(Permute(self.state));
        }
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        super::permutation::arm_blocks(simd, self.state, self.blocks);
    }
}

struct Read<'a, const RATE: usize> {
    state: &'a mut [u64; WORDS],
    squeezed: &'a mut usize,
    output: &'a mut [u8],
}

impl<const RATE: usize> Read<'_, RATE> {
    /// Copies from the current block if it holds enough, and enters a SIMD backend otherwise.
    fn dispatch(self) {
        if self.output.len() <= RATE - *self.squeezed {
            copy_bytes(self.state, *self.squeezed, self.output);
            *self.squeezed += self.output.len();
            return;
        }
        dispatch(self);
    }
}

impl<S: Simd, const RATE: usize> Operation<S> for Read<'_, RATE> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let Self {
            state,
            squeezed,
            mut output,
        } = self;
        while !output.is_empty() {
            if *squeezed == RATE {
                simd.execute(Permute(state));
                *squeezed = 0;
            }
            let (block, rest) = output.split_at_mut(output.len().min(RATE - *squeezed));
            copy_bytes(state, *squeezed, block);
            *squeezed += block.len();
            output = rest;
        }
    }
}

impl<const RATE: usize> Squeeze<RATE> {
    /// Returns a state that [Shake::finish_in] fills.
    pub(super) const fn empty() -> Self {
        Self {
            state: [0; WORDS],
            squeezed: RATE,
        }
    }

    /// Fills `output` from the current position in the SHAKE stream.
    pub fn read(&mut self, output: &mut [u8]) {
        Read::<RATE> {
            state: &mut self.state,
            squeezed: &mut self.squeezed,
            output,
        }
        .dispatch();
    }

    /// Fills `output` on the caller's SIMD backend.
    #[inline]
    pub fn squeeze<S: Simd>(&mut self, simd: S, output: &mut [u8]) {
        simd.execute(Read::<RATE> {
            state: &mut self.state,
            squeezed: &mut self.squeezed,
            output,
        });
    }
}

/// Writes the SHAKE256 output for the concatenation of `parts`.
pub fn shake256(parts: &[&[u8]], output: &mut [u8]) {
    let mut shake = Shake::<SHAKE256>::new();
    for part in parts {
        shake.update(part);
    }
    let mut squeeze = Squeeze::empty();
    shake.finish_in(&mut squeeze);
    squeeze.read(output);
}

/// Hashes `parts` in a state that the caller owns.
#[inline(always)]
fn hash_in<S: Simd, const RATE: usize, const N: usize>(
    simd: S,
    sponge: &mut Sponge<RATE>,
    parts: &[&[u8]],
    output: &mut [u8; N],
) {
    for part in parts {
        sponge.absorb_open(simd, part);
    }
    sponge.digest(
        SHA3_SUFFIX,
        output,
        #[inline(always)]
        |a| simd.execute(Permute(a)),
    );
}

/// Computes SHA3-256 or SHA3-512 over the concatenation of `parts` on the
/// caller's SIMD backend. The output length selects the function.
///
/// This clears the state on return and on unwind, so the message can be secret.
pub struct Sha3<'a, const N: usize> {
    /// Input slices in message order.
    pub parts: &'a [&'a [u8]],
    /// Receives 32 bytes for SHA3-256 or 64 bytes for SHA3-512.
    pub output: &'a mut [u8; N],
}

impl<const N: usize> Sha3<'_, N> {
    #[inline(always)]
    fn hash<S: Simd, const RATE: usize>(self, simd: S) {
        let mut shake = Shake::<RATE>(Sponge::new());
        hash_in(simd, &mut shake.0, self.parts, self.output);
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

/// Computes SHA3-256 over the concatenation of public `parts` on the caller's SIMD backend.
///
/// This does not clear the state. Use [Sha3] for a secret message.
pub struct PublicSha3<'a> {
    /// Input slices in message order.
    pub parts: &'a [&'a [u8]],
    /// Receives the digest.
    pub output: &'a mut [u8; 32],
}

impl<S: Simd> Operation<S> for PublicSha3<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        hash_in(
            simd,
            &mut Sponge::<SHAKE256>::new(),
            self.parts,
            self.output,
        );
    }
}

/// Computes SHA3-256 over the concatenation of `parts`, which are public. Use [Sha3] for a secret
/// message.
pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut output = [0; 32];
    dispatch(PublicSha3 {
        parts,
        output: &mut output,
    });
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::{
        check_consistent,
        emulated::{EmulatedNeon, EmulatedScalar},
    };
    use core::{array, mem::MaybeUninit};
    use sha3::digest::{Digest as _, ExtendableOutput as _, Update as _, XofReader as _};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// Drops a value and returns the state that it leaves in its place.
    ///
    /// # Safety
    ///
    /// `state` must return the address of a field of the value that it gets a pointer to. The field
    /// must stay initialized when the value is dropped.
    unsafe fn dropped<T>(
        value: T,
        state: impl FnOnce(*const T) -> *const [u64; WORDS],
    ) -> [u64; WORDS] {
        let mut slot = MaybeUninit::new(value);
        // SAFETY: The slot holds an initialized value. This is its only drop.
        unsafe { slot.assume_init_drop() };
        // SAFETY: The slot still owns the storage. The caller returns a field of it that is
        // initialized.
        unsafe { state(slot.as_ptr()).read() }
    }

    #[commonware_macros::test_group("miri")]
    #[test]
    fn drop_clears_the_state() {
        let mut shake = Shake::<SHAKE256>::new();
        shake.update(b"secret");
        assert_ne!(shake.0.state, [0; WORDS]);
        let mut squeeze = shake.clone().finish();
        squeeze.read(&mut [0; 7]);
        assert_ne!(squeeze.state, [0; WORDS]);

        // SAFETY: The closure returns the address of the state. The destructor writes zeros to it and
        // the array has no destructor of its own, so it stays initialized.
        let shake = unsafe { dropped(shake, |shake| &raw const (*shake).0.state) };
        assert_eq!(shake, [0; WORDS]);
        // SAFETY: As above.
        let squeeze = unsafe { dropped(squeeze, |squeeze| &raw const (*squeeze).state) };
        assert_eq!(squeeze, [0; WORDS]);
    }

    /// Checks that every use of a finished sponge panics and leaves the state alone, for a reader
    /// that is never read and for one that stops inside a block.
    #[test]
    fn finished_sponge_rejects_input() {
        type Use = fn(&mut Sponge<SHAKE256>);
        let uses: [Use; 6] = [
            |sponge| sponge.update(&[]),
            |sponge| sponge.update(&[1]),
            |sponge| sponge.update(&[1; 2 * SHAKE256]),
            |sponge| sponge.absorb(EmulatedScalar, &[1]),
            |sponge| {
                sponge.absorb_block(&mut &[1u8; 8][..]);
            },
            |sponge| {
                sponge.finish();
            },
        ];
        for read in [0, 7, SHAKE256, SHAKE256 + 7] {
            let mut sponge = Sponge::<SHAKE256>::new();
            sponge.update(b"message");
            sponge.finish().read(&mut vec![0; read]);
            let state = sponge.state;
            for run in uses {
                assert!(catch_unwind(AssertUnwindSafe(|| run(&mut sponge))).is_err());
                assert_eq!(sponge.state, state);
            }

            // Zeroizing starts a new computation.
            sponge.zeroize();
            sponge.update(b"message");
            let [mut output, mut expected] = [[0; 32]; 2];
            sponge.finish().read(&mut output);
            shake256(&[b"message"], &mut expected);
            assert_eq!(output, expected);
        }
    }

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

            // Compare a contiguous message and its multipart form on the same backend.
            for message in [&[bytes][..], parts] {
                let mut digest = [0; 32];
                EmulatedNeon.execute(Sha3 {
                    parts: message,
                    output: &mut digest,
                });
                assert_eq!(digest, expected);
                let mut digest = [0; 32];
                EmulatedNeon.execute(PublicSha3 {
                    parts: message,
                    output: &mut digest,
                });
                assert_eq!(digest, expected);
            }

            // SHA3-512 absorbs the same parts at a different rate.
            let expected = sha3::Sha3_512::digest(bytes);
            let mut digest = [0; 64];
            dispatch(Sha3 {
                parts,
                output: &mut digest,
            });
            assert_eq!(digest[..], expected[..]);
            let mut digest = [0; 64];
            EmulatedNeon.execute(Sha3 {
                parts,
                output: &mut digest,
            });
            assert_eq!(digest[..], expected[..]);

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

            let mut split = Shake::<RATE>::new();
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
