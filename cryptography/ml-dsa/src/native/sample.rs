//! Expansion of seeds into the matrix, the private vectors, the masks, and the challenges of ML-DSA
//! (FIPS 204, Section 7.3).
//!
//! The matrix and the vectors each expand one SHAKE stream per polynomial, and the streams run side
//! by side. Armv9 keeps matrix streams in groups of three between blocks.
//!
//! # Rejection
//!
//! A coefficient of the matrix is uniform below `q`, and a coefficient of a private vector is
//! uniform between `-eta` and `eta`. The size of neither range is a power of two. A kernel
//! therefore reads candidates from a stream, of 23 bits for the matrix and of 4 bits for a private
//! vector, keeps the ones inside the range, and squeezes blocks until it has 256. A mask needs no
//! rejection: the size of its range is a power of two, and a fixed number of blocks encodes its
//! coefficients.
use super::{
    encode,
    field::Q,
    keccak::{Batch, HashState, SHAKE128, SHAKE256, STREAMS, Sponge},
    params::Parameters,
    poly::{MAX_LANES, N, Poly},
};
use commonware_cryptography_keccak::{self as keccak, WORDS};
use commonware_simd::{ArmV9, Neon, Operation, Simd, X86V4C};

/// Length in bytes of the whole blocks of SHAKE256 that hold the 576 or 640 bytes of an encoded
/// mask polynomial.
pub const MASK_BYTES: usize = 5 * SHAKE256;

/// Reads a 23-bit candidate from every three bytes of a block of SHAKE128 and writes the candidates
/// below `q` to `coefficients`, until the block ends or `coefficients` is full. Returns how many
/// candidates it wrote (the loop of FIPS 204, Algorithm 30).
///
/// The operation may overwrite coefficients after the ones it wrote.
struct RejectUniform<'a> {
    block: &'a [u8; SHAKE128],
    coefficients: &'a mut [u32],
}

impl RejectUniform<'_> {
    /// The top bit of a lane, which marks a candidate to keep.
    const KEEP: u32 = 1 << 31;

    /// The four loads that cover the 56 candidates of a block. Each entry holds the byte of the
    /// block where the load starts, the lane of the loaded vector where its candidates start, and
    /// [Self::KEEP] in the lane of each candidate that no earlier load tested.
    ///
    /// A load reads 64 bytes and tests sixteen candidates, which take 48 of the bytes. The last
    /// load reads the last 64 bytes of the block and tests the last sixteen candidates, the first
    /// eight of which the load before it tested too.
    const VECTORS: [(usize, u32, [u32; 16]); 4] = {
        let mut second_half = [0; 16];
        let mut lane = 8;
        while lane < 16 {
            second_half[lane] = Self::KEEP;
            lane += 1;
        }
        [
            (0, 0, [Self::KEEP; 16]),
            (48, 0, [Self::KEEP; 16]),
            (96, 0, [Self::KEEP; 16]),
            (104, 4, second_half),
        ]
    };

    /// The lanes of a loaded vector that hold the candidates of each 128-bit group. Group `g` of
    /// four candidates starts at byte `12 * g`, which is lane `3 * g`. A group holds twelve bytes,
    /// so [Self::SPREAD] never reads its fourth lane. The index of that lane is 16 in the last
    /// load, where it wraps to lane 0 and does no harm.
    const GROUPS: [u32; 16] = [0, 1, 2, 3, 3, 4, 5, 6, 6, 7, 8, 9, 9, 10, 11, 12];

    /// Byte indices that widen each of the four candidates of a 128-bit group from three bytes to a
    /// lane. The four groups of a vector use the same indices. An index with its top bit set gives
    /// a zero byte.
    const SPREAD: [u8; 64] = {
        let group = [0, 1, 2, 0x80, 3, 4, 5, 0x80, 6, 7, 8, 0x80, 9, 10, 11, 0x80];
        let mut spread = [0; 64];
        let mut byte = 0;
        while byte < 64 {
            spread[byte] = group[byte % 16];
            byte += 1;
        }
        spread
    };

    /// NEON byte indices for four three-byte candidates. An index of 16 supplies the zero high byte
    /// of each 32-bit lane.
    const WIDEN: [u8; 16] = [0, 1, 2, 16, 3, 4, 5, 16, 6, 7, 8, 16, 9, 10, 11, 16];

    /// [Self::WIDEN] shifted by four bytes so the final 16-byte load ends at the block boundary.
    const WIDEN_LAST: [u8; 16] = [4, 5, 6, 16, 7, 8, 9, 16, 10, 11, 12, 16, 13, 14, 15, 16];

    /// Continues at candidate `start` after keeping `accepted` values from the prefix.
    fn scalar(self, start: usize, mut accepted: usize) -> usize {
        for bytes in &self.block.as_chunks::<3>().0[start..] {
            if accepted == self.coefficients.len() {
                break;
            }

            // Write every candidate and step past the ones to keep, which costs less than a branch
            // on each comparison.
            let candidate = u32::from_le_bytes([bytes[0], bytes[1], bytes[2] & 0x7f, 0]);
            self.coefficients[accepted] = candidate;
            accepted += usize::from(candidate < Q);
        }
        accepted
    }
}

impl<S: Simd> Operation<S> for RejectUniform<'_> {
    type Output = usize;

    fn portable(self, _: S) -> usize {
        self.scalar(0, 0)
    }

    /// Tests sixteen candidates at a time and packs the ones to keep with one instruction.
    #[inline(always)]
    fn x86_v4c(self, simd: S) -> usize
    where
        S: X86V4C,
    {
        let groups = simd.u32_load(&Self::GROUPS);
        let spread = simd.u8_load(&Self::SPREAD);
        let mut accepted = 0;
        for (offset, first_word, untested) in &Self::VECTORS {
            if accepted == self.coefficients.len() {
                break;
            }

            // Move the twelve bytes of every four candidates into a 128-bit group of their own.
            // Widen each candidate from three bytes to a lane, and clear bit 23, which is not part
            // of a candidate.
            let bytes = simd.u8_load(&self.block[*offset..]);
            let words = simd.u32_permute(
                simd.u8_as_u32(bytes),
                simd.u32_add(groups, simd.u32_splat(*first_word)),
            );
            let candidates = simd.u32_and(
                simd.u8_as_u32(simd.u8_shuffle128(simd.u32_as_u8(words), spread)),
                simd.u32_splat(0x7f_ffff),
            );

            // Subtracting `q` sets bit 31 of the difference for a candidate below `q`. `keep` has
            // no other bit set, so bit `4i + 3` of `top_bits` marks candidate `i` to keep.
            let below = simd.u32_sub(candidates, simd.u32_splat(Q));
            let keep = simd.u32_and(below, simd.u32_load(untested));
            let kept = simd.u32_compress(candidates, keep);
            let top_bits = simd.u8_movemask(simd.u32_as_u8(keep));

            // Add each half-byte's top bit to its neighbor so each byte holds 0..=2, then sum the
            // eight bytes into the top byte. x86v4c does not enable POPCNT, so this takes fewer
            // instructions than `count_ones`.
            let pairs = ((top_bits >> 3) + (top_bits >> 7)) & 0x0f0f_0f0f_0f0f_0f0f;
            let count = (pairs.wrapping_mul(0x0101_0101_0101_0101) >> 56) as usize;

            accepted += write(simd, kept, count, &mut self.coefficients[accepted..]);
        }
        accepted
    }

    /// Store the candidates in order and check their maximum once. Only the public matrix input
    /// determines whether the prefix needs compaction.
    #[inline(always)]
    fn neon(self, simd: S) -> usize
    where
        S: Neon,
    {
        const { assert!(S::U32_LANES == 4) };

        // Each 16-byte load supplies twelve candidate bytes. Back up the final
        // load so it ends at the block boundary.
        let widen = simd.u8_load(&Self::WIDEN);
        #[inline(always)]
        fn store<S: Neon>(
            simd: S,
            input: &[u8],
            indices: S::U8,
            output: &mut [u32],
            maximum: &mut S::U32,
        ) {
            let bytes = simd.u8_table(simd.u8_load(input));
            let words = simd.u8_as_u32(simd.u8_table_lookup(bytes, indices));
            let candidates = simd.u32_and(words, simd.u32_splat(0x7f_ffff));
            *maximum = simd.u32_max(*maximum, candidates);
            simd.u32_store(candidates, output);
        }

        let mut maximum = simd.u32_splat(0);

        /// Number of three-byte candidates in one SHAKE128 block.
        const FULL: usize = SHAKE128 / 3;

        /// Coefficients still needed if all candidates in the first four blocks were accepted.
        const LAST: usize = N % FULL;

        // Both prefix lengths fill complete groups of four lanes. A shorter output needs the scalar
        // path.
        let n = if let Some(out) = self.coefficients.first_chunk_mut::<FULL>() {
            let (last, rest) = out.as_chunks_mut::<4>().0.split_last_mut().unwrap();
            for (i, output) in rest.iter_mut().enumerate() {
                store(simd, &self.block[i * 12..], widen, output, &mut maximum);
            }
            store(
                simd,
                &self.block[SHAKE128 - 16..],
                simd.u8_load(&Self::WIDEN_LAST),
                last,
                &mut maximum,
            );
            FULL
        } else if let Some(out) = self.coefficients.first_chunk_mut::<LAST>() {
            for (i, output) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                store(simd, &self.block[i * 12..], widen, output, &mut maximum);
            }
            LAST
        } else {
            return self.scalar(0, 0);
        };

        // Compact the decoded prefix only if it contained a rejection.
        let difference = simd.u32_sub(simd.u32_splat(Q - 1), maximum);
        let rejected = simd.u8_any(simd.u32_as_u8(simd.u32_shr::<31>(difference)));
        if !rejected {
            return self.scalar(n, n);
        }
        let mut accepted = 0;
        for i in 0..n {
            let word = self.coefficients[i];
            self.coefficients[accepted] = word;
            accepted += usize::from(word < Q);
        }
        self.scalar(n, accepted)
    }
}

/// Writes as many of the first `count` lanes as fit and returns that number. A full vector store
/// can also modify the unused tail.
#[inline(always)]
fn write<S: Simd>(simd: S, kept: S::U32, count: usize, coefficients: &mut [u32]) -> usize {
    // Store the whole vector where there is room for it.
    if coefficients.len() >= S::U32_LANES {
        simd.u32_store(kept, coefficients);
        count
    } else {
        let mut lanes = [0; MAX_LANES];
        simd.u32_store(kept, &mut lanes);
        let count = coefficients.len().min(count);
        coefficients[..count].copy_from_slice(&lanes[..count]);
        count
    }
}

/// Keeps the half bytes below the rejection limit of FIPS 204, Algorithm 31.
/// Returns the number kept. A rejected candidate can overwrite the next free
/// slot. Only rejection affects the write positions and stopping point.
fn reject_bounded<P: Parameters>(mut bytes: &[u8], coefficients: &mut [u32]) -> usize {
    let limit = if P::ETA == 2 { 15 } else { 9 };
    let mut accepted = 0;

    // Allow room for all eight candidates. Each rejection leaves the next output position available
    // for the following candidate.
    while coefficients.len() - accepted >= 8 {
        let Some((chunk, rest)) = bytes.split_first_chunk::<4>() else {
            break;
        };
        let out = &mut coefficients[accepted..][..8];
        let mut n = 0;
        for byte in chunk {
            let lo = u32::from(byte & 15);
            let hi = u32::from(byte >> 4);
            out[n] = lo;
            n += usize::from(lo < limit);
            out[n] = hi;
            n += usize::from(hi < limit);
        }
        accepted += n;
        bytes = rest;
    }

    // Stop exactly at the end of the polynomial or the input block.
    for byte in bytes {
        for half_byte in [u32::from(byte & 15), u32::from(byte >> 4)] {
            if accepted == coefficients.len() {
                return accepted;
            }
            coefficients[accepted] = half_byte;
            accepted += usize::from(half_byte < limit);
        }
    }
    accepted
}

/// Number of private polynomials to sample together. On Armv9 a single
/// triple can stop as soon as its own three rejection samplers finish.
struct BatchWidth;

impl<S: Simd> Operation<S> for BatchWidth {
    type Output = usize;

    fn portable(self, _: S) -> usize {
        STREAMS
    }

    fn arm_v9(self, _: S) -> usize
    where
        S: ArmV9,
    {
        // Each permutation advances two vector lanes and one scalar state.
        S::U64_LANES + 1
    }
}

/// A SHAKE256 state and the input left to absorb alongside matrix expansion.
pub type Alongside<'a, 'b> = (&'a mut Sponge<SHAKE256>, &'a mut &'b [u8]);

/// Fills each of at most [STREAMS] polynomials from its own stream of `batch`, with the candidates
/// that `reject` keeps of each block.
///
/// `blocks` receives the output of the streams. The output is secret when the seed is, and the
/// caller then zeroizes `batch` and `blocks`.
fn fill<S: Simd, const RATE: usize>(
    simd: S,
    batch: &mut Batch<RATE>,
    polys: &mut [Poly],
    blocks: &mut [[u8; RATE]],
    reject: impl Fn(S, &[u8; RATE], &mut [u32]) -> usize,
) {
    let mut filled = [0; STREAMS];
    while filled[..polys.len()].iter().any(|&filled| filled < N) {
        batch.squeeze(simd, blocks, 0);
        for ((poly, block), filled) in polys.iter_mut().zip(&*blocks).zip(&mut filled) {
            *filled += reject(simd, block, &mut poly.0[*filled..]);
        }
    }
}

/// Expands `rho` into the matrix `A`, in the domain of the NTT (FIPS 204, Algorithm 32).
///
/// Every value is below `q`. On Armv9 the spare scalar state can absorb a prefix
/// of `alongside`. The caller must absorb any remaining input on every backend.
pub fn expand_a<S: Simd, const L: usize>(
    simd: S,
    rho: &[u8; 32],
    rows: &mut [[Poly; L]],
    alongside: Option<Alongside<'_, '_>>,
) {
    simd.execute(Matrix {
        rho,
        rows,
        alongside,
    });
}

struct Matrix<'a, 'b, 'c, const L: usize> {
    rho: &'a [u8; 32],
    rows: &'a mut [[Poly; L]],
    alongside: Option<Alongside<'b, 'c>>,
}

impl<const L: usize> Matrix<'_, '_, '_, L> {
    /// Each matrix stream absorbs the column and then the row.
    const fn suffix(index: usize) -> [u8; 2] {
        [(index % L) as u8, (index / L) as u8]
    }
}

impl<S: Simd, const L: usize> Operation<S> for Matrix<'_, '_, '_, L> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let mut blocks = [[0; SHAKE128]; STREAMS];

        // Each group shares the matrix seed. The column and row identify an independent stream.
        for (group, polys) in self.rows.as_flattened_mut().chunks_mut(STREAMS).enumerate() {
            let mut suffixes = [[0; 2]; STREAMS];
            for (i, dst) in suffixes[..polys.len()].iter_mut().enumerate() {
                *dst = Self::suffix(group * STREAMS + i);
            }
            let mut batch = Batch::<SHAKE128>::new(self.rho, &suffixes[..polys.len()]);
            fill(
                simd,
                &mut batch,
                polys,
                &mut blocks,
                |simd, block, coefficients| {
                    simd.execute(RejectUniform {
                        block,
                        coefficients,
                    })
                },
            );
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        const { assert!(S::U64_LANES == 2) };
        let Self {
            rho,
            rows,
            mut alongside,
        } = self;

        // Each SHAKE128 input fits in its first block.
        //
        //   words   0..4          4                 5..20      20
        //   bytes   rho    column row 1f 00 ...       0     00 ... 80
        let mut prefix = [0; WORDS];
        for (word, bytes) in prefix.iter_mut().zip(rho.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*bytes);
        }
        prefix[SHAKE128 / 8 - 1] = 1 << 63;
        let suffix = |i| u64::from(u16::from_le_bytes(Self::suffix(i))) | (0x1f << 16);

        // A full public-key block can share a permutation with two matrix streams.
        //
        //                vector   scalar
        //   key block    A   A      H
        //   matrix only  A   A      A
        let mut pending = rows.as_flattened_mut();
        let mut first = 0;
        while !pending.is_empty() {
            let hashing = alongside
                .as_ref()
                .is_some_and(|(_, input)| input.len() >= SHAKE256);
            let count = pending.len().min(if hashing { 2 } else { 3 });
            let (polys, rest) = pending.split_at_mut(count);
            pending = rest;

            // A singleton uses only the scalar state. Otherwise the first two
            // polynomials occupy the vector and an optional third uses the scalar.
            let mut pair = [simd.u64_splat(0); WORDS];
            for (dst, &word) in pair.iter_mut().zip(&prefix) {
                *dst = simd.u64_splat(word);
            }
            pair[4] = simd.u64_load(&[suffix(first), suffix(first + 1)]);
            let mut third = prefix;
            third[4] = suffix(first + count - 1);
            first += count;

            // Keep each state in permutation order across successive output blocks.
            let mut filled = [0; 3];
            while filled[..count].iter().any(|&n| n < N) {
                match count {
                    1 => keccak::permute(&mut third),
                    2 => {
                        let next = alongside
                            .as_mut()
                            .and_then(|(hash, input)| hash.absorb_block(input));
                        if let Some(state) = next {
                            keccak::permute_hybrid(simd, &mut pair, state);
                        } else {
                            keccak::permute_many(simd, &mut pair);
                        }
                    }
                    _ => keccak::permute_hybrid(simd, &mut pair, &mut third),
                }

                // Extract only the rate, leaving the capacity in the live states.
                let mut blocks = [[0u8; SHAKE128]; 3];
                if count >= 2 {
                    for (i, word) in pair.iter().take(SHAKE128 / 8).enumerate() {
                        blocks[0][8 * i..][..8]
                            .copy_from_slice(&simd.u64_extract::<0>(*word).to_le_bytes());
                        blocks[1][8 * i..][..8]
                            .copy_from_slice(&simd.u64_extract::<1>(*word).to_le_bytes());
                    }
                }
                if count != 2 {
                    for (bytes, word) in blocks[count - 1]
                        .as_chunks_mut::<8>()
                        .0
                        .iter_mut()
                        .zip(&third)
                    {
                        *bytes = word.to_le_bytes();
                    }
                }

                // Advance each output position by the number of accepted public candidates.
                for ((poly, block), n) in polys.iter_mut().zip(&blocks).zip(&mut filled) {
                    *n += simd.execute(RejectUniform {
                        block,
                        coefficients: &mut poly.0[*n..],
                    });
                }
            }
        }
    }
}

/// The working values of [expand_s].
#[cfg_attr(test, derive(PartialEq))]
pub struct SecretStreams {
    batch: Batch<SHAKE256>,
    blocks: [[u8; SHAKE256]; STREAMS],
}

impl SecretStreams {
    /// No streams and blocks of zeros.
    pub const ZERO: Self = Self {
        batch: Batch::EMPTY,
        blocks: [[0; SHAKE256]; STREAMS],
    };
}

/// Expands `seed` into the private vectors `s1` and `s2`, whose coefficients are residues of
/// numbers between `-eta` and `eta` (FIPS 204, Algorithm 33). The caller zeroizes `streams`.
pub fn expand_s<S: Simd, P: Parameters>(
    simd: S,
    seed: &[u8; 64],
    secrets: &mut [Poly],
    SecretStreams { batch, blocks }: &mut SecretStreams,
) {
    // The nonce counts the polynomials of s1 and then s2 without restarting.
    // Each batch stops as soon as all of its polynomials are full.
    let mut index = 0u16;
    let width = simd.execute(BatchWidth);
    for polys in secrets.chunks_mut(width) {
        let mut suffixes = [[0; 2]; STREAMS];
        for suffix in &mut suffixes[..polys.len()] {
            *suffix = index.to_le_bytes();
            index += 1;
        }
        *batch = Batch::EMPTY;
        batch.absorb(seed, &suffixes[..polys.len()]);
        fill(simd, batch, polys, blocks, |_, block, coefficients| {
            reject_bounded::<P>(block, coefficients)
        });
    }

    // Decode all accepted half bytes in a fixed pass (FIPS 204, Algorithm 15).
    // For eta = 2, floor(205 * x / 1024) equals floor(x / 5) for 0 <= x < 15.
    const { assert!(N.is_multiple_of(S::U32_LANES)) };
    simd.execute(
        #[inline(always)]
        |simd: S| {
            for poly in secrets.iter_mut() {
                for lanes in poly.0.chunks_exact_mut(S::U32_LANES) {
                    let x = simd.u32_load(lanes);
                    let number = if P::ETA == 2 {
                        let quotient = simd.u32_shr::<10>(simd.u32_mul(x, simd.u32_splat(205)));
                        simd.u32_sub(x, simd.u32_mul(quotient, simd.u32_splat(5)))
                    } else {
                        x
                    };
                    let signed = simd.u32_sub(simd.u32_splat(P::ETA), number);
                    let residue = simd.u32_min(signed, simd.u32_add(signed, simd.u32_splat(Q)));
                    simd.u32_store(residue, lanes);
                }
            }
        },
    );
}

/// Expands `seed` and the counter `kappa` into the mask `y`, whose coefficients are residues of
/// numbers above `-gamma1` and at most `gamma1` (FIPS 204, Algorithm 34).
///
/// `encoded` receives the encoding of each polynomial, which is secret, and `batch` holds the state
/// of the streams. A caller that draws several masks passes the same two and zeroizes them once.
///
/// The stream of polynomial `r` absorbs `kappa + r` as two bytes. The sum wraps at `2^16`, as
/// `IntegerToBytes` of FIPS 204 does.
///
/// # Panics
///
/// Panics if `y` holds more than [STREAMS] polynomials or more than `encoded` holds buffers.
pub fn expand_mask<S: Simd, P: Parameters>(
    simd: S,
    seed: &[u8; 64],
    kappa: u16,
    y: &mut [Poly],
    encoded: &mut [[u8; MASK_BYTES]],
    batch: &mut Batch<SHAKE256>,
) {
    let mut suffixes = [[0; 2]; STREAMS];
    let suffixes = &mut suffixes[..y.len()];
    for (suffix, stream) in suffixes.iter_mut().zip(0..) {
        *suffix = kappa.wrapping_add(stream).to_le_bytes();
    }
    *batch = Batch::EMPTY;
    batch.absorb(seed, suffixes);
    for offset in (0..MASK_BYTES).step_by(SHAKE256) {
        batch.squeeze(simd, encoded, offset);
    }
    let len = N * P::Z_BITS as usize / 8;
    for (poly, encoded) in y.iter_mut().zip(&*encoded) {
        encode::unpack_signed(&encoded[..len], P::GAMMA1, P::Z_BITS, poly);
    }
}

/// Expands the challenge hash `c~` into the polynomial `c`, with `tau` coefficients of `1` or `-1`
/// and the rest zero (FIPS 204, Algorithm 29).
///
/// The challenge of a signer is secret until its attempt passes the checks, and the signer then
/// zeroizes `hash`.
pub fn sample_in_ball<S: Simd, P: Parameters>(
    simd: S,
    challenge: &[u8],
    c: &mut Poly,
    HashState { sponge, buffer }: &mut HashState,
) {
    *sponge = Sponge::new();
    sponge.absorb(simd, challenge);
    let mut reader = sponge.finish();

    // The first eight bytes give the signs, and each byte after them is a candidate position.
    let block = buffer
        .first_chunk_mut::<SHAKE256>()
        .expect("the buffer must hold a block");
    reader.squeeze(simd, block);
    let (signs, _) = block
        .split_first_chunk()
        .expect("a block must hold the eight bytes of signs");
    let mut signs = u64::from_le_bytes(*signs);
    let mut read = signs.to_le_bytes().len();
    *c = Poly::ZERO;
    for i in N - P::TAU..N {
        // Pick a position at most `i`, move its coefficient to `i`, and put the next sign at the
        // position picked. Every choice of `tau` positions is then as likely as any other.
        let position = loop {
            if read == block.len() {
                reader.squeeze(simd, block);
                read = 0;
            }
            let candidate = usize::from(block[read]);
            read += 1;
            if candidate <= i {
                break candidate;
            }
        };
        c.0[i] = c.0[position];
        c.0[position] = if signs & 1 == 1 { Q - 1 } else { 1 };
        signs >>= 1;
    }
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the expansions against the algorithms of FIPS 204, each written over one stream of
    //! the `sha3` crate.

    use super::*;
    use crate::native::{MlDsa44, MlDsa65, MlDsa87};
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::check_dispatch;
    use core::marker::PhantomData;
    use sha3::{
        Shake128, Shake256,
        digest::{ExtendableOutput as _, Update as _, XofReader},
    };

    /// Returns the output of SHAKE256 of the concatenation of `parts`.
    fn h(parts: &[&[u8]]) -> impl XofReader + use<> {
        let mut shake = Shake256::default();
        for part in parts {
            shake.update(part);
        }
        shake.finalize_xof()
    }

    /// Reads one byte of `reader`.
    fn byte(reader: &mut impl XofReader) -> u8 {
        let mut byte = [0];
        reader.read(&mut byte);
        byte[0]
    }

    /// FIPS 204, Algorithm 32, with Algorithm 30 for each polynomial.
    fn reference_expand_a(rho: &[u8; 32], k: usize, l: usize) -> Vec<Vec<Poly>> {
        let mut rows = vec![vec![Poly::ZERO; l]; k];
        for (r, row) in rows.iter_mut().enumerate() {
            for (s, poly) in row.iter_mut().enumerate() {
                let mut shake = Shake128::default();
                shake.update(rho);
                shake.update(&[s as u8, r as u8]);
                let mut reader = shake.finalize_xof();
                let mut j = 0;
                while j < N {
                    let mut bytes = [0; 3];
                    reader.read(&mut bytes);
                    let z = u32::from_le_bytes([bytes[0], bytes[1], bytes[2] & 127, 0]);
                    if z < Q {
                        poly.0[j] = z;
                        j += 1;
                    }
                }
            }
        }
        rows
    }

    /// FIPS 204, Algorithm 31, on the seed of Algorithm 33 for the polynomial `index`.
    fn reference_bounded<P: Parameters>(seed: &[u8; 64], index: u16) -> Poly {
        let mut reader = h(&[seed, &index.to_le_bytes()]);
        let mut poly = Poly::ZERO;
        let mut j = 0;
        while j < N {
            let z = byte(&mut reader);
            for half_byte in [i64::from(z & 15), i64::from(z >> 4)] {
                // Algorithm 15.
                let signed = match P::ETA {
                    2 if half_byte < 15 => 2 - half_byte % 5,
                    4 if half_byte < 9 => 4 - half_byte,
                    _ => continue,
                };
                if j < N {
                    poly.0[j] = signed.rem_euclid(i64::from(Q)) as u32;
                    j += 1;
                }
            }
        }
        poly
    }

    /// FIPS 204, Algorithm 34, with the bits of Algorithm 19 read one at a time.
    fn reference_expand_mask<P: Parameters>(seed: &[u8; 64], kappa: u16, l: usize) -> Vec<Poly> {
        (0..l as u16)
            .map(|r| {
                let mut bytes = vec![0; N * P::Z_BITS as usize / 8];
                h(&[seed, &(kappa + r).to_le_bytes()]).read(&mut bytes);
                let mut poly = Poly::ZERO;
                for (i, coefficient) in poly.0.iter_mut().enumerate() {
                    let packed = (0..P::Z_BITS as usize).fold(0, |packed, bit| {
                        let index = i * P::Z_BITS as usize + bit;
                        packed | i64::from((bytes[index / 8] >> (index % 8)) & 1) << bit
                    });
                    *coefficient = (i64::from(P::GAMMA1) - packed).rem_euclid(i64::from(Q)) as u32;
                }
                poly
            })
            .collect()
    }

    /// FIPS 204, Algorithm 29.
    fn reference_sample_in_ball<P: Parameters>(challenge: &[u8]) -> Poly {
        let mut reader = h(&[challenge]);
        let mut signs = [0; 8];
        reader.read(&mut signs);
        let mut c = Poly::ZERO;
        for i in N - P::TAU..N {
            let mut j = byte(&mut reader);
            while usize::from(j) > i {
                j = byte(&mut reader);
            }
            let bit = i + P::TAU - N;
            c.0[i] = c.0[usize::from(j)];
            c.0[usize::from(j)] = if (signs[bit / 8] >> (bit % 8)) & 1 == 1 {
                Q - 1
            } else {
                1
            };
        }
        c
    }

    /// Inputs for expanding the matrix, secrets, mask and challenge. Hash the extra input with
    /// SHAKE256 alongside the matrix expansion.
    #[derive(Debug)]
    struct Expand<P, const K: usize, const L: usize> {
        rho: [u8; 32],
        seed: [u8; 64],
        kappa: u16,
        challenge: Vec<u8>,
        alongside: Vec<u8>,
        parameters: PhantomData<P>,
    }

    /// Expanded polynomials and the SHAKE256 digest of the extra input.
    #[derive(Debug, PartialEq)]
    struct Expanded {
        a: Vec<Vec<Poly>>,
        s1: Vec<Poly>,
        s2: Vec<Poly>,
        y: Vec<Poly>,
        c: Poly,
        hash: Vec<u8>,
    }

    impl<S: Simd, P: Parameters, const K: usize, const L: usize> Operation<S> for &Expand<P, K, L> {
        type Output = Expanded;

        fn portable(self, simd: S) -> Expanded {
            // Complete the side hash even if the matrix streams finish before its last block.
            let mut a = vec![[Poly::ZERO; L]; K];
            let mut shake = Sponge::<SHAKE256>::new();
            let mut unhashed = self.alongside.as_slice();
            expand_a(simd, &self.rho, &mut a, Some((&mut shake, &mut unhashed)));
            shake.absorb(simd, unhashed);
            let mut hash = vec![0; 64];
            shake.finish().squeeze(simd, &mut hash);

            // Compare all polynomial expansions from the same seeds and challenge.
            let mut s1 = vec![Poly::ZERO; L + K];
            let mut streams = SecretStreams::ZERO;
            expand_s::<S, P>(simd, &self.seed, &mut s1, &mut streams);
            let s2 = s1.split_off(L);
            let mut y = vec![Poly::ZERO; L];
            let mut encoded = [[0; MASK_BYTES]; L];
            let mut batch = Batch::EMPTY;
            expand_mask::<S, P>(
                simd,
                &self.seed,
                self.kappa,
                &mut y,
                &mut encoded,
                &mut batch,
            );
            let mut c = Poly::ZERO;
            let mut state = HashState::ZERO;
            sample_in_ball::<S, P>(simd, &self.challenge, &mut c, &mut state);
            Expanded {
                a: a.into_iter().map(Vec::from).collect(),
                s1,
                s2,
                y,
                c,
                hash,
            }
        }
    }

    impl<P: Parameters, const K: usize, const L: usize> Expand<P, K, L> {
        /// Draws seeds, a counter that a signature can reach, and a challenge hash.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            Ok(Self {
                rho: u.arbitrary()?,
                seed: u.arbitrary()?,
                kappa: u.int_in_range(0..=u16::MAX - L as u16)?,
                challenge: u.bytes(P::CHALLENGE)?.to_vec(),
                // Repeat one byte to cover input lengths that end during matrix expansion or extend
                // beyond it, even with a short fuzz input.
                alongside: {
                    let len = u.int_in_range(0..=40 * SHAKE256 + 1)?;
                    let byte: u8 = u.arbitrary()?;
                    (0..len)
                        .map(|i| byte ^ (i as u8).wrapping_mul(29))
                        .collect()
                },
                parameters: PhantomData,
            })
        }

        /// Checks every expansion on every backend against FIPS 204.
        fn check(self) {
            let expanded = check_dispatch(&self);
            let s = |range: core::ops::Range<usize>| {
                range
                    .map(|index| reference_bounded::<P>(&self.seed, index as u16))
                    .collect::<Vec<_>>()
            };
            let expected = Expanded {
                a: reference_expand_a(&self.rho, K, L),
                s1: s(0..L),
                s2: s(L..L + K),
                y: reference_expand_mask::<P>(&self.seed, self.kappa, L),
                c: reference_sample_in_ball::<P>(&self.challenge),
                hash: {
                    let mut hash = vec![0; 64];
                    h(&[&self.alongside]).read(&mut hash);
                    hash
                },
            };
            assert_eq!(expanded, expected);
        }
    }

    /// A check of the expansions on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check every expansion of ML-DSA-44 against FIPS 204.
        MlDsa44,
        /// Check every expansion of ML-DSA-65 against FIPS 204.
        MlDsa65,
        /// Check every expansion of ML-DSA-87 against FIPS 204.
        MlDsa87,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::MlDsa44 => Expand::<MlDsa44, 4, 4>::arbitrary(u)?.check(),
                Self::MlDsa65 => Expand::<MlDsa65, 6, 5>::arbitrary(u)?.check(),
                Self::MlDsa87 => Expand::<MlDsa87, 8, 7>::arbitrary(u)?.check(),
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use commonware_invariants::minifuzz;

        /// Runs [RejectUniform] on a block, into room for some number of coefficients.
        struct Reject([u8; SHAKE128], usize);

        impl<S: Simd> Operation<S> for &Reject {
            type Output = Vec<u32>;

            fn portable(self, simd: S) -> Vec<u32> {
                let mut coefficients = vec![u32::MAX; self.1];
                let accepted = simd.execute(RejectUniform {
                    block: &self.0,
                    coefficients: &mut coefficients,
                });
                coefficients.truncate(accepted);
                coefficients
            }
        }

        /// Checks that [RejectUniform] keeps `q - 1`, drops `q`, ignores the top bit of the third
        /// byte, and stops when `coefficients` is full. A stream holds candidates this close to `q`
        /// too rarely for the other checks to meet them.
        #[test]
        fn reject_uniform_at_q() {
            // Repeat the boundary cases in one block, with and without the unused high bit.
            let candidates = [Q - 1, Q, (Q - 1) | 1 << 23, Q | 1 << 23, 0xff_ffff, 0, 1];
            let mut block = [0; SHAKE128];
            for (bytes, candidate) in block
                .as_chunks_mut::<3>()
                .0
                .iter_mut()
                .zip(candidates.iter().cycle())
            {
                let [low, middle, high, _] = candidate.to_le_bytes();
                *bytes = [low, middle, high];
            }
            let kept: Vec<u32> = candidates
                .iter()
                .cycle()
                .take(SHAKE128 / 3)
                .map(|candidate| candidate & 0x7f_ffff)
                .filter(|&candidate| candidate < Q)
                .collect();

            // Vary the available output space from an empty slice through partial vectors to a full
            // block.
            for room in [
                SHAKE128 / 3,
                0,
                1,
                2,
                3,
                5,
                6,
                7,
                9,
                15,
                16,
                17,
                23,
                31,
                32,
                33,
            ] {
                let expected = &kept[..room.min(kept.len())];
                assert_eq!(
                    check_dispatch(&Reject(block, room)),
                    expected,
                    "room {room}"
                );
            }
        }

        #[test]
        fn reject_uniform_prefix_and_tail() {
            // Place the only rejection in each lane in turn, then accept the whole block.
            const COUNT: usize = SHAKE128 / 3;
            for reject in 0..=COUNT {
                let mut block = [0; SHAKE128];
                let mut expected = Vec::new();
                for (i, bytes) in block.as_chunks_mut::<3>().0.iter_mut().enumerate() {
                    let candidate = if i == reject { Q } else { Q - 1 - i as u32 };
                    bytes.copy_from_slice(&candidate.to_le_bytes()[..3]);
                    if i != reject {
                        expected.push(candidate);
                    }
                }

                // A short output can end within a vector, including just after a rejection.
                for room in [3, 4, 31, 32, 33, COUNT - 1, COUNT] {
                    assert_eq!(
                        check_dispatch(&Reject(block, room)),
                        &expected[..room.min(expected.len())],
                        "accepted coefficients must match the reference with room {room} and rejection at {reject}"
                    );
                }
            }
        }

        #[test]
        fn minifuzz_ml_dsa_44() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::MlDsa44.run(u));
        }

        #[test]
        fn minifuzz_ml_dsa_65() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::MlDsa65.run(u));
        }

        #[test]
        fn minifuzz_ml_dsa_87() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::MlDsa87.run(u));
        }
    }
}
