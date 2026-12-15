//! Expansion of seeds into the matrix, the private vectors, the masks, and the challenges of ML-DSA
//! (FIPS 204, Section 7.3).
//!
//! The matrix and the vectors each expand one SHAKE stream per polynomial, and the streams run side
//! by side in a [Batch].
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
    keccak::{Batch, SHAKE128, SHAKE256, STREAMS, Shake},
    params::Parameters,
    poly::{MAX_LANES, N, Poly},
};
#[cfg(not(feature = "std"))]
use alloc::vec;
use commonware_simd::{Neon, Operation, Simd, X86V4C};
use zeroize::{Zeroize, Zeroizing};

/// Length in bytes of the whole blocks of SHAKE256 that hold the 576 or 640 bytes of an encoded
/// mask polynomial.
pub const MASK_BYTES: usize = 5 * SHAKE256;

/// Byte indices that move the lanes of 32 bits whose bits are set in the index of the entry to
/// the first lanes of a vector, in order, for the NEON path of [RejectUniform]. The other lanes
/// become zero. A static, since the kernel indexes it at run time.
static COMPACT: [[u8; 16]; 16] = {
    let mut compact = [[16; 16]; 16];
    let mut mask = 0;
    while mask < 16 {
        let mut kept = 0;
        let mut lane = 0;
        while lane < 4 {
            if mask & (1 << lane) != 0 {
                let mut byte = 0;
                while byte < 4 {
                    compact[mask][4 * kept + byte] = (4 * lane + byte) as u8;
                    byte += 1;
                }
                kept += 1;
            }
            lane += 1;
        }
        mask += 1;
    }
    compact
};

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

    /// Number of vectors of four candidates that NEON tests in a block.
    const NEON_VECTORS: usize = SHAKE128 / 12;

    /// Byte indices that widen each of four candidates of twelve bytes from three bytes to a lane of
    /// 32 bits. An index of 16 or more gives a zero byte.
    const WIDEN: [u8; 16] = [0, 1, 2, 16, 3, 4, 5, 16, 6, 7, 8, 16, 9, 10, 11, 16];

    /// [Self::WIDEN] for a load that starts four bytes before its candidates. NEON loads the last
    /// candidates of a block so, since the sixteen bytes after them end past the block.
    const WIDEN_LAST: [u8; 16] = [4, 5, 6, 16, 7, 8, 9, 16, 10, 11, 12, 16, 13, 14, 15, 16];
}

impl<S: Simd> Operation<S> for RejectUniform<'_> {
    type Output = usize;

    fn portable(self, _: S) -> usize {
        let mut accepted = 0;
        for bytes in self.block.as_chunks::<3>().0 {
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
            // no other bit set, so the top bits of its bytes count the candidates to keep.
            let below = simd.u32_sub(candidates, simd.u32_splat(Q));
            let keep = simd.u32_and(below, simd.u32_load(untested));
            let kept = simd.u32_compress(candidates, keep);
            let top_bits = simd.u8_movemask(simd.u32_as_u8(keep));

            accepted += write(
                simd,
                kept,
                top_bits.count_ones() as usize,
                &mut self.coefficients[accepted..],
            );
        }
        accepted
    }

    /// Tests sixteen candidates at a time, in four vectors of four. One table lookup widens the
    /// candidates of a vector to lanes, and another packs the lanes to keep, with indices from
    /// [COMPACT].
    #[inline(always)]
    fn neon(self, simd: S) -> usize
    where
        S: Neon,
    {
        const { assert!(S::U32_LANES == 4) };
        let widen = simd.u8_load(&Self::WIDEN);
        let mut accepted = 0;
        for first in (0..Self::NEON_VECTORS - 2).step_by(4) {
            if accepted == self.coefficients.len() {
                return accepted;
            }

            // Gather the top byte of each difference, in the order of the candidates, so that bit
            // `i` of the mask marks candidate `i` to keep.
            let [(c0, k0), (c1, k1), (c2, k2), (c3, k3)] = core::array::from_fn(|vector| {
                let bytes = &self.block[12 * (first + vector)..];
                neon_candidates(simd, bytes, widen)
            });
            let top = simd.u8_unzip_odd(simd.u8_unzip_odd(k0, k1), simd.u8_unzip_odd(k2, k3));
            let bits = simd.u8_movemask(top) as usize;
            for (vector, candidates) in [c0, c1, c2, c3].into_iter().enumerate() {
                let lanes = (bits >> (4 * vector)) & 15;
                accepted += neon_keep(simd, candidates, lanes, &mut self.coefficients[accepted..]);
            }
        }

        // The last two vectors. The sixteen bytes after the last candidates end past the block, so
        // the last vector loads the last sixteen bytes of the block instead.
        if accepted == self.coefficients.len() {
            return accepted;
        }
        let (c0, k0) = neon_candidates(simd, &self.block[SHAKE128 - 24..], widen);
        let (c1, k1) = neon_candidates(
            simd,
            &self.block[SHAKE128 - 16..],
            simd.u8_load(&Self::WIDEN_LAST),
        );
        let bits = simd.u8_movemask(simd.u8_unzip_odd(simd.u8_unzip_odd(k0, k1), k0)) as usize;
        for (candidates, lanes) in [(c0, bits & 15), (c1, (bits >> 4) & 15)] {
            accepted += neon_keep(simd, candidates, lanes, &mut self.coefficients[accepted..]);
        }
        accepted
    }
}

/// Returns the four candidates of the bytes of `bytes` that `widen` selects, in lanes of 32 bits,
/// and the bytes of each candidate minus `q`. The top byte of the difference has its top bit set
/// if the candidate is below `q`.
#[inline(always)]
fn neon_candidates<S: Neon>(simd: S, bytes: &[u8], widen: S::U8) -> (S::U32, S::U8) {
    // Clear bit 23, which is not part of a candidate.
    let bytes = simd.u8_table(simd.u8_load(bytes));
    let words = simd.u8_as_u32(simd.u8_table_lookup(bytes, widen));
    let candidates = simd.u32_and(words, simd.u32_splat(0x7f_ffff));
    let below = simd.u32_sub(candidates, simd.u32_splat(Q));
    (candidates, simd.u32_as_u8(below))
}

/// Writes the lanes of `candidates` whose bits are set in `lanes` to `coefficients`, in order, or
/// as many as fit, and returns how many it wrote. It may overwrite coefficients after them.
#[inline(always)]
fn neon_keep<S: Neon>(
    simd: S,
    candidates: S::U32,
    lanes: usize,
    coefficients: &mut [u32],
) -> usize {
    let kept = simd.u8_table_lookup(
        simd.u8_table(simd.u32_as_u8(candidates)),
        simd.u8_load(&COMPACT[lanes]),
    );
    write(
        simd,
        simd.u8_as_u32(kept),
        lanes.count_ones() as usize,
        coefficients,
    )
}

/// Writes the first `count` lanes of `kept` to `coefficients`, or as many as fit, and returns how
/// many it wrote. The function may overwrite coefficients after the ones it wrote.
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

/// Reads a candidate from every half byte of `bytes`. Each candidate that it keeps encodes a number
/// between `-eta` and `eta`, and the function writes the residue of that number to `coefficients`,
/// until the bytes end or `coefficients` is full. Returns how many residues it wrote (the loop of
/// FIPS 204, Algorithm 31).
///
/// The function may overwrite the coefficient after the ones it wrote. Its time depends on how many
/// half bytes it rejects, and not on the numbers it keeps.
fn reject_bounded<P: Parameters>(bytes: &[u8], coefficients: &mut [u32]) -> usize {
    let mut accepted = 0;
    for byte in bytes {
        for half_byte in [u32::from(byte & 15), u32::from(byte >> 4)] {
            if accepted == coefficients.len() {
                return accepted;
            }

            // A half byte below the limit encodes `eta` minus a number below `2 * eta + 1`
            // (FIPS 204, Algorithm 15). The multiplication and the shift compute the quotient by
            // five. A division could take time that depends on the half byte.
            let (limit, number) = if P::ETA == 2 {
                (15, half_byte - ((half_byte * 205) >> 10) * 5)
            } else {
                (9, half_byte)
            };
            let signed = P::ETA.wrapping_sub(number);
            coefficients[accepted] = signed.wrapping_add(Q & (signed >> 31).wrapping_neg());
            accepted += usize::from(half_byte < limit);
        }
    }
    accepted
}

/// A SHAKE256 computation, and the rest of its input, that absorbs its input in the permutations of
/// an expansion.
pub type Alongside<'a, 'b> = (&'a mut Shake<SHAKE256>, &'a mut &'b [u8]);

/// Fills each of at most [STREAMS] polynomials from its own stream of `batch`, with the candidates
/// that `reject` keeps of each block. The computation `alongside`, if there is one, absorbs a
/// block of its input in each permutation of the streams, until its input ends.
///
/// `blocks` receives the output of the streams. The output is secret when the seed is, and the
/// caller then zeroizes `blocks`.
fn fill<S: Simd, const RATE: usize>(
    simd: S,
    mut batch: Batch<RATE>,
    polys: &mut [Poly],
    blocks: &mut [[u8; RATE]],
    reject: impl Fn(S, &[u8; RATE], &mut [u32]) -> usize,
    alongside: &mut Option<Alongside<'_, '_>>,
) {
    let mut filled = [0; STREAMS];
    while filled[..polys.len()].iter().any(|&filled| filled < N) {
        let state = alongside
            .as_mut()
            .and_then(|(shake, input)| shake.absorb_block(input));
        batch.squeeze_alongside(simd, blocks, 0, state);
        for ((poly, block), filled) in polys.iter_mut().zip(&*blocks).zip(&mut filled) {
            *filled += reject(simd, block, &mut poly.0[*filled..]);
        }
    }
}

/// Expands `rho` into the matrix `A`, in the domain of the NTT (FIPS 204, Algorithm 32).
///
/// `rows` holds the rows of the matrix. Every value is below `q`. The computation `alongside`, if
/// there is one, absorbs the first blocks of the rest of its input in the same permutations, and
/// the rest of its input then holds the bytes that it has not absorbed.
pub fn expand_a<S: Simd, const L: usize>(
    simd: S,
    rho: &[u8; 32],
    rows: &mut [[Poly; L]],
    mut alongside: Option<Alongside<'_, '_>>,
) {
    let polys = rows.as_flattened_mut();
    let mut blocks = [[0; SHAKE128]; STREAMS];
    for (batch, polys) in polys.chunks_mut(STREAMS).enumerate() {
        // The stream of the polynomial in row `r` and column `s` absorbs `s` and then `r`.
        let mut suffixes = [[0; 2]; STREAMS];
        for (stream, suffix) in suffixes.iter_mut().enumerate() {
            let index = batch * STREAMS + stream;
            *suffix = [(index % L) as u8, (index / L) as u8];
        }
        let batch = Batch::<SHAKE128>::new(rho, &suffixes[..polys.len()]);
        fill(
            simd,
            batch,
            polys,
            &mut blocks,
            |simd, block, coefficients| {
                simd.execute(RejectUniform {
                    block,
                    coefficients,
                })
            },
            &mut alongside,
        );
    }
}

/// Expands `seed` into the private vectors `s1` and `s2`, whose coefficients are residues of
/// numbers between `-eta` and `eta` (FIPS 204, Algorithm 33).
pub fn expand_s<S: Simd, P: Parameters>(
    simd: S,
    seed: &[u8; 64],
    s1: &mut [Poly],
    s2: &mut [Poly],
) {
    // The index of a stream counts the polynomials of `s1` and then those of `s2`.
    let mut blocks = Zeroizing::new(vec![0; STREAMS * SHAKE256]);
    let (blocks, _) = blocks.as_chunks_mut::<SHAKE256>();
    let mut index = 0u16;
    for polys in s1.chunks_mut(STREAMS).chain(s2.chunks_mut(STREAMS)) {
        let mut suffixes = [[0; 2]; STREAMS];
        for suffix in &mut suffixes[..polys.len()] {
            *suffix = index.to_le_bytes();
            index += 1;
        }
        let batch = Batch::<SHAKE256>::new(seed, &suffixes[..polys.len()]);
        fill(
            simd,
            batch,
            polys,
            blocks,
            |_, block, coefficients| reject_bounded::<P>(block, coefficients),
            &mut None,
        );
    }
}

/// Expands `seed` and the counter `kappa` into the mask `y`, whose coefficients are residues of
/// numbers above `-gamma1` and at most `gamma1` (FIPS 204, Algorithm 34).
///
/// `encoded` receives the encoding of each polynomial, which is secret. A caller that draws several
/// masks passes the same buffers and zeroizes them once.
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
) {
    let mut suffixes = [[0; 2]; STREAMS];
    let suffixes = &mut suffixes[..y.len()];
    for (suffix, stream) in suffixes.iter_mut().zip(0..) {
        *suffix = kappa.wrapping_add(stream).to_le_bytes();
    }
    let mut batch = Batch::<SHAKE256>::new(seed, suffixes);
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
/// The challenge of a signer is secret until its attempt passes the checks, so the function
/// zeroizes the block that it reads from the stream.
pub fn sample_in_ball<S: Simd, P: Parameters>(simd: S, challenge: &[u8], c: &mut Poly) {
    let mut shake = Shake::<SHAKE256>::new();
    shake.absorb(simd, challenge);
    let mut squeeze = shake.finish();

    // The first eight bytes give the signs, and each byte after them is a candidate position.
    let mut block = [0; SHAKE256];
    squeeze.squeeze(simd, &mut block);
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
                squeeze.squeeze(simd, &mut block);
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
    block.as_mut_slice().zeroize();
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the expansions against the algorithms of FIPS 204, each written over one stream of
    //! the `sha3` crate.

    use super::*;
    use crate::native::{MlDsa44, MlDsa65, MlDsa87, backends};
    use arbitrary::{Arbitrary, Unstructured};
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

    /// Runs every expansion for the parameter set `P`, whose matrix has `K` rows of `L`
    /// polynomials.
    #[derive(Debug)]
    struct Expand<P, const K: usize, const L: usize> {
        rho: [u8; 32],
        seed: [u8; 64],
        kappa: u16,
        challenge: Vec<u8>,
        /// The input of the hash that absorbs alongside the matrix.
        alongside: Vec<u8>,
        parameters: PhantomData<P>,
    }

    /// The output of each expansion, in the order of this module.
    #[derive(Debug, PartialEq)]
    struct Expanded {
        a: Vec<Vec<Poly>>,
        s1: Vec<Poly>,
        s2: Vec<Poly>,
        y: Vec<Poly>,
        c: Poly,
        /// SHAKE256 of the input that absorbs alongside the matrix.
        hash: Vec<u8>,
    }

    impl<S: Simd, P: Parameters, const K: usize, const L: usize> Operation<S> for &Expand<P, K, L> {
        type Output = Expanded;

        fn portable(self, simd: S) -> Expanded {
            let mut a = vec![[Poly::ZERO; L]; K];
            let mut shake = Shake::<SHAKE256>::new();
            let mut unhashed = self.alongside.as_slice();
            expand_a(simd, &self.rho, &mut a, Some((&mut shake, &mut unhashed)));
            shake.absorb(simd, unhashed);
            let mut hash = vec![0; 64];
            shake.finish().squeeze(simd, &mut hash);
            let mut s1 = vec![Poly::ZERO; L];
            let mut s2 = vec![Poly::ZERO; K];
            expand_s::<S, P>(simd, &self.seed, &mut s1, &mut s2);
            let mut y = vec![Poly::ZERO; L];
            let mut encoded = [[0; MASK_BYTES]; L];
            expand_mask::<S, P>(simd, &self.seed, self.kappa, &mut y, &mut encoded);
            let mut c = Poly::ZERO;
            sample_in_ball::<S, P>(simd, &self.challenge, &mut c);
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
                // An input longer than the permutations of the matrix, or ending in any block of
                // them. Its bytes come from one drawn byte, so that a short draw still gives it.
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
            let expanded = backends::run!(&self);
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

            // Room for every candidate kept, for none, and for counts that end inside each vector
            // of the x86v4c path and of the NEON path.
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
                    backends::run!(&Reject(block, room)),
                    expected,
                    "room {room}"
                );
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
