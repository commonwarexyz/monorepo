//! Expansion of seeds into the matrix and the noise of ML-KEM (FIPS 203, Section 4.2.2).
//!
//! The matrix and the noise each expand one SHAKE stream per polynomial, and the streams run side
//! by side in a [Batch].
//!
//! # Rejection
//!
//! A value of the matrix is uniform below `q`, which is not a power of two. A kernel therefore
//! reads candidates of 12 bits from a stream, keeps the ones below `q`, and squeezes blocks until
//! it has 256.
//!
//! # Noise
//!
//! A coefficient of the noise is the number of ones among `eta` bits of a stream, minus the number
//! of ones among the next `eta` bits. A fixed number of bytes gives the 256 coefficients, and the
//! kernels count the ones of all the coefficients of a word at once, without a branch.
use super::{
    field::{Q, reduce_once},
    keccak::{Batch, SHAKE128, SHAKE256, STREAMS},
    poly::{MAX_LANES, N, Poly},
};
use commonware_simd::{Operation, Simd, X86V4C};
use zeroize::Zeroize;

/// Reads two candidates of 12 bits from every three bytes of a block of SHAKE128 and writes the
/// candidates below `q` to `coefficients`, until the block ends or `coefficients` is full. Returns
/// how many candidates it wrote (the loop of FIPS 203, Algorithm 7).
///
/// The operation may overwrite coefficients after the ones it wrote.
struct RejectUniform<'a> {
    block: &'a [u8; SHAKE128],
    coefficients: &'a mut [u16],
}

impl RejectUniform<'_> {
    /// Number of candidates that one step of x86v4c tests, from 24 bytes.
    const CANDIDATES: usize = 16;

    /// The seven loads that cover the 112 candidates of a block. Each entry holds the byte of the
    /// block where the load starts, and the 32-bit lane of the loaded vector where its 24 bytes of
    /// candidates start.
    ///
    /// A load reads 64 bytes. The last two loads would read past the block if they started at
    /// their candidates, so both read the last 64 bytes of the block.
    const VECTORS: [(usize, u32); 7] = [
        (0, 0),
        (24, 0),
        (48, 0),
        (72, 0),
        (96, 0),
        (104, 4),
        (104, 10),
    ];

    /// The lanes of a loaded vector that hold the candidates of each 128-bit group. Group `g` of
    /// four candidates starts at byte `6 * g`, which is in lane `floor(3 * g / 2)`. A group holds
    /// six bytes, so [Self::SPREAD] reads its first two lanes only. The indices of the other two
    /// pass the last lane in the last load, where they wrap and do no harm.
    const GROUPS: [u32; 16] = [0, 1, 2, 3, 1, 2, 3, 4, 3, 4, 5, 6, 4, 5, 6, 7];

    /// Byte indices that copy the two bytes of each of the four candidates of a 128-bit group to
    /// a lane. The first candidate of a pair is in the first and second of three bytes, and the
    /// second candidate is in the second and third. The six bytes of a group start at its first
    /// byte if the group is even, and at its third byte if it is odd. An index with its top bit
    /// set gives a zero byte.
    const SPREAD: [u8; 64] = {
        let mut spread = [0x80; 64];
        let mut lane = 0;
        while lane < 16 {
            let first = (lane / 4 % 2) * 2 + (lane % 4 / 2) * 3 + lane % 2;
            spread[4 * lane] = first as u8;
            spread[4 * lane + 1] = first as u8 + 1;
            lane += 1;
        }
        spread
    };

    /// Byte indices that move the low half of each of the four lanes of a 128-bit group to the
    /// first eight bytes of the group, and clear the rest.
    const NARROW: [u8; 64] = {
        let mut narrow = [0x80; 64];
        let mut half = 0;
        while half < 16 {
            narrow[half / 4 * 16 + half % 4 * 2] = (half % 4 * 4) as u8;
            narrow[half / 4 * 16 + half % 4 * 2 + 1] = (half % 4 * 4) as u8 + 1;
            half += 1;
        }
        narrow
    };

    /// Lane indices that move the first two lanes of each 128-bit group to the first half of a
    /// vector. The second half reads a lane that [Self::NARROW] cleared.
    const PACK: [u32; 16] = [0, 1, 4, 5, 8, 9, 12, 13, 2, 2, 2, 2, 2, 2, 2, 2];
}

impl<S: Simd> Operation<S> for RejectUniform<'_> {
    type Output = usize;

    fn portable(self, _: S) -> usize {
        let mut accepted = 0;
        for bytes in self.block.as_chunks::<3>().0 {
            let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]);
            for candidate in [word & 0xfff, word >> 12] {
                if accepted == self.coefficients.len() {
                    return accepted;
                }

                // Write every candidate and step past the ones to keep, which costs less than a
                // branch on each comparison.
                self.coefficients[accepted] = candidate as u16;
                accepted += usize::from(candidate < u32::from(Q));
            }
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
        let narrow = simd.u8_load(&Self::NARROW);
        let pack = simd.u32_load(&Self::PACK);
        let mut accepted = 0;
        for (offset, first_lane) in &Self::VECTORS {
            // Move the six bytes of every four candidates into a 128-bit group of their own, and
            // the two bytes of each candidate into a lane. A lane then holds four bits of the
            // other candidate of its pair: above the candidate in an even lane, and below it in
            // an odd lane.
            let bytes = simd.u8_load(&self.block[*offset..]);
            let lanes = simd.u32_permute(
                simd.u8_as_u32(bytes),
                simd.u32_add(groups, simd.u32_splat(*first_lane)),
            );
            let pairs = simd.u8_as_u32(simd.u8_shuffle128(simd.u32_as_u8(lanes), spread));
            let candidates = simd.u32_blend128::<0b1010>(
                simd.u32_and(pairs, simd.u32_splat(0xfff)),
                simd.u32_shr::<4>(pairs),
            );

            // Subtracting `q` sets bit 31 of the difference for a candidate below `q`. `keep` has
            // no other bit set, so the top bits of its bytes count the candidates to keep.
            let below = simd.u32_sub(candidates, simd.u32_splat(u32::from(Q)));
            let keep = simd.u32_and(below, simd.u32_splat(1 << 31));
            let kept = simd.u32_compress(candidates, keep);
            let count = simd.u8_movemask(simd.u32_as_u8(keep)).count_ones() as usize;

            // Narrow the kept candidates to 16 bits each, in the first half of a vector.
            let halves = simd.u8_shuffle128(simd.u32_as_u8(kept), narrow);
            let packed =
                simd.u8_as_u16(simd.u32_as_u8(simd.u32_permute(simd.u8_as_u32(halves), pack)));

            // Store the whole vector where there is room for it.
            let rest = &mut self.coefficients[accepted..];
            if rest.len() >= S::U16_LANES {
                simd.u16_store(packed, rest);
                accepted += count;
            } else {
                let mut lanes = [0; MAX_LANES];
                simd.u16_store(packed, &mut lanes);
                let count = rest.len().min(count);
                rest[..count].copy_from_slice(&lanes[..count]);
                accepted += count;
            }
        }
        const { assert!(Self::CANDIDATES * Self::VECTORS.len() * 3 == 2 * SHAKE128) };
        accepted
    }
}

/// Expands `rho` into the matrix `A`, in the domain of the NTT (FIPS 203, Algorithm 13, lines 3
/// to 7).
///
/// `a` holds the rows of the matrix. Every value is below `q`.
pub fn expand_a<S: Simd, const K: usize>(simd: S, rho: &[u8; 32], a: &mut [[Poly; K]]) {
    let polys = a.as_flattened_mut();
    let mut blocks = [[0; SHAKE128]; STREAMS];
    for (batch, polys) in polys.chunks_mut(STREAMS).enumerate() {
        // The stream of the polynomial in row `i` and column `j` absorbs `j` and then `i`.
        let mut suffixes = [[0; 2]; STREAMS];
        for (stream, suffix) in suffixes.iter_mut().enumerate() {
            let index = batch * STREAMS + stream;
            *suffix = [(index % K) as u8, (index / K) as u8];
        }
        let mut batch = Batch::<SHAKE128>::new(rho, &suffixes[..polys.len()]);
        let mut filled = [0; STREAMS];
        while filled[..polys.len()].iter().any(|&filled| filled < N) {
            batch.squeeze(simd, &mut blocks, 0);
            for ((poly, block), filled) in polys.iter_mut().zip(&blocks).zip(&mut filled) {
                *filled += simd.execute(RejectUniform {
                    block,
                    coefficients: &mut poly.0[*filled..],
                });
            }
        }
    }
}

/// Sets the coefficients of `poly` from 128 bytes, each coefficient from four bits
/// (`SamplePolyCBD` with `eta = 2`, FIPS 203, Algorithm 8).
///
/// The coefficients are residues of numbers between -2 and 2, below `q`. The time taken does not
/// depend on the bytes.
#[inline(always)]
fn binomial2<S: Simd>(simd: S, bytes: &[u8], poly: &mut Poly) {
    let pieces = bytes[..N / 2]
        .chunks_exact(S::U8_LANES)
        .zip(poly.0.chunks_exact_mut(4 * S::U16_LANES));
    for (bytes, coefficients) in pieces {
        // Add the two bits of each pair, which leaves four sums of two bits in a byte. A
        // coefficient is the first sum of a half byte minus the second. Adding 3 to each half
        // byte keeps every difference positive, so no half byte borrows from the next.
        let bits = simd.u8_load(bytes);
        let ones = simd.u8_splat(0x55);
        let sums = simd.u8_add(
            simd.u8_and(bits, ones),
            simd.u8_and(simd.u8_shr::<1>(bits), ones),
        );
        let threes = simd.u8_splat(0x33);
        let differences = simd.u8_sub(
            simd.u8_add(simd.u8_and(sums, threes), threes),
            simd.u8_and(simd.u8_shr::<2>(sums), threes),
        );

        // Give each half byte a byte of its own, in the order of the coefficients, and then each
        // byte a lane of 16 bits.
        let low = simd.u8_and(differences, simd.u8_splat(0x0f));
        let high = simd.u8_shr::<4>(differences);
        let zero = simd.u8_splat(0);
        let halves = [simd.u8_zip_lo(low, high), simd.u8_zip_hi(low, high)];
        let lanes = [
            simd.u8_zip_lo(halves[0], zero),
            simd.u8_zip_hi(halves[0], zero),
            simd.u8_zip_lo(halves[1], zero),
            simd.u8_zip_hi(halves[1], zero),
        ];
        for (lanes, coefficients) in lanes
            .into_iter()
            .zip(coefficients.chunks_exact_mut(S::U16_LANES))
        {
            // A lane holds a difference plus 3. Adding `q - 3` gives the residue of the
            // difference, or the residue plus `q`.
            let shifted = simd.u16_add(simd.u8_as_u16(lanes), simd.u16_splat(Q - 3));
            simd.u16_store(reduce_once(simd, shifted), coefficients);
        }
    }
}

/// Sets the coefficients of `poly` from 192 bytes, each coefficient from six bits
/// (`SamplePolyCBD` with `eta = 3`, FIPS 203, Algorithm 8).
///
/// The coefficients are residues of numbers between -3 and 3, below `q`. The time taken does not
/// depend on the bytes.
fn binomial3(bytes: &[u8], poly: &mut Poly) {
    let pieces = bytes[..3 * N / 4]
        .as_chunks::<3>()
        .0
        .iter()
        .zip(poly.0.as_chunks_mut::<4>().0);
    for (bytes, coefficients) in pieces {
        // Add the three bits of each triple, which leaves eight sums of three bits in a word. A
        // coefficient is one sum minus the next.
        let bits = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]);
        let ones = 0x24_9249;
        let sums = (bits & ones) + ((bits >> 1) & ones) + ((bits >> 2) & ones);
        for (coefficient, position) in coefficients.iter_mut().zip(0..) {
            let difference = ((sums >> (6 * position)) & 7) as u16;
            let difference = difference.wrapping_sub(((sums >> (6 * position + 3)) & 7) as u16);

            // A negative difference has its top bit set, and its residue is `q` more.
            *coefficient = difference.wrapping_add(Q & (difference >> 15).wrapping_neg());
        }
    }
}

/// Expands `seed` into the noise `polys`: polynomial `n` comes from the bytes of
/// `PRF(seed, first + n)`, with coefficients between `-eta` and `eta` (FIPS 203, Algorithm 8 on
/// the output of the function `PRF` of Section 4.1).
///
/// `eta` is 2 or 3. The coefficients are residues below `q`. The seed is secret, so the function
/// zeroizes the bytes that it reads from the streams.
pub fn expand_noise<S: Simd>(simd: S, seed: &[u8; 32], first: u8, eta: usize, polys: &mut [Poly]) {
    assert!(eta == 2 || eta == 3);

    // A polynomial takes `64 * eta` bytes: one block of SHAKE256 if `eta` is 2, and two if it
    // is 3.
    let mut blocks = [[0; 2 * SHAKE256]; STREAMS];
    let mut nonce = first;
    for polys in polys.chunks_mut(STREAMS) {
        let mut suffixes = [[0]; STREAMS];
        for suffix in &mut suffixes[..polys.len()] {
            *suffix = [nonce];
            nonce += 1;
        }
        let mut batch = Batch::<SHAKE256>::new(seed, &suffixes[..polys.len()]);
        for offset in (0..64 * eta).step_by(SHAKE256) {
            batch.squeeze(simd, &mut blocks, offset);
        }
        if eta == 2 {
            simd.execute(
                #[inline(always)]
                |simd: S| {
                    for (poly, block) in polys.iter_mut().zip(&blocks) {
                        binomial2(simd, block, poly);
                    }
                },
            );
        } else {
            for (poly, block) in polys.iter_mut().zip(&blocks) {
                binomial3(block, poly);
            }
        }
    }
    blocks.as_flattened_mut().zeroize();
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the expansions against the algorithms of FIPS 203, each written over one stream
    //! of the `sha3` crate.

    use super::*;
    use crate::native::backends;
    use arbitrary::{Arbitrary, Unstructured};
    use sha3::{
        Shake128, Shake256,
        digest::{ExtendableOutput as _, Update as _, XofReader as _},
    };

    /// FIPS 203, Algorithm 7, on the input `rho || j || i`.
    fn reference_sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
        let mut shake = Shake128::default();
        shake.update(rho);
        shake.update(&[j, i]);
        let mut reader = shake.finalize_xof();
        let mut poly = Poly::ZERO;
        let mut filled = 0;
        while filled < N {
            let mut c = [0; 3];
            reader.read(&mut c);
            let d1 = u16::from(c[0]) + 256 * (u16::from(c[1]) % 16);
            let d2 = u16::from(c[1]) / 16 + 16 * u16::from(c[2]);
            for d in [d1, d2] {
                if d < Q && filled < N {
                    poly.0[filled] = d;
                    filled += 1;
                }
            }
        }
        poly
    }

    /// FIPS 203, Algorithm 8, on the output of `PRF(seed, nonce)`, one bit at a time.
    fn reference_noise(seed: &[u8; 32], nonce: u8, eta: usize) -> Poly {
        let mut shake = Shake256::default();
        shake.update(seed);
        shake.update(&[nonce]);
        let mut bytes = vec![0; 64 * eta];
        shake.finalize_xof().read(&mut bytes);
        let bit = |position: usize| u16::from((bytes[position / 8] >> (position % 8)) & 1);
        let mut poly = Poly::ZERO;
        for (i, coefficient) in poly.0.iter_mut().enumerate() {
            let x: u16 = (0..eta).map(|j| bit(2 * i * eta + j)).sum();
            let y: u16 = (0..eta).map(|j| bit(2 * i * eta + eta + j)).sum();
            *coefficient = (x + Q - y) % Q;
        }
        poly
    }

    /// Runs [RejectUniform] on one block, with room for `room` coefficients.
    struct Reject {
        block: [u8; SHAKE128],
        room: usize,
    }

    impl<S: Simd> Operation<S> for &Reject {
        type Output = Vec<u16>;

        fn portable(self, simd: S) -> Vec<u16> {
            let mut coefficients = vec![0; self.room];
            let accepted = simd.execute(RejectUniform {
                block: &self.block,
                coefficients: &mut coefficients,
            });
            coefficients.truncate(accepted);
            coefficients
        }
    }

    /// Runs [expand_a] for a matrix of `K` rows.
    struct ExpandA<const K: usize>([u8; 32]);

    impl<S: Simd, const K: usize> Operation<S> for &ExpandA<K> {
        type Output = Vec<[Poly; K]>;

        fn portable(self, simd: S) -> Self::Output {
            let mut a = vec![[const { Poly::ZERO }; K]; K];
            expand_a(simd, &self.0, &mut a);
            a
        }
    }

    impl<const K: usize> ExpandA<K> {
        /// Checks every polynomial of the matrix on every backend against Algorithm 7.
        fn check(self) {
            let a = backends::run!(&self);
            for (i, row) in a.iter().enumerate() {
                for (j, poly) in row.iter().enumerate() {
                    assert_eq!(poly, &reference_sample_ntt(&self.0, j as u8, i as u8));
                }
            }
        }
    }

    /// Runs [expand_noise].
    struct Noise {
        seed: [u8; 32],
        first: u8,
        eta: usize,
        polys: usize,
    }

    impl<S: Simd> Operation<S> for &Noise {
        type Output = Vec<Poly>;

        fn portable(self, simd: S) -> Vec<Poly> {
            let mut polys = vec![Poly::ZERO; self.polys];
            expand_noise(simd, &self.seed, self.first, self.eta, &mut polys);
            polys
        }
    }

    /// A check of the expansions on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check the rejection of the candidates of one block against a loop over them. The
        /// candidates favor the values next to `q`, and the room for coefficients ends before,
        /// at, and after the last candidate to keep.
        Reject,
        /// Check [expand_a] against Algorithm 7.
        ExpandA,
        /// Check [expand_noise] against Algorithm 8.
        Noise,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::Reject => {
                    let mut candidates = [0u16; 2 * SHAKE128 / 3];
                    for candidate in &mut candidates {
                        *candidate = match u.int_in_range(0..=7)? {
                            0 => Q - 1,
                            1 => Q,
                            2 => 0,
                            3 => 0xfff,
                            _ => u.int_in_range(0..=0xfff)?,
                        };
                    }
                    let mut block = [0; SHAKE128];
                    for (pair, bytes) in candidates
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .zip(block.as_chunks_mut::<3>().0)
                    {
                        let word = u32::from(pair[0]) | u32::from(pair[1]) << 12;
                        bytes.copy_from_slice(&word.to_le_bytes()[..3]);
                    }
                    let room = u.int_in_range(0..=candidates.len() + 1)?;
                    let coefficients = backends::run!(&Reject { block, room });
                    let expected: Vec<u16> = candidates
                        .into_iter()
                        .filter(|&candidate| candidate < Q)
                        .take(room)
                        .collect();
                    assert_eq!(coefficients, expected);
                }
                Self::ExpandA => {
                    let rho = u.arbitrary()?;
                    match u.int_in_range(2..=4)? {
                        2 => ExpandA::<2>(rho).check(),
                        3 => ExpandA::<3>(rho).check(),
                        _ => ExpandA::<4>(rho).check(),
                    }
                }
                Self::Noise => {
                    let noise = Noise {
                        seed: u.arbitrary()?,
                        first: u.int_in_range(0..=16)?,
                        eta: u.int_in_range(2..=3)?,
                        polys: u.int_in_range(0..=9)?,
                    };
                    let polys = backends::run!(&noise);
                    for (poly, nonce) in polys.iter().zip(noise.first..) {
                        assert_eq!(poly, &reference_noise(&noise.seed, nonce, noise.eta));
                    }
                }
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::Plan;
        use commonware_invariants::minifuzz;

        #[test]
        fn minifuzz_reject() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Reject.run(u));
        }

        #[test]
        fn minifuzz_expand_a() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::ExpandA.run(u));
        }

        #[test]
        fn minifuzz_noise() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(256)
                .test(|u| Plan::Noise.run(u));
        }
    }
}
