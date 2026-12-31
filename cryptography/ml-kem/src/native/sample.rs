//! Expansion of seeds into the matrix and the noise of ML-KEM (FIPS 203, Section 4.2.2).
//!
//! Each polynomial of the matrix and of the noise comes from the output of its own SHAKE
//! computation. [Matrix] and [Noise] are those computations, as streams that
//! [super::stream::run] runs side by side.
//!
//! # Rejection
//!
//! A value of the matrix is uniform below `q`, which is not a power of two. A kernel therefore
//! reads candidates of 12 bits from a stream, keeps the ones below `q`, and reads blocks until it
//! has 256.
//!
//! # Noise
//!
//! A coefficient of the noise is the number of ones among `eta` bits of a stream, minus the number
//! of ones among the next `eta` bits. A fixed number of bytes gives the 256 coefficients, and the
//! kernels count the ones of every coefficient of a vector at once, without a branch.
use super::{
    field::{Q, reduce_once},
    keccak::{SHAKE, SHAKE128, SHAKE256, States},
    poly::{MAX_LANES, N, Poly},
};
use commonware_cryptography::secret::WipeOnDrop;
use commonware_simd::{Neon, Operation, Simd, X86V4C};
use zeroize::Zeroize;

/// Number of words of a block of SHAKE128.
const MATRIX_WORDS: usize = SHAKE128 / 8;

/// Number of candidates of the matrix that one step of x86v4c tests, from 24 bytes of a block.
const CANDIDATES: usize = 16;

/// Number of words of a block of SHAKE256.
const NOISE_WORDS: usize = SHAKE256 / 8;

/// Each half of an eta = 3 polynomial fills whole vectors on every backend.
///
/// ```text
/// SHAKE256 block 1      block 2
/// [ 12 words | 5 words ][ 7 words | ... ]
/// [ half 1   ][      half 2       ]
/// ```
const HALF_WORDS: usize = 3 * N / 64;

/// Words retained from the first SHAKE block to start the second half.
const CARRY_WORDS: usize = NOISE_WORDS - HALF_WORDS;

/// Number of coefficients that take the space of [CARRY_WORDS].
const CARRY_COEFFICIENTS: usize = 4 * CARRY_WORDS;

/// A buffer of words that one step takes from a secret stream.
struct Words<T, const LEN: usize>([T; LEN]);

impl<T: Copy + Default, const LEN: usize> Zeroize for Words<T, LEN> {
    fn zeroize(&mut self) {
        // Store all the zeros together and keep the store observable.
        self.0 = [T::default(); LEN];
        zeroize::optimization_barrier(self);
    }
}

/// Reads two candidates of 12 bits from every three bytes of a block of SHAKE128 and writes the
/// candidates below `q` to `coefficients`, until the block ends or `coefficients` is full. Returns
/// how many candidates it wrote (the loop of FIPS 203, Algorithm 7).
///
/// The block is the words of a state, whose bytes are in little-endian order. The operation may
/// overwrite coefficients after the ones it wrote.
struct RejectUniform<'a> {
    block: &'a [u64; MATRIX_WORDS],
    coefficients: &'a mut [u16],
}

impl RejectUniform<'_> {
    /// Number of steps of x86v4c that load the vector that starts at their own candidates. A load
    /// reads eight words, and the last two steps would read past the block, so both load its
    /// last eight words.
    const WHOLE_STEPS: usize = 5;

    /// The 32-bit lanes of the last eight words of a block where the candidates of the last two
    /// steps start.
    const LAST_STEPS: [u32; 2] = [4, 10];

    /// The lanes of a loaded vector that hold the candidates of each 128-bit group. Group `g` of
    /// four candidates starts at byte `6 * g`, which is in lane `floor(3 * g / 2)`. A group holds
    /// six bytes, so [Self::SPREAD] reads its first two lanes only. In the last step, which
    /// starts at lane 10, three indices of the other lanes pass the last lane, and the
    /// permutation takes them modulo the number of lanes.
    const GROUPS: [u32; 16] = [0, 1, 2, 3, 1, 2, 3, 4, 3, 4, 5, 6, 4, 5, 6, 7];

    /// Byte indices that copy the two bytes of each of the four candidates of a 128-bit group to
    /// a lane. The first candidate of a pair is in the first and second of three bytes, and the
    /// second candidate is in the second and third. The six bytes of group `g` start at byte 0
    /// of the lanes that [Self::GROUPS] gives the group if `g` is even, and at byte 2 if `g` is
    /// odd. An index with its top bit set gives a zero byte.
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

    /// NEON indices for the first eight 12-bit candidates in a 16-byte load. Each pair shares the
    /// middle byte of its three-byte encoding. [Self::NEON_SECOND] selects the last twelve bytes of
    /// the load.
    const NEON_FIRST: [u8; 16] = Self::neon_spread(0);

    /// [Self::NEON_FIRST] for the candidates in the last twelve bytes of a vector.
    const NEON_SECOND: [u8; 16] = Self::neon_spread(4);

    /// Returns the indices of [Self::NEON_FIRST] for candidates that start at byte `start`.
    const fn neon_spread(start: usize) -> [u8; 16] {
        let mut spread = [0; 16];
        let mut lane = 0;
        while lane < 8 {
            let first = start + lane / 2 * 3 + lane % 2;
            spread[2 * lane] = first as u8;
            spread[2 * lane + 1] = first as u8 + 1;
            lane += 1;
        }
        spread
    }

    /// Writes the first `count` lanes of `kept` to `coefficients`, or as many as fit, and returns
    /// how many it wrote. `kept` holds candidates in its first [CANDIDATES] lanes at most.
    ///
    /// The function may overwrite coefficients after the ones it wrote.
    #[inline(always)]
    fn write<S: Simd>(simd: S, kept: S::U16, count: usize, coefficients: &mut [u16]) -> usize {
        // Store the whole vector where there is room for it.
        if coefficients.len() >= S::U16_LANES {
            simd.u16_store(kept, coefficients);
            count
        } else {
            let mut lanes = [0; MAX_LANES];
            simd.u16_store(kept, &mut lanes);
            let count = coefficients.len().min(count);
            coefficients[..count].copy_from_slice(&lanes[..count]);
            count
        }
    }
}

impl<S: Simd> Operation<S> for RejectUniform<'_> {
    type Output = usize;

    fn portable(self, _: S) -> usize {
        let mut bytes = [0; SHAKE128];
        for (bytes, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(self.block) {
            *bytes = word.to_le_bytes();
        }
        let mut accepted = 0;
        for bytes in bytes.as_chunks::<3>().0 {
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

    /// Tests sixteen candidates at a time and packs the ones to keep with one instruction,
    /// VPCOMPRESSD.
    #[inline(always)]
    fn x86_v4c(self, simd: S) -> usize
    where
        S: X86V4C,
    {
        const { assert!(CANDIDATES * (Self::WHOLE_STEPS + 2) * 3 == 2 * SHAKE128) };
        let tables = Tables {
            groups: simd.u32_load(&Self::GROUPS),
            spread: simd.u8_load(&Self::SPREAD),
            narrow: simd.u8_load(&Self::NARROW),
            pack: simd.u32_load(&Self::PACK),
        };
        let mut accepted = 0;
        for step in 0..Self::WHOLE_STEPS {
            // Sixteen candidates take three words.
            let words = simd.u64_load(&self.block[3 * step..]);
            let (kept, count) = tables.keep(simd, words, 0);
            accepted += Self::write(simd, kept, count, &mut self.coefficients[accepted..]);
        }
        let words = simd.u64_load(&self.block[MATRIX_WORDS - S::U64_LANES..]);
        for first_lane in Self::LAST_STEPS {
            let (kept, count) = tables.keep(simd, words, first_lane);
            accepted += Self::write(simd, kept, count, &mut self.coefficients[accepted..]);
        }
        accepted
    }

    /// Decodes sixteen candidates from three 64-bit words. One lookup expands each group of eight
    /// into 16-bit lanes. A second uses [NEON_COMPACT] to pack the accepted candidates.
    #[inline(always)]
    fn neon(self, simd: S) -> usize
    where
        S: Neon,
    {
        const { assert!(S::U16_LANES == 8 && S::U64_LANES == 2) };
        let first = simd.u8_load(&Self::NEON_FIRST);
        let second = simd.u8_load(&Self::NEON_SECOND);
        let mut accepted = 0;
        for words in self.block.as_chunks::<3>().0 {
            if accepted == self.coefficients.len() {
                break;
            }

            // The first eight candidates are in the first twelve bytes of the first two words, and
            // the last eight in the last twelve bytes of the last two words.
            let (low, low_below) = neon_candidates(simd, &words[..2], first);
            let (high, high_below) = neon_candidates(simd, &words[1..], second);

            // The high byte of each difference supplies its acceptance bit in candidate order.
            let top = simd.u8_unzip_odd(simd.u16_as_u8(low_below), simd.u16_as_u8(high_below));
            let bits = simd.u8_movemask(top) as usize;
            accepted += neon_keep(simd, low, bits & 0xff, &mut self.coefficients[accepted..]);
            accepted += neon_keep(simd, high, bits >> 8, &mut self.coefficients[accepted..]);
        }
        accepted
    }
}

/// Returns eight 12-bit candidates and their differences from `q`. The high bit of each difference
/// marks a candidate below `q`.
#[inline(always)]
fn neon_candidates<S: Neon>(simd: S, words: &[u64], spread: S::U8) -> (S::U16, S::U16) {
    // Even lanes hold a candidate in their low 12 bits, and odd lanes in their high 12 bits.
    let bytes = simd.u8_table(simd.u64_as_u8(simd.u64_load(words)));
    let pairs = simd.u8_as_u16(simd.u8_table_lookup(bytes, spread));
    let even = simd.u32_as_u16(simd.u32_splat(0xfff));
    let odd = simd.u32_as_u16(simd.u32_splat(0xfff << 16));
    let candidates = simd.u16_xor(
        simd.u16_and(pairs, even),
        simd.u16_and(simd.u16_shr::<4>(pairs), odd),
    );
    (candidates, simd.u16_sub(candidates, simd.u16_splat(Q)))
}

/// Writes the selected candidates in order up to the output capacity. Returns the number kept. A
/// vector store may change the unused tail.
#[inline(always)]
fn neon_keep<S: Neon>(
    simd: S,
    candidates: S::U16,
    lanes: usize,
    coefficients: &mut [u16],
) -> usize {
    let kept = simd.u8_table_lookup(
        simd.u8_table(simd.u16_as_u8(candidates)),
        simd.u8_load(&NEON_COMPACT[lanes]),
    );
    RejectUniform::write(
        simd,
        simd.u8_as_u16(kept),
        usize::from(NEON_COUNT[lanes]),
        coefficients,
    )
}

/// The public acceptance mask selects both the shuffle and its output length.
/// Looking up the length avoids a vector population count and horizontal sum.
static NEON_COUNT: [u8; 256] = {
    let mut counts = [0; 256];
    let mut i = 0;
    while i < counts.len() {
        counts[i] = i.count_ones() as u8;
        i += 1;
    }
    counts
};

/// NEON shuffle indices for each public acceptance mask in [RejectUniform]. Selected 16-bit lanes
/// retain their order and the remaining lanes become zero.
static NEON_COMPACT: [[u8; 16]; 256] = {
    let mut compact = [[16; 16]; 256];
    let mut mask = 0;
    while mask < 256 {
        let mut kept = 0;
        let mut lane = 0;
        while lane < 8 {
            if mask & (1 << lane) != 0 {
                compact[mask][2 * kept] = 2 * lane as u8;
                compact[mask][2 * kept + 1] = 2 * lane as u8 + 1;
                kept += 1;
            }
            lane += 1;
        }
        mask += 1;
    }
    compact
};

/// The index vectors of [RejectUniform], loaded once for a block.
struct Tables<S: Simd> {
    groups: S::U32,
    spread: S::U8,
    narrow: S::U8,
    pack: S::U32,
}

impl<S: X86V4C> Tables<S> {
    /// Tests the sixteen candidates that start at the 32-bit lane `first_lane` of `words`.
    /// Returns the candidates below `q`, in order in the first lanes of a vector with the other
    /// lanes zero, and how many there are.
    #[inline(always)]
    fn keep(&self, simd: S, words: S::U64, first_lane: u32) -> (S::U16, usize) {
        // Move the six bytes of every four candidates into a 128-bit group of their own, and the
        // two bytes of each candidate into a lane. A lane then holds four bits of the other
        // candidate of its pair: above the candidate in an even lane, and below it in an odd
        // lane.
        let lanes = simd.u32_permute(
            simd.u64_as_u32(words),
            simd.u32_add(self.groups, simd.u32_splat(first_lane)),
        );
        let pairs = simd.u8_as_u32(simd.u8_shuffle128(simd.u32_as_u8(lanes), self.spread));
        let candidates = simd.u32_blend128::<0b1010>(
            simd.u32_and(pairs, simd.u32_splat(0xfff)),
            simd.u32_shr::<4>(pairs),
        );

        // Subtracting `q` sets bit 31 of the difference for a candidate below `q`, and `keep`
        // holds that bit alone. The top bits of the bytes of `keep` then have bit `4i + 3` set
        // if candidate `i` is one to keep, which is the top bit of half byte `i`.
        let below = simd.u32_sub(candidates, simd.u32_splat(u32::from(Q)));
        let keep = simd.u32_and(below, simd.u32_splat(1 << 31));
        let kept = simd.u32_compress(candidates, keep);
        let bits = simd.u8_movemask(simd.u32_as_u8(keep));

        // Count the bits. Adding each half byte to the next leaves a count of at most two in
        // every byte, and the multiplication adds the eight bytes into the top one. x86v4c does
        // not enable POPCNT, and the count that the compiler emits without it takes more
        // instructions than this one.
        let pairs = ((bits >> 3) + (bits >> 7)) & 0x0f0f_0f0f_0f0f_0f0f;
        let count = (pairs.wrapping_mul(0x0101_0101_0101_0101) >> 56) as usize;

        // Narrow the kept candidates to 16 bits each, in the first half of a vector.
        let halves = simd.u8_shuffle128(simd.u32_as_u8(kept), self.narrow);
        let packed = simd.u32_permute(simd.u8_as_u32(halves), self.pack);
        (simd.u8_as_u16(simd.u32_as_u8(packed)), count)
    }
}

/// The stream that expands one polynomial of the matrix `A`, in the domain of the NTT (FIPS 203,
/// Algorithm 7).
///
/// Every value of the polynomial comes out below `q`. The time taken depends on the stream, which
/// is public.
pub struct Matrix<'a> {
    rho: &'a [u8; 32],

    /// The column and then the row of the polynomial, the two bytes that its stream absorbs after
    /// `rho` (FIPS 203, Algorithm 13, line 5).
    indices: [u8; 2],

    poly: &'a mut Poly,

    /// Number of values of `poly` that the stream has filled.
    filled: usize,
}

impl<'a> Matrix<'a> {
    /// Returns the stream of the polynomial in row `row` and column `column`.
    pub const fn new(rho: &'a [u8; 32], row: u8, column: u8, poly: &'a mut Poly) -> Self {
        Self {
            rho,
            indices: [column, row],
            poly,
            filled: 0,
        }
    }

    /// Initializes `state` with the padded input of this stream.
    pub fn start(&self, states: &mut States, state: usize) {
        let suffix = u64::from(u16::from_le_bytes(self.indices)) | (u64::from(SHAKE) << 16);
        states.seed(state, self.rho, suffix, SHAKE128);
    }

    /// Reads a block of the stream from state `state` and returns whether the polynomial is full.
    #[inline(always)]
    pub fn step<S: Simd>(&mut self, simd: S, states: &States, state: usize) -> bool {
        let mut block = [0; MATRIX_WORDS];
        states.read_words(state, &mut block);
        self.filled += simd.execute(RejectUniform {
            block: &block,
            coefficients: &mut self.poly.0[self.filled..],
        });
        self.filled == N
    }
}

/// Sets the coefficients of `poly` from the first 16 words of `words`, each coefficient from four
/// bits (`SamplePolyCBD` with `eta = 2`, FIPS 203, Algorithm 8).
///
/// The coefficients are residues of numbers between -2 and 2, below `q`. The time taken does not
/// depend on the bytes.
#[inline(always)]
fn binomial2<S: Simd>(simd: S, words: &[u64], poly: &mut Poly) {
    let pieces = words[..N / 16]
        .chunks_exact(S::U64_LANES)
        .zip(poly.0.chunks_exact_mut(4 * S::U16_LANES));
    for (words, coefficients) in pieces {
        // Add the two bits of each pair, which leaves four sums of two bits in a byte. A
        // coefficient is the first sum of a half byte minus the second. Adding 3 to each half
        // byte keeps every difference positive, so no half byte borrows from the next.
        let bits = simd.u64_as_u8(simd.u64_load(words));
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

/// Expands half of a noise polynomial with eta = 3 (FIPS 203, Algorithm 8).
/// Every coefficient takes six input bits and yields a residue of -3 through 3.
#[inline(always)]
fn binomial3<S: Simd>(simd: S, words: &[u64], coefficients: &mut [u16]) {
    const { assert!((N / 8).is_multiple_of(S::U32_LANES)) };
    assert_eq!(words.len(), HALF_WORDS);
    assert_eq!(coefficients.len(), N / 2);

    simd.execute(Binomial3 {
        words,
        coefficients,
    });
}

struct Binomial3<'a> {
    words: &'a [u64],
    coefficients: &'a mut [u16],
}

impl<S: Simd> Operation<S> for Binomial3<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let Self {
            words,
            coefficients,
        } = self;

        // Spread three input words into eight lanes. Only the low 24 bits
        // of each lane contribute to the four coefficients it produces.
        let mut groups = Words([0u32; N / 8]);
        let mut groups = WipeOnDrop::new(&mut groups);
        for (words, groups) in words
            .as_chunks::<3>()
            .0
            .iter()
            .zip(groups.0.as_chunks_mut::<8>().0)
        {
            let [first, second, third] = *words;
            *groups = [
                first,
                first >> 24,
                first >> 48 | second << 16,
                second >> 8,
                second >> 32,
                second >> 56 | third << 8,
                third >> 16,
                third >> 40,
            ]
            .map(|group| group as u32);
        }

        // Expand independent groups.
        for (bits, output) in groups
            .0
            .chunks_exact(S::U32_LANES)
            .zip(coefficients.chunks_exact_mut(2 * S::U16_LANES))
        {
            expand_groups(simd, simd.u32_load(bits), output);
        }
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        const { assert!(S::U64_LANES == 2 && S::U32_LANES == 4) };

        // Each 24-byte group supplies two blocks of four 24-bit values.
        // Overlap the loads so neither crosses the end of the group.
        //
        //   bytes     0..8   8..12  12..16  16..24
        //   load 0    keep   keep    skip
        //   load 1           skip    keep    keep
        let first = simd.u8_load(&[0, 1, 2, 16, 3, 4, 5, 16, 6, 7, 8, 16, 9, 10, 11, 16]);
        let last = simd.u8_load(&[4, 5, 6, 16, 7, 8, 9, 16, 10, 11, 12, 16, 13, 14, 15, 16]);
        for (src, dst) in self
            .words
            .as_chunks::<3>()
            .0
            .iter()
            .zip(self.coefficients.as_chunks_mut::<32>().0)
        {
            let a = simd.u8_table(simd.u64_as_u8(simd.u64_load(src)));
            let b = simd.u8_table(simd.u64_as_u8(simd.u64_load(&src[1..])));
            expand_groups(
                simd,
                simd.u8_as_u32(simd.u8_table_lookup(a, first)),
                &mut dst[..16],
            );
            expand_groups(
                simd,
                simd.u8_as_u32(simd.u8_table_lookup(b, last)),
                &mut dst[16..],
            );
        }
    }
}

/// Each lane holds four pairs of three-bit samples in its low 24 bits.
#[inline(always)]
fn expand_groups<S: Simd>(simd: S, bits: S::U32, coefficients: &mut [u16]) {
    // Sum each three-bit group to obtain eight counts per lane. Subtract adjacent counts to form
    // four coefficients. Bias each minuend by three so no subtraction borrows from its neighbor.
    let ones = simd.u32_splat(0x24_9249);
    let sums = simd.u32_add(
        simd.u32_add(
            simd.u32_and(bits, ones),
            simd.u32_and(simd.u32_shr::<1>(bits), ones),
        ),
        simd.u32_and(simd.u32_shr::<2>(bits), ones),
    );
    let firsts = simd.u32_splat(0x1c_71c7);
    let differences = simd.u32_sub(
        simd.u32_add(simd.u32_and(sums, firsts), simd.u32_splat(0x0c_30c3)),
        simd.u32_and(simd.u32_shr::<3>(sums), firsts),
    );

    // A lane holds four differences of six bits. Give each half of the lane two of
    // them, and then each byte one, in the order of the coefficients.
    let pairs = simd.u32_as_u16(simd.u32_or(
        simd.u32_and(differences, simd.u32_splat(0xfff)),
        simd.u32_shl::<4>(simd.u32_and(differences, simd.u32_splat(0xff_f000))),
    ));
    let bytes = simd.u16_as_u8(simd.u16_xor(
        simd.u16_and(pairs, simd.u16_splat(0x3f)),
        simd.u16_shl::<2>(simd.u16_and(pairs, simd.u16_splat(0xfc0))),
    ));

    // Give each byte a lane of 16 bits. A lane then holds a difference plus 3, and
    // adding `q - 3` gives the residue of the difference, or the residue plus `q`.
    let zero = simd.u8_splat(0);
    let halves = [simd.u8_zip_lo(bytes, zero), simd.u8_zip_hi(bytes, zero)];
    for (lanes, coefficients) in halves
        .into_iter()
        .zip(coefficients.chunks_exact_mut(S::U16_LANES))
    {
        let shifted = simd.u16_add(simd.u8_as_u16(lanes), simd.u16_splat(Q - 3));
        simd.u16_store(reduce_once(simd, shifted), coefficients);
    }
}

/// The stream that expands one polynomial of the noise: its coefficients come from the bytes of
/// `PRF(seed, nonce)` and are between `-eta` and `eta` (FIPS 203, Algorithm 8 on
/// the output of the function `PRF` of Section 4.1).
///
/// The coefficients are residues below `q`. The seed is secret, so each step zeroizes the words
/// that it reads, and the time it takes does not depend on them.
pub struct Noise<'a> {
    seed: &'a [u8; 32],
    nonce: u8,
    eta: usize,

    /// The polynomial. Between the two blocks of a stream with `eta = 3`, its second half holds
    /// the words that the first block leaves over. The owner of the polynomial zeroizes it, so the
    /// stream has nothing else to zeroize.
    ///
    /// ```text
    /// after block 1    [ 128 coefficients | 5 words | unused ]
    /// after block 2    [ 128 coefficients | 128 coefficients ]
    /// ```
    poly: &'a mut Poly,

    /// Whether the stream has read its first block.
    read: bool,
}

impl<'a> Noise<'a> {
    /// Returns the stream of `PRF(seed, nonce)` for a polynomial with coefficients between
    /// `-eta` and `eta`.
    ///
    /// # Panics
    ///
    /// Panics if `eta` is neither 2 nor 3.
    pub const fn new(seed: &'a [u8; 32], nonce: u8, eta: usize, poly: &'a mut Poly) -> Self {
        assert!(eta == 2 || eta == 3);
        Self {
            seed,
            nonce,
            eta,
            poly,
            read: false,
        }
    }

    /// Initializes `state` with the padded input of this stream.
    pub fn start(&self, states: &mut States, state: usize) {
        let suffix = u64::from(self.nonce) | (u64::from(SHAKE) << 8);
        states.seed(state, self.seed, suffix, SHAKE256);
    }

    /// Reads a block of the stream from state `state`, sets the coefficients that the block
    /// gives, and returns whether the polynomial is full.
    ///
    /// For eta = 2, one block supplies the whole polynomial. For eta = 3, the tail of the first
    /// block starts the second half (see [HALF_WORDS]).
    #[inline(always)]
    pub fn step<S: Simd>(&mut self, simd: S, states: &States, state: usize) -> bool {
        // Eta selects one whole polynomial or two successive halves.
        let mut words = Words([0u64; NOISE_WORDS]);
        let mut words = WipeOnDrop::new(&mut words);
        let words = &mut words.0;
        if self.eta == 2 {
            states.read_words(state, words);
            simd.execute(
                #[inline(always)]
                |simd: S| binomial2(simd, words, self.poly),
            );
            return true;
        }
        let (first_half, second_half) = self.poly.0.split_at_mut(N / 2);
        let carried = second_half[..CARRY_COEFFICIENTS].as_chunks_mut::<4>().0;
        if !self.read {
            states.read_words(state, words);
            let (first, carry) = words.split_at(HALF_WORDS);
            binomial3(simd, first, first_half);
            for (coefficients, word) in carried.iter_mut().zip(carry) {
                *coefficients = [0, 16, 32, 48].map(|shift| (word >> shift) as u16);
            }
            self.read = true;
            false
        } else {
            let words = &mut words[..HALF_WORDS];
            let (carry, rest) = words.split_at_mut(CARRY_WORDS);
            for (word, coefficients) in carry.iter_mut().zip(carried) {
                *word = coefficients
                    .iter()
                    .rev()
                    .fold(0, |word, &part| word << 16 | u64::from(part));
            }
            states.read_words(state, rest);
            binomial3(simd, words, second_half);
            true
        }
    }
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the kernels against the algorithms of FIPS 203, on drawn bytes.
    //!
    //! A check gives a kernel its bytes directly, since the output of a SHAKE function would
    //! hide them from the draws. The checks of [crate::native::stream] run whole streams against
    //! [reference_matrix] and [reference_noise].

    use super::*;
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::check_dispatch;
    use sha3::{
        Shake128, Shake256,
        digest::{ExtendableOutput as _, Update as _, XofReader as _},
    };

    /// FIPS 203, Algorithm 7, on the input `rho || column || row`.
    pub fn reference_matrix(rho: &[u8; 32], row: u8, column: u8) -> Poly {
        let mut shake = Shake128::default();
        shake.update(rho);
        shake.update(&[column, row]);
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

    /// FIPS 203, Algorithm 8, one bit at a time: a coefficient from every `2 * eta` bits of
    /// `bytes`.
    fn reference_binomial(bytes: &[u8], eta: usize) -> Vec<u16> {
        let bit = |position: usize| u16::from((bytes[position / 8] >> (position % 8)) & 1);
        (0..4 * bytes.len() / eta)
            .map(|i| {
                let x: u16 = (0..eta).map(|j| bit(2 * i * eta + j)).sum();
                let y: u16 = (0..eta).map(|j| bit(2 * i * eta + eta + j)).sum();
                (x + Q - y) % Q
            })
            .collect()
    }

    /// FIPS 203, Algorithm 8, on the output of `PRF(seed, nonce)`.
    pub fn reference_noise(seed: &[u8; 32], nonce: u8, eta: usize) -> Poly {
        let mut shake = Shake256::default();
        shake.update(seed);
        shake.update(&[nonce]);
        let mut bytes = vec![0; 64 * eta];
        shake.finalize_xof().read(&mut bytes);
        let mut poly = Poly::ZERO;
        poly.0.copy_from_slice(&reference_binomial(&bytes, eta));
        poly
    }

    /// Draws the words that give `coefficients` coefficients of noise, each from two sums of
    /// `eta` bits. The bits of the coefficients must fill whole words.
    ///
    /// The draws favor sums of zero and of `eta`. They give the coefficients furthest from zero,
    /// next to each other with either sign, where a borrow between two differences would show.
    fn sums(
        u: &mut Unstructured<'_>,
        coefficients: usize,
        eta: usize,
    ) -> arbitrary::Result<Vec<u64>> {
        let ones = (1u8 << eta) - 1;
        let mut bytes = vec![0u8; coefficients * eta / 4];
        for sum in 0..2 * coefficients {
            let bits = match u.int_in_range(0..=3u8)? {
                0 => 0,
                1 => ones,
                _ => u.int_in_range(0..=ones)?,
            };
            for bit in 0..eta {
                let position = sum * eta + bit;
                bytes[position / 8] |= ((bits >> bit) & 1) << (position % 8);
            }
        }
        let (words, _) = bytes.as_chunks::<8>();
        Ok(words.iter().map(|word| u64::from_le_bytes(*word)).collect())
    }

    /// Returns the bytes of `words`, in the order that a state holds them.
    fn bytes(words: &[u64]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    /// Runs [RejectUniform] on one block, with room for `room` coefficients.
    struct Reject {
        block: [u64; MATRIX_WORDS],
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

    /// Runs [binomial2] on the words of a polynomial.
    struct Binomial2(Vec<u64>);

    impl<S: Simd> Operation<S> for &Binomial2 {
        type Output = Poly;

        fn portable(self, simd: S) -> Poly {
            let mut poly = Poly::ZERO;
            binomial2(simd, &self.0, &mut poly);
            poly
        }
    }

    /// Runs [binomial3] on groups of three words.
    struct Binomial3(Vec<u64>);

    impl<S: Simd> Operation<S> for &Binomial3 {
        type Output = Vec<u16>;

        fn portable(self, simd: S) -> Vec<u16> {
            let mut coefficients = vec![0; 32 * self.0.len() / 3];
            binomial3(simd, &self.0, &mut coefficients);
            coefficients
        }
    }

    /// A check of the kernels on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check the rejection of the candidates of one block against a loop over them. The
        /// candidates favor the values next to `q`, and the room for coefficients ends before,
        /// at, and after the last candidate to keep.
        Reject,
        /// Check [binomial2] against Algorithm 8.
        Binomial2,
        /// Check [binomial3] against Algorithm 8, on a half polynomial.
        Binomial3,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::Reject => {
                    // Draw the room before the candidates, so that a short input still varies it.
                    // The room is any number, or the number of candidates to keep, or one away
                    // from that number.
                    let mut candidates = [0u16; 2 * SHAKE128 / 3];
                    let any = u.int_in_range(0..=candidates.len() + 1)?;
                    let offset = *u.choose(&[None, Some(-1), Some(0), Some(1)])?;
                    for candidate in &mut candidates {
                        *candidate = match u.int_in_range(0..=7u8)? {
                            0 => Q - 1,
                            1 => Q,
                            2 => 0,
                            3 => 0xfff,
                            _ => u.int_in_range(0..=0xfff)?,
                        };
                    }
                    let kept: Vec<u16> = candidates
                        .into_iter()
                        .filter(|&candidate| candidate < Q)
                        .collect();
                    let room =
                        offset.map_or(any, |offset| kept.len().saturating_add_signed(offset));

                    // Pack each pair of candidates into three bytes, and the bytes into words.
                    let mut bytes = [0; SHAKE128];
                    for (pair, bytes) in candidates
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .zip(bytes.as_chunks_mut::<3>().0)
                    {
                        let word = u32::from(pair[0]) | u32::from(pair[1]) << 12;
                        bytes.copy_from_slice(&word.to_le_bytes()[..3]);
                    }
                    let block = bytes.as_chunks::<8>().0;
                    let block = core::array::from_fn(|word| u64::from_le_bytes(block[word]));
                    let coefficients = check_dispatch(&Reject { block, room });
                    assert_eq!(coefficients, kept[..room.min(kept.len())]);
                }
                Self::Binomial2 => {
                    let words = sums(u, N, 2)?;
                    let poly = check_dispatch(&Binomial2(words.clone()));
                    assert_eq!(poly.0.as_slice(), reference_binomial(&bytes(&words), 2));
                }
                Self::Binomial3 => {
                    let words = sums(u, N / 2, 3)?;
                    let coefficients = check_dispatch(&Binomial3(words.clone()));
                    assert_eq!(coefficients, reference_binomial(&bytes(&words), 3));
                }
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use commonware_invariants::minifuzz;

        #[test]
        fn words_zeroize() {
            let mut words = Words([u64::MAX; NOISE_WORDS]);
            words.zeroize();
            assert_eq!(words.0, [0; NOISE_WORDS]);
        }

        #[test]
        fn minifuzz_reject() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Reject.run(u));
        }

        #[test]
        fn minifuzz_binomial2() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Binomial2.run(u));
        }

        #[test]
        fn minifuzz_binomial3() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Binomial3.run(u));
        }
    }
}
