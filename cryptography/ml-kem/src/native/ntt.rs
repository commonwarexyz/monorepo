//! The number-theoretic transform (NTT) of FIPS 203 and products in its domain.
//!
//! `Z_q` has primitive 256th roots of unity and no primitive 512th root, so `X^256 + 1` splits
//! into 128 factors `X^2 - gamma` and no further. [forward] maps a polynomial to its remainders
//! modulo those factors, and [inverse] maps the remainders back. A remainder has two coefficients,
//! which a polynomial in that domain holds as an even value and the odd value after it. [dot]
//! multiplies two polynomials in that domain remainder by remainder.
//!
//! # Levels
//!
//! A transform runs seven levels in place. A level with distance `len` splits the 256 coefficients
//! into blocks of `2 * len` and pairs coefficient `j` of a block with coefficient `j + len`. A
//! butterfly replaces a pair with a sum and a difference, and multiplies one operand or one result
//! by a power of the root of unity `zeta`. Every butterfly of a block multiplies by the same power.
//! [forward] halves `len` from 128 down to 2, and [inverse] doubles it from 2 up to 128.
//!
//! A vector of `n` lanes computes `n` butterflies at once. While `len` is at least `n`, the low
//! operands of those butterflies are adjacent in memory, and so are the high operands. Once `len`
//! is below `n`, two adjacent vectors of coefficients span several blocks. The level then gathers
//! the low operands into one vector and the high operands into another, and scatters the results
//! back to memory order after the butterflies:
//!
//! ```text
//!   len = 2, n = 4      memory     [a0 a1 b0 b1] [a2 a3 b2 b3]
//!                       gathered   [a0 a1 a2 a3] [b0 b1 b2 b3]
//! ```
//!
//! No level has a distance below 2, so the gather and the scatter move adjacent coefficients in
//! pairs, each pair as one 32-bit lane.
//!
//! # Bounds
//!
//! The kernels reduce lazily (see [super::field]). Each states the bound of its inputs and outputs:
//!
//! ```text
//!   kernel    inputs below                outputs below            outputs scaled by
//!   -------   -------------------------   ----------------------   -----------------
//!   forward   q                           q                        1
//!   twist     q                           q (even), 2q (odd)       1
//!   dot       q, with a twist as above    q                        2^-16
//!   scale     q                           q                        2^16
//!   inverse   q                           q                        2^16
//! ```
//!
//! [dot] reduces with Montgomery's method, which divides by `2^16`. Every inverse transform of
//! ML-KEM follows a product, so [inverse] multiplies by `2^16` while it divides by 128.
use super::{
    field::{self, Q, Q_INV, mul_shoup, reduce, reduce_once, trim},
    poly::{MAX_LANES, N, Poly},
};
use commonware_simd::{Neon, Operation, Simd};

/// A primitive 256th root of unity modulo `q` (FIPS 203, Section 4.3).
const ZETA: u16 = 17;

/// Reverses the seven bits of `i` (`BitRev7` of FIPS 203).
const fn reverse(i: usize) -> u32 {
    ((i as u8).reverse_bits() >> 1) as u32
}

/// `ZETAS[i] = ZETA^reverse(i)`, the powers that the levels multiply by (FIPS 203, Appendix A).
const ZETAS: [u16; N / 2] = {
    let mut zetas = [0; N / 2];
    let mut i = 0;
    while i < N / 2 {
        zetas[i] = field::pow(ZETA, reverse(i));
        i += 1;
    }
    zetas
};

/// Constant factors for the lanes of a kernel, each with the quotient that [mul_shoup] needs.
struct Factors<const COUNT: usize> {
    /// The factor `w` of each lane.
    value: [u16; COUNT],

    /// [field::shoup] of each `w`.
    shoup: [u16; COUNT],
}

impl Factors<{ N / 2 }> {
    /// Returns the factors of the level that pairs coefficients `len` apart, one per butterfly in
    /// memory order.
    ///
    /// Every butterfly of a block has the same factor. Storing a factor per butterfly lets a
    /// vector of any width load the factors of its lanes.
    ///
    /// A level with `blocks` blocks reads the indices of [ZETAS] from `blocks` to
    /// `2 * blocks - 1`. The forward transform reads them upward (FIPS 203, Algorithm 9), so block
    /// `b` reads index `blocks + b`. The inverse reads them downward (Algorithm 10), so block `b`
    /// reads index `2 * blocks - 1 - b`.
    const fn level(len: usize, inverse: bool) -> Self {
        let blocks = N / 2 / len;
        let mut level = Self {
            value: [0; N / 2],
            shoup: [0; N / 2],
        };
        let mut butterfly = 0;
        while butterfly < N / 2 {
            let block = butterfly / len;
            let zeta = if inverse {
                ZETAS[2 * blocks - 1 - block]
            } else {
                ZETAS[blocks + block]
            };
            level.value[butterfly] = zeta;
            level.shoup[butterfly] = field::shoup(zeta);
            butterfly += 1;
        }
        level
    }
}

impl Factors<N> {
    /// Returns the factors of [twist]: one for an even value, and for the odd value after it the
    /// root `gamma` of their pair. Pair `i` holds a remainder modulo `X^2 - gamma` with
    /// `gamma = ZETA^(2 * reverse(i) + 1)` (FIPS 203, Algorithm 11).
    const fn twist() -> Self {
        let mut twist = Self {
            value: [1; N],
            shoup: [field::shoup(1); N],
        };
        let mut pair = 0;
        while pair < N / 2 {
            let gamma = field::pow(ZETA, 2 * reverse(pair) + 1);
            twist.value[2 * pair + 1] = gamma;
            twist.shoup[2 * pair + 1] = field::shoup(gamma);
            pair += 1;
        }
        twist
    }
}

/// Levels of [forward], from `len = 128` down to `len = 2`.
static FORWARD: [Factors<{ N / 2 }>; 7] = [
    Factors::level(128, false),
    Factors::level(64, false),
    Factors::level(32, false),
    Factors::level(16, false),
    Factors::level(8, false),
    Factors::level(4, false),
    Factors::level(2, false),
];

/// Levels of [inverse] from `len = 2` up to `len = 64`. The level `len = 128` has one factor,
/// which [INVERSE_LAST] holds multiplied by [INVERSE_SCALE].
static INVERSE: [Factors<{ N / 2 }>; 6] = [
    Factors::level(2, true),
    Factors::level(4, true),
    Factors::level(8, true),
    Factors::level(16, true),
    Factors::level(32, true),
    Factors::level(64, true),
];

/// Factors of [twist].
static TWIST: Factors<N> = Factors::twist();

/// `2^16 / 128 mod q`, which the last level of [inverse] multiplies every sum by.
const INVERSE_SCALE: u16 = field::mul(field::R, field::pow(128, Q as u32 - 2));

/// [INVERSE_SCALE] times the factor of the last level of [inverse]. The last level multiplies
/// every difference by it.
const INVERSE_LAST: u16 = field::mul(INVERSE_SCALE, ZETAS[1]);

/// Largest number of 32-bit lanes of a vector on any backend.
const MAX_PAIRS: usize = MAX_LANES / 2;

/// Lane indices that rearrange two vectors of coefficients in memory order into a vector of low
/// operands and a vector of high operands, and back.
///
/// The indices serve a level whose blocks are shorter than two vectors, so the two vectors span
/// several blocks. They count 32-bit lanes, each of which holds two adjacent coefficients.
struct Shuffle {
    /// Gathers the low half of every block that the two vectors span.
    low: [u32; MAX_PAIRS],

    /// Gathers the high half of every block that the two vectors span.
    high: [u32; MAX_PAIRS],

    /// Scatters the results of the butterflies to the first vector in memory order.
    first: [u32; MAX_PAIRS],

    /// Scatters the results of the butterflies to the second vector in memory order.
    second: [u32; MAX_PAIRS],
}

impl Shuffle {
    /// Returns the indices for vectors of `lanes` lanes of 32 bits and a level that pairs lanes
    /// `len` apart. The level needs them when `len < lanes`.
    const fn new(lanes: usize, len: usize) -> Self {
        let mut low = [0; MAX_PAIRS];
        let mut high = [0; MAX_PAIRS];
        let mut memory = [0; 2 * MAX_PAIRS];
        let mut lane = 0;
        while lane < lanes && len < lanes {
            // Lane `lane` of the gathered vectors pairs these two positions of memory.
            let position = lane / len * 2 * len + lane % len;
            low[lane] = position as u32;
            high[lane] = (position + len) as u32;
            memory[position] = lane as u32;
            memory[position + len] = (lanes + lane) as u32;
            lane += 1;
        }
        let mut first = [0; MAX_PAIRS];
        let mut second = [0; MAX_PAIRS];
        let mut lane = 0;
        while lane < lanes {
            first[lane] = memory[lane];
            second[lane] = memory[lanes + lane];
            lane += 1;
        }
        Self {
            low,
            high,
            first,
            second,
        }
    }
}

/// Rearranges the 32-bit lanes of the concatenation of `a` and `b` by `indices`.
#[inline(always)]
fn permute<S: Simd>(simd: S, a: S::U16, b: S::U16, indices: S::U32) -> S::U16 {
    simd.u32_as_u16(simd.u32_permute2(simd.u16_as_u32(a), simd.u16_as_u32(b), indices))
}

/// Applies the [butterfly] of [forward] if `FORWARD`, or else of [inverse], to every pair of
/// coefficients `LEN` apart, with the factors of `level`.
#[inline(always)]
fn level<S: Simd, const FORWARD: bool, const LEN: usize>(
    simd: S,
    coefficients: &mut [u16; N],
    level: &Factors<{ N / 2 }>,
) {
    let lanes = S::U16_LANES;
    if LEN >= lanes {
        // Each half of a block is a whole number of vectors.
        let blocks = coefficients
            .chunks_exact_mut(2 * LEN)
            .zip(level.value.as_chunks::<LEN>().0)
            .zip(level.shoup.as_chunks::<LEN>().0);
        for ((block, w), w_shoup) in blocks {
            let (low, high) = block.split_at_mut(LEN);
            let vectors = low
                .chunks_exact_mut(lanes)
                .zip(high.chunks_exact_mut(lanes))
                .zip(w.chunks_exact(lanes))
                .zip(w_shoup.chunks_exact(lanes));
            for (((low, high), w), w_shoup) in vectors {
                let (a, b) = butterfly::<S, FORWARD, LEN>(
                    simd,
                    simd.u16_load(low),
                    simd.u16_load(high),
                    simd.u16_load(w),
                    simd.u16_load(w_shoup),
                );
                simd.u16_store(a, low);
                simd.u16_store(b, high);
            }
        }
    } else {
        // Two vectors span several blocks. Gather the low halves of the blocks into one vector and
        // the high halves into another.
        let shuffle = const { Shuffle::new(S::U32_LANES, LEN / 2) };
        let gather_low = simd.u32_load(&shuffle.low);
        let gather_high = simd.u32_load(&shuffle.high);
        let scatter_first = simd.u32_load(&shuffle.first);
        let scatter_second = simd.u32_load(&shuffle.second);
        let pairs = coefficients
            .chunks_exact_mut(2 * lanes)
            .zip(level.value.chunks_exact(lanes))
            .zip(level.shoup.chunks_exact(lanes));
        for ((pair, w), w_shoup) in pairs {
            let (first, second) = pair.split_at_mut(lanes);
            let (x, y) = (simd.u16_load(first), simd.u16_load(second));
            let (a, b) = butterfly::<S, FORWARD, LEN>(
                simd,
                permute(simd, x, y, gather_low),
                permute(simd, x, y, gather_high),
                simd.u16_load(w),
                simd.u16_load(w_shoup),
            );
            simd.u16_store(permute(simd, a, b, scatter_first), first);
            simd.u16_store(permute(simd, a, b, scatter_second), second);
        }
    }
}

/// Returns the new pair for the low coefficient `a` and the high coefficient `b` of a pair `LEN`
/// apart, given their factor `w` and its Shoup quotient.
///
/// The butterfly of [forward] turns `(a, b)` into `(a + w * b, a - w * b)`. Both outputs are below
/// the bound of `a` plus `2q`. [mul_shoup] needs `b` below `2^15 = 32768`, which is less than
/// `10q = 33290`. The first five levels take inputs below `9q`. The level `LEN = 4` would take
/// inputs below `11q`, so it first subtracts `6q` from every input that is at least `6q`.
///
/// The butterfly of [inverse] turns `(a, b)` into `(a + b, w * (b - a))`. Both inputs must be below
/// `LEN / 2 * q`, or below `4q` from `LEN = 8` on. The product is below `2q`. The sum is below
/// twice the bound of the inputs, and from `LEN = 8` on the butterfly brings it back below `4q`.
#[inline(always)]
fn butterfly<S: Simd, const FORWARD: bool, const LEN: usize>(
    simd: S,
    a: S::U16,
    b: S::U16,
    w: S::U16,
    w_shoup: S::U16,
) -> (S::U16, S::U16) {
    if FORWARD {
        let (a, b) = if LEN == 4 {
            (trim(simd, a, 6 * Q), trim(simd, b, 6 * Q))
        } else {
            (a, b)
        };

        // The product is below `2q`, so adding `2q` keeps the difference from wrapping.
        let product = mul_shoup(simd, b, w, w_shoup);
        let difference = simd.u16_sub(simd.u16_add(a, simd.u16_splat(2 * Q)), product);
        (simd.u16_add(a, product), difference)
    } else {
        // Adding the bound of `a`, a multiple of `q`, keeps the difference from wrapping. The
        // difference stays below `8q`, which [mul_shoup] accepts.
        let bound = if LEN < 8 { LEN as u16 / 2 * Q } else { 4 * Q };
        let difference = simd.u16_sub(simd.u16_add(b, simd.u16_splat(bound)), a);
        let sum = simd.u16_add(a, b);
        let sum = if LEN < 8 { sum } else { trim(simd, sum, 4 * Q) };
        (sum, mul_shoup(simd, difference, w, w_shoup))
    }
}

/// Replaces the coefficients of each polynomial with its values in the domain of the NTT
/// (FIPS 203, Algorithm 9).
///
/// Coefficients and values are below `q`. The last level leaves values below `10q`, which the
/// kernel then reduces.
pub fn forward<S: Simd>(simd: S, polys: &mut [Poly]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            for poly in polys.iter_mut() {
                let coefficients = &mut poly.0;
                level::<S, true, 128>(simd, coefficients, &FORWARD[0]);
                level::<S, true, 64>(simd, coefficients, &FORWARD[1]);
                level::<S, true, 32>(simd, coefficients, &FORWARD[2]);
                level::<S, true, 16>(simd, coefficients, &FORWARD[3]);
                level::<S, true, 8>(simd, coefficients, &FORWARD[4]);
                level::<S, true, 4>(simd, coefficients, &FORWARD[5]);
                level::<S, true, 2>(simd, coefficients, &FORWARD[6]);
                for lanes in coefficients.chunks_exact_mut(S::U16_LANES) {
                    simd.u16_store(reduce(simd, simd.u16_load(lanes)), lanes);
                }
            }
        },
    )
}

/// Replaces the values of each polynomial with `2^16` times its coefficients (FIPS 203,
/// Algorithm 10).
///
/// Inputs and outputs are below `q`.
pub fn inverse<S: Simd>(simd: S, polys: &mut [Poly]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            let scale = simd.u16_splat(INVERSE_SCALE);
            let scale_shoup = simd.u16_splat(field::shoup(INVERSE_SCALE));
            let last = simd.u16_splat(INVERSE_LAST);
            let last_shoup = simd.u16_splat(field::shoup(INVERSE_LAST));
            for poly in polys.iter_mut() {
                let coefficients = &mut poly.0;
                level::<S, false, 2>(simd, coefficients, &INVERSE[0]);
                level::<S, false, 4>(simd, coefficients, &INVERSE[1]);
                level::<S, false, 8>(simd, coefficients, &INVERSE[2]);
                level::<S, false, 16>(simd, coefficients, &INVERSE[3]);
                level::<S, false, 32>(simd, coefficients, &INVERSE[4]);
                level::<S, false, 64>(simd, coefficients, &INVERSE[5]);

                // The six levels above leave every coefficient below `4q`, so adding that multiple
                // of `q` keeps the difference from wrapping, and the sum and the difference are
                // below `8q`. The last level multiplies both outputs: the sum by the scale, and
                // the difference by the scale times the factor of the level.
                let (low, high) = coefficients.split_at_mut(N / 2);
                let vectors = low
                    .chunks_exact_mut(S::U16_LANES)
                    .zip(high.chunks_exact_mut(S::U16_LANES));
                for (low, high) in vectors {
                    let (a, b) = (simd.u16_load(low), simd.u16_load(high));
                    let sum = simd.u16_add(a, b);
                    let difference = simd.u16_sub(simd.u16_add(b, simd.u16_splat(4 * Q)), a);
                    let a = mul_shoup(simd, sum, scale, scale_shoup);
                    let b = mul_shoup(simd, difference, last, last_shoup);
                    simd.u16_store(reduce_once(simd, a), low);
                    simd.u16_store(reduce_once(simd, b), high);
                }
            }
        },
    )
}

/// Sets each polynomial of `twisted` to the polynomial of `polys` at the same position with every
/// odd value multiplied by the root `gamma` of its pair.
///
/// [dot] multiplies the remainders `a0 + a1 * X` and `b0 + b1 * X` modulo `X^2 - gamma`, and the
/// product is `(a0 * b0 + a1 * b1 * gamma) + (a0 * b1 + a1 * b0) * X`. The twist holds `b0` and
/// `b1 * gamma`, so that [dot] computes each of the two sums from one pair of products.
///
/// Values of `polys` must be below `q`. The even values of the twist are those of `polys`, and
/// the odd values are below `2q`.
///
/// # Panics
///
/// Panics if `polys` and `twisted` differ in length.
pub fn twist<S: Simd>(simd: S, polys: &[Poly], twisted: &mut [Poly]) {
    assert_eq!(polys.len(), twisted.len());
    simd.execute(
        #[inline(always)]
        |simd: S| {
            for (poly, twisted) in polys.iter().zip(twisted.iter_mut()) {
                let vectors = poly
                    .0
                    .chunks_exact(S::U16_LANES)
                    .zip(twisted.0.chunks_exact_mut(S::U16_LANES))
                    .zip(TWIST.value.chunks_exact(S::U16_LANES))
                    .zip(TWIST.shoup.chunks_exact(S::U16_LANES));
                for (((values, twisted), w), w_shoup) in vectors {
                    // The factor of an even value is one, and [mul_shoup] returns a value below
                    // `q` unchanged when it multiplies by one, since its estimate of the quotient
                    // is then zero.
                    let product = mul_shoup(
                        simd,
                        simd.u16_load(values),
                        simd.u16_load(w),
                        simd.u16_load(w_shoup),
                    );
                    simd.u16_store(product, twisted);
                }
            }
        },
    )
}

/// Multiplies every value of `polys` by `2^16`, the factor that [dot] divides by.
///
/// Inputs and outputs are below `q`.
pub fn scale<S: Simd>(simd: S, polys: &mut [Poly]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            let factor = simd.u16_splat(field::R);
            let factor_shoup = simd.u16_splat(field::shoup(field::R));
            for lanes in polys
                .iter_mut()
                .flat_map(|poly| poly.0.chunks_exact_mut(S::U16_LANES))
            {
                let product = mul_shoup(simd, simd.u16_load(lanes), factor, factor_shoup);
                simd.u16_store(reduce_once(simd, product), lanes);
            }
        },
    )
}

/// Largest number of terms of a [dot].
const MAX_TERMS: usize = 4;

/// Sets `output` to `2^-16` times the sum, over `i`, of the product of `a[i]` and `b[i]` in the
/// domain of the NTT (FIPS 203, Algorithm 11 for each product).
///
/// `twisted[i]` must be the [twist] of `b[i]`. Values of `a` and `b` must be below `q`, and the
/// values of `output` are below `q`.
///
/// # Panics
///
/// Panics if `a`, `b`, and `twisted` differ in length or hold more than [MAX_TERMS] polynomials.
pub fn dot<S: Simd>(simd: S, a: &[&Poly], b: &[Poly], twisted: &[Poly], output: &mut Poly) {
    assert!(a.len() == b.len() && a.len() == twisted.len() && a.len() <= MAX_TERMS);
    simd.execute(Dot {
        a,
        b,
        twisted,
        output,
    })
}

struct Dot<'a> {
    a: &'a [&'a Poly],
    b: &'a [Poly],
    twisted: &'a [Poly],
    output: &'a mut Poly,
}

impl<S: Simd> Operation<S> for Dot<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let Self {
            a,
            b,
            twisted,
            output,
        } = self;
        let lanes = S::U16_LANES;
        for (index, output) in output.0.chunks_exact_mut(lanes).enumerate() {
            // Sum the 32-bit products that make the even value of each pair, and the ones that
            // make its odd value. The instruction reads its lanes as signed, and every input
            // is below `2q < 2^15`. A term adds less than `3 * q^2` to the first sum and less
            // than `2 * q^2` to the second, so four terms keep both below `2^16 * q`.
            let mut even = simd.u32_splat(0);
            let mut odd = simd.u32_splat(0);
            for ((a, b), twisted) in a.iter().zip(b).zip(twisted) {
                let x = simd.u16_load(&a.0[index * lanes..]);
                let y = simd.u16_load(&b.0[index * lanes..]);
                let z = simd.u16_load(&twisted.0[index * lanes..]);

                // Rotating a 32-bit lane by 16 bits swaps the two values of a pair.
                let swapped = simd.u32_as_u16(simd.u32_rotate_right::<16>(simd.u16_as_u32(y)));
                even = simd.u32_add(even, simd.u16_mul_add_pairs(x, z));
                odd = simd.u32_add(odd, simd.u16_mul_add_pairs(x, swapped));
            }

            // Each reduced sum sits in the low half of its 32-bit lane. Moving the odd one to
            // the high half puts the two values of a pair back in memory order.
            let pairs = simd.u32_or(
                montgomery(simd, even),
                simd.u32_shl::<16>(montgomery(simd, odd)),
            );
            simd.u16_store(reduce_once(simd, simd.u32_as_u16(pairs)), output);
        }
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        const { assert!(S::U16_LANES == 8) };
        let Self {
            a,
            b,
            twisted,
            output,
        } = self;
        let mask = simd.u32_splat(0xffff);
        let q = simd.u16_splat(Q);
        let inverse = simd.u16_splat(Q_INV);

        for (index, out) in output.0.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            // Accumulate each product in its own lane. With unsigned terms, no partial sum can
            // exceed the corresponding pair sum.
            let mut even_lo = simd.u32_splat(0);
            let mut even_hi = simd.u32_splat(0);
            let mut odd_lo = simd.u32_splat(0);
            let mut odd_hi = simd.u32_splat(0);
            for ((a, b), twisted) in a.iter().zip(b).zip(twisted) {
                let x = simd.u16_load(&a.0[index * 8..]);
                let y = simd.u16_load(&b.0[index * 8..]);
                let z = simd.u16_load(&twisted.0[index * 8..]);
                let swapped = simd.u32_as_u16(simd.u32_rotate_right::<16>(simd.u16_as_u32(y)));
                even_lo = simd.u16_widen_madd_lo(even_lo, x, z);
                even_hi = simd.u16_widen_madd_hi(even_hi, x, z);
                odd_lo = simd.u16_widen_madd_lo(odd_lo, x, swapped);
                odd_hi = simd.u16_widen_madd_hi(odd_hi, x, swapped);
            }

            // Sum adjacent products, then interleave the low and high halves separately for one
            // eight-lane Montgomery reduction.
            //
            //   even = [e0 E0 e1 E1 ...]    odd = [o0 O0 o1 O1 ...]
            //   low  = [e0 o0 e1 o1 ...]   high = [E0 O0 E1 O1 ...]
            let even = add_pairs(simd, even_lo, even_hi);
            let odd = add_pairs(simd, odd_lo, odd_hi);
            let low = simd.u32_as_u16(simd.u32_select(mask, even, simd.u32_shl::<16>(odd)));
            let high = simd.u32_as_u16(simd.u32_select(mask, simd.u32_shr::<16>(even), odd));
            let multiple = simd.u16_mul(low, inverse);
            let reduced = simd.u16_sub(simd.u16_add(high, q), simd.u16_mul_high(multiple, q));
            simd.u16_store(reduce_once(simd, reduced), out);
        }
    }
}

/// Adds adjacent lanes of `lo` and then of `hi` in memory order (ADDP).
#[inline(always)]
fn add_pairs<S: Neon>(simd: S, lo: S::U32, hi: S::U32) -> S::U32 {
    let even = simd.u32_permute2(lo, hi, simd.u32_load(&[0, 2, 4, 6]));
    let odd = simd.u32_permute2(lo, hi, simd.u32_load(&[1, 3, 5, 7]));
    simd.u32_add(even, odd)
}

/// Divides each lane of `sum` by `2^16` modulo `q` (Montgomery reduction).
///
/// For a lane below `2^16 * q`, the result is congruent to `2^-16` times the lane and is below
/// `2q`.
///
/// Write a lane as `high * 2^16 + low`. The multiple `m * q` of `q` with `m = low * q^-1 mod 2^16`
/// has the same low half as the lane, so the lane minus `m * q` is `2^16 * (high - p)`, where `p`
/// is the high half of `m * q`. Both `high` and `p` are below `q`, so the result `high - p + q` is
/// in `(0, 2q)`.
#[inline(always)]
fn montgomery<S: Simd>(simd: S, sum: S::U32) -> S::U32 {
    // The 16-bit lanes at even positions are the low halves. The products of the lanes at odd
    // positions are not used, and the mask clears them.
    let multiple = simd.u16_mul(simd.u32_as_u16(sum), simd.u16_splat(Q_INV));
    let subtrahend = simd.u32_and(
        simd.u16_as_u32(simd.u16_mul_high(multiple, simd.u16_splat(Q))),
        simd.u32_splat(0xffff),
    );
    simd.u32_sub(
        simd.u32_add(simd.u32_shr::<16>(sum), simd.u32_splat(Q as u32)),
        subtrahend,
    )
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the transforms against the algorithms of FIPS 203 written with one reduction per
    //! operation.

    use super::*;
    use crate::native::poly::fuzz::{poly, polys};
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::Operation;

    /// FIPS 203, Algorithm 9.
    fn reference_forward(f: &mut [u16; N]) {
        let mut i = 1;
        let mut len = N / 2;
        while len >= 2 {
            for start in (0..N).step_by(2 * len) {
                let zeta = ZETAS[i];
                i += 1;
                for j in start..start + len {
                    let t = field::mul(zeta, f[j + len]);
                    f[j + len] = (f[j] + Q - t) % Q;
                    f[j] = (f[j] + t) % Q;
                }
            }
            len /= 2;
        }
    }

    /// FIPS 203, Algorithm 10.
    fn reference_inverse(f: &mut [u16; N]) {
        let mut i = N / 2 - 1;
        let mut len = 2;
        while len <= N / 2 {
            for start in (0..N).step_by(2 * len) {
                let zeta = ZETAS[i];
                i -= 1;
                for j in start..start + len {
                    let t = f[j];
                    f[j] = (t + f[j + len]) % Q;
                    f[j + len] = field::mul(zeta, (f[j + len] + Q - t) % Q);
                }
            }
            len *= 2;
        }
        for coefficient in f {
            *coefficient = field::mul(*coefficient, 3303);
        }
    }

    /// FIPS 203, Algorithm 11, with Algorithm 12 for each pair.
    fn reference_multiply(f: &[u16; N], g: &[u16; N]) -> [u16; N] {
        let mut h = [0; N];
        for i in 0..N / 2 {
            let gamma = field::pow(ZETA, 2 * reverse(i) + 1);
            let (a0, a1, b0, b1) = (f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]);
            h[2 * i] = (field::mul(a0, b0) + field::mul(field::mul(a1, b1), gamma)) % Q;
            h[2 * i + 1] = (field::mul(a0, b1) + field::mul(a1, b0)) % Q;
        }
        h
    }

    /// Returns the product of `a` and `b` modulo `X^256 + 1`, one term at a time.
    fn schoolbook(a: &[u16; N], b: &[u16; N]) -> [u16; N] {
        let mut product = [0; N];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                // `X^256 = -1`, so a term past the last coefficient wraps with its sign flipped.
                let term = field::mul(x, y);
                let k = (i + j) % N;
                product[k] = (product[k] + if i + j < N { term } else { Q - term }) % Q;
            }
        }
        product
    }

    /// Runs [forward] on one polynomial.
    struct Forward(Poly);

    impl<S: Simd> Operation<S> for &Forward {
        type Output = Poly;

        fn portable(self, simd: S) -> Poly {
            let mut poly = self.0.clone();
            forward(simd, core::slice::from_mut(&mut poly));
            poly
        }
    }

    /// Runs [inverse] on one polynomial.
    struct Inverse(Poly);

    impl<S: Simd> Operation<S> for &Inverse {
        type Output = Poly;

        fn portable(self, simd: S) -> Poly {
            let mut poly = self.0.clone();
            inverse(simd, core::slice::from_mut(&mut poly));
            poly
        }
    }

    /// Runs [twist], [dot], and then [scale] if the flag is set, on two vectors of polynomials.
    struct Dot(Vec<Poly>, Vec<Poly>, bool);

    impl<S: Simd> Operation<S> for &Dot {
        type Output = Poly;

        fn portable(self, simd: S) -> Poly {
            let mut twisted = vec![Poly::ZERO; self.1.len()];
            twist(simd, &self.1, &mut twisted);
            let a: Vec<&Poly> = self.0.iter().collect();
            let mut output = Poly::ZERO;
            dot(simd, &a, &self.1, &twisted, &mut output);
            if self.2 {
                scale(simd, core::slice::from_mut(&mut output));
            }
            output
        }
    }

    /// Multiplies two polynomials through the domain of the NTT.
    struct Multiply(Poly, Poly);

    impl<S: Simd> Operation<S> for &Multiply {
        type Output = Poly;

        fn portable(self, simd: S) -> Poly {
            let mut factors = [self.0.clone(), self.1.clone()];
            forward(simd, &mut factors);
            let mut twisted = Poly::ZERO;
            twist(simd, &factors[1..], core::slice::from_mut(&mut twisted));
            let mut product = Poly::ZERO;
            dot(
                simd,
                &[&factors[0]],
                &factors[1..],
                core::slice::from_ref(&twisted),
                &mut product,
            );
            inverse(simd, core::slice::from_mut(&mut product));
            product
        }
    }

    /// A check of the transforms on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check [forward] against Algorithm 9.
        Forward,
        /// Check [inverse] against Algorithm 10.
        Inverse,
        /// Check [twist] and [dot] against a sum of products of Algorithm 11, and that [scale]
        /// undoes the factor of [dot].
        Dot,
        /// Check that the transforms and [dot] multiply two polynomials as the ring does.
        Multiply,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::Forward => {
                    let input = poly(u, Q)?;
                    let output = commonware_simd::check_dispatch(&Forward(input.clone()));
                    let mut expected = input.0;
                    reference_forward(&mut expected);
                    assert_eq!(output.0, expected);
                }
                Self::Inverse => {
                    let input = poly(u, Q)?;
                    let output = commonware_simd::check_dispatch(&Inverse(input.clone()));
                    let mut expected = input.0;
                    reference_inverse(&mut expected);
                    assert_eq!(output.0, expected.map(|value| field::mul(value, field::R)));
                }
                Self::Dot => {
                    let terms = u.int_in_range(0..=MAX_TERMS)?;
                    let scaled = u.arbitrary()?;
                    let (a, b) = (polys(u, terms, Q)?, polys(u, terms, Q)?);
                    let output =
                        commonware_simd::check_dispatch(&Dot(a.clone(), b.clone(), scaled));
                    let unscale = if scaled {
                        1
                    } else {
                        field::pow(field::R, Q as u32 - 2)
                    };
                    let mut expected = [0; N];
                    for (a, b) in a.iter().zip(&b) {
                        let product = reference_multiply(&a.0, &b.0);
                        for (sum, term) in expected.iter_mut().zip(product) {
                            *sum = (*sum + term) % Q;
                        }
                    }
                    assert_eq!(output.0, expected.map(|value| field::mul(value, unscale)));
                }
                Self::Multiply => {
                    let (a, b) = (poly(u, Q)?, poly(u, Q)?);
                    let product = commonware_simd::check_dispatch(&Multiply(a.clone(), b.clone()));
                    assert_eq!(product.0, schoolbook(&a.0, &b.0));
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
        fn constants() {
            assert_eq!(field::pow(ZETA, 128), Q - 1);
            assert_eq!(field::mul(128, 3303), 1);
            assert_eq!(&ZETAS[..4], &[1, 1729, 2580, 3289]);
        }

        #[test]
        fn minifuzz_forward() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Forward.run(u));
        }

        #[test]
        fn minifuzz_inverse() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Inverse.run(u));
        }

        #[test]
        fn minifuzz_dot() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Dot.run(u));
        }

        #[test]
        fn minifuzz_multiply() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(256)
                .test(|u| Plan::Multiply.run(u));
        }
    }
}
