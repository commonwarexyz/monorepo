//! The number-theoretic transform (NTT) of FIPS 204 and products in its domain.
//!
//! [forward] maps a polynomial of `Z_q[X] / (X^256 + 1)` to its values at the 256 primitive 512th
//! roots of unity, and [inverse] maps the values back. Polynomials multiply value by value in that
//! domain, which [dot] does.
//!
//! # Levels
//!
//! A transform runs eight levels in place. A level with distance `len` splits the 256 coefficients
//! into blocks of `2 * len` and pairs coefficient `j` of a block with coefficient `j + len`. A
//! butterfly replaces a pair with a sum and a difference, and multiplies one operand or one result
//! by a power of the root of unity `zeta`. Every butterfly of a block multiplies by the same power.
//! [forward] halves `len` from 128 down to 1, and [inverse] doubles it from 1 up to 128.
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
//! # Bounds
//!
//! The kernels reduce lazily (see [super::field]). Each states the bound of its inputs and outputs:
//!
//! ```text
//!   kernel    inputs below                      outputs below   outputs scaled by
//!   -------   -------------------------------   -------------   -----------------
//!   forward   q                                 17q             1
//!   dot       sum of products below 2^32 * q    q               2^-32
//!   inverse   q                                 q               2^32
//! ```
//!
//! [dot] reduces with Montgomery's method, which divides by `2^32`. Every inverse transform of
//! ML-DSA follows a product, so [inverse] multiplies by `2^32` while it divides by 256.
use super::{
    field::{self, NEG_Q_INV, Q, mul_shoup, reduce_once},
    poly::{MAX_LANES, N, Poly},
};
use commonware_simd::{Neon, Operation, Simd};

/// A primitive 512th root of unity modulo `q` (FIPS 204, Section 2.5).
const ZETA: u32 = 1753;

/// `ZETAS[m] = ZETA^brv(m)`, where `brv` reverses the eight bits of `m` (FIPS 204, Appendix B).
const ZETAS: [u32; N] = {
    let mut zetas = [0; N];
    let mut m = 0;
    while m < N {
        zetas[m] = field::pow(ZETA, (m as u8).reverse_bits() as u32);
        m += 1;
    }
    zetas
};

/// The factors that one level of a transform multiplies by, one per butterfly in memory order.
///
/// A level pairs coefficients `len` apart in blocks of `2 * len`, and every butterfly of a block
/// has the same factor. Storing a factor per butterfly lets a vector of any width load the factors
/// of its lanes.
struct Level {
    /// The factor `w` of each butterfly.
    value: [u32; N / 2],

    /// [field::shoup] of each `w`.
    shoup: [u32; N / 2],
}

impl Level {
    /// Returns the factors of the level that pairs coefficients `len` apart.
    ///
    /// A level with `blocks` blocks reads the indices of [ZETAS] from `blocks` to `2 * blocks - 1`.
    /// The forward transform reads them upward (FIPS 204, Algorithm 41), so block `b` reads index
    /// `blocks + b`. The inverse reads them downward (Algorithm 42), so block `b` reads index
    /// `2 * blocks - 1 - b`.
    const fn new(len: usize, inverse: bool) -> Self {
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

/// Levels of [forward], from `len = 128` down to `len = 1`.
static FORWARD: [Level; 8] = [
    Level::new(128, false),
    Level::new(64, false),
    Level::new(32, false),
    Level::new(16, false),
    Level::new(8, false),
    Level::new(4, false),
    Level::new(2, false),
    Level::new(1, false),
];

/// Levels of [inverse] from `len = 1` up to `len = 64`. The level `len = 128` has one factor, which
/// [INVERSE_LAST] holds multiplied by [INVERSE_SCALE].
static INVERSE: [Level; 7] = [
    Level::new(1, true),
    Level::new(2, true),
    Level::new(4, true),
    Level::new(8, true),
    Level::new(16, true),
    Level::new(32, true),
    Level::new(64, true),
];

/// `2^32 / 256 mod q`, which the last level of [inverse] multiplies every sum by.
const INVERSE_SCALE: u32 = field::mul(field::R, field::pow(256, Q - 2));

/// [INVERSE_SCALE] times the factor of the last level of [inverse], which multiplies every
/// difference.
const INVERSE_LAST: u32 = field::mul(INVERSE_SCALE, ZETAS[1]);

/// Lane indices that rearrange two vectors of coefficients in memory order into a vector of low
/// operands and a vector of high operands, and back.
///
/// The indices serve a level whose blocks are shorter than two vectors, so the two vectors span
/// several blocks.
struct Shuffle {
    /// Gathers the low half of every block that the two vectors span.
    low: [u32; MAX_LANES],

    /// Gathers the high half of every block that the two vectors span.
    high: [u32; MAX_LANES],

    /// Scatters the results of the butterflies to the first vector in memory order.
    first: [u32; MAX_LANES],

    /// Scatters the results of the butterflies to the second vector in memory order.
    second: [u32; MAX_LANES],
}

impl Shuffle {
    /// Returns the indices for vectors of `lanes` lanes and a level that pairs coefficients `len`
    /// apart. The level needs them when `len < lanes`.
    const fn new(lanes: usize, len: usize) -> Self {
        let mut low = [0; MAX_LANES];
        let mut high = [0; MAX_LANES];
        let mut memory = [0; 2 * MAX_LANES];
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
        let mut first = [0; MAX_LANES];
        let mut second = [0; MAX_LANES];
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

/// Applies the [butterfly] of [forward] if `FORWARD`, or else of [inverse], to every pair of
/// coefficients `LEN` apart, with the factors of `level`.
#[inline(always)]
fn level<S: Simd, const FORWARD: bool, const LEN: usize>(
    simd: S,
    coefficients: &mut [u32; N],
    level: &Level,
) {
    let lanes = S::U32_LANES;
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
                    simd.u32_load(low),
                    simd.u32_load(high),
                    simd.u32_load(w),
                    simd.u32_load(w_shoup),
                );
                simd.u32_store(a, low);
                simd.u32_store(b, high);
            }
        }
    } else {
        // Two vectors span several blocks. Gather the low halves of the blocks into one vector and
        // the high halves into another.
        let shuffle = const { Shuffle::new(S::U32_LANES, LEN) };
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
            let (x, y) = (simd.u32_load(first), simd.u32_load(second));
            let (a, b) = butterfly::<S, FORWARD, LEN>(
                simd,
                simd.u32_permute2(x, y, gather_low),
                simd.u32_permute2(x, y, gather_high),
                simd.u32_load(w),
                simd.u32_load(w_shoup),
            );
            simd.u32_store(simd.u32_permute2(a, b, scatter_first), first);
            simd.u32_store(simd.u32_permute2(a, b, scatter_second), second);
        }
    }
}

/// Returns the new pair for the low coefficient `a` and the high coefficient `b` of a pair `LEN`
/// apart, given their factor `w` and its Shoup quotient.
///
/// The butterfly of [forward] turns `(a, b)` into `(a + w * b, a - w * b)`. Both outputs are below
/// the bound of `a` plus `2q`. `b` must be below `2^31`.
///
/// The butterfly of [inverse] turns `(a, b)` into `(a + b, w * (b - a))`. Both inputs must be below
/// `LEN * q`. The sum is below twice that, and the product is below `2q`. Algorithm 42 multiplies
/// `a - b` by `-ZETAS[m]`. The butterfly multiplies `b - a` by `ZETAS[m]`, which is the same
/// product.
#[inline(always)]
fn butterfly<S: Simd, const FORWARD: bool, const LEN: usize>(
    simd: S,
    a: S::U32,
    b: S::U32,
    w: S::U32,
    w_shoup: S::U32,
) -> (S::U32, S::U32) {
    if FORWARD {
        // The product is below `2q`, so adding `2q` keeps the difference from wrapping.
        let product = mul_shoup(simd, b, w, w_shoup);
        let difference = simd.u32_sub(simd.u32_add(a, simd.u32_splat(2 * Q)), product);
        (simd.u32_add(a, product), difference)
    } else {
        // Adding the bound of `a`, a multiple of `q`, keeps the difference from wrapping.
        let difference = simd.u32_sub(simd.u32_add(b, simd.u32_splat(LEN as u32 * Q)), a);
        (simd.u32_add(a, b), mul_shoup(simd, difference, w, w_shoup))
    }
}

/// Replaces each polynomial with its values at the roots of unity (FIPS 204, Algorithm 41).
///
/// Coefficients must be below `q`. The values are below `17q`: each of the eight levels adds `2q`
/// to the bound of its inputs.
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
                level::<S, true, 1>(simd, coefficients, &FORWARD[7]);
            }
        },
    )
}

/// Replaces the values of each polynomial with `2^32` times its coefficients (FIPS 204,
/// Algorithm 42).
///
/// Inputs and outputs are below `q`.
///
/// Level `i`, counted from zero, takes inputs below `2^i * q` and returns sums and differences
/// below `2^(i+1) * q`. The last level is level 7, so its sums and differences are below
/// `2^8 * q < 2^31`, which [mul_shoup] accepts.
pub fn inverse<S: Simd>(simd: S, polys: &mut [Poly]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            let scale = simd.u32_splat(INVERSE_SCALE);
            let scale_shoup = simd.u32_splat(field::shoup(INVERSE_SCALE));
            let last = simd.u32_splat(INVERSE_LAST);
            let last_shoup = simd.u32_splat(field::shoup(INVERSE_LAST));
            for poly in polys.iter_mut() {
                let coefficients = &mut poly.0;
                level::<S, false, 1>(simd, coefficients, &INVERSE[0]);
                level::<S, false, 2>(simd, coefficients, &INVERSE[1]);
                level::<S, false, 4>(simd, coefficients, &INVERSE[2]);
                level::<S, false, 8>(simd, coefficients, &INVERSE[3]);
                level::<S, false, 16>(simd, coefficients, &INVERSE[4]);
                level::<S, false, 32>(simd, coefficients, &INVERSE[5]);
                level::<S, false, 64>(simd, coefficients, &INVERSE[6]);

                // The seven levels above leave every coefficient below `2^7 * q`, so adding that
                // multiple of `q` keeps the difference from wrapping. The last level multiplies
                // both outputs: the sum by the scale, and the difference by the scale times the
                // factor of the level.
                let (low, high) = coefficients.split_at_mut(N / 2);
                let vectors = low
                    .chunks_exact_mut(S::U32_LANES)
                    .zip(high.chunks_exact_mut(S::U32_LANES));
                for (low, high) in vectors {
                    let (a, b) = (simd.u32_load(low), simd.u32_load(high));
                    let sum = simd.u32_add(a, b);
                    let difference = simd.u32_sub(simd.u32_add(b, simd.u32_splat(Q << 7)), a);
                    let a = mul_shoup(simd, sum, scale, scale_shoup);
                    let b = mul_shoup(simd, difference, last, last_shoup);
                    simd.u32_store(reduce_once(simd, a), low);
                    simd.u32_store(reduce_once(simd, b), high);
                }
            }
        },
    )
}

/// Sets each value of `output` to `2^-32` times the sum, over `i`, of the product of the values of
/// `a[i]` and `b[i]` at the same position.
///
/// The sum over `i` of the product of the bounds of `a[i]` and `b[i]` must be below `2^32 * q`. Two
/// outputs of [forward] satisfy this, and so do seven products of a polynomial below `q` with an
/// output of [forward]. The values of `output` are below `q`.
///
/// # Panics
///
/// Panics if `a` and `b` differ in length.
pub fn dot<S: Simd>(simd: S, a: &[Poly], b: &[Poly], output: &mut Poly) {
    assert_eq!(a.len(), b.len());
    simd.execute(Dot { a, b, output })
}

struct Dot<'a> {
    a: &'a [Poly],
    b: &'a [Poly],
    output: &'a mut Poly,
}

impl<S: Simd> Operation<S> for Dot<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let Self { a, b, output } = self;
        let lanes = S::U32_LANES;
        for (index, output) in output.0.chunks_exact_mut(lanes).enumerate() {
            // Sum the 64-bit products of the even and of the odd lanes. The bound on the inputs
            // keeps each sum below `2^32 * q`.
            let mut even = simd.u64_splat(0);
            let mut odd = simd.u64_splat(0);
            for (a, b) in a.iter().zip(b) {
                let x = simd.u32_load(&a.0[index * lanes..]);
                let y = simd.u32_load(&b.0[index * lanes..]);
                even = simd.u64_add(even, simd.u32_mul_even(x, y));
                odd = simd.u64_add(odd, simd.u32_mul_odd(x, y));
            }

            // Montgomery reduction puts each result above a zero low word. Shift the even results
            // down before combining them with the odd results.
            //
            //   even >> 32    [e0  0 e2  0]
            //   odd           [ 0 o1  0 o3]
            //   OR            [e0 o1 e2 o3]
            let reduced = simd.u64_or(
                simd.u64_shr::<32>(montgomery(simd, even)),
                montgomery(simd, odd),
            );
            simd.u32_store(reduce_once(simd, simd.u64_as_u32(reduced)), output);
        }
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        const { assert!(S::U32_LANES == 4) };
        let Self { a, b, output } = self;
        let low_words = simd.u32_load(&[0, 2, 4, 6]);
        let high_words = simd.u32_load(&[1, 3, 5, 7]);
        let q = simd.u32_splat(Q);
        let inverse = simd.u32_splat(NEG_Q_INV);

        for (index, out) in output.0.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            // UMLAL and UMLAL2 accumulate contiguous halves of each vector.
            let mut lo = simd.u64_splat(0);
            let mut hi = simd.u64_splat(0);
            for (a, b) in a.iter().zip(b) {
                let x = simd.u32_load(&a.0[index * 4..]);
                let y = simd.u32_load(&b.0[index * 4..]);
                lo = simd.u32_widen_madd_lo(lo, x, y);
                hi = simd.u32_widen_madd_hi(hi, x, y);
            }

            // Use the low words to cancel the low halves of all four sums. The reduced values then
            // occupy the high words.
            //
            //   lo   = [L0 H0 L1 H1]    hi   = [L2 H2 L3 H3]
            //   UZP1 = [L0 L1 L2 L3]    UZP2 = [H0 H1 H2 H3]
            let low = simd.u32_permute2(simd.u64_as_u32(lo), simd.u64_as_u32(hi), low_words);
            let multiple = simd.u32_mul(low, inverse);
            lo = simd.u32_widen_madd_lo(lo, multiple, q);
            hi = simd.u32_widen_madd_hi(hi, multiple, q);
            let high = simd.u32_permute2(simd.u64_as_u32(lo), simd.u64_as_u32(hi), high_words);
            simd.u32_store(reduce_once(simd, high), out);
        }
    }
}

/// Adds to each lane of `sum` the multiple of `q` that clears its low word (Montgomery reduction).
///
/// For a lane below `2^32 * q`, the high word of the result is congruent to `2^-32` times the lane
/// and is below `2q`.
#[inline(always)]
fn montgomery<S: Simd>(simd: S, sum: S::U64) -> S::U64 {
    // The multiple of a 64-bit lane is the product in its low word, an even 32-bit lane.
    // `u32_mul_even` reads only the even lanes, so the products in the odd lanes do no harm.
    let multiple = simd.u32_mul(simd.u64_as_u32(sum), simd.u32_splat(NEG_Q_INV));
    simd.u64_add(sum, simd.u32_mul_even(multiple, simd.u32_splat(Q)))
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the transforms against the algorithms of FIPS 204 written with one reduction per
    //! operation.

    use super::*;
    use crate::native::poly::fuzz::poly;
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::Operation;

    /// Bound of the outputs of [forward].
    const FORWARD_BOUND: u32 = 17 * Q;

    /// FIPS 204, Algorithm 41.
    pub fn reference_forward(w: &mut [u32; N]) {
        let mut m = 0;
        let mut len = N / 2;
        while len >= 1 {
            for start in (0..N).step_by(2 * len) {
                m += 1;
                for j in start..start + len {
                    let t = field::mul(ZETAS[m], w[j + len]);
                    w[j + len] = (w[j] + Q - t) % Q;
                    w[j] = (w[j] + t) % Q;
                }
            }
            len /= 2;
        }
    }

    /// FIPS 204, Algorithm 42.
    pub fn reference_inverse(w: &mut [u32; N]) {
        let mut m = N;
        let mut len = 1;
        while len < N {
            for start in (0..N).step_by(2 * len) {
                m -= 1;
                for j in start..start + len {
                    let t = w[j];
                    w[j] = (t + w[j + len]) % Q;
                    w[j + len] = field::mul(Q - ZETAS[m], (t + Q - w[j + len]) % Q);
                }
            }
            len *= 2;
        }
        for coefficient in w {
            *coefficient = field::mul(*coefficient, 8_347_681);
        }
    }

    /// Returns the product of `a` and `b` modulo `X^256 + 1`, one term at a time.
    fn schoolbook(a: &[u32; N], b: &[u32; N]) -> [u32; N] {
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

    /// Runs [dot] on two vectors of polynomials.
    struct Dot(Vec<Poly>, Vec<Poly>);

    impl<S: Simd> Operation<S> for &Dot {
        type Output = Poly;

        fn portable(self, simd: S) -> Poly {
            let mut output = Poly::ZERO;
            dot(simd, &self.0, &self.1, &mut output);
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
            let mut product = Poly::ZERO;
            dot(simd, &factors[..1], &factors[1..], &mut product);
            inverse(simd, core::slice::from_mut(&mut product));
            product
        }
    }

    /// Checks [forward] on `input` against Algorithm 41 and its output bound.
    fn check_forward(input: Poly) {
        let output = commonware_simd::check_dispatch(&Forward(input.clone()));
        assert!(output.0.iter().all(|&value| value < FORWARD_BOUND));
        let mut expected = input.0;
        reference_forward(&mut expected);
        assert_eq!(output.0.map(|value| value % Q), expected);
    }

    /// A check of the transforms on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check [forward] against Algorithm 41 and its output bound.
        Forward,
        /// Check [inverse] against Algorithm 42.
        Inverse,
        /// Check [dot] against a sum of products reduced one at a time, at both of its input
        /// bounds.
        Dot,
        /// Check that the transforms and [dot] multiply two polynomials as the ring does.
        Multiply,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::Forward => check_forward(poly(u, Q)?),
                Self::Inverse => {
                    let input = poly(u, Q)?;
                    let output = commonware_simd::check_dispatch(&Inverse(input.clone()));
                    let mut expected = input.0;
                    reference_inverse(&mut expected);
                    assert_eq!(output.0, expected.map(|value| field::mul(value, field::R)));
                }
                Self::Dot => {
                    // Either one product of two outputs of the forward transform, or up to seven
                    // products of a canonical polynomial with such an output.
                    let (terms, bound) = if u.arbitrary()? {
                        (1, FORWARD_BOUND)
                    } else {
                        (u.int_in_range(0..=7)?, Q)
                    };
                    let a = (0..terms)
                        .map(|_| poly(u, bound))
                        .collect::<arbitrary::Result<Vec<_>>>()?;
                    let b = (0..terms)
                        .map(|_| poly(u, FORWARD_BOUND))
                        .collect::<arbitrary::Result<Vec<_>>>()?;
                    let output = commonware_simd::check_dispatch(&Dot(a.clone(), b.clone()));
                    let unscale = field::pow(field::R, Q - 2);
                    let expected: [u32; N] = core::array::from_fn(|i| {
                        let sum = a.iter().zip(&b).fold(0, |sum, (a, b)| {
                            (sum + field::mul(a.0[i] % Q, b.0[i] % Q)) % Q
                        });
                        field::mul(sum, unscale)
                    });
                    assert_eq!(output.0, expected);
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

        /// Checks a butterfly of [forward] that subtracts a product above `q` from zero.
        ///
        /// For the inverse of a factor, Shoup's quotient is one below the quotient of the product
        /// by `q`, so the product comes out as `q + 1`. Only an offset above `q` keeps the
        /// difference from wrapping.
        #[test]
        fn forward_subtracts_product_above_q() {
            let factor = ZETAS[1];
            let inverse = field::pow(factor, Q - 2);
            let quotient = (u64::from(inverse) * u64::from(field::shoup(factor))) >> 31;
            assert_eq!(
                u64::from(inverse) * u64::from(factor) - quotient * u64::from(Q),
                u64::from(Q) + 1
            );

            // The first level multiplies the high half by the factor and subtracts the products
            // from the low half.
            let mut input = Poly::ZERO;
            input.0[N / 2..].fill(inverse);
            check_forward(input);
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
