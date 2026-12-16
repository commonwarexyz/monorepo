//! Integer arithmetic on lanes of binary64 bit patterns.
//!
//! The signing domain contains normal values and signed zeros. Each lane must round exactly like
//! the scalar `FLR` operations. Subnormals, infinities and NaNs are outside this domain.

use commonware_simd::{ArmV9, Operation, Simd, X86V4C};

/// Clears the sign bit for magnitude comparisons.
const M63: u64 = 0x7FFF_FFFF_FFFF_FFFF;

/// Selects the 52 stored fraction bits.
const M52: u64 = 0x000F_FFFF_FFFF_FFFF;

/// Sign bit of a binary64 value.
const SIGN_BIT: u64 = 1u64 << 63;

/// Implicit leading bit of a normal significand.
const BIT52: u64 = 1u64 << 52;

/// Low limb of a significand split into 25 and 28 bits.
const M25: u64 = 0x01FF_FFFF;

/// Use vector arithmetic on profiles that count leading zeros in each 64-bit lane.
pub(super) struct UseVectorFlr;

impl<S: Simd> Operation<S> for UseVectorFlr {
    type Output = bool;

    #[inline(always)]
    fn portable(self, _: S) -> bool {
        false
    }

    #[inline(always)]
    fn x86_v4c(self, _: S) -> bool
    where
        S: X86V4C,
    {
        true
    }

    #[inline(always)]
    fn arm_v9(self, _: S) -> bool
    where
        S: ArmV9,
    {
        true
    }
}

/// Returns all-ones in each lane whose bit 63 is set, and zero otherwise.
#[inline(always)]
fn sign_mask<S: Simd>(simd: S, x: S::U64) -> S::U64 {
    simd.u64_sub(simd.u64_splat(0), simd.u64_shr::<63>(x))
}

/// Packs sign `s` (0 or 1), biased exponent `e_biased = e + 1076`, and 55-bit sticky mantissa
/// `m` into IEEE-754 `binary64` bits with roundTiesToEven.
#[inline(always)]
fn flr_make<S: Simd>(simd: S, s: S::U64, e_biased: S::U64, m: S::U64) -> S::U64 {
    let z = simd.u64_and(m, simd.u64_shr::<1>(m));
    let cc = simd.u64_and(simd.u64_or(z, simd.u64_shr::<1>(z)), simd.u64_splat(1));
    let s_part = simd.u64_shl::<63>(s);
    let e_part = simd.u64_shl::<52>(e_biased);
    let m_part = simd.u64_shr::<2>(m);
    simd.u64_add(simd.u64_add(simd.u64_add(s_part, e_part), m_part), cc)
}

/// Same as `flr_make`, clamping the encoded exponent to 0 when `m == 0`.
#[inline(always)]
fn flr_make_z<S: Simd>(simd: S, s: S::U64, e_biased: S::U64, m: S::U64) -> S::U64 {
    let nz = simd.u64_sub(simd.u64_splat(0), simd.u64_shr::<54>(m));
    flr_make(simd, s, simd.u64_and(e_biased, nz), m)
}

/// Negates every lane by flipping bit 63.
#[inline(always)]
pub(crate) fn flr_neg<S: Simd>(simd: S, x: S::U64) -> S::U64 {
    simd.u64_xor(x, simd.u64_splat(SIGN_BIT))
}

/// Divides every lane by 2, leaving zero unchanged.
#[inline(always)]
pub(crate) fn flr_half<S: Simd>(simd: S, x: S::U64) -> S::U64 {
    let step = simd.u64_splat(BIT52);
    let y = simd.u64_sub(x, step);
    let fix = simd.u64_and(simd.u64_shr::<11>(simd.u64_xor(x, y)), step);
    simd.u64_add(y, fix)
}

/// Shifts right and folds discarded bits into bit 0. The input must be zero for `n >= 60`.
#[inline(always)]
fn sticky_shr_6bit<S: Simd>(simd: S, yu: S::U64, n: S::U64) -> S::U64 {
    let zero = simd.u64_splat(0);
    let shifted = simd.u64_shr_var(yu, n);

    // At n = 0 the left shift by 64 produces zero, so the sticky bit stays clear.
    let dropped = simd.u64_shl_var(yu, simd.u64_sub(simd.u64_splat(64), n));
    let sticky = simd.u64_shr::<63>(simd.u64_or(dropped, simd.u64_sub(zero, dropped)));
    simd.u64_or(shifted, sticky)
}

/// Shifts each nonzero lane left until bit 63 is set and returns the shift count. Zero lanes stay
/// zero. Their shift counts are unspecified because `flr_make_z` discards their exponents.
struct Norm64Op<S: Simd>(S::U64);

impl<S: Simd> Operation<S> for Norm64Op<S> {
    type Output = (S::U64, S::U64);

    #[inline(always)]
    fn portable(self, simd: S) -> (S::U64, S::U64) {
        let mut zu = self.0;
        let zero = simd.u64_splat(0);
        let one = simd.u64_splat(1);
        let mut c = zero;

        macro_rules! step {
            ($sh:literal, $top_sh:literal) => {{
                let hi = simd.u64_shr::<$top_sh>(zu);
                let nz = simd.u64_shr::<63>(simd.u64_or(hi, simd.u64_sub(zero, hi)));
                let top_zero = simd.u64_sub(nz, one);
                zu = simd.u64_select(top_zero, simd.u64_shl::<$sh>(zu), zu);
                c = simd.u64_add(c, simd.u64_and(top_zero, simd.u64_splat($sh)));
            }};
        }

        step!(32, 32);
        step!(16, 48);
        step!(8, 56);
        step!(4, 60);
        step!(2, 62);
        step!(1, 63);
        (zu, c)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> (S::U64, S::U64)
    where
        S: X86V4C,
    {
        let c = simd.u64_leading_zeros(self.0);
        (simd.u64_shl_var(self.0, c), c)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> (S::U64, S::U64)
    where
        S: ArmV9,
    {
        let c = simd.u64_leading_zeros(self.0);
        (simd.u64_shl_var(self.0, c), c)
    }
}

#[inline(always)]
fn norm64_vec<S: Simd>(simd: S, zu: S::U64) -> (S::U64, S::U64) {
    simd.execute(Norm64Op(zu))
}

/// IEEE-754 `binary64` addition across all `U64` lanes using integer operations only.
#[inline(always)]
pub(crate) fn flr_add<S: Simd>(simd: S, x: S::U64, y: S::U64) -> S::U64 {
    add_or_sub::<S, false>(simd, x, y)
}

/// Addition and subtraction use the same magnitude ordering and exponent alignment.
#[inline(always)]
fn add_or_sub<S: Simd, const SUB: bool>(simd: S, x: S::U64, y: S::U64) -> S::U64 {
    let zero = simd.u64_splat(0);
    let one = simd.u64_splat(1);
    let m63 = simd.u64_splat(M63);
    let m52 = simd.u64_splat(M52);
    let mask11 = simd.u64_splat(0x7FF);

    // Order by magnitude. On a tie, swap if the first operand is negative
    // so that exact cancellation produces positive zero.
    let za = simd.u64_sub(simd.u64_and(x, m63), simd.u64_and(y, m63));
    let za = simd.u64_or(za, simd.u64_and(simd.u64_sub(za, one), x));
    let swap = sign_mask(simd, za);
    let m = simd.u64_and(simd.u64_xor(x, y), swap);
    let x = simd.u64_xor(x, m);
    let y = simd.u64_xor(y, m);

    // Extract sign, exponent, and mantissa scaled to [2^55, 2^56-1] (or 0 when operand is 0).
    let ex_s = simd.u64_shr::<52>(x);
    let sx = simd.u64_shr::<11>(ex_s);
    let ex = simd.u64_and(ex_s, mask11);
    let xu = simd.u64_or(
        simd.u64_shl::<3>(simd.u64_and(x, m52)),
        simd.u64_shl::<55>(simd.u64_shr::<11>(simd.u64_add(ex, mask11))),
    );

    let ey_s = simd.u64_shr::<52>(y);
    let sy = simd.u64_shr::<11>(ey_s);
    let ey = simd.u64_and(ey_s, mask11);
    let yu = simd.u64_or(
        simd.u64_shl::<3>(simd.u64_and(y, m52)),
        simd.u64_shl::<55>(simd.u64_shr::<11>(simd.u64_add(ey, mask11))),
    );

    // Shift the smaller mantissa with a sticky bit. A gap of 60 or more drops it entirely.
    let n = simd.u64_sub(ex, ey);
    let keep = sign_mask(simd, simd.u64_sub(n, simd.u64_splat(60)));
    let yu = sticky_shr_6bit(simd, simd.u64_and(yu, keep), n);

    // Negating the second input changes the result sign exactly when
    // that input moved to the first position. The magnitude order and
    // the tie break depend only on the first sign and both magnitudes.
    let dm = simd.u64_sub(zero, simd.u64_xor(sx, sy));
    let delta = simd.u64_sub(yu, simd.u64_and(simd.u64_shl::<1>(yu), dm));
    let (zu, sx) = if SUB {
        (
            simd.u64_sub(xu, delta),
            simd.u64_xor(sx, simd.u64_and(swap, one)),
        )
    } else {
        (simd.u64_add(xu, delta), sx)
    };

    // Normalize to [2^63, 2^64-1], shrink by 9 with sticky bit, and round.
    let (zu, c) = norm64_vec(simd, zu);
    let m511 = simd.u64_splat(0x1FF);
    let zu = simd.u64_shr::<9>(simd.u64_or(zu, simd.u64_add(simd.u64_and(zu, m511), m511)));
    let e_biased = simd.u64_sub(simd.u64_add(ex, simd.u64_splat(7)), c);

    flr_make_z(simd, sx, e_biased, zu)
}

/// IEEE-754 `binary64` subtraction across all `U64` lanes.
#[inline(always)]
pub(crate) fn flr_sub<S: Simd>(simd: S, x: S::U64, y: S::U64) -> S::U64 {
    add_or_sub::<S, true>(simd, x, y)
}

/// IEEE-754 `binary64` multiplication across all `U64` lanes using integer operations only.
#[inline(always)]
pub(crate) fn flr_mul<S: Simd>(simd: S, x: S::U64, y: S::U64) -> S::U64 {
    let m52 = simd.u64_splat(M52);
    let bit52 = simd.u64_splat(BIT52);
    let m25 = simd.u64_splat(M25);
    let one = simd.u64_splat(1);
    let mask11 = simd.u64_splat(0x7FF);

    let xu = simd.u64_or(simd.u64_and(x, m52), bit52);
    let yu = simd.u64_or(simd.u64_and(y, m52), bit52);

    // Split each 53-bit mantissa into 25 low bits and 28 high bits in even u32 lanes.
    let x0 = simd.u64_as_u32(simd.u64_and(xu, m25));
    let x1 = simd.u64_as_u32(simd.u64_shr::<25>(xu));
    let y0 = simd.u64_as_u32(simd.u64_and(yu, m25));
    let y1 = simd.u64_as_u32(simd.u64_shr::<25>(yu));

    // Let B = 2^25. Each cross product is at most (2^28 - 1)(B - 1),
    // so both products and the carry from the low limb fit in 54 bits.
    //
    //   x * y = x1*y1*B^2 + (x1*y0 + x0*y1)*B + x0*y0
    let low = simd.u32_mul_even(x0, y0);
    let cross = simd.u64_add(simd.u32_mul_even(x1, y0), simd.u32_mul_even(x0, y1));
    let middle = simd.u64_add(cross, simd.u64_shr::<25>(low));
    let high = simd.u64_add(simd.u32_mul_even(x1, y1), simd.u64_shr::<25>(middle));

    // The low 25 bits of each of the first two limbs supply the sticky bit.
    let tail = simd.u64_and(simd.u64_or(low, middle), m25);
    let zu = simd.u64_or(high, simd.u64_shr::<25>(simd.u64_add(tail, m25)));

    // Normalize [2^54, 2^56-1] to [2^54, 2^55-1] while preserving sticky bit.
    let es = simd.u64_and(simd.u64_shr::<55>(zu), one);
    let es_mask = simd.u64_sub(simd.u64_splat(0), es);
    let zu_shifted = simd.u64_or(simd.u64_shr::<1>(zu), simd.u64_and(zu, one));
    let zu = simd.u64_select(es_mask, zu_shifted, zu);

    // The biased exponent is `ex + ey - 2100 + es + 1076 = ex + ey + es - 1024`.
    let ex = simd.u64_and(simd.u64_shr::<52>(x), mask11);
    let ey = simd.u64_and(simd.u64_shr::<52>(y), mask11);
    let e_biased = simd.u64_sub(simd.u64_add(simd.u64_add(ex, ey), es), simd.u64_splat(1024));
    let s = simd.u64_shr::<63>(simd.u64_xor(x, y));

    // Clamp mantissa and biased exponent to 0 if either operand was zero.
    let dz = sign_mask(
        simd,
        simd.u64_or(simd.u64_sub(ex, one), simd.u64_sub(ey, one)),
    );
    let e_biased = simd.u64_andnot(e_biased, dz);
    let zu = simd.u64_andnot(zu, dz);

    flr_make(simd, s, e_biased, zu)
}

/// IEEE-754 `binary64` division across all `U64` lanes using integer operations only.
#[inline(always)]
pub(crate) fn flr_div<S: Simd>(simd: S, x: S::U64, y: S::U64) -> S::U64 {
    let zero = simd.u64_splat(0);
    let one = simd.u64_splat(1);
    let m52 = simd.u64_splat(M52);
    let bit52 = simd.u64_splat(BIT52);
    let mask11 = simd.u64_splat(0x7FF);

    let mut xu = simd.u64_or(simd.u64_and(x, m52), bit52);
    let yu = simd.u64_or(simd.u64_and(y, m52), bit52);

    let mut q = zero;

    // Generate 55 quotient bits with the same number of steps in every lane.
    for _ in 0..55 {
        let b = simd.u64_sub(simd.u64_shr::<63>(simd.u64_sub(xu, yu)), one);
        xu = simd.u64_sub(xu, simd.u64_and(b, yu));
        q = simd.u64_or(q, simd.u64_and(b, one));
        xu = simd.u64_shl::<1>(xu);
        q = simd.u64_shl::<1>(q);
    }

    // A nonzero remainder contributes the sticky bit before normalization.
    q = simd.u64_or(
        q,
        simd.u64_shr::<63>(simd.u64_or(xu, simd.u64_sub(zero, xu))),
    );

    let es = simd.u64_and(simd.u64_shr::<55>(q), one);
    let es_mask = simd.u64_sub(zero, es);
    let q_shifted = simd.u64_or(simd.u64_shr::<1>(q), simd.u64_and(q, one));
    let q = simd.u64_select(es_mask, q_shifted, q);

    // Rebias the quotient exponent. The 55 shifts give
    // `ex - ey - 55 + es + 1076 = ex - ey + 1021 + es`.
    let ex = simd.u64_and(simd.u64_shr::<52>(x), mask11);
    let ey = simd.u64_and(simd.u64_shr::<52>(y), mask11);
    let e_biased = simd.u64_add(simd.u64_add(simd.u64_sub(ex, ey), simd.u64_splat(1021)), es);
    let s = simd.u64_shr::<63>(simd.u64_xor(x, y));

    // A zero numerator has no implicit leading bit. Clear the entire quotient in that lane.
    let dz = sign_mask(simd, simd.u64_sub(ex, one));
    let e_biased = simd.u64_andnot(e_biased, dz);
    let s = simd.u64_andnot(s, dz);
    let q = simd.u64_andnot(q, dz);

    flr_make(simd, s, e_biased, q)
}

/// Complex multiplication `(x_re + i*x_im) * (y_re + i*y_im)` across all `U64` lanes.
#[inline(always)]
pub(crate) fn flc_mul<S: Simd>(
    simd: S,
    x_re: S::U64,
    x_im: S::U64,
    y_re: S::U64,
    y_im: S::U64,
) -> (S::U64, S::U64) {
    let re = flr_sub(simd, flr_mul(simd, x_re, y_re), flr_mul(simd, x_im, y_im));
    let im = flr_add(simd, flr_mul(simd, x_re, y_im), flr_mul(simd, x_im, y_re));
    (re, im)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fn_dsa::sign::flr::FLR;
    use commonware_simd::{Operation, check_consistent, dispatch};
    use core::array;

    struct FlrBatchOp {
        xs: [u64; 16],
        ys: [u64; 16],
    }

    impl<S: Simd> Operation<S> for FlrBatchOp {
        type Output = ([u64; 16], [u64; 16], [u64; 16], [u64; 16], [u64; 16]);

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let mut add = [0u64; 16];
            let mut sub = [0u64; 16];
            let mut mul = [0u64; 16];
            let mut div = [0u64; 16];
            let mut half = [0u64; 16];
            let lanes = S::U64_LANES;
            let mut i = 0;
            while i < 16 {
                let vx = simd.u64_load(&self.xs[i..]);
                let vy = simd.u64_load(&self.ys[i..]);
                simd.u64_store(flr_add(simd, vx, vy), &mut add[i..]);
                simd.u64_store(flr_sub(simd, vx, vy), &mut sub[i..]);
                simd.u64_store(flr_mul(simd, vx, vy), &mut mul[i..]);
                simd.u64_store(flr_div(simd, vx, vy), &mut div[i..]);
                simd.u64_store(flr_half(simd, vx), &mut half[i..]);
                i += lanes;
            }
            (add, sub, mul, div, half)
        }
    }

    /// Scalar and vector operations must agree bit for bit on cancellation, rounding and alignment.
    #[test]
    fn flr_simd_bit_exact_against_scalar_emulation() {
        // Edge-case values spanning zeros, signs, rounding ties, and wide exponent gaps.
        let specials: [u64; 16] = [
            FLR::ZERO.0,
            FLR::NZERO.0,
            FLR::ONE.0,
            (-FLR::ONE).0,
            FLR::scaled(1, -52).0,
            FLR::scaled(-1, -52).0,
            FLR::scaled(1, -53).0,
            FLR::scaled(1, -59).0,
            FLR::scaled(1, -60).0,
            FLR::scaled(0x001F_FFFF_FFFF_FFFF, 0).0,
            FLR::scaled(-0x001F_FFFF_FFFF_FFFF, 0).0,
            FLR::scaled(6004310871091074, -66).0,
            FLR::scaled(5435486223186882, -55).0,
            FLR::scaled(12289, 10).0,
            FLR::scaled(-12289, -100).0,
            FLR::scaled(0x0015_5555_5555_5555, 20).0,
        ];

        // Avoid dividing by zero in the div lane while keeping zero in add/sub/mul/half.
        let mut ys = specials;
        ys[0] = FLR::ONE.0;
        ys[1] = (-FLR::ONE).0;

        // Compare each result bit for bit with scalar emulation, including the sign of zero.
        check_consistent(|| FlrBatchOp { xs: specials, ys });
        let (add, sub, mul, div, half) = dispatch(FlrBatchOp { xs: specials, ys });
        for i in 0..16 {
            let x = FLR(specials[i]);
            let y = FLR(ys[i]);
            assert_eq!(
                add[i],
                (x + y).0,
                "addition must match scalar rounding for case {i}"
            );
            assert_eq!(
                sub[i],
                (x - y).0,
                "subtraction must match scalar rounding for case {i}"
            );
            assert_eq!(
                mul[i],
                (x * y).0,
                "multiplication must match scalar rounding for case {i}"
            );
            assert_eq!(
                div[i],
                (x / y).0,
                "division must match scalar rounding for case {i}"
            );
            assert_eq!(
                half[i],
                x.half().0,
                "halving must match scalar rounding for case {i}"
            );
        }

        // Opposite signs exercise exact cancellation in addition as well as subtraction.
        let opposite = ys.map(|y| y ^ SIGN_BIT);
        let (add, sub, ..) = dispatch(FlrBatchOp {
            xs: specials,
            ys: opposite,
        });
        for i in 0..16 {
            let (x, y) = (FLR(specials[i]), FLR(opposite[i]));
            assert_eq!(add[i], (x + y).0);
            assert_eq!(sub[i], (x - y).0);
        }

        // Sample 4,096 pairs with biased exponents from 800 to 1099, allowing signed zero in the
        // numerator.
        let mut st = 0x1234_5678_9abc_def0u64;
        let mut next_u64 = || {
            st = st
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            st
        };
        let mut gen_flr = |allow_zero: bool| -> u64 {
            let r = next_u64();
            if allow_zero && (r & 15) == 0 {
                return r & SIGN_BIT;
            }
            let sign = r & SIGN_BIT;
            let exp = 800 + ((r >> 52) % 300);
            let mant = r & M52;
            sign | (exp << 52) | mant
        };

        // Check all five operations on the same sequence of input pairs.
        for _ in 0..256 {
            let xs = array::from_fn(|_| gen_flr(true));
            let ys = array::from_fn(|_| gen_flr(false));
            let (add, sub, mul, div, half) = dispatch(FlrBatchOp { xs, ys });
            for i in 0..16 {
                let x = FLR(xs[i]);
                let y = FLR(ys[i]);
                assert_eq!(add[i], (x + y).0);
                assert_eq!(sub[i], (x - y).0);
                assert_eq!(mul[i], (x * y).0);
                assert_eq!(div[i], (x / y).0);
                assert_eq!(half[i], x.half().0);
            }
        }
    }
}
