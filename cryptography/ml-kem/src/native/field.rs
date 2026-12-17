//! Arithmetic modulo the prime `q` of FIPS 203.
//!
//! A coefficient is stored as a `u16` that is congruent to it modulo `q`. The `u16` is canonical
//! when it is below `q`. A `u16` has four bits more than `q`, so kernels let coefficients grow past
//! `q` and document the bound of every input and output.
//!
//! # Multiplication
//!
//! Kernels multiply modulo `q` in two ways. Both replace the division by `q` with multiplications.
//!
//! [mul_shoup] multiplies by a constant `w`, such as the power of a root of unity in a transform.
//! [shoup] computes `floor(w * 2^15 / q)` ahead of time, and one multiplication by it estimates the
//! quotient of the product by `q`. The result is congruent to the product itself, so a transform
//! keeps its coefficients as plain residues.
//!
//! [super::ntt::dot] multiplies two values that both vary. It sums their 32-bit products and
//! reduces the sum once with Montgomery's method, which returns the sum divided by `2^16` modulo
//! `q`.
use commonware_simd::{Neon, Operation, Simd};

/// The modulus `q = 13 * 2^8 + 1`.
pub const Q: u16 = 3329;

/// `q^-1 mod 2^16`, the constant of Montgomery reduction.
pub const Q_INV: u16 = {
    // `q` is its own inverse modulo 8, which gives three correct low bits. Each step doubles the
    // number of correct bits.
    let mut inverse = Q;
    let mut step = 0;
    while step < 3 {
        inverse = inverse.wrapping_mul(2u16.wrapping_sub(Q.wrapping_mul(inverse)));
        step += 1;
    }
    inverse
};

/// `2^16 mod q`, the factor that Montgomery reduction divides by.
pub const R: u16 = ((1u32 << 16) % Q as u32) as u16;

/// Returns `a * b mod q`.
pub const fn mul(a: u16, b: u16) -> u16 {
    ((a as u32 * b as u32) % Q as u32) as u16
}

/// Returns `base^exponent mod q`.
pub const fn pow(base: u16, mut exponent: u32) -> u16 {
    let mut power = base % Q;
    let mut result = 1;
    while exponent != 0 {
        if exponent & 1 == 1 {
            result = mul(result, power);
        }
        power = mul(power, power);
        exponent >>= 1;
    }
    result
}

/// Returns `floor(w * 2^15 / q)`, the quotient that [mul_shoup] needs to multiply by `w < q`.
pub const fn shoup(w: u16) -> u16 {
    assert!(w < Q);
    (((w as u32) << 15) / Q as u32) as u16
}

/// Multiplies each lane of `a` by a constant with Shoup's method.
///
/// `w` holds the constants, each below `q`, and `w_shoup` holds [shoup] of each. Every lane of `a`
/// must be below `2^15`. Each lane of the result is congruent to `a * w` modulo `q` and is below
/// `2q`.
///
/// The kernel estimates the quotient of `a * w` by `q` as `t = floor(a * w_shoup / 2^15)`. Rounding
/// `w_shoup` down takes less than `a / 2^15 < 1` from the quotient, and rounding `t` down takes
/// less than one more. So `t` is the quotient or one less, and `a * w - t * q` is in `[0, 2q)`.
/// That fits a lane, so the kernel computes only the low half of each of the two products.
#[inline(always)]
pub fn mul_shoup<S: Simd>(simd: S, a: S::U16, w: S::U16, w_shoup: S::U16) -> S::U16 {
    let quotient = simd.execute(ShoupQuotient::<S>(a, w_shoup));
    simd.u16_sub(
        simd.u16_mul(a, w),
        simd.u16_mul(quotient, simd.u16_splat(Q)),
    )
}

/// Computes `floor(a * w_shoup / 2^15)` in each lane, for lanes of `a` and `w_shoup` below `2^15`.
struct ShoupQuotient<S: Simd>(S::U16, S::U16);

impl<S: Simd> Operation<S> for ShoupQuotient<S> {
    type Output = S::U16;

    /// The quotient is the high half of the 32-bit product `2a * w_shoup`.
    #[inline(always)]
    fn portable(self, simd: S) -> S::U16 {
        let Self(a, w_shoup) = self;
        simd.u16_mul_high(simd.u16_add(a, a), w_shoup)
    }

    /// SQDMULH returns the high half of twice the product of two signed lanes. Both operands are
    /// below `2^15`, so they are the same numbers when signed.
    #[inline(always)]
    fn neon(self, simd: S) -> S::U16
    where
        S: Neon,
    {
        simd.u16_doubling_mul_high(self.0, self.1)
    }
}

/// Subtracts `m` from each lane that is at least `m`.
///
/// Lanes below `2m` come out below `m`.
#[inline(always)]
pub fn trim<S: Simd>(simd: S, a: S::U16, m: u16) -> S::U16 {
    // Subtracting `m` from a lane below `m` wraps to a number above the lane, so the minimum
    // keeps the lane.
    simd.u16_min(a, simd.u16_sub(a, simd.u16_splat(m)))
}

/// Subtracts `q` from each lane that is at least `q`.
///
/// Lanes below `2q` become canonical.
#[inline(always)]
pub fn reduce_once<S: Simd>(simd: S, a: S::U16) -> S::U16 {
    trim(simd, a, Q)
}

/// Makes every lane canonical, whatever its value.
///
/// The kernel estimates the quotient of `a` by `q` as `t = floor(a * 19 / 2^16)`, where
/// `19 = floor(2^16 / q)`. Rounding 19 down takes `a * 2285 / (q * 2^16)` from the quotient, which
/// is below 0.69, and rounding `t` down takes less than one more. So `t` is the quotient or one
/// less, and `a - t * q` is in `[0, 2q)`.
#[inline(always)]
pub fn reduce<S: Simd>(simd: S, a: S::U16) -> S::U16 {
    const { assert!((1u32 << 16) / Q as u32 == 19) };
    let quotient = simd.u16_mul_high(a, simd.u16_splat(19));
    reduce_once(
        simd,
        simd.u16_sub(a, simd.u16_mul(quotient, simd.u16_splat(Q))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::check_dispatch;

    #[test]
    fn constants() {
        assert_eq!(Q, 13 * (1 << 8) + 1);
        assert_eq!(Q.wrapping_mul(Q_INV), 1);
        assert_eq!(R, 2285);
    }

    /// Runs [reduce] on every number that a lane holds, in order.
    struct Reduce;

    impl<S: Simd> Operation<S> for &Reduce {
        type Output = Vec<u16>;

        fn portable(self, simd: S) -> Vec<u16> {
            let mut lanes: Vec<u16> = (0..=u16::MAX).collect();
            for lanes in lanes.chunks_exact_mut(S::U16_LANES) {
                simd.u16_store(reduce(simd, simd.u16_load(lanes)), lanes);
            }
            lanes
        }
    }

    /// Multiplies every number below `2^15`, in order, by the constant with [mul_shoup].
    struct MulShoup(u16);

    impl<S: Simd> Operation<S> for &MulShoup {
        type Output = Vec<u16>;

        fn portable(self, simd: S) -> Vec<u16> {
            let w = simd.u16_splat(self.0);
            let w_shoup = simd.u16_splat(shoup(self.0));
            let mut lanes: Vec<u16> = (0..1 << 15).collect();
            for lanes in lanes.chunks_exact_mut(S::U16_LANES) {
                simd.u16_store(mul_shoup(simd, simd.u16_load(lanes), w, w_shoup), lanes);
            }
            lanes
        }
    }

    /// Checks [reduce] on every number that a lane holds.
    ///
    /// The kernel divides by multiplying with an approximation of the inverse of `q`, and a
    /// check of every input confirms that it reduces each. [super::ntt::forward], its one caller,
    /// passes lanes below `10q` only.
    #[test]
    fn every_lane_reduces() {
        let reduced = check_dispatch(&Reduce);
        for (a, reduced) in (0..=u16::MAX).zip(reduced) {
            assert_eq!(reduced, a % Q, "lane {a}");
        }
    }

    /// Checks [mul_shoup] on every pair of inputs that it accepts: every number below `2^15`
    /// times every constant below `q`, with one constant in all the lanes of a vector.
    ///
    /// The transforms multiply lanes below `9q`, which is close to `2^15`, and their own
    /// checks cannot tell how large the lanes of a drawn polynomial get.
    #[test]
    fn every_product() {
        for w in 0..Q {
            let products = check_dispatch(&MulShoup(w));
            for (a, product) in (0..1 << 15).zip(products) {
                assert!(
                    product < 2 * Q && product % Q == mul(a % Q, w),
                    "{a} * {w} gave {product}"
                );
            }
        }
    }
}
