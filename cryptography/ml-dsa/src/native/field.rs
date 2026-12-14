//! Arithmetic modulo the prime `q` of FIPS 204.
//!
//! A coefficient is stored as a `u32` that is congruent to it modulo `q`. The `u32` is canonical
//! when it is below `q`. A `u32` has nine bits more than `q`, so kernels let coefficients grow past
//! `q` and document the bound of every input and output.
//!
//! # Multiplication
//!
//! Kernels multiply modulo `q` in two ways. Both replace the division by `q` with multiplications.
//!
//! [mul_shoup] multiplies by a constant `w`, such as the power of a root of unity in a transform.
//! [shoup] computes `floor(w * 2^31 / q)` ahead of time, and one multiplication by it estimates the
//! quotient of the product by `q`. The result is congruent to the product itself, so a transform
//! keeps its coefficients as plain residues.
//!
//! [super::ntt::dot] multiplies two values that both vary. It sums their 64-bit products and
//! reduces the sum once with Montgomery's method, which returns the sum divided by `2^32` modulo
//! `q`.
use commonware_simd::{Neon, Operation, Simd};

/// The modulus `q = 2^23 - 2^13 + 1`.
pub const Q: u32 = 8_380_417;

/// `-q^-1 mod 2^32`, the constant of Montgomery reduction.
pub const NEG_Q_INV: u32 = {
    // `q` is its own inverse modulo 8, which gives three correct low bits. Each step doubles the
    // number of correct bits.
    let mut inverse = Q;
    let mut step = 0;
    while step < 4 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(Q.wrapping_mul(inverse)));
        step += 1;
    }
    inverse.wrapping_neg()
};

/// `2^32 mod q`, the factor that Montgomery reduction divides by.
pub const R: u32 = ((1u64 << 32) % Q as u64) as u32;

/// Returns `a * b mod q`.
pub const fn mul(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) % Q as u64) as u32
}

/// Returns `base^exponent mod q`.
pub const fn pow(base: u32, mut exponent: u32) -> u32 {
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

/// Returns `floor(w * 2^31 / q)`, the quotient that [mul_shoup] needs to multiply by `w < q`.
pub const fn shoup(w: u32) -> u32 {
    assert!(w < Q);
    (((w as u64) << 31) / Q as u64) as u32
}

/// Multiplies each lane of `a` by a constant with Shoup's method.
///
/// `w` holds the constants, each below `q`, and `w_shoup` holds [shoup] of each. Every lane of `a`
/// must be below `2^31`. Each lane of the result is congruent to `a * w` modulo `q` and is below
/// `2q`.
///
/// The kernel estimates the quotient of `a * w` by `q` as `t = floor(a * w_shoup / 2^31)`. Rounding
/// `w_shoup` down takes less than `a / 2^31 < 1` from the quotient, and rounding `t` down takes
/// less than one more. So `t` is the quotient or one less, and `a * w - t * q` is in `[0, 2q)`.
/// That fits a word, so the kernel computes only the low word of each of the two products.
#[inline(always)]
pub fn mul_shoup<S: Simd>(simd: S, a: S::U32, w: S::U32, w_shoup: S::U32) -> S::U32 {
    let quotient = simd.execute(ShoupQuotient::<S>(a, w_shoup));
    simd.u32_sub(
        simd.u32_mul(a, w),
        simd.u32_mul(quotient, simd.u32_splat(Q)),
    )
}

/// Computes `floor(a * w_shoup / 2^31)` in each lane, for lanes of `a` below `2^31`.
///
/// The quotient is the high word of the 64-bit product `2a * w_shoup`.
struct ShoupQuotient<S: Simd>(S::U32, S::U32);

impl<S: Simd> Operation<S> for ShoupQuotient<S> {
    type Output = S::U32;

    #[inline(always)]
    fn portable(self, simd: S) -> S::U32 {
        let Self(a, w_shoup) = self;

        // Multiply the even lanes and the odd lanes separately, which gives two vectors of 64-bit
        // products. The high word of a product of odd lanes already sits in an odd lane. A shift
        // moves the high word of a product of even lanes down to its even lane.
        let doubled = simd.u32_add(a, a);
        let even = simd.u64_shr::<32>(simd.u32_mul_even(doubled, w_shoup));
        let odd = simd.u32_mul_odd(doubled, w_shoup);
        let high_words = simd.u64_as_u32(simd.u64_splat(0xffff_ffff_0000_0000));
        simd.u32_select(high_words, simd.u64_as_u32(odd), simd.u64_as_u32(even))
    }

    /// SQDMULH returns the high word of twice the product of two signed lanes. Both operands are
    /// below `2^31`, so they are the same numbers when signed.
    #[inline(always)]
    fn neon(self, simd: S) -> S::U32
    where
        S: Neon,
    {
        simd.u32_doubling_mul_high(self.0, self.1)
    }
}

/// Subtracts `q` from each lane that is at least `q`.
///
/// Lanes below `2q` become canonical.
#[inline(always)]
pub fn reduce_once<S: Simd>(simd: S, a: S::U32) -> S::U32 {
    // Subtracting `q` from a lane below `q` wraps to a larger word.
    simd.u32_min(a, simd.u32_sub(a, simd.u32_splat(Q)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants() {
        assert_eq!(Q, (1 << 23) - (1 << 13) + 1);
        assert_eq!(Q.wrapping_mul(NEG_Q_INV), u32::MAX);
        assert_eq!(R, 4_193_792);
    }
}
