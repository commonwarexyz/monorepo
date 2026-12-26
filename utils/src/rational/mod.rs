//! Utilities for working with `num_rational::BigRational`.

use num_bigint::{BigInt, BigUint};
use num_integer::Integer;
use num_rational::BigRational;
use num_traits::{One, ToPrimitive, Zero};

/// Computes log2 of a rational number with specified binary precision.
///
/// Returns `(numerator, has_remainder)` where the result is `numerator / 2^binary_digits`
/// and `has_remainder` indicates whether there's additional precision beyond what was computed.
fn log2(numer: BigUint, denom: BigUint, binary_digits: usize) -> (BigInt, bool) {
    // Compute the integer part of log2(numer/denom) by comparing bit lengths.
    // Since log2(numer/denom) = log2(numer) - log2(denom), and bits() gives us
    // floor(log2(x)) + 1, we can compute the integer part directly.
    let numer_bits = numer.bits();
    let denom_bits = denom.bits();
    let mut integer_part = numer_bits as i128 - denom_bits as i128;

    // Align the most significant bits of numerator and denominator to bring
    // the ratio into the range [1, 2). By shifting both values to have the same bit
    // length, we normalize the ratio in a single operation.
    let mut normalized_numer = numer;
    if denom_bits > numer_bits {
        normalized_numer <<= denom_bits - numer_bits;
    }
    let mut normalized_denom = denom;
    if numer_bits > denom_bits {
        normalized_denom <<= numer_bits - denom_bits;
    }

    // After alignment, we may need one additional shift to ensure normalized value is in [1, 2).
    if normalized_numer < normalized_denom {
        normalized_numer <<= 1;
        integer_part -= 1;
    }

    // Handle the special case where the value is exactly a power of 2.
    // In this case, log2(x) is exact and has no fractional component.
    if normalized_numer == normalized_denom {
        return (BigInt::from(integer_part) << binary_digits, false);
    }
    if binary_digits == 0 {
        return (BigInt::from(integer_part), true);
    }

    // Extract binary fractional digits using the square-and-compare method.
    // At this point, normalized is in (1, 2), so log2(normalized) is in (0, 1).
    // Squaring exactly would double the operand size at every digit, so we square fixed-width
    // lower and upper bounds instead. Each digit costs about one bit of precision. If the bounds
    // disagree on a digit, we start over with more guard bits. This terminates because no power of
    // the ratio is exactly a power of 2.
    let one = BigInt::one();
    let mut guard_bits = 64;
    let fractional_bits = 'retry: loop {
        let width = binary_digits + guard_bits;
        guard_bits *= 2;

        // Maintain lower <= value * 2^width < upper through each square and halving.
        let two = BigUint::one() << (width + 1);
        let mut lower = (&normalized_numer << width) / &normalized_denom;
        let mut upper = &lower + 1u8;
        let mut fractional_bits = BigInt::zero();
        for _ in 0..binary_digits {
            // Square to shift the next binary digit into position, rounding the bounds outward.
            lower = (&lower * &lower) >> width;
            upper = ((&upper * &upper) >> width) + 1u8;

            // If squared value >= 2, the next binary digit is 1 and we renormalize by halving.
            fractional_bits <<= 1;
            if lower >= two {
                fractional_bits |= &one;
                lower >>= 1;
                upper = (upper >> 1) + 1u8;
            } else if upper > two {
                continue 'retry;
            }
        }
        break fractional_bits;
    };

    // Combine integer and fractional parts.
    // We return a single rational number with denominator 2^binary_digits.
    // By left-shifting the integer part, we convert it to the same "units" as fractional_bits,
    // allowing us to add them: numerator = (integer_part * 2^binary_digits) + fractional_bits.
    // This represents: integer_part + fractional_bits / (2^binary_digits)
    let numerator = (BigInt::from(integer_part) << binary_digits) + fractional_bits;

    // The log2 of a rational that is not a power of 2 is irrational, so digits always remain.
    (numerator, true)
}

/// Extension trait adding convenience constructors for [`BigRational`].
pub trait BigRationalExt {
    /// Creates a [`BigRational`] from a `u64` numerator with denominator `1`.
    fn from_u64(value: u64) -> Self;

    /// Creates a [`BigRational`] from a `u64` numerator and denominator.
    ///
    /// # Panics
    ///
    /// Panics if the denominator is zero.
    fn from_frac_u64(numerator: u64, denominator: u64) -> Self;

    /// Creates a [`BigRational`] from a `u128` numerator with denominator `1`.
    fn from_u128(value: u128) -> Self;

    /// Creates a [`BigRational`] from a `u128` numerator and denominator.
    ///
    /// # Panics
    ///
    /// Panics if the denominator is zero.
    fn from_frac_u128(numerator: u128, denominator: u128) -> Self;

    /// Returns the ceiling of the rational value as `u128`, saturating and treating negative values as zero.
    fn ceil_to_u128(&self) -> Option<u128>;

    /// Creates a [`BigRational`] from a `usize` numerator with denominator `1`.
    fn from_usize(value: usize) -> Self;

    /// Creates a [`BigRational`] from a `usize` numerator and denominator.
    ///
    /// # Panics
    ///
    /// Panics if the denominator is zero.
    fn from_frac_usize(numerator: usize, denominator: usize) -> Self;

    /// Computes the ceiling of log2 of this rational number with specified binary precision.
    ///
    /// Returns log2(x) rounded up to the nearest value representable with `binary_digits`
    /// fractional bits in binary representation.
    ///
    /// # Panics
    ///
    /// Panics if the rational number is non-positive.
    ///
    /// # Examples
    ///
    /// ```
    /// use num_rational::BigRational;
    /// use commonware_utils::rational::BigRationalExt;
    ///
    /// let x = BigRational::from_frac_u64(3, 1); // 3
    /// let result = x.log2_ceil(4);
    /// // log2(3) ≈ 1.585, the algorithm computes a ceiling approximation
    /// assert!(result >= BigRational::from_u64(1));
    /// assert!(result <= BigRational::from_u64(2));
    /// ```
    fn log2_ceil(&self, binary_digits: usize) -> BigRational;

    /// Computes the floor of log2 of this rational number with specified binary precision.
    ///
    /// Returns log2(x) rounded down to the nearest value representable with `binary_digits`
    /// fractional bits in binary representation.
    ///
    /// # Panics
    ///
    /// Panics if the rational number is non-positive.
    ///
    /// # Examples
    ///
    /// ```
    /// use num_rational::BigRational;
    /// use commonware_utils::rational::BigRationalExt;
    ///
    /// let x = BigRational::from_frac_u64(3, 1); // 3
    /// let result = x.log2_floor(4);
    /// // log2(3) ≈ 1.585, the algorithm computes a floor approximation
    /// assert!(result >= BigRational::from_u64(1));
    /// assert!(result <= BigRational::from_u64(2));
    /// ```
    fn log2_floor(&self, binary_digits: usize) -> BigRational;
}

impl BigRationalExt for BigRational {
    fn from_u64(value: u64) -> Self {
        Self::from_integer(BigInt::from(value))
    }

    fn from_frac_u64(numerator: u64, denominator: u64) -> Self {
        Self::new(BigInt::from(numerator), BigInt::from(denominator))
    }

    fn from_u128(value: u128) -> Self {
        Self::from_integer(BigInt::from(value))
    }

    fn from_frac_u128(numerator: u128, denominator: u128) -> Self {
        Self::new(BigInt::from(numerator), BigInt::from(denominator))
    }

    fn ceil_to_u128(&self) -> Option<u128> {
        if self < &Self::zero() {
            return Some(0);
        }

        let den = self.denom();
        if den.is_zero() {
            return None;
        }

        let (quot, rem) = self.numer().div_rem(den);
        let mut result = quot.to_u128().unwrap_or(u128::MAX);
        if !rem.is_zero() {
            result = result.saturating_add(1);
        }
        Some(result)
    }

    fn from_usize(value: usize) -> Self {
        Self::from_integer(BigInt::from(value))
    }

    fn from_frac_usize(numerator: usize, denominator: usize) -> Self {
        Self::new(BigInt::from(numerator), BigInt::from(denominator))
    }

    fn log2_ceil(&self, binary_digits: usize) -> BigRational {
        if self <= &Self::zero() {
            panic!("log2 undefined for non-positive numbers");
        }

        let numer = self.numer().to_biguint().expect("positive");
        let denom = self.denom().to_biguint().expect("positive");
        let (mut numerator, has_remainder) = log2(numer, denom, binary_digits);
        if has_remainder {
            numerator += 1;
        }
        let denominator = BigInt::one() << binary_digits;
        Self::new(numerator, denominator)
    }

    fn log2_floor(&self, binary_digits: usize) -> BigRational {
        if self <= &Self::zero() {
            panic!("log2 undefined for non-positive numbers");
        }

        let numer = self.numer().to_biguint().expect("positive");
        let denom = self.denom().to_biguint().expect("positive");
        let (numerator, _) = log2(numer, denom, binary_digits);
        let denominator = BigInt::one() << binary_digits;
        Self::new(numerator, denominator)
    }
}

#[cfg(test)]
mod tests {
    use super::BigRationalExt;
    use num_bigint::BigInt;
    use num_rational::BigRational;

    /// Checks `log2_floor` and `log2_ceil` against exact powers of `numer / denom`.
    fn assert_log2(numer: u128, denom: u128, binary_digits: usize) {
        let value = BigRational::from_frac_u128(numer, denom);
        let ulp = BigRational::new(BigInt::from(1u8), BigInt::from(1u8) << binary_digits);
        let floor = value.log2_floor(binary_digits);

        // floor <= log2(value) < floor + ulp, with every term multiplied by 2^binary_digits and
        // used as an exponent of 2.
        let scaled = &floor / &ulp;
        assert!(
            scaled.is_integer(),
            "{numer}/{denom} at {binary_digits} digits"
        );
        let digits = i32::try_from(scaled.numer()).unwrap();
        let two = BigRational::from_u64(2);
        let power = value.pow(1 << binary_digits);
        let lower = two.pow(digits);
        assert!(
            lower <= power && power < two.pow(digits + 1),
            "{numer}/{denom} at {binary_digits} digits"
        );

        let expected_ceil = if lower == power { floor } else { floor + ulp };
        assert_eq!(value.log2_ceil(binary_digits), expected_ceil);
    }

    #[test]
    fn converts_from_u64() {
        let rational = BigRational::from_u64(42);
        assert_eq!(rational.numer(), &BigInt::from(42u64));
        assert_eq!(rational.denom(), &BigInt::from(1u32));
    }

    #[test]
    fn converts_from_frac_u64() {
        let rational = BigRational::from_frac_u64(6, 8);
        assert_eq!(rational.numer(), &BigInt::from(3u32));
        assert_eq!(rational.denom(), &BigInt::from(4u32));
    }

    #[test]
    fn converts_from_u128() {
        let value = (u64::MAX as u128) + 10;
        let rational = BigRational::from_u128(value);
        assert_eq!(rational.numer(), &BigInt::from(value));
        assert_eq!(rational.denom(), &BigInt::from(1u32));
    }

    #[test]
    fn converts_from_frac_u128() {
        let rational = BigRational::from_frac_u128(10, 4);
        assert_eq!(rational.numer(), &BigInt::from(5u32));
        assert_eq!(rational.denom(), &BigInt::from(2u32));
    }

    #[test]
    fn converts_from_usize() {
        let value = usize::MAX;
        let rational = BigRational::from_usize(value);
        assert_eq!(rational.numer(), &BigInt::from(value));
        assert_eq!(rational.denom(), &BigInt::from(1u32));
    }

    #[test]
    fn converts_from_frac_usize() {
        let rational = BigRational::from_frac_usize(48, 18);
        assert_eq!(rational.numer(), &BigInt::from(8u32));
        assert_eq!(rational.denom(), &BigInt::from(3u32));
    }

    #[test]
    fn ceiling_handles_positive_fraction() {
        let value = BigRational::new(BigInt::from(5u32), BigInt::from(2u32));
        assert_eq!(value.ceil_to_u128(), Some(3));
    }

    #[test]
    fn ceiling_handles_negative() {
        let value = BigRational::new(BigInt::from(-3i32), BigInt::from(2u32));
        assert_eq!(value.ceil_to_u128(), Some(0));
    }

    #[test]
    fn ceiling_handles_large_values() {
        let value = BigRational::from_u128(u128::MAX - 1);
        assert_eq!(value.ceil_to_u128(), Some(u128::MAX - 1));
    }

    #[test]
    #[should_panic(expected = "log2 undefined for non-positive numbers")]
    fn log2_ceil_negative_panics() {
        <BigRational as num_traits::FromPrimitive>::from_i64(-1)
            .unwrap()
            .log2_ceil(8);
    }

    #[test]
    fn log2_ceil_exact_powers_of_two() {
        // Test exact powers of 2: log2(2^n) = n
        let value = BigRational::from_u64(1); // 2^0
        assert_eq!(value.log2_ceil(4), BigRational::from_u64(0));

        let value = BigRational::from_u64(2); // 2^1
        assert_eq!(value.log2_ceil(4), BigRational::from_u64(1));

        let value = BigRational::from_u64(8); // 2^3
        assert_eq!(value.log2_ceil(4), BigRational::from_u64(3));

        let value = BigRational::from_u64(1024); // 2^10
        assert_eq!(value.log2_ceil(4), BigRational::from_u64(10));
    }

    #[test]
    fn log2_ceil_fractional_powers_of_two() {
        // Test fractional powers of 2: log2(1/2) = -1, log2(1/4) = -2
        let value = BigRational::from_frac_u64(1, 2); // 2^(-1)
        let result = value.log2_ceil(4);
        assert_eq!(result, BigRational::from_integer(BigInt::from(-1)));

        let value = BigRational::from_frac_u64(1, 4); // 2^(-2)
        let result = value.log2_ceil(4);
        assert_eq!(result, BigRational::from_integer(BigInt::from(-2)));

        let value = BigRational::from_frac_u64(3, 8); // 3/8 = 3 * 2^(-3)
        let result = value.log2_ceil(4);
        assert_eq!(result, BigRational::new(BigInt::from(-11), BigInt::from(8)));
    }

    #[test]
    fn log2_ceil_simple_values() {
        // log2(3) ≈ 1.585, with binary_digits=0 we get integer part
        let value = BigRational::from_u64(3);
        let result = value.log2_ceil(0);
        assert_eq!(result, BigRational::from_u64(2));

        // log2(5) ≈ 2.322, with binary_digits=0 we get integer part
        let value = BigRational::from_u64(5);
        let result = value.log2_ceil(0);
        assert_eq!(result, BigRational::from_u64(3));

        // With 4 bits precision, algorithm should provide fractional results
        let value = BigRational::from_u64(3);
        let result = value.log2_ceil(4);
        assert_eq!(result, BigRational::from_frac_u64(13, 8));
    }

    #[test]
    fn log2_ceil_rational_values() {
        // Test with some basic fractional values
        let value = BigRational::from_frac_u64(3, 2);
        let result = value.log2_ceil(4);
        assert_eq!(result, BigRational::from_frac_u64(5, 8));

        let value = BigRational::from_frac_u64(7, 4);
        let result = value.log2_ceil(4);
        assert_eq!(result, BigRational::from_frac_u64(13, 16));
    }

    #[test]
    fn log2_ceil_different_precisions() {
        let value = BigRational::from_u64(3);

        // Test different precisions give reasonable results
        let result0 = value.log2_ceil(0);
        let result1 = value.log2_ceil(1);
        let result4 = value.log2_ceil(4);
        let result8 = value.log2_ceil(8);

        assert_eq!(result0, BigRational::from_u64(2));
        assert_eq!(result1, BigRational::from_u64(2));
        assert_eq!(result4, BigRational::from_frac_u64(13, 8));
        assert_eq!(
            result8,
            BigRational::new(BigInt::from(203), BigInt::from(128))
        );
    }

    #[test]
    fn log2_ceil_large_values() {
        // Test with larger numbers
        let value = BigRational::from_u64(1000);
        let result = value.log2_ceil(4);
        assert_eq!(result, BigRational::from_u64(10));
    }

    #[test]
    fn log2_ceil_very_small_values() {
        // Test with very small fractions
        let value = BigRational::from_frac_u64(1, 1000);
        let result = value.log2_ceil(4);
        assert_eq!(
            result,
            BigRational::new(BigInt::from(-159), BigInt::from(16))
        );
    }

    #[test]
    fn log2_ceil_edge_cases() {
        // -- Just above a power of two (small positive, should round up to a tiny dyadic)
        // log2(17/16) ≈ 0.087462, k=8 → 0.087462 * 256 ≈ 22.39 ⇒ ceil = 23 → 23/256
        let x = BigRational::from_frac_u64(17, 16);
        assert_eq!(x.log2_ceil(8), BigRational::from_frac_u64(23, 256));

        // log2(129/128) ≈ 0.011227, k=8 → 0.011227 * 256 ≈ 2.874 ⇒ ceil = 3 → 3/256
        let x = BigRational::from_frac_u64(129, 128);
        assert_eq!(x.log2_ceil(8), BigRational::from_frac_u64(3, 256));

        // log2(33/32) ≈ 0.044394, k=10 → 0.044394 * 1024 ≈ 45.45 ⇒ ceil = 46 → 46/1024
        let x = BigRational::from_frac_u64(33, 32);
        assert_eq!(x.log2_ceil(10), BigRational::from_frac_u64(46, 1024));

        // -- Just below a power of two (negative, but tiny in magnitude)
        // log2(255/256) ≈ −0.00565, k=8 → −0.00565 * 256 ≈ −1.44 ⇒ ceil = −1 → −1/256
        let x = BigRational::from_frac_u64(255, 256);
        assert_eq!(x.log2_ceil(8), BigRational::new((-1).into(), 256u32.into()));

        // log2(1023/1024) ≈ −0.00141, k=9 → −0.00141 * 512 ≈ −0.72 ⇒ ceil = 0 → 0/512
        let x = BigRational::from_frac_u64(1023, 1024);
        assert_eq!(x.log2_ceil(9), BigRational::new(0.into(), 512u32.into()));

        // -- k = 0 (integer ceiling of log2)
        // log2(3/2) ≈ 0.585 ⇒ ceil = 1
        let x = BigRational::from_frac_u64(3, 2);
        assert_eq!(x.log2_ceil(0), BigRational::from_integer(1.into()));

        // log2(3/4) ≈ −0.415 ⇒ ceil = 0
        let x = BigRational::from_frac_u64(3, 4);
        assert_eq!(x.log2_ceil(0), BigRational::from_integer(0.into()));

        // -- x < 1 with fractional bits (negative dyadic output)
        // log2(3/4) ≈ −0.415, k=4 → −0.415 * 16 ≈ −6.64 => ceil = −6 → −6/16
        let x = BigRational::from_frac_u64(3, 4);
        assert_eq!(x.log2_ceil(4), BigRational::new((-6).into(), 16u32.into()));

        // -- Monotonic with k: increasing k refines the dyadic upwards
        // For 257/256: k=8 → 0.00563*256 ≈ 1.44 ⇒ ceil=2 → 2/256
        //              k=9 → 0.00563*512 ≈ 2.88 ⇒ ceil=3 → 3/512
        let x = BigRational::from_frac_u64(257, 256);
        assert_eq!(x.log2_ceil(8), BigRational::new(2.into(), 256u32.into()));
        assert_eq!(x.log2_ceil(9), BigRational::new(3.into(), 512u32.into()));

        // -- Scale invariance (multiply numerator and denominator by same factor, result unchanged)
        // (17/16) * (2^30 / 2^30) has the same log2, the dyadic result should match 23/256 at k=8.
        let num = BigInt::from(17u32) << 30;
        let den = BigInt::from(16u32) << 30;
        let x = BigRational::new(num, den);
        assert_eq!(x.log2_ceil(8), BigRational::from_frac_u64(23, 256));
    }

    #[test]
    #[should_panic(expected = "log2 undefined for non-positive numbers")]
    fn log2_floor_negative_panics() {
        <BigRational as num_traits::FromPrimitive>::from_i64(-1)
            .unwrap()
            .log2_floor(8);
    }

    #[test]
    fn log2_floor_exact_powers_of_two() {
        // Test exact powers of 2: log2(2^n) = n (same as ceil)
        let value = BigRational::from_u64(1); // 2^0
        assert_eq!(value.log2_floor(4), BigRational::from_u64(0));

        let value = BigRational::from_u64(2); // 2^1
        assert_eq!(value.log2_floor(4), BigRational::from_u64(1));

        let value = BigRational::from_u64(8); // 2^3
        assert_eq!(value.log2_floor(4), BigRational::from_u64(3));

        let value = BigRational::from_u64(1024); // 2^10
        assert_eq!(value.log2_floor(4), BigRational::from_u64(10));
    }

    #[test]
    fn log2_floor_fractional_powers_of_two() {
        // Test fractional powers of 2: log2(1/2) = -1, log2(1/4) = -2 (same as ceil)
        let value = BigRational::from_frac_u64(1, 2); // 2^(-1)
        let result = value.log2_floor(4);
        assert_eq!(result, BigRational::from_integer(BigInt::from(-1)));

        let value = BigRational::from_frac_u64(1, 4); // 2^(-2)
        let result = value.log2_floor(4);
        assert_eq!(result, BigRational::from_integer(BigInt::from(-2)));

        // log2(3/8) ≈ -1.415, floor(-1.415 * 16) / 16 = -23/16
        let value = BigRational::from_frac_u64(3, 8);
        let result = value.log2_floor(4);
        assert_eq!(
            result,
            BigRational::new(BigInt::from(-23), BigInt::from(16))
        );
    }

    #[test]
    fn log2_floor_simple_values() {
        // log2(3) ≈ 1.585, with binary_digits=0 we get floor(1.585) = 1
        let value = BigRational::from_u64(3);
        let result = value.log2_floor(0);
        assert_eq!(result, BigRational::from_u64(1));

        // log2(5) ≈ 2.322, with binary_digits=0 we get floor(2.322) = 2
        let value = BigRational::from_u64(5);
        let result = value.log2_floor(0);
        assert_eq!(result, BigRational::from_u64(2));

        // With 4 bits precision
        // log2(3) ≈ 1.585, floor(1.585 * 16) / 16 = 25/16
        let value = BigRational::from_u64(3);
        let result = value.log2_floor(4);
        assert_eq!(result, BigRational::from_frac_u64(25, 16));
    }

    #[test]
    fn log2_floor_rational_values() {
        // log2(3/2) ≈ 0.585, floor(0.585 * 16) / 16 = 9/16
        let value = BigRational::from_frac_u64(3, 2);
        let result = value.log2_floor(4);
        assert_eq!(result, BigRational::from_frac_u64(9, 16));

        // log2(7/4) ≈ 0.807, floor(0.807 * 16) / 16 = 12/16
        let value = BigRational::from_frac_u64(7, 4);
        let result = value.log2_floor(4);
        assert_eq!(result, BigRational::from_frac_u64(12, 16));
    }

    #[test]
    fn log2_floor_different_precisions() {
        let value = BigRational::from_u64(3);

        // Test different precisions give reasonable results
        let result0 = value.log2_floor(0);
        let result1 = value.log2_floor(1);
        let result4 = value.log2_floor(4);
        let result8 = value.log2_floor(8);

        assert_eq!(result0, BigRational::from_u64(1));
        assert_eq!(result1, BigRational::from_frac_u64(3, 2));
        assert_eq!(result4, BigRational::from_frac_u64(25, 16));
        assert_eq!(
            result8,
            BigRational::new(BigInt::from(405), BigInt::from(256))
        );
    }

    #[test]
    fn log2_floor_large_values() {
        // log2(1000) ≈ 9.966, floor = 9
        let value = BigRational::from_u64(1000);
        let result = value.log2_floor(4);
        assert_eq!(result, BigRational::from_frac_u64(159, 16));
    }

    #[test]
    fn log2_floor_very_small_values() {
        // log2(1/1000) ≈ -9.966
        let value = BigRational::from_frac_u64(1, 1000);
        let result = value.log2_floor(4);
        assert_eq!(
            result,
            BigRational::new(BigInt::from(-160), BigInt::from(16))
        );
    }

    #[test]
    fn log2_floor_edge_cases() {
        // -- Just above a power of two
        // log2(17/16) ≈ 0.087462, k=8 → floor(0.087462 * 256) = 22 → 22/256
        let x = BigRational::from_frac_u64(17, 16);
        assert_eq!(x.log2_floor(8), BigRational::from_frac_u64(22, 256));

        // log2(129/128) ≈ 0.011227, k=8 → floor(0.011227 * 256) = 2 → 2/256
        let x = BigRational::from_frac_u64(129, 128);
        assert_eq!(x.log2_floor(8), BigRational::from_frac_u64(2, 256));

        // log2(33/32) ≈ 0.044394, k=10 → floor(0.044394 * 1024) = 45 → 45/1024
        let x = BigRational::from_frac_u64(33, 32);
        assert_eq!(x.log2_floor(10), BigRational::from_frac_u64(45, 1024));

        // -- Just below a power of two (negative, but tiny in magnitude)
        // log2(255/256) ≈ -0.00565, k=8 → floor(-0.00565 * 256) = -2 → -2/256
        let x = BigRational::from_frac_u64(255, 256);
        assert_eq!(
            x.log2_floor(8),
            BigRational::new((-2).into(), 256u32.into())
        );

        // log2(1023/1024) ≈ -0.00141, k=9 → floor(-0.00141 * 512) = -1 → -1/512
        let x = BigRational::from_frac_u64(1023, 1024);
        assert_eq!(
            x.log2_floor(9),
            BigRational::new((-1).into(), 512u32.into())
        );

        // -- k = 0 (integer floor of log2)
        // log2(3/2) ≈ 0.585 ⇒ floor = 0
        let x = BigRational::from_frac_u64(3, 2);
        assert_eq!(x.log2_floor(0), BigRational::from_integer(0.into()));

        // log2(3/4) ≈ -0.415 ⇒ floor = -1
        let x = BigRational::from_frac_u64(3, 4);
        assert_eq!(x.log2_floor(0), BigRational::from_integer((-1).into()));

        // -- x < 1 with fractional bits (negative dyadic output)
        // log2(3/4) ≈ -0.415, k=4 → floor(-0.415 * 16) = -7 → -7/16
        let x = BigRational::from_frac_u64(3, 4);
        assert_eq!(x.log2_floor(4), BigRational::new((-7).into(), 16u32.into()));

        // -- Monotonic with k: increasing k refines the dyadic downwards
        // For 257/256: k=8 → floor(0.00563*256) = 1 → 1/256
        //              k=9 → floor(0.00563*512) = 2 → 2/512
        let x = BigRational::from_frac_u64(257, 256);
        assert_eq!(x.log2_floor(8), BigRational::new(1.into(), 256u32.into()));
        assert_eq!(x.log2_floor(9), BigRational::new(2.into(), 512u32.into()));

        // -- Scale invariance (multiply numerator and denominator by same factor, result unchanged)
        // (17/16) * (2^30 / 2^30) has the same log2, the dyadic result should match 22/256 at k=8.
        let num = BigInt::from(17u32) << 30;
        let den = BigInt::from(16u32) << 30;
        let x = BigRational::new(num, den);
        assert_eq!(x.log2_floor(8), BigRational::from_frac_u64(22, 256));
    }

    #[test]
    fn log2_floor_ceil_relationship() {
        // For any non-power-of-2 value, floor < ceil
        // For exact powers of 2, floor == ceil
        let test_values = [
            BigRational::from_u64(3),
            BigRational::from_u64(5),
            BigRational::from_frac_u64(3, 2),
            BigRational::from_frac_u64(7, 8),
            BigRational::from_frac_u64(1, 3),
        ];

        for value in test_values {
            let floor = value.log2_floor(8);
            let ceil = value.log2_ceil(8);
            assert!(
                floor < ceil,
                "floor should be less than ceil for non-power-of-2"
            );
        }

        // Exact powers of 2
        let powers_of_two = [
            BigRational::from_u64(1),
            BigRational::from_u64(2),
            BigRational::from_u64(4),
            BigRational::from_frac_u64(1, 2),
            BigRational::from_frac_u64(1, 4),
        ];

        for value in powers_of_two {
            let floor = value.log2_floor(8);
            let ceil = value.log2_ceil(8);
            assert_eq!(floor, ceil, "floor should equal ceil for power of 2");
        }
    }

    #[test]
    fn log2_matches_exact_powers() {
        for numer in 1..=24 {
            for denom in 1..=24 {
                for binary_digits in 0..=6 {
                    assert_log2(numer, denom, binary_digits);
                }
            }
        }
        for (numer, denom) in [(1, 10), (3, 100), (1, 7_000), (1, 10_000)] {
            assert_log2(numer, denom, 16);
        }
    }

    #[test]
    fn log2_near_digit_boundary() {
        // The ratios p/q converge to sqrt(2) from alternating sides, so log2(p/q) converges to
        // 1/2 and the first digit needs ever more precision to settle.
        let (mut p, mut q) = (1u128, 1u128);
        while p < 1 << 120 {
            for binary_digits in 0..=4 {
                assert_log2(p, q, binary_digits);
            }
            (p, q) = (p + 2 * q, p + q);
        }

        // Just above a later digit's boundary, where `upper` must round up to stay an upper bound.
        assert_log2(26_718_445_853, 25_585_671_404, 4);
        assert_log2(2_223_481_953_149, 1_160_961_954_687, 5);
    }
}
