//! Polynomials as bytes, and the lossy compression of their coefficients (FIPS 203, Section 4.2.1).
//!
//! An encoding packs the coefficients of a polynomial `bits` bits each, least significant bit
//! first. A key packs the 12 bits of every coefficient. A ciphertext first compresses each
//! coefficient to fewer bits: [compress] maps a coefficient `x` to the nearest integer to
//! `x * 2^bits / q`, modulo `2^bits`, and [decompress] maps a compressed `y` back to the nearest
//! integer to `y * q / 2^bits`. A coefficient that goes through both comes back within
//! `round(q / 2^(bits+1))` of where it started, modulo `q`.
//!
//! [pack] and [unpack] move eight coefficients at a time, which fill a whole number of bytes. Each
//! builds the two halves of the eight in 64-bit words, in one loop per width so that every shift
//! is by a constant. [compress] and [decompress] multiply instead of dividing, since a division
//! could take time that depends on a secret coefficient.
use super::{
    field::Q,
    poly::{N, Poly},
};
use commonware_simd::Simd;

/// Number of coefficients that [pack] and [unpack] move at a time. Any eight coefficients fill a
/// whole number of bytes.
const GROUP: usize = 8;

/// Returns the length in bytes of a polynomial packed with `bits` bits per coefficient.
pub const fn bytes(bits: u32) -> usize {
    N * bits as usize / 8
}

/// [pack] for coefficients of `BITS` bits. The constant lets the compiler shift by fixed amounts.
#[inline(always)]
fn pack_bits<const BITS: usize>(poly: &Poly, bytes: &mut [u8]) {
    let groups = poly
        .0
        .as_chunks::<GROUP>()
        .0
        .iter()
        .zip(bytes.as_chunks_mut::<BITS>().0);
    for (coefficients, bytes) in groups {
        // Each half of a group fills at most 48 bits of a word, and the two halves together at
        // most 96 bits.
        let (low, high) = coefficients.split_at(GROUP / 2);
        let half = |coefficients: &[u16]| {
            coefficients
                .iter()
                .rev()
                .fold(0u64, |packed, &coefficient| {
                    (packed << BITS) | u64::from(coefficient)
                })
        };
        let packed = u128::from(half(low)) | u128::from(half(high)) << (GROUP / 2 * BITS);
        bytes.copy_from_slice(&packed.to_le_bytes()[..BITS]);
    }
}

/// [unpack] for coefficients of `BITS` bits. The constant lets the compiler shift by fixed amounts.
#[inline(always)]
fn unpack_bits<const BITS: usize>(bytes: &[u8], poly: &mut Poly) {
    let mask = (1u64 << BITS) - 1;
    let groups = poly
        .0
        .as_chunks_mut::<GROUP>()
        .0
        .iter_mut()
        .zip(bytes.as_chunks::<BITS>().0);
    for (coefficients, bytes) in groups {
        let mut packed = [0; 16];
        packed[..BITS].copy_from_slice(bytes);
        let packed = u128::from_le_bytes(packed);
        let (low, high) = coefficients.split_at_mut(GROUP / 2);
        for (coefficients, half) in [
            (low, packed as u64),
            (high, (packed >> (GROUP / 2 * BITS)) as u64),
        ] {
            for (coefficient, position) in coefficients.iter_mut().zip(0..) {
                *coefficient = ((half >> (BITS * position)) & mask) as u16;
            }
        }
    }
}

/// Packs the coefficients of `poly` into `bytes`, `bits` bits each (`ByteEncode` of FIPS 203,
/// Algorithm 5).
///
/// Every coefficient must be below `2^bits`, and `bits` is one of the widths that ML-KEM packs: 1,
/// 4, 5, 10, 11, or 12. The time taken does not depend on the coefficients.
///
/// # Panics
///
/// Panics if `bits` is another width, or if `bytes` does not hold exactly [bytes] of `bits`.
pub fn pack(poly: &Poly, bits: u32, bytes: &mut [u8]) {
    assert_eq!(bytes.len(), self::bytes(bits));
    match bits {
        1 => pack_bits::<1>(poly, bytes),
        4 => pack_bits::<4>(poly, bytes),
        5 => pack_bits::<5>(poly, bytes),
        10 => pack_bits::<10>(poly, bytes),
        11 => pack_bits::<11>(poly, bytes),
        12 => pack_bits::<12>(poly, bytes),
        _ => panic!("ML-KEM packs no coefficient into {bits} bits"),
    }
}

/// Unpacks the coefficients of `poly` from `bytes`, `bits` bits each (`ByteDecode` of FIPS 203,
/// Algorithm 6, without its reduction modulo `q` of 12-bit coefficients).
///
/// Every coefficient comes out below `2^bits`, and `bits` is one of the widths that ML-KEM packs:
/// 1, 4, 5, 10, 11, or 12. The time taken does not depend on the bytes.
///
/// # Panics
///
/// Panics if `bits` is another width, or if `bytes` does not hold exactly [bytes] of `bits`.
pub fn unpack(bytes: &[u8], bits: u32, poly: &mut Poly) {
    assert_eq!(bytes.len(), self::bytes(bits));
    match bits {
        1 => unpack_bits::<1>(bytes, poly),
        4 => unpack_bits::<4>(bytes, poly),
        5 => unpack_bits::<5>(bytes, poly),
        10 => unpack_bits::<10>(bytes, poly),
        11 => unpack_bits::<11>(bytes, poly),
        12 => unpack_bits::<12>(bytes, poly),
        _ => panic!("ML-KEM packs no coefficient into {bits} bits"),
    }
}

/// Returns whether every coefficient of `polys` is below `q`.
///
/// An encapsulation key passes the modulus check of FIPS 203 (Section 7.2) when its 12-bit
/// coefficients do.
pub fn is_canonical(polys: &[Poly]) -> bool {
    polys
        .iter()
        .flat_map(|poly| &poly.0)
        .fold(true, |canonical, &coefficient| {
            canonical & (coefficient < Q)
        })
}

/// Replaces each coefficient `x` of `polys` with the nearest integer to `x * 2^bits / q`, modulo
/// `2^bits` (`Compress` of FIPS 203, Section 4.2.1). A half rounds up.
///
/// Coefficients must be below `q`, and `bits` is at most 11. The time taken does not depend on
/// the coefficients.
///
/// # Method
///
/// The kernel first estimates the quotient of `x * 2^bits` by `q` as
/// `t = floor(x * m / 2^16)` with `m = floor(2^(16 + bits) / q)`. Rounding `m` down takes less than
/// `x / 2^16 < 1` from the quotient, and rounding `t` down takes less than one more, so `t` is the
/// quotient or one less. The remainder `r = x * 2^bits - t * q` is therefore in `[0, 2q)`. That
/// fits a lane, so the kernel computes only the low half of each of the two products.
///
/// `x * 2^bits / q` is `t + r / q`. The nearest integer is `t`, plus one if `r` is at least
/// `q / 2`, plus one more if `r` is at least `3q / 2`.
pub fn compress<S: Simd>(simd: S, polys: &mut [Poly], bits: u32) {
    assert!(bits <= 11);
    let multiplier = ((1u32 << (16 + bits)) / Q as u32) as u16;
    simd.execute(
        #[inline(always)]
        |simd: S| {
            for lanes in polys
                .iter_mut()
                .flat_map(|poly| poly.0.chunks_exact_mut(S::U16_LANES))
            {
                let x = simd.u16_load(lanes);
                let quotient = simd.u16_mul_high(x, simd.u16_splat(multiplier));
                let remainder = simd.u16_sub(
                    simd.u16_mul(x, simd.u16_splat(1 << bits)),
                    simd.u16_mul(quotient, simd.u16_splat(Q)),
                );

                // Adding `2^15 - c` to a remainder sets bit 15 of the sum when the remainder is
                // at least `c`. The remainder is below `2q`, so the sum does not wrap.
                let half = simd.u16_add(remainder, simd.u16_splat((1 << 15) - Q.div_ceil(2)));
                let three_halves =
                    simd.u16_add(remainder, simd.u16_splat((1 << 15) - (3 * Q).div_ceil(2)));
                let rounded = simd.u16_add(
                    simd.u16_add(quotient, simd.u16_shr::<15>(half)),
                    simd.u16_shr::<15>(three_halves),
                );
                simd.u16_store(
                    simd.u16_and(rounded, simd.u16_splat((1 << bits) - 1)),
                    lanes,
                );
            }
        },
    )
}

/// Replaces each coefficient `y` of `polys` with the nearest integer to `y * q / 2^bits`
/// (`Decompress` of FIPS 203, Section 4.2.1). A half rounds up.
///
/// Coefficients must be below `2^bits`, and `bits` is between 1 and 11. The coefficients come out
/// below `q`. The time taken does not depend on the coefficients.
///
/// # Method
///
/// The kernel shifts `y` to the top of a lane, as `z = y * 2^(16 - bits)`, so that
/// `y * q / 2^bits` is `z * q / 2^16`. The integer part of that is the high half of the product
/// `z * q`. The fraction is at least a half when the top bit of the low half is set.
pub fn decompress<S: Simd>(simd: S, polys: &mut [Poly], bits: u32) {
    assert!((1..=11).contains(&bits));
    simd.execute(
        #[inline(always)]
        |simd: S| {
            for lanes in polys
                .iter_mut()
                .flat_map(|poly| poly.0.chunks_exact_mut(S::U16_LANES))
            {
                let y = simd.u16_load(lanes);
                let z = simd.u16_mul(y, simd.u16_splat(1 << (16 - bits)));
                let q = simd.u16_splat(Q);
                let rounded = simd.u16_add(
                    simd.u16_mul_high(z, q),
                    simd.u16_shr::<15>(simd.u16_mul(z, q)),
                );
                simd.u16_store(rounded, lanes);
            }
        },
    )
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the encodings against the algorithms of FIPS 203 written one bit and one
    //! coefficient at a time.

    use super::*;
    use crate::native::poly::fuzz::{poly, polys};
    use arbitrary::{Arbitrary, Unstructured};

    /// The numbers of bits that ML-KEM packs a coefficient into.
    const BITS: [u32; 6] = [1, 4, 5, 10, 11, 12];

    /// FIPS 203, Algorithm 5, one bit at a time.
    fn reference_pack(poly: &Poly, bits: u32) -> Vec<u8> {
        let mut bytes = vec![0; super::bytes(bits)];
        for (i, coefficient) in poly.0.iter().enumerate() {
            for j in 0..bits as usize {
                let position = i * bits as usize + j;
                bytes[position / 8] |= ((coefficient >> j) as u8 & 1) << (position % 8);
            }
        }
        bytes
    }

    /// A check of the encodings.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check [pack] against the bit layout of Algorithm 5, and that [unpack] returns what
        /// [pack] took.
        Pack,
        /// Check [is_canonical] on canonical polynomials, and on the same polynomials with one
        /// coefficient set to `q` or above.
        Canonical,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::Pack => {
                    let bits = *u.choose(&BITS)?;
                    let input = poly(u, 1 << bits)?;
                    let mut bytes = vec![0; super::bytes(bits)];
                    pack(&input, bits, &mut bytes);
                    assert_eq!(bytes, reference_pack(&input, bits));
                    let mut unpacked = Poly::ZERO;
                    unpack(&bytes, bits, &mut unpacked);
                    assert_eq!(unpacked, input);
                }
                Self::Canonical => {
                    // Choose where the coefficient goes before the polynomials, so that a short
                    // input still places it.
                    let len = u.int_in_range(1..=4)?;
                    let position = (u.choose_index(len)?, u.choose_index(N)?);
                    let coefficient = match u.int_in_range(0..=3u8)? {
                        0 => None,
                        1 => Some(Q),
                        _ => Some(u.int_in_range(Q..=0xfff)?),
                    };
                    let mut polys = polys(u, len, Q)?;
                    if let Some(coefficient) = coefficient {
                        polys[position.0].0[position.1] = coefficient;
                    }
                    assert_eq!(is_canonical(&polys), coefficient.is_none());
                }
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::native::backends;
        use commonware_invariants::minifuzz;
        use commonware_simd::Operation;

        /// `Compress` of FIPS 203, Section 4.2.1, with exact integers.
        fn reference_compress(x: u16, bits: u32) -> u16 {
            // The nearest integer to `n / d`, with a half rounding up, is `floor((2n + d) / 2d)`.
            let (n, d) = (u32::from(x) << bits, u32::from(Q));
            (((2 * n + d) / (2 * d)) % (1 << bits)) as u16
        }

        /// `Decompress` of FIPS 203, Section 4.2.1, with exact integers.
        fn reference_decompress(y: u16, bits: u32) -> u16 {
            let (n, d) = (u32::from(y) * u32::from(Q), 1u32 << bits);
            ((2 * n + d) / (2 * d)) as u16
        }

        /// Returns every number below `bound` in order as the coefficients of polynomials, the
        /// last of them padded with zeros.
        fn every_coefficient(bound: u16) -> Vec<Poly> {
            let mut coefficients: Vec<u16> = (0..bound).collect();
            coefficients.resize(coefficients.len().next_multiple_of(N), 0);
            coefficients
                .as_chunks::<N>()
                .0
                .iter()
                .map(|chunk| Poly(*chunk))
                .collect()
        }

        /// Runs [compress] on polynomials.
        struct Compress(Vec<Poly>, u32);

        impl<S: Simd> Operation<S> for &Compress {
            type Output = Vec<Poly>;

            fn portable(self, simd: S) -> Vec<Poly> {
                let mut polys = self.0.clone();
                compress(simd, &mut polys, self.1);
                polys
            }
        }

        /// Runs [decompress] on polynomials.
        struct Decompress(Vec<Poly>, u32);

        impl<S: Simd> Operation<S> for &Decompress {
            type Output = Vec<Poly>;

            fn portable(self, simd: S) -> Vec<Poly> {
                let mut polys = self.0.clone();
                decompress(simd, &mut polys, self.1);
                polys
            }
        }

        /// Checks [compress] on every coefficient below `q` and [decompress] on every compressed
        /// coefficient, for every number of bits that each accepts.
        ///
        /// [compress] divides by multiplying with an approximation of the inverse of `q`, and a
        /// check of every input confirms that it rounds each as FIPS 203 does. An input of either
        /// kernel is one coefficient, so this test leaves nothing for a [Plan] to draw.
        #[test]
        fn every_coefficient_rounds() {
            for bits in 0..=11 {
                let input = every_coefficient(Q);
                let output = backends::run!(&Compress(input.clone(), bits));
                for (x, y) in input.iter().zip(&output) {
                    assert_eq!(y.0, x.0.map(|x| reference_compress(x, bits)), "{bits} bits");
                }
            }
            for bits in 1..=11 {
                let input = every_coefficient(1 << bits);
                let output = backends::run!(&Decompress(input.clone(), bits));
                for (y, x) in input.iter().zip(&output) {
                    assert_eq!(
                        x.0,
                        y.0.map(|y| reference_decompress(y, bits)),
                        "{bits} bits"
                    );
                }
            }
        }

        #[test]
        fn minifuzz_pack() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Pack.run(u));
        }

        #[test]
        fn minifuzz_canonical() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Canonical.run(u));
        }
    }
}
