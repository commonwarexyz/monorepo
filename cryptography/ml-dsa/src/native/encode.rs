//! Encodings of polynomials and hints as bytes (FIPS 204, Section 7.1).
//!
//! A polynomial encodes as its 256 coefficients in a fixed number of bits each, the first
//! coefficient in the lowest bits of the first byte.

use super::{field::Q, poly::Poly};

/// Returns the residue below `q` of `bound - value`, for a `bound` below `2^31` and a `value`
/// at most `q`. The time taken does not depend on either.
const fn mirror(bound: u32, value: u32) -> u32 {
    let difference = bound.wrapping_sub(value);

    // A negative difference has its top bit set, which selects the addition of `q`.
    difference.wrapping_add(Q & (difference >> 31).wrapping_neg())
}

/// Writes the low `bits` bits of each of the `values` to `bytes`.
///
/// # Panics
///
/// Panics if the values do not fill `bytes` exactly.
fn pack_bits(values: impl Iterator<Item = u32>, bits: u32, bytes: &mut [u8]) {
    let mut bytes = bytes.iter_mut();
    let (mut buffer, mut buffered) = (0u64, 0);
    for value in values {
        buffer |= u64::from(value) << buffered;
        buffered += bits;
        while buffered >= 8 {
            *bytes.next().expect("the values must fit in the bytes") = buffer as u8;
            buffer >>= 8;
            buffered -= 8;
        }
    }
    assert!(
        buffered == 0 && bytes.next().is_none(),
        "the values must fill the bytes"
    );
}

/// Reads one value of `bits` bits from `bytes` into each of the `values`.
///
/// # Panics
///
/// Panics if the values do not use `bytes` exactly.
fn unpack_bits<'a>(bytes: &[u8], bits: u32, values: impl Iterator<Item = &'a mut u32>) {
    let mut bytes = bytes.iter();
    let (mut buffer, mut buffered) = (0u64, 0);
    for value in values {
        while buffered < bits {
            let byte = bytes.next().expect("the bytes must hold every value");
            buffer |= u64::from(*byte) << buffered;
            buffered += 8;
        }
        *value = (buffer & ((1 << bits) - 1)) as u32;
        buffer >>= bits;
        buffered -= bits;
    }
    assert!(
        buffered == 0 && bytes.next().is_none(),
        "the values must use every byte"
    );
}

/// Encodes a polynomial whose coefficients are below `2^bits` (FIPS 204, Algorithm 16).
///
/// # Panics
///
/// Panics if `bytes` does not hold `32 * bits` bytes.
pub fn pack(poly: &Poly, bits: u32, bytes: &mut [u8]) {
    pack_bits(poly.0.iter().copied(), bits, bytes);
}

/// Decodes a polynomial with coefficients of `bits` bits (FIPS 204, Algorithm 18).
///
/// # Panics
///
/// Panics if `bytes` does not hold `32 * bits` bytes.
pub fn unpack(bytes: &[u8], bits: u32, poly: &mut Poly) {
    unpack_bits(bytes, bits, poly.0.iter_mut());
}

/// Encodes a polynomial whose coefficients are at most `bound` and above `bound - 2^bits`, as
/// `bound` minus each coefficient (FIPS 204, Algorithm 17).
///
/// Coefficients are residues below `q`. The time taken does not depend on them.
///
/// # Panics
///
/// Panics if `bytes` does not hold `32 * bits` bytes.
pub fn pack_signed(poly: &Poly, bound: u32, bits: u32, bytes: &mut [u8]) {
    pack_bits(
        poly.0.iter().map(|&value| mirror(bound, value)),
        bits,
        bytes,
    );
}

/// Decodes a polynomial that [pack_signed] encoded (FIPS 204, Algorithm 19).
///
/// Any bytes decode, to coefficients at most `bound` and above `bound - 2^bits`. The time taken
/// does not depend on them.
///
/// # Panics
///
/// Panics if `bytes` does not hold `32 * bits` bytes.
pub fn unpack_signed(bytes: &[u8], bound: u32, bits: u32, poly: &mut Poly) {
    unpack_bits(bytes, bits, poly.0.iter_mut());
    for value in &mut poly.0 {
        *value = mirror(bound, *value);
    }
}

/// Encodes a hint that marks at most `omega` coefficients (FIPS 204, Algorithm 20).
///
/// The first `omega` bytes list the marked positions of each polynomial in turn, and one more
/// byte per polynomial counts the positions listed up to its end.
///
/// # Panics
///
/// Panics if `bytes` does not hold `omega` bytes and one per polynomial, or if the hint marks
/// more than `omega` coefficients.
pub fn pack_hint(hint: &[Poly], omega: usize, bytes: &mut [u8]) {
    assert_eq!(bytes.len(), omega + hint.len());
    bytes.fill(0);
    let (positions, counts) = bytes.split_at_mut(omega);
    let mut listed = 0;
    for (hint, count) in hint.iter().zip(counts) {
        for (position, _) in hint.0.iter().enumerate().filter(|(_, mark)| **mark != 0) {
            positions[listed] = position as u8;
            listed += 1;
        }
        *count = listed as u8;
    }
}

/// Decodes a hint, or returns false if `bytes` is not the encoding of one (FIPS 204, Algorithm
/// 21).
///
/// Only the output of [pack_hint] decodes: positions increase within a polynomial, counts do
/// not decrease, and unused bytes are zero.
///
/// # Panics
///
/// Panics if `bytes` does not hold `omega` bytes and one per polynomial.
pub fn unpack_hint(bytes: &[u8], omega: usize, hint: &mut [Poly]) -> bool {
    assert_eq!(bytes.len(), omega + hint.len());
    let (positions, counts) = bytes.split_at(omega);
    let mut listed = 0;
    for (hint, &count) in hint.iter_mut().zip(counts) {
        *hint = Poly::ZERO;
        let count = usize::from(count);
        if count < listed || count > omega {
            return false;
        }
        let positions = &positions[listed..count];
        if !positions.is_sorted_by(|a, b| a < b) {
            return false;
        }
        for &position in positions {
            hint.0[usize::from(position)] = 1;
        }
        listed = count;
    }
    positions[listed..].iter().all(|&position| position == 0)
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the encodings against the bit strings of FIPS 204.

    use super::*;
    use crate::native::poly::N;
    use arbitrary::{Arbitrary, Unstructured};

    /// The pairs of `bound` and `bits` that ML-DSA encodes signed coefficients with: `s1` and
    /// `s2` for either `eta`, `t0`, and `z` for either `gamma1`.
    const SIGNED: [(u32, u32); 5] = [(2, 3), (4, 4), (1 << 12, 13), (1 << 17, 18), (1 << 19, 20)];

    /// The numbers of bits that ML-DSA encodes unsigned coefficients with: `w1` for either
    /// `gamma2`, and `t1`.
    const UNSIGNED: [u32; 3] = [4, 6, 10];

    /// Returns the bytes whose bits are the low `bits` bits of each value in turn, lowest bit
    /// first (`BitsToBytes` of the concatenation of `IntegerToBits`, FIPS 204, Algorithms 9
    /// and 12).
    fn reference_pack(values: &[u32; N], bits: u32) -> Vec<u8> {
        let mut bytes = vec![0; N * bits as usize / 8];
        let bit_values = values
            .iter()
            .flat_map(|value| (0..bits).map(move |bit| (value >> bit) & 1));
        for (index, bit) in bit_values.enumerate() {
            bytes[index / 8] |= (bit as u8) << (index % 8);
        }
        bytes
    }

    /// A check of the encodings.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check that [unpack] reads the bits FIPS 204 specifies and that [pack] writes them
        /// back.
        Unsigned,
        /// Check that [unpack_signed] reads `bound` minus the bits FIPS 204 specifies and that
        /// [pack_signed] writes them back.
        Signed,
        /// Check that [unpack_hint] accepts exactly the output of [pack_hint].
        Hint,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::Unsigned => {
                    let bits = *u.choose(&UNSIGNED)?;
                    let bytes = u.bytes(N * bits as usize / 8)?;
                    let mut poly = Poly::ZERO;
                    unpack(bytes, bits, &mut poly);
                    assert!(poly.0.iter().all(|&value| value < 1 << bits));
                    assert_eq!(reference_pack(&poly.0, bits), bytes);
                    let mut packed = vec![0; bytes.len()];
                    pack(&poly, bits, &mut packed);
                    assert_eq!(packed, bytes);
                }
                Self::Signed => {
                    let (bound, bits) = *u.choose(&SIGNED)?;
                    let bytes = u.bytes(N * bits as usize / 8)?;
                    let mut poly = Poly::ZERO;
                    unpack_signed(bytes, bound, bits, &mut poly);
                    let mirrored = poly.0.map(|value| (bound + Q - value) % Q);
                    assert!(mirrored.iter().all(|&value| value < 1 << bits));
                    assert_eq!(reference_pack(&mirrored, bits), bytes);
                    let mut packed = vec![0; bytes.len()];
                    pack_signed(&poly, bound, bits, &mut packed);
                    assert_eq!(packed, bytes);
                }
                Self::Hint => {
                    // The hint of ML-DSA-44, which has the fewest polynomials for its omega.
                    const OMEGA: usize = 80;
                    const K: usize = 4;

                    // Encode a valid hint, then sometimes change one byte of it.
                    let mut marks = [Poly::ZERO; K];
                    for _ in 0..u.int_in_range(0..=OMEGA)? {
                        marks[u.choose_index(K)?].0[u.choose_index(N)?] = 1;
                    }
                    let mut bytes = [0; OMEGA + K];
                    pack_hint(&marks, OMEGA, &mut bytes);
                    let mut hint = [Poly::ZERO; K];
                    assert!(unpack_hint(&bytes, OMEGA, &mut hint));
                    assert_eq!(hint, marks);
                    if u.arbitrary()? {
                        bytes[u.choose_index(OMEGA + K)?] = u.arbitrary()?;
                    }

                    // An encoding that decodes is the one encoding of its hint.
                    if unpack_hint(&bytes, OMEGA, &mut hint) {
                        let mut packed = [0; OMEGA + K];
                        pack_hint(&hint, OMEGA, &mut packed);
                        assert_eq!(packed, bytes);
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
        fn minifuzz_unsigned() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Unsigned.run(u));
        }

        #[test]
        fn minifuzz_signed() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Signed.run(u));
        }

        #[test]
        fn minifuzz_hint() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(4096)
                .test(|u| Plan::Hint.run(u));
        }
    }
}
