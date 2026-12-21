//! Encodings of polynomials and hints as bytes (FIPS 204, Section 7.1).
//!
//! A polynomial encodes as its 256 coefficients in a fixed number of bits each, the first
//! coefficient in the lowest bits of the first byte. The kernels encode and decode a group of
//! coefficients at a time: the fewest coefficients whose bits fill whole bytes, which one 128-bit
//! integer holds.
//!
//! A hint marks few of its coefficients, so it encodes as the list of the positions it marks.
use super::{
    field::Q,
    poly::{N, Poly},
};

/// Returns the residue below `q` of `bound - value`, for a `bound` below `q` and a `value` at most
/// `q`. The time taken does not depend on `bound` or `value`.
const fn mirror(bound: u32, value: u32) -> u32 {
    let difference = bound.wrapping_sub(value);

    // A negative difference has its top bit set, which selects the addition of `q`.
    difference.wrapping_add(Q & (difference >> 31).wrapping_neg())
}

/// Returns the size of the smallest group of `bits`-bit coefficients that fills whole bytes: the
/// number of coefficients and the number of bytes.
const fn group(bits: u32) -> (usize, usize) {
    let coefficients = 8
        >> if bits.trailing_zeros() < 3 {
            bits.trailing_zeros()
        } else {
            3
        };
    (coefficients, coefficients * bits as usize / 8)
}

/// Applies `map` to each of the `values` and writes the low `bits` bits of each result to `bytes`.
///
/// A caller that passes a constant for `bits` gets a loop of constant shifts.
///
/// # Panics
///
/// Panics if `bytes` does not hold `32 * bits` bytes.
#[inline(always)]
fn pack_bits(values: &[u32; N], bits: u32, bytes: &mut [u8], map: impl Fn(u32) -> u32) {
    assert_eq!(bytes.len(), N * bits as usize / 8);
    let (coefficients, len) = group(bits);
    let mask = (1 << bits) - 1;

    // A group of coefficients fills a whole number of bytes, at most thirteen.
    for (values, bytes) in values
        .chunks_exact(coefficients)
        .zip(bytes.chunks_exact_mut(len))
    {
        let mut bits_of_group = 0u128;
        for (value, shift) in values.iter().zip((0..).step_by(bits as usize)) {
            bits_of_group |= u128::from(map(*value) & mask) << shift;
        }
        bytes.copy_from_slice(&bits_of_group.to_le_bytes()[..len]);
    }
}

/// Reads a number of `bits` bits from `bytes` for each of the `values`, and sets the value to `map`
/// of that number.
///
/// A caller that passes a constant for `bits` gets a loop of constant shifts.
///
/// # Panics
///
/// Panics if `bytes` does not hold `32 * bits` bytes.
#[inline(always)]
fn unpack_bits(bytes: &[u8], bits: u32, values: &mut [u32; N], map: impl Fn(u32) -> u32) {
    assert_eq!(bytes.len(), N * bits as usize / 8);
    let (coefficients, len) = group(bits);
    let mask = (1 << bits) - 1;
    for (bytes, values) in bytes
        .chunks_exact(len)
        .zip(values.chunks_exact_mut(coefficients))
    {
        let mut bits_of_group = [0; 16];
        bits_of_group[..len].copy_from_slice(bytes);
        let bits_of_group = u128::from_le_bytes(bits_of_group);
        for (value, shift) in values.iter_mut().zip((0..).step_by(bits as usize)) {
            *value = map((bits_of_group >> shift) as u32 & mask);
        }
    }
}

/// Encodes a polynomial whose coefficients are below `2^bits` (FIPS 204, Algorithm 16).
///
/// # Panics
///
/// Panics if `bytes` does not hold `32 * bits` bytes.
#[inline(always)]
pub fn pack(poly: &Poly, bits: u32, bytes: &mut [u8]) {
    pack_bits(&poly.0, bits, bytes, |value| value);
}

/// Decodes a polynomial with coefficients of `bits` bits (FIPS 204, Algorithm 18).
///
/// # Panics
///
/// Panics if `bytes` does not hold `32 * bits` bytes.
#[inline(always)]
pub fn unpack(bytes: &[u8], bits: u32, poly: &mut Poly) {
    unpack_bits(bytes, bits, &mut poly.0, |value| value);
}

/// Encodes a polynomial whose coefficients are at most `bound` and above `bound - 2^bits`, as
/// `bound` minus each coefficient (FIPS 204, Algorithm 17).
///
/// Coefficients are residues below `q`. The time taken does not depend on the coefficients.
///
/// # Panics
///
/// Panics if `bytes` does not hold `32 * bits` bytes.
#[inline(always)]
pub fn pack_signed(poly: &Poly, bound: u32, bits: u32, bytes: &mut [u8]) {
    pack_bits(&poly.0, bits, bytes, |value| mirror(bound, value));
}

/// Decodes a polynomial that [pack_signed] encoded (FIPS 204, Algorithm 19).
///
/// Any bytes of the right length decode, to coefficients above `bound - 2^bits` and at most
/// `bound`. The time taken does not depend on the bytes.
///
/// # Panics
///
/// Panics if `bytes` does not hold `32 * bits` bytes.
#[inline(always)]
pub fn unpack_signed(bytes: &[u8], bound: u32, bits: u32, poly: &mut Poly) {
    unpack_bits(bytes, bits, &mut poly.0, |value| mirror(bound, value));
}

/// Encodes a hint that marks at most `omega` coefficients (FIPS 204, Algorithm 20).
///
/// The first `omega` bytes list the marked positions, one polynomial after another. One more byte
/// per polynomial counts the positions listed for that polynomial and the ones before it.
///
/// # Panics
///
/// Panics if `bytes` does not hold `omega` bytes and one per polynomial, or if the hint marks more
/// than `omega` coefficients.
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

/// Decodes a hint, or returns false if `bytes` is not the encoding of one (FIPS 204, Algorithm 21).
/// After a false return, `hint` holds part of a decoding and must not be used.
///
/// Only the output of [pack_hint] decodes: positions increase within a polynomial, counts do not
/// decrease, and unused bytes are zero.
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
        // A count is the number of positions listed up to the end of its polynomial, so it is at
        // least the count before it and at most `omega`.
        let count = usize::from(count);
        if count < listed || count > omega {
            return false;
        }

        // Positions increase within a polynomial, so that a hint has only one encoding.
        let positions = &positions[listed..count];
        if !positions.is_sorted_by(|a, b| a < b) {
            return false;
        }
        for &position in positions {
            hint.0[usize::from(position)] = 1;
        }
        listed = count;
    }

    // The bytes after the last position are zero, so that a hint has only one encoding.
    positions[listed..].iter().all(|&position| position == 0)
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the encodings against the bit strings of FIPS 204.

    use super::*;
    use arbitrary::{Arbitrary, Unstructured};

    /// The pairs of `bound` and `bits` that ML-DSA encodes signed coefficients with: `s1` and `s2`
    /// for either `eta`, `t0`, and `z` for either `gamma1`.
    const SIGNED: [(u32, u32); 5] = [(2, 3), (4, 4), (1 << 12, 13), (1 << 17, 18), (1 << 19, 20)];

    /// The numbers of bits that ML-DSA encodes unsigned coefficients with: `w1` for either
    /// `gamma2`, and `t1`.
    const UNSIGNED: [u32; 3] = [4, 6, 10];

    /// Returns the bytes whose bits are the low `bits` bits of each value in turn, lowest bit first
    /// (`BitsToBytes` of the concatenation of `IntegerToBits`, FIPS 204, Algorithms 9 and 12).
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

    /// The pairs of `omega` and `k` of the hints of ML-DSA-44, ML-DSA-65, and ML-DSA-87.
    const HINTS: [(usize, usize); 3] = [(80, 4), (55, 6), (75, 8)];

    /// Decodes a hint as FIPS 204, Algorithm 21 does, or returns `None` where it returns bottom.
    fn reference_unpack_hint(bytes: &[u8], omega: usize, k: usize) -> Option<Vec<Poly>> {
        let mut hint = vec![Poly::ZERO; k];
        let mut index = 0;
        for (i, hint) in hint.iter_mut().enumerate() {
            let end = usize::from(bytes[omega + i]);
            if end < index || end > omega {
                return None;
            }
            let first = index;
            while index < end {
                if index > first && bytes[index - 1] >= bytes[index] {
                    return None;
                }
                hint.0[usize::from(bytes[index])] = 1;
                index += 1;
            }
        }
        if bytes[index..omega].iter().any(|&byte| byte != 0) {
            return None;
        }
        Some(hint)
    }

    /// A check of the encodings.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check that [unpack] reads the bits FIPS 204 specifies and that [pack] writes them back.
        Unsigned,
        /// Check that [unpack_signed] reads `bound` minus the bits FIPS 204 specifies and that
        /// [pack_signed] writes them back.
        Signed,
        /// Check that [unpack_hint] accepts exactly the output of [pack_hint].
        Hint,
        /// Check that [unpack_hint] decodes arbitrary bytes as FIPS 204 does.
        UntrustedHint,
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

                    // If the bytes decode, encoding the hint must give the same bytes.
                    if unpack_hint(&bytes, OMEGA, &mut hint) {
                        let mut packed = [0; OMEGA + K];
                        pack_hint(&hint, OMEGA, &mut packed);
                        assert_eq!(packed, bytes);
                    }
                }
                Self::UntrustedHint => {
                    let (omega, k) = *u.choose(&HINTS)?;
                    let tidy = u.int_in_range(0..=2)?;
                    let mut bytes = u.bytes(omega + k)?.to_vec();

                    // Arbitrary bytes seldom pass the checks on counts, so sometimes bring the
                    // counts in range and in order, which leaves the checks on positions to decide.
                    // Sorting the positions of each polynomial and clearing the unused bytes as
                    // well leaves only repeated positions to reject.
                    let (positions, counts) = bytes.split_at_mut(omega);
                    if tidy >= 1 {
                        for count in counts.iter_mut() {
                            *count %= omega as u8 + 1;
                        }
                        counts.sort_unstable();
                    }
                    if tidy == 2 {
                        let mut listed = 0;
                        for &count in counts.iter() {
                            positions[listed..usize::from(count)].sort_unstable();
                            listed = usize::from(count);
                        }
                        positions[listed..].fill(0);
                    }

                    let mut hint = vec![Poly::ZERO; k];
                    let decoded = unpack_hint(&bytes, omega, &mut hint);
                    let reference = reference_unpack_hint(&bytes, omega, k);
                    assert_eq!(decoded, reference.is_some());
                    if let Some(reference) = reference {
                        assert_eq!(hint, reference);
                        let mut packed = vec![0; omega + k];
                        pack_hint(&hint, omega, &mut packed);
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

        #[test]
        fn minifuzz_untrusted_hint() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(4096)
                .test(|u| Plan::UntrustedHint.run(u));
        }
    }
}
