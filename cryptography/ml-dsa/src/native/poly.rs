//! Polynomials of the ring `Z_q[X] / (X^256 + 1)`.

use zeroize::Zeroize;

/// Number of coefficients of a polynomial.
pub const N: usize = 256;

/// A polynomial as its coefficients or, in the domain of the NTT, as its values.
///
/// The alignment lets every vector load and store touch a single cache line.
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(align(64))]
pub struct Poly(pub [u32; N]);

impl Poly {
    /// The polynomial with every coefficient zero.
    pub const ZERO: Self = Self([0; N]);
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    use super::*;
    use arbitrary::Unstructured;

    /// Draws a polynomial with every coefficient below `bound`.
    ///
    /// The draws favor the inputs that bring lazy reduction closest to overflow: coefficients
    /// of zero and of `bound - 1`, alone or in blocks of a power of two that line up with the
    /// halves a transform adds and subtracts.
    pub fn poly(u: &mut Unstructured<'_>, bound: u32) -> arbitrary::Result<Poly> {
        let largest = bound - 1;
        let mut poly = Poly::ZERO;
        if u.ratio(1, 4)? {
            let len = 1usize << u.int_in_range(0..=8)?;
            let (even, odd) = if u.arbitrary()? {
                (largest, 0)
            } else {
                (0, largest)
            };
            for (index, coefficient) in poly.0.iter_mut().enumerate() {
                *coefficient = if (index / len).is_multiple_of(2) {
                    even
                } else {
                    odd
                };
            }
        } else {
            for coefficient in &mut poly.0 {
                *coefficient = match u.int_in_range(0..=3u8)? {
                    0 => 0,
                    1 => largest,
                    _ => u.int_in_range(0..=largest)?,
                };
            }
        }
        Ok(poly)
    }
}
