//! Polynomials of the ring `Z_q[X] / (X^256 + 1)`.

use super::field::{Q, reduce_once};
use commonware_simd::Simd;
use zeroize::Zeroize;

/// Number of coefficients of a polynomial.
pub const N: usize = 256;

/// Largest number of lanes of a `u32` vector on any backend.
pub const MAX_LANES: usize = 16;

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
        // A slice zeroizes in one loop. An array would zeroize one element at a time, with a
        // barrier against the optimizer after each.
        self.0.as_mut_slice().zeroize();
    }
}

/// Applies `f` to each vector of coefficients of `a` and the vector of `b` at the same position,
/// and stores the result in `a`.
///
/// # Panics
///
/// Panics if `a` and `b` differ in length.
#[inline(always)]
pub fn zip<S: Simd>(simd: S, a: &mut [Poly], b: &[Poly], f: impl Fn(S::U32, S::U32) -> S::U32) {
    assert_eq!(a.len(), b.len());
    for (a, b) in a.iter_mut().zip(b) {
        let vectors =
            a.0.chunks_exact_mut(S::U32_LANES)
                .zip(b.0.chunks_exact(S::U32_LANES));
        for (a, b) in vectors {
            simd.u32_store(f(simd.u32_load(a), simd.u32_load(b)), a);
        }
    }
}

/// Adds `b` to `a`. Inputs and outputs are below `q`.
///
/// # Panics
///
/// Panics if `a` and `b` differ in length.
pub fn add<S: Simd>(simd: S, a: &mut [Poly], b: &[Poly]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            zip(
                simd,
                a,
                b,
                #[inline(always)]
                |a, b| reduce_once(simd, simd.u32_add(a, b)),
            )
        },
    )
}

/// Subtracts `b` from `a`. Inputs and outputs are below `q`.
///
/// # Panics
///
/// Panics if `a` and `b` differ in length.
pub fn sub<S: Simd>(simd: S, a: &mut [Poly], b: &[Poly]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            zip(
                simd,
                a,
                b,
                #[inline(always)]
                |a, b| reduce_once(simd, simd.u32_sub(simd.u32_add(a, simd.u32_splat(Q)), b)),
            )
        },
    )
}

/// Replaces `b` with `a - b`. Inputs and outputs are below `q`.
///
/// # Panics
///
/// Panics if `a` and `b` differ in length.
pub fn sub_from<S: Simd>(simd: S, a: &[Poly], b: &mut [Poly]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            zip(
                simd,
                b,
                a,
                #[inline(always)]
                |b, a| reduce_once(simd, simd.u32_sub(simd.u32_add(a, simd.u32_splat(Q)), b)),
            )
        },
    )
}

/// Returns the largest absolute value of the coefficients of `polys` (the infinity norm of
/// FIPS 204, Section 2.3). A coefficient `c` above `(q - 1) / 2` stands for the negative number
/// `c - q`.
///
/// Coefficients must be below `q`. The time taken does not depend on the coefficients.
pub fn norm<S: Simd>(simd: S, polys: &[Poly]) -> u32 {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            let mut largest = simd.u32_splat(0);
            for poly in polys {
                for lanes in poly.0.chunks_exact(S::U32_LANES) {
                    // The absolute value of the number is the value itself or `q` minus the value,
                    // whichever is smaller.
                    let value = simd.u32_load(lanes);
                    let negated = simd.u32_sub(simd.u32_splat(Q), value);
                    largest = simd.u32_max(largest, simd.u32_min(value, negated));
                }
            }
            // The lanes hold the largest coefficients of secret polynomials, such as the product of
            // the challenge and `t0` in signing, so the buffer is wiped after the reduction.
            let mut lanes = [0; MAX_LANES];
            simd.u32_store(largest, &mut lanes);
            let largest = lanes.into_iter().fold(0, u32::max);
            lanes.as_mut_slice().zeroize();
            largest
        },
    )
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Draws of polynomials and checks of their arithmetic.

    use super::*;
    use crate::native::backends;
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::Operation;

    /// Draws a polynomial with every coefficient below `bound`.
    ///
    /// The draws favor zero and `bound - 1`, the coefficients that bring lazy reduction closest to
    /// overflow. They place the two one at a time, or in runs whose length is a power of two, which
    /// line up with the halves that a transform adds and subtracts.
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

    /// Draws `len` polynomials with [poly].
    pub fn polys(u: &mut Unstructured<'_>, len: usize, bound: u32) -> arbitrary::Result<Vec<Poly>> {
        (0..len).map(|_| poly(u, bound)).collect()
    }

    /// Runs [add], [sub], [sub_from], and [norm] on two vectors of polynomials.
    struct Arithmetic(Vec<Poly>, Vec<Poly>);

    impl<S: Simd> Operation<S> for &Arithmetic {
        type Output = (Vec<Poly>, Vec<Poly>, u32);

        fn portable(self, simd: S) -> Self::Output {
            let mut sum = self.0.clone();
            add(simd, &mut sum, &self.1);
            let mut difference = self.0.clone();
            sub(simd, &mut difference, &self.1);
            let mut reversed = self.1.clone();
            sub_from(simd, &self.0, &mut reversed);
            assert_eq!(difference, reversed);
            (sum, difference, norm(simd, &self.0))
        }
    }

    /// A check of polynomial arithmetic on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check [add], [sub], [sub_from], and [norm] against one coefficient at a time.
        Arithmetic,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::Arithmetic => {
                    let len = u.int_in_range(0..=2)?;
                    let (a, b) = (polys(u, len, Q)?, polys(u, len, Q)?);
                    let (sum, difference, largest) =
                        backends::run!(&Arithmetic(a.clone(), b.clone()));
                    for (((a, b), sum), difference) in a.iter().zip(&b).zip(&sum).zip(&difference) {
                        for i in 0..N {
                            assert_eq!(sum.0[i], (a.0[i] + b.0[i]) % Q);
                            assert_eq!(difference.0[i], (a.0[i] + Q - b.0[i]) % Q);
                        }
                    }
                    let expected = a
                        .iter()
                        .flat_map(|poly| poly.0)
                        .map(|value| value.min(Q - value))
                        .max();
                    assert_eq!(largest, expected.unwrap_or(0));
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
        fn minifuzz_arithmetic() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Arithmetic.run(u));
        }
    }
}
