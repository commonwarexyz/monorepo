//! Polynomials of the ring `Z_q[X] / (X^256 + 1)`.

use super::field::{Q, reduce_once};
use commonware_simd::Simd;
use zeroize::Zeroize;

/// Number of coefficients of a polynomial.
pub const N: usize = 256;

/// Largest number of lanes of a `u16` vector on any backend.
pub const MAX_LANES: usize = 32;

/// A polynomial as its coefficients or, in the domain of the NTT, as its values.
///
/// The alignment lets every vector load and store touch a single cache line.
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(align(64))]
pub struct Poly(pub [u16; N]);

impl Poly {
    /// The polynomial with every coefficient zero.
    pub const ZERO: Self = Self([0; N]);
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        // Assign zeros to all the coefficients, which the compiler stores as whole vectors, and
        // pass them to the barrier so that the compiler keeps the store. The implementation of
        // `zeroize` for a slice would store one coefficient at a time.
        self.0 = [0; N];
        zeroize::optimization_barrier(self);
    }
}

/// Applies `f` to each vector of coefficients of `a` and the vector of `b` at the same position,
/// and stores the result in `a`.
///
/// # Panics
///
/// Panics if `a` and `b` differ in length.
#[inline(always)]
pub fn zip<S: Simd>(simd: S, a: &mut [Poly], b: &[Poly], f: impl Fn(S::U16, S::U16) -> S::U16) {
    assert_eq!(a.len(), b.len());
    for (a, b) in a.iter_mut().zip(b) {
        let vectors =
            a.0.chunks_exact_mut(S::U16_LANES)
                .zip(b.0.chunks_exact(S::U16_LANES));
        for (a, b) in vectors {
            simd.u16_store(f(simd.u16_load(a), simd.u16_load(b)), a);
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
                |a, b| reduce_once(simd, simd.u16_add(a, b)),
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
                |b, a| reduce_once(simd, simd.u16_sub(simd.u16_add(a, simd.u16_splat(Q)), b)),
            )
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

    /// Draws a polynomial whose coefficients are below `bound`. One draw in four puts the largest
    /// value allowed at every position, and another one in four puts zero there.
    pub fn poly(u: &mut Unstructured<'_>, bound: u16) -> arbitrary::Result<Poly> {
        let mut poly = Poly::ZERO;
        match u.int_in_range(0..=3)? {
            0 => poly.0.fill(bound - 1),
            1 => {}
            _ => {
                for coefficient in &mut poly.0 {
                    *coefficient = u.int_in_range(0..=bound - 1)?;
                }
            }
        }
        Ok(poly)
    }

    /// Runs [add] on two polynomials.
    struct Add(Poly, Poly);

    impl<S: Simd> Operation<S> for &Add {
        type Output = Poly;

        fn portable(self, simd: S) -> Poly {
            let mut sum = self.0.clone();
            add(
                simd,
                core::slice::from_mut(&mut sum),
                core::slice::from_ref(&self.1),
            );
            sum
        }
    }

    /// Runs [sub_from] on two polynomials.
    struct SubFrom(Poly, Poly);

    impl<S: Simd> Operation<S> for &SubFrom {
        type Output = Poly;

        fn portable(self, simd: S) -> Poly {
            let mut difference = self.1.clone();
            sub_from(
                simd,
                core::slice::from_ref(&self.0),
                core::slice::from_mut(&mut difference),
            );
            difference
        }
    }

    /// A check of polynomial arithmetic on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check [add] against sums reduced one at a time.
        Add,
        /// Check [sub_from] against differences reduced one at a time.
        SubFrom,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            let (a, b) = (poly(u, Q)?, poly(u, Q)?);
            match self {
                Self::Add => {
                    let sum = backends::run!(&Add(a.clone(), b.clone()));
                    let expected: [u16; N] = core::array::from_fn(|i| (a.0[i] + b.0[i]) % Q);
                    assert_eq!(sum.0, expected);
                }
                Self::SubFrom => {
                    let difference = backends::run!(&SubFrom(a.clone(), b.clone()));
                    let expected: [u16; N] = core::array::from_fn(|i| (a.0[i] + Q - b.0[i]) % Q);
                    assert_eq!(difference.0, expected);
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
        fn minifuzz_add() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::Add.run(u));
        }

        #[test]
        fn minifuzz_sub_from() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(1024)
                .test(|u| Plan::SubFrom.run(u));
        }
    }
}
