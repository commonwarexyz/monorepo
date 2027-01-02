//! Splits of a coefficient into high and low bits, and the hints that correct high bits (FIPS 204,
//! Section 7.4).
//!
//! Every kernel takes coefficients below `q`. A signed result, such as the low bits, is returned as
//! its residue below `q`.

use super::{
    field::{Q, reduce_once},
    params::{D, Parameters},
    poly::{self, MAX_LANES, Poly},
};
use commonware_simd::Simd;

/// Returns the residue below `q` of each lane, read as a two's complement number between `-q` and
/// `q`.
#[inline(always)]
fn residue<S: Simd>(simd: S, signed: S::U32) -> S::U32 {
    // Adding `q` to a negative lane wraps to a smaller word.
    simd.u32_min(signed, simd.u32_add(signed, simd.u32_splat(Q)))
}

/// Returns the high bits `r1` of each lane `r` (FIPS 204, Algorithm 37).
///
/// `r1` is `r / (2 * gamma2)` rounded to the nearest integer, with halves rounded down and the
/// largest quotient wrapped to zero. `2 * gamma2` is `128 * 4092` or `128 * 1488`, so the kernel
/// divides in two steps. It divides by 128 and rounds up. It then multiplies by `1025`, about
/// `2^22 / 4092`, or by `11275`, about `2^24 / 1488`, adds half of that power of two, and shifts by
/// its exponent, which rounds to the nearest integer. The two steps give `r1` for every `r` below
/// `q`, which a test checks one `r` at a time.
#[inline(always)]
fn high<S: Simd, P: Parameters>(simd: S, r: S::U32) -> S::U32 {
    let r = simd.u32_shr::<7>(simd.u32_add(r, simd.u32_splat(127)));
    if P::GAMMA2 == (Q - 1) / 32 {
        let product = simd.u32_mul(r, simd.u32_splat(1025));
        let quotient = simd.u32_shr::<22>(simd.u32_add(product, simd.u32_splat(1 << 21)));
        simd.u32_and(quotient, simd.u32_splat(15))
    } else {
        let product = simd.u32_mul(r, simd.u32_splat(11275));
        let quotient = simd.u32_shr::<24>(simd.u32_add(product, simd.u32_splat(1 << 23)));

        // Subtracting 44 from a smaller quotient wraps to a larger word.
        simd.u32_min(quotient, simd.u32_sub(quotient, simd.u32_splat(44)))
    }
}

/// Returns the low bits `r0` of each lane `r`, given its high bits (FIPS 204, Algorithm 38).
///
/// `r0` is between `-gamma2` and `gamma2`. Each lane of the result holds the residue below `q` of
/// its `r0`.
#[inline(always)]
fn low<S: Simd, P: Parameters>(simd: S, r: S::U32, high: S::U32) -> S::U32 {
    // Where the high bits wrapped to zero, `r0` is `r - q`, whose residue is `r` itself.
    residue(
        simd,
        simd.u32_sub(r, simd.u32_mul(high, simd.u32_splat(2 * P::GAMMA2))),
    )
}

/// Splits each coefficient `t` into `t1 * 2^d + t0` with `t0` between `-2^(d-1)` and `2^(d-1)`
/// (FIPS 204, Algorithm 35).
///
/// `t` becomes `t0`, and `t1` receives the high part.
///
/// # Panics
///
/// Panics if `t` and `t1` differ in length.
pub fn power2round<S: Simd>(simd: S, t: &mut [Poly], t1: &mut [Poly]) {
    assert_eq!(t.len(), t1.len());
    simd.execute(
        #[inline(always)]
        |simd: S| {
            for (t, t1) in t.iter_mut().zip(t1.iter_mut()) {
                let vectors =
                    t.0.chunks_exact_mut(S::U32_LANES)
                        .zip(t1.0.chunks_exact_mut(S::U32_LANES));
                for (t, t1) in vectors {
                    // Adding `2^(d-1) - 1` before the shift rounds a remainder of exactly `2^(d-1)`
                    // down, so `t0` is above `-2^(d-1)` and at most `2^(d-1)`.
                    let value = simd.u32_load(t);
                    let rounded = simd.u32_add(value, simd.u32_splat((1 << (D - 1)) - 1));
                    let high = simd.u32_shr::<D>(rounded);
                    let low = simd.u32_sub(value, simd.u32_shl::<D>(high));
                    simd.u32_store(residue(simd, low), t);
                    simd.u32_store(high, t1);
                }
            }
        },
    )
}

/// Sets `output` to the high bits of each coefficient of `r` (FIPS 204, Algorithm 37).
///
/// # Panics
///
/// Panics if `r` and `output` differ in length.
pub fn high_bits<S: Simd, P: Parameters>(simd: S, r: &[Poly], output: &mut [Poly]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            poly::zip(
                simd,
                output,
                r,
                #[inline(always)]
                |_, r| high::<S, P>(simd, r),
            )
        },
    )
}

/// Sets `output` to the low bits of each coefficient of `r` (FIPS 204, Algorithm 38).
///
/// # Panics
///
/// Panics if `r` and `output` differ in length.
pub fn low_bits<S: Simd, P: Parameters>(simd: S, r: &[Poly], output: &mut [Poly]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            poly::zip(
                simd,
                output,
                r,
                #[inline(always)]
                |_, r| low::<S, P>(simd, r, high::<S, P>(simd, r)),
            )
        },
    )
}

/// Marks in `hint`, with a one, each coefficient whose high bits change when `z` is added to `r`,
/// and returns how many it marks.
///
/// This is `MakeHint(-z, r + z)` of FIPS 204, Algorithm 39. `lanes` receives the number of marks in
/// each vector lane, and the caller zeroizes it.
///
/// # Panics
///
/// Panics if the three slices differ in length.
pub fn make_hint<S: Simd, P: Parameters>(
    simd: S,
    r: &[Poly],
    z: &[Poly],
    hint: &mut [Poly],
    lanes: &mut [u32; MAX_LANES],
) -> usize {
    assert_eq!(r.len(), z.len());
    assert_eq!(r.len(), hint.len());
    simd.execute(
        #[inline(always)]
        |simd: S| {
            let mut count = simd.u32_splat(0);
            for ((r, z), hint) in r.iter().zip(z).zip(hint.iter_mut()) {
                let vectors =
                    r.0.chunks_exact(S::U32_LANES)
                        .zip(z.0.chunks_exact(S::U32_LANES))
                        .zip(hint.0.chunks_exact_mut(S::U32_LANES));
                for ((r, z), hint) in vectors {
                    let r = simd.u32_load(r);
                    let moved = reduce_once(simd, simd.u32_add(r, simd.u32_load(z)));
                    let difference = simd.u32_xor(high::<S, P>(simd, r), high::<S, P>(simd, moved));

                    // High bits are below 64. Adding 63 to the XOR of two of them carries into bit
                    // 6 unless they are equal.
                    let changed = simd.u32_shr::<6>(simd.u32_add(difference, simd.u32_splat(63)));
                    count = simd.u32_add(count, changed);
                    simd.u32_store(changed, hint);
                }
            }
            simd.u32_store(count, lanes);
            lanes[..S::U32_LANES].iter().sum::<u32>() as usize
        },
    )
}

/// Replaces each coefficient of `r` with its high bits (FIPS 204, Algorithm 40). Where `hint` holds
/// a one, the high bits move one step up if the low bits are positive and one step down otherwise,
/// and wrap around the number of values that high bits take. Each coefficient of `hint` must be 0
/// or 1.
///
/// # Panics
///
/// Panics if `hint` and `r` differ in length.
pub fn use_hint<S: Simd, P: Parameters>(simd: S, hint: &[Poly], r: &mut [Poly]) {
    simd.execute(
        #[inline(always)]
        |simd: S| {
            poly::zip(
                simd,
                r,
                hint,
                #[inline(always)]
                |r, hint| {
                    let high = high::<S, P>(simd, r);
                    let low = low::<S, P>(simd, r, high);

                    // The low bits are positive when their residue is between 1 and `gamma2`.
                    // Outside that range, `gamma2 - low` or `low - 1` is negative.
                    let above = simd.u32_sub(simd.u32_splat(P::GAMMA2), low);
                    let below = simd.u32_sub(low, simd.u32_splat(1));
                    let nonpositive = simd.u32_shr::<31>(simd.u32_or(above, below));

                    // Step up for positive low bits and down otherwise, where the hint is set.
                    let step =
                        simd.u32_sub(simd.u32_splat(1), simd.u32_add(nonpositive, nonpositive));
                    let moved = simd.u32_add(high, simd.u32_mul(hint, step));

                    // Wrap a step below zero or past the largest value.
                    if P::HIGH_VALUES == 16 {
                        simd.u32_and(moved, simd.u32_splat(15))
                    } else {
                        let values = simd.u32_splat(P::HIGH_VALUES);
                        let moved = simd.u32_min(moved, simd.u32_add(moved, values));
                        simd.u32_min(moved, simd.u32_sub(moved, values))
                    }
                },
            )
        },
    )
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the rounding kernels against the algorithms of FIPS 204 on signed integers.

    use super::*;
    use crate::native::{
        MlDsa44, MlDsa65,
        poly::{N, fuzz::polys},
    };
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::{Operation, check_dispatch};
    use core::marker::PhantomData;

    /// FIPS 204, Algorithm 35. Returns `(r1, r0)`.
    pub fn reference_power2round(r: u32) -> (u32, i64) {
        let r = i64::from(r);
        let mut r0 = r % (1 << D);
        if r0 > 1 << (D - 1) {
            r0 -= 1 << D;
        }
        (((r - r0) >> D) as u32, r0)
    }

    /// FIPS 204, Algorithm 36. Returns `(r1, r0)`.
    pub fn reference_decompose<P: Parameters>(r: u32) -> (u32, i64) {
        let (r, gamma2) = (i64::from(r), i64::from(P::GAMMA2));
        let mut r0 = r % (2 * gamma2);
        if r0 > gamma2 {
            r0 -= 2 * gamma2;
        }
        if r - r0 == i64::from(Q) - 1 {
            (0, r0 - 1)
        } else {
            (((r - r0) / (2 * gamma2)) as u32, r0)
        }
    }

    /// FIPS 204, Algorithm 40.
    pub fn reference_use_hint<P: Parameters>(hint: u32, r: u32) -> u32 {
        let (r1, r0) = reference_decompose::<P>(r);
        match (hint, r0 > 0) {
            (0, _) => r1,
            (_, true) => (r1 + 1) % P::HIGH_VALUES,
            (_, false) => (r1 + P::HIGH_VALUES - 1) % P::HIGH_VALUES,
        }
    }

    /// Returns the residue below `q` of a number between `-q` and `q`.
    pub fn reference_residue(signed: i64) -> u32 {
        signed.rem_euclid(i64::from(Q)) as u32
    }

    /// Runs every kernel on `r`. [make_hint] takes `z` as its second input, and [use_hint] takes
    /// the low bit of each coefficient of `z` as its hint.
    struct Round<P>(Vec<Poly>, Vec<Poly>, PhantomData<P>);

    /// The output of each kernel, in the order of this module.
    #[derive(Debug, PartialEq)]
    struct Rounded {
        t1: Vec<Poly>,
        t0: Vec<Poly>,
        high: Vec<Poly>,
        low: Vec<Poly>,
        made: Vec<Poly>,
        count: usize,
        used: Vec<Poly>,
    }

    impl<S: Simd, P: Parameters> Operation<S> for &Round<P> {
        type Output = Rounded;

        fn portable(self, simd: S) -> Rounded {
            let Round(r, z, _) = self;
            let mut t0 = r.clone();
            let mut t1 = r.clone();
            power2round(simd, &mut t0, &mut t1);
            let mut high = r.clone();
            high_bits::<S, P>(simd, r, &mut high);
            let mut low = r.clone();
            low_bits::<S, P>(simd, r, &mut low);
            let mut made = r.clone();
            let count = make_hint::<S, P>(simd, r, z, &mut made, &mut [0; MAX_LANES]);
            let mut hint = z.clone();
            for coefficient in hint.iter_mut().flat_map(|hint| &mut hint.0) {
                *coefficient &= 1;
            }
            let mut used = r.clone();
            use_hint::<S, P>(simd, &hint, &mut used);
            Rounded {
                t1,
                t0,
                high,
                low,
                made,
                count,
                used,
            }
        }
    }

    /// Checks `rounded` against the algorithms of FIPS 204.
    fn check_reference<P: Parameters>(r: &[Poly], z: &[Poly], rounded: &Rounded) {
        let mut count = 0;
        for (index, (r, z)) in r.iter().zip(z).enumerate() {
            for i in 0..N {
                let (r, z) = (r.0[i], z.0[i]);
                let (t1, t0) = reference_power2round(r);
                assert_eq!(rounded.t1[index].0[i], t1);
                assert_eq!(rounded.t0[index].0[i], reference_residue(t0));
                let (r1, r0) = reference_decompose::<P>(r);
                assert_eq!(rounded.high[index].0[i], r1);
                assert_eq!(rounded.low[index].0[i], reference_residue(r0));
                let changed = r1 != reference_decompose::<P>((r + z) % Q).0;
                assert_eq!(rounded.made[index].0[i], u32::from(changed));
                count += usize::from(changed);
                assert_eq!(rounded.used[index].0[i], reference_use_hint::<P>(z & 1, r));
            }
        }
        assert_eq!(rounded.count, count);
    }

    /// Checks every kernel on `r` and `z` on every backend against the algorithms of FIPS 204.
    fn check<P: Parameters>(r: Vec<Poly>, z: Vec<Poly>) {
        let rounded = check_dispatch(&Round::<P>(r.clone(), z.clone(), PhantomData));
        check_reference::<P>(&r, &z, &rounded);
    }

    /// A check of the rounding kernels on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check every kernel against FIPS 204 with the `gamma2` of ML-DSA-44.
        Narrow,
        /// Check every kernel against FIPS 204 with the `gamma2` of ML-DSA-65 and ML-DSA-87.
        Wide,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            let len = u.int_in_range(0..=2)?;
            let (r, z) = (polys(u, len, Q)?, polys(u, len, Q)?);
            match self {
                Self::Narrow => check::<MlDsa44>(r, z),
                Self::Wide => check::<MlDsa65>(r, z),
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use commonware_invariants::minifuzz;
        use commonware_macros::test_group;
        use commonware_simd::{check_consistent, dispatch};
        use rstest::rstest;

        /// Number of polynomials that [every_coefficient_rounds] checks at a time.
        const BATCH: usize = 256;

        /// Returns the batches of polynomials that hold every coefficient below `q` in order, the
        /// last polynomial padded with zeros.
        fn every_coefficient() -> impl Iterator<Item = Vec<Poly>> {
            let polys = (Q as usize).div_ceil(N);
            (0..polys).step_by(BATCH).map(move |first| {
                (first..polys.min(first + BATCH))
                    .map(|poly| {
                        Poly(core::array::from_fn(|i| {
                            let coefficient = (poly * N + i) as u32;
                            if coefficient < Q { coefficient } else { 0 }
                        }))
                    })
                    .collect()
            })
        }

        /// Builds `z` so every second coefficient has hint clear or set depending on `swap`.
        ///
        /// `make_hint` adds 1 or 2, and `use_hint` takes the low bit as the hint, so flipping
        /// between 1 and 2 toggles every coefficient's hint.
        fn hint_polys(len: usize, swap: bool) -> Vec<Poly> {
            let even = if swap { 1 } else { 2 };
            let odd = if swap { 2 } else { 1 };
            let poly = Poly(core::array::from_fn(
                |i| if i % 2 == 0 { even } else { odd },
            ));
            vec![poly; len]
        }

        /// Checks every kernel on every coefficient on the dispatched CPU backend against FIPS 204.
        ///
        /// [high] divides by multiplying with an approximation of the divisor's inverse, so only a
        /// check of every input shows that it returns the high bits of each.
        #[rstest]
        #[case::ml_dsa_44_clear(PhantomData::<MlDsa44>, false)]
        #[case::ml_dsa_44_set(PhantomData::<MlDsa44>, true)]
        #[case::ml_dsa_65_clear(PhantomData::<MlDsa65>, false)]
        #[case::ml_dsa_65_set(PhantomData::<MlDsa65>, true)]
        fn every_coefficient_rounds<P: Parameters>(
            #[case] _params: PhantomData<P>,
            #[case] swap: bool,
        ) {
            for r in every_coefficient() {
                let z = hint_polys(r.len(), swap);
                let rounded = dispatch(&Round::<P>(r.clone(), z.clone(), PhantomData));
                check_reference::<P>(&r, &z, &rounded);
            }
        }

        /// Checks every kernel on every coefficient across all five emulated SIMD backends.
        #[test_group("slow")]
        #[rstest]
        #[case::ml_dsa_44_clear(PhantomData::<MlDsa44>, false)]
        #[case::ml_dsa_44_set(PhantomData::<MlDsa44>, true)]
        #[case::ml_dsa_65_clear(PhantomData::<MlDsa65>, false)]
        #[case::ml_dsa_65_set(PhantomData::<MlDsa65>, true)]
        fn every_coefficient_rounds_emulated<P: Parameters>(
            #[case] _params: PhantomData<P>,
            #[case] swap: bool,
        ) {
            for r in every_coefficient() {
                let z = hint_polys(r.len(), swap);
                let op = Round::<P>(r.clone(), z.clone(), PhantomData);
                let rounded = check_consistent(|| &op);
                check_reference::<P>(&r, &z, &rounded);
            }
        }

        #[test]
        fn minifuzz_narrow() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(256)
                .test(|u| Plan::Narrow.run(u));
        }

        #[test]
        fn minifuzz_wide() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(256)
                .test(|u| Plan::Wide.run(u));
        }
    }
}
