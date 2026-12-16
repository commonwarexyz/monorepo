//! Arithmetic and number-theoretic transforms over 31-bit primes. Each lane uses the same
//! Montgomery representation and bit-reversed roots as scalar key generation.

use crate::fn_dsa::kgen::mp31::{REV10, mp_add, mp_half, mp_mmul, mp_sub};
use commonware_simd::{Neon, Operation, Simd};

/// Largest `U32_LANES` of any backend.
const MAX_LANES: usize = 16;

/// Returns all-ones in each lane whose bit 31 is set, and zero otherwise.
#[inline(always)]
pub(crate) fn tbmask_vec<S: Simd>(simd: S, x: S::U32) -> S::U32 {
    simd.u32_sub(simd.u32_splat(0), simd.u32_shr::<31>(x))
}

// Because 2p fits in a word, a wrapped negative difference exceeds its representative in [0, p).
// The unsigned minimum selects the representative.
#[inline(always)]
pub(crate) fn mp_add_vec<S: Simd>(simd: S, a: S::U32, b: S::U32, p: S::U32) -> S::U32 {
    let sum = simd.u32_add(a, b);
    simd.u32_min(sum, simd.u32_sub(sum, p))
}

#[inline(always)]
pub(crate) fn mp_sub_vec<S: Simd>(simd: S, a: S::U32, b: S::U32, p: S::U32) -> S::U32 {
    let d = simd.u32_sub(a, b);
    simd.u32_min(d, simd.u32_add(d, p))
}

#[inline(always)]
pub(crate) fn mp_half_vec<S: Simd>(simd: S, a: S::U32, p: S::U32) -> S::U32 {
    let odd = simd.u32_and(a, simd.u32_splat(1));
    let mask = simd.u32_sub(simd.u32_splat(0), odd);
    simd.u32_shr::<1>(simd.u32_add(a, simd.u32_and(p, mask)))
}

/// Montgomery multiplication `a * b / 2^32 mod p` across all `U32` lanes.
#[inline(always)]
pub(crate) fn mp_mmul_vec<S: Simd>(
    simd: S,
    a: S::U32,
    b: S::U32,
    p: S::U32,
    p0i: S::U32,
) -> S::U32 {
    let hi = simd.execute(Montgomery::<S> { a, b, p, p0i });
    simd.u32_min(hi, simd.u32_sub(hi, p))
}

/// Returns the high words of the Montgomery sums before the final subtraction. All lanes share the
/// 31-bit prime `p` and its negative inverse `p0i` modulo 2^32.
struct Montgomery<S: Simd> {
    a: S::U32,
    b: S::U32,
    p: S::U32,
    p0i: S::U32,
}

impl<S: Simd> Operation<S> for Montgomery<S> {
    type Output = S::U32;

    #[inline(always)]
    fn portable(self, simd: S) -> S::U32 {
        // Even and odd lanes widen into separate vectors.
        let Self { a, b, p, p0i } = self;
        let z_even = simd.u32_mul_even(a, b);
        let z_odd = simd.u32_mul_odd(a, b);
        let w_even = simd.u32_mul_even(simd.u64_as_u32(z_even), p0i);
        let w_odd = simd.u32_mul_even(simd.u64_as_u32(z_odd), p0i);
        let wp_even = simd.u32_mul_even(simd.u64_as_u32(w_even), p);
        let wp_odd = simd.u32_mul_even(simd.u64_as_u32(w_odd), p);

        // Reassemble the high words in input order.
        let even_hi = simd.u64_shr::<32>(simd.u64_add(z_even, wp_even));
        let odd_hi = simd.u64_and(
            simd.u64_add(z_odd, wp_odd),
            simd.u64_splat(0xFFFF_FFFF_0000_0000),
        );
        simd.u64_as_u32(simd.u64_or(even_hi, odd_hi))
    }

    #[inline(always)]
    fn neon(self, simd: S) -> S::U32
    where
        S: Neon,
    {
        const { assert!(S::U32_LANES == 4) };
        let Self { a, b, p, p0i } = self;

        // A parallel low product starts computing k without waiting for
        // either widening product. Each half then takes one multiply-add.
        //
        //   a*b       [L0 H0 L1 H1]  [L2 H2 L3 H3]
        //   + k*p    [ 0 R0  0 R1]  [ 0 R2  0 R3]
        //   odd words       [R0 R1 R2 R3]
        let lo = simd.u32_widen_madd_lo(simd.u64_splat(0), a, b);
        let hi = simd.u32_widen_madd_hi(simd.u64_splat(0), a, b);
        let low = simd.u32_mul(a, b);
        let k = simd.u32_mul(low, p0i);
        let lo = simd.u32_widen_madd_lo(lo, k, p);
        let hi = simd.u32_widen_madd_hi(hi, k, p);
        simd.u32_permute2(
            simd.u64_as_u32(lo),
            simd.u64_as_u32(hi),
            simd.u32_load(&[1, 3, 5, 7]),
        )
    }
}

/// Computes `x / y mod p` in each lane using 60 binary GCD iterations. A lane with a noninvertible
/// denominator returns zero.
#[inline(always)]
pub(crate) fn mp_div_vec<S: Simd>(simd: S, x: S::U32, y: S::U32, p: S::U32) -> S::U32 {
    let zero = simd.u32_splat(0);
    let one = simd.u32_splat(1);
    let (mut a, mut b, mut u, mut v) = (y, p, x, zero);
    for _ in 0..60 {
        let a_odd = simd.u32_sub(zero, simd.u32_and(a, one));
        let swap = simd.u32_and(tbmask_vec(simd, simd.u32_sub(a, b)), a_odd);
        let t1 = simd.u32_and(swap, simd.u32_xor(a, b));
        a = simd.u32_xor(a, t1);
        b = simd.u32_xor(b, t1);
        let t2 = simd.u32_and(swap, simd.u32_xor(u, v));
        u = simd.u32_xor(u, t2);
        v = simd.u32_xor(v, t2);
        a = simd.u32_sub(a, simd.u32_and(a_odd, b));
        u = mp_sub_vec(simd, u, simd.u32_and(a_odd, v), p);
        a = simd.u32_shr::<1>(a);
        u = mp_half_vec(simd, u, p);
    }
    simd.u32_and(v, tbmask_vec(simd, simd.u32_sub(b, simd.u32_splat(2))))
}

/// Writes Montgomery powers in bit-reversed order. For `i < 2^logn`,
///
/// ```text
///     out[REV10[i << (10 - logn)]] = x0 * (w / R)^i mod p
/// ```
///
/// Each vector advances by `U32_LANES` powers from the previous one.
#[inline(always)]
pub(crate) fn mp_rev_powers<S: Simd>(
    simd: S,
    logn: u32,
    w: u32,
    x0: u32,
    p: u32,
    p0i: u32,
    out: &mut [u32],
) {
    // Seed the first vector with successive powers in Montgomery form.
    let n = 1usize << logn;
    let k = 10 - logn;
    let lanes = S::U32_LANES;
    let mut block = [0u32; MAX_LANES];
    let mut x = x0;
    for (i, v) in block[..n.min(lanes)].iter_mut().enumerate() {
        *v = x;
        out[REV10[i << k] as usize] = x;
        x = mp_mmul(x, w, p, p0i);
    }
    if n <= lanes {
        return;
    }

    // Squaring log2(lanes) times gives the stride between successive vectors.
    const { assert!(S::U32_LANES.is_power_of_two()) };
    let mut step = w;
    for _ in 0..S::U32_LANES.ilog2() {
        step = mp_mmul(step, step, p, p0i);
    }

    // Write each vector at bit-reversed indices.
    let vstep = simd.u32_splat(step);
    let vp = simd.u32_splat(p);
    let vp0i = simd.u32_splat(p0i);
    let mut v = simd.u32_load(&block);
    let mut j = lanes;
    while j < n {
        v = mp_mmul_vec(simd, v, vstep, vp, vp0i);
        simd.u32_store(v, &mut block);
        for (l, &x) in block[..lanes].iter().enumerate() {
            out[REV10[(j + l) << k] as usize] = x;
        }
        j += lanes;
    }
}

/// Forward NTT over `GF(p)[X]/(X^n + 1)` in place.
#[inline(always)]
pub(crate) fn mp_ntt<S: Simd>(simd: S, logn: u32, a: &mut [u32], gm: &[u32], p: u32, p0i: u32) {
    if logn == 0 {
        return;
    }
    let n = 1usize << logn;
    let a = &mut a[..n];
    let lanes = S::U32_LANES;
    let vp = simd.u32_splat(p);
    let vp0i = simd.u32_splat(p0i);
    let mut t = n;
    for lm in 0..logn {
        let m = 1usize << lm;
        let ht = t >> 1;
        if ht >= lanes {
            let mut j0 = 0;
            for i in 0..m {
                let s = simd.u32_splat(gm[i + m]);
                let (lo, hi) = a[j0..j0 + t].split_at_mut(ht);
                let mut j = 0;
                while j < ht {
                    let x1 = simd.u32_load(&lo[j..]);
                    let x2 = mp_mmul_vec(simd, simd.u32_load(&hi[j..]), s, vp, vp0i);
                    simd.u32_store(mp_add_vec(simd, x1, x2, vp), &mut lo[j..]);
                    simd.u32_store(mp_sub_vec(simd, x1, x2, vp), &mut hi[j..]);
                    j += lanes;
                }
                j0 += t;
            }
        } else {
            let mut j0 = 0;
            for i in 0..m {
                let s = gm[i + m];
                for j in 0..ht {
                    let j1 = j0 + j;
                    let j2 = j1 + ht;
                    let x1 = a[j1];
                    let x2 = mp_mmul(a[j2], s, p, p0i);
                    a[j1] = mp_add(x1, x2, p);
                    a[j2] = mp_sub(x1, x2, p);
                }
                j0 += t;
            }
        }
        t = ht;
    }
}

/// Inverse NTT over `GF(p)[X]/(X^n + 1)` in place.
#[inline(always)]
pub(crate) fn mp_intt<S: Simd>(simd: S, logn: u32, a: &mut [u32], igm: &[u32], p: u32, p0i: u32) {
    if logn == 0 {
        return;
    }
    let n = 1usize << logn;
    let a = &mut a[..n];
    let lanes = S::U32_LANES;
    let vp = simd.u32_splat(p);
    let vp0i = simd.u32_splat(p0i);
    let mut t = 1usize;
    for lm in 0..logn {
        let hm = 1usize << (logn - 1 - lm);
        let dt = t << 1;
        if t >= lanes {
            let mut j0 = 0;
            for i in 0..hm {
                let s = simd.u32_splat(igm[i + hm]);
                let (lo, hi) = a[j0..j0 + dt].split_at_mut(t);
                let mut j = 0;
                while j < t {
                    let x1 = simd.u32_load(&lo[j..]);
                    let x2 = simd.u32_load(&hi[j..]);
                    simd.u32_store(
                        mp_half_vec(simd, mp_add_vec(simd, x1, x2, vp), vp),
                        &mut lo[j..],
                    );
                    simd.u32_store(
                        mp_mmul_vec(simd, mp_sub_vec(simd, x1, x2, vp), s, vp, vp0i),
                        &mut hi[j..],
                    );
                    j += lanes;
                }
                j0 += dt;
            }
        } else {
            let mut j0 = 0;
            for i in 0..hm {
                let s = igm[i + hm];
                for j in 0..t {
                    let j1 = j0 + j;
                    let j2 = j1 + t;
                    let x1 = a[j1];
                    let x2 = a[j2];
                    a[j1] = mp_half(mp_add(x1, x2, p), p);
                    a[j2] = mp_mmul(mp_sub(x1, x2, p), s, p, p0i);
                }
                j0 += dt;
            }
        }
        t = dt;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fn_dsa::kgen::{
        mp31::{PRIMES, mp_R, mp_hR},
        poly::{mp_NTT, mp_iNTT, mp_mkgmigm},
    };
    use commonware_simd::{Operation, check_consistent, dispatch};

    struct MpNttOp {
        logn: u32,
        data: [u32; 1024],
        gm: [u32; 1024],
        igm: [u32; 1024],
        p: u32,
        p0i: u32,
    }

    impl<S: Simd> Operation<S> for MpNttOp {
        type Output = ([u32; 1024], [u32; 1024]);

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let mut fwd = self.data;
            mp_ntt(simd, self.logn, &mut fwd, &self.gm, self.p, self.p0i);
            let mut inv = fwd;
            mp_intt(simd, self.logn, &mut inv, &self.igm, self.p, self.p0i);
            (fwd, inv)
        }
    }

    struct RevPowersTestOp {
        logn: u32,
        prime: usize,
    }

    impl<S: Simd> Operation<S> for RevPowersTestOp {
        type Output = ([u32; 1024], [u32; 1024]);

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let pr = &PRIMES[self.prime];
            let (p, p0i) = (pr.p, pr.p0i);
            let (mut g, mut ig) = (pr.g, pr.ig);
            for _ in self.logn..10 {
                g = mp_mmul(g, g, p, p0i);
                ig = mp_mmul(ig, ig, p, p0i);
            }
            let mut gm = [0u32; 1024];
            let mut igm = [0u32; 1024];
            mp_rev_powers(simd, self.logn, g, mp_R(p), p, p0i, &mut gm);
            mp_rev_powers(simd, self.logn, ig, mp_hR(p), p, p0i, &mut igm);
            (gm, igm)
        }
    }

    /// The forward and inverse power tables must agree with the scalar root generator.
    #[test]
    fn mp_rev_powers_matches_scalar_across_profiles() {
        // Exercise every transform size with primes from different parts of the table.
        for logn in 0..=10u32 {
            for prime in [0usize, 1, 77, 300] {
                check_consistent(|| RevPowersTestOp { logn, prime });
                let (gm, igm) = dispatch(RevPowersTestOp { logn, prime });

                // Generate both root tables independently with the scalar recurrence.
                let pr = &PRIMES[prime];
                let n = 1usize << logn;
                let mut want_gm = [0u32; 1024];
                let mut want_igm = [0u32; 1024];
                mp_mkgmigm(
                    logn,
                    pr.g,
                    pr.ig,
                    pr.p,
                    pr.p0i,
                    &mut want_gm[..n],
                    &mut want_igm[..n],
                );
                assert_eq!(
                    gm, want_gm,
                    "forward roots must agree for logn={logn}, prime {prime}"
                );
                assert_eq!(
                    igm, want_igm,
                    "inverse roots must agree for logn={logn}, prime {prime}"
                );
            }
        }
    }

    /// Compare both transform directions with their scalar results.
    #[test]
    fn mp_ntt_matches_scalar_across_profiles() {
        // Use the first prime at both signing degrees and vary the input coefficients.
        let pr = PRIMES[0];
        for logn in [9u32, 10] {
            let n = 1usize << logn;
            let mut gm = [0u32; 1024];
            let mut igm = [0u32; 1024];
            mp_mkgmigm(logn, pr.g, pr.ig, pr.p, pr.p0i, &mut gm[..n], &mut igm[..n]);
            let mut data = [0u32; 1024];
            for (i, d) in data[..n].iter_mut().enumerate() {
                *d = ((i as u64 * 1234567 + 89) % u64::from(pr.p)) as u32;
            }
            check_consistent(|| MpNttOp {
                logn,
                data,
                gm,
                igm,
                p: pr.p,
                p0i: pr.p0i,
            });

            // Compare each direction separately so inverse errors cannot mask forward errors.
            let (fwd, inv) = dispatch(MpNttOp {
                logn,
                data,
                gm,
                igm,
                p: pr.p,
                p0i: pr.p0i,
            });
            let mut ref_fwd = data;
            mp_NTT(logn, &mut ref_fwd[..n], &gm[..n], pr.p, pr.p0i);
            assert_eq!(&fwd[..n], &ref_fwd[..n]);
            let mut ref_inv = ref_fwd;
            mp_iNTT(logn, &mut ref_inv[..n], &igm[..n], pr.p, pr.p0i);
            assert_eq!(&inv[..n], &ref_inv[..n]);
            assert_eq!(&inv[..n], &data[..n]);
        }
    }
}
