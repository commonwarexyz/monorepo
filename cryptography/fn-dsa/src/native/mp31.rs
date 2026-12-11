//! Vectorized 31-bit prime arithmetic and NTT over `commonware-simd` 32-bit integer lanes.
//!
//! Matches `crate::fn_dsa::kgen::mp31` and `poly::{mp_NTT, mp_iNTT}` bit-for-bit on every backend.

use crate::fn_dsa::kgen::mp31::{mp_add, mp_half, mp_mmul, mp_sub};
use commonware_simd::Simd;

/// Returns all-ones in each lane whose bit 31 is set, and zero otherwise.
#[inline(always)]
fn tbmask_vec<S: Simd>(simd: S, x: S::U32) -> S::U32 {
    simd.u32_sub(simd.u32_splat(0), simd.u32_shr::<31>(x))
}

#[inline(always)]
pub(crate) fn mp_add_vec<S: Simd>(simd: S, a: S::U32, b: S::U32, p: S::U32) -> S::U32 {
    let d = simd.u32_sub(simd.u32_add(a, b), p);
    simd.u32_add(d, simd.u32_and(p, tbmask_vec(simd, d)))
}

#[inline(always)]
pub(crate) fn mp_sub_vec<S: Simd>(simd: S, a: S::U32, b: S::U32, p: S::U32) -> S::U32 {
    let d = simd.u32_sub(a, b);
    simd.u32_add(d, simd.u32_and(p, tbmask_vec(simd, d)))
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
    let z_even = simd.u32_mul_even(a, b);
    let z_odd = simd.u32_mul_odd(a, b);
    let w_even = simd.u32_mul_even(simd.u64_as_u32(z_even), p0i);
    let w_odd = simd.u32_mul_even(simd.u64_as_u32(z_odd), p0i);
    let wp_even = simd.u32_mul_even(simd.u64_as_u32(w_even), p);
    let wp_odd = simd.u32_mul_even(simd.u64_as_u32(w_odd), p);
    let even_hi = simd.u64_shr::<32>(simd.u64_add(z_even, wp_even));
    let odd_hi = simd.u64_and(
        simd.u64_add(z_odd, wp_odd),
        simd.u64_splat(0xFFFF_FFFF_0000_0000),
    );
    let hi = simd.u64_as_u32(simd.u64_or(even_hi, odd_hi));
    let d = simd.u32_sub(hi, p);
    simd.u32_add(d, simd.u32_and(p, tbmask_vec(simd, d)))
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
                    simd.u32_store(mp_half_vec(simd, mp_add_vec(simd, x1, x2, vp), vp), &mut lo[j..]);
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
        mp31::PRIMES,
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

    #[test]
    fn mp_ntt_matches_scalar_across_profiles() {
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
