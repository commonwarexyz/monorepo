//! Polynomial arithmetic modulo `q = 12289` for key generation and verification.
//!
//! The internal representation uses `q` for zero. Precomputing the product of each twiddle factor
//! and `Q1I` leaves two 32-bit multiplications per butterfly. The loops run within the selected
//! target-feature scope.

use crate::fn_dsa::{
    codec::B_INF,
    mq::{GM, iGM},
};
use commonware_simd::Simd;

/// FN-DSA coefficient modulus.
const Q: u32 = 12289;

/// Negative inverse of `Q` modulo 2^32 for Montgomery reduction.
const Q1I: u32 = 4143984639;

/// Square of the Montgomery radix modulo `Q`.
const R2: u32 = 5664;

const fn make_precomp_table(src: &[u16; 1024]) -> [u32; 1024] {
    let mut out = [0u32; 1024];
    let mut i = 0;
    while i < 1024 {
        out[i] = (src[i] as u32).wrapping_mul(Q1I);
        i += 1;
    }
    out
}

/// Pre-multiplied twiddle factors `GM[i] * Q1I mod 2^32` so each butterfly uses 2 multiplies.
const GM_Q1I: [u32; 1024] = make_precomp_table(&GM);

/// Pre-multiplied inverse twiddle factors `iGM[i] * Q1I mod 2^32`.
const IGM_Q1I: [u32; 1024] = make_precomp_table(&iGM);

#[inline(always)]
const fn mq_add_scalar(x: u32, y: u32) -> u32 {
    let a = Q.wrapping_sub(x.wrapping_add(y));
    let b = a.wrapping_add(Q & (a >> 16));
    Q.wrapping_sub(b)
}

#[inline(always)]
const fn mq_sub_scalar(x: u32, y: u32) -> u32 {
    let a = y.wrapping_sub(x);
    let b = a.wrapping_add(Q & (a >> 16));
    Q.wrapping_sub(b)
}

#[inline(always)]
const fn mq_half_scalar(x: u32) -> u32 {
    x.wrapping_add((x & 1).wrapping_neg() & Q) >> 1
}

#[inline(always)]
const fn mq_mmul_precomp_scalar(x: u32, y_q1i: u32) -> u32 {
    let b = x.wrapping_mul(y_q1i);
    let c = (b >> 16).wrapping_mul(Q);
    (c >> 16).wrapping_add(1)
}

/// Forward NTT modulo `q = 12289` in place on `a[..1 << logn]` (internal `[1, q]` form).
#[inline(always)]
pub(crate) fn mqpoly_int_to_ntt<S: Simd>(_simd: S, logn: u32, a: &mut [u16]) {
    if logn == 0 {
        return;
    }
    let n = 1usize << logn;
    let a = &mut a[..n];
    let mut t = n;
    for lm in 0..logn {
        let m = 1usize << lm;
        let ht = t >> 1;
        let gm = &GM_Q1I[m..(m << 1)];
        match ht {
            1 => {
                for (&s_q1i, pair) in gm.iter().zip(a.as_chunks_mut::<2>().0) {
                    let x1 = u32::from(pair[0]);
                    let x2 = mq_mmul_precomp_scalar(u32::from(pair[1]), s_q1i);
                    pair[0] = mq_add_scalar(x1, x2) as u16;
                    pair[1] = mq_sub_scalar(x1, x2) as u16;
                }
            }
            2 => {
                for (&s_q1i, blk) in gm.iter().zip(a.as_chunks_mut::<4>().0) {
                    for j in 0..2 {
                        let x1 = u32::from(blk[j]);
                        let x2 = mq_mmul_precomp_scalar(u32::from(blk[j + 2]), s_q1i);
                        blk[j] = mq_add_scalar(x1, x2) as u16;
                        blk[j + 2] = mq_sub_scalar(x1, x2) as u16;
                    }
                }
            }
            4 => {
                for (&s_q1i, blk) in gm.iter().zip(a.as_chunks_mut::<8>().0) {
                    for j in 0..4 {
                        let x1 = u32::from(blk[j]);
                        let x2 = mq_mmul_precomp_scalar(u32::from(blk[j + 4]), s_q1i);
                        blk[j] = mq_add_scalar(x1, x2) as u16;
                        blk[j + 4] = mq_sub_scalar(x1, x2) as u16;
                    }
                }
            }
            _ => {
                for (&s_q1i, chunk) in gm.iter().zip(a.chunks_exact_mut(t)) {
                    let (lo, hi) = chunk.split_at_mut(ht);
                    for (p1, p2) in lo.iter_mut().zip(hi.iter_mut()) {
                        let x1 = u32::from(*p1);
                        let x2 = mq_mmul_precomp_scalar(u32::from(*p2), s_q1i);
                        *p1 = mq_add_scalar(x1, x2) as u16;
                        *p2 = mq_sub_scalar(x1, x2) as u16;
                    }
                }
            }
        }
        t = ht;
    }
}

/// Inverse NTT modulo `q = 12289` in place on `a[..1 << logn]` (internal `[1, q]` form).
#[inline(always)]
pub(crate) fn mqpoly_ntt_to_int<S: Simd>(_simd: S, logn: u32, a: &mut [u16]) {
    if logn == 0 {
        return;
    }
    let n = 1usize << logn;
    let a = &mut a[..n];
    let mut t = 1usize;
    for lm in 0..logn {
        let hm = 1usize << (logn - 1 - lm);
        let dt = t << 1;
        let igm = &IGM_Q1I[hm..(hm << 1)];
        match t {
            1 => {
                for (&s_q1i, pair) in igm.iter().zip(a.as_chunks_mut::<2>().0) {
                    let x1 = u32::from(pair[0]);
                    let x2 = u32::from(pair[1]);
                    pair[0] = mq_half_scalar(mq_add_scalar(x1, x2)) as u16;
                    pair[1] = mq_mmul_precomp_scalar(mq_sub_scalar(x1, x2), s_q1i) as u16;
                }
            }
            2 => {
                for (&s_q1i, blk) in igm.iter().zip(a.as_chunks_mut::<4>().0) {
                    for j in 0..2 {
                        let x1 = u32::from(blk[j]);
                        let x2 = u32::from(blk[j + 2]);
                        blk[j] = mq_half_scalar(mq_add_scalar(x1, x2)) as u16;
                        blk[j + 2] = mq_mmul_precomp_scalar(mq_sub_scalar(x1, x2), s_q1i) as u16;
                    }
                }
            }
            4 => {
                for (&s_q1i, blk) in igm.iter().zip(a.as_chunks_mut::<8>().0) {
                    for j in 0..4 {
                        let x1 = u32::from(blk[j]);
                        let x2 = u32::from(blk[j + 4]);
                        blk[j] = mq_half_scalar(mq_add_scalar(x1, x2)) as u16;
                        blk[j + 4] = mq_mmul_precomp_scalar(mq_sub_scalar(x1, x2), s_q1i) as u16;
                    }
                }
            }
            _ => {
                for (&s_q1i, chunk) in igm.iter().zip(a.chunks_exact_mut(dt)) {
                    let (lo, hi) = chunk.split_at_mut(t);
                    for (p1, p2) in lo.iter_mut().zip(hi.iter_mut()) {
                        let x1 = u32::from(*p1);
                        let x2 = u32::from(*p2);
                        *p1 = mq_half_scalar(mq_add_scalar(x1, x2)) as u16;
                        *p2 = mq_mmul_precomp_scalar(mq_sub_scalar(x1, x2), s_q1i) as u16;
                    }
                }
            }
        }
        t = dt;
    }
}

/// Prepares each public key coefficient for Montgomery multiplication. Encode `h[i] * R mod q` in
/// `1..=q`, then multiply by `Q1I` modulo `2^32`.
#[inline(always)]
pub(crate) fn mqpoly_ext_to_mont_u32<S: Simd>(_simd: S, logn: u32, src: &[u16], dst: &mut [u32]) {
    let n = 1usize << logn;
    let r2_q1i = R2.wrapping_mul(Q1I);
    for (d, &s) in dst[..n].iter_mut().zip(&src[..n]) {
        let x = u32::from(s);
        let int_v = x.wrapping_add(Q & (x.wrapping_sub(1) >> 16));
        *d = mq_mmul_precomp_scalar(int_v, r2_q1i).wrapping_mul(Q1I);
    }
}

/// Checks whether a small-coefficient polynomial `f` is invertible modulo `(X^n + 1, q)`.
#[inline(always)]
pub(crate) fn mqpoly_small_is_invertible<S: Simd>(
    simd: S,
    logn: u32,
    f: &[i8],
    tmp: &mut [u16],
) -> bool {
    let n = 1usize << logn;
    for (d, &v) in tmp[..n].iter_mut().zip(&f[..n]) {
        let x = (-(v as i32)) as u32;
        *d = Q.wrapping_sub(x.wrapping_add((x >> 16) & Q)) as u16;
    }

    // A zero at any transform point makes the polynomial noninvertible. Its internal value is q.
    mqpoly_int_to_ntt(simd, logn, tmp);
    let mut r = 0xFFFF_FFFFu32;
    for &v in &tmp[..n] {
        r &= u32::from(v).wrapping_sub(Q);
    }
    (r >> 16) != 0
}

/// Returns both squared norms for `s1 = c - s2 * h`. The first saturates if its running sum reaches
/// 2^31 or any coefficient exceeds the magnitude bound.
#[inline(always)]
pub(crate) fn mqpoly_verify_poly<S: Simd>(
    simd: S,
    logn: u32,
    s2i: &[i16],
    c_ext: &[u16],
    h_mont_q1i: &[u32],
    t2: &mut [u16],
) -> (u32, u32) {
    let n = 1usize << logn;
    let s2i = &s2i[..n];
    let c_ext = &c_ext[..n];
    let h_mont_q1i = &h_mont_q1i[..n];
    let t2 = &mut t2[..n];

    // Accumulate the squared norm while converting s2 to the internal representation.
    let mut norm2 = 0u32;
    for (&v, dst) in s2i.iter().zip(t2.iter_mut()) {
        let vi = i32::from(v);
        norm2 = norm2.wrapping_add(vi.wrapping_mul(vi) as u32);
        let x = vi as u32;
        let ext = x.wrapping_add((x >> 16) & Q);
        *dst = ext.wrapping_add(Q & (ext.wrapping_sub(1) >> 16)) as u16;
    }

    // Multiply by the prepared public key in the transform domain to obtain s2 * h.
    mqpoly_int_to_ntt(simd, logn, t2);
    for (p, &hm) in t2.iter_mut().zip(h_mont_q1i.iter()) {
        *p = mq_mmul_precomp_scalar(u32::from(*p), hm) as u16;
    }
    mqpoly_ntt_to_int(simd, logn, t2);

    // Center each coefficient of s1 before checking its magnitude and adding its square.
    let mut norm1 = 0u32;
    let mut sat = 0u32;
    for (&ce, &s2h) in c_ext.iter().zip(t2.iter()) {
        let ce32 = u32::from(ce);
        let c_int = ce32.wrapping_add(Q & (ce32.wrapping_sub(1) >> 16));
        let diff_int = mq_sub_scalar(c_int, u32::from(s2h));
        let dx = diff_int.wrapping_sub(Q);
        let x = dx.wrapping_add(Q & (dx >> 16));
        let m = ((Q - 1) >> 1).wrapping_sub(x) >> 16;
        let y = x.wrapping_sub(m & Q) as i32;
        norm1 = norm1.wrapping_add(y.wrapping_mul(y) as u32);
        sat |= norm1;
        sat |= B_INF.wrapping_sub(y) as u32;
        sat |= B_INF.wrapping_add(y) as u32;
    }
    let norm1 = norm1 | (sat >> 31).wrapping_neg();
    (norm1, norm2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fn_dsa::mq as ref_mq;
    use commonware_simd::{Operation, check_consistent, dispatch};

    struct VerifyPolyOp {
        logn: u32,
        s2i: [i16; 1024],
        c_ext: [u16; 1024],
        h_ext: [u16; 1024],
    }

    impl<S: Simd> Operation<S> for VerifyPolyOp {
        type Output = (u32, u32);

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let mut h_mont = [0u32; 1024];
            let mut t2 = [0u16; 1024];
            mqpoly_ext_to_mont_u32(simd, self.logn, &self.h_ext, &mut h_mont);
            mqpoly_verify_poly(simd, self.logn, &self.s2i, &self.c_ext, &h_mont, &mut t2)
        }
    }

    /// The fused verifier must return the same pair of squared norms as the scalar implementation.
    #[test]
    fn mq_verify_matches_scalar_across_profiles() {
        // Use signed signature coefficients and reduced challenge and public key coefficients.
        for logn in [9u32, 10] {
            let n = 1usize << logn;
            let mut s2i = [0i16; 1024];
            let mut c_ext = [0u16; 1024];
            let mut h_ext = [0u16; 1024];
            for i in 0..n {
                s2i[i] = ((i as i32 * 37) % 401 - 200) as i16;
                c_ext[i] = ((i as u32 * 997 + 13) % Q) as u16;
                h_ext[i] = ((i as u32 * 1301 + 7) % Q) as u16;
            }
            check_consistent(|| VerifyPolyOp {
                logn,
                s2i,
                c_ext,
                h_ext,
            });

            // Convert the key for the scalar verifier and compare both squared norms.
            let mut h_ref = h_ext;
            ref_mq::mqpoly_ext_to_int(logn, &mut h_ref[..n]);
            ref_mq::mqpoly_to_mont(logn, &mut h_ref[..n]);
            let mut t2_ref = [0u16; 1024];
            let expected =
                ref_mq::mqpoly_verify_poly(logn, &s2i[..n], &c_ext[..n], &h_ref[..n], &mut t2_ref);
            let actual = dispatch(VerifyPolyOp {
                logn,
                s2i,
                c_ext,
                h_ext,
            });
            assert_eq!(actual, expected);
        }
    }
}
