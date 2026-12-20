//! Signed 32.32 fixed-point arithmetic for key generation. The vector FFT and polynomial products
//! preserve the rounding of the scalar `FXR` operations.

use crate::fn_dsa::kgen::fxp::{FXC, FXR, GM_TAB};
use commonware_simd::Simd;

/// Sign bit of a signed 32.32 value.
const SIGN_BIT: u64 = 1u64 << 63;

#[inline(always)]
fn sign_mask<S: Simd>(simd: S, x: S::U64) -> S::U64 {
    simd.u64_sub(simd.u64_splat(0), simd.u64_shr::<63>(x))
}

/// Signed 32.32 fixed-point multiplication `floor((x * y) / 2^32) mod 2^64` across all `U64` lanes.
#[inline(always)]
pub(crate) fn fxr_mul<S: Simd>(simd: S, x: S::U64, y: S::U64) -> S::U64 {
    let x32 = simd.u64_as_u32(x);
    let y32 = simd.u64_as_u32(y);
    let y_swap = simd.u64_as_u32(simd.u64_rotate_right::<32>(y));

    let z0 = simd.u64_shr::<32>(simd.u32_mul_even(x32, y32));
    let z3 = simd.u64_shl::<32>(simd.u32_mul_odd(x32, y32));
    let z1_u = simd.u32_mul_even(x32, y_swap);
    let z2_u = simd.u32_mul_odd(x32, y_swap);

    // Correct mixed unsigned*signed products when the signed high half is negative.
    let corr_y = simd.u64_and(sign_mask(simd, y), simd.u64_shl::<32>(x));
    let corr_x = simd.u64_and(sign_mask(simd, x), simd.u64_shl::<32>(y));
    let sum = simd.u64_add(simd.u64_add(z0, z1_u), simd.u64_add(z2_u, z3));
    simd.u64_sub(sum, simd.u64_add(corr_y, corr_x))
}

/// Signed rounding halving `(x + 1) >> 1` (arithmetic shift) matching `FXR::half`.
#[inline(always)]
pub(crate) fn fxr_half<S: Simd>(simd: S, x: S::U64) -> S::U64 {
    let z = simd.u64_add(x, simd.u64_splat(1));
    simd.u64_or(
        simd.u64_shr::<1>(z),
        simd.u64_and(z, simd.u64_splat(SIGN_BIT)),
    )
}

/// Karatsuba complex multiplication matching `FXC::mul` bit-for-bit.
#[inline(always)]
fn fxc_mul<S: Simd>(
    simd: S,
    x_re: S::U64,
    x_im: S::U64,
    y_re: S::U64,
    y_im: S::U64,
) -> (S::U64, S::U64) {
    let t0 = fxr_mul(simd, x_re, y_re);
    let t1 = fxr_mul(simd, x_im, y_im);
    let t2 = fxr_mul(simd, simd.u64_add(x_re, x_im), simd.u64_add(y_re, y_im));
    let re = simd.u64_sub(t0, t1);
    let im = simd.u64_sub(t2, simd.u64_add(t0, t1));
    (re, im)
}

/// Converts a real fixed-point vector to FFT representation in place.
#[inline(always)]
pub(crate) fn vect_fft<S: Simd>(simd: S, logn: u32, f: &mut [u64]) {
    let hn = 1usize << (logn - 1);
    let lanes = S::U64_LANES;
    let mut t = hn;
    for lm in 1..logn {
        let m = 1usize << lm;
        let ht = t >> 1;
        let mut j0 = 0;
        if ht >= lanes {
            for i in 0..(m >> 1) {
                let s = GM_TAB[m + i];
                let s_re = simd.u64_splat(s.re.0);
                let s_im = simd.u64_splat(s.im.0);
                let mut j = j0;
                while j < j0 + ht {
                    let x_re = simd.u64_load(&f[j..]);
                    let x_im = simd.u64_load(&f[j + hn..]);
                    let y_re = simd.u64_load(&f[j + ht..]);
                    let y_im = simd.u64_load(&f[j + ht + hn..]);
                    let (z_re, z_im) = fxc_mul(simd, s_re, s_im, y_re, y_im);
                    simd.u64_store(simd.u64_add(x_re, z_re), &mut f[j..]);
                    simd.u64_store(simd.u64_add(x_im, z_im), &mut f[j + hn..]);
                    simd.u64_store(simd.u64_sub(x_re, z_re), &mut f[j + ht..]);
                    simd.u64_store(simd.u64_sub(x_im, z_im), &mut f[j + ht + hn..]);
                    j += lanes;
                }
                j0 += t;
            }
        } else {
            for i in 0..(m >> 1) {
                let s = GM_TAB[m + i];
                for j in j0..(j0 + ht) {
                    let x = FXC {
                        re: FXR(f[j]),
                        im: FXR(f[j + hn]),
                    };
                    let y = FXC {
                        re: FXR(f[j + ht]),
                        im: FXR(f[j + ht + hn]),
                    };
                    let z = s * y;
                    let w1 = x + z;
                    f[j] = w1.re.0;
                    f[j + hn] = w1.im.0;
                    let w2 = x - z;
                    f[j + ht] = w2.re.0;
                    f[j + ht + hn] = w2.im.0;
                }
                j0 += t;
            }
        }
        t = ht;
    }
}

/// Converts a fixed-point vector from FFT representation back to real representation in place.
#[inline(always)]
pub(crate) fn vect_ifft<S: Simd>(simd: S, logn: u32, f: &mut [u64]) {
    let hn = 1usize << (logn - 1);
    let lanes = S::U64_LANES;
    let mut ht = 1usize;
    for lm in (1..logn).rev() {
        let m = 1usize << lm;
        let t = ht << 1;
        let mut j0 = 0;
        if ht >= lanes {
            for i in 0..(m >> 1) {
                let s = GM_TAB[m + i].conj();
                let s_re = simd.u64_splat(s.re.0);
                let s_im = simd.u64_splat(s.im.0);
                let mut j = j0;
                while j < j0 + ht {
                    let x_re = simd.u64_load(&f[j..]);
                    let x_im = simd.u64_load(&f[j + hn..]);
                    let y_re = simd.u64_load(&f[j + ht..]);
                    let y_im = simd.u64_load(&f[j + ht + hn..]);
                    let z1_re = fxr_half(simd, simd.u64_add(x_re, y_re));
                    let z1_im = fxr_half(simd, simd.u64_add(x_im, y_im));
                    let d_re = fxr_half(simd, simd.u64_sub(x_re, y_re));
                    let d_im = fxr_half(simd, simd.u64_sub(x_im, y_im));
                    let (z2_re, z2_im) = fxc_mul(simd, s_re, s_im, d_re, d_im);
                    simd.u64_store(z1_re, &mut f[j..]);
                    simd.u64_store(z1_im, &mut f[j + hn..]);
                    simd.u64_store(z2_re, &mut f[j + ht..]);
                    simd.u64_store(z2_im, &mut f[j + ht + hn..]);
                    j += lanes;
                }
                j0 += t;
            }
        } else {
            for i in 0..(m >> 1) {
                let s = GM_TAB[m + i].conj();
                for j in j0..(j0 + ht) {
                    let x = FXC {
                        re: FXR(f[j]),
                        im: FXR(f[j + hn]),
                    };
                    let y = FXC {
                        re: FXR(f[j + ht]),
                        im: FXR(f[j + ht + hn]),
                    };
                    let z1 = (x + y).half();
                    f[j] = z1.re.0;
                    f[j + hn] = z1.im.0;
                    let z2 = s * (x - y).half();
                    f[j + ht] = z2.re.0;
                    f[j + ht + hn] = z2.im.0;
                }
                j0 += t;
            }
        }
        ht = t;
    }
}

/// Pointwise FFT multiplication `a *= b` in place.
#[inline(always)]
pub(crate) fn vect_mul_fft<S: Simd>(simd: S, logn: u32, a: &mut [u64], b: &[u64]) {
    let hn = 1usize << (logn - 1);
    let lanes = S::U64_LANES;
    let mut i = 0;
    while i + lanes <= hn {
        let a_re = simd.u64_load(&a[i..]);
        let a_im = simd.u64_load(&a[i + hn..]);
        let b_re = simd.u64_load(&b[i..]);
        let b_im = simd.u64_load(&b[i + hn..]);
        let (re, im) = fxc_mul(simd, a_re, a_im, b_re, b_im);
        simd.u64_store(re, &mut a[i..]);
        simd.u64_store(im, &mut a[i + hn..]);
        i += lanes;
    }
    while i < hn {
        let x = FXC {
            re: FXR(a[i]),
            im: FXR(a[i + hn]),
        };
        let y = FXC {
            re: FXR(b[i]),
            im: FXR(b[i + hn]),
        };
        let z = x * y;
        a[i] = z.re.0;
        a[i + hn] = z.im.0;
        i += 1;
    }
}

/// Multiplies a fixed-point vector by a real constant `c` in place.
#[inline(always)]
pub(crate) fn vect_mul_realconst<S: Simd>(simd: S, logn: u32, a: &mut [u64], c: u64) {
    let n = 1usize << logn;
    let vc = simd.u64_splat(c);
    let lanes = S::U64_LANES;
    let mut i = 0;
    while i + lanes <= n {
        let va = simd.u64_load(&a[i..]);
        simd.u64_store(fxr_mul(simd, va, vc), &mut a[i..]);
        i += lanes;
    }
    while i < n {
        a[i] = (FXR(a[i]) * FXR(c)).0;
        i += 1;
    }
}

/// Multiplies FFT vector `a` by self-adjoint FFT vector `b` (real half only) in place.
#[inline(always)]
pub(crate) fn vect_mul_selfadj_fft<S: Simd>(simd: S, logn: u32, a: &mut [u64], b: &[u64]) {
    let hn = 1usize << (logn - 1);
    let lanes = S::U64_LANES;
    let mut i = 0;
    while i + lanes <= hn {
        let c = simd.u64_load(&b[i..]);
        let a_re = simd.u64_load(&a[i..]);
        let a_im = simd.u64_load(&a[i + hn..]);
        simd.u64_store(fxr_mul(simd, a_re, c), &mut a[i..]);
        simd.u64_store(fxr_mul(simd, a_im, c), &mut a[i + hn..]);
        i += lanes;
    }
    while i < hn {
        let c = FXR(b[i]);
        a[i] = (FXR(a[i]) * c).0;
        a[i + hn] = (FXR(a[i + hn]) * c).0;
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fn_dsa::kgen::vect::{vect_FFT, vect_iFFT, vect_mul_fft as ref_mul_fft};
    use commonware_simd::{Operation, check_consistent, dispatch};

    struct FxpFftOp {
        logn: u32,
        a: [u64; 1024],
        b: [u64; 1024],
    }

    impl<S: Simd> Operation<S> for FxpFftOp {
        type Output = [u64; 1024];

        #[inline(always)]
        fn portable(mut self, simd: S) -> Self::Output {
            vect_fft(simd, self.logn, &mut self.a);
            vect_fft(simd, self.logn, &mut self.b);
            vect_mul_fft(simd, self.logn, &mut self.a, &self.b);
            vect_ifft(simd, self.logn, &mut self.a);
            self.a
        }
    }

    /// A product taken through the FFT and its inverse must agree with the scalar coefficients.
    #[test]
    fn fxp_fft_matches_scalar_bit_for_bit() {
        // Multiply the same pair of polynomials on every backend at each supported degree.
        for logn in [9u32, 10] {
            let n = 1usize << logn;
            let mut a = [0u64; 1024];
            let mut b = [0u64; 1024];
            for i in 0..n {
                a[i] = FXR::from_i32(((i as i32 * 19) % 15) - 7).0;
                b[i] = FXR::from_i32(((i as i32 * 23) % 15) - 7).0;
            }
            check_consistent(|| FxpFftOp { logn, a, b });
            let got = dispatch(FxpFftOp { logn, a, b });

            // Recompute the same product with the scalar operations and compare the raw fixed-point
            // words.
            let mut ra = [FXR::ZERO; 1024];
            let mut rb = [FXR::ZERO; 1024];
            for i in 0..n {
                ra[i] = FXR(a[i]);
                rb[i] = FXR(b[i]);
            }
            vect_FFT(logn, &mut ra[..n]);
            vect_FFT(logn, &mut rb[..n]);
            ref_mul_fft(logn, &mut ra[..n], &rb[..n]);
            vect_iFFT(logn, &mut ra[..n]);
            for i in 0..n {
                assert_eq!(
                    got[i], ra[i].0,
                    "the fixed-point product must match at logn={logn}, coefficient {i}"
                );
            }
        }
    }
}
