//! Vectorized FFT and polynomial operations for FN-DSA signing over integer-only `FLR` lanes.
//!
//! Operates directly on `u64` slices holding IEEE-754 `binary64` bit patterns, using
//! `simd::flr` for bit-identical results to `crate::fn_dsa::sign::poly`. [UseVectorFlr]
//! selects vector arithmetic on profiles with a 64-bit leading-zero count per lane.

use super::flr::{
    UseVectorFlr, flc_mul, flr_add, flr_div, flr_half, flr_mul, flr_neg, flr_slice_div2e, flr_sub,
};
use crate::fn_dsa::sign::{flr::FLR, poly::GM};
use commonware_simd::Simd;
use zeroize::Zeroize;

const MAX_U64_LANES: usize = 8;

/// Forward FFT in place on `f[..1 << logn]` (normal -> FFT representation).
#[inline(always)]
pub(crate) fn fft<S: Simd>(simd: S, logn: u32, f: &mut [u64]) {
    debug_assert!(logn >= 1);
    let n = 1usize << logn;
    let hn = n >> 1;
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let mut t = hn;
    for lm in 1..logn {
        let m = 1usize << lm;
        let hm = m >> 1;
        let ht = t >> 1;
        if vector && ht >= lanes {
            let mut j0 = 0;
            for i in 0..hm {
                let s_re = simd.u64_splat(GM[(m + i) << 1].0);
                let s_im = simd.u64_splat(GM[((m + i) << 1) + 1].0);
                let mut j = 0;
                while j < ht {
                    let j1 = j0 + j;
                    let j2 = j1 + ht;
                    let x_re = simd.u64_load(&f[j1..]);
                    let x_im = simd.u64_load(&f[j1 + hn..]);
                    let y_re = simd.u64_load(&f[j2..]);
                    let y_im = simd.u64_load(&f[j2 + hn..]);
                    let (z_re, z_im) = flc_mul(simd, y_re, y_im, s_re, s_im);
                    simd.u64_store(flr_add(simd, x_re, z_re), &mut f[j1..]);
                    simd.u64_store(flr_add(simd, x_im, z_im), &mut f[j1 + hn..]);
                    simd.u64_store(flr_sub(simd, x_re, z_re), &mut f[j2..]);
                    simd.u64_store(flr_sub(simd, x_im, z_im), &mut f[j2 + hn..]);
                    j += lanes;
                }
                j0 += t;
            }
        } else if vector && hm * ht >= lanes {
            // Pack `lanes` independent butterflies across adjacent blocks so small-stride
            // stages still execute full-width integer-FLR SIMD.
            const { assert!(S::U64_LANES <= MAX_U64_LANES) };
            let blocks_per_vec = lanes / ht;
            let mut x_re_b = [0u64; MAX_U64_LANES];
            let mut x_im_b = [0u64; MAX_U64_LANES];
            let mut y_re_b = [0u64; MAX_U64_LANES];
            let mut y_im_b = [0u64; MAX_U64_LANES];
            let mut s_re_b = [0u64; MAX_U64_LANES];
            let mut s_im_b = [0u64; MAX_U64_LANES];
            let mut o1_re = [0u64; MAX_U64_LANES];
            let mut o1_im = [0u64; MAX_U64_LANES];
            let mut o2_re = [0u64; MAX_U64_LANES];
            let mut o2_im = [0u64; MAX_U64_LANES];

            let mut i_base = 0;
            while i_base < hm {
                let mut lane = 0;
                for b in 0..blocks_per_vec {
                    let i = i_base + b;
                    let j0 = i * t;
                    let sr = GM[(m + i) << 1].0;
                    let si = GM[((m + i) << 1) + 1].0;
                    for j in 0..ht {
                        let j1 = j0 + j;
                        let j2 = j1 + ht;
                        x_re_b[lane] = f[j1];
                        x_im_b[lane] = f[j1 + hn];
                        y_re_b[lane] = f[j2];
                        y_im_b[lane] = f[j2 + hn];
                        s_re_b[lane] = sr;
                        s_im_b[lane] = si;
                        lane += 1;
                    }
                }
                let vx_re = simd.u64_load(&x_re_b);
                let vx_im = simd.u64_load(&x_im_b);
                let vy_re = simd.u64_load(&y_re_b);
                let vy_im = simd.u64_load(&y_im_b);
                let vs_re = simd.u64_load(&s_re_b);
                let vs_im = simd.u64_load(&s_im_b);
                let (vz_re, vz_im) = flc_mul(simd, vy_re, vy_im, vs_re, vs_im);
                simd.u64_store(flr_add(simd, vx_re, vz_re), &mut o1_re);
                simd.u64_store(flr_add(simd, vx_im, vz_im), &mut o1_im);
                simd.u64_store(flr_sub(simd, vx_re, vz_re), &mut o2_re);
                simd.u64_store(flr_sub(simd, vx_im, vz_im), &mut o2_im);

                let mut lane = 0;
                for b in 0..blocks_per_vec {
                    let j0 = (i_base + b) * t;
                    for j in 0..ht {
                        let j1 = j0 + j;
                        let j2 = j1 + ht;
                        f[j1] = o1_re[lane];
                        f[j1 + hn] = o1_im[lane];
                        f[j2] = o2_re[lane];
                        f[j2 + hn] = o2_im[lane];
                        lane += 1;
                    }
                }
                i_base += blocks_per_vec;
            }
            x_re_b.zeroize();
            x_im_b.zeroize();
            y_re_b.zeroize();
            y_im_b.zeroize();
            o1_re.zeroize();
            o1_im.zeroize();
            o2_re.zeroize();
            o2_im.zeroize();
        } else {
            let mut j0 = 0;
            for i in 0..hm {
                let s_re = GM[(m + i) << 1];
                let s_im = GM[((m + i) << 1) + 1];
                for j1 in j0..(j0 + ht) {
                    let j2 = j1 + ht;
                    let (x_re, x_im) = (FLR(f[j1]), FLR(f[j1 + hn]));
                    let (y_re, y_im) = (FLR(f[j2]), FLR(f[j2 + hn]));
                    let z_re = y_re * s_re - y_im * s_im;
                    let z_im = y_re * s_im + y_im * s_re;
                    f[j1] = (x_re + z_re).0;
                    f[j1 + hn] = (x_im + z_im).0;
                    f[j2] = (x_re - z_re).0;
                    f[j2 + hn] = (x_im - z_im).0;
                }
                j0 += t;
            }
        }
        t = ht;
    }
}

/// Inverse FFT in place on `f[..1 << logn]` (FFT -> normal representation).
#[inline(always)]
pub(crate) fn ifft<S: Simd>(simd: S, logn: u32, f: &mut [u64]) {
    debug_assert!(logn >= 1);
    let n = 1usize << logn;
    let hn = n >> 1;
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let mut t = 1usize;
    for lm in 1..logn {
        let hm = 1usize << (logn - lm);
        let nb = hm >> 1;
        let dt = t << 1;
        if vector && t >= lanes {
            let mut j0 = 0;
            for i in 0..nb {
                let s_re = simd.u64_splat(GM[(hm + i) << 1].0);
                let s_im = simd.u64_splat((-GM[((hm + i) << 1) + 1]).0);
                let mut j = 0;
                while j < t {
                    let j1 = j0 + j;
                    let j2 = j1 + t;
                    let x_re = simd.u64_load(&f[j1..]);
                    let x_im = simd.u64_load(&f[j1 + hn..]);
                    let y_re = simd.u64_load(&f[j2..]);
                    let y_im = simd.u64_load(&f[j2 + hn..]);
                    simd.u64_store(flr_add(simd, x_re, y_re), &mut f[j1..]);
                    simd.u64_store(flr_add(simd, x_im, y_im), &mut f[j1 + hn..]);
                    let d_re = flr_sub(simd, x_re, y_re);
                    let d_im = flr_sub(simd, x_im, y_im);
                    let (z_re, z_im) = flc_mul(simd, d_re, d_im, s_re, s_im);
                    simd.u64_store(z_re, &mut f[j2..]);
                    simd.u64_store(z_im, &mut f[j2 + hn..]);
                    j += lanes;
                }
                j0 += dt;
            }
        } else if vector && nb * t >= lanes {
            let blocks_per_vec = lanes / t;
            let mut x_re_b = [0u64; MAX_U64_LANES];
            let mut x_im_b = [0u64; MAX_U64_LANES];
            let mut y_re_b = [0u64; MAX_U64_LANES];
            let mut y_im_b = [0u64; MAX_U64_LANES];
            let mut s_re_b = [0u64; MAX_U64_LANES];
            let mut s_im_b = [0u64; MAX_U64_LANES];
            let mut o1_re = [0u64; MAX_U64_LANES];
            let mut o1_im = [0u64; MAX_U64_LANES];
            let mut o2_re = [0u64; MAX_U64_LANES];
            let mut o2_im = [0u64; MAX_U64_LANES];

            let mut i_base = 0;
            while i_base < nb {
                let mut lane = 0;
                for b in 0..blocks_per_vec {
                    let i = i_base + b;
                    let j0 = i * dt;
                    let sr = GM[(hm + i) << 1].0;
                    let si = (-GM[((hm + i) << 1) + 1]).0;
                    for j in 0..t {
                        let j1 = j0 + j;
                        let j2 = j1 + t;
                        x_re_b[lane] = f[j1];
                        x_im_b[lane] = f[j1 + hn];
                        y_re_b[lane] = f[j2];
                        y_im_b[lane] = f[j2 + hn];
                        s_re_b[lane] = sr;
                        s_im_b[lane] = si;
                        lane += 1;
                    }
                }
                let vx_re = simd.u64_load(&x_re_b);
                let vx_im = simd.u64_load(&x_im_b);
                let vy_re = simd.u64_load(&y_re_b);
                let vy_im = simd.u64_load(&y_im_b);
                let vs_re = simd.u64_load(&s_re_b);
                let vs_im = simd.u64_load(&s_im_b);
                simd.u64_store(flr_add(simd, vx_re, vy_re), &mut o1_re);
                simd.u64_store(flr_add(simd, vx_im, vy_im), &mut o1_im);
                let d_re = flr_sub(simd, vx_re, vy_re);
                let d_im = flr_sub(simd, vx_im, vy_im);
                let (vz_re, vz_im) = flc_mul(simd, d_re, d_im, vs_re, vs_im);
                simd.u64_store(vz_re, &mut o2_re);
                simd.u64_store(vz_im, &mut o2_im);

                let mut lane = 0;
                for b in 0..blocks_per_vec {
                    let j0 = (i_base + b) * dt;
                    for j in 0..t {
                        let j1 = j0 + j;
                        let j2 = j1 + t;
                        f[j1] = o1_re[lane];
                        f[j1 + hn] = o1_im[lane];
                        f[j2] = o2_re[lane];
                        f[j2 + hn] = o2_im[lane];
                        lane += 1;
                    }
                }
                i_base += blocks_per_vec;
            }
            x_re_b.zeroize();
            x_im_b.zeroize();
            y_re_b.zeroize();
            y_im_b.zeroize();
            o1_re.zeroize();
            o1_im.zeroize();
            o2_re.zeroize();
            o2_im.zeroize();
        } else {
            let mut j0 = 0;
            for i in 0..nb {
                let s_re = GM[(hm + i) << 1];
                let s_im = -GM[((hm + i) << 1) + 1];
                for j1 in j0..(j0 + t) {
                    let j2 = j1 + t;
                    let (x_re, x_im) = (FLR(f[j1]), FLR(f[j1 + hn]));
                    let (y_re, y_im) = (FLR(f[j2]), FLR(f[j2 + hn]));
                    f[j1] = (x_re + y_re).0;
                    f[j1 + hn] = (x_im + y_im).0;
                    let (d_re, d_im) = (x_re - y_re, x_im - y_im);
                    f[j2] = (d_re * s_re - d_im * s_im).0;
                    f[j2 + hn] = (d_re * s_im + d_im * s_re).0;
                }
                j0 += dt;
            }
        }
        t = dt;
    }

    if logn > 1 {
        flr_slice_div2e(simd, &mut f[..n], logn - 1);
    }
}

/// Converts a small-coefficient polynomial into `FLR` bits.
#[inline(always)]
pub(crate) fn poly_set_small(logn: u32, d: &mut [u64], f: &[i8]) {
    let n = 1usize << logn;
    for (dst, &v) in d[..n].iter_mut().zip(&f[..n]) {
        *dst = FLR::from_i32(v as i32).0;
    }
}

/// Adds polynomial `b` into `a` in place.
#[inline(always)]
pub(crate) fn poly_add<S: Simd>(simd: S, logn: u32, a: &mut [u64], b: &[u64]) {
    let n = 1usize << logn;
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let mut i = 0;
    while vector && i + lanes <= n {
        let va = simd.u64_load(&a[i..]);
        let vb = simd.u64_load(&b[i..]);
        simd.u64_store(flr_add(simd, va, vb), &mut a[i..]);
        i += lanes;
    }
    while i < n {
        a[i] = (FLR(a[i]) + FLR(b[i])).0;
        i += 1;
    }
}

/// Subtracts polynomial `b` from `a` in place.
#[inline(always)]
pub(crate) fn poly_sub<S: Simd>(simd: S, logn: u32, a: &mut [u64], b: &[u64]) {
    let n = 1usize << logn;
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let mut i = 0;
    while vector && i + lanes <= n {
        let va = simd.u64_load(&a[i..]);
        let vb = simd.u64_load(&b[i..]);
        simd.u64_store(flr_sub(simd, va, vb), &mut a[i..]);
        i += lanes;
    }
    while i < n {
        a[i] = (FLR(a[i]) - FLR(b[i])).0;
        i += 1;
    }
}

/// Negates polynomial `a` in place.
#[inline(always)]
pub(crate) fn poly_neg<S: Simd>(simd: S, logn: u32, a: &mut [u64]) {
    let n = 1usize << logn;
    let lanes = S::U64_LANES;
    let mut i = 0;
    while i + lanes <= n {
        let va = simd.u64_load(&a[i..]);
        simd.u64_store(flr_neg(simd, va), &mut a[i..]);
        i += lanes;
    }
    while i < n {
        a[i] ^= 1u64 << 63;
        i += 1;
    }
}

/// Pointwise FFT multiplication `a *= b` in place.
#[inline(always)]
pub(crate) fn poly_mul_fft<S: Simd>(simd: S, logn: u32, a: &mut [u64], b: &[u64]) {
    let hn = 1usize << (logn - 1);
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let mut i = 0;
    while vector && i + lanes <= hn {
        let a_re = simd.u64_load(&a[i..]);
        let a_im = simd.u64_load(&a[i + hn..]);
        let b_re = simd.u64_load(&b[i..]);
        let b_im = simd.u64_load(&b[i + hn..]);
        let (re, im) = flc_mul(simd, a_re, a_im, b_re, b_im);
        simd.u64_store(re, &mut a[i..]);
        simd.u64_store(im, &mut a[i + hn..]);
        i += lanes;
    }
    while i < hn {
        let (a_re, a_im) = (FLR(a[i]), FLR(a[i + hn]));
        let (b_re, b_im) = (FLR(b[i]), FLR(b[i + hn]));
        a[i] = (a_re * b_re - a_im * b_im).0;
        a[i + hn] = (a_re * b_im + a_im * b_re).0;
        i += 1;
    }
}

/// Pointwise FFT multiply-accumulate `d += a * b` in place, rounding the product before the sum.
#[inline(always)]
pub(crate) fn poly_add_mul_fft<S: Simd>(simd: S, logn: u32, d: &mut [u64], a: &[u64], b: &[u64]) {
    let hn = 1usize << (logn - 1);
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let mut i = 0;
    while vector && i + lanes <= hn {
        let a_re = simd.u64_load(&a[i..]);
        let a_im = simd.u64_load(&a[i + hn..]);
        let b_re = simd.u64_load(&b[i..]);
        let b_im = simd.u64_load(&b[i + hn..]);
        let (re, im) = flc_mul(simd, a_re, a_im, b_re, b_im);
        let d_re = simd.u64_load(&d[i..]);
        let d_im = simd.u64_load(&d[i + hn..]);
        simd.u64_store(flr_add(simd, d_re, re), &mut d[i..]);
        simd.u64_store(flr_add(simd, d_im, im), &mut d[i + hn..]);
        i += lanes;
    }
    while i < hn {
        let (a_re, a_im) = (FLR(a[i]), FLR(a[i + hn]));
        let (b_re, b_im) = (FLR(b[i]), FLR(b[i + hn]));
        d[i] = (FLR(d[i]) + (a_re * b_re - a_im * b_im)).0;
        d[i + hn] = (FLR(d[i + hn]) + (a_re * b_im + a_im * b_re)).0;
        i += 1;
    }
}

/// Pointwise FFT multiplication `a *= adj(b)` in place.
#[inline(always)]
pub(crate) fn poly_muladj_fft<S: Simd>(simd: S, logn: u32, a: &mut [u64], b: &[u64]) {
    let hn = 1usize << (logn - 1);
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let mut i = 0;
    while vector && i + lanes <= hn {
        let a_re = simd.u64_load(&a[i..]);
        let a_im = simd.u64_load(&a[i + hn..]);
        let b_re = simd.u64_load(&b[i..]);
        let b_im = flr_neg(simd, simd.u64_load(&b[i + hn..]));
        let (re, im) = flc_mul(simd, a_re, a_im, b_re, b_im);
        simd.u64_store(re, &mut a[i..]);
        simd.u64_store(im, &mut a[i + hn..]);
        i += lanes;
    }
    while i < hn {
        let (a_re, a_im) = (FLR(a[i]), FLR(a[i + hn]));
        let (b_re, b_im) = (FLR(b[i]), -FLR(b[i + hn]));
        a[i] = (a_re * b_re - a_im * b_im).0;
        a[i + hn] = (a_re * b_im + a_im * b_re).0;
        i += 1;
    }
}

/// Pointwise FFT multiplication `a *= adj(a)` in place (zeroing the imaginary half).
#[inline(always)]
pub(crate) fn poly_mulownadj_fft<S: Simd>(simd: S, logn: u32, a: &mut [u64]) {
    let hn = 1usize << (logn - 1);
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let zero = simd.u64_splat(0);
    let mut i = 0;
    while vector && i + lanes <= hn {
        let a_re = simd.u64_load(&a[i..]);
        let a_im = simd.u64_load(&a[i + hn..]);
        let re = flr_add(simd, flr_mul(simd, a_re, a_re), flr_mul(simd, a_im, a_im));
        simd.u64_store(re, &mut a[i..]);
        simd.u64_store(zero, &mut a[i + hn..]);
        i += lanes;
    }
    while i < hn {
        a[i] = (FLR(a[i]).square() + FLR(a[i + hn]).square()).0;
        a[i + hn] = 0;
        i += 1;
    }
}

/// Multiplies every coefficient of `a` by real constant `x` in place.
#[inline(always)]
pub(crate) fn poly_mulconst<S: Simd>(simd: S, logn: u32, a: &mut [u64], x: u64) {
    let n = 1usize << logn;
    let vx = simd.u64_splat(x);
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let mut i = 0;
    while vector && i + lanes <= n {
        let va = simd.u64_load(&a[i..]);
        simd.u64_store(flr_mul(simd, va, vx), &mut a[i..]);
        i += lanes;
    }
    while i < n {
        a[i] = (FLR(a[i]) * FLR(x)).0;
        i += 1;
    }
}

/// LDL decomposition of self-adjoint 2x2 matrix `G = [[g00, g01], [adj(g01), g11]]` in FFT form.
#[inline(always)]
pub(crate) fn poly_ldl_fft<S: Simd>(
    simd: S,
    logn: u32,
    g00: &[u64],
    g01: &mut [u64],
    g11: &mut [u64],
) {
    let hn = 1usize << (logn - 1);
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let one = simd.u64_splat(FLR::ONE.0);
    let mut i = 0;
    while vector && i + lanes <= hn {
        let g00_re = simd.u64_load(&g00[i..]);
        let g01_re = simd.u64_load(&g01[i..]);
        let g01_im = simd.u64_load(&g01[i + hn..]);
        let g11_re = simd.u64_load(&g11[i..]);
        let inv_g00 = flr_div(simd, one, g00_re);
        let mu_re = flr_mul(simd, g01_re, inv_g00);
        let mu_im = flr_mul(simd, g01_im, inv_g00);
        let zo_re = flr_add(
            simd,
            flr_mul(simd, mu_re, g01_re),
            flr_mul(simd, mu_im, g01_im),
        );
        simd.u64_store(flr_sub(simd, g11_re, zo_re), &mut g11[i..]);
        simd.u64_store(mu_re, &mut g01[i..]);
        simd.u64_store(flr_neg(simd, mu_im), &mut g01[i + hn..]);
        i += lanes;
    }
    while i < hn {
        let g00_re = FLR(g00[i]);
        let (g01_re, g01_im) = (FLR(g01[i]), FLR(g01[i + hn]));
        let g11_re = FLR(g11[i]);
        let inv_g00_re = FLR::ONE / g00_re;
        let (mu_re, mu_im) = (g01_re * inv_g00_re, g01_im * inv_g00_re);
        let zo_re = mu_re * g01_re + mu_im * g01_im;
        g11[i] = (g11_re - zo_re).0;
        g01[i] = mu_re.0;
        g01[i + hn] = (-mu_im).0;
        i += 1;
    }
}

/// FFT split `f = f0(x^2) + x * f1(x^2)`.
#[inline(always)]
pub(crate) fn poly_split_fft<S: Simd>(
    simd: S,
    logn: u32,
    f0: &mut [u64],
    f1: &mut [u64],
    f: &[u64],
) {
    debug_assert!(logn >= 2);
    let hn = 1usize << (logn - 1);
    let qn = hn >> 1;
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let mut i = 0;
    if vector && qn >= lanes {
        const { assert!(S::U64_LANES <= MAX_U64_LANES) };
        let mut a_re_b = [0u64; MAX_U64_LANES];
        let mut a_im_b = [0u64; MAX_U64_LANES];
        let mut b_re_b = [0u64; MAX_U64_LANES];
        let mut b_im_b = [0u64; MAX_U64_LANES];
        let mut s_re_b = [0u64; MAX_U64_LANES];
        let mut s_im_b = [0u64; MAX_U64_LANES];
        while i + lanes <= qn {
            for l in 0..lanes {
                let k = i + l;
                a_re_b[l] = f[k << 1];
                a_im_b[l] = f[(k << 1) + hn];
                b_re_b[l] = f[(k << 1) + 1];
                b_im_b[l] = f[(k << 1) + 1 + hn];
                s_re_b[l] = GM[(k + hn) << 1].0;
                s_im_b[l] = (-GM[((k + hn) << 1) + 1]).0;
            }
            let a_re = simd.u64_load(&a_re_b);
            let a_im = simd.u64_load(&a_im_b);
            let b_re = simd.u64_load(&b_re_b);
            let b_im = simd.u64_load(&b_im_b);
            let s_re = simd.u64_load(&s_re_b);
            let s_im = simd.u64_load(&s_im_b);

            simd.u64_store(flr_half(simd, flr_add(simd, a_re, b_re)), &mut f0[i..]);
            simd.u64_store(flr_half(simd, flr_add(simd, a_im, b_im)), &mut f0[i + qn..]);
            let d_re = flr_sub(simd, a_re, b_re);
            let d_im = flr_sub(simd, a_im, b_im);
            let (u_re, u_im) = flc_mul(simd, d_re, d_im, s_re, s_im);
            simd.u64_store(flr_half(simd, u_re), &mut f1[i..]);
            simd.u64_store(flr_half(simd, u_im), &mut f1[i + qn..]);
            i += lanes;
        }
        a_re_b.zeroize();
        a_im_b.zeroize();
        b_re_b.zeroize();
        b_im_b.zeroize();
    }
    while i < qn {
        let (a_re, a_im) = (FLR(f[i << 1]), FLR(f[(i << 1) + hn]));
        let (b_re, b_im) = (FLR(f[(i << 1) + 1]), FLR(f[(i << 1) + 1 + hn]));
        f0[i] = (a_re + b_re).half().0;
        f0[i + qn] = (a_im + b_im).half().0;
        let (t_re, t_im) = (a_re - b_re, a_im - b_im);
        let (s_re, s_im) = (GM[(i + hn) << 1], -GM[((i + hn) << 1) + 1]);
        f1[i] = (t_re * s_re - t_im * s_im).half().0;
        f1[i + qn] = (t_re * s_im + t_im * s_re).half().0;
        i += 1;
    }
}

/// Self-adjoint FFT split.
#[inline(always)]
pub(crate) fn poly_split_selfadj_fft<S: Simd>(
    simd: S,
    logn: u32,
    f0: &mut [u64],
    f1: &mut [u64],
    f: &[u64],
) {
    debug_assert!(logn >= 2);
    let hn = 1usize << (logn - 1);
    let qn = hn >> 1;
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let zero = simd.u64_splat(0);
    let mut i = 0;
    if vector && qn >= lanes {
        const { assert!(S::U64_LANES <= MAX_U64_LANES) };
        let mut a_re_b = [0u64; MAX_U64_LANES];
        let mut b_re_b = [0u64; MAX_U64_LANES];
        let mut s_re_b = [0u64; MAX_U64_LANES];
        let mut s_im_b = [0u64; MAX_U64_LANES];
        while i + lanes <= qn {
            for l in 0..lanes {
                let k = i + l;
                a_re_b[l] = f[k << 1];
                b_re_b[l] = f[(k << 1) + 1];
                s_re_b[l] = GM[(k + hn) << 1].0;
                s_im_b[l] = (-GM[((k + hn) << 1) + 1]).0;
            }
            let a_re = simd.u64_load(&a_re_b);
            let b_re = simd.u64_load(&b_re_b);
            let s_re = simd.u64_load(&s_re_b);
            let s_im = simd.u64_load(&s_im_b);
            simd.u64_store(flr_half(simd, flr_add(simd, a_re, b_re)), &mut f0[i..]);
            simd.u64_store(zero, &mut f0[i + qn..]);
            let t_re = flr_half(simd, flr_sub(simd, a_re, b_re));
            simd.u64_store(flr_mul(simd, t_re, s_re), &mut f1[i..]);
            simd.u64_store(flr_mul(simd, t_re, s_im), &mut f1[i + qn..]);
            i += lanes;
        }
        a_re_b.zeroize();
        b_re_b.zeroize();
    }
    while i < qn {
        let a_re = FLR(f[i << 1]);
        let b_re = FLR(f[(i << 1) + 1]);
        f0[i] = (a_re + b_re).half().0;
        f0[i + qn] = 0;
        let t_re = (a_re - b_re).half();
        f1[i] = (t_re * GM[(i + hn) << 1]).0;
        f1[i + qn] = (t_re * -GM[((i + hn) << 1) + 1]).0;
        i += 1;
    }
}

/// FFT merge `f = f0(x^2) + x * f1(x^2)`.
#[inline(always)]
pub(crate) fn poly_merge_fft<S: Simd>(simd: S, logn: u32, f: &mut [u64], f0: &[u64], f1: &[u64]) {
    debug_assert!(logn >= 2);
    let hn = 1usize << (logn - 1);
    let qn = hn >> 1;
    let lanes = S::U64_LANES;
    let vector = simd.execute(UseVectorFlr);
    let mut i = 0;
    if vector && qn >= lanes {
        const { assert!(S::U64_LANES <= MAX_U64_LANES) };
        let mut s_re_b = [0u64; MAX_U64_LANES];
        let mut s_im_b = [0u64; MAX_U64_LANES];
        let mut e_re = [0u64; MAX_U64_LANES];
        let mut e_im = [0u64; MAX_U64_LANES];
        let mut o_re = [0u64; MAX_U64_LANES];
        let mut o_im = [0u64; MAX_U64_LANES];
        while i + lanes <= qn {
            for l in 0..lanes {
                let k = i + l;
                s_re_b[l] = GM[(k + hn) << 1].0;
                s_im_b[l] = GM[((k + hn) << 1) + 1].0;
            }
            let a_re = simd.u64_load(&f0[i..]);
            let a_im = simd.u64_load(&f0[i + qn..]);
            let f1_re = simd.u64_load(&f1[i..]);
            let f1_im = simd.u64_load(&f1[i + qn..]);
            let s_re = simd.u64_load(&s_re_b);
            let s_im = simd.u64_load(&s_im_b);
            let (b_re, b_im) = flc_mul(simd, f1_re, f1_im, s_re, s_im);
            simd.u64_store(flr_add(simd, a_re, b_re), &mut e_re);
            simd.u64_store(flr_add(simd, a_im, b_im), &mut e_im);
            simd.u64_store(flr_sub(simd, a_re, b_re), &mut o_re);
            simd.u64_store(flr_sub(simd, a_im, b_im), &mut o_im);
            for l in 0..lanes {
                let k = i + l;
                f[k << 1] = e_re[l];
                f[(k << 1) + hn] = e_im[l];
                f[(k << 1) + 1] = o_re[l];
                f[(k << 1) + 1 + hn] = o_im[l];
            }
            i += lanes;
        }
        e_re.zeroize();
        e_im.zeroize();
        o_re.zeroize();
        o_im.zeroize();
    }
    while i < qn {
        let (a_re, a_im) = (FLR(f0[i]), FLR(f0[i + qn]));
        let (f1_re, f1_im) = (FLR(f1[i]), FLR(f1[i + qn]));
        let (s_re, s_im) = (GM[(i + hn) << 1], GM[((i + hn) << 1) + 1]);
        let b_re = f1_re * s_re - f1_im * s_im;
        let b_im = f1_re * s_im + f1_im * s_re;
        f[i << 1] = (a_re + b_re).0;
        f[(i << 1) + hn] = (a_im + b_im).0;
        f[(i << 1) + 1] = (a_re - b_re).0;
        f[(i << 1) + 1 + hn] = (a_im - b_im).0;
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fn_dsa::sign::poly as ref_poly;
    use commonware_simd::{Operation, check_consistent, dispatch};

    struct SignPolyOp {
        logn: u32,
        a: [i8; 1024],
        b: [i8; 1024],
    }

    impl<S: Simd> Operation<S> for SignPolyOp {
        type Output = ([u64; 1024], [u64; 1024]);

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let n = 1usize << self.logn;
            let mut fa = [0u64; 1024];
            let mut fb = [0u64; 1024];
            poly_set_small(self.logn, &mut fa, &self.a);
            poly_set_small(self.logn, &mut fb, &self.b);
            fft(simd, self.logn, &mut fa);
            fft(simd, self.logn, &mut fb);
            let mut prod = fa;
            poly_mul_fft(simd, self.logn, &mut prod, &fb);
            ifft(simd, self.logn, &mut prod);

            let mut f0 = [0u64; 512];
            let mut f1 = [0u64; 512];
            let mut merged = [0u64; 1024];
            poly_split_fft(simd, self.logn, &mut f0, &mut f1, &fa[..n]);
            poly_merge_fft(simd, self.logn, &mut merged[..n], &f0, &f1);
            (prod, merged)
        }
    }

    #[test]
    fn sign_poly_fft_split_merge_matches_scalar_bit_for_bit() {
        for logn in [9u32, 10] {
            let n = 1usize << logn;
            let mut a = [0i8; 1024];
            let mut b = [0i8; 1024];
            for i in 0..n {
                a[i] = ((i as i32 * 13) % 11 - 5) as i8;
                b[i] = ((i as i32 * 29) % 11 - 5) as i8;
            }
            check_consistent(|| SignPolyOp { logn, a, b });
            let (prod, merged) = dispatch(SignPolyOp { logn, a, b });

            let mut ra = [FLR::ZERO; 1024];
            let mut rb = [FLR::ZERO; 1024];
            ref_poly::poly_set_small(logn, &mut ra, &a);
            ref_poly::poly_set_small(logn, &mut rb, &b);
            ref_poly::FFT(logn, &mut ra);
            ref_poly::FFT(logn, &mut rb);
            let mut rprod = ra;
            ref_poly::poly_mul_fft(logn, &mut rprod, &rb);
            ref_poly::iFFT(logn, &mut rprod);
            let mut rf0 = [FLR::ZERO; 512];
            let mut rf1 = [FLR::ZERO; 512];
            let mut rmerged = [FLR::ZERO; 1024];
            ref_poly::poly_split_fft(logn, &mut rf0, &mut rf1, &ra[..n]);
            ref_poly::poly_merge_fft(logn, &mut rmerged[..n], &rf0, &rf1);
            for i in 0..n {
                assert_eq!(prod[i], rprod[i].0, "prod mismatch at logn={logn} i={i}");
                assert_eq!(
                    merged[i], rmerged[i].0,
                    "merged mismatch at logn={logn} i={i}"
                );
            }
        }
    }
}
