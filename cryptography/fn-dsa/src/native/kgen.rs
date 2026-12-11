//! Native `commonware-simd` FN-DSA key pair generators using integer-only SIMD.
//!
//! Each 31-bit prime NTT/iNTT (`native::mp31`), 32.32 fixed-point FFT/iFFT (`native::fxp`), and
//! mod-q invertibility check (`native::mq`) is structured as a small `Operation` with
//! `#[inline(always)]` helpers. Every output byte is bit-for-bit identical to
//! `crate::fn_dsa::kgen::KeyPairGenerator512` and `KeyPairGenerator1024`.

use super::{
    fxp::{vect_fft, vect_ifft, vect_mul_fft, vect_mul_realconst, vect_mul_selfadj_fft},
    mp31::{mp_intt, mp_mmul_vec, mp_ntt, mp_sub_vec},
    mq::mqpoly_small_is_invertible,
};
use crate::fn_dsa::{
    PRNG, codec, hashed_vrfykey_from_vrfykey,
    kgen::{
        KeyPairGenerator,
        fxp::FXR,
        gauss,
        mp31::{
            P0, PRIMES, mp_Rx31, mp_add, mp_div, mp_half, mp_mmul, mp_norm, mp_set, mp_set_u,
            mp_sub, tbmask,
        },
        poly::{
            divrem31, mp_NTT, mp_iNTT, mp_mkgm, mp_mkgmigm, mp_mkigm, poly_max_bitlength,
            poly_mp_norm, poly_mp_set, poly_mp_set_small, poly_sub_scaled,
        },
        zint31::{
            zint_bezout, zint_mod_small_signed, zint_mul_small, zint_rebuild_CRT, zint_sub_scaled,
        },
    },
    mq, shake, sign_key_size, vrfy_key_size,
};
use commonware_simd::{Operation, Simd, dispatch};
use zeroize::{Zeroize, ZeroizeOnDrop};

const Q: u32 = 12289;
const MOD_SMALL_BL: [usize; 11] = [1, 1, 2, 3, 4, 8, 14, 27, 53, 104, 207];
const MOD_LARGE_BL: [usize; 10] = [1, 2, 3, 6, 11, 21, 40, 78, 155, 308];
const MIN_SAVE_FG: [u32; 11] = [0, 0, 1, 2, 2, 2, 2, 2, 3, 3, 4];
const MIN_LOGN_FGNTT: u32 = 4;
const WORD_WIN: [usize; 10] = [1, 1, 2, 2, 2, 3, 3, 4, 5, 7];
const REDUCE_BITS: [u32; 11] = [10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 8];

struct MqInvertibleOp<'a> {
    logn: u32,
    f: &'a [i8],
    tmp: &'a mut [u16],
}

impl<S: Simd> Operation<S> for MqInvertibleOp<'_> {
    type Output = bool;

    #[inline(always)]
    fn portable(self, simd: S) -> bool {
        mqpoly_small_is_invertible(simd, self.logn, self.f, self.tmp)
    }
}

struct MpNttOp<'a> {
    logn: u32,
    a: &'a mut [u32],
    gm: &'a [u32],
    p: u32,
    p0i: u32,
}

impl<S: Simd> Operation<S> for MpNttOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        mp_ntt(simd, self.logn, self.a, self.gm, self.p, self.p0i);
    }
}

struct MpInttOp<'a> {
    logn: u32,
    a: &'a mut [u32],
    igm: &'a [u32],
    p: u32,
    p0i: u32,
}

impl<S: Simd> Operation<S> for MpInttOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        mp_intt(simd, self.logn, self.a, self.igm, self.p, self.p0i);
    }
}

struct MpPointwiseMulOp<'a> {
    n: usize,
    t1: &'a [u32],
    fs: &'a [u32],
    ff: &'a mut [u32],
    p: u32,
    p0i: u32,
    r2: u32,
}

impl<S: Simd> Operation<S> for MpPointwiseMulOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let lanes = S::U32_LANES;
        let vp = simd.u32_splat(self.p);
        let vp0i = simd.u32_splat(self.p0i);
        let vr2 = simd.u32_splat(self.r2);
        let mut j = 0;
        while j + lanes <= self.n {
            let prod = mp_mmul_vec(
                simd,
                simd.u32_load(&self.t1[j..]),
                simd.u32_load(&self.fs[j..]),
                vp,
                vp0i,
            );
            simd.u32_store(mp_mmul_vec(simd, prod, vr2, vp, vp0i), &mut self.ff[j..]);
            j += lanes;
        }
        while j < self.n {
            self.ff[j] = mp_mmul(
                mp_mmul(self.t1[j], self.fs[j], self.p, self.p0i),
                self.r2,
                self.p,
                self.p0i,
            );
            j += 1;
        }
    }
}

struct Depth0ReduceOp<'a> {
    n: usize,
    t1: &'a mut [u32],
    t2: &'a [u32],
    t3: &'a [u32],
    p: u32,
    p0i: u32,
    r2: u32,
}

impl<S: Simd> Operation<S> for Depth0ReduceOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let lanes = S::U32_LANES;
        let vp = simd.u32_splat(self.p);
        let vp0i = simd.u32_splat(self.p0i);
        let vr2 = simd.u32_splat(self.r2);
        let mut i = 0;
        while i + lanes <= self.n {
            let tf = simd.u32_load(&self.t3[i..]);
            let tk = simd.u32_load(&self.t2[i..]);
            let t_big_f = simd.u32_load(&self.t1[i..]);
            let mf = mp_mmul_vec(simd, tf, vr2, vp, vp0i);
            let new_f = mp_sub_vec(simd, t_big_f, mp_mmul_vec(simd, mf, tk, vp, vp0i), vp);
            simd.u32_store(new_f, &mut self.t1[i..]);
            i += lanes;
        }
        while i < self.n {
            let mf = mp_mmul(self.t3[i], self.r2, self.p, self.p0i);
            self.t1[i] = mp_sub(self.t1[i], mp_mmul(mf, self.t2[i], self.p, self.p0i), self.p);
            i += 1;
        }
    }
}

struct FxpFftOp<'a> {
    logn: u32,
    f: &'a mut [u64],
}

impl<S: Simd> Operation<S> for FxpFftOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        vect_fft(simd, self.logn, self.f);
    }
}

struct FxpIfftOp<'a> {
    logn: u32,
    f: &'a mut [u64],
}

impl<S: Simd> Operation<S> for FxpIfftOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        vect_ifft(simd, self.logn, self.f);
    }
}

struct FxpFftMulIfftOp<'a> {
    logn: u32,
    a: &'a mut [u64],
    b: &'a [u64],
}

impl<S: Simd> Operation<S> for FxpFftMulIfftOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        vect_fft(simd, self.logn, self.a);
        vect_mul_fft(simd, self.logn, self.a, self.b);
        vect_ifft(simd, self.logn, self.a);
    }
}

struct FxpOrthoFinishOp<'a> {
    logn: u32,
    fx: &'a mut [u64],
    gx: &'a mut [u64],
    rt3: &'a [u64],
}

impl<S: Simd> Operation<S> for FxpOrthoFinishOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let fq = FXR::from_i32(Q as i32).0;
        vect_mul_realconst(simd, self.logn, self.fx, fq);
        vect_mul_realconst(simd, self.logn, self.gx, fq);
        vect_mul_selfadj_fft(simd, self.logn, self.fx, self.rt3);
        vect_mul_selfadj_fft(simd, self.logn, self.gx, self.rt3);
        vect_ifft(simd, self.logn, self.fx);
        vect_ifft(simd, self.logn, self.gx);
    }
}

#[inline(always)]
fn dispatch_mp_ntt(logn: u32, a: &mut [u32], gm: &[u32], p: u32, p0i: u32) {
    if logn >= 6 {
        dispatch(MpNttOp {
            logn,
            a,
            gm,
            p,
            p0i,
        });
    } else {
        mp_NTT(logn, a, gm, p, p0i);
    }
}

#[inline(always)]
fn dispatch_mp_intt(logn: u32, a: &mut [u32], igm: &[u32], p: u32, p0i: u32) {
    if logn >= 6 {
        dispatch(MpInttOp {
            logn,
            a,
            igm,
            p,
            p0i,
        });
    } else {
        mp_iNTT(logn, a, igm, p, p0i);
    }
}

#[inline(always)]
fn dispatch_fxp_fft(logn: u32, f: &mut [u64]) {
    dispatch(FxpFftOp { logn, f });
}

#[inline(always)]
fn dispatch_fxp_ifft(logn: u32, f: &mut [u64]) {
    dispatch(FxpIfftOp { logn, f });
}

#[inline(always)]
fn dispatch_fxp_fft_mul_ifft(logn: u32, a: &mut [u64], b: &[u64]) {
    dispatch(FxpFftMulIfftOp { logn, a, b });
}

macro_rules! native_kgen_impl {
    ($typename:ident, $logn:literal) => {
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $typename {
            tmp_i8: [i8; 4 * (1 << $logn)],
            tmp_u16: [u16; 2 * (1 << $logn)],
            tmp_u32: [u32; 5 * (1 << $logn)],
            tmp_fxr: [u64; 5 * (1 << ($logn - 1))],
        }

        impl Default for $typename {
            fn default() -> Self {
                Self {
                    tmp_i8: [0i8; 4 * (1 << $logn)],
                    tmp_u16: [0u16; 2 * (1 << $logn)],
                    tmp_u32: [0u32; 5 * (1 << $logn)],
                    tmp_fxr: [0u64; 5 * (1 << ($logn - 1))],
                }
            }
        }

        impl KeyPairGenerator for $typename {
            fn keygen(
                &mut self,
                logn: u32,
                seed: &[u8; 32],
                sign_key: &mut [u8],
                vrfy_key: &mut [u8],
            ) {
                assert!(logn == $logn);
                keygen_inner_native(
                    logn,
                    seed,
                    sign_key,
                    vrfy_key,
                    &mut self.tmp_i8,
                    &mut self.tmp_u16,
                    &mut self.tmp_u32,
                    &mut self.tmp_fxr,
                );
            }
        }
    };
}

native_kgen_impl!(NativeKeyPairGenerator512, 9);
native_kgen_impl!(NativeKeyPairGenerator1024, 10);

#[inline(always)]
fn vect_to_fxr_u64(logn: u32, d: &mut [u64], f: &[i8]) {
    for i in 0..(1usize << logn) {
        d[i] = FXR::from_i32(f[i] as i32).0;
    }
}

#[inline(always)]
fn vect_adj_fft_u64(logn: u32, a: &mut [u64]) {
    for x in &mut a[(1usize << (logn - 1))..(1usize << logn)] {
        *x = x.wrapping_neg();
    }
}

#[inline(always)]
fn vect_invnorm_fft_u64(logn: u32, d: &mut [u64], a: &[u64], b: &[u64], e: u32) {
    let hn = 1usize << (logn - 1);
    let r = FXR::from_i32(1i32 << e);
    for i in 0..hn {
        let z1 = FXR(a[i]).sqr() + FXR(a[i + hn]).sqr();
        let z2 = FXR(b[i]).sqr() + FXR(b[i + hn]).sqr();
        d[i] = (r / (z1 + z2)).0;
    }
}

#[inline(always)]
fn vect_inv_mul2e_fft_u64(logn: u32, a: &mut [u64], e: u32) {
    let hn = 1usize << (logn - 1);
    for i in 0..hn {
        let re = FXR(a[i]);
        let im = -FXR(a[i + hn]);
        let z = re.sqr() + FXR(a[i + hn]).sqr();
        a[i] = (re.mul2e(e) / z).0;
        a[i + hn] = (im.mul2e(e) / z).0;
    }
}

#[inline(always)]
fn vect_div_selfadj_fft_u64(logn: u32, a: &mut [u64], b: &[u64]) {
    let hn = 1usize << (logn - 1);
    for i in 0..hn {
        let c = FXR(b[i]);
        a[i] = (FXR(a[i]) / c).0;
        a[i + hn] = (FXR(a[i + hn]) / c).0;
    }
}

#[inline(always)]
fn poly_big_to_fixed_u64(logn: u32, f: &[u32], flen: usize, sc: u32, d: &mut [u64]) {
    let n = 1usize << logn;
    if flen == 0 {
        d[..n].fill(0);
        return;
    }
    let (mut sch, mut scl) = divrem31(sc);
    let t = scl.wrapping_sub(1) >> 5;
    sch = sch.wrapping_sub(t & 1);
    scl |= t & 31;

    let t0 = sch.wrapping_sub(1) & 0xFFFF;
    let t1 = sch & 0xFFFF;
    let t2 = sch.wrapping_add(1) & 0xFFFF;
    for (i, dst) in d[..n].iter_mut().enumerate() {
        let mut w0 = 0u32;
        let mut w1 = 0u32;
        let mut w2 = 0u32;
        for j in 0..flen {
            let w = f[i + (j << logn)];
            let tj = j as u32;
            w0 |= w & ((((tj ^ t0).wrapping_sub(1) as i32) >> 16) as u32);
            w1 |= w & ((((tj ^ t1).wrapping_sub(1) as i32) >> 16) as u32);
            w2 |= w & ((((tj ^ t2).wrapping_sub(1) as i32) >> 16) as u32);
        }
        let ws = (f[i + ((flen - 1) << logn)] >> 30).wrapping_neg() >> 1;
        let ff = (flen as u32).wrapping_sub(sch) as i32;
        w0 |= ws & ((ff >> 31) as u32);
        w1 |= ws & ((ff.wrapping_sub(1) >> 31) as u32);
        w2 |= ws & ((ff.wrapping_sub(2) >> 31) as u32);

        w2 |= (w2 & 0x40000000) << 1;
        let xl = (w0 >> (scl - 1)) | (w1 << (32 - scl));
        let xh = (w1 >> scl) | (w2 << (31 - scl));
        *dst = (xl as u64) | ((xh as u64) << 32);
    }
}

fn check_ortho_norm_native(logn: u32, f: &[i8], g: &[i8], tmp: &mut [u64]) -> bool {
    let n = 1usize << logn;
    let (fx, tmp) = tmp.split_at_mut(n);
    let (gx, rt3) = tmp.split_at_mut(n);
    vect_to_fxr_u64(logn, fx, f);
    vect_to_fxr_u64(logn, gx, g);
    dispatch_fxp_fft(logn, fx);
    dispatch_fxp_fft(logn, gx);
    vect_invnorm_fft_u64(logn, rt3, fx, gx, 0);
    vect_adj_fft_u64(logn, fx);
    vect_adj_fft_u64(logn, gx);
    dispatch(FxpOrthoFinishOp { logn, fx, gx, rt3 });
    let mut sn = FXR::ZERO;
    for i in 0..n {
        sn += FXR(fx[i]).sqr() + FXR(gx[i]).sqr();
    }
    sn < FXR::from_u64_scaled32(72107278641426)
}

#[allow(clippy::too_many_arguments)]
fn poly_sub_scaled_ntt_native(
    logn: u32,
    big_f: &mut [u32],
    flen_out: usize,
    f: &[u32],
    flen: usize,
    k: &[u32],
    sc: u32,
    tmp: &mut [u32],
) {
    assert!(logn >= 3);
    let n = 1usize << logn;
    let tlen = flen + 1;

    let (gm, work) = tmp.split_at_mut(n);
    let (igm, work) = work.split_at_mut(n);
    let (fk, t1) = work.split_at_mut(tlen * n);
    for (i, prime) in PRIMES.iter().enumerate().take(tlen) {
        let p = prime.p;
        let p0i = prime.p0i;
        let r2 = prime.R2;
        mp_mkgmigm(logn, prime.g, prime.ig, p, p0i, gm, igm);
        for j in 0..n {
            t1[j] = mp_set(k[j] as i32, p);
        }
        dispatch_mp_ntt(logn, t1, gm, p, p0i);
        let fs = &f[(i << logn)..];
        let ff = &mut fk[(i << logn)..];
        if logn >= 5 {
            dispatch(MpPointwiseMulOp {
                n,
                t1,
                fs,
                ff,
                p,
                p0i,
                r2,
            });
        } else {
            for j in 0..n {
                ff[j] = mp_mmul(mp_mmul(t1[j], fs[j], p, p0i), r2, p, p0i);
            }
        }
        dispatch_mp_intt(logn, ff, igm, p, p0i);
    }

    zint_rebuild_CRT(fk, tlen, n, 1, true, t1);

    let (sch, scl) = divrem31(sc);
    for i in 0..n {
        zint_sub_scaled(&mut big_f[i..], flen_out, &fk[i..], tlen, n, sch, scl);
    }
}

fn poly_sub_kf_scaled_depth1_native(
    logn_top: u32,
    big_f: &mut [u32],
    fg_len: usize,
    k: &mut [u32],
    sc: u32,
    f: &[i8],
    tmp: &mut [u32],
) {
    let logn = logn_top - 1;
    let n = 1usize << logn;
    let hn = n >> 1;
    let (gm, tmp) = tmp.split_at_mut(n);
    let (t1, t2) = tmp.split_at_mut(n);

    if fg_len == 1 {
        let p = PRIMES[0].p;
        for dst in &mut big_f[..n] {
            let xf = *dst;
            let xf = xf | ((xf & 0x40000000) << 1);
            *dst = mp_set(xf as i32, p);
        }
    } else {
        assert!(fg_len == 2);
        let p0 = PRIMES[0].p;
        let p0_0i = PRIMES[0].p0i;
        let z0 = mp_half(PRIMES[0].R2, p0);
        let p1 = PRIMES[1].p;
        let p1_0i = PRIMES[1].p0i;
        let z1 = mp_half(PRIMES[1].R2, p1);
        for i in 0..n {
            let xl = big_f[i];
            let xh = big_f[i + n] | ((big_f[i + n] & 0x40000000) << 1);
            let yl0 = mp_set_u(xl, p0);
            let yh0 = mp_set(xh as i32, p0);
            let r0 = mp_add(yl0, mp_mmul(yh0, z0, p0, p0_0i), p0);
            let yl1 = mp_set_u(xl, p1);
            let yh1 = mp_set(xh as i32, p1);
            let r1 = mp_add(yl1, mp_mmul(yh1, z1, p1, p1_0i), p1);
            big_f[i] = r0;
            big_f[i + n] = r1;
        }
    }

    for (i, prime) in PRIMES.iter().enumerate().take(fg_len) {
        let p = prime.p;
        let p0i = prime.p0i;
        let r2 = prime.R2;
        let r3 = mp_mmul(r2, r2, p, p0i);
        mp_mkgm(logn, prime.g, p, p0i, gm);

        let mut scv = mp_mmul(1u32 << (sc & 31), r2, p, p0i);
        for _ in 0..(sc >> 5) {
            scv = mp_mmul(scv, r2, p, p0i);
        }
        for dst in &mut k[..n] {
            let x = mp_set(*dst as i32, p);
            *dst = mp_mmul(scv, x, p, p0i);
        }
        dispatch_mp_ntt(logn, k, gm, p, p0i);

        let fu = &mut big_f[(i << logn)..];
        dispatch_mp_ntt(logn, fu, gm, p, p0i);

        for j in 0..n {
            t1[j] = mp_set(f[j << 1] as i32, p);
            t2[j] = mp_set(f[(j << 1) + 1] as i32, p);
        }
        dispatch_mp_ntt(logn, t1, gm, p, p0i);
        dispatch_mp_ntt(logn, t2, gm, p, p0i);
        for j in 0..hn {
            let xe0 = t1[j << 1];
            let xe1 = t1[(j << 1) + 1];
            let xo0 = t2[j << 1];
            let xo1 = t2[(j << 1) + 1];
            let xv0 = gm[j + hn];
            let xv1 = p - xv0;
            let xe0 = mp_mmul(xe0, xe0, p, p0i);
            let xe1 = mp_mmul(xe1, xe1, p, p0i);
            let xo0 = mp_mmul(xo0, xo0, p, p0i);
            let xo1 = mp_mmul(xo1, xo1, p, p0i);
            let xf0 = mp_sub(xe0, mp_mmul(xo0, xv0, p, p0i), p);
            let xf1 = mp_sub(xe1, mp_mmul(xo1, xv1, p, p0i), p);
            let xkf0 = mp_mmul(mp_mmul(xf0, k[j << 1], p, p0i), r3, p, p0i);
            let xkf1 = mp_mmul(mp_mmul(xf1, k[(j << 1) + 1], p, p0i), r3, p, p0i);
            fu[j << 1] = mp_sub(fu[j << 1], xkf0, p);
            fu[(j << 1) + 1] = mp_sub(fu[(j << 1) + 1], xkf1, p);
        }

        mp_mkigm(logn, prime.ig, p, p0i, t1);
        dispatch_mp_intt(logn, fu, t1, p, p0i);

        if (i + 1) < fg_len {
            dispatch_mp_intt(logn, k, t1, p, p0i);
            scv = 1u32 << (sc.wrapping_neg() & 31);
            for _ in 0..(sc >> 5) {
                scv = mp_mmul(scv, 1, p, p0i);
            }
            for dst in &mut k[..n] {
                *dst = mp_norm(mp_mmul(scv, *dst, p, p0i), p) as u32;
            }
        }
    }

    if fg_len == 1 {
        let p = PRIMES[0].p;
        for dst in &mut big_f[..n] {
            *dst = (mp_norm(*dst, p) as u32) & 0x7FFFFFFF;
        }
    } else {
        let p0 = PRIMES[0].p;
        let p1 = PRIMES[1].p;
        let p1_0i = PRIMES[1].p0i;
        let s = PRIMES[1].s;
        let pp = (p0 as u64) * (p1 as u64);
        let hpp = pp >> 1;
        for i in 0..n {
            let x0 = big_f[i];
            let x1 = big_f[i + n];
            let x0m1 = x0.wrapping_sub(p1 & !tbmask(x0.wrapping_sub(p1)));
            let y = mp_mmul(mp_sub(x1, x0m1, p1), s, p1, p1_0i);
            let z = (x0 as u64) + (p0 as u64) * (y as u64);
            let z = z.wrapping_sub(pp & (hpp.wrapping_sub(z) >> 63).wrapping_neg());
            big_f[i] = (z as u32) & 0x7FFFFFFF;
            big_f[i + n] = ((z >> 31) as u32) & 0x7FFFFFFF;
        }
    }
}

fn make_fg_depth0_native(logn: u32, f: &[i8], g: &[i8], tmp: &mut [u32]) {
    let n = 1usize << logn;
    let p = P0.p;
    let p0i = P0.p0i;
    let (ft, tmp) = tmp.split_at_mut(n);
    let (gt, tmp) = tmp.split_at_mut(n);
    let (gm, _) = tmp.split_at_mut(n);
    poly_mp_set_small(logn, f, p, ft);
    poly_mp_set_small(logn, g, p, gt);
    mp_mkgm(logn, P0.g, p, p0i, gm);
    dispatch_mp_ntt(logn, ft, gm, p, p0i);
    dispatch_mp_ntt(logn, gt, gm, p, p0i);
}

fn make_fg_step_native(logn_top: u32, depth: u32, work: &mut [u32]) {
    let logn = logn_top - depth;
    let n = 1usize << logn;
    let hn = n >> 1;
    let slen = MOD_SMALL_BL[depth as usize];
    let tlen = MOD_SMALL_BL[(depth + 1) as usize];

    let data = work;
    data.copy_within(0..(2 * n * slen), 2 * hn * tlen);
    let (fd, data) = data.split_at_mut(hn * tlen);
    let (gd, data) = data.split_at_mut(hn * tlen);
    let (fgs, data) = data.split_at_mut(2 * n * slen);

    {
        let (fs, gs) = fgs.split_at_mut(n * slen);
        let (igm, _) = data.split_at_mut(n);
        for (i, prime) in PRIMES.iter().enumerate().take(slen) {
            let p = prime.p;
            let p0i = prime.p0i;
            let r2 = prime.R2;
            let ks = i * n;
            let kd = i * hn;
            for j in 0..hn {
                fd[kd + j] = mp_mmul(
                    mp_mmul(fs[ks + 2 * j], fs[ks + 2 * j + 1], p, p0i),
                    r2,
                    p,
                    p0i,
                );
                gd[kd + j] = mp_mmul(
                    mp_mmul(gs[ks + 2 * j], gs[ks + 2 * j + 1], p, p0i),
                    r2,
                    p,
                    p0i,
                );
            }
            mp_mkigm(logn, prime.ig, p, p0i, igm);
            dispatch_mp_intt(logn, &mut fs[ks..], igm, p, p0i);
            dispatch_mp_intt(logn, &mut gs[ks..], igm, p, p0i);
        }
    }

    if tlen > slen {
        zint_rebuild_CRT(fgs, slen, n, 2, true, data);

        let (fs, gs) = fgs.split_at_mut(n * slen);
        let (gm, data) = data.split_at_mut(n);
        let (t2, _) = data.split_at_mut(n);
        for (i, prime) in PRIMES.iter().enumerate().take(tlen).skip(slen) {
            let p = prime.p;
            let p0i = prime.p0i;
            let r2 = prime.R2;
            let rx = mp_Rx31(slen as u32, p, p0i, r2);
            mp_mkgm(logn, prime.g, p, p0i, gm);
            let kd = i * hn;

            for j in 0..n {
                t2[j] = zint_mod_small_signed(&fs[j..], slen, n, p, p0i, r2, rx);
            }
            dispatch_mp_ntt(logn, t2, gm, p, p0i);
            for j in 0..hn {
                fd[kd + j] = mp_mmul(mp_mmul(t2[2 * j], t2[2 * j + 1], p, p0i), r2, p, p0i);
            }

            for j in 0..n {
                t2[j] = zint_mod_small_signed(&gs[j..], slen, n, p, p0i, r2, rx);
            }
            dispatch_mp_ntt(logn, t2, gm, p, p0i);
            for j in 0..hn {
                gd[kd + j] = mp_mmul(mp_mmul(t2[2 * j], t2[2 * j + 1], p, p0i), r2, p, p0i);
            }
        }
    }
}

fn make_fg_intermediate_native(logn_top: u32, f: &[i8], g: &[i8], depth: u32, work: &mut [u32]) {
    make_fg_depth0_native(logn_top, f, g, work);
    for d in 0..depth {
        make_fg_step_native(logn_top, d, work);
    }
}

fn make_fg_deepest_native(logn: u32, f: &[i8], g: &[i8], mut work: &mut [u32]) {
    make_fg_depth0_native(logn, f, g, work);
    for d in 0..logn {
        make_fg_step_native(logn, d, work);
        let d2 = d + 1;
        if d2 < logn && d2 >= MIN_SAVE_FG[logn as usize] {
            let slen = MOD_SMALL_BL[d2 as usize];
            let fglen = slen << (logn + 1 - d2);
            let sav_off = work.len() - fglen;
            work.copy_within(0..fglen, sav_off);
            work = &mut work[..sav_off];
        }
    }
}

fn solve_ntru_deepest_native(logn: u32, f: &[i8], g: &[i8], tmp: &mut [u32]) -> bool {
    let slen = MOD_SMALL_BL[logn as usize];
    make_fg_deepest_native(logn, f, g, tmp);

    tmp.copy_within(0..(2 * slen), 2 * slen);
    let (fp_out, tmp) = tmp.split_at_mut(slen);
    let (gp_out, tmp) = tmp.split_at_mut(slen);
    let (fgp, t1) = tmp.split_at_mut(2 * slen);

    zint_rebuild_CRT(fgp, slen, 1, 2, false, t1);
    let (fp, gp) = fgp.split_at_mut(slen);

    if zint_bezout(gp_out, fp_out, fp, gp, t1) != 0xFFFFFFFF {
        return false;
    }
    if zint_mul_small(fp_out, Q) != 0 {
        return false;
    }
    true
}

fn solve_ntru_intermediate_native(
    logn_top: u32,
    f: &[i8],
    g: &[i8],
    depth: u32,
    tmp_u32: &mut [u32],
    tmp_fxr: &mut [u64],
) -> bool {
    let logn = logn_top - depth;
    let n = 1usize << logn;
    let hn = n >> 1;

    let slen = MOD_SMALL_BL[depth as usize];
    let llen = MOD_LARGE_BL[depth as usize];
    let tlen = MOD_SMALL_BL[(depth + 1) as usize];

    let min_sav = MIN_SAVE_FG[logn_top as usize];
    if depth < min_sav {
        make_fg_intermediate_native(logn_top, f, g, depth, &mut tmp_u32[(tlen * hn)..]);
    } else {
        let mut sav_off = tmp_u32.len();
        for d in min_sav..=depth {
            sav_off -= MOD_SMALL_BL[d as usize] << (logn_top + 1 - d);
        }
        tmp_u32.copy_within(sav_off..(sav_off + 2 * slen * n), tlen * hn);
    }

    tmp_u32.copy_within(0..(tlen * hn), (llen + 2 * slen) * n);
    tmp_u32.copy_within((tlen * hn)..(tlen * hn + 2 * slen * n), llen * n);

    {
        let (big_ft, work) = tmp_u32[..].split_at_mut(llen * n);
        let (_, work) = work.split_at_mut(2 * slen * n);
        let (big_fd, _) = work.split_at_mut(tlen * hn);
        for (i, prime) in PRIMES.iter().enumerate().take(llen) {
            let p = prime.p;
            let p0i = prime.p0i;
            let r2 = prime.R2;
            let rx = mp_Rx31(tlen as u32, p, p0i, r2);
            let kt = i * n + hn;
            for j in 0..hn {
                big_ft[kt + j] = zint_mod_small_signed(&big_fd[j..], tlen, hn, p, p0i, r2, rx);
            }
        }
    }

    {
        let (big_ft, work) = tmp_u32[..].split_at_mut(llen * n);
        let (fgt, work) = work.split_at_mut(2 * slen * n);
        for (i, prime) in PRIMES.iter().enumerate().take(llen) {
            let p = prime.p;
            let p0i = prime.p0i;
            let r2 = prime.R2;
            {
                let (ft, gt) = fgt.split_at_mut(slen * n);
                let (gm, work) = work.split_at_mut(n);
                let (igm, work) = work.split_at_mut(n);
                let (gx, _) = work.split_at_mut(n);

                mp_mkgmigm(logn, prime.g, prime.ig, p, p0i, gm, igm);
                if i < slen {
                    gx.copy_from_slice(&gt[(i * n)..((i + 1) * n)]);
                    dispatch_mp_intt(logn, &mut ft[(i * n)..((i + 1) * n)], igm, p, p0i);
                    dispatch_mp_intt(logn, &mut gt[(i * n)..((i + 1) * n)], igm, p, p0i);
                } else {
                    let rx = mp_Rx31(slen as u32, p, p0i, r2);
                    for j in 0..n {
                        gx[j] = zint_mod_small_signed(&gt[j..], slen, n, p, p0i, r2, rx);
                    }
                    dispatch_mp_ntt(logn, gx, gm, p, p0i);
                }

                let kt = i * n + hn;
                dispatch_mp_ntt(logn - 1, &mut big_ft[kt..(kt + hn)], gm, p, p0i);

                let kt = i * n;
                for j in 0..hn {
                    let ga = gx[2 * j];
                    let gb = gx[2 * j + 1];
                    let mfp = mp_mmul(big_ft[kt + hn + j], r2, p, p0i);
                    big_ft[kt + 2 * j] = mp_mmul(gb, mfp, p, p0i);
                    big_ft[kt + 2 * j + 1] = mp_mmul(ga, mfp, p, p0i);
                }
                dispatch_mp_intt(logn, &mut big_ft[kt..(kt + n)], igm, p, p0i);
            }

            if (i + 1) == slen {
                zint_rebuild_CRT(fgt, slen, n, 2, true, work);
            }
        }

        if slen == llen {
            let (ft, _) = fgt.split_at_mut(slen * n);
            zint_rebuild_CRT(ft, slen, n, 1, true, work);
        }

        zint_rebuild_CRT(big_ft, llen, n, 1, true, work);
    }

    let use_sub_ntt = depth > 1 && logn >= MIN_LOGN_FGNTT;
    let slen_adj = if use_sub_ntt { slen + 1 } else { slen };
    let rlen = WORD_WIN[depth as usize];
    let blen = slen - rlen;

    let scale_fg = 31 * (blen as u32);
    let mut scale_big_fg = 31 * (llen as u32);
    let scale_x;

    {
        let (_, work) = tmp_u32.split_at_mut(n * llen);
        let (ft, _) = work.split_at_mut(n * slen_adj);
        let (rt3, _) = tmp_fxr.split_at_mut(n);

        scale_x = poly_max_bitlength(logn, &ft[(n * blen)..], rlen);
        let scale_t = 15 - logn;
        let scale_t = scale_t ^ ((scale_t ^ scale_x) & tbmask(scale_x.wrapping_sub(scale_t)));
        let scdiff = scale_x - scale_t;

        poly_big_to_fixed_u64(logn, &ft[(n * blen)..], rlen, scdiff, rt3);
        dispatch_fxp_fft(logn, rt3);
        vect_inv_mul2e_fft_u64(logn, rt3, scale_t);
    }

    {
        let (big_ft, work) = tmp_u32.split_at_mut(llen * n);
        let (ft, work) = work.split_at_mut(slen_adj * n);
        let (k, t2) = work.split_at_mut(n);

        let (rt3, work) = tmp_fxr.split_at_mut(n);
        let (rt1, _) = work.split_at_mut(n);

        if use_sub_ntt {
            let (gm, tn) = t2.split_at_mut(n);
            for (i, prime) in PRIMES.iter().enumerate().take(slen_adj) {
                let p = prime.p;
                let p0i = prime.p0i;
                let r2 = prime.R2;
                let rx = mp_Rx31(slen as u32, p, p0i, r2);
                mp_mkgm(logn, prime.g, p, p0i, gm);
                for j in 0..n {
                    tn[(i << logn) + j] = zint_mod_small_signed(&ft[j..], slen, n, p, p0i, r2, rx);
                }
                dispatch_mp_ntt(logn, &mut tn[(i << logn)..], gm, p, p0i);
            }
            ft.copy_from_slice(&tn[..(slen_adj * n)]);
        }

        let mut fg_len = llen;
        let reduce_bits = REDUCE_BITS[logn_top as usize];
        loop {
            let (sch, coff) = divrem31(scale_big_fg);
            let clen = sch as usize;
            poly_big_to_fixed_u64(
                logn,
                &big_ft[(clen * n)..],
                fg_len - clen,
                scale_x + coff,
                rt1,
            );

            dispatch_fxp_fft_mul_ifft(logn, rt1, rt3);

            for i in 0..n {
                k[i] = FXR(rt1[i]).round() as u32;
            }

            let scale_k = scale_big_fg - scale_fg;
            if depth == 1 {
                poly_sub_kf_scaled_depth1_native(logn_top, big_ft, fg_len, k, scale_k, f, t2);
            } else if use_sub_ntt {
                poly_sub_scaled_ntt_native(logn, big_ft, fg_len, ft, slen, k, scale_k, t2);
            } else {
                poly_sub_scaled(logn, big_ft, fg_len, ft, slen, k, scale_k);
            }

            if scale_big_fg <= scale_fg {
                break;
            }
            if scale_big_fg <= (scale_fg + reduce_bits) {
                scale_big_fg = scale_fg;
            } else {
                scale_big_fg -= reduce_bits;
            }
            while fg_len > slen && 31 * ((fg_len - slen) as u32) > scale_big_fg - scale_fg + 30 {
                fg_len -= 1;
                let off = (fg_len - 1) << logn;
                for i in 0..n {
                    let sw = (big_ft[off + i] >> 30).wrapping_neg() >> 1;
                    if big_ft[off + i + n] != sw {
                        return false;
                    }
                }
            }
        }
    }

    true
}

fn solve_ntru_depth0_native(
    logn: u32,
    f: &[i8],
    g: &[i8],
    tmp_u32: &mut [u32],
    tmp_fxr: &mut [u64],
) -> bool {
    let n = 1usize << logn;
    let hn = n >> 1;
    assert!(MOD_SMALL_BL[1] == 1);

    let p = P0.p;
    let p0i = P0.p0i;
    let r2 = P0.R2;

    let (t1, work) = tmp_u32.split_at_mut(n);
    let (t2, work) = work.split_at_mut(n);
    let (t3, work) = work.split_at_mut(n);
    let (t4, work) = work.split_at_mut(n);
    let (t5, _) = work.split_at_mut(n);

    mp_mkgm(logn, P0.g, p, p0i, t4);
    poly_mp_set(logn - 1, t1, p);
    dispatch_mp_ntt(logn - 1, t1, t4, p, p0i);
    t3[..hn].copy_from_slice(&t1[..hn]);

    poly_mp_set_small(logn, g, p, t2);
    dispatch_mp_ntt(logn, t2, t4, p, p0i);
    for i in 0..hn {
        let ga = t2[i << 1];
        let gb = t2[(i << 1) + 1];
        let mf = mp_mmul(t3[i], r2, p, p0i);
        t1[i << 1] = mp_mmul(gb, mf, p, p0i);
        t1[(i << 1) + 1] = mp_mmul(ga, mf, p, p0i);
    }

    poly_mp_set_small(logn, f, p, t3);
    dispatch_mp_ntt(logn, t3, t4, p, p0i);
    for &v in &t3[..n] {
        if v == 0 {
            return false;
        }
    }

    for i in 0..hn {
        let tf0 = t3[i];
        let tf1 = t3[n - 1 - i];
        let tg0 = t2[i];
        let tg1 = t2[n - 1 - i];
        let t_big_f0 = t1[i];
        let t_big_f1 = t1[n - 1 - i];
        let mf0 = mp_mmul(tf0, r2, p, p0i);
        let mf1 = mp_mmul(tf1, r2, p, p0i);
        let mg0 = mp_mmul(tg0, r2, p, p0i);
        let mg1 = mp_mmul(tg1, r2, p, p0i);
        let t_big_g0 = mp_div(mp_add(Q, mp_mmul(mg0, t_big_f0, p, p0i), p), tf0, p);
        let t_big_g1 = mp_div(mp_add(Q, mp_mmul(mg1, t_big_f1, p, p0i), p), tf1, p);
        let kn0 = mp_add(
            mp_mmul(mf1, t_big_f0, p, p0i),
            mp_mmul(mg1, t_big_g0, p, p0i),
            p,
        );
        let kn1 = mp_add(
            mp_mmul(mf0, t_big_f1, p, p0i),
            mp_mmul(mg0, t_big_g1, p, p0i),
            p,
        );
        let kd = mp_add(mp_mmul(mf0, tf1, p, p0i), mp_mmul(mg0, tg1, p, p0i), p);
        t2[i] = kn0;
        t2[n - 1 - i] = kn1;
        t3[i] = kd;
        t3[n - 1 - i] = kd;
    }

    mp_mkigm(logn, PRIMES[0].ig, p, p0i, t4);
    dispatch_mp_intt(logn, t2, t4, p, p0i);
    dispatch_mp_intt(logn, t3, t4, p, p0i);
    for i in 0..n {
        t2[i] = mp_norm(t2[i], p) as u32;
        t3[i] = mp_norm(t3[i], p) as u32;
    }

    const SCALE: u32 = 32 - 10;
    for i in 0..n {
        let x = ((t3[i] as i32) as i64) << SCALE;
        tmp_fxr[i] = x as u64;
    }
    dispatch_fxp_fft(logn, tmp_fxr);
    let (rt5, rt3) = tmp_fxr.split_at_mut(hn);
    for i in 0..n {
        let x = ((t2[i] as i32) as i64) << SCALE;
        rt3[i] = x as u64;
    }
    dispatch_fxp_fft(logn, rt3);
    vect_div_selfadj_fft_u64(logn, rt3, rt5);
    dispatch_fxp_ifft(logn, rt3);
    for i in 0..n {
        t2[i] = mp_set(FXR(rt3[i]).round(), p);
    }

    mp_mkgm(logn, PRIMES[0].g, p, p0i, t5);
    poly_mp_set_small(logn, f, p, t3);
    poly_mp_set_small(logn, g, p, t4);
    dispatch_mp_ntt(logn, t2, t5, p, p0i);
    dispatch_mp_ntt(logn, t3, t5, p, p0i);
    dispatch_mp_ntt(logn, t4, t5, p, p0i);

    dispatch(Depth0ReduceOp {
        n,
        t1,
        t2,
        t3,
        p,
        p0i,
        r2,
    });
    for i in 0..n {
        let mg = mp_mmul(t4[i], r2, p, p0i);
        t2[i] = mp_div(mp_add(Q, mp_mmul(mg, t1[i], p, p0i), p), t3[i], p);
    }

    mp_mkigm(logn, PRIMES[0].ig, p, p0i, t3);
    dispatch_mp_intt(logn, t1, t3, p, p0i);
    dispatch_mp_intt(logn, t2, t3, p, p0i);
    poly_mp_norm(logn, t1, p);
    poly_mp_norm(logn, t2, p);

    true
}

fn solve_ntru_native(
    logn: u32,
    f: &[i8],
    g: &[i8],
    big_f: &mut [i8],
    big_g: &mut [i8],
    tmp_u32: &mut [u32],
    tmp_fxr: &mut [u64],
) -> bool {
    assert!((1..=10).contains(&logn));
    let n = 1usize << logn;
    assert!(f.len() == n && g.len() == n);
    assert!(big_f.len() == n && big_g.len() == n);

    if !solve_ntru_deepest_native(logn, f, g, tmp_u32) {
        return false;
    }
    for depth in (1..logn).rev() {
        if !solve_ntru_intermediate_native(logn, f, g, depth, tmp_u32, tmp_fxr) {
            return false;
        }
    }
    if !solve_ntru_depth0_native(logn, f, g, tmp_u32, tmp_fxr) {
        return false;
    }

    for &v in &tmp_u32[..(2 * n)] {
        let z = v as i32;
        if !(-127..=127).contains(&z) {
            return false;
        }
    }

    for i in 0..n {
        big_f[i] = (tmp_u32[i] as i32) as i8;
        big_g[i] = (tmp_u32[i + n] as i32) as i8;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn keygen_inner_native(
    logn: u32,
    seed: &[u8; 32],
    sign_key: &mut [u8],
    vrfy_key: &mut [u8],
    tmp_i8: &mut [i8],
    tmp_u16: &mut [u16],
    tmp_u32: &mut [u32],
    tmp_fxr: &mut [u64],
) {
    assert!((2..=10).contains(&logn));
    assert!(sign_key.len() == sign_key_size(logn));
    assert!(vrfy_key.len() == vrfy_key_size(logn));

    let n = 1usize << logn;
    let (f, tmp_i8) = tmp_i8.split_at_mut(n);
    let (g, tmp_i8) = tmp_i8.split_at_mut(n);
    let (big_f, tmp_i8) = tmp_i8.split_at_mut(n);
    let (big_g, _) = tmp_i8.split_at_mut(n);
    let (h, t16) = tmp_u16.split_at_mut(n);

    let mut rng = <shake::SHAKE256_PRNG as PRNG>::new(seed);
    loop {
        gauss::sample_f(logn, &mut rng, f);
        if !dispatch(MqInvertibleOp {
            logn,
            f,
            tmp: t16,
        }) {
            continue;
        }
        gauss::sample_f(logn, &mut rng, g);
        let mut sn = 0i32;
        for i in 0..n {
            let xf = f[i] as i32;
            let xg = g[i] as i32;
            sn += xf * xf + xg * xg;
        }
        if sn >= 16823 {
            continue;
        }
        if !check_ortho_norm_native(logn, f, g, tmp_fxr) {
            continue;
        }
        if solve_ntru_native(logn, f, g, big_f, big_g, tmp_u32, tmp_fxr) {
            break;
        }
    }

    mq::mqpoly_div_small_nttx(logn, f, g, h, t16);

    vrfy_key[0] = logn as u8;
    let j = 1 + codec::modq_encode(h, &mut vrfy_key[1..]);
    assert!(j == vrfy_key.len());

    sign_key[0] = 0x50 + (logn as u8);
    let nbits_fg = match logn {
        2..=5 => 8,
        6..=7 => 7,
        8..=9 => 6,
        _ => 5,
    };
    let j = 1 + codec::trim_i8_encode(f, nbits_fg, &mut sign_key[1..]);
    let j = j + codec::trim_i8_encode(g, nbits_fg, &mut sign_key[j..]);
    let j = j + codec::trim_i8_encode(big_f, 8, &mut sign_key[j..]);
    sign_key[j..].copy_from_slice(&hashed_vrfykey_from_vrfykey(vrfy_key));
}
