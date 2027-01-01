//! Integer-only FN-DSA key generation.
//!
//! The NTRU solver uses transforms over 31-bit primes for exact products and a 32.32 fixed-point
//! FFT for reduction. Candidate sampling and rejection order must agree with the scalar generator
//! so a seed expands to the same key on every backend.

use super::{
    Buffer,
    fxp::{vect_fft, vect_ifft, vect_mul_fft, vect_mul_realconst, vect_mul_selfadj_fft},
    mp31::{mp_add_vec, mp_div_vec, mp_intt, mp_mmul_vec, mp_ntt, mp_rev_powers, mp_sub_vec},
    mq::mqpoly_small_is_invertible,
    zint31::{zint_mod_small_signed_many, zint_poly_sub_scaled, zint_rebuild_crt},
};
use crate::fn_dsa::{
    PRNG, codec, hashed_vrfykey_from_vrfykey,
    kgen::{
        KeyPairGenerator,
        fxp::FXR,
        gauss,
        mp31::{
            P0, PRIMES, mp_R, mp_Rx31, mp_add, mp_div, mp_hR, mp_half, mp_mmul, mp_norm, mp_set,
            mp_set_u, mp_sub, tbmask,
        },
        poly::{
            divrem31, mp_NTT, mp_iNTT, poly_max_bitlength, poly_mp_norm, poly_mp_set,
            poly_mp_set_small,
        },
        zint31::{zint_bezout, zint_mul_small, zint_sub_scaled},
    },
    mq,
    shake::SHAKE256_PRNG,
    sign_key_size, vrfy_key_size,
};
use commonware_cryptography::secret::WipeOnDrop;
use commonware_simd::{Operation, Simd, dispatch};
use zeroize::{Zeroize, optimization_barrier};

/// Modulus on the right of `f G - g F = q`.
const Q: u32 = 12289;

/// Number of 31-bit words per coefficient of `f`, `g` and the reduced solution at each depth.
const MOD_SMALL_BL: [usize; 11] = [1, 1, 2, 3, 4, 8, 14, 27, 53, 104, 207];

/// Number of 31-bit words per coefficient of the lifted solution before reduction.
const MOD_LARGE_BL: [usize; 10] = [1, 2, 3, 6, 11, 21, 40, 78, 155, 308];

/// First depth whose intermediate `f` and `g` are saved, indexed by the original log degree.
const MIN_SAVE_FG: [u32; 11] = [0, 0, 1, 2, 2, 2, 2, 2, 3, 3, 4];

/// Minimum log degree for subtracting scaled products in the transform domain below depth one.
const MIN_LOGN_FGNTT: u32 = 4;

/// Number of high words in each coefficient approximation during reduction.
const WORD_WIN: [usize; 10] = [1, 1, 2, 2, 2, 3, 3, 4, 5, 7];

/// Bits removed from the scale per reduction step, indexed by the original log degree.
const REDUCE_BITS: [u32; 11] = [10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 8];

/// Largest `U64_LANES` of any backend.
const MAX_U64_LANES: usize = 8;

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
            self.t1[i] = mp_sub(
                self.t1[i],
                mp_mmul(mf, self.t2[i], self.p, self.p0i),
                self.p,
            );
            i += 1;
        }
    }
}

/// Solves `f G - g F = q` pointwise in the transform domain. For nonzero `f[i]`,
/// `G[i] = (q + g[i] * F[i]) / f[i] mod p`.
struct SolveGOp<'a> {
    n: usize,
    g: &'a [u32],
    big_f: &'a [u32],
    f: &'a [u32],
    out: &'a mut [u32],
    p: u32,
    p0i: u32,
    r2: u32,
}

impl<S: Simd> Operation<S> for SolveGOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let (p, p0i, r2) = (self.p, self.p0i, self.r2);
        let lanes = S::U32_LANES;
        let vp = simd.u32_splat(p);
        let vp0i = simd.u32_splat(p0i);
        let vr2 = simd.u32_splat(r2);
        let vq = simd.u32_splat(Q);
        let mut i = 0;
        while i + lanes <= self.n {
            let mg = mp_mmul_vec(simd, simd.u32_load(&self.g[i..]), vr2, vp, vp0i);
            let num = mp_mmul_vec(simd, mg, simd.u32_load(&self.big_f[i..]), vp, vp0i);
            let num = mp_add_vec(simd, vq, num, vp);
            let q = mp_div_vec(simd, num, simd.u32_load(&self.f[i..]), vp);
            simd.u32_store(q, &mut self.out[i..]);
            i += lanes;
        }
        while i < self.n {
            let mg = mp_mmul(self.g[i], r2, p, p0i);
            self.out[i] = mp_div(
                mp_add(Q, mp_mmul(mg, self.big_f[i], p, p0i), p),
                self.f[i],
                p,
            );
            i += 1;
        }
    }
}

struct RevPowersOp<'a> {
    logn: u32,
    w: u32,
    x0: u32,
    p: u32,
    p0i: u32,
    out: &'a mut [u32],
}

impl<S: Simd> Operation<S> for RevPowersOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        mp_rev_powers(simd, self.logn, self.w, self.x0, self.p, self.p0i, self.out);
    }
}

/// Squares the primitive 2048-th root `g` down to a primitive `2^(logn + 1)`-th root.
#[inline(always)]
fn mp_root(logn: u32, mut g: u32, p: u32, p0i: u32) -> u32 {
    for _ in logn..10 {
        g = mp_mmul(g, g, p, p0i);
    }
    g
}

/// Builds the forward transform roots in bit-reversed order.
fn mkgm<S: Simd>(simd: S, logn: u32, g: u32, p: u32, p0i: u32, gm: &mut [u32]) {
    simd.execute(RevPowersOp {
        logn,
        w: mp_root(logn, g, p, p0i),
        x0: mp_R(p),
        p,
        p0i,
        out: gm,
    });
}

/// Builds the inverse transform roots in bit-reversed order.
fn mkigm<S: Simd>(simd: S, logn: u32, ig: u32, p: u32, p0i: u32, igm: &mut [u32]) {
    simd.execute(RevPowersOp {
        logn,
        w: mp_root(logn, ig, p, p0i),
        x0: mp_hR(p),
        p,
        p0i,
        out: igm,
    });
}

/// Builds both root tables for the same prime and degree.
#[allow(clippy::too_many_arguments)]
fn mkgmigm<S: Simd>(
    simd: S,
    logn: u32,
    g: u32,
    ig: u32,
    p: u32,
    p0i: u32,
    gm: &mut [u32],
    igm: &mut [u32],
) {
    mkgm(simd, logn, g, p, p0i, gm);
    mkigm(simd, logn, ig, p, p0i, igm);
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
fn run_mp_ntt<S: Simd>(simd: S, logn: u32, a: &mut [u32], gm: &[u32], p: u32, p0i: u32) {
    if logn >= 6 {
        simd.execute(MpNttOp {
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
fn run_mp_intt<S: Simd>(simd: S, logn: u32, a: &mut [u32], igm: &[u32], p: u32, p0i: u32) {
    if logn >= 6 {
        simd.execute(MpInttOp {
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
fn fxp_fft<S: Simd>(simd: S, logn: u32, f: &mut [u64]) {
    simd.execute(FxpFftOp { logn, f });
}

#[inline(always)]
fn fxp_ifft<S: Simd>(simd: S, logn: u32, f: &mut [u64]) {
    simd.execute(FxpIfftOp { logn, f });
}

#[inline(always)]
fn fxp_fft_mul_ifft<S: Simd>(simd: S, logn: u32, a: &mut [u64], b: &[u64]) {
    simd.execute(FxpFftMulIfftOp { logn, a, b });
}

pub(super) struct KeygenOp<'a> {
    pub(super) logn: u32,
    pub(super) seed: &'a [u8; 32],
    pub(super) sign_key: &'a mut [u8],
    pub(super) vrfy_key: &'a mut [u8],
    pub(super) rng: &'a mut SHAKE256_PRNG,
    pub(super) tmp_i8: &'a mut [i8],
    pub(super) tmp_u16: &'a mut [u16],
    pub(super) tmp_u32: &'a mut [u32],
    pub(super) tmp_fxr: &'a mut [u64],
}

impl<S: Simd> Operation<S> for KeygenOp<'_> {
    type Output = ();

    fn portable(self, simd: S) {
        keygen_inner(
            simd,
            self.logn,
            self.seed,
            self.sign_key,
            self.vrfy_key,
            self.rng,
            self.tmp_i8,
            self.tmp_u16,
            self.tmp_u32,
            self.tmp_fxr,
        );
    }
}

macro_rules! kgen_impl {
    ($typename:ident, $logn:literal) => {
        /// Working values of a key generation, with those of rejected attempts. They are blank
        /// before and after it.
        #[cfg_attr(test, derive(PartialEq))]
        pub struct $typename {
            rng: SHAKE256_PRNG,
            tmp_i8: [i8; 4 * (1 << $logn)],
            tmp_u16: [u16; 2 * (1 << $logn)],
            tmp_u32: [u32; 5 * (1 << $logn)],
            tmp_fxr: [u64; 5 * (1 << ($logn - 1))],
        }

        impl $typename {
            fn blank() -> Self {
                Self {
                    rng: SHAKE256_PRNG::blank(),
                    tmp_i8: [0i8; 4 * (1 << $logn)],
                    tmp_u16: [0u16; 2 * (1 << $logn)],
                    tmp_u32: [0u32; 5 * (1 << $logn)],
                    tmp_fxr: [0u64; 5 * (1 << ($logn - 1))],
                }
            }
        }

        impl Default for $typename {
            fn default() -> Self {
                Self::blank()
            }
        }

        impl Zeroize for $typename {
            fn zeroize(&mut self) {
                *self = Self::blank();
                optimization_barrier(self);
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
                let mut scratch = WipeOnDrop::new(self);
                let scratch = &mut *scratch;
                dispatch(KeygenOp {
                    logn,
                    seed,
                    sign_key,
                    vrfy_key,
                    rng: &mut scratch.rng,
                    tmp_i8: &mut scratch.tmp_i8,
                    tmp_u16: &mut scratch.tmp_u16,
                    tmp_u32: &mut scratch.tmp_u32,
                    tmp_fxr: &mut scratch.tmp_fxr,
                });
            }
        }
    };
}

kgen_impl!(KeyPairGenerator512, 9);
kgen_impl!(KeyPairGenerator1024, 10);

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

/// Produces one quotient bit for [`fxr_div_vec`]. If `num >= y`, subtract `y` and append a one to
/// `q`. Otherwise append a zero. Double the remainder for the next bit.
#[inline(always)]
fn fxr_div_step<S: Simd>(simd: S, q: S::U64, num: S::U64, y: S::U64) -> (S::U64, S::U64) {
    let b = simd.u64_xor(simd.u64_shr::<63>(simd.u64_sub(num, y)), simd.u64_splat(1));
    let q = simd.u64_or(simd.u64_shl::<1>(q), b);
    let num = simd.u64_sub(num, simd.u64_and(y, simd.u64_sub(simd.u64_splat(0), b)));
    (q, simd.u64_shl::<1>(num))
}

/// Computes the rounded 32.32 quotient in each lane. Restoring division consumes the high bits
/// first, feeding the low 31 bits of `|x|` into the remainder as it shifts.
#[inline(always)]
fn fxr_div_vec<S: Simd>(simd: S, x: S::U64, y: S::U64) -> S::U64 {
    let zero = simd.u64_splat(0);
    let one = simd.u64_splat(1);
    let sx = simd.u64_sub(zero, simd.u64_shr::<63>(x));
    let x = simd.u64_sub(simd.u64_xor(x, sx), sx);
    let sy = simd.u64_sub(zero, simd.u64_shr::<63>(y));
    let y = simd.u64_sub(simd.u64_xor(y, sy), sy);

    // Generate the integer and fractional bits from the unsigned magnitudes.
    let mut q = zero;
    let mut num = simd.u64_shr::<31>(x);
    let mut feed = simd.u64_shl::<33>(x);
    for _ in 0..31 {
        (q, num) = fxr_div_step(simd, q, num, y);
        num = simd.u64_or(num, simd.u64_shr::<63>(feed));
        feed = simd.u64_shl::<1>(feed);
    }
    for _ in 0..33 {
        (q, num) = fxr_div_step(simd, q, num, y);
    }

    // Round from the doubled remainder before restoring the sign.
    let b = simd.u64_xor(simd.u64_shr::<63>(simd.u64_sub(num, y)), one);
    let q = simd.u64_add(q, b);
    let s = simd.u64_xor(sx, sy);
    simd.u64_sub(simd.u64_xor(q, s), s)
}

/// Selects [`fxr_div_vec`] for four or more independent quotients per vector. Each quotient has a
/// serial dependency across all 64 bits.
#[inline(always)]
const fn fxr_div_vectorized<S: Simd>() -> bool {
    S::U64_LANES >= 4
}

/// `d[i] = 2^e / (|a_i|^2 + |b_i|^2)` for the `n/2` FFT points of `a` and `b`.
struct InvNormOp<'a> {
    logn: u32,
    d: &'a mut [u64],
    a: &'a [u64],
    b: &'a [u64],
    e: u32,
}

impl<S: Simd> Operation<S> for InvNormOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let hn = 1usize << (self.logn - 1);
        let (a, b, d) = (self.a, self.b, &mut self.d[..hn]);
        let r = FXR::from_i32(1i32 << self.e);
        for (i, di) in d.iter_mut().enumerate() {
            let z1 = FXR(a[i]).sqr() + FXR(a[i + hn]).sqr();
            let z2 = FXR(b[i]).sqr() + FXR(b[i + hn]).sqr();
            *di = (z1 + z2).0;
        }
        let lanes = S::U64_LANES;
        let vr = simd.u64_splat(r.0);
        let mut i = 0;
        while fxr_div_vectorized::<S>() && i + lanes <= hn {
            let q = fxr_div_vec(simd, vr, simd.u64_load(&d[i..]));
            simd.u64_store(q, &mut d[i..]);
            i += lanes;
        }
        for di in &mut d[i..] {
            *di = (r / FXR(*di)).0;
        }
    }
}

/// `a <- 2^e / a` for the `n/2` complex FFT points of `a`.
struct InvMul2eOp<'a> {
    logn: u32,
    a: &'a mut [u64],
    e: u32,
}

impl<S: Simd> Operation<S> for InvMul2eOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let hn = 1usize << (self.logn - 1);
        let e = self.e;
        let (lo, hi) = self.a[..2 * hn].split_at_mut(hn);
        let lanes = S::U64_LANES;
        let mut i = 0;
        if fxr_div_vectorized::<S>() && lanes <= hn {
            i = inv_mul2e_lanes(simd, lo, hi, e, &mut Buffer::blank());
        }
        for (x, y) in lo[i..].iter_mut().zip(&mut hi[i..]) {
            let re = FXR(*x);
            let im = -FXR(*y);
            let z = re.sqr() + FXR(*y).sqr();
            *x = (re.mul2e(e) / z).0;
            *y = (im.mul2e(e) / z).0;
        }
    }
}

/// Vector part of [InvMul2eOp]. Returns the number of points that it wrote.
#[inline(always)]
fn inv_mul2e_lanes<S: Simd>(
    simd: S,
    lo: &mut [u64],
    hi: &mut [u64],
    e: u32,
    buffer: &mut Buffer<[u64; MAX_U64_LANES], 3>,
) -> usize {
    const { assert!(S::U64_LANES <= MAX_U64_LANES) };
    let mut buffer = WipeOnDrop::new(buffer);
    let [re, im, z] = &mut buffer.0;
    let lanes = S::U64_LANES;
    let mut i = 0;
    while i + lanes <= lo.len() {
        for l in 0..lanes {
            let (x, y) = (FXR(lo[i + l]), FXR(hi[i + l]));
            re[l] = x.mul2e(e).0;
            im[l] = (-y).mul2e(e).0;
            z[l] = (x.sqr() + y.sqr()).0;
        }
        let vz = simd.u64_load(z);
        let qre = fxr_div_vec(simd, simd.u64_load(re), vz);
        let qim = fxr_div_vec(simd, simd.u64_load(im), vz);
        simd.u64_store(qre, &mut lo[i..]);
        simd.u64_store(qim, &mut hi[i..]);
        i += lanes;
    }
    i
}

/// `a <- a / b` for the `n/2` complex FFT points of `a`, where `b` is self-adjoint.
struct DivSelfadjOp<'a> {
    logn: u32,
    a: &'a mut [u64],
    b: &'a [u64],
}

impl<S: Simd> Operation<S> for DivSelfadjOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let hn = 1usize << (self.logn - 1);
        let (lo, hi) = self.a[..2 * hn].split_at_mut(hn);
        let b = &self.b[..hn];
        let lanes = S::U64_LANES;
        let mut i = 0;
        while fxr_div_vectorized::<S>() && i + lanes <= hn {
            let c = simd.u64_load(&b[i..]);
            let qre = fxr_div_vec(simd, simd.u64_load(&lo[i..]), c);
            let qim = fxr_div_vec(simd, simd.u64_load(&hi[i..]), c);
            simd.u64_store(qre, &mut lo[i..]);
            simd.u64_store(qim, &mut hi[i..]);
            i += lanes;
        }
        for ((x, y), &c) in lo[i..].iter_mut().zip(&mut hi[i..]).zip(&b[i..]) {
            let c = FXR(c);
            *x = (FXR(*x) / c).0;
            *y = (FXR(*y) / c).0;
        }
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

fn check_ortho_norm<S: Simd>(simd: S, logn: u32, f: &[i8], g: &[i8], tmp: &mut [u64]) -> bool {
    let n = 1usize << logn;
    let (fx, tmp) = tmp.split_at_mut(n);
    let (gx, rt3) = tmp.split_at_mut(n);
    vect_to_fxr_u64(logn, fx, f);
    vect_to_fxr_u64(logn, gx, g);
    fxp_fft(simd, logn, fx);
    fxp_fft(simd, logn, gx);
    simd.execute(InvNormOp {
        logn,
        d: rt3,
        a: fx,
        b: gx,
        e: 0,
    });
    vect_adj_fft_u64(logn, fx);
    vect_adj_fft_u64(logn, gx);
    simd.execute(FxpOrthoFinishOp { logn, fx, gx, rt3 });
    let mut sn = FXR::ZERO;
    for i in 0..n {
        sn += FXR(fx[i]).sqr() + FXR(gx[i]).sqr();
    }
    sn < FXR::from_u64_scaled32(72107278641426)
}

#[allow(clippy::too_many_arguments)]
fn poly_sub_scaled_ntt<S: Simd>(
    simd: S,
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
        mkgmigm(simd, logn, prime.g, prime.ig, p, p0i, gm, igm);
        for j in 0..n {
            t1[j] = mp_set(k[j] as i32, p);
        }
        run_mp_ntt(simd, logn, t1, gm, p, p0i);
        let fs = &f[(i << logn)..];
        let ff = &mut fk[(i << logn)..];
        if logn >= 5 {
            simd.execute(MpPointwiseMulOp {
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
        run_mp_intt(simd, logn, ff, igm, p, p0i);
    }

    zint_rebuild_crt(simd, fk, tlen, n, 1, true, t1);

    let (sch, scl) = divrem31(sc);
    for i in 0..n {
        zint_sub_scaled(&mut big_f[i..], flen_out, &fk[i..], tlen, n, sch, scl);
    }
}

#[allow(clippy::too_many_arguments)]
fn poly_sub_kf_scaled_depth1<S: Simd>(
    simd: S,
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
        mkgm(simd, logn, prime.g, p, p0i, gm);

        let mut scv = mp_mmul(1u32 << (sc & 31), r2, p, p0i);
        for _ in 0..(sc >> 5) {
            scv = mp_mmul(scv, r2, p, p0i);
        }
        for dst in &mut k[..n] {
            let x = mp_set(*dst as i32, p);
            *dst = mp_mmul(scv, x, p, p0i);
        }
        run_mp_ntt(simd, logn, k, gm, p, p0i);

        let fu = &mut big_f[(i << logn)..];
        run_mp_ntt(simd, logn, fu, gm, p, p0i);

        for j in 0..n {
            t1[j] = mp_set(f[j << 1] as i32, p);
            t2[j] = mp_set(f[(j << 1) + 1] as i32, p);
        }
        run_mp_ntt(simd, logn, t1, gm, p, p0i);
        run_mp_ntt(simd, logn, t2, gm, p, p0i);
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

        mkigm(simd, logn, prime.ig, p, p0i, t1);
        run_mp_intt(simd, logn, fu, t1, p, p0i);

        if (i + 1) < fg_len {
            run_mp_intt(simd, logn, k, t1, p, p0i);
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

fn make_fg_depth0<S: Simd>(simd: S, logn: u32, f: &[i8], g: &[i8], tmp: &mut [u32]) {
    let n = 1usize << logn;
    let p = P0.p;
    let p0i = P0.p0i;
    let (ft, tmp) = tmp.split_at_mut(n);
    let (gt, tmp) = tmp.split_at_mut(n);
    let (gm, _) = tmp.split_at_mut(n);
    poly_mp_set_small(logn, f, p, ft);
    poly_mp_set_small(logn, g, p, gt);
    mkgm(simd, logn, P0.g, p, p0i, gm);
    run_mp_ntt(simd, logn, ft, gm, p, p0i);
    run_mp_ntt(simd, logn, gt, gm, p, p0i);
}

fn make_fg_step<S: Simd>(simd: S, logn_top: u32, depth: u32, work: &mut [u32]) {
    let logn = logn_top - depth;
    let n = 1usize << logn;
    let hn = n >> 1;
    let slen = MOD_SMALL_BL[depth as usize];
    let tlen = MOD_SMALL_BL[(depth + 1) as usize];

    // Reserve the front of the buffer for the reduced pair at half the degree.
    let data = work;
    data.copy_within(0..(2 * n * slen), 2 * hn * tlen);
    let (fd, data) = data.split_at_mut(hn * tlen);
    let (gd, data) = data.split_at_mut(hn * tlen);
    let (fgs, data) = data.split_at_mut(2 * n * slen);

    // Adjacent transform points correspond to opposite roots. Their product halves the degree.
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
            mkigm(simd, logn, prime.ig, p, p0i, igm);
            run_mp_intt(simd, logn, &mut fs[ks..], igm, p, p0i);
            run_mp_intt(simd, logn, &mut gs[ks..], igm, p, p0i);
        }
    }

    // Reconstruct coefficients only when the next level needs additional primes.
    if tlen > slen {
        zint_rebuild_crt(simd, fgs, slen, n, 2, true, data);

        let (fs, gs) = fgs.split_at_mut(n * slen);
        let (gm, data) = data.split_at_mut(n);
        let (t2, _) = data.split_at_mut(n);
        for (i, prime) in PRIMES.iter().enumerate().take(tlen).skip(slen) {
            let p = prime.p;
            let p0i = prime.p0i;
            let r2 = prime.R2;
            let rx = mp_Rx31(slen as u32, p, p0i, r2);
            mkgm(simd, logn, prime.g, p, p0i, gm);
            let kd = i * hn;

            zint_mod_small_signed_many(simd, fs, slen, n, p, p0i, r2, rx, t2);
            run_mp_ntt(simd, logn, t2, gm, p, p0i);
            for j in 0..hn {
                fd[kd + j] = mp_mmul(mp_mmul(t2[2 * j], t2[2 * j + 1], p, p0i), r2, p, p0i);
            }

            zint_mod_small_signed_many(simd, gs, slen, n, p, p0i, r2, rx, t2);
            run_mp_ntt(simd, logn, t2, gm, p, p0i);
            for j in 0..hn {
                gd[kd + j] = mp_mmul(mp_mmul(t2[2 * j], t2[2 * j + 1], p, p0i), r2, p, p0i);
            }
        }
    }
}

fn make_fg_intermediate<S: Simd>(
    simd: S,
    logn_top: u32,
    f: &[i8],
    g: &[i8],
    depth: u32,
    work: &mut [u32],
) {
    make_fg_depth0(simd, logn_top, f, g, work);
    for d in 0..depth {
        make_fg_step(simd, logn_top, d, work);
    }
}

fn make_fg_deepest<S: Simd>(simd: S, logn: u32, f: &[i8], g: &[i8], mut work: &mut [u32]) {
    make_fg_depth0(simd, logn, f, g, work);
    for d in 0..logn {
        make_fg_step(simd, logn, d, work);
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

fn solve_ntru_deepest<S: Simd>(simd: S, logn: u32, f: &[i8], g: &[i8], tmp: &mut [u32]) -> bool {
    let slen = MOD_SMALL_BL[logn as usize];
    make_fg_deepest(simd, logn, f, g, tmp);

    tmp.copy_within(0..(2 * slen), 2 * slen);
    let (fp_out, tmp) = tmp.split_at_mut(slen);
    let (gp_out, tmp) = tmp.split_at_mut(slen);
    let (fgp, t1) = tmp.split_at_mut(2 * slen);

    zint_rebuild_crt(simd, fgp, slen, 1, 2, false, t1);
    let (fp, gp) = fgp.split_at_mut(slen);

    // A Bezout relation for the two resultants gives a solution after scaling by q.
    if zint_bezout(gp_out, fp_out, fp, gp, t1) != 0xFFFFFFFF {
        return false;
    }
    if zint_mul_small(fp_out, Q) != 0 {
        return false;
    }
    true
}

fn solve_ntru_intermediate<S: Simd>(
    simd: S,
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

    // Reload this level if the descent saved it. Recompute shallower levels from the original key.
    let min_sav = MIN_SAVE_FG[logn_top as usize];
    if depth < min_sav {
        make_fg_intermediate(simd, logn_top, f, g, depth, &mut tmp_u32[(tlen * hn)..]);
    } else {
        let mut sav_off = tmp_u32.len();
        for d in min_sav..=depth {
            sav_off -= MOD_SMALL_BL[d as usize] << (logn_top + 1 - d);
        }
        tmp_u32.copy_within(sav_off..(sav_off + 2 * slen * n), tlen * hn);
    }

    // Move the deeper solution past f and g before expanding it into residues.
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
            zint_mod_small_signed_many(simd, big_fd, tlen, hn, p, p0i, r2, rx, &mut big_ft[kt..]);
        }
    }

    // Lift F at the paired roots for each prime. Once all original residues are consumed, the
    // coefficient form supplies the remaining primes.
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

                mkgmigm(simd, logn, prime.g, prime.ig, p, p0i, gm, igm);
                if i < slen {
                    gx.copy_from_slice(&gt[(i * n)..((i + 1) * n)]);
                    run_mp_intt(simd, logn, &mut ft[(i * n)..((i + 1) * n)], igm, p, p0i);
                    run_mp_intt(simd, logn, &mut gt[(i * n)..((i + 1) * n)], igm, p, p0i);
                } else {
                    let rx = mp_Rx31(slen as u32, p, p0i, r2);
                    zint_mod_small_signed_many(simd, gt, slen, n, p, p0i, r2, rx, gx);
                    run_mp_ntt(simd, logn, gx, gm, p, p0i);
                }

                let kt = i * n + hn;
                run_mp_ntt(simd, logn - 1, &mut big_ft[kt..(kt + hn)], gm, p, p0i);

                let kt = i * n;
                for j in 0..hn {
                    let ga = gx[2 * j];
                    let gb = gx[2 * j + 1];
                    let mfp = mp_mmul(big_ft[kt + hn + j], r2, p, p0i);
                    big_ft[kt + 2 * j] = mp_mmul(gb, mfp, p, p0i);
                    big_ft[kt + 2 * j + 1] = mp_mmul(ga, mfp, p, p0i);
                }
                run_mp_intt(simd, logn, &mut big_ft[kt..(kt + n)], igm, p, p0i);
            }

            if (i + 1) == slen {
                zint_rebuild_crt(simd, fgt, slen, n, 2, true, work);
            }
        }

        debug_assert!(slen < llen);
        zint_rebuild_crt(simd, big_ft, llen, n, 1, true, work);
    }

    // Use the high words of f to approximate its inverse at the precision needed for reduction.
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
        fxp_fft(simd, logn, rt3);
        simd.execute(InvMul2eOp {
            logn,
            a: rt3,
            e: scale_t,
        });
    }

    {
        let (big_ft, work) = tmp_u32.split_at_mut(llen * n);
        let (ft, work) = work.split_at_mut(slen_adj * n);
        let (k, t2) = work.split_at_mut(n);

        let (rt3, work) = tmp_fxr.split_at_mut(n);
        let (rt1, _) = work.split_at_mut(n);

        // Reuse the transforms of f across all reductions at this depth.
        if use_sub_ntt {
            let (gm, tn) = t2.split_at_mut(n);
            for (i, prime) in PRIMES.iter().enumerate().take(slen_adj) {
                let p = prime.p;
                let p0i = prime.p0i;
                let r2 = prime.R2;
                let rx = mp_Rx31(slen as u32, p, p0i, r2);
                mkgm(simd, logn, prime.g, p, p0i, gm);
                zint_mod_small_signed_many(
                    simd,
                    ft,
                    slen,
                    n,
                    p,
                    p0i,
                    r2,
                    rx,
                    &mut tn[(i << logn)..],
                );
                run_mp_ntt(simd, logn, &mut tn[(i << logn)..], gm, p, p0i);
            }
            ft.copy_from_slice(&tn[..(slen_adj * n)]);
        }

        // Subtract scaled multiples of f until F fits the target word length.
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

            fxp_fft_mul_ifft(simd, logn, rt1, rt3);

            for i in 0..n {
                k[i] = FXR(rt1[i]).round() as u32;
            }

            let scale_k = scale_big_fg - scale_fg;
            if depth == 1 {
                poly_sub_kf_scaled_depth1(simd, logn_top, big_ft, fg_len, k, scale_k, f, t2);
            } else if use_sub_ntt {
                poly_sub_scaled_ntt(simd, logn, big_ft, fg_len, ft, slen, k, scale_k, t2);
            } else {
                zint_poly_sub_scaled(simd, logn, big_ft, fg_len, ft, slen, k, scale_k);
            }

            if scale_big_fg <= scale_fg {
                break;
            }
            if scale_big_fg <= (scale_fg + reduce_bits) {
                scale_big_fg = scale_fg;
            } else {
                scale_big_fg -= reduce_bits;
            }

            // Only discard a high word if it extends the sign of the retained coefficient.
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

fn solve_ntru_depth0<S: Simd>(
    simd: S,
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

    // Lift the half-degree solution with the values of g at opposite roots.
    mkgm(simd, logn, P0.g, p, p0i, t4);
    poly_mp_set(logn - 1, t1, p);
    run_mp_ntt(simd, logn - 1, t1, t4, p, p0i);
    t3[..hn].copy_from_slice(&t1[..hn]);

    poly_mp_set_small(logn, g, p, t2);
    run_mp_ntt(simd, logn, t2, t4, p, p0i);
    for i in 0..hn {
        let ga = t2[i << 1];
        let gb = t2[(i << 1) + 1];
        let mf = mp_mmul(t3[i], r2, p, p0i);
        t1[i << 1] = mp_mmul(gb, mf, p, p0i);
        t1[(i << 1) + 1] = mp_mmul(ga, mf, p, p0i);
    }

    // Every transformed coefficient of f must be invertible to recover G at this prime.
    poly_mp_set_small(logn, f, p, t3);
    run_mp_ntt(simd, logn, t3, t4, p, p0i);
    for &v in &t3[..n] {
        if v == 0 {
            return false;
        }
    }

    simd.execute(SolveGOp {
        n,
        g: t2,
        big_f: t1,
        f: t3,
        out: t5,
        p,
        p0i,
        r2,
    });

    // Pair conjugate points to form the numerator and real denominator of the reduction quotient.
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
        let t_big_g0 = t5[i];
        let t_big_g1 = t5[n - 1 - i];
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

    mkigm(simd, logn, PRIMES[0].ig, p, p0i, t4);
    run_mp_intt(simd, logn, t2, t4, p, p0i);
    run_mp_intt(simd, logn, t3, t4, p, p0i);
    for i in 0..n {
        t2[i] = mp_norm(t2[i], p) as u32;
        t3[i] = mp_norm(t3[i], p) as u32;
    }

    /// Scale both inputs by 2^-10 in 32.32 format. The common factor cancels in their quotient.
    const SCALE: u32 = 32 - 10;

    for i in 0..n {
        let x = ((t3[i] as i32) as i64) << SCALE;
        tmp_fxr[i] = x as u64;
    }
    fxp_fft(simd, logn, tmp_fxr);
    let (rt5, rt3) = tmp_fxr.split_at_mut(hn);
    for i in 0..n {
        let x = ((t2[i] as i32) as i64) << SCALE;
        rt3[i] = x as u64;
    }
    fxp_fft(simd, logn, rt3);
    simd.execute(DivSelfadjOp {
        logn,
        a: rt3,
        b: rt5,
    });
    fxp_ifft(simd, logn, rt3);
    for i in 0..n {
        t2[i] = mp_set(FXR(rt3[i]).round(), p);
    }

    // Apply the rounded quotient in the transform domain and solve again for G.
    mkgm(simd, logn, PRIMES[0].g, p, p0i, t5);
    poly_mp_set_small(logn, f, p, t3);
    poly_mp_set_small(logn, g, p, t4);
    run_mp_ntt(simd, logn, t2, t5, p, p0i);
    run_mp_ntt(simd, logn, t3, t5, p, p0i);
    run_mp_ntt(simd, logn, t4, t5, p, p0i);

    simd.execute(Depth0ReduceOp {
        n,
        t1,
        t2,
        t3,
        p,
        p0i,
        r2,
    });
    simd.execute(SolveGOp {
        n,
        g: t4,
        big_f: t1,
        f: t3,
        out: t2,
        p,
        p0i,
        r2,
    });

    mkigm(simd, logn, PRIMES[0].ig, p, p0i, t3);
    run_mp_intt(simd, logn, t1, t3, p, p0i);
    run_mp_intt(simd, logn, t2, t3, p, p0i);
    poly_mp_norm(logn, t1, p);
    poly_mp_norm(logn, t2, p);

    true
}

#[allow(clippy::too_many_arguments)]
fn solve_ntru<S: Simd>(
    simd: S,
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

    // Solve at degree one, then lift the solution back to the full degree.
    if !solve_ntru_deepest(simd, logn, f, g, tmp_u32) {
        return false;
    }
    for depth in (1..logn).rev() {
        if !solve_ntru_intermediate(simd, logn, f, g, depth, tmp_u32, tmp_fxr) {
            return false;
        }
    }
    if !solve_ntru_depth0(simd, logn, f, g, tmp_u32, tmp_fxr) {
        return false;
    }

    // Check all coefficients of F and G before narrowing either polynomial.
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
fn keygen_inner<S: Simd>(
    simd: S,
    logn: u32,
    seed: &[u8; 32],
    sign_key: &mut [u8],
    vrfy_key: &mut [u8],
    rng: &mut SHAKE256_PRNG,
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

    // Sample f first. A rejected f must consume no randomness for g.
    rng.seed(seed);
    loop {
        gauss::sample_f(logn, rng, f);
        if !simd.execute(MqInvertibleOp { logn, f, tmp: t16 }) {
            continue;
        }
        gauss::sample_f(logn, rng, g);
        let mut sn = 0i32;
        for i in 0..n {
            let xf = f[i] as i32;
            let xg = g[i] as i32;
            sn += xf * xf + xg * xg;
        }
        if sn >= 16823 {
            continue;
        }
        if !check_ortho_norm(simd, logn, f, g, tmp_fxr) {
            continue;
        }
        if solve_ntru(simd, logn, f, g, big_f, big_g, tmp_u32, tmp_fxr) {
            break;
        }
    }

    // Encode the public polynomial h = g / f in transform order.
    mq::mqpoly_div_small_nttx(logn, f, g, h, t16);

    vrfy_key[0] = logn as u8;
    let j = 1 + codec::modq_encode(h, &mut vrfy_key[1..]);
    assert!(j == vrfy_key.len());

    // The private encoding includes f, g, F and the public key hash. Decoding recovers G.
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

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::check_consistent;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// Mix extreme values into a sample of moderate fixed-point FFT inputs.
    fn fxr_values(seed: u64) -> [u64; 1024] {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut out = [0u64; 1024];
        for v in &mut out {
            let r = xorshift(&mut state);
            *v = match r >> 60 {
                0 => 0,
                1 => 1 << 63,
                2 => r,
                _ => ((r as i64) >> (20 + (r & 15))) as u64,
            };
        }
        out
    }

    struct FxrDivOp {
        logn: u32,
        a: [u64; 1024],
        b: [u64; 1024],
        e: u32,
    }

    impl<S: Simd> Operation<S> for FxrDivOp {
        type Output = ([u64; 512], [u64; 1024], [u64; 1024]);

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let mut norm = [0u64; 512];
            simd.execute(InvNormOp {
                logn: self.logn,
                d: &mut norm,
                a: &self.a,
                b: &self.b,
                e: self.e,
            });
            let mut inv = self.a;
            simd.execute(InvMul2eOp {
                logn: self.logn,
                a: &mut inv,
                e: self.e,
            });
            let mut quo = self.a;
            simd.execute(DivSelfadjOp {
                logn: self.logn,
                a: &mut quo,
                b: &self.b,
            });
            (norm, inv, quo)
        }
    }

    /// Fixed-point division must agree with scalar rounding for the inverse norm, inverse and
    /// quotient.
    #[test]
    fn fxr_division_matches_scalar_across_profiles() {
        // Vary the transform size and power-of-two scale independently.
        for logn in 1..=10u32 {
            let hn = 1usize << (logn - 1);
            for e in [0u32, 5, 14] {
                let a = fxr_values(u64::from(logn * 100 + e));
                let b = fxr_values(u64::from(logn * 100 + e + 7));
                let op = || FxrDivOp { logn, a, b, e };
                check_consistent(op);
                let (norm, inv, quo) = dispatch(op());

                // Compute the scaled inverse norm from both complex inputs.
                let r = FXR::from_i32(1i32 << e);
                for i in 0..hn {
                    let z1 = FXR(a[i]).sqr() + FXR(a[i + hn]).sqr();
                    let z2 = FXR(b[i]).sqr() + FXR(b[i + hn]).sqr();
                    assert_eq!(
                        norm[i],
                        (r / (z1 + z2)).0,
                        "the inverse norm must match scalar division at logn={logn}, index {i}"
                    );

                    // The inverse uses the conjugate divided by the squared magnitude.
                    let re = FXR(a[i]);
                    let im = -FXR(a[i + hn]);
                    let z = re.sqr() + FXR(a[i + hn]).sqr();
                    assert_eq!(
                        inv[i],
                        (re.mul2e(e) / z).0,
                        "the real part of the inverse must match scalar division at logn={logn}, index {i}"
                    );
                    assert_eq!(
                        inv[i + hn],
                        (im.mul2e(e) / z).0,
                        "the imaginary part of the inverse must match scalar division at logn={logn}, index {i}"
                    );

                    // Check both components of the quotient against the same real divisor.
                    let c = FXR(b[i]);
                    assert_eq!(
                        quo[i],
                        (FXR(a[i]) / c).0,
                        "the real part of the quotient must match scalar division at logn={logn}, index {i}"
                    );
                    assert_eq!(
                        quo[i + hn],
                        (FXR(a[i + hn]) / c).0,
                        "the imaginary part of the quotient must match scalar division at logn={logn}, index {i}"
                    );
                }
            }
        }
    }

    struct SolveGTestOp {
        n: usize,
        g: [u32; 1024],
        big_f: [u32; 1024],
        f: [u32; 1024],
    }

    impl<S: Simd> Operation<S> for SolveGTestOp {
        type Output = [u32; 1024];

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let mut out = [0u32; 1024];
            simd.execute(SolveGOp {
                n: self.n,
                g: &self.g,
                big_f: &self.big_f,
                f: &self.f,
                out: &mut out,
                p: P0.p,
                p0i: P0.p0i,
                r2: P0.R2,
            });
            out
        }
    }

    /// Recover `G` as in scalar modular division, including zero divisors and short final groups.
    #[test]
    fn solve_g_matches_scalar_across_profiles() {
        // Include partial vectors and divisors of zero, one, and minus one.
        let p = P0.p;
        let mut state = 0x0123_4567_89AB_CDEFu64;
        for n in [1usize, 2, 4, 5, 8, 16, 33, 512, 1024] {
            let mut g = [0u32; 1024];
            let mut big_f = [0u32; 1024];
            let mut f = [0u32; 1024];
            for i in 0..n {
                g[i] = (xorshift(&mut state) % u64::from(p)) as u32;
                big_f[i] = (xorshift(&mut state) % u64::from(p)) as u32;
                f[i] = match xorshift(&mut state) % 8 {
                    0 => 0,
                    1 => 1,
                    2 => p - 1,
                    r => ((r * 0x1234_5679 + i as u64) % u64::from(p)) as u32,
                };
            }

            // Recompute each coefficient of G as (q + gF) / f modulo the first prime.
            let op = || SolveGTestOp { n, g, big_f, f };
            check_consistent(op);
            let out = dispatch(op());
            for i in 0..n {
                let mg = mp_mmul(g[i], P0.R2, p, P0.p0i);
                let want = mp_div(mp_add(Q, mp_mmul(mg, big_f[i], p, P0.p0i), p), f[i], p);
                assert_eq!(
                    out[i], want,
                    "G must match scalar division for n={n}, index {i}"
                );
            }
        }
    }

    /// Runs the inversion that keeps secret lanes in memory.
    struct InvLanes;

    impl<S: Simd> Operation<S> for InvLanes {
        type Output = ();

        fn portable(self, simd: S) {
            let mut lanes = Buffer::blank();
            let (lo, hi) = (&mut [5u64 << 32; 64], &mut [7u64 << 32; 64]);
            assert_eq!(inv_mul2e_lanes(simd, lo, hi, 3, &mut lanes), 64);
            assert!(lanes == Buffer::blank());
        }
    }

    #[test]
    fn inversion_wipes_its_lanes() {
        check_consistent(|| InvLanes);
        dispatch(InvLanes);
    }

    /// The working values must be blank after a key and after a panic.
    #[test]
    fn generator_wipes_its_working_values() {
        macro_rules! check {
            ($generator:ident, $logn:literal) => {
                // A short key makes the generator panic before it overwrites the old values.
                for missing in [0, 1] {
                    let mut generator = $generator::blank();
                    generator.rng.seed(b"old");
                    generator.tmp_i8[0] = 1;
                    assert!(generator != $generator::blank());

                    let mut sign_key = vec![0u8; sign_key_size($logn) - missing];
                    let mut vrfy_key = vec![0u8; vrfy_key_size($logn)];
                    let result = catch_unwind(AssertUnwindSafe(|| {
                        generator.keygen($logn, &[7; 32], &mut sign_key, &mut vrfy_key);
                    }));
                    assert_eq!(result.is_err(), missing == 1);
                    assert!(generator == $generator::blank());
                }
            };
        }
        check!(KeyPairGenerator512, 9);
        check!(KeyPairGenerator1024, 10);
    }
}
