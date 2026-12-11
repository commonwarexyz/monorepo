//! Native `commonware-simd` FN-DSA signing keys using integer-only `FLR` SIMD.
//!
//! Each polynomial step for `logn >= 4` is structured as a small, self-contained `Operation`
//! with `#[inline(always)]` helpers. Small tree levels (`logn <= 3`) execute directly in scalar
//! `FLR` where vector width exceeds the butterfly span.

use super::sign_poly::{
    fft, ifft, poly_add, poly_ldl_fft, poly_merge_fft, poly_mul_fft, poly_muladj_fft,
    poly_mulconst, poly_mulownadj_fft, poly_neg, poly_set_small, poly_split_fft,
    poly_split_selfadj_fft, poly_sub,
};
use crate::fn_dsa::{
    DomainContext, HashIdentifier, PRNG, codec, compute_mu, hash_to_point, mq,
    shake::{SHAKE256, SHAKE256_PRNG},
    sign::{
        SigningKey,
        flr::FLR,
        poly::GM,
        sampler::{INV_SIGMA, Sampler},
    },
    sign_key_size, signature_size, vrfy_key_size,
};
use commonware_simd::{Operation, Simd, dispatch};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const INV_Q: FLR = FLR::scaled(6004310871091074, -66);

struct ComputeBasisOp<'a> {
    logn: u32,
    f: &'a [i8],
    g: &'a [i8],
    big_f: &'a [i8],
    big_g: &'a [i8],
    basis: &'a mut [u64],
}

impl<S: Simd> Operation<S> for ComputeBasisOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let n = 1usize << self.logn;
        let (b00, work) = self.basis.split_at_mut(n);
        let (b01, work) = work.split_at_mut(n);
        let (b10, work) = work.split_at_mut(n);
        let (b11, _) = work.split_at_mut(n);

        poly_set_small(self.logn, b01, self.f);
        poly_set_small(self.logn, b00, self.g);
        poly_set_small(self.logn, b11, self.big_f);
        poly_set_small(self.logn, b10, self.big_g);
        fft(simd, self.logn, b01);
        fft(simd, self.logn, b00);
        fft(simd, self.logn, b11);
        fft(simd, self.logn, b10);
        poly_neg(simd, self.logn, b01);
        poly_neg(simd, self.logn, b11);
    }
}

struct GramAndTargetOp<'a> {
    logn: u32,
    basis: &'a [u64],
    hm: &'a [u16],
    tmp_flr: &'a mut [u64],
}

impl<S: Simd> Operation<S> for GramAndTargetOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let n = 1usize << self.logn;
        {
            let (b00, work) = self.basis.split_at(n);
            let (b01, work) = work.split_at(n);
            let (b10, work) = work.split_at(n);
            let (b11, _) = work.split_at(n);

            let (g00, work) = self.tmp_flr.split_at_mut(n);
            let (g01, work) = work.split_at_mut(n);
            let (g11, work) = work.split_at_mut(n);
            let (t0, work) = work.split_at_mut(n);
            let (t1, _) = work.split_at_mut(n);

            g00.copy_from_slice(b00);
            poly_mulownadj_fft(simd, self.logn, g00);
            t0.copy_from_slice(b01);
            poly_mulownadj_fft(simd, self.logn, t0);
            poly_add(simd, self.logn, g00, t0);

            g01.copy_from_slice(b00);
            poly_muladj_fft(simd, self.logn, g01, b10);
            t0.copy_from_slice(b01);
            poly_muladj_fft(simd, self.logn, t0, b11);
            poly_add(simd, self.logn, g01, t0);

            g11.copy_from_slice(b10);
            poly_mulownadj_fft(simd, self.logn, g11);
            t0.copy_from_slice(b11);
            poly_mulownadj_fft(simd, self.logn, t0);
            poly_add(simd, self.logn, g11, t0);

            t0.copy_from_slice(b11);
            t1.copy_from_slice(b01);
        }

        {
            let (_, work) = self.tmp_flr.split_at_mut(3 * n);
            let (b11, work) = work.split_at_mut(n);
            let (b01, work) = work.split_at_mut(n);
            let (t0, work) = work.split_at_mut(n);
            let (t1, _) = work.split_at_mut(n);

            for (dst, &v) in t0[..n].iter_mut().zip(self.hm.iter()) {
                *dst = FLR::from_i32(i32::from(v)).0;
            }
            fft(simd, self.logn, t0);
            t1.copy_from_slice(t0);
            poly_mul_fft(simd, self.logn, t1, b01);
            poly_mulconst(simd, self.logn, t1, (-INV_Q).0);
            poly_mul_fft(simd, self.logn, t0, b11);
            poly_mulconst(simd, self.logn, t0, INV_Q.0);
        }
    }
}

struct FfsampLdlSplitOp<'a> {
    logn: u32,
    g00: &'a mut [u64],
    g01: &'a mut [u64],
    g11: &'a mut [u64],
    t1: &'a [u64],
    tmp: &'a mut [u64],
}

impl<S: Simd> Operation<S> for FfsampLdlSplitOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let n = 1usize << self.logn;
        let hn = n >> 1;

        poly_ldl_fft(simd, self.logn, self.g00, self.g01, self.g11);

        {
            let (w0, w1) = self.tmp.split_at_mut(hn);
            poly_split_selfadj_fft(simd, self.logn, w0, w1, self.g00);
            self.g00[..hn].copy_from_slice(&w0[..hn]);
            self.g00[hn..n].copy_from_slice(&w1[..hn]);
            poly_split_selfadj_fft(simd, self.logn, w0, w1, self.g11);
            self.g11[..hn].copy_from_slice(&w0[..hn]);
            self.g11[hn..n].copy_from_slice(&w1[..hn]);
        }
        self.tmp[..n].copy_from_slice(&self.g01[..n]);
        self.g01[..hn].copy_from_slice(&self.g00[..hn]);
        self.g01[hn..n].copy_from_slice(&self.g11[..hn]);

        let (_, rest) = self.tmp.split_at_mut(n);
        let (w0, rest) = rest.split_at_mut(hn);
        let (w1, _) = rest.split_at_mut(hn);
        poly_split_fft(simd, self.logn, w0, w1, self.t1);
    }
}

struct FfsampMidOp<'a> {
    logn: u32,
    t0: &'a mut [u64],
    t1: &'a mut [u64],
    tmp: &'a mut [u64],
}

impl<S: Simd> Operation<S> for FfsampMidOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let n = 1usize << self.logn;
        let hn = n >> 1;

        {
            let (_, rest) = self.tmp.split_at_mut(n);
            let (w0, rest) = rest.split_at_mut(hn);
            let (w1, rest) = rest.split_at_mut(hn);
            poly_merge_fft(simd, self.logn, rest, w0, w1);
        }

        {
            let (l10, rest) = self.tmp.split_at_mut(n);
            let (w, z1) = rest.split_at_mut(n);
            w[..n].copy_from_slice(&self.t1[..n]);
            poly_sub(simd, self.logn, w, z1);
            self.t1[..n].copy_from_slice(&z1[..n]);
            poly_mul_fft(simd, self.logn, l10, w);
            poly_add(simd, self.logn, self.t0, l10);
        }

        let (w0, rest) = self.tmp.split_at_mut(hn);
        let (w1, _) = rest.split_at_mut(hn);
        poly_split_fft(simd, self.logn, w0, w1, self.t0);
    }
}

struct FfsampMergeOp<'a> {
    logn: u32,
    t0: &'a mut [u64],
    tmp: &'a [u64],
}

impl<S: Simd> Operation<S> for FfsampMergeOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let hn = 1usize << (self.logn - 1);
        let w0 = &self.tmp[..hn];
        let w1 = &self.tmp[hn..(2 * hn)];
        poly_merge_fft(simd, self.logn, self.t0, w0, w1);
    }
}

struct LatticePointOp<'a> {
    logn: u32,
    tmp_flr: &'a mut [u64],
}

impl<S: Simd> Operation<S> for LatticePointOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let n = 1usize << self.logn;
        let (b00, work) = self.tmp_flr.split_at_mut(n);
        let (b01, work) = work.split_at_mut(n);
        let (b10, work) = work.split_at_mut(n);
        let (b11, work) = work.split_at_mut(n);
        let (t0, work) = work.split_at_mut(n);
        let (t1, work) = work.split_at_mut(n);
        let (tx, work) = work.split_at_mut(n);
        let (ty, _) = work.split_at_mut(n);

        tx.copy_from_slice(t0);
        ty.copy_from_slice(t1);
        poly_mul_fft(simd, self.logn, tx, b00);
        poly_mul_fft(simd, self.logn, ty, b10);
        poly_add(simd, self.logn, tx, ty);
        ty.copy_from_slice(t0);
        poly_mul_fft(simd, self.logn, ty, b01);
        t0.copy_from_slice(tx);
        poly_mul_fft(simd, self.logn, t1, b11);
        poly_add(simd, self.logn, t1, ty);
        ifft(simd, self.logn, t0);
        ifft(simd, self.logn, t1);
    }
}

/// Scalar LDL and split/merge helpers for small tree levels (`logn <= 3`).
#[inline(always)]
fn scalar_poly_ldl_fft(logn: u32, g00: &[u64], g01: &mut [u64], g11: &mut [u64]) {
    let hn = 1usize << (logn - 1);
    for i in 0..hn {
        let g00_re = FLR(g00[i]);
        let g01_re = FLR(g01[i]);
        let g01_im = FLR(g01[i + hn]);
        let g11_re = FLR(g11[i]);
        let inv = FLR::ONE / g00_re;
        let mu_re = g01_re * inv;
        let mu_im = g01_im * inv;
        let zo = mu_re * g01_re + mu_im * g01_im;
        g11[i] = (g11_re - zo).0;
        g01[i] = mu_re.0;
        g01[i + hn] = (-mu_im).0;
    }
}

#[inline(always)]
fn scalar_poly_split_selfadj_fft(logn: u32, f0: &mut [u64], f1: &mut [u64], f: &[u64]) {
    let hn = 1usize << (logn - 1);
    let qn = hn >> 1;
    for i in 0..qn {
        let a = FLR(f[2 * i]);
        let b = FLR(f[2 * i + 1]);
        f0[i] = (a + b).half().0;
        f0[i + qn] = 0;
        let t = (a - b).half();
        f1[i] = (t * GM[(i + hn) << 1]).0;
        f1[i + qn] = (t * -GM[((i + hn) << 1) + 1]).0;
    }
}

#[inline(always)]
fn scalar_poly_split_fft(logn: u32, f0: &mut [u64], f1: &mut [u64], f: &[u64]) {
    let hn = 1usize << (logn - 1);
    let qn = hn >> 1;
    for i in 0..qn {
        let a_re = FLR(f[2 * i]);
        let a_im = FLR(f[2 * i + hn]);
        let b_re = FLR(f[2 * i + 1]);
        let b_im = FLR(f[2 * i + 1 + hn]);
        f0[i] = (a_re + b_re).half().0;
        f0[i + qn] = (a_im + b_im).half().0;
        let d_re = a_re - b_re;
        let d_im = a_im - b_im;
        let s_re = GM[(i + hn) << 1];
        let s_im = -GM[((i + hn) << 1) + 1];
        f1[i] = (d_re * s_re - d_im * s_im).half().0;
        f1[i + qn] = (d_re * s_im + d_im * s_re).half().0;
    }
}

#[inline(always)]
fn scalar_poly_merge_fft(logn: u32, f: &mut [u64], f0: &[u64], f1: &[u64]) {
    let hn = 1usize << (logn - 1);
    let qn = hn >> 1;
    for i in 0..qn {
        let a_re = FLR(f0[i]);
        let a_im = FLR(f0[i + qn]);
        let f1_re = FLR(f1[i]);
        let f1_im = FLR(f1[i + qn]);
        let s_re = GM[2 * (hn + i)];
        let s_im = GM[2 * (hn + i) + 1];
        let b_re = f1_re * s_re - f1_im * s_im;
        let b_im = f1_re * s_im + f1_im * s_re;
        f[2 * i] = (a_re + b_re).0;
        f[2 * i + hn] = (a_im + b_im).0;
        f[2 * i + 1] = (a_re - b_re).0;
        f[2 * i + 1 + hn] = (a_im - b_im).0;
    }
}

/// Fast Fourier sampling dispatching tight SIMD `Operation`s at `logn >= 4` and running scalar
/// `FLR` directly at small levels `logn <= 3`.
#[allow(clippy::too_many_arguments)]
fn ffsamp_fft_native<P: PRNG>(
    samp: &mut Sampler<P>,
    root_logn: u32,
    logn: u32,
    t0: &mut [u64],
    t1: &mut [u64],
    g00: &mut [u64],
    g01: &mut [u64],
    g11: &mut [u64],
    tmp: &mut [u64],
) {
    if logn == 1 {
        let g00_re = FLR(g00[0]);
        let (g01_re, g01_im) = (FLR(g01[0]), FLR(g01[1]));
        let g11_re = FLR(g11[0]);
        let inv_g00_re = FLR::ONE / g00_re;
        let (mu_re, mu_im) = (g01_re * inv_g00_re, g01_im * inv_g00_re);
        let zo_re = mu_re * g01_re + mu_im * g01_im;
        let d00_re = g00_re;
        let l01_re = mu_re;
        let l01_im = -mu_im;
        let d11_re = g11_re - zo_re;

        let w0 = FLR(t1[0]);
        let w1 = FLR(t1[1]);
        let leaf = d11_re.sqrt() * INV_SIGMA[root_logn as usize];
        let y0 = FLR::from_i32(samp.next(w0, leaf));
        let y1 = FLR::from_i32(samp.next(w1, leaf));

        let (a_re, a_im) = (w0 - y0, w1 - y1);
        let b_re = a_re * l01_re - a_im * l01_im;
        let b_im = a_re * l01_im + a_im * l01_re;
        let (x0, x1) = (FLR(t0[0]) + b_re, FLR(t0[1]) + b_im);
        t1[0] = y0.0;
        t1[1] = y1.0;

        let leaf = d00_re.sqrt() * INV_SIGMA[root_logn as usize];
        t0[0] = FLR::from_i32(samp.next(x0, leaf)).0;
        t0[1] = FLR::from_i32(samp.next(x1, leaf)).0;
        return;
    }

    let n = 1usize << logn;
    let hn = n >> 1;

    if logn >= 4 {
        dispatch(FfsampLdlSplitOp {
            logn,
            g00,
            g01,
            g11,
            t1,
            tmp,
        });

        let (left_00, left_01) = g00.split_at_mut(hn);
        let (right_00, right_01) = g11.split_at_mut(hn);
        let (left_11, right_11) = g01.split_at_mut(hn);

        {
            let (_, rest) = tmp.split_at_mut(n);
            let (w0, rest) = rest.split_at_mut(hn);
            let (w1, rest) = rest.split_at_mut(hn);
            ffsamp_fft_native(
                samp,
                root_logn,
                logn - 1,
                w0,
                w1,
                right_00,
                right_01,
                right_11,
                rest,
            );
        }

        dispatch(FfsampMidOp { logn, t0, t1, tmp });

        {
            let (w0, rest) = tmp.split_at_mut(hn);
            let (w1, rest) = rest.split_at_mut(hn);
            ffsamp_fft_native(
                samp,
                root_logn,
                logn - 1,
                w0,
                w1,
                left_00,
                left_01,
                left_11,
                rest,
            );
        }

        dispatch(FfsampMergeOp { logn, t0, tmp });
        return;
    }

    // Small tree levels (logn = 2, 3): run scalar FLR directly.
    scalar_poly_ldl_fft(logn, g00, g01, g11);
    {
        let (w0, w1) = tmp.split_at_mut(hn);
        scalar_poly_split_selfadj_fft(logn, w0, w1, g00);
        g00[..hn].copy_from_slice(&w0[..hn]);
        g00[hn..n].copy_from_slice(&w1[..hn]);
        scalar_poly_split_selfadj_fft(logn, w0, w1, g11);
        g11[..hn].copy_from_slice(&w0[..hn]);
        g11[hn..n].copy_from_slice(&w1[..hn]);
    }
    tmp[..n].copy_from_slice(&g01[..n]);
    g01[..hn].copy_from_slice(&g00[..hn]);
    g01[hn..n].copy_from_slice(&g11[..hn]);

    let (left_00, left_01) = g00.split_at_mut(hn);
    let (right_00, right_01) = g11.split_at_mut(hn);
    let (left_11, right_11) = g01.split_at_mut(hn);

    {
        let (_, rest) = tmp.split_at_mut(n);
        let (w0, rest) = rest.split_at_mut(hn);
        let (w1, rest) = rest.split_at_mut(hn);
        scalar_poly_split_fft(logn, w0, w1, t1);
        ffsamp_fft_native(
            samp,
            root_logn,
            logn - 1,
            w0,
            w1,
            right_00,
            right_01,
            right_11,
            rest,
        );
        scalar_poly_merge_fft(logn, rest, w0, w1);
    }

    {
        let (l10, rest) = tmp.split_at_mut(n);
        let (w, z1) = rest.split_at_mut(n);
        for i in 0..n {
            w[i] = (FLR(t1[i]) - FLR(z1[i])).0;
        }
        t1[..n].copy_from_slice(&z1[..n]);
        for i in 0..hn {
            let a_re = FLR(l10[i]);
            let a_im = FLR(l10[i + hn]);
            let b_re = FLR(w[i]);
            let b_im = FLR(w[i + hn]);
            t0[i] = (FLR(t0[i]) + (a_re * b_re - a_im * b_im)).0;
            t0[i + hn] = (FLR(t0[i + hn]) + (a_re * b_im + a_im * b_re)).0;
        }
    }

    {
        let (w0, rest) = tmp.split_at_mut(hn);
        let (w1, rest) = rest.split_at_mut(hn);
        scalar_poly_split_fft(logn, w0, w1, t0);
        ffsamp_fft_native(
            samp,
            root_logn,
            logn - 1,
            w0,
            w1,
            left_00,
            left_01,
            left_11,
            rest,
        );
        scalar_poly_merge_fft(logn, t0, w0, w1);
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_inner_native<P: PRNG>(
    logn: u32,
    seed: &[u8; 40],
    mu: &[u8; 64],
    sig: &mut [u8],
    basis: &[u64],
    tmp_i16: &mut [i16],
    tmp_u16: &mut [u16],
    tmp_flr: &mut [u64],
) -> bool {
    let n = 1usize << logn;
    assert_eq!(sig.len(), signature_size(logn));

    let mut seed2 = Zeroizing::new([0u8; 41]);
    seed2[..40].copy_from_slice(seed);
    for counter in 0..27u8 {
        seed2[40] = counter;
        let mut samp = Sampler::<P>::new(logn, &seed2[..]);

        let mut nonce = [0u8; 40];
        samp.next_bytes(&mut nonce);

        let hm = &mut tmp_u16[..n];
        hash_to_point(&nonce, mu, hm);

        dispatch(GramAndTargetOp {
            logn,
            basis,
            hm,
            tmp_flr,
        });

        tmp_flr.copy_within((5 * n)..(7 * n), 3 * n);

        {
            let (g00, work) = tmp_flr.split_at_mut(n);
            let (g01, work) = work.split_at_mut(n);
            let (g11, work) = work.split_at_mut(n);
            let (t0, work) = work.split_at_mut(n);
            let (t1, work) = work.split_at_mut(n);
            ffsamp_fft_native(&mut samp, logn, logn, t0, t1, g00, g01, g11, work);
        }

        tmp_flr.copy_within((3 * n)..(5 * n), 4 * n);
        tmp_flr[..(4 * n)].copy_from_slice(&basis[..(4 * n)]);

        dispatch(LatticePointOp { logn, tmp_flr });

        let t0 = &tmp_flr[(4 * n)..(5 * n)];
        let t1 = &tmp_flr[(5 * n)..(6 * n)];

        let mut sqn = 0u32;
        let mut ng = 0u32;
        for i in 0..n {
            let z = i32::from(hm[i]) - (FLR(t0[i]).rint() as i32);
            let z = i32::from(z as i16);
            sqn = sqn.wrapping_add((z * z) as u32);
            ng |= sqn;
            ng |= (codec::B_INF - z) as u32;
            ng |= (codec::B_INF + z) as u32;
        }

        let s2 = &mut tmp_i16[..n];
        for i in 0..n {
            let sz = (-FLR(t1[i]).rint()) as i16;
            let z = i32::from(sz);
            sqn = sqn.wrapping_add((z * z) as u32);
            ng |= sqn;
            s2[i] = sz;
        }

        sqn |= ((ng as i32) >> 31) as u32;
        if sqn > mq::SQBETA[logn as usize] {
            continue;
        }

        if codec::comp_encode(s2, &mut sig[41..]) {
            sig[0] = 0x30 + (logn as u8);
            sig[1..41].copy_from_slice(&nonce);
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn decode_sk_inner(
    logn: u32,
    f: &mut [i8],
    g: &mut [i8],
    big_f: &mut [i8],
    big_g: &mut [i8],
    vrfy_key: &mut [u8],
    hashed_vrfy_key: &mut [u8],
    hashed_sign_key: &mut [u8],
    tmp_u16: &mut [u16],
    src: &[u8],
) -> bool {
    if src.len() != sign_key_size(logn) || src[0] != (0x50 + logn) as u8 {
        return false;
    }
    let n = 1usize << logn;
    let nbits_fg = if logn == 9 { 6 } else { 5 };
    let Some(n1) = codec::trim_i8_decode(&src[1..], &mut f[..n], nbits_fg) else {
        return false;
    };
    let j = 1 + n1;
    let Some(n2) = codec::trim_i8_decode(&src[j..], &mut g[..n], nbits_fg) else {
        return false;
    };
    let j = j + n2;

    let mut sh = SHAKE256::new();
    sh.inject(&src[1..j]);
    sh.flip();
    sh.extract(hashed_sign_key);

    let Some(n3) = codec::trim_i8_decode(&src[j..], &mut big_f[..n], 8) else {
        return false;
    };
    let j = j + n3;
    assert_eq!(j + 64, src.len());
    hashed_vrfy_key.copy_from_slice(&src[j..]);

    let (w0, w1) = tmp_u16.split_at_mut(n);
    mq::mqpoly_small_to_int(logn, &g[..n], w0);
    mq::mqpoly_small_to_int(logn, &f[..n], w1);
    mq::mqpoly_int_to_NTT(logn, w0);
    mq::mqpoly_int_to_NTT(logn, w1);
    if !mq::mqpoly_div_ntt(logn, w0, w1) {
        return false;
    }

    mq::mqpoly_small_to_int(logn, &big_f[..n], w1);
    mq::mqpoly_int_to_NTT(logn, w1);
    mq::mqpoly_mul_ntt(logn, w1, w0);

    mq::mqpoly_int_to_ext(logn, w0);
    vrfy_key[0] = logn as u8;
    let k = 1 + codec::modq_encode(&w0[..n], &mut vrfy_key[1..]);
    assert_eq!(k, vrfy_key.len());

    mq::mqpoly_NTT_to_int(logn, w1);
    mq::mqpoly_int_to_small(logn, w1, &mut big_g[..n])
}

macro_rules! native_sign_key_impl {
    ($typename:ident, $logn:literal) => {
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $typename {
            vrfy_key: [u8; vrfy_key_size($logn)],
            hashed_vrfy_key: [u8; 64],
            hashed_sign_key: [u8; 40],
            tmp_i16: [i16; 1 << $logn],
            tmp_u16: [u16; 2 << $logn],
            tmp_flr: [u64; 9 << $logn],
            basis: [u64; 4 << $logn],
        }

        impl SigningKey for $typename {
            fn decode(src: &[u8]) -> Option<Self> {
                let mut sk = Self {
                    vrfy_key: [0u8; vrfy_key_size($logn)],
                    hashed_vrfy_key: [0u8; 64],
                    hashed_sign_key: [0u8; 40],
                    tmp_i16: [0i16; 1 << $logn],
                    tmp_u16: [0u16; 2 << $logn],
                    tmp_flr: [0u64; 9 << $logn],
                    basis: [0u64; 4 << $logn],
                };
                let mut f = Zeroizing::new([0i8; 1 << $logn]);
                let mut g = Zeroizing::new([0i8; 1 << $logn]);
                let mut big_f = Zeroizing::new([0i8; 1 << $logn]);
                let mut big_g = Zeroizing::new([0i8; 1 << $logn]);
                if !decode_sk_inner(
                    $logn,
                    &mut *f,
                    &mut *g,
                    &mut *big_f,
                    &mut *big_g,
                    &mut sk.vrfy_key,
                    &mut sk.hashed_vrfy_key,
                    &mut sk.hashed_sign_key,
                    &mut sk.tmp_u16,
                    src,
                ) {
                    return None;
                }
                dispatch(ComputeBasisOp {
                    logn: $logn,
                    f: &*f,
                    g: &*g,
                    big_f: &*big_f,
                    big_g: &*big_g,
                    basis: &mut sk.basis,
                });
                Some(sk)
            }

            fn sign(
                &mut self,
                rnd: &[u8; 40],
                ctx: &DomainContext<'_>,
                id: &HashIdentifier<'_>,
                hv: &[u8],
                sig: &mut [u8],
            ) -> Option<()> {
                let mu = if id.0.len() == 1 && id.0[0] == 0xFE {
                    assert_eq!(hv.len(), 64);
                    let mut mubuf = [0u8; 64];
                    mubuf.copy_from_slice(hv);
                    mubuf
                } else {
                    compute_mu(&self.hashed_vrfy_key, ctx, id, hv)
                };

                let mut sh = SHAKE256::new();
                sh.inject(&self.hashed_sign_key);
                sh.inject(&mu);
                sh.inject(rnd);
                sh.flip();
                let mut seed = Zeroizing::new([0u8; 40]);
                sh.extract(&mut *seed);

                let ok = sign_inner_native::<SHAKE256_PRNG>(
                    $logn,
                    &seed,
                    &mu,
                    sig,
                    &self.basis,
                    &mut self.tmp_i16,
                    &mut self.tmp_u16,
                    &mut self.tmp_flr,
                );
                ok.then_some(())
            }

            fn get_logn(&self) -> u32 {
                $logn
            }

            fn to_verifying_key(&self, dst: &mut [u8]) {
                dst.copy_from_slice(&self.vrfy_key);
            }
        }
    };
}

native_sign_key_impl!(NativeSigningKey512, 9);
native_sign_key_impl!(NativeSigningKey1024, 10);
