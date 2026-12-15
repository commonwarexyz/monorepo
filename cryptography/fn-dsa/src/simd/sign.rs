//! FN-DSA signing keys on `commonware-simd`, using integer-only `FLR` arithmetic.
//!
//! The Gram matrix `G = B*adj(B)` and its LDL tree depend only on the key, so decoding expands
//! the tree once (Falcon's "tree" signing mode). Each signature then only splits and merges the
//! target and samples the leaves, instead of recomputing `G` and every LDL decomposition. The
//! tree holds the values the dynamic algorithm of fn-dsa computes, with the same operations in
//! the same order, so signatures stay bit-for-bit identical to the scalar reference.
//!
//! Every tree node runs inside a `commonware-simd` operation. Its helpers compute in scalar `FLR`
//! when the node is narrower than a vector, or when the backend lacks vector leading-zero
//! counts for 64-bit lanes.

use super::sign_poly::{
    fft, ifft, poly_add, poly_add_mul_fft, poly_ldl_fft, poly_merge_fft, poly_mul_fft,
    poly_muladj_fft, poly_mulconst, poly_mulownadj_fft, poly_neg, poly_set_small, poly_split_fft,
    poly_split_selfadj_fft, poly_sub,
};
use crate::fn_dsa::{
    DomainContext, HashIdentifier, PRNG, codec, compute_mu, hash_to_point, mq,
    shake::{SHAKE256, SHAKE256_PRNG},
    sign::{
        SigningKey,
        flr::FLR,
        sampler::{INV_SIGMA, Sampler, leaf_params},
    },
    signature_size, vrfy_key_size,
};
#[cfg(not(feature = "std"))]
use alloc::vec;
use commonware_simd::{Operation, Simd, dispatch};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const INV_Q: FLR = FLR::scaled(6004310871091074, -66);

/// Number of `u64` words in the LDL tree of degree `2^logn`.
///
/// ```text
///   node (logn >= 2):  [ l10 (2^logn) | node (logn - 1) of d11 | node (logn - 1) of d00 ]
///   leaf (logn == 1):  [ l10_re, l10_im, dss1, ccs1, dss0, ccs0 ]
/// ```
///
/// `size(1) = 6` and `size(logn) = 2^logn + 2 * size(logn - 1)`, which is `(logn + 2) * 2^logn`.
/// A leaf stores the sampler parameters of `sampler::leaf_params` for both of its standard
/// deviations, the one sampling `t1` (from `d11`) first.
pub(crate) const fn tree_size(logn: u32) -> usize {
    ((logn as usize) + 2) << logn
}

/// Scratch `u64` words of one signature: `t0`, `t1`, and `4n` for sampling and the lattice point.
const fn scratch_size(logn: u32) -> usize {
    6 << logn
}

/// Scratch `u64` words of tree expansion: the Gram matrix and one polynomial.
const fn expand_scratch_size(logn: u32) -> usize {
    4 << logn
}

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

/// Computes the Gram matrix `[[g00, g01], [adj(g01), g11]]` of the basis in `tmp` and expands
/// its LDL tree.
struct ExpandTreeOp<'a> {
    logn: u32,
    basis: &'a [u64],
    tree: &'a mut [u64],
    tmp: &'a mut [u64],
}

impl<S: Simd> Operation<S> for ExpandTreeOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let logn = self.logn;
        let n = 1usize << logn;
        let (b00, work) = self.basis.split_at(n);
        let (b01, work) = work.split_at(n);
        let (b10, work) = work.split_at(n);
        let (b11, _) = work.split_at(n);

        let (g00, work) = self.tmp.split_at_mut(n);
        let (g01, work) = work.split_at_mut(n);
        let (g11, work) = work.split_at_mut(n);
        let (t0, _) = work.split_at_mut(n);

        g00.copy_from_slice(b00);
        poly_mulownadj_fft(simd, logn, g00);
        t0.copy_from_slice(b01);
        poly_mulownadj_fft(simd, logn, t0);
        poly_add(simd, logn, g00, t0);

        g01.copy_from_slice(b00);
        poly_muladj_fft(simd, logn, g01, b10);
        t0.copy_from_slice(b01);
        poly_muladj_fft(simd, logn, t0, b11);
        poly_add(simd, logn, g01, t0);

        g11.copy_from_slice(b10);
        poly_mulownadj_fft(simd, logn, g11);
        t0.copy_from_slice(b11);
        poly_mulownadj_fft(simd, logn, t0);
        poly_add(simd, logn, g11, t0);

        expand_tree(simd, logn, logn, g00, g01, g11, self.tree, t0);
    }
}

/// LDL-decomposes one tree node: writes `l10` and leaves the split `d00` in `g00`, the split
/// `d11` in `g11`, and their first halves in `g01`, as the children's Gram matrices.
struct LdlSplitOp<'a> {
    logn: u32,
    g00: &'a mut [u64],
    g01: &'a mut [u64],
    g11: &'a mut [u64],
    l10: &'a mut [u64],
    tmp: &'a mut [u64],
}

impl<S: Simd> Operation<S> for LdlSplitOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let n = 1usize << self.logn;
        let hn = n >> 1;

        poly_ldl_fft(simd, self.logn, self.g00, self.g01, self.g11);
        self.l10.copy_from_slice(&self.g01[..n]);

        let (w0, w1) = self.tmp.split_at_mut(hn);
        poly_split_selfadj_fft(simd, self.logn, w0, w1, self.g00);
        self.g00[..hn].copy_from_slice(&w0[..hn]);
        self.g00[hn..n].copy_from_slice(&w1[..hn]);
        poly_split_selfadj_fft(simd, self.logn, w0, w1, self.g11);
        self.g11[..hn].copy_from_slice(&w0[..hn]);
        self.g11[hn..n].copy_from_slice(&w1[..hn]);

        self.g01[..hn].copy_from_slice(&self.g00[..hn]);
        self.g01[hn..n].copy_from_slice(&self.g11[..hn]);
    }
}

/// Expands the LDL tree of `G = [[g00, g01], [adj(g01), g11]]` into `tree`, destroying `G`.
///
/// `root_logn` selects the standard deviation of the leaves and `tmp` holds `2^logn` words.
#[allow(clippy::too_many_arguments)]
fn expand_tree<S: Simd>(
    simd: S,
    root_logn: u32,
    logn: u32,
    g00: &mut [u64],
    g01: &mut [u64],
    g11: &mut [u64],
    tree: &mut [u64],
    tmp: &mut [u64],
) {
    if logn == 1 {
        let g00_re = FLR(g00[0]);
        let (g01_re, g01_im) = (FLR(g01[0]), FLR(g01[1]));
        let g11_re = FLR(g11[0]);
        let inv_g00_re = FLR::ONE / g00_re;
        let (mu_re, mu_im) = (g01_re * inv_g00_re, g01_im * inv_g00_re);
        let zo_re = mu_re * g01_re + mu_im * g01_im;
        let d11_re = g11_re - zo_re;

        // The leaf samples t1 with d11 and t0 with d00.
        let inv_sigma = INV_SIGMA[root_logn as usize];
        let (dss1, ccs1) = leaf_params(root_logn, d11_re.sqrt() * inv_sigma);
        let (dss0, ccs0) = leaf_params(root_logn, g00_re.sqrt() * inv_sigma);
        tree[..6].copy_from_slice(&[mu_re.0, (-mu_im).0, dss1.0, ccs1, dss0.0, ccs0]);
        return;
    }

    let n = 1usize << logn;
    let hn = n >> 1;
    let (l10, children) = tree.split_at_mut(n);
    let (right, left) = children.split_at_mut(tree_size(logn - 1));
    simd.execute(LdlSplitOp {
        logn,
        g00,
        g01,
        g11,
        l10,
        tmp,
    });

    let (left_00, left_01) = g00.split_at_mut(hn);
    let (right_00, right_01) = g11.split_at_mut(hn);
    let (left_11, right_11) = g01.split_at_mut(hn);
    expand_tree(
        simd,
        root_logn,
        logn - 1,
        right_00,
        right_01,
        right_11,
        right,
        tmp,
    );
    expand_tree(
        simd,
        root_logn,
        logn - 1,
        left_00,
        left_01,
        left_11,
        left,
        tmp,
    );
}

/// Splits `f` into the halves of `dst`.
struct SplitOp<'a> {
    logn: u32,
    f: &'a [u64],
    dst: &'a mut [u64],
}

impl<S: Simd> Operation<S> for SplitOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let hn = 1usize << (self.logn - 1);
        let (w0, w1) = self.dst.split_at_mut(hn);
        poly_split_fft(simd, self.logn, w0, w1, self.f);
    }
}

/// Between the two children of a node: `z1 = merge(t1 sample)`, `t0 += l10 * (t1 - z1)`,
/// `t1 = z1`, then splits `t0` into `t0_split`.
struct FfsampMidOp<'a> {
    logn: u32,
    t0: &'a mut [u64],
    t1: &'a mut [u64],
    l10: &'a [u64],
    t1_split: &'a [u64],
    z1: &'a mut [u64],
    t0_split: &'a mut [u64],
}

impl<S: Simd> Operation<S> for FfsampMidOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let n = 1usize << self.logn;
        let hn = n >> 1;
        let z1 = &mut self.z1[..n];

        let (w0, w1) = self.t1_split.split_at(hn);
        poly_merge_fft(simd, self.logn, z1, w0, w1);
        poly_sub(simd, self.logn, self.t1, z1);
        poly_add_mul_fft(simd, self.logn, self.t0, self.l10, self.t1);
        self.t1[..n].copy_from_slice(z1);

        let (w0, w1) = self.t0_split.split_at_mut(hn);
        poly_split_fft(simd, self.logn, w0, w1, self.t0);
    }
}

/// Merges the halves of `src` into `f`.
struct MergeOp<'a> {
    logn: u32,
    f: &'a mut [u64],
    src: &'a [u64],
}

impl<S: Simd> Operation<S> for MergeOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let hn = 1usize << (self.logn - 1);
        let (w0, w1) = self.src.split_at(hn);
        poly_merge_fft(simd, self.logn, self.f, w0, w1);
    }
}

/// Fast Fourier sampling of the target `(t0, t1)` over an expanded LDL tree, in place.
///
/// `tmp` holds `4 * 2^logn` words. With `n = 2^logn`:
///
/// ```text
///   tmp:  | t0_split (n) | t1_split (n) | right child's tmp, then z1 (n) ... |
///                        | left child's tmp ...                              |
/// ```
///
/// The right child samples the split `t1` before `z1` is merged, and the left child samples
/// the split `t0` after `t1_split` is consumed, so a node needs `4n - 4` words.
fn ffsamp_tree<S: Simd, P: PRNG>(
    simd: S,
    samp: &mut Sampler<P>,
    logn: u32,
    t0: &mut [u64],
    t1: &mut [u64],
    tree: &[u64],
    tmp: &mut [u64],
) {
    if logn == 1 {
        let (l10_re, l10_im) = (FLR(tree[0]), FLR(tree[1]));
        let (dss1, ccs1, dss0, ccs0) = (FLR(tree[2]), tree[3], FLR(tree[4]), tree[5]);

        let w0 = FLR(t1[0]);
        let w1 = FLR(t1[1]);
        let y0 = FLR::from_i32(samp.next_with(w0, dss1, ccs1));
        let y1 = FLR::from_i32(samp.next_with(w1, dss1, ccs1));

        let (a_re, a_im) = (w0 - y0, w1 - y1);
        let b_re = a_re * l10_re - a_im * l10_im;
        let b_im = a_re * l10_im + a_im * l10_re;
        let (x0, x1) = (FLR(t0[0]) + b_re, FLR(t0[1]) + b_im);
        t1[0] = y0.0;
        t1[1] = y1.0;

        t0[0] = FLR::from_i32(samp.next_with(x0, dss0, ccs0)).0;
        t0[1] = FLR::from_i32(samp.next_with(x1, dss0, ccs0)).0;
        return;
    }

    let n = 1usize << logn;
    let hn = n >> 1;
    let (l10, children) = tree.split_at(n);
    let (right, left) = children.split_at(tree_size(logn - 1));

    // Sample the second half against d11.
    let (t0_split, rest) = tmp.split_at_mut(n);
    let (t1_split, rest) = rest.split_at_mut(n);
    simd.execute(SplitOp {
        logn,
        f: t1,
        dst: t1_split,
    });
    {
        let (w0, w1) = t1_split.split_at_mut(hn);
        ffsamp_tree(simd, samp, logn - 1, w0, w1, right, rest);
    }

    // Move the first half's target by the second half's error.
    simd.execute(FfsampMidOp {
        logn,
        t0,
        t1,
        l10,
        t1_split,
        z1: rest,
        t0_split,
    });

    // Sample the first half against d00.
    let (t0_split, rest) = tmp.split_at_mut(n);
    {
        let (w0, w1) = t0_split.split_at_mut(hn);
        ffsamp_tree(simd, samp, logn - 1, w0, w1, left, rest);
    }
    simd.execute(MergeOp {
        logn,
        f: t0,
        src: t0_split,
    });
}

/// One signing attempt: computes the target, samples it over the tree, and maps the sample to
/// the lattice point `(t0, t1)` in coefficient form in `scratch[..2n]`.
struct SampleOp<'a, P: PRNG> {
    logn: u32,
    samp: &'a mut Sampler<P>,
    basis: &'a [u64],
    tree: &'a [u64],
    hm: &'a [u16],
    scratch: &'a mut [u64],
}

impl<S: Simd, P: PRNG> Operation<S> for SampleOp<'_, P> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let logn = self.logn;
        let n = 1usize << logn;
        let (b00, work) = self.basis.split_at(n);
        let (b01, work) = work.split_at(n);
        let (b10, work) = work.split_at(n);
        let (b11, _) = work.split_at(n);

        let (t0, work) = self.scratch.split_at_mut(n);
        let (t1, tmp) = work.split_at_mut(n);

        // Target vector: t = (hm, 0) * B^-1 = (hm * b11 / q, -hm * b01 / q).
        for (dst, &v) in t0.iter_mut().zip(self.hm.iter()) {
            *dst = FLR::from_i32(i32::from(v)).0;
        }
        fft(simd, logn, t0);
        t1.copy_from_slice(t0);
        poly_mul_fft(simd, logn, t1, b01);
        poly_mulconst(simd, logn, t1, (-INV_Q).0);
        poly_mul_fft(simd, logn, t0, b11);
        poly_mulconst(simd, logn, t0, INV_Q.0);

        ffsamp_tree(simd, self.samp, logn, t0, t1, self.tree, tmp);

        // Lattice point: (t0, t1) * B.
        let (tx, work) = tmp.split_at_mut(n);
        let (ty, _) = work.split_at_mut(n);
        tx.copy_from_slice(t0);
        ty.copy_from_slice(t1);
        poly_mul_fft(simd, logn, tx, b00);
        poly_mul_fft(simd, logn, ty, b10);
        poly_add(simd, logn, tx, ty);
        ty.copy_from_slice(t0);
        poly_mul_fft(simd, logn, ty, b01);
        t0.copy_from_slice(tx);
        poly_mul_fft(simd, logn, t1, b11);
        poly_add(simd, logn, t1, ty);
        ifft(simd, logn, t0);
        ifft(simd, logn, t1);
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_inner<P: PRNG>(
    logn: u32,
    seed: &[u8; 40],
    mu: &[u8; 64],
    sig: &mut [u8],
    basis: &[u64],
    tree: &[u64],
    hm: &mut [u16],
    s2: &mut [i16],
    scratch: &mut [u64],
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

        let hm = &mut hm[..n];
        hash_to_point(&nonce, mu, hm);

        dispatch(SampleOp {
            logn,
            samp: &mut samp,
            basis,
            tree,
            hm,
            scratch,
        });

        let t0 = &scratch[..n];
        let t1 = &scratch[n..(2 * n)];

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

        let s2 = &mut s2[..n];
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

macro_rules! sign_key_impl {
    ($typename:ident, $logn:literal) => {
        /// Decoded signing key with its FFT basis and expanded LDL tree, zeroized on drop.
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $typename {
            vrfy_key: [u8; vrfy_key_size($logn)],
            hashed_vrfy_key: [u8; 64],
            hashed_sign_key: [u8; 40],
            basis: [u64; 4 << $logn],
            tree: [u64; tree_size($logn)],
        }

        impl SigningKey for $typename {
            fn decode(src: &[u8]) -> Option<Self> {
                let mut sk = Self {
                    vrfy_key: [0u8; vrfy_key_size($logn)],
                    hashed_vrfy_key: [0u8; 64],
                    hashed_sign_key: [0u8; 40],
                    basis: [0u64; 4 << $logn],
                    tree: [0u64; tree_size($logn)],
                };
                let mut f = Zeroizing::new([0i8; 1 << $logn]);
                let mut g = Zeroizing::new([0i8; 1 << $logn]);
                let mut big_f = Zeroizing::new([0i8; 1 << $logn]);
                let mut big_g = Zeroizing::new([0i8; 1 << $logn]);
                let mut tmp_u16 = Zeroizing::new([0u16; 2 << $logn]);
                crate::fn_dsa::sign::decode_inner(
                    $logn,
                    $logn,
                    &mut *f,
                    &mut *g,
                    &mut *big_f,
                    &mut *big_g,
                    &mut sk.vrfy_key,
                    &mut sk.hashed_vrfy_key,
                    &mut sk.hashed_sign_key,
                    &mut *tmp_u16,
                    src,
                )?;
                dispatch(ComputeBasisOp {
                    logn: $logn,
                    f: &*f,
                    g: &*g,
                    big_f: &*big_f,
                    big_g: &*big_g,
                    basis: &mut sk.basis,
                });
                let mut tmp = Zeroizing::new(vec![0u64; expand_scratch_size($logn)]);
                dispatch(ExpandTreeOp {
                    logn: $logn,
                    basis: &sk.basis,
                    tree: &mut sk.tree,
                    tmp: &mut tmp,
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
                self.sign_shared(rnd, ctx, id, hv, sig)
            }

            fn sign_shared(
                &self,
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

                let mut hm = [0u16; 1 << $logn];
                let mut s2 = Zeroizing::new([0i16; 1 << $logn]);
                let mut scratch = Zeroizing::new(vec![0u64; scratch_size($logn)]);
                let ok = sign_inner::<SHAKE256_PRNG>(
                    $logn,
                    &seed,
                    &mu,
                    sig,
                    &self.basis,
                    &self.tree,
                    &mut hm,
                    &mut *s2,
                    &mut scratch,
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

sign_key_impl!(SigningKey512, 9);
sign_key_impl!(SigningKey1024, 10);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fn_dsa::{
        kgen::{KeyPairGenerator, KeyPairGeneratorStandard, KeyPairGeneratorWeak},
        sign::decode_inner,
        sign_key_size,
    };
    use commonware_simd::check_consistent;

    /// Runs key expansion and one sampling attempt on the backend it executes on.
    struct PipelineOp<'a> {
        logn: u32,
        f: &'a [i8],
        g: &'a [i8],
        big_f: &'a [i8],
        big_g: &'a [i8],
        hm: &'a [u16],
        seed: &'a [u8; 41],
    }

    impl<S: Simd> Operation<S> for PipelineOp<'_> {
        /// The basis, the LDL tree, and the lattice point.
        type Output = (Vec<u64>, Vec<u64>, Vec<u64>);

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let logn = self.logn;
            let n = 1usize << logn;
            let mut basis = vec![0u64; 4 * n];
            simd.execute(ComputeBasisOp {
                logn,
                f: self.f,
                g: self.g,
                big_f: self.big_f,
                big_g: self.big_g,
                basis: &mut basis,
            });
            let mut tree = vec![0u64; tree_size(logn)];
            let mut tmp = vec![0u64; expand_scratch_size(logn)];
            simd.execute(ExpandTreeOp {
                logn,
                basis: &basis,
                tree: &mut tree,
                tmp: &mut tmp,
            });
            let mut samp = Sampler::<SHAKE256_PRNG>::new(logn, self.seed);
            let mut scratch = vec![0u64; scratch_size(logn)];
            simd.execute(SampleOp {
                logn,
                samp: &mut samp,
                basis: &basis,
                tree: &tree,
                hm: self.hm,
                scratch: &mut scratch,
            });
            scratch.truncate(2 * n);
            (basis, tree, scratch)
        }
    }

    fn check_pipeline<KG: KeyPairGenerator>(logn: u32) {
        let n = 1usize << logn;
        let mut rng = SHAKE256::new();
        rng.inject(&[logn as u8]);
        rng.flip();

        // Generate a key and decode its polynomials.
        let mut seed = [0u8; 32];
        rng.extract(&mut seed);
        let mut sk = vec![0u8; sign_key_size(logn)];
        let mut vk = vec![0u8; vrfy_key_size(logn)];
        KG::default().keygen(logn, &seed, &mut sk, &mut vk);
        let (mut f, mut g, mut big_f, mut big_g) = (vec![0; n], vec![0; n], vec![0; n], vec![0; n]);
        let mut vk2 = vec![0u8; vrfy_key_size(logn)];
        let (mut hvk, mut hsk, mut tmp_u16) = ([0u8; 64], [0u8; 40], vec![0u16; 2 * n]);
        decode_inner(
            logn,
            logn,
            &mut f,
            &mut g,
            &mut big_f,
            &mut big_g,
            &mut vk2,
            &mut hvk,
            &mut hsk,
            &mut tmp_u16,
            &sk,
        )
        .unwrap();

        // Pick a target and the sampler's seed.
        let mut hm = vec![0u16; n];
        for v in hm.iter_mut() {
            let mut b = [0u8; 2];
            rng.extract(&mut b);
            *v = u16::from_le_bytes(b) % 12289;
        }
        let mut samp_seed = [0u8; 41];
        rng.extract(&mut samp_seed);

        check_consistent(|| PipelineOp {
            logn,
            f: &f,
            g: &g,
            big_f: &big_f,
            big_g: &big_g,
            hm: &hm,
            seed: &samp_seed,
        });
    }

    #[test]
    fn expand_and_sample_consistent_across_backends() {
        for logn in [2, 3, 4, 7] {
            check_pipeline::<KeyPairGeneratorWeak>(logn);
        }
        check_pipeline::<KeyPairGeneratorStandard>(9);
    }
}
