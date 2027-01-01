//! Integer-only FN-DSA signing with a precomputed LDL tree.
//!
//! Key decoding factors the Gram matrix `B * adj(B)` once. Sampling must preserve the scalar order
//! of random bytes and rounding. Two passes over the sampled coefficients, one per byte,
//! reconstruct both signed components with integer polynomial products.

use super::{
    mp31::{mp_intt, mp_ntt},
    sign_poly::{
        fft, poly_add, poly_add_mul_fft, poly_ldl_fft, poly_merge_fft, poly_mul_fft,
        poly_muladj_fft, poly_mulconst, poly_mulownadj_fft, poly_neg, poly_set_small,
        poly_split_fft, poly_split_selfadj_fft, poly_sub,
    },
};
use crate::fn_dsa::{
    DomainContext, HashIdentifier, PRNG, PointHash, codec, compute_mu, hash_to_point,
    kgen::{
        mp31::{P0, REV10, mp_add, mp_mmul, mp_norm, mp_set},
        poly::mp_mkgmigm,
    },
    mq,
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
use commonware_cryptography::secret::WipeOnDrop;
use commonware_simd::{Operation, Simd, dispatch, emulated::EmulatedScalar};
use zeroize::{Zeroize, Zeroizing, optimization_barrier};

/// Rounded binary64 representation of `1 / 12289`.
const INV_Q: FLR = FLR::scaled(6004310871091074, -66);

// Bit reversal puts the roots for degree n in the first n entries.
static ROOTS: ([u32; 1024], [u32; 1024]) = {
    let mut gm = [0; 1024];
    let mut igm = [0; 1024];
    mp_mkgmigm(10, P0.g, P0.ig, P0.p, P0.p0i, &mut gm, &mut igm);
    (gm, igm)
};

/// Number of `u64` words in the LDL tree of degree `2^logn`.
///
/// ```text
///   node (logn >= 2):  [ l10 (2^logn) | node (logn - 1) of d11 | node (logn - 1) of d00 ]
///   leaf (logn == 1):  [ l10_re, l10_im, dss1, ccs1, dss0, ccs0 ]
/// ```
///
/// The recurrence `size(1) = 6` and `size(logn) = 2^logn + 2 * size(logn - 1)` gives
/// `(logn + 2) * 2^logn` words. A leaf holds the sampling parameters for `t1` first, then `t0`.
pub(crate) const fn tree_size(logn: u32) -> usize {
    ((logn as usize) + 2) << logn
}

/// Sampling needs the two targets and four work polynomials.
const fn scratch_size(logn: u32) -> usize {
    6 << logn
}

/// Tree expansion needs three Gram matrix entries and one scratch polynomial, in `u64` words.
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
    lattice: &'a mut [u32],
}

impl<S: Simd> Operation<S> for ComputeBasisOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        // Store the columns together in Montgomery form for reconstruction.
        //
        //   FFT basis        Integer products
        //   [ g, -f ]        [ g, G ] * [ z0 ]
        //   [ G, -F ]        [ f, F ]   [ z1 ]
        let n = 1usize << self.logn;
        for (poly, dst) in [self.g, self.big_g, self.f, self.big_f]
            .into_iter()
            .zip(self.lattice.chunks_exact_mut(n))
        {
            for (x, &a) in dst.iter_mut().zip(poly) {
                *x = mp_mmul(mp_set(i32::from(a), P0.p), P0.R2, P0.p, P0.p0i);
            }
            mp_ntt(simd, self.logn, dst, &ROOTS.0, P0.p, P0.p0i);
        }

        // Expand each row of the FFT basis for the sampling tree.
        for (poly, dst) in [self.g, self.f, self.big_g, self.big_f]
            .into_iter()
            .zip(self.basis.chunks_exact_mut(n))
        {
            poly_set_small(self.logn, dst, poly);
            fft(simd, self.logn, dst);
        }
        poly_neg(simd, self.logn, &mut self.basis[n..2 * n]);
        poly_neg(simd, self.logn, &mut self.basis[3 * n..]);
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

/// Factors a Gram matrix in place. Store `l10` in the tree, split `d00` and `d11` into `g00` and
/// `g11`, and reuse `g01` for the two child diagonals.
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
        tree[0] = mu_re.0;
        tree[1] = (-mu_im).0;
        tree[2] = dss1.0;
        tree[3] = ccs1;
        tree[4] = dss0.0;
        tree[5] = ccs0;
        return;
    }

    // Split the matrix once, then give each subtree its own diagonal terms.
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

/// Merges the right child's samples into `z1` and splits the adjusted left
/// target `t0 + l10 * (t1 - z1)`.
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
        let hn = 1usize << (self.logn - 1);
        let (w0, w1) = self.t1_split.split_at(hn);
        poly_merge_fft(simd, self.logn, self.z1, w0, w1);
        poly_sub(simd, self.logn, self.t1, self.z1);
        poly_add_mul_fft(simd, self.logn, self.t0, self.l10, self.t1);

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

/// Records each polynomial's sampled integers in bit-reversed order. Splitting even and odd
/// coefficients at every level gives this order.
///
/// The right child returns its FFT values to adjust the left target. The left child only returns
/// FFT values when its parent needs them. This decision depends on the position in the tree.
///
/// For `n = 2^logn` the scratch space needs `4n - 4` words. The two children use it in sequence.
///
/// ```text
///     offset    0              n              2n                  4n - 4
///     right     | t0_split     | t1_split     | child scratch         |
///     adjust    | t0_split     | t1_split     | z1 (n words) |
///     left      | t0_split     | child scratch         |
/// ```
#[allow(clippy::too_many_arguments)]
fn ffsamp_tree<S: Simd, P: PRNG>(
    simd: S,
    samp: &mut Sampler<P>,
    logn: u32,
    t0: &mut [u64],
    t1: &mut [u64],
    tree: &[u64],
    tmp: &mut [u64],
    samples: &mut [u16],
    merge: bool,
) {
    if logn == 1 {
        // Draw the second pair before updating the first target.
        let (l10_re, l10_im) = (FLR(tree[0]), FLR(tree[1]));
        let (dss1, ccs1, dss0, ccs0) = (FLR(tree[2]), tree[3], FLR(tree[4]), tree[5]);

        let w0 = FLR(t1[0]);
        let w1 = FLR(t1[1]);
        let iy0 = samp.next_with(w0, dss1, ccs1);
        let iy1 = samp.next_with(w1, dss1, ccs1);
        let y0 = FLR::from_i32(iy0);
        let y1 = FLR::from_i32(iy1);

        let (a_re, a_im) = (w0 - y0, w1 - y1);
        let b_re = a_re * l10_re - a_im * l10_im;
        let b_im = a_re * l10_im + a_im * l10_re;
        let (x0, x1) = (FLR(t0[0]) + b_re, FLR(t0[1]) + b_im);

        // The norm and encoding use the low 16 bits of each signed coefficient.
        let ix0 = samp.next_with(x0, dss0, ccs0);
        let ix1 = samp.next_with(x1, dss0, ccs0);
        samples[0] = ix0 as u16;
        samples[1] = ix1 as u16;
        samples[2] = iy0 as u16;
        samples[3] = iy1 as u16;
        if merge {
            t1[0] = y0.0;
            t1[1] = y1.0;
            t0[0] = FLR::from_i32(ix0).0;
            t0[1] = FLR::from_i32(ix1).0;
        }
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
        ffsamp_tree(
            simd,
            samp,
            logn - 1,
            w0,
            w1,
            right,
            rest,
            &mut samples[n..],
            true,
        );
    }

    // Move the first half's target by the second half's error.
    let z1 = &mut rest[..n];
    simd.execute(FfsampMidOp {
        logn,
        t0,
        t1,
        l10,
        t1_split,
        z1,
        t0_split,
    });

    // Preserve z1 only if the parent needs it. The left child reuses this scratch space.
    if merge {
        t1.copy_from_slice(z1);
    }

    // Sample the first half against d00.
    let (t0_split, rest) = tmp.split_at_mut(n);
    {
        let (w0, w1) = t0_split.split_at_mut(hn);
        ffsamp_tree(
            simd,
            samp,
            logn - 1,
            w0,
            w1,
            left,
            rest,
            &mut samples[..n],
            merge,
        );
    }

    // Return the merged left samples only when an ancestor consumes them in FFT form.
    if merge {
        simd.execute(MergeOp {
            logn,
            f: t0,
            src: t0_split,
        });
    }
}

/// Maps the integer samples to the two signed components in `Z[X]/(X^n + 1)`.
///
/// ```text
/// B = [ g  -f ]    s1 = hm - (z0*g + z1*G)
///     [ G  -F ]    s2 =       z0*f + z1*F
/// ```
///
/// The signer checks signed 16-bit coefficients. Reducing modulo q first
/// could hide an oversized coefficient and change which attempt succeeds.
struct Reconstruct<'a> {
    logn: u32,
    lattice: &'a [u32],
    samples: &'a [u16],
    s1: &'a mut [u16],
    s2: &'a mut [i16],

    /// Space for two polynomials.
    work: &'a mut [u32],
}

impl<S: Simd> Operation<S> for Reconstruct<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        // Each product pairs an ordinary residue with a Montgomery residue.
        let Self {
            logn,
            lattice,
            samples,
            s1,
            s2,
            work,
        } = self;
        let n = 1usize << logn;
        let (g, rest) = lattice.split_at(n);
        let (big_g, rest) = rest.split_at(n);
        let (f, big_f) = rest.split_at(n);
        let (p, p0i) = (P0.p, P0.p0i);
        let (x, y) = work[..2 * n].split_at_mut(n);
        s2.fill(0);

        // Each byte contributes at most 2*n*255*127 before shifting.
        // Centering recovers the exact sum even for rejected attempts.
        const { assert!(2 * 1024 * 255 * 127 < P0.p / 2) };
        for shift in [0, 8] {
            // Undo the even/odd splits when gathering each byte.
            for i in 0..n {
                let k = usize::from(REV10[i << (10 - logn)]);
                x[i] = u32::from((samples[k] >> shift) as u8);
                y[i] = u32::from((samples[n + k] >> shift) as u8);
            }
            mp_ntt(simd, logn, x, &ROOTS.0, p, p0i);
            mp_ntt(simd, logn, y, &ROOTS.0, p, p0i);

            // Multiply by both columns using the same pair of transforms.
            for i in 0..n {
                let (a, b) = (x[i], y[i]);
                x[i] = mp_add(mp_mmul(a, g[i], p, p0i), mp_mmul(b, big_g[i], p, p0i), p);
                y[i] = mp_add(mp_mmul(a, f[i], p, p0i), mp_mmul(b, big_f[i], p, p0i), p);
            }
            mp_intt(simd, logn, x, &ROOTS.1, p, p0i);
            mp_intt(simd, logn, y, &ROOTS.1, p, p0i);

            // Recombine modulo 2^16, the width consumed by both norm checks.
            for i in 0..n {
                s1[i] = s1[i].wrapping_sub((mp_norm(x[i], p) as u16) << shift);
                s2[i] = s2[i].wrapping_add((mp_norm(y[i], p) as i16) << shift);
            }
        }
    }
}

/// Samples the FFT target and returns the integer coefficients in tree order.
struct SampleOp<'a, P: PRNG> {
    logn: u32,
    samp: &'a mut Sampler<P>,
    basis: &'a [u64],
    tree: &'a [u64],
    hm: &'a [u16],
    scratch: &'a mut [u64],
    samples: &'a mut [u16],
}

impl<S: Simd, P: PRNG> Operation<S> for SampleOp<'_, P> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let logn = self.logn;
        let n = 1usize << logn;
        let (b01, b11) = self.basis.split_at(n);

        let (t0, work) = self.scratch.split_at_mut(n);
        let (t1, tmp) = work.split_at_mut(n);

        // Only the second column of B enters (hm, 0) * B^-1.
        //
        // t0 = hm * b11 / q
        // t1 = -hm * b01 / q
        for (dst, &v) in t0.iter_mut().zip(self.hm.iter()) {
            *dst = FLR::from_i32(i32::from(v)).0;
        }
        fft(simd, logn, t0);
        t1.copy_from_slice(t0);
        poly_mul_fft(simd, logn, t1, b01);
        poly_mulconst(simd, logn, t1, (-INV_Q).0);
        poly_mul_fft(simd, logn, t0, b11);
        poly_mulconst(simd, logn, t0, INV_Q.0);

        // No ancestor consumes the FFT representation of the root.
        ffsamp_tree(
            simd,
            self.samp,
            logn,
            t0,
            t1,
            self.tree,
            tmp,
            self.samples,
            false,
        );
    }
}

struct ExpandKeyOp<'a> {
    logn: u32,
    f: &'a [i8],
    g: &'a [i8],
    big_f: &'a [i8],
    big_g: &'a [i8],
    basis: &'a mut [u64],
    lattice: &'a mut [u32],
    tree: &'a mut [u64],
    tmp: &'a mut [u64],
}

impl<S: Simd> Operation<S> for ExpandKeyOp<'_> {
    type Output = ();

    fn portable(self, simd: S) {
        simd.execute(ComputeBasisOp {
            logn: self.logn,
            f: self.f,
            g: self.g,
            big_f: self.big_f,
            big_g: self.big_g,
            basis: self.basis,
            lattice: self.lattice,
        });
        simd.execute(ExpandTreeOp {
            logn: self.logn,
            basis: self.basis,
            tree: self.tree,
            tmp: self.tmp,
        });
    }
}

/// Largest degree of a supported parameter set.
const MAX_N: usize = 1024;

/// Length of the header byte and the nonce that precede the encoded second component.
const S2_OFFSET: usize = 41;

/// Working values of a signature, with those of rejected attempts.
///
/// They are blank before and after a signature. The polynomials of the sampler have a heap block of
/// their own.
#[cfg_attr(test, derive(PartialEq))]
struct SignScratch<P: PRNG> {
    /// Hash of the signing key and the message, which gives the seed.
    hash: SHAKE256,

    /// The seed, followed by the number of the attempt.
    seed: [u8; 41],
    sampler: Sampler<P>,

    /// Nonce of the attempt. It is public only if the attempt succeeds.
    nonce: [u8; 40],
    point: PointHash,

    /// The target point, and then the first component.
    hm: [u16; MAX_N],
    s2: [i16; MAX_N],
    samples: [u16; 2 * MAX_N],
    work: [u32; 2 * MAX_N],

    /// Encoded second component, which can be too long for a signature.
    encoded: [u8; signature_size(10) - S2_OFFSET],
}

impl<P: PRNG> SignScratch<P> {
    fn blank() -> Self {
        Self {
            hash: SHAKE256::new(),
            seed: [0; 41],
            sampler: Sampler::blank(),
            nonce: [0; 40],
            point: PointHash::blank(),
            hm: [0; MAX_N],
            s2: [0; MAX_N],
            samples: [0; 2 * MAX_N],
            work: [0; 2 * MAX_N],
            encoded: [0; signature_size(10) - S2_OFFSET],
        }
    }
}

impl<P: PRNG> Zeroize for SignScratch<P> {
    fn zeroize(&mut self) {
        *self = Self::blank();
        optimization_barrier(self);
    }
}

/// Encodes `s2` in `encoded` and writes the signature to `sig` if it fits. Otherwise `sig` does not
/// change, so nothing of a rejected attempt reaches the caller.
fn encode_signature(
    logn: u32,
    nonce: &[u8; 40],
    s2: &[i16],
    encoded: &mut [u8],
    sig: &mut [u8],
) -> bool {
    if !codec::comp_encode(s2, encoded) {
        return false;
    }
    sig[0] = 0x30 + (logn as u8);
    sig[1..S2_OFFSET].copy_from_slice(nonce);
    sig[S2_OFFSET..].copy_from_slice(encoded);
    true
}

/// Signs with the seed in `scratch`.
struct SignOp<'a, P: PRNG> {
    logn: u32,
    mu: &'a [u8; 64],
    sig: &'a mut [u8],
    basis: &'a [u64],
    lattice: &'a [u32],
    tree: &'a [u64],
    polynomials: &'a mut [u64],
    scratch: &'a mut SignScratch<P>,
}

impl<S: Simd, P: PRNG> Operation<S> for SignOp<'_, P> {
    type Output = bool;

    fn portable(self, simd: S) -> bool {
        sign_inner::<S, P>(
            simd,
            self.logn,
            self.mu,
            self.sig,
            self.basis,
            self.lattice,
            self.tree,
            self.polynomials,
            self.scratch,
        )
    }

    // Scalar reconstruction avoids splitting even and odd products across Wasm vectors.
    #[inline(always)]
    fn wasm(self, _: S) -> Self::Output {
        EmulatedScalar.execute(self)
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_inner<S: Simd, P: PRNG>(
    simd: S,
    logn: u32,
    mu: &[u8; 64],
    sig: &mut [u8],
    basis: &[u64],
    lattice: &[u32],
    tree: &[u64],
    polynomials: &mut [u64],
    scratch: &mut SignScratch<P>,
) -> bool {
    let n = 1usize << logn;
    assert_eq!(sig.len(), signature_size(logn));
    let SignScratch {
        hash: _,
        seed,
        sampler,
        nonce,
        point,
        hm,
        s2,
        samples,
        work,
        encoded,
    } = scratch;
    let hm = &mut hm[..n];
    let s2 = &mut s2[..n];
    let samples = &mut samples[..2 * n];
    let encoded = &mut encoded[..signature_size(logn) - S2_OFFSET];

    // Each attempt starts a fresh sampler from the seed and its counter.
    for counter in 0..27u8 {
        seed[40] = counter;
        sampler.seed(logn, seed);

        // The nonce binds the target point to this attempt before the sampler draws any
        // coefficients.
        sampler.next_bytes(nonce);
        *point = PointHash::blank();
        hash_to_point(point, nonce, mu, hm);

        simd.execute(SampleOp {
            logn,
            samp: sampler,
            basis,
            tree,
            hm,
            scratch: polynomials,
            samples,
        });

        // Reconstruct both signed components before checking either norm.
        simd.execute(Reconstruct {
            logn,
            lattice,
            samples,
            s1: hm,
            s2,
            work,
        });

        // Accumulate the squared norm and check the first component's magnitude.
        let mut sqn = 0u32;
        let mut ng = 0u32;
        for &coefficient in hm.iter() {
            let z = i32::from(coefficient as i16);
            sqn = sqn.wrapping_add((z * z) as u32);
            ng |= sqn;
            ng |= (codec::B_INF - z) as u32;
            ng |= (codec::B_INF + z) as u32;
        }

        for &coefficient in s2.iter() {
            let z = i32::from(coefficient);
            sqn = sqn.wrapping_add((z * z) as u32);
            ng |= sqn;
        }

        // The top bit records overflow even if a later addition wraps.
        sqn |= ((ng as i32) >> 31) as u32;
        if sqn > mq::SQBETA[logn as usize] {
            continue;
        }

        // Accept only if the second component fits in the signature.
        if encode_signature(logn, nonce, s2, encoded, sig) {
            return true;
        }
    }
    false
}

macro_rules! sign_key_impl {
    ($typename:ident, $logn:literal) => {
        /// Decoded signing key. It retains the second FFT column, the full integer basis and the
        /// LDL tree. It has no destructor, so its owner wipes it.
        pub struct $typename {
            vrfy_key: [u8; vrfy_key_size($logn)],
            hashed_vrfy_key: [u8; 64],
            hashed_sign_key: [u8; 40],
            basis: [u64; 2 << $logn],
            lattice: [u32; 4 << $logn],
            tree: [u64; tree_size($logn)],
        }

        impl $typename {
            /// Signs with blank working values, and wipes them on return and unwind.
            fn sign_with(
                &self,
                scratch: &mut SignScratch<SHAKE256_PRNG>,
                rnd: &[u8; 40],
                mu: &[u8; 64],
                sig: &mut [u8],
            ) -> Option<()> {
                let mut scratch = WipeOnDrop::new(scratch);
                let scratch = &mut *scratch;

                // Derive one seed for all attempts. Each attempt appends its own counter.
                scratch.hash.inject(&self.hashed_sign_key);
                scratch.hash.inject(mu);
                scratch.hash.inject(rnd);
                scratch.hash.flip();
                scratch.hash.extract(&mut scratch.seed[..40]);

                let mut polynomials = Zeroizing::new(vec![0u64; scratch_size($logn)]);
                let ok = dispatch(SignOp {
                    logn: $logn,
                    mu,
                    sig,
                    basis: &self.basis,
                    lattice: &self.lattice,
                    tree: &self.tree,
                    polynomials: &mut polynomials,
                    scratch,
                });
                ok.then_some(())
            }
        }

        impl SigningKey for $typename {
            fn blank() -> Self {
                Self {
                    vrfy_key: [0u8; vrfy_key_size($logn)],
                    hashed_vrfy_key: [0u8; 64],
                    hashed_sign_key: [0u8; 40],
                    basis: [0u64; 2 << $logn],
                    lattice: [0u32; 4 << $logn],
                    tree: [0u64; tree_size($logn)],
                }
            }

            fn load(&mut self, src: &[u8]) -> Option<()> {
                // Decode the key into its four small polynomials.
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
                    &mut self.vrfy_key,
                    &mut self.hashed_vrfy_key,
                    &mut self.hashed_sign_key,
                    &mut *tmp_u16,
                    src,
                )?;

                // Both FFT columns enter the Gram matrix. Sampling needs only the second column
                // after expansion.
                let n = 1usize << $logn;
                let mut scratch = Zeroizing::new(vec![0u64; 4 * n + expand_scratch_size($logn)]);
                let (basis, tmp) = scratch.split_at_mut(4 * n);
                dispatch(ExpandKeyOp {
                    logn: $logn,
                    f: &*f,
                    g: &*g,
                    big_f: &*big_f,
                    big_g: &*big_g,
                    basis,
                    lattice: &mut self.lattice,
                    tree: &mut self.tree,
                    tmp,
                });
                self.basis[..n].copy_from_slice(&basis[n..2 * n]);
                self.basis[n..].copy_from_slice(&basis[3 * n..]);
                Some(())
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
                // An external message representative is already bound to the verifying key and
                // context.
                let hashed;
                let mu = if id.0.len() == 1 && id.0[0] == 0xFE {
                    hv.try_into()
                        .expect("a message representative has 64 bytes")
                } else {
                    hashed = compute_mu(&self.hashed_vrfy_key, ctx, id, hv);
                    &hashed
                };
                self.sign_with(&mut SignScratch::blank(), rnd, mu, sig)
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
    use super::{
        super::kgen::{KeyPairGenerator512, KeyPairGenerator1024, KeygenOp},
        *,
    };
    use crate::fn_dsa::{
        DOMAIN_NONE, HASH_ID_RAW,
        kgen::{KeyPairGenerator, KeyPairGeneratorStandard, KeyPairGeneratorWeak},
        sign::{SigningKeyStandard, SigningKeyWeak, decode_inner},
        sign_key_size,
    };
    use commonware_simd::check_consistent;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// Runs key expansion and one sampling attempt with the selected backend.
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
        /// The FFT basis, the LDL tree and both signature components.
        type Output = (Vec<u64>, Vec<u64>, Vec<u16>, Vec<i16>);

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            // Expand the same secret polynomials into the signing basis and sampling tree.
            let logn = self.logn;
            let n = 1usize << logn;
            let mut basis = vec![0u64; 4 * n];
            let mut lattice = vec![0u32; 4 * n];
            simd.execute(ComputeBasisOp {
                logn,
                f: self.f,
                g: self.g,
                big_f: self.big_f,
                big_g: self.big_g,
                basis: &mut basis,
                lattice: &mut lattice,
            });
            let mut tree = vec![0u64; tree_size(logn)];
            let mut tmp = vec![0u64; expand_scratch_size(logn)];
            simd.execute(ExpandTreeOp {
                logn,
                basis: &basis,
                tree: &mut tree,
                tmp: &mut tmp,
            });

            // Retain the second column and draw the two integer polynomials.
            let target = [&basis[n..2 * n], &basis[3 * n..]].concat();
            let mut samples = vec![0u16; 2 * n];
            let mut samp = Sampler::<SHAKE256_PRNG>::new(logn, self.seed);
            let mut scratch = vec![0u64; scratch_size(logn)];
            simd.execute(SampleOp {
                logn,
                samp: &mut samp,
                basis: &target,
                tree: &tree,
                hm: self.hm,
                samples: &mut samples,
                scratch: &mut scratch,
            });

            // All backends must agree even when this attempt would be rejected.
            let mut s1 = self.hm.to_vec();
            let mut s2 = vec![0i16; n];
            simd.execute(Reconstruct {
                logn,
                lattice: &lattice,
                samples: &samples,
                s1: &mut s1,
                s2: &mut s2,
                work: &mut vec![0u32; 2 * n],
            });
            (basis, tree, s1, s2)
        }
    }

    fn check_pipeline<KG: KeyPairGenerator>(logn: u32) {
        // Derive a reproducible input stream for each polynomial degree.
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

        // Hold the key, target, and sampler seed fixed across all profiles.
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

    /// Runs key generation, key expansion and the full signing retry and encoding loop with the
    /// selected backend.
    struct FullPipelineOp<'a> {
        logn: u32,
        keygen_seed: &'a [u8; 32],
        sign_rnd: &'a [u8; 40],
        msg: &'a [u8],
    }

    impl<S: Simd> Operation<S> for FullPipelineOp<'_> {
        /// Encoded signing key, verifying key and signature bytes.
        type Output = (Vec<u8>, Vec<u8>, Vec<u8>);

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let logn = self.logn;
            let n = 1usize << logn;
            let mut sk = vec![0u8; sign_key_size(logn)];
            let mut vk = vec![0u8; vrfy_key_size(logn)];
            let mut tmp_i8 = vec![0i8; 4 * n];
            let mut tmp_u16 = vec![0u16; 2 * n];
            let mut tmp_u32 = vec![0u32; 5 * n];
            let mut tmp_fxr = vec![0u64; 5 * (n >> 1)];
            simd.execute(KeygenOp {
                logn,
                seed: self.keygen_seed,
                sign_key: &mut sk,
                vrfy_key: &mut vk,
                rng: &mut SHAKE256_PRNG::blank(),
                tmp_i8: &mut tmp_i8,
                tmp_u16: &mut tmp_u16,
                tmp_u32: &mut tmp_u32,
                tmp_fxr: &mut tmp_fxr,
            });

            // Decode the generated key and expand it into the signing basis and LDL tree.
            let (mut f, mut g, mut big_f, mut big_g) =
                (vec![0; n], vec![0; n], vec![0; n], vec![0; n]);
            let mut vk2 = vec![0u8; vrfy_key_size(logn)];
            let (mut hvk, mut hsk) = ([0u8; 64], [0u8; 40]);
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
            assert_eq!(vk2, vk);

            let mut basis = vec![0u64; 4 * n];
            let mut lattice = vec![0u32; 4 * n];
            let mut tree = vec![0u64; tree_size(logn)];
            let mut expand_tmp = vec![0u64; expand_scratch_size(logn)];
            simd.execute(ExpandKeyOp {
                logn,
                f: &f,
                g: &g,
                big_f: &big_f,
                big_g: &big_g,
                basis: &mut basis,
                lattice: &mut lattice,
                tree: &mut tree,
                tmp: &mut expand_tmp,
            });
            let target = [&basis[n..2 * n], &basis[3 * n..]].concat();

            // Run the full signing retry and encoding loop.
            let mu = compute_mu(&hvk, &DOMAIN_NONE, &HASH_ID_RAW, self.msg);
            let mut sh = SHAKE256::new();
            sh.inject(&hsk);
            sh.inject(&mu);
            sh.inject(self.sign_rnd);
            sh.flip();
            let mut scratch = SignScratch::<SHAKE256_PRNG>::blank();
            sh.extract(&mut scratch.seed[..40]);

            let mut polynomials = vec![0u64; scratch_size(logn)];
            let mut sig = vec![0u8; signature_size(logn)];
            assert!(simd.execute(SignOp {
                logn,
                mu: &mu,
                sig: &mut sig,
                basis: &target,
                lattice: &lattice,
                tree: &tree,
                polynomials: &mut polynomials,
                scratch: &mut scratch,
            }));
            (sk, vk, sig)
        }
    }

    fn check_full_pipeline<KG: KeyPairGenerator, SK: SigningKey>(logn: u32) {
        let mut rng = SHAKE256::new();
        rng.inject(&[0xA5, logn as u8]);
        rng.flip();
        let mut keygen_seed = [0u8; 32];
        let mut sign_rnd = [0u8; 40];
        rng.extract(&mut keygen_seed);
        rng.extract(&mut sign_rnd);
        let msg = b"fn-dsa full pipeline consistency";

        // Compute the portable scalar reference output.
        let mut ref_sk = vec![0u8; sign_key_size(logn)];
        let mut ref_vk = vec![0u8; vrfy_key_size(logn)];
        KG::default().keygen(logn, &keygen_seed, &mut ref_sk, &mut ref_vk);
        let mut signer = SK::decode(&ref_sk).unwrap();
        let mut ref_sig = vec![0u8; signature_size(logn)];
        signer
            .sign(&sign_rnd, &DOMAIN_NONE, &HASH_ID_RAW, msg, &mut ref_sig)
            .unwrap();

        // Every emulated backend and the dispatched backend must reproduce the scalar bytes.
        let op = || FullPipelineOp {
            logn,
            keygen_seed: &keygen_seed,
            sign_rnd: &sign_rnd,
            msg,
        };
        check_consistent(op);
        let (sk, vk, sig) = dispatch(op());
        assert_eq!(sk, ref_sk);
        assert_eq!(vk, ref_vk);
        assert_eq!(sig, ref_sig);
    }

    /// Reconstruction must match integer convolution even when a full product exceeds the transform
    /// modulus.
    #[test]
    fn reconstruction_matches_integer_convolution() {
        // At full degree, a product of unsplit samples can exceed the NTT modulus.
        let logn = 10;
        let n = 1usize << logn;
        let f = vec![127i8; n];
        let g = vec![-127i8; n];
        let big_f: Vec<_> = (0..n).map(|i| ((i % 251) as i32 - 125) as i8).collect();
        let big_g: Vec<_> = big_f.iter().rev().copied().collect();
        let mut lattice = vec![0u32; 4 * n];
        dispatch(ComputeBasisOp {
            logn,
            f: &f,
            g: &g,
            big_f: &big_f,
            big_g: &big_g,
            basis: &mut vec![0u64; 4 * n],
            lattice: &mut lattice,
        });

        // Scatter by the tree's even/odd order independently of the NTT table.
        let mut samples = vec![0u16; 2 * n];
        let mut s1 = vec![0u16; n];
        let mut s2 = vec![0i16; n];
        let mut expected1 = vec![0i64; n];
        let mut expected2 = vec![0i64; n];
        for i in 0..n {
            let k = i.reverse_bits() >> (usize::BITS - logn);
            let a = [u16::MAX, 32768, 12289, 0][i % 4];
            let b = (i * 197) as u16;
            samples[k] = a;
            samples[n + k] = b;
            s1[i] = (i * 11) as u16;
            expected1[i] += i64::from(s1[i]);

            // Fold each power of X^n back with the opposite sign.
            let (a, b) = (i64::from(a), i64::from(b));
            for j in 0..n {
                let idx = (i + j) % n;
                let sign = if i + j < n { 1 } else { -1 };
                expected1[idx] -= sign * (a * i64::from(g[j]) + b * i64::from(big_g[j]));
                expected2[idx] += sign * (a * i64::from(f[j]) + b * i64::from(big_f[j]));
            }
        }

        // Compare both components at the exact width used by the rejection checks.
        assert!(expected2.iter().any(|x| x.abs() > i64::from(P0.p)));
        dispatch(Reconstruct {
            logn,
            lattice: &lattice,
            samples: &samples,
            s1: &mut s1,
            s2: &mut s2,
            work: &mut vec![0u32; 2 * n],
        });
        for i in 0..n {
            assert_eq!(
                s1[i], expected1[i] as u16,
                "s1[{i}] must match integer convolution"
            );
            assert_eq!(
                s2[i], expected2[i] as i16,
                "s2[{i}] must match integer convolution"
            );
        }
    }

    /// Compare key generation, key expansion and signing across profiles at both degrees.
    #[test]
    fn expand_and_sample_consistent_across_backends() {
        // Exercise small recursion depths before the two standard parameter sets.
        for logn in [2, 3, 4, 7] {
            check_pipeline::<KeyPairGeneratorWeak>(logn);
            check_full_pipeline::<KeyPairGeneratorWeak, SigningKeyWeak>(logn);
        }
        check_pipeline::<KeyPairGeneratorStandard>(9);
        check_full_pipeline::<KeyPairGeneratorStandard, SigningKeyStandard>(9);
        check_pipeline::<KeyPairGeneratorStandard>(10);
        check_full_pipeline::<KeyPairGeneratorStandard, SigningKeyStandard>(10);
    }

    /// Generates a key and decodes it.
    fn decode_key<KG: KeyPairGenerator, SK: SigningKey>(logn: u32) -> SK {
        let mut sign_key = vec![0u8; sign_key_size(logn)];
        let mut vrfy_key = vec![0u8; vrfy_key_size(logn)];
        KG::default().keygen(logn, &[7; 32], &mut sign_key, &mut vrfy_key);
        SK::decode(&sign_key).unwrap()
    }

    /// The working values must be blank after a signature, after 27 rejected attempts and after a
    /// panic. A rejected attempt must not reach the caller.
    #[test]
    fn signing_wipes_its_working_values() {
        macro_rules! check {
            ($generator:ident, $key:ident, $logn:literal) => {
                let mut key: $key = decode_key::<$generator, _>($logn);
                let sign = |key: &$key, sig: &mut [u8]| {
                    let mut scratch = SignScratch::blank();
                    let result = catch_unwind(AssertUnwindSafe(|| {
                        key.sign_with(&mut scratch, &[1; 40], &[2; 64], sig)
                    }));
                    assert!(scratch == SignScratch::blank());
                    result
                };

                let mut sig = [0xA5u8; signature_size($logn)];
                assert_eq!(sign(&key, &mut sig).unwrap(), Some(()));
                assert!(sign(&key, &mut sig[1..]).is_err());

                // With a zero basis the first component is the target, which is too long.
                key.lattice.fill(0);
                sig.fill(0xA5);
                assert_eq!(sign(&key, &mut sig).unwrap(), None);
                assert_eq!(sig, [0xA5; signature_size($logn)]);
            };
        }
        check!(KeyPairGenerator512, SigningKey512, 9);
        check!(KeyPairGenerator1024, SigningKey1024, 10);
    }

    /// A second component that is too long for a signature must not reach the caller.
    #[test]
    fn rejected_encoding_leaves_the_signature_unchanged() {
        let mut encoded = [0u8; signature_size(9) - S2_OFFSET];
        let mut sig = [0xA5u8; signature_size(9)];
        let s2 = [300i16; 512];
        assert!(!encode_signature(9, &[1; 40], &s2, &mut encoded, &mut sig));
        assert!(encoded != [0; signature_size(9) - S2_OFFSET]);
        assert_eq!(sig, [0xA5; signature_size(9)]);
    }
}
