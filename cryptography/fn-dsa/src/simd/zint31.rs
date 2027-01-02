//! Key generation with interleaved 31-bit words.
//!
//! For `n` integers, position `j * n + k` holds word `j` of integer `k`. One vector can cover the
//! same word of several integers or consecutive words of an entire narrow set.
//!
//! ```text
//!     n = 2      word 0   word 1   word 2
//!                a0 b0    a1 b1    a2 b2
//! ```

use super::{
    Buffer,
    mp31::{mp_add_vec, mp_mmul_vec, mp_sub_vec, tbmask_vec},
};
use crate::fn_dsa::kgen::{
    mp31::{PRIMES, mp_add, mp_half, mp_mmul, mp_sub},
    poly::{divrem31, poly_sub_scaled as ref_poly_sub_scaled},
    zint31::{
        zint_add_mul_small, zint_mod_small_signed, zint_mod_small_unsigned, zint_mul_small,
        zint_norm_zero,
    },
};
use commonware_cryptography::secret::WipeOnDrop;
use commonware_simd::{Operation, Simd};
use zeroize::{Zeroize, optimization_barrier};

/// Mask for the 31 data bits of each word.
const W31: u32 = 0x7FFF_FFFF;

/// Largest `U32_LANES` of any backend.
const MAX_LANES: usize = 16;

/// Capacity, in words, of the local copy of all sets used when `n < U32_LANES`.
const SMALL_BUF: usize = 1024;

/// Capacity, in words, of the per-prime tables used when `n < U32_LANES`.
const SMALL_TABLE: usize = 352;

/// Rebuilds `U32_LANES` consecutive integers of one set for prime `i` with Garner's step.
///
/// `x` starts at the first integer of the group, `q` holds the product of the first `i`
/// primes, and `vz` is `2^31` in Montgomery form.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn crt_step_lanes<S: Simd>(
    simd: S,
    x: &mut [u32],
    n: usize,
    q: &[u32],
    vp: S::U32,
    vp0i: S::U32,
    vz: S::U32,
    vs: S::U32,
) {
    let i = q.len();

    // Residue of the first i words modulo p, by Horner's rule from the top word.
    let mut r = simd.u32_splat(0);
    for j in (0..i).rev() {
        let w = mp_sub_vec(simd, simd.u32_load(&x[j * n..]), vp, vp);
        r = mp_add_vec(simd, mp_mmul_vec(simd, r, vz, vp, vp0i), w, vp);
    }
    let xp = simd.u32_load(&x[i * n..]);
    let t = mp_mmul_vec(simd, vs, mp_sub_vec(simd, xp, r, vp), vp, vp0i);

    // Add t * q with an exact carry chain, writing the final carry into word i.
    let lo32 = simd.u64_splat(0xFFFF_FFFF);
    let m31 = simd.u64_splat(u64::from(W31));
    let mut ce = simd.u64_splat(0);
    let mut co = ce;
    for (j, &qw) in q.iter().enumerate() {
        let vq = simd.u32_splat(qw);
        let d = simd.u32_as_u64(simd.u32_load(&x[j * n..]));
        let ze = simd.u64_add(
            simd.u32_mul_even(t, vq),
            simd.u64_add(simd.u64_and(d, lo32), ce),
        );
        let zo = simd.u64_add(
            simd.u32_mul_odd(t, vq),
            simd.u64_add(simd.u64_shr::<32>(d), co),
        );
        ce = simd.u64_shr::<31>(ze);
        co = simd.u64_shr::<31>(zo);
        let w = simd.u64_or(
            simd.u64_and(ze, m31),
            simd.u64_shl::<32>(simd.u64_and(zo, m31)),
        );
        simd.u32_store(simd.u64_as_u32(w), &mut x[j * n..]);
    }
    let w = simd.u64_or(simd.u64_and(ce, lo32), simd.u64_shl::<32>(co));
    simd.u32_store(simd.u64_as_u32(w), &mut x[i * n..]);
}

/// Normalizes `U32_LANES` consecutive integers around zero modulo `m`, like
/// `zint31::zint_norm_zero`.
#[inline(always)]
fn norm_zero_lanes<S: Simd>(simd: S, x: &mut [u32], n: usize, m: &[u32]) {
    let zero = simd.u32_splat(0);
    let one = simd.u32_splat(1);

    // r = -1, 0 or 1 as (m - 1) / 2 is lower than, equal to, or greater than x.
    let mut r = zero;
    let mut bb = 0u32;
    for (j, &mw) in m.iter().enumerate().rev() {
        let hmw = simd.u32_splat((mw >> 1) | (bb << 30));
        bb = mw & 1;
        let cc = simd.u32_sub(hmw, simd.u32_load(&x[j * n..]));
        let cc = simd.u32_or(
            simd.u32_shr::<31>(simd.u32_sub(zero, cc)),
            tbmask_vec(simd, cc),
        );
        r = simd.u32_or(r, simd.u32_and(cc, simd.u32_sub(simd.u32_and(r, one), one)));
    }

    // Subtract m where r < 0.
    let mk = tbmask_vec(simd, r);
    let m31 = simd.u32_splat(W31);
    let mut cc = zero;
    for (j, &mw) in m.iter().enumerate() {
        let xw = simd.u32_load(&x[j * n..]);
        let xw = simd.u32_sub(simd.u32_sub(xw, simd.u32_and(simd.u32_splat(mw), mk)), cc);
        simd.u32_store(simd.u32_and(xw, m31), &mut x[j * n..]);
        cc = simd.u32_shr::<31>(xw);
    }
}

/// Sets `pow[j] = 2^(31 j + 32) mod p` for `j < len`, so that `mp_mmul(w, pow[j])` is
/// `w * 2^(31 j) mod p` for any `w < 2^32`.
///
/// Whole vectors may write past `len`. Returns the end of the written range.
#[inline(always)]
fn fill_pow_table<S: Simd>(
    simd: S,
    pow: &mut [u32],
    len: usize,
    p: u32,
    p0i: u32,
    r2: u32,
) -> usize {
    let lanes = S::U32_LANES;
    let z = mp_half(r2, p);
    pow[0] = mp_mmul(r2, 1, p, p0i);
    for j in 1..len.min(lanes) {
        pow[j] = mp_mmul(pow[j - 1], z, p, p0i);
    }
    if len <= lanes {
        return len;
    }
    let vp = simd.u32_splat(p);
    let vp0i = simd.u32_splat(p0i);
    let step = simd.u32_splat(mp_mmul(pow[lanes - 1], z, p, p0i));
    let mut j = lanes;
    while j < len {
        let v = mp_mmul_vec(simd, simd.u32_load(&pow[j - lanes..]), step, vp, vp0i);
        simd.u32_store(v, &mut pow[j..]);
        j += lanes;
    }
    j
}

/// [mod_small_signed_many] for sets of fewer integers than a vector has lanes. `acc_lanes` receives
/// the residues of the words that share a lane.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn mod_small_narrow<S: Simd>(
    simd: S,
    src: &[u32],
    dlen: usize,
    p: u32,
    p0i: u32,
    r2: u32,
    rx: u32,
    out: &mut [u32],
    acc_lanes: &mut Buffer<u32, MAX_LANES>,
) {
    let mut acc_lanes = WipeOnDrop::new(acc_lanes);
    let lanes = S::U32_LANES;
    let n = out.len();
    let top = (dlen - 1) * n;

    // Dot product of the interleaved words with the power table.
    let mut pow = [0u32; SMALL_TABLE];
    fill_pow_table(simd, &mut pow, dlen, p, p0i, r2);
    let mut idx = [0u32; MAX_LANES];
    for (l, v) in idx[..lanes].iter_mut().enumerate() {
        *v = (l / n) as u32;
    }
    let vidx = simd.u32_load(&idx);
    let vp = simd.u32_splat(p);
    let vp0i = simd.u32_splat(p0i);
    let words = lanes / n;
    let mut acc = simd.u32_splat(0);
    let (mut m0, mut w0) = (0, 0);
    while m0 + lanes <= dlen * n {
        let w = simd.u32_load(&src[m0..]);
        let c = simd.u32_permute(simd.u32_load(&pow[w0..]), vidx);
        acc = mp_add_vec(simd, acc, mp_mmul_vec(simd, w, c, vp, vp0i), vp);
        m0 += lanes;
        w0 += words;
    }
    simd.u32_store(acc, &mut acc_lanes.0);
    for (k, o) in out.iter_mut().enumerate() {
        let mut r = 0;
        for &a in acc_lanes.0[..lanes].iter().skip(k).step_by(n) {
            r = mp_add(r, a, p);
        }
        for j in w0..dlen {
            r = mp_add(r, mp_mmul(src[j * n + k], pow[j], p, p0i), p);
        }
        *o = mp_sub(r, rx & (src[top + k] >> 30).wrapping_neg(), p);
    }
}

/// Writes `zint31::zint_mod_small_signed(&src[k..], dlen, n, ..)` into `out[k]` for every
/// `k < n`, where `rx = 2^(31 dlen) mod p`.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn mod_small_signed_many<S: Simd>(
    simd: S,
    src: &[u32],
    dlen: usize,
    n: usize,
    p: u32,
    p0i: u32,
    r2: u32,
    rx: u32,
    out: &mut [u32],
) {
    let out = &mut out[..n];
    if dlen == 0 {
        out.fill(0);
        return;
    }
    let lanes = S::U32_LANES;
    let top = (dlen - 1) * n;
    if n < lanes && lanes % n == 0 && lanes <= MAX_LANES && dlen + lanes <= SMALL_TABLE {
        mod_small_narrow(simd, src, dlen, p, p0i, r2, rx, out, &mut Buffer::blank());
        return;
    }

    // Horner's rule with one integer per lane.
    let vp = simd.u32_splat(p);
    let vp0i = simd.u32_splat(p0i);
    let vz = simd.u32_splat(mp_half(r2, p));
    let vrx = simd.u32_splat(rx);
    let zero = simd.u32_splat(0);
    let mut k = 0;
    while k + lanes <= n {
        let x = &src[k..];
        let mut r = zero;
        for j in (0..dlen).rev() {
            let w = mp_sub_vec(simd, simd.u32_load(&x[j * n..]), vp, vp);
            r = mp_add_vec(simd, mp_mmul_vec(simd, r, vz, vp, vp0i), w, vp);
        }
        let neg = simd.u32_sub(zero, simd.u32_shr::<30>(simd.u32_load(&x[top..])));
        r = mp_sub_vec(simd, r, simd.u32_and(vrx, neg), vp);
        simd.u32_store(r, &mut out[k..]);
        k += lanes;
    }
    for (k, o) in out.iter_mut().enumerate().skip(k) {
        *o = zint_mod_small_signed(&src[k..], dlen, n, p, p0i, r2, rx);
    }
}

struct ModSmallSignedOp<'a> {
    src: &'a [u32],
    dlen: usize,
    n: usize,
    p: u32,
    p0i: u32,
    r2: u32,
    rx: u32,
    out: &'a mut [u32],
}

impl<S: Simd> Operation<S> for ModSmallSignedOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        mod_small_signed_many(
            simd, self.src, self.dlen, self.n, self.p, self.p0i, self.r2, self.rx, self.out,
        );
    }
}

/// Executes [`mod_small_signed_many`] on the selected backend `simd`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn zint_mod_small_signed_many<S: Simd>(
    simd: S,
    src: &[u32],
    dlen: usize,
    n: usize,
    p: u32,
    p0i: u32,
    r2: u32,
    rx: u32,
    out: &mut [u32],
) {
    simd.execute(ModSmallSignedOp {
        src,
        dlen,
        n,
        p,
        p0i,
        r2,
        rx,
        out,
    });
}

/// `F -= f * k * 2^sc` over `Z[X]/(X^n + 1)`, like `poly::poly_sub_scaled`.
///
/// Addition modulo `2^(31 * flen_big)` lets each word accumulate the contributions of all `n` terms
/// before a single carry pass. When `n` divides `U32_LANES`, each vector spans all coefficients.
///
/// ```text
///   position m = v * n + j          (word v of coefficient j)
///   T[m] = F[m] + sum_i a(j, i) * fs[v * n + (j - i) mod n]
///   a(j, i) = -k[i] if j >= i, else +k[i]
/// ```
///
/// Each signed product `P` is split as `P = H * 2^31 + L` with `0 <= L < 2^31`. The `L` parts
/// stay at `m` and the `H` parts move to `m + n`, so all sums fit in 64 bits. A scalar pass
/// then propagates carries along each coefficient. Other shapes use the reference.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn poly_sub_scaled<S: Simd>(
    simd: S,
    logn: u32,
    big_f: &mut [u32],
    flen_big: usize,
    f: &[u32],
    flen: usize,
    k: &[u32],
    sc: u32,
) {
    if flen == 0 {
        return;
    }
    let (sch, scl) = divrem31(sc);
    let sch = sch as usize;
    if sch >= flen_big {
        return;
    }
    let n = 1usize << logn;
    let lanes = S::U32_LANES;
    if n > lanes || lanes > MAX_LANES {
        ref_poly_sub_scaled(logn, big_f, flen_big, f, flen, k, sc);
        return;
    }
    let big_f = &mut big_f[sch * n..flen_big * n];
    let flen = flen.min(flen_big - sch);
    match n {
        2 => sub_scaled_words(simd, big_f, f, flen, k, scl, &mut SubScaled::<2>::blank()),
        4 => sub_scaled_words(simd, big_f, f, flen, k, scl, &mut SubScaled::<4>::blank()),
        8 => sub_scaled_words(simd, big_f, f, flen, k, scl, &mut SubScaled::<8>::blank()),
        16 => sub_scaled_words(simd, big_f, f, flen, k, scl, &mut SubScaled::<16>::blank()),
        _ => ref_poly_sub_scaled(logn, big_f, flen_big - sch, f, flen, k, scl),
    }
}

/// Working values of [sub_scaled_words].
#[cfg_attr(test, derive(PartialEq))]
struct SubScaled<const N: usize> {
    /// Sign extension of each coefficient of `f`.
    sign: [u32; N],
    /// Magnitude, sign and bias of `k` for each term, the last two by even and odd lanes.
    abs_a: [[u32; MAX_LANES]; N],
    sign_e: [[u64; MAX_LANES / 2]; N],
    sign_o: [[u64; MAX_LANES / 2]; N],
    bias_e: [[u64; MAX_LANES / 2]; N],
    bias_o: [[u64; MAX_LANES / 2]; N],
    /// Words that do not fill a vector.
    words: [u32; MAX_LANES],
    /// Carry of each coefficient, and the sums that it is added to.
    cc: [i64; N],
    sum_e: [u64; MAX_LANES / 2],
    sum_o: [u64; MAX_LANES / 2],
}

impl<const N: usize> SubScaled<N> {
    const fn blank() -> Self {
        Self {
            sign: [0; N],
            abs_a: [[0; MAX_LANES]; N],
            sign_e: [[0; MAX_LANES / 2]; N],
            sign_o: [[0; MAX_LANES / 2]; N],
            bias_e: [[0; MAX_LANES / 2]; N],
            bias_o: [[0; MAX_LANES / 2]; N],
            words: [0; MAX_LANES],
            cc: [0; N],
            sum_e: [0; MAX_LANES / 2],
            sum_o: [0; MAX_LANES / 2],
        }
    }
}

impl<const N: usize> Zeroize for SubScaled<N> {
    fn zeroize(&mut self) {
        *self = Self::blank();
        optimization_barrier(self);
    }
}

/// Body of [`poly_sub_scaled`] for `n = N <= U32_LANES`. `fw` holds the words of `F` from
/// word `sch` on, and `f` has `flen >= 1` words per coefficient.
#[inline(always)]
fn sub_scaled_words<S: Simd, const N: usize>(
    simd: S,
    fw: &mut [u32],
    f: &[u32],
    flen: usize,
    k: &[u32],
    scl: u32,
    scratch: &mut SubScaled<N>,
) {
    let mut scratch = WipeOnDrop::new(scratch);
    let SubScaled {
        sign,
        abs_a,
        sign_e,
        sign_o,
        bias_e,
        bias_o,
        words,
        cc,
        sum_e,
        sum_o,
    } = &mut *scratch;
    let lanes = S::U32_LANES;
    let total = fw.len();
    let fend = flen * N;
    for (c, s) in sign.iter_mut().enumerate() {
        *s = (f[fend - N + c] >> 30).wrapping_neg() >> 1;
    }

    /// Bias each signed product by `2^62`. This keeps it nonnegative and preserves its low 31 bits.
    const BIAS: u64 = 1 << 62;

    let mut perm = [[0u32; MAX_LANES]; N];

    // Only the public indices choose the rotation and the negacyclic sign. Extract the sign of the
    // secret coefficient with a mask, including for i32::MIN.
    for i in 0..N {
        let kpos = k[i] as i32;
        let kneg = kpos.wrapping_neg();
        for l in 0..lanes {
            let j = l % N;
            let a = if j >= i { kneg } else { kpos };
            perm[i][l] = (l - j + (j + N - i) % N) as u32;
            let sign_bit = a >> 31;
            abs_a[i][l] = (a ^ sign_bit).wrapping_sub(sign_bit) as u32;
            let mask = sign_bit as u64;
            let (sign, bias) = if l % 2 == 0 {
                (&mut sign_e[i][l / 2], &mut bias_e[i][l / 2])
            } else {
                (&mut sign_o[i][l / 2], &mut bias_o[i][l / 2])
            };
            *sign = mask;
            *bias = BIAS.wrapping_sub(mask);
        }
    }
    let mut shift_idx = [0u32; MAX_LANES];
    for (l, v) in shift_idx[..lanes].iter_mut().enumerate() {
        *v = (l + lanes - N) as u32;
    }
    let vshift = simd.u32_load(&shift_idx);
    let lo32 = simd.u64_splat(0xFFFF_FFFF);
    let hi32 = simd.u64_splat(0xFFFF_FFFF_0000_0000);
    let m31_32 = simd.u32_splat(W31);
    let m31 = simd.u64_splat(u64::from(W31));
    let unbias = simd.u64_splat((N as u64) << 31);
    let lsh = simd.u32_splat(1 << scl);
    let rsh = simd.u32_splat(1 << (scl + 1));

    let mut hi_e_prev = unbias;
    let mut hi_o_prev = unbias;
    let mut m0 = 0;
    while m0 < total {
        // fs = ((w << scl) mod 2^31) | (w_prev >> (31 - scl)), where w_prev is the word
        // below w in the same coefficient.
        let w = load_sign_extended(simd, f, fend, sign, m0 + N, words);
        let wp = load_sign_extended(simd, f, fend, sign, m0, words);
        let up_e = simd.u64_shr::<32>(simd.u32_mul_even(wp, rsh));
        let up_o = simd.u64_and(simd.u32_mul_odd(wp, rsh), hi32);
        let fs = simd.u32_or(
            simd.u32_and(simd.u32_mul(w, lsh), m31_32),
            simd.u64_as_u32(simd.u64_or(up_e, up_o)),
        );

        let mut lo_e = simd.u64_splat(0);
        let mut lo_o = lo_e;
        let mut hi_e = lo_e;
        let mut hi_o = lo_e;
        for i in 0..N {
            let x = simd.u32_permute(fs, simd.u32_load(&perm[i]));
            let a = simd.u32_load(&abs_a[i]);
            let pe = simd.u64_add(
                simd.u64_xor(simd.u32_mul_even(x, a), simd.u64_load(&sign_e[i])),
                simd.u64_load(&bias_e[i]),
            );
            let po = simd.u64_add(
                simd.u64_xor(simd.u32_mul_odd(x, a), simd.u64_load(&sign_o[i])),
                simd.u64_load(&bias_o[i]),
            );
            lo_e = simd.u64_add(lo_e, simd.u64_and(pe, m31));
            lo_o = simd.u64_add(lo_o, simd.u64_and(po, m31));
            hi_e = simd.u64_add(hi_e, simd.u64_shr::<31>(pe));
            hi_o = simd.u64_add(hi_o, simd.u64_shr::<31>(po));
        }

        // Add F and the high parts from N positions below, removing the biases.
        let count = lanes.min(total - m0);
        let d = if count == lanes {
            simd.u32_load(&fw[m0..])
        } else {
            words.fill(0);
            words[..count].copy_from_slice(&fw[m0..]);
            simd.u32_load(words)
        };
        let d = simd.u32_as_u64(d);
        let in_e = simd.u32_as_u64(simd.u32_permute2(
            simd.u64_as_u32(hi_e_prev),
            simd.u64_as_u32(hi_e),
            vshift,
        ));
        let in_o = simd.u32_as_u64(simd.u32_permute2(
            simd.u64_as_u32(hi_o_prev),
            simd.u64_as_u32(hi_o),
            vshift,
        ));
        let te = simd.u64_add(
            simd.u64_add(simd.u64_and(d, lo32), lo_e),
            simd.u64_sub(in_e, unbias),
        );
        let to = simd.u64_add(
            simd.u64_add(simd.u64_shr::<32>(d), lo_o),
            simd.u64_sub(in_o, unbias),
        );
        simd.u64_store(te, sum_e);
        simd.u64_store(to, sum_o);
        hi_e_prev = hi_e;
        hi_o_prev = hi_o;

        // Propagate signed carries along each coefficient, one word of all N coefficients
        // at a time. count is a multiple of N, and N is even.
        let mut l = 0;
        while l < count {
            for (j, c) in cc.iter_mut().enumerate() {
                let sum = if j % 2 == 0 {
                    sum_e[(l + j) / 2]
                } else {
                    sum_o[(l + j) / 2]
                };
                let z = (sum as i64) + *c;
                fw[m0 + l + j] = (z as u32) & W31;
                *c = z >> 31;
            }
            l += N;
        }
        m0 += lanes;
    }
}

/// Loads the `U32_LANES` words at index `p` of the sequence made of one zero word per
/// coefficient, then `f[..fend]`, then the per-coefficient sign words repeated.
#[inline(always)]
fn load_sign_extended<S: Simd, const N: usize>(
    simd: S,
    f: &[u32],
    fend: usize,
    sign: &[u32; N],
    p: usize,
    words: &mut [u32; MAX_LANES],
) -> S::U32 {
    let lanes = S::U32_LANES;
    if p >= N && p - N + lanes <= fend {
        return simd.u32_load(&f[p - N..]);
    }
    words.fill(0);
    for (l, w) in words[..lanes].iter_mut().enumerate() {
        let q = p + l;
        if q >= N {
            *w = if q - N < fend { f[q - N] } else { sign[q % N] };
        }
    }
    simd.u32_load(words)
}

struct PolySubScaledOp<'a> {
    logn: u32,
    big_f: &'a mut [u32],
    flen_big: usize,
    f: &'a [u32],
    flen: usize,
    k: &'a [u32],
    sc: u32,
}

impl<S: Simd> Operation<S> for PolySubScaledOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        poly_sub_scaled(
            simd,
            self.logn,
            self.big_f,
            self.flen_big,
            self.f,
            self.flen,
            self.k,
            self.sc,
        );
    }
}

/// Executes [`poly_sub_scaled`] on the selected backend `simd`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn zint_poly_sub_scaled<S: Simd>(
    simd: S,
    logn: u32,
    big_f: &mut [u32],
    flen_big: usize,
    f: &[u32],
    flen: usize,
    k: &[u32],
    sc: u32,
) {
    simd.execute(PolySubScaledOp {
        logn,
        big_f,
        flen_big,
        f,
        flen,
        k,
        sc,
    });
}

/// Garner's step for one integer with the scalar reference arithmetic.
#[inline(always)]
fn crt_step_scalar(x: &mut [u32], n: usize, q: &[u32], p: u32, p0i: u32, r2: u32, s: u32) {
    let i = q.len();
    let xr = zint_mod_small_unsigned(x, i, n, p, p0i, r2);
    let xt = mp_mmul(s, mp_sub(x[i * n], xr, p), p, p0i);
    zint_add_mul_small(x, n, q, xt);
}

/// CRT reconstruction with one integer per lane, for `n >= U32_LANES`. Leftover integers
/// use the scalar reference.
#[inline(always)]
fn rebuild_wide<S: Simd>(
    simd: S,
    xx: &mut [u32],
    xlen: usize,
    n: usize,
    num_sets: usize,
    normalize_signed: bool,
    tmp: &mut [u32],
) {
    let lanes = S::U32_LANES;
    let nv = n - n % lanes;
    tmp[0] = PRIMES[0].p;
    for i in 1..xlen {
        let pr = &PRIMES[i];
        let (p, p0i, r2, s) = (pr.p, pr.p0i, pr.R2, pr.s);
        let vp = simd.u32_splat(p);
        let vp0i = simd.u32_splat(p0i);
        let vz = simd.u32_splat(mp_half(r2, p));
        let vs = simd.u32_splat(s);
        let q = &tmp[..i];
        for set in xx.chunks_exact_mut(n * xlen).take(num_sets) {
            let mut k = 0;
            while k < nv {
                crt_step_lanes(simd, &mut set[k..], n, q, vp, vp0i, vz, vs);
                k += lanes;
            }
            for k in nv..n {
                crt_step_scalar(&mut set[k..], n, q, p, p0i, r2, s);
            }
        }
        tmp[i] = zint_mul_small(&mut tmp[..i], p);
    }

    if normalize_signed {
        let m = &tmp[..xlen];
        for set in xx.chunks_exact_mut(n * xlen).take(num_sets) {
            let mut k = 0;
            while k < nv {
                norm_zero_lanes(simd, &mut set[k..], n, m);
                k += lanes;
            }
            for k in nv..n {
                zint_norm_zero(&mut set[k..], n, m);
            }
        }
    }
}

/// Working values of [rebuild_narrow].
#[cfg_attr(test, derive(PartialEq))]
struct Narrow {
    /// Copies of all sets.
    buf: [u32; SMALL_BUF],
    /// Partial residues by lane.
    acc_lanes: [u32; MAX_LANES],
    /// Garner's digit of each integer, and its repetition over a vector.
    t: [u32; MAX_LANES],
    t_lanes: [u32; MAX_LANES],
}

impl Narrow {
    const fn blank() -> Self {
        Self {
            buf: [0; SMALL_BUF],
            acc_lanes: [0; MAX_LANES],
            t: [0; MAX_LANES],
            t_lanes: [0; MAX_LANES],
        }
    }
}

impl Zeroize for Narrow {
    fn zeroize(&mut self) {
        *self = Self::blank();
        optimization_barrier(self);
    }
}

/// CRT reconstruction for `n < U32_LANES`, with `n` dividing `U32_LANES`.
///
/// A vector holds `U32_LANES / n` consecutive words of all `n` integers. This layout evaluates
/// independent terms of the same residue in parallel.
///
/// ```text
///   residue:  x mod p = sum_j w[j] * 2^(31 j) mod p     (dot product with a table)
///   update:   z[j] = w[j] + t * q[j]                     (independent per word)
///             w'[j] = (z[j] mod 2^31) + (z[j - 1] >> 31) (one-word carry, no chain)
/// ```
///
/// Each intermediate word fits in 32 bits. One final pass propagates the carries. If the inputs
/// exceed the local buffers, return `false` without modifying them.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn rebuild_narrow<S: Simd>(
    simd: S,
    xx: &mut [u32],
    xlen: usize,
    n: usize,
    num_sets: usize,
    normalize_signed: bool,
    tmp: &mut [u32],
    scratch: &mut Narrow,
) -> bool {
    let lanes = S::U32_LANES;
    let seg = (n * xlen).next_multiple_of(lanes) + lanes;
    if lanes > MAX_LANES
        || lanes % n != 0
        || seg * num_sets > SMALL_BUF
        || xlen + 2 * lanes + 1 > SMALL_TABLE
    {
        return false;
    }

    let mut scratch = WipeOnDrop::new(scratch);
    let Narrow {
        buf,
        acc_lanes,
        t,
        t_lanes,
    } = &mut *scratch;

    // Copy every set into a zero-padded buffer so that whole vectors stay in bounds.
    for (dst, src) in buf
        .chunks_exact_mut(seg)
        .zip(xx.chunks_exact(n * xlen))
        .take(num_sets)
    {
        dst[..n * xlen].copy_from_slice(src);
    }

    // Lane l reads word l / n of a table and receives the carry of lane l - n.
    let words = lanes / n;
    let mut idx = [0u32; MAX_LANES];
    let mut shift_idx = [0u32; MAX_LANES];
    for l in 0..lanes {
        idx[l] = (l / n) as u32;
        shift_idx[l] = (l + lanes - n) as u32;
    }
    let vidx = simd.u32_load(&idx);
    let vshift = simd.u32_load(&shift_idx);
    let lo32 = simd.u64_splat(0xFFFF_FFFF);
    let m31 = simd.u64_splat(u64::from(W31));

    // pow[j] = 2^(31 j + 32) mod p for j < i and zero above. q holds the product of the
    // first i primes followed by zeros.
    let mut pow = [0u32; SMALL_TABLE];
    let mut q = [0u32; SMALL_TABLE];
    q[0] = PRIMES[0].p;
    for i in 1..xlen {
        let pr = &PRIMES[i];
        let (p, p0i, r2, s) = (pr.p, pr.p0i, pr.R2, pr.s);
        let vp = simd.u32_splat(p);
        let vp0i = simd.u32_splat(p0i);

        let end = fill_pow_table(simd, &mut pow, i, p, p0i, r2);
        pow[i..end].fill(0);

        for x in buf.chunks_exact_mut(seg).take(num_sets) {
            // Residues of the first i words of every integer.
            let mut acc = simd.u32_splat(0);
            let (mut m0, mut w0) = (0, 0);
            while m0 < i * n {
                let w = simd.u32_load(&x[m0..]);
                let c = simd.u32_permute(simd.u32_load(&pow[w0..]), vidx);
                acc = mp_add_vec(simd, acc, mp_mmul_vec(simd, w, c, vp, vp0i), vp);
                m0 += lanes;
                w0 += words;
            }
            simd.u32_store(acc, acc_lanes);
            for (k, tk) in t.iter_mut().enumerate().take(n) {
                let mut r = 0;
                for &a in acc_lanes[..lanes].iter().skip(k).step_by(n) {
                    r = mp_add(r, a, p);
                }
                *tk = mp_mmul(s, mp_sub(x[i * n + k], r, p), p, p0i);
                x[i * n + k] = 0;
            }
            for (l, tl) in t_lanes[..lanes].iter_mut().enumerate() {
                *tl = t[l % n];
            }
            let vt = simd.u32_load(t_lanes);

            // Add t * q to words 0..=i. Words above i hold residues below 2^31 and meet zero
            // multipliers and carries, so whole vectors leave them unchanged.
            let mut hi_prev = simd.u32_splat(0);
            let (mut m0, mut w0) = (0, 0);
            while m0 < (i + 1) * n {
                let a = simd.u32_permute(simd.u32_load(&q[w0..]), vidx);
                let d = simd.u32_as_u64(simd.u32_load(&x[m0..]));
                let ze = simd.u64_add(simd.u32_mul_even(vt, a), simd.u64_and(d, lo32));
                let zo = simd.u64_add(simd.u32_mul_odd(vt, a), simd.u64_shr::<32>(d));
                let lo = simd.u64_or(
                    simd.u64_and(ze, m31),
                    simd.u64_shl::<32>(simd.u64_and(zo, m31)),
                );
                let hi = simd.u64_or(
                    simd.u64_shr::<31>(ze),
                    simd.u64_shl::<32>(simd.u64_shr::<31>(zo)),
                );
                let hi = simd.u64_as_u32(hi);
                let carry = simd.u32_permute2(hi_prev, hi, vshift);
                simd.u32_store(simd.u32_add(simd.u64_as_u32(lo), carry), &mut x[m0..]);
                hi_prev = hi;
                m0 += lanes;
                w0 += words;
            }
        }
        q[i] = zint_mul_small(&mut q[..i], p);
    }

    // Propagate carries, normalize, and copy back.
    for (x, dst) in buf
        .chunks_exact_mut(seg)
        .zip(xx.chunks_exact_mut(n * xlen))
        .take(num_sets)
    {
        for k in 0..n {
            let mut cc = 0u64;
            for j in 0..xlen {
                let v = u64::from(x[j * n + k]) + cc;
                x[j * n + k] = (v as u32) & W31;
                cc = v >> 31;
            }
            if normalize_signed {
                zint_norm_zero(&mut x[k..], n, &q[..xlen]);
            }
        }
        dst.copy_from_slice(&x[..n * xlen]);
    }
    tmp[..xlen].copy_from_slice(&q[..xlen]);
    true
}

/// Rebuilds `num_sets` sets of `n` strided integers of `xlen` words from their RNS
/// representation, like `zint31::zint_rebuild_CRT`.
#[inline(always)]
pub(crate) fn rebuild_crt<S: Simd>(
    simd: S,
    xx: &mut [u32],
    xlen: usize,
    n: usize,
    num_sets: usize,
    normalize_signed: bool,
    tmp: &mut [u32],
) {
    if n < S::U32_LANES
        && rebuild_narrow(
            simd,
            xx,
            xlen,
            n,
            num_sets,
            normalize_signed,
            tmp,
            &mut Narrow::blank(),
        )
    {
        return;
    }
    rebuild_wide(simd, xx, xlen, n, num_sets, normalize_signed, tmp);
}

struct RebuildCrtOp<'a> {
    xx: &'a mut [u32],
    xlen: usize,
    n: usize,
    num_sets: usize,
    normalize_signed: bool,
    tmp: &'a mut [u32],
}

impl<S: Simd> Operation<S> for RebuildCrtOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        rebuild_crt(
            simd,
            self.xx,
            self.xlen,
            self.n,
            self.num_sets,
            self.normalize_signed,
            self.tmp,
        );
    }
}

/// Executes [`rebuild_crt`] on the selected backend `simd`. `tmp` must hold at least `xlen` words.
pub(crate) fn zint_rebuild_crt<S: Simd>(
    simd: S,
    xx: &mut [u32],
    xlen: usize,
    n: usize,
    num_sets: usize,
    normalize_signed: bool,
    tmp: &mut [u32],
) {
    simd.execute(RebuildCrtOp {
        xx,
        xlen,
        n,
        num_sets,
        normalize_signed,
        tmp,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fn_dsa::kgen::{mp31::mp_Rx31, zint31::zint_rebuild_CRT};
    use commonware_simd::{check_consistent, dispatch};

    /// Capacity in words of the fixed test buffers.
    const CAP: usize = 4096;

    struct CrtOp {
        xx: [u32; CAP],
        xlen: usize,
        n: usize,
        num_sets: usize,
        normalize_signed: bool,
    }

    impl<S: Simd> Operation<S> for CrtOp {
        type Output = ([u32; CAP], [u32; 400]);

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let mut xx = self.xx;
            let mut tmp = [0u32; 400];
            rebuild_crt(
                simd,
                &mut xx,
                self.xlen,
                self.n,
                self.num_sets,
                self.normalize_signed,
                &mut tmp,
            );
            (xx, tmp)
        }
    }

    /// Fills sets with residues, mostly random, with runs of extreme values.
    fn residues(xlen: usize, n: usize, num_sets: usize, seed: u64) -> [u32; CAP] {
        let mut xx = [0u32; CAP];
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        for set in 0..num_sets {
            for j in 0..xlen {
                let p = PRIMES[j].p;
                for k in 0..n {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let v = match (state >> 60) as u32 {
                        0 => 0,
                        1 => p - 1,
                        2 => (p - 1) / 2,
                        _ => (state % u64::from(p)) as u32,
                    };
                    xx[set * n * xlen + j * n + k] = v;
                }
            }
        }
        xx
    }

    struct ModSmallOp {
        src: [u32; CAP],
        dlen: usize,
        n: usize,
        prime: usize,
    }

    impl<S: Simd> Operation<S> for ModSmallOp {
        type Output = [u32; 64];

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let pr = &PRIMES[self.prime];
            let rx = mp_Rx31(self.dlen as u32, pr.p, pr.p0i, pr.R2);
            let mut out = [0u32; 64];
            mod_small_signed_many(
                simd,
                &self.src[..self.dlen * self.n],
                self.dlen,
                self.n,
                pr.p,
                pr.p0i,
                pr.R2,
                rx,
                &mut out,
            );
            out
        }
    }

    /// Signed reduction must agree with the scalar result for short and long inputs.
    #[test]
    fn mod_small_signed_matches_scalar_across_profiles() {
        // Vary limb count and stride independently, including zero limbs and partial vectors.
        let mut seed = 1000u64;
        for dlen in [0usize, 1, 2, 3, 7, 14, 27, 53, 104, 155, 308] {
            for n in [1usize, 2, 3, 4, 8, 16, 17, 32, 64] {
                if dlen * n > CAP {
                    continue;
                }

                // Mix zero and all-one limbs into the signed inputs.
                seed += 1;
                let mut src = [0u32; CAP];
                let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
                for v in src[..dlen * n].iter_mut() {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    *v = match state >> 61 {
                        0 => 0,
                        1 => W31,
                        _ => (state as u32) & W31,
                    };
                }

                // Reduce the same interleaved integers on every profile.
                let prime = (seed as usize * 7) % 300;
                let op = || ModSmallOp {
                    src,
                    dlen,
                    n,
                    prime,
                };
                check_consistent(op);
                let got = dispatch(op());

                // Compare one strided integer at a time with scalar reduction.
                let pr = &PRIMES[prime];
                let rx = mp_Rx31(dlen as u32, pr.p, pr.p0i, pr.R2);
                for k in 0..n {
                    let want = zint_mod_small_signed(&src[k..], dlen, n, pr.p, pr.p0i, pr.R2, rx);
                    assert_eq!(
                        got[k], want,
                        "the residue must agree at dlen={dlen}, n={n}, index {k}"
                    );
                }
            }
        }
    }

    struct SubScaledOp {
        logn: u32,
        big_f: [u32; CAP],
        flen_big: usize,
        f: [u32; CAP],
        flen: usize,
        k: [u32; 16],
        sc: u32,
    }

    impl<S: Simd> Operation<S> for SubScaledOp {
        type Output = [u32; CAP];

        #[inline(always)]
        fn portable(self, simd: S) -> Self::Output {
            let n = 1usize << self.logn;
            let mut big_f = self.big_f;
            poly_sub_scaled(
                simd,
                self.logn,
                &mut big_f[..self.flen_big * n],
                self.flen_big,
                &self.f[..self.flen * n],
                self.flen,
                &self.k[..n],
                self.sc,
            );
            big_f
        }
    }

    /// Scaled subtraction must preserve signed carries at limb and vector boundaries.
    #[test]
    fn poly_sub_scaled_matches_scalar_across_profiles() {
        // Include values around both the 31-bit limb boundary and the signed word limits.
        let mut state = 0x1234_5678_9ABC_DEF1u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let extremes = [
            0u32,
            1,
            0x7FFF_FFFF,
            0x8000_0000,
            0xFFFF_FFFF,
            0x3FFF_FFFF,
            0x4000_0000,
        ];

        // Vary both polynomial lengths, including a source wider than the destination.
        for logn in 0..=4u32 {
            let n = 1usize << logn;
            for (flen_big, flen) in [
                (1usize, 1usize),
                (2, 1),
                (5, 3),
                (14, 8),
                (40, 14),
                (78, 27),
                (155, 53),
                (60, 70),
            ] {
                if flen_big * n > 1000 || flen * n > CAP {
                    continue;
                }

                // Shift within a limb, across whole limbs, and up to the top of the destination.
                for sc in [
                    0u32,
                    1,
                    30,
                    31,
                    45,
                    31 * 3 + 7,
                    31 * 60,
                    31 * (flen_big as u32 - 1) + 29,
                ] {
                    // Mix signed multipliers and high bits that force carries between limbs.
                    let mut big_f = [0u32; CAP];
                    let mut f = [0u32; CAP];
                    let mut k = [0u32; 16];
                    for v in big_f[..flen_big * n].iter_mut() {
                        *v = (next() as u32) & W31;
                    }
                    for v in f[..flen * n].iter_mut() {
                        let r = next();
                        *v = if r >> 62 == 0 {
                            (r as u32 >> 1) | 0x4000_0000
                        } else {
                            r as u32 & W31
                        };
                    }
                    for v in k[..n].iter_mut() {
                        let r = next();
                        *v = match r >> 61 {
                            0 | 1 => extremes[(r % 7) as usize],
                            2 => (r as u32) & 0x3FF,
                            3 => ((r as u32) & 0x3FF).wrapping_neg(),
                            _ => r as u32,
                        };
                    }

                    // Run the same subtraction on each backend.
                    let op = || SubScaledOp {
                        logn,
                        big_f,
                        flen_big,
                        f,
                        flen,
                        k,
                        sc,
                    };
                    check_consistent(op);
                    let got = dispatch(op());

                    // Compare every limb with scalar subtraction from the same initial value.
                    let mut want = big_f;
                    ref_poly_sub_scaled(
                        logn,
                        &mut want[..flen_big * n],
                        flen_big,
                        &f[..flen * n],
                        flen,
                        &k[..n],
                        sc,
                    );
                    assert_eq!(
                        got, want,
                        "scaled subtraction must agree at logn={logn}, flen_big={flen_big}, flen={flen}, sc={sc}"
                    );
                }
            }
        }
    }

    /// Compare CRT reconstruction with the scalar result before and after signed normalization.
    #[test]
    fn rebuild_crt_matches_scalar_across_profiles() {
        // Cover one and two residue sets with different limb counts and strides.
        let mut seed = 0;
        for xlen in [1usize, 2, 3, 5, 14, 27, 53, 104, 155, 207, 308] {
            for n in [1usize, 2, 3, 4, 5, 8, 16, 17, 32, 64] {
                for num_sets in [1usize, 2] {
                    if n * xlen * num_sets > CAP {
                        continue;
                    }

                    // Exercise both unsigned and centered reconstruction.
                    for normalize_signed in [false, true] {
                        seed += 1;
                        let xx = residues(xlen, n, num_sets, seed);
                        let op = || CrtOp {
                            xx,
                            xlen,
                            n,
                            num_sets,
                            normalize_signed,
                        };
                        check_consistent(op);
                        let (got, got_tmp) = dispatch(op());

                        // Compare both the reconstructed integers and the scratch buffer.
                        let mut want = xx;
                        let mut want_tmp = [0u32; 400];
                        zint_rebuild_CRT(
                            &mut want,
                            xlen,
                            n,
                            num_sets,
                            normalize_signed,
                            &mut want_tmp,
                        );
                        assert_eq!(
                            got, want,
                            "CRT reconstruction must agree for xlen={xlen}, n={n}, sets={num_sets}, signed={normalize_signed}"
                        );
                        assert_eq!(got_tmp[..xlen], want_tmp[..xlen]);
                    }
                }
            }
        }
    }

    /// Runs the kernels for short sets, which keep secret words in memory.
    struct ShortSets;

    impl<S: Simd> Operation<S> for ShortSets {
        type Output = ();

        fn portable(self, simd: S) {
            let (n, len) = (2, 32);
            let words = residues(len, n, 2, 7);
            let pr = &PRIMES[0];
            let rx = mp_Rx31(len as u32, pr.p, pr.p0i, pr.R2);
            let mut acc_lanes = Buffer::blank();
            mod_small_narrow(
                simd,
                &words[..len * n],
                len,
                pr.p,
                pr.p0i,
                pr.R2,
                rx,
                &mut [0; 2],
                &mut acc_lanes,
            );
            assert!(acc_lanes == Buffer::blank());

            // The number of words does not fill a vector, which also uses the buffer for them.
            let mut scratch = SubScaled::<2>::blank();
            let mut big_f = words;
            sub_scaled_words(
                simd,
                &mut big_f[..(len + 1) * n],
                &words[len * n..][..9 * n],
                9,
                &[3, 5],
                4,
                &mut scratch,
            );
            assert!(scratch == SubScaled::blank());

            let mut scratch = Narrow::blank();
            let mut sets = words;
            assert!(rebuild_narrow(
                simd,
                &mut sets,
                len,
                n,
                2,
                true,
                &mut [0; 400],
                &mut scratch,
            ));
            assert!(scratch == Narrow::blank());
        }
    }

    #[test]
    fn kernels_for_short_sets_wipe_their_memory() {
        check_consistent(|| ShortSets);
        dispatch(ShortSets);
    }
}
