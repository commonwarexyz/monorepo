//! Pure-Rust distributed MPC primitives over GF(256) for Direct King-DN threshold UOV.
//!
//! Runtime-agnostic building blocks shared by commonware-consensus's networked P2P DKG,
//! proactive epoch resharing, and batched Direct King-DN presignature factory:
//!
//! - [RsCode]: Reed-Solomon evaluation, fast Lagrange reconstruction at 0 or arbitrary
//!   points, degree checks, and exact Berlekamp-Welch decoding with Byzantine blame.
//! - PRG-seeded Shamir & Vandermonde extraction: generates random degree-f sharings,
//!   (`[R]`_f, `[R]`_{2f}) double-sharings, and `[0]`_{2f} zero-sharings with O(1) per-party
//!   communication independent of committee size n.
//! - Local UOV linear maps: P1 * v, P1 * O + P2, and (P1 + P1^T) * O + P2 on secret-shared
//!   vectors/matrices with zero network communication.
//! - 128-bit RLC & exact GF(256)-linear Carter-Wegman BDOZ MACs (Gf32, Gf64, Gf128).

use crate::vinaigrette::{
    Error,
    field::{GF256_INV_TABLE, Gf32, Gf64, Gf128, Gf256, gf256_inv_ct, gf256_mul_ct},
    params::Params,
    simd_ops::{gf256_linear_comb_slices, gf256_matmul},
    threshold::{MacKeySize, VerifierMacKey},
    uov::{ExpandedPublicKey, compute_f2_from_o, compute_l_from_o},
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use zeroize::Zeroize;

/// Expands len pseudorandom bytes from (domain, seed, salt) using BLAKE3 XOF.
pub fn prg_expand(domain: &[u8], seed: &[u8; 16], salt: u64, len: usize) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(seed);
    h.update(&salt.to_le_bytes());
    let mut out = vec![0u8; len];
    h.finalize_xof().fill(&mut out);
    out
}

/// Evaluation point omega_id = (id + 1) as u8 in GF(256) \ {0} for participant id < 255.
#[inline]
pub const fn eval_point(id: usize) -> u8 {
    (id + 1) as u8
}

/// Evaluates a GF(256) polynomial with coeffs`[0..=deg]` at x using Horner's rule.
#[inline]
fn poly_eval_gf256(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf256_mul_ct(acc, x) ^ c;
    }
    acc
}

/// Computes Lagrange basis weights lambda_i for reconstructing f(target) from evaluations at xs.
pub fn lagrange_weights_at(xs: &[u8], target: u8) -> Vec<u8> {
    let k = xs.len();
    let mut weights = vec![0u8; k];
    for i in 0..k {
        let mut num = 1u8;
        let mut den = 1u8;
        for j in 0..k {
            if i == j {
                continue;
            }
            num = gf256_mul_ct(num, target ^ xs[j]);
            den = gf256_mul_ct(den, xs[i] ^ xs[j]);
        }
        weights[i] = gf256_mul_ct(num, GF256_INV_TABLE[den as usize]);
    }
    weights
}

/// Precomputed Reed-Solomon code over GF(256) for a fixed participant set ids and polynomial
/// degree.
#[derive(Clone, Debug)]
pub struct RsCode {
    /// Active participant IDs in canonical order.
    pub ids: Vec<usize>,
    /// Evaluation points xs`[i]` = (ids`[i]` + 1) as u8.
    pub xs: Vec<u8>,
    /// Maximum valid polynomial degree.
    pub degree: usize,
    /// Lagrange weights reconstructing f(0) from the first degree + 1 points.
    pub zero_weights_prefix: Vec<u8>,
    /// Interpolation matrix (n - (degree + 1)) x (degree + 1) predicting parity points
    /// xs`[degree+1..n]` from prefix points xs`[0..degree+1]`.
    parity_matrix: Vec<u8>,
}

/// Outcome of Berlekamp-Welch decoding over GF(256).
#[derive(Clone, Debug)]
pub struct DecodeOutcome {
    /// Reconstructed secret vector f(0).
    pub secret: Vec<u8>,
    /// Participant IDs whose received shares disagreed with the decoded codeword.
    pub cheaters: Vec<usize>,
}

impl RsCode {
    /// Constructs an RsCode for ids and degree (requires ids.len() > degree).
    pub fn new(ids: &[usize], degree: usize) -> Result<Self, Error> {
        if ids.is_empty() || ids.len() > 255 || ids.len() <= degree {
            return Err(Error::InvalidThreshold {
                t: degree + 1,
                n: ids.len(),
            });
        }
        let xs: Vec<u8> = ids.iter().map(|&id| eval_point(id)).collect();
        let k = degree + 1;
        let zero_weights_prefix = lagrange_weights_at(&xs[..k], 0);
        let n_par = ids.len() - k;
        let mut parity_matrix = vec![0u8; n_par * k];
        for p in 0..n_par {
            let w = lagrange_weights_at(&xs[..k], xs[k + p]);
            parity_matrix[p * k..(p + 1) * k].copy_from_slice(&w);
        }
        Ok(Self {
            ids: ids.to_vec(),
            xs,
            degree,
            zero_weights_prefix,
            parity_matrix,
        })
    }

    /// Maximum number of Byzantine share corruptions uniquely correctable by Berlekamp-Welch.
    #[inline]
    pub const fn max_correctable_errors(&self) -> usize {
        (self.ids.len().saturating_sub(self.degree + 1)) / 2
    }

    /// Fast optimistic check: verifies all n shares lie on a single degree-degree polynomial
    /// and returns f(0), or Err(Error::MacCheckFailed) if any share disagrees.
    pub fn check_and_interpolate(&self, shares: &[&[u8]]) -> Result<Vec<u8>, Error> {
        let n = self.ids.len();
        let k = self.degree + 1;
        if shares.len() != n {
            return Err(Error::InconsistentShares);
        }
        let len = shares[0].len();
        if shares.iter().any(|s| s.len() != len) {
            return Err(Error::InconsistentShares);
        }
        let prefix = &shares[..k];
        let n_par = n - k;
        for p in 0..n_par {
            let w = &self.parity_matrix[p * k..(p + 1) * k];
            let predicted = gf256_linear_comb_slices(w, prefix, len);
            if predicted != shares[k + p] {
                return Err(Error::MacCheckFailed);
            }
        }
        Ok(gf256_linear_comb_slices(
            &self.zero_weights_prefix,
            prefix,
            len,
        ))
    }

    /// Fast optimistic reconstruction at an arbitrary point target, checking all parity shares.
    pub fn check_and_eval_at(&self, shares: &[&[u8]], target: u8) -> Result<Vec<u8>, Error> {
        let n = self.ids.len();
        let k = self.degree + 1;
        if shares.len() != n {
            return Err(Error::InconsistentShares);
        }
        let len = shares[0].len();
        if shares.iter().any(|s| s.len() != len) {
            return Err(Error::InconsistentShares);
        }
        let prefix = &shares[..k];
        for p in 0..(n - k) {
            let w = &self.parity_matrix[p * k..(p + 1) * k];
            let predicted = gf256_linear_comb_slices(w, prefix, len);
            if predicted != shares[k + p] {
                return Err(Error::MacCheckFailed);
            }
        }
        let w = lagrange_weights_at(&self.xs[..k], target);
        Ok(gf256_linear_comb_slices(&w, prefix, len))
    }

    /// Exact Berlekamp-Welch decoding across len parallel symbols, returning f(0) and the
    /// exact set of cheating participant IDs whose shares deviated from the unique codeword.
    pub fn decode_with_blame(
        &self,
        shares: &[&[u8]],
        max_errors: usize,
    ) -> Result<DecodeOutcome, Error> {
        if let Ok(secret) = self.check_and_interpolate(shares) {
            return Ok(DecodeOutcome {
                secret,
                cheaters: Vec::new(),
            });
        }
        let n = self.ids.len();
        let k = self.degree + 1;
        let e = max_errors.min(self.max_correctable_errors());
        if e == 0 {
            return Err(Error::MacCheckFailed);
        }
        let len = shares[0].len();
        let mut cheater_flags = vec![false; n];
        let mut secret = vec![0u8; len];

        let q_terms = k + e;
        let cols = q_terms + e;
        let mut x_pows = vec![vec![0u8; q_terms.max(e + 1)]; n];
        for i in 0..n {
            let mut p = 1u8;
            for v in &mut x_pows[i] {
                *v = p;
                p = gf256_mul_ct(p, self.xs[i]);
            }
        }

        let mut mat = vec![0u8; n * (cols + 1)];
        for pos in 0..len {
            let mut y = vec![0u8; n];
            for i in 0..n {
                y[i] = shares[i][pos];
            }
            let mut ok = true;
            for p in 0..(n - k) {
                let mut pred = 0u8;
                for j in 0..k {
                    pred ^= gf256_mul_ct(self.parity_matrix[p * k + j], y[j]);
                }
                if pred != y[k + p] {
                    ok = false;
                    break;
                }
            }
            if ok {
                let mut s0 = 0u8;
                for j in 0..k {
                    s0 ^= gf256_mul_ct(self.zero_weights_prefix[j], y[j]);
                }
                secret[pos] = s0;
                continue;
            }

            let stride = cols + 1;
            mat.fill(0);
            for i in 0..n {
                let row = &mut mat[i * stride..(i + 1) * stride];
                for (j, dst) in row.iter_mut().take(q_terms).enumerate() {
                    *dst = x_pows[i][j];
                }
                let yi = y[i];
                for j in 0..e {
                    row[q_terms + j] = gf256_mul_ct(yi, x_pows[i][j]);
                }
                row[cols] = gf256_mul_ct(yi, x_pows[i][e]);
            }
            let Some(sol) = solve_overdetermined_gf256(&mut mat, n, cols) else {
                return Err(Error::MacCheckFailed);
            };
            let q_poly = &sol[..q_terms];
            let mut e_poly = vec![0u8; e + 1];
            e_poly[..e].copy_from_slice(&sol[q_terms..cols]);
            e_poly[e] = 1;
            let Some(f_poly) = poly_exact_div_gf256(q_poly, &e_poly) else {
                return Err(Error::MacCheckFailed);
            };
            if f_poly.len() > k {
                return Err(Error::MacCheckFailed);
            }
            let mut errs = 0usize;
            for i in 0..n {
                if poly_eval_gf256(&f_poly, self.xs[i]) != y[i] {
                    cheater_flags[i] = true;
                    errs += 1;
                }
            }
            if errs > e {
                return Err(Error::MacCheckFailed);
            }
            secret[pos] = f_poly.first().copied().unwrap_or(0);
        }

        let cheaters: Vec<usize> = cheater_flags
            .iter()
            .enumerate()
            .filter_map(|(i, &bad)| bad.then_some(self.ids[i]))
            .collect();
        Ok(DecodeOutcome { secret, cheaters })
    }
}

fn solve_overdetermined_gf256(mat: &mut [u8], rows: usize, cols: usize) -> Option<Vec<u8>> {
    let stride = cols + 1;
    let mut piv_cols = Vec::with_capacity(cols);
    let mut r = 0usize;
    for c in 0..cols {
        if r >= rows {
            break;
        }
        let mut piv = None;
        for row in r..rows {
            if mat[row * stride + c] != 0 {
                piv = Some(row);
                break;
            }
        }
        let Some(p) = piv else {
            continue;
        };
        if p != r {
            for k in c..stride {
                mat.swap(r * stride + k, p * stride + k);
            }
        }
        let inv = gf256_inv_ct(mat[r * stride + c]);
        for k in c..stride {
            mat[r * stride + k] = gf256_mul_ct(mat[r * stride + k], inv);
        }
        for row in 0..rows {
            if row == r {
                continue;
            }
            let fac = mat[row * stride + c];
            if fac != 0 {
                for k in c..stride {
                    let v = mat[r * stride + k];
                    mat[row * stride + k] ^= gf256_mul_ct(fac, v);
                }
            }
        }
        piv_cols.push((r, c));
        r += 1;
    }
    for row in r..rows {
        if mat[row * stride + cols] != 0 {
            return None;
        }
    }
    let mut sol = vec![0u8; cols];
    for &(row, col) in &piv_cols {
        sol[col] = mat[row * stride + cols];
    }
    Some(sol)
}

fn poly_exact_div_gf256(mut num: &[u8], mut den: &[u8]) -> Option<Vec<u8>> {
    while num.len() > 1 && *num.last().unwrap() == 0 {
        num = &num[..num.len() - 1];
    }
    while den.len() > 1 && *den.last().unwrap() == 0 {
        den = &den[..den.len() - 1];
    }
    if den.len() == 1 && den[0] == 0 {
        return None;
    }
    if num.len() == 1 && num[0] == 0 {
        return Some(vec![0]);
    }
    if num.len() < den.len() {
        return None;
    }
    let mut rem = num.to_vec();
    let dlen = den.len();
    let qlen = rem.len() - dlen + 1;
    let mut q = vec![0u8; qlen];
    let inv_lead = gf256_inv_ct(den[dlen - 1]);
    for i in (0..qlen).rev() {
        let c = gf256_mul_ct(rem[i + dlen - 1], inv_lead);
        q[i] = c;
        if c != 0 {
            for j in 0..dlen {
                rem[i + j] ^= gf256_mul_ct(c, den[j]);
            }
        }
    }
    if rem.iter().any(|&v| v != 0) {
        return None;
    }
    while q.len() > 1 && *q.last().unwrap() == 0 {
        q.pop();
    }
    Some(q)
}

/// Standard Shamir dealing of secret (length len) at polynomial degree over GF(256)
/// for active_ids. Returns active_ids.len() share vectors of length len.
pub fn shamir_deal_gf256(
    rng: &mut impl CryptoRng,
    secret: &[u8],
    degree: usize,
    active_ids: &[usize],
) -> Vec<Vec<u8>> {
    let m = active_ids.len();
    let len = secret.len();
    if degree == 0 {
        return vec![secret.to_vec(); m];
    }
    let mut coeffs = vec![0u8; (degree + 1) * len];
    coeffs[..len].copy_from_slice(secret);
    rng.fill_bytes(&mut coeffs[len..]);

    let mut vand = vec![0u8; m * (degree + 1)];
    for (p, &id) in active_ids.iter().enumerate() {
        let x = eval_point(id);
        let mut xp = 1u8;
        for d in 0..=degree {
            vand[p * (degree + 1) + d] = xp;
            xp = gf256_mul_ct(xp, x);
        }
    }
    let flat = gf256_matmul(&vand, m, degree + 1, &coeffs, len);
    coeffs.zeroize();
    (0..m)
        .map(|p| flat[p * len..(p + 1) * len].to_vec())
        .collect()
}

/// PRG-seeded Shamir dealing of a uniform random degree-degree sharing of length len.
///
/// The first degree peers in active_ids (plus the secret f(0)) are sampled directly from
/// pair_seeds (zero bytes transmitted to those peers); only the remaining m - degree peers
/// receive explicit share bytes.
pub fn prg_shamir_deal_random_gf256(
    domain: &[u8],
    dealer_secret_seed: &[u8; 16],
    pair_seeds: &[[u8; 16]],
    salt: u64,
    len: usize,
    degree: usize,
    active_ids: &[usize],
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let m = active_ids.len();
    debug_assert_eq!(pair_seeds.len(), m);
    debug_assert!(degree < m);
    let k = degree + 1;
    let mut known_xs = Vec::with_capacity(k);
    known_xs.push(0u8);
    for &id in &active_ids[..degree] {
        known_xs.push(eval_point(id));
    }
    let mut known_rows = Vec::with_capacity(k);
    known_rows.push(prg_expand(domain, dealer_secret_seed, salt, len));
    for seed in &pair_seeds[..degree] {
        known_rows.push(prg_expand(domain, seed, salt, len));
    }
    let known_refs: Vec<&[u8]> = known_rows.iter().map(Vec::as_slice).collect();

    let mut all_shares = Vec::with_capacity(m);
    let mut wire_msgs = Vec::with_capacity(m);
    for p in 0..degree {
        all_shares.push(known_rows[1 + p].clone());
        wire_msgs.push(Vec::new());
    }
    for &id in &active_ids[degree..m] {
        let w = lagrange_weights_at(&known_xs, eval_point(id));
        let sh = gf256_linear_comb_slices(&w, &known_refs, len);
        wire_msgs.push(sh.clone());
        all_shares.push(sh);
    }
    (all_shares, wire_msgs)
}

/// PRG-seeded Shamir dealing of a uniform random degree-degree sharing of ZERO (f(0) = 0).
///
/// The first degree peers in active_ids expand their share directly from pair_seeds (zero bytes
/// sent to them). Only the remaining m - degree peers receive explicit bytes.
pub fn prg_shamir_deal_zero_gf256(
    domain: &[u8],
    pair_seeds: &[[u8; 16]],
    salt: u64,
    len: usize,
    degree: usize,
    active_ids: &[usize],
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let m = active_ids.len();
    debug_assert_eq!(pair_seeds.len(), m);
    debug_assert!(degree < m);
    let k = degree + 1;
    let mut known_xs = Vec::with_capacity(k);
    known_xs.push(0u8);
    for &id in &active_ids[..degree] {
        known_xs.push(eval_point(id));
    }
    let mut known_rows = Vec::with_capacity(degree);
    for seed in &pair_seeds[..degree] {
        known_rows.push(prg_expand(domain, seed, salt, len));
    }
    let known_refs: Vec<&[u8]> = known_rows.iter().map(Vec::as_slice).collect();

    let mut all_shares = Vec::with_capacity(m);
    let mut wire_msgs = Vec::with_capacity(m);
    for row in &known_rows {
        all_shares.push(row.clone());
        wire_msgs.push(Vec::new());
    }
    for &id in &active_ids[degree..m] {
        let w = lagrange_weights_at(&known_xs, eval_point(id));
        let sh = gf256_linear_comb_slices(&w[1..], &known_refs, len);
        wire_msgs.push(sh.clone());
        all_shares.push(sh);
    }
    (all_shares, wire_msgs)
}

/// PRG-seeded double-sharing of the SAME uniform secret R at both deg_low = f and deg_high = 2f.
///
/// Combined with Vandermonde extraction of f + 1 sharings from n dealers, each validator sends
/// O(1) bytes per output double-sharing element independent of committee size n.
#[allow(clippy::too_many_arguments)]
pub fn prg_double_share_deal_gf256(
    domain_lo: &[u8],
    domain_hi: &[u8],
    dealer_secret_seed: &[u8; 16],
    pair_seeds: &[[u8; 16]],
    salt: u64,
    len: usize,
    deg_low: usize,
    deg_high: usize,
    active_ids: &[usize],
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let m = active_ids.len();
    debug_assert_eq!(pair_seeds.len(), m);
    debug_assert!(deg_low < deg_high && deg_high < m);

    let secret = prg_expand(domain_lo, dealer_secret_seed, salt, len);

    let mut xs_lo = Vec::with_capacity(deg_low + 1);
    xs_lo.push(0u8);
    let mut rows_lo = Vec::with_capacity(deg_low + 1);
    rows_lo.push(secret.clone());
    for (p, &id) in active_ids[..deg_low].iter().enumerate() {
        xs_lo.push(eval_point(id));
        rows_lo.push(prg_expand(domain_lo, &pair_seeds[p], salt, len));
    }
    let refs_lo: Vec<&[u8]> = rows_lo.iter().map(Vec::as_slice).collect();

    let mut xs_hi = Vec::with_capacity(deg_high + 1);
    xs_hi.push(0u8);
    let mut rows_hi = Vec::with_capacity(deg_high + 1);
    rows_hi.push(secret);
    for (p, &id) in active_ids[..deg_high].iter().enumerate() {
        xs_hi.push(eval_point(id));
        rows_hi.push(prg_expand(domain_hi, &pair_seeds[p], salt, len));
    }
    let refs_hi: Vec<&[u8]> = rows_hi.iter().map(Vec::as_slice).collect();

    let mut wire_lo = Vec::with_capacity(m);
    let mut wire_hi = Vec::with_capacity(m);
    for (p, &id) in active_ids.iter().enumerate() {
        if p < deg_low {
            wire_lo.push(Vec::new());
        } else {
            let w = lagrange_weights_at(&xs_lo, eval_point(id));
            wire_lo.push(gf256_linear_comb_slices(&w, &refs_lo, len));
        }
        if p < deg_high {
            wire_hi.push(Vec::new());
        } else {
            let w = lagrange_weights_at(&xs_hi, eval_point(id));
            wire_hi.push(gf256_linear_comb_slices(&w, &refs_hi, len));
        }
    }
    (wire_lo, wire_hi)
}

/// Applies an out_count x inputs.len() Vandermonde extraction matrix over GF(256) to extract
/// out_count uniform independent sharings from inputs.len() dealer contributions.
pub fn vandermonde_extract_gf256(inputs: &[&[u8]], out_count: usize) -> Vec<Vec<u8>> {
    let m = inputs.len();
    if m == 0 || out_count == 0 {
        return vec![Vec::new(); out_count];
    }
    let len = inputs[0].len();
    let mut in_flat = Vec::with_capacity(m * len);
    for row in inputs {
        debug_assert_eq!(row.len(), len);
        in_flat.extend_from_slice(row);
    }
    let mut vand = vec![0u8; out_count * m];
    for r in 0..out_count {
        for c in 0..m {
            let alpha = eval_point(c);
            vand[r * m + c] = Gf256(alpha).pow(r as u32).0;
        }
    }
    let out_flat = gf256_matmul(&vand, out_count, m, &in_flat, len);
    (0..out_count)
        .map(|r| out_flat[r * len..(r + 1) * len].to_vec())
        .collect()
}

/// Local linear multiplication W = P1 * v (shape V x M, zero network) for a secret-shared
/// vinegar vector v_share (length V).
pub fn local_p1_mul_v_gf256<P: Params>(p1: &[u8], v_share: &[u8]) -> Vec<u8> {
    debug_assert_eq!(v_share.len(), P::V);
    let mut w = vec![0u8; P::V * P::M];
    let mut p1_idx = 0usize;
    for i in 0..P::V {
        let row_len = P::V - i;
        let v_sub = &v_share[i..P::V];
        let p1_slice = &p1[p1_idx * P::M..(p1_idx + row_len) * P::M];
        let row = gf256_matmul(v_sub, 1, row_len, p1_slice, P::M);
        w[i * P::M..(i + 1) * P::M].copy_from_slice(&row);
        p1_idx += row_len;
    }
    w
}

/// Local linear computation of `[P1 * O + P2]`_f on a secret-shared O_share (V x O).
pub fn local_f2_from_o_share<P: Params>(p1: &[u8], p2: Option<&[u8]>, o_share: &[u8]) -> Vec<u8> {
    p2.map_or_else(
        || {
            let zeros = vec![0u8; P::P2_BYTES];
            compute_f2_from_o::<P>(p1, &zeros, o_share)
        },
        |p2_bytes| compute_f2_from_o::<P>(p1, p2_bytes, o_share),
    )
}

/// Local linear computation of `[L]`_f = `[(P1 + P1^T) * O + P2]`_f on a secret-shared O_share.
pub fn local_l_from_o_share<P: Params>(p1: &[u8], p2: &[u8], o_share: &[u8]) -> Vec<u8> {
    compute_l_from_o::<P>(p1, p2, o_share)
}

/// Computes a 128-bit random linear combination sum_i chi_i * data`[i]` in GF(2^128)
/// (exact GF(256)-linear) where chi_i are derived deterministically from chal.
pub fn rlc_gf256_128(chal: &[u8; 32], data: &[u8]) -> [u8; 16] {
    if data.is_empty() {
        return [0u8; 16];
    }
    let mut h = blake3::Hasher::new();
    h.update(b"_COMMONWARE_CRYPTOGRAPHY_VINAIGRETTE_RLC128");
    h.update(chal);
    let mut chi_bytes = vec![0u8; data.len() * 16];
    h.finalize_xof().fill(&mut chi_bytes);
    let res = gf256_matmul(data, 1, data.len(), &chi_bytes, 16);
    res.try_into().expect("16 bytes")
}

/// Evaluates an exact GF(256)-linear Carter-Wegman MAC over GF(2^64) on cols columns of
/// length P::N. alpha_pows is P::N * 8 bytes; output is cols * 8 bytes.
pub fn eval_bdoz_mac_gf64<P: Params>(mat_cm: &[u8], cols: usize, alpha_pows: &[u8]) -> Vec<u8> {
    debug_assert_eq!(mat_cm.len(), cols * P::N);
    debug_assert_eq!(alpha_pows.len(), P::N * 8);
    gf256_matmul(mat_cm, cols, P::N, alpha_pows, 8)
}

/// Evaluates an exact GF(256)-linear Carter-Wegman MAC over GF(2^128) on cols columns of
/// length P::N. alpha_pows is P::N * 16 bytes; output is cols * 16 bytes.
pub fn eval_bdoz_mac_gf128<P: Params>(mat_cm: &[u8], cols: usize, alpha_pows: &[u8]) -> Vec<u8> {
    debug_assert_eq!(mat_cm.len(), cols * P::N);
    debug_assert_eq!(alpha_pows.len(), P::N * 16);
    gf256_matmul(mat_cm, cols, P::N, alpha_pows, 16)
}

/// Evaluates an exact GF(256)-linear Carter-Wegman MAC over GF(2^32) on cols columns of
/// length P::N. alpha_pows is P::N * 4 bytes; output is cols * 4 bytes.
pub fn eval_bdoz_mac_gf32<P: Params>(mat_cm: &[u8], cols: usize, alpha_pows: &[u8]) -> Vec<u8> {
    debug_assert_eq!(mat_cm.len(), cols * P::N);
    debug_assert_eq!(alpha_pows.len(), P::N * 4);
    gf256_matmul(mat_cm, cols, P::N, alpha_pows, 4)
}

/// Expands a verifier's MAC pad vector beta`[0..=M]` of length (P::M + 1) * width bytes from a
/// 16-byte seed.
pub fn expand_verifier_pad<P: Params>(seed: &[u8; 16], width: usize) -> Vec<u8> {
    prg_expand(
        b"_COMMONWARE_CRYPTOGRAPHY_VINAIGRETTE_VERIFIER_PAD",
        seed,
        width as u64,
        (P::M + 1) * width,
    )
}

/// Builds alpha_pows = `[alpha^1, alpha^2, ..., alpha^N]` in GF(2^32), GF(2^64), or GF(2^128).
pub fn verifier_alpha_pows_bytes<P: Params>(key: &VerifierMacKey<P>, size: MacKeySize) -> Vec<u8> {
    match size {
        MacKeySize::Bits32 => {
            let mut out = Vec::with_capacity(P::N * 4);
            let mut pow = key.alpha32();
            for _ in 0..P::N {
                out.extend_from_slice(&pow.0);
                pow *= key.alpha32();
            }
            out
        }
        MacKeySize::Bits64 => {
            let mut out = Vec::with_capacity(P::N * 8);
            let mut pow = key.alpha64();
            for _ in 0..P::N {
                out.extend_from_slice(&pow.0);
                pow *= key.alpha64();
            }
            out
        }
        MacKeySize::Bits128 => {
            let mut out = Vec::with_capacity(P::N * 16);
            let mut pow = key.alpha128();
            for _ in 0..P::N {
                out.extend_from_slice(&pow.0);
                pow *= key.alpha128();
            }
            out
        }
    }
}

/// Evaluates the Carter-Wegman MAC sum_{i=0..N-1} alpha^(i+1) * vec_s`[i]` directly.
pub fn eval_mac_on_sig_vector(vec_s: &[u8], alpha_pows: &[u8], width: usize) -> Vec<u8> {
    debug_assert_eq!(alpha_pows.len(), vec_s.len() * width);
    gf256_matmul(vec_s, 1, vec_s.len(), alpha_pows, width)
}

/// Verifier-side dot product of a (P::M + 1) * width pad matrix with `[target; 1]`.
pub fn eval_pad_on_target(pad_cols: &[u8], target: &[u8], width: usize) -> Vec<u8> {
    let m = target.len();
    debug_assert_eq!(pad_cols.len(), (m + 1) * width);
    let mut t_ext = Vec::with_capacity(m + 1);
    t_ext.extend_from_slice(target);
    t_ext.push(1);
    gf256_matmul(&t_ext, 1, m + 1, pad_cols, width)
}

/// Distributed epoch key share held by a single validator after P2P DKG or proactive resharing.
#[derive(Clone)]
pub struct DistributedKeyShare<P: Params> {
    /// Committee size n.
    pub n: usize,
    /// MPC Shamir polynomial degree `f = M::max_faults(n)`.
    pub degree: usize,
    /// Online signing polynomial threshold `t = (n + f) / 2 + 1` (degree `t - 1`).
    pub signing_threshold: usize,
    /// Zero-based participant index 0..n.
    pub index: usize,
    /// Compact UOV public key seed_pk || P3 (constant across proactive resharings).
    pub cpk: Vec<u8>,
    /// Pre-expanded public key (P1, P2, P3).
    pub epk: ExpandedPublicKey<P>,
    /// Degree-f Shamir share of secret oil matrix O (P::V * P::O bytes).
    pub o_share: Vec<u8>,
    /// Degree-f Shamir share of linear map L = (P1 + P1^T) O + P2 (P::P2_BYTES bytes).
    pub l_share: Vec<u8>,
    /// This validator's secret per-verifier MAC key.
    pub verifier_mac_key: VerifierMacKey<P>,
    /// MAC key width configured for per-verifier MACs (4, 8, or 16 bytes).
    pub mac_key_size: MacKeySize,
    /// Degree-f Shamir shares of every verifier v's alpha_v power vector.
    pub verifier_alpha_shares: Vec<Vec<u8>>,
    /// Pairwise PRG seeds shared between this validator and every peer 0..n.
    pub pair_seeds: Vec<[u8; 16]>,
}

impl<P: Params> Drop for DistributedKeyShare<P> {
    fn drop(&mut self) {
        self.o_share.zeroize();
        self.l_share.zeroize();
        for s in &mut self.verifier_alpha_shares {
            s.zeroize();
        }
        for seed in &mut self.pair_seeds {
            seed.zeroize();
        }
    }
}

/// Helper verifying Gf32, Gf64, Gf128 exports.
pub const fn gf_check_types() -> (Gf32, Gf64, Gf128) {
    (Gf32::ONE, Gf64::ONE, Gf128::ONE)
}

#[cfg(feature = "std")]
mod key_store {
    use super::DistributedKeyShare;
    use crate::vinaigrette::{
        params::Params,
        threshold::{MacKeySize, VerifierMacKey},
        uov::ExpandedPublicKey,
    };
    use std::{
        fs::{self, File, OpenOptions},
        io::{self, Read as _, Write as _},
        path::{Path, PathBuf},
    };
    use zeroize::Zeroize;

    const KEY_STORE_DOMAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_VINAIGRETTE_KEY_STORE_V1";
    const KEY_STORE_VERSION: u8 = 1;

    /// Durable epoch state persisted by a validator across restarts so it rejoins background
    /// Direct King-DN preprocessing without ever reusing a PRG salt or session ID.
    #[derive(Clone)]
    pub struct PersistedKeyState<P: Params> {
        /// Consensus epoch number associated with `key_share`.
        pub epoch: u64,
        /// Monotonic next MPC session ID strictly greater than any previously started session.
        pub next_session_id: u64,
        /// Validator's isolated distributed epoch key share.
        pub key_share: DistributedKeyShare<P>,
    }

    /// Crash-safe atomic file store for [`PersistedKeyState`].
    ///
    /// Writes to a sibling `.tmp` file with a 32-byte domain-separated BLAKE3 checksum, calls
    /// `sync_data()`, and atomically renames over the target path. Loading fails closed on any
    /// corruption, truncation, or parameter mismatch.
    pub struct FileKeyStore<P: Params> {
        path: PathBuf,
        _marker: core::marker::PhantomData<P>,
    }

    impl<P: Params> FileKeyStore<P> {
        /// Creates a key store bound to `path`.
        pub fn new(path: impl AsRef<Path>) -> Self {
            Self {
                path: path.as_ref().to_path_buf(),
                _marker: core::marker::PhantomData,
            }
        }

        /// Returns the backing filesystem path.
        pub fn path(&self) -> &Path {
            &self.path
        }

        /// Atomically persists `state` with a BLAKE3 integrity checksum and `sync_data()`.
        pub fn save(&self, state: &PersistedKeyState<P>) -> io::Result<()> {
            if let Some(parent) = self.path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let ks = &state.key_share;
            let mac_code: u8 = match ks.mac_key_size {
                MacKeySize::Bits32 => 1,
                MacKeySize::Bits64 => 2,
                MacKeySize::Bits128 => 3,
            };
            let (a32, a64, a128) = ks.verifier_mac_key.to_raw();
            let alpha_len = ks.verifier_alpha_shares.first().map_or(0, Vec::len);

            let mut body = Vec::with_capacity(
                128 + ks.cpk.len() + ks.o_share.len() + ks.l_share.len() + ks.n * (alpha_len + 16),
            );
            body.push(KEY_STORE_VERSION);
            body.extend_from_slice(&state.epoch.to_le_bytes());
            body.extend_from_slice(&state.next_session_id.to_le_bytes());
            body.extend_from_slice(&(ks.n as u16).to_le_bytes());
            body.extend_from_slice(&(ks.degree as u16).to_le_bytes());
            body.extend_from_slice(&(ks.signing_threshold as u16).to_le_bytes());
            body.extend_from_slice(&(ks.index as u16).to_le_bytes());
            body.push(mac_code);
            body.extend_from_slice(&a32);
            body.extend_from_slice(&a64);
            body.extend_from_slice(&a128);
            body.extend_from_slice(&ks.cpk);
            body.extend_from_slice(&ks.o_share);
            body.extend_from_slice(&ks.l_share);
            body.extend_from_slice(&(alpha_len as u32).to_le_bytes());
            for sh in &ks.verifier_alpha_shares {
                body.extend_from_slice(sh);
            }
            for seed in &ks.pair_seeds {
                body.extend_from_slice(seed);
            }

            let mut hasher = blake3::Hasher::new();
            hasher.update(KEY_STORE_DOMAIN);
            hasher.update(P::NAME.as_bytes());
            hasher.update(&body);
            let sum = hasher.finalize();

            let mut tmp_name = self.path.as_os_str().to_os_string();
            tmp_name.push(".tmp");
            let tmp_path = PathBuf::from(tmp_name);
            let _ = fs::remove_file(&tmp_path);
            let mut opts = OpenOptions::new();
            opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(&body)?;
            file.write_all(sum.as_bytes())?;
            file.flush()?;
            file.sync_data()?;
            drop(file);
            body.zeroize();

            fs::rename(&tmp_path, &self.path)?;
            #[cfg(unix)]
            if let Some(parent) = self.path.parent()
                && !parent.as_os_str().is_empty()
                && let Ok(dir) = File::open(parent)
            {
                let _ = dir.sync_all();
            }
            Ok(())
        }

        /// Loads and verifies `PersistedKeyState`, returning `Ok(None)` if the file does not
        /// exist yet and `Err(InvalidData)` on any tampering or truncation.
        pub fn load(&self) -> io::Result<Option<PersistedKeyState<P>>> {
            if !self.path.exists() {
                return Ok(None);
            }
            let mut raw = Vec::new();
            File::open(&self.path)?.read_to_end(&mut raw)?;
            if raw.len() < 33 {
                raw.zeroize();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated key store",
                ));
            }
            let split = raw.len() - 32;
            let body = &raw[..split];
            let stored_sum = &raw[split..];
            let mut hasher = blake3::Hasher::new();
            hasher.update(KEY_STORE_DOMAIN);
            hasher.update(P::NAME.as_bytes());
            hasher.update(body);
            if hasher.finalize().as_bytes() != stored_sum {
                raw.zeroize();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "key store checksum mismatch",
                ));
            }

            let invalid = || io::Error::new(io::ErrorKind::InvalidData, "malformed key store");
            let mut cur = 0usize;
            let take = |cur: &mut usize, len: usize| -> io::Result<&[u8]> {
                let end = cur.checked_add(len).ok_or_else(invalid)?;
                if end > body.len() {
                    return Err(invalid());
                }
                let slice = &body[*cur..end];
                *cur = end;
                Ok(slice)
            };

            let ver = take(&mut cur, 1)?[0];
            if ver != KEY_STORE_VERSION {
                return Err(invalid());
            }
            let epoch = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
            let next_session_id = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
            let n = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
            let degree = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
            let signing_threshold =
                u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
            let index = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
            if n == 0
                || index >= n
                || degree >= n
                || signing_threshold == 0
                || signing_threshold > n
            {
                return Err(invalid());
            }
            let mac_key_size = match take(&mut cur, 1)?[0] {
                1 => MacKeySize::Bits32,
                2 => MacKeySize::Bits64,
                3 => MacKeySize::Bits128,
                _ => return Err(invalid()),
            };
            let a32: [u8; 4] = take(&mut cur, 4)?.try_into().unwrap();
            let a64: [u8; 8] = take(&mut cur, 8)?.try_into().unwrap();
            let a128: [u8; 16] = take(&mut cur, 16)?.try_into().unwrap();
            let verifier_mac_key =
                VerifierMacKey::<P>::from_raw(a32, a64, a128).ok_or_else(invalid)?;
            let cpk = take(&mut cur, P::CPK_BYTES)?.to_vec();
            let epk = ExpandedPublicKey::<P>::from_compact(&cpk).ok_or_else(invalid)?;
            let o_share = take(&mut cur, P::V * P::O)?.to_vec();
            let l_share = take(&mut cur, P::P2_BYTES)?.to_vec();
            let alpha_len = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
            if alpha_len != 0 && alpha_len != P::N * mac_key_size.bytes() {
                return Err(invalid());
            }
            let mut verifier_alpha_shares = Vec::with_capacity(n);
            for _ in 0..n {
                verifier_alpha_shares.push(take(&mut cur, alpha_len)?.to_vec());
            }
            let mut pair_seeds = Vec::with_capacity(n);
            for _ in 0..n {
                pair_seeds.push(take(&mut cur, 16)?.try_into().unwrap());
            }
            if cur != body.len() {
                return Err(invalid());
            }
            raw.zeroize();
            Ok(Some(PersistedKeyState {
                epoch,
                next_session_id,
                key_share: DistributedKeyShare {
                    n,
                    degree,
                    signing_threshold,
                    index,
                    cpk,
                    epk,
                    o_share,
                    l_share,
                    verifier_mac_key,
                    mac_key_size,
                    verifier_alpha_shares,
                    pair_seeds,
                },
            }))
        }
    }
}

#[cfg(feature = "std")]
pub use key_store::{FileKeyStore, PersistedKeyState};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vinaigrette::params::UovIp;
    use commonware_utils::test_rng;
    use rand::RngExt;
    use rand_core::Rng;

    #[test]
    fn rs_berlekamp_welch_locates_byzantine_shares_at_n50() {
        let mut rng = test_rng();
        let n = 50usize;
        let f = 16usize;
        let ids: Vec<usize> = (0..n).collect();
        let code = RsCode::new(&ids, f).unwrap();
        assert_eq!(code.max_correctable_errors(), 16);

        let secret: Vec<u8> = (0..64).map(|_| rng.random()).collect();
        let mut shares = shamir_deal_gf256(&mut rng, &secret, f, &ids);
        let cheaters = [3usize, 17, 29, 44, 49];
        for &c in &cheaters {
            shares[c][c % 64] ^= 0x5a;
        }
        let refs: Vec<&[u8]> = shares.iter().map(Vec::as_slice).collect();
        let dec = code.decode_with_blame(&refs, f).unwrap();
        assert_eq!(dec.secret, secret);
        assert_eq!(dec.cheaters, cheaters);
    }

    #[test]
    fn prg_seeded_double_sharing_and_zero_sharing_exact_at_n50() {
        let mut rng = test_rng();
        let n = 50usize;
        let f = 16usize;
        let ids: Vec<usize> = (0..n).collect();
        let code_f = RsCode::new(&ids, f).unwrap();
        let code_2f = RsCode::new(&ids, 2 * f).unwrap();

        let mut pair_seeds = vec![[0u8; 16]; n];
        for s in &mut pair_seeds {
            rng.fill_bytes(s);
        }
        let mut sec_seed = [0u8; 16];
        rng.fill_bytes(&mut sec_seed);

        let len = 128usize;
        let (wire_lo, wire_hi) = prg_double_share_deal_gf256(
            b"dom_lo",
            b"dom_hi",
            &sec_seed,
            &pair_seeds,
            42,
            len,
            f,
            2 * f,
            &ids,
        );
        assert!(wire_lo[..f].iter().all(Vec::is_empty));
        assert!(wire_hi[..2 * f].iter().all(Vec::is_empty));

        let mut lo_full = Vec::with_capacity(n);
        let mut hi_full = Vec::with_capacity(n);
        for p in 0..n {
            if p < f {
                lo_full.push(prg_expand(b"dom_lo", &pair_seeds[p], 42, len));
            } else {
                lo_full.push(wire_lo[p].clone());
            }
            if p < 2 * f {
                hi_full.push(prg_expand(b"dom_hi", &pair_seeds[p], 42, len));
            } else {
                hi_full.push(wire_hi[p].clone());
            }
        }
        let lo_refs: Vec<&[u8]> = lo_full.iter().map(Vec::as_slice).collect();
        let hi_refs: Vec<&[u8]> = hi_full.iter().map(Vec::as_slice).collect();
        let s_lo = code_f.check_and_interpolate(&lo_refs).unwrap();
        let s_hi = code_2f.check_and_interpolate(&hi_refs).unwrap();
        assert_eq!(s_lo, s_hi);

        let (z_all, z_wire) =
            prg_shamir_deal_zero_gf256(b"dom_zero", &pair_seeds, 99, len, 2 * f, &ids);
        assert!(z_wire[..2 * f].iter().all(Vec::is_empty));
        let z_refs: Vec<&[u8]> = z_all.iter().map(Vec::as_slice).collect();
        let z0 = code_2f.check_and_interpolate(&z_refs).unwrap();
        assert!(z0.iter().all(|&b| b == 0));
    }

    #[test]
    fn bdoz_mac_gf256_linearity_exact() {
        let mut rng = test_rng();
        let key = VerifierMacKey::<UovIp>::random(&mut rng);
        for sz in [MacKeySize::Bits32, MacKeySize::Bits64, MacKeySize::Bits128] {
            let w = sz.bytes();
            let alpha_pows = verifier_alpha_pows_bytes::<UovIp>(&key, sz);
            let cols = UovIp::M + 1;
            let mat_cm: Vec<u8> = (0..cols * UovIp::N).map(|_| rng.random()).collect();
            let target: Vec<u8> = (0..UovIp::M).map(|_| rng.random()).collect();
            let mut t_ext = target.clone();
            t_ext.push(1);
            let sig_vec = gf256_matmul(&t_ext, 1, cols, &mat_cm, UovIp::N);
            let mac_direct = eval_mac_on_sig_vector(&sig_vec, &alpha_pows, w);
            let mac_cols = match sz {
                MacKeySize::Bits32 => eval_bdoz_mac_gf32::<UovIp>(&mat_cm, cols, &alpha_pows),
                MacKeySize::Bits64 => eval_bdoz_mac_gf64::<UovIp>(&mat_cm, cols, &alpha_pows),
                MacKeySize::Bits128 => eval_bdoz_mac_gf128::<UovIp>(&mat_cm, cols, &alpha_pows),
            };
            let mac_via_cols = eval_pad_on_target(&mac_cols, &target, w);
            assert_eq!(mac_direct, mac_via_cols);
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn file_key_store_atomic_roundtrip_and_tamper_rejected() {
        use crate::vinaigrette::{params::UovIII, threshold::deal, uov};
        use std::io::Write as _;

        let mut rng = test_rng();
        let (cpk, _) = deal::<UovIII, _>(&mut rng, 4, 3).unwrap();
        let epk = uov::ExpandedPublicKey::<UovIII>::from_compact(&cpk).unwrap();
        let n = 4usize;
        let alpha_len = UovIII::N * MacKeySize::Bits64.bytes();
        let state = PersistedKeyState {
            epoch: 9,
            next_session_id: 1_234_567,
            key_share: DistributedKeyShare::<UovIII> {
                n,
                degree: 1,
                signing_threshold: 3,
                index: 2,
                cpk: cpk.clone(),
                epk,
                o_share: vec![0x3au8; UovIII::V * UovIII::O],
                l_share: vec![0x7cu8; UovIII::P2_BYTES],
                verifier_mac_key: VerifierMacKey::<UovIII>::random(&mut rng),
                mac_key_size: MacKeySize::Bits64,
                verifier_alpha_shares: vec![vec![0x55u8; alpha_len]; n],
                pair_seeds: vec![[0x99u8; 16]; n],
            },
        };

        let tmp_dir =
            std::env::temp_dir().join(format!("vinaigrette_keystore_test_{}", std::process::id()));
        let key_path = tmp_dir.join("epoch9.key");
        let _ = std::fs::remove_dir_all(&tmp_dir);

        let store = FileKeyStore::<UovIII>::new(&key_path);
        assert!(store.load().unwrap().is_none());
        store.save(&state).unwrap();

        let loaded = store.load().unwrap().expect("persisted key must load");
        assert_eq!(loaded.epoch, 9);
        assert_eq!(loaded.next_session_id, 1_234_567);
        assert_eq!(loaded.key_share.n, n);
        assert_eq!(loaded.key_share.index, 2);
        assert_eq!(loaded.key_share.cpk, cpk);
        assert_eq!(loaded.key_share.o_share, state.key_share.o_share);
        assert_eq!(loaded.key_share.l_share, state.key_share.l_share);
        assert_eq!(
            loaded.key_share.verifier_mac_key.to_raw(),
            state.key_share.verifier_mac_key.to_raw()
        );
        assert_eq!(
            loaded.key_share.verifier_alpha_shares,
            state.key_share.verifier_alpha_shares
        );
        assert_eq!(loaded.key_share.pair_seeds, state.key_share.pair_seeds);

        // Single-bit tamper must fail closed with InvalidData.
        let mut raw = std::fs::read(&key_path).unwrap();
        raw[10] ^= 0x01;
        std::fs::write(&key_path, &raw).unwrap();
        let err = store.load().err().expect("tampered key store must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // Truncated file must fail closed with InvalidData.
        {
            let mut f = std::fs::File::create(&key_path).unwrap();
            f.write_all(&[1, 2, 3]).unwrap();
        }
        let err = store.load().err().expect("truncated key store must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
