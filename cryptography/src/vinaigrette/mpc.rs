//! Vinaigrette MPC primitives: Shamir `(t, n)` sharing over `GF(256)`, additive sharing over
//! `GF(16)`, SPDZ active-security MACs over `GF(2^128)`, and SIMD + parallel matrix Beaver triples.

use crate::vinaigrette::{
    Error,
    field::{Gf128, Gf256},
    mayo::shake256_into,
    simd_ops::{gf16_matmul_packed_ct, pack_nibbles, spdz_mac_inner_product_simd, unpack_nibbles},
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_math::poly::Interpolator;
use commonware_parallel::{Sequential, Strategy};
use commonware_utils::ordered::Map;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use zeroize::Zeroize;

const MAC_CHECK_CHALLENGE_DOMAIN: &[u8] = b"_COMMONWARE_VINAIGRETTE_MAC_CHALLENGE";
const MAC_CHECK_COMMIT_DOMAIN: &[u8] = b"_COMMONWARE_VINAIGRETTE_MAC_COMMIT";

/// Security model for Vinaigrette threshold execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityMode {
    /// Passive (semi-honest) security without MAC authentication.
    Passive,
    /// Active (malicious, dishonest-majority) security with 128-bit SPDZ MACs over `GF(2^128)`.
    Active,
}

/// Communication and round accounting for a threshold protocol execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProtocolStats {
    /// Number of sequential interaction rounds.
    pub rounds: usize,
    /// Total broadcast bytes sent per participating party.
    pub bytes_per_party: usize,
    /// Number of rank-deficiency retries encountered during oblivious solving.
    pub retries: usize,
    /// Number of matrix Beaver triples consumed.
    pub beaver_triples: usize,
}

impl ProtocolStats {
    /// Accumulate another stats record into `self`.
    pub const fn add_assign(&mut self, other: Self) {
        self.rounds += other.rounds;
        self.bytes_per_party += other.bytes_per_party;
        self.retries += other.retries;
        self.beaver_triples += other.beaver_triples;
    }
}

/// Compute Lagrange interpolation weights `lambda_p in GF(256)` at `0` for a quorum of distinct
/// party indices in `0..n` (evaluation points `alpha_i = Gf256(i + 1)`).
pub fn lagrange_weights(quorum: &[usize], n: usize, t: usize) -> Result<Vec<Gf256>, Error> {
    if t == 0 || t > n || n > 255 {
        return Err(Error::InvalidThreshold { t, n });
    }
    if quorum.len() != t {
        return Err(Error::InvalidQuorumSize {
            expected: t,
            actual: quorum.len(),
        });
    }
    for (i, &id) in quorum.iter().enumerate() {
        if id >= n {
            return Err(Error::InvalidParticipant(id));
        }
        if quorum[..i].contains(&id) {
            return Err(Error::DuplicateParticipant(id));
        }
    }

    // Reuse commonware-math's Montgomery batch-inversion Lagrange interpolator over Gf256.
    let interpolator = Interpolator::new(quorum.iter().map(|&id| (id, Gf256((id + 1) as u8))));
    let mut sorted_ids = quorum.to_vec();
    sorted_ids.sort_unstable();
    let mut weights = Vec::with_capacity(t);
    for &target_id in quorum {
        let basis = Map::from_iter_dedup(sorted_ids.iter().map(|&id| {
            (
                id,
                if id == target_id {
                    Gf256::ONE
                } else {
                    Gf256::ZERO
                },
            )
        }));
        let w = interpolator
            .interpolate(&basis, &Sequential)
            .expect("quorum matches interpolator domain");
        weights.push(w);
    }
    Ok(weights)
}

/// Shamir-share a slice of `GF(16)` elements (`0..16`) into `n` shares over `GF(256)` with threshold `t`.
pub fn shamir_share_gf16<R: CryptoRng>(
    rng: &mut R,
    secrets: &[u8],
    t: usize,
    n: usize,
) -> Vec<Vec<Gf256>> {
    let len = secrets.len();
    let mut shares = vec![vec![Gf256::ZERO; len]; n];
    let mut coeffs = vec![0u8; t.saturating_sub(1)];

    for (idx, &sec) in secrets.iter().enumerate() {
        if !coeffs.is_empty() {
            rng.fill_bytes(&mut coeffs);
        }
        let c0 = Gf256::from_gf16(sec);
        for (party, party_shares) in shares.iter_mut().enumerate() {
            let x = Gf256((party + 1) as u8);
            // Horner evaluation of f(x) = c0 + c1*x + ... + c_{t-1}*x^{t-1}
            let mut acc = Gf256::ZERO;
            for &c in coeffs.iter().rev() {
                acc = acc * x + Gf256(c);
            }
            party_shares[idx] = acc * x + c0;
        }
    }
    shares
}

/// Shamir-share a slice of `Gf128` elements by sharing each of their 32 `GF(16)` nibbles over `GF(256)`.
pub fn shamir_share_gf128<R: CryptoRng>(
    rng: &mut R,
    secrets: &[Gf128],
    t: usize,
    n: usize,
) -> Vec<Vec<[Gf256; 32]>> {
    let mut nibbles = Vec::with_capacity(secrets.len() * 32);
    for s in secrets {
        for d in 0..32 {
            nibbles.push(s.nibble(d));
        }
    }
    let flat = shamir_share_gf16(rng, &nibbles, t, n);
    let mut out = Vec::with_capacity(n);
    for party_flat in flat {
        let mut party_macs = Vec::with_capacity(secrets.len());
        let (chunks, _) = party_flat.as_chunks::<32>();
        party_macs.extend_from_slice(chunks);
        out.push(party_macs);
    }
    out
}

/// Convert a quorum of Shamir `GF(256)` shares of `GF(16)` secrets locally into additive `GF(16)` shares
/// via the `GF(16)`-linear projection `pi_0(lambda_p * share_p) = (lambda_p * share_p).lo()`.
pub fn shamir_to_additive_gf16(shares: &[&[Gf256]], weights: &[Gf256]) -> Vec<Vec<u8>> {
    let t = shares.len();
    debug_assert_eq!(t, weights.len());
    let len = shares[0].len();
    let mut out = Vec::with_capacity(t);
    for p in 0..t {
        let w = weights[p];
        let mut additive = Vec::with_capacity(len);
        for &s in shares[p] {
            additive.push((w * s).lo());
        }
        out.push(additive);
    }
    out
}

/// Convert a quorum of Shamir `[Gf256; 32]` shares of `Gf128` elements locally into additive `Gf128` shares.
pub fn shamir_to_additive_gf128(shares: &[&[[Gf256; 32]]], weights: &[Gf256]) -> Vec<Vec<Gf128>> {
    let t = shares.len();
    debug_assert_eq!(t, weights.len());
    let len = shares[0].len();
    let mut out = Vec::with_capacity(t);
    for p in 0..t {
        let w = weights[p];
        let mut additive = Vec::with_capacity(len);
        for s in shares[p] {
            let mut bytes = [0u8; 16];
            for byte_idx in 0..16 {
                let lo = (w * s[2 * byte_idx]).lo();
                let hi = (w * s[2 * byte_idx + 1]).lo();
                bytes[byte_idx] = lo | (hi << 4);
            }
            additive.push(Gf128(bytes));
        }
        out.push(additive);
    }
    out
}

/// Additive secret-shared `rows x cols` matrix over `GF(16)` held by `t` parties,
/// optionally authenticated with SPDZ MACs in `GF(2^128)`.
#[derive(Clone, Debug)]
pub struct SharedMatrix {
    pub rows: usize,
    pub cols: usize,
    /// One `rows * cols` unpacked `GF(16)` share per party in `0..t`.
    pub shares: Vec<Vec<u8>>,
    /// Optional SPDZ MAC shares (`rows * cols` elements of `Gf128` per party in `0..t`).
    pub macs: Option<Vec<Vec<Gf128>>>,
}

impl Drop for SharedMatrix {
    fn drop(&mut self) {
        for s in &mut self.shares {
            s.zeroize();
        }
        if let Some(macs) = &mut self.macs {
            for m in macs {
                for g in m.iter_mut() {
                    g.zeroize();
                }
            }
        }
    }
}

impl SharedMatrix {
    /// Number of participating parties `t`.
    #[inline]
    pub const fn parties(&self) -> usize {
        self.shares.len()
    }

    /// Create an all-zero shared matrix.
    pub fn zeros(rows: usize, cols: usize, parties: usize, active: bool) -> Self {
        let len = rows * cols;
        Self {
            rows,
            cols,
            shares: vec![vec![0u8; len]; parties],
            macs: active.then(|| vec![vec![Gf128::ZERO; len]; parties]),
        }
    }

    /// Secret-share a plaintext `rows x cols` unpacked `GF(16)` matrix across `parties`,
    /// authenticating with `delta` when `delta_shares` is `Some`.
    pub fn from_plaintext<R: CryptoRng>(
        rng: &mut R,
        plain: &[u8],
        rows: usize,
        cols: usize,
        parties: usize,
        delta_shares: Option<&[Gf128]>,
    ) -> Self {
        let len = rows * cols;
        debug_assert_eq!(plain.len(), len);
        let mut shares = vec![vec![0u8; len]; parties];
        for share in shares.iter_mut().skip(1) {
            rng.fill_bytes(share);
            for b in share.iter_mut() {
                *b &= 0x0f;
            }
        }
        for (i, &val) in plain.iter().enumerate() {
            let mut sum = val & 0x0f;
            for share in shares.iter().skip(1) {
                sum ^= share[i];
            }
            shares[0][i] = sum;
        }

        let macs = delta_shares.map(|ds| {
            let delta = ds.iter().copied().fold(Gf128::ZERO, |a, b| a ^ b);
            // Precompute constant-time bit-basis of delta (1, x, x^2, x^3) as u128 words.
            let d0 = u128::from_ne_bytes(delta.0);
            let d1 = u128::from_ne_bytes(delta.scale_gf16(2).0);
            let d2 = u128::from_ne_bytes(delta.scale_gf16(4).0);
            let d3 = u128::from_ne_bytes(delta.scale_gf16(8).0);

            let mut mac_shares = vec![vec![Gf128::ZERO; len]; parties];
            let mut sum_words = vec![0u128; len];
            for (dst, &val) in sum_words.iter_mut().zip(plain.iter()) {
                let m0 = 0u128.wrapping_sub((val & 1) as u128);
                let m1 = 0u128.wrapping_sub(((val >> 1) & 1) as u128);
                let m2 = 0u128.wrapping_sub(((val >> 2) & 1) as u128);
                let m3 = 0u128.wrapping_sub(((val >> 3) & 1) as u128);
                *dst = (d0 & m0) ^ (d1 & m1) ^ (d2 & m2) ^ (d3 & m3);
            }
            let mut raw = vec![0u8; len * 16];
            for party_mac in mac_shares.iter_mut().skip(1) {
                rng.fill_bytes(&mut raw);
                let (chunks, _) = raw.as_chunks::<16>();
                for ((dst, sum_w), &chunk) in
                    party_mac.iter_mut().zip(sum_words.iter_mut()).zip(chunks)
                {
                    *dst = Gf128(chunk);
                    *sum_w ^= u128::from_ne_bytes(chunk);
                }
            }
            for (dst, word) in mac_shares[0].iter_mut().zip(sum_words) {
                *dst = Gf128(word.to_ne_bytes());
            }
            mac_shares
        });

        Self {
            rows,
            cols,
            shares,
            macs,
        }
    }

    /// Sample a uniformly random secret-shared `rows x cols` matrix over `GF(16)`.
    pub fn random<R: CryptoRng>(
        rng: &mut R,
        rows: usize,
        cols: usize,
        parties: usize,
        delta_shares: Option<&[Gf128]>,
    ) -> Self {
        let len = rows * cols;
        let mut plain = vec![0u8; len];
        rng.fill_bytes(&mut plain);
        for b in &mut plain {
            *b &= 0x0f;
        }
        let res = Self::from_plaintext(rng, &plain, rows, cols, parties, delta_shares);
        plain.zeroize();
        res
    }

    /// Local addition (XOR) of two shared matrices of identical dimensions.
    pub fn add(&self, other: &Self) -> Self {
        debug_assert_eq!(self.rows, other.rows);
        debug_assert_eq!(self.cols, other.cols);
        let parties = self.parties();
        let len = self.rows * self.cols;
        let mut shares = Vec::with_capacity(parties);
        for p in 0..parties {
            let mut s = vec![0u8; len];
            for i in 0..len {
                s[i] = self.shares[p][i] ^ other.shares[p][i];
            }
            shares.push(s);
        }
        let macs = match (&self.macs, &other.macs) {
            (Some(a), Some(b)) => {
                let mut out = Vec::with_capacity(parties);
                for p in 0..parties {
                    let mut m = vec![Gf128::ZERO; len];
                    for i in 0..len {
                        m[i] = a[p][i] ^ b[p][i];
                    }
                    out.push(m);
                }
                Some(out)
            }
            _ => None,
        };
        Self {
            rows: self.rows,
            cols: self.cols,
            shares,
            macs,
        }
    }

    /// Add a public `rows x cols` matrix `pub_mat` locally into `self`.
    pub fn add_public_in_place(&mut self, pub_mat: &[u8], delta_shares: Option<&[Gf128]>) {
        let len = self.rows * self.cols;
        debug_assert_eq!(pub_mat.len(), len);
        for i in 0..len {
            self.shares[0][i] ^= pub_mat[i] & 0x0f;
        }
        if let (Some(macs), Some(ds)) = (&mut self.macs, delta_shares) {
            for (p, party_macs) in macs.iter_mut().enumerate() {
                let dp = ds[p];
                for i in 0..len {
                    let v = pub_mat[i] & 0x0f;
                    if v != 0 {
                        party_macs[i] ^= dp.scale_gf16(v);
                    }
                }
            }
        }
    }

    /// Local transpose of a shared matrix.
    pub fn transpose(&self) -> Self {
        let parties = self.parties();
        let (r, c) = (self.rows, self.cols);
        let shares = (0..parties)
            .map(|p| transpose_u8(&self.shares[p], r, c))
            .collect();
        let macs = self.macs.as_ref().map(|ms| {
            (0..parties)
                .map(|p| transpose_gf128(&ms[p], r, c))
                .collect()
        });
        Self {
            rows: c,
            cols: r,
            shares,
            macs,
        }
    }

    /// Local left-multiplication by a public `pub_rows x self.rows` matrix `pub_left`.
    pub fn left_mul_public(
        &self,
        pub_left: &[u8],
        pub_rows: usize,
        strategy: &impl Strategy,
    ) -> Self {
        debug_assert_eq!(pub_left.len(), pub_rows * self.rows);
        let parties = self.parties();
        let party_ids: Vec<usize> = (0..parties).collect();
        let shares = strategy.map_collect_vec(&party_ids, |&p| {
            matmul_gf16_simd(pub_left, pub_rows, self.rows, &self.shares[p], self.cols)
        });
        let macs = self.macs.as_ref().map(|ms| {
            strategy.map_collect_vec(&party_ids, |&p| {
                matmul_gf16_mac_simd(pub_left, pub_rows, self.rows, &ms[p], self.cols)
            })
        });
        Self {
            rows: pub_rows,
            cols: self.cols,
            shares,
            macs,
        }
    }

    /// Local right-multiplication by a public `self.cols x pub_cols` matrix `pub_right`.
    pub fn right_mul_public(
        &self,
        pub_right: &[u8],
        pub_cols: usize,
        strategy: &impl Strategy,
    ) -> Self {
        debug_assert_eq!(pub_right.len(), self.cols * pub_cols);
        let parties = self.parties();
        let party_ids: Vec<usize> = (0..parties).collect();
        let shares = strategy.map_collect_vec(&party_ids, |&p| {
            matmul_gf16_simd(&self.shares[p], self.rows, self.cols, pub_right, pub_cols)
        });
        let macs = self.macs.as_ref().map(|ms| {
            let pr_t = transpose_u8(pub_right, self.cols, pub_cols);
            strategy.map_collect_vec(&party_ids, |&p| {
                let m_t = transpose_gf128(&ms[p], self.rows, self.cols);
                let out_t = matmul_gf16_mac_simd(&pr_t, pub_cols, self.cols, &m_t, self.rows);
                transpose_gf128(&out_t, pub_cols, self.rows)
            })
        });
        Self {
            rows: self.rows,
            cols: pub_cols,
            shares,
            macs,
        }
    }

    /// Extract a contiguous sub-block of columns `[col_start..col_end)`.
    pub fn slice_cols(&self, col_start: usize, col_end: usize) -> Self {
        let new_cols = col_end - col_start;
        let parties = self.parties();
        let mut shares = Vec::with_capacity(parties);
        for p in 0..parties {
            let mut s = Vec::with_capacity(self.rows * new_cols);
            for r in 0..self.rows {
                let row = &self.shares[p][r * self.cols..(r + 1) * self.cols];
                s.extend_from_slice(&row[col_start..col_end]);
            }
            shares.push(s);
        }
        let macs = self.macs.as_ref().map(|ms| {
            let mut out = Vec::with_capacity(parties);
            for party_ms in ms {
                let mut m = Vec::with_capacity(self.rows * new_cols);
                for r in 0..self.rows {
                    let row = &party_ms[r * self.cols..(r + 1) * self.cols];
                    m.extend_from_slice(&row[col_start..col_end]);
                }
                out.push(m);
            }
            out
        });
        Self {
            rows: self.rows,
            cols: new_cols,
            shares,
            macs,
        }
    }

    /// Horizontally concatenate `self` (`rows x c1`) and `right` (`rows x c2`).
    pub fn hstack(&self, right: &Self) -> Self {
        debug_assert_eq!(self.rows, right.rows);
        let parties = self.parties();
        let new_cols = self.cols + right.cols;
        let mut shares = Vec::with_capacity(parties);
        for p in 0..parties {
            let mut s = Vec::with_capacity(self.rows * new_cols);
            for r in 0..self.rows {
                s.extend_from_slice(&self.shares[p][r * self.cols..(r + 1) * self.cols]);
                s.extend_from_slice(&right.shares[p][r * right.cols..(r + 1) * right.cols]);
            }
            shares.push(s);
        }
        let macs = match (&self.macs, &right.macs) {
            (Some(a), Some(b)) => {
                let mut out = Vec::with_capacity(parties);
                for p in 0..parties {
                    let mut m = Vec::with_capacity(self.rows * new_cols);
                    for r in 0..self.rows {
                        m.extend_from_slice(&a[p][r * self.cols..(r + 1) * self.cols]);
                        m.extend_from_slice(&b[p][r * right.cols..(r + 1) * right.cols]);
                    }
                    out.push(m);
                }
                Some(out)
            }
            _ => None,
        };
        Self {
            rows: self.rows,
            cols: new_cols,
            shares,
            macs,
        }
    }

    /// Open the shared matrix (reconstruct plaintext sum) and record its MACs for verification.
    pub fn open_and_record(
        &self,
        mac_buf: &mut MacCheckBuffer,
        stats: &mut ProtocolStats,
    ) -> Vec<u8> {
        let len = self.rows * self.cols;
        let mut out = vec![0u8; len];
        for share in &self.shares {
            for i in 0..len {
                out[i] ^= share[i] & 0x0f;
            }
        }
        stats.bytes_per_party += len.div_ceil(2);
        if let Some(macs) = &self.macs {
            mac_buf.record(out.clone(), macs.clone());
        }
        out
    }
}

/// Deferred batched SPDZ MAC verification buffer.
#[derive(Default)]
pub struct MacCheckBuffer {
    opened: Vec<Vec<u8>>,
    mac_shares: Vec<Vec<Vec<Gf128>>>,
}

impl MacCheckBuffer {
    /// Record one opened value vector along with all parties' MAC shares.
    pub fn record(&mut self, value: Vec<u8>, macs: Vec<Vec<Gf128>>) {
        self.opened.push(value);
        self.mac_shares.push(macs);
    }

    /// Execute the commit-then-open batched SPDZ MAC check over `GF(2^128)` (128-bit soundness)
    /// and clear the buffer on success.
    pub fn verify_and_clear(
        &mut self,
        delta_shares: Option<&[Gf128]>,
        stats: &mut ProtocolStats,
        strategy: &impl Strategy,
    ) -> Result<(), Error> {
        let Some(ds) = delta_shares else {
            self.opened.clear();
            self.mac_shares.clear();
            return Ok(());
        };
        if self.opened.is_empty() {
            return Ok(());
        }

        let total_elems: usize = self.opened.iter().map(Vec::len).sum();
        if total_elems == 0 {
            self.opened.clear();
            self.mac_shares.clear();
            return Ok(());
        }

        // Derive Fiat-Shamir random weights chi_j in GF(2^128) bound to all opened values.
        let mut transcript_seed = [0u8; 32];
        {
            use sha3::{
                Shake256,
                digest::{ExtendableOutput as _, Update as _, XofReader as _},
            };
            let mut h = Shake256::default();
            h.update(MAC_CHECK_CHALLENGE_DOMAIN);
            for v in &self.opened {
                h.update(&(v.len() as u64).to_le_bytes());
                h.update(v);
            }
            let mut r = h.finalize_xof();
            r.read(&mut transcript_seed);
        }

        // Expand one 16-byte GF(2^128) challenge per opened element.
        let mut chi_bytes = vec![0u8; total_elems * 16];
        shake256_into(
            &[MAC_CHECK_CHALLENGE_DOMAIN, &transcript_seed],
            &mut chi_bytes,
        );
        let (chi_chunks, _) = chi_bytes.as_chunks::<16>();
        let chis: Vec<Gf128> = chi_chunks.iter().map(|&c| Gf128(c)).collect();

        // Compute public aggregated value v_agg = sum_j chi_j * v_j via 15-bucket XOR accumulation.
        let mut buckets = [Gf128::ZERO; 16];
        let mut cursor = 0usize;
        for v in &self.opened {
            for &elem in v {
                let e = (elem & 0x0f) as usize;
                if e != 0 {
                    buckets[e] ^= chis[cursor];
                }
                cursor += 1;
            }
        }
        let mut v_agg = Gf128::ZERO;
        for (e, b) in buckets.iter().enumerate().skip(1) {
            if !b.is_zero() {
                v_agg ^= b.scale_gf16(e as u8);
            }
        }

        // Compute gamma_agg[p] = sum_j chi_j * gamma_{p, j} across all parties simultaneously
        // using SIMD 4-party-wide public-challenge accumulation, parallelized across chunks.
        let parties = ds.len();
        let mut gamma_aggs = vec![Gf128::ZERO; parties];
        let mut batch_offset = 0usize;
        const MAC_CHECK_CHUNK: usize = 4096;
        for batch_macs in &self.mac_shares {
            let batch_len = batch_macs[0].len();
            let batch_chis = &chis[batch_offset..batch_offset + batch_len];
            batch_offset += batch_len;
            if batch_len <= MAC_CHECK_CHUNK {
                let slices: Vec<&[Gf128]> = batch_macs.iter().map(Vec::as_slice).collect();
                spdz_mac_inner_product_simd(batch_chis, &slices, &mut gamma_aggs);
            } else {
                let num_chunks = batch_len.div_ceil(MAC_CHECK_CHUNK);
                let chunk_ids: Vec<usize> = (0..num_chunks).collect();
                let partials: Vec<Vec<Gf128>> = strategy.map_collect_vec(&chunk_ids, |&cid| {
                    let start = cid * MAC_CHECK_CHUNK;
                    let end = (start + MAC_CHECK_CHUNK).min(batch_len);
                    let slices: Vec<&[Gf128]> = batch_macs.iter().map(|m| &m[start..end]).collect();
                    let mut local = vec![Gf128::ZERO; parties];
                    spdz_mac_inner_product_simd(&batch_chis[start..end], &slices, &mut local);
                    local
                });
                for partial in partials {
                    for (dst, src) in gamma_aggs.iter_mut().zip(partial) {
                        *dst ^= src;
                    }
                }
            }
        }

        // Each party p computes d_p = gamma_agg[p] ^ (delta_p * v_agg) and commits before opening.
        let mut commits_and_ds = Vec::with_capacity(parties);
        for (p, (&g_agg, &dp)) in gamma_aggs.iter().zip(ds.iter()).enumerate() {
            let d_p = g_agg ^ (dp * v_agg);
            let mut commit = [0u8; 32];
            let p_le = (p as u32).to_le_bytes();
            shake256_into(
                &[MAC_CHECK_COMMIT_DOMAIN, &p_le, d_p.as_bytes()],
                &mut commit,
            );
            commits_and_ds.push((commit, d_p));
        }

        // Verify commitments and check sum_p d_p == 0.
        let mut total_d = Gf128::ZERO;
        for (p, (commit, d_p)) in commits_and_ds.iter().enumerate() {
            let mut expected = [0u8; 32];
            let p_le = (p as u32).to_le_bytes();
            shake256_into(
                &[MAC_CHECK_COMMIT_DOMAIN, &p_le, d_p.as_bytes()],
                &mut expected,
            );
            if commit != &expected {
                return Err(Error::MacCheckFailed);
            }
            total_d ^= *d_p;
        }

        // Commit + open rounds: 2 lightweight rounds, 32 + 16 = 48 bytes per party.
        stats.bytes_per_party += 48;
        self.opened.clear();
        self.mac_shares.clear();

        if !total_d.is_zero() {
            return Err(Error::MacCheckFailed);
        }
        Ok(())
    }
}

/// Precomputed matrix Beaver triple `([[A]], [[B]], [[C]])` with `C = A * B`.
pub struct MatrixBeaverTriple {
    pub a: SharedMatrix,
    pub b: SharedMatrix,
    pub c: SharedMatrix,
}

/// Generate a matrix Beaver triple for `(m x k) * (k x n)` using SIMD matrix multiplication.
pub fn generate_matrix_triple<R: CryptoRng>(
    rng: &mut R,
    m: usize,
    k: usize,
    n: usize,
    parties: usize,
    delta_shares: Option<&[Gf128]>,
) -> MatrixBeaverTriple {
    let mut a_plain = vec![0u8; m * k];
    let mut b_plain = vec![0u8; k * n];
    rng.fill_bytes(&mut a_plain);
    rng.fill_bytes(&mut b_plain);
    for x in &mut a_plain {
        *x &= 0x0f;
    }
    for x in &mut b_plain {
        *x &= 0x0f;
    }
    let mut c_plain = matmul_gf16_simd(&a_plain, m, k, &b_plain, n);
    let a = SharedMatrix::from_plaintext(rng, &a_plain, m, k, parties, delta_shares);
    let b = SharedMatrix::from_plaintext(rng, &b_plain, k, n, parties, delta_shares);
    let c = SharedMatrix::from_plaintext(rng, &c_plain, m, n, parties, delta_shares);
    a_plain.zeroize();
    b_plain.zeroize();
    c_plain.zeroize();
    MatrixBeaverTriple { a, b, c }
}

/// Secure matrix multiplication `[[Z]] = [[X]] * [[Y]]` using a matrix Beaver triple.
///
/// Opens `D = X + A` and `E = Y + B` in 1 round, then computes all party value and MAC shares
/// using `commonware-simd` and `commonware-parallel`.
#[allow(clippy::too_many_arguments)]
pub fn beaver_matmul<R: CryptoRng>(
    rng: &mut R,
    x: &SharedMatrix,
    y: &SharedMatrix,
    delta_shares: Option<&[Gf128]>,
    mac_buf: &mut MacCheckBuffer,
    stats: &mut ProtocolStats,
    strategy: &impl Strategy,
) -> SharedMatrix {
    debug_assert_eq!(x.cols, y.rows);
    let (m, k, n) = (x.rows, x.cols, y.cols);
    let parties = x.parties();
    let triple = generate_matrix_triple(rng, m, k, n, parties, delta_shares);
    stats.beaver_triples += 1;
    beaver_matmul_with_triple(x, y, &triple, delta_shares, mac_buf, stats, strategy)
}

/// Execute Beaver matrix multiplication consuming an already-generated `MatrixBeaverTriple`.
#[allow(clippy::too_many_arguments)]
pub fn beaver_matmul_with_triple(
    x: &SharedMatrix,
    y: &SharedMatrix,
    triple: &MatrixBeaverTriple,
    delta_shares: Option<&[Gf128]>,
    mac_buf: &mut MacCheckBuffer,
    stats: &mut ProtocolStats,
    strategy: &impl Strategy,
) -> SharedMatrix {
    let (m, k, n) = (x.rows, x.cols, y.cols);
    let parties = x.parties();
    let d_shared = x.add(&triple.a);
    let e_shared = y.add(&triple.b);
    let d = d_shared.open_and_record(mac_buf, stats);
    let e = e_shared.open_and_record(mac_buf, stats);
    let de = matmul_gf16_simd(&d, m, k, &e, n);

    let party_ids: Vec<usize> = (0..parties).collect();
    let shares = strategy.map_collect_vec(&party_ids, |&p| {
        let mut z = triple.c.shares[p].clone();
        let db = matmul_gf16_simd(&d, m, k, &triple.b.shares[p], n);
        let ae = matmul_gf16_simd(&triple.a.shares[p], m, k, &e, n);
        for i in 0..(m * n) {
            z[i] ^= db[i] ^ ae[i];
        }
        if p == 0 {
            for i in 0..(m * n) {
                z[i] ^= de[i];
            }
        }
        z
    });

    let macs = match (&triple.a.macs, &triple.b.macs, &triple.c.macs, delta_shares) {
        (Some(ma), Some(mb), Some(mc), Some(ds)) => {
            let e_t = transpose_u8(&e, k, n);
            Some(strategy.map_collect_vec(&party_ids, |&p| {
                let mut gz = mc[p].clone();
                let d_gb = matmul_gf16_mac_simd(&d, m, k, &mb[p], n);
                let ga_t = transpose_gf128(&ma[p], m, k);
                let ga_e_t = matmul_gf16_mac_simd(&e_t, n, k, &ga_t, m);
                let ga_e = transpose_gf128(&ga_e_t, n, m);
                let dp = ds[p];
                let mut dp_lut = [Gf128::ZERO; 16];
                dp_lut[1] = dp;
                dp_lut[2] = dp.scale_gf16(2);
                dp_lut[3] = dp_lut[2] ^ dp_lut[1];
                dp_lut[4] = dp.scale_gf16(4);
                dp_lut[5] = dp_lut[4] ^ dp_lut[1];
                dp_lut[6] = dp_lut[4] ^ dp_lut[2];
                dp_lut[7] = dp_lut[4] ^ dp_lut[3];
                dp_lut[8] = dp.scale_gf16(8);
                for idx in 9..16 {
                    dp_lut[idx] = dp_lut[8] ^ dp_lut[idx - 8];
                }
                for i in 0..(m * n) {
                    // de[i] is public (product of opened D and E).
                    gz[i] ^= d_gb[i] ^ ga_e[i] ^ dp_lut[(de[i] & 0x0f) as usize];
                }
                gz
            }))
        }
        _ => None,
    };

    SharedMatrix {
        rows: m,
        cols: n,
        shares,
        macs,
    }
}

/// SIMD `GF(16)` matrix multiplication of two unpacked matrices: `(m x k) * (k x n) -> (m x n)`.
pub fn matmul_gf16_simd(a: &[u8], m: usize, k: usize, b: &[u8], n: usize) -> Vec<u8> {
    debug_assert_eq!(a.len(), m * k);
    debug_assert_eq!(b.len(), k * n);
    if m == 0 || k == 0 || n == 0 {
        return vec![0u8; m * n];
    }
    let row_bytes = n.div_ceil(2);
    let mut b_packed = vec![0u8; k * row_bytes];
    for r in 0..k {
        pack_nibbles(
            &b[r * n..(r + 1) * n],
            &mut b_packed[r * row_bytes..(r + 1) * row_bytes],
        );
    }
    let mut c_packed = vec![0u8; m * row_bytes];
    gf16_matmul_packed_ct(a, m, k, &b_packed, row_bytes, &mut c_packed);
    let mut c = vec![0u8; m * n];
    for r in 0..m {
        unpack_nibbles(
            &c_packed[r * row_bytes..(r + 1) * row_bytes],
            &mut c[r * n..(r + 1) * n],
        );
    }
    c
}

/// SIMD matrix multiplication of an unpacked `GF(16)` matrix `A (m x k)` with a `Gf128` MAC
/// matrix `G (k x n)`, yielding `m x n` of `Gf128` via the 128-nibble-per-register SIMD kernel.
pub fn matmul_gf16_mac_simd(a: &[u8], m: usize, k: usize, g: &[Gf128], n: usize) -> Vec<Gf128> {
    debug_assert_eq!(a.len(), m * k);
    debug_assert_eq!(g.len(), k * n);
    if m == 0 || k == 0 || n == 0 {
        return vec![Gf128::ZERO; m * n];
    }
    let row_bytes = n * 16;
    let mut g_bytes = Vec::with_capacity(k * row_bytes);
    for elem in g {
        g_bytes.extend_from_slice(elem.as_bytes());
    }
    let mut out_bytes = vec![0u8; m * row_bytes];
    gf16_matmul_packed_ct(a, m, k, &g_bytes, row_bytes, &mut out_bytes);
    let (chunks, _) = out_bytes.as_chunks::<16>();
    chunks.iter().map(|&chunk| Gf128(chunk)).collect()
}

/// Transpose a row-major `rows x cols` byte matrix.
pub fn transpose_u8(src: &[u8], rows: usize, cols: usize) -> Vec<u8> {
    let mut out = vec![0u8; rows * cols];
    for r in 0..rows {
        for c in 0..cols {
            out[c * rows + r] = src[r * cols + c];
        }
    }
    out
}

/// Transpose a row-major `rows x cols` `Gf128` matrix.
pub fn transpose_gf128(src: &[Gf128], rows: usize, cols: usize) -> Vec<Gf128> {
    let mut out = vec![Gf128::ZERO; rows * cols];
    for r in 0..rows {
        for c in 0..cols {
            out[c * rows + r] = src[r * cols + c];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
    use rand::RngExt as _;
    use rand_core::Rng as _;

    #[test]
    fn shamir_to_additive_works_up_to_large_n() {
        let mut rng = test_rng();
        for (n, t) in [(2, 2), (5, 3), (20, 14), (64, 43)] {
            let secrets: Vec<u8> = (0..37).map(|_| rng.random::<u8>() & 0x0f).collect();
            let shares = shamir_share_gf16(&mut rng, &secrets, t, n);
            let quorum: Vec<usize> = (0..t).map(|i| (i * 2 + 1) % n).collect();
            // Ensure distinct indices
            let quorum: Vec<usize> = if quorum.len() == n {
                (0..t).collect()
            } else {
                (n - t..n).collect()
            };
            let weights = lagrange_weights(&quorum, n, t).unwrap();
            let q_refs: Vec<&[Gf256]> = quorum.iter().map(|&id| shares[id].as_slice()).collect();
            let additive = shamir_to_additive_gf16(&q_refs, &weights);
            for i in 0..secrets.len() {
                let recon = additive.iter().fold(0u8, |acc, s| acc ^ s[i]);
                assert_eq!(recon, secrets[i]);
            }
        }
    }

    #[test]
    fn active_spdz_beaver_matmul_and_cheating_detection() {
        let mut rng = test_rng();
        let parties = 4;
        let delta_shares: Vec<Gf128> = (0..parties)
            .map(|_| {
                let mut b = [0u8; 16];
                rng.fill_bytes(&mut b);
                Gf128(b)
            })
            .collect();
        let a_plain: Vec<u8> = (0..12 * 16).map(|_| rng.random::<u8>() & 0x0f).collect();
        let b_plain: Vec<u8> = (0..16 * 10).map(|_| rng.random::<u8>() & 0x0f).collect();
        let expected = matmul_gf16_simd(&a_plain, 12, 16, &b_plain, 10);

        let a =
            SharedMatrix::from_plaintext(&mut rng, &a_plain, 12, 16, parties, Some(&delta_shares));
        let b =
            SharedMatrix::from_plaintext(&mut rng, &b_plain, 16, 10, parties, Some(&delta_shares));

        let mut mac_buf = MacCheckBuffer::default();
        let mut stats = ProtocolStats::default();
        let mut c = beaver_matmul(
            &mut rng,
            &a,
            &b,
            Some(&delta_shares),
            &mut mac_buf,
            &mut stats,
            &Sequential,
        );
        let opened = c.open_and_record(&mut mac_buf, &mut stats);
        assert_eq!(opened, expected);
        mac_buf
            .verify_and_clear(Some(&delta_shares), &mut stats, &Sequential)
            .expect("honest MAC check must pass");

        // Malicious tampering: flip 1 bit in party 2 share of c
        c.shares[2][7] ^= 1;
        let _ = c.open_and_record(&mut mac_buf, &mut stats);
        let res = mac_buf.verify_and_clear(Some(&delta_shares), &mut stats, &Sequential);
        assert!(matches!(res, Err(Error::MacCheckFailed)));
    }
}
