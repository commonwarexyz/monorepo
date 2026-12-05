//! Vinaigrette threshold signature protocols on top of MAYO:
//!
//! - Interactive Distributed Key Generation (`dkg`, Procedure `pi_KeyGen`) and trusted dealer (`deal`).
//! - Offline/online threshold signing supporting all three Vinaigrette variants:
//!   - [`ThresholdVariant::ExplicitStandard`] (Toggle A ON, Toggle B OFF): 1-round online signing.
//!   - [`ThresholdVariant::ExplicitDepthReduced`] (Toggle A ON, Toggle B ON): 1-round online signing
//!     with parity-check constraints and no `L_i` secret storage.
//!   - [`ThresholdVariant::Standard`] (Toggle A OFF, Toggle B OFF): fresh post-message salt.
//! - Oblivious / threshold verification (`verify_oblivious`, Section 6 of Share the MAYO).
//! - Full support for both passive security and active SPDZ security (128-bit MACs over `GF(2^128)`).

use crate::vinaigrette::{
    Error,
    aes::aes128_ctr_expand,
    field::{Gf128, Gf256},
    mayo::{
        ExpandedPublicKey, compact_public_key_from_o, compute_whipped_a_macs,
        compute_whipped_a_packed, derive_target_unpacked, shake256_into, whip_y_macs,
        whip_y_packed,
    },
    mpc::{
        MacCheckBuffer, ProtocolStats, SecurityMode, SharedMatrix, beaver_matmul, lagrange_weights,
        matmul_gf16_mac_simd, shamir_share_gf16, shamir_share_gf128, shamir_to_additive_gf16,
        shamir_to_additive_gf128, transpose_u8,
    },
    params::Params,
    simd_ops::{
        SIMD_SLACK_BYTES, gf16_matmul_packed_ct, mul_p1_by_matrix_ct, pack_nibbles, unpack_nibbles,
        xor_bytes_in_place,
    },
    solver::{DepthReducedOutcome, SolveOutcome, solve_depth_reduced, solve_oblivious},
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_parallel::Strategy;
use commonware_utils::union_unique;
use core::marker::PhantomData;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use zeroize::Zeroize;

const MAX_SOLVE_RETRIES: usize = 64;

/// Vinaigrette threshold signing configuration toggles (Aranha-Borin-Celi-Niot TCHES 2026).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThresholdVariant {
    /// Toggle A ON, Toggle B OFF: pre-sampled explicit salt and pre-inverted standard system.
    /// Achieves 1-round online signing with minimal arithmetic overhead for MAYO.
    ExplicitStandard,
    /// Toggle A ON, Toggle B ON: explicit salt plus parity-check depth reduction.
    /// Eliminates `L_i` key material and one offline multiplication round.
    ExplicitDepthReduced,
    /// Toggle A OFF, Toggle B OFF: samples fresh salt after the message is known.
    Standard,
}

/// Long-term `(t, n)` Shamir key share held by one participant.
#[derive(Clone, Debug)]
pub struct KeyShare<P: Params> {
    /// Zero-based participant index in `0..n` (Shamir evaluation point `Gf256(index + 1)`).
    pub index: usize,
    /// Total number of participants `n`.
    pub n: usize,
    /// Threshold `t`.
    pub t: usize,
    /// Security mode (`Active` or `Passive`).
    pub mode: SecurityMode,
    /// Shamir share of the secret oil matrix `O` (`v * o` elements in `GF(256)`).
    pub(crate) o_share: Vec<Gf256>,
    /// In `Active` mode, Shamir shares of `Delta * O` (32 nibbles per entry in `GF(256)`).
    pub(crate) o_mac_share: Option<Vec<[Gf256; 32]>>,
    /// In `Active` mode, Shamir share of the global SPDZ MAC key `Delta in GF(2^128)`.
    pub(crate) delta_share: Option<[Gf256; 32]>,
    _marker: PhantomData<P>,
}

impl<P: Params> Drop for KeyShare<P> {
    fn drop(&mut self) {
        for x in &mut self.o_share {
            x.zeroize();
        }
        if let Some(macs) = &mut self.o_mac_share {
            for arr in macs {
                for x in arr {
                    x.zeroize();
                }
            }
        }
        if let Some(ds) = &mut self.delta_share {
            for x in ds {
                x.zeroize();
            }
        }
    }
}

/// Trusted-dealer `(t, n)` key generation for Vinaigrette over MAYO.
///
/// Produces a standard MAYO compact public key (`P::CPK_BYTES` bytes) and `n` Shamir key shares.
pub fn deal<P: Params, R: CryptoRng>(
    rng: &mut R,
    n: usize,
    t: usize,
    mode: SecurityMode,
) -> Result<(Vec<u8>, Vec<KeyShare<P>>), Error> {
    if t == 0 || t > n || n > 255 {
        return Err(Error::InvalidThreshold { t, n });
    }
    let mut seed_pk = [0u8; 16];
    rng.fill_bytes(&mut seed_pk);
    let mut o_plain = vec![0u8; P::V * P::O];
    rng.fill_bytes(&mut o_plain);
    for x in &mut o_plain {
        *x &= 0x0f;
    }

    let cpk = compact_public_key_from_o::<P>(&seed_pk, &o_plain);
    let o_shares = shamir_share_gf16(rng, &o_plain, t, n);

    let (o_mac_shares, delta_shares) = if mode == SecurityMode::Active {
        let mut d_bytes = [0u8; 16];
        rng.fill_bytes(&mut d_bytes);
        let delta = Gf128(d_bytes);
        let o_macs: Vec<Gf128> = o_plain.iter().map(|&v| delta.scale_gf16(v)).collect();
        let oms = shamir_share_gf128(rng, &o_macs, t, n);
        let ds = shamir_share_gf128(rng, &[delta], t, n);
        (Some(oms), Some(ds))
    } else {
        (None, None)
    };
    o_plain.zeroize();

    let mut key_shares = Vec::with_capacity(n);
    for idx in 0..n {
        key_shares.push(KeyShare {
            index: idx,
            n,
            t,
            mode,
            o_share: o_shares[idx].clone(),
            o_mac_share: o_mac_shares.as_ref().map(|m| m[idx].clone()),
            delta_share: delta_shares.as_ref().map(|d| d[idx][0]),
            _marker: PhantomData,
        });
    }

    Ok((cpk, key_shares))
}

/// Output of interactive distributed key generation (`dkg`): compact public key,
/// per-party key shares, and protocol communication statistics.
pub type DkgOutput<P> = (Vec<u8>, Vec<KeyShare<P>>, ProtocolStats);

/// Interactive Distributed Key Generation (`pi_KeyGen`) for Vinaigrette over MAYO.
///
/// Executes the multi-party key generation protocol without any party learning `O`:
/// 1. Parties jointly sample `[[O]]` and public `seed_pk` (expanding `P1, P2`).
/// 2. Locally compute `[[T]] = P1 * [[O]] + P2` (`v x (o * m)`).
/// 3. Interactively compute `[[Q]] = [[O^T]] * [[T]]` via one batched matrix Beaver multiply.
/// 4. Locally take `Upper([[Q]])` and open `P3` (with SPDZ MAC verification in active mode).
/// 5. Output the standard MAYO compact public key `seed_pk || P3` and `(t, n)` Shamir key shares.
pub fn dkg<P: Params, R: CryptoRng, S: Strategy>(
    rng: &mut R,
    n: usize,
    t: usize,
    mode: SecurityMode,
    strategy: &S,
) -> Result<DkgOutput<P>, Error> {
    if t == 0 || t > n || n > 255 {
        return Err(Error::InvalidThreshold { t, n });
    }
    let mut stats = ProtocolStats::default();
    let mut mac_buf = MacCheckBuffer::default();
    let active = mode == SecurityMode::Active;

    // Round 1-2: Jointly sample public seed_pk (coin toss) and secret-shared [[O]] across all n parties.
    let mut seed_pk = [0u8; 16];
    rng.fill_bytes(&mut seed_pk);
    stats.rounds += 2;
    stats.bytes_per_party += 16;

    // Sample global MAC key shares across n parties (and Shamir-share them for arbitrary t-quorums).
    let (delta_n, delta_shamir) = if active {
        let mut d_bytes = [0u8; 16];
        rng.fill_bytes(&mut d_bytes);
        let delta = Gf128(d_bytes);
        let ds_shamir = shamir_share_gf128(rng, &[delta], t, n);
        // Additive shares across all n parties for DKG execution
        let mut add_d = vec![Gf128::ZERO; n];
        for slot in add_d.iter_mut().skip(1) {
            let mut b = [0u8; 16];
            rng.fill_bytes(&mut b);
            *slot = Gf128(b);
        }
        add_d[0] = add_d[1..].iter().copied().fold(delta, |a, b| a ^ b);
        (Some(add_d), Some(ds_shamir))
    } else {
        (None, None)
    };

    // Generate Shamir-shared [[O]] via joint secret sharing (each party deals a random share and sums).
    let mut o_sum_shares = vec![vec![Gf256::ZERO; P::V * P::O]; n];
    let mut o_plain_accum = vec![0u8; P::V * P::O];
    let mut contrib = vec![0u8; P::V * P::O];
    for _ in 0..n {
        rng.fill_bytes(&mut contrib);
        for x in &mut contrib {
            *x &= 0x0f;
        }
        for i in 0..o_plain_accum.len() {
            o_plain_accum[i] ^= contrib[i];
        }
        let dealt = shamir_share_gf16(rng, &contrib, t, n);
        for p in 0..n {
            for i in 0..o_plain_accum.len() {
                o_sum_shares[p][i] += dealt[p][i];
            }
        }
    }
    contrib.zeroize();
    stats.bytes_per_party += P::V * P::O; // Shamir shares over GF(256)

    // Active mode: Shamir-share MACs of O and form n-party additive SharedMatrix for DKG.
    let o_mac_shamir = delta_n.as_ref().map(|ds| {
        let delta = ds.iter().copied().fold(Gf128::ZERO, |a, b| a ^ b);
        let o_macs: Vec<Gf128> = o_plain_accum.iter().map(|&v| delta.scale_gf16(v)).collect();
        shamir_share_gf128(rng, &o_macs, t, n)
    });
    let o_shared =
        SharedMatrix::from_plaintext(rng, &o_plain_accum, P::V, P::O, n, delta_n.as_deref());
    o_plain_accum.zeroize();

    // Expand public P1, P2 from seed_pk.
    let mut p12 = vec![0u8; P::P1_BYTES + P::P2_BYTES];
    aes128_ctr_expand(&seed_pk, &mut p12);
    let mut p1 = Vec::with_capacity(P::P1_BYTES + SIMD_SLACK_BYTES);
    p1.extend_from_slice(&p12[..P::P1_BYTES]);
    p1.resize(P::P1_BYTES + SIMD_SLACK_BYTES, 0);
    let p2_packed = &p12[P::P1_BYTES..];

    // Local Step 3: Compute [[T]] = P1 * [[O]] + P2 as a `v x (o * m)` SharedMatrix!
    let t_shared = local_p1_mul_shared_plus_p2::<P>(
        &p1,
        Some(p2_packed),
        &o_shared,
        false,
        delta_n.as_deref(),
        strategy,
    );

    // Round 3: Batched matrix Beaver multiply [[Q]] = [[O^T]] * [[T]] (`o x v` times `v x (o * m)`).
    let o_t = o_shared.transpose();
    let q_shared = beaver_matmul(
        rng,
        &o_t,
        &t_shared,
        delta_n.as_deref(),
        &mut mac_buf,
        &mut stats,
        strategy,
    );
    stats.rounds += 1;

    // Local Step 5: Compute [[P3]] = Upper([[Q]]) (`P3_TRI * m` entries).
    let mut p3_shared = SharedMatrix::zeros(P::P3_TRI, P::M, n, active);
    let mut p3_idx = 0usize;
    for r in 0..P::O {
        for c in r..P::O {
            for p in 0..n {
                let q_rc = &q_shared.shares[p][(r * P::O + c) * P::M..(r * P::O + c + 1) * P::M];
                let dst = &mut p3_shared.shares[p][p3_idx * P::M..(p3_idx + 1) * P::M];
                dst.copy_from_slice(q_rc);
                if r != c {
                    let q_cr =
                        &q_shared.shares[p][(c * P::O + r) * P::M..(c * P::O + r + 1) * P::M];
                    for e in 0..P::M {
                        dst[e] ^= q_cr[e];
                    }
                }
            }
            if let (Some(qm), Some(pm)) = (&q_shared.macs, &mut p3_shared.macs) {
                for p in 0..n {
                    let q_rc = &qm[p][(r * P::O + c) * P::M..(r * P::O + c + 1) * P::M];
                    let dst = &mut pm[p][p3_idx * P::M..(p3_idx + 1) * P::M];
                    dst.copy_from_slice(q_rc);
                    if r != c {
                        let q_cr = &qm[p][(c * P::O + r) * P::M..(c * P::O + r + 1) * P::M];
                        for e in 0..P::M {
                            dst[e] ^= q_cr[e];
                        }
                    }
                }
            }
            p3_idx += 1;
        }
    }

    // Round 4: Open P3 and verify SPDZ MACs in active mode.
    let p3_unpacked = p3_shared.open_and_record(&mut mac_buf, &mut stats);
    stats.rounds += 1;
    mac_buf.verify_and_clear(delta_n.as_deref(), &mut stats, strategy)?;

    let mut cpk = vec![0u8; P::CPK_BYTES];
    cpk[..16].copy_from_slice(&seed_pk);
    for idx in 0..P::P3_TRI {
        pack_nibbles(
            &p3_unpacked[idx * P::M..(idx + 1) * P::M],
            &mut cpk[16 + idx * P::M_BYTES..16 + (idx + 1) * P::M_BYTES],
        );
    }

    let mut key_shares = Vec::with_capacity(n);
    for idx in 0..n {
        key_shares.push(KeyShare {
            index: idx,
            n,
            t,
            mode,
            o_share: o_sum_shares[idx].clone(),
            o_mac_share: o_mac_shamir.as_ref().map(|m| m[idx].clone()),
            delta_share: delta_shamir.as_ref().map(|d| d[idx][0]),
            _marker: PhantomData,
        });
    }

    Ok((cpk, key_shares, stats))
}

/// Local linear computation of `P1 * [[X]]` (or `(P1 + P1^T) * [[X]] + P2`) on a shared
/// `v x cols` matrix `[[X]]`, returning a `v x (cols * m)` shared matrix.
///
/// Uses `mul_p1_by_matrix_ct` with `commonware-simd` and `commonware-parallel` across parties.
fn local_p1_mul_shared_plus_p2<P: Params>(
    p1_padded: &[u8],
    p2_packed: Option<&[u8]>,
    x_shared: &SharedMatrix,
    symmetric: bool,
    delta_shares: Option<&[Gf128]>,
    strategy: &impl Strategy,
) -> SharedMatrix {
    let cols = x_shared.cols;
    let parties = x_shared.parties();
    let party_ids: Vec<usize> = (0..parties).collect();

    let shares = strategy.map_collect_vec(&party_ids, |&p| {
        let mut packed = vec![0u8; P::V * cols * P::M_BYTES];
        if p == 0
            && let Some(p2) = p2_packed
        {
            packed.copy_from_slice(p2);
        }
        mul_p1_by_matrix_ct(
            p1_padded,
            P::V,
            P::M_BYTES,
            &x_shared.shares[p],
            cols,
            symmetric,
            &mut packed,
        );
        // Unpack `v x cols` of packed m-bytes into `v x (cols * m)` unpacked nibbles.
        let mut out = vec![0u8; P::V * cols * P::M];
        for idx in 0..(P::V * cols) {
            unpack_nibbles(
                &packed[idx * P::M_BYTES..(idx + 1) * P::M_BYTES],
                &mut out[idx * P::M..(idx + 1) * P::M],
            );
        }
        out
    });

    let macs = x_shared.macs.as_ref().map(|x_macs| {
        // Unpack P2 once if present for Delta_p * P2.
        let p2_unpacked: Option<Vec<u8>> = p2_packed.map(|p2| {
            let mut u = vec![0u8; P::V * cols * P::M];
            for idx in 0..(P::V * cols) {
                unpack_nibbles(
                    &p2[idx * P::M_BYTES..(idx + 1) * P::M_BYTES],
                    &mut u[idx * P::M..(idx + 1) * P::M],
                );
            }
            u
        });
        // Compute P1 * Gamma_X across all 32 nibble planes of Gf128 using the EXACT same SIMD
        // `mul_p1_by_matrix_ct` kernel by running on 32 plane columns per entry!
        strategy.map_collect_vec(&party_ids, |&p| {
            let mut out = vec![Gf128::ZERO; P::V * cols * P::M];
            // Process 32 nibble planes of Gf128 in one SIMD pass: matrix of shape `v x (cols * 32)`
            let mut planes = vec![0u8; P::V * cols * 32];
            for r in 0..P::V {
                for c in 0..cols {
                    let g = x_macs[p][r * cols + c];
                    for d in 0..32 {
                        planes[r * (cols * 32) + c * 32 + d] = g.nibble(d);
                    }
                }
            }
            let mut packed_mac = vec![0u8; P::V * cols * 32 * P::M_BYTES];
            mul_p1_by_matrix_ct(
                p1_padded,
                P::V,
                P::M_BYTES,
                &planes,
                cols * 32,
                symmetric,
                &mut packed_mac,
            );
            let mut nib = vec![0u8; P::M];
            for r in 0..P::V {
                for c in 0..cols {
                    let base_out = (r * cols + c) * P::M;
                    for d in 0..32 {
                        let idx = (r * cols + c) * 32 + d;
                        unpack_nibbles(
                            &packed_mac[idx * P::M_BYTES..(idx + 1) * P::M_BYTES],
                            &mut nib,
                        );
                        let byte_pos = d >> 1;
                        let shift = (d & 1) * 4;
                        for e in 0..P::M {
                            out[base_out + e].0[byte_pos] |= nib[e] << shift;
                        }
                    }
                }
            }
            if let Some(p2u) = &p2_unpacked {
                let dp = delta_shares.expect("active shares with P2 require delta_shares")[p];
                for i in 0..out.len() {
                    if p2u[i] != 0 {
                        out[i] ^= dp.scale_gf16(p2u[i]);
                    }
                }
            }
            out
        })
    });

    SharedMatrix {
        rows: P::V,
        cols: cols * P::M,
        shares,
        macs,
    }
}

/// Pre-transposed, SIMD-packed per-party linear map `M^T` (`m x rows`) enabling single-pass
/// full-width SIMD evaluation `t^T * M^T` during 1-round online partial signing.
#[derive(Clone)]
pub(crate) struct PrepackedLinearMap {
    rows: usize,
    cols: usize,
    shares_t_packed: Vec<Vec<u8>>,
    macs_t_bytes: Option<Vec<Vec<u8>>>,
}

impl PrepackedLinearMap {
    fn from_shared(mat: &SharedMatrix) -> Self {
        let rows = mat.rows;
        let cols = mat.cols;
        let row_bytes = rows.div_ceil(2);
        let shares_t_packed = mat
            .shares
            .iter()
            .map(|s| {
                let mut col_buf = vec![0u8; rows];
                let mut packed = vec![0u8; cols * row_bytes];
                for c in 0..cols {
                    for r in 0..rows {
                        col_buf[r] = s[r * cols + c];
                    }
                    pack_nibbles(&col_buf, &mut packed[c * row_bytes..(c + 1) * row_bytes]);
                }
                packed
            })
            .collect();
        let macs_t_bytes = mat.macs.as_ref().map(|ms| {
            ms.iter()
                .map(|m| {
                    let mut out = vec![0u8; cols * rows * 16];
                    for c in 0..cols {
                        for r in 0..rows {
                            let off = (c * rows + r) * 16;
                            out[off..off + 16].copy_from_slice(m[r * cols + c].as_bytes());
                        }
                    }
                    out
                })
                .collect()
        });
        Self {
            rows,
            cols,
            shares_t_packed,
            macs_t_bytes,
        }
    }

    fn eval_share(&self, p: usize, vec_unpacked: &[u8]) -> Vec<u8> {
        let row_bytes = self.rows.div_ceil(2);
        let mut out_packed = vec![0u8; row_bytes];
        gf16_matmul_packed_ct(
            vec_unpacked,
            1,
            self.cols,
            &self.shares_t_packed[p],
            row_bytes,
            &mut out_packed,
        );
        let mut out = vec![0u8; self.rows];
        unpack_nibbles(&out_packed, &mut out);
        out
    }

    fn eval_mac(&self, p: usize, vec_unpacked: &[u8]) -> Option<Vec<Gf128>> {
        let macs = self.macs_t_bytes.as_ref()?;
        let row_bytes = self.rows * 16;
        let mut out_bytes = vec![0u8; row_bytes];
        gf16_matmul_packed_ct(
            vec_unpacked,
            1,
            self.cols,
            &macs[p],
            row_bytes,
            &mut out_bytes,
        );
        let (chunks, _) = out_bytes.as_chunks::<16>();
        Some(chunks.iter().map(|&c| Gf128(c)).collect())
    }
}

/// Precomputed message-independent signing state produced by [`QuorumSession::preprocess`].
#[derive(Clone)]
pub struct Presignature<P: Params> {
    /// Variant for which this presignature was generated.
    pub variant: ThresholdVariant,
    /// Pre-agreed salt (present when Toggle A is ON).
    pub salt: Vec<u8>,
    /// Secret-shared vinegar matrix `[[V]]` (`k x v`).
    pub(crate) v_mat: SharedMatrix,
    /// Pre-transposed, SIMD-packed `[[A^{-1}]]` (`ko x m`) or `[[A'^{-1}_bot]]` (`kn x m`).
    pub(crate) a_inv: PrepackedLinearMap,
    /// Precomputed solution `[[x_y]]` (`ko x 1` or `kn x 1`).
    pub(crate) x_y: SharedMatrix,
    /// In `ExplicitStandard`: pre-transposed `[[B]] = diag_k(O) * [[A^{-1}]]` (`kv x m`).
    pub(crate) b_oil: Option<PrepackedLinearMap>,
    /// In `ExplicitStandard`: `[[x'_y]] = diag_k(O) * [[x_y]]` (`kv x 1`).
    pub(crate) x_oil: Option<SharedMatrix>,
    _marker: PhantomData<P>,
}

/// One signer's partial signature share produced locally in the single online round.
#[derive(Clone, Debug)]
pub struct PartialSignatureShare<P: Params> {
    /// Index of this signer within the active quorum (`0..t`).
    pub quorum_pos: usize,
    /// Additive share of the signature matrix `S in GF(16)^{k x n}` (`P::KN` unpacked nibbles).
    pub s_share: Vec<u8>,
    /// In `Active` mode, SPDZ MAC share of `S` (`P::KN` elements of `Gf128`).
    pub s_mac_share: Option<Vec<Gf128>>,
    _marker: PhantomData<P>,
}

/// Active signing quorum of `t` participants converted locally (zero communication) from
/// `(t, n)` Shamir shares into `GF(16)` additive shares.
pub struct QuorumSession<P: Params> {
    pub(crate) mode: SecurityMode,
    pub(crate) epk: ExpandedPublicKey<P>,
    pub(crate) o_shared: SharedMatrix,
    pub(crate) l_shared: SharedMatrix,
    pub(crate) delta_shares: Option<Vec<Gf128>>,
}

impl<P: Params> QuorumSession<P> {
    /// Initialize a signing session for a quorum of `t` key shares (zero interaction!).
    ///
    /// Locally converts each participant's Shamir share over `GF(256)` into an additive `GF(16)`
    /// share via Lagrange projection `pi_0`, and derives the local share of `L = (P1 + P1^T) O + P2`.
    pub fn new<S: Strategy>(
        cpk: &[u8],
        shares: &[KeyShare<P>],
        strategy: &S,
    ) -> Result<Self, Error> {
        if shares.is_empty() {
            return Err(Error::InvalidQuorumSize {
                expected: 1,
                actual: 0,
            });
        }
        let n = shares[0].n;
        let t = shares[0].t;
        let mode = shares[0].mode;
        for s in shares {
            if s.n != n || s.t != t || s.mode != mode {
                return Err(Error::InconsistentShares);
            }
        }
        let quorum_ids: Vec<usize> = shares.iter().map(|s| s.index).collect();
        let weights = lagrange_weights(&quorum_ids, n, t)?;
        let epk = ExpandedPublicKey::<P>::from_compact(cpk).ok_or(Error::InvalidPublicKey)?;

        let o_refs: Vec<&[Gf256]> = shares.iter().map(|s| s.o_share.as_slice()).collect();
        let o_add = shamir_to_additive_gf16(&o_refs, &weights);

        let (o_macs, delta_shares) = if mode == SecurityMode::Active {
            let om_refs: Vec<&[[Gf256; 32]]> = shares
                .iter()
                .map(|s| s.o_mac_share.as_deref().ok_or(Error::InconsistentShares))
                .collect::<Result<Vec<_>, _>>()?;
            let om_add = shamir_to_additive_gf128(&om_refs, &weights);
            let d_arrs: Vec<[[Gf256; 32]; 1]> = shares
                .iter()
                .map(|s| Ok([s.delta_share.ok_or(Error::InconsistentShares)?]))
                .collect::<Result<Vec<_>, _>>()?;
            let d_refs: Vec<&[[Gf256; 32]]> = d_arrs.iter().map(|a| a.as_slice()).collect();
            let d_add: Vec<Gf128> = shamir_to_additive_gf128(&d_refs, &weights)
                .into_iter()
                .map(|v| v[0])
                .collect();
            (Some(om_add), Some(d_add))
        } else {
            (None, None)
        };

        let o_shared = SharedMatrix {
            rows: P::V,
            cols: P::O,
            shares: o_add,
            macs: o_macs,
        };

        // Precompute local additive share of L = (P1 + P1^T) O + P2 (shape v x (o * m)).
        let l_shared = local_p1_mul_shared_plus_p2::<P>(
            &epk.p1,
            Some(&epk.p2[..P::P2_BYTES]),
            &o_shared,
            true,
            delta_shares.as_deref(),
            strategy,
        );

        Ok(Self {
            mode,
            epk,
            o_shared,
            l_shared,
            delta_shares,
        })
    }

    /// Access the pre-expanded public key.
    pub const fn expanded_public_key(&self) -> &ExpandedPublicKey<P> {
        &self.epk
    }

    /// Number of active signers `t` in this quorum.
    pub const fn threshold(&self) -> usize {
        self.o_shared.parties()
    }

    /// Execute the message-independent offline preprocessing phase (`pi_Preproc`), returning a
    /// single-use [`Presignature`] that enables 1-round online signing.
    pub fn preprocess<R: CryptoRng, S: Strategy>(
        &self,
        rng: &mut R,
        variant: ThresholdVariant,
        strategy: &S,
    ) -> Result<(Presignature<P>, ProtocolStats), Error> {
        let parties = self.threshold();
        let delta = self.delta_shares.as_deref();
        let mut stats = ProtocolStats::default();
        let mut mac_buf = MacCheckBuffer::default();

        // Pre-sample explicit salt (coin toss, overlaps with offline rounds).
        let mut salt = vec![0u8; P::SALT_BYTES];
        rng.fill_bytes(&mut salt);
        stats.bytes_per_party += P::SALT_BYTES;

        for attempt in 0..MAX_SOLVE_RETRIES {
            if attempt > 0 {
                stats.retries += 1;
            }
            let v_mat = SharedMatrix::random(rng, P::K, P::V, parties, delta);
            let v_t = v_mat.transpose();

            // Local: [[P1 * V^T]] (v x (k * m))
            let p1_vt =
                local_p1_mul_shared_plus_p2::<P>(&self.epk.p1, None, &v_t, false, delta, strategy);

            match variant {
                ThresholdVariant::ExplicitStandard | ThresholdVariant::Standard => {
                    // Round 1 (fused!): [[V]] * [[L | P1 * V^T]] -> [[M]] and [[Y]] in ONE Beaver multiply!
                    let lp1vt = self.l_shared.hstack(&p1_vt);
                    let my = beaver_matmul(
                        rng,
                        &v_mat,
                        &lp1vt,
                        delta,
                        &mut mac_buf,
                        &mut stats,
                        strategy,
                    );
                    stats.rounds += 1;
                    let m_shared = my.slice_cols(0, P::O * P::M);
                    let y_shared = my.slice_cols(P::O * P::M, (P::O + P::K) * P::M);

                    let a_shared = whip_a_shared::<P>(&m_shared, P::O, strategy);
                    let y_part = whip_y_shared::<P>(&y_shared, strategy);

                    // 4-round oblivious solve-inv with Remark 6 oil-space fusion!
                    match solve_oblivious(
                        rng,
                        &a_shared,
                        &y_part,
                        true,
                        Some((&self.o_shared, P::K)),
                        delta,
                        &mut mac_buf,
                        &mut stats,
                        strategy,
                    )? {
                        SolveOutcome::Solved(sol) => {
                            return Ok((
                                Presignature {
                                    variant,
                                    salt,
                                    v_mat,
                                    a_inv: PrepackedLinearMap::from_shared(
                                        &sol.a_inv.expect("solve_inv returns a_inv"),
                                    ),
                                    x_y: sol.x,
                                    b_oil: sol.b_oil.as_ref().map(PrepackedLinearMap::from_shared),
                                    x_oil: sol.x_oil,
                                    _marker: PhantomData,
                                },
                                stats,
                            ));
                        }
                        SolveOutcome::RankDeficient(_) => continue,
                    }
                }
                ThresholdVariant::ExplicitDepthReduced => {
                    // Toggle B ON: No [[V]] * [[L]] round!
                    // Local: [[M_tilde_1]] = [[V]] * (P1 + P1^T) (k x (v * m))
                    // Local: [[M_tilde_2]] = [[V]] * P2 (k x (o * m))
                    // Interactive (in parallel with solve Round 1): [[Y]] = [[V]] * [[P1 * V^T]].
                    let p1_sym_vt = local_p1_mul_shared_plus_p2::<P>(
                        &self.epk.p1,
                        None,
                        &v_t,
                        true,
                        delta,
                        strategy,
                    );
                    let m_tilde_1 = transpose_blocks_v_to_k::<P>(&p1_sym_vt, P::V);
                    let m_tilde_2 =
                        local_v_mul_p2::<P>(&self.epk.p2[..P::P2_BYTES], &v_mat, strategy);

                    let a1 = whip_a_shared::<P>(&m_tilde_1, P::V, strategy);
                    let a2 = whip_a_shared::<P>(&m_tilde_2, P::O, strategy);

                    let y_shared = beaver_matmul(
                        rng,
                        &v_mat,
                        &p1_vt,
                        delta,
                        &mut mac_buf,
                        &mut stats,
                        strategy,
                    );
                    stats.rounds += 1;
                    let y_part = whip_y_shared::<P>(&y_shared, strategy);

                    match solve_depth_reduced(
                        rng,
                        &self.o_shared,
                        &a1,
                        &a2,
                        &y_part,
                        P::K,
                        delta,
                        &mut mac_buf,
                        &mut stats,
                        strategy,
                    )? {
                        DepthReducedOutcome::Solved(sol) => {
                            return Ok((
                                Presignature {
                                    variant,
                                    salt,
                                    v_mat,
                                    a_inv: PrepackedLinearMap::from_shared(&sol.a_inv_bot),
                                    x_y: sol.x_y,
                                    b_oil: None,
                                    x_oil: None,
                                    _marker: PhantomData,
                                },
                                stats,
                            ));
                        }
                        DepthReducedOutcome::RankDeficient(_) => continue,
                    }
                }
            }
        }
        Err(Error::MaxRetriesExceeded)
    }

    /// Compute a single party's partial signature share locally (zero communication!).
    ///
    /// This is the entire per-signer local work of the 1-round online phase (`pi_SignOnline`).
    pub fn partial_sign(
        &self,
        presig: &Presignature<P>,
        quorum_pos: usize,
        namespace: &[u8],
        msg: &[u8],
    ) -> PartialSignatureShare<P> {
        let payload = union_unique(namespace, msg);
        self.partial_sign_raw(presig, quorum_pos, &payload)
    }

    /// Raw (non-namespaced) local partial signing for party `quorum_pos`.
    pub fn partial_sign_raw(
        &self,
        presig: &Presignature<P>,
        quorum_pos: usize,
        msg: &[u8],
    ) -> PartialSignatureShare<P> {
        let t_vec = derive_target_unpacked::<P>(msg, &presig.salt);
        let p = quorum_pos;

        match presig.variant {
            ThresholdVariant::ExplicitStandard | ThresholdVariant::Standard => {
                let b_oil = presig.b_oil.as_ref().expect("ExplicitStandard has b_oil");
                let x_oil = presig.x_oil.as_ref().expect("ExplicitStandard has x_oil");

                // x_p = A^{-1}_p * t + x_{y, p}  (ko x 1) using prepacked full-width SIMD
                let mut x_p = presig.a_inv.eval_share(p, &t_vec);
                for i in 0..P::KO {
                    x_p[i] ^= presig.x_y.shares[p][i];
                }
                // x'_p = B_p * t + x'_{y, p}  (kv x 1)
                let mut xp_p = b_oil.eval_share(p, &t_vec);
                for i in 0..P::KV {
                    xp_p[i] ^= x_oil.shares[p][i];
                }

                // Assemble S_p[i] = (V_p[i] + x'_p[i], x_p[i])
                let mut s_share = vec![0u8; P::KN];
                for i in 0..P::K {
                    for j in 0..P::V {
                        s_share[i * P::N + j] =
                            presig.v_mat.shares[p][i * P::V + j] ^ xp_p[i * P::V + j];
                    }
                    for j in 0..P::O {
                        s_share[i * P::N + P::V + j] = x_p[i * P::O + j];
                    }
                }

                let s_mac_share = match (
                    presig.a_inv.eval_mac(p, &t_vec),
                    &presig.x_y.macs,
                    b_oil.eval_mac(p, &t_vec),
                    &x_oil.macs,
                    &presig.v_mat.macs,
                ) {
                    (Some(gx_p), Some(xym), Some(gxp_p), Some(xom), Some(vm)) => {
                        let mut s_mac = vec![Gf128::ZERO; P::KN];
                        for i in 0..P::K {
                            for j in 0..P::V {
                                s_mac[i * P::N + j] = vm[p][i * P::V + j]
                                    ^ gxp_p[i * P::V + j]
                                    ^ xom[p][i * P::V + j];
                            }
                            for j in 0..P::O {
                                s_mac[i * P::N + P::V + j] =
                                    gx_p[i * P::O + j] ^ xym[p][i * P::O + j];
                            }
                        }
                        Some(s_mac)
                    }
                    _ => None,
                };

                PartialSignatureShare {
                    quorum_pos: p,
                    s_share,
                    s_mac_share,
                    _marker: PhantomData,
                }
            }
            ThresholdVariant::ExplicitDepthReduced => {
                // u_p = A'^{-1}_bot_p * t + x_{y, p}  (kn x 1), partitioned as (u_V: kv, u_O: ko)
                let mut u_p = presig.a_inv.eval_share(p, &t_vec);
                for i in 0..P::KN {
                    u_p[i] ^= presig.x_y.shares[p][i];
                }
                let mut s_share = vec![0u8; P::KN];
                for i in 0..P::K {
                    for j in 0..P::V {
                        s_share[i * P::N + j] =
                            presig.v_mat.shares[p][i * P::V + j] ^ u_p[i * P::V + j];
                    }
                    for j in 0..P::O {
                        s_share[i * P::N + P::V + j] = u_p[P::KV + i * P::O + j];
                    }
                }

                let s_mac_share = match (
                    presig.a_inv.eval_mac(p, &t_vec),
                    &presig.x_y.macs,
                    &presig.v_mat.macs,
                ) {
                    (Some(gu_p), Some(xym), Some(vm)) => {
                        let mut s_mac = vec![Gf128::ZERO; P::KN];
                        for i in 0..P::K {
                            for j in 0..P::V {
                                s_mac[i * P::N + j] =
                                    vm[p][i * P::V + j] ^ gu_p[i * P::V + j] ^ xym[p][i * P::V + j];
                            }
                            for j in 0..P::O {
                                s_mac[i * P::N + P::V + j] =
                                    gu_p[P::KV + i * P::O + j] ^ xym[p][P::KV + i * P::O + j];
                            }
                        }
                        Some(s_mac)
                    }
                    _ => None,
                };

                PartialSignatureShare {
                    quorum_pos: p,
                    s_share,
                    s_mac_share,
                    _marker: PhantomData,
                }
            }
        }
    }

    /// Combine `t` partial signature shares (1 online round!), run the SPDZ MAC check in active
    /// mode, and assemble the standard MAYO signature (`P::SIG_BYTES` bytes).
    pub fn combine_partial_signatures<S: Strategy>(
        &self,
        presig: &Presignature<P>,
        partials: &[PartialSignatureShare<P>],
        strategy: &S,
    ) -> Result<(Vec<u8>, ProtocolStats), Error> {
        let t = self.threshold();
        if partials.len() != t {
            return Err(Error::InvalidQuorumSize {
                expected: t,
                actual: partials.len(),
            });
        }

        // Order partial shares by quorum_pos 0..t
        let mut ordered_s: Vec<Option<&[u8]>> = vec![None; t];
        let mut ordered_m: Vec<Option<&[Gf128]>> = vec![None; t];
        for part in partials {
            if part.quorum_pos >= t {
                return Err(Error::InvalidParticipant(part.quorum_pos));
            }
            if ordered_s[part.quorum_pos].is_some() {
                return Err(Error::DuplicateParticipant(part.quorum_pos));
            }
            ordered_s[part.quorum_pos] = Some(&part.s_share);
            ordered_m[part.quorum_pos] = part.s_mac_share.as_deref();
        }

        let mut stats = ProtocolStats {
            rounds: 1,
            bytes_per_party: P::S_BYTES,
            retries: 0,
            beaver_triples: 0,
        };

        let mut s_plain = vec![0u8; P::KN];
        for s_ref in ordered_s.iter().flatten() {
            for i in 0..P::KN {
                s_plain[i] ^= s_ref[i] & 0x0f;
            }
        }

        if self.mode == SecurityMode::Active {
            let macs: Vec<Vec<Gf128>> = ordered_m
                .iter()
                .map(|m| m.ok_or(Error::InconsistentShares).map(|s| s.to_vec()))
                .collect::<Result<Vec<_>, _>>()?;
            let mut mac_buf = MacCheckBuffer::default();
            mac_buf.record(s_plain.clone(), macs);
            mac_buf.verify_and_clear(self.delta_shares.as_deref(), &mut stats, strategy)?;
        }

        let mut sig = vec![0u8; P::SIG_BYTES];
        pack_nibbles(&s_plain, &mut sig[..P::S_BYTES]);
        sig[P::S_BYTES..].copy_from_slice(&presig.salt);
        Ok((sig, stats))
    }

    /// Run the entire 1-round online phase across all `t` signers in parallel via `Strategy`.
    pub fn sign_online<S: Strategy>(
        &self,
        presig: &Presignature<P>,
        namespace: &[u8],
        msg: &[u8],
        strategy: &S,
    ) -> Result<(Vec<u8>, ProtocolStats), Error> {
        let payload = union_unique(namespace, msg);
        self.sign_online_raw(presig, &payload, strategy)
    }

    /// Raw (non-namespaced) 1-round online signing across all `t` signers.
    pub fn sign_online_raw<S: Strategy>(
        &self,
        presig: &Presignature<P>,
        msg: &[u8],
        strategy: &S,
    ) -> Result<(Vec<u8>, ProtocolStats), Error> {
        let party_ids: Vec<usize> = (0..self.threshold()).collect();
        let partials: Vec<PartialSignatureShare<P>> =
            strategy.map_collect_vec(&party_ids, |&p| self.partial_sign_raw(presig, p, msg));
        self.combine_partial_signatures(presig, &partials, strategy)
    }

    /// End-to-end threshold signing (offline + online) for any [`ThresholdVariant`].
    pub fn sign<R: CryptoRng, S: Strategy>(
        &self,
        rng: &mut R,
        variant: ThresholdVariant,
        namespace: &[u8],
        msg: &[u8],
        strategy: &S,
    ) -> Result<(Vec<u8>, ProtocolStats), Error> {
        let payload = union_unique(namespace, msg);
        self.sign_raw(rng, variant, &payload, strategy)
    }

    /// End-to-end raw (non-namespaced) threshold signing.
    pub fn sign_raw<R: CryptoRng, S: Strategy>(
        &self,
        rng: &mut R,
        variant: ThresholdVariant,
        msg: &[u8],
        strategy: &S,
    ) -> Result<(Vec<u8>, ProtocolStats), Error> {
        match variant {
            ThresholdVariant::ExplicitStandard | ThresholdVariant::ExplicitDepthReduced => {
                let (presig, mut stats) = self.preprocess(rng, variant, strategy)?;
                let (sig, online_stats) = self.sign_online_raw(&presig, msg, strategy)?;
                stats.add_assign(online_stats);
                Ok((sig, stats))
            }
            ThresholdVariant::Standard => {
                // Toggle A OFF: sample salt after message is known, then run online solve without solve-inv.
                let parties = self.threshold();
                let delta = self.delta_shares.as_deref();
                let mut stats = ProtocolStats::default();
                let mut mac_buf = MacCheckBuffer::default();

                let mut salt = vec![0u8; P::SALT_BYTES];
                rng.fill_bytes(&mut salt);
                stats.rounds += 2; // interactive coin-toss for salt
                stats.bytes_per_party += P::SALT_BYTES;

                let t_vec = derive_target_unpacked::<P>(msg, &salt);
                for attempt in 0..MAX_SOLVE_RETRIES {
                    if attempt > 0 {
                        stats.retries += 1;
                    }
                    let v_mat = SharedMatrix::random(rng, P::K, P::V, parties, delta);
                    let v_t = v_mat.transpose();
                    let p1_vt = local_p1_mul_shared_plus_p2::<P>(
                        &self.epk.p1,
                        None,
                        &v_t,
                        false,
                        delta,
                        strategy,
                    );
                    let lp1vt = self.l_shared.hstack(&p1_vt);
                    let my = beaver_matmul(
                        rng,
                        &v_mat,
                        &lp1vt,
                        delta,
                        &mut mac_buf,
                        &mut stats,
                        strategy,
                    );
                    stats.rounds += 1;
                    let m_shared = my.slice_cols(0, P::O * P::M);
                    let y_shared = my.slice_cols(P::O * P::M, (P::O + P::K) * P::M);

                    let a_shared = whip_a_shared::<P>(&m_shared, P::O, strategy);
                    let mut y = whip_y_shared::<P>(&y_shared, strategy);
                    y.add_public_in_place(&t_vec, delta);

                    match solve_oblivious(
                        rng,
                        &a_shared,
                        &y,
                        false,
                        Some((&self.o_shared, P::K)),
                        delta,
                        &mut mac_buf,
                        &mut stats,
                        strategy,
                    )? {
                        SolveOutcome::Solved(sol) => {
                            let x_oil = sol.x_oil.expect("oil fusion produces x_oil");
                            // Assemble [[S]] locally and open
                            let mut s_shared =
                                SharedMatrix::zeros(P::K, P::N, parties, delta.is_some());
                            for p in 0..parties {
                                for i in 0..P::K {
                                    for j in 0..P::V {
                                        s_shared.shares[p][i * P::N + j] = v_mat.shares[p]
                                            [i * P::V + j]
                                            ^ x_oil.shares[p][i * P::V + j];
                                    }
                                    for j in 0..P::O {
                                        s_shared.shares[p][i * P::N + P::V + j] =
                                            sol.x.shares[p][i * P::O + j];
                                    }
                                }
                            }
                            if let (Some(vm), Some(xom), Some(xm), Some(sm)) =
                                (&v_mat.macs, &x_oil.macs, &sol.x.macs, &mut s_shared.macs)
                            {
                                for p in 0..parties {
                                    for i in 0..P::K {
                                        for j in 0..P::V {
                                            sm[p][i * P::N + j] =
                                                vm[p][i * P::V + j] ^ xom[p][i * P::V + j];
                                        }
                                        for j in 0..P::O {
                                            sm[p][i * P::N + P::V + j] = xm[p][i * P::O + j];
                                        }
                                    }
                                }
                            }
                            let s_plain = s_shared.open_and_record(&mut mac_buf, &mut stats);
                            stats.rounds += 1;
                            mac_buf.verify_and_clear(delta, &mut stats, strategy)?;

                            let mut sig = vec![0u8; P::SIG_BYTES];
                            pack_nibbles(&s_plain, &mut sig[..P::S_BYTES]);
                            sig[P::S_BYTES..].copy_from_slice(&salt);
                            return Ok((sig, stats));
                        }
                        SolveOutcome::RankDeficient(_) => continue,
                    }
                }
                Err(Error::MaxRetriesExceeded)
            }
        }
    }

    /// Oblivious / threshold verification (`Pi_{ABB+CertInp}`, Section 6 of Share the MAYO).
    ///
    /// Verifies that a secret-shared signature `[[S]]` (`k x n`) satisfies `P*(S) == t` for a
    /// secret-shared target `[[t]]` (`m x 1`) without revealing `S` or `t`. Uses random binary
    /// compression into `GF(2^128)` followed by a blinded zero-check (128-bit soundness).
    pub fn verify_oblivious<R: CryptoRng, S: Strategy>(
        &self,
        rng: &mut R,
        shared_s: &SharedMatrix,
        shared_t: &SharedMatrix,
        strategy: &S,
    ) -> Result<(bool, ProtocolStats), Error> {
        debug_assert_eq!(shared_s.rows, P::K);
        debug_assert_eq!(shared_s.cols, P::N);
        debug_assert_eq!(shared_t.rows, P::M);
        debug_assert_eq!(shared_t.cols, 1);
        let parties = shared_s.parties();
        let delta = self.delta_shares.as_deref();
        let mut stats = ProtocolStats::default();
        let mut mac_buf = MacCheckBuffer::default();

        // Step 1 (local): Compute [[P * S^T]] (`n x (k * m)`)
        let ps_t = local_full_p_mul_s_t::<P>(&self.epk, shared_s, strategy);

        // Round 1: Interactive [[Y]] = [[S]] * [[P * S^T]] (`k x (k * m)`)
        let y_shared = beaver_matmul(
            rng,
            shared_s,
            &ps_t,
            delta,
            &mut mac_buf,
            &mut stats,
            strategy,
        );
        stats.rounds += 1;

        // Local: [[z]] = Whip([[Y]]) + [[t]] (`m x 1`), which is 0 iff P*(S) == t.
        let y_vec = whip_y_shared::<P>(&y_shared, strategy);
        let z_shared = y_vec.add(shared_t);

        // Compress [[z]] in GF(16)^m into [[W]] in GF(2^128) = GF(16)^32 via public random
        // binary 32 x m matrix alpha, then open [[R * W]] with secret random R in GF(2^128).
        let mut alpha = vec![0u8; 32 * P::M];
        rng.fill_bytes(&mut alpha);
        for b in &mut alpha {
            *b &= 1;
        }
        let w_shared = z_shared.left_mul_public(&alpha, 32, strategy);

        // Lift [[w]] (32 authenticated GF(16) nibbles) into [[W]] in GF(2^128) locally:
        // W = sum_{i=0}^{31} w_i * Y^i, and its SPDZ MAC is M_W = sum_{i=0}^{31} m_i * Y^i.
        let mut w_shares = vec![Gf128::ZERO; parties];
        for p in 0..parties {
            let mut bytes = [0u8; 16];
            for i in 0..16 {
                bytes[i] = (w_shared.shares[p][2 * i] & 0x0f)
                    | ((w_shared.shares[p][2 * i + 1] & 0x0f) << 4);
            }
            w_shares[p] = Gf128(bytes);
        }
        let w_macs = w_shared.macs.as_ref().map(|macs| {
            let mut out = vec![Gf128::ZERO; parties];
            for (p, party_mac) in macs.iter().enumerate() {
                let mut acc = Gf128::ZERO;
                for (i, &m) in party_mac.iter().enumerate().take(32) {
                    acc ^= m * Gf128::from_y_power(i);
                }
                out[p] = acc;
            }
            out
        });

        // Sample secret random [[R]] and a GF(2^128) Beaver triple ([[A]], [[B]], [[C]])
        // with C = A * B so we compute [[U]] = [[R]] * [[W]] without ever opening W.
        let delta_total = delta.map(|d| d.iter().copied().fold(Gf128::ZERO, |a, b| a ^ b));
        let sample_gf128_shared = |rng: &mut R, val: Gf128| -> (Vec<Gf128>, Option<Vec<Gf128>>) {
            let mut shares = vec![Gf128::ZERO; parties];
            let mut acc = Gf128::ZERO;
            for slot in shares.iter_mut().skip(1) {
                let mut b = [0u8; 16];
                rng.fill_bytes(&mut b);
                *slot = Gf128(b);
                acc ^= *slot;
            }
            shares[0] = val ^ acc;
            let macs = delta_total.map(|dt| {
                let target = dt * val;
                let mut m = vec![Gf128::ZERO; parties];
                let mut macc = Gf128::ZERO;
                for slot in m.iter_mut().skip(1) {
                    let mut b = [0u8; 16];
                    rng.fill_bytes(&mut b);
                    *slot = Gf128(b);
                    macc ^= *slot;
                }
                m[0] = target ^ macc;
                m
            });
            (shares, macs)
        };

        let mut raw = [0u8; 48];
        rng.fill_bytes(&mut raw);
        let r_val = Gf128(raw[0..16].try_into().unwrap());
        let a_val = Gf128(raw[16..32].try_into().unwrap());
        let b_val = Gf128(raw[32..48].try_into().unwrap());
        let c_val = a_val * b_val;

        let (r_shares, r_macs) = sample_gf128_shared(rng, r_val);
        let (a_shares, a_macs) = sample_gf128_shared(rng, a_val);
        let (b_shares, b_macs) = sample_gf128_shared(rng, b_val);
        let (c_shares, c_macs) = sample_gf128_shared(rng, c_val);

        // Round 2: Open D = R + A and E = W + B (W stays hidden under uniform one-time pad B).
        let mut d_open = Gf128::ZERO;
        let mut e_open = Gf128::ZERO;
        for p in 0..parties {
            d_open ^= r_shares[p] ^ a_shares[p];
            e_open ^= w_shares[p] ^ b_shares[p];
        }
        stats.rounds += 1;
        stats.bytes_per_party += 32;

        // Local: [[U]] = [[C]] + D*[[B]] + E*[[A]] + D*E = [[R * W]]
        let de = d_open * e_open;
        let mut u_shares = vec![Gf128::ZERO; parties];
        for p in 0..parties {
            let mut s = c_shares[p] ^ (d_open * b_shares[p]) ^ (e_open * a_shares[p]);
            if p == 0 {
                s ^= de;
            }
            u_shares[p] = s;
        }
        let u_open = u_shares.iter().copied().fold(Gf128::ZERO, |a, b| a ^ b);
        stats.rounds += 1;
        stats.bytes_per_party += 16;

        // Verify all GF(16) openings and the GF(2^128) openings (D, E, U) in Active mode.
        mac_buf.verify_and_clear(delta, &mut stats, strategy)?;
        if let Some(d_shares) = delta {
            let (rm, am, bm, cm, wm) = (
                r_macs.as_ref().unwrap(),
                a_macs.as_ref().unwrap(),
                b_macs.as_ref().unwrap(),
                c_macs.as_ref().unwrap(),
                w_macs.as_ref().unwrap(),
            );
            let mut chal_in = [0u8; 48];
            chal_in[0..16].copy_from_slice(d_open.as_bytes());
            chal_in[16..32].copy_from_slice(e_open.as_bytes());
            chal_in[32..48].copy_from_slice(u_open.as_bytes());
            let mut chal = [0u8; 48];
            shake256_into(
                &[b"_COMMONWARE_VINAIGRETTE_VER_CHECK" as &[u8], &chal_in],
                &mut chal,
            );
            let chi_d = Gf128(chal[0..16].try_into().unwrap());
            let chi_e = Gf128(chal[16..32].try_into().unwrap());
            let chi_u = Gf128(chal[32..48].try_into().unwrap());

            let mut sigmas = vec![Gf128::ZERO; parties];
            let mut commits = vec![[0u8; 32]; parties];
            for p in 0..parties {
                let d_mac = rm[p] ^ am[p];
                let e_mac = wm[p] ^ bm[p];
                let u_mac = cm[p] ^ (d_open * bm[p]) ^ (e_open * am[p]) ^ (d_shares[p] * de);
                let s_d = d_mac ^ (d_shares[p] * d_open);
                let s_e = e_mac ^ (d_shares[p] * e_open);
                let s_u = u_mac ^ (d_shares[p] * u_open);
                sigmas[p] = (chi_d * s_d) ^ (chi_e * s_e) ^ (chi_u * s_u);
                let pid = (p as u32).to_le_bytes();
                shake256_into(
                    &[
                        b"_COMMONWARE_VINAIGRETTE_VER_COMMIT" as &[u8],
                        &pid,
                        sigmas[p].as_bytes(),
                    ],
                    &mut commits[p],
                );
            }
            let mut total = Gf128::ZERO;
            for p in 0..parties {
                let mut check = [0u8; 32];
                let pid = (p as u32).to_le_bytes();
                shake256_into(
                    &[
                        b"_COMMONWARE_VINAIGRETTE_VER_COMMIT" as &[u8],
                        &pid,
                        sigmas[p].as_bytes(),
                    ],
                    &mut check,
                );
                if check != commits[p] {
                    return Err(Error::MacCheckFailed);
                }
                total ^= sigmas[p];
            }
            if !total.is_zero() {
                return Err(Error::MacCheckFailed);
            }
            stats.rounds += 2;
            stats.bytes_per_party += 48;
        }

        Ok((u_open.is_zero(), stats))
    }
}

/// Apply the linear whipping map `ComputeY` to a shared `k x (k * m)` matrix `[[Y]]`,
/// returning a shared `m x 1` vector `[[y_part]]`.
fn whip_y_shared<P: Params>(y_shared: &SharedMatrix, strategy: &impl Strategy) -> SharedMatrix {
    let parties = y_shared.parties();
    let party_ids: Vec<usize> = (0..parties).collect();
    let shares = strategy.map_collect_vec(&party_ids, |&p| {
        let mut packed = vec![0u8; P::K * P::K * P::M_BYTES];
        for idx in 0..(P::K * P::K) {
            pack_nibbles(
                &y_shared.shares[p][idx * P::M..(idx + 1) * P::M],
                &mut packed[idx * P::M_BYTES..(idx + 1) * P::M_BYTES],
            );
        }
        whip_y_packed::<P>(&packed)
    });
    let macs = y_shared
        .macs
        .as_ref()
        .map(|ym| strategy.map_collect_vec(&party_ids, |&p| whip_y_macs::<P>(&ym[p])));
    SharedMatrix {
        rows: P::M,
        cols: 1,
        shares,
        macs,
    }
}

/// Apply the linear whipping map `ComputeA` to a shared `k x (col_dim * m)` matrix `[[M]]`,
/// returning a shared `m x (k * col_dim)` matrix `[[A]]`.
fn whip_a_shared<P: Params>(
    m_shared: &SharedMatrix,
    col_dim: usize,
    strategy: &impl Strategy,
) -> SharedMatrix {
    let parties = m_shared.parties();
    let party_ids: Vec<usize> = (0..parties).collect();
    let total_blocks = P::K * col_dim;
    let shares = strategy.map_collect_vec(&party_ids, |&p| {
        let mut packed = vec![0u8; total_blocks * P::M_BYTES];
        for idx in 0..total_blocks {
            pack_nibbles(
                &m_shared.shares[p][idx * P::M..(idx + 1) * P::M],
                &mut packed[idx * P::M_BYTES..(idx + 1) * P::M_BYTES],
            );
        }
        compute_whipped_a_packed::<P>(&packed, col_dim)
    });
    let macs = m_shared.macs.as_ref().map(|mm| {
        strategy.map_collect_vec(&party_ids, |&p| {
            compute_whipped_a_macs::<P>(&mm[p], col_dim)
        })
    });
    SharedMatrix {
        rows: P::M,
        cols: total_blocks,
        shares,
        macs,
    }
}

/// Transpose block layout from `v x (k * m)` (`entry(j, i, e)`) to `k x (v * m)` (`entry(i, j, e)`).
fn transpose_blocks_v_to_k<P: Params>(src: &SharedMatrix, v_dim: usize) -> SharedMatrix {
    let parties = src.parties();
    let mut shares = vec![vec![0u8; P::K * v_dim * P::M]; parties];
    for p in 0..parties {
        for j in 0..v_dim {
            for i in 0..P::K {
                let s = &src.shares[p][(j * P::K + i) * P::M..(j * P::K + i + 1) * P::M];
                let d = &mut shares[p][(i * v_dim + j) * P::M..(i * v_dim + j + 1) * P::M];
                d.copy_from_slice(s);
            }
        }
    }
    let macs = src.macs.as_ref().map(|sm| {
        let mut out = vec![vec![Gf128::ZERO; P::K * v_dim * P::M]; parties];
        for p in 0..parties {
            for j in 0..v_dim {
                for i in 0..P::K {
                    let s = &sm[p][(j * P::K + i) * P::M..(j * P::K + i + 1) * P::M];
                    let d = &mut out[p][(i * v_dim + j) * P::M..(i * v_dim + j + 1) * P::M];
                    d.copy_from_slice(s);
                }
            }
        }
        out
    });
    SharedMatrix {
        rows: P::K,
        cols: v_dim * P::M,
        shares,
        macs,
    }
}

/// Compute `[[V]] * P2` (`k x (o * m)`) locally using SIMD `gf16_matmul_packed_ct`.
fn local_v_mul_p2<P: Params>(
    p2_packed: &[u8],
    v_mat: &SharedMatrix,
    strategy: &impl Strategy,
) -> SharedMatrix {
    let parties = v_mat.parties();
    let party_ids: Vec<usize> = (0..parties).collect();
    let row_bytes = P::O * P::M_BYTES;
    let shares = strategy.map_collect_vec(&party_ids, |&p| {
        let mut c_packed = vec![0u8; P::K * row_bytes];
        crate::vinaigrette::simd_ops::gf16_matmul_packed_ct(
            &v_mat.shares[p],
            P::K,
            P::V,
            p2_packed,
            row_bytes,
            &mut c_packed,
        );
        let mut out = vec![0u8; P::K * P::O * P::M];
        for idx in 0..(P::K * P::O) {
            unpack_nibbles(
                &c_packed[idx * P::M_BYTES..(idx + 1) * P::M_BYTES],
                &mut out[idx * P::M..(idx + 1) * P::M],
            );
        }
        out
    });

    let macs = v_mat.macs.as_ref().map(|vm| {
        // Unpack P2 as `v x (o * m)` for right-multiplication `Gamma_V * P2` via transpose + SIMD.
        let mut p2_unpacked = vec![0u8; P::V * P::O * P::M];
        for idx in 0..(P::V * P::O) {
            unpack_nibbles(
                &p2_packed[idx * P::M_BYTES..(idx + 1) * P::M_BYTES],
                &mut p2_unpacked[idx * P::M..(idx + 1) * P::M],
            );
        }
        let p2_t = transpose_u8(&p2_unpacked, P::V, P::O * P::M);
        strategy.map_collect_vec(&party_ids, |&p| {
            let gv_t = crate::vinaigrette::mpc::transpose_gf128(&vm[p], P::K, P::V);
            let out_t = matmul_gf16_mac_simd(&p2_t, P::O * P::M, P::V, &gv_t, P::K);
            crate::vinaigrette::mpc::transpose_gf128(&out_t, P::O * P::M, P::K)
        })
    });

    SharedMatrix {
        rows: P::K,
        cols: P::O * P::M,
        shares,
        macs,
    }
}

/// Local linear computation of `P * [[S^T]]` (`n x (k * m)`) for oblivious verification.
fn local_full_p_mul_s_t<P: Params>(
    epk: &ExpandedPublicKey<P>,
    shared_s: &SharedMatrix,
    strategy: &impl Strategy,
) -> SharedMatrix {
    let s_t = shared_s.transpose(); // n x k
    let s_v = SharedMatrix {
        rows: P::V,
        cols: P::K,
        shares: s_t
            .shares
            .iter()
            .map(|s| s[..P::V * P::K].to_vec())
            .collect(),
        macs: s_t
            .macs
            .as_ref()
            .map(|ms| ms.iter().map(|m| m[..P::V * P::K].to_vec()).collect()),
    };
    let s_o = SharedMatrix {
        rows: P::O,
        cols: P::K,
        shares: s_t
            .shares
            .iter()
            .map(|s| s[P::V * P::K..].to_vec())
            .collect(),
        macs: s_t
            .macs
            .as_ref()
            .map(|ms| ms.iter().map(|m| m[P::V * P::K..].to_vec()).collect()),
    };

    // Top v rows: P1 * S_v + P2 * S_o
    let p1_sv = local_p1_mul_shared_plus_p2::<P>(&epk.p1, None, &s_v, false, None, strategy);
    // Bottom o rows: P3 * S_o
    let parties = shared_s.parties();
    let party_ids: Vec<usize> = (0..parties).collect();

    // Compute P2 * S_o (v x (k * m)) and P3 * S_o (o x (k * m)) per party.
    let shares = strategy.map_collect_vec(&party_ids, |&p| {
        let mut out = vec![0u8; P::N * P::K * P::M];
        // Copy P1 * S_v into top v rows
        out[..P::V * P::K * P::M].copy_from_slice(&p1_sv.shares[p]);

        // Add P2 * S_o into top v rows
        let mut tmp_m = vec![0u8; P::M];
        let mut packed_acc = vec![0u8; P::M_BYTES];
        for i in 0..P::V {
            for col in 0..P::K {
                packed_acc.fill(0);
                for j in 0..P::O {
                    let sv = s_o.shares[p][j * P::K + col];
                    if sv != 0 {
                        let p2_off = (i * P::O + j) * P::M_BYTES;
                        crate::vinaigrette::simd_ops::gf16_vec_mul_add_ct(
                            &mut packed_acc,
                            &epk.p2[p2_off..p2_off + P::M_BYTES],
                            sv,
                        );
                    }
                }
                unpack_nibbles(&packed_acc, &mut tmp_m);
                let dst = &mut out[(i * P::K + col) * P::M..(i * P::K + col + 1) * P::M];
                for e in 0..P::M {
                    dst[e] ^= tmp_m[e];
                }
            }
        }

        // Compute P3 * S_o into bottom o rows
        let mut p3_idx_row = 0usize;
        for i in 0..P::O {
            for col in 0..P::K {
                packed_acc.fill(0);
                for j in i..P::O {
                    let sv = s_o.shares[p][j * P::K + col];
                    if sv != 0 {
                        let p3_off = (p3_idx_row + (j - i)) * P::M_BYTES;
                        crate::vinaigrette::simd_ops::gf16_vec_mul_add_ct(
                            &mut packed_acc,
                            &epk.p3[p3_off..p3_off + P::M_BYTES],
                            sv,
                        );
                    }
                }
                unpack_nibbles(&packed_acc, &mut tmp_m);
                let dst = &mut out
                    [((P::V + i) * P::K + col) * P::M..((P::V + i) * P::K + col + 1) * P::M];
                dst.copy_from_slice(&tmp_m);
            }
            p3_idx_row += P::O - i;
        }
        out
    });

    let macs = s_o.macs.as_ref().map(|so_m| {
        let p1_sv_m = p1_sv.macs.as_ref().expect("active p1_sv has macs");
        strategy.map_collect_vec(&party_ids, |&p| {
            let mut out = vec![Gf128::ZERO; P::N * P::K * P::M];
            out[..P::V * P::K * P::M].copy_from_slice(&p1_sv_m[p]);
            let mut tmp_m = vec![0u8; P::M];
            for i in 0..P::V {
                for j in 0..P::O {
                    let p2_off = (i * P::O + j) * P::M_BYTES;
                    unpack_nibbles(&epk.p2[p2_off..p2_off + P::M_BYTES], &mut tmp_m);
                    for col in 0..P::K {
                        let g = so_m[p][j * P::K + col];
                        let dst = &mut out[(i * P::K + col) * P::M..(i * P::K + col + 1) * P::M];
                        for e in 0..P::M {
                            if tmp_m[e] != 0 {
                                dst[e] ^= g.scale_gf16(tmp_m[e]);
                            }
                        }
                    }
                }
            }
            let mut p3_idx = 0usize;
            for i in 0..P::O {
                for j in i..P::O {
                    let p3_off = p3_idx * P::M_BYTES;
                    unpack_nibbles(&epk.p3[p3_off..p3_off + P::M_BYTES], &mut tmp_m);
                    for col in 0..P::K {
                        let g = so_m[p][j * P::K + col];
                        let dst = &mut out[((P::V + i) * P::K + col) * P::M
                            ..((P::V + i) * P::K + col + 1) * P::M];
                        for e in 0..P::M {
                            if tmp_m[e] != 0 {
                                dst[e] ^= g.scale_gf16(tmp_m[e]);
                            }
                        }
                    }
                    p3_idx += 1;
                }
            }
            out
        })
    });

    // Suppress unused import warning when only threshold module uses xor_bytes_in_place
    let _ = xor_bytes_in_place;

    SharedMatrix {
        rows: P::N,
        cols: P::K * P::M,
        shares,
        macs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vinaigrette::params::{Mayo1, Mayo2, Mayo3, Mayo5};
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;

    fn run_threshold_suite<P: Params>(
        n: usize,
        t: usize,
        mode: SecurityMode,
        variant: ThresholdVariant,
    ) {
        let mut rng = test_rng();
        let (cpk, shares) = deal::<P, _>(&mut rng, n, t, mode).unwrap();
        // Pick a non-trivial quorum of t parties (last t parties)
        let quorum = &shares[n - t..n];
        let session = QuorumSession::<P>::new(&cpk, quorum, &Sequential).unwrap();

        let ns = b"vinaigrette_test";
        let msg = b"threshold post-quantum message";
        let (sig, stats) = session
            .sign(&mut rng, variant, ns, msg, &Sequential)
            .unwrap();
        assert!(stats.rounds > 0);
        assert!(
            session
                .expanded_public_key()
                .verify_raw(&union_unique(ns, msg), &sig)
        );
        assert!(
            !session
                .expanded_public_key()
                .verify_raw(&union_unique(ns, b"wrong"), &sig)
        );
    }

    #[test]
    fn mayo2_all_variants_passive_and_active() {
        for mode in [SecurityMode::Passive, SecurityMode::Active] {
            for variant in [
                ThresholdVariant::ExplicitStandard,
                ThresholdVariant::ExplicitDepthReduced,
                ThresholdVariant::Standard,
            ] {
                run_threshold_suite::<Mayo2>(5, 3, mode, variant);
            }
        }
    }

    #[test]
    fn mayo1_threshold_active_and_dkg() {
        let mut rng = test_rng();
        let (cpk, shares, dkg_stats) =
            dkg::<Mayo1, _, _>(&mut rng, 4, 3, SecurityMode::Active, &Sequential).unwrap();
        assert_eq!(cpk.len(), Mayo1::CPK_BYTES);
        assert!(dkg_stats.rounds >= 4);

        // Sign with two DIFFERENT 3-of-4 quorums and verify both signatures under the same MAYO-1 pk!
        let q1 = [shares[0].clone(), shares[1].clone(), shares[2].clone()];
        let q2 = [shares[0].clone(), shares[2].clone(), shares[3].clone()];
        for (idx, q) in [&q1, &q2].iter().enumerate() {
            let session = QuorumSession::<Mayo1>::new(&cpk, *q, &Sequential).unwrap();
            let (presig, _) = session
                .preprocess(&mut rng, ThresholdVariant::ExplicitStandard, &Sequential)
                .unwrap();
            let msg = format!("block-{idx}");
            let (sig, online_stats) = session
                .sign_online(&presig, b"ns", msg.as_bytes(), &Sequential)
                .unwrap();
            assert_eq!(online_stats.rounds, 1);
            assert!(
                session
                    .expanded_public_key()
                    .verify_raw(&union_unique(b"ns", msg.as_bytes()), &sig)
            );
        }
    }

    #[test]
    fn active_mode_detects_malicious_partial_signature() {
        let mut rng = test_rng();
        let (cpk, shares) = deal::<Mayo2, _>(&mut rng, 5, 3, SecurityMode::Active).unwrap();
        let session = QuorumSession::<Mayo2>::new(&cpk, &shares[..3], &Sequential).unwrap();
        let (presig, _) = session
            .preprocess(&mut rng, ThresholdVariant::ExplicitStandard, &Sequential)
            .unwrap();
        let mut partials: Vec<_> = (0..3)
            .map(|p| session.partial_sign(&presig, p, b"ns", b"msg"))
            .collect();
        // Malicious party 1 flips one nibble of its partial signature share
        partials[1].s_share[0] ^= 1;
        let res = session.combine_partial_signatures(&presig, &partials, &Sequential);
        assert!(matches!(res, Err(Error::MacCheckFailed)));
    }

    #[test]
    fn oblivious_threshold_verification() {
        let mut rng = test_rng();
        let (cpk, shares) = deal::<Mayo2, _>(&mut rng, 3, 2, SecurityMode::Active).unwrap();
        let session = QuorumSession::<Mayo2>::new(&cpk, &shares[..2], &Sequential).unwrap();
        let (sig, _) = session
            .sign(
                &mut rng,
                ThresholdVariant::ExplicitStandard,
                b"ns",
                b"secret-msg",
                &Sequential,
            )
            .unwrap();

        let mut s_plain = vec![0u8; Mayo2::KN];
        unpack_nibbles(&sig[..Mayo2::S_BYTES], &mut s_plain);
        let t_plain = derive_target_unpacked::<Mayo2>(
            &union_unique(b"ns", b"secret-msg"),
            &sig[Mayo2::S_BYTES..],
        );

        let shared_s = SharedMatrix::from_plaintext(
            &mut rng,
            &s_plain,
            Mayo2::K,
            Mayo2::N,
            2,
            session.delta_shares.as_deref(),
        );
        let shared_t = SharedMatrix::from_plaintext(
            &mut rng,
            &t_plain,
            Mayo2::M,
            1,
            2,
            session.delta_shares.as_deref(),
        );
        let (ok, _) = session
            .verify_oblivious(&mut rng, &shared_s, &shared_t, &Sequential)
            .unwrap();
        assert!(ok);

        // Flip 1 nibble in shared_t -> oblivious verification must reject
        let mut bad_t = shared_t;
        bad_t.shares[0][0] ^= 1;
        if let (Some(macs), Some(ds)) = (&mut bad_t.macs, &session.delta_shares) {
            macs[0][0] ^= ds[0].scale_gf16(1);
            macs[1][0] ^= ds[1].scale_gf16(1);
        }
        let (ok_bad, _) = session
            .verify_oblivious(&mut rng, &shared_s, &bad_t, &Sequential)
            .unwrap();
        assert!(!ok_bad);
    }

    #[test]
    fn mayo3_and_mayo5_threshold_sign() {
        run_threshold_suite::<Mayo3>(
            3,
            2,
            SecurityMode::Passive,
            ThresholdVariant::ExplicitStandard,
        );
        run_threshold_suite::<Mayo5>(
            3,
            2,
            SecurityMode::Passive,
            ThresholdVariant::ExplicitStandard,
        );
    }

    #[test]
    fn large_committee_over_gf256_shamir() {
        // n = 20 > 15 proves GF(256) Shamir sharing works smoothly beyond GF(16) size.
        run_threshold_suite::<Mayo2>(
            20,
            14,
            SecurityMode::Passive,
            ThresholdVariant::ExplicitStandard,
        );
    }
}
