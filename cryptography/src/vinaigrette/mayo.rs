//! Pure-Rust MAYO signature scheme accelerated with `commonware-simd` and `commonware-parallel`.
//!
//! Implements the homogeneous MAYO Round-2 specification (`MAYO_1`, `MAYO_2`, `MAYO_3`, `MAYO_5`)
//! targeted by the Vinaigrette threshold framework:
//! - Compact key generation, key expansion, constant-time signing, and verification.
//! - Pre-expanded public keys (`ExpandedPublicKey<P>`) that amortize AES-128-CTR expansion.
//! - Tiled SIMD + `Strategy`-parallel batch verification (`verify_batch`), which streams `P`
//!   through cache once per signature tile using a 16-entry register lookup table.
//! - Commonware `Signer`, `PrivateKey`, `Verifier`, `PublicKey`, `Signature`, and
//!   `BatchVerifier` implementations for `mayo1`, `mayo2`, `mayo3`, and `mayo5`.

use crate::{
    BatchEntry, BatchVerifier, Secret,
    vinaigrette::{
        aes::aes128_ctr_expand,
        field::gf16_mul_ct,
        params::{Mayo1, Mayo2, Mayo3, Mayo5, Params},
        simd_ops::{
            SIMD_SLACK_BYTES, eval_sps_batched, gf16_matmul_packed_ct, gf16_sample_solution_ct,
            mul_p1_by_matrix_ct, pack_nibbles, unpack_nibbles, xor_bytes_in_place,
        },
    },
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedArray, FixedSize, Read, ReadExt, Write};
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_parallel::Strategy;
use commonware_utils::{Array, Span, union_unique};
use core::{
    fmt::{Debug, Display, Formatter},
    hash::Hash,
    marker::PhantomData,
    ops::Deref,
};
use rand_core::CryptoRng;
use sha3::{
    Shake256,
    digest::{ExtendableOutput as _, Update as _, XofReader as _},
};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use zeroize::{Zeroize, Zeroizing};

/// Default signature tile width for same-key batched verification (keeps `ps_row` in L1d cache).
const VERIFY_BATCH_TILE: usize = 16;

/// Compute `SHAKE256(parts...)` into `out`.
pub(crate) fn shake256_into(parts: &[&[u8]], out: &mut [u8]) {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut reader = hasher.finalize_xof();
    reader.read(out);
}

/// Derive the MAYO target vector `t in GF(16)^m` (packed as `P::M_BYTES` bytes)
/// from a message and salt: `t = SHAKE256(SHAKE256(msg, digest_bytes) || salt, m_bytes)`.
pub(crate) fn derive_target_packed<P: Params>(msg: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut digest = vec![0u8; P::DIGEST_BYTES];
    shake256_into(&[msg], &mut digest);
    let mut t_packed = vec![0u8; P::M_BYTES];
    shake256_into(&[&digest, salt], &mut t_packed);
    t_packed
}

/// Derive the MAYO target vector `t in GF(16)^m` (unpacked nibbles) from a message and salt.
pub(crate) fn derive_target_unpacked<P: Params>(msg: &[u8], salt: &[u8]) -> Vec<u8> {
    let packed = derive_target_packed::<P>(msg, salt);
    let mut out = vec![0u8; P::M];
    unpack_nibbles(&packed, &mut out);
    out
}

/// Multiply a polynomial `poly in GF(16)^m` (unpacked, length `m`) by `z mod f(z)` in place.
///
/// `f(z) = z^m + c_3 z^3 + c_2 z^2 + c_1 z + c_0` where `f_tail = [c_0, c_1, c_2, c_3]`.
#[inline]
pub(crate) fn poly_mul_z_mod_f(poly: &mut [u8], f_tail: [u8; 4]) {
    let m = poly.len();
    let top = poly[m - 1] & 0x0f;
    for i in (1..m).rev() {
        poly[i] = poly[i - 1];
    }
    poly[0] = 0;
    for (tap_idx, &coeff) in f_tail.iter().enumerate() {
        if coeff != 0 {
            poly[tap_idx] ^= gf16_mul_ct(top, coeff);
        }
    }
}

/// Whipped evaluation `y = sum_{i<=j} E_{i,j} (Y[i,j] + (i!=j)*Y[j,i])` in `GF(16)^m`.
///
/// `y_mats` holds `k * k` packed `m`-vectors (`k * k * P::M_BYTES` bytes).
/// Uses Horner rule in `z mod f(z)` over the Round-2 whipping schedule.
pub(crate) fn whip_y_packed<P: Params>(y_mats: &[u8]) -> Vec<u8> {
    debug_assert_eq!(y_mats.len(), P::K * P::K * P::M_BYTES);
    let mut acc = vec![0u8; P::M];
    let mut tmp = vec![0u8; P::M];

    for i in (0..P::K).rev() {
        for j in i..P::K {
            poly_mul_z_mod_f(&mut acc, P::F_TAIL);
            let idx_ij = (i * P::K + j) * P::M_BYTES;
            unpack_nibbles(&y_mats[idx_ij..idx_ij + P::M_BYTES], &mut tmp);
            for e in 0..P::M {
                acc[e] ^= tmp[e];
            }
            if i != j {
                let idx_ji = (j * P::K + i) * P::M_BYTES;
                unpack_nibbles(&y_mats[idx_ji..idx_ji + P::M_BYTES], &mut tmp);
                for e in 0..P::M {
                    acc[e] ^= tmp[e];
                }
            }
        }
    }
    acc
}

/// Assemble the whipped linear system matrix `A in GF(16)^{m x (k*col_dim)}` from `k` blocks
/// `M_0, ..., M_{k-1}`, where each `M_r` has shape `col_dim` of packed `m`-vectors
/// (`m_blocks` has length `k * col_dim * P::M_BYTES`).
pub(crate) fn compute_whipped_a_packed<P: Params>(m_blocks: &[u8], col_dim: usize) -> Vec<u8> {
    let total_cols = P::K * col_dim;
    debug_assert_eq!(m_blocks.len(), total_cols * P::M_BYTES);
    let ext_rows = P::M + P::K_PAIRS;
    let mut a_ext = vec![0u8; ext_rows * total_cols];
    let mut tmp = vec![0u8; P::M];

    let mut ell = 0usize;
    for i in 0..P::K {
        for j in (i..P::K).rev() {
            for c in 0..col_dim {
                let src_off = (j * col_dim + c) * P::M_BYTES;
                unpack_nibbles(&m_blocks[src_off..src_off + P::M_BYTES], &mut tmp);
                let col = i * col_dim + c;
                for e in 0..P::M {
                    a_ext[(e + ell) * total_cols + col] ^= tmp[e];
                }
            }
            if i != j {
                for c in 0..col_dim {
                    let src_off = (i * col_dim + c) * P::M_BYTES;
                    unpack_nibbles(&m_blocks[src_off..src_off + P::M_BYTES], &mut tmp);
                    let col = j * col_dim + c;
                    for e in 0..P::M {
                        a_ext[(e + ell) * total_cols + col] ^= tmp[e];
                    }
                }
            }
            ell += 1;
        }
    }

    for row in (P::M..ext_rows).rev() {
        let shift = row - P::M;
        for (tap, &coeff) in P::F_TAIL.iter().enumerate() {
            if coeff != 0 {
                let dst_row = shift + tap;
                for col in 0..total_cols {
                    let v = a_ext[row * total_cols + col];
                    a_ext[dst_row * total_cols + col] ^= gf16_mul_ct(v, coeff);
                }
            }
        }
    }

    a_ext.truncate(P::M * total_cols);
    a_ext
}

/// Linear whipping map on unpacked `Gf128` MAC arrays matching `whip_y_packed`.
///
/// `y_macs` has shape `(k * k) x m` of `Gf128` (`y_macs[(i * k + j) * m + e]`).
/// Returns `m` elements of `Gf128`.
pub(crate) fn whip_y_macs<P: Params>(
    y_macs: &[crate::vinaigrette::field::Gf128],
) -> Vec<crate::vinaigrette::field::Gf128> {
    use crate::vinaigrette::field::Gf128;
    debug_assert_eq!(y_macs.len(), P::K * P::K * P::M);
    let mut acc = vec![Gf128::ZERO; P::M];
    for i in (0..P::K).rev() {
        for j in i..P::K {
            // Multiply acc by z mod f(z) in GF(2^128)[z]/(f(z))
            let top = acc[P::M - 1];
            for e in (1..P::M).rev() {
                acc[e] = acc[e - 1];
            }
            acc[0] = Gf128::ZERO;
            for (tap_idx, &coeff) in P::F_TAIL.iter().enumerate() {
                if coeff != 0 {
                    acc[tap_idx] ^= top.scale_gf16(coeff);
                }
            }
            let ij = (i * P::K + j) * P::M;
            for e in 0..P::M {
                acc[e] ^= y_macs[ij + e];
            }
            if i != j {
                let ji = (j * P::K + i) * P::M;
                for e in 0..P::M {
                    acc[e] ^= y_macs[ji + e];
                }
            }
        }
    }
    acc
}

/// Linear whipping map on `Gf128` MAC arrays matching `compute_whipped_a_packed`.
///
/// `m_macs` has shape `(k * col_dim) x m` of `Gf128` (`m_macs[(r * col_dim + c) * m + e]`).
/// Returns `m x (k * col_dim)` row-major `Gf128` matrix.
pub(crate) fn compute_whipped_a_macs<P: Params>(
    m_macs: &[crate::vinaigrette::field::Gf128],
    col_dim: usize,
) -> Vec<crate::vinaigrette::field::Gf128> {
    use crate::vinaigrette::field::Gf128;
    let total_cols = P::K * col_dim;
    debug_assert_eq!(m_macs.len(), total_cols * P::M);
    let ext_rows = P::M + P::K_PAIRS;
    let mut a_ext = vec![Gf128::ZERO; ext_rows * total_cols];

    let mut ell = 0usize;
    for i in 0..P::K {
        for j in (i..P::K).rev() {
            for c in 0..col_dim {
                let src_base = (j * col_dim + c) * P::M;
                let col = i * col_dim + c;
                for e in 0..P::M {
                    a_ext[(e + ell) * total_cols + col] ^= m_macs[src_base + e];
                }
            }
            if i != j {
                for c in 0..col_dim {
                    let src_base = (i * col_dim + c) * P::M;
                    let col = j * col_dim + c;
                    for e in 0..P::M {
                        a_ext[(e + ell) * total_cols + col] ^= m_macs[src_base + e];
                    }
                }
            }
            ell += 1;
        }
    }

    for row in (P::M..ext_rows).rev() {
        let shift = row - P::M;
        for (tap, &coeff) in P::F_TAIL.iter().enumerate() {
            if coeff != 0 {
                let dst_row = shift + tap;
                for col in 0..total_cols {
                    let v = a_ext[row * total_cols + col];
                    a_ext[dst_row * total_cols + col] ^= v.scale_gf16(coeff);
                }
            }
        }
    }

    a_ext.truncate(P::M * total_cols);
    a_ext
}

/// Pre-expanded MAYO public key holding `P1`, `P2`, and `P3` in SIMD-ready packed form.
#[derive(Clone)]
pub struct ExpandedPublicKey<P: Params> {
    pub(crate) p1: Vec<u8>,
    pub(crate) p2: Vec<u8>,
    pub(crate) p3: Vec<u8>,
    _marker: PhantomData<P>,
}

impl<P: Params> Debug for ExpandedPublicKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExpandedPublicKey")
            .field("params", &P::NAME)
            .field("epk_bytes", &P::EPK_BYTES)
            .finish()
    }
}

impl<P: Params> ExpandedPublicKey<P> {
    /// Expand a compact public key (`seed_pk || P3`, `P::CPK_BYTES` bytes).
    pub fn from_compact(cpk: &[u8]) -> Option<Self> {
        if cpk.len() != P::CPK_BYTES {
            return None;
        }
        let seed_pk: [u8; 16] = cpk[..16].try_into().ok()?;
        let mut p12 = vec![0u8; P::P1_BYTES + P::P2_BYTES];
        aes128_ctr_expand(&seed_pk, &mut p12);

        let mut p1 = Vec::with_capacity(P::P1_BYTES + SIMD_SLACK_BYTES);
        p1.extend_from_slice(&p12[..P::P1_BYTES]);
        p1.resize(P::P1_BYTES + SIMD_SLACK_BYTES, 0);

        let mut p2 = Vec::with_capacity(P::P2_BYTES + SIMD_SLACK_BYTES);
        p2.extend_from_slice(&p12[P::P1_BYTES..]);
        p2.resize(P::P2_BYTES + SIMD_SLACK_BYTES, 0);

        let mut p3 = Vec::with_capacity(P::P3_BYTES + SIMD_SLACK_BYTES);
        p3.extend_from_slice(&cpk[16..]);
        p3.resize(P::P3_BYTES + SIMD_SLACK_BYTES, 0);

        Some(Self {
            p1,
            p2,
            p3,
            _marker: PhantomData,
        })
    }

    /// Verify a raw MAYO signature (`P::SIG_BYTES` bytes) over `msg`.
    pub fn verify_raw(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != P::SIG_BYTES {
            return false;
        }
        let s_packed = &sig[..P::S_BYTES];
        let salt = &sig[P::S_BYTES..];

        let mut s_unpacked = vec![0u8; P::KN];
        unpack_nibbles(s_packed, &mut s_unpacked);

        let mut sps = vec![0u8; P::K * P::K * P::M_BYTES];
        eval_sps_batched(
            &self.p1,
            &self.p2,
            &self.p3,
            P::V,
            P::O,
            P::K,
            P::M_BYTES,
            &s_unpacked,
            1,
            &mut sps,
        );

        let y = whip_y_packed::<P>(&sps);
        let t = derive_target_unpacked::<P>(msg, salt);
        let mut diff = 0u8;
        for i in 0..P::M {
            diff |= y[i] ^ t[i];
        }
        diff == 0
    }

    /// Verify a batch of `(message, signature)` pairs under this expanded public key using
    /// tiled SIMD evaluation (`P * [S_1 | ... | S_tile]`) and `commonware-parallel` across tiles.
    ///
    /// Returns `false` if `entries` is empty or any signature is invalid.
    pub fn verify_batch_raw<'a, T, F>(
        &self,
        entries: &'a [T],
        project: F,
        strategy: &impl Strategy,
    ) -> bool
    where
        T: Sync,
        F: Fn(usize, &'a T) -> (&'a [u8], &'a [u8]) + Sync,
    {
        if entries.is_empty() {
            return false;
        }
        for (idx, item) in entries.iter().enumerate() {
            let (_, sig) = project(idx, item);
            if sig.len() != P::SIG_BYTES {
                return false;
            }
        }

        let tile_size = if entries.len() <= 32 {
            4
        } else if entries.len() <= 128 {
            8
        } else {
            VERIFY_BATCH_TILE
        };
        let num_tiles = entries.len().div_ceil(tile_size);
        let tile_indices: Vec<usize> = (0..num_tiles).collect();
        let results = strategy.map_collect_vec(&tile_indices, |&tile_idx| {
            let start = tile_idx * tile_size;
            let end = (start + tile_size).min(entries.len());
            let batch = end - start;

            let mut s_batch = vec![0u8; batch * P::KN];
            for (local_b, global_idx) in (start..end).enumerate() {
                let (_, sig) = project(global_idx, &entries[global_idx]);
                unpack_nibbles(
                    &sig[..P::S_BYTES],
                    &mut s_batch[local_b * P::KN..(local_b + 1) * P::KN],
                );
            }

            let mut sps_all = vec![0u8; batch * P::K * P::K * P::M_BYTES];
            eval_sps_batched(
                &self.p1,
                &self.p2,
                &self.p3,
                P::V,
                P::O,
                P::K,
                P::M_BYTES,
                &s_batch,
                batch,
                &mut sps_all,
            );

            let kk_bytes = P::K * P::K * P::M_BYTES;
            for (local_b, global_idx) in (start..end).enumerate() {
                let (msg, sig) = project(global_idx, &entries[global_idx]);
                let salt = &sig[P::S_BYTES..];
                let y = whip_y_packed::<P>(&sps_all[local_b * kk_bytes..(local_b + 1) * kk_bytes]);
                let t = derive_target_unpacked::<P>(msg, salt);
                let mut diff = 0u8;
                for i in 0..P::M {
                    diff |= y[i] ^ t[i];
                }
                if diff != 0 {
                    return false;
                }
            }
            true
        });

        results.into_iter().all(|ok| ok)
    }

    /// Verify a batch of `(namespace, message, signature)` pairs under this expanded public key.
    pub fn verify_batch_namespaced<'a, T, F>(
        &self,
        entries: &'a [T],
        project: F,
        strategy: &impl Strategy,
    ) -> bool
    where
        T: Sync,
        F: Fn(usize, &'a T) -> (&'a [u8], &'a [u8], &'a [u8]) + Sync,
    {
        if entries.is_empty() {
            return false;
        }
        let indices: Vec<usize> = (0..entries.len()).collect();
        let payloads: Vec<Vec<u8>> = strategy.map_collect_vec(&indices, |&idx| {
            let (ns, msg, _) = project(idx, &entries[idx]);
            union_unique(ns, msg)
        });
        let pairs: Vec<(&[u8], &[u8])> = payloads
            .iter()
            .enumerate()
            .map(|(idx, payload)| {
                let (_, _, sig) = project(idx, &entries[idx]);
                (payload.as_slice(), sig)
            })
            .collect();
        self.verify_batch_raw(&pairs, |_, &(msg, sig)| (msg, sig), strategy)
    }
}

/// Pre-expanded MAYO secret key (`seed_sk`, `O`, `P1`, `L = (P1 + P1^T) O + P2`).
#[derive(Clone)]
pub struct ExpandedSecretKey<P: Params> {
    seed_sk: Vec<u8>,
    o_unpacked: Vec<u8>,
    p1: Vec<u8>,
    l_mat: Vec<u8>,
    _marker: PhantomData<P>,
}

impl<P: Params> Drop for ExpandedSecretKey<P> {
    fn drop(&mut self) {
        self.seed_sk.zeroize();
        self.o_unpacked.zeroize();
        self.p1.zeroize();
        self.l_mat.zeroize();
    }
}

impl<P: Params> ExpandedSecretKey<P> {
    /// Expand a compact secret key (`seed_sk`, `P::SK_SEED_BYTES` bytes).
    pub fn from_seed(seed_sk: &[u8]) -> Self {
        debug_assert_eq!(seed_sk.len(), P::SK_SEED_BYTES);
        let mut derived = Zeroizing::new(vec![0u8; P::PK_SEED_BYTES + P::O_BYTES]);
        shake256_into(&[seed_sk], &mut derived);
        let seed_pk: [u8; 16] = derived[..16].try_into().expect("16-byte pk seed");
        let mut o_unpacked = vec![0u8; P::V * P::O];
        unpack_nibbles(&derived[16..], &mut o_unpacked);

        let mut p12 = vec![0u8; P::P1_BYTES + P::P2_BYTES];
        aes128_ctr_expand(&seed_pk, &mut p12);

        let mut p1 = Vec::with_capacity(P::P1_BYTES + SIMD_SLACK_BYTES);
        p1.extend_from_slice(&p12[..P::P1_BYTES]);
        p1.resize(P::P1_BYTES + SIMD_SLACK_BYTES, 0);

        let mut l_mat = p12[P::P1_BYTES..].to_vec();
        mul_p1_by_matrix_ct(&p1, P::V, P::M_BYTES, &o_unpacked, P::O, true, &mut l_mat);

        Self {
            seed_sk: seed_sk.to_vec(),
            o_unpacked,
            p1,
            l_mat,
            _marker: PhantomData,
        }
    }

    /// Sign a raw message `msg` with optional randomization `r_opt` (defaults to zero for deterministic signing).
    pub fn sign_raw(&self, msg: &[u8], r_opt: Option<&[u8]>) -> Vec<u8> {
        let mut m_digest = vec![0u8; P::DIGEST_BYTES];
        shake256_into(&[msg], &mut m_digest);

        let zero_r = vec![0u8; P::SALT_BYTES];
        let r_bytes = r_opt.unwrap_or(&zero_r);
        let mut salt = vec![0u8; P::SALT_BYTES];
        shake256_into(&[&m_digest, r_bytes, &self.seed_sk], &mut salt);

        let mut t_packed = vec![0u8; P::M_BYTES];
        shake256_into(&[&m_digest, &salt], &mut t_packed);
        let mut t_unpacked = vec![0u8; P::M];
        unpack_nibbles(&t_packed, &mut t_unpacked);

        let mut v_buf = Zeroizing::new(vec![0u8; P::K * P::V_BYTES + P::R_BYTES]);
        let mut v_mat = Zeroizing::new(vec![0u8; P::K * P::V]);
        let mut v_t = Zeroizing::new(vec![0u8; P::V * P::K]);
        let mut r_vec = Zeroizing::new(vec![0u8; P::KO]);
        let mut x_sol = Zeroizing::new(vec![0u8; P::KO]);

        let mut m_mat = Zeroizing::new(vec![0u8; P::K * P::O * P::M_BYTES]);
        let mut p1_vt = Zeroizing::new(vec![0u8; P::V * P::K * P::M_BYTES]);
        let mut vpv = Zeroizing::new(vec![0u8; P::K * P::K * P::M_BYTES]);

        let mut found = false;
        for ctr in 0u8..=255 {
            let ctr_slice = [ctr];
            shake256_into(&[&m_digest, &salt, &self.seed_sk, &ctr_slice], &mut v_buf);
            for i in 0..P::K {
                unpack_nibbles(
                    &v_buf[i * P::V_BYTES..(i + 1) * P::V_BYTES],
                    &mut v_mat[i * P::V..(i + 1) * P::V],
                );
            }
            for i in 0..P::K {
                for j in 0..P::V {
                    v_t[j * P::K + i] = v_mat[i * P::V + j];
                }
            }

            m_mat.fill(0);
            gf16_matmul_packed_ct(
                &v_mat,
                P::K,
                P::V,
                &self.l_mat,
                P::O * P::M_BYTES,
                &mut m_mat,
            );

            p1_vt.fill(0);
            mul_p1_by_matrix_ct(&self.p1, P::V, P::M_BYTES, &v_t, P::K, false, &mut p1_vt);
            vpv.fill(0);
            gf16_matmul_packed_ct(&v_mat, P::K, P::V, &p1_vt, P::K * P::M_BYTES, &mut vpv);

            let mut y = whip_y_packed::<P>(&vpv);
            for e in 0..P::M {
                y[e] ^= t_unpacked[e];
            }
            let mut a_mat = compute_whipped_a_packed::<P>(&m_mat, P::O);
            unpack_nibbles(&v_buf[P::K * P::V_BYTES..], &mut r_vec);

            if gf16_sample_solution_ct(&mut a_mat, P::M, P::KO, &mut y, &r_vec, &mut x_sol) {
                found = true;
                break;
            }
        }
        assert!(
            found,
            "MAYO signing failed to find full-rank system in 256 retries"
        );

        let mut s_unpacked = vec![0u8; P::KN];
        for i in 0..P::K {
            let v_row = &v_mat[i * P::V..(i + 1) * P::V];
            let x_row = &x_sol[i * P::O..(i + 1) * P::O];
            let s_row = &mut s_unpacked[i * P::N..(i + 1) * P::N];
            for row in 0..P::V {
                let mut acc = v_row[row];
                let o_row = &self.o_unpacked[row * P::O..(row + 1) * P::O];
                for col in 0..P::O {
                    acc ^= gf16_mul_ct(o_row[col], x_row[col]);
                }
                s_row[row] = acc;
            }
            s_row[P::V..P::N].copy_from_slice(x_row);
        }

        let mut sig = vec![0u8; P::SIG_BYTES];
        pack_nibbles(&s_unpacked, &mut sig[..P::S_BYTES]);
        sig[P::S_BYTES..].copy_from_slice(&salt);
        sig
    }
}

/// Derive the compact MAYO public key (`seed_pk || P3`, `P::CPK_BYTES` bytes) from `seed_sk`.
pub fn compact_public_key_from_seed<P: Params>(seed_sk: &[u8]) -> Vec<u8> {
    debug_assert_eq!(seed_sk.len(), P::SK_SEED_BYTES);
    let mut derived = Zeroizing::new(vec![0u8; P::PK_SEED_BYTES + P::O_BYTES]);
    shake256_into(&[seed_sk], &mut derived);
    let seed_pk: [u8; 16] = derived[..16].try_into().expect("16-byte pk seed");

    let mut o_unpacked = Zeroizing::new(vec![0u8; P::V * P::O]);
    unpack_nibbles(&derived[16..], &mut o_unpacked);

    let mut p12 = vec![0u8; P::P1_BYTES + P::P2_BYTES];
    aes128_ctr_expand(&seed_pk, &mut p12);

    let mut p1 = Vec::with_capacity(P::P1_BYTES + SIMD_SLACK_BYTES);
    p1.extend_from_slice(&p12[..P::P1_BYTES]);
    p1.resize(P::P1_BYTES + SIMD_SLACK_BYTES, 0);

    let mut t_mat = Zeroizing::new(p12[P::P1_BYTES..].to_vec());
    mul_p1_by_matrix_ct(&p1, P::V, P::M_BYTES, &o_unpacked, P::O, false, &mut t_mat);

    let mut o_t = Zeroizing::new(vec![0u8; P::O * P::V]);
    for r in 0..P::V {
        for c in 0..P::O {
            o_t[c * P::V + r] = o_unpacked[r * P::O + c];
        }
    }
    let mut q_mat = Zeroizing::new(vec![0u8; P::O * P::O * P::M_BYTES]);
    gf16_matmul_packed_ct(&o_t, P::O, P::V, &t_mat, P::O * P::M_BYTES, &mut q_mat);

    let mut cpk = vec![0u8; P::CPK_BYTES];
    cpk[..16].copy_from_slice(&seed_pk);
    let mut p3_idx = 0usize;
    for r in 0..P::O {
        for c in r..P::O {
            let dst = &mut cpk[16 + p3_idx * P::M_BYTES..16 + (p3_idx + 1) * P::M_BYTES];
            let q_rc = &q_mat[(r * P::O + c) * P::M_BYTES..(r * P::O + c + 1) * P::M_BYTES];
            dst.copy_from_slice(q_rc);
            if r != c {
                let q_cr = &q_mat[(c * P::O + r) * P::M_BYTES..(c * P::O + r + 1) * P::M_BYTES];
                xor_bytes_in_place(dst, q_cr);
            }
            p3_idx += 1;
        }
    }
    cpk
}

/// Compute `P3 = Upper(O^T * (P1 * O + P2))` given `seed_pk` and `O` (used by dealer & tests).
pub(crate) fn compact_public_key_from_o<P: Params>(
    seed_pk: &[u8; 16],
    o_unpacked: &[u8],
) -> Vec<u8> {
    debug_assert_eq!(o_unpacked.len(), P::V * P::O);
    let mut p12 = vec![0u8; P::P1_BYTES + P::P2_BYTES];
    aes128_ctr_expand(seed_pk, &mut p12);

    let mut p1 = Vec::with_capacity(P::P1_BYTES + SIMD_SLACK_BYTES);
    p1.extend_from_slice(&p12[..P::P1_BYTES]);
    p1.resize(P::P1_BYTES + SIMD_SLACK_BYTES, 0);

    let mut t_mat = Zeroizing::new(p12[P::P1_BYTES..].to_vec());
    mul_p1_by_matrix_ct(&p1, P::V, P::M_BYTES, o_unpacked, P::O, false, &mut t_mat);

    let mut o_t = Zeroizing::new(vec![0u8; P::O * P::V]);
    for r in 0..P::V {
        for c in 0..P::O {
            o_t[c * P::V + r] = o_unpacked[r * P::O + c];
        }
    }
    let mut q_mat = Zeroizing::new(vec![0u8; P::O * P::O * P::M_BYTES]);
    gf16_matmul_packed_ct(&o_t, P::O, P::V, &t_mat, P::O * P::M_BYTES, &mut q_mat);

    let mut cpk = vec![0u8; P::CPK_BYTES];
    cpk[..16].copy_from_slice(seed_pk);
    let mut p3_idx = 0usize;
    for r in 0..P::O {
        for c in r..P::O {
            let dst = &mut cpk[16 + p3_idx * P::M_BYTES..16 + (p3_idx + 1) * P::M_BYTES];
            let q_rc = &q_mat[(r * P::O + c) * P::M_BYTES..(r * P::O + c + 1) * P::M_BYTES];
            dst.copy_from_slice(q_rc);
            if r != c {
                let q_cr = &q_mat[(c * P::O + r) * P::M_BYTES..(c * P::O + r + 1) * P::M_BYTES];
                xor_bytes_in_place(dst, q_cr);
            }
            p3_idx += 1;
        }
    }
    cpk
}

macro_rules! define_mayo_scheme {
    ($mod_name:ident, $param:ty, $doc_name:literal) => {
        #[doc = concat!($doc_name, " signature scheme types implementing Commonware cryptography traits.")]
        pub mod $mod_name {
            use super::*;

            /// Parameter set marker type.
            pub type ParameterSet = $param;

            /// Compact secret key size in bytes.
            pub const PRIVATE_KEY_LENGTH: usize = <$param as Params>::SK_SEED_BYTES;
            /// Compact public key size in bytes.
            pub const PUBLIC_KEY_LENGTH: usize = <$param as Params>::CPK_BYTES;
            /// Signature size in bytes.
            pub const SIGNATURE_LENGTH: usize = <$param as Params>::SIG_BYTES;

            /// Compact MAYO private key (`seed_sk`).
            #[derive(Clone, Debug)]
            pub struct PrivateKey {
                seed: Secret<[u8; PRIVATE_KEY_LENGTH]>,
            }

            impl PartialEq for PrivateKey {
                fn eq(&self, other: &Self) -> bool {
                    self.seed == other.seed
                }
            }

            impl Eq for PrivateKey {}

            impl PrivateKey {
                /// Expand this compact secret key for fast repeated signing.
                pub fn expand(&self) -> ExpandedSecretKey<$param> {
                    self.seed
                        .expose(|seed| ExpandedSecretKey::<$param>::from_seed(seed))
                }

                /// Sign a raw message without namespace prefixing.
                pub fn sign_raw(&self, msg: &[u8]) -> Signature {
                    let expanded = self.expand();
                    let raw = expanded.sign_raw(msg, None);
                    let arr: [u8; SIGNATURE_LENGTH] = raw.try_into().expect("exact sig length");
                    Signature(arr)
                }
            }

            impl Random for PrivateKey {
                fn random(mut rng: impl CryptoRng) -> Self {
                    let mut seed = Zeroizing::new([0u8; PRIVATE_KEY_LENGTH]);
                    rng.fill_bytes(seed.as_mut());
                    Self {
                        seed: Secret::new(*seed),
                    }
                }
            }

            impl Write for PrivateKey {
                fn write(&self, buf: &mut impl BufMut) {
                    self.seed.expose(|s| s.write(buf));
                }
            }

            impl Read for PrivateKey {
                type Cfg = ();

                fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
                    let raw = Zeroizing::new(<[u8; PRIVATE_KEY_LENGTH]>::read(buf)?);
                    Ok(Self {
                        seed: Secret::new(*raw),
                    })
                }
            }

            impl FixedSize for PrivateKey {
                const SIZE: usize = PRIVATE_KEY_LENGTH;
            }

            impl Display for PrivateKey {
                fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                    write!(f, "{:?}", self)
                }
            }

            impl crate::PrivateKey for PrivateKey {}

            impl crate::Signer for PrivateKey {
                type Signature = Signature;
                type PublicKey = PublicKey;

                fn public_key(&self) -> Self::PublicKey {
                    let cpk = self
                        .seed
                        .expose(|seed| compact_public_key_from_seed::<$param>(seed));
                    let arr: [u8; PUBLIC_KEY_LENGTH] = cpk.try_into().expect("exact cpk length");
                    PublicKey(arr)
                }

                fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
                    let payload = union_unique(namespace, msg);
                    self.sign_raw(&payload)
                }
            }

            /// Compact MAYO public key (`seed_pk || P3`).
            #[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, FixedArray)]
            #[fixed_array(infallible)]
            pub struct PublicKey(pub [u8; PUBLIC_KEY_LENGTH]);

            impl Write for PublicKey {
                fn write(&self, buf: &mut impl BufMut) {
                    self.0.write(buf);
                }
            }

            impl Read for PublicKey {
                type Cfg = ();

                fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
                    let raw = <[u8; Self::SIZE]>::read(buf)?;
                    Ok(Self(raw))
                }
            }

            impl FixedSize for PublicKey {
                const SIZE: usize = PUBLIC_KEY_LENGTH;
            }

            impl Span for PublicKey {}

            impl Array for PublicKey {}

            impl AsRef<[u8]> for PublicKey {
                fn as_ref(&self) -> &[u8] {
                    &self.0
                }
            }

            impl Deref for PublicKey {
                type Target = [u8];

                fn deref(&self) -> &[u8] {
                    &self.0
                }
            }

            impl Debug for PublicKey {
                fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                    write!(f, "{}", Hex(&self.0))
                }
            }

            impl Display for PublicKey {
                fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                    write!(f, "{}", Hex(&self.0))
                }
            }

            impl PublicKey {
                /// Construct from raw compact public key bytes.
                pub const fn from_bytes(bytes: [u8; PUBLIC_KEY_LENGTH]) -> Self {
                    Self(bytes)
                }

                /// Expand this compact public key once for fast repeated or batched verification.
                pub fn expand(&self) -> ExpandedPublicKey<$param> {
                    ExpandedPublicKey::<$param>::from_compact(&self.0)
                        .expect("PublicKey always has exact CPK_BYTES length")
                }

                /// Verify a raw message without namespace prefixing.
                pub fn verify_raw(&self, msg: &[u8], sig: &Signature) -> bool {
                    self.expand().verify_raw(msg, &sig.0)
                }
            }

            impl crate::Verifier for PublicKey {
                type Signature = Signature;

                fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
                    let payload = union_unique(namespace, msg);
                    self.verify_raw(&payload, sig)
                }
            }

            impl crate::PublicKey for PublicKey {}

            impl BatchVerifier for PublicKey {
                fn verify_batch<'a, R, T, F>(
                    _rng: &mut R,
                    items: &'a [T],
                    project: F,
                    strategy: &impl Strategy,
                ) -> bool
                where
                    R: CryptoRng,
                    T: Sync,
                    F: Fn(usize, &'a T) -> BatchEntry<'a, Self> + Sync,
                {
                    if items.is_empty() {
                        return false;
                    }

                    let first_pk = project(0, &items[0]).public_key;
                    let same_pk = items
                        .iter()
                        .enumerate()
                        .skip(1)
                        .all(|(idx, item)| project(idx, item).public_key == first_pk);

                    if same_pk {
                        let epk = first_pk.expand();
                        return epk.verify_batch_namespaced(
                            items,
                            |idx, item| {
                                let e = project(idx, item);
                                (e.namespace, e.message, &e.signature.0)
                            },
                            strategy,
                        );
                    }

                    let mut groups: Vec<(&PublicKey, Vec<usize>)> = Vec::new();
                    for (idx, item) in items.iter().enumerate() {
                        let pk = project(idx, item).public_key;
                        if let Some((_, indices)) = groups.iter_mut().find(|(k, _)| *k == pk) {
                            indices.push(idx);
                        } else {
                            groups.push((pk, vec![idx]));
                        }
                    }

                    if groups.len() == items.len() {
                        let indices: Vec<usize> = (0..items.len()).collect();
                        let results = strategy.map_collect_vec(&indices, |&idx| {
                            let e = project(idx, &items[idx]);
                            <PublicKey as crate::Verifier>::verify(
                                e.public_key,
                                e.namespace,
                                e.message,
                                e.signature,
                            )
                        });
                        return results.into_iter().all(|ok| ok);
                    }

                    for (pk, indices) in groups {
                        let epk = pk.expand();
                        let ok = epk.verify_batch_namespaced(
                            &indices,
                            |_, &orig_idx| {
                                let e = project(orig_idx, &items[orig_idx]);
                                (e.namespace, e.message, &e.signature.0)
                            },
                            strategy,
                        );
                        if !ok {
                            return false;
                        }
                    }
                    true
                }
            }

            /// MAYO signature (`Encode_vec(s) || salt`).
            #[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, FixedArray)]
            #[fixed_array(infallible)]
            pub struct Signature(pub [u8; SIGNATURE_LENGTH]);

            impl Write for Signature {
                fn write(&self, buf: &mut impl BufMut) {
                    self.0.write(buf);
                }
            }

            impl Read for Signature {
                type Cfg = ();

                fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
                    let raw = <[u8; Self::SIZE]>::read(buf)?;
                    Ok(Self(raw))
                }
            }

            impl FixedSize for Signature {
                const SIZE: usize = SIGNATURE_LENGTH;
            }

            impl Span for Signature {}

            impl Array for Signature {}

            impl AsRef<[u8]> for Signature {
                fn as_ref(&self) -> &[u8] {
                    &self.0
                }
            }

            impl Deref for Signature {
                type Target = [u8];

                fn deref(&self) -> &[u8] {
                    &self.0
                }
            }

            impl Debug for Signature {
                fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                    write!(f, "{}", Hex(&self.0))
                }
            }

            impl Display for Signature {
                fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                    write!(f, "{}", Hex(&self.0))
                }
            }

            impl Signature {
                /// Construct from raw signature bytes.
                pub const fn from_bytes(bytes: [u8; SIGNATURE_LENGTH]) -> Self {
                    Self(bytes)
                }

                /// Return the salt slice.
                pub fn salt(&self) -> &[u8] {
                    &self.0[<$param as Params>::S_BYTES..]
                }
            }

            impl crate::Signature for Signature {}
        }
    };
}

define_mayo_scheme!(mayo1, Mayo1, "MAYO-1");
define_mayo_scheme!(mayo2, Mayo2, "MAYO-2");
define_mayo_scheme!(mayo3, Mayo3, "MAYO-3");
define_mayo_scheme!(mayo5, Mayo5, "MAYO-5");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Verifier as _;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;

    fn test_roundtrip_scheme<C: crate::PrivateKey>()
    where
        C::PublicKey: BatchVerifier,
    {
        let mut rng = test_rng();
        let sk = C::random(&mut rng);
        let pk = sk.public_key();
        let ns = b"test_vinaigrette_mayo";
        let msg = b"hello post-quantum world";
        let sig = sk.sign(ns, msg);
        assert!(pk.verify(ns, msg, &sig));
        assert!(!pk.verify(b"wrong_ns", msg, &sig));
        assert!(!pk.verify(ns, b"wrong_msg", &sig));
        // Codec round-trip for PrivateKey, PublicKey, and Signature
        let pk_bytes = commonware_codec::Encode::encode(&pk);
        let pk_dec = <C::PublicKey as commonware_codec::DecodeExt<()>>::decode(pk_bytes).unwrap();
        assert_eq!(pk, pk_dec);
        let sig_bytes = commonware_codec::Encode::encode(&sig);
        let sig_dec = <C::Signature as commonware_codec::DecodeExt<()>>::decode(sig_bytes).unwrap();
        assert_eq!(sig, sig_dec);

        let msgs: Vec<Vec<u8>> = (0..5).map(|i| vec![i as u8; 32]).collect();
        let sigs: Vec<_> = msgs.iter().map(|m| sk.sign(ns, m)).collect();
        let entries: Vec<_> = msgs.iter().zip(sigs.iter()).collect();
        assert!(C::PublicKey::verify_batch(
            &mut rng,
            &entries,
            |_, (m, s)| BatchEntry {
                namespace: ns,
                message: m,
                public_key: &pk,
                signature: s,
            },
            &Sequential,
        ));

        let bad_sig = sk.sign(b"other", &msgs[0]);
        let bad_entries: Vec<_> = msgs
            .iter()
            .enumerate()
            .map(|(i, m)| (m.as_slice(), if i == 2 { &bad_sig } else { &sigs[i] }))
            .collect();
        assert!(!C::PublicKey::verify_batch(
            &mut rng,
            &bad_entries,
            |_, (m, s)| BatchEntry {
                namespace: ns,
                message: m,
                public_key: &pk,
                signature: s,
            },
            &Sequential,
        ));
    }

    #[test]
    fn mayo1_sign_verify_and_batch() {
        test_roundtrip_scheme::<mayo1::PrivateKey>();
    }

    #[test]
    fn mayo2_sign_verify_and_batch() {
        test_roundtrip_scheme::<mayo2::PrivateKey>();
    }

    #[test]
    fn mayo3_sign_verify_and_batch() {
        test_roundtrip_scheme::<mayo3::PrivateKey>();
    }

    #[test]
    fn mayo5_sign_verify_and_batch() {
        test_roundtrip_scheme::<mayo5::PrivateKey>();
    }
}
