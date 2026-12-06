//! Pure sans-I/O 4-step Direct King-DN presignature MPC arithmetic for Classic UOV
//! Vinaigrette.
//!
//! Mirrors the sans-I/O design of [`super::dkg`]: holds all cryptographic GF(256) matrix
//! algebra, double-sharing degree-reduction steps, `T_b` inversion, column-major `M_sig`
//! assembly, local `OptimisticNoMac` finalization, and SIMD-vectorized zero-triple BDOZ
//! per-verifier MAC delivery with zero networking or runtime dependencies (`no_std`-compatible).
//!
//! Networked P2P drivers in `commonware-consensus` (`simplex::scheme::vinaigrette::mpc`)
//! orchestrate message transport, active RLC audits, and disputes around these pure step
//! functions.

use super::{
    distributed::{DistributedKeyShare, eval_point},
    field::Gf256,
    params::Params,
    simd_ops::{
        gf256_invert_square, gf256_matmul, uov_vinegar_quad_eval, uov_vinegar_times_l,
        xor_bytes_in_place,
    },
    threshold::ShamirPresignatureShare,
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use core::marker::PhantomData;
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use zeroize::Zeroize;

/// Byte sizes of per-slot MPC buffers for parameter set `P`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresignSizes {
    /// Random mask tuple `(v_b, R_b, S_b)`: `V + M*M + O*O` bytes.
    pub mask_slot_len: usize,
    /// Step 1 triple `(y_b, A_b, S'_b)`: `M + M*O + V*O` bytes.
    pub s1_slot_len: usize,
    /// Step 2 packed matrix `[RA_b | h_b]`: `M * (O + 1)` bytes.
    pub s2_slot_len: usize,
    /// Presignature matrix `M_sig` (column-major `(M + 1) x N`): `(M + 1) * N` bytes.
    pub m_sig_len: usize,
    /// Step 3 public matrix `T_b`: `O * O` bytes.
    pub t_zero_len: usize,
}

impl PresignSizes {
    /// Returns the exact per-slot byte sizes for parameter set `P`.
    pub const fn for_params<P: Params>() -> Self {
        Self {
            mask_slot_len: P::V + P::M * P::M + P::O * P::O,
            s1_slot_len: P::M + P::M * P::O + P::V * P::O,
            s2_slot_len: P::M * (P::O + 1),
            m_sig_len: (P::M + 1) * P::N,
            t_zero_len: P::O * P::O,
        }
    }
}

/// Sans-I/O Direct King-DN presignature MPC step kernels for parameter set `P`.
pub struct PresignCore<P: Params> {
    _marker: PhantomData<P>,
}

impl<P: Params> PresignCore<P> {
    /// **Step 1 (local degree-`2f`)**: computes
    /// `[y_b = v_b^T P1 v_b || A_b = v_b^T L || S'_b = O * S_b] ^ dbl_hi[b][..s1_slot_len]`
    /// across `try_b` slots for Direct King-DN opening.
    pub fn step1_local_2f(
        key_share: &DistributedKeyShare<P>,
        masks: &[Vec<u8>],
        dbl_hi: &[Vec<u8>],
        try_b: usize,
    ) -> Vec<u8> {
        let sizes = PresignSizes::for_params::<P>();
        let mut out = Vec::with_capacity(try_b * sizes.s1_slot_len);
        for b in 0..try_b {
            let v_b = &masks[b][..P::V];
            let s_b = &masks[b][P::V + P::M * P::M..];
            let mut y_2f = uov_vinegar_quad_eval(key_share.epk.p1_bytes(), P::V, P::M, v_b);
            let mut a_2f = uov_vinegar_times_l(v_b, &key_share.l_share, P::V, P::O, P::M);
            let mut sp_2f = gf256_matmul(&key_share.o_share, P::V, P::O, s_b, P::O);
            let start = out.len();
            out.extend_from_slice(&y_2f);
            out.extend_from_slice(&a_2f);
            out.extend_from_slice(&sp_2f);
            y_2f.zeroize();
            a_2f.zeroize();
            sp_2f.zeroize();
            xor_bytes_in_place(
                &mut out[start..start + sizes.s1_slot_len],
                &dbl_hi[b][..sizes.s1_slot_len],
            );
        }
        out
    }

    /// **Step 1 (degree reduction)**: subtracts `dbl_lo[..s1_slot_len]` from the opened
    /// `s1_opened` to recover degree-`f` shares of `(y_b, A_b, S'_b)`.
    pub fn step1_extract_deg_f(s1_opened: &[u8], dbl_lo: &[Vec<u8>], try_b: usize) -> Vec<u8> {
        let s1_len = PresignSizes::for_params::<P>().s1_slot_len;
        let mut s1_deg_f = vec![0u8; try_b * s1_len];
        for (b, dbl) in dbl_lo.iter().enumerate().take(try_b) {
            let off = b * s1_len;
            s1_deg_f[off..off + s1_len].copy_from_slice(&s1_opened[off..off + s1_len]);
            xor_bytes_in_place(&mut s1_deg_f[off..off + s1_len], &dbl[..s1_len]);
        }
        s1_deg_f
    }

    /// **Step 2 (local degree-`2f`)**: computes `[RA_b | h_b] = R_b * [A_b | y_b] ^ dbl_hi`
    /// across `try_b` slots for Direct King-DN opening.
    pub fn step2_local_2f(
        masks: &[Vec<u8>],
        s1_deg_f: &[u8],
        dbl_hi: &[Vec<u8>],
        try_b: usize,
    ) -> Vec<u8> {
        let sizes = PresignSizes::for_params::<P>();
        let mut out = Vec::with_capacity(try_b * sizes.s2_slot_len);
        for b in 0..try_b {
            let r_b = &masks[b][P::V..P::V + P::M * P::M];
            let off1 = b * sizes.s1_slot_len;
            let y_f = &s1_deg_f[off1..off1 + P::M];
            let a_f = &s1_deg_f[off1 + P::M..off1 + P::M + P::M * P::O];
            let mut ay = vec![0u8; P::M * (P::O + 1)];
            for row in 0..P::M {
                ay[row * (P::O + 1)..row * (P::O + 1) + P::O]
                    .copy_from_slice(&a_f[row * P::O..(row + 1) * P::O]);
                ay[row * (P::O + 1) + P::O] = y_f[row];
            }
            let mut rah_2f = gf256_matmul(r_b, P::M, P::M, &ay, P::O + 1);
            ay.zeroize();
            xor_bytes_in_place(
                &mut rah_2f,
                &dbl_hi[b][sizes.s1_slot_len..sizes.s1_slot_len + sizes.s2_slot_len],
            );
            out.extend_from_slice(&rah_2f);
            rah_2f.zeroize();
        }
        out
    }

    /// **Step 2 (degree reduction)**: subtracts `dbl_lo` from `s2_opened` to recover degree-`f`
    /// shares of `[RA_b | h_b]`.
    pub fn step2_extract_deg_f(s2_opened: &[u8], dbl_lo: &[Vec<u8>], try_b: usize) -> Vec<u8> {
        let sizes = PresignSizes::for_params::<P>();
        let mut s2_deg_f = vec![0u8; try_b * sizes.s2_slot_len];
        for (b, dbl) in dbl_lo.iter().enumerate().take(try_b) {
            let off = b * sizes.s2_slot_len;
            s2_deg_f[off..off + sizes.s2_slot_len]
                .copy_from_slice(&s2_opened[off..off + sizes.s2_slot_len]);
            xor_bytes_in_place(
                &mut s2_deg_f[off..off + sizes.s2_slot_len],
                &dbl[sizes.s1_slot_len..sizes.s1_slot_len + sizes.s2_slot_len],
            );
        }
        s2_deg_f
    }

    /// Extracts the `h_b` column shares from `s2_deg_f` across `try_b` slots.
    pub fn extract_h_shares(s2_deg_f: &[u8], try_b: usize) -> Vec<Vec<u8>> {
        let s2_len = PresignSizes::for_params::<P>().s2_slot_len;
        let mut h_shares = Vec::with_capacity(try_b);
        for b in 0..try_b {
            let rah_f = &s2_deg_f[b * s2_len..(b + 1) * s2_len];
            let mut h_f = vec![0u8; P::M];
            for row in 0..P::M {
                h_f[row] = rah_f[row * (P::O + 1) + P::O];
            }
            h_shares.push(h_f);
        }
        h_shares
    }

    /// **Step 3 (local degree-`2f`)**: computes `T_b = RA_b * S_b ^ zeros_2f[b]` (no double
    /// sharing required) and returns `(s3_local_2f, h_shares)`.
    pub fn step3_local_2f(
        masks: &[Vec<u8>],
        s2_deg_f: &[u8],
        zeros_2f: &[Vec<u8>],
        try_b: usize,
    ) -> (Vec<u8>, Vec<Vec<u8>>) {
        let sizes = PresignSizes::for_params::<P>();
        let mut s3_local_2f = Vec::with_capacity(try_b * sizes.t_zero_len);
        let mut h_shares = Vec::with_capacity(try_b);
        for b in 0..try_b {
            let s_b = &masks[b][P::V + P::M * P::M..];
            let off2 = b * sizes.s2_slot_len;
            let rah_f = &s2_deg_f[off2..off2 + sizes.s2_slot_len];
            let mut ra_f = vec![0u8; P::M * P::O];
            let mut h_f = vec![0u8; P::M];
            for row in 0..P::M {
                ra_f[row * P::O..(row + 1) * P::O]
                    .copy_from_slice(&rah_f[row * (P::O + 1)..row * (P::O + 1) + P::O]);
                h_f[row] = rah_f[row * (P::O + 1) + P::O];
            }
            let mut t_2f = gf256_matmul(&ra_f, P::M, P::O, s_b, P::O);
            ra_f.zeroize();
            xor_bytes_in_place(&mut t_2f, &zeros_2f[b][..sizes.t_zero_len]);
            s3_local_2f.extend_from_slice(&t_2f);
            t_2f.zeroize();
            h_shares.push(h_f);
        }
        (s3_local_2f, h_shares)
    }

    /// **Step 3 (public inversion + local `M_sig` factor product)**: publicly inverts up to
    /// `remaining_slots` non-singular `T_b` matrices from `s3_opened`, then builds each valid
    /// slot's local degree-`2f` column-major `M_sig` matrix `(M + 1) x N`.
    ///
    /// Returns `(valid_slot_indices, m_sig_local_cm)`.
    pub fn step3_invert_and_build_m_sig(
        s3_opened: &[u8],
        remaining_slots: usize,
        try_b: usize,
        s1_deg_f: &[u8],
        h_shares: &[Vec<u8>],
        masks: &[Vec<u8>],
    ) -> (Vec<usize>, Vec<Vec<u8>>) {
        let sizes = PresignSizes::for_params::<P>();
        let mut valid_slots = Vec::with_capacity(remaining_slots.min(try_b));
        let mut m_sig_local_cm = Vec::with_capacity(remaining_slots.min(try_b));

        for b in 0..try_b {
            let t_pub = &s3_opened[b * sizes.t_zero_len..(b + 1) * sizes.t_zero_len];
            let Some(t_inv) = gf256_invert_square(t_pub, P::O) else {
                continue;
            };
            let v_b = &masks[b][..P::V];
            let r_b = &masks[b][P::V..P::V + P::M * P::M];
            let s_b = &masks[b][P::V + P::M * P::M..];
            let off1 = b * sizes.s1_slot_len;
            let sp_f = &s1_deg_f[off1 + P::M + P::M * P::O..off1 + sizes.s1_slot_len];

            let mut top_u = gf256_matmul(sp_f, P::V, P::O, &t_inv, P::O);
            let mut bot_u = gf256_matmul(s_b, P::O, P::O, &t_inv, P::O);
            let mut u_f = Vec::with_capacity(P::N * P::O);
            u_f.extend_from_slice(&top_u);
            u_f.extend_from_slice(&bot_u);
            top_u.zeroize();
            bot_u.zeroize();

            let mut rh_f = vec![0u8; P::O * (P::M + 1)];
            for row in 0..P::O {
                rh_f[row * (P::M + 1)..row * (P::M + 1) + P::M]
                    .copy_from_slice(&r_b[row * P::M..(row + 1) * P::M]);
                rh_f[row * (P::M + 1) + P::M] = h_shares[b][row];
            }

            let mut m_rm = gf256_matmul(&u_f, P::N, P::O, &rh_f, P::M + 1);
            u_f.zeroize();
            rh_f.zeroize();

            let mut m_cm = vec![0u8; sizes.m_sig_len];
            for col in 0..=P::M {
                let dst = &mut m_cm[col * P::N..(col + 1) * P::N];
                for row in 0..P::N {
                    dst[row] = m_rm[row * (P::M + 1) + col];
                }
            }
            m_rm.zeroize();
            xor_bytes_in_place(&mut m_cm[P::M * P::N..P::M * P::N + P::V], v_b);

            valid_slots.push(b);
            m_sig_local_cm.push(m_cm);
            if valid_slots.len() == remaining_slots {
                break;
            }
        }
        (valid_slots, m_sig_local_cm)
    }

    /// **Step 4 (`OptimisticNoMac`, 100% local)**: masks each `M_sig` share with `zeros_sig[b]`
    /// to yield uniform degree-`(signing_threshold - 1)` [`ShamirPresignatureShare`]s with
    /// zero additional network rounds.
    pub fn step4_finalize_optimistic_no_mac(
        key_share: &DistributedKeyShare<P>,
        valid_slots: &[usize],
        m_sig_local_cm: &[Vec<u8>],
        slot_salts: &[[u8; 16]],
        zeros_sig: &[Vec<u8>],
    ) -> Vec<ShamirPresignatureShare<P>> {
        let mut out = Vec::with_capacity(valid_slots.len());
        for ((&b, m_cm), &salt) in valid_slots.iter().zip(m_sig_local_cm).zip(slot_salts) {
            let mut share = m_cm.clone();
            xor_bytes_in_place(&mut share, &zeros_sig[b]);
            out.push(ShamirPresignatureShare::from_distributed(
                key_share.index,
                key_share.n,
                key_share.signing_threshold,
                salt,
                share,
                0,
                Vec::new(),
                Vec::new(),
            ));
        }
        out
    }

    /// **Step 4a (local degree-`2f`)**: masks each valid slot's `m_sig_local_cm` with the
    /// third slice of `dbl_hi` for Direct King-DN degree reduction from `2f` to `f`.
    pub fn step4a_local_2f(
        valid_slots: &[usize],
        m_sig_local_cm: &[Vec<u8>],
        dbl_hi: &[Vec<u8>],
    ) -> Vec<u8> {
        let sizes = PresignSizes::for_params::<P>();
        let dbl_off = sizes.s1_slot_len + sizes.s2_slot_len;
        let mut s4_local_2f = Vec::with_capacity(valid_slots.len() * sizes.m_sig_len);
        for (&b, m_cm) in valid_slots.iter().zip(m_sig_local_cm) {
            let start = s4_local_2f.len();
            s4_local_2f.extend_from_slice(m_cm);
            xor_bytes_in_place(
                &mut s4_local_2f[start..start + sizes.m_sig_len],
                &dbl_hi[b][dbl_off..],
            );
        }
        s4_local_2f
    }

    /// **Step 4a (degree reduction)**: subtracts `dbl_lo[s1_len + s2_len..]` from `s4_opened`
    /// to obtain degree-`f` shares of `M_sig` for each valid slot.
    pub fn step4a_extract_deg_f(
        valid_slots: &[usize],
        s4_opened: &[u8],
        dbl_lo: &[Vec<u8>],
    ) -> Vec<Vec<u8>> {
        let sizes = PresignSizes::for_params::<P>();
        let dbl_off = sizes.s1_slot_len + sizes.s2_slot_len;
        let mut m_sig_deg_f = Vec::with_capacity(valid_slots.len());
        for (pos, &b) in valid_slots.iter().enumerate() {
            let off = pos * sizes.m_sig_len;
            let mut mf = s4_opened[off..off + sizes.m_sig_len].to_vec();
            xor_bytes_in_place(&mut mf, &dbl_lo[b][dbl_off..]);
            m_sig_deg_f.push(mf);
        }
        m_sig_deg_f
    }

    /// **Step 4d (SIMD zero-triple BDOZ MAC evaluation)**:
    /// 1. Evaluates `M_sig(omega_j) = M_sig(0) ^ sum_{d=1}^{d_sign} C_d * omega_j^d` for all
    ///    `active_ids` in one `gf256_matmul`.
    /// 2. Computes all `|active_ids| * |active_ids|` verifier BDOZ MAC shares
    ///    `M_j(omega_i) * A_v(omega_i) ^ B_{v,j}(omega_i)` in one SIMD GEMM (where
    ///    `verifier_pads[v_pos]` holds degree-`2f` pad shares so high-degree coefficients of
    ///    `M_j(x) * A_v(x)` leak zero bits of `alpha_v`).
    ///
    /// Returns per-signer delivery buffers indexed by position in `active_ids`.
    #[allow(clippy::too_many_arguments)]
    pub fn step4d_build_bdoz_payloads(
        key_share: &DistributedKeyShare<P>,
        active_ids: &[usize],
        d_sign: usize,
        mac_width: usize,
        m_sig_deg_f: &[Vec<u8>],
        c_blinds: &[Vec<u8>],
        verifier_pads: &[&[u8]],
    ) -> Vec<Vec<u8>> {
        let sizes = PresignSizes::for_params::<P>();
        let active_len = active_ids.len();
        let n = key_share.n;
        let k_valid = m_sig_deg_f.len();
        let bdoz_col_bytes = (P::M + 1) * mac_width;

        let mut vand = vec![0u8; active_len * d_sign];
        for (p_pos, &signer_id) in active_ids.iter().enumerate() {
            let alpha = Gf256(eval_point(signer_id));
            let mut apow = alpha;
            for d in 0..d_sign {
                vand[p_pos * d_sign + d] = apow.0;
                apow *= alpha;
            }
        }
        let alpha_cols = active_len * mac_width;
        let mut alpha_all = vec![0u8; P::N * alpha_cols];
        for (v_pos, &v_id) in active_ids.iter().enumerate() {
            let av = &key_share.verifier_alpha_shares[v_id];
            for r in 0..P::N {
                alpha_all
                    [r * alpha_cols + v_pos * mac_width..r * alpha_cols + (v_pos + 1) * mac_width]
                    .copy_from_slice(&av[r * mac_width..(r + 1) * mac_width]);
            }
        }

        let slot_deliv_bytes = sizes.m_sig_len + active_len * bdoz_col_bytes;
        let mut send_r8 = vec![Vec::with_capacity(k_valid * slot_deliv_bytes); active_len];
        for (pos, m0) in m_sig_deg_f.iter().enumerate() {
            let mut c_mat = Vec::with_capacity(d_sign * sizes.m_sig_len);
            for c_d in c_blinds {
                c_mat.extend_from_slice(&c_d[pos * sizes.m_sig_len..(pos + 1) * sizes.m_sig_len]);
            }
            let mut all_mj = gf256_matmul(&vand, active_len, d_sign, &c_mat, sizes.m_sig_len);
            for p_pos in 0..active_len {
                xor_bytes_in_place(
                    &mut all_mj[p_pos * sizes.m_sig_len..(p_pos + 1) * sizes.m_sig_len],
                    m0,
                );
            }
            let mut macs_all = gf256_matmul(
                &all_mj,
                active_len * (P::M + 1),
                P::N,
                &alpha_all,
                alpha_cols,
            );
            for (p_pos, &signer_id) in active_ids.iter().enumerate() {
                let dst = &mut send_r8[p_pos];
                dst.extend_from_slice(
                    &all_mj[p_pos * sizes.m_sig_len..(p_pos + 1) * sizes.m_sig_len],
                );
                let mac_row_base = p_pos * (P::M + 1);
                for (v_pos, &pad_buf) in verifier_pads.iter().enumerate().take(active_len) {
                    let pad_off = (pos * n + signer_id) * bdoz_col_bytes;
                    let pad_slice = &pad_buf[pad_off..pad_off + bdoz_col_bytes];
                    let dst_start = dst.len();
                    for col in 0..=P::M {
                        let src_off = (mac_row_base + col) * alpha_cols + v_pos * mac_width;
                        dst.extend_from_slice(&macs_all[src_off..src_off + mac_width]);
                    }
                    xor_bytes_in_place(&mut dst[dst_start..dst_start + bdoz_col_bytes], pad_slice);
                }
            }
            c_mat.zeroize();
            all_mj.zeroize();
            macs_all.zeroize();
        }
        alpha_all.zeroize();
        send_r8
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vinaigrette::{
        MacKeySize, MacTagConfig, UovIII, UovIp, combine_shamir_partials,
        combine_shamir_partials_with_blame,
        distributed::{RsCode, expand_verifier_pad, shamir_deal_gf256},
        dkg::deal_distributed_committee,
        partial_sign_shamir_raw, verify_partial_mac_raw,
    };
    use commonware_utils::{Faults, N3f1, N5f1, test_rng};
    use rand_core::Rng;

    fn open_2f(code_2f: &RsCode, per_peer: &[Vec<u8>]) -> Vec<u8> {
        let refs: Vec<&[u8]> = per_peer.iter().map(Vec::as_slice).collect();
        code_2f
            .check_and_interpolate(&refs)
            .expect("honest degree-2f shares must open cleanly")
    }

    fn run_sans_io_presign<P: Params, M: Faults>(
        n: usize,
        try_b: usize,
        per_verifier: bool,
        tag_cfg: MacTagConfig,
    ) {
        let mut rng = test_rng();
        let keys = deal_distributed_committee::<P, M, _>(&mut rng, n, tag_cfg.key_size()).unwrap();
        let f = keys[0].degree;
        let t_sign = keys[0].signing_threshold;
        let d_sign = t_sign - 1;
        let ids: Vec<usize> = (0..n).collect();
        let code_f = RsCode::new(&ids, f).unwrap();
        let code_2f = RsCode::new(&ids, 2 * f).unwrap();
        let sizes = PresignSizes::for_params::<P>();
        let dbl_len = if per_verifier {
            sizes.s1_slot_len + sizes.s2_slot_len + sizes.m_sig_len
        } else {
            sizes.s1_slot_len + sizes.s2_slot_len
        };

        // Deal Round 1 random masks, double-sharings, and zero-sharings per party.
        let mut masks_by_p = vec![Vec::with_capacity(try_b); n];
        let mut dbl_lo_by_p = vec![Vec::with_capacity(try_b); n];
        let mut dbl_hi_by_p = vec![Vec::with_capacity(try_b); n];
        let mut zeros_2f_by_p = vec![Vec::with_capacity(try_b); n];
        let mut zeros_sig_by_p = vec![Vec::with_capacity(try_b); n];

        for _ in 0..try_b {
            let mut m_sec = vec![0u8; sizes.mask_slot_len];
            rng.fill_bytes(&mut m_sec);
            let ms = shamir_deal_gf256(&mut rng, &m_sec, f, &ids);

            let mut d_sec = vec![0u8; dbl_len];
            rng.fill_bytes(&mut d_sec);
            let dlo = shamir_deal_gf256(&mut rng, &d_sec, f, &ids);
            let dhi = shamir_deal_gf256(&mut rng, &d_sec, 2 * f, &ids);

            let z2 = shamir_deal_gf256(&mut rng, &vec![0u8; sizes.t_zero_len], 2 * f, &ids);
            let zs = shamir_deal_gf256(&mut rng, &vec![0u8; sizes.m_sig_len], d_sign, &ids);
            for p in 0..n {
                masks_by_p[p].push(ms[p].clone());
                dbl_lo_by_p[p].push(dlo[p].clone());
                dbl_hi_by_p[p].push(dhi[p].clone());
                zeros_2f_by_p[p].push(z2[p].clone());
                zeros_sig_by_p[p].push(zs[p].clone());
            }
        }

        // Step 1
        let s1_locals: Vec<Vec<u8>> = (0..n)
            .map(|p| {
                PresignCore::<P>::step1_local_2f(&keys[p], &masks_by_p[p], &dbl_hi_by_p[p], try_b)
            })
            .collect();
        let s1_opened = open_2f(&code_2f, &s1_locals);
        let s1_deg_f: Vec<Vec<u8>> = (0..n)
            .map(|p| PresignCore::<P>::step1_extract_deg_f(&s1_opened, &dbl_lo_by_p[p], try_b))
            .collect();

        // Step 2
        let s2_locals: Vec<Vec<u8>> = (0..n)
            .map(|p| {
                PresignCore::<P>::step2_local_2f(
                    &masks_by_p[p],
                    &s1_deg_f[p],
                    &dbl_hi_by_p[p],
                    try_b,
                )
            })
            .collect();
        let s2_opened = open_2f(&code_2f, &s2_locals);
        let s2_deg_f: Vec<Vec<u8>> = (0..n)
            .map(|p| PresignCore::<P>::step2_extract_deg_f(&s2_opened, &dbl_lo_by_p[p], try_b))
            .collect();

        // Step 3
        let mut s3_locals = Vec::with_capacity(n);
        let mut h_by_p = Vec::with_capacity(n);
        for p in 0..n {
            let (s3, h) = PresignCore::<P>::step3_local_2f(
                &masks_by_p[p],
                &s2_deg_f[p],
                &zeros_2f_by_p[p],
                try_b,
            );
            assert_eq!(h, PresignCore::<P>::extract_h_shares(&s2_deg_f[p], try_b));
            s3_locals.push(s3);
            h_by_p.push(h);
        }
        let s3_opened = open_2f(&code_2f, &s3_locals);
        let mut valid_slots = Vec::new();
        let mut m_sig_by_p = Vec::with_capacity(n);
        for p in 0..n {
            let (vs, msig) = PresignCore::<P>::step3_invert_and_build_m_sig(
                &s3_opened,
                try_b,
                try_b,
                &s1_deg_f[p],
                &h_by_p[p],
                &masks_by_p[p],
            );
            if p == 0 {
                valid_slots = vs;
            } else {
                assert_eq!(vs, valid_slots);
            }
            m_sig_by_p.push(msig);
        }
        assert!(!valid_slots.is_empty());
        let k_valid = valid_slots.len();
        let salts: Vec<[u8; 16]> = (0..k_valid).map(|i| [i as u8 + 1; 16]).collect();

        let presigs_by_p: Vec<Vec<ShamirPresignatureShare<P>>> = if !per_verifier {
            (0..n)
                .map(|p| {
                    PresignCore::<P>::step4_finalize_optimistic_no_mac(
                        &keys[p],
                        &valid_slots,
                        &m_sig_by_p[p],
                        &salts,
                        &zeros_sig_by_p[p],
                    )
                })
                .collect()
        } else {
            let w = tag_cfg.key_size().bytes();
            let bdoz_col_bytes = (P::M + 1) * w;
            // Step 4a
            let s4_locals: Vec<Vec<u8>> = (0..n)
                .map(|p| {
                    PresignCore::<P>::step4a_local_2f(&valid_slots, &m_sig_by_p[p], &dbl_hi_by_p[p])
                })
                .collect();
            let s4_opened = open_2f(&code_2f, &s4_locals);
            let m_sig_deg_f: Vec<Vec<Vec<u8>>> = (0..n)
                .map(|p| {
                    PresignCore::<P>::step4a_extract_deg_f(
                        &valid_slots,
                        &s4_opened,
                        &dbl_lo_by_p[p],
                    )
                })
                .collect();

            // Step 4bc: degree-2f pads + degree-f c_blinds
            let mut pad_seeds_by_v = vec![vec![vec![[0u8; 16]; n]; k_valid]; n];
            let mut pad_shares_by_p = vec![vec![Vec::new(); n]; n];
            for v in 0..n {
                let mut flat = Vec::with_capacity(k_valid * n * bdoz_col_bytes);
                for slot_seeds in &mut pad_seeds_by_v[v] {
                    for s in slot_seeds.iter_mut() {
                        rng.fill_bytes(s);
                        flat.extend_from_slice(&expand_verifier_pad::<P>(s, w));
                    }
                }
                let dealt = shamir_deal_gf256(&mut rng, &flat, 2 * f, &ids);
                for p in 0..n {
                    pad_shares_by_p[p][v] = dealt[p].clone();
                }
            }
            let mut c_blinds_by_p = vec![Vec::with_capacity(d_sign); n];
            for _ in 0..d_sign {
                let mut c_sec = vec![0u8; k_valid * sizes.m_sig_len];
                rng.fill_bytes(&mut c_sec);
                let dealt = shamir_deal_gf256(&mut rng, &c_sec, f, &ids);
                for p in 0..n {
                    c_blinds_by_p[p].push(dealt[p].clone());
                }
            }

            // Step 4d
            let mut sent = Vec::with_capacity(n);
            for p in 0..n {
                let pad_refs: Vec<&[u8]> = pad_shares_by_p[p].iter().map(Vec::as_slice).collect();
                sent.push(PresignCore::<P>::step4d_build_bdoz_payloads(
                    &keys[p],
                    &ids,
                    d_sign,
                    w,
                    &m_sig_deg_f[p],
                    &c_blinds_by_p[p],
                    &pad_refs,
                ));
            }
            let slot_deliv_bytes = sizes.m_sig_len + n * bdoz_col_bytes;
            let mut out = vec![Vec::with_capacity(k_valid); n];
            for j in 0..n {
                for (pos, &salt) in salts.iter().enumerate() {
                    let base = pos * slot_deliv_bytes;
                    let m_refs: Vec<&[u8]> = (0..n)
                        .map(|i| &sent[i][j][base..base + sizes.m_sig_len])
                        .collect();
                    let m_secret = code_f.check_and_interpolate(&m_refs).unwrap();
                    let mut tag_cols = Vec::with_capacity(n);
                    for v in 0..n {
                        let t_off = base + sizes.m_sig_len + v * bdoz_col_bytes;
                        let t_refs: Vec<&[u8]> = (0..n)
                            .map(|i| &sent[i][j][t_off..t_off + bdoz_col_bytes])
                            .collect();
                        tag_cols.push(code_2f.check_and_interpolate(&t_refs).unwrap());
                    }
                    out[j].push(ShamirPresignatureShare::from_distributed(
                        j,
                        n,
                        t_sign,
                        salt,
                        m_secret,
                        w,
                        tag_cols,
                        pad_seeds_by_v[j][pos].clone(),
                    ));
                }
            }
            out
        };

        // Verify threshold signing, BDOZ MACs (when enabled), and UOV verification!
        let msg = b"sans-io-presign-core-msg";
        for slot in 0..k_valid {
            let mut partials = Vec::with_capacity(n);
            for i in 0..n {
                let sh = &presigs_by_p[i][slot];
                let (partial, tags) = partial_sign_shamir_raw::<P>(sh, msg, tag_cfg);
                if per_verifier {
                    for v in 0..n {
                        assert!(verify_partial_mac_raw::<P>(
                            &keys[v].verifier_mac_key,
                            &presigs_by_p[v][slot].verifier_pad_seeds[i],
                            &sh.salt,
                            msg,
                            &partial,
                            &tags[v],
                            tag_cfg,
                        ));
                    }
                }
                partials.push((i, partial, sh.salt.clone()));
            }
            let quorum: Vec<(usize, &[u8], &[u8])> = partials[..t_sign]
                .iter()
                .map(|(i, p, s)| (*i, p.as_slice(), s.as_slice()))
                .collect();
            let sig = combine_shamir_partials::<P>(n, t_sign, &quorum).unwrap();
            assert!(keys[0].epk.verify_raw(msg, &sig));

            // In OptimisticNoMac N5f1, also confirm RS Berlekamp-Welch blames a corrupted share!
            if !per_verifier && n >= 6 {
                let mut bad = partials.clone();
                bad[0].1[0] ^= 0x5A;
                let refs: Vec<(usize, &[u8], &[u8])> = bad
                    .iter()
                    .map(|(i, p, s)| (*i, p.as_slice(), s.as_slice()))
                    .collect();
                let (sig_rs, cheaters) =
                    combine_shamir_partials_with_blame::<P>(n, t_sign, &refs).unwrap();
                assert_eq!(cheaters, vec![0]);
                assert!(keys[0].epk.verify_raw(msg, &sig_rs));
            }
        }
    }

    #[test]
    fn sans_io_presign_per_verifier_uov_ip_and_uov_iii() {
        run_sans_io_presign::<UovIp, N3f1>(4, 2, true, MacTagConfig::Compact64);
        run_sans_io_presign::<UovIp, N3f1>(7, 2, true, MacTagConfig::Compact64);
        run_sans_io_presign::<UovIII, N3f1>(4, 2, true, MacTagConfig::Full);
    }

    #[test]
    fn sans_io_presign_optimistic_no_mac_n5f1_rs_blame() {
        run_sans_io_presign::<UovIp, N5f1>(6, 2, false, MacTagConfig::Compact64);
        run_sans_io_presign::<UovIII, N5f1>(6, 2, false, MacTagConfig::Compact64);
    }

    #[test]
    fn presign_sizes_match_uov_parameters() {
        let ip = PresignSizes::for_params::<UovIp>();
        assert_eq!(
            ip.mask_slot_len,
            UovIp::V + UovIp::M * UovIp::M + UovIp::O * UovIp::O
        );
        assert_eq!(ip.m_sig_len, (UovIp::M + 1) * UovIp::N);
        let iii = PresignSizes::for_params::<UovIII>();
        assert_eq!(iii.t_zero_len, UovIII::O * UovIII::O);
        let _ = MacKeySize::Bits64;
    }
}
