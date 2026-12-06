//! Step 4 presignature share finalization:
//! - `finalize_optimistic_no_mac`: 100% local degree-`(t_sign - 1)` re-randomization (0 hops).
//! - `finalize_per_verifier`: Step 4a degree reduction + Step 4bc degree-`2f` BDOZ pads & blinds
//!   with active audit + Step 4d SIMD-vectorized zero-triple MAC delivery.

use super::{
    super::{
        AUDIT_CHAL_DOMAIN, P2pError, PRG_RAND_DOMAIN, ROUND_TIMEOUT, RoundFault,
        audit::{p2p_active_audit, run_king_zero_leakage_dispute},
        hash32,
        transport::P2pTransport,
        wipe_bytes, wipe_vecs,
    },
    round1::{BatchLayout, Round1Output},
    steps::Steps123Output,
};
use commonware_cryptography::{
    PublicKey,
    vinaigrette::{
        Error as VinaigretteError, MacTagConfig, Params, ShamirPresignatureShare,
        distributed::{
            DistributedKeyShare, RsCode, eval_point, expand_verifier_pad, prg_expand,
            prg_shamir_deal_random_gf256, shamir_deal_gf256, vandermonde_extract_gf256,
        },
        field::Gf256,
        simd_ops::{gf256_matmul, xor_bytes_in_place},
    },
};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::Clock;
use rand_core::CryptoRng;
use std::collections::BTreeSet;

/// 100% local Step 4 for `MacMode::OptimisticNoMac`: masks each `M_sig` with `zeros_sig[b]`
/// to yield uniform degree-`(t_sign - 1)` Shamir presignature shares with zero extra network hops.
pub(crate) fn finalize_optimistic_no_mac<P: Params>(
    key_share: &DistributedKeyShare<P>,
    r1: &Round1Output,
    steps: &Steps123Output,
) -> Vec<ShamirPresignatureShare<P>> {
    let mut out = Vec::with_capacity(steps.valid_slots.len());
    for ((&b, m_cm), &salt) in steps
        .valid_slots
        .iter()
        .zip(&steps.m_sig_local_cm)
        .zip(&steps.slot_salts)
    {
        let mut share = m_cm.clone();
        xor_bytes_in_place(&mut share, &r1.zeros_sig[b]);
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

/// Step 4 for `MacMode::PerVerifier(tag_cfg)`:
/// 1. Step 4a: Direct King-DN degree reduction of `M_sig` from degree `2f` to degree `f`.
/// 2. Step 4bc: Exchange degree-`2f` BDOZ verifier pads + PRG `c_blinds` + audit blinds, then
///    run `p2p_active_audit` covering `king4`, `c_blinds`, and verifier pads.
/// 3. Step 4d: Single-GEMM SIMD BDOZ MAC evaluation, exchange, and non-fatal reconstruction.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_per_verifier<E, Pk, P, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    rbase: u32,
    attempt: usize,
    session_id: u64,
    salt_ns: u64,
    tag_cfg: MacTagConfig,
    layout: &BatchLayout,
    active_ids: &[usize],
    code_f: &RsCode,
    code_2f: &RsCode,
    key_share: &DistributedKeyShare<P>,
    r1: &Round1Output,
    steps: &Steps123Output,
) -> Result<Vec<ShamirPresignatureShare<P>>, RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let w = tag_cfg.key_size().bytes();
    if w != key_share.mac_key_size.bytes() {
        return Err(RoundFault::Fatal(P2pError::Crypto(
            VinaigretteError::InconsistentShares,
        )));
    }
    let k_valid = steps.valid_slots.len();
    let n = key_share.n;
    let bdoz_col_bytes = (P::M + 1) * w;
    let pads_len = k_valid * n * bdoz_col_bytes;

    // 4a. Reduce M_sig from degree 2f to degree f via 1 Direct King-DN round.
    let mut s4_local_2f = Vec::with_capacity(k_valid * layout.m_sig_len);
    for (&b, m_cm) in steps.valid_slots.iter().zip(&steps.m_sig_local_cm) {
        let start = s4_local_2f.len();
        s4_local_2f.extend_from_slice(m_cm);
        xor_bytes_in_place(
            &mut s4_local_2f[start..start + layout.m_sig_len],
            &r1.dbl_hi[b][layout.s1_slot_len + layout.s2_slot_len..],
        );
    }
    let king4 = active_ids[(attempt + (session_id as usize) + 3) % active_ids.len()];
    let mut s4_opened = match chan
        .p2p_king_open(
            context,
            rbase + 20,
            29,
            king4,
            &s4_local_2f,
            active_ids,
            code_2f,
            false,
        )
        .await
    {
        Ok(v) => v,
        Err(RoundFault::KingDispute { king_id }) => {
            return Err(run_king_zero_leakage_dispute(
                context,
                chan,
                rbase + 22,
                96,
                layout.degree,
                active_ids,
                code_2f,
                king_id,
                &s4_local_2f,
            )
            .await);
        }
        Err(e) => return Err(e),
    };

    // 4bc. Exchange degree-2f verifier pads, PRG c_blinds, and audit blinds, then audit Step 4.
    let (my_pad_seeds, mut recv_4bc, mut c_blinds) = exchange_and_audit_step4bc(
        context,
        chan,
        rbase,
        salt_ns,
        w,
        k_valid,
        pads_len,
        king4,
        &s4_local_2f,
        &mut s4_opened,
        &steps.batch_salt_seed,
        layout,
        active_ids,
        code_f,
        code_2f,
        key_share,
    )
    .await?;

    let mut m_sig_deg_f = Vec::with_capacity(k_valid);
    for (pos, &b) in steps.valid_slots.iter().enumerate() {
        let off = pos * layout.m_sig_len;
        let mut mf = s4_opened[off..off + layout.m_sig_len].to_vec();
        xor_bytes_in_place(
            &mut mf,
            &r1.dbl_lo[b][layout.s1_slot_len + layout.s2_slot_len..],
        );
        m_sig_deg_f.push(mf);
    }

    // 4d. SIMD-vectorized zero-triple 1-round BDOZ MAC delivery & reconstruction.
    let res = deliver_and_reconstruct_step4d(
        context,
        chan,
        rbase + 28,
        w,
        k_valid,
        bdoz_col_bytes,
        layout,
        active_ids,
        code_f,
        code_2f,
        key_share,
        &steps.slot_salts,
        &m_sig_deg_f,
        &c_blinds,
        &recv_4bc,
        my_pad_seeds,
    )
    .await;

    wipe_vecs(&mut recv_4bc);
    wipe_vecs(&mut c_blinds);
    wipe_vecs(&mut m_sig_deg_f);
    res
}

type Step4bcOutput = (Vec<Vec<[u8; 16]>>, Vec<Vec<u8>>, Vec<Vec<u8>>);

#[allow(clippy::too_many_arguments)]
async fn exchange_and_audit_step4bc<E, Pk, P, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    rbase: u32,
    salt_ns: u64,
    w: usize,
    k_valid: usize,
    pads_len: usize,
    king4: usize,
    s4_local_2f: &[u8],
    s4_opened: &mut Vec<u8>,
    batch_salt_seed: &[u8; 16],
    layout: &BatchLayout,
    active_ids: &[usize],
    code_f: &RsCode,
    code_2f: &RsCode,
    key_share: &DistributedKeyShare<P>,
) -> Result<Step4bcOutput, RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let n = key_share.n;
    let c_len = k_valid * layout.m_sig_len;
    let num_c_batches = layout.d_sign.div_ceil(layout.per_batch);
    let active_seeds: Vec<[u8; 16]> = active_ids
        .iter()
        .map(|&id| key_share.pair_seeds[id])
        .collect();

    // CRITICAL: my_pads_flat MUST be dealt at degree 2*degree (deg_hi), NOT degree f!
    // Dealing at degree f leaves coefficients x^{f+1}..x^{2f} of M_j(x)*A_v(x) unmasked in
    // Round 4d, enabling a single Byzantine signer to recover every verifier's alpha_v in 3 slots.
    let mut my_pad_seeds = vec![vec![[0u8; 16]; n]; k_valid];
    let mut my_pads_flat = Vec::with_capacity(pads_len);
    for seeds_slot in &mut my_pad_seeds {
        for s in seeds_slot.iter_mut() {
            context.fill_bytes(s);
            my_pads_flat.extend_from_slice(&expand_verifier_pad::<P>(s, w));
        }
    }
    let mut send_4bc = shamir_deal_gf256(context, &my_pads_flat, layout.deg_hi, active_ids);
    wipe_bytes(&mut my_pads_flat);

    let audit4_f_salt = salt_ns ^ 0xA4;
    let audit4_p_salt = salt_ns ^ 0xA5;
    {
        let mut sec_af = [0u8; 16];
        let mut sec_ap = [0u8; 16];
        context.fill_bytes(&mut sec_af);
        context.fill_bytes(&mut sec_ap);
        let (_, wire_af) = prg_shamir_deal_random_gf256(
            PRG_RAND_DOMAIN,
            &sec_af,
            &active_seeds,
            audit4_f_salt,
            16,
            layout.degree,
            active_ids,
        );
        let (_, wire_ap) = prg_shamir_deal_random_gf256(
            PRG_RAND_DOMAIN,
            &sec_ap,
            &active_seeds,
            audit4_p_salt,
            16,
            layout.deg_hi,
            active_ids,
        );
        for p_pos in layout.degree..layout.m {
            send_4bc[p_pos].extend_from_slice(&wire_af[p_pos]);
            if p_pos >= layout.deg_hi {
                send_4bc[p_pos].extend_from_slice(&wire_ap[p_pos]);
            }
        }
    }

    let c_salt_base = salt_ns ^ 4;
    for cb in 0..num_c_batches {
        let mut sec_c = [0u8; 16];
        context.fill_bytes(&mut sec_c);
        let (_, wire_c) = prg_shamir_deal_random_gf256(
            PRG_RAND_DOMAIN,
            &sec_c,
            &active_seeds,
            c_salt_base + cb as u64,
            c_len,
            layout.degree,
            active_ids,
        );
        for p_pos in layout.degree..layout.m {
            send_4bc[p_pos].extend_from_slice(&wire_c[p_pos]);
        }
    }

    let mut recv_4bc = chan
        .p2p_exchange_timed(
            context,
            rbase + 24,
            30,
            &send_4bc,
            active_ids,
            ROUND_TIMEOUT,
        )
        .await?;
    wipe_vecs(&mut send_4bc);

    let r4bc_hdr_extra = if layout.my_pos < layout.degree {
        0
    } else if layout.my_pos < layout.deg_hi {
        16
    } else {
        32
    };
    let expected_4bc_len = if layout.my_pos < layout.degree {
        pads_len
    } else {
        pads_len + r4bc_hdr_extra + num_c_batches * c_len
    };
    let mut bad_4bc = Vec::new();
    for (&d_id, msg) in active_ids.iter().zip(&recv_4bc) {
        if msg.len() != expected_4bc_len {
            bad_4bc.push(d_id);
        }
    }
    if !bad_4bc.is_empty() {
        wipe_vecs(&mut recv_4bc);
        return Err(RoundFault::Blamed(bad_4bc));
    }

    let mut af_dealers = Vec::with_capacity(layout.m);
    let mut ap_dealers = Vec::with_capacity(layout.m);
    for (d_pos, &d_id) in active_ids.iter().enumerate() {
        if layout.my_pos < layout.degree {
            af_dealers.push(prg_expand(
                PRG_RAND_DOMAIN,
                &key_share.pair_seeds[d_id],
                audit4_f_salt,
                16,
            ));
        } else {
            af_dealers.push(recv_4bc[d_pos][pads_len..pads_len + 16].to_vec());
        }
        if layout.my_pos < layout.deg_hi {
            ap_dealers.push(prg_expand(
                PRG_RAND_DOMAIN,
                &key_share.pair_seeds[d_id],
                audit4_p_salt,
                16,
            ));
        } else {
            ap_dealers.push(recv_4bc[d_pos][pads_len + 16..pads_len + 32].to_vec());
        }
    }
    let af_refs: Vec<&[u8]> = af_dealers.iter().map(Vec::as_slice).collect();
    let audit4_f_blind = vandermonde_extract_gf256(&af_refs, 1).pop().unwrap();
    let ap_refs: Vec<&[u8]> = ap_dealers.iter().map(Vec::as_slice).collect();
    let audit4_p_blind = vandermonde_extract_gf256(&ap_refs, 1).pop().unwrap();

    let mut c_blinds = Vec::with_capacity(layout.d_sign);
    for cb in 0..num_c_batches {
        let need = (layout.d_sign - c_blinds.len()).min(layout.per_batch);
        let mut c_dealers = Vec::with_capacity(layout.m);
        for (d_pos, &d_id) in active_ids.iter().enumerate() {
            if layout.my_pos < layout.degree {
                c_dealers.push(prg_expand(
                    PRG_RAND_DOMAIN,
                    &key_share.pair_seeds[d_id],
                    c_salt_base + cb as u64,
                    c_len,
                ));
            } else {
                let off = pads_len + r4bc_hdr_extra + cb * c_len;
                c_dealers.push(recv_4bc[d_pos][off..off + c_len].to_vec());
            }
        }
        let c_refs: Vec<&[u8]> = c_dealers.iter().map(Vec::as_slice).collect();
        c_blinds.extend(vandermonde_extract_gf256(&c_refs, need));
    }

    // Active audit covering king4 s4_opened, c_blinds (degree f), and verifier pads (degree 2f).
    let mut c_concat = Vec::with_capacity(layout.d_sign * c_len);
    for c_d in &c_blinds {
        c_concat.extend_from_slice(c_d);
    }
    let mut pads_concat = Vec::with_capacity(layout.m * pads_len);
    for recv_v in recv_4bc.iter().take(layout.m) {
        pads_concat.extend_from_slice(&recv_v[..pads_len]);
    }
    let audit4_seed = hash32(AUDIT_CHAL_DOMAIN, &[b"step4", batch_salt_seed]);
    let mut k4_checks = [(king4, s4_local_2f, s4_opened)];
    let audit4_res = p2p_active_audit(
        context,
        chan,
        rbase + 26,
        31,
        layout.degree,
        &audit4_seed,
        active_ids,
        code_f,
        code_2f,
        &c_concat,
        &audit4_f_blind,
        None,
        None,
        Some((&pads_concat, &audit4_p_blind)),
        &mut k4_checks,
        false,
    )
    .await;
    wipe_bytes(&mut c_concat);
    wipe_bytes(&mut pads_concat);
    if let Err(err4) = audit4_res {
        wipe_vecs(&mut recv_4bc);
        wipe_vecs(&mut c_blinds);
        return Err(match err4 {
            RoundFault::Round1AuditFailed => RoundFault::Retry,
            other => other,
        });
    }

    Ok((my_pad_seeds, recv_4bc, c_blinds))
}

#[allow(clippy::too_many_arguments)]
async fn deliver_and_reconstruct_step4d<E, Pk, P, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    w: usize,
    k_valid: usize,
    bdoz_col_bytes: usize,
    layout: &BatchLayout,
    active_ids: &[usize],
    code_f: &RsCode,
    code_2f: &RsCode,
    key_share: &DistributedKeyShare<P>,
    slot_salts: &[[u8; 16]],
    m_sig_deg_f: &[Vec<u8>],
    c_blinds: &[Vec<u8>],
    recv_4bc: &[Vec<u8>],
    my_pad_seeds: Vec<Vec<[u8; 16]>>,
) -> Result<Vec<ShamirPresignatureShare<P>>, RoundFault>
where
    E: Clock,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let active_len = active_ids.len();
    let n = key_share.n;
    let mut vand = vec![0u8; active_len * layout.d_sign];
    for (p_pos, &signer_id) in active_ids.iter().enumerate() {
        let alpha = Gf256(eval_point(signer_id));
        let mut apow = alpha;
        for d in 0..layout.d_sign {
            vand[p_pos * layout.d_sign + d] = apow.0;
            apow *= alpha;
        }
    }
    let alpha_cols = active_len * w;
    let mut alpha_all = vec![0u8; P::N * alpha_cols];
    for (v_pos, &v_id) in active_ids.iter().enumerate() {
        let av = &key_share.verifier_alpha_shares[v_id];
        for r in 0..P::N {
            alpha_all[r * alpha_cols + v_pos * w..r * alpha_cols + (v_pos + 1) * w]
                .copy_from_slice(&av[r * w..(r + 1) * w]);
        }
    }

    let slot_deliv_bytes = layout.m_sig_len + active_len * bdoz_col_bytes;
    let mut send_r8 = vec![Vec::with_capacity(k_valid * slot_deliv_bytes); active_len];
    for pos in 0..k_valid {
        let mut c_mat = Vec::with_capacity(layout.d_sign * layout.m_sig_len);
        for c_d in c_blinds {
            c_mat.extend_from_slice(&c_d[pos * layout.m_sig_len..(pos + 1) * layout.m_sig_len]);
        }
        let mut all_mj = gf256_matmul(&vand, active_len, layout.d_sign, &c_mat, layout.m_sig_len);
        let m0 = &m_sig_deg_f[pos];
        for p_pos in 0..active_len {
            xor_bytes_in_place(
                &mut all_mj[p_pos * layout.m_sig_len..(p_pos + 1) * layout.m_sig_len],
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
                &all_mj[p_pos * layout.m_sig_len..(p_pos + 1) * layout.m_sig_len],
            );
            let mac_row_base = p_pos * (P::M + 1);
            for (v_pos, recv_v) in recv_4bc.iter().enumerate().take(active_len) {
                let pad_off = (pos * n + signer_id) * bdoz_col_bytes;
                let pad_slice = &recv_v[pad_off..pad_off + bdoz_col_bytes];
                let dst_start = dst.len();
                for col in 0..=P::M {
                    let src_off = (mac_row_base + col) * alpha_cols + v_pos * w;
                    dst.extend_from_slice(&macs_all[src_off..src_off + w]);
                }
                xor_bytes_in_place(&mut dst[dst_start..dst_start + bdoz_col_bytes], pad_slice);
            }
        }
        wipe_bytes(&mut c_mat);
        wipe_bytes(&mut all_mj);
        wipe_bytes(&mut macs_all);
    }
    wipe_bytes(&mut alpha_all);

    let mut recv_r8 = chan
        .p2p_exchange_timed(clock, round, 32, &send_r8, active_ids, ROUND_TIMEOUT)
        .await?;
    wipe_vecs(&mut send_r8);

    let expected_r8_len = k_valid * slot_deliv_bytes;
    let mut bad_r8 = Vec::new();
    for (&d_id, msg) in active_ids.iter().zip(&recv_r8) {
        if msg.len() != expected_r8_len {
            bad_r8.push(d_id);
        }
    }
    if !bad_r8.is_empty() {
        wipe_vecs(&mut recv_r8);
        return Err(RoundFault::Blamed(bad_r8));
    }

    let mut out = Vec::with_capacity(k_valid);
    let mut r8_cheaters = BTreeSet::new();
    let mut mac_corrupted = false;
    let max_e = code_f.max_correctable_errors();
    for (pos, &salt) in slot_salts.iter().enumerate() {
        let base = pos * slot_deliv_bytes;
        let m_refs: Vec<&[u8]> = recv_r8
            .iter()
            .map(|msg| &msg[base..base + layout.m_sig_len])
            .collect();
        let Ok(dec_m) = code_f.decode_with_blame(&m_refs, max_e) else {
            wipe_vecs(&mut recv_r8);
            return Err(RoundFault::Retry);
        };
        r8_cheaters.extend(dec_m.cheaters);

        let mut tag_cols = vec![vec![0u8; bdoz_col_bytes]; n];
        for (v_pos, &v_id) in active_ids.iter().enumerate() {
            let t_off = base + layout.m_sig_len + v_pos * bdoz_col_bytes;
            let t_refs: Vec<&[u8]> = recv_r8
                .iter()
                .map(|msg| &msg[t_off..t_off + bdoz_col_bytes])
                .collect();
            match code_2f.check_and_interpolate(&t_refs) {
                Ok(t_val) => tag_cols[v_id] = t_val,
                Err(_) => {
                    if layout.m > 4 * layout.degree
                        && let Ok(dec_t) = code_2f.decode_with_blame(&t_refs, layout.degree)
                    {
                        r8_cheaters.extend(dec_t.cheaters);
                    }
                    mac_corrupted = true;
                }
            }
        }
        if !mac_corrupted {
            out.push(ShamirPresignatureShare::from_distributed(
                key_share.index,
                n,
                key_share.signing_threshold,
                salt,
                dec_m.secret,
                w,
                tag_cols,
                my_pad_seeds[pos].clone(),
            ));
        }
    }
    wipe_vecs(&mut recv_r8);
    if !r8_cheaters.is_empty() {
        return Err(RoundFault::Blamed(r8_cheaters.into_iter().collect()));
    }
    if mac_corrupted {
        return Err(RoundFault::Retry);
    }
    Ok(out)
}
