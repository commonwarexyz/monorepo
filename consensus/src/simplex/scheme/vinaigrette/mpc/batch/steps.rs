//! Direct King-DN Steps 1, 2, and 3, always-on active RLC audit, equivocation share repair,
//! `T_b` inversion, and column-major `M_sig` factor construction.

#[cfg(test)]
use super::super::TestFaultConfig;
use super::{
    super::{
        RoundFault, SALT_COMMIT_DOMAIN,
        audit::{p2p_active_audit, run_king_zero_leakage_dispute, run_step1_zero_leakage_dispute},
        hash32,
        transport::P2pTransport,
        wipe_bytes, wipe_vecs,
    },
    round1::{BatchLayout, ConflictGraph, Round1Output, attribute_round1_dealers},
};
use commonware_cryptography::{
    PublicKey,
    vinaigrette::{
        Params,
        distributed::{DistributedKeyShare, RsCode},
        simd_ops::{
            gf256_invert_square, gf256_matmul, uov_vinegar_quad_eval, uov_vinegar_times_l,
            xor_bytes_in_place,
        },
    },
};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::Clock;

/// Output of Steps 1-3 + active audit. Secret matrices are automatically zeroized on drop.
pub(crate) struct Steps123Output {
    pub batch_salt_seed: [u8; 16],
    pub valid_slots: Vec<usize>,
    pub m_sig_local_cm: Vec<Vec<u8>>,
    pub slot_salts: Vec<[u8; 16]>,
}

impl Drop for Steps123Output {
    fn drop(&mut self) {
        wipe_vecs(&mut self.m_sig_local_cm);
    }
}

/// Runs Direct King-DN Steps 1, 2, and 3, executes the always-on zero-leakage active RLC audit
/// (repairing shares on King equivocation or attributing Round 1 dealer faults), inverts `T_b`,
/// and computes local degree-`2f` `M_sig` shares.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_steps_123_and_audit<E, Pk, P, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    rbase: u32,
    attempt: usize,
    session_id: u64,
    remaining_slots: usize,
    layout: &BatchLayout,
    active_ids: &[usize],
    code_f: &RsCode,
    code_2f: &RsCode,
    code_sign: &RsCode,
    key_share: &DistributedKeyShare<P>,
    r1: &Round1Output,
    conflicts: &mut ConflictGraph,
    #[cfg(test)] fault: TestFaultConfig,
) -> Result<Steps123Output, RoundFault>
where
    E: Clock,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    #[cfg(test)]
    let my_idx = key_share.index;

    // Step 1: y_b = v_b^T P1 v_b, A_b = v_b^T L, S'_b = O * S_b (with piggybacked salt reveal).
    #[allow(unused_mut)]
    let mut s1_local_2f = build_step1_local::<P>(layout, key_share, r1);
    #[cfg(test)]
    if fault.corrupt_step1_share && !s1_local_2f.is_empty() {
        s1_local_2f[0] ^= 0x33;
    }
    let king1 = active_ids[(attempt + (session_id as usize)) % active_ids.len()];
    #[cfg(test)]
    let corrupt_k1 = fault.corrupt_king_broadcast && my_idx == king1;
    #[cfg(not(test))]
    let corrupt_k1 = false;

    let (batch_salt_seed, mut s1_opened) = match chan
        .p2p_king_open_with_salt(
            clock,
            rbase + 2,
            25,
            king1,
            &r1.my_salt_seed,
            &r1.salt_commits,
            &s1_local_2f,
            active_ids,
            code_2f,
            corrupt_k1,
        )
        .await
    {
        Ok(v) => v,
        Err(RoundFault::KingDispute { king_id }) => {
            return Err(run_step1_zero_leakage_dispute::<P, _, _, _, _, _>(
                clock,
                chan,
                rbase + 4,
                layout.degree,
                active_ids,
                code_f,
                code_2f,
                king_id,
                key_share,
                &r1.my_salt_seed,
                &r1.salt_commits,
                &r1.masks[0][..P::V],
                &r1.dbl_hi[0][..P::M],
                &s1_local_2f,
            )
            .await);
        }
        Err(e) => return Err(e),
    };
    let mut s1_deg_f = subtract_step1_dbl_lo(layout, &s1_opened, &r1.dbl_lo);

    // Step 2: [RA_b | h_b] = R_b * [A_b | y_b].
    #[allow(unused_mut)]
    let mut s2_local_2f = build_step2_local::<P>(layout, &s1_deg_f, r1);
    #[cfg(test)]
    if fault.corrupt_step2_share && !s2_local_2f.is_empty() {
        s2_local_2f[0] ^= 0x44;
    }
    let king2 = active_ids[(attempt + (session_id as usize) + 1) % active_ids.len()];
    let mut s2_opened = match chan
        .p2p_king_open(
            clock,
            rbase + 8,
            26,
            king2,
            &s2_local_2f,
            active_ids,
            code_2f,
            false,
        )
        .await
    {
        Ok(v) => v,
        Err(RoundFault::KingDispute { king_id }) => {
            wipe_bytes(&mut s1_deg_f);
            return Err(run_king_zero_leakage_dispute(
                clock,
                chan,
                rbase + 10,
                97,
                layout.degree,
                active_ids,
                code_2f,
                king_id,
                &s2_local_2f,
            )
            .await);
        }
        Err(e) => {
            wipe_bytes(&mut s1_deg_f);
            return Err(e);
        }
    };
    let mut s2_deg_f = subtract_step2_dbl_lo(layout, &s2_opened, &r1.dbl_lo);

    // Step 3: T_b = RA_b * S_b + [0]_{2f} (no double-sharing needed).
    #[allow(unused_mut)]
    let (mut s3_local_2f, mut h_shares) = build_step3_local::<P>(layout, &s2_deg_f, r1);
    #[cfg(test)]
    if fault.corrupt_step3_share && !s3_local_2f.is_empty() {
        s3_local_2f[0] ^= 0x55;
    }
    let king3 = active_ids[(attempt + (session_id as usize) + 2) % active_ids.len()];
    let mut s3_opened = match chan
        .p2p_king_open(
            clock,
            rbase + 12,
            27,
            king3,
            &s3_local_2f,
            active_ids,
            code_2f,
            false,
        )
        .await
    {
        Ok(v) => v,
        Err(RoundFault::KingDispute { king_id }) => {
            wipe_bytes(&mut s1_deg_f);
            wipe_bytes(&mut s2_deg_f);
            wipe_vecs(&mut h_shares);
            return Err(run_king_zero_leakage_dispute(
                clock,
                chan,
                rbase + 14,
                98,
                layout.degree,
                active_ids,
                code_2f,
                king_id,
                &s3_local_2f,
            )
            .await);
        }
        Err(e) => {
            wipe_bytes(&mut s1_deg_f);
            wipe_bytes(&mut s2_deg_f);
            wipe_vecs(&mut h_shares);
            return Err(e);
        }
    };

    // Always-on zero-leakage active RLC audit over Round 1 + Steps 1-3 + Kings 1-3.
    let s1_before = s1_opened.clone();
    let s2_before = s2_opened.clone();
    let audit_res = run_batch_active_audit(
        clock,
        chan,
        rbase + 16,
        &batch_salt_seed,
        layout,
        active_ids,
        code_f,
        code_2f,
        code_sign,
        r1,
        king1,
        king2,
        king3,
        &s1_local_2f,
        &s2_local_2f,
        &s3_local_2f,
        &mut s1_opened,
        &mut s2_opened,
        &mut s3_opened,
        #[cfg(test)]
        fault.flip_audit_king_hash,
    )
    .await;

    if let Err(audit_err) = audit_res {
        let resolved = match audit_err {
            RoundFault::Round1AuditFailed => {
                attribute_round1_dealers(
                    clock,
                    chan,
                    rbase + 18,
                    attempt,
                    &batch_salt_seed,
                    layout,
                    active_ids,
                    code_f,
                    code_2f,
                    code_sign,
                    key_share,
                    r1,
                    conflicts,
                )
                .await
            }
            other => other,
        };
        wipe_bytes(&mut s1_deg_f);
        wipe_bytes(&mut s2_deg_f);
        wipe_vecs(&mut h_shares);
        return Err(resolved);
    }

    // Recompute local shares if majority repair updated s1_opened or s2_opened.
    if s1_opened != s1_before {
        s1_deg_f = subtract_step1_dbl_lo(layout, &s1_opened, &r1.dbl_lo);
    }
    if s2_opened != s2_before {
        s2_deg_f = subtract_step2_dbl_lo(layout, &s2_opened, &r1.dbl_lo);
        for (b, h_b) in h_shares.iter_mut().enumerate().take(layout.try_b) {
            let off2 = b * layout.s2_slot_len;
            let rah_f = &s2_deg_f[off2..off2 + layout.s2_slot_len];
            for row in 0..P::M {
                h_b[row] = rah_f[row * (P::O + 1) + P::O];
            }
        }
    }

    // Publicly invert each T_b (O x O over GF(256), ~99.61% invertible).
    let t_slot_len = P::O * P::O;
    let mut valid_with_inv: Vec<(usize, Vec<u8>)> = Vec::with_capacity(layout.try_b);
    for b in 0..layout.try_b {
        let t_pub = &s3_opened[b * t_slot_len..(b + 1) * t_slot_len];
        if let Some(t_inv) = gf256_invert_square(t_pub, P::O) {
            valid_with_inv.push((b, t_inv));
            if valid_with_inv.len() == remaining_slots {
                break;
            }
        }
    }

    let m_sig_local_cm =
        build_m_sig_local::<P>(layout, &valid_with_inv, &s1_deg_f, &h_shares, &r1.masks);
    wipe_bytes(&mut s1_deg_f);
    wipe_bytes(&mut s2_deg_f);
    wipe_vecs(&mut h_shares);

    let valid_slots: Vec<usize> = valid_with_inv.into_iter().map(|(b, _)| b).collect();
    let slot_salts: Vec<[u8; 16]> = valid_slots
        .iter()
        .map(|&b| {
            let h = hash32(
                SALT_COMMIT_DOMAIN,
                &[&batch_salt_seed, &(b as u64).to_le_bytes()],
            );
            let mut s = [0u8; 16];
            s.copy_from_slice(&h[..16]);
            s
        })
        .collect();

    Ok(Steps123Output {
        batch_salt_seed,
        valid_slots,
        m_sig_local_cm,
        slot_salts,
    })
}

fn build_step1_local<P: Params>(
    layout: &BatchLayout,
    key_share: &DistributedKeyShare<P>,
    r1: &Round1Output,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(layout.try_b * layout.s1_slot_len);
    for b in 0..layout.try_b {
        let v_b = &r1.masks[b][..P::V];
        let s_b = &r1.masks[b][P::V + P::M * P::M..];
        let y_2f = uov_vinegar_quad_eval(key_share.epk.p1_bytes(), P::V, P::M, v_b);
        let a_2f = uov_vinegar_times_l(v_b, &key_share.l_share, P::V, P::O, P::M);
        let sp_2f = gf256_matmul(&key_share.o_share, P::V, P::O, s_b, P::O);
        let start = out.len();
        out.extend_from_slice(&y_2f);
        out.extend_from_slice(&a_2f);
        out.extend_from_slice(&sp_2f);
        xor_bytes_in_place(
            &mut out[start..start + layout.s1_slot_len],
            &r1.dbl_hi[b][..layout.s1_slot_len],
        );
    }
    out
}

fn subtract_step1_dbl_lo(layout: &BatchLayout, s1_opened: &[u8], dbl_lo: &[Vec<u8>]) -> Vec<u8> {
    let mut s1_deg_f = vec![0u8; layout.try_b * layout.s1_slot_len];
    for (b, dbl) in dbl_lo.iter().enumerate().take(layout.try_b) {
        let off = b * layout.s1_slot_len;
        s1_deg_f[off..off + layout.s1_slot_len]
            .copy_from_slice(&s1_opened[off..off + layout.s1_slot_len]);
        xor_bytes_in_place(
            &mut s1_deg_f[off..off + layout.s1_slot_len],
            &dbl[..layout.s1_slot_len],
        );
    }
    s1_deg_f
}

fn build_step2_local<P: Params>(
    layout: &BatchLayout,
    s1_deg_f: &[u8],
    r1: &Round1Output,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(layout.try_b * layout.s2_slot_len);
    for b in 0..layout.try_b {
        let r_b = &r1.masks[b][P::V..P::V + P::M * P::M];
        let off1 = b * layout.s1_slot_len;
        let y_f = &s1_deg_f[off1..off1 + P::M];
        let a_f = &s1_deg_f[off1 + P::M..off1 + P::M + P::M * P::O];
        let mut ay = vec![0u8; P::M * (P::O + 1)];
        for row in 0..P::M {
            ay[row * (P::O + 1)..row * (P::O + 1) + P::O]
                .copy_from_slice(&a_f[row * P::O..(row + 1) * P::O]);
            ay[row * (P::O + 1) + P::O] = y_f[row];
        }
        let mut rah_2f = gf256_matmul(r_b, P::M, P::M, &ay, P::O + 1);
        wipe_bytes(&mut ay);
        xor_bytes_in_place(
            &mut rah_2f,
            &r1.dbl_hi[b][layout.s1_slot_len..layout.s1_slot_len + layout.s2_slot_len],
        );
        out.extend_from_slice(&rah_2f);
    }
    out
}

fn subtract_step2_dbl_lo(layout: &BatchLayout, s2_opened: &[u8], dbl_lo: &[Vec<u8>]) -> Vec<u8> {
    let mut s2_deg_f = vec![0u8; layout.try_b * layout.s2_slot_len];
    for (b, dbl) in dbl_lo.iter().enumerate().take(layout.try_b) {
        let off = b * layout.s2_slot_len;
        s2_deg_f[off..off + layout.s2_slot_len]
            .copy_from_slice(&s2_opened[off..off + layout.s2_slot_len]);
        xor_bytes_in_place(
            &mut s2_deg_f[off..off + layout.s2_slot_len],
            &dbl[layout.s1_slot_len..layout.s1_slot_len + layout.s2_slot_len],
        );
    }
    s2_deg_f
}

fn build_step3_local<P: Params>(
    layout: &BatchLayout,
    s2_deg_f: &[u8],
    r1: &Round1Output,
) -> (Vec<u8>, Vec<Vec<u8>>) {
    let t_slot_len = P::O * P::O;
    let mut s3_local_2f = Vec::with_capacity(layout.try_b * t_slot_len);
    let mut h_shares = Vec::with_capacity(layout.try_b);
    for b in 0..layout.try_b {
        let s_b = &r1.masks[b][P::V + P::M * P::M..];
        let off2 = b * layout.s2_slot_len;
        let rah_f = &s2_deg_f[off2..off2 + layout.s2_slot_len];
        let mut ra_f = vec![0u8; P::M * P::O];
        let mut h_f = vec![0u8; P::M];
        for row in 0..P::M {
            ra_f[row * P::O..(row + 1) * P::O]
                .copy_from_slice(&rah_f[row * (P::O + 1)..row * (P::O + 1) + P::O]);
            h_f[row] = rah_f[row * (P::O + 1) + P::O];
        }
        let mut t_2f = gf256_matmul(&ra_f, P::M, P::O, s_b, P::O);
        wipe_bytes(&mut ra_f);
        xor_bytes_in_place(&mut t_2f, &r1.zeros_2f[b][..t_slot_len]);
        s3_local_2f.extend_from_slice(&t_2f);
        h_shares.push(h_f);
    }
    (s3_local_2f, h_shares)
}

#[allow(clippy::too_many_arguments)]
async fn run_batch_active_audit<E, Pk, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    batch_salt_seed: &[u8; 16],
    layout: &BatchLayout,
    active_ids: &[usize],
    code_f: &RsCode,
    code_2f: &RsCode,
    code_sign: &RsCode,
    r1: &Round1Output,
    king1: usize,
    king2: usize,
    king3: usize,
    s1_local_2f: &[u8],
    s2_local_2f: &[u8],
    s3_local_2f: &[u8],
    s1_opened: &mut Vec<u8>,
    s2_opened: &mut Vec<u8>,
    s3_opened: &mut Vec<u8>,
    #[cfg(test)] flip_audit_king_hash: bool,
) -> Result<(), RoundFault>
where
    E: Clock,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let mut deg_f_concat =
        Vec::with_capacity(layout.try_b * (layout.mask_slot_len + layout.dbl_slot_len));
    let mut zero_2f_concat =
        Vec::with_capacity(layout.try_b * (layout.dbl_slot_len + layout.t_zero_len));
    for b in 0..layout.try_b {
        deg_f_concat.extend_from_slice(&r1.masks[b]);
        deg_f_concat.extend_from_slice(&r1.dbl_lo[b]);
        let z_start = zero_2f_concat.len();
        zero_2f_concat.extend_from_slice(&r1.dbl_lo[b]);
        xor_bytes_in_place(
            &mut zero_2f_concat[z_start..z_start + layout.dbl_slot_len],
            &r1.dbl_hi[b],
        );
        zero_2f_concat.extend_from_slice(&r1.zeros_2f[b]);
    }
    let mut zeros_sig_concat = Vec::with_capacity(if layout.sig_zero_len > 0 {
        layout.try_b * layout.sig_zero_len
    } else {
        0
    });
    if layout.sig_zero_len > 0 {
        for zs in r1.zeros_sig.iter().take(layout.try_b) {
            zeros_sig_concat.extend_from_slice(zs);
        }
    }
    #[cfg(not(test))]
    let flip_audit_king_hash = false;
    let mut king_checks = [
        (king1, s1_local_2f, s1_opened),
        (king2, s2_local_2f, s2_opened),
        (king3, s3_local_2f, s3_opened),
    ];
    let res = p2p_active_audit(
        clock,
        chan,
        round,
        28,
        layout.degree,
        batch_salt_seed,
        active_ids,
        code_f,
        code_2f,
        &deg_f_concat,
        &r1.audit_blind_16,
        Some((&zero_2f_concat, &r1.z2f_blind_16)),
        if layout.sig_zero_len > 0 {
            Some((code_sign, &zeros_sig_concat, &r1.zsig_blind_16))
        } else {
            None
        },
        None,
        &mut king_checks,
        flip_audit_king_hash,
    )
    .await;
    wipe_bytes(&mut deg_f_concat);
    wipe_bytes(&mut zero_2f_concat);
    wipe_bytes(&mut zeros_sig_concat);
    res
}

fn build_m_sig_local<P: Params>(
    layout: &BatchLayout,
    valid_with_inv: &[(usize, Vec<u8>)],
    s1_deg_f: &[u8],
    h_shares: &[Vec<u8>],
    masks: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(valid_with_inv.len());
    for &(b, ref t_inv) in valid_with_inv {
        let v_b = &masks[b][..P::V];
        let r_b = &masks[b][P::V..P::V + P::M * P::M];
        let s_b = &masks[b][P::V + P::M * P::M..];
        let off1 = b * layout.s1_slot_len;
        let sp_f = &s1_deg_f[off1 + P::M + P::M * P::O..off1 + layout.s1_slot_len];

        let top_u = gf256_matmul(sp_f, P::V, P::O, t_inv, P::O);
        let bot_u = gf256_matmul(s_b, P::O, P::O, t_inv, P::O);
        let mut u_f = Vec::with_capacity(P::N * P::O);
        u_f.extend_from_slice(&top_u);
        u_f.extend_from_slice(&bot_u);

        let mut rh_f = vec![0u8; P::O * (P::M + 1)];
        for row in 0..P::O {
            rh_f[row * (P::M + 1)..row * (P::M + 1) + P::M]
                .copy_from_slice(&r_b[row * P::M..(row + 1) * P::M]);
            rh_f[row * (P::M + 1) + P::M] = h_shares[b][row];
        }

        let mut m_rm = gf256_matmul(&u_f, P::N, P::O, &rh_f, P::M + 1);
        wipe_bytes(&mut u_f);
        wipe_bytes(&mut rh_f);
        let mut m_cm = vec![0u8; layout.m_sig_len];
        for col in 0..=P::M {
            let dst = &mut m_cm[col * P::N..(col + 1) * P::N];
            for row in 0..P::N {
                dst[row] = m_rm[row * (P::M + 1) + col];
            }
        }
        wipe_bytes(&mut m_rm);
        xor_bytes_in_place(&mut m_cm[P::M * P::N..P::M * P::N + P::V], v_b);
        out.push(m_cm);
    }
    out
}
