//! Direct King-DN Steps 1, 2, and 3, always-on active RLC audit, equivocation share repair,
//! and delegation of all GF(256) matrix kernels to [`PresignCore`].

#[cfg(test)]
use super::super::TestFaultConfig;
use super::{
    super::{
        RoundFault, SALT_COMMIT_DOMAIN,
        audit::{
            p2p_active_audit, p2p_reveal_committed_seed, run_king_zero_leakage_dispute_checked,
            run_step1_zero_leakage_dispute,
        },
        hash32,
        transport::P2pTransport,
        wipe_bytes, wipe_vecs,
    },
    round1::{BatchLayout, ConflictGraph, Round1Output, attribute_round1_dealers},
};
use std::collections::BTreeSet;
use commonware_cryptography::{
    PublicKey,
    vinaigrette::{
        Params,
        distributed::{DistributedKeyShare, RsCode},
        presign::PresignCore,
        simd_ops::xor_bytes_in_place,
    },
};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::Clock;

/// Output of Steps 1-3 + active audit. Secret matrices are automatically zeroized on drop.
pub(crate) struct Steps123Output {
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
/// (repairing shares on King equivocation or attributing Round 1 dealer faults), and invokes
/// [`PresignCore::step3_invert_and_build_m_sig`].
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
    let mut s1_local_2f =
        PresignCore::<P>::step1_local_2f(key_share, &r1.masks, &r1.dbl_hi, layout.try_b);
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
    let mut s1_deg_f = PresignCore::<P>::step1_extract_deg_f(&s1_opened, &r1.dbl_lo, layout.try_b);

    // Step 2: [RA_b | h_b] = R_b * [A_b | y_b].
    #[allow(unused_mut)]
    let mut s2_local_2f =
        PresignCore::<P>::step2_local_2f(&r1.masks, &s1_deg_f, &r1.dbl_hi, layout.try_b);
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
            let prev = [(king1, s1_opened.as_slice())];
            let (fault_res, edges) = run_king_zero_leakage_dispute_checked(
                clock,
                chan,
                rbase + 10,
                97,
                layout.degree,
                active_ids,
                code_2f,
                king_id,
                &s2_local_2f,
                &prev,
            )
            .await;
            return Err(resolve_dispute_with_conflicts(
                fault_res,
                edges,
                layout.degree,
                conflicts,
            ));
        }
        Err(e) => {
            wipe_bytes(&mut s1_deg_f);
            return Err(e);
        }
    };
    let mut s2_deg_f = PresignCore::<P>::step2_extract_deg_f(&s2_opened, &r1.dbl_lo, layout.try_b);

    // Step 3: T_b = RA_b * S_b + [0]_{2f} (no double-sharing needed).
    #[allow(unused_mut)]
    let (mut s3_local_2f, mut h_shares) =
        PresignCore::<P>::step3_local_2f(&r1.masks, &s2_deg_f, &r1.zeros_2f, layout.try_b);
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
            let prev = [(king1, s1_opened.as_slice()), (king2, s2_opened.as_slice())];
            let (fault_res, edges) = run_king_zero_leakage_dispute_checked(
                clock,
                chan,
                rbase + 14,
                98,
                layout.degree,
                active_ids,
                code_2f,
                king_id,
                &s3_local_2f,
                &prev,
            )
            .await;
            return Err(resolve_dispute_with_conflicts(
                fault_res,
                edges,
                layout.degree,
                conflicts,
            ));
        }
        Err(e) => {
            wipe_bytes(&mut s1_deg_f);
            wipe_bytes(&mut s2_deg_f);
            wipe_vecs(&mut h_shares);
            return Err(e);
        }
    };

    // Reveal the Round-1 committed audit_seed ONLY AFTER Kings 1-3 have broadcast so no King
    // can predict the 128-bit RLC challenge vectors.
    let audit_seed = match p2p_reveal_committed_seed(
        clock,
        chan,
        rbase + 16,
        35,
        &r1.my_audit_seed,
        &r1.audit_commits,
        active_ids,
    )
    .await
    {
        Ok(s) => s,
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
        rbase + 17,
        &audit_seed,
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
                    rbase + 20,
                    attempt,
                    &audit_seed,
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
        s1_deg_f = PresignCore::<P>::step1_extract_deg_f(&s1_opened, &r1.dbl_lo, layout.try_b);
    }
    if s2_opened != s2_before {
        s2_deg_f = PresignCore::<P>::step2_extract_deg_f(&s2_opened, &r1.dbl_lo, layout.try_b);
        h_shares = PresignCore::<P>::extract_h_shares(&s2_deg_f, layout.try_b);
    }

    let (valid_slots, m_sig_local_cm) = PresignCore::<P>::step3_invert_and_build_m_sig(
        &s3_opened,
        remaining_slots,
        layout.try_b,
        &s1_deg_f,
        &h_shares,
        &r1.masks,
    );
    wipe_bytes(&mut s1_deg_f);
    wipe_bytes(&mut s2_deg_f);
    wipe_vecs(&mut h_shares);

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
        valid_slots,
        m_sig_local_cm,
        slot_salts,
    })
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

fn resolve_dispute_with_conflicts(
    fault: RoundFault,
    edges: Vec<(usize, usize)>,
    degree: usize,
    conflicts: &mut ConflictGraph,
) -> RoundFault {
    for (prev_king, minor_peer) in edges {
        conflicts.record_conflict(prev_king, minor_peer);
    }
    if matches!(fault, RoundFault::Retry) {
        let mut proven = BTreeSet::new();
        conflicts.collect_proven_cheaters(degree, &mut proven);
        if !proven.is_empty() {
            return RoundFault::Blamed(proven.into_iter().collect());
        }
    }
    fault
}
