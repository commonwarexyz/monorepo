//! Network-attached P2P Distributed Key Generation (DKG) ceremony for Classic UOV Vinaigrette.
//!
//! Drives [`DkgParticipant`] over [`P2pTransport`] with:
//! - Joint commit-reveal of public `seed_pk` and post-dealing audit challenge seed.
//! - Pairwise symmetric PRG seed setup and PRG-seeded Vandermonde dealing of `O` + degree-`f`
//!   audit blind.
//! - Per-verifier MAC key sharing (`verifier_alpha_shares`).
//! - Mandatory degree-`2f` zero-sharing `z_p3` masking `P3(x)` (preventing char-2 odd-degree
//!   key recovery) and blinded active 128-bit RLC verification of `O`, `alpha_v`, `z_p3(0) == 0`,
//!   and the King's opened `P3`.

use commonware_consensus::simplex::scheme::vinaigrette::mpc::{
    AUDIT_CHAL_DOMAIN, MAX_PROTOCOL_RETRIES, P2pError, P2pProtocolReport, ROUND_TIMEOUT,
    RoundFault, SEED_COMMIT_DOMAIN,
    audit::{p2p_active_audit, run_king_zero_leakage_dispute},
    prg::{
        p2p_commit_reveal_seed16, p2p_prg_random_batch_mapped, p2p_prg_zero_share_batch_mapped,
        p2p_setup_pair_seeds,
    },
    transport::P2pTransport,
    wipe_bytes,
};
use commonware_cryptography::{
    PublicKey,
    vinaigrette::{
        MacKeySize, Params, VerifierMacKey,
        distributed::{DistributedKeyShare, RsCode, shamir_deal_gf256, verifier_alpha_pows_bytes},
        dkg::{DkgParticipant, validate_committee},
    },
};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::Clock;
use commonware_utils::{Faults, ordered::Set};
use rand_core::CryptoRng;

/// Test-only fault injection hooks for P2P DKG adversarial tests.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DkgFaultConfig {
    pub corrupt_king_broadcast: bool,
    pub flip_audit_king_hash: bool,
}

/// Runs a networked P2P DKG ceremony under fault model `M` (`N3f1` or `N5f1`) over
/// `commonware-p2p`, returning this validator's isolated [`DistributedKeyShare`].
#[allow(clippy::too_many_arguments)]
pub async fn run_p2p_dkg<E, Pk, P, M, S, R, B>(
    mut context: E,
    session_id: u64,
    participants: Set<Pk>,
    my_idx: usize,
    mac_key_size: MacKeySize,
    sender: S,
    receiver: R,
    blocker: B,
) -> Result<(DistributedKeyShare<P>, P2pProtocolReport<Pk>), P2pError>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    M: Faults,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    run_p2p_dkg_inner::<E, Pk, P, M, S, R, B>(
        &mut context,
        session_id,
        participants,
        my_idx,
        mac_key_size,
        sender,
        receiver,
        blocker,
        #[cfg(test)]
        DkgFaultConfig::default(),
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_p2p_dkg_with_fault<E, Pk, P, M, S, R, B>(
    context: &mut E,
    session_id: u64,
    participants: Set<Pk>,
    my_idx: usize,
    mac_key_size: MacKeySize,
    sender: S,
    receiver: R,
    blocker: B,
    fault: DkgFaultConfig,
) -> Result<(DistributedKeyShare<P>, P2pProtocolReport<Pk>), P2pError>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    M: Faults,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    run_p2p_dkg_inner::<E, Pk, P, M, S, R, B>(
        context,
        session_id,
        participants,
        my_idx,
        mac_key_size,
        sender,
        receiver,
        blocker,
        fault,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_p2p_dkg_inner<E, Pk, P, M, S, R, B>(
    context: &mut E,
    session_id: u64,
    participants: Set<Pk>,
    my_idx: usize,
    mac_key_size: MacKeySize,
    sender: S,
    receiver: R,
    blocker: B,
    #[cfg(test)] fault: DkgFaultConfig,
) -> Result<(DistributedKeyShare<P>, P2pProtocolReport<Pk>), P2pError>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    M: Faults,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let n = participants.len();
    let (degree, signing_threshold) = validate_committee::<M>(n)?;
    if my_idx >= n {
        return Err(P2pError::InvalidParticipant(my_idx));
    }
    let mut chan = P2pTransport::new(
        session_id,
        participants,
        Some(my_idx),
        sender,
        receiver,
        blocker,
    );
    let mut active_ids: Vec<usize> = (0..n).collect();

    for attempt in 0..MAX_PROTOCOL_RETRIES {
        if !active_ids.contains(&my_idx) {
            return Err(P2pError::InvalidParticipant(my_idx));
        }
        if active_ids.len() < signing_threshold {
            return Err(P2pError::InsufficientHonest {
                remaining: active_ids.len(),
                required: signing_threshold,
            });
        }
        let res = run_dkg_attempt::<E, Pk, P, S, R, B>(
            context,
            &mut chan,
            session_id,
            attempt,
            n,
            degree,
            signing_threshold,
            my_idx,
            mac_key_size,
            &active_ids,
            #[cfg(test)]
            fault,
        )
        .await;

        match res {
            Ok(key) => return Ok((key, chan.report())),
            Err(RoundFault::Fatal(e)) => return Err(e),
            Err(RoundFault::Blamed(cheaters)) => {
                for id in cheaters {
                    chan.block_peer(id);
                    active_ids.retain(|&x| x != id);
                }
            }
            Err(RoundFault::TimedOut(missing)) => {
                for id in missing {
                    active_ids.retain(|&x| x != id);
                }
            }
            Err(
                RoundFault::KingDispute { .. } | RoundFault::Round1AuditFailed | RoundFault::Retry,
            ) => {}
        }
    }

    Err(P2pError::InsufficientHonest {
        remaining: active_ids.len(),
        required: signing_threshold,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_dkg_attempt<E, Pk, P, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    session_id: u64,
    attempt: usize,
    n: usize,
    degree: usize,
    signing_threshold: usize,
    my_idx: usize,
    mac_key_size: MacKeySize,
    active_ids: &[usize],
    #[cfg(test)] fault: DkgFaultConfig,
) -> Result<DistributedKeyShare<P>, RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let code_f = RsCode::new(active_ids, degree).map_err(P2pError::Crypto)?;
    let code_2f = RsCode::new(active_ids, 2 * degree).map_err(P2pError::Crypto)?;
    let my_pos = active_ids
        .iter()
        .position(|&id| id == my_idx)
        .expect("my_idx active");
    let rbase = (attempt as u32) * 32 + 1;

    // 1. Joint commit-reveal of public seed_pk (16 bytes).
    let seed_pk = p2p_commit_reveal_seed16(
        context,
        chan,
        rbase,
        1,
        SEED_COMMIT_DOMAIN,
        my_idx,
        active_ids,
    )
    .await?;

    // 2. Pairwise symmetric 16-byte PRG seeds.
    let pair_seeds =
        p2p_setup_pair_seeds(context, chan, rbase + 2, 3, n, my_idx, active_ids).await?;

    // 3. Deal secret oil matrix O (V x O) + fresh 16-byte degree-f audit blind.
    let mut o_and_blind = p2p_prg_random_batch_mapped(
        context,
        chan,
        rbase + 3,
        4,
        session_id ^ ((attempt as u64) << 32) ^ 1,
        my_pos,
        &pair_seeds,
        active_ids,
        active_ids,
        degree,
        P::V * P::O + 16,
        1,
    )
    .await?;
    let mut o_share = o_and_blind.pop().unwrap();
    let mut audit_blind_16 = o_share.split_off(P::V * P::O);

    // 4. Local verifier MAC key generation and degree-f sharing of alpha power vectors.
    let verifier_mac_key = VerifierMacKey::<P>::random(context);
    let mut my_alpha_pows = verifier_alpha_pows_bytes::<P>(&verifier_mac_key, mac_key_size);
    let alpha_len = my_alpha_pows.len();
    let mut dealt_alpha = shamir_deal_gf256(context, &my_alpha_pows, degree, active_ids);
    wipe_bytes(&mut my_alpha_pows);
    let recv_alpha = chan
        .p2p_exchange_timed(
            context,
            rbase + 4,
            5,
            &dealt_alpha,
            active_ids,
            ROUND_TIMEOUT,
        )
        .await?;
    for v in &mut dealt_alpha {
        wipe_bytes(v);
    }
    let mut verifier_alpha_shares = vec![vec![0u8; alpha_len]; n];
    for (&d_id, msg) in active_ids.iter().zip(recv_alpha) {
        if msg.len() != alpha_len {
            return Err(RoundFault::Blamed(vec![d_id]));
        }
        verifier_alpha_shares[d_id] = msg;
    }

    // 5. Mandatory degree-2f zero-sharing z_p3 (+ 16 B zero blind) and masked P3 derivation.
    let mut z_p3_all = p2p_prg_zero_share_batch_mapped(
        context,
        chan,
        rbase + 5,
        6,
        session_id ^ ((attempt as u64) << 32) ^ 2,
        my_pos,
        &pair_seeds,
        active_ids,
        active_ids,
        degree,
        P::P3_BYTES + 16,
        1,
    )
    .await?;
    let mut z_p3 = z_p3_all.pop().unwrap();
    let mut z_p3_blind_16 = z_p3.split_off(P::P3_BYTES);
    let (l_share, mut p3_share) =
        DkgParticipant::<P>::derive_masked_shares(&seed_pk, &o_share, &z_p3)
            .map_err(P2pError::Crypto)?;

    // 6. Direct King-DN opening of P3 BEFORE revealing audit_seed so the King cannot predict
    // the 128-bit RLC challenge vector when choosing p3_pub.
    let king_id = active_ids[(attempt + (session_id as usize)) % active_ids.len()];
    #[cfg(test)]
    let corrupt_king = fault.corrupt_king_broadcast && my_idx == king_id;
    #[cfg(not(test))]
    let corrupt_king = false;

    let mut p3_pub = match chan
        .p2p_king_open(
            context,
            rbase + 6,
            9,
            king_id,
            &p3_share,
            active_ids,
            &code_2f,
            corrupt_king,
        )
        .await
    {
        Ok(v) => v,
        Err(RoundFault::KingDispute { king_id }) => {
            let res = run_king_zero_leakage_dispute(
                context,
                chan,
                rbase + 8,
                10,
                degree,
                active_ids,
                &code_2f,
                king_id,
                &p3_share,
            )
            .await;
            wipe_bytes(&mut z_p3);
            wipe_bytes(&mut z_p3_blind_16);
            wipe_bytes(&mut audit_blind_16);
            wipe_bytes(&mut p3_share);
            return Err(res);
        }
        Err(e) => {
            wipe_bytes(&mut z_p3);
            wipe_bytes(&mut z_p3_blind_16);
            wipe_bytes(&mut audit_blind_16);
            wipe_bytes(&mut p3_share);
            return Err(e);
        }
    };

    // 7. Commit-reveal fresh audit_seed AFTER p3_pub is received, then run active RLC audit.
    let audit_seed = match p2p_commit_reveal_seed16(
        context,
        chan,
        rbase + 10,
        7,
        AUDIT_CHAL_DOMAIN,
        my_idx,
        active_ids,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            wipe_bytes(&mut z_p3);
            wipe_bytes(&mut z_p3_blind_16);
            wipe_bytes(&mut audit_blind_16);
            wipe_bytes(&mut p3_share);
            return Err(e);
        }
    };

    let mut deg_f_all = Vec::with_capacity(o_share.len() + active_ids.len() * alpha_len);
    deg_f_all.extend_from_slice(&o_share);
    for &id in active_ids {
        deg_f_all.extend_from_slice(&verifier_alpha_shares[id]);
    }
    #[cfg(test)]
    let flip_hash = fault.flip_audit_king_hash;
    #[cfg(not(test))]
    let flip_hash = false;
    let mut king_checks = [(king_id, p3_share.as_slice(), &mut p3_pub)];
    let audit_res = p2p_active_audit(
        context,
        chan,
        rbase + 12,
        11,
        degree,
        &audit_seed,
        active_ids,
        &code_f,
        &code_2f,
        &deg_f_all,
        &audit_blind_16,
        Some((&z_p3, &z_p3_blind_16)),
        None,
        None,
        &mut king_checks,
        flip_hash,
    )
    .await;
    wipe_bytes(&mut deg_f_all);
    wipe_bytes(&mut z_p3);
    wipe_bytes(&mut z_p3_blind_16);
    wipe_bytes(&mut audit_blind_16);
    wipe_bytes(&mut p3_share);
    audit_res?;

    DkgParticipant::<P>::finalize(
        n,
        degree,
        signing_threshold,
        my_idx,
        &seed_pk,
        &p3_pub,
        o_share,
        l_share,
        verifier_mac_key,
        mac_key_size,
        verifier_alpha_shares,
        pair_seeds,
    )
    .map_err(|e| RoundFault::Fatal(P2pError::Crypto(e)))
}
