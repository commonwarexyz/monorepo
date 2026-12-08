//! Network-attached proactive constant-`cpk` epoch resharing ceremony for Classic UOV
//! Vinaigrette.
//!
//! Drives [`ReshareDealer`] and [`ResharePlayer`] over [`P2pTransport`], supporting arbitrary
//! committee reconfiguration (growing, shrinking, disjoint, or fault-model switching between
//! `N3f1` and `N5f1`) while preserving the exact same compact public key `cpk`.

use commonware_consensus::simplex::scheme::vinaigrette::mpc::{
    AUDIT_CHAL_DOMAIN, MAX_PROTOCOL_RETRIES, P2pError, P2pProtocolReport, ROUND_TIMEOUT,
    RoundFault,
    audit::p2p_active_audit,
    hash32,
    prg::{p2p_commit_reveal_seed16, p2p_prg_random_batch_mapped, p2p_prg_zero_share_batch_mapped},
    transport::P2pTransport,
    wipe_bytes,
};
use commonware_cryptography::{
    PublicKey,
    vinaigrette::{
        Error as VinaigretteError, MacKeySize, Params, VerifierMacKey,
        distributed::{DistributedKeyShare, RsCode, shamir_deal_gf256, verifier_alpha_pows_bytes},
        dkg::{ReshareDealer, ResharePlayer, validate_committee},
        simd_ops::xor_bytes_in_place,
        uov::ExpandedPublicKey,
    },
};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::Clock;
use commonware_utils::{Faults, ordered::Set};
use rand_core::CryptoRng;

const RESHARE_CHAL_DOMAIN: &[u8] = b"_COMMONWARE_GLUE_VINAIGRETTE_RESHARE_CHAL";

/// Test-only fault injection hooks for P2P proactive resharing adversarial tests.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ReshareFaultConfig {
    /// Corrupt this old dealer's `o_share` before resharing (off-polynomial old secret).
    pub corrupt_old_secret: bool,
    /// Deal completely inconsistent (random per-player, non-degree-`new_deg`) shares as old dealer.
    pub inconsistent_old_dealer: bool,
}

/// Output returned by [`run_p2p_reshare`].
pub struct ReshareOutput<P: Params, Pk: PublicKey> {
    /// New epoch's distributed key share if this node belongs to the new committee.
    pub share: Option<DistributedKeyShare<P>>,
    /// Compact bitmask of the verified old-committee dealer positions whose contributions
    /// produced the new epoch's shares (non-empty for new committee members).
    pub dealer_mask: Vec<u8>,
    /// Blame/telemetry report from the P2P ceremony.
    pub report: P2pProtocolReport<Pk>,
}

/// Encodes sorted old-committee dealer local positions into a compact little-endian bitmask
/// of length `n_old.div_ceil(8)`.
pub fn encode_dealer_mask(n_old: usize, honest_old_pos: &[usize]) -> Vec<u8> {
    let mut mask = vec![0u8; n_old.div_ceil(8)];
    for &p in honest_old_pos {
        if p < n_old {
            mask[p / 8] |= 1u8 << (p % 8);
        }
    }
    mask
}

/// Proactive epoch resharing from an old committee (under `MOld`) to an arbitrary new
/// committee (under `MNew`), preserving the **exact same constant compact public key `cpk`**.
///
/// Tolerates up to `f_old` offline or Byzantine old dealers via timed best-effort dealing and
/// zero-knowledge blinded Reed-Solomon verification, and tolerates up to `f_new` offline or
/// faulty new-committee players via an active-set retry loop across Rounds 2-5 while keeping
/// `active_new.len() >= new_t`. Masks `P3(x)` with a verified degree-`2 * new_deg`
/// zero-sharing `z_p3` before opening via rotating Kings.
#[allow(clippy::too_many_arguments)]
pub async fn run_p2p_reshare<E, Pk, P, MOld, MNew, S, R, B>(
    mut context: E,
    session_id: u64,
    all_participants: Set<Pk>,
    old_indices: &[usize],
    new_indices: &[usize],
    my_global_idx: usize,
    old_share: Option<&DistributedKeyShare<P>>,
    cpk: &[u8],
    mac_key_size: MacKeySize,
    sender: S,
    receiver: R,
    blocker: B,
) -> Result<ReshareOutput<P, Pk>, P2pError>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    MOld: Faults,
    MNew: Faults,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    run_p2p_reshare_inner::<E, Pk, P, MOld, MNew, S, R, B>(
        &mut context,
        session_id,
        all_participants,
        old_indices,
        new_indices,
        my_global_idx,
        old_share,
        cpk,
        mac_key_size,
        sender,
        receiver,
        blocker,
        #[cfg(test)]
        ReshareFaultConfig::default(),
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_p2p_reshare_with_fault<E, Pk, P, MOld, MNew, S, R, B>(
    context: &mut E,
    session_id: u64,
    all_participants: Set<Pk>,
    old_indices: &[usize],
    new_indices: &[usize],
    my_global_idx: usize,
    old_share: Option<&DistributedKeyShare<P>>,
    cpk: &[u8],
    mac_key_size: MacKeySize,
    sender: S,
    receiver: R,
    blocker: B,
    fault: ReshareFaultConfig,
) -> Result<ReshareOutput<P, Pk>, P2pError>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    MOld: Faults,
    MNew: Faults,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    run_p2p_reshare_inner::<E, Pk, P, MOld, MNew, S, R, B>(
        context,
        session_id,
        all_participants,
        old_indices,
        new_indices,
        my_global_idx,
        old_share,
        cpk,
        mac_key_size,
        sender,
        receiver,
        blocker,
        fault,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_p2p_reshare_inner<E, Pk, P, MOld, MNew, S, R, B>(
    context: &mut E,
    session_id: u64,
    all_participants: Set<Pk>,
    old_indices: &[usize],
    new_indices: &[usize],
    my_global_idx: usize,
    old_share: Option<&DistributedKeyShare<P>>,
    cpk: &[u8],
    mac_key_size: MacKeySize,
    sender: S,
    receiver: R,
    blocker: B,
    #[cfg(test)] fault: ReshareFaultConfig,
) -> Result<ReshareOutput<P, Pk>, P2pError>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    MOld: Faults,
    MNew: Faults,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let n_old = old_indices.len();
    let n_new = new_indices.len();
    let (old_deg, _) = validate_committee::<MOld>(n_old)?;
    let (new_deg, new_t) = validate_committee::<MNew>(n_new)?;
    let epk = ExpandedPublicKey::<P>::from_compact(cpk)
        .ok_or(P2pError::Crypto(VinaigretteError::InvalidPublicKey))?;

    let mut chan = P2pTransport::new(
        session_id,
        all_participants,
        Some(my_global_idx),
        sender,
        receiver,
        blocker,
    );

    let new_local_ids: Vec<usize> = (0..n_new).collect();
    let my_new_pos = new_indices.iter().position(|&g| g == my_global_idx);

    // Round 1: Old dealers reshare their O_share at degree new_deg to every new member.
    if let Some(old_sk) = old_share {
        deal_as_old_member::<E, Pk, P, S, R, B>(
            context,
            &mut chan,
            old_sk,
            new_deg,
            new_indices,
            &new_local_ids,
            #[cfg(test)]
            fault,
        )?;
    }

    let Some(my_new_idx) = my_new_pos else {
        return Ok(ReshareOutput {
            share: None,
            dealer_mask: Vec::new(),
            report: chan.report(),
        });
    };

    // Receive shares from online old dealers (best-effort timed so <= f_old offline never hangs).
    let recv_old = chan
        .recv_from_set_best_effort(context, 1, 10, old_indices, ROUND_TIMEOUT)
        .await?;
    let o_len = P::V * P::O;
    let mut valid_old_pos = Vec::with_capacity(n_old);
    for (pos, opt_msg) in recv_old.iter().enumerate() {
        if let Some(msg) = opt_msg {
            if msg.len() == o_len {
                valid_old_pos.push(pos);
            } else {
                chan.block_peer(old_indices[pos]);
            }
        }
    }
    if valid_old_pos.len() <= old_deg {
        return Err(P2pError::InsufficientHonest {
            remaining: valid_old_pos.len(),
            required: old_deg + 1,
        });
    }

    // Active-set retry loop over Rounds 2-5 so up to f_new offline or faulty new-committee
    // players are excluded cleanly while active_new_local.len() >= new_t.
    let min_active_new = new_t.max(2 * new_deg + 1);
    let mut active_new_local: Vec<usize> = new_local_ids;

    for attempt in 0..MAX_PROTOCOL_RETRIES {
        if !active_new_local.contains(&my_new_idx) {
            return Err(P2pError::InvalidParticipant(my_global_idx));
        }
        if active_new_local.len() < min_active_new {
            return Err(P2pError::InsufficientHonest {
                remaining: active_new_local.len(),
                required: min_active_new,
            });
        }
        let active_new_g: Vec<usize> = active_new_local.iter().map(|&p| new_indices[p]).collect();
        let rbase = 16 + (attempt as u32) * 256;

        let res = run_reshare_new_committee_attempt::<E, Pk, P, S, R, B>(
            context,
            &mut chan,
            session_id,
            attempt,
            rbase,
            my_global_idx,
            my_new_idx,
            old_deg,
            new_deg,
            new_t,
            old_indices,
            new_indices,
            &active_new_local,
            &active_new_g,
            &recv_old,
            &valid_old_pos,
            cpk,
            &epk,
            mac_key_size,
        )
        .await;

        match res {
            Ok((key_share, dealer_mask)) => {
                return Ok(ReshareOutput {
                    share: Some(key_share),
                    dealer_mask,
                    report: chan.report(),
                });
            }
            Err(RoundFault::Fatal(e)) => return Err(e),
            Err(RoundFault::Blamed(cheaters_g)) => {
                for g in cheaters_g {
                    chan.block_peer(g);
                    if let Some(lp) = new_indices.iter().position(|&x| x == g) {
                        active_new_local.retain(|&x| x != lp);
                    }
                }
            }
            Err(RoundFault::TimedOut(missing_g)) => {
                for g in missing_g {
                    if let Some(lp) = new_indices.iter().position(|&x| x == g) {
                        active_new_local.retain(|&x| x != lp);
                    }
                }
            }
            Err(
                RoundFault::KingDispute { .. } | RoundFault::Round1AuditFailed | RoundFault::Retry,
            ) => {}
        }
    }

    Err(P2pError::InsufficientHonest {
        remaining: active_new_local.len(),
        required: min_active_new,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_reshare_new_committee_attempt<E, Pk, P, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    session_id: u64,
    attempt: usize,
    rbase: u32,
    my_global_idx: usize,
    my_new_idx: usize,
    old_deg: usize,
    new_deg: usize,
    new_t: usize,
    old_indices: &[usize],
    new_indices: &[usize],
    active_new_local: &[usize],
    active_new_g: &[usize],
    recv_old: &[Option<Vec<u8>>],
    valid_old_pos: &[usize],
    cpk: &[u8],
    epk: &ExpandedPublicKey<P>,
    mac_key_size: MacKeySize,
) -> Result<(DistributedKeyShare<P>, Vec<u8>), RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let n_old = old_indices.len();
    let n_new = new_indices.len();

    // Round 2a (symmetric all-to-all): Joint commit-reveal of the old-dealer RLC challenge seed.
    // Running an all-to-all round first ensures all online new members observe the exact same
    // set of offline peers before any asymmetric pairwise exchange.
    let chal_seed = p2p_commit_reveal_seed16(
        context,
        chan,
        rbase,
        12,
        RESHARE_CHAL_DOMAIN,
        my_global_idx,
        active_new_g,
    )
    .await?;

    // Round 2b: Pairwise PRG seeds among active new committee members.
    let pair_seeds = setup_new_committee_pair_seeds(
        context,
        chan,
        rbase + 2,
        11,
        n_new,
        my_new_idx,
        active_new_local,
        active_new_g,
    )
    .await?;

    // Round 3: Zero-knowledge blinded old-dealer consistency check via ResharePlayer
    // (fixed-size bitmask encoding prevents asymmetric valid_old_pos from causing mutual bans).
    let honest_old_pos = verify_online_old_dealers::<E, Pk, P, S, R, B>(
        context,
        chan,
        rbase + 3,
        &chal_seed,
        cpk,
        old_deg,
        new_deg,
        old_indices,
        active_new_g,
        active_new_local,
        recv_old,
        valid_old_pos,
    )
    .await?;

    let honest_pairs: Vec<(usize, &[u8])> = honest_old_pos
        .iter()
        .filter_map(|&p| recv_old[p].as_ref().map(|m| (p, m.as_slice())))
        .collect();
    if honest_pairs.len() <= old_deg {
        return Err(RoundFault::Fatal(P2pError::InsufficientHonest {
            remaining: honest_pairs.len(),
            required: old_deg + 1,
        }));
    }
    let o_share = ResharePlayer::<P>::interpolate_o_share(&honest_pairs, old_deg)
        .map_err(P2pError::Crypto)?;

    // Exclude any overlapping Byzantine old dealer that was just blocked in Round 3 so
    // the remaining honest new-committee supermajority completes Rounds 4 and 5 cleanly.
    let round4_local: Vec<usize> = active_new_local
        .iter()
        .copied()
        .filter(|&p| !chan.is_blamed(new_indices[p]))
        .collect();
    let round4_g: Vec<usize> = round4_local.iter().map(|&p| new_indices[p]).collect();
    if round4_local.len() <= 2 * new_deg {
        return Err(RoundFault::Fatal(P2pError::InsufficientHonest {
            remaining: round4_local.len(),
            required: 2 * new_deg + 1,
        }));
    }
    let Some(my_active_pos) = round4_local.iter().position(|&p| p == my_new_idx) else {
        return Err(RoundFault::Fatal(P2pError::InvalidParticipant(
            my_global_idx,
        )));
    };
    let code_active_f = RsCode::new(&round4_local, new_deg).map_err(P2pError::Crypto)?;
    let code_active_2f = RsCode::new(&round4_local, 2 * new_deg).map_err(P2pError::Crypto)?;

    // Round 4: Fresh per-epoch verifier MAC keys for the new committee (exchanged before the
    // Round 5 active audit so both O and all verifier_alpha_shares are jointly degree-f audited).
    let verifier_mac_key = VerifierMacKey::<P>::random(context);
    let mut my_alpha_pows = verifier_alpha_pows_bytes::<P>(&verifier_mac_key, mac_key_size);
    let alpha_len = my_alpha_pows.len();
    let mut dealt_alpha = shamir_deal_gf256(context, &my_alpha_pows, new_deg, &round4_local);
    wipe_bytes(&mut my_alpha_pows);
    let recv_alpha = chan
        .p2p_exchange_timed(
            context,
            rbase + 6,
            22,
            &dealt_alpha,
            &round4_g,
            ROUND_TIMEOUT,
        )
        .await?;
    for v in &mut dealt_alpha {
        wipe_bytes(v);
    }
    let mut verifier_alpha_shares = vec![vec![0u8; alpha_len]; n_new];
    let mut bad_alpha = Vec::new();
    for (&local_p, msg) in round4_local.iter().zip(recv_alpha) {
        if msg.len() != alpha_len {
            bad_alpha.push(new_indices[local_p]);
        } else {
            verifier_alpha_shares[local_p] = msg;
        }
    }
    if !bad_alpha.is_empty() {
        return Err(RoundFault::Blamed(bad_alpha));
    }

    let mut deg_f_all = Vec::with_capacity(o_share.len() + round4_local.len() * alpha_len);
    deg_f_all.extend_from_slice(&o_share);
    for &local_p in &round4_local {
        deg_f_all.extend_from_slice(&verifier_alpha_shares[local_p]);
    }

    // Round 5: Masked degree-(2*new_deg) P3 opening & post-opening unpredictable-seed active
    // audit covering O, all verifier_alpha_shares, z_p3(0)==0, and P3 against constant cpk.
    let p3_res = open_and_verify_masked_p3::<E, Pk, P, S, R, B>(
        context,
        chan,
        session_id ^ ((attempt as u64) << 40),
        rbase + 8,
        my_global_idx,
        my_active_pos,
        new_deg,
        &round4_g,
        &round4_local,
        &pair_seeds,
        &code_active_f,
        &code_active_2f,
        cpk,
        epk,
        &o_share,
        &deg_f_all,
    )
    .await;
    wipe_bytes(&mut deg_f_all);
    let (l_share, p3_pub) = p3_res?;

    let key_share = ResharePlayer::<P>::verify_and_finalize(
        n_new,
        new_deg,
        new_t,
        my_new_idx,
        cpk,
        epk.clone(),
        &p3_pub,
        o_share,
        l_share,
        verifier_mac_key,
        mac_key_size,
        verifier_alpha_shares,
        pair_seeds,
    )
    .map_err(P2pError::Crypto)?;

    let dealer_mask = encode_dealer_mask(n_old, &honest_old_pos);
    Ok((key_share, dealer_mask))
}

#[allow(clippy::too_many_arguments)]
fn deal_as_old_member<E, Pk, P, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    old_sk: &DistributedKeyShare<P>,
    new_deg: usize,
    new_indices: &[usize],
    new_local_ids: &[usize],
    #[cfg(test)] fault: ReshareFaultConfig,
) -> Result<(), P2pError>
where
    E: CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let mut o_to_deal = old_sk.o_share.clone();
    #[cfg(test)]
    if fault.corrupt_old_secret && !o_to_deal.is_empty() {
        o_to_deal[0] ^= 0xA5;
    }
    #[allow(unused_mut)]
    let mut dealt = ReshareDealer::<P>::deal_o_share(context, &o_to_deal, new_deg, new_local_ids)?;
    wipe_bytes(&mut o_to_deal);
    #[cfg(test)]
    if fault.inconsistent_old_dealer {
        // Send independent random garbage to each new player (not a degree-new_deg polynomial).
        for sh in &mut dealt {
            context.fill_bytes(sh);
        }
    }
    for (&new_g, sh) in new_indices.iter().zip(dealt) {
        chan.send_framed(new_g, 1, 10, &sh)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn setup_new_committee_pair_seeds<E, Pk, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    n_new: usize,
    my_new_idx: usize,
    active_new_local: &[usize],
    active_new_g: &[usize],
) -> Result<Vec<[u8; 16]>, RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let mut pair_seeds = vec![[0u8; 16]; n_new];
    context.fill_bytes(&mut pair_seeds[my_new_idx]);
    let mut seed_send = Vec::new();
    let mut seed_expect = Vec::new();
    let mut expect_local = Vec::new();
    for (&local_p, &peer_g) in active_new_local.iter().zip(active_new_g) {
        if local_p > my_new_idx {
            let mut s = [0u8; 16];
            context.fill_bytes(&mut s);
            pair_seeds[local_p] = s;
            seed_send.push((peer_g, s.to_vec()));
        } else if local_p < my_new_idx {
            seed_expect.push(peer_g);
            expect_local.push(local_p);
        }
    }
    let seed_recv = chan
        .p2p_sparse_exchange_timed(context, round, tag, &seed_send, &seed_expect, ROUND_TIMEOUT)
        .await?;
    let mut bad = Vec::new();
    for ((&g_id, &local_p), msg) in seed_expect.iter().zip(&expect_local).zip(seed_recv) {
        if msg.len() != 16 {
            bad.push(g_id);
        } else {
            pair_seeds[local_p].copy_from_slice(&msg);
        }
    }
    if !bad.is_empty() {
        return Err(RoundFault::Blamed(bad));
    }
    Ok(pair_seeds)
}

#[allow(clippy::too_many_arguments)]
async fn verify_online_old_dealers<E, Pk, P, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    rbase: u32,
    chal_seed: &[u8; 16],
    cpk: &[u8],
    old_deg: usize,
    new_deg: usize,
    old_indices: &[usize],
    active_new_g: &[usize],
    active_new_local: &[usize],
    recv_old: &[Option<Vec<u8>>],
    valid_old_pos: &[usize],
) -> Result<Vec<usize>, RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let chal = hash32(RESHARE_CHAL_DOMAIN, &[chal_seed, cpk]);

    let mask_poly_len = (old_deg + 1) * 16;
    let mut my_mask_poly = vec![0u8; mask_poly_len];
    context.fill_bytes(&mut my_mask_poly);
    let dealt_mask = shamir_deal_gf256(context, &my_mask_poly, new_deg, active_new_local);
    wipe_bytes(&mut my_mask_poly);
    let recv_mask = chan
        .p2p_exchange_timed(context, rbase, 14, &dealt_mask, active_new_g, ROUND_TIMEOUT)
        .await?;
    let mut mask_poly_share = vec![0u8; mask_poly_len];
    let mut bad_mask = Vec::new();
    for (&g_id, m) in active_new_g.iter().zip(&recv_mask) {
        if m.len() != mask_poly_len {
            bad_mask.push(g_id);
        } else {
            xor_bytes_in_place(&mut mask_poly_share, m);
        }
    }
    if !bad_mask.is_empty() {
        wipe_bytes(&mut mask_poly_share);
        return Err(RoundFault::Blamed(bad_mask));
    }

    let n_old = old_indices.len();
    let old_pairs: Vec<(usize, &[u8])> = valid_old_pos
        .iter()
        .map(|&p| (p, recv_old[p].as_ref().unwrap().as_slice()))
        .collect();
    let local_blinded = ResharePlayer::<P>::compute_blinded_dealer_rlcs(
        &chal,
        &old_pairs,
        old_deg,
        &mask_poly_share,
    )
    .map_err(P2pError::Crypto)?;
    wipe_bytes(&mut mask_poly_share);

    // Encode a fixed-size bitmask + n_old * 16 B array so differing local receipt sets across
    // new members never cause length mismatches or mutual honest-peer bans.
    let mask_bytes = n_old.div_ceil(8);
    let expected_blinded_len = mask_bytes + n_old * 16;
    let mut my_blinded = vec![0u8; expected_blinded_len];
    for (idx, &d_pos) in valid_old_pos.iter().enumerate() {
        my_blinded[d_pos / 8] |= 1u8 << (d_pos % 8);
        let dst_off = mask_bytes + d_pos * 16;
        my_blinded[dst_off..dst_off + 16].copy_from_slice(&local_blinded[idx * 16..(idx + 1) * 16]);
    }

    let all_blinded = chan
        .p2p_broadcast_timed(
            context,
            rbase + 1,
            15,
            &my_blinded,
            active_new_g,
            ROUND_TIMEOUT,
        )
        .await?;
    let mut bad_blinded = Vec::new();
    for (&g_id, m) in active_new_g.iter().zip(&all_blinded) {
        if m.len() != expected_blinded_len {
            bad_blinded.push(g_id);
        }
    }
    if !bad_blinded.is_empty() {
        return Err(RoundFault::Blamed(bad_blinded));
    }

    // Decode each old dealer's blinded RLC over the active new peers that received it.
    // Prefer completely unanimous clean old dealers so a Byzantine old dealer that flips a
    // share for a single honest victim (producing a non-empty dec.cheaters) is excluded
    // rather than letting the victim interpolate a poisoned o_share.
    let min_reporters = active_new_local
        .len()
        .saturating_sub(new_deg)
        .max(new_deg + 1);
    let mut clean_old_pos = Vec::with_capacity(n_old);
    let mut clean_y = Vec::with_capacity(n_old);
    let mut disputed_old_pos = Vec::new();
    let mut disputed_y = Vec::new();

    for d_pos in 0..n_old {
        let mut rep_local = Vec::with_capacity(active_new_local.len());
        let mut refs: Vec<&[u8]> = Vec::with_capacity(active_new_local.len());
        let off = mask_bytes + d_pos * 16;
        for (p_idx, &local_id) in active_new_local.iter().enumerate() {
            let msg = &all_blinded[p_idx];
            if (msg[d_pos / 8] & (1u8 << (d_pos % 8))) != 0 {
                rep_local.push(local_id);
                refs.push(&msg[off..off + 16]);
            }
        }
        if rep_local.len() < min_reporters {
            continue;
        }
        let Ok(sub_code) = RsCode::new(&rep_local, new_deg) else {
            continue;
        };
        if rep_local.len() == active_new_local.len()
            && let Ok(secret) = sub_code.check_and_interpolate(&refs)
        {
            clean_old_pos.push(d_pos);
            clean_y.push(secret);
            continue;
        }
        match sub_code.decode_with_blame(&refs, sub_code.max_correctable_errors()) {
            Ok(dec) if dec.cheaters.is_empty() && rep_local.len() == active_new_local.len() => {
                clean_old_pos.push(d_pos);
                clean_y.push(dec.secret);
            }
            Ok(dec) => {
                disputed_old_pos.push(d_pos);
                disputed_y.push(dec.secret);
            }
            Err(_) => {
                chan.block_peer(old_indices[d_pos]);
            }
        }
    }

    let (consistent_old_pos, opened_y) = if clean_old_pos.len() > old_deg {
        (clean_old_pos, clean_y)
    } else {
        clean_old_pos.extend(disputed_old_pos);
        clean_y.extend(disputed_y);
        (clean_old_pos, clean_y)
    };
    if consistent_old_pos.len() <= old_deg {
        return Err(RoundFault::Fatal(P2pError::InsufficientHonest {
            remaining: consistent_old_pos.len(),
            required: old_deg + 1,
        }));
    }

    let ver = ResharePlayer::<P>::verify_old_dealers(&consistent_old_pos, old_deg, &opened_y)
        .map_err(P2pError::Crypto)?;
    for &cheater_local in &ver.cheater_local_ids {
        chan.block_peer(old_indices[cheater_local]);
    }
    if ver.honest_local_ids.len() <= old_deg {
        return Err(RoundFault::Fatal(P2pError::InsufficientHonest {
            remaining: ver.honest_local_ids.len(),
            required: old_deg + 1,
        }));
    }
    Ok(ver.honest_local_ids)
}

#[allow(clippy::too_many_arguments)]
async fn open_and_verify_masked_p3<E, Pk, P, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    session_id: u64,
    rbase_start: u32,
    my_global_idx: usize,
    my_new_idx: usize,
    new_deg: usize,
    new_indices: &[usize],
    new_local_ids: &[usize],
    pair_seeds: &[[u8; 16]],
    code_new_f: &RsCode,
    code_new_2f: &RsCode,
    cpk: &[u8],
    epk: &ExpandedPublicKey<P>,
    o_share: &[u8],
    deg_f_all: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let n_new = new_indices.len();
    for p3_attempt in 0..n_new.min(MAX_PROTOCOL_RETRIES) {
        let rbase = rbase_start + (p3_attempt as u32) * 10;
        let mut z_p3_all = match p2p_prg_zero_share_batch_mapped(
            context,
            chan,
            rbase,
            16,
            session_id ^ ((p3_attempt as u64) << 32) ^ 0x5033,
            my_new_idx,
            pair_seeds,
            new_indices,
            new_local_ids,
            new_deg,
            P::P3_BYTES + 16,
            1,
        )
        .await
        {
            Ok(v) => v,
            Err(e @ (RoundFault::TimedOut(_) | RoundFault::Blamed(_) | RoundFault::Fatal(_))) => {
                return Err(e);
            }
            Err(_) => continue,
        };
        let mut z_p3 = z_p3_all.pop().unwrap();
        let mut z_p3_blind_16 = z_p3.split_off(P::P3_BYTES);

        let mut audit_blinds = match p2p_prg_random_batch_mapped(
            context,
            chan,
            rbase + 1,
            17,
            session_id ^ ((p3_attempt as u64) << 32) ^ 0x5034,
            my_new_idx,
            pair_seeds,
            new_indices,
            new_local_ids,
            new_deg,
            16,
            1,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                wipe_bytes(&mut z_p3);
                wipe_bytes(&mut z_p3_blind_16);
                match e {
                    RoundFault::TimedOut(_) | RoundFault::Blamed(_) | RoundFault::Fatal(_) => {
                        return Err(e);
                    }
                    _ => continue,
                }
            }
        };
        let mut audit_blind_16 = audit_blinds.pop().unwrap();

        let (l_share, mut p3_share) =
            ResharePlayer::<P>::derive_masked_p3_share(epk, o_share, &z_p3)
                .map_err(P2pError::Crypto)?;
        let p3_king_g = new_indices[p3_attempt % n_new];
        let mut p3_pub = match chan
            .p2p_king_open(
                context,
                rbase + 2,
                20,
                p3_king_g,
                &p3_share,
                new_indices,
                code_new_2f,
                false,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                wipe_bytes(&mut z_p3);
                wipe_bytes(&mut z_p3_blind_16);
                wipe_bytes(&mut audit_blind_16);
                wipe_bytes(&mut p3_share);
                match e {
                    RoundFault::TimedOut(_) | RoundFault::Blamed(_) | RoundFault::Fatal(_) => {
                        return Err(e);
                    }
                    _ => continue,
                }
            }
        };

        // Commit-reveal audit seed AFTER p3_pub is received so p3_king_g cannot predict chal_k.
        let p3_audit_seed = match p2p_commit_reveal_seed16(
            context,
            chan,
            rbase + 4,
            18,
            AUDIT_CHAL_DOMAIN,
            my_global_idx,
            new_indices,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                wipe_bytes(&mut z_p3);
                wipe_bytes(&mut z_p3_blind_16);
                wipe_bytes(&mut audit_blind_16);
                wipe_bytes(&mut p3_share);
                match e {
                    RoundFault::TimedOut(_) | RoundFault::Blamed(_) | RoundFault::Fatal(_) => {
                        return Err(e);
                    }
                    _ => continue,
                }
            }
        };

        let mut king_checks = [(p3_king_g, p3_share.as_slice(), &mut p3_pub)];
        let audit_res = p2p_active_audit(
            context,
            chan,
            rbase + 6,
            21,
            new_deg,
            &p3_audit_seed,
            new_indices,
            code_new_f,
            code_new_2f,
            deg_f_all,
            &audit_blind_16,
            Some((&z_p3, &z_p3_blind_16)),
            None,
            None,
            &mut king_checks,
            false,
        )
        .await;
        wipe_bytes(&mut z_p3);
        wipe_bytes(&mut z_p3_blind_16);
        wipe_bytes(&mut audit_blind_16);
        wipe_bytes(&mut p3_share);
        match audit_res {
            Ok(()) => {}
            Err(e @ (RoundFault::TimedOut(_) | RoundFault::Blamed(_) | RoundFault::Fatal(_))) => {
                return Err(e);
            }
            Err(_) => continue,
        }
        if p3_pub.as_slice() == &cpk[16..P::CPK_BYTES] {
            return Ok((l_share, p3_pub));
        }
    }
    Err(RoundFault::Fatal(P2pError::ReshareKeyMismatch))
}
