//! Always-on zero-leakage 128-bit RLC audits and zero-leakage King-DN dispute resolution.

use super::{
    AUDIT_CHAL_DOMAIN, AUDIT_COMMIT_DOMAIN, ROUND_TIMEOUT, RoundFault, SALT_COMMIT_DOMAIN, hash32,
    transport::P2pTransport,
};

/// Computes the domain-separated commitment for an audit-seed share.
pub fn audit_seed_commit(peer_id: usize, seed: &[u8; 16]) -> [u8; 32] {
    hash32(
        AUDIT_COMMIT_DOMAIN,
        &[&(peer_id as u32).to_le_bytes(), seed],
    )
}

/// Reveals previously committed 16-byte audit-seed shares AFTER all audited payloads and King
/// openings have been received, verifying every opening against `commits` and XORing them into
/// an unpredictable 16-byte RLC challenge seed.
#[allow(clippy::too_many_arguments)]
pub async fn p2p_reveal_committed_seed<E, Pk, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    my_seed: &[u8; 16],
    commits: &[[u8; 32]],
    active_ids: &[usize],
) -> Result<[u8; 16], RoundFault>
where
    E: Clock,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let recv = chan
        .p2p_broadcast_timed(clock, round, tag, my_seed, active_ids, ROUND_TIMEOUT)
        .await?;
    let mut bad = Vec::new();
    let mut combined = [0u8; 16];
    for ((&id, msg), commit) in active_ids.iter().zip(&recv).zip(commits) {
        if msg.len() != 16 {
            bad.push(id);
            continue;
        }
        let seed: [u8; 16] = msg.as_slice().try_into().expect("16 bytes");
        if audit_seed_commit(id, &seed) != *commit {
            bad.push(id);
            continue;
        }
        for i in 0..16 {
            combined[i] ^= seed[i];
        }
    }
    if !bad.is_empty() {
        return Err(RoundFault::Blamed(bad));
    }
    Ok(combined)
}
use commonware_cryptography::{
    PublicKey,
    vinaigrette::{
        Params,
        distributed::{DistributedKeyShare, RsCode, rlc_gf256_128},
        simd_ops::{uov_vinegar_quad_eval, xor_bytes_in_place},
    },
};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::Clock;
use std::collections::{BTreeMap, BTreeSet};

/// Runs a zero-leakage 128-bit RLC active audit on Direct King-DN openings, degree-`f`
/// sharings, degree-`2f` zero/double-sharing checks, and optional degree-`d_sign` zero checks.
///
/// Challenges are derived from `audit_seed` (committed and revealed after Round 1, agreed
/// identically across all honest peers regardless of any King equivocation).
///
/// Checks in ONE tiny round (~80-128 bytes per peer on the happy path):
/// 1. Per-King 16-byte opening hash agreement with sound equivocation proof and 1-round
///    majority repair (never falsely blames honest Kings on a 1-bit flip).
/// 2. Blinded degree-`f` RLC.
/// 3. Optional blinded degree-`2f` zero check (`dbl_lo(0) == dbl_hi(0)`, `zeros_2f(0) == 0`,
///    `z_p3(0) == 0`).
/// 4. Optional blinded degree-`d_sign` zero check (`zeros_sig(0) == 0`).
/// 5. Optional blinded extra degree-`2f` consistency check (Step 4bc verifier pads).
/// 6. Per-King degree-`2f` RLC verifying each King's opened secret matches `f(0)`.
#[allow(clippy::too_many_arguments)]
pub async fn p2p_active_audit<E, Pk, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    degree: usize,
    audit_seed: &[u8],
    active_ids: &[usize],
    code_f: &RsCode,
    code_2f: &RsCode,
    deg_f_concat: &[u8],
    audit_blind_16: &[u8],
    zero_2f_check: Option<(&[u8], &[u8])>,
    zero_sign_check: Option<(&RsCode, &[u8], &[u8])>,
    deg_2f_extra_check: Option<(&[u8], &[u8])>,
    king_checks: &mut [(usize, &[u8], &mut Vec<u8>)],
    flip_first_king_hash: bool,
) -> Result<(), RoundFault>
where
    E: Clock,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let m = active_ids.len();
    let my_id = chan.my_idx().expect("active audit requires participant");
    let chal_base = hash32(
        AUDIT_CHAL_DOMAIN,
        &[
            &chan.session_id().to_le_bytes(),
            &round.to_le_bytes(),
            audit_seed,
        ],
    );

    let chal_f = hash32(AUDIT_CHAL_DOMAIN, &[b"deg_f", &chal_base]);
    let mut my_rlc_f = rlc_gf256_128(&chal_f, deg_f_concat);
    debug_assert_eq!(audit_blind_16.len(), 16);
    xor_bytes_in_place(&mut my_rlc_f, audit_blind_16);

    let has_z2f = zero_2f_check.is_some();
    let has_zsig = zero_sign_check.is_some();
    let has_extra2f = deg_2f_extra_check.is_some();
    let num_kings = king_checks.len();
    let extra_blocks = usize::from(has_z2f) + usize::from(has_zsig) + usize::from(has_extra2f);
    let mut payload = Vec::with_capacity((num_kings + 1 + extra_blocks + num_kings) * 16);

    for (idx, (_, _, opened)) in king_checks.iter().enumerate() {
        let h = hash32(
            AUDIT_CHAL_DOMAIN,
            &[
                b"kh",
                &chan.session_id().to_le_bytes(),
                &round.to_le_bytes(),
                &(idx as u32).to_le_bytes(),
                opened.as_slice(),
            ],
        );
        let mut kh = [0u8; 16];
        kh.copy_from_slice(&h[..16]);
        if flip_first_king_hash && idx == 0 {
            kh[0] ^= 0x01;
        }
        payload.extend_from_slice(&kh);
    }

    payload.extend_from_slice(&my_rlc_f);

    if let Some((z2f_data, z2f_blind)) = zero_2f_check {
        let chal_z2f = hash32(AUDIT_CHAL_DOMAIN, &[b"z2f", &chal_base]);
        let mut tag_z2f = rlc_gf256_128(&chal_z2f, z2f_data);
        debug_assert_eq!(z2f_blind.len(), 16);
        xor_bytes_in_place(&mut tag_z2f, z2f_blind);
        payload.extend_from_slice(&tag_z2f);
    }

    if let Some((_, zsig_data, zsig_blind)) = zero_sign_check {
        let chal_zsig = hash32(AUDIT_CHAL_DOMAIN, &[b"zsig", &chal_base]);
        let mut tag_zsig = rlc_gf256_128(&chal_zsig, zsig_data);
        debug_assert_eq!(zsig_blind.len(), 16);
        xor_bytes_in_place(&mut tag_zsig, zsig_blind);
        payload.extend_from_slice(&tag_zsig);
    }

    if let Some((extra_data, extra_blind)) = deg_2f_extra_check {
        let chal_e2f = hash32(AUDIT_CHAL_DOMAIN, &[b"e2f", &chal_base]);
        let mut tag_e2f = rlc_gf256_128(&chal_e2f, extra_data);
        debug_assert_eq!(extra_blind.len(), 16);
        xor_bytes_in_place(&mut tag_e2f, extra_blind);
        payload.extend_from_slice(&tag_e2f);
    }

    let mut king_chals = Vec::with_capacity(num_kings);
    let mut expected_king_rlcs = Vec::with_capacity(num_kings);
    for (idx, (_, local_2f, opened)) in king_checks.iter().enumerate() {
        let chal_k = hash32(
            AUDIT_CHAL_DOMAIN,
            &[b"king", &(idx as u32).to_le_bytes(), &chal_base],
        );
        let local_tag = rlc_gf256_128(&chal_k, local_2f);
        let pub_tag = rlc_gf256_128(&chal_k, opened.as_slice());
        payload.extend_from_slice(&local_tag);
        king_chals.push(chal_k);
        expected_king_rlcs.push(pub_tag);
    }

    let recv = chan
        .p2p_broadcast_timed(clock, round, tag, &payload, active_ids, ROUND_TIMEOUT)
        .await?;
    let expected_len = payload.len();
    let mut bad_format = Vec::new();
    for (&id, msg) in active_ids.iter().zip(&recv) {
        if msg.len() != expected_len {
            bad_format.push(id);
        }
    }
    if !bad_format.is_empty() {
        return Err(RoundFault::Blamed(bad_format));
    }

    // 1. Per-King opening hash agreement with majority repair on minority disagreement.
    let majority_threshold = m.saturating_sub(degree);
    for idx in 0..num_kings {
        let kh_off = idx * 16;
        let mut counts: BTreeMap<[u8; 16], Vec<usize>> = BTreeMap::new();
        for (&id, msg) in active_ids.iter().zip(&recv) {
            let mut h = [0u8; 16];
            h.copy_from_slice(&msg[kh_off..kh_off + 16]);
            counts.entry(h).or_default().push(id);
        }
        if counts.len() == 1 {
            continue;
        }
        let strong_hashes = counts.values().filter(|peers| peers.len() > degree).count();
        if strong_hashes >= 2 {
            return Err(RoundFault::Blamed(vec![king_checks[idx].0]));
        }
        let Some((&maj_hash, maj_peers)) = counts
            .iter()
            .find(|(_, peers)| peers.len() >= majority_threshold)
        else {
            return Err(RoundFault::Retry);
        };
        let minority_peers: Vec<usize> = active_ids
            .iter()
            .copied()
            .filter(|id| !maj_peers.contains(id))
            .collect();
        let helpers: Vec<usize> = maj_peers.iter().copied().take(degree + 1).collect();
        let repair_tag = tag.wrapping_add(1).wrapping_add(idx as u8);
        let mut send_to = Vec::new();
        if helpers.contains(&my_id) {
            for &dst in &minority_peers {
                send_to.push((dst, king_checks[idx].2.clone()));
            }
        }
        let expect_from: &[usize] = if minority_peers.contains(&my_id) {
            &helpers
        } else {
            &[]
        };
        let sid_bytes = chan.session_id().to_le_bytes();
        let round_bytes = round.to_le_bytes();
        let idx_bytes = (idx as u32).to_le_bytes();
        let expected_king_len = king_checks[idx].2.len();
        let repaired = chan
            .p2p_repair_exchange_timed(
                clock,
                round + 1,
                repair_tag,
                &send_to,
                expect_from,
                ROUND_TIMEOUT,
                |cand| {
                    cand.len() == expected_king_len
                        && hash32(
                            AUDIT_CHAL_DOMAIN,
                            &[b"kh", &sid_bytes, &round_bytes, &idx_bytes, cand],
                        )[..16]
                            == maj_hash
                },
            )
            .await?;
        if minority_peers.contains(&my_id) {
            let Some(canonical) = repaired else {
                return Err(RoundFault::Retry);
            };
            *king_checks[idx].2 = canonical;
            expected_king_rlcs[idx] =
                rlc_gf256_128(&king_chals[idx], king_checks[idx].2.as_slice());
        }
    }

    // 2. Check blinded degree-f RLC.
    let mut cursor = num_kings * 16;
    let f_refs: Vec<&[u8]> = recv.iter().map(|m| &m[cursor..cursor + 16]).collect();
    cursor += 16;
    if code_f.check_and_interpolate(&f_refs).is_err() {
        return Err(RoundFault::Round1AuditFailed);
    }

    // 3. Check optional blinded degree-2f zero check.
    if has_z2f {
        let z2f_refs: Vec<&[u8]> = recv.iter().map(|m| &m[cursor..cursor + 16]).collect();
        cursor += 16;
        match code_2f.check_and_interpolate(&z2f_refs) {
            Ok(val) if val.as_slice() == [0u8; 16] => {}
            _ => return Err(RoundFault::Round1AuditFailed),
        }
    }

    // 4. Check optional blinded degree-d_sign zero check.
    if let Some((code_sign, _, _)) = zero_sign_check {
        let zsig_refs: Vec<&[u8]> = recv.iter().map(|m| &m[cursor..cursor + 16]).collect();
        cursor += 16;
        match code_sign.check_and_interpolate(&zsig_refs) {
            Ok(val) if val.as_slice() == [0u8; 16] => {}
            _ => return Err(RoundFault::Round1AuditFailed),
        }
    }

    // 5. Check optional blinded extra degree-2f consistency (Step 4bc pads).
    if has_extra2f {
        let e2f_refs: Vec<&[u8]> = recv.iter().map(|m| &m[cursor..cursor + 16]).collect();
        cursor += 16;
        if code_2f.check_and_interpolate(&e2f_refs).is_err() {
            if m > 4 * degree
                && let Ok(dec) = code_2f.decode_with_blame(&e2f_refs, degree)
                && !dec.cheaters.is_empty()
            {
                return Err(RoundFault::Blamed(dec.cheaters));
            }
            return Err(RoundFault::Retry);
        }
    }

    // 6. Check each King opening via degree-2f interpolation of the 16-byte RLC tags.
    for (idx, &(king_id, _, _)) in king_checks.iter().enumerate() {
        let off = cursor + idx * 16;
        let k_refs: Vec<&[u8]> = recv.iter().map(|m| &m[off..off + 16]).collect();
        match code_2f.check_and_interpolate(&k_refs) {
            Ok(interp_tag) => {
                if interp_tag.as_slice() != expected_king_rlcs[idx].as_slice() {
                    return Err(RoundFault::Blamed(vec![king_id]));
                }
            }
            Err(_) => {
                if m > 4 * degree
                    && let Ok(dec) = code_2f.decode_with_blame(&k_refs, degree)
                    && !dec.cheaters.is_empty()
                {
                    return Err(RoundFault::Blamed(dec.cheaters));
                }
                return Err(RoundFault::KingDispute { king_id });
            }
        }
    }

    Ok(())
}

/// Zero-leakage dispute resolution for Step 1 (piggybacked salt reveal + `y, A, S'` opening).
#[allow(clippy::too_many_arguments)]
pub async fn run_step1_zero_leakage_dispute<P, E, Pk, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    degree: usize,
    active_ids: &[usize],
    code_f: &RsCode,
    code_2f: &RsCode,
    king_id: usize,
    key_share: &DistributedKeyShare<P>,
    my_salt_seed: &[u8; 16],
    salt_commits: &[[u8; 32]],
    v_0: &[u8],
    d1_y_0: &[u8],
    s1_local_2f: &[u8],
) -> RoundFault
where
    P: Params,
    E: Clock,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let mut payload = Vec::with_capacity(16 + s1_local_2f.len());
    payload.extend_from_slice(my_salt_seed);
    payload.extend_from_slice(s1_local_2f);

    let recv = match chan
        .p2p_broadcast_timed(clock, round, 99, &payload, active_ids, ROUND_TIMEOUT)
        .await
    {
        Ok(r) => r,
        Err(fault) => return fault,
    };
    let mut cheaters = BTreeSet::new();
    for ((&id, msg), commit) in active_ids.iter().zip(&recv).zip(salt_commits) {
        if msg.len() != payload.len() {
            cheaters.insert(id);
            continue;
        }
        let expected = hash32(
            SALT_COMMIT_DOMAIN,
            &[&(id as u32).to_le_bytes(), &msg[..16]],
        );
        if expected.as_slice() != commit.as_slice() {
            cheaters.insert(id);
        }
    }
    if !cheaters.is_empty() {
        return RoundFault::Blamed(cheaters.into_iter().collect());
    }

    let s1_refs: Vec<&[u8]> = recv.iter().map(|m| &m[16..]).collect();
    if code_2f.check_and_interpolate(&s1_refs).is_ok() {
        return RoundFault::Blamed(vec![king_id]);
    }
    if active_ids.len() > 4 * degree
        && let Ok(dec) = code_2f.decode_with_blame(&s1_refs, degree)
        && !dec.cheaters.is_empty()
    {
        return RoundFault::Blamed(dec.cheaters);
    }

    // Zero-leakage y_0 check (opens ONLY ephemeral v_0 and P::M-byte d1_y_0; NEVER O/L/S_0!).
    let v_len = P::V;
    let mut y_payload = Vec::with_capacity(v_len + P::M);
    y_payload.extend_from_slice(v_0);
    y_payload.extend_from_slice(d1_y_0);
    let recv_y = match chan
        .p2p_broadcast_timed(clock, round + 1, 95, &y_payload, active_ids, ROUND_TIMEOUT)
        .await
    {
        Ok(r) => r,
        Err(fault) => return fault,
    };
    for (&id, msg) in active_ids.iter().zip(&recv_y) {
        if msg.len() != y_payload.len() {
            cheaters.insert(id);
        }
    }
    if !cheaters.is_empty() {
        return RoundFault::Blamed(cheaters.into_iter().collect());
    }
    let v_refs: Vec<&[u8]> = recv_y.iter().map(|m| &m[..v_len]).collect();
    if let Ok(dec_v) = code_f.decode_with_blame(&v_refs, code_f.max_correctable_errors()) {
        cheaters.extend(dec_v.cheaters);
    }
    for (pos, &id) in active_ids.iter().enumerate() {
        let vi = &recv_y[pos][..v_len];
        let dhi_y = &recv_y[pos][v_len..];
        let reported_y = &recv[pos][16..16 + P::M];
        let mut expected_y = uov_vinegar_quad_eval(key_share.epk.p1_bytes(), P::V, P::M, vi);
        xor_bytes_in_place(&mut expected_y, dhi_y);
        if expected_y.as_slice() != reported_y {
            cheaters.insert(id);
        }
    }
    if !cheaters.is_empty() {
        return RoundFault::Blamed(cheaters.into_iter().collect());
    }
    RoundFault::Retry
}

/// Generic zero-leakage dispute resolution for any Direct King-DN degree-`2f` opening
/// (DKG `P3`, Steps 2, 3, and 4a).
#[allow(clippy::too_many_arguments)]
pub async fn run_king_zero_leakage_dispute<E, Pk, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    degree: usize,
    active_ids: &[usize],
    code_2f: &RsCode,
    king_id: usize,
    local_2f: &[u8],
) -> RoundFault
where
    E: Clock,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    run_king_zero_leakage_dispute_checked(
        clock,
        chan,
        round,
        tag,
        degree,
        active_ids,
        code_2f,
        king_id,
        local_2f,
        &[],
    )
    .await
    .0
}

/// Zero-leakage King-DN dispute that first verifies agreement on any prior Kings' openings
/// (`prev_king_checks`) so a Byzantine prior King equivocating to an honest victim can never
/// frame that victim in a later step's dispute.
///
/// Returns `(fault, conflict_edges)` where each edge `(prev_king_id, minority_peer)` records
/// a minority hash disagreement against a prior King for cross-attempt BGW conflict resolution.
#[allow(clippy::too_many_arguments)]
pub async fn run_king_zero_leakage_dispute_checked<E, Pk, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    degree: usize,
    active_ids: &[usize],
    code_2f: &RsCode,
    king_id: usize,
    local_2f: &[u8],
    prev_king_checks: &[(usize, &[u8])],
) -> (RoundFault, Vec<(usize, usize)>)
where
    E: Clock,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let hdr_bytes = prev_king_checks.len() * 16;
    let mut payload = Vec::with_capacity(hdr_bytes + local_2f.len());
    for (idx, (_, opened)) in prev_king_checks.iter().enumerate() {
        let h = hash32(
            AUDIT_CHAL_DOMAIN,
            &[
                b"disp_prev",
                &chan.session_id().to_le_bytes(),
                &round.to_le_bytes(),
                &(idx as u32).to_le_bytes(),
                opened,
            ],
        );
        payload.extend_from_slice(&h[..16]);
    }
    payload.extend_from_slice(local_2f);

    let recv = match chan
        .p2p_broadcast_timed(clock, round, tag, &payload, active_ids, ROUND_TIMEOUT)
        .await
    {
        Ok(r) => r,
        Err(fault) => return (fault, Vec::new()),
    };
    let mut bad_len = Vec::new();
    for (&id, msg) in active_ids.iter().zip(&recv) {
        if msg.len() != payload.len() {
            bad_len.push(id);
        }
    }
    if !bad_len.is_empty() {
        return (RoundFault::Blamed(bad_len), Vec::new());
    }

    // Check agreement on every prior King's opening before attributing Step 2/3/4a shares.
    let mut equiv_minority = BTreeSet::new();
    let mut conflict_edges = Vec::new();
    let majority_threshold = active_ids.len().saturating_sub(degree);
    for (idx, &(prev_king_id, _)) in prev_king_checks.iter().enumerate() {
        let off = idx * 16;
        let mut counts: BTreeMap<[u8; 16], Vec<usize>> = BTreeMap::new();
        for (&id, msg) in active_ids.iter().zip(&recv) {
            let mut h = [0u8; 16];
            h.copy_from_slice(&msg[off..off + 16]);
            counts.entry(h).or_default().push(id);
        }
        if counts.len() == 1 {
            continue;
        }
        let strong = counts.values().filter(|peers| peers.len() > degree).count();
        if strong >= 2 {
            return (RoundFault::Blamed(vec![prev_king_id]), Vec::new());
        }
        if let Some((_, maj_peers)) = counts
            .iter()
            .find(|(_, peers)| peers.len() >= majority_threshold)
        {
            for &id in active_ids {
                if !maj_peers.contains(&id) {
                    equiv_minority.insert(id);
                    conflict_edges.push((prev_king_id, id));
                }
            }
        } else {
            return (RoundFault::Retry, conflict_edges);
        }
    }

    let refs: Vec<&[u8]> = recv.iter().map(|m| &m[hdr_bytes..]).collect();
    if code_2f.check_and_interpolate(&refs).is_ok() {
        return (RoundFault::Blamed(vec![king_id]), conflict_edges);
    }
    if active_ids.len() > 4 * degree
        && let Ok(dec) = code_2f.decode_with_blame(&refs, degree)
        && !dec.cheaters.is_empty()
    {
        // Only blame peers that agreed on all prior King openings; any outlier in
        // equiv_minority may be an honest victim of a Byzantine prior King.
        let safe_cheaters: Vec<usize> = dec
            .cheaters
            .into_iter()
            .filter(|id| !equiv_minority.contains(id))
            .collect();
        if !safe_cheaters.is_empty() {
            return (RoundFault::Blamed(safe_cheaters), conflict_edges);
        }
    }
    (RoundFault::Retry, conflict_edges)
}
