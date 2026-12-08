//! Amortized 4-step Direct King-DN + PRG-seeded Vandermonde presignature factory.
//!
//! Decomposed into three clean, single-responsibility stages:
//! - `round1`: Fused Round 1 PRG dealing/extraction and BGW per-dealer attribution.
//! - `steps`: Direct King-DN Steps 1-3, active RLC audit, equivocation repair, and `M_sig` build.
//! - `finalize`: Step 4 local `OptimisticNoMac` or audited `PerVerifier` SIMD BDOZ MAC delivery.

mod finalize;
mod round1;
mod steps;

#[cfg(test)]
use super::TestFaultConfig;
use super::{
    MAX_PROTOCOL_RETRIES, MacMode, P2pError, P2pProtocolReport, RoundFault, transport::P2pTransport,
};
use commonware_cryptography::{
    PublicKey,
    vinaigrette::{
        Params, ShamirPresignatureShare,
        distributed::{DistributedKeyShare, RsCode},
    },
};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::Clock;
use commonware_utils::ordered::Set;
use finalize::{finalize_optimistic_no_mac, finalize_per_verifier};
use rand_core::CryptoRng;
use round1::{BatchLayout, ConflictGraph, run_round1};
use steps::run_steps_123_and_audit;

/// Result of a single batched presignature preprocessing session (returns transport halves so
/// workers can reuse channels across batches even after transient errors).
pub type PreprocessResult<P, Pk, S, R> =
    Result<(Vec<ShamirPresignatureShare<P>>, P2pProtocolReport<Pk>, S, R), (P2pError, S, R)>;

/// Runs batched Direct King-DN + PRG-seeded Vandermonde presignature preprocessing over
/// `commonware-p2p`.
#[allow(clippy::too_many_arguments)]
pub async fn preprocess_batch<E, Pk, P, S, R, B>(
    mut context: E,
    session_id: u64,
    participants: Set<Pk>,
    key_share: &DistributedKeyShare<P>,
    batch_size: usize,
    mac_mode: MacMode,
    sender: S,
    receiver: R,
    blocker: B,
) -> Result<(Vec<ShamirPresignatureShare<P>>, P2pProtocolReport<Pk>), P2pError>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    preprocess_batch_inner(
        &mut context,
        session_id,
        participants,
        key_share,
        batch_size,
        mac_mode,
        sender,
        receiver,
        blocker,
        #[cfg(test)]
        TestFaultConfig::default(),
    )
    .await
    .map(|(shares, report, _, _)| (shares, report))
    .map_err(|(err, _, _)| err)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn preprocess_batch_inner<E, Pk, P, S, R, B>(
    context: &mut E,
    session_id: u64,
    participants: Set<Pk>,
    key_share: &DistributedKeyShare<P>,
    batch_size: usize,
    mac_mode: MacMode,
    sender: S,
    receiver: R,
    blocker: B,
    #[cfg(test)] fault: TestFaultConfig,
) -> PreprocessResult<P, Pk, S, R>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let n = key_share.n;
    let degree = key_share.degree;
    let t_sign = key_share.signing_threshold;
    let my_idx = key_share.index;
    if participants.len() != n || my_idx >= n {
        return Err((P2pError::InvalidParticipant(my_idx), sender, receiver));
    }
    if batch_size == 0 {
        return Ok((Vec::new(), P2pProtocolReport::default(), sender, receiver));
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
    let mut collected: Vec<ShamirPresignatureShare<P>> = Vec::with_capacity(batch_size);
    let mut conflicts = ConflictGraph::new(n);

    for attempt in 0..MAX_PROTOCOL_RETRIES {
        let remaining_slots = batch_size.saturating_sub(collected.len());
        if remaining_slots == 0 {
            let (rep, s, r) = chan.into_parts();
            return Ok((collected, rep, s, r));
        }
        if !active_ids.contains(&my_idx) {
            let (_, s, r) = chan.into_parts();
            return Err((P2pError::InvalidParticipant(my_idx), s, r));
        }
        if active_ids.len() < t_sign {
            let (_, s, r) = chan.into_parts();
            return Err((
                P2pError::InsufficientHonest {
                    remaining: active_ids.len(),
                    required: t_sign,
                },
                s,
                r,
            ));
        }

        let d_sign = t_sign - 1;
        let (code_f, code_2f, code_sign) = match (
            RsCode::new(&active_ids, degree),
            RsCode::new(&active_ids, 2 * degree),
            RsCode::new(&active_ids, d_sign),
        ) {
            (Ok(cf), Ok(c2), Ok(cs)) => (cf, c2, cs),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                let (_, s, r) = chan.into_parts();
                return Err((P2pError::Crypto(e), s, r));
            }
        };

        let try_b = remaining_slots + (remaining_slots / 32).max(1);
        let my_pos = active_ids
            .iter()
            .position(|&id| id == my_idx)
            .expect("my_idx active");
        let layout =
            BatchLayout::new::<P>(mac_mode, active_ids.len(), degree, d_sign, try_b, my_pos);
        // Deterministic round base per attempt eliminates asymmetric round_cursor drift.
        let rbase = (attempt as u32) * 64 + 1;
        let salt_ns = session_id
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add((attempt as u64) << 24);

        let step_res = run_single_attempt(
            context,
            &mut chan,
            rbase,
            attempt,
            session_id,
            salt_ns,
            remaining_slots,
            mac_mode,
            &layout,
            &active_ids,
            &code_f,
            &code_2f,
            &code_sign,
            key_share,
            &mut conflicts,
            #[cfg(test)]
            fault,
        )
        .await;

        match step_res {
            Ok(mut shares) => collected.append(&mut shares),
            Err(RoundFault::Fatal(e)) => {
                let (_, s, r) = chan.into_parts();
                return Err((e, s, r));
            }
            Err(RoundFault::Blamed(cheaters)) => {
                for id in cheaters {
                    chan.block_peer(id);
                    active_ids.retain(|&x| x != id);
                    conflicts.temp_excluded_dealers.remove(&id);
                }
                for d in core::mem::take(&mut conflicts.temp_excluded_dealers) {
                    if !chan.is_blamed(d) && !active_ids.contains(&d) {
                        active_ids.push(d);
                    }
                }
                active_ids.sort_unstable();
            }
            Err(RoundFault::TimedOut(missing)) => {
                for id in missing {
                    if id != my_idx {
                        active_ids.retain(|&x| x != id);
                    }
                }
            }
            Err(
                RoundFault::KingDispute { .. } | RoundFault::Round1AuditFailed | RoundFault::Retry,
            ) => {}
        }
    }

    if collected.len() >= batch_size {
        collected.truncate(batch_size);
        let (rep, s, r) = chan.into_parts();
        Ok((collected, rep, s, r))
    } else {
        let (_, s, r) = chan.into_parts();
        Err((
            P2pError::InsufficientHonest {
                remaining: active_ids.len(),
                required: t_sign,
            },
            s,
            r,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_single_attempt<E, Pk, P, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    rbase: u32,
    attempt: usize,
    session_id: u64,
    salt_ns: u64,
    remaining_slots: usize,
    mac_mode: MacMode,
    layout: &BatchLayout,
    active_ids: &[usize],
    code_f: &RsCode,
    code_2f: &RsCode,
    code_sign: &RsCode,
    key_share: &DistributedKeyShare<P>,
    conflicts: &mut ConflictGraph,
    #[cfg(test)] fault: TestFaultConfig,
) -> Result<Vec<ShamirPresignatureShare<P>>, RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let r1 = run_round1(
        context,
        chan,
        rbase,
        salt_ns,
        layout,
        active_ids,
        key_share,
        #[cfg(test)]
        fault,
    )
    .await?;

    let steps = run_steps_123_and_audit(
        context,
        chan,
        rbase,
        attempt,
        session_id,
        remaining_slots,
        layout,
        active_ids,
        code_f,
        code_2f,
        code_sign,
        key_share,
        &r1,
        conflicts,
        #[cfg(test)]
        fault,
    )
    .await?;

    if steps.valid_slots.is_empty() {
        return Ok(Vec::new());
    }

    match mac_mode {
        MacMode::OptimisticNoMac => Ok(finalize_optimistic_no_mac(key_share, &r1, &steps)),
        MacMode::PerVerifier(tag_cfg) => {
            finalize_per_verifier(
                context, chan, rbase, attempt, session_id, salt_ns, tag_cfg, layout, active_ids,
                code_f, code_2f, key_share, &r1, &steps,
            )
            .await
        }
    }
}
