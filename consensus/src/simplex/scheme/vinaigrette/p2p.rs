//! Networked P2P DKG, proactive epoch resharing (constant all-epoch verifier key),
//! and ultra-optimized Direct King-DN + PRG-seeded Vandermonde presignature generation
//! for Classic UOV Vinaigrette over `commonware-p2p` and `commonware-runtime`.
//!
//! Exploits Simplex's honest-supermajority assumption (`n >= 3f + 1`) so every validator runs
//! isolated with zero shared in-memory secrets:
//!
//! - **Direct King-DN multiplication**: Eliminates Beaver triples completely. Each validator
//!   evaluates local degree-`2f` products `[X]_f * [Y]_f + [R]_{2f}`, sends a single share to
//!   a rotating King (star topology, `O(1)` per validator in `n`), and subtracts `[R]_f` from
//!   the King's broadcast. Any King stall triggers automatic rotation via `select!`; any King
//!   lie or equivocation is caught with probability `1 - 2^{-128}` by a single amortized 16-byte
//!   RLC audit per batch and results in `Blocker::block`.
//! - **PRG-seeded Shamir & Vandermonde extraction**: Pairwise 16-byte PRG seeds derived once
//!   at DKG/reshare eliminate `f` (or `2f`) share transmissions per dealer; Vandermonde
//!   extraction yields `f + 1` uniform sharings per batch at `O(1)` bytes per validator in `n`.
//! - **Configurable `MacMode`**:
//!   - [`MacMode::OptimisticNoMac`]: Step 4 computes `[M_sig]_{2f} = [U]_f * [RH]_f + [E]_f + [0]_{2f}`
//!     100% locally with zero extra rounds and strictly `O(1)`-in-`n` bandwidth (~0.95 Mbps for
//!     `UovIp`, ~2.6 Mbps for `UovIII` @ 1 view/s even at `n = 50`).
//!   - [`MacMode::PerVerifier`]: Adds 1-round zero-triple BDOZ per-verifier MAC delivery
//!     (`Compact64` 8 B default, `Short` 4 B, or `Full` 16 B) for instant `<1 us` synchronous
//!     `verify_attestation` blame in Simplex.
//! - **Unified multiplexed [`Actor`]**: Multiplexes `num_workers` concurrent Direct King-DN
//!   sessions over ONE single P2P channel via [`commonware_p2p::utils::mux::Muxer`], wired
//!   directly to [`super::PresigningReporter`] for lookahead refills, WAL/RAM pruning, lazy
//!   `Nullify` scheduling, durable epoch state via [`FileKeyStore`], and Prometheus metrics.

use super::{PresignerHandle, SimplexSlot, VoteKind};
use crate::types::{Epoch, Round, View, ViewDelta};
use commonware_cryptography::{
    Hasher as _, PublicKey, Sha256,
    certificate::PresignedScheme,
    vinaigrette::{
        Error as VinaigretteError, FileKeyStore, MacKeySize, MacTagConfig, Params,
        PersistedKeyState, ShamirPresignatureShare, VerifierMacKey,
        distributed::{
            DistributedKeyShare, RsCode, eval_point, expand_verifier_pad, lagrange_weights_at,
            local_f2_from_o_share, local_l_from_o_share, prg_double_share_deal_gf256, prg_expand,
            prg_shamir_deal_random_gf256, prg_shamir_deal_zero_gf256, rlc_gf256_128,
            shamir_deal_gf256, vandermonde_extract_gf256, verifier_alpha_pows_bytes,
        },
        field::Gf256,
        simd_ops::{
            gf256_invert_square, gf256_linear_comb_slices, gf256_matmul, uov_vinegar_quad_eval,
            uov_vinegar_times_l, xor_bytes_in_place,
        },
        uov::{ExpandedPublicKey, compute_p3_from_f2, expand_p1_p2},
    },
};
use commonware_macros::{select, select_loop};
use commonware_p2p::{Blocker, Receiver, Recipients, Sender, utils::mux::Muxer};
use commonware_runtime::{
    Clock, ContextCell, Handle, IoBuf, Metrics, Spawner, spawn_cell,
    telemetry::metrics::{Counter, Gauge, MetricsExt as _},
};
use commonware_utils::{
    channel::mpsc,
    ordered::{Quorum, Set},
};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use thiserror::Error;

const P2P_CHUNK_BYTES: usize = 256 * 1024;
const P2P_HEADER_BYTES: usize = 17;
const ROUND_TIMEOUT: Duration = Duration::from_secs(2);
const KING_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PROTOCOL_RETRIES: usize = 16;

const SEED_COMMIT_DOMAIN: &[u8] = b"_COMMONWARE_VINAIGRETTE_UOV_SEED_COMMIT";
const SALT_COMMIT_DOMAIN: &[u8] = b"_COMMONWARE_VINAIGRETTE_UOV_SALT_COMMIT";
const PRG_RAND_DOMAIN: &[u8] = b"_COMMONWARE_VINAIGRETTE_UOV_PRG_RAND";
const PRG_DBL_LO_DOMAIN: &[u8] = b"_COMMONWARE_VINAIGRETTE_UOV_PRG_DBL_LO";
const PRG_DBL_HI_DOMAIN: &[u8] = b"_COMMONWARE_VINAIGRETTE_UOV_PRG_DBL_HI";
const PRG_ZERO_DOMAIN: &[u8] = b"_COMMONWARE_VINAIGRETTE_UOV_PRG_ZERO";
const PRG_SIG_ZERO_DOMAIN: &[u8] = b"_COMMONWARE_VINAIGRETTE_UOV_PRG_SIG_ZERO";
const AUDIT_CHAL_DOMAIN: &[u8] = b"_COMMONWARE_VINAIGRETTE_UOV_AUDIT_CHAL";
const RESHARE_CHAL_DOMAIN: &[u8] = b"_COMMONWARE_VINAIGRETTE_UOV_RESHARE_CHAL";

const KING_OK: u8 = 0;
const KING_DISPUTE: u8 = 1;

fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn hash32(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::default();
    h.update(domain);
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let (_, d) = h.finalize();
    d.as_ref().try_into().expect("sha256 is 32 bytes")
}

/// Errors returned by networked P2P Vinaigrette DKG, resharing, or presignature protocols.
#[derive(Debug, Error)]
pub enum P2pError {
    /// Invalid committee parameters (require `4 <= n <= 255` and `n >= 3f + 1`).
    #[error(
        "invalid P2P committee parameters: n={n}, degree={degree}, signing_threshold={signing_threshold}"
    )]
    InvalidCommittee {
        /// Committee size.
        n: usize,
        /// Shamir MPC polynomial degree `f`.
        degree: usize,
        /// Online signing threshold `t = 2f + 1`.
        signing_threshold: usize,
    },
    /// Local validator index is out of bounds.
    #[error("local validator index {0} is out of bounds")]
    InvalidParticipant(usize),
    /// Underlying P2P receiver closed or errored.
    #[error("P2P transport closed")]
    TransportClosed,
    /// Too many Byzantine peers were excluded to maintain the required honest threshold.
    #[error("insufficient honest participants remaining: have {remaining}, need {required}")]
    InsufficientHonest {
        /// Remaining active participants.
        remaining: usize,
        /// Minimum active participants required.
        required: usize,
    },
    /// Cryptographic verification failed.
    #[error("cryptographic verification failed: {0}")]
    Crypto(#[from] VinaigretteError),
    /// Reshared key `P3` failed verification against the constant compact public key.
    #[error("reshared key P3 did not match constant compact public key")]
    ReshareKeyMismatch,
}

/// Fault-tolerance model selecting the MPC Shamir polynomial degree `f`.
///
/// Both models assume strictly `<= f` Byzantine faults (exceeding `f` is undefined behavior):
/// - [`FaultModel::N3f1`]: `n >= 3f + 1` (33% fault tolerance), `f = (n - 1) / 3`, online
///   signing threshold `t = 2f + 1`. Pair with [`MacMode::PerVerifier`] for instant `<1 us`
///   local MAC blame.
/// - [`FaultModel::N5f1`]: `n >= 5f + 1` (20% fault tolerance), `f = (n - 1) / 5`, signing
///   polynomial threshold `t_poly = (n + f) / 2 + 1` (`3f + 1` for `n = 5f + 1`) enforcing
///   quorum-intersection safety `2 * (t_poly - f) > n - f`. Pair with [`MacMode::OptimisticNoMac`]
///   for flat `O(1)` bandwidth AND exact `<= f` Reed-Solomon Berlekamp-Welch online blame with
///   zero per-verifier MACs (at `(n - f) + b` arrivals for `b <= f` cheaters, guaranteed since
///   `offline + b <= f`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FaultModel {
    /// Classical 33% BFT (`n >= 3f + 1`, `f = (n - 1) / 3`).
    #[default]
    N3f1,
    /// 20% BFT (`n >= 5f + 1`, `f = (n - 1) / 5`) enabling zero-MAC Reed-Solomon online blame.
    N5f1,
}

/// Per-verifier MAC delivery mode for Direct King-DN presignature generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacMode {
    /// Pure Direct King-DN `O(1)`-in-`n` mode: Step 4 computes degree-`2f` presignatures
    /// 100% locally with zero per-verifier MAC delivery.
    OptimisticNoMac,
    /// Full synchronous Simplex `verify_attestation` mode: delivers per-verifier BDOZ MAC
    /// columns sized by [`MacTagConfig`] (`Compact64` 8 B default, `Short` 4 B, or `Full` 16 B).
    PerVerifier(MacTagConfig),
}

impl Default for MacMode {
    fn default() -> Self {
        Self::PerVerifier(MacTagConfig::Compact64)
    }
}

/// Summary metrics and blamed peers from a completed P2P protocol execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P2pProtocolReport<Pk> {
    /// Sequential network rounds executed.
    pub rounds: usize,
    /// Total wire bytes transmitted by this validator.
    pub bytes_sent: usize,
    /// Number of King rotations triggered by Byzantine King faults or timeouts.
    pub king_rotations: usize,
    /// Byzantine peers mathematically identified and blocked via [`Blocker`].
    pub blamed: Vec<Pk>,
}

impl<Pk> Default for P2pProtocolReport<Pk> {
    fn default() -> Self {
        Self {
            rounds: 0,
            bytes_sent: 0,
            king_rotations: 0,
            blamed: Vec::new(),
        }
    }
}

/// Optional Byzantine fault-injection hook used only in deterministic adversarial tests.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TestFaultConfig {
    /// Corrupt King's broadcast output by XORing byte 0 with 0x55 when this peer is King.
    pub corrupt_king_broadcast: bool,
    /// Corrupt this peer's degree-`2f` share sent to the King in Step 1.
    pub corrupt_step1_share: bool,
    /// Corrupt this peer's degree-`2f` share sent to the King in Step 2.
    pub corrupt_step2_share: bool,
    /// Corrupt this peer's degree-`2f` share sent to the King in Step 3.
    pub corrupt_step3_share: bool,
    /// Corrupt this old dealer's reshared `O` share during proactive resharing.
    pub corrupt_reshare_dealer: bool,
}

enum RoundFault {
    Blamed(Vec<usize>),
    TimedOut(Vec<usize>),
    KingDispute { king_id: usize },
    Fatal(P2pError),
}

impl From<P2pError> for RoundFault {
    fn from(err: P2pError) -> Self {
        Self::Fatal(err)
    }
}

type MsgKey = (u64, u32, u8, usize);
type PartialChunks = (u16, Vec<Option<Vec<u8>>>);

struct P2pTransport<Pk, S, R, B>
where
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    session_id: u64,
    participants: Set<Pk>,
    my_idx: Option<usize>,
    sender: S,
    receiver: R,
    blocker: B,
    partials: BTreeMap<MsgKey, PartialChunks>,
    completed: BTreeMap<MsgKey, Vec<u8>>,
    blamed: BTreeSet<usize>,
    rounds: usize,
    bytes_sent: usize,
    king_rotations: usize,
}

impl<Pk, S, R, B> P2pTransport<Pk, S, R, B>
where
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    const fn new(
        session_id: u64,
        participants: Set<Pk>,
        my_idx: Option<usize>,
        sender: S,
        receiver: R,
        blocker: B,
    ) -> Self {
        Self {
            session_id,
            participants,
            my_idx,
            sender,
            receiver,
            blocker,
            partials: BTreeMap::new(),
            completed: BTreeMap::new(),
            blamed: BTreeSet::new(),
            rounds: 0,
            bytes_sent: 0,
            king_rotations: 0,
        }
    }

    fn report(&self) -> P2pProtocolReport<Pk> {
        let blamed = self
            .blamed
            .iter()
            .filter_map(|&id| self.participants.get(id).cloned())
            .collect();
        P2pProtocolReport {
            rounds: self.rounds,
            bytes_sent: self.bytes_sent,
            king_rotations: self.king_rotations,
            blamed,
        }
    }

    fn block_peer(&mut self, peer_id: usize) {
        if self.my_idx == Some(peer_id) {
            return;
        }
        if self.blamed.insert(peer_id)
            && let Some(pk) = self.participants.get(peer_id)
        {
            commonware_p2p::block!(self.blocker, pk.clone(), "vinaigrette P2P Byzantine fault");
        }
    }

    fn into_parts(self) -> (P2pProtocolReport<Pk>, S, R) {
        let rep = self.report();
        (rep, self.sender, self.receiver)
    }

    fn send_framed(
        &mut self,
        recipient_id: usize,
        round: u32,
        tag: u8,
        payload: &[u8],
    ) -> Result<(), P2pError> {
        if self.my_idx == Some(recipient_id) {
            let my = recipient_id;
            self.completed
                .insert((self.session_id, round, tag, my), payload.to_vec());
            return Ok(());
        }
        let Some(pk) = self.participants.get(recipient_id).cloned() else {
            return Err(P2pError::InvalidParticipant(recipient_id));
        };
        let total_chunks = payload.len().div_ceil(P2P_CHUNK_BYTES).max(1) as u16;
        for chunk_idx in 0..total_chunks {
            let start = chunk_idx as usize * P2P_CHUNK_BYTES;
            let end = ((chunk_idx as usize + 1) * P2P_CHUNK_BYTES).min(payload.len());
            let slice = if start < payload.len() {
                &payload[start..end]
            } else {
                &[]
            };
            let mut frame = Vec::with_capacity(P2P_HEADER_BYTES + slice.len());
            frame.extend_from_slice(&self.session_id.to_le_bytes());
            frame.extend_from_slice(&round.to_le_bytes());
            frame.push(tag);
            frame.extend_from_slice(&chunk_idx.to_le_bytes());
            frame.extend_from_slice(&total_chunks.to_le_bytes());
            frame.extend_from_slice(slice);
            self.bytes_sent += frame.len();
            let _ = self
                .sender
                .send(Recipients::One(pk.clone()), IoBuf::from(frame), true);
        }
        Ok(())
    }

    fn broadcast_framed(
        &mut self,
        recipients: &[usize],
        round: u32,
        tag: u8,
        payload: &[u8],
    ) -> Result<(), P2pError> {
        let mut remote_pks = Vec::with_capacity(recipients.len());
        for &id in recipients {
            if self.my_idx == Some(id) {
                self.completed
                    .insert((self.session_id, round, tag, id), payload.to_vec());
            } else if let Some(pk) = self.participants.get(id) {
                remote_pks.push(pk.clone());
            }
        }
        if remote_pks.is_empty() {
            return Ok(());
        }
        let total_chunks = payload.len().div_ceil(P2P_CHUNK_BYTES).max(1) as u16;
        for chunk_idx in 0..total_chunks {
            let start = chunk_idx as usize * P2P_CHUNK_BYTES;
            let end = ((chunk_idx as usize + 1) * P2P_CHUNK_BYTES).min(payload.len());
            let slice = if start < payload.len() {
                &payload[start..end]
            } else {
                &[]
            };
            let mut frame = Vec::with_capacity(P2P_HEADER_BYTES + slice.len());
            frame.extend_from_slice(&self.session_id.to_le_bytes());
            frame.extend_from_slice(&round.to_le_bytes());
            frame.push(tag);
            frame.extend_from_slice(&chunk_idx.to_le_bytes());
            frame.extend_from_slice(&total_chunks.to_le_bytes());
            frame.extend_from_slice(slice);
            self.bytes_sent += frame.len() * remote_pks.len();
            let _ = self.sender.send(
                Recipients::Some(remote_pks.clone()),
                IoBuf::from(frame),
                true,
            );
        }
        Ok(())
    }

    fn ingest_raw(&mut self, sender_pk: &Pk, data: &[u8]) {
        if data.len() < P2P_HEADER_BYTES {
            return;
        }
        let Some(sender_idx) = self.participants.index(sender_pk) else {
            return;
        };
        let sender_id = usize::from(sender_idx);
        let sid = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let round = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let tag = data[12];
        let chunk_idx = u16::from_le_bytes(data[13..15].try_into().unwrap());
        let total_chunks = u16::from_le_bytes(data[15..17].try_into().unwrap());
        if total_chunks == 0 || chunk_idx >= total_chunks {
            return;
        }
        let key = (sid, round, tag, sender_id);
        if self.completed.contains_key(&key) {
            return;
        }
        let body = &data[P2P_HEADER_BYTES..];
        if total_chunks == 1 {
            self.completed.insert(key, body.to_vec());
            return;
        }
        let entry = self
            .partials
            .entry(key)
            .or_insert_with(|| (total_chunks, vec![None; total_chunks as usize]));
        if entry.0 != total_chunks {
            return;
        }
        if entry.1[chunk_idx as usize].is_none() {
            entry.1[chunk_idx as usize] = Some(body.to_vec());
        }
        if entry.1.iter().all(Option::is_some) {
            let (_, chunks) = self.partials.remove(&key).unwrap();
            let total_len: usize = chunks.iter().map(|c| c.as_ref().unwrap().len()).sum();
            let mut assembled = Vec::with_capacity(total_len);
            for c in chunks {
                assembled.extend_from_slice(&c.unwrap());
            }
            self.completed.insert(key, assembled);
        }
    }

    async fn recv_from_set(
        &mut self,
        round: u32,
        tag: u8,
        expected_ids: &[usize],
    ) -> Result<Vec<Vec<u8>>, P2pError> {
        let mut out: Vec<Option<Vec<u8>>> = expected_ids
            .iter()
            .map(|&id| self.completed.remove(&(self.session_id, round, tag, id)))
            .collect();
        let mut remaining = out.iter().filter(|x| x.is_none()).count();
        while remaining > 0 {
            let (pk, buf) = self
                .receiver
                .recv()
                .await
                .map_err(|_| P2pError::TransportClosed)?;
            self.ingest_raw(&pk, buf.as_ref());
            for (pos, &id) in expected_ids.iter().enumerate() {
                if out[pos].is_none()
                    && let Some(msg) = self.completed.remove(&(self.session_id, round, tag, id))
                {
                    out[pos] = Some(msg);
                    remaining -= 1;
                }
            }
        }
        Ok(out.into_iter().map(Option::unwrap).collect())
    }

    /// Receives messages from all `expected_ids` up to `timeout`.
    ///
    /// Returns `Ok(Ok(messages))` when every expected peer delivers before `timeout`, or
    /// `Ok(Err(missing_ids))` naming only the peers that did not arrive in time so callers
    /// can exclude lagging/offline peers from the current batch without permanently banning them.
    async fn recv_from_set_timed<E: Clock>(
        &mut self,
        clock: &E,
        round: u32,
        tag: u8,
        expected_ids: &[usize],
        timeout: Duration,
    ) -> Result<Result<Vec<Vec<u8>>, Vec<usize>>, P2pError> {
        let mut out: Vec<Option<Vec<u8>>> = expected_ids
            .iter()
            .map(|&id| self.completed.remove(&(self.session_id, round, tag, id)))
            .collect();
        let mut remaining = out.iter().filter(|x| x.is_none()).count();
        if remaining == 0 {
            return Ok(Ok(out.into_iter().map(Option::unwrap).collect()));
        }
        let sleep = clock.sleep(timeout);
        futures::pin_mut!(sleep);
        while remaining > 0 {
            select! {
                _ = &mut sleep => {
                    let missing: Vec<usize> = expected_ids
                        .iter()
                        .enumerate()
                        .filter_map(|(pos, &id)| out[pos].is_none().then_some(id))
                        .collect();
                    return Ok(Err(missing));
                },
                res = self.receiver.recv() => {
                    let (pk, buf) = res.map_err(|_| P2pError::TransportClosed)?;
                    self.ingest_raw(&pk, buf.as_ref());
                    for (pos, &id) in expected_ids.iter().enumerate() {
                        if out[pos].is_none()
                            && let Some(msg) = self.completed.remove(&(self.session_id, round, tag, id))
                        {
                            out[pos] = Some(msg);
                            remaining -= 1;
                        }
                    }
                },
            }
        }
        Ok(Ok(out.into_iter().map(Option::unwrap).collect()))
    }

    async fn recv_one_timed<E: Clock>(
        &mut self,
        clock: &E,
        round: u32,
        tag: u8,
        sender_id: usize,
        timeout: Duration,
    ) -> Result<Option<Vec<u8>>, P2pError> {
        let key = (self.session_id, round, tag, sender_id);
        if let Some(msg) = self.completed.remove(&key) {
            return Ok(Some(msg));
        }
        let sleep = clock.sleep(timeout);
        futures::pin_mut!(sleep);
        loop {
            select! {
                _ = &mut sleep => {
                    return Ok(None);
                },
                res = self.receiver.recv() => {
                    let (pk, buf) = res.map_err(|_| P2pError::TransportClosed)?;
                    self.ingest_raw(&pk, buf.as_ref());
                    if let Some(msg) = self.completed.remove(&key) {
                        return Ok(Some(msg));
                    }
                },
            }
        }
    }

    async fn p2p_broadcast(
        &mut self,
        round: u32,
        tag: u8,
        payload: &[u8],
        active_ids: &[usize],
    ) -> Result<Vec<Vec<u8>>, P2pError> {
        self.rounds += 1;
        self.broadcast_framed(active_ids, round, tag, payload)?;
        self.recv_from_set(round, tag, active_ids).await
    }

    async fn p2p_broadcast_timed<E: Clock>(
        &mut self,
        clock: &E,
        round: u32,
        tag: u8,
        payload: &[u8],
        active_ids: &[usize],
        timeout: Duration,
    ) -> Result<Vec<Vec<u8>>, RoundFault> {
        self.rounds += 1;
        self.broadcast_framed(active_ids, round, tag, payload)?;
        match self
            .recv_from_set_timed(clock, round, tag, active_ids, timeout)
            .await?
        {
            Ok(msgs) => Ok(msgs),
            Err(missing) => Err(RoundFault::TimedOut(missing)),
        }
    }

    async fn p2p_exchange(
        &mut self,
        round: u32,
        tag: u8,
        per_peer: &[Vec<u8>],
        active_ids: &[usize],
    ) -> Result<Vec<Vec<u8>>, P2pError> {
        self.rounds += 1;
        for (&id, msg) in active_ids.iter().zip(per_peer.iter()) {
            self.send_framed(id, round, tag, msg)?;
        }
        self.recv_from_set(round, tag, active_ids).await
    }

    async fn p2p_exchange_timed<E: Clock>(
        &mut self,
        clock: &E,
        round: u32,
        tag: u8,
        per_peer: &[Vec<u8>],
        active_ids: &[usize],
        timeout: Duration,
    ) -> Result<Vec<Vec<u8>>, RoundFault> {
        self.rounds += 1;
        for (&id, msg) in active_ids.iter().zip(per_peer.iter()) {
            self.send_framed(id, round, tag, msg)?;
        }
        match self
            .recv_from_set_timed(clock, round, tag, active_ids, timeout)
            .await?
        {
            Ok(msgs) => Ok(msgs),
            Err(missing) => Err(RoundFault::TimedOut(missing)),
        }
    }

    /// Sparse exchange: sends only non-empty messages in `per_peer`, and waits only for peers
    /// listed in `expect_from`.
    async fn p2p_sparse_exchange(
        &mut self,
        round: u32,
        tag: u8,
        send_to: &[(usize, Vec<u8>)],
        expect_from: &[usize],
    ) -> Result<Vec<Vec<u8>>, P2pError> {
        self.rounds += 1;
        for (id, msg) in send_to {
            self.send_framed(*id, round, tag, msg)?;
        }
        self.recv_from_set(round, tag, expect_from).await
    }

    /// Direct King-DN star opening of a degree-`2f` secret vector `share_deg2f`.
    ///
    /// Every active peer sends its share ONLY to `king_id` (`O(1)` per validator in `n`).
    /// `king_id` verifies all `m` shares against `code_2f` and broadcasts the opened secret
    /// back to all active peers. If `king_id` stalls past `KING_TIMEOUT` or reports a dispute,
    /// returns `Err(RoundFault::KingDispute { king_id })`.
    #[allow(clippy::too_many_arguments)]
    async fn p2p_king_open<E: Clock>(
        &mut self,
        clock: &E,
        round: u32,
        tag: u8,
        king_id: usize,
        share_deg2f: &[u8],
        active_ids: &[usize],
        code_2f: &RsCode,
        corrupt_king_output: bool,
    ) -> Result<Vec<u8>, RoundFault> {
        self.rounds += 2;
        self.send_framed(king_id, round, tag, share_deg2f)?;
        let my_id = self.my_idx.expect("king_open requires active participant");
        if my_id == king_id {
            let mut reply = Vec::with_capacity(1 + share_deg2f.len());
            match self
                .recv_from_set_timed(clock, round, tag, active_ids, ROUND_TIMEOUT)
                .await?
            {
                Ok(received) => {
                    let refs: Vec<&[u8]> = received.iter().map(Vec::as_slice).collect();
                    if let Ok(mut secret) = code_2f.check_and_interpolate(&refs) {
                        if corrupt_king_output && !secret.is_empty() {
                            secret[0] ^= 0x55;
                        }
                        reply.push(KING_OK);
                        reply.extend_from_slice(&secret);
                    } else {
                        reply.push(KING_DISPUTE);
                    }
                }
                Err(_) => {
                    reply.push(KING_DISPUTE);
                }
            }
            self.broadcast_framed(active_ids, round + 1, tag, &reply)?;
        }
        let Some(reply) = self
            .recv_one_timed(clock, round + 1, tag, king_id, KING_TIMEOUT)
            .await?
        else {
            self.king_rotations += 1;
            // King stalled (e.g. rebooting/partitioned): exclude for this batch without banning.
            return Err(RoundFault::TimedOut(vec![king_id]));
        };
        if reply.first().copied() != Some(KING_OK) || reply.len() != 1 + share_deg2f.len() {
            self.king_rotations += 1;
            return Err(RoundFault::KingDispute { king_id });
        }
        Ok(reply[1..].to_vec())
    }

    /// Direct King-DN star opening with piggybacked 16-byte salt commitment reveals.
    ///
    /// Every peer sends `my_salt_seed (16 B) || share_deg2f` to `king_id`. `king_id` verifies
    /// all `m` reveals against `salt_commits`, interpolates `share_deg2f` via `code_2f`, and
    /// broadcasts `KING_OK || all_seeds (m * 16 B) || opened`. Every peer locally verifies
    /// every reveal against `salt_commits` and XORs all seeds into `batch_salt_seed`.
    #[allow(clippy::too_many_arguments)]
    async fn p2p_king_open_with_salt<E: Clock>(
        &mut self,
        clock: &E,
        round: u32,
        tag: u8,
        king_id: usize,
        my_salt_seed: &[u8; 16],
        salt_commits: &[[u8; 32]],
        share_deg2f: &[u8],
        active_ids: &[usize],
        code_2f: &RsCode,
        corrupt_king_output: bool,
    ) -> Result<([u8; 16], Vec<u8>), RoundFault> {
        self.rounds += 2;
        let mut msg = Vec::with_capacity(16 + share_deg2f.len());
        msg.extend_from_slice(my_salt_seed);
        msg.extend_from_slice(share_deg2f);
        self.send_framed(king_id, round, tag, &msg)?;

        let m = active_ids.len();
        let my_id = self.my_idx.expect("king_open requires active participant");
        if my_id == king_id {
            let mut reply = Vec::with_capacity(1 + m * 16 + share_deg2f.len());
            match self
                .recv_from_set_timed(clock, round, tag, active_ids, ROUND_TIMEOUT)
                .await?
            {
                Ok(received) => {
                    let mut all_valid = true;
                    let mut all_seeds = Vec::with_capacity(m * 16);
                    let mut refs: Vec<&[u8]> = Vec::with_capacity(m);
                    for ((&id, raw), commit) in active_ids.iter().zip(&received).zip(salt_commits) {
                        if raw.len() != 16 + share_deg2f.len() {
                            all_valid = false;
                            break;
                        }
                        let expected = hash32(
                            SALT_COMMIT_DOMAIN,
                            &[&(id as u32).to_le_bytes(), &raw[..16]],
                        );
                        if expected.as_slice() != commit.as_slice() {
                            all_valid = false;
                            break;
                        }
                        all_seeds.extend_from_slice(&raw[..16]);
                        refs.push(&raw[16..]);
                    }
                    if all_valid && let Ok(mut secret) = code_2f.check_and_interpolate(&refs) {
                        if corrupt_king_output && !secret.is_empty() {
                            secret[0] ^= 0x55;
                        }
                        reply.push(KING_OK);
                        reply.extend_from_slice(&all_seeds);
                        reply.extend_from_slice(&secret);
                    } else {
                        reply.push(KING_DISPUTE);
                    }
                }
                Err(_) => {
                    reply.push(KING_DISPUTE);
                }
            }
            self.broadcast_framed(active_ids, round + 1, tag, &reply)?;
        }
        let Some(reply) = self
            .recv_one_timed(clock, round + 1, tag, king_id, KING_TIMEOUT)
            .await?
        else {
            self.king_rotations += 1;
            return Err(RoundFault::TimedOut(vec![king_id]));
        };
        let expected_len = 1 + m * 16 + share_deg2f.len();
        if reply.first().copied() != Some(KING_OK) || reply.len() != expected_len {
            self.king_rotations += 1;
            return Err(RoundFault::KingDispute { king_id });
        }
        // Every peer independently verifies all m piggybacked salt reveals against Round 1 commits!
        let mut batch_salt_seed = [0u8; 16];
        for (pos, (&id, commit)) in active_ids.iter().zip(salt_commits).enumerate() {
            let seed_slice = &reply[1 + pos * 16..1 + (pos + 1) * 16];
            let expected = hash32(
                SALT_COMMIT_DOMAIN,
                &[&(id as u32).to_le_bytes(), seed_slice],
            );
            if expected.as_slice() != commit.as_slice() {
                // King broadcast a bad salt reveal -> King provably cheated!
                return Err(RoundFault::Blamed(vec![king_id]));
            }
            for (dst, &b) in batch_salt_seed.iter_mut().zip(seed_slice.iter()) {
                *dst ^= b;
            }
        }
        Ok((batch_salt_seed, reply[1 + m * 16..].to_vec()))
    }
}

/// Validates committee parameters for the chosen [`FaultModel`].
///
/// Always selects the minimum signing polynomial threshold `t = (n + f) / 2 + 1` required for
/// quorum-intersection safety (`2 * (t - f) > n - f`), preventing `f` Byzantine validators from
/// combining with two disjoint partitions of the `n - f` honest validators to forge conflicting
/// UOV certificates:
/// - `N3f1` (`n = 3f + 1`): `t = 2f + 1`; for `n = 3f + 2` (e.g. `n = 5, 50`), `t = 2f + 2`.
/// - `N5f1` (`n = 5f + 1`): `t = 3f + 1` (degree `3f`), leaving `(n - f + b) - t >= f + b >= 2b`
///   Reed-Solomon parity evaluations for exact zero-MAC Berlekamp-Welch blame of all `b <= f`
///   cheaters.
const fn validate_committee(n: usize, fault_model: FaultModel) -> Result<(usize, usize), P2pError> {
    let (min_n, denom) = match fault_model {
        FaultModel::N3f1 => (4usize, 3usize),
        FaultModel::N5f1 => (6usize, 5usize),
    };
    if n < min_n || n > 255 {
        return Err(P2pError::InvalidCommittee {
            n,
            degree: 0,
            signing_threshold: 0,
        });
    }
    let f = (n - 1) / denom;
    let t = (n + f) / 2 + 1;
    if f == 0 || n < denom * f + 1 {
        return Err(P2pError::InvalidCommittee {
            n,
            degree: f,
            signing_threshold: t,
        });
    }
    Ok((f, t))
}

/// Generates `count` uniform independent degree-`degree` sharings of length `len` using
/// PRG-seeded Shamir + Vandermonde extraction (`O(1)` per validator in `n`!).
#[allow(clippy::too_many_arguments)]
async fn p2p_prg_random_batch<Pk, S, R, B>(
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    salt_base: u64,
    my_id: usize,
    pair_seeds: &[[u8; 16]],
    active_ids: &[usize],
    degree: usize,
    len: usize,
    count: usize,
    rng: &mut impl CryptoRng,
) -> Result<Vec<Vec<u8>>, P2pError>
where
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    if count == 0 || len == 0 {
        return Ok(vec![Vec::new(); count]);
    }
    let m = active_ids.len();
    let per_batch = (m - 2 * degree).max(1);
    let num_batches = count.div_ceil(per_batch);
    let my_pos = active_ids
        .iter()
        .position(|&id| id == my_id)
        .expect("my_id active");

    let active_seeds: Vec<[u8; 16]> = active_ids.iter().map(|&id| pair_seeds[id]).collect();
    let mut send_to: Vec<(usize, Vec<u8>)> = active_ids[degree..]
        .iter()
        .map(|&id| (id, Vec::with_capacity(num_batches * len)))
        .collect();

    for b in 0..num_batches {
        let mut sec_seed = [0u8; 16];
        rng.fill_bytes(&mut sec_seed);
        let (_, wire) = prg_shamir_deal_random_gf256(
            PRG_RAND_DOMAIN,
            &sec_seed,
            &active_seeds,
            salt_base + b as u64,
            len,
            degree,
            active_ids,
        );
        for (dst, w) in send_to.iter_mut().zip(&wire[degree..]) {
            dst.1.extend_from_slice(w);
        }
    }

    let expect_from: &[usize] = if my_pos < degree { &[] } else { active_ids };
    let received = chan
        .p2p_sparse_exchange(round, tag, &send_to, expect_from)
        .await?;

    let mut out = Vec::with_capacity(count);
    for b in 0..num_batches {
        let need = (count - out.len()).min(per_batch);
        let mut dealer_shares = Vec::with_capacity(m);
        for (d_pos, &d_id) in active_ids.iter().enumerate() {
            if my_pos < degree {
                dealer_shares.push(prg_expand(
                    PRG_RAND_DOMAIN,
                    &pair_seeds[d_id],
                    salt_base + b as u64,
                    len,
                ));
            } else {
                let off = b * len;
                dealer_shares.push(received[d_pos][off..off + len].to_vec());
            }
        }
        let refs: Vec<&[u8]> = dealer_shares.iter().map(Vec::as_slice).collect();
        out.extend(vandermonde_extract_gf256(&refs, need));
    }
    Ok(out)
}

/// Generates `count` uniform independent `[0]_{2f}` zero-sharings of length `len` via
/// PRG-seeded Shamir + Vandermonde extraction (`O(1)` per validator in `n`!).
#[allow(clippy::too_many_arguments)]
async fn p2p_prg_zero_share_batch<Pk, S, R, B>(
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    salt_base: u64,
    my_id: usize,
    pair_seeds: &[[u8; 16]],
    active_ids: &[usize],
    degree: usize,
    len: usize,
    count: usize,
) -> Result<Vec<Vec<u8>>, P2pError>
where
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    if count == 0 || len == 0 {
        return Ok(vec![Vec::new(); count]);
    }
    let m = active_ids.len();
    let deg_hi = 2 * degree;
    let per_batch = (m - deg_hi).max(1);
    let num_batches = count.div_ceil(per_batch);
    let my_pos = active_ids
        .iter()
        .position(|&id| id == my_id)
        .expect("my_id active");

    let active_seeds: Vec<[u8; 16]> = active_ids.iter().map(|&id| pair_seeds[id]).collect();
    let mut send_to: Vec<(usize, Vec<u8>)> = active_ids[deg_hi..]
        .iter()
        .map(|&id| (id, Vec::with_capacity(num_batches * len)))
        .collect();

    for b in 0..num_batches {
        let (_, wire) = prg_shamir_deal_zero_gf256(
            PRG_ZERO_DOMAIN,
            &active_seeds,
            salt_base + b as u64,
            len,
            deg_hi,
            active_ids,
        );
        for (dst, w) in send_to.iter_mut().zip(&wire[deg_hi..]) {
            dst.1.extend_from_slice(w);
        }
    }

    let expect_from: &[usize] = if my_pos < deg_hi { &[] } else { active_ids };
    let received = chan
        .p2p_sparse_exchange(round, tag, &send_to, expect_from)
        .await?;

    let mut out = Vec::with_capacity(count);
    for b in 0..num_batches {
        let need = (count - out.len()).min(per_batch);
        let mut dealer_shares = Vec::with_capacity(m);
        for (d_pos, &d_id) in active_ids.iter().enumerate() {
            if my_pos < deg_hi {
                dealer_shares.push(prg_expand(
                    PRG_ZERO_DOMAIN,
                    &pair_seeds[d_id],
                    salt_base + b as u64,
                    len,
                ));
            } else {
                let off = b * len;
                dealer_shares.push(received[d_pos][off..off + len].to_vec());
            }
        }
        let refs: Vec<&[u8]> = dealer_shares.iter().map(Vec::as_slice).collect();
        out.extend(vandermonde_extract_gf256(&refs, need));
    }
    Ok(out)
}

/// Pairwise symmetric 16-byte PRG seed setup over authenticated P2P channels.
///
/// For each pair `(i, j)` with `i < j`, participant `i` samples a random 16-byte seed and sends
/// it to `j`. Both hold the identical symmetric `pair_seeds[j]` / `pair_seeds[i]` with zero
/// trusted dealer.
async fn p2p_setup_pair_seeds<Pk, S, R, B>(
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    n: usize,
    my_id: usize,
    active_ids: &[usize],
    rng: &mut impl CryptoRng,
) -> Result<Vec<[u8; 16]>, P2pError>
where
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let mut seeds = vec![[0u8; 16]; n];
    rng.fill_bytes(&mut seeds[my_id]);
    let mut send_to = Vec::new();
    let mut expect_from = Vec::new();
    for &peer in active_ids {
        if peer > my_id {
            let mut s = [0u8; 16];
            rng.fill_bytes(&mut s);
            seeds[peer] = s;
            send_to.push((peer, s.to_vec()));
        } else if peer < my_id {
            expect_from.push(peer);
        }
    }
    let received = chan
        .p2p_sparse_exchange(round, tag, &send_to, &expect_from)
        .await?;
    for (&peer, msg) in expect_from.iter().zip(received) {
        if msg.len() == 16 {
            seeds[peer].copy_from_slice(&msg);
        }
    }
    Ok(seeds)
}

/// Commit-reveal a 16-byte joint public seed across `active_ids`.
async fn p2p_commit_reveal_seed16<Pk, S, R, B>(
    chan: &mut P2pTransport<Pk, S, R, B>,
    round_base: u32,
    tag_base: u8,
    domain: &[u8],
    my_id: usize,
    active_ids: &[usize],
    rng: &mut impl CryptoRng,
) -> Result<[u8; 16], RoundFault>
where
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let mut my_seed = [0u8; 16];
    rng.fill_bytes(&mut my_seed);
    let my_commit = hash32(domain, &[&(my_id as u32).to_le_bytes(), &my_seed]);
    let commits = chan
        .p2p_broadcast(round_base, tag_base, &my_commit, active_ids)
        .await?;
    let reveals = chan
        .p2p_broadcast(round_base + 1, tag_base + 1, &my_seed, active_ids)
        .await?;
    let mut bad = Vec::new();
    let mut combined = [0u8; 16];
    for ((&id, c), r) in active_ids.iter().zip(&commits).zip(&reveals) {
        if r.len() != 16 || c.len() != 32 {
            bad.push(id);
            continue;
        }
        let expected = hash32(domain, &[&(id as u32).to_le_bytes(), r]);
        if expected.as_slice() != c.as_slice() {
            bad.push(id);
            continue;
        }
        for (dst, &b) in combined.iter_mut().zip(r.iter()) {
            *dst ^= b;
        }
    }
    if !bad.is_empty() {
        return Err(RoundFault::Blamed(bad));
    }
    Ok(combined)
}

/// Runs a 128-bit RLC active audit on a batch of Direct King-DN openings and degree-`f` sharings.
///
/// Checks in ONE tiny round (64 bytes per peer):
/// 1. Every King broadcast the identical value to all active peers (equivocation check).
/// 2. Every King's opened secret matches the true degree-`2f` polynomial (`rlc_gf256_128`).
/// 3. All degree-`f` shares lie on valid degree-`f` polynomials (`code_f.decode_with_blame`).
#[allow(clippy::too_many_arguments)]
async fn p2p_active_audit<E, Pk, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    active_ids: &[usize],
    code_f: &RsCode,
    code_2f: &RsCode,
    deg_f_concat: &[u8],
    audit_blind_16: Option<&[u8]>,
    king_checks: &[(usize, &[u8], &[u8])],
) -> Result<(), RoundFault>
where
    E: Clock,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let mut transcript_hasher = Sha256::default();
    transcript_hasher.update(AUDIT_CHAL_DOMAIN);
    transcript_hasher.update(&chan.session_id.to_le_bytes());
    transcript_hasher.update(&round.to_le_bytes());
    for &(king_id, _, opened) in king_checks {
        transcript_hasher.update(&(king_id as u32).to_le_bytes());
        transcript_hasher.update(&(opened.len() as u64).to_le_bytes());
        transcript_hasher.update(opened);
    }
    let (_, transcript_digest) = transcript_hasher.finalize();
    let transcript_hash: [u8; 32] = transcript_digest
        .as_ref()
        .try_into()
        .expect("sha256 is 32 bytes");

    // Derive independent 128-bit RLC tags for degree-f shares (masked by fresh 16 B degree-f
    // blind when supplied so zero bits leak) and each King opening.
    let chal_f = hash32(AUDIT_CHAL_DOMAIN, &[b"deg_f", &transcript_hash]);
    let mut my_rlc_f = rlc_gf256_128(&chal_f, deg_f_concat);
    if let Some(blind) = audit_blind_16
        && blind.len() == 16
    {
        xor_bytes_in_place(&mut my_rlc_f, blind);
    }

    let mut payload = Vec::with_capacity(32 + 16 + king_checks.len() * 16);
    payload.extend_from_slice(&transcript_hash);
    payload.extend_from_slice(&my_rlc_f);
    let mut expected_king_rlcs = Vec::with_capacity(king_checks.len());
    for (idx, &(_, local_2f, opened)) in king_checks.iter().enumerate() {
        let chal_k = hash32(
            AUDIT_CHAL_DOMAIN,
            &[b"king", &(idx as u32).to_le_bytes(), &transcript_hash],
        );
        let local_tag = rlc_gf256_128(&chal_k, local_2f);
        let pub_tag = rlc_gf256_128(&chal_k, opened);
        payload.extend_from_slice(&local_tag);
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

    // 1. Check transcript hash agreement (detects King equivocation).
    let mut hash_counts: BTreeMap<&[u8], usize> = BTreeMap::new();
    for msg in &recv {
        *hash_counts.entry(&msg[..32]).or_default() += 1;
    }
    if hash_counts.len() > 1 {
        let mut kings: Vec<usize> = king_checks.iter().map(|&(k, _, _)| k).collect();
        kings.sort_unstable();
        kings.dedup();
        return Err(RoundFault::Blamed(kings));
    }

    // 2. Check degree-f RLC with Berlekamp-Welch blame.
    let f_refs: Vec<&[u8]> = recv.iter().map(|m| &m[32..48]).collect();
    let max_e = code_f.max_correctable_errors();
    let dec_f = code_f
        .decode_with_blame(&f_refs, max_e)
        .map_err(P2pError::Crypto)?;
    if !dec_f.cheaters.is_empty() {
        return Err(RoundFault::Blamed(dec_f.cheaters));
    }

    // 3. Check each King opening via degree-2f interpolation of the 16-byte RLC tags.
    for (idx, &(king_id, _, _)) in king_checks.iter().enumerate() {
        let off = 48 + idx * 16;
        let k_refs: Vec<&[u8]> = recv.iter().map(|m| &m[off..off + 16]).collect();
        match code_2f.check_and_interpolate(&k_refs) {
            Ok(interp_tag) => {
                if interp_tag.as_slice() != expected_king_rlcs[idx].as_slice() {
                    // Honest degree-2f polynomial agrees, so the King lied about f(0)!
                    return Err(RoundFault::Blamed(vec![king_id]));
                }
            }
            Err(_) => {
                // Some non-King participant corrupted its degree-2f share.
                return Err(RoundFault::KingDispute { king_id });
            }
        }
    }

    Ok(())
}

/// Runs a zero-trusted-dealer networked P2P DKG for Classic UOV over `commonware-p2p`.
///
/// Produces each validator's isolated [`DistributedKeyShare`] containing the constant compact
/// public key `cpk = seed_pk || P3`, degree-`f` shares of `O` and `L`, pairwise PRG seeds,
/// and per-verifier Carter-Wegman MAC keys/shares.
#[allow(clippy::too_many_arguments)]
pub async fn run_p2p_dkg<E, Pk, P, S, R, B>(
    mut context: E,
    session_id: u64,
    participants: Set<Pk>,
    my_idx: usize,
    fault_model: FaultModel,
    mac_key_size: MacKeySize,
    sender: S,
    receiver: R,
    blocker: B,
) -> Result<(DistributedKeyShare<P>, P2pProtocolReport<Pk>), P2pError>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    run_p2p_dkg_inner::<E, Pk, P, S, R, B>(
        &mut context,
        session_id,
        participants,
        my_idx,
        fault_model,
        mac_key_size,
        sender,
        receiver,
        blocker,
        #[cfg(test)]
        TestFaultConfig::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_p2p_dkg_inner<E, Pk, P, S, R, B>(
    context: &mut E,
    session_id: u64,
    participants: Set<Pk>,
    my_idx: usize,
    fault_model: FaultModel,
    mac_key_size: MacKeySize,
    sender: S,
    receiver: R,
    blocker: B,
    #[cfg(test)] fault: TestFaultConfig,
) -> Result<(DistributedKeyShare<P>, P2pProtocolReport<Pk>), P2pError>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let n = participants.len();
    let (degree, signing_threshold) = validate_committee(n, fault_model)?;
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
    let mut round_cursor: u32 = 1;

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
        let code_f = RsCode::new(&active_ids, degree)?;
        let code_2f = RsCode::new(&active_ids, 2 * degree)?;
        let res: Result<DistributedKeyShare<P>, RoundFault> = async {
            // 1. Joint commit-reveal of public seed_pk (16 bytes).
            let seed_pk = p2p_commit_reveal_seed16(
                &mut chan,
                round_cursor,
                1,
                SEED_COMMIT_DOMAIN,
                my_idx,
                &active_ids,
                context,
            )
            .await?;
            round_cursor += 2;
            let (p1, p2) = expand_p1_p2::<P>(&seed_pk);

            // 2. Pairwise symmetric 16-byte PRG seeds for zero-bandwidth future sharings.
            let pair_seeds =
                p2p_setup_pair_seeds(&mut chan, round_cursor, 3, n, my_idx, &active_ids, context)
                    .await?;
            round_cursor += 1;

            // 3. Deal secret oil matrix O (V x O) at degree f via PRG-seeded Vandermonde!
            let mut o_shares = p2p_prg_random_batch(
                &mut chan,
                round_cursor,
                4,
                session_id ^ ((attempt as u64) << 32) ^ 1,
                my_idx,
                &pair_seeds,
                &active_ids,
                degree,
                P::V * P::O,
                1,
                context,
            )
            .await?;
            round_cursor += 1;
            let o_share = o_shares.pop().unwrap();

            // 4. Local verifier MAC key generation and degree-f sharing of alpha power vectors.
            let verifier_mac_key = VerifierMacKey::<P>::random(context);
            let my_alpha_pows = verifier_alpha_pows_bytes::<P>(&verifier_mac_key, mac_key_size);
            let alpha_len = my_alpha_pows.len();
            let dealt_alpha = shamir_deal_gf256(context, &my_alpha_pows, degree, &active_ids);
            let recv_alpha = chan
                .p2p_exchange(round_cursor, 5, &dealt_alpha, &active_ids)
                .await?;
            round_cursor += 1;
            let mut verifier_alpha_shares = vec![vec![0u8; alpha_len]; n];
            for (&d_id, msg) in active_ids.iter().zip(recv_alpha) {
                if msg.len() != alpha_len {
                    return Err(RoundFault::Blamed(vec![d_id]));
                }
                verifier_alpha_shares[d_id] = msg;
            }

            // 5. Local linear F2 = P1*O + P2 and L = (P1 + P1^T)*O + P2 (zero network!).
            let f2_share = local_f2_from_o_share::<P>(&p1, Some(&p2), &o_share);
            let l_share = local_l_from_o_share::<P>(&p1, &p2, &o_share);

            // 6. Local degree-2f P3 = Upper(O^T * F2) + PRG zero-sharing [0]_{2f} -> Direct King open!
            let mut p3_share = compute_p3_from_f2::<P>(&o_share, &f2_share);
            let mut z_p3 = p2p_prg_zero_share_batch(
                &mut chan,
                round_cursor,
                6,
                session_id ^ ((attempt as u64) << 32) ^ 2,
                my_idx,
                &pair_seeds,
                &active_ids,
                degree,
                P::P3_BYTES,
                1,
            )
            .await?;
            round_cursor += 1;
            xor_bytes_in_place(&mut p3_share, &z_p3.pop().unwrap());

            let king_id = active_ids[(attempt + (session_id as usize)) % active_ids.len()];
            #[cfg(test)]
            let corrupt_king = fault.corrupt_king_broadcast && my_idx == king_id;
            #[cfg(not(test))]
            let corrupt_king = false;

            let p3_pub = chan
                .p2p_king_open(
                    context,
                    round_cursor,
                    7,
                    king_id,
                    &p3_share,
                    &active_ids,
                    &code_2f,
                    corrupt_king,
                )
                .await?;
            round_cursor += 2;

            // 7. Always-on 128-bit RLC audit checking O, alpha_v, and King's opened P3!
            let mut deg_f_all = Vec::with_capacity(o_share.len() + active_ids.len() * alpha_len);
            deg_f_all.extend_from_slice(&o_share);
            for &id in &active_ids {
                deg_f_all.extend_from_slice(&verifier_alpha_shares[id]);
            }
            p2p_active_audit(
                context,
                &mut chan,
                round_cursor,
                8,
                &active_ids,
                &code_f,
                &code_2f,
                &deg_f_all,
                None,
                &[(king_id, &p3_share, &p3_pub)],
            )
            .await?;
            round_cursor += 1;

            let mut cpk = Vec::with_capacity(P::CPK_BYTES);
            cpk.extend_from_slice(&seed_pk);
            cpk.extend_from_slice(&p3_pub);
            let epk = ExpandedPublicKey::<P>::from_compact(&cpk)
                .ok_or(P2pError::Crypto(VinaigretteError::InvalidPublicKey))?;

            Ok(DistributedKeyShare {
                n,
                degree,
                signing_threshold,
                index: my_idx,
                cpk,
                epk,
                o_share,
                l_share,
                verifier_mac_key,
                mac_key_size,
                verifier_alpha_shares,
                pair_seeds,
            })
        }
        .await;

        match res {
            Ok(key) => return Ok((key, chan.report())),
            Err(RoundFault::Fatal(e)) => return Err(e),
            Err(RoundFault::Blamed(cheaters)) => {
                for id in cheaters {
                    chan.block_peer(id);
                    active_ids.retain(|&x| x != id);
                }
                round_cursor += 16;
            }
            Err(RoundFault::TimedOut(missing)) => {
                for id in missing {
                    active_ids.retain(|&x| x != id);
                }
                round_cursor += 16;
            }
            Err(RoundFault::KingDispute { king_id }) => {
                // Rotate away from failing King and retry fresh DKG attempt.
                chan.block_peer(king_id);
                active_ids.retain(|&x| x != king_id);
                round_cursor += 16;
            }
        }
    }

    Err(P2pError::InsufficientHonest {
        remaining: active_ids.len(),
        required: signing_threshold,
    })
}

/// Proactive epoch resharing from an old committee to an arbitrary new committee
/// (overlapping or disjoint, potentially different size and threshold) while preserving
/// the **exact same constant compact public key `cpk`**.
///
/// Uses a zero-knowledge blinded old-committee syndrome check (`RsCode::decode_with_blame`)
/// so any cheating old dealer is mathematically identified and blocked via [`Blocker`] with
/// zero leakage of the live secret key `O`.
#[allow(clippy::too_many_arguments)]
pub async fn run_p2p_reshare<E, Pk, P, S, R, B>(
    mut context: E,
    session_id: u64,
    all_participants: Set<Pk>,
    old_indices: &[usize],
    new_indices: &[usize],
    my_global_idx: usize,
    old_share: Option<&DistributedKeyShare<P>>,
    cpk: &[u8],
    old_fault_model: FaultModel,
    new_fault_model: FaultModel,
    mac_key_size: MacKeySize,
    sender: S,
    receiver: R,
    blocker: B,
) -> Result<(Option<DistributedKeyShare<P>>, P2pProtocolReport<Pk>), P2pError>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    run_p2p_reshare_inner::<E, Pk, P, S, R, B>(
        &mut context,
        session_id,
        all_participants,
        old_indices,
        new_indices,
        my_global_idx,
        old_share,
        cpk,
        old_fault_model,
        new_fault_model,
        mac_key_size,
        sender,
        receiver,
        blocker,
        #[cfg(test)]
        TestFaultConfig::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_p2p_reshare_inner<E, Pk, P, S, R, B>(
    context: &mut E,
    session_id: u64,
    all_participants: Set<Pk>,
    old_indices: &[usize],
    new_indices: &[usize],
    my_global_idx: usize,
    old_share: Option<&DistributedKeyShare<P>>,
    cpk: &[u8],
    old_fault_model: FaultModel,
    new_fault_model: FaultModel,
    mac_key_size: MacKeySize,
    sender: S,
    receiver: R,
    blocker: B,
    #[cfg(test)] fault: TestFaultConfig,
) -> Result<(Option<DistributedKeyShare<P>>, P2pProtocolReport<Pk>), P2pError>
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
    let (old_deg, _) = validate_committee(n_old, old_fault_model)?;
    let (new_deg, new_t) = validate_committee(n_new, new_fault_model)?;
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
    let old_local_ids: Vec<usize> = (0..n_old).collect();
    let my_new_pos = new_indices.iter().position(|&g| g == my_global_idx);

    // Round 1: Each old dealer reshares its own O_share at degree new_deg to every new member.
    if let Some(old_sk) = old_share {
        let mut o_to_deal = old_sk.o_share.clone();
        #[cfg(test)]
        if fault.corrupt_reshare_dealer && !o_to_deal.is_empty() {
            o_to_deal[0] ^= 0xA5;
        }
        let dealt = shamir_deal_gf256(context, &o_to_deal, new_deg, &new_local_ids);
        wipe_bytes(&mut o_to_deal);
        for (&new_g, sh) in new_indices.iter().zip(dealt) {
            chan.send_framed(new_g, 1, 10, &sh)?;
        }
    }

    let Some(my_new_idx) = my_new_pos else {
        return Ok((None, chan.report()));
    };

    // New committee receives shares from all old dealers.
    let recv_old = chan.recv_from_set(1, 10, old_indices).await?;
    let o_len = P::V * P::O;
    let mut valid_old_pos = Vec::with_capacity(n_old);
    for (pos, msg) in recv_old.iter().enumerate() {
        if msg.len() == o_len {
            valid_old_pos.push(pos);
        } else {
            chan.block_peer(old_indices[pos]);
        }
    }
    if valid_old_pos.len() <= old_deg {
        return Err(P2pError::InsufficientHonest {
            remaining: valid_old_pos.len(),
            required: old_deg + 1,
        });
    }

    // Round 2: Pairwise PRG seeds among the new committee (using global IDs for transport).
    let mut pair_seeds = vec![[0u8; 16]; n_new];
    context.fill_bytes(&mut pair_seeds[my_new_idx]);
    let mut seed_send = Vec::new();
    let mut seed_expect = Vec::new();
    for (p_idx, &peer_g) in new_indices.iter().enumerate() {
        if p_idx > my_new_idx {
            let mut s = [0u8; 16];
            context.fill_bytes(&mut s);
            pair_seeds[p_idx] = s;
            seed_send.push((peer_g, s.to_vec()));
        } else if p_idx < my_new_idx {
            seed_expect.push(peer_g);
        }
    }
    let seed_recv = chan
        .p2p_sparse_exchange(2, 11, &seed_send, &seed_expect)
        .await?;
    for (g_id, msg) in seed_expect.iter().zip(seed_recv) {
        if msg.len() == 16
            && let Some(pos) = new_indices.iter().position(|&x| x == *g_id)
        {
            pair_seeds[pos].copy_from_slice(&msg);
        }
    }

    // Round 3: Zero-knowledge blinded old-dealer consistency check!
    // Sample a fresh random degree-old_deg codeword M(x) shared at degree new_deg among the new
    // committee, then open y_d = rlc(O_d) ^ M(omega_d). Because M is uniform degree-old_deg,
    // y_d leaks ZERO bits of O, yet Berlekamp-Welch on old_local_ids pinpoints every cheating
    // old dealer!
    let code_new_f = RsCode::new(&new_local_ids, new_deg)?;
    let code_new_2f = RsCode::new(&new_local_ids, 2 * new_deg)?;
    let chal_seed = p2p_commit_reveal_seed16(
        &mut chan,
        3,
        12,
        RESHARE_CHAL_DOMAIN,
        my_global_idx,
        new_indices,
        context,
    )
    .await
    .map_err(|_| P2pError::ReshareKeyMismatch)?;
    let chal = hash32(RESHARE_CHAL_DOMAIN, &[&chal_seed, cpk]);

    // Each new member samples a random degree-old_deg polynomial (old_deg + 1)*16 bytes and
    // shares it at degree new_deg; summing gives a uniform shared mask polynomial [M]_new_f.
    let mask_poly_len = (old_deg + 1) * 16;
    let mut my_mask_poly = vec![0u8; mask_poly_len];
    context.fill_bytes(&mut my_mask_poly);
    let dealt_mask = shamir_deal_gf256(context, &my_mask_poly, new_deg, &new_local_ids);
    let recv_mask = chan.p2p_exchange(5, 14, &dealt_mask, new_indices).await?;
    let mut mask_poly_share = vec![0u8; mask_poly_len];
    for m in &recv_mask {
        if m.len() == mask_poly_len {
            xor_bytes_in_place(&mut mask_poly_share, m);
        }
    }

    // Compute blinded 16-byte RLC share for each valid old dealer d:
    // [y_d]_new_f = rlc_gf256_128(&chal, [O_d]_new_f) ^ eval(mask_poly_share, eval_point(d)).
    let mut my_blinded = Vec::with_capacity(valid_old_pos.len() * 16);
    for &d_pos in &valid_old_pos {
        let mut r = rlc_gf256_128(&chal, &recv_old[d_pos]);
        let x = eval_point(old_local_ids[d_pos]);
        let mut xp = 1u8;
        for c in 0..=old_deg {
            let coeff = &mask_poly_share[c * 16..(c + 1) * 16];
            for (dst, &b) in r.iter_mut().zip(coeff.iter()) {
                *dst ^= (Gf256(b) * Gf256(xp)).0;
            }
            xp = (Gf256(xp) * Gf256(x)).0;
        }
        my_blinded.extend_from_slice(&r);
    }
    let all_blinded = chan.p2p_broadcast(6, 15, &my_blinded, new_indices).await?;
    let mut opened_y = Vec::with_capacity(valid_old_pos.len());
    for (idx, _) in valid_old_pos.iter().enumerate() {
        let off = idx * 16;
        let refs: Vec<&[u8]> = all_blinded.iter().map(|m| &m[off..off + 16]).collect();
        let dec = code_new_f.decode_with_blame(&refs, code_new_f.max_correctable_errors())?;
        opened_y.push(dec.secret);
    }

    // Run Berlekamp-Welch over the old dealers' evaluation points to pinpoint cheating old dealers!
    let valid_old_local: Vec<usize> = valid_old_pos.iter().map(|&p| old_local_ids[p]).collect();
    let code_old = RsCode::new(&valid_old_local, old_deg)?;
    let y_refs: Vec<&[u8]> = opened_y.iter().map(Vec::as_slice).collect();
    let dec_old = code_old.decode_with_blame(&y_refs, code_old.max_correctable_errors())?;
    let mut honest_old_pos = Vec::new();
    for &p in &valid_old_pos {
        let local_id = old_local_ids[p];
        if dec_old.cheaters.contains(&local_id) {
            chan.block_peer(old_indices[p]);
        } else {
            honest_old_pos.push(p);
        }
    }
    if honest_old_pos.len() <= old_deg {
        return Err(P2pError::InsufficientHonest {
            remaining: honest_old_pos.len(),
            required: old_deg + 1,
        });
    }

    // Interpolate [O_new]_new_f from the first (old_deg + 1) honest old dealers!
    let chosen = &honest_old_pos[..old_deg + 1];
    let old_xs: Vec<u8> = chosen
        .iter()
        .map(|&p| eval_point(old_local_ids[p]))
        .collect();
    let w_old = lagrange_weights_at(&old_xs, 0);
    let chosen_refs: Vec<&[u8]> = chosen.iter().map(|&p| recv_old[p].as_slice()).collect();
    let o_share = gf256_linear_comb_slices(&w_old, &chosen_refs, o_len);

    // Local F2 & L shares, plus Direct King-DN P3 verification against the constant epoch cpk!
    let f2_share = local_f2_from_o_share::<P>(epk.p1_bytes(), Some(epk.p2_bytes()), &o_share);
    let l_share = local_l_from_o_share::<P>(epk.p1_bytes(), epk.p2_bytes(), &o_share);
    let p3_share = compute_p3_from_f2::<P>(&o_share, &f2_share);

    // Open P3 via Direct King-DN and verify it matches cpk[16..] bit-for-bit!
    let p3_king_g = new_indices[0];
    let p3_pub = chan
        .p2p_king_open(
            context,
            7,
            16,
            p3_king_g,
            &p3_share,
            new_indices,
            &code_new_2f,
            false,
        )
        .await
        .map_err(|_| P2pError::ReshareKeyMismatch)?;
    if p3_pub.as_slice() != &cpk[16..P::CPK_BYTES] {
        return Err(P2pError::ReshareKeyMismatch);
    }

    // Generate fresh per-verifier MAC keys for the new committee.
    let verifier_mac_key = VerifierMacKey::<P>::random(context);
    let my_alpha_pows = verifier_alpha_pows_bytes::<P>(&verifier_mac_key, mac_key_size);
    let alpha_len = my_alpha_pows.len();
    let dealt_alpha = shamir_deal_gf256(context, &my_alpha_pows, new_deg, &new_local_ids);
    let recv_alpha = chan.p2p_exchange(9, 17, &dealt_alpha, new_indices).await?;
    let mut verifier_alpha_shares = vec![vec![0u8; alpha_len]; n_new];
    for (p_idx, msg) in recv_alpha.into_iter().enumerate() {
        if msg.len() != alpha_len {
            return Err(P2pError::ReshareKeyMismatch);
        }
        verifier_alpha_shares[p_idx] = msg;
    }

    Ok((
        Some(DistributedKeyShare {
            n: n_new,
            degree: new_deg,
            signing_threshold: new_t,
            index: my_new_idx,
            cpk: cpk.to_vec(),
            epk,
            o_share,
            l_share,
            verifier_mac_key,
            mac_key_size,
            verifier_alpha_shares,
            pair_seeds,
        }),
        chan.report(),
    ))
}

/// Runs batched Direct King-DN + PRG-seeded Vandermonde presignature preprocessing over
/// `commonware-p2p`.
///
/// Generates `batch_size` ready-to-sign [`ShamirPresignatureShare`] values for the local
/// validator in ONE amortized pipeline:
/// - **`MacMode::OptimisticNoMac`**: 5 sequential rounds, Step 4 100% local, strictly `O(1)`
///   per-validator bandwidth in `n` (~0.95 Mbps `UovIp` / ~2.6 Mbps `UovIII` @ 1 v/s even at `n = 50`).
/// - **`MacMode::PerVerifier(cfg)`**: Adds 1-round zero-triple BDOZ per-verifier MAC setup
///   for synchronous Simplex `verify_attestation` (`Compact64` 8 B, `Short` 4 B, or `Full` 16 B).
#[allow(clippy::too_many_arguments)]
pub async fn p2p_preprocess_batch<E, Pk, P, S, R, B>(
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
    let (shares, report, _, _) = p2p_preprocess_batch_inner::<E, Pk, P, S, R, B>(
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
    .await?;
    Ok((shares, report))
}

#[allow(clippy::too_many_arguments)]
async fn p2p_preprocess_batch_inner<E, Pk, P, S, R, B>(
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
) -> Result<(Vec<ShamirPresignatureShare<P>>, P2pProtocolReport<Pk>, S, R), P2pError>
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
        return Err(P2pError::InvalidParticipant(my_idx));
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
    let mut round_cursor: u32 = 1;
    let mut collected: Vec<ShamirPresignatureShare<P>> = Vec::with_capacity(batch_size);

    for attempt in 0..MAX_PROTOCOL_RETRIES {
        let remaining_slots = batch_size.saturating_sub(collected.len());
        if remaining_slots == 0 {
            let (rep, s, r) = chan.into_parts();
            return Ok((collected, rep, s, r));
        }
        if !active_ids.contains(&my_idx) {
            return Err(P2pError::InvalidParticipant(my_idx));
        }
        if active_ids.len() < t_sign {
            return Err(P2pError::InsufficientHonest {
                remaining: active_ids.len(),
                required: t_sign,
            });
        }

        // Over-provision slightly so ~0.39% singular T_b matrices over GF(256) never stall a batch.
        let try_b = remaining_slots + (remaining_slots / 32).max(1);
        let code_f = RsCode::new(&active_ids, degree)?;
        let code_2f = RsCode::new(&active_ids, 2 * degree)?;
        let salt_ns = session_id
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add((attempt as u64) << 24);

        let step_res: Result<Vec<ShamirPresignatureShare<P>>, RoundFault> = async {
            // =====================================================================
            // FUSED ROUND 1 (1 hop instead of 5!): Salt commit + PRG-seeded
            // Vandermonde random masks (v_b, R_b, S_b) + 16 B audit blind +
            // double-sharings ([D]_f, [D]_{2f}) + zero-sharings [0]_{2f}!
            // =====================================================================
            let mask_slot_len = P::V + P::M * P::M + P::O * P::O;
            let s1_slot_len = P::M + P::M * P::O + P::V * P::O;
            let s2_slot_len = P::M * (P::O + 1);
            let m_sig_len = (P::M + 1) * P::N;
            let dbl_slot_len = match mac_mode {
                MacMode::OptimisticNoMac => s1_slot_len + s2_slot_len,
                MacMode::PerVerifier(_) => s1_slot_len + s2_slot_len + m_sig_len,
            };
            let t_zero_len = P::O * P::O;
            let sig_zero_len = match mac_mode {
                MacMode::OptimisticNoMac => m_sig_len,
                MacMode::PerVerifier(_) => 0,
            };

            let m = active_ids.len();
            let deg_hi = 2 * degree;
            let d_sign = t_sign - 1;
            debug_assert!(d_sign >= deg_hi && d_sign < m);
            let per_batch = (m - deg_hi).max(1);
            let num_batches = try_b.div_ceil(per_batch);
            let my_pos = active_ids
                .iter()
                .position(|&id| id == my_idx)
                .expect("my_id active");
            let active_seeds: Vec<[u8; 16]> = active_ids
                .iter()
                .map(|&id| key_share.pair_seeds[id])
                .collect();

            let mut my_salt_seed = [0u8; 16];
            context.fill_bytes(&mut my_salt_seed);
            let my_salt_commit = hash32(
                SALT_COMMIT_DOMAIN,
                &[&(my_idx as u32).to_le_bytes(), &my_salt_seed],
            );

            let r1_len_for = |pos: usize| -> usize {
                if pos < degree {
                    32
                } else if pos < deg_hi {
                    32 + 16 + num_batches * (mask_slot_len + dbl_slot_len)
                } else if pos < d_sign {
                    32 + 16 + num_batches * (mask_slot_len + 2 * dbl_slot_len + t_zero_len)
                } else {
                    32 + 16
                        + num_batches
                            * (mask_slot_len + 2 * dbl_slot_len + t_zero_len + sig_zero_len)
                }
            };

            let mut send_r1: Vec<Vec<u8>> = (0..m)
                .map(|p_pos| {
                    let mut buf = Vec::with_capacity(r1_len_for(p_pos));
                    buf.extend_from_slice(&my_salt_commit);
                    buf
                })
                .collect();

            // 16-byte fresh degree-f blind for zero-leakage active RLC audit.
            let audit_salt = salt_ns ^ 0xA0;
            {
                let mut sec_seed = [0u8; 16];
                context.fill_bytes(&mut sec_seed);
                let (_, wire_audit) = prg_shamir_deal_random_gf256(
                    PRG_RAND_DOMAIN,
                    &sec_seed,
                    &active_seeds,
                    audit_salt,
                    16,
                    degree,
                    &active_ids,
                );
                for p_pos in degree..m {
                    send_r1[p_pos].extend_from_slice(&wire_audit[p_pos]);
                }
            }

            // PRG random masks, double-sharings, degree-2f Step 3 zeros, and degree-d_sign
            // Step 4 OptimisticNoMac output zero-sharings packed per batch.
            let rand_salt_base = salt_ns ^ 1;
            let dbl_salt_base = salt_ns ^ 2;
            let zero_salt_base = salt_ns ^ 3;
            let sig_zero_salt_base = salt_ns ^ 5;
            for b in 0..num_batches {
                let mut sec_r = [0u8; 16];
                let mut sec_d = [0u8; 16];
                context.fill_bytes(&mut sec_r);
                context.fill_bytes(&mut sec_d);
                let (_, wire_r) = prg_shamir_deal_random_gf256(
                    PRG_RAND_DOMAIN,
                    &sec_r,
                    &active_seeds,
                    rand_salt_base + b as u64,
                    mask_slot_len,
                    degree,
                    &active_ids,
                );
                let (wire_dlo, wire_dhi) = prg_double_share_deal_gf256(
                    PRG_DBL_LO_DOMAIN,
                    PRG_DBL_HI_DOMAIN,
                    &sec_d,
                    &active_seeds,
                    dbl_salt_base + b as u64,
                    dbl_slot_len,
                    degree,
                    deg_hi,
                    &active_ids,
                );
                let (_, wire_z) = prg_shamir_deal_zero_gf256(
                    PRG_ZERO_DOMAIN,
                    &active_seeds,
                    zero_salt_base + b as u64,
                    t_zero_len,
                    deg_hi,
                    &active_ids,
                );
                let wire_zsig = if sig_zero_len > 0 {
                    Some(
                        prg_shamir_deal_zero_gf256(
                            PRG_SIG_ZERO_DOMAIN,
                            &active_seeds,
                            sig_zero_salt_base + b as u64,
                            sig_zero_len,
                            d_sign,
                            &active_ids,
                        )
                        .1,
                    )
                } else {
                    None
                };
                for p_pos in degree..m {
                    send_r1[p_pos].extend_from_slice(&wire_r[p_pos]);
                    send_r1[p_pos].extend_from_slice(&wire_dlo[p_pos]);
                    if p_pos >= deg_hi {
                        send_r1[p_pos].extend_from_slice(&wire_dhi[p_pos]);
                        send_r1[p_pos].extend_from_slice(&wire_z[p_pos]);
                    }
                    if p_pos >= d_sign
                        && let Some(ref wz) = wire_zsig
                    {
                        send_r1[p_pos].extend_from_slice(&wz[p_pos]);
                    }
                }
            }

            let recv_r1 = chan
                .p2p_exchange_timed(
                    context,
                    round_cursor,
                    20,
                    &send_r1,
                    &active_ids,
                    ROUND_TIMEOUT,
                )
                .await?;
            round_cursor += 1;

            let expected_my_len = r1_len_for(my_pos);
            let mut bad_r1 = Vec::new();
            for (&d_id, msg) in active_ids.iter().zip(&recv_r1) {
                if msg.len() != expected_my_len {
                    bad_r1.push(d_id);
                }
            }
            if !bad_r1.is_empty() {
                return Err(RoundFault::Blamed(bad_r1));
            }

            let salt_commits: Vec<[u8; 32]> = recv_r1
                .iter()
                .map(|m| m[..32].try_into().expect("32 bytes"))
                .collect();

            // Extract 16-byte audit blind.
            let mut audit_dealers = Vec::with_capacity(m);
            for (d_pos, &d_id) in active_ids.iter().enumerate() {
                if my_pos < degree {
                    audit_dealers.push(prg_expand(
                        PRG_RAND_DOMAIN,
                        &key_share.pair_seeds[d_id],
                        audit_salt,
                        16,
                    ));
                } else {
                    audit_dealers.push(recv_r1[d_pos][32..48].to_vec());
                }
            }
            let audit_refs: Vec<&[u8]> = audit_dealers.iter().map(Vec::as_slice).collect();
            let audit_blind_16 = vandermonde_extract_gf256(&audit_refs, 1).pop().unwrap();

            // Extract masks, double-sharings, degree-2f zeros, and degree-d_sign zeros via Vandermonde.
            let mut masks = Vec::with_capacity(try_b);
            let mut dbl_lo = Vec::with_capacity(try_b);
            let mut dbl_hi = Vec::with_capacity(try_b);
            let mut zeros_2f = Vec::with_capacity(try_b);
            let mut zeros_sig = Vec::with_capacity(if sig_zero_len > 0 { try_b } else { 0 });
            let per_b_stride_mid = mask_slot_len + dbl_slot_len;
            let per_b_stride_hi = mask_slot_len + 2 * dbl_slot_len + t_zero_len;
            let per_b_stride_sig = per_b_stride_hi + sig_zero_len;
            for b in 0..num_batches {
                let need = (try_b - masks.len()).min(per_batch);
                let mut r_dealers = Vec::with_capacity(m);
                let mut dlo_dealers = Vec::with_capacity(m);
                let mut dhi_dealers = Vec::with_capacity(m);
                let mut z_dealers = Vec::with_capacity(m);
                let mut zsig_dealers = Vec::with_capacity(if sig_zero_len > 0 { m } else { 0 });
                for (d_pos, &d_id) in active_ids.iter().enumerate() {
                    if my_pos < degree {
                        r_dealers.push(prg_expand(
                            PRG_RAND_DOMAIN,
                            &key_share.pair_seeds[d_id],
                            rand_salt_base + b as u64,
                            mask_slot_len,
                        ));
                        dlo_dealers.push(prg_expand(
                            PRG_DBL_LO_DOMAIN,
                            &key_share.pair_seeds[d_id],
                            dbl_salt_base + b as u64,
                            dbl_slot_len,
                        ));
                        dhi_dealers.push(prg_expand(
                            PRG_DBL_HI_DOMAIN,
                            &key_share.pair_seeds[d_id],
                            dbl_salt_base + b as u64,
                            dbl_slot_len,
                        ));
                        z_dealers.push(prg_expand(
                            PRG_ZERO_DOMAIN,
                            &key_share.pair_seeds[d_id],
                            zero_salt_base + b as u64,
                            t_zero_len,
                        ));
                    } else if my_pos < deg_hi {
                        let base = 48 + b * per_b_stride_mid;
                        r_dealers.push(recv_r1[d_pos][base..base + mask_slot_len].to_vec());
                        dlo_dealers.push(
                            recv_r1[d_pos][base + mask_slot_len..base + per_b_stride_mid].to_vec(),
                        );
                        dhi_dealers.push(prg_expand(
                            PRG_DBL_HI_DOMAIN,
                            &key_share.pair_seeds[d_id],
                            dbl_salt_base + b as u64,
                            dbl_slot_len,
                        ));
                        z_dealers.push(prg_expand(
                            PRG_ZERO_DOMAIN,
                            &key_share.pair_seeds[d_id],
                            zero_salt_base + b as u64,
                            t_zero_len,
                        ));
                    } else {
                        let stride = if my_pos < d_sign {
                            per_b_stride_hi
                        } else {
                            per_b_stride_sig
                        };
                        let base = 48 + b * stride;
                        let o1 = base + mask_slot_len;
                        let o2 = o1 + dbl_slot_len;
                        let o3 = o2 + dbl_slot_len;
                        r_dealers.push(recv_r1[d_pos][base..o1].to_vec());
                        dlo_dealers.push(recv_r1[d_pos][o1..o2].to_vec());
                        dhi_dealers.push(recv_r1[d_pos][o2..o3].to_vec());
                        z_dealers.push(recv_r1[d_pos][o3..o3 + t_zero_len].to_vec());
                    }
                    if sig_zero_len > 0 {
                        if my_pos < d_sign {
                            zsig_dealers.push(prg_expand(
                                PRG_SIG_ZERO_DOMAIN,
                                &key_share.pair_seeds[d_id],
                                sig_zero_salt_base + b as u64,
                                sig_zero_len,
                            ));
                        } else {
                            let base = 48 + b * per_b_stride_sig + per_b_stride_hi;
                            zsig_dealers.push(recv_r1[d_pos][base..base + sig_zero_len].to_vec());
                        }
                    }
                }
                let r_refs: Vec<&[u8]> = r_dealers.iter().map(Vec::as_slice).collect();
                let dlo_refs: Vec<&[u8]> = dlo_dealers.iter().map(Vec::as_slice).collect();
                let dhi_refs: Vec<&[u8]> = dhi_dealers.iter().map(Vec::as_slice).collect();
                let z_refs: Vec<&[u8]> = z_dealers.iter().map(Vec::as_slice).collect();
                masks.extend(vandermonde_extract_gf256(&r_refs, need));
                dbl_lo.extend(vandermonde_extract_gf256(&dlo_refs, need));
                dbl_hi.extend(vandermonde_extract_gf256(&dhi_refs, need));
                zeros_2f.extend(vandermonde_extract_gf256(&z_refs, need));
                if sig_zero_len > 0 {
                    let zsig_refs: Vec<&[u8]> = zsig_dealers.iter().map(Vec::as_slice).collect();
                    zeros_sig.extend(vandermonde_extract_gf256(&zsig_refs, need));
                }
            }

            // =====================================================================
            // STEP 1 (Direct King-DN + piggybacked salt reveal):
            // y_b = v_b^T P1 v_b, A_b = v_b^T L, S'_b = O * S_b
            // =====================================================================
            let mut s1_local_2f = Vec::with_capacity(try_b * s1_slot_len);
            for b in 0..try_b {
                let v_b = &masks[b][..P::V];
                let s_b = &masks[b][P::V + P::M * P::M..];

                let y_2f = uov_vinegar_quad_eval(key_share.epk.p1_bytes(), P::V, P::M, v_b);
                let a_2f = uov_vinegar_times_l(v_b, &key_share.l_share, P::V, P::O, P::M);
                let sp_2f = gf256_matmul(&key_share.o_share, P::V, P::O, s_b, P::O);

                let start = s1_local_2f.len();
                s1_local_2f.extend_from_slice(&y_2f);
                s1_local_2f.extend_from_slice(&a_2f);
                s1_local_2f.extend_from_slice(&sp_2f);
                xor_bytes_in_place(
                    &mut s1_local_2f[start..start + s1_slot_len],
                    &dbl_hi[b][..s1_slot_len],
                );
            }
            #[cfg(test)]
            if fault.corrupt_step1_share && !s1_local_2f.is_empty() {
                s1_local_2f[0] ^= 0x33;
            }

            let king1 = active_ids[(attempt + (session_id as usize)) % active_ids.len()];
            #[cfg(test)]
            let corrupt_k1 = fault.corrupt_king_broadcast && my_idx == king1;
            #[cfg(not(test))]
            let corrupt_k1 = false;

            let (batch_salt_seed, s1_opened) = match chan
                .p2p_king_open_with_salt(
                    context,
                    round_cursor,
                    25,
                    king1,
                    &my_salt_seed,
                    &salt_commits,
                    &s1_local_2f,
                    &active_ids,
                    &code_2f,
                    corrupt_k1,
                )
                .await
            {
                Ok(v) => v,
                Err(RoundFault::KingDispute { king_id }) => {
                    return Err(run_step1_zero_leakage_dispute::<P, _, _, _, _, _>(
                        context,
                        &mut chan,
                        round_cursor + 2,
                        &active_ids,
                        &code_f,
                        &code_2f,
                        king_id,
                        key_share,
                        &my_salt_seed,
                        &salt_commits,
                        &masks[0][..P::V],
                        &dbl_hi[0][..P::M],
                        &s1_local_2f,
                    )
                    .await);
                }
                Err(e) => return Err(e),
            };
            round_cursor += 2;

            // Local subtraction of [D_1]_f yields degree-f shares of (y_b, A_b, S'_b).
            let mut s1_deg_f = vec![0u8; try_b * s1_slot_len];
            for (b, dbl) in dbl_lo.iter().enumerate().take(try_b) {
                let off = b * s1_slot_len;
                s1_deg_f[off..off + s1_slot_len]
                    .copy_from_slice(&s1_opened[off..off + s1_slot_len]);
                xor_bytes_in_place(&mut s1_deg_f[off..off + s1_slot_len], &dbl[..s1_slot_len]);
            }

            // =====================================================================
            // STEP 2 (Direct King-DN): [RA_b | h_b] = R_b * [A_b | y_b]
            // =====================================================================
            let mut s2_local_2f = Vec::with_capacity(try_b * s2_slot_len);
            for b in 0..try_b {
                let r_b = &masks[b][P::V..P::V + P::M * P::M];
                let off1 = b * s1_slot_len;
                let y_f = &s1_deg_f[off1..off1 + P::M];
                let a_f = &s1_deg_f[off1 + P::M..off1 + P::M + P::M * P::O];

                // Pack [A_b | y_b] of shape M x (O + 1).
                let mut ay = vec![0u8; P::M * (P::O + 1)];
                for row in 0..P::M {
                    ay[row * (P::O + 1)..row * (P::O + 1) + P::O]
                        .copy_from_slice(&a_f[row * P::O..(row + 1) * P::O]);
                    ay[row * (P::O + 1) + P::O] = y_f[row];
                }
                let mut rah_2f = gf256_matmul(r_b, P::M, P::M, &ay, P::O + 1);
                xor_bytes_in_place(
                    &mut rah_2f,
                    &dbl_hi[b][s1_slot_len..s1_slot_len + s2_slot_len],
                );
                s2_local_2f.extend_from_slice(&rah_2f);
            }
            #[cfg(test)]
            if fault.corrupt_step2_share && !s2_local_2f.is_empty() {
                s2_local_2f[0] ^= 0x44;
            }

            let king2 = active_ids[(attempt + (session_id as usize) + 1) % active_ids.len()];
            let s2_opened = match chan
                .p2p_king_open(
                    context,
                    round_cursor,
                    26,
                    king2,
                    &s2_local_2f,
                    &active_ids,
                    &code_2f,
                    false,
                )
                .await
            {
                Ok(v) => v,
                Err(RoundFault::KingDispute { king_id }) => {
                    return Err(run_king_zero_leakage_dispute(
                        context,
                        &mut chan,
                        round_cursor + 2,
                        97,
                        &active_ids,
                        &code_2f,
                        king_id,
                        &s2_local_2f,
                    )
                    .await);
                }
                Err(e) => return Err(e),
            };
            round_cursor += 2;

            let mut s2_deg_f = vec![0u8; try_b * s2_slot_len];
            for (b, dbl) in dbl_lo.iter().enumerate().take(try_b) {
                let off = b * s2_slot_len;
                s2_deg_f[off..off + s2_slot_len]
                    .copy_from_slice(&s2_opened[off..off + s2_slot_len]);
                xor_bytes_in_place(
                    &mut s2_deg_f[off..off + s2_slot_len],
                    &dbl[s1_slot_len..s1_slot_len + s2_slot_len],
                );
            }

            // =====================================================================
            // STEP 3 (Direct King-open, NO double-sharing!): T_b = RA_b * S_b + [0]_{2f}
            // =====================================================================
            let t_slot_len = P::O * P::O;
            let mut s3_local_2f = Vec::with_capacity(try_b * t_slot_len);
            let mut ra_shares = Vec::with_capacity(try_b);
            let mut h_shares = Vec::with_capacity(try_b);
            for b in 0..try_b {
                let s_b = &masks[b][P::V + P::M * P::M..];
                let off2 = b * s2_slot_len;
                let rah_f = &s2_deg_f[off2..off2 + s2_slot_len];
                let mut ra_f = vec![0u8; P::M * P::O];
                let mut h_f = vec![0u8; P::M];
                for row in 0..P::M {
                    ra_f[row * P::O..(row + 1) * P::O]
                        .copy_from_slice(&rah_f[row * (P::O + 1)..row * (P::O + 1) + P::O]);
                    h_f[row] = rah_f[row * (P::O + 1) + P::O];
                }
                let mut t_2f = gf256_matmul(&ra_f, P::M, P::O, s_b, P::O);
                xor_bytes_in_place(&mut t_2f, &zeros_2f[b][..t_slot_len]);
                s3_local_2f.extend_from_slice(&t_2f);
                ra_shares.push(ra_f);
                h_shares.push(h_f);
            }
            #[cfg(test)]
            if fault.corrupt_step3_share && !s3_local_2f.is_empty() {
                s3_local_2f[0] ^= 0x55;
            }

            let king3 = active_ids[(attempt + (session_id as usize) + 2) % active_ids.len()];
            let s3_opened = match chan
                .p2p_king_open(
                    context,
                    round_cursor,
                    27,
                    king3,
                    &s3_local_2f,
                    &active_ids,
                    &code_2f,
                    false,
                )
                .await
            {
                Ok(v) => v,
                Err(RoundFault::KingDispute { king_id }) => {
                    return Err(run_king_zero_leakage_dispute(
                        context,
                        &mut chan,
                        round_cursor + 2,
                        98,
                        &active_ids,
                        &code_2f,
                        king_id,
                        &s3_local_2f,
                    )
                    .await);
                }
                Err(e) => return Err(e),
            };
            round_cursor += 2;

            // =====================================================================
            // ALWAYS-ON ACTIVE AUDIT (1 tiny 64-byte round, zero-leakage blinded!)
            // =====================================================================
            let mut deg_f_concat =
                Vec::with_capacity(try_b * (mask_slot_len + s1_slot_len + s2_slot_len));
            for mask_b in masks.iter().take(try_b) {
                deg_f_concat.extend_from_slice(mask_b);
            }
            deg_f_concat.extend_from_slice(&s1_deg_f);
            deg_f_concat.extend_from_slice(&s2_deg_f);

            p2p_active_audit(
                context,
                &mut chan,
                round_cursor,
                28,
                &active_ids,
                &code_f,
                &code_2f,
                &deg_f_concat,
                Some(&audit_blind_16),
                &[
                    (king1, &s1_local_2f, &s1_opened),
                    (king2, &s2_local_2f, &s2_opened),
                    (king3, &s3_local_2f, &s3_opened),
                ],
            )
            .await?;
            round_cursor += 1;

            // Publicly invert each T_b (O x O over GF(256), ~99.61% invertible).
            let mut valid_slots: Vec<(usize, Vec<u8>)> = Vec::with_capacity(try_b);
            for b in 0..try_b {
                let t_pub = &s3_opened[b * t_slot_len..(b + 1) * t_slot_len];
                if let Some(t_inv) = gf256_invert_square(t_pub, P::O) {
                    valid_slots.push((b, t_inv));
                    if valid_slots.len() == remaining_slots {
                        break;
                    }
                }
            }
            if valid_slots.is_empty() {
                return Ok(Vec::new());
            }

            // Build local degree-f factors [U_b]_f (N x O) and [RH_b]_f (O x (M + 1)),
            // and compute local degree-2f product M_sig,2f = U_b * RH_b + E_b (in column-major
            // layout (M + 1) x N matching ShamirPresignatureShare).
            let mut m_sig_local_cm: Vec<Vec<u8>> = Vec::with_capacity(valid_slots.len());
            for &(b, ref t_inv) in &valid_slots {
                let v_b = &masks[b][..P::V];
                let r_b = &masks[b][P::V..P::V + P::M * P::M];
                let s_b = &masks[b][P::V + P::M * P::M..];
                let off1 = b * s1_slot_len;
                let sp_f = &s1_deg_f[off1 + P::M + P::M * P::O..off1 + s1_slot_len];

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

                // M_rm = U_f * RH_f (shape N x (M + 1) row-major), transpose to (M + 1) x N col-major.
                let m_rm = gf256_matmul(&u_f, P::N, P::O, &rh_f, P::M + 1);
                let mut m_cm = vec![0u8; m_sig_len];
                for col in 0..=P::M {
                    let dst = &mut m_cm[col * P::N..(col + 1) * P::N];
                    for row in 0..P::N {
                        dst[row] = m_rm[row * (P::M + 1) + col];
                    }
                }
                // Add v_b into the top V entries of the constant column c (col == P::M).
                let c_col = &mut m_cm[P::M * P::N..P::M * P::N + P::V];
                xor_bytes_in_place(c_col, v_b);
                m_sig_local_cm.push(m_cm);
            }

            // Derive deterministic per-slot salts from the joint batch_salt_seed.
            let slot_salts: Vec<[u8; 16]> = valid_slots
                .iter()
                .map(|&(b, _)| {
                    let h = hash32(
                        SALT_COMMIT_DOMAIN,
                        &[&batch_salt_seed, &(b as u64).to_le_bytes()],
                    );
                    let mut s = [0u8; 16];
                    s.copy_from_slice(&h[..16]);
                    s
                })
                .collect();

            // =====================================================================
            // STEP 4: Finalize presignature shares (OptimisticNoMac vs PerVerifier)
            // =====================================================================
            match mac_mode {
                MacMode::OptimisticNoMac => {
                    // 100% LOCAL! Add PRG zero-sharing [0]_{d_sign} to m_sig_local_cm -> uniform
                    // degree-(t_sign - 1) Shamir presignature share (t_sign = (n + f) / 2 + 1:
                    // 2f + 1 for N3f1, 3f + 1 for N5f1) with ZERO extra rounds!
                    let mut out = Vec::with_capacity(valid_slots.len());
                    for ((&(b, _), mut m_cm), salt) in
                        valid_slots.iter().zip(m_sig_local_cm).zip(slot_salts)
                    {
                        xor_bytes_in_place(&mut m_cm, &zeros_sig[b]);
                        out.push(ShamirPresignatureShare::from_distributed(
                            my_idx,
                            n,
                            t_sign,
                            salt,
                            m_cm,
                            0,
                            Vec::new(),
                            Vec::new(),
                        ));
                    }
                    Ok(out)
                }
                MacMode::PerVerifier(tag_cfg) => {
                    let key_size = tag_cfg.key_size();
                    let w = key_size.bytes();
                    if w != key_share.mac_key_size.bytes() {
                        return Err(RoundFault::Fatal(P2pError::Crypto(
                            VinaigretteError::InconsistentShares,
                        )));
                    }

                    // 4a. Reduce M_sig from degree 2f to degree f via 1 Direct King-DN round.
                    let k_valid = valid_slots.len();
                    let mut s4_local_2f = Vec::with_capacity(k_valid * m_sig_len);
                    for (&(b, _), m_cm) in valid_slots.iter().zip(&m_sig_local_cm) {
                        let start = s4_local_2f.len();
                        s4_local_2f.extend_from_slice(m_cm);
                        xor_bytes_in_place(
                            &mut s4_local_2f[start..start + m_sig_len],
                            &dbl_hi[b][s1_slot_len + s2_slot_len..],
                        );
                    }
                    let king4 =
                        active_ids[(attempt + (session_id as usize) + 3) % active_ids.len()];
                    let s4_opened = match chan
                        .p2p_king_open(
                            context,
                            round_cursor,
                            29,
                            king4,
                            &s4_local_2f,
                            &active_ids,
                            &code_2f,
                            false,
                        )
                        .await
                    {
                        Ok(v) => v,
                        Err(RoundFault::KingDispute { king_id }) => {
                            return Err(run_king_zero_leakage_dispute(
                                context,
                                &mut chan,
                                round_cursor + 2,
                                96,
                                &active_ids,
                                &code_2f,
                                king_id,
                                &s4_local_2f,
                            )
                            .await);
                        }
                        Err(e) => return Err(e),
                    };
                    round_cursor += 2;

                    let mut m_sig_deg_f = Vec::with_capacity(k_valid);
                    for (pos, &(b, _)) in valid_slots.iter().enumerate() {
                        let off = pos * m_sig_len;
                        let mut mf = s4_opened[off..off + m_sig_len].to_vec();
                        xor_bytes_in_place(&mut mf, &dbl_lo[b][s1_slot_len + s2_slot_len..]);
                        m_sig_deg_f.push(mf);
                    }

                    // 4bc (FUSED 1 hop instead of 2!): simultaneously exchange PRG-seeded
                    // Vandermonde blind polynomials C_1..C_{2f} AND degree-f verifier pads!
                    let d_sign = t_sign - 1;
                    let c_len = k_valid * m_sig_len;
                    let num_c_batches = d_sign.div_ceil(per_batch);
                    let bdoz_col_bytes = (P::M + 1) * w;
                    let pads_len = k_valid * n * bdoz_col_bytes;
                    let mut my_pad_seeds = vec![vec![[0u8; 16]; n]; k_valid];
                    let mut my_pads_flat = Vec::with_capacity(pads_len);
                    for seeds_slot in &mut my_pad_seeds {
                        for s in seeds_slot.iter_mut() {
                            context.fill_bytes(s);
                            my_pads_flat.extend_from_slice(&expand_verifier_pad::<P>(s, w));
                        }
                    }
                    let mut send_4bc =
                        shamir_deal_gf256(context, &my_pads_flat, degree, &active_ids);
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
                            degree,
                            &active_ids,
                        );
                        for p_pos in degree..m {
                            send_4bc[p_pos].extend_from_slice(&wire_c[p_pos]);
                        }
                    }
                    let recv_4bc = chan
                        .p2p_exchange_timed(
                            context,
                            round_cursor,
                            30,
                            &send_4bc,
                            &active_ids,
                            ROUND_TIMEOUT,
                        )
                        .await?;
                    round_cursor += 1;

                    let expected_4bc_len = if my_pos < degree {
                        pads_len
                    } else {
                        pads_len + num_c_batches * c_len
                    };
                    let mut bad_4bc = Vec::new();
                    for (&d_id, msg) in active_ids.iter().zip(&recv_4bc) {
                        if msg.len() != expected_4bc_len {
                            bad_4bc.push(d_id);
                        }
                    }
                    if !bad_4bc.is_empty() {
                        return Err(RoundFault::Blamed(bad_4bc));
                    }
                    let mut c_blinds = Vec::with_capacity(d_sign);
                    for cb in 0..num_c_batches {
                        let need = (d_sign - c_blinds.len()).min(per_batch);
                        let mut c_dealers = Vec::with_capacity(m);
                        for (d_pos, &d_id) in active_ids.iter().enumerate() {
                            if my_pos < degree {
                                c_dealers.push(prg_expand(
                                    PRG_RAND_DOMAIN,
                                    &key_share.pair_seeds[d_id],
                                    c_salt_base + cb as u64,
                                    c_len,
                                ));
                            } else {
                                let off = pads_len + cb * c_len;
                                c_dealers.push(recv_4bc[d_pos][off..off + c_len].to_vec());
                            }
                        }
                        let c_refs: Vec<&[u8]> = c_dealers.iter().map(Vec::as_slice).collect();
                        c_blinds.extend(vandermonde_extract_gf256(&c_refs, need));
                    }

                    // 4d. SIMD-VECTORIZED zero-triple 1-round BDOZ MAC delivery:
                    //   1) ONE gf256_matmul evaluates M_sig(omega_j) for all m signers at once.
                    //   2) ONE gf256_matmul computes ALL m * m verifier BDOZ MACs at once!
                    let active_len = active_ids.len();
                    let mut vand = vec![0u8; active_len * d_sign];
                    for (p_pos, &signer_id) in active_ids.iter().enumerate() {
                        let alpha = Gf256(eval_point(signer_id));
                        let mut apow = alpha;
                        for d in 0..d_sign {
                            vand[p_pos * d_sign + d] = apow.0;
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

                    let slot_deliv_bytes = m_sig_len + active_len * bdoz_col_bytes;
                    let mut send_r8 =
                        vec![Vec::with_capacity(k_valid * slot_deliv_bytes); active_len];
                    for pos in 0..k_valid {
                        let mut c_mat = Vec::with_capacity(d_sign * m_sig_len);
                        for c_d in &c_blinds {
                            c_mat.extend_from_slice(&c_d[pos * m_sig_len..(pos + 1) * m_sig_len]);
                        }
                        let mut all_mj = gf256_matmul(&vand, active_len, d_sign, &c_mat, m_sig_len);
                        let m0 = &m_sig_deg_f[pos];
                        for p_pos in 0..active_len {
                            xor_bytes_in_place(
                                &mut all_mj[p_pos * m_sig_len..(p_pos + 1) * m_sig_len],
                                m0,
                            );
                        }
                        // Single SIMD GEMM: (active_len * (M + 1)) x N  *  N x (active_len * w).
                        let macs_all = gf256_matmul(
                            &all_mj,
                            active_len * (P::M + 1),
                            P::N,
                            &alpha_all,
                            alpha_cols,
                        );
                        for (p_pos, &signer_id) in active_ids.iter().enumerate() {
                            let dst = &mut send_r8[p_pos];
                            dst.extend_from_slice(
                                &all_mj[p_pos * m_sig_len..(p_pos + 1) * m_sig_len],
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
                                xor_bytes_in_place(
                                    &mut dst[dst_start..dst_start + bdoz_col_bytes],
                                    pad_slice,
                                );
                            }
                        }
                    }

                    let recv_r8 = chan
                        .p2p_exchange_timed(
                            context,
                            round_cursor,
                            32,
                            &send_r8,
                            &active_ids,
                            ROUND_TIMEOUT,
                        )
                        .await?;
                    round_cursor += 1;

                    // Reconstruct my own presignature share M_sig,my and per-verifier MAC columns!
                    let expected_r8_len = k_valid * slot_deliv_bytes;
                    let mut bad_r8 = Vec::new();
                    for (&d_id, msg) in active_ids.iter().zip(&recv_r8) {
                        if msg.len() != expected_r8_len {
                            bad_r8.push(d_id);
                        }
                    }
                    if !bad_r8.is_empty() {
                        return Err(RoundFault::Blamed(bad_r8));
                    }
                    let mut out = Vec::with_capacity(k_valid);
                    let mut r8_cheaters = BTreeSet::new();
                    let max_e = code_f.max_correctable_errors();
                    for (pos, salt) in slot_salts.into_iter().enumerate() {
                        let base = pos * slot_deliv_bytes;
                        let m_refs: Vec<&[u8]> =
                            recv_r8.iter().map(|m| &m[base..base + m_sig_len]).collect();
                        let dec_m = code_f
                            .decode_with_blame(&m_refs, max_e)
                            .map_err(P2pError::Crypto)?;
                        r8_cheaters.extend(dec_m.cheaters);

                        let mut tag_cols = vec![vec![0u8; bdoz_col_bytes]; n];
                        for (v_pos, &v_id) in active_ids.iter().enumerate() {
                            let t_off = base + m_sig_len + v_pos * bdoz_col_bytes;
                            let t_refs: Vec<&[u8]> = recv_r8
                                .iter()
                                .map(|m| &m[t_off..t_off + bdoz_col_bytes])
                                .collect();
                            let t_val = code_2f
                                .check_and_interpolate(&t_refs)
                                .map_err(P2pError::Crypto)?;
                            tag_cols[v_id] = t_val;
                        }
                        out.push(ShamirPresignatureShare::from_distributed(
                            my_idx,
                            n,
                            t_sign,
                            salt,
                            dec_m.secret,
                            w,
                            tag_cols,
                            my_pad_seeds[pos].clone(),
                        ));
                    }
                    if !r8_cheaters.is_empty() {
                        return Err(RoundFault::Blamed(r8_cheaters.into_iter().collect()));
                    }
                    Ok(out)
                }
            }
        }
        .await;

        match step_res {
            Ok(mut shares) => {
                collected.append(&mut shares);
            }
            Err(RoundFault::Fatal(e)) => return Err(e),
            Err(RoundFault::Blamed(cheaters)) => {
                for id in cheaters {
                    chan.block_peer(id);
                    active_ids.retain(|&x| x != id);
                }
                round_cursor += 32;
            }
            Err(RoundFault::TimedOut(missing)) => {
                // Temporarily offline/lagging peer(s): exclude from THIS batch only so
                // rebooting honest validators automatically rejoin subsequent batches.
                for id in missing {
                    active_ids.retain(|&x| x != id);
                }
                round_cursor += 32;
            }
            Err(RoundFault::KingDispute { king_id }) => {
                chan.block_peer(king_id);
                active_ids.retain(|&x| x != king_id);
                round_cursor += 32;
            }
        }
    }

    if collected.len() >= batch_size {
        collected.truncate(batch_size);
        let (rep, s, r) = chan.into_parts();
        Ok((collected, rep, s, r))
    } else {
        Err(P2pError::InsufficientHonest {
            remaining: active_ids.len(),
            required: t_sign,
        })
    }
}

/// Zero-leakage dispute resolution for a Step-1 degree-`2f` fault (or bad piggybacked salt).
///
/// 1. Broadcasts `(my_salt_seed, s1_local_2f)` all-to-all (zero leakage: `s1_local_2f` is
///    one-time-padded at every point by the fresh degree-`2f` mask `dbl_hi`).
/// 2. Catches any missing/offline peer (without blaming the honest King) and any bad salt reveal.
/// 3. Checks `code_2f`: if valid, King provably lied -> blame King; if `code_2f` can decode
///    errors (`N5f1` for all `<= f`, or `N3f1` for `<= floor(f/2)`), directly pinpoints the
///    exact cheater(s) with ZERO leakage.
/// 4. Falls back (e.g. `n = 4, f = 1`) to opening ONLY ephemeral `v_0` and the `P::M`-byte
///    `d1_y_0` mask (depends ONLY on public `P1`; NEVER opens `S_0`, `d1_A`, or `d1_Sp` so
///    `O` and `L` leak literally ZERO bits!).
#[allow(clippy::too_many_arguments)]
async fn run_step1_zero_leakage_dispute<P, E, Pk, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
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
        // All non-King shares and salt reveals were valid: King provably lied!
        return RoundFault::Blamed(vec![king_id]);
    }
    let max_e2 = code_2f.max_correctable_errors();
    if max_e2 >= 1
        && let Ok(dec) = code_2f.decode_with_blame(&s1_refs, max_e2)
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
    // Unresolved at n = 4 on non-y bytes: rotate King without banning or leaking secrets.
    RoundFault::TimedOut(vec![king_id])
}

/// Generic zero-leakage dispute resolution for any Direct King-DN degree-`2f` opening
/// (Steps 2, 3, and 4a).
///
/// Broadcasts only the masked degree-`2f` shares `local_2f` (one-time-padded at every point by
/// uniform `D_hi` or `[0]_{2f}`, so ZERO bits of `O`, `L`, `AY`, or `RA` ever leak):
/// - Any timed-out peer is excluded for this batch only (`TimedOut`), never blaming honest King.
/// - If `code_2f.check_and_interpolate` succeeds, King provably lied -> `Blamed([king_id])`.
/// - If `code_2f.decode_with_blame` locates cheaters (all `1..=f` in `N5f1`, and `1..=floor(f/2)`
///   in `N3f1` for `n >= 7`), those exact non-King cheaters are blamed and blocked!
#[allow(clippy::too_many_arguments)]
async fn run_king_zero_leakage_dispute<E, Pk, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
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
    let recv = match chan
        .p2p_broadcast_timed(clock, round, tag, local_2f, active_ids, ROUND_TIMEOUT)
        .await
    {
        Ok(r) => r,
        Err(fault) => return fault,
    };
    let mut bad_len = Vec::new();
    for (&id, msg) in active_ids.iter().zip(&recv) {
        if msg.len() != local_2f.len() {
            bad_len.push(id);
        }
    }
    if !bad_len.is_empty() {
        return RoundFault::Blamed(bad_len);
    }
    let refs: Vec<&[u8]> = recv.iter().map(Vec::as_slice).collect();
    if code_2f.check_and_interpolate(&refs).is_ok() {
        // Every non-King share lay on a valid degree-2f polynomial -> King provably lied!
        return RoundFault::Blamed(vec![king_id]);
    }
    let max_e = code_2f.max_correctable_errors();
    if max_e >= 1
        && let Ok(dec) = code_2f.decode_with_blame(&refs, max_e)
        && !dec.cheaters.is_empty()
    {
        return RoundFault::Blamed(dec.cheaters);
    }
    // Honest King is never wrongly banned; rotate King for this batch without leaking secrets.
    RoundFault::TimedOut(vec![king_id])
}

// =========================================================================
// Unified Commonware-Idiomatic P2P Presigner Actor (Single Muxed Channel)
// =========================================================================

/// Which Simplex vote phases [`Actor`] pre-cooks on its sliding lookahead belt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PreCookPolicy {
    /// Pre-cook all 3 vote phases (`Notarize`, `Nullify`, `Finalize`) per lookahead view.
    #[default]
    AllPhases,
    /// Pre-cook only the 2 happy-path phases (`Notarize`, `Finalize`) per view (-33% MPC
    /// bandwidth, CPU, and WAL writes). `Nullify` slots are scheduled lazily via
    /// [`Mailbox::request_nullify`] or [`Mailbox::request_slots`].
    HappyPathOnly,
}

enum ActorMsg {
    Advance { tip: View, floor: View },
    RequestSlots(Vec<SimplexSlot>),
}

/// Mailbox for driving a running [`Actor`].
///
/// Implements [`PresignerHandle`] so it plugs directly into [`super::PresigningReporter`].
#[derive(Clone)]
pub struct Mailbox {
    sender: mpsc::UnboundedSender<ActorMsg>,
}

impl Mailbox {
    /// Notifies the actor of the latest observed consensus `tip` view and finalized pruning
    /// `floor` view.
    pub fn advance(&self, tip: View, floor: View) {
        let _ = self.sender.send(ActorMsg::Advance { tip, floor });
    }

    /// Queues explicit `slots` for asynchronous Direct King-DN generation and installation
    /// into the local validator's scheme.
    pub fn request_slots(&self, slots: Vec<SimplexSlot>) {
        let _ = self.sender.send(ActorMsg::RequestSlots(slots));
    }

    /// Lazily schedules the `Nullify` slot for `(epoch, view)` when running with
    /// [`PreCookPolicy::HappyPathOnly`].
    pub fn request_nullify(&self, epoch: Epoch, view: View) {
        let slot = SimplexSlot::new(Round::new(epoch, view), VoteKind::Nullify);
        self.request_slots(vec![slot]);
    }
}

impl PresignerHandle for Mailbox {
    fn advance(&self, tip: View, floor: View) {
        Self::advance(self, tip, floor);
    }
}

/// Configuration for the unified multiplexed [`Actor`].
pub struct Config<Pk: PublicKey, P: Params, Sch> {
    /// Consensus epoch associated with `key_share`.
    pub epoch: Epoch,
    /// Starting MPC session ID (incremented monotonically per batch and persisted if
    /// `key_store` is configured so restarts never reuse PRG salts).
    pub base_session_id: u64,
    /// Ordered validator committee.
    pub participants: Set<Pk>,
    /// This validator's isolated distributed epoch key share.
    pub key_share: DistributedKeyShare<P>,
    /// Target scheme into which generated presignature shares are installed and pruned.
    pub scheme: Sch,
    /// Number of future views to keep pre-populated ahead of the latest observed tip.
    pub lookahead: ViewDelta,
    /// Number of slots generated per amortized Direct King-DN batch.
    pub batch_size: usize,
    /// Number of concurrent Direct King-DN worker subchannels multiplexed onto the single
    /// underlying P2P channel via [`Muxer`].
    pub num_workers: usize,
    /// Per-verifier MAC delivery mode (`PerVerifier` for `N3f1`, `OptimisticNoMac` for `N5f1`).
    pub mac_mode: MacMode,
    /// Controls whether `Nullify` slots are eagerly pre-cooked or scheduled lazily.
    pub pre_cook_policy: PreCookPolicy,
    /// Optional crash-safe [`FileKeyStore`] persisting monotonic `next_session_id` across restarts.
    pub key_store: Option<FileKeyStore<P>>,
}

/// Commonware-idiomatic background presigner actor.
///
/// Multiplexes `num_workers` concurrent Direct King-DN sessions onto **one** P2P channel via
/// [`Muxer`], offloads SIMD matrix operations via `context.shared(true).spawn(...)`, drives
/// lookahead refills and WAL/RAM pruning from [`super::PresigningReporter`], and exports
/// Prometheus telemetry (`pantry_depth`, `pantry_starvation_total`, `batches_completed_total`,
/// `batch_latency_ms`, `king_rotations_total`, `byzantine_peers_blocked_total`,
/// `slots_pruned_total`).
pub struct Actor<E, Pk, P, Sch, S, R, B>
where
    E: Clock + CryptoRng + Spawner + Metrics,
    Pk: PublicKey,
    P: Params,
    Sch: PresignedScheme<Slot = SimplexSlot, Presignature = ShamirPresignatureShare<P>>,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    context: ContextCell<E>,
    cfg: Config<Pk, P, Sch>,
    network: (S, R),
    blocker: B,
    mailbox: mpsc::UnboundedReceiver<ActorMsg>,
    pantry_depth: Gauge,
    pantry_starvation_total: Counter,
    batches_completed_total: Counter,
    batch_latency_ms: Gauge,
    king_rotations_total: Counter,
    byzantine_peers_blocked_total: Counter,
    slots_pruned_total: Counter,
}

impl<E, Pk, P, Sch, S, R, B> Actor<E, Pk, P, Sch, S, R, B>
where
    E: Clock + CryptoRng + Spawner + Metrics,
    Pk: PublicKey,
    P: Params,
    Sch: PresignedScheme<Slot = SimplexSlot, Presignature = ShamirPresignatureShare<P>>,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    /// Creates a new [`Actor`] operating over a single `(Sender, Receiver)` P2P channel
    /// (internally multiplexed across `cfg.num_workers` subchannels via [`Muxer`]) and
    /// returns `(Actor, Mailbox)`.
    pub fn new(
        context: E,
        cfg: Config<Pk, P, Sch>,
        network: (S, R),
        blocker: B,
    ) -> (Self, Mailbox) {
        let pantry_depth = context.gauge("pantry_depth", "ready buffered presignature slots");
        let pantry_starvation_total = context.counter(
            "pantry_starvation_total",
            "times consensus tip caught up to or outran pre-cooked lookahead",
        );
        let batches_completed_total = context.counter(
            "batches_completed_total",
            "completed Direct King-DN presignature batches",
        );
        let batch_latency_ms =
            context.gauge("batch_latency_ms", "most recent batch wall latency in ms");
        let king_rotations_total = context.counter(
            "king_rotations_total",
            "King rotations caused by timeouts or Byzantine disputes",
        );
        let byzantine_peers_blocked_total = context.counter(
            "byzantine_peers_blocked_total",
            "Byzantine peers cryptographically blamed and blocked",
        );
        let slots_pruned_total =
            context.counter("slots_pruned_total", "finalized presignature slots pruned");
        let (sender, mailbox) = mpsc::unbounded_channel();
        (
            Self {
                context: ContextCell::new(context),
                cfg,
                network,
                blocker,
                mailbox,
                pantry_depth,
                pantry_starvation_total,
                batches_completed_total,
                batch_latency_ms,
                king_rotations_total,
                byzantine_peers_blocked_total,
                slots_pruned_total,
            },
            Mailbox { sender },
        )
    }

    /// Starts the multiplexed background presigner actor.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        let (net_tx, net_rx) = self.network;
        let (muxer, mut mux_handle) = Muxer::new(self.context.child("muxer"), net_tx, net_rx);
        let _muxer_handle = muxer.start();

        let num_workers = self.cfg.num_workers.max(1);
        let mut worker_txs = Vec::with_capacity(num_workers);
        let mut worker_handles = Vec::with_capacity(num_workers);

        let key_share = Arc::new(self.cfg.key_share.clone());
        for w_idx in 0..num_workers {
            let Ok((sub_tx, sub_rx)) = mux_handle.register(w_idx as u64).await else {
                return;
            };
            let (w_tx, mut w_rx) = mpsc::unbounded_channel::<(u64, Vec<SimplexSlot>)>();
            worker_txs.push(w_tx);
            let participants = self.cfg.participants.clone();
            let ks = Arc::clone(&key_share);
            let scheme = self.cfg.scheme.clone();
            let mac_mode = self.cfg.mac_mode;
            let blocker = self.blocker.clone();
            let pantry_depth = self.pantry_depth.clone();
            let batches_completed = self.batches_completed_total.clone();
            let batch_latency = self.batch_latency_ms.clone();
            let king_rotations = self.king_rotations_total.clone();
            let byzantine_blocked = self.byzantine_peers_blocked_total.clone();

            let handle = self
                .context
                .child("p2p_worker")
                .with_attribute("worker", w_idx)
                .shared(true)
                .spawn(move |mut wctx| async move {
                    let mut sender = sub_tx;
                    let mut receiver = sub_rx;
                    while let Some((sid, slots)) = w_rx.recv().await {
                        if slots.is_empty() {
                            continue;
                        }
                        let start_time = wctx.current();
                        let (shares, report, next_s, next_r) = match p2p_preprocess_batch_inner(
                            &mut wctx,
                            sid,
                            participants.clone(),
                            &ks,
                            slots.len(),
                            mac_mode,
                            sender,
                            receiver,
                            blocker.clone(),
                            #[cfg(test)]
                            TestFaultConfig::default(),
                        )
                        .await
                        {
                            Ok(res) => res,
                            Err(_) => break,
                        };
                        sender = next_s;
                        receiver = next_r;
                        for (slot, share) in slots.into_iter().zip(shares) {
                            scheme.install_presignature(slot, share);
                        }
                        let elapsed_ms = wctx
                            .current()
                            .duration_since(start_time)
                            .unwrap_or_default()
                            .as_millis() as i64;
                        batch_latency.set(elapsed_ms);
                        batches_completed.inc();
                        king_rotations.inc_by(report.king_rotations as u64);
                        byzantine_blocked.inc_by(report.blamed.len() as u64);
                        pantry_depth.set(scheme.buffered_slots() as i64);
                    }
                });
            worker_handles.push(handle);
        }

        // Recover monotonic session ID from durable FileKeyStore when present.
        let mut next_session_id = self.cfg.base_session_id;
        if let Some(store) = &self.cfg.key_store
            && let Ok(Some(persisted)) = store.load()
            && persisted.epoch == self.cfg.epoch.get()
        {
            next_session_id = next_session_id.max(persisted.next_session_id);
        }
        let mut next_worker: usize = 0;
        let batch_size = self.cfg.batch_size.max(1);
        let mut scheduled_slots: BTreeSet<SimplexSlot> = BTreeSet::new();
        let mut pruned_floor = View::zero();
        let mut highest_scheduled_view = View::zero();

        let dispatch = |slots: Vec<SimplexSlot>,
                        scheduled: &mut BTreeSet<SimplexSlot>,
                        next_sid: &mut u64,
                        next_w: &mut usize,
                        worker_txs: &[mpsc::UnboundedSender<(u64, Vec<SimplexSlot>)>],
                        key_store: &Option<FileKeyStore<P>>,
                        epoch: Epoch,
                        ks: &DistributedKeyShare<P>| {
            let fresh: Vec<SimplexSlot> =
                slots.into_iter().filter(|s| scheduled.insert(*s)).collect();
            if fresh.is_empty() {
                return;
            }
            let chunks: Vec<Vec<SimplexSlot>> =
                fresh.chunks(batch_size).map(|c| c.to_vec()).collect();
            let end_sid = next_sid.wrapping_add(chunks.len() as u64);
            if let Some(store) = key_store {
                let state = PersistedKeyState {
                    epoch: epoch.get(),
                    next_session_id: end_sid,
                    key_share: ks.clone(),
                };
                if store.save(&state).is_err() {
                    // Fail closed if durable session ID monotonicity cannot be persisted.
                    return;
                }
            }
            for chunk in chunks {
                let w_idx = *next_w % worker_txs.len();
                let sid = *next_sid;
                *next_sid = next_sid.wrapping_add(1);
                *next_w = next_w.wrapping_add(1);
                let _ = worker_txs[w_idx].send((sid, chunk));
            }
        };

        select_loop! {
            self.context,
            on_stopped => {},
            msg = self.mailbox.recv() => {
                let Some(first) = msg else {
                    break;
                };
                let mut pending_adv: Option<(View, View)> = None;
                let mut pending_explicit: Vec<SimplexSlot> = Vec::new();
                match first {
                    ActorMsg::Advance { tip, floor } => pending_adv = Some((tip, floor)),
                    ActorMsg::RequestSlots(slots) => pending_explicit.extend(slots),
                }
                // Coalesce any burst of queued mailbox messages.
                while let Ok(next_msg) = self.mailbox.try_recv() {
                    match next_msg {
                        ActorMsg::Advance { tip, floor } => {
                            pending_adv = Some(match pending_adv {
                                Some((t0, f0)) => (t0.max(tip), f0.max(floor)),
                                None => (tip, floor),
                            });
                        }
                        ActorMsg::RequestSlots(slots) => pending_explicit.extend(slots),
                    }
                }

                if !pending_explicit.is_empty() {
                    dispatch(
                        pending_explicit,
                        &mut scheduled_slots,
                        &mut next_session_id,
                        &mut next_worker,
                        &worker_txs,
                        &self.cfg.key_store,
                        self.cfg.epoch,
                        &key_share,
                    );
                }

                if let Some((tip, floor)) = pending_adv {
                    if floor > pruned_floor {
                        let min_slot = SimplexSlot::view_floor(self.cfg.epoch, floor);
                        let pruned = self.cfg.scheme.prune_slots(&min_slot);
                        self.slots_pruned_total.inc_by(pruned as u64);
                        scheduled_slots.retain(|s| s >= &min_slot);
                        pruned_floor = floor;
                    }
                    if tip > highest_scheduled_view && !scheduled_slots.is_empty() {
                        self.pantry_starvation_total.inc();
                    }
                    let start = tip.max(View::new(1));
                    let end = start.saturating_add(self.cfg.lookahead);
                    let phases: &[VoteKind] = match self.cfg.pre_cook_policy {
                        PreCookPolicy::AllPhases => &VoteKind::ALL,
                        PreCookPolicy::HappyPathOnly => &[VoteKind::Notarize, VoteKind::Finalize],
                    };
                    let mut to_cook = Vec::new();
                    let mut v = start;
                    while v <= end {
                        let round = Round::new(self.cfg.epoch, v);
                        for &kind in phases {
                            let slot = SimplexSlot::new(round, kind);
                            if !scheduled_slots.contains(&slot)
                                && !self.cfg.scheme.has_presignature(&slot)
                            {
                                to_cook.push(slot);
                            }
                        }
                        v = v.next();
                    }
                    if end > highest_scheduled_view {
                        highest_scheduled_view = end;
                    }
                    dispatch(
                        to_cook,
                        &mut scheduled_slots,
                        &mut next_session_id,
                        &mut next_worker,
                        &worker_txs,
                        &self.cfg.key_store,
                        self.cfg.epoch,
                        &key_share,
                    );
                    self.pantry_depth.set(self.cfg.scheme.buffered_slots() as i64);
                }
            },
        }

        drop(worker_txs);
        for h in worker_handles {
            let _ = h.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::scheme::vinaigrette::{Scheme, SimplexSlot, VoteKind},
        types::{Epoch, Participant, Round, View},
    };
    use commonware_cryptography::{
        certificate::{MacScheme, PresignedScheme, Scheme as _, Verifier as _},
        ed25519,
        sha256::Digest as Sha256Digest,
        vinaigrette::{
            UovIII, UovIp, certificate::FileSlotStore, combine_shamir_partials,
            partial_sign_shamir_raw, verify_partial_mac_raw,
        },
    };
    use commonware_macros::test_traced;
    use commonware_p2p::{
        Manager,
        simulated::{self, Link, Network, Oracle},
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{Quota, Runner, Spawner, Supervisor, deterministic};
    use commonware_utils::{NZU32, NZUsize, iter::NonEmpty, probability};
    use futures::future::join_all;

    async fn setup_network(
        oracle: &mut Oracle<ed25519::PublicKey, deterministic::Context>,
        peers: &[ed25519::PublicKey],
        channels: &[u64],
        latency_ms: u64,
    ) -> Vec<
        Vec<(
            simulated::Sender<ed25519::PublicKey, deterministic::Context>,
            simulated::Receiver<ed25519::PublicKey>,
        )>,
    > {
        let quota = Quota::per_second(NZU32!(100_000));
        let mut all = Vec::with_capacity(peers.len());
        for pk in peers {
            let ctrl = oracle.control(pk.clone());
            let mut chs = Vec::with_capacity(channels.len());
            for &ch in channels {
                chs.push(ctrl.register(ch, quota).await.unwrap());
            }
            all.push(chs);
        }
        let _ = oracle.manager().track(
            0,
            commonware_p2p::TrackedPeers::primary(peers.to_vec().try_into().unwrap()),
        );
        let link = Link {
            latency: Duration::from_millis(latency_ms),
            jitter: Duration::from_millis(0),
            success_rate: probability!(1.0),
        };
        for a in peers {
            for b in peers {
                if a != b {
                    oracle
                        .add_link(a.clone(), b.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }
        all
    }

    #[test_traced]
    fn p2p_uov_iii_dkg_direct_king_dn_and_wal_end_to_end() {
        let executor = deterministic::Runner::timed(Duration::from_secs(120));
        executor.start(|mut context| async move {
            let n = 4usize;
            let associated = ed25519::certificate::mocks::participants(&mut context, n as u32);
            let participants = associated.keys().clone();
            let peers: Vec<_> = participants.clone().into();

            let (network, mut oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 4 * 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            network.start();
            let mut chans = setup_network(&mut oracle, &peers, &[0, 1], 5).await;

            // 1. Run full isolated P2P DKG for UovIII (NIST Level 3 default, 200 B sig).
            let mut dkg_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                dkg_handles.push(context.child("dkg").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        run_p2p_dkg::<_, _, UovIII, _, _, _>(
                            ctx,
                            100,
                            pset,
                            i,
                            FaultModel::N3f1,
                            MacKeySize::Bits64,
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                    },
                ));
            }
            let dkg_out: Vec<_> = join_all(dkg_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();
            let cpk = dkg_out[0].0.cpk.clone();
            assert_eq!(cpk.len(), UovIII::CPK_BYTES);
            for (ks, rep) in &dkg_out {
                assert_eq!(ks.cpk, cpk);
                assert!(rep.blamed.is_empty());
            }

            // 2. Run batched Direct King-DN presigning (PerVerifier Compact64, batch_size = 4).
            let mut pre_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                let ks = dkg_out[i].0.clone();
                pre_handles.push(context.child("pre").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        p2p_preprocess_batch::<_, _, UovIII, _, _, _>(
                            ctx,
                            200,
                            pset,
                            &ks,
                            4,
                            MacMode::PerVerifier(MacTagConfig::Compact64),
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                    },
                ));
            }
            let pre_out: Vec<_> = join_all(pre_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();

            // 3. Install into Simplex Schemes with FileSlotStore WAL, sign, MAC-verify, combine!
            let tmp = std::env::temp_dir().join("vinaigrette_uov_p2p_wal_test");
            let _ = std::fs::remove_dir_all(&tmp);
            let schemes: Vec<_> = (0..n)
                .map(|i| {
                    let store = FileSlotStore::<UovIII, SimplexSlot>::open(
                        tmp.join(format!("wal_{i}.bin")),
                    )
                    .unwrap();
                    Scheme::<ed25519::PublicKey, UovIII>::signer_with_store(
                        b"uov-iii-p2p-test",
                        participants.clone(),
                        &cpk,
                        Participant::new(i as u32),
                        dkg_out[i].0.verifier_mac_key.clone(),
                        MacTagConfig::Compact64,
                        store,
                    )
                    .unwrap()
                })
                .collect();

            let verifier = Scheme::<ed25519::PublicKey, UovIII>::certificate_verifier(
                b"uov-iii-p2p-test",
                &cpk,
            )
            .unwrap();

            for slot_idx in 0..4u64 {
                let round = Round::new(Epoch::new(1), View::new(slot_idx + 1));
                let slot = SimplexSlot::new(round, VoteKind::Nullify);
                for i in 0..n {
                    assert!(
                        schemes[i]
                            .install_presignature(slot, pre_out[i].0[slot_idx as usize].clone())
                    );
                }
                let subject = crate::simplex::types::Subject::<Sha256Digest>::Nullify { round };
                let atts: Vec<_> = (0..3).map(|i| schemes[i].sign(subject).unwrap()).collect();
                // Verify per-verifier MACs locally for every pair.
                for i in 0..3 {
                    let row = schemes[i].tag_row(&slot).unwrap();
                    schemes[3].install_mac_tag(slot, Participant::new(i as u32), row[3]);
                    assert!(schemes[3].verify_attestation(
                        &mut context,
                        subject,
                        &atts[i],
                        &Sequential,
                    ));
                }
                let cert = schemes[3]
                    .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
                    .unwrap();
                assert_eq!(cert.as_bytes().len(), UovIII::SIG_BYTES);
                assert!(verifier.verify_certificate(&mut context, subject, &cert, &Sequential));
            }
            let _ = std::fs::remove_dir_all(&tmp);
        });
    }

    #[test_traced]
    fn p2p_uov_ip_optimistic_no_mac_n50_direct_king_dn() {
        // Real 50-validator (n = 50, f = 16, t = 34 = N3f1 quorum) Direct King-DN + PRG Vandermonde!
        let executor = deterministic::Runner::timed(Duration::from_secs(180));
        executor.start(|mut context| async move {
            let n = 50usize;
            let t = 34usize;
            let associated = ed25519::certificate::mocks::participants(&mut context, n as u32);
            let participants = associated.keys().clone();
            let peers: Vec<_> = participants.clone().into();

            let (network, mut oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 8 * 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(64),
                },
            );
            network.start();
            let mut chans = setup_network(&mut oracle, &peers, &[0, 1], 10).await;

            // 1. 50-validator P2P DKG (UovIp, 128 B sig).
            let mut dkg_handles = Vec::with_capacity(n);
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                dkg_handles.push(context.child("dkg").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        run_p2p_dkg::<_, _, UovIp, _, _, _>(
                            ctx,
                            500,
                            pset,
                            i,
                            FaultModel::N3f1,
                            MacKeySize::Bits64,
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                    },
                ));
            }
            let dkg_out: Vec<_> = join_all(dkg_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();
            let cpk = dkg_out[0].0.cpk.clone();
            let epk = ExpandedPublicKey::<UovIp>::from_compact(&cpk).unwrap();

            // 2. 50-validator batched Direct King-DN OptimisticNoMac (batch_size = 17 -> try_b = 18,
            // matching one exact Vandermonde extraction batch n - 2f = 50 - 32 = 18!).
            let batch_size = 17usize;
            let mut pre_handles = Vec::with_capacity(n);
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                let ks = dkg_out[i].0.clone();
                pre_handles.push(context.child("pre").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        p2p_preprocess_batch::<_, _, UovIp, _, _, _>(
                            ctx,
                            501,
                            pset,
                            &ks,
                            batch_size,
                            MacMode::OptimisticNoMac,
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                    },
                ));
            }
            let pre_out: Vec<_> = join_all(pre_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();

            // Verify every validator averages strictly O(1) bytes/slot (~42 KB/slot even at n=50!).
            let total_bytes: usize = pre_out.iter().map(|(_, rep)| rep.bytes_sent).sum();
            let avg_bytes_per_slot = total_bytes / (n * batch_size);
            assert!(
                avg_bytes_per_slot < 55_000,
                "expected O(1) Direct King-DN egress < 55 KB/slot at n=50, got {avg_bytes_per_slot}"
            );

            // Verify arbitrary 33-of-50 threshold quorum signs & produces valid 128 B UOV sigs!
            let msg = b"simplex n=50 post-quantum block";
            for s_idx in 0..batch_size {
                let partials: Vec<_> = (0..n)
                    .map(|i| {
                        partial_sign_shamir_raw(&pre_out[i].0[s_idx], msg, MacTagConfig::Compact64)
                    })
                    .collect();
                // Pick arbitrary 34-of-50 quorum (last 34 validators = N3f1 quorum).
                let quorum: Vec<(usize, &[u8], &[u8])> = (16..50)
                    .map(|i| {
                        (
                            i,
                            partials[i].0.as_slice(),
                            pre_out[i].0[s_idx].salt.as_slice(),
                        )
                    })
                    .collect();
                assert_eq!(quorum.len(), t);
                let sig = combine_shamir_partials::<UovIp>(n, t, &quorum).unwrap();
                assert_eq!(sig.len(), UovIp::SIG_BYTES);
                assert!(epk.verify_raw(msg, &sig));
            }
        });
    }

    #[test_traced]
    fn p2p_byzantine_king_and_share_cheater_blamed_blocked_and_recovered() {
        let executor = deterministic::Runner::timed(Duration::from_secs(120));
        executor.start(|mut context| async move {
            let n = 4usize;
            let associated = ed25519::certificate::mocks::participants(&mut context, n as u32);
            let participants = associated.keys().clone();
            let peers: Vec<_> = participants.clone().into();

            let (network, mut oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 4 * 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            network.start();
            let mut chans = setup_network(&mut oracle, &peers, &[0, 1, 2], 5).await;

            // Honest DKG first.
            let mut dkg_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                dkg_handles.push(context.child("dkg").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        run_p2p_dkg::<_, _, UovIp, _, _, _>(
                            ctx,
                            700,
                            pset,
                            i,
                            FaultModel::N3f1,
                            MacKeySize::Bits64,
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                    },
                ));
            }
            let dkg_out: Vec<_> = join_all(dkg_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();
            let epk = ExpandedPublicKey::<UovIp>::from_compact(&dkg_out[0].0.cpk).unwrap();

            // Case A: Byzantine King (session_id = 704 -> attempt 0 king1 = 0) lies on Step 1 broadcast!
            let mut k_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                let ks = dkg_out[i].0.clone();
                let fault = TestFaultConfig {
                    corrupt_king_broadcast: i == 0,
                    ..Default::default()
                };
                k_handles.push(context.child("king_lie").with_attribute("peer", i).spawn(
                    move |mut ctx| async move {
                        p2p_preprocess_batch_inner::<_, _, UovIp, _, _, _>(
                            &mut ctx,
                            704,
                            pset,
                            &ks,
                            2,
                            MacMode::OptimisticNoMac,
                            tx,
                            rx,
                            blocker,
                            fault,
                        )
                        .await
                    },
                ));
            }
            // Only await honest validators [1, 2, 3]; Byzantine King 0 is blocked and disconnected.
            let _byz0 = k_handles.remove(0);
            let k_res: Vec<_> = join_all(k_handles).await;
            let mut honest_shares = Vec::new();
            for (off, r) in k_res.into_iter().enumerate() {
                let i = off + 1;
                let (shares, rep, _, _) = r.unwrap().unwrap();
                assert!(rep.blamed.contains(&peers[0]));
                honest_shares.push((i, shares));
            }
            _byz0.abort();
            let msg = b"recovered after byzantine king";
            let parts1: Vec<(usize, Vec<u8>, Vec<u8>)> = honest_shares
                .iter()
                .map(|(i, sh)| {
                    let p = partial_sign_shamir_raw(&sh[0], msg, MacTagConfig::Compact64);
                    (*i, p.0, sh[0].salt.clone())
                })
                .collect();
            let quorum: Vec<(usize, &[u8], &[u8])> = parts1
                .iter()
                .map(|(i, s, salt)| (*i, s.as_slice(), salt.as_slice()))
                .collect();
            let sig = combine_shamir_partials::<UovIp>(n, 3, &quorum).unwrap();
            assert!(epk.verify_raw(msg, &sig));

            // Case B: Byzantine non-King peer 3 corrupts its Step-1 share -> zero-leakage dispute
            // pinpoints & blocks peer 3, honest 0, 1, 2 recover cleanly!
            // Fresh network so peer 0 isn't blocked from Case A.
            let (net2, mut oracle2) = Network::new(
                context.child("network2"),
                simulated::Config {
                    max_size: 4 * 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            net2.start();
            let mut chans2 = setup_network(&mut oracle2, &peers, &[0], 5).await;
            let mut s_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans2[i].remove(0);
                let blocker = oracle2.control(peers[i].clone());
                let pset = participants.clone();
                let ks = dkg_out[i].0.clone();
                let fault = TestFaultConfig {
                    corrupt_step1_share: i == 3,
                    ..Default::default()
                };
                s_handles.push(context.child("share_lie").with_attribute("peer", i).spawn(
                    move |mut ctx| async move {
                        p2p_preprocess_batch_inner::<_, _, UovIp, _, _, _>(
                            &mut ctx,
                            800,
                            pset,
                            &ks,
                            2,
                            MacMode::OptimisticNoMac,
                            tx,
                            rx,
                            blocker,
                            fault,
                        )
                        .await
                    },
                ));
            }
            // Only await honest validators [0, 1, 2]; Byzantine peer 3 is blocked and disconnected.
            let _byz3 = s_handles.pop().unwrap();
            let s_res: Vec<_> = join_all(s_handles).await;
            let mut honest2 = Vec::new();
            for (i, r) in s_res.into_iter().enumerate() {
                let (shares, rep, _, _) = r.unwrap().unwrap();
                assert!(rep.blamed.contains(&peers[3]));
                honest2.push((i, shares));
            }
            _byz3.abort();
            let parts2: Vec<(usize, Vec<u8>, Vec<u8>)> = honest2
                .iter()
                .map(|(i, sh)| {
                    let p = partial_sign_shamir_raw(&sh[0], msg, MacTagConfig::Compact64);
                    (*i, p.0, sh[0].salt.clone())
                })
                .collect();
            let q2: Vec<(usize, &[u8], &[u8])> = parts2
                .iter()
                .map(|(i, s, salt)| (*i, s.as_slice(), salt.as_slice()))
                .collect();
            let sig2 = combine_shamir_partials::<UovIp>(n, 3, &q2).unwrap();
            assert!(epk.verify_raw(msg, &sig2));
        });
    }

    #[test_traced]
    fn p2p_proactive_epoch_reshare_constant_cpk_with_byzantine_old_dealer() {
        let executor = deterministic::Runner::timed(Duration::from_secs(120));
        executor.start(|mut context| async move {
            // Epoch 0: 4 validators [0, 1, 2, 3]. Epoch 1: 5 validators [1, 2, 3, 4, 5].
            // Old dealer 0 cheats during resharing -> new committee blames & blocks 0 and preserves
            // the EXACT same compact public key cpk!
            let total = 6usize;
            let associated = ed25519::certificate::mocks::participants(&mut context, total as u32);
            let all_set = associated.keys().clone();
            let all_peers: Vec<_> = all_set.clone().into();
            let old_set: Set<ed25519::PublicKey> = all_peers[0..4].to_vec().try_into().unwrap();
            let new_set: Set<ed25519::PublicKey> = all_peers[1..6].to_vec().try_into().unwrap();

            let (network, mut oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 4 * 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            network.start();
            let mut chans = setup_network(&mut oracle, &all_peers, &[0, 1, 2], 5).await;

            // 1. Epoch 0 DKG among [0, 1, 2, 3].
            let mut dkg_handles = Vec::new();
            for i in 0..4 {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(all_peers[i].clone());
                let pset = old_set.clone();
                dkg_handles.push(context.child("dkg0").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        run_p2p_dkg::<_, _, UovIp, _, _, _>(
                            ctx,
                            900,
                            pset,
                            i,
                            FaultModel::N3f1,
                            MacKeySize::Bits64,
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                    },
                ));
            }
            let dkg0: Vec<_> = join_all(dkg_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap().0)
                .collect();
            let epoch0_cpk = dkg0[0].cpk.clone();
            let epk0 = ExpandedPublicKey::<UovIp>::from_compact(&epoch0_cpk).unwrap();

            // 2. Reshare [0, 1, 2, 3] -> [1, 2, 3, 4, 5] with old dealer 0 cheating!
            let old_indices = vec![0usize, 1, 2, 3];
            let new_indices = vec![1usize, 2, 3, 4, 5];
            let mut reshare_handles = Vec::new();
            for g in 0..total {
                let ch_idx = if g < 4 { 0 } else { 1 };
                let (tx, rx) = chans[g].remove(ch_idx);
                let blocker = oracle.control(all_peers[g].clone());
                let aset = all_set.clone();
                let o_idx = old_indices.clone();
                let n_idx = new_indices.clone();
                let old_sk = if g < 4 { Some(dkg0[g].clone()) } else { None };
                let cpk_c = epoch0_cpk.clone();
                let fault = TestFaultConfig {
                    corrupt_reshare_dealer: g == 0,
                    ..Default::default()
                };
                reshare_handles.push(context.child("reshare").with_attribute("peer", g).spawn(
                    move |mut ctx| async move {
                        run_p2p_reshare_inner::<_, _, UovIp, _, _, _>(
                            &mut ctx,
                            901,
                            aset,
                            &o_idx,
                            &n_idx,
                            g,
                            old_sk.as_ref(),
                            &cpk_c,
                            FaultModel::N3f1,
                            FaultModel::N3f1,
                            MacKeySize::Bits64,
                            tx,
                            rx,
                            blocker,
                            fault,
                        )
                        .await
                        .unwrap()
                    },
                ));
            }
            let res_out: Vec<_> = join_all(reshare_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();

            // Every new member [1..6] blamed old dealer 0 and preserved the EXACT constant cpk!
            let mut new_keys = Vec::new();
            for (g, (maybe_ks, rep)) in res_out.into_iter().enumerate() {
                if g == 0 {
                    assert!(maybe_ks.is_none());
                    continue;
                }
                assert!(rep.blamed.contains(&all_peers[0]));
                let ks = maybe_ks.unwrap();
                assert_eq!(ks.cpk, epoch0_cpk);
                new_keys.push(ks);
            }

            // 3. New 5-validator committee signs a message & verifies against Epoch-0 cpk!
            let mut pre_handles = Vec::new();
            for (local_i, g) in (1..6).enumerate() {
                let (tx, rx) = chans[g].pop().unwrap();
                let blocker = oracle.control(all_peers[g].clone());
                let nset = new_set.clone();
                let ks = new_keys[local_i].clone();
                pre_handles.push(context.child("pre1").with_attribute("peer", local_i).spawn(
                    move |ctx| async move {
                        p2p_preprocess_batch::<_, _, UovIp, _, _, _>(
                            ctx,
                            902,
                            nset,
                            &ks,
                            2,
                            MacMode::PerVerifier(MacTagConfig::Compact64),
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                    },
                ));
            }
            let pre1: Vec<_> = join_all(pre_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap().0)
                .collect();
            let msg = b"epoch 1 signature verified under epoch 0 constant cpk";
            let partials: Vec<_> = (0..5)
                .map(|i| partial_sign_shamir_raw(&pre1[i][0], msg, MacTagConfig::Compact64))
                .collect();
            // Verify MAC from signer 0 on verifier 4!
            assert!(verify_partial_mac_raw::<UovIp>(
                &new_keys[4].verifier_mac_key,
                &pre1[4][0].verifier_pad_seeds[0],
                &pre1[0][0].salt,
                msg,
                &partials[0].0,
                &partials[0].1[4],
                MacTagConfig::Compact64,
            ));
            // Sub-threshold 3-of-5 must NOT produce a valid cert (for n = 5, f = 1, safe
            // quorum-intersection threshold is t = (5 + 1) / 2 + 1 = 4 = N3f1::quorum(5)).
            let sub_q: Vec<(usize, &[u8], &[u8])> = [0, 2, 4]
                .iter()
                .map(|&i| (i, partials[i].0.as_slice(), pre1[i][0].salt.as_slice()))
                .collect();
            let bad_sig = combine_shamir_partials::<UovIp>(5, 3, &sub_q).unwrap();
            assert!(!epk0.verify_raw(msg, &bad_sig));

            // Combine arbitrary 4-of-5 (t = 4 = N3f1 quorum) shares -> valid under epoch 0 cpk!
            let q: Vec<(usize, &[u8], &[u8])> = [0, 1, 2, 4]
                .iter()
                .map(|&i| (i, partials[i].0.as_slice(), pre1[i][0].salt.as_slice()))
                .collect();
            let sig = combine_shamir_partials::<UovIp>(5, 4, &q).unwrap();
            assert!(epk0.verify_raw(msg, &sig));
        });
    }

    #[test_traced]
    fn p2p_multi_worker_pipelined_presigner_actor_end_to_end() {
        let executor = deterministic::Runner::timed(Duration::from_secs(120));
        executor.start(|mut context| async move {
            let n = 4usize;
            let associated = ed25519::certificate::mocks::participants(&mut context, n as u32);
            let participants = associated.keys().clone();
            let peers: Vec<_> = participants.clone().into();

            let (network, mut oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 4 * 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            network.start();
            // Channel 0 = DKG, Channel 1 = ONE single P2P channel multiplexed across 2 concurrent workers!
            let mut chans = setup_network(&mut oracle, &peers, &[0, 1], 10).await;

            let mut dkg_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                dkg_handles.push(context.child("dkg").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        run_p2p_dkg::<_, _, UovIp, _, _, _>(
                            ctx,
                            1000,
                            pset,
                            i,
                            FaultModel::N3f1,
                            MacKeySize::Bits64,
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                        .0
                    },
                ));
            }
            let keys: Vec<_> = join_all(dkg_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();
            let cpk = keys[0].cpk.clone();

            let tmp_dir = std::env::temp_dir()
                .join(format!("vinaigrette_actor_keystore_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);

            let schemes: Vec<_> = (0..n)
                .map(|i| {
                    Scheme::<ed25519::PublicKey, UovIp>::signer(
                        b"multi-worker-p2p",
                        participants.clone(),
                        &cpk,
                        Participant::new(i as u32),
                        keys[i].verifier_mac_key.clone(),
                        MacTagConfig::Compact64,
                    )
                    .unwrap()
                })
                .collect();

            let mut mailboxes = Vec::new();
            let mut actor_handles = Vec::new();
            for i in 0..n {
                let single_chan = chans[i].remove(0);
                let key_store = FileKeyStore::<UovIp>::new(tmp_dir.join(format!("peer_{i}.key")));
                let (actor, mb) = Actor::new(
                    context.child("presigner").with_attribute("peer", i),
                    Config {
                        epoch: Epoch::new(1),
                        base_session_id: 2000,
                        participants: participants.clone(),
                        key_share: keys[i].clone(),
                        scheme: schemes[i].clone(),
                        lookahead: ViewDelta::new(2),
                        batch_size: 2,
                        num_workers: 2,
                        mac_mode: MacMode::PerVerifier(MacTagConfig::Compact64),
                        pre_cook_policy: PreCookPolicy::HappyPathOnly,
                        key_store: Some(key_store),
                    },
                    single_chan,
                    oracle.control(peers[i].clone()),
                );
                mailboxes.push(mb);
                actor_handles.push(actor.start());
            }

            // Advance to tip=1 (cooks views 1..=3 Notarize+Finalize = 6 slots across 2 muxed workers)
            // plus lazily request Nullify for view 2!
            for mb in &mailboxes {
                mb.advance(View::new(1), View::zero());
                mb.request_nullify(Epoch::new(1), View::new(2));
            }
            // Close mailboxes so workers drain all queued batches and exit cleanly.
            drop(mailboxes);
            for h in actor_handles {
                h.await.unwrap();
            }

            for v in 1..=3 {
                let round = Round::new(Epoch::new(1), View::new(v));
                let notarize = SimplexSlot::new(round, VoteKind::Notarize);
                let finalize = SimplexSlot::new(round, VoteKind::Finalize);
                let nullify = SimplexSlot::new(round, VoteKind::Nullify);
                for s in &schemes {
                    assert!(s.has_presignature(&notarize));
                    assert!(s.has_presignature(&finalize));
                    // HappyPathOnly cooks Nullify ONLY for view 2 (lazily requested)!
                    assert_eq!(s.has_presignature(&nullify), v == 2);
                }
            }
            // Verify FileKeyStore atomically persisted monotonic next_session_id > 2000!
            for i in 0..n {
                let ks_store = FileKeyStore::<UovIp>::new(tmp_dir.join(format!("peer_{i}.key")));
                let persisted = ks_store.load().unwrap().expect("key state persisted");
                assert_eq!(persisted.epoch, 1);
                assert!(persisted.next_session_id > 2000);
            }
            let _ = std::fs::remove_dir_all(&tmp_dir);
        });
    }

    #[test_traced]
    fn p2p_step2_and_step3_non_king_cheaters_blamed_without_blaming_king() {
        let executor = deterministic::Runner::timed(Duration::from_secs(180));
        executor.start(|mut context| async move {
            // n = 7, f = 2 (N3f1): code_2f has max_correctable_errors = 1, so zero-leakage
            // dispute resolution catches non-King Step 2 & Step 3 share corruption directly!
            let n = 7usize;
            let t = 5usize;
            let associated = ed25519::certificate::mocks::participants(&mut context, n as u32);
            let participants = associated.keys().clone();
            let peers: Vec<_> = participants.clone().into();

            let (network, mut oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 4 * 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            network.start();
            let mut chans = setup_network(&mut oracle, &peers, &[0, 1], 5).await;

            let mut dkg_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                dkg_handles.push(context.child("dkg").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        run_p2p_dkg::<_, _, UovIp, _, _, _>(
                            ctx,
                            1100,
                            pset,
                            i,
                            FaultModel::N3f1,
                            MacKeySize::Bits64,
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                        .0
                    },
                ));
            }
            let keys: Vec<_> = join_all(dkg_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();
            let epk = ExpandedPublicKey::<UovIp>::from_compact(&keys[0].cpk).unwrap();

            // Case A: Non-King peer 6 corrupts its Step 2 share (session 1120 -> king2 = 1).
            let mut s2_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                let ks = keys[i].clone();
                let fault = TestFaultConfig {
                    corrupt_step2_share: i == 6,
                    ..Default::default()
                };
                s2_handles.push(context.child("step2_lie").with_attribute("peer", i).spawn(
                    move |mut ctx| async move {
                        p2p_preprocess_batch_inner::<_, _, UovIp, _, _, _>(
                            &mut ctx,
                            1120,
                            pset,
                            &ks,
                            2,
                            MacMode::OptimisticNoMac,
                            tx,
                            rx,
                            blocker,
                            fault,
                        )
                        .await
                    },
                ));
            }
            let byz6 = s2_handles.pop().unwrap();
            let s2_res: Vec<_> = join_all(s2_handles).await;
            let mut shares_a = Vec::new();
            for (i, r) in s2_res.into_iter().enumerate() {
                let (sh, rep, _, _) = r.unwrap().unwrap();
                assert_eq!(rep.blamed, vec![peers[6].clone()]);
                shares_a.push((i, sh));
            }
            byz6.abort();
            let msg = b"recovered after step2 cheater";
            let parts: Vec<_> = shares_a[..t]
                .iter()
                .map(|(i, sh)| {
                    (
                        *i,
                        partial_sign_shamir_raw(&sh[0], msg, MacTagConfig::Compact64).0,
                        sh[0].salt.clone(),
                    )
                })
                .collect();
            let q: Vec<(usize, &[u8], &[u8])> = parts
                .iter()
                .map(|(i, s, salt)| (*i, s.as_slice(), salt.as_slice()))
                .collect();
            let sig = combine_shamir_partials::<UovIp>(n, t, &q).unwrap();
            assert!(epk.verify_raw(msg, &sig));

            // Case B: Non-King peer 5 corrupts its Step 3 share (session 1120 -> king3 = 2).
            let (net2, mut oracle2) = Network::new(
                context.child("network2"),
                simulated::Config {
                    max_size: 4 * 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            net2.start();
            let mut chans2 = setup_network(&mut oracle2, &peers, &[0], 5).await;
            let mut s3_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans2[i].remove(0);
                let blocker = oracle2.control(peers[i].clone());
                let pset = participants.clone();
                let ks = keys[i].clone();
                let fault = TestFaultConfig {
                    corrupt_step3_share: i == 5,
                    ..Default::default()
                };
                s3_handles.push(context.child("step3_lie").with_attribute("peer", i).spawn(
                    move |mut ctx| async move {
                        p2p_preprocess_batch_inner::<_, _, UovIp, _, _, _>(
                            &mut ctx,
                            1120,
                            pset,
                            &ks,
                            2,
                            MacMode::OptimisticNoMac,
                            tx,
                            rx,
                            blocker,
                            fault,
                        )
                        .await
                    },
                ));
            }
            let byz5 = s3_handles.remove(5);
            let s3_res: Vec<_> = join_all(s3_handles).await;
            let mut shares_b = Vec::new();
            for (pos, r) in s3_res.into_iter().enumerate() {
                let peer_i = if pos < 5 { pos } else { pos + 1 };
                let (sh, rep, _, _) = r.unwrap().unwrap();
                assert_eq!(rep.blamed, vec![peers[5].clone()]);
                shares_b.push((peer_i, sh));
            }
            byz5.abort();
            let msg3 = b"recovered after step3 cheater";
            let parts3: Vec<_> = shares_b[..t]
                .iter()
                .map(|(i, sh)| {
                    (
                        *i,
                        partial_sign_shamir_raw(&sh[0], msg3, MacTagConfig::Compact64).0,
                        sh[0].salt.clone(),
                    )
                })
                .collect();
            let q3: Vec<(usize, &[u8], &[u8])> = parts3
                .iter()
                .map(|(i, s, salt)| (*i, s.as_slice(), salt.as_slice()))
                .collect();
            let sig3 = combine_shamir_partials::<UovIp>(n, t, &q3).unwrap();
            assert!(epk.verify_raw(msg3, &sig3));
        });
    }

    #[test]
    fn p2p_validate_committee_quorum_intersection_all_sizes() {
        for n in 4usize..=255 {
            let (f, t) = validate_committee(n, FaultModel::N3f1).unwrap();
            assert_eq!(f, (n - 1) / 3);
            assert!(
                2 * (t - f) > n - f,
                "N3f1 quorum intersection violated at n={n}, f={f}, t={t}"
            );
            assert!(t <= n - f, "N3f1 liveness violated at n={n}");
            assert!(t > 2 * f, "N3f1 d_sign < 2f at n={n}");
        }
        for n in 6usize..=255 {
            let (f, t) = validate_committee(n, FaultModel::N5f1).unwrap();
            assert_eq!(f, (n - 1) / 5);
            assert!(
                2 * (t - f) > n - f,
                "N5f1 quorum intersection violated at n={n}, f={f}, t={t}"
            );
            assert!(t <= n - f, "N5f1 liveness violated at n={n}");
            assert!(t > 2 * f, "N5f1 d_sign < 2f at n={n}");
            // For every fault split (b active cheaters, o <= f - b offline), all (n - f) honest
            // plus b cheaters arrive -> parity = (n - f + b) - t >= 2b for exact RS decoding!
            for b in 0..=f {
                assert!(
                    (n - f + b) - t >= 2 * b,
                    "N5f1 zero-MAC RS parity insufficient at n={n}, f={f}, t={t}, b={b}"
                );
            }
        }
    }

    #[test_traced]
    fn p2p_n5f1_optimistic_no_mac_rs_blame_end_to_end() {
        // Full N5f1 (n = 11, f = 2, t_poly = 7 = 3f + 1, honest = 9 = 4f + 1) P2P DKG +
        // Direct King-DN OptimisticNoMac (ZERO MACs!) verifying:
        // 1. Sub-threshold (t_poly - 1 = 6) shares cannot forge a UOV certificate,
        // 2. Intermediate arrival (9 shares = 7 honest + 2 colluding cheaters) defers with
        //    ZERO false blames,
        // 3. Full (4f + 1 + b = 11) arrival uniquely recovers the valid UOV cert and
        //    pinpoints both Byzantine voters via Reed-Solomon Berlekamp-Welch!
        let executor = deterministic::Runner::timed(Duration::from_secs(180));
        executor.start(|mut context| async move {
            let n = 11usize;
            let f = 2usize;
            let quorum = 4 * f + 1;
            let t_poly = 3 * f + 1;
            let associated = ed25519::certificate::mocks::participants(&mut context, n as u32);
            let participants = associated.keys().clone();
            let peers: Vec<_> = participants.clone().into();

            let (network, mut oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 4 * 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            network.start();
            let mut chans = setup_network(&mut oracle, &peers, &[0, 1], 5).await;

            let mut dkg_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                dkg_handles.push(context.child("dkg_n5f1").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        run_p2p_dkg::<_, _, UovIp, _, _, _>(
                            ctx,
                            1200,
                            pset,
                            i,
                            FaultModel::N5f1,
                            MacKeySize::Bits64,
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                        .0
                    },
                ));
            }
            let keys: Vec<_> = join_all(dkg_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();
            assert_eq!(keys[0].degree, f);
            assert_eq!(keys[0].signing_threshold, t_poly);
            let cpk = keys[0].cpk.clone();

            let mut pre_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                let ks = keys[i].clone();
                pre_handles.push(context.child("pre_n5f1").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        p2p_preprocess_batch::<_, _, UovIp, _, _, _>(
                            ctx,
                            1201,
                            pset,
                            &ks,
                            2,
                            MacMode::OptimisticNoMac,
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                        .0
                    },
                ));
            }
            let pre: Vec<_> = join_all(pre_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();

            let schemes: Vec<_> = (0..n)
                .map(|i| {
                    crate::simplex::scheme::vinaigrette::n5f1::Scheme::<ed25519::PublicKey, UovIp>::signer(
                        b"n5f1-p2p-no-mac",
                        participants.clone(),
                        &cpk,
                        Participant::new(i as u32),
                        keys[i].verifier_mac_key.clone(),
                        MacTagConfig::Compact64,
                    )
                    .unwrap()
                })
                .collect();
            let verifier = crate::simplex::scheme::vinaigrette::n5f1::Scheme::<ed25519::PublicKey, UovIp>::certificate_verifier(
                b"n5f1-p2p-no-mac",
                &cpk,
            )
            .unwrap();

            let round = Round::new(Epoch::new(1), View::new(7));
            let slot = SimplexSlot::new(round, VoteKind::Nullify);
            for i in 0..n {
                assert_eq!(pre[i][0].mac_width, 0);
                assert_eq!(pre[i][0].t, t_poly);
                assert!(schemes[i].install_presignature(slot, pre[i][0].clone()));
            }
            let subject = crate::simplex::types::Subject::<Sha256Digest>::Nullify { round };
            let mut atts: Vec<_> = (0..n)
                .map(|i| schemes[i].sign(subject).unwrap())
                .collect();

            // 1. Sub-threshold safety: (t_poly - 1 = 6) genuine shares cannot assemble a cert.
            assert!(
                schemes[0]
                    .assemble(
                        NonEmpty::try_new(atts[..t_poly - 1].iter().cloned()).unwrap(),
                        &Sequential,
                    )
                    .is_err()
            );

            // 2. Corrupt ALL f = 2 simultaneous Byzantine voters (indices 2 and 7) in byte 0.
            for &bad in &[2usize, 7usize] {
                let orig = atts[bad].signature.get().unwrap();
                let mut bad_s = orig.s_share().to_vec();
                bad_s[0] ^= 0xff;
                atts[bad].signature =
                    commonware_cryptography::vinaigrette::certificate::PartialSignature::<UovIp>::from_parts(
                        &bad_s,
                        orig.salt(),
                    )
                    .unwrap()
                    .into();
            }

            // 3. Intermediate 9-vote arrival (7 honest + 2 colluding cheaters): parity = 9 - 7 = 2
            //    cannot decode 2 errors yet, so optimistic_assemble MUST defer with ZERO false blames!
            let inter = schemes[0]
                .optimistic_assemble(
                    &mut context,
                    subject,
                    atts[..quorum].to_vec(),
                    core::iter::empty(),
                    &Sequential,
                )
                .expect_err("insufficient parity must defer");
            assert!(inter.invalid.is_empty(), "must never falsely blame honest voters");
            assert!(inter.verified.is_empty());

            // 4. Once all (4f + 1 + b = 11) votes arrive, parity = 11 - 7 = 4 = 2b decodes both!
            let err = schemes[0]
                .optimistic_assemble(&mut context, subject, atts, core::iter::empty(), &Sequential)
                .expect_err("2 corrupted voters must trigger N5f1 RS blame");
            assert_eq!(err.invalid, vec![Participant::new(2), Participant::new(7)]);
            assert_eq!(err.verified.len(), quorum);
            let cert = schemes[0]
                .assemble(NonEmpty::try_new(err.verified.into_iter()).unwrap(), &Sequential)
                .unwrap();
            assert_eq!(cert.as_bytes().len(), UovIp::SIG_BYTES);
            assert!(verifier.verify_certificate(&mut context, subject, &cert, &Sequential));
        });
    }

    #[test_traced]
    fn p2p_offline_peer_excluded_for_batch_without_banning() {
        // Peer 3 is offline during Batch 1 -> peers {0, 1, 2} time out peer 3 without
        // permanently banning it and still complete Batch 1 cleanly. Peer 3 then rejoins
        // and all 4 peers complete Batch 2 together!
        let executor = deterministic::Runner::timed(Duration::from_secs(120));
        executor.start(|mut context| async move {
            let n = 4usize;
            let associated = ed25519::certificate::mocks::participants(&mut context, n as u32);
            let participants = associated.keys().clone();
            let peers: Vec<_> = participants.clone().into();

            let (network, mut oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 4 * 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            network.start();
            let mut chans = setup_network(&mut oracle, &peers, &[0, 1, 2], 5).await;

            let mut dkg_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                dkg_handles.push(context.child("dkg_off").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        run_p2p_dkg::<_, _, UovIp, _, _, _>(
                            ctx,
                            1300,
                            pset,
                            i,
                            FaultModel::N3f1,
                            MacKeySize::Bits64,
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                        .0
                    },
                ));
            }
            let keys: Vec<_> = join_all(dkg_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();
            let epk = ExpandedPublicKey::<UovIp>::from_compact(&keys[0].cpk).unwrap();

            // Batch 1: ONLY peers 0, 1, 2 participate (peer 3 is offline/rebooting!).
            let mut b1_handles = Vec::new();
            for i in 0..3 {
                let (tx, rx) = chans[i].remove(0);
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                let ks = keys[i].clone();
                b1_handles.push(context.child("b1").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        p2p_preprocess_batch::<_, _, UovIp, _, _, _>(
                            ctx,
                            1301,
                            pset,
                            &ks,
                            2,
                            MacMode::OptimisticNoMac,
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                    },
                ));
            }
            let b1: Vec<_> = join_all(b1_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();
            // Offline peer 3 was NOT banned (blamed is empty) and 3-of-4 produced valid UOV sig!
            for (_, rep) in &b1 {
                assert!(rep.blamed.is_empty());
            }
            let msg = b"completed while peer 3 rebooted";
            let parts: Vec<_> = (0..3)
                .map(|i| {
                    (
                        i,
                        partial_sign_shamir_raw(&b1[i].0[0], msg, MacTagConfig::Compact64).0,
                        b1[i].0[0].salt.clone(),
                    )
                })
                .collect();
            let q: Vec<(usize, &[u8], &[u8])> = parts
                .iter()
                .map(|(i, s, salt)| (*i, s.as_slice(), salt.as_slice()))
                .collect();
            let sig = combine_shamir_partials::<UovIp>(n, 3, &q).unwrap();
            assert!(epk.verify_raw(msg, &sig));

            // Batch 2: Peer 3 is back online -> all 4 peers participate cleanly on channel 2!
            let mut b2_handles = Vec::new();
            for i in 0..n {
                let (tx, rx) = chans[i].pop().unwrap();
                let blocker = oracle.control(peers[i].clone());
                let pset = participants.clone();
                let ks = keys[i].clone();
                b2_handles.push(context.child("b2").with_attribute("peer", i).spawn(
                    move |ctx| async move {
                        p2p_preprocess_batch::<_, _, UovIp, _, _, _>(
                            ctx,
                            1302,
                            pset,
                            &ks,
                            2,
                            MacMode::PerVerifier(MacTagConfig::Compact64),
                            tx,
                            rx,
                            blocker,
                        )
                        .await
                        .unwrap()
                    },
                ));
            }
            let b2: Vec<_> = join_all(b2_handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();
            for (_, rep) in &b2 {
                assert!(rep.blamed.is_empty());
            }
            let msg2 = b"peer 3 rejoined cleanly";
            let parts2: Vec<_> = [0usize, 2, 3]
                .iter()
                .map(|&i| {
                    (
                        i,
                        partial_sign_shamir_raw(&b2[i].0[0], msg2, MacTagConfig::Compact64).0,
                        b2[i].0[0].salt.clone(),
                    )
                })
                .collect();
            let q2: Vec<(usize, &[u8], &[u8])> = parts2
                .iter()
                .map(|(i, s, salt)| (*i, s.as_slice(), salt.as_slice()))
                .collect();
            let sig2 = combine_shamir_partials::<UovIp>(n, 3, &q2).unwrap();
            assert!(epk.verify_raw(msg2, &sig2));
        });
    }
}
