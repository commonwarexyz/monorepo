//! DoS-hardened framed P2P transport and Direct King-DN star opening primitives.

use super::{
    KING_DISPUTE, KING_OK, KING_TIMEOUT, MAX_BUFFERED_BYTES_PER_SENDER, MAX_COMPLETED_PER_SENDER,
    MAX_P2P_CHUNKS, MAX_PARTIALS_PER_SENDER, P2P_CHUNK_BYTES, P2P_HEADER_BYTES, P2pError,
    P2pProtocolReport, ROUND_TIMEOUT, RoundFault, SALT_COMMIT_DOMAIN, hash32,
};
use commonware_cryptography::{PublicKey, vinaigrette::distributed::RsCode};
use commonware_macros::select;
use commonware_p2p::{Blocker, Receiver, Recipients, Sender};
use commonware_runtime::{Clock, IoBuf};
use commonware_utils::ordered::{Quorum, Set};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

type MsgKey = (u64, u32, u8, usize);
type PartialChunks = (u16, Vec<Option<Vec<u8>>>);

/// Session-scoped framed P2P transport with chunk reassembly, DoS bounds, peer blocking,
/// timed exchanges, and Direct King-DN star openings.
pub struct P2pTransport<Pk, S, R, B>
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
    sender_bytes: BTreeMap<usize, usize>,
    min_active_round: u32,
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
    /// Creates a new session-scoped transport bound strictly to `session_id`.
    pub const fn new(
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
            sender_bytes: BTreeMap::new(),
            min_active_round: 0,
            blamed: BTreeSet::new(),
            rounds: 0,
            bytes_sent: 0,
            king_rotations: 0,
        }
    }

    /// Returns this transport's session identifier.
    pub const fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Returns this transport's local participant index, if any.
    pub const fn my_idx(&self) -> Option<usize> {
        self.my_idx
    }

    /// Returns whether `peer_id` has already been blocked in this session.
    pub fn is_blamed(&self, peer_id: usize) -> bool {
        self.blamed.contains(&peer_id)
    }

    /// Returns the protocol execution report accumulated so far.
    pub fn report(&self) -> P2pProtocolReport<Pk> {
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

    /// Records `peer_id` as Byzantine and blocks it via [`Blocker`].
    pub fn block_peer(&mut self, peer_id: usize) {
        if self.my_idx == Some(peer_id) {
            return;
        }
        if self.blamed.insert(peer_id)
            && let Some(pk) = self.participants.get(peer_id)
        {
            commonware_p2p::block!(self.blocker, pk.clone(), "vinaigrette P2P Byzantine fault");
        }
    }

    /// Consumes the transport and returns the protocol report along with the underlying
    /// sender and receiver halves so workers can reuse them across sessions.
    pub fn into_parts(self) -> (P2pProtocolReport<Pk>, S, R) {
        let rep = self.report();
        (rep, self.sender, self.receiver)
    }

    /// Sends a single framed (and chunked if needed) message to `recipient_id`.
    pub fn send_framed(
        &mut self,
        recipient_id: usize,
        round: u32,
        tag: u8,
        payload: &[u8],
    ) -> Result<(), P2pError> {
        if self.my_idx == Some(recipient_id) {
            self.completed.insert(
                (self.session_id, round, tag, recipient_id),
                payload.to_vec(),
            );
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

    /// Broadcasts a framed message to every participant in `recipients`.
    pub fn broadcast_framed(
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

    fn dec_sender_bytes(&mut self, sender_id: usize, bytes: usize) {
        if let Some(used) = self.sender_bytes.get_mut(&sender_id) {
            *used = used.saturating_sub(bytes);
            if *used == 0 {
                self.sender_bytes.remove(&sender_id);
            }
        }
    }

    fn take_completed(&mut self, key: &MsgKey) -> Option<Vec<u8>> {
        let msg = self.completed.remove(key)?;
        self.dec_sender_bytes(key.3, msg.len());
        Some(msg)
    }

    /// Evicts stale frames from rounds far behind `current_round` to bound in-session memory.
    fn prune_stale_rounds(&mut self, current_round: u32) {
        let floor = current_round.saturating_sub(16);
        if floor <= self.min_active_round {
            return;
        }
        self.min_active_round = floor;
        let stale_p: Vec<MsgKey> = self
            .partials
            .keys()
            .copied()
            .filter(|k| k.1 < floor)
            .collect();
        for k in stale_p {
            if let Some((_, chunks)) = self.partials.remove(&k) {
                let bytes: usize = chunks.iter().filter_map(|c| c.as_ref().map(Vec::len)).sum();
                self.dec_sender_bytes(k.3, bytes);
            }
        }
        let stale_c: Vec<MsgKey> = self
            .completed
            .keys()
            .copied()
            .filter(|k| k.1 < floor)
            .collect();
        for k in stale_c {
            let _ = self.take_completed(&k);
        }
    }

    /// Ingests an untrusted wire frame, enforcing session filtering, stale-round eviction,
    /// chunk bounds, per-sender reassembly counts, and per-sender total byte caps.
    pub(crate) fn ingest_raw(&mut self, sender_pk: &Pk, data: &[u8]) {
        if data.len() < P2P_HEADER_BYTES {
            return;
        }
        let Some(sender_idx) = self.participants.index(sender_pk) else {
            return;
        };
        let sender_id = usize::from(sender_idx);
        if self.blamed.contains(&sender_id) {
            return;
        }
        let sid = u64::from_le_bytes(data[0..8].try_into().unwrap());
        if sid != self.session_id {
            return;
        }
        let round = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let tag = data[12];
        let chunk_idx = u16::from_le_bytes(data[13..15].try_into().unwrap());
        let total_chunks = u16::from_le_bytes(data[15..17].try_into().unwrap());
        let body = &data[P2P_HEADER_BYTES..];
        if round < self.min_active_round
            || total_chunks == 0
            || total_chunks > MAX_P2P_CHUNKS
            || chunk_idx >= total_chunks
            || body.len() > P2P_CHUNK_BYTES
        {
            return;
        }
        let key = (sid, round, tag, sender_id);
        if self.completed.contains_key(&key) {
            return;
        }
        let is_remote = self.my_idx != Some(sender_id);
        let used = self.sender_bytes.get(&sender_id).copied().unwrap_or(0);
        if is_remote && used.saturating_add(body.len()) > MAX_BUFFERED_BYTES_PER_SENDER {
            return;
        }
        if total_chunks == 1 {
            if is_remote
                && self.completed.keys().filter(|k| k.3 == sender_id).count()
                    >= MAX_COMPLETED_PER_SENDER
            {
                return;
            }
            *self.sender_bytes.entry(sender_id).or_insert(0) += body.len();
            self.completed.insert(key, body.to_vec());
            return;
        }
        if is_remote
            && !self.partials.contains_key(&key)
            && self.partials.keys().filter(|k| k.3 == sender_id).count() >= MAX_PARTIALS_PER_SENDER
        {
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
            *self.sender_bytes.entry(sender_id).or_insert(0) += body.len();
        }
        if entry.1.iter().all(Option::is_some) {
            let (_, chunks) = self.partials.remove(&key).unwrap();
            let total_len: usize = chunks.iter().map(|c| c.as_ref().unwrap().len()).sum();
            let mut assembled = Vec::with_capacity(total_len);
            for c in chunks {
                assembled.extend_from_slice(&c.unwrap());
            }
            if is_remote
                && self.completed.keys().filter(|k| k.3 == sender_id).count()
                    >= MAX_COMPLETED_PER_SENDER
            {
                self.dec_sender_bytes(sender_id, total_len);
                return;
            }
            self.completed.insert(key, assembled);
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_partials_len(&self) -> usize {
        self.partials.len()
    }

    /// Receives messages from all `expected_ids` up to `timeout`.
    pub async fn recv_from_set_timed<E: Clock>(
        &mut self,
        clock: &E,
        round: u32,
        tag: u8,
        expected_ids: &[usize],
        timeout: Duration,
    ) -> Result<Result<Vec<Vec<u8>>, Vec<usize>>, P2pError> {
        self.prune_stale_rounds(round);
        let mut out: Vec<Option<Vec<u8>>> = expected_ids
            .iter()
            .map(|&id| self.take_completed(&(self.session_id, round, tag, id)))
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
                            && let Some(msg) = self.take_completed(&(self.session_id, round, tag, id))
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

    /// Receives as many messages from `expected_ids` as arrive before `timeout`, returning
    /// immediately once all arrive. Offline peers map to `None`.
    pub async fn recv_from_set_best_effort<E: Clock>(
        &mut self,
        clock: &E,
        round: u32,
        tag: u8,
        expected_ids: &[usize],
        timeout: Duration,
    ) -> Result<Vec<Option<Vec<u8>>>, P2pError> {
        self.prune_stale_rounds(round);
        let mut out: Vec<Option<Vec<u8>>> = expected_ids
            .iter()
            .map(|&id| self.take_completed(&(self.session_id, round, tag, id)))
            .collect();
        let mut remaining = out.iter().filter(|x| x.is_none()).count();
        if remaining == 0 {
            return Ok(out);
        }
        let sleep = clock.sleep(timeout);
        futures::pin_mut!(sleep);
        while remaining > 0 {
            select! {
                _ = &mut sleep => {
                    return Ok(out);
                },
                res = self.receiver.recv() => {
                    let (pk, buf) = res.map_err(|_| P2pError::TransportClosed)?;
                    self.ingest_raw(&pk, buf.as_ref());
                    for (pos, &id) in expected_ids.iter().enumerate() {
                        if out[pos].is_none()
                            && let Some(msg) = self.take_completed(&(self.session_id, round, tag, id))
                        {
                            out[pos] = Some(msg);
                            remaining -= 1;
                        }
                    }
                },
            }
        }
        Ok(out)
    }

    /// Receives the first payload from any helper in `helpers` satisfying `is_valid`,
    /// returning immediately without waiting for withholding Byzantine helpers.
    #[allow(clippy::too_many_arguments)]
    pub async fn p2p_repair_exchange_timed<E, F>(
        &mut self,
        clock: &E,
        round: u32,
        tag: u8,
        send_to: &[(usize, Vec<u8>)],
        helpers: &[usize],
        timeout: Duration,
        is_valid: F,
    ) -> Result<Option<Vec<u8>>, P2pError>
    where
        E: Clock,
        F: Fn(&[u8]) -> bool,
    {
        self.rounds += 1;
        for (dst, payload) in send_to {
            self.send_framed(*dst, round, tag, payload)?;
        }
        if helpers.is_empty() {
            return Ok(None);
        }
        self.prune_stale_rounds(round);
        for &id in helpers {
            if let Some(msg) = self.take_completed(&(self.session_id, round, tag, id))
                && is_valid(&msg)
            {
                return Ok(Some(msg));
            }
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
                    for &id in helpers {
                        if let Some(msg) = self.take_completed(&(self.session_id, round, tag, id))
                            && is_valid(&msg)
                        {
                            return Ok(Some(msg));
                        }
                    }
                },
            }
        }
    }

    /// Receives a single message from `sender_id` up to `timeout`.
    pub async fn recv_one_timed<E: Clock>(
        &mut self,
        clock: &E,
        round: u32,
        tag: u8,
        sender_id: usize,
        timeout: Duration,
    ) -> Result<Option<Vec<u8>>, P2pError> {
        self.prune_stale_rounds(round);
        let key = (self.session_id, round, tag, sender_id);
        if let Some(msg) = self.take_completed(&key) {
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
                    if let Some(msg) = self.take_completed(&key) {
                        return Ok(Some(msg));
                    }
                },
            }
        }
    }

    /// Timed all-to-all broadcast across `active_ids`.
    pub async fn p2p_broadcast_timed<E: Clock>(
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

    /// Timed all-to-all pairwise exchange across `active_ids`.
    pub async fn p2p_exchange_timed<E: Clock>(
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

    /// Timed sparse exchange: sends only `send_to`, waits only for `expect_from`.
    pub async fn p2p_sparse_exchange_timed<E: Clock>(
        &mut self,
        clock: &E,
        round: u32,
        tag: u8,
        send_to: &[(usize, Vec<u8>)],
        expect_from: &[usize],
        timeout: Duration,
    ) -> Result<Vec<Vec<u8>>, RoundFault> {
        self.rounds += 1;
        for (id, msg) in send_to {
            self.send_framed(*id, round, tag, msg)?;
        }
        match self
            .recv_from_set_timed(clock, round, tag, expect_from, timeout)
            .await?
        {
            Ok(msgs) => Ok(msgs),
            Err(missing) => Err(RoundFault::TimedOut(missing)),
        }
    }

    /// Direct King-DN star opening of a degree-`2f` secret vector `share_deg2f`.
    #[allow(clippy::too_many_arguments)]
    pub async fn p2p_king_open<E: Clock>(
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
            return Err(RoundFault::TimedOut(vec![king_id]));
        };
        if reply.first().copied() != Some(KING_OK) || reply.len() != 1 + share_deg2f.len() {
            self.king_rotations += 1;
            return Err(RoundFault::KingDispute { king_id });
        }
        Ok(reply[1..].to_vec())
    }

    /// Direct King-DN star opening with piggybacked 16-byte salt commitment reveals.
    #[allow(clippy::too_many_arguments)]
    pub async fn p2p_king_open_with_salt<E: Clock>(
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
        let mut batch_salt_seed = [0u8; 16];
        for (pos, (&id, commit)) in active_ids.iter().zip(salt_commits).enumerate() {
            let seed_slice = &reply[1 + pos * 16..1 + (pos + 1) * 16];
            let expected = hash32(
                SALT_COMMIT_DOMAIN,
                &[&(id as u32).to_le_bytes(), seed_slice],
            );
            if expected.as_slice() != commit.as_slice() {
                return Err(RoundFault::Blamed(vec![king_id]));
            }
            for (dst, &b) in batch_salt_seed.iter_mut().zip(seed_slice.iter()) {
                *dst ^= b;
            }
        }
        Ok((batch_salt_seed, reply[1 + m * 16..].to_vec()))
    }
}
