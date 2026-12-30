//! The checkpoint driver.

use super::{Checkpoints, Stopped, mailbox::Guard};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Decode as _, Encode as _, EncodeSize, Error as CodecError, Read, ReadExt as _, Write,
};
use commonware_consensus::{
    Block,
    aggregation::{
        Aggregator,
        scheme::Scheme,
        types::{Ack, Activity, Certificate, Item},
    },
    types::{Epoch, Height, Participant},
};
use commonware_cryptography::{Digest, Digestible, certificate};
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Receiver, Recipients, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, ContextCell, Handle, IoBuf, Spawner, spawn_cell};
use commonware_utils::{NonZeroDuration, futures::Pool, ordered::Quorum as _};
use futures::FutureExt as _;
use rand_core::CryptoRng;
use std::{collections::BTreeMap, num::NonZeroU64, pin::pin};
use tracing::debug;

/// The executor returns no digest for a block outside its retained chain.
type DigestReply<D> = Result<(Height, Option<D>), Stopped>;

/// Configuration of a [`CheckpointDriver`].
pub struct Config<S, B, K, T>
where
    S: Scheme<B::Digest>,
    B: Block,
{
    /// The executed chain's checkpoints.
    pub checkpoints: Checkpoints<S, B>,
    /// Signs and verifies votes and certificates of the executor's epoch. It must know the full
    /// committee of that epoch. A scheme that cannot sign makes this node an observer.
    pub scheme: S,
    /// Blocks peers that send invalid messages.
    pub blocker: K,
    /// Strategy for signing ready checkpoints and verifying votes and certificates.
    pub strategy: T,
    /// The number of checkpoints above the newest durable one to collect votes for.
    pub window: NonZeroU64,
    /// How often this node sends its votes again and asks for a newer certificate. See
    /// [`CheckpointDriver`] for the quota the channel needs.
    pub retry_timeout: NonZeroDuration,
}

/// A message exchanged with peers over the driver's channel.
pub(super) enum Message<S: certificate::Attester, D: Digest> {
    /// The sender's vote for a checkpoint.
    Ack(Ack<S, D>),
    /// Asks for a covering certificate or a validator vote for this checkpoint.
    Request(Height),
    /// The sender's newest durable certificate.
    Proof(Certificate<S, D>),
}

impl<S: certificate::Attester, D: Digest> Write for Message<S, D> {
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::Ack(ack) => {
                0u8.write(writer);
                ack.write(writer);
            }
            Self::Request(first) => {
                1u8.write(writer);
                first.write(writer);
            }
            Self::Proof(certificate) => {
                2u8.write(writer);
                certificate.write(writer);
            }
        }
    }
}

impl<S: certificate::Attester, D: Digest> EncodeSize for Message<S, D> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Ack(ack) => ack.encode_size(),
            Self::Request(first) => first.encode_size(),
            Self::Proof(certificate) => certificate.encode_size(),
        }
    }
}

impl<S: certificate::Attester, D: Digest> Read for Message<S, D> {
    /// The codec configuration of the scheme's certificates.
    type Cfg = <S::Certificate as Read>::Cfg;

    fn read_cfg(reader: &mut impl Buf, certificate: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(reader)? {
            0 => Ok(Self::Ack(Ack::read(reader)?)),
            1 => Ok(Self::Request(Height::read(reader)?)),
            2 => Ok(Self::Proof(Certificate::read_cfg(reader, certificate)?)),
            _ => Err(CodecError::Invalid(
                "glue::executor::driver::Message",
                "Invalid type",
            )),
        }
    }
}

/// The local digest request for one checkpoint.
enum Proposal {
    Unasked,
    Pending,
    Ready,
}

/// A checkpoint in the window.
struct Slot<S: Scheme<D>, D: Digest> {
    /// Collects votes and certificates until it reports an outcome.
    aggregator: Option<Aggregator<S, D>>,
    _guard: Guard<D>,
    /// The executed block's item, once a certificate for it was reported.
    certified: Option<Item<D>>,
    proposal: Proposal,
    /// This node's encoded vote, once it signed one.
    vote: Option<Bytes>,
}

impl<S: Scheme<D>, D: Digest> Slot<S, D> {
    /// Returns a slot without votes for the checkpoint at `position` of `epoch`.
    fn new<B: Block<Digest = D>>(
        checkpoints: &Checkpoints<S, B>,
        position: Height,
        scheme: &S,
    ) -> Self {
        let height = checkpoints
            .height(position)
            .expect("invalid checkpoint position");
        let aggregator = Aggregator::new(checkpoints.epoch(), position, scheme);
        let guard = checkpoints.chain.guard(height, aggregator.guard());
        Self {
            aggregator: Some(aggregator),
            _guard: guard,
            certified: None,
            proposal: Proposal::Unasked,
            vote: None,
        }
    }
}

/// A pending lookup has never called `local`. If a durable proof overtook it,
/// check the early evidence without signing or assembling another certificate.
fn resolve<S: Scheme<D>, D: Digest>(
    aggregator: &mut Aggregator<S, D>,
    item: Item<D>,
    covered: bool,
    strategy: &impl Strategy,
) -> Option<Activity<S, D>> {
    if covered {
        return aggregator.guard()(item.digest).then_some(Activity::Diverged(item));
    }
    aggregator.local(item.digest, strategy)
}

/// One pending reply per validator. A lookup reads an executed block without
/// subscribing to a future height chosen by the peer.
#[derive(Default)]
enum Reply {
    #[default]
    Idle,
    Reading,
    Unavailable,
    Ready(Bytes),
}

#[derive(Default)]
struct Peer {
    reply: Reply,
    request: bool,
    next: usize,
    throttled: bool,
}

impl Peer {
    /// Give replies, requests and votes a turn even if the quota admits only
    /// one message every few retries. Keep the cursor on a refused send.
    fn retry(
        &mut self,
        request: Option<&Bytes>,
        votes: &[&Bytes],
        mut send: impl FnMut(Bytes) -> bool,
    ) {
        if matches!(self.reply, Reply::Unavailable) {
            self.reply = Reply::Idle;
        }
        self.throttled = false;
        let count = votes.len() + 2;
        // When the window shrinks past the cursor, resume at the reply.
        // Taking the remainder can skip it on every window change.
        if self.next >= count {
            self.next = 0;
        }
        for _ in 0..count {
            let index = self.next;
            let message = match index {
                0 => match &self.reply {
                    Reply::Ready(message) => Some(message),
                    _ => None,
                },
                1 => request.filter(|_| self.request),
                _ => Some(votes[index - 2]),
            };
            if let Some(message) = message {
                if !send(message.clone()) {
                    self.throttled = true;
                    break;
                }
                match index {
                    0 => self.reply = Reply::Idle,
                    1 => self.request = false,
                    _ => {}
                }
            }
            self.next = (index + 1) % count;
        }
    }
}

/// Collects votes for checkpoints of the executed chain.
///
/// Each block commits to its parent. A certificate for a later block lets the driver
/// skip earlier checkpoints. The executor makes the block and proof durable before
/// [`Checkpoints`] publishes them together.
///
/// # Progress and repair
///
/// The [`window`](Config::window) starts at the first scheduled block the
/// committee can sign in the retained chain. Each durable match moves it past
/// that checkpoint. Validators retry votes until a certificate covers them.
/// Each retry selects the next validator for a repair request. The driver skips
/// itself and retries pending requests to other validators.
///
/// State sync can install a block without its proof. If validators then have
/// disjoint windows, a validator can ask its peers to vote for its first
/// checkpoint. A peer that retains the block can return its vote even when
/// the checkpoint lies above its own window. The driver queues validator replies
/// until the next retry and sends at most one per validator per retry. After a
/// refused send, the next retry starts at the same position if it still exists.
/// Otherwise it starts with the reply. A window change can move another vote
/// into that position.
///
/// Progress requires a quorum that reaches a common scheduled block and
/// continues to exchange votes and proofs. Use a separate channel per epoch.
/// Allow enough bandwidth for fresh votes, retries, requests and replies.
///
/// If a proof is ahead of the window, the driver tracks that checkpoint alongside the
/// window until execution reaches it. Keeping the first such proof lets a slow executor
/// catch up while peers continue to certify newer checkpoints. The driver drops a
/// proof if its block is unavailable below the installed state sync base.
///
/// # Divergence
///
/// While collecting votes, the driver halts the executor if more than `f` distinct
/// signers disagree with local execution, even across different digests. It checks
/// the sender of each vote against its signer. A conflicting certificate also halts
/// the executor for an active checkpoint, a match being written to storage or the
/// newest durable checkpoint.
///
/// For each active checkpoint the executor checks the evidence already verified
/// by the driver before it archives or delivers that block. Earlier blocks in the
/// interval may already have reached the consumer. For an active checkpoint,
/// the driver checks the evidence again before signing. For a request above the
/// window, the driver signs the retained digest only if the position still has
/// no slot and no durable checkpoint covers it. The driver reports later conflicts
/// asynchronously. A restart loses pending evidence. Peers retry active votes
/// and serve their newest durable proof.
pub struct CheckpointDriver<E, S, B, K, T>
where
    E: Spawner + CryptoRng + Clock,
    S: Scheme<B::Digest>,
    B: Block,
    K: Blocker<Name = S::Name>,
    T: Strategy,
{
    context: ContextCell<E>,
    checkpoints: Checkpoints<S, B>,
    scheme: S,
    blocker: K,
    strategy: T,
    window: NonZeroU64,
    retry_timeout: NonZeroDuration,
    epoch: Epoch,
    codec: <S::Certificate as Read>::Cfg,
    /// First checkpoint this committee may sign at or above the retained base.
    first: Height,
    /// The newest durable checkpoint and the encoded message that serves its certificate.
    latest: Option<(Item<B::Digest>, Bytes)>,
    /// The checkpoints votes and certificates are collected for: the window above `latest`, and
    /// `ahead`.
    slots: BTreeMap<Height, Slot<S, B::Digest>>,
    /// Outstanding requests for executed block digests.
    digests: Pool<'static, DigestReply<B::Digest>>,
    /// The checkpoint above the window that a certificate from a peer added to `slots`.
    ahead: Option<Height>,
    /// A validator can ask for one vote above our window while our bases differ.
    lookups: Pool<'static, (Participant, Height, Option<B::Digest>)>,
    peers: Vec<Peer>,
    /// Counts retries to change the validator a request goes to.
    turn: usize,
}

impl<E, S, B, K, T> CheckpointDriver<E, S, B, K, T>
where
    E: Spawner + CryptoRng + Clock,
    S: Scheme<B::Digest>,
    B: Block,
    K: Blocker<Name = S::Name>,
    T: Strategy,
{
    /// Creates the driver.
    pub fn new(context: E, config: Config<S, B, K, T>) -> Self {
        Self {
            context: ContextCell::new(context),
            epoch: config.checkpoints.epoch(),
            codec: config.scheme.certificate_codec_config(),
            checkpoints: config.checkpoints,
            peers: (0..config.scheme.participants().len())
                .map(|_| Peer::default())
                .collect(),
            scheme: config.scheme,
            blocker: config.blocker,
            strategy: config.strategy,
            window: config.window,
            retry_timeout: config.retry_timeout,
            first: Height::zero(),
            latest: None,
            slots: BTreeMap::new(),
            digests: Pool::default(),
            ahead: None,
            lookups: Pool::default(),
            turn: 0,
        }
    }

    /// Starts the driver on `network`, a channel of its own.
    pub fn start(
        mut self,
        network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(network))
    }

    async fn run(
        mut self,
        (mut sender, mut receiver): (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
    ) {
        // Subscribe first, so that no checkpoint published after the restore is missed.
        let mut published = self.checkpoints.subscribe_latest();
        let Ok(first) = self
            .checkpoints
            .restore(self.context.as_present_mut(), &self.scheme, &self.strategy)
            .await
        else {
            debug!("executor stopped before the checkpoint driver started");
            return;
        };
        self.first = first;
        if self.pin(&mut sender).await.is_err() {
            return;
        }
        let mut retry = pin!(self.context.sleep(self.retry_timeout.get()));
        select_loop! {
            self.context,
            on_stopped => {
                debug!("checkpoint driver stopped");
            },
            Some(_) = published.recv() else break => {
                if self.pin(&mut sender).await.is_err() {
                    break;
                }
            },
            Ok((position, digest)) = self.digests.next_completed() else break => {
                if self.executed(position, digest, &mut sender).is_err() {
                    break;
                }
            },
            // The timer comes before the network, so a backlog of messages cannot delay retries.
            _ = &mut retry => {
                self.retry(&mut sender);
                retry.set(self.context.sleep(self.retry_timeout.get()));
            },
            (peer, position, digest) = self.lookups.next_completed() => {
                self.answer(peer, position, digest);
            },
            Ok((peer, message)) = receiver.recv() else break => {
                if self.receive(peer, message, &mut sender).is_err() {
                    break;
                }
            },
        }
    }

    // A checkpoint can become durable while the driver waits for a block or digest.
    fn refresh_latest(&mut self) {
        let known = self.latest.as_ref().map(|(item, _)| item.height);
        if let Some(certificate) = self.checkpoints.latest_after(known) {
            self.latest = Some((
                certificate.item.clone(),
                Message::Proof(certificate).encode(),
            ));
        }
    }

    /// Moves the window above the newest durable checkpoint and asks the chain for the digests of
    /// the checkpoints that entered it.
    async fn pin(&mut self, sender: &mut impl Sender<Name = S::Name>) -> Result<(), Stopped> {
        let mut first = self.first.get();
        self.refresh_latest();
        if let Some((item, _)) = &self.latest {
            let through = item.height;

            // Recovery can publish several archived proofs before we poll their digests.
            // Check the evidence in every retiring slot. The executor has already reached
            // these heights, so each pending request will return a digest or close.
            while self
                .slots
                .range(..=through)
                .any(|(_, slot)| matches!(slot.proposal, Proposal::Pending))
            {
                let (position, digest) = self.digests.next_completed().await?;
                self.executed(position, digest, sender)?;
            }
            // A valid checkpoint maps to (index + 1) * interval - 1.
            first = first.max(through.get() + 1);
        }
        let last = first.saturating_add(self.window.get() - 1);
        self.slots = self.slots.split_off(&Height::new(first));
        if self.ahead.is_some_and(|ahead| ahead.get() <= last) {
            self.ahead = None;
        }
        for position in first..=last {
            let position = Height::new(position);
            if self.checkpoints.height(position).is_none() {
                break;
            }
            self.slots
                .entry(position)
                .or_insert_with(|| Slot::new(&self.checkpoints, position, &self.scheme));
        }
        self.subscribe();
        Ok(())
    }

    /// Request the digest of each new checkpoint.
    fn subscribe(&mut self) {
        for (&position, slot) in &mut self.slots {
            if !matches!(slot.proposal, Proposal::Unasked) {
                continue;
            }
            slot.proposal = Proposal::Pending;
            let digest = self.checkpoints.subscribe(position);
            self.digests
                .push(async move { Ok((position, digest.await.map_err(|_| Stopped)?)) });
        }
    }

    /// Sign the ready digests together. Wait only for the first reply so that
    /// an unexecuted block cannot delay the rest of the window.
    fn executed(
        &mut self,
        position: Height,
        digest: Option<B::Digest>,
        sender: &mut impl Sender<Name = S::Name>,
    ) -> Result<(), Stopped> {
        let mut work = Vec::new();
        let mut next = Some(Ok((position, digest)));
        while let Some(result) = next {
            let (position, digest) = result?;
            next = self.digests.next_completed().now_or_never();
            let Some(slot) = self.slots.get_mut(&position) else {
                continue;
            };
            let Some(digest) = digest else {
                if self.ahead == Some(position) {
                    self.slots.remove(&position);
                    self.ahead = None;
                } else {
                    slot.proposal = Proposal::Unasked;
                }
                continue;
            };
            debug_assert!(matches!(slot.proposal, Proposal::Pending));
            slot.proposal = Proposal::Ready;
            if let Some(aggregator) = slot.aggregator.take() {
                work.push((position, aggregator, digest));
            }
        }
        self.refresh_latest();
        let strategy = &self.strategy;
        let latest = self.latest.as_ref().map(|(item, _)| item.height);
        let epoch = self.epoch;
        let results = strategy.map_collect_vec(work, |(position, mut aggregator, digest)| {
            let covered = latest.is_some_and(|through| position <= through);
            let item = Item {
                epoch,
                height: position,
                digest,
            };
            let activity = resolve(&mut aggregator, item, covered, strategy);
            (position, (!covered).then_some(aggregator), activity)
        });
        // If the last retry hit a peer's quota, leave the next token for
        // that retry. Fresh votes could otherwise starve a pending proof.
        let recipients = if self.peers.iter().any(|peer| peer.throttled) {
            Recipients::Some(
                self.scheme
                    .participants()
                    .iter()
                    .zip(&self.peers)
                    .filter(|(_, peer)| !peer.throttled)
                    .map(|(name, _)| name.clone())
                    .collect(),
            )
        } else {
            Recipients::All
        };
        for (position, aggregator, activity) in results {
            let Some(aggregator) = aggregator else {
                self.report(position, activity)?;
                continue;
            };
            let slot = self
                .slots
                .get_mut(&position)
                .expect("the slot is still active");
            if let Some(ack) = aggregator.own() {
                let vote = Message::Ack(ack.clone()).encode();
                sender.send(recipients.clone(), vote.clone(), false);
                slot.vote = Some(vote);
            }
            slot.aggregator = Some(aggregator);
            self.report(position, activity)?;
        }
        Ok(())
    }

    /// Retries missing digests, pending requests, replies and votes.
    /// Selects one roster entry for a new request.
    fn retry(&mut self, sender: &mut impl Sender<Name = S::Name>) {
        self.subscribe();
        self.turn = self.turn.wrapping_add(1);
        let participants = self.scheme.participants();
        let request = self
            .slots
            .keys()
            .next()
            .map(|&first| Message::<S, B::Digest>::Request(first).encode());
        if let Some(index) = self.turn.checked_rem(participants.len()) {
            self.peers[index].request = true;
        }
        let votes: Vec<_> = self
            .slots
            .values()
            .filter_map(|slot| slot.vote.as_ref())
            .collect();
        for (index, peer) in self.peers.iter_mut().enumerate() {
            if self.scheme.me().map(|me| me.index()) == Some(Participant::from_usize(index)) {
                continue;
            }
            peer.retry(request.as_ref(), &votes, |message| {
                !sender
                    .send(Recipients::One(participants[index].clone()), message, false)
                    .is_empty()
            });
        }
    }

    /// A validator that installed a later base without its proof may have no
    /// checkpoint in common with our window. Help it certify its first block.
    fn request(
        &mut self,
        peer: S::Name,
        position: Height,
        sender: &mut impl Sender<Name = S::Name>,
    ) {
        let signer = self.scheme.participants().index(&peer);
        if let Some((latest, proof)) = &self.latest
            && latest.height >= position
        {
            if let Some(index) = signer {
                let reply = &mut self.peers[usize::from(index)].reply;
                if !matches!(reply, Reply::Reading) {
                    *reply = Reply::Ready(proof.clone());
                }
            } else {
                sender.send(Recipients::One(peer), proof.clone(), false);
            }
            return;
        }
        let Some(index) = signer else { return };
        let state = &mut self.peers[usize::from(index)];
        if position < self.first
            || self.slots.contains_key(&position)
            || !matches!(state.reply, Reply::Idle)
            || self.scheme.me().and_then(|me| me.signer()).is_none()
        {
            return;
        }
        let Some(height) = self.checkpoints.height(position) else {
            return;
        };
        state.reply = Reply::Reading;
        let chain = self.checkpoints.chain.clone();
        self.lookups.push(async move {
            let digest = chain.block_at(height).await.map(|block| block.digest());
            (index, position, digest)
        });
    }

    /// Leave active checkpoints to their aggregator, which checks for dissent
    /// before signing. A newer certificate can supersede the read in flight.
    fn answer(&mut self, peer: Participant, position: Height, digest: Option<B::Digest>) {
        self.refresh_latest();
        let reply = &mut self.peers[usize::from(peer)].reply;
        if !matches!(reply, Reply::Reading) {
            return;
        }
        *reply = Reply::Unavailable;
        if self.slots.contains_key(&position) {
            return;
        }
        if let Some((latest, proof)) = &self.latest
            && latest.height >= position
        {
            *reply = Reply::Ready(proof.clone());
        } else if let Some(digest) = digest {
            let item = Item {
                epoch: self.epoch,
                height: position,
                digest,
            };
            if let Some(ack) = Ack::sign(&self.scheme, item) {
                *reply = Reply::Ready(Message::Ack(ack).encode());
            }
        }
    }

    /// Handles a message from `peer`.
    fn receive(
        &mut self,
        peer: S::Name,
        message: IoBuf,
        sender: &mut impl Sender<Name = S::Name>,
    ) -> Result<(), Stopped> {
        match Message::<S, B::Digest>::decode_cfg(message, &self.codec) {
            Ok(Message::Ack(ack)) => self.ack(peer, ack),
            Ok(Message::Request(first)) => {
                self.request(peer, first, sender);
                Ok(())
            }
            Ok(Message::Proof(certificate)) => self.proof(peer, certificate),
            Err(err) => {
                commonware_p2p::block!(self.blocker, peer, ?err, "invalid checkpoint message");
                Ok(())
            }
        }
    }

    /// Counts the vote of `peer`, or answers it with the newest durable certificate if that
    /// certificate covers the vote's checkpoint.
    fn ack(&mut self, peer: S::Name, ack: Ack<S, B::Digest>) -> Result<(), Stopped> {
        if ack.item.epoch != self.epoch {
            return Ok(());
        }
        let signer = ack.attestation.signer;
        if self.scheme.participants().index(&peer) != Some(signer) {
            commonware_p2p::block!(self.blocker, peer, "checkpoint vote of another signer");
            return Ok(());
        }
        let position = ack.item.height;
        if let Some((latest, proof)) = &self.latest
            && position <= latest.height
        {
            // The peer sends every vote of its window again until it has a certificate, so one
            // answer per retry is enough.
            let state = &mut self.peers[usize::from(signer)];
            if matches!(state.reply, Reply::Idle) {
                state.reply = Reply::Ready(proof.clone());
            }
            return Ok(());
        }
        let Some(aggregator) = self
            .slots
            .get_mut(&position)
            .and_then(|slot| slot.aggregator.as_mut())
        else {
            return Ok(());
        };
        match aggregator.ack(self.context.as_present_mut(), &peer, ack, &self.strategy) {
            Ok((activity, invalid)) => {
                for index in invalid {
                    let offender = self.scheme.participants()[usize::from(index)].clone();
                    commonware_p2p::block!(self.blocker, offender, "invalid checkpoint vote");
                }
                self.report(position, activity)
            }
            Err(err) => {
                commonware_p2p::block!(self.blocker, peer, ?err, "invalid checkpoint vote");
                Ok(())
            }
        }
    }

    /// Checks a certificate from `peer` against what this node knows of its checkpoint.
    fn proof(
        &mut self,
        peer: S::Name,
        certificate: Certificate<S, B::Digest>,
    ) -> Result<(), Stopped> {
        if certificate.item.epoch != self.epoch {
            return Ok(());
        }
        let position = certificate.item.height;

        // Once a certificate matched the executed block, whether the match is durable or not, a
        // certificate for another block contradicts the executed chain. Below the newest durable
        // checkpoint, the executed block is not at hand.
        let matched = match &self.latest {
            Some((latest, _)) if position < latest.height => return Ok(()),
            Some((latest, _)) if position == latest.height => Some(latest),
            _ => self
                .slots
                .get(&position)
                .and_then(|slot| slot.certified.as_ref()),
        };
        if let Some(matched) = matched {
            if certificate.item == *matched {
                return Ok(());
            }
            let diverged = Activity::Diverged(matched.clone());
            if !certificate.verify(self.context.as_present_mut(), &self.scheme, &self.strategy) {
                commonware_p2p::block!(self.blocker, peer, "invalid checkpoint proof");
                return Ok(());
            }
            return self.report(position, Some(diverged));
        }

        // A certificate above the window adds its checkpoint only while no other one did. A
        // newer one would otherwise replace it each time the peers certify, and a lagging
        // executor would never reach the checkpoint it waits for.
        let collected = self.slots.contains_key(&position);
        if !collected
            && (position < self.first
                || self.ahead.is_some()
                || self.checkpoints.height(position).is_none())
        {
            return Ok(());
        }
        let slot = self
            .slots
            .entry(position)
            .or_insert_with(|| Slot::new(&self.checkpoints, position, &self.scheme));
        let Some(aggregator) = slot.aggregator.as_mut() else {
            return Ok(());
        };

        // The aggregator holds the certificate until the block is executed.
        match aggregator.certificate(self.context.as_present_mut(), certificate, &self.strategy) {
            Ok(activity) => {
                if !collected {
                    self.ahead = Some(position);
                    self.subscribe();
                }
                self.report(position, activity)
            }
            Err(err) => {
                if !collected {
                    self.slots.remove(&position);
                }
                commonware_p2p::block!(self.blocker, peer, ?err, "invalid checkpoint proof");
                Ok(())
            }
        }
    }

    /// Reports the outcome of the checkpoint at `position`, if any, and stops collecting for it.
    fn report(
        &mut self,
        position: Height,
        activity: Option<Activity<S, B::Digest>>,
    ) -> Result<(), Stopped> {
        let Some(activity) = activity else {
            return Ok(());
        };
        let Activity::Certified(certificate) = &activity else {
            // Stop retrying votes as soon as we tell the executor to halt.
            let _ = self.checkpoints.report(activity);
            return Err(Stopped);
        };
        if let Some(slot) = self.slots.get_mut(&position) {
            slot.aggregator = None;
            slot.certified = Some(certificate.item.clone());
        }
        if self.checkpoints.report(activity).accepted() {
            Ok(())
        } else {
            Err(Stopped)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::{
        Mailbox,
        mailbox::{Message as Request, Subscriber},
    };
    use commonware_actor::mailbox as actor_mailbox;
    use commonware_consensus::{Heightable, aggregation::scheme::ed25519};
    use commonware_cryptography::{
        Digested, Digestible, Hasher as _, Sha256, Signer as _,
        certificate::mocks::Fixture,
        ed25519::{PrivateKey, PublicKey},
        sha256,
    };
    use commonware_macros::select;
    use commonware_p2p::simulated::{self, Link, Network, Oracle};
    use commonware_parallel::Sequential;
    use commonware_runtime::{Quota, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{
        NZDuration, NZU64, NZUsize, channel::ring, non_empty, probability, sync::Mutex,
    };
    use std::{
        num::NonZeroU32,
        ops::{Range, RangeInclusive},
        sync::Arc,
        time::Duration,
    };

    const CHANNEL: u64 = 0;
    const QUOTA: Quota = Quota::per_second(NonZeroU32::MAX);
    const LINK: Link = Link {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(1),
        success_rate: probability!(1.0),
    };
    const NAMESPACE: &[u8] = b"_COMMONWARE_GLUE_EXECUTOR_DRIVER_TEST";

    /// Blocks per checkpoint: checkpoint `k` certifies the block at height `2k + 1`.
    const INTERVAL: u64 = 2;
    const WINDOW: u64 = 2;

    /// The last block a chain executes, which checkpoint 3 certifies.
    const TIP: u64 = 7;
    const NEWEST: Height = Height::new(3);

    type TestScheme = ed25519::Scheme<PublicKey>;
    type TestDriver = CheckpointDriver<
        deterministic::Context,
        TestScheme,
        Executed,
        simulated::Control<PublicKey, deterministic::Context>,
        Sequential,
    >;
    type Advance = (u64, Vec<Certificate<TestScheme, sha256::Digest>>);
    type TestOracle = Oracle<PublicKey, deterministic::Context>;

    /// An executed block. Chains of different forks disagree on every block.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Executed {
        height: Height,
        fork: u8,
    }

    impl Write for Executed {
        fn write(&self, buf: &mut impl BufMut) {
            self.height.write(buf);
            self.fork.write(buf);
        }
    }

    impl EncodeSize for Executed {
        fn encode_size(&self) -> usize {
            self.height.encode_size() + self.fork.encode_size()
        }
    }

    impl Digestible for Executed {
        type Digest = sha256::Digest;

        fn digest(&self) -> sha256::Digest {
            Sha256::hash(&[&self.encode()])
        }
    }

    impl Heightable for Executed {
        fn height(&self) -> Height {
            self.height
        }
    }

    impl Block for Executed {
        fn parent(&self) -> sha256::Digest {
            Sha256::hash(&[])
        }
    }

    /// One node: an executed chain and the checkpoint driver over it.
    struct Node {
        checkpoints: Checkpoints<TestScheme, Executed>,
        /// The heights the chain was told diverged, or was sent a certificate for another block.
        diverged: Arc<Mutex<Vec<Height>>>,
        /// Executes the chain up to the height sent.
        tip: ring::Sender<Advance>,
        _chain: Handle<()>,
        driver: Handle<()>,
    }

    impl Node {
        /// Starts a node that retains the executed blocks in `retained` on `fork` and makes
        /// a certificate of a retained block durable at once.
        async fn start(
            context: deterministic::Context,
            oracle: &TestOracle,
            public_key: PublicKey,
            scheme: TestScheme,
            fork: u8,
            retained: RangeInclusive<u64>,
            quota: Quota,
        ) -> Self {
            let first = *retained.start();
            let mut tip = *retained.end();
            let (sender, mut requests) = actor_mailbox::new(context.child("mailbox"), NZUsize!(64));
            let checkpoints = Checkpoints::new(
                Mailbox::new(sender, NZUsize!(1), Epoch::zero()),
                NZU64!(INTERVAL),
            );
            let diverged = Arc::new(Mutex::new(Vec::new()));
            let (tip_sender, mut tips) = ring::channel::<Advance>(NZUsize!(1));
            let chain = context.child("chain").spawn({
                let diverged = diverged.clone();
                move |_| async move {
                    let block = |height: Height| {
                        let block = Executed { height, fork };
                        let digest = block.digest();
                        Digested::precomputed(block, digest)
                    };
                    let mut recover = None;
                    let mut waiting: Vec<(Height, Subscriber<Executed>)> = Vec::new();
                    loop {
                        select! {
                            request = requests.recv() => match request {
                                Some(Request::Restore(request)) => {
                                    recover = Some(request.recover);
                                    let _ = request.response.send(Height::new(first));
                                }
                                Some(Request::Block { height, response }) => {
                                    let value = (first..=tip)
                                        .contains(&height.get())
                                        .then(|| block(height));
                                    let _ = response.send(value);
                                }
                                Some(Request::Subscribe { height, subscriber }) => {
                                    waiting.push((height, subscriber));
                                }
                                Some(Request::Certified {
                                    height,
                                    certificate,
                                }) if (first..=tip).contains(&height.get()) => {
                                    if certificate.digest == block(height).digest() {
                                        (certificate.publish)(&block(height));
                                    } else {
                                        diverged.lock().push(height);
                                    }
                                }
                                Some(Request::Diverged { height }) => diverged.lock().push(height),
                                Some(_) => {}
                                None => break,
                            },
                            executed = tips.recv() => match executed {
                                Some((executed, proofs)) => {
                                    tip = executed;
                                    for proof in proofs {
                                        let height = (proof.item.height.get() + 1) * INTERVAL - 1;
                                        recover.as_mut().unwrap()(&block(Height::new(height)), proof.encode());
                                    }
                                },
                                None => break,
                            },
                        }
                        let (executed, rest): (Vec<_>, Vec<_>) = waiting
                            .into_iter()
                            .partition(|(height, _)| height.get() <= tip);
                        waiting = rest;
                        for (height, subscriber) in executed {
                            // Deliver the digest directly to exercise the driver's own recheck.
                            let digest = (height.get() >= first).then(|| block(height).digest());
                            let _ = subscriber.send(digest);
                        }
                    }
                }
            });
            let control = oracle.control(public_key);
            let network = control.register(CHANNEL, quota).await.unwrap();
            let driver = CheckpointDriver::new(
                context.child("driver"),
                Config {
                    checkpoints: checkpoints.clone(),
                    scheme,
                    blocker: control,
                    strategy: Sequential,
                    window: NZU64!(WINDOW),
                    retry_timeout: NZDuration!(Duration::from_millis(100)),
                },
            )
            .start(network);
            Self {
                checkpoints,
                diverged,
                tip: tip_sender,
                _chain: chain,
                driver,
            }
        }

        /// Returns the newest durable checkpoint.
        fn latest(&self) -> Option<Height> {
            self.checkpoints
                .latest()
                .map(|certificate| certificate.item.height)
        }
    }

    /// Four validators and an outsider on one network without links.
    struct Validators {
        fixture: Fixture<TestScheme>,
        outsider: PublicKey,
        oracle: TestOracle,
    }

    impl Validators {
        async fn new(context: &mut deterministic::Context) -> Self {
            let fixture = ed25519::fixture(context, NAMESPACE, 4);
            let outsider = PrivateKey::from_seed(u64::MAX).public_key();
            let peers: Vec<_> = fixture
                .participants
                .iter()
                .cloned()
                .chain([outsider.clone()])
                .collect();
            let (network, oracle) = Network::new_with_peers(
                context.child("network"),
                simulated::Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(peers.len()),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
                peers,
            )
            .await;
            network.start();
            Self {
                fixture,
                outsider,
                oracle,
            }
        }

        fn driver(
            &self,
            context: &deterministic::Context,
            control: simulated::Control<PublicKey, deterministic::Context>,
        ) -> (TestDriver, actor_mailbox::Receiver<Request<Executed>>) {
            let (mailbox, requests) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let driver = CheckpointDriver::new(
                context.child("driver"),
                Config {
                    checkpoints: Checkpoints::new(
                        Mailbox::new(mailbox, NZUsize!(1), Epoch::zero()),
                        NZU64!(INTERVAL),
                    ),
                    scheme: self.fixture.schemes[0].clone(),
                    blocker: control,
                    strategy: Sequential,
                    window: NZU64!(WINDOW),
                    retry_timeout: NZDuration!(Duration::from_millis(100)),
                },
            );
            (driver, requests)
        }

        /// Returns every validator's vote for the checkpoint at `position` of fork 0.
        fn votes(&self, position: u64) -> Vec<Ack<TestScheme, sha256::Digest>> {
            let item = Item {
                epoch: Epoch::zero(),
                height: Height::new(position),
                digest: Executed {
                    height: Height::new((position + 1) * INTERVAL - 1),
                    fork: 0,
                }
                .digest(),
            };
            self.fixture
                .schemes
                .iter()
                .filter_map(|scheme| Ack::sign(scheme, item.clone()))
                .collect()
        }

        /// Returns the certificate of the checkpoint at `position` of fork 0.
        fn certificate(&self, position: u64) -> Certificate<TestScheme, sha256::Digest> {
            let votes = self.votes(position);
            Certificate::from_acks(
                &self.fixture.schemes[0],
                non_empty![@votes.iter()],
                &Sequential,
            )
            .unwrap()
        }

        /// Links `peer` with every validator in `validators`, in both directions.
        async fn link(&self, peer: &PublicKey, validators: Range<usize>) {
            for other in &self.fixture.participants[validators] {
                if other == peer {
                    continue;
                }
                for (from, to) in [(peer, other), (other, peer)] {
                    self.oracle
                        .add_link(from.clone(), to.clone(), LINK)
                        .await
                        .unwrap();
                }
            }
        }

        /// Starts the validators in `validators` on the chain of `fork`, linked with each other.
        async fn start(
            &self,
            context: &deterministic::Context,
            validators: Range<usize>,
            fork: u8,
        ) -> Vec<Node> {
            let mut nodes = Vec::new();
            for index in validators.clone() {
                let public_key = self.fixture.participants[index].clone();
                self.link(&public_key, index + 1..validators.end).await;
                nodes.push(
                    Node::start(
                        context.child("validator").with_attribute("index", index),
                        &self.oracle,
                        public_key,
                        self.fixture.schemes[index].clone(),
                        fork,
                        0..=TIP,
                        QUOTA,
                    )
                    .await,
                );
            }
            nodes
        }
    }

    /// Waits until the newest durable checkpoint of every node in `nodes` is [`NEWEST`].
    async fn certified(context: &deterministic::Context, nodes: &[Node]) {
        while nodes.iter().any(|node| node.latest() != Some(NEWEST)) {
            context.sleep(Duration::from_millis(50)).await;
        }
    }

    #[test]
    fn certifies_the_newest_checkpoint_window_by_window() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let nodes = validators.start(&context, 0..4, 0).await;

            // The newest checkpoint is two windows above the first one.
            certified(&context, &nodes).await;
            for node in &nodes {
                assert!(node.diverged.lock().is_empty());
            }
        });
    }

    #[test]
    fn retry_resumes_at_the_first_refused_message() {
        // The fourth vote was refused. Only two votes remain on the next retry.
        let mut peer = Peer::default();
        let old = Bytes::from_static(b"old");
        let mut sent = 0;
        peer.retry(None, &[&old; 4], |_| {
            sent += 1;
            sent <= 3
        });
        assert!(peer.throttled);
        let proof = Bytes::from_static(b"proof");
        peer.reply = Reply::Ready(proof.clone());
        peer.request = true;
        let request = Bytes::from_static(b"request");
        let vote = Bytes::from_static(b"vote");
        let mut delivered = Vec::new();
        let later = Bytes::from_static(b"later");
        for allowance in [0, 1, 1, 1, 1, 2] {
            let mut tokens = allowance;
            peer.retry(Some(&request), &[&vote, &later], |message| {
                if tokens == 0 {
                    return false;
                }
                tokens -= 1;
                delivered.push(message);
                true
            });
            assert_eq!(peer.throttled, allowance < 2);
        }
        assert_eq!(
            delivered,
            [proof, request, vote.clone(), later.clone(), vote, later]
        );
    }

    #[test]
    fn a_forged_proof_cannot_reserve_the_ahead_slot() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let peers = &validators.fixture.participants;
            let control = validators.oracle.control(peers[0].clone());
            let (mut driver, mut requests) = validators.driver(&context, control);
            let mut proof = validators.certificate(NEWEST.get());
            proof.item.epoch = Epoch::new(1);
            driver.proof(peers[1].clone(), proof.clone()).unwrap();
            assert!(validators.oracle.blocked().await.unwrap().is_empty());
            assert!(driver.slots.is_empty());

            proof.item.epoch = Epoch::zero();
            proof.item.digest = validators.certificate(0).item.digest;
            driver.proof(peers[1].clone(), proof).unwrap();
            assert_eq!(validators.oracle.blocked().await.unwrap(), [(peers[0].clone(), peers[1].clone())]);
            assert!(driver.ahead.is_none());
            assert!(driver.slots.is_empty());
            assert!(requests.try_recv().is_err());

            // The executor can finish storage before it reads the queued subscription.
            let height = Height::new(TIP);
            let other = Executed { height, fork: 1 }.digest();
            assert!(!driver.checkpoints.chain.conflicts(height, other));
            let valid = validators.certificate(NEWEST.get());
            driver.proof(peers[2].clone(), valid).unwrap();
            assert!(driver.checkpoints.chain.conflicts(height, other));
            assert_eq!(driver.ahead, Some(NEWEST));
            assert!(matches!(requests.try_recv(), Ok(Request::Subscribe { height, .. }) if height == Height::new(TIP)));
        });
    }

    #[test]
    fn early_votes_bind_the_sender_and_signature_to_the_current_epoch() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let peers = &validators.fixture.participants;
            let control = validators.oracle.control(peers[0].clone());
            let (mut driver, _requests) = validators.driver(&context, control);
            let position = Height::zero();
            driver.slots.insert(
                position,
                Slot::new(&driver.checkpoints, position, &driver.scheme),
            );
            let votes = validators.votes(0);
            let mut stale = votes[1].clone();
            stale.item.epoch = Epoch::new(1);
            // Ignore another epoch before interpreting its signer against this roster.
            driver.ack(peers[2].clone(), stale).unwrap();
            assert!(validators.oracle.blocked().await.unwrap().is_empty());

            driver.ack(peers[2].clone(), votes[1].clone()).unwrap();
            let mut forged = votes[3].clone();
            forged.item.digest = validators.certificate(1).item.digest;
            driver.ack(peers[3].clone(), forged).unwrap();
            let blocked = validators.oracle.blocked().await.unwrap();
            assert_eq!(blocked.len(), 2);
            for index in [2, 3] {
                assert!(blocked.contains(&(peers[0].clone(), peers[index].clone())));
            }
            driver.ack(peers[1].clone(), votes[1].clone()).unwrap();
            assert_eq!(validators.oracle.blocked().await.unwrap(), blocked);
        });
    }

    #[test]
    fn the_last_window_stops_before_the_checkpoint_height_overflows() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let control = validators.oracle.control(validators.fixture.participants[0].clone());
            let (mut sender, _receiver) = control.register(CHANNEL, QUOTA).await.unwrap();
            let (mut driver, mut requests) = validators.driver(&context, control);
            let last = Height::new(u64::MAX / INTERVAL - 1);
            driver.first = last;
            driver.pin(&mut sender).await.unwrap();
            assert_eq!(driver.slots.keys().copied().collect::<Vec<_>>(), vec![last]);
            assert!(matches!(requests.try_recv(), Ok(Request::Subscribe { height, .. }) if height == Height::new(u64::MAX - 2)));
            assert!(requests.try_recv().is_err());
        });
    }

    #[test]
    fn the_driver_stops_if_the_restore_reply_is_dropped() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let control = validators
                .oracle
                .control(validators.fixture.participants[0].clone());
            let channel = control.register(CHANNEL, QUOTA).await.unwrap();
            let (driver, mut requests) = validators.driver(&context, control);
            let task = driver.start(channel);
            assert!(matches!(requests.recv().await, Some(Request::Restore(_))));
            task.await.unwrap();
            assert!(requests.recv().await.is_none());
        });
    }

    #[test]
    fn missing_digests_retry_the_window_and_release_the_ahead_slot() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let participants = &validators.fixture.participants;
            let control = validators.oracle.control(participants[0].clone());
            let (mut sender, _receiver) = control.register(CHANNEL, QUOTA).await.unwrap();
            let (mut driver, mut requests) = validators.driver(&context, control);
            driver.window = NZU64!(1);
            driver.pin(&mut sender).await.unwrap();
            driver
                .proof(
                    participants[1].clone(),
                    validators.certificate(NEWEST.get()),
                )
                .unwrap();
            assert_eq!(driver.ahead, Some(NEWEST));

            while let Ok(Request::Subscribe { subscriber, .. }) = requests.try_recv() {
                subscriber.send(None).unwrap();
            }
            let (position, digest) = driver.digests.next_completed().await.unwrap();
            driver.executed(position, digest, &mut sender).unwrap();
            assert_eq!(driver.ahead, None);
            assert!(!driver.slots.contains_key(&NEWEST));

            driver.retry(&mut sender);
            assert!(matches!(
                requests.try_recv(),
                Ok(Request::Subscribe { height, .. }) if height == Height::new(1)
            ));
            assert!(requests.try_recv().is_err());
        });
    }

    #[test]
    fn a_durable_proof_overtakes_a_lookup_and_part_of_a_digest_batch() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let participants = &validators.fixture.participants;
            let control = validators.oracle.control(participants[0].clone());
            let (mut sender, _receiver) = control.register(CHANNEL, QUOTA).await.unwrap();
            let (mut driver, mut requests) = validators.driver(&context, control);
            validators.link(&participants[1], 0..1).await;
            let (_peer, mut receiver) = validators
                .oracle
                .control(participants[1].clone())
                .register(CHANNEL, QUOTA)
                .await
                .unwrap();
            let covered = Height::new(1);
            let fresh = Height::new(2);
            for position in [covered, fresh] {
                let mut slot = Slot::new(&driver.checkpoints, position, &driver.scheme);
                slot.proposal = Proposal::Pending;
                driver.slots.insert(position, slot);
            }

            // The local vote would complete a quorum for the covered checkpoint.
            let votes = validators.votes(covered.get());
            for index in 1..=2 {
                driver
                    .ack(participants[index].clone(), votes[index].clone())
                    .unwrap();
            }
            // The covered path must leave both votes in the early collector.
            let collector = driver
                .slots
                .get_mut(&covered)
                .unwrap()
                .aggregator
                .as_mut()
                .unwrap();
            let item = votes[0].item.clone();
            assert!(resolve(collector, item, true, &Sequential).is_none());
            assert!(collector.own().is_none());
            assert!(collector.guard()(validators.votes(0)[0].item.digest));

            driver.peers[1].reply = Reply::Reading;
            let certificate = validators.certificate(0);
            let proof = Message::Proof(certificate.clone()).encode();
            driver.checkpoints.report(Activity::Certified(certificate));
            let Some(Request::Certified {
                height,
                certificate,
            }) = requests.recv().await
            else {
                panic!("expected the lookup checkpoint");
            };
            let block = Executed { height, fork: 0 };
            let digest = block.digest();
            (certificate.publish)(&Digested::precomputed(block, digest));

            // The proof now covers the pending lookup outside the window.
            driver.request(participants[1].clone(), covered, &mut sender);
            assert!(matches!(driver.peers[1].reply, Reply::Reading));
            let digest = validators.votes(0)[0].item.digest;
            driver.answer(Participant::from_usize(1), Height::zero(), Some(digest));
            assert!(matches!(&driver.peers[1].reply, Reply::Ready(reply) if reply == &proof));

            // A second publication overtakes the digest batch before the driver polls the tip.
            driver
                .checkpoints
                .report(Activity::Certified(validators.certificate(covered.get())));
            let Some(Request::Certified {
                height,
                certificate,
            }) = requests.recv().await
            else {
                panic!("expected the checkpoint covering the pending digest");
            };
            let block = Executed { height, fork: 0 };
            let digest = block.digest();
            (certificate.publish)(&Digested::precomputed(block, digest));

            let vote = validators.votes(fresh.get()).remove(0);
            let digest = vote.item.digest;
            driver
                .digests
                .push(async move { Ok((fresh, Some(digest))) });
            driver
                .executed(covered, Some(votes[0].item.digest), &mut sender)
                .unwrap();
            assert!(driver.slots[&covered].vote.is_none());
            assert!(requests.try_recv().is_err());
            assert!(driver.slots[&fresh].aggregator.is_some());
            let expected = Message::Ack(vote).encode();
            assert_eq!(receiver.recv().await.unwrap().1, expected[..]);
        });
    }

    #[test]
    fn a_missing_block_can_be_requested_again_after_a_retry() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let participants = &validators.fixture.participants;
            let control = validators.oracle.control(participants[0].clone());
            let (mut sender, _receiver) = control.register(CHANNEL, QUOTA).await.unwrap();
            let (mut driver, mut requests) = validators.driver(&context, control);
            let older = validators.certificate(0);
            driver.latest = Some((older.item.clone(), Message::Proof(older).encode()));

            for available in [false, true] {
                driver.request(participants[1].clone(), NEWEST, &mut sender);
                assert!(driver.lookups.next_completed().now_or_never().is_none());
                let Some(Request::Block { height, response }) = requests.recv().await else {
                    panic!("expected a block lookup");
                };
                assert_eq!(height, Height::new(TIP));
                let block = Executed { height, fork: 0 };
                let digest = block.digest();
                response
                    .send(available.then(|| Digested::precomputed(block, digest)))
                    .unwrap();
                let (peer, position, local) = driver.lookups.next_completed().await;
                driver.answer(peer, position, local);
                if !available {
                    assert!(matches!(driver.peers[1].reply, Reply::Unavailable));
                    driver.request(participants[1].clone(), NEWEST, &mut sender);
                    assert!(driver.lookups.is_empty());
                    driver.retry(&mut sender);
                }
            }
            let expected = Message::Ack(validators.votes(NEWEST.get()).remove(0)).encode();
            assert!(matches!(&driver.peers[1].reply, Reply::Ready(reply) if reply == &expected));
        });
    }

    #[test]
    fn a_proof_received_during_a_lookup_prevents_a_conflicting_vote() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let participants = &validators.fixture.participants;
            let control = validators.oracle.control(participants[0].clone());
            let (mut sender, _receiver) = control.register(CHANNEL, QUOTA).await.unwrap();
            let (mut driver, mut requests) = validators.driver(&context, control);
            // Only validators can request a vote for a retained, scheduled block.
            driver.first = NEWEST;
            driver.request(validators.outsider.clone(), NEWEST, &mut sender);
            driver.request(participants[1].clone(), Height::zero(), &mut sender);
            driver.request(participants[1].clone(), Height::new(u64::MAX), &mut sender);
            assert!(driver.lookups.is_empty());
            assert!(matches!(driver.peers[1].reply, Reply::Idle));
            driver
                .proof(participants[2].clone(), validators.certificate(0))
                .unwrap();
            assert!(driver.ahead.is_none());

            driver.request(participants[1].clone(), NEWEST, &mut sender);
            assert!(driver.lookups.next_completed().now_or_never().is_none());
            let Some(Request::Block { height, response }) = requests.recv().await else {
                panic!("expected a block lookup");
            };
            assert_eq!(height, Height::new(TIP));
            driver
                .proof(
                    participants[2].clone(),
                    validators.certificate(NEWEST.get()),
                )
                .unwrap();

            let conflicting = Executed { height, fork: 1 };
            let digest = conflicting.digest();
            response
                .send(Some(Digested::precomputed(conflicting, digest)))
                .unwrap();
            let (peer, position, local) = driver.lookups.next_completed().await;
            driver.answer(peer, position, local);
            assert!(!matches!(
                driver.peers[usize::from(peer)].reply,
                Reply::Ready(_)
            ));

            let Some(Request::Subscribe { subscriber, .. }) = requests.recv().await else {
                panic!("expected the certificate to register a check");
            };
            assert!(driver.checkpoints.chain.conflicts(height, digest));
            subscriber.send(Some(digest)).unwrap();
            let (position, local) = driver.digests.next_completed().await.unwrap();
            assert!(driver.executed(position, local, &mut sender).is_err());
            let report = requests.recv().await;
            assert!(matches!(report, Some(Request::Diverged { height: h }) if h == height));
        });
    }

    #[test]
    fn certifies_with_disjoint_windows_and_no_prior_certificate() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let quota = Quota::with_period(Duration::from_millis(350)).unwrap();
            let mut nodes = Vec::new();

            // The first two validators collect checkpoints 0 and 1. The third collects 3
            // and 4, and the fourth is silent.
            for (index, retained) in [0..=TIP, 0..=3, TIP..=TIP].into_iter().enumerate() {
                let public_key = validators.fixture.participants[index].clone();
                validators.link(&public_key, index + 1..3).await;
                nodes.push(
                    Node::start(
                        context.child("validator").with_attribute("index", index),
                        &validators.oracle,
                        public_key,
                        validators.fixture.schemes[index].clone(),
                        0,
                        retained,
                        quota,
                    )
                    .await,
                );
            }

            // Let the third validator retry while the second lacks the block for checkpoint 3.
            context.sleep(Duration::from_secs(2)).await;
            assert!(nodes.iter().all(|node| node.latest().is_none()));

            // Once the second executes the block, both lower validators can answer requests
            // for checkpoint 3 with their votes.
            assert!(nodes[1].tip.send_lossy((TIP, Vec::new())));
            certified(&context, &nodes).await;
            for node in &nodes {
                assert!(node.diverged.lock().is_empty());
            }
        });
    }

    #[test]
    fn repairs_a_validator_whose_peers_moved_past_its_window() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;

            // The last validator reaches nobody while a quorum certifies every checkpoint, so it
            // receives none of the votes.
            let quorum = validators.start(&context, 0..3, 0).await;
            let late = validators.start(&context, 3..4, 0).await;
            certified(&context, &quorum).await;
            assert_eq!(late[0].latest(), None);

            // Its peers no longer collect the checkpoints it votes for. They answer its votes
            // with the newest certificate, which is above its window.
            validators
                .link(&validators.fixture.participants[3], 0..3)
                .await;
            certified(&context, &late).await;
            assert!(late[0].diverged.lock().is_empty());
        });
    }

    #[test]
    fn reaches_the_first_certificate_above_the_window_while_peers_certify_more() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let Fixture {
                participants,
                schemes,
                ..
            } = &validators.fixture;

            // A validator that executed nothing receives the certificates its peers form, each
            // above its window and above the one before.
            let lagging = Node::start(
                context.child("lagging"),
                &validators.oracle,
                participants[0].clone(),
                schemes[0].clone(),
                0,
                0..=0,
                QUOTA,
            )
            .await;
            validators.link(&validators.outsider, 0..1).await;
            let (mut sender, _receiver) = validators
                .oracle
                .control(validators.outsider.clone())
                .register(CHANNEL, QUOTA)
                .await
                .unwrap();
            for position in [2, 3] {
                sender.send(
                    Recipients::One(participants[0].clone()),
                    Message::Proof(validators.certificate(position)).encode(),
                    false,
                );
                context.sleep(Duration::from_millis(100)).await;
            }

            // Its executor reaches the block of the first certificate, but not of the second.
            assert!(lagging.tip.send_lossy((5, Vec::new())));
            while lagging.latest() != Some(Height::new(2)) {
                context.sleep(Duration::from_millis(50)).await;
            }
        });
    }

    #[test]
    fn recovery_checks_dissent_before_retiring_skipped_checkpoints() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let peer = validators.fixture.participants[0].clone();
            let node = Node::start(
                context.child("lagging"),
                &validators.oracle,
                peer.clone(),
                validators.fixture.schemes[0].clone(),
                0,
                0..=0,
                QUOTA,
            )
            .await;
            // Two peers on another fork vote before this node executes checkpoint zero.
            validators.link(&peer, 1..3).await;
            let _peers = validators.start(&context, 1..3, 1).await;
            context.sleep(Duration::from_millis(200)).await;

            // The executor recovers both checkpoints before the driver polls either digest.
            let proofs = vec![validators.certificate(0), validators.certificate(1)];
            assert!(node.tip.send_lossy((3, proofs)));
            while !node.diverged.lock().contains(&Height::new(1)) {
                context.sleep(Duration::from_millis(50)).await;
            }
        });
    }

    #[test]
    fn answers_a_stale_vote_again_after_a_retry() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let participants = &validators.fixture.participants;

            // The second validator runs no driver: the test sends and receives in its place.
            let _nodes = validators.start(&context, 0..1, 0).await;
            validators.link(&participants[1], 0..1).await;
            let (mut sender, mut receiver) = validators
                .oracle
                .control(participants[1].clone())
                .register(CHANNEL, QUOTA)
                .await
                .unwrap();
            let first = Recipients::One(participants[0].clone());
            let proof = Message::Proof(validators.certificate(1)).encode();
            sender.send(first.clone(), proof.clone(), false);

            // Each vote at or below the certified checkpoint is answered with the certificate,
            // also after an earlier answer, which the peer may not have received.
            let vote = Message::Ack(validators.votes(0).swap_remove(1)).encode();
            for _ in 0..2 {
                context.sleep(Duration::from_millis(200)).await;
                sender.send(first.clone(), vote.clone(), false);
                loop {
                    let (_, message) = receiver.recv().await.unwrap();
                    if message == proof[..] {
                        break;
                    }
                }
            }
        });
    }

    #[test]
    fn serves_the_newest_certificate_to_an_observer_that_asks() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let nodes = validators.start(&context, 0..4, 0).await;
            certified(&context, &nodes).await;

            // The validators have no block left to vote for, and an observer has no votes for
            // them to answer. It learns the certificate only by asking for it.
            validators.link(&validators.outsider, 0..4).await;
            let observer = Node::start(
                context.child("observer"),
                &validators.oracle,
                validators.outsider.clone(),
                validators.fixture.verifier.clone(),
                0,
                0..=TIP,
                QUOTA,
            )
            .await;
            certified(&context, &[observer]).await;
        });
    }

    #[test]
    fn reports_divergence_from_the_other_validators() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;

            // More validators than can be faulty vote for another chain than the first one's.
            let forked = validators.start(&context, 0..1, 1).await.pop().unwrap();
            let honest = validators.start(&context, 1..4, 0).await;
            validators
                .link(&validators.fixture.participants[0], 1..4)
                .await;
            while forked.diverged.lock().is_empty() {
                context.sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(forked.latest(), None);
            forked.driver.await.unwrap();

            // One dissenting validator does not stop the others.
            certified(&context, &honest).await;
            for node in &honest {
                assert!(node.diverged.lock().is_empty());
            }
        });
    }

    #[test]
    fn only_a_valid_conflicting_proof_stops_the_driver_after_a_match() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let participants = &validators.fixture.participants;
            let outsider = &validators.outsider;
            let node = validators.start(&context, 0..1, 0).await.pop().unwrap();
            let target = Recipients::One(participants[0].clone());
            validators.link(&participants[1], 0..1).await;
            validators.link(outsider, 0..1).await;
            let (mut sender, mut receiver) = validators
                .oracle
                .control(participants[1].clone())
                .register(CHANNEL, QUOTA)
                .await
                .unwrap();
            let (mut forger, _receiver) = validators
                .oracle
                .control(outsider.clone())
                .register(CHANNEL, QUOTA)
                .await
                .unwrap();

            let matched = validators.certificate(0);
            let proof = Message::Proof(matched.clone()).encode();
            sender.send(target.clone(), proof.clone(), false);

            // A request for checkpoint one confirms that the driver pinned checkpoint zero.
            let request = Message::<TestScheme, sha256::Digest>::Request(Height::new(1)).encode();
            while receiver.recv().await.unwrap().1 != request[..] {}

            let height = Height::new(INTERVAL - 1);
            let mut forged = matched.clone();
            forged.item.digest = Executed { height, fork: 1 }.digest();
            let mut blocked = validators.oracle.control(participants[0].clone()).blocked();
            forger.send(
                target.clone(),
                Message::Proof(forged.clone()).encode(),
                false,
            );
            while blocked.recv().await.unwrap().position(outsider).is_none() {}

            // After processing the forgery, the driver still serves the original proof.
            sender.send(
                target.clone(),
                Message::<TestScheme, sha256::Digest>::Request(matched.item.height).encode(),
                false,
            );
            while receiver.recv().await.unwrap().1 != proof[..] {}
            // The chain processes earlier reports before it answers this request.
            let digest = || node.checkpoints.subscribe(matched.item.height);
            assert_eq!(digest().await.unwrap(), Some(matched.item.digest));
            assert!(node.diverged.lock().is_empty());

            // Sign the same conflicting item to supply a genuine proof.
            let schemes = &validators.fixture.schemes;
            let votes: Vec<_> = schemes
                .iter()
                .filter_map(|scheme| Ack::sign(scheme, forged.item.clone()))
                .collect();
            let conflict =
                Certificate::from_acks(&schemes[0], non_empty![@votes.iter()], &Sequential)
                    .unwrap();
            sender.send(target, Message::Proof(conflict).encode(), false);
            node.driver.await.unwrap();

            assert_eq!(digest().await.unwrap(), Some(matched.item.digest));
            assert_eq!(node.diverged.lock().as_slice(), &[height]);
        });
    }

    #[test]
    fn blocks_the_forger_and_keeps_the_vote_that_triggered_verification() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let participants = &validators.fixture.participants;
            let node = validators.start(&context, 0..1, 0).await.pop().unwrap();
            let local = &participants[0];
            let target = Recipients::One(local.clone());
            validators.link(local, 1..4).await;
            let mut peers = Vec::new();
            for peer in &participants[1..4] {
                peers.push(
                    validators
                        .oracle
                        .control(peer.clone())
                        .register(CHANNEL, QUOTA)
                        .await
                        .unwrap(),
                );
            }

            // Wait for the local vote. Peer 1 claims the same item with a signature
            // for another checkpoint.
            let votes = validators.votes(0);
            let local_vote = Message::Ack(votes[0].clone()).encode();
            let (forger, receiver) = &mut peers[0];
            while receiver.recv().await.unwrap().1 != local_vote[..] {}
            let mut forged = validators.votes(1).swap_remove(1);
            forged.item = votes[0].item.clone();
            forger.send(target.clone(), Message::Ack(forged).encode(), false);

            // The link preserves order. An answer to the next request confirms
            // the driver processed the forgery before peer 2 triggers the batch.
            let request = Message::<TestScheme, sha256::Digest>::Request(Height::new(2));
            forger.send(target.clone(), request.encode(), false);
            let reply = Message::Ack(validators.votes(2).swap_remove(0)).encode();
            while receiver.recv().await.unwrap().1 != reply[..] {}
            assert!(validators.oracle.blocked().await.unwrap().is_empty());

            peers[1].0.send(
                target.clone(),
                Message::Ack(votes[2].clone()).encode(),
                false,
            );
            while validators.oracle.blocked().await.unwrap().is_empty() {
                context.sleep(Duration::from_millis(50)).await;
            }
            let expected = [(local.clone(), participants[1].clone())];
            assert_eq!(validators.oracle.blocked().await.unwrap(), expected);
            assert_eq!(node.latest(), None);

            // Peer 3 completes quorum only if the driver kept peer 2's vote.
            peers[2]
                .0
                .send(target, Message::Ack(votes[3].clone()).encode(), false);
            while node.latest().is_none() {
                context.sleep(Duration::from_millis(50)).await;
            }
            let proof = node.checkpoints.latest().unwrap();
            assert_eq!(proof.item, votes[0].item);
            assert!(proof.verify(&mut context, &validators.fixture.verifier, &Sequential));
            assert_eq!(validators.oracle.blocked().await.unwrap(), expected);
        });
    }

    #[test]
    fn blocks_a_peer_whose_message_does_not_decode() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let validators = Validators::new(&mut context).await;
            let _nodes = validators.start(&context, 0..1, 0).await;
            let first = validators.fixture.participants[0].clone();
            validators.link(&validators.outsider, 0..1).await;
            let (mut sender, _receiver) = validators
                .oracle
                .control(validators.outsider.clone())
                .register(CHANNEL, QUOTA)
                .await
                .unwrap();

            sender.send(
                Recipients::One(first.clone()),
                IoBuf::from(vec![3u8]),
                false,
            );
            while validators.oracle.blocked().await.unwrap()
                != [(first.clone(), validators.outsider.clone())]
            {
                context.sleep(Duration::from_millis(50)).await;
            }
        });
    }
}
