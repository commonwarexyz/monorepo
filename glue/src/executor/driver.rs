//! The checkpoint driver.

use super::{Checkpoints, Stopped};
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
use commonware_cryptography::{Digest, certificate};
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Receiver, Recipients, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, ContextCell, Handle, IoBuf, Spawner, spawn_cell};
use commonware_utils::{NonZeroDuration, futures::Pool, ordered::Quorum as _};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};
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
    /// Strategy for verifying votes and certificates.
    pub strategy: T,
    /// The number of checkpoints above the newest durable one to collect votes for.
    pub window: NonZeroU64,
    /// How often this node sends its votes again and asks for a newer certificate. See
    /// [`CheckpointDriver`] for the quota the channel needs.
    pub retry_timeout: NonZeroDuration,
}

/// A message exchanged with peers over the driver's channel.
pub(super) enum Message<S: certificate::Scheme, D: Digest> {
    /// The sender's vote for a checkpoint.
    Ack(Ack<S, D>),
    /// Asks for the receiver's newest durable certificate if it is at or above this checkpoint.
    Request(Height),
    /// The sender's newest durable certificate.
    Proof(Certificate<S, D>),
}

impl<S: certificate::Scheme, D: Digest> Write for Message<S, D> {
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

impl<S: certificate::Scheme, D: Digest> EncodeSize for Message<S, D> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Ack(ack) => ack.encode_size(),
            Self::Request(first) => first.encode_size(),
            Self::Proof(certificate) => certificate.encode_size(),
        }
    }
}

impl<S: certificate::Scheme, D: Digest> Read for Message<S, D> {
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
    /// The executed block's item, once a certificate for it was reported.
    certified: Option<Item<D>>,
    proposal: Proposal,
    /// This node's encoded vote, once it signed one.
    vote: Option<Bytes>,
}

impl<S: Scheme<D>, D: Digest> Slot<S, D> {
    /// Returns a slot without votes for the checkpoint at `position` of `epoch`.
    fn new(epoch: Epoch, position: Height, scheme: &S) -> Self {
        Self {
            aggregator: Some(Aggregator::new(epoch, position, scheme)),
            certified: None,
            proposal: Proposal::Unasked,
            vote: None,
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
/// The driver collects the next [`window`](Config::window) checkpoints above the newest
/// durable checkpoint, starting at zero on a new chain. Only a durable match advances
/// the window. This keeps validators with different execution speeds voting on a common
/// set of checkpoints. Progress requires enough validators to execute and sign at least
/// one common checkpoint in the window.
///
/// Validators broadcast each vote and retry their votes every
/// [`retry_timeout`](Config::retry_timeout). Once per retry period, a validator answers
/// each peer's stale vote with its latest durable proof. All nodes, including observers,
/// also ask a different validator each period for a proof that advances their window.
/// Size the channel for each peer's fresh votes and retries, repair requests and proof
/// replies. Rate limits that repeatedly drop the same messages can stall progress.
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
/// For each registered checkpoint the executor checks the evidence already verified
/// by the driver before it archives or delivers that block. Earlier blocks in the
/// interval may already have reached the consumer. The driver checks again before
/// signing and reports later conflicts asynchronously. A restart loses pending
/// evidence. Peers retry active votes and serve their newest durable proof.
pub struct CheckpointDriver<E, S, B, K, T>
where
    E: Spawner + CryptoRng + Clock,
    S: Scheme<B::Digest>,
    B: Block,
    K: Blocker<PublicKey = S::PublicKey>,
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
    /// The newest durable checkpoint and the encoded message that serves its certificate.
    latest: Option<(Item<B::Digest>, Bytes)>,
    /// The checkpoints votes and certificates are collected for: the window above `latest`, and
    /// `ahead`.
    slots: BTreeMap<Height, Slot<S, B::Digest>>,
    /// Outstanding requests for executed block digests.
    digests: Pool<'static, DigestReply<B::Digest>>,
    /// The checkpoint above the window that a certificate from a peer added to `slots`.
    ahead: Option<Height>,
    /// The validators whose stale vote was answered since the last retry.
    answered: BTreeSet<Participant>,
    /// Counts retries, to change the validator a request goes to and the first vote sent.
    turn: usize,
}

impl<E, S, B, K, T> CheckpointDriver<E, S, B, K, T>
where
    E: Spawner + CryptoRng + Clock,
    S: Scheme<B::Digest>,
    B: Block,
    K: Blocker<PublicKey = S::PublicKey>,
    T: Strategy,
{
    /// Creates the driver.
    pub fn new(context: E, config: Config<S, B, K, T>) -> Self {
        Self {
            context: ContextCell::new(context),
            epoch: config.checkpoints.epoch(),
            codec: config.scheme.certificate_codec_config(),
            checkpoints: config.checkpoints,
            scheme: config.scheme,
            blocker: config.blocker,
            strategy: config.strategy,
            window: config.window,
            retry_timeout: config.retry_timeout,
            latest: None,
            slots: BTreeMap::new(),
            digests: Pool::default(),
            ahead: None,
            answered: BTreeSet::new(),
            turn: 0,
        }
    }

    /// Starts the driver on `network`, a channel of its own.
    pub fn start(
        mut self,
        network: (
            impl Sender<PublicKey = S::PublicKey>,
            impl Receiver<PublicKey = S::PublicKey>,
        ),
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(network))
    }

    async fn run(
        mut self,
        (mut sender, mut receiver): (
            impl Sender<PublicKey = S::PublicKey>,
            impl Receiver<PublicKey = S::PublicKey>,
        ),
    ) {
        // Subscribe first, so that no checkpoint published after the restore is missed.
        let mut published = self.checkpoints.subscribe_latest();
        if self
            .checkpoints
            .restore(self.context.as_present_mut(), &self.scheme, &self.strategy)
            .await
            .is_err()
        {
            debug!("executor stopped before the checkpoint driver started");
            return;
        }
        if self.pin(&mut sender).await.is_err() {
            return;
        }
        let mut deadline = self.context.current() + self.retry_timeout.get();
        select_loop! {
            self.context,
            on_start => {
                let retry = self.context.sleep_until(deadline);
            },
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
            _ = retry => {
                self.retry(&mut sender);
                deadline = self.context.current() + self.retry_timeout.get();
            },
            Ok((peer, message)) = receiver.recv() else break => {
                if self.receive(peer, message, &mut sender).is_err() {
                    break;
                }
            },
        }
    }

    /// Moves the window above the newest durable checkpoint and asks the chain for the digests of
    /// the checkpoints that entered it.
    async fn pin(
        &mut self,
        sender: &mut impl Sender<PublicKey = S::PublicKey>,
    ) -> Result<(), Stopped> {
        let mut first = 0;
        if let Some(certificate) = self.checkpoints.latest() {
            let item = certificate.item.clone();
            let through = item.height;
            self.latest = Some((item, Message::Proof(certificate).encode()));

            // Recovery can publish several archived proofs before we poll their digests.
            // Check the evidence in every retiring slot. The executor has already reached
            // these heights, so each pending request will return a digest or close.
            let mut pending = self
                .slots
                .range(..=through)
                .filter(|(_, slot)| matches!(slot.proposal, Proposal::Pending))
                .count();
            while pending > 0 {
                let (position, digest) = self.digests.next_completed().await?;
                if position <= through {
                    pending -= 1;
                }
                self.executed(position, digest, sender)?;
            }
            // A valid checkpoint maps to (index + 1) * interval - 1.
            first = through.get() + 1;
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
                .or_insert_with(|| Slot::new(self.epoch, position, &self.scheme));
        }
        self.subscribe();
        Ok(())
    }

    /// Register each new checkpoint before waiting for its digest.
    fn subscribe(&mut self) {
        for (&position, slot) in &mut self.slots {
            if !matches!(slot.proposal, Proposal::Unasked) {
                continue;
            }
            slot.proposal = Proposal::Pending;
            let aggregator = slot
                .aggregator
                .as_ref()
                .expect("new checkpoint has an aggregator");
            let digest = self.checkpoints.subscribe(position, aggregator.guard());
            self.digests
                .push(async move { Ok((position, digest.await.map_err(|_| Stopped)?)) });
        }
    }

    /// Votes for the executed block of the checkpoint at `position`, whose digest is `digest`.
    fn executed(
        &mut self,
        position: Height,
        digest: Option<B::Digest>,
        sender: &mut impl Sender<PublicKey = S::PublicKey>,
    ) -> Result<(), Stopped> {
        let Some(slot) = self.slots.get_mut(&position) else {
            return Ok(());
        };
        let Some(digest) = digest else {
            // The block is unavailable. In the window, the next retry asks again. Above it,
            // the block is below the chain's base, so its certificate is of no use.
            if self.ahead == Some(position) {
                self.slots.remove(&position);
                self.ahead = None;
            } else {
                slot.proposal = Proposal::Unasked;
            }
            return Ok(());
        };
        let Some(aggregator) = slot.aggregator.as_mut() else {
            return Ok(());
        };
        slot.proposal = Proposal::Ready;
        let activity = aggregator.local(digest, &self.strategy);
        if self
            .latest
            .as_ref()
            .is_some_and(|(item, _)| position <= item.height)
        {
            return self.report(
                position,
                activity.filter(|a| matches!(a, Activity::Diverged(_))),
            );
        }
        if let Some(ack) = aggregator.own() {
            let vote = Message::Ack(ack.clone()).encode();
            sender.send(Recipients::All, vote.clone(), false);
            slot.vote = Some(vote);
        }
        self.report(position, activity)
    }

    /// Asks again for the missing digests, asks one validator for a certificate that
    /// moves the window, and sends this node's votes again.
    fn retry(&mut self, sender: &mut impl Sender<PublicKey = S::PublicKey>) {
        self.subscribe();
        self.turn = self.turn.wrapping_add(1);
        self.answered.clear();

        // The request comes before the votes, so the votes cannot use up the quota it needs.
        // The validator it goes to changes each time, so every validator still receives the
        // votes of most retries.
        let participants = self.scheme.participants();
        if let Some(&first) = self.slots.keys().next()
            && let Some(index) = self.turn.checked_rem(participants.len())
            && self.scheme.me().map(|me| me.index()) != Some(Participant::from_usize(index))
        {
            sender.send(
                Recipients::One(participants[index].clone()),
                Message::<S, B::Digest>::Request(first).encode(),
                false,
            );
        }

        // Rotate the first vote after each pass over the committee. With a small quota,
        // rotating both on every retry could always crowd out the same vote to a peer.
        let votes: Vec<_> = self
            .slots
            .values()
            .filter_map(|slot| slot.vote.as_ref())
            .collect();
        let round = self.turn.checked_div(participants.len()).unwrap_or(0);
        let start = round.checked_rem(votes.len()).unwrap_or(0);
        for &vote in votes[start..].iter().chain(&votes[..start]) {
            sender.send(Recipients::All, vote.clone(), false);
        }
    }

    /// Handles a message from `peer`.
    fn receive(
        &mut self,
        peer: S::PublicKey,
        message: IoBuf,
        sender: &mut impl Sender<PublicKey = S::PublicKey>,
    ) -> Result<(), Stopped> {
        match Message::<S, B::Digest>::decode_cfg(message, &self.codec) {
            Ok(Message::Ack(ack)) => self.ack(peer, ack, sender),
            Ok(Message::Request(first)) => {
                if let Some((latest, proof)) = &self.latest
                    && latest.height >= first
                {
                    sender.send(Recipients::One(peer), proof.clone(), false);
                }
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
    fn ack(
        &mut self,
        peer: S::PublicKey,
        ack: Ack<S, B::Digest>,
        sender: &mut impl Sender<PublicKey = S::PublicKey>,
    ) -> Result<(), Stopped> {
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
            if self.answered.insert(signer) {
                sender.send(Recipients::One(peer), proof.clone(), false);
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
            Ok(activity) => self.report(position, activity),
            Err(err) => {
                commonware_p2p::block!(self.blocker, peer, ?err, "invalid checkpoint vote");
                Ok(())
            }
        }
    }

    /// Checks a certificate from `peer` against what this node knows of its checkpoint.
    fn proof(
        &mut self,
        peer: S::PublicKey,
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
        if !collected && (self.ahead.is_some() || self.checkpoints.height(position).is_none()) {
            return Ok(());
        }
        let slot = self
            .slots
            .entry(position)
            .or_insert_with(|| Slot::new(self.epoch, position, &self.scheme));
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
    use std::{num::NonZeroU32, ops::Range, sync::Arc, time::Duration};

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

    type TestScheme = ed25519::Scheme;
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
        /// Starts a node whose chain executed every block of `fork` up to `tip`, and makes each
        /// certificate of an executed block durable at once.
        async fn start(
            context: deterministic::Context,
            oracle: &TestOracle,
            public_key: PublicKey,
            scheme: TestScheme,
            fork: u8,
            mut tip: u64,
        ) -> Self {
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
                                    let _ = request.response.send(());
                                }
                                Some(Request::Subscribe { height, subscriber }) => {
                                    waiting.push((height, subscriber));
                                }
                                Some(Request::Certified {
                                    height,
                                    certificate,
                                }) if height.get() <= tip => {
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
                            let _ = subscriber.response.send(Some(block(height).digest()));
                        }
                    }
                }
            });
            let control = oracle.control(public_key);
            let network = control.register(CHANNEL, QUOTA).await.unwrap();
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
                        TIP,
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
                0,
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
                0,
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
                TIP,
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
            let digest = || node.checkpoints.subscribe(matched.item.height, |_| false);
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
