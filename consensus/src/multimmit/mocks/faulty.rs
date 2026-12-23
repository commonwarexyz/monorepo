//! A faulty validator: a committee key that follows a [`Policy`] instead of the protocol.
//!
//! [`Faulty`] runs no engine. It listens on every plane its identity owns, consensus and Marshal
//! alike, remembers what it hears, and sends what its policy says until its task stops. It signs
//! only with its own key, so whatever it assembles is what one faulty validator can assemble.

use super::{
    Fixture, MockBody,
    cluster::{
        CERTIFICATE_CHANNEL, CONSENSUS_CHANNEL, Cluster, DATA_CHANNEL, MARSHAL_BROADCAST_CHANNEL,
        MARSHAL_RESOLVER_CHANNEL, RESOLVER_CHANNEL,
    },
};
use crate::{
    Epochable as _, Viewable as _,
    multimmit::{
        actors::resolver::ResolverKey,
        fuzz::ByteSchedule,
        marshal::Key,
        scheme::Generic,
        twins::randomized::decode_frame,
        types::{
            Artifact, BlockRef, ChainId, DaCertificate, DigestedLeader, Extension, LeaderBlock,
            Lqc, NoVote, Nullification, Nullify, Position, TipRecord, TransactionBlock,
            ViewMessage, ViewProof, Vote, VoteBody, genesis_history,
        },
        wire::{CertificateMessage, ConsensusMessage, DataMessage, Envelope},
    },
    types::{Attributable as _, Epoch, Participant, Round, View},
};
use bytes::Bytes;
use commonware_codec::{Copying, DecodeExt as _, Encode as _, EncodeSize, Write};
use commonware_cryptography::{
    Hasher as _, Sha256, certificate::Attestation, ed25519::PublicKey,
    sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_p2p::{Receiver as _, Recipients, Sender as _, simulated};
use commonware_parallel::Sequential;
use commonware_resolver::p2p::mocks::{Message, Payload};
use commonware_runtime::{
    Clock as _, Handle, Spawner as _, Supervisor as _, deterministic, iobuf::IoBuf,
};
use commonware_utils::{Span, channel::mpsc};
use rand_core::Rng as _;
use std::{collections::BTreeMap, time::Duration};

/// How often a faulty validator sends what no message prompts.
const PERIOD: Duration = Duration::from_millis(10);

/// Old frames it replays each period, and shares it signs for each block, when its policy says so.
const BURST: usize = 4;

/// Views above the current one that [`Ballot::Unknown`] votes in.
const AHEAD: u64 = 4;

/// What a faulty validator does with its one vote in each view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ballot {
    /// Signs nothing.
    Silent,
    /// Votes for every proposal.
    Vote,
    /// Votes for every proposal but shows the vote only inside a V-QC it assembles, so no other
    /// node holds the vote itself.
    Withheld,
    /// Abstains on entering every view.
    Abstain,
    /// Votes for leader blocks that nobody proposed.
    Unknown,
}

/// How a faulty validator answers resolver requests, on the consensus and the Marshal plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Never answers.
    Nothing,
    /// Answers with authentic certificates and blocks relabelled for the next epoch.
    OtherEpoch,
    /// Answers once correctly, then with certificates of another subject.
    Forged,
    /// Answers with the oldest authentic object it holds of the requested kind.
    Stale,
}

/// What a faulty validator does. The parts combine freely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Policy {
    /// What it does with its vote.
    pub(crate) ballot: Ballot,
    /// How it answers resolver requests.
    pub(crate) answer: Answer,
    /// Signs each of its statements again and again, and assembles certificates over random quorums
    /// that include it.
    pub(crate) resign: bool,
    /// Sends old frames again, newest first, back to the first view.
    pub(crate) replay: bool,
    /// Broadcasts every block it receives relabelled for the next epoch.
    pub(crate) relabel: bool,
    /// Puts its own signatures on votes in the names of others, and certificates of one view on
    /// another.
    pub(crate) forge: bool,
}

impl Policy {
    /// Draws a policy from `schedule`.
    pub(crate) fn draw(schedule: &mut ByteSchedule<'_>) -> Self {
        let ballots = [
            Ballot::Silent,
            Ballot::Vote,
            Ballot::Withheld,
            Ballot::Abstain,
            Ballot::Unknown,
        ];
        let answers = [
            Answer::Nothing,
            Answer::OtherEpoch,
            Answer::Forged,
            Answer::Stale,
        ];
        let ballot = ballots[schedule.index() % ballots.len()];
        let answer = answers[schedule.index() % answers.len()];
        let flags = schedule.byte();
        Self {
            ballot,
            answer,
            resign: flags & 1 != 0,
            replay: flags & 2 != 0,
            relabel: flags & 4 != 0,
            forge: flags & 8 != 0,
        }
    }
}

/// What a faulty validator holds of one view: the first of each, since later ones may be forged by
/// another faulty validator.
struct Seen<S: Fixture> {
    leader: Option<LeaderBlock<S, Sha256Digest>>,
    messages: BTreeMap<Participant, ViewMessage<S, Sha256Digest>>,
    shares: BTreeMap<Participant, Nullify<S>>,
    nullification: Option<Nullification<S>>,
    proof: Option<ViewProof<S, Sha256Digest>>,
    /// Its own vote or abstention.
    cast: Option<ViewMessage<S, Sha256Digest>>,
}

impl<S: Fixture> Default for Seen<S> {
    fn default() -> Self {
        Self {
            leader: None,
            messages: BTreeMap::new(),
            shares: BTreeMap::new(),
            nullification: None,
            proof: None,
            cast: None,
        }
    }
}

/// A committee key that follows a [`Policy`] instead of the protocol.
pub(crate) struct Faulty<S: Fixture> {
    context: deterministic::Context,
    signer: Generic<S>,
    me: Participant,
    peers: Vec<PublicKey>,
    policy: Policy,
    /// One sender per channel, in channel order.
    senders: Vec<simulated::Sender<PublicKey, deterministic::Context>>,
    /// The highest view it knows to be open.
    view: View,
    views: BTreeMap<View, Seen<S>>,
    /// The first DA certificate of each chain.
    available: BTreeMap<ChainId, DaCertificate<S, Sha256Digest>>,
    /// The tip record at genesis, and the first L-QC whose leader commits to it.
    genesis: TipRecord<Sha256Digest>,
    first: Option<Lqc<S, Sha256Digest>>,
    blocks: BTreeMap<BlockRef<Sha256Digest>, TransactionBlock<Sha256, MockBody>>,
    /// Every frame of the first three planes it received or cast, oldest first.
    frames: Vec<(u64, Bytes)>,
    /// The frame replayed last.
    replayed: usize,
    /// Whether it has answered a request correctly.
    answered: bool,
}

impl<S: Fixture> Faulty<S> {
    /// Takes over every plane of committee member `index` and follows `policy` until aborted.
    pub(crate) async fn start(
        context: deterministic::Context,
        cluster: &Cluster<S>,
        index: usize,
        signer: Generic<S>,
        policy: Policy,
    ) -> Handle<()> {
        // Merge the planes into one inbox.
        let (inbox, received) = mpsc::unbounded_channel();
        let mut senders = Vec::new();
        for channel in DATA_CHANNEL..=MARSHAL_BROADCAST_CHANNEL {
            let (sender, mut receiver) = cluster.tap(index, channel).await;
            senders.push(sender);
            let inbox = inbox.clone();
            context
                .child("plane")
                .with_attribute("channel", channel)
                .spawn(move |_| async move {
                    while let Ok((peer, frame)) = receiver.recv().await {
                        if inbox.send((channel, peer, frame)).is_err() {
                            return;
                        }
                    }
                });
        }
        let committee = cluster.fixture();
        let genesis = committee.config.genesis();
        let actor = Self {
            context: context.child("actor"),
            signer,
            me: Participant::from_usize(index),
            peers: committee.identities.clone(),
            policy,
            senders,
            view: View::zero(),
            views: BTreeMap::new(),
            available: BTreeMap::new(),
            genesis: TipRecord::at_tips(
                genesis_history::<Sha256>(genesis),
                genesis.tips().to_vec(),
            )
            .expect("genesis tips must be canonical"),
            first: None,
            blocks: BTreeMap::new(),
            frames: Vec::new(),
            replayed: 0,
            answered: false,
        };
        context.spawn(move |_| actor.run(received))
    }

    async fn run(mut self, mut received: mpsc::UnboundedReceiver<(u64, PublicKey, IoBuf)>) {
        self.enter(View::new(1));
        let mut deadline = self.context.current();
        loop {
            select! {
                _ = self.context.sleep_until(deadline) => {
                    self.burst();
                    deadline = self.context.current() + PERIOD;
                },
                message = received.recv() => {
                    let Some((channel, peer, frame)) = message else {
                        return;
                    };
                    self.receive(channel, peer, frame.as_ref());
                },
            }
        }
    }

    /// Reacts to one frame.
    fn receive(&mut self, channel: u64, peer: PublicKey, frame: &[u8]) {
        match channel {
            RESOLVER_CHANNEL => self.serve(channel, peer, frame, Self::answer),
            MARSHAL_RESOLVER_CHANNEL => self.serve(channel, peer, frame, Self::answer_marshal),
            MARSHAL_BROADCAST_CHANNEL => {
                let Ok(block) = TransactionBlock::decode(Copying(frame)) else {
                    return;
                };
                let Some(relabelled) = self.relabel(&block) else {
                    return;
                };
                if self.policy.relabel {
                    self.send(channel, Recipients::All, relabelled.encode());
                }
                self.blocks.insert(block.reference(), block);
            }
            _ => {
                self.frames.push((channel, Bytes::copy_from_slice(frame)));
                let (epoch, codec) = (self.epoch(), self.signer.codec_config());
                for artifact in decode_frame::<S>(channel, frame, epoch, codec) {
                    self.learn(artifact);
                }
            }
        }
    }

    /// Remembers one artifact, and answers it with the statement the policy makes about it.
    fn learn(&mut self, artifact: Artifact<S, Sha256Digest>) {
        match artifact {
            Artifact::TransactionBlock(block) => {
                let producer = self.peers[usize::from(block.signer())].clone();
                for _ in 0..if self.policy.resign { BURST } else { 1 } {
                    let share = self
                        .signer
                        .sign_da_vote(block.header().clone())
                        .expect("a member must sign");
                    let message = DataMessage::DaVote(share);
                    self.post(DATA_CHANNEL, Recipients::One(producer.clone()), message);
                }
            }
            Artifact::DaVote(_) => {}
            Artifact::DaCertificate(certificate) => {
                let chain = certificate.header().chain();
                self.available.entry(chain).or_insert(certificate);
            }
            Artifact::LeaderBlock(block) => {
                let view = block.view();
                self.enter(view);
                if matches!(self.policy.ballot, Ballot::Vote | Ballot::Withheld) {
                    self.vote(block.block());
                }
                self.seen(view).leader = Some(block.block().clone());
            }
            Artifact::Vote(vote) => {
                let view = vote.view();
                let entry = self.seen(view).messages.entry(vote.signer());
                entry.or_insert(ViewMessage::Vote(vote));
                if self.policy.ballot == Ballot::Withheld {
                    self.expose(view);
                }
            }
            Artifact::NoVote(novote) => {
                let entry = self.seen(novote.view()).messages.entry(novote.signer());
                entry.or_insert(ViewMessage::NoVote(novote));
            }
            Artifact::Nullify(share) => {
                let entry = self.seen(share.view()).shares.entry(share.signer());
                entry.or_insert(share);
            }
            Artifact::Nullification(certificate) => {
                let view = certificate.view();
                let seen = self.seen(view);
                seen.nullification
                    .get_or_insert_with(|| certificate.clone());
                seen.proof
                    .get_or_insert(ViewProof::Nullification(Box::new(certificate)));
                self.enter(view.next());
            }
            Artifact::Vqc(certificate) => {
                let view = certificate.view();
                let seen = self.seen(view);
                seen.leader = Some(certificate.leader().clone());
                seen.proof
                    .get_or_insert(ViewProof::Vqc(Box::new(certificate)));
                self.enter(view.next());
            }
            Artifact::Lqc(certificate) => {
                let view = certificate.view();
                let at_genesis = self.genesis.commitment::<Sha256>();
                if certificate.leader().history() == at_genesis {
                    self.first.get_or_insert(certificate);
                }
                self.enter(view.next());
            }
        }
    }

    /// Enters `view`, casting the ballots that wait for no proposal.
    fn enter(&mut self, view: View) {
        if view <= self.view {
            return;
        }
        self.view = view;
        match self.policy.ballot {
            Ballot::Abstain => {
                let novote = self.novote(view);
                self.cast(ViewMessage::NoVote(novote));
            }
            Ballot::Unknown => {
                for view in view.get()..=view.get() + AHEAD {
                    self.vote_unknown(View::new(view));
                }
            }
            Ballot::Silent | Ballot::Vote | Ballot::Withheld => {}
        }
    }

    /// Votes for every payload `leader` proposes.
    fn vote(&mut self, leader: &LeaderBlock<S, Sha256Digest>) {
        let codec = self.signer.codec_config();
        let positions = leader
            .proposals()
            .iter()
            .map(|proposal| Position::new(proposal.len() as u32))
            .collect();
        let extensions = vec![Extension::empty(); codec.chains()];
        let leader = DigestedLeader::new::<Sha256>(leader);
        let body = VoteBody::for_leader(leader, positions, extensions, codec)
            .expect("a complete vote must fit its proposal");
        let vote = self.signer.sign_vote(body).expect("a member must sign");
        self.cast(ViewMessage::Vote(vote));
    }

    /// Votes in `view` for a leader block that nobody proposed.
    fn vote_unknown(&mut self, view: View) {
        let codec = self.signer.codec_config();
        let body = VoteBody::new(
            Round::new(self.epoch(), view),
            Sha256::hash(&[b"unknown", &view.get().to_be_bytes()]),
            vec![Position::new(0); codec.chains()],
            vec![Extension::empty(); codec.chains()],
            codec,
        )
        .expect("an empty vote must fit");
        let vote = self.signer.sign_vote(body).expect("a member must sign");
        self.cast(ViewMessage::Vote(vote));
    }

    /// Casts its one ballot of a view, unless it has.
    fn cast(&mut self, message: ViewMessage<S, Sha256Digest>) {
        let seen = self.seen(message.view());
        if seen.cast.is_none() {
            seen.cast = Some(message.clone());
            let frame = Envelope::new(self.epoch(), consensus(message.clone())).encode();
            self.frames.push((CONSENSUS_CHANNEL, frame));
            self.show(message);
        }
    }

    /// Broadcasts its own ballot, unless it withholds it.
    fn show(&mut self, message: ViewMessage<S, Sha256Digest>) {
        if self.policy.ballot != Ballot::Withheld {
            self.speak(consensus(message));
        }
    }

    /// Publishes a V-QC that counts its own vote as soon as it holds the others it takes.
    fn expose(&mut self, view: View) {
        let others = self.signer.codec_config().view_quorum() - 1;
        let seen = self.seen(view);
        if seen.messages.len() != others {
            return;
        }
        let (Some(leader), Some(own)) = (seen.leader.clone(), seen.cast.clone()) else {
            return;
        };
        let mut messages = seen.messages.values().cloned().collect::<Vec<_>>();
        messages.push(own);
        let vqc = self.signer.assemble_vqc::<_, Sha256, _>(
            &mut self.context,
            leader,
            &messages,
            &Sequential,
        );
        if let Ok(vqc) = vqc {
            self.publish(CertificateMessage::Vqc(vqc));
        }
    }

    /// Sends what no message prompts.
    fn burst(&mut self) {
        if self.policy.resign {
            self.resign(self.view);
            if let Some(previous) = self.view.previous().filter(|view| !view.is_zero()) {
                self.resign(previous);
            }
        }
        if self.policy.replay {
            for _ in 0..BURST {
                self.replay();
            }
        }
        if self.policy.forge {
            self.forge();
        }
    }

    /// Signs its statements of `view` afresh and assembles each certificate it can over a
    /// random quorum that includes them.
    fn resign(&mut self, view: View) {
        let codec = self.signer.codec_config();

        // Its nullify share, and a nullification that counts it.
        let share = self.nullify(view);
        self.speak(ConsensusMessage::Nullify(share.clone()));
        let others = self.seen(view).shares.values().cloned().collect();
        let shares = self.quorum(share, others, codec.nullification_quorum());
        let nullification =
            self.signer
                .assemble_nullification(&mut self.context, &shares, &Sequential);
        if let Ok(nullification) = nullification {
            self.publish(CertificateMessage::Nullification(nullification));
        }

        // Its ballot, and the V-QC and L-QC that count it.
        let seen = self.seen(view);
        let leader = seen.leader.clone();
        let others = seen.messages.values().cloned().collect();
        let Some(own) = seen.cast.clone() else {
            return;
        };
        let own = match own {
            ViewMessage::Vote(vote) => ViewMessage::Vote(
                self.signer
                    .sign_vote(vote.body().clone())
                    .expect("a member must sign"),
            ),
            ViewMessage::NoVote(_) => ViewMessage::NoVote(self.novote(view)),
        };
        self.show(own.clone());
        let Some(leader) = leader else {
            return;
        };
        let messages = self.quorum(own, others, codec.view_quorum());
        let vqc = self.signer.assemble_vqc::<_, Sha256, _>(
            &mut self.context,
            leader.clone(),
            &messages,
            &Sequential,
        );
        if let Ok(vqc) = vqc {
            self.publish(CertificateMessage::Vqc(vqc));
        }
        let votes = messages
            .into_iter()
            .filter_map(|message| match message {
                ViewMessage::Vote(vote) => Some(vote),
                ViewMessage::NoVote(_) => None,
            })
            .collect::<Vec<_>>();
        let lqc = self.signer.assemble_lqc::<_, Sha256, _>(
            &mut self.context,
            leader,
            &votes,
            &Sequential,
        );
        if let Ok(lqc) = lqc {
            self.publish(CertificateMessage::Lqc(lqc));
        }
    }

    /// Returns `own` and a random choice of `others`, at most `size` in all.
    fn quorum<T>(&mut self, own: T, mut others: Vec<T>, size: usize) -> Vec<T> {
        let mut chosen = vec![own];
        while chosen.len() < size && !others.is_empty() {
            let next = self.pick(others.len());
            chosen.push(others.swap_remove(next));
        }
        chosen
    }

    /// Sends the next older frame again, starting over at the newest after the oldest.
    fn replay(&mut self) {
        let Some(newest) = self.frames.len().checked_sub(1) else {
            return;
        };
        self.replayed = self.replayed.checked_sub(1).unwrap_or(newest);
        let (channel, frame) = self.frames[self.replayed].clone();
        self.send(channel, Recipients::All, frame);
    }

    /// Sends invalid votes in the name of another participant, and an invalid nullification.
    ///
    /// The nullification is the one [`Answer::Forged`] gives for the same view, so a peer may hold
    /// it unverified when that answer arrives.
    fn forge(&mut self) {
        let depth = self.pick(self.views.len().max(1));
        let view = self.views.keys().nth_back(depth).copied();
        if let Some(forged) = view.and_then(|view| self.relabel_nullification(self.epoch(), view)) {
            self.publish(CertificateMessage::Nullification(forged));
        }

        let next = usize::from(self.me) + 1 + self.pick(self.peers.len() - 1);
        let name = Participant::from_usize(next % self.peers.len());
        let share = self.nullify(self.view);
        let forged = Attestation::<S::Nullify> {
            signer: name,
            signature: share.attestation().signature.clone(),
        };
        let share = Nullify::new(share.round(), forged).expect("a live round must be valid");
        self.speak(ConsensusMessage::Nullify(share));
        if let Some(ViewMessage::Vote(vote)) = self.seen(self.view).messages.get(&name).cloned() {
            let own = self
                .signer
                .sign_vote(vote.body().clone())
                .expect("a member must sign");
            let forged = Attestation::<S::Ordinary> {
                signer: name,
                signature: own.attestation().signature.clone(),
            };
            let vote = Vote::new(vote.body().clone(), forged);
            self.speak(ConsensusMessage::Vote(vote));
        }
    }

    /// Replies to one resolver frame if it is a request that `answer` has a reply for.
    fn serve<K: Span>(
        &mut self,
        channel: u64,
        peer: PublicKey,
        frame: &[u8],
        answer: impl Fn(&mut Self, K) -> Option<Bytes>,
    ) {
        let Ok(Message {
            id,
            payload: Payload::Request(key),
        }) = Message::<K>::decode(Copying(frame))
        else {
            return;
        };
        if let Some(value) = answer(self, key) {
            let payload = Payload::<K>::Response(value);
            self.send(
                channel,
                Recipients::One(peer),
                Message { id, payload }.encode(),
            );
        }
    }

    /// Answers a request for a view proof or a DA certificate.
    fn answer(&mut self, key: ResolverKey) -> Option<Bytes> {
        let view = match key {
            ResolverKey::View(view) | ResolverKey::Nullification(view) => view,
            ResolverKey::Certificate { chain, .. } => {
                let held = self.available.get(&chain)?;
                let header = match self.policy.answer {
                    Answer::Nothing => return None,
                    Answer::Stale => held.header().clone(),
                    Answer::OtherEpoch | Answer::Forged => {
                        held.header().carry(self.epoch().next(), chain).ok()?
                    }
                };
                return Some(
                    DaCertificate::<S, _>::new(header, held.certificate().clone()).encode(),
                );
            }
        };
        let proof = match self.policy.answer {
            Answer::Nothing => return None,
            Answer::Stale => self.views.values().find_map(|seen| seen.proof.clone())?,
            Answer::Forged if !self.answered => {
                let proof = self.views.get(&view)?.proof.clone()?;
                self.answered = true;
                proof
            }
            Answer::OtherEpoch | Answer::Forged => {
                let epoch = match self.policy.answer {
                    Answer::Forged => self.epoch(),
                    _ => self.epoch().next(),
                };
                ViewProof::Nullification(Box::new(self.relabel_nullification(epoch, view)?))
            }
        };
        Some(proof.encode())
    }

    /// Answers a Marshal request.
    fn answer_marshal(&mut self, key: Key<Sha256Digest>) -> Option<Bytes> {
        match (key, self.policy.answer) {
            (Key::Blocks { head, .. }, Answer::OtherEpoch) => {
                let block = self.blocks.get(&head)?;
                Some(vec![self.relabel(block)?].encode())
            }
            (Key::Blocks { .. }, Answer::Stale) => {
                let block = self.blocks.values().next()?.clone();
                Some(vec![block].encode())
            }
            (Key::Proofs { .. }, Answer::Stale) => {
                Some((self.first.clone()?, self.genesis.clone()).encode())
            }
            _ => None,
        }
    }

    /// Returns the nullification of some other view as if it were for `view` in `epoch`.
    fn relabel_nullification(&self, epoch: Epoch, view: View) -> Option<Nullification<S>> {
        let others = self.views.iter().filter(|(other, _)| **other != view);
        let certificate = others
            .filter_map(|(_, seen)| seen.nullification.as_ref())
            .next()?
            .certificate();
        Nullification::new(Round::new(epoch, view), certificate.clone()).ok()
    }

    /// Returns an authentic block under a header that names the next epoch, unless it names that
    /// epoch already.
    fn relabel(
        &self,
        block: &TransactionBlock<Sha256, MockBody>,
    ) -> Option<TransactionBlock<Sha256, MockBody>> {
        let header = block.header();
        let header = header.carry(self.epoch().next(), header.chain()).ok()?;
        TransactionBlock::new(header, block.body().clone()).ok()
    }

    fn epoch(&self) -> Epoch {
        self.signer.parameters().epoch()
    }

    fn seen(&mut self, view: View) -> &mut Seen<S> {
        self.views.entry(view).or_default()
    }

    fn novote(&self, view: View) -> NoVote<S> {
        self.signer
            .sign_novote(Round::new(self.epoch(), view))
            .expect("a member must sign")
    }

    fn nullify(&self, view: View) -> Nullify<S> {
        self.signer
            .sign_nullify(Round::new(self.epoch(), view))
            .expect("a member must sign")
    }

    /// Returns a random index below `len`.
    fn pick(&mut self, len: usize) -> usize {
        self.context.next_u32() as usize % len
    }

    /// Broadcasts a message on the consensus plane.
    fn speak(&mut self, message: ConsensusMessage<S, Sha256Digest>) {
        self.post(CONSENSUS_CHANNEL, Recipients::All, message);
    }

    /// Broadcasts a certificate.
    fn publish(&mut self, message: CertificateMessage<S, Sha256Digest>) {
        self.post(CERTIFICATE_CHANNEL, Recipients::All, message);
    }

    /// Frames `message` for this epoch and sends it.
    fn post(
        &mut self,
        channel: u64,
        recipients: Recipients<PublicKey>,
        message: impl Write + EncodeSize,
    ) {
        let frame = Envelope::new(self.epoch(), message).encode();
        self.send(channel, recipients, frame);
    }

    fn send(&mut self, channel: u64, recipients: Recipients<PublicKey>, frame: Bytes) {
        let _ = self.senders[channel as usize].send(recipients, frame, true);
    }
}

/// Returns the consensus-plane message that carries `message`.
fn consensus<S: Fixture>(
    message: ViewMessage<S, Sha256Digest>,
) -> ConsensusMessage<S, Sha256Digest> {
    match message {
        ViewMessage::Vote(vote) => ConsensusMessage::Vote(vote),
        ViewMessage::NoVote(novote) => ConsensusMessage::NoVote(novote),
    }
}
