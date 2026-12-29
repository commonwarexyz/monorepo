//! Byzantine block-dissemination faults on the marshal block-gossip channel.
//!
//! In the standard disrupter target the byzantine node (index [`BYZANTINE_IDX`])
//! runs only a simplex [`Disrupter`](commonware_consensus_fuzz_core::disrupter::Disrupter) on the
//! vote/certificate/resolver channels and no marshal stack, so it never emits on
//! the block-gossip channel (id 2). This actor gives it a
//! [`buffered::Engine`](commonware_broadcast::buffered::Engine) on
//! that channel and, at the first view of the term it is pinned to lead (view 1,
//! whose parent is genesis), acts as a byzantine leader that either delivers
//! different blocks to disjoint replica sets, withholds the block entirely, or
//! delivers it to only a partition. A matching [`Notarize`] (payload equal to
//! the block digest) is sent on the vote channel so honest replicas fetch and
//! act on what they receive.
//!
//! With a stable term (`term_length > 1`) the byzantine leads views
//! `1..=term_length`; it disseminates only at view 1 and stays silent for the
//! rest of its term. Honest nodes nullify the first view they enter (via the
//! per-view leader/certification timeout), and that nullification covers the
//! whole term, advancing them to the next term without entering the remaining
//! views. The fault is confined to the byzantine's own leader views and never
//! touches honest-led traffic.
//! Every block made available to a notarizing quorum is held by at least two
//! honest replicas, so it is backfillable once the network heals at GST and
//! honest liveness is preserved. Only a single vote is ever signed; no full
//! certificate is forged (which would strand a block no honest node holds and
//! stall progress).
//!
//! Under a trusted continuation the node instead attacks once, on the live chain, at
//! the first term it leads after the release (see [Live]).

use super::{
    BLOCKS_PER_EPOCH,
    app::BlockContextRegistry,
    cache_pressure::{Plan, PressureSlot},
    twins::{B, Ctx, PublicKeyOf, SchemeOf, stack::DEQUE_SIZE},
};
use arbitrary::Arbitrary;
use commonware_broadcast::{Broadcaster as _, buffered::Mailbox};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    Heightable as _,
    simplex::{
        marshal::mocks::{block::ready, harness::TEST_QUOTA},
        types::{Notarize, Proposal, Vote},
    },
    types::{Epoch, Epocher as _, FixedEpocher, Height, Round, TermLength, View},
};
use commonware_consensus_fuzz_core::{
    BYZANTINE_IDX,
    byzantine::{self, Counting},
    clog,
    continuation::{MarkedReceiver, Marker},
    disrupter::Publisher,
    reach,
    simplex::Simplex,
};
use commonware_cryptography::{Digestible as _, Sha256, sha256::Digest as Sha256Digest};
use commonware_macros::select;
use commonware_p2p::{
    Receiver as _, Recipients, Sender as _,
    simulated::{Oracle, Sender},
};
use commonware_parallel::Sequential;
use commonware_runtime::{Clock as _, Handle, Spawner as _, Supervisor as _, deterministic};
use commonware_utils::NZUsize;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// Label the matching notarize votes count under.
pub(crate) const ANNOUNCE_ACTOR: &str = "block_announce";
/// Label the block gossip counts under.
pub(crate) const GOSSIP_ACTOR: &str = "block_gossip";
/// Label a gossiped block that claims a forged height counts under.
pub(crate) const FORGED_HEIGHT_ACTOR: &str = "block_forged_height";
/// Reach label of a block a leading Disrupter published in epoch 0.
pub(crate) const LED_IN_FIRST_EPOCH: &str = "marshal_lead_block_epoch_zero";
/// Reach label of a block a leading Disrupter published in an epoch above 0.
pub(crate) const LED_IN_LATER_EPOCH: &str = "marshal_lead_block_later_epoch";

/// Delay before the byzantine leader disseminates, giving honest engines time to
/// enter the attack view. Well under the marshal engines' one-second leader
/// timeout so the proposal still arrives before they nullify.
const DISSEMINATE_DELAY: Duration = Duration::from_millis(250);

/// Longest a live attack waits for its parent block, well under the marshal engines'
/// one-second leader timeout.
const PARENT_TIMEOUT: Duration = Duration::from_millis(250);

/// How long after the other honest replicas the victim of
/// [MarshalBroadcastFault::LateEvict] gets the leader's notarize vote: between one
/// and two link latencies, so the vote reaches it after the two early votes'
/// notarize votes and before their notarization.
const LATE_ANNOUNCE: Duration = Duration::from_millis(150);

/// How the byzantine leader disseminates the block it is pinned to propose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MarshalBroadcastFault {
    /// Announce the proposal but never disseminate its block: honest replicas
    /// cannot fetch it and nullify the view.
    Omit,
    /// Deliver the block (and proposal) to every honest replica but one; the
    /// excluded replica must backfill it after GST.
    Partition,
    /// Deliver two conflicting blocks to disjoint honest replica sets, each with
    /// its own matching proposal.
    Equivocate,
    /// Deliver the block (and proposal) to every honest replica but the last (the
    /// victim), announce it to the victim [LATE_ANNOUNCE] later, and deliver the
    /// block to the victim's block cache at its second lookup of that block,
    /// followed by [DEQUE_SIZE] other blocks of the leader (see
    /// `cache_pressure`). Never sampled; on the live chain it acts as
    /// [Self::Partition].
    LateEvict,
}

impl MarshalBroadcastFault {
    /// Samples a mode from a dedicated RNG so the runtime schedule RNG (seeded
    /// from the same bytes) is left undisturbed.
    pub(crate) fn sample(rng: &mut commonware_utils::FuzzRng) -> Self {
        use rand::RngExt as _;
        match rng.random_range(0..3u8) {
            0 => Self::Omit,
            1 => Self::Partition,
            _ => Self::Equivocate,
        }
    }
}

/// Height the byzantine leader's block claims above the contiguous child height.
///
/// A nonzero offset forges a height the honest marshal must reject; under a
/// pipelined handoff such a block can be the uncertified parent an incoming
/// leader builds on.
#[derive(Arbitrary, Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeightOffset {
    Zero,
    One,
    Two,
    /// The offset of a forged run, as decoded: a runner that forges heights
    /// runs the input as a connected, lossless run to the epoch's last height
    /// with offset [`Self::Two`] (`MarshalDisrupterInput::forge`). A runner
    /// that forges no height ignores it, as it ignores every offset.
    ForgedRun,
}

impl HeightOffset {
    fn apply(self, height: Height) -> Height {
        let offset = match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::Two | Self::ForgedRun => 2,
        };
        Height::new(height.get() + offset)
    }
}

/// Where the block-disseminator attacks.
pub(crate) enum Attack<P: Simplex> {
    /// `view`, which the byzantine node leads, on the genesis block `genesis`, at the
    /// height of `view`, after [DISSEMINATE_DELAY].
    Genesis { view: View, genesis: Sha256Digest },
    /// The first view a live cluster offers (see [Live]).
    Live(Live<P>),
}

/// A live attack: the first view above `after` that starts a term of `term_length`
/// views and that `led` gives the byzantine node, once it receives on `votes` an honest
/// notarize or finalize vote for the view before it. The block builds on that vote's
/// block, which the node's own block cache must hold within [PARENT_TIMEOUT] (else the
/// next such view is tried), and goes out at once; there is no attack once its height
/// would leave epoch 0, or once `votes` closes. `attacked` is set when the attack goes out.
pub(crate) struct Live<P: Simplex> {
    pub(crate) votes: clog::Receiver<PublicKeyOf<P>>,
    pub(crate) after: View,
    pub(crate) term_length: TermLength,
    pub(crate) led: Box<dyn Fn(View) -> bool + Send>,
    pub(crate) attacked: Arc<AtomicBool>,
}

/// An attack's round, parent (its view and digest) and height.
type Target = (Round, (View, Sha256Digest), Height);

/// What a workload puts into the blocks a dissemination builds. Blocks are
/// indexed in the order of [disseminate] and [late_evict]: the first (or only)
/// block is 0, the second conflicting block is 1, and the other blocks of a
/// late eviction follow from 1.
pub(crate) trait Stamps: Send + Sync {
    /// The timestamp of the block of `index`.
    fn timestamp(&self, index: usize) -> u64;

    /// Hears the digest of the block of `index` once it is built.
    fn built(&self, index: usize, digest: Sha256Digest);
}

/// The stamps of a dissemination; without them each block keeps the timestamp
/// it has in the basic targets.
pub(crate) type BlockStamps = Arc<dyn Stamps>;

/// The timestamp of the block of `index`: from `stamps`, else `fallback`.
fn stamp(stamps: Option<&BlockStamps>, index: usize, fallback: u64) -> u64 {
    stamps.map_or(fallback, |stamps| stamps.timestamp(index))
}

/// Tells `stamps` that the block of `index` was built.
fn built<P: Simplex>(stamps: Option<&BlockStamps>, index: usize, block: &B<P>) {
    if let Some(stamps) = stamps {
        stamps.built(index, block.digest());
    }
}

impl<P: Simplex> Live<P> {
    /// The target of the attack; `None` when there is none.
    async fn target(
        mut self,
        context: &deterministic::Context,
        blocks: &Mailbox<PublicKeyOf<P>, B<P>>,
    ) -> Option<Target> {
        loop {
            let (_, message) = self.votes.recv().await.ok()?;
            let proposal = match Vote::<SchemeOf<P>, Sha256Digest>::decode(message) {
                Ok(Vote::Notarize(vote)) => vote.proposal,
                Ok(Vote::Finalize(vote)) => vote.proposal,
                _ => continue,
            };
            let Some(view) = proposal.round.view().get().checked_add(1).map(View::new) else {
                continue;
            };
            if proposal.round.epoch() != Epoch::zero()
                || view <= self.after
                || !view.is_term_start(self.term_length)
                || !(self.led)(view)
            {
                continue;
            }
            // Each view is tried once.
            self.after = view;
            let parent = select! {
                block = blocks.subscribe(proposal.payload) => block.ok(),
                _ = context.sleep(PARENT_TIMEOUT) => None,
            };
            let Some(parent) = parent else {
                continue;
            };
            // No block above the last height of epoch 0 is accepted.
            if parent.height().get() >= BLOCKS_PER_EPOCH.get() - 1 {
                return None;
            }
            let height = parent.height().next();
            let round = Round::new(Epoch::zero(), view);
            // The caller disseminates the target before it next yields.
            self.attacked.store(true, Ordering::Relaxed);
            return Some((round, (proposal.round.view(), proposal.payload), height));
        }
    }
}

/// Starts the byzantine block-disseminator on channel 2 for `byzantine`.
///
/// `attack_view` must be a view `byzantine` leads whose parent is the genesis
/// block; `genesis` is that genesis block's digest. If `byzantine` is not the
/// elected leader of `attack_view`, honest replicas reject the fabricated
/// proposals (their embedded leader will not match) and the run proceeds as if
/// no block were proposed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn start<P: Simplex>(
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    scheme: SchemeOf<P>,
    byzantine: PublicKeyOf<P>,
    participants: Vec<PublicKeyOf<P>>,
    vote_sender: Sender<PublicKeyOf<P>, deterministic::Context>,
    genesis: Sha256Digest,
    attack_view: View,
    fault: MarshalBroadcastFault,
    height_offset: HeightOffset,
    pressure: PressureSlot<P>,
    stamps: Option<BlockStamps>,
) {
    let (broadcast_sender, broadcast_receiver) = oracle
        .control(byzantine.clone())
        .register(2, TEST_QUOTA)
        .await
        .expect("byzantine block-gossip channel registration failed");
    let broadcast = (
        broadcast_sender,
        clog::wrap(&context, &byzantine, broadcast_receiver),
    );
    // The gossip engine detaches: it stops once the dissemination is done.
    drop(start_with::<P>(
        context,
        oracle,
        scheme,
        byzantine,
        participants,
        vote_sender,
        broadcast,
        None,
        Attack::Genesis {
            view: attack_view,
            genesis,
        },
        fault,
        height_offset,
        false,
        pressure,
        stamps,
    ));
}

/// The block-disseminator of [start] on `byzantine`'s registered `broadcast` channel:
/// it disseminates one block where `attack` says, under `fault`, at the height
/// `height_offset` forges. Returns the gossip
/// engine's task; `marker` is set when that task first polls its receiver. The engine
/// stops once the dissemination is done, or there is none, unless `linger` keeps it
/// running, sending nothing more, for the rest of the run. Under
/// [MarshalBroadcastFault::LateEvict] a genesis attack publishes its plan to the
/// [Pressure](super::cache_pressure::Pressure) `pressure` holds when it wakes (none
/// when the slot is empty) and the engine runs for the rest of the run. With
/// `stamps`, each block takes its timestamp from them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_with<P: Simplex>(
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    scheme: SchemeOf<P>,
    byzantine: PublicKeyOf<P>,
    participants: Vec<PublicKeyOf<P>>,
    vote_sender: Sender<PublicKeyOf<P>, deterministic::Context>,
    (broadcast_sender, broadcast_receiver): (
        Sender<PublicKeyOf<P>, deterministic::Context>,
        clog::Receiver<PublicKeyOf<P>>,
    ),
    marker: Option<Marker>,
    attack: Attack<P>,
    fault: MarshalBroadcastFault,
    height_offset: HeightOffset,
    linger: bool,
    pressure: PressureSlot<P>,
    stamps: Option<BlockStamps>,
) -> Handle<()> {
    let mut vote_sender = Counting::new(vote_sender, ANNOUNCE_ACTOR);
    let (gossip, mailbox) = gossip_engine::<P>(
        &context,
        oracle,
        &byzantine,
        (broadcast_sender, broadcast_receiver),
        marker,
    );

    let honest: Vec<PublicKeyOf<P>> = participants
        .iter()
        .enumerate()
        .filter(|(idx, _)| *idx != BYZANTINE_IDX)
        .map(|(_, key)| key.clone())
        .collect();

    // The gossip engine was spawned under this context, so the disseminating
    // task must run from a sibling: a task's exit aborts the supervision
    // subtree of the context it was spawned from.
    context
        .child("disseminate")
        .spawn(move |context| async move {
            let target = match attack {
                Attack::Genesis { view, genesis } => {
                    context.sleep(DISSEMINATE_DELAY).await;
                    let round = Round::new(Epoch::zero(), view);
                    let target = (round, (View::zero(), genesis), Height::new(view.get()));
                    if fault == MarshalBroadcastFault::LateEvict {
                        late_evict::<P>(
                            &context,
                            &scheme,
                            byzantine.clone(),
                            &honest,
                            &mut vote_sender,
                            &mailbox,
                            target,
                            &pressure,
                            stamps.as_ref(),
                        )
                        .await;
                        // The engine runs while its mailbox lives.
                        std::future::pending::<()>().await;
                    }
                    Some(target)
                }
                Attack::Live(live) => live.target(&context, &mailbox).await,
            };
            let fault = match fault {
                MarshalBroadcastFault::LateEvict => MarshalBroadcastFault::Partition,
                fault => fault,
            };
            if let Some(target) = target {
                disseminate::<P>(
                    &scheme,
                    byzantine,
                    &honest,
                    &mut vote_sender,
                    &mailbox,
                    target,
                    fault,
                    height_offset,
                    stamps.as_ref(),
                );
            }
            if linger {
                // The engine runs while its mailbox lives.
                std::future::pending::<()>().await;
            }
        });
    gossip
}

/// Starts `byzantine`'s gossip engine on its registered block-gossip channel
/// and returns the engine's task and mailbox; the engine runs while the
/// mailbox lives. `marker` is set when the task first polls its receiver.
fn gossip_engine<P: Simplex>(
    context: &deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    byzantine: &PublicKeyOf<P>,
    (broadcast_sender, broadcast_receiver): (
        Sender<PublicKeyOf<P>, deterministic::Context>,
        clog::Receiver<PublicKeyOf<P>>,
    ),
    marker: Option<Marker>,
) -> (Handle<()>, Mailbox<PublicKeyOf<P>, B<P>>) {
    let (engine, mailbox) = commonware_broadcast::buffered::Engine::new(
        context.child("broadcast"),
        commonware_broadcast::buffered::Config {
            name: byzantine.clone(),
            mailbox_size: NZUsize!(100),
            deque_size: 10,
            priority: false,
            codec_config: (),
            peer_provider: oracle.manager(),
            blocker: oracle.control(byzantine.clone()),
            strategy: Sequential,
        },
    );
    let gossip = engine.start((
        Counting::new(broadcast_sender, GOSSIP_ACTOR),
        MarkedReceiver::new(broadcast_receiver, marker),
    ));
    (gossip, mailbox)
}

/// Where a leading Disrupter publishes its blocks ([`Publisher`]): each is
/// built as an honest leader builds it, on the certified parent at the next
/// height, recorded in the run's block contexts as an honest builder records
/// its blocks, and gossiped on the Byzantine node's block channel.
///
/// A publisher serves the Disrupter of one epoch. Its genesis is the epoch's
/// anchor: the genesis block in epoch 0, else the block at the last height of
/// the epoch before, from which the engines of the epoch start. The Disrupter
/// counts heights from its genesis, at height 0, so the publisher adds the
/// anchor's height to every parent height it is given.
pub(crate) struct LeadPublisher<P: Simplex> {
    mailbox: Mailbox<PublicKeyOf<P>, B<P>>,
    epocher: FixedEpocher,
    anchor: (Sha256Digest, Height),
    block_contexts: BlockContextRegistry<Ctx<P>>,
}

impl<P: Simplex> LeadPublisher<P> {
    /// Registers `byzantine`'s block-gossip channel and starts its gossip
    /// engine, which runs while a publisher over it lives. Returns the
    /// publisher of epoch 0 of `epocher`, whose anchor is the genesis block
    /// `genesis`; `block_contexts` is the run's registry of the blocks built.
    pub(crate) async fn start(
        context: deterministic::Context,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        byzantine: &PublicKeyOf<P>,
        epocher: FixedEpocher,
        genesis: Sha256Digest,
        block_contexts: BlockContextRegistry<Ctx<P>>,
    ) -> Self {
        let (broadcast_sender, broadcast_receiver) = oracle
            .control(byzantine.clone())
            .register(2, TEST_QUOTA)
            .await
            .expect("byzantine block-gossip channel registration failed");
        let broadcast = (
            broadcast_sender,
            clog::wrap(&context, byzantine, broadcast_receiver),
        );
        let (_, mailbox) = gossip_engine::<P>(&context, oracle, byzantine, broadcast, None);
        Self {
            mailbox,
            epocher,
            anchor: (genesis, Height::zero()),
            block_contexts,
        }
    }

    /// The publisher of `epoch` on the same gossip engine, whose anchor is the
    /// block `anchor` (the genesis block for epoch 0).
    pub(crate) fn of_epoch(&self, epoch: Epoch, anchor: Sha256Digest) -> Self {
        let height = epoch.previous().map_or(Height::zero(), |previous| {
            self.epocher
                .last(previous)
                .expect("a fixed epocher bounds every epoch")
        });
        Self {
            mailbox: self.mailbox.clone(),
            epocher: self.epocher.clone(),
            anchor: (anchor, height),
            block_contexts: self.block_contexts.clone(),
        }
    }
}

impl<P: Simplex> Publisher<PublicKeyOf<P>> for LeadPublisher<P> {
    fn genesis(&self) -> Sha256Digest {
        self.anchor.0
    }

    fn publish(
        &self,
        round: Round,
        leader: &PublicKeyOf<P>,
        (parent_view, parent, height): (View, Sha256Digest, u64),
        seed: u64,
        recipients: Recipients<PublicKeyOf<P>>,
    ) -> Option<Sha256Digest> {
        let height = self.anchor.1.get().checked_add(height)?;
        let block = lead_block::<P>(
            &self.block_contexts,
            &self.epocher,
            round,
            leader.clone(),
            (parent_view, parent, height),
            seed,
        )?;
        let digest = block.digest();
        self.mailbox.broadcast(recipients, ready(block));
        reach::record(if round.epoch().is_zero() {
            LED_IN_FIRST_EPOCH
        } else {
            LED_IN_LATER_EPOCH
        });
        Some(digest)
    }
}

/// The block `leader` proposes for `round` on the block of `parent` (its
/// view, digest and height), at the next height, with timestamp `seed`, its
/// context recorded in `block_contexts`; `None` when that height is outside
/// the round's epoch under `epocher`, as no block there is accepted.
fn lead_block<P: Simplex>(
    block_contexts: &BlockContextRegistry<Ctx<P>>,
    epocher: &FixedEpocher,
    round: Round,
    leader: PublicKeyOf<P>,
    (parent_view, parent, height): (View, Sha256Digest, u64),
    seed: u64,
) -> Option<B<P>> {
    let height = Height::new(height.checked_add(1)?);
    if epocher.containing(height)?.epoch() != round.epoch() {
        return None;
    }
    let context = Ctx::<P> {
        round,
        leader,
        parent: (parent_view, parent),
    };
    let block = B::<P>::new::<Sha256>(context, parent, height, seed);
    block_contexts.record(block.digest(), block.context.clone());
    block_contexts.record_height(block.digest(), height);
    Some(block)
}

/// The genesis attack of [MarshalBroadcastFault::LateEvict] on `target`, at the
/// target's own height: publishes the plan to the victim's handle in `pressure`
/// (when there is one), delivers the block and its notarize vote to every honest
/// replica but the victim, and sends the vote to the victim [LATE_ANNOUNCE] later.
#[allow(clippy::too_many_arguments)]
async fn late_evict<P: Simplex>(
    context: &deterministic::Context,
    scheme: &SchemeOf<P>,
    byzantine: PublicKeyOf<P>,
    honest: &[PublicKeyOf<P>],
    vote_sender: &mut Counting<Sender<PublicKeyOf<P>, deterministic::Context>>,
    mailbox: &Mailbox<PublicKeyOf<P>, B<P>>,
    (round, (parent_view, parent), height): Target,
    pressure: &PressureSlot<P>,
    stamps: Option<&BlockStamps>,
) {
    let Some((victim, early)) = honest.split_last() else {
        return;
    };
    let build = |index: usize, fallback: u64| -> B<P> {
        let block_context = Ctx::<P> {
            round,
            leader: byzantine.clone(),
            parent: (parent_view, parent),
        };
        let block = B::<P>::new::<Sha256>(
            block_context,
            parent,
            height,
            stamp(stamps, index, fallback),
        );
        built::<P>(stamps, index, &block);
        block
    };
    let block = build(0, 0);
    let others: Vec<B<P>> = (0..DEQUE_SIZE as u64)
        .map(|i| build(1 + i as usize, 5_000 + i))
        .collect();
    let victim_pressure = pressure.lock().clone();
    if let Some(victim_pressure) = victim_pressure {
        victim_pressure.publish(Plan {
            leader: byzantine.clone(),
            digest: block.digest(),
            block: block.encode().into(),
            others: others
                .iter()
                .map(|other| (other.digest(), other.encode().into()))
                .collect(),
        });
    }
    mailbox.broadcast(Recipients::Some(early.to_vec()), ready(block.clone()));
    let proposal = Proposal::new(round, parent_view, block.digest());
    let Some(vote) = Notarize::sign(scheme, proposal) else {
        return;
    };
    let message = Vote::<SchemeOf<P>, Sha256Digest>::Notarize(vote).encode();
    let _ = vote_sender.send(Recipients::Some(early.to_vec()), message.clone(), true);
    context.sleep(LATE_ANNOUNCE).await;
    let _ = vote_sender.send(Recipients::One(victim.clone()), message, true);
}

/// Disseminates the block `target` describes, as `byzantine` to the `honest`
/// replicas, under `fault`, at the height `height_offset` forges.
#[allow(clippy::too_many_arguments)]
fn disseminate<P: Simplex>(
    scheme: &SchemeOf<P>,
    byzantine: PublicKeyOf<P>,
    honest: &[PublicKeyOf<P>],
    vote_sender: &mut Counting<Sender<PublicKeyOf<P>, deterministic::Context>>,
    mailbox: &Mailbox<PublicKeyOf<P>, B<P>>,
    (round, (parent_view, parent), height): Target,
    fault: MarshalBroadcastFault,
    height_offset: HeightOffset,
    stamps: Option<&BlockStamps>,
) {
    let height = height_offset.apply(height);
    let forged = || {
        if height_offset != HeightOffset::Zero {
            byzantine::record(FORGED_HEIGHT_ACTOR);
        }
    };
    let build = move |index: usize, fallback: u64| -> B<P> {
        let block_context = Ctx::<P> {
            round,
            leader: byzantine.clone(),
            parent: (parent_view, parent),
        };
        let block = B::<P>::new::<Sha256>(
            block_context,
            parent,
            height,
            stamp(stamps, index, fallback),
        );
        built::<P>(stamps, index, &block);
        block
    };
    let announce = |sender: &mut Counting<Sender<PublicKeyOf<P>, deterministic::Context>>,
                    block: &B<P>,
                    to: Recipients<PublicKeyOf<P>>| {
        let proposal = Proposal::new(round, parent_view, block.digest());
        if let Some(vote) = Notarize::sign(scheme, proposal) {
            let message = Vote::<SchemeOf<P>, Sha256Digest>::Notarize(vote).encode();
            let _ = sender.send(to, message, true);
        }
    };

    match fault {
        MarshalBroadcastFault::Omit => {
            // Announce the block to every honest replica but never gossip it.
            let block = build(0, 0);
            announce(vote_sender, &block, Recipients::Some(honest.to_vec()));
        }
        MarshalBroadcastFault::Partition => {
            // Deliver to every honest replica but the last; it backfills.
            let block = build(0, 0);
            let served = if honest.len() > 1 {
                honest[..honest.len() - 1].to_vec()
            } else {
                honest.to_vec()
            };
            mailbox.broadcast(Recipients::Some(served.clone()), ready(block.clone()));
            forged();
            announce(vote_sender, &block, Recipients::Some(served));
        }
        MarshalBroadcastFault::Equivocate => {
            // Two conflicting blocks (distinct timestamps -> distinct
            // digests) to disjoint honest sets, each with its own proposal.
            let (first, rest) = honest.split_at(1.min(honest.len()));
            let block_a = build(0, 0);
            let block_b = build(1, 1);
            if !first.is_empty() {
                mailbox.broadcast(Recipients::Some(first.to_vec()), ready(block_a.clone()));
                forged();
                announce(vote_sender, &block_a, Recipients::Some(first.to_vec()));
            }
            if !rest.is_empty() {
                mailbox.broadcast(Recipients::Some(rest.to_vec()), ready(block_b.clone()));
                forged();
                announce(vote_sender, &block_b, Recipients::Some(rest.to_vec()));
            }
        }
        MarshalBroadcastFault::LateEvict => {
            unreachable!("the attack task handles LateEvict before disseminating")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            app::ApplicationChoice, invariants::HeaderMismatchInvariant,
            twins::stack::MarshalChoice,
        },
        *,
    };
    use commonware_consensus_fuzz_core::SimplexCertificateMock;
    use commonware_runtime::Runner as _;
    use commonware_utils::NZU64;

    /// A leading Disrupter's block carries the context, parent and height an
    /// honest marshal checks, and its seed tells two blocks of one round apart.
    #[test]
    fn a_lead_block_builds_on_its_parent_at_the_next_height() {
        let executor = deterministic::Runner::seeded(7);
        executor.start(|mut context| async move {
            let (participants, _) = SimplexCertificateMock::setup(&mut context, b"lead_block", 4);
            let leader = participants[0].clone();
            let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);
            let round = Round::new(Epoch::zero(), View::new(6));
            let parent = Sha256Digest::from([3u8; 32]);
            let registry = BlockContextRegistry::default();
            let block = lead_block::<SimplexCertificateMock>(
                &registry,
                &epocher,
                round,
                leader.clone(),
                (View::new(4), parent, 2),
                11,
            )
            .expect("height 3 is in epoch 0");
            assert_eq!(block.context.round, round);
            assert_eq!(block.context.leader, leader);
            assert_eq!(block.context.parent, (View::new(4), parent));
            assert_eq!(block.parent, parent);
            assert_eq!(block.height(), Height::new(3));
            // Its context is recorded for the header checks.
            assert_eq!(registry.get(&block.digest()), Some(block.context.clone()));
            let other = lead_block::<SimplexCertificateMock>(
                &registry,
                &epocher,
                round,
                leader.clone(),
                (View::new(4), parent, 2),
                12,
            )
            .expect("height 3 is in epoch 0");
            assert_ne!(block.digest(), other.digest());
            // The last height of epoch 0 is the highest a block can take.
            let last = BLOCKS_PER_EPOCH.get() - 1;
            assert!(
                lead_block::<SimplexCertificateMock>(
                    &registry,
                    &epocher,
                    round,
                    leader.clone(),
                    (View::new(4), parent, last - 1),
                    11
                )
                .is_some()
            );
            assert!(
                lead_block::<SimplexCertificateMock>(
                    &registry,
                    &epocher,
                    round,
                    leader,
                    (View::new(4), parent, last),
                    11
                )
                .is_none()
            );
        });
    }

    /// A block of an epoch above 0 takes a height of that epoch only: above
    /// the last height of the epoch before and at most the epoch's last.
    #[test]
    fn a_lead_block_stays_inside_its_rounds_epoch() {
        let executor = deterministic::Runner::seeded(7);
        executor.start(|mut context| async move {
            let (participants, _) =
                SimplexCertificateMock::setup(&mut context, b"lead_block_epochs", 4);
            let leader = participants[0].clone();
            // Epoch 1 spans heights 4..=7.
            let epocher = FixedEpocher::new(NZU64!(4));
            let round = Round::new(Epoch::new(1), View::new(2));
            let parent = Sha256Digest::from([3u8; 32]);
            let registry = BlockContextRegistry::default();
            let at = |height: u64, round: Round| {
                lead_block::<SimplexCertificateMock>(
                    &registry,
                    &epocher,
                    round,
                    leader.clone(),
                    (View::new(1), parent, height),
                    11,
                )
                .map(|block| block.height().get())
            };
            assert_eq!(at(3, round), Some(4));
            assert_eq!(at(6, round), Some(7));
            assert_eq!(at(7, round), None);
            // A round of epoch 0 takes no height of epoch 1.
            assert_eq!(at(3, Round::new(Epoch::zero(), View::new(2))), None);
        });
    }

    /// The publisher of an epoch above 0 names that epoch's anchor as its
    /// genesis and builds on the anchor at the first height of the epoch,
    /// counting the Disrupter's heights from the anchor.
    #[test]
    fn an_epoch_publisher_builds_on_its_anchor() {
        let executor = deterministic::Runner::seeded(7);
        executor.start(|mut context| async move {
            reach::reset();
            let (participants, _) =
                SimplexCertificateMock::setup(&mut context, b"lead_publisher_epochs", 4);
            let mut oracle = super::super::twins::stack::setup_network::<SimplexCertificateMock>(
                context.child("network"),
                participants.clone(),
            )
            .await;
            super::super::twins::stack::setup_network_links::<SimplexCertificateMock>(
                &mut oracle,
                &participants,
            )
            .await;
            let registry = BlockContextRegistry::default();
            let genesis = Sha256Digest::from([1u8; 32]);
            let anchor = Sha256Digest::from([2u8; 32]);
            // Epoch 1 spans heights 4..=7; its anchor is height 3.
            let first = LeadPublisher::<SimplexCertificateMock>::start(
                context.child("lead_publisher"),
                &oracle,
                &participants[0],
                FixedEpocher::new(NZU64!(4)),
                genesis,
                registry.clone(),
            )
            .await;
            let second = first.of_epoch(Epoch::new(1), anchor);
            assert_eq!(first.genesis(), genesis);
            assert_eq!(second.genesis(), anchor);
            let round = Round::new(Epoch::new(1), View::new(1));
            let digest = second
                .publish(
                    round,
                    &participants[0],
                    (View::zero(), anchor, 0),
                    11,
                    Recipients::All,
                )
                .expect("height 4 is in epoch 1");
            let context = registry.get(&digest).expect("the block is recorded");
            assert_eq!(context.round, round);
            assert_eq!(context.parent, (View::zero(), anchor));
            // A parent three heights above the anchor gives the last height
            // of epoch 1; one four above gives a height of epoch 2.
            assert!(
                second
                    .publish(
                        round,
                        &participants[0],
                        (View::zero(), anchor, 3),
                        11,
                        Recipients::All,
                    )
                    .is_some()
            );
            assert!(
                second
                    .publish(
                        round,
                        &participants[0],
                        (View::zero(), anchor, 4),
                        11,
                        Recipients::All,
                    )
                    .is_none()
            );
            // The publisher of epoch 0 counts from genesis at height 0.
            assert!(
                first
                    .publish(
                        Round::new(Epoch::zero(), View::new(1)),
                        &participants[0],
                        (View::zero(), genesis, 0),
                        11,
                        Recipients::All,
                    )
                    .is_some()
            );
            assert_eq!(reach::count(LED_IN_FIRST_EPOCH), 1);
            assert_eq!(reach::count(LED_IN_LATER_EPOCH), 2);
        });
    }

    /// A planted control of the header checks on a Disrupter-led block: a
    /// deferred node that verified the block under a header other than its
    /// embedded one, and whose certification then fails, fails the run, since
    /// the published block's context is recorded.
    #[test]
    #[should_panic(
        expected = "marshal invariant violated: certification reused a header-scoped verification \
                    rejection"
    )]
    fn a_mismatched_header_on_a_lead_block_fails_the_header_check() {
        let executor = deterministic::Runner::seeded(7);
        executor.start(|mut context| async move {
            let (participants, _) = SimplexCertificateMock::setup(&mut context, b"lead_header", 4);
            let registry = BlockContextRegistry::default();
            let round = Round::new(Epoch::zero(), View::new(6));
            let parent = Sha256Digest::from([3u8; 32]);
            let block = lead_block::<SimplexCertificateMock>(
                &registry,
                &FixedEpocher::new(BLOCKS_PER_EPOCH),
                round,
                participants[0].clone(),
                (View::new(4), parent, 2),
                11,
            )
            .expect("height 3 is in epoch 0");
            let invariant = HeaderMismatchInvariant::<SimplexCertificateMock, ()>::new(
                ApplicationChoice::AlwaysAccept,
                (),
                |_, _, _| false,
                registry,
                MarshalChoice::Deferred,
                "test".into(),
            );
            let mut header = block.context.clone();
            header.parent.0 = View::new(5);
            invariant.record_verify(header, block.digest());
            invariant.check_certification(round, block.digest(), false);
        });
    }
}
