//! Multi-node marshal end-to-end harness runner.
//!
//! Runs `N4F1C3` (three honest validators plus one byzantine `Disrupter`)
//! over the simulated network and reuses the shared fuzz infrastructure
//! (`setup_network`-style helpers, the byzantine `Disrupter`, strategy
//! sampling) with [`MarshalDisrupterInput`]. The honest validators are
//! parametrized by the *marshal sink* instead of the reporter sink: each runs a
//! Simplex engine whose `reporter` is its marshal wrapper, which forwards
//! consensus activity to marshal, and marshal delivers ordered finalized blocks
//! to a downstream [`Application`] sink.
//!
//! Liveness check uses simulated-network topology changes ([`apply_partition`])
//! rather than MITM message interception:
//!
//! - Phase 1 (pre-GST): a sampled network partition is held for [`FAULT_PHASE`]
//!   while the byzantine `Disrupter` runs. If every honest marshal delivers the
//!   target number of ordered finalized blocks (`required_containers`, sampled
//!   within a single-epoch bound; see `MAX_REQUIRED`) during this phase, the
//!   run passes.
//! - GST: the network heals (`apply_partition(None)`); the `Disrupter` stays
//!   active (its faults are not gated by GST).
//! - Phase 2 (post-GST): each honest marshal must reach its target (`required`,
//!   or baseline + 1 unless already at `MAX_REQUIRED`) within the marshal
//!   runner's post-GST budget; failure to make progress panics with a per-node
//!   diagnostic. Only the pinned extensions get this verdict: under a sampled
//!   extension (see `Liveness`) the window closes silently and the run checks
//!   safety only.
//!
//! Safety invariants then assert in-order delivery and cross-node agreement.
//!
//! A `_crash` target arms one crash (see [`Crashed`](super::Crashed)) with
//! Blackout's shape: the run is connected for a lead-in, then holds a cut (the
//! input's own, or one the plan draws) that leaves the crashed honest node on a
//! side without a quorum. That node runs every task under one node task, and its
//! application may be slow to acknowledge, so that it crashes with deliveries
//! its marshal has not processed. At the planned time the runner aborts that
//! task and awaits it, waits until the node's storage is free, and after the
//! planned downtime starts the node again on the same storage, the same
//! application sink and fresh network registrations, behind the cut, before
//! GST. Phase 1 then lasts until GST without the early exit, so every crash run
//! heals and, under the pinned extensions, requires every honest node, the
//! restarted one included, to progress. The delivery check gets a restart
//! marker for the node: its new incarnation may replay from the height its
//! marshal recovered, never above its last delivery, and with the digests it
//! delivered before. On the coding stack the node's shard engine restarts with
//! it, empty: the shard checks (RD-1, RB-1 and RB-2) judge its first
//! incarnation just before the abort and its new one at the end, and RB-2
//! judges each engine only on blocks that engine held.
//!
//! Generic over the consensus scheme `P`, so the same driver serves every
//! certificate scheme (the fuzz targets use the cheap `SimplexCertificateMock`
//! rather than real threshold signatures).
//!
//! # Adversary scope
//!
//! The marshal-backed honest engines run at `Epoch::zero()`: marshal's epoch
//! check ties the consensus epoch to `epocher.containing(height)`, and the
//! harness `FixedEpocher(20)` maps the low test heights to epoch 0. So the
//! standard Byzantine actor is started via [`start_disrupter_with_epoch`] with
//! `Epoch::zero()` (the consensus-wide `commonware_consensus_fuzz_core::EPOCH` is left unchanged).
//! Coding uses the Commitment-typed [`coding_disrupter`] actor, which also emits
//! messages at epoch 0.
//!
//! Each actor's votes share both the epoch and payload type with its honest
//! engines, so both are fully in-epoch equivocating adversaries. The three
//! honest validators must still deliver the target number of ordered blocks.

use super::{
    MAX_REQUIRED,
    app::{
        AlwaysAcceptBlockBuilderApp, ApplicationChoice, BlockContextRegistry, DeliveryReporter,
        FaultyConfig, NodeRole, SelectedBlockBuilderApp,
    },
    block_disrupter::{self, HeightOffset, MarshalBroadcastFault},
    cache_pressure::empty_slot,
    coding_disrupter::{self, CodingFaults, ExtendedPoison, LeaderLog, PoisonRecords, ShardBurst},
    coding_stack::{
        self, CodingB, CodingCtx, CommitmentOf, DigestLookups, SHARD_RECORDS, ShardsMailbox,
        coding_genesis, coding_marshaled, sample_shards_mailbox_size,
        setup_validator_coding_recorded, start_engine_coding_with_networks,
    },
    crash, gray,
    input::{MAX_ANCESTRY_DEPTH, MAX_TWINS_ROUNDS, MarshalDisrupterInput},
    invariants::{
        self, CertificationAgreementInvariant, HeaderMismatchInvariant, Liveness, RecoveryBracket,
        Restart,
    },
    poison_tape,
    ring::{NoWorkload, StandardWorkload},
    rollback::{self, Schedule},
    trusted::{self, CodingActor, CodingReads, StandardActor, StandardReads},
    twins::{
        B, Ctx, ObservedMarshal, PublicKeyOf, SchemeOf,
        stack::{
            DeferredMarshal, InlineMarshal, MarshalChoice, TwinsBlockBuilder, TwinsMarshal,
            genesis_block, register_engine_networks, setup_network, setup_network_links,
            setup_validator_tapped, start_engine_with,
        },
    },
};
use commonware_actor::{Feedback, Unreliable};
use commonware_codec::DecodeExt as _;
use commonware_consensus::{
    Block, CertifiableBlock as _, Handoff, Reporter, Viewable as _,
    marshal::{
        Start,
        core::{Mailbox, Variant},
        mocks::{
            application::Application,
            block::ready,
            harness::{LINK, NUM_VALIDATORS, TEST_QUOTA},
        },
    },
    simplex::{
        Floor,
        elector::{Config as ElectorConfig, Elector, Mode as _},
        scheme::Scheme as SimplexScheme,
        types::{Activity, Finalization},
    },
    types::{Epoch, Height, Participant, Round, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    BYZANTINE_IDX, FAULT_PHASE, NetworkChannels, PINNED_OPTIMISTIC_VIEWS, clog,
    continuation::{
        Channel, Hook, ReplicaTap, gate, tap_automaton, tap_blocker, tap_elector, tap_finalized,
        tap_reporter,
    },
    durability::{DurabilityTap, ReportedArtifacts, check_reported_durable},
    fault_budget::{self, Fault},
    gray_failure::GrayController,
    journaled_votes, journaled_votes_with_digest,
    network::{ActivityKind, CertificatePoison, CertificatePoisonReceiver},
    progress::{self, HealMode, Phase, TargetPolicy},
    simplex::Simplex,
    slow, start_disrupter_with_epoch, state_bounds,
    strategy::StrategyChoice,
    utils::{Partition, SetPartition, apply_partition},
    yielding_sync,
};
use commonware_cryptography::{
    Committable as _, Digest, Digestible,
    certificate::{ConstantProvider, Scheme as CertificateScheme},
    sha256::Digest as Sha256Digest,
};
use commonware_p2p::{CheckedSender, LimitedSender, Recipients, simulated::Link};
use commonware_resolver::p2p::mocks::{Message as ResolverMessage, Payload as ResolverPayload};
use commonware_runtime::{
    Clock, Handle, IoBufs, Metrics as _, Runner, Spawner as _, Supervisor as _, deterministic,
    reschedule,
};
use commonware_utils::{
    FuzzRng, NZUsize, SystemTimeExt as _,
    channel::{fallible::OneshotExt as _, oneshot},
    probability,
    sequence::U64,
    sync::Mutex,
};
use rand::RngExt as _;
use std::{
    collections::BTreeSet,
    fmt,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Marshal backlog for the disrupter and coding configurations.
///
/// Pending-ack invariant coverage uses the Twins target's reachable windows.
const MAX_PENDING_ACKS: NonZeroUsize = NZUsize!(64);
/// Marshal's post-GST recovery budget on its ordinary simulated links.
pub(super) const MARSHAL_LIVENESS_WINDOW: Duration = Duration::from_secs(360);

/// Poll interval for observing marshal delivery progress.
pub(super) const POLL: Duration = Duration::from_millis(50);

/// Reports a post-GST stall: the honest nodes that missed their target, and the
/// per-node progress diagnostic.
type StallReport<'a> = &'a dyn Fn(&[usize], &str);

/// The durability tap of an honest validator: the signer whose own votes it
/// records, and the record.
type Durability<D> = Option<(Participant, Arc<Mutex<ReportedArtifacts<D>>>)>;

/// The start of the failure message of a run that makes no progress after its
/// GST.
const NO_POST_GST_PROGRESS: &str = "marshal: no post-GST progress";

/// Honest validator whose certificate backfill the poison target attacks. The
/// degraded-network path degrades the last participant's links, so this is the
/// node that falls behind and backfills.
const POISON_IDX: usize = NUM_VALIDATORS as usize - 1;

/// Payload of the notarization the poisoned response serves. No node proposes
/// it, so no node can supply the block behind it.
const UNAVAILABLE_PAYLOAD: Sha256Digest = Sha256Digest([0xEE; 32]);

/// Views led by [`BYZANTINE_IDX`], read from the elector the honest engines run.
///
/// The only views the certificate poison may rewrite. A voter that holds a
/// certificate conflicting with its round's proposal treats the round's leader
/// as an equivocator and blocks it, so a forgery over a view an honest node
/// leads turns that node into a second fault and takes the run past `f = 1`,
/// where no liveness is promised. Reading the schedule from the elector keeps
/// this aligned with the engines if the rotation, shuffle or term length
/// changes; it assumes a certificate-independent schedule, which every elector
/// in this harness has.
pub(super) fn byzantine_led<P: Simplex>(
    scheme: &SchemeOf<P>,
    term_length: TermLength,
) -> impl Fn(View) -> bool + Send + 'static + use<P> {
    let elector = P::elector(term_length, PINNED_OPTIMISTIC_VIEWS).build(scheme.participants());
    move |view| {
        let input = <<P::Elector as ElectorConfig<SchemeOf<P>>>::Elector as Elector<
            SchemeOf<P>,
        >>::Mode::input(None);
        elector.elect(Round::new(Epoch::zero(), view), input)
            == Participant::from_usize(BYZANTINE_IDX)
    }
}

struct MarshalDisrupterInputDebug<'a>(&'a MarshalDisrupterInput);

impl fmt::Debug for MarshalDisrupterInputDebug<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let input = self.0;
        formatter
            .debug_struct("MarshalDisrupterInput")
            .field("raw_bytes_len", &input.raw_bytes.len())
            .field("required_containers", &input.required_containers)
            .field("term_length", &input.term_length)
            .field("optimistic_views", &input.optimistic_views)
            .field("handoff", &input.handoff)
            .field("height_offset", &input.height_offset)
            .field("application", &input.application)
            .field("degraded_network", &input.degraded_network)
            .field("partition", &input.partition)
            .field("strategy", &input.strategy)
            .field("forwarding", &input.forwarding)
            .finish()
    }
}

fn always_accepts<C>(_choice: ApplicationChoice, _config: FaultyConfig, _context: &C) -> bool {
    false
}

/// The lossy link a degraded network gives every edge of the last participant.
pub(super) const fn degraded_link() -> Link {
    Link {
        latency: Duration::from_millis(50),
        jitter: Duration::from_millis(50),
        success_rate: probability!(0.6),
    }
}

async fn apply_degraded_network<P: Simplex>(
    oracle: &mut commonware_p2p::simulated::Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
) {
    let Some(victim) = participants.last() else {
        return;
    };
    let victim_idx = participants.len() - 1;
    let degraded = degraded_link();
    for (peer_idx, peer) in participants.iter().enumerate().take(victim_idx) {
        oracle.remove_link(victim.clone(), peer.clone()).await.ok();
        oracle.remove_link(peer.clone(), victim.clone()).await.ok();
        oracle
            .add_link(
                victim.clone(),
                peer.clone(),
                slow::link(victim_idx, peer_idx, &degraded),
            )
            .await
            .unwrap();
        oracle
            .add_link(
                peer.clone(),
                victim.clone(),
                slow::link(peer_idx, victim_idx, &degraded),
            )
            .await
            .unwrap();
    }
}

/// Highest finalized-block height marshal has delivered to `app`'s sink. The
/// height-0 genesis floor block does not count as progress, so an empty/genesis
/// sink reports 0.
pub(super) fn highest_delivered<B: Block>(app: &Application<B>) -> u64 {
    app.blocks().keys().next_back().map_or(0, |h| h.get())
}

fn targets_reached<B: Block>(apps: &[(usize, Application<B>)], targets: &[(usize, u64)]) -> bool {
    targets.iter().all(|(target_idx, target)| {
        apps.iter()
            .find(|(idx, _)| idx == target_idx)
            .is_some_and(|(_, app)| highest_delivered(app) >= *target)
    })
}

pub(super) async fn wait_for_targets<B: Block>(
    context: &deterministic::Context,
    apps: &[(usize, Application<B>)],
    targets: &[(usize, u64)],
    timeout: Duration,
) -> bool {
    let deadline = context.current() + timeout;
    loop {
        if targets_reached(apps, targets) {
            return true;
        }
        let Ok(remaining) = deadline.duration_since(context.current()) else {
            return false;
        };
        if remaining.is_zero() {
            return false;
        }
        context.sleep(POLL.min(remaining)).await;
    }
}

/// Shared pre-GST / GST / post-GST liveness window, used by both the standard
/// and coding liveness runners. A post-GST window that closes short is a
/// failure only under `Liveness::Checked`.
///
/// Without `gst`, phase 1 lasts [`FAULT_PHASE`] from now and ends early once
/// every honest node reached `required`. With `gst` (a run with a crash or with
/// slow links), it lasts until `gst` and never ends early, so the run always
/// heals and checks progress after it.
#[allow(clippy::too_many_arguments)]
async fn run_liveness_phases<BL, KEY>(
    context: &deterministic::Context,
    oracle: &commonware_p2p::simulated::Oracle<KEY, deterministic::Context>,
    participants: &[KEY],
    honest_apps: &[(usize, Application<BL>)],
    required: u64,
    liveness: Liveness,
    gst: Option<SystemTime>,
    on_stall: Option<StallReport<'_>>,
    stack: &str,
) where
    BL: Block,
    KEY: commonware_cryptography::PublicKey,
{
    // Phase 1: hold the pre-GST network fault until either every honest
    // marshal reaches `required` or the fault phase expires. The root
    // future polls progress directly so timed-out phase-1 watchers do not
    // keep running into the post-GST phase.
    let phase1_targets: Vec<(usize, u64)> = honest_apps
        .iter()
        .map(|(idx, _)| (*idx, required))
        .collect();
    let phase1_early_complete = match gst {
        None => wait_for_targets(context, honest_apps, &phase1_targets, FAULT_PHASE).await,
        Some(gst) => {
            context.sleep_until(gst).await;
            false
        }
    };
    if phase1_early_complete {
        clog::release_all().await;
    }

    if !phase1_early_complete {
        // Highest height deliverable in this single-epoch harness (the
        // epoch-0 boundary). A fast honest node can reach it during the
        // fault phase, so the post-GST target must not exceed it. Record
        // post-GST targets before healing (stable diagnostics): a node below
        // `required` must reach it; one already at/above must advance by one,
        // unless it is already at the epoch boundary.
        let (nodes, baselines): (Vec<usize>, Vec<u64>) = honest_apps
            .iter()
            .map(|(idx, app)| (*idx, highest_delivered(app)))
            .unzip();
        #[allow(unused_mut, reason = "a test seam raises targets")]
        let mut watches = progress::watch(
            &nodes,
            &baselines,
            TargetPolicy::AdvanceAtLeast {
                required,
                cap: Some(MAX_REQUIRED),
            },
        );
        #[cfg(test)]
        seams::raise_phase2_targets(&mut watches);

        // GST heals the network topology and ends the slow links. A run that
        // checks progress gives every pair the loss-free `LINK`, a degraded edge
        // included: post-GST progress is promised only when no honest message is
        // dropped. A safety-only run gives each pair its underlying link back, so
        // its safety is still checked over a lossy link after GST. The byzantine
        // `Disrupter` stays active (its process faults are not gated by GST).
        let mode = if liveness == Liveness::SafetyOnly {
            HealMode::SafetyOnly
        } else {
            HealMode::Progress
        };
        progress::heal(oracle, participants, &LINK, mode).await;

        // Phase 2: each honest marshal must reach its target within the
        // post-GST window.
        let phase = Phase {
            failure: NO_POST_GST_PROGRESS,
            name: "post-gst",
            since: context.current(),
            window: MARSHAL_LIVENESS_WINDOW,
            mode,
        };
        let phase2_targets: Vec<(usize, u64)> = watches
            .iter()
            .map(|watch| (watch.node, watch.target))
            .collect();
        let phase2_complete = wait_for_targets(
            context,
            honest_apps,
            &phase2_targets,
            MARSHAL_LIVENESS_WINDOW,
        )
        .await;
        progress::conclude(
            &phase,
            &watches,
            phase2_complete,
            |node| delivered(honest_apps, node),
            |stall| {
                if let Some(on_stall) = on_stall {
                    on_stall(&stall.missed, &stall.nodes);
                }
                #[cfg(test)]
                seams::push(seams::Event::StallPanic);
                Some(super::twins::stack::stall_state(
                    context,
                    honest_apps,
                    |node| state_bounds::Node::public_key(&participants[node]),
                    stack,
                ))
            },
        );
    }
}

/// The highest height delivered to node `node` among `apps`; 0 for a node
/// without an application there.
pub(super) fn delivered<B: Block>(apps: &[(usize, Application<B>)], node: usize) -> u64 {
    apps.iter()
        .find(|(idx, _)| *idx == node)
        .map_or(0, |(_, app)| highest_delivered(app))
}

/// Spawns the task of one incarnation of a node and returns it with a context
/// under it. Every task spawned from that context, at any depth, descends from
/// the returned task, so aborting the task stops the whole incarnation.
pub(crate) async fn node_task(
    context: &deterministic::Context,
) -> (Handle<()>, deterministic::Context) {
    let (sender, receiver) = oneshot::channel();
    let task = context.child("node").spawn(move |context| async move {
        sender.send_lossy(context);
        std::future::pending::<()>().await;
    });
    let parent = receiver.await.expect("the node task sends its context");
    (task, parent)
}

/// The signer index of an honest node's `scheme`.
pub(super) fn signer_of<P: Simplex>(scheme: &SchemeOf<P>) -> Participant {
    scheme
        .me()
        .and_then(|me| me.signer())
        .expect("an honest node holds signing material")
}

/// Whether a sync started by `read` has finished by `crashed`: it waits
/// [`yielding_sync::turns`] executor iterations, plus one to start and one to
/// finish, and each iteration while it waits advances the clock one cycle.
fn sync_settled(read: SystemTime, crashed: SystemTime) -> bool {
    crashed >= read + deterministic::Config::new().cycle() * (yielding_sync::turns() + 2)
}

/// What a crash victim's marshal answered before the cut: its processed height,
/// the finalizations it returned for its delivered heights, and when.
struct Observed<S: CertificateScheme, C: Digest> {
    processed: Option<Height>,
    finalizations: Vec<(Height, Finalization<S, C>)>,
    at: SystemTime,
}

impl<S: CertificateScheme, C: Digest> Observed<S, C> {
    /// Reads the victim's `mailbox` for every height its `application` was delivered.
    async fn read<V, A>(
        context: &deterministic::Context,
        mailbox: &Mailbox<S, V>,
        application: &Application<A>,
    ) -> Self
    where
        V: Variant<Commitment = C>,
        A: Block,
    {
        let processed = mailbox
            .get_processed()
            .await
            .map(|processed| processed.height());
        let mut finalizations = Vec::new();
        let delivered: BTreeSet<Height> = application
            .delivered()
            .into_iter()
            .map(|(height, _)| height)
            .collect();
        for height in delivered {
            if let Some(finalization) = mailbox.get_finalization(height).await {
                finalizations.push((height, finalization));
            }
        }
        Self {
            processed,
            finalizations,
            at: context.current(),
        }
    }

    /// What of the observation binds the node that was aborted at `crashed`.
    ///
    /// The actor starts a sync of every write in the arm that makes it, but a
    /// finalization written after its block was dispatched may still be in flight
    /// when it is read. A started sync waits [`yielding_sync::turns`] executor
    /// iterations, plus one to start and one to finish, and while it waits it is
    /// ready, so every iteration advances the clock by exactly one cycle. The
    /// finalizations are claimed only when that much time passed between the read
    /// and the abort. Both stacks keep finalizations in immutable archives, whose
    /// started sync is the archive default: it awaits the whole sync, two chained
    /// barriers, before the actor goes on, so the guard is conservative there. An
    /// archive whose started sync runs in the background would need the guard to
    /// cover every barrier that sync chains, a multiple of the turns.
    fn at_crash<A: Block>(
        self,
        crashed: SystemTime,
        application: &Application<A>,
        max_pending_acks: NonZeroUsize,
    ) -> AtCrash<S, C, A::Digest> {
        let delivered = application.delivered();
        let bracket = RecoveryBracket::new(
            self.processed,
            &delivered,
            application.pending_ack_heights().len(),
            max_pending_acks,
        );
        let finalizations = if sync_settled(self.at, crashed) {
            self.finalizations
        } else {
            Vec::new()
        };
        AtCrash {
            bracket,
            delivered,
            finalizations,
        }
    }
}

/// Applies a planted [`seams::CrashPlant::UnjournaledVote`] to what a crash victim
/// reported: its last own notarize vote again, a thousand views later.
#[cfg(test)]
fn plant_reported<D: Ord + Copy>(
    reported: &Mutex<ReportedArtifacts<D>>,
    plant: Option<seams::CrashPlant>,
) {
    if plant == Some(seams::CrashPlant::UnjournaledVote) {
        let mut reported = reported.lock();
        let (view, payload) = *reported
            .notarizes
            .last()
            .expect("the node voted before its crash");
        reported
            .notarizes
            .insert((View::new(view.get() + 1000), payload));
    }
}

/// What a crash victim's marshal must recover: see [`RecoveryBracket`], its delivered
/// blocks, and the finalizations it returned before the cut.
struct AtCrash<S: CertificateScheme, C: Digest, D> {
    bracket: RecoveryBracket,
    delivered: Vec<(Height, D)>,
    finalizations: Vec<(Height, Finalization<S, C>)>,
}

impl<S: CertificateScheme, C: Digest, D: Digest> AtCrash<S, C, D> {
    /// Applies a planted [`seams::CrashPlant`] to what [`Self::check`] compares, at a
    /// height above every one the run reaches.
    #[cfg(test)]
    fn plant(&mut self, plant: Option<seams::CrashPlant>) {
        let beyond = Height::new(u64::from(u32::MAX));
        match plant {
            Some(seams::CrashPlant::LostBlock) => {
                let (_, digest) = *self
                    .delivered
                    .last()
                    .expect("the node delivered a block before its crash");
                self.delivered.push((beyond, digest));
            }
            Some(seams::CrashPlant::LostFinalization) => {
                let (_, finalization) = self
                    .finalizations
                    .first()
                    .cloned()
                    .expect("the node returned a finalization before its crash");
                self.finalizations.push((beyond, finalization));
            }
            _ => {}
        }
    }

    /// Invariant: crash_recovers_durable_state
    ///
    /// Checks the restarted node `idx` that dispatches `from` first, through its new
    /// `mailbox`, before the cut heals: `from` is inside the [`RecoveryBracket`];
    /// every block it delivered above genesis is in its archive with the delivered
    /// digest (the actor dispatches a block only after a sync covers its write); and
    /// every finalization it returned before the cut is still returned. The archives
    /// of these stacks are immutable, so nothing was pruned.
    async fn check<V>(&self, idx: usize, from: Height, mailbox: &Mailbox<S, V>, stack: &str)
    where
        V: Variant<Commitment = C>,
        V::Block: Digestible<Digest = D>,
    {
        self.bracket.check(idx, from, stack);
        let mut seen = BTreeSet::new();
        for (height, digest) in &self.delivered {
            if height.is_zero() || !seen.insert(*height) {
                continue;
            }
            let restored = mailbox.get_block(*height).await.map(|block| block.digest());
            assert!(
                restored == Some(*digest),
                "Invariant violation: node{idx} lost the block it delivered at height {} \
                 across its crash: {restored:?}; stack={stack}",
                height.get(),
            );
        }
        for (height, finalization) in &self.finalizations {
            let restored = mailbox.get_finalization(*height).await;
            assert!(
                restored.as_ref().is_some_and(|restored| {
                    restored.round() == finalization.round()
                        && restored.proposal.payload == finalization.proposal.payload
                }),
                "Invariant violation: node{idx} lost the finalization it returned at height {} \
                 before its crash; stack={stack}",
                height.get(),
            );
        }
    }
}

/// Crypto: `P` (target uses `SimplexCertificateMock`). Marshal: standard,
/// deferred. Cluster: `N4F1C3`, disrupter only (no Twins). Liveness: checked
/// under the pinned extensions, else safety only. App: fixed always-accept.
pub fn fuzz_marshal_standard_disrupter<P: Simplex>(input: MarshalDisrupterInput) {
    let _ = run_standard_disrupter::<P>(input, None, None, None);
}

/// [`fuzz_marshal_standard_disrupter`] with the inline wrapper instead of the
/// deferred one: the same input, cluster, faults and checks. Crypto: `P`.
/// Marshal: standard, inline.
pub fn fuzz_marshal_standard_inline_disrupter<P: Simplex>(input: MarshalDisrupterInput) {
    let _ = run_standard_disrupter_with::<P, InlineMarshal>(
        MarshalChoice::Inline,
        input,
        None,
        None,
        None,
    );
}

/// The cluster of [`fuzz_marshal_standard_disrupter`] with the byzantine node
/// additionally acting as a faulty block-gossip leader on its pinned view.
///
/// The byzantine node leads view 1 (its parent is genesis) and disseminates the
/// block it proposes under a fuzzer-selected `MarshalBroadcastFault`: it
/// withholds the block, delivers it to only a partition, or delivers two
/// conflicting blocks to disjoint replica sets. Under the input's `Faulty`
/// application the honest nodes reject view 1 and nothing else, so the
/// disseminated block is one their application rejects: it notarizes under
/// deferred verification and fails certification. A handoff parent is the last
/// block of a term without a nullification, and the byzantine node proposes at
/// view 1 alone, so only under a single-view term is that block also the
/// uncertified parent of the next term's handoff.
/// Under the always-accepting application, a zero height offset, `Wait` and no
/// lookahead, honest nodes must still route around the byzantine-led view and
/// deliver the target number of ordered blocks; every other sample checks
/// safety only. Liveness: as above. App: from fuzz input. Instantiate with a
/// `P` whose elector pins the byzantine index to view 1 (see
/// `SimplexCertificateMockByzantineFirstLeader`).
///
/// An input whose `strategy` is `AnyScope` (every input too short to reach that
/// draw) runs `MarshalBroadcastFault::LateEvict` under the always-accepting
/// application and a zero height offset; every other input runs a sampled mode.
pub fn fuzz_marshal_standard_block_dissemination<P: Simplex>(input: MarshalDisrupterInput) {
    let (input, fault) = dissemination_input(input);
    let _ = run_standard_disrupter::<P>(input, None, Some(fault), None);
}

/// The input and the mode [fuzz_marshal_standard_block_dissemination] runs for
/// `input`: a `LateEvict` run pins the always-accepting application and a zero
/// height offset.
pub(super) fn dissemination_input(
    mut input: MarshalDisrupterInput,
) -> (MarshalDisrupterInput, MarshalBroadcastFault) {
    let fault = dissemination_fault(&input);
    if fault == MarshalBroadcastFault::LateEvict {
        input.height_offset = HeightOffset::Zero;
        input.application = ApplicationChoice::AlwaysAccept;
    }
    (input, fault)
}

/// The mode [fuzz_marshal_standard_block_dissemination] runs for `input`:
/// `LateEvict` exactly when its `strategy` is `AnyScope`, else the mode sampled
/// from its raw bytes.
fn dissemination_fault(input: &MarshalDisrupterInput) -> MarshalBroadcastFault {
    if matches!(input.strategy, StrategyChoice::AnyScope) {
        MarshalBroadcastFault::LateEvict
    } else {
        let mut mode_rng = FuzzRng::new(input.raw_bytes.clone());
        MarshalBroadcastFault::sample(&mut mode_rng)
    }
}

/// The cluster of [`fuzz_marshal_standard_disrupter`] with one honest node's
/// certificate backfill poisoned once.
///
/// The covering nullification that node fetches is replaced by a valid
/// notarization whose block no node holds, so its certification can never
/// complete. Marshal is the automaton here, so that stall is the real one: it
/// asks for a block nobody can serve. The node must still obtain the
/// certificate it is missing (by re-fetching the view) or it can never vote
/// again, and the cluster loses the quorum it needs to finalize.
///
/// Only a view the byzantine node leads is poisoned: the forgery is evidence
/// against that view's leader, so poisoning an honest-led view would get an
/// honest node blocked and break the fault budget the liveness check assumes.
pub fn fuzz_marshal_standard_certificate_poison<P: Simplex>(mut input: MarshalDisrupterInput) {
    force_poison(&mut input);
    let _ = run_standard_disrupter::<P>(input, Some(CertificatePoison::new()), None, None);
}

/// The honest applications of a standard run, by participant index.
pub(super) type HonestApps<P> = Vec<(usize, Application<B<P>>)>;

/// Runs one standard disrupter case; returns the runtime's auditor state, the
/// simulated time at its end and the honest applications.
///
/// With a `hook`, the case is a trusted continuation (see [trusted]): the honest
/// replicas run behind the runner's taps, the prefix acts as the byzantine node on
/// its engine and marshal channels, and the release applies the sampled partition,
/// arms `poison` and starts the byzantine actor. The run then checks safety only:
/// it holds the partition for a fixed fault phase, heals, runs one more window and
/// runs its safety oracles, without waiting for progress.
pub(super) fn run_standard_disrupter<P: Simplex>(
    input: MarshalDisrupterInput,
    poison: Option<CertificatePoison<PublicKeyOf<P>>>,
    broadcast_fault: Option<MarshalBroadcastFault>,
    hook: Option<Hook<P>>,
) -> (String, Duration, HonestApps<P>) {
    run_standard_disrupter_with::<P, DeferredMarshal>(
        MarshalChoice::Deferred,
        input,
        poison,
        broadcast_fault,
        hook,
    )
}

/// [run_standard_disrupter] with the honest nodes' marshal wrapper `M`, which
/// `marshal` names.
pub(super) fn run_standard_disrupter_with<P, M>(
    marshal: MarshalChoice,
    input: MarshalDisrupterInput,
    poison: Option<CertificatePoison<PublicKeyOf<P>>>,
    broadcast_fault: Option<MarshalBroadcastFault>,
    hook: Option<Hook<P>>,
) -> (String, Duration, HonestApps<P>)
where
    P: Simplex,
    M: TwinsMarshal<P, SelectedBlockBuilderApp<Ctx<P>, SchemeOf<P>>>,
{
    run_standard_disrupter_workload::<P, M, _>(
        marshal,
        input,
        poison,
        broadcast_fault,
        hook,
        NoWorkload,
    )
}

/// [run_standard_disrupter_with] that runs `workload`: each honest node runs the
/// application `workload` makes around the basic one, the dissemination actor
/// takes the workload's stamps, the certify observer reports each verify to
/// it, a workload that asks for safety only turns the liveness check off, and
/// the workload's end check runs before the end checks of the basic target.
/// With [NoWorkload] the run is the run of [run_standard_disrupter_with].
pub(super) fn run_standard_disrupter_workload<P, M, W>(
    marshal: MarshalChoice,
    input: MarshalDisrupterInput,
    poison: Option<CertificatePoison<PublicKeyOf<P>>>,
    broadcast_fault: Option<MarshalBroadcastFault>,
    hook: Option<Hook<P>>,
    workload: W,
) -> (String, Duration, HonestApps<P>)
where
    P: Simplex,
    M: TwinsMarshal<P, W::App>,
    W: StandardWorkload<P> + Send + 'static,
{
    let rng = FuzzRng::new(input.raw_bytes.clone());
    let cfg = deterministic::Config::new()
        .with_rng(rng)
        .with_timeout(rollback::runtime_timeout());
    let executor = deterministic::Runner::new(cfg);

    let term_length = input.term_length;
    // A faulty application (rejecting the byzantine leader's first view on the
    // dissemination target, and the last view of every term in the fault
    // window on the plain disrupter) or a forged height is a sampled extension
    // that checks safety only; the poison bases force the always-accepting
    // application. The dissemination target's term length is pinned
    // configuration (its elector makes the byzantine a stable leader of the
    // first term); on the other targets a multi-view term is a sampled
    // extension.
    let application_choice = input.application;
    let liveness = match (application_choice, broadcast_fault) {
        (ApplicationChoice::Faulty, _) => Liveness::SafetyOnly,
        (ApplicationChoice::AlwaysAccept, Some(_)) => {
            if input.height_offset == HeightOffset::Zero {
                Liveness::sampled(input.handoff, input.optimistic_views, TermLength::ONE)
            } else {
                Liveness::SafetyOnly
            }
        }
        (ApplicationChoice::AlwaysAccept, None) => {
            Liveness::sampled(input.handoff, input.optimistic_views, term_length)
        }
    };
    let liveness = if workload.safety_only() {
        Liveness::SafetyOnly
    } else {
        liveness
    };
    // In a crash or rollback run the syncs of every node suspend, so a crash can
    // land while one is in flight; other runs keep their schedule.
    let _suspend = (crash::armed().is_some() || rollback::armed().is_some())
        .then(|| yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS));

    executor.start(|mut context| async move {
        if let Some(poison) = poison.as_ref().filter(|poison| poison.has_ledger()) {
            poison.start_ledger(context.child("poison_ledger"));
        }
        let ledger = poison.clone().filter(CertificatePoison::has_ledger);
        let _clock = LedgerClock(ledger.clone());
        // Shared fixture: the same participants/schemes drive the byzantine
        // disrupter, the honest engines, and the marshal providers.
        let (participants, schemes) = P::setup(
            &mut context,
            commonware_consensus_fuzz_core::NAMESPACE,
            NUM_VALIDATORS,
        );

        let mut oracle = setup_network::<P>(context.child("network"), participants.clone()).await;
        setup_network_links::<P>(&mut oracle, &participants).await;
        if input.degraded_network {
            apply_degraded_network::<P>(&mut oracle, &participants).await;
        }
        let mut runner = hook.map(|hook| {
            trusted::start_runner(
                hook,
                &context,
                &participants,
                &schemes,
                &oracle,
                term_length,
                input.optimistic_views,
                input.degraded_network,
            )
        });
        // A gray-failure run: four honest nodes, one degraded from here unless its
        // plan waits for progress (see [`gray`]).
        let mut gray = if runner.is_none() {
            GrayController::arm(&context, &oracle, &participants, &LINK).await
        } else {
            None
        };
        let knobs = gray::knobs();
        let max_pending_acks = knobs.map_or(MAX_PENDING_ACKS, |knobs| knobs.max_pending_acks);
        let ack_delay = knobs.map_or(Duration::ZERO, |knobs| knobs.ack_delay);

        let required = input.required_containers;

        // The armed crash, as this run's plan. It runs only on the plain
        // disrupter: no continuation, no poison and no dissemination leader, whose
        // targets name the nodes they need.
        let crash = crash::armed().map(|crash| {
            assert!(
                runner.is_none() && poison.is_none() && broadcast_fault.is_none(),
                "a crash plan runs only on the plain disrupter"
            );
            crash.plan(&input.partition)
        });
        // The armed rollback, else the armed crash, is the schedule of the crash
        // block. A rollback runs four honest nodes on the plain disrupter.
        let rollback = rollback::arm::<P, Sha256Digest>(
            &oracle,
            &participants,
            &schemes,
            term_length,
            input.optimistic_views,
        );
        assert!(
            rollback.is_none()
                || (runner.is_none()
                    && poison.is_none()
                    && broadcast_fault.is_none()
                    && gray.is_none()
                    && crash.is_none()),
            "a rollback plan runs only on the all-honest disrupter"
        );
        let mut schedule = crash
            .map(Schedule::Crash)
            .or(rollback.map(Schedule::Rollback));
        let rollback = schedule.as_ref().is_some_and(Schedule::rollback);

        // Pre-GST network fault held for the bounded fault phase, applied via
        // the simulated-network topology (not byzzfuzz interceptors).
        // `Connected` means no topology fault. A continuation applies it at its
        // release; a crash run holds its plan's cut, from the end of its lead-in.
        let pre_gst_partition: Option<SetPartition> = input.partition.set_partition().copied();
        if let Some(partition) = pre_gst_partition.as_ref()
            && runner.is_none()
            && crash.is_none()
        {
            apply_partition(&oracle, &participants, Some(partition), &LINK).await;
        }
        // Spells swap links that nothing else changes before GST: not in a
        // continuation or a crash run, which cut the network later.
        if runner.is_none() && crash.is_none() {
            slow::spells(&context, &oracle, &participants);
        }

        // Consensus genesis commitment must equal the marshal genesis block's
        // commitment so view-1 proposals link to the block marshal already
        // holds via `Start::Genesis`.
        let genesis_marshal_block = genesis_block::<P>(participants[0].clone());
        let genesis_commitment = genesis_marshal_block.digest();
        let block_contexts = BlockContextRegistry::<Ctx<P>>::default();
        block_contexts.record(genesis_commitment, genesis_marshal_block.context.clone());

        // Under the always-accepting application the liveness oracle observes
        // marshal progress rather than application-induced rejection.
        let mut fault_rng = FuzzRng::new(input.raw_bytes.clone());
        let faulty_config = match application_choice {
            ApplicationChoice::AlwaysAccept => FaultyConfig::new(&mut fault_rng, 0, term_length),
            ApplicationChoice::Faulty => match broadcast_fault {
                Some(_) => FaultyConfig::rejecting(View::new(1), term_length),
                None => FaultyConfig::rejecting_term_ends(MAX_TWINS_ROUNDS, term_length),
            },
        };
        let rejects =
            <SelectedBlockBuilderApp<Ctx<P>, SchemeOf<P>> as TwinsBlockBuilder<P>>::rejects;
        let stack_label: Arc<str> = format!(
            "application={application_choice} marshal={marshal} max_pending_acks={max_pending_acks}"
        )
        .into();
        #[cfg(test)]
        super::twins::stack::labels::record(&stack_label);
        let probe_input: Arc<str> = format!("{:?}", MarshalDisrupterInputDebug(&input)).into();
        let certification_agreement =
            CertificationAgreementInvariant::new(stack_label.clone(), marshal, term_length);

        // Spawned marshal actors run until the root future completes; their
        // handles detach on drop (they do not abort), so we don't retain them.
        let mut honest_apps: HonestApps<P> = Vec::new();
        // The victim's buffer handle under `LateEvict`, filled once its validator
        // exists; the byzantine leader reads it when its attack wakes.
        let pressure_slot = empty_slot::<P>();
        let victim_idx = participants.len() - 1;
        debug_assert_ne!(victim_idx, BYZANTINE_IDX);
        let continuation = runner.is_some();
        let header_mismatch = || {
            HeaderMismatchInvariant::<P, FaultyConfig>::new(
                application_choice,
                faulty_config,
                rejects,
                block_contexts.clone(),
                marshal,
                stack_label.clone(),
            )
        };

        // Builds honest node `idx` on its engine `channels`, with every task under
        // `parent`: the end-to-end marshal stack plus the Simplex engine, behind the
        // runner's `tap` under a continuation. A restart passes the node's sink as
        // `application` and its `header_mismatch`, so both span its incarnations; a
        // nonzero `ack_delay` makes its application slow to acknowledge.
        // Returns the sink and the height the node's marshal dispatches first.
        let start_honest = async |oracle: &mut commonware_p2p::simulated::Oracle<
            PublicKeyOf<P>,
            deterministic::Context,
        >,
                                  parent: &deterministic::Context,
                                  idx: usize,
                                  channels: NetworkChannels<PublicKeyOf<P>>,
                                  tap: Option<&Arc<ReplicaTap<P>>>,
                                  application: Option<Application<B<P>>>,
                                  header_mismatch: HeaderMismatchInvariant<P, FaultyConfig>,
                                  ack_delay: Duration,
                                  durability: Durability<Sha256Digest>| {
            let validator = &participants[idx];
            let scheme = schemes[idx].clone();
            let (vote, certificate, resolver) = channels;
            let (resolver_sender, resolver_receiver) = resolver;
            let resolver = (
                resolver_sender,
                if idx == POISON_IDX {
                    CertificatePoisonReceiver::<SchemeOf<P>, Sha256Digest, _>::new(
                        resolver_receiver,
                        schemes.clone(),
                        Epoch::zero(),
                        UNAVAILABLE_PAYLOAD,
                        Box::new(byzantine_led::<P>(&scheme, term_length)),
                        poison.clone(),
                    )
                } else {
                    CertificatePoisonReceiver::<SchemeOf<P>, Sha256Digest, _>::observer(
                        resolver_receiver,
                        validator.clone(),
                        participants[POISON_IDX].clone(),
                        poison.clone(),
                    )
                },
            );
            let recorder = ledger.clone().filter(|_| idx == POISON_IDX);
            let resolver_sender = match recorder.clone() {
                Some(poison) => Recorded::Ledger(LedgerSender::new(resolver.0, Some(poison))),
                None => Recorded::Plain(resolver.0),
            };
            let resolver = (resolver_sender, gate(tap, resolver.1, Channel::Resolver));
            let validator_ctx = parent
                .child("validator")
                .with_attribute("public_key", validator);
            let provider = ConstantProvider::new(scheme.clone());
            let mut node = setup_validator_tapped::<P>(
                validator_ctx.child("marshal"),
                oracle,
                validator.clone(),
                provider,
                Start::Genesis(ready(genesis_marshal_block.clone())),
                None,
                max_pending_acks,
                None,
                tap,
                application,
                ack_delay,
            )
            .await;
            if let Some(tap) = tap {
                tap.set_reads(Arc::new(StandardReads::<P>::new(node.mailbox.clone())));
            }
            if broadcast_fault == Some(MarshalBroadcastFault::LateEvict)
                && !continuation
                && idx == victim_idx
            {
                *pressure_slot.lock() = Some(node.pressure.clone());
            }

            let application = workload.application(
                idx,
                genesis_commitment,
                &block_contexts,
                <SelectedBlockBuilderApp<Ctx<P>, SchemeOf<P>> as TwinsBlockBuilder<P>>::create(
                    application_choice,
                    faulty_config,
                    None,
                    block_contexts.clone(),
                    DeliveryReporter::new(idx, node.application.clone(), None, stack_label.clone()),
                    input.handoff,
                ),
            );
            let builder = <M as TwinsMarshal<P, _>>::create(
                marshal,
                &validator_ctx,
                application.clone(),
                node.mailbox.clone(),
            );
            node.start(application);
            let observed = ObservedMarshal {
                validator: idx,
                probe_input: probe_input.clone(),
                context: Arc::new(Mutex::new(validator_ctx.child("automaton_invariants"))),
                inner: builder.clone(),
                certification_agreement: certification_agreement.clone(),
                header_mismatch,
                verified: workload.verified(),
                refused_blocks: None,
            };

            let automaton = tap_automaton(tap, observed, &validator_ctx);
            let reporter = tap_reporter(tap, builder.clone());
            let reporter = match recorder {
                Some(poison) => Recorded::Ledger(LedgerReporter::new(reporter, Some(poison))),
                None => Recorded::Plain(reporter),
            };
            let reporter = DurabilityTap::new(reporter, durability);
            let (vote_sender, vote_receiver) = vote;
            let (certificate_sender, certificate_receiver) = certificate;
            drop(start_engine_with::<P, _, _, _, _>(
                validator_ctx,
                tap_blocker(tap, oracle.control(validator.clone())),
                scheme,
                tap_elector(tap, P::elector(term_length, input.optimistic_views)),
                automaton,
                builder.clone(),
                reporter,
                Floor::Genesis(genesis_commitment),
                format!("marshal-liveness-{idx}"),
                input.forwarding,
                (vote_sender, gate(tap, vote_receiver, Channel::Vote)),
                (
                    certificate_sender,
                    gate(tap, certificate_receiver, Channel::Certificate),
                ),
                resolver,
            ));
            (node.application, node.dispatch_from, node.mailbox)
        };

        // The crashed node, once built: its task, its sink and its header check.
        let mut crashed = None;
        for (idx, validator) in participants.iter().enumerate() {
            let scheme = schemes[idx].clone();
            let (vote, certificate, resolver) =
                register_engine_networks::<P>(&oracle, validator.clone()).await;

            if idx == BYZANTINE_IDX && gray.is_none() && !rollback {
                if let Some(runner) = runner.as_mut() {
                    // The prefix acts as the byzantine node; its actor starts at the
                    // release.
                    trusted::adopt_byzantine(
                        runner,
                        &oracle,
                        validator,
                        (vote, certificate, resolver),
                    )
                    .await;
                    continue;
                }
                let validator_ctx = context
                    .child("validator")
                    .with_attribute("public_key", validator);
                if let Some(fault) = broadcast_fault {
                    // Block-dissemination leader: the byzantine acts solely as a
                    // faulty block-gossip leader over its stable term. Running the
                    // generic Disrupter alongside would let its view-1 proposal
                    // shadow the coordinated one (the batcher makes the first
                    // leader proposal authoritative), silently degrading the
                    // dissemination fault; vote/certificate/resolver faults are
                    // covered by the sibling disrupter target instead. The
                    // byzantine is silent past view 1, so honest nodes nullify the
                    // first view of its term on the per-view timeout and that
                    // term-covering nullification advances them past the rest.
                    let (vote_sender, _vote_receiver) = vote;
                    block_disrupter::start::<P>(
                        validator_ctx.child("block_disrupter"),
                        &oracle,
                        scheme,
                        validator.clone(),
                        participants.clone(),
                        vote_sender,
                        genesis_commitment,
                        View::new(1),
                        fault,
                        input.height_offset,
                        pressure_slot.clone(),
                        workload.stamps(),
                    )
                    .await;
                } else {
                    start_disrupter_with_epoch::<P>(
                        validator_ctx.child("disrupter"),
                        scheme,
                        &input.strategy,
                        required,
                        Epoch::zero(),
                        vote,
                        certificate,
                        resolver,
                    );
                }
                continue;
            }

            let tap = runner.as_ref().and_then(|runner| runner.tap(idx));
            let channels = (vote, certificate, resolver);
            let application = match schedule.as_ref().filter(|schedule| schedule.crashes(idx)) {
                Some(schedule) => {
                    let (node, parent) = node_task(&context).await;
                    let header_mismatch = header_mismatch();
                    let (signer, reported) = schedule.record(idx).unwrap_or_else(|| {
                        (
                            signer_of::<P>(&scheme),
                            Arc::new(Mutex::new(ReportedArtifacts::default())),
                        )
                    });
                    let (application, _, mailbox) = start_honest(
                        &mut oracle,
                        &parent,
                        idx,
                        channels,
                        tap.as_ref(),
                        None,
                        header_mismatch.clone(),
                        schedule.ack_delay(),
                        Some((signer, reported.clone())),
                    )
                    .await;
                    crashed = Some((
                        node,
                        application.clone(),
                        header_mismatch,
                        mailbox,
                        reported,
                    ));
                    application
                }
                _ => {
                    start_honest(
                        &mut oracle,
                        &context,
                        idx,
                        channels,
                        tap.as_ref(),
                        None,
                        header_mismatch(),
                        ack_delay,
                        schedule.as_ref().and_then(|schedule| schedule.record(idx)),
                    )
                    .await
                    .0
                }
            };
            honest_apps.push((idx, application));
        }
        // The clogs of a compound run start at its first delivered block.
        clog::open_when(&context, || {
            let (clock, apps) = (context.child("clog_progress"), honest_apps.clone());
            async move {
                while !apps.iter().any(|(_, app)| highest_delivered(app) > 0) {
                    clock.sleep(POLL).await;
                }
            }
        });

        // A run with a crash or with slow links lasts until GST.
        let gst = (crash.is_some() || slow::slowed_run()).then(|| context.current() + FAULT_PHASE);

        // The crash: after the lead-in, cut the network; then stop the node's whole
        // task tree, let its storage go, and restart it on the same storage and
        // sink behind the cut, before GST. Its new incarnation's first delivery is
        // recorded as a restart. A rollback takes its steps around the crash of
        // its leader instead (see [`Schedule`]).
        let mut restarts = Vec::new();
        if let (Some(schedule), Some((node, application, header_mismatch, mailbox, reported))) =
            (schedule.as_mut(), crashed)
        {
            let idx = schedule.victim();
            schedule.lead_in(&context, &application).await;
            let before = Observed::read(&context, &mailbox, &application).await;
            // A mailbox of an aborted actor would keep the requests queued to it, and
            // their callers waiting, alive.
            drop(mailbox);
            schedule.cut(&context, &oracle, &participants).await;
            let crashed_at = context.current();
            node.abort();
            let _ = node.await;
            // Every task of the node was aborted at once, so the executor drops them
            // all in one pass. The read waits, a pass at a time, until the voter
            // journal is free; one more pass then frees the rest of the node's storage.
            let journaled = journaled_votes::<P>(
                context.child("crash"),
                &schemes[idx],
                &format!("marshal-liveness-{idx}"),
                0,
            )
            .await;
            #[cfg(test)]
            let plant = seams::take_crash_plant();
            #[cfg(test)]
            plant_reported(&reported, plant);
            check_reported_durable(&participants[idx], &reported.lock(), &journaled);
            reschedule().await;
            crash::note_crash(highest_delivered(&application) > 0);
            #[allow(unused_mut, reason = "planted into by tests")]
            let mut crashed = before.at_crash(crashed_at, &application, max_pending_acks);
            #[cfg(test)]
            crashed.plant(plant);
            schedule.down(&context, &honest_apps, &stack_label).await;
            let (_node, parent) = node_task(&context).await;
            let channels = register_engine_networks::<P>(&oracle, participants[idx].clone()).await;
            let at = application.delivered().len();
            let (_, from, mailbox) = start_honest(
                &mut oracle,
                &parent,
                idx,
                channels,
                None,
                Some(application),
                header_mismatch,
                Duration::ZERO,
                None,
            )
            .await;
            crashed.check(idx, from, &mailbox, &stack_label).await;
            drop(mailbox);
            #[cfg(test)]
            seams::push(seams::Event::Restarted(
                context.current().epoch(),
                idx,
                Restart { at, from },
            ));
            restarts.push((idx, vec![Restart { at, from }]));
            fault_budget::healed(idx, Fault::Crashed);
            schedule
                .heal(&context, &oracle, &honest_apps, &stack_label)
                .await;
        }
        // A rollback that keeps its leader apart takes its steps without a crash.
        if let Some(schedule) = schedule.as_mut().filter(|schedule| schedule.apart()) {
            schedule
                .without_crash(&context, &oracle, &participants, &honest_apps, &stack_label)
                .await;
        }

        if let Some(runner) = runner.as_mut() {
            // A continuation checks safety only and never waits for progress.
            let actor = match broadcast_fault {
                Some(fault) => StandardActor::Disseminator(fault),
                None => StandardActor::Disrupter,
            };
            let attacked = trusted::release_standard(
                runner,
                &context,
                &oracle,
                &participants,
                &schemes,
                &input,
                term_length,
                pre_gst_partition.as_ref(),
                poison.as_ref(),
                actor,
            )
            .await;
            trusted::fixed_window(
                runner,
                &context,
                &oracle,
                &participants,
                attacked.as_deref(),
            )
            .await;
        } else if let Some(controller) = gray.as_mut() {
            gray::phases(
                &context,
                &oracle,
                controller,
                &participants,
                &honest_apps,
                required,
                &stack_label,
            )
            .await;
        } else if !rollback {
            let on_stall = |missed: &[usize], diag: &str| {
                if let Some(ledger) = ledger.as_ref() {
                    evaluate_retry(ledger, &context);
                }
                #[cfg(test)]
                seams::push(seams::Event::OnStall(missed.to_vec()));
                if let Some(poison) = poison.as_ref().filter(|_| missed.contains(&POISON_IDX)) {
                    #[cfg(test)]
                    seams::push(seams::Event::BackfillCheck);
                    invariants::check_certificate_backfill_retry(poison, diag);
                }
            };
            run_liveness_phases(
                &context,
                &oracle,
                &participants,
                &honest_apps,
                required,
                liveness,
                gst,
                Some(&on_stall),
                &stack_label,
            )
            .await;
            if let Some(ledger) = ledger.as_ref() {
                evaluate_retry(ledger, &context);
            }
        }
        #[cfg(test)]
        seams::push(seams::Event::CheckAllBlocks);

        workload.check_end();
        // Inline verifies under the consensus context, never the one a delivered
        // block embeds, so only Deferred's deliveries answer for the
        // application's verdict on the embedded context.
        invariants::check_all_blocks(
            &honest_apps,
            genesis_commitment,
            commonware_consensus::types::Height::zero(),
            &restarts,
            &|context| {
                marshal == MarshalChoice::Deferred
                    && rejects(application_choice, faulty_config, context)
            },
            None,
        );
        (
            context.auditor().state(),
            context.current().epoch(),
            honest_apps,
        )
    })
}

/// Crypto: `P`. Marshal: coding. Cluster: `N4F1C3`, disrupter only (no Twins).
/// Liveness: checked under the pinned extensions, else safety only. App: fixed
/// always-accept.
///
/// The Commitment-typed disrupter signs conflicting coding proposals with the
/// Byzantine identity's key, so notarize and finalize equivocations reach the
/// honest engines instead of being discarded during decoding. It also holds
/// the shard channel: it replays mutated honest shards under its own identity
/// and, on the views it leads, may propose coded blocks whose commitment does
/// not describe their bytes. Honest shard engines must block it and still
/// reconstruct from the honest quorum.
pub fn fuzz_marshal_coding_disrupter<P>(input: MarshalDisrupterInput)
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    let _ = run_coding_disrupter::<P>(input, false, None);
}

/// The cluster of [`fuzz_marshal_coding_disrupter`] with a Byzantine node that
/// only answers backfill requests.
///
/// Every block it serves decodes as a coded block but does not match the
/// commitment it is delivered under: another block under the requested coding
/// config, the right digest under another config, or another block claiming the
/// requested digest. Notarized-proposal requests are answered under a forged
/// quorum notarization, which the requester must reject together with the
/// block. The requester must block the responder and fetch elsewhere. The node
/// is otherwise silent, so it stays an eligible backfill peer; lossy links on
/// the last node make it fall behind, so it backfills.
pub fn fuzz_marshal_coding_block_poison<P>(mut input: MarshalDisrupterInput)
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    force_poison(&mut input);
    let _ = run_coding_disrupter::<P>(input, true, None);
}

/// The forced fields of the certificate-poison and block-poison bases.
pub(super) fn force_poison(input: &mut MarshalDisrupterInput) {
    // A backfill fetch needs a certificate gap at one node while the others
    // move on. With n=4 every topology partition also breaks the quorum that
    // would move on, so lossy links are the only fault that produces one.
    input.partition = Partition::Connected;
    input.degraded_network = true;
    // The poison oracle reads a stall, which only the liveness check observes,
    // so these bases keep the extensions pinned.
    input.term_length = TermLength::ONE;
    input.optimistic_views = ViewDelta::zero();
    input.handoff = Handoff::Wait;
    input.application = ApplicationChoice::AlwaysAccept;
}

/// Releases the clock of a ledger poison when the root future ends or unwinds:
/// the runtime asserts that no context outlives the run, and on a panic that
/// assertion would replace the panic's own message.
struct LedgerClock<K: commonware_cryptography::PublicKey>(Option<CertificatePoison<K>>);

impl<K: commonware_cryptography::PublicKey> Drop for LedgerClock<K> {
    fn drop(&mut self) {
        if let Some(ledger) = self.0.as_ref() {
            ledger.stop_ledger();
        }
    }
}

/// Evaluates the retry check of a ledger poison at the current simulated time.
fn evaluate_retry<K: commonware_cryptography::PublicKey>(
    ledger: &CertificatePoison<K>,
    context: &deterministic::Context,
) {
    let at = context.current().epoch();
    let _outcome = poison_tape::check_retry(&ledger.ledger(), at);
    #[cfg(test)]
    seams::push(seams::Event::RetryCheck(at, _outcome));
}

/// The resolver sender or the reporter of an honest node: the node's own one,
/// or, for the poisoned node of a ledger run only, its ledger wrapper.
#[derive(Clone)]
pub(crate) enum Recorded<I, L> {
    /// The node's own sender or reporter, used directly.
    Plain(I),
    /// The ledger wrapper around it.
    Ledger(L),
}

impl<S: LimitedSender> LimitedSender for Recorded<S, LedgerSender<S>> {
    type PublicKey = S::PublicKey;
    type Checked<'a>
        = Recorded<S::Checked<'a>, LedgerChecked<S::Checked<'a>>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        match self {
            Self::Plain(inner) => inner.check(recipients).map(Recorded::Plain),
            Self::Ledger(inner) => inner.check(recipients).map(Recorded::Ledger),
        }
    }
}

impl<C: CheckedSender> CheckedSender for Recorded<C, LedgerChecked<C>> {
    type PublicKey = C::PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        match self {
            Self::Plain(inner) => inner.recipients(),
            Self::Ledger(inner) => inner.recipients(),
        }
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        match self {
            Self::Plain(inner) => inner.send(message, priority),
            Self::Ledger(inner) => inner.send(message, priority),
        }
    }
}

impl<R, K> Reporter for Recorded<R, LedgerReporter<R, K>>
where
    R: Reporter,
    K: commonware_cryptography::PublicKey,
    LedgerReporter<R, K>: Reporter<Activity = R::Activity>,
{
    type Activity = R::Activity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match self {
            Self::Plain(inner) => inner.report(activity),
            Self::Ledger(inner) => inner.report(activity),
        }
    }
}

/// A resolver sender that records, in a ledger poison, the key of every
/// request it sends to at least one recipient, and forwards every message
/// unchanged. Without a poison it only forwards.
#[derive(Clone)]
pub(crate) struct LedgerSender<S: LimitedSender> {
    inner: S,
    poison: Option<CertificatePoison<S::PublicKey>>,
}

impl<S: LimitedSender> LedgerSender<S> {
    pub(crate) const fn new(inner: S, poison: Option<CertificatePoison<S::PublicKey>>) -> Self {
        Self { inner, poison }
    }
}

impl<S: LimitedSender> LimitedSender for LedgerSender<S> {
    type PublicKey = S::PublicKey;
    type Checked<'a>
        = LedgerChecked<S::Checked<'a>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let poison = self.poison.clone();
        self.inner
            .check(recipients)
            .map(|inner| LedgerChecked { inner, poison })
    }
}

/// The checked sender of a [LedgerSender].
pub(crate) struct LedgerChecked<C: CheckedSender> {
    inner: C,
    poison: Option<CertificatePoison<C::PublicKey>>,
}

impl<C: CheckedSender> CheckedSender for LedgerChecked<C> {
    type PublicKey = C::PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        self.inner.recipients()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let message: IoBufs = message.into();
        if let Some(poison) = self.poison.as_ref()
            && !self.inner.recipients().is_empty()
            && let Ok(ResolverMessage {
                payload: ResolverPayload::Request(key),
                ..
            }) = ResolverMessage::<U64>::decode(message.clone())
        {
            poison.record_request(View::new(u64::from(&key)));
        }
        self.inner.send(message, priority)
    }
}

/// A reporter that records, in a ledger poison, every nullification,
/// finalization and certification the engine reports, and forwards every
/// activity unchanged. Without a poison it only forwards.
#[derive(Clone)]
pub(crate) struct LedgerReporter<R, K: commonware_cryptography::PublicKey> {
    inner: R,
    poison: Option<CertificatePoison<K>>,
}

impl<R, K: commonware_cryptography::PublicKey> LedgerReporter<R, K> {
    pub(crate) const fn new(inner: R, poison: Option<CertificatePoison<K>>) -> Self {
        Self { inner, poison }
    }
}

impl<S, D, R, K> Reporter for LedgerReporter<R, K>
where
    S: SimplexScheme<D>,
    D: commonware_cryptography::Digest,
    R: Reporter<Activity = Activity<S, D>>,
    K: commonware_cryptography::PublicKey,
{
    type Activity = R::Activity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let settling = match &activity {
            Activity::Nullification(nullification) => {
                Some((ActivityKind::Nullification, nullification.view()))
            }
            Activity::Finalization(finalization) => {
                Some((ActivityKind::Finalization, finalization.view()))
            }
            Activity::Certification(notarization) => {
                Some((ActivityKind::Certification, notarization.view()))
            }
            _ => None,
        };
        if let (Some(poison), Some((kind, view))) = (self.poison.as_ref(), settling) {
            poison.record_activity(kind, view);
        }
        self.inner.report(activity)
    }
}

/// Test-only observation and fault seams of the standard runner. Nothing on
/// a normal run or in a fuzz binary reads them.
#[cfg(test)]
#[allow(dead_code, reason = "read by tests")]
pub(crate) mod seams {
    use super::poison_tape::RetryCheck;
    use std::{cell::RefCell, time::Duration};

    /// A step of the end of a standard run, in the order it happened.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum Event {
        /// The retry check ran at the given simulated time.
        RetryCheck(Duration, RetryCheck),
        /// The stall callback ran for the given missed nodes.
        OnStall(Vec<usize>),
        /// The certificate backfill check ran.
        BackfillCheck,
        /// The stall panic is about to be raised.
        StallPanic,
        /// The end-of-run block checks are about to run.
        CheckAllBlocks,
        /// A crashed node restarted at the given simulated time, with its restart
        /// marker.
        Restarted(Duration, usize, super::Restart),
        /// The shard checks ran at the given simulated time over these cache
        /// gauge samples.
        ShardsChecked(Duration, Vec<String>),
        /// RB-2 judged an incarnation of a node at the given simulated time over
        /// these `(view, still cached)` votes.
        EvictionJudged(Duration, usize, u32, Vec<(super::View, bool)>),
        /// The held-block probe discarded, at the given simulated time, a hold of
        /// a node's incarnation that was no longer installed.
        HoldDiscarded(Duration, usize, u32),
        /// A victim's buffer adapter answered the `lookup`th lookup of the planned
        /// block: `found` when the answer is a block, `acted` when the leader's
        /// messages were delivered in this lookup, `still` when the engine holds the
        /// block after the lookup (`found` when `acted` is false).
        PressureLookup {
            lookup: u64,
            found: bool,
            acted: bool,
            still: bool,
        },
    }

    /// A fault planted into what a crash run's checks compare, after the abort and
    /// before they run.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum CrashPlant {
        /// The node delivered a block at a height it never stored.
        LostBlock,
        /// The node returned a finalization at a height it never finalized.
        LostFinalization,
        /// The node reported an own notarize vote, at a view above every one it
        /// voted in, that its journal never held.
        UnjournaledVote,
    }

    thread_local! {
        static RAISED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
        static TRACE: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
        static HELD_LOOKUP: RefCell<Option<(usize, Duration)>> = const { RefCell::new(None) };
        static CRASH_PLANT: RefCell<Option<CrashPlant>> = const { RefCell::new(None) };
    }

    /// Plants `plant` into the next crash of a run on this thread.
    pub(crate) fn plant_crash(plant: CrashPlant) {
        CRASH_PLANT.with(|planted| *planted.borrow_mut() = Some(plant));
    }

    /// The fault planted into this crash, once.
    pub(super) fn take_crash_plant() -> Option<CrashPlant> {
        CRASH_PLANT.with(|planted| planted.borrow_mut().take())
    }

    /// Makes the held-block probe of this thread's next run keep the first
    /// answer of `node` that holds a block until the simulated time `until`
    /// before recording it.
    pub(crate) fn hold_lookup(node: usize, until: Duration) {
        HELD_LOOKUP.with(|held| *held.borrow_mut() = Some((node, until)));
    }

    /// The time until which the probe keeps this answer of `node`, once.
    pub(super) fn take_held_lookup(node: usize) -> Option<Duration> {
        HELD_LOOKUP.with(|held| {
            let mut held = held.borrow_mut();
            let until = held
                .filter(|(held, _)| *held == node)
                .map(|(_, until)| until);
            if until.is_some() {
                *held = None;
            }
            until
        })
    }

    /// Makes the phase-2 target of each node in `nodes` unreachable on this
    /// thread's later runs, so phase 2 misses it. Clears the trace.
    pub(crate) fn force_phase2_miss(nodes: Vec<usize>) {
        RAISED.with(|raised| *raised.borrow_mut() = nodes);
        TRACE.with(|trace| trace.borrow_mut().clear());
    }

    /// Clears the forced misses, the held lookup, the crash plant and the trace.
    pub(crate) fn reset() {
        force_phase2_miss(Vec::new());
        HELD_LOOKUP.with(|held| *held.borrow_mut() = None);
        CRASH_PLANT.with(|planted| *planted.borrow_mut() = None);
    }

    /// Takes the steps recorded on this thread so far.
    pub(crate) fn take_trace() -> Vec<Event> {
        TRACE.with(|trace| std::mem::take(&mut *trace.borrow_mut()))
    }

    pub(crate) fn push(event: Event) {
        TRACE.with(|trace| trace.borrow_mut().push(event));
    }

    pub(super) fn raise_phase2_targets(
        watches: &mut [commonware_consensus_fuzz_core::progress::Watch],
    ) {
        RAISED.with(|raised| {
            let raised = raised.borrow();
            for watch in watches.iter_mut() {
                if raised.contains(&watch.node) {
                    watch.target = u64::MAX;
                }
            }
        });
    }
}

/// Runs one coding disrupter case; returns the runtime's auditor state and the
/// simulated time at its end.
///
/// With a `hook`, the case is a trusted continuation, as for [run_standard_disrupter]:
/// the prefix acts as the byzantine node on its engine and marshal channels, and the
/// release applies the sampled partition and starts the byzantine actor (the backfill
/// poisoner with `poison`, else the coding disrupter). The run then checks safety only.
pub(super) fn run_coding_disrupter<P>(
    input: MarshalDisrupterInput,
    poison: bool,
    hook: Option<Hook<P>>,
) -> (String, Duration)
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    let run = run_coding_disrupter_observed::<P>(input, poison, hook);
    (run.state, run.end)
}

/// RD-1, as `no_dropped_shards` judges it, and RB-1 over the current metrics of
/// `context`, which hold `engines` honest shard engines.
fn check_shard_engines(
    context: &deterministic::Context,
    engines: usize,
    no_dropped_shards: fn(&str),
) {
    let metrics = context.encode();
    // RD-1: no honest shard engine dropped a decoded shard at a full mailbox.
    no_dropped_shards(&metrics);

    // RB-1: every honest shard engine keeps its reconstructed-block cache
    // within the record window.
    let lines: Vec<&str> = metrics
        .lines()
        .filter(|line| !line.starts_with('#') && line.contains("reconstructed_blocks_cache_count"))
        .collect();
    let gauges: Vec<u64> = lines
        .iter()
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .map(|value| value as u64)
        .collect();
    assert_eq!(
        gauges.len(),
        engines,
        "RB-1: expected {engines} cache gauges, found {}",
        gauges.len()
    );
    coding_disrupter::check_cache_bound(&gauges, SHARD_RECORDS.get());
    #[cfg(test)]
    seams::push(seams::Event::ShardsChecked(
        context.current().epoch(),
        lines.iter().map(|line| line.to_string()).collect(),
    ));
}

/// RB-2 over one incarnation of a node's shard engine: a node that still
/// caches a forged block of `log` still caches every block it finalize-voted at
/// a later view and its shard engine held when the vote was logged, as the
/// incarnation's holds record them. The finalized commitments are queried
/// before the forged ones.
async fn check_eviction<P: Simplex>(
    context: &deterministic::Context,
    engine: &Incarnation<ShardsMailbox<P>, CommitmentOf<P>>,
    log: &LeaderLog<P>,
) {
    let Incarnation {
        node: idx,
        incarnation,
        mailbox: shards,
        holds: held,
    } = engine;
    let (idx, incarnation) = (*idx, *incarnation);
    let mut voted: Vec<(View, CommitmentOf<P>)> = log
        .finalized
        .iter()
        .filter(|(_, signer, _)| usize::try_from(signer.get()).is_ok_and(|s| s == idx))
        .map(|(view, _, commitment)| (*view, *commitment))
        .filter(|vote| held.contains(vote))
        .collect();
    voted.sort();
    voted.dedup();
    let mut later = Vec::with_capacity(voted.len());
    for (view, commitment) in voted {
        later.push((view, shards.get(commitment).await.is_some()));
    }
    let mut forged_cached = Vec::with_capacity(log.forged.len());
    for (view, commitment) in &log.forged {
        forged_cached.push((*view, shards.get(*commitment).await.is_some()));
    }
    coding_disrupter::check_eviction_order(idx, &forged_cached, &later);
    #[cfg(test)]
    seams::push(seams::Event::EvictionJudged(
        context.current().epoch(),
        idx,
        incarnation,
        later,
    ));
    #[cfg(not(test))]
    let _ = (context, incarnation);
}

/// One incarnation of a node's shard engine and the holds the held-block probe
/// recorded for it.
#[derive(Debug, PartialEq)]
struct Incarnation<M, C> {
    node: usize,
    incarnation: u32,
    mailbox: M,
    holds: Vec<(View, C)>,
}

/// The shard engine of each honest node, by incarnation, and the blocks the
/// held-block probe saw each incarnation hold.
///
/// A hold is recorded only for the incarnation whose engine answered the
/// lookup, and only while that incarnation is installed. Freezing a node takes
/// its engine and holds out at once, so they are every hold that incarnation
/// will have; installing the node's next incarnation starts an empty record
/// that counts only votes logged from then on.
struct HeldBlocks<M, C> {
    engines: Vec<HeldEngine<M, C>>,
}

/// One honest node's entry in [`HeldBlocks`].
struct HeldEngine<M, C> {
    node: usize,
    incarnation: u32,
    /// The engine of the installed incarnation; `None` while the node is frozen.
    mailbox: Option<M>,
    /// The index in the leader log of the first vote this incarnation may hold.
    first_vote: usize,
    holds: Vec<(View, C)>,
}

impl<M: Clone, C> HeldBlocks<M, C> {
    /// Incarnation 0 of every node in `engines`, counting every vote.
    fn new(engines: Vec<(usize, M)>) -> Self {
        Self {
            engines: engines
                .into_iter()
                .map(|(node, mailbox)| HeldEngine {
                    node,
                    incarnation: 0,
                    mailbox: Some(mailbox),
                    first_vote: 0,
                    holds: Vec::new(),
                })
                .collect(),
        }
    }

    fn engine(&mut self, node: usize) -> Option<&mut HeldEngine<M, C>> {
        self.engines.iter_mut().find(|engine| engine.node == node)
    }

    /// The installed incarnation of `node` and its engine, when that
    /// incarnation may hold the vote at index `vote` of the leader log.
    fn lookup(&mut self, node: usize, vote: usize) -> Option<(u32, M)> {
        let engine = self.engine(node)?;
        let mailbox = engine
            .mailbox
            .as_ref()
            .filter(|_| vote >= engine.first_vote)?;
        Some((engine.incarnation, mailbox.clone()))
    }

    /// Records that incarnation `incarnation` of `node` held the block of a
    /// vote; returns false, recording nothing, when that incarnation is no
    /// longer installed.
    fn record(&mut self, node: usize, incarnation: u32, view: View, commitment: C) -> bool {
        match self.engine(node) {
            Some(engine) if engine.incarnation == incarnation && engine.mailbox.is_some() => {
                engine.holds.push((view, commitment));
                true
            }
            _ => false,
        }
    }

    /// Freezes the installed incarnation of `node` and returns it with every
    /// hold it will have.
    ///
    /// # Panics
    ///
    /// Panics when `node` is not honest or is already frozen.
    fn freeze(&mut self, node: usize) -> Incarnation<M, C> {
        let engine = self.engine(node).expect("an honest node");
        let mailbox = engine.mailbox.take().expect("an installed incarnation");
        Incarnation {
            node,
            incarnation: engine.incarnation,
            mailbox,
            holds: std::mem::take(&mut engine.holds),
        }
    }

    /// Installs the next incarnation of `node` on `mailbox`, which may hold the
    /// votes from index `first_vote` of the leader log on.
    fn install(&mut self, node: usize, mailbox: M, first_vote: usize) {
        let engine = self.engine(node).expect("an honest node");
        assert!(engine.mailbox.is_none(), "the old incarnation is frozen");
        engine.incarnation += 1;
        engine.mailbox = Some(mailbox);
        engine.first_vote = first_vote;
    }
}

impl<M: Clone, C: Clone> HeldBlocks<M, C> {
    /// Every installed incarnation, with its holds so far.
    fn installed(&self) -> Vec<Incarnation<M, C>> {
        self.engines
            .iter()
            .filter_map(|engine| {
                Some(Incarnation {
                    node: engine.node,
                    incarnation: engine.incarnation,
                    mailbox: engine.mailbox.clone()?,
                    holds: engine.holds.clone(),
                })
            })
            .collect()
    }
}

/// What one coding disrupter case did, for tests.
#[allow(dead_code, reason = "read by tests")]
pub(crate) struct CodingRun {
    /// The runtime's auditor state at the end.
    pub(crate) state: String,
    /// The simulated time at the end.
    pub(crate) end: Duration,
    /// Every honest application's delivery history, by participant index.
    pub(crate) delivered: Vec<(usize, Vec<(Height, Sha256Digest)>)>,
    /// The network's `(blocker, blocked)` pairs as participant indexes, read in
    /// extended poison runs only.
    pub(crate) blocked: Vec<(Option<usize>, Option<usize>)>,
    /// The poison records of the run.
    pub(crate) records: PoisonRecords,
}

/// [`run_coding_disrupter`], returning what the run did.
///
/// A poison run without a hook first chooses its mode ([`ExtendedPoison::select`]).
/// An extended run gives the poisoner its extended answers, gives every honest
/// node claims of being ahead ([`coding_disrupter::start_claims`]) and records its
/// resolver's blocks, and at the end checks RF-8 over the network's blocks and
/// RF-9 over every honest delivery history.
pub(crate) fn run_coding_disrupter_observed<P>(
    input: MarshalDisrupterInput,
    poison: bool,
    hook: Option<Hook<P>>,
) -> CodingRun
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    coding_disrupter::reset_records();
    coding_disrupter::reset_burst_stats();
    coding_stack::reset_encode_ledger();
    let mut extended = if poison && hook.is_none() {
        ExtendedPoison::select(&input.raw_bytes)
    } else {
        None
    };
    let claims_rng = extended.as_ref().map(ExtendedPoison::rng);

    let rng = FuzzRng::new(input.raw_bytes.clone());
    let cfg = deterministic::Config::new()
        .with_rng(rng)
        .with_timeout(rollback::runtime_timeout());
    let executor = deterministic::Runner::new(cfg);
    // In a crash or rollback run the syncs of every node suspend, as in the
    // standard stack.
    let _suspend = (crash::armed().is_some() || rollback::armed().is_some())
        .then(|| yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS));

    executor.start(|mut context| async move {
        let (participants, schemes) = P::setup(
            &mut context,
            commonware_consensus_fuzz_core::NAMESPACE,
            NUM_VALIDATORS,
        );

        let mut oracle = setup_network::<P>(context.child("network"), participants.clone()).await;
        setup_network_links::<P>(&mut oracle, &participants).await;
        if input.degraded_network {
            apply_degraded_network::<P>(&mut oracle, &participants).await;
        }
        let mut runner = hook.map(|hook| {
            trusted::start_runner(
                hook,
                &context,
                &participants,
                &schemes,
                &oracle,
                input.term_length,
                input.optimistic_views,
                input.degraded_network,
            )
        });
        // A gray-failure run: four honest nodes, one degraded from here unless its
        // plan waits for progress (see [`gray`]).
        let mut gray = if runner.is_none() && !poison {
            GrayController::arm(&context, &oracle, &participants, &LINK).await
        } else {
            None
        };
        let knobs = gray::knobs();
        let max_pending_acks = knobs.map_or(MAX_PENDING_ACKS, |knobs| knobs.max_pending_acks);
        let ack_delay = knobs.map_or(Duration::ZERO, |knobs| knobs.ack_delay);

        let required = input.required_containers;
        let liveness = Liveness::sampled(input.handoff, input.optimistic_views, input.term_length);
        // The armed crash, as this run's plan. It runs only on the plain
        // disrupter: no continuation and no poison.
        let crash = crash::armed().map(|crash| {
            assert!(
                runner.is_none() && !poison,
                "a crash plan runs only on the plain disrupter"
            );
            crash.plan(&input.partition)
        });
        // The armed rollback, else the armed crash, is the schedule of the crash
        // block, as in the standard stack.
        let rollback = rollback::arm::<P, CommitmentOf<P>>(
            &oracle,
            &participants,
            &schemes,
            input.term_length,
            input.optimistic_views,
        );
        assert!(
            rollback.is_none()
                || (runner.is_none() && !poison && gray.is_none() && crash.is_none()),
            "a rollback plan runs only on the all-honest disrupter"
        );
        let mut schedule = crash
            .map(Schedule::Crash)
            .or(rollback.map(Schedule::Rollback));
        let rollback = schedule.as_ref().is_some_and(Schedule::rollback);

        // A continuation applies the partition at its release; a crash run holds its
        // plan's cut, from the end of its lead-in.
        let pre_gst_partition: Option<SetPartition> = input.partition.set_partition().copied();
        if let Some(partition) = pre_gst_partition.as_ref()
            && runner.is_none()
            && crash.is_none()
        {
            apply_partition(&oracle, &participants, Some(partition), &LINK).await;
        }
        // Spells swap links that nothing else changes before GST, as in the
        // standard runner.
        if runner.is_none() && crash.is_none() {
            slow::spells(&context, &oracle, &participants);
        }

        let genesis = coding_genesis::<P>(participants[0].clone());
        let genesis_digest = genesis.inner().digest();
        let genesis_commitment = genesis.commitment();
        let block_contexts = BlockContextRegistry::<CodingCtx<P>>::default();
        block_contexts.record(genesis_digest, genesis.inner().context());
        let mut fault_rng = FuzzRng::new(input.raw_bytes.clone());
        let faulty_config = FaultyConfig::new(&mut fault_rng, 0, input.term_length);
        // Stack axes the input does not model: a shard mailbox small enough to
        // overflow under normal load, ancestry walks that fetch missing
        // ancestors by commitment, and digest-keyed marshal lookups.
        let shards_mailbox_size = sample_shards_mailbox_size(&mut fault_rng);
        let ancestry_depth = fault_rng.random_range(0..=MAX_ANCESTRY_DEPTH);
        let digest_lookups = fault_rng.random_range(0..2u8) == 1;
        let mut disrupter_rng = Some(fault_rng);
        let stack_label: Arc<str> =
            format!("application=always-accept marshal=coding max_pending_acks={max_pending_acks}")
                .into();
        let probe_input: Arc<str> = format!(
            "{:?} poison={poison} shards_mailbox_size={shards_mailbox_size} \
             ancestry_depth={ancestry_depth} digest_lookups={digest_lookups}",
            MarshalDisrupterInputDebug(&input)
        )
        .into();
        let certification_agreement =
            CertificationAgreementInvariant::coding(stack_label.clone(), input.term_length);

        let mut honest_apps: Vec<(usize, Application<CodingB<P>>)> = Vec::new();
        let mut honest_shards = Vec::new();
        let leader_log = Arc::new(Mutex::new(LeaderLog::<P>::default()));
        let header_mismatch = || {
            HeaderMismatchInvariant::<P, FaultyConfig, CommitmentOf<P>>::coding(
                ApplicationChoice::AlwaysAccept,
                faulty_config,
                always_accepts::<CodingCtx<P>>,
                block_contexts.clone(),
                stack_label.clone(),
            )
        };

        // Builds honest node `idx` on its engine `channels`, with every task under
        // `parent`: the coding marshal stack with its shard engine plus the Simplex
        // engine, behind the runner's `tap` under a continuation. Its activities and
        // automaton carry coding commitments, which the taps do not record. A restart
        // passes the node's sink as `application` and its `header_mismatch`, so both
        // span its incarnations; a nonzero `ack_delay` makes its application slow to
        // acknowledge. Returns the sink, the shard engine's mailbox and the height
        // the node's marshal dispatches first.
        let start_honest =
            async |oracle: &mut commonware_p2p::simulated::Oracle<
                PublicKeyOf<P>,
                deterministic::Context,
            >,
                   parent: &deterministic::Context,
                   idx: usize,
                   channels: NetworkChannels<PublicKeyOf<P>>,
                   tap: Option<&Arc<ReplicaTap<P>>>,
                   application: Option<Application<CodingB<P>>>,
                   header_mismatch: HeaderMismatchInvariant<P, FaultyConfig, CommitmentOf<P>>,
                   ack_delay: Duration,
                   durability: Durability<CommitmentOf<P>>| {
                let validator = &participants[idx];
                let scheme = schemes[idx].clone();
                let validator_ctx = parent
                    .child("validator")
                    .with_attribute("public_key", validator);
                let provider = ConstantProvider::new(scheme.clone());
                let node = setup_validator_coding_recorded::<P>(
                    validator_ctx.child("marshal"),
                    oracle,
                    validator.clone(),
                    provider.clone(),
                    genesis.clone(),
                    max_pending_acks,
                    None,
                    idx,
                    stack_label.clone(),
                    shards_mailbox_size,
                    tap,
                    claims_rng.as_ref().map(|_| participants.clone()),
                    application,
                    ack_delay,
                )
                .await;
                if let Some(rng) = &claims_rng {
                    drop(coding_disrupter::start_claims::<P>(
                        &validator_ctx,
                        idx,
                        node.mailbox.clone(),
                        rng.clone(),
                        participants[BYZANTINE_IDX].clone(),
                    ));
                }
                if let Some(tap) = tap {
                    tap.set_reads(Arc::new(CodingReads::<P>::new(node.mailbox.clone())));
                }
                let built = (
                    node.application.clone(),
                    node.shards.clone(),
                    node.dispatch_from,
                    node.mailbox.clone(),
                );

                let application = DigestLookups::<P, _>::new(
                    AlwaysAcceptBlockBuilderApp::<CodingCtx<P>, SchemeOf<P>, CodingB<P>>::new(
                        NodeRole::Honest,
                        input.handoff,
                        None,
                    )
                    .with_ancestry_depth(ancestry_depth)
                    .with_block_contexts(block_contexts.clone()),
                    digest_lookups.then(|| node.mailbox.clone()),
                );
                let marshaled = coding_marshaled::<P, _>(
                    &validator_ctx,
                    provider,
                    application,
                    node.mailbox.clone(),
                    node.shards,
                );
                let observed = ObservedMarshal {
                    validator: idx,
                    probe_input: probe_input.clone(),
                    context: Arc::new(Mutex::new(validator_ctx.child("automaton_invariants"))),
                    inner: marshaled.clone(),
                    certification_agreement: certification_agreement.clone(),
                    header_mismatch,
                    verified: None,
                    refused_blocks: None,
                };
                let (vote, certificate, resolver) = channels;
                let (vote_sender, vote_receiver) = vote;
                let (certificate_sender, certificate_receiver) = certificate;
                let (resolver_sender, resolver_receiver) = resolver;
                drop(start_engine_coding_with_networks::<P, _, _, _, _>(
                    validator_ctx,
                    tap_blocker(tap, oracle.control(validator.clone())),
                    validator.clone(),
                    scheme,
                    tap_elector(tap, P::elector(input.term_length, input.optimistic_views)),
                    observed,
                    marshaled.clone(),
                    DurabilityTap::new(tap_finalized(tap, marshaled), durability),
                    genesis_commitment,
                    input.forwarding,
                    (vote_sender, gate(tap, vote_receiver, Channel::Vote)),
                    (
                        certificate_sender,
                        gate(tap, certificate_receiver, Channel::Certificate),
                    ),
                    (
                        resolver_sender,
                        gate(tap, resolver_receiver, Channel::Resolver),
                    ),
                ));
                built
            };

        // The crashed node, once built: its task, its sink and its header check.
        let mut crashed = None;
        for (idx, validator) in participants.iter().enumerate() {
            let scheme = schemes[idx].clone();
            let validator_ctx = context
                .child("validator")
                .with_attribute("public_key", validator);

            if idx == BYZANTINE_IDX
                && let Some(runner) = runner.as_mut()
            {
                // The prefix acts as the byzantine node on every channel it has; its
                // actor starts at the release with the fault sampler left in its slot.
                let channels = register_engine_networks::<P>(&oracle, validator.clone()).await;
                trusted::adopt_byzantine(runner, &oracle, validator, channels).await;
                continue;
            }
            if idx == BYZANTINE_IDX && gray.is_none() && !rollback {
                // The honest stacks register backfill=1 and shards=2. The
                // poisoner holds only the backfill channel: honest resolvers
                // never ask a blocked peer, and equivocation gets a peer blocked
                // at once.
                let control = oracle.control(validator.clone());
                let rng = disrupter_rng.take().expect("one byzantine node");
                if poison {
                    let (backfill_sender, backfill_receiver) = control
                        .register(1, TEST_QUOTA)
                        .await
                        .expect("byzantine backfill channel registration failed");
                    let backfill = (backfill_sender, clog::wrap(validator, backfill_receiver));
                    drop(coding_disrupter::start_backfill_poison::<P>(
                        validator_ctx.child("poisoner"),
                        schemes.clone(),
                        backfill,
                        rng,
                        None,
                        extended.take(),
                    ));
                    continue;
                }
                let (shard_sender, shard_receiver) = control
                    .register(2, TEST_QUOTA)
                    .await
                    .expect("byzantine shard channel registration failed");
                let shards = (shard_sender, clog::wrap(validator, shard_receiver));
                let (vote, certificate, resolver) =
                    register_engine_networks::<P>(&oracle, validator.clone()).await;
                let faults = CodingFaults {
                    shards: Some((
                        shards,
                        Box::new(byzantine_led::<P>(&scheme, input.term_length)),
                    )),
                    rng,
                    forged_height: input.height_offset != HeightOffset::Zero,
                    log: leader_log.clone(),
                    burst: ShardBurst::select(&input.raw_bytes),
                };
                drop(coding_disrupter::start::<P>(
                    validator_ctx.child("disrupter"),
                    scheme,
                    input.strategy,
                    required,
                    vote,
                    certificate,
                    resolver,
                    faults,
                    0,
                    None,
                ));
                continue;
            }

            // Honest validator, behind the runner's taps under a continuation.
            let tap = runner.as_ref().and_then(|runner| runner.tap(idx));
            let channels = register_engine_networks::<P>(&oracle, validator.clone()).await;
            let (application, shards, _, _) =
                match schedule.as_ref().filter(|schedule| schedule.crashes(idx)) {
                    Some(schedule) => {
                        let (node, parent) = node_task(&context).await;
                        let header_mismatch = header_mismatch();
                        let (signer, reported) = schedule.record(idx).unwrap_or_else(|| {
                            (
                                signer_of::<P>(&scheme),
                                Arc::new(Mutex::new(ReportedArtifacts::default())),
                            )
                        });
                        let built = start_honest(
                            &mut oracle,
                            &parent,
                            idx,
                            channels,
                            tap.as_ref(),
                            None,
                            header_mismatch.clone(),
                            schedule.ack_delay(),
                            Some((signer, reported.clone())),
                        )
                        .await;
                        crashed = Some((
                            node,
                            built.0.clone(),
                            header_mismatch,
                            built.3.clone(),
                            reported,
                        ));
                        built
                    }
                    _ => {
                        start_honest(
                            &mut oracle,
                            &context,
                            idx,
                            channels,
                            tap.as_ref(),
                            None,
                            header_mismatch(),
                            ack_delay,
                            schedule.as_ref().and_then(|schedule| schedule.record(idx)),
                        )
                        .await
                    }
                };
            honest_apps.push((idx, application));
            honest_shards.push((idx, shards));
        }
        // The clogs of a compound run start at its first delivered block.
        clog::open_when(&context, || {
            let (clock, apps) = (context.child("clog_progress"), honest_apps.clone());
            async move {
                while !apps.iter().any(|(_, app)| highest_delivered(app) > 0) {
                    clock.sleep(POLL).await;
                }
            }
        });

        // RB-2 judges only blocks a node's shard engine held. A node can also
        // certify with a block marshal fetched by round, which never enters its
        // shard engine, so in a forged-height run a probe asks the voter's engine
        // for the block as soon as its finalize vote is logged. A poison run
        // never forges heights and starts no probe.
        // A crash freezes the node's shard engine in `held` and its restart
        // installs the next incarnation.
        let honest = honest_shards.len();
        let held = Arc::new(Mutex::new(HeldBlocks::new(honest_shards)));
        if !poison && input.height_offset != HeightOffset::Zero {
            let log = leader_log.clone();
            let held = held.clone();
            context
                .child("held_blocks")
                .spawn(move |context| async move {
                    let mut seen = 0;
                    loop {
                        let (first, votes) = {
                            let log = log.lock();
                            let votes = log.finalized[seen..].to_vec();
                            let first = seen;
                            seen = log.finalized.len();
                            (first, votes)
                        };
                        for (vote, (view, signer, commitment)) in (first..).zip(votes) {
                            let Ok(idx) = usize::try_from(signer.get()) else {
                                continue;
                            };
                            let Some((incarnation, engine)) = held.lock().lookup(idx, vote) else {
                                continue;
                            };
                            if engine.get(commitment).await.is_none() {
                                continue;
                            }
                            #[cfg(test)]
                            if let Some(until) = seams::take_held_lookup(idx) {
                                let now = context.current().epoch();
                                context.sleep(until.saturating_sub(now)).await;
                            }
                            // The answer counts only for the incarnation that gave it,
                            // while that incarnation is still installed.
                            if !held.lock().record(idx, incarnation, view, commitment) {
                                #[cfg(test)]
                                seams::push(seams::Event::HoldDiscarded(
                                    context.current().epoch(),
                                    idx,
                                    incarnation,
                                ));
                            }
                        }
                        context.sleep(POLL).await;
                    }
                });
        }

        // The crash: after the lead-in, cut the network; then stop the node's whole
        // task tree, shard engine included, let its storage go, and restart it on
        // the same storage and sink behind the cut, before GST. Its new
        // incarnation's first delivery is recorded as a restart. A rollback takes
        // its steps around the crash of its leader instead (see [`Schedule`]).
        // A run with a crash or with slow links lasts until GST.
        let mut restarts = Vec::new();
        let gst = (crash.is_some() || slow::slowed_run()).then(|| context.current() + FAULT_PHASE);
        if let (Some(schedule), Some((node, application, header_mismatch, mailbox, reported))) =
            (schedule.as_mut(), crashed)
        {
            let idx = schedule.victim();
            schedule.lead_in(&context, &application).await;
            let before = Observed::read(&context, &mailbox, &application).await;
            // A mailbox of an aborted actor would keep the requests queued to it, and
            // their callers waiting, alive.
            drop(mailbox);
            schedule.cut(&context, &oracle, &participants).await;
            // The shard checks judge the node's first incarnation now: RB-2 on the
            // holds of its shard engine, frozen first so that no hold reaches that
            // incarnation after its judgment, the others on its metrics, which go
            // with its tasks. A crash can come before the first decode, so RD-1 here
            // needs no sample; the end check keeps its blind guard.
            let frozen = held.lock().freeze(idx);
            let log = leader_log.lock().clone();
            check_eviction::<P>(&context, &frozen, &log).await;
            check_shard_engines(
                &context,
                honest,
                coding_disrupter::check_no_dropped_shards_so_far,
            );
            let crashed_at = context.current();
            node.abort();
            let _ = node.await;
            // Every task of the node was aborted at once, so the executor drops them
            // all in one pass. The wait goes a pass at a time until the voter
            // journal is free; one more pass then frees the rest of the node's storage.
            let journaled = journaled_votes_with_digest::<SchemeOf<P>, CommitmentOf<P>>(
                context.child("crash"),
                &schemes[idx],
                &format!("engine-{}", participants[idx]),
                0,
            )
            .await;
            #[cfg(test)]
            let plant = seams::take_crash_plant();
            #[cfg(test)]
            plant_reported(&reported, plant);
            check_reported_durable(&participants[idx], &reported.lock(), &journaled);
            reschedule().await;
            crash::note_crash(highest_delivered(&application) > 0);
            #[allow(unused_mut, reason = "planted into by tests")]
            let mut crashed = before.at_crash(crashed_at, &application, max_pending_acks);
            #[cfg(test)]
            crashed.plant(plant);
            schedule.down(&context, &honest_apps, &stack_label).await;
            let (_node, parent) = node_task(&context).await;
            let channels = register_engine_networks::<P>(&oracle, participants[idx].clone()).await;
            let at = application.delivered().len();
            let (_, shards, from, mailbox) = start_honest(
                &mut oracle,
                &parent,
                idx,
                channels,
                None,
                Some(application),
                header_mismatch,
                Duration::ZERO,
                None,
            )
            .await;
            crashed.check(idx, from, &mailbox, &stack_label).await;
            drop(mailbox);
            // The new shard engine starts with an empty cache, so RB-2 judges it
            // only on votes logged from now on.
            let first_vote = leader_log.lock().finalized.len();
            held.lock().install(idx, shards, first_vote);
            #[cfg(test)]
            seams::push(seams::Event::Restarted(
                context.current().epoch(),
                idx,
                Restart { at, from },
            ));
            restarts.push((idx, vec![Restart { at, from }]));
            fault_budget::healed(idx, Fault::Crashed);
            schedule
                .heal(&context, &oracle, &honest_apps, &stack_label)
                .await;
        }
        // A rollback that keeps its leader apart takes its steps without a crash.
        if let Some(schedule) = schedule.as_mut().filter(|schedule| schedule.apart()) {
            schedule
                .without_crash(&context, &oracle, &participants, &honest_apps, &stack_label)
                .await;
        }

        if let Some(runner) = runner.as_mut() {
            // A continuation checks safety only and never waits for progress.
            let actor = if poison {
                CodingActor::Poisoner
            } else {
                CodingActor::Disrupter
            };
            trusted::release_coding(
                runner,
                &context,
                &oracle,
                &participants,
                &schemes,
                &input,
                pre_gst_partition.as_ref(),
                actor,
                disrupter_rng.take().expect("one byzantine node"),
            )
            .await;
            trusted::fixed_window(runner, &context, &oracle, &participants, None).await;
        } else if let Some(controller) = gray.as_mut() {
            gray::phases(
                &context,
                &oracle,
                controller,
                &participants,
                &honest_apps,
                required,
                &stack_label,
            )
            .await;
        } else if !rollback {
            run_liveness_phases(
                &context,
                &oracle,
                &participants,
                &honest_apps,
                required,
                liveness,
                gst,
                None,
                &stack_label,
            )
            .await;
        }

        invariants::check_all_blocks(
            &honest_apps,
            genesis_digest,
            commonware_consensus::types::Height::zero(),
            &restarts,
            &|_| false,
            None,
        );
        let mut blocked = Vec::new();
        if claims_rng.is_some() {
            let pairs = oracle.blocked().await.expect("network is running");
            coding_disrupter::check_no_honest_blocked(&pairs, &participants);
            let index = |key: &PublicKeyOf<P>| participants.iter().position(|k| k == key);
            blocked = pairs
                .iter()
                .map(|(blocker, peer)| (index(blocker), index(peer)))
                .collect();
            for (idx, app) in &honest_apps {
                for (_, digest) in app.delivered() {
                    coding_disrupter::check_not_embedded(*idx, digest);
                }
            }
        }
        // A metrics read is an auditor event, so the cache checks run after the
        // last read of the run's state.
        let state = context.auditor().state();
        let (bursts, accepted) = coding_disrupter::burst_stats();
        if cfg!(debug_assertions) {
            eprintln!("shard bursts: {bursts} sent, {accepted} messages accepted");
        }
        let end = context.current().epoch();
        check_shard_engines(&context, honest, coding_disrupter::check_no_dropped_shards);

        let log = leader_log.lock().clone();
        let installed = held.lock().installed();
        for engine in &installed {
            check_eviction::<P>(&context, engine, &log).await;
        }

        CodingRun {
            state,
            end,
            delivered: honest_apps
                .iter()
                .map(|(idx, app)| (*idx, app.delivered()))
                .collect(),
            blocked,
            records: coding_disrupter::records(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{
        crash::{Crash, Crashed},
        *,
    };
    use crate::{
        assert_adversary_acted, assert_reached,
        marshal::end_to_end::invariants::{
            PREPARE_REUSE, REJECTED_PARENT_VOTE, REJECTED_VIEW_OFFER, SINGLE_CERTIFIER_QUORUM,
            SINGLE_CERTIFIER_TERM_START,
        },
        prepare_event,
    };
    use block_disrupter::{
        ANNOUNCE_ACTOR, FORGED_HEIGHT_ACTOR, GOSSIP_ACTOR, MarshalBroadcastFault,
    };
    use commonware_consensus::simplex::ForwardPolicy;
    use commonware_consensus_fuzz_core::{
        HANDOFF_DECISIONS, SimplexCertificateMock, SimplexCertificateMockByzantineFirstLeader,
        byzantine, continuation::MARSHAL_MAX_TERM_LENGTH as MAX_TERM_LENGTH, disrupter,
        network::POISON_ACTOR, reach, strategy::StrategyChoice, utils::Partition,
    };
    use commonware_utils::NZU32;

    fn smoke_input(raw_bytes: Vec<u8>, required_containers: u64) -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            raw_bytes,
            required_containers,
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
            handoff: Handoff::Wait,
            height_offset: HeightOffset::Zero,
            application: ApplicationChoice::AlwaysAccept,
            degraded_network: false,
            partition: Partition::Connected,
            strategy: StrategyChoice::AnyScope,
            forwarding: ForwardPolicy::Disabled,
        }
    }

    #[test]
    fn standard_disrupter_runs_under_certificate_mock() {
        assert_adversary_acted(&[disrupter::ACTOR], || {
            fuzz_marshal_standard_disrupter::<SimplexCertificateMock>(smoke_input(vec![0], 2));
        });
    }

    /// The inline entry builds the inline wrapper, the deferred entry the
    /// deferred one, and the inline run passes its liveness check.
    #[test]
    fn standard_disrupter_entries_run_their_wrapper() {
        crate::marshal::end_to_end::twins::stack::labels::take();
        assert_adversary_acted(&[disrupter::ACTOR], || {
            fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>(smoke_input(
                vec![0],
                2,
            ));
        });
        assert_eq!(
            crate::marshal::end_to_end::twins::stack::labels::take(),
            ["application=always-accept marshal=inline max_pending_acks=64"],
        );
        fuzz_marshal_standard_disrupter::<SimplexCertificateMock>(smoke_input(vec![0], 2));
        assert_eq!(
            crate::marshal::end_to_end::twins::stack::labels::take(),
            ["application=always-accept marshal=deferred max_pending_acks=64"],
        );
    }

    /// Runs the disrupter on `input` with `crash` armed, over the inline wrapper
    /// when `inline`, else the deferred one, and returns the honest sinks, the
    /// run's end and its restart events.
    fn crash_run(
        inline: bool,
        input: MarshalDisrupterInput,
        crash: Crash,
    ) -> (
        HonestApps<SimplexCertificateMock>,
        Duration,
        Vec<seams::Event>,
    ) {
        seams::reset();
        let (_, end, honest) = Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run(|input| {
            if inline {
                run_standard_disrupter_with::<SimplexCertificateMock, InlineMarshal>(
                    MarshalChoice::Inline,
                    input,
                    None,
                    None,
                    None,
                )
            } else {
                run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None)
            }
        });
        let restarts = seams::take_trace()
            .into_iter()
            .filter(|event| matches!(event, seams::Event::Restarted(..)))
            .collect();
        (honest, end, restarts)
    }

    /// A started sync has settled once its turns and two more cycles passed
    /// since the read: two cycles with no turns, 34 with 32.
    #[test]
    fn sync_settled_waits_the_turns_and_two_cycles() {
        let read = SystemTime::UNIX_EPOCH;
        let ms = Duration::from_millis;
        assert!(!sync_settled(read, read + ms(1)));
        assert!(sync_settled(read, read + ms(2)));
        let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
        assert!(!sync_settled(read, read));
        assert!(!sync_settled(read, read + ms(33)));
        assert!(sync_settled(read, read + ms(34)));
    }

    /// Aborting a node task stops every task spawned under the context it
    /// hands out, at any depth.
    #[test]
    fn node_task_abort_stops_every_task_under_it() {
        deterministic::Runner::default().start(|context| async move {
            let (node, parent) = node_task(&context).await;
            let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            parent.child("outer").spawn({
                let ticks = ticks.clone();
                move |context| async move {
                    context.child("inner").spawn(move |context| async move {
                        loop {
                            context.sleep(Duration::from_millis(10)).await;
                            ticks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    });
                    std::future::pending::<()>().await;
                }
            });
            context.sleep(Duration::from_millis(100)).await;
            assert!(ticks.load(std::sync::atomic::Ordering::Relaxed) > 0);
            node.abort();
            let _ = node.await;
            let stopped = ticks.load(std::sync::atomic::Ordering::Relaxed);
            context.sleep(Duration::from_secs(1)).await;
            assert_eq!(ticks.load(std::sync::atomic::Ordering::Relaxed), stopped);
        });
    }

    /// A crash with a connected lead-in of `start`, a crash `isolate` later and
    /// a downtime `down`, on the node and the cut the bytes 0 pick, whose
    /// application acknowledges each delivery at once.
    fn crash(start: Duration, isolate: Duration, down: Duration) -> Crash {
        Crash {
            node: 0,
            cut: 0,
            start,
            isolate,
            down,
            ack_delay: Duration::ZERO,
        }
    }

    /// The restarted node of `restarts` (the run's only restart), its time and
    /// marker, and its delivery log in `honest`.
    fn restarted(
        honest: &HonestApps<SimplexCertificateMock>,
        restarts: &[seams::Event],
    ) -> (usize, Duration, Restart, Vec<(Height, Sha256Digest)>) {
        let [seams::Event::Restarted(restarted_at, node, restart)] = restarts else {
            panic!("one restart: {restarts:?}");
        };
        let (_, app) = honest.iter().find(|(idx, _)| idx == node).unwrap();
        (*node, *restarted_at, *restart, app.delivered())
    }

    /// The highest height in `delivered`.
    fn tip(delivered: &[(Height, Sha256Digest)]) -> Height {
        delivered.iter().map(|(height, _)| *height).max().unwrap()
    }

    /// A crashed node restarts on its own storage behind the cut before GST,
    /// delivers from its recovered height, and after GST delivers past the tip
    /// it held when it crashed: the run passes `check_all_blocks` with its
    /// marker, and its phase 1 never ends early. A connected input gets a cut
    /// drawn by the plan.
    #[test]
    fn crashed_node_restarts_and_catches_up() {
        let input = smoke_input(vec![0], 3);
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        let plan = crash.plan(&input.partition);
        let (honest, end, restarts) = crash_run(false, input, crash);
        let (node, restarted_at, restart, delivered) = restarted(&honest, &restarts);
        assert_eq!(node, plan.victim);
        assert!(
            restarted_at >= crash.isolate + crash.down && restarted_at < FAULT_PHASE,
            "{restarted_at:?}"
        );
        assert!(end > FAULT_PHASE, "{end:?}");
        // The old incarnation delivered blocks above genesis in the lead-in,
        // which waits for the victim's deliveries, so the node crashed with
        // state to recover; the new one delivers from the recovered height and
        // past the old tip.
        assert!(tip(&delivered[..restart.at]).get() > 0, "{delivered:?}");
        assert_eq!(crash::crashed_with_state(), Some(true));
        assert_eq!(delivered[restart.at].0, restart.from, "{delivered:?}");
        assert!(
            tip(&delivered[restart.at..]) > tip(&delivered[..restart.at]),
            "{delivered:?}"
        );
    }

    /// A crash drawn at zero cuts at once: its victim has delivered only the
    /// genesis anchor, which is no state, though the anchor is in its delivery
    /// log.
    #[test]
    fn a_crash_at_zero_meets_a_victim_without_state() {
        let crash = crash(
            Duration::ZERO,
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        let (honest, _, restarts) = crash_run(false, smoke_input(vec![0], 3), crash);
        let (_, _, restart, delivered) = restarted(&honest, &restarts);
        assert!(restart.at > 0, "{delivered:?}");
        assert_eq!(tip(&delivered[..restart.at]).get(), 0, "{delivered:?}");
        assert_eq!(crash::crashed_with_state(), Some(false));
    }

    /// Under the input's own 2-2 cut, {0,1} | {2,3}, no side holds a quorum. The
    /// crashed node cannot progress behind the cut; after GST it catches up past
    /// the tip it held when it crashed, to at least the required height.
    #[test]
    fn restarted_node_catches_up_after_gst() {
        let input = MarshalDisrupterInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..smoke_input(vec![0], 5)
        };
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(3),
        );
        let plan = crash.plan(&input.partition);
        assert_eq!(plan.cut, SetPartition::n4(5));
        let (honest, end, restarts) = crash_run(false, input, crash);
        let (node, _, restart, delivered) = restarted(&honest, &restarts);
        assert_eq!(node, plan.victim);
        assert!(end > FAULT_PHASE, "{end:?}");
        let before = tip(&delivered[..restart.at]);
        let after = tip(&delivered[restart.at..]);
        assert!(before.get() > 0, "no state before the crash: {delivered:?}");
        assert!(after > before && after.get() >= 5, "{delivered:?}");
    }

    /// The run of [`restarted_node_catches_up_after_gst`] with `plant` planted
    /// into its crash.
    fn planted_crash_run(plant: seams::CrashPlant) {
        let input = MarshalDisrupterInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..smoke_input(vec![0], 5)
        };
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(3),
        );
        seams::reset();
        seams::plant_crash(plant);
        let _ = Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run(|input| run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None));
    }

    #[test]
    #[should_panic(expected = "lost the block it delivered at height 4294967295 across its crash")]
    fn crash_check_rejects_a_lost_block() {
        planted_crash_run(seams::CrashPlant::LostBlock);
    }

    #[test]
    #[should_panic(
        expected = "lost the finalization it returned at height 4294967295 before its crash"
    )]
    fn crash_check_rejects_a_lost_finalization() {
        planted_crash_run(seams::CrashPlant::LostFinalization);
    }

    #[test]
    #[should_panic(expected = "reported its own notarize vote in view")]
    fn crash_check_rejects_an_unjournaled_vote() {
        planted_crash_run(seams::CrashPlant::UnjournaledVote);
    }

    /// The coding crash run judges the journal of commitments, and the restarted
    /// node's archives, the same way.
    #[test]
    fn coding_crash_check_rejects_each_plant() {
        let input = MarshalDisrupterInput {
            height_offset: HeightOffset::One,
            ..smoke_input(vec![9], 3)
        };
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        for (plant, expected) in [
            (
                seams::CrashPlant::LostBlock,
                "lost the block it delivered at height 4294967295 across its crash",
            ),
            (
                seams::CrashPlant::LostFinalization,
                "lost the finalization it returned at height 4294967295 before its crash",
            ),
            (
                seams::CrashPlant::UnjournaledVote,
                "reported its own notarize vote in view",
            ),
        ] {
            let input = input.clone();
            let panic = std::panic::catch_unwind(move || {
                seams::reset();
                seams::plant_crash(plant);
                let _ = Crashed {
                    inner: input,
                    crash: Some(crash),
                }
                .run(|input| {
                    run_coding_disrupter_observed::<SimplexCertificateMock>(input, false, None)
                });
            })
            .expect_err("a planted fault fails the run");
            let message = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            assert!(message.contains(expected), "{plant:?}: {message}");
        }
        seams::reset();
    }

    /// A slow application leaves deliveries unacknowledged at the crash, on
    /// both wrappers: the restarted marshal recovers below the last delivery
    /// before the crash and replays at least two heights, each with the digest
    /// it delivered before. Only the restart marker lets the run pass, since
    /// the rule inside one incarnation allows at most an exact repeat of the tip.
    #[test]
    fn crash_replays_unacknowledged_deliveries() {
        for inline in [false, true] {
            let crash = Crash {
                ack_delay: Duration::from_secs(1),
                ..crash(
                    Duration::from_secs(3),
                    Duration::ZERO,
                    Duration::from_secs(1),
                )
            };
            let (honest, _, restarts) = crash_run(inline, smoke_input(vec![0], 3), crash);
            let (_, _, restart, delivered) = restarted(&honest, &restarts);
            let (old, new) = delivered.split_at(restart.at);
            let before = tip(old);
            assert!(
                restart.from < before,
                "inline={inline}: recovered at {:?}, last delivery {before:?}",
                restart.from
            );
            let replayed: Vec<_> = new
                .iter()
                .take_while(|(height, _)| *height <= before)
                .collect();
            assert!(replayed.len() >= 2, "inline={inline}: {delivered:?}");
            for (height, digest) in replayed {
                assert!(
                    old.contains(&(*height, *digest)),
                    "inline={inline}: height {height:?} replayed with another digest: {delivered:?}"
                );
            }
        }
    }

    /// The earliest and the latest crash of a plan, on both wrappers: each
    /// restarts once, before GST, and the run passes its checks.
    #[test]
    fn earliest_and_latest_crash_restart_before_gst() {
        let earliest = crash(Duration::ZERO, Duration::ZERO, clog::CLOG_STEP);
        let latest = crash(crash::MAX_START, crash::MAX_ISOLATE, crash::MAX_DOWN);
        for inline in [false, true] {
            for crash in [earliest, latest] {
                let input = smoke_input(vec![0], 3);
                let plan = crash.plan(&input.partition);
                let (honest, end, restarts) = crash_run(inline, input, crash);
                let (node, restarted_at, restart, delivered) = restarted(&honest, &restarts);
                assert_eq!(node, plan.victim);
                assert!(
                    restarted_at < FAULT_PHASE && end > FAULT_PHASE,
                    "inline={inline} {crash:?}: restarted at {restarted_at:?}, ended at {end:?}"
                );
                // The latest plan still leaves heights to catch up after GST.
                let before = delivered[..restart.at]
                    .iter()
                    .map(|(height, _)| *height)
                    .max();
                assert!(
                    before.is_none_or(|before| before.get() < MAX_REQUIRED)
                        && tip(&delivered[restart.at..]) > before.unwrap_or_default(),
                    "inline={inline} {crash:?}: {delivered:?}"
                );
            }
        }
    }

    /// The liveness check of a crash run covers the restarted node: when it
    /// cannot reach its target, the run fails.
    #[test]
    #[should_panic(expected = "no post-GST progress")]
    fn crash_run_requires_the_restarted_node_to_progress() {
        let input = smoke_input(vec![0], 3);
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        seams::force_phase2_miss(vec![crash.plan(&input.partition).victim]);
        Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run(|input| run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None));
    }

    /// A post-GST miss names the phase and its window, each honest node's
    /// baseline, target and height, their pending acknowledgements and views,
    /// and the stack.
    #[test]
    fn a_post_gst_miss_names_each_node_and_the_stack() {
        let input = smoke_input(vec![0], 3);
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        let victim = crash.plan(&input.partition).victim;
        seams::force_phase2_miss(vec![victim]);
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Crashed {
                inner: input,
                crash: Some(crash),
            }
            .run(|input| {
                run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None);
            })
        }))
        .expect_err("the victim cannot reach its target");
        seams::reset();
        let message = payload.downcast_ref::<String>().expect("a formatted panic");
        assert!(
            message.starts_with("marshal: no post-GST progress within 360s: phase=post-gst;"),
            "{message}"
        );
        for node in 1..=3 {
            assert!(
                message.contains(&format!(" node{node}={{baseline=")),
                "{message}"
            );
        }
        assert!(!message.contains(" node0={baseline="), "{message}");
        assert!(
            message.contains(&format!(" node{victim}={{baseline=")),
            "{message}"
        );
        assert!(
            message.contains(" target=18446744073709551615 current="),
            "{message}"
        );
        assert!(message.contains(" pending_acks={node1=["), "{message}");
        assert!(message.contains(" current_view={node1="), "{message}");
        assert!(!message.contains("=?"), "{message}");
        assert!(
            message.ends_with(
                " stack={application=always-accept marshal=deferred max_pending_acks=64}"
            ),
            "{message}"
        );
    }

    /// The shard checks of a run: when each ran and the cache gauges it read.
    type ShardChecks = Vec<(Duration, Vec<String>)>;

    /// Runs the coding disrupter on `input` with `crash` armed and returns the
    /// run, its restart events and its shard-check events.
    fn coding_crash_run(
        input: MarshalDisrupterInput,
        crash: Crash,
    ) -> (CodingRun, Vec<seams::Event>, ShardChecks) {
        seams::reset();
        let run = Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run(|input| run_coding_disrupter_observed::<SimplexCertificateMock>(input, false, None));
        let (mut restarts, mut checks) = (Vec::new(), Vec::new());
        for event in seams::take_trace() {
            match event {
                seams::Event::Restarted(..) => restarts.push(event),
                seams::Event::ShardsChecked(at, gauges) => checks.push((at, gauges)),
                _ => {}
            }
        }
        (run, restarts, checks)
    }

    /// [`restarted`] over the delivery histories of a coding run.
    fn coding_restarted(
        run: &CodingRun,
        restarts: &[seams::Event],
    ) -> (usize, Duration, Restart, Vec<(Height, Sha256Digest)>) {
        let [seams::Event::Restarted(restarted_at, node, restart)] = restarts else {
            panic!("one restart: {restarts:?}");
        };
        let (_, delivered) = run.delivered.iter().find(|(idx, _)| idx == node).unwrap();
        (*node, *restarted_at, *restart, delivered.clone())
    }

    /// A crashed coding node restarts, shard engine included, on its own
    /// storage behind the cut before GST, delivers from its recovered height,
    /// and after GST delivers past the tip it held when it crashed. The shard
    /// checks judge every honest engine just before the abort, the crashed
    /// node's first incarnation included, and again at the end, its new
    /// incarnation included.
    #[test]
    fn coding_crash_restarts_and_catches_up() {
        let input = smoke_input(vec![0], 3);
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        let plan = crash.plan(&input.partition);
        let (run, restarts, checks) = coding_crash_run(input, crash);
        let (node, restarted_at, restart, delivered) = coding_restarted(&run, &restarts);
        assert_eq!(node, plan.victim);
        assert!(
            restarted_at >= crash.start + crash.isolate + crash.down && restarted_at < FAULT_PHASE,
            "{restarted_at:?}"
        );
        assert!(run.end > FAULT_PHASE, "{:?}", run.end);
        assert!(tip(&delivered[..restart.at]).get() > 0, "{delivered:?}");
        assert_eq!(delivered[restart.at].0, restart.from, "{delivered:?}");
        assert!(
            tip(&delivered[restart.at..]) > tip(&delivered[..restart.at]),
            "{delivered:?}"
        );
        let [(crashed_at, before), (ended_at, after)] = &checks[..] else {
            panic!("two shard checks: {checks:?}");
        };
        assert!(
            *crashed_at >= crash.start + crash.isolate && *crashed_at < restarted_at,
            "{crashed_at:?}"
        );
        assert_eq!(*ended_at, run.end);
        for gauges in [before, after] {
            assert_eq!(gauges.len(), NUM_VALIDATORS as usize - 1, "{gauges:?}");
            assert_eq!(
                gauges
                    .iter()
                    .filter(|line| line.starts_with("node_"))
                    .count(),
                1,
                "{gauges:?}"
            );
        }
    }

    /// A slow application leaves coding deliveries unacknowledged at the
    /// crash: the restarted marshal recovers below the last delivery before
    /// the crash and replays at least two heights, each with the digest it
    /// delivered before.
    #[test]
    fn coding_crash_replays_unacknowledged_deliveries() {
        let crash = Crash {
            ack_delay: Duration::from_secs(1),
            ..crash(
                Duration::from_secs(3),
                Duration::ZERO,
                Duration::from_secs(1),
            )
        };
        let (run, restarts, _) = coding_crash_run(smoke_input(vec![0], 3), crash);
        let (_, _, restart, delivered) = coding_restarted(&run, &restarts);
        let (old, new) = delivered.split_at(restart.at);
        let before = tip(old);
        assert!(
            restart.from < before,
            "recovered at {:?}, last delivery {before:?}",
            restart.from
        );
        let replayed: Vec<_> = new
            .iter()
            .take_while(|(height, _)| *height <= before)
            .collect();
        assert!(replayed.len() >= 2, "{delivered:?}");
        for (height, digest) in replayed {
            assert!(
                old.contains(&(*height, *digest)),
                "height {height:?} replayed with another digest: {delivered:?}"
            );
        }
    }

    /// One RB-2 judgment: when, which incarnation, and the `(view, still cached)`
    /// votes it judged.
    type Judgment = (Duration, u32, Vec<(View, bool)>);

    /// What a forged-height coding crash run did to its crashed node.
    struct ForgedCrash {
        crash: Crash,
        end: Duration,
        restarted_at: Duration,
        /// RB-2's judgments of the node.
        judged: Vec<Judgment>,
        /// When the probe discarded a hold of the node, and of which incarnation.
        discarded: Vec<(Duration, u32)>,
    }

    /// A forged-height coding crash run whose probe keeps the crashed node's
    /// first answer that holds a block until `hold`, when given.
    fn forged_crash_run(hold: Option<Duration>) -> ForgedCrash {
        // A seed whose run gives the restarted node's shard engine holds of its own,
        // which the hold tests below need.
        let input = MarshalDisrupterInput {
            height_offset: HeightOffset::One,
            ..smoke_input(vec![9], 3)
        };
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        let victim = crash.plan(&input.partition).victim;
        seams::reset();
        if let Some(until) = hold {
            seams::hold_lookup(victim, until);
        }
        let run = Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run(|input| run_coding_disrupter_observed::<SimplexCertificateMock>(input, false, None));
        let (mut judged, mut discarded, mut restarted_at) = (Vec::new(), Vec::new(), None);
        for event in seams::take_trace() {
            match event {
                seams::Event::EvictionJudged(at, idx, incarnation, later) if idx == victim => {
                    judged.push((at, incarnation, later));
                }
                seams::Event::HoldDiscarded(at, idx, incarnation) if idx == victim => {
                    discarded.push((at, incarnation));
                }
                seams::Event::Restarted(at, ..) => restarted_at = Some(at),
                _ => {}
            }
        }
        ForgedCrash {
            crash,
            end: run.end,
            restarted_at: restarted_at.expect("one restart"),
            judged,
            discarded,
        }
    }

    /// In a forged-height crash run, RB-2 judges the crashed node once per
    /// incarnation: its first shard engine just before the abort, on the holds
    /// of that incarnation, and its new one at the end, only on holds it saw.
    /// Every block the new engine was judged on is still cached, since its cache
    /// never held what the first engine held.
    #[test]
    fn coding_crash_judges_eviction_per_incarnation() {
        let run = forged_crash_run(None);
        let [(crashed_at, 0, first), (ended_at, 1, second)] = &run.judged[..] else {
            panic!("incarnations 0 and 1 judged: {:?}", run.judged);
        };
        assert!(
            *crashed_at >= run.crash.start + run.crash.isolate && *crashed_at < run.restarted_at,
            "{crashed_at:?}"
        );
        assert!(*ended_at >= run.end, "{ended_at:?}");
        assert!(!first.is_empty() && !second.is_empty(), "{:?}", run.judged);
        assert!(second.iter().all(|(_, cached)| *cached), "{second:?}");
        assert!(run.discarded.is_empty(), "{:?}", run.discarded);
    }

    /// An answer of the crashed node's first shard engine that the probe gets
    /// before the crash but records only after the freeze (4 s) or after the
    /// restart (8 s) is discarded: it reaches neither judgment, and RB-2 still
    /// judges the new engine on its own holds, all still cached.
    #[test]
    fn coding_crash_discards_a_hold_held_across_the_boundary() {
        for until in [Duration::from_secs(4), Duration::from_secs(8)] {
            let run = forged_crash_run(Some(until));
            assert_eq!(run.discarded, [(until, 0)], "until {until:?}");
            let [(crashed_at, 0, _), (_, 1, second)] = &run.judged[..] else {
                panic!(
                    "until {until:?}: incarnations 0 and 1 judged: {:?}",
                    run.judged
                );
            };
            // The answer came back before the freeze and is recorded after it.
            assert!(
                *crashed_at < until,
                "until {until:?}: froze at {crashed_at:?}"
            );
            assert_eq!(until > run.restarted_at, until == Duration::from_secs(8));
            assert!(!second.is_empty(), "until {until:?}: {:?}", run.judged);
            assert!(
                second.iter().all(|(_, cached)| *cached),
                "until {until:?}: {second:?}"
            );
        }
    }

    /// A lookup answered by an incarnation counts only while that incarnation
    /// is installed: an answer recorded after its freeze or after the next
    /// install is discarded, the frozen holds are final, and the next
    /// incarnation counts only votes logged from its install on.
    #[test]
    fn held_blocks_keep_each_hold_with_its_incarnation() {
        let mut held = HeldBlocks::<&str, u8>::new(vec![(1, "old"), (2, "other")]);
        let (early, _) = held.lookup(1, 0).unwrap();
        let (late, _) = held.lookup(1, 1).unwrap();
        assert!(held.record(1, early, View::new(1), 1));
        assert_eq!(
            held.freeze(1),
            Incarnation {
                node: 1,
                incarnation: 0,
                mailbox: "old",
                holds: vec![(View::new(1), 1)],
            }
        );
        assert!(!held.record(1, late, View::new(2), 2));
        assert_eq!(held.lookup(1, 2), None);
        held.install(1, "new", 3);
        assert!(!held.record(1, late, View::new(2), 2));
        assert_eq!(held.lookup(1, 2), None);
        assert_eq!(held.lookup(1, 3), Some((1, "new")));
        assert!(held.record(1, 1, View::new(4), 4));
        assert!(held.record(2, 0, View::new(4), 5));
        assert_eq!(
            held.installed(),
            [
                Incarnation {
                    node: 1,
                    incarnation: 1,
                    mailbox: "new",
                    holds: vec![(View::new(4), 4)],
                },
                Incarnation {
                    node: 2,
                    incarnation: 0,
                    mailbox: "other",
                    holds: vec![(View::new(4), 5)],
                },
            ]
        );
    }

    /// The earliest and the latest crash of a plan on the coding stack: each
    /// restarts once, before GST, and the run passes its checks.
    #[test]
    fn coding_earliest_and_latest_crash_restart_before_gst() {
        let earliest = crash(Duration::ZERO, Duration::ZERO, clog::CLOG_STEP);
        let latest = crash(crash::MAX_START, crash::MAX_ISOLATE, crash::MAX_DOWN);
        for crash in [earliest, latest] {
            let input = smoke_input(vec![0], 3);
            let plan = crash.plan(&input.partition);
            let (run, restarts, _) = coding_crash_run(input, crash);
            let (node, restarted_at, restart, delivered) = coding_restarted(&run, &restarts);
            assert_eq!(node, plan.victim);
            assert!(
                restarted_at < FAULT_PHASE && run.end > FAULT_PHASE,
                "{crash:?}: restarted at {restarted_at:?}, ended at {:?}",
                run.end
            );
            let before = delivered[..restart.at]
                .iter()
                .map(|(height, _)| *height)
                .max();
            assert!(
                before.is_none_or(|before| before.get() < MAX_REQUIRED)
                    && tip(&delivered[restart.at..]) > before.unwrap_or_default(),
                "{crash:?}: {delivered:?}"
            );
        }
    }

    /// The shard checks on metrics without a decode sample: the mode of the
    /// snapshot before an early abort passes, the mode of the end of a run
    /// fails blind.
    #[test]
    #[should_panic(expected = "RD-1 blind")]
    fn shard_checks_need_a_decode_only_at_the_end() {
        deterministic::Runner::default().start(|context| async move {
            check_shard_engines(
                &context,
                0,
                coding_disrupter::check_no_dropped_shards_so_far,
            );
            check_shard_engines(&context, 0, coding_disrupter::check_no_dropped_shards);
        });
    }

    /// The liveness check of a coding crash run covers the restarted node.
    #[test]
    #[should_panic(expected = "no post-GST progress")]
    fn coding_crash_run_requires_the_restarted_node_to_progress() {
        let input = smoke_input(vec![0], 3);
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        seams::force_phase2_miss(vec![crash.plan(&input.partition).victim]);
        Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run(fuzz_marshal_coding_disrupter::<SimplexCertificateMock>);
    }

    /// The extensions: three-view terms, a lookahead of two and `handoff`.
    fn extended_input(
        raw_bytes: Vec<u8>,
        required_containers: u64,
        handoff: Handoff<()>,
    ) -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            term_length: TermLength::new(NZU32!(3)),
            optimistic_views: ViewDelta::new(2),
            handoff,
            ..smoke_input(raw_bytes, required_containers)
        }
    }

    /// Every handoff decision reaches an honest node's prepare on stable terms
    /// with a lookahead, on the standard and the coding disrupter stacks.
    #[test]
    fn disrupters_prepare_under_every_decision() {
        for handoff in HANDOFF_DECISIONS {
            assert_reached(&[prepare_event(handoff)], || {
                fuzz_marshal_standard_disrupter::<SimplexCertificateMock>(extended_input(
                    vec![0],
                    4,
                    handoff,
                ));
            });
            assert_reached(&[prepare_event(handoff)], || {
                fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(extended_input(
                    vec![0],
                    4,
                    handoff,
                ));
            });
        }
    }

    /// Under `Vote` a term-start child is notarized after its leader's early
    /// vote with exactly one honest voter that had certified the parent when it
    /// voted: a voter whose certification of the parent is still reconstructing
    /// votes on the child first. As for the single certifier, Deferred certifies
    /// too soon for the standard stack to reach this in short runs. Seeds run
    /// until one reaches it.
    #[test]
    fn single_certifier_quorums_are_reached() {
        assert_reached(&[SINGLE_CERTIFIER_QUORUM], || {
            for seed in 0..64u8 {
                fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(MarshalDisrupterInput {
                    degraded_network: true,
                    ..extended_input(vec![seed], 6, Handoff::Vote(()))
                });
                if reach::count(SINGLE_CERTIFIER_QUORUM) > 0 {
                    break;
                }
            }
        });
    }

    /// Under `Vote` a term-start child is notarized while only one honest node
    /// has certified its parent: the composition the extensions allow. Coding
    /// certification waits for reconstruction, so a node on lossy links leaves
    /// the parent with one certifier while the child notarizes; Deferred
    /// certifies as soon as it has verified, so the standard stack does not
    /// reach this. Seeds run until one reaches it.
    #[test]
    fn single_certifier_term_starts_are_reached() {
        assert_reached(&[SINGLE_CERTIFIER_TERM_START], || {
            for seed in 0..64u8 {
                fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(MarshalDisrupterInput {
                    degraded_network: true,
                    ..extended_input(vec![seed], 6, Handoff::Vote(()))
                });
                if reach::count(SINGLE_CERTIFIER_TERM_START) > 0 {
                    break;
                }
            }
        });
    }

    /// The poison fires only on an input whose victim backfills a nullified
    /// byzantine-led view, so seeds run until the forgery lands and it must
    /// land in at least one of them.
    #[test]
    fn standard_certificate_poison_runs_under_certificate_mock() {
        assert_adversary_acted(&[disrupter::ACTOR, POISON_ACTOR], || {
            for seed in 0..128u8 {
                fuzz_marshal_standard_certificate_poison::<SimplexCertificateMock>(smoke_input(
                    vec![seed],
                    8,
                ));
                if commonware_consensus_fuzz_core::byzantine::count(POISON_ACTOR) > 0 {
                    break;
                }
            }
        });
    }

    /// The raw bytes select the dissemination fault, so one seed per fault
    /// runs: every fault announces the proposal, and every fault but `Omit`
    /// gossips the block.
    #[test]
    fn block_dissemination_runs_under_byzantine_first_leader() {
        let seed_for = |fault: MarshalBroadcastFault| {
            (0u8..=255)
                .map(|seed| vec![seed])
                .find(|bytes| {
                    MarshalBroadcastFault::sample(&mut FuzzRng::new(bytes.clone())) == fault
                })
                .expect("some seed selects every dissemination fault")
        };
        for fault in [
            MarshalBroadcastFault::Omit,
            MarshalBroadcastFault::Partition,
            MarshalBroadcastFault::Equivocate,
        ] {
            for term_length in [TermLength::ONE, TermLength::new(NZU32!(2))] {
                assert_adversary_acted(&[ANNOUNCE_ACTOR], || {
                    fuzz_marshal_standard_block_dissemination::<
                        SimplexCertificateMockByzantineFirstLeader,
                    >(MarshalDisrupterInput {
                        raw_bytes: seed_for(fault),
                        required_containers: 1,
                        term_length,
                        degraded_network: true,
                        // A non-`AnyScope` strategy keeps the seed's sampled mode.
                        strategy: StrategyChoice::SmallScope {
                            fault_rounds: 1,
                            fault_rounds_bound: 1,
                        },
                        ..smoke_input(vec![], 1)
                    });
                });
                let gossiped = byzantine::count(GOSSIP_ACTOR) > 0;
                assert_eq!(
                    gossiped,
                    fault != MarshalBroadcastFault::Omit,
                    "{fault:?} gossip: {:?}",
                    byzantine::snapshot()
                );
            }
        }
    }

    /// A seed whose raw bytes select the partition fault.
    fn partition_seed() -> Vec<u8> {
        (0u8..=255)
            .map(|seed| vec![seed])
            .find(|bytes| {
                MarshalBroadcastFault::sample(&mut FuzzRng::new(bytes.clone()))
                    == MarshalBroadcastFault::Partition
            })
            .expect("some seed selects the partition fault")
    }

    /// Under the faulty application and a single-view term the byzantine
    /// leader's first-term block is one the honest application rejects, offered
    /// to the replicas the fault picks, and the next term's honest leader votes
    /// early over it. The run checks safety only.
    #[test]
    fn block_dissemination_proposes_in_a_rejected_view() {
        assert_reached(&[REJECTED_VIEW_OFFER, REJECTED_PARENT_VOTE], || {
            assert_adversary_acted(&[ANNOUNCE_ACTOR, GOSSIP_ACTOR], || {
                fuzz_marshal_standard_block_dissemination::<
                    SimplexCertificateMockByzantineFirstLeader,
                >(MarshalDisrupterInput {
                    raw_bytes: partition_seed(),
                    required_containers: 2,
                    application: ApplicationChoice::Faulty,
                    handoff: Handoff::Vote(()),
                    degraded_network: true,
                    // A non-`AnyScope` strategy keeps the seed's sampled mode.
                    strategy: StrategyChoice::SmallScope {
                        fault_rounds: 1,
                        fault_rounds_bound: 1,
                    },
                    ..smoke_input(vec![], 2)
                });
            });
        });
    }

    /// At the epoch boundary a term-start prepare re-proposes the boundary block
    /// and stages it whatever the sampled decision. Seeds run until one reaches
    /// it.
    #[test]
    fn boundary_reproposals_are_staged() {
        assert_reached(&[PREPARE_REUSE], || {
            for seed in 0..32u8 {
                fuzz_marshal_standard_disrupter::<SimplexCertificateMock>(MarshalDisrupterInput {
                    handoff: Handoff::Vote(()),
                    ..smoke_input(vec![seed], MAX_REQUIRED)
                });
                if reach::count(PREPARE_REUSE) > 0 {
                    break;
                }
            }
        });
    }

    /// A forged height is disseminated under every nonzero offset and term
    /// length. Deferred votes for it and fails its certification, which times the
    /// view out; the run checks safety only.
    #[test]
    fn block_dissemination_forges_heights() {
        let seed = partition_seed();
        for height_offset in [HeightOffset::One, HeightOffset::Two] {
            for term in 1..=MAX_TERM_LENGTH {
                assert_adversary_acted(&[GOSSIP_ACTOR, FORGED_HEIGHT_ACTOR], || {
                    fuzz_marshal_standard_block_dissemination::<
                        SimplexCertificateMockByzantineFirstLeader,
                    >(MarshalDisrupterInput {
                        raw_bytes: seed.clone(),
                        required_containers: 2,
                        term_length: TermLength::new(NZU32!(term)),
                        height_offset,
                        degraded_network: true,
                        // A non-`AnyScope` strategy keeps the seed's sampled mode.
                        strategy: StrategyChoice::SmallScope {
                            fault_rounds: 1,
                            fault_rounds_bound: 1,
                        },
                        ..smoke_input(vec![], 2)
                    });
                });
            }
        }
    }

    /// The poison must stay armed on some views and off the rest: a predicate
    /// that never matches would quietly reduce the target to the plain
    /// disrupter, and one that matches everything restores the false positive.
    #[cfg(feature = "mocks")]
    #[test]
    fn byzantine_led_tracks_the_rotating_schedule() {
        deterministic::Runner::default().start(|mut context| async move {
            let (_, schemes) = SimplexCertificateMock::setup(
                &mut context,
                commonware_consensus_fuzz_core::NAMESPACE,
                NUM_VALIDATORS,
            );
            let poisonable = byzantine_led::<SimplexCertificateMock>(&schemes[0], TermLength::ONE);
            for view in 1..=3 * u64::from(NUM_VALIDATORS) {
                assert_eq!(
                    poisonable(View::new(view)),
                    view % u64::from(NUM_VALIDATORS) == BYZANTINE_IDX as u64,
                    "view {view}"
                );
            }
        });
    }

    /// Equivocation on the consensus channels and shard faults on the block
    /// channel are separate actors; both must act.
    #[test]
    fn coding_disrupter_runs_under_certificate_mock() {
        assert_adversary_acted(
            &[coding_disrupter::ACTOR, coding_disrupter::SHARDS_ACTOR],
            || {
                fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(MarshalDisrupterInput {
                    strategy: StrategyChoice::SmallScope {
                        fault_rounds: 1,
                        fault_rounds_bound: 1,
                    },
                    ..smoke_input(vec![0], 2)
                });
            },
        );
    }

    /// Several Byzantine-led views with shard and backfill faults armed; the
    /// honest nodes must still reach the target, and the poisoner, which only
    /// answers backfill requests, must have answered at least once.
    ///
    /// The resolver samples backfill peers by the useful bytes they served, so once
    /// an honest peer answers, the never-credited poisoner is rarely asked: these
    /// seeds are ones whose runs ask it.
    #[test]
    fn coding_block_poison_runs_under_certificate_mock() {
        assert_adversary_acted(&[coding_disrupter::BACKFILL_POISON_ACTOR], || {
            for seed in [vec![1], vec![2], vec![7], vec![10], vec![11]] {
                fuzz_marshal_coding_block_poison::<SimplexCertificateMock>(MarshalDisrupterInput {
                    degraded_network: true,
                    ..smoke_input(seed, 6)
                });
            }
        });
    }

    /// The victim's lookups of the planned block, from a run's seam trace.
    fn pressure_lookups(trace: &[seams::Event]) -> Vec<(u64, bool, bool, bool)> {
        trace
            .iter()
            .filter_map(|event| match event {
                seams::Event::PressureLookup {
                    lookup,
                    found,
                    acted,
                    still,
                } => Some((*lookup, *found, *acted, *still)),
                _ => None,
            })
            .collect()
    }

    /// The empty input runs `LateEvict` (its `strategy` is `AnyScope`); on the fixed
    /// code the delivery at lookup 2 leaves the block found there, gone from the
    /// cache, and the run still makes progress.
    #[test]
    fn late_evict_empty_input_acts_at_second_lookup() {
        use arbitrary::Arbitrary as _;
        let input = MarshalDisrupterInput::arbitrary(&mut arbitrary::Unstructured::new(&[]))
            .expect("the empty input decodes");
        assert!(matches!(input.strategy, StrategyChoice::AnyScope));
        assert_eq!(
            dissemination_fault(&input),
            MarshalBroadcastFault::LateEvict
        );
        seams::reset();
        fuzz_marshal_standard_block_dissemination::<SimplexCertificateMockByzantineFirstLeader>(
            input,
        );
        let trace = seams::take_trace();
        let lookups = pressure_lookups(&trace);
        assert!(lookups.len() >= 3, "lookups: {lookups:?}");
        assert_eq!(lookups[0], (1, false, false, false));
        assert_eq!(lookups[1], (2, true, true, false));
        assert_eq!(
            (lookups[2].0, lookups[2].1, lookups[2].2),
            (3, false, false)
        );
        assert_eq!(
            lookups.iter().filter(|(_, _, acted, _)| *acted).count(),
            1,
            "one delivery per run"
        );
        assert!(!trace.contains(&seams::Event::StallPanic));
    }

    /// `sample` never returns `LateEvict`: every tape of 0 to 3 bytes.
    #[test]
    fn sample_never_returns_late_evict() {
        let sample = |bytes: Vec<u8>| MarshalBroadcastFault::sample(&mut FuzzRng::new(bytes));
        assert_ne!(sample(Vec::new()), MarshalBroadcastFault::LateEvict);
        for len in 1..=3u32 {
            for value in 0..(1u32 << (8 * len)) {
                let bytes = value.to_le_bytes()[..len as usize].to_vec();
                assert_ne!(sample(bytes), MarshalBroadcastFault::LateEvict);
            }
        }
    }

    /// The entry runs `LateEvict` exactly when `strategy` is `AnyScope`, and the
    /// sampled mode otherwise.
    #[test]
    fn dissemination_fault_is_late_evict_exactly_for_any_scope() {
        use arbitrary::Arbitrary as _;
        let mut rng = FuzzRng::new(b"dissemination_fault".to_vec());
        let (mut any_scope, mut other) = (0, 0);
        for len in 0..2_000usize {
            let bytes: Vec<u8> = (0..len % 97).map(|_| rng.random()).collect();
            let Ok(input) =
                MarshalDisrupterInput::arbitrary(&mut arbitrary::Unstructured::new(&bytes))
            else {
                continue;
            };
            let fault = dissemination_fault(&input);
            if matches!(input.strategy, StrategyChoice::AnyScope) {
                any_scope += 1;
                assert_eq!(fault, MarshalBroadcastFault::LateEvict);
            } else {
                other += 1;
                assert_eq!(
                    fault,
                    MarshalBroadcastFault::sample(&mut FuzzRng::new(input.raw_bytes.clone()))
                );
            }
        }
        assert!(any_scope > 0 && other > 0, "{any_scope} {other}");
    }

    /// Runs the disrupter on `input` with `plan` armed, over the inline wrapper
    /// when `inline`, else the deferred one, and returns the run's end and the
    /// links the slow layer gave.
    fn slow_run(
        inline: bool,
        input: MarshalDisrupterInput,
        plan: slow::SlowPlan,
    ) -> (Duration, Vec<slow::LinkCall>) {
        slow::Slowed { inner: input, plan }.run(|input| {
            let (_, end, _) = if inline {
                run_standard_disrupter_with::<SimplexCertificateMock, InlineMarshal>(
                    MarshalChoice::Inline,
                    input,
                    None,
                    None,
                    None,
                )
            } else {
                run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None)
            };
            (end, slow::log())
        })
    }

    /// A connected degraded run with slow links, on either wrapper: until GST
    /// each pair runs its class over its own link, the degraded link with its
    /// success rate on the last node's six edges. The run checks progress and
    /// lasts until GST, which gives every pair the loss-free `LINK`, the
    /// degraded ones included, and every honest node then progresses.
    #[test]
    fn slow_classes_compose_with_degraded_links_and_end_at_gst() {
        // `(sender + receiver) % 4` on each pair: classes 0, 1 and 3 on the last
        // node's edges.
        let plan = slow::SlowPlan::new(std::array::from_fn(|sender| {
            std::array::from_fn(|receiver| {
                if sender == receiver {
                    0
                } else {
                    ((sender + receiver) % slow::CLASSES) as u8
                }
            })
        }));
        let last = NUM_VALIDATORS as usize - 1;
        for inline in [false, true] {
            let input = MarshalDisrupterInput {
                degraded_network: true,
                ..smoke_input(vec![0], 2)
            };
            let (end, log) = slow_run(inline, input, plan.clone());
            assert!(end > FAULT_PHASE, "inline={inline} ends at {end:?}");
            slow::check_log_healed(
                &log,
                &plan,
                &slow::MARSHAL_CLASSES,
                |sender, receiver| {
                    if sender == last || receiver == last {
                        degraded_link()
                    } else {
                        LINK.clone()
                    }
                },
                |_, _| LINK.clone(),
            );
        }
    }

    /// A spell on a slowed degraded edge, on either wrapper: the edge runs its
    /// class link `C`, then `C` with the spell's extra latency, then `C` again,
    /// and from GST its degraded link `U`, all at the degraded success rate.
    /// The faulty application makes the run safety-only, which keeps the lossy
    /// link after GST.
    #[test]
    fn a_spell_on_a_degraded_edge_runs_c_then_slower_then_c_then_u() {
        let ms = Duration::from_millis;
        let mut classes = [[0u8; slow::NODES]; slow::NODES];
        classes[3][2] = 1;
        let spell = slow::Spell {
            sender: 3,
            receiver: 2,
            start: ms(2_000),
            length: ms(50),
            extra: ms(1_000),
        };
        let plan = slow::SlowPlan::new(classes).with_spells(vec![spell]);
        let delta = slow::MARSHAL_CLASSES[1];
        let (degraded, class) = (degraded_link(), delta.apply(&degraded_link()));
        for inline in [false, true] {
            let input = MarshalDisrupterInput {
                degraded_network: true,
                application: ApplicationChoice::Faulty,
                ..smoke_input(vec![0], 2)
            };
            let (end, log) = slow_run(inline, input, plan.clone());
            assert!(end > FAULT_PHASE, "inline={inline} ends at {end:?}");
            let edge: Vec<_> = log
                .iter()
                .filter(|call| (call.sender, call.receiver) == (3, 2))
                .map(|call| {
                    (
                        call.latency,
                        call.jitter,
                        call.success_rate,
                        call.spell.is_some(),
                        call.after_gst,
                    )
                })
                .collect();
            let (first, rate) = (delta.apply(&LINK), degraded.success_rate);
            assert_eq!(
                edge,
                [
                    (
                        first.latency,
                        first.jitter,
                        first.success_rate,
                        false,
                        false
                    ),
                    (class.latency, class.jitter, rate, false, false),
                    (class.latency + spell.extra, class.jitter, rate, true, false),
                    (class.latency, class.jitter, rate, true, false),
                    (degraded.latency, degraded.jitter, rate, false, true),
                ],
                "inline={inline}"
            );
        }
    }

    /// Under a static cut a spell runs only on a pair the cut leaves linked: a
    /// spell on a cut pair leaves the pair cut.
    #[test]
    fn a_spell_on_a_cut_pair_does_nothing() {
        let ms = Duration::from_millis;
        let spell = |receiver| slow::Spell {
            sender: 0,
            receiver,
            start: ms(2_000),
            length: ms(50),
            extra: ms(500),
        };
        // {0,1} | {2,3}: 0->2 is cut, 0->1 is linked.
        let plan = slow::SlowPlan::default().with_spells(vec![spell(1), spell(2)]);
        let input = MarshalDisrupterInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..smoke_input(vec![0], 2)
        };
        let (end, log) = slow_run(false, input, plan);
        assert!(end > FAULT_PHASE, "ends at {end:?}");
        let spelled: Vec<_> = log
            .iter()
            .filter(|call| call.spell.is_some())
            .map(|call| (call.sender, call.receiver, call.latency))
            .collect();
        assert_eq!(
            spelled,
            [(0, 1, LINK.latency + ms(500)), (0, 1, LINK.latency)]
        );
    }

    /// A plan with class 0 on every pair and no spell attaches nothing: the run
    /// ends as soon as every honest node reaches its target, as without the plan.
    #[test]
    fn slow_plan_of_class_zero_keeps_the_early_exit() {
        let plain = run_standard_disrupter::<SimplexCertificateMock>(
            smoke_input(vec![0], 2),
            None,
            None,
            None,
        )
        .1;
        assert!(plain < FAULT_PHASE, "{plain:?}");
        for plan in [
            slow::SlowPlan::default(),
            slow::SlowPlan::new([[0; slow::NODES]; slow::NODES]),
        ] {
            let (end, log) = slow_run(false, smoke_input(vec![0], 2), plan);
            assert_eq!(end, plain);
            assert!(log.is_empty());
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/fetch_poison_acceptance/tests.rs"]
mod fetch_poison_acceptance;
