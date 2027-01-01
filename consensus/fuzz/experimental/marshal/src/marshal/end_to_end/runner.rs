//! Multi-node marshal end-to-end harness runner.
//!
//! Runs the committee armed on its thread ([`committee::armed`]): `N4F1C3`
//! (three honest validators plus one byzantine `Disrupter`) unless the entry of
//! a certificate-mock disrupter target drew `N4F0C4`, `N5F1C4`, `N6F1C5` or
//! `N7F2C5`, whose first `faults` validators each run a `Disrupter`,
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
//!   run passes. A checked slow run without a crash instead heals when the
//!   highest honest height leaves two heights of headroom, or at GST.
//! - GST: the network heals (`apply_partition(None)`); the `Disrupter` stays
//!   active (its faults are not gated by GST).
//! - Phase 2 (post-GST): each honest marshal below `MAX_REQUIRED` must reach its
//!   target (`required`, or baseline + 1) within the marshal runner's post-GST
//!   budget; failure to make progress panics with a per-node diagnostic. A
//!   saturated node is excluded, and an empty checked set is counted and
//!   reported as unmeasured. A run that `Liveness` leaves safety-only (a
//!   faulty application, a forged height or a forged workload operation) gets
//!   no verdict: its window lasts at most [`progress::SAFETY_TAIL_WINDOW`],
//!   closes silently, and the run checks safety only.
//!
//! [`progress::run_three_phase`] runs these phases ([`DisrupterDriver`]).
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
//! heals and, unless the run checks safety only, requires every honest node
//! below the epoch boundary, the restarted one included, to progress. The delivery check
//! gets a restart marker for the node: its new incarnation may replay from the height its
//! marshal recovered, never above its last delivery, and with the digests it
//! delivered before. On the coding stack the node's shard engine restarts with
//! it, empty: the shard checks (RD-1, RB-1 and RB-2) judge its first
//! incarnation just before the abort and its new one at the end, and RB-2
//! judges each engine only on blocks that engine held.
//!
//! A run that crashes a node on one runtime (not on hosts) wakes its honest
//! engines' timers late on one run in four, as Chaos does ([`late_timers`]): a
//! plan drawn from the input's runtime tape, each byte XORed with
//! [`late_timers::LATE_TIMER_TAG`], makes a share of them wake up to
//! [`late_timers::LATE_TIMER_MAX_DELAY`] after their deadlines, also after the
//! restart. The harness's own waits, the marshal actors, the applications and
//! the byzantine actor keep exact timers.
//!
//! Generic over the consensus scheme `P`, so the same driver serves every
//! certificate scheme: most fuzz targets use the cheap `SimplexCertificateMock`,
//! and the deferred disrupter also runs the production
//! `SimplexBls12381ThresholdVrf` and `SimplexEd25519` schemes, one target each.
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
//! engines, so both are fully in-epoch equivocating adversaries. The honest
//! validators must still deliver the target number of ordered blocks.

use super::{
    BLOCKS_PER_EPOCH, MAX_REQUIRED,
    app::{
        ApplicationChoice, BlockContextRegistry, DeliveryReporter, FaultyConfig, NodeRole,
        SelectedBlockBuilderApp,
    },
    block_disrupter::{self, HeightOffset, MarshalBroadcastFault},
    cache_pressure::empty_slot,
    channel_cut,
    coding_disrupter::{self, CodingFaults, ExtendedPoison, LeaderLog, PoisonRecords, ShardBurst},
    coding_stack::{
        self, CodingB, CodingCoded, CodingCtx, CodingVariant, CommitmentOf, DigestLookups,
        ShardsMailbox, coding_genesis, coding_marshaled, sample_shards_mailbox_size,
        setup_validator_coding_recorded, start_engine_coding_with_networks,
    },
    committee, congestion,
    crash::{self, CrashStartMode, VictimHost},
    finalized_log::FinalizedLog,
    gray, hetero,
    input::{MAX_ANCESTRY_DEPTH, MAX_TWINS_ROUNDS, MarshalDisrupterInput},
    invariants::{
        self, CertificationAgreementInvariant, HeaderMismatchInvariant, Liveness, RecoveryBracket,
        Restart, StartAt,
    },
    knobs::{self, Stack},
    modes, poison_tape,
    processed_tap::{ProcessedTap, Reading},
    ring::{NoWorkload, StandardWorkload},
    rollback::{self, Schedule},
    storage_io::{self, Faults, Restarted, Tasks},
    trace_oracle::{self, TraceProfile},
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
    simplex::{
        Floor,
        elector::{Config as ElectorConfig, Elector, Mode as _},
        marshal::{
            Start,
            core::{Mailbox, Variant},
            mocks::{
                application::Application,
                block::ready,
                harness::{LINK, NUM_VALIDATORS, TEST_QUOTA},
            },
            standard::Standard,
        },
        scheme::Scheme as SimplexScheme,
        types::{Activity, Finalization},
    },
    types::{Epoch, FixedEpocher, Height, Participant, Round, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    BYZANTINE_IDX, FAULT_PHASE, FUZZ_LOG_ENV, JournaledVotes, NetworkChannels,
    PINNED_OPTIMISTIC_VIEWS, clog,
    continuation::{
        Channel, Hook, ReplicaTap, gate, tap_automaton, tap_blocker, tap_elector, tap_finalized,
        tap_reporter,
    },
    disrupter,
    durability::{DurabilityTap, ReportedArtifacts, check_reported_durable},
    fault_budget::{self, Fault},
    gray_failure::{self, GrayController},
    hosts::{SIMULATOR, join_metrics},
    ingress::{self, Sample},
    journaled_votes, journaled_votes_with_digest,
    knobs::reject_override,
    late_timers::{self, LateTimerController},
    mode_liveness::ModeLivenessInput,
    network::{ActivityKind, CertificatePoison, CertificatePoisonReceiver},
    progress::{
        self, FaultPhaseOutcome, HealMode, Phase, PipelineOutcome, PostGstPlan, TargetPolicy,
    },
    reach,
    run_digest::RecordedRunner as _,
    simplex::Simplex,
    sizes, slow, start_disrupter_with_epoch, state_bounds,
    storage_io::{controllers, take_stray_panic},
    strategy::StrategyChoice,
    try_journaled_votes, try_journaled_votes_with_digest,
    utils::{BaselineTopology, Partition, SetPartition, apply_partition, set_link},
    yielding_sync,
};
use commonware_cryptography::{
    Committable as _, Digest, Digested, Digestible,
    certificate::{Attester as CertificateScheme, ConstantProvider, Roster as _},
    sha256::Digest as Sha256Digest,
};
use commonware_p2p::{CheckedSender, LimitedSender, Recipients, simulated::Link};
use commonware_resolver::p2p::mocks::{Message as ResolverMessage, Payload as ResolverPayload};
#[cfg(test)]
use commonware_runtime::Runner;
use commonware_runtime::{
    Clock, Handle, IoBufs, Metrics as _, Spawner as _, Supervisor as _,
    deterministic::{self, World},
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
    collections::{BTreeMap, BTreeSet},
    fmt,
    num::NonZeroUsize,
    sync::Arc,
    task::{Context, Waker},
    time::{Duration, SystemTime},
};

/// Marshal backlog for the disrupter and coding configurations, unless the
/// run's knobs or size plan give another one (`sizes::max_pending_acks`); the
/// acknowledgement check holds every honest marshal to the window it runs with.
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
pub(super) const NO_POST_GST_PROGRESS: &str = "marshal: no post-GST progress";

/// Heights left below the epoch boundary when a checked slow run heals early.
const POST_GST_HEADROOM: u64 = 2;
/// Highest honest height that triggers the early headroom heal.
const HEADROOM_TRIGGER: u64 = MAX_REQUIRED - POST_GST_HEADROOM;
/// A checked post-GST phase with at least one honest node below the boundary.
pub(crate) const POST_GST_MEASURED: &str = "marshal_post_gst_measured";
/// A checked post-GST phase, or a checked Twins wait, whose honest nodes are
/// all at the boundary.
const POST_GST_UNMEASURED_SATURATED: &str = "marshal_post_gst_unmeasured_saturated";
/// A checked slow run whose headroom trigger ended phase 1 before GST.
const POST_GST_HEADROOM_HEAL: &str = "marshal_post_gst_headroom_heal";

/// Honest validator whose certificate backfill the poison target attacks.
/// [`force_poison`] makes it the degraded victim, whose lossy links make it
/// the node that falls behind and backfills.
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
/// changes. An elector that derives each leader from the certificate that
/// unlocks its view (`ElectorMode::early` is `None`) has no schedule before
/// the run, so under it no view is known to be Byzantine-led and none is
/// admitted.
pub(super) fn byzantine_led<P: Simplex>(
    scheme: &SchemeOf<P>,
    term_length: TermLength,
) -> impl Fn(View) -> bool + Send + 'static + use<P> {
    led_by::<P>(scheme, term_length, BYZANTINE_IDX)
}

/// The views participant `leader` leads in epoch zero, as [`byzantine_led`]
/// reads them for the first Byzantine node: none under an elector without a
/// schedule before the run.
pub(super) fn led_by<P: Simplex>(
    scheme: &SchemeOf<P>,
    term_length: TermLength,
    leader: usize,
) -> impl Fn(View) -> bool + Send + 'static + use<P> {
    let elector = P::elector(term_length, PINNED_OPTIMISTIC_VIEWS).build(scheme.participants());
    move |view| {
        <<P::Elector as ElectorConfig<SchemeOf<P>>>::Elector as Elector<SchemeOf<P>>>::Mode::early()
            .is_some_and(|input| {
                elector.elect(Round::new(Epoch::zero(), view), input)
                    == Participant::from_usize(leader)
            })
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
            .field("degraded_victim", &input.degraded_victim)
            .field("partition", &input.partition)
            .field("strategy", &input.strategy)
            .field("forwarding", &input.forwarding)
            .finish()
    }
}

/// The lossy link a degraded network gives every edge of its victim.
pub(super) const fn degraded_link() -> Link {
    Link {
        latency: Duration::from_millis(50),
        jitter: Duration::from_millis(50),
        success_rate: probability!(0.6),
    }
}

/// Gives every edge of participant `victim_idx` the [`degraded_link`].
async fn apply_degraded_network<P: Simplex>(
    oracle: &mut commonware_p2p::simulated::Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    victim_idx: usize,
) {
    let victim = &participants[victim_idx];
    let degraded = degraded_link();
    for (peer_idx, peer) in participants
        .iter()
        .enumerate()
        .filter(|(peer_idx, _)| *peer_idx != victim_idx)
    {
        set_link(
            oracle,
            victim.clone(),
            peer.clone(),
            slow::link(victim_idx, peer_idx, &degraded),
        )
        .await
        .unwrap();
        set_link(
            oracle,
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

/// How phase 1 ends for one marshal run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultPhase {
    /// End when every honest node reaches its required height, or at the bound.
    UntilTargets,
    /// Heal at `gst`, or at the headroom trigger when `headroom` is set.
    UntilGst { gst: SystemTime, headroom: bool },
}

/// Selects the phase-1 policy without reading or changing runtime state.
fn fault_phase(now: SystemTime, liveness: Liveness, crashed: bool, slowed: bool) -> FaultPhase {
    if !crashed && !slowed {
        return FaultPhase::UntilTargets;
    }
    FaultPhase::UntilGst {
        gst: now + FAULT_PHASE,
        headroom: liveness == Liveness::Checked && slowed && !crashed,
    }
}

/// What ended a fixed-GST phase 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultPhaseEnd {
    Gst,
    Headroom,
}

/// Waits until `highest` reaches the headroom trigger or `gst` arrives. A
/// trigger first seen at `gst` counts as GST.
async fn wait_for_headroom(
    context: &deterministic::Context,
    gst: SystemTime,
    mut highest: impl FnMut() -> u64,
) -> FaultPhaseEnd {
    loop {
        let Ok(remaining) = gst.duration_since(context.current()) else {
            return FaultPhaseEnd::Gst;
        };
        if remaining.is_zero() {
            return FaultPhaseEnd::Gst;
        }
        if highest() >= HEADROOM_TRIGGER {
            return FaultPhaseEnd::Headroom;
        }
        context.sleep(POLL.min(remaining)).await;
    }
}

/// The checked post-GST measurement, before its bounded wait starts.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PostGstMeasurement {
    Measured(Vec<progress::Watch>),
    Unmeasured { saturated: Vec<(usize, u64)> },
}

/// Builds a checked watch set without targets already met at the epoch ceiling.
fn post_gst_measurement(nodes: &[usize], baselines: &[u64], required: u64) -> PostGstMeasurement {
    assert_eq!(nodes.len(), baselines.len(), "one baseline per node");
    let (measurable, saturated): (Vec<_>, Vec<_>) = nodes
        .iter()
        .copied()
        .zip(baselines.iter().copied())
        .partition(|(_, baseline)| *baseline < MAX_REQUIRED);
    if measurable.is_empty() {
        return PostGstMeasurement::Unmeasured { saturated };
    }
    let (nodes, baselines): (Vec<_>, Vec<_>) = measurable.into_iter().unzip();
    PostGstMeasurement::Measured(progress::watch(
        &nodes,
        &baselines,
        TargetPolicy::AdvanceAtLeast {
            required,
            cap: Some(MAX_REQUIRED),
        },
    ))
}

/// Counts and reports a checked post-GST plan that measures nothing, as every
/// honest node in `saturated` (with its height) is at the epoch ceiling.
fn report_saturated(saturated: &[(usize, u64)]) {
    reach::record(POST_GST_UNMEASURED_SATURATED);
    if cfg!(not(fuzzing)) || std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!(
            "marshal liveness: outcome=unmeasured reason=saturated \
             ceiling={MAX_REQUIRED} excluded={saturated:?}"
        );
    }
}

/// Counts and reports a checked wait that measured nothing, as every honest
/// node in `saturated` (with its height) is at the epoch ceiling
/// ([`report_saturated`]), and records the run's liveness as unmeasured.
pub(super) fn report_unmeasured(saturated: &[(usize, u64)]) {
    report_saturated(saturated);
    reach::record(reach::labels::oracle::LIVENESS_UNMEASURED);
}

/// The [`progress::ThreePhaseDriver`] of the standard and coding disrupter
/// runners: the pre-GST / GST / post-GST liveness window of
/// [`progress::run_three_phase`]. A post-GST window that closes short is a
/// failure only under `Liveness::Checked`; a `Liveness::SafetyOnly` run waits
/// at most [`progress::SAFETY_TAIL_WINDOW`] after its heal.
///
/// Without a fixed GST, phase 1 lasts [`FAULT_PHASE`] from its start and ends
/// early once every honest node reached `required`. A crash or safety-only slow
/// run holds to its fixed GST. A checked slow run without a crash can end at
/// the headroom trigger. Every run that enters phase 2 heals before it reads its
/// baselines; checked runs measure only nodes still below the epoch boundary.
/// The run ends with `finish`, its end-of-run checks over the honest
/// applications.
struct DisrupterDriver<'a, BL: Block, KEY: commonware_utils::Array, F> {
    /// The network of the run.
    oracle: &'a commonware_p2p::simulated::Oracle<KEY, deterministic::Context>,
    /// The participants, in index order.
    participants: &'a [KEY],
    /// The honest nodes' applications, by participant index.
    honest_apps: Vec<(usize, Application<BL>)>,
    /// The height every honest node must reach.
    required: u64,
    /// Whether the run checks liveness.
    liveness: Liveness,
    /// How phase 1 ends.
    fault_phase: FaultPhase,
    /// The post-GST window of a checked run.
    window: Duration,
    /// Reports a post-GST stall before its failure message is built.
    on_stall: Option<StallReport<'a>>,
    /// The ledger poison whose retry check runs once the gate is done.
    ledger: Option<&'a CertificatePoison<KEY>>,
    /// The run's stack label.
    stack: &'a str,
    /// On hosts, the crash victim's host, whose metrics the stall state also
    /// reads ([`run_metrics`]).
    victim_host: Option<&'a VictimHost>,
    /// The end-of-run checks.
    finish: F,
}

impl<BL, KEY, F, T> progress::ThreePhaseDriver for DisrupterDriver<'_, BL, KEY, F>
where
    BL: Block,
    KEY: commonware_utils::Array,
    F: AsyncFnOnce(Vec<(usize, Application<BL>)>) -> T,
{
    type Key = KEY;
    type EndResult = T;

    fn mode(&self) -> HealMode {
        heal_mode(self.liveness)
    }

    fn baseline(&self) -> BaselineTopology {
        BaselineTopology::full_mesh(self.participants.len(), &LINK)
    }

    fn failure_prefix(&self, _healed: bool) -> &'static str {
        NO_POST_GST_PROGRESS
    }

    async fn run_fault_phase(&mut self, context: &deterministic::Context) -> FaultPhaseOutcome {
        // Phase 1: hold the pre-GST network fault until the selected target,
        // headroom trigger or GST. The root future polls progress directly so
        // timed-out phase-1 watchers do not keep running into the post-GST
        // phase.
        let honest_apps = &self.honest_apps;
        let phase1_targets: Vec<(usize, u64)> = honest_apps
            .iter()
            .map(|(idx, _)| (*idx, self.required))
            .collect();
        let phase1_early_complete = match self.fault_phase {
            FaultPhase::UntilTargets => {
                wait_for_targets(context, honest_apps, &phase1_targets, FAULT_PHASE).await
            }
            FaultPhase::UntilGst { gst, headroom } => {
                if headroom {
                    let highest = || {
                        honest_apps
                            .iter()
                            .map(|(_, app)| highest_delivered(app))
                            .max()
                            .unwrap_or(0)
                    };
                    if wait_for_headroom(context, gst, highest).await == FaultPhaseEnd::Headroom {
                        reach::record(POST_GST_HEADROOM_HEAL);
                        if std::env::var_os(FUZZ_LOG_ENV).is_some() {
                            eprintln!(
                                "marshal liveness: outcome=headroom trigger={HEADROOM_TRIGGER} \
                                 ceiling={MAX_REQUIRED}"
                            );
                        }
                    }
                } else {
                    context.sleep_until(gst).await;
                }
                false
            }
        };
        // Phase 1 ends: the slow verification stops before the heal and before
        // the clogs release what they hold.
        hetero::lift();
        // Temporary bandwidth and backlog limits lift first, so what they held
        // arrives within its link's latency and the heal's barrier finds the
        // congestion healed.
        congestion::clear_temporary(self.oracle, self.participants).await;
        // A temporary channel cut heals before anything held is released.
        channel_cut::heal_temporary::<KEY>();
        // GST heals the network topology and ends the slow links. A run that
        // checks progress gives every pair the loss-free `LINK`, a degraded edge
        // included: post-GST progress is promised only when no honest message
        // is dropped. A safety-only run gives each pair its underlying link
        // back, so its safety is still checked over a lossy link after GST. The
        // byzantine `Disrupter` stays active (its process faults are not gated
        // by GST).
        if phase1_early_complete {
            FaultPhaseOutcome::CompletedBeforeGst
        } else {
            FaultPhaseOutcome::Heal
        }
    }

    async fn plan_post_gst(
        &mut self,
        _context: &deterministic::Context,
        _healed_at: Option<SystemTime>,
    ) -> PostGstPlan {
        // Read baselines after the heal. A checked run leaves a saturated node
        // out of the measured set and reports an empty set as unmeasured.
        let (nodes, baselines): (Vec<usize>, Vec<u64>) = self
            .honest_apps
            .iter()
            .map(|(idx, app)| (*idx, highest_delivered(app)))
            .unzip();
        #[allow(unused_mut, reason = "a test seam raises targets")]
        let mut watches = match self.liveness {
            Liveness::Checked if self.required <= MAX_REQUIRED => {
                match post_gst_measurement(&nodes, &baselines, self.required) {
                    PostGstMeasurement::Measured(watches) => {
                        reach::record(POST_GST_MEASURED);
                        watches
                    }
                    PostGstMeasurement::Unmeasured { saturated } => {
                        report_saturated(&saturated);
                        return PostGstPlan::Unmeasured;
                    }
                }
            }
            // Safety-only runs and directed impossible-target controls keep
            // the old target policy.
            _ => progress::watch(
                &nodes,
                &baselines,
                TargetPolicy::AdvanceAtLeast {
                    required: self.required,
                    cap: Some(MAX_REQUIRED),
                },
            ),
        };
        #[cfg(test)]
        seams::raise_phase2_targets(&mut watches);
        PostGstPlan::Wait {
            watches,
            progress_window: self.window,
            safety_tail: progress::SAFETY_TAIL_WINDOW,
        }
    }

    async fn wait_gate(
        &mut self,
        context: &deterministic::Context,
        phase: &Phase<'_>,
        watches: &[progress::Watch],
    ) -> bool {
        // Phase 2: each measured honest marshal must reach its target within
        // the post-GST window.
        let targets: Vec<(usize, u64)> = watches
            .iter()
            .map(|watch| (watch.node, watch.target))
            .collect();
        wait_for_targets(context, &self.honest_apps, &targets, phase.window).await
    }

    async fn current_progress(&mut self, node: usize) -> u64 {
        delivered(&self.honest_apps, node)
    }

    fn on_stall(
        &mut self,
        context: &deterministic::Context,
        stall: &progress::Stall<'_>,
    ) -> Option<String> {
        if let Some(on_stall) = self.on_stall {
            on_stall(&stall.missed, &stall.nodes);
        }
        #[cfg(test)]
        seams::push(seams::Event::StallPanic);
        Some(super::twins::stack::stall_state_of(
            run_metrics(context, self.victim_host),
            &self.honest_apps,
            |node| state_bounds::Node::public_key(&self.participants[node]),
            self.stack,
        ))
    }

    async fn after_gate(
        &mut self,
        context: &deterministic::Context,
        _phase: Option<&Phase<'_>>,
        _outcome: PipelineOutcome,
    ) {
        if let Some(ledger) = self.ledger {
            evaluate_retry(ledger, context);
        }
    }

    async fn check_safety(self, _context: &deterministic::Context, _outcome: PipelineOutcome) -> T {
        (self.finish)(self.honest_apps).await
    }
}

/// The heal mode of a run whose liveness is `liveness`.
pub(super) const fn heal_mode(liveness: Liveness) -> HealMode {
    match liveness {
        Liveness::Checked => HealMode::Progress,
        Liveness::SafetyOnly => HealMode::SafetyOnly,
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

/// The context a crash victim's incarnation runs under: the root context of its
/// running host on a run on hosts ([`VictimHost`]), else `context`.
fn host_or<'a>(
    context: &'a deterministic::Context,
    host: Option<&'a VictimHost>,
) -> &'a deterministic::Context {
    host.map_or(context, VictimHost::context)
}

/// The prefix of the failure of an honest node whose task ended while the
/// harness had not stopped it.
pub(crate) const ACTOR_LIVENESS: &str = "ACTOR-LIVENESS violated";

/// Fails the run with [`ACTOR_LIVENESS`] when one of `tasks`, the named tasks
/// of honest node `node`, ended, by a panic or a return. Polls each task once
/// and never waits.
pub(super) fn check_live_tasks(node: usize, tasks: &mut [(&'static str, Handle<()>)]) {
    let mut cx = Context::from_waker(Waker::noop());
    for (name, handle) in tasks {
        assert!(
            handle.poll_sync(&mut cx).is_pending(),
            "{ACTOR_LIVENESS}: honest node {node} actor {name} exited early"
        );
    }
}

/// The named tasks of one incarnation of an honest node, each of which runs
/// until the harness stops the node.
pub(super) struct LiveTasks {
    /// The tasks that own the node's storage, the Marshal actor first: those a
    /// storage plan judges on its victim.
    storage: Vec<(&'static str, Handle<()>)>,
    /// The node's other tasks.
    other: Vec<(&'static str, Handle<()>)>,
}

impl LiveTasks {
    /// The tasks `storage`, which own the node's storage with the Marshal
    /// actor first, and `other`.
    pub(super) fn new(
        storage: impl IntoIterator<Item = (&'static str, Handle<()>)>,
        other: impl IntoIterator<Item = (&'static str, Handle<()>)>,
    ) -> Self {
        Self {
            storage: storage.into_iter().collect(),
            other: other.into_iter().collect(),
        }
    }

    /// The storage-owning tasks, for a storage plan to judge; the other tasks
    /// keep running unwatched.
    pub(super) fn into_storage(self) -> Tasks {
        Tasks::new(self.storage.into_iter().map(|(_, handle)| handle))
    }

    /// Fails the run when one of the tasks of honest node `node` ended.
    fn check(&mut self, node: usize) {
        check_live_tasks(node, &mut self.storage);
        check_live_tasks(node, &mut self.other);
    }
}

/// The tasks of every honest node of a run that the harness has not stopped,
/// crashed or handed to a storage plan.
#[derive(Default)]
pub(super) struct HonestTasks(Mutex<BTreeMap<usize, LiveTasks>>);

impl HonestTasks {
    /// Watches `tasks`, the running incarnation of honest node `node`.
    pub(super) fn watch(&self, node: usize, tasks: LiveTasks) {
        self.0.lock().insert(node, tasks);
    }

    /// Stops watching honest node `node`, which the harness stops next.
    pub(super) fn forget(&self, node: usize) {
        self.0.lock().remove(&node);
    }

    /// Fails the run when a task of a watched node ended. While a storage
    /// plan's controllers are in force, a panic their hook did not let unwind
    /// fails the run first, as the stray panic it is.
    pub(super) fn check(&self) {
        if !controllers().is_empty()
            && let Some(stray) = take_stray_panic()
        {
            panic!("{}: {stray}", storage_io::STRAY_PANIC);
        }
        for (node, tasks) in self.0.lock().iter_mut() {
            tasks.check(*node);
        }
    }
}

/// Test seams of the liveness check: a task of an honest node ends while its
/// node runs.
#[cfg(test)]
pub(super) mod plant {
    use commonware_macros::select;
    use commonware_runtime::{Clock as _, Handle, Spawner as _, Supervisor as _, deterministic};
    use std::{cell::Cell, time::Duration};

    /// A task of an honest node.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in super::super) enum Actor {
        /// The buffered broadcast engine of the node's marshal.
        Broadcast,
        /// The shard engine of the node, on the single-epoch coding stack.
        Shards,
        /// The Simplex engine of the node's first epoch, on a multi-epoch
        /// stack, which its orchestrator runs.
        Epoch,
        /// The same engine, ended once its orchestrator holds the epoch's
        /// boundary, so that the end and the boundary are both ready when the
        /// orchestrator next selects ([`at_boundary`]); the delay is unused.
        EpochAtBoundary,
    }

    /// Ends `actor` of honest node `node` on this thread: its task is aborted
    /// `after` it started. The first start of that task spends it, so every
    /// other start runs whole.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in super::super) struct Ended {
        pub(in super::super) node: usize,
        pub(in super::super) actor: Actor,
        pub(in super::super) after: Duration,
    }

    thread_local! {
        static ENDED: Cell<Option<Ended>> = const { Cell::new(None) };
    }

    /// Plants `ended` on this thread until the returned guard drops, which
    /// restores what was planted before, also when the test unwinds.
    pub(in super::super) fn end(ended: Ended) -> Planted {
        Planted {
            previous: ENDED.replace(Some(ended)),
        }
    }

    /// Guard of [`end`]: restores the previous plant on drop.
    #[must_use = "the plant is removed when the guard drops"]
    pub(in super::super) struct Planted {
        previous: Option<Ended>,
    }

    impl Drop for Planted {
        fn drop(&mut self) {
            ENDED.set(self.previous);
        }
    }

    /// Aborts its task when dropped, so a caller that aborts the task it was
    /// handed also stops the planted task.
    struct Aborting(Handle<()>);

    impl Drop for Aborting {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    /// `task`, the task of `actor` of honest node `node`, spawned on
    /// `context`: when the plant is for them, which spends it, the task of a
    /// watcher on `context` that aborts `task` once the plant's delay passed
    /// and ends with it; otherwise `task` itself.
    pub(in super::super) fn task(
        context: &deterministic::Context,
        node: usize,
        actor: Actor,
        task: Handle<()>,
    ) -> Handle<()> {
        let Some(after) = spend(node, actor) else {
            return task;
        };
        context
            .child("planted_end")
            .spawn(move |context| async move {
                let mut task = Aborting(task);
                select! {
                    _ = &mut task.0 => {},
                    _ = context.sleep(after) => {
                        task.0.abort();
                        let _ = (&mut task.0).await;
                    },
                }
            })
    }

    /// The delay of the plant when it is for `actor` of honest node `node`,
    /// which spends it.
    fn spend(node: usize, actor: Actor) -> Option<Duration> {
        let ended = ENDED
            .get()
            .filter(|ended| ended.node == node && ended.actor == actor)?;
        ENDED.set(None);
        Some(ended.after)
    }

    /// Whether the orchestrator of honest node `node` ends its first epoch's
    /// engine once it holds the epoch's boundary ([`Actor::EpochAtBoundary`]),
    /// which spends the plant.
    pub(in super::super) fn at_boundary(node: usize) -> bool {
        spend(node, Actor::EpochAtBoundary).is_some()
    }
}

/// The current metrics of the run of `context`: on a run on hosts, those of the
/// simulator host joined with those of the crash victim's running host, where
/// the victim's engines register theirs ([`join_metrics`]); else those of
/// `context`.
fn run_metrics(context: &deterministic::Context, host: Option<&VictimHost>) -> String {
    match host.and_then(VictimHost::running) {
        Some(victim) => join_metrics([context.encode(), victim.encode()]),
        None => context.encode(),
    }
}

/// Crashes `participants[victim]`, the victim of a crash run, whose
/// incarnation runs under `node`. On hosts it crashes the victim's host after
/// its plan's wait, behind the reset of its peer sets ([`VictimHost::crash`]),
/// and the host stays down until [`restart_victim_host`]; else it aborts `node`
/// and awaits it. Returns the time up to which the crash claims the syncs it
/// started as finished ([`crashed_at`]), and, when not on hosts, a context on
/// the victim's storage.
async fn crash_victim<K: commonware_utils::Array>(
    context: &deterministic::Context,
    oracle: &commonware_p2p::simulated::Oracle<K, deterministic::Context>,
    participants: &[K],
    victim: usize,
    faults: &Option<Faults>,
    node: Handle<()>,
    host: &mut Option<VictimHost>,
) -> (SystemTime, Option<deterministic::Context>) {
    match host {
        Some(host) => {
            host.crash(context, oracle, &participants[victim]).await;
            let at = crashed_at(faults, context);
            drop(node);
            (at, None)
        }
        None => {
            let at = crashed_at(faults, context);
            node.abort();
            let _ = node.await;
            (at, Some(context.child("crash")))
        }
    }
}

/// On hosts, after the crash victim's downtime: restarts its host with no task
/// and no peer set ([`VictimHost::restart`]) and returns a context on its
/// storage; `None` when not on hosts.
fn restart_victim_host(host: &mut Option<VictimHost>) -> Option<deterministic::Context> {
    host.as_mut().map(|host| host.restart().child("crash"))
}

/// How an incarnation of an honest node's marshal starts
/// ([`crash::start_mode`]). Its Simplex engine starts from the floor of the
/// boot ([`Self::simplex_floor`]) and resumes from its voter journal, which
/// every incarnation of the node shares.
pub(super) enum Boot<S: commonware_cryptography::certificate::Verifier, C: Digest, Bk> {
    /// From genesis, on the node's own Marshal partitions.
    Genesis,
    /// From genesis, on the bootstrap partitions of a crash victim
    /// ([`storage_io::bootstrap_prefix`]): its bootstrap incarnation, and every
    /// later one when that bootstrap found no start or the victim's voter
    /// journal does not let it join there ([`boot_after`]).
    Bootstrap,
    /// From `Start::Floor` with the finalization, on the node's own
    /// partitions.
    Floor(Finalization<S, C>),
    /// From `Start::Anchor` with the block, on the node's own partitions; the
    /// finalization of the block is the floor of the node's Simplex engine.
    Anchor(Bk, Finalization<S, C>),
}

impl<S: commonware_cryptography::certificate::Verifier, C: Digest, Bk: Clone> Boot<S, C, Bk> {
    /// The start of the marshal, where `genesis` is the genesis block.
    fn start(&self, genesis: Bk) -> Start<S, C, Bk> {
        match self {
            Self::Genesis | Self::Bootstrap => Start::Genesis(genesis),
            Self::Floor(finalization) => Start::Floor(finalization.clone()),
            Self::Anchor(block, _) => Start::Anchor(block.clone()),
        }
    }

    /// The partition prefix of the Marshal storage of `validator`; `None` for
    /// its own.
    fn prefix(&self, validator: &impl fmt::Display) -> Option<String> {
        match self {
            Self::Bootstrap => Some(storage_io::bootstrap_prefix(validator)),
            Self::Genesis | Self::Floor(_) | Self::Anchor(..) => None,
        }
    }

    /// The floor the Simplex engine starts from, where `genesis` is the
    /// commitment of the genesis block: the finalization of a floor or an
    /// anchor start, as a node that joins there starts, and genesis otherwise.
    fn simplex_floor(&self, genesis: C) -> Floor<S, C> {
        match self {
            Self::Genesis | Self::Bootstrap => Floor::Genesis(genesis),
            Self::Floor(finalization) | Self::Anchor(_, finalization) => {
                Floor::Finalized(finalization.clone())
            }
        }
    }
}

/// The [`Boot`] of an honest node of the standard stack.
type StandardBoot<P> = Boot<SchemeOf<P>, Sha256Digest, Digested<B<P>>>;

/// The [`Boot`] of an honest node of the coding stack.
type CodingBoot<P> = Boot<SchemeOf<P>, CommitmentOf<P>, Arc<CodingCoded<P>>>;

/// The block and the finalization at `height` that one of the marshals of
/// `peers`, by node, stores, once one stores both, waited for at most
/// [`crash::BOOTSTRAP_CAP`]; `None` past that.
///
/// Invariant: finalization_matches_delivery. The finalization a marshal
/// returns at a height finalizes the block it returns there: its payload is
/// the commitment of that block.
async fn bootstrapped<S, V>(
    context: &deterministic::Context,
    peers: &[(usize, Mailbox<S, V>)],
    height: Height,
    stack: &str,
) -> Option<(V::Block, Finalization<S, V::Commitment>)>
where
    S: CertificateScheme,
    V: Variant,
{
    let deadline = context.current() + crash::BOOTSTRAP_CAP;
    loop {
        for (idx, mailbox) in peers {
            let Some(block) = mailbox.get_block(height).await else {
                continue;
            };
            let Some(finalization) = mailbox.get_finalization(height).await else {
                continue;
            };
            let finalized = finalization.proposal.payload;
            let stored = V::commitment(&block);
            assert!(
                finalized == stored,
                "Invariant violation: finalization_matches_delivery: node{idx} returned a \
                 finalization of {finalized:?} at height {}, where it stores {stored:?}; \
                 stack={stack}",
                height.get(),
            );
            return Some((block, finalization));
        }
        let Ok(remaining) = deadline.duration_since(context.current()) else {
            return None;
        };
        if remaining.is_zero() {
            return None;
        }
        context.sleep(POLL.min(remaining)).await;
    }
}

/// Where the marshal of `boot`, a start at `height`, starts, and the reach
/// label of a floor or anchor start.
fn start_of<S, V>(
    boot: &Boot<S, V::Commitment, V::Block>,
    height: Height,
) -> (StartAt, Option<&'static str>)
where
    S: commonware_cryptography::certificate::Verifier,
    V: Variant,
    V::Block: Digestible<Digest = Sha256Digest>,
{
    match boot {
        Boot::Genesis | Boot::Bootstrap => (StartAt::Genesis, None),
        Boot::Floor(finalization) => (
            StartAt::Floor {
                height,
                digest: V::commitment_to_inner(finalization.proposal.payload),
            },
            Some(modes::CRASH_START_FLOOR),
        ),
        Boot::Anchor(block, _) => (
            StartAt::Anchor {
                height,
                digest: block.digest(),
            },
            Some(modes::E2E_START_ANCHOR),
        ),
    }
}

/// The boot of a crash victim's marshal after its bootstrap toward a start
/// of `mode`, given what [`bootstrapped`] found and what its voter journal
/// held when the bootstrap incarnation stopped. The victim leaves the
/// bootstrap partitions only when it can join at the found finalization
/// ([`joins_at`]). Otherwise it stays on them, from genesis: its voter
/// journal may hold votes for blocks that only that storage holds.
fn boot_after<S: commonware_cryptography::certificate::Verifier, C: Digest, Bk>(
    mode: CrashStartMode,
    found: Option<(Bk, Finalization<S, C>)>,
    journaled: &JournaledVotes<C>,
) -> Boot<S, C, Bk> {
    match (mode, found) {
        (CrashStartMode::Genesis, _) => Boot::Genesis,
        (CrashStartMode::Floor, Some((_, finalization))) if joins_at(journaled, &finalization) => {
            Boot::Floor(finalization)
        }
        (CrashStartMode::Anchor, Some((block, finalization)))
            if joins_at(journaled, &finalization) =>
        {
            Boot::Anchor(block, finalization)
        }
        (CrashStartMode::Floor | CrashStartMode::Anchor, _) => Boot::Bootstrap,
    }
}

/// Whether a crash victim whose voter journal holds `journaled` can start on
/// empty Marshal partitions from `finalization`, as a node that joins there.
/// Its journal holds no own notarize or finalize vote and no certification
/// above the view of `finalization`: a certification and an own finalize vote
/// follow the sync of their block into the bootstrap partitions, and an own
/// notarize vote names a block that the victim proposed or verified, whose
/// store into them runs beside the vote. A nullify names no block. And its
/// journal holds `finalization` itself, so its Simplex engine, which reports
/// that floor at once and journals it only after its replay when the journal
/// holds no finalization at or above it, reports nothing that is not
/// durable.
fn joins_at<S: commonware_cryptography::certificate::Verifier, C: Digest>(
    journaled: &JournaledVotes<C>,
    finalization: &Finalization<S, C>,
) -> bool {
    #[cfg(test)]
    if seams::join_forced() {
        return true;
    }
    let view = finalization.view();
    journaled
        .notarizes
        .last()
        .is_none_or(|(above, _)| *above <= view)
        && journaled
            .finalizes
            .last()
            .is_none_or(|(above, _)| *above <= view)
        && journaled
            .certifications
            .last()
            .is_none_or(|above| *above <= view)
        && journaled
            .finalizations
            .contains(&(view, finalization.proposal.payload))
}

/// What the next incarnation of crash victim `idx`, validator `validator`,
/// keeps of its bootstrap incarnation, whose sink is `application`, under
/// `boot`. Under [`Boot::Bootstrap`] it keeps that storage, so it keeps the
/// sink too, and the storage plan of `faults` moves onto the bootstrap
/// partitions ([`Faults::moved_to`], drawing from `tape`): the sink and the
/// length of its delivery log, where the next incarnation continues it. Under
/// any other boot it keeps nothing, and the sink goes to `retired`.
fn keep_bootstrap<S, C, Bk, B>(
    boot: &Boot<S, C, Bk>,
    idx: usize,
    validator: &impl fmt::Display,
    application: Application<B>,
    retired: &mut Vec<(usize, Application<B>)>,
    faults: &mut Option<Faults>,
    tape: &[u8],
) -> Option<(Application<B>, usize)>
where
    S: commonware_cryptography::certificate::Verifier,
    C: Digest,
    B: Block,
{
    if !matches!(boot, Boot::Bootstrap) {
        retired.push((idx, application));
        return None;
    }
    *faults = faults
        .take()
        .map(|faults| faults.moved_to(storage_io::bootstrap_prefix(validator), tape));
    let at = application.delivered().len();
    Some((application, at))
}

/// Runs `run` on `executor` under the trace oracle of `profile`: on hosts as
/// the orchestration future of the world, on the simulator host's root
/// context, else on the runtime's root context.
fn run_on<F, Fut>(
    hosts: bool,
    profile: TraceProfile,
    executor: deterministic::Runner,
    run: F,
) -> Fut::Output
where
    F: FnOnce(deterministic::Context, Option<World>) -> Fut,
    Fut: Future,
{
    if hosts {
        trace_oracle::run_checked(profile, || {
            executor.orchestrate_recorded(|world| {
                let context = world.host(SIMULATOR).context();
                run(context, Some(world))
            })
        })
    } else {
        trace_oracle::start(profile, executor, |context| run(context, None))
    }
}

/// The late-timer scope of a disrupter run over its runtime tape `tape`: a
/// run that crashes a node, not on `hosts`, holds the controller
/// [`LateTimerController::from_tape`] gives (none on three runs in four);
/// every other run opens no scope.
fn late_timer_scope(hosts: bool, tape: &[u8]) -> Option<late_timers::Scope> {
    if crash::armed().is_none() || hosts {
        return None;
    }
    #[cfg(test)]
    if let Some(plan) = seams::forced_late_timers() {
        let controller = LateTimerController::new(plan, FuzzRng::new(vec![0x5a; 8]));
        return Some(late_timers::scope(Some(Arc::new(controller))));
    }
    Some(late_timers::scope(LateTimerController::from_tape(tape)))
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
    crashed >= read + deterministic::Config::new().cycle().get() * (yielding_sync::turns() + 2)
}

/// What a crash victim's marshal answered before the cut: its processed height,
/// the finalizations it returned for its delivered heights, and when.
pub(super) struct Observed<S: CertificateScheme, C: Digest> {
    processed: Option<Height>,
    finalizations: Vec<(Height, Finalization<S, C>)>,
    at: SystemTime,
}

impl<S: CertificateScheme, C: Digest> Observed<S, C> {
    /// Reads the victim's `mailbox` for every height its `application` was delivered.
    ///
    /// Invariant: finalization_matches_delivery. A finalization marshal returns
    /// for a delivered height finalizes the block delivered there.
    pub(super) async fn read<V, A>(
        context: &deterministic::Context,
        mailbox: &Mailbox<S, V>,
        application: &Application<A>,
        idx: usize,
        stack: &str,
    ) -> Self
    where
        V: Variant<Commitment = C>,
        V::Block: Digestible<Digest = A::Digest>,
        A: Block,
    {
        let processed = mailbox
            .get_processed()
            .await
            .map(|processed| processed.height());
        let mut finalizations = Vec::new();
        let delivered = application.delivered();
        let heights: BTreeSet<Height> = delivered.iter().map(|(height, _)| *height).collect();
        for height in heights {
            if let Some(finalization) = mailbox.get_finalization(height).await {
                let finalized = V::commitment_to_inner(finalization.proposal.payload);
                for (_, digest) in delivered.iter().filter(|(at, _)| *at == height) {
                    assert!(
                        finalized == *digest,
                        "Invariant violation: node{idx} returned a finalization of {finalized:?} \
                         at height {}, where it delivered {digest:?}; stack={stack}",
                        height.get(),
                    );
                }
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
        let settled = sync_settled(self.at, crashed);
        self.claiming(|_| settled, application, max_pending_acks)
    }

    /// What of the observation binds the aborted node, claiming the
    /// finalizations at the heights `durable` says a completed sync covered.
    pub(super) fn claiming<A: Block>(
        self,
        durable: impl Fn(Height) -> bool,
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
        let finalizations = self
            .finalizations
            .into_iter()
            .filter(|(height, _)| durable(*height))
            .collect();
        AtCrash {
            bracket,
            max_pending_acks,
            delivered,
            finalizations,
            start: StartAt::Genesis,
        }
    }
}

/// The time of the victim's abort, now, up to which its crash claims the
/// syncs it started as finished; a live storage failure bounds it
/// ([`Faults::claims_until`]).
fn crashed_at(faults: &Option<Faults>, context: &deterministic::Context) -> SystemTime {
    let now = context.current();
    faults
        .as_ref()
        .map_or(now, |faults| faults.claims_until(now))
}

/// One incarnation that a crashed node started after its crash, as the
/// recovery check judges it.
#[derive(Clone)]
pub(super) struct Recovery {
    /// Where it continues the node's delivery log.
    pub(super) restart: Restart,
    /// The heights it may recover as its first dispatch.
    pub(super) bracket: RecoveryBracket,
    /// The processed height its actor records, also after the actor ends.
    pub(super) processed: ProcessedTap,
}

/// The restarts of `incarnations`, in order.
pub(super) fn restarts_of(incarnations: &[Recovery]) -> Vec<Restart> {
    incarnations
        .iter()
        .map(|incarnation| incarnation.restart)
        .collect()
}

/// Records the `incarnations` that node `idx` started after its crash in
/// `restarts`, the first continuing its delivery log where the crash left it.
pub(super) fn record_restarts(
    #[cfg_attr(not(test), allow(unused_variables))] context: &deterministic::Context,
    idx: usize,
    incarnations: &[Recovery],
    restarts: &mut Vec<(usize, Vec<Restart>)>,
) {
    if incarnations.is_empty() {
        return;
    }
    let incarnations = restarts_of(incarnations);
    #[cfg(test)]
    for restart in &incarnations {
        seams::push(seams::Event::Restarted(
            context.current().epoch(),
            idx,
            *restart,
        ));
    }
    push_restarts(restarts, idx, incarnations);
}

/// Adds `own`, in order, to the restarts of node `idx` in `restarts`, after
/// those recorded for it already: the in-order check reads one entry per
/// node.
fn push_restarts(restarts: &mut Vec<(usize, Vec<Restart>)>, idx: usize, own: Vec<Restart>) {
    match restarts.iter_mut().find(|(node, _)| *node == idx) {
        Some((_, recorded)) => recorded.extend(own),
        None => restarts.push((idx, own)),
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
/// blocks, the finalizations it returned before the cut, and the block its
/// start names.
pub(super) struct AtCrash<S: CertificateScheme, C: Digest, D> {
    bracket: RecoveryBracket,
    max_pending_acks: NonZeroUsize,
    delivered: Vec<(Height, D)>,
    finalizations: Vec<(Height, Finalization<S, C>)>,
    start: StartAt,
}

impl<S: CertificateScheme, C: Digest, D: Digest> AtCrash<S, C, D> {
    /// What a marshal that started at `start` must recover: its bracket starts
    /// at the first height of that start and, when `anchored`, judges the
    /// durability of the anchor of an anchor start
    /// ([`RecoveryBracket::anchored`]).
    pub(super) fn starting(self, start: StartAt, anchored: bool) -> Self {
        Self {
            bracket: self
                .bracket
                .starting_at(start.first())
                .anchored(start.anchor().filter(|_| anchored)),
            start,
            ..self
        }
    }

    /// Applies a planted [`seams::CrashPlant`] to what [`Self::check`] compares, at a
    /// height above every one the run reaches.
    #[cfg(test)]
    pub(super) fn plant(&mut self, plant: Option<seams::CrashPlant>) {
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

    /// The [`RecoveryBracket`] of the incarnation of the crashed node that starts
    /// now, after `earlier`, the last incarnation that started, if any, given
    /// what its sink was handed so far (`delivered`, in order).
    ///
    /// The first incarnation recovers inside the crash's bracket. A later one
    /// starts after a storage plan stopped `earlier` and the harness aborted
    /// every task of `earlier`. `earlier` may advance the durable height first:
    /// it dispatches the blocks its archives hold above the height it
    /// recovered, and its actor syncs what its sink acknowledges.
    /// - The floor is that of one incarnation that answered the processed
    ///   height `earlier` recovered and delivered what `earlier` delivered:
    ///   that height is durable, since `earlier` read it back from storage after
    ///   the crash and no plan fails a write, and the check of `earlier` keeps it
    ///   inside its own bracket, so the floor is never below the crash's.
    /// - The ceiling is the processed height the actor of `earlier` recorded
    ///   last: it records a height before it syncs it, and a handle the sink
    ///   takes after that actor ended advances nothing.
    /// - The bracket of a retry of an anchor start judges the durability of the
    ///   anchor: `earlier` recovered above it, so it read back a processed
    ///   height at or above it.
    pub(super) fn bracket_after<T>(
        &self,
        earlier: Option<&Recovery>,
        delivered: &[(Height, T)],
    ) -> RecoveryBracket {
        let Some(earlier) = earlier else {
            return self.bracket;
        };
        let processed = earlier.restart.from.previous();
        let since = &delivered[earlier.restart.at..];
        let handed: Vec<_> = processed
            .into_iter()
            .chain(since.iter().map(|(height, _)| *height))
            .map(|height| (height, ()))
            .collect();
        // An incarnation is recorded only once its actor's init returned, and
        // that init registered the gauge.
        let ceiling = match earlier.processed.recorded() {
            Reading::Unregistered => {
                panic!("an incarnation whose init returned registered its processed height")
            }
            Reading::Unset => None,
            Reading::Height(height) => Some(height),
        };
        RecoveryBracket::with_ceiling(processed, &handed, ceiling, self.max_pending_acks)
            .starting_at(self.bracket.first())
            .anchored(self.start.anchor())
    }

    /// Invariant: crash_recovers_durable_state
    ///
    /// Checks the restarted node `idx`, whose `incarnations` started after its
    /// crash, through the `mailbox` of the last, which runs on, before the cut
    /// heals: the height each incarnation dispatches first is inside its
    /// [`Recovery::bracket`]; every block the node delivered above genesis
    /// before its crash is in its archive with the delivered digest (the actor
    /// dispatches a block only after a sync covers its write); and every
    /// finalization it returned before the cut is still returned. The archives of
    /// these stacks are immutable, so nothing was pruned. A marshal that started
    /// at an anchor still returns it ([`StartAt::check_retained`]).
    async fn check<V>(
        &self,
        idx: usize,
        incarnations: &[Recovery],
        mailbox: &Mailbox<S, V>,
        stack: &str,
    ) where
        V: Variant<Commitment = C>,
        V::Block: Digestible<Digest = D>,
        D: Into<Sha256Digest>,
    {
        self.check_retained(
            idx,
            incarnations,
            mailbox,
            || (Height::zero(), Height::zero()),
            stack,
        )
        .await;
        if let Some(anchor) = self.start.anchor() {
            let restored = mailbox
                .get_block(anchor)
                .await
                .map(|block| block.digest().into());
            #[cfg(test)]
            let restored =
                restored.filter(|_| !seams::start_planted(seams::StartPlant::LostAnchor));
            self.start.check_retained(idx, restored, stack);
        }
    }

    /// [`Self::check`] over finalized stores that may have pruned: a block or a
    /// finalization may be missing only below the height `floors` gives for its
    /// store (blocks, then finalizations) once it is found missing, the highest
    /// height that store started a prune below.
    pub(super) async fn check_retained<V>(
        &self,
        idx: usize,
        incarnations: &[Recovery],
        mailbox: &Mailbox<S, V>,
        floors: impl Fn() -> (Height, Height),
        stack: &str,
    ) where
        V: Variant<Commitment = C>,
        V::Block: Digestible<Digest = D>,
    {
        assert!(
            !incarnations.is_empty(),
            "the restarted node{idx} started no incarnation; stack={stack}"
        );
        for incarnation in incarnations {
            incarnation
                .bracket
                .check(idx, incarnation.restart.from, stack);
        }
        let mut seen = BTreeSet::new();
        for (height, digest) in &self.delivered {
            if height.is_zero() || !seen.insert(*height) {
                continue;
            }
            let restored = mailbox.get_block(*height).await.map(|block| block.digest());
            assert!(
                restored == Some(*digest) || (restored.is_none() && *height < floors().0),
                "Invariant violation: crash_recovers_durable_state: node{idx} lost the block it \
                 delivered at height {} across its crash: {restored:?}; stack={stack}",
                height.get(),
            );
        }
        for (height, finalization) in &self.finalizations {
            let restored = mailbox.get_finalization(*height).await;
            assert!(
                restored.as_ref().map_or(*height < floors().1, |restored| {
                    restored.round() == finalization.round()
                        && restored.proposal.payload == finalization.proposal.payload
                }),
                "Invariant violation: crash_recovers_durable_state: node{idx} lost the \
                 finalization it returned at height {} before its crash; stack={stack}",
                height.get(),
            );
        }
    }
}

/// Crypto: `P` (`SimplexCertificateMock`, the production `SimplexEd25519`,
/// or the production `SimplexBls12381ThresholdVrf` with its
/// certificate-driven `Random` elector, whose engines run every input at
/// single-view terms with no lookahead and the `Wait` handoff). Marshal:
/// standard, deferred. Cluster: the committee the runtime tape draws under
/// the certificate mock ([`committee`]), `N4F1C3` under the production
/// schemes; disrupter only (no Twins).
/// Liveness: checked except under a faulty application. App: from fuzz input.
pub fn fuzz_marshal_standard_disrupter<P: Simplex>(mut input: MarshalDisrupterInput) {
    let _committee = committee::arm::<P>(&mut input);
    let _knobs = knobs::arm(&input, Stack::Standard);
    let _ = run_standard_disrupter::<P>(input, None, None, None);
}

/// [`fuzz_marshal_standard_disrupter`] with the inline wrapper instead of the
/// deferred one: the same input, cluster, faults and checks. Crypto: `P`.
/// Marshal: standard, inline.
pub fn fuzz_marshal_standard_inline_disrupter<P: Simplex>(mut input: MarshalDisrupterInput) {
    let _committee = committee::arm::<P>(&mut input);
    let _knobs = knobs::arm(&input, Stack::Standard);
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
/// Under the always-accepting application and a zero height offset, under any
/// handoff, term length and lookahead, honest nodes must still route around the
/// byzantine-led first term and deliver the target number of ordered blocks;
/// every other sample checks safety only. Liveness: as above.
/// App: from fuzz input. Instantiate with a `P` whose elector pins the byzantine
/// index to view 1 (see `SimplexCertificateMockByzantineFirstLeader`).
///
/// An input whose `strategy` is `AnyScope` (every input too short to reach that
/// draw) runs `MarshalBroadcastFault::LateEvict` under the always-accepting
/// application and a zero height offset; every other input runs a sampled mode.
pub fn fuzz_marshal_standard_block_dissemination<P: Simplex>(input: MarshalDisrupterInput) {
    reject_override("fuzz_marshal_standard_block_dissemination");
    let (input, fault) = dissemination_input(input);
    let _ = run_standard_disrupter::<P>(input, None, Some(fault), None);
}

/// The input and the mode [fuzz_marshal_standard_block_dissemination] runs for
/// `input`: the input as a forging runner runs it
/// ([`MarshalDisrupterInput::forge`]), whose `LateEvict` run pins the
/// always-accepting application and a zero height offset.
pub(super) fn dissemination_input(
    input: MarshalDisrupterInput,
) -> (MarshalDisrupterInput, MarshalBroadcastFault) {
    let mut input = input.forge();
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
    reject_override("fuzz_marshal_standard_certificate_poison");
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

/// Whether a disrupter run starts the spells of its slow plan
/// ([`slow::spells`]): every run without a `continuation`, a run that
/// `crashes` a node included, since spells commute with the crash's cut and
/// restart. A continuation, which applies its partition at its release,
/// starts none. Both disrupter runners decide with it.
fn starts_spells(continuation: bool, crashes: bool) -> bool {
    let _ = crashes;
    !continuation
}

/// The tracing profile of a disrupter run, which stays in epoch zero. It has
/// no Byzantine participant when it runs a gray failure or a rollback, which
/// the runtime arms exactly when the plan is armed on this thread and the run
/// has no `continuation`; `gray_eligible` says whether the runner takes a gray
/// failure at all. Both disrupter runners decide with it before their runtime
/// starts and assert it against what the runtime armed.
fn disrupter_trace_profile(continuation: bool, gray_eligible: bool) -> TraceProfile {
    TraceProfile {
        all_honest: !continuation
            && ((gray_eligible && gray_failure::armed().is_some()) || rollback::armed().is_some()),
        single_epoch: true,
    }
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
    // With the fuzz log on, the run prints the counts it reached.
    let _reach = reach::RunLog::start();
    let input = input.for_engines::<P>();
    let committee = committee::armed();
    let rng = FuzzRng::new(input.raw_bytes.clone());
    // A crash run takes a storage plan, but not on hosts; one that is not off
    // catches task panics.
    let hosts = crash::on_hosts();
    let _storage_io = (!hosts).then(|| storage_io::arm(&input.raw_bytes));
    let _late = late_timer_scope(hosts, &input.raw_bytes);
    let cfg = deterministic::Config::new()
        .with_rng(rng)
        .with_catch_panics(!storage_io::armed().is_mild())
        .with_timeout(rollback::runtime_timeout());
    // Every run without a continuation takes a size plan.
    let _sizes = hook.is_none().then(|| sizes::arm(&input.raw_bytes));
    modes::record_marshal_disrupter_modes(&input);
    modes::record_disrupter_stack::<P>(modes::Variant::standard(marshal));
    modes::record_armed_faults();
    let planned = hook.is_none();
    let _disrupter = planned.then(|| disrupter::arm(&input.raw_bytes, input.term_length));
    let executor = deterministic::Runner::new(cfg);

    let term_length = input.term_length;
    let application_choice = input.application;
    // A faulty application (rejecting the byzantine leader's first view on the
    // dissemination target, and the last view of every term in the fault
    // window on the plain disrupter), a forged height, a forged workload
    // operation, a persistent channel cut or persistent congestion checks
    // safety only; the poison bases force the always-accepting application. A
    // compound run's settings give each honest engine its own settings, can
    // make the run safety-only and stretch its post-GST window.
    let forged_height = broadcast_fault.is_some() && input.height_offset != HeightOffset::Zero;
    let mode = ModeLivenessInput {
        accepting_application: application_choice == ApplicationChoice::AlwaysAccept,
        forged_workload: forged_height || workload.safety_only(),
        channel_cut_liveness_safe: !channel_cut::is_persistent(),
        congestion_liveness_safe: !congestion::is_persistent(),
        elector: modes::elector_kind::<P>(),
        ..Liveness::mode(input.handoff, input.optimistic_views, term_length)
    };
    let settings = hetero::armed();
    let base = hetero::base(&input);
    let liveness = settings.liveness(mode, term_length, base);
    let window = settings
        .window_scale(term_length, base)
        .scale_window(MARSHAL_LIVENESS_WINDOW);
    // In a crash or rollback run the syncs of every node suspend, so a crash can
    // land while one is in flight; other runs keep their schedule.
    let _suspend = (crash::armed().is_some() || rollback::armed().is_some())
        .then(|| yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS));
    let trace_profile = disrupter_trace_profile(hook.is_some(), true);

    let run = move |mut context: deterministic::Context, world: Option<World>| async move {
        if let Some(poison) = poison.as_ref().filter(|poison| poison.has_ledger()) {
            poison.start_ledger(context.child("poison_ledger"));
        }
        let ledger = poison.clone().filter(CertificatePoison::has_ledger);
        let _clock = LedgerClock(ledger.clone());
        // Shared fixture: the same participants/schemes drive the byzantine
        // disrupters, the honest engines, and the marshal providers.
        let (participants, schemes) = P::setup(
            &mut context,
            commonware_consensus_fuzz_core::NAMESPACE,
            committee.n,
        );

        let mut oracle = setup_network::<P>(context.child("network"), participants.clone()).await;
        setup_network_links::<P>(&mut oracle, &participants).await;
        if input.degraded_network {
            apply_degraded_network::<P>(&mut oracle, &participants, input.degraded_victim).await;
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
                input.degraded_network.then_some(input.degraded_victim),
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
        let max_pending_acks = knobs.map_or(sizes::max_pending_acks(MAX_PENDING_ACKS), |knobs| {
            knobs.max_pending_acks
        });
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
        assert_eq!(
            trace_profile.all_honest,
            gray.is_some() || rollback,
            "harness bug: the tracing profile disagrees with the armed plans"
        );
        // Every proposer of a gray-failure or rollback run, or of a run whose
        // committee has no Byzantine validator, registers the context of each
        // block it builds.
        let honest_proposers = gray.is_some()
            || rollback
            || (runner.is_none() && committee::byzantine(committee).is_empty());
        // Congestion limits go only on a run the three phases end, whose
        // fault phase clears a temporary plan's limits before the heal.
        assert!(
            !congestion::armed().has_bandwidth_fault()
                || (runner.is_none() && gray.is_none() && !rollback),
            "a congestion plan runs only on the plain disrupter"
        );
        // The storage plan of the crash victim, in force before it is built.
        let mut faults = crash.and_then(|plan| {
            Faults::start(
                plan.victim,
                storage_io::standard_prefixes(&participants[plan.victim], plan.victim),
                &input.raw_bytes,
            )
        });
        // A floor or anchor start of the crash victim, which bootstraps it from
        // genesis first (see [`crash`]).
        let start_mode = crash
            .filter(|_| gray.is_none() && crash::starts())
            .map(|_| crash::start_mode(&input.raw_bytes))
            .filter(|(mode, _)| *mode != CrashStartMode::Genesis);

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
        // The armed congestion's limits start here, once the baseline links are
        // in place, or at the crash's cut in a crash run.
        if schedule.is_none() {
            congestion::apply_armed(&oracle, &participants).await;
        }
        if starts_spells(runner.is_some(), crash.is_some()) {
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

        // Spawned marshal actors run until the root future completes; a
        // dropped handle detaches its task (it does not abort it). The run
        // keeps the tasks of each honest node in `live` or in its storage
        // faults.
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
        // Returns the sink, the height the node's marshal dispatches first
        // with the processed height its actor records, its mailbox and its
        // tasks.
        let finalized = invariants::HonestFinalizations::default();
        let log = FinalizedLog::default();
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
                                  durability: Durability<Sha256Digest>,
                                  boot: &StandardBoot<P>| {
            let validator = &participants[idx];
            let scheme = schemes[idx].clone();
            let (vote, certificate, resolver) = channel_cut::wrap_engine(validator, channels);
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
                boot.start(ready(genesis_marshal_block.clone())),
                None,
                max_pending_acks,
                None,
                tap,
                application,
                ack_delay,
                &log,
                boot.prefix(validator),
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

            let config = settings.node(idx, term_length, base);
            let application = workload.application(
                idx,
                genesis_commitment,
                &block_contexts,
                <SelectedBlockBuilderApp<Ctx<P>, SchemeOf<P>> as TwinsBlockBuilder<P>>::create(
                    application_choice,
                    faulty_config,
                    None,
                    block_contexts.clone(),
                    DeliveryReporter::new(
                        idx,
                        node.application.clone(),
                        Some(max_pending_acks),
                        stack_label.clone(),
                    ),
                    config.handoff,
                )
                .with_phase_delay(hetero::verify_delay(
                    idx,
                    config.knobs.certification_timeout(),
                )),
            );
            let builder = <M as TwinsMarshal<P, _>>::create(
                marshal,
                &validator_ctx,
                application.clone(),
                node.mailbox.clone(),
            );
            let actor = node.start(application);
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
            let reporter = invariants::FinalizationTap::new(
                DurabilityTap::new(reporter, durability),
                finalized.clone(),
            );
            let (vote_sender, vote_receiver) = vote;
            let (certificate_sender, certificate_receiver) = certificate;
            let engine = start_engine_with::<P, _, _, _, _>(
                validator_ctx,
                tap_blocker(tap, oracle.control(validator.clone())),
                scheme,
                tap_elector(tap, P::elector(term_length, config.optimistic_views)),
                automaton,
                builder.clone(),
                reporter,
                boot.simplex_floor(genesis_commitment),
                storage_io::standard_journal(idx),
                config.forwarding,
                &config.knobs,
                (vote_sender, gate(tap, vote_receiver, Channel::Vote)),
                (
                    certificate_sender,
                    gate(tap, certificate_receiver, Channel::Certificate),
                ),
                resolver,
            );
            let broadcast = node.broadcast;
            #[cfg(test)]
            let broadcast = plant::task(parent, idx, plant::Actor::Broadcast, broadcast);
            (
                node.application,
                (node.dispatch_from, node.processed),
                node.mailbox,
                LiveTasks::new(
                    [("actor", actor), ("simplex", engine)],
                    [("broadcast", broadcast)],
                ),
            )
        };

        // The tasks of every honest node the liveness check watches: neither
        // a Byzantine slot nor a storage plan's victim.
        let live = HonestTasks::default();
        // The crashed node, once built: its task, its sink and its header check.
        // On hosts its host starts first, so that it holds every channel the
        // node registers.
        let mut crashed = None;
        // The header check of every honest node, which spans its incarnations.
        let mut header_mismatches = Vec::new();
        let mut victim_host =
            world
                .as_ref()
                .zip(schedule.as_ref())
                .and_then(|(world, schedule)| {
                    let idx = schedule.victim();
                    schedule
                        .crashes(idx)
                        .then(|| VictimHost::start(world, idx, &input.raw_bytes))
                });
        // Whether validator `idx` is the crash victim, which registers its
        // channels on its host.
        let crashes = |idx: usize| {
            schedule
                .as_ref()
                .is_some_and(|schedule| schedule.crashes(idx))
        };
        // The marshals of the other honest nodes, which a floor or anchor start
        // reads its finalization or block from.
        let mut peers = Vec::new();
        for (idx, validator) in participants.iter().enumerate() {
            let scheme = schemes[idx].clone();
            let (vote, certificate, resolver) = register_engine_networks::<P>(
                host_or(&context, victim_host.as_ref().filter(|_| crashes(idx))),
                &oracle,
                validator.clone(),
            )
            .await;
            #[cfg(test)]
            if committee::seams::stopped(idx) {
                continue;
            }

            if committee::byzantine(committee).contains(&idx) && gray.is_none() && !rollback {
                if let Some(runner) = runner.as_mut() {
                    // The prefix acts as the byzantine node; its actor starts at the
                    // release.
                    trusted::adopt_byzantine(
                        &context,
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
                    // Each Byzantine validator follows its own plan. A
                    // leading plan publishes the Disrupter's blocks on a
                    // block-gossip engine of its own, unless the workload
                    // judges block contents the Disrupter's blocks do not
                    // carry.
                    let tape = &input.raw_bytes;
                    let plan =
                        committee::with_own_plan(tape, idx, term_length, planned, disrupter::plan);
                    let publisher: Option<Arc<dyn disrupter::Publisher<PublicKeyOf<P>>>> =
                        if plan.lead && !workload.judges_contents() {
                            Some(Arc::new(
                                block_disrupter::LeadPublisher::<P>::start(
                                    validator_ctx.child("lead_publisher"),
                                    &oracle,
                                    validator,
                                    FixedEpocher::new(BLOCKS_PER_EPOCH),
                                    genesis_commitment,
                                    block_contexts.clone(),
                                )
                                .await,
                            ))
                        } else {
                            None
                        };
                    committee::with_own_plan(tape, idx, term_length, planned, || {
                        start_disrupter_with_epoch::<P>(
                            validator_ctx.child("disrupter"),
                            scheme,
                            &input.strategy,
                            required,
                            Epoch::zero(),
                            vote,
                            certificate,
                            resolver,
                            publisher,
                        );
                    });
                }
                continue;
            }

            let tap = runner.as_ref().and_then(|runner| runner.tap(idx));
            let channels = (vote, certificate, resolver);
            let application = match schedule.as_ref().filter(|schedule| schedule.crashes(idx)) {
                Some(schedule) => {
                    let (node, parent) = node_task(host_or(&context, victim_host.as_ref())).await;
                    let header_mismatch = header_mismatch();
                    header_mismatches.push(header_mismatch.clone());
                    let (signer, reported) = schedule.record(idx).unwrap_or_else(|| {
                        (
                            signer_of::<P>(&scheme),
                            Arc::new(Mutex::new(ReportedArtifacts::default())),
                        )
                    });
                    // A bootstrap incarnation acknowledges at once, and no storage
                    // plan reaches it.
                    let (boot, victim_ack_delay) = match start_mode {
                        Some(_) => (Boot::Bootstrap, Duration::ZERO),
                        None => (Boot::Genesis, schedule.ack_delay()),
                    };
                    let (application, _, mailbox, tasks) = start_honest(
                        &mut oracle,
                        &parent,
                        idx,
                        channels,
                        tap.as_ref(),
                        None,
                        header_mismatch.clone(),
                        victim_ack_delay,
                        Some((signer, reported.clone())),
                        &boot,
                    )
                    .await;
                    match &faults {
                        Some(faults) if start_mode.is_none() => {
                            faults.started(&context, tasks.into_storage());
                        }
                        Some(_) => {}
                        None => live.watch(idx, tasks),
                    }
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
                    let header_mismatch = header_mismatch();
                    header_mismatches.push(header_mismatch.clone());
                    let (application, _, mailbox, tasks) = start_honest(
                        &mut oracle,
                        &context,
                        idx,
                        channels,
                        tap.as_ref(),
                        None,
                        header_mismatch,
                        ack_delay,
                        schedule.as_ref().and_then(|schedule| schedule.record(idx)),
                        &Boot::Genesis,
                    )
                    .await;
                    // Every Byzantine slot started its disrupter above; a gray
                    // or rollback run has none and starts every node here.
                    live.watch(idx, tasks);
                    if start_mode.is_some() {
                        peers.push((idx, mailbox));
                    }
                    application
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

        // A crash or safety-only slow run holds to GST. A checked slow run
        // without a crash can heal once the highest honest height leaves two
        // heights of epoch headroom.
        let fault_phase = fault_phase(
            context.current(),
            liveness,
            crash.is_some(),
            slow::slowed_run(),
        );

        // The crash: after the lead-in, cut the network; then stop the node's whole
        // task tree, let its storage go, and restart it on the same storage and
        // sink behind the cut, before GST. Its new incarnation's first delivery is
        // recorded as a restart. A rollback takes its steps around the crash of
        // its leader instead (see [`Schedule`]).
        let mut restarts = Vec::new();
        // Where the crash victim's marshal started, and the sink of its
        // bootstrap incarnation when the next incarnation does not keep it.
        let mut victim_start = None;
        let mut retired: HonestApps<P> = Vec::new();
        if let (Some(schedule), Some((node, application, header_mismatch, mailbox, reported))) =
            (schedule.as_mut(), crashed)
        {
            let idx = schedule.victim();
            let since = context.current();
            // A floor or anchor start: once another honest marshal holds the
            // block and the finalization at its height, the bootstrap
            // incarnation stops and the victim starts on its own partitions from
            // them, with a new sink, the same voter journal, its Simplex engine
            // on that finalization and its storage plan armed, when its journal
            // lets it join there ([`joins_at`]). Otherwise, or past the cap, it
            // restarts from genesis on the storage and the sink of its bootstrap
            // incarnation, the switch recorded as a restart, with its storage
            // plan moved there and armed.
            let (node, application, mailbox, boot, start) = match start_mode {
                None => (node, application, mailbox, Boot::Genesis, StartAt::Genesis),
                Some((mode, height)) => {
                    let found = bootstrapped(&context, &peers, height, &stack_label).await;
                    live.check();
                    live.forget(idx);
                    drop(peers);
                    // The bootstrap incarnation's counters go with its tasks.
                    check_ingress_of(
                        || run_metrics(&context, victim_host.as_ref()),
                        "public_key",
                        &[participants[idx].clone()],
                        Sample::Optional,
                    );
                    drop(mailbox);
                    node.abort();
                    let _ = node.await;
                    // The voter journal must hold every vote the node reported. The
                    // read waits until the aborted engine has released it.
                    let journaled = journaled_votes::<P>(
                        host_or(&context, victim_host.as_ref()).child("bootstrap"),
                        &schemes[idx],
                        &storage_io::standard_journal(idx),
                        0,
                    )
                    .await;
                    check_reported_durable(&participants[idx], &reported.lock(), &journaled);
                    reschedule().await;
                    let boot = boot_after(mode, found, &journaled);
                    let (start, label) = start_of::<_, Standard<B<P>>>(&boot, height);
                    let kept = keep_bootstrap(
                        &boot,
                        idx,
                        &participants[idx],
                        application,
                        &mut retired,
                        &mut faults,
                        &input.raw_bytes,
                    );
                    let channels = register_engine_networks::<P>(
                        host_or(&context, victim_host.as_ref()),
                        &oracle,
                        participants[idx].clone(),
                    )
                    .await;
                    let (node, parent) = node_task(host_or(&context, victim_host.as_ref())).await;
                    let (application, (from, _), mailbox, tasks) = start_honest(
                        &mut oracle,
                        &parent,
                        idx,
                        channels,
                        None,
                        kept.as_ref().map(|(application, _)| application.clone()),
                        header_mismatch.clone(),
                        schedule.ack_delay(),
                        Some((signer_of::<P>(&schemes[idx]), reported.clone())),
                        &boot,
                    )
                    .await;
                    if let Some((_, at)) = kept {
                        let from = start.recovered(from);
                        push_restarts(&mut restarts, idx, vec![Restart { at, from }]);
                    }
                    match &faults {
                        Some(faults) => faults.started(&context, tasks.into_storage()),
                        None => live.watch(idx, tasks),
                    }
                    if let Some(label) = label {
                        reach::record(label);
                    }
                    for (node, app) in honest_apps.iter_mut() {
                        if *node == idx {
                            *app = application.clone();
                        }
                    }
                    (node, application, mailbox, boot, start)
                }
            };
            victim_start = Some((idx, start));
            schedule
                .lead_in(&context, &application, start.height().get(), since)
                .await;
            let before = Observed::read(&context, &mailbox, &application, idx, &stack_label).await;
            // Whether the recovery check judges the durability of the anchor
            // against the processed height read before the cut: only for a
            // marshal that still answers. One that a storage failure stopped
            // answers no floor and no processed height, and is not judged on
            // them.
            let anchored = start.anchor().is_some() && mailbox.wait_for_floor().await.is_some();
            // Every honest node runs until the harness drops its handle to the
            // victim's mailbox.
            live.check();
            // A mailbox of an aborted actor would keep the requests queued to it, and
            // their callers waiting, alive.
            drop(mailbox);
            congestion::apply_armed(&oracle, &participants).await;
            schedule.cut(&context, &oracle, &participants).await;
            // The crashed node's counters go with its tasks. On hosts they are
            // on its host, so the check reads the run's joined metrics.
            let honest = honest_keys::<P>(&participants, &honest_apps);
            let metrics = || {
                let metrics = run_metrics(&context, victim_host.as_ref());
                #[cfg(test)]
                seams::push(seams::Event::IngressChecked {
                    judged: decode_sampled(&metrics, "public_key", &honest),
                    simulator: decode_sampled(&context.encode(), "public_key", &honest),
                });
                metrics
            };
            check_ingress_of(metrics, "public_key", &honest, Sample::Optional);
            #[cfg(test)]
            storage_io::seams::stray_panic(&context).await;
            if let Some(faults) = &faults {
                faults.before_crash(&context).await;
            }
            // Every honest node runs up to the planned crash.
            live.check();
            live.forget(idx);
            // Every task of the node was aborted at once, so the executor drops them
            // all in one pass. The read waits, a pass at a time, until the voter
            // journal is free; one more pass then frees the rest of the node's storage.
            let (crashed_at, storage) = crash_victim(
                &context,
                &oracle,
                &participants,
                idx,
                &faults,
                node,
                &mut victim_host,
            )
            .await;
            #[cfg(test)]
            let plant = seams::take_crash_plant();
            #[cfg(test)]
            plant_reported(&reported, plant);
            // The voter journal must hold every vote the node reported. It is
            // read at once, or on hosts on the restarted host after the
            // downtime, during which the crashed host keeps its storage.
            let durable = async |storage: deterministic::Context| {
                let journaled = journaled_votes::<P>(
                    storage,
                    &schemes[idx],
                    &storage_io::standard_journal(idx),
                    0,
                )
                .await;
                check_reported_durable(&participants[idx], &reported.lock(), &journaled);
            };
            if let Some(storage) = storage {
                durable(storage).await;
            }
            reschedule().await;
            if let Some(faults) = faults.as_mut() {
                let journal = storage_io::standard_journal(idx);
                #[cfg(test)]
                storage_io::seams::pad_journal::<P::Scheme, Sha256Digest>(
                    faults,
                    &context,
                    &schemes[idx],
                    &journal,
                )
                .await;
                faults
                    .flip(&context, async |partition, read| {
                        if partition != journal {
                            return None;
                        }
                        let records = try_journaled_votes::<P>(
                            context.child("storage_io"),
                            &schemes[idx],
                            partition,
                            read,
                        )
                        .await;
                        Some(records.map_err(|error| format!("{error:?}")))
                    })
                    .await;
            }
            crash::note_crash(highest_delivered(&application) > 0);
            #[allow(unused_mut, reason = "planted into by tests")]
            let mut crashed = before
                .at_crash(crashed_at, &application, max_pending_acks)
                .starting(start, anchored);
            #[cfg(test)]
            crashed.plant(plant);
            schedule.down(&context, &honest_apps, &stack_label).await;
            if let Some(storage) = restart_victim_host(&mut victim_host) {
                durable(storage).await;
            }
            // Every incarnation that starts, also one that a storage plan
            // stops again, continues the delivery log, from the start of the
            // incarnation before the crash.
            let mut incarnations = Vec::new();
            let mut restart = async |parent: &deterministic::Context| {
                let delivered = application.delivered();
                let at = delivered.len();
                let bracket = crashed.bracket_after(incarnations.last(), &delivered);
                #[cfg(test)]
                if let Some(earlier) = incarnations.last() {
                    seams::push(seams::Event::Retried {
                        idx,
                        earlier: earlier.restart,
                        since: delivered[earlier.restart.at..]
                            .iter()
                            .map(|(height, _)| *height)
                            .collect(),
                        pending: application.pending_ack_heights().len(),
                        recorded: earlier.processed.recorded(),
                        bracket,
                    });
                }
                let channels = register_engine_networks::<P>(
                    host_or(&context, victim_host.as_ref()),
                    &oracle,
                    participants[idx].clone(),
                )
                .await;
                let (_, (from, processed), mailbox, tasks) = start_honest(
                    &mut oracle,
                    parent,
                    idx,
                    channels,
                    None,
                    Some(application.clone()),
                    header_mismatch.clone(),
                    Duration::ZERO,
                    None,
                    &boot,
                )
                .await;
                // On hosts the victim joins the network only now that every
                // channel of the new incarnation is registered.
                if victim_host.is_some() {
                    crash::track(&oracle, &participants, idx).await;
                }
                let from = start.recovered(from);
                #[cfg(test)]
                let from =
                    seams::recovered_start(start, seams::recovered(plant, &incarnations, from));
                incarnations.push(Recovery {
                    restart: Restart { at, from },
                    bracket,
                    processed,
                });
                ((from, mailbox), tasks)
            };
            let restarted = match faults.as_ref() {
                Some(faults) if faults.down() => Restarted::Down,
                Some(faults) => {
                    faults
                        .restart(&context, async |parent| {
                            let (up, tasks) = restart(parent).await;
                            (up, tasks.into_storage())
                        })
                        .await
                }
                None => {
                    let (_node, parent) = node_task(host_or(&context, victim_host.as_ref())).await;
                    let (up, tasks) = restart(&parent).await;
                    live.watch(idx, tasks);
                    Restarted::Up(up)
                }
            };
            if let Restarted::Up((_, mailbox)) = restarted {
                if faults.as_ref().is_none_or(Faults::checks_restart) {
                    crashed
                        .check(idx, &incarnations, &mailbox, &stack_label)
                        .await;
                }
                drop(mailbox);
                fault_budget::healed(idx, Fault::Crashed);
            }
            record_restarts(&context, idx, &incarnations, &mut restarts);
            if let Some(faults) = &faults {
                faults.check();
            }
            schedule
                .heal(&context, &oracle, &honest_apps, &stack_label)
                .await;
        }
        // A flip that changed the victim's storage checks safety only.
        let liveness = match &faults {
            Some(faults) if faults.safety_only() => {
                faults.enter_safety_only();
                Liveness::SafetyOnly
            }
            _ => liveness,
        };
        // The victim, when it stays down to the end.
        let down = || {
            faults
                .as_ref()
                .filter(|faults| faults.down())
                .and(crash)
                .map(|plan| plan.victim)
        };
        // A rollback that keeps its leader apart takes its steps without a crash.
        if let Some(schedule) = schedule.as_mut().filter(|schedule| schedule.apart()) {
            schedule
                .without_crash(&context, &oracle, &participants, &honest_apps, &stack_label)
                .await;
        }

        // The end-of-run checks of every branch below.
        let finish = async |honest_apps: HonestApps<P>| {
            #[cfg(test)]
            seams::push(seams::Event::CheckAllBlocks);
            if let Some(faults) = &faults {
                faults.settle().await;
                faults.check();
            }

            workload.check_end();
            reach::record(reach::labels::oracle::SAFETY_MEASURED);
            // Inline verifies under the consensus context, never the one a delivered
            // block embeds, so only Deferred's deliveries answer for the
            // application's verdict on the embedded context; Inline answers for
            // it by the rounds it finalizes.
            let judged = check_started_blocks(
                &honest_apps,
                &retired,
                victim_start,
                genesis_commitment,
                &restarts,
                &|context| {
                    marshal == MarshalChoice::Deferred
                        && rejects(application_choice, faulty_config, context)
                },
                &stack_label,
            );
            invariants::check_finalized_delivery(&judged, &finalized, &log, &stack_label);
            if honest_proposers {
                invariants::check_block_contexts_registered(&header_mismatches);
            }
            if marshal == MarshalChoice::Inline {
                invariants::check_inline_rejected_rounds(
                    &finalized,
                    &log,
                    |digest| block_contexts.height_of(digest),
                    &FixedEpocher::new(BLOCKS_PER_EPOCH),
                    |round| {
                        <SelectedBlockBuilderApp<Ctx<P>, SchemeOf<P>> as TwinsBlockBuilder<P>>::rejects_round(
                            application_choice,
                            faulty_config,
                            round,
                        )
                    },
                    &stack_label,
                );
            }
            invariants::check_network_blocks(&oracle, &participants, |index| {
                honest_apps.iter().any(|(idx, _)| *idx == index)
            })
            .await;
            // A task that fails while the oracle answers, or a victim that
            // stops then, is judged here, before `down` is read.
            if let Some(faults) = &faults {
                faults.end().await;
                faults.check();
            }
            // Every honest node runs up to the end of the run.
            live.check();
            let state = context.auditor().state();
            let up: HonestApps<P> = honest_apps
                .iter()
                .filter(|(idx, _)| down() != Some(*idx))
                .cloned()
                .collect();
            check_ingress_at_end_of(
                || run_metrics(&context, victim_host.as_ref()),
                "public_key",
                &honest_keys::<P>(&participants, &up),
            );
            (state, context.current().epoch(), honest_apps)
        };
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
            finish(honest_apps).await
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
            finish(honest_apps).await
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
            let driver = DisrupterDriver {
                oracle: &oracle,
                participants: &participants,
                honest_apps,
                required,
                liveness,
                fault_phase,
                window,
                on_stall: Some(&on_stall),
                ledger: ledger.as_ref(),
                stack: &stack_label,
                victim_host: victim_host.as_ref(),
                finish,
            };
            progress::run_three_phase(&context, &oracle, &participants, driver).await
        } else {
            finish(honest_apps).await
        }
    };
    run_on(hosts, trace_profile, executor, run)
}

/// The block invariants at the end of a crash run: those of
/// [`invariants::check_all_blocks`] over `honest_apps`, where the crash victim
/// of `victim_start` started at the first height of its start, which
/// [`StartAt::check_delivery`] also judges, and those of
/// [`invariants::check_local_blocks`] from genesis over the `retired` sinks of
/// bootstrap incarnations, with agreement over every sink. Returns every sink
/// judged.
#[allow(clippy::too_many_arguments)]
fn check_started_blocks<B, D, K>(
    honest_apps: &[(usize, Application<B>)],
    retired: &[(usize, Application<B>)],
    victim_start: Option<(usize, StartAt)>,
    genesis: Sha256Digest,
    restarts: &[(usize, Vec<Restart>)],
    rejects: &dyn Fn(&commonware_consensus::simplex::types::Context<D, K>) -> bool,
    stack: &str,
) -> Vec<(usize, Application<B>)>
where
    B: commonware_consensus::CertifiableBlock<
            Digest = Sha256Digest,
            Context = commonware_consensus::simplex::types::Context<D, K>,
        >,
    D: invariants::ConsensusParentDigest,
    K: commonware_utils::Array,
{
    let floor = |node: usize| match victim_start {
        Some((victim, start)) if victim == node => start.first(),
        _ => Height::zero(),
    };
    invariants::check_all_blocks_from(honest_apps, genesis, &floor, restarts, rejects, Some(stack));
    if let Some((victim, start)) = victim_start
        && let Some((_, app)) = honest_apps.iter().find(|(node, _)| *node == victim)
    {
        let delivered = app.delivered();
        let first = invariants::parents_at(app, start.first());
        #[cfg(test)]
        let (delivered, first) = seams::planted_delivery(start, delivered, first);
        start.check_delivery(victim, &delivered, first, stack);
    }
    for (idx, app) in retired {
        invariants::check_local_blocks(*idx, app, genesis, Height::zero(), &[], rejects, stack);
    }
    let judged: Vec<_> = honest_apps.iter().chain(retired).cloned().collect();
    if !retired.is_empty() {
        invariants::agreement(&judged, stack);
    }
    judged
}

/// The public keys of the nodes of `honest_apps`.
fn honest_keys<P: Simplex>(
    participants: &[PublicKeyOf<P>],
    honest_apps: &HonestApps<P>,
) -> Vec<PublicKeyOf<P>> {
    honest_apps
        .iter()
        .map(|(idx, _)| participants[*idx].clone())
        .collect()
}

/// RD-2, when the run checks it ([`ingress::checked`]): no honest node of
/// `honest` dropped a decoded message at a full ingress mailbox, as the current
/// metrics of `context` count it. `honest` holds the values of `label`, the
/// label that names each node's engines.
///
/// A target arms the check only where its harness keeps the precondition of
/// [`ingress`]: every honest ingress consumer stays responsive, and every
/// arrival is quota-bound, each fault layer releasing what it holds paced. A
/// run whose congestion bursts releases unpaced ([`congestion::bursts`]), so
/// it skips the check.
pub(super) fn check_ingress<T: std::fmt::Display>(
    context: &deterministic::Context,
    label: &str,
    honest: &[T],
    sample: Sample,
) {
    check_ingress_of(|| context.encode(), label, honest, sample);
}

/// [`check_ingress`] over the current metrics of a run that `metrics` reads
/// ([`run_metrics`]), only when the check runs.
fn check_ingress_of<T: std::fmt::Display>(
    metrics: impl FnOnce() -> String,
    label: &str,
    honest: &[T],
    sample: Sample,
) {
    if !ingress::armed() || congestion::bursts() {
        return;
    }
    ingress::check_no_dropped("RD-2", &metrics(), sample, ingress::labelled(label, honest));
}

/// The nodes of `honest`, values of `label`, with a sample of the decode
/// counter in `metrics`.
#[cfg(test)]
fn decode_sampled<T: std::fmt::Display>(metrics: &str, label: &str, honest: &[T]) -> Vec<String> {
    honest
        .iter()
        .map(ToString::to_string)
        .filter(|node| {
            let counted = ingress::labelled(label, std::slice::from_ref(node));
            metrics
                .lines()
                .any(|line| line.contains("ingress_decode_total") && counted(line))
        })
        .collect()
}

/// RD-2 at the end of a run ([`check_ingress`]) over `honest`, the honest
/// nodes still up, with the sample [`ingress::end_sample`] asks for: one when
/// the current incarnation of one of them got a block at its broadcast
/// engine. A run whose congestion bursts skips it, as [`check_ingress`] does.
pub(super) fn check_ingress_at_end<T: std::fmt::Display>(
    context: &deterministic::Context,
    label: &str,
    honest: &[T],
) {
    check_ingress_at_end_of(|| context.encode(), label, honest);
}

/// [`check_ingress_at_end`] over the current metrics of a run that `metrics`
/// reads ([`run_metrics`]), only when the check runs.
fn check_ingress_at_end_of<T: std::fmt::Display>(
    metrics: impl FnOnce() -> String,
    label: &str,
    honest: &[T],
) {
    if !ingress::armed() || congestion::bursts() {
        return;
    }
    let sample = ingress::end_sample(honest);
    let metrics = metrics();
    let judged: Vec<String> = honest.iter().map(ToString::to_string).collect();
    #[cfg(test)]
    let (metrics, judged) = seams::plant_ingress(label, metrics, judged);
    ingress::check_no_dropped("RD-2", &metrics, sample, ingress::labelled(label, &judged));
}

/// RD-1's check at the end of a coding run over `honest`, the honest nodes
/// whose shard engines are still up: with its blind guard when the current
/// incarnation of one of them got a shard at its shard engine
/// ([`ingress::end_sample`]), else without it.
pub(super) fn end_shard_check<T: std::fmt::Display>(honest: &[T]) -> fn(&str) {
    match ingress::end_sample(honest) {
        Sample::Required => coding_disrupter::check_no_dropped_shards,
        Sample::Optional => coding_disrupter::check_no_dropped_shards_so_far,
    }
}

/// Crypto: `P`. Marshal: coding. Cluster: the committee the runtime tape
/// draws under the certificate mock ([`committee`]), `N4F1C3` under any
/// other scheme; disrupter only (no Twins). Each Byzantine validator runs its
/// own coding disrupter.
/// Liveness: checked under every handoff with the always-accepting
/// application; the faulty application makes the run safety-only. App:
/// selected by the input; its `Faulty` table rejects the last view of every
/// term in the fault window.
///
/// The Commitment-typed disrupter signs conflicting coding proposals with the
/// Byzantine identity's key, so notarize and finalize equivocations reach the
/// honest engines instead of being discarded during decoding. It also holds
/// the shard channel: it replays mutated honest shards under its own identity
/// and, on the views it leads, may propose coded blocks whose commitment does
/// not describe their bytes. Honest shard engines must block it and still
/// reconstruct from the honest quorum.
pub fn fuzz_marshal_coding_disrupter<P>(mut input: MarshalDisrupterInput)
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    let _committee = committee::arm::<P>(&mut input);
    let _knobs = knobs::arm(&input, Stack::Coding);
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
    reject_override("fuzz_marshal_coding_block_poison");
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
    input.degraded_victim = POISON_IDX;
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
struct LedgerClock<K: commonware_utils::Array>(Option<CertificatePoison<K>>);

impl<K: commonware_utils::Array> Drop for LedgerClock<K> {
    fn drop(&mut self) {
        if let Some(ledger) = self.0.as_ref() {
            ledger.stop_ledger();
        }
    }
}

/// Evaluates the retry check of a ledger poison at the current simulated time.
fn evaluate_retry<K: commonware_utils::Array>(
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
    type Name = S::Name;
    type Checked<'a>
        = Recorded<S::Checked<'a>, LedgerChecked<S::Checked<'a>>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        match self {
            Self::Plain(inner) => inner.check(recipients).map(Recorded::Plain),
            Self::Ledger(inner) => inner.check(recipients).map(Recorded::Ledger),
        }
    }
}

impl<C: CheckedSender> CheckedSender for Recorded<C, LedgerChecked<C>> {
    type Name = C::Name;

    fn recipients(&self) -> Vec<Self::Name> {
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
    K: commonware_utils::Array,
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
    poison: Option<CertificatePoison<S::Name>>,
}

impl<S: LimitedSender> LedgerSender<S> {
    pub(crate) const fn new(inner: S, poison: Option<CertificatePoison<S::Name>>) -> Self {
        Self { inner, poison }
    }
}

impl<S: LimitedSender> LimitedSender for LedgerSender<S> {
    type Name = S::Name;
    type Checked<'a>
        = LedgerChecked<S::Checked<'a>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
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
    poison: Option<CertificatePoison<C::Name>>,
}

impl<C: CheckedSender> CheckedSender for LedgerChecked<C> {
    type Name = C::Name;

    fn recipients(&self) -> Vec<Self::Name> {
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
pub(crate) struct LedgerReporter<R, K: commonware_utils::Array> {
    inner: R,
    poison: Option<CertificatePoison<K>>,
}

impl<R, K: commonware_utils::Array> LedgerReporter<R, K> {
    pub(crate) const fn new(inner: R, poison: Option<CertificatePoison<K>>) -> Self {
        Self { inner, poison }
    }
}

impl<S, D, R, K> Reporter for LedgerReporter<R, K>
where
    S: SimplexScheme<D>,
    D: commonware_cryptography::Digest,
    R: Reporter<Activity = Activity<S, D>>,
    K: commonware_utils::Array,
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
    use super::{
        ApplicationChoice, ShardSite, late_timers::LateTimerPlan, poison_tape::RetryCheck,
    };
    use std::{
        cell::{Cell, RefCell},
        time::Duration,
    };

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
        /// Node `idx` started an incarnation after its crash's `earlier` one,
        /// whose own deliveries were `since`, of which the sink still held
        /// `pending`, and whose actor recorded the processed height `recorded`,
        /// under `bracket`.
        Retried {
            idx: usize,
            earlier: super::Restart,
            since: Vec<super::Height>,
            pending: usize,
            recorded: super::Reading,
            bracket: super::RecoveryBracket,
        },
        /// The shard checks ran at the given simulated time over these cache
        /// gauge samples.
        ShardsChecked(Duration, Vec<String>),
        /// RD-2 ran just before the crash of a Standard crash run. `judged`
        /// holds the honest nodes with a decode sample in the metrics it read,
        /// `simulator` those with one in the simulator host's metrics alone.
        IngressChecked {
            judged: Vec<String>,
            simulator: Vec<String>,
        },
        /// RB-2 judged an incarnation of a node at the given simulated time over
        /// these `(view, still cached)` votes.
        EvictionJudged(Duration, usize, u32, Vec<(super::View, bool)>),
        /// The held-block probe discarded, at the given simulated time, a hold of
        /// a node's incarnation that was no longer installed.
        HoldDiscarded(Duration, usize, u32),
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
        /// Every incarnation the node starts after the first recovers height 0,
        /// as one that lost its durable processed height but kept its blocks
        /// would.
        RegressedRetry,
    }

    /// A fault planted into the end-of-run RD-2 check
    /// ([`super::check_ingress_at_end`]) of the next run on this thread.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum IngressPlant {
        /// The check judges no node, as a wrong node filter would.
        NoJudged,
        /// The metrics gain a sample of the first judged node that counts one
        /// decoded message dropped at a full ingress mailbox.
        Dropped,
        /// The metrics lose every sample of the decode counter, as a renamed
        /// counter would.
        NoDecodeSample,
    }

    /// A fault planted into the next labelled shard check
    /// ([`super::check_labelled_shard_engines`]) at its site on this thread.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum ShardPlant {
        /// The metrics gain a sample of the first judged node that counts one
        /// decoded shard dropped at a full mailbox.
        Dropped,
        /// The first judged cache gauge holds more blocks than the record
        /// window.
        OverWindow,
        /// The metrics lose every sample of the decode counter, as a renamed
        /// counter would.
        NoDecodeSample,
    }

    /// A fault planted into what the start checks of a crash victim whose
    /// marshal started from a floor or an anchor compare.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum StartPlant {
        /// The victim delivered its anchor block at the anchor height first.
        DeliveredAnchor,
        /// The block the victim delivered above its anchor names another
        /// parent.
        OtherParent,
        /// The restarted victim returns no block at its anchor height.
        LostAnchor,
        /// Every incarnation the victim starts after its crash recovers the
        /// height below the first height of its start.
        BelowStart,
    }

    thread_local! {
        static RAISED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
        static EXTENDED: Cell<u64> = const { Cell::new(0) };
        static TRACE: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
        static CRASH_PLANT: RefCell<Option<CrashPlant>> = const { RefCell::new(None) };
        static INGRESS_PLANT: RefCell<Option<IngressPlant>> = const { RefCell::new(None) };
        static ACCEPTING_PLANT: Cell<bool> = const { Cell::new(false) };
        static SHARD_PLANT: Cell<Option<(ShardPlant, ShardSite)>> = const { Cell::new(None) };
        static START_PLANT: Cell<Option<StartPlant>> = const { Cell::new(None) };
        static JOIN_FORCED: Cell<bool> = const { Cell::new(false) };
        static LATE_TIMERS_FORCED: Cell<Option<LateTimerPlan>> = const { Cell::new(None) };
    }

    /// The guard of [`plant_start`]: on drop, the plant goes back to the
    /// state it had before.
    #[must_use = "the plant clears when the guard drops"]
    pub(crate) struct StartPlanted(Option<StartPlant>);

    impl Drop for StartPlanted {
        fn drop(&mut self) {
            START_PLANT.set(self.0);
        }
    }

    /// Plants `plant` into the start checks of the crash runs on this thread,
    /// for the life of the guard or until [`reset`].
    pub(crate) fn plant_start(plant: StartPlant) -> StartPlanted {
        StartPlanted(START_PLANT.replace(Some(plant)))
    }

    /// Whether `plant` is planted into the start checks on this thread.
    pub(crate) fn start_planted(plant: StartPlant) -> bool {
        START_PLANT.get() == Some(plant)
    }

    /// The guard of [`force_join`]: on drop, the force goes back to the state
    /// it had before.
    #[must_use = "the force clears when the guard drops"]
    pub(crate) struct JoinForced(bool);

    impl Drop for JoinForced {
        fn drop(&mut self) {
            JOIN_FORCED.set(self.0);
        }
    }

    /// Makes a crash victim whose bootstrap found its floor or anchor start
    /// join there whatever its voter journal holds ([`super::joins_at`]), in
    /// the crash runs on this thread for the life of the guard, so that a
    /// control of the start checks judges a start on every schedule.
    pub(crate) fn force_join() -> JoinForced {
        JoinForced(JOIN_FORCED.replace(true))
    }

    /// Whether [`force_join`] holds on this thread.
    pub(crate) fn join_forced() -> bool {
        JOIN_FORCED.get()
    }

    /// The guard of [`force_late_timers`]: on drop, the force goes back to
    /// the state it had before.
    #[must_use = "the force clears when the guard drops"]
    pub(crate) struct LateTimersForced(Option<LateTimerPlan>);

    impl Drop for LateTimersForced {
        fn drop(&mut self) {
            LATE_TIMERS_FORCED.set(self.0);
        }
    }

    /// Makes every run on this thread that would draw its late-timer plan
    /// ([`super::late_timer_scope`]) hold a fresh controller of `plan`
    /// instead, for the life of the guard.
    pub(crate) fn force_late_timers(plan: LateTimerPlan) -> LateTimersForced {
        LateTimersForced(LATE_TIMERS_FORCED.replace(Some(plan)))
    }

    /// The plan [`force_late_timers`] forces on this thread.
    pub(crate) fn forced_late_timers() -> Option<LateTimerPlan> {
        LATE_TIMERS_FORCED.get()
    }

    /// `delivered` and `first`, the deliveries and the parents of the first
    /// block of a victim that started at `start`, with a planted
    /// [`StartPlant::DeliveredAnchor`] or [`StartPlant::OtherParent`] applied.
    pub(crate) fn planted_delivery(
        start: super::StartAt,
        mut delivered: Vec<(super::Height, super::Sha256Digest)>,
        first: Option<super::invariants::Parents>,
    ) -> (
        Vec<(super::Height, super::Sha256Digest)>,
        Option<super::invariants::Parents>,
    ) {
        let other = super::Sha256Digest([0xee; 32]);
        match (START_PLANT.get(), start) {
            (Some(StartPlant::DeliveredAnchor), super::StartAt::Anchor { height, digest }) => {
                delivered.insert(0, (height, digest));
                (delivered, first)
            }
            (Some(StartPlant::OtherParent), _) => {
                (delivered, first.map(|(_, embedded)| (other, embedded)))
            }
            _ => (delivered, first),
        }
    }

    /// The height `from` that an incarnation a crash victim that started at
    /// `start` starts after its crash recovers, with a planted
    /// [`StartPlant::BelowStart`] applied.
    pub(crate) fn recovered_start(start: super::StartAt, from: super::Height) -> super::Height {
        if start_planted(StartPlant::BelowStart) {
            super::Height::new(start.first().get().saturating_sub(1))
        } else {
            from
        }
    }

    /// The guard of [`plant_accepting_application`]: on drop, the plant goes
    /// back to the state it had before.
    #[must_use = "the plant clears when the guard drops"]
    pub(crate) struct AcceptingPlanted(bool);

    impl Drop for AcceptingPlanted {
        fn drop(&mut self) {
            ACCEPTING_PLANT.set(self.0);
        }
    }

    /// Makes the coding disrupter's honest applications accept every block on
    /// this thread while its checks keep the input's application, for the life
    /// of the guard.
    pub(crate) fn plant_accepting_application() -> AcceptingPlanted {
        AcceptingPlanted(ACCEPTING_PLANT.replace(true))
    }

    /// The application an honest node of the coding disrupter runs for the
    /// input's `choice`, with the planted one applied.
    pub(super) fn honest_application(choice: ApplicationChoice) -> ApplicationChoice {
        if ACCEPTING_PLANT.get() {
            ApplicationChoice::AlwaysAccept
        } else {
            choice
        }
    }

    /// The guard of [`plant_shard_fault`]: on drop, it clears a plant that no
    /// check took.
    #[must_use = "the plant clears when the guard drops"]
    pub(crate) struct ShardPlanted;

    impl Drop for ShardPlanted {
        fn drop(&mut self) {
            SHARD_PLANT.set(None);
        }
    }

    /// Plants `plant` into the next labelled shard check at `site` on this
    /// thread, for the life of the guard; checks at other sites leave it.
    pub(crate) fn plant_shard_fault(plant: ShardPlant, site: ShardSite) -> ShardPlanted {
        SHARD_PLANT.set(Some((plant, site)));
        ShardPlanted
    }

    /// The metric `lines` a labelled shard check at `site` reads, whose first
    /// judged node is `node`, with a fault planted at `site` applied once.
    pub(super) fn plant_shards(
        label: &str,
        site: ShardSite,
        node: Option<String>,
        mut lines: Vec<String>,
    ) -> Vec<String> {
        let plant = match SHARD_PLANT.get() {
            Some((plant, at)) if at == site => {
                SHARD_PLANT.set(None);
                plant
            }
            _ => return lines,
        };
        match plant {
            ShardPlant::Dropped => {
                let node = node.expect("a judged node");
                lines.push(format!(
                    "planted_shard_ingress_decode_total{{{label}=\"{node}\",status=\"Dropped\"}} 1"
                ));
            }
            ShardPlant::OverWindow => {
                let gauge = lines
                    .iter_mut()
                    .find(|line| {
                        !line.starts_with('#') && line.contains("reconstructed_blocks_cache_count")
                    })
                    .expect("a judged cache gauge");
                let (sample, _) = gauge.rsplit_once(' ').expect("a sample has a value");
                *gauge = format!("{sample} 1000000");
            }
            ShardPlant::NoDecodeSample => {
                lines.retain(|line| !line.contains("shard_ingress_decode_total"));
            }
        }
        lines
    }

    /// The guard of [`plant_ingress_fault`]: on drop, it clears a plant that no
    /// check took.
    #[must_use = "the plant clears when the guard drops"]
    pub(crate) struct IngressPlanted;

    impl Drop for IngressPlanted {
        fn drop(&mut self) {
            INGRESS_PLANT.with(|planted| *planted.borrow_mut() = None);
        }
    }

    /// Plants `plant` into the end-of-run RD-2 check of the next run on this
    /// thread, for the life of the guard.
    pub(crate) fn plant_ingress_fault(plant: IngressPlant) -> IngressPlanted {
        INGRESS_PLANT.with(|planted| *planted.borrow_mut() = Some(plant));
        IngressPlanted
    }

    /// The `metrics` the end-of-run RD-2 check reads and the values of `label`
    /// it `judged`, with the planted fault applied once.
    pub(super) fn plant_ingress(
        label: &str,
        mut metrics: String,
        mut judged: Vec<String>,
    ) -> (String, Vec<String>) {
        match INGRESS_PLANT.with(|planted| planted.borrow_mut().take()) {
            Some(IngressPlant::NoJudged) => judged.clear(),
            Some(IngressPlant::Dropped) => {
                let node = judged.first().expect("a judged node");
                metrics.push_str(&format!(
                    "planted_ingress_decode_total{{{label}=\"{node}\",status=\"Dropped\"}} 1\n"
                ));
            }
            Some(IngressPlant::NoDecodeSample) => {
                metrics = metrics
                    .lines()
                    .filter(|line| !line.contains("ingress_decode_total"))
                    .map(|line| format!("{line}\n"))
                    .collect();
            }
            None => {}
        }
        (metrics, judged)
    }

    /// Plants `plant` into the next crash of a run on this thread.
    pub(crate) fn plant_crash(plant: CrashPlant) {
        CRASH_PLANT.with(|planted| *planted.borrow_mut() = Some(plant));
    }

    /// The fault planted into this crash, once.
    pub(crate) fn take_crash_plant() -> Option<CrashPlant> {
        CRASH_PLANT.with(|planted| planted.borrow_mut().take())
    }

    /// The height `from` that an incarnation a crashed node starts after the
    /// `earlier` ones recovers, with `plant` applied.
    pub(crate) fn recovered(
        plant: Option<CrashPlant>,
        earlier: &[super::Recovery],
        from: super::Height,
    ) -> super::Height {
        if plant == Some(CrashPlant::RegressedRetry) && !earlier.is_empty() {
            super::Height::zero()
        } else {
            from
        }
    }

    /// Makes the phase-2 target of each node in `nodes` unreachable on this
    /// thread's later runs, so phase 2 misses it. Clears the trace.
    pub(crate) fn force_phase2_miss(nodes: Vec<usize>) {
        RAISED.with(|raised| *raised.borrow_mut() = nodes);
        TRACE.with(|trace| trace.borrow_mut().clear());
    }

    /// Raises the phase-2 target of every node by `heights` on this thread's
    /// later runs, up to [`super::MAX_REQUIRED`], so the run ends later.
    pub(crate) fn extend_phase2(heights: u64) {
        EXTENDED.set(heights);
    }

    /// Clears the forced misses, the extension, the crash, RD-2, shard and
    /// start plants and the trace.
    pub(crate) fn reset() {
        force_phase2_miss(Vec::new());
        extend_phase2(0);
        CRASH_PLANT.with(|planted| *planted.borrow_mut() = None);
        INGRESS_PLANT.with(|planted| *planted.borrow_mut() = None);
        SHARD_PLANT.set(None);
        START_PLANT.set(None);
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
                } else if EXTENDED.get() > 0 {
                    watch.target = (watch.target + EXTENDED.get()).min(super::MAX_REQUIRED);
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

/// Where a labelled shard check ([`check_labelled_shard_engines`]) runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShardSite {
    /// Before a floor or anchor start stops the node's genesis-started
    /// engines.
    FloorStart,
    /// At the end of a run.
    End,
}

/// RD-1, as `no_dropped_shards` judges it, and RB-1 over the shard engines of
/// the nodes whose `label` value `honest` holds, one engine each, as the
/// current metrics of `context` count them; the other nodes' engines are left
/// out. `site` names where the check runs.
pub(super) fn check_labelled_shard_engines<T: std::fmt::Display>(
    context: &deterministic::Context,
    label: &str,
    honest: &[T],
    no_dropped_shards: fn(&str),
    site: ShardSite,
) {
    check_labelled_shard_metrics(&context.encode(), label, honest, no_dropped_shards, site);
}

/// [`check_labelled_shard_engines`] over `metrics`, the current metrics of a
/// run ([`run_metrics`]).
pub(super) fn check_labelled_shard_metrics<T: std::fmt::Display>(
    metrics: &str,
    label: &str,
    honest: &[T],
    no_dropped_shards: fn(&str),
    #[cfg_attr(
        not(test),
        expect(unused_variables, reason = "read by the shard plant")
    )]
    site: ShardSite,
) {
    let honest_line = ingress::labelled(label, honest);
    let metrics: Vec<String> = metrics
        .lines()
        .filter(|line| honest_line(line))
        .map(str::to_string)
        .collect();
    #[cfg(test)]
    let metrics = seams::plant_shards(
        label,
        site,
        honest.first().map(ToString::to_string),
        metrics,
    );
    check_shard_metrics(&metrics.join("\n"), honest.len(), no_dropped_shards);
}

/// RD-1, as `no_dropped_shards` judges it, and RB-1 over `metrics`, the current
/// metrics of the run of `context` ([`run_metrics`]), which hold `engines`
/// honest shard engines. `end` holds the nodes judged at the end of a run,
/// where a shard fault planted at [`ShardSite::End`] applies; `None` for a
/// check during a run.
pub(super) fn check_shard_engines<T: std::fmt::Display>(
    #[cfg_attr(not(test), expect(unused_variables, reason = "read by the test trace"))]
    context: &deterministic::Context,
    metrics: String,
    engines: usize,
    no_dropped_shards: fn(&str),
    #[cfg_attr(
        not(test),
        expect(unused_variables, reason = "read by the shard plant")
    )]
    end: Option<&[T]>,
) {
    #[cfg(test)]
    let metrics = match end {
        Some(judged) => seams::plant_shards(
            "public_key",
            ShardSite::End,
            judged.first().map(ToString::to_string),
            metrics.lines().map(str::to_string).collect(),
        )
        .join("\n"),
        None => metrics,
    };
    #[cfg_attr(not(test), expect(unused_variables, reason = "read by the test trace"))]
    let lines = check_shard_metrics(&metrics, engines, no_dropped_shards);
    #[cfg(test)]
    seams::push(seams::Event::ShardsChecked(
        context.current().epoch(),
        lines.iter().map(|line| line.to_string()).collect(),
    ));
}

/// RD-1, as `no_dropped_shards` judges it, and RB-1 over `metrics`, which
/// hold `engines` honest shard engines; returns the cache gauge lines.
fn check_shard_metrics(metrics: &str, engines: usize, no_dropped_shards: fn(&str)) -> Vec<&str> {
    // RD-1: no honest shard engine dropped a decoded shard at a full mailbox.
    // A run whose congestion bursts releases unpaced (`congestion::bursts`),
    // which can fill the mailbox, so it skips the check.
    if !congestion::bursts() {
        no_dropped_shards(metrics);
    }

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
    coding_disrupter::check_cache_bound(&gauges, knobs::shard_records().get());
    lines
}

/// RB-2 over one incarnation of a node's shard engine: a node that still
/// caches a forged block of `log` still caches every block it finalize-voted at
/// a later view and its shard engine held when the vote was logged, as the
/// incarnation's holds record them. The finalized commitments are queried
/// before the forged ones.
pub(super) async fn check_eviction<P: Simplex>(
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

/// Starts the held-block probe of RB-2 under `context`: for every finalize
/// vote `log` records, it asks the voter's installed shard engine in `held`
/// for the voted block and records a hold when the engine has it.
pub(super) fn spawn_held_blocks<P: Simplex>(
    context: &deterministic::Context,
    log: Arc<Mutex<LeaderLog<P>>>,
    held: Arc<Mutex<HeldBlocks<ShardsMailbox<P>, CommitmentOf<P>>>>,
) {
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

/// One incarnation of a node's shard engine and the holds the held-block probe
/// recorded for it.
#[derive(Debug, PartialEq)]
pub(super) struct Incarnation<M, C> {
    pub(super) node: usize,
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
pub(super) struct HeldBlocks<M, C> {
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
    pub(super) fn new(engines: Vec<(usize, M)>) -> Self {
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
    pub(super) fn lookup(&mut self, node: usize, vote: usize) -> Option<(u32, M)> {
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
    pub(super) fn record(
        &mut self,
        node: usize,
        incarnation: u32,
        view: View,
        commitment: C,
    ) -> bool {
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
    pub(super) fn freeze(&mut self, node: usize) -> Incarnation<M, C> {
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
    pub(super) fn install(&mut self, node: usize, mailbox: M, first_vote: usize) {
        let engine = self.engine(node).expect("an honest node");
        assert!(engine.mailbox.is_none(), "the old incarnation is frozen");
        engine.incarnation += 1;
        engine.mailbox = Some(mailbox);
        engine.first_vote = first_vote;
    }
}

impl<M: Clone, C: Clone> HeldBlocks<M, C> {
    /// Every installed incarnation, with its holds so far.
    pub(super) fn installed(&self) -> Vec<Incarnation<M, C>> {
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
/// resolver's blocks. Every poison run checks RF-9 on every honest delivery, and
/// every run checks RF-8 over the network's blocks at the end.
pub(crate) fn run_coding_disrupter_observed<P>(
    input: MarshalDisrupterInput,
    poison: bool,
    hook: Option<Hook<P>>,
) -> CodingRun
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    // A poison run forges no height; any other forges a forged run's.
    let input = if poison { input } else { input.forge() };
    let committee = committee::armed();
    // With the fuzz log on, the run prints the counts it reached.
    let _reach = reach::RunLog::start();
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
    // A crash run takes a storage plan, but not on hosts; one that is not off
    // catches task panics.
    let hosts = crash::on_hosts();
    let _storage_io = (!hosts).then(|| storage_io::arm(&input.raw_bytes));
    let _late = late_timer_scope(hosts, &input.raw_bytes);
    let cfg = deterministic::Config::new()
        .with_rng(rng)
        .with_catch_panics(!storage_io::armed().is_mild())
        .with_timeout(rollback::runtime_timeout());
    // Every run without a continuation takes a size plan.
    let _sizes = hook.is_none().then(|| sizes::arm(&input.raw_bytes));
    modes::record_marshal_disrupter_modes(&input);
    modes::record_disrupter_stack::<P>(modes::Variant::Coding);
    modes::record_armed_faults();
    let executor = deterministic::Runner::new(cfg);
    // In a crash or rollback run the syncs of every node suspend, as in the
    // standard stack.
    let _suspend = (crash::armed().is_some() || rollback::armed().is_some())
        .then(|| yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS));
    let trace_profile = disrupter_trace_profile(hook.is_some(), !poison);

    let run = move |mut context: deterministic::Context, world: Option<World>| async move {
        let (participants, schemes) = P::setup(
            &mut context,
            commonware_consensus_fuzz_core::NAMESPACE,
            committee.n,
        );

        let mut oracle = setup_network::<P>(context.child("network"), participants.clone()).await;
        setup_network_links::<P>(&mut oracle, &participants).await;
        if input.degraded_network {
            apply_degraded_network::<P>(&mut oracle, &participants, input.degraded_victim).await;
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
                input.degraded_network.then_some(input.degraded_victim),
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
        let max_pending_acks = knobs.map_or(sizes::max_pending_acks(MAX_PENDING_ACKS), |knobs| {
            knobs.max_pending_acks
        });
        let ack_delay = knobs.map_or(Duration::ZERO, |knobs| knobs.ack_delay);

        let required = input.required_containers;
        // A compound run's settings give each honest engine its own settings, can
        // make the run safety-only and stretch its post-GST window. A faulty
        // application (rejecting the last view of every term in the fault
        // window), a persistent channel cut or persistent congestion makes it
        // safety-only too; the poison bases force the always-accepting
        // application.
        let application_choice = input.application;
        let settings = hetero::armed();
        let base = hetero::base(&input);
        let mode = ModeLivenessInput {
            accepting_application: application_choice == ApplicationChoice::AlwaysAccept,
            channel_cut_liveness_safe: !channel_cut::is_persistent(),
            congestion_liveness_safe: !congestion::is_persistent(),
            ..Liveness::mode(input.handoff, input.optimistic_views, input.term_length)
        };
        let liveness = settings.liveness(mode, input.term_length, base);
        let window = settings
            .window_scale(input.term_length, base)
            .scale_window(MARSHAL_LIVENESS_WINDOW);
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
        assert_eq!(
            trace_profile.all_honest,
            gray.is_some() || rollback,
            "harness bug: the tracing profile disagrees with the armed plans"
        );
        // Every proposer of a gray-failure or rollback run, or of a run whose
        // committee has no Byzantine validator, registers the context of each
        // block it builds.
        let honest_proposers = gray.is_some()
            || rollback
            || (runner.is_none() && committee::byzantine(committee).is_empty());
        // Congestion limits go only on a run the three phases end, whose
        // fault phase clears a temporary plan's limits before the heal.
        assert!(
            !congestion::armed().has_bandwidth_fault()
                || (runner.is_none() && gray.is_none() && !rollback),
            "a congestion plan runs only on the plain disrupter"
        );
        // The storage plan of the crash victim, in force before it is built.
        let mut faults = crash.and_then(|plan| {
            Faults::start(
                plan.victim,
                storage_io::coding_prefixes(&participants[plan.victim]),
                &input.raw_bytes,
            )
        });
        // A floor or anchor start of the crash victim, as in the standard stack.
        let start_mode = crash
            .filter(|_| gray.is_none() && crash::starts())
            .map(|_| crash::start_mode(&input.raw_bytes))
            .filter(|(mode, _)| *mode != CrashStartMode::Genesis);

        // A continuation applies the partition at its release; a crash run holds its
        // plan's cut, from the end of its lead-in.
        let pre_gst_partition: Option<SetPartition> = input.partition.set_partition().copied();
        if let Some(partition) = pre_gst_partition.as_ref()
            && runner.is_none()
            && crash.is_none()
        {
            apply_partition(&oracle, &participants, Some(partition), &LINK).await;
        }
        // The armed congestion's limits start here, once the baseline links are
        // in place, or at the crash's cut in a crash run.
        if schedule.is_none() {
            congestion::apply_armed(&oracle, &participants).await;
        }
        if starts_spells(runner.is_some(), crash.is_some()) {
            slow::spells(&context, &oracle, &participants);
        }

        let genesis = coding_genesis::<P>(participants[0].clone());
        let genesis_digest = genesis.inner().digest();
        let genesis_commitment = genesis.commitment();
        let block_contexts = BlockContextRegistry::<CodingCtx<P>>::default();
        block_contexts.record(genesis_digest, genesis.inner().context());
        let mut fault_rng = FuzzRng::new(input.raw_bytes.clone());
        // The sampled table is drawn either way, so the stack axes below keep
        // their samples.
        let sampled = FaultyConfig::new(&mut fault_rng, 0, input.term_length);
        let faulty_config = match application_choice {
            ApplicationChoice::AlwaysAccept => sampled,
            ApplicationChoice::Faulty => {
                FaultyConfig::rejecting_term_ends(MAX_TWINS_ROUNDS, input.term_length)
            }
        };
        let rejects = SelectedBlockBuilderApp::<CodingCtx<P>, SchemeOf<P>, CodingB<P>>::rejects;
        // Stack axes the input does not model: a shard mailbox small enough to
        // overflow under normal load, ancestry walks that fetch missing
        // ancestors by commitment, and digest-keyed marshal lookups.
        let shards_mailbox_size = sample_shards_mailbox_size(&mut fault_rng);
        let ancestry_depth = fault_rng.random_range(0..=MAX_ANCESTRY_DEPTH);
        let digest_lookups = fault_rng.random_range(0..2u8) == 1;
        let mut disrupter_rng = Some(fault_rng);
        let stack_label: Arc<str> = format!(
            "application={application_choice} marshal=coding max_pending_acks={max_pending_acks}"
        )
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
                application_choice,
                faulty_config,
                rejects,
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
        // acknowledge. Returns the sink, the shard engine's mailbox, and the height
        // the node's marshal dispatches first with the processed height its actor
        // records.
        let finalized = invariants::HonestFinalizations::default();
        let log = FinalizedLog::default();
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
                   durability: Durability<CommitmentOf<P>>,
                   boot: &CodingBoot<P>| {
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
                    boot.start(Arc::new(genesis.clone())),
                    max_pending_acks,
                    Some(max_pending_acks),
                    idx,
                    stack_label.clone(),
                    shards_mailbox_size,
                    tap,
                    claims_rng.as_ref().map(|_| participants.clone()),
                    application,
                    ack_delay,
                    &log,
                    boot.prefix(validator),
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
                    (node.dispatch_from, node.processed.clone()),
                    node.mailbox.clone(),
                );
                let [actor, shard_engine] = node.tasks;
                #[cfg(test)]
                let shard_engine = plant::task(parent, idx, plant::Actor::Shards, shard_engine);

                let config = settings.node(idx, input.term_length, base);
                #[cfg(test)]
                let application_choice = seams::honest_application(application_choice);
                let application = DigestLookups::<P, _>::new(
                    SelectedBlockBuilderApp::<CodingCtx<P>, SchemeOf<P>, CodingB<P>>::new(
                        NodeRole::Honest,
                        application_choice,
                        faulty_config,
                        None,
                        config.handoff,
                    )
                    .with_ancestry_depth(ancestry_depth)
                    .with_block_contexts(block_contexts.clone())
                    .with_phase_delay(hetero::verify_delay(
                        idx,
                        config.knobs.certification_timeout(),
                    )),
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
                let (vote, certificate, resolver) = channel_cut::wrap_engine(validator, channels);
                let (vote_sender, vote_receiver) = vote;
                let (certificate_sender, certificate_receiver) = certificate;
                let (resolver_sender, resolver_receiver) = resolver;
                let engine = start_engine_coding_with_networks::<P, _, _, _, _>(
                    validator_ctx,
                    tap_blocker(tap, oracle.control(validator.clone())),
                    validator.clone(),
                    scheme,
                    tap_elector(tap, P::elector(input.term_length, config.optimistic_views)),
                    observed,
                    marshaled.clone(),
                    invariants::FinalizationTap::new(
                        DurabilityTap::new(tap_finalized(tap, marshaled), durability),
                        finalized.clone(),
                    ),
                    boot.simplex_floor(genesis_commitment),
                    config.forwarding,
                    &config.knobs,
                    (vote_sender, gate(tap, vote_receiver, Channel::Vote)),
                    (
                        certificate_sender,
                        gate(tap, certificate_receiver, Channel::Certificate),
                    ),
                    (
                        resolver_sender,
                        gate(tap, resolver_receiver, Channel::Resolver),
                    ),
                );
                (
                    built.0,
                    built.1,
                    built.2,
                    built.3,
                    LiveTasks::new(
                        [
                            ("actor", actor),
                            ("shards", shard_engine),
                            ("simplex", engine),
                        ],
                        [],
                    ),
                )
            };

        // The tasks of every honest node the liveness check watches: neither
        // a Byzantine slot nor a storage plan's victim.
        let live = HonestTasks::default();
        // The crashed node, once built: its task, its sink and its header check.
        // On hosts its host starts first, so that it holds every channel the
        // node registers.
        let mut crashed = None;
        // The header check of every honest node, which spans its incarnations.
        let mut header_mismatches = Vec::new();
        let mut victim_host =
            world
                .as_ref()
                .zip(schedule.as_ref())
                .and_then(|(world, schedule)| {
                    let idx = schedule.victim();
                    schedule
                        .crashes(idx)
                        .then(|| VictimHost::start(world, idx, &input.raw_bytes))
                });
        // Whether validator `idx` is the crash victim, which registers its
        // channels on its host.
        let crashes = |idx: usize| {
            schedule
                .as_ref()
                .is_some_and(|schedule| schedule.crashes(idx))
        };
        // The marshals of the other honest nodes, which a floor or anchor start
        // reads its finalization or block from.
        let mut peers = Vec::new();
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
                let channels =
                    register_engine_networks::<P>(&context, &oracle, validator.clone()).await;
                trusted::adopt_byzantine(&context, runner, &oracle, validator, channels).await;
                continue;
            }
            if committee::byzantine(committee).contains(&idx) && gray.is_none() && !rollback {
                // The honest stacks register backfill=1 and shards=2. The
                // poisoner holds only the backfill channel: honest resolvers
                // never ask a blocked peer, and equivocation gets a peer blocked
                // at once.
                let control = oracle.control(validator.clone());
                // The first Byzantine node takes the run's fault stream, every
                // other one a stream of its own ([`committee::salted`]).
                let rng = match disrupter_rng.take() {
                    Some(rng) => rng,
                    None => committee::salted(&input.raw_bytes, idx),
                };
                if poison {
                    let (backfill_sender, backfill_receiver) = control
                        .register(1, TEST_QUOTA)
                        .await
                        .expect("byzantine backfill channel registration failed");
                    let backfill = (
                        backfill_sender,
                        clog::wrap(&context, validator, backfill_receiver),
                    );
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
                let shards = (
                    shard_sender,
                    clog::wrap(&context, validator, shard_receiver),
                );
                let (vote, certificate, resolver) =
                    register_engine_networks::<P>(&context, &oracle, validator.clone()).await;
                let faults = CodingFaults {
                    epoch: Epoch::zero(),
                    shards: Some((
                        shards,
                        Box::new(led_by::<P>(&scheme, input.term_length, idx)),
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
            let channels = register_engine_networks::<P>(
                host_or(&context, victim_host.as_ref().filter(|_| crashes(idx))),
                &oracle,
                validator.clone(),
            )
            .await;
            let (application, shards) =
                match schedule.as_ref().filter(|schedule| schedule.crashes(idx)) {
                    Some(schedule) => {
                        let (node, parent) =
                            node_task(host_or(&context, victim_host.as_ref())).await;
                        let header_mismatch = header_mismatch();
                        header_mismatches.push(header_mismatch.clone());
                        let (signer, reported) = schedule.record(idx).unwrap_or_else(|| {
                            (
                                signer_of::<P>(&scheme),
                                Arc::new(Mutex::new(ReportedArtifacts::default())),
                            )
                        });
                        // A bootstrap incarnation acknowledges at once, and no
                        // storage plan reaches it.
                        let (boot, victim_ack_delay) = match start_mode {
                            Some(_) => (Boot::Bootstrap, Duration::ZERO),
                            None => (Boot::Genesis, schedule.ack_delay()),
                        };
                        let (application, shards, _, mailbox, tasks) = start_honest(
                            &mut oracle,
                            &parent,
                            idx,
                            channels,
                            tap.as_ref(),
                            None,
                            header_mismatch.clone(),
                            victim_ack_delay,
                            Some((signer, reported.clone())),
                            &boot,
                        )
                        .await;
                        match &faults {
                            Some(faults) if start_mode.is_none() => {
                                faults.started(&context, tasks.into_storage());
                            }
                            Some(_) => {}
                            None => live.watch(idx, tasks),
                        }
                        crashed = Some((
                            node,
                            application.clone(),
                            header_mismatch,
                            mailbox,
                            reported,
                        ));
                        (application, shards)
                    }
                    _ => {
                        let header_mismatch = header_mismatch();
                        header_mismatches.push(header_mismatch.clone());
                        let (application, shards, _, mailbox, tasks) = start_honest(
                            &mut oracle,
                            &context,
                            idx,
                            channels,
                            tap.as_ref(),
                            None,
                            header_mismatch,
                            ack_delay,
                            schedule.as_ref().and_then(|schedule| schedule.record(idx)),
                            &Boot::Genesis,
                        )
                        .await;
                        // Every Byzantine slot started its disrupter above; a gray
                        // or rollback run has none and starts every node here.
                        live.watch(idx, tasks);
                        if start_mode.is_some() {
                            peers.push((idx, mailbox));
                        }
                        (application, shards)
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
            spawn_held_blocks::<P>(&context, leader_log.clone(), held.clone());
        }

        // The crash: after the lead-in, cut the network; then stop the node's whole
        // task tree, shard engine included, let its storage go, and restart it on
        // the same storage and sink behind the cut, before GST. Its new
        // incarnation's first delivery is recorded as a restart. A rollback takes
        // its steps around the crash of its leader instead (see [`Schedule`]).
        // A crash or safety-only slow run holds to GST. A checked slow run
        // without a crash can heal once the highest honest height leaves two
        // heights of epoch headroom.
        let mut restarts = Vec::new();
        let fault_phase = fault_phase(
            context.current(),
            liveness,
            crash.is_some(),
            slow::slowed_run(),
        );
        // Where the crash victim's marshal started, and the sink of its
        // bootstrap incarnation when the next incarnation does not keep it.
        let mut victim_start = None;
        let mut retired: Vec<(usize, Application<CodingB<P>>)> = Vec::new();
        if let (Some(schedule), Some((node, application, header_mismatch, mailbox, reported))) =
            (schedule.as_mut(), crashed)
        {
            let idx = schedule.victim();
            let since = context.current();
            // A floor or anchor start switches the victim from its bootstrap
            // incarnation as in the standard stack. The shard checks judge the
            // bootstrap incarnation before it stops, as at a crash, and the next
            // incarnation's shard engine is installed for RB-2.
            let (node, application, mailbox, boot, start) = match start_mode {
                None => (node, application, mailbox, Boot::Genesis, StartAt::Genesis),
                Some((mode, height)) => {
                    let found = bootstrapped(&context, &peers, height, &stack_label).await;
                    live.check();
                    live.forget(idx);
                    drop(peers);
                    let frozen = held.lock().freeze(idx);
                    let log = leader_log.lock().clone();
                    check_eviction::<P>(&context, &frozen, &log).await;
                    drop(frozen);
                    check_labelled_shard_metrics(
                        &run_metrics(&context, victim_host.as_ref()),
                        "public_key",
                        &[participants[idx].clone()],
                        coding_disrupter::check_no_dropped_shards_so_far,
                        ShardSite::FloorStart,
                    );
                    drop(mailbox);
                    node.abort();
                    let _ = node.await;
                    // The voter journal must hold every vote the node reported. The
                    // read waits until the aborted engine has released it.
                    let journaled = journaled_votes_with_digest::<SchemeOf<P>, CommitmentOf<P>>(
                        host_or(&context, victim_host.as_ref()).child("bootstrap"),
                        &schemes[idx],
                        &storage_io::coding_journal(&participants[idx]),
                        0,
                    )
                    .await;
                    check_reported_durable(&participants[idx], &reported.lock(), &journaled);
                    reschedule().await;
                    let boot = boot_after(mode, found, &journaled);
                    let (start, label) = start_of::<_, CodingVariant<P>>(&boot, height);
                    let kept = keep_bootstrap(
                        &boot,
                        idx,
                        &participants[idx],
                        application,
                        &mut retired,
                        &mut faults,
                        &input.raw_bytes,
                    );
                    let channels = register_engine_networks::<P>(
                        host_or(&context, victim_host.as_ref()),
                        &oracle,
                        participants[idx].clone(),
                    )
                    .await;
                    let (node, parent) = node_task(host_or(&context, victim_host.as_ref())).await;
                    let (application, shards, (from, _), mailbox, tasks) = start_honest(
                        &mut oracle,
                        &parent,
                        idx,
                        channels,
                        None,
                        kept.as_ref().map(|(application, _)| application.clone()),
                        header_mismatch.clone(),
                        schedule.ack_delay(),
                        Some((signer_of::<P>(&schemes[idx]), reported.clone())),
                        &boot,
                    )
                    .await;
                    if let Some((_, at)) = kept {
                        let from = start.recovered(from);
                        push_restarts(&mut restarts, idx, vec![Restart { at, from }]);
                    }
                    match &faults {
                        Some(faults) => faults.started(&context, tasks.into_storage()),
                        None => live.watch(idx, tasks),
                    }
                    let first_vote = leader_log.lock().finalized.len();
                    held.lock().install(idx, shards, first_vote);
                    if let Some(label) = label {
                        reach::record(label);
                    }
                    for (node, app) in honest_apps.iter_mut() {
                        if *node == idx {
                            *app = application.clone();
                        }
                    }
                    (node, application, mailbox, boot, start)
                }
            };
            victim_start = Some((idx, start));
            schedule
                .lead_in(&context, &application, start.height().get(), since)
                .await;
            let before = Observed::read(&context, &mailbox, &application, idx, &stack_label).await;
            // Whether the recovery check judges the durability of the anchor
            // against the processed height read before the cut: only for a
            // marshal that still answers. One that a storage failure stopped
            // answers no floor and no processed height, and is not judged on
            // them.
            let anchored = start.anchor().is_some() && mailbox.wait_for_floor().await.is_some();
            // Every honest node runs until the harness drops its handle to the
            // victim's mailbox.
            live.check();
            // A mailbox of an aborted actor would keep the requests queued to it, and
            // their callers waiting, alive.
            drop(mailbox);
            congestion::apply_armed(&oracle, &participants).await;
            schedule.cut(&context, &oracle, &participants).await;
            // The shard checks judge the node's first incarnation now: RB-2 on the
            // holds of its shard engine, frozen first so that no hold reaches that
            // incarnation after its judgment, the others on its metrics, which go
            // with its tasks. A crash can come before the first decode, so RD-1 here
            // needs no sample; the end check keeps its blind guard when a judged
            // incarnation got a shard (`end_shard_check`).
            let frozen = held.lock().freeze(idx);
            let log = leader_log.lock().clone();
            check_eviction::<P>(&context, &frozen, &log).await;
            check_shard_engines::<String>(
                &context,
                run_metrics(&context, victim_host.as_ref()),
                honest,
                coding_disrupter::check_no_dropped_shards_so_far,
                None,
            );
            #[cfg(test)]
            storage_io::seams::stray_panic(&context).await;
            if let Some(faults) = &faults {
                faults.before_crash(&context).await;
            }
            // Every honest node runs up to the planned crash.
            live.check();
            live.forget(idx);
            // Every task of the node was aborted at once, so the executor drops them
            // all in one pass. The wait goes a pass at a time until the voter
            // journal is free; one more pass then frees the rest of the node's storage.
            let (crashed_at, storage) = crash_victim(
                &context,
                &oracle,
                &participants,
                idx,
                &faults,
                node,
                &mut victim_host,
            )
            .await;
            #[cfg(test)]
            let plant = seams::take_crash_plant();
            #[cfg(test)]
            plant_reported(&reported, plant);
            // The voter journal must hold every vote the node reported. It is
            // read at once, or on hosts on the restarted host after the
            // downtime, during which the crashed host keeps its storage.
            let durable = async |storage: deterministic::Context| {
                let journaled = journaled_votes_with_digest::<SchemeOf<P>, CommitmentOf<P>>(
                    storage,
                    &schemes[idx],
                    &storage_io::coding_journal(&participants[idx]),
                    0,
                )
                .await;
                check_reported_durable(&participants[idx], &reported.lock(), &journaled);
            };
            if let Some(storage) = storage {
                durable(storage).await;
            }
            reschedule().await;
            if let Some(faults) = faults.as_mut() {
                let journal = storage_io::coding_journal(&participants[idx]);
                #[cfg(test)]
                storage_io::seams::pad_journal::<SchemeOf<P>, CommitmentOf<P>>(
                    faults,
                    &context,
                    &schemes[idx],
                    &journal,
                )
                .await;
                faults
                    .flip(&context, async |partition, read| {
                        if partition != journal {
                            return None;
                        }
                        let records =
                            try_journaled_votes_with_digest::<SchemeOf<P>, CommitmentOf<P>>(
                                context.child("storage_io"),
                                &schemes[idx],
                                partition,
                                read,
                            )
                            .await;
                        Some(records.map_err(|error| format!("{error:?}")))
                    })
                    .await;
            }
            crash::note_crash(highest_delivered(&application) > 0);
            #[allow(unused_mut, reason = "planted into by tests")]
            let mut crashed = before
                .at_crash(crashed_at, &application, max_pending_acks)
                .starting(start, anchored);
            #[cfg(test)]
            crashed.plant(plant);
            schedule.down(&context, &honest_apps, &stack_label).await;
            if let Some(storage) = restart_victim_host(&mut victim_host) {
                durable(storage).await;
            }
            // Every incarnation that starts, also one that a storage plan
            // stops again, continues the delivery log, from the start of the
            // incarnation before the crash.
            let mut incarnations = Vec::new();
            let mut restart = async |parent: &deterministic::Context| {
                let delivered = application.delivered();
                let at = delivered.len();
                let bracket = crashed.bracket_after(incarnations.last(), &delivered);
                let channels = register_engine_networks::<P>(
                    host_or(&context, victim_host.as_ref()),
                    &oracle,
                    participants[idx].clone(),
                )
                .await;
                let (_, shards, (from, processed), mailbox, tasks) = start_honest(
                    &mut oracle,
                    parent,
                    idx,
                    channels,
                    None,
                    Some(application.clone()),
                    header_mismatch.clone(),
                    Duration::ZERO,
                    None,
                    &boot,
                )
                .await;
                // On hosts the victim joins the network only now that every
                // channel of the new incarnation is registered.
                if victim_host.is_some() {
                    crash::track(&oracle, &participants, idx).await;
                }
                let from = start.recovered(from);
                #[cfg(test)]
                let from =
                    seams::recovered_start(start, seams::recovered(plant, &incarnations, from));
                incarnations.push(Recovery {
                    restart: Restart { at, from },
                    bracket,
                    processed,
                });
                ((shards, from, mailbox), tasks)
            };
            let restarted = match faults.as_ref() {
                Some(faults) if faults.down() => Restarted::Down,
                Some(faults) => {
                    faults
                        .restart(&context, async |parent| {
                            let (up, tasks) = restart(parent).await;
                            (up, tasks.into_storage())
                        })
                        .await
                }
                None => {
                    let (_node, parent) = node_task(host_or(&context, victim_host.as_ref())).await;
                    let (up, tasks) = restart(&parent).await;
                    live.watch(idx, tasks);
                    Restarted::Up(up)
                }
            };
            if let Restarted::Up((shards, _, mailbox)) = restarted {
                if faults.as_ref().is_none_or(Faults::checks_restart) {
                    crashed
                        .check(idx, &incarnations, &mailbox, &stack_label)
                        .await;
                }
                drop(mailbox);
                // The new shard engine starts with an empty cache, so RB-2 judges it
                // only on votes logged from now on.
                let first_vote = leader_log.lock().finalized.len();
                held.lock().install(idx, shards, first_vote);
                fault_budget::healed(idx, Fault::Crashed);
            }
            record_restarts(&context, idx, &incarnations, &mut restarts);
            if let Some(faults) = &faults {
                faults.check();
            }
            schedule
                .heal(&context, &oracle, &honest_apps, &stack_label)
                .await;
        }
        // A flip that changed the victim's storage checks safety only.
        let liveness = match &faults {
            Some(faults) if faults.safety_only() => {
                faults.enter_safety_only();
                Liveness::SafetyOnly
            }
            _ => liveness,
        };
        // The victim, when it stays down to the end.
        let down = || {
            faults
                .as_ref()
                .filter(|faults| faults.down())
                .and(crash)
                .map(|plan| plan.victim)
        };
        // A rollback that keeps its leader apart takes its steps without a crash.
        if let Some(schedule) = schedule.as_mut().filter(|schedule| schedule.apart()) {
            schedule
                .without_crash(&context, &oracle, &participants, &honest_apps, &stack_label)
                .await;
        }

        // The end-of-run checks of every branch below.
        let finish = async |honest_apps: Vec<(usize, Application<CodingB<P>>)>| {
            if let Some(faults) = &faults {
                faults.settle().await;
                faults.check();
            }
            reach::record(reach::labels::oracle::SAFETY_MEASURED);
            // Coding verifies the context a block embeds, so every delivery
            // answers for the application's verdict on it.
            let judged = check_started_blocks(
                &honest_apps,
                &retired,
                victim_start,
                genesis_digest,
                &restarts,
                &|context| rejects(application_choice, faulty_config, context),
                &stack_label,
            );
            invariants::check_finalized_delivery(&judged, &finalized, &log, &stack_label);
            if honest_proposers {
                invariants::check_block_contexts_registered(&header_mismatches);
            }
            let mut blocked = Vec::new();
            let pairs = invariants::check_network_blocks(&oracle, &participants, |index| {
                honest_apps.iter().any(|(idx, _)| *idx == index)
            })
            .await;
            if claims_rng.is_some() {
                let index = |key: &PublicKeyOf<P>| participants.iter().position(|k| k == key);
                blocked = pairs
                    .iter()
                    .map(|(blocker, peer)| (index(blocker), index(peer)))
                    .collect();
            }
            // The victim may have stopped while the oracle answered: settle it
            // before reading which shard engines are left.
            if let Some(faults) = &faults {
                faults.settle().await;
                faults.check();
            }
            // A metrics read is an auditor event, so the cache checks run after the
            // last read of the run's state.
            let state = context.auditor().state();
            let (bursts, accepted) = coding_disrupter::burst_stats();
            if cfg!(debug_assertions) {
                eprintln!("shard bursts: {bursts} sent, {accepted} messages accepted");
            }
            let end = context.current().epoch();
            // A victim that stays down has no shard engine left.
            let down = down();
            let up: Vec<PublicKeyOf<P>> = honest_apps
                .iter()
                .filter(|(idx, _)| down != Some(*idx))
                .map(|(idx, _)| participants[*idx].clone())
                .collect();
            check_shard_engines(
                &context,
                run_metrics(&context, victim_host.as_ref()),
                honest - usize::from(down.is_some()),
                end_shard_check(&up),
                Some(&up),
            );

            let log = leader_log.lock().clone();
            let installed = held.lock().installed();
            #[cfg(test)]
            super::storage_io::seams::stray_panic_for(
                &context,
                super::storage_io::seams::Plant::StrayInEndChecks,
            )
            .await;
            for engine in installed.iter().filter(|engine| down != Some(engine.node)) {
                check_eviction::<P>(&context, engine, &log).await;
            }
            // A task that fails while the shard engines answer is judged here.
            // A victim that stops during the reads answers no more of them, so
            // no forged block reads as cached after its stop.
            if let Some(faults) = &faults {
                faults.end().await;
                faults.check();
            }
            // Every honest node runs up to the end of the run.
            live.check();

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
        };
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
            finish(honest_apps).await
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
            finish(honest_apps).await
        } else if !rollback {
            let driver = DisrupterDriver {
                oracle: &oracle,
                participants: &participants,
                honest_apps,
                required,
                liveness,
                fault_phase,
                window,
                on_stall: None,
                ledger: None,
                stack: &stack_label,
                victim_host: victim_host.as_ref(),
                finish,
            };
            progress::run_three_phase(&context, &oracle, &participants, driver).await
        } else {
            finish(honest_apps).await
        }
    };
    run_on(hosts, trace_profile, executor, run)
}

#[cfg(test)]
mod tests {
    use super::{
        super::{input::LAST_VALIDATOR, invariants::REJECTED_VIEW_BUILD},
        crash::{Crash, Crashed},
        *,
    };
    use block_disrupter::MarshalBroadcastFault;
    use commonware_consensus::simplex::ForwardPolicy;
    use commonware_consensus_fuzz_core::{
        N4F0C4, SimplexBls12381ThresholdVrf, SimplexCertificateMock,
        hetero::{HeteroMode, HeteroPlan, Pattern, TIMERS},
        late_timers::LateTimerPlan,
        run_digest,
        simplex::SimplexEd25519,
        storage_io::StorageIoPlan,
        strategy::StrategyChoice,
        torn_crash::TornCrash,
        utils::Partition,
    };
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_macros::test_group;
    use commonware_p2p::{Message, Receiver};
    use commonware_runtime::{IoBuf, deterministic::PartialWriteMode};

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
            degraded_victim: LAST_VALIDATOR,
            partition: Partition::Connected,
            strategy: StrategyChoice::AnyScope,
            forwarding: ForwardPolicy::Disabled,
        }
    }

    /// A disrupter input with a `Stage` handoff, three-view terms and a
    /// lookahead of two.
    fn stage_input(required_containers: u64) -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            term_length: TermLength::new(commonware_utils::NZU32!(3)),
            optimistic_views: ViewDelta::new(2),
            handoff: Handoff::Stage(()),
            ..smoke_input(vec![0], required_containers)
        }
    }

    /// A `Stage` run over multi-view terms with lookahead checks progress: a
    /// target in the next epoch, which no node can reach, fails it.
    #[test_group("slow")]
    #[test]
    #[should_panic(expected = "marshal: no post-GST progress")]
    fn stage_stall_fails_liveness() {
        let input = stage_input(MAX_REQUIRED + 1);
        let _ = run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None);
    }

    /// A `Stage` run that must reach the last height of its epoch holds every
    /// check, its progress among them, on both stacks under the smallest sizes:
    /// an archive section per block, one repair at a time, mailboxes of one, an
    /// acknowledgement window of one and a journal section per view (no-panic
    /// smoke).
    #[test]
    fn stage_runs_under_the_smallest_sizes_smoke() {
        let _sizes = commonware_consensus_fuzz_core::sizes::force(
            commonware_consensus_fuzz_core::sizes::Sizes::SMALLEST,
        );
        let _ = run_standard_disrupter::<SimplexCertificateMock>(
            stage_input(MAX_REQUIRED),
            None,
            None,
            None,
        );
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(stage_input(MAX_REQUIRED));
    }

    /// The coding stack checks the same `Stage` run.
    #[test_group("slow")]
    #[test]
    #[should_panic(expected = "marshal: no post-GST progress")]
    fn coding_stage_stall_fails_liveness() {
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(stage_input(MAX_REQUIRED + 1));
    }

    /// A disrupter input with a `Vote` handoff, three-view terms and a
    /// lookahead of two.
    fn vote_input(required_containers: u64) -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            handoff: Handoff::Vote(()),
            ..stage_input(required_containers)
        }
    }

    /// A `Vote` run over multi-view terms with lookahead checks progress under
    /// the cyclic elector: a target in the next epoch, which no node can
    /// reach, fails it.
    #[test_group("slow")]
    #[test]
    #[should_panic(expected = "marshal: no post-GST progress")]
    fn vote_stall_fails_liveness() {
        let input = vote_input(MAX_REQUIRED + 1);
        let _ = run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None);
    }

    /// The coding stack checks the same `Vote` run.
    #[test_group("slow")]
    #[test]
    #[should_panic(expected = "marshal: no post-GST progress")]
    fn coding_vote_stall_fails_liveness() {
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(vote_input(MAX_REQUIRED + 1));
    }

    /// The healthy side of [vote_stall_fails_liveness]: under a faulty
    /// application the same unreachable target passes, as a rejecting
    /// application checks safety only.
    #[test]
    fn faulty_vote_stall_stays_safety_only() {
        let input = MarshalDisrupterInput {
            application: ApplicationChoice::Faulty,
            ..vote_input(MAX_REQUIRED + 1)
        };
        let _ = run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None);
    }

    /// The healthy side of [coding_vote_stall_fails_liveness]: the coding
    /// disrupter runs the faulty application its input selects, whose honest
    /// instances refuse to build in the views it rejects. The run checks safety
    /// only, so the same unreachable target passes every safety check.
    #[test]
    fn coding_faulty_vote_stall_stays_safety_only() {
        let input = MarshalDisrupterInput {
            application: ApplicationChoice::Faulty,
            ..vote_input(MAX_REQUIRED + 1)
        };
        reach::reset();
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(input);
        assert!(reach::count(REJECTED_VIEW_BUILD) > 0);
        assert_eq!(reach::count(reach::labels::oracle::LIVENESS_SAFETY_ONLY), 1);
        assert_eq!(reach::count(reach::labels::oracle::LIVENESS_CHECKED), 0);
        assert_eq!(reach::count(reach::labels::oracle::SAFETY_MEASURED), 1);
        reach::reset();
    }

    /// Planted control of the rejection witness: with the honest applications
    /// accepting every block, no honest node refuses to build, so the run of
    /// [coding_faulty_vote_stall_stays_safety_only] counts no rejected-view
    /// build before its rejected-delivery check fails it.
    #[test]
    fn coding_rejection_witness_is_silent_under_an_accepting_application() {
        let _planted = seams::plant_accepting_application();
        reach::reset();
        let payload = std::panic::catch_unwind(|| {
            fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(MarshalDisrupterInput {
                application: ApplicationChoice::Faulty,
                ..vote_input(MAX_REQUIRED + 1)
            });
        })
        .expect_err("the rejected-delivery check passed");
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert!(
            message.contains("delivered a block its application rejects"),
            "{message}"
        );
        assert_eq!(reach::count(REJECTED_VIEW_BUILD), 0);
        reach::reset();
    }

    /// Planted control of the coding disrupter's rejected-delivery check: with
    /// the honest applications accepting every block while the check keeps the
    /// faulty application's verdict, the honest leaders build in the views the
    /// faulty application rejects, and the check fails the run on their
    /// delivered blocks.
    #[test]
    #[should_panic(expected = "delivered a block its application rejects")]
    fn coding_faulty_rejected_delivery_fails_under_an_accepting_application() {
        let _planted = seams::plant_accepting_application();
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(MarshalDisrupterInput {
            application: ApplicationChoice::Faulty,
            ..vote_input(MAX_REQUIRED + 1)
        });
    }

    /// A `Vote` run over multi-view terms with lookahead that must reach the
    /// last height of its epoch holds every check on the deferred, the inline
    /// and the coding stack, and ends in the same auditor state at the same
    /// time when it runs again.
    #[test]
    fn vote_runs_pass_and_repeat() {
        let deferred = || {
            let (state, end, _) = run_standard_disrupter::<SimplexCertificateMock>(
                vote_input(MAX_REQUIRED),
                None,
                None,
                None,
            );
            (state, end)
        };
        let inline = || {
            let (state, end, _) =
                run_standard_disrupter_with::<SimplexCertificateMock, InlineMarshal>(
                    MarshalChoice::Inline,
                    vote_input(MAX_REQUIRED),
                    None,
                    None,
                    None,
                );
            (state, end)
        };
        let coding = || {
            run_coding_disrupter::<SimplexCertificateMock>(vote_input(MAX_REQUIRED), false, None)
        };
        assert_eq!(deferred(), deferred());
        assert_eq!(inline(), inline());
        assert_eq!(coding(), coding());
    }

    /// A live control of the delivery tie: every honest engine's
    /// finalizations of the first finalized round are recorded as another
    /// block, so the delivered chain no longer matches them.
    #[test]
    #[should_panic(expected = "Invariant violation: delivered_blocks_are_finalized:")]
    fn a_misrecorded_finalization_fails_the_delivery_tie() {
        let _planted = invariants::plant::other_finalization();
        let _ = run_standard_disrupter::<SimplexCertificateMock>(stage_input(3), None, None, None);
    }

    /// The coding stack's control of the delivery tie, as
    /// [a_misrecorded_finalization_fails_the_delivery_tie].
    #[test]
    #[should_panic(expected = "Invariant violation: delivered_blocks_are_finalized:")]
    fn coding_misrecorded_finalization_fails_the_delivery_tie() {
        let _planted = invariants::plant::other_finalization();
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(stage_input(3));
    }

    /// Planted control of the walks below the finalizations: every block a
    /// walk reaches below the one it started from is recorded as another, so
    /// the delivered chain no longer matches the walks.
    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: below the finalization"
    )]
    fn a_misrecorded_ancestor_fails_the_delivery_tie() {
        let _planted = invariants::plant::other_ancestor();
        let _ = run_standard_disrupter::<SimplexCertificateMock>(stage_input(3), None, None, None);
    }

    /// The coding stack's control of the walk, as
    /// [a_misrecorded_ancestor_fails_the_delivery_tie].
    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: below the finalization"
    )]
    fn coding_misrecorded_ancestor_fails_the_delivery_tie() {
        let _planted = invariants::plant::other_ancestor();
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(stage_input(3));
    }

    /// Planted control of a delivery above every finalization: the tie sees
    /// none, so every delivery above genesis is above all of them.
    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: above every finalized chain"
    )]
    fn a_delivery_above_every_finalization_fails_the_delivery_tie() {
        let _planted = invariants::plant::no_finalizations();
        let _ = run_standard_disrupter::<SimplexCertificateMock>(stage_input(3), None, None, None);
    }

    /// The coding stack's control of a delivery above every finalization, as
    /// [a_delivery_above_every_finalization_fails_the_delivery_tie].
    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: above every finalized chain"
    )]
    fn coding_delivery_above_every_finalization_fails_the_delivery_tie() {
        let _planted = invariants::plant::no_finalizations();
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(stage_input(3));
    }

    /// Planted control of a height every walk skips: the walks leave out the
    /// link of every block at height 1, so the deliveries there are below the
    /// finalized chains but on none of them.
    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: no finalized chain reaches height"
    )]
    fn an_unwalked_height_fails_the_delivery_tie() {
        let _planted = invariants::plant::unlinked_first_height();
        let _ = run_standard_disrupter::<SimplexCertificateMock>(stage_input(3), None, None, None);
    }

    /// The coding stack's control of a height every walk skips, as
    /// [an_unwalked_height_fails_the_delivery_tie].
    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: no finalized chain reaches height"
    )]
    fn coding_unwalked_height_fails_the_delivery_tie() {
        let _planted = invariants::plant::unlinked_first_height();
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(stage_input(3));
    }

    /// A Disrupter that leads every view it can, with two conflicting blocks
    /// to every honest node, and joins quorums, over single-view terms and
    /// over three-view terms with lookahead, on the deferred and inline
    /// wrappers (no-panic smoke).
    #[test]
    fn a_leading_disrupter_smoke() {
        let _plan = disrupter::force(disrupter::Plan {
            always_active: true,
            noise: false,
            lead: true,
            receivers: disrupter::Receivers::Both,
            join: true,
        });
        for input in [smoke_input(vec![0], 6), stage_input(MAX_REQUIRED)] {
            let _ =
                run_standard_disrupter::<SimplexCertificateMock>(input.clone(), None, None, None);
            let _ = run_standard_disrupter_with::<SimplexCertificateMock, InlineMarshal>(
                MarshalChoice::Inline,
                input,
                None,
                None,
                None,
            );
        }
    }

    /// The healthy side of the Inline round control: an Inline run under the
    /// faulty application passes the round check.
    #[test]
    fn a_rejecting_inline_run_passes_the_round_check() {
        let input = MarshalDisrupterInput {
            application: ApplicationChoice::Faulty,
            ..smoke_input(vec![0], 6)
        };
        let _ = run_standard_disrupter_with::<SimplexCertificateMock, InlineMarshal>(
            MarshalChoice::Inline,
            input,
            None,
            None,
            None,
        );
    }

    /// A live control of the Inline round check: with every round counted as
    /// one the applications reject, the blocks the run finalizes below the
    /// epoch's last height fail it.
    #[test]
    #[should_panic(expected = "inline_rejected_rounds_finalize_boundaries: round")]
    fn an_inline_run_finalizing_rejected_rounds_fails_the_round_check() {
        let _plant = invariants::plant::rejected_rounds();
        let _ = run_standard_disrupter_with::<SimplexCertificateMock, InlineMarshal>(
            MarshalChoice::Inline,
            smoke_input(vec![0], 6),
            None,
            None,
            None,
        );
    }

    /// A live control of RF-8 on the standard disrupter runner: an honest node
    /// that blocks another honest node fails the end-of-run check.
    #[test]
    #[should_panic(expected = "RF-8 violated")]
    fn a_planted_honest_block_fails_the_standard_disrupter_run() {
        let _plant = invariants::plant::block(invariants::plant::Peer::Honest);
        let _ = run_standard_disrupter::<SimplexCertificateMock>(
            smoke_input(vec![0], 2),
            None,
            None,
            None,
        );
    }

    /// A live control of RF-8 on the coding disrupter runner: an honest node
    /// that blocks another honest node fails the end-of-run check.
    #[test]
    #[should_panic(expected = "RF-8 violated")]
    fn a_planted_honest_block_fails_the_coding_disrupter_run() {
        let _plant = invariants::plant::block(invariants::plant::Peer::Honest);
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(smoke_input(vec![0], 2));
    }

    /// The other side of the RF-8 controls: an honest node that blocks the
    /// Byzantine node passes on both disrupter runners.
    #[test]
    fn a_planted_block_of_the_byzantine_node_passes_rf8() {
        {
            let _plant = invariants::plant::block(invariants::plant::Peer::Compromised);
            let _ = run_standard_disrupter::<SimplexCertificateMock>(
                smoke_input(vec![0], 2),
                None,
                None,
                None,
            );
        }
        let _plant = invariants::plant::block(invariants::plant::Peer::Compromised);
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(smoke_input(vec![0], 2));
    }

    /// A `Stage` run over multi-view terms with lookahead passes on both stacks.
    #[test]
    fn stage_disrupter_runs_pass() {
        let _ = run_standard_disrupter::<SimplexCertificateMock>(stage_input(3), None, None, None);
        fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(stage_input(3));
    }

    /// Runs the disrupter on `input` with `crash` armed and no storage plan,
    /// over the inline wrapper when `inline`, else the deferred one, and
    /// returns the honest sinks, the run's end and its restart events.
    fn crash_run(
        inline: bool,
        input: MarshalDisrupterInput,
        crash: Crash,
    ) -> (
        HonestApps<SimplexCertificateMock>,
        Duration,
        Vec<seams::Event>,
    ) {
        let _off = super::storage_io::seams::force(StorageIoPlan::OFF);
        let _genesis = crash::seams::genesis_unless_planted();
        seams::reset();
        let (_, end, honest) = Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run_with_starts(|input| {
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

    /// Both disrupter runners start the spells of a run without a
    /// continuation, with or without a crash, and none in a continuation.
    #[test]
    fn spells_start_in_crash_runs_and_never_in_continuations() {
        for crashes in [false, true] {
            assert!(starts_spells(false, crashes), "crashes={crashes}");
            assert!(!starts_spells(true, crashes), "crashes={crashes}");
        }
    }

    #[test]
    fn phase1_policy_preserves_headroom_only_for_checked_slow_runs() {
        let now = SystemTime::UNIX_EPOCH;
        for liveness in [Liveness::Checked, Liveness::SafetyOnly] {
            assert_eq!(
                fault_phase(now, liveness, false, false),
                FaultPhase::UntilTargets
            );
        }
        for (liveness, crashed, slowed, headroom) in [
            (Liveness::Checked, false, true, true),
            (Liveness::SafetyOnly, false, true, false),
            (Liveness::Checked, true, true, false),
            (Liveness::Checked, true, false, false),
            (Liveness::SafetyOnly, true, true, false),
            (Liveness::SafetyOnly, true, false, false),
        ] {
            assert_eq!(
                fault_phase(now, liveness, crashed, slowed),
                FaultPhase::UntilGst {
                    gst: now + FAULT_PHASE,
                    headroom,
                }
            );
        }
    }

    #[test]
    fn headroom_wait_uses_the_trigger_and_stops_at_gst() {
        assert_eq!(HEADROOM_TRIGGER, 17);
        deterministic::Runner::default().start(|context| async move {
            let gst = context.current() + Duration::from_secs(1);
            assert_eq!(
                wait_for_headroom(&context, gst, || 16).await,
                FaultPhaseEnd::Gst
            );

            let gst = context.current() + Duration::from_secs(1);
            let mut heights = [16, HEADROOM_TRIGGER].into_iter();
            assert_eq!(
                wait_for_headroom(&context, gst, || heights.next().unwrap_or(HEADROOM_TRIGGER))
                    .await,
                FaultPhaseEnd::Headroom
            );

            let gst = context.current() + Duration::from_secs(1);
            assert_eq!(
                wait_for_headroom(&context, gst, || HEADROOM_TRIGGER + 1).await,
                FaultPhaseEnd::Headroom
            );

            // The trigger is first seen after the last poll, at GST.
            let gst = context.current() + POLL;
            let mut heights = [16, HEADROOM_TRIGGER].into_iter();
            assert_eq!(
                wait_for_headroom(&context, gst, || heights.next().unwrap_or(HEADROOM_TRIGGER))
                    .await,
                FaultPhaseEnd::Gst
            );
        });
    }

    #[test]
    fn post_gst_watch_set_excludes_saturated_nodes() {
        let measurement = post_gst_measurement(&[1, 2, 3, 4], &[19, 4, 18, 5], 5);
        let PostGstMeasurement::Measured(watches) = measurement else {
            panic!("nodes below the epoch boundary must be measured");
        };
        assert_eq!(
            watches,
            [
                progress::Watch {
                    node: 2,
                    baseline: 4,
                    target: 5,
                },
                progress::Watch {
                    node: 3,
                    baseline: 18,
                    target: 19,
                },
                progress::Watch {
                    node: 4,
                    baseline: 5,
                    target: 6,
                },
            ]
        );
        assert!(
            watches
                .iter()
                .all(|watch| watch.target > watch.baseline && watch.target <= MAX_REQUIRED)
        );
    }

    #[test]
    fn an_all_saturated_watch_set_is_counted_unmeasured() {
        reach::reset();
        let measurement = post_gst_measurement(&[1, 2, 3], &[19, 20, 19], 3);
        let PostGstMeasurement::Unmeasured { saturated } = measurement else {
            panic!("an all-saturated set must not be measured");
        };
        assert_eq!(saturated, [(1, 19), (2, 20), (3, 19)]);
        report_unmeasured(&saturated);
        assert_eq!(reach::count(POST_GST_UNMEASURED_SATURATED), 1);
        assert_eq!(reach::count(POST_GST_MEASURED), 0);
        reach::reset();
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
    /// into its crash, without a storage plan.
    fn planted_crash_run(plant: seams::CrashPlant) {
        let _off = super::storage_io::seams::force(StorageIoPlan::OFF);
        let input = MarshalDisrupterInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..smoke_input(vec![0], 5)
        };
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(3),
        );
        let _genesis = crash::seams::genesis_unless_planted();
        seams::reset();
        seams::plant_crash(plant);
        let _ = Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run_with_starts(|input| {
            run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None)
        });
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
        // The replay needs the default acknowledgement window.
        let _sizes = sizes::force(sizes::Sizes::default());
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
    #[test_group("slow")]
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

    /// The settings of an aggressive heterogeneous plan, which leave every run
    /// safety-only.
    fn aggressive() -> hetero::Settings {
        hetero::Settings {
            hetero: HeteroPlan::new(HeteroMode::Aggressive, TIMERS, Pattern::Outlier, 0),
            verify_delay: hetero::VerifyDelayPlan::OFF,
        }
    }

    /// A safety-only crash run whose restarted node cannot reach its phase-2
    /// target waits [`progress::SAFETY_TAIL_WINDOW`] after its heal,
    /// far below [`MARSHAL_LIVENESS_WINDOW`], and still runs its end-of-run
    /// checks. The run's setup before its fault phase takes less than a second.
    #[test]
    fn a_safety_only_post_gst_wait_ends_at_the_safety_tail() {
        let input = smoke_input(vec![0], 3);
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        seams::force_phase2_miss(vec![crash.plan(&input.partition).victim]);
        let (_, end, _) = aggressive().run(|| {
            Crashed {
                inner: input,
                crash: Some(crash),
            }
            .run(|input| run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None))
        });
        let trace = seams::take_trace();
        seams::reset();
        assert!(end >= FAULT_PHASE + progress::SAFETY_TAIL_WINDOW, "{end:?}");
        assert!(
            end <= FAULT_PHASE + progress::SAFETY_TAIL_WINDOW + Duration::from_secs(1),
            "{end:?}"
        );
        assert!(end < MARSHAL_LIVENESS_WINDOW, "{end:?}");
        assert!(trace.contains(&seams::Event::CheckAllBlocks), "{trace:?}");
        assert_eq!(reach::count(reach::labels::oracle::LIVENESS_SAFETY_ONLY), 1);
        assert_eq!(reach::count(reach::labels::oracle::LIVENESS_CHECKED), 0);
        assert_eq!(reach::count(reach::labels::oracle::SAFETY_MEASURED), 1);
    }

    /// A post-GST miss names the phase and its window, each honest node's
    /// baseline, target and height, their pending acknowledgements and views,
    /// and the stack.
    #[test_group("slow")]
    #[test]
    fn a_post_gst_miss_names_each_node_and_the_stack() {
        // The message names the default acknowledgement window.
        let _sizes = sizes::force(sizes::Sizes::default());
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

    /// Runs the coding disrupter on `input` with `crash` armed and no storage
    /// plan, and returns the run, its restart events and its shard-check
    /// events.
    fn coding_crash_run(
        input: MarshalDisrupterInput,
        crash: Crash,
    ) -> (CodingRun, Vec<seams::Event>, ShardChecks) {
        let _off = super::storage_io::seams::force(StorageIoPlan::OFF);
        let _genesis = crash::seams::genesis_unless_planted();
        seams::reset();
        let run = Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run_with_starts(|input| {
            run_coding_disrupter_observed::<SimplexCertificateMock>(input, false, None)
        });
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

    /// The planted faults of the crash checks and the failure each causes.
    const CRASH_PLANTS: [(seams::CrashPlant, &str); 3] = [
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
    ];

    /// The message `run` fails with.
    fn failure(run: impl FnOnce() + std::panic::UnwindSafe) -> String {
        let panic = std::panic::catch_unwind(run).expect_err("a planted fault fails the run");
        panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    }

    /// The liveness check passes a task that still runs and fails the run on
    /// one that ended, naming its node and the task.
    #[test]
    fn actor_liveness_passes_a_running_task_and_fails_an_ended_one() {
        deterministic::Runner::default().start(|context| async move {
            let running = context
                .child("running")
                .spawn(|_| std::future::pending::<()>());
            let ended = context.child("ended").spawn(|_| async {});
            context.sleep(Duration::from_millis(1)).await;
            let mut tasks = [("running", running), ("ended", ended)];
            check_live_tasks(1, &mut tasks[..1]);
            let message = failure(std::panic::AssertUnwindSafe(|| {
                check_live_tasks(2, &mut tasks);
            }));
            assert_eq!(
                message,
                format!("{ACTOR_LIVENESS}: honest node 2 actor ended exited early")
            );
        });
    }

    /// The registry checks the nodes it watches and no other. While a storage
    /// plan's controllers are in force, a panic their hook recorded as stray
    /// fails the check first with its own prefix, even beside a watched task
    /// that ended; without them the check fails with [`ACTOR_LIVENESS`].
    #[test]
    fn actor_liveness_reports_a_stray_storage_panic_first() {
        deterministic::Runner::default().start(|context| async move {
            let ended = |name| context.child(name).spawn(|_| async {});
            let live = HonestTasks::default();
            live.watch(
                1,
                LiveTasks::new(
                    [(
                        "actor",
                        context
                            .child("running")
                            .spawn(|_| std::future::pending::<()>()),
                    )],
                    [],
                ),
            );
            live.watch(2, LiveTasks::new([], [("broadcast", ended("ended"))]));
            context.sleep(Duration::from_millis(1)).await;
            live.forget(2);
            live.check();
            live.watch(2, LiveTasks::new([], [("broadcast", ended("again"))]));
            context.sleep(Duration::from_millis(1)).await;
            let controller = Arc::new(
                commonware_consensus_fuzz_core::storage_io::StorageFaultController::new(
                    "victim-0".to_string(),
                    &[],
                ),
            );
            let scope = commonware_consensus_fuzz_core::storage_io::scope(controller);
            let planted = std::panic::catch_unwind(|| panic!("a planted panic outside the victim"));
            assert!(planted.is_err());
            let message = failure(std::panic::AssertUnwindSafe(|| live.check()));
            assert!(message.starts_with(storage_io::STRAY_PANIC), "{message}");
            drop(scope);
            let message = failure(std::panic::AssertUnwindSafe(|| live.check()));
            assert!(message.starts_with(ACTOR_LIVENESS), "{message}");
        });
    }

    /// A planted control of the liveness check on the coding runner: the shard
    /// engine of an honest node other than the crash victim ends 500 ms after
    /// it started, so the check before the crash fails the run. The same run
    /// passes unplanted ([`coding_crash_restarts_and_catches_up`]).
    #[test]
    fn actor_liveness_fails_an_ended_shard_engine_before_a_coding_crash() {
        let crash = coding_crash();
        let node = bystander(&smoke_input(vec![0], 3), crash);
        let _planted = plant::end(plant::Ended {
            node,
            actor: plant::Actor::Shards,
            after: Duration::from_millis(500),
        });
        let message = failure(|| {
            coding_crash_run(smoke_input(vec![0], 3), crash);
        });
        assert!(message.starts_with(ACTOR_LIVENESS), "{message}");
    }

    /// The honest node other than the victim of `crash` on `input` with the
    /// lowest index.
    fn bystander(input: &MarshalDisrupterInput, crash: Crash) -> usize {
        let victim = crash.plan(&input.partition).victim;
        (committee::byzantine(committee::armed()).end..committee::armed().n as usize)
            .find(|node| *node != victim)
            .expect("a committee holds two honest nodes")
    }

    /// A planted control of the liveness check on the standard runner: the
    /// broadcast engine of an honest node other than the crash victim ends
    /// 500 ms after it started, so the check before the crash fails the run.
    /// In a run without a crash on `N4F0C4`, whose other three nodes still
    /// make a quorum and so let the run reach its end, the check at the end of
    /// the run fails it. The same runs pass unplanted
    /// ([`crashed_node_restarts_and_catches_up`] and
    /// [`actor_liveness_checked_runs_replay_exactly`]).
    #[test]
    fn actor_liveness_fails_an_ended_broadcast_engine_before_a_crash_and_at_the_end() {
        let _off = super::storage_io::seams::force(StorageIoPlan::OFF);
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        let node = bystander(&smoke_input(vec![0], 3), crash);
        let planted = || {
            plant::end(plant::Ended {
                node,
                actor: plant::Actor::Broadcast,
                after: Duration::from_millis(500),
            })
        };
        let before_crash = {
            let _planted = planted();
            failure(|| {
                crash_run(false, smoke_input(vec![0], 3), crash);
            })
        };
        assert!(before_crash.starts_with(ACTOR_LIVENESS), "{before_crash}");
        let at_end = {
            let _committee = committee::arm_configuration(N4F0C4);
            let _planted = planted();
            failure(|| {
                run_standard_disrupter::<SimplexCertificateMock>(
                    smoke_input(vec![0], 3),
                    None,
                    None,
                    None,
                );
            })
        };
        assert!(at_end.starts_with(ACTOR_LIVENESS), "{at_end}");
    }

    /// A run without a crash and a crash run, whose liveness checks poll
    /// every honest task, each replay exactly.
    #[test]
    fn actor_liveness_checked_runs_replay_exactly() {
        let _off = super::storage_io::seams::force(StorageIoPlan::OFF);
        let plain = || {
            run_standard_disrupter::<SimplexCertificateMock>(
                smoke_input(vec![0], 3),
                None,
                None,
                None,
            )
            .0
        };
        assert_eq!(plain(), plain());
        {
            let _committee = committee::arm_configuration(N4F0C4);
            assert_eq!(plain(), plain());
        }
        let crashed = || {
            let _genesis = crash::seams::genesis_unless_planted();
            seams::reset();
            Crashed {
                inner: smoke_input(vec![0], 3),
                crash: Some(crash(
                    Duration::from_secs(2),
                    Duration::from_secs(1),
                    Duration::from_secs(2),
                )),
            }
            .run_with_starts(|input| {
                run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None)
            })
            .0
        };
        assert_eq!(crashed(), crashed());
    }

    /// A run that crashes a node on one runtime holds the late-timer plan its
    /// tape draws, and none for an `Off` draw; a run without a crash and a
    /// crash run on hosts open no scope. Both kinds of draw occur over the
    /// one-byte tapes.
    #[test]
    fn only_a_crash_run_on_one_runtime_draws_late_timers() {
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        let crashed = || Crashed {
            inner: (),
            crash: Some(crash),
        };
        let held = |scope: Option<late_timers::Scope>| {
            let plan = late_timers::current().map(|controller| controller.plan());
            drop(scope);
            plan
        };
        let mut sampled = 0;
        for byte in 0..=u8::MAX {
            let tape = [byte];
            let drawn = Some(LateTimerPlan::draw(&tape)).filter(|plan| *plan != LateTimerPlan::Off);
            assert!(late_timer_scope(false, &tape).is_none());
            assert_eq!(
                crashed().run(|()| held(late_timer_scope(crash::on_hosts(), &tape))),
                drawn
            );
            assert!(
                crashed().run_on_hosts(|()| late_timer_scope(crash::on_hosts(), &tape).is_none())
            );
            sampled += usize::from(drawn.is_some());
        }
        assert!(late_timers::current().is_none());
        assert!(sampled > 0 && sampled < 256, "{sampled}");
        let _forced = seams::force_late_timers(LATEST);
        assert!(late_timer_scope(false, &[0]).is_none());
        assert_eq!(
            crashed().run(|()| held(late_timer_scope(crash::on_hosts(), &[0]))),
            Some(LATEST)
        );
        assert!(crashed().run_on_hosts(|()| late_timer_scope(crash::on_hosts(), &[0]).is_none()));
    }

    /// The largest share of timers and the longest delays a drawn late-timer
    /// plan gives.
    const LATEST: LateTimerPlan = LateTimerPlan::Sampled {
        rate_pct: 20,
        min_delay: late_timers::LATE_TIMER_MIN_DELAY,
        max_delay: late_timers::LATE_TIMER_MAX_DELAY,
    };

    /// A disrupter input under a 2|2 static cut healed at GST: views time out
    /// before the heal, so the engines' timeouts fire.
    fn cut_input() -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..smoke_input(vec![0], 3)
        }
    }

    /// The auditor state and end of a deferred and a coding disrupter run of
    /// [`cut_input`] without a crash, whose engines start inside a late-timer
    /// scope with a fresh controller of `plan`, or outside any scope for
    /// `None`, and what the controller did.
    fn late_timer_runs(
        plan: Option<LateTimerPlan>,
    ) -> ([(String, Duration); 2], Option<late_timers::Counters>) {
        let controller =
            plan.map(|plan| Arc::new(LateTimerController::new(plan, FuzzRng::new(vec![0x5a; 8]))));
        let _late = late_timers::scope(controller.clone());
        let (state, end, _) =
            run_standard_disrupter::<SimplexCertificateMock>(cut_input(), None, None, None);
        let coding = run_coding_disrupter::<SimplexCertificateMock>(cut_input(), false, None);
        (
            [(state, end), coding],
            controller.map(|controller| controller.counters()),
        )
    }

    /// The deferred and coding engines run under late timers replay exactly.
    #[test]
    fn disrupter_runs_with_late_timers_replay_exactly() {
        assert_eq!(late_timer_runs(Some(LATEST)), late_timer_runs(Some(LATEST)));
    }

    /// Under an `Off` plan the deferred and coding engines run as they do
    /// outside any scope.
    #[test]
    fn an_off_late_timer_plan_runs_as_no_scope() {
        assert_eq!(
            late_timer_runs(Some(LateTimerPlan::Off)).0,
            late_timer_runs(None).0
        );
    }

    /// A crash run on each standard wrapper and on the coding stack whose
    /// engines' timers, the restarted engine's included, wake late under
    /// [`LATEST`] replays exactly: the same end, restarts, delivery logs,
    /// reach counts and run digests, and on coding the same auditor state and
    /// shard checks.
    #[test]
    fn crash_runs_with_late_timers_replay_exactly() {
        let _late = seams::force_late_timers(LATEST);
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        for inline in [false, true] {
            let run = || {
                run_digest::capture(|| {
                    let (honest, end, restarts) = crash_run(inline, smoke_input(vec![0], 3), crash);
                    (delivery_logs(&honest), end, restarts, reach::snapshot())
                })
            };
            assert_eq!(run(), run(), "inline={inline}");
        }
        let coding = || {
            run_digest::capture(|| {
                let (run, restarts, checks) = coding_crash_run(smoke_input(vec![0], 3), crash);
                (
                    run.state,
                    run.end,
                    run.delivered,
                    restarts,
                    checks,
                    reach::snapshot(),
                )
            })
        };
        assert_eq!(coding(), coding());
    }

    /// [`crash_run`] over the deferred wrapper with the victim on a host of its
    /// own ([`Crashed::run_on_hosts`]) and `plant` planted into its crash, and
    /// the torn crashes it recorded.
    fn hosts_crash_run(
        input: MarshalDisrupterInput,
        crash: Crash,
        plant: Option<seams::CrashPlant>,
    ) -> (
        HonestApps<SimplexCertificateMock>,
        Duration,
        Vec<seams::Event>,
        u64,
    ) {
        let _genesis = crash::seams::genesis_unless_planted();
        seams::reset();
        if let Some(plant) = plant {
            seams::plant_crash(plant);
        }
        let (_, end, honest) = Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run_on_hosts(|input| {
            run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None)
        });
        let torn = reach::count(reach::labels::fault::TORN_CRASH_ACTIVE);
        let restarts = seams::take_trace()
            .into_iter()
            .filter(|event| matches!(event, seams::Event::Restarted(..)))
            .collect();
        (honest, end, restarts, torn)
    }

    /// The input and crash of the crash runs on hosts: a cut that isolates one
    /// honest node, which crashes with state.
    fn hosts_crash_input() -> (MarshalDisrupterInput, Crash) {
        let input = MarshalDisrupterInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..smoke_input(vec![0], 5)
        };
        let crash = crash(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(3),
        );
        (input, crash)
    }

    /// A crash on hosts stops every task of the victim's host at once and lets
    /// the runtime settle its unsynced writes; the victim tracks no peer set
    /// until its new incarnation has registered its channels after the
    /// downtime; it restarts on its host's storage behind the cut, recovers
    /// inside its bracket, keeps every block and finalization it had (the
    /// durability checks of the crash block), and after GST delivers past the
    /// tip it held when it crashed.
    /// The voter journal it reads back holds every vote it reported, which a
    /// read of another host's storage would not. The run replays exactly.
    #[test]
    fn a_crash_on_hosts_restarts_and_catches_up() {
        let (input, crash) = hosts_crash_input();
        let plan = crash.plan(&input.partition);
        super::crash::seams::TRACKED_AT_REJOIN.set(None);
        let (honest, end, restarts, _) = hosts_crash_run(input.clone(), crash, None);
        assert_eq!(
            super::crash::seams::TRACKED_AT_REJOIN.get(),
            Some(false),
            "the victim tracks no peer set from its crash to its rejoin"
        );
        let (node, _, restart, delivered) = restarted(&honest, &restarts);
        assert_eq!(node, plan.victim);
        assert!(end > FAULT_PHASE, "{end:?}");
        let before = tip(&delivered[..restart.at]);
        let after = tip(&delivered[restart.at..]);
        assert!(before.get() > 0, "no state before the crash: {delivered:?}");
        assert!(after > before && after.get() >= 5, "{delivered:?}");
        let (again, again_end, again_restarts, _) = hosts_crash_run(input, crash, None);
        assert_eq!(end, again_end);
        assert_eq!(restarts, again_restarts);
        let logs = |apps: &HonestApps<SimplexCertificateMock>| -> Vec<_> {
            apps.iter()
                .map(|(idx, app)| (*idx, app.delivered()))
                .collect()
        };
        assert_eq!(logs(&honest), logs(&again));
    }

    /// The input and crash of the floor and anchor start runs: those of the
    /// runs on hosts, with their lead-in of four heights above the start and
    /// their isolation, or neither, which crashes the victim at once after
    /// its start, before it acknowledged a height above it.
    fn start_crash_input(lead_in: bool) -> (MarshalDisrupterInput, Crash) {
        let (input, crash) = hosts_crash_input();
        let crash = if lead_in {
            crash
        } else {
            Crash {
                start: Duration::ZERO,
                isolate: Duration::ZERO,
                ..crash
            }
        };
        (input, crash)
    }

    /// The delivery logs of `honest`, by node.
    fn delivery_logs(
        honest: &HonestApps<SimplexCertificateMock>,
    ) -> Vec<(usize, Vec<(Height, Sha256Digest)>)> {
        honest
            .iter()
            .map(|(idx, app)| (*idx, app.delivered()))
            .collect()
    }

    /// The floor and anchor starts the start tests run, at height 1 or 2,
    /// with a lead-in or with an immediate crash ([`start_crash_input`]).
    const STARTS: [(CrashStartMode, u64, bool); 4] = [
        (CrashStartMode::Floor, 1, true),
        (CrashStartMode::Anchor, 2, false),
        (CrashStartMode::Floor, 2, false),
        (CrashStartMode::Anchor, 1, true),
    ];

    /// A crash run whose victim's marshal starts from a floor or an anchor,
    /// each after a lead-in and with an immediate crash, replays exactly on
    /// each standard wrapper: the same end, restarts,
    /// delivery logs, reach counts and run digests.
    #[test]
    fn floor_and_anchor_crash_runs_replay_exactly() {
        for (inline, (mode, height, lead_in)) in [false, true]
            .into_iter()
            .flat_map(|inline| STARTS.map(|start| (inline, start)))
        {
            let _start = crash::seams::plant_start_mode(mode, Height::new(height));
            let (input, crash) = start_crash_input(lead_in);
            let run = || {
                run_digest::capture(|| {
                    let (honest, end, restarts) = crash_run(inline, input.clone(), crash);
                    (delivery_logs(&honest), end, restarts, reach::snapshot())
                })
            };
            assert_eq!(
                run(),
                run(),
                "inline={inline} {mode:?} at {height} lead_in={lead_in}"
            );
        }
    }

    /// The coding crash run replays exactly with its victim's marshal
    /// started from a floor or an anchor: the same auditor state, end,
    /// delivery logs, restarts, shard checks, reach counts and run digests.
    #[test]
    fn coding_floor_and_anchor_crash_runs_replay_exactly() {
        for (mode, height, lead_in) in STARTS {
            let _start = crash::seams::plant_start_mode(mode, Height::new(height));
            let (input, crash) = start_crash_input(lead_in);
            let run = || {
                run_digest::capture(|| {
                    let (run, restarts, checks) = coding_crash_run(input.clone(), crash);
                    (
                        run.state,
                        run.end,
                        run.delivered,
                        restarts,
                        checks,
                        reach::snapshot(),
                    )
                })
            };
            assert_eq!(run(), run(), "{mode:?} at {height} lead_in={lead_in}");
        }
    }

    /// A floor and an anchor start on hosts, whose crash is the crash of the
    /// victim's host after its bootstrap incarnation stopped on the same
    /// host, replay exactly, run digests included.
    #[test]
    fn floor_and_anchor_crash_runs_on_hosts_replay_exactly() {
        for (mode, height, lead_in) in [STARTS[0], STARTS[1]] {
            let _start = crash::seams::plant_start_mode(mode, Height::new(height));
            let (input, crash) = start_crash_input(lead_in);
            let run = || {
                run_digest::capture(|| {
                    let (honest, end, restarts, torn) = hosts_crash_run(input.clone(), crash, None);
                    (delivery_logs(&honest), end, restarts, torn)
                })
            };
            assert_eq!(run(), run(), "{mode:?} at {height} lead_in={lead_in}");
        }
    }

    /// The coding crash run on hosts replays exactly with its victim's
    /// marshal started from a floor or an anchor, run digests included.
    #[test]
    fn coding_floor_and_anchor_crash_runs_on_hosts_replay_exactly() {
        for (mode, height, lead_in) in [STARTS[0], STARTS[1]] {
            let _start = crash::seams::plant_start_mode(mode, Height::new(height));
            let (input, crash) = start_crash_input(lead_in);
            let run = || {
                run_digest::capture(|| {
                    let (run, restarts, checks) =
                        hosts_coding_crash_run(input.clone(), crash, None);
                    (run.state, run.end, run.delivered, restarts, checks)
                })
            };
            assert_eq!(run(), run(), "{mode:?} at {height} lead_in={lead_in}");
        }
    }

    /// A floor and an anchor start under each storage plan, armed once the
    /// victim started on its own partitions, replay exactly on the deferred
    /// and the coding stack: both starts under the I/O error plan, an anchor
    /// under the faulty restart and a floor under the bit flip.
    #[test]
    fn floor_and_anchor_crash_runs_under_storage_plans_replay_exactly() {
        let _sizes = sizes::force(sizes::Sizes::default());
        let plans = super::storage_io::seams::plans();
        for (plan, mode, height) in [
            (plans[0], CrashStartMode::Floor, 1),
            (plans[0], CrashStartMode::Anchor, 2),
            (plans[1], CrashStartMode::Anchor, 2),
            (plans[2], CrashStartMode::Floor, 1),
        ] {
            let _start = crash::seams::plant_start_mode(mode, Height::new(height));
            for stack in [0, 2] {
                let run = || storage_run(stack, smoke_input(vec![0], 3), replaying_crash(), plan);
                assert_eq!(run(), run(), "stack={stack} {plan} {mode:?}");
            }
        }
    }

    /// The height of a floor or anchor start that no bootstrap finds: far
    /// above any height a cluster finalizes within [`crash::BOOTSTRAP_CAP`].
    const UNFOUND_HEIGHT: u64 = 1_000_000;

    /// The block at view 1 and its finalization by three of four
    /// validators, and the validators.
    fn found_at_view_one(
        context: &mut deterministic::Context,
    ) -> (
        Vec<PublicKeyOf<SimplexCertificateMock>>,
        Sha256Digest,
        Finalization<SchemeOf<SimplexCertificateMock>, Sha256Digest>,
    ) {
        use commonware_consensus::simplex::types::{Finalize, Proposal};
        let (participants, schemes) = SimplexCertificateMock::setup(context, b"boot_after", 4);
        let block = Sha256Digest::from([7; 32]);
        let proposal = Proposal::new(Round::new(Epoch::zero(), View::new(1)), View::zero(), block);
        let finalizes: Vec<_> = schemes[..3]
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
            .collect();
        let finalization = Finalization::from_finalizes(
            &schemes[0],
            commonware_utils::non_empty![@&finalizes],
            &commonware_parallel::Sequential,
        )
        .unwrap();
        (participants, block, finalization)
    }

    /// After a bootstrap that found nothing, a floor or an anchor start
    /// restarts the victim from genesis on the bootstrap partitions it ran
    /// on, with no reach label of its own; a found floor or anchor starts
    /// there on the victim's own partitions when its journal lets it join;
    /// a genesis start stays on them.
    #[test]
    fn a_bootstrap_that_finds_nothing_keeps_its_partitions() {
        deterministic::Runner::default().start(|mut context| async move {
            let (participants, block, finalization) = found_at_view_one(&mut context);
            let found = || Some((block, finalization.clone()));
            let mut joined = JournaledVotes::default();
            joined.finalizations.insert((View::new(1), block));
            let validator = &participants[1];
            let own = |boot: &Boot<_, _, Sha256Digest>| boot.prefix(validator);
            for mode in [CrashStartMode::Floor, CrashStartMode::Anchor] {
                let boot = boot_after(mode, None, &joined);
                assert!(matches!(boot, Boot::Bootstrap), "{mode:?}");
                assert_eq!(
                    own(&boot),
                    Some(storage_io::bootstrap_prefix(validator)),
                    "{mode:?}"
                );
                let boot: StandardBoot<SimplexCertificateMock> = boot_after(mode, None, &joined);
                assert_eq!(
                    start_of::<_, Standard<B<SimplexCertificateMock>>>(&boot, Height::new(2)),
                    (StartAt::Genesis, None),
                    "{mode:?}"
                );
            }
            let floor = boot_after(CrashStartMode::Floor, found(), &joined);
            assert!(matches!(floor, Boot::Floor(ref kept) if *kept == finalization));
            let anchor = boot_after(CrashStartMode::Anchor, found(), &joined);
            assert!(
                matches!(anchor, Boot::Anchor(kept, ref floor) if kept == block && *floor == finalization)
            );
            for boot in [floor, anchor] {
                assert_eq!(own(&boot), None);
            }
            for found in [None, found()] {
                let boot = boot_after(CrashStartMode::Genesis, found, &joined);
                assert!(matches!(boot, Boot::Genesis));
                assert_eq!(own(&boot), None);
            }
        });
    }

    /// A found floor or anchor start leaves the bootstrap partitions only
    /// when the victim's voter journal holds the found finalization and no
    /// own notarize or finalize vote and no certification above its view; a
    /// vote at its view, a nullify or a certificate above it does not stop
    /// it. The engine of a start that leaves them starts from that
    /// finalization, and every other boot from genesis. A forced join
    /// ([`seams::force_join`]) leaves them whatever the journal holds, until
    /// its guard drops.
    #[test]
    fn a_found_start_joins_only_without_a_vote_above_its_finalization() {
        deterministic::Runner::default().start(|mut context| async move {
            let (_, block, finalization) = found_at_view_one(&mut context);
            let genesis = Sha256Digest::from([0; 32]);
            let journal = |plant: fn(&mut JournaledVotes, Sha256Digest)| {
                let mut journaled = JournaledVotes::default();
                journaled.finalizations.insert((View::new(1), block));
                plant(&mut journaled, block);
                journaled
            };
            let joins: [fn(&mut JournaledVotes, Sha256Digest); 3] = [
                |_, _| {},
                |journaled, block| {
                    journaled.notarizes.insert((View::new(1), block));
                    journaled.finalizes.insert((View::new(1), block));
                    journaled.certifications.insert(View::new(1));
                    journaled.notarizations.insert((View::new(2), block));
                },
                |journaled, _| {
                    journaled.nullifies.insert(View::new(2));
                    journaled.nullifications.insert(View::new(2));
                },
            ];
            let stays: [fn(&mut JournaledVotes, Sha256Digest); 6] = [
                |journaled, block| {
                    journaled.notarizes.insert((View::new(2), block));
                },
                |journaled, block| {
                    journaled.finalizes.insert((View::new(2), block));
                },
                |journaled, _| {
                    journaled.certifications.insert(View::new(2));
                },
                |journaled, _| journaled.finalizations.clear(),
                |journaled, block| {
                    journaled.finalizations.clear();
                    journaled.finalizations.insert((View::new(2), block));
                },
                |journaled, _| {
                    journaled.finalizations.clear();
                    journaled
                        .finalizations
                        .insert((View::new(1), Sha256Digest::from([8; 32])));
                },
            ];
            for mode in [CrashStartMode::Floor, CrashStartMode::Anchor] {
                let found = || Some((block, finalization.clone()));
                for (case, plant) in joins.into_iter().enumerate() {
                    let boot = boot_after(mode, found(), &journal(plant));
                    assert!(
                        matches!(
                            (mode, &boot),
                            (CrashStartMode::Floor, Boot::Floor(_))
                                | (CrashStartMode::Anchor, Boot::Anchor(..))
                        ),
                        "{mode:?} joins {case}"
                    );
                    assert!(
                        matches!(
                            boot.simplex_floor(genesis),
                            Floor::Finalized(ref floor) if *floor == finalization
                        ),
                        "{mode:?} joins {case}"
                    );
                }
                for (case, plant) in stays.into_iter().enumerate() {
                    let boot = boot_after(mode, found(), &journal(plant));
                    assert!(matches!(boot, Boot::Bootstrap), "{mode:?} stays {case}");
                    assert!(
                        matches!(boot.simplex_floor(genesis), Floor::Genesis(at) if at == genesis),
                        "{mode:?} stays {case}"
                    );
                }
            }
            {
                let _join = seams::force_join();
                let boot = boot_after(
                    CrashStartMode::Floor,
                    Some((block, finalization.clone())),
                    &journal(stays[0]),
                );
                assert!(matches!(boot, Boot::Floor(_)), "a forced join");
            }
            assert!(!seams::join_forced());
            let boot: Boot<_, _, Sha256Digest> = boot_after(
                CrashStartMode::Genesis,
                Some((block, finalization)),
                &journal(joins[0]),
            );
            assert!(matches!(boot.simplex_floor(genesis), Floor::Genesis(at) if at == genesis));
        });
    }

    /// The restarts of a node, recorded at a switch and then at a crash,
    /// stay one entry in order, which the in-order check reads; another
    /// node's restarts are an entry of their own.
    #[test]
    fn restarts_of_a_node_stay_one_entry_in_order() {
        let restart = |at, from| Restart {
            at,
            from: Height::new(from),
        };
        let mut restarts = Vec::new();
        push_restarts(&mut restarts, 1, vec![restart(3, 2)]);
        push_restarts(&mut restarts, 2, vec![restart(5, 4)]);
        push_restarts(&mut restarts, 1, vec![restart(7, 5), restart(8, 6)]);
        assert_eq!(
            restarts,
            vec![
                (1, vec![restart(3, 2), restart(7, 5), restart(8, 6)]),
                (2, vec![restart(5, 4)]),
            ]
        );
    }

    /// A floor and an anchor start whose bootstrap finds nothing, after a
    /// lead-in and with an immediate crash, replay exactly on the deferred
    /// and the coding stack, and under the I/O error and the bit flip plan,
    /// which move onto the bootstrap partitions before they arm.
    #[test]
    fn starts_whose_bootstrap_finds_nothing_replay_exactly() {
        for (mode, lead_in) in [
            (CrashStartMode::Floor, true),
            (CrashStartMode::Anchor, false),
        ] {
            let _start = crash::seams::plant_start_mode(mode, Height::new(UNFOUND_HEIGHT));
            let (input, crash) = start_crash_input(lead_in);
            let run = || {
                run_digest::capture(|| {
                    let (honest, end, restarts) = crash_run(false, input.clone(), crash);
                    (delivery_logs(&honest), end, restarts, reach::snapshot())
                })
            };
            assert_eq!(run(), run(), "{mode:?} lead_in={lead_in}");
            let coding = || {
                run_digest::capture(|| {
                    let (run, restarts, checks) = coding_crash_run(input.clone(), crash);
                    (run.state, run.end, run.delivered, restarts, checks)
                })
            };
            assert_eq!(coding(), coding(), "coding {mode:?} lead_in={lead_in}");
        }
        let _sizes = sizes::force(sizes::Sizes::default());
        let plans = super::storage_io::seams::plans();
        for (plan, mode) in [
            (plans[0], CrashStartMode::Floor),
            (plans[2], CrashStartMode::Anchor),
        ] {
            let _start = crash::seams::plant_start_mode(mode, Height::new(UNFOUND_HEIGHT));
            for stack in [0, 2] {
                let run = || storage_run(stack, smoke_input(vec![0], 3), replaying_crash(), plan);
                assert_eq!(run(), run(), "stack={stack} {plan} {mode:?}");
            }
        }
    }

    /// The run of [`floor_and_anchor_crash_runs_replay_exactly`] on the
    /// deferred wrapper with its victim started from `mode` at height 2, after
    /// a lead-in, and `plant` planted into its start checks or `crash` into
    /// its crash. The victim joins at the start it found whatever its voter
    /// journal holds ([`seams::force_join`]).
    fn planted_start_run(
        mode: CrashStartMode,
        plant: Option<seams::StartPlant>,
        crash: Option<seams::CrashPlant>,
    ) {
        let _off = super::storage_io::seams::force(StorageIoPlan::OFF);
        let _start = crash::seams::plant_start_mode(mode, Height::new(2));
        let _join = seams::force_join();
        let (input, schedule) = start_crash_input(true);
        seams::reset();
        let _plant = plant.map(seams::plant_start);
        if let Some(crash) = crash {
            seams::plant_crash(crash);
        }
        let _ = Crashed {
            inner: input,
            crash: Some(schedule),
        }
        .run_with_starts(|input| {
            run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None)
        });
    }

    /// The panic prefix of the check that each [`seams::CrashPlant`] of a
    /// crash fails.
    const CRASH_PLANT_PREFIXES: [(seams::CrashPlant, &str); 3] = [
        (
            seams::CrashPlant::LostBlock,
            "Invariant violation: crash_recovers_durable_state:",
        ),
        (
            seams::CrashPlant::LostFinalization,
            "Invariant violation: crash_recovers_durable_state:",
        ),
        (
            seams::CrashPlant::UnjournaledVote,
            "Invariant violation: validator ",
        ),
    ];

    /// The panic prefix of the recovery check ([`RecoveryBracket::check`]).
    const RECOVERY_BRACKET: &str = "Invariant violation: recovery_bracket:";

    /// A planted start fault holds for the life of its guard, also on unwind,
    /// and a nested one restores the one before it.
    #[test]
    fn a_start_plant_clears_when_its_guard_drops() {
        use seams::StartPlant::{BelowStart, LostAnchor};
        {
            let _below = seams::plant_start(BelowStart);
            {
                let _lost = seams::plant_start(LostAnchor);
                assert!(seams::start_planted(LostAnchor));
            }
            assert!(seams::start_planted(BelowStart));
        }
        assert!(!seams::start_planted(BelowStart));
        let unwound = std::panic::catch_unwind(|| {
            let _below = seams::plant_start(BelowStart);
            panic!("unwinds with the plant held");
        });
        assert!(unwound.is_err());
        assert!(!seams::start_planted(BelowStart));
    }

    /// The crash checks judge a victim started from a floor as one started
    /// from genesis: a lost block, a lost finalization or an unjournaled vote
    /// fails the run.
    #[test]
    fn floor_start_crash_checks_reject_each_plant() {
        for (plant, prefix) in CRASH_PLANT_PREFIXES {
            let failure = failure(|| planted_start_run(CrashStartMode::Floor, None, Some(plant)));
            assert!(failure.starts_with(prefix), "{plant:?}: {failure}");
        }
    }

    /// A faulty restart of a victim started from a floor whose second
    /// incarnation recovers below its start fails the recovery check, on the
    /// standard and the coding stack. The victim joins at the floor it found
    /// whatever its voter journal holds.
    #[test]
    fn floor_start_rejects_a_regressed_retry() {
        for stack in [0, 2] {
            let _start = crash::seams::plant_start_mode(CrashStartMode::Floor, Height::new(1));
            let _join = seams::force_join();
            let failure = failure(|| regressed_retry_run(stack));
            assert!(
                failure.starts_with(RECOVERY_BRACKET),
                "stack={stack}: {failure}"
            );
        }
    }

    #[test]
    #[should_panic(expected = "Invariant violation: start_delivery")]
    fn anchor_start_rejects_a_delivered_anchor() {
        planted_start_run(
            CrashStartMode::Anchor,
            Some(seams::StartPlant::DeliveredAnchor),
            None,
        );
    }

    #[test]
    #[should_panic(expected = "Invariant violation: start_delivery")]
    fn anchor_start_rejects_another_parent_above_the_anchor() {
        planted_start_run(
            CrashStartMode::Anchor,
            Some(seams::StartPlant::OtherParent),
            None,
        );
    }

    #[test]
    #[should_panic(expected = "Invariant violation: start_anchor_retained")]
    fn anchor_start_rejects_a_lost_anchor() {
        planted_start_run(
            CrashStartMode::Anchor,
            Some(seams::StartPlant::LostAnchor),
            None,
        );
    }

    /// A restart below the first height of its start fails the recovery
    /// check under either start.
    #[test]
    fn floor_and_anchor_starts_reject_a_restart_below_the_start() {
        for mode in [CrashStartMode::Floor, CrashStartMode::Anchor] {
            let failure =
                failure(|| planted_start_run(mode, Some(seams::StartPlant::BelowStart), None));
            assert!(failure.starts_with(RECOVERY_BRACKET), "{mode:?}: {failure}");
        }
    }

    /// The coding crash run judges the start of its victim the same way: an
    /// anchor it lost or a restart below its start fails the run, and so does
    /// a shard dropped before the bootstrap incarnation stopped. The victim
    /// joins at the start it found whatever its voter journal holds.
    #[test]
    fn coding_floor_and_anchor_starts_reject_each_plant() {
        let run = |mode, plant: Option<seams::StartPlant>, shards: bool| {
            let _off = super::storage_io::seams::force(StorageIoPlan::OFF);
            let _start = crash::seams::plant_start_mode(mode, Height::new(2));
            let _join = seams::force_join();
            let (input, schedule) = start_crash_input(true);
            seams::reset();
            let _plant = plant.map(seams::plant_start);
            let _shards = shards.then(|| {
                seams::plant_shard_fault(seams::ShardPlant::Dropped, ShardSite::FloorStart)
            });
            let _ = Crashed {
                inner: input,
                crash: Some(schedule),
            }
            .run_with_starts(|input| {
                run_coding_disrupter_observed::<SimplexCertificateMock>(input, false, None)
            });
        };
        for (mode, plant, shards, prefix) in [
            (
                CrashStartMode::Anchor,
                Some(seams::StartPlant::LostAnchor),
                false,
                "Invariant violation: start_anchor_retained:",
            ),
            (
                CrashStartMode::Floor,
                Some(seams::StartPlant::BelowStart),
                false,
                RECOVERY_BRACKET,
            ),
            (CrashStartMode::Anchor, None, true, "RD-1 violated"),
        ] {
            let failure = failure(|| run(mode, plant, shards));
            assert!(failure.starts_with(prefix), "{mode:?} {plant:?}: {failure}");
        }
    }

    /// RD-2 just before the crash of a standard crash run on hosts reads the
    /// victim's host too: every honest node, the victim included, whose
    /// broadcast engine counts its decodes on its own host, has a decode
    /// sample in the metrics it judges, and the simulator host's metrics
    /// alone, which a check of the simulator host would read, miss exactly
    /// the victim.
    #[test]
    fn the_ingress_check_before_a_crash_on_hosts_reads_the_victim_host() {
        let _genesis = crash::seams::genesis_unless_planted();
        let (input, crash) = hosts_crash_input();
        seams::reset();
        ingress::checked(|| {
            Crashed {
                inner: input,
                crash: Some(crash),
            }
            .run_on_hosts(|input| {
                run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None)
            })
        });
        let checked: Vec<_> = seams::take_trace()
            .into_iter()
            .filter_map(|event| match event {
                seams::Event::IngressChecked { judged, simulator } => Some((judged, simulator)),
                _ => None,
            })
            .collect();
        let [(judged, simulator)] = &checked[..] else {
            panic!("one check before the crash: {checked:?}");
        };
        assert_eq!(
            judged.len(),
            NUM_VALIDATORS as usize - 1,
            "every honest node has a decode sample: {judged:?}"
        );
        let missed: Vec<_> = judged
            .iter()
            .filter(|node| !simulator.contains(node))
            .collect();
        assert_eq!(
            missed.len(),
            1,
            "the simulator host misses the victim: {simulator:?}"
        );
    }

    /// The controls of the crash checks on hosts: each planted fault fails the
    /// standard and the coding crash run on hosts with its check's message.
    #[test]
    fn the_crash_checks_fail_planted_faults_on_hosts() {
        let (input, crash) = hosts_crash_input();
        for (plant, expected) in CRASH_PLANTS {
            let standard = input.clone();
            let message = failure(move || {
                let _ = hosts_crash_run(standard, crash, Some(plant));
            });
            assert!(message.contains(expected), "standard {plant:?}: {message}");
            let coding = MarshalDisrupterInput {
                height_offset: HeightOffset::One,
                ..smoke_input(vec![9], 3)
            };
            let message = failure(move || {
                let _ = hosts_coding_crash_run(coding, coding_crash(), Some(plant));
            });
            assert!(message.contains(expected), "coding {plant:?}: {message}");
        }
        seams::reset();
    }

    /// A crash on hosts under a torn plan, which keeps part of the writes it
    /// finds unsynced, passes the crash checks and records a torn crash; a
    /// clean plan records none.
    #[test]
    fn a_torn_crash_on_hosts_keeps_what_was_synced() {
        let (input, crash) = hosts_crash_input();
        for (torn, retention) in [(true, 0), (true, 50), (false, 0)] {
            let _plan = super::crash::seams::force_host_plan(TornCrash {
                torn,
                mode: PartialWriteMode::Subset,
                retention,
                wait: Duration::from_millis(3),
            });
            let (honest, _, restarts, recorded) = hosts_crash_run(input.clone(), crash, None);
            let (_, _, restart, delivered) = restarted(&honest, &restarts);
            assert!(tip(&delivered[restart.at..]) > tip(&delivered[..restart.at]));
            assert_eq!(
                recorded,
                u64::from(torn),
                "torn={torn} retention={retention}"
            );
        }
    }

    /// The crash of the coding crash runs on hosts.
    fn coding_crash() -> Crash {
        crash(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
    }

    /// [`coding_crash_run`] with the victim on a host of its own and `plant`
    /// planted into its crash.
    fn hosts_coding_crash_run(
        input: MarshalDisrupterInput,
        crash: Crash,
        plant: Option<seams::CrashPlant>,
    ) -> (CodingRun, Vec<seams::Event>, ShardChecks) {
        let _genesis = crash::seams::genesis_unless_planted();
        seams::reset();
        if let Some(plant) = plant {
            seams::plant_crash(plant);
        }
        let run = Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run_on_hosts(|input| {
            run_coding_disrupter_observed::<SimplexCertificateMock>(input, false, None)
        });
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

    /// A crashed coding node on hosts restarts, shard engine included, on its
    /// host's storage behind the cut, delivers from its recovered height and
    /// after GST past the tip it held when it crashed. The shard checks read
    /// the metrics of the simulator host and of the victim's host: just before
    /// the crash they judge every honest engine, the victim's first
    /// incarnation included, and at the end its new incarnation, on its
    /// restarted host. The run replays exactly.
    #[test]
    fn a_coding_crash_on_hosts_restarts_and_catches_up() {
        let input = smoke_input(vec![0], 3);
        let crash = coding_crash();
        let plan = crash.plan(&input.partition);
        let (run, restarts, checks) = hosts_coding_crash_run(input.clone(), crash, None);
        let (node, restarted_at, restart, delivered) = coding_restarted(&run, &restarts);
        assert_eq!(node, plan.victim);
        assert!(restarted_at < FAULT_PHASE, "{restarted_at:?}");
        assert!(run.end > FAULT_PHASE, "{:?}", run.end);
        assert!(tip(&delivered[..restart.at]).get() > 0, "{delivered:?}");
        assert_eq!(delivered[restart.at].0, restart.from, "{delivered:?}");
        assert!(
            tip(&delivered[restart.at..]) > tip(&delivered[..restart.at]),
            "{delivered:?}"
        );
        let [(_, before), (_, after)] = &checks[..] else {
            panic!("two shard checks: {checks:?}");
        };
        for gauges in [before, after] {
            assert_eq!(gauges.len(), NUM_VALIDATORS as usize - 1, "{gauges:?}");
        }
        let (again, again_restarts, again_checks) = hosts_coding_crash_run(input, crash, None);
        assert_eq!(run.end, again.end);
        assert_eq!(run.delivered, again.delivered);
        assert_eq!(restarts, again_restarts);
        assert_eq!(checks, again_checks);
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
        // The replay needs the default acknowledgement window.
        let _sizes = sizes::force(sizes::Sizes::default());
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
            check_shard_engines::<String>(
                &context,
                context.encode(),
                0,
                coding_disrupter::check_no_dropped_shards_so_far,
                None,
            );
            check_shard_engines::<String>(
                &context,
                context.encode(),
                0,
                coding_disrupter::check_no_dropped_shards,
                None,
            );
        });
    }

    /// A shard ingress that got `messages` shards: the receiver of `node`'s
    /// current incarnation ([`ingress::counted`]), read that often.
    fn arrive(node: &str, messages: usize) {
        #[derive(Debug)]
        struct Shards(
            commonware_utils::channel::mpsc::UnboundedReceiver<Message<ed25519::PublicKey>>,
        );
        impl Receiver for Shards {
            type Error = std::io::Error;
            type Name = ed25519::PublicKey;
            fn capacity(&self) -> std::num::NonZeroUsize {
                NZUsize!(1)
            }
            async fn recv(&mut self) -> Result<Message<Self::Name>, Self::Error> {
                self.0
                    .recv()
                    .await
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            }
        }
        let node = node.to_string();
        deterministic::Runner::default().start(|_| async move {
            let (tx, rx) = commonware_utils::channel::mpsc::unbounded_channel();
            let mut receiver = ingress::counted(node, Shards(rx));
            let peer = ed25519::PrivateKey::from_seed(0).public_key();
            for _ in 0..messages {
                tx.send((peer.clone(), IoBuf::from(vec![0]))).unwrap();
                receiver.recv().await.unwrap();
            }
        });
    }

    /// The end-of-run RD-1 check passes on metrics without a decode sample
    /// when no judged node's current incarnation got a shard: none got one,
    /// only a node it does not judge got one, or the node got one in an
    /// earlier incarnation.
    #[test]
    fn a_run_without_a_judged_shard_needs_no_sample_at_the_end() {
        ingress::forget_arrivals();
        end_shard_check(&["a"])("");
        arrive("a", 0);
        arrive("b", 2);
        end_shard_check(&["a"])("");
        arrive("b", 0);
        end_shard_check(&["a", "b"])("");
        ingress::forget_arrivals();
    }

    /// Control of the blind guard: the end-of-run RD-1 check fails as blind on
    /// the same metrics once a judged node's current incarnation got a shard.
    #[test]
    #[should_panic(expected = "RD-1 blind")]
    fn a_judged_shard_keeps_the_rd1_blind_guard() {
        ingress::forget_arrivals();
        arrive("b", 1);
        arrive("a", 1);
        end_shard_check(&["a"])("");
    }

    /// The liveness check of a coding crash run covers the restarted node.
    #[test_group("slow")]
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

    /// An elector that derives each leader from the certificate that unlocks
    /// its view has no schedule before the run: the poison admits no view, and
    /// asking for one needs no certificate.
    #[cfg(feature = "mocks")]
    #[test]
    fn byzantine_led_admits_no_view_under_a_dynamic_elector() {
        deterministic::Runner::default().start(|mut context| async move {
            let (_, schemes) = SimplexBls12381ThresholdVrf::setup(
                &mut context,
                commonware_consensus_fuzz_core::NAMESPACE,
                NUM_VALIDATORS,
            );
            let poisonable =
                byzantine_led::<SimplexBls12381ThresholdVrf>(&schemes[0], TermLength::ONE);
            for view in 1..=3 * u64::from(NUM_VALIDATORS) {
                assert!(!poisonable(View::new(view)), "view {view}");
            }
        });
    }

    /// The engines of the BLS12-381 threshold VRF scheme run one-view terms
    /// with no lookahead and the `Wait` handoff whatever the input draws, and
    /// keep every other field; under the round robin of the certificate mock
    /// the input is unchanged.
    #[test]
    fn engines_run_the_terms_and_handoffs_of_their_elector() {
        let text = |input: &MarshalDisrupterInput| format!("{input:?}");
        for handoff in [Handoff::Wait, Handoff::Stage(()), Handoff::Vote(())] {
            let drawn = MarshalDisrupterInput {
                handoff,
                ..stage_input(3)
            };
            let mock = drawn.clone().for_engines::<SimplexCertificateMock>();
            assert_eq!(text(&mock), text(&drawn), "{handoff:?}");
            let vrf = drawn.clone().for_engines::<SimplexBls12381ThresholdVrf>();
            let expected = MarshalDisrupterInput {
                term_length: TermLength::ONE,
                optimistic_views: ViewDelta::zero(),
                handoff: Handoff::Wait,
                ..drawn
            };
            assert_eq!(text(&vrf), text(&expected), "{handoff:?}");
        }
    }

    /// A disrupter run over each production scheme, the BLS12-381 threshold
    /// VRF and ed25519, ends in the same auditor state when it runs again,
    /// from an input that draws three-view terms, a lookahead and a `Vote`
    /// handoff.
    #[test]
    fn production_scheme_disrupter_runs_are_reproducible() {
        let vrf = || {
            run_standard_disrupter::<SimplexBls12381ThresholdVrf>(vote_input(2), None, None, None).0
        };
        assert_eq!(vrf(), vrf());
        let ed25519 =
            || run_standard_disrupter::<SimplexEd25519>(vote_input(2), None, None, None).0;
        assert_eq!(ed25519(), ed25519());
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
        let mut rng = FuzzRng::new(b"dissemination_fault".to_vec());
        let (mut any_scope, mut other) = (0, 0);
        for len in 0..2_000usize {
            let bytes: Vec<u8> = (0..len % 97).map(|_| rng.random()).collect();
            let input = MarshalDisrupterInput::decode(&bytes);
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

    /// Classes 0, 1 and 3 on different directed pairs.
    fn varied_slow_plan() -> slow::SlowPlan {
        slow::SlowPlan::new(std::array::from_fn(|sender| {
            std::array::from_fn(|receiver| {
                if sender == receiver {
                    0
                } else {
                    ((sender + receiver) % slow::CLASSES) as u8
                }
            })
        }))
    }

    /// The smallest nonzero class on every directed pair.
    fn gentle_slow_plan() -> slow::SlowPlan {
        slow::SlowPlan::new(std::array::from_fn(|sender| {
            std::array::from_fn(|receiver| u8::from(sender != receiver))
        }))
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

    #[test]
    fn a_checked_slow_headroom_run_is_reproducible() {
        let input = smoke_input(vec![0], 2);
        let first = slow_run(false, input.clone(), gentle_slow_plan());
        let second = slow_run(false, input, gentle_slow_plan());
        assert_eq!(first, second);
    }

    /// A connected degraded run with slow links, on either wrapper and with
    /// each honest validator as the degraded victim: until GST each pair runs
    /// its class over its own link, the degraded link with its success rate on
    /// the victim's six edges. Class-3 delays keep this fixture below the
    /// headroom trigger until GST. The heal gives every pair the loss-free
    /// `LINK`, and every measured honest node then progresses.
    #[test]
    fn slow_classes_compose_with_degraded_links_and_end_at_gst() {
        // `(sender + receiver) % 4` on each pair.
        let plan = varied_slow_plan();
        for (inline, victim) in [false, true]
            .into_iter()
            .flat_map(|inline| (1..NUM_VALIDATORS as usize).map(move |victim| (inline, victim)))
        {
            let input = MarshalDisrupterInput {
                degraded_network: true,
                degraded_victim: victim,
                ..smoke_input(vec![0], 2)
            };
            let (end, log) = slow_run(inline, input, plan.clone());
            assert!(
                end > FAULT_PHASE,
                "inline={inline} victim={victim} ends at {end:?}"
            );
            slow::check_log_healed(
                &log,
                &plan,
                &slow::MARSHAL_CLASSES,
                |sender, receiver| {
                    if sender == victim || receiver == victim {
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

    /// A crash run of the stack `stack` (0 standard deferred, 1 standard
    /// inline, 2 coding) on `input` with `crash` and `plan` forced, and the
    /// delivery logs of its honest nodes.
    fn storage_run(
        stack: usize,
        input: MarshalDisrupterInput,
        crash: Crash,
        plan: StorageIoPlan,
    ) -> Vec<(usize, Vec<Height>)> {
        storage_run_planted(stack, input, crash, plan, None)
    }

    /// [`storage_run`] with `plant` planted into its crash.
    fn storage_run_planted(
        stack: usize,
        input: MarshalDisrupterInput,
        crash: Crash,
        plan: StorageIoPlan,
        plant: Option<seams::CrashPlant>,
    ) -> Vec<(usize, Vec<Height>)> {
        let _forced = super::storage_io::seams::force(plan);
        let _genesis = crash::seams::genesis_unless_planted();
        seams::reset();
        if let Some(plant) = plant {
            seams::plant_crash(plant);
        }
        Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run_with_starts(|input| match stack {
            0 | 1 => {
                let honest = crash_run_honest(stack == 1, input);
                honest
                    .iter()
                    .map(|(idx, app)| (*idx, app.delivered().into_iter().map(|(h, _)| h).collect()))
                    .collect()
            }
            _ => run_coding_disrupter_observed::<SimplexCertificateMock>(input, false, None)
                .delivered
                .into_iter()
                .map(|(idx, delivered)| (idx, delivered.into_iter().map(|(h, _)| h).collect()))
                .collect(),
        })
    }

    /// The honest sinks of a standard crash run, over the inline wrapper when
    /// `inline`.
    fn crash_run_honest(
        inline: bool,
        input: MarshalDisrupterInput,
    ) -> HonestApps<SimplexCertificateMock> {
        if inline {
            run_standard_disrupter_with::<SimplexCertificateMock, InlineMarshal>(
                MarshalChoice::Inline,
                input,
                None,
                None,
                None,
            )
            .2
        } else {
            run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None).2
        }
    }

    /// The input and crash of the storage tests: a crash after a lead-in of
    /// two seconds, isolated for one, down for two.
    fn storage_case() -> (MarshalDisrupterInput, Crash) {
        (
            smoke_input(vec![0], 3),
            crash(
                Duration::from_secs(2),
                Duration::from_secs(1),
                Duration::from_secs(2),
            ),
        )
    }

    /// Every forced storage plan on every crash-capable stack runs without a
    /// panic, and repeats.
    #[test]
    fn storage_io_crash_runs_pass_and_repeat() {
        for stack in 0..3 {
            for plan in super::storage_io::seams::plans() {
                let (input, crash) = storage_case();
                let first = storage_run(stack, input.clone(), crash, plan);
                let second = storage_run(stack, input, crash, plan);
                assert_eq!(first, second, "stack={stack} plan={plan}");
            }
        }
    }

    /// A victim that swallows its injected live failure fails the run, on the
    /// standard and the coding stack.
    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: live failure swallowed")]
    fn storage_io_rejects_a_swallowed_live_failure() {
        let (input, crash) = storage_case();
        super::storage_io::seams::plant(super::storage_io::seams::Plant::SwallowLive);
        storage_run(0, input, crash, super::storage_io::seams::plans()[0]);
    }

    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: live failure swallowed")]
    fn storage_io_rejects_a_swallowed_live_failure_on_the_coding_stack() {
        let (input, crash) = storage_case();
        super::storage_io::seams::plant(super::storage_io::seams::Plant::SwallowLive);
        storage_run(2, input, crash, super::storage_io::seams::plans()[0]);
    }

    /// A victim that stops later than a window after its first live failure,
    /// still before the crash, fails the run.
    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: live failure swallowed")]
    fn storage_io_rejects_a_late_live_stop() {
        let (input, crash) = storage_case();
        super::storage_io::seams::plant(super::storage_io::seams::Plant::LateLiveStop);
        storage_run(0, input, crash, super::storage_io::seams::plans()[0]);
    }

    /// A storage-owning task of the restarted victim that returns later in
    /// the run fails it.
    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: unexpected exit")]
    fn storage_io_rejects_a_late_exit_of_the_restarted_victim() {
        let (input, crash) = storage_case();
        super::storage_io::seams::plant(super::storage_io::seams::Plant::LateExit);
        storage_run(0, input, crash, super::storage_io::seams::plans()[0]);
    }

    /// A victim that swallows its injected restart failure fails the run.
    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: restart failure swallowed")]
    fn storage_io_rejects_a_swallowed_restart_failure() {
        let (input, crash) = storage_case();
        super::storage_io::seams::plant(super::storage_io::seams::Plant::SwallowRestart);
        storage_run(0, input, crash, super::storage_io::seams::plans()[1]);
    }

    /// A bit flip run of the stack `stack` whose flip draws from the victim's
    /// voter journals, one section of which the seam makes longer than a
    /// page, crashed at the latest lead-in, and the delivery logs of its
    /// honest nodes.
    fn journal_flip_run(stack: usize) -> Vec<(usize, Vec<Height>)> {
        let (input, _) = storage_case();
        let crash = crash(
            crash::MAX_START,
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        super::storage_io::seams::plant(super::storage_io::seams::Plant::FlipJournal);
        storage_run(stack, input, crash, super::storage_io::seams::plans()[2])
    }

    /// A bit flip run of the standard and the coding stack whose flip draws
    /// from the victim's voter journals passes and repeats.
    #[test]
    fn storage_io_journal_flip_runs_pass_and_repeat() {
        for stack in [0, 2] {
            assert_eq!(
                journal_flip_run(stack),
                journal_flip_run(stack),
                "stack={stack}"
            );
        }
    }

    /// The crash of the storage tests whose restart stops after its start:
    /// its slow application leaves deliveries for the restart to replay, under
    /// the default sizes the caller forces.
    fn replaying_crash() -> Crash {
        Crash {
            ack_delay: Duration::from_secs(1),
            ..crash(
                Duration::from_secs(3),
                Duration::ZERO,
                Duration::from_secs(1),
            )
        }
    }

    /// The control of the flip check on the sections the flip did not
    /// change: when the read before a flip in the voter journal holds a record
    /// of such a section that the replay after it lacks, the run fails.
    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: flip diverged")]
    fn storage_io_rejects_a_lost_record_of_an_unflipped_journal_section() {
        super::storage_io::seams::plant(super::storage_io::seams::Plant::FlipLosesUnflippedRecord);
        journal_flip_run(0);
    }

    /// A faulty restart whose victim passes its setup, replays the deliveries
    /// a slow application left unacknowledged, and stops later on a failure
    /// injected into a scan, starts again; a restart on a flipped Marshal blob
    /// whose victim stops inside the window stays down. Both runs pass and
    /// repeat, on the standard and the coding stack.
    #[test]
    fn storage_io_restarts_that_stop_after_their_start_pass_and_repeat() {
        let _sizes = sizes::force(sizes::Sizes::default());
        let run = |stack, plant, plan| {
            super::storage_io::seams::plant(plant);
            if plant == super::storage_io::seams::Plant::StopInWindow {
                super::storage_io::seams::plant(super::storage_io::seams::Plant::FlipMarshal);
            }
            storage_run(stack, smoke_input(vec![0], 3), replaying_crash(), plan)
        };
        let plans = super::storage_io::seams::plans();
        for stack in [0, 2] {
            for (plant, plan) in [
                (super::storage_io::seams::Plant::StopAfterSetup, plans[1]),
                (super::storage_io::seams::Plant::StopInWindow, plans[2]),
            ] {
                assert_eq!(
                    run(stack, plant, plan),
                    run(stack, plant, plan),
                    "stack={stack} {plant:?}"
                );
            }
        }
    }

    /// The faulty restart of [`storage_io_restarts_that_stop_after_their_start_pass_and_repeat`]
    /// on `stack`, whose first incarnation passes its setup and stops, with
    /// [`seams::CrashPlant::RegressedRetry`] planted.
    fn regressed_retry_run(stack: usize) {
        let _sizes = sizes::force(sizes::Sizes::default());
        super::storage_io::seams::plant(super::storage_io::seams::Plant::StopAfterSetup);
        storage_run_planted(
            stack,
            smoke_input(vec![0], 3),
            replaying_crash(),
            super::storage_io::seams::plans()[1],
            Some(seams::CrashPlant::RegressedRetry),
        );
    }

    /// A faulty restart whose first incarnation passes its setup and stops,
    /// and whose second recovers below its durable height with its blocks
    /// intact, fails the recovery check, on the standard and the coding stack.
    #[test]
    #[should_panic(expected = "recovered height 0 is below its durable processed height")]
    fn storage_io_rejects_a_regressed_retry() {
        regressed_retry_run(0);
    }

    #[test]
    #[should_panic(expected = "recovered height 0 is below its durable processed height")]
    fn storage_io_rejects_a_regressed_retry_on_the_coding_stack() {
        regressed_retry_run(2);
    }

    /// A faulty restart whose actor panics after it took one acknowledgement,
    /// while its sink holds the rest of what it delivered, and whose sink takes
    /// those after the actor ended and before the abort, leaves the retry's
    /// ceiling where the actor stopped: the retry may recover one above the
    /// height the actor took, and not two. The actor's gauge left the runtime's
    /// registry before the sink took the rest.
    #[test]
    fn storage_io_retry_ceiling_ignores_acknowledgements_after_the_actor_ends() {
        let _sizes = sizes::force(sizes::Sizes::default());
        super::storage_io::seams::plant(super::storage_io::seams::Plant::HeldAcksAfterActorStop);
        storage_run(
            0,
            smoke_input(vec![0], 3),
            replaying_crash(),
            super::storage_io::seams::plans()[1],
        );
        let released = super::storage_io::seams::take_released();
        let (idx, earlier, since, pending, recorded, bracket) = seams::take_trace()
            .into_iter()
            .find_map(|event| match event {
                seams::Event::Retried {
                    idx,
                    earlier,
                    since,
                    pending,
                    recorded,
                    bracket,
                } => Some((idx, earlier, since, pending, recorded, bracket)),
                _ => None,
            })
            .expect("the faulty restart starts again");
        assert_eq!(
            since.first(),
            Some(&earlier.from),
            "the earlier incarnation delivers the height it recovered"
        );
        assert!(
            released.taken.ends_with(&since),
            "the sink takes every delivery of the earlier incarnation: {released:?} {since:?}"
        );
        assert_eq!(
            released.taken.get(released.stale),
            Some(&earlier.from),
            "after what the crash left, the sink takes the oldest delivery of the restart: \
             {released:?}"
        );
        assert_eq!(
            released.before_end,
            Some(released.stale + 1),
            "the actor ends after the sink took that delivery and before it took the rest: \
             {released:?}"
        );
        assert!(released.panicked, "the actor ends by a panic: {released:?}");
        assert!(
            released.gauge_left,
            "the actor's gauge leaves the registry when it ends"
        );
        assert!(
            since.contains(&earlier.from.next()),
            "the sink takes a delivery above the one the actor took: {since:?}"
        );
        assert!(
            pending < released.held,
            "the taken deliveries leave the sink: {pending} of {}",
            released.held
        );
        assert_eq!(
            recorded,
            Reading::Height(earlier.from),
            "the actor records the one delivery it took"
        );
        bracket.check(idx, earlier.from.next(), "retry");
        let above = earlier.from.next().next();
        let above = std::panic::catch_unwind(|| bracket.check(idx, above, "retry"))
            .expect_err("the ceiling rejects two above the height the actor took");
        let message = above.downcast_ref::<String>().expect("a formatted panic");
        assert!(
            message.contains("is above its highest acknowledged delivery"),
            "{message}"
        );
    }

    /// The window of unacknowledged deliveries in the [`AtCrash::bracket_after`]
    /// tests.
    const BRACKET_WINDOW: NonZeroUsize = NZUsize!(4);

    /// What a crash leaves for the [`AtCrash::bracket_after`] tests: the node
    /// answered `processed` before the cut, its sink was handed `delivered` and
    /// still holds the last `pending` of them.
    fn crashed_with(
        processed: Option<u64>,
        delivered: &[u64],
        pending: usize,
    ) -> AtCrash<SchemeOf<SimplexCertificateMock>, Sha256Digest, Sha256Digest> {
        let delivered: Vec<_> = delivered
            .iter()
            .map(|height| (Height::new(*height), Sha256Digest([0; 32])))
            .collect();
        AtCrash {
            bracket: RecoveryBracket::new(
                processed.map(Height::new),
                &delivered,
                pending,
                BRACKET_WINDOW,
            ),
            max_pending_acks: BRACKET_WINDOW,
            delivered,
            finalizations: Vec::new(),
            start: StartAt::Genesis,
        }
    }

    /// The bracket whose durable floor is `min_durable` and whose ceiling is
    /// `max_acked`.
    fn bracket(min_durable: Option<u64>, max_acked: Option<u64>) -> RecoveryBracket {
        let delivered: [(Height, ()); 0] = [];
        RecoveryBracket::with_ceiling(
            min_durable.map(Height::new),
            &delivered,
            max_acked.map(Height::new),
            BRACKET_WINDOW,
        )
    }

    /// The reading of an actor that set the processed height `value`.
    fn height(value: u64) -> Reading {
        Reading::Height(Height::new(value))
    }

    /// An incarnation that started at index `at` of the delivery log and
    /// recovered height `from`, whose actor recorded `recorded`.
    fn earlier(at: usize, from: u64, recorded: Reading) -> Recovery {
        Recovery {
            restart: Restart {
                at,
                from: Height::new(from),
            },
            bracket: bracket(None, None),
            processed: ProcessedTap::reading(recorded),
        }
    }

    /// The bracket of a delivery log at the start of an incarnation, given as
    /// heights.
    fn bracket_at(
        crashed: &AtCrash<SchemeOf<SimplexCertificateMock>, Sha256Digest, Sha256Digest>,
        earlier: Option<&Recovery>,
        delivered: &[u64],
    ) -> RecoveryBracket {
        let delivered: Vec<_> = delivered
            .iter()
            .map(|height| (Height::new(*height), ()))
            .collect();
        crashed.bracket_after(earlier, &delivered)
    }

    /// The first incarnation after a crash recovers inside the crash's bracket.
    #[test]
    fn bracket_after_keeps_the_crash_bracket_for_the_first_incarnation() {
        let crashed = crashed_with(Some(1), &[0, 1, 2, 3, 4], 1);
        assert_eq!(crashed.bracket, bracket(Some(1), Some(3)));
        assert_eq!(
            bracket_at(&crashed, None, &[0, 1, 2, 3, 4]),
            crashed.bracket
        );
    }

    /// A retry's floor is the height the incarnation before it recovered, also
    /// when that is above the crash's floor.
    #[test]
    fn bracket_after_floors_a_retry_at_the_height_the_earlier_one_recovered() {
        let crashed = crashed_with(Some(1), &[0, 1, 2, 3, 4], 1);
        assert_eq!(
            bracket_at(&crashed, Some(&earlier(5, 4, height(3))), &[0, 1, 2, 3, 4]),
            bracket(Some(3), Some(3))
        );
    }

    /// A retry's ceiling is the processed height the actor of the incarnation
    /// before it recorded: a delivery the sink takes after that actor ended
    /// raises it not.
    #[test]
    fn bracket_after_caps_a_retry_at_the_height_the_earlier_actor_recorded() {
        let crashed = crashed_with(Some(1), &[0, 1, 2, 3, 4], 3);
        assert_eq!(crashed.bracket, bracket(Some(1), Some(1)));
        // The earlier incarnation delivers 2 and the sink takes it after its
        // actor ended.
        assert_eq!(
            bracket_at(
                &crashed,
                Some(&earlier(5, 2, height(1))),
                &[0, 1, 2, 3, 4, 2]
            ),
            bracket(Some(1), Some(1))
        );
        // Its actor took 2 to 4 before it ended.
        assert_eq!(
            bracket_at(
                &crashed,
                Some(&earlier(5, 2, height(4))),
                &[0, 1, 2, 3, 4, 2, 3, 4, 5]
            ),
            bracket(Some(1), Some(4))
        );
    }

    /// A retry's floor rises past the height the incarnation before it
    /// recovered once that incarnation delivered more distinct heights than
    /// the window above it.
    #[test]
    fn bracket_after_raises_a_retry_floor_with_the_earlier_backpressure() {
        let crashed = crashed_with(Some(1), &[0, 1, 2, 3, 4], 3);
        assert_eq!(
            bracket_at(
                &crashed,
                Some(&earlier(5, 2, height(6))),
                &[0, 1, 2, 3, 4, 2, 3, 4, 5, 6, 7, 8]
            ),
            bracket(Some(4), Some(6))
        );
    }

    /// A retry after an incarnation whose actor set no processed height has
    /// no ceiling, also once that incarnation delivered height 0; it has
    /// ceiling 0 once the actor took height 0.
    #[test]
    fn bracket_after_keeps_no_ceiling_while_the_earlier_actor_set_none() {
        let crashed = crashed_with(None, &[], 0);
        assert_eq!(crashed.bracket, bracket(None, None));
        for delivered in [&[][..], &[0]] {
            assert_eq!(
                bracket_at(&crashed, Some(&earlier(0, 0, Reading::Unset)), delivered),
                bracket(None, None)
            );
        }
        assert_eq!(
            bracket_at(&crashed, Some(&earlier(0, 0, height(0))), &[0]),
            bracket(None, Some(0))
        );
    }

    /// An incarnation whose actor registered no processed height fails the
    /// harness: its init returned, and the init registers it.
    #[test]
    #[should_panic(expected = "registered its processed height")]
    fn bracket_after_requires_the_earlier_actor_to_register_its_height() {
        let crashed = crashed_with(Some(1), &[0, 1, 2, 3, 4], 1);
        bracket_at(
            &crashed,
            Some(&earlier(5, 2, Reading::Unregistered)),
            &[0, 1, 2, 3, 4],
        );
    }

    /// A faulty restart whose setup passes and whose only stop is a task
    /// outside the victim that carries a failure delivered to it, while every
    /// storage-owning task keeps running, fails the run.
    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: restart failure swallowed")]
    fn storage_io_rejects_a_carried_panic_as_a_restart_stop() {
        let (input, crash) = storage_case();
        super::storage_io::seams::plant(super::storage_io::seams::Plant::CarriedAfterSetup);
        storage_run(0, input, crash, super::storage_io::seams::plans()[1]);
    }

    /// A panic outside the victim that carries a failure delivered to the
    /// restarted victim does not excuse a later return of a storage-owning
    /// task.
    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: unexpected exit")]
    fn storage_io_rejects_a_late_exit_after_a_carried_panic() {
        let (input, crash) = storage_case();
        super::storage_io::seams::plant(super::storage_io::seams::Plant::CarriedPanic);
        super::storage_io::seams::plant(super::storage_io::seams::Plant::LateExit);
        storage_run(0, input, crash, super::storage_io::seams::plans()[0]);
    }

    /// A storage-owning task of a victim restarted on a flipped Marshal blob
    /// that returns inside the window fails the run.
    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: unexpected exit")]
    fn storage_io_rejects_an_exit_in_the_corrupted_window() {
        let (input, crash) = storage_case();
        super::storage_io::seams::plant(super::storage_io::seams::Plant::FlipMarshal);
        super::storage_io::seams::plant(super::storage_io::seams::Plant::ExitInWindow);
        storage_run(0, input, crash, super::storage_io::seams::plans()[2]);
    }

    /// An I/O error plan whose one failure fails a sync whose handle is
    /// dropped unawaited owes no stop; the run passes and repeats.
    #[test]
    fn storage_io_a_dropped_sync_receipt_owes_no_stop() {
        let run = || {
            let (input, crash) = storage_case();
            super::storage_io::seams::plant(super::storage_io::seams::Plant::DroppedSync);
            storage_run(0, input, crash, super::storage_io::seams::plans()[0])
        };
        assert_eq!(run(), run());
    }

    /// A panic outside the victim during the coding end checks' reads fails a
    /// run with a storage plan.
    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: stray panic")]
    fn storage_io_rejects_a_stray_panic_during_the_coding_end_checks() {
        let (input, crash) = storage_case();
        super::storage_io::seams::plant(super::storage_io::seams::Plant::StrayInEndChecks);
        storage_run(2, input, crash, super::storage_io::seams::plans()[2]);
    }

    /// A panic outside the victim fails a run with a storage plan.
    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: stray panic")]
    fn storage_io_rejects_a_stray_panic() {
        let (input, crash) = storage_case();
        super::storage_io::seams::plant(super::storage_io::seams::Plant::StrayPanic);
        storage_run(0, input, crash, super::storage_io::seams::plans()[1]);
    }

    /// Runs `run`, which must fail with a stray panic of the planted unrelated
    /// assertion.
    fn assert_unrelated_stray(run: impl FnOnce()) {
        let payload =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).expect_err("the run fails");
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert!(
            message.starts_with(super::storage_io::STRAY_PANIC)
                && message.contains(super::storage_io::seams::UNRELATED_ASSERTION),
            "{message}"
        );
    }

    /// A task of the victim that panics on an unrelated assertion once a live
    /// failure reached the victim fails the run: the failure excuses only a
    /// panic that carries its error.
    #[test]
    fn storage_io_rejects_an_unrelated_victim_panic_after_a_live_failure() {
        assert_unrelated_stray(|| {
            let (input, crash) = storage_case();
            super::storage_io::seams::plant(super::storage_io::seams::Plant::UnrelatedAfterFailure);
            storage_run(0, input, crash, super::storage_io::seams::plans()[0]);
        });
    }

    /// A task of a victim restarted on a flipped Marshal blob that panics on
    /// an unrelated assertion inside the window fails the run: the corruption
    /// excuses only a panic that holds a corruption error. The flip lands in a
    /// planted blob of three pages, so the control needs no live blob of two.
    #[test]
    fn storage_io_rejects_an_unrelated_victim_panic_in_the_corrupted_window() {
        assert_unrelated_stray(|| {
            let (input, crash) = storage_case();
            super::storage_io::seams::plant(super::storage_io::seams::Plant::FlipPlanted);
            super::storage_io::seams::plant(super::storage_io::seams::Plant::UnrelatedInWindow);
            storage_run(0, input, crash, super::storage_io::seams::plans()[2]);
        });
    }
}

#[cfg(test)]
#[path = "../../../tests/fetch_poison_acceptance/tests.rs"]
mod fetch_poison_acceptance;
