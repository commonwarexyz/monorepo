//! The committee driver: five to seven validators, one or two of them
//! Byzantine.
//!
//! The input selects a committee ([`Committee`]): five validators with one
//! fault (`N5F1C4`), six with one fault (`N6F1C5`) or seven with two faults
//! (`N7F2C5`). With `n` validators and `f` faults, `n - f` is the quorum of
//! each committee.
//!
//! Identities `0..f` are Byzantine. Each runs the consensus fuzzers'
//! Disrupter (`commonware_consensus_fuzz_core`) over the vote, certificate and
//! Simplex resolver channels of its identity, under the strategy the input
//! selects ([`DisrupterStrategy`]) and the Disrupter plan the tape draws
//! (`disrupter::arm`), and runs no Glue stack. It registers no other channel,
//! so the network drops what the correct nodes send it on the others. It is
//! given no block relay and no publisher, so it builds no block: in the views
//! it leads, the correct nodes receive no block they can verify and nullify
//! the view.
//!
//! Identities `f..n` are correct. Each runs the real stack over the database
//! the input selects, as on the database-adapter restart target, with the
//! engine settings the tape draws for `n - f` correct nodes. Every node runs
//! on a host of its own ([`hosts`]). The correct identities are crashed and
//! restarted on a schedule of zero to three events drawn from the tape, each
//! paced by its victim's progress ([`runner::paced_heights`]) and run one at a
//! time, so at most one correct identity is down at a time; no Byzantine
//! identity restarts. While one is down, the other correct nodes hold no
//! quorum of their own and finalize only with votes a Byzantine identity
//! re-signs.
//!
//! Post-GST liveness (I16) is held over all `n - f` correct identities
//! ([`heal_mode`]) on a run that prunes nothing or restarts nothing and whose
//! engine settings are liveness-safe. The schedule runs to its end before
//! GST, so every restart is complete before it. A pruned run that restarts is
//! safety-only: the quorum needs every correct node, and a restarted one may
//! fall behind the prune floor. The post-GST window adds an allowance per
//! Byzantine-led term ([`liveness::committee_post_gst_window`]).
//!
//! The end-of-run checks cover the correct identities: the chain, state and
//! verdict agreement, retention, startup and fold checks of
//! [`runner::check_invariants`], I17 ([`trace_oracle`]: no Byzantine identity
//! builds a block, so every block a correct node processes is one a correct
//! node built), and I20 with the Byzantine identities free to be blocked.

use super::{
    backend::{
        Any, Backend, Current, ImmutableCompact, ImmutableStandard, KeylessCompact, KeylessStandard,
    },
    framing::{ConfigExtension, ConfigTuple as _, FramedInput, framed_arbitrary},
    hosts::{self, Hosts},
    input::{DatabaseExt, DatabaseKind, MAX_RESTARTS, PruneControls, PruneExt, RunBaseExt},
    invariants::{self, EngineObservations},
    knobs::ClusterSettings,
    liveness::{self, HealMode, HealNetwork, LivenessSkip, Phase, TargetPolicy},
    marshal::Standard,
    run_digest::RecordedRunner as _,
    runner::{self, Cluster, CorrectEngine, NodeConfig, Reportable, RestartEvent, RunReport},
    stack::{
        CHANNEL_CERTIFICATE, CHANNEL_SIMPLEX_RESOLVER, CHANNEL_VOTE, PipelineConfig, TEST_QUOTA,
    },
    tags::{self, RESTART_SCHEDULE_TAG},
    trace_oracle, yielding_sync,
};
use commonware_consensus::{
    simplex::elector::RoundRobin,
    types::{Epoch, TermLength, View},
};
use commonware_consensus_fuzz_core::{
    Configuration, MIN_NUMBER_OF_FAULTS, byzantine, disrupter,
    simplex::SimplexCertificateMock,
    start_disrupter_with_epoch_relay_and_tag,
    strategy::{HeaderMutation, StrategyChoice},
};
use commonware_cryptography::Sha256;
use commonware_runtime::{
    Supervisor as _,
    deterministic::{self, World},
    telemetry::traces::collector::TraceStorage,
};
use commonware_utils::FuzzRng;
use std::{fmt, time::Duration};

/// Label this driver reports under.
const TARGET: &str = "glue-stateful-cluster-n7";

/// A committee the target runs: how many validators, and how many of them
/// are Byzantine. Each has the most faults its size tolerates, so its quorum
/// is exactly its correct identities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Committee {
    /// Five validators, one Byzantine: quorum four.
    N5F1C4,
    /// Six validators, one Byzantine: quorum five.
    N6F1C5,
    /// Seven validators, two Byzantine: quorum five.
    N7F2C5,
}

impl Committee {
    /// Every committee, in the order the committee field selects them.
    pub const ALL: [Self; 3] = [Self::N5F1C4, Self::N6F1C5, Self::N7F2C5];

    /// The consensus fuzzers' configuration of the same name.
    pub const fn configuration(self) -> Configuration {
        match self {
            Self::N5F1C4 => commonware_consensus_fuzz_core::N5F1C4,
            Self::N6F1C5 => commonware_consensus_fuzz_core::N6F1C5,
            Self::N7F2C5 => commonware_consensus_fuzz_core::N7F2C5,
        }
    }

    /// The validators, `n`.
    pub const fn validators(self) -> usize {
        self.configuration().n as usize
    }

    /// The Byzantine identities, `f`: identities `0..f`.
    pub const fn faults(self) -> usize {
        self.configuration().faults as usize
    }

    /// The correct identities, `n - f`: identities `f..n`.
    pub const fn correct(self) -> usize {
        self.configuration().correct as usize
    }

    /// The position of this committee in [`Self::ALL`].
    const fn index(self) -> u8 {
        match self {
            Self::N5F1C4 => 0,
            Self::N6F1C5 => 1,
            Self::N7F2C5 => 2,
        }
    }
}

impl fmt::Display for Committee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// The header mutation of each selector of [`DisrupterStrategy::HeaderScope`].
const HEADER_MUTATIONS: [HeaderMutation; 3] = [
    HeaderMutation::PreviousParent,
    HeaderMutation::LastFinalizedParent,
    HeaderMutation::BeforeLastNotarizedParent,
];

/// The fault-rounds bound of each two-bit selector, in quarters of the
/// rounds it bounds.
const BOUND_QUARTERS: [u64; 4] = [4, 3, 2, 1];

/// The fault-rounds bound of the selector `bound` over `limit` rounds (at
/// least one): `BOUND_QUARTERS[bound]` quarters of `limit`, at least 1.
fn fault_rounds_bound(bound: u8, limit: u64) -> u64 {
    let limit = limit.max(1);
    (limit * BOUND_QUARTERS[usize::from(bound & 0x03)] / 4).clamp(1, limit)
}

/// The fault rounds and their bound for the selectors `bound` and `rounds`
/// over `limit` rounds: the bound is [`fault_rounds_bound`], and the fault
/// rounds step linearly with `rounds` from 1 (`rounds` 0) to the bound
/// (`rounds` 3).
fn fault_rounds(bound: u8, rounds: u8, limit: u64) -> (u64, u64) {
    let fault_rounds_bound = fault_rounds_bound(bound, limit);
    (
        1 + (fault_rounds_bound - 1) * u64::from(rounds & 0x03) / 3,
        fault_rounds_bound,
    )
}

/// The strategy every Byzantine identity's Disrupter follows, one of the
/// consensus fuzzers' [`StrategyChoice`]s over the run's required heights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisrupterStrategy {
    /// [`StrategyChoice::SmallScope`]: faulty in a few views among the
    /// first, with the fault rounds and bound of the two-bit selectors
    /// `bound` and `rounds`.
    SmallScope { bound: u8, rounds: u8 },
    /// [`StrategyChoice::AnyScope`]: faulty in every view.
    AnyScope,
    /// [`StrategyChoice::FutureScope`]: faulty in a few views past the
    /// bound of the selectors `bound` and `rounds`, sending messages for
    /// views ahead of the current one.
    FutureScope { bound: u8, rounds: u8 },
    /// [`StrategyChoice::HeaderScope`]: faulty in every view, re-pointing
    /// the parents of the proposals it observes by the header mutation of
    /// selector `mutation`.
    HeaderScope { mutation: u8 },
}

impl DisrupterStrategy {
    /// The strategy over `required` heights.
    pub fn choice(self, required: u64) -> StrategyChoice {
        match self {
            Self::SmallScope { bound, rounds } => {
                let (fault_rounds, fault_rounds_bound) = fault_rounds(bound, rounds, required);
                StrategyChoice::SmallScope {
                    fault_rounds,
                    fault_rounds_bound,
                }
            }
            Self::AnyScope => StrategyChoice::AnyScope,
            Self::FutureScope { bound, rounds } => {
                let (fault_rounds, fault_rounds_bound) = fault_rounds(bound, rounds, required);
                StrategyChoice::FutureScope {
                    fault_rounds,
                    fault_rounds_bound,
                }
            }
            Self::HeaderScope { mutation } => {
                let fault_rounds_bound = fault_rounds_bound(0, required);
                StrategyChoice::HeaderScope {
                    fault_rounds: MIN_NUMBER_OF_FAULTS.min(fault_rounds_bound),
                    fault_rounds_bound,
                    mutation: HEADER_MUTATIONS[usize::from(mutation) % HEADER_MUTATIONS.len()],
                }
            }
        }
    }
}

// The bit widths of `ClusterExt` hold exactly these ranges.
const _: () = {
    assert!(MAX_RESTARTS == 3);
    assert!(Committee::ALL.len() == 3);
    assert!(HEADER_MUTATIONS.len() == 3);
};

/// The committee, the restart count and the Disrupter strategy of a
/// committee run (2 bytes).
///
/// Byte 0: `restarts` (bits 0..=1, 0 to `MAX_RESTARTS`) and the committee
/// (bits 2..=7, `Committee::ALL[bits % 3]`). Byte 1: the strategy kind (bits
/// 0..=2: 0 to 3 `SmallScope`, 4 `AnyScope`, 5 `FutureScope`, 6 and 7
/// `HeaderScope`), the `bound` selector of a `SmallScope` or `FutureScope`
/// or the `mutation` selector of a `HeaderScope` (bits 3..=4, a mutation of
/// 3 reading as 0), and the `rounds` selector (bits 5..=6). Bit 7 is unused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClusterExt {
    pub(crate) committee: Committee,
    pub(crate) restarts: u8,
    pub(crate) strategy: DisrupterStrategy,
}

impl ConfigExtension for ClusterExt {
    const LEN: usize = 2;
    const FALLBACK_TAG: u8 = 0x3b;

    fn mild_default() -> Self {
        Self::decode(&[0; Self::LEN])
    }

    fn decode(bytes: &[u8]) -> Self {
        let (b0, b1) = (bytes[0], bytes[1]);
        let field = (b1 >> 3) & 0x03;
        let rounds = (b1 >> 5) & 0x03;
        let strategy = match b1 & 0x07 {
            0..=3 => DisrupterStrategy::SmallScope {
                bound: field,
                rounds,
            },
            4 => DisrupterStrategy::AnyScope,
            5 => DisrupterStrategy::FutureScope {
                bound: field,
                rounds,
            },
            _ => DisrupterStrategy::HeaderScope {
                mutation: field % HEADER_MUTATIONS.len() as u8,
            },
        };
        Self {
            committee: Committee::ALL[usize::from(b0 >> 2) % Committee::ALL.len()],
            restarts: b0 & 0x03,
            strategy,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        let (kind, field, rounds) = match self.strategy {
            DisrupterStrategy::SmallScope { bound, rounds } => (0, bound, rounds),
            DisrupterStrategy::AnyScope => (4, 0, 0),
            DisrupterStrategy::FutureScope { bound, rounds } => (5, bound, rounds),
            DisrupterStrategy::HeaderScope { mutation } => (6, mutation, 0),
        };
        out[0] = (self.restarts & 0x03) | (self.committee.index() << 2);
        out[1] = kind | ((field & 0x03) << 3) | ((rounds & 0x03) << 5);
    }
}

/// The extensions of the committee input (6 bytes).
pub(crate) type ClusterN7Layout = (ClusterExt, DatabaseExt, RunBaseExt, PruneExt<true>);

/// One run of the committee target.
#[derive(Clone)]
pub struct StatefulClusterN7FuzzInput {
    /// The validators and how many of them are Byzantine.
    pub committee: Committee,
    /// The database every correct node manages.
    pub database: DatabaseKind,
    /// Heights each correct node must apply before the run ends.
    pub required_heights: u8,
    /// Leader term length.
    pub term_length: TermLength,
    /// Number of scheduled crash/restart events over correct identities, 0
    /// to 3.
    pub restarts: u8,
    /// Periodic pruning, or none.
    pub prune: Option<PruneControls>,
    /// The strategy of every Byzantine identity's Disrupter.
    pub strategy: DisrupterStrategy,
    /// Byte tape seeding the deterministic runtime, the restart schedule,
    /// the engine settings and the Disrupter plan.
    pub raw_bytes: Vec<u8>,
}

impl StatefulClusterN7FuzzInput {
    /// The length of the extensions; the tape starts here.
    pub const PREFIX_LEN: usize = FramedInput::<ClusterN7Layout>::PREFIX_LEN;

    /// Decodes the fuzzer's input `raw` (`ClusterN7Layout`).
    pub fn decode(raw: &[u8]) -> Self {
        let FramedInput {
            extensions: (cluster, database, base, prune),
            tape,
        } = FramedInput::<ClusterN7Layout>::decode(raw);
        Self {
            committee: cluster.committee,
            database: database.database,
            required_heights: base.required_heights,
            term_length: base.term_length,
            restarts: cluster.restarts,
            prune: prune.prune,
            strategy: cluster.strategy,
            raw_bytes: tape,
        }
    }

    /// The bytes that decode to this input when its tape has
    /// `MIN_TAPE_LEN` to `MAX_RAW_BYTES` bytes.
    pub fn encode(&self) -> Vec<u8> {
        FramedInput {
            extensions: self.extensions(),
            tape: self.raw_bytes.clone(),
        }
        .encode()
    }

    fn extensions(&self) -> ClusterN7Layout {
        (
            ClusterExt {
                committee: self.committee,
                restarts: self.restarts,
                strategy: self.strategy,
            },
            DatabaseExt {
                database: self.database,
            },
            RunBaseExt {
                required_heights: self.required_heights,
                term_length: self.term_length,
            },
            PruneExt { prune: self.prune },
        )
    }

    /// Deterministic per-run pipeline configuration, seeded from the
    /// encoded extensions and the tape.
    pub(super) fn pipeline(&self) -> PipelineConfig {
        let mut knobs = [0u8; Self::PREFIX_LEN];
        self.extensions().encode_into(&mut knobs);
        PipelineConfig::draw(&knobs, &self.raw_bytes, self.term_length)
    }
}

impl fmt::Debug for StatefulClusterN7FuzzInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatefulClusterN7FuzzInput")
            .field("committee", &self.committee)
            .field("database", &self.database)
            .field("required_heights", &self.required_heights)
            .field("term_length", &self.term_length)
            .field("restarts", &self.restarts)
            .field("prune", &self.prune)
            .field("strategy", &self.strategy)
            .field("raw_bytes_len", &self.raw_bytes.len())
            .finish()
    }
}

framed_arbitrary!(StatefulClusterN7FuzzInput);

/// What a run of the committee target measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterN7Report {
    /// The committee the run ran.
    pub committee: Committee,
    /// The plan every Disrupter of the run followed.
    pub plan: disrupter::Plan,
    /// The messages of the run's Disrupters the network accepted
    /// ([`byzantine::Counting`]).
    pub byzantine_sends: u64,
    /// What the checks over the correct identities compared.
    pub run: RunReport,
}

impl fmt::Display for ClusterN7Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} committee={} byzantine={} byzantine_sends={} plan={:?}",
            self.run,
            self.committee,
            self.committee.faults(),
            self.byzantine_sends,
            self.plan,
        )
    }
}

impl Reportable for ClusterN7Report {
    fn measured(&self) -> bool {
        self.run.measured()
    }
}

/// libFuzzer entry point.
pub fn fuzz_stateful_cert_mock_cluster_n7(input: StatefulClusterN7FuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    let controls = format!(
        "{input:?} {} {}",
        input.pipeline(),
        ClusterSettings::draw(&raw_bytes)
    );
    runner::report_input(&controls, &raw_bytes, || run_stateful_cluster_n7(input));
}

/// Run one committee input and return what it measured.
///
/// A run is fully determined by its input bytes.
pub fn run_stateful_cluster_n7(input: StatefulClusterN7FuzzInput) -> ClusterN7Report {
    match input.database {
        DatabaseKind::Any => execute::<Any>(input),
        DatabaseKind::Current => execute::<Current>(input),
        DatabaseKind::ImmutableStandard => execute::<ImmutableStandard>(input),
        DatabaseKind::ImmutableCompact => execute::<ImmutableCompact>(input),
        DatabaseKind::KeylessStandard => execute::<KeylessStandard>(input),
        DatabaseKind::KeylessCompact => execute::<KeylessCompact>(input),
    }
}

/// The restart schedule the input draws: `restarts` events over the correct
/// identities `f..n`, through the tape's stream under
/// [`RESTART_SCHEDULE_TAG`].
fn schedule(input: &StatefulClusterN7FuzzInput) -> Vec<RestartEvent> {
    let first = input.committee.faults();
    let mut events = runner::restart_schedule(
        &mut tags::tagged(&input.raw_bytes, RESTART_SCHEDULE_TAG),
        input.restarts,
        input.committee.correct(),
    );
    for event in &mut events {
        event.victim += first;
    }
    events
}

/// The heal mode of a committee run that prunes when `prune_enabled` and
/// restarts `restarts` times, under the engine settings `settings`: a pruned
/// run that restarts is safety-only ([`LivenessSkip::PruneEnabled`]), and
/// [`liveness::apply_settings`] decides every other run.
fn heal_mode(prune_enabled: bool, restarts: usize, settings: &ClusterSettings) -> HealMode {
    let mode = if prune_enabled && restarts > 0 {
        HealMode::SafetyOnly(LivenessSkip::PruneEnabled)
    } else {
        HealMode::Progress
    };
    liveness::apply_settings(mode, settings)
}

/// The run of `input` over backend `B`.
fn execute<B: Backend>(input: StatefulClusterN7FuzzInput) -> ClusterN7Report {
    let committee = input.committee;
    let pipeline = input.pipeline();
    let events = schedule(&input);
    let settings = ClusterSettings::draw(&input.raw_bytes);
    let mode = heal_mode(input.prune.is_some(), events.len(), &settings);
    let window = liveness::phase_window(
        mode,
        settings.committee_window_scale(committee.correct()),
        liveness::committee_post_gst_window(
            input.term_length,
            input.required_heights,
            committee.configuration().correct,
            committee.configuration().faults,
        ),
    );
    let latest_gst = runner::latest_restart_phase(input.restarts);
    let entropy = input.raw_bytes.clone();
    let config = deterministic::Config::new()
        .with_rng(FuzzRng::new(entropy.clone()))
        .with_timeout(Some(liveness::runtime_timeout(latest_gst, window)));
    // Every correct engine may restart, so its syncs wait and a crash can
    // land in one.
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let _sizes = super::sizes::arm(&entropy);
    let _plan = disrupter::arm(&entropy, input.term_length);
    let plan = disrupter::plan();
    // The counts are this thread's and only grow, so the run's sends are the
    // difference.
    let sends_before = byzantine::count(disrupter::ACTOR);
    let run = trace_oracle::run_with_oracle(|trace| {
        deterministic::Runner::new(config).orchestrate_recorded(|world| async move {
            let context = world.host(hosts::SIMULATOR).context();
            run::<B>(
                context, world, input, events, pipeline, settings, mode, window, trace,
            )
            .await
        })
    });
    ClusterN7Report {
        committee,
        plan,
        byzantine_sends: byzantine::count(disrupter::ACTOR).saturating_sub(sends_before),
        run,
    }
}

/// Registers the vote, certificate and Simplex resolver channels of
/// Byzantine `identity` and starts its Disrupter on its host, following
/// `strategy` over `required` heights at epoch zero, the epoch of every
/// correct engine.
async fn start_disrupter(
    hosts: &Hosts,
    cluster: &Cluster<Standard>,
    identity: usize,
    strategy: &StrategyChoice,
    required: u64,
) {
    let context = hosts
        .node(identity)
        .child("disrupter")
        .with_attribute("index", identity);
    let control = cluster
        .oracle
        .control(cluster.participants[identity].clone());
    let register = async |channel| {
        control
            .register(channel, TEST_QUOTA)
            .await
            .expect("channel registration failed")
    };
    let vote = register(CHANNEL_VOTE).await;
    let certificate = register(CHANNEL_CERTIFICATE).await;
    let resolver = register(CHANNEL_SIMPLEX_RESOLVER).await;
    // The task runs until the run ends; dropping its handle does not stop it.
    start_disrupter_with_epoch_relay_and_tag::<SimplexCertificateMock>(
        context,
        cluster.schemes[identity].clone(),
        strategy,
        required,
        Epoch::zero(),
        vote,
        certificate,
        resolver,
        None,
        None,
        0,
    );
}

/// Runs `events` one at a time over the correct engines `correct`, of the
/// identities `first` onward, each paced by its victim's progress as
/// [`runner::paced_restarts`] paces it.
async fn paced_restarts<B: Backend>(
    context: &deterministic::Context,
    cluster: &Cluster<Standard>,
    correct: &mut [CorrectEngine<B, Standard, RoundRobin<Sha256>>],
    observations: &[EngineObservations],
    first: usize,
    events: Vec<RestartEvent>,
) {
    for event in events {
        let victim = &observations[event.victim];
        let target = victim.max_applied() + runner::paced_heights(event.delay);
        runner::wait_for_progress(context, runner::MAX_RESTART_WAIT, || {
            victim.max_applied() >= target
        })
        .await;
        runner::check_engines_running(correct, None);
        runner::restart_observed_with(
            context,
            cluster,
            &mut correct[event.victim - first],
            event.downtime,
        )
        .await;
    }
}

/// The committee run of `input` on the hosts of `world`, the network and the
/// driver on the simulator host that `context` belongs to.
#[allow(clippy::too_many_arguments)]
async fn run<B: Backend>(
    mut context: deterministic::Context,
    world: World,
    input: StatefulClusterN7FuzzInput,
    events: Vec<RestartEvent>,
    pipeline: PipelineConfig,
    settings: ClusterSettings,
    mode: HealMode,
    window: Duration,
    trace: TraceStorage,
) -> RunReport {
    let committee = input.committee;
    let (validators, faults) = (committee.validators(), committee.faults());
    let cluster = runner::setup_sized::<B, Standard>(
        &mut context,
        u32::try_from(validators).expect("a committee fits a u32"),
    )
    .await;
    let nodes = runner::note_committee_settings(
        faults,
        settings.committee_nodes(committee.correct(), pipeline, input.term_length),
    );
    let prune = input.prune.map(PruneControls::config);
    let required = u64::from(input.required_heights);

    // Every identity has observations, so they index by identity; those of
    // the Byzantine identities record nothing.
    let observations: Vec<EngineObservations> =
        (0..validators).map(|_| EngineObservations::new()).collect();
    let hosts = Hosts::start(
        &world,
        cluster.oracle.clone(),
        cluster.participants.clone(),
        &input.raw_bytes,
    );
    let strategy = input.strategy.choice(required);
    for identity in 0..faults {
        start_disrupter(&hosts, &cluster, identity, &strategy, required).await;
    }
    let mut correct = Vec::with_capacity(committee.correct());
    for (position, settings) in nodes.into_iter().enumerate() {
        let identity = faults + position;
        let config = NodeConfig::round_robin(input.term_length, prune, pipeline, settings);
        correct.push(
            CorrectEngine::<B, Standard, _>::start_on(
                &hosts,
                &cluster,
                identity,
                config,
                observations[identity].clone(),
            )
            .await,
        );
    }

    // Phases 0 and 1: the restarts, one at a time, so at most one correct
    // identity is ever down.
    runner::note_restarts(format!("{events:?}"));
    let restarted = liveness::prune_vulnerable(&events);
    paced_restarts(
        &context,
        &cluster,
        &mut correct,
        &observations,
        faults,
        events,
    )
    .await;

    // Phase 2: heal barrier, fresh post-heal baselines, and bounded recovery
    // over every correct identity.
    let watched: Vec<usize> = (faults..validators).collect();
    let mut heal = liveness::end_fault_phase(
        &context,
        HealNetwork {
            oracle: &cluster.oracle,
            participants: &cluster.participants,
            link: &runner::LINK,
        },
        &watched,
        &observations,
        mode,
        TargetPolicy::AdvanceGlobalMax { required },
    )
    .await;
    heal.mark_restarted(&restarted, mode, input.prune.is_some());
    let phase = Phase {
        failure: liveness::NO_PROGRESS_AFTER_GST,
        name: "cluster-n7-post-gst",
        since: heal.at,
        window,
        mode,
    };
    let wait = liveness::wait_post_gst(
        &context,
        &phase,
        &heal,
        &observations,
        usize::from(input.required_heights),
        View::zero(),
        || format!(" {pipeline} committee={committee}"),
    )
    .await;

    // The checks after the last await see every stop, panic, block and event
    // of the run.
    invariants::check_no_correct_blocked_among(&cluster.oracle, &cluster.participants, 0..faults)
        .await;
    runner::check_engines_running(&mut correct, None);
    trace_oracle::check(&trace);
    let counts = runner::check_invariants(&correct, &observations, &cluster.genesis, prune);
    let (outcome, liveness) = wait.finish();
    runner::build_report::<B, Standard>(TARGET, pipeline, outcome, liveness, counts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{
        MAX_IDENTITIES, MAX_REQUIRED_HEIGHTS, MAX_TERM_LENGTH,
        framing::{
            MIN_TAPE_LEN,
            tests::{Framed, boundary_reach_and_locality, extension_round_trips, framed_contract},
        },
        knobs::{EngineKnobs, GlueKnob, HeteroPlan, Pick},
    };
    use commonware_consensus_fuzz_core::bounds;
    use commonware_utils::NZU32;
    use std::collections::BTreeSet;

    impl Framed for StatefulClusterN7FuzzInput {
        const PREFIX: usize = 6;

        fn decode(raw: &[u8]) -> Self {
            Self::decode(raw)
        }

        fn encode_from(&self, _: &[u8]) -> Vec<u8> {
            self.encode()
        }

        fn tape(&self) -> Vec<u8> {
            self.raw_bytes.clone()
        }
    }

    fn term(length: u32) -> TermLength {
        TermLength::new(NZU32!(length))
    }

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn input(committee: Committee, restarts: u8, seed: u8) -> StatefulClusterN7FuzzInput {
        StatefulClusterN7FuzzInput {
            committee,
            database: DatabaseKind::Any,
            required_heights: 2,
            term_length: term(1),
            restarts,
            prune: None,
            strategy: DisrupterStrategy::SmallScope {
                bound: 0,
                rounds: 0,
            },
            raw_bytes: tape(seed),
        }
    }

    /// Every committee is a valid configuration of at most
    /// [`MAX_IDENTITIES`] validators with the most faults its size tolerates,
    /// so its quorum is its correct identities.
    #[test]
    fn every_committee_has_its_size_and_a_quorum_of_its_correct_identities() {
        let sizes: Vec<(usize, usize, usize)> = Committee::ALL
            .iter()
            .map(|committee| {
                (
                    committee.validators(),
                    committee.faults(),
                    committee.correct(),
                )
            })
            .collect();
        assert_eq!(sizes, [(5, 1, 4), (6, 1, 5), (7, 2, 5)]);
        for committee in Committee::ALL {
            let configuration = committee.configuration();
            assert!(configuration.is_valid(), "{committee}");
            assert_eq!(configuration.faults, bounds::max_faults(configuration.n));
            assert_eq!(configuration.correct, bounds::quorum(configuration.n));
            assert!(committee.validators() <= MAX_IDENTITIES as usize);
            assert_eq!(Committee::ALL[usize::from(committee.index())], committee);
        }
    }

    #[test]
    fn the_cluster_extension_round_trips() {
        extension_round_trips::<ClusterExt>();
    }

    /// The two bytes of the extension reach every committee, every restart
    /// count from zero to [`MAX_RESTARTS`], every strategy kind and every
    /// selector of each, and the zero bytes are the mild default: the
    /// smallest committee, no restart and the smallest `SmallScope`.
    #[test]
    fn the_cluster_extension_reaches_every_field() {
        let mut committees = BTreeSet::new();
        let mut restarts = BTreeSet::new();
        let mut strategies = BTreeSet::new();
        for word in 0..=u16::MAX {
            let value = ClusterExt::decode(&word.to_le_bytes());
            committees.insert(value.committee.index());
            restarts.insert(value.restarts);
            strategies.insert(format!("{:?}", value.strategy));
        }
        assert_eq!(committees.len(), Committee::ALL.len());
        assert_eq!(restarts, (0..=MAX_RESTARTS).collect());
        // Sixteen of each scope with fault rounds, one any scope and three
        // header mutations.
        assert_eq!(strategies.len(), 16 + 1 + 16 + 3, "{strategies:?}");
        assert_eq!(
            ClusterExt::mild_default(),
            ClusterExt {
                committee: Committee::N5F1C4,
                restarts: 0,
                strategy: DisrupterStrategy::SmallScope {
                    bound: 0,
                    rounds: 0
                },
            }
        );
    }

    #[test]
    fn the_input_keeps_the_format_contract() {
        assert_eq!(StatefulClusterN7FuzzInput::PREFIX_LEN, 6);
        framed_contract::<StatefulClusterN7FuzzInput>();
        boundary_reach_and_locality::<StatefulClusterN7FuzzInput>(&[0..2, 2..3, 3..4, 4..6]);
    }

    /// The empty input runs the smallest committee over `any`, with no
    /// restart and no pruning, and an empty tape.
    #[test]
    fn the_empty_input_is_the_mildest_run() {
        let input = StatefulClusterN7FuzzInput::decode(&[]);
        assert_eq!(input.committee, Committee::N5F1C4);
        assert_eq!(input.database, DatabaseKind::Any);
        assert_eq!(input.restarts, 0);
        assert_eq!(input.prune, None);
        assert!(input.raw_bytes.is_empty());
        let short = StatefulClusterN7FuzzInput::decode(&[0]);
        assert_eq!(short.raw_bytes.len(), MIN_TAPE_LEN);
    }

    /// A strategy's fault rounds lie in `1..=bound` and its bound in
    /// `1..=required`, for every selector and run length; each kind maps to
    /// its consensus fuzzers' strategy, and a header scope to its mutation.
    #[test]
    fn strategies_stay_within_the_run_length() {
        for required in 1..=u64::from(MAX_REQUIRED_HEIGHTS) {
            for bound in 0..4 {
                for rounds in 0..4 {
                    for strategy in [
                        DisrupterStrategy::SmallScope { bound, rounds },
                        DisrupterStrategy::FutureScope { bound, rounds },
                    ] {
                        let (fault_rounds, fault_rounds_bound) = match strategy.choice(required) {
                            StrategyChoice::SmallScope {
                                fault_rounds,
                                fault_rounds_bound,
                            } => {
                                assert!(matches!(strategy, DisrupterStrategy::SmallScope { .. }));
                                (fault_rounds, fault_rounds_bound)
                            }
                            StrategyChoice::FutureScope {
                                fault_rounds,
                                fault_rounds_bound,
                            } => {
                                assert!(matches!(strategy, DisrupterStrategy::FutureScope { .. }));
                                (fault_rounds, fault_rounds_bound)
                            }
                            other => panic!("{strategy:?} chose {other:?}"),
                        };
                        assert!((1..=required).contains(&fault_rounds_bound));
                        assert!((1..=fault_rounds_bound).contains(&fault_rounds));
                    }
                }
                // The `rounds` selector reaches one fault round and the bound.
                let (fewest, bound_rounds) = fault_rounds(bound, 0, required);
                let (most, _) = fault_rounds(bound, 3, required);
                assert_eq!((fewest, most), (1, bound_rounds));
            }
            assert!(matches!(
                DisrupterStrategy::AnyScope.choice(required),
                StrategyChoice::AnyScope
            ));
            for (selector, expected) in HEADER_MUTATIONS.iter().enumerate() {
                let StrategyChoice::HeaderScope { mutation, .. } =
                    (DisrupterStrategy::HeaderScope {
                        mutation: u8::try_from(selector).unwrap(),
                    })
                    .choice(required)
                else {
                    panic!("a header scope chose another strategy");
                };
                assert_eq!(format!("{mutation:?}"), format!("{expected:?}"));
            }
        }
    }

    /// A schedule has one event per restart, every victim is a correct
    /// identity, and the victims are the schedule over the correct
    /// identities, shifted past the Byzantine ones.
    #[test]
    fn restarts_take_down_only_correct_identities() {
        for committee in Committee::ALL {
            for restarts in 0..=MAX_RESTARTS {
                for seed in 0..16 {
                    let input = input(committee, restarts, seed);
                    let events = schedule(&input);
                    assert_eq!(events.len(), usize::from(restarts));
                    let over_correct = runner::restart_schedule(
                        &mut tags::tagged(&input.raw_bytes, RESTART_SCHEDULE_TAG),
                        restarts,
                        committee.correct(),
                    );
                    for (event, unshifted) in events.iter().zip(&over_correct) {
                        assert!(
                            (committee.faults()..committee.validators()).contains(&event.victim),
                            "{committee} {event:?}"
                        );
                        assert_eq!(event.victim, unshifted.victim + committee.faults());
                        assert_eq!(event.delay, unshifted.delay);
                        assert_eq!(event.downtime, unshifted.downtime);
                    }
                    assert!(
                        liveness::prune_vulnerable(&events)
                            .iter()
                            .all(|victim| *victim >= committee.faults())
                    );
                }
            }
        }
    }

    /// I16 holds on every run but a pruned one that restarts, and on no run
    /// whose engine settings are aggressive.
    #[test]
    fn liveness_is_checked_unless_a_pruned_run_restarts() {
        let safe = ClusterSettings::DEFAULT;
        for restarts in 0..=usize::from(MAX_RESTARTS) {
            assert_eq!(heal_mode(false, restarts, &safe), HealMode::Progress);
            let pruned = heal_mode(true, restarts, &safe);
            if restarts == 0 {
                assert_eq!(pruned, HealMode::Progress);
            } else {
                assert_eq!(pruned, HealMode::SafetyOnly(LivenessSkip::PruneEnabled));
            }
        }
        let aggressive = ClusterSettings::new(
            EngineKnobs::DEFAULT.with(GlueKnob::ALL[0], Pick::Aggressive(0)),
            HeteroPlan::DEFAULT,
        );
        assert!(!aggressive.is_liveness_safe());
        for prune in [false, true] {
            assert_eq!(
                heal_mode(prune, 0, &aggressive),
                HealMode::SafetyOnly(LivenessSkip::AggressiveKnobs)
            );
        }
    }

    /// The committee window is the four-identity window plus one Byzantine
    /// term allowance per Byzantine identity in each leader cycle the
    /// recovery spans, and its largest value at the default settings is
    /// 82.75 s, on the seven-validator committee with multi-view terms and
    /// the most required heights.
    #[test]
    fn the_committee_window_adds_an_allowance_per_byzantine_term() {
        let mut largest = Duration::ZERO;
        for committee in Committee::ALL {
            let (correct, faults) = (
                committee.configuration().correct,
                committee.configuration().faults,
            );
            for length in 1..=MAX_TERM_LENGTH {
                for required in 1..=MAX_REQUIRED_HEIGHTS {
                    let window = liveness::committee_post_gst_window(
                        term(length),
                        required,
                        correct,
                        faults,
                    );
                    let base = liveness::post_gst_window(term(length), required);
                    let cycles = 3 + u32::from(required).div_ceil(correct);
                    assert_eq!(
                        window - base,
                        liveness::byzantine_term_allowance(term(length)) * faults * cycles
                    );
                    largest = largest.max(window);
                }
            }
        }
        assert_eq!(largest, Duration::from_millis(82_750));
        assert_eq!(
            liveness::byzantine_term_allowance(term(1)),
            Duration::from_millis(2_000)
        );
        assert_eq!(
            liveness::byzantine_term_allowance(term(2)),
            Duration::from_millis(4_750)
        );
    }

    /// The per-node plan of a committee run varies the correct nodes it
    /// picks among the run's correct identities, and the four-identity
    /// settings are those of four correct nodes.
    #[test]
    fn committee_settings_cover_every_correct_node() {
        for seed in 0..64u8 {
            let settings = ClusterSettings::draw(&tape(seed));
            let base = input(Committee::N5F1C4, 0, seed).pipeline();
            for length in 1..=MAX_TERM_LENGTH {
                assert_eq!(
                    settings.committee_nodes(4, base, term(length)),
                    settings.nodes(base, term(length)).to_vec()
                );
            }
            assert_eq!(settings.committee_window_scale(4), settings.window_scale());
            for correct in [4, 5] {
                let nodes = settings.committee_nodes(correct, base, term(2));
                assert_eq!(nodes.len(), correct);
                let scale = settings.committee_window_scale(correct);
                assert_eq!(
                    scale.is_liveness_safe(),
                    settings.is_liveness_safe(),
                    "{settings}"
                );
            }
        }
    }

    /// A seven-validator input with two Byzantine identities and one
    /// restart: the I20 control below plants a fault in it, and
    /// [`replay_is_reproducible`] runs it unplanted.
    fn seven_validators() -> StatefulClusterN7FuzzInput {
        input(Committee::N7F2C5, 1, 7)
    }

    /// I20 control: a block of one correct identity by another fails the
    /// run with `I20 violated`.
    #[test]
    fn a_correct_identity_blocked_fails_i20() {
        use crate::stateful::backend::plant::{self, Reported};
        let message = {
            let _planted = plant::report(Reported::Blocks {
                blocker: 2,
                blocked: 3,
            });
            runner::failure(|| run_stateful_cluster_n7(seven_validators()))
        };
        assert!(message.starts_with("I20 violated"), "{message}");
    }

    /// The I20 control's input, unplanted, passes and measures the same
    /// when replayed.
    #[test]
    fn replay_is_reproducible() {
        let replay = || run_stateful_cluster_n7(seven_validators());
        assert_eq!(replay(), replay());
    }

    /// The empty input decodes to a run that completes without a panic.
    #[test]
    fn the_empty_input_runs() {
        run_stateful_cluster_n7(StatefulClusterN7FuzzInput::decode(&[]));
    }

    /// I16 control over the correct identities: an unpruned seven-validator
    /// run under the default settings that requires the most heights passes
    /// unplanted, so its post-GST target lies heights above any block a node
    /// holds at GST, and fails with `I16 violated:` once its last correct
    /// identity is isolated at GST. With a workload fault (I14) planted on
    /// the same stalled run, the safety checks run first and it fails with
    /// `I14 violated:`.
    #[test]
    fn a_correct_identity_isolated_at_gst_fails_i16_after_the_safety_checks() {
        use crate::stateful::backend::plant::{self, Reported, Workload};
        let _knobs = crate::stateful::knobs::force(ClusterSettings::DEFAULT);
        let control = || StatefulClusterN7FuzzInput {
            required_heights: MAX_REQUIRED_HEIGHTS,
            ..seven_validators()
        };
        run_stateful_cluster_n7(control());

        let last = Committee::N7F2C5.validators() - 1;
        let stalled = || {
            let _planted = plant::report(Reported::StallAfterGst(last));
            runner::failure(|| run_stateful_cluster_n7(control()))
        };
        let message = stalled();
        assert!(message.starts_with("I16 violated:"), "{message}");

        let safety_first = {
            let _workload = plant::arm(Workload::DebitOnly(2));
            stalled()
        };
        assert!(safety_first.starts_with("I14 violated:"), "{safety_first}");
    }
}
