//! The twins driver: five engines over four identities.
//!
//! The compromised identity runs two full node stacks sharing one signing key,
//! its channels split per view by the selected twins scenario, with the correct
//! application on the primary half and the faulty one on the secondary. The
//! input draws the adversarial prefix: the scenario scripts the first 1 to 16
//! leader terms and a synchronous suffix follows, or it scripts every term and
//! the run has no suffix. Restart schedules belong to the restart driver, which
//! runs a cluster of four correct nodes.
//!
//! A run with a suffix and a handoff other than `Vote` checks post-prefix
//! progress (I16): every correct node must apply its required heights past the
//! script within a window derived from the stack's timers, or the run fails
//! after the end-of-run safety checks. Every other run checks safety only.
//!
//! A run also draws a storage fault plan from its tape (`storage_io`). Its
//! victim is one of the three correct identities, never a half of the
//! compromised one, and the plan takes over one crash and restart of it,
//! drawn from the tape's restart stream and paced as a restart event of the
//! restart driver. The restart comes first, and the post-prefix wait starts
//! when it ends, where the plan's draws end: every correct identity waited
//! for must then also reach the required heights above the highest height
//! any of them had applied by then. A victim the plan left on a
//! flipped blob, down after a failed read-back, or with a failure its code
//! had not received by then is not waited for: beside the compromised
//! identity it leaves two correct identities, below the quorum of three, so
//! the run checks safety only ([`LivenessSkip::StorageFault`]).
//!
//! The driver runs once over the standard marshal and, as a separate target,
//! once over the coding marshal, where blocks reach marshal as erasure-coded
//! shards and the stateful actor is driven through `Marshaled` rather than
//! `Deferred`. Two more targets run the standard and the coding marshal over a
//! database adapter class the input selects. The scenario, the applications,
//! and the invariants are the same.

#[cfg(any(
    feature = "stateful-cert-mock-twins-db",
    feature = "stateful-cert-mock-twins-coding-db"
))]
use super::input::StatefulTwinsDbFuzzInput;
use super::{
    MAX_PREFIX_ROUNDS, NUM_IDENTITIES, RUN_TIMEOUT,
    app::{Block, CorrectApp, FaultSchedule, FaultyApp},
    backend::{Any, Backend},
    input::StatefulTwinsFuzzInput,
    invariants::{self, EngineObservations},
    knobs::{ClusterSettings, NodeSettings, WindowScale},
    liveness::{self, HealMode, LivenessOutcome, LivenessSkip, WaitResult},
    marshal::Marshal,
    network::{
        Scripted, TwinsScript, backfill_forwarder, backfill_router, broadcast_forwarder,
        broadcast_router, certificate_forwarder, certificate_router, resolver_forwarder,
        resolver_router, shared_router, vote_forwarder, vote_router,
    },
    reach,
    run_digest::RecordedRunner as _,
    runner::{self, CorrectEngine, NodeConfig, Outcome, RestartEvent, RunReport},
    stack::{
        self, CERTIFICATION_TIMEOUT, EngineChannels, EngineConfig, FETCH_TIMEOUT, LEADER_TIMEOUT,
        PipelineConfig, SKIP_TIMEOUT, SYNC_CONFIG, TERM_STALL_TIMEOUT, node_elector,
        register_channels, spawn_engine,
    },
    storage_io::{self, StorageFaults, StorageIoPlan},
    tags, yielding_sync,
};
use commonware_consensus::{
    Handoff,
    simplex::marshal::{ancestry::BlockProvider, core::Mailbox as MarshalMailbox},
    types::TermLength,
};
use commonware_macros::select;
use commonware_runtime::{Clock, Supervisor as _, deterministic};
use commonware_utils::FuzzRng;
use futures::future::join_all;
use std::{fmt::Write as _, time::Duration};

/// Label the standard-marshal driver reports under.
#[cfg(feature = "stateful-cert-mock-twins")]
const TARGET: &str = "glue-stateful-twins";

/// Label the coding-marshal driver reports under.
#[cfg(feature = "stateful-cert-mock-twins-coding")]
const CODING_TARGET: &str = "glue-stateful-twins-coding";

/// Label the database-adapter driver reports under.
#[cfg(feature = "stateful-cert-mock-twins-db")]
const DB_TARGET: &str = "glue-stateful-twins-db";

/// Label the coding-marshal database-adapter driver reports under.
#[cfg(feature = "stateful-cert-mock-twins-coding-db")]
const CODING_DB_TARGET: &str = "glue-stateful-twins-coding-db";

/// The engine index of the compromised identity's secondary half.
const SECONDARY_ENGINE: usize = NUM_IDENTITIES as usize;

/// Engines in the cluster: one per identity plus the compromised half.
const NUM_ENGINES: usize = SECONDARY_ENGINE + 1;

/// Prefix of the I16 failure of a run whose correct nodes miss their
/// post-prefix heights.
const NO_POST_PREFIX_PROGRESS: &str = "I16 violated: glue twins: no post-prefix progress";

/// How many post-GST recovery windows the post-prefix window holds: one for
/// the recovery and one for the leader terms of the `f = 1` compromised
/// identity.
const POST_PREFIX_RECOVERIES: u32 = 2;

/// Whether a run with `prefix` and `handoff` checks post-prefix progress
/// (I16). A bounded prefix is followed by a synchronous suffix in which both
/// halves address every identity and the three correct identities form a
/// quorum on loss-free links. Under `Handoff::Vote` an incoming leader's early
/// vote on a parent the compromised identity leaves uncertified can cost the
/// term, so those runs check safety only.
fn twins_liveness_checked(prefix: Option<u8>, handoff: Handoff<()>) -> bool {
    prefix.is_some() && !matches!(handoff, Handoff::Vote(()))
}

/// Why a run with `prefix` and pipeline configuration `pipeline`, whose
/// engines start with `nodes` ([`ClusterSettings::twins_nodes`]), does not
/// check post-prefix progress, or `None` when it does:
/// [`LivenessSkip::SafetyOnlyTarget`] when [`twins_liveness_checked`] says
/// so, or when a node runs `Handoff::Vote`, and otherwise
/// [`LivenessSkip::AggressiveKnobs`] when a node holds an aggressive value.
fn twins_liveness_skip(
    prefix: Option<u8>,
    pipeline: PipelineConfig,
    nodes: &[NodeSettings],
) -> Option<LivenessSkip> {
    if !twins_liveness_checked(prefix, pipeline.handoff)
        || nodes
            .iter()
            .any(|node| matches!(node.handoff, Handoff::Vote(())))
    {
        Some(LivenessSkip::SafetyOnlyTarget)
    } else if !WindowScale::of(nodes).is_liveness_safe() {
        Some(LivenessSkip::AggressiveKnobs)
    } else {
        None
    }
}

/// The longest one scripted round takes when its partition keeps its leader
/// from a quorum: the leader timeout, the certification timeout and a fetch,
/// plus the skip timeout for a single-view term or the term stall timeout for
/// a longer one.
const fn scripted_round_budget(term_length: TermLength) -> Duration {
    let stall = if term_length.get() == 1 {
        SKIP_TIMEOUT
    } else {
        TERM_STALL_TIMEOUT
    };
    stall
        .saturating_add(LEADER_TIMEOUT)
        .saturating_add(CERTIFICATION_TIMEOUT)
        .saturating_add(FETCH_TIMEOUT)
}

/// The window of a checked run whose script has `rounds` rounds (brought into
/// `1..=MAX_PREFIX_ROUNDS`, as [`TwinsScript::select`] does): one
/// [`scripted_round_budget`] per round, then [`POST_PREFIX_RECOVERIES`] times
/// the post-GST recovery window of `required_heights` heights
/// ([`liveness::post_gst_window`]).
fn twins_post_prefix_window(rounds: u8, term_length: TermLength, required_heights: u8) -> Duration {
    let rounds = rounds.clamp(1, MAX_PREFIX_ROUNDS);
    scripted_round_budget(term_length)
        .saturating_mul(u32::from(rounds))
        .saturating_add(
            liveness::post_gst_window(term_length, required_heights)
                .saturating_mul(POST_PREFIX_RECOVERIES),
        )
}

/// libFuzzer entry point over the standard marshal.
#[cfg(feature = "stateful-cert-mock-twins")]
pub fn fuzz_stateful_cert_mock_twins(input: StatefulTwinsFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    let controls = format!(
        "{input:?} {} {} {}",
        input.pipeline(),
        StorageIoPlan::draw(&raw_bytes),
        ClusterSettings::draw(&raw_bytes)
    );
    runner::report_input(&controls, &raw_bytes, || run_stateful_twins(input));
}

/// Run one twins scenario over the standard marshal and return what it
/// measured.
///
/// A run is fully determined by its input bytes.
#[cfg(feature = "stateful-cert-mock-twins")]
pub fn run_stateful_twins(input: StatefulTwinsFuzzInput) -> RunReport {
    execute::<Any, super::marshal::Standard>(TARGET, input)
}

/// libFuzzer entry point over the coding marshal.
#[cfg(feature = "stateful-cert-mock-twins-coding")]
pub fn fuzz_stateful_cert_mock_twins_coding(input: StatefulTwinsFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    let controls = format!(
        "{input:?} {} {} {}",
        input.pipeline(),
        StorageIoPlan::draw(&raw_bytes),
        ClusterSettings::draw(&raw_bytes)
    );
    runner::report_input(&controls, &raw_bytes, || run_stateful_twins_coding(input));
}

/// Run one twins scenario over the coding marshal and return what it
/// measured.
///
/// A run is fully determined by its input bytes.
#[cfg(feature = "stateful-cert-mock-twins-coding")]
pub fn run_stateful_twins_coding(input: StatefulTwinsFuzzInput) -> RunReport {
    execute::<Any, super::marshal::Coding>(CODING_TARGET, input)
}

/// libFuzzer entry point over the standard marshal and an adapter class the
/// input selects.
#[cfg(feature = "stateful-cert-mock-twins-db")]
pub fn fuzz_stateful_cert_mock_twins_db(input: StatefulTwinsDbFuzzInput) {
    let raw_bytes = input.twins.raw_bytes.clone();
    let controls = format!(
        "{input:?} {} {} {}",
        input.pipeline(),
        StorageIoPlan::draw(&raw_bytes),
        ClusterSettings::draw(&raw_bytes)
    );
    runner::report_input(&controls, &raw_bytes, || run_stateful_twins_db(input));
}

/// Run one twins scenario over the standard marshal and the selected
/// database backend, and return what it measured.
///
/// A run is fully determined by its input bytes.
#[cfg(feature = "stateful-cert-mock-twins-db")]
pub fn run_stateful_twins_db(input: StatefulTwinsDbFuzzInput) -> RunReport {
    execute_db::<super::marshal::Standard>(DB_TARGET, input)
}

/// libFuzzer entry point over the coding marshal and an adapter class the
/// input selects.
#[cfg(feature = "stateful-cert-mock-twins-coding-db")]
pub fn fuzz_stateful_cert_mock_twins_coding_db(input: StatefulTwinsDbFuzzInput) {
    let raw_bytes = input.twins.raw_bytes.clone();
    let controls = format!(
        "{input:?} {} {} {}",
        input.pipeline(),
        StorageIoPlan::draw(&raw_bytes),
        ClusterSettings::draw(&raw_bytes)
    );
    runner::report_input(&controls, &raw_bytes, || {
        run_stateful_twins_coding_db(input)
    });
}

/// Run one twins scenario over the coding marshal and the selected database
/// backend, and return what it measured.
///
/// A run is fully determined by its input bytes.
#[cfg(feature = "stateful-cert-mock-twins-coding-db")]
pub fn run_stateful_twins_coding_db(input: StatefulTwinsDbFuzzInput) -> RunReport {
    execute_db::<super::marshal::Coding>(CODING_DB_TARGET, input)
}

/// Run one twins scenario over marshal `M` and the selected database backend.
/// The selection is dispatched statically, as the database-adapter restart
/// driver does.
#[cfg(any(
    feature = "stateful-cert-mock-twins-db",
    feature = "stateful-cert-mock-twins-coding-db"
))]
fn execute_db<M>(target: &'static str, input: StatefulTwinsDbFuzzInput) -> RunReport
where
    M: Marshal,
    MarshalMailbox<super::Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
{
    use super::{
        backend::{Current, ImmutableCompact, ImmutableStandard, KeylessCompact, KeylessStandard},
        input::DatabaseKind,
    };
    let twins = input.twins;
    match input.database {
        DatabaseKind::Any => execute::<Any, M>(target, twins),
        DatabaseKind::Current => execute::<Current, M>(target, twins),
        DatabaseKind::ImmutableStandard => execute::<ImmutableStandard, M>(target, twins),
        DatabaseKind::ImmutableCompact => execute::<ImmutableCompact, M>(target, twins),
        DatabaseKind::KeylessStandard => execute::<KeylessStandard, M>(target, twins),
        DatabaseKind::KeylessCompact => execute::<KeylessCompact, M>(target, twins),
    }
}

/// Run one twins scenario over the five-engine cluster. A run is fully
/// determined by its input bytes.
fn execute<B, M>(target: &'static str, input: StatefulTwinsFuzzInput) -> RunReport
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<super::Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
{
    let pipeline = input.pipeline();
    execute_with_pipeline::<B, M>(target, input, pipeline)
}

/// The post-prefix window of a run with pipeline configuration `pipeline`,
/// engine settings `settings` and the compromised identity `compromised`
/// (`None` without a Twins case), stretched by the window scale of the
/// engines that run, or why the run checks safety only.
fn twins_window(
    input: &StatefulTwinsFuzzInput,
    pipeline: PipelineConfig,
    settings: &ClusterSettings,
    compromised: Option<usize>,
) -> Result<Duration, LivenessSkip> {
    let compromised = compromised.ok_or(LivenessSkip::SkippedRun)?;
    let nodes = settings.twins_nodes(pipeline, input.term_length, compromised);
    match (
        input.prefix,
        twins_liveness_skip(input.prefix, pipeline, &nodes),
    ) {
        (Some(rounds), None) => Ok(
            WindowScale::of(&nodes).scale_window(twins_post_prefix_window(
                rounds,
                input.term_length,
                input.required_heights,
            )),
        ),
        (_, Some(reason)) => Err(reason),
        (None, None) => Err(LivenessSkip::SafetyOnlyTarget),
    }
}

/// Records what a run of `input` over the backend labelled `backend` decides
/// before its runtime starts: its pipeline `pipeline`, the restart `events`
/// its storage fault plan `storage` takes over, and whether it checks
/// post-prefix progress within a window (`window`) or safety only. Nothing
/// prunes.
fn record_modes(
    backend: &'static str,
    input: &StatefulTwinsFuzzInput,
    pipeline: PipelineConfig,
    events: &[RestartEvent],
    storage: StorageIoPlan,
    window: Result<Duration, LivenessSkip>,
) {
    reach::Plan {
        driver: reach::labels::glue::DRIVER_TWINS,
        backend,
        pipeline,
        term_length: input.term_length,
        prune: reach::Prune::Off,
        restarts: events.len(),
        torn: false,
        storage,
        mode: window.map_or_else(HealMode::SafetyOnly, |_| HealMode::Progress),
    }
    .record();
}

/// Records what a run of `input` over the backend labelled `backend` decides
/// before its runtime starts, under the storage fault plan its tape draws, as
/// [`execute_with_pipeline`] records it. Nothing starts.
pub(super) fn record_planned(backend: &'static str, input: &StatefulTwinsFuzzInput) {
    record_planned_with_plan(backend, input, StorageIoPlan::draw(&input.raw_bytes));
}

/// [`record_planned`] under the storage fault plan `plan` in place of the one
/// the tape draws, as [`execute_planned`] runs it.
fn record_planned_with_plan(
    backend: &'static str,
    input: &StatefulTwinsFuzzInput,
    plan: StorageIoPlan,
) {
    let pipeline = input.pipeline();
    let settings = ClusterSettings::draw(&input.raw_bytes);
    let case = TwinsScript::select(
        input.raw_bytes.clone(),
        NUM_IDENTITIES as usize,
        input.prefix,
        input.sustained,
        input.case_selector,
    );
    let window = twins_window(
        input,
        pipeline,
        &settings,
        case.as_ref().map(|(compromised, _)| *compromised),
    );
    // The backend names only the victim's partitions, which decide no label.
    let (faults, events, _scope) = storage_faults::<Any>(
        plan,
        &input.raw_bytes,
        case.as_ref().map(|(compromised, _)| *compromised),
    );
    record_modes(backend, input, pipeline, &events, faults.plan(), window);
}

/// The longest the restart of an armed storage fault plan takes before the
/// post-prefix wait starts: the restart phase of one restart event and what
/// the plan adds to it.
fn planned_restart_bound() -> Duration {
    runner::latest_restart_phase(1) + storage_io::STORAGE_IO_EXTRA
}

/// The runtime deadline of a run with `window`, whose storage fault plan is
/// armed when `planned`: `DEADLINE_MARGIN` past a checked run's window and,
/// with a plan, past the plan's restart before it
/// ([`planned_restart_bound`]), so a named I16 failure comes before the
/// runtime times out, and none for a run that checks safety only, which ends
/// at [`RUN_TIMEOUT`] after the plan's restart.
fn twins_runtime_timeout(
    window: Result<Duration, LivenessSkip>,
    planned: bool,
) -> Option<Duration> {
    let restart = if planned {
        planned_restart_bound()
    } else {
        Duration::ZERO
    };
    window
        .ok()
        .map(|window| restart + window + liveness::DEADLINE_MARGIN)
}

/// The window of a run with `window` once its storage fault plan's restart
/// ended and left `unwatched` out: a run that checks post-prefix progress
/// checks safety only when the plan left its victim out
/// ([`LivenessSkip::StorageFault`]), and every other run keeps its window or
/// its reason.
fn window_after_restart(
    window: Result<Duration, LivenessSkip>,
    unwatched: Option<usize>,
) -> Result<Duration, LivenessSkip> {
    match (window, unwatched) {
        (Ok(_), Some(_)) => Err(LivenessSkip::StorageFault),
        (window, _) => window,
    }
}

/// The storage faults of a run under `plan` whose tape is `tape` and whose
/// compromised identity is `compromised` (`None` without a Twins case), and
/// the restart the plan takes over: the first event of the tape's restart
/// schedule, with its victim among the three correct identities, so no half
/// of the compromised identity restarts. A mild plan, or a run without a
/// case, has no faults and no restart.
fn storage_faults<B: Backend>(
    plan: StorageIoPlan,
    tape: &[u8],
    compromised: Option<usize>,
) -> (StorageFaults, Vec<RestartEvent>, Option<storage_io::Scope>) {
    let Some(compromised) = compromised else {
        return (StorageFaults::none(), Vec::new(), None);
    };
    let correct: Vec<usize> = (0..NUM_IDENTITIES as usize)
        .filter(|identity| *identity != compromised)
        .collect();
    let mut events = runner::tape_schedule(tape, 1);
    let (faults, scope) =
        StorageFaults::arm_among(plan, tape, &mut events, &correct, stack::partitions::<B>);
    if scope.is_none() {
        events.clear();
    }
    (faults, events, scope)
}

fn execute_with_pipeline<B, M>(
    target: &'static str,
    input: StatefulTwinsFuzzInput,
    pipeline: PipelineConfig,
) -> RunReport
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<super::Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
{
    let plan = StorageIoPlan::draw(&input.raw_bytes);
    execute_planned::<B, M>(target, input, pipeline, plan)
}

/// [`execute_with_pipeline`] under the storage fault plan `plan`.
fn execute_planned<B, M>(
    target: &'static str,
    input: StatefulTwinsFuzzInput,
    pipeline: PipelineConfig,
    plan: StorageIoPlan,
) -> RunReport
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<super::Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
{
    let entropy = input.raw_bytes.clone();
    let settings = ClusterSettings::draw(&entropy);
    // Draw the twins script from the tape.
    let case = TwinsScript::select(
        entropy.clone(),
        NUM_IDENTITIES as usize,
        input.prefix,
        input.sustained,
        input.case_selector,
    );
    let window = twins_window(
        &input,
        pipeline,
        &settings,
        case.as_ref().map(|(compromised, _)| *compromised),
    );
    let (faults, events, _scope) = storage_faults::<B>(
        plan,
        &entropy,
        case.as_ref().map(|(compromised, _)| *compromised),
    );
    let planned = !faults.plan().is_mild();
    // With a plan, every storage sync waits its turns, so the plan's crash can
    // land while one is in flight, and a victim stops on a storage failure by
    // panicking in one of its tasks.
    let _suspend = planned.then(|| yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS));
    record_modes(
        reach::backend::<B>(),
        &input,
        pipeline,
        &events,
        faults.plan(),
        window,
    );
    let config = deterministic::Config::new()
        .with_rng(FuzzRng::new(entropy.clone()))
        .with_timeout(twins_runtime_timeout(window, planned))
        .with_catch_panics(planned);
    let _sizes = super::sizes::arm(&entropy);
    deterministic::Runner::new(config).start_recorded(|context| {
        run::<B, M>(
            context, target, input, entropy, case, pipeline, settings, window, faults, events,
        )
    })
}

/// Runs one twins scenario: the compromised identity and the script of
/// `case`, or a skipped run without one. The restart `events` of the storage
/// fault plan of `faults`, if any, come first. A run with a `window` then
/// checks post-prefix progress within it, unless the plan left its victim
/// out; one with a skip reason checks safety only, reports the reason and
/// ends at [`RUN_TIMEOUT`] at the latest.
#[allow(clippy::too_many_arguments)]
async fn run<B, M>(
    mut context: deterministic::Context,
    target: &'static str,
    input: StatefulTwinsFuzzInput,
    entropy: Vec<u8>,
    case: Option<(usize, TwinsScript)>,
    pipeline: PipelineConfig,
    settings: ClusterSettings,
    window: Result<Duration, LivenessSkip>,
    mut faults: StorageFaults,
    events: Vec<RestartEvent>,
) -> RunReport
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<super::Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
{
    let cluster = runner::setup::<B, M>(&mut context).await;
    let participants = cluster.participants.clone();

    let Some((compromised, scenario)) = case else {
        return RunReport::skipped(
            target,
            B::NAME,
            M::NAME,
            pipeline,
            B::READS_BACK,
            Outcome::NoCase,
            LivenessOutcome::Skipped(LivenessSkip::SkippedRun),
        );
    };
    let term_length = input.term_length;
    // Each correct node runs its own settings, and both halves of the
    // compromised identity the run's.
    let nodes = runner::note_settings(settings.twins_nodes(pipeline, term_length, compromised));
    let compromised_node = nodes[compromised];
    let elector =
        |node: &NodeSettings| Scripted::new(node_elector(term_length, node), scenario.clone());

    let observations: Vec<EngineObservations> = (0..NUM_ENGINES)
        .map(|_| EngineObservations::new())
        .collect();

    // Correct identities.
    let mut correct = Vec::with_capacity(participants.len() - 1);
    for (index, node) in observations.iter().enumerate().take(participants.len()) {
        if index == compromised {
            continue;
        }
        correct.push(
            CorrectEngine::<B, M, _>::start(
                &context,
                &cluster,
                index,
                NodeConfig::new(elector(&nodes[index]), None, pipeline, nodes[index]),
                node.clone(),
            )
            .await,
        );
    }

    // The compromised identity. Its channels are split in two, and its two
    // halves run the correct and the faulty application respectively.
    let identity = participants[compromised].clone();
    let scheme = cluster.schemes[compromised].clone();
    let raw = register_channels(&context, &cluster.oracle, &identity).await;
    let node_context = context
        .child("compromised")
        .with_attribute("index", compromised);

    let (vote_primary, vote_secondary) = raw.vote.0.split_with(vote_forwarder::<M>(
        participants.clone(),
        scenario.clone(),
        term_length,
    ));
    let (vote_rx_primary, vote_rx_secondary) = raw.vote.1.split_with(
        node_context.child("vote_split"),
        vote_router::<M>(participants.clone(), scenario.clone(), term_length),
    );
    let (certificate_primary, certificate_secondary) =
        raw.certificate.0.split_with(certificate_forwarder::<M>(
            participants.clone(),
            scenario.clone(),
            term_length,
            scheme.clone(),
        ));
    let (certificate_rx_primary, certificate_rx_secondary) = raw.certificate.1.split_with(
        node_context.child("certificate_split"),
        certificate_router::<M>(
            participants.clone(),
            scenario.clone(),
            term_length,
            scheme.clone(),
        ),
    );
    let (resolver_primary, resolver_secondary) =
        raw.simplex_resolver.0.split_with(resolver_forwarder::<M>(
            participants.clone(),
            scenario.clone(),
            term_length,
            scheme.clone(),
        ));
    let (resolver_rx_primary, resolver_rx_secondary) = raw.simplex_resolver.1.split_with(
        node_context.child("resolver_split"),
        resolver_router::<M>(
            participants.clone(),
            scenario.clone(),
            term_length,
            scheme.clone(),
        ),
    );
    let (backfill_primary, backfill_secondary) = raw.backfill.0.split_with(backfill_forwarder(
        participants.clone(),
        scenario.clone(),
        term_length,
    ));
    let (backfill_rx_primary, backfill_rx_secondary) = raw.backfill.1.split_with(
        node_context.child("backfill_split"),
        backfill_router(participants.clone(), scenario.clone(), term_length),
    );
    let (broadcast_primary, broadcast_secondary) = raw.broadcast.0.split_with(
        broadcast_forwarder::<M>(participants.clone(), scenario.clone(), term_length),
    );
    let (broadcast_rx_primary, broadcast_rx_secondary) = raw.broadcast.1.split_with(
        node_context.child("broadcast_split"),
        broadcast_router::<M>(participants.clone(), scenario.clone(), term_length),
    );
    let (database_rx_primary, database_rx_secondary) = raw
        .database
        .1
        .split_with(node_context.child("database_split"), shared_router());

    // No node discovers or serves a floor in this driver, so the compromised
    // identity's probe channel goes unused rather than split.
    let primary_channels = EngineChannels {
        vote: (vote_primary, vote_rx_primary),
        certificate: (certificate_primary, certificate_rx_primary),
        simplex_resolver: (resolver_primary, resolver_rx_primary),
        backfill: (backfill_primary, backfill_rx_primary),
        broadcast: (broadcast_primary, broadcast_rx_primary),
        database: (raw.database.0.clone(), database_rx_primary),
        probe: None,
    };
    let secondary_channels = EngineChannels {
        vote: (vote_secondary, vote_rx_secondary),
        certificate: (certificate_secondary, certificate_rx_secondary),
        simplex_resolver: (resolver_secondary, resolver_rx_secondary),
        backfill: (backfill_secondary, backfill_rx_secondary),
        broadcast: (broadcast_secondary, broadcast_rx_secondary),
        database: (raw.database.0, database_rx_secondary),
        probe: None,
    };

    drop(spawn_engine::<B, M, _, _, _, _, _, _, _>(
        node_context.child("primary"),
        cluster.oracle.clone(),
        EngineConfig {
            identity: identity.clone(),
            scheme: scheme.clone(),
            elector: elector(&compromised_node),
            genesis: cluster.genesis.clone(),
            partition_prefix: format!("engine-{compromised}-primary"),
            application: CorrectApp::<B, M>::new(
                cluster.genesis.clone(),
                observations[compromised].clone(),
                compromised_node.handoff,
                pipeline.branch_key,
            ),
            observations: observations[compromised].clone(),
            prune: None,
            sync: super::sizes::sync_config(SYNC_CONFIG),
            state_sync: false,
            #[cfg(feature = "stateful-cert-mock-multi-epoch")]
            epochs: None,
            knobs: compromised_node.knobs,
        },
        primary_channels,
    ));

    let mut fault_rng = tags::tagged(&entropy, tags::TWINS_FAULT_TAG);
    let schedule = FaultSchedule::new(&mut fault_rng, input.faults);
    drop(spawn_engine::<B, M, _, _, _, _, _, _, _>(
        node_context.child("secondary"),
        cluster.oracle.clone(),
        EngineConfig {
            identity,
            scheme,
            elector: elector(&compromised_node),
            genesis: cluster.genesis.clone(),
            partition_prefix: format!("engine-{compromised}-secondary"),
            application: FaultyApp::new(
                CorrectApp::<B, M>::new(
                    cluster.genesis.clone(),
                    observations[SECONDARY_ENGINE].clone(),
                    compromised_node.handoff,
                    pipeline.branch_key,
                ),
                schedule,
                compromised_node
                    .knobs
                    .leader_timeout()
                    .saturating_add(compromised_node.knobs.certification_timeout()),
            ),
            observations: observations[SECONDARY_ENGINE].clone(),
            prune: None,
            sync: super::sizes::sync_config(SYNC_CONFIG),
            state_sync: false,
            #[cfg(feature = "stateful-cert-mock-multi-epoch")]
            epochs: None,
            knobs: compromised_node.knobs,
        },
        secondary_channels,
    ));

    // The script prescribes a partition for each of its rounds. A script with
    // a prefix prescribes none afterwards, at which point both halves address
    // every identity; one without starts over. Counting only heights past the
    // script's last round keeps a run from finishing before every scripted
    // round has been traversed.
    let scripted_through = scenario.scripted_through(term_length);
    let required = usize::from(input.required_heights);
    #[cfg(test)]
    let required = tests::unreachable_or(required);
    // The plan's restart runs first. Every node waited for then also reaches
    // `required` heights above the highest one any of them had applied when
    // it ended, so the heights applied before do not end the wait. A victim
    // the restart leaves out is not waited for, and the run then checks
    // safety only.
    let mut window = window;
    let waiters = if events.is_empty() {
        runner::waiters(&context, &correct, required, scripted_through)
    } else {
        runner::note_restarts(format!("{events:?} {}", faults.plan()));
        #[cfg(test)]
        let stall = tests::take_victim_stall();
        #[cfg(test)]
        if stall {
            join_all(runner::waiters(
                &context,
                &correct,
                required,
                scripted_through,
            ))
            .await;
        }
        faults
            .paced_restarts(&context, &cluster, &mut correct, &observations, events)
            .await;
        #[cfg(test)]
        if stall {
            let victim = &participants[usize::from(faults.plan().victim_select)];
            for peer in participants.iter().filter(|peer| *peer != victim) {
                let _ = cluster
                    .oracle
                    .remove_link(victim.clone(), peer.clone())
                    .await;
                let _ = cluster
                    .oracle
                    .remove_link(peer.clone(), victim.clone())
                    .await;
            }
        }
        let unwatched = faults.unwatched();
        window = window_after_restart(window, unwatched);
        let watched: Vec<_> = correct
            .iter()
            .filter(|node| Some(node.engine) != unwatched)
            .collect();
        let baseline = watched
            .iter()
            .map(|node| node.observations.max_applied())
            .max()
            .unwrap_or(0);
        let target = baseline.saturating_add(u64::try_from(required).unwrap_or(u64::MAX));
        runner::spawn_height_waiters(
            &context,
            watched
                .iter()
                .map(|node| (node.engine, &node.observations, Some(target))),
            required,
            scripted_through,
        )
    };
    let wait = match window {
        Ok(window) => {
            let started = context.current();
            let reached = select! {
                _ = context.sleep(window) => false,
                _ = join_all(waiters) => true,
            };
            if reached {
                WaitResult::Completed {
                    outcome: Outcome::Suffix,
                    liveness: LivenessOutcome::Checked {
                        watched: correct.len(),
                        target: u64::from(input.required_heights),
                        elapsed: context
                            .current()
                            .duration_since(started)
                            .unwrap_or(Duration::ZERO),
                        excluded: None,
                    },
                }
            } else {
                let mut nodes = String::new();
                for node in &correct {
                    let _ = write!(
                        nodes,
                        " node{}={{max_applied={}}}",
                        node.engine,
                        node.observations.max_applied()
                    );
                }
                WaitResult::Stalled(format!(
                    "{NO_POST_PREFIX_PROGRESS} within {window:?}: scripted_through={} \
                     required={}{nodes} {pipeline}",
                    scripted_through.get(),
                    input.required_heights,
                ))
            }
        }
        Err(reason) => WaitResult::Completed {
            outcome: select! {
                _ = context.sleep(RUN_TIMEOUT) => Outcome::Timeout,
                _ = join_all(waiters) => Outcome::Suffix,
            },
            liveness: LivenessOutcome::Skipped(reason),
        },
    };

    // Measurement point. Both halves of the compromised identity are excluded.
    // The storage faults are judged first, and the checks after the last
    // await see every stop and panic of the run. A stalled wait fails only
    // after the safety checks, so a stalled run that also breaks a safety
    // invariant fails with that invariant.
    faults.check_end(&context, &mut correct).await;
    invariants::check_no_correct_blocked(&cluster.oracle, &participants, Some(compromised)).await;
    faults.check_settled(&mut correct);
    runner::check_engines_running(&mut correct, Some(&faults));
    if matches!(wait, WaitResult::Stalled(_)) {
        let _ = runner::check_invariants(&correct, &observations, &cluster.genesis, None);
    }
    let (outcome, liveness) = wait.finish();
    runner::measure(
        target,
        pipeline,
        outcome,
        liveness,
        &correct,
        &observations,
        &cluster.genesis,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{
        MAX_REQUIRED_HEIGHTS, MAX_TERM_LENGTH, app::FaultArming, knobs, stack::HANDOFF_DECISIONS,
    };
    use commonware_consensus::types::{TermLength, ViewDelta};
    use commonware_utils::NZU32;
    use std::{cell::Cell, collections::BTreeSet};
    use storage_io::{Ops, RESTART_OPS, StorageIoMode};

    thread_local! {
        /// Makes the post-prefix height count of each later run on this
        /// thread unreachable, as a run whose correct nodes stop applying
        /// heights after the script.
        static UNREACHABLE: Cell<bool> = const { Cell::new(false) };
    }

    thread_local! {
        /// Starts the plan's restart of the next planned run on this thread
        /// once every correct node applied the required heights past the
        /// script, and isolates the victim from every peer when it ends.
        static VICTIM_STALL: Cell<bool> = const { Cell::new(false) };
    }

    /// Whether [`VICTIM_STALL`] is set; it is then spent.
    pub(super) fn take_victim_stall() -> bool {
        VICTIM_STALL.replace(false)
    }

    /// Sets [`VICTIM_STALL`] until dropped.
    #[cfg(feature = "stateful-cert-mock-twins")]
    struct VictimStall;

    #[cfg(feature = "stateful-cert-mock-twins")]
    impl VictimStall {
        fn plant() -> Self {
            VICTIM_STALL.set(true);
            Self
        }
    }

    #[cfg(feature = "stateful-cert-mock-twins")]
    impl Drop for VictimStall {
        fn drop(&mut self) {
            VICTIM_STALL.set(false);
        }
    }

    /// `required`, or a count no run reaches while [`UNREACHABLE`] is set.
    pub(super) fn unreachable_or(required: usize) -> usize {
        if UNREACHABLE.get() {
            usize::MAX
        } else {
            required
        }
    }

    /// Runs `run` with [`UNREACHABLE`] set and returns what it returns, or
    /// the panic it fails with.
    fn without_post_prefix_progress<T>(run: impl FnOnce() -> T) -> std::thread::Result<T> {
        UNREACHABLE.set(true);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
        UNREACHABLE.set(false);
        result
    }

    /// The message of a failed run.
    fn message(payload: Box<dyn std::any::Any + Send>) -> String {
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .expect("a panic carries a string message")
    }

    /// The pipeline of a checked run under `handoff`: no lookahead.
    const fn pipeline(handoff: Handoff<()>) -> PipelineConfig {
        PipelineConfig {
            handoff,
            optimistic_views: ViewDelta::zero(),
            branch_key: true,
        }
    }

    #[test]
    fn liveness_is_checked_with_a_prefix_and_without_a_vote_handoff() {
        for prefix in std::iter::once(None).chain((0..=u8::MAX).map(Some)) {
            for handoff in HANDOFF_DECISIONS {
                assert_eq!(
                    twins_liveness_checked(prefix, handoff),
                    prefix.is_some() && handoff != Handoff::Vote(()),
                    "{prefix:?} {handoff:?}"
                );
            }
        }
    }

    /// The skip reason follows the nodes the engines start with: a node on
    /// `Handoff::Vote` checks safety only before an aggressive value does,
    /// and a run [`twins_liveness_checked`] leaves unchecked stays so.
    #[test]
    fn the_skip_reason_follows_the_running_nodes() {
        use crate::stateful::knobs::{EngineKnobs, GlueKnob, Pick};
        let base = pipeline(Handoff::Wait);
        let safe = NodeSettings {
            knobs: EngineKnobs::DEFAULT,
            optimistic_views: ViewDelta::zero(),
            handoff: Handoff::Wait,
        };
        let aggressive = NodeSettings {
            knobs: EngineKnobs::DEFAULT.with(GlueKnob::LeaderTimeout, Pick::Aggressive(0)),
            ..safe
        };
        let vote = NodeSettings {
            handoff: Handoff::Vote(()),
            ..safe
        };
        let skip = |prefix, base, nodes: &[NodeSettings]| twins_liveness_skip(prefix, base, nodes);
        assert_eq!(skip(PREFIX, base, &[safe; 4]), None);
        assert_eq!(
            skip(PREFIX, base, &[safe, safe, aggressive, safe]),
            Some(LivenessSkip::AggressiveKnobs)
        );
        assert_eq!(
            skip(PREFIX, base, &[safe, vote, safe, safe]),
            Some(LivenessSkip::SafetyOnlyTarget)
        );
        assert_eq!(
            skip(PREFIX, base, &[aggressive, vote, safe, safe]),
            Some(LivenessSkip::SafetyOnlyTarget)
        );
        assert_eq!(
            skip(None, base, &[safe; 4]),
            Some(LivenessSkip::SafetyOnlyTarget)
        );
        assert_eq!(
            skip(PREFIX, pipeline(Handoff::Vote(())), &[aggressive; 4]),
            Some(LivenessSkip::SafetyOnlyTarget)
        );
    }

    /// The compromised identity of a fixed input.
    fn compromised(input: &StatefulTwinsFuzzInput) -> usize {
        TwinsScript::select(
            input.raw_bytes.clone(),
            NUM_IDENTITIES as usize,
            input.prefix,
            input.sustained,
            input.case_selector,
        )
        .expect("a fixed input has a twins case")
        .0
    }

    /// The window holds one round budget per scripted round, 3.25 s for a
    /// single-view term and 4.25 s for a longer one, on top of twice the
    /// post-GST recovery window of the required heights.
    #[test]
    fn post_prefix_window_covers_every_round_and_two_recoveries() {
        let term = |views: u32| TermLength::new(NZU32!(views));
        assert_eq!(
            twins_post_prefix_window(1, term(1), 1),
            Duration::from_millis(28_750)
        );
        assert_eq!(
            twins_post_prefix_window(
                MAX_PREFIX_ROUNDS,
                term(MAX_TERM_LENGTH),
                MAX_REQUIRED_HEIGHTS
            ),
            Duration::from_millis(138_500)
        );
        for views in 1..=MAX_TERM_LENGTH {
            let round = if views == 1 {
                Duration::from_millis(3_250)
            } else {
                Duration::from_millis(4_250)
            };
            for heights in 1..=MAX_REQUIRED_HEIGHTS {
                let window = |rounds| twins_post_prefix_window(rounds, term(views), heights);
                let recoveries = liveness::post_gst_window(term(views), heights) * 2;
                assert_eq!(window(1), round + recoveries, "{views} {heights}");
                for rounds in 2..=MAX_PREFIX_ROUNDS {
                    assert_eq!(window(rounds), window(rounds - 1) + round);
                }
                assert_eq!(window(0), window(1));
                assert_eq!(window(MAX_PREFIX_ROUNDS + 1), window(MAX_PREFIX_ROUNDS));
                assert_eq!(window(u8::MAX), window(MAX_PREFIX_ROUNDS));
                if heights > 1 {
                    assert!(
                        window(1) > twins_post_prefix_window(1, term(views), heights - 1),
                        "{views} {heights}"
                    );
                }
            }
        }
    }

    /// Every deviation the faulty application may take.
    const ALL_FAULTS: FaultArming = FaultArming {
        reject_verification: true,
        abstain_verification: true,
        divergent_proposal: true,
        decline_proposal: true,
    };

    /// The adversarial prefix of a fixed input: the first three rounds.
    const PREFIX: Option<u8> = Some(3);

    /// The compromised identity deviates only at the message layer.
    const NO_FAULTS: FaultArming = FaultArming {
        reject_verification: false,
        abstain_verification: false,
        divergent_proposal: false,
        decline_proposal: false,
    };

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn input(
        case_selector: u16,
        sustained: bool,
        faults: FaultArming,
        required_heights: u8,
        term_length: u32,
        seed: u8,
    ) -> StatefulTwinsFuzzInput {
        StatefulTwinsFuzzInput {
            case_selector,
            sustained,
            prefix: PREFIX,
            faults,
            required_heights,
            term_length: TermLength::new(NZU32!(term_length)),
            raw_bytes: tape(seed),
        }
    }

    /// A plan of `mode` with `ops`, rate 100%, the first correct identity as
    /// its victim and bit 0.
    fn storage_plan(mode: StorageIoMode, ops: Ops) -> StorageIoPlan {
        StorageIoPlan {
            mode,
            ops,
            rate: 100,
            victim_select: 0,
            trigger_step: 0,
            bit: 0,
        }
    }

    /// The plans of every mode that acts.
    fn storage_plans() -> [StorageIoPlan; 3] {
        [
            storage_plan(StorageIoMode::IoError, Ops::ALL),
            storage_plan(StorageIoMode::Bitflip, Ops::NONE),
            storage_plan(StorageIoMode::IoErrorOnRestart, RESTART_OPS),
        ]
    }

    /// The checked run of [`input`] over marshal `M` under `plan`, with a flip
    /// confined to the victim's voter journal and `plant` planted: what it
    /// measured and what the plan did.
    fn planned_run<M>(
        target: &'static str,
        plan: StorageIoPlan,
        plant: Option<storage_io::seams::Plant>,
    ) -> (RunReport, storage_io::seams::Summary)
    where
        M: Marshal,
        MarshalMailbox<crate::stateful::Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _journal = storage_io::seams::flip_journal();
        let _planted = plant.map(storage_io::seams::plant);
        let report = execute_planned::<Any, M>(
            target,
            input(0, false, ALL_FAULTS, 1, 1, 0),
            pipeline(Handoff::Wait),
            plan,
        );
        let summary = storage_io::seams::last().expect("a planned run records what its plan did");
        (report, summary)
    }

    /// The driver's test suite, run once per marshal variant the crate is
    /// built with.
    macro_rules! twins_suite {
        ($name:ident, $run:path, $target:ident, $marshal:ty, $feature:literal) => {
            #[cfg(feature = $feature)]
            mod $name {
                use super::*;
                use commonware_macros::test_group;

                /// Runs one fixed input and asserts the checks were not vacuous.
                fn measured(input: StatefulTwinsFuzzInput) -> RunReport {
                    let _knobs = knobs::force(ClusterSettings::DEFAULT);
                    counted($run(input))
                }

                /// Prints `report` and asserts that it measured something.
                fn counted(report: RunReport) -> RunReport {
                    println!("{report}");
                    assert!(
                        report.measured(),
                        "run measured nothing and must not be counted as passing: {report}"
                    );
                    report
                }

                #[test]
                fn sampled_partitions_hold_invariants() {
                    measured(input(0, false, ALL_FAULTS, 1, 1, 0));
                }

                #[test]
                fn sustained_partitions_hold_invariants() {
                    measured(input(0, true, ALL_FAULTS, 2, 1, 0));
                }

                #[test]
                fn disarmed_adversary_holds_invariants() {
                    measured(input(0, false, NO_FAULTS, 1, 1, 0));
                }

                #[test]
                fn long_terms_hold_invariants() {
                    measured(input(3, true, ALL_FAULTS, 2, 4, 7));
                }

                /// Early handoff (`Stage` and `Vote`) and maximum sampled
                /// optimistic lookahead (`MAX_TERM_LENGTH + LOOKAHEAD_OVERHANG`)
                /// hold invariants under both standard and coding marshal.
                #[test]
                fn early_handoff_and_max_lookahead_smoke() {
                    use crate::stateful::stack::LOOKAHEAD_OVERHANG;
                    use commonware_consensus::{Handoff, types::ViewDelta};

                    let _knobs = knobs::force(ClusterSettings::DEFAULT);
                    let max_lookahead =
                        ViewDelta::new(u64::from(MAX_TERM_LENGTH) + LOOKAHEAD_OVERHANG);
                    for handoff in [Handoff::Stage(()), Handoff::Vote(())] {
                        let pipeline = PipelineConfig {
                            handoff,
                            optimistic_views: max_lookahead,
                            branch_key: true,
                        };
                        let report = execute_with_pipeline::<Any, $marshal>(
                            $target,
                            input(3, true, ALL_FAULTS, 2, MAX_TERM_LENGTH, 7),
                            pipeline,
                        );
                        assert!(report.measured(), "{report}");
                    }
                }

                /// The scenario may script any number of leading rounds, or
                /// every round.
                #[test]
                fn every_length_of_prefix_runs() {
                    for (prefix, sustained, term_length) in [
                        (Some(1), false, 1),
                        (Some(16), false, 1),
                        (Some(9), true, 2),
                        (None, false, 1),
                        (None, true, 2),
                    ] {
                        let report = $run(StatefulTwinsFuzzInput {
                            prefix,
                            ..input(1, sustained, ALL_FAULTS, 1, term_length, 3)
                        });
                        println!("{prefix:?} sustained={sustained}: {report}");
                        assert!(
                            report.counts.correct_nodes > 0,
                            "prefix {prefix:?} observed no correct node: {report}"
                        );
                    }
                }

                /// The target explores a scenario per case selector; every one
                /// of them is a regression case.
                #[test]
                fn selected_cases_hold_invariants() {
                    for case_selector in 0..8u16 {
                        let report = $run(input(
                            case_selector,
                            case_selector % 2 == 1,
                            ALL_FAULTS,
                            u8::try_from(case_selector % u16::from(MAX_REQUIRED_HEIGHTS))
                                .expect("fits")
                                + 1,
                            u32::from(case_selector % MAX_TERM_LENGTH as u16) + 1,
                            u8::try_from(case_selector).expect("fits"),
                        ));
                        println!("case {case_selector}: {report}");
                        assert!(
                            report.counts.correct_nodes > 0,
                            "case {case_selector} observed no correct node: {report}"
                        );
                    }
                }

                /// The twins driver crashes no node without a storage fault
                /// plan.
                #[test]
                fn no_restarts_occur() {
                    let _knobs = knobs::force(ClusterSettings::DEFAULT);
                    let input = input(1, false, ALL_FAULTS, 2, 2, 3);
                    let pipeline = input.pipeline();
                    let report = counted(execute_planned::<Any, $marshal>(
                        $target,
                        input,
                        pipeline,
                        StorageIoPlan::OFF,
                    ));
                    assert_eq!(report.counts.restarts, 0);
                }

                /// I20 on a Twins run: a correct identity's block of the
                /// compromised identity passes, and its block of another
                /// correct identity fails with `I20 violated:`.
                #[test]
                fn only_a_block_of_the_compromised_identity_passes_i20() {
                    use crate::stateful::backend::plant::{self, Reported};
                    let control = || input(0, false, ALL_FAULTS, 1, 1, 0);
                    let compromised = compromised(&control());
                    let correct: Vec<usize> = (0..NUM_IDENTITIES as usize)
                        .filter(|identity| *identity != compromised)
                        .collect();
                    {
                        let _planted = plant::report(Reported::Blocks {
                            blocker: correct[0],
                            blocked: compromised,
                        });
                        measured(control());
                    }
                    let message = {
                        let _planted = plant::report(Reported::Blocks {
                            blocker: correct[0],
                            blocked: correct[1],
                        });
                        runner::failure(|| $run(control()))
                    };
                    assert!(message.starts_with("I20 violated:"), "{message}");
                }

                /// I6: a replayed input fails, or passes, identically.
                #[test]
                fn replay_is_reproducible() {
                    let first = $run(input(2, false, ALL_FAULTS, 2, 3, 11));
                    let second = $run(input(2, false, ALL_FAULTS, 2, 3, 11));
                    assert_eq!(first, second, "replaying an input changed what it measured");
                }

                /// I6 under storage faults: a checked run whose plan fails a
                /// correct identity's storage live or at its restart, or
                /// flips a bit of its voter journal at its crash, repeats
                /// what it measured and what the plan did.
                #[test]
                fn storage_faults_on_a_correct_identity_repeat() {
                    for plan in storage_plans() {
                        let run = || planned_run::<$marshal>($target, plan, None);
                        assert_eq!(run(), run(), "{plan}");
                    }
                }

                /// The decoder records what a run with a case records,
                /// oracle labels aside, with no plan and under a plan of each
                /// mode that acts, whose restart of a correct identity it
                /// records too.
                #[test]
                fn the_decoder_records_what_a_run_records_under_each_storage_plan() {
                    use reach::labels::{fault, glue};
                    let _knobs = knobs::force(ClusterSettings::DEFAULT);
                    for plan in [StorageIoPlan::OFF].into_iter().chain(storage_plans()) {
                        let planned = input(0, false, ALL_FAULTS, 1, 1, 0);
                        let decoded = reach::plan_labels(|| {
                            record_planned_with_plan(reach::backend::<Any>(), &planned, plan)
                        });
                        let executed = reach::plan_labels(|| {
                            let pipeline = planned.pipeline();
                            execute_planned::<Any, $marshal>($target, planned, pipeline, plan);
                        });
                        for label in [fault::STORAGE_IO_ACTIVE, glue::RESTARTS_ACTIVE] {
                            assert_eq!(decoded.contains_key(label), !plan.is_mild(), "{plan}");
                        }
                        assert_eq!(decoded, executed, "{plan}");
                    }
                }

                /// I6 on a run that checks post-prefix progress, under the
                /// `Wait` and the `Stage` handoff: the run passes the check
                /// and repeats what it measured.
                #[test]
                fn a_checked_run_passes_and_repeats() {
                    let _knobs = knobs::force(ClusterSettings::DEFAULT);
                    for handoff in [Handoff::Wait, Handoff::Stage(())] {
                        let run = || {
                            execute_with_pipeline::<Any, $marshal>(
                                $target,
                                input(0, false, ALL_FAULTS, 1, 1, 0),
                                pipeline(handoff),
                            )
                        };
                        let first = run();
                        assert!(
                            matches!(first.liveness, LivenessOutcome::Checked { .. }),
                            "{first}"
                        );
                        assert_eq!(first, run(), "replaying an input changed what it measured");
                    }
                }

                /// A planted-fault control of I16: correct nodes that cannot
                /// reach their post-prefix count fail a checked run, under the
                /// `Wait` and the `Stage` handoff.
                #[test_group("slow")]
                #[test]
                fn a_checked_run_without_post_prefix_progress_fails() {
                    let _knobs = knobs::force(ClusterSettings::DEFAULT);
                    for handoff in [Handoff::Wait, Handoff::Stage(())] {
                        let payload = without_post_prefix_progress(|| {
                            execute_with_pipeline::<Any, $marshal>(
                                $target,
                                input(0, false, ALL_FAULTS, 1, 1, 0),
                                pipeline(handoff),
                            )
                        })
                        .expect_err("a checked run without progress must fail");
                        let message = message(payload);
                        assert!(message.starts_with(NO_POST_PREFIX_PROGRESS), "{message}");
                    }
                }

                /// The safety checks run before a stalled checked run fails:
                /// with a workload fault (I14) planted on the same stalled run,
                /// it fails with I14.
                #[test_group("slow")]
                #[test]
                fn a_stalled_checked_run_fails_safety_first() {
                    use crate::stateful::backend::plant::{self, Workload};
                    let _knobs = knobs::force(ClusterSettings::DEFAULT);
                    let _workload = plant::arm(Workload::DebitOnly(2));
                    let payload = without_post_prefix_progress(|| {
                        execute_with_pipeline::<Any, $marshal>(
                            $target,
                            input(0, false, ALL_FAULTS, 1, 1, 0),
                            pipeline(Handoff::Wait),
                        )
                    })
                    .expect_err("the run must fail I14");
                    let message = message(payload);
                    assert!(message.starts_with("I14 violated:"), "{message}");
                }

                /// A checked run whose per-node settings give a correct node
                /// `Handoff::Vote` checks safety only: without post-prefix
                /// progress it passes and reports
                /// [`LivenessSkip::SafetyOnlyTarget`].
                #[test_group("slow")]
                #[test]
                fn a_vote_given_to_a_correct_node_checks_safety_only() {
                    use crate::stateful::knobs::{
                        EngineKnobs, HANDOFF, HeteroMode, HeteroPlan, Pattern,
                    };
                    let every_node =
                        HeteroPlan::new(HeteroMode::LivenessSafe, HANDOFF, Pattern::AllDistinct, 0);
                    let settings = ClusterSettings::new(EngineKnobs::DEFAULT, every_node);
                    let input = input(0, false, ALL_FAULTS, 1, 2, 0);
                    let compromised = compromised(&input);
                    let nodes = settings.twins_nodes(
                        pipeline(Handoff::Wait),
                        input.term_length,
                        compromised,
                    );
                    assert!(nodes.iter().enumerate().any(|(index, node)| {
                        index != compromised && node.handoff == Handoff::Vote(())
                    }));
                    let _knobs = knobs::force(settings);
                    let report = without_post_prefix_progress(|| {
                        execute_with_pipeline::<Any, $marshal>(
                            $target,
                            input,
                            pipeline(Handoff::Wait),
                        )
                    })
                    .expect("a safety-only run without progress passes");
                    assert_eq!(
                        report.liveness,
                        LivenessOutcome::Skipped(LivenessSkip::SafetyOnlyTarget),
                        "{report}"
                    );
                }

                /// A planted-fault control of I16 under an override no engine
                /// runs: an aggressive outlier plan that gives only the
                /// compromised identity an aggressive timer leaves both its
                /// halves on the run's settings, so the run checks post-prefix
                /// progress: it passes, and without that progress it fails.
                #[test_group("slow")]
                #[test]
                fn an_override_of_the_compromised_identity_keeps_i16() {
                    use crate::stateful::knobs::{
                        EngineKnobs, HeteroMode, HeteroPlan, Pattern, TIMERS,
                    };
                    let input = input(0, false, ALL_FAULTS, 1, 1, 0);
                    let compromised = compromised(&input);
                    let base = pipeline(Handoff::Wait);
                    // The Outlier picks the identity of its salt modulo 4.
                    let plan = HeteroPlan::new(
                        HeteroMode::Aggressive,
                        TIMERS,
                        Pattern::Outlier,
                        compromised as u8,
                    );
                    let settings = ClusterSettings::new(EngineKnobs::DEFAULT, plan);
                    let overridden = settings.node(compromised, base, input.term_length);
                    assert!(
                        !WindowScale::of(&[overridden]).is_liveness_safe(),
                        "{settings}"
                    );
                    let _knobs = knobs::force(settings);
                    let honest =
                        execute_with_pipeline::<Any, $marshal>($target, input.clone(), base);
                    assert!(
                        matches!(honest.liveness, LivenessOutcome::Checked { .. }),
                        "{honest}"
                    );
                    let payload = without_post_prefix_progress(|| {
                        execute_with_pipeline::<Any, $marshal>($target, input, base)
                    })
                    .expect_err("a checked run without progress must fail");
                    let message = message(payload);
                    assert!(message.starts_with(NO_POST_PREFIX_PROGRESS), "{message}");
                }

                /// A checked run whose correct nodes run their own
                /// lookaheads and timers, under the `Wait` and the `Stage`
                /// handoff, passes every safety check and repeats what it
                /// measured (I6). Its liveness outcome is printed, not
                /// asserted.
                #[test]
                fn mixed_node_timers_smoke_and_replay() {
                    use crate::stateful::knobs::{
                        EngineKnobs, HeteroMode, HeteroPlan, LOOKAHEAD, Pattern, TIMERS,
                    };
                    let plan = HeteroPlan::new(
                        HeteroMode::LivenessSafe,
                        LOOKAHEAD | TIMERS,
                        Pattern::AllDistinct,
                        0,
                    );
                    let settings = ClusterSettings::new(EngineKnobs::DEFAULT, plan);
                    let _knobs = knobs::force(settings);
                    for handoff in [Handoff::Wait, Handoff::Stage(())] {
                        let nodes = settings.nodes(pipeline(handoff), TermLength::new(NZU32!(2)));
                        assert!(nodes.iter().all(|node| node.handoff == handoff));
                        let run = || {
                            execute_with_pipeline::<Any, $marshal>(
                                $target,
                                input(0, false, ALL_FAULTS, 1, 2, 0),
                                pipeline(handoff),
                            )
                        };
                        let first = run();
                        println!("{first}");
                        assert_eq!(first, run(), "replaying an input changed what it measured");
                    }
                }

                /// A run whose script has no bound, and a run under the `Vote`
                /// handoff, check safety only: without post-prefix progress
                /// they pass and report the skip.
                #[test_group("slow")]
                #[test]
                fn unchecked_runs_check_safety_only() {
                    let _knobs = knobs::force(ClusterSettings::DEFAULT);
                    let whole = StatefulTwinsFuzzInput {
                        prefix: None,
                        ..input(0, false, ALL_FAULTS, 1, 1, 0)
                    };
                    for (input, handoff) in [
                        (whole, Handoff::Wait),
                        (input(0, false, ALL_FAULTS, 1, 1, 0), Handoff::Vote(())),
                    ] {
                        let report = without_post_prefix_progress(|| {
                            execute_with_pipeline::<Any, $marshal>(
                                $target,
                                input,
                                pipeline(handoff),
                            )
                        })
                        .expect("a safety-only run without progress passes");
                        assert_eq!(
                            report.liveness,
                            LivenessOutcome::Skipped(LivenessSkip::SafetyOnlyTarget),
                            "{report}"
                        );
                    }
                }
            }
        };
    }

    twins_suite!(
        standard,
        run_stateful_twins,
        TARGET,
        crate::stateful::marshal::Standard,
        "stateful-cert-mock-twins"
    );
    twins_suite!(
        coding,
        run_stateful_twins_coding,
        CODING_TARGET,
        crate::stateful::marshal::Coding,
        "stateful-cert-mock-twins-coding"
    );

    /// The window and the runtime deadline stretch with the engines that
    /// run: under the slow liveness-safe settings (200 %) the window of a
    /// checked run doubles and the deadline stays `DEADLINE_MARGIN` past it,
    /// beyond the unscaled window plus the margin; under the defaults both
    /// keep their unscaled values; an armed storage fault plan moves the
    /// deadline by the bound of its restart; without a case the run is
    /// skipped.
    #[test]
    fn the_window_and_deadline_stretch_with_the_running_engines() {
        let input = input(0, false, ALL_FAULTS, 3, 2, 0);
        let base = pipeline(Handoff::Wait);
        let compromised = Some(compromised(&input));
        let unscaled = twins_post_prefix_window(3, input.term_length, input.required_heights);
        assert!(unscaled > liveness::DEADLINE_MARGIN);
        let window = twins_window(&input, base, &ClusterSettings::DEFAULT, compromised);
        assert_eq!(window, Ok(unscaled));
        assert_eq!(
            twins_runtime_timeout(window, false),
            Some(unscaled + liveness::DEADLINE_MARGIN)
        );
        assert_eq!(
            twins_runtime_timeout(window, true),
            Some(planned_restart_bound() + unscaled + liveness::DEADLINE_MARGIN)
        );
        let window = twins_window(&input, base, &ClusterSettings::SLOW, compromised);
        assert_eq!(window, Ok(unscaled * 2));
        let deadline = twins_runtime_timeout(window, false).expect("a checked run has a deadline");
        assert_eq!(deadline, unscaled * 2 + liveness::DEADLINE_MARGIN);
        assert!(unscaled * 2 > unscaled + liveness::DEADLINE_MARGIN);
        assert_eq!(
            twins_window(&input, base, &ClusterSettings::SLOW, None),
            Err(LivenessSkip::SkippedRun)
        );
        for planned in [false, true] {
            assert_eq!(
                twins_runtime_timeout(Err(LivenessSkip::SkippedRun), planned),
                None
            );
        }
    }

    /// The plan's victim is one of the three correct identities of the case,
    /// every one of them for some selector, and the plan names it and takes
    /// over the one restart, which is its; a mild plan, or a run without a
    /// case, has no faults and no restart.
    #[test]
    fn the_plan_takes_over_the_restart_of_a_correct_identity() {
        let tape = tape(0);
        let flip = storage_plan(StorageIoMode::Bitflip, Ops::NONE);
        for compromised in 0..NUM_IDENTITIES as usize {
            let mut victims = BTreeSet::new();
            for victim_select in 0..4 {
                let plan = StorageIoPlan {
                    victim_select,
                    trigger_step: 5,
                    ..flip
                };
                let (faults, events, scope) = storage_faults::<Any>(plan, &tape, Some(compromised));
                assert!(scope.is_some(), "{plan}");
                let victim = faults.plan().victim();
                assert_ne!(victim, compromised, "{plan}");
                assert_eq!(
                    events.iter().map(|event| event.victim).collect::<Vec<_>>(),
                    [victim],
                    "{plan}"
                );
                victims.insert(victim);
            }
            assert_eq!(victims.len(), 3, "{victims:?}");
        }
        for (plan, compromised) in [(StorageIoPlan::OFF, Some(0)), (flip, None)] {
            let (faults, events, scope) = storage_faults::<Any>(plan, &tape, compromised);
            assert!(faults.plan().is_mild(), "{plan}");
            assert!(events.is_empty() && scope.is_none(), "{plan}");
        }
    }

    /// A checked run checks safety only when its plan left the victim out,
    /// and every other run keeps its window or its reason.
    #[test]
    fn a_victim_left_out_makes_a_checked_run_safety_only() {
        let window = Duration::from_secs(30);
        assert_eq!(
            window_after_restart(Ok(window), Some(1)),
            Err(LivenessSkip::StorageFault)
        );
        assert_eq!(window_after_restart(Ok(window), None), Ok(window));
        for unwatched in [None, Some(1)] {
            assert_eq!(
                window_after_restart(Err(LivenessSkip::SafetyOnlyTarget), unwatched),
                Err(LivenessSkip::SafetyOnlyTarget)
            );
        }
    }

    /// The message of the run of [`planned_run`] over the standard marshal
    /// under `plan` with `plant`, which must fail.
    #[cfg(feature = "stateful-cert-mock-twins")]
    fn planned_failure(plan: StorageIoPlan, plant: storage_io::seams::Plant) -> String {
        runner::failure(|| {
            planned_run::<crate::stateful::marshal::Standard>(TARGET, plan, Some(plant))
        })
    }

    /// The control of the post-prefix wait after the plan's restart: on a
    /// run whose restart starts once every correct node applied the required
    /// heights past the script, a victim isolated when its restart ends
    /// applies no height past the ones it applied before, and the run fails
    /// I16.
    #[cfg(feature = "stateful-cert-mock-twins")]
    #[test]
    fn a_victim_without_progress_after_its_restart_fails_the_twins_run() {
        let [live, _, _] = storage_plans();
        let _stall = VictimStall::plant();
        let message = runner::failure(|| {
            planned_run::<crate::stateful::marshal::Standard>(TARGET, live, None)
        });
        assert!(message.starts_with(NO_POST_PREFIX_PROGRESS), "{message}");
    }

    /// The control of the stop check on a Twins run: a live failure that the
    /// victim swallows fails the run.
    #[cfg(feature = "stateful-cert-mock-twins")]
    #[test]
    fn a_swallowed_live_failure_fails_the_twins_run() {
        let [live, _, _] = storage_plans();
        let message = planned_failure(live, storage_io::seams::Plant::SwallowLiveFailure);
        assert!(
            message.starts_with(storage_io::LIVE_FAILURE_SWALLOWED),
            "{message}"
        );
    }

    /// The control of the faulty restart on a Twins run: a failure at the
    /// restart that the victim swallows fails the run.
    #[cfg(feature = "stateful-cert-mock-twins")]
    #[test]
    fn a_swallowed_restart_failure_fails_the_twins_run() {
        let [_, _, restart] = storage_plans();
        let message = planned_failure(restart, storage_io::seams::Plant::SwallowRestartFailure);
        assert!(
            message.starts_with(storage_io::RESTART_FAILURE_SWALLOWED),
            "{message}"
        );
    }

    /// The control of the read-back on a Twins run: a record of the voter
    /// journal's ground truth that returns changed fails the run.
    #[cfg(feature = "stateful-cert-mock-twins")]
    #[test]
    fn a_readback_that_changes_a_record_fails_the_twins_run() {
        let [_, _, restart] = storage_plans();
        let message = planned_failure(restart, storage_io::seams::Plant::ReadbackChangesRecord);
        assert!(
            message.starts_with(storage_io::READBACK_DIVERGED),
            "{message}"
        );
    }

    /// The control of the judged flip on a Twins run: a replay that lacks a
    /// record of a section the flip did not change fails the run.
    #[cfg(feature = "stateful-cert-mock-twins")]
    #[test]
    fn a_lost_record_of_an_unflipped_section_fails_the_twins_run() {
        let [_, flip, _] = storage_plans();
        let message = planned_failure(flip, storage_io::seams::Plant::FlipLosesUnflippedRecord);
        assert!(message.starts_with(storage_io::FLIP_DIVERGED), "{message}");
    }

    /// The control of the panic filter on a Twins run: a panic outside the
    /// victim fails the run.
    #[cfg(feature = "stateful-cert-mock-twins")]
    #[test]
    fn a_stray_panic_fails_the_twins_run() {
        let [live, _, _] = storage_plans();
        let message = planned_failure(live, storage_io::seams::Plant::StrayPanic);
        assert!(message.starts_with(storage_io::STRAY_PANIC), "{message}");
    }

    /// The correct nodes read their applied state back (I14) at every
    /// application, under either marshal. `any` and `current` record the oldest retained
    /// location at every application, so I9 checks each application of a
    /// correct node once: as many read-backs as I9 checks means every
    /// application was read back.
    #[test]
    fn the_applied_state_is_read_back() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let mut reports = Vec::new();
        #[cfg(feature = "stateful-cert-mock-twins")]
        reports.push(run_stateful_twins(input(0, false, ALL_FAULTS, 1, 1, 0)));
        #[cfg(feature = "stateful-cert-mock-twins-coding")]
        reports.push(run_stateful_twins_coding(input(
            0, false, ALL_FAULTS, 1, 1, 0,
        )));
        for report in reports {
            assert!(report.measured(), "{report}");
            let checks = report.counts.fold_checks.expect("any keeps keyed state");
            assert_eq!(checks, report.counts.retention_checks, "{report}");
            assert!(report.counts.fold_keys >= 9 * checks, "{report}");
        }
    }

    /// Every adapter class runs the twins scenario to its end.
    #[cfg(feature = "stateful-cert-mock-twins-db")]
    #[test]
    fn every_adapter_twins_smoke() {
        use crate::stateful::input::DatabaseKind;
        for database in DatabaseKind::ALL {
            run_stateful_twins_db(StatefulTwinsDbFuzzInput {
                database,
                twins: input(0, false, ALL_FAULTS, 2, 2, 5),
            });
        }
    }

    /// Every adapter class runs the twins scenario to its end over the coding
    /// marshal.
    #[cfg(feature = "stateful-cert-mock-twins-coding-db")]
    #[test]
    fn every_adapter_twins_coding_smoke() {
        use crate::stateful::input::DatabaseKind;
        for database in DatabaseKind::ALL {
            run_stateful_twins_coding_db(StatefulTwinsDbFuzzInput {
                database,
                twins: input(0, false, ALL_FAULTS, 2, 2, 5),
            });
        }
    }

    /// P5: the byte tape never reaches `Debug` output; its length may.
    #[test]
    fn debug_elides_the_tape() {
        let mut input = input(0, false, ALL_FAULTS, 1, 1, 0);
        input.raw_bytes = vec![0xAB; 1024];
        let rendered = format!("{input:?}");
        assert!(rendered.contains("raw_bytes_len: 1024"));
        assert!(!rendered.contains("171"));
    }
}
