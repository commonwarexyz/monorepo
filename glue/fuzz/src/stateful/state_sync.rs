//! The state-sync driver: a late joiner over the cluster of correct nodes.
//!
//! Three correct identities start at genesis; the fourth starts once they have
//! finalized a tape-selected number of heights or the lead-in cap expires, and
//! requests peer state sync. Its probe collects a finalized floor from the
//! running nodes,
//! its database set syncs from their resolvers through the real p2p sync
//! source, and the stateful actor hands the synced set over to marshal-driven
//! processing. The restart schedule may crash any node, the joiner included,
//! so a sync can be interrupted and resumed from its persisted floor, and a
//! joiner restarted after completing its sync must recover through marshal
//! rather than sync again.
//!
//! The chain, database-state, and verdict invariants apply as in the restart
//! driver: a joiner that hands off wrong state shows up as a database-state
//! disagreement at the first height it applies. I10 holds the joiner to a
//! single sync with a durable, monotone completion. Pruning on the serving
//! nodes is fuzz-controlled, so the joiner may find the operations its
//! targets need already pruned, and a sync that then stalls is a healthy
//! timeout. Post-GST liveness (I16) follows [`liveness::classify_prune_mode`]
//! with the joiner and the victims of the restart schedule, drawn before the
//! runtime starts, as the identities that can fall behind the prune floor:
//! - unpruned runs assert it over the three serving nodes, and over the
//!   joiner when its sync finished before GST. A joiner still syncing at GST
//!   is waited for but judged only by the safety invariants: the target
//!   bounds neither its block rate nor how long a serving node takes to serve
//!   a fetch, so no sync settings guarantee the joiner catches up;
//! - pruned runs whose restarts take down no serving node assert it over the
//!   three serving nodes, which never crash and hold a quorum, and wait for
//!   the joiner without watching it;
//! - pruned runs that restart a serving node are safety-only, and wait for
//!   the joiner and every restarted node to apply one height past its
//!   baseline at GST, at most [`liveness::SAFETY_TAIL_WINDOW`].

use super::{
    JOINER_CRASH_STEP, NUM_IDENTITIES,
    backend::Any,
    input::{PruneControls, StatefulStateSyncFuzzInput},
    invariants::{self, EngineObservations},
    knobs::{ClusterSettings, NodeSettings},
    liveness::{self, HealMode, HealNetwork, LivenessSkip, Phase, TargetPolicy, Watch},
    marshal::Standard,
    runner::{self, CorrectEngine, NodeConfig, RestartEvent, RunReport},
    stack::{PipelineConfig, SYNC_CONFIG},
    tags, trace_oracle, yielding_sync,
};
use commonware_consensus::{
    simplex::elector::RoundRobin,
    types::{TermLength, View},
};
use commonware_cryptography::Sha256;
use commonware_glue::stateful::{PruneConfig, db::SyncEngineConfig};
use commonware_macros::select;
use commonware_runtime::{
    Clock, Metrics as _, Runner as _, deterministic, telemetry::traces::collector::TraceStorage,
};
use commonware_utils::FuzzRng;
use rand::RngExt as _;
use std::{collections::BTreeSet, num::NonZeroU64, time::Duration};

/// Label this driver reports under.
const TARGET: &str = "glue-stateful-state-sync";

/// The engine index of the late joiner.
const JOINER: usize = NUM_IDENTITIES as usize - 1;

/// libFuzzer entry point.
pub fn fuzz_stateful_cert_mock_state_sync(input: StatefulStateSyncFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    let controls = format!(
        "{input:?} {} {}",
        input.pipeline(),
        ClusterSettings::draw(&raw_bytes)
    );
    runner::report_input(&controls, &raw_bytes, || run_stateful_state_sync(input));
}

/// Run one late-joiner schedule and return what it measured.
///
/// A run is fully determined by its input bytes.
pub fn run_stateful_state_sync(input: StatefulStateSyncFuzzInput) -> RunReport {
    let pipeline = input.pipeline();
    execute_with_pipeline(input, pipeline)
}

/// [`run_stateful_state_sync`] under `pipeline` in place of the one the input
/// draws.
fn execute_with_pipeline(input: StatefulStateSyncFuzzInput, pipeline: PipelineConfig) -> RunReport {
    // The joiner crash draws its downtime from the restart stream before the
    // schedule draws its events.
    let mut restart_rng = tags::tagged(&input.raw_bytes, tags::RESTART_SCHEDULE_TAG);
    let joiner = input
        .joiner_crash
        .map(|steps| (steps, runner::draw_downtime(restart_rng.random())));
    let events =
        runner::restart_schedule(&mut restart_rng, input.restarts, NUM_IDENTITIES as usize);
    execute_with_schedule(input, pipeline, joiner, events)
}

/// [`execute_with_pipeline`] with the joiner crash `joiner` (its steps and
/// downtime) and the restart schedule `events` in place of the ones the input
/// draws.
fn execute_with_schedule(
    input: StatefulStateSyncFuzzInput,
    pipeline: PipelineConfig,
    joiner: Option<(u8, Duration)>,
    events: Vec<RestartEvent>,
) -> RunReport {
    let mut restarted = liveness::prune_vulnerable(&events);
    restarted.insert(JOINER);
    let settings = ClusterSettings::draw(&input.raw_bytes);
    let mode = liveness::apply_settings(
        liveness::classify_prune_mode(false, false, input.prune.is_some(), restarted.len()),
        &settings,
    );
    let window = liveness::phase_window(
        mode,
        settings.window_scale(),
        liveness::state_sync_post_gst_window(input.term_length, input.required_heights),
    );
    let latest_gst = liveness::LEAD_IN_TIMEOUT
        + JOINER_STAGE_FALLBACK
        + runner::MAX_RESTART_DOWNTIME
        + runner::MAX_RESTART_WAIT
        + runner::latest_restart_phase(
            u8::try_from(events.len()).expect("a schedule has at most MAX_RESTARTS events"),
        )
        + liveness::STATE_SYNC_PHASE_MARGIN;
    let entropy = input.raw_bytes.clone();
    let config = deterministic::Config::new()
        .with_rng(FuzzRng::new(entropy.clone()))
        .with_timeout(Some(liveness::runtime_timeout(latest_gst, window)));
    // Restarts may interrupt the joiner, so every sync waits and a crash can
    // land in one.
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let _sizes = super::sizes::arm(&entropy);
    let schedule = Schedule {
        joiner,
        events,
        restarted,
    };
    trace_oracle::run_with_oracle(|trace| {
        deterministic::Runner::new(config).start(|context| {
            run(
                context, input, schedule, pipeline, settings, mode, window, trace,
            )
        })
    })
}

/// The joiner crash and the restart schedule of a run, and the identities
/// they take down, the joiner included.
struct Schedule {
    joiner: Option<(u8, Duration)>,
    events: Vec<RestartEvent>,
    restarted: BTreeSet<usize>,
}

/// Every node's configuration, the serving nodes' and at [`JOINER`] the
/// joiner's, each with its own `settings`. All sync with batches of
/// `sync_batch`, unless the run's size plan takes a small fetch batch or
/// applies one operation at a time; only the joiner requests peer state sync.
fn node_configs(
    term_length: TermLength,
    prune: Option<PruneConfig>,
    pipeline: PipelineConfig,
    sync_batch: NonZeroU64,
    settings: [NodeSettings; NUM_IDENTITIES as usize],
) -> Vec<NodeConfig<RoundRobin<Sha256>>> {
    let sync = super::sizes::sync_config(SyncEngineConfig {
        fetch_batch_size: sync_batch,
        apply_batch_size: sync_batch,
        ..SYNC_CONFIG
    });
    settings
        .into_iter()
        .enumerate()
        .map(|(index, settings)| NodeConfig {
            sync,
            state_sync: index == JOINER,
            ..NodeConfig::round_robin(term_length, prune, pipeline, settings)
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn run(
    mut context: deterministic::Context,
    input: StatefulStateSyncFuzzInput,
    schedule: Schedule,
    pipeline: PipelineConfig,
    settings: ClusterSettings,
    mode: HealMode,
    window: Duration,
    trace: TraceStorage,
) -> RunReport {
    let cluster = runner::setup::<Any, Standard>(&mut context).await;
    let prune = input.prune.map(PruneControls::config);
    let configs = node_configs(
        input.term_length,
        prune,
        pipeline,
        input.sync_batch,
        runner::note_settings(settings.nodes(pipeline, input.term_length)),
    );

    let observations: Vec<EngineObservations> = (0..NUM_IDENTITIES as usize)
        .map(|_| EngineObservations::new())
        .collect();

    // The serving nodes start at genesis.
    let mut correct = Vec::with_capacity(observations.len());
    for (index, node) in observations.iter().enumerate().take(JOINER) {
        correct.push(
            CorrectEngine::<Any, Standard, _>::start(
                &context,
                &cluster,
                index,
                configs[index].clone(),
                node.clone(),
            )
            .await,
        );
    }

    // Phase 0 (Lead-in): serving nodes advance to `join_after` (bounded by
    // `LEAD_IN_TIMEOUT`).
    let mut ahead = runner::waiters(
        &context,
        &correct[..1],
        usize::from(input.join_after),
        View::zero(),
    );
    let mut lead_in = ahead.remove(0);
    let reached_lead_in = select! {
        res = &mut lead_in => {
            res.expect("waiter must not be aborted");
            true
        },
        _ = context.sleep(liveness::LEAD_IN_TIMEOUT) => false,
    };
    if !reached_lead_in {
        lead_in.abort();
    }

    // Phase 1 (Fault phase): start the late joiner, run any joiner crash, and
    // run the general restart schedule over every node.
    correct.push(
        CorrectEngine::<Any, Standard, _>::start(
            &context,
            &cluster,
            JOINER,
            configs[JOINER].clone(),
            observations[JOINER].clone(),
        )
        .await,
    );
    let Schedule {
        joiner,
        events,
        restarted,
    } = schedule;
    runner::note_restarts(format!("joiner crash {joiner:?}, events {events:?}"));
    if let Some((steps, downtime)) = joiner {
        joiner_crash(
            &context,
            &observations[JOINER],
            steps,
            usize::from(input.required_heights),
        )
        .await;
        runner::restart_observed_with(&context, &cluster, &mut correct[JOINER], downtime).await;
    }
    runner::paced_restarts(&context, &cluster, &mut correct, &observations, events).await;

    // Phase 2: heal barrier, fresh post-heal baselines, and bounded recovery.
    // The joiner counts only heights it applied itself, above its sync.
    let watched: Vec<usize> = correct.iter().map(|node| node.engine).collect();
    // The joiner's sync state is read at GST, the instant `end_fault_phase`
    // records before its drain. A pruned run waits for the joiner without
    // watching it, whatever its sync state.
    let gst = context.current();
    let prune_enabled = input.prune.is_some();
    let judge_sync = mode == HealMode::Progress && !prune_enabled;
    let synced_at_gst =
        judge_sync && joiner_synced(observations[JOINER].start_syncs(), &context.encode());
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
        TargetPolicy::AdvanceGlobalMax {
            required: u64::from(input.required_heights),
        },
    )
    .await;
    assert_eq!(heal.at, gst, "the joiner's sync state is read at GST");
    heal.mark_restarted(&restarted, mode, prune_enabled);
    if judge_sync {
        for watch in heal.watches.iter_mut().filter(|watch| watch.node == JOINER) {
            *watch = joiner_watch(*watch, synced_at_gst);
        }
    }
    let phase = Phase {
        failure: liveness::NO_PROGRESS_AFTER_GST,
        name: "state-sync-post-gst",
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
        || format!(" {pipeline}"),
    )
    .await;

    trace_oracle::check(&trace);
    invariants::check_no_correct_blocked(&cluster.oracle, &cluster.participants, None).await;
    let counts = runner::check_invariants(&correct, &observations, &cluster.genesis, prune);
    let (outcome, liveness) = wait.finish();
    runner::build_report::<Any, Standard>(TARGET, pipeline, outcome, liveness, counts)
}

/// How Phase 2 holds the joiner's `watch`: watched as any other node when its
/// current start had finished startup state sync or recovery at GST, and
/// otherwise waited for but not watched.
fn joiner_watch(watch: Watch, synced: bool) -> Watch {
    Watch {
        unwatched: (!synced).then_some(LivenessSkip::SyncInProgress),
        ..watch
    }
}

/// Whether the joiner's sync has finished, given whether its current start
/// chose peer state sync (`None` while a restart has not recorded its new
/// start) and `metrics`, an encoding of the run's metrics: a start that did
/// not choose it follows a completed sync, and one that did has finished once
/// its `sync_done` gauge reports it.
fn joiner_synced(start_syncs: Option<bool>, metrics: &str) -> bool {
    match start_syncs {
        Some(false) => true,
        Some(true) => joiner_sync_done(metrics),
        None => false,
    }
}

/// The stateful actor's gauge of whether its start has finished startup state
/// sync or recovery, under the correct engines' metric prefix. A syncing
/// start sets it to 1 only after it persists its completed sync, and an
/// aborted engine's metrics leave the registry.
const SYNC_DONE: &str = "correct_stateful_sync_done";

/// Whether `metrics`, an encoding of the run's metrics, reports the joiner's
/// `sync_done` gauge at 1. A joiner that has not registered it, or whose
/// metrics left with its aborted engine, does not.
fn joiner_sync_done(metrics: &str) -> bool {
    let index = format!("index=\"{JOINER}\"");
    metrics.lines().any(|line| {
        let Some((series, value)) = line.trim().rsplit_once(' ') else {
            return false;
        };
        series
            .strip_prefix(SYNC_DONE)
            .and_then(|rest| rest.strip_prefix('{'))
            .and_then(|rest| rest.strip_suffix('}'))
            .is_some_and(|labels| value == "1" && labels.split(',').any(|label| label == index))
    })
}

/// The stage of the joiner's lifecycle its crash meets, from its input's
/// `joiner_crash` steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinerStage {
    /// During its sync: this long after it starts.
    Syncing(Duration),
    /// At its handoff: its first applied height.
    HandedOff,
    /// After it has applied this many heights, at most one fewer than it
    /// must apply in the run, so the crash comes before the run's goal.
    Applied(usize),
}

/// Steps below this crash the joiner during its sync.
const HANDOFF_STEPS: u8 = 14;

/// Steps from this on crash the joiner after heights it applied past its
/// handoff.
const APPLIED_STEPS: u8 = 28;

/// Steps of the [`JoinerStage::Applied`] range per extra height.
const STEPS_PER_APPLIED_HEIGHT: u8 = 4;

/// The longest the joiner's crash waits for its handoff or its heights: a
/// joiner that has not reached them by then crashes where it is.
const JOINER_STAGE_FALLBACK: Duration = Duration::from_secs(3);

impl JoinerStage {
    /// The stage of `steps`: the first [`HANDOFF_STEPS`] crash during the sync,
    /// `steps` [`JOINER_CRASH_STEP`]s after the joiner starts; up to
    /// [`APPLIED_STEPS`] at the handoff; and the rest after two to five
    /// applied heights.
    fn of(steps: u8) -> Self {
        if steps < HANDOFF_STEPS {
            Self::Syncing(JOINER_CRASH_STEP * u32::from(steps))
        } else if steps < APPLIED_STEPS {
            Self::HandedOff
        } else {
            Self::Applied(2 + usize::from((steps - APPLIED_STEPS) / STEPS_PER_APPLIED_HEIGHT))
        }
    }
}

/// Waits until the joiner, which must apply `required` heights in the run,
/// reaches the stage of `steps` ([`JoinerStage::of`]), or
/// [`JOINER_STAGE_FALLBACK`] when it has not. A run that requires one height
/// has no applied height before its goal, so a post-sync stage crashes the
/// joiner at once, during its sync.
async fn joiner_crash(
    context: &deterministic::Context,
    joiner: &EngineObservations,
    steps: u8,
    required: usize,
) {
    let applied = match JoinerStage::of(steps) {
        JoinerStage::Syncing(after) => return context.sleep(after).await,
        JoinerStage::HandedOff => 1,
        // No applied height comes before a one-height goal: zero heights crash
        // the joiner at once.
        JoinerStage::Applied(heights) => heights.min(required.saturating_sub(1)),
    };
    runner::wait_for_progress(context, JOINER_STAGE_FALLBACK, || {
        joiner.applied_since_start() >= applied
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{MAX_JOINER_CRASH_STEPS, knobs};
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_consensus::types::TermLength;
    use commonware_macros::test_group;
    use commonware_utils::{NZU32, NZU64};

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn input(
        required_heights: u8,
        join_after: u8,
        sync_batch: u64,
        restarts: u8,
        prune: Option<PruneControls>,
        seed: u8,
    ) -> StatefulStateSyncFuzzInput {
        StatefulStateSyncFuzzInput {
            required_heights,
            term_length: TermLength::new(NZU32!(1)),
            join_after,
            sync_batch: NZU64!(sync_batch),
            joiner_crash: None,
            restarts,
            prune,
            raw_bytes: tape(seed),
        }
    }

    /// Runs one fixed input and asserts the checks were not vacuous: the
    /// joiner synced and then applied heights on its own.
    fn synced(input: StatefulStateSyncFuzzInput) -> RunReport {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let report = run_stateful_state_sync(input);
        println!("{report}");
        assert!(
            report.measured(),
            "run measured nothing and must not be counted as passing: {report}"
        );
        assert!(
            report.counts.synced_nodes == 1,
            "the joiner did not sync and apply on its own: {report}"
        );
        report
    }

    #[test]
    fn late_joiner_syncs_and_hands_off() {
        synced(input(3, 4, 16, 0, None, 0));
    }

    /// The smallest batches make the joiner chase the serving nodes' tip
    /// while it syncs.
    #[test]
    fn slow_sync_chases_the_tip() {
        synced(input(3, 6, 1, 0, None, 1));
    }

    /// The joiner's crash steps split into its three stages, from the same
    /// byte: during the sync, at the handoff, and after two to five heights.
    #[test]
    fn joiner_crash_steps_cover_every_stage() {
        assert_eq!(JoinerStage::of(0), JoinerStage::Syncing(Duration::ZERO));
        assert_eq!(
            JoinerStage::of(HANDOFF_STEPS - 1),
            JoinerStage::Syncing(JOINER_CRASH_STEP * u32::from(HANDOFF_STEPS - 1))
        );
        assert_eq!(JoinerStage::of(HANDOFF_STEPS), JoinerStage::HandedOff);
        assert_eq!(JoinerStage::of(APPLIED_STEPS - 1), JoinerStage::HandedOff);
        assert_eq!(JoinerStage::of(APPLIED_STEPS), JoinerStage::Applied(2));
        assert_eq!(
            JoinerStage::of(MAX_JOINER_CRASH_STEPS),
            JoinerStage::Applied(5)
        );
    }

    /// A post-sync stage of a run that requires one height crashes the joiner
    /// at once, before the goal; with more heights required it waits.
    #[test]
    fn a_one_height_goal_crashes_the_joiner_before_it() {
        deterministic::Runner::default().start(|context| async move {
            let joiner = EngineObservations::new();
            let begun = context.current();
            joiner_crash(&context, &joiner, APPLIED_STEPS, 1).await;
            assert_eq!(context.current(), begun);
            joiner_crash(&context, &joiner, MAX_JOINER_CRASH_STEPS, 2).await;
            assert_eq!(
                context.current().duration_since(begun).unwrap(),
                JOINER_STAGE_FALLBACK
            );
        });
    }

    /// A joiner that never applies a height is crashed at the stage's
    /// fallback, so the run still ends.
    #[test]
    fn a_stalled_joiner_stage_ends_at_its_fallback() {
        deterministic::Runner::default().start(|context| async move {
            let joiner = EngineObservations::new();
            let begun = context.current();
            joiner_crash(&context, &joiner, APPLIED_STEPS, 5).await;
            assert_eq!(
                context.current().duration_since(begun).unwrap(),
                JOINER_STAGE_FALLBACK
            );
        });
    }

    /// The joiner, the only node that requests peer state sync, and the
    /// serving nodes take the size plan's sync batches over the input's, and
    /// keep the input's when the plan keeps the defaults.
    #[test]
    fn the_size_plan_sizes_the_joiner_sync() {
        let input = input(3, 4, 16, 0, None, 0);
        let pipeline = input.pipeline();
        let configs = || {
            node_configs(
                input.term_length,
                None,
                pipeline,
                input.sync_batch,
                ClusterSettings::DEFAULT.nodes(pipeline, input.term_length),
            )
        };
        let nodes = configs();
        assert!(nodes[JOINER].state_sync);
        assert!(nodes[..JOINER].iter().all(|node| !node.state_sync));
        for sync in nodes.iter().map(|node| node.sync) {
            assert_eq!(sync.fetch_batch_size, NZU64!(16));
            assert_eq!(sync.apply_batch_size, NZU64!(16));
        }
        let _sizes = super::super::sizes::force(super::super::sizes::Sizes::SMALLEST);
        let nodes = configs();
        assert!(nodes[JOINER].state_sync);
        for sync in nodes.iter().map(|node| node.sync) {
            assert_eq!(sync.fetch_batch_size, NZU64!(1));
            assert_eq!(sync.apply_batch_size, NZU64!(1));
        }
    }

    /// The joiner syncs and hands off under the smallest sizes, batches of one
    /// included (no-panic smoke).
    #[test]
    fn the_smallest_sizes_smoke() {
        let _sizes = super::super::sizes::force(super::super::sizes::Sizes::SMALLEST);
        let _ = run_stateful_state_sync(input(3, 4, 16, 0, None, 0));
    }

    /// Serving nodes that prune still let the joiner sync when they retain
    /// enough history.
    #[test]
    fn syncing_from_pruning_nodes_holds_invariants() {
        synced(input(
            3,
            4,
            4,
            1,
            Some(PruneControls {
                maintenance_interval: 2,
                retained_marshal_blocks: 4,
                retained_qmdb_blocks: 4,
            }),
            3,
        ));
    }

    /// Mixed per-node lookaheads and handoff decisions over stretched
    /// liveness-safe timers ([`ClusterSettings::MIXED`]) on a late-joiner run
    /// with restarts and two-view terms: every safety check passes and a
    /// replay measures the same (I6). Its liveness outcome is printed, not
    /// asserted.
    #[test]
    fn mixed_node_settings_smoke_and_replay() {
        let _knobs = knobs::force(ClusterSettings::MIXED);
        let run = || {
            run_stateful_state_sync(StatefulStateSyncFuzzInput {
                term_length: TermLength::new(NZU32!(2)),
                ..input(3, 3, 4, 1, None, 9)
            })
        };
        let first = run();
        println!("{first}");
        assert_eq!(first, run());
    }

    /// I6: a replayed input fails, or passes, identically.
    #[test]
    fn replay_is_reproducible() {
        let first = run_stateful_state_sync(input(3, 3, 2, 2, None, 5));
        let second = run_stateful_state_sync(input(3, 3, 2, 2, None, 5));
        assert_eq!(first, second, "replaying an input changed what it measured");
    }

    /// Every node, the joiner included, reads its applied state back (I14)
    /// at every application. `any` and `current` record the oldest retained
    /// location at every application, so I9 checks each application of a
    /// correct node once: as many read-backs as I9 checks means every
    /// application was read back.
    #[test]
    fn the_applied_state_is_read_back() {
        let report = synced(input(3, 4, 16, 0, None, 0));
        assert!(report.counts.synced_nodes > 0, "{report}");
        let checks = report.counts.fold_checks.expect("any keeps keyed state");
        assert_eq!(checks, report.counts.retention_checks, "{report}");
        assert!(report.counts.fold_keys >= 9 * checks, "{report}");
    }

    /// A live control of I10: the joiner, restarted after its sync
    /// completed, records that it chose peer state sync again.
    #[test]
    fn a_second_sync_after_completion_fails_single_sync() {
        use crate::stateful::{backend::plant, sizes};
        // The handoff applies at most one acknowledgement window before the
        // sync records its completion, so the joiner crashes after one more
        // applied height, which comes after the completion.
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _sizes = sizes::force(sizes::Sizes::default());
        let window = u8::try_from(sizes::MAX_PENDING_ACKS.get()).expect("a small window");
        let mut input = input(window + 2, 4, 8, 0, None, 7);
        input.joiner_crash = Some(APPLIED_STEPS + (window - 1) * STEPS_PER_APPLIED_HEIGHT);
        let pipeline = PipelineConfig {
            branch_key: false,
            ..input.pipeline()
        };
        let _planted = plant::report(plant::Reported::SyncedAgain);
        let message = runner::failure(|| execute_with_pipeline(input, pipeline));
        assert!(
            message.starts_with("I10 violated: engine")
                && message.contains(" chose peer state sync at event ")
                && message.contains(" with a durable sync height of "),
            "{message}"
        );
    }

    /// A live control of I10: the joiner, crashed while its sync is in
    /// flight, records that it resumed the sync from below its floor.
    #[test]
    fn a_resumed_sync_below_its_floor_fails_single_sync() {
        use crate::stateful::backend::plant;
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let mut input = input(3, 4, 1, 0, None, 7);
        input.joiner_crash = Some(10);
        let _planted = plant::report(plant::Reported::FloorBelow);
        let message = runner::failure(|| run_stateful_state_sync(input));
        assert!(
            message.starts_with("I10 violated: engine")
                && message.contains(" moved its sync floor backward at event "),
            "{message}"
        );
    }

    /// A live control of I12 in a cluster: the first payload a database
    /// resolver hands to the network, while the joiner fetches, is measured
    /// one byte over its limit.
    #[test]
    fn a_resolver_payload_measured_over_its_limit_fails_payload_limits() {
        use crate::stateful::backend::plant;
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = plant::report(plant::Reported::PayloadOver);
        let message = runner::failure(|| run_stateful_state_sync(input(3, 4, 16, 0, None, 0)));
        assert!(
            message.starts_with("I12 violated: the database resolver of "),
            "{message}"
        );
    }

    /// A live control of I17 on the late-joiner driver: the correct
    /// application declines the first candidate it processes, whose
    /// commitment matches.
    #[test]
    fn a_declined_candidate_fails_the_trace_oracle() {
        use crate::stateful::trace_oracle::plant::{self, Candidate};
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = plant::arm(Candidate::Declined);
        let message = runner::failure(|| run_stateful_state_sync(input(3, 4, 16, 0, None, 0)));
        assert!(
            message.starts_with(&plant::violation("application rejected block")),
            "{message}"
        );
    }

    /// No-panic smoke: joiner crashes requested during the sync and at the
    /// handoff, each followed by an instant reboot or the longest downtime.
    /// The test does not observe which stage each crash reached.
    #[test]
    fn joiner_downtimes_smoke() {
        for downtime in [Duration::ZERO, runner::MAX_RESTART_DOWNTIME] {
            let _forced = runner::force_downtime(downtime);
            for steps in [HANDOFF_STEPS / 2, HANDOFF_STEPS] {
                let mut input = input(3, 4, 4, 0, None, 11);
                input.joiner_crash = Some(steps);
                let _ = run_stateful_state_sync(input);
            }
        }
    }

    /// P5: the byte tape never reaches `Debug` output; its length may.
    #[test]
    fn debug_elides_the_tape() {
        let mut input = input(1, 1, 1, 0, None, 0);
        input.raw_bytes = vec![0xAB; 1024];
        let rendered = format!("{input:?}");
        assert!(rendered.contains("raw_bytes_len: 1024"));
        assert!(!rendered.contains("171"));
    }

    /// The joiner is watched as any other node when its sync had finished at
    /// GST, and otherwise waited for but not watched.
    #[test]
    fn joiner_is_watched_only_when_its_sync_finished() {
        let watch = Watch {
            node: JOINER,
            baseline: 8,
            target: 57,
            fresh_in_safety_tail: true,
            unwatched: None,
        };
        assert_eq!(joiner_watch(watch, true), watch);
        assert_eq!(
            joiner_watch(watch, false),
            Watch {
                unwatched: Some(LivenessSkip::SyncInProgress),
                ..watch
            }
        );
    }

    /// A start that chose peer state sync has finished it only when its own
    /// `sync_done` gauge is 1: not at 0, even after a handoff applied heights,
    /// and at 1 whether or not the handoff applied any. A start that did not
    /// choose it follows a completed sync, whatever its gauge reads while it
    /// recovers; a restart whose new start is not recorded has not finished.
    /// Other engines' gauges do not count.
    #[test]
    fn joiner_synced_reads_the_plan_and_the_joiners_gauge() {
        let help = "# HELP correct_stateful_sync_done Whether startup state sync or recovery is complete\n\
                    # TYPE correct_stateful_sync_done gauge\n";
        let serving = "correct_stateful_sync_done{index=\"0\"} 1\n\
                       correct_stateful_sync_done{index=\"13\"} 1\n";
        let joiner = |value| format!("correct_stateful_sync_done{{index=\"{JOINER}\"}} {value}\n");
        let syncing = Some(true);
        assert!(!joiner_synced(
            syncing,
            &format!("{help}{serving}{}", joiner(0))
        ));
        assert!(joiner_synced(
            syncing,
            &format!("{help}{serving}{}", joiner(1))
        ));
        assert!(!joiner_synced(syncing, &format!("{help}{serving}")));
        assert!(!joiner_synced(
            syncing,
            &format!("{help}correct_stateful_sync_done_other{{index=\"{JOINER}\"}} 1\n")
        ));
        assert!(joiner_synced(Some(false), &format!("{help}{serving}")));
        assert!(!joiner_synced(
            None,
            &format!("{help}{serving}{}", joiner(1))
        ));
    }

    /// An input whose joiner, with a fetch batch of one and an
    /// acknowledgement window of four, is still syncing at GST.
    const JOINER_SYNCING_AT_GST: [u8; 8] = [0x10, 0x3b, 0x24, 0xcb, 0x10, 0x3b, 0x10, 0x3b];

    /// No-panic smoke: [`JOINER_SYNCING_AT_GST`], as libFuzzer decodes it.
    #[test]
    fn joiner_syncing_at_gst_smoke() {
        let input = StatefulStateSyncFuzzInput::arbitrary_take_rest(Unstructured::new(
            &JOINER_SYNCING_AT_GST,
        ))
        .expect("every input decodes");
        println!("{}", run_stateful_state_sync(input));
    }

    /// Live I16 control on the state-sync target: a joiner that crashes after
    /// applying three heights, one more than the acknowledgement window its
    /// handoff covers under the default sizes, restarts with its completed
    /// sync durable and so finished before GST. Unpruned runs then watch all
    /// four nodes and fail with `I16 violated:` when the joiner is isolated at
    /// GST.
    #[test]
    fn unpruned_state_sync_checks_i16_and_detects_post_gst_stall() {
        use crate::stateful::{
            backend::plant::{self, Reported},
            liveness::LivenessOutcome,
            sizes,
        };

        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _sizes = sizes::force(sizes::Sizes::default());
        let unpruned = StatefulStateSyncFuzzInput {
            joiner_crash: Some(APPLIED_STEPS + STEPS_PER_APPLIED_HEIGHT),
            ..input(4, 3, 16, 0, None, 0)
        };
        assert_eq!(
            JoinerStage::of(APPLIED_STEPS + STEPS_PER_APPLIED_HEIGHT),
            JoinerStage::Applied(3)
        );
        let healthy = synced(unpruned.clone());
        assert!(
            matches!(
                healthy.liveness,
                LivenessOutcome::Checked {
                    watched: 4,
                    excluded: None,
                    ..
                }
            ),
            "{healthy}"
        );

        let _planted = plant::report(Reported::StallAfterGst(JOINER));
        let message = runner::failure(|| run_stateful_state_sync(unpruned));
        assert!(message.starts_with("I16 violated:"), "{message}");
    }

    /// A run under aggressive pruning with no joiner crash and the restart
    /// schedule `events`, with `planted` in what the engines report.
    fn pruned(
        planted: crate::stateful::backend::plant::Reported,
        events: Vec<RestartEvent>,
    ) -> RunReport {
        let input = input(
            2,
            3,
            16,
            u8::try_from(events.len()).expect("a short schedule"),
            Some(PruneControls {
                maintenance_interval: 1,
                retained_marshal_blocks: 0,
                retained_qmdb_blocks: 0,
            }),
            0,
        );
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let pipeline = input.pipeline();
        let _planted = crate::stateful::backend::plant::report(planted);
        let report = execute_with_schedule(input, pipeline, None, events);
        println!("{report}");
        report
    }

    /// Planted-fault control of the state-sync joiner under pruning: with no
    /// serving node restarted, the three serving nodes form the watched
    /// quorum and the joiner is waited for without being watched, so the
    /// joiner isolated at GST fails nothing while a serving node isolated at
    /// GST fails with `I16 violated:`. A pruned run that also restarts a
    /// serving node is safety-only.
    #[test_group("slow")]
    #[test]
    fn pruned_state_sync_checks_the_serving_quorum() {
        use crate::stateful::{
            backend::plant::Reported,
            liveness::{LivenessOutcome, LivenessSkip},
        };

        let joiner_stalled = pruned(Reported::StallAfterGst(JOINER), Vec::new());
        assert!(
            matches!(
                joiner_stalled.liveness,
                LivenessOutcome::Checked {
                    watched: 3,
                    excluded: Some(LivenessSkip::PruneEnabled),
                    ..
                }
            ),
            "{joiner_stalled}"
        );

        let message = runner::failure(|| pruned(Reported::StallAfterGst(0), Vec::new()));
        assert!(message.starts_with("I16 violated:"), "{message}");

        let restart = RestartEvent {
            delay: Duration::from_millis(50),
            victim: 0,
            downtime: Duration::from_millis(500),
        };
        let restarted = pruned(Reported::StallAfterGst(1), vec![restart]);
        assert_eq!(
            restarted.liveness,
            LivenessOutcome::Skipped(LivenessSkip::PruneEnabled),
            "{restarted}"
        );
    }
}
