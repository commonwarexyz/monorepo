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
//!   is held to a fixed tip in the runs that draw one ([`draw_fixed_tip`]):
//!   no node proposes from GST on, the joiner must finish its sync and hold
//!   the state of the tip within the state-sync allowance, and once it has,
//!   proposals resume and every node must apply a height above the tip within
//!   the post-GST window. Under a
//!   moving tip such a joiner is waited for but judged only by the safety
//!   invariants: the target bounds neither its block rate nor how long a
//!   serving node takes to serve a fetch, so no sync settings guarantee the
//!   joiner catches up;
//! - pruned runs whose restarts take down no serving node assert it over the
//!   three serving nodes, which never crash and hold a quorum, and wait for
//!   the joiner without watching it;
//! - pruned runs that restart a serving node are safety-only, and wait for
//!   the joiner and every restarted node to apply one height past its
//!   baseline at GST, at most [`liveness::SAFETY_TAIL_WINDOW`].
//!
//! A run with restart events draws a storage fault plan from its tape, as the
//! database-adapter restart target does ([`StorageFaults`]): its victim, a
//! serving node or the joiner, takes over one event of the general schedule,
//! and its faults hit every partition of the victim. A victim on a flipped
//! blob, left down, or with a failure that had not reached its code at GST is
//! not held to I16, and a joiner so left is not held to a fixed tip. A serving
//! node so left beside a joiner still syncing at GST leaves fewer than three
//! synced nodes watched, and an unpruned run then is safety-only
//! ([`LivenessSkip::SyncInProgress`]).

use super::{
    JOINER_CRASH_STEP, NUM_IDENTITIES,
    app::ProposalPause,
    backend::Any,
    input::{PruneControls, StatefulStateSyncFuzzInput},
    invariants::{self, EngineObservations},
    knobs::{ClusterSettings, NodeSettings},
    liveness::{
        self, Heal, HealMode, HealNetwork, LivenessSkip, Phase, TargetPolicy, WaitResult, Watch,
    },
    marshal::Standard,
    reach,
    run_digest::RecordedRunner as _,
    runner::{self, CorrectEngine, NodeConfig, RestartEvent, RunReport},
    stack::{self, PipelineConfig, SYNC_CONFIG},
    storage_io::{self, StorageFaults, StorageIoPlan},
    tags, trace_oracle, yielding_sync,
};
use commonware_consensus::{
    simplex::elector::RoundRobin,
    types::{TermLength, View},
};
use commonware_cryptography::Sha256;
use commonware_glue::stateful::{PruneConfig, db::SyncEngineConfig};
use commonware_macros::select;
#[cfg(test)]
use commonware_runtime::Runner as _;
use commonware_runtime::{
    Clock, Metrics as _, deterministic, telemetry::traces::collector::TraceStorage,
};
use commonware_utils::FuzzRng;
use rand::RngExt as _;
use std::{collections::BTreeSet, num::NonZeroU64, time::Duration};

/// Label this driver reports under.
const TARGET: &str = "glue-stateful-state-sync";

/// The engine index of the late joiner.
const JOINER: usize = NUM_IDENTITIES as usize - 1;

/// The share of the tapes whose run holds a joiner still syncing at GST to a
/// fixed tip ([`draw_fixed_tip`]).
const FIXED_TIP_SHARE: f64 = 0.5;

/// How often a run that holds its joiner to a fixed tip reads the joiner's
/// [`TipState`]: each read encodes every metric of the run.
const SYNC_POLL: Duration = Duration::from_millis(100);

/// Prefix of the I16 failure of a joiner held to a fixed tip that did not
/// finish its sync and hold the state of the tip in time.
const FIXED_TIP_UNSYNCED: &str =
    "I16 violated: glue: state-sync joiner did not finish its sync to a fixed tip";

/// libFuzzer entry point.
pub fn fuzz_stateful_cert_mock_state_sync(input: StatefulStateSyncFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    let controls = format!(
        "{input:?} {} {} {} fixed_tip={}",
        input.pipeline(),
        StorageIoPlan::draw(&raw_bytes),
        ClusterSettings::draw(&raw_bytes),
        draw_fixed_tip(&raw_bytes)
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
    let plan = StorageIoPlan::draw(&input.raw_bytes);
    execute_planned(input, pipeline, plan)
}

/// [`execute_with_pipeline`] under the storage fault plan `plan` in place of
/// the one the tape draws.
fn execute_planned(
    input: StatefulStateSyncFuzzInput,
    pipeline: PipelineConfig,
    plan: StorageIoPlan,
) -> RunReport {
    let (joiner, events) = schedule(&input);
    execute_with_schedule(input, pipeline, joiner, events, plan)
}

/// The joiner crash (its steps and downtime) and the restart schedule `input`
/// draws. The joiner crash draws its downtime from the restart stream before
/// the schedule draws its events.
fn schedule(input: &StatefulStateSyncFuzzInput) -> (Option<(u8, Duration)>, Vec<RestartEvent>) {
    let mut restart_rng = tags::tagged(&input.raw_bytes, tags::RESTART_SCHEDULE_TAG);
    let joiner = input
        .joiner_crash
        .map(|steps| (steps, runner::draw_downtime(restart_rng.random())));
    let events =
        runner::restart_schedule(&mut restart_rng, input.restarts, NUM_IDENTITIES as usize);
    (joiner, events)
}

/// The identities the restart schedule `events` takes down, and the joiner.
fn taken_down(events: &[RestartEvent]) -> BTreeSet<usize> {
    let mut restarted = liveness::prune_vulnerable(events);
    restarted.insert(JOINER);
    restarted
}

/// The heal mode of a run of `input` that takes down the identities
/// `restarted`, under the cluster settings `settings`.
fn heal_mode(
    input: &StatefulStateSyncFuzzInput,
    restarted: &BTreeSet<usize>,
    settings: &ClusterSettings,
) -> HealMode {
    liveness::apply_settings(
        liveness::classify_prune_mode(false, false, input.prune.is_some(), restarted.len()),
        settings,
    )
}

/// Records what a run of `input` decides before its runtime starts: its
/// pipeline `pipeline`, whether its joiner crashes (`joiner_crash`), its
/// restart schedule `events`, the identities `restarted` it takes down, its
/// storage fault plan `storage` and its heal mode `mode`.
fn record_modes(
    input: &StatefulStateSyncFuzzInput,
    pipeline: PipelineConfig,
    joiner_crash: bool,
    events: &[RestartEvent],
    restarted: &BTreeSet<usize>,
    storage: StorageIoPlan,
    mode: HealMode,
) {
    reach::Plan {
        driver: reach::labels::glue::DRIVER_STATE_SYNC,
        backend: reach::backend::<Any>(),
        pipeline,
        term_length: input.term_length,
        prune: reach::Prune::of(input.prune.is_some(), false, restarted.len()),
        restarts: events.len() + usize::from(joiner_crash),
        torn: false,
        storage,
        mode,
    }
    .record();
}

/// Records what [`run_stateful_state_sync`] decides for `input` before its
/// runtime starts, under the storage fault plan its tape draws, as
/// [`execute_with_schedule`] records it: after the plan's victim takes over
/// its event. Nothing starts.
pub(super) fn record_planned(input: &StatefulStateSyncFuzzInput) {
    record_planned_with_plan(input, StorageIoPlan::draw(&input.raw_bytes));
}

/// [`record_planned`] under the storage fault plan `plan` in place of the one
/// the tape draws, as [`execute_planned`] runs it.
fn record_planned_with_plan(input: &StatefulStateSyncFuzzInput, plan: StorageIoPlan) {
    let (joiner, mut events) = schedule(input);
    let (faults, _scope) = StorageFaults::arm(
        plan,
        &input.raw_bytes,
        &mut events,
        stack::partitions::<Any>,
    );
    let restarted = taken_down(&events);
    let mode = heal_mode(input, &restarted, &ClusterSettings::draw(&input.raw_bytes));
    record_modes(
        input,
        input.pipeline(),
        joiner.is_some(),
        &events,
        &restarted,
        faults.plan(),
        mode,
    );
}

/// [`execute_planned`] with the joiner crash `joiner` (its steps and downtime)
/// and the restart schedule `events` in place of the ones the input draws. The
/// victim of `plan` takes over one of `events` before the run's mode is
/// decided; a run without events has no plan.
fn execute_with_schedule(
    input: StatefulStateSyncFuzzInput,
    pipeline: PipelineConfig,
    joiner: Option<(u8, Duration)>,
    mut events: Vec<RestartEvent>,
    plan: StorageIoPlan,
) -> RunReport {
    let (faults, _scope) = StorageFaults::arm(
        plan,
        &input.raw_bytes,
        &mut events,
        stack::partitions::<Any>,
    );
    let planned = !faults.plan().is_mild();
    let restarted = taken_down(&events);
    let settings = ClusterSettings::draw(&input.raw_bytes);
    let mode = heal_mode(&input, &restarted, &settings);
    record_modes(
        &input,
        pipeline,
        joiner.is_some(),
        &events,
        &restarted,
        faults.plan(),
        mode,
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
        + liveness::STATE_SYNC_PHASE_MARGIN
        + if planned {
            storage_io::STORAGE_IO_EXTRA
        } else {
            Duration::ZERO
        };
    let entropy = input.raw_bytes.clone();
    // A victim stops on a storage failure by panicking in one of its tasks.
    let config = deterministic::Config::new()
        .with_rng(FuzzRng::new(entropy.clone()))
        .with_timeout(Some(liveness::runtime_timeout(latest_gst, window)))
        .with_catch_panics(planned);
    // Restarts may interrupt the joiner, so every sync waits and a crash can
    // land in one.
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let _sizes = super::sizes::arm(&entropy);
    let schedule = Schedule {
        joiner,
        events,
        restarted,
        faults,
        fixed_tip: draw_fixed_tip(&input.raw_bytes),
    };
    trace_oracle::run_with_oracle(|trace| {
        deterministic::Runner::new(config).start_recorded(|context| {
            run(
                context, input, schedule, pipeline, settings, mode, window, trace,
            )
        })
    })
}

/// Whether the run of `tape` holds a joiner still syncing at GST to a fixed
/// tip: in [`FIXED_TIP_SHARE`] of the tapes, from a stream of the tape's own
/// ([`tags::STATE_SYNC_FIXED_TIP_TAG`]), so no input field and no other draw
/// moves. It decides nothing on a pruned run, on a safety-only run, or when
/// the joiner's sync finished before GST.
fn draw_fixed_tip(tape: &[u8]) -> bool {
    #[cfg(test)]
    if let Some(forced) = plant::forced_fixed_tip() {
        return forced;
    }
    tags::tagged(tape, tags::STATE_SYNC_FIXED_TIP_TAG).random_bool(FIXED_TIP_SHARE)
}

/// The joiner crash and the restart schedule of a run, the identities they
/// take down, the joiner included, its storage faults, and whether a joiner
/// still syncing at GST is held to a fixed tip ([`draw_fixed_tip`]).
struct Schedule {
    joiner: Option<(u8, Duration)>,
    events: Vec<RestartEvent>,
    restarted: BTreeSet<usize>,
    faults: StorageFaults,
    fixed_tip: bool,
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
    let tuning = SyncEngineConfig {
        fetch_batch_size: sync_batch,
        apply_batch_size: sync_batch,
        ..SYNC_CONFIG
    };
    #[cfg(test)]
    let tuning = tests::FORCED_SYNC.get().unwrap_or(tuning);
    let sync = super::sizes::sync_config(tuning);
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

    #[cfg(test)]
    let cut = plant::cut_joiner();
    #[cfg(test)]
    if matches!(cut, Some(plant::Cut::UntilGst | plant::Cut::Always)) {
        plant::set_joiner_links(&cluster.oracle, &cluster.participants, false).await;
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
        mut restarted,
        mut faults,
        fixed_tip,
    } = schedule;
    if faults.plan().is_mild() {
        runner::note_restarts(format!("joiner crash {joiner:?}, events {events:?}"));
    } else {
        runner::note_restarts(format!(
            "joiner crash {joiner:?}, events {events:?} {}",
            faults.plan()
        ));
    }
    if let Some((steps, downtime)) = joiner {
        joiner_crash(
            &context,
            &observations[JOINER],
            steps,
            usize::from(input.required_heights),
        )
        .await;
        runner::check_engines_running(&mut correct, Some(&faults));
        runner::restart_observed_with(&context, &cluster, &mut correct[JOINER], downtime).await;
    }
    faults
        .paced_restarts(&context, &cluster, &mut correct, &observations, events)
        .await;
    // A victim on a flipped blob, left down, or with a failure that had not
    // reached its code at GST, may stop at any time: the other three, a
    // quorum, are held to I16 without it.
    if let Some(unwatched) = faults.unwatched() {
        restarted.remove(&unwatched);
    }

    // Phase 2: heal barrier, fresh post-heal baselines, and bounded recovery.
    // The joiner counts only heights it applied itself, above its sync.
    let watched = faults.watched(correct.iter().map(|node| node.engine));
    // The joiner's sync state is read at GST, the instant `end_fault_phase`
    // records before its drain. A pruned run waits for the joiner without
    // watching it, whatever its sync state.
    let gst = context.current();
    #[cfg(test)]
    let fetches_at_gst =
        (cut == Some(plant::Cut::AfterFirstFetch)).then(|| plant::fetches(&context));
    let prune_enabled = input.prune.is_some();
    let judge_sync =
        mode == HealMode::Progress && !prune_enabled && faults.unwatched() != Some(JOINER);
    let synced_at_gst =
        judge_sync && joiner_synced(observations[JOINER].start_syncs(), &context.encode());
    let (mode, window) = if judge_sync && too_few_synced(faults.unwatched(), synced_at_gst) {
        let mode = HealMode::SafetyOnly(LivenessSkip::SyncInProgress);
        (
            mode,
            liveness::phase_window(mode, settings.window_scale(), window),
        )
    } else {
        (mode, window)
    };
    let judge_sync = judge_sync && mode == HealMode::Progress;
    // A joiner still syncing at GST is held to a fixed tip on a run that draws
    // one: no node proposes until the joiner has finished its sync.
    let pause = (judge_sync && !synced_at_gst && fixed_tip).then(ProposalPause::start);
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
    #[cfg(test)]
    match cut {
        Some(plant::Cut::UntilGst) => {
            plant::set_joiner_links(&cluster.oracle, &cluster.participants, true).await;
        }
        Some(plant::Cut::AfterFirstFetch) => {
            plant::stall_at_first_fetch(
                &context,
                &observations[JOINER],
                fetches_at_gst,
                &cluster.oracle,
                &cluster.participants,
            )
            .await;
        }
        Some(plant::Cut::Always) | None => {}
    }
    heal.mark_restarted(&restarted, mode, prune_enabled);
    if judge_sync {
        for watch in heal.watches.iter_mut().filter(|watch| watch.node == JOINER) {
            *watch = joiner_watch(*watch, synced_at_gst || pause.is_some());
        }
    }
    let phase = Phase {
        failure: liveness::NO_PROGRESS_AFTER_GST,
        name: if pause.is_some() {
            "state-sync-fixed-tip"
        } else {
            "state-sync-post-gst"
        },
        since: heal.at,
        window,
        mode,
    };
    let required = usize::from(input.required_heights);
    let extra = || format!(" {pipeline}");
    let wait = match pause {
        Some(pause) => {
            let bound = settings
                .window_scale()
                .scale_window(liveness::state_sync_extra_window());
            fixed_tip_wait(
                &context,
                &phase,
                &mut heal,
                &observations,
                required,
                (pause, bound),
                extra,
            )
            .await
        }
        None => {
            liveness::wait_post_gst(
                &context,
                &phase,
                &heal,
                &observations,
                required,
                View::zero(),
                extra,
            )
            .await
        }
    };

    // The storage faults are judged first: a failure that has not reached the
    // victim's code by then is dropped with the victim's crash, so none
    // reaches it unjudged. The checks after the last await see every stop,
    // panic, block and event of the run.
    faults.check_end(&context, &mut correct).await;
    invariants::check_no_correct_blocked(&cluster.oracle, &cluster.participants, None).await;
    faults.check_settled(&mut correct);
    runner::check_engines_running(&mut correct, Some(&faults));
    trace_oracle::check(&trace);
    let counts = runner::check_invariants(&correct, &observations, &cluster.genesis, prune);
    let (outcome, liveness) = wait.finish();
    runner::build_report::<Any, Standard>(TARGET, pipeline, outcome, liveness, counts)
}

/// Phase 2 of a run that holds a joiner still syncing at GST to a fixed tip,
/// with every proposal paused since GST (`pause`, with the joiner's `bound`):
/// within `bound` of GST (`phase.since`) the joiner must finish its sync and
/// hold the state of the tip ([`TipState::reached`]). The tip is read anew at
/// every check, so a block proposed before GST that finalizes after it raises
/// the tip the joiner must reach, until such blocks settle. Proposals then
/// resume, and every node of `heal`, the joiner watched as the others, must
/// apply a height above the tip, and `required` heights, before the end of the
/// phase's window ([`liveness::wait_post_gst`]). A joiner that misses `bound`
/// ends the wait with [`WaitResult::Stalled`] and [`FIXED_TIP_UNSYNCED`], so
/// the caller runs the end-of-run safety checks first. The joiner's state is
/// read every [`SYNC_POLL`] and once more at `bound`.
async fn fixed_tip_wait(
    context: &deterministic::Context,
    phase: &Phase<'_>,
    heal: &mut Heal,
    observations: &[EngineObservations],
    required: usize,
    (pause, bound): (ProposalPause, Duration),
    extra: impl FnOnce() -> String,
) -> WaitResult {
    let remaining = (phase.since + bound)
        .duration_since(context.current())
        .unwrap_or(Duration::ZERO);
    let read = || TipState::read(observations, &context.encode());
    let mut next_read = context.current();
    let mut polled = None;
    let reached = runner::wait_for_progress(context, remaining, || {
        if context.current() < next_read {
            return false;
        }
        next_read = context.current() + SYNC_POLL;
        let state = read();
        polled = Some(state);
        state.reached()
    })
    .await;
    let state = match polled {
        Some(state) if reached => state,
        _ => read(),
    };
    let elapsed = context
        .current()
        .duration_since(phase.since)
        .unwrap_or(Duration::ZERO);
    let TipState { synced, held, tip } = state;
    if std::env::var_os(runner::REPORT_ENV).is_some() {
        eprintln!(
            "[{TARGET}] fixed tip at height {tip}: joiner reached={} synced={synced} \
             held={held} after {}ms of {}ms",
            state.reached(),
            elapsed.as_millis(),
            bound.as_millis()
        );
    }
    if !state.reached() {
        return WaitResult::Stalled(format!(
            "{FIXED_TIP_UNSYNCED} within {bound:?}: tip={tip} joiner={{synced={synced} \
             held={held} max_applied={}}}{}",
            observations[JOINER].max_applied(),
            extra()
        ));
    }
    drop(pause);
    heal.target = heal.target.max(tip + 1);
    for watch in &mut heal.watches {
        watch.target = heal.target;
    }
    liveness::wait_post_gst(
        context,
        phase,
        heal,
        observations,
        required,
        View::zero(),
        extra,
    )
    .await
}

/// The joiner against the tip of a run that holds it to a fixed tip, at one
/// instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TipState {
    /// Whether the joiner's sync has finished ([`joiner_synced`]).
    synced: bool,
    /// The height through which the joiner holds state ([`held()`]).
    held: u64,
    /// The serving tip: the highest height through which a serving node
    /// holds state ([`held()`]). Neither a height the joiner applied nor one a
    /// serving node lost in a crash counts, so the joiner is never held to a
    /// height no live serving node can serve.
    tip: u64,
}

impl TipState {
    /// Reads the joiner's state from `observations` and `metrics`, an
    /// encoding of the run's metrics.
    fn read(observations: &[EngineObservations], metrics: &str) -> Self {
        let held = |node| held(&observations[node], metrics, node);
        Self {
            synced: joiner_synced(observations[JOINER].start_syncs(), metrics),
            held: held(JOINER),
            tip: (0..JOINER).map(held).max().unwrap_or(0),
        }
    }

    /// Whether the joiner has finished its sync and holds the state of the
    /// tip.
    const fn reached(&self) -> bool {
        self.synced && self.held >= self.tip
    }
}

/// The height through which engine `node` (its `observations`) holds state
/// at the instant `metrics`, an encoding of the run's metrics, was taken: the
/// higher of the highest height its current start applied
/// ([`EngineObservations::max_applied_since_start`]) and its current marshal's
/// processed height ([`PROCESSED_HEIGHT`]), which also counts the heights a
/// completed sync covered without applying them and the heights a restart
/// recovered. A height an earlier start applied does not count: that start
/// may have crashed before the height became durable.
fn held(observations: &EngineObservations, metrics: &str, node: usize) -> u64 {
    observations
        .max_applied_since_start()
        .max(gauge(metrics, PROCESSED_HEIGHT, node).unwrap_or(0))
}

/// Whether a run that judges the joiner's sync at GST is safety-only: a
/// serving node that the storage faults leave out of I16 (`unwatched`) leaves
/// two serving nodes watched, and with the joiner still syncing at GST
/// (`!synced`), fewer than three synced nodes are.
fn too_few_synced(unwatched: Option<usize>, synced: bool) -> bool {
    unwatched.is_some_and(|node| node != JOINER) && !synced
}

/// How Phase 2 holds the joiner's `watch`: watched as any other node when
/// `watched`, because its current start had finished startup state sync or
/// recovery at GST or the run holds it to a fixed tip, and otherwise waited
/// for but not watched.
fn joiner_watch(watch: Watch, watched: bool) -> Watch {
    Watch {
        unwatched: (!watched).then_some(LivenessSkip::SyncInProgress),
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

/// Marshal's gauge of the height through which its application holds state,
/// under the correct engines' metric prefix: the floor marshal started from
/// or the highest height the application acknowledged. A syncing stateful
/// actor acknowledges, once its sync converged, every height the synced state
/// covers or its handoff applied.
const PROCESSED_HEIGHT: &str = "correct_marshal_processed_height";

/// Whether `metrics`, an encoding of the run's metrics, reports the joiner's
/// `sync_done` gauge at 1. A joiner that has not registered it, or whose
/// metrics left with its aborted engine, does not.
fn joiner_sync_done(metrics: &str) -> bool {
    gauge(metrics, SYNC_DONE, JOINER) == Some(1)
}

/// Engine `node`'s value of the gauge `name` in `metrics`, an encoding of
/// the run's metrics: `None` when that engine has not registered it, or its
/// metrics left with its aborted engine.
fn gauge(metrics: &str, name: &str, node: usize) -> Option<u64> {
    let index = format!("index=\"{node}\"");
    metrics.lines().find_map(|line| {
        let (series, value) = line.trim().rsplit_once(' ')?;
        let labels = series
            .strip_prefix(name)?
            .strip_prefix('{')?
            .strip_suffix('}')?;
        labels
            .split(',')
            .any(|label| label == index)
            .then(|| value.parse().ok())
            .flatten()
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

/// Test-only seams of this driver: a forced fixed-tip decision, and a joiner
/// cut off from every other node, reachable from tests only, so no fuzz input
/// changes.
#[cfg(test)]
mod plant {
    use crate::stateful::{
        PublicKey,
        invariants::EngineObservations,
        runner::{self, LINK},
    };
    use commonware_p2p::simulated::Oracle;
    use commonware_runtime::{Metrics as _, deterministic};
    use std::{cell::Cell, time::Duration};

    /// When the joiner is cut off from every other node, and for how long.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Cut {
        /// From before its start until the heal barrier at GST has read its
        /// baselines, when every link of the joiner comes back.
        UntilGst,
        /// From before its start for the whole run.
        Always,
        /// For the rest of the run, once the heal barrier at GST has read its
        /// baselines and the joiner has made a database fetch request: its
        /// sync starts with every link up and stalls after GST.
        AfterFirstFetch,
    }

    /// What the joiner had done at GST and when [`Cut::AfterFirstFetch`] cut
    /// it off.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct Stalled {
        /// Whether its current start chose peer state sync.
        pub(super) syncing: Option<bool>,
        /// How many database fetch requests it had made at GST ([`fetches`]),
        /// if the run read them.
        pub(super) fetches_at_gst: Option<u64>,
        /// How many database fetch requests it had made when cut off.
        pub(super) fetches: u64,
    }

    /// The joiner's database fetch requests, under the correct engines'
    /// metric prefix.
    const FETCH_REQUESTS: &str = "correct_database_resolver_fetch_requests_total";

    /// How long [`Cut::AfterFirstFetch`] waits for the joiner's first fetch.
    const FIRST_FETCH_WAIT: Duration = Duration::from_secs(5);

    thread_local! {
        static FIXED_TIP: Cell<Option<bool>> = const { Cell::new(None) };
        static CUT: Cell<Option<Cut>> = const { Cell::new(None) };
        static STALLED: Cell<Option<Stalled>> = const { Cell::new(None) };
    }

    /// Restores what a seam held before when it drops, also when the test
    /// unwinds.
    #[must_use = "the seam is removed when the guard drops"]
    pub(super) struct Planted<T: Copy + 'static> {
        slot: &'static std::thread::LocalKey<Cell<Option<T>>>,
        previous: Option<T>,
    }

    impl<T: Copy + 'static> Drop for Planted<T> {
        fn drop(&mut self) {
            self.slot.set(self.previous);
        }
    }

    /// Takes `fixed_tip` in place of every draw on this thread until the
    /// returned guard drops.
    pub(super) fn force_fixed_tip(fixed_tip: bool) -> Planted<bool> {
        Planted {
            slot: &FIXED_TIP,
            previous: FIXED_TIP.replace(Some(fixed_tip)),
        }
    }

    pub(super) fn forced_fixed_tip() -> Option<bool> {
        FIXED_TIP.get()
    }

    /// Cuts the joiner of every run on this thread off as `cut` says until
    /// the returned guard drops. Clears what an earlier
    /// [`Cut::AfterFirstFetch`] recorded ([`stalled`]).
    pub(super) fn cut(cut: Cut) -> Planted<Cut> {
        STALLED.set(None);
        Planted {
            slot: &CUT,
            previous: CUT.replace(Some(cut)),
        }
    }

    pub(super) fn cut_joiner() -> Option<Cut> {
        CUT.get()
    }

    /// How many database fetch requests the joiner has made, read from the
    /// metrics of `context`.
    pub(super) fn fetches(context: &deterministic::Context) -> u64 {
        super::gauge(&context.encode(), FETCH_REQUESTS, super::JOINER).unwrap_or(0)
    }

    /// Waits until the joiner (`joiner`, its observations) has made a database
    /// fetch request, at most [`FIRST_FETCH_WAIT`], polling as
    /// [`runner::wait_for_progress`] does, then cuts it off from every other
    /// node and records what it had done ([`stalled`]), with `fetches_at_gst`,
    /// its requests at GST.
    pub(super) async fn stall_at_first_fetch(
        context: &deterministic::Context,
        joiner: &EngineObservations,
        fetches_at_gst: Option<u64>,
        oracle: &Oracle<PublicKey, deterministic::Context>,
        participants: &[PublicKey],
    ) {
        runner::wait_for_progress(context, FIRST_FETCH_WAIT, || fetches(context) > 0).await;
        STALLED.set(Some(Stalled {
            syncing: joiner.start_syncs(),
            fetches_at_gst,
            fetches: fetches(context),
        }));
        set_joiner_links(oracle, participants, false).await;
    }

    /// What the joiner had done when the last [`Cut::AfterFirstFetch`] on
    /// this thread cut it off, if one did since the last call.
    pub(super) fn stalled() -> Option<Stalled> {
        STALLED.take()
    }

    /// Removes every link between the joiner and the other participants, or
    /// installs the baseline link on each again (`up`).
    pub(super) async fn set_joiner_links(
        oracle: &Oracle<PublicKey, deterministic::Context>,
        participants: &[PublicKey],
        up: bool,
    ) {
        let joiner = &participants[super::JOINER];
        for peer in participants.iter().filter(|peer| *peer != joiner) {
            for (from, to) in [(joiner, peer), (peer, joiner)] {
                if up {
                    oracle
                        .add_link(from.clone(), to.clone(), LINK)
                        .await
                        .expect("link must be installed");
                } else {
                    oracle
                        .remove_link(from.clone(), to.clone())
                        .await
                        .expect("link must be removed");
                }
            }
        }
    }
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

    /// Runs one fixed input without a storage fault plan and asserts the
    /// checks were not vacuous: the joiner synced and then applied heights on
    /// its own.
    fn synced(input: StatefulStateSyncFuzzInput) -> RunReport {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let pipeline = input.pipeline();
        let report = execute_planned(input, pipeline, StorageIoPlan::OFF);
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
    /// while it syncs, on a run that keeps the tip moving.
    #[test]
    fn slow_sync_chases_the_tip() {
        let _fixed_tip = plant::force_fixed_tip(false);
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

    thread_local! {
        /// The sync engine settings every node of a run on this thread takes
        /// in place of its input's ([`force_sync`]).
        pub(super) static FORCED_SYNC: std::cell::Cell<Option<SyncEngineConfig>> =
            const { std::cell::Cell::new(None) };
    }

    /// Restores the settings forced before its [`force_sync`] when dropped.
    struct ForcedSync(Option<SyncEngineConfig>);

    impl Drop for ForcedSync {
        fn drop(&mut self) {
            FORCED_SYNC.set(self.0);
        }
    }

    /// Gives every node of a run on this thread the sync engine settings
    /// `sync` before the size plan applies, until the guard drops.
    fn force_sync(sync: SyncEngineConfig) -> ForcedSync {
        ForcedSync(FORCED_SYNC.replace(Some(sync)))
    }

    /// The fields of a sync engine configuration.
    fn sync_fields(sync: &SyncEngineConfig) -> (u64, u64, usize) {
        (
            sync.fetch_batch_size.get(),
            sync.apply_batch_size.get(),
            sync.max_outstanding_requests.get(),
        )
    }

    /// Every factor of a pairwise row reaches the configuration the
    /// state-sync driver builds: every node takes the row's sync engine
    /// settings and knobs, and the run its size plan.
    #[test]
    fn every_knobs_pairwise_row_reaches_the_node_configurations() {
        use crate::stateful::sizes;
        for row in knobs::pairwise_rows() {
            let _knobs = knobs::force(row.settings());
            let _sizes = sizes::force(row.sizes);
            let _sync = force_sync(row.sync);
            let input = input(4, 3, 16, 0, None, 0);
            let settings = ClusterSettings::draw(&input.raw_bytes);
            let _armed = sizes::arm(&input.raw_bytes);
            let pipeline = input.pipeline();
            let nodes = settings.nodes(pipeline, input.term_length);
            let configs = node_configs(input.term_length, None, pipeline, input.sync_batch, nodes);
            assert_eq!(sizes::current(), row.sizes, "{row}");
            for (config, node) in configs.iter().zip(nodes) {
                assert_eq!(sync_fields(&config.sync), sync_fields(&row.sync), "{row}");
                assert_eq!(config.settings, node, "{row}");
                assert_eq!(node.knobs, row.knobs, "{row}");
            }
        }
    }

    /// One unpruned state-sync run under `row`: its knobs on every node, its
    /// size plan and its sync engine settings. Asserts the joiner synced and
    /// applied on its own and post-GST liveness was checked and held.
    fn pairwise_run(row: knobs::PairwiseRow) {
        use crate::stateful::{liveness::LivenessOutcome, sizes};
        let _knobs = knobs::force(row.settings());
        let _sizes = sizes::force(row.sizes);
        let _sync = force_sync(row.sync);
        let report =
            run_stateful_state_sync(input(4, 3, row.sync.fetch_batch_size.get(), 0, None, 0));
        println!("{row}: {report}");
        assert!(report.measured(), "{row}: {report}");
        assert_eq!(report.counts.synced_nodes, 1, "{row}: {report}");
        assert!(
            matches!(report.liveness, LivenessOutcome::Checked { .. }),
            "{row}: {report}"
        );
    }

    /// The joiner syncs and post-GST liveness holds under every row of the
    /// knobs pairwise set, which also pairs each sync engine setting with
    /// every knob, size and other setting.
    #[test_group("slow")]
    #[test]
    fn the_knobs_pairwise_rows_keep_the_joiner_syncing() {
        for row in knobs::pairwise_rows() {
            pairwise_run(row);
        }
    }

    /// The joiner syncs and post-GST liveness holds with each factor of the
    /// knobs pairwise set alone at each of its ends.
    #[test_group("slow")]
    #[test]
    fn every_knobs_pairwise_factor_alone_keeps_the_joiner_syncing() {
        for factor in knobs::pairwise_factors() {
            for level in 0..factor.levels() {
                pairwise_run(knobs::PairwiseRow::alone(factor, level));
            }
        }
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

    /// A serving node left out of I16 by the storage faults, with the joiner
    /// still syncing at GST, leaves fewer than three synced nodes watched;
    /// the joiner left out, a synced joiner, or no node left out, does not.
    #[test]
    fn a_faulted_server_beside_a_syncing_joiner_leaves_too_few_synced_nodes() {
        for server in 0..JOINER {
            assert!(too_few_synced(Some(server), false));
            assert!(!too_few_synced(Some(server), true));
        }
        for synced in [false, true] {
            assert!(!too_few_synced(Some(JOINER), synced));
            assert!(!too_few_synced(None, synced));
        }
    }

    /// The joiner is watched as any other node when its sync had finished at
    /// GST or its run holds it to a fixed tip, and otherwise waited for but
    /// not watched.
    #[test]
    fn joiner_is_watched_only_when_synced_or_held_to_a_fixed_tip() {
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
        let report = execute_with_schedule(input, pipeline, None, events, StorageIoPlan::OFF);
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

    /// A joiner reaches a fixed tip once its sync has finished and the height
    /// it holds is at least the serving tip. An engine holds the higher of
    /// what its current start applied and its own marshal's processed height;
    /// other engines' gauges do not count, and neither does a height an
    /// earlier start applied before it crashed. The serving tip counts only
    /// the serving nodes: a joiner that resumes below a height it applied
    /// before a crash holds only what it synced to, and a joiner is not held
    /// to a height a serving node lost in a crash.
    #[test]
    fn a_joiner_reaches_a_fixed_tip_when_synced_and_holding_it() {
        use crate::stateful::invariants::Applied;
        use commonware_consensus::types::Height;
        use commonware_cryptography::Hasher as _;

        let state = |synced, held| TipState {
            synced,
            held,
            tip: 5,
        };
        assert!(state(true, 5).reached());
        assert!(state(true, 6).reached());
        assert!(!state(true, 4).reached());
        assert!(!state(false, 5).reached());

        let apply = |node: &EngineObservations, height: u64| {
            node.record_applied(Applied {
                height: Height::new(height),
                view: View::new(height),
                root: Sha256::hash(&[&height.to_be_bytes()]),
                prune_floor: None,
                oldest_retained: None,
                fold: None,
            });
        };
        let start = |should_sync, resumed| invariants::Startup {
            requested: should_sync,
            should_sync,
            resumed,
            sync_height: None,
            floor_round: None,
            marshal_processed: None,
        };
        let processed =
            |node: usize, height: u64| format!("{PROCESSED_HEIGHT}{{index=\"{node}\"}} {height}\n");
        let done = format!("{SYNC_DONE}{{index=\"{JOINER}\"}} 1\n");
        let observations: Vec<EngineObservations> = (0..NUM_IDENTITIES)
            .map(|_| EngineObservations::new())
            .collect();
        let read = |metrics: &str| TipState::read(&observations, metrics);
        for height in 1..=5 {
            apply(&observations[0], height);
        }
        let joiner = &observations[JOINER];
        joiner.note_startup(start(true, false));

        let held = format!("{}{done}", processed(JOINER, 5));
        assert_eq!(gauge(&held, PROCESSED_HEIGHT, JOINER), Some(5));
        assert_eq!(
            read(&held),
            TipState {
                synced: true,
                held: 5,
                tip: 5
            }
        );
        assert_eq!(gauge(&done, PROCESSED_HEIGHT, JOINER), None);
        assert_eq!(read(&format!("{}{done}", processed(0, 9))).held, 0);
        assert!(!read(&processed(JOINER, 5)).synced);

        // The handoff applies height 5, and the joiner crashes before it is
        // durable: its next start resumes and completes at height 4.
        apply(joiner, 5);
        assert!(read(&done).reached());
        joiner.note_stopped();
        // The stopped engine's metrics have left the registry.
        assert_eq!(
            read(""),
            TipState {
                synced: false,
                held: 0,
                tip: 5
            }
        );
        joiner.note_startup(start(true, true));
        let resumed = format!("{}{done}", processed(JOINER, 4));
        assert_eq!(
            read(&resumed),
            TipState {
                synced: true,
                held: 4,
                tip: 5
            }
        );
        apply(joiner, 5);
        assert!(read(&resumed).reached());

        // Serving node 0 crashes before height 5 is durable and recovers at
        // height 4: no serving node holds 5, so neither the joiner's own 5
        // nor node 0's lost one is the tip, and a joiner at 4 reaches it.
        let serving = &observations[0];
        serving.note_stopped();
        serving.note_startup(start(false, false));
        // The joiner's current start still holds 5, which does not count.
        assert_eq!(
            read(&format!("{}{done}", processed(0, 4))),
            TipState {
                synced: true,
                held: 5,
                tip: 4
            }
        );
        joiner.note_stopped();
        joiner.note_startup(start(true, true));
        let recovered = format!("{}{}{done}", processed(0, 4), processed(JOINER, 4));
        assert_eq!(
            read(&recovered),
            TipState {
                synced: true,
                held: 4,
                tip: 4
            }
        );
        assert!(read(&recovered).reached());
        apply(serving, 5);
        assert!(!read(&recovered).reached());
        assert_eq!(read(&recovered).tip, 5);
    }

    /// Planted-fault control of a sync that stalls after GST: the joiner of
    /// the unpruned run with a fetch batch of one starts peer state sync with
    /// every link up and is still syncing at GST with no database fetch
    /// request made. Uncut, the fixed tip watches it and the run passes. Cut
    /// off once it has made one after the heal barrier, the moving tip waits
    /// for it without watching it, so the run passes, and the fixed tip fails
    /// it with [`FIXED_TIP_UNSYNCED`].
    #[test]
    fn a_sync_that_stalls_after_gst_fails_the_fixed_tip() {
        use crate::stateful::{liveness::LivenessOutcome, sizes};

        let run = |cut: Option<plant::Cut>, fixed_tip| {
            let _knobs = knobs::force(ClusterSettings::DEFAULT);
            let _sizes = sizes::force(sizes::Sizes::default());
            let _cut = cut.map(plant::cut);
            let _fixed_tip = plant::force_fixed_tip(fixed_tip);
            run_stateful_state_sync(input(3, 4, 1, 0, None, 0))
        };
        let stall = |fixed_tip| run(Some(plant::Cut::AfterFirstFetch), fixed_tip);

        let healed = run(None, true);
        println!("{healed}");
        assert!(
            matches!(
                healed.liveness,
                LivenessOutcome::Checked {
                    watched: 4,
                    excluded: None,
                    ..
                }
            ),
            "{healed}"
        );

        let started = |stalled: Option<plant::Stalled>| {
            assert!(
                matches!(
                    stalled,
                    Some(plant::Stalled {
                        syncing: Some(true),
                        fetches_at_gst: Some(0),
                        fetches: 1..
                    })
                ),
                "{stalled:?}"
            );
        };

        let moving = stall(false);
        println!("{moving}");
        started(plant::stalled());
        assert!(
            matches!(
                moving.liveness,
                LivenessOutcome::Checked {
                    watched: 3,
                    excluded: Some(LivenessSkip::SyncInProgress),
                    ..
                }
            ),
            "{moving}"
        );

        let message = runner::failure(|| stall(true));
        started(plant::stalled());
        assert!(message.starts_with(FIXED_TIP_UNSYNCED), "{message}");
    }

    /// A forced fixed-tip decision replaces the draw.
    #[test]
    fn a_forced_fixed_tip_replaces_the_draw() {
        let tape = tape(7);
        for forced in [false, true] {
            let _forced = plant::force_fixed_tip(forced);
            assert_eq!(draw_fixed_tip(&tape), forced);
        }
    }

    /// The unpruned run of [`late_joiner_syncs_and_hands_off`] with its
    /// joiner cut off from every other node as `cut` says, from before its
    /// start, under the fixed-tip decision `fixed_tip`.
    fn cut_joiner(cut: plant::Cut, fixed_tip: bool) -> RunReport {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _cut = plant::cut(cut);
        let _fixed_tip = plant::force_fixed_tip(fixed_tip);
        let report = run_stateful_state_sync(input(3, 4, 16, 0, None, 0));
        println!("{report}");
        report
    }

    /// Planted-fault control of the fixed tip. A joiner cut off until GST is
    /// still syncing at GST; held to a fixed tip, it syncs and is watched
    /// with the three serving nodes. A joiner cut off for the whole run never
    /// syncs: the moving tip waits for it without watching it, so the run
    /// passes, and the fixed tip fails it with [`FIXED_TIP_UNSYNCED`].
    #[test]
    fn a_joiner_that_never_syncs_fails_the_fixed_tip() {
        use crate::stateful::liveness::LivenessOutcome;

        let healed = cut_joiner(plant::Cut::UntilGst, true);
        assert!(
            matches!(
                healed.liveness,
                LivenessOutcome::Checked {
                    watched: 4,
                    excluded: None,
                    ..
                }
            ),
            "{healed}"
        );

        let moving = cut_joiner(plant::Cut::Always, false);
        assert!(
            matches!(
                moving.liveness,
                LivenessOutcome::Checked {
                    watched: 3,
                    excluded: Some(LivenessSkip::SyncInProgress),
                    ..
                }
            ),
            "{moving}"
        );

        let message = runner::failure(|| cut_joiner(plant::Cut::Always, true));
        assert!(message.starts_with(FIXED_TIP_UNSYNCED), "{message}");
    }

    /// A plan of `mode` on identity `victim` at a rate of 100% at the first
    /// restart, failing every operation when it fails a live one.
    fn storage_plan(mode: storage_io::StorageIoMode, victim: usize) -> StorageIoPlan {
        use storage_io::{Ops, RESTART_OPS, StorageIoMode};
        StorageIoPlan {
            mode,
            ops: match mode {
                StorageIoMode::IoError => Ops::ALL,
                StorageIoMode::IoErrorOnRestart => RESTART_OPS,
                StorageIoMode::Off | StorageIoMode::Bitflip => Ops::NONE,
            },
            rate: 100,
            victim_select: u8::try_from(victim).expect("an identity fits in u8"),
            trigger_step: 0,
            bit: 0,
        }
    }

    /// The unpruned run with one restart under `plan`, with `plant` planted.
    fn planned_run(plan: StorageIoPlan, plant: Option<storage_io::seams::Plant>) -> RunReport {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = plant.map(storage_io::seams::plant);
        let input = input(3, 4, 4, 1, None, 3);
        let pipeline = input.pipeline();
        execute_planned(input, pipeline, plan)
    }

    /// A run whose plan fails the storage of a serving node or of the joiner
    /// live or at a restart, or flips a bit of it at a crash, passes its
    /// checks and repeats.
    #[test]
    fn storage_faults_on_a_serving_node_or_the_joiner_repeat() {
        use storage_io::StorageIoMode;
        for victim in [0, JOINER] {
            for mode in [
                StorageIoMode::IoError,
                StorageIoMode::Bitflip,
                StorageIoMode::IoErrorOnRestart,
            ] {
                let plan = storage_plan(mode, victim);
                assert_eq!(planned_run(plan, None), planned_run(plan, None), "{plan}");
            }
        }
    }

    /// The decoder records what a pruned run with one restart records, oracle
    /// labels aside, with no plan and under a plan of each mode that acts, on
    /// a serving node or on the joiner, whose takeover of the event changes
    /// the identities the run takes down.
    #[test]
    fn the_decoder_records_what_a_run_records_under_each_storage_plan() {
        use storage_io::StorageIoMode;
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let plans = [
            StorageIoPlan::OFF,
            storage_plan(StorageIoMode::IoError, 0),
            storage_plan(StorageIoMode::Bitflip, 0),
            storage_plan(StorageIoMode::IoErrorOnRestart, 0),
            storage_plan(StorageIoMode::IoError, JOINER),
        ];
        for plan in plans {
            let planned = input(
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
            );
            let decoded = reach::plan_labels(|| record_planned_with_plan(&planned, plan));
            let executed = reach::plan_labels(|| {
                let pipeline = planned.pipeline();
                execute_planned(planned, pipeline, plan);
            });
            assert_eq!(
                decoded.contains_key(reach::labels::fault::STORAGE_IO_ACTIVE),
                !plan.is_mild(),
                "{plan}"
            );
            assert_eq!(decoded, executed, "{plan}");
        }
    }

    /// A run whose plan fails a removal or a resize of the joiner's storage
    /// while it syncs stops the joiner with its sync task, passes its checks
    /// and repeats.
    #[test]
    fn a_failure_of_the_joiner_while_it_syncs_repeats() {
        use storage_io::Ops;
        let plan = StorageIoPlan {
            ops: Ops::REMOVE.union(Ops::RESIZE),
            ..storage_plan(storage_io::StorageIoMode::IoError, JOINER)
        };
        let run = || {
            let _knobs = knobs::force(ClusterSettings::DEFAULT);
            let input = input(9, 2, 11, 1, None, 3);
            let pipeline = input.pipeline();
            let event = RestartEvent {
                delay: Duration::from_millis(650),
                victim: JOINER,
                downtime: Duration::from_millis(100),
            };
            let report = execute_with_schedule(input, pipeline, None, vec![event], plan);
            (report, storage_io::seams::last())
        };
        assert_eq!(run(), run(), "{plan}");
    }

    /// The control of the stop check on the joiner: a live failure of its
    /// storage that it swallows fails the run.
    #[test]
    fn a_swallowed_live_failure_of_the_joiner_fails_the_run() {
        let plan = storage_plan(storage_io::StorageIoMode::IoError, JOINER);
        let message = runner::failure(|| {
            planned_run(plan, Some(storage_io::seams::Plant::SwallowLiveFailure))
        });
        assert!(
            message.starts_with(storage_io::LIVE_FAILURE_SWALLOWED),
            "{message}"
        );
    }

    /// The message of the run of [`planned_run`] under `plan` with `plant`,
    /// its flips restricted to the victim's voter journal, which must fail.
    fn planned_failure(plan: StorageIoPlan, plant: storage_io::seams::Plant) -> String {
        let _journal = storage_io::seams::flip_journal();
        runner::failure(|| planned_run(plan, Some(plant)))
    }

    /// The control of the faulty restart on a serving node: a failure at its
    /// restart that it swallows fails the run.
    #[test]
    fn a_swallowed_restart_failure_of_a_serving_node_fails_the_run() {
        let plan = storage_plan(storage_io::StorageIoMode::IoErrorOnRestart, 0);
        let message = planned_failure(plan, storage_io::seams::Plant::SwallowRestartFailure);
        assert!(
            message.starts_with(storage_io::RESTART_FAILURE_SWALLOWED),
            "{message}"
        );
    }

    /// The control of the read-back on a serving node: a record of its
    /// journal's ground truth that returns changed fails the run.
    #[test]
    fn a_readback_that_changes_a_record_of_a_serving_node_fails_the_run() {
        let plan = storage_plan(storage_io::StorageIoMode::IoErrorOnRestart, 0);
        let message = planned_failure(plan, storage_io::seams::Plant::ReadbackChangesRecord);
        assert!(
            message.starts_with(storage_io::READBACK_DIVERGED),
            "{message}"
        );
    }

    /// The control of the judged flip on a serving node: a replay of its
    /// voter journal that lacks a record of a section the flip did not change
    /// fails the run.
    #[test]
    fn a_lost_record_of_an_unflipped_section_of_a_serving_node_fails_the_run() {
        let plan = storage_plan(storage_io::StorageIoMode::Bitflip, 0);
        let message = planned_failure(plan, storage_io::seams::Plant::FlipLosesUnflippedRecord);
        assert!(message.starts_with(storage_io::FLIP_DIVERGED), "{message}");
    }

    /// The control of the panic filter on the state-sync target: a panic
    /// outside the victim fails the run.
    #[test]
    fn a_stray_panic_fails_the_state_sync_run() {
        let plan = storage_plan(storage_io::StorageIoMode::IoError, JOINER);
        let message =
            runner::failure(|| planned_run(plan, Some(storage_io::seams::Plant::StrayPanic)));
        assert!(message.starts_with(storage_io::STRAY_PANIC), "{message}");
    }
}
