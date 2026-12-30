//! The whole-cluster torn-crash driver: the database-adapter restart cluster, crashed whole.
//!
//! Four correct identities run the real stack over the database backend the input selects, as
//! in the database-adapter target, but a crash takes down the whole runtime with all four
//! engines in it ([`torn_crash::run`]). A run crashes one to three times, each crash paced by
//! the progress of the victim of one restart event, and every unsynced write on every node's
//! partitions keeps a scattered subset of its bytes or none, as the phase's crash plan draws.
//! A restart that aborts one engine inside a runtime never tears a write.
//!
//! A phase draws its plan and arms it before its engines start, so every write the phase issues
//! carries the plan's fault. Only plain data crosses a crash: the identities, their schemes, the
//! genesis block, the observations, the schedule, the next crash's index and the plans so far.
//! The next phase rebuilds the network and starts all four engines again on the crashed storage.
//!
//! The last phase arms no plan, starts all four engines with every storage fault off, and ends
//! the run as the restart target's post-GST recovery does, its heal barrier being GST. A run
//! that does not prune asserts post-GST liveness (I16) over all four nodes. A run that prunes is
//! safety-only, since every identity crashed ([`liveness::classify_prune_mode`]), and waits for
//! every node to apply one height above its baseline at GST, at most
//! [`liveness::SAFETY_TAIL_WINDOW`], so the end-of-run checks see its state after the last crash.
//! I17 and the safety checks run before a missed post-GST window fails I16.

use super::{
    NUM_IDENTITIES, PublicKey, Scheme,
    app::Block,
    backend::{
        Any, Backend, Current, ImmutableCompact, ImmutableStandard, KeylessCompact, KeylessStandard,
    },
    input::{DatabaseKind, PruneControls, StatefulDbRestartsFuzzInput},
    invariants::{self, EngineObservations},
    knobs::ClusterSettings,
    liveness::{self, HealMode, HealNetwork, TargetPolicy},
    marshal::Standard,
    reach,
    runner::{self, Cluster, CorrectEngine, NodeConfig, RestartEvent, RunReport},
    stack::PipelineConfig,
    storage_io::StorageIoPlan,
    torn_crash::{self, Phase, TornCrash},
    trace_oracle, yielding_sync,
};
use commonware_consensus::types::View;
use commonware_runtime::{deterministic, telemetry::traces::collector::TraceStorage};
use commonware_utils::FuzzRng;
use std::{collections::BTreeSet, sync::Arc, time::Duration};

/// Label this driver reports under.
const TARGET: &str = "glue-stateful-torn-crash-db";

/// The shortest delay a restart event draws ([`runner::restart_schedule`]).
const MIN_RESTART_DELAY_MS: u64 = 50;

/// libFuzzer entry point.
pub fn fuzz_stateful_cert_mock_torn_crash_db(input: StatefulDbRestartsFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    let controls = format!(
        "{input:?} {} {}",
        input.pipeline(),
        ClusterSettings::draw(&raw_bytes)
    );
    runner::report_input(&controls, &raw_bytes, || run_stateful_torn_crash_db(input));
}

/// Run one schedule of whole-cluster crashes over the selected database backend and return
/// what it measured.
///
/// A run is fully determined by its input bytes.
pub fn run_stateful_torn_crash_db(input: StatefulDbRestartsFuzzInput) -> RunReport {
    match input.database {
        DatabaseKind::Any => execute::<Any>(input),
        DatabaseKind::Current => execute::<Current>(input),
        DatabaseKind::ImmutableStandard => execute::<ImmutableStandard>(input),
        DatabaseKind::ImmutableCompact => execute::<ImmutableCompact>(input),
        DatabaseKind::KeylessStandard => execute::<KeylessStandard>(input),
        DatabaseKind::KeylessCompact => execute::<KeylessCompact>(input),
    }
}

/// The heal mode of a run of `input` under the cluster settings `cluster`.
/// Every identity crashes with the runtime, so every one can fall behind a
/// prune floor.
fn heal_mode(input: &StatefulDbRestartsFuzzInput, cluster: &ClusterSettings) -> HealMode {
    liveness::apply_settings(
        liveness::classify_prune_mode(false, false, input.prune.is_some(), NUM_IDENTITIES as usize),
        cluster,
    )
}

/// Records what a run of `input` over the backend labelled `backend` decides
/// before its runtime starts: its pipeline `pipeline`, its crash schedule
/// `events` and its heal mode `mode`. Each crash is of the whole runtime and
/// draws its torn plan when it runs ([`TornCrash::draw`]).
fn record_modes(
    backend: &'static str,
    input: &StatefulDbRestartsFuzzInput,
    pipeline: PipelineConfig,
    events: &[RestartEvent],
    mode: HealMode,
) {
    reach::Plan {
        driver: reach::labels::glue::DRIVER_TORN_CRASH,
        backend,
        pipeline,
        term_length: input.term_length,
        prune: reach::Prune::of(input.prune.is_some(), false, NUM_IDENTITIES as usize),
        restarts: events.len(),
        torn: true,
        storage: StorageIoPlan::OFF,
        mode,
    }
    .record();
}

/// Records what [`run_stateful_torn_crash_db`] decides for `input` before its
/// runtime starts, as [`execute`] records it. Nothing starts.
pub(super) fn record_planned(input: &StatefulDbRestartsFuzzInput) {
    let events = runner::tape_schedule(&input.raw_bytes, input.restarts);
    let mode = heal_mode(input, &ClusterSettings::draw(&input.raw_bytes));
    record_modes(
        reach::database(input.database),
        input,
        input.pipeline(),
        &events,
        mode,
    );
}

/// What every phase of a run reads.
struct Settings {
    input: StatefulDbRestartsFuzzInput,
    pipeline: PipelineConfig,
    /// The engine settings of every node, kept across crashes.
    cluster: ClusterSettings,
    mode: HealMode,
    window: Duration,
    /// The drawn restart schedule, which the first phase puts in the carry.
    events: Vec<RestartEvent>,
    trace: TraceStorage,
}

/// What crosses a runtime crash: plain data only, so no context, task handle or channel of the
/// crashed runtime reaches the next one.
struct Carry {
    participants: Arc<[PublicKey]>,
    schemes: Vec<Scheme>,
    genesis: Block<Standard>,
    observations: Vec<EngineObservations>,
    /// The restart schedule, one event per crash.
    events: Vec<RestartEvent>,
    /// The index in `events` of the crash the next phase paces.
    next_crash: usize,
    /// The plan of every crash phase so far.
    crashes: Vec<TornCrash>,
}

fn execute<B: Backend>(input: StatefulDbRestartsFuzzInput) -> RunReport {
    let pipeline = input.pipeline();
    let events = runner::tape_schedule(&input.raw_bytes, input.restarts);
    let cluster = ClusterSettings::draw(&input.raw_bytes);
    let mode = heal_mode(&input, &cluster);
    record_modes(reach::backend::<B>(), &input, pipeline, &events, mode);
    let window = liveness::phase_window(
        mode,
        cluster.window_scale(),
        liveness::post_gst_window(input.term_length, input.required_heights),
    );
    let entropy = input.raw_bytes.clone();
    let config = deterministic::Config::new()
        .with_rng(FuzzRng::new(entropy.clone()))
        .with_timeout(Some(liveness::runtime_timeout(
            latest_gst(events.len()),
            window,
        )));
    // Crashes land while syncs wait, so they can tear the writes those syncs cover.
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let _sizes = super::sizes::arm(&entropy);
    runner::note_restarts(format!("{events:?}"));
    trace_oracle::run_with_oracle(|trace| {
        let settings = Settings {
            input,
            pipeline,
            cluster,
            mode,
            window,
            events,
            trace,
        };
        torn_crash::run(deterministic::Runner::new(config), |context, carry| {
            phase::<B>(context, &settings, carry)
        })
    })
}

/// The latest GST of a run of `crashes` crashes: each crash phase waits at most
/// [`runner::MAX_RESTART_WAIT`] for its victim's progress and then for its plan's wait, at most
/// one sync's suspension, with [`liveness::PHASE_BOUND_MARGIN`] for the phases' network setups
/// and engine starts.
fn latest_gst(crashes: usize) -> Duration {
    let plan_wait = Duration::from_millis(u64::from(yielding_sync::SYNC_SUSPEND_TURNS));
    (runner::MAX_RESTART_WAIT + plan_wait)
        .saturating_mul(u32::try_from(crashes).expect("a schedule has at most MAX_RESTARTS events"))
        + liveness::PHASE_BOUND_MARGIN
}

/// The heights the victim of a restart event drawn with `delay` applies before its crash: one,
/// and one more per [`runner::DELAY_MS_PER_HEIGHT`] of the delay past [`MIN_RESTART_DELAY_MS`],
/// as the restart driver paces a restart.
fn paced_heights(delay: Duration) -> u64 {
    1 + (delay.as_millis() as u64).saturating_sub(MIN_RESTART_DELAY_MS)
        / runner::DELAY_MS_PER_HEIGHT
}

/// One runtime of a run: a crash phase while restart events remain, the final phase after.
async fn phase<B: Backend>(
    mut context: deterministic::Context,
    settings: &Settings,
    carry: Option<Carry>,
) -> Phase<Carry, RunReport> {
    let (events, next_crash, mut crashes) = match &carry {
        None => (settings.events.clone(), 0, Vec::new()),
        Some(carry) => (
            carry.events.clone(),
            carry.next_crash,
            carry.crashes.clone(),
        ),
    };
    // A write takes its fault when it is issued, so the plan is armed before any engine runs. It
    // is printed first, so a failure in this phase names it.
    let plan = (next_crash < events.len()).then(|| {
        let plan = TornCrash::draw(&mut context, yielding_sync::SYNC_SUSPEND_TURNS);
        crashes.push(plan);
        runner::note_restarts(format!("{events:?} crashes={crashes:?}"));
        plan.arm(&context);
        plan
    });
    let (cluster, mut carry) = match carry {
        None => {
            let cluster = runner::setup::<B, Standard>(&mut context).await;
            let carry = Carry {
                participants: cluster.participants.clone(),
                schemes: cluster.schemes.clone(),
                genesis: cluster.genesis.clone(),
                observations: (0..NUM_IDENTITIES)
                    .map(|_| EngineObservations::new())
                    .collect(),
                events,
                next_crash: 0,
                crashes,
            };
            (cluster, carry)
        }
        Some(mut carry) => {
            carry.crashes = crashes;
            let oracle = runner::network(&context, &carry.participants).await;
            let cluster = Cluster {
                participants: carry.participants.clone(),
                schemes: carry.schemes.clone(),
                oracle,
                genesis: carry.genesis.clone(),
            };
            (cluster, carry)
        }
    };

    let input = &settings.input;
    let pipeline = settings.pipeline;
    let nodes = runner::note_settings(settings.cluster.nodes(pipeline, input.term_length));
    let prune = input.prune.map(PruneControls::config);
    let mut correct = Vec::with_capacity(carry.observations.len());
    for (index, node) in carry.observations.iter().enumerate() {
        correct.push(
            CorrectEngine::<B, Standard, _>::start(
                &context,
                &cluster,
                index,
                NodeConfig::round_robin(input.term_length, prune, pipeline, nodes[index]),
                node.clone(),
            )
            .await,
        );
    }

    if let Some(plan) = plan {
        let event = carry.events[carry.next_crash];
        let victim = &carry.observations[event.victim];
        let target = victim.max_applied() + paced_heights(event.delay);
        runner::wait_for_progress(&context, runner::MAX_RESTART_WAIT, || {
            victim.max_applied() >= target
        })
        .await;
        plan.wait(&context).await;
        // Every phase runs on a network of its own, so each phase is checked
        // before its network ends with the crash.
        invariants::check_no_correct_blocked(&cluster.oracle, &cluster.participants, None).await;
        runner::check_engines_running(&mut correct, None);
        for node in &carry.observations {
            let live = node.live();
            node.note_stopped();
            node.note_restart(live);
            node.clear_waiters();
        }
        carry.next_crash += 1;
        return Phase::Crash(carry);
    }

    // Post-GST recovery (R8's Phase 2): every node restarted on the crashed storage at once, with
    // storage faults off.
    let watched: Vec<usize> = correct.iter().map(|node| node.engine).collect();
    let crashed: BTreeSet<usize> = watched.iter().copied().collect();
    let mut heal = liveness::end_fault_phase(
        &context,
        HealNetwork {
            oracle: &cluster.oracle,
            participants: &cluster.participants,
            link: &runner::LINK,
        },
        &watched,
        &carry.observations,
        settings.mode,
        TargetPolicy::AdvanceGlobalMax {
            required: u64::from(input.required_heights),
        },
    )
    .await;
    heal.mark_restarted(&crashed, settings.mode, input.prune.is_some());
    let window = liveness::Phase {
        failure: liveness::NO_PROGRESS_AFTER_GST,
        name: "torn-crash-post-gst",
        since: heal.at,
        window: settings.window,
        mode: settings.mode,
    };
    let wait = liveness::wait_post_gst(
        &context,
        &window,
        &heal,
        &carry.observations,
        usize::from(input.required_heights),
        View::zero(),
        || format!(" {pipeline}"),
    )
    .await;

    trace_oracle::check(&settings.trace);
    invariants::check_no_correct_blocked(&cluster.oracle, &cluster.participants, None).await;
    runner::check_engines_running(&mut correct, None);
    let counts = runner::check_invariants(&correct, &carry.observations, &cluster.genesis, prune);
    let (outcome, liveness) = wait.finish();
    Phase::Done(runner::build_report::<B, Standard>(
        TARGET, pipeline, outcome, liveness, counts,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{
        backend::plant::{self, Reported, Workload},
        knobs,
        liveness::{LivenessOutcome, LivenessSkip, shares},
    };
    use commonware_consensus::types::TermLength;
    use commonware_macros::test_group;
    use commonware_utils::NZU32;

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// Prune every height and retain one marshal block beyond the acknowledgement window.
    const PRUNE: PruneControls = PruneControls {
        maintenance_interval: 1,
        retained_marshal_blocks: 1,
        retained_qmdb_blocks: 0,
    };

    fn input(
        database: DatabaseKind,
        restarts: u8,
        prune: bool,
        seed: u8,
    ) -> StatefulDbRestartsFuzzInput {
        StatefulDbRestartsFuzzInput {
            database,
            required_heights: 3,
            term_length: TermLength::new(NZU32!(1)),
            restarts,
            prune: prune.then_some(PRUNE),
            raw_bytes: tape(seed),
        }
    }

    /// The empty input decodes to a run that completes without a panic.
    #[test]
    fn the_empty_input_runs() {
        run_stateful_torn_crash_db(StatefulDbRestartsFuzzInput::decode(&[]));
    }

    /// I6: a replayed input fails, or passes, identically, pruned and unpruned.
    #[test]
    fn replay_is_reproducible() {
        for prune in [false, true] {
            let first = run_stateful_torn_crash_db(input(DatabaseKind::Current, 2, prune, 7));
            let second = run_stateful_torn_crash_db(input(DatabaseKind::Current, 2, prune, 7));
            assert_eq!(first, second, "replaying an input changed what it measured");
        }
    }

    /// A planted control of the liveness check on whole-cluster crashes: node
    /// 1's block dissemination engine ends once node 1 applied a height, in
    /// the run's one crash phase, so the check before the crash fails the
    /// run, and then, in a second run, in the final phase, so the check at the
    /// end of the run fails it. The same run passes unplanted.
    #[test]
    fn actor_liveness_fails_an_ended_dissemination_engine_before_a_crash_and_at_the_end() {
        use crate::stateful::stack::plant::{Actor, Ended, end};
        let control = || run_stateful_torn_crash_db(input(DatabaseKind::Any, 1, false, 0));
        let _ = control();
        for start in [0, 1] {
            let message = {
                let _planted = end(Ended {
                    engine: 1,
                    actor: Actor::Dissemination,
                    start,
                });
                runner::failure(control)
            };
            assert!(
                message.starts_with(runner::ACTOR_LIVENESS),
                "start {start}: {message}"
            );
        }
    }

    /// Every backend, unpruned and pruned, holds every invariant across whole-cluster crashes:
    /// every run crashes and restarts its nodes, and the runs together arm at least one torn
    /// crash. An unpruned run checks I16 over all four nodes; a pruned one is safety-only.
    #[test]
    fn every_backend_survives_torn_cluster_crashes() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let armed = torn_crash::torn_crashes();
        for (index, database) in DatabaseKind::ALL.into_iter().enumerate() {
            for prune in [false, true] {
                let report = run_stateful_torn_crash_db(input(database, 2, prune, index as u8));
                println!("{report}");
                assert!(report.counts.restarts > 0, "{report}");
                if prune {
                    assert_eq!(
                        report.liveness,
                        LivenessOutcome::Skipped(LivenessSkip::PruneEnabled),
                        "{report}"
                    );
                } else {
                    assert!(
                        matches!(
                            report.liveness,
                            LivenessOutcome::Checked {
                                watched: 4,
                                excluded: None,
                                ..
                            }
                        ),
                        "{report}"
                    );
                }
            }
        }
        assert!(
            torn_crash::torn_crashes() > armed,
            "no crash of the runs armed a tear"
        );
    }

    /// A planted control of I16: an unpruned run that passes unplanted fails with
    /// `I16 violated:` once one node is isolated at GST. The run requires the most heights, so
    /// its post-GST target lies heights above any block a node already holds at GST, which an
    /// isolated node could still apply. With a workload fault (I14) planted on the same stalled
    /// run, the safety checks run first and it fails with `I14 violated:`.
    #[test_group("slow")]
    #[test]
    fn a_node_isolated_after_the_crashes_fails_i16_after_the_safety_checks() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let control = || StatefulDbRestartsFuzzInput {
            required_heights: crate::stateful::MAX_REQUIRED_HEIGHTS,
            ..input(DatabaseKind::Any, 1, false, 0)
        };
        let report = run_stateful_torn_crash_db(control());
        assert!(
            matches!(report.liveness, LivenessOutcome::Checked { watched: 4, .. }),
            "{report}"
        );

        let stalled = || {
            let _planted = plant::report(Reported::StallAfterGst(0));
            runner::failure(|| run_stateful_torn_crash_db(control()))
        };
        let message = stalled();
        assert!(message.starts_with("I16 violated:"), "{message}");

        let safety_first = {
            let _workload = plant::arm(Workload::DebitOnly(2));
            stalled()
        };
        assert!(safety_first.starts_with("I14 violated:"), "{safety_first}");
    }

    /// The heal modes of uniformly drawn inputs, by cause: every reason the
    /// target checks safety only occurs, and liveness is checked on the share
    /// the draws give, within [`shares::TOLERANCE`]: unpruned (1/2) with
    /// liveness-safe settings (49/64), 38.3 %.
    #[test]
    fn heal_mode_shares() {
        let shares = shares::Shares::of(shares::inputs().map(|bytes| {
            let input = StatefulDbRestartsFuzzInput::decode(&bytes);
            heal_mode(&input, &ClusterSettings::draw(&input.raw_bytes))
        }));
        println!("{shares}");
        for cause in ["progress", "prune-enabled", "aggressive-knobs"] {
            assert!(shares.percent(cause) > 0.0, "{cause}: {shares}");
        }
        shares.assert_near("progress", 100.0 * (1.0 / 2.0) * (49.0 / 64.0));
    }
}
