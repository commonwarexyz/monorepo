//! The restart driver: four correct identities, no byzantine behaviour.
//!
//! Every identity runs one engine of the correct application, the network is
//! whole for the whole run, and the only fault is environmental: correct
//! identities are crashed and restarted on a schedule drawn from the tape, each
//! restart paced by its victim's progress ([`runner::paced_restarts`]). A
//! restart retains the node's storage, so the rebuilt engine reconciles its
//! database set against marshal's processed anchor and comes back with an empty
//! pending map, forcing lazy recovery on its next proposal or verification.
//!
//! Because every node here is correct, the invariants are checked over all four.
//! Every node runs the standard marshal.
//!
//! Post-GST liveness (I16) follows [`liveness::classify_prune_mode`] over the
//! victims of the restart schedule, which is drawn before the runtime starts.
//! On the clogged target, clogs or slow links that persist past GST keep the
//! run safety-only, and so does any armed on a pruned run. Otherwise an
//! unpruned run is held to it over all four nodes; a pruned run over the
//! never-crashed nodes when at most one identity restarted, that one waited
//! for but not watched; and a pruned run that restarted more than one identity
//! is safety-only. A safety-only run waits for every restarted node to apply
//! one height above its baseline at GST, at most
//! [`liveness::SAFETY_TAIL_WINDOW`], so the end-of-run checks see its state
//! after the restart.
//!
//! The database-adapter targets also draw a storage fault plan from the tape
//! ([`storage_io::StorageFaults`]): its victim takes over one restart event
//! and counts as restarted, and its faults hit that identity's storage alone.
//! After a flip of one of the victim's blobs, a failed read-back that left it
//! down, or with a failure that had not reached its code at GST, the other
//! three nodes are held to I16 without it, and the heal at GST does not wait
//! for it to read its messages. An off plan, the restart target's always,
//! changes nothing.
//!
//! A run with an off plan lays its nodes out over the hosts of one
//! orchestrated runtime ([`hosts`]): each node runs on a host of its own, and
//! a restart crashes the victim's host behind the crash barrier, which tears
//! the victim's unsynced writes under its host's plan while the other nodes
//! keep running. A run with a plan restarts a victim by aborting its engine
//! inside one runtime, where its storage fault plan decides what fails.

use super::{
    NUM_IDENTITIES,
    backend::{Any, Backend},
    hosts::{self, Hosts},
    input::{PruneControls, StatefulRestartsFuzzInput},
    invariants::{self, EngineObservations},
    knobs::ClusterSettings,
    liveness::{self, HealMode, HealNetwork, Phase, TargetPolicy, WaitResult},
    marshal::Standard,
    reach,
    run_digest::RecordedRunner as _,
    runner::{self, CorrectEngine, NodeConfig, RestartEvent, RunReport},
    stack::{self, PipelineConfig},
    storage_io::{self, StorageFaults, StorageIoPlan},
    trace_oracle, yielding_sync,
};
use commonware_consensus::types::View;
use commonware_runtime::{
    deterministic::{self, World},
    telemetry::traces::collector::TraceStorage,
};
use commonware_utils::FuzzRng;
use std::{collections::BTreeSet, time::Duration};

/// Label this driver reports under.
const TARGET: &str = "glue-stateful-restarts";

/// libFuzzer entry point.
pub fn fuzz_stateful_cert_mock_restarts(input: StatefulRestartsFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    let controls = format!(
        "{input:?} {} {}",
        input.pipeline(),
        ClusterSettings::draw(&raw_bytes)
    );
    runner::report_input(&controls, &raw_bytes, || run_stateful_restarts(input));
}

/// Run one restart schedule and return what it measured.
///
/// A run is fully determined by its input bytes.
pub fn run_stateful_restarts(input: StatefulRestartsFuzzInput) -> RunReport {
    execute::<Any>(TARGET, input)
}

/// Run one restart schedule over the cluster of four correct nodes, every one
/// of them managing a database of backend `B`.
///
/// The database-adapter driver shares this with the restart driver: only the
/// backend differs, and with it the database factory, the valid workload, and
/// the commitment conversion. A run is fully determined by its input bytes.
pub(super) fn execute<B: Backend>(
    target: &'static str,
    input: StatefulRestartsFuzzInput,
) -> RunReport {
    let pipeline = input.pipeline();
    execute_with_pipeline::<B>(target, input, pipeline)
}

/// [`execute`] under the storage fault plan `plan`: the database-adapter
/// targets' run, under the plan their tape draws ([`StorageIoPlan::draw`]).
pub(super) fn execute_with_plan<B: Backend>(
    target: &'static str,
    input: StatefulRestartsFuzzInput,
    plan: StorageIoPlan,
) -> RunReport {
    let pipeline = input.pipeline();
    let events = schedule(&input);
    execute_planned::<B>(target, input, pipeline, events, plan)
}

pub(super) fn execute_with_pipeline<B: Backend>(
    target: &'static str,
    input: StatefulRestartsFuzzInput,
    pipeline: PipelineConfig,
) -> RunReport {
    let events = schedule(&input);
    execute_with_schedule::<B>(target, input, pipeline, events)
}

/// The restart schedule the input draws.
fn schedule(input: &StatefulRestartsFuzzInput) -> Vec<RestartEvent> {
    runner::tape_schedule(&input.raw_bytes, input.restarts)
}

/// [`execute_with_pipeline`] with the restart schedule `events` in place of
/// the one the input draws.
fn execute_with_schedule<B: Backend>(
    target: &'static str,
    input: StatefulRestartsFuzzInput,
    pipeline: PipelineConfig,
    events: Vec<RestartEvent>,
) -> RunReport {
    execute_planned::<B>(target, input, pipeline, events, StorageIoPlan::OFF)
}

/// [`execute_with_schedule`] under the storage fault plan `plan`, whose victim
/// takes over one of `events` before the run's mode is decided.
fn execute_planned<B: Backend>(
    target: &'static str,
    input: StatefulRestartsFuzzInput,
    pipeline: PipelineConfig,
    mut events: Vec<RestartEvent>,
    plan: StorageIoPlan,
) -> RunReport {
    let (faults, _scope) =
        StorageFaults::arm(plan, &input.raw_bytes, &mut events, stack::partitions::<B>);
    let planned = !faults.plan().is_mild();
    #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
    let (drain, fault_window) = (
        super::net_faults::drain_bound(&runner::LINK),
        super::net_faults::fault_window_without_restarts(events.len()),
    );
    #[cfg(not(feature = "stateful-cert-mock-restarts-db-clog"))]
    let (drain, fault_window) = (Duration::ZERO, Duration::ZERO);
    let restarted = liveness::prune_vulnerable(&events);
    let settings = ClusterSettings::draw(&input.raw_bytes);
    let mode = heal_mode(&input, &restarted, &settings);
    record_modes(
        reach::backend::<B>(),
        &input,
        pipeline,
        &events,
        &restarted,
        faults.plan(),
        mode,
    );
    let window = liveness::phase_window(
        mode,
        settings.window_scale(),
        liveness::post_gst_window(input.term_length, input.required_heights),
    );
    let latest_gst = runner::latest_restart_phase(
        u8::try_from(events.len()).expect("a schedule has at most MAX_RESTARTS events"),
    ) + fault_window
        + drain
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
    // Every engine restarts, so its syncs wait and a crash can land in one.
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let _sizes = super::sizes::arm(&entropy);
    let schedule = Schedule {
        events,
        restarted,
        faults,
        fault_window,
    };
    trace_oracle::run_with_oracle(|trace| {
        let runner = deterministic::Runner::new(config);
        if planned {
            return runner.start_recorded(|context| {
                run::<B>(
                    context, None, target, input, schedule, pipeline, settings, mode, window, trace,
                )
            });
        }
        runner.orchestrate_recorded(|world| async move {
            let context = world.host(hosts::SIMULATOR).context();
            run::<B>(
                context,
                Some(world),
                target,
                input,
                schedule,
                pipeline,
                settings,
                mode,
                window,
                trace,
            )
            .await
        })
    })
}

/// Whether the network plans armed on this thread persist past GST, and
/// whether any is armed.
#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
fn network_plans() -> (bool, bool) {
    (
        super::net_faults::persistent_degraded(),
        super::net_faults::any_armed(),
    )
}

/// No network plan is armed without the clogged target.
#[cfg(not(feature = "stateful-cert-mock-restarts-db-clog"))]
const fn network_plans() -> (bool, bool) {
    (false, false)
}

/// The heal mode of a run of `input` whose restart schedule takes down the
/// identities `restarted`, under the cluster settings `settings` and the
/// network plans armed on this thread.
fn heal_mode(
    input: &StatefulRestartsFuzzInput,
    restarted: &BTreeSet<usize>,
    settings: &ClusterSettings,
) -> HealMode {
    let (net_persistent, net_any) = network_plans();
    liveness::apply_settings(
        liveness::classify_prune_mode(
            net_persistent,
            net_any,
            input.prune.is_some(),
            restarted.len(),
        ),
        settings,
    )
}

/// Records what a run of `input` over the backend labelled `backend` decides
/// before its runtime starts: its pipeline `pipeline`, its restart schedule
/// `events`, which takes down the identities `restarted`, its storage fault
/// plan `storage` and its heal mode `mode`, under the network plans armed on
/// this thread.
fn record_modes(
    backend: &'static str,
    input: &StatefulRestartsFuzzInput,
    pipeline: PipelineConfig,
    events: &[RestartEvent],
    restarted: &BTreeSet<usize>,
    storage: StorageIoPlan,
    mode: HealMode,
) {
    reach::Plan {
        driver: reach::labels::glue::DRIVER_RESTARTS,
        backend,
        pipeline,
        term_length: input.term_length,
        prune: reach::Prune::of(input.prune.is_some(), network_plans().1, restarted.len()),
        restarts: events.len(),
        torn: false,
        storage,
        mode,
    }
    .record();
}

/// Records what a run of `input` under the storage fault plan `plan` over the
/// backend labelled `backend` decides before its runtime starts, as
/// [`execute_planned`] records it, under the network plans armed on this
/// thread. Nothing starts.
pub(super) fn record_planned(
    backend: &'static str,
    input: &StatefulRestartsFuzzInput,
    plan: StorageIoPlan,
) {
    let mut events = schedule(input);
    let (faults, _scope) = StorageFaults::arm(plan, &input.raw_bytes, &mut events, |_| Vec::new());
    let restarted = liveness::prune_vulnerable(&events);
    let settings = ClusterSettings::draw(&input.raw_bytes);
    let mode = heal_mode(input, &restarted, &settings);
    record_modes(
        backend,
        input,
        input.pipeline(),
        &events,
        &restarted,
        faults.plan(),
        mode,
    );
}

/// The heal mode a run of `input` under its tape's storage fault plan
/// ([`execute_with_plan`]) decides before it starts, under the network plans
/// armed on this thread: after the plan's victim takes over its event, which
/// no storage partition decides.
#[cfg(test)]
pub(super) fn planned_heal_mode(input: &StatefulRestartsFuzzInput) -> HealMode {
    let mut events = schedule(input);
    let (_faults, _scope) = StorageFaults::arm(
        StorageIoPlan::draw(&input.raw_bytes),
        &input.raw_bytes,
        &mut events,
        |_| Vec::new(),
    );
    heal_mode(
        input,
        &liveness::prune_vulnerable(&events),
        &ClusterSettings::draw(&input.raw_bytes),
    )
}

/// A restart schedule, its distinct victims, its storage faults, and how
/// long a run without restarts keeps its clogs and slow links
/// (`net_faults::fault_window_without_restarts`).
struct Schedule {
    events: Vec<RestartEvent>,
    restarted: BTreeSet<usize>,
    faults: StorageFaults,
    fault_window: Duration,
}

/// The restart run in `context`: on the hosts of `world` when it is given,
/// the network and the driver on the simulator host that `context` belongs
/// to, or else every node in `context`'s runtime.
#[allow(clippy::too_many_arguments)]
async fn run<B: Backend>(
    mut context: deterministic::Context,
    world: Option<World>,
    target: &'static str,
    input: StatefulRestartsFuzzInput,
    schedule: Schedule,
    pipeline: PipelineConfig,
    settings: ClusterSettings,
    mode: HealMode,
    window: Duration,
    trace: TraceStorage,
) -> RunReport {
    let cluster = runner::setup::<B, Standard>(&mut context).await;
    let nodes = runner::note_settings(settings.nodes(pipeline, input.term_length));
    let prune = input.prune.map(PruneControls::config);

    let observations: Vec<EngineObservations> = (0..NUM_IDENTITIES as usize)
        .map(|_| EngineObservations::new())
        .collect();
    let hosts = world.map(|world| {
        Hosts::start(
            &world,
            cluster.oracle.clone(),
            cluster.participants.clone(),
            &input.raw_bytes,
        )
    });
    let mut correct = Vec::with_capacity(observations.len());
    for (index, node) in observations.iter().enumerate() {
        let config = NodeConfig::round_robin(input.term_length, prune, pipeline, nodes[index]);
        correct.push(match &hosts {
            Some(hosts) => {
                CorrectEngine::<B, Standard, _>::start_on(
                    hosts,
                    &cluster,
                    index,
                    config,
                    node.clone(),
                )
                .await
            }
            None => {
                CorrectEngine::<B, Standard, _>::start(
                    &context,
                    &cluster,
                    index,
                    config,
                    node.clone(),
                )
                .await
            }
        });
    }

    // The clogs of a clogged run start at its first applied height.
    #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
    super::net_faults::open_on_progress(&context, &observations);

    // Phases 0 and 1: the scheduler paces and executes restarts one at a time,
    // so at most one correct identity is ever down.
    let Schedule {
        events,
        mut restarted,
        mut faults,
        fault_window,
    } = schedule;
    if faults.plan().is_mild() {
        runner::note_restarts(format!("{events:?}"));
    } else {
        runner::note_restarts(format!("{events:?} {}", faults.plan()));
    }
    faults
        .paced_restarts(&context, &cluster, &mut correct, &observations, events)
        .await;
    #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
    super::net_faults::hold_without_restarts(&context, fault_window).await;
    #[cfg(not(feature = "stateful-cert-mock-restarts-db-clog"))]
    let _ = fault_window;
    // A victim on a flipped blob, or with a failure that had not reached its
    // code at GST, may stop on it at any time: the other three, a quorum, are
    // held to I16 without it.
    if let Some(unwatched) = faults.unwatched() {
        restarted.remove(&unwatched);
    }

    // Phase 2: heal barrier, fresh post-heal baselines, and bounded recovery.
    // A heal at GST that leaves a watched node blind fails I16, raised after
    // the end-of-run safety checks.
    let watched = faults.watched(correct.iter().map(|node| node.engine));
    #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
    let blind = if super::net_faults::temporary_degraded() {
        let drained: Vec<_> = watched
            .iter()
            .map(|engine| cluster.participants[*engine].clone())
            .collect();
        super::net_faults::heal_at_gst(
            &context,
            &cluster.oracle,
            &cluster.participants,
            &drained,
            &runner::LINK,
            mode,
        )
        .await
    } else {
        None
    };
    #[cfg(not(feature = "stateful-cert-mock-restarts-db-clog"))]
    let blind: Option<String> = None;
    let wait = if let Some(stall) = blind {
        WaitResult::Stalled(format!("{stall} {pipeline}"))
    } else {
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
        heal.mark_restarted(&restarted, mode, input.prune.is_some());
        let phase = Phase {
            failure: liveness::NO_PROGRESS_AFTER_GST,
            name: "restarts-post-gst",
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
        #[cfg(test)]
        seams::record(seams::Wait {
            waited: commonware_runtime::Clock::current(&context)
                .duration_since(heal.at)
                .unwrap_or(Duration::ZERO),
            nodes: heal
                .watches
                .iter()
                .map(|watch| seams::Recovered {
                    node: watch.node,
                    baseline: watch.baseline,
                    applied: observations[watch.node].max_applied(),
                })
                .collect(),
        });
        wait
    };

    #[cfg(test)]
    storage_io::seams::release_at_end(&context, &cluster.oracle, &cluster.participants).await;
    // The storage faults are judged first: a failure that has not reached the
    // victim's code by then is dropped with the victim's crash, so none
    // reaches it unjudged. The checks after the last await see every stop,
    // panic, block and event of the run.
    faults.check_end(&context, &mut correct).await;
    #[cfg(test)]
    storage_io::seams::release_after_end(&context).await;
    invariants::check_no_correct_blocked(&cluster.oracle, &cluster.participants, None).await;
    faults.check_settled(&mut correct);
    runner::check_engines_running(&mut correct, Some(&faults));
    #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
    super::net_faults::check_ingress(
        || {
            hosts.as_ref().map_or_else(
                || commonware_runtime::Metrics::encode(&context),
                |hosts| hosts.metrics(&context),
            )
        },
        &watched,
        commonware_consensus_fuzz_core::ingress::Sample::Required,
    );
    trace_oracle::check(&trace);
    let counts = runner::check_invariants(&correct, &observations, &cluster.genesis, prune);
    let (outcome, liveness) = wait.finish();
    runner::build_report::<B, Standard>(target, pipeline, outcome, liveness, counts)
}

/// Test seams of the restart driver.
#[cfg(test)]
pub(super) mod seams {
    use std::{cell::RefCell, time::Duration};

    /// What the post-GST wait saw of one node it waited for: the node's
    /// baseline at GST and the highest height it had applied when the wait
    /// ended.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Recovered {
        pub(crate) node: usize,
        pub(crate) baseline: u64,
        pub(crate) applied: u64,
    }

    /// The post-GST wait of a run: how long after GST it ended, and what it
    /// saw of every node it waited for.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct Wait {
        pub(crate) waited: Duration,
        pub(crate) nodes: Vec<Recovered>,
    }

    thread_local! {
        static LAST: RefCell<Option<Wait>> = const { RefCell::new(None) };
    }

    pub(super) fn record(wait: Wait) {
        LAST.set(Some(wait));
    }

    /// Takes the post-GST wait of the last run on this thread that reached
    /// one.
    pub(crate) fn take() -> Option<Wait> {
        LAST.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{
        input::MAX_RESTARTS,
        knobs::{self, EngineKnobs, HeteroPlan},
    };
    use commonware_consensus::types::TermLength;
    use commonware_macros::test_group;
    use commonware_utils::NZU32;

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// Prune every height, retaining nothing beyond the acknowledgement
    /// window, so pruning runs as early and as often as the actor allows.
    const AGGRESSIVE_PRUNE: PruneControls = PruneControls {
        maintenance_interval: 1,
        retained_marshal_blocks: 0,
        retained_qmdb_blocks: 0,
    };

    fn input(
        required_heights: u8,
        term_length: u32,
        restarts: u8,
        seed: u8,
    ) -> StatefulRestartsFuzzInput {
        StatefulRestartsFuzzInput {
            required_heights,
            term_length: TermLength::new(NZU32!(term_length)),
            restarts,
            prune: Some(AGGRESSIVE_PRUNE),
            raw_bytes: tape(seed),
        }
    }

    /// Runs one fixed input and asserts the checks were not vacuous.
    fn measured(input: StatefulRestartsFuzzInput) -> RunReport {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let report = run_stateful_restarts(input);
        println!("{report}");
        assert!(
            report.measured(),
            "run measured nothing and must not be counted as passing: {report}"
        );
        assert!(
            report.counts.restarts > 0,
            "restart schedule executed nothing: {report}"
        );
        assert!(
            report.counts.live_restarts > 0,
            "no restart met a node with state from its start: {report}"
        );
        report
    }

    /// All four identities are correct, so all four are compared.
    #[test]
    fn every_identity_is_checked() {
        assert_eq!(
            measured(input(2, 1, 1, 0)).counts.correct_nodes,
            NUM_IDENTITIES as usize
        );
    }

    #[test]
    fn repeated_restarts_hold_invariants() {
        measured(input(3, 1, 3, 5));
    }

    #[test]
    fn long_terms_hold_invariants() {
        measured(input(2, 4, 2, 9));
    }

    #[test]
    fn deeper_suffix_holds_invariants() {
        measured(input(6, 2, 2, 13));
    }

    /// Pruning visibly runs under the aggressive configuration and stays
    /// inside the retention window across restarts (I9).
    #[test]
    fn pruning_runs_within_the_retention_window() {
        let report = measured(input(8, 1, 2, 17));
        assert!(
            report.counts.prunes > 0,
            "pruning never ran under the aggressive configuration: {report}"
        );
    }

    /// Pruned restarts hold every invariant under the smallest sizes: a
    /// journal section per view, an archive section per block, a one-page
    /// cache, one repair at a time, mailboxes of one and an acknowledgement
    /// window of one (no-panic smoke).
    #[test]
    fn the_smallest_sizes_smoke() {
        let _sizes = super::super::sizes::force(super::super::sizes::Sizes::SMALLEST);
        let _ = run_stateful_restarts(input(8, 1, 2, 17));
    }

    /// A run with pruning disabled checks retention against an unbounded
    /// window and observes no prune.
    #[test]
    fn disabled_pruning_retains_everything() {
        let mut input = input(4, 1, 1, 19);
        input.prune = None;
        let report = measured(input);
        assert_eq!(report.counts.prunes, 0, "{report}");
        assert!(report.counts.retention_checks > 0, "{report}");
    }

    /// I20: the run passes without a block, and fails with `I20 violated:`
    /// once one correct identity blocks another.
    #[test]
    fn a_correct_identity_blocked_fails_i20() {
        use crate::stateful::backend::plant::{self, Reported};
        let control = || input(2, 1, 1, 0);
        let _ = run_stateful_restarts(control());
        let message = {
            let _planted = plant::report(Reported::Blocks {
                blocker: 0,
                blocked: 1,
            });
            runner::failure(|| run_stateful_restarts(control()))
        };
        assert!(message.starts_with("I20 violated"), "{message}");
    }

    /// Runs `control` once as it is, then with `ended` planted, which must
    /// fail the run with [`runner::ACTOR_LIVENESS`].
    fn assert_ended_actor_fails(ended: stack::plant::Ended, control: impl Fn() -> RunReport) {
        let _ = control();
        let message = {
            let _planted = stack::plant::end(ended);
            runner::failure(control)
        };
        assert!(message.starts_with(runner::ACTOR_LIVENESS), "{message}");
    }

    /// A planted control of the liveness check at a planned crash: node 1's
    /// block dissemination engine ends once node 1 applied its first height,
    /// so node 1's engine ends with it before the run's one restart, of node
    /// 1, which comes when the wait for node 1's progress ends.
    #[test]
    fn actor_liveness_fails_an_ended_dissemination_engine_at_the_next_crash() {
        use stack::plant::{Actor, Ended};
        assert_ended_actor_fails(
            Ended {
                engine: 1,
                actor: Actor::Dissemination,
                start: 0,
            },
            || {
                let input = input(2, 1, 1, 0);
                let pipeline = input.pipeline();
                let events = vec![RestartEvent {
                    delay: Duration::from_millis(250),
                    victim: 1,
                    downtime: Duration::ZERO,
                }];
                execute_with_schedule::<Any>(TARGET, input, pipeline, events)
            },
        );
    }

    /// A planted control of the liveness check at the end of a run: node 2's
    /// probe ends once node 2 applied its first height, so node 2's engine
    /// ends with it, and no restart crashes it before the run ends.
    #[test]
    fn actor_liveness_fails_an_ended_probe_at_the_end_of_the_run() {
        use stack::plant::{Actor, Ended};
        assert_ended_actor_fails(
            Ended {
                engine: 2,
                actor: Actor::Probe,
                start: 0,
            },
            || {
                let input = input(2, 1, 0, 0);
                let pipeline = input.pipeline();
                execute_with_schedule::<Any>(TARGET, input, pipeline, Vec::new())
            },
        );
    }

    /// I6: a replayed input fails, or passes, identically.
    #[test]
    fn replay_is_reproducible() {
        let first = run_stateful_restarts(input(3, 2, 2, 21));
        let second = run_stateful_restarts(input(3, 2, 2, 21));
        assert_eq!(first, second, "replaying an input changed what it measured");
    }

    /// Every application on every node reads the applied state back (I14),
    /// at least the counter, the accounts, the pool slots and the height key of
    /// the applied height. `any` and `current` record the oldest retained
    /// location at every application, so I9 checks each application of a
    /// correct node once: as many read-backs as I9 checks means every
    /// application was read back.
    #[test]
    fn the_applied_state_is_read_back() {
        let report = measured(input(2, 1, 1, 0));
        let checks = report.counts.fold_checks.expect("any keeps keyed state");
        assert_eq!(checks, report.counts.retention_checks, "{report}");
        assert!(report.counts.fold_keys >= 9 * checks, "{report}");
    }

    /// Runs `input`, which must fail I14 at a correct engine that applied
    /// height 2 and read `departure`.
    fn assert_fold_fails(input: StatefulRestartsFuzzInput, departure: &str) {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_stateful_restarts(input)
        }))
        .expect_err("the run must fail I14");
        let message = payload
            .downcast_ref::<String>()
            .expect("I14 fails with a formatted message");
        assert!(message.starts_with("I14 violated: engine"), "{message}");
        assert!(
            message.ends_with(&format!(" applied height 2 but {departure}")),
            "{message}"
        );
    }

    /// A negative control of I14: the shared workload writes the counter one
    /// above its value at height 2 on every node. The correct nodes agree, so
    /// I1-I3, which are checked first, pass, and the read-back fails.
    #[test]
    fn a_counter_wrong_on_every_node_fails_the_fold() {
        use crate::stateful::backend::plant;
        let _planted = plant::arm(plant::Workload::CounterAbove(2));
        assert_fold_fails(input(2, 1, 1, 0), "the counter key held 3, expected 2");
    }

    /// A negative control of I14: the shared workload skips the height key of
    /// height 2 on every node.
    #[test]
    fn a_height_key_missing_on_every_node_fails_the_fold() {
        use crate::stateful::backend::plant;
        let _planted = plant::arm(plant::Workload::SkipHeightKey(2));
        assert_fold_fails(
            input(2, 1, 1, 0),
            "the height key of 2 held nothing, expected 2",
        );
    }

    /// A negative control of I14 at the observation boundary: the counter the
    /// first engine to apply height 2 reads is perturbed after the read,
    /// with the check itself unchanged.
    #[test]
    fn a_counter_perturbed_where_it_is_read_fails_the_fold() {
        use crate::stateful::backend::plant;
        let _planted = plant::observe(plant::Observed::ValueAbove(2));
        assert_fold_fails(input(2, 1, 1, 0), "the counter key held 3, expected 2");
    }

    /// Runs `input`, which passes unplanted, with `planted` in what the
    /// engines report, and returns the message it fails with. The checks run
    /// in a fixed order, so a message that names the planted invariant shows
    /// that no check before it fired.
    fn reported_failure(
        input: StatefulRestartsFuzzInput,
        planted: crate::stateful::backend::plant::Reported,
    ) -> String {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = crate::stateful::backend::plant::report(planted);
        runner::failure(|| run_stateful_restarts(input))
    }

    /// The ancestry control of the branch key: one engine builds and
    /// processes every block at height 2 as a sibling on the same parent in
    /// the next view would, and takes the result as the block's, as an engine
    /// that reused a build of a losing sibling does. Under the branch key its
    /// state departs from the block's commitment, and Stateful's own check of
    /// the finalized block's reconstruction stops the run.
    #[test]
    fn a_sibling_execution_fails_under_the_branch_key() {
        use commonware_consensus::{Handoff, types::ViewDelta};
        let mut unpruned = input(4, 1, 0, 0);
        unpruned.prune = None;
        let pipeline = PipelineConfig {
            handoff: Handoff::Wait,
            optimistic_views: ViewDelta::zero(),
            branch_key: true,
        };
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = crate::stateful::backend::plant::sibling(2);
        let message = runner::failure(|| execute_with_pipeline::<Any>(TARGET, unpruned, pipeline));
        assert!(
            message.starts_with("finalize reconstruction must match block commitments"),
            "{message}"
        );
    }

    /// Without the branch key, a sibling on the same parent leaves the
    /// block's own state, so the planted sibling of
    /// [`a_sibling_execution_fails_under_the_branch_key`] is invisible.
    #[test]
    fn a_sibling_execution_without_the_branch_key_smoke() {
        use commonware_consensus::{Handoff, types::ViewDelta};
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let mut unpruned = input(4, 1, 0, 0);
        unpruned.prune = None;
        let pipeline = PipelineConfig {
            handoff: Handoff::Wait,
            optimistic_views: ViewDelta::zero(),
            branch_key: false,
        };
        let _planted = crate::stateful::backend::plant::sibling(2);
        execute_with_pipeline::<Any>(TARGET, unpruned, pipeline);
    }

    /// A live control of I1: one engine records the block delivered at
    /// height 2 with a forked parent.
    #[test]
    fn a_block_forked_on_one_engine_fails_the_chain() {
        use crate::stateful::backend::plant::Reported;
        let message = reported_failure(input(2, 1, 1, 0), Reported::ForkedBlock(2));
        assert!(
            message.starts_with("I1 violated: engine")
                && message.contains(" delivered a chain with a broken parent link: "),
            "{message}"
        );
    }

    /// A live control of I2: one engine records the root of height 2 with
    /// one bit flipped, after Stateful validated its sync targets. The chain
    /// is untouched, so I1 passes.
    #[test]
    fn a_root_forked_on_one_engine_fails_state_agreement() {
        use crate::stateful::backend::plant::Reported;
        let message = reported_failure(input(2, 1, 1, 0), Reported::ForkedRoot(2));
        assert!(
            message.starts_with(
                "I2 violated: correct nodes committed different database state at height 2: "
            ),
            "{message}"
        );
    }

    /// A live control of I3: one engine records its first acceptance as a
    /// rejection, of a block the other correct engines accepted.
    #[test]
    fn a_verdict_flipped_on_one_engine_fails_verdict_agreement() {
        use crate::stateful::backend::plant::Reported;
        let message = reported_failure(input(2, 1, 1, 0), Reported::Rejected);
        assert!(
            message.starts_with("I3 violated: correct nodes disagreed on block ")
                && message.contains(": accepted by {")
                && message.contains("} but rejected by {"),
            "{message}"
        );
    }

    /// Runs `input`, which passes unplanted, with `planted` in the first
    /// candidate the correct application processes, and returns the message
    /// it fails with.
    fn candidate_failure(
        input: StatefulRestartsFuzzInput,
        planted: crate::stateful::trace_oracle::plant::Candidate,
    ) -> String {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = crate::stateful::trace_oracle::plant::arm(planted);
        runner::failure(|| run_stateful_restarts(input))
    }

    /// A live control of I17: the first candidate the correct application
    /// processes is executed one off the correct bump and handed on as
    /// accepted, so the processor finds its state off the block's sync
    /// targets. I17 runs before the safety checks, so it is the one that fires.
    #[test]
    fn an_unmatched_candidate_fails_the_trace_oracle() {
        use crate::stateful::trace_oracle::plant::{Candidate, violation};
        let message = candidate_failure(input(2, 1, 1, 0), Candidate::Unmatched);
        assert!(
            message.starts_with(&violation("processed state must match block commitments")),
            "{message}"
        );
    }

    /// A live control of I17: the correct application declines the first
    /// candidate it processes, whose commitment matches.
    #[test]
    fn a_declined_candidate_fails_the_trace_oracle() {
        use crate::stateful::trace_oracle::plant::{Candidate, violation};
        let message = candidate_failure(input(2, 1, 1, 0), Candidate::Declined);
        assert!(
            message.starts_with(&violation("application rejected block")),
            "{message}"
        );
    }

    /// A live control of I9: one engine reports retaining operations only
    /// from past the prune floor of height 2, which no prune can reach.
    #[test]
    fn a_premature_prune_on_one_engine_fails_retention() {
        use crate::stateful::backend::plant::Reported;
        let message = reported_failure(input(2, 1, 1, 0), Reported::PrematurePrune(2));
        assert!(
            message.starts_with("I9 violated: engine")
                && message.contains(" retains operations only from location ")
                && message.contains(" after applying height 2, but pruning may reach at most "),
            "{message}"
        );
    }

    /// A live control of the lower bound of I13: an engine restarted after
    /// processing heights recovers no marshal processed height.
    #[test]
    fn a_processed_height_lost_across_a_restart_fails_the_bracket() {
        use crate::stateful::backend::plant::Reported;
        let message = reported_failure(input(3, 1, 3, 5), Reported::LostProcessed);
        assert!(
            message.starts_with("I13 violated: engine")
                && message
                    .contains(" and marshal processed height None, below its durable height "),
            "{message}"
        );
    }

    /// A live control of the upper bound of I13: an engine restarted after
    /// processing heights recovers a processed height above any it applied.
    #[test]
    fn a_processed_height_inflated_across_a_restart_fails_the_bracket() {
        use crate::stateful::backend::plant::Reported;
        let message = reported_failure(input(2, 1, 1, 0), Reported::InflatedProcessed);
        assert!(
            message.starts_with("I13 violated: engine")
                && message.contains(", above its in-flight height "),
            "{message}"
        );
    }

    /// An unpruned run, so I16 is checked, of the most restarts under stable
    /// terms.
    fn forced_downtime_input() -> StatefulRestartsFuzzInput {
        let mut unpruned = input(2, 2, MAX_RESTARTS, 0);
        unpruned.prune = None;
        unpruned
    }

    /// Instant reboots hold every invariant, I16 included (no-panic smoke).
    #[test]
    fn instant_reboots_smoke() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _forced = runner::force_downtime(Duration::ZERO);
        let _ = run_stateful_restarts(forced_downtime_input());
    }

    /// Live I16 control under the longest downtime: with every restart down
    /// for it, the run passes, and with one node isolated at GST it fails
    /// with `I16 violated:`, not at the runtime deadline.
    #[test_group("slow")]
    #[test]
    fn the_longest_downtime_fails_i16_before_the_runtime_deadline() {
        use crate::stateful::backend::plant::Reported;
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _forced = runner::force_downtime(runner::MAX_RESTART_DOWNTIME);
        let _ = run_stateful_restarts(forced_downtime_input());
        let message = reported_failure(forced_downtime_input(), Reported::StallAfterGst(0));
        assert!(message.starts_with("I16 violated:"), "{message}");
    }

    /// P5: the byte tape never reaches `Debug` output; its length may.
    #[test]
    fn debug_elides_the_tape() {
        let mut input = input(1, 1, 1, 0);
        input.raw_bytes = vec![0xAB; 1024];
        let rendered = format!("{input:?}");
        assert!(rendered.contains("raw_bytes_len: 1024"));
        assert!(!rendered.contains("171"));
    }

    /// Smoke and live equivalence across every handoff decision and nonzero
    /// optimistic lookahead.
    #[test_group("slow")]
    #[test]
    fn pipeline_modes_smoke_and_live_equivalence() {
        use commonware_consensus::{Handoff, types::ViewDelta};

        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let sample = input(4, 4, 1, 9);
        let drawn = sample.pipeline();
        assert_eq!(
            run_stateful_restarts(sample.clone()),
            execute_with_pipeline::<Any>(TARGET, sample.clone(), drawn),
        );

        for decision in [Handoff::Wait, Handoff::Stage(()), Handoff::Vote(())] {
            let pipeline = PipelineConfig {
                handoff: decision,
                optimistic_views: ViewDelta::new(2),
                branch_key: true,
            };
            let report = execute_with_pipeline::<Any>(TARGET, sample.clone(), pipeline);
            assert!(report.measured(), "{report}");
        }
    }

    /// Live I16 control on the restart target: an unpruned run checks I16 over
    /// all four nodes and fails with `I16 violated:` when one node is isolated
    /// at GST.
    #[test]
    fn unpruned_recovery_checks_i16_and_detects_post_gst_stall() {
        use crate::stateful::{backend::plant::Reported, liveness::LivenessOutcome};

        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let mut unpruned = input(2, 1, 1, 0);
        unpruned.prune = None;
        let healthy = run_stateful_restarts(unpruned.clone());
        assert!(healthy.measured(), "{healthy}");
        assert!(
            matches!(
                healthy.liveness,
                LivenessOutcome::Checked { watched: 4, .. }
            ),
            "{healthy}"
        );

        let message = reported_failure(unpruned.clone(), Reported::StallAfterGst(0));
        assert!(message.starts_with("I16 violated:"), "{message}");

        // Safety checks run before a missed I16 window panics: a workload fault
        // (I14) on the same stalled run must fail with I14 rather than I16.
        let safety_first = {
            use crate::stateful::backend::plant::{self, Workload};
            let _workload = plant::arm(Workload::DebitOnly(2));
            reported_failure(unpruned, Reported::StallAfterGst(0))
        };
        assert!(safety_first.starts_with("I14 violated:"), "{safety_first}");
    }

    /// One run of the extreme sweep under `settings`, unpruned so
    /// post-GST liveness (I16) is held over all four nodes, quiet with no
    /// restart or with one restart before GST.
    fn extreme_run(settings: ClusterSettings, restarts: u8) -> RunReport {
        let _knobs = knobs::force(settings);
        let mut input = input(2, 2, restarts, 3);
        input.prune = None;
        run_stateful_restarts(input)
    }

    /// Runs `settings` quiet and with one restart before GST, and asserts
    /// each run measured, checked post-GST liveness over all four nodes and
    /// held it, and executed its restart on a node with state.
    fn sweep(settings: ClusterSettings) {
        use crate::stateful::liveness::LivenessOutcome;
        for restarts in [0, 1] {
            let report = extreme_run(settings, restarts);
            println!("{settings} restarts={restarts}: {report}");
            assert!(
                report.measured(),
                "{settings} restarts={restarts}: {report}"
            );
            assert!(
                matches!(report.liveness, LivenessOutcome::Checked { watched: 4, .. }),
                "{settings} restarts={restarts}: {report}"
            );
            assert_eq!(
                report.counts.restarts,
                usize::from(restarts),
                "{settings} restarts={restarts}: {report}"
            );
            assert_eq!(
                report.counts.live_restarts,
                usize::from(restarts),
                "{settings} restarts={restarts}: {report}"
            );
        }
    }

    /// Every liveness-safe extreme of the knob registry, on every node, keeps
    /// post-GST liveness checked over all four nodes, and holding, in a quiet
    /// run and in a run that restarts a node before GST.
    #[test]
    fn every_liveness_safe_extreme_keeps_post_gst_liveness() {
        for (knob, pick) in knobs::liveness_safe_extremes() {
            sweep(ClusterSettings::new(
                EngineKnobs::DEFAULT.with(knob, pick),
                HeteroPlan::DEFAULT,
            ));
        }
    }

    /// The liveness-safe corners of the knob registry, where every time and
    /// view count changes at once, keep post-GST liveness as the extremes do.
    #[test]
    fn every_liveness_safe_corner_keeps_post_gst_liveness() {
        for settings in knobs::liveness_safe_corners() {
            sweep(settings);
        }
    }

    /// The extreme sweep catches a misfiled timer: the quiet run of the leader
    /// timeout's smallest extreme holds post-GST liveness, and with a leader
    /// timeout no engine progresses under filed as that first liveness-safe
    /// value, the same run fails it.
    #[test]
    fn a_misfiled_unsafe_leader_timeout_fails_the_extreme_sweep() {
        use crate::stateful::liveness::LivenessOutcome;
        let extreme = (knobs::GlueKnob::LeaderTimeout, knobs::Pick::Safe(0));
        assert!(knobs::liveness_safe_extremes().contains(&extreme));
        let settings = ClusterSettings::new(
            EngineKnobs::DEFAULT.with(extreme.0, extreme.1),
            HeteroPlan::DEFAULT,
        );
        let honest = extreme_run(settings, 0);
        assert!(honest.measured(), "{honest}");
        assert!(
            matches!(honest.liveness, LivenessOutcome::Checked { watched: 4, .. }),
            "{honest}"
        );
        let _planted = knobs::plant_unsafe_leader_timeout();
        let message = runner::failure(|| extreme_run(settings, 0));
        assert!(message.starts_with("I16 violated:"), "{message}");
    }

    /// Every row of the knobs pairwise set, under its size plan, keeps
    /// post-GST liveness as the extremes do. A restart run starts no sync
    /// engine, so the rows' sync settings do not reach it.
    #[test_group("slow")]
    #[test]
    fn the_knobs_pairwise_rows_keep_post_gst_liveness() {
        use crate::stateful::sizes;
        for row in knobs::pairwise_rows() {
            println!("{row}");
            let _sizes = sizes::force(row.sizes);
            sweep(row.settings());
        }
    }

    /// Every size alone at its smallest value keeps post-GST liveness as the
    /// extremes do: every size of [`knobs::pairwise_sizes`], since a restart
    /// run starts no sync engine and so takes neither sync batch.
    #[test_group("slow")]
    #[test]
    fn every_smallest_size_keeps_post_gst_liveness_with_default_knobs() {
        use crate::stateful::sizes::{self, Sizes};
        for index in knobs::pairwise_sizes() {
            println!("{}", Sizes::NAMES[index]);
            let _sizes = sizes::force(Sizes::default().with_smallest(index));
            sweep(ClusterSettings::DEFAULT);
        }
    }

    /// The pairwise set catches a misfiled timer in a pair: the quiet run of
    /// the first row with the leader timeout at its smallest extreme and a
    /// size at its smallest value passes, and with a leader timeout no engine
    /// progresses under filed as that extreme, the same run fails I16.
    #[test]
    fn a_misfiled_unsafe_leader_timeout_fails_a_knobs_pairwise_row() {
        use crate::stateful::sizes::{self, Sizes};
        let leader_timeout = knobs::Factor::Knob(knobs::GlueKnob::LeaderTimeout);
        let row = knobs::pairwise_rows()
            .into_iter()
            .find(|row| row.level(leader_timeout) == Some(0) && row.sizes != Sizes::default())
            .expect("a row with the smallest leader timeout and a small size");
        let _sizes = sizes::force(row.sizes);
        let _ = extreme_run(row.settings(), 0);
        let _planted = knobs::plant_unsafe_leader_timeout();
        let message = runner::failure(|| extreme_run(row.settings(), 0));
        assert!(message.starts_with("I16 violated:"), "{row}: {message}");
    }

    /// A restart of `victim` after one of its heights, down for 500 ms.
    const fn restart(victim: usize) -> RestartEvent {
        RestartEvent {
            delay: Duration::from_millis(50),
            victim,
            downtime: Duration::from_millis(500),
        }
    }

    /// A run under aggressive pruning of the restart schedule of `victims`,
    /// one event each, with `planted` in what the engines report.
    fn pruned_schedule(
        victims: &[usize],
        planted: Option<crate::stateful::backend::plant::Reported>,
    ) -> RunReport {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let restarts = u8::try_from(victims.len()).expect("a short schedule");
        let input = input(2, 1, restarts, 0);
        let pipeline = input.pipeline();
        let events = victims.iter().copied().map(restart).collect();
        let _planted = planted.map(crate::stateful::backend::plant::report);
        let report = execute_with_schedule::<Any>(TARGET, input, pipeline, events);
        println!("{report}");
        report
    }

    /// Planted-fault control of I16 over the never-crashed quorum: a pruned
    /// run whose restarts all take down one identity watches the other three
    /// and waits for the victim without watching it. Isolating a
    /// never-crashed node at GST fails with `I16 violated:`; isolating the
    /// victim fails nothing.
    #[test]
    fn a_pruned_single_victim_run_checks_the_three_node_quorum() {
        use crate::stateful::{
            backend::plant::Reported,
            liveness::{LivenessOutcome, LivenessSkip},
        };

        let victim = 1;
        let quorum = |report: &RunReport| {
            matches!(
                report.liveness,
                LivenessOutcome::Checked {
                    watched: 3,
                    excluded: Some(LivenessSkip::PruneEnabled),
                    ..
                }
            )
        };
        let healthy = pruned_schedule(&[victim, victim], None);
        assert!(healthy.measured() && quorum(&healthy), "{healthy}");

        let message = runner::failure(|| {
            pruned_schedule(&[victim, victim], Some(Reported::StallAfterGst(2)))
        });
        assert!(message.starts_with("I16 violated:"), "{message}");

        let stranded = pruned_schedule(&[victim, victim], Some(Reported::StallAfterGst(victim)));
        assert!(quorum(&stranded), "{stranded}");
    }

    /// Planted-fault control of the pruned safety-only rule: a pruned run
    /// that restarts two identities leaves fewer than three continuously
    /// online, so it skips I16 even with a never-crashed node isolated at
    /// GST.
    #[test]
    fn a_pruned_two_victim_run_skips_i16() {
        use crate::stateful::{
            backend::plant::Reported,
            liveness::{LivenessOutcome, LivenessSkip},
        };

        let report = pruned_schedule(&[0, 1], Some(Reported::StallAfterGst(2)));
        assert_eq!(
            report.liveness,
            LivenessOutcome::Skipped(LivenessSkip::PruneEnabled),
            "{report}"
        );
    }

    /// Planted-fault control of the safety-only recovery wait: an unpruned run
    /// with restarts of nodes 0 and 1 and a persistent plan
    /// (`heal_at_gst: false`) whose one clog ends before GST, so the run is
    /// safety-only. Its post-GST wait ends only once each restarted node has
    /// applied a height above its baseline at GST, or at the safety tail:
    /// also with the last victim isolated at GST, which then fails no
    /// liveness check. Both runs replay identically and skip I16.
    #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
    #[test]
    fn a_safety_only_run_waits_for_each_restarted_node() {
        use crate::stateful::{
            backend::plant::{self, Reported},
            liveness::{LivenessOutcome, LivenessSkip},
            net_faults::NetFaults,
        };
        use commonware_consensus_fuzz_core::{
            clog::{Clog, ClogPlan, Dir},
            slow::SlowPlan,
        };

        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let run = || {
            let mut inner = input(2, 1, 2, 0);
            inner.prune = None;
            let pipeline = inner.pipeline();
            let report = NetFaults {
                inner,
                clogs: ClogPlan::new(vec![Clog {
                    node: 2,
                    dir: Dir::Receive,
                    start: Duration::ZERO,
                    length: Duration::from_millis(200),
                }]),
                slow: SlowPlan::default(),
                heal_at_gst: false,
            }
            .run(|inner| {
                execute_with_schedule::<Any>(TARGET, inner, pipeline, vec![restart(0), restart(1)])
            });
            println!("{report}");
            let wait = seams::take().expect("the run reaches its post-GST wait");
            println!("{wait:?}");
            for victim in [0, 1] {
                let node = wait
                    .nodes
                    .iter()
                    .find(|node| node.node == victim)
                    .expect("the wait waits for every restarted node");
                assert!(
                    node.applied > node.baseline || wait.waited >= liveness::SAFETY_TAIL_WINDOW,
                    "the wait ended before node {victim} applied a height above its baseline: \
                     {wait:?}"
                );
            }
            report.run
        };
        let safety_only = LivenessOutcome::Skipped(LivenessSkip::DegradedNetwork);

        let healthy = run();
        assert_eq!(healthy, run());
        assert_eq!(healthy.liveness, safety_only, "{healthy}");

        // The plant isolates the node in one run only.
        let stranded = || {
            let _planted = plant::report(Reported::StallAfterGst(1));
            run()
        };
        let first = stranded();
        assert_eq!(first, stranded());
        assert_eq!(first.liveness, safety_only, "{first}");
    }
}
