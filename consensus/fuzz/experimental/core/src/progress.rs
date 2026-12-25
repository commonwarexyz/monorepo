//! Progress gates: the heal that ends a run's network faults, and the bounded
//! wait that then requires the watched nodes to make progress.
//!
//! [`heal`] ends the faults the shared layers apply: the slow links
//! ([`crate::slow`]), cuts (the baseline topology again) and clogs ([`crate::clog`]), as
//! its [`HealMode`] says. [`TargetPolicy`] turns each watched node's progress at
//! the start of a phase (its baseline) into the progress it must reach.
//!
//! [`wait`] races the caller's progress waiters against the end of the phase's
//! window in simulated time; [`conclude`] judges a wait whose waiters end at the
//! window by themselves. When the window ends first under
//! [`HealMode::Progress`], it reads each watched node's progress, asks the
//! caller's `on_stall` for the state only the caller can read, and panics with
//! one message: the failure, the window, the phase and, for each watched node,
//! `node<i>={baseline=.. target=.. current=..}`, then the caller's state and the
//! gray-failure or rollback plan of the run, if one is active
//! ([`crate::gray_failure`], [`crate::rollback`]). A
//! wait whose waiters finish first reads nothing and calls nothing, so it adds
//! no runtime event (no metrics encoding, no task) to a passing run.
//!
//! A runner sets its runtime deadline at least [`DEADLINE_MARGIN`] after the
//! end of its last window, so this failure comes before the runtime's own
//! `runtime timeout`.

use crate::{
    clog,
    fault_budget::{self, Fault},
    gray_failure, rollback, slow, state_bounds,
    utils::{BaselineTopology, apply_partition_over_topology},
};
use commonware_macros::select;
use commonware_p2p::simulated::Oracle;
use commonware_runtime::{Clock, deterministic};
use commonware_utils::Array;
use std::{
    fmt::Write as _,
    future::Future,
    time::{Duration, SystemTime},
};

/// How much later than the end of its last progress window the runtime of a
/// run times out, so that the named failure of [`wait`] comes first.
pub const DEADLINE_MARGIN: Duration = Duration::from_secs(60);

/// How a heal ends the network faults of a run, and whether the progress wait
/// after it may fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealMode {
    /// The run checks progress after the heal. Progress is promised only when
    /// no honest message is dropped, so every pair gets the heal's loss-free
    /// link, a degraded one included ([`slow::gst_to_heal`]). A wait that
    /// misses its window panics.
    Progress,
    /// The run checks safety only. A pair with slow links gets its underlying
    /// link back ([`slow::gst`]), so a lossy link stays lossy, unless the run
    /// attached its slow links after a lead-in ([`slow::prepare`]): then every
    /// pair gets the heal's link, as under [`HealMode::Progress`]. A wait that
    /// misses its window returns `false` and never panics.
    SafetyOnly,
}

/// Ends the network faults of a run at its heal point: ends the slow links as
/// `mode` says, installs on every edge of `baseline` among `participants` its
/// healthy link and removes every other directed pair's link (through
/// [`slow::link`] and [`apply_partition_over_topology`]), then stops every
/// clog and releases what the clogs hold ([`clog::release_all`]).
///
/// Without slow links or clogs those two steps do nothing, so the heal is the
/// baseline topology alone. After each step it records in an armed fault
/// budget ([`crate::fault_budget`]) the fault that step lifted from every
/// participant: [`Fault::Partitioned`] after the baseline topology, and
/// [`Fault::Slowed`] there too under [`HealMode::Progress`], which gives every
/// pair its loss-free link; [`Fault::Clogged`] after the release. Under
/// [`HealMode::Progress`] the heal then opens the measured window
/// ([`open_window`]).
pub async fn heal<P: Array>(
    oracle: &Oracle<P, deterministic::Context>,
    participants: &[P],
    baseline: &BaselineTopology,
    mode: HealMode,
) {
    match mode {
        HealMode::Progress => slow::gst_to_heal().await,
        HealMode::SafetyOnly => slow::gst().await,
    }
    apply_partition_over_topology(oracle, participants, baseline, None).await;
    healed(participants.len(), Fault::Partitioned);
    if mode == HealMode::Progress {
        healed(participants.len(), Fault::Slowed);
    }
    clog::release_all().await;
    healed(participants.len(), Fault::Clogged);
    if mode == HealMode::Progress {
        open_window();
    }
}

/// Records in the armed fault budget that each of the `n` validators no longer
/// carries `fault`.
fn healed(n: usize, fault: Fault) {
    for node in 0..n {
        fault_budget::healed(node, fault);
    }
}

/// Opens the measured progress window of the fault budget armed on this
/// thread ([`crate::fault_budget`]), once the run has ended its network faults:
/// enters [`fault_budget::Phase::HealBarrier`], then
/// [`fault_budget::Phase::MeasuredProgress`], which panics, naming the
/// validator and its fault, if a temporary fault is still recorded: a fault
/// whose heal the run did not perform, such as a clog never released or a
/// crash that did not restart. The heals themselves are recorded where they
/// happen ([`heal`], a restart). Call it where a liveness wait starts after
/// the last heal; [`heal`] calls it under [`HealMode::Progress`].
///
/// Without an armed budget it does nothing.
pub fn open_window() {
    if !fault_budget::armed() {
        return;
    }
    fault_budget::enter(fault_budget::Phase::HealBarrier);
    fault_budget::enter(fault_budget::Phase::MeasuredProgress);
}

/// The progress each watched node must reach in a phase, from the nodes'
/// baselines (their progress when the phase starts). Progress is a finalized
/// view in Simplex and a delivered height in marshal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetPolicy {
    /// Every watched node reaches the given value.
    Fixed(u64),
    /// A node below `required` reaches `required`; a node at or above it
    /// advances by one, never above `cap` when one is given.
    AdvanceAtLeast { required: u64, cap: Option<u64> },
    /// Every watched node reaches one above the highest baseline (one when
    /// there is none), never above `cap` when one is given.
    AdvanceGlobalMax { cap: Option<u64> },
}

impl TargetPolicy {
    /// The target of each node, in the order of `baselines`.
    ///
    /// A target that `cap` clamps can be at or below the node's baseline: such a
    /// node has already reached it.
    pub fn targets(self, baselines: &[u64]) -> Vec<u64> {
        let advance = |baseline: u64, cap: Option<u64>| {
            let next = baseline.saturating_add(1);
            cap.map_or(next, |cap| next.min(cap))
        };
        match self {
            Self::Fixed(target) => vec![target; baselines.len()],
            Self::AdvanceAtLeast { required, cap } => baselines
                .iter()
                .map(|&baseline| {
                    if baseline < required {
                        required
                    } else {
                        advance(baseline, cap)
                    }
                })
                .collect(),
            Self::AdvanceGlobalMax { cap } => {
                let highest = baselines.iter().copied().max().unwrap_or(0);
                vec![advance(highest, cap); baselines.len()]
            }
        }
    }
}

/// One node a phase watches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watch {
    /// The node's index in the run's participants.
    pub node: usize,
    /// Its progress when the phase starts.
    pub baseline: u64,
    /// The progress it must reach.
    pub target: u64,
}

/// The watches of `nodes`, whose baselines are `baselines` in the same order,
/// with the targets of `policy`.
///
/// # Panics
///
/// Panics if `nodes` and `baselines` differ in length.
pub fn watch(nodes: &[usize], baselines: &[u64], policy: TargetPolicy) -> Vec<Watch> {
    assert_eq!(nodes.len(), baselines.len(), "one baseline per node");
    nodes
        .iter()
        .zip(baselines)
        .zip(policy.targets(baselines))
        .map(|((&node, &baseline), target)| Watch {
            node,
            baseline,
            target,
        })
        .collect()
}

/// One bounded wait for progress.
#[derive(Clone, Copy, Debug)]
pub struct Phase<'a> {
    /// The start of the failure message, as `simplex: no progress after GST`.
    pub failure: &'a str,
    /// The phase's name in the failure message.
    pub name: &'a str,
    /// When the window starts.
    pub since: SystemTime,
    /// How long the watched nodes have, from `since`.
    pub window: Duration,
    /// Whether a missed window fails the run ([`HealMode::Progress`]).
    pub mode: HealMode,
}

impl Phase<'_> {
    /// When the window ends.
    pub fn deadline(&self) -> SystemTime {
        self.since + self.window
    }
}

/// What [`wait`] found when its window ended first.
#[derive(Clone, Debug)]
pub struct Stall<'a> {
    /// The phase that stalled.
    pub phase: &'a Phase<'a>,
    /// The watched nodes, in the caller's order.
    pub watched: &'a [Watch],
    /// Each watched node's progress when the window ended, in the same order.
    pub current: Vec<u64>,
    /// The watched nodes below their target.
    pub missed: Vec<usize>,
    /// The per-node part of the failure message.
    pub nodes: String,
}

/// Waits until `waiters` ends or the window of `phase` ends, whichever is first,
/// and returns what `waiters` returned, or `false` when the window ended first.
///
/// The window adds one alarm to the runtime, as in [`wait`]. A caller that can
/// read its nodes' progress only synchronously judges the result with
/// [`conclude`].
pub async fn race<W>(context: &deterministic::Context, phase: &Phase<'_>, waiters: W) -> bool
where
    W: Future<Output = bool>,
{
    select! {
        reached = waiters => reached,
        _ = context.sleep_until(phase.deadline()) => false,
    }
}

/// Waits until `waiters` ends or the window of `phase` ends, whichever is first,
/// then judges the wait as [`conclude`] does.
///
/// `waiters` is the caller's progress wait over the nodes of `watched`: it
/// returns `true` when every watched node reached its target, `false` when it
/// gave up. The window adds one alarm to the runtime, which is part of the
/// run's schedule: the runtime orders equal-time wakeups by its alarms.
///
/// # Panics
///
/// As [`conclude`].
pub async fn wait<W, C, S>(
    context: &deterministic::Context,
    phase: &Phase<'_>,
    watched: &[Watch],
    waiters: W,
    mut current: C,
    on_stall: S,
) -> bool
where
    W: Future<Output = bool>,
    C: AsyncFnMut(usize) -> u64,
    S: FnOnce(&Stall<'_>) -> Option<String>,
{
    let reached = race(context, phase, waiters).await;
    if reached || phase.mode == HealMode::SafetyOnly {
        return reached;
    }
    let mut now = Vec::with_capacity(watched.len());
    for watch in watched {
        now.push(current(watch.node).await);
    }
    judge(phase, watched, now, on_stall)
}

/// Judges a progress wait that ended with `reached`, for a caller whose own
/// wait already ends at the end of the window of `phase` (so it adds no alarm).
///
/// Returns `true` when `reached`. Otherwise, under [`HealMode::SafetyOnly`],
/// returns `false` and reads nothing. Under [`HealMode::Progress`] it reads each
/// watched node's progress with `current`, in the order of `watched`, and calls
/// `on_stall` once. `on_stall` returns the caller's state for the failure
/// message (each item starting with a space), or `None` when the caller excuses
/// the stall: then it returns `false`. A wait that reached its targets reads
/// nothing and calls nothing, so it adds no runtime event.
///
/// # Panics
///
/// Under [`HealMode::Progress`], when not `reached` and `on_stall` gives the
/// state: the message is `<failure> within <window>: phase=<name>;` and, for
/// each watched node, ` node<i>={baseline=.. target=.. current=..}`, then the
/// caller's state, then ` gray=<plan>` when a gray-failure plan is armed on
/// this thread and ` rollback=<plan>` when a rollback plan is.
pub fn conclude<C, S>(
    phase: &Phase<'_>,
    watched: &[Watch],
    reached: bool,
    current: C,
    on_stall: S,
) -> bool
where
    C: FnMut(usize) -> u64,
    S: FnOnce(&Stall<'_>) -> Option<String>,
{
    if reached || phase.mode == HealMode::SafetyOnly {
        return reached;
    }
    let now = watched
        .iter()
        .map(|watch| watch.node)
        .map(current)
        .collect();
    judge(phase, watched, now, on_stall)
}

/// The stall of a wait under [`HealMode::Progress`] whose watched nodes are at
/// `now`, in the order of `watched`: see [`conclude`].
fn judge<S>(phase: &Phase<'_>, watched: &[Watch], now: Vec<u64>, on_stall: S) -> bool
where
    S: FnOnce(&Stall<'_>) -> Option<String>,
{
    let mut nodes = String::new();
    let mut missed = Vec::new();
    for (watch, current) in watched.iter().zip(&now) {
        if *current < watch.target {
            missed.push(watch.node);
        }
        let _ = write!(
            nodes,
            " node{}={{baseline={} target={} current={current}}}",
            watch.node, watch.baseline, watch.target
        );
    }
    let stall = Stall {
        phase,
        watched,
        current: now,
        missed,
        nodes,
    };
    let Some(state) = on_stall(&stall) else {
        return false;
    };
    let gray = gray_failure::describe()
        .map(|plan| format!(" gray={plan}"))
        .unwrap_or_default();
    let rollback = rollback::describe()
        .map(|plan| format!(" rollback={plan}"))
        .unwrap_or_default();
    panic!(
        "{} within {:?}: phase={};{}{state}{gray}{rollback}",
        phase.failure, phase.window, phase.name, stall.nodes
    );
}

/// The voter gauges of each engine of `engines` (a participant index and the
/// metric label of its engine) in `metrics`, for a failure message:
/// ` voter={node<i>={current_view=.. tracked_views=..} ...}`. A gauge that is
/// missing or ambiguous prints as `?`.
pub fn voter_gauges(metrics: &str, engines: &[(usize, state_bounds::Node)]) -> String {
    let read = |suffix, node| {
        state_bounds::find_gauge(metrics, suffix, node)
            .map_or_else(|| "?".to_owned(), |value| value.to_string())
    };
    let mut text = String::from(" voter={");
    for (index, (participant, node)) in engines.iter().enumerate() {
        let _ = write!(
            text,
            "{}node{participant}={{current_view={} tracked_views={}}}",
            if index == 0 { "" } else { " " },
            read(state_bounds::CURRENT_VIEW, node),
            read(state_bounds::TRACKED_VIEWS, node),
        );
    }
    text.push('}');
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FuzzInput, N4F1C3, default_link, degraded_link, setup_baseline_network,
        setup_degraded_network, setup_network,
        simplex::SimplexCertificateMock,
        slow::{SIMPLEX_CLASSES, SlowPlan, Slowed, Spell},
        utils::{Partition, SetPartition},
    };
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_p2p::simulated::Link;
    use commonware_runtime::{Runner as _, Supervisor as _};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn fixed_targets_ignore_the_baselines() {
        assert_eq!(TargetPolicy::Fixed(7).targets(&[0, 9, 3]), [7, 7, 7]);
        assert!(TargetPolicy::Fixed(7).targets(&[]).is_empty());
    }

    #[test]
    fn advance_at_least_raises_to_required_then_by_one_up_to_the_cap() {
        let policy = TargetPolicy::AdvanceAtLeast {
            required: 5,
            cap: Some(20),
        };
        assert_eq!(policy.targets(&[0, 4, 5, 19, 20]), [5, 5, 6, 20, 20]);
        let uncapped = TargetPolicy::AdvanceAtLeast {
            required: 5,
            cap: None,
        };
        assert_eq!(uncapped.targets(&[20, u64::MAX]), [21, u64::MAX]);
    }

    #[test]
    fn advance_global_max_gives_every_node_one_above_the_highest() {
        let uncapped = TargetPolicy::AdvanceGlobalMax { cap: None };
        assert_eq!(uncapped.targets(&[3, 9, 0]), [10, 10, 10]);
        assert!(uncapped.targets(&[]).is_empty());
        // A node at the cap is never asked for one more.
        let capped = TargetPolicy::AdvanceGlobalMax { cap: Some(20) };
        assert_eq!(capped.targets(&[20, 4]), [20, 20]);
        assert_eq!(capped.targets(&[19, 4]), [20, 20]);
    }

    #[test]
    fn watch_pairs_nodes_baselines_and_targets() {
        let watches = watch(
            &[1, 3],
            &[4, 6],
            TargetPolicy::AdvanceGlobalMax { cap: None },
        );
        assert_eq!(
            watches,
            [
                Watch {
                    node: 1,
                    baseline: 4,
                    target: 7
                },
                Watch {
                    node: 3,
                    baseline: 6,
                    target: 7
                },
            ]
        );
    }

    /// What `on_stall` saw: the missed nodes and the per-node text.
    type Seen = Vec<(Vec<usize>, String)>;

    /// Runs one wait in a fresh runtime: the waiters end after `ready_after`
    /// (never with `None`), the window is 10 s, and node 2's progress is 4.
    /// `excuse` makes `on_stall` excuse the stall. Returns whether the wait
    /// reached its targets, what `on_stall` saw and how often `current` was read.
    fn run_wait(
        mode: HealMode,
        ready_after: Option<Duration>,
        excuse: bool,
    ) -> (bool, Seen, usize) {
        deterministic::Runner::default().start(|context| async move {
            let phase = Phase {
                failure: "test: no progress",
                name: "phase-1",
                since: context.current(),
                window: Duration::from_secs(10),
                mode,
            };
            let watched = [Watch {
                node: 2,
                baseline: 1,
                target: 5,
            }];
            let waiters = {
                let context = context.child("waiters");
                async move {
                    match ready_after {
                        Some(after) => {
                            context.sleep(after).await;
                            true
                        }
                        None => std::future::pending().await,
                    }
                }
            };
            let mut seen = Vec::new();
            let mut reads = 0;
            let reached = wait(
                &context,
                &phase,
                &watched,
                waiters,
                async |_| {
                    reads += 1;
                    4
                },
                |stall| {
                    seen.push((stall.missed.clone(), stall.nodes.clone()));
                    (!excuse).then(|| " extra=state".to_owned())
                },
            )
            .await;
            assert!(context.current() <= phase.deadline());
            (reached, seen, reads)
        })
    }

    #[test]
    fn a_wait_that_reaches_its_targets_calls_nothing() {
        for mode in [HealMode::Progress, HealMode::SafetyOnly] {
            let (reached, stalls, reads) = run_wait(mode, Some(Duration::from_secs(3)), false);
            assert!(reached);
            assert!(stalls.is_empty());
            assert_eq!(reads, 0);
        }
    }

    #[test]
    fn a_safety_only_wait_that_misses_returns_false_and_calls_nothing() {
        let (reached, stalls, reads) = run_wait(HealMode::SafetyOnly, None, false);
        assert!(!reached);
        assert!(stalls.is_empty());
        assert_eq!(reads, 0);
    }

    #[test]
    fn an_excused_stall_returns_false() {
        let (reached, stalls, reads) = run_wait(HealMode::Progress, None, true);
        assert!(!reached);
        assert_eq!(reads, 1);
        assert_eq!(stalls.len(), 1);
        assert_eq!(stalls[0].0, [2]);
    }

    #[test]
    fn a_progress_wait_that_misses_names_its_failure() {
        let panic = catch_unwind(AssertUnwindSafe(|| {
            run_wait(HealMode::Progress, None, false);
        }))
        .expect_err("the wait must fail");
        let message = panic
            .downcast_ref::<String>()
            .cloned()
            .expect("a formatted panic");
        assert_eq!(
            message,
            "test: no progress within 10s: phase=phase-1; node2={baseline=1 target=5 current=4} extra=state"
        );
    }

    /// Under an armed rollback plan, a failed wait also names the plan.
    #[test]
    fn a_progress_wait_that_misses_names_the_rollback_plan() {
        let plan = rollback::RollbackPlan {
            nodes: rollback::NODES,
            term_offset: 2,
            peer: 1,
            cut: true,
            isolate_peer: false,
            crash: true,
            stage_delay: Duration::from_millis(20),
            down: Duration::ZERO,
        };
        let panic = catch_unwind(AssertUnwindSafe(|| {
            rollback::run(plan, || run_wait(HealMode::Progress, None, false));
        }))
        .expect_err("the wait must fail");
        let message = panic
            .downcast_ref::<String>()
            .cloned()
            .expect("a formatted panic");
        assert_eq!(
            message,
            format!(
                "test: no progress within 10s: phase=phase-1; node2={{baseline=1 target=5 current=4}} extra=state rollback={plan}"
            )
        );
        assert_eq!(rollback::armed(), None);
    }

    /// A ledger of four validators with a temporary clog on 1, slow links on
    /// 2 and a cut on 3.
    fn faulted_budget() -> fault_budget::FaultBudget {
        let mut budget = fault_budget::FaultBudget::new(4, 1);
        let lifetime = fault_budget::Lifetime::Temporary {
            heal_by: Duration::from_secs(5),
        };
        for (node, fault) in [
            (1, Fault::Clogged),
            (2, Fault::Slowed),
            (3, Fault::Partitioned),
        ] {
            assert_eq!(
                budget.request(node, fault, lifetime),
                fault_budget::Decision::Granted
            );
        }
        budget
    }

    /// The window does not mark faults healed: opened with no heal, it names
    /// the first fault left.
    #[test]
    fn a_window_opened_without_a_heal_names_the_fault_left() {
        let _armed = fault_budget::arm(faulted_budget());
        let panic = catch_unwind(open_window).expect_err("the barrier must fail");
        let message = panic
            .downcast_ref::<String>()
            .cloned()
            .expect("a formatted panic");
        assert_eq!(
            message,
            "fault budget: validator 1 still clogged at the heal barrier"
        );
    }

    /// A heal records the faults its steps lift: under `Progress` the cut, the
    /// slow links and the clogs, so the window opens; under `SafetyOnly` the
    /// cut and the clogs.
    #[test]
    fn a_heal_records_the_faults_it_lifts() {
        for mode in [HealMode::Progress, HealMode::SafetyOnly] {
            let mut budget = faulted_budget();
            if mode == HealMode::SafetyOnly {
                budget.enter(fault_budget::Phase::SafetyOnly);
            }
            let _armed = fault_budget::arm(budget);
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let baseline = BaselineTopology::full_mesh(4, &default_link());
                let (oracle, participants, _, _registrations) = setup_baseline_network::<
                    SimplexCertificateMock,
                >(
                    &mut context, N4F1C3, &baseline
                )
                .await;
                heal(&oracle, &participants, &baseline, mode).await;
            });
            let budget = fault_budget::peek().expect("armed");
            if mode == HealMode::Progress {
                assert_eq!(budget.phase(), fault_budget::Phase::MeasuredProgress);
                assert_eq!(budget.faulty(), 0);
            } else {
                assert!(budget.faults(1).is_empty());
                assert_eq!(budget.faults(2), [Fault::Slowed]);
                assert!(budget.faults(3).is_empty());
            }
        }
    }

    #[test]
    fn voter_gauges_print_each_engine_and_mark_a_missing_gauge() {
        let metrics = "\
engine_voter_state_current_view{public_key=\"a\"} 12
engine_voter_state_tracked_views{public_key=\"a\"} 4
";
        let engines = [
            (1, state_bounds::Node::public_key(&"a")),
            (2, state_bounds::Node::public_key(&"b")),
        ];
        assert_eq!(
            voter_gauges(metrics, &engines),
            " voter={node1={current_view=12 tracked_views=4} node2={current_view=? tracked_views=?}}"
        );
    }

    /// The plan with class 2 on every directed pair.
    fn every_pair_slowed() -> SlowPlan {
        let mut classes = [[2; slow::NODES]; slow::NODES];
        for (node, row) in classes.iter_mut().enumerate() {
            row[node] = 0;
        }
        SlowPlan::new(classes)
    }

    /// Heals a connected `N4F1C3` network whose last participant has degraded
    /// links, with every directed pair slowed, under `mode`, and returns the
    /// links [`slow::link`] gave.
    fn heal_degraded(mode: HealMode) -> Vec<slow::LinkCall> {
        Slowed {
            inner: (),
            plan: every_pair_slowed(),
        }
        .run(|()| {
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let mut input = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
                input.configuration = N4F1C3;
                input.partition = Partition::Connected;
                input.degraded_network = true;
                input.degraded_victim = slow::NODES - 1;
                let (oracle, participants, _, _registrations) =
                    setup_network::<SimplexCertificateMock>(&mut context, &input).await;
                let baseline = BaselineTopology::full_mesh(participants.len(), &default_link());
                heal(&oracle, &participants, &baseline, mode).await;
                slow::log()
            })
        })
    }

    /// The degraded network's underlying link of a directed pair: the last
    /// participant's edges are lossy.
    fn underlying(sender: usize, receiver: usize) -> Link {
        if sender == slow::NODES - 1 || receiver == slow::NODES - 1 {
            degraded_link()
        } else {
            default_link()
        }
    }

    #[test]
    fn progress_heal_gives_every_pair_the_loss_free_link() {
        let log = heal_degraded(HealMode::Progress);
        slow::check_log_healed(
            &log,
            &every_pair_slowed(),
            &SIMPLEX_CLASSES,
            underlying,
            |_, _| default_link(),
        );
    }

    #[test]
    fn safety_only_heal_keeps_the_lossy_underlying_links() {
        let log = heal_degraded(HealMode::SafetyOnly);
        slow::check_log(&log, &every_pair_slowed(), &SIMPLEX_CLASSES, underlying);
        assert!(
            log.iter()
                .any(|call| call.after_gst && call.success_rate == degraded_link().success_rate),
            "{log:?}"
        );
    }

    /// A baseline of four nodes with two pairs missing (0 to 2 and 3 to 1, each
    /// in one direction only) and one edge (1 to 2) slower than the rest.
    fn partial_baseline() -> BaselineTopology {
        let slower = Link {
            latency: Duration::from_millis(20),
            ..default_link()
        };
        BaselineTopology::from_edges(
            (0..slow::NODES)
                .flat_map(|sender| (0..slow::NODES).map(move |receiver| (sender, receiver)))
                .filter(|edge| *edge != (0, 2) && *edge != (3, 1))
                .map(|edge| {
                    let link = if edge == (1, 2) {
                        slower.clone()
                    } else {
                        default_link()
                    };
                    (edge, link)
                }),
        )
    }

    /// Each directed pair and whether it had a link at the end of a run.
    type Linked = Vec<((usize, usize), bool)>;

    /// Builds `baseline`, then applies a cut, degraded links on the last node's
    /// edges, slow classes on every pair and a spell, and heals under `mode`.
    /// Returns the links [`slow::link`] gave and, for each directed pair, its
    /// link at the end, probed by removing it: `true` when it had one.
    fn heal_faulted(baseline: BaselineTopology, mode: HealMode) -> (Vec<slow::LinkCall>, Linked) {
        let plan = every_pair_slowed().with_spells(vec![Spell {
            sender: 1,
            receiver: 3,
            start: Duration::ZERO,
            length: Duration::from_secs(1),
            extra: Duration::from_millis(300),
        }]);
        Slowed { inner: (), plan }.run(|()| {
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let (oracle, participants, _, _registrations) = setup_baseline_network::<
                    SimplexCertificateMock,
                >(
                    &mut context, N4F1C3, &baseline
                )
                .await;
                // {{0, 1, 3}, {2}}
                let cut = SetPartition::n4(2);
                apply_partition_over_topology(&oracle, &participants, &baseline, Some(&cut)).await;
                setup_degraded_network(
                    &oracle,
                    &participants,
                    participants.len() - 1,
                    &baseline,
                    Some(&cut),
                )
                .await;
                slow::start(
                    &context,
                    &oracle,
                    &participants,
                    &baseline,
                    Some(&cut),
                    context.current(),
                    Duration::from_secs(2),
                )
                .await;
                context.sleep(Duration::from_millis(500)).await;
                heal(&oracle, &participants, &baseline, mode).await;
                let mut linked = Vec::new();
                for (i1, v1) in participants.iter().enumerate() {
                    for (i2, v2) in participants.iter().enumerate() {
                        if i1 != i2 {
                            let had = oracle.remove_link(v1.clone(), v2.clone()).await.is_ok();
                            linked.push(((i1, i2), had));
                        }
                    }
                }
                (slow::log(), linked)
            })
        })
    }

    /// The degraded links follow the cut active when they are set up: each
    /// edge of the victim (the last node) that the cut leaves is linked, and
    /// each edge the cut removes stays unlinked.
    #[test]
    fn degraded_links_skip_the_edges_a_cut_removes() {
        deterministic::Runner::seeded(1).start(|mut context| async move {
            let baseline = BaselineTopology::full_mesh(4, &default_link());
            let (oracle, participants, _, _registrations) =
                setup_baseline_network::<SimplexCertificateMock>(&mut context, N4F1C3, &baseline)
                    .await;
            // {{0, 1, 3}, {2}}: cuts the victim, 3, from 2.
            let cut = SetPartition::n4(2);
            apply_partition_over_topology(&oracle, &participants, &baseline, Some(&cut)).await;
            setup_degraded_network(
                &oracle,
                &participants,
                participants.len() - 1,
                &baseline,
                Some(&cut),
            )
            .await;
            for (sender, receiver, linked) in [
                (3, 0, true),
                (0, 3, true),
                (3, 1, true),
                (1, 3, true),
                (3, 2, false),
                (2, 3, false),
            ] {
                let had = oracle
                    .remove_link(participants[sender].clone(), participants[receiver].clone())
                    .await
                    .is_ok();
                assert_eq!(had, linked, "{sender} -> {receiver}");
            }
        });
    }

    /// The degraded links go to every edge of the named victim, which need not
    /// be the last node, and to no other edge.
    #[test]
    fn degraded_links_follow_the_named_victim() {
        let victim = 1;
        let calls = Slowed {
            inner: (),
            plan: every_pair_slowed(),
        }
        .run(|()| {
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let baseline = BaselineTopology::full_mesh(4, &default_link());
                let (oracle, participants, _, _registrations) = setup_baseline_network::<
                    SimplexCertificateMock,
                >(
                    &mut context, N4F1C3, &baseline
                )
                .await;
                setup_degraded_network(&oracle, &participants, victim, &baseline, None).await;
                slow::log()
            })
        });
        let degraded: std::collections::BTreeSet<_> = calls
            .iter()
            .filter(|call| call.success_rate == degraded_link().success_rate)
            .map(|call| (call.sender, call.receiver))
            .collect();
        let expected: std::collections::BTreeSet<_> = (0..4)
            .filter(|peer| *peer != victim)
            .flat_map(|peer| [(victim, peer), (peer, victim)])
            .collect();
        assert_eq!(degraded, expected);
    }

    /// In a run whose slow links start after a lead-in, the heal under either
    /// mode restores exactly the baseline topology: every baseline edge, the
    /// cut, degraded and slowed ones included, gets its own healthy link, and
    /// a pair absent from the baseline gets no link, before or after the heal.
    #[test]
    fn a_heal_restores_exactly_the_baseline_topology() {
        let baseline = partial_baseline();
        for mode in [HealMode::Progress, HealMode::SafetyOnly] {
            let (log, linked) = heal_faulted(baseline.clone(), mode);
            for ((sender, receiver), had) in linked {
                assert_eq!(
                    had,
                    baseline.contains(sender, receiver),
                    "{mode:?} {sender}->{receiver}"
                );
            }
            assert!(
                log.iter()
                    .all(|call| baseline.contains(call.sender, call.receiver)),
                "{mode:?} {log:?}"
            );
            // The faults took effect before the heal.
            assert!(
                log.iter().any(
                    |call| !call.after_gst && call.success_rate == degraded_link().success_rate
                ),
                "{mode:?} {log:?}"
            );
            assert!(
                log.iter().any(|call| call.spell.is_some()),
                "{mode:?} {log:?}"
            );
            let healed: Vec<_> = log.iter().filter(|call| call.after_gst).collect();
            assert_eq!(healed.len(), baseline.iter().count(), "{mode:?} {log:?}");
            for call in healed {
                let base = baseline
                    .link(call.sender, call.receiver)
                    .expect("a healed pair is a baseline edge");
                assert_eq!(
                    (call.latency, call.jitter, call.success_rate),
                    (base.latency, base.jitter, base.success_rate),
                    "{mode:?} {call:?}"
                );
            }
        }
    }
}
