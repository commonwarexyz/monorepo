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
//!
//! [`run_three_phase`] runs the lifecycle of a run with a GST through a
//! [`ThreePhaseDriver`]: the fault phase, the heal and the progress gate after
//! it, then the end-of-run safety checks. It records the run's liveness verdict
//! in [`crate::reach`] and reads progress for a stall only on a miss under
//! [`HealMode::Progress`]. Under [`HealMode::SafetyOnly`] the wait after the
//! heal lasts at most the driver's safety tail ([`effective_window`]).

use crate::{
    clog,
    fault_budget::{self, Fault},
    gray_failure, reach, rollback, slow, state_bounds,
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

/// The longest a run that checks safety only waits after its heal, when its
/// driver gives no shorter tail ([`effective_window`]). It equals
/// [`crate::MAX_SLEEP_DURATION`] and outlasts the 10 s prune window of the
/// multi-epoch Marshal runner.
pub const SAFETY_TAIL_WINDOW: Duration = Duration::from_secs(15);

/// The base of the limit of the wait in [`await_pre_heal_messages`] for the
/// honest nodes to read every message the network delivered to them before
/// the heal ([`clog::drain`]). The limit is this plus the longest one of
/// their receivers takes to return what it holds when the wait starts, at its
/// paced rate (as [`clog::drain`] states), so with nothing queued it is this.
/// A node that has not read those messages by the limit fails the run as
/// blind.
pub const CLOG_DRAIN_BOUND: Duration = Duration::from_secs(10);

/// How long [`await_pre_heal_messages`] waits, once the honest nodes have read
/// every message sent before the heal, for them to act on what they read. An
/// engine finalizes within a few runtime cycles of reading what completes a
/// view.
pub const PROCESSING_ALLOWANCE: Duration = Duration::from_millis(100);

/// The window of the progress wait of a run in `mode`: `progress_window` under
/// [`HealMode::Progress`], and at most `safety_tail` under
/// [`HealMode::SafetyOnly`], whose wait never fails.
pub fn effective_window(
    mode: HealMode,
    progress_window: Duration,
    safety_tail: Duration,
) -> Duration {
    match mode {
        HealMode::Progress => progress_window,
        HealMode::SafetyOnly => progress_window.min(safety_tail),
    }
}

/// Waits until the messages sent before a heal have reached the honest nodes
/// `honest` and been acted on, so the progress a runner reads next counts
/// them: until each has crossed its link (`in_flight`, the longest a message
/// sent before the heal takes), until each of those nodes has read every
/// message the network delivered to it by then ([`clog::drain`]: in a clog's
/// queue, its receivers' pacing queue or the network's receiver), and then
/// [`PROCESSING_ALLOWANCE`] more.
///
/// # Panics
///
/// With `failure_prefix` when a node has not read those messages within the
/// drain's limit ([`CLOG_DRAIN_BOUND`] plus the release time of the backlog):
/// the run cannot read fresh baselines.
pub async fn await_pre_heal_messages<K: Array>(
    context: &deterministic::Context,
    honest: &[K],
    in_flight: Duration,
    failure_prefix: &str,
) {
    context.sleep(in_flight).await;
    if let Err(limit) = clog::drain_within(context, honest, CLOG_DRAIN_BOUND).await {
        panic!(
            "{failure_prefix}: an honest node left messages delivered before the heal unread for {limit:?}"
        );
    }
    context.sleep(PROCESSING_ALLOWANCE).await;
}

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

/// How the fault phase of a run ended ([`ThreePhaseDriver::run_fault_phase`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultPhaseOutcome {
    /// The faults reached GST, or ended early as the run's schedule allows:
    /// [`run_three_phase`] heals the network ([`heal`]) and the progress gate
    /// counts from the end of the heal.
    Heal,
    /// The run has no GST: it skips the heal and its progress gate counts from
    /// `since`.
    Connected { since: SystemTime },
    /// Every watched node reached its target during the fault phase: the run
    /// releases its clogs, skips the heal and the progress gate, and checks
    /// safety.
    CompletedBeforeGst,
}

/// The progress gate a driver plans after the heal, from baselines it reads
/// then ([`ThreePhaseDriver::plan_post_gst`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PostGstPlan {
    /// Wait for `watches` within [`effective_window`] of `progress_window` and
    /// `safety_tail` under the run's mode.
    Wait {
        watches: Vec<Watch>,
        progress_window: Duration,
        safety_tail: Duration,
    },
    /// Every watched node is already at its ceiling, so the gate measures
    /// nothing and is skipped.
    Unmeasured,
}

/// How the lifecycle of [`run_three_phase`] went, for the hooks that follow
/// the progress gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipelineOutcome {
    /// The run's mode.
    pub mode: HealMode,
    /// When the heal ended, for a run that healed.
    pub healed_at: Option<SystemTime>,
    /// Whether the progress gate passed: `None` when no gate ran, `Some(false)`
    /// for a miss under [`HealMode::SafetyOnly`] or a stall the driver
    /// excused.
    pub gate_reached: Option<bool>,
    /// Whether the plan measured nothing ([`PostGstPlan::Unmeasured`]).
    pub unmeasured: bool,
}

/// The harness side of [`run_three_phase`]: the run's fault phase, its
/// progress metric and its safety checks. Every method is called at most once
/// per run, except [`ThreePhaseDriver::current_progress`], called once per
/// watched node on a stall.
pub trait ThreePhaseDriver {
    /// The participants' key.
    type Key: Array;
    /// What the run returns.
    type EndResult;

    /// Whether the run checks progress after its heal. Read before the fault
    /// phase and again after it: a fault phase that leaves the run unable to
    /// make progress, such as one that takes a node down for good past the
    /// committee's tolerance, turns the run to [`HealMode::SafetyOnly`]. A run
    /// never turns back to [`HealMode::Progress`].
    fn mode(&self) -> HealMode;

    /// The topology [`heal`] restores.
    fn baseline(&self) -> BaselineTopology;

    /// The start of the failure message of a stall, after a heal (`healed`) or
    /// on a run without one.
    fn failure_prefix(&self, healed: bool) -> &'static str;

    /// The phase's name in the failure message of a stall.
    fn gate_name(&self, healed: bool) -> &'static str {
        if healed { "post-gst" } else { "connected" }
    }

    /// Runs the run's faults until GST or until they end early, and lifts the
    /// temporary faults that [`heal`] does not end.
    fn run_fault_phase(
        &mut self,
        context: &deterministic::Context,
    ) -> impl Future<Output = FaultPhaseOutcome>;

    /// Runs right after the heal that ended at `healed_at`, before
    /// [`ThreePhaseDriver::plan_post_gst`] reads baselines.
    fn after_heal(
        &mut self,
        _context: &deterministic::Context,
        _healed_at: SystemTime,
    ) -> impl Future<Output = ()> {
        std::future::ready(())
    }

    /// Reads the watched nodes' baselines and plans the progress gate; a run
    /// that healed passes when the heal ended.
    fn plan_post_gst(
        &mut self,
        context: &deterministic::Context,
        healed_at: Option<SystemTime>,
    ) -> impl Future<Output = PostGstPlan>;

    /// Waits until every watch of `watches` reaches its target, or until
    /// `phase` ends, and returns whether the watches reached their targets.
    fn wait_gate(
        &mut self,
        context: &deterministic::Context,
        phase: &Phase<'_>,
        watches: &[Watch],
    ) -> impl Future<Output = bool>;

    /// The progress of `node` now.
    fn current_progress(&mut self, node: usize) -> impl Future<Output = u64>;

    /// The run's state for the failure message of `stall` (each item starting
    /// with a space), or `None` to excuse the stall.
    fn on_stall(&mut self, context: &deterministic::Context, stall: &Stall<'_>) -> Option<String>;

    /// Runs once the progress gate is done, skipped or passed; `phase` is the
    /// gate's phase when one ran.
    fn after_gate(
        &mut self,
        _context: &deterministic::Context,
        _phase: Option<&Phase<'_>>,
        _outcome: PipelineOutcome,
    ) -> impl Future<Output = ()> {
        std::future::ready(())
    }

    /// Checks the run's safety at its end and returns its result.
    fn check_safety(
        self,
        context: &deterministic::Context,
        outcome: PipelineOutcome,
    ) -> impl Future<Output = Self::EndResult>;
}

/// Runs the lifecycle of a run with a GST through `driver`:
///
/// 1. Records [`reach::labels::oracle::LIVENESS_SAFETY_ONLY`] for a run under
///    [`HealMode::SafetyOnly`].
/// 2. Runs the fault phase. A run under [`HealMode::Progress`] whose driver
///    then gives [`HealMode::SafetyOnly`] goes on under it and records
///    [`reach::labels::oracle::LIVENESS_SAFETY_ONLY`]. A run whose watched
///    nodes completed during it records
///    [`reach::labels::oracle::LIVENESS_CHECKED`] under
///    [`HealMode::Progress`], releases its clogs ([`clog::release_all`]) and
///    goes to the end-of-run checks. A run that reached GST heals over the
///    driver's baseline ([`heal`]) and calls the driver's `after_heal`; its
///    gate counts from the end of the heal. A connected run skips the heal.
/// 3. Plans the progress gate. A plan that measures nothing records
///    [`reach::labels::oracle::LIVENESS_UNMEASURED`] under
///    [`HealMode::Progress`]. Otherwise the gate waits within
///    [`effective_window`]; a miss under [`HealMode::Progress`] reads each
///    watched node's progress and asks the driver's `on_stall`, then panics as
///    [`conclude`] does, unless the driver excuses the stall. Under
///    [`HealMode::Progress`] it records
///    [`reach::labels::oracle::LIVENESS_CHECKED`] for a pass and
///    [`reach::labels::oracle::LIVENESS_SAFETY_ONLY`] for an excused stall.
/// 4. Calls the driver's `after_gate`, then returns its end-of-run checks.
///
/// A gate that passes, and every gate under [`HealMode::SafetyOnly`], reads no
/// progress and calls no `on_stall`, so it adds no runtime event to the run.
///
/// # Panics
///
/// As [`conclude`], on a stall under [`HealMode::Progress`] that the driver
/// does not excuse.
pub async fn run_three_phase<D: ThreePhaseDriver>(
    context: &deterministic::Context,
    oracle: &Oracle<D::Key, deterministic::Context>,
    participants: &[D::Key],
    mut driver: D,
) -> D::EndResult {
    let mut mode = driver.mode();
    if mode == HealMode::SafetyOnly {
        reach::record(reach::labels::oracle::LIVENESS_SAFETY_ONLY);
    }
    let fault_phase = driver.run_fault_phase(context).await;
    if mode == HealMode::Progress && driver.mode() == HealMode::SafetyOnly {
        mode = HealMode::SafetyOnly;
        reach::record(reach::labels::oracle::LIVENESS_SAFETY_ONLY);
    }
    let (healed_at, since) = match fault_phase {
        FaultPhaseOutcome::CompletedBeforeGst => {
            if mode == HealMode::Progress {
                reach::record(reach::labels::oracle::LIVENESS_CHECKED);
            }
            clog::release_all().await;
            let outcome = PipelineOutcome {
                mode,
                healed_at: None,
                gate_reached: None,
                unmeasured: false,
            };
            driver.after_gate(context, None, outcome).await;
            return driver.check_safety(context, outcome).await;
        }
        FaultPhaseOutcome::Heal => {
            heal(oracle, participants, &driver.baseline(), mode).await;
            let healed_at = context.current();
            driver.after_heal(context, healed_at).await;
            (Some(healed_at), healed_at)
        }
        FaultPhaseOutcome::Connected { since } => (None, since),
    };
    let healed = healed_at.is_some();
    let outcome = match driver.plan_post_gst(context, healed_at).await {
        PostGstPlan::Unmeasured => {
            if mode == HealMode::Progress {
                reach::record(reach::labels::oracle::LIVENESS_UNMEASURED);
            }
            let outcome = PipelineOutcome {
                mode,
                healed_at,
                gate_reached: None,
                unmeasured: true,
            };
            driver.after_gate(context, None, outcome).await;
            outcome
        }
        PostGstPlan::Wait {
            watches,
            progress_window,
            safety_tail,
        } => {
            let phase = Phase {
                failure: driver.failure_prefix(healed),
                name: driver.gate_name(healed),
                since,
                window: effective_window(mode, progress_window, safety_tail),
                mode,
            };
            let reached = driver.wait_gate(context, &phase, &watches).await;
            let passed = if reached || mode == HealMode::SafetyOnly {
                reached
            } else {
                let mut now = Vec::with_capacity(watches.len());
                for watch in &watches {
                    now.push(driver.current_progress(watch.node).await);
                }
                judge(&phase, &watches, now, |stall| {
                    driver.on_stall(context, stall)
                })
            };
            if mode == HealMode::Progress {
                reach::record(if passed {
                    reach::labels::oracle::LIVENESS_CHECKED
                } else {
                    reach::labels::oracle::LIVENESS_SAFETY_ONLY
                });
            }
            let outcome = PipelineOutcome {
                mode,
                healed_at,
                gate_reached: Some(passed),
                unmeasured: false,
            };
            driver.after_gate(context, Some(&phase), outcome).await;
            outcome
        }
    };
    driver.check_safety(context, outcome).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FuzzInput, N4F1C3, default_link, degraded_link, setup_baseline_network,
        setup_degraded_network, setup_network,
        simplex::SimplexCertificateMock,
        slow::{SIMPLEX_CLASSES, SlowPlan, Slowed, Spell},
        utils::{Action, Partition, SetPartition, link_peers},
    };
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_p2p::{
        Receiver as _, Recipients, Sender as _,
        simulated::{Config as NetworkConfig, Link, Network},
    };
    use commonware_runtime::{Quota, Runner as _, Spawner as _, Supervisor as _};
    use commonware_utils::{NZU32, NZUsize};
    use std::{
        cell::RefCell,
        panic::{AssertUnwindSafe, catch_unwind},
    };

    #[test]
    fn effective_window_caps_only_safety_only_runs() {
        let long = Duration::from_secs(360);
        let tail = Duration::from_secs(15);
        assert_eq!(effective_window(HealMode::Progress, long, tail), long);
        assert_eq!(effective_window(HealMode::SafetyOnly, long, tail), tail);
        assert_eq!(effective_window(HealMode::SafetyOnly, tail, long), tail);
        assert_eq!(
            effective_window(HealMode::Progress, Duration::from_secs(3), tail),
            Duration::from_secs(3)
        );
    }

    /// The key of the mock driver's network.
    type Key = crate::PublicKeyOf<SimplexCertificateMock>;

    /// What a [`Mock`] driver saw, in order.
    #[derive(Debug, Default)]
    struct Saw {
        /// The driver methods called, in order.
        calls: Vec<&'static str>,
        /// The `healed_at` that `after_heal` and `plan_post_gst` got.
        healed_at: Vec<Option<SystemTime>>,
        /// The gate's failure, name, start and window, when a gate ran.
        phase: Option<(String, String, SystemTime, Duration)>,
        /// The nodes `current_progress` read.
        read: Vec<usize>,
        /// The missed nodes and the node text `on_stall` got.
        stall: Option<(Vec<usize>, String)>,
        /// The name of the phase `after_gate` got, and the outcome.
        after_gate: Option<(Option<String>, PipelineOutcome)>,
        /// The outcome `check_safety` got.
        checked: Option<PipelineOutcome>,
        /// When the fault phase ended.
        faults_end: Option<SystemTime>,
    }

    /// A driver whose fault phase ends with `fault`, whose plan is `plan` and
    /// whose gate returns `reached`; it excuses a stall when `excuse`.
    struct Mock {
        mode: HealMode,
        /// The mode the fault phase leaves, when it changes it.
        mode_after: Option<HealMode>,
        fault: FaultPhaseOutcome,
        plan: PostGstPlan,
        reached: bool,
        excuse: bool,
        seen: RefCell<Saw>,
    }

    impl Mock {
        fn new(mode: HealMode, fault: FaultPhaseOutcome, plan: PostGstPlan, reached: bool) -> Self {
            Self {
                mode,
                mode_after: None,
                fault,
                plan,
                reached,
                excuse: false,
                seen: RefCell::new(Saw::default()),
            }
        }

        fn call(&self, name: &'static str) {
            self.seen.borrow_mut().calls.push(name);
        }
    }

    impl ThreePhaseDriver for Mock {
        type Key = Key;
        type EndResult = Saw;

        fn mode(&self) -> HealMode {
            self.mode
        }

        fn baseline(&self) -> BaselineTopology {
            self.call("baseline");
            BaselineTopology::full_mesh(4, &default_link())
        }

        fn failure_prefix(&self, healed: bool) -> &'static str {
            if healed {
                "mock: no progress after GST"
            } else {
                "mock: no progress"
            }
        }

        async fn run_fault_phase(&mut self, context: &deterministic::Context) -> FaultPhaseOutcome {
            self.call("run_fault_phase");
            context.sleep(Duration::from_secs(2)).await;
            self.seen.borrow_mut().faults_end = Some(context.current());
            if let Some(mode) = self.mode_after {
                self.mode = mode;
            }
            self.fault
        }

        async fn after_heal(&mut self, _context: &deterministic::Context, healed_at: SystemTime) {
            self.call("after_heal");
            self.seen.borrow_mut().healed_at.push(Some(healed_at));
        }

        async fn plan_post_gst(
            &mut self,
            _context: &deterministic::Context,
            healed_at: Option<SystemTime>,
        ) -> PostGstPlan {
            self.call("plan_post_gst");
            self.seen.borrow_mut().healed_at.push(healed_at);
            self.plan.clone()
        }

        async fn wait_gate(
            &mut self,
            _context: &deterministic::Context,
            phase: &Phase<'_>,
            _watches: &[Watch],
        ) -> bool {
            self.call("wait_gate");
            self.seen.borrow_mut().phase = Some((
                phase.failure.to_owned(),
                phase.name.to_owned(),
                phase.since,
                phase.window,
            ));
            self.reached
        }

        async fn current_progress(&mut self, node: usize) -> u64 {
            self.call("current_progress");
            self.seen.borrow_mut().read.push(node);
            u64::try_from(node).unwrap()
        }

        fn on_stall(
            &mut self,
            _context: &deterministic::Context,
            stall: &Stall<'_>,
        ) -> Option<String> {
            self.call("on_stall");
            self.seen.borrow_mut().stall = Some((stall.missed.clone(), stall.nodes.clone()));
            (!self.excuse).then(|| " mock=state".to_owned())
        }

        async fn after_gate(
            &mut self,
            _context: &deterministic::Context,
            phase: Option<&Phase<'_>>,
            outcome: PipelineOutcome,
        ) {
            self.call("after_gate");
            let name = phase.map(|phase| phase.name.to_owned());
            self.seen.borrow_mut().after_gate = Some((name, outcome));
        }

        async fn check_safety(
            self,
            _context: &deterministic::Context,
            outcome: PipelineOutcome,
        ) -> Saw {
            self.call("check_safety");
            let mut seen = self.seen.into_inner();
            seen.checked = Some(outcome);
            seen
        }
    }

    /// The oracle labels a run recorded.
    type Labels = [u64; 3];

    /// Runs `driver` through [`run_three_phase`] over a connected four-node
    /// network, and returns what it saw and the liveness labels the run
    /// recorded (checked, safety-only, unmeasured).
    fn run_mock(driver: Mock) -> (Saw, Labels) {
        reach::reset();
        let seen = deterministic::Runner::seeded(1).start(|mut context| async move {
            let baseline = BaselineTopology::full_mesh(4, &default_link());
            let (oracle, participants, _, _registrations) =
                setup_baseline_network::<SimplexCertificateMock>(&mut context, N4F1C3, &baseline)
                    .await;
            run_three_phase(&context, &oracle, &participants, driver).await
        });
        let labels = [
            reach::count(reach::labels::oracle::LIVENESS_CHECKED),
            reach::count(reach::labels::oracle::LIVENESS_SAFETY_ONLY),
            reach::count(reach::labels::oracle::LIVENESS_UNMEASURED),
        ];
        (seen, labels)
    }

    /// A plan of one watch, node 2 from 1 to 5, with a 360 s window and a
    /// 15 s safety tail.
    fn one_watch() -> PostGstPlan {
        PostGstPlan::Wait {
            watches: vec![Watch {
                node: 2,
                baseline: 1,
                target: 5,
            }],
            progress_window: Duration::from_secs(360),
            safety_tail: SAFETY_TAIL_WINDOW,
        }
    }

    #[test]
    fn a_run_completed_before_gst_skips_the_heal_and_the_gate() {
        for (mode, labels) in [
            (HealMode::Progress, [1, 0, 0]),
            (HealMode::SafetyOnly, [0, 1, 0]),
        ] {
            let driver = Mock::new(
                mode,
                FaultPhaseOutcome::CompletedBeforeGst,
                one_watch(),
                true,
            );
            let (seen, recorded) = run_mock(driver);
            assert_eq!(
                seen.calls,
                ["run_fault_phase", "after_gate", "check_safety"],
                "{mode:?}"
            );
            let outcome = PipelineOutcome {
                mode,
                healed_at: None,
                gate_reached: None,
                unmeasured: false,
            };
            assert_eq!(seen.after_gate, Some((None, outcome)));
            assert_eq!(seen.checked, Some(outcome));
            assert_eq!(recorded, labels, "{mode:?}");
        }
    }

    /// A run whose fault phase turns its driver to safety-only goes on under
    /// it: its gate waits the safety tail, judges no stall and records the
    /// safety-only label once. A safety-only run that its driver turns to
    /// progress stays safety-only.
    #[test]
    fn a_fault_phase_can_turn_a_run_safety_only() {
        let since = SystemTime::UNIX_EPOCH + Duration::from_millis(1234);
        for (mode, after) in [
            (HealMode::Progress, HealMode::SafetyOnly),
            (HealMode::SafetyOnly, HealMode::Progress),
        ] {
            let mut driver = Mock::new(
                mode,
                FaultPhaseOutcome::Connected { since },
                one_watch(),
                false,
            );
            driver.mode_after = Some(after);
            let (seen, labels) = run_mock(driver);
            assert_eq!(
                seen.calls,
                [
                    "run_fault_phase",
                    "plan_post_gst",
                    "wait_gate",
                    "after_gate",
                    "check_safety"
                ],
                "{mode:?}"
            );
            assert_eq!(
                seen.phase.map(|(.., window)| window),
                Some(SAFETY_TAIL_WINDOW),
                "{mode:?}"
            );
            let outcome = PipelineOutcome {
                mode: HealMode::SafetyOnly,
                healed_at: None,
                gate_reached: Some(false),
                unmeasured: false,
            };
            assert_eq!(seen.checked, Some(outcome), "{mode:?}");
            assert_eq!(labels, [0, 1, 0], "{mode:?}");
        }
    }

    #[test]
    fn a_connected_run_skips_the_heal_and_waits_from_its_start() {
        let since = SystemTime::UNIX_EPOCH + Duration::from_millis(1234);
        let driver = Mock::new(
            HealMode::Progress,
            FaultPhaseOutcome::Connected { since },
            one_watch(),
            true,
        );
        let (seen, labels) = run_mock(driver);
        assert_eq!(
            seen.calls,
            [
                "run_fault_phase",
                "plan_post_gst",
                "wait_gate",
                "after_gate",
                "check_safety"
            ]
        );
        assert_eq!(seen.healed_at, [None]);
        assert_eq!(
            seen.phase,
            Some((
                "mock: no progress".to_owned(),
                "connected".to_owned(),
                since,
                Duration::from_secs(360)
            ))
        );
        let outcome = PipelineOutcome {
            mode: HealMode::Progress,
            healed_at: None,
            gate_reached: Some(true),
            unmeasured: false,
        };
        assert_eq!(
            seen.after_gate,
            Some((Some("connected".to_owned()), outcome))
        );
        assert_eq!(seen.checked, Some(outcome));
        assert_eq!(labels, [1, 0, 0]);
    }

    #[test]
    fn an_unmeasured_plan_heals_skips_the_gate_and_records_unmeasured_once() {
        for (mode, labels) in [
            (HealMode::Progress, [0, 0, 1]),
            (HealMode::SafetyOnly, [0, 1, 0]),
        ] {
            let driver = Mock::new(mode, FaultPhaseOutcome::Heal, PostGstPlan::Unmeasured, true);
            let (seen, recorded) = run_mock(driver);
            assert_eq!(
                seen.calls,
                [
                    "run_fault_phase",
                    "baseline",
                    "after_heal",
                    "plan_post_gst",
                    "after_gate",
                    "check_safety"
                ],
                "{mode:?}"
            );
            let healed_at = seen.healed_at[0];
            assert!(healed_at.is_some());
            assert_eq!(seen.healed_at, [healed_at, healed_at]);
            let outcome = PipelineOutcome {
                mode,
                healed_at,
                gate_reached: None,
                unmeasured: true,
            };
            assert_eq!(seen.after_gate, Some((None, outcome)));
            assert_eq!(seen.checked, Some(outcome));
            assert_eq!(recorded, labels, "{mode:?}");
        }
    }

    #[test]
    fn a_passing_progress_gate_reads_nothing_and_counts_from_the_heal() {
        let driver = Mock::new(
            HealMode::Progress,
            FaultPhaseOutcome::Heal,
            one_watch(),
            true,
        );
        let (seen, labels) = run_mock(driver);
        assert_eq!(
            seen.calls,
            [
                "run_fault_phase",
                "baseline",
                "after_heal",
                "plan_post_gst",
                "wait_gate",
                "after_gate",
                "check_safety"
            ]
        );
        let healed_at = seen.healed_at[0].expect("healed");
        assert!(healed_at >= seen.faults_end.expect("fault phase ended"));
        assert_eq!(
            seen.phase,
            Some((
                "mock: no progress after GST".to_owned(),
                "post-gst".to_owned(),
                healed_at,
                Duration::from_secs(360)
            ))
        );
        assert!(seen.read.is_empty());
        assert!(seen.stall.is_none());
        let outcome = PipelineOutcome {
            mode: HealMode::Progress,
            healed_at: Some(healed_at),
            gate_reached: Some(true),
            unmeasured: false,
        };
        assert_eq!(
            seen.after_gate,
            Some((Some("post-gst".to_owned()), outcome))
        );
        assert_eq!(seen.checked, Some(outcome));
        assert_eq!(labels, [1, 0, 0]);
    }

    #[test]
    fn a_progress_stall_reads_each_watch_and_names_its_failure() {
        let plan = PostGstPlan::Wait {
            watches: vec![
                Watch {
                    node: 2,
                    baseline: 1,
                    target: 5,
                },
                Watch {
                    node: 3,
                    baseline: 1,
                    target: 3,
                },
            ],
            progress_window: Duration::from_secs(360),
            safety_tail: SAFETY_TAIL_WINDOW,
        };
        let driver = Mock::new(HealMode::Progress, FaultPhaseOutcome::Heal, plan, false);
        let panic = catch_unwind(AssertUnwindSafe(|| run_mock(driver)))
            .expect_err("the stall must fail the run");
        let message = panic
            .downcast_ref::<String>()
            .cloned()
            .expect("a formatted panic");
        assert_eq!(
            message,
            "mock: no progress after GST within 360s: phase=post-gst; \
             node2={baseline=1 target=5 current=2} node3={baseline=1 target=3 current=3} mock=state"
        );
    }

    #[test]
    fn an_excused_progress_stall_is_safety_only_and_checks_safety() {
        let mut driver = Mock::new(
            HealMode::Progress,
            FaultPhaseOutcome::Heal,
            one_watch(),
            false,
        );
        driver.excuse = true;
        let (seen, labels) = run_mock(driver);
        assert_eq!(
            seen.calls,
            [
                "run_fault_phase",
                "baseline",
                "after_heal",
                "plan_post_gst",
                "wait_gate",
                "current_progress",
                "on_stall",
                "after_gate",
                "check_safety"
            ]
        );
        assert_eq!(seen.read, [2]);
        assert_eq!(
            seen.stall,
            Some((vec![2], " node2={baseline=1 target=5 current=2}".to_owned()))
        );
        let outcome = seen.checked.expect("safety checked");
        assert_eq!(outcome.gate_reached, Some(false));
        assert_eq!(labels, [0, 1, 0]);
    }

    #[test]
    fn a_safety_only_gate_is_capped_at_the_tail_and_reads_nothing() {
        for reached in [false, true] {
            let driver = Mock::new(
                HealMode::SafetyOnly,
                FaultPhaseOutcome::Heal,
                one_watch(),
                reached,
            );
            let (seen, labels) = run_mock(driver);
            assert_eq!(
                seen.calls,
                [
                    "run_fault_phase",
                    "baseline",
                    "after_heal",
                    "plan_post_gst",
                    "wait_gate",
                    "after_gate",
                    "check_safety"
                ],
                "reached={reached}"
            );
            let (_, _, _, window) = seen.phase.expect("a gate ran");
            assert_eq!(window, SAFETY_TAIL_WINDOW);
            assert!(seen.read.is_empty());
            assert!(seen.stall.is_none());
            let outcome = seen.checked.expect("safety checked");
            assert_eq!(outcome.mode, HealMode::SafetyOnly);
            assert_eq!(outcome.gate_reached, Some(reached));
            assert_eq!(labels, [0, 1, 0], "reached={reached}");
        }
    }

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

    /// Node 1 sends to node 0 as fast as its quota lets for 12 s while node 0
    /// reads nothing, then stops, and [`await_pre_heal_messages`] waits for
    /// node 0, which starts reading at the wait's start when `reads`. Returns
    /// how long the wait took.
    fn wait_after_a_flood(reads: bool) -> Duration {
        const FLOOD: Duration = Duration::from_secs(12);
        deterministic::Runner::seeded(1).start(|context| async move {
            let peers: Vec<_> = (0..2u64)
                .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
                .collect();
            let (network, mut oracle) = Network::new_with_peers(
                context.child("network"),
                NetworkConfig {
                    max_size: 1_024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: false,
                    tracked_peer_sets: NZUsize!(1),
                },
                peers.clone(),
            )
            .await;
            network.start();
            let quota = Quota::per_second(NZU32!(1_024));
            let (mut sender, _) = oracle
                .control(peers[1].clone())
                .register(0, quota)
                .await
                .unwrap();
            let (_, receiver) = oracle
                .control(peers[0].clone())
                .register(0, quota)
                .await
                .unwrap();
            let mut receiver = clog::wrap(&context, &peers[0], receiver);
            link_peers(&mut oracle, &peers, Action::Link(default_link()), None).await;
            let to = peers[0].clone();
            let flood = context.child("flood").spawn(move |context| async move {
                loop {
                    while !sender
                        .send(Recipients::One(to.clone()), vec![0u8], false)
                        .is_empty()
                    {}
                    context.sleep(Duration::from_millis(1)).await;
                }
            });
            context.sleep(FLOOD).await;
            flood.abort();
            let _unread = if reads {
                context.child("consumer").spawn(move |_| async move {
                    loop {
                        receiver.recv().await.unwrap();
                    }
                });
                None
            } else {
                Some(receiver)
            };
            let started = context.current();
            await_pre_heal_messages(&context, &peers[..1], Duration::ZERO, "planted").await;
            context.current().duration_since(started).unwrap()
        })
    }

    /// [`await_pre_heal_messages`] waits as long as the backlog a flood left
    /// at a node needs at its paced rate, longer than [`CLOG_DRAIN_BOUND`]
    /// alone, and the wait passes. Planted: the node never reads, so the wait
    /// fails with the caller's prefix and the limit computed from the same
    /// backlog, which the healthy wait stays within.
    #[test]
    fn the_pre_heal_wait_scales_with_the_backlog() {
        let waited = wait_after_a_flood(true);
        assert!(waited > CLOG_DRAIN_BOUND, "{waited:?}");

        let panic = catch_unwind(AssertUnwindSafe(|| wait_after_a_flood(false)))
            .expect_err("an unread backlog must fail the wait");
        let message = panic
            .downcast_ref::<String>()
            .cloned()
            .expect("a formatted panic");
        let limit = message
            .strip_prefix(
                "planted: an honest node left messages delivered before the heal unread for ",
            )
            .and_then(|limit| limit.strip_suffix('s'))
            .and_then(|limit| limit.parse::<f64>().ok())
            .unwrap_or_else(|| panic!("a limit in seconds: {message}"));
        assert!(limit >= waited.as_secs_f64(), "{message}");
    }
}
