//! Rollback runs of the end-to-end marshal runners
//! (`exp_marshal_e2e_standard_deferred_cert_mock_rollback`,
//! `exp_marshal_e2e_standard_inline_cert_mock_rollback` and
//! `exp_marshal_e2e_coding_cert_mock_rollback`).
//!
//! Four honest validators, each with the full marshal stack (standard deferred,
//! standard inline or coding), run on a connected, loss-free network under the settings where
//! marshal promises progress: single-view terms, no lookahead, handoff `Wait`
//! and the always-accepting application. The armed [`RollbackPlan`] names the
//! leader `L` of a target view `v`, a peer `P` and two others ([`rollback`]),
//! and the runner takes these steps (`Schedule`), around `L`'s crash in its
//! crash block when the plan crashes `L`:
//!
//! 1. When a node reaches `v - 2` ([`rollback::reached`]), `L`'s messages to
//!    the others are held or cut, and with the plan `P` and the others are kept
//!    apart ([`Controller::stage`]).
//! 2. When `L` has voted for its proposal for `v`, or [`STAGE_DEADLINE`]
//!    passes, and after the plan's stage delay, `L` crashes or is kept apart
//!    from every peer, and `P` meets the others again
//!    ([`Controller::supersede`]). A crashed `L` is judged at its crash as
//!    every crash victim of the runner is: its voter journal against what it
//!    reported, and on the coding stack the shard engines.
//! 3. Phase `rollback-supersede`: `P` and the others must each report a
//!    finalization above `v` within the marshal liveness window
//!    (`MARSHAL_LIVENESS_WINDOW`).
//! 4. After the plan's downtime, a crashed `L` restarts on its storage, and
//!    its marshal is judged against what it delivered and returned before the
//!    crash. Then every pair opens ([`Controller::rejoin`]).
//! 5. Phase `rollback-rejoin`: all four must deliver one above the highest
//!    height any of them had delivered, capped at `MAX_REQUIRED`
//!    ([`TargetPolicy::AdvanceGlobalMax`]), within the same window.
//!
//! A phase that misses its window panics with each watched node's state and
//! the plan. No validator may block another; a run that passes both phases and
//! this check records `LIVENESS_CHECKED`. The runners' safety checks then run
//! over all four nodes, `L`'s restart included.
//!
//! Every node reports through a `DurabilityTap` that names `L`, so it records
//! `L`'s votes as it saw them and every certificate it reported. The
//! trigger, `L`'s vote and what the nodes saw of `L`'s proposal
//! ([`rollback::report`]) are read from these records.

use super::{
    MAX_REQUIRED,
    app::ApplicationChoice,
    block_disrupter::HeightOffset,
    channel_cut, crash,
    gray::NO_PROGRESS,
    input::{LAST_VALIDATOR, MarshalDisrupterInput},
    modes,
    runner::{
        MARSHAL_LIVENESS_WINDOW, POLL, delivered, highest_delivered, run_coding_disrupter,
        run_standard_disrupter, run_standard_disrupter_with, signer_of, wait_for_targets,
    },
    twins::{
        PublicKeyOf, SchemeOf,
        stack::{InlineMarshal, MarshalChoice, stall_state},
    },
};
use commonware_consensus::{
    Block, Handoff,
    simplex::{
        ForwardPolicy,
        marshal::mocks::{application::Application, harness::LINK},
    },
    types::{Epoch, Participant, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    FUZZ_LOG_ENV,
    durability::ReportedArtifacts,
    fault_log, ingress,
    knobs::reject_override,
    progress::{self, HealMode, Phase, TargetPolicy},
    reach,
    rollback::{self, Controller, NODES, Roles, RollbackInput, RollbackPlan, Sighting},
    simplex::Simplex,
    state_bounds,
    strategy::StrategyChoice,
    utils::{Partition, apply_partition},
};
use commonware_cryptography::Digest;
use commonware_p2p::simulated::Oracle;
use commonware_runtime::{Clock as _, deterministic};
use commonware_utils::{Array, sync::Mutex};
use rand::RngExt as _;
pub(super) use rollback::armed;
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

/// How long a run waits for `L`'s vote for its proposal once the stage
/// starts. A run whose `L` has not voted by then goes on, and is vacuous.
pub const STAGE_DEADLINE: Duration = Duration::from_secs(10);

/// How often a run reads the nodes' records while it waits for the trigger or
/// for `L`'s vote.
const RECORD_POLL: Duration = Duration::from_millis(1);

/// The runtime deadline of a run with the armed plan, or `None` without one:
/// [`progress::DEADLINE_MARGIN`] after the longest a passing run takes. That is
/// the trigger wait and both phases, each at most `MARSHAL_LIVENESS_WINDOW`,
/// the stage deadline, and the plan's stage delay and downtime. A phase that
/// misses its window fails first, by name.
pub(super) fn runtime_timeout() -> Option<Duration> {
    rollback::armed().map(|plan| {
        MARSHAL_LIVENESS_WINDOW * 3
            + STAGE_DEADLINE
            + plan.stage_delay
            + plan.down
            + progress::DEADLINE_MARGIN
    })
}

/// The runner input and the plan of a rollback input.
///
/// The base stream gives the forwarding policy and the seed of the runtime's
/// tape. The rest is fixed to the settings under which marshal promises
/// progress: a connected network without degraded links, single-view terms, no
/// lookahead, handoff `Wait`, the always-accepting application and no forged
/// heights. A rollback run reads no target from its input
/// (`required_containers`). The rollback stream gives the plan.
pub fn decode(input: &RollbackInput) -> (MarshalDisrupterInput, RollbackPlan) {
    let mut base = input.base();
    let forwarding = match base.random_range(0..3u8) {
        0 => ForwardPolicy::Disabled,
        1 => ForwardPolicy::SilentVoters,
        _ => ForwardPolicy::SilentLeader,
    };
    let raw_bytes = base.random_range(0..=u64::MAX).to_le_bytes().to_vec();
    let run = MarshalDisrupterInput {
        raw_bytes,
        required_containers: MAX_REQUIRED,
        term_length: TermLength::ONE,
        optimistic_views: ViewDelta::zero(),
        handoff: Handoff::Wait,
        height_offset: HeightOffset::Zero,
        application: ApplicationChoice::AlwaysAccept,
        degraded_network: false,
        degraded_victim: LAST_VALIDATOR,
        partition: Partition::Connected,
        strategy: StrategyChoice::AnyScope,
        forwarding,
    };
    (run, RollbackPlan::draw(&mut input.rollback()))
}

/// Runs `f` on `input` with `plan` armed on this thread, printing both first
/// with `CONSENSUS_FUZZ_LOG` set.
fn run<R>(
    input: MarshalDisrupterInput,
    plan: RollbackPlan,
    f: impl FnOnce(MarshalDisrupterInput) -> R,
) -> R {
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("marshal rollback: input={input:?} plan={plan}");
    }
    rollback::run(plan, || f(input))
}

/// Fuzz entry of `exp_marshal_e2e_standard_deferred_cert_mock_rollback`: the
/// standard runner with the deferred wrapper on the input of [`decode`], its
/// plan armed. Crypto: `P`.
///
/// RD-2 is checked ([`ingress::checked`]): no honest node drops a decoded
/// message at a full ingress mailbox. Its precondition holds here. The only
/// such mailbox is the buffered broadcast engine's, which handles each block
/// without waiting on the network. Blocks come only from leaders, about one per
/// view through the simulated network's quota, far below the mailbox's
/// capacity. All four nodes are honest; the pair hold releases what it holds
/// paced, at most four messages at one instant; a cut changes only the
/// simulated network's links; the crashed leader is checked before its abort.
pub fn fuzz_marshal_standard_rollback<P: Simplex>(input: RollbackInput) {
    reject_override("fuzz_marshal_standard_rollback");
    let (input, plan) = decode(&input);
    ingress::checked(|| {
        run(input, plan, |input| {
            let _ = run_standard_disrupter::<P>(input, None, None, None);
        });
    });
}

/// Fuzz entry of `exp_marshal_e2e_standard_inline_cert_mock_rollback`: the
/// standard runner with the inline wrapper on the input of [`decode`], its plan
/// armed. Crypto: `P`.
///
/// RD-2 is checked with the precondition of [`fuzz_marshal_standard_rollback`]:
/// the inline marshal disseminates blocks through the same buffered broadcast
/// engine. The runner checks the rounds the honest nodes finalized against
/// their application's verdicts (`check_inline_rejected_rounds`). The run
/// records the reach label `marshal_inline_rollback` once its runner returned.
pub fn fuzz_marshal_standard_inline_rollback<P: Simplex>(input: RollbackInput) {
    reject_override("fuzz_marshal_standard_inline_rollback");
    let (input, plan) = decode(&input);
    let _ = run_inline::<P>(input, plan);
}

/// The run of [`fuzz_marshal_standard_inline_rollback`] on `input` with `plan`
/// armed, RD-2 checked: records `marshal_inline_rollback` once its runner
/// returned, and returns the auditor state.
fn run_inline<P: Simplex>(input: MarshalDisrupterInput, plan: RollbackPlan) -> String {
    let state = ingress::checked(|| {
        run(input, plan, |input| {
            run_standard_disrupter_with::<P, InlineMarshal>(
                MarshalChoice::Inline,
                input,
                None,
                None,
                None,
            )
            .0
        })
    });
    reach::record(modes::INLINE_ROLLBACK);
    state
}

/// Fuzz entry of `exp_marshal_e2e_coding_cert_mock_rollback`: the coding runner
/// on the input of [`decode`], its plan armed. Crypto: `P`.
pub fn fuzz_marshal_coding_rollback<P>(input: RollbackInput)
where
    P: Simplex,
    SchemeOf<P>:
        commonware_consensus::simplex::scheme::Scheme<super::coding_stack::CommitmentOf<P>>,
{
    reject_override("fuzz_marshal_coding_rollback");
    let (input, plan) = decode(&input);
    run(input, plan, |input| {
        let _ = run_coding_disrupter::<P>(input, false, None);
    });
}

/// The steps of an armed rollback plan on a marshal run (see the module docs),
/// whose nodes record what they report as digests of type `D`.
pub(super) struct Driver<K: Array, D: Digest> {
    plan: RollbackPlan,
    view: View,
    roles: Roles,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    controller: Controller<K>,
    participants: Vec<K>,
    /// `L`'s signer index, which every node's record names.
    leader: Participant,
    /// What each node recorded, by participant index.
    records: Vec<Arc<Mutex<ReportedArtifacts<D>>>>,
}

/// The driver of the armed plan, or `None` without one, for a run on the
/// network of `oracle`, whose participants are `participants` with `schemes`
/// in the same order, and whose engines use `P`'s elector with `term_length`
/// and `optimistic_views` in epoch zero. Records the target in
/// [`rollback::report`].
pub(super) fn arm<P: Simplex, D: Digest>(
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    schemes: &[SchemeOf<P>],
    term_length: TermLength,
    optimistic_views: ViewDelta,
) -> Option<Box<Driver<PublicKeyOf<P>, D>>> {
    let plan = rollback::armed()?;
    let leaders =
        rollback::leaders::<P>(participants, term_length, optimistic_views, Epoch::zero());
    let (view, roles) = rollback::target(&plan, term_length, optimistic_views, leaders);
    let controller = Controller::new(view, roles, oracle, participants, &LINK);
    Some(Box::new(Driver {
        plan,
        view,
        roles,
        term_length,
        optimistic_views,
        controller,
        participants: participants.to_vec(),
        leader: signer_of::<P>(&schemes[roles.leader]),
        records: participants
            .iter()
            .map(|_| Arc::new(Mutex::new(ReportedArtifacts::default())))
            .collect(),
    }))
}

impl<K: Array, D: Digest> Driver<K, D> {
    /// Waits until a node reaches the trigger view.
    ///
    /// # Panics
    ///
    /// Panics when no node reaches it within the marshal liveness window.
    async fn trigger(&self, context: &deterministic::Context) {
        let trigger = rollback::trigger(self.view, self.optimistic_views);
        let window = MARSHAL_LIVENESS_WINDOW;
        if !poll_until(context, context.current() + window, RECORD_POLL, || {
            self.records
                .iter()
                .any(|record| reached(&record.lock(), trigger, self.term_length))
        })
        .await
        {
            panic!(
                "{NO_PROGRESS} within {window:?}: phase=rollback-trigger; trigger={trigger} rollback={}",
                rollback::describe().unwrap_or_default()
            );
        }
    }

    /// The stage, then `L`'s vote for its proposal (or [`STAGE_DEADLINE`]),
    /// then the plan's stage delay.
    async fn stage(&mut self, context: &deterministic::Context) {
        self.controller.stage(context, self.plan.isolate_peer).await;
        let (leader, view) = (self.roles.leader, self.view);
        poll_until(
            context,
            context.current() + STAGE_DEADLINE,
            RECORD_POLL,
            || voted(&self.records[leader].lock(), view),
        )
        .await;
        context.sleep(self.plan.stage_delay).await;
    }

    /// The supersede step, then phase `rollback-supersede`, then the plan's
    /// downtime; records what the nodes saw of `L`'s proposal.
    ///
    /// # Panics
    ///
    /// Panics when the phase misses its window.
    async fn supersede<BL: Block>(
        &mut self,
        context: &deterministic::Context,
        apps: &[(usize, Application<BL>)],
        stack: &str,
    ) {
        self.controller.supersede(context, !self.plan.crash).await;
        let healthy: Vec<usize> = (0..NODES)
            .filter(|node| *node != self.roles.leader)
            .collect();
        let finalized = |node: usize| finalized(&self.records[node].lock());
        let baselines: Vec<u64> = healthy.iter().map(|node| finalized(*node)).collect();
        let watches = progress::watch(
            &healthy,
            &baselines,
            TargetPolicy::Fixed(self.view.get() + 1),
        );
        let phase = Phase {
            failure: NO_PROGRESS,
            name: "rollback-supersede",
            since: context.current(),
            window: MARSHAL_LIVENESS_WINDOW,
            mode: HealMode::Progress,
        };
        let reached = poll_until(context, phase.since + phase.window, POLL, || {
            watches
                .iter()
                .all(|watch| finalized(watch.node) >= watch.target)
        })
        .await;
        progress::conclude(&phase, &watches, reached, finalized, |_| {
            Some(self.stall(context, apps, stack))
        });
        rollback::record_phase("rollback-supersede", &watches, fault_log::now(context));
        context.sleep(self.plan.down).await;
        rollback::record_sighting(self.sighting());
    }

    /// The rejoin, then phase `rollback-rejoin`, then the check that no
    /// validator blocked another. A run that passes all three records
    /// `LIVENESS_CHECKED`, as phase `rollback-supersede` passed before it.
    ///
    /// # Panics
    ///
    /// Panics when the phase misses its window, or when a validator blocked
    /// another.
    async fn rejoin<BL: Block>(
        &mut self,
        context: &deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        apps: &[(usize, Application<BL>)],
        stack: &str,
    ) {
        self.controller.rejoin(context).await;
        let nodes: Vec<usize> = (0..NODES).collect();
        let baselines: Vec<u64> = nodes.iter().map(|node| delivered(apps, *node)).collect();
        let watches = progress::watch(
            &nodes,
            &baselines,
            TargetPolicy::AdvanceGlobalMax {
                cap: Some(MAX_REQUIRED),
            },
        );
        let phase = Phase {
            failure: NO_PROGRESS,
            name: "rollback-rejoin",
            since: context.current(),
            window: MARSHAL_LIVENESS_WINDOW,
            mode: HealMode::Progress,
        };
        let targets: Vec<(usize, u64)> = watches
            .iter()
            .map(|watch| (watch.node, watch.target))
            .collect();
        let reached = wait_for_targets(context, apps, &targets, phase.window).await;
        progress::conclude(
            &phase,
            &watches,
            reached,
            |node| delivered(apps, node),
            |_| Some(self.stall(context, apps, stack)),
        );
        rollback::record_phase("rollback-rejoin", &watches, fault_log::now(context));
        #[cfg(test)]
        if tests::capturing_stall() {
            tests::record_stall(self.stall(context, apps, stack));
        }

        #[cfg(test)]
        if let Some((by, of)) = tests::take_planted_block() {
            let mut control = oracle.control(self.participants[by].clone());
            #[allow(clippy::disallowed_methods, reason = "a planted fault")]
            let _ = commonware_p2p::Blocker::block(&mut control, self.participants[of].clone());
        }
        let blocked = oracle.blocked().await.expect("the network runs");
        assert!(
            blocked.is_empty(),
            "marshal rollback: a validator blocked another: {blocked:?} stack={{{stack}}} rollback={}",
            rollback::describe().unwrap_or_default()
        );
        // Both phases met their windows and no validator blocked another.
        reach::record(reach::labels::oracle::LIVENESS_CHECKED);
    }

    /// What the nodes recorded of `L`'s proposal for the target view.
    fn sighting(&self) -> Sighting {
        let view = self.view;
        let saw = |node: usize| voted(&self.records[node].lock(), view);
        let roles = self.roles;
        let others = roles.others();
        Sighting {
            proposed: saw(roles.leader),
            peer_saw: saw(roles.peer),
            others_saw: others.iter().any(|other| saw(*other)),
            notarized: self.records.iter().any(|record| {
                record
                    .lock()
                    .notarizations
                    .iter()
                    .any(|(notarized, _)| *notarized == view)
            }),
            nullified: others
                .iter()
                .any(|other| self.records[*other].lock().nullifications.contains(&view)),
        }
    }

    /// The state a stalled phase reports for the marshal stack `stack`.
    fn stall<BL: Block>(
        &self,
        context: &deterministic::Context,
        apps: &[(usize, Application<BL>)],
        stack: &str,
    ) -> String {
        stall_state(
            context,
            apps,
            |node| state_bounds::Node::public_key(&self.participants[node]),
            stack,
        )
    }
}

/// What a runner's crash block does to its victim, whose records are digests
/// of type `D`: the armed crash, or the steps of an armed rollback around the
/// crash of `L`.
pub(super) enum Schedule<K: Array, D: Digest> {
    /// The armed crash's plan.
    Crash(crash::Plan),
    /// The armed rollback.
    Rollback(Box<Driver<K, D>>),
}

impl<K: Array, D: Digest> Schedule<K, D> {
    /// The node the schedule is about: the crash victim, or `L`.
    pub(super) fn victim(&self) -> usize {
        match self {
            Self::Crash(plan) => plan.victim,
            Self::Rollback(driver) => driver.roles.leader,
        }
    }

    /// Whether the crash block crashes node `idx`.
    pub(super) fn crashes(&self, idx: usize) -> bool {
        self.victim() == idx
            && match self {
                Self::Crash(_) => true,
                Self::Rollback(driver) => driver.plan.crash,
            }
    }

    /// Whether this is a rollback.
    pub(super) const fn rollback(&self) -> bool {
        matches!(self, Self::Rollback(_))
    }

    /// Whether this is a rollback that keeps `L` apart instead of crashing it:
    /// the runner takes its steps without the crash block
    /// ([`Self::without_crash`]).
    pub(super) fn apart(&self) -> bool {
        matches!(self, Self::Rollback(driver) if !driver.plan.crash)
    }

    /// How long the victim's application takes to acknowledge one delivery
    /// before its crash.
    pub(super) const fn ack_delay(&self) -> Duration {
        match self {
            Self::Crash(plan) => plan.ack_delay,
            Self::Rollback(_) => Duration::ZERO,
        }
    }

    /// What node `idx` records of what it reports: under a rollback, `L`'s
    /// notarize votes and every certificate.
    pub(super) fn record(
        &self,
        idx: usize,
    ) -> Option<(Participant, Arc<Mutex<ReportedArtifacts<D>>>)> {
        match self {
            Self::Crash(_) => None,
            Self::Rollback(driver) => Some((driver.leader, driver.records[idx].clone())),
        }
    }

    /// Until the crash block reads the victim: the crash's lead-in, until
    /// `victim` has delivered the plan's heights (`lead_in` of [`crash::Plan`])
    /// above height `above`, or [`crash::MAX_START`] has passed since `since`;
    /// or until a node reaches the trigger view.
    pub(super) async fn lead_in<BL: Block>(
        &mut self,
        context: &deterministic::Context,
        victim: &Application<BL>,
        above: u64,
        since: SystemTime,
    ) {
        match self {
            Self::Crash(plan) => {
                let target = plan.lead_in;
                let deadline = since + crash::MAX_START;
                while highest_delivered(victim).saturating_sub(above) < target {
                    let Ok(remaining) = deadline.duration_since(context.current()) else {
                        break;
                    };
                    if remaining.is_zero() {
                        break;
                    }
                    context.sleep(POLL.min(remaining)).await;
                }
            }
            Self::Rollback(driver) => driver.trigger(context).await,
        }
    }

    /// From the read to the crash: the crash's cut, with the run's channel cut
    /// started ([`channel_cut::activate`]), and isolation, or the stage, `L`'s
    /// vote and the stage delay.
    pub(super) async fn cut(
        &mut self,
        context: &deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        participants: &[K],
    ) {
        match self {
            Self::Crash(plan) => {
                apply_partition(oracle, participants, Some(&plan.cut), &LINK).await;
                channel_cut::activate::<K>(context);
                context.sleep(plan.isolate).await;
            }
            Self::Rollback(driver) => driver.stage(context).await,
        }
    }

    /// While the victim is down: the crash's downtime, or the supersede step,
    /// phase `rollback-supersede` and the plan's downtime.
    pub(super) async fn down<BL: Block>(
        &mut self,
        context: &deterministic::Context,
        apps: &[(usize, Application<BL>)],
        stack: &str,
    ) {
        match self {
            Self::Crash(plan) => context.sleep(plan.down).await,
            Self::Rollback(driver) => driver.supersede(context, apps, stack).await,
        }
    }

    /// After the victim's restart: nothing for a crash; under a rollback, the
    /// rejoin, phase `rollback-rejoin` and the check that no validator blocked
    /// another.
    pub(super) async fn heal<BL: Block>(
        &mut self,
        context: &deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        apps: &[(usize, Application<BL>)],
        stack: &str,
    ) {
        if let Self::Rollback(driver) = self {
            driver.rejoin(context, oracle, apps, stack).await;
        }
    }

    /// Every step of a schedule whose victim is not crashed, in order.
    pub(super) async fn without_crash<BL: Block>(
        &mut self,
        context: &deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        participants: &[K],
        apps: &[(usize, Application<BL>)],
        stack: &str,
    ) {
        if let Self::Rollback(driver) = self {
            driver.trigger(context).await;
        }
        self.cut(context, oracle, participants).await;
        self.down(context, apps, stack).await;
        self.heal(context, oracle, apps, stack).await;
    }
}

/// Whether `record` holds a notarize vote for `view`.
fn voted<D: Digest>(record: &ReportedArtifacts<D>, view: View) -> bool {
    record.notarizes.iter().any(|(voted, _)| *voted == view)
}

/// Whether `record` has reached `trigger` in terms of `term_length`
/// ([`rollback::reached`]).
fn reached<D: Digest>(
    record: &ReportedArtifacts<D>,
    trigger: View,
    term_length: TermLength,
) -> bool {
    rollback::reached(
        trigger,
        term_length,
        record
            .notarizations
            .iter()
            .chain(&record.finalizations)
            .map(|(view, _)| *view),
        record.nullifications.iter().copied(),
    )
}

/// The highest view `record` holds a finalization for; 0 for none.
fn finalized<D: Digest>(record: &ReportedArtifacts<D>) -> u64 {
    record.max_finalized().map_or(0, View::get)
}

/// Waits until `done` holds, reading it every `poll`, and returns whether it
/// held by `deadline`.
async fn poll_until(
    context: &deterministic::Context,
    deadline: SystemTime,
    poll: Duration,
    mut done: impl FnMut() -> bool,
) -> bool {
    loop {
        if done() {
            return true;
        }
        if context.current() >= deadline {
            return false;
        }
        context.sleep(poll).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::types::Height;
    use commonware_consensus_fuzz_core::{
        SimplexCertificateMock,
        clog::CLOG_STEP,
        rollback::{DOWN_STEP, Event, MAX_DOWN_STEPS, Report, STAGE_DELAYS_MS},
    };
    use commonware_runtime::Runner as _;

    type P = SimplexCertificateMock;

    #[derive(Clone, Copy, Debug)]
    enum Stack {
        Standard,
        Inline,
        Coding,
    }

    const STACKS: [Stack; 3] = [Stack::Standard, Stack::Inline, Stack::Coding];

    std::thread_local! {
        /// Whether a [`StallCapture`] on this thread asks the rejoin phase to
        /// read [`Driver::stall`]. Off otherwise: the read encodes the
        /// metrics, an auditor event a fuzz run does not have.
        static CAPTURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// The state [`Driver::stall`] gave at the end of the last captured
        /// rejoin phase on this thread.
        static STALL: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
        /// The pair `(by, of)` a [`BlockPlanted`] plants: right before the
        /// check that no validator blocked another, `by` blocks `of`.
        static PLANTED_BLOCK: std::cell::Cell<Option<(usize, usize)>> =
            const { std::cell::Cell::new(None) };
    }

    /// The block planted for the next check that no validator blocked
    /// another on this thread; it is then spent.
    pub(super) fn take_planted_block() -> Option<(usize, usize)> {
        PLANTED_BLOCK.take()
    }

    /// While alive, plants a block of `of` by `by` in the next rejoin check on
    /// this thread; on drop, also on unwind, restores the previous plant.
    #[must_use = "the plant is removed when the guard drops"]
    struct BlockPlanted(Option<(usize, usize)>);

    impl BlockPlanted {
        fn new(by: usize, of: usize) -> Self {
            Self(PLANTED_BLOCK.replace(Some((by, of))))
        }
    }

    impl Drop for BlockPlanted {
        fn drop(&mut self) {
            PLANTED_BLOCK.set(self.0);
        }
    }

    /// Whether the rejoin phase reads [`Driver::stall`] for a test.
    pub(super) fn capturing_stall() -> bool {
        CAPTURE.with(std::cell::Cell::get)
    }

    /// Records what [`Driver::stall`] reports, read at the end of a passing
    /// rejoin phase under a [`StallCapture`].
    pub(super) fn record_stall(state: String) {
        STALL.with(|stall| *stall.borrow_mut() = Some(state));
    }

    /// While alive, asks the rejoin phases on this thread to record
    /// [`Driver::stall`]; on drop, also on unwind, clears the request and the
    /// record.
    struct StallCapture;

    impl StallCapture {
        fn new() -> Self {
            STALL.with(|stall| stall.borrow_mut().take());
            CAPTURE.with(|capture| capture.set(true));
            Self
        }

        /// Takes the state the last rejoin phase recorded.
        fn take(&self) -> Option<String> {
            STALL.with(|stall| stall.borrow_mut().take())
        }
    }

    impl Drop for StallCapture {
        fn drop(&mut self) {
            CAPTURE.with(|capture| capture.set(false));
            STALL.with(|stall| stall.borrow_mut().take());
        }
    }

    /// Runs `input` on `stack` with `plan` armed; returns the auditor state.
    fn rollback_run(stack: Stack, input: MarshalDisrupterInput, plan: RollbackPlan) -> String {
        run(input, plan, |input| match stack {
            Stack::Standard => run_standard_disrupter::<P>(input, None, None, None).0,
            Stack::Inline => {
                run_standard_disrupter_with::<P, InlineMarshal>(
                    MarshalChoice::Inline,
                    input,
                    None,
                    None,
                    None,
                )
                .0
            }
            Stack::Coding => run_coding_disrupter::<P>(input, false, None).0,
        })
    }

    /// Runs the entry of `stack` on `input`.
    fn entry(stack: Stack, input: RollbackInput) {
        match stack {
            Stack::Standard => fuzz_marshal_standard_rollback::<P>(input),
            Stack::Inline => fuzz_marshal_standard_inline_rollback::<P>(input),
            Stack::Coding => fuzz_marshal_coding_rollback::<P>(input),
        }
    }

    /// Checks the report of a passing run of `plan`: the three steps in order,
    /// both phases passed, `L` left out of the first, and `L`'s proposal
    /// reached only `P` before the others nullified the target view.
    fn check_report(plan: RollbackPlan) -> Report {
        let report = rollback::report();
        assert_eq!(report.plan, Some(plan));
        let (view, roles) = report.target.expect("the run chose a target");
        let times: Vec<Duration> = report
            .events
            .iter()
            .map(|event| match event {
                Event::Stage { at } | Event::Supersede { at } | Event::Rejoin { at } => *at,
            })
            .collect();
        assert!(
            matches!(
                report.events.as_slice(),
                [
                    Event::Stage { .. },
                    Event::Supersede { .. },
                    Event::Rejoin { .. }
                ]
            ),
            "{report:?}"
        );
        assert!(times.is_sorted(), "{report:?}");
        assert_eq!(report.phases.len(), 2, "{report:?}");
        let (name, supersede, _) = &report.phases[0];
        assert_eq!(*name, "rollback-supersede");
        assert_eq!(supersede.len(), 3, "{report:?}");
        assert!(supersede.iter().all(|watch| watch.node != roles.leader));
        assert!(supersede.iter().all(|watch| watch.target == view.get() + 1));
        let (name, rejoin, _) = &report.phases[1];
        assert_eq!(*name, "rollback-rejoin");
        assert_eq!(rejoin.len(), 4, "{report:?}");
        assert!(rejoin.iter().all(|watch| watch.target <= MAX_REQUIRED));
        assert!(report.superseded(), "{report:?}");
        if !plan.cut {
            assert!(report.held > 0, "{report:?}");
        }
        report
    }

    /// The victim's application, delivered `heights` blocks one every
    /// `every` from a task of `context`.
    fn delivering(
        context: &deterministic::Context,
        heights: u64,
        every: Duration,
    ) -> Application<
        commonware_consensus::simplex::marshal::mocks::block::EmptyBlock<
            commonware_cryptography::Sha256,
        >,
    > {
        use commonware_consensus::{
            Reporter as _,
            simplex::marshal::{
                Update,
                mocks::block::{EmptyBlock, ready},
            },
        };
        use commonware_runtime::{Spawner as _, Supervisor as _};
        use commonware_utils::acknowledgement::{Acknowledgement as _, Exact};
        let application = Application::default();
        let mut sink = application.clone();
        context
            .child("deliveries")
            .spawn(move |context| async move {
                for height in 1..=heights {
                    context.sleep(every).await;
                    let digest = commonware_cryptography::sha256::Digest::from([height as u8; 32]);
                    let block = EmptyBlock::new(digest, Height::new(height), height);
                    let (ack, _waiter) = Exact::handle();
                    sink.report(Update::Block(ready(block), ack));
                }
            });
        application
    }

    /// How long the lead-in of a crash drawn with `start` lasts for `victim`.
    async fn lead_in<B: Block>(
        context: &deterministic::Context,
        start: Duration,
        victim: &Application<B>,
    ) -> Duration {
        lead_in_from(context, start, victim, 0, context.current()).await
    }

    /// [`lead_in`], counting the heights `victim` delivers above `above`, with
    /// its fallback [`crash::MAX_START`] after `since`.
    async fn lead_in_from<B: Block>(
        context: &deterministic::Context,
        start: Duration,
        victim: &Application<B>,
        above: u64,
        since: SystemTime,
    ) -> Duration {
        let plan = crash::Crash {
            node: 0,
            cut: 0,
            start,
            isolate: Duration::ZERO,
            down: CLOG_STEP,
            ack_delay: Duration::ZERO,
        }
        .plan(&Partition::Connected);
        let mut schedule = Schedule::<
            commonware_cryptography::ed25519::PublicKey,
            commonware_cryptography::sha256::Digest,
        >::Crash(plan);
        let begun = context.current();
        schedule.lead_in(context, victim, above, since).await;
        context.current().duration_since(begun).unwrap()
    }

    /// A lead-in above a start counts only the heights above it: here the
    /// victim delivers 1 to 3 at 200 ms intervals, and two heights above 1 are
    /// delivered at 600 ms. A lead-in of zero cuts at once above any height,
    /// and a fallback counted from an earlier time ends that much sooner.
    #[test]
    fn a_crash_lead_in_counts_the_heights_above_its_start() {
        deterministic::Runner::default().start(|context| async move {
            let since = context.current();
            let victim = delivering(&context, 3, Duration::from_millis(200));
            assert_eq!(
                lead_in_from(&context, Duration::ZERO, &victim, 2, since).await,
                Duration::ZERO
            );
            let waited = lead_in_from(&context, Duration::from_secs(1), &victim, 1, since).await;
            assert!(
                waited >= Duration::from_millis(600) && waited <= Duration::from_millis(600) + POLL,
                "{waited:?}"
            );
            let stalled = delivering(&context, 0, Duration::ZERO);
            let elapsed = context.current().duration_since(since).unwrap();
            let waited = lead_in_from(&context, crash::MAX_START, &stalled, 5, since).await;
            assert_eq!(waited, crash::MAX_START - elapsed);
        });
    }

    /// A floor start's lead-in counts from the floor height, so a lead-in of
    /// one height cuts only after a delivery above the floor: here the victim
    /// delivers 1 to 3 at 200 ms intervals, and a floor at 1 with a lead-in of
    /// one (a drawn start of one step) ends at the delivery of 2, at 400 ms,
    /// not at that of 1.
    #[test]
    fn a_floor_start_lead_in_waits_for_a_delivery_above_the_floor() {
        deterministic::Runner::default().start(|context| async move {
            let since = context.current();
            let victim = delivering(&context, 3, Duration::from_millis(200));
            let floor = super::super::invariants::StartAt::Floor {
                height: Height::new(1),
                digest: commonware_cryptography::sha256::Digest::from([1; 32]),
            };
            let waited =
                lead_in_from(&context, CLOG_STEP, &victim, floor.height().get(), since).await;
            assert!(
                waited >= Duration::from_millis(400) && waited <= Duration::from_millis(400) + POLL,
                "{waited:?}"
            );
            assert_eq!(highest_delivered(&victim), 2);
        });
    }

    /// A crash's lead-in lasts until the victim has delivered the heights its
    /// drawn start names, one per five steps rounded up: here two heights,
    /// delivered at 400 ms, well before the drawn 1 s. A lead-in of zero cuts
    /// at once.
    #[test]
    fn a_crash_lead_in_waits_for_the_victims_deliveries() {
        deterministic::Runner::default().start(|context| async move {
            let victim = delivering(&context, 3, Duration::from_millis(200));
            assert_eq!(
                lead_in(&context, Duration::ZERO, &victim).await,
                Duration::ZERO
            );
            let waited = lead_in(&context, Duration::from_secs(1), &victim).await;
            assert!(
                waited >= Duration::from_millis(400) && waited <= Duration::from_millis(400) + POLL,
                "{waited:?}"
            );
            assert_eq!(highest_delivered(&victim), 2);
        });
    }

    /// A victim that never delivers is cut at [`crash::MAX_START`], so the
    /// crash still restarts before GST.
    #[test]
    fn a_stalled_crash_lead_in_ends_at_its_fallback() {
        deterministic::Runner::default().start(|context| async move {
            let victim = delivering(&context, 0, Duration::ZERO);
            for start in [CLOG_STEP, crash::MAX_START] {
                assert_eq!(lead_in(&context, start, &victim).await, crash::MAX_START);
            }
        });
    }

    #[test]
    fn decoding_keeps_the_run_on_marshal_liveness_settings() {
        let mut forwarding = std::collections::BTreeSet::new();
        for seed in 0u16..200 {
            let (run, _) = decode(&RollbackInput::new(seed.to_le_bytes().to_vec()));
            assert_eq!(run.term_length, TermLength::ONE);
            assert_eq!(run.optimistic_views, ViewDelta::zero());
            assert_eq!(run.handoff, Handoff::Wait);
            assert_eq!(run.application, ApplicationChoice::AlwaysAccept);
            assert_eq!(run.height_offset, HeightOffset::Zero);
            assert_eq!(run.partition, Partition::Connected);
            assert!(!run.degraded_network);
            assert_eq!(run.raw_bytes.len(), 8);
            forwarding.insert(format!("{:?}", run.forwarding));
        }
        assert_eq!(forwarding.len(), 3);
    }

    #[test]
    fn the_empty_input_stages_and_supersedes() {
        for stack in STACKS {
            let input = RollbackInput::new(Vec::new());
            let (_, plan) = decode(&input);
            entry(stack, input);
            check_report(plan);
        }
    }

    /// The three fixed plans: together, with the empty input's, every value of
    /// every plan dimension but the stage delays and downtimes, which are
    /// sampled. A plan that holds `L`'s messages and keeps `L` apart stages
    /// only with a stage delay above the latency of `LINK` (100 ms): a vote of
    /// `L` still on its way when the supersede step holds every pair of `L`
    /// reaches `P` only at the rejoin, and the run is vacuous. The second plan
    /// takes 200 ms.
    fn plans() -> [RollbackPlan; 3] {
        [
            RollbackPlan {
                nodes: rollback::NODES,
                term_offset: 1,
                peer: 0,
                cut: true,
                isolate_peer: false,
                crash: true,
                stage_delay: Duration::ZERO,
                down: Duration::ZERO,
            },
            RollbackPlan {
                nodes: rollback::NODES,
                term_offset: 2,
                peer: 1,
                cut: false,
                isolate_peer: true,
                crash: false,
                stage_delay: Duration::from_millis(STAGE_DELAYS_MS[6]),
                down: DOWN_STEP,
            },
            RollbackPlan {
                nodes: rollback::NODES,
                term_offset: 3,
                peer: 2,
                cut: true,
                isolate_peer: true,
                crash: false,
                stage_delay: Duration::from_millis(STAGE_DELAYS_MS[5]),
                down: DOWN_STEP * u32::from(MAX_DOWN_STEPS),
            },
        ]
    }

    #[test]
    fn every_plan_dimension_stages_and_supersedes() {
        for stack in STACKS {
            for (seed, plan) in plans().into_iter().enumerate() {
                let (run, _) = decode(&RollbackInput::new(vec![seed as u8; 8]));
                rollback_run(stack, run, plan);
                check_report(plan);
            }
        }
    }

    /// The state a stalled phase would report names every node with the view
    /// its engine reports, so [`Driver::stall`] reads each engine under its
    /// own key, and names the stack.
    #[test]
    fn a_stall_names_every_node_and_its_view() {
        for stack in STACKS {
            let capture = StallCapture::new();
            entry(stack, RollbackInput::new(Vec::new()));
            let state = capture
                .take()
                .expect("the rejoin phase recorded its stall state");
            for node in 0..NODES {
                assert!(
                    state.contains(&format!("node{node}=[")),
                    "{stack:?} {state}"
                );
                let view = state
                    .split(&format!("node{node}="))
                    .nth(2)
                    .and_then(|rest| rest.split([' ', '}']).next())
                    .unwrap_or_default();
                assert!(view.parse::<u64>().is_ok(), "{stack:?} node{node}: {state}");
            }
            assert!(state.contains(" stack={"), "{stack:?} {state}");
        }
    }

    /// Replaying gives the same auditor state and report. A run without a
    /// [`StallCapture`] reads no stall state: it records none, and its auditor
    /// state differs from a captured run's, whose read is one more event.
    #[test]
    fn replaying_an_input_gives_the_same_run() {
        let input = RollbackInput::new((0u8..64).collect());
        let (run, plan) = decode(&input);
        for stack in STACKS {
            let first = rollback_run(stack, run.clone(), plan);
            let report = rollback::report();
            let second = rollback_run(stack, run.clone(), plan);
            assert_eq!(first, second, "{stack:?}");
            assert_eq!(report, rollback::report(), "{stack:?}");
            assert!(STALL.with(|stall| stall.borrow().is_none()), "{stack:?}");
            let capture = StallCapture::new();
            let captured = rollback_run(stack, run.clone(), plan);
            assert!(capture.take().is_some(), "{stack:?}");
            assert_ne!(first, captured, "{stack:?}");
        }
    }

    /// The inline entry's run under the plan that crashes `L` and under one
    /// that keeps `L` apart: each supersedes `L`'s proposal, passes both
    /// phases and the check that no validator blocked another, and records
    /// its safety checks, its checked liveness and the inline rollback label
    /// once.
    #[test]
    fn inline_rollbacks_with_and_without_a_crash_record_their_labels() {
        let [crashing, apart, _] = plans();
        assert!(crashing.crash && !apart.crash);
        for (seed, plan) in [crashing, apart].into_iter().enumerate() {
            let (run, _) = decode(&RollbackInput::new(vec![seed as u8; 8]));
            reach::reset();
            let _ = run_inline::<P>(run, plan);
            check_report(plan);
            for label in [
                reach::labels::oracle::SAFETY_MEASURED,
                reach::labels::oracle::LIVENESS_CHECKED,
                modes::INLINE_ROLLBACK,
            ] {
                assert_eq!(reach::count(label), 1, "{plan}: {label}");
            }
        }
        reach::reset();
    }

    /// A live control of the check that no validator blocked another: on
    /// each stack, one validator blocks another after the rejoin phase of the
    /// empty input, which passes unplanted. The failed run records no checked
    /// liveness, and on the inline stack no inline rollback label.
    #[test]
    fn a_blocked_peer_fails_the_rollback() {
        for stack in STACKS {
            reach::reset();
            let _planted = BlockPlanted::new(0, 1);
            let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                entry(stack, RollbackInput::new(Vec::new()))
            }))
            .expect_err("the planted run must fail");
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .expect("the check fails with a formatted message");
            assert!(
                message.starts_with("marshal rollback: a validator blocked another: "),
                "{stack:?}: {message}"
            );
            assert_eq!(
                reach::count(reach::labels::oracle::LIVENESS_CHECKED),
                0,
                "{stack:?}"
            );
            assert_eq!(reach::count(modes::INLINE_ROLLBACK), 0, "{stack:?}");
        }
        reach::reset();
    }
}
