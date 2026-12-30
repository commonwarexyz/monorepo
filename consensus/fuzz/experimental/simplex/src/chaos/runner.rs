//! The chaos episode loop: an all-honest committee under a fuzzer-driven
//! crash/network fault schedule.
//!
//! Each step draws one [`Action`] from the pure [`Schedule`], sleeps an
//! RNG-drawn jitter (so faults are not phase-locked to finalization
//! boundaries), enacts it, then waits for a finalization past the step baseline
//! or a deterministic timeout (pure pacing; a timeout is a normal outcome). The
//! `crate::invariants` suite runs with zero Byzantine nodes: the checks that
//! read overwritable summary maps at every step boundary, and the full suite
//! (the audit-history invariants over the recording reporters' lossless event
//! logs, the summary-map checks and the finalized-payload-uniqueness check) at
//! the end of the episode (or before a terminal liveness failure), judging the
//! audit checks a later event can reverse on the log prefixes recorded at each
//! step boundary. When the input's
//! finalization budget or the step cap is reached, the loop stops drawing
//! faults and a finishing phase drains every pending heal through the same
//! paced, safety-checked path, so a recovery the last drawn fault scheduled
//! (whose due step the budget cut short) still exercises restart / journal
//! replay / reconnection safety. Once every node is healthy, an episode whose
//! knob plan and heterogeneous settings are liveness-safe
//! ([`FuzzInput::window_scale`]) passes a bounded terminal gate, in a window
//! stretched by its slowest engine, that requires every reporter to observe a
//! fresh finalization; an episode with an aggressive knob or aggressive
//! heterogeneous settings checks safety only and skips that gate. A final
//! fixed-window settle then lets any still-runnable recovery work emit before
//! a last safety check.
//!
//! Each engine runs with its own settings ([`FuzzInput::node_config`]), also
//! after a restart. The engines run the mock application, whose handoff
//! decision is static, so handoff requests are never answered per request:
//! heterogeneous settings ([`FuzzInput::hetero`]) give the engines different
//! static decisions, which the checks read per engine.
//!
//! The input's fault profile ([`fault_profile`]) arms, under a fault budget
//! of its own, the clogs, slow links, gray failure, static cut and rollback it
//! admits on the Chaos table ([`ProfileRunner::Chaos`]); its torn crashes are
//! the episode's own. The network builder applies the clogs, the slow links and
//! the cut, and the slow spells start once it has ([`slow::spells`]); the gray
//! failure starts with the episode ([`GrayController`]); a rollback runs once,
//! before the first step and so before any drawn crash or storage fault
//! ([`rollback_stage`]). The finishing phase heals the gray failure and records
//! every crash healed, then heals the network to the full mesh
//! ([`progress::heal`]), which opens the budget's measured window when the
//! episode checks liveness. A persistent gray failure is degraded again after
//! that heal, and its episode checks safety only. A disconnect's reconnect
//! re-adds only the pairs the static cut links, each with its slow and gray
//! links ([`slow::link`], [`gray_failure::over`]), so the cut lasts until the
//! heal.
//!
//! The input's congestion ([`congestion`]) puts its bandwidth and backlog
//! limits on the network once it is set up. Temporary limits are lifted with
//! the finishing phase's last heals, before the terminal gate; an episode with
//! persistent limits checks safety only, with no terminal gate.
//!
//! The input's channel cut ([`channel_cut`]) is projected onto the three P2P
//! channels ([`ChannelCutPlan::for_p2p_only`]): the mock relay that carries
//! the chaos engines' blocks has no cut. Its gate is active from the start of
//! the episode, behind the receivers of every validator and of every restarted
//! incarnation. A temporary cut heals with the finishing phase's last heals,
//! before the clogs release what they hold; an episode with a persistent cut
//! checks safety only, with no terminal gate.
//!
//! Kill is `mallory::lifecycle::crash_stop`; Start/Reload are durable restarts
//! (same partition, retained reporter, journal replay); Disconnect/Reconnect
//! are surgical per-edge link changes, so the harness never drops in-flight
//! traffic between healthy quorum members. A failed harness operation panics
//! with wording distinct from `chaos:` oracle findings.
//!
//! Kill and Reload crash a node inside a tear scope ([`single_node_tear`]): a
//! plan drawn from its own stream of the input's bytes may first wait for a
//! write or resize no sync covers, then the node's tasks are aborted, and
//! before anything reads its partition again the writes and resizes no sync
//! covered are cut as a crash cuts them, so the durable restart replays the
//! torn journal (`consensus/fuzz/experimental/specs/single-node-torn-writes.md`).
//!
//! The input's storage plan ([`super::storage`]) fails the storage of one
//! victim validator: I/O errors while it runs or at a restart, after which it
//! must stop and is restarted, or a bit flip in a closed journal blob at a
//! crash, after which it stays down. Such an episode runs its runtime with
//! caught panics and judges every engine at each step boundary.
//!
//! The engines' storage is slow on one episode in four ([`storage_latency`]):
//! a plan drawn from the input's runtime tape, each byte XORed with
//! [`storage_latency::STORAGE_LATENCY_TAG`], makes a share of their storage
//! operations complete up to [`storage_latency::STORAGE_LATENCY_MAX_DELAY`]
//! late, also after a restart, so a crash can abort an engine while one of its
//! operations is delayed.
//!
//! The engines' timers wake late on one episode in four ([`late_timers`]): a
//! plan drawn from the input's runtime tape, each byte XORed with
//! [`late_timers::LATE_TIMER_TAG`], makes a share of them wake up to
//! [`late_timers::LATE_TIMER_MAX_DELAY`] after their deadlines, also after a
//! restart. The harness's own waits stay exact, so the step, liveness and
//! settle windows keep their lengths.
//!
//! The loop itself ([`episode`]) does not know how a validator crashes: it
//! enacts Kill, Start and Reload through a [`Crashes`] backend. [`run`] crashes
//! a validator inside the episode's one runtime with [`Tears`];
//! [`super::hosts`] crashes the validator's own host.

use super::{
    log,
    schedule::{Action, Condition, Schedule},
    storage::{STORAGE_IO_EXTRA, StorageFaults},
    watch::Checker,
};
use crate::{
    BLIND_AFTER_GST, invariants, longest_in_flight,
    mallory::{
        lifecycle,
        runner::{FinalizationClock, StepBoundary, liveness_target, wait_for_step_boundary},
    },
    rollback::{STAGE_DEADLINE, finalized, poll_until, reached, sighting, voted},
};
use commonware_consensus::{
    Handoff, IndexSubscription as ViewReceiver, Monitor as _,
    simplex::{
        elector::Config as ElectorConfig,
        mocks::{relay, reporter::Reporter},
    },
    types::{Epoch, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    CertifyChoice, Configuration, EPOCH, EngineSettings, FUZZ_LOG_ENV, FuzzInput, ManagedValidator,
    N4F0C4, PublicKeyOf, bounds, build_validator_with_settings,
    channel_cut::{self, ChannelCutGate, ChannelCutPlan},
    clog, congestion, default_link,
    fault_budget::{self, Fault, FaultBudget},
    fault_profile::{self, Admission, Admitted, FaultFamily, Outer, ProfileRunner},
    gray_failure::{self, GrayController},
    hetero::WindowScale,
    journaled_votes,
    late_timers::{self, LateTimerController},
    mode_liveness::ElectorKind,
    progress::{self, HealMode},
    reach,
    rollback::{self, Controller, RollbackPlan},
    run_digest::RecordedRunner as _,
    simplex::Simplex,
    simplex_audit::{RecordingReporter, summaries},
    single_node_tear::{self, ShadowStorage, TEAR_TAG, TearPlan},
    slow,
    storage_latency::{self, StorageLatencyController},
    utils::{BaselineTopology, Partition, SetPartition, longest_latency},
    yielding_sync,
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_p2p::simulated::{Error as SimError, Link, Oracle};
use commonware_runtime::{Clock, Supervisor, deterministic};
#[cfg(test)]
use commonware_runtime::{Runner, Spawner as _};
use commonware_utils::{Array, FuzzRng};
use rand::RngExt as _;
use std::{collections::HashSet, fmt::Write as _, sync::Arc, time::Duration};

/// Base episode step count; the hard cap is `max(CHAOS_EPISODE_STEPS,
/// required_containers)` so the episode can attempt its finalization budget.
pub(super) const CHAOS_EPISODE_STEPS: usize = 12;
/// Per-step reactive boundary timeout at the default knobs: a step ends on the
/// first finalization past its baseline, or after this deterministic timeout
/// if the schedule suppressed progress ([`step_timeout`]). Exceeds the reload
/// downtime so a restart never eats the whole window.
const CHAOS_STEP_TIMEOUT: Duration = Duration::from_secs(5);
/// The step timeout of an episode whose settings are not liveness-safe (an
/// aggressive knob or aggressive heterogeneous settings), which checks safety
/// only: a step that makes no progress ends sooner.
const CHAOS_AGGRESSIVE_STEP_TIMEOUT: Duration = Duration::from_secs(1);
/// Fixed deterministic downtime inside a [`Action::Reload`], between abort and
/// rebuild.
pub(crate) const CHAOS_RESTART_DOWNTIME: Duration = Duration::from_secs(2);
/// Upper bound of the RNG-drawn jitter before each enactment, roughly one view
/// time: the fuzzer controls the protocol phase a fault lands in.
const CHAOS_JITTER_MS: u64 = 2_000;
/// Bounded wait at the default knobs for every node to observe a fresh
/// finalization after the finishing phase has restored a fully healthy
/// cluster ([`liveness_window`]).
const CHAOS_LIVENESS_WINDOW: Duration = Duration::from_secs(120);
/// Deterministic window run after the last heal, before the final safety
/// check, so recovery work still runnable after the terminal liveness boundary
/// gets to emit any conflicting or invalid activity before the root future
/// returns.
pub(crate) const CHAOS_FINISH_SETTLE: Duration = CHAOS_STEP_TIMEOUT;

/// The step timeout of an episode under `scale`: [`CHAOS_STEP_TIMEOUT`]
/// stretched by the slowest engine ([`WindowScale::scale_window`]), or
/// [`CHAOS_AGGRESSIVE_STEP_TIMEOUT`] when the settings are not liveness-safe.
fn step_timeout(scale: WindowScale) -> Duration {
    if scale.is_liveness_safe() {
        scale.scale_window(CHAOS_STEP_TIMEOUT)
    } else {
        CHAOS_AGGRESSIVE_STEP_TIMEOUT
    }
}

/// The terminal liveness window of an episode under `scale`:
/// [`CHAOS_LIVENESS_WINDOW`] stretched by the slowest engine. An episode whose
/// settings are not liveness-safe does not wait for it.
fn liveness_window(scale: WindowScale) -> Duration {
    scale.scale_window(CHAOS_LIVENESS_WINDOW)
}

/// The latest a fault profile's gray failure that waits for progress starts
/// after the episode begins, so a static cut that stops progress still meets
/// it before the finishing heal.
const GRAY_PROGRESS_DEADLINE: Duration = Duration::from_secs(10);

/// When the runtime of an episode of at most `steps` drawn steps under
/// `scale` times out: [`progress::DEADLINE_MARGIN`] after the longest a
/// passing episode takes. Every drawn step and every heal the finishing phase
/// drains takes at most the jitter, the wait for an unsynced write before a
/// tear, the restart downtime and the step window ([`step_timeout`]); a drawn
/// fault leaves at most one heal pending, so an episode enacts at most
/// `2 * steps` actions. The liveness window ([`liveness_window`]) and the final
/// settle follow. A run still going then is stuck, and a missed window fails
/// first with its own message.
pub(super) fn runtime_deadline(steps: usize, scale: WindowScale) -> Duration {
    let step = Duration::from_millis(CHAOS_JITTER_MS)
        + single_node_tear::UNSYNCED_WAIT
        + CHAOS_RESTART_DOWNTIME
        + step_timeout(scale);
    let actions = u32::try_from(steps.saturating_mul(2)).unwrap_or(u32::MAX);
    step.saturating_mul(actions)
        .saturating_add(liveness_window(scale) + CHAOS_FINISH_SETTLE + progress::DEADLINE_MARGIN)
}

pub(super) fn all_nodes_reached(latest: &[u64], nodes: &HashSet<usize>, target: u64) -> bool {
    nodes.iter().all(|node| latest[*node] >= target)
}

/// The recording reporter the runner snapshots for the safety checker.
pub(crate) type ChaosReporter<P> = RecordingReporter<
    deterministic::Context,
    <P as Simplex>::Scheme,
    <P as Simplex>::Elector,
    Sha256Digest,
>;

/// The inner mock summary view the summary-map invariant calls read.
type ChaosSummary<P> =
    Reporter<deterministic::Context, <P as Simplex>::Scheme, <P as Simplex>::Elector, Sha256Digest>;

/// The managed-validator instantiation chaos drives: the shared harness with
/// the recording reporter in place of the mock.
pub(crate) type ChaosValidator<P> = ManagedValidator<P, ChaosReporter<P>>;

/// Surgical connectivity controller: touches only the edges adjacent to the
/// node whose state changes, rather than re-applying the full topology with
/// `apply_partition`.
struct Connectivity<P: Array> {
    oracle: Oracle<P, deterministic::Context>,
    participants: Vec<P>,
    link: Link,
    /// The episode's static cut, which the network builder applied and the
    /// finishing heal ends: a reconnect re-adds no pair it separates.
    cut: Option<SetPartition>,
    disconnected: Vec<bool>,
}

impl<P: Array> Connectivity<P> {
    fn new(
        oracle: Oracle<P, deterministic::Context>,
        participants: Vec<P>,
        link: Link,
        cut: Option<SetPartition>,
    ) -> Self {
        let disconnected = vec![false; participants.len()];
        Self {
            oracle,
            participants,
            link,
            cut,
            disconnected,
        }
    }

    /// Remove both directed edges between `node` and each currently-connected
    /// peer, then mark it disconnected. Already-disconnected peers hold no edge
    /// to `node` and are skipped; the state is updated only after every removal
    /// lands, so a harness failure cannot leave a "disconnected" node still
    /// linked.
    async fn disconnect(&mut self, node: usize) {
        if self.disconnected[node] {
            return;
        }
        for peer in 0..self.participants.len() {
            if peer == node || self.disconnected[peer] {
                continue;
            }
            self.remove_edge(node, peer).await;
            self.remove_edge(peer, node).await;
        }
        self.disconnected[node] = true;
    }

    /// Restore both directed edges between `node` and each currently-connected
    /// peer that the static cut leaves linked to it, then mark it connected.
    /// The state is updated only after every add lands.
    async fn reconnect(&mut self, node: usize) {
        if !self.disconnected[node] {
            return;
        }
        for peer in 0..self.participants.len() {
            if peer == node
                || self.disconnected[peer]
                || self.cut.is_some_and(|cut| !cut.connected(node, peer))
            {
                continue;
            }
            self.add_edge(node, peer).await;
            self.add_edge(peer, node).await;
        }
        self.disconnected[node] = false;
    }

    /// Remove one directed edge. A live edge removes cleanly; `LinkMissing`
    /// (already absent) is the only tolerated error. Anything else
    /// (`NetworkClosed`, `PeerMissing`, ...) is a harness failure and panics,
    /// so a failed injection is never mistaken for a successful run.
    async fn remove_edge(&self, from: usize, to: usize) {
        match self
            .oracle
            .remove_link(
                self.participants[from].clone(),
                self.participants[to].clone(),
            )
            .await
        {
            Ok(()) | Err(SimError::LinkMissing) => {}
            Err(error) => {
                panic!("chaos harness: remove_link failed for {from}->{to}: {error}")
            }
        }
    }

    /// Add one directed edge, with the link the run's other faults give it
    /// now: its slow class and spell ([`slow::link`] of the default link) and a
    /// gray failure's degradation ([`gray_failure::over`]). An absent edge adds
    /// cleanly; `LinkExists` (already present) is the only tolerated error.
    /// Anything else panics.
    async fn add_edge(&self, from: usize, to: usize) {
        let link = slow::link(from, to, &self.link);
        match self
            .oracle
            .add_link(
                self.participants[from].clone(),
                self.participants[to].clone(),
                gray_failure::over(from, to, &link),
            )
            .await
        {
            Ok(()) | Err(SimError::LinkExists) => {}
            Err(error) => panic!("chaos harness: add_link failed for {from}->{to}: {error}"),
        }
    }
}

/// Judges the voter journal of `mv` at a durable restart, after both of its handles
/// were aborted and awaited, when syncs suspend (`yielding_sync::turns() > 0`):
/// `summary` (its retained reporter) must hold nothing that is not durable
/// ([`invariants::check_reported_votes_durable`]), and the journal must not lose
/// ground against the read of its previous durable restart
/// ([`ManagedValidator::advance_journal_frontier`]).
pub(crate) async fn check_durable_restart<P, R, L>(
    mv: &mut ManagedValidator<P, R>,
    summary: &Reporter<deterministic::Context, P::Scheme, L, Sha256Digest>,
    context: &deterministic::Context,
) where
    P: Simplex,
    R: Clone,
    L: ElectorConfig<P::Scheme>,
{
    if yielding_sync::turns() == 0 {
        return;
    }
    let journaled = journaled_votes::<P>(
        context
            .child("durability")
            .with_attribute("public_key", mv.validator()),
        mv.scheme(),
        mv.partition(),
        // Every durable restart ends in `adopt`, which bumps the generation, so
        // the pair (`public_key`, generation) names one read per run and depends
        // only on the run itself.
        u64::from(mv.generation()),
    )
    .await;
    #[cfg(test)]
    match seams::take(|plant| {
        matches!(
            plant,
            seams::Plant::UndurableVote | seams::Plant::LostFrontier
        )
    }) {
        Some(seams::Plant::UndurableVote) => {
            crate::blackout::plant_undurable_nullify::<P, L>(summary, mv.validator().clone());
        }
        Some(seams::Plant::LostFrontier) => {
            mv.advance_journal_frontier(&commonware_consensus_fuzz_core::JournaledVotes::<
                Sha256Digest,
            > {
                floor: journaled.floor,
                max_finalized: Some(View::new(u64::MAX)),
                ..Default::default()
            });
        }
        _ => {}
    }
    invariants::check_reported_votes_durable(mv.validator(), summary, &journaled);
    mv.advance_journal_frontier(&journaled);
}

/// Test-only faults planted on the durable-restart path of every runner, at a
/// chaos step boundary and at the end of a rollback run. Nothing on a normal
/// run or in a fuzz binary reads them.
#[cfg(test)]
pub(crate) mod seams {
    use commonware_consensus::{
        simplex::types::Context,
        types::{Epoch, Round, View},
    };
    use commonware_consensus_fuzz_core::{
        clog,
        simplex::Simplex,
        simplex_audit::{AutomatonEvent, Event},
    };
    use commonware_cryptography::sha256::Digest as Sha256Digest;
    use commonware_p2p::{Recipients, Sender as _, simulated::Oracle};
    use commonware_runtime::{Quota, deterministic};
    use commonware_utils::{Array, NZU32};
    use std::cell::Cell;

    /// One planted fault, spent by the first place that applies it, so it
    /// reaches one validator.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Plant {
        /// At a durable restart, the retained reporter gets an own nullify no
        /// journal holds ([`crate::blackout::plant_undurable_nullify`]).
        UndurableVote,
        /// At a durable restart, the journal frontier is first given a read
        /// whose highest finalization is the last view, so the real read loses
        /// ground against it.
        LostFrontier,
        /// Right before a rollback or chaos run checks that no validator
        /// blocked another, validator `by` blocks validator `of`.
        Block { by: usize, of: usize },
        /// At the first chaos step boundary, the audit log of validator 0
        /// records a proposal request for a round another validator leads
        /// ([`plant_foreign_proposal`]).
        ForeignProposal,
        /// At the terminal liveness gate of a chaos run, the same record, and
        /// a finalization target no node reaches, so the gate times out.
        StalledViolation,
        /// Right before the first crash or reload of a chaos run, the vote
        /// channel of its validator is closed, so its engine returns on its own
        /// before the abort takes it.
        ReturnBeforeAbort,
        /// The shadow of the tear scope counts no write as synced, and every
        /// tear plan is clean, so a tear cuts every write since the node's
        /// last open. Never spent.
        TearForgetsSyncs,
        /// At the first restart on hosts after a crash under a torn plan, the
        /// voter journal gets a record torn after its first byte, which the
        /// durability read then replays as a recovery that accepted a torn
        /// record would.
        ReplayTornRecord,
        /// At the terminal liveness gate of a chaos run, validator 0 gets a
        /// receiver that the network delivers a message to and nobody reads
        /// ([`plant_unread`]).
        UnreadAtFinish,
        /// At the faulty restart of a storage restart plan, a failure the
        /// controller draws is counted and the operation goes on, as a storage
        /// stack that swallowed it would.
        SwallowRestartFailure,
        /// When a storage I/O error plan arms, a failure the controller draws
        /// is counted and the operation goes on, as a storage stack that
        /// swallowed it would.
        SwallowLiveFailure,
        /// When a storage I/O error plan arms, the first failure the
        /// controller draws is swallowed as with [`Plant::SwallowLiveFailure`],
        /// and later ones are not.
        SwallowFirstFailure,
        /// When a storage I/O error plan arms, a failure the controller draws
        /// is swallowed as with [`Plant::SwallowLiveFailure`]; at the
        /// victim's next restart its vote channel closes, so its engine
        /// returns with failures injected and no storage panic.
        ReturnAfterSwallowedFailure,
        /// From the arm of a storage I/O error plan to the victim's next Kill
        /// or Reload, a failure the controller draws is swallowed as with
        /// [`Plant::SwallowLiveFailure`], and the crash waits a while first,
        /// as in the time between a step boundary and a crash. Failures after
        /// the crash are delivered.
        SwallowBeforeCrash,
        /// At the flip of a storage bit flip plan, the read before the flip
        /// counts as empty, so every record the journal replays after it is
        /// new.
        FlipAddsRecord,
        /// At the flip of a storage bit flip plan, the read before the flip
        /// holds one more record, in a section after every section it held
        /// and the flipped one, so the replay after the flip lacks a record of
        /// a section the flip did not change.
        FlipLosesUnflippedRecord,
        /// At the first step boundary of an armed storage plan, a task that
        /// is not the victim's panics.
        StrayPanic,
        /// In the settle window after the terminal liveness gate of a run
        /// with a storage plan, a task that is not the victim's panics.
        StrayPanicAtFinish,
        /// Before the first Kill or Reload, the crashed validator's engine
        /// returns as with [`Plant::ReturnBeforeAbort`], and a task that is
        /// not the victim's panics.
        StrayPanicBeforeAbort,
        /// At the faulty restart of a storage restart plan, the controller is
        /// disarmed as soon as it is armed, so the faulty incarnation meets no
        /// failure and runs until its crash.
        NoRestartFailure,
        /// In the window of the faulty incarnation of a storage restart plan,
        /// a task of the victim panics on an assertion unrelated to storage.
        UnrelatedInFaultyWindow,
        /// After the crash of the faulty incarnation of a storage restart
        /// plan, every blob of the victim's voter journal is removed before
        /// the read-back.
        ReadbackLosesJournal,
        /// After the crash of the faulty incarnation of a storage restart
        /// plan, the read-back returns a record of the ground truth with one
        /// bit of its first byte flipped.
        ReadbackChangesRecord,
        /// After the crash of the faulty incarnation of a storage restart
        /// plan, the read-back fails.
        ReadbackFails,
        /// Once the validators of a chaos episode are built, a task emits an
        /// event at a site the tracing oracle forbids in a chaos episode
        /// ([`crate::trace_oracle::plant::emit_chaos_site`]): on the episode's
        /// context in one runtime, and on validator 0's host in the hosts
        /// layout.
        ForbiddenEvent,
    }

    /// A receiver of validator 0 on a channel no engine reads, wrapped as a
    /// run's receivers are ([`clog::wrap`]), and one message from validator 1
    /// to it. The receiver and its channel's senders, kept until the episode
    /// ends.
    pub(crate) async fn plant_unread<K: Array>(
        context: &deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        participants: &[K],
    ) -> impl Sized + use<K> {
        const CHANNEL: u64 = u64::MAX;
        let quota = Quota::per_second(NZU32!(1_024));
        let register = |node: &K| {
            let control = oracle.control(node.clone());
            async move {
                control
                    .register(CHANNEL, quota)
                    .await
                    .expect("a fresh channel")
            }
        };
        let (mut sender, _) = register(&participants[1]).await;
        let (to_zero, receiver) = register(&participants[0]).await;
        let receiver = clog::wrap(context, &participants[0], receiver);
        sender.send(
            Recipients::One(participants[0].clone()),
            &b"unread"[..],
            false,
        );
        (sender, to_zero, receiver)
    }

    /// View of the planted proposal request: far above any view an episode
    /// reaches, so no other event of the log concerns it.
    const FOREIGN_VIEW: u64 = 1 << 32;

    /// Record in `reporter`'s audit log a proposal request whose context names
    /// another validator as the leader.
    pub(crate) fn plant_foreign_proposal<P: Simplex>(reporter: &super::ChaosReporter<P>) {
        let audit = reporter.audit();
        let leader = reporter
            .inner()
            .participants
            .iter()
            .find(|key| *key != audit.observer())
            .expect("a committee has another validator")
            .clone();
        audit.record(Event::Automaton(AutomatonEvent::ProposeRequested {
            context: Context {
                round: Round::new(
                    Epoch::new(commonware_consensus_fuzz_core::EPOCH),
                    View::new(FOREIGN_VIEW),
                ),
                leader,
                parent: (View::new(FOREIGN_VIEW - 1), Sha256Digest::from([0; 32])),
            },
        }));
    }

    thread_local! {
        static PLANT: Cell<Option<Plant>> = const { Cell::new(None) };
    }

    /// Guard of [`plant`]: restores the previous plant on drop, also when the
    /// test unwinds.
    #[must_use = "the plant is removed when the guard drops"]
    pub(crate) struct Planted(Option<Plant>);

    impl Drop for Planted {
        fn drop(&mut self) {
            PLANT.set(self.0);
        }
    }

    /// Plant `plant` in the runs on this thread until the returned guard
    /// drops.
    pub(crate) fn plant(plant: Plant) -> Planted {
        Planted(PLANT.replace(Some(plant)))
    }

    /// The planted fault if `applies` accepts it; it is then spent.
    pub(crate) fn take(applies: impl FnOnce(Plant) -> bool) -> Option<Plant> {
        let planted = PLANT.get().filter(|plant| applies(*plant));
        if planted.is_some() {
            PLANT.set(None);
        }
        planted
    }

    /// Whether `plant` is planted, without spending it.
    pub(crate) fn planted(plant: Plant) -> bool {
        PLANT.get() == Some(plant)
    }
}

/// The single-node tears of one episode: the shadow storage of the tear scope
/// it runs in and the stream its plans are drawn from, or nothing outside a
/// tear scope, and the gate of the episode's channel cut, which the restarted
/// incarnations' receivers sit behind.
pub(super) struct Tears<K> {
    armed: Option<(ShadowStorage, FuzzRng)>,
    channel_cut: Option<Arc<ChannelCutGate<K>>>,
}

impl<K> Tears<K> {
    /// The plans are drawn from the input's runtime tape, each byte XORed with
    /// [`TEAR_TAG`], so they neither shift the input's decoding nor draw from
    /// the runtime's random stream. The scope's shadows are reset: the episode
    /// runs on a new runtime.
    pub(super) fn new(input: &commonware_consensus_fuzz_core::FuzzInput) -> Self {
        let armed = single_node_tear::current().map(|shadow| {
            shadow.reset();
            #[cfg(test)]
            if seams::planted(seams::Plant::TearForgetsSyncs) {
                shadow.forget_syncs();
            }
            let tape = input.runtime_tape().iter().map(|byte| byte ^ TEAR_TAG);
            (shadow, FuzzRng::new(tape.collect()))
        });
        Self {
            armed,
            channel_cut: None,
        }
    }

    /// Draws the plan of a crash of the node on `partition`. A plan that
    /// targets unsynced work first waits for some on that partition, for a
    /// bounded simulated time.
    pub(super) async fn plan(
        &mut self,
        context: &deterministic::Context,
        partition: &str,
    ) -> Option<TearPlan> {
        let (shadow, rng) = self.armed.as_mut()?;
        let plan = TearPlan::draw(rng);
        #[cfg(test)]
        let plan = if seams::planted(seams::Plant::TearForgetsSyncs) {
            TearPlan {
                torn: false,
                ..plan
            }
        } else {
            plan
        };
        if plan.target_unsynced {
            single_node_tear::wait_for_unsynced(context, shadow, partition).await;
        }
        Some(plan)
    }

    /// Tears the partition of node `node`, whose tasks were aborted and their
    /// handles awaited, under `plan`, and logs what the tear did.
    pub(super) async fn tear(
        &mut self,
        context: &deterministic::Context,
        node: usize,
        partition: &str,
        plan: Option<TearPlan>,
    ) {
        let (Some((shadow, rng)), Some(plan)) = (self.armed.as_mut(), plan) else {
            return;
        };
        record_tear(plan.torn);
        let outcome =
            single_node_tear::tear_partition(context, partition, shadow, &plan, rng).await;
        let line = format!(
            "tear node={node} plan={plan:?} blobs={} lost={} partial={} garbage={} ops={}",
            outcome.blobs, outcome.lost, outcome.partial, outcome.garbage, outcome.ops,
        );
        if std::env::var_os(FUZZ_LOG_ENV).is_some() {
            eprintln!("chaos: {line}");
        }
        log::push(line);
    }
}

/// Records a crash that applies a plan whose unsynced work may survive in
/// part (`torn`).
pub(super) fn record_tear(torn: bool) {
    if torn {
        reach::record(reach::labels::fault::TORN_CRASH_ACTIVE);
    }
}

/// How an episode crashes and restarts a validator: the three lifecycle
/// actions of the [`Schedule`], each on the validator `mv` drives.
pub(super) trait Crashes<P: Simplex> {
    /// [`Action::Kill`]: crash `mv` and leave it down.
    async fn kill(&mut self, mv: &mut ChaosValidator<P>, context: &deterministic::Context);

    /// [`Action::Start`]: restart the crashed `mv` on its durable storage.
    async fn start(
        &mut self,
        mv: &mut ChaosValidator<P>,
        context: &deterministic::Context,
        oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
        input: &commonware_consensus_fuzz_core::FuzzInput,
    );

    /// The crash of [`Action::Reload`]: crash `mv`, for
    /// [`Self::reload_restart`] to restart.
    async fn reload_crash(&mut self, mv: &mut ChaosValidator<P>, context: &deterministic::Context);

    /// The restart of [`Action::Reload`]: restart `mv`, crashed by
    /// [`Self::reload_crash`], on its durable storage after
    /// [`CHAOS_RESTART_DOWNTIME`].
    async fn reload_restart(
        &mut self,
        mv: &mut ChaosValidator<P>,
        context: &deterministic::Context,
        oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
        input: &commonware_consensus_fuzz_core::FuzzInput,
    );

    /// A context on the storage of `mv`, which a storage fault plan reads and
    /// changes while `mv` is down: a child of `context`, the episode's own,
    /// when every validator's storage is the runtime's.
    async fn storage(
        &mut self,
        mv: &ChaosValidator<P>,
        context: &deterministic::Context,
    ) -> deterministic::Context;

    /// Ends the storage fault plan's use of the storage of `mv`, which is
    /// down, after [`Self::storage`].
    async fn release(&mut self, mv: &ChaosValidator<P>);
}

impl<P: Simplex> Crashes<P> for Tears<PublicKeyOf<P>> {
    async fn kill(&mut self, mv: &mut ChaosValidator<P>, context: &deterministic::Context) {
        let plan = self.plan(context, mv.partition()).await;
        lifecycle::crash_stop(mv).await;
        self.tear(context, mv.idx(), mv.partition(), plan).await;
    }

    async fn start(
        &mut self,
        mv: &mut ChaosValidator<P>,
        context: &deterministic::Context,
        oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
        input: &commonware_consensus_fuzz_core::FuzzInput,
    ) {
        // A start after a kill finds no shadow, which the tear took. One
        // after a stop that tore nothing, as a storage fault plan restarts a
        // stopped victim, forgets the stopped engine's shadows: the restart
        // check's raw opens settle their unsynced writes.
        if let Some((shadow, _)) = &self.armed {
            shadow.forget(mv.partition());
        }
        restart_durable(
            mv,
            context,
            oracle,
            participants,
            relay,
            input,
            Duration::ZERO,
            self.channel_cut.as_ref(),
        )
        .await
    }

    async fn reload_crash(&mut self, mv: &mut ChaosValidator<P>, context: &deterministic::Context) {
        // The tear lands after the abort and before the restart reads the
        // journal, whose own abort is then a no-op.
        let plan = self.plan(context, mv.partition()).await;
        lifecycle::abort_tasks(mv).await;
        self.tear(context, mv.idx(), mv.partition(), plan).await;
    }

    async fn reload_restart(
        &mut self,
        mv: &mut ChaosValidator<P>,
        context: &deterministic::Context,
        oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
        input: &commonware_consensus_fuzz_core::FuzzInput,
    ) {
        restart_durable(
            mv,
            context,
            oracle,
            participants,
            relay,
            input,
            CHAOS_RESTART_DOWNTIME,
            self.channel_cut.as_ref(),
        )
        .await
    }

    async fn storage(
        &mut self,
        _mv: &ChaosValidator<P>,
        context: &deterministic::Context,
    ) -> deterministic::Context {
        context.child("storage")
    }

    async fn release(&mut self, _mv: &ChaosValidator<P>) {}
}

/// Durable restart: abort both handles (no-op after a crash), wait `downtime`,
/// re-register (overwriting mailboxes disconnects the dead incarnation), and
/// rebuild on the SAME partition with the RETAINED reporter and the node's own
/// settings ([`FuzzInput::node_config`]), so the engine replays its journal and
/// backfills. The new incarnation's receivers sit behind `channel_cut`, the
/// gate of the episode's channel cut, when there is one.
/// `mallory::runner::restart` minus the pump/sniffer/dispatch re-wrap chaos
/// does not install.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn restart_durable<P: Simplex>(
    mv: &mut ChaosValidator<P>,
    context: &deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    input: &FuzzInput,
    downtime: Duration,
    channel_cut: Option<&Arc<ChannelCutGate<PublicKeyOf<P>>>>,
) {
    lifecycle::abort_tasks(mv).await;
    let reporter = mv.reporter();
    check_durable_restart(mv, reporter.inner(), context).await;
    if !downtime.is_zero() {
        context.sleep(downtime).await;
    }

    let validator = mv.validator().clone();
    let term_length = P::effective_term_length(input.term_length);
    let node = participants
        .iter()
        .position(|participant| *participant == validator)
        .expect("chaos harness: a restarted validator is a participant");
    let node = input.node_config(node, term_length);
    let mut fresh = commonware_consensus_fuzz_core::utils::register(
        context,
        oracle,
        std::slice::from_ref(&validator),
    )
    .await;
    let channels = fresh
        .remove(&validator)
        .expect("chaos harness: re-registration returned no channels");
    let gate = channel_cut
        .cloned()
        .unwrap_or_else(|| Arc::new(ChannelCutGate::new(&ChannelCutPlan::OFF, participants, 0)));
    let (pending, recovered, resolver) = channel_cut::wrap(&gate, &validator, channels);

    let ctx = context
        .child("validator")
        .with_attribute("public_key", &validator);
    let scheme = P::restart_scheme(mv.scheme(), commonware_consensus_fuzz_core::NAMESPACE);
    let rebuilt = build_validator_with_settings::<P, P::Elector, _, _, _, _, _, _, _>(
        Some(mv.reporter()),
        ctx,
        oracle,
        participants,
        scheme,
        validator,
        P::elector(term_length, node.optimistic_views),
        relay.clone(),
        node.knobs.leader_timeout(),
        node.knobs.certification_timeout(),
        input.mailbox_size,
        node.forwarding,
        mv.partition().to_string(),
        pending,
        recovered,
        resolver,
        input.certify,
        node.handoff,
        input.reporting,
        EngineSettings::from_knobs(&node.knobs),
    );
    mv.adopt(rebuilt);
    // Stamp the retained audit log so post-restart events carry the new
    // incarnation.
    mv.reporter().set_generation(mv.generation());
}

#[allow(clippy::too_many_arguments)]
async fn enact<P: Simplex, C: Crashes<P>>(
    action: Action,
    managed: &mut [ChaosValidator<P>],
    net: &mut Connectivity<PublicKeyOf<P>>,
    context: &deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    input: &commonware_consensus_fuzz_core::FuzzInput,
    crashes: &mut C,
    storage: &mut StorageFaults,
) {
    #[cfg(test)]
    if let Action::Kill(i) | Action::Reload(i) = action
        && seams::take(|plant| plant == seams::Plant::ReturnBeforeAbort).is_some()
    {
        crate::tests::close_vote_channel_of(context, oracle, managed[i].validator()).await;
    }
    #[cfg(test)]
    if let Action::Kill(i) | Action::Reload(i) = action
        && seams::take(|plant| plant == seams::Plant::StrayPanicBeforeAbort).is_some()
    {
        crate::tests::close_vote_channel_of(context, oracle, managed[i].validator()).await;
        let planted = context.child("stray").spawn(|_| async move {
            panic!("a planted panic before the crash");
        });
        assert!(
            planted.await.is_err(),
            "the runtime catches the planted panic"
        );
    }
    // The lifecycle futures are boxed: with the storage faults around the
    // backend's, they are past the compiler's layout depth in the cluster's
    // future of the hosts layout.
    match action {
        Action::Kill(i) => Box::pin(storage.kill(&mut managed[i], context, crashes)).await,
        Action::Start(i) => {
            Box::pin(storage.start(
                &mut managed[i],
                context,
                oracle,
                participants,
                relay,
                input,
                crashes,
            ))
            .await
        }
        Action::Reload(i) => {
            Box::pin(storage.reload(
                &mut managed[i],
                context,
                oracle,
                participants,
                relay,
                input,
                crashes,
            ))
            .await
        }
        Action::Disconnect(i) => net.disconnect(i).await,
        Action::Reconnect(i) => net.reconnect(i).await,
        Action::Wait => {}
    }
}

/// Every finalize-voted `(view, payload)` from the reporters' append-only
/// `finalizes` maps (so a conflict landing between two polls is never lost).
fn finalize_votes<P: Simplex>(reporters: &[ChaosSummary<P>]) -> Vec<(u64, Sha256Digest)> {
    let mut votes = Vec::new();
    for reporter in reporters {
        for (view, by_payload) in reporter.finalizes.lock().iter() {
            for payload in by_payload.keys() {
                votes.push((view.get(), *payload));
            }
        }
    }
    votes
}

/// Run the checks of [`check_safety`] that read summary maps a later report can
/// overwrite: the mock reporter keeps one notarization and one nullification
/// certificate per view, so a certificate that a later one replaces is visible
/// only until then. These are the basic replica-state suite and the vote
/// invariants over the summaries, and the runner runs them at every step
/// boundary. Every other check of [`check_safety`] reads only append-only data
/// (the audit logs, the vote, fault and leader maps, the invalid-report
/// counters), so it still sees every event when it runs at episode end.
/// `configuration` is the run's committee.
fn check_overwritable_state<P: Simplex>(
    configuration: Configuration,
    reporters: &[ChaosReporter<P>],
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
) {
    let summaries: Vec<ChaosSummary<P>> = reporters
        .iter()
        .map(|reporter| reporter.inner().clone())
        .collect();
    invariants::check::<P>(
        configuration,
        term_length,
        optimistic_views,
        summaries.as_slice(),
    );
    invariants::check_vote_invariants(
        0,
        P::elector(term_length, optimistic_views),
        Epoch::new(commonware_consensus_fuzz_core::EPOCH),
        term_length,
        optimistic_views,
        handoff,
        &summaries,
    );
}

/// Run the full safety suite over the honest reporters of a run of
/// `configuration`. The Byzantine set is EMPTY: every node is honest and
/// restarts are durable, so any conflicting finalization, equivocation, fault
/// evidence, or invalid report is a finding.
pub(crate) fn check_safety<P: Simplex>(
    configuration: Configuration,
    checker: &mut Checker,
    reporters: &[ChaosReporter<P>],
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
) {
    check_safety_at::<P>(
        configuration,
        checker,
        reporters,
        term_length,
        optimistic_views,
        handoff,
        &[],
    );
}

/// Record the audit-log length of every reporter as a stop point of
/// [`check_safety_at`].
fn record_stop<P: Simplex>(stops: &mut [Vec<usize>], reporters: &[ChaosReporter<P>]) {
    for (log, reporter) in stops.iter_mut().zip(reporters) {
        log.push(reporter.audit().len());
    }
}

/// [`check_safety`] that also judges, at each recorded stop point, the audit
/// checks whose verdict a later event can reverse
/// ([`invariants::check_at_stops`]). `stops[i]` lists reporter `i`'s audit-log
/// length at each stop point ([`record_stop`]).
fn check_safety_at<P: Simplex>(
    configuration: Configuration,
    checker: &mut Checker,
    reporters: &[ChaosReporter<P>],
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
    stops: &[Vec<usize>],
) {
    // Audit-history invariants plus the basic replica-state suite over the
    // lossless per-node event logs. The logs live in the retained reporters,
    // so they hold every event, including those of a node that is down.
    invariants::check_at_stops::<P, _, _>(
        configuration,
        term_length,
        optimistic_views,
        reporters,
        stops,
    );

    // Summary-map checks over the inner mock reporters. `summaries` also
    // asserts each log's append order and generation monotonicity.
    let summaries = summaries(reporters);
    // The finalize-vote uniqueness check reads the append-only `finalizes` map.
    // The harness reports individual finalize votes to the reporter directly
    // (no `AttributableReporter` wrapper), so this map is populated for every
    // scheme, attributable or not, and a conflict landing between polls is not
    // lost. On a healthy committee a view holds one payload, so this never
    // false-positives.
    checker.observe(&finalize_votes::<P>(&summaries));
    for reporter in &summaries {
        reporter.assert_no_faults();
    }
    invariants::check_no_invalid_certificates(reporters);
    invariants::check_no_invalid_reports(&summaries);
    invariants::check_recorded_vote_invariants(
        0,
        P::elector(term_length, optimistic_views),
        Epoch::new(commonware_consensus_fuzz_core::EPOCH),
        term_length,
        optimistic_views,
        handoff,
        reporters,
    );
}

/// Enact one action, then wait a bounded observation window (a finalization
/// past the step baseline over the live set, or a deterministic timeout, which
/// is normal pacing, never a finding), then run the checks of overwritable
/// state ([`check_overwritable_state`]). Shared by the fault loop and the
/// heal-draining finishing phase, so every enacted action, including a recovery
/// drawn after the episode budget ended, gets a runtime window before it is
/// checked.
///
/// The full suite runs once, at the end of the episode ([`check_safety_at`]).
/// Its audit checks read append-only logs, so it still sees every event. Two of
/// them can be reversed by a later event (a timeout trigger exempted by a later
/// certificate, a certificate backed by later evidence), so they are also
/// judged on the log prefixes recorded here at each step boundary, as a full
/// check there would.
#[allow(clippy::too_many_arguments)]
async fn paced_enact<P: Simplex, C: Crashes<P>>(
    action: Action,
    managed: &mut [ChaosValidator<P>],
    net: &mut Connectivity<PublicKeyOf<P>>,
    context: &mut deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    input: &commonware_consensus_fuzz_core::FuzzInput,
    clock: &mut FinalizationClock,
    conditions: &[Condition],
    stops: &mut [Vec<usize>],
    reporters: &[ChaosReporter<P>],
    crashes: &mut C,
    storage: &mut StorageFaults,
) -> StepBoundary {
    enact(
        action,
        managed,
        net,
        context,
        oracle,
        participants,
        relay,
        input,
        crashes,
        storage,
    )
    .await;

    // The live set is the current healthy nodes, over a fresh drain, so a
    // just-killed node's stale events cannot close the step.
    clock.drain();
    let live: HashSet<usize> = conditions
        .iter()
        .enumerate()
        .filter(|(_, condition)| **condition == Condition::Healthy)
        .map(|(index, _)| index)
        .collect();
    let baseline = clock.baseline(&live);
    let deadline = context.current() + step_timeout(input.window_scale());
    let boundary = wait_for_step_boundary(context, clock, &live, baseline, deadline).await;

    #[cfg(test)]
    if seams::take(|plant| plant == seams::Plant::ForeignProposal).is_some() {
        seams::plant_foreign_proposal::<P>(&reporters[0]);
    }
    let term_length = P::effective_term_length(input.term_length);
    check_overwritable_state::<P>(
        input.configuration,
        reporters,
        term_length,
        input.max_honest_optimistic_views(term_length),
        input.handoff,
    );
    record_stop::<P>(stops, reporters);
    Box::pin(storage.check_engines(
        managed,
        conditions,
        context,
        oracle,
        participants,
        relay,
        input,
        crashes,
    ))
    .await;
    boundary
}

/// Run one chaos episode. The deterministic runtime is seeded from
/// the input's runtime tape, chaos's only entropy; there is no
/// cross-input state of any kind, so replaying a saved input reproduces the
/// run exactly.
pub(crate) fn run<P: Simplex>(input: commonware_consensus_fuzz_core::FuzzInput) {
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let _tear = single_node_tear::scope();
    let _latency =
        storage_latency::scope(StorageLatencyController::from_tape(input.runtime_tape()));
    let _late = late_timers::scope(LateTimerController::from_tape(input.runtime_tape()));
    let steps = episode_steps(&input);
    run_with::<P>(input, steps);
}

/// The hard step cap of an episode of `input`: [`CHAOS_EPISODE_STEPS`], or its
/// required containers when more.
pub(crate) fn episode_steps(input: &FuzzInput) -> usize {
    CHAOS_EPISODE_STEPS.max(input.required_containers as usize)
}

/// Pins what every Chaos episode runs, in one runtime or on hosts, whatever the
/// input decoded: four honest validators, fully connected at setup unless a
/// fault profile's cut is admitted next ([`admit_profile`]), every node
/// certifying, and the channel cut on the three P2P channels
/// ([`ChannelCutPlan::for_p2p_only`]). The schedule owns every fault, and
/// certify slack is mandatory because a sampled non-certifier plus one killed
/// node would be a guaranteed stall.
pub(crate) fn pin_input(input: &mut commonware_consensus_fuzz_core::FuzzInput) {
    input.configuration = N4F0C4;
    input.partition = Partition::Connected;
    input.degraded_network = false;
    input.certify = CertifyChoice::Always;
    input.channel_cut = input.channel_cut.for_p2p_only();
}

/// [`run`] with an explicit hard step cap, returning the runtime's auditor
/// state at the end of the episode, under the tracing oracle ([`traced`]).
/// Production derives the cap from `required_containers`; the ignored
/// integration tests pass a short count so a full deterministic episode
/// finishes in seconds while exercising the same code paths.
fn run_with<P: Simplex>(
    mut input: commonware_consensus_fuzz_core::FuzzInput,
    steps: usize,
) -> String {
    pin_input(&mut input);
    let (admitted, budget) = admit_profile::<P>(&mut input, steps);
    traced(input, move |input| {
        fault_profile::run(admitted, budget, move || run_armed::<P>(input, steps))
    })
}

/// Runs `run` on `input`, the input of a pinned episode ([`pin_input`]), under
/// the tracing oracle with the sites a chaos episode forbids
/// ([`crate::trace_oracle::CHAOS_FORBIDDEN_SITES`]), armed when `input` is
/// clean and all honest ([`crate::trace_oracle::is_clean_all_honest`]), as
/// every pinned input is. The check runs after `run` returns, so a failure of
/// the episode's own checks comes first.
pub(super) fn traced<T>(input: FuzzInput, run: impl FnOnce(FuzzInput) -> T) -> T {
    let armed =
        crate::trace_oracle::is_clean_all_honest(&input.configuration, input.certify, false, false);
    crate::trace_oracle::run_checked_with_sites(
        armed,
        crate::trace_oracle::CHAOS_FORBIDDEN_SITES,
        |_| run(input),
    )
}

/// Whether an episode of `input` checks liveness: its knobs and heterogeneous
/// settings are liveness-safe ([`FuzzInput::window_scale`]), and its
/// congestion, channel cut and fault profile all heal before its terminal
/// gate.
pub(super) fn checks_liveness(input: &FuzzInput) -> bool {
    input.window_scale().is_liveness_safe()
        && input.congestion.is_liveness_safe()
        && input.channel_cut.is_liveness_safe()
        && input.fault_profile.is_liveness_safe()
}

/// The families that the fault profile of a pinned episode of `input` of at
/// most `steps` steps arms on the Chaos table ([`fault_profile::admit`]), and
/// the budget that admits them: every temporary fault heals by the runtime
/// deadline ([`runtime_deadline`]), and the budget checks safety only unless
/// the episode checks liveness ([`checks_liveness`]). An admitted cut becomes
/// the episode's static partition, which the network builder applies. Without
/// an active profile it arms nothing. A rollback stages the leader of a view
/// that the elector schedules ([`rollback::leaders`]), which a dynamic elector
/// of scheme `P` does not, so under one a rollback profile is the profile a
/// runner without rollbacks applies in its place ([`ProfileRunner::Standard`]).
pub(crate) fn admit_profile<P: Simplex>(
    input: &mut commonware_consensus_fuzz_core::FuzzInput,
    steps: usize,
) -> (Admitted, Option<FaultBudget>) {
    if !input.fault_profile.is_active() {
        return (Admitted::default(), None);
    }
    let mut plan = input.fault_profile.on(ProfileRunner::Chaos);
    if crate::elector_kind::<P>() == ElectorKind::Dynamic && plan.has(FaultFamily::Rollback) {
        plan = plan.on(ProfileRunner::Standard);
    }
    let n = input.configuration.n as usize;
    let gst = runtime_deadline(steps, input.window_scale());
    let mut budget = fault_profile::prepare_budget(n, 0, gst, checks_liveness(input));
    let admission = Admission {
        tape: input.runtime_tape(),
        n,
        faults: 0,
        target: input.required_containers,
        gst,
        connected: input.partition.is_connected(),
        outer: Outer::armed(),
    };
    let admitted = fault_profile::admit(plan, &admission, |node, fault, lifetime| {
        budget.request(node, fault, lifetime)
    });
    if let Some(cut) = admitted.cut {
        input.partition = Partition::Static(cut);
    }
    (admitted, Some(budget))
}

/// The longest the rollback of `plan` adds to an episode ([`rollback_stage`]):
/// the trigger wait, the wait for `L`'s vote and the wait for the others'
/// progress, each at most [`STAGE_DEADLINE`], the plan's stage delay and
/// downtime, and a crash and a restart.
pub(super) fn rollback_extra(plan: &RollbackPlan) -> Duration {
    STAGE_DEADLINE * 3
        + plan.stage_delay
        + plan.down
        + single_node_tear::UNSYNCED_WAIT
        + CHAOS_RESTART_DOWNTIME
}

/// [`run_with`] once the fault profile is armed.
fn run_armed<P: Simplex>(input: commonware_consensus_fuzz_core::FuzzInput, steps: usize) -> String {
    log::clear();

    let rng = FuzzRng::new(input.runtime_tape().to_vec());
    let faulted = !input.storage_io.is_mild();
    let mut deadline = runtime_deadline(steps, input.window_scale());
    if faulted {
        deadline += STORAGE_IO_EXTRA;
    }
    if let Some(plan) = rollback::armed() {
        deadline += rollback_extra(&plan);
    }
    let cfg = deterministic::Config::new()
        .with_rng(rng)
        .with_timeout(Some(deadline))
        .with_catch_panics(faulted);
    let _sizes = input
        .sizes_enable
        .then(|| commonware_consensus_fuzz_core::sizes::arm(input.runtime_tape()));
    // The engines, restarted ones included, take a stall timeout drawn per
    // input for their stable terms, above every engine's certification timeout.
    let _stall = commonware_consensus_fuzz_core::simplex::arm_stall_timeout(
        input.runtime_tape(),
        input.max_honest_certification_timeout(),
    );
    crate::record_run_modes(&input, P::effective_term_length(input.term_length));
    let executor = deterministic::Runner::new(cfg);
    let mut tears = Tears::new(&input);

    executor.start_recorded(|mut context| async move {
        // `oracle` and `participants` are retained: restarts re-register and
        // rebuild through them; the connectivity controller gets its own clone.
        let (mut oracle, participants, schemes, mut registrations) =
            commonware_consensus_fuzz_core::setup_network::<P>(&mut context, &input).await;
        // The spells of the fault profile's slow links, on the links the
        // network builder installed (its static cut included).
        slow::spells(&context, &oracle, &participants);
        congestion::apply(
            &oracle,
            &participants,
            &input.congestion,
            input.configuration,
        )
        .await;
        commonware_consensus_fuzz_core::print_fuzz_input::<P>(
            commonware_consensus_fuzz_core::Mode::Chaos,
            &input,
        );
        // The scope lives until the episode ends, so every engine of the
        // victim, restarts included, is built with the controller.
        let (mut storage, _scope) = StorageFaults::arm(&input, &participants);

        let n = input.configuration.n as usize;
        let term_length = P::effective_term_length(input.term_length);
        let relay = Arc::new(relay::Relay::new());
        let _per_node_handoff = crate::arm_per_node_handoff(&input, &participants, term_length);

        // Every validator is honest: a cut's scope counts no Byzantine one.
        let cut = input.channel_cut.for_p2p_only();
        let gate = Arc::new(ChannelCutGate::new(&cut, &participants, 0));
        tears.channel_cut = Some(gate.clone());

        let mut managed: Vec<ChaosValidator<P>> = Vec::with_capacity(n);
        for i in 0..n {
            let validator = participants[i].clone();
            let node = input.node_config(i, term_length);
            let (pending, recovered, resolver) =
                channel_cut::wrap(&gate, &validator, registrations.remove(&validator).unwrap());
            let ctx = context
                .child("validator")
                .with_attribute("public_key", &validator);
            let partition = validator.to_string();
            managed.push(build_validator_with_settings::<P, _, _, _, _, _, _, _, _>(
                None,
                ctx,
                &oracle,
                &participants,
                schemes[i].clone(),
                validator,
                P::elector(term_length, node.optimistic_views),
                relay.clone(),
                node.knobs.leader_timeout(),
                node.knobs.certification_timeout(),
                input.mailbox_size,
                node.forwarding,
                partition,
                pending,
                recovered,
                resolver,
                input.certify,
                node.handoff,
                input.reporting,
                EngineSettings::from_knobs(&node.knobs),
            ));
        }
        #[cfg(test)]
        if seams::take(|plant| plant == seams::Plant::ForbiddenEvent).is_some() {
            crate::trace_oracle::plant::emit_chaos_site(&context);
        }
        if cut.is_active() {
            gate.activate();
        }

        episode::<P, _>(
            &mut context,
            &mut oracle,
            &participants,
            &mut managed,
            &relay,
            &input,
            steps,
            &mut tears,
            Some(&gate),
            &mut storage,
        )
        .await
    })
}

/// One chaos episode over the validators `managed`, built and running on a
/// fully connected network (or under the static cut of the fault profile),
/// from the first step to the final checks: the gray failure and the rollback
/// of the fault profile, the fault loop, the finishing phase that drains every
/// pending heal, lifts temporary congestion, heals a temporary channel cut
/// (`channel_cut`, the gate of the episode's cut, when there is one) and heals
/// the profile's faults, the terminal liveness gate (unless a knob or the
/// heterogeneous settings of `input` are aggressive or its congestion, channel
/// cut or fault profile persists: [`checks_liveness`]), the settle window and
/// the full safety suite. Kill, Start and
/// Reload go through `crashes`; everything else, including every check, is
/// the same for every [`Crashes`] backend. Returns the auditor state.
#[allow(clippy::too_many_arguments)]
pub(super) async fn episode<P: Simplex, C: Crashes<P>>(
    context: &mut deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    managed: &mut [ChaosValidator<P>],
    relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    input: &commonware_consensus_fuzz_core::FuzzInput,
    steps: usize,
    crashes: &mut C,
    channel_cut: Option<&ChannelCutGate<PublicKeyOf<P>>>,
    storage: &mut StorageFaults,
) -> String {
    let n = input.configuration.n as usize;
    let quorum = bounds::quorum(input.configuration.n) as usize;
    let required_containers = input.required_containers;
    let term_length = P::effective_term_length(input.term_length);
    let max_lookahead = input.max_honest_optimistic_views(term_length);

    let mut net = Connectivity::new(
        oracle.clone(),
        participants.to_vec(),
        commonware_consensus_fuzz_core::default_link(),
        input.partition.set_partition().copied(),
    );
    let reporters: Vec<ChaosReporter<P>> = managed.iter().map(|m| m.reporter()).collect();

    // The gray failure of the fault profile starts now, or once a node reaches
    // its progress.
    let mut gray = None;
    if fault_profile::armed().is_some_and(|armed| armed.gray.is_some()) {
        gray = GrayController::arm(context, oracle, participants, &default_link()).await;
    }
    if let Some(controller) = gray.as_mut() {
        let mut watched: Vec<_> = participants
            .iter()
            .cloned()
            .zip(reporters.iter().cloned())
            .collect();
        let deadline = context.current() + GRAY_PROGRESS_DEADLINE;
        crate::gray::start_after_progress(context, controller, &mut watched, Some(deadline)).await;
    }

    // Persistent finalization clock: subscribe ONCE per reporter and keep
    // the monitors so each step drains them synchronously. A durable
    // restart reuses its reporter, so its monitor keeps delivering.
    let mut clock = FinalizationClock {
        latest: vec![0u64; n],
        monitors: Vec::with_capacity(n),
    };
    for (node, managed_validator) in managed.iter().enumerate() {
        let (latest, monitor): (View, ViewReceiver<View>) =
            managed_validator.reporter().subscribe().await;
        clock.latest[node] = latest.get();
        clock.monitors.push((node, monitor));
    }

    let mut schedule = Schedule::new(n, quorum);
    let mut stops: Vec<Vec<usize>> = vec![Vec::new(); n];

    // The rollback of the fault profile runs before any drawn fault, so no
    // drawn crash takes `L` first and no storage flip takes a second node
    // down with it.
    if let Some(plan) = rollback::armed() {
        rollback_stage::<P, C>(
            context,
            oracle,
            participants,
            managed,
            &reporters,
            relay,
            input,
            crashes,
            plan,
        )
        .await;
        check_overwritable_state::<P>(
            input.configuration,
            &reporters,
            term_length,
            max_lookahead,
            input.handoff,
        );
        record_stop::<P>(&mut stops, &reporters);
    }

    let finalization_budget = required_containers as usize;
    let mut observed_finalizations: HashSet<u64> = HashSet::new();
    let mut step = 0usize;
    loop {
        step += 1;
        storage.begin_step(step);

        let action = schedule.next_action(context);
        let jitter = Duration::from_millis(context.random_range(0..=CHAOS_JITTER_MS));
        context.sleep(jitter).await;

        log::push(format!(
            "step={step} action={action:?} conditions={:?} live={}/{n}",
            schedule.conditions(),
            schedule.live_count(),
        ));

        let boundary = paced_enact::<P, C>(
            action,
            managed,
            &mut net,
            context,
            oracle,
            participants,
            relay,
            input,
            &mut clock,
            &schedule.conditions(),
            &mut stops,
            &reporters,
            crashes,
            storage,
        )
        .await;

        if let StepBoundary::Finalized { view, .. } = boundary {
            observed_finalizations.insert(view);
        }
        if observed_finalizations.len() >= finalization_budget || step >= steps {
            break;
        }
    }

    // Finishing phase: stop drawing faults and drain every pending heal
    // through the same paced, safety-checked path, so a recovery scheduled
    // by the last drawn fault (whose due step the episode budget cut short)
    // still exercises restart / journal replay / reconnection safety. No
    // storage fault is injected from here on.
    storage.finish();
    while let Some(heal) = schedule.drain_heal() {
        step += 1;
        log::push(format!(
            "finish step={step} action={heal:?} conditions={:?} live={}/{n}",
            schedule.conditions(),
            schedule.live_count(),
        ));
        paced_enact::<P, C>(
            heal,
            managed,
            &mut net,
            context,
            oracle,
            participants,
            relay,
            input,
            &mut clock,
            &schedule.conditions(),
            &mut stops,
            &reporters,
            crashes,
            storage,
        )
        .await;
    }

    // Lifted first, so the gate drops nothing the clear or the release frees.
    if let Some(gate) = channel_cut
        && input.channel_cut.is_temporary()
    {
        gate.heal();
    }
    if input.congestion.is_temporary() {
        congestion::clear(oracle, participants).await;
    }
    match fault_profile::armed().filter(|armed| !armed.is_empty()) {
        Some(armed) => {
            // The profile's faults heal, and the budget records it, before
            // the heal opens its measured window: the gray failure, every
            // crash (the finishing phase restarted each node but a storage
            // flip's victim, which stays down and which the terminal gate
            // does not judge), then the network to the full mesh with the
            // slow links, the cut and the clogs. A persistent gray failure
            // outlasts the heal.
            let persistent = !armed.plan.heals_before_gst();
            if let Some(controller) = gray.as_mut().filter(|_| !persistent) {
                controller.heal(context).await;
                fault_budget::healed(controller.plan().victim, Fault::Gray);
            }
            for node in 0..n {
                fault_budget::healed(node, Fault::Crashed);
            }
            let mode = if checks_liveness(input) {
                HealMode::Progress
            } else {
                HealMode::SafetyOnly
            };
            let mesh = BaselineTopology::full_mesh(n, &default_link());
            progress::heal(oracle, participants, &mesh, mode).await;
            if let Some(controller) = gray.as_ref().filter(|_| persistent) {
                controller.degrade(context).await;
            }
        }
        None => clog::release_all().await,
    }

    let conditions = schedule.conditions();
    assert!(
        conditions
            .iter()
            .all(|condition| *condition == Condition::Healthy),
        "chaos harness: finishing phase left unhealthy nodes: {conditions:?}",
    );

    // An episode with an aggressive knob, aggressive heterogeneous settings,
    // persistent congestion, a persistent channel cut or a persistent fault
    // profile checks safety only: it goes on to the settle window and the
    // safety suite.
    let scale = input.window_scale();
    let checked = checks_liveness(input);
    if !checked {
        reach::record(reach::labels::oracle::LIVENESS_SAFETY_ONLY);
    }
    if checked {
        // Terminal liveness is sound only after every scheduled heal has
        // restored the all-honest, fully connected committee. Demand one fresh
        // finalization above the highest post-heal frontier from every node, so
        // a single healthy reporter cannot hide another node wedged by its last
        // trigger or restart. The frontier counts every message sent before
        // the last heals, the lifted limits and the clogs' release first, so
        // a finalization they complete is not fresh.
        let baseline =
            BaselineTopology::full_mesh(n, &commonware_consensus_fuzz_core::default_link());
        let in_flight = longest_in_flight(&baseline, input.degraded_links_active());
        let in_flight = gray
            .as_ref()
            .and_then(|controller| controller.plan().link(&default_link()))
            .map_or(in_flight, |link| {
                in_flight.max(longest_latency(&slow::slowest(&link)))
            });
        #[cfg(test)]
        let _unread = match seams::take(|plant| plant == seams::Plant::UnreadAtFinish) {
            Some(_) => Some(seams::plant_unread(context, oracle, participants).await),
            None => None,
        };
        progress::await_pre_heal_messages(context, participants, in_flight, BLIND_AFTER_GST).await;
        // A validator a storage flip took stays down and is not judged.
        clock.drain();
        let live: HashSet<usize> = (0..n)
            .filter(|node| storage.down_for_good() != Some(*node))
            .collect();
        let max_baseline = clock.baseline(&live);
        let target = liveness_target(required_containers, max_baseline);
        #[cfg(test)]
        let target = if seams::take(|plant| plant == seams::Plant::StalledViolation).is_some() {
            seams::plant_foreign_proposal::<P>(&reporters[0]);
            u64::MAX
        } else {
            target
        };
        let window = liveness_window(scale);
        let deadline = context.current() + window;
        loop {
            clock.drain();
            if all_nodes_reached(&clock.latest, &live, target) {
                break;
            }
            let lagging: HashSet<usize> = live
                .iter()
                .copied()
                .filter(|node| clock.latest[*node] < target)
                .collect();
            if matches!(
                wait_for_step_boundary(
                    context,
                    &mut clock,
                    &lagging,
                    target.saturating_sub(1),
                    deadline,
                )
                .await,
                StepBoundary::Timeout
            ) {
                // Safety first: a violation the logs already hold is reported
                // instead of the liveness failure.
                check_safety_at::<P>(
                    input.configuration,
                    &mut Checker::new(),
                    &reporters,
                    term_length,
                    max_lookahead,
                    input.handoff,
                    &stops,
                );
                storage.check_stray_panic();
                crate::check_managed_engines(managed.iter_mut());
                clock.drain();
                let mut diag = String::new();
                for (node, reporter) in reporters.iter().enumerate() {
                    let reporter = reporter.inner();
                    let finalization = reporter
                        .finalizations
                        .lock()
                        .keys()
                        .copied()
                        .max()
                        .unwrap_or_else(View::zero);
                    let notarization = reporter
                        .notarizations
                        .lock()
                        .keys()
                        .copied()
                        .max()
                        .unwrap_or_else(View::zero);
                    let nullification = reporter
                        .nullifications
                        .lock()
                        .keys()
                        .copied()
                        .max()
                        .unwrap_or_else(View::zero);
                    let _ = write!(
                        diag,
                        " node{node}={{finalization={finalization} \
                         notarization={notarization} nullification={nullification}}}"
                    );
                }
                panic!(
                    "chaos: no post-heal progress from every node within \
                     {window:?} (target={target} \
                     max_baseline={max_baseline});{diag}"
                );
            }
        }
        reach::record(reach::labels::oracle::LIVENESS_CHECKED);
    }

    // All reporters crossed the terminal frontier. Keep a short fixed
    // window so any still-runnable work emits before the final safety check.
    context.sleep(CHAOS_FINISH_SETTLE).await;
    #[cfg(test)]
    if seams::take(|plant| plant == seams::Plant::StrayPanicAtFinish).is_some() {
        let planted = context.child("stray").spawn(|_| async move {
            panic!("a planted panic in the settle window");
        });
        assert!(
            planted.await.is_err(),
            "the runtime catches the planted panic"
        );
    }
    clock.drain();
    reach::record(reach::labels::oracle::SAFETY_MEASURED);
    check_safety_at::<P>(
        input.configuration,
        &mut Checker::new(),
        &reporters,
        term_length,
        max_lookahead,
        input.handoff,
        &stops,
    );
    storage.check_stray_panic();
    crate::check_managed_engines(managed.iter_mut());
    let state = context.auditor().state();
    #[cfg(test)]
    if let Some(seams::Plant::Block { by, of }) =
        seams::take(|plant| matches!(plant, seams::Plant::Block { .. }))
    {
        let mut control = oracle.control(participants[by].clone());
        #[allow(clippy::disallowed_methods, reason = "a planted fault")]
        let _ = commonware_p2p::Blocker::block(&mut control, participants[of].clone());
    }
    // Every participant is honest.
    crate::check_honest_blocks(oracle, participants, &HashSet::new()).await;
    storage.check_stray_panic();
    state
}

/// The rollback of `plan`, once, before the first step of an episode, as the
/// standalone rollback run stages it ([`crate::rollback`]), with no phase of
/// its own: the episode's terminal gate judges liveness.
///
/// The target and trigger views follow the largest honest lookahead
/// ([`FuzzInput::max_honest_optimistic_views`]), so no honest leader can
/// propose the target before the stage begins. When a node reaches the trigger
/// view ([`rollback::trigger`]) within [`STAGE_DEADLINE`], `L`'s messages to
/// the others are held or cut ([`Controller::stage`]). Once `L` has voted for its proposal, or
/// [`STAGE_DEADLINE`] passes, and after the plan's stage delay, `L` crashes
/// through `crashes` or is kept apart, and `P` meets the others
/// ([`Controller::supersede`]). Once every node but `L` has finalized past the
/// target view, or [`STAGE_DEADLINE`] passes, and after the plan's downtime, a
/// crashed `L` restarts on its storage and every pair opens
/// ([`Controller::rejoin`]). What the nodes saw goes to
/// [`rollback::record_sighting`]. An episode whose nodes do not reach the
/// trigger in time skips the rollback.
#[allow(clippy::too_many_arguments)]
async fn rollback_stage<P: Simplex, C: Crashes<P>>(
    context: &mut deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    managed: &mut [ChaosValidator<P>],
    reporters: &[ChaosReporter<P>],
    relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    input: &commonware_consensus_fuzz_core::FuzzInput,
    crashes: &mut C,
    plan: RollbackPlan,
) {
    let term_length = P::effective_term_length(input.term_length);
    let lookahead = input.max_honest_optimistic_views(term_length);
    let leaders = rollback::leaders::<P>(participants, term_length, lookahead, Epoch::new(EPOCH));
    let (view, roles) = rollback::target(&plan, term_length, lookahead, &leaders);
    let mut controller = Controller::new(view, roles, oracle, participants, &default_link());
    let trigger = rollback::trigger(view, lookahead);
    let deadline = context.current() + STAGE_DEADLINE;
    if !poll_until(context, deadline, || {
        reporters
            .iter()
            .any(|reporter| reached::<P>(reporter, trigger, term_length))
    })
    .await
    {
        log::push(format!("rollback skipped: trigger={trigger} not reached"));
        return;
    }
    log::push(format!(
        "rollback stage: view={view} leader={} peer={}",
        roles.leader, roles.peer
    ));
    controller.stage(context, plan.isolate_peer).await;
    let leader = participants[roles.leader].clone();
    let deadline = context.current() + STAGE_DEADLINE;
    poll_until(context, deadline, || {
        voted::<P>(&reporters[roles.leader], view, &leader)
    })
    .await;
    context.sleep(plan.stage_delay).await;
    if plan.crash {
        crashes.kill(&mut managed[roles.leader], context).await;
    }
    controller.supersede(context, !plan.crash).await;
    let deadline = context.current() + STAGE_DEADLINE;
    poll_until(context, deadline, || {
        (0..reporters.len())
            .filter(|node| *node != roles.leader)
            .all(|node| finalized::<P>(&reporters[node]) > view.get())
    })
    .await;
    context.sleep(plan.down).await;
    rollback::record_sighting(sighting::<P>(reporters, participants, view, &roles));
    if plan.crash {
        crashes
            .start(
                &mut managed[roles.leader],
                context,
                oracle,
                participants,
                relay,
                input,
            )
            .await;
    }
    controller.rejoin(context).await;
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use commonware_macros::test_group;

    /// A tear that applies a torn plan records the torn-crash label; a clean
    /// plan, or a crash outside a tear scope, records none.
    #[test]
    fn a_torn_tear_records_its_label() {
        use commonware_consensus_fuzz_core::single_node_tear::{TearPlan, TearWriteMode};
        let plan = |torn: bool| TearPlan {
            torn,
            mode: TearWriteMode::Prefix,
            retention: if torn { 50 } else { 0 },
            resize_retention: if torn { 50 } else { 0 },
            target_unsynced: false,
        };
        let input = commonware_consensus_fuzz_core::reach::decode_input::<
            commonware_consensus_fuzz_core::FuzzInput,
        >(&[1; 16])
        .expect("decodes");
        let counts = deterministic::Runner::default().start(|context| async move {
            let mut outside = Tears::<PublicKeyOf<SimplexCertificateMock>>::new(&input);
            let _scope = single_node_tear::scope();
            let mut tears = Tears::<PublicKeyOf<SimplexCertificateMock>>::new(&input);
            let mut counts = Vec::new();
            for torn in [false, true] {
                reach::reset();
                tears
                    .tear(&context, 0, "reach_tear", Some(plan(torn)))
                    .await;
                counts.push(reach::count(reach::labels::fault::TORN_CRASH_ACTIVE));
            }
            reach::reset();
            outside
                .tear(&context, 0, "reach_tear", Some(plan(true)))
                .await;
            counts.push(reach::count(reach::labels::fault::TORN_CRASH_ACTIVE));
            counts
        });
        assert_eq!(counts, vec![0, 1, 0]);
    }
    use commonware_consensus::{Handoff, simplex::ForwardPolicy};
    use commonware_consensus_fuzz_core::{
        BlockFilterChoice, ReporterWiring,
        hetero::HeteroPlan,
        knobs::KnobPlan,
        simplex::SimplexCertificateMock,
        storage_io::{Ops, RESTART_OPS, StorageIoMode, StorageIoPlan},
        strategy::StrategyChoice,
    };
    use std::num::NonZeroUsize;

    /// A disconnect's reconnect under the episode's static cut re-adds only
    /// the pairs the cut links: a pair the cut separates stays unlinked, a pair
    /// it links comes back, and without a cut every pair comes back.
    #[test]
    fn a_reconnect_keeps_the_static_cut() {
        let linked_after = |cut: Option<SetPartition>| {
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let mut input = <FuzzInput as arbitrary::Arbitrary>::arbitrary_take_rest(
                    arbitrary::Unstructured::new(&[]),
                )
                .unwrap();
                input.configuration = N4F0C4;
                input.partition = cut.map_or(Partition::Connected, Partition::Static);
                let (oracle, participants, _, _channels) =
                    commonware_consensus_fuzz_core::setup_network::<SimplexCertificateMock>(
                        &mut context,
                        &input,
                    )
                    .await;
                let mut net =
                    Connectivity::new(oracle.clone(), participants.clone(), default_link(), cut);
                net.disconnect(0).await;
                net.reconnect(0).await;
                let mut linked = Vec::new();
                for peer in 1..participants.len() {
                    for (from, to) in [(0, peer), (peer, 0)] {
                        // Adding a link that is there fails with `LinkExists`.
                        let added = oracle
                            .add_link(
                                participants[from].clone(),
                                participants[to].clone(),
                                default_link(),
                            )
                            .await;
                        if matches!(added, Err(SimError::LinkExists)) {
                            linked.push((from, to));
                        }
                    }
                }
                linked
            })
        };
        let cut = SetPartition::from_blocks(&[0, 0, 1, 1]);
        assert_eq!(linked_after(Some(cut)), vec![(0, 1), (1, 0)]);
        assert_eq!(
            linked_after(None),
            vec![(0, 1), (1, 0), (0, 2), (2, 0), (0, 3), (3, 0)]
        );
    }

    /// Episode length the ignored integration tests run: short (versus the
    /// production cap) so a full deterministic episode, runtime, schedule, and
    /// safety checks, finishes in seconds.
    const TEST_STEPS: usize = 3;

    pub(in crate::chaos) fn chaos_input(seed: u64) -> FuzzInput {
        let mut raw_bytes = seed.to_le_bytes().to_vec();
        raw_bytes.extend_from_slice(&[0xc7u8; 96]);
        FuzzInput {
            tape: Vec::new(),
            raw_bytes,
            required_containers: 2,
            degraded_network: false,
            degraded_victim: N4F0C4.n as usize - 1,
            configuration: N4F0C4,
            term_length: TermLength::ONE,
            optimistic_views: commonware_consensus::types::ViewDelta::zero(),
            slow_certifiers: false,
            handoff: Handoff::Wait,
            partition: Partition::Connected,
            strategy: StrategyChoice::AnyScope,
            mailbox_size: NonZeroUsize::new(1024).unwrap(),
            forwarding: ForwardPolicy::Disabled,
            certify: CertifyChoice::Always,
            block_filter: BlockFilterChoice::None,
            reporting: ReporterWiring::Solo,
            sizes_enable: true,
            knobs: commonware_consensus_fuzz_core::knobs::KnobPlan::default(),
            congestion: commonware_consensus_fuzz_core::congestion::CongestionPlan::default(),
            hetero: commonware_consensus_fuzz_core::hetero::HeteroPlan::default(),
            channel_cut: commonware_consensus_fuzz_core::channel_cut::ChannelCutPlan::default(),
            storage_io: commonware_consensus_fuzz_core::storage_io::StorageIoPlan::default(),
            fault_profile: commonware_consensus_fuzz_core::fault_profile::FaultProfilePlan::default(
            ),
        }
    }

    #[test]
    fn terminal_liveness_requires_every_live_node() {
        let live = HashSet::from([0, 1, 2]);
        assert!(!all_nodes_reached(&[7, 7, 6], &live, 7));
        assert!(all_nodes_reached(&[7, 8, 7], &live, 7));
    }

    /// Steps and finalizations of the episodes the planted controls run:
    /// enough for seed 7 to restart a validator durably.
    const PLANTED_STEPS: usize = 8;

    /// The message the chaos episode of `seed` fails with while `plant` is
    /// planted, with syncs suspending and crashes tearing as in the fuzz
    /// entry, so its durable restarts are judged. The same episode passes
    /// unplanted.
    fn planted_failure(seed: u64, plant: seams::Plant) -> String {
        let _episode = crate::chaos::episode_held();
        let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
        let _tear = single_node_tear::scope();
        let mut input = chaos_input(seed);
        input.required_containers = PLANTED_STEPS as u64;
        run_with::<SimplexCertificateMock>(input.clone(), PLANTED_STEPS);
        let _ = log::take();
        let _planted = seams::plant(plant);
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_with::<SimplexCertificateMock>(input, PLANTED_STEPS)
        }))
        .expect_err("the planted episode must fail");
        let _ = log::take();
        payload
            .downcast_ref::<String>()
            .cloned()
            .expect("an invariant fails with a formatted message")
    }

    /// A live control of the wait before the terminal liveness gate reads its
    /// frontier: validator 0 leaves a message delivered before it unread, so
    /// the episode fails as blind instead of reading a frontier that misses
    /// it.
    #[test]
    fn an_unread_message_at_the_finish_is_blind() {
        let message = planted_failure(7, seams::Plant::UnreadAtFinish);
        assert!(message.starts_with(crate::BLIND_AFTER_GST), "{message}");
    }

    /// A live control of the honest-block check of a chaos episode: one
    /// validator blocks another at its end.
    #[test]
    fn an_honest_block_fails_a_chaos_episode() {
        let message = planted_failure(7, seams::Plant::Block { by: 0, of: 1 });
        assert!(
            message.starts_with(crate::invariants::HONEST_BLOCK),
            "{message}"
        );
    }

    /// A live control of the tracing oracle of a chaos episode: once the
    /// validators are built, a task emits an event at a site the oracle
    /// forbids in a chaos episode.
    #[test]
    fn a_forbidden_event_fails_a_chaos_episode() {
        let message = planted_failure(7, seams::Plant::ForbiddenEvent);
        assert!(message.starts_with("TRACING-ORACLE violated:"), "{message}");
    }

    /// The tracing oracle only watches a chaos episode: the armed episode
    /// ends in the same auditor state and records the same run digests
    /// twice, and the same ones as the episode run with no collector.
    #[test]
    fn the_tracing_oracle_leaves_a_chaos_episode_unchanged() {
        use commonware_consensus_fuzz_core::run_digest;
        let _episode = crate::chaos::episode_held();
        let input = chaos_input(7);
        let armed = || {
            run_digest::capture(|| run_with::<SimplexCertificateMock>(input.clone(), TEST_STEPS))
        };
        let first = armed();
        let second = armed();
        // The input arms no fault profile, so the oracle is all `run_with`
        // adds to `run_armed` on the pinned input.
        let plain = run_digest::capture(|| {
            let mut input = input.clone();
            pin_input(&mut input);
            run_armed::<SimplexCertificateMock>(input, TEST_STEPS)
        });
        let _ = log::take();
        assert_eq!(first, second, "an armed episode replays");
        assert_eq!(
            first, plain,
            "the oracle changes no auditor state and no run digest"
        );
    }

    /// `traced` checks the sites a chaos episode forbids, and only those: on
    /// a pinned input it lets the slot site pass and fails on a chaos site,
    /// and on an input that is not clean and all honest it checks nothing.
    #[test]
    fn traced_checks_the_chaos_sites_of_a_clean_input() {
        use crate::trace_oracle::plant::{chaos_site, slot_site};
        let mut pinned = chaos_input(7);
        pin_input(&mut pinned);
        traced(pinned.clone(), |_| slot_site());
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            traced(pinned.clone(), |_| chaos_site())
        }))
        .expect_err("a chaos site fails a pinned input");
        let message = payload
            .downcast_ref::<String>()
            .expect("the oracle fails with a formatted message");
        assert!(message.starts_with("TRACING-ORACLE violated:"), "{message}");
        let mut uncertified = pinned;
        uncertified.certify = CertifyChoice::SingleCancel { target_idx: 0 };
        traced(uncertified, |_| chaos_site());
    }

    /// A live control of the audit checks that run only at episode end: a
    /// proposal request for a round another validator leads, recorded at the
    /// first step boundary, still fails the episode.
    #[test]
    fn a_violation_at_a_step_fails_the_episode() {
        let message = planted_failure(7, seams::Plant::ForeignProposal);
        // The check is an `assert_eq!`.
        assert!(
            message.starts_with(
                "assertion `left == right` failed: Invariant violation: non-leader requested proposal in round "
            ),
            "{message}"
        );
    }

    /// A live control of safety before liveness: a violation recorded at the
    /// terminal liveness gate, which then times out, is reported instead of the
    /// liveness failure.
    #[test_group("slow")]
    #[test]
    fn a_violation_is_reported_before_a_liveness_failure() {
        let message = planted_failure(7, seams::Plant::StalledViolation);
        assert!(
            message.starts_with(
                "assertion `left == right` failed: Invariant violation: non-leader requested proposal in round "
            ),
            "{message}"
        );
    }

    /// A live control of the engine check across an intentional abort: the
    /// engine of a validator returns on its own just before the run crashes
    /// or reloads it, and the restart that follows hides nothing.
    #[test]
    fn an_engine_return_before_a_restart_fails_a_chaos_episode() {
        let message = planted_failure(7, seams::Plant::ReturnBeforeAbort);
        assert!(
            message.starts_with(crate::invariants::ENGINE_RETURNED),
            "{message}"
        );
    }

    /// A live control of the durability check of a chaos restart: the
    /// restarted validator's reporter holds an own nullify its journal never
    /// held.
    #[test]
    fn an_undurable_vote_fails_a_chaos_restart() {
        let message = planted_failure(7, seams::Plant::UndurableVote);
        assert!(
            message.starts_with("Invariant violation: validator ")
                && message.contains(" reported its own nullify vote in view ")
                && message.contains(" before it was durable (journal floor "),
            "{message}"
        );
    }

    /// A live control of the journal frontier of a chaos restart: an earlier
    /// read of the restarted validator's journal held a finalization at the
    /// last view, which the real read falls short of.
    #[test]
    fn a_lost_frontier_fails_a_chaos_restart() {
        let message = planted_failure(7, seams::Plant::LostFrontier);
        assert!(
            message.starts_with("Invariant violation: validator ")
                && message.contains(&format!(
                    " highest journaled finalization moved from {} to ",
                    u64::MAX
                ))
                && message.ends_with(" across a restart"),
            "{message}"
        );
    }

    /// A live control of a single-node tear: its rewrite of the crashed
    /// node's voter journal reaches the durability check of the restart. The
    /// planted shadow counts no write as synced and every plan is clean, so
    /// each tear cuts the votes the node reported since its last open. A tear
    /// that does nothing, or tears another partition, passes the check.
    #[test]
    fn a_tear_that_cuts_synced_votes_fails_a_chaos_restart() {
        let message = planted_failure(7, seams::Plant::TearForgetsSyncs);
        assert!(
            message.starts_with("Invariant violation: validator "),
            "{message}"
        );
    }

    /// A crash input replays the same execution with tears armed: the same
    /// episode twice gives the same auditor state and the same decision log,
    /// tear lines included.
    #[test]
    fn a_torn_episode_replays_exactly() {
        let _episode = crate::chaos::episode_held();
        let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
        let _tear = single_node_tear::scope();
        let mut input = chaos_input(7);
        input.required_containers = PLANTED_STEPS as u64;
        let _ = log::take();
        let first = run_with::<SimplexCertificateMock>(input.clone(), PLANTED_STEPS);
        let first_log = log::take();
        let second = run_with::<SimplexCertificateMock>(input, PLANTED_STEPS);
        let second_log = log::take();
        assert_eq!(first, second, "a replay must reach the same auditor state");
        assert_eq!(
            first_log, second_log,
            "a replay must take the same decisions"
        );
    }

    /// An episode whose engines' storage is slow replays exactly, and each run
    /// records one label for each operation its controller delayed.
    #[test]
    fn a_slow_storage_episode_replays_exactly() {
        use commonware_consensus_fuzz_core::storage_latency::{
            STORAGE_LATENCY_MAX_DELAY, STORAGE_LATENCY_MIN_DELAY, StorageLatencyPlan,
        };
        use commonware_utils::FuzzRng;
        use std::sync::Arc;
        let _episode = crate::chaos::episode_held();
        let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
        let _tear = single_node_tear::scope();
        let mut input = chaos_input(7);
        input.required_containers = PLANTED_STEPS as u64;
        let plan = StorageLatencyPlan::Sampled {
            rate_pct: 20,
            min_delay: STORAGE_LATENCY_MIN_DELAY,
            max_delay: STORAGE_LATENCY_MAX_DELAY,
        };
        let episode = || {
            let controller = Arc::new(StorageLatencyController::new(
                plan,
                FuzzRng::new(input.runtime_tape().to_vec()),
            ));
            let _latency = storage_latency::scope(Some(controller.clone()));
            reach::reset();
            let state = run_with::<SimplexCertificateMock>(input.clone(), PLANTED_STEPS);
            let counters = controller.counters();
            assert_eq!(
                reach::count(reach::labels::fault::STORAGE_LATENCY_ACTIVE),
                counters.delayed,
                "each delayed operation records one label"
            );
            (state, log::take(), counters)
        };
        let _ = log::take();
        let first = episode();
        let second = episode();
        assert_eq!(first, second, "a replay must reach the same state");
    }

    /// The step window, the liveness window and the deadline follow the
    /// knobs: stretched for a liveness-safe plan, the step window cut to 1 s for
    /// an aggressive one.
    #[test]
    fn the_episode_windows_follow_the_knobs() {
        use commonware_consensus_fuzz_core::knobs::{Knob, Pick};
        let default = WindowScale::of(&KnobPlan::DEFAULT);
        assert_eq!(step_timeout(default), CHAOS_STEP_TIMEOUT);
        assert_eq!(liveness_window(default), CHAOS_LIVENESS_WINDOW);
        let slow = WindowScale::of(&KnobPlan::DEFAULT.with(Knob::FetchRetryDelay, Pick::Safe(2)));
        assert_eq!(step_timeout(slow), Duration::from_millis(12_500));
        assert_eq!(liveness_window(slow), Duration::from_secs(300));
        assert!(runtime_deadline(TEST_STEPS, slow) > runtime_deadline(TEST_STEPS, default));
        let aggressive =
            WindowScale::of(&KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Aggressive(0)));
        assert_eq!(step_timeout(aggressive), CHAOS_AGGRESSIVE_STEP_TIMEOUT);
        assert!(runtime_deadline(TEST_STEPS, aggressive) < runtime_deadline(TEST_STEPS, default));
    }

    /// Episodes whose engines differ in their view retention and static
    /// handoff decision complete, pass the terminal liveness gate and replay
    /// exactly, among them one whose salt forces per-request answers in the
    /// runners whose application draws them: chaos keeps static decisions.
    #[test]
    fn hetero_episodes_complete_and_replay_exactly() {
        use commonware_consensus_fuzz_core::hetero::{HANDOFF, HeteroMode, Pattern, RETENTION};
        let _episode = crate::chaos::episode_held();
        let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
        let _tear = single_node_tear::scope();
        let forcing = HeteroPlan::new(
            HeteroMode::LivenessSafe,
            RETENTION | HANDOFF,
            Pattern::SplitHalf,
            2,
        );
        let static_decisions = HeteroPlan::new(
            HeteroMode::LivenessSafe,
            RETENTION | HANDOFF,
            Pattern::AllDistinct,
            1,
        );
        assert!(forcing.forces_per_request_handoff());
        assert!(!static_decisions.forces_per_request_handoff());
        for plan in [forcing, static_decisions] {
            let mut input = chaos_input(7);
            let term_length = TermLength::new(commonware_utils::NZU32!(3));
            let decisions: Vec<_> = (0..input.configuration.n as usize)
                .map(|node| {
                    FuzzInput {
                        hetero: plan,
                        ..input.clone()
                    }
                    .node_config(node, term_length)
                    .handoff
                })
                .collect();
            assert!(
                decisions.iter().any(|decision| *decision != decisions[0]),
                "{plan}: the engines hold different static decisions"
            );
            input.required_containers = PLANTED_STEPS as u64;
            input.term_length = term_length;
            input.hetero = plan;
            let _ = log::take();
            let first = run_with::<SimplexCertificateMock>(input.clone(), PLANTED_STEPS);
            let first_log = log::take();
            let second = run_with::<SimplexCertificateMock>(input, PLANTED_STEPS);
            assert_eq!(first, second, "{plan}: a replay must reach the same state");
            assert_eq!(
                first_log,
                log::take(),
                "{plan}: a replay must take the same decisions"
            );
        }
    }

    /// Episodes under knobs complete and replay exactly: an aggressive one,
    /// checked for safety only, and a liveness-safe one that slows the
    /// cluster and passes the terminal liveness gate.
    #[test]
    fn knob_episodes_complete_and_replay_exactly() {
        use commonware_consensus_fuzz_core::knobs::{Knob, Pick};
        let _episode = crate::chaos::episode_held();
        let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
        let _tear = single_node_tear::scope();
        let aggressive = KnobPlan::DEFAULT
            .with(Knob::LeaderTimeout, Pick::Aggressive(0))
            .with(Knob::CertificationGap, Pick::Aggressive(0));
        let slow = KnobPlan::DEFAULT
            .with(Knob::ViewRetention, Pick::Safe(0))
            .with(Knob::FetchRetryDelay, Pick::Safe(2));
        for plan in [aggressive, slow] {
            let mut input = chaos_input(7);
            input.required_containers = PLANTED_STEPS as u64;
            input.knobs = plan;
            let _ = log::take();
            let first = run_with::<SimplexCertificateMock>(input.clone(), PLANTED_STEPS);
            let first_log = log::take();
            let second = run_with::<SimplexCertificateMock>(input, PLANTED_STEPS);
            assert_eq!(first, second, "{plan}: a replay must reach the same state");
            assert_eq!(
                first_log,
                log::take(),
                "{plan}: a replay must take the same decisions"
            );
        }
    }

    /// Episodes under a channel cut complete and replay exactly: a temporary
    /// cut of the resolver on every node, which the finishing phase heals
    /// before the terminal liveness gate, and a persistent cut of the
    /// certificate channel and the resolver on one node, checked for safety
    /// only.
    #[test]
    fn channel_cut_episodes_complete_and_replay_exactly() {
        use commonware_consensus_fuzz_core::channel_cut::{
            ChannelCutMode, ChannelMask, Direction, Scope,
        };
        let _episode = crate::chaos::episode_held();
        let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
        let _tear = single_node_tear::scope();
        let temporary = ChannelCutPlan {
            mode: ChannelCutMode::Temporary,
            channels: ChannelMask::RESOLVER,
            direction: Direction::Bidirectional,
            scope: Scope::All,
            peer_select: 0,
        };
        let persistent = ChannelCutPlan {
            mode: ChannelCutMode::Persistent,
            channels: ChannelMask::from_bits(
                ChannelMask::RECOVERED.bits() | ChannelMask::RESOLVER.bits(),
            ),
            scope: Scope::SingleHonest,
            ..temporary
        };
        for plan in [temporary, persistent] {
            let mut input = chaos_input(7);
            input.required_containers = PLANTED_STEPS as u64;
            input.channel_cut = plan;
            let episode = || run_with::<SimplexCertificateMock>(input.clone(), PLANTED_STEPS);
            let _ = log::take();
            let first = episode();
            let first_log = log::take();
            let second = episode();
            assert_eq!(first, second, "{plan}: a replay must reach the same state");
            assert_eq!(
                first_log,
                log::take(),
                "{plan}: a replay must take the same decisions"
            );
        }
    }

    /// Episodes under congestion with a zero rate on every node complete and
    /// replay exactly: a temporary one with unclog bursts, whose limits the
    /// finishing phase lifts before the terminal liveness gate, and a
    /// persistent one, checked for safety only.
    #[test]
    fn congested_episodes_complete_and_replay_exactly() {
        use commonware_consensus_fuzz_core::congestion::{
            CongestionMode, CongestionPlan, Direction, Scope,
        };
        let _episode = crate::chaos::episode_held();
        let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
        let _tear = single_node_tear::scope();
        let temporary = CongestionPlan {
            mode: CongestionMode::Temporary,
            scope: Scope::All,
            direction: Direction::Both,
            bandwidth: 0,
            backlog: None,
            peer_select: 0,
            burst: true,
        };
        let persistent = CongestionPlan {
            mode: CongestionMode::Persistent,
            burst: false,
            ..temporary
        };
        for plan in [temporary, persistent] {
            let mut input = chaos_input(7);
            input.required_containers = PLANTED_STEPS as u64;
            input.congestion = plan;
            let episode = || {
                clog::with_burst_release(plan.unclog_burst(), || {
                    run_with::<SimplexCertificateMock>(input.clone(), PLANTED_STEPS)
                })
            };
            let _ = log::take();
            let first = episode();
            let first_log = log::take();
            let second = episode();
            assert_eq!(first, second, "{plan}: a replay must reach the same state");
            assert_eq!(
                first_log,
                log::take(),
                "{plan}: a replay must take the same decisions"
            );
        }
    }

    /// Full deterministic episodes across several seeds, then a byte-exact
    /// replay check (chaos has no cross-input state). One test, not two: the
    /// decision log is process-global, so concurrent test threads would
    /// interleave their trails.
    #[test]
    #[ignore]
    fn episodes_complete_and_replay_exactly() {
        let _episode = crate::chaos::episode_held();
        for seed in [7u64, 21, 42] {
            run_with::<SimplexCertificateMock>(chaos_input(seed), TEST_STEPS);
            let _ = log::take();
        }
        run_with::<SimplexCertificateMock>(chaos_input(11), TEST_STEPS);
        let first = log::take();
        assert!(!first.is_empty(), "an episode must record its decisions");
        run_with::<SimplexCertificateMock>(chaos_input(11), TEST_STEPS);
        let second = log::take();
        assert_eq!(
            first, second,
            "replaying identical bytes must reproduce the schedule"
        );
    }

    /// With suspended syncs and single-node tears (the modes of the fuzz
    /// entry), the durability reads of one episode must not depend on earlier
    /// episodes in the process: the same inputs give the same auditor state as
    /// a standalone run and as a second pass.
    #[test]
    #[ignore]
    fn auditor_state_replays_with_sync_suspension() {
        let _episode = crate::chaos::episode_held();
        let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
        let _tear = single_node_tear::scope();
        let input = |seed| {
            let mut input = chaos_input(seed);
            input.required_containers = 30;
            input
        };
        let alone = run_with::<SimplexCertificateMock>(input(11), 30);
        let first: Vec<_> = [7u64, 21, 42, 11]
            .into_iter()
            .map(|seed| run_with::<SimplexCertificateMock>(input(seed), 30))
            .collect();
        let second: Vec<_> = [7u64, 21, 42, 11]
            .into_iter()
            .map(|seed| run_with::<SimplexCertificateMock>(input(seed), 30))
            .collect();
        assert_eq!(
            first, second,
            "a second pass must replay every auditor state"
        );
        assert_eq!(
            first[3], alone,
            "earlier episodes must not change a later episode's auditor state"
        );
        let _ = log::take();
    }

    /// The certificate-mock backend runs the full oracle (shared invariant
    /// suite, finalized-payload uniqueness, all lifecycle/network coverage);
    /// a full episode must complete.
    #[cfg(feature = "mocks")]
    #[test]
    #[ignore]
    fn cert_mock_episode_completes() {
        let _episode = crate::chaos::episode_held();
        for seed in [3u64, 19, 55] {
            run_with::<SimplexCertificateMock>(chaos_input(seed), TEST_STEPS);
            let _ = log::take();
        }
    }

    /// The storage plan of mode `mode` failing `ops` at 100 % on validator
    /// `victim` from step `step` on.
    pub(in crate::chaos) fn storage_plan(
        mode: StorageIoMode,
        ops: Ops,
        victim: usize,
        step: usize,
    ) -> StorageIoPlan {
        StorageIoPlan {
            mode,
            ops,
            rate: 100,
            victim_select: u8::try_from(victim).unwrap(),
            trigger_step: u8::try_from(step.min(7)).unwrap(),
            bit: 3,
        }
    }

    /// The input of the storage episodes: seed 7 at [`PLANTED_STEPS`], with
    /// the default storage sizes, so a voter journal section holds sixteen
    /// views and its blob grows past one page.
    fn storage_input() -> FuzzInput {
        let mut input = chaos_input(7);
        input.required_containers = PLANTED_STEPS as u64;
        input.sizes_enable = false;
        input
    }

    /// The auditor state and the decision log of the episode of `input`,
    /// run as the fuzz entry runs it.
    fn storage_episode(input: &FuzzInput) -> (String, Vec<String>) {
        let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
        let _tear = single_node_tear::scope();
        let _ = log::take();
        let state = run_with::<SimplexCertificateMock>(input.clone(), PLANTED_STEPS);
        (state, log::take())
    }

    /// The message the episode of `input` fails with while `plant` is
    /// planted.
    fn planted_storage_failure(input: &FuzzInput, plant: seams::Plant) -> String {
        let _planted = seams::plant(plant);
        let payload =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| storage_episode(input)))
                .expect_err("the planted episode must fail");
        let _ = log::take();
        payload
            .downcast_ref::<String>()
            .cloned()
            .expect("a check fails with a formatted message")
    }

    /// The `(step, action, validator)` of every Kill, Start and Reload the
    /// drawn steps of an unfaulted episode enacted, from its decision log.
    pub(in crate::chaos) fn lifecycle(log: &[String]) -> Vec<(usize, &'static str, usize)> {
        let mut actions = Vec::new();
        for line in log {
            let Some(rest) = line.strip_prefix("step=") else {
                continue;
            };
            let (step, rest) = rest.split_once(' ').unwrap();
            let rest = rest.strip_prefix("action=").unwrap();
            for name in ["Kill", "Start", "Reload"] {
                if let Some(node) = rest.strip_prefix(name).and_then(|r| r.strip_prefix('(')) {
                    let node = node.split_once(')').unwrap().0;
                    actions.push((step.parse().unwrap(), name, node.parse().unwrap()));
                }
            }
        }
        actions
    }

    /// The first `(step, validator)` of a lifecycle action of the unfaulted
    /// storage episode that `names` accepts.
    fn first_action(log: &[String], names: &[&str]) -> (usize, usize) {
        lifecycle(log)
            .into_iter()
            .find(|(_, name, _)| names.contains(name))
            .map(|(step, _, node)| (step, node))
            .expect("the unfaulted episode crashes and restarts a validator")
    }

    /// The lines of `log` that start with `prefix`.
    pub(in crate::chaos) fn lines<'a>(log: &'a [String], prefix: &str) -> Vec<&'a String> {
        log.iter().filter(|line| line.starts_with(prefix)).collect()
    }

    /// Runs the faulted episode of `input` twice: it passes every check and
    /// replays exactly. Returns its decision log.
    fn passes_and_replays(input: &FuzzInput) -> Vec<String> {
        let (first, first_log) = storage_episode(input);
        let (second, second_log) = storage_episode(input);
        let plan = input.storage_io;
        assert_eq!(first, second, "{plan}: a replay must reach the same state");
        assert_eq!(
            first_log, second_log,
            "{plan}: a replay must take the same decisions"
        );
        first_log
    }

    /// The input of the fault profile episodes: [`storage_input`] under
    /// `profile` with salt `salt`.
    fn profile_input(profile: fault_profile::Profile, salt: u8) -> FuzzInput {
        let mut input = storage_input();
        input.fault_profile = fault_profile::FaultProfilePlan {
            profile,
            seed_salt: salt,
        };
        input
    }

    /// Episodes under a torn crash profile with a gray failure, with and
    /// without clogs, and under a rollback with a gray failure, pass every
    /// check, the terminal liveness gate included, and replay exactly.
    #[test]
    fn profile_episodes_complete_and_replay_exactly() {
        use fault_profile::Profile;
        let _episode = crate::chaos::episode_held();
        for profile in [
            Profile::TornCrashAndGray,
            Profile::TornCrashGrayClog,
            Profile::RollbackAndGray,
        ] {
            passes_and_replays(&profile_input(profile, 1));
        }
    }

    /// Episodes under the persistent profile, which checks safety only, and
    /// under a gray failure with a cut, which the episode's static partition
    /// applies, pass every check and replay exactly.
    #[test]
    fn persistent_and_cut_profile_episodes_complete_and_replay_exactly() {
        use fault_profile::Profile;
        let _episode = crate::chaos::episode_held();
        let persistent = profile_input(Profile::PersistentGrayAndClog, 1);
        assert!(!checks_liveness(&persistent));
        passes_and_replays(&persistent);
        passes_and_replays(&profile_input(Profile::GrayAndCut, 1));
    }

    /// The control of the terminal liveness gate of a profile episode: the
    /// temporary profiles keep it, the persistent one turns it off.
    #[test]
    fn only_temporary_profiles_keep_the_terminal_liveness_gate() {
        use fault_profile::Profile;
        assert!(checks_liveness(&storage_input()));
        for profile in [
            Profile::GrayAndClog,
            Profile::TornCrashAndGray,
            Profile::RollbackAndGray,
        ] {
            assert!(checks_liveness(&profile_input(profile, 1)), "{profile:?}");
        }
        assert!(!checks_liveness(&profile_input(
            Profile::PersistentGrayAndClog,
            1
        )));
    }

    /// Episodes under a torn crash profile with a gray failure and under a
    /// rollback with a gray failure compose with a temporary channel cut and
    /// with liveness-safe heterogeneous settings: they pass every check, the
    /// terminal liveness gate included, and replay exactly.
    #[test]
    fn profile_episodes_compose_with_channel_cuts_and_hetero_settings() {
        use commonware_consensus_fuzz_core::{
            channel_cut::{ChannelCutMode, ChannelMask, Direction, Scope},
            hetero::{HeteroMode, Pattern, TIMERS},
        };
        use fault_profile::Profile;
        let _episode = crate::chaos::episode_held();
        let cut = ChannelCutPlan {
            mode: ChannelCutMode::Temporary,
            channels: ChannelMask::RESOLVER,
            direction: Direction::Bidirectional,
            scope: Scope::All,
            peer_select: 0,
        };
        let hetero = HeteroPlan::new(HeteroMode::LivenessSafe, TIMERS, Pattern::SplitHalf, 0);
        for profile in [Profile::TornCrashAndGray, Profile::RollbackAndGray] {
            let mut with_cut = profile_input(profile, 1);
            with_cut.channel_cut = cut;
            assert!(checks_liveness(&with_cut), "{profile:?}");
            passes_and_replays(&with_cut);
            let mut with_hetero = profile_input(profile, 1);
            with_hetero.hetero = hetero;
            assert!(checks_liveness(&with_hetero), "{profile:?}");
            passes_and_replays(&with_hetero);
        }
    }

    /// A rollback episode whose heterogeneous settings give some honest engine
    /// a lookahead above the run's own, at term length three, passes every
    /// check and replays exactly: the rollback stage and the checks after it
    /// allow the largest honest lookahead.
    #[test]
    fn a_rollback_profile_allows_the_largest_honest_lookahead() {
        use commonware_consensus_fuzz_core::hetero::{HeteroMode, LOOKAHEAD, Pattern};
        use fault_profile::Profile;
        let _episode = crate::chaos::episode_held();
        let term_length = TermLength::new(commonware_utils::NZU32!(3));
        for profile in [Profile::RollbackAndGray, Profile::RollbackAndSlow] {
            let mut input = profile_input(profile, 1);
            input.term_length = term_length;
            input.hetero =
                HeteroPlan::new(HeteroMode::LivenessSafe, LOOKAHEAD, Pattern::SplitHalf, 0);
            assert!(
                input.max_honest_optimistic_views(term_length) > input.optimistic_views,
                "{profile:?}"
            );
            passes_and_replays(&input);
        }
    }

    /// A rollback with slow links composes with a storage flip armed on
    /// validator 1 from the first step, which flips at that validator's first
    /// crash if the schedule crashes it: the episode passes every check and
    /// replays exactly.
    #[test]
    fn a_rollback_profile_composes_with_a_storage_flip() {
        let _episode = crate::chaos::episode_held();
        let mut input = profile_input(fault_profile::Profile::RollbackAndSlow, 1);
        input.storage_io = storage_plan(StorageIoMode::Bitflip, Ops::NONE, 1, 1);
        passes_and_replays(&input);
    }

    /// An I/O error of each operation the live voter journal performs stops
    /// only the victim, on a panic in the poll that received it, and the
    /// episode, which restarts the victim on its durable storage, passes every
    /// check, the terminal liveness gate of all four validators included. From
    /// the first step on, which the engines' first poll follows, a scan fails
    /// when validator 1 opens its journal at its first start, an open when an
    /// append starts a section, a remove when the journal prunes, and a write
    /// or a sync when it syncs (a synced write is a sync too); a read fails in
    /// the journal's recovery when the restart the schedule gives the victim
    /// opens it. The journal resizes a blob only when its recovery truncates a
    /// torn tail, which these episodes do not reach, so resize has the
    /// wrapper's test only.
    #[test]
    fn an_io_error_of_each_journal_operation_stops_only_the_victim() {
        let _episode = crate::chaos::episode_held();
        let (_, unfaulted) = storage_episode(&storage_input());
        let (restart, restarted) = first_action(&unfaulted, &["Start", "Reload"]);
        let cases = [
            (Ops::OPEN, 1, 1),
            (Ops::SCAN, 1, 1),
            (Ops::REMOVE, 1, 1),
            (Ops::WRITE, 1, 1),
            (Ops::SYNC, 1, 1),
            (Ops::READ, restarted, restart),
        ];
        for (ops, victim, step) in cases {
            let mut input = storage_input();
            input.storage_io = storage_plan(StorageIoMode::IoError, ops, victim, step);
            let log = passes_and_replays(&input);
            let stops = lines(&log, "storage_io stop ");
            assert_eq!(stops.len(), 1, "{}: {log:?}", input.storage_io);
            assert!(
                stops[0].starts_with(&format!(
                    "storage_io stop node={victim} ops={ops} injected="
                )),
                "{}: {stops:?}",
                input.storage_io
            );
            assert!(!stops[0].ends_with("accepted=0"), "{stops:?}");
        }
    }

    /// The control of the stop check of an I/O error plan: write failures the
    /// storage swallows leave the victim running, and the episode fails.
    #[test]
    fn a_swallowed_live_failure_fails_the_episode() {
        let _episode = crate::chaos::episode_held();
        let mut input = storage_input();
        input.storage_io = storage_plan(StorageIoMode::IoError, Ops::WRITE, 1, 1);
        let message = planted_storage_failure(&input, seams::Plant::SwallowLiveFailure);
        assert!(
            message.starts_with(super::super::storage::LIVE_FAILURE_SWALLOWED),
            "{message}"
        );
    }

    /// The control of the one-shot plan: under a plan of reads, writes and
    /// syncs, the first failure the storage swallows is the only one
    /// injected, so the victim keeps running and the episode fails; a second
    /// failure would stop the victim and excuse the first. Without the plant,
    /// the episode passes.
    #[test]
    fn a_first_failure_swallowed_under_a_multi_operation_plan_fails_the_episode() {
        let _episode = crate::chaos::episode_held();
        let mut input = storage_input();
        input.storage_io = storage_plan(
            StorageIoMode::IoError,
            Ops::READ.union(Ops::WRITE).union(Ops::SYNC),
            1,
            1,
        );
        storage_episode(&input);
        let message = planted_storage_failure(&input, seams::Plant::SwallowFirstFailure);
        assert!(
            message.starts_with(super::super::storage::LIVE_FAILURE_SWALLOWED),
            "{message}"
        );
    }

    /// The control of the stop check before a crash: write failures
    /// swallowed just before the victim's Kill or Reload leave its engine
    /// running, and the episode fails instead of the crash clearing them.
    /// Without the plant, each episode passes.
    #[test]
    fn a_failure_swallowed_before_a_crash_fails_the_episode() {
        let _episode = crate::chaos::episode_held();
        let (_, unfaulted) = storage_episode(&storage_input());
        for action in ["Kill", "Reload"] {
            let (step, victim) = first_action(&unfaulted, &[action]);
            let mut input = storage_input();
            input.storage_io = storage_plan(StorageIoMode::IoError, Ops::WRITE, victim, step);
            storage_episode(&input);
            let message = planted_storage_failure(&input, seams::Plant::SwallowBeforeCrash);
            assert!(
                message.starts_with(super::super::storage::LIVE_FAILURE_SWALLOWED),
                "{action}: {message}"
            );
        }
    }

    /// The control of the excuse of a victim's return: an engine that
    /// returns after injected read failures without a storage panic fails the
    /// episode.
    #[test]
    fn an_engine_return_after_a_swallowed_failure_fails_a_storage_episode() {
        let _episode = crate::chaos::episode_held();
        let (_, unfaulted) = storage_episode(&storage_input());
        let (restart, restarted) = first_action(&unfaulted, &["Start", "Reload"]);
        let mut input = storage_input();
        input.storage_io = storage_plan(StorageIoMode::IoError, Ops::READ, restarted, restart);
        let message = planted_storage_failure(&input, seams::Plant::ReturnAfterSwallowedFailure);
        assert!(
            message.starts_with(crate::invariants::ENGINE_RETURNED),
            "{message}"
        );
    }

    /// A restart plan fails the opens, reads and scans of the victim's first
    /// restart from its trigger step on; the victim stops within the restart
    /// window, restarts without faults, and the episode passes every check.
    #[test]
    fn a_restart_failure_stops_the_victim_and_a_clean_restart_recovers() {
        let _episode = crate::chaos::episode_held();
        let (_, unfaulted) = storage_episode(&storage_input());
        let (step, victim) = first_action(&unfaulted, &["Start", "Reload"]);
        let mut input = storage_input();
        input.storage_io = storage_plan(StorageIoMode::IoErrorOnRestart, RESTART_OPS, victim, step);
        let log = passes_and_replays(&input);
        let restarts = lines(&log, "storage_io restart ");
        assert_eq!(restarts.len(), 1, "{log:?}");
        assert!(
            restarts[0].starts_with(&format!("storage_io restart node={victim} ops="))
                && restarts[0].ends_with(" returned=true")
                && !restarts[0].contains("injected=0 "),
            "{restarts:?}"
        );
        let stops = lines(&log, "storage_io stop ");
        assert!(
            stops.len() == 1 && !stops[0].ends_with("accepted=0"),
            "{stops:?}"
        );
        let readbacks = lines(&log, "storage_io readback ");
        assert!(
            readbacks.len() == 1
                && readbacks[0].starts_with(&format!("storage_io readback node={victim} held="))
                && !readbacks[0].contains("held=0 "),
            "{readbacks:?}"
        );
    }

    /// The input of [`a_restart_failure_stops_the_victim_and_a_clean_restart_recovers`]:
    /// a restart plan at the first Start or Reload of the unfaulted episode,
    /// and its victim.
    fn restart_input() -> (FuzzInput, usize) {
        let (_, unfaulted) = storage_episode(&storage_input());
        let (step, victim) = first_action(&unfaulted, &["Start", "Reload"]);
        let mut input = storage_input();
        input.storage_io = storage_plan(StorageIoMode::IoErrorOnRestart, RESTART_OPS, victim, step);
        (input, victim)
    }

    /// Runs the episode of `input` twice with `plant` planted in each: it
    /// passes every check and replays exactly. Returns its decision log.
    fn planted_passes_and_replays(input: &FuzzInput, plant: seams::Plant) -> Vec<String> {
        let run = || {
            let _planted = seams::plant(plant);
            storage_episode(input)
        };
        let (first, first_log) = run();
        let (second, second_log) = run();
        assert_eq!(first, second, "a replay must reach the same state");
        assert_eq!(
            first_log, second_log,
            "a replay must take the same decisions"
        );
        first_log
    }

    /// A faulty incarnation that meets no failure runs until the end of the
    /// restart window, is crashed, read back and restarted without faults,
    /// and the episode passes every check.
    #[test]
    fn a_faulty_incarnation_without_a_failure_is_crashed_and_read_back() {
        let _episode = crate::chaos::episode_held();
        let (input, victim) = restart_input();
        let log = planted_passes_and_replays(&input, seams::Plant::NoRestartFailure);
        let restarts = lines(&log, "storage_io restart ");
        assert!(
            restarts.len() == 1
                && restarts[0].contains(" injected=0 ")
                && restarts[0].ends_with(" returned=false"),
            "{restarts:?}"
        );
        let readbacks = lines(&log, "storage_io readback ");
        assert!(
            readbacks.len() == 1
                && readbacks[0].starts_with(&format!("storage_io readback node={victim} held=")),
            "{readbacks:?}"
        );
    }

    /// A read-back that fails after the faulty incarnation's crash leaves
    /// the victim down, and the other three validators pass every check and
    /// the terminal liveness gate.
    #[test]
    fn a_failed_readback_leaves_the_victim_down_and_the_survivors_live() {
        let _episode = crate::chaos::episode_held();
        let (input, victim) = restart_input();
        let log = planted_passes_and_replays(&input, seams::Plant::ReadbackFails);
        let readbacks = lines(&log, "storage_io readback ");
        assert_eq!(
            readbacks,
            [&format!(
                "storage_io readback node={victim} failed: a planted read failure"
            )],
            "{log:?}"
        );
    }

    /// The control of the read-back check: a record of the ground truth
    /// that returns changed fails the episode.
    #[test]
    fn a_readback_that_changes_a_held_record_fails_the_episode() {
        let _episode = crate::chaos::episode_held();
        let (input, _) = restart_input();
        let message = planted_storage_failure(&input, seams::Plant::ReadbackChangesRecord);
        assert!(
            message.starts_with(super::super::storage::READBACK_DIVERGED),
            "{message}"
        );
    }

    /// The control of the read-back check on storage: a voter journal whose
    /// blobs are all removed after the faulty incarnation's crash reads back
    /// as empty, and the episode fails.
    #[test]
    fn a_readback_of_a_removed_journal_fails_the_episode() {
        let _episode = crate::chaos::episode_held();
        let (input, _) = restart_input();
        let message = planted_storage_failure(&input, seams::Plant::ReadbackLosesJournal);
        assert!(
            message.starts_with(super::super::storage::READBACK_DIVERGED),
            "{message}"
        );
    }

    /// The control of the panic filter in the faulty incarnation: a task of
    /// the victim that panics on an assertion unrelated to storage inside
    /// the restart window fails the episode.
    #[test]
    fn an_unrelated_victim_panic_in_the_faulty_window_fails_the_episode() {
        let _episode = crate::chaos::episode_held();
        let (input, _) = restart_input();
        let message = planted_storage_failure(&input, seams::Plant::UnrelatedInFaultyWindow);
        assert!(
            message.starts_with(super::super::storage::STRAY_PANIC)
                && message.contains(super::super::storage::UNRELATED_ASSERTION),
            "{message}"
        );
    }

    /// The control of the restart check: a failure the storage swallows
    /// leaves the victim running, and the episode fails.
    #[test]
    fn a_swallowed_restart_failure_fails_the_episode() {
        let _episode = crate::chaos::episode_held();
        let (_, unfaulted) = storage_episode(&storage_input());
        let (step, victim) = first_action(&unfaulted, &["Start", "Reload"]);
        let mut input = storage_input();
        input.storage_io = storage_plan(StorageIoMode::IoErrorOnRestart, RESTART_OPS, victim, step);
        let message = planted_storage_failure(&input, seams::Plant::SwallowRestartFailure);
        assert!(
            message.starts_with(super::super::storage::RESTART_FAILURE_SWALLOWED),
            "{message}"
        );
    }

    /// A bit flip in a non-final page of one of the victim's closed journal
    /// blobs, at its last crash of the unfaulted episode: the journal replays
    /// only what its recovery may return, the victim stays down, and the other
    /// three validators pass every check and the terminal liveness gate.
    #[test]
    fn a_flipped_closed_blob_replays_no_new_record_and_the_survivors_live() {
        let _episode = crate::chaos::episode_held();
        let (_, unfaulted) = storage_episode(&storage_input());
        let (step, _, victim) = lifecycle(&unfaulted)
            .into_iter()
            .rfind(|(_, name, _)| *name != "Start")
            .expect("the unfaulted episode crashes a validator");
        let mut input = storage_input();
        input.storage_io = storage_plan(StorageIoMode::Bitflip, Ops::NONE, victim, step);
        let log = passes_and_replays(&input);
        let flips = lines(&log, "storage_io flip ");
        assert_eq!(flips.len(), 1, "{log:?}");
        assert!(
            flips[0].starts_with(&format!("storage_io flip node={victim} blob=")),
            "{flips:?}"
        );
    }

    /// The control of the flip check: when the read before the flip counts
    /// as empty, every record replayed after it is new, and the episode
    /// fails.
    #[test]
    fn a_new_record_after_a_flip_fails_the_episode() {
        let _episode = crate::chaos::episode_held();
        let (_, unfaulted) = storage_episode(&storage_input());
        let (step, _, victim) = lifecycle(&unfaulted)
            .into_iter()
            .rfind(|(_, name, _)| *name != "Start")
            .expect("the unfaulted episode crashes a validator");
        let mut input = storage_input();
        input.storage_io = storage_plan(StorageIoMode::Bitflip, Ops::NONE, victim, step);
        let message = planted_storage_failure(&input, seams::Plant::FlipAddsRecord);
        assert!(
            message.starts_with(super::super::storage::FLIP_DIVERGED),
            "{message}"
        );
    }

    /// The control of the flip check on the sections the flip did not
    /// change: when the read before the flip holds a record of such a section
    /// that the replay after it lacks, the episode fails.
    #[test]
    fn a_lost_record_of_an_unflipped_section_fails_the_episode() {
        let _episode = crate::chaos::episode_held();
        let (_, unfaulted) = storage_episode(&storage_input());
        let (step, _, victim) = lifecycle(&unfaulted)
            .into_iter()
            .rfind(|(_, name, _)| *name != "Start")
            .expect("the unfaulted episode crashes a validator");
        let mut input = storage_input();
        input.storage_io = storage_plan(StorageIoMode::Bitflip, Ops::NONE, victim, step);
        let message = planted_storage_failure(&input, seams::Plant::FlipLosesUnflippedRecord);
        assert!(
            message.starts_with(super::super::storage::FLIP_DIVERGED),
            "{message}"
        );
    }

    /// The controls of the engine check of an armed plan: an engine that
    /// returns on its own before a crash fails the episode, whether it is not
    /// the victim's or the victim's with no failure injected.
    #[test]
    fn an_engine_return_without_an_injected_failure_fails_a_storage_episode() {
        let _episode = crate::chaos::episode_held();
        let (_, unfaulted) = storage_episode(&storage_input());
        let (step, crashed) = first_action(&unfaulted, &["Kill", "Reload"]);
        for (victim, trigger) in [((crashed + 1) % 4, 1), (crashed, step + 1)] {
            let mut input = storage_input();
            input.storage_io = storage_plan(StorageIoMode::IoError, Ops::RESIZE, victim, trigger);
            let message = planted_storage_failure(&input, seams::Plant::ReturnBeforeAbort);
            assert!(
                message.starts_with(crate::invariants::ENGINE_RETURNED),
                "{}: {message}",
                input.storage_io
            );
        }
    }

    /// The control of the panic check of an armed plan: a panic of a task
    /// that is not the victim's fails the episode.
    #[test]
    fn a_stray_panic_fails_a_storage_episode() {
        let _episode = crate::chaos::episode_held();
        let mut input = storage_input();
        input.storage_io = storage_plan(StorageIoMode::IoError, Ops::RESIZE, 0, 7);
        let message = planted_storage_failure(&input, seams::Plant::StrayPanic);
        assert!(
            message.starts_with(super::super::storage::STRAY_PANIC)
                && message.contains("a planted panic outside the victim"),
            "{message}"
        );
    }

    /// The control of the panic check of an engine return: when a stray
    /// panic and the victim's engine return meet at its crash, with no
    /// failure injected, the episode reports the panic, not the return.
    #[test]
    fn a_stray_panic_with_an_engine_return_is_reported_as_the_panic() {
        let _episode = crate::chaos::episode_held();
        let (_, unfaulted) = storage_episode(&storage_input());
        let (step, crashed) = first_action(&unfaulted, &["Kill", "Reload"]);
        let mut input = storage_input();
        input.storage_io = storage_plan(StorageIoMode::IoError, Ops::RESIZE, crashed, step + 1);
        let message = planted_storage_failure(&input, seams::Plant::StrayPanicBeforeAbort);
        assert!(
            message.starts_with(super::super::storage::STRAY_PANIC)
                && message.contains("a planted panic before the crash"),
            "{message}"
        );
    }

    /// The control of the panic check after the last step boundary: a panic
    /// of a task that is not the victim's in the settle window after the
    /// terminal liveness gate fails the episode, which passes without it.
    #[test]
    fn a_stray_panic_after_the_last_step_fails_a_storage_episode() {
        let _episode = crate::chaos::episode_held();
        let mut input = storage_input();
        input.storage_io = storage_plan(StorageIoMode::IoError, Ops::RESIZE, 0, 7);
        storage_episode(&input);
        let message = planted_storage_failure(&input, seams::Plant::StrayPanicAtFinish);
        assert!(
            message.starts_with(super::super::storage::STRAY_PANIC)
                && message.contains("a planted panic in the settle window"),
            "{message}"
        );
    }
}
