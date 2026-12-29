//! The Mallory episode loop and its fault schedule.
//!
//! Each episode (from the Algorithm 1) first picks one adversary ENVIRONMENT
//! for the faultable identity ([`BYZANTINE_IDX`]): honest, or one of Byzantine profiles
//! ([`adversary::AdversaryRole`]). It then drives a reactive observe-orient-decide-act
//! loop: each step observes the honest happens-before fingerprint (the Q-state,
//! keyed by the environment) and a protocol-state descriptor, selects a
//! [`fault`] under a legal mask, and enacts its [`fault::FaultPlan`]. The fault
//! is a network (isolation, partition), packet (delay/loss/corrupt/duplicate/reorder),
//! or lifecycle (crash-stop, durable restart, amnesia restart) fault. It then waits
//! for the first new honest finalization or a per-fault timeout, heals the fault,
//! and (for the input chooser) applies a temporal-difference update rewarding novel
//! state / happens-before fingerprints. The episode stops once it has observed
//! `required_containers` distinct finalizations, or on the step cap. A crash-stop is
//! permanent but not terminal: the loop continues over the surviving quorum.
//!
//! Reporter membership and the episode-end oracle follow the environment. Under
//! `Honest` all four validators are honest [`ManagedValidator`]s. Under a
//! Byzantine role, `BYZANTINE_IDX` is an unmanaged adversary excluded from the honest set
//! ([`invariants::check_recorded_vote_invariants_with_byzantine`]). A crash-stopped node
//! is dropped from liveness but kept in safety via its retained reporter; an
//! amnesiac node (durable restart with fresh storage) is treated as Byzantine.
//!
//! Both [`Chooser`]s share ALL of the wiring, setup, catalog, parameter
//! sampling, the reactive step boundary, the container budget, healing, state and
//! reward extraction, and the episode-end oracle. Only selection differs:
//! [`Chooser::Input`] reads the role and every step's fault from the input's
//! schedule prefix ([`schedule`]), so a replayed input reproduces its episode
//! exactly, and learns (the campaign Q-policy and role bandit it feeds steer only
//! the custom [`mutator`]); [`Chooser::Random`] samples uniformly from the runtime
//! RNG and never touches the campaign, so it neither learns nor pollutes the
//! shared novelty registries, the controlled baseline.

use super::{
    adversary, fault, lifecycle, log, multiplexer, mutator, network, policy, schedule, state,
};
use crate::{
    SniffChannel, SniffingReceiver, chaos::runner::check_durable_restart, happens_before,
    invariants, sniff_sink,
};
use commonware_consensus::{
    IndexSubscription as ViewReceiver, Monitor as _,
    simplex::mocks::relay,
    types::{Epoch, View},
};
use commonware_consensus_fuzz_core::{
    BYZANTINE_IDX, CertCfgOf, CertifyChoice, ManagedValidator, N4F0C4, PublicKeyOf,
    ValidatorLifecycle, build_validator_with_reporter, clog,
    knobs::reject_override,
    progress,
    run_digest::RecordedRunner as _,
    simplex::Simplex,
    simplex_audit::{ActivityRecorder, summaries},
    yielding_sync,
};
use commonware_cryptography::{
    certificate::Verifier as CertificateScheme, sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_p2p::{Receiver as _, simulated::Oracle};
#[cfg(test)]
use commonware_runtime::Runner;
use commonware_runtime::{Clock, Spawner, Supervisor, deterministic};
use commonware_utils::{
    FuzzRng,
    channel::{mpsc, oneshot},
};
use futures::future::{join_all, select_all};
use rand::{Rng, RngExt as _};
use std::{
    collections::HashSet,
    fmt::Write as _,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tracing::{Dispatch, dispatcher};

/// Base episode step count and the container-mode step floor: container mode allows
/// `max(MALLORY_EPISODE_STEPS, required_containers)` steps so it can attempt the
/// requested finalization budget.
const MALLORY_EPISODE_STEPS: usize = 12;
const _: () = assert!(
    MALLORY_EPISODE_STEPS <= schedule::SCHEDULE_STEPS,
    "the schedule prefix must cover every step of the base episode"
);
/// Per-fault reactive boundary timeout: a step ends on the first honest finalization
/// past its baseline, or, if the fault suppressed progress, after this
/// deterministic timeout. Just when Mallory reacts, not a whole observation span.
const MALLORY_STEP_TIMEOUT: Duration = Duration::from_secs(5);
/// Mallory's bounded all-live-node recovery wait after its final heal.
const MALLORY_LIVENESS_WINDOW: Duration = Duration::from_secs(360);
/// Brief deterministic settle run after a packet fault heals: the quiescence
/// barrier flushes the pump, then this lets the engine consume the just-flushed
/// packets so the next-state fingerprint reflects THIS step's fault rather than
/// bleeding into the next step. Fixed (no RNG) so a same-seed replay is identical.
const MALLORY_SETTLE: Duration = Duration::from_millis(500);

/// When the runtime of an episode of at most `steps` steps times out:
/// [`progress::DEADLINE_MARGIN`] after the longest a passing episode takes.
/// A step takes at most its window, measured from the fault's start, plus a
/// restart's downtime, the in-flight packet delay a heal-time flush finishes
/// and the settle after it; the liveness window follows the last step. A run
/// still going then is stuck, and a missed window fails first with its own
/// message.
fn runtime_deadline(steps: usize) -> Duration {
    let step = MALLORY_STEP_TIMEOUT
        + lifecycle::MALLORY_RESTART_DOWNTIME
        + Duration::from_millis(fault::PACKET_DELAY_MS_MAX)
        + MALLORY_SETTLE;
    step.saturating_mul(u32::try_from(steps).unwrap_or(u32::MAX))
        .saturating_add(MALLORY_LIVENESS_WINDOW + progress::DEADLINE_MARGIN)
}

/// Env-tag bit folded into the Q-state / novelty fingerprints once i has become
/// amnesiac (Running but empty-storage, so Byzantine). A distinct nonzero constant,
/// well-separated from every [`adversary::AdversaryRole::tag`], so post-amnesia states
/// key distinct Q-rows and novelty slots from the pre-amnesia Honest states they would
/// otherwise alias despite a different legality and fault model.
const AMNESIA_TAG: u64 = 0xa3f1_9c2d_7b64_e850;

/// Env-tag bit folded in once `BYZANTINE_IDX` is permanently crash-stopped: the episode
/// continues over the surviving quorum, but under a DIFFERENT legality (lifecycle /
/// isolate-node-0 masked) and fault model (a bare quorum of three, no faultable
/// identity left), so it must key distinct Q-rows / novelty slots from both the
/// pre-crash Honest and the amnesiac environments.
const CRASHED_TAG: u64 = 0x5c8b_2e71_d4a0_936f;

/// The honest reporter type the runner clones for state extraction and liveness.
type MalloryReporter<P> = ActivityRecorder<
    deterministic::Context,
    <P as Simplex>::Scheme,
    <P as Simplex>::Elector,
    Sha256Digest,
>;

/// A managed honest validator with its recorder.
type MalloryValidator<P> = ManagedValidator<P, MalloryReporter<P>>;

/// Whether a step's sampled fault actually perturbed the run. Logging / observability
/// ONLY (the decision log's `applied` field); it never gates learning, a `NoEffect`
/// fault still receives its TD credit, which is the correct RL treatment of a no-op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Enactment {
    /// The fault perturbed the run: a lifecycle or topology fault (which always take
    /// effect), or a packet fault the pump actually matched a packet on.
    Applied,
    /// The fault installed but changed nothing: [`fault::Fault::NoFault`], or a
    /// packet fault whose pump matched no packet this window.
    NoEffect,
}

/// The per-step environment tag folded into the Q-state and novelty fingerprints:
/// the episode [`adversary::AdversaryRole`] tag XOR [`AMNESIA_TAG`] once `BYZANTINE_IDX` is
/// amnesiac XOR [`CRASHED_TAG`] once `BYZANTINE_IDX` is permanently crash-stopped (the two
/// lifecycle states are mutually exclusive). Under the Honest role with neither this
/// is `0` (an identity mix, so the warm campaign's honest rows are unchanged).
fn env_tag(role: adversary::AdversaryRole, node0_amnesiac: bool, node0_crashed: bool) -> u64 {
    role.tag()
        ^ if node0_amnesiac { AMNESIA_TAG } else { 0 }
        ^ if node0_crashed { CRASHED_TAG } else { 0 }
}

/// Coarse remaining-container horizon tag folded into the Q-STATE ONLY (never the
/// novelty fingerprints), so transitions with a materially different remaining budget
/// key distinct Q-rows without an identical protocol state being scored novel merely
/// because the horizon changed. `remaining_bucket` is a small clamped index.
fn horizon_tag(remaining_bucket: u64) -> u64 {
    0xfdb9_7531_eca8_6420u64.wrapping_add(remaining_bucket.wrapping_mul(0x9e37_79b9_7f4a_7c15))
}

/// Number of coarse remaining-budget buckets fed to [`horizon_tag`].
const HORIZON_BUCKETS: u64 = 4;

/// The coarse remaining-container bucket in `0..HORIZON_BUCKETS`: the finalizations
/// still owed toward `required_containers`, clamped.
fn remaining_bucket(finalization_budget: usize, observed: usize) -> u64 {
    (finalization_budget.saturating_sub(observed) as u64).min(HORIZON_BUCKETS - 1)
}

/// Node-attributed finalization frontier read STRAIGHT from each initially-honest
/// reporter's own subscription monitor (subscribed ONCE at setup because
/// [`Reporter::subscribe`](commonware_consensus::Monitor::subscribe) never prunes its
/// senders). The runner OWNS the monitors and drains them synchronously, so the cut
/// is authoritative, there is no intermediate forwarder task whose async copy could
/// let a pre-cut finalization arrive after the next fault is enacted. `latest[node]`
/// is the highest finalized view drained from `node` (0 for never-honest indices).
pub(crate) struct FinalizationClock {
    pub(crate) latest: Vec<u64>,
    pub(crate) monitors: Vec<(usize, ViewReceiver<View>)>,
}

impl FinalizationClock {
    /// Fold every event already queued in every SOURCE monitor into `latest`, without
    /// blocking. This is the authoritative synchronous frontier snapshot.
    pub(crate) fn drain(&mut self) {
        for (node, monitor) in &mut self.monitors {
            while let Ok(view) = monitor.try_recv() {
                self.latest[*node] = self.latest[*node].max(view.get());
            }
        }
    }

    /// The step baseline: the highest finalized view across the given live-correct
    /// set. Call [`drain`](Self::drain) first. `0` if the set is empty.
    pub(crate) fn baseline(&self, live_correct: &HashSet<usize>) -> u64 {
        live_correct
            .iter()
            .map(|node| self.latest[*node])
            .max()
            .unwrap_or(0)
    }
}

/// How a reactive step ended: a genuinely new honest finalization (a live-correct
/// node reached a view past the step baseline), or the deterministic step timeout
/// (the fault suppressed progress).
#[derive(Clone, Copy, Debug)]
pub(crate) enum StepBoundary {
    Finalized { node: usize, view: u64 },
    Timeout,
}

/// Wait until any node in `live_correct` finalizes a view strictly past `baseline`,
/// or `deadline` expires. The boundary is "the first qualifying finalization the
/// runner OBSERVES when it regains control", NOT an exact global emission order.
/// Each iteration first takes an authoritative synchronous drain of every SOURCE
/// monitor (finalization priority: an already-queued crossing wins even at the
/// deadline); events from other nodes and views `<= baseline` fold into
/// `clock.latest` but do not close the step. If nothing is queued, it races the
/// monitors EVENT-DRIVEN against the deadline via [`select_all`], waking at the
/// instant a monitor emits. When several finalizations accumulate while an awaited
/// fault was being enacted (e.g. a restart's downtime), or several monitors are
/// ready at once, the choice among the ALREADY-QUEUED crossings is by monitor
/// (vector) order, not exact emission order. This is an accepted approximation: every
/// honest node finalizes the SAME views in Simplex, so the boundary VIEW (which the
/// container budget counts and the reward keys on) is still the first new view; only
/// the diagnostic `trigger_node` may name a later reporter. `live_correct` is the
/// POST-enact set, so a crashed / amnesiac node's stale events never close the step.
/// Waiting for EVERY honest node is exclusively an episode-end liveness
/// responsibility; here one live-correct node closes the step.
pub(crate) async fn wait_for_step_boundary(
    context: &mut deterministic::Context,
    clock: &mut FinalizationClock,
    live_correct: &HashSet<usize>,
    baseline: u64,
    deadline: SystemTime,
) -> StepBoundary {
    loop {
        for (node, monitor) in &mut clock.monitors {
            while let Ok(view) = monitor.try_recv() {
                let view = view.get();
                clock.latest[*node] = clock.latest[*node].max(view);
                if live_correct.contains(node) && view > baseline {
                    return StepBoundary::Finalized { node: *node, view };
                }
            }
        }
        let Ok(remaining) = deadline.duration_since(context.current()) else {
            return StepBoundary::Timeout;
        };
        if remaining.is_zero() {
            return StepBoundary::Timeout;
        }
        // Race every source monitor against the deadline. The `select_all` future
        // borrows the monitors, so the arm only extracts the woken `(node, view)` (a
        // Copy value); the fold + crossing check run AFTER the borrow ends. A closed
        // monitor (never expected mid-episode, reporter `Arc`s are held) reads as a
        // timeout rather than spinning.
        let recvs: Vec<_> = clock
            .monitors
            .iter_mut()
            .map(|(node, monitor)| {
                let node = *node;
                Box::pin(async move { (node, monitor.recv().await) })
            })
            .collect();
        let woken: (usize, u64) = select! {
            (fired, _, _) = select_all(recvs) => match fired {
                (node, Some(view)) => (node, view.get()),
                (_, None) => return StepBoundary::Timeout,
            },
            _ = context.sleep(remaining) => return StepBoundary::Timeout,
        };
        clock.latest[woken.0] = clock.latest[woken.0].max(woken.1);
        if live_correct.contains(&woken.0) && woken.1 > baseline {
            return StepBoundary::Finalized {
                node: woken.0,
                view: woken.1,
            };
        }
    }
}

/// The real node indices currently live-correct: `managed` positions with
/// `lifecycle() == Running`, mapped to node indices via `honest_indices`. Excludes a
/// crash-stopped or amnesiac `BYZANTINE_IDX` (and a byzantine-role `BYZANTINE_IDX` is never in
/// `managed`); a durably-restarted `BYZANTINE_IDX` is `Running` and included. The step
/// baseline and the reactive step boundary observe exactly this set, refreshed each
/// step so a lifecycle change is reflected immediately.
fn live_correct_nodes<P: Simplex>(
    managed: &[MalloryValidator<P>],
    honest_indices: &[usize],
) -> HashSet<usize> {
    (0..managed.len())
        .filter(|&k| matches!(managed[k].lifecycle(), ValidatorLifecycle::Running))
        .map(|k| honest_indices[k])
        .collect()
}

/// The post-heal liveness target every live correct node must reach: one view past the
/// highest pre-heal frontier `max_baseline`, proving each caught up after the last
/// fault/heal/restart, but never below the absolute `required_containers`. On overflow
/// of `max_baseline + 1` the absolute target is kept.
pub(crate) fn liveness_target(required_containers: u64, max_baseline: u64) -> u64 {
    match max_baseline.checked_add(1) {
        Some(next) => required_containers.max(next),
        None => required_containers,
    }
}

/// The decision-log effect of enacting `plan`, given whether its packet pump matched a
/// packet. Logging only (see [`Enactment`]): a lifecycle or topology fault always takes
/// effect; a packet fault takes effect iff the pump matched; [`fault::FaultPlan::None`]
/// never does. `matched` is ignored for the non-packet arms.
fn enactment_of(plan: &fault::FaultPlan, matched: bool) -> Enactment {
    match plan {
        fault::FaultPlan::None => Enactment::NoEffect,
        fault::FaultPlan::PacketDelay { .. }
        | fault::FaultPlan::PacketLoss { .. }
        | fault::FaultPlan::PacketCorrupt { .. }
        | fault::FaultPlan::PacketDuplicate { .. }
        | fault::FaultPlan::PacketReorder { .. } => {
            if matched {
                Enactment::Applied
            } else {
                Enactment::NoEffect
            }
        }
        fault::FaultPlan::IsolateByzantine
        | fault::FaultPlan::Partition(_)
        | fault::FaultPlan::CrashStop
        | fault::FaultPlan::CrashRestartDurable
        | fault::FaultPlan::AmnesiaRestart
        | fault::FaultPlan::SwapByzantineRole(_) => Enactment::Applied,
    }
}

/// Which fault-selection policy an episode uses.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Chooser {
    /// The role and every step's fault come from the input's schedule prefix
    /// ([`schedule`]), decoded against the step's legal mask, with a temporal-
    /// difference update per step. Execution never reads the campaign, so the
    /// episode is a pure function of the input; the campaign only steers the
    /// custom [`mutator`].
    Input,
    /// Uniform over the legal faults from the runtime RNG; never consults or
    /// updates the campaign. The A/B baseline: exercised by the runner's A/B
    /// test and given its own fuzz target in a later PR, so the library build
    /// (which dispatches only [`Chooser::Input`]) never constructs it.
    #[allow(dead_code)]
    Random,
}

/// Uniformly sample a LEGAL fault id from the runtime RNG. The [`Chooser::Random`]
/// selection: it never consults the campaign, so it neither learns nor pollutes
/// the shared novelty registries. At least one fault must be legal.
fn select_uniform_legal(legal: &[bool], rng: &mut impl Rng) -> policy::ActionId {
    let legal_ids: Vec<policy::ActionId> = legal
        .iter()
        .enumerate()
        .filter_map(|(i, &ok)| ok.then_some(i))
        .collect();
    assert!(
        !legal_ids.is_empty(),
        "select requires at least one legal fault"
    );
    legal_ids[rng.random_range(0..legal_ids.len())]
}

/// Insert the packet-fault layer below the sniffer for one honest node's one
/// channel: spawn a [`network::pump`] that owns `sim_rx` and relays it into an
/// unbounded internal FIFO, and return the [`network::PacketFaultReceiver`] that
/// drains that FIFO (the sniffer wraps it) plus the flush sender that signals the
/// pump to drain its held reorder buffer in order. The pump is idle, a
/// transparent relay, until the shared `cell` carries a fault matching
/// `(node, channel)`, and it draws no randomness, so it never perturbs a same-seed
/// replay. `byzantine` is [`BYZANTINE_IDX`]'s public key: a `Corrupt` fault
/// mutates only its packets (see [`network::PacketFaultKind::Corrupt`]).
fn spawn_packet_pump<P: Simplex>(
    context: &deterministic::Context,
    sim_rx: commonware_consensus_fuzz_core::clog::Receiver<PublicKeyOf<P>>,
    cell: network::PacketFaultCell,
    byzantine: PublicKeyOf<P>,
    node: usize,
    channel: SniffChannel,
) -> (
    network::PacketFaultReceiver<PublicKeyOf<P>>,
    mpsc::UnboundedSender<network::FlushAck>,
) {
    let capacity = sim_rx.capacity();
    let (internal_tx, internal_rx) = mpsc::unbounded_channel();
    let (flush_tx, flush_rx) = mpsc::unbounded_channel();
    context.child("packet_pump").spawn(move |ctx| {
        network::pump(
            ctx,
            sim_rx,
            internal_tx,
            flush_rx,
            cell,
            byzantine,
            node,
            channel,
        )
    });
    (
        network::PacketFaultReceiver::new(internal_rx, capacity),
        flush_tx,
    )
}

/// The engine-facing receive stack [`wrap_receive`] builds for one channel: the
/// original simulated sender paired with the sniffer-over-pump receiver, plus the
/// pump's heal-time flush sender.
type WrappedReceive<P, S> = (
    (
        S,
        SniffingReceiver<P, network::PacketFaultReceiver<PublicKeyOf<P>>>,
    ),
    mpsc::UnboundedSender<network::FlushAck>,
);

/// Wrap one honest node's one raw simulated channel into Mallory's receive stack:
/// a fresh [`network::pump`] (applying the shared packet fault) beneath a
/// [`SniffingReceiver`] (recording happens-before arrivals). Returns the engine-
/// facing `(sender, receiver)` pair plus the pump's heal-time flush sender. Both
/// the initial setup and a durable restart go through this, so a restarted node's
/// receive stack is byte-for-byte identical to its first incarnation's.
#[allow(clippy::too_many_arguments)]
fn wrap_receive<P: Simplex, S>(
    context: &deterministic::Context,
    raw: (
        S,
        commonware_consensus_fuzz_core::clog::Receiver<PublicKeyOf<P>>,
    ),
    packet_cell: &network::PacketFaultCell,
    hb_capture: &Option<happens_before::capture::EventLog>,
    peers: &Arc<[PublicKeyOf<P>]>,
    ambiguous: &Arc<[u32]>,
    cert_cfg: CertCfgOf<P>,
    node: usize,
    channel: SniffChannel,
) -> WrappedReceive<P, S> {
    let (sender, receiver) = raw;
    let (faulted, flush) = spawn_packet_pump::<P>(
        context,
        receiver,
        packet_cell.clone(),
        peers[BYZANTINE_IDX].clone(),
        node,
        channel,
    );
    let sink = sniff_sink(hb_capture, node as u32, peers, ambiguous);
    (
        (
            sender,
            SniffingReceiver::<P, _>::new(faulted, channel, cert_cfg, sink),
        ),
        flush,
    )
}

/// Restart the crashed faultable identity in place (Mallory), either
/// DURABLY on its existing storage or with AMNESIA on a fresh (empty) storage
/// partition. Shared body for [`restart_durable`] and [`restart_amnesia`]; the
/// `amnesia` flag selects the two differences (see below).
///
/// Ordering matters: abort+await BOTH old handles FIRST so no second incarnation
/// ever coexists with the first, then wait a fixed deterministic downtime, then
/// re-register the three channels (which overwrites the node's mailboxes and
/// disconnects the OLD incarnation's receivers, so it can no longer be delivered
/// to), re-wrap the fresh channels exactly as setup, and rebuild engine +
/// application under the node's dispatch. Not terminal in either mode.
///
/// The `amnesia` flag selects two things:
/// - `false` (durable): rebuild on the SAME storage partition while REUSING the
///   reporter, so the node replays its journal (durable state) and its pre-crash
///   safety history survives; it returns to [`Running`](commonware_consensus_fuzz_core::ValidatorLifecycle::Running).
/// - `true` (amnesia): rebuild on a FRESH (empty) partition derived from the bumped
///   generation ([`lifecycle::amnesia_partition`]) with a CLEAN-SLATE reporter
///   (`None`), so the node finds empty journaled storage, it has forgotten its
///   durable state including signed votes and may equivocate. It becomes
///   [`Amnesiac`](commonware_consensus_fuzz_core::ValidatorLifecycle::Amnesiac), treated as Byzantine for the
///   rest of the episode.
///
/// A durably restarted node catches up to the quorum via resolver backfill.
#[allow(clippy::too_many_arguments)]
async fn restart<P: Simplex>(
    mv: &mut MalloryValidator<P>,
    context: &deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    hb_log: &happens_before::capture::EventLog,
    peers: &Arc<[PublicKeyOf<P>]>,
    ambiguous: &Arc<[u32]>,
    packet_cell: &network::PacketFaultCell,
    flush_senders: &mut Vec<(
        usize,
        SniffChannel,
        mpsc::UnboundedSender<network::FlushAck>,
    )>,
    input: &commonware_consensus_fuzz_core::FuzzInput,
    amnesia: bool,
) {
    // (1) Abort+await both old handles FIRST: no double-incarnation sender. A durable
    //     restart then judges the journal it is about to replay.
    lifecycle::abort_tasks(mv).await;
    if !amnesia {
        let reporter = mv.reporter();
        check_durable_restart(mv, reporter.recording().inner(), context).await;
    }

    // (2) Fixed deterministic downtime (never the node's own stalled view).
    context.sleep(lifecycle::MALLORY_RESTART_DOWNTIME).await;

    let node = mv.idx();
    let validator = mv.validator().clone();

    // (3) Re-register the three channels: overwrites this node's mailboxes, which
    //     disconnects the OLD receivers the crashed incarnation's pumps still hold
    //     (they then stop), and hands back fresh raw channels.
    let mut fresh = commonware_consensus_fuzz_core::utils::register(
        context,
        oracle,
        std::slice::from_ref(&validator),
    )
    .await;
    let (pending_raw, recovered_raw, resolver_raw) = fresh.remove(&validator).unwrap();

    // (4) Re-wrap the fresh channels EXACTLY as setup does. The old pumps are gone,
    //     so replace this node's stale flush senders with the fresh ones (keeping
    //     `flush_pump`'s first-match lookup pointing at the live pumps).
    let hb_capture = Some(hb_log.clone());
    flush_senders.retain(|(n, _, _)| *n != node);
    let (pending, pending_flush) = wrap_receive::<P, _>(
        context,
        pending_raw,
        packet_cell,
        &hb_capture,
        peers,
        ambiguous,
        mv.scheme().certificate_codec_config(),
        node,
        SniffChannel::Vote,
    );
    flush_senders.push((node, SniffChannel::Vote, pending_flush));
    let (recovered, recovered_flush) = wrap_receive::<P, _>(
        context,
        recovered_raw,
        packet_cell,
        &hb_capture,
        peers,
        ambiguous,
        mv.scheme().certificate_codec_config(),
        node,
        SniffChannel::Certificate,
    );
    flush_senders.push((node, SniffChannel::Certificate, recovered_flush));
    let (resolver, resolver_flush) = wrap_receive::<P, _>(
        context,
        resolver_raw,
        packet_cell,
        &hb_capture,
        peers,
        ambiguous,
        mv.scheme().certificate_codec_config(),
        node,
        SniffChannel::Resolver,
    );
    flush_senders.push((node, SniffChannel::Resolver, resolver_flush));

    // (5) Rebuild engine+app under the node's NodeSubscriber dispatch so its events
    //     stay attributed to `BYZANTINE_IDX`. Durable reuses the SAME partition and reporter
    //     (journal replay + retained safety history); amnesia rebuilds on a FRESH
    //     partition derived from the bumped generation with a CLEAN-SLATE reporter
    //     (`None`), so the engine finds empty storage and forgets its signed votes.
    let ctx = context
        .child("validator")
        .with_attribute("public_key", &validator);
    let existing = if amnesia { None } else { Some(mv.reporter()) };
    // A durable restart signs with what its journal replays; an amnesiac one
    // keeps the signer it had, since it has no journal to recover from.
    let scheme = if amnesia {
        mv.scheme().clone()
    } else {
        P::restart_scheme(mv.scheme(), commonware_consensus_fuzz_core::NAMESPACE)
    };
    let partition = if amnesia {
        lifecycle::amnesia_partition(&validator, mv.generation().wrapping_add(1))
    } else {
        mv.partition().to_string()
    };
    let dispatch = Dispatch::new(happens_before::capture::NodeSubscriber::new(
        node as u32,
        hb_log.clone(),
    ));
    let oracle_ref: &Oracle<PublicKeyOf<P>, deterministic::Context> = oracle;
    let rebuilt = dispatcher::with_default(&dispatch, || {
        build_validator_with_reporter::<P, P::Elector, _, _, _, _, _, _, _>(
            existing,
            ctx,
            oracle_ref,
            participants,
            scheme,
            validator,
            P::elector(
                P::effective_term_length(input.term_length),
                input.optimistic_views,
            ),
            relay.clone(),
            Duration::from_secs(1),
            Duration::from_secs(2),
            input.mailbox_size,
            input.forwarding,
            partition,
            pending,
            recovered,
            resolver,
            input.certify,
            input.handoff,
            input.reporting,
        )
    });

    // (6) Adopt the new incarnation: take over its handles and bump generation.
    //     Durable returns to Running (same partition => durable storage replays);
    //     amnesia becomes Amnesiac and takes over the fresh partition and reporter.
    if amnesia {
        mv.adopt_amnesiac(rebuilt);
    } else {
        mv.adopt(rebuilt);
    }
    mv.reporter().recording().set_generation(mv.generation());
}

/// Durably restart the crashed faultable identity in place
/// ([`fault::FaultPlan::CrashRestartDurable`]): rebuild on its EXISTING storage
/// partition, reusing the reporter, and return to `Running`. See [`restart`].
#[allow(clippy::too_many_arguments)]
async fn restart_durable<P: Simplex>(
    mv: &mut MalloryValidator<P>,
    context: &deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    hb_log: &happens_before::capture::EventLog,
    peers: &Arc<[PublicKeyOf<P>]>,
    ambiguous: &Arc<[u32]>,
    packet_cell: &network::PacketFaultCell,
    flush_senders: &mut Vec<(
        usize,
        SniffChannel,
        mpsc::UnboundedSender<network::FlushAck>,
    )>,
    input: &commonware_consensus_fuzz_core::FuzzInput,
) {
    restart::<P>(
        mv,
        context,
        oracle,
        participants,
        relay,
        hb_log,
        peers,
        ambiguous,
        packet_cell,
        flush_senders,
        input,
        false,
    )
    .await;
}

/// Amnesia-restart the crashed faultable identity
/// ([`fault::FaultPlan::AmnesiaRestart`]): rebuild on a FRESH (empty) storage
/// partition with a clean-slate reporter, so it forgets its durable state and
/// becomes `Amnesiac` (Byzantine for the rest of the episode). See [`restart`].
#[allow(clippy::too_many_arguments)]
async fn restart_amnesia<P: Simplex>(
    mv: &mut MalloryValidator<P>,
    context: &deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    hb_log: &happens_before::capture::EventLog,
    peers: &Arc<[PublicKeyOf<P>]>,
    ambiguous: &Arc<[u32]>,
    packet_cell: &network::PacketFaultCell,
    flush_senders: &mut Vec<(
        usize,
        SniffChannel,
        mpsc::UnboundedSender<network::FlushAck>,
    )>,
    input: &commonware_consensus_fuzz_core::FuzzInput,
) {
    restart::<P>(
        mv,
        context,
        oracle,
        participants,
        relay,
        hb_log,
        peers,
        ambiguous,
        packet_cell,
        flush_senders,
        input,
        true,
    )
    .await;
}

/// Run one Mallory episode.
///
/// Builds its OWN setup by reusing the shared harness helpers directly
/// ([`commonware_consensus_fuzz_core::setup_network`], [`build_validator_with_reporter`], the [`SniffingReceiver`]
/// / [`sniff_sink`] happens-before capture): it does NOT call the ByzzFuzz
/// `setup_engines`, does NOT sample ByzzFuzz `(c, d, r)`, and consumes no
/// irrelevant `FuzzRng` bytes.
///
/// An [`adversary::AdversaryRole`] is fixed ONCE at setup (from the input's role
/// byte, or from the runtime RNG under [`Chooser::Random`]) and held for the whole
/// episode. Under the Honest role all four nodes are honest
/// processes (Mallory perturbs only the network), all four are happens-before
/// captured (empty ambiguous set), and all four are checked by the episode-end
/// oracle. Under a Byzantine role [`BYZANTINE_IDX`] is replaced by a raw,
/// unmanaged adversary (no pump / sniffer / reporter / [`ManagedValidator`]); the
/// three honest nodes form the N4F0C4 quorum of three, are happens-before captured
/// (it is marked ambiguous), and safety excludes its equivocation via
/// [`invariants::check_recorded_vote_invariants_with_byzantine`].
///
/// The schedule at the start of `input.raw_bytes` ([`schedule::Schedule::decode`])
/// fixes the role and every step's fault, and the runtime tape
/// (`input.runtime_tape()`, the entropy after the schedule) seeds the deterministic
/// runtime's `FuzzRng`, Mallory's only entropy. Nothing that persists across inputs
/// influences execution, so replaying an input reproduces its episode exactly. A
/// Disrupter role draws from the shared RNG while running, coupling the stream to
/// its timing, still deterministic under the single-threaded scheduler since the
/// role is fixed for the episode.
pub fn run<P: Simplex>(input: commonware_consensus_fuzz_core::FuzzInput, chooser: Chooser) {
    reject_override("MalloryContainer");
    // The hard step cap (truncation guard): allow at least the requested finalization
    // budget so the episode can attempt its full container budget.
    let steps = MALLORY_EPISODE_STEPS.max(input.required_containers as usize);
    assert!(
        steps <= schedule::SCHEDULE_STEPS,
        "required_containers must not exceed the schedule prefix"
    );
    run_with::<P>(input, chooser, steps);
}

/// [`run`] with an explicit hard step cap and the role taken as [`run`] does.
/// Production derives the cap from `required_containers` (see [`run`]);
/// the ignored integration tests pass a short count so a full deterministic episode
/// (runtime + reactive steps + liveness + invariants) finishes in seconds while
/// exercising the same code paths. The episode still stops at its finalization budget
/// before the cap.
fn run_with<P: Simplex>(
    input: commonware_consensus_fuzz_core::FuzzInput,
    chooser: Chooser,
    steps: usize,
) {
    run_inner::<P>(input, chooser, steps, None);
}

/// [`run_with`] with an optional forced adversary role. `forced_role` is
/// `Some(role)` only from the role-specific ignored tests, which pin the episode
/// environment; production and the A/B / smoke tests pass `None` and take the role
/// from the input (or the runtime RNG under [`Chooser::Random`]). A forced role
/// draws nothing from the RNG, so an Honest-forced episode's schedule is
/// byte-identical to the no-role baseline.
fn run_inner<P: Simplex>(
    mut input: commonware_consensus_fuzz_core::FuzzInput,
    chooser: Chooser,
    steps: usize,
    forced_role: Option<adversary::AdversaryRole>,
) {
    // Syncs of every engine suspend, so a crash can land while one is in flight.
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    // Four honest validators, fully connected at setup. N4F0C4 with every node
    // certifying is the config that keeps four honest nodes live (a quorum of
    // three is always met); the per-step transient partitions are installed by
    // the topology controller, not by the initial input config.
    input.configuration = N4F0C4;
    input.partition = commonware_consensus_fuzz_core::utils::Partition::Connected;
    input.degraded_network = false;
    input.certify = CertifyChoice::Always;

    log::clear();

    // The schedule drives every decision; only the runtime tape is runtime entropy.
    let schedule = schedule::Schedule::decode(&input.raw_bytes);
    let rng = FuzzRng::new(input.runtime_tape().to_vec());
    let cfg = deterministic::Config::new()
        .with_rng(rng)
        .with_timeout(Some(runtime_deadline(steps)));
    let _sizes = input
        .sizes_enable
        .then(|| commonware_consensus_fuzz_core::sizes::arm(input.runtime_tape()));
    let executor = deterministic::Runner::new(cfg);
    let hb_log = happens_before::capture::EventLog::new();
    #[cfg(test)]
    let hb_log_for_test = hb_log.clone();

    executor.start_recorded(|mut context| async move {
        // `oracle` and `participants` are retained (not moved into the topology
        // controller) because a durable restart re-registers channels through the
        // oracle and rebuilds an engine over the participant set.
        let (mut oracle, participants, schemes, mut registrations) =
            commonware_consensus_fuzz_core::setup_network::<P>(&mut context, &input).await;
        commonware_consensus_fuzz_core::print_fuzz_input::<P>(commonware_consensus_fuzz_core::Mode::MalloryContainer, &input);

        let config = input.configuration;
        let n = config.n as usize;
        let required_containers = input.required_containers;
        let term_length = P::effective_term_length(input.term_length);
        let relay = Arc::new(relay::Relay::<Sha256Digest, _>::new());
        let peers: Arc<[PublicKeyOf<P>]> = participants.clone().into();

        // Select the episode's adversary role ONCE, before the per-node loop. The
        // input chooser reads it from the input's role byte (the role bandit steers
        // that byte through the mutator, never the run); Random keeps the
        // campaign-independent uniform draw from the runtime RNG. A forced role
        // overrides both and draws nothing, keeping an Honest-forced episode
        // byte-identical to the no-role baseline.
        let role = forced_role.unwrap_or_else(|| match chooser {
            Chooser::Input => schedule.role(),
            Chooser::Random => adversary::AdversaryRole::sample(&mut context),
        });
        let byz = role.is_byzantine();
        // The MUTABLE per-step environment role. It starts at the episode `role` and,
        // in a byzantine episode, a `SwapByzantineRole` step swaps it (via the multiplexer) to
        // another Byzantine profile. It keys the role region of the Q-state every step
        // (`env_tag(current_role, ..)`), so a switch connects the role regions of the
        // MDP. `byz`, `ambiguous`, and the role bandit's credit stay pinned to the
        // INITIAL `role` (all seven profiles are Byzantine, so `byz` never changes, and
        // the bandit is credited for the role the input's role byte fixed).
        let mut current_role = role;
        // The byzantine node cannot send messages under another node's identity, so its messages are
        // always correctly attributed to `BYZANTINE_IDX`, but a byzantine node
        // can attach a causal history that matches no honest execution, which is not sound to merge
        // into an honest node's fingerprint. So it is excluded from happens-before
        // sender attribution while byzantine; the honest nodes 1-3 stay captured. Under
        // the Honest role no node is ambiguous. This is fixed at setup (the sniffers are
        // built once), so a LATER amnesia restart does not retroactively mark `BYZANTINE_IDX`
        // ambiguous: its post-amnesia messages stay in the honest HB attribution. That
        // is acceptable, the HB log feeds only the reward/novelty fingerprint, never
        // the safety oracle, which excludes an amnesiac `BYZANTINE_IDX` via the `node0_byzantine`
        // flag at episode end.
        let ambiguous: Arc<[u32]> = if byz {
            vec![BYZANTINE_IDX as u32].into()
        } else {
            Vec::new().into()
        };
        let hb_capture = Some(hb_log.clone());

        // The sole packet-fault authority, shared by every pump and set/cleared
        // by the step loop. Idle here, so every pump starts as a transparent
        // relay; the receive stack becomes
        //   sim receiver -> pump -> PacketFaultReceiver -> SniffingReceiver -> engine
        // so the sniffer records exactly what the engine receives.
        let packet_cell = network::PacketFaultCell::new();
        // Per-pump heal-time flush senders, keyed by (node, channel). Held for the
        // whole episode so no pump ever sees a dropped flush sender mid-run; the
        // runner signals the one matching pump when a reorder fault heals.
        let mut flush_senders: Vec<(usize, SniffChannel, mpsc::UnboundedSender<network::FlushAck>)> =
            Vec::with_capacity(n * 3);

        // Each honest node's task handles are RETAINED in a `ManagedValidator` so
        // the faultable identity (`BYZANTINE_IDX`, Honest role) can be crash-stopped or
        // durably restarted at runtime; the reporter is Arc-backed, so a crashed
        // node's safety history survives its abort. Under a byzantine role `BYZANTINE_IDX` is
        // NOT managed (it is the unmanaged adversary), so `managed` holds nodes 1-3
        // and `honest_indices[k]` recovers the node index of `managed[k]`.
        let mut managed: Vec<MalloryValidator<P>> = Vec::with_capacity(n);
        // Under a byzantine role `BYZANTINE_IDX` is owned by the adversary multiplexer, which
        // spawns the current profile's raw actor and swaps it on a `SwapByzantineRole` step.
        // `None` under the Honest environment. Only the byzantine branch sets it.
        let mut multiplexer: Option<multiplexer::RoleMultiplexer<P>> = None;
        for i in 0..n {
            let validator = participants[i].clone();
            let channels = registrations.remove(&validator).unwrap();

            // Byzantine role at `BYZANTINE_IDX`: hand its RAW channels to the multiplexer (no
            // pump, no SniffingReceiver, no reporter, no ManagedValidator). The
            // multiplexer is the single owner of those single-consumer mailboxes and
            // spawns the INITIAL profile's actor; nothing is pushed to `managed`. The
            // Equivocator shares the honest nodes' relay and leader schedule (built
            // from the same term length the honest validators build with), the
            // Disrupter hands its genesis blocks to the honest applications on that
            // relay, and the other roles ignore both.
            if byz && i == BYZANTINE_IDX {
                multiplexer = Some(multiplexer::RoleMultiplexer::new(
                    &context,
                    validator,
                    schemes[i].clone(),
                    oracle.clone(),
                    relay.clone(),
                    required_containers,
                    term_length,
                    input.optimistic_views,
                    role,
                    channels,
                ));
                continue;
            }

            let (pending_raw, recovered_raw, resolver_raw) = channels;
            // p2p-boundary sniffing below a fresh packet pump per channel: record
            // wire arrivals of votes, certificates, and resolver backfill responses
            // into the honest-only HB log. `wrap_receive` is shared with the durable
            // restart path so a restarted node's receive stack is identical.
            let (pending, pending_flush) = wrap_receive::<P, _>(
                &context,
                pending_raw,
                &packet_cell,
                &hb_capture,
                &peers,
                &ambiguous,
                schemes[i].certificate_codec_config(),
                i,
                SniffChannel::Vote,
            );
            flush_senders.push((i, SniffChannel::Vote, pending_flush));
            let (recovered, recovered_flush) = wrap_receive::<P, _>(
                &context,
                recovered_raw,
                &packet_cell,
                &hb_capture,
                &peers,
                &ambiguous,
                schemes[i].certificate_codec_config(),
                i,
                SniffChannel::Certificate,
            );
            flush_senders.push((i, SniffChannel::Certificate, recovered_flush));
            let (resolver, resolver_flush) = wrap_receive::<P, _>(
                &context,
                resolver_raw,
                &packet_cell,
                &hb_capture,
                &peers,
                &ambiguous,
                schemes[i].certificate_codec_config(),
                i,
                SniffChannel::Resolver,
            );
            flush_senders.push((i, SniffChannel::Resolver, resolver_flush));

            let ctx = context
                .child("validator")
                .with_attribute("public_key", &validator);
            let scheme = schemes[i].clone();
            let partition = validator.to_string();
            let build = || {
                build_validator_with_reporter::<P, _, MalloryReporter<P>, _, _, _, _, _, _>(
                    None,
                    ctx,
                    &oracle,
                    &participants,
                    scheme,
                    validator,
                    P::elector(term_length, input.optimistic_views),
                    relay.clone(),
                    Duration::from_secs(1),
                    Duration::from_secs(2),
                    input.mailbox_size,
                    input.forwarding,
                    partition,
                    pending,
                    recovered,
                    resolver,
                    input.certify,
                    input.handoff,
                    input.reporting,
                )
            };
            // Dispatch propagation: every task this honest engine spawns inherits
            // a per-node subscriber, so its tracing events are attributed to node
            // `i`.
            let dispatch = Dispatch::new(happens_before::capture::NodeSubscriber::new(
                i as u32,
                hb_log.clone(),
            ));
            managed.push(dispatcher::with_default(&dispatch, build));
        }

        // Mallory's sole topology authority: every network fault (and every heal)
        // goes through this controller's `apply_partition`; there is no forwarder
        // or message filter. Given a CLONE of the setup oracle and participants (the
        // runner keeps the originals for durable-restart re-registration).
        let topology =
            network::Topology::new(oracle.clone(), participants.clone(), commonware_consensus_fuzz_core::default_link());

        // The honest managed validators are safety-checked by the episode-end
        // oracle. `reporters` is position-aligned with `managed` (and with
        // `honest_indices`); under a byzantine role `BYZANTINE_IDX` has no reporter, so this
        // IS the honest reporter set. Reporters are cloned once from the managed
        // validators; their Arc-backed maps reflect live state (and a durable restart
        // reuses the same reporter instance), so re-encoding each step gives the
        // current cumulative snapshot.
        let honest_indices: Vec<usize> = if byz { (1..n).collect() } else { (0..n).collect() };
        let mut reporters: Vec<MalloryReporter<P>> =
            managed.iter().map(|m| m.reporter()).collect();

        // Persistent finalization clock: subscribe ONCE to every initially-honest
        // reporter and KEEP the monitors in the runner so each step drains them
        // synchronously (an authoritative cut, no intermediate forwarder). Subscribing
        // once (not per step) is required, `Reporter::subscribe` never prunes its
        // senders. A durable restart REUSES its reporter, so its monitor keeps
        // delivering; an amnesia restart SWAPS `BYZANTINE_IDX`'s reporter, so its monitor stops
        // advancing, which is correct because `BYZANTINE_IDX` is then Byzantine and excluded.
        let mut clock = FinalizationClock {
            latest: vec![0u64; n],
            monitors: Vec::with_capacity(managed.len()),
        };
        for k in 0..managed.len() {
            let node = honest_indices[k];
            let (latest0, monitor): (View, ViewReceiver<View>) =
                managed[k].reporter().subscribe().await;
            clock.latest[node] = latest0.get();
            clock.monitors.push((node, monitor));
        }

        // Episode budget, captured ONCE: the episode stops once it has observed
        // `required_containers` distinct finalization boundaries. The step count
        // (`steps`) is a truncation guard.
        let finalization_budget = required_containers as usize;
        let mut observed_finalizations: HashSet<u64> = HashSet::new();

        // Observe before the first decision: the initial (empty-history) HB
        // fingerprint XOR the env tag (role plus amnesia / crashed bits) XOR the
        // horizon tag is the step-0 Q-state. The env tag keeps Honest, each byzantine
        // role, a post-amnesia `BYZANTINE_IDX`, and a post-crash `BYZANTINE_IDX` in distinct Q-rows; the
        // horizon tag keeps a different remaining container budget distinct (folded
        // into the Q-STATE only, never novelty). `BYZANTINE_IDX` cannot be amnesiac or crashed
        // yet, so the env tag reduces to the role.
        let mut state = hb_log.summary().fingerprint()
            ^ env_tag(current_role, false, false)
            ^ horizon_tag(remaining_bucket(finalization_budget, 0));
        // Summed per-step novelty reward and the executed-step count. The role
        // bandit's signal (Input only) is their ratio, the per-step AVERAGE, which
        // is length-independent, so roles are ranked by novelty density rather than
        // episode length (a short early-crash episode must not out-rank a long
        // productive one).
        let mut episode_reward = 0.0;
        let mut executed_steps = 0usize;

        // The executed steps' (Q-state, legal mask) pairs, recorded for the mutator
        // at episode end so a mutation of this input can replay the policy over them.
        let mut trace: Vec<mutator::TraceStep> = Vec::with_capacity(steps);

        // Budget-driven reactive loop. `steps` is the hard step cap (truncation
        // guard); the episode also stops at its time or finalization budget. The end
        // reason is recorded per step in the decision log (`episode_end=`).
        let mut step = 0usize;
        // Whether a corrupt packet fault mutated a packet of `BYZANTINE_IDX` in
        // this run (its heal reported a match).
        let mut corruption_matched = false;
        // What every reporter held just before `BYZANTINE_IDX`'s amnesia restart,
        // while it was still honest, whether a corrupt packet fault had mutated
        // its packets by then, and whether an engine of it had returned on its
        // own; judged at the end with it honest.
        let mut honest_until_amnesia = None;
        loop {
            executed_steps += 1;
            // (a) Authoritative PRE-enact cut: drain the source monitors synchronously
            // (select and sample below never await, so no finalization is processed
            // between here and enactment). `clock.latest` now holds the causal baseline
            // frontier; it is NOT re-drained until the boundary wait, so the baseline
            // computed AFTER enactment still reflects this pre-enact cut. The eligible
            // live-correct set is (re)computed after enactment (see below), so a crash /
            // amnesia THIS step is reflected in both membership and baseline.
            clock.drain();

            // The per-step legal mask. Under the Honest role, while `BYZANTINE_IDX` runs
            // every fault is legal. Once it is crash-stopped the crash is PERMANENT and
            // `BYZANTINE_IDX` never returns, but the episode CONTINUES over the surviving
            // quorum (nodes 1-3): NoFault, PartitionWindow, and the five packet faults
            // stay legal, while the three lifecycle faults, IsolateNodeWindow, and
            // `SwapByzantineRole` are masked. Once `BYZANTINE_IDX` is amnesiac it is the
            // single Byzantine identity (Running but empty-storage), so the three
            // lifecycle faults are masked out. Under a byzantine role `BYZANTINE_IDX` is the
            // unmanaged adversary (never "crashed"), and the lifecycle faults are
            // likewise masked, there is no ManagedValidator at `BYZANTINE_IDX` to crash. A
            // `SwapByzantineRole` swap is legal only under a byzantine role and only until the
            // multiplexer's per-episode switch cap is reached.
            let node0_crashed =
                !byz && matches!(managed[0].lifecycle(), ValidatorLifecycle::Crashed);
            let node0_amnesiac =
                !byz && matches!(managed[0].lifecycle(), ValidatorLifecycle::Amnesiac);
            let role_switches_exhausted = multiplexer
                .as_ref()
                .is_some_and(|m| m.switches() >= fault::MALLORY_MAX_ROLE_SWITCHES);
            let legal =
                fault::legal_mask(node0_crashed, byz, node0_amnesiac, role_switches_exhausted);

            // (b)/(c)/(d) Current abstract state is `state`; select under the
            // legal mask. Input decodes the step's schedule byte against the mask;
            // Random draws from the runtime RNG. Neither consults the campaign.
            trace.push(mutator::TraceStep { state, legal });
            let (action_id, schedule_byte) = match chooser {
                Chooser::Input => {
                    let byte = schedule.action_byte(step);
                    (schedule::decode_action(byte, &legal), format!("{byte:#04x}"))
                }
                Chooser::Random => (
                    select_uniform_legal(&legal, &mut context),
                    "n/a".to_string(),
                ),
            };
            let fault = fault::Fault::from_id(action_id);
            // The stable-order contract: the resolved fault must project back to
            // the selected column, so a broken catalog mapping is caught here
            // rather than mislabeling a Q-table update.
            debug_assert_eq!(fault.id(), action_id, "catalog id round-trip");

            // (e)/(f) Sample concrete params and enact. A topology fault goes
            // through the sole topology authority (`apply_partition` panics on an
            // oracle error, so reaching the observation window is itself the
            // enactment acknowledgement); a packet fault is installed into the
            // shared cell every pump reads. Exactly one fault is applied per step
            // and healed before the next decision, so packet and topology faults
            // never stack (v1 contract).
            //
            // The step's clock starts HERE so the observation window is measured from
            // the fault's start: a restart sleeps its downtime inside enact, and
            // folding that into the window keeps every step exactly one window long
            // rather than a restart observing downtime + window.
            let step_start = context.current();
            // Exclude `BYZANTINE_IDX` as a packet target when it has no live pump / sniffer:
            // a byzantine role owns it (raw channels) or it is crash-stopped.
            let plan = fault.sample(&mut context, byz || node0_crashed);
            #[cfg(test)]
            let plan = tests::pinned_corruption_or(plan);
            let params = plan.describe();
            match &plan {
                fault::FaultPlan::None => {}
                fault::FaultPlan::IsolateByzantine => topology.isolate_byzantine().await,
                fault::FaultPlan::Partition(sp) => topology.partition(sp).await,
                fault::FaultPlan::PacketDelay {
                    node,
                    channel,
                    per_packet,
                } => packet_cell.set(network::PacketFault {
                    node: *node,
                    channel: *channel,
                    kind: network::PacketFaultKind::Delay {
                        per_packet: *per_packet,
                    },
                }),
                fault::FaultPlan::PacketLoss {
                    node,
                    channel,
                    drop_count,
                } => packet_cell.set(network::PacketFault {
                    node: *node,
                    channel: *channel,
                    kind: network::PacketFaultKind::Loss {
                        drop_count: *drop_count,
                    },
                }),
                fault::FaultPlan::PacketCorrupt {
                    node,
                    channel,
                    count,
                    offset,
                    mask,
                } => packet_cell.set(network::PacketFault {
                    node: *node,
                    channel: *channel,
                    kind: network::PacketFaultKind::Corrupt {
                        count: *count,
                        offset: *offset,
                        mask: *mask,
                    },
                }),
                fault::FaultPlan::PacketDuplicate {
                    node,
                    channel,
                    extra,
                } => packet_cell.set(network::PacketFault {
                    node: *node,
                    channel: *channel,
                    kind: network::PacketFaultKind::Duplicate { extra: *extra },
                }),
                fault::FaultPlan::PacketReorder {
                    node,
                    channel,
                    buffer,
                } => packet_cell.set(network::PacketFault {
                    node: *node,
                    channel: *channel,
                    kind: network::PacketFaultKind::Reorder { buffer: *buffer },
                }),
                fault::FaultPlan::CrashStop => {
                    // Crash-stop the faultable identity PERMANENTLY (but NOT terminal):
                    // abort+await both handles so the old engine/application tasks can
                    // never send again. `BYZANTINE_IDX` stays `Crashed` for the rest of the
                    // episode, dropped from the reactive finalization / liveness sets
                    // and every subsequent step's legal mask (lifecycle and
                    // isolate-node-0 masked), while Mallory keeps perturbing the
                    // surviving quorum. Its retained reporter (pre-crash history) stays
                    // in the safety set. Enacted against the managed validator, so the
                    // topology / packet layers are untouched (no heal below).
                    lifecycle::crash_stop(&mut managed[0]).await;
                }
                fault::FaultPlan::CrashRestartDurable => {
                    // Crash then durably restart the faultable identity in place on
                    // its existing partition. Not terminal: the node replays its
                    // journal and catches up via resolver backfill, and the episode
                    // continues.
                    restart_durable::<P>(
                        &mut managed[0],
                        &context,
                        &mut oracle,
                        &participants,
                        &relay,
                        &hb_log,
                        &peers,
                        &ambiguous,
                        &packet_cell,
                        &mut flush_senders,
                        &input,
                    )
                    .await;
                }
                fault::FaultPlan::AmnesiaRestart => {
                    // Crash then restart the faultable identity on a FRESH (empty)
                    // partition with a clean-slate reporter: it forgets its durable
                    // state (including signed votes) and becomes Amnesiac, Byzantine
                    // for the rest of the episode. Not terminal: the amnesiac node
                    // runs (and may equivocate) while the 3 honest nodes finalize.
                    // Until now it ran honestly: keep what every reporter holds, so
                    // the end of the run judges that part with it honest.
                    #[cfg(test)]
                    if tests::ACCUSATION_BEFORE_AMNESIA.take() {
                        let mut forged = context.child("forged");
                        let mut observer = reporters[1].recording().clone();
                        crate::tests::forge_accusation::<P, _>(
                            &mut forged,
                            &mut observer,
                            BYZANTINE_IDX,
                        );
                    }
                    if !byz && honest_until_amnesia.is_none() {
                        honest_until_amnesia = Some((
                            reporters
                                .iter()
                                .map(|reporter| reporter.recording().snapshot())
                                .collect::<Vec<_>>(),
                            corruption_matched,
                            managed[0].engine_returned(),
                        ));
                    }
                    restart_amnesia::<P>(
                        &mut managed[0],
                        &context,
                        &mut oracle,
                        &participants,
                        &relay,
                        &hb_log,
                        &peers,
                        &ambiguous,
                        &packet_cell,
                        &mut flush_senders,
                        &input,
                    )
                    .await;
                }
                fault::FaultPlan::SwapByzantineRole(new_role) => {
                    // Swap `BYZANTINE_IDX`'s active Byzantine profile via the multiplexer:
                    // abort+await the live actor, re-register `BYZANTINE_IDX`'s channels, and
                    // spawn the new profile. `current_role` then keys the role region
                    // of the Q-state for the rest of the episode (see `next_tag`), so
                    // this step is the transition that connects the MDP's role regions.
                    // Only reachable in a byzantine episode (SwapByzantineRole is masked
                    // otherwise), so the multiplexer is always present.
                    let mux = multiplexer
                        .as_mut()
                        .expect("SwapByzantineRole is only legal in a byzantine episode");
                    mux.set_role(*new_role, &mut context).await;
                    current_role = mux.current_role();
                }
            }

            // (f2) POST-enact observation set + baseline. The live-correct set is
            // recomputed HERE (not pre-enact) so a crash-stop / amnesia this step drops
            // `BYZANTINE_IDX` immediately, its stale events can never close the step. The
            // baseline is the pre-enact cut (`clock.latest`, not re-drained since (a))
            // restricted to that eligible set: new progress is a finalization past the
            // frontier that existed just before the fault, from a node still eligible.
            let live_correct = live_correct_nodes(&managed, &honest_indices);
            let baseline = clock.baseline(&live_correct);

            // (g) Reactive step boundary: wait for the first genuinely new honest
            // finalization (a live-correct node past `baseline`) or the deterministic
            // per-fault step timeout (the fault suppressed progress).
            let step_deadline = step_start + MALLORY_STEP_TIMEOUT;
            let boundary = wait_for_step_boundary(
                &mut context,
                &mut clock,
                &live_correct,
                baseline,
                step_deadline,
            )
            .await;
            let (boundary_label, trigger_node, trigger_view) = match boundary {
                StepBoundary::Finalized { node, view } => {
                    // Count this finalization boundary ONCE (container budget): a view
                    // jump V->V+N, and duplicate reports of one view, each count once.
                    observed_finalizations.insert(view);
                    ("finalization", Some(node), Some(view))
                }
                StepBoundary::Timeout => ("timeout", None, None),
            };

            // `BYZANTINE_IDX`'s POST-enact lifecycle (an amnesia restart THIS step already
            // flipped it to Amnesiac/Byzantine; a crash to Crashed). Stable from enact
            // through heal, so one env tag serves the effect AND the next state. Under a
            // byzantine role `BYZANTINE_IDX` is unmanaged, so both flags stay false.
            let node0_crashed_now =
                !byz && matches!(managed[0].lifecycle(), ValidatorLifecycle::Crashed);
            let node0_amnesiac_now =
                !byz && matches!(managed[0].lifecycle(), ValidatorLifecycle::Amnesiac);
            // The env tag uses the POST-enact `current_role`: a `SwapByzantineRole` this step has
            // already swapped it, so the effect / next fingerprints key the NEW role
            // region, the transition that connects the role regions of the MDP. A
            // crash this step also keys the post-crash region for every later step.
            let tag = env_tag(current_role, node0_amnesiac_now, node0_crashed_now);

            // (h) FAULT-EFFECT fingerprints, captured BEFORE healing so recovery /
            // settle work is not credited to the fault. The reward and its novelty use
            // these. The protocol-state descriptor is over the CURRENT running reporters
            // only (a crashed / amnesiac node excluded); the setup `reporters` clone is
            // retained unchanged for the episode-end safety oracle.
            let effect_hb = hb_log.summary().fingerprint() ^ tag;
            let effect_reporters: Vec<_> = (0..managed.len())
                .filter(|&k| matches!(managed[k].lifecycle(), ValidatorLifecycle::Running))
                .map(|k| reporters[k].recording().inner().clone())
                .collect();
            let effect_state =
                state::state_descriptor::<P>(&effect_reporters, n, term_length, baseline) ^ tag;
            let reward = if matches!(chooser, Chooser::Input) {
                let campaign = policy::campaign(fault::N_FAULTS);
                let mut c = campaign.lock();
                let r = c.reward(effect_state, effect_hb);
                episode_reward += r;
                Some(r)
            } else {
                None
            };

            // (i) Heal the transient fault before the next decision, so at most one
            // fault is ever active (v1 contract). A topology fault heals via the
            // topology authority. A packet fault heals behind the QUIESCENCE
            // BARRIER (`network::heal`): clear the cell, so the pump relays every
            // later packet unchanged, then request-reply flush the target pump and
            // WAIT for its ack, which (single-threaded pump) implies its reorder
            // buffer is drained and any in-flight per-packet delay finished, so no
            // fault-injected packet is left buffered; then run a brief deterministic
            // settle so the engine consumes the just-flushed packets before
            // next-state, keeping this step's fault effect out of the next step.
            // `matched` is read before the clear resets it. `enactment` is logging-only: a packet fault
            // that matched nothing is `NoEffect`, a lifecycle/topology fault is always
            // `Applied`. NoFault installs nothing, so there is nothing to heal.
            let (healed, matched_log, enactment) = match &plan {
                fault::FaultPlan::None => ("none", "n/a".to_string(), Enactment::NoEffect),
                fault::FaultPlan::IsolateByzantine | fault::FaultPlan::Partition(_) => {
                    topology.heal().await;
                    ("mesh", "n/a".to_string(), Enactment::Applied)
                }
                fault::FaultPlan::PacketDelay { node, channel, .. }
                | fault::FaultPlan::PacketLoss { node, channel, .. }
                | fault::FaultPlan::PacketCorrupt { node, channel, .. }
                | fault::FaultPlan::PacketDuplicate { node, channel, .. }
                | fault::FaultPlan::PacketReorder { node, channel, .. } => {
                    let flush = flush_senders
                        .iter()
                        .find(|(n, c, _)| n == node && c == channel)
                        .map(|(_, _, tx)| tx);
                    let matched = network::heal(&packet_cell, flush).await;
                    if matches!(plan, fault::FaultPlan::PacketCorrupt { .. }) && matched {
                        corruption_matched = true;
                    }
                    context.sleep(MALLORY_SETTLE).await;
                    (
                        "packet_flush",
                        matched.to_string(),
                        enactment_of(&plan, matched),
                    )
                }
                fault::FaultPlan::CrashStop
                | fault::FaultPlan::CrashRestartDurable
                | fault::FaultPlan::AmnesiaRestart => {
                    // A lifecycle fault is enacted against the managed validator,
                    // not the network: there is no topology or packet fault to heal
                    // (re-meshing links does not un-crash a node). The episode-end
                    // heal still runs so a restarted node can catch up.
                    ("lifecycle", "n/a".to_string(), Enactment::Applied)
                }
                fault::FaultPlan::SwapByzantineRole(_) => {
                    // A role switch is enacted against the multiplexer and PERSISTS:
                    // there is no transient fault to heal (the new profile keeps
                    // running into the next step).
                    ("role_switch", "n/a".to_string(), Enactment::Applied)
                }
            };

            // (i2) Episode budget check (item 13): does the episode end after this
            // step, and why? Only the hard step cap or the distinct-finalization budget
            // end it. A crash-stop is NOT terminal (the episode continues over the
            // surviving quorum). `step` is this step's 0-based index; `step + 1` is the
            // count.
            let ended: Option<&'static str> = if step + 1 >= steps {
                Some("step_cap")
            } else {
                (observed_finalizations.len() >= finalization_budget).then_some("budget")
            };

            // (j) NEXT-decision Q-state, captured POST-heal + settle: the environment in
            // which the next fault is selected. The horizon tag folds in the remaining
            // container budget AFTER this step (never into the effect novelty above).
            let remaining_next =
                remaining_bucket(finalization_budget, observed_finalizations.len());
            let next_state = (hb_log.summary().fingerprint() ^ tag) ^ horizon_tag(remaining_next);

            // (k) TD update (Input only, `reward` already computed pre-heal). Terminal
            // when the episode ends here (no bootstrap); otherwise bootstrap over the
            // faults legal at NEXT, recomputed from `BYZANTINE_IDX`'s POST-enact lifecycle and
            // switch count (so an amnesia restart or a switch-cap hit does not bootstrap
            // over now-illegal columns). The decode above used the pre-enact `legal`.
            let reward_log = match reward {
                Some(r) => {
                    let role_switches_exhausted_next = multiplexer
                        .as_ref()
                        .is_some_and(|m| m.switches() >= fault::MALLORY_MAX_ROLE_SWITCHES);
                    let legal_next = fault::legal_mask(
                        node0_crashed_now,
                        byz,
                        node0_amnesiac_now,
                        role_switches_exhausted_next,
                    );
                    let campaign = policy::campaign(fault::N_FAULTS);
                    let mut c = campaign.lock();
                    if ended.is_some() {
                        c.policy.learn_terminal(state, action_id, r);
                    } else {
                        c.policy.learn(state, action_id, r, next_state, &legal_next);
                    }
                    format!("{r}")
                }
                None => "n/a".to_string(),
            };

            // (l) Log the full transition. `boundary`/`trigger_*` say why the step
            // ended; `baseline` is the pre-fault honest frontier; `episode_remaining`
            // and `episode_end` expose the budget. `state_desc` is the pre-heal fault
            // effect; `next_state` the post-heal bootstrap state. `generation` /
            // `lifecycle0` track `BYZANTINE_IDX`'s incarnation and lifecycle ("unmanaged" under a
            // byzantine role), making the mid-episode Honest->Amnesiac flip observable.
            let generation = if byz { 0 } else { managed[0].generation() };
            let lifecycle0 = if byz {
                "unmanaged".to_string()
            } else {
                format!("{:?}", managed[0].lifecycle())
            };
            let trigger_node_log = trigger_node.map_or_else(|| "none".to_string(), |x| x.to_string());
            let trigger_view_log = trigger_view.map_or_else(|| "none".to_string(), |x| x.to_string());
            let containers_remaining =
                finalization_budget.saturating_sub(observed_finalizations.len());
            log::push(format!(
                "mallory: chooser={chooser:?} role={} step={step} schedule_byte={schedule_byte} action_id={action_id} fault={fault:?} legal={legal:?} params=[{params}] applied={enactment:?} generation={generation} lifecycle0={lifecycle0} prev_state={state:#018x} next_state={next_state:#018x} state_desc={effect_state:#018x} reward={reward_log} boundary={boundary_label} trigger_node={trigger_node_log} trigger_view={trigger_view_log} baseline={baseline} containers_remaining={containers_remaining} episode_end={} heal={healed} matched={matched_log}",
                current_role.label(),
                ended.unwrap_or("false"),
            ));
            state = next_state;

            // (m) End or continue (item 14).
            if ended.is_some() {
                break;
            }
            step += 1;
        }

        // Episode end: fold this episode's accumulated novelty into the campaign-
        // persistent role bandit so the mutator concentrates on the roles that keep
        // producing novelty, and hand the executed trace to the mutator. Input only,
        // Random never touches the campaign, keeping the A/B baseline campaign-
        // independent. Done before the oracle so a productive-but-panicking episode
        // still credits its role.
        if matches!(chooser, Chooser::Input) {
            let role_reward = episode_reward / executed_steps.max(1) as f64;
            adversary::role_bandit().lock().learn(role, role_reward);
            if let Some(key) = mutator::current_key() {
                mutator::record_trace(key, trace);
            }
        }

        // Episode end: reach the synchronous phase. Heal unconditionally so any
        // last-step fault is cleared and every node, including an isolated
        // `BYZANTINE_IDX`, can reconnect and catch up before the liveness check below.
        // Clear the packet cell too, so every pump is a transparent relay during
        // catch-up.
        topology.heal().await;
        clog::release_all().await;
        packet_cell.clear();
        // Belt-and-suspenders reorder drain: every step-end heal already flushed
        // the step's reorder buffer, so every pump's buffer is empty here. Signal
        // them all anyway so any residual held packet is drained in order rather
        // than stranded; anything not drained is discarded when the pump tasks are
        // dropped at teardown (stale pre-catch-up packets). No wait needed here: the
        // ack is DISCARDED (drop the receiver), held packets drain during the
        // liveness catch-up below.
        for (_, _, tx) in &flush_senders {
            let (ack_tx, _ack_rx) = oneshot::channel();
            let _ = tx.send(ack_tx);
        }

        // Unified "`BYZANTINE_IDX` is Byzantine" flag, read HERE (episode end) so a late
        // amnesia restart correctly flips the excluded set: `BYZANTINE_IDX` is Byzantine iff
        // the episode role owns it as an unmanaged adversary OR it became amnesiac
        // (Running but empty-storage, so it may equivocate). This single flag drives
        // both the safety byzantine set and the liveness exclusion below. Under the
        // Honest role with no amnesia it is false, so all four nodes are honest.
        let node0_amnesiac =
            !byz && matches!(managed[0].lifecycle(), ValidatorLifecycle::Amnesiac);
        let node0_byzantine = byz || node0_amnesiac;

        // Liveness argument (relied on below): the honest nodes always form the
        // N4F0C4 quorum of three. IsolateNodeWindow removes only `BYZANTINE_IDX`, so the
        // other three keep finalizing while `BYZANTINE_IDX` stalls and then catches up
        // post-heal via resolver backfill; PartitionWindow (2-2) leaves neither
        // side a quorum, so all progress stalls during the window and resumes once
        // healed. Under the Honest role a crash-stop permanently removes `BYZANTINE_IDX`
        // (excluded from the liveness watch below) and a durable restart brings it
        // back to catch up like the others. An amnesia restart leaves `BYZANTINE_IDX` Running
        // but Byzantine, so it is excluded from the watch (it may equivocate) while
        // the three honest nodes tolerate it (f = 1). Under a byzantine role `BYZANTINE_IDX`
        // is the unmanaged adversary, never a watch target, and the three honest
        // nodes tolerate it too. Because Mallory heals after every window and again at
        // episode end, no live honest node permanently wedges, every one reaches
        // `required_containers`.

        // Post-heal liveness over the LIVE honest managed validators (by position).
        // Keep only nodes still `Running`: a crash-stopped node (no engine) and an
        // amnesiac node (Running but Byzantine, excluded because it may equivocate)
        // are both filtered out, `Crashed` and `Amnesiac` are distinct from
        // `Running`, so both are excluded here. Under a byzantine role `BYZANTINE_IDX` is not
        // managed, so it never joins this watch. Together the excluded set is at most
        // {`BYZANTINE_IDX`}. A crash-stopped node stays in the safety set below via its
        // retained reporter; an amnesiac node is Byzantine and excluded from safety.
        let live_positions: Vec<usize> = (0..managed.len())
            .filter(|&k| matches!(managed[k].lifecycle(), ValidatorLifecycle::Running))
            .collect();
        let mut watch_targets: Vec<(usize, usize, u64)> = Vec::with_capacity(live_positions.len());
        let mut watcher_inputs = Vec::with_capacity(live_positions.len());
        for &k in &live_positions {
            let node = honest_indices[k];
            let (latest, monitor): (View, ViewReceiver<View>) = reporters[k].subscribe().await;
            watch_targets.push((k, node, latest.get()));
            watcher_inputs.push((node, latest, monitor));
        }
        // Require post-heal PROGRESS, not just the absolute frontier: after a
        // full episode the honest nodes are already well past `required_containers`,
        // so a node wedged by the LAST fault/heal/restart would pass instantly against
        // it. Instead every live correct node must reach one view past the HIGHEST
        // pre-heal frontier, proving it caught up. The target never drops below
        // `required_containers` (a very short episode) and stays there on overflow.
        let max_baseline = watch_targets
            .iter()
            .map(|&(_, _, baseline)| baseline)
            .max()
            .unwrap_or(0);
        let target = liveness_target(required_containers, max_baseline);
        let mut watchers = Vec::with_capacity(watcher_inputs.len());
        for (node, mut latest, mut monitor) in watcher_inputs {
            watchers.push(
                context
                    .child("mallory_liveness_watcher")
                    .with_attribute("index", node)
                    .spawn(move |_| async move {
                        while latest.get() < target {
                            let Some(next) = monitor.recv().await else {
                                return false;
                            };
                            latest = next;
                        }
                        true
                    }),
            );
        }
        let live = select! {
            results = join_all(watchers) => {
                results.iter().all(|r| matches!(r, Ok(true)))
            },
            _ = context.sleep(MALLORY_LIVENESS_WINDOW) => false,
        };
        if !live {
            let mut diag = String::new();
            for &(k, node, baseline) in &watch_targets {
                let (latest, _): (View, ViewReceiver<View>) = reporters[k].subscribe().await;
                let _ = write!(
                    diag,
                    " node{node}={{baseline={baseline} current={}}}",
                    latest.get()
                );
            }
            panic!(
                "mallory: no post-episode liveness within {MALLORY_LIVENESS_WINDOW:?} (target={target} required_containers={required_containers} max_baseline={max_baseline});{diag}"
            );
        }

        // Safety invariants over the honest reporters. `BYZANTINE_IDX`'s equivocation is
        // excluded from the vote-equivocation check exactly when it is Byzantine
        // (`node0_byzantine`): under a byzantine role its forged votes are recorded
        // in the honest reporters' vote maps, and post-amnesia its empty-storage
        // double-votes are too, `check_recorded_vote_invariants_with_byzantine(&{0}, ...)`
        // excludes both by sender identity across all reporters (the byzzfuzz
        // treatment). When `BYZANTINE_IDX` is honest (Honest role, no amnesia) the set is
        // empty and a crash-stopped node's retained reporter is safety-checked like
        // any other, a crashed node is NOT Byzantine (it never equivocated), so it
        // is excluded from liveness but not from the safety set. This is the same
        // unified flag used by the liveness exclusion, so a mid-episode amnesia flip
        // consistently drops `BYZANTINE_IDX` from BOTH sets.
        let byzantine: HashSet<usize> = if node0_byzantine {
            std::iter::once(BYZANTINE_IDX).collect()
        } else {
            HashSet::new()
        };
        // Vote/fault observers also include the current post-restart reporter
        // instances: an amnesia restart swaps BYZANTINE_IDX's reporter after
        // `reporters` was captured, and the fresh instance may be the sole
        // observer of evidence against correct signers (re-checking a shared
        // instance twice is harmless). State extraction keeps the original
        // capture only: the fresh incarnation belongs to a Byzantine node and
        // must not feed the honest-reporter invariants.
        let recordings: Vec<_> = reporters
            .iter()
            .map(|reporter| reporter.recording().clone())
            .collect();
        let mut observers = recordings.clone();
        observers.extend(managed.iter().map(|m| m.reporter().recording().clone()));
        invariants::check_no_invalid_certificates(
            &recordings
                .iter()
                .filter(|recording| {
                    !byzantine.contains(&usize::from(
                        recording.me().expect("an honest engine signs"),
                    ))
                })
                .cloned()
                .collect::<Vec<_>>(),
        );
        // A corrupt packet fault mutates the packets of `BYZANTINE_IDX` under every
        // role, so once one did, its peers may block it, or report an unverifiable
        // fault naming it, even when it runs honestly. A run in which no corruption
        // matched judges it like any other participant.
        let mut corrupted = byzantine.clone();
        if corruption_matched {
            corrupted.insert(BYZANTINE_IDX);
        }
        #[cfg(test)]
        {
            let mut forged = context.child("forged");
            tests::plant_observations::<P, _>(&mut forged, &oracle, &participants, &mut observers);
        }
        invariants::check_recorded_vote_invariants_with_corrupted(
            &byzantine,
            &corrupted,
            P::elector(term_length, input.optimistic_views),
            Epoch::new(commonware_consensus_fuzz_core::EPOCH),
            term_length,
            input.optimistic_views,
            input.handoff,
            &observers,
        );
        // An amnesiac `BYZANTINE_IDX` ran honestly up to its amnesia restart: what
        // every reporter held then is judged with every participant honest, so a
        // double vote or a bad certificate of that honest part still fails the run.
        // Only a corrupt packet fault can have touched its packets then.
        if let Some((honest, matched_then, returned_then)) = honest_until_amnesia {
            invariants::check_engines_running(
                &returned_then.then_some(BYZANTINE_IDX).into_iter().collect::<Vec<_>>(),
            );
            let corrupted_then: HashSet<usize> =
                matched_then.then_some(BYZANTINE_IDX).into_iter().collect();
            invariants::check_no_invalid_certificates(&honest);
            invariants::check_history(term_length, input.handoff, &honest);
            invariants::check_recorded_vote_invariants_with_corrupted(
                &HashSet::new(),
                &corrupted_then,
                P::elector(term_length, input.optimistic_views),
                Epoch::new(commonware_consensus_fuzz_core::EPOCH),
                term_length,
                input.optimistic_views,
                input.handoff,
                &honest,
            );
        }
        invariants::check_history(
            term_length,
            input.handoff,
            &recordings
                .iter()
                .filter(|recording| {
                    !byzantine.contains(&usize::from(
                        recording.me().expect("an honest engine signs"),
                    ))
                })
                .cloned()
                .collect::<Vec<_>>(),
        );
        crate::check_managed_engines(
            managed
                .iter_mut()
                .filter(|validator| !byzantine.contains(&validator.idx())),
        );
        let states = invariants::extract(summaries(&recordings), config.n as usize);
        invariants::check::<P>(config, term_length, input.optimistic_views, states);
        crate::check_honest_blocks_with_corrupted(&oracle, &participants, &byzantine, &corrupted)
            .await;
    });
    #[cfg(test)]
    tests::record_hb_summary(hb_log_for_test.summary());
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::Encode as _;
    use commonware_consensus::{
        Automaton as _, Handoff,
        simplex::{
            ForwardPolicy,
            mocks::application,
            types::{Certificate, Context, Nullification, Nullify},
        },
        types::{Round, TermLength},
    };
    use commonware_consensus_fuzz_core::{
        BlockFilterChoice, CertifyChoice, FuzzInput, N4F0C4, ReporterWiring, block_relay,
        disrupter,
        simplex::{
            SimplexCertificateMock, SimplexCertificateMockCountingRestarts, restart_schemes,
        },
        strategy::StrategyChoice,
        utils::Partition,
    };
    use commonware_cryptography::Sha256;
    use commonware_p2p::{Recipients, Sender as _};
    use commonware_parallel::Sequential;
    use commonware_utils::non_empty;
    use std::num::NonZeroUsize;

    thread_local! {
        /// Makes every corrupt packet fault sampled on this thread corrupt the
        /// votes `BYZANTINE_IDX` sends to node 1, as many as the fault allows.
        static PIN_CORRUPTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Makes the next run on this thread plant, before its checks, a block
        /// of node 0 by node 1.
        static PLANT_BLOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Makes the next run on this thread plant, before its checks, an
        /// unverifiable accusation naming node 0 in node 1's reporter.
        static PLANT_ACCUSATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Makes the next amnesia restart of node 0 on this thread plant, just
        /// before it, an unverifiable accusation naming node 0 in node 1's
        /// reporter.
        pub(super) static ACCUSATION_BEFORE_AMNESIA: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Happens-before summary from the last completed episode on this thread.
        static LAST_HB_SUMMARY: std::cell::RefCell<Option<happens_before::Summary>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn record_hb_summary(summary: happens_before::Summary) {
        LAST_HB_SUMMARY.with(|cell| *cell.borrow_mut() = Some(summary));
    }

    fn take_hb_summary() -> Option<happens_before::Summary> {
        LAST_HB_SUMMARY.with(|cell| cell.borrow_mut().take())
    }

    /// `plan`, or while [`PIN_CORRUPTION`] is set and `plan` corrupts packets,
    /// the corruption of node 1's vote pump.
    pub(super) fn pinned_corruption_or(plan: fault::FaultPlan) -> fault::FaultPlan {
        match plan {
            fault::FaultPlan::PacketCorrupt { offset, mask, .. } if PIN_CORRUPTION.get() => {
                fault::FaultPlan::PacketCorrupt {
                    node: 1,
                    channel: SniffChannel::Vote,
                    count: fault::PACKET_CORRUPT_MAX,
                    offset,
                    mask,
                }
            }
            plan => plan,
        }
    }

    /// Places the observations of [`PLANT_BLOCK`] and [`PLANT_ACCUSATION`],
    /// once each.
    pub(super) fn plant_observations<P, R>(
        context: &mut deterministic::Context,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        observers: &mut [R],
    ) where
        P: Simplex,
        R: commonware_consensus::Reporter<
                Activity = commonware_consensus::simplex::types::Activity<P::Scheme, Sha256Digest>,
            >,
    {
        if PLANT_BLOCK.take() {
            let mut control = oracle.control(participants[1].clone());
            #[allow(clippy::disallowed_methods, reason = "a planted fault")]
            let _ =
                commonware_p2p::Blocker::block(&mut control, participants[BYZANTINE_IDX].clone());
        }
        if PLANT_ACCUSATION.take() {
            crate::tests::forge_accusation::<P, _>(context, &mut observers[1], BYZANTINE_IDX);
        }
    }

    /// Runs a short episode of `input` with the given plants, and returns its
    /// panic message, if any, and its decision log.
    fn planted_run(
        input: FuzzInput,
        block: bool,
        accusation: bool,
        pin: bool,
    ) -> (Option<String>, Vec<String>) {
        PLANT_BLOCK.set(block);
        PLANT_ACCUSATION.set(accusation);
        PIN_CORRUPTION.set(pin);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_with::<SimplexCertificateMock>(input, Chooser::Input, TEST_STEPS);
        }));
        PLANT_BLOCK.set(false);
        PLANT_ACCUSATION.set(false);
        PIN_CORRUPTION.set(false);
        let message = result.err().map(|payload| {
            payload
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default()
        });
        (message, log::take())
    }

    /// A live control of the honest-block check of a clean Honest episode
    /// (Honest role, no fault): node 1 blocks node 0, whose packets nothing
    /// corrupted.
    #[test]
    fn a_block_of_node_0_fails_a_clean_honest_episode() {
        let (message, _) = planted_run(mallory_input(1), true, false, false);
        let message = message.expect("a block of an honest node 0 must fail the run");
        assert!(
            message.starts_with(crate::invariants::HONEST_BLOCK),
            "{message}"
        );
    }

    /// A live control of the honest-accusation check of a clean Honest episode:
    /// node 1's reporter holds an unverifiable accusation naming node 0, whose
    /// packets nothing corrupted.
    #[test]
    fn an_accusation_of_node_0_fails_a_clean_honest_episode() {
        let (message, _) = planted_run(mallory_input(1), false, true, false);
        let message = message.expect("an accusation of an honest node 0 must fail the run");
        assert!(
            message.starts_with(crate::invariants::HONEST_ACCUSE),
            "{message}"
        );
    }

    /// A live control of judging node 0 for the time it was honest: just
    /// before its amnesia restart, node 1's reporter holds an unverifiable
    /// accusation naming node 0, whose packets nothing corrupted. Node 0 is
    /// Byzantine by the end of the run, so only the check of what the reporters
    /// held before the restart can fail it.
    #[test]
    fn an_accusation_of_node_0_before_its_amnesia_fails_the_run() {
        let honest = fault::legal_mask(false, false, false, false);
        let actions = [
            schedule::encode_action(fault::Fault::NoFault.id(), &honest),
            schedule::encode_action(fault::Fault::AmnesiaRestart.id(), &honest),
        ];
        let mut input = mallory_input_with_actions(1, &actions);
        input.required_containers = 4;
        ACCUSATION_BEFORE_AMNESIA.set(true);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_with::<SimplexCertificateMock>(input, Chooser::Input, TEST_STEPS);
        }));
        ACCUSATION_BEFORE_AMNESIA.set(false);
        let _ = log::take();
        let message = result
            .err()
            .and_then(|payload| {
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            })
            .expect("an accusation of node 0 while honest must fail the run");
        assert!(
            message.starts_with(crate::invariants::HONEST_ACCUSE),
            "{message}"
        );
    }

    /// Once a corrupt packet fault has mutated node 0's packets, a block of
    /// node 0 and an unverifiable accusation naming it are not judged. The
    /// fault is pinned to the votes node 0 sends node 1, and the decision log
    /// shows that it matched.
    #[test]
    fn a_matched_corruption_exempts_node_0() {
        let honest = fault::legal_mask(false, false, false, false);
        let actions = [schedule::encode_action(
            fault::Fault::PacketCorrupt.id(),
            &honest,
        )];
        let (message, log) = planted_run(mallory_input_with_actions(1, &actions), true, true, true);
        assert!(
            log.iter()
                .any(|line| line.contains("fault=PacketCorrupt") && line.contains("matched=true")),
            "the pinned corruption must match: {log:#?}"
        );
        assert_eq!(message, None);
    }

    /// Episode length the ignored integration tests run. Short (versus the
    /// production [`MALLORY_EPISODE_STEPS`]) so a full deterministic episode,
    /// runtime, window, healing, liveness, and invariants, finishes in seconds
    /// while still exercising isolation catch-up, partition stall, and packet
    /// drop/delay. Paired with `required_containers = 2` in [`mallory_input`].
    const TEST_STEPS: usize = 3;

    /// A test input whose schedule prefix is the zero schedule (Honest role, NoFault
    /// every step) and whose entropy tail starts with `seed`, so the runtime RNG
    /// varies per seed while the schedule stays fixed unless a test writes one via
    /// [`mallory_input_with_actions`].
    fn mallory_input(seed: u64) -> FuzzInput {
        let mut entropy = seed.to_le_bytes().to_vec();
        entropy.extend_from_slice(&[0x5au8; 88]);
        let mut raw_bytes = vec![0u8; schedule::SCHEDULE_LEN];
        raw_bytes.extend_from_slice(&entropy);
        FuzzInput {
            tape: entropy,
            raw_bytes,
            required_containers: 2,
            term_length: TermLength::ONE,
            optimistic_views: commonware_consensus::types::ViewDelta::zero(),
            slow_certifiers: false,
            handoff: Handoff::Wait,
            degraded_network: false,
            degraded_victim: N4F0C4.n as usize - 1,
            configuration: N4F0C4,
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

    /// [`mallory_input`] with the given schedule action bytes written over the
    /// prefix (see [`schedule`]); the role byte and the entropy tail are unchanged.
    fn mallory_input_with_actions(seed: u64, actions: &[u8]) -> FuzzInput {
        let mut input = mallory_input(seed);
        for (step, &byte) in actions.iter().enumerate().take(schedule::SCHEDULE_STEPS) {
            input.raw_bytes[1 + step] = byte;
        }
        input
    }

    /// Run a short episode with the role taken as production does, tolerating a
    /// panic so a same-seed outcome is captured identically, and drain the decision
    /// log.
    fn mallory_trace(input: FuzzInput, chooser: Chooser) -> (bool, Vec<String>) {
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_with::<SimplexCertificateMock>(input, chooser, TEST_STEPS);
        }))
        .is_ok();
        (ok, log::take())
    }

    /// The decision log with its campaign-dependent `reward=` tokens removed: the
    /// behavior an input must reproduce regardless of what the campaign has learned.
    fn behavior(log: &[String]) -> Vec<String> {
        log.iter()
            .map(|line| {
                line.split(' ')
                    .filter(|token| !token.starts_with("reward="))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    }

    /// The Disrupter role, spawned as an episode spawns it, hands the block of a
    /// proposal it builds on genesis to the honest applications: led by a
    /// forced plan, it proposes for view 2 on the genesis block once it sees a
    /// nullification of view 1, the block arrives on an honest participant's
    /// mock relay, and that participant's mock application verifies it as the
    /// Disrupter's proposal on genesis.
    #[test]
    fn the_disrupter_role_hands_a_verifiable_genesis_block_to_an_honest_application() {
        let _plan = disrupter::force(disrupter::Plan {
            always_active: true,
            noise: false,
            lead: true,
            receivers: disrupter::Receivers::Both,
            join: false,
        });
        let input = mallory_input(1);
        deterministic::Runner::default().start(|mut context| async move {
            let (_oracle, participants, schemes, mut registrations) =
                commonware_consensus_fuzz_core::setup_network::<SimplexCertificateMock>(
                    &mut context,
                    &input,
                )
                .await;
            let relay = Arc::new(relay::Relay::<Sha256Digest, _>::new());
            let honest = participants[1].clone();
            let mut observed = relay.register(honest.clone());
            let (application, mut mailbox) = application::Application::<_, Sha256, _>::new(
                context.child("honest_application"),
                application::Config {
                    relay: relay.clone(),
                    me: honest,
                    propose_latency: (1.0, 0.0),
                    verify_latency: (1.0, 0.0),
                    certify_latency: (1.0, 0.0),
                    should_certify: application::Certifier::Always,
                },
            );
            application.start();
            let byzantine = participants[BYZANTINE_IDX].clone();
            let term_length = SimplexCertificateMock::effective_term_length(input.term_length);
            let _adversary = adversary::spawn_adversary::<SimplexCertificateMock>(
                adversary::AdversaryRole::Disrupter,
                context.child("adversary"),
                schemes[BYZANTINE_IDX].clone(),
                input.required_containers,
                relay.clone(),
                SimplexCertificateMock::elector(term_length, input.optimistic_views),
                registrations.remove(&byzantine).expect("registered"),
            );

            // An honest quorum nullifies view 1, so view 2 builds on genesis.
            let epoch = Epoch::new(commonware_consensus_fuzz_core::EPOCH);
            let nullifies: Vec<_> = schemes[1..]
                .iter()
                .map(|scheme| {
                    Nullify::sign::<Sha256Digest>(scheme, Round::new(epoch, View::new(1)))
                        .expect("a participant signs")
                })
                .collect();
            let nullification = Certificate::<
                <SimplexCertificateMock as Simplex>::Scheme,
                Sha256Digest,
            >::Nullification(
                Nullification::from_nullifies(&schemes[1], non_empty![@&nullifies], &Sequential)
                    .expect("a quorum"),
            )
            .encode();
            let (_, (mut certificates, _), _) =
                registrations.remove(&participants[2]).expect("registered");
            assert_eq!(
                certificates.send(Recipients::One(byzantine.clone()), nullification, true),
                vec![byzantine.clone()]
            );

            let (payload, contents) = select! {
                block = observed.recv() => block.expect("the relay stays open"),
                _ = context.sleep(Duration::from_secs(60)) => {
                    panic!("no Disrupter block reached the honest relay")
                },
            };
            let view = block_relay::mock_block_view(&contents).expect("a mock block");
            assert_eq!(view, View::new(2));
            let genesis = application::genesis::<Sha256>(epoch);
            let verified = mailbox
                .verify(
                    Context {
                        round: Round::new(epoch, view),
                        leader: byzantine,
                        parent: (View::zero(), genesis),
                    },
                    payload,
                )
                .await
                .await
                .expect("an answer");
            assert!(
                verified,
                "the honest application rejects the Disrupter's block"
            );
        });
    }

    /// An Honest episode that restarts node 0 durably, which judges its voter journal
    /// before the replay (`check_durable_restart`) and rebuilds its scheme through
    /// `Simplex::restart_scheme`, then on fresh storage, which does neither. Both
    /// restarts hold the oracle.
    #[test]
    fn durable_then_amnesiac_restart_holds_the_oracle() {
        let honest = fault::legal_mask(false, false, false, false);
        // A first quiet step lets node 0 vote before the durable restart judges it.
        let actions = [
            schedule::encode_action(fault::Fault::NoFault.id(), &honest),
            schedule::encode_action(fault::Fault::CrashRestartDurable.id(), &honest),
            schedule::encode_action(fault::Fault::AmnesiaRestart.id(), &honest),
        ];
        let mut input = mallory_input_with_actions(1, &actions);
        input.required_containers = 4;
        // The input chooser enacts the schedule whatever the campaign learned.
        let rebuilt = restart_schemes();
        run_with::<SimplexCertificateMockCountingRestarts>(input, Chooser::Input, TEST_STEPS);
        let rebuilt = restart_schemes() - rebuilt;
        let log = log::take();
        for fault in ["fault=CrashRestartDurable", "fault=AmnesiaRestart"] {
            assert!(
                log.iter()
                    .any(|line| line.contains(fault) && line.contains("applied=Applied")),
                "the episode must apply {fault}: {log:#?}"
            );
        }
        assert_eq!(rebuilt, 1, "only the durable restart rebuilds the scheme");
        let summary = take_hb_summary().expect("mallory episode must record hb summary");
        assert_eq!(
            summary.node_count(),
            4,
            "all four honest validators tracked"
        );
        let toks = summary.tokens();
        assert!(
            toks.iter().any(|t| t.contains("proc_")),
            "expected tracing certificate-processing tokens in mallory hb_log, got {toks:?}"
        );
        assert!(
            toks.iter().any(|t| t.contains("send_notarize")),
            "expected tracing send_notarize tokens in mallory hb_log, got {toks:?}"
        );
    }

    #[test]
    fn select_helpers_only_return_legal_ids() {
        // Both selection helpers must respect the legal mask: the masked-softmax
        // path (the mutator's, over a parent's recorded trace states) is exercised
        // over a seeded Q-row; the uniform path (Random's) over the same mask. Pure
        // (no runtime), so this stays in the fast suite.
        let legal = fault::legal_mask(false, false, false, false);
        let mut policy = policy::QPolicy::new(fault::N_FAULTS);
        policy.learn_terminal(0, 0, 5.0);
        let mut rng = FuzzRng::new(vec![0x9e, 0x37, 0x79, 0xb9, 0x7f, 0x4a, 0x7c, 0x15]);
        for _ in 0..64 {
            let learned = policy.select(0, &legal, &mut rng);
            assert!(legal[learned], "softmax select must return a legal id");
            let random = select_uniform_legal(&legal, &mut rng);
            assert!(legal[random], "uniform select must return a legal id");
        }
    }

    #[test]
    fn liveness_target_requires_progress_past_the_frontier() {
        // The post-heal target is one view past the HIGHEST pre-heal frontier, so
        // a node wedged by the last fault/heal/restart cannot pass by sitting at the
        // frontier; it never drops below required_containers, and stays there on
        // overflow.
        assert_eq!(liveness_target(2, 10), 11, "one view past the frontier");
        assert_eq!(
            liveness_target(20, 10),
            20,
            "never below required_containers"
        );
        assert_eq!(
            liveness_target(2, u64::MAX),
            2,
            "overflow keeps required_containers"
        );
        assert_eq!(
            liveness_target(0, 0),
            1,
            "an empty frontier still demands one view of progress"
        );
    }

    #[test]
    fn env_tag_separates_post_amnesia_and_post_crash_from_every_other_environment() {
        use adversary::AdversaryRole::Honest;
        // The amnesia and crashed bits each key a distinct Q-state / novelty slot, so a
        // post-amnesia or post-crash `BYZANTINE_IDX` no longer aliases the pre-fault Honest
        // environment, each other, or any role.
        assert_ne!(AMNESIA_TAG, 0, "the amnesia tag must be nonzero");
        assert_ne!(CRASHED_TAG, 0, "the crashed tag must be nonzero");
        assert_ne!(AMNESIA_TAG, CRASHED_TAG, "amnesia and crashed must differ");
        assert_eq!(
            env_tag(Honest, false, false),
            Honest.tag(),
            "neither bit reduces to the role tag"
        );
        let amnesiac = env_tag(Honest, true, false);
        let crashed = env_tag(Honest, false, true);
        assert_ne!(
            amnesiac,
            env_tag(Honest, false, false),
            "amnesia differs from Honest"
        );
        assert_ne!(
            crashed,
            env_tag(Honest, false, false),
            "crashed differs from Honest"
        );
        assert_ne!(amnesiac, crashed, "amnesia and crashed key different rows");
        for role in [
            Honest,
            adversary::AdversaryRole::Disrupter,
            adversary::AdversaryRole::Conflicter,
            adversary::AdversaryRole::Nuller,
            adversary::AdversaryRole::Equivocator,
            adversary::AdversaryRole::Impersonator,
            adversary::AdversaryRole::Outdated,
            adversary::AdversaryRole::NullifyOnly,
        ] {
            assert_ne!(
                amnesiac,
                env_tag(role, false, false),
                "post-amnesia must not alias {role:?}"
            );
            assert_ne!(
                crashed,
                env_tag(role, false, false),
                "post-crash must not alias {role:?}"
            );
            assert_ne!(
                role.tag(),
                AMNESIA_TAG,
                "{role:?} tag must differ from AMNESIA_TAG"
            );
            assert_ne!(
                role.tag(),
                CRASHED_TAG,
                "{role:?} tag must differ from CRASHED_TAG"
            );
        }
    }

    #[test]
    fn enactment_accounts_lifecycle_applied_and_ineffective_packet_noeffect() {
        // A lifecycle fault always logs Applied; a packet fault that matched no packet
        // logs NoEffect; NoFault is NoEffect.
        let loss = fault::FaultPlan::PacketLoss {
            node: 1,
            channel: crate::SniffChannel::Vote,
            drop_count: 3,
        };
        assert_eq!(
            enactment_of(&loss, true),
            Enactment::Applied,
            "a packet fault that matched is Applied"
        );
        assert_eq!(
            enactment_of(&loss, false),
            Enactment::NoEffect,
            "a packet fault that matched nothing is NoEffect"
        );
        for plan in [
            fault::FaultPlan::CrashStop,
            fault::FaultPlan::CrashRestartDurable,
            fault::FaultPlan::AmnesiaRestart,
            fault::FaultPlan::IsolateByzantine,
        ] {
            assert_eq!(
                enactment_of(&plan, false),
                Enactment::Applied,
                "{plan:?} always takes effect"
            );
        }
        assert_eq!(
            enactment_of(&fault::FaultPlan::None, false),
            Enactment::NoEffect,
            "NoFault is NoEffect"
        );
    }

    #[test]
    fn amnesia_bootstrap_mask_excludes_lifecycle_columns() {
        // The runner recomputes the NEXT-state legal mask from `BYZANTINE_IDX`'s POST-enact
        // lifecycle and passes THAT as the TD bootstrap mask. After an amnesia restart
        // that mask must exclude the three lifecycle columns the pre-enact running mask
        // includes, so the bootstrap max cannot span a now-illegal lifecycle fault.
        let running = fault::legal_mask(false, false, false, false);
        let amnesiac = fault::legal_mask(false, false, true, false);
        for id in [
            fault::Fault::CrashStop.id(),
            fault::Fault::CrashRestartDurable.id(),
            fault::Fault::AmnesiaRestart.id(),
        ] {
            assert!(
                running[id],
                "lifecycle columns are legal pre-enact (running)"
            );
            assert!(
                !amnesiac[id],
                "lifecycle columns must be excluded from the post-amnesia bootstrap mask"
            );
        }
        // The two masks differ EXACTLY on the lifecycle columns, so the fix changes
        // the bootstrap only for amnesia and leaves every other step untouched.
        for id in 0..fault::N_FAULTS {
            let is_lifecycle = matches!(
                fault::Fault::from_id(id),
                fault::Fault::CrashStop
                    | fault::Fault::CrashRestartDurable
                    | fault::Fault::AmnesiaRestart
            );
            assert_eq!(
                running[id] != amnesiac[id],
                is_lifecycle,
                "masks differ exactly on lifecycle columns (id {id})"
            );
        }
    }

    // Full deterministic episodes (runtime + window + liveness + invariants);
    // ignored so the default `just test` stays fast. Run with `--ignored`.

    /// A/B baseline: both choosers share the setup, catalog, window, healing, and
    /// oracle. Each must complete (which means its safety and liveness invariants
    /// held). Random never touches the campaign, so a fixed seed must produce a
    /// byte-identical decision log; that same-seed determinism is the property
    /// Mallory relies on to attribute any input-vs-random divergence to the
    /// schedule bytes rather than to any runtime selection. It must survive the
    /// packet-fault pumps: the pumps draw no
    /// randomness and apply a deterministic, param-driven transform, so the two
    /// same-seed Random runs stay byte-identical with the pump inserted. The Input
    /// chooser must replay the same way even though its first run moved the
    /// campaign: the schedule is in the input, never in the campaign.
    #[test]
    #[ignore]
    fn input_random_ab_baseline() {
        policy::reset_campaign(fault::N_FAULTS);
        adversary::reset_role_bandit();
        // Delay, corrupt, reorder: three packet faults through the pump.
        let actions = [3u8, 5, 7];
        for seed in [1u64, 2, 3] {
            let (input_ok_a, input_log_a) =
                mallory_trace(mallory_input_with_actions(seed, &actions), Chooser::Input);
            let (input_ok_b, input_log_b) =
                mallory_trace(mallory_input_with_actions(seed, &actions), Chooser::Input);
            assert!(
                input_ok_a && input_ok_b,
                "input chooser must complete and hold invariants (seed {seed})"
            );
            assert!(
                !input_log_a.is_empty(),
                "the decision log must record the input episode (seed {seed})"
            );
            assert_eq!(
                behavior(&input_log_a),
                behavior(&input_log_b),
                "input chooser: a replay must reproduce the episode regardless of the campaign (seed {seed})"
            );

            let (random_ok_a, random_log_a) = mallory_trace(mallory_input(seed), Chooser::Random);
            let (random_ok_b, random_log_b) = mallory_trace(mallory_input(seed), Chooser::Random);
            assert!(
                random_ok_a && random_ok_b,
                "random chooser must complete and hold invariants (seed {seed})"
            );
            assert_eq!(
                random_log_a, random_log_b,
                "random chooser: a fixed seed must produce a byte-identical decision log (seed {seed})"
            );
        }
    }

    /// The reactive container flow completes and holds the SAME liveness/safety oracle,
    /// and every step records a reactive boundary (finalization or timeout). Uses the
    /// campaign-independent [`Chooser::Random`] so the test is hermetic (no Q-table
    /// mutation) and isolates the episode flow from the chooser.
    #[test]
    #[ignore]
    fn container_flow_completes_and_holds_the_oracle() {
        for seed in [1u64, 2, 3] {
            let (ok, logv) = mallory_trace(mallory_input(seed), Chooser::Random);
            assert!(
                ok,
                "the episode must complete and hold the oracle (seed {seed})"
            );
            assert!(
                !logv.is_empty()
                    && logv
                        .iter()
                        .all(|l| l.contains("boundary=finalization")
                            || l.contains("boundary=timeout")),
                "every step must record a reactive boundary (seed {seed}): {logv:?}"
            );
        }
    }

    /// Smoke: input-chooser episodes complete (liveness + safety oracle pass), the
    /// campaign Q-table gains a row, and the episode-level role bandit learns a
    /// nonzero arm, so the mutator they feed has something to steer with. A nonzero
    /// Q-table implies some step scored a non-novel (negative) reward, whose episode
    /// therefore accumulated a nonzero productivity total for its role, so a learning
    /// campaign moves the bandit off its uniform start.
    #[test]
    #[ignore]
    fn run_mallory_smoke_completes_and_learns() {
        policy::reset_campaign(fault::N_FAULTS);
        adversary::reset_role_bandit();
        // Isolate, partition, loss: the same schedule under every seed, so the
        // view-relative fingerprints recur across episodes and score non-novel.
        let actions = [1u8, 2, 4];
        for seed in [1u64, 2, 3] {
            run_with::<SimplexCertificateMock>(
                mallory_input_with_actions(seed, &actions),
                Chooser::Input,
                TEST_STEPS,
            );
        }
        assert!(
            !policy::campaign(fault::N_FAULTS).lock().policy.is_empty(),
            "input-chooser episodes must populate the campaign Q-table"
        );
        assert!(
            !adversary::role_bandit().lock().is_empty(),
            "input-chooser episodes must move the role bandit off its uniform start"
        );
    }

    /// Acceptance criterion 3 (structural): the role is a MUTABLE Q-state component.
    /// The runner folds `env_tag(current_role, ..)` into every Q-state / novelty
    /// fingerprint, and each of the seven Byzantine roles has a distinct tag, so a
    /// SwapByzantineRole swap changes the role component of the key, the post-switch steps key
    /// a distinct role region of the MDP.
    #[test]
    fn swap_byzantine_role_changes_the_q_state_role_component() {
        let byz = [
            adversary::AdversaryRole::Disrupter,
            adversary::AdversaryRole::Conflicter,
            adversary::AdversaryRole::Nuller,
            adversary::AdversaryRole::Equivocator,
            adversary::AdversaryRole::Impersonator,
            adversary::AdversaryRole::Outdated,
            adversary::AdversaryRole::NullifyOnly,
        ];
        for (i, a) in byz.iter().enumerate() {
            for b in &byz[i + 1..] {
                assert_ne!(
                    env_tag(*a, false, false),
                    env_tag(*b, false, false),
                    "a {a:?}<->{b:?} switch must change the Q-state role component"
                );
            }
        }
    }

    /// Acceptance criterion 3 (learned): a campaign that runs byzantine episodes
    /// enacting `SwapByzantineRole` moves its Q-column off zero, i.e. it learns a
    /// NON-ZERO Q-value for some `(state, SwapByzantineRole)` entry. Reuses the smoke
    /// seam (run input episodes, then inspect the campaign): with `BYZANTINE_IDX` pinned
    /// to a Byzantine role the schedule below selects SwapByzantineRole every step
    /// until the switch cap, and by the later episodes the recurring view-relative
    /// fingerprints are non-novel, giving a nonzero reward that moves the column.
    #[test]
    #[ignore]
    fn learned_swap_byzantine_role_learns_a_nonzero_qvalue() {
        policy::reset_campaign(fault::N_FAULTS);
        adversary::reset_role_bandit();
        let legal = fault::legal_mask(false, true, false, false);
        let swap = schedule::encode_action(fault::Fault::SwapByzantineRole.id(), &legal);
        for seed in 1u64..=8 {
            run_inner::<SimplexCertificateMock>(
                mallory_input_with_actions(seed, &[swap; schedule::SCHEDULE_STEPS]),
                Chooser::Input,
                MALLORY_EPISODE_STEPS,
                Some(adversary::AdversaryRole::Disrupter),
            );
        }
        assert!(
            !policy::campaign(fault::N_FAULTS)
                .lock()
                .policy
                .action_column_is_empty(fault::Fault::SwapByzantineRole.id()),
            "a learned byzantine campaign must learn a nonzero (state, SwapByzantineRole) Q-value"
        );
    }
}
