//! Unified three-phase GST heal barrier and post-GST liveness gate (I16).
//!
//! Mirrors the consensus fuzzers' three-phase GST and progress-gate model
//! without adding a crate dependency (R16):
//!
//! - **Phase 0 (Lead-in)** and **Phase 1 (Fault phase)** run under the driver's
//!   bounded schedule until GST, when zero nodes are down and every baseline
//!   link is healthy.
//! - **Phase 2 (Heal and post-GST recovery)** enters [`end_fault_phase`]:
//!   under [`HealMode::Progress`], it waits for pre-GST in-flight messages
//!   ([`longest_latency`]) plus [`PROCESSING_ALLOWANCE`] so pre-GST
//!   finalizations land in the baselines rather than counting as post-GST
//!   progress, then reads fresh per-node baselines from `Application::finalized`
//!   (`EngineObservations::max_applied`) and computes
//!   `max(global_max + 1, required)` via [`TargetPolicy::AdvanceGlobalMax`].
//!   [`wait_post_gst`] races per-node waiters against a separate timer-aware
//!   window counted from GST. Missing the window returns [`WaitResult::Stalled`]
//!   so callers run end-of-run safety checks before [`WaitResult::finish`]
//!   panics with `I16 violated`. A node that is waited for but not watched
//!   ([`Watch::unwatched`]) fails nothing, and holds the wait open until at
//!   most [`SAFETY_TAIL_WINDOW`] or the window after GST, whichever is
//!   shorter.
//! - Under [`HealMode::SafetyOnly`], baselines are read immediately, no
//!   liveness panic can fire, and the skipped reason is recorded explicitly on
//!   [`super::runner::RunReport`]. A node marked
//!   [`Watch::fresh_in_safety_tail`] (one that restarted or joined late) is
//!   waited for until it applies one height above its baseline or until
//!   [`SAFETY_TAIL_WINDOW`] passes, so the end-of-run safety checks see its
//!   post-restart state and not only the heights it replayed.
//!
//! [`classify_prune_mode`] picks the mode of an all-correct run from its
//! network faults, its pruning and the nodes that can fall behind the prune
//! floor in Phase 1 ([`prune_vulnerable`]).

use super::{
    PublicKey,
    invariants::EngineObservations,
    knobs::{ClusterSettings, WindowScale},
    runner::{self, Outcome, RestartEvent},
    stack::{
        CERTIFICATION_TIMEOUT, FETCH_TIMEOUT, LEADER_TIMEOUT, PROBE_RETRY, RESOLVER_TIMEOUT,
        SKIP_TIMEOUT, TERM_STALL_TIMEOUT, TIMEOUT_RETRY,
    },
};
use commonware_consensus::types::{TermLength, View};
use commonware_macros::select;
use commonware_p2p::simulated::{Link, Oracle};
use commonware_runtime::{Clock as _, deterministic};
use futures::future::join_all;
use std::{
    collections::BTreeSet,
    fmt::{self, Write as _},
    time::{Duration, SystemTime},
};

/// How many standard deviations a message's latency can stray from its link's
/// mean under the deterministic runtime's normal sampler.
const JITTER_SPAN: u32 = 14;

/// How long a progress heal waits, after pre-GST messages have crossed their
/// links, for engines to apply any pre-GST finalizations before baselines are
/// read.
pub(super) const PROCESSING_ALLOWANCE: Duration = Duration::from_millis(100);

/// How much later than the end of the post-GST window the deterministic
/// runtime times out, so a named `I16 violated` panic precedes any runtime
/// timeout.
pub(super) const DEADLINE_MARGIN: Duration = Duration::from_secs(60);

/// Maximum simulated time Phase 0 waits for the serving nodes' lead-in before
/// starting the late joiner.
pub(super) const LEAD_IN_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum simulated time Phase 1 waits for a rollback run (crashing or
/// non-crashing) to apply a height past the target term before entering Phase 2.
pub(super) const ROLLBACK_FAULT_PHASE_TIMEOUT: Duration = Duration::from_secs(10);

/// Slack added to Phase-1 latest-GST bounds to cover poll intervals and startup
/// scheduling before Phase 2 starts.
pub(super) const PHASE_BOUND_MARGIN: Duration = Duration::from_secs(1);

/// Extra Phase-1 slack for `state_sync` to cover late-joiner spawn, probe
/// startup, and optional joiner-crash scheduling before general restarts.
pub(super) const STATE_SYNC_PHASE_MARGIN: Duration = Duration::from_secs(2);

/// Bounded safety-only recovery tail after Phase 1 when I16 is not active.
pub(super) const SAFETY_TAIL_WINDOW: Duration = Duration::from_secs(15);

/// Full rotating-view recovery cycles covered by the rotating-leader base
/// post-GST window.
const ROTATING_RECOVERY_CYCLES: u32 = 3;

/// Stable-leader term-stall cycles added to the base post-GST window when
/// `term_length > 1`.
const STABLE_TERM_CYCLES: u32 = 3;

/// Probe retry cycles added to the state-sync post-GST window.
const STATE_SYNC_PROBE_CYCLES: u32 = 6;

/// Database resolver timeout cycles added to the state-sync post-GST window to
/// cover small-batch p2p sync under `yielding_sync`.
const STATE_SYNC_RESOLVER_CYCLES: u32 = 24;

/// View-certification cycles allowed per required height after GST.
const PER_HEIGHT_CYCLES: u32 = 2;

/// One full rotating-view recovery cycle across view, certification, skip,
/// fetch, and resolver timers.
const fn rotating_recovery_cycle() -> Duration {
    LEADER_TIMEOUT
        .saturating_add(CERTIFICATION_TIMEOUT)
        .saturating_add(SKIP_TIMEOUT)
        .saturating_add(FETCH_TIMEOUT)
        .saturating_add(RESOLVER_TIMEOUT)
}

/// Timer-derived base post-GST window for single-view terms
/// (`ROTATING_RECOVERY_CYCLES` full view-recovery cycles).
const fn base_recovery_window_rotating() -> Duration {
    rotating_recovery_cycle().saturating_mul(ROTATING_RECOVERY_CYCLES)
}

/// Timer-derived base post-GST window for multi-view terms, adding
/// `STABLE_TERM_CYCLES` of [`TERM_STALL_TIMEOUT`] headroom.
const fn base_recovery_window_stable() -> Duration {
    base_recovery_window_rotating()
        .saturating_add(TERM_STALL_TIMEOUT.saturating_mul(STABLE_TERM_CYCLES))
}

/// Timer-derived extra post-GST allowance for `state_sync` covering probe
/// retries and small-batch p2p database sync. Stretched by the run's window
/// scale, it is also how long after GST a joiner held to a fixed tip has to
/// finish its sync and hold the state of the tip.
pub(super) const fn state_sync_extra_window() -> Duration {
    PROBE_RETRY
        .saturating_mul(STATE_SYNC_PROBE_CYCLES)
        .saturating_add(RESOLVER_TIMEOUT.saturating_mul(STATE_SYNC_RESOLVER_CYCLES))
}

/// Timer-derived post-GST allowance per required height.
const fn per_height_allowance() -> Duration {
    LEADER_TIMEOUT
        .saturating_add(CERTIFICATION_TIMEOUT)
        .saturating_mul(PER_HEIGHT_CYCLES)
}

/// Prefix of every I16 liveness failure message.
pub(super) const NO_PROGRESS_AFTER_GST: &str = "I16 violated: glue: no progress after GST";

/// The longest latency a message sent on `link` can draw.
pub(super) fn longest_latency(link: &Link) -> Duration {
    link.latency + link.jitter * JITTER_SPAN
}

/// Timer-aware post-GST recovery window for non-sync recovery targets
/// (`restarts`, `restarts_db`, `rollback_db`).
pub(super) const fn post_gst_window(term_length: TermLength, required_heights: u8) -> Duration {
    let base = if term_length.get() == 1 {
        base_recovery_window_rotating()
    } else {
        base_recovery_window_stable()
    };
    base.saturating_add(per_height_allowance().saturating_mul(required_heights as u32))
}

/// Maximum simulated time needed for the surviving quorum (`P`, `O1`, `O2`) to
/// nullify any remaining views of a rollback target term when Phase 1 exits on
/// [`ROLLBACK_FAULT_PHASE_TIMEOUT`].
#[cfg(feature = "stateful-cert-mock-rollback-db")]
const fn rollback_term_tail(term_length: TermLength) -> Duration {
    LEADER_TIMEOUT
        .saturating_add(super::stack::TIMEOUT_RETRY)
        .saturating_mul(term_length.get() as u32)
}

/// Timer-aware post-GST recovery window for the rollback target, adding
/// [`rollback_term_tail`] headroom so any remaining views of the target term
/// can nullify inside Phase 2 when Phase 1 exits on its cap.
#[cfg(feature = "stateful-cert-mock-rollback-db")]
pub(super) const fn rollback_post_gst_window(
    term_length: TermLength,
    required_heights: u8,
) -> Duration {
    post_gst_window(term_length, required_heights).saturating_add(rollback_term_tail(term_length))
}

/// Timer-aware post-GST recovery window for the late-joiner state-sync target.
pub(super) const fn state_sync_post_gst_window(
    term_length: TermLength,
    required_heights: u8,
) -> Duration {
    post_gst_window(term_length, required_heights).saturating_add(state_sync_extra_window())
}

/// Post-GST time one epoch boundary adds: a marshal fetch of the boundary
/// finalization after a hint and its resolver round trip, and the first view
/// of the next epoch's engine (a term stall for multi-view terms, a leader
/// timeout otherwise) with its certification and one timeout retry, plus 1 s
/// of scheduling slack.
pub(super) const fn epoch_transition_allowance(term_length: TermLength) -> Duration {
    let first_view = if term_length.get() > 1 {
        TERM_STALL_TIMEOUT
    } else {
        LEADER_TIMEOUT
    };
    FETCH_TIMEOUT
        .saturating_add(RESOLVER_TIMEOUT)
        .saturating_add(first_view)
        .saturating_add(CERTIFICATION_TIMEOUT)
        .saturating_add(TIMEOUT_RETRY)
        .saturating_add(Duration::from_secs(1))
}

/// Timer-aware post-GST recovery window for the multi-epoch target: the window
/// of `required_heights` heights plus one [`epoch_transition_allowance`] per
/// boundary.
pub(super) const fn multi_epoch_post_gst_window(
    term_length: TermLength,
    required_heights: u8,
    boundaries: u8,
) -> Duration {
    post_gst_window(term_length, required_heights)
        .saturating_add(epoch_transition_allowance(term_length).saturating_mul(boundaries as u32))
}

/// Post-GST time one Byzantine-led term adds on the committee target: the
/// first view of the term (a term stall for multi-view terms, a leader
/// timeout otherwise) with its certification and one timeout retry, before
/// the correct nodes nullify past the term, and one fetch and resolver round
/// a correct node may spend on a Byzantine peer that never answers.
#[cfg(feature = "stateful-cert-mock-cluster-n7")]
pub(super) const fn byzantine_term_allowance(term_length: TermLength) -> Duration {
    let first_view = if term_length.get() > 1 {
        TERM_STALL_TIMEOUT
    } else {
        LEADER_TIMEOUT
    };
    first_view
        .saturating_add(CERTIFICATION_TIMEOUT)
        .saturating_add(TIMEOUT_RETRY)
        .saturating_add(FETCH_TIMEOUT)
        .saturating_add(RESOLVER_TIMEOUT)
}

/// Timer-aware post-GST recovery window for the committee target, whose
/// `faults` Byzantine identities lead terms among `correct` correct ones: the
/// window of `required_heights` heights plus one
/// [`byzantine_term_allowance`] per Byzantine identity in each leader cycle
/// the recovery spans, the [`ROTATING_RECOVERY_CYCLES`] of the base window
/// and one per `correct` required heights, rounded up.
#[cfg(feature = "stateful-cert-mock-cluster-n7")]
pub(super) const fn committee_post_gst_window(
    term_length: TermLength,
    required_heights: u8,
    correct: u32,
    faults: u32,
) -> Duration {
    let cycles = ROTATING_RECOVERY_CYCLES + (required_heights as u32).div_ceil(correct);
    post_gst_window(term_length, required_heights).saturating_add(
        byzantine_term_allowance(term_length).saturating_mul(faults.saturating_mul(cycles)),
    )
}

/// The Phase 2 window of a run in `mode`: `progress`, the target's post-GST
/// recovery window at the stack's timers, stretched by the run's settings
/// (`scale`, [`super::knobs::ClusterSettings::window_scale`]) under
/// [`HealMode::Progress`], and [`SAFETY_TAIL_WINDOW`] under
/// [`HealMode::SafetyOnly`].
pub(super) fn phase_window(mode: HealMode, scale: WindowScale, progress: Duration) -> Duration {
    match mode {
        HealMode::Progress => scale.scale_window(progress),
        HealMode::SafetyOnly(_) => SAFETY_TAIL_WINDOW,
    }
}

/// Deterministic runtime deadline covering `latest_gst`, `window`, and
/// [`DEADLINE_MARGIN`], so any `I16 violated` panic fires before the runtime
/// times out.
pub(super) fn runtime_timeout(latest_gst: Duration, window: Duration) -> Duration {
    latest_gst + window + DEADLINE_MARGIN
}

/// Why post-GST liveness (I16) was not asserted on a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LivenessSkip {
    /// A Twins run whose prefix has no bound, or whose handoff, or a correct
    /// node's own handoff, is `Vote`: safety-only under R8.
    SafetyOnlyTarget,
    /// Periodic pruning can legally strand a restarted or late-joining node,
    /// or one a clog or a slow link held back, behind the marshal or QMDB
    /// prune floor.
    PruneEnabled,
    /// Clogs or slow links are armed on this run and persist past GST.
    DegradedNetwork,
    /// No eligible nodes remained in the post-GST watch set.
    EmptyWatchSet,
    /// The run never started (for example, no Twins case).
    SkippedRun,
    /// The state-sync joiner was still syncing at GST on a run whose tip
    /// keeps moving. The target bounds neither its block rate nor how long a
    /// serving node takes to serve a fetch, so no sync settings guarantee the
    /// joiner catches up: it is waited for, but only the safety invariants
    /// judge it. An unpruned state-sync run whose storage fault victim left
    /// out of I16 is a serving node, beside a joiner still syncing at GST,
    /// has fewer than three synced nodes watched and is safety-only for the
    /// same reason.
    SyncInProgress,
    /// The run's engine settings hold an aggressive value: a timer, a fetch
    /// or resolver delay, or a view retention outside the liveness-safe
    /// values (`knobs.rs`).
    AggressiveKnobs,
    /// A Twins run whose storage fault plan left its victim on a flipped
    /// blob, down after a failed read-back, or with a failure its code had
    /// not received when the plan's restart ended: beside the compromised
    /// identity it leaves two correct identities, below the quorum of three.
    StorageFault,
}

impl fmt::Display for LivenessSkip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SafetyOnlyTarget => f.write_str("safety-only"),
            Self::PruneEnabled => f.write_str("prune-enabled"),
            Self::DegradedNetwork => f.write_str("degraded-network"),
            Self::EmptyWatchSet => f.write_str("empty-watch-set"),
            Self::SkippedRun => f.write_str("skipped-run"),
            Self::SyncInProgress => f.write_str("sync-in-progress"),
            Self::AggressiveKnobs => f.write_str("aggressive-knobs"),
            Self::StorageFault => f.write_str("storage-fault"),
        }
    }
}

/// Explicit outcome of post-GST liveness on a run, or of post-prefix
/// liveness on a checked twins run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LivenessOutcome {
    /// Liveness ran over a non-empty eligible set and every watched node
    /// reached `target`.
    Checked {
        /// Eligible nodes watched after GST; on a checked twins run, the
        /// correct identities watched after the script.
        watched: usize,
        /// Minimum applied height every watched node had to reach; on a
        /// checked twins run, the number of distinct heights past the script
        /// each correct identity had to apply.
        target: u64,
        /// Simulated duration from GST (`heal.at`) until all watched nodes
        /// satisfied their post-GST target; on a checked twins run, from the
        /// start of its post-prefix wait until every correct identity applied
        /// its heights.
        elapsed: Duration,
        /// Why a node that was waited for was not watched, if one was not.
        excluded: Option<LivenessSkip>,
    },
    /// Post-GST liveness was not checked for a documented contract reason.
    Skipped(LivenessSkip),
}

impl fmt::Display for LivenessOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Checked {
                watched,
                target,
                elapsed,
                excluded,
            } => {
                write!(
                    f,
                    "checked(watched={watched},target={target},elapsed_ms={}",
                    elapsed.as_millis()
                )?;
                if let Some(reason) = excluded {
                    write!(f, ",excluded={reason}")?;
                }
                f.write_str(")")
            }
            Self::Skipped(reason) => write!(f, "skipped({reason})"),
        }
    }
}

/// Whether Phase 2 asserts post-GST liveness or runs a safety-only tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HealMode {
    /// Assert I16: wait for pre-GST in-flight drain, read fresh baselines, and
    /// panic if any watched node misses its target within the post-GST window.
    Progress,
    /// Safety-only tail: never panic on timeout, and report `LivenessSkip`.
    SafetyOnly(LivenessSkip),
}

/// The mode of an all-correct cluster run, from whether its clogs or slow
/// links persist past GST (`net_persistent`), whether it arms any
/// (`net_any`), whether it prunes (`prune_enabled`), and how many distinct
/// identities can fall behind the prune floor in Phase 1 by restarting or
/// joining late (`prune_vulnerable`, [`prune_vulnerable`]):
/// - links that stay slowed or clogged past GST:
///   [`HealMode::SafetyOnly`]`(`[`LivenessSkip::DegradedNetwork`]`)`;
/// - pruning with any clog or slow link: a node held back before GST can fall
///   behind the prune floor without crashing, so
///   [`HealMode::SafetyOnly`]`(`[`LivenessSkip::PruneEnabled`]`)`;
/// - pruning with more than one vulnerable identity: fewer than three of the
///   four stayed online, below the quorum of three, so
///   [`HealMode::SafetyOnly`]`(`[`LivenessSkip::PruneEnabled`]`)`;
/// - otherwise [`HealMode::Progress`]. Under pruning the never-crashed
///   identities, at least three, form a quorum and are watched, and the
///   vulnerable one, if any, is waited for but not watched
///   ([`Heal::mark_restarted`]).
pub(super) const fn classify_prune_mode(
    net_persistent: bool,
    net_any: bool,
    prune_enabled: bool,
    prune_vulnerable: usize,
) -> HealMode {
    if net_persistent {
        HealMode::SafetyOnly(LivenessSkip::DegradedNetwork)
    } else if prune_enabled && (net_any || prune_vulnerable > 1) {
        HealMode::SafetyOnly(LivenessSkip::PruneEnabled)
    } else {
        HealMode::Progress
    }
}

/// The mode of a run in `mode` under the engine settings `settings`: a run
/// whose settings are not liveness-safe checks safety only
/// ([`LivenessSkip::AggressiveKnobs`]); any other run keeps `mode`, and a
/// liveness-safe run keeps its progress check in a window
/// [`phase_window`] stretches.
pub(super) fn apply_settings(mode: HealMode, settings: &ClusterSettings) -> HealMode {
    match mode {
        HealMode::Progress if !settings.is_liveness_safe() => {
            HealMode::SafetyOnly(LivenessSkip::AggressiveKnobs)
        }
        mode => mode,
    }
}

/// The distinct victims of `events`: the identities a restart schedule takes
/// down in Phase 1.
pub(super) fn prune_vulnerable(events: &[RestartEvent]) -> BTreeSet<usize> {
    events.iter().map(|event| event.victim).collect()
}

/// How post-heal per-node baselines map to the post-GST height target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TargetPolicy {
    /// Every watched node must reach at least `max(global_max + 1, required)`.
    AdvanceGlobalMax { required: u64 },
    /// Every watched node below `ceiling` must reach at least
    /// `max(min(global_max + 1, ceiling), required)`; a node already at
    /// `ceiling` is not watched.
    AdvanceGlobalMaxBelow { required: u64, ceiling: u64 },
}

impl TargetPolicy {
    /// Computes the shared post-GST target height from `baselines`.
    pub(super) fn target(self, baselines: &[u64]) -> u64 {
        match self {
            Self::AdvanceGlobalMax { required } => {
                let highest = baselines.iter().copied().max().unwrap_or(0);
                highest.saturating_add(1).max(required)
            }
            Self::AdvanceGlobalMaxBelow { required, ceiling } => {
                let highest = baselines.iter().copied().max().unwrap_or(0);
                highest.saturating_add(1).min(ceiling).max(required)
            }
        }
    }

    /// Whether a node at `baseline` after the heal is watched.
    pub(super) const fn watches(self, baseline: u64) -> bool {
        match self {
            Self::AdvanceGlobalMaxBelow { ceiling, .. } => baseline < ceiling,
            Self::AdvanceGlobalMax { .. } => true,
        }
    }
}

/// One node waited for during Phase 2, watched unless
/// [`Watch::unwatched`] says why not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Watch {
    /// Participant/engine index.
    pub(super) node: usize,
    /// Highest applied height (`Application::finalized`) observed after heal.
    pub(super) baseline: u64,
    /// Applied height this node must reach within the post-GST window.
    pub(super) target: u64,
    /// When `true` under [`HealMode::SafetyOnly`], the safety tail waits for
    /// this node to apply at least one fresh height above `baseline`
    /// (`baseline + 1`, clamped by `target`), bounded by
    /// [`SAFETY_TAIL_WINDOW`].
    pub(super) fresh_in_safety_tail: bool,
    /// Why missing the window does not fail I16, if it does not: the node is
    /// waited for, but not watched.
    pub(super) unwatched: Option<LivenessSkip>,
}

impl Watch {
    /// The height this node's waiter must see applied under `mode`: `target`
    /// under [`HealMode::Progress`]; under [`HealMode::SafetyOnly`] one above
    /// `baseline`, never above `target`, when [`Self::fresh_in_safety_tail`],
    /// and none otherwise.
    pub(super) fn min_height(&self, mode: HealMode) -> Option<u64> {
        match mode {
            HealMode::Progress => Some(self.target),
            HealMode::SafetyOnly(_) => self
                .fresh_in_safety_tail
                .then_some(self.target.min(self.baseline.saturating_add(1))),
        }
    }
}

/// Bounded post-GST wait configuration.
#[derive(Clone, Copy, Debug)]
pub(super) struct Phase<'a> {
    /// Failure message prefix.
    pub(super) failure: &'a str,
    /// Human-readable phase name in the failure message.
    pub(super) name: &'a str,
    /// Heal instant (GST); the post-GST window counts from here.
    pub(super) since: SystemTime,
    /// Maximum simulated duration from `since`.
    pub(super) window: Duration,
    /// Whether missing the window fails the run.
    pub(super) mode: HealMode,
}

impl Phase<'_> {
    /// Instant when the post-GST window expires.
    pub(super) fn deadline(&self) -> SystemTime {
        self.since + self.window
    }
}

/// State captured at the Phase 2 heal barrier.
#[derive(Clone, Debug)]
pub(super) struct Heal {
    /// The GST instant (start of the post-GST window).
    pub(super) at: SystemTime,
    /// Nodes waited for, watched or not, with their post-heal baselines and
    /// targets.
    pub(super) watches: Vec<Watch>,
    /// Shared target height computed from the post-heal baselines.
    pub(super) target: u64,
}

impl Heal {
    /// Marks the watch of every node of `restarted`, the nodes that restarted
    /// or joined late in Phase 1: each waits for one fresh height under
    /// [`HealMode::SafetyOnly`] ([`Watch::fresh_in_safety_tail`]), and under
    /// [`HealMode::Progress`] on a pruned run it is waited for but not watched
    /// ([`LivenessSkip::PruneEnabled`]).
    pub(super) fn mark_restarted(
        &mut self,
        restarted: &BTreeSet<usize>,
        mode: HealMode,
        prune_enabled: bool,
    ) {
        for watch in self
            .watches
            .iter_mut()
            .filter(|watch| restarted.contains(&watch.node))
        {
            watch.fresh_in_safety_tail = true;
            if mode == HealMode::Progress && prune_enabled {
                watch.unwatched = Some(LivenessSkip::PruneEnabled);
            }
        }
    }
}

/// Simulated network references passed into [`end_fault_phase`].
pub(super) struct HealNetwork<'a> {
    /// Network oracle (used by test-only post-GST stall controls).
    pub(super) oracle: &'a Oracle<PublicKey, deterministic::Context>,
    /// Ordered cluster participants.
    pub(super) participants: &'a [PublicKey],
    /// Baseline healthy full-mesh link profile.
    pub(super) link: &'a Link,
}

/// Ends Phase 1 at GST, drains pre-GST in-flight messages and processing under
/// [`HealMode::Progress`], and captures fresh per-node baselines from
/// `Application::finalized`.
pub(super) async fn end_fault_phase(
    context: &deterministic::Context,
    network: HealNetwork<'_>,
    watched_nodes: &[usize],
    observations: &[EngineObservations],
    mode: HealMode,
    policy: TargetPolicy,
) -> Heal {
    let at = context.current();

    #[cfg(not(test))]
    let _ = (network.oracle, network.participants);

    #[cfg(test)]
    if let Some(stalled) = super::backend::plant::stall_after_gst()
        && let Some(victim) = network.participants.get(stalled)
    {
        for (index, peer) in network.participants.iter().enumerate() {
            if index == stalled {
                continue;
            }
            let _ = network
                .oracle
                .remove_link(victim.clone(), peer.clone())
                .await;
            let _ = network
                .oracle
                .remove_link(peer.clone(), victim.clone())
                .await;
        }
    }

    if mode == HealMode::Progress {
        context.sleep(longest_latency(network.link)).await;
        context.sleep(PROCESSING_ALLOWANCE).await;
    }

    let baselines: Vec<u64> = watched_nodes
        .iter()
        .map(|&node| observations[node].max_applied())
        .collect();
    let target = policy.target(&baselines);
    let watches = watched_nodes
        .iter()
        .copied()
        .zip(baselines)
        .filter(|&(_, baseline)| policy.watches(baseline))
        .map(|(node, baseline)| Watch {
            node,
            baseline,
            target,
            fresh_in_safety_tail: false,
            unwatched: None,
        })
        .collect();

    Heal {
        at,
        watches,
        target,
    }
}

/// Outcome of [`wait_post_gst`], or of a checked twins run's post-prefix wait.
///
/// A missed [`HealMode::Progress`] post-GST window, or a checked twins run's
/// missed post-prefix window (a suffix without GST), returns
/// [`Self::Stalled`] rather than panicking inside the wait, so the caller runs
/// end-of-run safety checks (`runner::check_invariants`, and I15 where armed)
/// before calling [`Self::finish`] to raise `I16 violated`.
#[must_use = "call finish() after end-of-run safety checks so any I16 violation panics"]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum WaitResult {
    /// Phase 2 finished normally (reached its target or hit a bounded
    /// safety-only tail).
    Completed {
        outcome: Outcome,
        liveness: LivenessOutcome,
    },
    /// A [`HealMode::Progress`] post-GST window, or a checked twins run's
    /// post-prefix window, expired.
    Stalled(String),
}

impl WaitResult {
    /// Returns `(outcome, liveness)` for a completed wait, or panics with
    /// `I16 violated` when the post-GST or post-prefix progress window
    /// expired.
    pub(super) fn finish(self) -> (Outcome, LivenessOutcome) {
        match self {
            Self::Completed { outcome, liveness } => (outcome, liveness),
            Self::Stalled(message) => panic!("{message}"),
        }
    }
}

/// Runs the bounded Phase 2 wait after [`end_fault_phase`].
///
/// An empty watch set is reported as skipped, never as passed: as
/// [`LivenessSkip::EmptyWatchSet`] under [`HealMode::Progress`], and with its
/// own reason under [`HealMode::SafetyOnly`]; so is a set with no watched
/// node, with the reason one was not watched. Under [`HealMode::Progress`],
/// a watched node missing `phase.deadline()` aborts all
/// unfinished waiters and returns [`WaitResult::Stalled`] so the caller runs
/// end-of-run safety checks before raising `I16 violated` via
/// [`WaitResult::finish`]. Once every watched node reached its target, nodes
/// waited for but not watched get until `phase.since + SAFETY_TAIL_WINDOW` or
/// `phase.deadline()`, whichever comes first, and missing it ends the wait
/// with [`Outcome::Timeout`]. Under [`HealMode::SafetyOnly`], a node marked
/// [`Watch::fresh_in_safety_tail`] also waits for one height above its
/// baseline ([`Watch::min_height`]), and missing the deadline aborts all
/// unfinished waiters and returns [`WaitResult::Completed`] with
/// `(Outcome::Timeout, LivenessOutcome::Skipped(reason))`.
pub(super) async fn wait_post_gst(
    context: &deterministic::Context,
    phase: &Phase<'_>,
    heal: &Heal,
    observations: &[EngineObservations],
    required_heights: usize,
    scripted_through: View,
    extra_state: impl FnOnce() -> String,
) -> WaitResult {
    if heal.watches.is_empty() {
        let reason = match phase.mode {
            HealMode::Progress => LivenessSkip::EmptyWatchSet,
            HealMode::SafetyOnly(reason) => reason,
        };
        return WaitResult::Completed {
            outcome: Outcome::Suffix,
            liveness: LivenessOutcome::Skipped(reason),
        };
    }

    let mut waiters = runner::spawn_height_waiters(
        context,
        heal.watches.iter().map(|watch| {
            (
                watch.node,
                &observations[watch.node],
                watch.min_height(phase.mode),
            )
        }),
        required_heights,
        scripted_through,
    );
    // Under Progress, nodes waited for but not watched do not hold the
    // window: they wait after the watched nodes, up to the shorter tail.
    let unwatched = |watch: &Watch| phase.mode == HealMode::Progress && watch.unwatched.is_some();
    let (mut watched, mut others): (Vec<_>, Vec<_>) = waiters
        .iter_mut()
        .zip(&heal.watches)
        .partition(|(_, watch)| !unwatched(watch));
    let reached = select! {
        _ = join_all(watched.iter_mut().map(|(waiter, _)| &mut **waiter)) => true,
        _ = context.sleep_until(phase.deadline()) => false,
    };
    let elapsed = context
        .current()
        .duration_since(phase.since)
        .unwrap_or(Duration::ZERO);
    let tail = phase.since + phase.window.min(SAFETY_TAIL_WINDOW);
    let others_reached = !reached
        || others.is_empty()
        || select! {
            _ = join_all(others.iter_mut().map(|(waiter, _)| &mut **waiter)) => true,
            _ = context.sleep_until(tail) => false,
        };
    let watched: Vec<Watch> = watched.into_iter().map(|(_, watch)| *watch).collect();
    let excluded = others.iter().find_map(|(_, watch)| watch.unwatched);
    drop(others);
    let every_node_reached = reached && others_reached;
    if !every_node_reached {
        for waiter in waiters {
            waiter.abort();
        }
    }
    let outcome = if every_node_reached {
        Outcome::Suffix
    } else {
        Outcome::Timeout
    };

    match phase.mode {
        HealMode::SafetyOnly(reason) => WaitResult::Completed {
            outcome,
            liveness: LivenessOutcome::Skipped(reason),
        },
        HealMode::Progress if watched.is_empty() => WaitResult::Completed {
            outcome,
            liveness: LivenessOutcome::Skipped(excluded.unwrap_or(LivenessSkip::EmptyWatchSet)),
        },
        HealMode::Progress if reached => WaitResult::Completed {
            outcome,
            liveness: LivenessOutcome::Checked {
                watched: watched.len(),
                target: heal.target,
                elapsed,
                excluded,
            },
        },
        HealMode::Progress => {
            let current: Vec<u64> = watched
                .iter()
                .map(|watch| observations[watch.node].max_applied())
                .collect();
            WaitResult::Stalled(format_stall(phase, &watched, &current, &extra_state()))
        }
    }
}

/// Formats the I16 failure message for a missed [`HealMode::Progress`] wait.
fn format_stall(phase: &Phase<'_>, watches: &[Watch], current: &[u64], extra: &str) -> String {
    let mut nodes = String::new();
    for (watch, &now) in watches.iter().zip(current) {
        let _ = write!(
            nodes,
            " node{}={{baseline={} target={} current={now}}}",
            watch.node, watch.baseline, watch.target
        );
    }
    format!(
        "{} within {:?}: phase={};{}{extra}",
        phase.failure, phase.window, phase.name, nodes
    )
}

/// The heal modes of uniformly drawn inputs, by cause, for the tests that
/// measure how many runs of a target check liveness.
#[cfg(test)]
pub(super) mod shares {
    use super::HealMode;
    use rand::{Rng as _, RngExt as _};
    use std::{collections::BTreeMap, fmt};

    /// The inputs a measurement draws.
    pub(crate) const INPUTS: usize = 1024;

    /// The longest input a measurement draws.
    const MAX_LEN: usize = 256;

    /// How far, in percentage points, a measured share may stray from the
    /// share the draws give: four standard deviations of a share near one
    /// half over [`INPUTS`] inputs, plus the inputs whose draws the analytic
    /// share leaves out, such as those that arm no network plan.
    pub(crate) const TOLERANCE: f64 = 7.0;

    /// The bytes of [`INPUTS`] inputs from the test rng, each of a uniform
    /// length up to [`MAX_LEN`] with uniform bytes.
    pub(crate) fn inputs() -> impl Iterator<Item = Vec<u8>> {
        let mut rng = commonware_utils::test_rng();
        (0..INPUTS).map(move |_| {
            let mut bytes = vec![0; rng.random_range(0..=MAX_LEN)];
            rng.fill_bytes(&mut bytes);
            bytes
        })
    }

    /// How many runs take each heal mode: `progress`, or the reason a run
    /// checks safety only.
    pub(crate) struct Shares {
        counts: BTreeMap<String, usize>,
        total: usize,
    }

    impl Shares {
        pub(crate) fn of(modes: impl IntoIterator<Item = HealMode>) -> Self {
            let mut counts = BTreeMap::new();
            let mut total = 0;
            for mode in modes {
                let cause = match mode {
                    HealMode::Progress => "progress".to_string(),
                    HealMode::SafetyOnly(skip) => skip.to_string(),
                };
                *counts.entry(cause).or_default() += 1;
                total += 1;
            }
            Self { counts, total }
        }

        /// The share of the runs that take `cause`, in percent.
        pub(crate) fn percent(&self, cause: &str) -> f64 {
            let count = self.counts.get(cause).copied().unwrap_or(0);
            100.0 * count as f64 / self.total as f64
        }

        /// Asserts that `cause` takes `expected` percent of the runs, within
        /// [`TOLERANCE`].
        pub(crate) fn assert_near(&self, cause: &str, expected: f64) {
            let measured = self.percent(cause);
            assert!(
                (measured - expected).abs() <= TOLERANCE,
                "{cause}: {measured:.1} % measured, {expected:.1} % expected: {self}"
            );
        }
    }

    impl fmt::Display for Shares {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{} inputs:", self.total)?;
            for cause in self.counts.keys() {
                write!(f, " {cause}={:.1}%", self.percent(cause))?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::runner::LINK;
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _};
    use commonware_utils::NZU32;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// The nodes of a cluster.
    const NUM_NODES: usize = crate::stateful::NUM_IDENTITIES as usize;

    #[test]
    fn advance_global_max_requires_strict_progress_and_minimum_floor() {
        assert_eq!(
            TargetPolicy::AdvanceGlobalMax { required: 3 }.target(&[0, 0, 0, 0]),
            3
        );
        assert_eq!(
            TargetPolicy::AdvanceGlobalMax { required: 3 }.target(&[2, 5, 4, 1]),
            6
        );
        assert_eq!(
            TargetPolicy::AdvanceGlobalMax { required: 10 }.target(&[2, 5, 4, 1]),
            10
        );
        assert_eq!(
            TargetPolicy::AdvanceGlobalMax { required: 1 }.target(&[]),
            1
        );
    }

    #[test]
    fn post_gst_windows_cover_drain_and_grow_monotonically() {
        use crate::stateful::{MAX_REQUIRED_HEIGHTS, MAX_TERM_LENGTH};

        let drain = longest_latency(&LINK) + PROCESSING_ALLOWANCE;
        let rotating_1 = post_gst_window(TermLength::ONE, 1);
        let rotating_max = post_gst_window(TermLength::ONE, MAX_REQUIRED_HEIGHTS);
        let stable_1 = post_gst_window(TermLength::new(NZU32!(MAX_TERM_LENGTH)), 1);
        let stable_max = post_gst_window(
            TermLength::new(NZU32!(MAX_TERM_LENGTH)),
            MAX_REQUIRED_HEIGHTS,
        );
        let sync_1 = state_sync_post_gst_window(TermLength::ONE, 1);

        assert!(rotating_1 > drain);
        assert!(rotating_max > rotating_1);
        assert!(stable_1 > rotating_1);
        assert!(stable_max > rotating_max);
        assert!(sync_1 > rotating_1);
        #[cfg(feature = "stateful-cert-mock-rollback-db")]
        {
            let rollback_max = rollback_post_gst_window(
                TermLength::new(NZU32!(MAX_TERM_LENGTH)),
                MAX_REQUIRED_HEIGHTS,
            );
            assert!(rollback_max > stable_max);
        }
    }

    #[test]
    fn empty_watch_set_is_reported_as_skipped() {
        for (mode, reason) in [
            (HealMode::Progress, LivenessSkip::EmptyWatchSet),
            (
                HealMode::SafetyOnly(LivenessSkip::PruneEnabled),
                LivenessSkip::PruneEnabled,
            ),
            (
                HealMode::SafetyOnly(LivenessSkip::DegradedNetwork),
                LivenessSkip::DegradedNetwork,
            ),
        ] {
            deterministic::Runner::default().start(|context| async move {
                let phase = Phase {
                    failure: NO_PROGRESS_AFTER_GST,
                    name: "test",
                    since: context.current(),
                    window: Duration::from_secs(5),
                    mode,
                };
                let heal = Heal {
                    at: phase.since,
                    watches: Vec::new(),
                    target: 1,
                };
                let (outcome, liveness) =
                    wait_post_gst(&context, &phase, &heal, &[], 1, View::zero(), String::new)
                        .await
                        .finish();
                assert_eq!(outcome, Outcome::Suffix);
                assert_eq!(liveness, LivenessOutcome::Skipped(reason));
            });
        }
    }

    #[test]
    fn safety_only_expiry_returns_timeout_without_panicking() {
        deterministic::Runner::default().start(|context| async move {
            let observations = [EngineObservations::new()];
            let phase = Phase {
                failure: NO_PROGRESS_AFTER_GST,
                name: "safety-tail",
                since: context.current(),
                window: Duration::from_millis(50),
                mode: HealMode::SafetyOnly(LivenessSkip::PruneEnabled),
            };
            let heal = Heal {
                at: phase.since,
                watches: vec![Watch {
                    node: 0,
                    baseline: 0,
                    target: 1,
                    fresh_in_safety_tail: false,
                    unwatched: None,
                }],
                target: 1,
            };
            let (outcome, liveness) = wait_post_gst(
                &context,
                &phase,
                &heal,
                &observations,
                1,
                View::zero(),
                String::new,
            )
            .await
            .finish();
            assert_eq!(outcome, Outcome::Timeout);
            assert_eq!(
                liveness,
                LivenessOutcome::Skipped(LivenessSkip::PruneEnabled)
            );
        });
    }

    #[test]
    fn progress_expiry_panics_with_i16_prefix_and_node_state() {
        let expected = "I16 violated: glue: no progress after GST within 50ms: \
                        phase=restarts-post-gst; node0={baseline=2 target=3 current=0} \
                        handoff=wait lookahead=0";
        let wait = deterministic::Runner::default().start(|context| async move {
            let observations = [EngineObservations::new()];
            let phase = Phase {
                failure: NO_PROGRESS_AFTER_GST,
                name: "restarts-post-gst",
                since: context.current(),
                window: Duration::from_millis(50),
                mode: HealMode::Progress,
            };
            let heal = Heal {
                at: phase.since,
                watches: vec![Watch {
                    node: 0,
                    baseline: 2,
                    target: 3,
                    fresh_in_safety_tail: false,
                    unwatched: None,
                }],
                target: 3,
            };
            wait_post_gst(
                &context,
                &phase,
                &heal,
                &observations,
                1,
                View::zero(),
                || " handoff=wait lookahead=0".to_owned(),
            )
            .await
        });
        assert_eq!(wait, WaitResult::Stalled(expected.to_owned()));
        let payload = catch_unwind(AssertUnwindSafe(|| wait.finish()))
            .expect_err("finishing a stalled Progress wait must panic");
        let message = payload
            .downcast_ref::<String>()
            .expect("I16 panics with a formatted message");
        assert_eq!(message, expected);
    }

    /// A node that is waited for but not watched fails nothing: it holds the
    /// wait open until the safety-only tail or the window, whichever is
    /// shorter, and the run records why it was not watched. A watched node
    /// still fails at its deadline, and a set with no watched node is
    /// skipped with the reason.
    #[test]
    fn unwatched_nodes_wait_up_to_the_safety_tail_and_fail_nothing() {
        let watch = |node, target, unwatched| Watch {
            node,
            baseline: 0,
            target,
            fresh_in_safety_tail: false,
            unwatched,
        };
        let run = |watches: Vec<Watch>, window| {
            deterministic::Runner::default().start(|context| async move {
                let observations = [EngineObservations::new(), EngineObservations::new()];
                let phase = Phase {
                    failure: NO_PROGRESS_AFTER_GST,
                    name: "state-sync-post-gst",
                    since: context.current(),
                    window,
                    mode: HealMode::Progress,
                };
                let heal = Heal {
                    at: phase.since,
                    watches,
                    target: 5,
                };
                let wait = wait_post_gst(
                    &context,
                    &phase,
                    &heal,
                    &observations,
                    0,
                    View::zero(),
                    String::new,
                )
                .await;
                (wait, context.current().duration_since(phase.since).unwrap())
            })
        };
        let reached = watch(0, 0, None);
        let syncing = watch(1, 5, Some(LivenessSkip::SyncInProgress));

        for (window, waited) in [
            (Duration::from_secs(50), SAFETY_TAIL_WINDOW),
            (Duration::from_millis(50), Duration::from_millis(50)),
        ] {
            let (wait, elapsed) = run(vec![reached, syncing], window);
            assert_eq!(elapsed, waited);
            assert!(
                matches!(
                    wait,
                    WaitResult::Completed {
                        outcome: Outcome::Timeout,
                        liveness: LivenessOutcome::Checked {
                            watched: 1,
                            target: 5,
                            excluded: Some(LivenessSkip::SyncInProgress),
                            ..
                        },
                    }
                ),
                "{wait:?}"
            );
        }

        let (wait, _) = run(vec![reached, watch(1, 5, None)], Duration::from_millis(50));
        let WaitResult::Stalled(message) = wait else {
            panic!("a watched node past its deadline stalls: {wait:?}");
        };
        assert!(message.starts_with(NO_PROGRESS_AFTER_GST), "{message}");

        let (wait, _) = run(vec![syncing], Duration::from_millis(50));
        assert_eq!(
            wait,
            WaitResult::Completed {
                outcome: Outcome::Timeout,
                liveness: LivenessOutcome::Skipped(LivenessSkip::SyncInProgress),
            }
        );
    }

    /// The run record names why a node was not watched, and is unchanged
    /// when every node was.
    #[test]
    fn checked_record_names_the_excluded_reason() {
        let checked = |excluded| LivenessOutcome::Checked {
            watched: 3,
            target: 57,
            elapsed: Duration::from_millis(201),
            excluded,
        };
        assert_eq!(
            checked(None).to_string(),
            "checked(watched=3,target=57,elapsed_ms=201)"
        );
        assert_eq!(
            checked(Some(LivenessSkip::SyncInProgress)).to_string(),
            "checked(watched=3,target=57,elapsed_ms=201,excluded=sync-in-progress)"
        );
    }

    /// Every combination of network faults, pruning and vulnerable count maps
    /// to its mode: persistent faults first, then pruning with any fault or
    /// with more than one vulnerable identity, and progress otherwise.
    #[test]
    fn classify_prune_mode_follows_the_rules_in_order() {
        for net_persistent in [false, true] {
            for net_any in [false, true] {
                for prune_enabled in [false, true] {
                    for vulnerable in 0..=NUM_NODES {
                        let expected = if net_persistent {
                            HealMode::SafetyOnly(LivenessSkip::DegradedNetwork)
                        } else if prune_enabled && (net_any || vulnerable > 1) {
                            HealMode::SafetyOnly(LivenessSkip::PruneEnabled)
                        } else {
                            HealMode::Progress
                        };
                        assert_eq!(
                            classify_prune_mode(net_persistent, net_any, prune_enabled, vulnerable),
                            expected,
                            "persistent={net_persistent} any={net_any} \
                             prune={prune_enabled} vulnerable={vulnerable}"
                        );
                    }
                }
            }
        }
    }

    /// The vulnerable identities are the distinct victims of a schedule.
    #[test]
    fn prune_vulnerable_counts_distinct_victims() {
        let event = |victim| RestartEvent {
            delay: Duration::from_millis(50),
            victim,
            downtime: Duration::ZERO,
        };
        assert!(prune_vulnerable(&[]).is_empty());
        assert_eq!(
            prune_vulnerable(&[event(2), event(2), event(2)]),
            BTreeSet::from([2])
        );
        assert_eq!(
            prune_vulnerable(&[event(1), event(3), event(1)]),
            BTreeSet::from([1, 3])
        );
    }

    /// Phase 2 waits the target's post-GST window, stretched by the run's
    /// scale, under progress, and the safety tail under every safety-only
    /// reason, also when the target's window is longer.
    #[test]
    fn a_safety_only_phase_waits_the_safety_tail() {
        for progress in [
            Duration::ZERO,
            post_gst_window(TermLength::ONE, 2),
            multi_epoch_post_gst_window(TermLength::new(NZU32!(4)), 15, 4),
        ] {
            assert_eq!(
                phase_window(HealMode::Progress, WindowScale::DEFAULT, progress),
                progress
            );
            assert_eq!(
                phase_window(HealMode::Progress, WindowScale::new(true, 150), progress),
                progress * 3 / 2
            );
            for reason in [
                LivenessSkip::PruneEnabled,
                LivenessSkip::DegradedNetwork,
                LivenessSkip::AggressiveKnobs,
            ] {
                for scale in [WindowScale::DEFAULT, WindowScale::new(true, 200)] {
                    assert_eq!(
                        phase_window(HealMode::SafetyOnly(reason), scale, progress),
                        SAFETY_TAIL_WINDOW
                    );
                }
            }
        }
        assert!(
            multi_epoch_post_gst_window(TermLength::ONE, 2, 1) > SAFETY_TAIL_WINDOW,
            "the shortest multi-epoch window is longer than the safety tail"
        );
    }

    /// A node marked fresh waits under the safety tail for one height above
    /// its baseline, never above its target (a multi-epoch ceiling caps the
    /// target), and an unmarked node waits for none; under progress every
    /// node waits for its target.
    #[test]
    fn fresh_in_safety_tail_asks_one_height_above_the_baseline() {
        let tail = HealMode::SafetyOnly(LivenessSkip::PruneEnabled);
        let policy = TargetPolicy::AdvanceGlobalMaxBelow {
            required: 2,
            ceiling: 9,
        };
        let watch = |baseline, target, fresh| Watch {
            node: 0,
            baseline,
            target,
            fresh_in_safety_tail: fresh,
            unwatched: None,
        };
        let target = policy.target(&[3, 7, 5, 0]);
        assert_eq!(target, 8);
        assert_eq!(watch(3, target, true).min_height(tail), Some(4));
        assert_eq!(watch(7, target, true).min_height(tail), Some(8));
        let capped = policy.target(&[9, 12, 5, 0]);
        assert_eq!(capped, 9);
        assert_eq!(watch(9, capped, true).min_height(tail), Some(9));
        assert_eq!(
            watch(u64::MAX, u64::MAX, true).min_height(tail),
            Some(u64::MAX)
        );
        assert_eq!(watch(3, target, false).min_height(tail), None);
        for fresh in [false, true] {
            assert_eq!(
                watch(3, target, fresh).min_height(HealMode::Progress),
                Some(8)
            );
        }
    }

    /// Marking the restarted nodes flags each for a fresh height, and under
    /// progress on a pruned run leaves it waited for but not watched; other
    /// nodes keep their watch.
    #[test]
    fn mark_restarted_flags_only_the_restarted_nodes() {
        let heal = || Heal {
            at: SystemTime::UNIX_EPOCH,
            watches: (0..NUM_NODES)
                .map(|node| Watch {
                    node,
                    baseline: 1,
                    target: 2,
                    fresh_in_safety_tail: false,
                    unwatched: None,
                })
                .collect(),
            target: 2,
        };
        let restarted = BTreeSet::from([1]);
        let marks = |mode, prune_enabled| {
            let mut heal = heal();
            heal.mark_restarted(&restarted, mode, prune_enabled);
            heal.watches
                .iter()
                .map(|watch| (watch.fresh_in_safety_tail, watch.unwatched))
                .collect::<Vec<_>>()
        };
        let pruned = Some(LivenessSkip::PruneEnabled);
        assert_eq!(
            marks(HealMode::Progress, true),
            [(false, None), (true, pruned), (false, None), (false, None)]
        );
        let tail = HealMode::SafetyOnly(LivenessSkip::PruneEnabled);
        for (mode, prune_enabled) in [(HealMode::Progress, false), (tail, true), (tail, false)] {
            assert_eq!(
                marks(mode, prune_enabled),
                [(false, None), (true, None), (false, None), (false, None)]
            );
        }
    }

    /// One application of `height` on `node`.
    fn apply(node: &EngineObservations, height: u64) {
        use crate::stateful::invariants::Applied;
        use commonware_consensus::types::Height;
        use commonware_cryptography::{Hasher as _, Sha256};

        node.record_applied(Applied {
            height: Height::new(height),
            view: View::new(height),
            root: Sha256::hash(&[&height.to_be_bytes()]),
            prune_floor: None,
            oldest_retained: None,
            fold: None,
        });
    }

    /// Under the safety tail, a node whose replayed history already meets the
    /// required heights ends the wait at once unless it is marked fresh;
    /// marked, it waits for one height above its baseline, which ends the
    /// wait when it comes and otherwise runs to the deadline, with no panic.
    #[test]
    fn a_fresh_node_waits_for_a_height_above_its_baseline() {
        let run = |fresh: bool, fresh_at: Option<Duration>| {
            deterministic::Runner::default().start(|context| async move {
                let observations = [EngineObservations::new()];
                for height in 1..=3 {
                    apply(&observations[0], height);
                }
                let phase = Phase {
                    failure: NO_PROGRESS_AFTER_GST,
                    name: "restarts-post-gst",
                    since: context.current(),
                    window: SAFETY_TAIL_WINDOW,
                    mode: HealMode::SafetyOnly(LivenessSkip::PruneEnabled),
                };
                let heal = Heal {
                    at: phase.since,
                    watches: vec![Watch {
                        node: 0,
                        baseline: 3,
                        target: 4,
                        fresh_in_safety_tail: fresh,
                        unwatched: None,
                    }],
                    target: 4,
                };
                if let Some(after) = fresh_at {
                    let (clock, node) = (context.child("apply"), observations[0].clone());
                    clock.spawn(move |context| async move {
                        context.sleep(after).await;
                        apply(&node, 4);
                    });
                }
                let wait = wait_post_gst(
                    &context,
                    &phase,
                    &heal,
                    &observations,
                    2,
                    View::zero(),
                    String::new,
                )
                .await;
                (wait, context.current().duration_since(phase.since).unwrap())
            })
        };
        let skipped = LivenessOutcome::Skipped(LivenessSkip::PruneEnabled);
        let completed = |outcome| WaitResult::Completed {
            outcome,
            liveness: skipped,
        };
        // The runtime's scheduling moves its clock by a few milliseconds.
        let slack = Duration::from_secs(1);
        let (wait, elapsed) = run(false, None);
        assert_eq!(wait, completed(Outcome::Suffix));
        assert!(elapsed < slack, "{elapsed:?}");
        let (wait, elapsed) = run(true, None);
        assert_eq!(wait, completed(Outcome::Timeout));
        assert!(
            (SAFETY_TAIL_WINDOW..SAFETY_TAIL_WINDOW + slack).contains(&elapsed),
            "{elapsed:?}"
        );
        let after = Duration::from_secs(2);
        let (wait, elapsed) = run(true, Some(after));
        assert_eq!(wait, completed(Outcome::Suffix));
        assert!((after..after + slack).contains(&elapsed), "{elapsed:?}");
    }
}
