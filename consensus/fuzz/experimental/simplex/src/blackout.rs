//! Blackout: every live validator of a committee restarts inside one view, and
//! the cluster must still move.
//!
//! A voter journals its own votes and certificates, but the batcher keeps peer
//! votes only in memory, and journal replay does not re-seed the batcher with the
//! node's own votes (`consensus/src/simplex/actors/voter/actor.rs`, the replay
//! comment "If this is not the case (cluster-wide shutdown), we will recover when
//! timing out"). Recovery after a cluster-wide shutdown therefore rests on the
//! timeout retry of each replayed vote reaching every batcher, the node's own
//! included.
//!
//! The scenario is a script with fuzzer-chosen timing on the deterministic
//! runtime: four participants on the certificate mock scheme, participant 0
//! absent when `absent` is on (it never runs an engine, so the three live
//! validators are exactly a quorum), lossless links between live validators, and
//! up to [`MAX_BLACKOUTS`] blackouts in sequence on the same cluster. A blackout
//! runs connected until every validator of its crash set has finalized the views
//! its `start_ms` names past the frontier at the previous heal (see
//! [`START_MS_PER_VIEW`]), or
//! for [`MAX_START_MS`] at most, removes every link between live validators,
//! records whether
//! every validator of the crash set has reported its own nullify for its current
//! view, crashes the crash set at one instant, waits, restores the links and
//! restarts the crashed validators on their storage.
//!
//! After the last blackout is healed (time `T`) every live validator must report
//! a finalization above the highest finalization any live validator reported up
//! to `T`, within [`LIVENESS_WINDOW`] (`blackout-liveness`). The run then settles and applies
//! the crash-fault runner's safety checks to every live validator (`blackout-safety`).
//!
//! The WOTS+C variant ([`fuzz_wots_c`]) runs the same script on one-time signatures, and a
//! restart rebuilds the signer from its seed with every slot unspent, so the restarted
//! validator knows the slots it spent only from its journal. At the end, after the liveness
//! check, no signer may have spent one slot on two different subjects
//! (`ONE-TIME-SLOT violated`, [`check_one_time_slots`]). A slot spent on a vote that never
//! reached the journal was never published, so its reuse is not observable; a journaled
//! nullify that is retried resends its own signature. A live validator that spends its last
//! slot stops voting, so a run whose liveness window passes while fewer than a quorum of live
//! validators have slots left ends as [`Report::slots_exhausted`] instead of a liveness
//! failure, still checked for safety. While a quorum still has slots, a missed window fails.
//!
//! Every engine, at its start and at each restart, runs its own settings
//! ([`commonware_consensus_fuzz_core::FuzzInput::node_config`]): the engine knobs and the
//! heterogeneous settings of the run, which with its congestion and its channel cut come
//! from a tagged stream of the input (`draw_tagged_plans`), so the script decodes as
//! before. The stream draws every mode, aggressive engine settings and a persistent
//! congestion or channel cut included, and the cut acts on the three P2P channels, since
//! the engines take their blocks from the consensus mock relay. The congestion and the
//! channel cut hold from the start;
//! a temporary one is lifted at `T`, so the liveness window, stretched by the slowest
//! engine ([`commonware_consensus_fuzz_core::FuzzInput::window_scale`]), opens on a healed
//! network. A run whose engine settings are aggressive, or whose congestion or channel cut
//! is persistent, asserts no liveness ([`Report::safety_only`]) and is still checked for
//! safety and, on WOTS+C, for one-time slots. A run prints the four plans with
//! `CONSENSUS_FUZZ_LOG` set, and with its raw bytes when it panics.
//!
//! Not asserted: a recovery time, liveness during or between blackouts, Byzantine
//! validators, storage loss, other schemes, and the layers above the engine.

use crate::{
    chaos::{
        runner::{
            CHAOS_FINISH_SETTLE, ChaosReporter, ChaosValidator, check_safety, restart_durable,
        },
        watch::Checker,
    },
    evidence,
    invariants::check_one_time_slots,
    mallory::{
        lifecycle::{abort_tasks, amnesia_partition},
        runner::{FinalizationClock, StepBoundary, liveness_target, wait_for_step_boundary},
    },
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{
    IndexSubscription, Monitor as _,
    simplex::{
        ForwardPolicy, elector,
        mocks::{relay, reporter},
    },
    types::{TermLength, View},
};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertifyChoice, EngineSettings, FUZZ_LOG_ENV, MAX_TERM_LENGTH, N4F0C4,
    NAMESPACE, PublicKeyOf, ReporterWiring, build_validator_with_settings,
    channel_cut::{self, ChannelCutGate},
    clog, congestion, draw_lookahead_and_handoff,
    durability::JournalFrontier,
    gray_failure,
    hetero::WindowScale,
    progress, setup_network, setup_network_with_keys,
    simplex::{Simplex, SimplexCertificateMock, SimplexWotsC},
    simplex_audit::ReporterRecords,
    slow, state_bounds,
    strategy::StrategyChoice,
    torn_crash::{self, Phase, TornCrash},
    utils::Partition,
    yielding_sync,
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_p2p::simulated::{Link, Oracle};
use commonware_runtime::{Clock, Metrics as _, Supervisor as _, deterministic};
use commonware_utils::{Faults as _, FuzzRng, N3f1, NZUsize, channel::ring, probability};
use futures::future::join_all;
use rand::RngExt as _;
use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    panic,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Most input bytes kept as the runtime's entropy.
pub const MAX_RAW_BYTES: usize = commonware_consensus_fuzz_core::MAX_RAW_BYTES;
/// `absent` is decoded from `0..=ABSENT_DRAW_MAX`; only the top value turns it off.
pub const ABSENT_DRAW_MAX: u8 = 7;
/// Link latency bounds, in milliseconds.
pub const MIN_LATENCY_MS: u64 = 1;
pub const MAX_LATENCY_MS: u64 = 50;
/// Upper bound of the link jitter, in milliseconds.
pub const MAX_JITTER_MS: u64 = 50;
/// Bounds of the number of blackouts in one run.
pub const MIN_BLACKOUTS: usize = 1;
pub const MAX_BLACKOUTS: usize = 3;
/// Upper bound of the connected run before a blackout, in milliseconds.
pub const MAX_START_MS: u64 = 3_000;
/// Milliseconds of a drawn `start_ms` per view the crash set finalizes before a
/// blackout: the connected run waits for `start_ms / START_MS_PER_VIEW` views,
/// rounded up, so a `start_ms` of zero cuts at once.
pub const START_MS_PER_VIEW: u64 = 500;
/// Upper bound of the isolation before the crash, in milliseconds. Decoded in
/// reverse, so a short input gets the longest isolation.
pub const MAX_ISOLATE_MS: u64 = 5_000;
/// Crash masks are decoded from `0..=MAX_CRASH_MASK`.
pub const MAX_CRASH_MASK: u8 = 0b111;
/// Upper bound of the time every crashed validator stays down, in milliseconds.
pub const MAX_DOWN_MS: u64 = 3_000;
/// Upper bound of the time between two restart starts, in milliseconds.
pub const MAX_STAGGER_MS: u64 = 2_000;

/// Participants in the committee.
pub const PARTICIPANTS: usize = 4;
/// The participant that never runs an engine when `absent` is on.
pub const ABSENT_PARTICIPANT: usize = 0;
/// The leader timeout of an engine with the default knobs.
pub const LEADER_TIMEOUT: Duration = Duration::from_secs(1);
/// The certification timeout of an engine with the default knobs.
pub const CERTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);
/// Bounded wait, from `T`, for a fresh finalization at every live validator,
/// before the slowest engine stretches it
/// ([`commonware_consensus_fuzz_core::hetero::WindowScale::scale_window`]).
pub const LIVENESS_WINDOW: Duration = Duration::from_secs(120);

/// When the runtime of a run times out, across its runtime crash:
/// [`progress::DEADLINE_MARGIN`] after the longest a passing run takes. Each of
/// at most [`MAX_BLACKOUTS`] blackouts waits at most [`MAX_START_MS`] for its
/// lead-in, [`MAX_ISOLATE_MS`] isolated, the crash plan's wait of at most
/// `turns` milliseconds, [`MAX_DOWN_MS`] down and [`MAX_STAGGER_MS`] before each
/// restart of its crash set; the liveness window, stretched by `scale`, and the
/// final settle follow. A run still going then is stuck, and a missed window
/// fails first with its own message.
fn runtime_deadline(turns: u32, scale: WindowScale) -> Duration {
    let restarts = MAX_STAGGER_MS * PARTICIPANTS as u64;
    let blackout = Duration::from_millis(
        MAX_START_MS + MAX_ISOLATE_MS + u64::from(turns) + MAX_DOWN_MS + restarts,
    );
    blackout * MAX_BLACKOUTS as u32
        + scale.scale_window(LIVENESS_WINDOW)
        + CHAOS_FINISH_SETTLE
        + progress::DEADLINE_MARGIN
}
/// Absolute finalization floor of the liveness target; the fresh frontier above
/// the baseline always dominates it.
const REQUIRED_CONTAINERS: u64 = 1;

#[cfg(test)]
std::thread_local! {
    /// Whether a [`StalledLeadIn`] on this thread keeps every blackout's
    /// connected run from reaching its views.
    static STALLED_LEAD_IN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While alive, no blackout's connected run on this thread reaches its views,
/// so each lasts until its fallback.
#[cfg(test)]
#[must_use]
pub(crate) struct StalledLeadIn(bool);

#[cfg(test)]
impl StalledLeadIn {
    pub(crate) fn new() -> Self {
        Self(STALLED_LEAD_IN.replace(true))
    }
}

#[cfg(test)]
impl Drop for StalledLeadIn {
    fn drop(&mut self) {
        STALLED_LEAD_IN.set(self.0);
    }
}

/// The engine knobs, the congestion, the heterogeneous settings and the channel
/// cut of a run.
pub(crate) type Plans = (
    commonware_consensus_fuzz_core::knobs::KnobPlan,
    congestion::CongestionPlan,
    commonware_consensus_fuzz_core::hetero::HeteroPlan,
    channel_cut::ChannelCutPlan,
);

std::thread_local! {
    /// The plans of the runs on this thread in place of the drawn ones
    /// ([`base_input`]), while a [`PinnedPlans`] holds them.
    static PINNED_PLANS: std::cell::Cell<Option<Plans>> = const { std::cell::Cell::new(None) };
}

/// While alive, the runs on this thread take the plans it pins instead of the
/// ones their raw bytes draw.
#[must_use]
pub(crate) struct PinnedPlans(Option<Plans>);

impl PinnedPlans {
    #[cfg(test)]
    pub(crate) fn new(plans: Plans) -> Self {
        Self(PINNED_PLANS.replace(Some(plans)))
    }

    /// The default plans, so the filler bytes of a scripted input draw none.
    pub(crate) fn defaults() -> Self {
        Self(PINNED_PLANS.replace(Some(Default::default())))
    }
}

impl Drop for PinnedPlans {
    fn drop(&mut self) {
        PINNED_PLANS.set(self.0);
    }
}

/// Runs `run` with the default engine knobs, congestion, heterogeneous settings
/// and channel cut for every run on this thread, whatever the plans stream of
/// its raw bytes draws: a fixed matrix whose checks assume the
/// engine defaults and an unbroken network after `T` runs under it.
pub fn with_default_plans<T>(run: impl FnOnce() -> T) -> T {
    let _plans = PinnedPlans::defaults();
    run()
}

/// One blackout of the script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blackout {
    /// Connected run before the links are removed, drawn as a time: the views
    /// every validator of the crash set finalizes first, one per
    /// [`START_MS_PER_VIEW`], rounded up, waited for at most [`MAX_START_MS`].
    pub start_ms: u64,
    /// Isolation before the crash.
    pub isolate_ms: u64,
    /// Bit `i` selects live validator `i + 1`; zero, or a mask that selects no
    /// live validator, selects every live validator.
    pub crash_mask: u8,
    /// Time every crashed validator stays down before the first restart.
    pub down_ms: u64,
    /// Time from the start of one restart to the start of the next.
    pub stagger_ms: u64,
    /// Restore the links before the first restart instead of after the last.
    pub relink_first: bool,
}

impl Blackout {
    /// The views every validator of the crash set finalizes, past the frontier
    /// at the previous heal, before this blackout removes the links.
    pub const fn lead_in_views(&self) -> u64 {
        self.start_ms.div_ceil(START_MS_PER_VIEW)
    }

    /// The participant indices this blackout crashes, in index order.
    pub fn crash_set(&self, absent: bool) -> Vec<usize> {
        let live = live_validators(absent);
        let selected: Vec<usize> = (0..MAX_CRASH_MASK.count_ones() as usize)
            .filter(|bit| self.crash_mask & (1 << bit) != 0)
            .map(|bit| bit + 1)
            .filter(|validator| live.contains(validator))
            .collect();
        if selected.is_empty() { live } else { selected }
    }
}

/// The scenario's input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzInput {
    /// The runtime's entropy: a copy of the whole input, at most
    /// [`MAX_RAW_BYTES`].
    pub raw_bytes: Vec<u8>,
    /// Participant 0 never runs an engine.
    pub absent: bool,
    pub latency_ms: u64,
    pub jitter_ms: u64,
    /// At least [`MIN_BLACKOUTS`], at most [`MAX_BLACKOUTS`].
    pub blackouts: Vec<Blackout>,
}

impl<'a> Arbitrary<'a> for Blackout {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            start_ms: u.int_in_range(0..=MAX_START_MS)?,
            isolate_ms: MAX_ISOLATE_MS - u.int_in_range(0..=MAX_ISOLATE_MS)?,
            crash_mask: u.int_in_range(0..=MAX_CRASH_MASK)?,
            down_ms: u.int_in_range(0..=MAX_DOWN_MS)?,
            stagger_ms: u.int_in_range(0..=MAX_STAGGER_MS)?,
            relink_first: u.int_in_range(0..=1u8)? == 0,
        })
    }
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let raw_bytes = u
            .peek_bytes(u.len().min(MAX_RAW_BYTES))
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        let absent = u.int_in_range(0..=ABSENT_DRAW_MAX)? != ABSENT_DRAW_MAX;
        let latency_ms = u.int_in_range(MIN_LATENCY_MS..=MAX_LATENCY_MS)?;
        let jitter_ms = u.int_in_range(0..=MAX_JITTER_MS)?;
        let count = u.int_in_range(MIN_BLACKOUTS..=MAX_BLACKOUTS)?;
        let blackouts = (0..count)
            .map(|_| Blackout::arbitrary(u))
            .collect::<arbitrary::Result<_>>()?;
        Ok(Self {
            raw_bytes,
            absent,
            latency_ms,
            jitter_ms,
            blackouts,
        })
    }
}

/// What the cut of one blackout read for one validator of its crash set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutValue {
    pub validator: usize,
    /// The engine's `current_view` gauge.
    pub current_view: u64,
    /// The validator's retained reporter holds its own nullify at
    /// `current_view`.
    pub own_nullify: bool,
}

/// The result of one blackout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlackoutReport {
    pub crash_set: Vec<usize>,
    /// Every validator of the crash set had reported its own nullify for its
    /// current view at the cut.
    pub all_nullified: bool,
    /// The values the cut read, one per validator of the crash set.
    pub cut: Vec<CutValue>,
    /// Every validator of the crash set had reported a finalization above the
    /// frontier at the previous heal (at the run's start, for the first
    /// blackout) when the links were removed: it crashed with state newer
    /// than its last restart.
    pub crashed_with_state: bool,
}

/// The result of one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub blackouts: Vec<BlackoutReport>,
    /// The highest finalized view any live validator reported up to `T`.
    pub max_baseline: u64,
    /// Simulated time from `T` to the last live validator's fresh finalization.
    pub recovery: Duration,
    /// The run had the shape a cluster-wide restart after a nullify needs:
    /// participant 0 absent, every live validator crashed, and `all_nullified`
    /// in some blackout.
    pub full_restart_after_nullify: bool,
    /// The liveness window passed while fewer than a quorum of live validators had one-time
    /// slots left, so liveness was not asserted: `recovery` is then the whole wait.
    pub slots_exhausted: bool,
    /// The run's engine settings are aggressive, or its congestion or channel cut is
    /// persistent ([`liveness_safe`]), so no liveness window followed `T`: `recovery` is
    /// zero.
    pub safety_only: bool,
}

/// A fault planted at the observation boundary of an invariant, for negative
/// controls. [`fuzz`] and [`run`] plant nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plant {
    None,
    /// From `T` on, no finalization of `validator` reaches the liveness check.
    SilenceFinalizations {
        validator: usize,
    },
    /// Before the end checks, `validator`'s reporter gets a finalize vote for a
    /// second payload at the highest view it finalize-voted for.
    ConflictingFinalization {
        validator: usize,
    },
    /// Right before `validator` is restarted in the first blackout, its reporter gets
    /// an own nullify at a view the run cannot reach.
    UndurableVote {
        validator: usize,
    },
    /// In the first blackout, `validator` restarts on an empty partition: it forgets its
    /// journal, so a scheme with one-time slots signs from slot zero again.
    AmnesiacRestart {
        validator: usize,
    },
    /// Right before a runtime crash, `validator`'s vote channel is closed, so
    /// its engine returns on its own before the cut.
    ReturnBeforeRuntimeCrash {
        validator: usize,
    },
}

/// Views above the highest view a reporter holds a vote for, at which
/// [`Plant::UndurableVote`] puts its nullify.
const PLANTED_VIEW_GAP: u64 = 1_000;

/// Gives `summary` an own nullify of `validator` at [`PLANTED_VIEW_GAP`] views
/// above the highest view it holds a vote for: a vote no journal holds.
pub(crate) fn plant_undurable_nullify<P: Simplex, L: elector::Config<P::Scheme>>(
    summary: &reporter::Reporter<deterministic::Context, P::Scheme, L, Sha256Digest>,
    validator: PublicKeyOf<P>,
) {
    let highest = [
        summary.notarizes.lock().keys().max().copied(),
        summary.nullifies.lock().keys().max().copied(),
        summary.finalizes.lock().keys().max().copied(),
    ]
    .into_iter()
    .flatten()
    .max()
    .map_or(0, |view| view.get());
    summary
        .nullifies
        .lock()
        .entry(View::new(highest + PLANTED_VIEW_GAP))
        .or_default()
        .insert(validator);
}

/// One step of a run, for tests that check the script's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    /// An engine was built for `validator` at setup.
    Started {
        validator: usize,
        generation: u32,
        partition: String,
    },
    Linked {
        from: usize,
        to: usize,
        latency_ms: u64,
        jitter_ms: u64,
        /// Every message on the link is delivered.
        lossless: bool,
    },
    Unlinked {
        from: usize,
        to: usize,
    },
    /// Blackout `index` begins its connected run.
    BlackoutStarted {
        index: usize,
    },
    /// Every link between live validators is gone.
    Isolated,
    /// The cut of step 3 was read.
    Cut,
    /// The blackout's crash crashed the whole runtime under `plan`, right after the cut.
    /// The next runtime resumes the blackout with every validator of the crash set crash-
    /// stopped, and the restarts rebuild them on what the storage kept.
    RuntimeCrashed {
        plan: TornCrash,
        /// The highest finalization any live validator reported before the
        /// crash: the carried frontier the next runtime's liveness baseline
        /// starts from.
        baseline: u64,
        /// The durability operations waiting out their turns at the crash, whose
        /// bytes the crash finds in flight.
        waiting: usize,
    },
    /// Both task handles of `validator` were aborted; every validator of the
    /// crash set is aborted at one instant, before any handle is awaited.
    Aborted {
        validator: usize,
    },
    /// Both task handles of `validator` finished.
    Stopped {
        validator: usize,
    },
    /// Every link between live validators is back.
    Relinked,
    /// The restart of `validator` begins; restarts of one blackout begin
    /// `stagger_ms` apart, in index order.
    Restarting {
        validator: usize,
    },
    /// `validator` was rebuilt on its partition.
    Restarted {
        validator: usize,
        generation: u32,
        partition: String,
        same_reporter: bool,
    },
    /// `T`: the last blackout is healed.
    Healed {
        max_baseline: u64,
        target: u64,
    },
    /// `validator` first reported a finalization at or above the target.
    Crossed {
        validator: usize,
        view: u64,
    },
    /// The settle window after the liveness check ended.
    Settled,
    /// The crash-fault runner's safety checks passed over every live validator.
    SafetyChecked {
        validators: Vec<usize>,
    },
}

/// An [`Observation`] with its simulated time since the run started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    pub at: Duration,
    pub what: Observation,
}

/// The participant indices that run an engine.
pub fn live_validators(absent: bool) -> Vec<usize> {
    (0..PARTICIPANTS)
        .filter(|index| !absent || *index != ABSENT_PARTICIPANT)
        .collect()
}

/// Whether `nullifies` (a reporter's map from view to nullify signers) holds
/// `me` at `current_view`. A gauge of 0 never matches.
pub fn own_nullify_at<K: Eq + std::hash::Hash>(
    nullifies: &HashMap<View, HashSet<K>>,
    me: &K,
    current_view: u64,
) -> bool {
    current_view > 0
        && nullifies
            .get(&View::new(current_view))
            .is_some_and(|signers| signers.contains(me))
}

/// The `all_nullified` flag of a cut: every validator was past view 0 and held
/// its own nullify at its current view.
pub fn all_nullified(cut: &[CutValue]) -> bool {
    cut.iter()
        .all(|value| value.current_view > 0 && value.own_nullify)
}

/// The fuzz entry.
pub fn fuzz(input: FuzzInput) {
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    run(input);
}

/// The fuzz entry of the WOTS+C variant.
pub fn fuzz_wots_c(input: FuzzInput) {
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    run_inner::<SimplexWotsC>(input, Plant::None, false);
}

/// Run one scenario and return its report.
pub fn run(input: FuzzInput) -> Report {
    run_inner::<SimplexCertificateMock>(input, Plant::None, false).0
}

/// [`run`] with a planted fault, also returning every [`Observation`].
pub fn run_observed(input: FuzzInput, plant: Plant) -> (Report, Vec<Observed>) {
    run_inner::<SimplexCertificateMock>(input, plant, true)
}

/// [`run_observed`] on WOTS+C.
pub fn run_wots_c_observed(input: FuzzInput, plant: Plant) -> (Report, Vec<Observed>) {
    run_inner::<SimplexWotsC>(input, plant, true)
}

/// Mixed into every raw byte for the shape stream of [`base_input`].
pub(crate) const SHAPE_TAG: u8 = 0xe1;

/// The shared constructors' input for this scenario: four participants, connected,
/// every engine certifying. The shape stream (each raw byte XOR [`SHAPE_TAG`]) gives
/// the term length, uniform over `[1, MAX_TERM_LENGTH]`, then the lookahead and the
/// handoff ([`draw_lookahead_and_handoff`]); the plans stream gives the engine knobs,
/// the congestion, the heterogeneous settings and the channel cut
/// ([`crate::draw_tagged_plans`]), whose cut acts on the P2P channels only
/// ([`channel_cut::ChannelCutPlan::for_p2p_only`]). Neither reads a byte the script
/// decodes.
pub(crate) fn base_input(raw_bytes: Vec<u8>) -> commonware_consensus_fuzz_core::FuzzInput {
    let mut shape = FuzzRng::new(raw_bytes.iter().map(|byte| byte ^ SHAPE_TAG).collect());
    let term_length = TermLength::new(
        std::num::NonZeroU32::new(shape.random_range(1..=MAX_TERM_LENGTH))
            .expect("at least one view"),
    );
    let (optimistic_views, handoff) = draw_lookahead_and_handoff(&mut shape, term_length);
    let mut input = commonware_consensus_fuzz_core::FuzzInput {
        tape: Vec::new(),
        raw_bytes,
        required_containers: REQUIRED_CONTAINERS,
        term_length,
        optimistic_views,
        slow_certifiers: false,
        handoff,
        degraded_network: false,
        degraded_victim: N4F0C4.n as usize - 1,
        configuration: N4F0C4,
        partition: Partition::Connected,
        strategy: StrategyChoice::AnyScope,
        mailbox_size: commonware_consensus_fuzz_core::DEFAULT_MAILBOX_SIZE,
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
        fault_profile: commonware_consensus_fuzz_core::fault_profile::FaultProfilePlan::default(),
    };
    if let Some((knobs, congestion, hetero, channel_cut)) = PINNED_PLANS.get() {
        input.knobs = knobs;
        input.congestion = congestion;
        input.hetero = hetero;
        input.channel_cut = channel_cut;
        return input;
    }
    crate::draw_tagged_plans(&mut input, crate::PlansLane::Drawn);
    // The engines take their blocks from the consensus mock relay, so the cut
    // acts on the three P2P channels only.
    input.channel_cut = input.channel_cut.for_p2p_only();
    input
}

/// Whether a run of `base` asserts liveness: no aggressive engine settings
/// ([`commonware_consensus_fuzz_core::FuzzInput::window_scale`]) and no congestion or
/// channel cut that outlasts `T`
/// ([`congestion::CongestionPlan::is_liveness_safe`],
/// [`channel_cut::ChannelCutPlan::is_liveness_safe`]).
pub fn liveness_safe(base: &commonware_consensus_fuzz_core::FuzzInput) -> bool {
    base.window_scale().is_liveness_safe()
        && base.congestion.is_liveness_safe()
        && base.channel_cut.is_liveness_safe()
}

struct Recorder {
    enabled: bool,
    start: SystemTime,
    events: Vec<Observed>,
}

impl Recorder {
    fn push(&mut self, context: &deterministic::Context, what: Observation) {
        self.push_at(context.current(), what);
    }

    fn push_at(&mut self, at: SystemTime, what: Observation) {
        if self.enabled {
            let at = at
                .duration_since(self.start)
                .expect("simulated time never runs backwards");
            self.events.push(Observed { at, what });
        }
    }
}

struct Links<K: commonware_utils::Array> {
    oracle: Oracle<K, deterministic::Context>,
    participants: Vec<K>,
    live: Vec<usize>,
    link: Link,
}

impl<K: commonware_utils::Array> Links<K> {
    async fn remove(
        &self,
        from: usize,
        to: usize,
        recorder: &mut Recorder,
        context: &deterministic::Context,
    ) {
        self.oracle
            .remove_link(
                self.participants[from].clone(),
                self.participants[to].clone(),
            )
            .await
            .unwrap_or_else(|error| {
                panic!("blackout harness: remove_link failed for {from}->{to}: {error}")
            });
        recorder.push(context, Observation::Unlinked { from, to });
    }

    async fn add(
        &self,
        from: usize,
        to: usize,
        recorder: &mut Recorder,
        context: &deterministic::Context,
    ) {
        self.oracle
            .add_link(
                self.participants[from].clone(),
                self.participants[to].clone(),
                self.link.clone(),
            )
            .await
            .unwrap_or_else(|error| {
                panic!("blackout harness: add_link failed for {from}->{to}: {error}")
            });
        recorder.push(
            context,
            Observation::Linked {
                from,
                to,
                latency_ms: self.link.latency.as_millis() as u64,
                jitter_ms: self.link.jitter.as_millis() as u64,
                lossless: self.link.success_rate == probability!(1.0),
            },
        );
    }

    fn live_pairs(&self) -> Vec<(usize, usize)> {
        let mut pairs = Vec::new();
        for &from in &self.live {
            for &to in &self.live {
                if from != to {
                    pairs.push((from, to));
                }
            }
        }
        pairs
    }

    async fn isolate(&self, recorder: &mut Recorder, context: &deterministic::Context) {
        for (from, to) in self.live_pairs() {
            self.remove(from, to, recorder, context).await;
        }
        recorder.push(context, Observation::Isolated);
    }

    async fn relink(&self, recorder: &mut Recorder, context: &deterministic::Context) {
        for (from, to) in self.live_pairs() {
            self.add(from, to, recorder, context).await;
        }
        recorder.push(context, Observation::Relinked);
    }
}

/// What a crash-stopped validator carries across the runtime crash.
struct CrashedValidator<P: Simplex> {
    idx: usize,
    partition: String,
    generation: u32,
    frontier: JournalFrontier,
    records: ReporterRecords<<P as Simplex>::Scheme, Sha256Digest>,
    /// Whether an engine of it returned on its own before the crash, for the
    /// end check of the next runtime.
    engine_returned: bool,
}

/// What a blackout run carries across its runtime crash.
struct BlackoutCarry<P: Simplex> {
    recorder: Recorder,
    participants: Vec<PublicKeyOf<P>>,
    schemes: Vec<<P as Simplex>::Scheme>,
    validators: Vec<CrashedValidator<P>>,
    latest: Vec<u64>,
    blackout_reports: Vec<BlackoutReport>,
    /// The blackout whose crash crashed the runtime.
    crashed: usize,
}

/// Runs the scenario.
///
/// When the run has a blackout whose crash set is every live validator, one of them, chosen
/// from the runtime's random stream, crashes the whole runtime instead of aborting the
/// validators: the first runtime arms the crash plan's write fault before any engine runs,
/// and at that blackout runs on for the plan's wait, reads the cut and ends. The second
/// runtime rebuilds the network on the same keys, with no link between live validators, and
/// the validators crash-stopped around the records of their reporters; the blackout then
/// goes on with its downtime and restarts, which open the partitions the crash left. Every
/// other blackout stays inside a runtime, and a run that arms a clog, gray-failure or slow
/// plan never crashes its runtime.
fn run_inner<P: Simplex>(input: FuzzInput, plant: Plant, observe: bool) -> (Report, Vec<Observed>) {
    let rng = FuzzRng::new(input.raw_bytes.clone());
    let _sizes = commonware_consensus_fuzz_core::sizes::arm(&input.raw_bytes);
    let base = base_input(input.raw_bytes.clone());
    commonware_consensus_fuzz_core::reach::record_engine_and_network_plans(&base);
    let plans = format!(
        "{} {} {} {}",
        base.knobs, base.congestion, base.hetero, base.channel_cut
    );
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("consensus fuzz blackout: {plans}");
    }
    let executor = deterministic::Runner::new(
        deterministic::Config::new()
            .with_rng(rng)
            .with_timeout(Some(runtime_deadline(
                yielding_sync::turns(),
                base.window_scale(),
            ))),
    );
    let raw_bytes = input.raw_bytes.clone();
    let run_result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
        torn_crash::run(executor, |context, carry| {
            blackout_phase::<P>(context, input.clone(), plant, observe, carry)
        })
    }));
    let (output, auditor) = run_result.unwrap_or_else(|payload| {
        eprintln!("Panicked with raw_bytes: {raw_bytes:?} {plans}");
        panic::resume_unwind(payload)
    });
    // The last runtime has ended, its task teardown included.
    if let Some(auditor) = auditor {
        commonware_consensus_fuzz_core::run_digest::record(|| auditor.state());
    }
    output
}

/// Brings `clock` up to every finalization the `live` reporters recorded. A monitor holds
/// only the last view its reporter sent, and a reporter sends a finalization it admits
/// after a higher one too, so the drained monitors can sit below what was reported.
fn settle_frontier<P: Simplex>(
    clock: &mut FinalizationClock,
    reporters: &HashMap<usize, ChaosReporter<P>>,
    live: &[usize],
) {
    clock.drain();
    for &i in live {
        if let Some(view) = reporters[&i].inner().finalizations.lock().keys().max() {
            clock.latest[i] = clock.latest[i].max(view.get());
        }
    }
}

/// One runtime of a blackout run: the whole run, or the part before or after the runtime
/// crash. While a run digest capture is open
/// (`commonware_consensus_fuzz_core::run_digest`), the last one returns its auditor with the
/// output, for the digest after the runtime ends.
async fn blackout_phase<P: Simplex>(
    mut context: deterministic::Context,
    input: FuzzInput,
    plant: Plant,
    observe: bool,
    carry: Option<BlackoutCarry<P>>,
) -> Phase<BlackoutCarry<P>, ((Report, Vec<Observed>), Option<Arc<deterministic::Auditor>>)> {
    let base = base_input(input.raw_bytes.clone());
    let live = live_validators(input.absent);
    let term_length = P::effective_term_length(base.term_length);
    let resumed = carry.as_ref().map(|carry| carry.crashed);
    let (mut recorder, oracle, participants, schemes, mut registrations, carried) = match carry {
        None => {
            let recorder = Recorder {
                enabled: observe,
                start: context.current(),
                events: Vec::new(),
            };
            let (oracle, participants, schemes, registrations) =
                setup_network::<P>(&mut context, &base).await;
            (recorder, oracle, participants, schemes, registrations, None)
        }
        Some(carry) => {
            let (oracle, participants, schemes, registrations) = setup_network_with_keys::<P>(
                &mut context,
                &base,
                carry.participants,
                carry.schemes,
            )
            .await;
            (
                carry.recorder,
                oracle,
                participants,
                schemes,
                registrations,
                Some((carry.validators, carry.latest, carry.blackout_reports)),
            )
        }
    };
    let relay = Arc::new(relay::Relay::new());

    // The first runtime picks one whole-live-set blackout to crash the runtime and arms the
    // crash plan's write fault before any engine runs.
    let mut crash = None;
    if resumed.is_none() && !clog::armed() && gray_failure::armed().is_none() && !slow::slowed_run()
    {
        let whole: Vec<usize> = input
            .blackouts
            .iter()
            .enumerate()
            .filter(|(_, blackout)| blackout.crash_set(input.absent) == live)
            .map(|(index, _)| index)
            .collect();
        if !whole.is_empty() {
            let at = whole[context.random_range(0..whole.len())];
            // The wait covers the suspended syncs of the running mode: none outside the fuzz
            // entry, whose scope suspends them.
            let plan = TornCrash::draw(&mut context, yielding_sync::turns());
            plan.arm(&context);
            crash = Some((at, plan));
        }
    }

    // Replace the default mesh of `setup_network`: links only between live validators,
    // with the input's latency and jitter. A resumed run starts where the crash left it,
    // with every link between live validators removed, and records no link change for it.
    let links = Links {
        oracle: oracle.clone(),
        participants: participants.clone(),
        live: live.clone(),
        link: Link {
            latency: Duration::from_millis(input.latency_ms),
            jitter: Duration::from_millis(input.jitter_ms),
            success_rate: probability!(1.0),
        },
    };
    let recording = std::mem::replace(&mut recorder.enabled, observe && resumed.is_none());
    for from in 0..PARTICIPANTS {
        for to in 0..PARTICIPANTS {
            if from != to {
                links.remove(from, to, &mut recorder, &context).await;
            }
        }
    }
    recorder.enabled = recording;
    if resumed.is_none() {
        links.relink(&mut recorder, &context).await;
    }

    // The congestion and the channel cut hold from the start of each runtime; a
    // temporary one is lifted at `T`. Every engine runs its own settings, and the
    // checks read each engine's static handoff decision.
    congestion::apply(&oracle, &participants, &base.congestion, base.configuration).await;
    let gate = Arc::new(ChannelCutGate::new(
        &base.channel_cut,
        &participants,
        base.configuration.faults as usize,
    ));
    gate.activate();
    let _per_node_handoff = crate::arm_per_node_handoff(&base, &participants, term_length);

    let mut managed: HashMap<usize, ChaosValidator<P>> = HashMap::new();
    let mut latest = vec![0u64; PARTICIPANTS];
    let mut blackout_reports = Vec::with_capacity(input.blackouts.len());
    if let Some((validators, carried_latest, carried_reports)) = carried {
        for crashed in validators {
            let validator = participants[crashed.idx].clone();
            let reporter = ChaosReporter::<P>::resume(
                context
                    .child("validator")
                    .with_attribute("public_key", &validator)
                    .child("reporter"),
                reporter::Config {
                    participants: participants
                        .as_slice()
                        .try_into()
                        .expect("public keys are unique"),
                    scheme: schemes[crashed.idx].clone(),
                    elector: P::elector(
                        term_length,
                        base.node_config(crashed.idx, term_length).optimistic_views,
                    ),
                },
                crashed.records,
            );
            let mv = ChaosValidator::<P>::restored(
                crashed.idx,
                validator,
                schemes[crashed.idx].clone(),
                crashed.partition,
                crashed.generation,
                reporter,
                crashed.frontier,
                crashed.engine_returned,
            );
            managed.insert(crashed.idx, mv);
        }
        latest = carried_latest;
        blackout_reports = carried_reports;
    } else {
        for &i in &live {
            let validator = participants[i].clone();
            let channels = registrations
                .remove(&validator)
                .expect("blackout harness: participant was not registered");
            let (pending, recovered, resolver) = channel_cut::wrap(&gate, &validator, channels);
            let ctx = context
                .child("validator")
                .with_attribute("public_key", &validator);
            let partition = validator.to_string();
            let node = base.node_config(i, term_length);
            let mv = build_validator_with_settings::<P, _, _, _, _, _, _, _, _>(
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
                base.mailbox_size,
                node.forwarding,
                partition,
                pending,
                recovered,
                resolver,
                base.certify,
                node.handoff,
                base.reporting,
                EngineSettings::from_knobs(&node.knobs),
            );
            recorder.push(
                &context,
                Observation::Started {
                    validator: i,
                    generation: mv.generation(),
                    partition: mv.partition().to_string(),
                },
            );
            managed.insert(i, mv);
        }
    }
    let reporters: HashMap<usize, ChaosReporter<P>> =
        managed.iter().map(|(i, mv)| (*i, mv.reporter())).collect();

    // Subscribe once per live reporter; a restart keeps the reporter, so its
    // monitor keeps delivering.
    let mut clock = FinalizationClock {
        latest,
        monitors: Vec::with_capacity(live.len()),
    };
    for &i in &live {
        let (reported, monitor): (View, IndexSubscription<View>) =
            reporters[&i].clone().subscribe().await;
        clock.latest[i] = clock.latest[i].max(reported.get());
        clock.monitors.push((i, monitor));
    }

    for (index, blackout) in input
        .blackouts
        .iter()
        .enumerate()
        .skip(resumed.unwrap_or(0))
    {
        let crash_set = blackout.crash_set(input.absent);
        if resumed != Some(index) {
            recorder.push(&context, Observation::BlackoutStarted { index });
            // The connected run lasts until every validator of the crash set
            // finalizes the blackout's views past the frontier at the previous
            // heal, or until its fallback.
            settle_frontier::<P>(&mut clock, &reporters, &live);
            let healed_at = live.iter().map(|&i| clock.latest[i]).max().unwrap_or(0);
            let views = blackout.lead_in_views();
            #[cfg(test)]
            let views = if STALLED_LEAD_IN.get() && views > 0 {
                u64::MAX / 2
            } else {
                views
            };
            if views > 0 {
                let deadline = context.current() + Duration::from_millis(MAX_START_MS);
                let target = healed_at.saturating_add(views - 1);
                'lead_in: for &i in &crash_set {
                    let node = HashSet::from([i]);
                    while clock.latest[i] <= target {
                        let boundary = wait_for_step_boundary(
                            &mut context,
                            &mut clock,
                            &node,
                            target,
                            deadline,
                        )
                        .await;
                        if matches!(boundary, StepBoundary::Timeout) {
                            break 'lead_in;
                        }
                    }
                }
            }
            settle_frontier::<P>(&mut clock, &reporters, &live);
            let crashed_with_state = crash_set.iter().all(|&i| clock.latest[i] > healed_at);
            links.isolate(&mut recorder, &context).await;
            context
                .sleep(Duration::from_millis(blackout.isolate_ms))
                .await;
            let runtime_crash = crash.filter(|(at, _)| *at == index).map(|(_, plan)| plan);
            if let Some(plan) = runtime_crash {
                if let Plant::ReturnBeforeRuntimeCrash { validator } = plant {
                    let quota = commonware_runtime::Quota::per_second(std::num::NonZeroU32::MAX);
                    let _ = oracle
                        .control(participants[validator].clone())
                        .register(0, quota)
                        .await;
                    context.sleep(Duration::from_millis(10)).await;
                }
                plan.wait(&context).await;
            }

            // An engine that returned on its own has no voter gauges for the cut to
            // read, so the crash set's engines are judged first.
            crate::check_managed_engines(
                managed
                    .iter_mut()
                    .filter(|(i, _)| crash_set.contains(i))
                    .map(|(_, mv)| mv),
            );
            // The cut: one metrics snapshot and one reporter read per validator,
            // with no await in between, so every value is from one instant.
            let metrics = context.encode();
            let cut: Vec<CutValue> = crash_set
                .iter()
                .map(|&i| {
                    let me = &participants[i];
                    let current_view =
                        evidence::current_view(&metrics, &state_bounds::Node::public_key(me));
                    let own_nullify =
                        own_nullify_at(&reporters[&i].inner().nullifies.lock(), me, current_view);
                    CutValue {
                        validator: i,
                        current_view,
                        own_nullify,
                    }
                })
                .collect();
            recorder.push(&context, Observation::Cut);
            blackout_reports.push(BlackoutReport {
                crash_set: crash_set.clone(),
                all_nullified: all_nullified(&cut),
                cut,
                crashed_with_state,
            });

            // The runtime crash stops every validator at the instant of the cut.
            if let Some(plan) = runtime_crash {
                // The monitors' queued finalizations die with the runtime, and
                // the next runtime's reporters subscribe from view zero, so the
                // carried frontier must hold every finalization reported so far.
                settle_frontier::<P>(&mut clock, &reporters, &live);
                let baseline = live.iter().map(|&i| clock.latest[i]).max().unwrap_or(0);
                let waiting = yielding_sync::waiting();
                recorder.push(
                    &context,
                    Observation::RuntimeCrashed {
                        plan,
                        baseline,
                        waiting,
                    },
                );
                for &i in &crash_set {
                    recorder.push(&context, Observation::Aborted { validator: i });
                }
                for &i in &crash_set {
                    recorder.push(&context, Observation::Stopped { validator: i });
                }
                let validators = crash_set
                    .iter()
                    .map(|i| {
                        let mv = managed.get_mut(i).expect("crash set holds live validators");
                        CrashedValidator {
                            idx: *i,
                            partition: mv.partition().to_string(),
                            generation: mv.generation(),
                            frontier: mv.frontier(),
                            records: mv.reporter().records(),
                            engine_returned: mv.engine_returned(),
                        }
                    })
                    .collect();
                return Phase::Crash(BlackoutCarry {
                    recorder,
                    participants,
                    schemes,
                    validators,
                    latest: clock.latest,
                    blackout_reports,
                    crashed: index,
                });
            }

            // Crash the whole set at one instant: abort every handle before
            // awaiting any of them.
            let mut handles = Vec::with_capacity(crash_set.len() * 2);
            for &i in &crash_set {
                let mv = managed
                    .get_mut(&i)
                    .expect("crash set holds live validators");
                for handle in [mv.take_engine_handle(), mv.take_app_handle()]
                    .into_iter()
                    .flatten()
                {
                    handle.abort();
                    handles.push(handle);
                }
                recorder.push(&context, Observation::Aborted { validator: i });
            }
            for handle in handles {
                let _ = handle.await;
            }
            for &i in &crash_set {
                managed
                    .get_mut(&i)
                    .expect("crash set holds live validators")
                    .mark_crashed();
                recorder.push(&context, Observation::Stopped { validator: i });
            }
        }
        context.sleep(Duration::from_millis(blackout.down_ms)).await;
        if blackout.relink_first {
            links.relink(&mut recorder, &context).await;
        }
        // Restart `k` of the crash set starts `k * stagger_ms` after the
        // first one, so the restarts run concurrently and a zero stagger
        // starts every restart at one instant.
        let participants_ref = &participants;
        let relay_ref = &relay;
        let base_ref = &base;
        let context_ref = &context;
        let gate_ref = &gate;
        let restarts: Vec<_> = crash_set
            .iter()
            .enumerate()
            .map(|(position, &i)| {
                let mut mv = managed.remove(&i).expect("crash set holds live validators");
                let mut oracle = oracle.clone();
                let offset = Duration::from_millis(blackout.stagger_ms * position as u64);
                async move {
                    if !offset.is_zero() {
                        context_ref.sleep(offset).await;
                    }
                    let started = context_ref.current();
                    if index == 0
                        && let Plant::UndurableVote { validator } = plant
                        && validator == i
                    {
                        plant_undurable_nullify::<P, _>(
                            mv.reporter().inner(),
                            participants_ref[validator].clone(),
                        );
                    }
                    if index == 0 && plant == (Plant::AmnesiacRestart { validator: i }) {
                        restart_amnesiac::<P>(
                            &mut mv,
                            context_ref,
                            &mut oracle,
                            participants_ref,
                            relay_ref,
                            base_ref,
                            gate_ref,
                        )
                        .await;
                    } else {
                        restart_durable::<P>(
                            &mut mv,
                            context_ref,
                            &mut oracle,
                            participants_ref,
                            relay_ref,
                            base_ref,
                            Duration::ZERO,
                            Some(gate_ref),
                        )
                        .await;
                    }
                    (i, mv, started, context_ref.current())
                }
            })
            .collect();
        let mut steps = Vec::with_capacity(crash_set.len() * 2);
        for (i, mv, started, finished) in join_all(restarts).await {
            let same_reporter = Arc::ptr_eq(
                &mv.reporter().inner().finalizes,
                &reporters[&i].inner().finalizes,
            );
            steps.push((started, Observation::Restarting { validator: i }));
            steps.push((
                finished,
                Observation::Restarted {
                    validator: i,
                    generation: mv.generation(),
                    partition: mv.partition().to_string(),
                    same_reporter,
                },
            ));
            managed.insert(i, mv);
        }
        steps.sort_by_key(|(at, _)| *at);
        for (at, what) in steps {
            recorder.push_at(at, what);
        }
        if !blackout.relink_first {
            links.relink(&mut recorder, &context).await;
        }
    }
    // `T`: a temporary channel cut and a temporary congestion end here. The cut
    // heals first, so the gate drops nothing the clear or the release frees.
    if !base.channel_cut.is_persistent() {
        gate.heal();
    }
    if base.congestion.is_temporary() && base.congestion.has_bandwidth_fault() {
        congestion::clear(&oracle, &participants).await;
    }
    clog::release_all().await;
    let safety_only = !liveness_safe(&base);

    // A planted silence replaces the validator's monitor with one whose
    // sender is held and never used.
    let mut _silenced = None;
    if let Plant::SilenceFinalizations { validator } = plant {
        let (sender, receiver) = ring::channel::<View>(NZUsize!(1));
        let entry = clock
            .monitors
            .iter_mut()
            .find(|(node, _)| *node == validator)
            .expect("plant names a live validator");
        entry.1 = receiver;
        _silenced = Some(sender);
    }
    let live_set: HashSet<usize> = live.iter().copied().collect();
    settle_frontier::<P>(&mut clock, &reporters, &live);
    let max_baseline = clock.baseline(&live_set);
    let target = liveness_target(REQUIRED_CONTAINERS, max_baseline);
    let healed = context.current();
    let window = base.window_scale().scale_window(LIVENESS_WINDOW);
    let deadline = healed + window;
    recorder.push(
        &context,
        Observation::Healed {
            max_baseline,
            target,
        },
    );

    let mut crossed: HashMap<usize, SystemTime> = HashMap::new();
    let mut slots_exhausted = false;
    loop {
        // A safety-only run waits for no crossing.
        if safety_only {
            break;
        }
        clock.drain();
        for &i in &live {
            if clock.latest[i] >= target && !crossed.contains_key(&i) {
                crossed.insert(i, context.current());
                recorder.push(
                    &context,
                    Observation::Crossed {
                        validator: i,
                        view: clock.latest[i],
                    },
                );
            }
        }
        if crossed.len() == live.len() {
            break;
        }
        let lagging: HashSet<usize> = live
            .iter()
            .copied()
            .filter(|i| !crossed.contains_key(i))
            .collect();
        if matches!(
            wait_for_step_boundary(
                &mut context,
                &mut clock,
                &lagging,
                target.saturating_sub(1),
                deadline,
            )
            .await,
            StepBoundary::Timeout
        ) {
            // A validator without slots no longer votes, but it still learns finalizations
            // from the certificates of the others, so only the loss of a voting quorum
            // excuses the missed target.
            let voting = live
                .iter()
                .filter(|&i| P::slots_left(managed[i].scheme()) != Some(0))
                .count();
            if voting
                < N3f1::quorum(commonware_utils::NZU32!(
                    u32::try_from(PARTICIPANTS).expect("committee size fits in u32")
                )) as usize
            {
                slots_exhausted = true;
                break;
            }
            clock.drain();
            let mut diag = String::new();
            for &i in &live {
                if clock.latest[i] >= target {
                    continue;
                }
                let reporter = reporters[&i].inner();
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
                    " validator{i}={{finalization={} notarization={notarization} \
                     nullification={nullification}}}",
                    clock.latest[i],
                );
            }
            panic!(
                "blackout-liveness: no fresh finalization from every live validator within \
                 {window:?} of the last heal (target={target} \
                 max_baseline={max_baseline}); lagging:{diag}"
            );
        }
    }
    let last = if safety_only {
        healed
    } else if slots_exhausted {
        context.current()
    } else {
        crossed
            .values()
            .copied()
            .max()
            .expect("every live validator crossed")
    };
    let recovery = last
        .duration_since(healed)
        .expect("a crossing never precedes the heal");

    context.sleep(CHAOS_FINISH_SETTLE).await;
    clock.drain();
    recorder.push(&context, Observation::Settled);

    if let Plant::ConflictingFinalization { validator } = plant {
        let reporter = reporters[&validator].inner();
        let mut finalizes = reporter.finalizes.lock();
        let view = *finalizes
            .keys()
            .max()
            .expect("plant needs a finalize vote at the validator");
        finalizes
            .entry(view)
            .or_default()
            .entry(Sha256Digest::from([0xb7; 32]))
            .or_default()
            .insert(participants[validator].clone());
    }

    let live_reporters: Vec<ChaosReporter<P>> = live.iter().map(|i| reporters[i].clone()).collect();
    if schemes.iter().any(|scheme| P::slots_left(scheme).is_some()) {
        let logs: Vec<_> = live_reporters
            .iter()
            .map(|reporter| reporter.audit())
            .collect();
        assert!(
            check_one_time_slots::<P>(&logs) > 0,
            "ONE-TIME-SLOT blind: the check saw no signature"
        );
    }
    let mut checker = Checker::new();
    // The checks allow the largest lookahead any live engine runs with.
    let lookahead = live
        .iter()
        .map(|&i| base.node_config(i, term_length).optimistic_views)
        .max()
        .unwrap_or(base.optimistic_views);
    check_safety::<P>(
        base.configuration,
        &mut checker,
        &live_reporters,
        term_length,
        lookahead,
        base.handoff,
    );
    crate::check_managed_engines(managed.values_mut());
    recorder.push(
        &context,
        Observation::SafetyChecked {
            validators: live.clone(),
        },
    );

    let full_restart_after_nullify = input.absent
        && blackout_reports
            .iter()
            .any(|report| report.all_nullified && report.crash_set == live);
    let report = Report {
        blackouts: blackout_reports,
        max_baseline,
        recovery,
        full_restart_after_nullify,
        slots_exhausted,
        safety_only,
    };
    let auditor =
        commonware_consensus_fuzz_core::run_digest::capturing().then(|| context.auditor());
    Phase::Done(((report, recorder.events), auditor))
}

/// Restarts `mv` as [`restart_durable`] does, on its own settings and behind the run's
/// channel cut, but on an empty partition, for [`Plant::AmnesiacRestart`]. It keeps its
/// reporter, so its history before the crash still reaches the end checks.
async fn restart_amnesiac<P: Simplex>(
    mv: &mut ChaosValidator<P>,
    context: &deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    input: &commonware_consensus_fuzz_core::FuzzInput,
    gate: &Arc<ChannelCutGate<PublicKeyOf<P>>>,
) {
    abort_tasks(mv).await;
    let validator = mv.validator().clone();
    let term_length = P::effective_term_length(input.term_length);
    let node = input.node_config(mv.idx(), term_length);
    let mut fresh = commonware_consensus_fuzz_core::utils::register(
        context,
        oracle,
        std::slice::from_ref(&validator),
    )
    .await;
    let channels = fresh
        .remove(&validator)
        .expect("blackout harness: re-registration returned no channels");
    let (pending, recovered, resolver) = channel_cut::wrap(gate, &validator, channels);
    let rebuilt = build_validator_with_settings::<P, P::Elector, _, _, _, _, _, _, _>(
        Some(mv.reporter()),
        context
            .child("validator")
            .with_attribute("public_key", &validator),
        oracle,
        participants,
        P::restart_scheme(mv.scheme(), NAMESPACE),
        validator.clone(),
        P::elector(term_length, node.optimistic_views),
        relay.clone(),
        node.knobs.leader_timeout(),
        node.knobs.certification_timeout(),
        input.mailbox_size,
        node.forwarding,
        amnesia_partition(&validator, mv.generation().wrapping_add(1)),
        pending,
        recovered,
        resolver,
        input.certify,
        node.handoff,
        input.reporting,
        EngineSettings::from_knobs(&node.knobs),
    );
    mv.adopt(rebuilt);
    mv.reporter().set_generation(mv.generation());
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{
        Reporter as _,
        simplex::{
            elector::RoundRobin,
            scheme::wots_c,
            types::{Activity, Finalization, Finalize, Proposal},
        },
        types::{Epoch, Participant, Round, ViewDelta},
    };
    use commonware_consensus_fuzz_core::{
        EPOCH,
        simplex::{
            WotsCEpoch, WotsCKeys, wots_c_certificate_slots, wots_c_signature_slot,
            wots_c_slots_left,
        },
    };
    use commonware_cryptography::{
        certificate::Roster as _, ed25519::PublicKey as Ed25519PublicKey,
    };
    use commonware_cryptography_wots_c::{
        TreeLayout, WotsCBlake3W16,
        consensus::{Certificate as WotsCCertificate, VoteSignature},
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::Runner as _;
    use commonware_utils::non_empty;

    /// The backend of the certificate mock runs.
    type P = SimplexCertificateMock;

    /// The longest the links' removal takes after the connected run.
    const UNLINK: Duration = Duration::from_millis(20);

    /// The simulated time from a blackout's start to its links' removal,
    /// which takes up to [`UNLINK`] after the connected run ends.
    fn connected_run(events: &[Observed]) -> Duration {
        let at = |pick: fn(&Observation) -> bool| {
            events
                .iter()
                .find(|event| pick(&event.what))
                .expect("the blackout ran")
                .at
        };
        at(|event| matches!(event, Observation::Isolated))
            - at(|event| matches!(event, Observation::BlackoutStarted { index: 0 }))
    }

    /// A blackout's connected run lasts until its crash set has finalized the
    /// views its `start_ms` names, well before the drawn time, so the crash
    /// set crashes with state; a cluster that never reaches them is cut at
    /// [`MAX_START_MS`], with the same script after it.
    #[test]
    fn a_blackout_waits_for_finalizations_then_falls_back() {
        let _plans = PinnedPlans::defaults();
        let input = FuzzInput {
            raw_bytes: vec![7; 8],
            absent: true,
            latency_ms: 10,
            jitter_ms: 10,
            blackouts: vec![Blackout {
                start_ms: MAX_START_MS,
                isolate_ms: 500,
                crash_mask: 0,
                down_ms: 0,
                stagger_ms: 0,
                relink_first: true,
            }],
        };
        assert_eq!(input.blackouts[0].lead_in_views(), 6);
        let (report, events) = run_observed(input.clone(), Plant::None);
        let paced = connected_run(&events);
        assert!(paced < Duration::from_millis(MAX_START_MS), "{paced:?}");
        assert!(report.blackouts[0].crashed_with_state, "{report:?}");

        let _stalled = StalledLeadIn::new();
        let (report, events) = run_observed(input, Plant::None);
        let fallback = Duration::from_millis(MAX_START_MS);
        let stalled = connected_run(&events);
        assert!(
            stalled >= fallback && stalled <= fallback + UNLINK,
            "{stalled:?}"
        );
        assert_eq!(report.blackouts.len(), 1);
    }

    /// A cluster restart with state replays its journals under the smallest
    /// storage and mailbox sizes, a section per view among them, and the run
    /// holds every check (no-panic smoke).
    #[test]
    fn a_blackout_under_the_smallest_sizes_smoke() {
        let _plans = PinnedPlans::defaults();
        let _sizes = commonware_consensus_fuzz_core::sizes::force(
            commonware_consensus_fuzz_core::sizes::Sizes::SMALLEST,
        );
        let input = FuzzInput {
            raw_bytes: vec![7; 8],
            absent: true,
            latency_ms: 10,
            jitter_ms: 10,
            blackouts: vec![Blackout {
                start_ms: MAX_START_MS,
                isolate_ms: 500,
                crash_mask: 0,
                down_ms: 0,
                stagger_ms: 0,
                relink_first: true,
            }],
        };
        let _ = run_observed(input, Plant::None);
    }

    /// A `start_ms` of zero cuts at once, with no wait for progress.
    #[test]
    fn a_blackout_drawn_at_zero_cuts_at_once() {
        let _plans = PinnedPlans::defaults();
        let blackout = Blackout {
            start_ms: 0,
            isolate_ms: 500,
            crash_mask: 0,
            down_ms: 0,
            stagger_ms: 0,
            relink_first: true,
        };
        assert_eq!(blackout.lead_in_views(), 0);
        let input = FuzzInput {
            raw_bytes: vec![7; 8],
            absent: true,
            latency_ms: 10,
            jitter_ms: 10,
            blackouts: vec![blackout],
        };
        let (_, events) = run_observed(input, Plant::None);
        let immediate = connected_run(&events);
        assert!(immediate <= UNLINK, "{immediate:?}");
    }

    /// A reporter that admits a finalization below one it reported leaves its monitor on the
    /// lower view; the settled frontier keeps the higher one.
    #[test]
    fn settled_frontier_keeps_a_finalization_reported_before_a_lower_one() {
        deterministic::Runner::default().start(|mut context| async move {
            let base = base_input(Vec::new());
            let (_oracle, participants, schemes, _registrations) =
                setup_network::<P>(&mut context, &base).await;
            let me = live_validators(true)[0];
            let mut reporter = ChaosReporter::<P>::new(
                context.child("reporter"),
                participants[me].clone(),
                0,
                reporter::Config {
                    participants: participants
                        .as_slice()
                        .try_into()
                        .expect("public keys are unique"),
                    scheme: schemes[me].clone(),
                    elector: P::elector(
                        P::effective_term_length(base.term_length),
                        base.optimistic_views,
                    ),
                },
            );
            let (_, monitor) = reporter.clone().subscribe().await;
            let finalization = |view: u64| {
                let proposal = Proposal::new(
                    Round::new(Epoch::new(EPOCH), View::new(view)),
                    View::new(view - 1),
                    Sha256Digest::from([view as u8; 32]),
                );
                let votes: Vec<_> = schemes
                    .iter()
                    .map(|scheme| Finalize::sign(scheme, proposal.clone()).expect("signs"))
                    .collect();
                Finalization::from_finalizes(&schemes[0], non_empty![@votes.iter()], &Sequential)
                    .expect("a quorum assembles")
            };
            reporter.report(Activity::Finalization(finalization(3)));
            reporter.report(Activity::Finalization(finalization(2)));
            let mut clock = FinalizationClock {
                latest: vec![0; PARTICIPANTS],
                monitors: vec![(me, monitor)],
            };
            let reporters = HashMap::from([(me, reporter)]);
            settle_frontier::<P>(&mut clock, &reporters, &[me]);
            assert_eq!(clock.latest[me], 3, "the frontier lost view 3");
        });
    }

    /// One blackout that crashes the validators of `crash_mask` after a connected run of
    /// two views.
    fn wots_c_input(crash_mask: u8) -> FuzzInput {
        FuzzInput {
            raw_bytes: vec![7; 8],
            absent: true,
            latency_ms: 10,
            jitter_ms: 10,
            blackouts: vec![Blackout {
                start_ms: 2 * START_MS_PER_VIEW,
                isolate_ms: 500,
                crash_mask,
                down_ms: 100,
                stagger_ms: 0,
                relink_first: true,
            }],
        }
    }

    /// A WOTS+C blackout of every live validator restarts each on a signer with every slot
    /// unspent, the cluster finalizes again, and the slot check passes.
    #[test]
    fn a_wots_c_blackout_restarts_on_fresh_signers() {
        let _plans = PinnedPlans::defaults();
        let (report, events) = run_wots_c_observed(wots_c_input(0), Plant::None);
        assert!(report.blackouts[0].crashed_with_state, "{report:?}");
        assert!(!report.slots_exhausted, "{report:?}");
        let restarted: Vec<usize> = events
            .iter()
            .filter_map(|event| match event.what {
                Observation::Restarted { validator, .. } => Some(validator),
                _ => None,
            })
            .collect();
        assert_eq!(restarted, live_validators(true));
    }

    /// Planted fault: a WOTS+C validator that restarts on an empty partition signs from slot
    /// zero again, and the slot check catches the reuse.
    #[test]
    #[should_panic(expected = "ONE-TIME-SLOT violated")]
    fn an_amnesiac_wots_c_restart_reuses_a_slot() {
        let _plans = PinnedPlans::defaults();
        run_wots_c_observed(wots_c_input(0b001), Plant::AmnesiacRestart { validator: 1 });
    }

    /// A WOTS+C committee with 16 one-time slots per validator.
    struct SimplexWotsCSmall;

    impl Simplex for SimplexWotsCSmall {
        type Scheme = wots_c::Scheme<Ed25519PublicKey, WotsCBlake3W16, TreeLayout<2, 3>>;
        type Elector = RoundRobin;

        fn elector(_term_length: TermLength, _optimistic_views: ViewDelta) -> Self::Elector {
            RoundRobin::default()
        }

        fn setup(
            _context: &mut deterministic::Context,
            namespace: &[u8],
            n: u32,
        ) -> (Vec<Ed25519PublicKey>, Vec<Self::Scheme>) {
            let keys = WotsCKeys::<TreeLayout<2, 3>>::generate(n);
            (keys.participants(), keys.signers(namespace))
        }

        fn restart_scheme(scheme: &Self::Scheme, namespace: &[u8]) -> Self::Scheme {
            let n = u32::try_from(scheme.participants().len()).expect("participants fit in u32");
            WotsCKeys::<TreeLayout<2, 3>>::generate(n).restart(scheme, namespace)
        }

        fn slots_left(scheme: &Self::Scheme) -> Option<u64> {
            wots_c_slots_left(scheme)
        }

        fn signature_slot(
            signature: &VoteSignature<WotsCBlake3W16, TreeLayout<2, 3>>,
        ) -> Option<u64> {
            Some(wots_c_signature_slot(signature))
        }

        fn certificate_slots(
            certificate: &WotsCCertificate<WotsCBlake3W16, TreeLayout<2, 3>>,
        ) -> Vec<(Participant, u64)> {
            wots_c_certificate_slots(certificate)
        }
    }

    /// Planted fault: validators with 16 slots spend them all in the connected runs, so no
    /// fresh finalization follows the last heal, and the run ends as `slots_exhausted`
    /// instead of a liveness failure.
    #[test]
    fn a_wots_c_blackout_that_spends_every_slot_ends_exhausted() {
        let _plans = PinnedPlans::defaults();
        let mut input = wots_c_input(0);
        input.blackouts[0].start_ms = MAX_START_MS;
        input.blackouts = vec![input.blackouts[0].clone(); MAX_BLACKOUTS];
        let (report, _) = run_inner::<SimplexWotsCSmall>(input, Plant::None, false);
        assert!(report.slots_exhausted, "{report:?}");
    }

    /// The participant of [`SimplexWotsCLow`] that starts, and restarts, with two slots left.
    const LOW: usize = 1;

    /// Gives `scheme` two slots left if it signs for [`LOW`].
    fn lower(scheme: <SimplexWotsC as Simplex>::Scheme) -> <SimplexWotsC as Simplex>::Scheme {
        if scheme.me().map(|me| usize::from(me.index())) == Some(LOW) {
            scheme.recover_slot(WotsCEpoch::SLOTS as u64 - 3);
        }
        scheme
    }

    /// [`SimplexWotsC`], except that participant [`LOW`] has two slots left whenever it
    /// starts: it spends its last slot on its first two votes and then stops voting.
    struct SimplexWotsCLow;

    impl Simplex for SimplexWotsCLow {
        type Scheme = <SimplexWotsC as Simplex>::Scheme;
        type Elector = <SimplexWotsC as Simplex>::Elector;

        fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
            SimplexWotsC::elector(term_length, optimistic_views)
        }

        fn setup(
            context: &mut deterministic::Context,
            namespace: &[u8],
            n: u32,
        ) -> (Vec<Ed25519PublicKey>, Vec<Self::Scheme>) {
            let (participants, schemes) = SimplexWotsC::setup(context, namespace, n);
            (participants, schemes.into_iter().map(lower).collect())
        }

        fn restart_scheme(scheme: &Self::Scheme, namespace: &[u8]) -> Self::Scheme {
            lower(SimplexWotsC::restart_scheme(scheme, namespace))
        }

        fn slots_left(scheme: &Self::Scheme) -> Option<u64> {
            SimplexWotsC::slots_left(scheme)
        }

        fn signature_slot(signature: &VoteSignature<WotsCBlake3W16, WotsCEpoch>) -> Option<u64> {
            SimplexWotsC::signature_slot(signature)
        }

        fn certificate_slots(
            certificate: &WotsCCertificate<WotsCBlake3W16, WotsCEpoch>,
        ) -> Vec<(Participant, u64)> {
            SimplexWotsC::certificate_slots(certificate)
        }
    }

    /// Planted fault: with all four participants live, one exhausted validator leaves a
    /// voting quorum, so a silenced validator still fails the liveness check.
    #[test]
    #[should_panic(expected = "blackout-liveness")]
    fn one_exhausted_validator_does_not_excuse_a_missed_finalization() {
        let _plans = PinnedPlans::defaults();
        let mut input = wots_c_input(0);
        input.absent = false;
        run_inner::<SimplexWotsCLow>(input, Plant::SilenceFinalizations { validator: 2 }, false);
    }

    /// Without participant 0, the exhausted validator leaves two of three live validators
    /// voting, fewer than a quorum, so the run ends as `slots_exhausted`.
    #[test]
    fn an_exhausted_validator_in_a_bare_quorum_ends_exhausted() {
        let _plans = PinnedPlans::defaults();
        let (report, _) = run_inner::<SimplexWotsCLow>(wots_c_input(0), Plant::None, false);
        assert!(report.slots_exhausted, "{report:?}");
    }

    /// A persistent cut of the resolver channel of every validator: the cluster still
    /// finalizes, and the run checks safety only.
    fn persistent_resolver_cut() -> Plans {
        use commonware_consensus_fuzz_core::channel_cut::{
            ChannelCutMode, ChannelCutPlan, ChannelMask,
        };
        let cut = ChannelCutPlan {
            mode: ChannelCutMode::Persistent,
            channels: ChannelMask::RESOLVER,
            direction: channel_cut::Direction::Bidirectional,
            scope: channel_cut::Scope::All,
            peer_select: 0,
        };
        (
            Default::default(),
            Default::default(),
            Default::default(),
            cut,
        )
    }

    /// A blackout under a persistent channel cut asserts no liveness
    /// ([`liveness_safe`]) and passes its end checks.
    #[test]
    fn a_safety_only_blackout_passes_its_end_checks() {
        let _plans = PinnedPlans::new(persistent_resolver_cut());
        let input = wots_c_input(0);
        assert!(!liveness_safe(&base_input(input.raw_bytes.clone())));
        run_observed(input, Plant::None);
    }

    /// The slot check of a WOTS+C blackout under a persistent channel cut catches a slot
    /// that an amnesiac restart reuses.
    #[test]
    #[should_panic(expected = "ONE-TIME-SLOT violated")]
    fn a_safety_only_wots_c_blackout_checks_its_slots() {
        let _plans = PinnedPlans::new(persistent_resolver_cut());
        run_wots_c_observed(wots_c_input(0b001), Plant::AmnesiacRestart { validator: 1 });
    }

    /// The plans stream of a run draws every mode and cuts no block relay: over raw bytes
    /// that step through every byte value, the batch draws changed knobs, a congestion,
    /// heterogeneous settings and a channel cut, each temporary or liveness-safe on some
    /// runs, which keep their liveness check, and aggressive or persistent on others,
    /// which check safety only.
    #[test]
    fn blackout_plans_draw_every_mode_on_the_p2p_channels() {
        let mut checked = [false; 4];
        let mut safety_only = [false; 4];
        for seed in 0..=u8::MAX {
            let raw: Vec<u8> = (0..32u8)
                .map(|offset| seed.wrapping_mul(31).wrapping_add(offset.wrapping_mul(7)))
                .collect();
            let base = base_input(raw);
            assert!(!base.channel_cut.cuts_block_relay(), "{base:?}");
            let safe = liveness_safe(&base);
            let drawn = [
                !base.knobs.is_default(),
                base.congestion.has_bandwidth_fault(),
                !base.hetero.is_homogeneous(),
                base.channel_cut.is_active(),
            ];
            let outlasting = [
                !base.knobs.is_liveness_safe(),
                base.congestion.is_persistent(),
                !base.hetero.is_liveness_safe(),
                base.channel_cut.is_persistent(),
            ];
            for plan in 0..4 {
                if drawn[plan] && !outlasting[plan] && safe {
                    checked[plan] = true;
                }
                if outlasting[plan] {
                    assert!(!safe, "{base:?}");
                    safety_only[plan] = true;
                }
            }
        }
        assert_eq!(checked, [true; 4]);
        assert_eq!(safety_only, [true; 4]);
    }

    /// A blackout under liveness-safe engine and network plans (changed knobs,
    /// heterogeneous timers and lookaheads, a congestion and a channel cut, both lifted at
    /// `T`) asserts liveness ([`liveness_safe`]), passes its checks and repeats its report
    /// and observations.
    #[test]
    fn a_blackout_under_engine_and_network_plans_recovers_and_repeats() {
        use commonware_consensus_fuzz_core::{
            channel_cut::{ChannelCutMode, ChannelCutPlan, ChannelMask},
            congestion::{CongestionMode, CongestionPlan},
            hetero::{HeteroMode, HeteroPlan, LOOKAHEAD, Pattern, TIMERS},
            knobs::{KnobPlan, KnobsExt},
        };
        let knobs = KnobsExt {
            raw: [0x3a, 0x11, 0x22, 0x33],
        }
        .resolve();
        assert!(!knobs.is_default() && knobs.is_liveness_safe());
        let congestion = CongestionPlan {
            mode: CongestionMode::Temporary,
            scope: congestion::Scope::All,
            direction: congestion::Direction::Both,
            bandwidth: 4_096,
            backlog: std::num::NonZeroUsize::new(4),
            peer_select: 0,
            burst: false,
        };
        let cut = ChannelCutPlan {
            mode: ChannelCutMode::Temporary,
            channels: ChannelMask::PENDING,
            direction: channel_cut::Direction::Bidirectional,
            scope: channel_cut::Scope::All,
            peer_select: 0,
        };
        let hetero = HeteroPlan::new(
            HeteroMode::LivenessSafe,
            TIMERS | LOOKAHEAD,
            Pattern::Outlier,
            0,
        );
        for plans in [
            (
                knobs,
                CongestionPlan::default(),
                hetero,
                ChannelCutPlan::default(),
            ),
            (KnobPlan::default(), congestion, HeteroPlan::default(), cut),
        ] {
            let _plans = PinnedPlans::new(plans);
            let input = wots_c_input(0);
            assert!(
                liveness_safe(&base_input(input.raw_bytes.clone())),
                "{plans:?}"
            );
            let run = || run_observed(input.clone(), Plant::None);
            assert_eq!(run(), run(), "{plans:?}");
        }
    }
}
