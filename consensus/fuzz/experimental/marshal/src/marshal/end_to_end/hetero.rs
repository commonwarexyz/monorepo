//! Heterogeneous honest settings and slow verification before GST on the
//! compound Marshal runs (the compound, ring compound and multi-epoch
//! targets).
//!
//! A compound run draws its [`Settings`] from two streams of its input, each
//! the runtime tape with every byte XOR a tag of its own
//! ([`MARSHAL_HETERO_TAG`], [`MARSHAL_VERIFY_DELAY_TAG`]); a run without a
//! fault axis, the empty input included, draws none: every engine runs at
//! the input's settings and verifies at once. The input's own bytes and their
//! decoding do not change.
//!
//! - [`HeteroPlan`] (`core/src/hetero.rs`) gives each honest validator its own
//!   optimistic lookahead, engine timers, view retention with vote tracking,
//!   forwarding policy and handoff decision ([`Settings::node`]). Each honest
//!   engine starts, and restarts, with its own settings. An aggressive plan
//!   makes the run safety-only ([`Settings::liveness`]); a liveness-safe one
//!   stretches the post-GST window by its slowest engine
//!   ([`Settings::window_scale`]).
//! - [`VerifyDelayPlan`] makes one honest validator, or every honest
//!   validator but one, verify slowly before GST: each sleeps 125% to 150% of its own certification timeout
//!   in its first two or three verifications, so the view's certification
//!   timeout fires while its verification is still pending. The runner lifts
//!   it ([`lift`]) when phase 1 ends, before the heal and before the clogs
//!   release what they hold; a verification that starts after that does not
//!   sleep.
//!
//! The runner reads the settings armed on its thread ([`Settings::run`],
//! [`armed`]), as it reads the crash and the clogs; a run nothing armed keeps
//! the run's own settings on every node.

use super::{MarshalDisrupterInput, committee, invariants::Liveness, knobs};
use commonware_consensus::{
    Handoff,
    types::{TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    Configuration, FUZZ_LOG_ENV, N4F1C3, N7F2C5,
    fault_envelope::Axes,
    hetero::{HeteroExt, HeteroPlan, NodeConfig, WindowScale},
    mode_liveness::ModeLivenessInput,
};
use commonware_runtime::{Clock as _, deterministic};
use commonware_utils::FuzzRng;
use rand::RngExt as _;
use std::{
    cell::RefCell,
    fmt,
    ops::RangeInclusive,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};

/// Mixed into every byte of the runtime tape for the heterogeneous settings.
pub const MARSHAL_HETERO_TAG: u8 = 0x42;

/// Mixed into every byte of the runtime tape for the slow verification.
pub const MARSHAL_VERIFY_DELAY_TAG: u8 = 0x43;

/// The most validators a plan names: one bit of [`VerifyDelayPlan::nodes`]
/// each.
const NODES: usize = u8::BITS as usize;

const _: () = assert!(N7F2C5.n as usize <= NODES);

/// One run in this many slows verification.
const SLOW_VERIFY_ONE_IN: u8 = 4;

/// The verification delay, in percent of the delayed node's certification
/// timeout: above it, so the timeout fires first.
const FACTOR_PCT: RangeInclusive<u32> = 125..=150;

/// The verifications a delayed node delays.
const DELAYED_VERIFICATIONS: RangeInclusive<u8> = 2..=3;

/// The slow verification of one run: which honest validators verify slowly
/// before GST, by how much and how often.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyDelayPlan {
    /// The delayed validators, one bit per participant index.
    nodes: u8,
    /// The delay, in percent of a delayed validator's certification timeout.
    factor_pct: u32,
    /// The verifications each delayed validator delays.
    verifications: u8,
}

impl Default for VerifyDelayPlan {
    fn default() -> Self {
        Self::OFF
    }
}

impl VerifyDelayPlan {
    /// No slow verification.
    pub const OFF: Self = Self {
        nodes: 0,
        factor_pct: 0,
        verifications: 0,
    };

    /// The plan of `stream` on an `N4F1C3` run ([`Self::draw_for`]).
    pub fn draw(stream: Vec<u8>) -> Self {
        Self::draw_for(stream, N4F1C3)
    }

    /// The plan of `stream` on a run of `committee`: one draw in four slows
    /// one honest validator, or every honest validator but one, by 125% to
    /// 150% of its certification timeout for two or three verifications;
    /// every other draw is [`Self::OFF`]. Every draw takes the same values
    /// from the stream.
    pub fn draw_for(stream: Vec<u8>, committee: Configuration) -> Self {
        let honest = committee::honest(committee);
        let mut stream = FuzzRng::new(stream);
        let slow = stream.random_range(0..SLOW_VERIFY_ONE_IN) == 0;
        let pair = stream.random::<bool>();
        let picked = honest.start + stream.random_range(0..honest.len());
        let factor_pct = stream.random_range(FACTOR_PCT);
        let verifications = stream.random_range(DELAYED_VERIFICATIONS);
        if !slow {
            return Self::OFF;
        }
        let nodes = honest
            .filter(|node| (*node == picked) != pair)
            .fold(0u8, |nodes, node| nodes | 1 << node);
        Self {
            nodes,
            factor_pct,
            verifications,
        }
    }

    /// The plan that slows each of `nodes` by `factor_pct` percent of its
    /// certification timeout for `verifications` verifications.
    #[cfg(test)]
    pub(crate) fn slow(nodes: &[usize], factor_pct: u32, verifications: u8) -> Self {
        Self {
            nodes: nodes.iter().fold(0, |bits, node| bits | 1 << node),
            factor_pct,
            verifications,
        }
    }

    /// Whether no validator verifies slowly.
    pub const fn is_off(&self) -> bool {
        self.nodes == 0
    }

    /// Whether validator `node` verifies slowly.
    pub const fn delays(&self, node: usize) -> bool {
        node < NODES && self.nodes >> node & 1 == 1
    }

    /// The delayed validators.
    pub fn nodes(&self) -> impl Iterator<Item = usize> + '_ {
        (0..NODES).filter(|node| self.delays(*node))
    }

    /// The verifications each delayed validator delays.
    pub const fn verifications(&self) -> u8 {
        self.verifications
    }

    /// The delay of a delayed validator whose certification timeout is
    /// `certification_timeout`.
    pub fn delay(&self, certification_timeout: Duration) -> Duration {
        certification_timeout.saturating_mul(self.factor_pct) / 100
    }
}

/// The plan: `verify_delay=off`, or its nodes, factor and count, as
/// `verify_delay=[nodes=2+3,pct=140,verifications=3]`. It holds no space.
impl fmt::Display for VerifyDelayPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_off() {
            return f.write_str("verify_delay=off");
        }
        let nodes: Vec<String> = self.nodes().map(|node| node.to_string()).collect();
        write!(
            f,
            "verify_delay=[nodes={},pct={},verifications={}]",
            nodes.join("+"),
            self.factor_pct,
            self.verifications
        )
    }
}

/// The heterogeneous honest settings and the slow verification of one run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Settings {
    /// The per-node settings of the honest engines.
    pub hetero: HeteroPlan,
    /// The slow verification before GST.
    pub verify_delay: VerifyDelayPlan,
}

impl Settings {
    /// Every node at the run's settings, and no slow verification.
    pub const OFF: Self = Self {
        hetero: HeteroPlan::DEFAULT,
        verify_delay: VerifyDelayPlan::OFF,
    };

    /// The settings of a run with fault axes `axes` over the runtime tape
    /// `tape`: [`Self::OFF`] without an axis; else the heterogeneous settings
    /// from two bytes of a stream over `tape` XOR [`MARSHAL_HETERO_TAG`]
    /// ([`HeteroExt::resolve`]: half the draws homogeneous, three in eight
    /// liveness-safe, one in eight aggressive), and the slow verification
    /// from a stream over `tape` XOR [`MARSHAL_VERIFY_DELAY_TAG`] over the
    /// honest validators of the armed committee
    /// ([`VerifyDelayPlan::draw_for`]).
    pub fn draw(axes: Axes, tape: &[u8]) -> Self {
        #[cfg(test)]
        if let Some(settings) = seams::FORCED.get() {
            return settings;
        }
        if axes.bits() == 0 {
            return Self::OFF;
        }
        let mut rng = FuzzRng::new(stream(tape, MARSHAL_HETERO_TAG));
        let raw = [rng.random::<u8>(), rng.random::<u8>()];
        Self {
            hetero: HeteroExt { raw }.resolve(),
            verify_delay: VerifyDelayPlan::draw_for(
                stream(tape, MARSHAL_VERIFY_DELAY_TAG),
                committee::armed(),
            ),
        }
    }

    /// The settings of node `node`'s engine under `term_length`, from the
    /// run's own settings `base`: changed for an honest node of the armed
    /// committee the plan's pattern picks ([`HeteroPlan::node_config`]).
    pub fn node(&self, node: usize, term_length: TermLength, base: NodeConfig) -> NodeConfig {
        self.hetero
            .node_config(node, committee::armed(), term_length, base)
    }

    /// The settings of every honest engine.
    fn honest(
        &self,
        term_length: TermLength,
        base: NodeConfig,
    ) -> impl Iterator<Item = NodeConfig> + '_ {
        committee::honest(committee::armed()).map(move |node| self.node(node, term_length, base))
    }

    /// The largest lookahead of `base` and of any honest engine under these
    /// settings.
    pub(crate) fn largest_lookahead(&self, term_length: TermLength, base: NodeConfig) -> ViewDelta {
        self.honest(term_length, base)
            .map(|node| node.optimistic_views)
            .fold(base.optimistic_views, ViewDelta::max)
    }

    /// The liveness contract of a run whose own modes are `mode`, under these
    /// settings ([`Liveness::decide`]): also safety-only under an aggressive
    /// plan, and under aggressive run-wide knobs (`base`'s, or the armed
    /// production knobs, [`knobs::armed`]); the handoffs of the honest
    /// engines' own settings tell whether one votes early.
    pub(crate) fn liveness(
        &self,
        mode: ModeLivenessInput,
        term_length: TermLength,
        base: NodeConfig,
    ) -> Liveness {
        let vote = self
            .honest(term_length, base)
            .any(|node| node.handoff == Handoff::Vote(()));
        Liveness::decide(ModeLivenessInput {
            knobs_liveness_safe: mode.knobs_liveness_safe
                && base.knobs.is_liveness_safe()
                && knobs::armed().production.is_liveness_safe(),
            hetero_liveness_safe: mode.hetero_liveness_safe && self.hetero.is_liveness_safe(),
            any_honest_votes_early: vote,
            ..mode
        })
    }

    /// How the honest engines stretch the run's progress windows: by the
    /// largest [`liveness_scale_pct`] of any honest engine and the
    /// armed production knobs' factor
    /// ([`knobs::ProductionPlan::liveness_scale_pct`]), when the plan, `base`'s
    /// knobs and the production knobs are liveness-safe.
    ///
    /// [`liveness_scale_pct`]: commonware_consensus_fuzz_core::knobs::KnobPlan::liveness_scale_pct
    pub fn window_scale(&self, term_length: TermLength, base: NodeConfig) -> WindowScale {
        let production = knobs::armed().production;
        let pct = self
            .honest(term_length, base)
            .map(|node| node.knobs.liveness_scale_pct())
            .fold(production.liveness_scale_pct(), u32::max);
        let liveness_safe = self.hetero.is_liveness_safe()
            && base.knobs.is_liveness_safe()
            && production.is_liveness_safe();
        WindowScale::new(liveness_safe, pct)
    }

    /// Runs `f` with these settings armed on this thread, and the slow
    /// verification unlifted: the runners read them ([`armed`],
    /// [`verify_delay`]). Disarmed when `f` returns or unwinds.
    pub fn run<R>(self, f: impl FnOnce() -> R) -> R {
        if std::env::var_os(FUZZ_LOG_ENV).is_some() {
            eprintln!("marshal settings: {self}");
        }
        let _armed = Armed::arm(self);
        f()
    }
}

/// The settings: the heterogeneous plan, then the slow verification.
impl fmt::Display for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.hetero, self.verify_delay)
    }
}

/// The run's own settings of a disrupter input: the armed engine knobs
/// ([`knobs::armed`], the defaults in a run that applies none), its
/// lookahead, forwarding policy and handoff decision.
pub(crate) fn base(input: &MarshalDisrupterInput) -> NodeConfig {
    NodeConfig {
        knobs: knobs::armed().knobs,
        optimistic_views: input.optimistic_views,
        forwarding: input.forwarding,
        handoff: input.handoff,
    }
}

/// `tape` with every byte XOR `tag`.
fn stream(tape: &[u8], tag: u8) -> Vec<u8> {
    tape.iter().map(|byte| byte ^ tag).collect()
}

/// The settings armed on this thread, with the gate of the slow verification
/// and the verifications each validator has left to delay.
struct Run {
    settings: Settings,
    gate: Arc<AtomicBool>,
    left: [Arc<AtomicU8>; NODES],
}

thread_local! {
    // Thread-local as the other run-scoped plans: the deterministic runtime
    // runs every task of a run, and so builds every engine, on the thread
    // that started it.
    static ARMED: RefCell<Option<Run>> = const { RefCell::new(None) };
}

/// Disarms the settings when dropped.
struct Armed(());

impl Armed {
    fn arm(settings: Settings) -> Self {
        let left =
            std::array::from_fn(|_| Arc::new(AtomicU8::new(settings.verify_delay.verifications())));
        ARMED.with_borrow_mut(|armed| {
            *armed = Some(Run {
                settings,
                gate: Arc::new(AtomicBool::new(true)),
                left,
            });
        });
        Self(())
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.with_borrow_mut(|armed| *armed = None);
    }
}

/// The settings armed on this thread, or [`Settings::OFF`].
pub(crate) fn armed() -> Settings {
    ARMED.with_borrow(|armed| armed.as_ref().map_or(Settings::OFF, |run| run.settings))
}

/// The slow verification of validator `node`, whose certification timeout is
/// `certification_timeout`, in the run armed on this thread; `None` when the
/// node verifies at once. Every incarnation of the node shares its count.
pub(crate) fn verify_delay(
    node: usize,
    certification_timeout: Duration,
) -> Option<PhaseVerifyDelay> {
    ARMED.with_borrow(|armed| {
        let run = armed.as_ref()?;
        let plan = run.settings.verify_delay;
        plan.delays(node).then(|| PhaseVerifyDelay {
            gate: run.gate.clone(),
            delay: plan.delay(certification_timeout),
            left: run.left[node].clone(),
        })
    })
}

/// Lifts the slow verification of the run armed on this thread: no
/// verification that starts later sleeps. The runner calls it when phase 1
/// ends, before the heal and before the clogs release what they hold.
pub(crate) fn lift() {
    ARMED.with_borrow(|armed| {
        if let Some(run) = armed {
            run.gate.store(false, Ordering::Release);
        }
    });
}

/// The slow verification of one validator before GST.
#[derive(Clone, Debug)]
pub struct PhaseVerifyDelay {
    gate: Arc<AtomicBool>,
    delay: Duration,
    left: Arc<AtomicU8>,
}

impl PhaseVerifyDelay {
    /// Sleeps the delay when the slow verification is not lifted and the
    /// validator has verifications left to delay, and counts one off.
    pub(crate) async fn wait(&self, context: &deterministic::Context) {
        if !self.gate.load(Ordering::Acquire) {
            return;
        }
        let counted = self
            .left
            .try_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                left.checked_sub(1)
            });
        if counted.is_ok() {
            context.sleep(self.delay).await;
        }
    }
}

/// Test seam: forced settings.
#[cfg(test)]
pub(crate) mod seams {
    use super::Settings;
    use std::cell::Cell;

    thread_local! {
        pub(super) static FORCED: Cell<Option<Settings>> = const { Cell::new(None) };
    }

    /// The guard of [`force`]: on drop, it lifts the forced settings.
    #[must_use = "the seam resets when the guard drops"]
    pub(crate) struct Seam;

    impl Drop for Seam {
        fn drop(&mut self) {
            FORCED.set(None);
        }
    }

    /// Makes every run draw `settings` ([`Settings::draw`]) for the life of
    /// the guard, also without an axis.
    pub(crate) fn force(settings: Settings) -> Seam {
        FORCED.set(Some(settings));
        Seam
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{simplex::ForwardPolicy, types::ViewDelta};
    use commonware_consensus_fuzz_core::{
        continuation::MARSHAL_MAX_TERM_LENGTH,
        hetero::{HeteroMode, LOOKAHEAD, Pattern, RETENTION, TIMERS},
        knobs::KnobPlan,
        mode_liveness::ElectorKind,
    };
    use commonware_runtime::Runner as _;
    use commonware_utils::NZU32;
    use rand::Rng as _;
    use std::collections::BTreeSet;

    fn tape(seed: u64) -> Vec<u8> {
        let mut tape = vec![0u8; 64];
        commonware_utils::TestRng::new(seed).fill_bytes(&mut tape);
        tape
    }

    fn base_with(handoff: Handoff<()>) -> NodeConfig {
        NodeConfig {
            knobs: KnobPlan::DEFAULT,
            optimistic_views: ViewDelta::zero(),
            forwarding: ForwardPolicy::Disabled,
            handoff,
        }
    }

    fn term(length: u32) -> TermLength {
        TermLength::new(NZU32!(length))
    }

    /// The two tags, the channel cut's tag and the tags of the framed Marshal
    /// inputs differ from each other and from every other tag mixed into a
    /// stream of a Marshal or core input: the composable format's, the fault
    /// envelope's and each of its axes as its plan reads it, the plans over
    /// the runtime tape, and no tag at all.
    #[test]
    fn the_tags_are_disjoint_from_every_marshal_and_core_tag() {
        use commonware_consensus_fuzz_core::{
            block_relay, clog, disrupter,
            fault_envelope::{AXES_TAG, CLOG_TAG, CRASH_TAG, CUT_TAG, SLOW_TAG},
            fault_profile::{
                FAULT_PROFILE_TAG, FP_CLOG_TAG, FP_CUT_TAG, FP_GRAY_TAG, FP_ROLLBACK_TAG,
                FP_SLOW_TAG,
            },
            gray_failure, late_timers, rollback, simplex, single_node_tear, sizes, slow,
        };
        // The tags of the marshal crash plan and of the stale multi-epoch
        // disrupters, private to their modules.
        const CRASH_PLAN_TAG: u8 = 0xc5;
        const STALE_TAG: u8 = 0x3d;
        use super::super::coding_disrupter::EXTENDED_POISON_MASK;
        let mut others: BTreeSet<u8> = (0x10..=FAULT_PROFILE_TAG).collect();
        others.extend([
            0x00,
            FP_CLOG_TAG,
            FP_SLOW_TAG,
            FP_GRAY_TAG,
            FP_ROLLBACK_TAG,
            FP_CUT_TAG,
            AXES_TAG,
            CLOG_TAG,
            SLOW_TAG,
            CUT_TAG,
            CRASH_TAG,
            clog::PLAN_TAG,
            slow::PLAN_TAG,
            CRASH_PLAN_TAG,
            CLOG_TAG ^ clog::PLAN_TAG,
            SLOW_TAG ^ slow::PLAN_TAG,
            CRASH_TAG ^ CRASH_PLAN_TAG,
            STALE_TAG,
            EXTENDED_POISON_MASK,
            gray_failure::GRAY_TAG,
            rollback::ROLLBACK_TAG,
            single_node_tear::TEAR_TAG,
            late_timers::LATE_TIMER_TAG,
            block_relay::PER_REQUEST_TAG,
            simplex::STALL_TAG,
            sizes::SIZES_TAG,
            disrupter::PLAN_TAG,
        ]);
        use super::super::{framing, input, knobs, multi_epoch};
        let ours = [
            MARSHAL_HETERO_TAG,
            MARSHAL_VERIFY_DELAY_TAG,
            knobs::MARSHAL_KNOBS_TAG,
            super::super::channel_cut::MARSHAL_CHANNEL_CUT_TAG,
            super::super::storage_io::MARSHAL_STORAGE_IO_TAG,
            input::MARSHAL_DISRUPTER_TAG,
            multi_epoch::MARSHAL_MULTI_EPOCH_TAG,
            input::MARSHAL_TWINS_TAG,
            crate::scenarios::input::MARSHAL_SCENARIO_PREFIX_TAG,
            input::NOTARIZATION_SPLIT_TAG,
            framing::MARSHAL_PLAN_TAG,
            framing::MARSHAL_TAPE_PAD_TAG,
            framing::SPLIT_TAPE_TAG,
            super::super::crash::START_MODE_TAG,
            super::super::committee::MARSHAL_COMMITTEE_TAG,
        ];
        assert_eq!(BTreeSet::from(ours).len(), ours.len());
        for tag in ours {
            assert!(!others.contains(&tag), "{tag:#04x} in {others:#04x?}");
        }
    }

    /// On every committee a slow verification delays one honest validator
    /// or every honest validator but one, never a Byzantine one, and every
    /// honest validator is drawn.
    #[test]
    fn slow_verification_delays_only_honest_nodes_of_every_committee() {
        for configuration in committee::COMMITTEES {
            let honest = committee::honest(configuration);
            let mut delayed = BTreeSet::new();
            for seed in 0..1024 {
                let plan = VerifyDelayPlan::draw_for(tape(seed), configuration);
                let nodes: Vec<usize> = plan.nodes().collect();
                if plan.is_off() {
                    continue;
                }
                assert!(
                    nodes.len() == 1 || nodes.len() == honest.len() - 1,
                    "{configuration:?} {plan}"
                );
                assert!(
                    nodes.iter().all(|node| honest.contains(node)),
                    "{configuration:?} {plan}"
                );
                delayed.extend(nodes);
            }
            assert_eq!(delayed, honest.clone().collect(), "{configuration:?}");
        }
        assert_eq!(
            VerifyDelayPlan::draw(tape(3)),
            VerifyDelayPlan::draw_for(tape(3), N4F1C3)
        );
    }

    /// A run without a fault axis, the empty input's, draws no settings
    /// whatever its tape.
    #[test]
    fn a_run_without_an_axis_draws_no_settings() {
        for seed in 0..32 {
            assert_eq!(Settings::draw(Axes::default(), &tape(seed)), Settings::OFF);
        }
        assert_eq!(Settings::draw(Axes::default(), &[]), Settings::OFF);
        assert_eq!(armed(), Settings::OFF);
    }

    /// Every slow-verification draw slows one honest validator or every
    /// honest validator but one, never the Byzantine one, by more than the
    /// certification timeout and for two or three verifications; every
    /// pattern is drawn, and so is no slow verification.
    #[test]
    fn slow_verification_delays_one_or_two_honest_nodes_past_the_timeout() {
        let mut seen = BTreeSet::new();
        for seed in 0..512 {
            let plan = VerifyDelayPlan::draw(tape(seed));
            if plan.is_off() {
                assert_eq!(plan, VerifyDelayPlan::OFF);
                seen.insert(0);
                continue;
            }
            let nodes: Vec<usize> = plan.nodes().collect();
            assert!(matches!(nodes.len(), 1 | 2), "{plan}");
            assert!(nodes.iter().all(|node| (1..4).contains(node)), "{plan}");
            assert!(
                DELAYED_VERIFICATIONS.contains(&plan.verifications()),
                "{plan}"
            );
            let timeout = Duration::from_secs(2);
            assert!(plan.delay(timeout) > timeout, "{plan}");
            assert!(plan.delay(timeout) <= timeout * 3 / 2, "{plan}");
            seen.insert(nodes.len());
        }
        assert_eq!(seen, BTreeSet::from([0, 1, 2]));
    }

    /// Every liveness-safe plan keeps every honest lookahead within the term
    /// length plus two, so `2 * (lookahead + 2)` commitments fit the coding
    /// stack's shard records, and stretches the windows by at most 250%.
    #[test]
    fn liveness_safe_plans_fit_the_shard_records_and_the_window_bound() {
        let records = super::super::coding_stack::SHARD_RECORDS.get() as u64;
        for length in 1..=MARSHAL_MAX_TERM_LENGTH {
            for salt in 0..64 {
                for pattern in [
                    Pattern::Outlier,
                    Pattern::SplitHalf,
                    Pattern::AllDistinct,
                    Pattern::LeaderSkew,
                ] {
                    for axes in 0..32 {
                        let settings = Settings {
                            hetero: HeteroPlan::new(HeteroMode::LivenessSafe, axes, pattern, salt),
                            verify_delay: VerifyDelayPlan::OFF,
                        };
                        let base = base_with(Handoff::Wait);
                        for node in settings.honest(term(length), base) {
                            let views = node.optimistic_views.get();
                            assert!(views <= u64::from(length) + 2, "{settings}");
                            assert!(2 * (views.max(1) + 2) <= records, "{settings}");
                        }
                        assert!(
                            settings.window_scale(term(length), base).pct() <= 250,
                            "{settings}"
                        );
                    }
                }
            }
        }
    }

    /// An aggressive plan makes the run safety-only, and so does a run whose
    /// own modes are not liveness-safe under a liveness-safe plan. A
    /// liveness-safe plan keeps the run's decision, whatever its slow
    /// verification: a `Vote` handoff on an honest engine (the run's own or
    /// one the plan gives) stays checked under the cyclic elector, and a
    /// rejecting application stays safety-only. Under a scheduled non-cyclic
    /// elector a `Wait` or `Stage` run is safety-only exactly when the plan
    /// gives an honest engine `Vote`.
    #[test]
    fn aggressive_plans_check_safety_only_and_vote_handoffs_stay_checked() {
        let length = term(2);
        let mode = |base: NodeConfig| Liveness::mode(base.handoff, base.optimistic_views, length);
        let aggressive = Settings {
            hetero: HeteroPlan::new(
                HeteroMode::Aggressive,
                TIMERS | RETENTION,
                Pattern::Outlier,
                3,
            ),
            verify_delay: VerifyDelayPlan::OFF,
        };
        let base = base_with(Handoff::Wait);
        assert_eq!(
            aggressive.liveness(mode(base), length, base),
            Liveness::SafetyOnly
        );
        let unsafe_hetero = ModeLivenessInput {
            hetero_liveness_safe: false,
            ..mode(base)
        };
        assert_eq!(
            Settings::OFF.liveness(unsafe_hetero, length, base),
            Liveness::SafetyOnly
        );
        let mut vote_seen = false;
        let mut no_vote_seen = false;
        for salt in 0..64 {
            for handoff in [Handoff::Wait, Handoff::Stage(()), Handoff::Vote(())] {
                let settings = Settings {
                    hetero: HeteroPlan::new(
                        HeteroMode::LivenessSafe,
                        LOOKAHEAD | commonware_consensus_fuzz_core::hetero::HANDOFF,
                        Pattern::Outlier,
                        salt,
                    ),
                    verify_delay: VerifyDelayPlan::draw(tape(u64::from(salt))),
                };
                let base = base_with(handoff);
                let vote = settings
                    .honest(length, base)
                    .any(|node| node.handoff == Handoff::Vote(()));
                if handoff != Handoff::Vote(()) {
                    vote_seen |= vote;
                    no_vote_seen |= !vote;
                    let scheduled = ModeLivenessInput {
                        elector: ElectorKind::ScheduledNonCyclic,
                        ..mode(base)
                    };
                    let expected = if vote {
                        Liveness::SafetyOnly
                    } else {
                        Liveness::Checked
                    };
                    assert_eq!(
                        settings.liveness(scheduled, length, base),
                        expected,
                        "{settings} {handoff:?}"
                    );
                }
                assert_eq!(
                    settings.liveness(mode(base), length, base),
                    Liveness::Checked,
                    "{settings} {handoff:?}"
                );
                let rejecting = ModeLivenessInput {
                    accepting_application: false,
                    ..mode(base)
                };
                assert_eq!(
                    settings.liveness(rejecting, length, base),
                    Liveness::SafetyOnly
                );
            }
        }
        assert!(vote_seen && no_vote_seen);
    }

    /// A delayed verification sleeps the delay for the first verifications
    /// only, counted across the node's restarts; a node that is not delayed
    /// never sleeps, and after the lift no verification sleeps.
    #[test]
    fn the_slow_verification_counts_down_and_stops_at_the_lift() {
        let plan = VerifyDelayPlan {
            nodes: 0b0110,
            factor_pct: 150,
            verifications: 2,
        };
        let settings = Settings {
            hetero: HeteroPlan::DEFAULT,
            verify_delay: plan,
        };
        let timeout = Duration::from_secs(2);
        let slept = settings.run(|| {
            assert_eq!(armed(), settings);
            assert!(verify_delay(0, timeout).is_none());
            assert!(verify_delay(3, timeout).is_none());
            let delayed = verify_delay(1, timeout).expect("node 1 is delayed");
            let restarted = verify_delay(1, timeout).expect("node 1 is delayed");
            let other = verify_delay(2, timeout).expect("node 2 is delayed");
            deterministic::Runner::default().start(|context| async move {
                let mut slept = Vec::new();
                for node in [&delayed, &restarted, &delayed, &restarted, &other] {
                    let start = context.current();
                    node.wait(&context).await;
                    slept.push(context.current().duration_since(start).unwrap());
                }
                lift();
                let start = context.current();
                other.wait(&context).await;
                slept.push(context.current().duration_since(start).unwrap());
                slept
            })
        });
        let delay = Duration::from_secs(3);
        let zero = Duration::ZERO;
        assert_eq!(slept, [delay, delay, zero, zero, delay, zero]);
        assert_eq!(armed(), Settings::OFF);
    }

    /// Both streams are drawn: some tapes give heterogeneous settings of every
    /// mode, and some a slow verification.
    #[test]
    fn compound_draws_reach_every_mode_and_slow_verification() {
        let axes = Axes::new(Axes::CLOG);
        let mut modes = BTreeSet::new();
        let mut slow = false;
        for seed in 0..256 {
            let settings = Settings::draw(axes, &tape(seed));
            modes.insert(format!("{:?}", settings.hetero.mode()));
            slow |= !settings.verify_delay.is_off();
        }
        assert_eq!(modes.len(), 3, "{modes:?}");
        assert!(slow);
    }
}
