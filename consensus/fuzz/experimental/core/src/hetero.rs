//! Heterogeneous honest settings for the composable input format: the
//! [`HeteroPlan`] that gives the honest validators of one run distinct legal
//! local settings, and [`HeteroExt`], the extension that draws it
//! (`specs/composable-fuzz-input-format.md`, Section 3.14).
//!
//! A plan varies five local-policy axes, each per node: the optimistic
//! lookahead, the timer, fetch and skip knobs, the view retention with the
//! vote tracking, the forwarding policy and the handoff decision. It never
//! varies the term length, which every engine must share. Every timer, fetch,
//! skip and retention value comes from the registry of [`crate::knobs`], so
//! every node keeps the engine's timeout rules.
//!
//! A plan has one of three modes:
//!
//! - [`HeteroMode::Homogeneous`]: every node keeps the run's settings.
//! - [`HeteroMode::LivenessSafe`]: the nodes a pattern picks take
//!   liveness-safe values; the run keeps every check, in windows scaled by the
//!   slowest node ([`WindowScale`]).
//! - [`HeteroMode::Aggressive`]: at least one honest node takes an aggressive
//!   timer or retention value, so the run checks safety only.

use crate::{
    Configuration,
    framing::{ConfigExtension, Draft},
    knobs::{Knob, KnobPlan, Pick},
};
use commonware_consensus::{
    Handoff,
    simplex::ForwardPolicy,
    types::{TermLength, ViewDelta},
};
use commonware_utils::FuzzRng;
use rand::Rng as _;
use std::{fmt, time::Duration};

/// The fallback tag of [`HeteroExt`].
pub const HETERO_TAG: u8 = 0x20;

/// The axis that varies the optimistic lookahead.
pub const LOOKAHEAD: u8 = 1 << 0;
/// The axis that varies one or two timer, fetch or skip knobs.
pub const TIMERS: u8 = 1 << 1;
/// The axis that varies the view retention and the vote tracking.
pub const RETENTION: u8 = 1 << 2;
/// The axis that varies the forwarding policy.
pub const FORWARDING: u8 = 1 << 3;
/// The axis that varies the handoff decision.
pub const HANDOFF: u8 = 1 << 4;

/// The knobs [`TIMERS`] varies, in registry order. The first six have
/// aggressive values.
pub const TIMER_KNOBS: [Knob; 8] = [
    Knob::LeaderTimeout,
    Knob::CertificationGap,
    Knob::TimeoutRetry,
    Knob::SkipMargin,
    Knob::FetchTimeout,
    Knob::FetchRetryDelay,
    Knob::SkipPolicy,
    Knob::SkipBudget,
];

/// The timer knobs with aggressive values: the first ones of [`TIMER_KNOBS`].
const AGGRESSIVE_TIMERS: usize = 6;

const FORWARD_POLICIES: [ForwardPolicy; 3] = [
    ForwardPolicy::Disabled,
    ForwardPolicy::SilentVoters,
    ForwardPolicy::SilentLeader,
];

const HANDOFFS: [Handoff<()>; 3] = [Handoff::Wait, Handoff::Stage(()), Handoff::Vote(())];

/// The local settings of one engine.
#[derive(Clone, Copy, Debug)]
pub struct NodeConfig {
    /// The engine's knobs: its timers, fetch, skip and retention settings.
    pub knobs: KnobPlan,
    /// The lookahead its elector is built with.
    pub optimistic_views: ViewDelta,
    /// Its forwarding policy.
    pub forwarding: ForwardPolicy,
    /// The decision its application returns for a term-start proposal whose
    /// parent is not yet certified.
    pub handoff: Handoff<()>,
}

/// The mode [`HeteroExt`] draws.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HeteroMode {
    /// Every node keeps the run's settings: mode selector `0..=3`.
    Homogeneous,
    /// The picked nodes take liveness-safe values: mode selector `4..=6`.
    LivenessSafe,
    /// At least one honest node takes an aggressive value: mode selector `7`.
    Aggressive,
}

/// Which honest nodes a plan changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pattern {
    /// One honest node, `faults + salt % correct`.
    Outlier,
    /// The first `ceil(correct / 2)` honest nodes in the order rotated by
    /// `salt`, all with the same values.
    SplitHalf,
    /// Every honest node, each `k` places after the first in the rotated
    /// order taking the value `k` places after the first one's.
    AllDistinct,
    /// The honest nodes `faults` and `faults + 1`, the second taking the next
    /// value of each choice.
    LeaderSkew,
}

impl Pattern {
    const fn name(self) -> &'static str {
        match self {
            Self::Outlier => "outlier",
            Self::SplitHalf => "split",
            Self::AllDistinct => "distinct",
            Self::LeaderSkew => "skew",
        }
    }
}

/// The local settings a run's honest validators take: which axes vary, how,
/// and on which nodes. [`HeteroPlan::DEFAULT`] keeps every node at the run's
/// settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HeteroPlan {
    mode: HeteroMode,
    axes: u8,
    pattern: Pattern,
    salt: u8,
}

impl Default for HeteroPlan {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl HeteroPlan {
    /// The plan that keeps every node at the run's settings.
    pub const DEFAULT: Self = Self {
        mode: HeteroMode::Homogeneous,
        axes: 0,
        pattern: Pattern::Outlier,
        salt: 0,
    };

    /// A plan of `mode` that varies `axes` on the nodes of `pattern`, with
    /// `salt` (`0..=63`) seeding its choices: [`Self::DEFAULT`] when homogeneous.
    /// A plan that is not homogeneous varies the lookahead and the timers when
    /// `axes` is empty, and an aggressive one also the timers when `axes` holds
    /// neither the timers nor the retention.
    pub const fn new(mode: HeteroMode, axes: u8, pattern: Pattern, salt: u8) -> Self {
        if matches!(mode, HeteroMode::Homogeneous) {
            return Self::DEFAULT;
        }
        let mut axes = axes & 0x1f;
        if axes == 0 {
            axes = LOOKAHEAD | TIMERS;
        }
        if matches!(mode, HeteroMode::Aggressive) && axes & (TIMERS | RETENTION) == 0 {
            axes |= TIMERS;
        }
        Self {
            mode,
            axes,
            pattern,
            salt: salt & 0x3f,
        }
    }

    /// The mode.
    pub const fn mode(&self) -> HeteroMode {
        self.mode
    }

    /// The axes the plan varies.
    pub const fn axes(&self) -> u8 {
        self.axes
    }

    /// Whether every node keeps the run's settings.
    pub const fn is_homogeneous(&self) -> bool {
        matches!(self.mode, HeteroMode::Homogeneous)
    }

    /// Whether no node takes an aggressive value: then the run keeps its
    /// liveness checks. An aggressive plan makes the run safety-only.
    pub const fn is_liveness_safe(&self) -> bool {
        !matches!(self.mode, HeteroMode::Aggressive)
    }

    /// The plan with an aggressive mode made liveness-safe on the same axes,
    /// pattern and salt; every other plan unchanged.
    pub const fn liveness_safe(self) -> Self {
        match self.mode {
            HeteroMode::Aggressive => {
                Self::new(HeteroMode::LivenessSafe, self.axes, self.pattern, self.salt)
            }
            _ => self,
        }
    }

    /// Whether the plan answers every handoff request per request
    /// ([`crate::block_relay::arm_per_request_forced`]) in a runner whose
    /// application draws the answers: a plan that varies the handoff with
    /// `salt % 3 == 2`.
    pub const fn forces_per_request_handoff(&self) -> bool {
        self.axes & HANDOFF != 0 && self.salt % 3 == 2
    }

    /// The axes the plan varies under `term_length`: at term length 1 the
    /// lookahead changes nothing, so a plan that varies only the lookahead
    /// varies the forwarding policy there instead. The knobs a node takes do
    /// not depend on the term length.
    fn axes_at(&self, term_length: TermLength) -> u8 {
        if term_length.get() > 1 {
            return self.axes;
        }
        match self.axes & !LOOKAHEAD {
            0 => FORWARDING,
            rest => rest,
        }
    }

    /// The shift of node `node` of `configuration`, added to every choice
    /// index of the plan, or `None` when the node keeps the run's settings: 0
    /// for the pattern's first node and every node of a split half, `k` for
    /// the node `k` places along.
    fn shift(&self, node: usize, configuration: Configuration) -> Option<usize> {
        let faults = configuration.faults as usize;
        let correct = configuration.correct as usize;
        if self.is_homogeneous() || correct == 0 || node < faults || node >= faults + correct {
            return None;
        }
        let honest = node - faults;
        let rotated = (honest + correct - usize::from(self.salt) % correct) % correct;
        match self.pattern {
            Pattern::Outlier => (rotated == 0).then_some(0),
            Pattern::SplitHalf => (rotated < correct.div_ceil(2)).then_some(0),
            Pattern::AllDistinct => Some(rotated),
            Pattern::LeaderSkew => (honest < 2).then_some(honest),
        }
    }

    /// The settings of node `node` of `configuration` under `term_length`,
    /// from the run's settings `base`.
    ///
    /// A node the pattern picks changes every axis of the plan (at term
    /// length 1 the forwarding policy in place of the lookahead). Every choice draws from one stream of the salt in
    /// a fixed order, the same for every node, and takes the value at its draw
    /// plus the node's shift among the values that differ from `base`:
    ///
    /// - the lookahead, among `0..=term_length + 2`;
    /// - one or two distinct knobs of [`TIMER_KNOBS`], each among its default
    ///   and liveness-safe values (an aggressive plan adds its aggressive
    ///   values, and counts its first knob from an aggressive value the stream
    ///   draws, so a node of shift 0 takes that value);
    /// - the view retention the same way (an aggressive plan counts it from
    ///   an aggressive value too), and the vote tracking among both of its
    ///   values;
    /// - the forwarding policy and the handoff decision, among their three
    ///   values.
    pub fn node_config(
        &self,
        node: usize,
        configuration: Configuration,
        term_length: TermLength,
        base: NodeConfig,
    ) -> NodeConfig {
        let Some(shift) = self.shift(node, configuration) else {
            return base;
        };
        let axes = self.axes_at(term_length);
        let aggressive = matches!(self.mode, HeteroMode::Aggressive);
        let mut stream = FuzzRng::new(vec![self.salt]);
        let mut draw = || usize::try_from(stream.next_u32()).expect("u32 fits usize");
        let [
            look,
            count,
            first,
            first_value,
            second,
            second_value,
            retention,
            tracking,
            forward,
            handoff,
        ] = std::array::from_fn(|_| draw());
        let mut config = base;

        if axes & LOOKAHEAD != 0 {
            let views: Vec<u64> = (0..=crate::max_optimistic_views(term_length)).collect();
            let base = base.optimistic_views.get();
            config.optimistic_views =
                ViewDelta::new(choose(look, shift, &views, |views| *views != base));
        }
        if axes & TIMERS != 0 {
            let among = if aggressive {
                AGGRESSIVE_TIMERS
            } else {
                TIMER_KNOBS.len()
            };
            let first = TIMER_KNOBS[first % among];
            config.knobs = with_value(
                config.knobs,
                first,
                first_value,
                shift,
                aggressive,
                aggressive,
            );
            if count % 2 == 1 {
                let rest: Vec<Knob> = TIMER_KNOBS
                    .into_iter()
                    .filter(|knob| *knob != first)
                    .collect();
                let second = rest[second % rest.len()];
                config.knobs =
                    with_value(config.knobs, second, second_value, shift, aggressive, false);
            }
        }
        if axes & RETENTION != 0 {
            config.knobs = with_value(
                config.knobs,
                Knob::ViewRetention,
                retention,
                shift,
                aggressive,
                aggressive,
            );
            let tracked = [Pick::Default, Pick::Safe(0)][(tracking + shift) % 2];
            config.knobs = config.knobs.with(Knob::TrackHistoricalVotes, tracked);
        }
        if axes & FORWARDING != 0 {
            let base = std::mem::discriminant(&base.forwarding);
            config.forwarding = choose(forward, shift, &FORWARD_POLICIES, |policy| {
                std::mem::discriminant(policy) != base
            });
        }
        if axes & HANDOFF != 0 {
            config.handoff = choose(handoff, shift, &HANDOFFS, |handoff| {
                *handoff != base.handoff
            });
        }
        config
    }
}

/// The value at `draw + shift` among the `values` that `differs` keeps.
fn choose<T: Copy>(draw: usize, shift: usize, values: &[T], differs: impl Fn(&T) -> bool) -> T {
    let others: Vec<T> = values
        .iter()
        .copied()
        .filter(|value| differs(value))
        .collect();
    others[(draw + shift) % others.len()]
}

/// `plan` with `knob` at a value among the picks that differ from the plan's:
/// the default and the liveness-safe values, with the aggressive values when
/// `aggressive`. The node takes the pick `shift` places after the one at
/// `draw`, or, when `anchored`, after the aggressive pick at `draw` among the
/// aggressive ones, so a node of shift 0 takes an aggressive value and every
/// shift counts along the same picks.
///
/// # Panics
///
/// Panics when `anchored` and no aggressive pick differs from the plan's; each
/// knob a plan anchors has two aggressive values.
fn with_value(
    plan: KnobPlan,
    knob: Knob,
    draw: usize,
    shift: usize,
    aggressive: bool,
    anchored: bool,
) -> KnobPlan {
    let (safe, risky) = knob.counts();
    let held = plan.pick(knob);
    let mut picks = vec![Pick::Default];
    picks.extend((0..safe).map(Pick::Safe));
    if aggressive {
        picks.extend((0..risky).map(Pick::Aggressive));
    }
    let others: Vec<Pick> = picks.into_iter().filter(|pick| *pick != held).collect();
    let origin = if anchored {
        let risky: Vec<usize> = (0..others.len())
            .filter(|index| matches!(others[*index], Pick::Aggressive(_)))
            .collect();
        risky[draw % risky.len()]
    } else {
        draw
    };
    plan.with(knob, others[(origin + shift) % others.len()])
}

/// The plan: `hetero=default`, or its class, axes, pattern and salt, as
/// `hetero=safe[axes=lookahead+timers,pat=split,salt=12]`. It holds no space.
impl fmt::Display for HeteroPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let class = match self.mode {
            HeteroMode::Homogeneous => return f.write_str("hetero=default"),
            HeteroMode::LivenessSafe => "safe",
            HeteroMode::Aggressive => "aggressive",
        };
        write!(f, "hetero={class}[axes=")?;
        let names = [
            (LOOKAHEAD, "lookahead"),
            (TIMERS, "timers"),
            (RETENTION, "ret"),
            (FORWARDING, "fwd"),
            (HANDOFF, "handoff"),
        ];
        let mut first = true;
        for (axis, name) in names {
            if self.axes & axis != 0 {
                if !first {
                    f.write_str("+")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        write!(f, ",pat={},salt={}]", self.pattern.name(), self.salt)
    }
}

/// How the engine settings of a run stretch its progress windows: whether the
/// run keeps its liveness checks, and by what factor its windows stretch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowScale {
    liveness_safe: bool,
    pct: u32,
}

impl WindowScale {
    /// The scale of the default knobs: liveness-safe, unstretched.
    pub const DEFAULT: Self = Self {
        liveness_safe: true,
        pct: 100,
    };

    /// The scale of engines that all run `plan`.
    pub fn of(plan: &KnobPlan) -> Self {
        Self {
            liveness_safe: plan.is_liveness_safe(),
            pct: plan.liveness_scale_pct(),
        }
    }

    /// The scale of a run whose engines are liveness-safe when
    /// `liveness_safe` and whose slowest one stretches windows by `pct`
    /// percent: 100 when not liveness-safe.
    pub const fn new(liveness_safe: bool, pct: u32) -> Self {
        Self {
            liveness_safe,
            pct: if liveness_safe { pct } else { 100 },
        }
    }

    /// Whether the run keeps its liveness checks.
    pub const fn is_liveness_safe(&self) -> bool {
        self.liveness_safe
    }

    /// The factor, in percent.
    pub const fn pct(&self) -> u32 {
        self.pct
    }

    /// `window` stretched by [`Self::pct`].
    pub fn scale_window(&self, window: Duration) -> Duration {
        window.saturating_mul(self.pct) / 100
    }
}

/// The heterogeneous settings of a run (2 bytes), kept raw:
///
/// ```text
/// Byte 0: [ mode (3b: 0..2) | axes (5b: 3..7) ]
/// Byte 1: [ pattern (2b: 0..1) | salt (6b: 2..7) ]
/// ```
///
/// The mode selector picks [`HeteroMode`]; the axes are the bits [`LOOKAHEAD`],
/// [`TIMERS`], [`RETENTION`], [`FORWARDING`] and [`HANDOFF`]; the pattern
/// selector picks [`Pattern`] in declaration order; the salt seeds the plan's
/// choices ([`HeteroPlan::new`]). The all-zero bytes are homogeneous.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeteroExt {
    /// The two wire bytes.
    pub raw: [u8; 2],
}

impl HeteroExt {
    /// The mode the bytes select.
    pub const fn mode(&self) -> HeteroMode {
        match self.raw[0] & 0x07 {
            0..=3 => HeteroMode::Homogeneous,
            4..=6 => HeteroMode::LivenessSafe,
            _ => HeteroMode::Aggressive,
        }
    }

    /// The pattern the bytes select.
    pub const fn pattern(&self) -> Pattern {
        match self.raw[1] & 0x03 {
            0 => Pattern::Outlier,
            1 => Pattern::SplitHalf,
            2 => Pattern::AllDistinct,
            _ => Pattern::LeaderSkew,
        }
    }

    /// The plan the bytes select.
    pub const fn resolve(&self) -> HeteroPlan {
        HeteroPlan::new(
            self.mode(),
            self.raw[0] >> 3,
            self.pattern(),
            self.raw[1] >> 2,
        )
    }
}

impl ConfigExtension for HeteroExt {
    const LEN: usize = 2;
    const FALLBACK_TAG: u8 = HETERO_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            raw: bytes[..Self::LEN].try_into().expect("two hetero bytes"),
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[..Self::LEN].copy_from_slice(&self.raw);
    }

    fn fill(&self, draft: &mut Draft) {
        draft.hetero = self.resolve();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FuzzInput, N4F0C4, N4F1C3, N4F3C1, N7F2C5, N7F5C2, simplex::DEFAULT_STALL_TIMEOUT,
    };
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_consensus::simplex::{SkipBudget, SkipPolicy};
    use commonware_utils::NZU32;

    const MODES: [HeteroMode; 2] = [HeteroMode::LivenessSafe, HeteroMode::Aggressive];
    const PATTERNS: [Pattern; 4] = [
        Pattern::Outlier,
        Pattern::SplitHalf,
        Pattern::AllDistinct,
        Pattern::LeaderSkew,
    ];

    /// Every plan that is not homogeneous: each mode, axis mask, pattern and
    /// salt.
    fn every_plan() -> Vec<HeteroPlan> {
        let mut plans = Vec::new();
        for mode in MODES {
            for axes in 0..32 {
                for pattern in PATTERNS {
                    for salt in 0..64 {
                        plans.push(HeteroPlan::new(mode, axes, pattern, salt));
                    }
                }
            }
        }
        plans
    }

    /// Two run settings: the defaults, and settings that already hold a
    /// lookahead, changed knobs, a forwarding policy and a handoff decision.
    fn bases() -> [NodeConfig; 2] {
        [
            NodeConfig {
                knobs: KnobPlan::DEFAULT,
                optimistic_views: ViewDelta::zero(),
                forwarding: ForwardPolicy::Disabled,
                handoff: Handoff::Wait,
            },
            NodeConfig {
                knobs: KnobPlan::DEFAULT
                    .with(Knob::LeaderTimeout, Pick::Safe(0))
                    .with(Knob::ViewRetention, Pick::Aggressive(1))
                    .with(Knob::SkipPolicy, Pick::Safe(0)),
                optimistic_views: ViewDelta::new(2),
                forwarding: ForwardPolicy::SilentLeader,
                handoff: Handoff::Vote(()),
            },
        ]
    }

    fn term(length: u32) -> TermLength {
        TermLength::new(NZU32!(length))
    }

    /// Whether two settings are the same.
    fn same(a: &NodeConfig, b: &NodeConfig) -> bool {
        a.knobs == b.knobs
            && a.optimistic_views == b.optimistic_views
            && std::mem::discriminant(&a.forwarding) == std::mem::discriminant(&b.forwarding)
            && a.handoff == b.handoff
    }

    /// The settings of every node of `configuration` under `plan`.
    fn nodes(
        plan: &HeteroPlan,
        configuration: Configuration,
        term_length: TermLength,
        base: NodeConfig,
    ) -> Vec<NodeConfig> {
        (0..configuration.n as usize)
            .map(|node| plan.node_config(node, configuration, term_length, base))
            .collect()
    }

    #[test]
    fn the_empty_and_the_zero_bytes_are_homogeneous() {
        assert_eq!(HeteroExt::decode(&[0; 2]), HeteroExt::mild_default());
        assert_eq!(HeteroExt::mild_default().resolve(), HeteroPlan::DEFAULT);
        assert_eq!(HeteroPlan::default(), HeteroPlan::DEFAULT);
        assert!(HeteroPlan::DEFAULT.is_homogeneous() && HeteroPlan::DEFAULT.is_liveness_safe());
        assert!(!HeteroPlan::DEFAULT.forces_per_request_handoff());
        for first in 0..=u8::MAX {
            let ext = HeteroExt {
                raw: [first, first.rotate_left(3)],
            };
            if first & 0x07 <= 3 {
                assert_eq!(ext.resolve(), HeteroPlan::DEFAULT, "{ext:?}");
            }
        }
    }

    #[test]
    fn every_byte_string_round_trips() {
        for first in 0..=u8::MAX {
            for second in 0..=u8::MAX {
                let bytes = [first, second];
                let ext = HeteroExt::decode(&bytes);
                let mut out = [0; 2];
                ext.encode(&mut out);
                assert_eq!(out, bytes);
            }
        }
    }

    #[test]
    fn the_selectors_split_as_specified() {
        let count = |mode| {
            (0..8u8)
                .filter(|selector| {
                    HeteroExt {
                        raw: [*selector, 0],
                    }
                    .mode()
                        == mode
                })
                .count()
        };
        assert_eq!(count(HeteroMode::Homogeneous), 4);
        assert_eq!(count(HeteroMode::LivenessSafe), 3);
        assert_eq!(count(HeteroMode::Aggressive), 1);
        let patterns: Vec<_> = (0..4u8)
            .map(|selector| HeteroExt { raw: [4, selector] }.pattern())
            .collect();
        assert_eq!(patterns, PATTERNS);
        let plan = HeteroExt {
            raw: [4 | (FORWARDING | HANDOFF) << 3, 2 | 45 << 2],
        }
        .resolve();
        assert_eq!(plan.axes(), FORWARDING | HANDOFF);
        assert_eq!(
            plan.to_string(),
            "hetero=safe[axes=fwd+handoff,pat=distinct,salt=45]"
        );
    }

    /// A plan that is not homogeneous varies the lookahead and the timers
    /// when no axis bit is set, and an aggressive one always varies the timers
    /// or the retention.
    #[test]
    fn the_axes_fill_in_as_specified() {
        for plan in every_plan() {
            assert_ne!(plan.axes(), 0, "{plan}");
            if plan.mode() == HeteroMode::Aggressive {
                assert_ne!(plan.axes() & (TIMERS | RETENTION), 0, "{plan}");
            }
        }
        for mode in [HeteroMode::LivenessSafe, HeteroMode::Aggressive] {
            let empty = HeteroPlan::new(mode, 0, Pattern::Outlier, 0);
            assert_eq!(empty.axes(), LOOKAHEAD | TIMERS, "{empty}");
        }
        let forwarding = HeteroPlan::new(HeteroMode::Aggressive, FORWARDING, Pattern::Outlier, 0);
        assert_eq!(forwarding.axes(), FORWARDING | TIMERS);
        let lookahead = HeteroPlan::new(HeteroMode::LivenessSafe, LOOKAHEAD, Pattern::Outlier, 0);
        assert_eq!(lookahead.axes_at(term(1)), FORWARDING);
        assert_eq!(lookahead.axes_at(term(2)), LOOKAHEAD);
    }

    /// Each pattern changes the nodes it names and keeps every faulty slot
    /// and every other honest node at the run's settings.
    #[test]
    fn each_pattern_picks_its_nodes() {
        for configuration in [N4F0C4, N4F1C3, N4F3C1, N7F2C5, N7F5C2] {
            let (faults, correct) = (
                configuration.faults as usize,
                configuration.correct as usize,
            );
            for pattern in PATTERNS {
                for salt in 0..64u8 {
                    let plan = HeteroPlan::new(HeteroMode::LivenessSafe, TIMERS, pattern, salt);
                    let picked: Vec<usize> = (0..configuration.n as usize)
                        .filter(|node| plan.shift(*node, configuration).is_some())
                        .collect();
                    let expected: Vec<usize> = match pattern {
                        Pattern::Outlier => vec![faults + usize::from(salt) % correct],
                        Pattern::SplitHalf => {
                            let mut nodes: Vec<usize> = (0..correct.div_ceil(2))
                                .map(|k| faults + (usize::from(salt) + k) % correct)
                                .collect();
                            nodes.sort_unstable();
                            nodes
                        }
                        Pattern::AllDistinct => (faults..faults + correct).collect(),
                        Pattern::LeaderSkew => (faults..faults + correct.min(2)).collect(),
                    };
                    assert_eq!(picked, expected, "{configuration:?} {plan}");
                    let mut shifts: Vec<usize> = picked
                        .iter()
                        .map(|node| plan.shift(*node, configuration).expect("picked"))
                        .collect();
                    shifts.sort_unstable();
                    let expected: Vec<usize> = match pattern {
                        Pattern::SplitHalf => vec![0; picked.len()],
                        _ => (0..picked.len()).collect(),
                    };
                    assert_eq!(shifts, expected, "{configuration:?} {plan}");
                }
            }
        }
    }

    /// Every plan that is not homogeneous changes at least one honest node,
    /// keeps the faulty slots at the run's settings, keeps every node within
    /// the engine's timeout rules and the lookahead within `0..=term_length +
    /// 2`, gives each node the same knobs at every term length, gives a
    /// liveness-safe plan only liveness-safe knobs on top of liveness-safe
    /// settings, and gives an aggressive plan at least one honest node with an
    /// aggressive knob.
    #[test]
    fn every_plan_changes_a_node_within_the_engine_rules_and_its_class() {
        for plan in every_plan() {
            for configuration in [N4F1C3, N7F2C5] {
                for term_length in [term(1), term(3)] {
                    for base in bases() {
                        let configs = nodes(&plan, configuration, term_length, base);
                        let other = nodes(&plan, configuration, term(2), base);
                        assert!(
                            configs.iter().zip(&other).all(|(a, b)| a.knobs == b.knobs),
                            "{plan}"
                        );
                        let faults = configuration.faults as usize;
                        assert!(configs[..faults].iter().all(|c| same(c, &base)), "{plan}");
                        assert!(configs[faults..].iter().any(|c| !same(c, &base)), "{plan}");
                        for config in &configs[faults..] {
                            let knobs = config.knobs;
                            assert!(knobs.leader_timeout() > Duration::ZERO, "{plan}");
                            assert!(knobs.certification_timeout() > knobs.leader_timeout());
                            assert!(knobs.certification_timeout() < DEFAULT_STALL_TIMEOUT);
                            assert!(knobs.timeout_retry() > Duration::ZERO, "{plan}");
                            assert!(knobs.fetch_timeout() > Duration::ZERO, "{plan}");
                            assert!(knobs.view_retention() > 0, "{plan}");
                            if let SkipPolicy::Enabled { timeout, budget } = knobs.skip() {
                                assert!(timeout > knobs.certification_timeout(), "{plan}");
                                assert!(timeout > knobs.timeout_retry(), "{plan}");
                                if let SkipBudget::Fixed(budget) = budget {
                                    assert!(budget.get() <= 2, "{plan}");
                                }
                            }
                            let lookahead = config.optimistic_views.get();
                            assert!(lookahead <= term_length.get() + 2, "{plan}");
                            if term_length.get() == 1 {
                                assert_eq!(config.optimistic_views, base.optimistic_views);
                            }
                        }
                        let aggressive = configs[faults..]
                            .iter()
                            .filter(|config| !config.knobs.is_liveness_safe())
                            .count();
                        match plan.mode() {
                            HeteroMode::LivenessSafe if base.knobs.is_liveness_safe() => {
                                assert_eq!(aggressive, 0, "{plan}")
                            }
                            HeteroMode::Aggressive => assert!(aggressive > 0, "{plan}"),
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    /// Every node of a split half takes the same settings, for every axis
    /// mask and salt in both modes, at both term lengths: an aggressive plan
    /// forces its aggressive values on each of them, not only on the first.
    #[test]
    fn a_split_half_gives_its_nodes_one_override() {
        for plan in every_plan() {
            if plan.pattern != Pattern::SplitHalf {
                continue;
            }
            for configuration in [N4F1C3, N7F2C5] {
                let picked: Vec<usize> = (0..configuration.n as usize)
                    .filter(|node| plan.shift(*node, configuration).is_some())
                    .collect();
                assert!(picked.len() >= 2, "{configuration:?} {plan}");
                for term_length in [term(1), term(3)] {
                    for base in bases() {
                        let configs = nodes(&plan, configuration, term_length, base);
                        let first = &configs[picked[0]];
                        assert!(
                            picked.iter().all(|node| same(&configs[*node], first)),
                            "{configuration:?} {plan}"
                        );
                    }
                }
            }
        }
    }

    /// Every node of shift 0 (the pattern's first, and every node of a split
    /// half) of an aggressive plan that varies the retention takes an
    /// aggressive view retention (1 or 2) that differs from the run's own,
    /// with or without the timers.
    #[test]
    fn an_aggressive_retention_plan_gives_its_first_node_a_low_retention() {
        for plan in every_plan() {
            if plan.mode() != HeteroMode::Aggressive || plan.axes() & RETENTION == 0 {
                continue;
            }
            for configuration in [N4F1C3, N7F2C5] {
                let first: Vec<usize> = (0..configuration.n as usize)
                    .filter(|node| plan.shift(*node, configuration) == Some(0))
                    .collect();
                assert!(!first.is_empty(), "{plan}");
                for base in bases() {
                    for node in &first {
                        let config = plan.node_config(*node, configuration, term(3), base);
                        let pick = config.knobs.pick(Knob::ViewRetention);
                        assert!(matches!(pick, Pick::Aggressive(_)), "{plan}");
                        assert!([1, 2].contains(&config.knobs.view_retention()), "{plan}");
                        assert_ne!(pick, base.knobs.pick(Knob::ViewRetention), "{plan}");
                    }
                }
            }
        }
    }

    /// The nodes of an all-distinct pattern and of a leader skew count along
    /// one list of values for each knob they change, in both modes: two nodes
    /// whose shifts differ by less than the knob's alternatives to the run's
    /// own value take different values, the aggressive first value of an
    /// aggressive plan included.
    #[test]
    fn shifted_nodes_take_distinct_knob_values() {
        let knobs: Vec<Knob> = TIMER_KNOBS
            .into_iter()
            .chain([Knob::ViewRetention])
            .collect();
        for plan in every_plan() {
            if !matches!(plan.pattern, Pattern::AllDistinct | Pattern::LeaderSkew)
                || plan.axes() & (TIMERS | RETENTION) == 0
            {
                continue;
            }
            let aggressive = plan.mode() == HeteroMode::Aggressive;
            for configuration in [N4F1C3, N7F2C5] {
                let picked: Vec<(usize, usize)> = (0..configuration.n as usize)
                    .filter_map(|node| plan.shift(node, configuration).map(|shift| (shift, node)))
                    .collect();
                for base in bases() {
                    let configs = nodes(&plan, configuration, term(3), base);
                    let first = picked
                        .iter()
                        .find(|(shift, _)| *shift == 0)
                        .expect("first")
                        .1;
                    for knob in &knobs {
                        let held = base.knobs.pick(*knob);
                        if configs[first].knobs.pick(*knob) == held {
                            continue;
                        }
                        let (safe, risky) = knob.counts();
                        let alternatives =
                            usize::from(safe) + if aggressive { usize::from(risky) } else { 0 };
                        for (a, node_a) in &picked {
                            for (b, node_b) in &picked {
                                if a < b && b - a < alternatives {
                                    assert_ne!(
                                        configs[*node_a].knobs.pick(*knob),
                                        configs[*node_b].knobs.pick(*knob),
                                        "{configuration:?} {plan} {knob:?} shifts {a} {b}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// The second node of a leader skew takes the next lookahead, forwarding
    /// policy and handoff decision, so it differs from the first on each.
    #[test]
    fn a_leader_skew_gives_its_two_nodes_distinct_values() {
        let axes = LOOKAHEAD | FORWARDING | HANDOFF;
        for salt in 0..64 {
            let plan = HeteroPlan::new(HeteroMode::LivenessSafe, axes, Pattern::LeaderSkew, salt);
            for base in bases() {
                let configs = nodes(&plan, N4F1C3, term(3), base);
                let (first, second) = (&configs[1], &configs[2]);
                assert_ne!(first.optimistic_views, second.optimistic_views, "{plan}");
                assert_ne!(
                    std::mem::discriminant(&first.forwarding),
                    std::mem::discriminant(&second.forwarding),
                    "{plan}"
                );
                assert_ne!(first.handoff, second.handoff, "{plan}");
                assert!(same(&configs[3], &base), "{plan}");
            }
        }
    }

    #[test]
    fn a_plan_forces_per_request_handoffs_on_its_handoff_salts() {
        for plan in every_plan() {
            assert_eq!(
                plan.forces_per_request_handoff(),
                plan.axes() & HANDOFF != 0 && plan.salt % 3 == 2,
                "{plan}"
            );
        }
        let forcing = HeteroPlan::new(HeteroMode::LivenessSafe, HANDOFF, Pattern::Outlier, 2);
        assert!(forcing.forces_per_request_handoff());
        let other = HeteroPlan::new(HeteroMode::LivenessSafe, TIMERS, Pattern::Outlier, 2);
        assert!(!other.forces_per_request_handoff());
    }

    #[test]
    fn the_plan_names_its_class_axes_pattern_and_salt() {
        assert_eq!(HeteroPlan::DEFAULT.to_string(), "hetero=default");
        let safe = HeteroPlan::new(
            HeteroMode::LivenessSafe,
            LOOKAHEAD | TIMERS,
            Pattern::SplitHalf,
            12,
        );
        assert_eq!(
            safe.to_string(),
            "hetero=safe[axes=lookahead+timers,pat=split,salt=12]"
        );
        let aggressive = HeteroPlan::new(
            HeteroMode::Aggressive,
            TIMERS | RETENTION,
            Pattern::Outlier,
            3,
        );
        assert_eq!(
            aggressive.to_string(),
            "hetero=aggressive[axes=timers+ret,pat=outlier,salt=3]"
        );
        for plan in every_plan() {
            assert!(!plan.to_string().contains(' '), "{plan}");
        }
    }

    /// The input's window scale is liveness-safe only when its knobs and its
    /// plan are, stretches by the slowest node, at most two and a half times,
    /// and does not stretch a run that is not liveness-safe; the largest
    /// lookahead is the largest of the honest engines, and the largest
    /// certification timeout covers the run's own and every node's settings.
    #[test]
    fn the_input_helpers_cover_every_node() {
        let mut input = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
        input.configuration = N4F1C3;
        input.term_length = term(3);
        assert_eq!(input.window_scale(), WindowScale::DEFAULT);
        assert_eq!(input.effective_liveness_scale_pct(), 100);
        let mut largest = 0;
        for plan in every_plan() {
            input.hetero = plan;
            let scale = input.window_scale();
            assert_eq!(scale.is_liveness_safe(), plan.is_liveness_safe(), "{plan}");
            assert!((100..=250).contains(&scale.pct()), "{plan}");
            if !plan.is_liveness_safe() {
                assert_eq!(scale.pct(), 100, "{plan}");
            }
            largest = largest.max(scale.pct());
            let configs: Vec<_> = (0..4)
                .map(|node| input.node_config(node, term(3)))
                .collect();
            // The lookahead maximum covers the honest engines only (node 0 is
            // the faulty slot), as the audited electors do.
            let lookahead = configs[1..]
                .iter()
                .map(|config| config.optimistic_views)
                .max();
            assert_eq!(Some(input.max_honest_optimistic_views(term(3))), lookahead);
            let varies = !plan.is_homogeneous() && plan.axes_at(term(3)) & LOOKAHEAD != 0;
            assert_eq!(input.honest_lookaheads_agree(term(3)), !varies, "{plan}");
            assert!(input.honest_lookaheads_agree(term(1)), "{plan}");
            let certification = configs
                .iter()
                .map(|config| config.knobs.certification_timeout())
                .chain([input.knobs.certification_timeout()])
                .max();
            assert_eq!(
                Some(input.max_honest_certification_timeout()),
                certification
            );
        }
        assert_eq!(largest, 250);
        input.hetero = HeteroPlan::new(HeteroMode::LivenessSafe, LOOKAHEAD, Pattern::Outlier, 0);
        input.knobs = KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Aggressive(0));
        assert!(!input.window_scale().is_liveness_safe());
        assert_eq!(input.window_scale().pct(), 100);
    }

    #[test]
    fn the_window_scale_of_a_plan_follows_its_knobs() {
        let slow = KnobPlan::DEFAULT.with(Knob::FetchRetryDelay, Pick::Safe(2));
        let scale = WindowScale::of(&slow);
        assert!(scale.is_liveness_safe());
        assert_eq!(scale.pct(), 250);
        assert_eq!(
            scale.scale_window(Duration::from_secs(300)),
            Duration::from_secs(750)
        );
        assert_eq!(WindowScale::of(&KnobPlan::DEFAULT), WindowScale::DEFAULT);
        assert_eq!(WindowScale::new(false, 250).pct(), 100);
    }
}
