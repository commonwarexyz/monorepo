//! Engine knobs for the composable input format: the registry of the legal
//! values of ten Simplex engine settings, the [`KnobPlan`] a run gives every
//! honest engine, and [`KnobsExt`], the extension that draws the plan
//! (`specs/composable-fuzz-input-format.md`, Section 3.12).
//!
//! Each knob has a default, liveness-safe values and, for the seven timer and
//! retention knobs, aggressive values. A plan changes at most three knobs. A
//! plan with an aggressive value makes its run safety-only
//! ([`KnobPlan::is_liveness_safe`]). The two timeouts that are sums keep the
//! engine's timeout rules for every plan:
//!
//! - certification timeout = leader timeout + certification gap;
//! - skip timeout = max(certification timeout, timeout retry) + skip margin.
//!
//! The liveness-safe values are safe on the harness network (10 ms links), with
//! 10 ms proposal latency and 80 ms slow certifiers.

use crate::framing::{ConfigExtension, Draft};
use commonware_consensus::simplex::{SkipBudget, SkipPolicy};
use std::{fmt, num::NonZeroU64, time::Duration};

/// The fallback tag of [`KnobsExt`].
pub const KNOBS_TAG: u8 = 0x1e;

/// The number of knobs.
pub const KNOB_COUNT: usize = 10;

/// The knobs that have aggressive values: the first ones of [`Knob::ALL`].
pub const AGGRESSIVE_KNOBS: usize = 7;

/// The most knobs one plan changes.
pub const MAX_CHANGED: usize = 3;

/// One engine setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Knob {
    /// How long an engine waits for the leader's proposal.
    LeaderTimeout,
    /// The certification timeout minus the leader timeout.
    CertificationGap,
    /// How long an engine stuck in a view waits before it sends its nullify
    /// vote again.
    TimeoutRetry,
    /// The skip timeout minus the larger of the certification timeout and the
    /// timeout retry. No effect when skips are disabled.
    SkipMargin,
    /// How long an engine waits for a peer to answer a fetch.
    FetchTimeout,
    /// How long an engine waits before it retries an unresolved fetch.
    FetchRetryDelay,
    /// How many views below the finalized tip an engine keeps.
    ViewRetention,
    /// Whether an engine may skip a silent leader.
    SkipPolicy,
    /// How many unfinalized terms an engine may skip.
    SkipBudget,
    /// Whether an engine keeps every recorded vote until its round is pruned.
    TrackHistoricalVotes,
}

impl Knob {
    /// Every knob, in registry order. The first [`AGGRESSIVE_KNOBS`] have
    /// aggressive values.
    pub const ALL: [Self; KNOB_COUNT] = [
        Self::LeaderTimeout,
        Self::CertificationGap,
        Self::TimeoutRetry,
        Self::SkipMargin,
        Self::FetchTimeout,
        Self::FetchRetryDelay,
        Self::ViewRetention,
        Self::SkipPolicy,
        Self::SkipBudget,
        Self::TrackHistoricalVotes,
    ];

    /// The name of the knob in a knob vector.
    pub const fn name(self) -> &'static str {
        match self {
            Self::LeaderTimeout => "leader_timeout",
            Self::CertificationGap => "certification_gap",
            Self::TimeoutRetry => "timeout_retry",
            Self::SkipMargin => "skip_margin",
            Self::FetchTimeout => "fetch_timeout",
            Self::FetchRetryDelay => "fetch_retry_delay",
            Self::ViewRetention => "view_retention",
            Self::SkipPolicy => "skip_policy",
            Self::SkipBudget => "skip_budget",
            Self::TrackHistoricalVotes => "track_historical_votes",
        }
    }

    /// The number of liveness-safe and of aggressive values of the knob.
    pub const fn counts(self) -> (u8, u8) {
        const fn of<T>(row: &Row<T>) -> (u8, u8) {
            (row.safe.len() as u8, row.aggressive.len() as u8)
        }
        match self {
            Self::LeaderTimeout => of(&LEADER_TIMEOUT),
            Self::CertificationGap => of(&CERTIFICATION_GAP),
            Self::TimeoutRetry => of(&TIMEOUT_RETRY),
            Self::SkipMargin => of(&SKIP_MARGIN),
            Self::FetchTimeout => of(&FETCH_TIMEOUT),
            Self::FetchRetryDelay => of(&FETCH_RETRY_DELAY),
            Self::ViewRetention => of(&VIEW_RETENTION),
            Self::SkipPolicy => of(&SKIP_ENABLED),
            Self::SkipBudget => of(&SKIP_BUDGET),
            Self::TrackHistoricalVotes => of(&TRACK_HISTORICAL_VOTES),
        }
    }

    /// The value `pick` gives the knob.
    ///
    /// # Panics
    ///
    /// Panics if `pick` is outside the knob's tables.
    pub const fn value(self, pick: Pick) -> KnobValue {
        match self {
            Self::LeaderTimeout => KnobValue::Time(LEADER_TIMEOUT.get(pick)),
            Self::CertificationGap => KnobValue::Time(CERTIFICATION_GAP.get(pick)),
            Self::TimeoutRetry => KnobValue::Time(TIMEOUT_RETRY.get(pick)),
            Self::SkipMargin => KnobValue::Time(SKIP_MARGIN.get(pick)),
            Self::FetchTimeout => KnobValue::Time(FETCH_TIMEOUT.get(pick)),
            Self::FetchRetryDelay => KnobValue::Time(FETCH_RETRY_DELAY.get(pick)),
            Self::ViewRetention => KnobValue::Views(VIEW_RETENTION.get(pick)),
            Self::SkipPolicy => KnobValue::Skip(SKIP_ENABLED.get(pick)),
            Self::SkipBudget => KnobValue::Budget(SKIP_BUDGET.get(pick)),
            Self::TrackHistoricalVotes => KnobValue::Tracking(TRACK_HISTORICAL_VOTES.get(pick)),
        }
    }
}

impl fmt::Display for Knob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Which value of its registry row a knob holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Pick {
    /// The default.
    #[default]
    Default,
    /// The liveness-safe value at this index.
    Safe(u8),
    /// The aggressive value at this index: the run checks safety only.
    Aggressive(u8),
}

/// The value of one knob. Its [`fmt::Display`] text holds no space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KnobValue {
    /// A timer or a part of a timer.
    Time(Duration),
    /// A number of views.
    Views(u64),
    /// Whether skips are enabled.
    Skip(bool),
    /// The skip budget: `None` is the number of participants.
    Budget(Option<NonZeroU64>),
    /// Whether historical votes are tracked.
    Tracking(bool),
}

impl fmt::Display for KnobValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Time(duration) => write!(f, "{}ms", duration.as_millis()),
            Self::Views(views) => write!(f, "{views}"),
            Self::Skip(true) => f.write_str("enabled"),
            Self::Skip(false) => f.write_str("disabled"),
            Self::Budget(None) => f.write_str("participants"),
            Self::Budget(Some(budget)) => write!(f, "{budget}"),
            Self::Tracking(tracking) => write!(f, "{tracking}"),
        }
    }
}

/// The registry row of one knob.
struct Row<T: 'static> {
    default: T,
    safe: &'static [T],
    aggressive: &'static [T],
}

impl<T: Copy> Row<T> {
    const fn get(&self, pick: Pick) -> T {
        match pick {
            Pick::Default => self.default,
            Pick::Safe(index) => self.safe[index as usize],
            Pick::Aggressive(index) => self.aggressive[index as usize],
        }
    }
}

const fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

const fn budget(budget: u64) -> Option<NonZeroU64> {
    NonZeroU64::new(budget)
}

// The defaults are the values of every engine of the Standard and Chaos
// runners: `EngineSettings::default()` and the 1 s leader and 2 s certification
// timeouts.
const LEADER_TIMEOUT: Row<Duration> = Row {
    default: ms(1_000),
    // Above the time the slow certifiers need to certify a whole term, about
    // 400 ms at the longest term: a waiting or staged handoff holds the
    // term-start vote of a slow incoming leader until then.
    safe: &[ms(500), ms(2_000)],
    // Below the 20 ms a proposal needs to reach a follower, and far above it.
    aggressive: &[ms(20), ms(5_000)],
};

const CERTIFICATION_GAP: Row<Duration> = Row {
    default: ms(1_000),
    safe: &[ms(250), ms(500), ms(2_000)],
    aggressive: &[ms(1), ms(5_000)],
};

const TIMEOUT_RETRY: Row<Duration> = Row {
    default: ms(10_000),
    safe: &[ms(2_000), ms(5_000), ms(15_000)],
    aggressive: &[ms(10), ms(30_000)],
};

const SKIP_MARGIN: Row<Duration> = Row {
    default: ms(1_000),
    safe: &[ms(250), ms(500), ms(2_000)],
    aggressive: &[ms(1), ms(10_000)],
};

const FETCH_TIMEOUT: Row<Duration> = Row {
    default: ms(1_000),
    safe: &[ms(250), ms(500), ms(2_000)],
    // About one round trip on the harness link, and far above it.
    aggressive: &[ms(20), ms(5_000)],
};

const FETCH_RETRY_DELAY: Row<Duration> = Row {
    default: ms(100),
    safe: &[ms(20), ms(50), ms(250)],
    aggressive: &[ms(0), ms(2_000)],
};

const VIEW_RETENTION: Row<u64> = Row {
    default: 10,
    safe: &[4, 8, 20],
    aggressive: &[1, 2],
};

const SKIP_ENABLED: Row<bool> = Row {
    default: true,
    safe: &[false],
    aggressive: &[],
};

const SKIP_BUDGET: Row<Option<NonZeroU64>> = Row {
    default: None,
    safe: &[budget(1), budget(2)],
    aggressive: &[],
};

const TRACK_HISTORICAL_VOTES: Row<bool> = Row {
    default: false,
    safe: &[true],
    aggressive: &[],
};

/// The default certification timeout: the default leader timeout plus the
/// default certification gap.
const DEFAULT_CERTIFICATION_TIMEOUT: Duration = LEADER_TIMEOUT
    .default
    .saturating_add(CERTIFICATION_GAP.default);

/// The window scale of a plan that disables skips, in percent.
const SKIP_DISABLED_SCALE_PCT: u32 = 150;

/// The knob values every honest engine of a run gets: one [`Pick`] per knob.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KnobPlan {
    picks: [Pick; KNOB_COUNT],
}

impl KnobPlan {
    /// The plan with every knob at its default.
    pub const DEFAULT: Self = Self {
        picks: [Pick::Default; KNOB_COUNT],
    };

    /// The plan with `knob` at `pick`.
    ///
    /// # Panics
    ///
    /// Panics if `pick` is outside the knob's tables.
    pub const fn with(mut self, knob: Knob, pick: Pick) -> Self {
        let _ = knob.value(pick);
        self.picks[knob as usize] = pick;
        self
    }

    /// The pick of `knob`.
    pub const fn pick(&self, knob: Knob) -> Pick {
        self.picks[knob as usize]
    }

    /// The value of `knob`.
    pub const fn value(&self, knob: Knob) -> KnobValue {
        knob.value(self.pick(knob))
    }

    /// The knobs that do not hold their default, in registry order.
    pub fn changed(&self) -> impl Iterator<Item = Knob> + '_ {
        Knob::ALL
            .into_iter()
            .filter(|knob| self.pick(*knob) != Pick::Default)
    }

    /// Whether every knob holds its default.
    pub fn is_default(&self) -> bool {
        self.changed().next().is_none()
    }

    /// Whether no knob holds an aggressive value: then the run checks
    /// liveness as it would with the defaults, in windows scaled by
    /// [`Self::scale_window`]. A run with an aggressive value checks safety
    /// only.
    pub fn is_liveness_safe(&self) -> bool {
        !self
            .picks
            .iter()
            .any(|pick| matches!(pick, Pick::Aggressive(_)))
    }

    /// The leader timeout.
    pub const fn leader_timeout(&self) -> Duration {
        LEADER_TIMEOUT.get(self.pick(Knob::LeaderTimeout))
    }

    /// The certification timeout: the leader timeout plus the certification
    /// gap, so it is above the leader timeout.
    pub const fn certification_timeout(&self) -> Duration {
        self.leader_timeout()
            .saturating_add(CERTIFICATION_GAP.get(self.pick(Knob::CertificationGap)))
    }

    /// The timeout retry.
    pub const fn timeout_retry(&self) -> Duration {
        TIMEOUT_RETRY.get(self.pick(Knob::TimeoutRetry))
    }

    /// The fetch timeout.
    pub const fn fetch_timeout(&self) -> Duration {
        FETCH_TIMEOUT.get(self.pick(Knob::FetchTimeout))
    }

    /// The fetch retry delay.
    pub const fn fetch_retry_delay(&self) -> Duration {
        FETCH_RETRY_DELAY.get(self.pick(Knob::FetchRetryDelay))
    }

    /// The view retention, in views.
    pub const fn view_retention(&self) -> u64 {
        VIEW_RETENTION.get(self.pick(Knob::ViewRetention))
    }

    /// The skip policy. When enabled its timeout is the larger of the
    /// certification timeout and the timeout retry plus the skip margin, so it
    /// is above both.
    pub fn skip(&self) -> SkipPolicy {
        if !SKIP_ENABLED.get(self.pick(Knob::SkipPolicy)) {
            return SkipPolicy::Disabled;
        }
        let margin = SKIP_MARGIN.get(self.pick(Knob::SkipMargin));
        SkipPolicy::Enabled {
            timeout: self
                .certification_timeout()
                .max(self.timeout_retry())
                .saturating_add(margin),
            budget: SKIP_BUDGET
                .get(self.pick(Knob::SkipBudget))
                .map_or(SkipBudget::Participants, SkipBudget::Fixed),
        }
    }

    /// Whether the engines keep every recorded vote until its round is pruned.
    pub const fn track_historical_votes(&self) -> bool {
        TRACK_HISTORICAL_VOTES.get(self.pick(Knob::TrackHistoricalVotes))
    }

    /// The factor, in percent, by which a liveness-safe plan stretches the
    /// progress windows of a run: the largest ratio of a timer to its default
    /// (the leader, certification and fetch timeouts, the timeout retry and
    /// the fetch retry delay), rounded up, 150 when skips are disabled, and at
    /// least 100. A plan that is not liveness-safe has no progress window to
    /// stretch and gets 100.
    pub fn liveness_scale_pct(&self) -> u32 {
        if !self.is_liveness_safe() {
            return 100;
        }
        let ratio = |value: Duration, default: Duration| {
            let pct = (value.as_millis() * 100).div_ceil(default.as_millis());
            u32::try_from(pct).expect("a registry ratio fits u32")
        };
        let skip = if matches!(self.skip(), SkipPolicy::Disabled) {
            SKIP_DISABLED_SCALE_PCT
        } else {
            100
        };
        [
            ratio(self.leader_timeout(), LEADER_TIMEOUT.default),
            ratio(self.certification_timeout(), DEFAULT_CERTIFICATION_TIMEOUT),
            ratio(self.timeout_retry(), TIMEOUT_RETRY.default),
            ratio(self.fetch_timeout(), FETCH_TIMEOUT.default),
            ratio(self.fetch_retry_delay(), FETCH_RETRY_DELAY.default),
            skip,
        ]
        .into_iter()
        .fold(100, u32::max)
    }

    /// `window` stretched by [`Self::liveness_scale_pct`].
    pub fn scale_window(&self, window: Duration) -> Duration {
        window.saturating_mul(self.liveness_scale_pct()) / 100
    }
}

/// The knob vector: `knobs=default`, or the class of the plan and every knob
/// that does not hold its default, as `knobs=liveness_safe[leader_timeout=500ms]`
/// or `knobs=aggressive[leader_timeout=20ms,certification_gap=1ms]`. It holds
/// no space.
impl fmt::Display for KnobPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_default() {
            return f.write_str("knobs=default");
        }
        let class = if self.is_liveness_safe() {
            "liveness_safe"
        } else {
            "aggressive"
        };
        write!(f, "knobs={class}[")?;
        for (index, knob) in self.changed().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }
            write!(f, "{knob}={}", self.value(knob))?;
        }
        f.write_str("]")
    }
}

/// The mode [`KnobsExt`] draws.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnobMode {
    /// Every knob at its default: mode selector `0..=9`.
    Mild,
    /// One to three knobs at liveness-safe values: mode selector `10..=13`.
    LivenessSafe,
    /// One to three knobs, the first at an aggressive value: mode selector
    /// `14..=15`.
    Aggressive,
}

/// The engine knobs of a run (4 bytes), kept raw:
///
/// ```text
/// Byte 0:     [ mode (4b: 0..3) | count (2b: 4..5) | slack (2b: 6..7) ]
/// Bytes 1..3: [ knob (4b: 0..3) | value (4b: 4..7) ], one slot each
/// ```
///
/// The mode selector picks [`KnobMode`]; the count selector picks one knob
/// for 0 and 1, two for 2 and three for 3. Slot `i` picks its knob among the
/// knobs the earlier slots left, in registry order, by `knob` modulo their
/// number, and its value by `value` modulo the number of values it picks
/// from. A liveness-safe slot picks a liveness-safe value. The first slot of
/// an aggressive plan picks one of the [`AGGRESSIVE_KNOBS`] knobs with
/// aggressive values and an aggressive value; its later slots pick among the
/// liveness-safe and then the aggressive values of their knob. The all-zero
/// bytes are mild.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KnobsExt {
    /// The four wire bytes.
    pub raw: [u8; 4],
}

impl KnobsExt {
    /// The mode the bytes select.
    pub const fn mode(&self) -> KnobMode {
        match self.raw[0] & 0x0f {
            0..=9 => KnobMode::Mild,
            10..=13 => KnobMode::LivenessSafe,
            _ => KnobMode::Aggressive,
        }
    }

    /// The number of knobs a plan that is not mild changes.
    pub const fn count(&self) -> usize {
        match (self.raw[0] >> 4) & 0x03 {
            0 | 1 => 1,
            2 => 2,
            _ => 3,
        }
    }

    /// The plan the bytes select.
    pub fn resolve(&self) -> KnobPlan {
        let mode = self.mode();
        let mut plan = KnobPlan::DEFAULT;
        if mode == KnobMode::Mild {
            return plan;
        }
        let mut free = Knob::ALL;
        let mut left = KNOB_COUNT;
        for slot in 0..self.count() {
            let byte = self.raw[1 + slot];
            let (knob_selector, value) = (byte & 0x0f, byte >> 4);
            let aggressive_first = mode == KnobMode::Aggressive && slot == 0;
            let among = if aggressive_first {
                AGGRESSIVE_KNOBS
            } else {
                left
            };
            let at = usize::from(knob_selector) % among;
            let knob = free[at];
            free.copy_within(at + 1..left, at);
            left -= 1;
            let (safe, aggressive) = knob.counts();
            let pick = match mode {
                KnobMode::LivenessSafe => Pick::Safe(value % safe),
                _ if aggressive_first => Pick::Aggressive(value % aggressive),
                _ => {
                    let index = value % (safe + aggressive);
                    if index < safe {
                        Pick::Safe(index)
                    } else {
                        Pick::Aggressive(index - safe)
                    }
                }
            };
            plan = plan.with(knob, pick);
        }
        plan
    }
}

impl ConfigExtension for KnobsExt {
    const LEN: usize = 4;
    const FALLBACK_TAG: u8 = KNOBS_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            raw: bytes[..Self::LEN].try_into().expect("four knob bytes"),
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[..Self::LEN].copy_from_slice(&self.raw);
    }

    fn fill(&self, draft: &mut Draft) {
        draft.knobs = self.resolve();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The raw bytes of a plan of `mode` selector, `count` selector and the
    /// three slots `(knob, value)`.
    fn raw(mode: u8, count: u8, slots: [(u8, u8); 3]) -> KnobsExt {
        let slot = |(knob, value): (u8, u8)| knob | value << 4;
        KnobsExt {
            raw: [
                mode | count << 4,
                slot(slots[0]),
                slot(slots[1]),
                slot(slots[2]),
            ],
        }
    }

    /// Every plan the extension can resolve: each mode with each count, and
    /// each knob and value selector of every slot below the modulus it is
    /// reduced by.
    fn every_plan() -> Vec<(KnobsExt, KnobPlan)> {
        let mut plans = Vec::new();
        for (mode, first_knobs, first_values) in [(0, 1, 1), (10, 10, 3), (14, 7, 2)] {
            for count in 1..=3 {
                for k0 in 0..first_knobs {
                    for v0 in 0..first_values {
                        for k1 in 0..9 {
                            for v1 in 0..5 {
                                for k2 in 0..8 {
                                    for v2 in 0..5 {
                                        let ext = raw(mode, count, [(k0, v0), (k1, v1), (k2, v2)]);
                                        plans.push((ext, ext.resolve()));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        plans
    }

    #[test]
    fn the_empty_and_the_zero_bytes_are_mild() {
        assert_eq!(KnobsExt::decode(&[0; 4]), KnobsExt::mild_default());
        assert_eq!(KnobsExt::mild_default().mode(), KnobMode::Mild);
        assert_eq!(KnobsExt::mild_default().resolve(), KnobPlan::DEFAULT);
        assert_eq!(KnobPlan::default(), KnobPlan::DEFAULT);
        assert!(KnobPlan::DEFAULT.is_default() && KnobPlan::DEFAULT.is_liveness_safe());
        for mode in 0..=9 {
            assert_eq!(raw(mode, 3, [(5, 5); 3]).resolve(), KnobPlan::DEFAULT);
        }
    }

    #[test]
    fn every_byte_string_round_trips() {
        for first in 0..=u8::MAX {
            for other in [0, 1, 0x5a, 0xa5, 0xff] {
                let bytes = [first, other, other.rotate_left(3), !other];
                let ext = KnobsExt::decode(&bytes);
                let mut out = [0; 4];
                ext.encode(&mut out);
                assert_eq!(out, bytes);
                assert_eq!(KnobsExt::decode(&out), ext);
            }
        }
    }

    #[test]
    fn the_defaults_are_the_harness_engine_values() {
        let plan = KnobPlan::DEFAULT;
        assert_eq!(plan.leader_timeout(), Duration::from_secs(1));
        assert_eq!(plan.certification_timeout(), Duration::from_secs(2));
        assert_eq!(plan.timeout_retry(), Duration::from_secs(10));
        assert_eq!(plan.fetch_timeout(), Duration::from_secs(1));
        assert_eq!(plan.fetch_retry_delay(), Duration::from_millis(100));
        assert_eq!(plan.view_retention(), 10);
        assert!(matches!(
            plan.skip(),
            SkipPolicy::Enabled {
                timeout,
                budget: SkipBudget::Participants,
            } if timeout == Duration::from_secs(11)
        ));
        assert!(!plan.track_historical_votes());
        assert_eq!(plan.liveness_scale_pct(), 100);
    }

    /// No knob value equals its default, and no liveness-safe value is
    /// aggressive, so a plan's class and its changed knobs follow its values.
    #[test]
    fn the_registry_values_are_disjoint() {
        for knob in Knob::ALL {
            let (safe, aggressive) = knob.counts();
            assert!(safe > 0, "{knob}");
            assert_eq!(aggressive > 0, (knob as usize) < AGGRESSIVE_KNOBS, "{knob}");
            let default = knob.value(Pick::Default);
            let safe: Vec<_> = (0..safe).map(|i| knob.value(Pick::Safe(i))).collect();
            let aggressive: Vec<_> = (0..aggressive)
                .map(|i| knob.value(Pick::Aggressive(i)))
                .collect();
            for value in safe.iter().chain(&aggressive) {
                assert_ne!(*value, default, "{knob}");
            }
            for value in &safe {
                assert!(!aggressive.contains(value), "{knob}={value}");
            }
        }
    }

    /// Every plan meets the timeout rules of the engine's configuration: a
    /// nonzero leader timeout, a certification timeout above it, a nonzero
    /// timeout retry and fetch timeout, a nonzero view retention, and an enabled
    /// skip timeout above the certification timeout and the timeout retry.
    #[test]
    fn every_plan_keeps_the_engine_timeout_rules() {
        for (ext, plan) in every_plan() {
            assert!(plan.leader_timeout() > Duration::ZERO, "{ext:?}");
            assert!(
                plan.certification_timeout() > plan.leader_timeout(),
                "{ext:?}"
            );
            assert!(plan.timeout_retry() > Duration::ZERO, "{ext:?}");
            assert!(plan.fetch_timeout() > Duration::ZERO, "{ext:?}");
            assert!(plan.view_retention() > 0, "{ext:?}");
            if let SkipPolicy::Enabled { timeout, budget } = plan.skip() {
                assert!(timeout > plan.certification_timeout(), "{ext:?}");
                assert!(timeout > plan.timeout_retry(), "{ext:?}");
                if let SkipBudget::Fixed(budget) = budget {
                    assert!(budget.get() <= 2, "{ext:?}");
                }
            }
        }
    }

    /// A liveness-safe plan changes one to three distinct knobs, the count it
    /// selects, to liveness-safe values; an aggressive one changes as many and
    /// holds at least one aggressive value, in the first slot's knob.
    #[test]
    fn every_plan_changes_its_count_of_knobs_in_its_class() {
        let mut classes = [0usize; 3];
        for (ext, plan) in every_plan() {
            let changed = plan.changed().count();
            match ext.mode() {
                KnobMode::Mild => {
                    assert!(plan.is_default(), "{ext:?}");
                    classes[0] += 1;
                }
                KnobMode::LivenessSafe => {
                    assert_eq!(changed, ext.count(), "{ext:?}");
                    assert!((1..=MAX_CHANGED).contains(&changed), "{ext:?}");
                    assert!(plan.is_liveness_safe(), "{ext:?}");
                    classes[1] += 1;
                }
                KnobMode::Aggressive => {
                    assert_eq!(changed, ext.count(), "{ext:?}");
                    assert!(!plan.is_liveness_safe(), "{ext:?}");
                    let first = Knob::ALL[usize::from(ext.raw[1] & 0x0f) % AGGRESSIVE_KNOBS];
                    assert!(matches!(plan.pick(first), Pick::Aggressive(_)), "{ext:?}");
                    classes[2] += 1;
                }
            }
        }
        assert!(classes.iter().all(|count| *count > 0));
    }

    /// Every liveness-safe value and every aggressive value of every knob is
    /// reachable, and so is every pair of distinct knobs.
    #[test]
    fn every_value_and_pair_is_reachable() {
        let mut values = std::collections::BTreeSet::new();
        let mut pairs = std::collections::BTreeSet::new();
        for (_, plan) in every_plan() {
            let changed: Vec<_> = plan.changed().collect();
            for knob in &changed {
                values.insert((*knob, format!("{:?}", plan.pick(*knob))));
            }
            for a in &changed {
                for b in &changed {
                    if a < b {
                        pairs.insert((*a, *b));
                    }
                }
            }
        }
        let expected: usize = Knob::ALL
            .iter()
            .map(|knob| {
                let (safe, aggressive) = knob.counts();
                usize::from(safe + aggressive)
            })
            .sum();
        assert_eq!(values.len(), expected);
        assert_eq!(pairs.len(), KNOB_COUNT * (KNOB_COUNT - 1) / 2);
    }

    #[test]
    fn the_mode_and_count_selectors_split_as_specified() {
        let modes: Vec<_> = (0..16)
            .map(|mode| raw(mode, 0, [(0, 0); 3]).mode())
            .collect();
        assert_eq!(
            modes.iter().filter(|mode| **mode == KnobMode::Mild).count(),
            10
        );
        assert_eq!(
            modes
                .iter()
                .filter(|mode| **mode == KnobMode::LivenessSafe)
                .count(),
            4
        );
        assert_eq!(
            modes
                .iter()
                .filter(|mode| **mode == KnobMode::Aggressive)
                .count(),
            2
        );
        let counts: Vec<_> = (0..4)
            .map(|count| raw(10, count, [(0, 0); 3]).count())
            .collect();
        assert_eq!(counts, [1, 1, 2, 3]);
    }

    #[test]
    fn the_window_scale_is_at_most_two_and_a_half() {
        let mut largest = 0;
        for (ext, plan) in every_plan() {
            let scale = plan.liveness_scale_pct();
            assert!(scale >= 100, "{ext:?}");
            if !plan.is_liveness_safe() {
                assert_eq!(scale, 100, "{ext:?}");
            }
            largest = largest.max(scale);
        }
        assert_eq!(largest, 250);
        let slow = KnobPlan::DEFAULT.with(Knob::FetchRetryDelay, Pick::Safe(2));
        assert_eq!(slow.liveness_scale_pct(), 250);
        assert_eq!(
            slow.scale_window(Duration::from_secs(300)),
            Duration::from_secs(750)
        );
        let no_skip = KnobPlan::DEFAULT.with(Knob::SkipPolicy, Pick::Safe(0));
        assert_eq!(no_skip.liveness_scale_pct(), 150);
        let fast = KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Safe(0));
        assert_eq!(fast.liveness_scale_pct(), 100);
        assert_eq!(
            fast.scale_window(Duration::from_secs(300)),
            Duration::from_secs(300)
        );
    }

    #[test]
    fn the_knob_vector_names_the_class_and_the_changed_knobs() {
        assert_eq!(KnobPlan::DEFAULT.to_string(), "knobs=default");
        let safe = KnobPlan::DEFAULT
            .with(Knob::LeaderTimeout, Pick::Safe(0))
            .with(Knob::ViewRetention, Pick::Safe(0));
        assert_eq!(
            safe.to_string(),
            "knobs=liveness_safe[leader_timeout=500ms,view_retention=4]"
        );
        let aggressive = KnobPlan::DEFAULT
            .with(Knob::CertificationGap, Pick::Aggressive(0))
            .with(Knob::LeaderTimeout, Pick::Aggressive(0));
        assert_eq!(
            aggressive.to_string(),
            "knobs=aggressive[leader_timeout=20ms,certification_gap=1ms]"
        );
        let switches = KnobPlan::DEFAULT
            .with(Knob::SkipPolicy, Pick::Safe(0))
            .with(Knob::SkipBudget, Pick::Safe(1))
            .with(Knob::TrackHistoricalVotes, Pick::Safe(0));
        assert_eq!(
            switches.to_string(),
            "knobs=liveness_safe[skip_policy=disabled,skip_budget=2,track_historical_votes=true]"
        );
        for (_, plan) in every_plan() {
            assert!(!plan.to_string().contains(' '), "{plan}");
        }
    }

    /// The engine settings of a plan take its knobs and keep the default
    /// storage sizes; the default plan gives the default settings.
    #[test]
    fn engine_settings_take_the_knobs_of_the_plan() {
        let settings = |plan: &KnobPlan| format!("{:?}", crate::EngineSettings::from_knobs(plan));
        assert_eq!(
            settings(&KnobPlan::DEFAULT),
            format!("{:?}", crate::EngineSettings::default())
        );
        let plan = KnobPlan::DEFAULT
            .with(Knob::TimeoutRetry, Pick::Safe(0))
            .with(Knob::FetchTimeout, Pick::Aggressive(0))
            .with(Knob::ViewRetention, Pick::Safe(0))
            .with(Knob::FetchRetryDelay, Pick::Aggressive(0))
            .with(Knob::SkipPolicy, Pick::Safe(0))
            .with(Knob::TrackHistoricalVotes, Pick::Safe(0));
        let engine = crate::EngineSettings::from_knobs(&plan);
        let default = crate::EngineSettings::default();
        assert_eq!(engine.timeout_retry, Duration::from_secs(2));
        assert_eq!(engine.fetch_timeout.get(), Duration::from_millis(20));
        assert_eq!(engine.fetch_retry_delay, Duration::ZERO);
        assert_eq!(engine.view_retention.get(), 4);
        assert!(matches!(engine.skip, SkipPolicy::Disabled));
        assert!(engine.track_historical_votes);
        assert_eq!(engine.views_per_section, default.views_per_section);
        assert_eq!(engine.replay_buffer, default.replay_buffer);
        assert_eq!(engine.write_buffer, default.write_buffer);
    }

    #[test]
    #[should_panic]
    fn a_pick_outside_the_tables_panics() {
        let _ = KnobPlan::DEFAULT.with(Knob::SkipPolicy, Pick::Aggressive(0));
    }
}
