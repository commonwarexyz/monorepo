//! Engine knobs for the composable input format: the registry of the legal
//! values of ten Simplex engine settings, the [`KnobPlan`] a run gives every
//! honest engine, and [`KnobsExt`], the extension that draws the plan
//! (`specs/composable-fuzz-input-format.md`, Section 3.12).
//!
//! Each knob has a default, liveness-safe values and, for the seven timer and
//! retention knobs, aggressive values. A plan changes at most three knobs. A
//! plan with an aggressive value, or with an unlisted value a replay override
//! pins, makes its run safety-only ([`KnobPlan::is_liveness_safe`]). The two
//! timeouts that are sums keep the engine's timeout rules for every plan:
//!
//! - certification timeout = leader timeout + certification gap;
//! - skip timeout = max(certification timeout, timeout retry) + skip margin.
//!
//! The liveness-safe values are safe on the harness network (10 ms links), with
//! 10 ms proposal latency and 80 ms slow certifiers.
//!
//! A plan's `Display` names every value it resolves to, for the fuzz log and
//! a failure report. At replay, [`KNOB_OVERRIDE_ENV`] pins knobs of the plan
//! [`KnobsExt`] draws ([`KnobOverride`]), so a replay can test whether a
//! failure needs a value. A planted control claims a value outside the
//! registry as liveness-safe ([`Pick::Planted`]), so the liveness checks must
//! report it when it is unsafe.

use crate::framing::{ConfigExtension, Draft};
use commonware_consensus::simplex::{SkipBudget, SkipPolicy};
use std::{
    fmt::{self, Write as _},
    num::NonZeroU64,
    ops::RangeInclusive,
    sync::OnceLock,
    time::Duration,
};

/// The fallback tag of [`KnobsExt`].
pub const KNOBS_TAG: u8 = 0x1e;

/// The number of knobs.
pub const KNOB_COUNT: usize = 10;

/// The knobs that have aggressive values: the first ones of [`Knob::ALL`].
pub const AGGRESSIVE_KNOBS: usize = 7;

/// The most knobs one plan changes.
pub const MAX_CHANGED: usize = 3;

/// The environment variable of the replay override ([`KnobOverride`]).
pub const KNOB_OVERRIDE_ENV: &str = "CONSENSUS_FUZZ_KNOB_OVERRIDE";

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
    /// Panics if `pick` is outside the knob's tables, or is unlisted or
    /// planted for a knob without an unlisted value ([`Self::unlisted_range`]).
    pub const fn value(self, pick: Pick) -> KnobValue {
        if let Pick::Unlisted(raw) | Pick::Planted(raw) = pick {
            return match self {
                Self::ViewRetention => KnobValue::Views(raw),
                Self::SkipPolicy | Self::SkipBudget | Self::TrackHistoricalVotes => {
                    panic!("the knob has no unlisted value")
                }
                _ => KnobValue::Time(Duration::from_millis(raw)),
            };
        }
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

    /// Every listed pick of the knob: the default, then the liveness-safe and
    /// the aggressive values.
    fn listed(self) -> impl Iterator<Item = Pick> {
        let (safe, aggressive) = self.counts();
        std::iter::once(Pick::Default)
            .chain((0..safe).map(Pick::Safe))
            .chain((0..aggressive).map(Pick::Aggressive))
    }

    /// The values a replay override may give the knob outside its registry
    /// row, in the unit of [`Pick::Unlisted`]: from the engine's lower limit, 1
    /// (0 for the fetch retry delay), to the knob's largest listed value. So a
    /// plan keeps the engine's timeout rules and the stall timeout bound.
    /// `None` for the switches and the skip budget, whose unlisted values
    /// [`Self::value`] does not take, and for a range that holds no unlisted
    /// value.
    pub fn unlisted_range(self) -> Option<RangeInclusive<u64>> {
        if matches!(
            self,
            Self::SkipPolicy | Self::SkipBudget | Self::TrackHistoricalVotes
        ) {
            return None;
        }
        let listed: Vec<u64> = self
            .listed()
            .filter_map(|pick| self.value(pick).raw())
            .collect();
        let range = u64::from(self != Self::FetchRetryDelay)..=*listed.iter().max()?;
        let held = listed.iter().filter(|raw| range.contains(*raw)).count();
        (range.end() - range.start() >= held as u64).then_some(range)
    }

    /// The largest default or liveness-safe value of the knob, in the unit of
    /// [`Pick::Unlisted`]: a planted value is at most this, so the window
    /// scale of its plan stays within the registry's.
    fn largest_safe(self) -> Option<u64> {
        let (safe, _) = self.counts();
        std::iter::once(Pick::Default)
            .chain((0..safe).map(Pick::Safe))
            .filter_map(|pick| self.value(pick).raw())
            .max()
    }

    /// The form of a value of the knob in an override.
    const fn form(self) -> &'static str {
        match self.value(Pick::Default) {
            KnobValue::Time(_) => "milliseconds, such as `500ms`",
            KnobValue::Views(_) => "a whole number, such as `8`",
            KnobValue::Skip(_) => "`enabled` or `disabled`",
            KnobValue::Budget(_) => "`participants` or a whole number, such as `2`",
            KnobValue::Tracking(_) => "`true` or `false`",
        }
    }

    /// The values of the knob, for an error: the listed ones with their class,
    /// then the unlisted range.
    fn legal(self) -> String {
        let mut text = String::new();
        for pick in self.listed() {
            let class = match pick {
                Pick::Default => "default",
                Pick::Safe(_) => "liveness-safe",
                Pick::Aggressive(_) => "aggressive",
                Pick::Unlisted(_) | Pick::Planted(_) => unreachable!("a listed pick"),
            };
            let _ = write!(text, "{} ({class}), ", self.value(pick));
        }
        match self.unlisted_range() {
            Some(range) => {
                let value = |raw| self.value(Pick::Unlisted(raw));
                let _ = write!(
                    text,
                    "or an unlisted value from {} to {}, which checks safety only",
                    value(*range.start()),
                    value(*range.end())
                );
            }
            None => text.truncate(text.len() - 2),
        }
        text
    }

    /// The pick of `text`, a value in the text of [`KnobValue`]'s `Display`:
    /// the listed pick of that value, or [`Pick::Unlisted`] for another value
    /// within [`Self::unlisted_range`].
    fn parse_pick(self, text: &str) -> Result<Pick, String> {
        let malformed = || format!("{self}={text}: a value is {}", self.form());
        let number = |text: &str| text.parse::<u64>().map_err(|_| malformed());
        let switch = |on: &str, off: &str| {
            if text == on {
                Ok(true)
            } else if text == off {
                Ok(false)
            } else {
                Err(malformed())
            }
        };
        let value = match self.value(Pick::Default) {
            KnobValue::Time(_) => KnobValue::Time(Duration::from_millis(number(
                text.strip_suffix("ms").ok_or_else(malformed)?,
            )?)),
            KnobValue::Views(_) => KnobValue::Views(number(text)?),
            KnobValue::Skip(_) => KnobValue::Skip(switch("enabled", "disabled")?),
            KnobValue::Budget(_) if text == "participants" => KnobValue::Budget(None),
            KnobValue::Budget(_) => match NonZeroU64::new(number(text)?) {
                Some(budget) => KnobValue::Budget(Some(budget)),
                None => return Err(format!("{self}={text}: the values are {}", self.legal())),
            },
            KnobValue::Tracking(_) => KnobValue::Tracking(switch("true", "false")?),
        };
        if let Some(pick) = self.listed().find(|pick| self.value(*pick) == value) {
            return Ok(pick);
        }
        match (value.raw(), self.unlisted_range()) {
            (Some(raw), Some(range)) if range.contains(&raw) => Ok(Pick::Unlisted(raw)),
            _ => Err(format!("{self}={text}: the values are {}", self.legal())),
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
    /// A value outside the registry row, within [`Knob::unlisted_range`], in
    /// milliseconds for a timer and as a count otherwise. A replay override
    /// ([`KnobOverride`]) sets one. The registry claims nothing for it, so the
    /// run checks safety only.
    Unlisted(u64),
    /// A value outside the registry row, in the unit of [`Self::Unlisted`],
    /// within [`Knob::unlisted_range`] and at most the knob's largest default
    /// or liveness-safe value, that the plan claims as liveness-safe: the run
    /// keeps every liveness check, so the checks must report an unsafe value.
    /// Only a planted control sets one; no input and no override does.
    Planted(u64),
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

impl KnobValue {
    /// The value in the unit of [`Pick::Unlisted`]: `None` for a switch and
    /// for the skip budget of the number of participants.
    pub fn raw(self) -> Option<u64> {
        match self {
            Self::Time(duration) => {
                Some(u64::try_from(duration.as_millis()).expect("a knob timer fits u64 ms"))
            }
            Self::Views(views) => Some(views),
            Self::Budget(budget) => budget.map(NonZeroU64::get),
            Self::Skip(_) | Self::Tracking(_) => None,
        }
    }
}

/// The value of a timer knob.
const fn time(value: KnobValue) -> Duration {
    match value {
        KnobValue::Time(duration) => duration,
        _ => panic!("a timer knob"),
    }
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
            Pick::Unlisted(_) | Pick::Planted(_) => panic!("an unlisted value is outside the row"),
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
    /// Panics if `pick` is outside the knob's tables, or is unlisted or
    /// planted and holds a listed value or one outside
    /// [`Knob::unlisted_range`], or is planted above the knob's largest
    /// default or liveness-safe value.
    pub fn with(mut self, knob: Knob, pick: Pick) -> Self {
        if let Pick::Unlisted(raw) | Pick::Planted(raw) = pick {
            let range = knob.unlisted_range();
            assert!(range.is_some(), "{knob} has no unlisted value");
            let value = knob.value(pick);
            assert!(
                range.is_some_and(|range| range.contains(&raw)),
                "{knob}={value} is outside the unlisted range"
            );
            assert!(
                knob.listed().all(|listed| knob.value(listed) != value),
                "{knob}={value} is a listed value"
            );
            if let Pick::Planted(_) = pick {
                assert!(
                    knob.largest_safe().is_some_and(|largest| raw <= largest),
                    "{knob}={value} is above the largest liveness-safe value"
                );
            }
        } else {
            let _ = knob.value(pick);
        }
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

    /// Whether no knob holds an aggressive or an unlisted value: then the
    /// run checks liveness as it would with the defaults, in windows scaled by
    /// [`Self::scale_window`]. A planted value counts as liveness-safe. A run
    /// with an aggressive or an unlisted value checks safety only.
    pub fn is_liveness_safe(&self) -> bool {
        !self
            .picks
            .iter()
            .any(|pick| matches!(pick, Pick::Aggressive(_) | Pick::Unlisted(_)))
    }

    /// The class of the plan: `aggressive` or `unlisted` when it holds such a
    /// value (aggressive first), `planted` when it holds a planted value, and
    /// otherwise `default` or `liveness_safe`.
    fn class(&self) -> &'static str {
        let holds = |class: fn(&Pick) -> bool| self.picks.iter().any(class);
        if holds(|pick| matches!(pick, Pick::Aggressive(_))) {
            "aggressive"
        } else if holds(|pick| matches!(pick, Pick::Unlisted(_))) {
            "unlisted"
        } else if holds(|pick| matches!(pick, Pick::Planted(_))) {
            "planted"
        } else if self.is_default() {
            "default"
        } else {
            "liveness_safe"
        }
    }

    /// The leader timeout.
    pub const fn leader_timeout(&self) -> Duration {
        time(self.value(Knob::LeaderTimeout))
    }

    /// The certification timeout: the leader timeout plus the certification
    /// gap, so it is above the leader timeout.
    pub const fn certification_timeout(&self) -> Duration {
        self.leader_timeout()
            .saturating_add(time(self.value(Knob::CertificationGap)))
    }

    /// The timeout retry.
    pub const fn timeout_retry(&self) -> Duration {
        time(self.value(Knob::TimeoutRetry))
    }

    /// The fetch timeout.
    pub const fn fetch_timeout(&self) -> Duration {
        time(self.value(Knob::FetchTimeout))
    }

    /// The fetch retry delay.
    pub const fn fetch_retry_delay(&self) -> Duration {
        time(self.value(Knob::FetchRetryDelay))
    }

    /// The view retention, in views.
    pub const fn view_retention(&self) -> u64 {
        match self.value(Knob::ViewRetention) {
            KnobValue::Views(views) => views,
            _ => panic!("a view count"),
        }
    }

    /// The skip policy. When enabled its timeout is the larger of the
    /// certification timeout and the timeout retry plus the skip margin, so it
    /// is above both.
    pub fn skip(&self) -> SkipPolicy {
        if !SKIP_ENABLED.get(self.pick(Knob::SkipPolicy)) {
            return SkipPolicy::Disabled;
        }
        let margin = time(self.value(Knob::SkipMargin));
        let KnobValue::Budget(budget) = self.value(Knob::SkipBudget) else {
            unreachable!("a skip budget");
        };
        SkipPolicy::Enabled {
            timeout: self
                .certification_timeout()
                .max(self.timeout_retry())
                .saturating_add(margin),
            budget: budget.map_or(SkipBudget::Participants, SkipBudget::Fixed),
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

    /// The plan with the knobs of the environment's replay override pinned
    /// ([`KnobOverride::from_env`]): the plan itself when [`KNOB_OVERRIDE_ENV`]
    /// is unset.
    ///
    /// # Panics
    ///
    /// As [`KnobOverride::from_env`].
    pub fn with_env_override(self) -> Self {
        KnobOverride::from_env().map_or(self, |pins| pins.apply(self))
    }
}

/// The knob vector: the plan's class ([`KnobPlan::is_liveness_safe`]), every
/// knob's value in registry order, then the certification and skip timeouts
/// the engines derive and [`KnobPlan::liveness_scale_pct`], as
/// `knobs=liveness_safe[leader_timeout=500ms,...,track_historical_votes=false,certification_timeout=1500ms,skip_timeout=11000ms,window_scale_pct=100]`.
/// The class is `default`, `liveness_safe`, `planted`, `unlisted` or
/// `aggressive`. It holds no space, and its knob pairs are a [`KnobOverride`]
/// that pins the plan's values, a planted one as unlisted.
impl fmt::Display for KnobPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "knobs={}[", self.class())?;
        for knob in Knob::ALL {
            write!(f, "{knob}={},", self.value(knob))?;
        }
        write!(
            f,
            "certification_timeout={},skip_timeout=",
            KnobValue::Time(self.certification_timeout())
        )?;
        match self.skip() {
            SkipPolicy::Enabled { timeout, .. } => write!(f, "{}", KnobValue::Time(timeout))?,
            SkipPolicy::Disabled => f.write_str("disabled")?,
        }
        write!(f, ",window_scale_pct={}]", self.liveness_scale_pct())
    }
}

/// A replay override: knobs pinned to values, read from [`KNOB_OVERRIDE_ENV`]
/// as comma-separated `name=value` pairs in the text of [`KnobPlan`]'s
/// `Display`, such as `leader_timeout=2000ms,view_retention=4`.
///
/// A value of the knob's registry row pins that pick: an aggressive value
/// makes the run safety-only, a default or liveness-safe one keeps its checks.
/// Another value within [`Knob::unlisted_range`] pins [`Pick::Unlisted`], for
/// which the registry claims nothing, so the run checks safety only. An
/// override may change more than [`MAX_CHANGED`] knobs. It pins the run's own
/// plan; a heterogeneous plan ([`crate::hetero::HeteroPlan`]) still changes
/// some engines' values from there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KnobOverride {
    pins: [Option<Pick>; KNOB_COUNT],
}

impl KnobOverride {
    /// Parses `text`. Blank text pins nothing.
    ///
    /// # Errors
    ///
    /// On a pair that is not `name=value`, an unknown knob, a knob named
    /// twice, or a value that is malformed, or neither listed nor within
    /// [`Knob::unlisted_range`]. The error names the legal knobs or values.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut pins = [None; KNOB_COUNT];
        if text.trim().is_empty() {
            return Ok(Self { pins });
        }
        for pair in text.split(',') {
            let pair = pair.trim();
            let (name, value) = pair
                .split_once('=')
                .ok_or_else(|| format!("`{pair}` is not a `name=value` pair"))?;
            let name = name.trim();
            let knob = Knob::ALL
                .into_iter()
                .find(|knob| knob.name() == name)
                .ok_or_else(|| {
                    let names: Vec<_> = Knob::ALL.iter().map(|knob| knob.name()).collect();
                    format!("`{name}` is not a knob; the knobs are {}", names.join(", "))
                })?;
            let slot = &mut pins[knob as usize];
            if slot.is_some() {
                return Err(format!("{knob} is pinned twice"));
            }
            *slot = Some(knob.parse_pick(value.trim())?);
        }
        Ok(Self { pins })
    }

    /// Whether the override pins no knob.
    pub fn is_empty(&self) -> bool {
        self.pins.iter().all(Option::is_none)
    }

    /// `plan` with every pinned knob at its pinned value.
    pub fn apply(&self, plan: KnobPlan) -> KnobPlan {
        Knob::ALL
            .into_iter()
            .fold(plan, |plan, knob| match self.pins[knob as usize] {
                Some(pick) => plan.with(knob, pick),
                None => plan,
            })
    }

    /// The override [`KNOB_OVERRIDE_ENV`] holds, read once per process and
    /// printed on standard error when it pins a knob: `None` when the variable
    /// is unset or pins nothing, so a run pays one cached check.
    ///
    /// # Panics
    ///
    /// Panics, naming the variable, when it holds text that is not unicode or
    /// that [`Self::parse`] rejects.
    pub fn from_env() -> Option<&'static Self> {
        static OVERRIDE: OnceLock<Option<KnobOverride>> = OnceLock::new();
        OVERRIDE
            .get_or_init(|| {
                let text = match std::env::var(KNOB_OVERRIDE_ENV) {
                    Ok(text) => text,
                    Err(std::env::VarError::NotPresent) => return None,
                    Err(std::env::VarError::NotUnicode(text)) => {
                        panic!("{KNOB_OVERRIDE_ENV}={text:?} is not unicode")
                    }
                };
                let pins = Self::parse(&text)
                    .unwrap_or_else(|error| panic!("{KNOB_OVERRIDE_ENV}={text:?}: {error}"));
                if pins.is_empty() {
                    return None;
                }
                eprintln!("{KNOB_OVERRIDE_ENV}: pins {pins}");
                Some(pins)
            })
            .as_ref()
    }
}

/// Fails a run of `target`, a target that applies no knob plan, when
/// [`KNOB_OVERRIDE_ENV`] is set, to any text: the run would ignore the knobs
/// the variable pins, so a replay under it would not test what it claims.
/// Read once per process; unset, it does nothing.
///
/// # Panics
///
/// Panics, naming the variable and `target`, when the variable is set.
pub fn reject_override(target: &str) {
    static SET: OnceLock<bool> = OnceLock::new();
    let set = *SET.get_or_init(|| std::env::var_os(KNOB_OVERRIDE_ENV).is_some());
    assert!(
        !set,
        "{KNOB_OVERRIDE_ENV} is set, but target `{target}` does not apply knob overrides"
    );
}

/// The pinned knobs as `name=value` pairs in registry order, the text
/// [`KnobOverride::parse`] reads.
impl fmt::Display for KnobOverride {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for knob in Knob::ALL {
            if let Some(pick) = self.pins[knob as usize] {
                if !first {
                    f.write_str(",")?;
                }
                first = false;
                write!(f, "{knob}={}", knob.value(pick))?;
            }
        }
        Ok(())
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

/// The lane bit of [`KnobsExt`] byte 0: set, the input draws every fault
/// extension at a mode that keeps its liveness check
/// ([`KnobsExt::liveness_lane`]).
pub const LIVENESS_LANE: u8 = 0x40;

/// The engine knobs of a run (4 bytes), kept raw:
///
/// ```text
/// Byte 0:     [ mode (4b: 0..3) | count (2b: 4..5) | lane (1b: 6) | slack (1b: 7) ]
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
/// bytes are mild. The plan it gives a run is the one the bytes select with
/// the replay override pinned ([`KnobPlan::with_env_override`]), drawn as a
/// liveness-safe plan in the liveness lane.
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

    /// Whether the input draws from the liveness lane: the lane bit
    /// ([`LIVENESS_LANE`]) is set. The framed decoder then draws every fault
    /// extension at a mode that keeps the run's liveness check
    /// ([`crate::framing::FramedInput::into_fuzz_input`]).
    pub const fn liveness_lane(&self) -> bool {
        self.raw[0] & LIVENESS_LANE != 0
    }

    /// The plan the bytes select, outside the liveness lane.
    pub fn resolve(&self) -> KnobPlan {
        self.resolve_as(self.mode())
    }

    /// The plan the bytes select in the liveness lane: an aggressive plan
    /// draws as a liveness-safe one from the same slots.
    pub fn resolve_in_lane(&self) -> KnobPlan {
        match self.mode() {
            KnobMode::Aggressive => self.resolve_as(KnobMode::LivenessSafe),
            mode => self.resolve_as(mode),
        }
    }

    /// The plan of the count and the slots under `mode`.
    fn resolve_as(&self, mode: KnobMode) -> KnobPlan {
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
        draft.liveness_lane = self.liveness_lane();
        let plan = if draft.liveness_lane {
            self.resolve_in_lane()
        } else {
            self.resolve()
        };
        draft.knobs = plan.with_env_override();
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

    /// The liveness lane draws an aggressive plan as the liveness-safe plan of
    /// the same count and slots, keeps every other mode, and is read from
    /// bit 6 of byte 0 only.
    #[test]
    fn the_liveness_lane_draws_aggressive_plans_as_liveness_safe() {
        let slots = [(3, 9), (7, 2), (12, 15)];
        for count in 0..4 {
            for mode in 0..16 {
                let drawn = raw(mode, count, slots);
                let mut lane = drawn;
                lane.raw[0] |= LIVENESS_LANE;
                assert!(!drawn.liveness_lane() && lane.liveness_lane());
                assert_eq!(lane.mode(), drawn.mode());
                assert_eq!(lane.resolve(), drawn.resolve());
                let expected = match drawn.mode() {
                    KnobMode::Aggressive => raw(10, count, slots).resolve(),
                    _ => drawn.resolve(),
                };
                assert_eq!(lane.resolve_in_lane(), expected, "{mode} {count}");
                assert!(lane.resolve_in_lane().is_liveness_safe());
            }
        }
        assert!(
            !KnobsExt {
                raw: [0x80, 0, 0, 0]
            }
            .liveness_lane()
        );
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

    /// The knob pairs of a plan's knob vector and the pairs the engines
    /// derive after them.
    fn vector_pairs(plan: &KnobPlan) -> (String, Vec<String>) {
        let text = plan.to_string();
        let (class, rest) = text
            .strip_prefix("knobs=")
            .and_then(|rest| rest.split_once('['))
            .expect("a class");
        let pairs = rest.strip_suffix(']').expect("a closed vector");
        (
            class.to_owned(),
            pairs.split(',').map(str::to_owned).collect(),
        )
    }

    #[test]
    fn the_knob_vector_names_the_class_and_every_resolved_value() {
        assert_eq!(
            KnobPlan::DEFAULT.to_string(),
            "knobs=default[leader_timeout=1000ms,certification_gap=1000ms,\
             timeout_retry=10000ms,skip_margin=1000ms,fetch_timeout=1000ms,\
             fetch_retry_delay=100ms,view_retention=10,skip_policy=enabled,\
             skip_budget=participants,track_historical_votes=false,\
             certification_timeout=2000ms,skip_timeout=11000ms,window_scale_pct=100]"
        );
        let safe = KnobPlan::DEFAULT
            .with(Knob::LeaderTimeout, Pick::Safe(0))
            .with(Knob::SkipPolicy, Pick::Safe(0));
        let text = safe.to_string();
        assert!(
            text.starts_with("knobs=liveness_safe[leader_timeout=500ms,"),
            "{text}"
        );
        assert!(
            text.ends_with(
                ",certification_timeout=1500ms,skip_timeout=disabled,window_scale_pct=150]"
            ),
            "{text}"
        );
        let classes = [
            (Pick::Aggressive(0), "aggressive"),
            (Pick::Unlisted(250), "unlisted"),
            (Pick::Planted(250), "planted"),
        ];
        for (pick, class) in classes {
            let plan = KnobPlan::DEFAULT.with(Knob::LeaderTimeout, pick);
            assert_eq!(vector_pairs(&plan).0, class, "{plan}");
        }
        let both = KnobPlan::DEFAULT
            .with(Knob::LeaderTimeout, Pick::Unlisted(250))
            .with(Knob::CertificationGap, Pick::Aggressive(0));
        assert_eq!(vector_pairs(&both).0, "aggressive");
    }

    /// The knob vector of every plan the extension draws holds no space,
    /// names each knob once, and its knob pairs pin the plan's values again.
    #[test]
    fn every_knob_vector_pins_its_plan_again() {
        for (ext, plan) in every_plan().into_iter().step_by(7) {
            assert!(!plan.to_string().contains(' '), "{plan}");
            let (class, pairs) = vector_pairs(&plan);
            assert_eq!(class, plan.class(), "{plan}");
            assert_eq!(pairs.len(), KNOB_COUNT + 3, "{plan}");
            let pinned = KnobOverride::parse(&pairs[..KNOB_COUNT].join(","))
                .expect("the knob pairs of a vector")
                .apply(KnobPlan::DEFAULT);
            assert_eq!(pinned, plan, "{ext:?}");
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

    /// The text of the pair `knob=value`.
    fn pair(knob: Knob, pick: Pick) -> String {
        format!("{knob}={}", knob.value(pick))
    }

    /// Every listed pick of every knob.
    fn every_listed() -> Vec<(Knob, Pick)> {
        Knob::ALL
            .into_iter()
            .flat_map(|knob| knob.listed().map(move |pick| (knob, pick)))
            .collect()
    }

    /// The text of every listed value parses back to its pick, so a value of
    /// the registry keeps its class under an override.
    #[test]
    fn every_listed_value_parses_to_its_pick() {
        for (knob, pick) in every_listed() {
            let pins = KnobOverride::parse(&pair(knob, pick)).expect("a listed value");
            assert_eq!(pins.apply(KnobPlan::DEFAULT).pick(knob), pick, "{knob}");
            assert_eq!(pins.to_string(), pair(knob, pick));
        }
    }

    #[test]
    fn an_override_pins_its_knobs_and_keeps_the_others() {
        let drawn = KnobPlan::DEFAULT
            .with(Knob::LeaderTimeout, Pick::Safe(0))
            .with(Knob::ViewRetention, Pick::Safe(1));
        let pins = KnobOverride::parse(
            " leader_timeout = 250ms , fetch_timeout=20ms,skip_policy=disabled",
        )
        .expect("a valid override");
        let plan = pins.apply(drawn);
        assert_eq!(plan.leader_timeout(), Duration::from_millis(250));
        assert_eq!(plan.pick(Knob::LeaderTimeout), Pick::Unlisted(250));
        assert_eq!(plan.pick(Knob::FetchTimeout), Pick::Aggressive(0));
        assert_eq!(plan.pick(Knob::SkipPolicy), Pick::Safe(0));
        assert_eq!(plan.pick(Knob::ViewRetention), Pick::Safe(1));
        assert_eq!(plan.changed().count(), 4);
        assert_eq!(
            pins.to_string(),
            "leader_timeout=250ms,fetch_timeout=20ms,skip_policy=disabled"
        );
        assert!(KnobOverride::parse("").expect("blank").is_empty());
        assert!(KnobOverride::parse(" ").expect("blank").is_empty());
        assert_eq!(KnobOverride::default().apply(drawn), drawn);
    }

    /// An override's class follows its values: an aggressive or an unlisted
    /// value makes the plan safety-only, and only a listed default or
    /// liveness-safe value keeps or restores its liveness checks, so no value
    /// between two listed ones claims more than its neighbours.
    #[test]
    fn an_override_keeps_the_class_consistent() {
        let pinned = |text: &str, plan| {
            KnobOverride::parse(text)
                .expect("a valid override")
                .apply(plan)
        };
        let aggressive = pinned("certification_gap=1ms", KnobPlan::DEFAULT);
        assert!(!aggressive.is_liveness_safe());
        assert_eq!(aggressive.liveness_scale_pct(), 100);
        let safe = pinned("certification_gap=2000ms", aggressive);
        assert!(safe.is_liveness_safe());
        assert_eq!(safe.liveness_scale_pct(), 150);
        assert!(pinned("certification_gap=1000ms", aggressive).is_default());
        for (text, liveness_safe) in [
            ("leader_timeout=19ms", false),
            ("leader_timeout=20ms", false),
            ("leader_timeout=21ms", false),
            ("leader_timeout=499ms", false),
            ("leader_timeout=500ms", true),
            ("leader_timeout=501ms", false),
            ("timeout_retry=9ms", false),
            ("timeout_retry=10ms", false),
            ("timeout_retry=11ms", false),
            ("fetch_timeout=19ms", false),
            ("fetch_timeout=20ms", false),
            ("fetch_timeout=21ms", false),
            ("certification_gap=1500ms", false),
            ("view_retention=3", false),
        ] {
            let plan = pinned(text, KnobPlan::DEFAULT);
            assert_eq!(plan.is_liveness_safe(), liveness_safe, "{text}");
            if !liveness_safe {
                assert_eq!(plan.liveness_scale_pct(), 100, "{text}");
            }
        }
    }

    #[test]
    fn an_override_rejects_bad_text_with_the_legal_choices() {
        let error = |text: &str| KnobOverride::parse(text).expect_err(text);
        assert!(error("leadr_timeout=500ms").starts_with(
            "`leadr_timeout` is not a knob; the knobs are leader_timeout, certification_gap,"
        ));
        assert_eq!(
            error("leader_timeout"),
            "`leader_timeout` is not a `name=value` pair"
        );
        assert_eq!(
            error("leader_timeout=500ms,"),
            "`` is not a `name=value` pair"
        );
        assert_eq!(
            error("leader_timeout=500ms,leader_timeout=2000ms"),
            "leader_timeout is pinned twice"
        );
        for (text, form) in [
            ("leader_timeout=2s", "milliseconds"),
            ("leader_timeout=ms", "milliseconds"),
            ("leader_timeout=-5ms", "milliseconds"),
            ("view_retention=4ms", "a whole number"),
            ("skip_policy=off", "`enabled` or `disabled`"),
            ("skip_budget=many", "`participants`"),
            ("track_historical_votes=1", "`true` or `false`"),
        ] {
            assert!(
                error(text).starts_with(&format!("{text}: a value is {form}")),
                "{text}: {}",
                error(text)
            );
        }
        assert_eq!(
            error("leader_timeout=0ms"),
            "leader_timeout=0ms: the values are 1000ms (default), 500ms (liveness-safe), \
             2000ms (liveness-safe), 20ms (aggressive), 5000ms (aggressive), or an unlisted \
             value from 1ms to 5000ms, which checks safety only"
        );
        assert_eq!(
            error("skip_budget=3"),
            "skip_budget=3: the values are participants (default), 1 (liveness-safe), \
             2 (liveness-safe)"
        );
        for text in [
            "leader_timeout=5001ms",
            "fetch_retry_delay=2001ms",
            "view_retention=0",
            "view_retention=21",
            "skip_budget=0",
            "skip_budget=3",
        ] {
            assert!(
                error(text).starts_with(&format!("{text}: the values are ")),
                "{text}"
            );
        }
    }

    /// The unlisted range runs from the engine's lower limit to the largest
    /// listed value, and the switches and the skip budget, whose ranges hold
    /// only listed values, have none.
    #[test]
    fn the_unlisted_ranges_end_at_the_largest_listed_value() {
        assert_eq!(
            Knob::ALL.map(Knob::unlisted_range),
            [
                Some(1..=5_000),
                Some(1..=5_000),
                Some(1..=30_000),
                Some(1..=10_000),
                Some(1..=5_000),
                Some(0..=2_000),
                Some(1..=20),
                None,
                None,
                None,
            ]
        );
    }

    /// The smallest and the largest value of `knob` within its unlisted range
    /// and at most `cap` that no registry row lists.
    fn unlisted_ends(knob: Knob, cap: u64) -> Option<[u64; 2]> {
        let range = knob.unlisted_range()?;
        let listed: Vec<u64> = knob
            .listed()
            .filter_map(|pick| knob.value(pick).raw())
            .collect();
        let mut unlisted =
            (*range.start()..=cap.min(*range.end())).filter(|raw| !listed.contains(raw));
        let smallest = unlisted.next()?;
        Some([smallest, unlisted.next_back().unwrap_or(smallest)])
    }

    /// The knobs with unlisted values, each with the ends of its unlisted
    /// values and of its planted ones.
    fn unlisted_knobs() -> Vec<(Knob, [u64; 2], [u64; 2])> {
        Knob::ALL
            .into_iter()
            .filter_map(|knob| {
                let unlisted = unlisted_ends(knob, u64::MAX)?;
                let planted = unlisted_ends(knob, knob.largest_safe()?)?;
                Some((knob, unlisted, planted))
            })
            .collect()
    }

    /// Whether `plan` meets the engine's timeout rules and the stall timeout
    /// bound.
    fn keeps_the_engine_rules(plan: &KnobPlan) -> bool {
        let skip = match plan.skip() {
            SkipPolicy::Enabled { timeout, .. } => {
                timeout > plan.certification_timeout() && timeout > plan.timeout_retry()
            }
            SkipPolicy::Disabled => true,
        };
        let _ = crate::EngineSettings::from_knobs(plan);
        plan.leader_timeout() > Duration::ZERO
            && plan.certification_timeout() > plan.leader_timeout()
            && plan.certification_timeout() < Duration::from_secs(12)
            && plan.timeout_retry() > Duration::ZERO
            && plan.fetch_timeout() > Duration::ZERO
            && plan.view_retention() > 0
            && skip
    }

    /// Every drawn plan with each knob that has unlisted values pinned alone,
    /// and with all of them pinned at once, to the smallest and to the largest
    /// of its unlisted values and of its planted ones, holds the pinned picks
    /// and keeps the engine's rules. An unlisted plan checks safety only; a
    /// planted plan keeps its checks with a window scale within the
    /// registry's.
    #[test]
    fn unlisted_and_planted_values_keep_the_engine_rules() {
        let knobs = unlisted_knobs();
        assert_eq!(
            knobs.iter().map(|(knob, ..)| *knob).collect::<Vec<_>>(),
            &Knob::ALL[..AGGRESSIVE_KNOBS]
        );
        for (ext, drawn) in every_plan().into_iter().step_by(97) {
            for end in 0..2 {
                for planted in [false, true] {
                    let pick = |(_, unlisted, plants): &(Knob, [u64; 2], [u64; 2])| {
                        if planted {
                            Pick::Planted(plants[end])
                        } else {
                            Pick::Unlisted(unlisted[end])
                        }
                    };
                    let alone = knobs.iter().map(|entry| vec![entry]);
                    for pinned in alone.chain([knobs.iter().collect()]) {
                        let plan = pinned
                            .iter()
                            .fold(drawn, |plan, entry| plan.with(entry.0, pick(entry)));
                        for entry in &pinned {
                            assert_eq!(plan.pick(entry.0), pick(entry), "{plan}");
                        }
                        assert!(keeps_the_engine_rules(&plan), "{ext:?} {plan}");
                        let aggressive = Knob::ALL
                            .into_iter()
                            .any(|knob| matches!(plan.pick(knob), Pick::Aggressive(_)));
                        assert_eq!(plan.is_liveness_safe(), planted && !aggressive, "{plan}");
                        let class = match (aggressive, planted) {
                            (true, _) => "aggressive",
                            (false, false) => "unlisted",
                            (false, true) => "planted",
                        };
                        assert_eq!(plan.class(), class, "{plan}");
                        let scale = plan.liveness_scale_pct();
                        assert!((100..=250).contains(&scale), "{plan}");
                    }
                }
            }
        }
    }

    #[test]
    #[should_panic(expected = "track_historical_votes has no unlisted value")]
    fn an_unlisted_switch_panics() {
        let _ = KnobPlan::DEFAULT.with(Knob::TrackHistoricalVotes, Pick::Unlisted(1));
    }

    /// The skip budget lists every value of its range, so none is unlisted,
    /// and zero does not stand for the number of participants.
    #[test]
    #[should_panic(expected = "skip_budget has no unlisted value")]
    fn an_unlisted_skip_budget_panics() {
        let _ = KnobPlan::DEFAULT.with(Knob::SkipBudget, Pick::Unlisted(0));
    }

    #[test]
    #[should_panic(expected = "leader_timeout=500ms is a listed value")]
    fn an_unlisted_pick_of_a_listed_value_panics() {
        let _ = KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Unlisted(500));
    }

    #[test]
    #[should_panic(expected = "view_retention=21 is outside the unlisted range")]
    fn an_unlisted_pick_outside_its_range_panics() {
        let _ = KnobPlan::DEFAULT.with(Knob::ViewRetention, Pick::Unlisted(21));
    }

    #[test]
    #[should_panic(expected = "leader_timeout=3000ms is above the largest liveness-safe value")]
    fn a_planted_pick_above_the_largest_safe_value_panics() {
        let _ = KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Planted(3_000));
    }

    /// A planted value keeps the liveness checks, and an override never
    /// builds one: the same text pins an unlisted value.
    #[test]
    fn only_a_planted_pick_claims_an_unlisted_value_as_safe() {
        let planted = KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Planted(30));
        assert!(planted.is_liveness_safe());
        let (_, pairs) = vector_pairs(&planted);
        let pinned = KnobOverride::parse(&pairs[..KNOB_COUNT].join(","))
            .expect("the knob pairs of a vector")
            .apply(KnobPlan::DEFAULT);
        assert_eq!(pinned.pick(Knob::LeaderTimeout), Pick::Unlisted(30));
        assert!(!pinned.is_liveness_safe());
    }
}
