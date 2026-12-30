//! Engine timer knobs and per-node settings of the cluster targets.
//!
//! Every cluster run draws one [`ClusterSettings`] from its tape: an
//! [`EngineKnobs`] plan every correct node starts from, and a [`HeteroPlan`]
//! that gives some correct nodes local settings of their own. Neither changes
//! the input's wire prefix: each reads the tape through a tagged stream of its
//! own ([`GLUE_KNOBS_TAG`], [`GLUE_HETERO_TAG`]), and an empty tape draws
//! [`ClusterSettings::DEFAULT`].
//!
//! The registry gives each of eleven settings a default, liveness-safe values
//! and, for the nine timer and retention settings, aggressive values. The
//! defaults are the stack's constants. The two timeouts that are sums keep
//! the engine's timeout rules for every value:
//!
//! - certification timeout = leader timeout + certification gap;
//! - skip timeout = max(certification timeout, timeout retry) + skip margin.
//!
//! A run with an aggressive value anywhere checks safety only
//! ([`ClusterSettings::is_liveness_safe`]). A liveness-safe run keeps its
//! liveness checks in windows stretched by its slowest node
//! ([`ClusterSettings::window_scale`]). The term length is never a knob: every
//! node runs the input's.
//!
//! A failure prints every node's resolved settings ([`resolved_summary`]),
//! and [`KNOB_OVERRIDE_ENV`] replaces drawn settings when a failure is
//! replayed, so triage can ask whether it needs one value.

use super::{
    NUM_IDENTITIES,
    stack::{
        CERTIFICATION_TIMEOUT, FETCH_TIMEOUT, HANDOFF_DECISIONS, LEADER_TIMEOUT,
        LOOKAHEAD_OVERHANG, PipelineConfig, RESOLVER_RETRY, RESOLVER_TIMEOUT, SKIP_TIMEOUT,
        TERM_STALL_TIMEOUT, TIMEOUT_RETRY, VIEW_RETENTION,
    },
};
use commonware_consensus::{
    Handoff,
    simplex::{
        SkipBudget,
        config::{ForwardPolicy, SkipPolicy},
    },
    types::{TermLength, ViewDelta},
};
#[cfg(test)]
use commonware_glue::stateful::db::SyncEngineConfig;
use commonware_utils::FuzzRng;
use rand::RngExt as _;
#[cfg(test)]
use std::num::NonZeroUsize;
use std::{
    fmt::{self, Write as _},
    num::NonZeroU64,
    sync::OnceLock,
    time::Duration,
};

/// Mixed into every byte of the stream the cluster knob plan is drawn from.
pub(super) const GLUE_KNOBS_TAG: u8 = 0x5e;

/// Mixed into every byte of the stream the per-node plan is drawn from.
pub(super) const GLUE_HETERO_TAG: u8 = 0x5f;

/// The number of knobs.
const KNOB_COUNT: usize = 11;

/// The knobs with aggressive values: the first ones of [`GlueKnob::ALL`].
const AGGRESSIVE_KNOBS: usize = 9;

/// The most knobs a cluster plan changes.
const MAX_CHANGED: usize = 3;

/// The largest factor, in percent, by which settings stretch a window: the
/// factor of the slowest liveness-safe node, a 1 s resolver timeout with a
/// 250 ms resolver retry (1250 ms against 600 ms, rounded up).
pub(super) const MAX_SCALE_PCT: u32 = 209;

/// The factor, in percent, of a node whose skips are disabled: every view of
/// a silent leader then waits out its timers.
const SKIP_DISABLED_SCALE_PCT: u32 = 150;

/// The certification timeouts a node's term stall timeout covers at least
/// ([`EngineKnobs::term_stall_timeout`]).
const TERM_STALL_CERTIFICATIONS: u32 = 3;

/// One engine setting of the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum GlueKnob {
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
    /// How long a Simplex engine waits for a peer to answer a fetch.
    FetchTimeout,
    /// How long a Simplex engine waits before it retries an unresolved fetch.
    FetchRetryDelay,
    /// How long the marshal backfill and database resolvers wait for a peer
    /// to answer a fetch.
    ResolverTimeout,
    /// How long the marshal backfill and database resolvers wait before they
    /// retry an unresolved fetch.
    ResolverRetry,
    /// How many views below the finalized tip Simplex and marshal keep.
    ViewRetention,
    /// Whether and to whom an engine forwards a block on entering a view.
    ForwardPolicy,
    /// The skip policy and whether an engine keeps every recorded vote until
    /// its round is pruned.
    SkipPolicy,
}

impl GlueKnob {
    /// Every knob, in registry order. The first [`AGGRESSIVE_KNOBS`] have
    /// aggressive values.
    pub(super) const ALL: [Self; KNOB_COUNT] = [
        Self::LeaderTimeout,
        Self::CertificationGap,
        Self::TimeoutRetry,
        Self::SkipMargin,
        Self::FetchTimeout,
        Self::FetchRetryDelay,
        Self::ResolverTimeout,
        Self::ResolverRetry,
        Self::ViewRetention,
        Self::ForwardPolicy,
        Self::SkipPolicy,
    ];

    /// The name of the knob in a knob vector.
    const fn name(self) -> &'static str {
        match self {
            Self::LeaderTimeout => "leader_timeout",
            Self::CertificationGap => "certification_gap",
            Self::TimeoutRetry => "timeout_retry",
            Self::SkipMargin => "skip_margin",
            Self::FetchTimeout => "fetch_timeout",
            Self::FetchRetryDelay => "fetch_retry_delay",
            Self::ResolverTimeout => "resolver_timeout",
            Self::ResolverRetry => "resolver_retry",
            Self::ViewRetention => "view_retention",
            Self::ForwardPolicy => "forward",
            Self::SkipPolicy => "skip",
        }
    }

    /// The number of liveness-safe and of aggressive values of the knob.
    const fn counts(self) -> (u8, u8) {
        const fn of<T>(row: &Row<T>) -> (u8, u8) {
            (row.safe.len() as u8, row.aggressive.len() as u8)
        }
        match self {
            Self::LeaderTimeout => of(&LEADER),
            Self::CertificationGap => of(&CERTIFICATION_GAP),
            Self::TimeoutRetry => of(&RETRY),
            Self::SkipMargin => of(&SKIP_MARGIN),
            Self::FetchTimeout => of(&FETCH),
            Self::FetchRetryDelay => of(&FETCH_RETRY),
            Self::ResolverTimeout => of(&RESOLVER),
            Self::ResolverRetry => of(&RESOLVER_RETRY_ROW),
            Self::ViewRetention => of(&RETENTION_ROW),
            Self::ForwardPolicy => of(&FORWARD),
            Self::SkipPolicy => of(&SKIP),
        }
    }

    /// The value `pick` gives the knob.
    ///
    /// # Panics
    ///
    /// Panics if `pick` is outside the knob's row.
    const fn value(self, pick: Pick) -> KnobValue {
        match self {
            Self::LeaderTimeout => KnobValue::Time(LEADER.get(pick)),
            Self::CertificationGap => KnobValue::Time(CERTIFICATION_GAP.get(pick)),
            Self::TimeoutRetry => KnobValue::Time(RETRY.get(pick)),
            Self::SkipMargin => KnobValue::Time(SKIP_MARGIN.get(pick)),
            Self::FetchTimeout => KnobValue::Time(FETCH.get(pick)),
            Self::FetchRetryDelay => KnobValue::Time(FETCH_RETRY.get(pick)),
            Self::ResolverTimeout => KnobValue::Time(RESOLVER.get(pick)),
            Self::ResolverRetry => KnobValue::Time(RESOLVER_RETRY_ROW.get(pick)),
            Self::ViewRetention => KnobValue::Views(RETENTION_ROW.get(pick)),
            Self::ForwardPolicy => KnobValue::Forward(FORWARD.get(pick)),
            Self::SkipPolicy => KnobValue::Skip(SKIP.get(pick)),
        }
    }
}

impl fmt::Display for GlueKnob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Which value of its registry row a knob holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) enum Pick {
    /// The default.
    #[default]
    Default,
    /// The liveness-safe value at this index.
    Safe(u8),
    /// The aggressive value at this index: the run checks safety only.
    Aggressive(u8),
}

/// The forwarding policies of the registry, by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Forward {
    /// [`ForwardPolicy::Disabled`].
    Disabled,
    /// [`ForwardPolicy::SilentVoters`].
    SilentVoters,
    /// [`ForwardPolicy::SilentLeader`].
    SilentLeader,
}

impl Forward {
    /// The engine's policy.
    pub(super) const fn policy(self) -> ForwardPolicy {
        match self {
            Self::Disabled => ForwardPolicy::Disabled,
            Self::SilentVoters => ForwardPolicy::SilentVoters,
            Self::SilentLeader => ForwardPolicy::SilentLeader,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::SilentVoters => "silent_voters",
            Self::SilentLeader => "silent_leader",
        }
    }
}

/// The skip settings of the registry: skips with the participant count as
/// their budget, skips with a budget of one term, or no skips.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Skip {
    /// Skips enabled, with [`SkipBudget::Participants`].
    Participants,
    /// Skips enabled, with a budget of one term.
    One,
    /// Skips disabled.
    Disabled,
}

/// The value of the [`GlueKnob::SkipPolicy`] row: the skip settings and
/// whether historical votes are tracked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct SkipTracking {
    skip: Skip,
    track: bool,
}

/// The value of one knob. Its [`fmt::Display`] text holds no space and no
/// comma.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum KnobValue {
    /// A timer or a part of a timer.
    Time(Duration),
    /// A number of views.
    Views(u64),
    /// A forwarding policy.
    Forward(Forward),
    /// The skip settings and the vote tracking.
    Skip(SkipTracking),
}

impl fmt::Display for KnobValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Time(duration) => write!(f, "{}ms", duration.as_millis()),
            Self::Views(views) => write!(f, "{views}"),
            Self::Forward(forward) => f.write_str(forward.name()),
            Self::Skip(SkipTracking { skip, track }) => {
                let skip = match skip {
                    Skip::Participants => "participants",
                    Skip::One => "budget1",
                    Skip::Disabled => "disabled",
                };
                let track = if *track { "track" } else { "notrack" };
                write!(f, "{skip}+{track}")
            }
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

const LEADER: Row<Duration> = Row {
    default: LEADER_TIMEOUT,
    safe: &[ms(150), ms(500)],
    // Below the 20 ms a proposal needs to cross two harness links, and far
    // above the default.
    aggressive: &[ms(20), ms(1_500)],
};

const CERTIFICATION_GAP: Row<Duration> = Row {
    default: CERTIFICATION_TIMEOUT.saturating_sub(LEADER_TIMEOUT),
    safe: &[ms(150), ms(500)],
    aggressive: &[ms(1), ms(1_500)],
};

const RETRY: Row<Duration> = Row {
    default: TIMEOUT_RETRY,
    safe: &[ms(150), ms(500), ms(1_000)],
    aggressive: &[ms(10), ms(3_000)],
};

// The default certification timeout is above the default timeout retry, so
// the default margin is what the skip timeout adds to the certification
// timeout.
const SKIP_MARGIN: Row<Duration> = Row {
    default: SKIP_TIMEOUT.saturating_sub(CERTIFICATION_TIMEOUT),
    safe: &[ms(500), ms(1_000), ms(2_000)],
    aggressive: &[ms(1), ms(4_000)],
};

const FETCH: Row<Duration> = Row {
    default: FETCH_TIMEOUT,
    safe: &[ms(250), ms(1_000)],
    aggressive: &[ms(20), ms(2_000)],
};

// The stack retries a Simplex fetch after one fetch timeout.
const FETCH_RETRY: Row<Duration> = Row {
    default: FETCH_TIMEOUT,
    safe: &[ms(100), ms(250), ms(1_000)],
    aggressive: &[ms(10), ms(2_000)],
};

const RESOLVER: Row<Duration> = Row {
    default: RESOLVER_TIMEOUT,
    safe: &[ms(250), ms(1_000)],
    aggressive: &[ms(20), ms(2_000)],
};

const RESOLVER_RETRY_ROW: Row<Duration> = Row {
    default: RESOLVER_RETRY,
    safe: &[ms(50), ms(250)],
    aggressive: &[ms(5), ms(1_000)],
};

const RETENTION_ROW: Row<u64> = Row {
    default: VIEW_RETENTION.get(),
    safe: &[6, 16, 32],
    aggressive: &[1, 2, 4],
};

const FORWARD: Row<Forward> = Row {
    default: Forward::Disabled,
    safe: &[Forward::SilentVoters, Forward::SilentLeader],
    aggressive: &[],
};

const SKIP: Row<SkipTracking> = Row {
    default: SkipTracking {
        skip: Skip::Participants,
        track: false,
    },
    safe: &[
        SkipTracking {
            skip: Skip::Participants,
            track: true,
        },
        SkipTracking {
            skip: Skip::One,
            track: false,
        },
        SkipTracking {
            skip: Skip::One,
            track: true,
        },
        SkipTracking {
            skip: Skip::Disabled,
            track: false,
        },
        SkipTracking {
            skip: Skip::Disabled,
            track: true,
        },
    ],
    aggressive: &[],
};

/// The knobs of one engine: one [`Pick`] per knob of the registry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) struct EngineKnobs {
    picks: [Pick; KNOB_COUNT],
}

impl EngineKnobs {
    /// Every knob at its default: the stack's constants.
    pub(super) const DEFAULT: Self = Self {
        picks: [Pick::Default; KNOB_COUNT],
    };

    /// These knobs with `knob` at `pick`.
    ///
    /// # Panics
    ///
    /// Panics if `pick` is outside the knob's row.
    pub(super) const fn with(mut self, knob: GlueKnob, pick: Pick) -> Self {
        let _ = knob.value(pick);
        self.picks[knob as usize] = pick;
        self
    }

    /// The pick of `knob`.
    pub(super) const fn pick(&self, knob: GlueKnob) -> Pick {
        self.picks[knob as usize]
    }

    /// The knobs that do not hold their default, in registry order.
    fn changed(&self) -> impl Iterator<Item = GlueKnob> + '_ {
        GlueKnob::ALL
            .into_iter()
            .filter(|knob| self.pick(*knob) != Pick::Default)
    }

    /// Whether every knob holds its default.
    pub(super) fn is_default(&self) -> bool {
        self.changed().next().is_none()
    }

    /// Whether no knob holds an aggressive value.
    pub(super) fn is_liveness_safe(&self) -> bool {
        !self
            .picks
            .iter()
            .any(|pick| matches!(pick, Pick::Aggressive(_)))
    }

    /// The leader timeout.
    pub(super) fn leader_timeout(&self) -> Duration {
        let pick = self.pick(GlueKnob::LeaderTimeout);
        #[cfg(test)]
        if pick == Pick::Safe(0) && UNSAFE_LEADER.get() {
            return UNSAFE_LEADER_TIMEOUT;
        }
        LEADER.get(pick)
    }

    /// The certification timeout: the leader timeout plus the certification
    /// gap, so it is above the leader timeout.
    pub(super) fn certification_timeout(&self) -> Duration {
        self.leader_timeout()
            .saturating_add(CERTIFICATION_GAP.get(self.pick(GlueKnob::CertificationGap)))
    }

    /// The timeout retry.
    pub(super) const fn timeout_retry(&self) -> Duration {
        RETRY.get(self.pick(GlueKnob::TimeoutRetry))
    }

    /// The skip timeout the engine would run with skips enabled: the larger
    /// of the certification timeout and the timeout retry plus the skip
    /// margin, so it is above both.
    fn skip_timeout(&self) -> Duration {
        self.certification_timeout()
            .max(self.timeout_retry())
            .saturating_add(SKIP_MARGIN.get(self.pick(GlueKnob::SkipMargin)))
    }

    /// The skip policy.
    pub(super) fn skip(&self) -> SkipPolicy {
        let budget = match SKIP.get(self.pick(GlueKnob::SkipPolicy)).skip {
            Skip::Disabled => return SkipPolicy::Disabled,
            Skip::Participants => SkipBudget::Participants,
            Skip::One => SkipBudget::Fixed(NonZeroU64::MIN),
        };
        SkipPolicy::Enabled {
            timeout: self.skip_timeout(),
            budget,
        }
    }

    /// Whether the engine keeps every recorded vote until its round is
    /// pruned.
    pub(super) const fn track_historical_votes(&self) -> bool {
        SKIP.get(self.pick(GlueKnob::SkipPolicy)).track
    }

    /// The Simplex fetch timeout.
    pub(super) const fn fetch_timeout(&self) -> Duration {
        FETCH.get(self.pick(GlueKnob::FetchTimeout))
    }

    /// The Simplex fetch retry delay.
    pub(super) const fn fetch_retry_delay(&self) -> Duration {
        FETCH_RETRY.get(self.pick(GlueKnob::FetchRetryDelay))
    }

    /// The fetch timeout of the marshal backfill and database resolvers.
    pub(super) const fn resolver_timeout(&self) -> Duration {
        RESOLVER.get(self.pick(GlueKnob::ResolverTimeout))
    }

    /// The fetch retry delay of the marshal backfill and database resolvers.
    pub(super) const fn resolver_retry(&self) -> Duration {
        RESOLVER_RETRY_ROW.get(self.pick(GlueKnob::ResolverRetry))
    }

    /// The view retention of Simplex and marshal.
    pub(super) const fn view_retention(&self) -> ViewDelta {
        ViewDelta::new(RETENTION_ROW.get(self.pick(GlueKnob::ViewRetention)))
    }

    /// The forwarding policy.
    pub(super) const fn forward(&self) -> Forward {
        FORWARD.get(self.pick(GlueKnob::ForwardPolicy))
    }

    /// How long a stable leader may stall before its term is abandoned: the
    /// stack's [`TERM_STALL_TIMEOUT`], or three certification timeouts when
    /// they are longer, so a view that certifies late is never abandoned
    /// before it can finalize. No liveness-safe value raises it.
    pub(super) fn term_stall_timeout(&self) -> Duration {
        TERM_STALL_TIMEOUT.max(
            self.certification_timeout()
                .saturating_mul(TERM_STALL_CERTIFICATIONS),
        )
    }

    /// One recovery cycle, the cycle of the rotating I16 base: the leader,
    /// certification and skip timeouts, and one Simplex and one resolver
    /// fetch. The timeout retry enters it through the skip timeout.
    fn recovery_cycle(&self) -> Duration {
        self.leader_timeout()
            .saturating_add(self.certification_timeout())
            .saturating_add(self.skip_timeout())
            .saturating_add(self.fetch_timeout())
            .saturating_add(self.resolver_timeout())
    }

    /// The time one height takes: a leader and a certification timeout.
    fn per_height(&self) -> Duration {
        self.leader_timeout()
            .saturating_add(self.certification_timeout())
    }

    /// One resolver fetch and its retry.
    fn resolver_round(&self) -> Duration {
        self.resolver_timeout()
            .saturating_add(self.resolver_retry())
    }

    /// One Simplex fetch and its retry.
    fn fetch_round(&self) -> Duration {
        self.fetch_timeout()
            .saturating_add(self.fetch_retry_delay())
    }

    /// The factor, in percent, by which these knobs stretch a window: the
    /// largest ratio of a recovery cycle, the time of one height, a resolver
    /// round and a fetch round to theirs under the defaults, rounded up, 150
    /// when skips are disabled, at least 100 and at most [`MAX_SCALE_PCT`].
    /// The Twins round budget at a term length of one, the rollback term
    /// tail, the state-sync allowance for resolver timeouts, the committee
    /// target's allowance per Byzantine-led term and the epoch-transition
    /// allowance, the last two of which count the timeout retry, are not
    /// among these ratios, and can grow faster than the factor under some
    /// liveness-safe knobs.
    fn scale_pct(&self) -> u32 {
        let default = Self::DEFAULT;
        let ratio = |value: Duration, default: Duration| {
            let pct = (value.as_millis() * 100).div_ceil(default.as_millis());
            u32::try_from(pct).unwrap_or(u32::MAX)
        };
        let skip = if matches!(self.skip(), SkipPolicy::Disabled) {
            SKIP_DISABLED_SCALE_PCT
        } else {
            100
        };
        [
            ratio(self.recovery_cycle(), default.recovery_cycle()),
            ratio(self.per_height(), default.per_height()),
            ratio(self.resolver_round(), default.resolver_round()),
            ratio(self.fetch_round(), default.fetch_round()),
            skip,
        ]
        .into_iter()
        .fold(100, u32::max)
        .min(MAX_SCALE_PCT)
    }

    /// These knobs with the vote tracking of their skip policy set to
    /// `track`, the skip setting unchanged.
    fn with_tracking(self, track: bool) -> Self {
        let skip = SKIP.get(self.pick(GlueKnob::SkipPolicy)).skip;
        let target = SkipTracking { skip, track };
        let pick = if SKIP.default == target {
            Pick::Default
        } else {
            let index = SKIP
                .safe
                .iter()
                .position(|value| *value == target)
                .expect("every skip setting has both trackings");
            Pick::Safe(index as u8)
        };
        self.with(GlueKnob::SkipPolicy, pick)
    }

    /// The knob vector: `knobs=default`, or the class of the plan and every
    /// knob that does not hold its default, as
    /// `knobs=liveness_safe[leader_timeout=500ms]`. It holds no space.
    fn write_vector(&self, f: &mut fmt::Formatter<'_>, name: &str) -> fmt::Result {
        if self.is_default() {
            return write!(f, "{name}=default");
        }
        let class = if self.is_liveness_safe() {
            "liveness_safe"
        } else {
            "aggressive"
        };
        write!(f, "{name}={class}[")?;
        for (index, knob) in self.changed().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }
            write!(f, "{knob}={}", knob.value(self.pick(knob)))?;
        }
        f.write_str("]")
    }

    /// Draws a plan from `stream`: every knob at its default in half the
    /// plans, one to three knobs at liveness-safe values in three of eight,
    /// and in one of eight one to three knobs whose first holds an aggressive
    /// value and whose others hold a liveness-safe or an aggressive one.
    fn draw(stream: &mut FuzzRng) -> Self {
        let mode = stream.random_range(0..8u8);
        let mut plan = Self::DEFAULT;
        if mode < 4 {
            return plan;
        }
        let aggressive = mode == 7;
        let count = stream.random_range(1..=MAX_CHANGED);
        let mut free: Vec<GlueKnob> = GlueKnob::ALL.to_vec();
        for slot in 0..count {
            let anchored = aggressive && slot == 0;
            let among = if anchored {
                AGGRESSIVE_KNOBS
            } else {
                free.len()
            };
            let knob = free.remove(stream.random_range(0..among));
            let (safe, risky) = knob.counts();
            let pick = if anchored {
                Pick::Aggressive(stream.random_range(0..risky))
            } else if aggressive {
                let index = stream.random_range(0..safe + risky);
                if index < safe {
                    Pick::Safe(index)
                } else {
                    Pick::Aggressive(index - safe)
                }
            } else {
                Pick::Safe(stream.random_range(0..safe))
            };
            plan = plan.with(knob, pick);
        }
        plan
    }
}

/// The knob vector of one engine (`knobs=...`).
impl fmt::Display for EngineKnobs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_vector(f, "knobs")
    }
}

/// The axis that varies the optimistic lookahead.
pub(super) const LOOKAHEAD: u8 = 1 << 0;
/// The axis that varies one or two timer, fetch, resolver or skip knobs.
pub(super) const TIMERS: u8 = 1 << 1;
/// The axis that varies the view retention and the vote tracking.
pub(super) const RETENTION: u8 = 1 << 2;
/// The axis that varies the forwarding policy.
pub(super) const FORWARDING: u8 = 1 << 3;
/// The axis that varies the handoff decision.
pub(super) const HANDOFF: u8 = 1 << 4;

/// Every axis.
const ALL_AXES: u8 = LOOKAHEAD | TIMERS | RETENTION | FORWARDING | HANDOFF;

/// The knobs [`TIMERS`] varies, in registry order. The first eight have
/// aggressive values.
const TIMER_KNOBS: [GlueKnob; 9] = [
    GlueKnob::LeaderTimeout,
    GlueKnob::CertificationGap,
    GlueKnob::TimeoutRetry,
    GlueKnob::SkipMargin,
    GlueKnob::FetchTimeout,
    GlueKnob::FetchRetryDelay,
    GlueKnob::ResolverTimeout,
    GlueKnob::ResolverRetry,
    GlueKnob::SkipPolicy,
];

/// The timer knobs with aggressive values: the first ones of [`TIMER_KNOBS`].
const AGGRESSIVE_TIMERS: usize = 8;

/// The forwarding policies, in registry order.
const FORWARDS: [Forward; 3] = [
    Forward::Disabled,
    Forward::SilentVoters,
    Forward::SilentLeader,
];

/// The local settings of one correct node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct NodeSettings {
    /// Its timers, fetch, resolver, skip, retention and forwarding settings.
    pub(super) knobs: EngineKnobs,
    /// The lookahead its elector is built with.
    pub(super) optimistic_views: ViewDelta,
    /// The decision its application returns for a term-start proposal whose
    /// parent is not yet certified.
    pub(super) handoff: Handoff<()>,
}

#[cfg(test)]
impl NodeSettings {
    /// The settings of a node that keeps the run's pipeline configuration
    /// `base` and every knob at its default.
    pub(super) const fn baseline(base: PipelineConfig) -> Self {
        Self {
            knobs: EngineKnobs::DEFAULT,
            optimistic_views: base.optimistic_views,
            handoff: base.handoff,
        }
    }
}

/// The mode of a [`HeteroPlan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum HeteroMode {
    /// Every node keeps the run's settings.
    Homogeneous,
    /// The picked nodes take liveness-safe values.
    LivenessSafe,
    /// At least one picked node takes an aggressive value.
    Aggressive,
}

/// Which correct nodes a plan changes. Node indices are rotated by the plan's
/// salt first, except under [`Pattern::LeaderSkew`], which names nodes 1
/// and 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Pattern {
    /// One node.
    Outlier,
    /// Half the nodes, all with the same values.
    SplitHalf,
    /// Every node, each one place along taking the value one place after the
    /// one before.
    AllDistinct,
    /// Nodes 1 and 2, the round-robin leaders of the first two terms of
    /// epoch 0, the second taking the next value of each choice.
    LeaderSkew,
}

impl Pattern {
    /// Every pattern.
    pub(super) const ALL: [Self; 4] = [
        Self::Outlier,
        Self::SplitHalf,
        Self::AllDistinct,
        Self::LeaderSkew,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Outlier => "outlier",
            Self::SplitHalf => "split",
            Self::AllDistinct => "distinct",
            Self::LeaderSkew => "skew",
        }
    }
}

/// The number of salts a per-node plan takes.
const SALTS: u8 = 64;

/// The local settings a run's correct nodes take: which axes vary, how, and
/// on which nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct HeteroPlan {
    mode: HeteroMode,
    axes: u8,
    pattern: Pattern,
    salt: u8,
}

impl HeteroPlan {
    /// The plan that keeps every node at the run's settings.
    pub(super) const DEFAULT: Self = Self {
        mode: HeteroMode::Homogeneous,
        axes: 0,
        pattern: Pattern::Outlier,
        salt: 0,
    };

    /// A plan of `mode` that varies `axes` on the nodes of `pattern`, with
    /// `salt` (taken modulo [`SALTS`]) seeding its choices:
    /// [`Self::DEFAULT`] when homogeneous. A plan that is not homogeneous
    /// varies the lookahead and the timers when `axes` is empty, and an
    /// aggressive one also the timers when `axes` holds neither the timers
    /// nor the retention, so it always has an aggressive value to give.
    pub(super) const fn new(mode: HeteroMode, axes: u8, pattern: Pattern, salt: u8) -> Self {
        if matches!(mode, HeteroMode::Homogeneous) {
            return Self::DEFAULT;
        }
        let mut axes = axes & ALL_AXES;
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
            salt: salt % SALTS,
        }
    }

    /// Draws a plan from `stream`: homogeneous in half the plans,
    /// liveness-safe in three of eight and aggressive in one of eight, over
    /// any non-empty set of axes, one pattern and a salt.
    fn draw(stream: &mut FuzzRng) -> Self {
        let mode = match stream.random_range(0..8u8) {
            0..=3 => return Self::DEFAULT,
            4..=6 => HeteroMode::LivenessSafe,
            _ => HeteroMode::Aggressive,
        };
        let axes = stream.random_range(1..=ALL_AXES);
        let pattern = Pattern::ALL[stream.random_range(0..Pattern::ALL.len())];
        let salt = stream.random_range(0..SALTS);
        Self::new(mode, axes, pattern, salt)
    }

    /// Whether every node keeps the run's settings.
    pub(super) const fn is_homogeneous(&self) -> bool {
        matches!(self.mode, HeteroMode::Homogeneous)
    }

    /// Whether no node takes an aggressive value.
    pub(super) const fn is_liveness_safe(&self) -> bool {
        !matches!(self.mode, HeteroMode::Aggressive)
    }

    /// The axes the plan varies under `term_length`: at term length 1 the
    /// lookahead changes nothing, so a plan that varies only the lookahead
    /// varies the forwarding policy there instead.
    const fn axes_at(&self, term_length: TermLength) -> u8 {
        if term_length.get() > 1 {
            return self.axes;
        }
        match self.axes & !LOOKAHEAD {
            0 => FORWARDING,
            rest => rest,
        }
    }

    /// `shift_among` of node `index` of a four-node run.
    #[cfg(test)]
    const fn shift(&self, index: usize) -> Option<usize> {
        self.shift_among(index, NUM_IDENTITIES as usize)
    }

    /// The shift of node `index` of a run with `nodes` correct nodes, indexed
    /// `0..nodes`, added to every choice index of the plan, or `None` when the
    /// node keeps the run's settings.
    const fn shift_among(&self, index: usize, nodes: usize) -> Option<usize> {
        if self.is_homogeneous() || index >= nodes {
            return None;
        }
        let rotated = (index + nodes - self.salt as usize % nodes) % nodes;
        match self.pattern {
            Pattern::Outlier => {
                if rotated == 0 {
                    Some(0)
                } else {
                    None
                }
            }
            Pattern::SplitHalf => {
                if rotated < nodes.div_ceil(2) {
                    Some(0)
                } else {
                    None
                }
            }
            Pattern::AllDistinct => Some(rotated),
            Pattern::LeaderSkew => {
                if index == 1 || index == 2 {
                    Some(index - 1)
                } else {
                    None
                }
            }
        }
    }

    /// The settings of node `index` from `base`, the run's settings, under
    /// `term_length`.
    ///
    /// A node the pattern picks changes every axis of the plan. Every choice
    /// draws from one stream of the salt in a fixed order, the same for every
    /// node, and takes the value at its draw plus the node's shift among the
    /// values that differ from `base`:
    ///
    /// - the lookahead, among `0..=term_length + LOOKAHEAD_OVERHANG`;
    /// - one or two distinct knobs of [`TIMER_KNOBS`], each among its default
    ///   and liveness-safe values (an aggressive plan adds its aggressive
    ///   values, and counts its first knob from an aggressive value, so a
    ///   node of shift 0 takes one);
    /// - the view retention the same way, and the vote tracking among both
    ///   of its values;
    /// - the forwarding policy and the handoff decision, among their three
    ///   values.
    fn node(&self, index: usize, term_length: TermLength, base: NodeSettings) -> NodeSettings {
        self.node_among(index, NUM_IDENTITIES as usize, term_length, base)
    }

    /// [`Self::node`] of node `index` of a run with `nodes` correct nodes,
    /// indexed `0..nodes`.
    fn node_among(
        &self,
        index: usize,
        nodes: usize,
        term_length: TermLength,
        base: NodeSettings,
    ) -> NodeSettings {
        let Some(shift) = self.shift_among(index, nodes) else {
            return base;
        };
        let axes = self.axes_at(term_length);
        let aggressive = matches!(self.mode, HeteroMode::Aggressive);
        let mut stream = FuzzRng::new(vec![self.salt]);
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
        ] = std::array::from_fn(|_| stream.random_range(0..u32::MAX) as usize);
        let mut node = base;

        if axes & LOOKAHEAD != 0 {
            let views: Vec<u64> = (0..=term_length.get() + LOOKAHEAD_OVERHANG).collect();
            let held = base.optimistic_views.get();
            node.optimistic_views =
                ViewDelta::new(choose(look, shift, &views, |views| *views != held));
        }
        if axes & TIMERS != 0 {
            let among = if aggressive {
                AGGRESSIVE_TIMERS
            } else {
                TIMER_KNOBS.len()
            };
            let first = TIMER_KNOBS[first % among];
            node.knobs = with_value(
                node.knobs,
                first,
                first_value,
                shift,
                aggressive,
                aggressive,
            );
            if count % 2 == 1 {
                let rest: Vec<GlueKnob> = TIMER_KNOBS
                    .into_iter()
                    .filter(|knob| *knob != first)
                    .collect();
                let second = rest[second % rest.len()];
                node.knobs = with_value(node.knobs, second, second_value, shift, aggressive, false);
            }
        }
        if axes & RETENTION != 0 {
            node.knobs = with_value(
                node.knobs,
                GlueKnob::ViewRetention,
                retention,
                shift,
                aggressive,
                aggressive,
            );
            node.knobs = node.knobs.with_tracking((tracking + shift) % 2 == 1);
        }
        if axes & FORWARDING != 0 {
            let held = base.knobs.forward();
            let chosen = choose(forward, shift, &FORWARDS, |policy| *policy != held);
            let pick = match chosen {
                Forward::Disabled => Pick::Default,
                Forward::SilentVoters => Pick::Safe(0),
                Forward::SilentLeader => Pick::Safe(1),
            };
            node.knobs = node.knobs.with(GlueKnob::ForwardPolicy, pick);
        }
        if axes & HANDOFF != 0 {
            node.handoff = choose(handoff, shift, &HANDOFF_DECISIONS, |decision| {
                *decision != base.handoff
            });
        }
        node
    }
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

/// The value at `draw + shift` among the `values` that `differs` keeps.
fn choose<T: Copy>(draw: usize, shift: usize, values: &[T], differs: impl Fn(&T) -> bool) -> T {
    let others: Vec<T> = values
        .iter()
        .copied()
        .filter(|value| differs(value))
        .collect();
    others[(draw + shift) % others.len()]
}

/// `knobs` with `knob` at a value among the picks that differ from the one it
/// holds: the default and the liveness-safe values, with the aggressive
/// values when `aggressive`. The node takes the pick `shift` places after the
/// one at `draw`, or, when `anchored`, after the aggressive pick at `draw`
/// among the aggressive ones, so a node of shift 0 takes an aggressive value.
///
/// # Panics
///
/// Panics when `anchored` and no aggressive pick differs from the held one;
/// every knob a plan anchors has at least two aggressive values.
fn with_value(
    knobs: EngineKnobs,
    knob: GlueKnob,
    draw: usize,
    shift: usize,
    aggressive: bool,
    anchored: bool,
) -> EngineKnobs {
    let (safe, risky) = knob.counts();
    let held = knobs.pick(knob);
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
    knobs.with(knob, others[(origin + shift) % others.len()])
}

/// How the engine settings of a run stretch its progress windows: whether the
/// run keeps its liveness checks, and by what factor its windows stretch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WindowScale {
    liveness_safe: bool,
    pct: u32,
}

impl WindowScale {
    /// The scale of the default settings: liveness-safe, unstretched.
    #[cfg(test)]
    pub(super) const DEFAULT: Self = Self {
        liveness_safe: true,
        pct: 100,
    };

    /// The scale of a run that is liveness-safe when `liveness_safe` and
    /// whose slowest node stretches windows by `pct` percent: at least 100
    /// and at most [`MAX_SCALE_PCT`], and 100 when not liveness-safe.
    pub(super) const fn new(liveness_safe: bool, pct: u32) -> Self {
        let pct = if !liveness_safe || pct < 100 {
            100
        } else if pct > MAX_SCALE_PCT {
            MAX_SCALE_PCT
        } else {
            pct
        };
        Self { liveness_safe, pct }
    }

    /// The scale of a run whose engines start with `nodes`: liveness-safe
    /// when no node holds an aggressive value, and stretched by the largest
    /// factor of any node.
    pub(super) fn of(nodes: &[NodeSettings]) -> Self {
        Self::new(
            nodes.iter().all(|node| node.knobs.is_liveness_safe()),
            nodes
                .iter()
                .map(|node| node.knobs.scale_pct())
                .fold(100, u32::max),
        )
    }

    /// Whether the run keeps its liveness checks.
    pub(super) const fn is_liveness_safe(&self) -> bool {
        self.liveness_safe
    }

    /// The factor, in percent.
    #[cfg(test)]
    pub(super) const fn pct(&self) -> u32 {
        self.pct
    }

    /// `window` stretched by [`Self::pct`].
    pub(super) fn scale_window(&self, window: Duration) -> Duration {
        window.saturating_mul(self.pct) / 100
    }
}

/// The engine settings of one cluster run: the knobs every correct node
/// starts from and the plan that gives some correct nodes their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ClusterSettings {
    knobs: EngineKnobs,
    hetero: HeteroPlan,
}

impl ClusterSettings {
    /// Every node at the stack's constants and the run's pipeline
    /// configuration.
    pub(super) const DEFAULT: Self = Self {
        knobs: EngineKnobs::DEFAULT,
        hetero: HeteroPlan::DEFAULT,
    };

    /// The settings of `knobs` on every node, varied per node by `hetero`.
    #[cfg(test)]
    pub(super) const fn new(knobs: EngineKnobs, hetero: HeteroPlan) -> Self {
        Self { knobs, hetero }
    }

    /// Draws a run's settings from its tape: the knobs from the tape with
    /// every byte XORed with [`GLUE_KNOBS_TAG`], and the per-node plan from
    /// it with every byte XORed with [`GLUE_HETERO_TAG`]. An empty tape draws
    /// [`Self::DEFAULT`]. Nothing but the tape and [`KNOB_OVERRIDE_ENV`] is
    /// read, so a target's other controls and plans leave the settings
    /// unchanged. When [`KNOB_OVERRIDE_ENV`] is set, its replacements then
    /// apply to what was drawn.
    pub(super) fn draw(tape: &[u8]) -> Self {
        #[cfg(test)]
        if let Some(settings) = FORCED.get() {
            return settings;
        }
        let drawn = if tape.is_empty() {
            Self::DEFAULT
        } else {
            let stream = |tag: u8| FuzzRng::new(tape.iter().map(|byte| byte ^ tag).collect());
            Self {
                knobs: EngineKnobs::draw(&mut stream(GLUE_KNOBS_TAG)),
                hetero: HeteroPlan::draw(&mut stream(GLUE_HETERO_TAG)),
            }
        };
        env_override().map_or(drawn, |replacements| replacements.apply(drawn))
    }

    /// The knobs every correct node starts from.
    #[cfg(test)]
    pub(super) const fn knobs(&self) -> EngineKnobs {
        self.knobs
    }

    /// The per-node plan.
    #[cfg(test)]
    pub(super) const fn hetero(&self) -> HeteroPlan {
        self.hetero
    }

    /// The settings of a node the per-node plan leaves at the run's: the
    /// run's knobs and pipeline configuration `base`. The halves of the
    /// compromised Twins identity run these.
    pub(super) const fn cluster_node(&self, base: PipelineConfig) -> NodeSettings {
        NodeSettings {
            knobs: self.knobs,
            optimistic_views: base.optimistic_views,
            handoff: base.handoff,
        }
    }

    /// The settings of correct node `index` (`0..NUM_IDENTITIES`) in a run of
    /// pipeline configuration `base` and `term_length`, which every node
    /// shares.
    pub(super) fn node(
        &self,
        index: usize,
        base: PipelineConfig,
        term_length: TermLength,
    ) -> NodeSettings {
        self.hetero
            .node(index, term_length, self.cluster_node(base))
    }

    /// The settings of every identity's correct node.
    pub(super) fn nodes(
        &self,
        base: PipelineConfig,
        term_length: TermLength,
    ) -> [NodeSettings; NUM_IDENTITIES as usize] {
        std::array::from_fn(|index| self.node(index, base, term_length))
    }

    /// Whether no knob of the run and no node's own value is aggressive: then
    /// the run keeps its liveness checks, in windows scaled by
    /// [`Self::window_scale`].
    pub(super) fn is_liveness_safe(&self) -> bool {
        self.knobs.is_liveness_safe() && self.hetero.is_liveness_safe()
    }

    /// The settings the engines of a Twins run start with, by identity: each
    /// correct node its own, and both halves of the `compromised` identity
    /// the run's ([`Self::cluster_node`]), so no node's own values reach
    /// them.
    pub(super) fn twins_nodes(
        &self,
        base: PipelineConfig,
        term_length: TermLength,
        compromised: usize,
    ) -> [NodeSettings; NUM_IDENTITIES as usize] {
        let mut nodes = self.nodes(base, term_length);
        if let Some(node) = nodes.get_mut(compromised) {
            *node = self.cluster_node(base);
        }
        nodes
    }

    /// The scale of the run's windows: liveness-safe as
    /// [`Self::is_liveness_safe`] says, stretched by the largest factor of
    /// any identity's node. The scale does not depend on the pipeline
    /// configuration or the term length: at a term length of one a plan may
    /// vary the forwarding policy in place of the lookahead, and neither
    /// enters the scale.
    pub(super) fn window_scale(&self) -> WindowScale {
        self.committee_window_scale(NUM_IDENTITIES as usize)
    }

    /// The settings of the `correct` correct nodes of a run of pipeline
    /// configuration `base` and `term_length`, by their position among the
    /// correct nodes: [`Self::nodes`] for `correct` nodes in place of four.
    /// The per-node plan picks its nodes among those `correct` positions.
    pub(super) fn committee_nodes(
        &self,
        correct: usize,
        base: PipelineConfig,
        term_length: TermLength,
    ) -> Vec<NodeSettings> {
        (0..correct)
            .map(|index| {
                self.hetero
                    .node_among(index, correct, term_length, self.cluster_node(base))
            })
            .collect()
    }

    /// [`Self::window_scale`] of a run of `correct` correct nodes
    /// ([`Self::committee_nodes`]).
    pub(super) fn committee_window_scale(&self, correct: usize) -> WindowScale {
        let pct = (0..correct)
            .map(|index| {
                self.hetero
                    .node_among(
                        index,
                        correct,
                        TermLength::new(commonware_utils::NZU32!(1)),
                        NodeSettings {
                            knobs: self.knobs,
                            optimistic_views: ViewDelta::zero(),
                            handoff: Handoff::Wait,
                        },
                    )
                    .knobs
                    .scale_pct()
            })
            .fold(self.knobs.scale_pct(), u32::max);
        WindowScale::new(self.is_liveness_safe(), pct)
    }
}

/// The knob vector and the per-node plan, as
/// `knobs=liveness_safe[leader_timeout=500ms] hetero=default`.
impl fmt::Display for ClusterSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.knobs, self.hetero)
    }
}

/// Every node's resolved settings, in index order, as
/// `node0[leader_timeout=250ms,...,skip=participants+notrack,lookahead=0,handoff=wait]`
/// with one space between nodes: the value of every knob of the registry,
/// default or not, then the node's lookahead and handoff decision.
pub(super) fn resolved_summary(nodes: &[NodeSettings]) -> String {
    resolved_summary_from(nodes, 0)
}

/// [`resolved_summary`] of `nodes`, the nodes of identities `first` onward:
/// the first is named `node{first}`.
pub(super) fn resolved_summary_from(nodes: &[NodeSettings], first: usize) -> String {
    let mut summary = String::with_capacity(nodes.len() * 320);
    for (position, node) in nodes.iter().enumerate() {
        if position > 0 {
            summary.push(' ');
        }
        let index = first + position;
        let _ = write!(summary, "node{index}[");
        for knob in GlueKnob::ALL {
            let _ = write!(summary, "{knob}={},", knob.value(node.knobs.pick(knob)));
        }
        let handoff = match node.handoff {
            Handoff::Wait => "wait",
            Handoff::Stage(()) => "stage",
            Handoff::Vote(()) => "vote",
        };
        let _ = write!(
            summary,
            "lookahead={},handoff={handoff}]",
            node.optimistic_views.get()
        );
    }
    summary
}

/// Environment variable that replaces the engine settings a run draws, to
/// replay a failure under other values. It holds space-separated
/// replacements, applied in order to the drawn settings:
///
/// - a knob vector as a run prints it (`knobs=default`,
///   `knobs=liveness_safe[leader_timeout=500ms]`), which replaces every knob;
/// - a per-node plan as a run prints it (`hetero=default`,
///   `hetero=safe[axes=lookahead+timers,pat=split,salt=12]`);
/// - one knob and a value of its row, as a knob vector names them, or
///   `default` (`leader_timeout=150ms`, `skip=default`), which replaces that
///   knob alone.
///
/// Unset, it changes nothing. A value it cannot parse stops the run.
pub(super) const KNOB_OVERRIDE_ENV: &str = "GLUE_FUZZ_KNOB_OVERRIDE";

/// Fails a run of `target`, a target that draws no cluster settings, when
/// [`KNOB_OVERRIDE_ENV`] is set, to any text: the run would ignore the
/// replacements, so a replay under it would not test what it claims. Read
/// once per process; unset, it does nothing.
///
/// # Panics
///
/// Panics, naming the variable and `target`, when the variable is set.
pub(crate) fn reject_override(target: &str) {
    static SET: OnceLock<bool> = OnceLock::new();
    let set = *SET.get_or_init(|| std::env::var_os(KNOB_OVERRIDE_ENV).is_some());
    assert!(
        !set,
        "{KNOB_OVERRIDE_ENV} is set, but target `{target}` does not apply knob overrides"
    );
}

/// One replacement of [`KNOB_OVERRIDE_ENV`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Replacement {
    /// Every knob.
    Knobs(EngineKnobs),
    /// The per-node plan.
    Hetero(HeteroPlan),
    /// One knob.
    Knob(GlueKnob, Pick),
}

/// The replacements of [`KNOB_OVERRIDE_ENV`], in the order they apply.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct KnobOverride(Vec<Replacement>);

impl KnobOverride {
    /// Parses `text`, or says why it cannot.
    fn parse(text: &str) -> Result<Self, String> {
        text.split_whitespace()
            .map(|token| {
                let (name, value) = token
                    .split_once('=')
                    .ok_or_else(|| format!("{token:?} is not name=value"))?;
                match name {
                    "knobs" => parse_knobs(value).map(Replacement::Knobs),
                    "hetero" => parse_hetero(value).map(Replacement::Hetero),
                    _ => {
                        let knob = parse_knob(name)?;
                        Ok(Replacement::Knob(knob, parse_pick(knob, value)?))
                    }
                }
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// `settings` with every replacement applied, in order.
    fn apply(&self, mut settings: ClusterSettings) -> ClusterSettings {
        for replacement in &self.0 {
            match *replacement {
                Replacement::Knobs(knobs) => settings.knobs = knobs,
                Replacement::Hetero(hetero) => settings.hetero = hetero,
                Replacement::Knob(knob, pick) => settings.knobs = settings.knobs.with(knob, pick),
            }
        }
        settings
    }
}

/// The replacements [`KNOB_OVERRIDE_ENV`] holds, read once, or `None` when
/// it is unset.
///
/// # Panics
///
/// Panics if it is set to text that is not Unicode or does not parse.
fn env_override() -> Option<&'static KnobOverride> {
    static OVERRIDE: OnceLock<Option<KnobOverride>> = OnceLock::new();
    OVERRIDE
        .get_or_init(|| {
            let text = std::env::var_os(KNOB_OVERRIDE_ENV)?
                .into_string()
                .unwrap_or_else(|text| panic!("{KNOB_OVERRIDE_ENV}={text:?} is not Unicode"));
            Some(
                KnobOverride::parse(&text)
                    .unwrap_or_else(|error| panic!("{KNOB_OVERRIDE_ENV}={text:?}: {error}")),
            )
        })
        .as_ref()
}

/// The knob named `name` in a knob vector.
fn parse_knob(name: &str) -> Result<GlueKnob, String> {
    GlueKnob::ALL
        .into_iter()
        .find(|knob| knob.name() == name)
        .ok_or_else(|| format!("{name:?} names no knob"))
}

/// The pick of `knob` whose value a knob vector names `value`, or the
/// default for `default`. A vector names a knob only when it does not hold
/// its default, so the liveness-safe and aggressive values match first.
fn parse_pick(knob: GlueKnob, value: &str) -> Result<Pick, String> {
    if value == "default" {
        return Ok(Pick::Default);
    }
    let (safe, risky) = knob.counts();
    (0..safe)
        .map(Pick::Safe)
        .chain((0..risky).map(Pick::Aggressive))
        .chain([Pick::Default])
        .find(|pick| knob.value(*pick).to_string() == value)
        .ok_or_else(|| format!("{value:?} is no value of {knob}"))
}

/// The knobs of a knob vector's value: `default`, or a class and the knobs
/// that do not hold their default, exactly as the vector prints. The class
/// must be the one the values give.
fn parse_knobs(value: &str) -> Result<EngineKnobs, String> {
    if value == "default" {
        return Ok(EngineKnobs::DEFAULT);
    }
    let (class, list) = value
        .strip_suffix(']')
        .and_then(|value| value.split_once('['))
        .ok_or_else(|| format!("knobs={value:?} is neither default nor class[...]"))?;
    let mut knobs = EngineKnobs::DEFAULT;
    for entry in list.split(',').filter(|entry| !entry.is_empty()) {
        let (name, value) = entry
            .split_once('=')
            .ok_or_else(|| format!("{entry:?} is not knob=value"))?;
        let knob = parse_knob(name)?;
        knobs = knobs.with(knob, parse_pick(knob, value)?);
    }
    let held = if knobs.is_liveness_safe() {
        "liveness_safe"
    } else {
        "aggressive"
    };
    if class != held {
        return Err(format!(
            "knobs={value:?} names class {class} but holds {held} values"
        ));
    }
    if knobs.to_string() != format!("knobs={value}") {
        return Err(format!(
            "knobs={value:?} is not as the vector prints: {knobs}"
        ));
    }
    Ok(knobs)
}

/// The plan of a per-node plan's value: `default`, or a class, its axes,
/// its pattern and its salt, exactly as the plan prints.
fn parse_hetero(value: &str) -> Result<HeteroPlan, String> {
    if value == "default" {
        return Ok(HeteroPlan::DEFAULT);
    }
    let invalid =
        || format!("hetero={value:?} is neither default nor class[axes=..,pat=..,salt=..]");
    let (class, fields) = value
        .strip_suffix(']')
        .and_then(|value| value.split_once('['))
        .ok_or_else(invalid)?;
    let mode = match class {
        "safe" => HeteroMode::LivenessSafe,
        "aggressive" => HeteroMode::Aggressive,
        _ => return Err(invalid()),
    };
    let mut fields = fields.split(',');
    let mut field = |key: &str| {
        fields
            .next()
            .and_then(|field| field.strip_prefix(key))
            .and_then(|field| field.strip_prefix('='))
            .ok_or_else(invalid)
    };
    let (axes, pattern, salt) = (field("axes")?, field("pat")?, field("salt")?);
    let axes = axes.split('+').try_fold(0u8, |axes, name| {
        let axis = match name {
            "lookahead" => LOOKAHEAD,
            "timers" => TIMERS,
            "ret" => RETENTION,
            "fwd" => FORWARDING,
            "handoff" => HANDOFF,
            _ => return Err(format!("{name:?} names no axis")),
        };
        Ok(axes | axis)
    })?;
    let pattern = Pattern::ALL
        .into_iter()
        .find(|known| known.name() == pattern)
        .ok_or_else(|| format!("{pattern:?} names no pattern"))?;
    let salt = salt
        .parse::<u8>()
        .ok()
        .filter(|salt| *salt < SALTS)
        .ok_or_else(|| format!("{salt:?} is no salt below {SALTS}"))?;
    let plan = HeteroPlan::new(mode, axes, pattern, salt);
    if plan.to_string() != format!("hetero={value}") {
        return Err(format!(
            "hetero={value:?} is not as the plan prints: {plan}"
        ));
    }
    Ok(plan)
}

#[cfg(test)]
impl ClusterSettings {
    /// Liveness-safe settings that slow every node alike: a 500 ms leader
    /// timeout, a 500 ms certification gap and a 250 ms resolver retry, which
    /// stretch the windows to 200 percent.
    pub(super) const SLOW: Self = Self::new(
        EngineKnobs::DEFAULT
            .with(GlueKnob::LeaderTimeout, Pick::Safe(1))
            .with(GlueKnob::CertificationGap, Pick::Safe(1))
            .with(GlueKnob::ResolverRetry, Pick::Safe(1)),
        HeteroPlan::DEFAULT,
    );

    /// Liveness-safe settings that mix the nodes: a 500 ms leader timeout and
    /// a 1 s fetch timeout on every node, and on nodes 1 and 2, the leaders
    /// of the first two terms, a lookahead, a handoff decision and one or two
    /// timers of their own, each different from the other's and from the
    /// run's. Under a term longer than one view the four nodes then run
    /// every handoff decision and three lookaheads.
    pub(super) const MIXED: Self = Self::new(
        EngineKnobs::DEFAULT
            .with(GlueKnob::LeaderTimeout, Pick::Safe(1))
            .with(GlueKnob::FetchTimeout, Pick::Safe(1)),
        HeteroPlan::new(
            HeteroMode::LivenessSafe,
            LOOKAHEAD | TIMERS | HANDOFF,
            Pattern::LeaderSkew,
            0,
        ),
    );
}

#[cfg(test)]
thread_local! {
    /// The settings every draw on this thread returns while a test forces
    /// them ([`force`]).
    static FORCED: std::cell::Cell<Option<ClusterSettings>> = const { std::cell::Cell::new(None) };
}

/// Restores what draws returned before its [`force`] when dropped.
#[cfg(test)]
pub(super) struct ForcedSettings(Option<ClusterSettings>);

#[cfg(test)]
impl Drop for ForcedSettings {
    fn drop(&mut self) {
        FORCED.set(self.0);
    }
}

/// Makes every settings draw on this thread return `settings` until the
/// returned guard drops, for tests that pin a run's live outcome or build its
/// settings: tape bytes reach the draw only through the mixing of
/// [`FuzzRng`], so no fixed tape picks its settings. Guards nest.
#[cfg(test)]
pub(super) fn force(settings: ClusterSettings) -> ForcedSettings {
    ForcedSettings(FORCED.replace(Some(settings)))
}

/// A leader timeout below one harness link's latency: no proposal reaches
/// another engine before its leader timeout fires, so no view gathers a
/// quorum of notarize votes.
#[cfg(test)]
pub(super) const UNSAFE_LEADER_TIMEOUT: Duration = Duration::from_millis(1);

#[cfg(test)]
thread_local! {
    /// Whether this thread's engines run the leader timeout's first
    /// liveness-safe value as [`UNSAFE_LEADER_TIMEOUT`]
    /// ([`plant_unsafe_leader_timeout`]).
    static UNSAFE_LEADER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Restores the leader timeout's first liveness-safe value when dropped.
#[cfg(test)]
pub(super) struct PlantedLeaderTimeout(bool);

#[cfg(test)]
impl Drop for PlantedLeaderTimeout {
    fn drop(&mut self) {
        UNSAFE_LEADER.set(self.0);
    }
}

/// Files [`UNSAFE_LEADER_TIMEOUT`] as the leader timeout's first
/// liveness-safe value for the engines of this thread until the returned
/// guard drops: the registry fault the extreme sweep exists to catch. The
/// knob vector and the summary still name the registry's value.
#[cfg(test)]
pub(super) fn plant_unsafe_leader_timeout() -> PlantedLeaderTimeout {
    PlantedLeaderTimeout(UNSAFE_LEADER.replace(true))
}

/// The smallest and the largest liveness-safe value of `knob`, when its
/// values are times or view counts.
#[cfg(test)]
fn safe_bounds(knob: GlueKnob) -> Option<(Pick, Pick)> {
    let (safe, _) = knob.counts();
    let picks: Vec<Pick> = (0..safe).map(Pick::Safe).collect();
    let order = |pick: &Pick| match knob.value(*pick) {
        KnobValue::Time(duration) => Some(duration.as_millis()),
        KnobValue::Views(views) => Some(u128::from(views)),
        KnobValue::Forward(_) | KnobValue::Skip(_) => None,
    };
    if !picks.iter().all(|pick| order(pick).is_some()) {
        return None;
    }
    let lowest = *picks.iter().min_by_key(|pick| order(pick))?;
    let highest = *picks.iter().max_by_key(|pick| order(pick))?;
    Some((lowest, highest))
}

/// The liveness-safe extremes of the registry, in registry order: for a knob
/// whose values are times or view counts, its smallest and its largest
/// liveness-safe value; for the forwarding and skip policies, every
/// liveness-safe value.
#[cfg(test)]
pub(super) fn liveness_safe_extremes() -> Vec<(GlueKnob, Pick)> {
    let mut extremes = Vec::new();
    for knob in GlueKnob::ALL {
        if let Some((lowest, highest)) = safe_bounds(knob) {
            extremes.push((knob, lowest));
            if highest != lowest {
                extremes.push((knob, highest));
            }
        } else {
            let (safe, _) = knob.counts();
            extremes.extend((0..safe).map(|index| (knob, Pick::Safe(index))));
        }
    }
    extremes
}

/// The liveness-safe corners of the registry, where knobs compound: every
/// time and view count at its smallest liveness-safe value; every one at its
/// largest, with skips disabled; and every one at its smallest with half the
/// nodes taking liveness-safe timers of their own.
#[cfg(test)]
pub(super) fn liveness_safe_corners() -> [ClusterSettings; 3] {
    let corner = |largest: bool| {
        GlueKnob::ALL
            .into_iter()
            .fold(EngineKnobs::DEFAULT, |knobs, knob| {
                safe_bounds(knob).map_or(knobs, |(lowest, highest)| {
                    knobs.with(knob, if largest { highest } else { lowest })
                })
            })
    };
    let (skips, _) = GlueKnob::SkipPolicy.counts();
    let disabled = (0..skips)
        .map(Pick::Safe)
        .find(|pick| {
            GlueKnob::SkipPolicy.value(*pick)
                == KnobValue::Skip(SkipTracking {
                    skip: Skip::Disabled,
                    track: false,
                })
        })
        .expect("skips can be disabled");
    let fastest = corner(false);
    [
        ClusterSettings::new(fastest, HeteroPlan::DEFAULT),
        ClusterSettings::new(
            corner(true).with(GlueKnob::SkipPolicy, disabled),
            HeteroPlan::DEFAULT,
        ),
        ClusterSettings::new(
            fastest,
            HeteroPlan::new(HeteroMode::LivenessSafe, TIMERS, Pattern::SplitHalf, 0),
        ),
    ]
}

/// A setting of the sync engine a pairwise row sets: each at its value in
/// the state-sync driver (end 0) or at 1 (end 1).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SyncField {
    /// Operations fetched per request: 16, the largest sync batch of the
    /// state-sync input, or 1.
    FetchBatch,
    /// Operations applied per step: 16, as the fetch batch, or 1.
    ApplyBatch,
    /// Outstanding requests: the stack's 8, or 1.
    MaxOutstanding,
}

#[cfg(test)]
impl SyncField {
    /// Every sync field.
    pub(super) const ALL: [Self; 3] = [Self::FetchBatch, Self::ApplyBatch, Self::MaxOutstanding];

    /// The value of the field at `end`.
    const fn value(self, end: usize) -> u64 {
        match (self, end) {
            (Self::FetchBatch | Self::ApplyBatch, 0) => 16,
            (Self::MaxOutstanding, 0) => {
                super::stack::SYNC_CONFIG.max_outstanding_requests.get() as u64
            }
            _ => 1,
        }
    }
}

/// A factor of the pairwise set: an engine knob at one of its levels (the
/// smallest and the largest liveness-safe value of a knob of times or view
/// counts, every liveness-safe value of the forwarding and skip policies); a
/// size of the size plan ([`super::sizes::Sizes`]) other than the sync
/// engine's batches, at its default (level 0) or smallest value (level 1);
/// or a sync engine setting ([`SyncField`]).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Factor {
    Knob(GlueKnob),
    Size(usize),
    Sync(SyncField),
}

#[cfg(test)]
impl Factor {
    /// The picks of the levels of an engine knob.
    fn knob_levels(knob: GlueKnob) -> Vec<Pick> {
        match safe_bounds(knob) {
            Some((lowest, highest)) => vec![lowest, highest],
            None => (0..knob.counts().0).map(Pick::Safe).collect(),
        }
    }

    /// The number of levels of the factor.
    pub(super) fn levels(self) -> usize {
        match self {
            Self::Knob(knob) => Self::knob_levels(knob).len(),
            Self::Size(_) | Self::Sync(_) => 2,
        }
    }
}

/// The sizes of the size plan a pairwise row varies: every size but the sync
/// engine's batches, which [`SyncField`] sets.
#[cfg(test)]
pub(super) fn pairwise_sizes() -> Vec<usize> {
    super::sizes::Sizes::NAMES
        .iter()
        .enumerate()
        .filter(|(_, name)| !matches!(**name, "fetch_batch" | "one_apply"))
        .map(|(index, _)| index)
        .collect()
}

/// One row of the pairwise set: every node's knobs, the size plan and the
/// sync engine settings of the state-sync driver.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(super) struct PairwiseRow {
    pub(super) knobs: EngineKnobs,
    pub(super) sizes: super::sizes::Sizes,
    pub(super) sync: SyncEngineConfig,
}

#[cfg(test)]
impl PairwiseRow {
    /// The row with every knob and size at its default and every sync
    /// setting at level 0.
    fn base() -> Self {
        let sync = |field: SyncField| field.value(0);
        Self {
            knobs: EngineKnobs::DEFAULT,
            sizes: super::sizes::Sizes::default(),
            sync: SyncEngineConfig {
                fetch_batch_size: NonZeroU64::new(sync(SyncField::FetchBatch)).expect("nonzero"),
                apply_batch_size: NonZeroU64::new(sync(SyncField::ApplyBatch)).expect("nonzero"),
                max_outstanding_requests: NonZeroUsize::new(
                    sync(SyncField::MaxOutstanding) as usize
                )
                .expect("nonzero"),
            },
        }
    }

    /// The row with `factor` at `level`.
    fn with(self, factor: Factor, level: usize) -> Self {
        match factor {
            Factor::Knob(knob) => Self {
                knobs: self.knobs.with(knob, Factor::knob_levels(knob)[level]),
                ..self
            },
            Factor::Size(index) => Self {
                sizes: if level == 1 {
                    self.sizes.with_smallest(index)
                } else {
                    self.sizes
                },
                ..self
            },
            Factor::Sync(field) => {
                let value = field.value(level);
                let mut sync = self.sync;
                match field {
                    SyncField::FetchBatch => {
                        sync.fetch_batch_size = NonZeroU64::new(value).expect("nonzero");
                    }
                    SyncField::ApplyBatch => {
                        sync.apply_batch_size = NonZeroU64::new(value).expect("nonzero");
                    }
                    SyncField::MaxOutstanding => {
                        sync.max_outstanding_requests =
                            NonZeroUsize::new(value as usize).expect("nonzero");
                    }
                }
                Self { sync, ..self }
            }
        }
    }

    /// The row with `factor` at `level` and every other factor as in
    /// [`Self::base`].
    pub(super) fn alone(factor: Factor, level: usize) -> Self {
        Self::base().with(factor, level)
    }

    /// The level `factor` holds in the row: `None` for a knob at its
    /// default.
    pub(super) fn level(&self, factor: Factor) -> Option<usize> {
        match factor {
            Factor::Knob(knob) => {
                let pick = self.knobs.pick(knob);
                Factor::knob_levels(knob)
                    .iter()
                    .position(|level| *level == pick)
            }
            Factor::Size(index) => Some(usize::from(self.sizes.is_smallest(index))),
            Factor::Sync(field) => {
                let value = match field {
                    SyncField::FetchBatch => self.sync.fetch_batch_size.get(),
                    SyncField::ApplyBatch => self.sync.apply_batch_size.get(),
                    SyncField::MaxOutstanding => self.sync.max_outstanding_requests.get() as u64,
                };
                (0..2).find(|level| field.value(*level) == value)
            }
        }
    }

    /// The row's knobs on every node.
    pub(super) const fn settings(&self) -> ClusterSettings {
        ClusterSettings::new(self.knobs, HeteroPlan::DEFAULT)
    }
}

#[cfg(test)]
impl fmt::Display for PairwiseRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} sizes={:?} sync=fetch:{},apply:{},outstanding:{}",
            self.settings(),
            self.sizes,
            self.sync.fetch_batch_size,
            self.sync.apply_batch_size,
            self.sync.max_outstanding_requests
        )
    }
}

/// The factors of the pairwise set: every engine knob with more than one
/// level, in registry order, then every size of [`pairwise_sizes`], then
/// every sync setting.
#[cfg(test)]
pub(super) fn pairwise_factors() -> Vec<Factor> {
    GlueKnob::ALL
        .into_iter()
        .map(Factor::Knob)
        .filter(|factor| factor.levels() > 1)
        .chain(pairwise_sizes().into_iter().map(Factor::Size))
        .chain(SyncField::ALL.into_iter().map(Factor::Sync))
        .collect()
}

/// The pairwise set: rows that together hold every pair of levels of two
/// factors of [`pairwise_factors`]. Each row sets [`MAX_CHANGED`] knobs, as
/// many as a drawn plan changes, and every size and sync setting. Built
/// greedily: each row takes the knobs and levels that hold the most knob
/// pairs no earlier row holds, then the most pairs of those knobs with the
/// other factors, then the levels of the other factors that hold the most
/// open pairs.
#[cfg(test)]
pub(super) fn pairwise_rows() -> Vec<PairwiseRow> {
    /// The knobs and levels of a row and the open pairs they hold.
    struct Choice {
        paired: usize,
        reaching: usize,
        knobs: [(usize, usize); MAX_CHANGED],
    }

    let factors = pairwise_factors();
    let count = factors.len();
    let levels: Vec<usize> = factors.iter().map(|factor| factor.levels()).collect();
    let widest = levels.iter().copied().max().expect("a factor");
    let knobs = factors
        .iter()
        .filter(|factor| matches!(factor, Factor::Knob(_)))
        .count();
    let others = count - knobs;
    assert!(knobs >= MAX_CHANGED && others < u32::BITS as usize);
    assert!(levels[knobs..].iter().all(|levels| *levels == 2));
    let slot = |a: usize, b: usize, x: usize, y: usize| {
        let (a, b, x, y) = if a < b { (a, b, x, y) } else { (b, a, y, x) };
        ((a * count + b) * widest + x) * widest + y
    };
    let mut open = vec![false; count * count * widest * widest];
    for a in 0..count {
        for b in a + 1..count {
            for x in 0..levels[a] {
                for y in 0..levels[b] {
                    open[slot(a, b, x, y)] = true;
                }
            }
        }
    }
    let mut rows = Vec::new();
    while open.iter().any(|pair| *pair) {
        // The knobs and their levels.
        let mut best: Option<Choice> = None;
        for a in 0..knobs {
            for b in a + 1..knobs {
                for c in b + 1..knobs {
                    for x in 0..levels[a] {
                        for y in 0..levels[b] {
                            for z in 0..levels[c] {
                                let chosen = [(a, x), (b, y), (c, z)];
                                let mut paired = 0;
                                for (i, (u, x)) in chosen.iter().enumerate() {
                                    for (v, y) in &chosen[i + 1..] {
                                        paired += usize::from(open[slot(*u, *v, *x, *y)]);
                                    }
                                }
                                let mut reaching = 0;
                                for (u, x) in &chosen {
                                    for v in knobs..count {
                                        for y in 0..2 {
                                            reaching += usize::from(open[slot(*u, v, *x, y)]);
                                        }
                                    }
                                }
                                if best.as_ref().is_none_or(|best| {
                                    (paired, reaching) > (best.paired, best.reaching)
                                }) {
                                    best = Some(Choice {
                                        paired,
                                        reaching,
                                        knobs: chosen,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut chosen = best.expect("a choice of knobs").knobs.to_vec();
        // The levels of every other factor.
        let mut best: Option<(usize, u32)> = None;
        for ends in 0..1u32 << others {
            let mut held = 0;
            for v in 0..others {
                let y = ((ends >> v) & 1) as usize;
                for (u, x) in &chosen {
                    held += usize::from(open[slot(*u, knobs + v, *x, y)]);
                }
                for w in v + 1..others {
                    let z = ((ends >> w) & 1) as usize;
                    held += usize::from(open[slot(knobs + v, knobs + w, y, z)]);
                }
            }
            if best.is_none_or(|(most, _)| held > most) {
                best = Some((held, ends));
            }
        }
        let (_, ends) = best.expect("a choice of levels");
        chosen.extend((0..others).map(|v| (knobs + v, ((ends >> v) & 1) as usize)));
        for (i, (u, x)) in chosen.iter().enumerate() {
            for (v, y) in &chosen[i + 1..] {
                open[slot(*u, *v, *x, *y)] = false;
            }
        }
        rows.push(
            chosen
                .iter()
                .fold(PairwiseRow::base(), |row, (factor, level)| {
                    row.with(factors[*factor], *level)
                }),
        );
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{
        MAX_TERM_LENGTH,
        liveness::{HealMode, LivenessSkip, apply_settings},
        stack,
    };
    use commonware_utils::NZU32;
    use std::collections::BTreeSet;

    /// Names what an override child starts: one target, or the targets of
    /// the seed registry it classifies.
    const CHILD_ENV: &str = "GLUE_FUZZ_KNOBS_TEST_CHILD";

    /// The entry of the override child, a no-op outside it: starts the target
    /// [`CHILD_ENV`] names on the input of empty bytes.
    #[cfg(not(feature = "stateful-all"))]
    #[test]
    fn a_child_process_starts_a_target_under_the_override() {
        use arbitrary::{Arbitrary, Unstructured};
        let Some(target) = std::env::var_os(CHILD_ENV) else {
            return;
        };
        let data = || Unstructured::new(&[]);
        match target.to_str() {
            Some("transfers") => {
                crate::transfers::fuzz(Arbitrary::arbitrary_take_rest(data()).expect("an input"))
            }
            #[cfg(feature = "stateful-probe")]
            Some("probe") => super::super::fuzz_stateful_probe(
                Arbitrary::arbitrary_take_rest(data()).expect("an input"),
            ),
            #[cfg(feature = "stateful-db-sync")]
            Some("db_sync") => super::super::fuzz_stateful_db_sync(
                Arbitrary::arbitrary_take_rest(data()).expect("an input"),
            ),
            _ => panic!("no such target: {target:?}"),
        }
    }

    /// Under the override, each target of the build that draws no cluster
    /// settings fails at its start with the message naming the variable and
    /// the target, whatever the variable holds, the empty text included.
    /// With every target built, `every_target_applies_or_rejects_the_override`
    /// checks the whole seed registry instead.
    #[cfg(not(feature = "stateful-all"))]
    #[test]
    fn a_target_without_knobs_rejects_the_override() {
        let (_, path) = module_path!().split_once("::").expect("a crate path");
        let entry = format!("{path}::a_child_process_starts_a_target_under_the_override");
        let targets = [
            ("transfers", "transfers_invariants"),
            #[cfg(feature = "stateful-probe")]
            ("probe", "fuzz_stateful_probe"),
            #[cfg(feature = "stateful-db-sync")]
            ("db_sync", "fuzz_stateful_db_sync"),
        ];
        for (child, target) in targets {
            for text in ["leader_timeout=2000ms", ""] {
                let output =
                    std::process::Command::new(std::env::current_exe().expect("the test binary"))
                        .args(["--exact", &entry, "--nocapture", "--test-threads=1"])
                        .env(CHILD_ENV, child)
                        .env(KNOB_OVERRIDE_ENV, text)
                        .output()
                        .expect("the child process runs");
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(!output.status.success(), "{child} {text:?}: {stderr}");
                assert!(
                    stderr.contains(&format!(
                        "{KNOB_OVERRIDE_ENV} is set, but target `{target}` does not apply knob overrides"
                    )),
                    "{child} {text:?}: {stderr}"
                );
            }
        }
    }

    /// The targets of the seed registry that draw no cluster settings, and so
    /// reject the override.
    #[cfg(feature = "stateful-all")]
    const REJECTING_TARGETS: [&str; 3] =
        ["stateful_db_sync", "stateful_probe", "transfers_invariants"];

    /// The override every target of the classification child reads: a name
    /// no knob has, so a target that parses the variable fails on it.
    #[cfg(feature = "stateful-all")]
    const BAD_PIN: &str = "leadr_timeout=250ms";

    /// The [`CHILD_ENV`] value that starts only [`REJECTING_TARGETS`].
    #[cfg(feature = "stateful-all")]
    const REJECTING: &str = "rejecting";

    /// The entry of the classification child, a no-op outside it: every
    /// target of the seed registry ([`crate::seed_gen::TARGETS`]) on zero
    /// bytes of its shortest seed length under the override, each printing
    /// `target <name> <first line of its panic>`, or `ran`. With
    /// [`CHILD_ENV`] set to [`REJECTING`] it starts only
    /// [`REJECTING_TARGETS`].
    #[cfg(feature = "stateful-all")]
    #[test]
    fn a_child_process_starts_every_target_under_the_override() {
        let Some(child) = std::env::var_os(CHILD_ENV) else {
            return;
        };
        std::panic::set_hook(Box::new(|_| {}));
        for target in &crate::seed_gen::TARGETS {
            if child == REJECTING && !REJECTING_TARGETS.contains(&target.name) {
                continue;
            }
            let data = vec![0; target.min_bytes];
            let line = match std::panic::catch_unwind(|| (target.execute)(&data)) {
                Ok(()) => "ran".to_owned(),
                Err(payload) => payload
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| payload.downcast_ref::<&str>().copied())
                    .unwrap_or("")
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned(),
            };
            println!("target {} {line}", target.name);
        }
    }

    /// The stdout of the classification child started with [`CHILD_ENV`] set
    /// to `child` under the override `text`, which must exit successfully.
    #[cfg(feature = "stateful-all")]
    fn classify(child: &str, text: &str) -> String {
        let (_, path) = module_path!().split_once("::").expect("a crate path");
        let entry = format!("{path}::a_child_process_starts_every_target_under_the_override");
        let output = std::process::Command::new(std::env::current_exe().expect("the test binary"))
            .args(["--exact", &entry, "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, child)
            .env(KNOB_OVERRIDE_ENV, text)
            .output()
            .expect("the child process runs");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            output.status.success(),
            "{child} {text:?}: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        stdout
    }

    /// The first panic line the classification child printed for `name`.
    #[cfg(feature = "stateful-all")]
    fn outcome<'a>(stdout: &'a str, name: &str) -> &'a str {
        let prefix = format!("target {name} ");
        stdout
            .lines()
            .find_map(|line| line.split_once(&prefix).map(|(_, outcome)| outcome))
            .unwrap_or_else(|| panic!("{name} printed nothing: {stdout}"))
    }

    /// Whether `outcome` is the rejection of the override by a target that
    /// applies none.
    #[cfg(feature = "stateful-all")]
    fn rejects(outcome: &str) -> bool {
        outcome.starts_with(&format!("{KNOB_OVERRIDE_ENV} is set, but target `"))
            && outcome.ends_with("` does not apply knob overrides")
    }

    /// Under an override, every target of the seed registry fails at its
    /// start: a target that draws cluster settings on the override's text as
    /// it draws them, every other target with the message naming the
    /// variable and the target. No target runs. Every other target also
    /// rejects the override set to the empty text.
    #[cfg(feature = "stateful-all")]
    #[test]
    fn every_target_applies_or_rejects_the_override() {
        let stdout = classify("all", BAD_PIN);
        for target in &crate::seed_gen::TARGETS {
            let outcome = outcome(&stdout, target.name);
            if REJECTING_TARGETS.contains(&target.name) {
                assert!(rejects(outcome), "{}: {outcome}", target.name);
            } else {
                assert!(
                    outcome.starts_with(&format!("{KNOB_OVERRIDE_ENV}={BAD_PIN:?}: ")),
                    "{}: {outcome}",
                    target.name
                );
            }
        }
        let stdout = classify(REJECTING, "");
        for name in REJECTING_TARGETS {
            assert!(
                crate::seed_gen::TARGETS
                    .iter()
                    .any(|target| target.name == name),
                "{name} is not a target"
            );
            let outcome = outcome(&stdout, name);
            assert!(rejects(outcome), "{name} \"\": {outcome}");
        }
    }

    /// The pairwise rows hold every pair of levels of two factors: every
    /// engine knob, the forwarding and skip policies at each of their
    /// liveness-safe values among them, every size but the sync batches,
    /// and each sync engine setting; each row changes [`MAX_CHANGED`] knobs,
    /// all to liveness-safe values.
    #[test]
    fn the_knobs_pairwise_rows_hold_every_pair_of_ends() {
        let factors = pairwise_factors();
        let knobs: Vec<GlueKnob> = factors
            .iter()
            .filter_map(|factor| match factor {
                Factor::Knob(knob) => Some(*knob),
                _ => None,
            })
            .collect();
        assert_eq!(knobs, GlueKnob::ALL);
        assert_eq!(
            Factor::Knob(GlueKnob::SkipPolicy).levels(),
            GlueKnob::SkipPolicy.counts().0 as usize
        );
        let rows = pairwise_rows();
        for row in &rows {
            assert!(row.settings().is_liveness_safe(), "{row}");
            assert_eq!(row.knobs.changed().count(), MAX_CHANGED, "{row}");
            for index in 0..super::super::sizes::Sizes::NAMES.len() {
                if !pairwise_sizes().contains(&index) {
                    assert!(!row.sizes.is_smallest(index), "{row}");
                }
            }
        }
        for (i, a) in factors.iter().enumerate() {
            for b in &factors[i + 1..] {
                for x in 0..a.levels() {
                    for y in 0..b.levels() {
                        assert!(
                            rows.iter()
                                .any(|row| row.level(*a) == Some(x) && row.level(*b) == Some(y)),
                            "{a:?}={x} {b:?}={y}"
                        );
                    }
                }
            }
        }
    }

    fn picks(knob: GlueKnob) -> Vec<Pick> {
        let (safe, risky) = knob.counts();
        let mut picks = vec![Pick::Default];
        picks.extend((0..safe).map(Pick::Safe));
        picks.extend((0..risky).map(Pick::Aggressive));
        picks
    }

    fn term(length: u32) -> TermLength {
        TermLength::new(NZU32!(length))
    }

    fn base(term_length: TermLength) -> PipelineConfig {
        PipelineConfig {
            handoff: Handoff::Wait,
            optimistic_views: ViewDelta::new(u64::from(term_length.get() > 1)),
            branch_key: false,
        }
    }

    #[test]
    fn every_timer_combination_keeps_the_engine_timeout_rules() {
        for leader in picks(GlueKnob::LeaderTimeout) {
            for gap in picks(GlueKnob::CertificationGap) {
                for retry in picks(GlueKnob::TimeoutRetry) {
                    for margin in picks(GlueKnob::SkipMargin) {
                        for skip in picks(GlueKnob::SkipPolicy) {
                            let knobs = EngineKnobs::DEFAULT
                                .with(GlueKnob::LeaderTimeout, leader)
                                .with(GlueKnob::CertificationGap, gap)
                                .with(GlueKnob::TimeoutRetry, retry)
                                .with(GlueKnob::SkipMargin, margin)
                                .with(GlueKnob::SkipPolicy, skip);
                            assert!(!knobs.leader_timeout().is_zero());
                            assert!(knobs.certification_timeout() > knobs.leader_timeout());
                            assert!(!knobs.timeout_retry().is_zero());
                            if let SkipPolicy::Enabled { timeout, .. } = knobs.skip() {
                                assert!(timeout > knobs.certification_timeout());
                                assert!(timeout > knobs.timeout_retry());
                            }
                            assert!(knobs.term_stall_timeout() >= TERM_STALL_TIMEOUT);
                            assert!(
                                knobs.term_stall_timeout()
                                    >= knobs.certification_timeout() * TERM_STALL_CERTIFICATIONS
                            );
                        }
                    }
                }
            }
        }
        for knob in GlueKnob::ALL {
            for pick in picks(knob) {
                let knobs = EngineKnobs::DEFAULT.with(knob, pick);
                assert!(!knobs.fetch_timeout().is_zero());
                assert!(!knobs.fetch_retry_delay().is_zero());
                assert!(!knobs.resolver_timeout().is_zero());
                assert!(!knobs.resolver_retry().is_zero());
                assert!(!knobs.view_retention().is_zero());
                assert_eq!(
                    knobs.is_liveness_safe(),
                    !matches!(pick, Pick::Aggressive(_)),
                    "{knob}"
                );
            }
        }
    }

    /// The settings' stream tags differ from each other and from the tag of
    /// every other stream and input fallback this crate seeds from the tape.
    #[test]
    fn the_settings_tags_are_their_own() {
        use crate::stateful::{
            framing::{ConfigExtension as _, PROBE_TAPE_TAG, TAPE_PAD_TAG},
            input::{
                DatabaseExt, DbSyncExt, ProbeHeaderExt, PruneExt, RestartsExt, RunBaseExt,
                StateSyncExt, TwinsExt,
            },
            sizes::SIZES_TAG,
            stack::PIPELINE_TAG,
            storage_io::GLUE_STORAGE_IO_TAG,
        };
        #[allow(unused_mut)]
        let mut others = vec![
            RunBaseExt::FALLBACK_TAG,
            DatabaseExt::FALLBACK_TAG,
            PruneExt::<false>::FALLBACK_TAG,
            RestartsExt::FALLBACK_TAG,
            TwinsExt::FALLBACK_TAG,
            StateSyncExt::FALLBACK_TAG,
            DbSyncExt::FALLBACK_TAG,
            ProbeHeaderExt::FALLBACK_TAG,
            TAPE_PAD_TAG,
            PROBE_TAPE_TAG,
            PIPELINE_TAG,
            SIZES_TAG,
            GLUE_STORAGE_IO_TAG,
        ];
        #[cfg(feature = "stateful-cert-mock-rollback-db")]
        others.push(crate::stateful::rollback::ROLLBACK_TAG);
        #[cfg(feature = "stateful-cert-mock-multi-epoch")]
        others.push(crate::stateful::multi_epoch::MultiEpochExt::FALLBACK_TAG);
        #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
        others.push(
            <crate::stateful::net_faults::NetFaultsExt as crate::stateful::framing::PlanExtension>::FALLBACK_TAG,
        );
        assert_ne!(GLUE_KNOBS_TAG, GLUE_HETERO_TAG);
        for tag in others {
            assert!(
                ![GLUE_KNOBS_TAG, GLUE_HETERO_TAG].contains(&tag),
                "{tag:#04x}"
            );
        }
    }

    #[test]
    fn the_defaults_are_the_stack_constants() {
        let knobs = ClusterSettings::DEFAULT.knobs();
        assert!(knobs.is_default());
        assert_eq!(knobs.leader_timeout(), stack::LEADER_TIMEOUT);
        assert_eq!(knobs.certification_timeout(), stack::CERTIFICATION_TIMEOUT);
        assert_eq!(knobs.timeout_retry(), stack::TIMEOUT_RETRY);
        assert!(matches!(
            knobs.skip(),
            SkipPolicy::Enabled {
                timeout,
                budget: SkipBudget::Participants,
            } if timeout == stack::SKIP_TIMEOUT
        ));
        assert_eq!(knobs.fetch_timeout(), stack::FETCH_TIMEOUT);
        assert_eq!(knobs.fetch_retry_delay(), stack::FETCH_TIMEOUT);
        assert_eq!(knobs.resolver_timeout(), stack::RESOLVER_TIMEOUT);
        assert_eq!(knobs.resolver_retry(), stack::RESOLVER_RETRY);
        assert_eq!(knobs.view_retention(), stack::VIEW_RETENTION);
        assert_eq!(knobs.view_retention(), ViewDelta::new(10));
        assert!(matches!(knobs.forward().policy(), ForwardPolicy::Disabled));
        assert!(!knobs.track_historical_votes());
        assert_eq!(knobs.term_stall_timeout(), TERM_STALL_TIMEOUT);
        assert_eq!(knobs.scale_pct(), 100);
        assert_eq!(
            ClusterSettings::DEFAULT.window_scale(),
            WindowScale::DEFAULT
        );
        assert_eq!(WindowScale::DEFAULT.pct(), 100);
        assert!(ClusterSettings::DEFAULT.is_liveness_safe());
        assert_eq!(
            ClusterSettings::DEFAULT.to_string(),
            "knobs=default hetero=default"
        );
        for length in 1..=MAX_TERM_LENGTH {
            let base = base(term(length));
            for node in ClusterSettings::DEFAULT.nodes(base, term(length)) {
                assert_eq!(node, NodeSettings::baseline(base));
            }
        }
    }

    #[test]
    fn an_empty_tape_draws_the_defaults() {
        assert_eq!(ClusterSettings::draw(&[]), ClusterSettings::DEFAULT);
    }

    #[test]
    fn draws_cover_every_class_and_stay_in_their_rows() {
        let mut classes = BTreeSet::new();
        let mut hetero = BTreeSet::new();
        for seed in 0..512u32 {
            let tape = seed.to_le_bytes();
            let settings = ClusterSettings::draw(&tape);
            assert_eq!(settings, ClusterSettings::draw(&tape));
            let knobs = settings.knobs();
            let changed = knobs.changed().count();
            assert!(changed <= MAX_CHANGED);
            classes.insert((knobs.is_default(), knobs.is_liveness_safe()));
            hetero.insert(format!("{:?}", settings.hetero().mode));
            let text = settings.to_string();
            assert_eq!(text.matches(' ').count(), 1, "{text}");
        }
        assert_eq!(classes.len(), 3, "{classes:?}");
        assert_eq!(hetero.len(), 3, "{hetero:?}");
    }

    #[test]
    fn every_pattern_varies_the_nodes_it_picks() {
        for pattern in Pattern::ALL {
            for salt in 0..SALTS {
                for length in 1..=MAX_TERM_LENGTH {
                    let term_length = term(length);
                    let base = base(term_length);
                    let plan = HeteroPlan::new(HeteroMode::LivenessSafe, ALL_AXES, pattern, salt);
                    let settings = ClusterSettings::new(EngineKnobs::DEFAULT, plan);
                    let baseline = settings.cluster_node(base);
                    let nodes = settings.nodes(base, term_length);
                    let picked: Vec<usize> = (0..nodes.len())
                        .filter(|index| plan.shift(*index).is_some())
                        .collect();
                    let expected = match pattern {
                        Pattern::Outlier => 1,
                        Pattern::SplitHalf | Pattern::LeaderSkew => 2,
                        Pattern::AllDistinct => 4,
                    };
                    assert_eq!(picked.len(), expected, "{pattern:?}");
                    for (index, node) in nodes.iter().enumerate() {
                        assert!(node.optimistic_views.get() <= length as u64 + LOOKAHEAD_OVERHANG);
                        if picked.contains(&index) {
                            assert_ne!(*node, baseline, "{pattern:?} {salt} {index}");
                            assert_ne!(node.handoff, base.handoff);
                        } else {
                            assert_eq!(*node, baseline);
                        }
                    }
                    let distinct: BTreeSet<_> =
                        nodes.iter().map(|node| format!("{node:?}")).collect();
                    assert!(distinct.len() >= 2, "{pattern:?} {salt}");
                    if matches!(pattern, Pattern::AllDistinct) && length == MAX_TERM_LENGTH {
                        let views: BTreeSet<u64> = nodes
                            .iter()
                            .map(|node| node.optimistic_views.get())
                            .collect();
                        assert_eq!(views.len(), nodes.len());
                    }
                }
            }
        }
    }

    #[test]
    fn an_aggressive_pick_is_never_liveness_safe() {
        for knob in &GlueKnob::ALL[..AGGRESSIVE_KNOBS] {
            let (_, risky) = knob.counts();
            for index in 0..risky {
                let knobs = EngineKnobs::DEFAULT.with(*knob, Pick::Aggressive(index));
                let settings = ClusterSettings::new(knobs, HeteroPlan::DEFAULT);
                assert!(!settings.is_liveness_safe());
                assert!(!settings.window_scale().is_liveness_safe());
                assert_eq!(settings.window_scale().pct(), 100);
                assert!(knobs.to_string().starts_with("knobs=aggressive["));
            }
        }
        for pattern in Pattern::ALL {
            for axes in 1..=ALL_AXES {
                for salt in 0..SALTS {
                    let plan = HeteroPlan::new(HeteroMode::Aggressive, axes, pattern, salt);
                    let settings = ClusterSettings::new(EngineKnobs::DEFAULT, plan);
                    assert!(!settings.is_liveness_safe());
                    let aggressive = (0..NUM_IDENTITIES as usize).any(|index| {
                        !plan
                            .node(index, term(1), NodeSettings::baseline(base(term(1))))
                            .knobs
                            .is_liveness_safe()
                    });
                    assert!(aggressive, "{plan}");
                }
            }
        }
    }

    /// Every combination of liveness-safe timer, fetch, resolver and skip
    /// values a node can hold gets a scale that stretches each default part
    /// of a window (a recovery cycle, one height, a resolver round and a
    /// fetch round) to at least that part under the node's own knobs, and the
    /// slowest combination reaches [`MAX_SCALE_PCT`].
    #[test]
    fn the_slowest_liveness_safe_node_sets_the_cap() {
        let mut nodes = vec![EngineKnobs::DEFAULT];
        for knob in TIMER_KNOBS {
            let (safe, _) = knob.counts();
            nodes = nodes
                .into_iter()
                .flat_map(|node| {
                    std::iter::once(Pick::Default)
                        .chain((0..safe).map(Pick::Safe))
                        .map(move |pick| node.with(knob, pick))
                })
                .collect();
        }
        type Part = fn(&EngineKnobs) -> Duration;
        let parts: [(&str, Part); 4] = [
            ("recovery cycle", EngineKnobs::recovery_cycle),
            ("height", EngineKnobs::per_height),
            ("resolver round", EngineKnobs::resolver_round),
            ("fetch round", EngineKnobs::fetch_round),
        ];
        let default = EngineKnobs::DEFAULT;
        let mut largest = 100;
        for node in &nodes {
            assert!(node.is_liveness_safe(), "{node}");
            let scale = WindowScale::new(true, node.scale_pct());
            for (name, part) in parts {
                assert!(
                    scale.scale_window(part(&default)) >= part(node),
                    "{name} of {node} at {}%",
                    scale.pct()
                );
            }
            largest = largest.max(scale.pct());
        }
        assert_eq!(largest, MAX_SCALE_PCT);
    }

    /// From the defaults, a slower liveness-safe value of one timer never
    /// shrinks the scale, no such value reaches the cap, and some value
    /// stretches. The slowest node of a run scales it: [`WindowScale::of`]
    /// takes the largest factor wherever that node sits, and every per-node
    /// plan scales by its slowest node, which in some plan is slower than the
    /// run's own knobs.
    #[test]
    fn window_scale_stretches_liveness_safe_windows_monotonically() {
        let mut stretched = false;
        for knob in &TIMER_KNOBS[..AGGRESSIVE_TIMERS] {
            let (safe, _) = knob.counts();
            let mut scales: Vec<(Duration, u32)> = std::iter::once(Pick::Default)
                .chain((0..safe).map(Pick::Safe))
                .map(|pick| {
                    let KnobValue::Time(value) = knob.value(pick) else {
                        panic!("{knob} is a timer");
                    };
                    (value, EngineKnobs::DEFAULT.with(*knob, pick).scale_pct())
                })
                .collect();
            scales.sort();
            for pair in scales.windows(2) {
                assert!(pair[0].1 <= pair[1].1, "{knob}: {scales:?}");
            }
            assert!(
                scales.iter().all(|(_, pct)| *pct < MAX_SCALE_PCT),
                "{knob}: {scales:?}"
            );
            stretched |= scales.iter().any(|(_, pct)| *pct > 100);
        }
        assert!(stretched);

        let slow = ClusterSettings::SLOW.knobs();
        assert!(slow.scale_pct() > 100);
        let baseline = NodeSettings::baseline(base(term(1)));
        for position in 0..NUM_IDENTITIES as usize {
            let mut nodes = [baseline; NUM_IDENTITIES as usize];
            nodes[position].knobs = slow;
            let scale = WindowScale::of(&nodes);
            assert!(scale.is_liveness_safe());
            assert_eq!(scale.pct(), slow.scale_pct(), "{position}");
        }

        let mut slower_than_the_run = false;
        for pattern in Pattern::ALL {
            for salt in 0..SALTS {
                let plan = HeteroPlan::new(HeteroMode::LivenessSafe, TIMERS, pattern, salt);
                let settings = ClusterSettings::new(EngineKnobs::DEFAULT, plan);
                let slowest_node = settings
                    .nodes(base(term(1)), term(1))
                    .iter()
                    .map(|node| node.knobs.scale_pct())
                    .max()
                    .expect("four nodes");
                assert_eq!(settings.window_scale().pct(), slowest_node, "{plan}");
                slower_than_the_run |= slowest_node > settings.knobs().scale_pct();
            }
        }
        assert!(slower_than_the_run);

        assert_eq!(WindowScale::new(false, 200).pct(), 100);
        assert_eq!(WindowScale::new(true, 50).pct(), 100);
        assert_eq!(WindowScale::new(true, u32::MAX).pct(), MAX_SCALE_PCT);
    }

    #[test]
    fn apply_settings_moves_aggressive_runs_to_safety_only() {
        let aggressive = ClusterSettings::new(
            EngineKnobs::DEFAULT.with(GlueKnob::ViewRetention, Pick::Aggressive(1)),
            HeteroPlan::DEFAULT,
        );
        let safe = ClusterSettings::new(
            EngineKnobs::DEFAULT.with(GlueKnob::LeaderTimeout, Pick::Safe(1)),
            HeteroPlan::DEFAULT,
        );
        assert_eq!(
            apply_settings(HealMode::Progress, &aggressive),
            HealMode::SafetyOnly(LivenessSkip::AggressiveKnobs)
        );
        assert_eq!(
            apply_settings(HealMode::Progress, &safe),
            HealMode::Progress
        );
        assert_eq!(
            apply_settings(HealMode::Progress, &ClusterSettings::DEFAULT),
            HealMode::Progress
        );
        for reason in [LivenessSkip::PruneEnabled, LivenessSkip::DegradedNetwork] {
            for settings in [aggressive, safe, ClusterSettings::DEFAULT] {
                assert_eq!(
                    apply_settings(HealMode::SafetyOnly(reason), &settings),
                    HealMode::SafetyOnly(reason)
                );
            }
        }
    }

    /// A Twins run's compromised identity runs the run's settings: an
    /// outlier plan that picks it changes no engine, and one that picks
    /// another identity changes that identity's node alone.
    #[test]
    fn the_compromised_identity_runs_the_run_settings() {
        let base = base(term(2));
        let outlier = |mode, axes, salt| {
            ClusterSettings::new(
                EngineKnobs::DEFAULT,
                HeteroPlan::new(mode, axes, Pattern::Outlier, salt),
            )
        };
        for compromised in 0..NUM_IDENTITIES as usize {
            for (mode, axes) in [
                (HeteroMode::LivenessSafe, HANDOFF),
                (HeteroMode::Aggressive, TIMERS),
            ] {
                let picked = outlier(mode, axes, compromised as u8);
                assert_ne!(
                    picked.node(compromised, base, term(2)),
                    picked.cluster_node(base)
                );
                let nodes = picked.twins_nodes(base, term(2), compromised);
                assert!(nodes.iter().all(|node| *node == picked.cluster_node(base)));
                let scale = WindowScale::of(&nodes);
                assert!(scale.is_liveness_safe());
                assert_eq!(scale.pct(), 100);

                let other = (compromised + 1) % NUM_IDENTITIES as usize;
                let elsewhere = outlier(mode, axes, other as u8);
                let nodes = elsewhere.twins_nodes(base, term(2), compromised);
                for (index, node) in nodes.iter().enumerate() {
                    assert_eq!(*node == elsewhere.cluster_node(base), index != other);
                }
                assert_eq!(
                    WindowScale::of(&nodes).is_liveness_safe(),
                    mode == HeteroMode::LivenessSafe
                );
            }
        }
    }

    #[test]
    fn the_constructed_settings_are_liveness_safe_and_stretch_windows() {
        let slow = ClusterSettings::SLOW;
        assert!(slow.is_liveness_safe());
        assert_eq!(slow.window_scale().pct(), 200);
        for node in slow.nodes(base(term(1)), term(1)) {
            assert_eq!(node.knobs.certification_timeout(), Duration::from_secs(1));
        }

        let mixed = ClusterSettings::MIXED;
        assert!(mixed.is_liveness_safe());
        assert!(mixed.window_scale().pct() > 100);
        for length in 2..=MAX_TERM_LENGTH {
            for handoff in HANDOFF_DECISIONS {
                let base = PipelineConfig {
                    handoff,
                    ..base(term(length))
                };
                let nodes = mixed.nodes(base, term(length));
                let handoffs: BTreeSet<String> = nodes
                    .iter()
                    .map(|node| format!("{:?}", node.handoff))
                    .collect();
                assert_eq!(handoffs.len(), HANDOFF_DECISIONS.len(), "{length}");
                let views: BTreeSet<u64> = nodes
                    .iter()
                    .map(|node| node.optimistic_views.get())
                    .collect();
                assert_eq!(views.len(), 3, "{length}");
            }
        }
    }

    #[test]
    fn a_forced_setting_lasts_until_its_guard_drops() {
        let forced = ClusterSettings::new(
            EngineKnobs::DEFAULT.with(GlueKnob::LeaderTimeout, Pick::Safe(0)),
            HeteroPlan::DEFAULT,
        );
        {
            let _forced = force(forced);
            assert_eq!(ClusterSettings::draw(&[]), forced);
            assert_eq!(ClusterSettings::draw(&[1, 2, 3]), forced);
            {
                let _inner = force(ClusterSettings::DEFAULT);
                assert_eq!(ClusterSettings::draw(&[1, 2, 3]), ClusterSettings::DEFAULT);
            }
            assert_eq!(ClusterSettings::draw(&[1, 2, 3]), forced);
        }
        assert_eq!(ClusterSettings::draw(&[]), ClusterSettings::DEFAULT);
    }

    /// Every knob vector and every per-node plan a run prints replays as
    /// itself through the override, whatever was drawn before it.
    #[test]
    fn the_override_replays_every_printed_setting() {
        let drawn = ClusterSettings::MIXED;
        for knob in GlueKnob::ALL {
            for pick in picks(knob) {
                let settings = ClusterSettings::new(
                    EngineKnobs::DEFAULT.with(knob, pick),
                    HeteroPlan::DEFAULT,
                );
                let replayed = KnobOverride::parse(&settings.to_string())
                    .unwrap_or_else(|error| panic!("{settings}: {error}"));
                assert_eq!(replayed.apply(drawn), settings, "{settings}");
            }
        }
        for mode in [HeteroMode::LivenessSafe, HeteroMode::Aggressive] {
            for axes in 1..=ALL_AXES {
                for pattern in Pattern::ALL {
                    for salt in [0, 17, SALTS - 1] {
                        let settings = ClusterSettings::new(
                            ClusterSettings::SLOW.knobs(),
                            HeteroPlan::new(mode, axes, pattern, salt),
                        );
                        let replayed = KnobOverride::parse(&settings.to_string())
                            .unwrap_or_else(|error| panic!("{settings}: {error}"));
                        assert_eq!(replayed.apply(drawn), settings, "{settings}");
                    }
                }
            }
        }
    }

    /// A single knob replaces that knob alone, after what came before it, and
    /// an empty override changes nothing.
    #[test]
    fn the_override_pins_one_knob() {
        let drawn = ClusterSettings::MIXED;
        let pinned = KnobOverride::parse("leader_timeout=150ms skip=participants+track")
            .expect("valid override")
            .apply(drawn);
        assert_eq!(
            pinned.knobs(),
            drawn
                .knobs()
                .with(GlueKnob::LeaderTimeout, Pick::Safe(0))
                .with(GlueKnob::SkipPolicy, Pick::Safe(0))
        );
        assert_eq!(pinned.hetero(), drawn.hetero());
        let reset = KnobOverride::parse("knobs=default leader_timeout=default fetch_timeout=20ms")
            .expect("valid override")
            .apply(drawn);
        assert_eq!(
            reset,
            ClusterSettings::new(
                EngineKnobs::DEFAULT.with(GlueKnob::FetchTimeout, Pick::Aggressive(0)),
                drawn.hetero()
            )
        );
        assert!(!reset.is_liveness_safe());
        let empty = KnobOverride::parse("  ").expect("valid override");
        assert_eq!(empty, KnobOverride::default());
        assert_eq!(empty.apply(drawn), drawn);
    }

    /// An override names a knob, a value, a class, an axis, a pattern and a
    /// salt the registry has, or it is rejected with the part it got wrong.
    #[test]
    fn an_invalid_override_is_rejected() {
        for (text, error) in [
            ("leader_timeout", "is not name=value"),
            ("leader=150ms", "names no knob"),
            ("leader_timeout=151ms", "is no value of leader_timeout"),
            (
                "knobs=liveness_safe[leader_timeout=20ms]",
                "but holds aggressive values",
            ),
            (
                "knobs=aggressive[leader_timeout=150ms]",
                "but holds liveness_safe values",
            ),
            ("knobs=liveness_safe", "is neither default nor class[...]"),
            ("knobs=liveness_safe[]", "is not as the vector prints"),
            (
                "knobs=liveness_safe[leader_timeout=250ms]",
                "is not as the vector prints",
            ),
            (
                "knobs=liveness_safe[leader_timeout=500ms,,]",
                "is not as the vector prints",
            ),
            (
                "knobs=liveness_safe[fetch_timeout=1000ms,leader_timeout=500ms]",
                "is not as the vector prints",
            ),
            (
                "hetero=safe[axes=timers,pat=split]",
                "is neither default nor class",
            ),
            ("hetero=safe[axes=clock,pat=split,salt=1]", "names no axis"),
            (
                "hetero=safe[axes=timers,pat=ring,salt=1]",
                "names no pattern",
            ),
            (
                "hetero=safe[axes=timers,pat=split,salt=64]",
                "is no salt below 64",
            ),
            (
                "hetero=aggressive[axes=lookahead,pat=split,salt=1]",
                "is not as the plan prints",
            ),
        ] {
            let rejected = KnobOverride::parse(text).expect_err(text);
            assert!(rejected.contains(error), "{text}: {rejected}");
        }
    }

    /// The summary names every knob of every node with the value it resolved
    /// to, then the node's lookahead and handoff decision.
    #[test]
    fn the_summary_names_every_resolved_setting() {
        let nodes = ClusterSettings::MIXED.nodes(base(term(3)), term(3));
        let summary = resolved_summary(&nodes);
        let entries: Vec<&str> = summary.split(' ').collect();
        assert_eq!(entries.len(), nodes.len(), "{summary}");
        for (index, (entry, node)) in entries.into_iter().zip(&nodes).enumerate() {
            let fields = entry
                .strip_prefix(&format!("node{index}["))
                .and_then(|entry| entry.strip_suffix(']'))
                .unwrap_or_else(|| panic!("{entry}"));
            let fields: Vec<&str> = fields.split(',').collect();
            assert_eq!(fields.len(), KNOB_COUNT + 2, "{entry}");
            for (field, knob) in fields.iter().zip(GlueKnob::ALL) {
                assert_eq!(
                    *field,
                    format!("{knob}={}", knob.value(node.knobs.pick(knob))),
                    "{entry}"
                );
            }
            assert_eq!(
                fields[KNOB_COUNT],
                format!("lookahead={}", node.optimistic_views.get())
            );
            assert!(fields[KNOB_COUNT + 1].starts_with("handoff="), "{entry}");
        }
        assert!(
            summary.starts_with("node0[leader_timeout=500ms,"),
            "{summary}"
        );
        assert_eq!(
            resolved_summary(&ClusterSettings::DEFAULT.nodes(base(term(1)), term(1)))
                .split(' ')
                .count(),
            NUM_IDENTITIES as usize
        );
    }

    /// The sweep covers every knob: the smallest and largest liveness-safe
    /// value of each time and view count, and every liveness-safe policy.
    #[test]
    fn the_extremes_cover_every_knob() {
        let extremes = liveness_safe_extremes();
        for knob in GlueKnob::ALL {
            let (safe, _) = knob.counts();
            let of: Vec<Pick> = extremes
                .iter()
                .filter(|(extreme, _)| *extreme == knob)
                .map(|(_, pick)| *pick)
                .collect();
            let expected = match knob {
                GlueKnob::ForwardPolicy | GlueKnob::SkipPolicy => usize::from(safe),
                _ => 2,
            };
            assert_eq!(of.len(), expected, "{knob}");
            assert!(
                of.iter().all(|pick| matches!(pick, Pick::Safe(_))),
                "{knob}"
            );
            assert!(EngineKnobs::DEFAULT.with(knob, of[0]).is_liveness_safe());
        }
        assert!(extremes.contains(&(GlueKnob::LeaderTimeout, Pick::Safe(0))));
        assert!(extremes.contains(&(GlueKnob::LeaderTimeout, Pick::Safe(1))));
        assert!(extremes.contains(&(GlueKnob::ViewRetention, Pick::Safe(0))));
        assert!(extremes.contains(&(GlueKnob::ViewRetention, Pick::Safe(2))));
        assert!(!extremes.contains(&(GlueKnob::TimeoutRetry, Pick::Safe(1))));
    }

    /// The corners change every time and view count at once, stay
    /// liveness-safe, and the slowest one stretches the windows by the
    /// largest factor.
    #[test]
    fn the_corners_compound_every_timer() {
        let [fastest, slowest, mixed] = liveness_safe_corners();
        for corner in [fastest, slowest, mixed] {
            assert!(corner.is_liveness_safe(), "{corner}");
            for knob in GlueKnob::ALL
                .into_iter()
                .filter(|knob| safe_bounds(*knob).is_some())
            {
                assert_ne!(corner.knobs().pick(knob), Pick::Default, "{corner}");
            }
        }
        assert!(fastest.hetero().is_homogeneous(), "{fastest}");
        assert!(slowest.hetero().is_homogeneous(), "{slowest}");
        assert!(!mixed.hetero().is_homogeneous(), "{mixed}");
        assert_eq!(slowest.window_scale().pct(), MAX_SCALE_PCT, "{slowest}");
        assert!(fastest.window_scale().pct() < MAX_SCALE_PCT, "{fastest}");
    }

    /// The planted unsafe leader timeout replaces the first liveness-safe
    /// value alone, on this thread, until its guard drops.
    #[test]
    fn the_unsafe_leader_timeout_lasts_until_its_guard_drops() {
        let first = EngineKnobs::DEFAULT.with(GlueKnob::LeaderTimeout, Pick::Safe(0));
        let second = EngineKnobs::DEFAULT.with(GlueKnob::LeaderTimeout, Pick::Safe(1));
        {
            let _planted = plant_unsafe_leader_timeout();
            assert_eq!(first.leader_timeout(), UNSAFE_LEADER_TIMEOUT);
            assert_eq!(second.leader_timeout(), Duration::from_millis(500));
            assert_eq!(EngineKnobs::DEFAULT.leader_timeout(), stack::LEADER_TIMEOUT);
        }
        assert_eq!(first.leader_timeout(), Duration::from_millis(150));
    }
}
