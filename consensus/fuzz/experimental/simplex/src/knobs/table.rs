//! The knob table: each knob with its default, its one alternative and the reason
//! for the alternative (see `specs/design/knobs.md`).
//!
//! The defaults are the values every engine of the old target runs with
//! ([`commonware_consensus_fuzz_core::EngineSettings::default`] and the two
//! timeouts the old target passes). This file is the only place that names an
//! alternative.

use std::{fmt, num::NonZeroU64, time::Duration};

/// Number of knobs in the table.
pub const KNOB_COUNT: usize = 11;

/// The seed of the shuffled leader order. In the four-participant cluster of the old
/// target, each of the first four terms gets another leader than in the order of
/// the participants.
pub const LEADER_ORDER_SEED: &[u8] = b"_COMMONWARE_CONSENSUS_FUZZ_KNOBS_LEADER_ORDER_0";

/// The two values of one knob: `default` is the value of the old target.
struct Row<T> {
    default: T,
    alternative: T,
}

impl<T: Copy> Row<T> {
    const fn pick(&self, alternative: bool) -> T {
        if alternative {
            self.alternative
        } else {
            self.default
        }
    }
}

// The alternative is the mean time a proposal needs to reach a follower: 10 ms of
// proposal latency and 10 ms of link latency. The timer then fires before the
// proposal in some views and after it in others.
const LEADER_TIMEOUT: Row<Duration> = Row {
    default: Duration::from_secs(1),
    alternative: Duration::from_millis(20),
};

// Certification timeout = leader timeout + this gap, so it stays above the leader
// timeout in every plan. The alternative puts the certification deadline right
// after the leader deadline.
const CERTIFICATION_GAP: Row<Duration> = Row {
    default: Duration::from_secs(1),
    alternative: Duration::from_millis(1),
};

// An engine that is stuck in a view repeats its nullify vote many times a second.
const TIMEOUT_RETRY: Row<Duration> = Row {
    default: Duration::from_secs(10),
    alternative: Duration::from_millis(10),
};

// The only other value of the skip policy.
const SKIP_ENABLED: Row<bool> = Row {
    default: true,
    alternative: false,
};

// `None` is the number of participants; the alternative allows one skip.
const SKIP_BUDGET: Row<Option<NonZeroU64>> = Row {
    default: None,
    alternative: Some(NonZeroU64::MIN),
};

// Skip timeout = max(certification timeout, timeout retry) + this margin, so it
// stays above both in every plan. The alternative puts the skip deadline right
// after the other two deadlines.
const SKIP_MARGIN: Row<Duration> = Row {
    default: Duration::from_secs(1),
    alternative: Duration::from_millis(1),
};

// About one round trip on the simulated link (10 ms each way, 1 ms jitter): a
// request can time out before a slow peer answers.
const FETCH_TIMEOUT: Row<Duration> = Row {
    default: Duration::from_secs(1),
    alternative: Duration::from_millis(20),
};

// The smallest legal value: a retry at once.
const FETCH_RETRY_DELAY: Row<Duration> = Row {
    default: Duration::from_millis(100),
    alternative: Duration::ZERO,
};

// The smallest legal value: one view.
const VIEW_RETENTION: Row<u64> = Row {
    default: 10,
    alternative: 1,
};

// The only other value of historical-vote tracking.
const HISTORICAL_VOTES: Row<bool> = Row {
    default: false,
    alternative: true,
};

// The round-robin rotation in the order that `LEADER_ORDER_SEED` shuffles.
const LEADER_ORDER: Row<LeaderOrder> = Row {
    default: LeaderOrder::Participants,
    alternative: LeaderOrder::Shuffled,
};

/// One knob of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Knob {
    /// How long an engine waits for the leader's proposal.
    LeaderTimeout,
    /// The certification timeout minus the leader timeout.
    CertificationGap,
    /// How long an engine stuck in a view waits before it broadcasts its nullify again.
    TimeoutRetry,
    /// Whether an engine may skip a silent leader.
    SkipPolicy,
    /// How many unfinalized terms an engine may skip.
    SkipBudget,
    /// The skip timeout minus the larger of the certification timeout and the timeout retry.
    SkipMargin,
    /// How long an engine waits for a peer to answer a fetch.
    FetchTimeout,
    /// How long an engine waits before it retries an unresolved fetch.
    FetchRetryDelay,
    /// How many views below the finalized tip an engine keeps.
    ViewRetention,
    /// Whether an engine keeps every recorded vote until its round is pruned.
    HistoricalVotes,
    /// The order of the round-robin leader rotation.
    LeaderOrder,
}

impl Knob {
    /// Every knob, in the order of the table.
    pub const ALL: [Self; KNOB_COUNT] = [
        Self::LeaderTimeout,
        Self::CertificationGap,
        Self::TimeoutRetry,
        Self::SkipPolicy,
        Self::SkipBudget,
        Self::SkipMargin,
        Self::FetchTimeout,
        Self::FetchRetryDelay,
        Self::ViewRetention,
        Self::HistoricalVotes,
        Self::LeaderOrder,
    ];

    /// The position of the knob in [`Self::ALL`].
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The name of the knob in the report: lowercase, words joined by `_`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::LeaderTimeout => "leader_timeout",
            Self::CertificationGap => "certification_gap",
            Self::TimeoutRetry => "timeout_retry",
            Self::SkipPolicy => "skip_policy",
            Self::SkipBudget => "skip_budget",
            Self::SkipMargin => "skip_margin",
            Self::FetchTimeout => "fetch_timeout",
            Self::FetchRetryDelay => "fetch_retry_delay",
            Self::ViewRetention => "view_retention",
            Self::HistoricalVotes => "historical_votes",
            Self::LeaderOrder => "leader_order",
        }
    }

    /// The value of the knob in the old target.
    pub fn default_value(self) -> KnobValue {
        KnobValues::of(&[false; KNOB_COUNT]).get(self)
    }

    /// The one other value of the knob.
    pub fn alternative(self) -> KnobValue {
        KnobValues::of(&[true; KNOB_COUNT]).get(self)
    }
}

impl fmt::Display for Knob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The order of the round-robin leader rotation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LeaderOrder {
    /// The order of the participants.
    Participants,
    /// The order that [`LEADER_ORDER_SEED`] shuffles.
    Shuffled,
}

/// The value of one knob. Its [`fmt::Display`] text is the value in the report and
/// holds no space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KnobValue {
    /// A timer or a part of a timer.
    Time(Duration),
    /// The skip policy: `true` when skips are enabled.
    Skip(bool),
    /// The skip budget: `None` is the number of participants.
    Budget(Option<NonZeroU64>),
    /// A number of views.
    Views(u64),
    /// Historical-vote tracking: `true` when on.
    Tracking(bool),
    /// The leader order.
    Order(LeaderOrder),
}

impl fmt::Display for KnobValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Time(duration) => write!(f, "{duration:?}"),
            Self::Skip(true) => f.write_str("enabled"),
            Self::Skip(false) => f.write_str("disabled"),
            Self::Budget(None) => f.write_str("participants"),
            Self::Budget(Some(budget)) => write!(f, "{budget}"),
            Self::Views(views) => write!(f, "{views}"),
            Self::Tracking(true) => f.write_str("on"),
            Self::Tracking(false) => f.write_str("off"),
            Self::Order(LeaderOrder::Participants) => f.write_str("participants"),
            Self::Order(LeaderOrder::Shuffled) => f.write_str("shuffled"),
        }
    }
}

/// The value of every knob in one plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KnobValues {
    /// The leader timeout of the engine.
    pub leader_timeout: Duration,
    /// The certification timeout minus the leader timeout.
    pub certification_gap: Duration,
    /// The time between two nullify votes of an engine stuck in a view.
    pub timeout_retry: Duration,
    /// Whether the skip policy is enabled.
    pub skip_enabled: bool,
    /// The skip budget: `None` is the number of participants, `Some(n)` a fixed
    /// number. No effect when the skip policy is disabled.
    pub skip_budget: Option<NonZeroU64>,
    /// The skip timeout minus the larger of the certification timeout and the
    /// timeout retry. No effect when the skip policy is disabled.
    pub skip_margin: Duration,
    /// The time a fetch request waits for an answer.
    pub fetch_timeout: Duration,
    /// The delay before a failed fetch is retried.
    pub fetch_retry_delay: Duration,
    /// The view retention of the engine, in views.
    pub view_retention: u64,
    /// Whether the engine tracks historical votes.
    pub historical_votes: bool,
    /// The leader order of the elector.
    pub leader_order: LeaderOrder,
}

impl KnobValues {
    /// The values of a plan: the alternative of knob `k` where
    /// `alternatives[k.index()]` is true, its default elsewhere.
    pub fn of(alternatives: &[bool; KNOB_COUNT]) -> Self {
        let pick = |knob: Knob| alternatives[knob.index()];
        Self {
            leader_timeout: LEADER_TIMEOUT.pick(pick(Knob::LeaderTimeout)),
            certification_gap: CERTIFICATION_GAP.pick(pick(Knob::CertificationGap)),
            timeout_retry: TIMEOUT_RETRY.pick(pick(Knob::TimeoutRetry)),
            skip_enabled: SKIP_ENABLED.pick(pick(Knob::SkipPolicy)),
            skip_budget: SKIP_BUDGET.pick(pick(Knob::SkipBudget)),
            skip_margin: SKIP_MARGIN.pick(pick(Knob::SkipMargin)),
            fetch_timeout: FETCH_TIMEOUT.pick(pick(Knob::FetchTimeout)),
            fetch_retry_delay: FETCH_RETRY_DELAY.pick(pick(Knob::FetchRetryDelay)),
            view_retention: VIEW_RETENTION.pick(pick(Knob::ViewRetention)),
            historical_votes: HISTORICAL_VOTES.pick(pick(Knob::HistoricalVotes)),
            leader_order: LEADER_ORDER.pick(pick(Knob::LeaderOrder)),
        }
    }

    /// The value of `knob`.
    pub const fn get(&self, knob: Knob) -> KnobValue {
        match knob {
            Knob::LeaderTimeout => KnobValue::Time(self.leader_timeout),
            Knob::CertificationGap => KnobValue::Time(self.certification_gap),
            Knob::TimeoutRetry => KnobValue::Time(self.timeout_retry),
            Knob::SkipPolicy => KnobValue::Skip(self.skip_enabled),
            Knob::SkipBudget => KnobValue::Budget(self.skip_budget),
            Knob::SkipMargin => KnobValue::Time(self.skip_margin),
            Knob::FetchTimeout => KnobValue::Time(self.fetch_timeout),
            Knob::FetchRetryDelay => KnobValue::Time(self.fetch_retry_delay),
            Knob::ViewRetention => KnobValue::Views(self.view_retention),
            Knob::HistoricalVotes => KnobValue::Tracking(self.historical_votes),
            Knob::LeaderOrder => KnobValue::Order(self.leader_order),
        }
    }

    /// The values that an engine gets from these knobs. The two timeouts that are
    /// sums are computed here:
    ///
    /// - certification timeout = leader timeout + certification gap;
    /// - skip timeout = max(certification timeout, timeout retry) + skip margin.
    pub fn engine(&self) -> EngineKnobs {
        let certification_timeout = self.leader_timeout + self.certification_gap;
        EngineKnobs {
            leader_timeout: self.leader_timeout,
            certification_timeout,
            timeout_retry: self.timeout_retry,
            skip: if self.skip_enabled {
                Skip::Enabled {
                    timeout: certification_timeout.max(self.timeout_retry) + self.skip_margin,
                    budget: self.skip_budget,
                }
            } else {
                Skip::Disabled
            },
            fetch_timeout: self.fetch_timeout,
            fetch_retry_delay: self.fetch_retry_delay,
            view_retention: self.view_retention,
            track_historical_votes: self.historical_votes,
            leader_order: self.leader_order,
        }
    }
}

/// The skip policy an engine runs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Skip {
    /// No skips.
    Disabled,
    /// Skips after `timeout`, at most `budget` unfinalized terms (`None`: the number
    /// of participants).
    Enabled {
        /// The skip timeout.
        timeout: Duration,
        /// The skip budget: `None` is the number of participants, `Some(n)` a
        /// fixed number.
        budget: Option<NonZeroU64>,
    },
}

/// The engine values that come from a plan. Every honest engine of a run gets
/// the same ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EngineKnobs {
    /// The leader timeout.
    pub leader_timeout: Duration,
    /// The certification timeout: the leader timeout plus the certification gap.
    pub certification_timeout: Duration,
    /// The timeout retry.
    pub timeout_retry: Duration,
    /// The skip policy, with the skip timeout and budget when it is enabled.
    pub skip: Skip,
    /// The fetch timeout.
    pub fetch_timeout: Duration,
    /// The fetch retry delay.
    pub fetch_retry_delay: Duration,
    /// The view retention, in views.
    pub view_retention: u64,
    /// Whether the engine tracks historical votes.
    pub track_historical_votes: bool,
    /// The leader order of the elector.
    pub leader_order: LeaderOrder,
}

/// A plan: for each knob, whether it holds its alternative, and its value.
///
/// A plan is made only by [`KnobPlan::of`] and by the decoder of the new target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KnobPlan {
    alternatives: [bool; KNOB_COUNT],
    /// The value of every knob in this plan.
    pub values: KnobValues,
}

impl KnobPlan {
    /// The plan that holds the alternative of each knob in `alternatives` and the
    /// default of every other knob. `KnobPlan::of(&[])` is the plan with every default.
    pub fn of(alternatives: &[Knob]) -> Self {
        let mut chosen = [false; KNOB_COUNT];
        for knob in alternatives {
            chosen[knob.index()] = true;
        }
        Self::from_flags(chosen)
    }

    /// The plan with the alternative of knob `k` where `chosen[k.index()]` is true.
    pub(crate) fn from_flags(chosen: [bool; KNOB_COUNT]) -> Self {
        Self {
            alternatives: chosen,
            values: KnobValues::of(&chosen),
        }
    }

    /// Whether the plan holds the alternative of `knob`.
    pub const fn holds(&self, knob: Knob) -> bool {
        self.alternatives[knob.index()]
    }

    /// The value of `knob` in this plan.
    pub const fn value(&self, knob: Knob) -> KnobValue {
        self.values.get(knob)
    }

    /// The knobs that hold their alternative, in table order.
    pub fn changed(&self) -> Vec<Knob> {
        Knob::ALL
            .into_iter()
            .filter(|knob| self.holds(*knob))
            .collect()
    }

    /// Whether every knob holds its default.
    pub fn is_default(&self) -> bool {
        !self.alternatives.contains(&true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_alternative_differs_from_its_default() {
        for knob in Knob::ALL {
            assert_ne!(knob.default_value(), knob.alternative(), "{knob}");
            assert_eq!(Knob::ALL[knob.index()], knob);
        }
    }

    #[test]
    fn defaults_are_the_old_target_engine_values() {
        let engine = KnobPlan::of(&[]).values.engine();
        assert_eq!(engine.leader_timeout, Duration::from_secs(1));
        assert_eq!(engine.certification_timeout, Duration::from_secs(2));
        assert_eq!(engine.timeout_retry, Duration::from_secs(10));
        assert_eq!(
            engine.skip,
            Skip::Enabled {
                timeout: Duration::from_secs(11),
                budget: None,
            }
        );
        assert_eq!(engine.fetch_timeout, Duration::from_secs(1));
        assert_eq!(engine.fetch_retry_delay, Duration::from_millis(100));
        assert_eq!(engine.view_retention, 10);
        assert!(!engine.track_historical_votes);
        assert_eq!(engine.leader_order, LeaderOrder::Participants);
    }

    #[test]
    fn every_mix_keeps_the_engine_timeout_rules() {
        for mask in 0u32..(1 << KNOB_COUNT) {
            let chosen = core::array::from_fn(|k| mask & (1 << k) != 0);
            let engine = KnobPlan::from_flags(chosen).values.engine();
            assert!(engine.leader_timeout > Duration::ZERO);
            assert!(engine.certification_timeout > engine.leader_timeout);
            assert!(engine.timeout_retry > Duration::ZERO);
            assert!(engine.fetch_timeout > Duration::ZERO);
            assert!(engine.view_retention > 0);
            if let Skip::Enabled { timeout, .. } = engine.skip {
                assert!(timeout > engine.certification_timeout);
                assert!(timeout > engine.timeout_retry);
            }
        }
    }

    #[test]
    fn values_have_no_space() {
        for knob in Knob::ALL {
            for value in [knob.default_value(), knob.alternative()] {
                assert!(!value.to_string().contains(' '), "{knob}={value}");
            }
        }
    }
}
