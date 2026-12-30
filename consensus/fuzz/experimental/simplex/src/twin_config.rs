//! Twins campaign whose secondary half runs other legal settings.
//!
//! The run is the TwinsCampaign run of [`crate::TwinsCampaign`]: two correct
//! engines share one key and three correct honest engines form `N4F1C3`. The
//! secondary twin half is built with the [`HalfSettings`] of a [`ConfigPlan`]
//! (timers, retry and skip policy, fetch timing, view retention, lookahead,
//! handoff decision, forwarding policy and historical vote tracking), and the
//! plan also selects the Twins mode and case and may change the run base of
//! every engine (term length, required containers). The primary half and every
//! honest engine keep [`HalfSettings::primary`]. No message is sent, changed or
//! forged by the harness, so the run ends with the existing Twins checks.
//!
//! [`fuzz_twin_terms`] also gives the secondary engine another term length.
//! Term length is consensus-critical in the engine, so that target is kept
//! apart from [`fuzz_twin_config`].

use crate::run_twins_planned;
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{
    Handoff,
    simplex::{ForwardPolicy, SkipBudget, SkipPolicy},
    types::{TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    EngineSettings, FuzzInput, HANDOFF_DECISIONS,
    framing::{FramedInput, catalog},
    knobs::{Knob, KnobOverride, KnobPlan, Pick, reject_override},
    simplex,
};
use commonware_utils::NonZeroDuration;
use std::{
    num::{NonZeroU32, NonZeroU64},
    panic,
    time::Duration,
};

/// Leader timeouts, in milliseconds, selected by the high nibble of byte 0.
const LEADER_MS: [u64; 16] = [
    1, 2, 5, 10, 25, 50, 100, 250, 500, 750, 1_000, 1_500, 2_000, 3_000, 5_000, 9_000,
];
/// Gap from the leader timeout to the certification timeout, in milliseconds,
/// selected by the low nibble of byte 0.
const GAP_MS: [u64; 16] = [
    1, 2, 5, 10, 25, 50, 100, 250, 500, 1_000, 1_500, 2_000, 3_000, 5_000, 7_500, 10_000,
];
/// Certification timeouts stay below the primary's skip timeout (11 s).
const MAX_CERTIFICATION_MS: u64 = 10_999;
/// Base term lengths selected by byte 2, bits 1..0 (`None` keeps the input's).
const BASE_TERMS: [Option<u32>; 4] = [None, Some(2), Some(3), Some(5)];
/// Signed steps selected by a 3-bit field, taken modulo 5.
const STEPS: [i64; 5] = [0, 1, 2, -1, -2];
/// Required containers of a run whose run bit (byte 2, bit 7) is set, at least.
const RUN_CONTAINERS: u64 = 4;
/// Timeout retries, in milliseconds, selected by byte 3, bits 2..0.
const RETRY_MS: [u64; 8] = [10_000, 50, 100, 250, 500, 1_000, 2_000, 5_000];
/// Skip timeout when byte 3, bits 7..5 are zero, in milliseconds.
const SKIP_DEFAULT_MS: u64 = 11_000;
/// Margins above `max(certification, retry)` of the skip timeout, in
/// milliseconds, selected by byte 3, bits 7..5 (values 1 to 7).
const SKIP_MARGIN_MS: [u64; 7] = [1, 10, 100, 500, 1_000, 2_500, 5_000];
/// Fetch timeouts, in milliseconds, selected by byte 4, bits 2..0.
const FETCH_MS: [u64; 8] = [1_000, 50, 200, 500, 1_500, 2_000, 5_000, 15_000];
/// Fetch retry delays, in milliseconds, selected by byte 4, bits 5..3.
const FETCH_RETRY_MS: [u64; 8] = [100, 0, 10, 50, 250, 500, 1_000, 5_000];
/// View retentions selected by byte 4, bits 7..6.
const RETENTION: [u64; 4] = [10, 1, 2, 12];
/// Forwarding policies in the order the forward step rotates through.
const FORWARDS: [ForwardPolicy; 3] = [
    ForwardPolicy::Disabled,
    ForwardPolicy::SilentVoters,
    ForwardPolicy::SilentLeader,
];
/// Largest secondary term length of [`fuzz_twin_terms`].
const MAX_SECONDARY_TERM: u64 = 7;

/// The engine settings one twin half is built with.
///
/// Equality compares every field, including the variant and the values of
/// `skip` and `forward`.
#[derive(Clone, Copy, Debug)]
pub struct HalfSettings {
    /// Leader timeout.
    pub leader_timeout: Duration,
    /// Certification timeout.
    pub certification_timeout: Duration,
    /// Timeout retry.
    pub timeout_retry: Duration,
    /// Skip policy.
    pub skip: SkipPolicy,
    /// Fetch timeout of the resolver.
    pub fetch_timeout: NonZeroDuration,
    /// Fetch retry delay of the resolver.
    pub fetch_retry_delay: Duration,
    /// View retention.
    pub view_retention: ViewDelta,
    /// Forwarding policy.
    pub forward: ForwardPolicy,
    /// Whether the batcher keeps votes after a certificate.
    pub track_historical_votes: bool,
    /// Handoff decision the half's application returns.
    pub handoff: Handoff<()>,
    /// Term length of the half's engine elector.
    pub term_length: TermLength,
    /// Optimistic lookahead of the half's engine elector.
    pub optimistic_views: ViewDelta,
}

/// `(timeout, budget)` of an enabled skip policy, `None` when disabled; a
/// budget of `None` is [`SkipBudget::Participants`].
fn skip_key(skip: SkipPolicy) -> Option<(Duration, Option<NonZeroU64>)> {
    match skip {
        SkipPolicy::Disabled => None,
        SkipPolicy::Enabled { timeout, budget } => Some((
            timeout,
            match budget {
                SkipBudget::Participants => None,
                SkipBudget::Fixed(n) => Some(n),
            },
        )),
    }
}

/// Index of `forward` in [`FORWARDS`].
const fn forward_index(forward: ForwardPolicy) -> usize {
    match forward {
        ForwardPolicy::Disabled => 0,
        ForwardPolicy::SilentVoters => 1,
        ForwardPolicy::SilentLeader => 2,
    }
}

impl PartialEq for HalfSettings {
    fn eq(&self, other: &Self) -> bool {
        self.leader_timeout == other.leader_timeout
            && self.certification_timeout == other.certification_timeout
            && self.timeout_retry == other.timeout_retry
            && skip_key(self.skip) == skip_key(other.skip)
            && self.fetch_timeout == other.fetch_timeout
            && self.fetch_retry_delay == other.fetch_retry_delay
            && self.view_retention == other.view_retention
            && forward_index(self.forward) == forward_index(other.forward)
            && self.track_historical_votes == other.track_historical_votes
            && self.handoff == other.handoff
            && self.term_length == other.term_length
            && self.optimistic_views == other.optimistic_views
    }
}

impl Eq for HalfSettings {}

impl HalfSettings {
    /// The settings of the primary half and of every honest engine of a run of
    /// `input` whose effective term length is `term_length`: leader 1 s,
    /// certification 1.5 s, retry 10 s, skip enabled at 11 s with the
    /// participant budget, fetch 1 s, fetch retry 100 ms, retention 10 views,
    /// `input.forwarding`, no historical votes, `input.handoff`, `term_length`
    /// and `input.optimistic_views`.
    pub fn primary(input: &FuzzInput, term_length: TermLength) -> Self {
        Self {
            leader_timeout: Duration::from_secs(1),
            certification_timeout: Duration::from_millis(1_500),
            timeout_retry: Duration::from_secs(10),
            skip: SkipPolicy::Enabled {
                timeout: Duration::from_millis(SKIP_DEFAULT_MS),
                budget: SkipBudget::Participants,
            },
            fetch_timeout: NonZeroDuration::new_panic(Duration::from_secs(1)),
            fetch_retry_delay: Duration::from_millis(100),
            view_retention: ViewDelta::new(10),
            forward: input.forwarding,
            track_historical_votes: false,
            handoff: input.handoff,
            term_length,
            optimistic_views: input.optimistic_views,
        }
    }

    /// The settings of the engine, a twin half or an honest engine, in slot
    /// `node` of the plans of a Twins run of `input` whose effective term
    /// length is `term_length` (the compromised participants take the first
    /// slots, the honest ones the rest, each in index order): the timers, the
    /// retry and skip policy, the fetch timing, the view retention and the
    /// historical vote tracking of its knobs, its forwarding policy, its
    /// handoff decision and its lookahead ([`FuzzInput::node_config`]). An
    /// engine whose knobs hold the leader timeout and the certification gap at
    /// their defaults, neither pinned by the replay override
    /// ([`KnobOverride::from_env`]), keeps the primary's leader and
    /// certification timeouts ([`Self::primary`]); any other value of either,
    /// a pinned default included, gives it the timers of its knobs. Every other
    /// field of a default knob equals the primary's, so an engine whose plans
    /// change nothing takes the primary's settings.
    pub fn of_node(input: &FuzzInput, node: usize, term_length: TermLength) -> Self {
        Self::of_node_under(input, node, term_length, KnobOverride::from_env())
    }

    /// [`Self::of_node`] under the replay override `pins`.
    fn of_node_under(
        input: &FuzzInput,
        node: usize,
        term_length: TermLength,
        pins: Option<&KnobOverride>,
    ) -> Self {
        let config = input.node_config(node, term_length);
        let knobs = &config.knobs;
        let primary_timers = [Knob::LeaderTimeout, Knob::CertificationGap]
            .into_iter()
            .all(|knob| {
                knobs.pick(knob) == Pick::Default && !pins.is_some_and(|pins| pins_knob(pins, knob))
            });
        let (leader_timeout, certification_timeout) = if primary_timers {
            let primary = Self::primary(input, term_length);
            (primary.leader_timeout, primary.certification_timeout)
        } else {
            (knobs.leader_timeout(), knobs.certification_timeout())
        };
        Self {
            leader_timeout,
            certification_timeout,
            timeout_retry: knobs.timeout_retry(),
            skip: knobs.skip(),
            fetch_timeout: NonZeroDuration::new_panic(knobs.fetch_timeout()),
            fetch_retry_delay: knobs.fetch_retry_delay(),
            view_retention: ViewDelta::new(knobs.view_retention()),
            forward: config.forwarding,
            track_historical_votes: knobs.track_historical_votes(),
            handoff: config.handoff,
            term_length,
            optimistic_views: config.optimistic_views,
        }
    }

    /// The engine settings of these settings that are not timers or the
    /// application's: the timeout retry, the fetch timing, the view retention,
    /// the skip policy and the historical vote tracking, with the default
    /// sizes.
    pub fn engine_settings(&self) -> EngineSettings {
        EngineSettings {
            timeout_retry: self.timeout_retry,
            fetch_timeout: self.fetch_timeout,
            fetch_retry_delay: self.fetch_retry_delay,
            view_retention: self.view_retention,
            skip: self.skip,
            track_historical_votes: self.track_historical_votes,
            ..EngineSettings::default()
        }
    }
}

/// Whether `pins` pins `knob`: it then gives two plans that hold different
/// values of `knob` the same value.
fn pins_knob(pins: &KnobOverride, knob: Knob) -> bool {
    let [held, other] = [Pick::Default, Pick::Safe(0)]
        .map(|pick| pins.apply(KnobPlan::DEFAULT.with(knob, pick)).pick(knob));
    held == other
}

/// Settings of the secondary twin half, the Twins case it runs, and the run
/// base of every engine, decoded from six plan bytes.
///
/// Every plan gives legal settings: `0 < leader < certification <= 10.999 s`,
/// `timeout_retry > 0`, an enabled skip timeout above both the certification
/// timeout and the retry, `view_retention >= 1` and a non-zero fetch timeout.
/// A zero field of bytes 2 to 5 keeps the primary's value; byte 0 keeps the
/// primary's timers at [`ConfigPlan::SAME_AS_PRIMARY`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigPlan {
    /// Leader timeout of the secondary half (byte 0, bits 7..4).
    pub leader_timeout: Duration,
    /// Certification timeout of the secondary half (byte 0, bits 3..0).
    pub certification_timeout: Duration,
    /// `Some((sustained, case))` selects the Twins mode (`true` = Sustained,
    /// `false` = Sampled) and the case index, taken modulo the number of cases
    /// (byte 1). `None` draws both from the scenario RNG as the other Twins
    /// targets do; [`ConfigPlan::from_bytes`] always gives `Some`.
    pub scenario: Option<(bool, u8)>,
    /// Term length of every engine of the run, replacing the input's when
    /// `Some` (byte 2, bits 1..0).
    pub base_term: Option<TermLength>,
    /// Lookahead step of the secondary half (byte 2, bits 4..2).
    pub lookahead_step: i64,
    /// Handoff step of the secondary half, `0..=3` (byte 2, bits 6..5).
    pub handoff_step: usize,
    /// Whether the run needs at least 4 containers (byte 2, bit 7).
    pub raise_run: bool,
    /// Timeout retry of the secondary half (byte 3, bits 2..0).
    pub timeout_retry: Duration,
    /// Skip policy of the secondary half (byte 3, bits 7..3): `None` is
    /// disabled, `Some((timeout, None))` the participant budget and
    /// `Some((timeout, Some(n)))` a fixed budget of `n`.
    pub skip: Option<(Duration, Option<NonZeroU64>)>,
    /// Fetch timeout of the secondary half (byte 4, bits 2..0).
    pub fetch_timeout: NonZeroDuration,
    /// Fetch retry delay of the secondary half (byte 4, bits 5..3).
    pub fetch_retry_delay: Duration,
    /// View retention of the secondary half (byte 4, bits 7..6).
    pub view_retention: ViewDelta,
    /// Forward step of the secondary half, `0..=3` (byte 5, bits 1..0).
    pub forward_step: usize,
    /// Historical vote tracking of the secondary half (byte 5, bit 2).
    pub track_historical_votes: bool,
    /// Term step of the secondary half (byte 5, bits 5..3); read only by
    /// [`fuzz_twin_terms`].
    pub term_step: i64,
}

impl ConfigPlan {
    /// The byte 0 whose timers equal the primary half's (1 s, 1.5 s).
    pub const SAME_AS_PRIMARY: u8 = 0xA8;
    /// Plan bytes whose secondary settings equal the primary's, with
    /// scenario byte 0; any other scenario byte also gives the primary's.
    pub const PRIMARY_BYTES: [u8; 6] = [Self::SAME_AS_PRIMARY, 0, 0, 0, 0, 0];

    /// Decodes a plan from its six plan bytes. Every byte array gives a plan.
    ///
    /// | Byte | Bits | Field |
    /// |---|---|---|
    /// | 0 | 7..4 | leader timeout, 1 ms to 9 s |
    /// | 0 | 3..0 | gap to the certification timeout, 1 ms to 10 s, capped at 10.999 s |
    /// | 1 | 7 | Sustained when set, Sampled when clear |
    /// | 1 | 6..0 | case index |
    /// | 2 | 1..0 | base term: keep, 2, 3, 5 |
    /// | 2 | 4..2 | lookahead step `[0, +1, +2, -1, -2][n % 5]` |
    /// | 2 | 6..5 | handoff step |
    /// | 2 | 7 | run: at least 4 required containers |
    /// | 3 | 2..0 | retry: 10 s, 50, 100, 250, 500, 1000, 2000, 5000 ms |
    /// | 3 | 4..3 | skip: participants, disabled, fixed 1, fixed 2 |
    /// | 3 | 7..5 | skip time: 11 s, or `max(certification, retry)` + 1, 10, 100, 500, 1000, 2500, 5000 ms |
    /// | 4 | 2..0 | fetch: 1000, 50, 200, 500, 1500, 2000, 5000, 15000 ms |
    /// | 4 | 5..3 | fetch retry: 100, 0, 10, 50, 250, 500, 1000, 5000 ms |
    /// | 4 | 7..6 | retention: 10, 1, 2, 12 views |
    /// | 5 | 1..0 | forward step |
    /// | 5 | 2 | historical votes when set |
    /// | 5 | 5..3 | term step `[0, +1, +2, -1, -2][n % 5]` |
    /// | 5 | 7..6 | ignored |
    pub fn from_bytes(bytes: [u8; 6]) -> Self {
        let [b0, b1, b2, b3, b4, b5] = bytes;
        let leader = LEADER_MS[usize::from(b0 >> 4)];
        let certification = (leader + GAP_MS[usize::from(b0 & 0x0f)]).min(MAX_CERTIFICATION_MS);
        let retry = RETRY_MS[usize::from(b3 & 0x07)];
        let skip_time = match usize::from(b3 >> 5) {
            0 => SKIP_DEFAULT_MS,
            n => certification.max(retry) + SKIP_MARGIN_MS[n - 1],
        };
        let skip_time = Duration::from_millis(skip_time);
        let skip = match (b3 >> 3) & 0x03 {
            0 => Some((skip_time, None)),
            1 => None,
            2 => Some((skip_time, NonZeroU64::new(1))),
            _ => Some((skip_time, NonZeroU64::new(2))),
        };
        Self {
            leader_timeout: Duration::from_millis(leader),
            certification_timeout: Duration::from_millis(certification),
            scenario: Some((b1 & 0x80 != 0, b1 & 0x7f)),
            base_term: BASE_TERMS[usize::from(b2 & 0x03)]
                .map(|t| TermLength::new(NonZeroU32::new(t).expect("table entry is non-zero"))),
            lookahead_step: STEPS[usize::from((b2 >> 2) & 0x07) % STEPS.len()],
            handoff_step: usize::from((b2 >> 5) & 0x03),
            raise_run: b2 & 0x80 != 0,
            timeout_retry: Duration::from_millis(retry),
            skip,
            fetch_timeout: NonZeroDuration::new_panic(Duration::from_millis(
                FETCH_MS[usize::from(b4 & 0x07)],
            )),
            fetch_retry_delay: Duration::from_millis(FETCH_RETRY_MS[usize::from((b4 >> 3) & 0x07)]),
            view_retention: ViewDelta::new(RETENTION[usize::from(b4 >> 6)]),
            forward_step: usize::from(b5 & 0x03),
            track_historical_votes: b5 & 0x04 != 0,
            term_step: STEPS[usize::from((b5 >> 3) & 0x07) % STEPS.len()],
        }
    }

    /// Writes the run base into `input`: the base term replaces
    /// `input.term_length` when set, and the run bit raises
    /// `input.required_containers` to at least 4. A plan with neither leaves
    /// `input` unchanged.
    pub fn apply_base(&self, input: &mut FuzzInput) {
        if let Some(term_length) = self.base_term {
            input.term_length = term_length;
        }
        if self.raise_run {
            input.required_containers = input.required_containers.max(RUN_CONTAINERS);
        }
    }

    /// The settings of the secondary half of a run of `input` whose effective
    /// term length is `term_length` (`L`), after [`Self::apply_base`].
    ///
    /// Lookahead `clamp(k + step, 0, L + 2)` with `k = input.optimistic_views`;
    /// handoff and forwarding rotate from the input's value by their steps
    /// (modulo 3). With `terms` the term length is `clamp(L + term_step, 1, 7)`,
    /// otherwise `L`. Every other field is the plan's.
    pub fn secondary(
        &self,
        input: &FuzzInput,
        term_length: TermLength,
        terms: bool,
    ) -> HalfSettings {
        let l = term_length.get();
        let k = input.optimistic_views.get() as i64;
        let optimistic_views = (k + self.lookahead_step).clamp(0, l as i64 + 2) as u64;
        let handoff_index = HANDOFF_DECISIONS
            .iter()
            .position(|h| *h == input.handoff)
            .expect("the input's handoff is one of HANDOFF_DECISIONS");
        let handoff =
            HANDOFF_DECISIONS[(handoff_index + self.handoff_step) % HANDOFF_DECISIONS.len()];
        let forward =
            FORWARDS[(forward_index(input.forwarding) + self.forward_step) % FORWARDS.len()];
        let term_length = if terms {
            let t = (l as i64 + self.term_step).clamp(1, MAX_SECONDARY_TERM as i64) as u32;
            TermLength::new(NonZeroU32::new(t).expect("clamped to at least 1"))
        } else {
            term_length
        };
        HalfSettings {
            leader_timeout: self.leader_timeout,
            certification_timeout: self.certification_timeout,
            timeout_retry: self.timeout_retry,
            skip: match self.skip {
                None => SkipPolicy::Disabled,
                Some((timeout, budget)) => SkipPolicy::Enabled {
                    timeout,
                    budget: budget.map_or(SkipBudget::Participants, SkipBudget::Fixed),
                },
            },
            fetch_timeout: self.fetch_timeout,
            fetch_retry_delay: self.fetch_retry_delay,
            view_retention: self.view_retention,
            forward,
            track_historical_votes: self.track_historical_votes,
            handoff,
            term_length,
            optimistic_views: ViewDelta::new(optimistic_views),
        }
    }
}

/// Input of `exp_simplex_cert_mock_twin_config` and
/// `exp_simplex_cert_mock_twin_terms`.
///
/// The framed input of [`catalog::TwinConfig`] (10 bytes, then the runtime
/// tape). The plan is `ConfigPlan::from_bytes` of the plan bytes of its
/// `TwinConfigExt` (the raw slot with [`ConfigPlan::SAME_AS_PRIMARY`] XORed into
/// byte 0, so the all-zero slot is [`ConfigPlan::PRIMARY_BYTES`]), and the
/// inner input the shared input of its other extensions.
#[derive(Clone, Debug)]
pub struct TwinConfigInput {
    /// Settings of the secondary half, the Twins case and the run base.
    pub plan: ConfigPlan,
    /// The run fields, before [`ConfigPlan::apply_base`]; the Twins run
    /// overrides its partition, configuration and certify choice as in every
    /// Twins target.
    pub inner: FuzzInput,
    /// Seed of the deterministic runtime: the runtime tape of the framed
    /// input, the bytes after its extensions. The inner input's runtime tape,
    /// the same bytes, seeds the Twins scenario.
    pub tape: Vec<u8>,
}

impl TwinConfigInput {
    /// The input of a framed twin config input.
    pub fn from_framed(framed: FramedInput<catalog::TwinConfig>) -> Self {
        let plan = ConfigPlan::from_bytes(framed.extensions.2.plan_bytes());
        let inner = framed.into_fuzz_input();
        Self {
            plan,
            tape: inner.runtime_tape().to_vec(),
            inner,
        }
    }
}

impl Arbitrary<'_> for TwinConfigInput {
    fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
        FramedInput::<catalog::TwinConfig>::arbitrary(u).map(Self::from_framed)
    }
}

/// Runs one TwinsCampaign run of `input` and panics when a Twins check fails
/// (no invalid certificate at an honest engine, the recorded vote invariants
/// with the one compromised identity, the `N4F1C3` safety and agreement
/// checks, and the liveness wait after the scripted prefix). The runtime is
/// seeded from `input.tape`. On a panic it prints the input's `raw_bytes`,
/// tape and plan before resuming it.
fn fuzz_planned<P: simplex::Simplex>(input: TwinConfigInput, terms: bool) {
    let TwinConfigInput {
        plan,
        mut inner,
        tape,
    } = input;
    plan.apply_base(&mut inner);
    let raw_bytes = inner.raw_bytes.clone();
    let printed = tape.clone();
    let run_result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
        let _ = run_twins_planned::<P>(inner, plan, terms, tape);
    }));
    if let Err(payload) = run_result {
        eprintln!(
            "Panicked with raw_bytes: {raw_bytes:?} tape: {printed:?} plan: {plan:?} terms: {terms}"
        );
        panic::resume_unwind(payload);
    }
}

/// Fuzz entry of `exp_simplex_cert_mock_twin_config`.
///
/// Applies the plan's run base to the input, then runs one TwinsCampaign run
/// whose secondary half is built with `plan.secondary(.., false)` (the term
/// step is ignored) and panics when a Twins check fails (no invalid
/// certificate at an honest engine, the recorded vote invariants with the one
/// compromised identity, the `N4F1C3` safety and agreement checks, and the
/// liveness wait after the scripted prefix). On a panic it prints the input's
/// `raw_bytes` and plan before resuming it.
pub fn fuzz_twin_config<P: simplex::Simplex>(input: TwinConfigInput) {
    reject_override("fuzz_twin_config");
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    fuzz_planned::<P>(input, false);
}

/// Fuzz entry of `exp_simplex_cert_mock_twin_terms`.
///
/// [`fuzz_twin_config`], except that the secondary engine is built with
/// `plan.secondary(.., true)` and so with the plan's term step. The Twins
/// routers, the relay filter, every reporter and the checks keep the run's
/// term length.
pub fn fuzz_twin_terms<P: simplex::Simplex>(input: TwinConfigInput) {
    reject_override("fuzz_twin_terms");
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    fuzz_planned::<P>(input, true);
}

/// What a Twins run built and recorded, kept per thread for this module's tests.
#[cfg(test)]
pub(crate) mod observe {
    use super::HalfSettings;
    use commonware_consensus::simplex::{
        elector::{Elector as _, Terms},
        mocks::reporter,
        types::Activity,
    };
    use commonware_consensus_fuzz_core::{TwinsElector, simplex};
    use commonware_cryptography::{certificate::Roster, sha256::Digest as Sha256Digest};
    use commonware_runtime::deterministic;
    use commonware_utils::ordered::Set;
    use std::{cell::RefCell, collections::BTreeSet, time::Duration};

    /// Which engine of a Twins run was built.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Engine {
        Primary,
        Secondary,
        Honest,
    }

    /// Kind of a fault an honest engine recorded.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub(crate) enum FaultKind {
        ConflictingNotarize,
        ConflictingFinalize,
        NullifyFinalize,
        Other,
    }

    /// One honest reporter's faults: `(signer, view, kind, activity)`, all as text.
    pub(crate) type FaultSet = BTreeSet<(String, u64, FaultKind, String)>;

    /// One engine built in a run.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Built {
        pub(crate) engine: Engine,
        /// The settings the engine was configured with.
        pub(crate) settings: HalfSettings,
        /// Terms of the elector handed to the engine.
        pub(crate) engine_terms: Terms,
        /// Terms of the elector handed to the engine's reporter.
        pub(crate) reporter_terms: Terms,
    }

    /// The values a run handed to `check_recorded_vote_invariants_with_byzantine`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Checked {
        pub(crate) term_length: commonware_consensus::types::TermLength,
        pub(crate) optimistic_views: commonware_consensus::types::ViewDelta,
        pub(crate) handoff: commonware_consensus::Handoff<()>,
    }

    #[derive(Debug, Default)]
    pub(crate) struct Observation {
        /// Every engine built, in build order.
        pub(crate) engines: Vec<Built>,
        /// Fault sets of the honest reporters, in reporter order.
        pub(crate) faults: Vec<FaultSet>,
        /// The values the recorded vote checks received.
        pub(crate) checked: Option<Checked>,
        /// The runtime auditor state at the end of the run.
        pub(crate) auditor: Option<String>,
        /// How long after the start of a campaign run its honest quorum
        /// finished the post-prefix progress.
        pub(crate) progressed: Option<Duration>,
    }

    thread_local! {
        static OBSERVATION: RefCell<Option<Observation>> = const { RefCell::new(None) };
    }

    /// Starts recording on this thread.
    pub(crate) fn start() {
        OBSERVATION.with(|o| *o.borrow_mut() = Some(Observation::default()));
    }

    /// Stops recording and returns what was recorded since [`start`].
    pub(crate) fn take() -> Observation {
        OBSERVATION
            .with(|o| o.borrow_mut().take())
            .expect("observation started")
    }

    fn with(f: impl FnOnce(&mut Observation)) {
        OBSERVATION.with(|o| {
            if let Some(observation) = o.borrow_mut().as_mut() {
                f(observation);
            }
        });
    }

    /// The terms of `elector` once built for `participants`.
    pub(crate) fn terms<P: simplex::Simplex>(
        elector: &TwinsElector<P>,
        participants: &[<P::Scheme as Roster>::Name],
    ) -> Terms {
        let set: Set<_> = participants.try_into().expect("public keys are unique");
        <TwinsElector<P> as commonware_consensus::simplex::elector::Config<P::Scheme>>::build(
            elector.clone(),
            &set,
        )
        .terms()
    }

    pub(crate) fn engine(
        engine: Engine,
        settings: HalfSettings,
        engine_terms: Terms,
        reporter_terms: Terms,
    ) {
        with(|o| {
            o.engines.push(Built {
                engine,
                settings,
                engine_terms,
                reporter_terms,
            })
        });
    }

    pub(crate) fn checked(checked: Checked) {
        with(|o| o.checked = Some(checked));
    }

    pub(crate) fn faults<P: simplex::Simplex>(
        reporters: &[reporter::Reporter<
            deterministic::Context,
            P::Scheme,
            TwinsElector<P>,
            Sha256Digest,
        >],
    ) {
        let sets = reporters
            .iter()
            .map(|reporter| {
                let mut set = FaultSet::new();
                for (signer, views) in reporter.faults.lock().iter() {
                    for (view, activities) in views {
                        for activity in activities {
                            let kind = match activity {
                                Activity::ConflictingNotarize(_) => FaultKind::ConflictingNotarize,
                                Activity::ConflictingFinalize(_) => FaultKind::ConflictingFinalize,
                                Activity::NullifyFinalize(_) => FaultKind::NullifyFinalize,
                                _ => FaultKind::Other,
                            };
                            set.insert((
                                format!("{signer:?}"),
                                view.get(),
                                kind,
                                format!("{activity:?}"),
                            ));
                        }
                    }
                }
                set
            })
            .collect();
        with(|o| o.faults = sets);
    }

    pub(crate) fn auditor(state: String) {
        with(|o| o.auditor = Some(state));
    }

    pub(crate) fn progressed(elapsed: Duration) {
        with(|o| o.progressed = Some(elapsed));
    }
}

#[cfg(test)]
mod tests {
    use super::{observe::Engine, *};
    use crate::SimplexCertificateMock;
    use commonware_consensus_fuzz_core::MAX_RAW_BYTES;
    use commonware_utils::test_rng;
    use rand::{Rng as _, RngExt as _};
    use std::path::PathBuf;

    type P = SimplexCertificateMock;

    /// Environment variable naming the corpus directory the diagnostic replays.
    const CORPUS_ENV: &str = "TWIN_CONFIG_CORPUS";

    /// Fixed inputs of the clean pass, as hex.
    const FIXED: [&[u8]; 7] = [
        &[0x00, 0x00],
        &[0xa8, 0x00, 0x06, 0x00, 0x00, 0x00],
        &[0xa8, 0x00, 0x61, 0x00, 0x00, 0x00],
        &[0xa8, 0x00, 0x41, 0x00, 0x00, 0x00],
        &[0xa8, 0x00, 0x80, 0x21, 0x00, 0x00],
        &[0xa8, 0x00, 0x80, 0x08, 0x4a, 0x00],
        &[0xa8, 0x00, 0x00, 0x00, 0x00, 0x06],
    ];
    /// The fixed input whose secondary settings equal the primary's.
    const CONTROL: &[u8] = &[0xa8, 0x00, 0x61, 0x00, 0x00, 0x00];

    /// The length of the twin config input's extensions.
    const TWIN_CONFIG_PREFIX_LEN: usize = FramedInput::<catalog::TwinConfig>::PREFIX_LEN;

    fn decode(bytes: &[u8]) -> TwinConfigInput {
        TwinConfigInput::arbitrary_take_rest(Unstructured::new(bytes)).expect("decodes")
    }

    /// An input built with explicit plan bytes: the plan of the first six bytes
    /// (missing ones read as 0), the inner input of the rest, and the inner
    /// input's `raw_bytes` as the runtime tape.
    fn explicit(bytes: &[u8]) -> TwinConfigInput {
        let rest = bytes.get(6..).unwrap_or_default();
        let inner = FuzzInput::arbitrary_take_rest(Unstructured::new(rest)).expect("decodes");
        TwinConfigInput {
            plan: ConfigPlan::from_bytes(prefix(bytes)),
            tape: inner.raw_bytes.clone(),
            inner,
        }
    }

    fn prefix(bytes: &[u8]) -> [u8; 6] {
        let mut prefix = [0u8; 6];
        for (slot, byte) in prefix.iter_mut().zip(bytes) {
            *slot = *byte;
        }
        prefix
    }

    fn effective(input: &FuzzInput) -> TermLength {
        <P as simplex::Simplex>::effective_term_length(input.term_length)
    }

    /// The base input and the secondary and primary settings of `input`, with
    /// `terms` as in the run.
    fn settings(input: &TwinConfigInput, terms: bool) -> (FuzzInput, HalfSettings, HalfSettings) {
        let mut inner = input.inner.clone();
        input.plan.apply_base(&mut inner);
        let l = effective(&inner);
        (
            inner.clone(),
            input.plan.secondary(&inner, l, terms),
            HalfSettings::primary(&inner, l),
        )
    }

    /// Runs one input as its fuzz entry does (base applied, plan passed) and
    /// returns what it built and recorded. Checks that the secondary half got
    /// `plan.secondary(..)`, every other engine `HalfSettings::primary(..)`,
    /// that only the secondary engine may get an elector of other terms, that
    /// every reporter got the topology's elector, and that the recorded vote
    /// checks got the run's term length, lookahead and handoff.
    fn run_observed(input: TwinConfigInput, terms: bool) -> observe::Observation {
        let (inner, secondary, primary) = settings(&input, terms);
        let l = effective(&inner);
        observe::start();
        let _ = run_twins_planned::<P>(inner.clone(), input.plan, terms, input.tape.clone());
        let observation = observe::take();
        let built = |engine| {
            observation
                .engines
                .iter()
                .filter(move |b| b.engine == engine)
                .copied()
                .collect::<Vec<_>>()
        };
        let secondaries = built(Engine::Secondary);
        assert_eq!(secondaries.len(), 1);
        assert_eq!(secondaries[0].settings, secondary);
        assert_eq!(secondaries[0].engine_terms.length(), secondary.term_length);
        if secondary.term_length.get() > 1 {
            assert_eq!(
                secondaries[0].engine_terms.optimistic_views(),
                secondary.optimistic_views
            );
        }
        let primaries = built(Engine::Primary);
        assert_eq!(primaries.len(), 1);
        let honest = built(Engine::Honest);
        assert_eq!(honest.len(), 3, "N4F1C3 runs three honest engines");
        for b in primaries.iter().chain(&honest) {
            assert_eq!(b.settings, primary);
            assert_eq!(b.engine_terms, b.reporter_terms);
        }
        for b in &observation.engines {
            assert_eq!(b.reporter_terms, primaries[0].reporter_terms);
            assert_eq!(b.reporter_terms.length(), l);
        }
        assert_eq!(
            observation.checked,
            Some(observe::Checked {
                term_length: l,
                optimistic_views: inner.optimistic_views,
                handoff: inner.handoff,
            })
        );
        observation
    }

    /// The plan comes from the `TwinConfigExt` bytes, bytes 4 to 9, and the
    /// inner input from the other extensions: neither reads the other's bytes.
    #[test]
    fn plan_and_inner_come_from_their_own_extensions() {
        let check = |bytes: &[u8]| {
            let framed = FramedInput::<catalog::TwinConfig>::decode(bytes);
            let plan = ConfigPlan::from_bytes(framed.extensions.2.plan_bytes());
            let expected = framed.into_fuzz_input();
            let by_arbitrary =
                TwinConfigInput::arbitrary(&mut Unstructured::new(bytes)).expect("decodes");
            let by_take_rest = decode(bytes);
            for input in [by_arbitrary, by_take_rest] {
                assert_eq!(input.plan, plan, "{bytes:02x?}");
                assert_eq!(format!("{:?}", input.inner), format!("{expected:?}"));
                assert_eq!(input.tape, expected.runtime_tape());
            }
        };
        check(&[]);
        for a in 0..=u8::MAX {
            check(&[a]);
        }
        let mut rng = test_rng();
        for _ in 0..4_096 {
            let mut bytes = vec![0u8; rng.random_range(0..128)];
            rng.fill_bytes(&mut bytes);
            check(&bytes);
            if bytes.len() >= TWIN_CONFIG_PREFIX_LEN + 8 {
                let input = decode(&bytes);
                // New plan bytes keep the inner input, and new inner bytes keep
                // the plan.
                let mut plan = bytes.clone();
                plan[4..TWIN_CONFIG_PREFIX_LEN]
                    .iter_mut()
                    .for_each(|b| *b ^= 0xff);
                assert_eq!(
                    format!("{:?}", decode(&plan).inner),
                    format!("{:?}", input.inner)
                );
                let mut inner = bytes.clone();
                inner[..4].iter_mut().for_each(|b| *b ^= 0xff);
                assert_eq!(decode(&inner).plan, input.plan);
            }
        }
    }

    /// The empty input and the all-zero inputs of 10 and 18 bytes give the
    /// primary's plan bytes and the mild inner input.
    #[test]
    fn zero_inputs_have_the_primary_plan() {
        let primary = ConfigPlan::from_bytes(ConfigPlan::PRIMARY_BYTES);
        let mild = decode(&[]);
        assert_eq!(mild.plan, primary);
        assert!(mild.tape.is_empty());
        for len in [TWIN_CONFIG_PREFIX_LEN, TWIN_CONFIG_PREFIX_LEN + 8] {
            let input = decode(&vec![0u8; len]);
            assert_eq!(input.plan, primary, "{len}");
            let mut inner = input.inner.clone();
            inner.tape.clone_from(&mild.inner.tape);
            inner.raw_bytes.clone_from(&mild.inner.raw_bytes);
            assert_eq!(format!("{inner:?}"), format!("{:?}", mild.inner), "{len}");
            assert_eq!(input.tape.len(), 8, "{len}");
        }
    }

    #[test]
    fn runtime_tape_starts_after_the_extensions() {
        assert!(decode(&[]).tape.is_empty());
        // Short inputs get different eight-byte tapes, with their literal tape
        // bytes in place.
        let (a, b) = (decode(&[0x01]), decode(&[0x02]));
        assert_eq!(a.tape.len(), 8);
        assert_ne!(a.tape, b.tape);
        let mut short = vec![0x1a; TWIN_CONFIG_PREFIX_LEN];
        short.extend([0x1b, 0x1c]);
        assert_eq!(&decode(&short).tape[..2], &[0x1b, 0x1c]);
        let long: Vec<u8> = (0..MAX_RAW_BYTES + 20).map(|i| i as u8).collect();
        assert_eq!(
            decode(&long).tape,
            &long[TWIN_CONFIG_PREFIX_LEN..TWIN_CONFIG_PREFIX_LEN + MAX_RAW_BYTES]
        );
    }

    #[test]
    fn runtime_tape_seeds_the_runtime() {
        let input = explicit(&[0xa8, 0x00, 0x06, 0x00, 0x00, 0x00]);
        let other = TwinConfigInput {
            tape: vec![0x5a; 8],
            ..input.clone()
        };
        let first = run_observed(input.clone(), false);
        assert!(first.auditor.is_some(), "run reached its end");
        assert_eq!(first.auditor, run_observed(input, false).auditor);
        assert_ne!(first.auditor, run_observed(other, false).auditor);
    }

    fn assert_legal(s: &HalfSettings, what: &str) {
        assert!(s.leader_timeout > Duration::ZERO, "{what}");
        assert!(s.certification_timeout > s.leader_timeout, "{what}");
        assert!(
            s.certification_timeout <= Duration::from_millis(MAX_CERTIFICATION_MS),
            "{what}"
        );
        assert!(s.timeout_retry > Duration::ZERO, "{what}");
        if let SkipPolicy::Enabled { timeout, .. } = s.skip {
            assert!(timeout > s.certification_timeout, "{what}");
            assert!(timeout > s.timeout_retry, "{what}");
        }
        assert!(s.view_retention.get() >= 1, "{what}");
        assert!(s.fetch_timeout.get() > Duration::ZERO, "{what}");
    }

    fn base_input() -> FuzzInput {
        FuzzInput::arbitrary(&mut Unstructured::new(&[])).expect("decodes")
    }

    #[test]
    fn every_plan_is_a_legal_engine_configuration() {
        let inner = base_input();
        let l = effective(&inner);
        for b0 in 0..=u8::MAX {
            for b3 in 0..=u8::MAX {
                let plan = ConfigPlan::from_bytes([b0, 0, 0, b3, 0, 0]);
                assert_legal(
                    &plan.secondary(&inner, l, false),
                    &format!("{b0:#04x} {b3:#04x}"),
                );
            }
        }
        for i in [2, 4, 5] {
            for v in 0..=u8::MAX {
                let mut p = [0u8; 6];
                p[i] = v;
                let mut inner = base_input();
                let plan = ConfigPlan::from_bytes(p);
                plan.apply_base(&mut inner);
                let l = effective(&inner);
                for terms in [false, true] {
                    assert_legal(&plan.secondary(&inner, l, terms), &format!("{p:?}"));
                }
            }
        }
    }

    #[test]
    fn plans_cover_every_table_entry() {
        let plans = (0..=u8::MAX)
            .flat_map(|v| (0..6).map(move |i| (i, v)))
            .map(|(i, v)| {
                let mut p = [0u8; 6];
                p[i] = v;
                ConfigPlan::from_bytes(p)
            })
            .collect::<Vec<_>>();
        let ms = |d: Duration| d.as_millis() as u64;
        for leader in LEADER_MS {
            assert!(plans.iter().any(|p| ms(p.leader_timeout) == leader));
        }
        for gap in GAP_MS {
            assert!(
                (0..=u8::MAX)
                    .map(|b0| ConfigPlan::from_bytes([b0, 0, 0, 0, 0, 0]))
                    .any(
                        |p| ms(p.certification_timeout) - ms(p.leader_timeout) == gap
                            || ms(p.certification_timeout) == MAX_CERTIFICATION_MS
                    )
            );
        }
        for base in BASE_TERMS {
            assert!(
                plans
                    .iter()
                    .any(|p| p.base_term.map(|t| t.get()) == base.map(u64::from))
            );
        }
        for step in STEPS {
            assert!(plans.iter().any(|p| p.lookahead_step == step));
            assert!(plans.iter().any(|p| p.term_step == step));
        }
        for step in 0..4 {
            assert!(plans.iter().any(|p| p.handoff_step == step));
            assert!(plans.iter().any(|p| p.forward_step == step));
        }
        for flag in [false, true] {
            assert!(plans.iter().any(|p| p.raise_run == flag));
            assert!(plans.iter().any(|p| p.track_historical_votes == flag));
        }
        for retry in RETRY_MS {
            assert!(plans.iter().any(|p| ms(p.timeout_retry) == retry));
        }
        for budget in [None, NonZeroU64::new(1), NonZeroU64::new(2)] {
            assert!(plans.iter().any(|p| p.skip.map(|s| s.1) == Some(budget)));
        }
        assert!(plans.iter().any(|p| p.skip.is_none()));
        let skip_times = (0..=u8::MAX)
            .map(|b3| ConfigPlan::from_bytes([0xA8, 0, 0, b3, 0, 0]))
            .filter_map(|p| p.skip.map(|(t, _)| (ms(t), ms(p.timeout_retry))))
            .collect::<Vec<_>>();
        assert!(skip_times.iter().any(|(t, _)| *t == SKIP_DEFAULT_MS));
        for margin in SKIP_MARGIN_MS {
            assert!(
                skip_times
                    .iter()
                    .any(|(t, retry)| *t == 1_500u64.max(*retry) + margin)
            );
        }
        for fetch in FETCH_MS {
            assert!(plans.iter().any(|p| ms(p.fetch_timeout.get()) == fetch));
        }
        for retry in FETCH_RETRY_MS {
            assert!(plans.iter().any(|p| ms(p.fetch_retry_delay) == retry));
        }
        for retention in RETENTION {
            assert!(plans.iter().any(|p| p.view_retention.get() == retention));
        }
    }

    #[test]
    fn derived_values_follow_the_steps() {
        let mut inner = base_input();
        let l = TermLength::new(NonZeroU32::new(3).unwrap());
        for k in 0..=5u64 {
            inner.optimistic_views = ViewDelta::new(k);
            for (n, step) in STEPS.iter().enumerate() {
                let plan = ConfigPlan::from_bytes([0xA8, 0, (n as u8) << 2, 0, 0, 0]);
                let expected = (k as i64 + step).clamp(0, 5) as u64;
                assert_eq!(
                    plan.secondary(&inner, l, false).optimistic_views.get(),
                    expected
                );
            }
        }
        for (i, handoff) in HANDOFF_DECISIONS.iter().enumerate() {
            inner.handoff = *handoff;
            for step in 0..4u8 {
                let plan = ConfigPlan::from_bytes([0xA8, 0, step << 5, 0, 0, 0]);
                assert_eq!(
                    plan.secondary(&inner, l, false).handoff,
                    HANDOFF_DECISIONS[(i + usize::from(step)) % 3]
                );
            }
        }
        for (j, forward) in FORWARDS.iter().enumerate() {
            inner.forwarding = *forward;
            for step in 0..4u8 {
                let plan = ConfigPlan::from_bytes([0xA8, 0, 0, 0, 0, step]);
                assert_eq!(
                    forward_index(plan.secondary(&inner, l, false).forward),
                    (j + usize::from(step)) % 3
                );
            }
        }
        for t in 1..=7u32 {
            let l = TermLength::new(NonZeroU32::new(t).unwrap());
            for (n, step) in STEPS.iter().enumerate() {
                let plan = ConfigPlan::from_bytes([0xA8, 0, 0, 0, 0, (n as u8) << 3]);
                let expected = (i64::from(t) + step).clamp(1, 7) as u64;
                assert_eq!(plan.secondary(&inner, l, true).term_length.get(), expected);
                assert_eq!(plan.secondary(&inner, l, false).term_length, l);
            }
        }
    }

    #[test]
    fn scenario_byte_selects_mode_and_case() {
        let scenario = |b1| ConfigPlan::from_bytes([0, b1, 0, 0, 0, 0]).scenario;
        assert_eq!(scenario(0x00), Some((false, 0)));
        assert_eq!(scenario(0x7f), Some((false, 0x7f)));
        assert_eq!(scenario(0x80), Some((true, 0)));
        assert_eq!(scenario(0xff), Some((true, 0x7f)));
    }

    /// The fields of `settings`, the skip policy as its debug text, for
    /// comparison.
    fn engine_fields(
        settings: EngineSettings,
    ) -> (Duration, NonZeroDuration, Duration, ViewDelta, String, bool) {
        (
            settings.timeout_retry,
            settings.fetch_timeout,
            settings.fetch_retry_delay,
            settings.view_retention,
            format!("{:?}", settings.skip),
            settings.track_historical_votes,
        )
    }

    /// Every engine of an input with default knobs and homogeneous settings
    /// takes the primary's settings, whose engine settings are the defaults.
    /// A knob plan that holds the leader timeout and the certification gap at
    /// their defaults keeps the primary's timers on every engine; one that
    /// changes either gives every engine the timers of its knobs. Every
    /// engine's other engine settings are those of its knobs.
    #[test]
    fn an_engine_keeps_the_primary_timers_unless_its_knobs_change_them() {
        let term_length = TermLength::new(NonZeroU32::new(3).expect("non-zero"));
        let base = FuzzInput {
            optimistic_views: ViewDelta::new(2),
            ..base_input()
        };
        let primary = HalfSettings::primary(&base, term_length);
        assert_eq!(primary.leader_timeout, Duration::from_secs(1));
        assert_eq!(primary.certification_timeout, Duration::from_millis(1_500));
        for node in 0..4 {
            let settings = HalfSettings::of_node_under(&base, node, term_length, None);
            assert_eq!(settings, primary);
            assert_eq!(
                engine_fields(settings.engine_settings()),
                engine_fields(EngineSettings::default())
            );
        }
        for (knob, pick, timers) in [
            (Knob::ViewRetention, Pick::Safe(0), (1_000, 1_500)),
            (Knob::FetchTimeout, Pick::Safe(0), (1_000, 1_500)),
            (Knob::TrackHistoricalVotes, Pick::Safe(0), (1_000, 1_500)),
            (Knob::LeaderTimeout, Pick::Safe(1), (2_000, 3_000)),
            (Knob::CertificationGap, Pick::Safe(0), (1_000, 1_250)),
        ] {
            let input = FuzzInput {
                knobs: KnobPlan::DEFAULT.with(knob, pick),
                ..base.clone()
            };
            for node in 0..4 {
                let config = input.node_config(node, term_length);
                let settings = HalfSettings::of_node_under(&input, node, term_length, None);
                let what = format!("{knob} node {node}");
                assert_eq!(
                    (settings.leader_timeout, settings.certification_timeout),
                    (
                        Duration::from_millis(timers.0),
                        Duration::from_millis(timers.1)
                    ),
                    "{what}"
                );
                assert_eq!(
                    engine_fields(settings.engine_settings()),
                    engine_fields(EngineSettings::from_knobs(&config.knobs)),
                    "{what}"
                );
                assert_legal(&settings, &what);
            }
        }
    }

    /// A heterogeneous plan changes only the engines it selects, and on them
    /// only its axes: under a lookahead-only plan every engine keeps the
    /// primary's settings but its lookahead, and some engine's lookahead
    /// changes; under a timer plan every engine it leaves alone keeps the
    /// primary's settings.
    #[test]
    fn a_heterogeneous_plan_changes_only_its_axes_on_its_engines() {
        use commonware_consensus_fuzz_core::hetero::{
            HeteroMode, HeteroPlan, LOOKAHEAD, Pattern, TIMERS,
        };
        let term_length = TermLength::new(NonZeroU32::new(3).expect("non-zero"));
        let base = FuzzInput {
            optimistic_views: ViewDelta::new(2),
            ..base_input()
        };
        let primary = HalfSettings::primary(&base, term_length);
        let lookahead = FuzzInput {
            hetero: HeteroPlan::new(HeteroMode::LivenessSafe, LOOKAHEAD, Pattern::Outlier, 0),
            ..base.clone()
        };
        let mut changed = false;
        for node in 0..4 {
            let config = lookahead.node_config(node, term_length);
            let settings = HalfSettings::of_node_under(&lookahead, node, term_length, None);
            assert_eq!(
                settings,
                HalfSettings {
                    optimistic_views: config.optimistic_views,
                    ..primary
                },
                "node {node}"
            );
            changed |= config.optimistic_views != base.optimistic_views;
        }
        assert!(changed, "the plan changes no lookahead");
        let timers = FuzzInput {
            hetero: HeteroPlan::new(HeteroMode::LivenessSafe, TIMERS, Pattern::Outlier, 0),
            ..base.clone()
        };
        let mut selected = 0;
        for node in 0..4 {
            let config = timers.node_config(node, term_length);
            let settings = HalfSettings::of_node_under(&timers, node, term_length, None);
            if config.knobs == timers.knobs {
                assert_eq!(settings, primary, "node {node}");
            } else {
                selected += 1;
                assert_eq!(
                    engine_fields(settings.engine_settings()),
                    engine_fields(EngineSettings::from_knobs(&config.knobs)),
                    "node {node}"
                );
            }
            assert_legal(&settings, &format!("node {node}"));
        }
        assert_eq!(selected, 1);
    }

    /// The replay override pins a knob's value as its pick, the default value
    /// as the default pick. An override that pins the leader timeout or the
    /// certification gap, to its default value too, gives every engine the
    /// timers of its knobs, the values the knob vector prints; one that pins
    /// only other knobs keeps the primary's timers.
    #[test]
    fn a_pinned_default_timer_takes_the_timers_of_the_knobs() {
        let term_length = TermLength::new(NonZeroU32::new(3).expect("non-zero"));
        for (text, timers) in [
            ("certification_gap=1000ms", (1_000, 2_000)),
            ("leader_timeout=1000ms", (1_000, 2_000)),
            ("view_retention=10", (1_000, 1_500)),
            (
                "fetch_timeout=1000ms,track_historical_votes=false",
                (1_000, 1_500),
            ),
        ] {
            let pins = KnobOverride::parse(text).expect("a valid override");
            let knobs = pins.apply(KnobPlan::DEFAULT);
            assert!(knobs.is_default(), "{text}");
            let input = FuzzInput {
                knobs,
                ..base_input()
            };
            let primary = HalfSettings::primary(&input, term_length);
            for node in 0..4 {
                let settings = HalfSettings::of_node_under(&input, node, term_length, Some(&pins));
                let what = format!("{text} node {node}");
                assert_eq!(
                    (settings.leader_timeout, settings.certification_timeout),
                    (
                        Duration::from_millis(timers.0),
                        Duration::from_millis(timers.1)
                    ),
                    "{what}"
                );
                assert_eq!(
                    HalfSettings {
                        leader_timeout: primary.leader_timeout,
                        certification_timeout: primary.certification_timeout,
                        ..settings
                    },
                    primary,
                    "{what}"
                );
                assert_legal(&settings, &what);
                assert_eq!(
                    HalfSettings::of_node_under(&input, node, term_length, None),
                    primary,
                    "{what}"
                );
            }
        }
        let pinned = |text: &str, knob| {
            pins_knob(&KnobOverride::parse(text).expect("a valid override"), knob)
        };
        assert!(pinned("certification_gap=250ms", Knob::CertificationGap));
        assert!(pinned("certification_gap=1000ms", Knob::CertificationGap));
        assert!(!pinned("certification_gap=1000ms", Knob::LeaderTimeout));
        assert!(!pinned("", Knob::CertificationGap));
    }

    #[test]
    fn zero_fields_are_the_primary() {
        let mut rng = test_rng();
        let mut inputs = vec![base_input()];
        for _ in 0..64 {
            let mut rest = vec![0u8; rng.random_range(0..128)];
            rng.fill_bytes(&mut rest);
            inputs.push(FuzzInput::arbitrary(&mut Unstructured::new(&rest)).expect("decodes"));
        }
        for inner in &inputs {
            for s in 0..=u8::MAX {
                let mut bytes = ConfigPlan::PRIMARY_BYTES;
                bytes[1] = s;
                let plan = ConfigPlan::from_bytes(bytes);
                let mut based = inner.clone();
                plan.apply_base(&mut based);
                assert_eq!(format!("{based:?}"), format!("{inner:?}"));
                let l = effective(inner);
                assert_eq!(
                    plan.secondary(inner, l, false),
                    HalfSettings::primary(inner, l)
                );
            }
        }
    }

    #[test]
    fn timer_and_scenario_bytes_change_the_timers_only() {
        let mut inputs = vec![vec![]];
        inputs.extend((0..=u8::MAX).map(|a| vec![a]));
        for a in 0..=u8::MAX {
            inputs.extend((0..=u8::MAX).map(|b| vec![a, b]));
        }
        assert_eq!(inputs.len(), 65_793);
        for bytes in inputs {
            let (_, mut secondary, primary) = settings(&explicit(&bytes), false);
            secondary.leader_timeout = primary.leader_timeout;
            secondary.certification_timeout = primary.certification_timeout;
            assert_eq!(secondary, primary, "{bytes:02x?}");
        }
    }

    #[test]
    fn fixed_inputs_differ_from_the_primary_except_the_control() {
        for bytes in FIXED {
            let (_, secondary, primary) = settings(&explicit(bytes), false);
            assert_eq!(secondary == primary, bytes == CONTROL, "{bytes:02x?}");
        }
    }

    #[test]
    fn fixed_inputs_pass_and_replay_identically() {
        for bytes in FIXED {
            let first = run_observed(explicit(bytes), false);
            let second = run_observed(explicit(bytes), false);
            assert!(first.auditor.is_some(), "{bytes:02x?}: run reached its end");
            assert_eq!(first.faults, second.faults, "{bytes:02x?}");
            assert_eq!(first.auditor, second.auditor, "{bytes:02x?}");
            fuzz_twin_config::<P>(explicit(bytes));
        }
    }

    #[test]
    fn fixed_long_input_replays_identically() {
        let bytes = [
            0x21, 0x85, 0x86, 0x31, 0x52, 0x05, 0x40, 0x13, 0x07, 0x5c, 0x9a, 0x02, 0x66, 0x31,
            0xe4, 0x18,
        ];
        let first = run_observed(decode(&bytes), false);
        let second = run_observed(decode(&bytes), false);
        assert!(first.auditor.is_some(), "run reached its end");
        assert_eq!(first.faults, second.faults);
        assert_eq!(first.auditor, second.auditor);
    }

    /// The terms entry doubles the computed deadline. A terms run of 27
    /// required containers with the secondary engine on term length 5 against
    /// the run's 3, on the empty runtime tape, whose honest quorum finishes its
    /// post-prefix progress after the single window (held there by the test)
    /// passes within the doubled window, and the same hold fails a campaign run
    /// without a plan, whose window is the single one.
    #[test]
    fn terms_run_past_the_computed_deadline_passes() {
        // Plan byte 2 sets the base term 3; plan byte 5 steps the secondary
        // term by 2.
        let mut input = explicit(&[0xa8, 0x00, 0x02, 0x00, 0x00, 0x10]);
        input.inner.required_containers = 27;
        assert!(input.tape.is_empty());
        let (inner, secondary, primary) = settings(&input, true);
        assert_eq!(inner.required_containers, 27);
        assert_eq!(primary.term_length.get(), 3);
        assert_eq!(secondary.term_length.get(), 5);
        let (_, single) = crate::twins_window::<P>(&inner, false, false);
        let (_, doubled) = crate::twins_window::<P>(&inner, false, true);
        assert_eq!(doubled, single * 2);
        let hold = single + single / 2;
        let progressed = crate::tests::with_post_prefix_hold(hold, || run_observed(input, true))
            .progressed
            .expect("the honest quorum finishes");
        assert!(
            single < progressed && progressed <= doubled,
            "finished at {progressed:?}, windows {single:?} and {doubled:?}"
        );
        let control = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            crate::tests::with_post_prefix_hold(hold, || {
                crate::run_twins::<P>(
                    inner,
                    crate::TwinsRole::Campaign,
                    false,
                    false,
                    false,
                    None,
                    None,
                )
            })
        }))
        .expect_err("the single window fails the held run");
        let message = control
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message.starts_with(&format!(
                "simplex Twins: no post-prefix progress within {single:?}"
            )),
            "{message}"
        );
    }

    #[test]
    fn terms_target_gives_the_secondary_engine_another_term_length() {
        let bytes = [0xa8, 0x00, 0x01, 0x00, 0x00, 0x08];
        let terms = run_observed(explicit(&bytes), true);
        let secondary = terms
            .engines
            .iter()
            .find(|b| b.engine == Engine::Secondary)
            .expect("secondary built");
        assert_eq!(secondary.engine_terms.length().get(), 3);
        assert_eq!(secondary.reporter_terms.length().get(), 2);
        let config = run_observed(explicit(&bytes), false);
        let secondary = config
            .engines
            .iter()
            .find(|b| b.engine == Engine::Secondary)
            .expect("secondary built");
        assert_eq!(secondary.engine_terms.length().get(), 2);
        fuzz_twin_terms::<P>(explicit(&bytes));
    }

    fn corpus_files() -> Vec<PathBuf> {
        let dir = PathBuf::from(std::env::var_os(CORPUS_ENV).expect("TWIN_CONFIG_CORPUS set"));
        let mut files = std::fs::read_dir(&dir)
            .expect("corpus directory")
            .map(|entry| entry.expect("directory entry").path())
            .filter(|path| path.is_file())
            .collect::<Vec<_>>();
        files.sort();
        files
    }

    /// Replays every file of the corpus named by `TWIN_CONFIG_CORPUS` as decoded
    /// and once per control (the drawn plan with byte 0 set to
    /// [`ConfigPlan::SAME_AS_PRIMARY`], or with one field of plan bytes 2 to 5
    /// cleared; same inner input), and prints per control the files whose
    /// secondary settings the control changes and the files whose end auditor
    /// state differs from the decoded replay. The term step control compares
    /// runs with the term step applied, as `fuzz_twin_terms` runs them. Asserts
    /// nothing about either.
    #[test]
    #[ignore]
    fn diagnostic_reach_per_field() {
        const CONTROLS: [(&str, usize, u8); 12] = [
            ("timers", 0, 0),
            ("lookahead", 2, 0b0001_1100),
            ("handoff", 2, 0b0110_0000),
            ("retry", 3, 0b0000_0111),
            ("skip_mode", 3, 0b0001_1000),
            ("skip_time", 3, 0b1110_0000),
            ("fetch", 4, 0b0000_0111),
            ("fetch_retry", 4, 0b0011_1000),
            ("retention", 4, 0b1100_0000),
            ("forward", 5, 0b0000_0011),
            ("historical", 5, 0b0000_0100),
            ("term_step", 5, 0b0011_1000),
        ];
        let files = corpus_files();
        let mut differs = [0usize; CONTROLS.len()];
        let mut auditor = [0usize; CONTROLS.len()];
        for path in &files {
            let bytes = std::fs::read(path).expect("corpus file");
            let input = decode(&bytes);
            let drawn = FramedInput::<catalog::TwinConfig>::decode(&bytes)
                .extensions
                .2
                .plan_bytes();
            let decoded = run_observed(input.clone(), false);
            let decoded_terms = run_observed(input.clone(), true);
            let mut line = format!(
                "{}\tlen={}\tdrawn={:02x?}",
                path.file_name().expect("file name").to_string_lossy(),
                bytes.len(),
                drawn
            );
            for (c, (name, index, mask)) in CONTROLS.iter().enumerate() {
                let terms = *name == "term_step";
                let mut plan_bytes = drawn;
                if *index == 0 {
                    plan_bytes[0] = ConfigPlan::SAME_AS_PRIMARY;
                } else {
                    plan_bytes[*index] &= !mask;
                }
                let control = TwinConfigInput {
                    plan: ConfigPlan::from_bytes(plan_bytes),
                    inner: input.inner.clone(),
                    tape: input.tape.clone(),
                };
                let changed = settings(&control, terms).1 != settings(&input, terms).1;
                let replay = run_observed(control, terms);
                let reference = if terms { &decoded_terms } else { &decoded };
                let state_differs = replay.auditor != reference.auditor;
                differs[c] += usize::from(changed);
                auditor[c] += usize::from(state_differs);
                line.push_str(&format!(
                    "\t{name}={}{}",
                    u8::from(changed),
                    u8::from(state_differs)
                ));
            }
            println!("{line}");
        }
        println!("files={}", files.len());
        for (c, (name, _, _)) in CONTROLS.iter().enumerate() {
            println!(
                "control {name}: not_primary={} auditor_differs={}",
                differs[c], auditor[c]
            );
        }
    }

    /// Prints, for the corpus named by `TWIN_CONFIG_CORPUS`, how many files give
    /// the secondary engine of `fuzz_twin_terms` another term length than the
    /// run's, and the input length histogram. Runs nothing; asserts nothing.
    #[test]
    #[ignore]
    fn diagnostic_term_lengths() {
        let files = corpus_files();
        let mut other = 0usize;
        let mut lengths = std::collections::BTreeMap::new();
        for path in &files {
            let bytes = std::fs::read(path).expect("corpus file");
            *lengths.entry(bytes.len()).or_insert(0usize) += 1;
            let (_, secondary, primary) = settings(&decode(&bytes), true);
            other += usize::from(secondary.term_length != primary.term_length);
        }
        println!(
            "files={} other_term_length={other} lengths={lengths:?}",
            files.len()
        );
    }

    /// The framed twin config extension keeps the primary's timers on the
    /// empty and all-zero inputs: its XOR constant is this module's
    /// [`ConfigPlan::SAME_AS_PRIMARY`].
    #[test]
    fn the_twin_config_extension_is_the_primary_on_zero_inputs() {
        use commonware_consensus_fuzz_core::{
            extensions::{
                BaseExt, StandardN4, TWIN_CONFIG_SAME_AS_PRIMARY, TermExt, TwinConfigExt,
            },
            framing::FramedInput,
        };

        type Framed = FramedInput<(BaseExt<StandardN4>, TermExt, TwinConfigExt)>;
        assert_eq!(TWIN_CONFIG_SAME_AS_PRIMARY, ConfigPlan::SAME_AS_PRIMARY);
        let prefix = Framed::PREFIX_LEN;
        for raw in [Vec::new(), vec![0; prefix], vec![0; prefix + 8]] {
            let plan_bytes = Framed::decode(&raw).extensions.2.plan_bytes();
            assert_eq!(plan_bytes, ConfigPlan::PRIMARY_BYTES, "{raw:?}");
            assert_eq!(
                ConfigPlan::from_bytes(plan_bytes),
                ConfigPlan::from_bytes(ConfigPlan::PRIMARY_BYTES)
            );
        }
    }
}
