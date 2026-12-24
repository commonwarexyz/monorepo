#[cfg(any(feature = "mocks", test))]
pub mod attributable_mock;
pub mod block_relay;
pub mod bounds;
pub mod byzantine;
pub mod clog;
pub mod disrupter;
pub mod durability;
pub mod extensions;
pub mod fault_budget;
pub mod fault_envelope;
pub mod fault_log;
pub mod framing;
pub mod gray_failure;
pub mod hosts;
pub mod ingress;
pub mod network;
pub mod progress;
pub mod reach;
pub mod rollback;
pub mod simplex;
pub mod simplex_audit;
pub mod single_node_tear;
pub mod sizes;
pub mod slow;
pub mod state_bounds;
#[cfg(any(feature = "mocks", test))]
pub use commonware_consensus::simplex::mocks::scheme as simplex_certificate_mock;
pub mod strategy;
pub mod subscriber_context;
pub mod torn_crash;
mod twins_network;
pub use twins_network::{resolver_view as twins_resolver_view, within_mask as twins_within_mask};
pub mod continuation;
pub mod types;
pub mod utils;
pub mod workloads;
pub mod yielding_sync;
use crate::{
    disrupter::Disrupter,
    simplex_audit::{ActivityRecorder, RecordingAutomaton, RecordingReporter},
    single_node_tear::TornShadowContext,
    strategy::{
        AnyScope, FutureScope, HeaderScope, SmallScope, SplitHeader, Strategy, StrategyChoice,
    },
    subscriber_context::SubscriberContext,
    utils::{
        Action, BaselineTopology, Partition, SetPartition, apply_partition_over_topology,
        link_peers, register,
    },
    yielding_sync::YieldingSyncContext,
};
use arbitrary::Arbitrary;
use commonware_actor::Feedback;
use commonware_consensus::{
    CertifiableAutomaton, Handoff, IndexSubscription, Monitor, Relay as ConsensusRelay, Reporter,
    Reporters, Viewable,
    simplex::{
        Engine, Floor, ForwardPolicy, Plan, SkipBudget, SkipPolicy, config,
        elector::Config as ElectorConfig,
        mocks::{application, relay, reporter, twins},
        types::{Activity, Artifact, Context as SimplexContext},
    },
    types::{Delta, Epoch, TermLength, View, ViewDelta},
};
use commonware_cryptography::{
    Digest, Sha256,
    certificate::{Attester as CertificateScheme, Roster, ScopeCfg, Verifier},
    sha256::Digest as Sha256Digest,
};
use commonware_p2p::simulated::{Config as NetworkConfig, Link, Network, Oracle};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock, Error as RuntimeError, Handle, ReadOptions, Spawner, Supervisor as _,
    buffer::paged::CacheRef, deterministic, reschedule,
};
use commonware_storage::journal::{
    Error as JournalError,
    segmented::variable::{Config as JConfig, Journal, Recovery},
};
use commonware_utils::{
    Array, FuzzRng, NZDuration, NZU16, NZU32, NZU64, NZUsize, NonZeroDuration, channel::mpsc,
    probability,
};
use rand::RngExt as _;
#[cfg(any(feature = "mocks", test))]
pub use simplex::{
    SimplexBls12381ThresholdVrf, SimplexCertificateMock, SimplexCertificateMockAttributable,
    SimplexCertificateMockByzantineFirstLeader, SimplexCertificateMockCustomRoundRobin,
};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    panic,
    sync::Arc,
    time::Duration,
};

pub const EPOCH: u64 = 333;

pub const FUZZ_LOG_ENV: &str = "CONSENSUS_FUZZ_LOG";

pub const VIEWS_PER_SECTION: NonZeroU64 = NZU64!(16);
pub const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
pub const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);
/// Index of the byzantine validator in `participants`. Single source of truth
/// for the fixed byzantine identity used by the ByzzFuzz and marshal multi-node
/// models (sender selection, injector key, invariant/liveness exclusion).
pub const BYZANTINE_IDX: usize = 0;
pub const FAULT_INJECTION_RATIO: u64 = 5;
pub const MIN_NUMBER_OF_FAULTS: u64 = 2;
pub const MIN_REQUIRED_CONTAINERS: u64 = 1;
pub const MAX_REQUIRED_CONTAINERS: u64 = 30;

/// Fewest containers a quiet pair run finalizes.
pub const QUIET_PAIR_MIN_CONTAINERS: u64 = 16;
pub const MIN_TERM_LENGTH: u32 = 1;
pub const MAX_TERM_LENGTH: u32 = 5;
/// Scripted adversarial rounds a twins campaign generates at most. Each round
/// is one leader term, so the scripted prefix spans `rounds * term_length`
/// views before the liveness gate starts counting.
pub const TWINS_MAX_ROUNDS: u64 = 8;
pub const MAX_SLEEP_DURATION: Duration = Duration::from_secs(15);
pub const FUZZ_RUNTIME_TIMEOUT_FLOOR: Duration = Duration::from_secs(360);
/// Budget per finalization a liveness gate demands. Sized for stable leaders
/// facing an equivocating twin, where a nullify inside a term withholds
/// finalize votes for the rest of that term (see `Same-Term Vote Safety` in
/// [commonware_consensus::simplex]), so a finalization costs several views.
pub const FUZZ_RUNTIME_TIMEOUT_PER_CONTAINER: Duration = Duration::from_secs(14);
/// Budget per view of a twins run's scripted adversarial prefix, sized for a
/// term that stalls rather than one that certifies promptly.
const FUZZ_RUNTIME_TIMEOUT_PER_PREFIX_VIEW: Duration = Duration::from_secs(3);
/// Bounded pre-GST fault phase: how long network faults stay active before a
/// run that has not already finished is given a GST transition. Shared by the
/// ByzzFuzz runner and the marshal multi-node liveness runner.
pub const FAULT_PHASE: Duration = Duration::from_secs(30);
pub const NAMESPACE: &[u8] = b"consensus_fuzz";
pub const MAX_RAW_BYTES: usize = 32_768;
pub const DEFAULT_MAILBOX_SIZE: NonZeroUsize = NZUsize!(1024);

/// Honest handoff decisions: wait for parent certification, relay early but hold the vote,
/// or vote early.
pub const HANDOFF_DECISIONS: [Handoff<()>; 3] =
    [Handoff::Wait, Handoff::Stage(()), Handoff::Vote(())];

/// Simulated-time deadline for a run, derived from the work it demands: a run
/// traverses `prefix_views` scripted adversarial views (zero outside twins) and
/// then waits for `required_containers` finalizations at every checked reporter.
/// The floor keeps cheap runs at the budget they have always had.
pub fn fuzz_runtime_timeout(required_containers: u64, prefix_views: u64) -> Duration {
    let scale =
        |unit: Duration, count: u64| unit.saturating_mul(u32::try_from(count).unwrap_or(u32::MAX));
    scale(FUZZ_RUNTIME_TIMEOUT_PER_CONTAINER, required_containers)
        .saturating_add(scale(FUZZ_RUNTIME_TIMEOUT_PER_PREFIX_VIEW, prefix_views))
        .max(FUZZ_RUNTIME_TIMEOUT_FLOOR)
}

/// Views of scripted adversarial prefix a twins run traverses before its
/// liveness gate opens (see `MockTwinsBackend::framework`).
pub fn twins_prefix_views(required_containers: u64, term_length: TermLength) -> u64 {
    required_containers
        .clamp(1, TWINS_MAX_ROUNDS)
        .saturating_mul(term_length.get())
}

pub fn bounded_fuzz_runtime_config(
    raw_bytes: &[u8],
    required_containers: u64,
    prefix_views: u64,
) -> deterministic::Config {
    deterministic::Config::new()
        .with_rng(FuzzRng::new(raw_bytes.to_vec()))
        .with_timeout(Some(fuzz_runtime_timeout(
            required_containers,
            prefix_views,
        )))
}

/// Samples the mailbox capacity of an honest engine: the default for half the inputs,
/// otherwise 1, 2, 4, 512 or 2048 messages.
pub fn fuzz_mailbox_size(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<NonZeroUsize> {
    Ok(match u.int_in_range(0..=99)? {
        0..=49 => DEFAULT_MAILBOX_SIZE,
        50..=59 => NZUsize!(1),
        60..=69 => NZUsize!(2),
        70..=79 => NZUsize!(4),
        80..=89 => NZUsize!(512),
        _ => NZUsize!(2048),
    })
}

/// Network configuration for fuzz testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Configuration {
    /// Total number of nodes.
    pub n: u32,
    /// Number of faulty (Byzantine) nodes.
    pub faults: u32,
    /// Number of correct (honest) nodes.
    pub correct: u32,
}

impl Configuration {
    pub const fn new(n: u32, faults: u32, correct: u32) -> Self {
        Self { n, faults, correct }
    }

    /// Returns true if this configuration is valid:
    /// number of faulty and correct nodes satisfy the protocol fault tolerance constraints.
    /// A valid configuration is required for the protocol to make progress in periods of synchrony (liveness).
    pub fn is_valid(&self) -> bool {
        self.faults <= bounds::max_faults(self.n) && self.n == self.faults + self.correct
    }

    /// Returns true when every quorum intersection contains an honest
    /// participant, so certificate-derived safety invariants are meaningful.
    pub fn can_finalize(&self) -> bool {
        self.faults <= bounds::max_faults(self.n)
    }
}

/// 4 nodes, 1 faulty, 3 correct (standard BFT config)
pub const N4F1C3: Configuration = Configuration::new(4, 1, 3);
/// 4 nodes, 3 faulty, 1 correct (adversarial majority, no liveness)
pub const N4F3C1: Configuration = Configuration::new(4, 3, 1);
/// 4 nodes, 0 faulty, 4 correct (all nodes are correct)
pub const N4F0C4: Configuration = Configuration::new(4, 0, 4);
/// 7 nodes, 2 faulty, 5 correct (the most faults 7 nodes tolerate; quorum 5)
pub const N7F2C5: Configuration = Configuration::new(7, 2, 5);
/// 7 nodes, 1 faulty, 6 correct
pub const N7F1C6: Configuration = Configuration::new(7, 1, 6);
/// 7 nodes, 0 faulty, 7 correct (all nodes are correct)
pub const N7F0C7: Configuration = Configuration::new(7, 0, 7);
/// 7 nodes, 5 faulty, 2 correct (adversarial majority, no liveness)
pub const N7F5C2: Configuration = Configuration::new(7, 5, 2);

/// The link a degraded network gives every edge of its victim
/// ([`FuzzInput::degraded_victim`]).
pub fn degraded_link() -> Link {
    Link {
        latency: Duration::from_millis(50),
        jitter: Duration::from_millis(50),
        success_rate: probability!(0.6),
    }
}

/// Degrades the links of participant `victim`: each directed edge between it
/// and a peer that `baseline` has and `partition` (the cut active now, if any)
/// leaves connected gets [`degraded_link`], through [`slow::link`].
///
/// # Panics
///
/// Panics if `victim` is not an index of `participants`.
pub async fn setup_degraded_network<P: Array, E: Clock>(
    oracle: &Oracle<P, E>,
    participants: &[P],
    victim: usize,
    baseline: &BaselineTopology,
    partition: Option<&SetPartition>,
) {
    let victim_key = participants
        .get(victim)
        .expect("the degraded victim is a participant");
    let degraded = degraded_link();
    let linked = |sender: usize, receiver: usize| {
        baseline.contains(sender, receiver)
            && partition.is_none_or(|p| p.connected(sender, receiver))
    };
    for (peer_idx, peer) in participants.iter().enumerate() {
        if peer_idx == victim {
            continue;
        }
        if linked(victim, peer_idx) {
            utils::set_link(
                oracle,
                victim_key.clone(),
                peer.clone(),
                slow::link(victim, peer_idx, &degraded),
            )
            .await
            .unwrap();
        }
        if linked(peer_idx, victim) {
            utils::set_link(
                oracle,
                peer.clone(),
                victim_key.clone(),
                slow::link(peer_idx, victim, &degraded),
            )
            .await
            .unwrap();
        }
    }
}

/// Per-iteration choice of `Application::certify` behavior.
///
/// `SingleCancel` and `SinglePending` apply their non-default certifier only to
/// `target_idx`. `RejectView` applies the same deterministic rejection rule to
/// every correct validator and is valid only when that view's proposer is
/// Byzantine. Dedicated audit targets enforce that precondition before using
/// it, preserving both certification consistency and the correct proposer's
/// certifiable-by-construction obligation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertifyChoice {
    Always,
    SingleCancel { target_idx: u8 },
    SinglePending { target_idx: u8 },
    RejectView { view: View },
}

impl CertifyChoice {
    pub fn into_certifier(self, validator_idx: usize) -> application::Certifier<Sha256Digest> {
        match self {
            CertifyChoice::Always => application::Certifier::Always,
            CertifyChoice::SingleCancel { target_idx } => {
                if validator_idx == target_idx as usize {
                    application::Certifier::Cancel
                } else {
                    application::Certifier::Always
                }
            }
            CertifyChoice::SinglePending { target_idx } => {
                if validator_idx == target_idx as usize {
                    application::Certifier::Pending
                } else {
                    application::Certifier::Always
                }
            }
            CertifyChoice::RejectView { view } => {
                application::Certifier::Custom(Box::new(move |round, _| round.view() != view))
            }
        }
    }
}

/// Per-iteration filter for fuzz-local mock block payload delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockFilterChoice {
    None,
    DropRecipient { view: View, target_idx: u8 },
}

/// Per-iteration shape of the [Reporters] combinator wrapping each honest
/// engine's reporter, driving coverage of `commonware_consensus::reporter`.
/// Compromised twin engines keep raw reporters. The real reporter is always
/// present so liveness checks keep working; the variant picks its slot and
/// what (if anything) occupies the other one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReporterWiring {
    /// `(Some(real), None)`
    Solo,
    /// `(None, Some(Some(real)))`
    SecondSlot,
    /// `(Some(real), Some(None))`
    EmptySlot,
    /// `(Some(real), Some(Some(probe)))`
    ProbeSecond(Feedback),
    /// `(Some(probe), Some(Some(real)))`
    ProbeFirst(Feedback),
}

impl Arbitrary<'_> for ReporterWiring {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let feedback = |u: &mut arbitrary::Unstructured<'_>| {
            Ok(match u.int_in_range(0..=2)? {
                0 => Feedback::Ok,
                1 => Feedback::Backoff,
                _ => Feedback::Closed,
            })
        };
        Ok(match u.int_in_range(0..=4)? {
            0 => Self::Solo,
            1 => Self::SecondSlot,
            2 => Self::EmptySlot,
            3 => Self::ProbeSecond(feedback(u)?),
            _ => Self::ProbeFirst(feedback(u)?),
        })
    }
}

impl ReporterWiring {
    fn wire<R: Reporter>(self, real: R) -> WiredReporter<R> {
        let real = FuzzReporter::Real(real);
        match self {
            Self::Solo => Reporters::from((real, None::<Option<FuzzReporter<R>>>)),
            Self::SecondSlot => Reporters::from((None::<FuzzReporter<R>>, Some(real))),
            Self::EmptySlot => Reporters::from((real, None::<FuzzReporter<R>>)),
            Self::ProbeSecond(feedback) => {
                Reporters::from((real, Some(FuzzReporter::Probe(feedback))))
            }
            Self::ProbeFirst(feedback) => {
                Reporters::from((Some(FuzzReporter::Probe(feedback)), Some(real)))
            }
        }
    }
}

/// Slot occupant for [ReporterWiring]: the real reporter or a probe that
/// returns a fixed [Feedback], exercising `combine` with non-`Ok` values
/// (the engine discards reporter feedback, so any value is liveness-safe).
#[derive(Clone)]
pub(crate) enum FuzzReporter<R> {
    Real(R),
    Probe(Feedback),
}

impl<R: Reporter> Reporter for FuzzReporter<R> {
    type Activity = R::Activity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match self {
            Self::Real(reporter) => reporter.report(activity),
            Self::Probe(feedback) => *feedback,
        }
    }
}

type WiredReporter<R> = Reporters<FuzzReporter<R>, Option<FuzzReporter<R>>>;

struct FuzzInputDebug<'a>(&'a FuzzInput);

impl fmt::Debug for FuzzInputDebug<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let input = self.0;
        f.debug_struct("FuzzInput")
            .field("raw_bytes_len", &input.raw_bytes.len())
            .field("required_containers", &input.required_containers)
            .field("term_length", &input.term_length)
            .field("optimistic_views", &input.optimistic_views)
            .field("handoff", &input.handoff)
            .field("degraded_network", &input.degraded_network)
            .field("configuration", &input.configuration)
            .field("partition", &input.partition)
            .field("strategy", &input.strategy)
            .field("mailbox_size", &input.mailbox_size)
            .field("forwarding", &input.forwarding)
            .field("certify", &input.certify)
            .field("block_filter", &input.block_filter)
            .field("reporting", &input.reporting)
            .finish()
    }
}

pub fn print_fuzz_input<P: simplex::Simplex>(mode: Mode, input: &FuzzInput) {
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!(
            "consensus fuzz configuration: mode={mode:?} effective_term_length={:?} input={:?}",
            P::effective_term_length(input.term_length),
            FuzzInputDebug(input)
        );
    }
}

#[derive(Debug, Clone)]
pub struct FuzzInput {
    pub required_containers: u64,
    pub term_length: TermLength,
    /// Optimistic lookahead every honest engine's elector is built with (a
    /// no-op for single-view terms); zero for half the inputs. A nonzero value
    /// under a multi-view term lets the entry-evidence invariants accept an
    /// intra-term notarize vote inside the optimistic issuance window.
    pub optimistic_views: ViewDelta,
    /// Selects slow certifiers: in a standard run with no Byzantine
    /// participant, no network fault, no failing certifier and no withheld
    /// block, `true` makes the two highest-index validators certify with an
    /// 80 ms mean latency. Other drivers ignore it. Always `true` for a quiet pair input
    /// (the 5% arm of the configuration draw), which also gets a connected
    /// partition, `CertifyChoice::Always`, `BlockFilterChoice::None`, at least
    /// one optimistic view, at least [`QUIET_PAIR_MIN_CONTAINERS`] containers
    /// and `Handoff::Vote` at term length 1.
    pub slow_certifiers: bool,
    /// Handoff decision every honest application returns for a term-start
    /// proposal whose parent is not yet certified.
    pub handoff: Handoff<()>,
    pub degraded_network: bool,
    /// The participant whose links a degraded network degrades
    /// ([`setup_degraded_network`]). An honest node in a valid configuration;
    /// the last node (`n - 1`) for inputs that do not draw it.
    pub degraded_victim: usize,
    pub configuration: Configuration,
    pub partition: Partition,
    pub strategy: StrategyChoice,
    /// Per-iteration mailbox capacity threaded into every honest engine.
    pub mailbox_size: NonZeroUsize,
    /// Per-iteration forwarding policy threaded into every engine the harness
    /// spawns. Sampling lets the fuzzer drive coverage of all three arms of
    /// `batcher::forward_targets` instead of pinning to `Disabled`.
    pub forwarding: ForwardPolicy,
    /// Per-iteration certify policy threaded into every honest validator
    /// the harness spawns.
    pub certify: CertifyChoice,
    /// Per-iteration fuzz-local mock block relay filter.
    pub block_filter: BlockFilterChoice,
    /// Per-iteration reporter wiring threaded into every honest engine
    /// the harness spawns.
    pub reporting: ReporterWiring,
    /// Whether the run may arm fuzzed store and buffer sizes
    /// ([`sizes::arm`]); `true` on every input that does not draw it.
    pub sizes_enable: bool,
    /// Runtime entropy peeked from the start of the input, capped at
    /// [`MAX_RAW_BYTES`]. Empty on hand-built inputs, which fall back to
    /// `raw_bytes` via [`Self::runtime_tape`].
    pub tape: Vec<u8>,
    pub raw_bytes: Vec<u8>,
}

/// Which root a fuzz input grows from.
///
/// The root is the scenario an input decodes to once its bytes run out, which
/// is all of a short input past its first few draws. Every weighted selector
/// lists its arms from mild to harsh:
///
/// - [`Polarity::Mild`] falls back to the first, mildest arm of each selector.
/// - [`Polarity::Harsh`] falls back to the last, harshest arm.
///
/// Over uniformly random bytes both polarities pick each arm at the same rate;
/// they differ only in where an exhausted selector falls back to. A given byte
/// string, however, decodes to different scenarios under the two, because
/// Harsh mirrors every selector byte, so corpora and crash files are not
/// interchangeable between the mild and harsh targets.
///
/// Selectors with no harsher end, or whose harsh arm would leave the root with
/// nothing to check (the configuration and withheld block delivery), are always
/// drawn as [`Polarity::Mild`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Polarity {
    Mild,
    Harsh,
}

/// Picks one arm by weight and reads exactly one byte.
///
/// Each arm is `(weight, value)`. The weights are percentages and sum to 100.
/// List the arms from mild to harsh: when the input has no byte left,
/// [`Polarity::Mild`] returns the first arm and [`Polarity::Harsh`] the
/// last.
fn pick<T, const N: usize>(
    u: &mut arbitrary::Unstructured<'_>,
    polarity: Polarity,
    arms: [(u32, T); N],
) -> arbitrary::Result<T> {
    debug_assert_eq!(arms.iter().map(|(weight, _)| weight).sum::<u32>(), 100);

    // A missing byte reads as 0. Harsh mirrors the byte, so 0 becomes 255 and
    // lands in the last arm, and every arm keeps its share of the 256 values.
    let byte = match polarity {
        Polarity::Mild => u8::arbitrary(u)?,
        Polarity::Harsh => !u8::arbitrary(u)?,
    };

    // Scale the byte to a percentile in 0..=99, then walk the arms until the
    // percentile falls inside one.
    let mut percentile = u32::from(byte) * 100 / 256;
    for (weight, arm) in arms {
        if percentile < weight {
            return Ok(arm);
        }
        percentile -= weight;
    }
    unreachable!("arm weights must sum to 100")
}

impl Arbitrary<'_> for FuzzInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Self::decode(u, Polarity::Mild)
    }
}

/// A [`FuzzInput`] that grows from the harsh root: a selector the input is
/// too short to reach takes its last, harshest arm.
///
/// With no bytes its root is an adaptive partition, `AnyScope` and `SilentLeader`.
#[derive(Debug, Clone)]
pub struct HarshFuzzInput(pub FuzzInput);

impl Arbitrary<'_> for HarshFuzzInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        FuzzInput::decode(u, Polarity::Harsh).map(Self)
    }
}

impl FuzzInput {
    /// Whether the run has degraded links ([`degraded_link`] on every edge of
    /// [`Self::degraded_victim`]): `degraded_network` on a connected network. The
    /// one predicate for network setup, GST and fault-budget admission.
    pub fn degraded_links_active(&self) -> bool {
        self.degraded_network && self.partition.is_connected()
    }

    /// Runtime entropy for deterministic scheduling and GST draws: `tape` when
    /// non-empty, falling back to `raw_bytes` for hand-built test inputs.
    pub fn runtime_tape(&self) -> &[u8] {
        if self.tape.is_empty() {
            &self.raw_bytes
        } else {
            &self.tape
        }
    }

    /// Decodes an input whose selectors fall back to `polarity`'s end once the
    /// bytes run out.
    ///
    /// The draws that are not selectors (counts, indices, the mailbox size and
    /// the reporter wiring) fall back to their low end under both polarities.
    fn decode(u: &mut arbitrary::Unstructured<'_>, polarity: Polarity) -> arbitrary::Result<Self> {
        // Runtime entropy peeked before any draw so short inputs get distinct
        // runtime tapes without shifting the configuration draws.
        let tape = u
            .peek_bytes(u.len().min(MAX_RAW_BYTES))
            .map(<[u8]>::to_vec)
            .unwrap_or_default();

        // Run shape.
        let required_containers =
            u.int_in_range(MIN_REQUIRED_CONTAINERS..=MAX_REQUIRED_CONTAINERS)?;
        let term_length =
            TermLength::new(NZU32!(u.int_in_range(MIN_TERM_LENGTH..=MAX_TERM_LENGTH)?));
        let optimistic_views = ViewDelta::new(sample_optimistic_views(u, term_length)?);
        let handoff = *u.choose(&HANDOFF_DECISIONS)?;

        // Network partition. The static index is drawn for every input, so the
        // bytes after it keep their position whichever arm is picked. It names
        // one of the 14 non-trivial set partitions of {0,1,2,3} at N4[1..15]
        // (Bell(4) - 1 = 14: the single-block partition equals `Connected`).
        // An adaptive partition gets its round-indexed schedule later.
        let static_idx = u.int_in_range(1..=14)?;
        let partition = pick(
            u,
            polarity,
            [
                (30, Partition::Connected),
                (20, Partition::Static(SetPartition::n4(static_idx))),
                (50, Partition::Adaptive(Vec::new())),
            ],
        )?;

        // Participants. Always mild: `N4F1C3` is both the main configuration
        // and the one with a Byzantine participant, so it has no harsher end
        // to fall back to. A quiet pair is `N4F0C4` with the coercions after
        // the last draw.
        let (configuration, quiet_pair) = pick(
            u,
            Polarity::Mild,
            [
                (90, (N4F1C3, false)),
                (5, (N4F0C4, true)),
                (5, (N4F0C4, false)),
            ],
        )?;

        // Slow certifiers, for a run with no Byzantine participant only. Drawn
        // for every input, like the static index: a target may set the
        // configuration after the decode.
        let slow_certifiers = u.arbitrary()?;

        // Degraded links, for a connected run that is not a quiet pair, of any
        // configuration. Drawn for every input, like the static index.
        let degraded = pick(u, polarity, [(99, false), (1, true)])?;
        let degraded_network = degraded && partition == Partition::Connected && !quiet_pair;

        // Byzantine strategy. With no bytes left the fault bound is the whole
        // run, so a short input does not confine its faults to the first round.
        let fault_rounds_bound =
            required_containers - u.int_in_range(0..=required_containers - 1)?;
        let min_fault_rounds = MIN_NUMBER_OF_FAULTS.min(fault_rounds_bound);
        let max_fault_rounds = (fault_rounds_bound / FAULT_INJECTION_RATIO).max(min_fault_rounds);
        let fault_rounds = u.int_in_range(min_fault_rounds..=max_fault_rounds)?;
        let small_scope = StrategyChoice::SmallScope {
            fault_rounds,
            fault_rounds_bound,
        };
        let future_scope = StrategyChoice::FutureScope {
            fault_rounds,
            fault_rounds_bound,
        };
        let strategy = pick(
            u,
            polarity,
            [
                (80, small_scope),
                (10, future_scope),
                (10, StrategyChoice::AnyScope),
            ],
        )?;

        let mailbox_size = fuzz_mailbox_size(u)?;

        // Forwarding policy. `Disabled` covers the no-op path, `SilentVoters`
        // drives `forward_targets` into `missing_voters` and `SilentLeader`
        // into its leader-only branch.
        let forwarding = pick(
            u,
            polarity,
            [
                (33, ForwardPolicy::Disabled),
                (33, ForwardPolicy::SilentVoters),
                (34, ForwardPolicy::SilentLeader),
            ],
        )?;

        // Single-target cancel/pending variants require N4F0C4, where disabling
        // one certifier still leaves a finalize quorum. Rejected certification
        // is enabled separately by dedicated audit targets only when their
        // statically known leader schedule selects the Byzantine participant.
        let certify = if configuration == N4F0C4 {
            let target_idx = u.int_in_range(0..=configuration.n as u8 - 1)?;
            pick(
                u,
                polarity,
                [
                    (60, CertifyChoice::Always),
                    (20, CertifyChoice::SinglePending { target_idx }),
                    (20, CertifyChoice::SingleCancel { target_idx }),
                ],
            )?
        } else {
            CertifyChoice::Always
        };

        // Withheld block delivery. Always mild: a run that withholds a block
        // checks no progress, so no root may start from one.
        let withhold = pick(u, Polarity::Mild, [(90, false), (10, true)])?;
        let block_filter = if withhold {
            BlockFilterChoice::DropRecipient {
                view: View::new(u.int_in_range(1..=fault_rounds_bound)?),
                target_idx: u
                    .int_in_range(configuration.faults as u8..=configuration.n as u8 - 1)?,
            }
        } else {
            BlockFilterChoice::None
        };

        let reporting = ReporterWiring::arbitrary(u)?;

        // Remaining bytes for positional readers and the mallory mutator.
        let remaining = u.len().min(MAX_RAW_BYTES);
        let raw_bytes = u.bytes(remaining)?.to_vec();

        // A quiet pair input is a fault-free run with two slow certifiers that is
        // long enough, and pipelined enough, for a follower to lag its leader.
        let (
            partition,
            certify,
            block_filter,
            slow_certifiers,
            optimistic_views,
            required_containers,
            handoff,
        ) = if quiet_pair {
            (
                Partition::Connected,
                CertifyChoice::Always,
                BlockFilterChoice::None,
                true,
                ViewDelta::new(optimistic_views.get().max(1)),
                required_containers.max(QUIET_PAIR_MIN_CONTAINERS),
                if term_length.get() == 1 {
                    Handoff::Vote(())
                } else {
                    handoff
                },
            )
        } else {
            (
                partition,
                certify,
                block_filter,
                slow_certifiers,
                optimistic_views,
                required_containers,
                handoff,
            )
        };

        Ok(Self {
            tape,
            raw_bytes,
            partition,
            configuration,
            degraded_network,
            degraded_victim: configuration.n as usize - 1,
            required_containers,
            term_length,
            optimistic_views,
            slow_certifiers,
            handoff,
            strategy,
            mailbox_size,
            forwarding,
            certify,
            block_filter,
            reporting,
            sizes_enable: true,
        })
    }
}

pub type PublicKeyOf<P> = <<P as simplex::Simplex>::Scheme as Roster>::Name;
pub type CertCfgOf<P> =
    <<<P as simplex::Simplex>::Scheme as Verifier>::Certificate as commonware_codec::Read>::Cfg;

/// Largest fuzzed optimistic-view value: `term_length + 2` covers the
/// term-length boundary and values beyond it, which production accepts but
/// caps.
fn max_optimistic_views(term_length: TermLength) -> u64 {
    term_length.get() + 2
}

/// Samples the optimistic lookahead: zero (optimistic validation disabled) for
/// half the inputs, so the entry-evidence invariants keep their stricter
/// non-optimistic rule, otherwise uniform over `[1, max_optimistic_views]`.
/// One draw over a doubled range keeps the byte consumption of the plain
/// `[0, max]` domain.
pub fn sample_optimistic_views(
    u: &mut arbitrary::Unstructured<'_>,
    term_length: TermLength,
) -> arbitrary::Result<u64> {
    let max = max_optimistic_views(term_length);
    Ok(fold_optimistic_views(u.int_in_range(0..=2 * max - 1)?, max))
}

/// The lookahead and handoff of a harness that draws its run shape from a
/// stream instead of the input decoder, with the decoder's distribution:
/// lookahead zero for half the draws, otherwise uniform over
/// `[1, term_length + 2]` ([`sample_optimistic_views`]), and each of
/// [`HANDOFF_DECISIONS`] for a third.
pub fn draw_lookahead_and_handoff(
    stream: &mut FuzzRng,
    term_length: TermLength,
) -> (ViewDelta, Handoff<()>) {
    let max = max_optimistic_views(term_length);
    let lookahead = fold_optimistic_views(stream.random_range(0..2 * max), max);
    let handoff = HANDOFF_DECISIONS[stream.random_range(0..HANDOFF_DECISIONS.len())];
    (ViewDelta::new(lookahead), handoff)
}

/// Maps a draw over `[0, 2 * max)` to zero for its lower half and to
/// `[1, max]` for its upper half.
fn fold_optimistic_views(raw: u64, max: u64) -> u64 {
    if raw < max { 0 } else { raw - max + 1 }
}

/// Optimistic lookahead for harnesses without a fuzzed optimistic dimension:
/// the marshal scenario drivers, the prefix plans of the marshal continuations
/// and the [`TwinsBackend::optimistic_views`] default.
///
/// Zero keeps the entry-evidence invariants (contiguous certificate
/// progression, certified notarization parents, per-vote entry evidence) on
/// their non-optimistic rule; a nonzero lookahead relaxes them to the
/// optimistic issuance window for intra-term notarizations and notarize votes.
/// The simplex and marshal end-to-end drivers build their engines with their
/// inputs' lookahead instead.
pub const PINNED_OPTIMISTIC_VIEWS: ViewDelta = ViewDelta::zero();

pub type NetworkChannels<P> = (
    (
        commonware_p2p::simulated::Sender<P, deterministic::Context>,
        clog::Receiver<P>,
    ),
    (
        commonware_p2p::simulated::Sender<P, deterministic::Context>,
        clog::Receiver<P>,
    ),
    (
        commonware_p2p::simulated::Sender<P, deterministic::Context>,
        clog::Receiver<P>,
    ),
);

/// Common setup for fuzz tests: network, participants, links.
pub async fn setup_network<P: simplex::Simplex>(
    context: &mut deterministic::Context,
    input: &FuzzInput,
) -> (
    Oracle<PublicKeyOf<P>, deterministic::Context>,
    Vec<PublicKeyOf<P>>,
    Vec<P::Scheme>,
    HashMap<PublicKeyOf<P>, NetworkChannels<PublicKeyOf<P>>>,
) {
    let (participants, schemes) = P::setup(context, NAMESPACE, input.configuration.n);
    setup_network_with_keys::<P>(context, input, participants, schemes).await
}

/// [`setup_network`] for participants and schemes already drawn, such as those of a run
/// that resumes after a runtime crash.
pub async fn setup_network_with_keys<P: simplex::Simplex>(
    context: &mut deterministic::Context,
    input: &FuzzInput,
    participants: Vec<PublicKeyOf<P>>,
    schemes: Vec<P::Scheme>,
) -> (
    Oracle<PublicKeyOf<P>, deterministic::Context>,
    Vec<PublicKeyOf<P>>,
    Vec<P::Scheme>,
    HashMap<PublicKeyOf<P>, NetworkChannels<PublicKeyOf<P>>>,
) {
    let mut oracle = start_network::<P>(context, &participants).await;
    clog::attach(context, &participants);
    gray_failure::attach::<PublicKeyOf<P>>();
    rollback::attach::<PublicKeyOf<P>>();
    slow::attach(&slow::SIMPLEX_CLASSES);

    let registrations = register(&*context, &mut oracle, &participants).await;

    let link = default_link();
    link_peers(
        &mut oracle,
        &participants,
        Action::Link(link.clone()),
        input.partition.set_partition(),
    )
    .await;
    if let Some(partition) = input.partition.set_partition() {
        fault_log::record(fault_log::Event::Cut {
            at: fault_log::now(context),
            partition: *partition,
        });
    }

    if input.degraded_links_active() {
        let baseline = BaselineTopology::full_mesh(participants.len(), &link);
        setup_degraded_network(
            &oracle,
            &participants,
            input.degraded_victim,
            &baseline,
            None,
        )
        .await;
    }

    (oracle, participants, schemes, registrations)
}

/// The network of a run whose network faults start after a lead-in: as
/// [`setup_network`], but every edge of `baseline` gets its healthy link and
/// no other pair is linked, with no cut and no degraded link, and the clogs and
/// slow links are only prepared ([`clog::prepare`], [`slow::prepare`]). The
/// runner applies the faults at their onset.
pub async fn setup_baseline_network<P: simplex::Simplex>(
    context: &mut deterministic::Context,
    configuration: Configuration,
    baseline: &BaselineTopology,
) -> (
    Oracle<PublicKeyOf<P>, deterministic::Context>,
    Vec<PublicKeyOf<P>>,
    Vec<P::Scheme>,
    HashMap<PublicKeyOf<P>, NetworkChannels<PublicKeyOf<P>>>,
) {
    let (participants, schemes) = P::setup(context, NAMESPACE, configuration.n);
    let mut oracle = start_network::<P>(context, &participants).await;
    clog::prepare(&participants);
    gray_failure::attach::<PublicKeyOf<P>>();
    rollback::attach::<PublicKeyOf<P>>();
    slow::prepare(&slow::SIMPLEX_CLASSES);

    let registrations = register(&*context, &mut oracle, &participants).await;
    for (i1, v1) in participants.iter().enumerate() {
        for (i2, v2) in participants.iter().enumerate() {
            if let Some(link) = baseline.link(i1, i2) {
                oracle
                    .add_link(v1.clone(), v2.clone(), slow::link(i1, i2, link))
                    .await
                    .unwrap();
            }
        }
    }

    (oracle, participants, schemes, registrations)
}

/// Starts the simulated network of `participants`.
pub(crate) async fn start_network<P: simplex::Simplex>(
    context: &deterministic::Context,
    participants: &[PublicKeyOf<P>],
) -> Oracle<PublicKeyOf<P>, deterministic::Context> {
    let (network, oracle) = Network::new_with_peers(
        context.child("network"),
        NetworkConfig {
            max_size: continuation::MAX_MESSAGE,
            max_peers_per_set: NZUsize!(participants.len()),
            disconnect_on_block: false,
            tracked_peer_sets: NZUsize!(1),
        },
        participants.to_vec(),
    )
    .await;
    network.start();
    oracle
}

/// Start a Disrupter with an explicit consensus `epoch`.
/// The marshal liveness target passes `Epoch::zero()` so the disrupter shares
/// the epoch its honest engines run in (making it an in-epoch adversary rather
/// than wrong-epoch noise), and the publisher of the blocks it leads with
/// ([`disrupter::Publisher`]), if any.
// Only the mocks-gated marshal end-to-end runner calls this thin wrapper; the
// other disrupter paths use the `_and_relay`/`_relay_and_tag` variants directly.
#[cfg(feature = "mocks")]
#[allow(clippy::too_many_arguments)]
pub fn start_disrupter_with_epoch<P: simplex::Simplex>(
    context: deterministic::Context,
    scheme: P::Scheme,
    strategy: &StrategyChoice,
    required_containers: u64,
    epoch: Epoch,
    vote_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    certificate_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    resolver_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    publisher: Option<Arc<dyn disrupter::Publisher<PublicKeyOf<P>>>>,
) {
    start_disrupter_with_publisher::<P>(
        context,
        scheme,
        strategy,
        required_containers,
        epoch,
        vote_network,
        certificate_network,
        resolver_network,
        None,
        None,
        0,
        publisher,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn start_disrupter_with_epoch_and_relay<P: simplex::Simplex>(
    context: deterministic::Context,
    scheme: P::Scheme,
    strategy: &StrategyChoice,
    required_containers: u64,
    epoch: Epoch,
    vote_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    certificate_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    resolver_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    block_relay: Option<Arc<block_relay::Relay<PublicKeyOf<P>>>>,
) {
    start_disrupter_with_epoch_relay_and_tag::<P>(
        context,
        scheme,
        strategy,
        required_containers,
        epoch,
        vote_network,
        certificate_network,
        resolver_network,
        block_relay,
        None,
        0,
    );
}

/// Like [`start_disrupter_with_epoch_and_relay`], but tags the mock blocks it
/// publishes to `block_relay` with `block_relay_tag` (one half of a simulated
/// twin identity) when given, and moves its fault views, sampled among the
/// first `required_containers` views, `view_offset` views later.
#[allow(clippy::too_many_arguments)]
pub fn start_disrupter_with_epoch_relay_and_tag<P: simplex::Simplex>(
    context: deterministic::Context,
    scheme: P::Scheme,
    strategy: &StrategyChoice,
    required_containers: u64,
    epoch: Epoch,
    vote_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    certificate_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    resolver_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    block_relay: Option<Arc<block_relay::Relay<PublicKeyOf<P>>>>,
    block_relay_tag: Option<u64>,
    view_offset: u64,
) -> Handle<()> {
    start_disrupter_with_publisher::<P>(
        context,
        scheme,
        strategy,
        required_containers,
        epoch,
        vote_network,
        certificate_network,
        resolver_network,
        block_relay,
        block_relay_tag,
        view_offset,
        None,
    )
}

/// [`start_disrupter_with_epoch_relay_and_tag`] with the publisher of the
/// blocks it leads with when it has no block relay
/// ([`disrupter::Publisher`]).
#[allow(clippy::too_many_arguments)]
fn start_disrupter_with_publisher<P: simplex::Simplex>(
    context: deterministic::Context,
    scheme: P::Scheme,
    strategy: &StrategyChoice,
    required_containers: u64,
    epoch: Epoch,
    vote_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    certificate_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    resolver_network: (
        impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ),
    block_relay: Option<Arc<block_relay::Relay<PublicKeyOf<P>>>>,
    block_relay_tag: Option<u64>,
    view_offset: u64,
    publisher: Option<Arc<dyn disrupter::Publisher<PublicKeyOf<P>>>>,
) -> Handle<()> {
    match *strategy {
        StrategyChoice::SmallScope {
            fault_rounds,
            fault_rounds_bound,
        } => {
            let disrupter = Disrupter::new_with_epoch_relay_and_tag(
                context,
                scheme,
                SmallScope {
                    fault_rounds,
                    fault_rounds_bound,
                },
                required_containers,
                epoch,
                block_relay,
                block_relay_tag,
            );
            disrupter
                .with_publisher(publisher)
                .shift_faulty_views(view_offset)
                .start(vote_network, certificate_network, resolver_network)
        }
        StrategyChoice::AnyScope => {
            let disrupter = Disrupter::new_with_epoch_relay_and_tag(
                context,
                scheme,
                AnyScope,
                required_containers,
                epoch,
                block_relay,
                block_relay_tag,
            );
            disrupter
                .with_publisher(publisher)
                .shift_faulty_views(view_offset)
                .start(vote_network, certificate_network, resolver_network)
        }
        StrategyChoice::FutureScope {
            fault_rounds,
            fault_rounds_bound,
        } => {
            let disrupter = Disrupter::new_with_epoch_relay_and_tag(
                context,
                scheme,
                FutureScope {
                    fault_rounds,
                    fault_rounds_bound,
                },
                required_containers,
                epoch,
                block_relay,
                block_relay_tag,
            );
            disrupter
                .with_publisher(publisher)
                .shift_faulty_views(view_offset)
                .start(vote_network, certificate_network, resolver_network)
        }
        StrategyChoice::HeaderScope {
            fault_rounds,
            fault_rounds_bound,
            mutation,
        } => {
            let disrupter = Disrupter::new_with_epoch_relay_and_tag(
                context,
                scheme,
                HeaderScope {
                    fault_rounds,
                    fault_rounds_bound,
                    mutation,
                },
                required_containers,
                epoch,
                block_relay,
                block_relay_tag,
            );
            disrupter
                .with_publisher(publisher)
                .shift_faulty_views(view_offset)
                .start(vote_network, certificate_network, resolver_network)
        }
        StrategyChoice::SplitHeader {
            fault_rounds,
            fault_rounds_bound,
        } => {
            let disrupter = Disrupter::new_with_epoch_relay_and_tag(
                context,
                scheme,
                SplitHeader {
                    fault_rounds,
                    fault_rounds_bound,
                },
                required_containers,
                epoch,
                block_relay,
                block_relay_tag,
            );
            disrupter
                .with_publisher(publisher)
                .shift_faulty_views(view_offset)
                .start(vote_network, certificate_network, resolver_network)
        }
    }
}

/// Whether a [`ManagedValidator`]'s engine is running, has been crash-stopped, or
/// was restarted with empty storage.
/// A crash-stop is permanent for the crashed INCARNATION but not terminal for the
/// run: after [`Running`](Self::Running) transitions to [`Crashed`](Self::Crashed)
/// the old engine/application tasks are aborted and never resurrected, yet the
/// episode continues over the surviving quorum (the crashed node is dropped from the
/// liveness watch; its retained reporter stays in the safety set). A durable restart
/// is a separate fault that rebuilds fresh tasks and returns to `Running` in one
/// step, so it never leaves the node in `Crashed` (see `commonware_consensus_fuzz_simplex::mallory::lifecycle`).
/// An [`Amnesiac`](Self::Amnesiac) node has a LIVE engine but was rebuilt on a fresh
/// (empty) storage partition, so it has forgotten its durable state (including signed
/// votes) and may equivocate: it is treated as Byzantine for the rest of the episode
/// (excluded from the honest safety and liveness sets), not terminal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ValidatorLifecycle {
    /// The engine and application tasks are live.
    Running,
    /// The engine and application tasks were aborted and awaited to termination.
    Crashed,
    /// The engine was rebuilt on a fresh (empty) storage partition: it has forgotten
    /// its durable state and is treated as Byzantine for the rest of the episode.
    Amnesiac,
}

/// An honest validator whose engine/application task handles are RETAINED (not
/// dropped) so its lifecycle can be managed at runtime: crash-stopped or durably
/// restarted (Mallory mode, PR5+). The reporter is Arc-backed, so its safety
/// history survives a crash and a clone reflects the live engine's state.
///
/// `EC` defaults to the backend's own elector so most callers write
/// `ManagedValidator<P>`; the generic form exists only so the general
/// [`build_validator`] can carry whatever elector its caller passed.
pub struct ManagedValidator<
    P,
    R = reporter::Reporter<
        deterministic::Context,
        <P as simplex::Simplex>::Scheme,
        <P as simplex::Simplex>::Elector,
        Sha256Digest,
    >,
> where
    P: simplex::Simplex,
{
    /// Index of this validator in the participant set (its faultable identity).
    idx: usize,
    /// This validator's public key; re-registration and rebuild target it.
    validator: PublicKeyOf<P>,
    /// The signing scheme of the current incarnation; a rebuild starts from it.
    scheme: P::Scheme,
    /// Durable storage partition; a durable restart replays it, so it is kept
    /// stable across incarnations.
    partition: String,
    /// Incarnation counter (0 at first build), bumped on each restart. The seam a
    /// later amnesia restart uses to derive a fresh partition.
    generation: u32,
    /// Arc-backed reporter; a restart reuses this instance to retain pre-crash
    /// safety history.
    reporter: R,
    /// Application actor handle, retained so a crash can abort it. `None` once
    /// taken by a crash/restart.
    app_handle: Option<Handle<()>>,
    /// Engine handle, retained so a crash can abort it (aborting cascades to every
    /// engine sub-task). `None` once taken by a crash/restart.
    engine_handle: Option<Handle<()>>,
    /// Whether an engine of this validator, in any incarnation, returned on its
    /// own (see [`returned`]); kept across crashes and restarts, so the abort of
    /// a returned engine does not hide its return.
    engine_returned: bool,
    /// Whether the engine is currently running or has been crash-stopped.
    lifecycle: ValidatorLifecycle,
    /// The voter journal read at this validator's last durable restart on `partition`.
    frontier: durability::JournalFrontier,
}

impl<P, R> ManagedValidator<P, R>
where
    P: simplex::Simplex,
    R: Clone,
{
    /// A clone of the Arc-backed reporter (shares live state with this validator).
    pub fn reporter(&self) -> R {
        self.reporter.clone()
    }

    /// This validator's index in the participant set.
    pub fn idx(&self) -> usize {
        self.idx
    }

    /// This validator's public key.
    pub fn validator(&self) -> &PublicKeyOf<P> {
        &self.validator
    }

    /// This validator's signing scheme.
    pub fn scheme(&self) -> &P::Scheme {
        &self.scheme
    }

    /// The durable storage partition (stable across incarnations).
    pub fn partition(&self) -> &str {
        &self.partition
    }

    /// The current lifecycle state.
    pub fn lifecycle(&self) -> ValidatorLifecycle {
        self.lifecycle
    }

    /// Take the engine handle for a crash/restart abort, leaving `None`. An
    /// engine that already returned on its own is recorded first (see
    /// [`Self::engine_returned`]) and leaves no handle to take.
    pub fn take_engine_handle(&mut self) -> Option<Handle<()>> {
        self.engine_returned();
        self.engine_handle.take()
    }

    /// Whether an engine of this validator returned on its own (see
    /// [`returned`]): the running one, or an earlier incarnation's, recorded
    /// when a crash or restart took its handle. An aborted engine, as a crash
    /// leaves it, did not.
    pub fn engine_returned(&mut self) -> bool {
        self.engine_returned |= returned(&mut self.engine_handle);
        self.engine_returned
    }

    /// Take the application handle for a crash/restart abort, leaving `None`.
    pub fn take_app_handle(&mut self) -> Option<Handle<()>> {
        self.app_handle.take()
    }

    /// Judges the voter journal read at a durable restart against the read of the
    /// previous durable restart on the same partition, then records it; see
    /// [`durability::JournalFrontier::advance`].
    pub fn advance_journal_frontier<D>(&mut self, journaled: &JournaledVotes<D>) {
        self.frontier.advance(&self.validator, journaled);
    }

    /// Mark the engine crash-stopped after both handles were aborted and awaited.
    pub fn mark_crashed(&mut self) {
        self.lifecycle = ValidatorLifecycle::Crashed;
    }

    /// Adopt a freshly rebuilt incarnation: take over its engine/application
    /// handles and its scheme, bump the generation, and return to `Running`. The
    /// reporter is unchanged (a durable restart reuses the same instance).
    pub fn adopt(&mut self, rebuilt: ManagedValidator<P, R>) {
        self.app_handle = rebuilt.app_handle;
        self.engine_handle = rebuilt.engine_handle;
        self.scheme = rebuilt.scheme;
        self.generation = self.generation.wrapping_add(1);
        self.lifecycle = ValidatorLifecycle::Running;
    }

    /// Adopt an amnesia-restarted incarnation: take over its engine/application
    /// handles, its scheme, and its FRESH storage partition and reporter (the rebuild used an
    /// empty partition and a clean-slate reporter), bump the generation, and mark
    /// the node [`Amnesiac`](ValidatorLifecycle::Amnesiac). Unlike [`adopt`](Self::adopt)
    /// this replaces the partition, reporter and journal frontier, because the node
    /// forgot its durable state and its new incarnation owns a distinct storage and history.
    pub fn adopt_amnesiac(&mut self, rebuilt: ManagedValidator<P, R>) {
        self.app_handle = rebuilt.app_handle;
        self.engine_handle = rebuilt.engine_handle;
        self.scheme = rebuilt.scheme;
        self.partition = rebuilt.partition;
        self.reporter = rebuilt.reporter;
        self.frontier = rebuilt.frontier;
        self.generation = self.generation.wrapping_add(1);
        self.lifecycle = ValidatorLifecycle::Amnesiac;
    }

    /// This validator's current incarnation counter.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// The voter journal read at this validator's last durable restart.
    pub fn frontier(&self) -> durability::JournalFrontier {
        self.frontier
    }

    /// A crash-stopped validator with no tasks, rebuilt after a runtime crash from what its
    /// last incarnation left: its identity, partition, incarnation counter, reporter and
    /// journal frontier, and whether an engine of it returned on its own (see
    /// [`Self::engine_returned`]). A durable restart then brings it back on its
    /// partition.
    #[allow(clippy::too_many_arguments)]
    pub fn restored(
        idx: usize,
        validator: PublicKeyOf<P>,
        scheme: P::Scheme,
        partition: String,
        generation: u32,
        reporter: R,
        frontier: durability::JournalFrontier,
        engine_returned: bool,
    ) -> Self {
        Self {
            idx,
            validator,
            scheme,
            partition,
            generation,
            reporter,
            app_handle: None,
            engine_handle: None,
            engine_returned,
            lifecycle: ValidatorLifecycle::Crashed,
            frontier,
        }
    }
}

/// Build an honest validator (application, reporter, engine) and RETAIN its task
/// handles in a [`ManagedValidator`]. The storage partition is `validator.to_string()`,
/// matching the historical behavior of the dropped-handle path.
#[allow(clippy::too_many_arguments)]
pub fn build_validator<
    P,
    EC,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    scheme: P::Scheme,
    validator: PublicKeyOf<P>,
    elector: EC,
    relay: Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    leader_timeout: Duration,
    certification_timeout: Duration,
    mailbox_size: NonZeroUsize,
    forwarding: ForwardPolicy,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
    certify: CertifyChoice,
    handoff: Handoff<()>,
    wiring: ReporterWiring,
) -> ManagedValidator<P, reporter::Reporter<deterministic::Context, P::Scheme, EC, Sha256Digest>>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    let partition = validator.to_string();
    build_validator_with_reporter::<P, EC, _, _, _, _, _, _, _>(
        None,
        context,
        oracle,
        participants,
        scheme,
        validator,
        elector,
        relay,
        leader_timeout,
        certification_timeout,
        mailbox_size,
        forwarding,
        partition,
        pending,
        recovered,
        resolver,
        certify,
        handoff,
        wiring,
    )
}

/// The engine settings of [`start_validator_engine_with_settings`] that are not
/// its arguments. [`EngineSettings::default`] holds the values every harness
/// shares, the values [`start_validator_engine`] builds an engine with.
#[derive(Clone, Copy, Debug)]
pub struct EngineSettings {
    /// The engine's `timeout_retry`.
    pub timeout_retry: Duration,
    /// The engine's `fetch_timeout`.
    pub fetch_timeout: NonZeroDuration,
    /// The engine's `fetch_retry_delay`.
    pub fetch_retry_delay: Duration,
    /// The engine's `view_retention`.
    pub view_retention: ViewDelta,
    /// The engine's `skip` policy.
    pub skip: SkipPolicy,
    /// The engine's `views_per_section`.
    pub views_per_section: NonZeroU64,
    /// The engine's `replay_buffer`.
    pub replay_buffer: NonZeroUsize,
    /// The engine's `write_buffer`.
    pub write_buffer: NonZeroUsize,
    /// The engine's `track_historical_votes`.
    pub track_historical_votes: bool,
}

/// The settings every harness shares; the storage sizes come from the run's
/// size plan ([`sizes`]), which keeps them at these values when unarmed.
impl Default for EngineSettings {
    fn default() -> Self {
        Self {
            timeout_retry: Duration::from_secs(10),
            fetch_timeout: NZDuration!(Duration::from_secs(1)),
            fetch_retry_delay: Duration::from_millis(100),
            view_retention: Delta::new(10),
            skip: SkipPolicy::Enabled {
                timeout: Duration::from_secs(11),
                budget: SkipBudget::Participants,
            },
            views_per_section: sizes::views_per_section(VIEWS_PER_SECTION),
            replay_buffer: sizes::replay_buffer(NZUsize!(1024 * 1024)),
            write_buffer: sizes::write_buffer(NZUsize!(1024 * 1024)),
            track_historical_votes: false,
        }
    }
}

/// Starts a production engine over `automaton`, `relay`, `reporter` and `blocker`
/// with the settings every harness shares. `track_historical_votes` is the engine's
/// setting of that name: with it, a round keeps every recorded vote until it is
/// pruned, so a conflicting vote that comes after the certificate is still reported.
#[allow(clippy::too_many_arguments)]
pub fn start_validator_engine<
    P,
    EC,
    Automaton,
    Relay,
    R,
    B,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    context: &deterministic::Context,
    blocker: B,
    scheme: P::Scheme,
    elector: EC,
    automaton: Automaton,
    relay: Relay,
    reporter: R,
    partition: String,
    leader_timeout: Duration,
    certification_timeout: Duration,
    mailbox_size: NonZeroUsize,
    forwarding: ForwardPolicy,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
    track_historical_votes: bool,
) -> Handle<()>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
    Automaton: CertifiableAutomaton<
            Context = SimplexContext<Sha256Digest, PublicKeyOf<P>>,
            Digest = Sha256Digest,
        >,
    Relay:
        ConsensusRelay<Digest = Sha256Digest, Name = PublicKeyOf<P>, Plan = Plan<PublicKeyOf<P>>>,
    R: Reporter<Activity = Activity<P::Scheme, Sha256Digest>>,
    B: commonware_p2p::Blocker<Name = PublicKeyOf<P>>,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    start_validator_engine_with_settings::<P, EC, _, _, _, _, _, _, _, _, _, _>(
        context,
        blocker,
        scheme,
        elector,
        automaton,
        relay,
        reporter,
        partition,
        leader_timeout,
        certification_timeout,
        mailbox_size,
        forwarding,
        pending,
        recovered,
        resolver,
        EngineSettings {
            track_historical_votes,
            ..EngineSettings::default()
        },
    )
}

/// [`start_validator_engine`] with every engine setting that it does not take as
/// an argument from `settings`.
#[allow(clippy::too_many_arguments)]
pub fn start_validator_engine_with_settings<
    P,
    EC,
    Automaton,
    Relay,
    R,
    B,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    context: &deterministic::Context,
    blocker: B,
    scheme: P::Scheme,
    elector: EC,
    automaton: Automaton,
    relay: Relay,
    reporter: R,
    partition: String,
    leader_timeout: Duration,
    certification_timeout: Duration,
    mailbox_size: NonZeroUsize,
    forwarding: ForwardPolicy,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
    settings: EngineSettings,
) -> Handle<()>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
    Automaton: CertifiableAutomaton<
            Context = SimplexContext<Sha256Digest, PublicKeyOf<P>>,
            Digest = Sha256Digest,
        >,
    Relay:
        ConsensusRelay<Digest = Sha256Digest, Name = PublicKeyOf<P>, Plan = Plan<PublicKeyOf<P>>>,
    R: Reporter<Activity = Activity<P::Scheme, Sha256Digest>>,
    B: commonware_p2p::Blocker<Name = PublicKeyOf<P>>,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    start_validator_engine_with_floor::<P, EC, _, _, _, _, _, _, _, _, _, _>(
        context,
        blocker,
        scheme,
        elector,
        automaton,
        relay,
        reporter,
        partition,
        leader_timeout,
        certification_timeout,
        mailbox_size,
        forwarding,
        pending,
        recovered,
        resolver,
        genesis_floor::<P>(),
        settings,
    )
}

/// The floor every engine starts from unless a driver gives it another: the
/// genesis payload of epoch [`EPOCH`].
pub fn genesis_floor<P: simplex::Simplex>() -> Floor<P::Scheme, Sha256Digest> {
    Floor::Genesis(application::genesis::<Sha256>(Epoch::new(EPOCH)))
}

/// [`start_validator_engine_with_settings`] that starts the engine from `floor`
/// instead of the epoch genesis: a [`Floor::Finalized`] engine enters the view
/// after that finalization and journals it.
#[allow(clippy::too_many_arguments)]
pub fn start_validator_engine_with_floor<
    P,
    EC,
    Automaton,
    Relay,
    R,
    B,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    context: &deterministic::Context,
    blocker: B,
    scheme: P::Scheme,
    elector: EC,
    automaton: Automaton,
    relay: Relay,
    reporter: R,
    partition: String,
    leader_timeout: Duration,
    certification_timeout: Duration,
    mailbox_size: NonZeroUsize,
    forwarding: ForwardPolicy,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
    floor: Floor<P::Scheme, Sha256Digest>,
    settings: EngineSettings,
) -> Handle<()>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
    Automaton: CertifiableAutomaton<
            Context = SimplexContext<Sha256Digest, PublicKeyOf<P>>,
            Digest = Sha256Digest,
        >,
    Relay:
        ConsensusRelay<Digest = Sha256Digest, Name = PublicKeyOf<P>, Plan = Plan<PublicKeyOf<P>>>,
    R: Reporter<Activity = Activity<P::Scheme, Sha256Digest>>,
    B: commonware_p2p::Blocker<Name = PublicKeyOf<P>>,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    let (vote_sender, vote_receiver) = pending;
    let (certificate_sender, certificate_receiver) = recovered;
    let (resolver_sender, resolver_receiver) = resolver;

    let engine_cfg = config::Config {
        blocker,
        scheme,
        elector,
        automaton,
        relay,
        reporter,
        partition,
        mailbox_size,
        epoch: Epoch::new(EPOCH),
        floor,
        leader_timeout: NonZeroDuration::new_panic(leader_timeout),
        certification_timeout,
        timeout_retry: NonZeroDuration::new_panic(settings.timeout_retry),
        fetch_timeout: settings.fetch_timeout,
        fetch_retry_delay: settings.fetch_retry_delay,
        view_retention: settings.view_retention,
        skip: settings.skip,
        views_per_section: settings.views_per_section,
        replay_buffer: settings.replay_buffer,
        write_buffer: settings.write_buffer,
        page_cache: CacheRef::new(PAGE_SIZE, sizes::page_cache(PAGE_CACHE_SIZE)),
        strategy: Sequential,
        forward: forwarding,
        track_historical_votes: settings.track_historical_votes,
    };
    let engine = Engine::new(
        YieldingSyncContext::new(
            TornShadowContext::new(
                SubscriberContext::new(context.child("engine")),
                single_node_tear::current(),
            ),
            yielding_sync::turns(),
        ),
        engine_cfg,
    );
    engine.start(
        (vote_sender, vote_receiver),
        (certificate_sender, certificate_receiver),
        (resolver_sender, resolver_receiver),
    )
}

/// The votes and certificates a voter journal holds as durable content, by
/// view and proposal payload (of type `D`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournaledVotes<D = Sha256Digest> {
    /// Lowest view of any artifact in the journal; `None` when the journal is empty.
    pub floor: Option<View>,
    /// `(view, proposal payload)` of every notarize vote in the journal.
    pub notarizes: BTreeSet<(View, D)>,
    /// View of every nullify vote in the journal.
    pub nullifies: BTreeSet<View>,
    /// `(view, proposal payload)` of every finalize vote in the journal.
    pub finalizes: BTreeSet<(View, D)>,
    /// `(view, proposal payload)` of every notarization certificate in the journal.
    pub notarizations: BTreeSet<(View, D)>,
    /// View of every nullification certificate in the journal.
    pub nullifications: BTreeSet<View>,
    /// `(view, proposal payload)` of every finalization certificate in the journal.
    pub finalizations: BTreeSet<(View, D)>,
    /// View of every successful certification in the journal.
    pub certifications: BTreeSet<View>,
    /// Highest view of a finalization certificate in the journal; `None` when it holds none.
    pub max_finalized: Option<View>,
}

impl<D> Default for JournaledVotes<D> {
    fn default() -> Self {
        Self {
            floor: None,
            notarizes: BTreeSet::new(),
            nullifies: BTreeSet::new(),
            finalizes: BTreeSet::new(),
            notarizations: BTreeSet::new(),
            nullifications: BTreeSet::new(),
            finalizations: BTreeSet::new(),
            certifications: BTreeSet::new(),
            max_finalized: None,
        }
    }
}

/// Executor passes [`journaled_votes`] waits for the tasks of an aborted engine
/// to release the voter journal.
///
/// The runtime aborts every descendant of a task when that task is destroyed,
/// and destroys each of them at its next poll, so one or two passes free the
/// journal. A journal that is still open after this many passes has an owner
/// that no abort reached.
pub const JOURNAL_RELEASE_PASSES: u32 = 64;

/// Reads the durable content of the voter journal in `partition`, opened as
/// [`start_validator_engine`] configures it, and returns the votes and
/// certificates it holds (any signer). The journal is opened on a child of
/// `context` with the attribute `read = read`, so each read of a run needs its
/// own `read` value.
///
/// Call it only after every engine on the partition was aborted and its handle
/// awaited. The sub-tasks of such an engine run no more code, but each one owns
/// its storage until the executor polls it once more. While the runtime reports
/// a blob of the journal as open, the read yields to the executor and tries
/// again, at most [`JOURNAL_RELEASE_PASSES`] times.
///
/// Panics if the journal is still open after that, or if it cannot be opened
/// or replayed for another reason.
pub async fn journaled_votes<P: simplex::Simplex>(
    context: deterministic::Context,
    scheme: &P::Scheme,
    partition: &str,
    read: u64,
) -> JournaledVotes {
    journaled_votes_with_digest::<P::Scheme, Sha256Digest>(context, scheme, partition, read).await
}

/// [`journaled_votes`] for a journal whose proposals carry payloads of type
/// `D`, such as the commitments of the coding marshal.
pub async fn journaled_votes_with_digest<S, D>(
    context: deterministic::Context,
    scheme: &S,
    partition: &str,
    read: u64,
) -> JournaledVotes<D>
where
    S: CertificateScheme<Certificate: commonware_codec::Read<Cfg: ScopeCfg<Epoch>>>,
    D: Digest,
{
    let context = context.with_attribute("read", read);
    let mut replay = open_voter_journal::<S, D>(&context, scheme, partition).await;
    let mut votes = JournaledVotes::default();
    while let Some(item) = replay.next().await {
        let (_, _, _, artifact) = item.expect("unable to replay the voter journal");
        let view = artifact.view();
        votes.floor = Some(votes.floor.map_or(view, |floor| floor.min(view)));
        match artifact {
            Artifact::Notarize(vote) => {
                votes.notarizes.insert((view, vote.proposal.payload));
            }
            Artifact::Nullify(_) => {
                votes.nullifies.insert(view);
            }
            Artifact::Finalize(vote) => {
                votes.finalizes.insert((view, vote.proposal.payload));
            }
            Artifact::Notarization(certificate) => {
                votes
                    .notarizations
                    .insert((view, certificate.proposal.payload));
            }
            Artifact::Nullification(_) => {
                votes.nullifications.insert(view);
            }
            Artifact::Finalization(certificate) => {
                votes
                    .finalizations
                    .insert((view, certificate.proposal.payload));
                votes.max_finalized = Some(votes.max_finalized.map_or(view, |max| max.max(view)));
            }
            Artifact::Certification(_, success) => {
                if success {
                    votes.certifications.insert(view);
                }
            }
        }
    }
    drop(replay);
    votes
}

/// Opens the voter journal in `partition` on a child of `context`, as
/// [`start_validator_engine`] configures it, retrying while the runtime reports
/// one of its blobs as open (see [`journaled_votes`]).
async fn open_voter_journal<S, D>(
    context: &deterministic::Context,
    scheme: &S,
    partition: &str,
) -> Recovery<deterministic::Context, Artifact<S, D>>
where
    S: CertificateScheme<Certificate: commonware_codec::Read<Cfg: ScopeCfg<Epoch>>>,
    D: Digest,
{
    let mut passes = 0;
    loop {
        let opened = Journal::<_, Artifact<S, D>>::init(
            context.child("journal"),
            JConfig {
                partition: partition.to_string(),
                compression: None,
                codec_config: scheme.certificate_codec_config(),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024 * 1024),
                replay_buffer: NZUsize!(1024 * 1024),
            },
            ReadOptions::DONT_CACHE,
        )
        .await;
        match opened {
            Ok(replay) => return replay,
            Err(JournalError::Runtime(RuntimeError::BlobAlreadyOpen(_, blob))) => {
                assert!(
                    passes < JOURNAL_RELEASE_PASSES,
                    "voter journal still open after {passes} executor passes: \
                     blob {blob} of partition {partition} has an owner that no abort reached",
                );
                passes += 1;
                reschedule().await;
            }
            Err(error) => panic!("unable to open the voter journal: {error:?}"),
        }
    }
}

/// Whether the task behind `handle` returned on its own: its handle resolved to
/// `Ok`. An aborted task, as a crash leaves it, resolves to an error and did
/// not. Polls once and never waits; a resolved handle is taken out of `handle`,
/// so a later call reads `false`.
pub fn returned(handle: &mut Option<Handle<()>>) -> bool {
    let Some(task) = handle.as_mut() else {
        return false;
    };
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match task.poll_sync(&mut cx) {
        std::task::Poll::Ready(result) => {
            *handle = None;
            result.is_ok()
        }
        std::task::Poll::Pending => false,
    }
}

/// A reporter family the managed-validator builder can instantiate: how a
/// fresh instance is constructed and which automaton the engine drives. The
/// mock family runs the application directly; the recording family wraps it
/// in its audit-history recorder.
pub trait HarnessReporter<P, EC, Mailbox>:
    Reporter<Activity = Activity<P::Scheme, Sha256Digest>>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
{
    type Automaton: CertifiableAutomaton<
            Context = SimplexContext<Sha256Digest, PublicKeyOf<P>>,
            Digest = Sha256Digest,
        >;

    fn create(
        context: deterministic::Context,
        observer: PublicKeyOf<P>,
        config: reporter::Config<P::Scheme, EC>,
    ) -> Self;

    fn automaton(&self, context: &deterministic::Context, application: Mailbox) -> Self::Automaton;

    /// Starts incarnation `generation` of a restarted replica that keeps this reporter.
    fn new_incarnation(&self, _generation: u32) {}

    /// Keeps the handle of the engine this reporter serves, when its spawner
    /// keeps none of its own; the default drops it.
    fn keep_engine(&self, _engine: Handle<()>) {}
}

impl<P, EC> HarnessReporter<P, EC, application::Mailbox<Sha256Digest, PublicKeyOf<P>>>
    for reporter::Reporter<deterministic::Context, P::Scheme, EC, Sha256Digest>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
{
    type Automaton = application::Mailbox<Sha256Digest, PublicKeyOf<P>>;

    fn create(
        context: deterministic::Context,
        _observer: PublicKeyOf<P>,
        config: reporter::Config<P::Scheme, EC>,
    ) -> Self {
        Self::new(context, config)
    }

    fn automaton(
        &self,
        _context: &deterministic::Context,
        application: application::Mailbox<Sha256Digest, PublicKeyOf<P>>,
    ) -> Self::Automaton {
        application
    }
}

impl<P, EC> HarnessReporter<P, EC, block_relay::Mailbox<PublicKeyOf<P>>>
    for reporter::Reporter<deterministic::Context, P::Scheme, EC, Sha256Digest>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
{
    type Automaton = block_relay::Mailbox<PublicKeyOf<P>>;

    fn create(
        context: deterministic::Context,
        _observer: PublicKeyOf<P>,
        config: reporter::Config<P::Scheme, EC>,
    ) -> Self {
        Self::new(context, config)
    }

    fn automaton(
        &self,
        _context: &deterministic::Context,
        application: block_relay::Mailbox<PublicKeyOf<P>>,
    ) -> Self::Automaton {
        application
    }
}

impl<P, EC> HarnessReporter<P, EC, application::Mailbox<Sha256Digest, PublicKeyOf<P>>>
    for RecordingReporter<deterministic::Context, P::Scheme, EC, Sha256Digest>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
{
    type Automaton = RecordingAutomaton<
        deterministic::Context,
        application::Mailbox<Sha256Digest, PublicKeyOf<P>>,
        P::Scheme,
        Sha256Digest,
    >;

    fn create(
        context: deterministic::Context,
        observer: PublicKeyOf<P>,
        config: reporter::Config<P::Scheme, EC>,
    ) -> Self {
        Self::new(context, observer, 0, config)
    }

    fn automaton(
        &self,
        context: &deterministic::Context,
        application: application::Mailbox<Sha256Digest, PublicKeyOf<P>>,
    ) -> Self::Automaton {
        RecordingAutomaton::new(
            context.child("automaton_recorder"),
            application,
            self.audit(),
        )
    }
}

impl<P, EC> HarnessReporter<P, EC, block_relay::Mailbox<PublicKeyOf<P>>>
    for RecordingReporter<deterministic::Context, P::Scheme, EC, Sha256Digest>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
{
    type Automaton = RecordingAutomaton<
        deterministic::Context,
        block_relay::Mailbox<PublicKeyOf<P>>,
        P::Scheme,
        Sha256Digest,
    >;

    fn create(
        context: deterministic::Context,
        observer: PublicKeyOf<P>,
        config: reporter::Config<P::Scheme, EC>,
    ) -> Self {
        Self::new(context, observer, 0, config)
    }

    fn automaton(
        &self,
        context: &deterministic::Context,
        application: block_relay::Mailbox<PublicKeyOf<P>>,
    ) -> Self::Automaton {
        RecordingAutomaton::new(
            context.child("automaton_recorder"),
            application,
            self.audit(),
        )
    }

    fn new_incarnation(&self, generation: u32) {
        self.set_generation(generation);
    }

    fn keep_engine(&self, engine: Handle<()>) {
        RecordingReporter::keep_engine(self, engine);
    }
}

impl<P, EC> HarnessReporter<P, EC, application::Mailbox<Sha256Digest, PublicKeyOf<P>>>
    for ActivityRecorder<deterministic::Context, P::Scheme, EC, Sha256Digest>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
{
    type Automaton = application::Mailbox<Sha256Digest, PublicKeyOf<P>>;

    fn create(
        context: deterministic::Context,
        observer: PublicKeyOf<P>,
        config: reporter::Config<P::Scheme, EC>,
    ) -> Self {
        Self::new(context, observer, config)
    }

    fn automaton(
        &self,
        _context: &deterministic::Context,
        application: application::Mailbox<Sha256Digest, PublicKeyOf<P>>,
    ) -> Self::Automaton {
        application
    }

    fn new_incarnation(&self, generation: u32) {
        self.recording().set_generation(generation);
    }

    fn keep_engine(&self, engine: Handle<()>) {
        self.recording().keep_engine(engine);
    }
}

impl<P, EC> HarnessReporter<P, EC, block_relay::Mailbox<PublicKeyOf<P>>>
    for ActivityRecorder<deterministic::Context, P::Scheme, EC, Sha256Digest>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
{
    type Automaton = block_relay::Mailbox<PublicKeyOf<P>>;

    fn create(
        context: deterministic::Context,
        observer: PublicKeyOf<P>,
        config: reporter::Config<P::Scheme, EC>,
    ) -> Self {
        Self::new(context, observer, config)
    }

    fn automaton(
        &self,
        _context: &deterministic::Context,
        application: block_relay::Mailbox<PublicKeyOf<P>>,
    ) -> Self::Automaton {
        application
    }

    fn new_incarnation(&self, generation: u32) {
        self.recording().set_generation(generation);
    }

    fn keep_engine(&self, engine: Handle<()>) {
        self.recording().keep_engine(engine);
    }
}

/// [`build_validator`] with an explicit reporter and storage partition. The
/// reporter family `R` decides construction and the engine automaton (see
/// [`HarnessReporter`]). When `existing` is `Some`, that reporter instance is
/// reused (rather than a fresh one created) so a durable restart RETAINS the
/// pre-crash safety history whose Arc-backed maps survived the abort. The
/// public build paths pass `None` and the default `validator.to_string()`
/// partition; a durable restart passes the crashed validator's reporter and
/// its unchanged partition.
#[allow(clippy::too_many_arguments)]
pub fn build_validator_with_reporter<
    P,
    EC,
    R,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    existing: Option<R>,
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    scheme: P::Scheme,
    validator: PublicKeyOf<P>,
    elector: EC,
    relay: Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    leader_timeout: Duration,
    certification_timeout: Duration,
    mailbox_size: NonZeroUsize,
    forwarding: ForwardPolicy,
    partition: String,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
    certify: CertifyChoice,
    handoff: Handoff<()>,
    wiring: ReporterWiring,
) -> ManagedValidator<P, R>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
    R: HarnessReporter<P, EC, application::Mailbox<Sha256Digest, PublicKeyOf<P>>>,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    let reporter = match existing {
        Some(reporter) => reporter,
        None => {
            let reporter_cfg = reporter::Config {
                participants: participants.try_into().expect("public keys are unique"),
                scheme: scheme.clone(),
                elector: elector.clone(),
            };
            R::create(context.child("reporter"), validator.clone(), reporter_cfg)
        }
    };

    let validator_idx = participants
        .iter()
        .position(|p| p == &validator)
        .expect("validator must be in participants");
    let app_cfg = application::Config::<Sha256, _> {
        relay,
        me: validator.clone(),
        propose_latency: (10.0, 5.0),
        verify_latency: (10.0, 5.0),
        certify_latency: (10.0, 5.0),
        should_certify: certify.into_certifier(validator_idx),
    };
    let (mut actor, application) = application::Application::new(
        SubscriberContext::new(context.child("application")),
        app_cfg,
    );
    actor.set_handoff(handoff);
    let app_handle = actor.start();
    let automaton = reporter.automaton(&context, application.clone());

    let stored_scheme = scheme.clone();
    let engine_handle = start_validator_engine::<P, EC, _, _, _, _, _, _, _, _, _, _>(
        &context,
        oracle.control(validator.clone()),
        scheme,
        elector,
        automaton,
        application.clone(),
        wiring.wire(reporter.clone()),
        partition.clone(),
        leader_timeout,
        certification_timeout,
        mailbox_size,
        forwarding,
        pending,
        recovered,
        resolver,
        false,
    );

    ManagedValidator {
        idx: validator_idx,
        validator,
        scheme: stored_scheme,
        partition,
        generation: 0,
        reporter,
        app_handle: Some(app_handle),
        engine_handle: Some(engine_handle),
        engine_returned: false,
        lifecycle: ValidatorLifecycle::Running,
        frontier: durability::JournalFrontier::new(EngineSettings::default().view_retention),
    }
}

/// A managed honest validator backed by the fuzz-local filterable block relay
/// whose engine starts from `floor` ([`start_validator_engine_with_floor`]) on
/// the storage partition `partition`, with the engine settings `settings`.
/// When `existing` is `Some`, that reporter is reused, so a restart on the same
/// partition keeps the earlier incarnation's history (see
/// [`build_validator_with_reporter`]); otherwise the family `R` creates one.
#[allow(clippy::too_many_arguments)]
pub fn build_filtered_validator_with_floor<
    P,
    EC,
    R,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    existing: Option<R>,
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    scheme: P::Scheme,
    validator: PublicKeyOf<P>,
    elector: EC,
    relay: Arc<block_relay::Relay<PublicKeyOf<P>>>,
    leader_timeout: Duration,
    certification_timeout: Duration,
    mailbox_size: NonZeroUsize,
    forwarding: ForwardPolicy,
    partition: String,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
    certify: CertifyChoice,
    handoff: Handoff<()>,
    wiring: ReporterWiring,
    floor: Floor<P::Scheme, Sha256Digest>,
    settings: EngineSettings,
) -> ManagedValidator<P, R>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
    R: HarnessReporter<P, EC, block_relay::Mailbox<PublicKeyOf<P>>>,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    let reporter = existing.unwrap_or_else(|| {
        let reporter_cfg = reporter::Config {
            participants: participants.try_into().expect("public keys are unique"),
            scheme: scheme.clone(),
            elector: elector.clone(),
        };
        R::create(context.child("reporter"), validator.clone(), reporter_cfg)
    });

    let validator_idx = participants
        .iter()
        .position(|p| p == &validator)
        .expect("validator must be in participants");
    let app_cfg = block_relay::Config::<_> {
        relay,
        me: validator.clone(),
        propose_latency: (10.0, 5.0),
        verify_latency: (10.0, 5.0),
        certify_latency: (10.0, 5.0),
        should_certify: certify.into_certifier(validator_idx),
    };
    let (mut actor, application) = block_relay::Application::new(
        SubscriberContext::new(context.child("application")),
        app_cfg,
    );
    actor.set_handoff(handoff);
    let app_handle = actor.start();
    let automaton = reporter.automaton(&context, application.clone());

    let stored_scheme = scheme.clone();
    let view_retention = settings.view_retention;
    let engine_handle = start_validator_engine_with_floor::<P, EC, _, _, _, _, _, _, _, _, _, _>(
        &context,
        oracle.control(validator.clone()),
        scheme,
        elector,
        automaton,
        application.clone(),
        wiring.wire(reporter.clone()),
        partition.clone(),
        leader_timeout,
        certification_timeout,
        mailbox_size,
        forwarding,
        pending,
        recovered,
        resolver,
        floor,
        settings,
    );

    ManagedValidator {
        idx: validator_idx,
        validator,
        scheme: stored_scheme,
        partition,
        generation: 0,
        reporter,
        app_handle: Some(app_handle),
        engine_handle: Some(engine_handle),
        engine_returned: false,
        lifecycle: ValidatorLifecycle::Running,
        frontier: durability::JournalFrontier::new(view_retention),
    }
}

/// Spawn an honest validator backed by the fuzz-local filterable block relay.
#[allow(clippy::too_many_arguments)]
pub fn spawn_filtered_honest_validator<
    P,
    EC,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    scheme: P::Scheme,
    validator: PublicKeyOf<P>,
    elector: EC,
    relay: Arc<block_relay::Relay<PublicKeyOf<P>>>,
    leader_timeout: Duration,
    certification_timeout: Duration,
    mailbox_size: NonZeroUsize,
    forwarding: ForwardPolicy,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
    certify: CertifyChoice,
    handoff: Handoff<()>,
    wiring: ReporterWiring,
) -> reporter::Reporter<deterministic::Context, P::Scheme, EC, Sha256Digest>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    spawn_filtered_validator_with_reporter::<
        P,
        EC,
        reporter::Reporter<deterministic::Context, P::Scheme, EC, Sha256Digest>,
        _,
        _,
        _,
        _,
        _,
        _,
    >(
        context,
        oracle,
        participants,
        scheme,
        validator,
        elector,
        relay,
        leader_timeout,
        certification_timeout,
        mailbox_size,
        forwarding,
        pending,
        recovered,
        resolver,
        certify,
        handoff,
        wiring,
    )
}

/// [`spawn_filtered_validator_with_reporter`] with the engine's storage
/// partition named by the caller, so two engines with one key can run in one
/// runtime on separate journals.
#[allow(clippy::too_many_arguments)]
pub fn spawn_filtered_validator_with_reporter_in<
    P,
    EC,
    R,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    partition: String,
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    scheme: P::Scheme,
    validator: PublicKeyOf<P>,
    elector: EC,
    relay: Arc<block_relay::Relay<PublicKeyOf<P>>>,
    leader_timeout: Duration,
    certification_timeout: Duration,
    mailbox_size: NonZeroUsize,
    forwarding: ForwardPolicy,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
    certify: CertifyChoice,
    handoff: Handoff<()>,
    wiring: ReporterWiring,
) -> R
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
    R: HarnessReporter<P, EC, block_relay::Mailbox<PublicKeyOf<P>>>,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    spawn_filtered_validator_with_settings_in::<P, EC, R, _, _, _, _, _, _>(
        partition,
        context,
        oracle,
        participants,
        scheme,
        validator,
        elector,
        relay,
        leader_timeout,
        certification_timeout,
        mailbox_size,
        forwarding,
        pending,
        recovered,
        resolver,
        certify,
        handoff,
        wiring,
        EngineSettings::default(),
    )
}

/// [`spawn_filtered_validator_with_reporter_in`] with the engine settings of
/// [`start_validator_engine_with_settings`] taken from `settings`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_filtered_validator_with_settings_in<
    P,
    EC,
    R,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    partition: String,
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    scheme: P::Scheme,
    validator: PublicKeyOf<P>,
    elector: EC,
    relay: Arc<block_relay::Relay<PublicKeyOf<P>>>,
    leader_timeout: Duration,
    certification_timeout: Duration,
    mailbox_size: NonZeroUsize,
    forwarding: ForwardPolicy,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
    certify: CertifyChoice,
    handoff: Handoff<()>,
    wiring: ReporterWiring,
    settings: EngineSettings,
) -> R
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
    R: HarnessReporter<P, EC, block_relay::Mailbox<PublicKeyOf<P>>>,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    let reporter_cfg = reporter::Config {
        participants: participants.try_into().expect("public keys are unique"),
        scheme: scheme.clone(),
        elector: elector.clone(),
    };
    let reporter = R::create(context.child("reporter"), validator.clone(), reporter_cfg);

    let validator_idx = participants
        .iter()
        .position(|p| p == &validator)
        .expect("validator must be in participants");
    let app_cfg = block_relay::Config::<_> {
        relay,
        me: validator.clone(),
        propose_latency: (10.0, 5.0),
        verify_latency: (10.0, 5.0),
        certify_latency: (10.0, 5.0),
        should_certify: certify.into_certifier(validator_idx),
    };
    let (mut actor, application) = block_relay::Application::new(
        SubscriberContext::new(context.child("application")),
        app_cfg,
    );
    actor.set_handoff(handoff);
    let _app_handle = actor.start();
    let automaton = reporter.automaton(&context, application.clone());

    let engine = start_validator_engine_with_settings::<P, EC, _, _, _, _, _, _, _, _, _, _>(
        &context,
        oracle.control(validator),
        scheme,
        elector,
        automaton,
        application.clone(),
        wiring.wire(reporter.clone()),
        partition,
        leader_timeout,
        certification_timeout,
        mailbox_size,
        forwarding,
        pending,
        recovered,
        resolver,
        settings,
    );
    reporter.keep_engine(engine);

    reporter
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_filtered_validator_with_reporter<
    P,
    EC,
    R,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    scheme: P::Scheme,
    validator: PublicKeyOf<P>,
    elector: EC,
    relay: Arc<block_relay::Relay<PublicKeyOf<P>>>,
    leader_timeout: Duration,
    certification_timeout: Duration,
    mailbox_size: NonZeroUsize,
    forwarding: ForwardPolicy,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
    certify: CertifyChoice,
    handoff: Handoff<()>,
    wiring: ReporterWiring,
) -> R
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
    R: HarnessReporter<P, EC, block_relay::Mailbox<PublicKeyOf<P>>>,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    let partition = validator.to_string();
    spawn_filtered_validator_with_reporter_in::<P, EC, R, _, _, _, _, _, _>(
        partition,
        context,
        oracle,
        participants,
        scheme,
        validator,
        elector,
        relay,
        leader_timeout,
        certification_timeout,
        mailbox_size,
        forwarding,
        pending,
        recovered,
        resolver,
        certify,
        handoff,
        wiring,
    )
}

/// Default link used by the round-indexed fault scheduler when re-establishing edges.
pub fn default_link() -> Link {
    Link {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(1),
        success_rate: probability!(1.0),
    }
}

pub fn scheduled_partition(
    schedule: &[(View, SetPartition)],
    executing_view: u64,
) -> Option<SetPartition> {
    schedule
        .iter()
        .find_map(|(view, p)| (*view == View::new(executing_view)).then_some(*p))
}

async fn reporter_view_stream<K, R>(
    context: &deterministic::Context,
    reporters: &mut [(K, R)],
) -> Option<(u64, mpsc::UnboundedReceiver<u64>)>
where
    R: Monitor<Index = View>,
{
    if reporters.is_empty() {
        return None;
    }
    let (tx, rx) = mpsc::unbounded_channel();
    let mut max_finalized_view = 0;
    for (idx, (_, reporter)) in reporters.iter_mut().enumerate() {
        let (latest, mut monitor) = reporter.subscribe().await;
        max_finalized_view = max_finalized_view.max(latest.get());
        let tx = tx.clone();
        context
            .child("reporter_view_watcher")
            .with_attribute("index", idx)
            .spawn(move |_| async move {
                while let Some(next) = monitor.recv().await {
                    if tx.send(next.get()).is_err() {
                        break;
                    }
                }
            });
    }
    drop(tx);
    Some((max_finalized_view, rx))
}

/// Spawns the round-indexed network fault scheduler of an adaptive partition and
/// returns its task, or `None` when there is nothing to schedule. Aborting the
/// task stops the schedule; the links it last applied stay.
///
/// The scheduler applies each partition over a full mesh of [`default_link`]
/// ([`spawn_network_fault_scheduler_over`]).
pub async fn spawn_network_fault_scheduler<P, R>(
    context: &deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    reporters: &mut [(PublicKeyOf<P>, R)],
    partition: Partition,
    required_containers: u64,
    initial_partition: Option<SetPartition>,
) -> Option<Handle<()>>
where
    P: simplex::Simplex,
    R: Monitor<Index = View>,
{
    let baseline = BaselineTopology::full_mesh(participants.len(), &default_link());
    spawn_network_fault_scheduler_over::<P, R>(
        context,
        oracle,
        participants,
        reporters,
        partition,
        required_containers,
        initial_partition,
        &baseline,
    )
    .await
}

/// [`spawn_network_fault_scheduler`] with each partition applied over
/// `baseline` ([`apply_partition_over_topology`]). The scheduler stops once the
/// executing view passes `last_view`.
#[allow(clippy::too_many_arguments)]
pub async fn spawn_network_fault_scheduler_over<P, R>(
    context: &deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    reporters: &mut [(PublicKeyOf<P>, R)],
    partition: Partition,
    last_view: u64,
    initial_partition: Option<SetPartition>,
    baseline: &BaselineTopology,
) -> Option<Handle<()>>
where
    P: simplex::Simplex,
    R: Monitor<Index = View>,
{
    let schedule = partition.schedule()?;
    if schedule.is_empty() || reporters.is_empty() {
        return None;
    }
    let (mut finalized_view, mut view_rx) = reporter_view_stream(context, reporters).await?;
    let oracle = oracle.clone();
    let participants: Vec<_> = participants.to_vec();
    let schedule = schedule.to_vec();
    let baseline = baseline.clone();
    let scheduler = context
        .child("network_fault_scheduler")
        .spawn(move |context| async move {
            let mut active = initial_partition;
            loop {
                let executing_view = finalized_view.saturating_add(1);
                let target = scheduled_partition(&schedule, executing_view);
                if target != active {
                    apply_partition_over_topology(
                        &oracle,
                        &participants,
                        &baseline,
                        target.as_ref(),
                    )
                    .await;
                    fault_log::record(fault_log::Event::Scheduled {
                        at: fault_log::now(&context),
                        view: executing_view,
                        partition: target,
                    });
                    active = target;
                }
                if executing_view > last_view {
                    break;
                }
                let Some(next) = view_rx.recv().await else {
                    break;
                };
                finalized_view = finalized_view.max(next);
            }
        });
    Some(scheduler)
}

pub fn network_faults(
    strategy: StrategyChoice,
    required_containers: u64,
    rng: &mut impl rand::Rng,
) -> Vec<(View, SetPartition)> {
    match strategy {
        StrategyChoice::SmallScope {
            fault_rounds,
            fault_rounds_bound,
        } => SmallScope {
            fault_rounds,
            fault_rounds_bound,
        }
        .network_faults(required_containers, rng),
        StrategyChoice::AnyScope => AnyScope.network_faults(required_containers, rng),
        StrategyChoice::FutureScope {
            fault_rounds,
            fault_rounds_bound,
        } => FutureScope {
            fault_rounds,
            fault_rounds_bound,
        }
        .network_faults(required_containers, rng),
        StrategyChoice::HeaderScope {
            fault_rounds,
            fault_rounds_bound,
            mutation,
        } => HeaderScope {
            fault_rounds,
            fault_rounds_bound,
            mutation,
        }
        .network_faults(required_containers, rng),
        StrategyChoice::SplitHeader {
            fault_rounds,
            fault_rounds_bound,
        } => SplitHeader {
            fault_rounds,
            fault_rounds_bound,
        }
        .network_faults(required_containers, rng),
    }
}

/// [`network_faults`] for a network of `n` nodes. For `n = 4` it is
/// [`network_faults`] itself, so a four-node schedule reads the same draws. For
/// any other `n` it keeps the views [`network_faults`] schedules and gives each
/// a partition of `n` nodes from [`SetPartition::sample_nontrivial`], drawn
/// after the whole four-node schedule.
pub fn network_faults_for(
    strategy: StrategyChoice,
    required_containers: u64,
    n: usize,
    rng: &mut impl rand::Rng,
) -> Vec<(View, SetPartition)> {
    let schedule = network_faults(strategy, required_containers, rng);
    if n == 4 {
        return schedule;
    }
    schedule
        .into_iter()
        .map(|(view, _)| (view, SetPartition::sample_nontrivial(n, rng)))
        .collect()
}

pub type TwinsElector<P> = twins::Elector<<P as simplex::Simplex>::Elector>;

/// Observation retained for one Twins engine. Existing Twins targets use the
/// activities variant; dedicated audit targets use the recording variant, which
/// also records the automaton, only for correct engines.
pub enum TwinsReporter<P>
where
    P: simplex::Simplex,
{
    Activities(ActivityRecorder<deterministic::Context, P::Scheme, TwinsElector<P>, Sha256Digest>),
    Recording(RecordingReporter<deterministic::Context, P::Scheme, TwinsElector<P>, Sha256Digest>),
}

impl<P> Clone for TwinsReporter<P>
where
    P: simplex::Simplex,
{
    fn clone(&self) -> Self {
        match self {
            Self::Activities(reporter) => Self::Activities(reporter.clone()),
            Self::Recording(reporter) => Self::Recording(reporter.clone()),
        }
    }
}

impl<P> TwinsReporter<P>
where
    P: simplex::Simplex,
{
    pub fn summary(
        &self,
    ) -> reporter::Reporter<deterministic::Context, P::Scheme, TwinsElector<P>, Sha256Digest> {
        self.activities().inner().clone()
    }

    /// The activity history, which every variant records.
    pub fn activities(
        &self,
    ) -> RecordingReporter<deterministic::Context, P::Scheme, TwinsElector<P>, Sha256Digest> {
        match self {
            Self::Activities(reporter) => reporter.recording().clone(),
            Self::Recording(reporter) => reporter.clone(),
        }
    }

    pub fn recording(
        &self,
    ) -> Option<RecordingReporter<deterministic::Context, P::Scheme, TwinsElector<P>, Sha256Digest>>
    {
        match self {
            Self::Activities(_) => None,
            Self::Recording(reporter) => Some(reporter.clone()),
        }
    }

    pub async fn subscribe(&mut self) -> (View, IndexSubscription<View>) {
        match self {
            Self::Activities(reporter) => reporter.subscribe().await,
            Self::Recording(reporter) => reporter.subscribe().await,
        }
    }
}

/// Network and stack state prepared by a [`TwinsBackend`].
pub struct TwinsSetup<P: simplex::Simplex, S> {
    pub oracle: Oracle<PublicKeyOf<P>, deterministic::Context>,
    pub participants: Vec<PublicKeyOf<P>>,
    pub schemes: Vec<P::Scheme>,
    pub registrations: HashMap<PublicKeyOf<P>, NetworkChannels<PublicKeyOf<P>>>,
    pub state: S,
}

/// One selected Twins scenario plus backend-specific case metadata.
pub struct TwinsCase<C> {
    pub scenario: twins::Scenario,
    pub compromised: Vec<usize>,
    pub data: C,
}

/// Shared topology passed to every stack-specific Twins hook.
pub struct TwinsTopology<P: simplex::Simplex, C> {
    pub scenario: twins::Scenario,
    pub compromised: HashSet<usize>,
    pub elector: TwinsElector<P>,
    pub term_length: TermLength,
    pub optimistic_views: ViewDelta,
    #[cfg_attr(not(feature = "mocks"), allow(dead_code))]
    pub data: C,
}

/// Configuration for a secondary twin implemented by the existing Disrupter.
#[derive(Clone, Copy)]
pub struct TwinsDisrupter {
    pub strategy: StrategyChoice,
    pub required_containers: u64,
    pub epoch: Epoch,
}

/// Stack-specific hooks for the shared Twins topology driver.
///
/// The driver owns scenario generation, compromised-node iteration, channel
/// splitting/routing, twin role dispatch, Disrupter startup, and honest-node
/// iteration. A backend owns its network/validator stack, engine construction,
/// liveness observation, and final invariants.
pub trait TwinsBackend<P: simplex::Simplex> {
    type State;
    type Case;
    type Digest: commonware_cryptography::Digest;

    fn setup(
        &mut self,
        context: &mut deterministic::Context,
    ) -> impl std::future::Future<Output = TwinsSetup<P, Self::State>> + Send;

    fn term_length(&self) -> TermLength;

    /// Optimistic lookahead the backend's engines are built with. The default
    /// keeps the pinned zero for stacks without a fuzzed optimistic dimension.
    fn optimistic_views(&self) -> ViewDelta {
        PINNED_OPTIMISTIC_VIEWS
    }

    /// Select the framework whose cases the shared driver will generate.
    fn framework(&mut self, rng: &mut FuzzRng, participants: usize) -> twins::Framework;

    /// Select one generated case and attach backend-specific metadata.
    fn select_case(
        &mut self,
        rng: &mut FuzzRng,
        participants: &[PublicKeyOf<P>],
        cases: Vec<twins::Case>,
    ) -> Option<TwinsCase<Self::Case>>;

    /// Called after case selection and before any twin half is spawned.
    fn configure_topology(
        &mut self,
        _state: &mut Self::State,
        _topology: &TwinsTopology<P, Self::Case>,
        _participants: &Arc<[PublicKeyOf<P>]>,
    ) {
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_primary(
        &mut self,
        context: deterministic::Context,
        state: &mut Self::State,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &Arc<[PublicKeyOf<P>]>,
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        idx: usize,
        topology: &TwinsTopology<P, Self::Case>,
        vote: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
        certificate: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
        resolver: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
    );

    /// Return a Disrupter configuration when the shared driver should own the
    /// secondary half. `None` delegates secondary engine construction to the
    /// backend.
    fn disrupter(&self) -> Option<TwinsDisrupter>;

    /// Return a filterable block relay for a Disrupter-backed secondary half.
    fn disrupter_block_relay(
        &self,
        _state: &Self::State,
    ) -> Option<Arc<block_relay::Relay<PublicKeyOf<P>>>> {
        None
    }

    /// Sender tag for block broadcasts emitted by a Disrupter-backed twin half.
    fn disrupter_block_relay_tag(&self) -> Option<u64> {
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_secondary(
        &mut self,
        _context: deterministic::Context,
        _state: &mut Self::State,
        _oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        _participants: &Arc<[PublicKeyOf<P>]>,
        _scheme: P::Scheme,
        _validator: PublicKeyOf<P>,
        _idx: usize,
        _topology: &TwinsTopology<P, Self::Case>,
        _vote: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
        _certificate: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
        _resolver: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
    ) {
        panic!("backend secondary hook called while configured for a Disrupter");
    }

    /// Called after every twin pair is started and before honest construction.
    fn finish_twins(&mut self, _state: &mut Self::State, _topology: &TwinsTopology<P, Self::Case>) {
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_honest(
        &mut self,
        context: deterministic::Context,
        state: &mut Self::State,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &Arc<[PublicKeyOf<P>]>,
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        idx: usize,
        topology: &TwinsTopology<P, Self::Case>,
        channels: NetworkChannels<PublicKeyOf<P>>,
    );

    fn observe_liveness(
        &mut self,
        context: &deterministic::Context,
        state: &mut Self::State,
        prefix_end: View,
    ) -> impl std::future::Future<Output = ()> + Send;

    fn check_invariants(
        &mut self,
        context: &deterministic::Context,
        state: &mut Self::State,
        topology: &TwinsTopology<P, Self::Case>,
    );

    /// Judges the blocks of the network of `oracle` at the end of a run, after
    /// [Self::check_invariants]. The default judges none and does not read them.
    fn check_blocks(
        &mut self,
        _oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        _participants: &[PublicKeyOf<P>],
    ) -> impl std::future::Future<Output = ()> + Send {
        async {}
    }

    /// Hands the backend the taps of a trusted continuation, indexed by participant,
    /// for its honest replicas; returns false when it cannot run behind them.
    fn install_taps(
        &mut self,
        _state: &mut Self::State,
        _taps: Vec<Option<Arc<continuation::ReplicaTap<P>>>>,
    ) -> bool {
        false
    }

    /// The engine tasks the backend started for a twin pair since the last call, by
    /// role, for the actor registry of a trusted continuation.
    fn take_actors(&mut self, _state: &mut Self::State) -> Vec<(continuation::Role, Handle<()>)> {
        Vec::new()
    }

    /// The link the backend set up between every pair of participants.
    fn link(&self) -> Link {
        default_link()
    }

    /// The epoch the backend's honest engines run.
    fn epoch(&self) -> Epoch {
        Epoch::new(EPOCH)
    }

    /// Moves the faulty views of a secondary the backend starts itself `offset` views
    /// later, past a trusted continuation's release; called before the pair starts.
    fn set_view_offset(&mut self, _offset: u64) {}
}

/// Run one Twins scenario over a stack supplied by `backend`.
pub async fn run_twins_with_backend<P, B>(
    context: &mut deterministic::Context,
    backend: &mut B,
    entropy: Vec<u8>,
) where
    P: simplex::Simplex,
    B: TwinsBackend<P>,
{
    run_twins_with_backend_and_hook::<P, B>(context, backend, entropy, None).await;
}

/// [run_twins_with_backend] with an optional trusted-continuation prefix: with one,
/// the honest replicas start behind the runner's taps, the prefix runs, the twin pair
/// starts at the release, and the run checks safety only: it sleeps
/// [MAX_SLEEP_DURATION] instead of the liveness wait, then checks the invariants.
pub async fn run_twins_with_backend_and_hook<P, B>(
    context: &mut deterministic::Context,
    backend: &mut B,
    entropy: Vec<u8>,
    hook: Option<continuation::Hook<P>>,
) where
    P: simplex::Simplex,
    B: TwinsBackend<P>,
{
    let mut setup = backend.setup(context).await;
    let participants: Arc<[PublicKeyOf<P>]> = setup.participants.into();
    let term_length = backend.term_length();
    let optimistic_views = backend.optimistic_views();
    let mut scenario_rng = FuzzRng::new(entropy);
    let framework = backend.framework(&mut scenario_rng, participants.len());
    let cases = twins::cases(&mut scenario_rng, framework);
    let Some(case) = backend.select_case(&mut scenario_rng, participants.as_ref(), cases) else {
        return;
    };
    assert!(
        !case.compromised.is_empty(),
        "Twins case must compromise at least one participant"
    );
    assert!(
        case.compromised.iter().all(|idx| *idx < participants.len()),
        "Twins case contains a participant index outside the validator set"
    );
    let compromised = case.compromised.iter().copied().collect::<HashSet<_>>();
    let topology = TwinsTopology {
        elector: twins::Elector::new(
            P::elector(term_length, optimistic_views),
            &case.scenario,
            participants.len(),
        ),
        scenario: case.scenario,
        compromised,
        term_length,
        optimistic_views,
        data: case.data,
    };
    backend.configure_topology(&mut setup.state, &topology, &participants);
    let prefix_end =
        View::new(topology.scenario.rounds().len() as u64 * topology.term_length.get());

    let mut runner = hook.map(|hook| {
        assert_eq!(
            case.compromised.len(),
            1,
            "a trusted continuation runs one compromised identity"
        );
        let relay = backend.disrupter_block_relay(&setup.state);
        let epoch = backend.epoch();
        let link = backend.link();
        let required = if backend.disrupter().is_some() {
            vec![continuation::Role::Primary, continuation::Role::Disrupter]
        } else {
            vec![continuation::Role::Primary, continuation::Role::Secondary]
        };
        let runner = continuation::Runner::start(
            hook,
            context,
            continuation::Topology {
                participants: participants.to_vec(),
                schemes: setup.schemes.clone(),
                byzantine: case.compromised.first().copied(),
                required,
                term_length,
                optimistic_views,
                scripted_views: prefix_end.get(),
                epoch,
                relay,
                oracle: setup.oracle.clone(),
                base_link: Box::new(move |_, _| Some(link.clone())),
            },
            topology.elector.clone(),
        );
        let taps = (0..participants.len()).map(|idx| runner.tap(idx)).collect();
        assert!(
            backend.install_taps(&mut setup.state, taps),
            "the Twins backend cannot run a trusted continuation"
        );
        runner
    });

    for idx in case.compromised {
        let validator = participants[idx].clone();
        let channels = setup
            .registrations
            .remove(&validator)
            .expect("twin validator should be registered");
        match runner.as_mut() {
            // The prefix acts as the twin; the pair starts at the release.
            Some(runner) => runner.adopt(channels),
            None => {
                spawn_twin_pair::<P, B>(
                    context,
                    backend,
                    &mut setup.state,
                    &setup.oracle,
                    &setup.schemes,
                    &participants,
                    &topology,
                    idx,
                    channels,
                    0,
                    None,
                );
            }
        }
    }

    if runner.is_none() {
        backend.finish_twins(&mut setup.state, &topology);
    }
    for (idx, validator) in participants.iter().enumerate() {
        if topology.compromised.contains(&idx) {
            continue;
        }
        let channels = setup
            .registrations
            .remove(validator)
            .expect("honest validator should be registered");
        backend.spawn_honest(
            context.child("validator").with_attribute("index", idx),
            &mut setup.state,
            &setup.oracle,
            &participants,
            setup.schemes[idx].clone(),
            validator.clone(),
            idx,
            &topology,
            channels,
        );
    }

    if let Some(runner) = runner.as_mut() {
        let (channels, release) = runner.run().await;
        let idx = runner
            .byzantine()
            .expect("a Twins continuation has a compromised identity");
        backend.set_view_offset(release.base);
        if let Some(channels) = channels
            && let Some(disrupter) = spawn_twin_pair::<P, B>(
                context,
                backend,
                &mut setup.state,
                &setup.oracle,
                &setup.schemes,
                &participants,
                &topology,
                idx,
                channels,
                release.base,
                Some(runner.registry()),
            )
        {
            runner
                .registry()
                .register(idx, continuation::Role::Disrupter, disrupter);
        }
        for (role, handle) in backend.take_actors(&mut setup.state) {
            runner.registry().register(idx, role, handle);
        }
        backend.finish_twins(&mut setup.state, &topology);
        runner.check_release().await;
    }

    match &runner {
        // A trusted continuation checks safety only: it runs the base's window and
        // never waits for progress.
        Some(runner) => {
            context.sleep(MAX_SLEEP_DURATION).await;
            runner.check("end");
        }
        None => {
            clog::settle().await;
            backend
                .observe_liveness(context, &mut setup.state, prefix_end)
                .await;
        }
    }
    backend.check_invariants(context, &mut setup.state, &topology);
    backend.check_blocks(&setup.oracle, &participants).await;
}

/// Splits a compromised participant's channels between its twin halves and starts
/// them: the backend's primary, then the shared Disrupter or the backend's secondary.
/// Returns the Disrupter's task when it runs one. `view_offset` moves the
/// Disrupter's sampled faulty views past a trusted continuation's release, and
/// `registry` gives each half the execution marker of its role, set when the half's
/// task first polls its vote receiver.
#[allow(clippy::too_many_arguments)]
fn spawn_twin_pair<P, B>(
    context: &deterministic::Context,
    backend: &mut B,
    state: &mut B::State,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    schemes: &[P::Scheme],
    participants: &Arc<[PublicKeyOf<P>]>,
    topology: &TwinsTopology<P, B::Case>,
    idx: usize,
    channels: NetworkChannels<PublicKeyOf<P>>,
    view_offset: u64,
    registry: Option<continuation::ActorRegistry>,
) -> Option<Handle<()>>
where
    P: simplex::Simplex,
    B: TwinsBackend<P>,
{
    let secondary_role = if backend.disrupter().is_some() {
        continuation::Role::Disrupter
    } else {
        continuation::Role::Secondary
    };
    let marker = |role| registry.as_ref().map(|registry| registry.marker(idx, role));
    let primary_marker = marker(continuation::Role::Primary);
    let secondary_marker = marker(secondary_role);
    let term_length = topology.term_length;
    let validator = participants[idx].clone();
    let node_context = context.child("validator").with_attribute("index", idx);
    let scheme = schemes[idx].clone();
    let (vote_network, certificate_network, resolver_network) = channels;
    let (vote_sender, vote_receiver) = vote_network;
    let (certificate_sender, certificate_receiver) = certificate_network;
    let (resolver_sender, resolver_receiver) = resolver_network;

    let (vote_sender_primary, vote_sender_secondary) =
        vote_sender.split_with(byzantine::twin_secondary(
            twins_network::recording_vote_forwarder::<P, B::Digest>(
                twins_network::vote_forwarder::<P, B::Digest>(
                    participants.clone(),
                    topology.scenario.clone(),
                    term_length,
                ),
                idx,
                participants.clone(),
                topology.scenario.clone(),
                term_length,
            ),
            validator.clone(),
        ));
    let (vote_receiver_primary, vote_receiver_secondary) = vote_receiver.split_with(
        node_context.child("vote_split"),
        twins_network::vote_router::<P, B::Digest>(
            participants.clone(),
            topology.scenario.clone(),
            term_length,
        ),
    );
    let (certificate_sender_primary, certificate_sender_secondary) =
        certificate_sender.split_with(byzantine::twin_secondary(
            twins_network::certificate_forwarder::<P, B::Digest>(
                participants.clone(),
                topology.scenario.clone(),
                term_length,
                scheme.clone(),
            ),
            validator.clone(),
        ));
    let (certificate_receiver_primary, certificate_receiver_secondary) = certificate_receiver
        .split_with(
            node_context.child("certificate_split"),
            twins_network::certificate_router::<P, B::Digest>(
                participants.clone(),
                topology.scenario.clone(),
                term_length,
                scheme.clone(),
            ),
        );
    let (resolver_sender_primary, resolver_sender_secondary) =
        resolver_sender.split_with(byzantine::twin_secondary(
            twins_network::resolver_forwarder::<P, B::Digest>(
                participants.clone(),
                topology.scenario.clone(),
                term_length,
                scheme.clone(),
            ),
            validator.clone(),
        ));
    let (resolver_receiver_primary, resolver_receiver_secondary) = resolver_receiver.split_with(
        node_context.child("resolver_split"),
        twins_network::resolver_router::<P, B::Digest>(
            participants.clone(),
            topology.scenario.clone(),
            term_length,
            scheme.clone(),
        ),
    );

    backend.spawn_primary(
        node_context.child("primary"),
        state,
        oracle,
        participants,
        scheme.clone(),
        validator.clone(),
        idx,
        topology,
        (
            vote_sender_primary,
            continuation::MarkedReceiver::new(vote_receiver_primary, primary_marker),
        ),
        (certificate_sender_primary, certificate_receiver_primary),
        (resolver_sender_primary, resolver_receiver_primary),
    );
    if let Some(disrupter) = backend.disrupter() {
        Some(start_disrupter_with_epoch_relay_and_tag::<P>(
            node_context.child("secondary"),
            scheme,
            &disrupter.strategy,
            disrupter.required_containers,
            disrupter.epoch,
            (
                vote_sender_secondary,
                continuation::MarkedReceiver::new(vote_receiver_secondary, secondary_marker),
            ),
            (certificate_sender_secondary, certificate_receiver_secondary),
            (resolver_sender_secondary, resolver_receiver_secondary),
            backend.disrupter_block_relay(state),
            backend.disrupter_block_relay_tag(),
            view_offset,
        ))
    } else {
        backend.spawn_secondary(
            node_context.child("secondary"),
            state,
            oracle,
            participants,
            scheme,
            validator,
            idx,
            topology,
            (
                vote_sender_secondary,
                continuation::MarkedReceiver::new(vote_receiver_secondary, secondary_marker),
            ),
            (certificate_sender_secondary, certificate_receiver_secondary),
            (resolver_sender_secondary, resolver_receiver_secondary),
        );
        None
    }
}

/// Selector for which a fuzz harness will dispatch to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Standard,
    TwinsMutator,
    TwinsCampaign,
    FaultyNet,
    Byzzfuzz,
    MalloryContainer,
    Chaos,
    ChaosTwins,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplex::Simplex as _;
    use commonware_runtime::{Runner as _, Storage as _};
    use commonware_utils::channel::oneshot;
    use std::future::pending;

    const POLARITIES: [Polarity; 2] = [Polarity::Mild, Polarity::Harsh];

    /// Only a task that returned on its own counts as returned: not a running
    /// task, not an aborted one, and not one whose result was already read.
    #[test]
    fn only_a_task_that_returned_on_its_own_counts() {
        deterministic::Runner::default().start(|context| async move {
            let mut done = Some(context.child("done").spawn(|_| async {}));
            let mut running = Some(context.child("running").spawn(|_| pending::<()>()));
            let mut aborted = Some(context.child("aborted").spawn(|_| pending::<()>()));
            aborted.as_ref().unwrap().abort();
            // A spawned task first runs in a later executor cycle, after or
            // before the task that spawned it: wait several cycles.
            context.sleep(Duration::from_millis(10)).await;
            assert!(returned(&mut done));
            assert!(done.is_none());
            assert!(!returned(&mut done));
            assert!(!returned(&mut running));
            assert!(running.is_some());
            assert!(!returned(&mut aborted));
            assert!(!returned(&mut None));
        });
    }

    /// The input `bytes` decode to under `polarity`.
    fn decode(bytes: &[u8], polarity: Polarity) -> FuzzInput {
        FuzzInput::decode(&mut arbitrary::Unstructured::new(bytes), polarity).unwrap()
    }

    #[test]
    fn block_filter_defaults_to_none_on_short_inputs_and_samples_on_long_inputs() {
        use rand::Rng as _;

        let mut rng = commonware_utils::test_rng();
        for polarity in POLARITIES {
            // Empty input and all 1-byte inputs exhaust before `block_filter`.
            let empty = decode(&[], polarity);
            assert_eq!(empty.block_filter, BlockFilterChoice::None);
            for byte in 0..=u8::MAX {
                let input = decode(&[byte], polarity);
                assert_eq!(input.block_filter, BlockFilterChoice::None, "byte {byte}");
            }

            // All-zero inputs of any short length stay on `BlockFilterChoice::None`.
            for len in 0..=16 {
                let input = decode(&vec![0u8; len], polarity);
                assert_eq!(input.block_filter, BlockFilterChoice::None, "len {len}");
            }

            // Inputs shorter than 13 bytes always exhaust before `block_filter`
            // regardless of partition or required_containers.
            for len in 2..=12 {
                for _ in 0..256 {
                    let mut bytes = vec![0u8; len];
                    rng.fill_bytes(&mut bytes);
                    let input = decode(&bytes, polarity);
                    assert_eq!(
                        input.block_filter,
                        BlockFilterChoice::None,
                        "{polarity:?} len {len}: {bytes:?}"
                    );
                }
            }

            // The fault-round draws take 0 to 2 bytes, so `block_filter` needs
            // 13 to 15 bytes on `N4F1C3` and, after the two certify draws, 15
            // to 17 on `N4F0C4`. Some 13..=15-byte inputs end before it, so
            // they withhold no more often than long inputs.
            const SHORT_SAMPLES: usize = 3_000;
            let mut short_drops = 0usize;
            for len in 13..=15 {
                for _ in 0..SHORT_SAMPLES / 3 {
                    let mut bytes = vec![0u8; len];
                    rng.fill_bytes(&mut bytes);
                    let input = decode(&bytes, polarity);
                    if matches!(input.block_filter, BlockFilterChoice::DropRecipient { .. }) {
                        short_drops += 1;
                    }
                }
            }
            let short_rate = short_drops as f64 / SHORT_SAMPLES as f64;
            assert!(
                short_rate < 0.15,
                "{polarity:?} 13..=15B DropRecipient rate {short_rate:.3} ({short_drops}/{SHORT_SAMPLES})"
            );

            // Multi-byte inputs sample `DropRecipient` at ~10% on `N4F1C3`. `N4F0C4`
            // inputs sample it too, except a quiet pair, and may target any node.
            let mut long_n4f1 = 0usize;
            let mut long_drops = 0usize;
            let mut honest_drops = 0usize;
            for _ in 0..10_000 {
                let mut bytes = [0u8; 32];
                rng.fill_bytes(&mut bytes);
                let input = decode(&bytes, polarity);
                let byzantine = input.configuration == N4F1C3;
                long_n4f1 += usize::from(byzantine);
                if let BlockFilterChoice::DropRecipient { view, target_idx } = input.block_filter {
                    assert!(view.get() >= 1 && view.get() <= input.required_containers);
                    assert!((input.configuration.faults as u8..=3).contains(&target_idx));
                    if byzantine {
                        long_drops += 1;
                    } else {
                        honest_drops += 1;
                    }
                }
            }
            let long_rate = long_drops as f64 / long_n4f1 as f64;
            assert!(
                (0.08..=0.12).contains(&long_rate),
                "{polarity:?} 32B N4F1C3 DropRecipient rate {long_rate:.3} ({long_drops}/{long_n4f1})"
            );
            assert!(
                honest_drops > 0,
                "{polarity:?}: no 32B N4F0C4 input withheld a block"
            );
        }

        // A plain `N4F0C4` input may withhold a block from any participant, the
        // first included. Byte 6 is the configuration draw and byte 14 the
        // withhold draw: with one container the fault-round and view draws
        // take no byte.
        let mut bytes = [0u8; 16];
        bytes[6] = u8::MAX;
        bytes[14] = u8::MAX;
        for polarity in POLARITIES {
            let input = decode(&bytes, polarity);
            assert_eq!(input.configuration, N4F0C4);
            assert_eq!(
                input.block_filter,
                BlockFilterChoice::DropRecipient {
                    view: View::new(1),
                    target_idx: 0,
                },
                "{polarity:?}"
            );
        }
    }

    #[test]
    fn strategy_keeps_its_root_on_short_inputs_and_samples_on_long_inputs() {
        use rand::Rng as _;

        let mut rng = commonware_utils::test_rng();
        for polarity in POLARITIES {
            // Empty input and inputs shorter than 10 bytes exhaust before `strategy`
            // and before `fault_rounds_bound`. A mild input gets `SmallScope` with
            // every container of an `N4F1C3` run inside the fault bound, a harsh
            // input `AnyScope`.
            let at_root = |input: &FuzzInput| match (polarity, &input.strategy) {
                (
                    Polarity::Mild,
                    StrategyChoice::SmallScope {
                        fault_rounds_bound, ..
                    },
                ) => {
                    input.configuration != N4F1C3
                        || *fault_rounds_bound == input.required_containers
                }
                (Polarity::Harsh, StrategyChoice::AnyScope) => true,
                _ => false,
            };
            let empty = decode(&[], polarity);
            assert!(at_root(&empty), "empty decoded {:?}", empty.strategy);
            for len in 1..=9 {
                for _ in 0..256 {
                    let mut bytes = vec![0u8; len];
                    rng.fill_bytes(&mut bytes);
                    let input = decode(&bytes, polarity);
                    assert!(
                        at_root(&input),
                        "{polarity:?} len {len}: {bytes:?} decoded {:?} for {} containers",
                        input.strategy,
                        input.required_containers
                    );
                }
            }

            // All-zero inputs of any length keep the root: a zero byte reads as a
            // missing one.
            for len in 0..=16 {
                let input = decode(&vec![0u8; len], polarity);
                assert!(at_root(&input), "zeros len {len}: {:?}", input.strategy);
            }

            // Multi-byte inputs keep the 80% SmallScope / 10% FutureScope / 10% AnyScope
            // split under both polarities.
            let (mut small, mut future, mut any) = (0usize, 0usize, 0usize);
            const SAMPLES: usize = 10_000;
            for _ in 0..SAMPLES {
                let mut bytes = [0u8; 32];
                rng.fill_bytes(&mut bytes);
                match decode(&bytes, polarity).strategy {
                    StrategyChoice::SmallScope { .. } => small += 1,
                    StrategyChoice::FutureScope { .. } => future += 1,
                    StrategyChoice::AnyScope => any += 1,
                    other => panic!("FuzzInput::decode produced unexpected strategy {other:?}"),
                }
            }
            let small_rate = small as f64 / SAMPLES as f64;
            let future_rate = future as f64 / SAMPLES as f64;
            let any_rate = any as f64 / SAMPLES as f64;
            assert!(
                (0.77..=0.83).contains(&small_rate),
                "{polarity:?} SmallScope rate {small_rate:.3} ({small}/{SAMPLES})"
            );
            assert!(
                (0.08..=0.12).contains(&future_rate),
                "{polarity:?} FutureScope rate {future_rate:.3} ({future}/{SAMPLES})"
            );
            assert!(
                (0.08..=0.12).contains(&any_rate),
                "{polarity:?} AnyScope rate {any_rate:.3} ({any}/{SAMPLES})"
            );
        }
    }

    #[test]
    fn pick_gives_both_polarities_the_same_shares_and_opposite_roots() {
        use arbitrary::Unstructured;

        const ARMS: [(u32, usize); 3] = [(80, 0), (10, 1), (10, 2)];
        let shares = |polarity| {
            let mut shares = [0u32; 3];
            for byte in 0..=u8::MAX {
                shares[pick(&mut Unstructured::new(&[byte]), polarity, ARMS).unwrap()] += 1;
            }
            shares
        };
        let mild = shares(Polarity::Mild);
        assert_eq!(mild, shares(Polarity::Harsh));
        // Each arm holds its weight of the 256 byte values, to within one percentile.
        for ((weight, _), share) in ARMS.iter().zip(mild) {
            assert!((share * 100).abs_diff(weight * 256) < 256, "{mild:?}");
        }

        let root = |polarity| pick(&mut Unstructured::new(&[]), polarity, ARMS).unwrap();
        assert_eq!((root(Polarity::Mild), root(Polarity::Harsh)), (0, 2));
    }

    #[test]
    fn empty_input_decodes_to_the_root_of_its_polarity() {
        use arbitrary::Unstructured;

        let mild = FuzzInput::arbitrary(&mut Unstructured::new(&[])).unwrap();
        assert_eq!(mild.partition, Partition::Connected);
        assert!(matches!(mild.strategy, StrategyChoice::SmallScope { .. }));
        assert!(matches!(mild.forwarding, ForwardPolicy::Disabled));

        let harsh = HarshFuzzInput::arbitrary(&mut Unstructured::new(&[]))
            .unwrap()
            .0;
        assert_eq!(harsh.partition, Partition::Adaptive(Vec::new()));
        assert!(matches!(harsh.strategy, StrategyChoice::AnyScope));
        assert!(matches!(harsh.forwarding, ForwardPolicy::SilentLeader));

        // The configuration, the block filter and the draws that are not
        // selectors take their low end under both polarities. Neither root has
        // degraded links, which need a connected partition under the harsh
        // polarity, or a failing certifier, which needs `N4F0C4`.
        for input in [mild, harsh] {
            assert_eq!(input.configuration, N4F1C3);
            assert_eq!(input.block_filter, BlockFilterChoice::None);
            assert!(!input.degraded_network);
            assert_eq!(input.certify, CertifyChoice::Always);
            assert_eq!(input.required_containers, MIN_REQUIRED_CONTAINERS);
            assert_eq!(input.term_length.get(), u64::from(MIN_TERM_LENGTH));
            assert_eq!(input.optimistic_views, ViewDelta::zero());
            assert!(!input.slow_certifiers);
            assert_eq!(input.handoff, HANDOFF_DECISIONS[0]);
            assert_eq!(input.mailbox_size, DEFAULT_MAILBOX_SIZE);
            assert_eq!(input.reporting, ReporterWiring::Solo);
            assert!(input.tape.is_empty());
            assert!(input.raw_bytes.is_empty());
            assert!(input.runtime_tape().is_empty());
        }
    }

    /// The positional decoder draws no victim: every input names the last node,
    /// the one the degraded links always had.
    #[test]
    fn the_decoder_names_the_last_node_as_the_degraded_victim() {
        use rand::Rng as _;

        let mut rng = commonware_utils::test_rng();
        for polarity in POLARITIES {
            for len in 0..=64 {
                let mut bytes = vec![0u8; len];
                rng.fill_bytes(&mut bytes);
                let input = decode(&bytes, polarity);
                assert_eq!(
                    input.degraded_victim,
                    input.configuration.n as usize - 1,
                    "{polarity:?}: {bytes:?}"
                );
            }
        }
    }

    /// The positional decoder draws no size gate: every input may arm the
    /// fuzzed sizes, as every run did before the gate existed.
    #[test]
    fn the_decoder_enables_the_fuzzed_sizes() {
        use rand::Rng as _;

        let mut rng = commonware_utils::test_rng();
        for polarity in POLARITIES {
            for len in 0..=64 {
                let mut bytes = vec![0u8; len];
                rng.fill_bytes(&mut bytes);
                assert!(
                    decode(&bytes, polarity).sizes_enable,
                    "{polarity:?}: {bytes:?}"
                );
            }
        }
    }

    #[test]
    fn runtime_tape_peeks_the_capped_whole_input() {
        for polarity in POLARITIES {
            assert!(decode(&[], polarity).tape.is_empty());
            let a = decode(&[0x01], polarity);
            let b = decode(&[0x02], polarity);
            assert!(a.raw_bytes.is_empty() && b.raw_bytes.is_empty());
            assert_eq!(a.runtime_tape(), &[0x01]);
            assert_eq!(b.runtime_tape(), &[0x02]);

            let long: Vec<u8> = (0..MAX_RAW_BYTES + 10).map(|i| i as u8).collect();
            assert_eq!(decode(&long, polarity).tape, &long[..MAX_RAW_BYTES]);
        }

        let mut manual = decode(&[], Polarity::Mild);
        manual.raw_bytes = vec![0xaa, 0xbb];
        assert_eq!(manual.runtime_tape(), &[0xaa, 0xbb]);
    }

    #[test]
    fn a_selector_past_the_end_of_the_input_takes_the_end_of_its_polarity() {
        // Six bytes end after the partition draw, byte 5, which each polarity
        // here reads as `Connected`. The configuration falls back to `N4F1C3`
        // and the degraded-links draw to the end of its polarity.
        let mild = decode(&[0, 0, 0, 0, 0, 0], Polarity::Mild);
        let harsh = decode(&[0, 0, 0, 0, 0, u8::MAX], Polarity::Harsh);
        for input in [&mild, &harsh] {
            assert_eq!(input.partition, Partition::Connected);
            assert_eq!(input.configuration, N4F1C3);
        }
        assert!(!mild.degraded_network);
        assert!(harsh.degraded_network);

        // Seven bytes end after the configuration draw, byte 6, which picks
        // plain `N4F0C4` here. The slow-certifier bit falls back to `false` and
        // the certify draw to the end of its polarity.
        let plain = [0, 0, 0, 0, 0, 0, u8::MAX];
        let mild = decode(&plain, Polarity::Mild);
        let harsh = decode(&plain, Polarity::Harsh);
        for input in [&mild, &harsh] {
            assert_eq!(input.configuration, N4F0C4);
            assert!(!input.slow_certifiers);
        }
        assert_eq!(mild.certify, CertifyChoice::Always);
        assert_eq!(harsh.certify, CertifyChoice::SingleCancel { target_idx: 0 });

        // Byte 7 is the slow-certifier bit under either configuration, so a
        // target that sets the configuration after the decode keeps the bit.
        for configuration in [0, u8::MAX] {
            let bytes = [0, 0, 0, 0, 0, 0, configuration, 1];
            for polarity in POLARITIES {
                assert!(decode(&bytes, polarity).slow_certifiers);
            }
        }
    }

    #[test]
    fn optimistic_views_fold_splits_zero_and_nonzero_evenly() {
        let max = max_optimistic_views(TermLength::new(NZU32!(5)));
        let folded: Vec<u64> = (0..2 * max)
            .map(|raw| fold_optimistic_views(raw, max))
            .collect();
        assert_eq!(folded[..max as usize], vec![0; max as usize][..]);
        assert_eq!(folded[max as usize..], (1..=max).collect::<Vec<_>>()[..]);
    }

    /// Partition of the journal that the tests of [`journaled_votes`] read.
    const HELD_PARTITION: &str = "held";

    /// Name of the journal section that the holder task of those tests owns.
    const HELD_SECTION: [u8; 8] = 1u64.to_be_bytes();

    /// Spawns an "engine" task whose child task owns one section of the voter
    /// journal and never ends. Returns the engine's handle once the child owns
    /// the section.
    async fn engine_with_journal_owner(context: &deterministic::Context) -> Handle<()> {
        let (owned, owns) = oneshot::channel();
        let engine = context.child("engine").spawn(|context| async move {
            let _voter = context.child("voter").spawn(|context| async move {
                let _section = context
                    .open(HELD_PARTITION, &HELD_SECTION)
                    .await
                    .expect("the section must open");
                let _ = owned.send(());
                pending::<()>().await;
            });
            pending::<()>().await;
        });
        owns.await.expect("the voter must report");
        engine
    }

    /// Aborts an engine whose sub-task owns the journal, awaits the engine's
    /// handle and reads the journal at once. Returns whether the sub-task still
    /// owned its section when the handle resolved.
    fn read_after_abort(seed: u64) -> bool {
        deterministic::Runner::seeded(seed).start(|mut context| async move {
            let (_, schemes) = SimplexCertificateMock::setup(&mut context, NAMESPACE, 4);
            let engine = engine_with_journal_owner(&context).await;
            engine.abort();
            let _ = engine.await;
            let still_owned = matches!(
                context.open(HELD_PARTITION, &HELD_SECTION).await,
                Err(RuntimeError::BlobAlreadyOpen(_, _))
            );
            let votes = journaled_votes::<SimplexCertificateMock>(
                context.child("durability"),
                &schemes[0],
                HELD_PARTITION,
                0,
            )
            .await;
            assert_eq!(votes, JournaledVotes::default());
            still_owned
        })
    }

    #[test]
    fn journaled_votes_waits_for_the_aborted_owner_of_the_journal() {
        // The executor polls the reader and the aborted sub-task in a seeded
        // order, so only some seeds reach the read while the section is owned.
        let raced = (0..32).filter(|seed| read_after_abort(*seed)).count();
        assert!(raced > 0, "no seed read the journal before its release");
    }

    #[test]
    #[should_panic(expected = "voter journal still open after 64 executor passes")]
    fn journaled_votes_stops_waiting_for_an_owner_that_was_not_aborted() {
        deterministic::Runner::default().start(|mut context| async move {
            let (_, schemes) = SimplexCertificateMock::setup(&mut context, NAMESPACE, 4);
            let _engine = engine_with_journal_owner(&context).await;
            journaled_votes::<SimplexCertificateMock>(
                context.child("durability"),
                &schemes[0],
                HELD_PARTITION,
                0,
            )
            .await;
        });
    }
}
