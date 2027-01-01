#[cfg(any(feature = "mocks", test))]
pub mod attributable_mock;
pub mod block_relay;
pub mod bounds;
pub mod byzantine;
pub mod campaign_gate;
pub mod channel_cut;
pub mod clog;
pub mod congestion;
pub mod disrupter;
pub mod durability;
pub mod extensions;
pub mod fault_budget;
pub mod fault_envelope;
pub mod fault_log;
pub mod fault_profile;
pub mod framing;
pub mod gray_failure;
pub mod hetero;
pub mod hosts;
pub mod ingress;
pub mod journal_content;
pub mod knobs;
pub mod late_timers;
#[cfg(feature = "minifuzz")]
pub mod minifuzz;
pub mod mode_liveness;
pub mod network;
pub mod progress;
pub mod reach;
#[cfg(any(feature = "mocks", test))]
pub mod release;
pub mod rollback;
pub mod seed_gen;
pub mod simplex;
pub mod simplex_audit;
pub mod single_node_tear;
pub mod sizes;
pub mod slow;
pub mod state_bounds;
pub mod storage_fixture;
pub mod storage_io;
pub mod storage_latency;
#[cfg(any(feature = "mocks", test))]
pub use commonware_consensus::simplex::mocks::scheme as simplex_certificate_mock;
pub mod strategy;
pub mod subscriber_context;
pub mod timers;
pub mod torn_crash;
mod twins_network;
pub use twins_network::{resolver_view as twins_resolver_view, within_mask as twins_within_mask};
pub mod continuation;
pub mod types;
pub mod utils;
pub mod workloads;
pub mod yielding_sync;

pub mod run_digest {
    //! The auditor digests of the deterministic runtimes that one run of a fuzz
    //! target drives, kept on this thread while a determinism check captures them.
    //!
    //! A runner records the digest of every runtime it runs:
    //! [`RecordedRunner::start_recorded`] and
    //! [`RecordedRunner::orchestrate_recorded`] run a runtime and record its
    //! digest after it ends, task teardown included, and [`record`] records one
    //! where a helper owns the runtime. Outside [`capture`] a record reads one
    //! thread-local slot and returns without calling its closure, so a libFuzzer
    //! run formats no digest. [`run_twice`] is the determinism check.

    use commonware_runtime::deterministic;
    use std::{
        any::Any,
        cell::RefCell,
        future::Future,
        panic::{self, AssertUnwindSafe},
    };

    /// The start of the panic message of a run whose two executions disagree
    /// on whether it panics or, when both pass, on their run digests
    /// ([`run_twice`]).
    pub const DETERMINISM_MISMATCH: &str = "determinism mismatch";

    thread_local! {
        static CAPTURED: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
    }

    /// Whether a capture is open on this thread.
    pub fn capturing() -> bool {
        CAPTURED.with_borrow(Option::is_some)
    }

    /// Appends `digest()` to the capture open on this thread; does nothing,
    /// and does not call `digest`, when none is open. `digest` runs outside
    /// the slot's borrow, so it may record or capture too.
    pub fn record(digest: impl FnOnce() -> String) {
        if !capturing() {
            return;
        }
        let digest = digest();
        CAPTURED.with_borrow_mut(|captured| {
            if let Some(digests) = captured {
                digests.push(digest);
            }
        });
    }

    /// Runs `run` with a capture open on this thread and returns its output
    /// and the digests recorded during it, in order. A capture already open
    /// is set aside for the call and restored after it, also when `run`
    /// panics; the digests of `run` do not reach it.
    pub fn capture<T>(run: impl FnOnce() -> T) -> (T, Vec<String>) {
        struct Restore(Option<Vec<String>>);
        impl Drop for Restore {
            fn drop(&mut self) {
                let outer = self.0.take();
                CAPTURED.with(|captured| {
                    if let Ok(mut captured) = captured.try_borrow_mut() {
                        *captured = outer;
                    }
                });
            }
        }
        let restore = Restore(CAPTURED.replace(Some(Vec::new())));
        let output = run();
        let digests = CAPTURED.with_borrow_mut(Option::take).unwrap_or_default();
        drop(restore);
        (output, digests)
    }

    /// The message of a panic `payload`.
    pub(crate) fn panic_message(payload: &(dyn Any + Send)) -> String {
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_else(|| "<not displayable>".to_string())
    }

    /// Calls `run` twice in a row, capturing the digests of each call, and
    /// returns those of the first when the two agree. Panics as the first call
    /// did when both panic, and with a [`DETERMINISM_MISMATCH`] message when
    /// only one does or when both pass with different digests.
    pub fn run_twice(run: impl Fn()) -> Vec<String> {
        let once = || panic::catch_unwind(AssertUnwindSafe(|| capture(&run).1));
        let first = once();
        let second = once();
        match (first, second) {
            (Ok(first), Ok(second)) => {
                assert!(
                    first == second,
                    "{DETERMINISM_MISMATCH}: run digests differed: first={first:?} second={second:?}"
                );
                first
            }
            (Err(payload), Err(_)) => panic::resume_unwind(payload),
            (Ok(_), Err(payload)) => panic!(
                "{DETERMINISM_MISMATCH}: the input passed, then panicked when it ran again: {}",
                panic_message(&*payload)
            ),
            (Err(payload), Ok(_)) => panic!(
                "{DETERMINISM_MISMATCH}: the input panicked, then passed when it ran again: {}",
                panic_message(&*payload)
            ),
        }
    }

    /// A deterministic runtime that records the digest of its auditor after
    /// it ends ([`record`]).
    pub trait RecordedRunner {
        /// Runs `f` as `commonware_runtime::Runner::start` does, then records
        /// the digest.
        fn start_recorded<F, Fut>(self, f: F) -> Fut::Output
        where
            F: FnOnce(deterministic::Context) -> Fut,
            Fut: Future;

        /// Runs `f` as [`deterministic::Runner::orchestrate`] does, then
        /// records the digest. Every host of the world records into that one
        /// auditor.
        fn orchestrate_recorded<F, Fut>(self, f: F) -> Fut::Output
        where
            F: FnOnce(deterministic::World) -> Fut,
            Fut: Future;
    }

    impl RecordedRunner for deterministic::Runner {
        fn start_recorded<F, Fut>(self, f: F) -> Fut::Output
        where
            F: FnOnce(deterministic::Context) -> Fut,
            Fut: Future,
        {
            let (output, checkpoint) = self.start_and_recover(f);
            record(|| checkpoint.auditor().state());
            output
        }

        fn orchestrate_recorded<F, Fut>(self, f: F) -> Fut::Output
        where
            F: FnOnce(deterministic::World) -> Fut,
            Fut: Future,
        {
            let (output, checkpoint) = self.orchestrate_and_recover(f);
            record(|| checkpoint.auditor().state());
            output
        }
    }
}

use crate::{
    disrupter::Disrupter,
    simplex_audit::{ActivityRecorder, RecordingAutomaton, RecordingReporter},
    strategy::{
        AnyScope, FutureScope, HeaderScope, SmallScope, SplitHeader, Strategy, StrategyChoice,
    },
    subscriber_context::SubscriberContext,
    utils::{
        Action, BaselineTopology, Partition, SetPartition, apply_partition_over_topology,
        link_peers, register,
    },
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
    Array, FuzzRng, NZDuration, NZU16, NZU64, NZUsize, NonZeroDuration, channel::mpsc, probability,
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
/// 5 nodes, 1 faulty, 4 correct (the most faults 5 nodes tolerate; quorum 4,
/// above 2f + 1 = 3)
pub const N5F1C4: Configuration = Configuration::new(5, 1, 4);
/// 5 nodes, 0 faulty, 5 correct (all nodes are correct)
pub const N5F0C5: Configuration = Configuration::new(5, 0, 5);
/// 6 nodes, 1 faulty, 5 correct (the most faults 6 nodes tolerate; quorum 5,
/// above 2f + 1 = 3)
pub const N6F1C5: Configuration = Configuration::new(6, 1, 5);
/// 6 nodes, 0 faulty, 6 correct (all nodes are correct)
pub const N6F0C6: Configuration = Configuration::new(6, 0, 6);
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
            .field("congestion", &format_args!("{}", input.congestion))
            .field("hetero", &format_args!("{}", input.hetero))
            .field("channel_cut", &format_args!("{}", input.channel_cut))
            .field("storage_io", &format_args!("{}", input.storage_io))
            .field("fault_profile", &format_args!("{}", input.fault_profile))
            .finish()
    }
}

/// With the fuzz log on, prints the run's mode, effective term length, knob
/// vector ([`knobs::KnobPlan`]'s `Display`) and input, whose congestion is its
/// congestion vector ([`congestion::CongestionPlan`]'s `Display`), whose
/// heterogeneous settings are [`hetero::HeteroPlan`]'s `Display`, whose
/// channel cut is [`channel_cut::ChannelCutPlan`]'s `Display` and whose
/// storage faults are its storage fault vector
/// ([`storage_io::StorageIoPlan`]'s `Display`) and whose fault profile is
/// [`fault_profile::FaultProfilePlan`]'s `Display`.
pub fn print_fuzz_input<P: simplex::Simplex>(mode: Mode, input: &FuzzInput) {
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!(
            "consensus fuzz configuration: mode={mode:?} effective_term_length={:?} {} input={:?}",
            P::effective_term_length(input.term_length),
            input.knobs,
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
    /// The engine knobs of every honest engine of a run whose runner applies
    /// them ([`knobs::KnobsExt`]); the defaults on every input that does not
    /// draw them.
    pub knobs: knobs::KnobPlan,
    /// The bandwidth and backlog limits and the unclog bursts of a run whose
    /// runner applies them ([`congestion::CongestionExt`]); no congestion on
    /// every input that does not draw it.
    pub congestion: congestion::CongestionPlan,
    /// The per-node local settings of the honest engines of a run whose runner
    /// applies them ([`hetero::HeteroExt`], [`Self::node_config`]); every node
    /// at the run's settings on every input that does not draw them.
    pub hetero: hetero::HeteroPlan,
    /// The cut of single role channels of the honest engines of a run whose
    /// runner applies it ([`channel_cut::ChannelCutExt`]); no cut on every
    /// input that does not draw it.
    pub channel_cut: channel_cut::ChannelCutPlan,
    /// The storage faults on one victim validator of a run whose runner
    /// applies them ([`storage_io::StorageIoExt`]); no fault on every input
    /// that does not draw it.
    pub storage_io: storage_io::StorageIoPlan,
    /// The compound fault profile of a run whose runner applies it
    /// ([`fault_profile::FaultProfileExt`]); no profile on every input that
    /// does not draw it.
    pub fault_profile: fault_profile::FaultProfilePlan,
    /// Runtime entropy peeked from the start of the input, capped at
    /// [`MAX_RAW_BYTES`]. Empty on hand-built inputs, which fall back to
    /// `raw_bytes` via [`Self::runtime_tape`].
    pub tape: Vec<u8>,
    pub raw_bytes: Vec<u8>,
}

/// Decodes the standard input of the composable format
/// ([`framing::catalog::Standard`], 24 bytes, then the runtime tape) and
/// converts it with [`framing::FramedInput::into_fuzz_input`]. Every byte
/// string decodes, the empty one to the mild defaults of the extensions and
/// an empty tape.
impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        framing::FramedInput::<framing::catalog::Standard>::arbitrary(u)
            .map(framing::FramedInput::into_fuzz_input)
    }

    fn arbitrary_take_rest(u: arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        framing::FramedInput::<framing::catalog::Standard>::arbitrary_take_rest(u)
            .map(framing::FramedInput::into_fuzz_input)
    }

    fn size_hint(_depth: usize) -> (usize, Option<usize>) {
        (0, None)
    }
}

impl FuzzInput {
    /// Sets the configuration and fits the fields decoded for another
    /// configuration to it:
    /// - a degraded victim outside its honest participants moves into them
    ///   (without honest participants the run has no degraded links);
    /// - a withheld block's recipient outside them is dropped;
    /// - a single-target certifier is dropped outside the committee and under
    ///   faults, where it is never drawn;
    /// - a rejected view is dropped when the configuration changes or has no
    ///   faults, since its Byzantine leader was chosen for the old committee;
    /// - a static partition of another node count keeps its first `n` nodes,
    ///   and becomes connected when they fall in one block or are fewer than
    ///   `n`.
    pub fn set_configuration(&mut self, configuration: Configuration) {
        let changed = self.configuration != configuration;
        self.configuration = configuration;
        let n = configuration.n as usize;
        let honest = configuration.faults as usize..n;
        if honest.is_empty() {
            self.degraded_network = false;
            self.degraded_victim = 0;
        } else if !honest.contains(&self.degraded_victim) {
            self.degraded_victim = honest.start + self.degraded_victim % honest.len();
        }
        if let BlockFilterChoice::DropRecipient { target_idx, .. } = self.block_filter
            && !honest.contains(&usize::from(target_idx))
        {
            self.block_filter = BlockFilterChoice::None;
        }
        self.certify = match self.certify {
            CertifyChoice::SingleCancel { target_idx }
            | CertifyChoice::SinglePending { target_idx }
                if configuration.faults != 0 || usize::from(target_idx) >= n =>
            {
                CertifyChoice::Always
            }
            CertifyChoice::RejectView { .. } if changed || configuration.faults == 0 => {
                CertifyChoice::Always
            }
            certify => certify,
        };
        if let Partition::Static(partition) = &self.partition
            && partition.nodes() != n
        {
            let first = partition
                .blocks()
                .get(..n)
                .filter(|_| n >= 2)
                .map(SetPartition::from_blocks);
            self.partition = match first {
                Some(first) if first.block_count() >= 2 => Partition::Static(first),
                _ => Partition::Connected,
            };
        }
    }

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

    /// The run's own settings: its knobs, lookahead, forwarding policy and
    /// handoff decision.
    fn base_config(&self) -> hetero::NodeConfig {
        hetero::NodeConfig {
            knobs: self.knobs,
            optimistic_views: self.optimistic_views,
            forwarding: self.forwarding,
            handoff: self.handoff,
        }
    }

    /// The settings of node `node`'s engine under the effective term length
    /// `term_length`: the run's own, changed by [`Self::hetero`] for an honest
    /// node its pattern picks ([`hetero::HeteroPlan::node_config`]). A faulty
    /// slot keeps the run's settings.
    pub fn node_config(&self, node: usize, term_length: TermLength) -> hetero::NodeConfig {
        self.hetero
            .node_config(node, self.configuration, term_length, self.base_config())
    }

    /// The settings of the run's own and of every node's engine.
    fn every_config(&self, term_length: TermLength) -> impl Iterator<Item = hetero::NodeConfig> {
        let nodes = 0..self.configuration.n as usize;
        std::iter::once(self.base_config())
            .chain(nodes.map(move |node| self.node_config(node, term_length)))
    }

    /// The lookahead of every honest engine under `term_length`.
    fn honest_lookaheads(&self, term_length: TermLength) -> impl Iterator<Item = ViewDelta> + '_ {
        let honest = self.configuration.faults as usize..self.configuration.n as usize;
        honest.map(move |node| self.node_config(node, term_length).optimistic_views)
    }

    /// The largest lookahead of an honest engine under `term_length` (the
    /// run's own when there is none): the lookahead the cluster-wide checks of
    /// honest engines allow.
    pub fn max_honest_optimistic_views(&self, term_length: TermLength) -> ViewDelta {
        self.honest_lookaheads(term_length)
            .max()
            .unwrap_or(self.optimistic_views)
    }

    /// Whether every honest engine runs the same lookahead under
    /// `term_length`. A leader issues views up to its own lookahead ahead,
    /// while a peer admits same-term views up to about twice its own, so a
    /// peer with a smaller lookahead drops early proposals and their views
    /// nullify in a run without faults.
    pub fn honest_lookaheads_agree(&self, term_length: TermLength) -> bool {
        let mut lookaheads = self.honest_lookaheads(term_length);
        lookaheads
            .next()
            .is_none_or(|first| lookaheads.all(|lookahead| lookahead == first))
    }

    /// The largest certification timeout of the run's own and every node's
    /// engine: the stall timeout must stay above it.
    pub fn max_honest_certification_timeout(&self) -> Duration {
        self.every_config(self.term_length)
            .map(|config| config.knobs.certification_timeout())
            .max()
            .expect("the run's own settings")
    }

    /// The factor, in percent, by which the slowest engine of a liveness-safe
    /// run stretches its progress windows: the largest
    /// [`knobs::KnobPlan::liveness_scale_pct`] of the run's own and every
    /// node's knobs. 100 when the knobs or the heterogeneous settings are not
    /// liveness-safe.
    pub fn effective_liveness_scale_pct(&self) -> u32 {
        self.window_scale().pct()
    }

    /// How the engine settings of the run stretch its progress windows: it
    /// keeps its liveness checks when its knobs and its heterogeneous settings
    /// are liveness-safe, in windows stretched by the slowest engine.
    pub fn window_scale(&self) -> hetero::WindowScale {
        let pct = self
            .every_config(self.term_length)
            .map(|config| config.knobs.liveness_scale_pct())
            .fold(100, u32::max);
        hetero::WindowScale::new(
            self.knobs.is_liveness_safe() && self.hetero.is_liveness_safe(),
            pct,
        )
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
pub async fn start_network<P: simplex::Simplex>(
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

    /// Forgets every engine return recorded so far (see
    /// [`Self::engine_returned`]), for a return the driver caused and judged
    /// itself, such as a stop on a storage failure it injected. Call it after
    /// the engine handle was taken, so the return cannot be recorded again.
    pub fn excuse_engine_return(&mut self) {
        self.engine_returned = false;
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

impl EngineSettings {
    /// The settings of an engine under the knobs of `plan`: its timeout retry,
    /// fetch timeout, fetch retry delay, view retention, skip policy and
    /// historical vote tracking, and the [`Default`] storage sizes. The
    /// default plan gives [`EngineSettings::default`].
    pub fn from_knobs(plan: &knobs::KnobPlan) -> Self {
        Self {
            timeout_retry: plan.timeout_retry(),
            fetch_timeout: NonZeroDuration::new_panic(plan.fetch_timeout()),
            fetch_retry_delay: plan.fetch_retry_delay(),
            view_retention: Delta::new(plan.view_retention()),
            skip: plan.skip(),
            track_historical_votes: plan.track_historical_votes(),
            ..Self::default()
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
/// after that finalization and journals it. Inside a [`late_timers::scope`] the
/// engine's timers take the delays of the scope's controller.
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
    let storage = late_timers::LateTimerContext::new(
        storage_io::engine_storage(
            SubscriberContext::new(context.child("engine")),
            &engine_cfg.partition,
        ),
        late_timers::current(),
    );
    let engine = Engine::new(storage, engine_cfg);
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

impl<D: Digest> JournaledVotes<D> {
    /// Adds one replayed artifact of the journal.
    fn record<S: CertificateScheme>(&mut self, artifact: Artifact<S, D>) {
        let view = artifact.view();
        self.floor = Some(self.floor.map_or(view, |floor| floor.min(view)));
        match artifact {
            Artifact::Notarize(vote) => {
                self.notarizes.insert((view, vote.proposal.payload));
            }
            Artifact::Nullify(_) => {
                self.nullifies.insert(view);
            }
            Artifact::Finalize(vote) => {
                self.finalizes.insert((view, vote.proposal.payload));
            }
            Artifact::Notarization(certificate) => {
                self.notarizations
                    .insert((view, certificate.proposal.payload));
            }
            Artifact::Nullification(_) => {
                self.nullifications.insert(view);
            }
            Artifact::Finalization(certificate) => {
                self.finalizations
                    .insert((view, certificate.proposal.payload));
                self.max_finalized = Some(self.max_finalized.map_or(view, |max| max.max(view)));
            }
            Artifact::Certification(_, success) => {
                if success {
                    self.certifications.insert(view);
                }
            }
        }
    }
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
        votes.record(artifact);
    }
    drop(replay);
    votes
}

/// [`journaled_votes`], returning the error that stopped the open or the
/// replay instead of panicking on it.
///
/// # Panics
///
/// Panics when a blob of the journal is still open after
/// [`JOURNAL_RELEASE_PASSES`] executor passes.
pub async fn read_journaled_votes<P: simplex::Simplex>(
    context: deterministic::Context,
    scheme: &P::Scheme,
    partition: &str,
    read: u64,
) -> Result<JournaledVotes, JournalError> {
    journal_content::try_journaled_artifacts::<P::Scheme, Sha256Digest>(
        context, scheme, partition, read,
    )
    .await
    .map(JournaledVotes::of)
}

/// One record of a voter journal: its section, its offset in the section and
/// its encoded artifact.
pub type JournalRecord = (u64, u64, Vec<u8>);

/// Reads the voter journal in `partition` as [`journaled_votes`] does, and
/// returns every record it replays, in replay order, or the error that stopped
/// the open or the replay. The journal is opened on a child of `context` with
/// the attribute `read = read`.
///
/// # Panics
///
/// Panics when a blob of the journal is still open after
/// [`JOURNAL_RELEASE_PASSES`] executor passes.
pub async fn try_journaled_votes<P: simplex::Simplex>(
    context: deterministic::Context,
    scheme: &P::Scheme,
    partition: &str,
    read: u64,
) -> Result<Vec<JournalRecord>, JournalError> {
    try_journaled_votes_with_digest::<P::Scheme, Sha256Digest>(context, scheme, partition, read)
        .await
}

/// [`try_journaled_votes`] for a journal whose proposals carry payloads of
/// type `D`, such as the commitments of the coding marshal.
pub async fn try_journaled_votes_with_digest<S, D>(
    context: deterministic::Context,
    scheme: &S,
    partition: &str,
    read: u64,
) -> Result<Vec<JournalRecord>, JournalError>
where
    S: CertificateScheme<Certificate: commonware_codec::Read<Cfg: ScopeCfg<Epoch>>>,
    D: Digest,
{
    let context = context.with_attribute("read", read);
    let mut replay = try_open_voter_journal::<S, D>(&context, scheme, partition).await?;
    let mut records = Vec::new();
    while let Some(item) = replay.next().await {
        let (section, offset, _, artifact) = item?;
        records.push((
            section,
            offset,
            commonware_codec::Encode::encode(&artifact).to_vec(),
        ));
    }
    drop(replay);
    Ok(records)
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
    try_open_voter_journal(context, scheme, partition)
        .await
        .unwrap_or_else(|error| panic!("unable to open the voter journal: {error:?}"))
}

/// [`open_voter_journal`], returning the error of an open that fails for any
/// other reason than a blob still open.
async fn try_open_voter_journal<S, D>(
    context: &deterministic::Context,
    scheme: &S,
    partition: &str,
) -> Result<Recovery<deterministic::Context, Artifact<S, D>>, JournalError>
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
            Ok(replay) => return Ok(replay),
            Err(JournalError::Runtime(RuntimeError::BlobAlreadyOpen(_, blob))) => {
                assert!(
                    passes < JOURNAL_RELEASE_PASSES,
                    "voter journal still open after {passes} executor passes: \
                     blob {blob} of partition {partition} has an owner that no abort reached",
                );
                passes += 1;
                reschedule().await;
            }
            Err(error) => return Err(error),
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
    build_validator_with_settings::<P, EC, R, _, _, _, _, _, _>(
        existing,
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
        EngineSettings::default(),
    )
}

/// [`build_validator_with_reporter`] with the engine settings of
/// [`start_validator_engine_with_settings`] taken from `settings`; the
/// validator's journal frontier keeps their view retention.
#[allow(clippy::too_many_arguments)]
pub fn build_validator_with_settings<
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
    settings: EngineSettings,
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
    let engine_handle = start_validator_engine_with_settings::<P, EC, _, _, _, _, _, _, _, _, _, _>(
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
        frontier: durability::JournalFrontier::new(settings.view_retention),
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

    /// Called after case selection and before any twin half is spawned. The
    /// shared driver awaits it, so what it installs holds before any engine
    /// starts.
    fn configure_topology(
        &mut self,
        _state: &mut Self::State,
        _topology: &TwinsTopology<P, Self::Case>,
        _participants: &Arc<[PublicKeyOf<P>]>,
    ) -> impl std::future::Future<Output = ()> + Send {
        async {}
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
    backend
        .configure_topology(&mut setup.state, &topology, &participants)
        .await;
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
    use std::{future::pending, panic::AssertUnwindSafe};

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

    /// Setting a four-node configuration on an input decoded for five or six
    /// nodes moves the degraded victim into the honest participants, drops a
    /// withheld block beyond them, a single-target certifier beyond the
    /// committee or under faults and a rejected view chosen for another
    /// configuration, and keeps the first four nodes of a static partition,
    /// connected when they fall in one block or are fewer. Fields that already
    /// fit stay. A configuration without honest participants leaves no
    /// degraded links, and one without nodes no static partition.
    #[test]
    fn setting_a_configuration_fits_the_participant_fields() {
        use arbitrary::Unstructured;

        let mut input = FuzzInput::arbitrary(&mut Unstructured::new(&[])).unwrap();
        input.configuration = N6F0C6;
        input.degraded_victim = 5;
        input.block_filter = BlockFilterChoice::DropRecipient {
            view: View::new(1),
            target_idx: 4,
        };
        input.certify = CertifyChoice::SinglePending { target_idx: 5 };
        input.set_configuration(N4F1C3);
        assert_eq!(input.configuration, N4F1C3);
        assert_eq!(input.degraded_victim, 1 + 5 % 3);
        assert_eq!(input.block_filter, BlockFilterChoice::None);
        assert_eq!(input.certify, CertifyChoice::Always);

        let fitting = BlockFilterChoice::DropRecipient {
            view: View::new(1),
            target_idx: 2,
        };
        input.degraded_victim = 3;
        input.block_filter = fitting;
        input.certify = CertifyChoice::SingleCancel { target_idx: 3 };
        input.set_configuration(N4F0C4);
        assert_eq!(input.degraded_victim, 3);
        assert_eq!(input.block_filter, fitting);
        assert_eq!(input.certify, CertifyChoice::SingleCancel { target_idx: 3 });
        // A Byzantine victim or recipient under the new configuration.
        input.degraded_victim = 0;
        input.block_filter = BlockFilterChoice::DropRecipient {
            view: View::new(1),
            target_idx: 0,
        };
        input.set_configuration(N4F1C3);
        assert_eq!(input.degraded_victim, 1);
        assert_eq!(input.block_filter, BlockFilterChoice::None);
        // Single-target certifiers are drawn only without faults.
        assert_eq!(input.certify, CertifyChoice::Always);

        // A rejected view stays for the configuration it was chosen for.
        let rejected = CertifyChoice::RejectView { view: View::new(3) };
        input.certify = rejected;
        input.set_configuration(N4F1C3);
        assert_eq!(input.certify, rejected);
        input.configuration = N5F1C4;
        input.set_configuration(N4F1C3);
        assert_eq!(input.certify, CertifyChoice::Always);
        input.certify = rejected;
        input.configuration = N4F0C4;
        input.set_configuration(N4F0C4);
        assert_eq!(input.certify, CertifyChoice::Always);

        for (blocks, fitted) in [
            (&[0, 0, 0, 1, 1][..], Some(&[0, 0, 0, 1][..])),
            (&[0, 0, 0, 0, 1], None),
            (&[0, 0, 0, 0, 1, 1], None),
            (&[0, 1, 0, 1, 0, 1], Some(&[0, 1, 0, 1])),
            (&[2, 1, 0, 0], Some(&[2, 1, 0, 0])),
            (&[0, 1, 0], None),
        ] {
            input.partition = Partition::Static(SetPartition::from_blocks(blocks));
            input.set_configuration(N4F1C3);
            let expected = fitted.map_or(Partition::Connected, |fitted| {
                Partition::Static(SetPartition::from_blocks(fitted))
            });
            assert_eq!(input.partition, expected, "{blocks:?}");
        }

        for (configuration, partition) in [
            (
                Configuration::new(4, 4, 0),
                Partition::Static(SetPartition::from_blocks(&[0, 0, 1, 1])),
            ),
            (Configuration::new(0, 0, 0), Partition::Connected),
        ] {
            input.degraded_network = true;
            input.degraded_victim = 2;
            input.partition = Partition::Static(SetPartition::from_blocks(&[0, 0, 1, 1, 1]));
            input.set_configuration(configuration);
            assert!(!input.degraded_network, "{configuration:?}");
            assert_eq!(input.degraded_victim, 0);
            assert_eq!(input.partition, partition, "{configuration:?}");
        }
    }

    /// The empty input decodes to the mild defaults of the standard
    /// extensions: a connected one-container run of `N4F1C3` with no fault
    /// beyond its Byzantine node, no fuzzed sizes and an empty tape.
    #[test]
    fn the_empty_input_decodes_to_the_mild_standard_input() {
        use arbitrary::Unstructured;

        for input in [
            FuzzInput::arbitrary(&mut Unstructured::new(&[])).unwrap(),
            FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap(),
        ] {
            assert_eq!(input.configuration, N4F1C3);
            assert_eq!(input.partition, Partition::Connected);
            assert!(matches!(input.strategy, StrategyChoice::SmallScope { .. }));
            assert!(matches!(input.forwarding, ForwardPolicy::Disabled));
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
            assert!(!input.sizes_enable);
            assert!(input.tape.is_empty());
            assert!(input.raw_bytes.is_empty());
            assert!(input.runtime_tape().is_empty());
        }
    }

    /// The decoder is the standard framed input of the composable format,
    /// with every byte string decoding.
    #[test]
    fn the_decoder_is_the_standard_framed_input() {
        use arbitrary::Unstructured;
        use rand::Rng as _;

        let mut rng = commonware_utils::test_rng();
        for len in 0..=64 {
            let mut bytes = vec![0u8; len];
            rng.fill_bytes(&mut bytes);
            let framed = framing::FramedInput::<framing::catalog::Standard>::decode(&bytes)
                .into_fuzz_input();
            for input in [
                FuzzInput::arbitrary(&mut Unstructured::new(&bytes)).unwrap(),
                FuzzInput::arbitrary_take_rest(Unstructured::new(&bytes)).unwrap(),
            ] {
                assert_eq!(format!("{input:?}"), format!("{framed:?}"), "{bytes:?}");
            }
        }
    }

    /// The runtime tape is what follows the 22 extension bytes: empty for the
    /// empty input, completed to eight bytes for a short input, the literal
    /// rest capped at [`MAX_RAW_BYTES`] for a long one. A hand-built input with
    /// an empty tape falls back to its raw bytes.
    #[test]
    fn runtime_tape_follows_the_extensions() {
        use arbitrary::Unstructured;

        let decode =
            |bytes: &[u8]| FuzzInput::arbitrary_take_rest(Unstructured::new(bytes)).unwrap();
        let prefix = framing::FramedInput::<framing::catalog::Standard>::PREFIX_LEN;
        assert_eq!(prefix, 24);
        assert!(decode(&[]).runtime_tape().is_empty());

        // Short inputs differ in their completed tapes, and literal tape bytes
        // keep their places.
        let (a, b) = (decode(&[0x01]), decode(&[0x02]));
        assert_eq!(a.runtime_tape().len(), framing::MIN_TAPE_LEN);
        assert_ne!(a.runtime_tape(), b.runtime_tape());
        let mut short = vec![0x33; prefix];
        short.extend([0xa1, 0xa2]);
        assert_eq!(&decode(&short).runtime_tape()[..2], &[0xa1, 0xa2]);

        let long: Vec<u8> = (0..MAX_RAW_BYTES + prefix + 10).map(|i| i as u8).collect();
        let input = decode(&long);
        assert_eq!(input.runtime_tape(), &long[prefix..prefix + MAX_RAW_BYTES]);
        assert_eq!(input.raw_bytes, input.tape);

        let mut manual = decode(&[]);
        manual.raw_bytes = vec![0xaa, 0xbb];
        assert_eq!(manual.runtime_tape(), &[0xaa, 0xbb]);
    }

    #[test]
    fn optimistic_views_fold_splits_zero_and_nonzero_evenly() {
        let max = max_optimistic_views(TermLength::new(commonware_utils::NZU32!(5)));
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

    /// A record outside a capture calls nothing. A capture keeps its records
    /// in order, and an inner capture, also one that panics, gives the outer
    /// one back without its records.
    #[test]
    fn run_digests_are_kept_only_inside_a_capture() {
        run_digest::record(|| unreachable!("no capture is open"));
        let ((), outer) = run_digest::capture(|| {
            run_digest::record(|| "a".to_string());
            let ((), inner) = run_digest::capture(|| run_digest::record(|| "b".to_string()));
            assert_eq!(inner, ["b"]);
            let panicked = panic::catch_unwind(|| {
                run_digest::capture(|| {
                    run_digest::record(|| "c".to_string());
                    panic!("planted failure inside a capture");
                })
            });
            assert!(panicked.is_err());
            run_digest::record(|| "d".to_string());
        });
        assert_eq!(outer, ["a", "d"]);
        run_digest::record(|| unreachable!("the capture is closed"));
    }

    /// A digest closure that records or captures itself runs outside the
    /// slot's borrow: its own records come first, then its digest.
    #[test]
    fn a_digest_may_record_while_it_is_formatted() {
        assert!(!run_digest::capturing());
        let ((), digests) = run_digest::capture(|| {
            assert!(run_digest::capturing());
            run_digest::record(|| {
                run_digest::record(|| "inner".to_string());
                let ((), nested) =
                    run_digest::capture(|| run_digest::record(|| "nested".to_string()));
                assert_eq!(nested, ["nested"]);
                "outer".to_string()
            });
        });
        assert_eq!(digests, ["inner", "outer"]);
        assert!(!run_digest::capturing());
    }

    /// An auditor handle read after its runtime ends holds the digest of the
    /// run's checkpoint, task teardown included: a pending task whose
    /// destructor draws from the runtime's random stream changes the digest
    /// after the root future returns.
    #[test]
    fn an_auditor_read_after_the_run_includes_its_teardown() {
        use rand::Rng as _;

        struct DrawOnDrop(deterministic::Context);
        impl Drop for DrawOnDrop {
            fn drop(&mut self) {
                self.0.next_u64();
            }
        }
        let ((inside, auditor), checkpoint) =
            deterministic::Runner::seeded(7).start_and_recover(|context| async move {
                let guard = DrawOnDrop(context.child("guard"));
                let _pending = context.child("pending").spawn(move |_| async move {
                    let _guard = guard;
                    pending::<()>().await;
                });
                context.sleep(Duration::from_millis(1)).await;
                (context.auditor().state(), context.auditor())
            });
        assert_ne!(inside, auditor.state());
        assert_eq!(auditor.state(), checkpoint.auditor().state());
    }

    /// Two calls that record the same digests pass with them. Planted
    /// nondeterminism fails with a [`run_digest::DETERMINISM_MISMATCH`]
    /// message: digests that change without a panic, and a panic in only one
    /// call. When both calls panic, the first panic is the result.
    #[test]
    fn run_twice_compares_the_panics_and_digests_of_two_calls() {
        let message = |payload: Box<dyn std::any::Any + Send>| run_digest::panic_message(&*payload);
        assert_eq!(
            run_digest::run_twice(|| run_digest::record(|| "same".to_string())),
            ["same"]
        );

        let calls = std::cell::Cell::new(0u32);
        let next = || calls.replace(calls.get() + 1);
        let digests = panic::catch_unwind(AssertUnwindSafe(|| {
            run_digest::run_twice(|| {
                let call = next();
                run_digest::record(|| format!("call {call}"));
            })
        }));
        assert!(message(digests.unwrap_err()).starts_with(run_digest::DETERMINISM_MISMATCH),);

        for panics_on in [0, 1] {
            calls.set(0);
            let once = panic::catch_unwind(AssertUnwindSafe(|| {
                run_digest::run_twice(|| assert_ne!(next(), panics_on, "planted panic"))
            }));
            assert!(message(once.unwrap_err()).starts_with(run_digest::DETERMINISM_MISMATCH));
        }

        calls.set(0);
        let both = panic::catch_unwind(AssertUnwindSafe(|| {
            run_digest::run_twice(|| panic!("planted panic {}", next()))
        }));
        assert_eq!(message(both.unwrap_err()), "planted panic 0");
    }

    /// A runtime run through `start_recorded` or `orchestrate_recorded`
    /// records one digest: the same for two runs of one seed and program, and
    /// another for a run that spawns one more task, also on a second host of
    /// the world.
    #[test]
    fn a_runtime_run_records_its_auditor_digest() {
        use run_digest::RecordedRunner as _;

        let single = |tasks: usize| {
            run_digest::capture(|| {
                deterministic::Runner::seeded(7).start_recorded(move |context| async move {
                    for _ in 0..tasks {
                        context.child("task").spawn(|_| async {}).await.unwrap();
                    }
                })
            })
            .1
        };
        assert_eq!(single(1).len(), 1);
        assert_eq!(single(1), single(1));
        assert_ne!(single(1), single(2));

        let hosts = |tasks: usize| {
            run_digest::capture(|| {
                deterministic::Runner::seeded(7).orchestrate_recorded(move |world| async move {
                    let simulator = world.host(hosts::SIMULATOR).context();
                    simulator.child("task").spawn(|_| async {}).await.unwrap();
                    let validator = world.host(hosts::validator_ip(0)).context();
                    for _ in 0..tasks {
                        validator.child("task").spawn(|_| async {}).await.unwrap();
                    }
                })
            })
            .1
        };
        assert_eq!(hosts(1).len(), 1);
        assert_eq!(hosts(1), hosts(1));
        assert_ne!(hosts(1), hosts(2));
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
