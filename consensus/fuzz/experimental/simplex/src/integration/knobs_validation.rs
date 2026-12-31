//! The liveness-safe knob values against the claim of their class
//! (`core/src/knobs.rs`): on the harness network, engines that take
//! liveness-safe values keep every liveness check of a run. A case runs one
//! knob plan in one engine mode on one of two networks:
//!
//! - quiet: four honest validators, connected, with the slow certifier pair.
//!   The run must finalize its containers with no nullification;
//! - split then heal: four honest validators split into two pairs until GST.
//!   Neither pair is a quorum, so the run must make its progress after the
//!   heal.
//!
//! The plans are every liveness-safe value of every knob alone, and a pairwise
//! set of the smallest and largest liveness-safe values of the six timer and
//! retention knobs; each runs in every handoff at every term length of
//! [`MODES`], on runtime seeds that answer every handoff request in the case's
//! own handoff ([`static_handoff_seeds`]). A failed case names the plan's knob vector, every value it
//! resolves to; a case whose run passed without reaching its checks fails as
//! blind. The planted control claims an unsafe leader timeout as
//! liveness-safe ([`Pick::Planted`]), and the quiet case must report it.

#![cfg(feature = "mocks")]

use crate::{
    CodeCoverage, FuzzInput, SimplexCertificateMock, Standard, floor::FloorFuzzInput, fuzz,
    seed_gen,
};
use arbitrary::{Arbitrary as _, Unstructured};
use commonware_consensus::{
    Handoff,
    simplex::ForwardPolicy,
    types::{TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertifyChoice, DEFAULT_MAILBOX_SIZE, FUZZ_LOG_ENV, N4F0C4, ReporterWiring,
    block_relay,
    channel_cut::ChannelCutPlan,
    congestion::CongestionPlan,
    fault_profile::FaultProfilePlan,
    hetero::HeteroPlan,
    knobs::{KNOB_OVERRIDE_ENV, Knob, KnobPlan, MAX_CHANGED, Pick},
    reach::{self, labels},
    sizes::{self, MAILBOX_SIZES, Sizes, VIEWS_PER_SECTION},
    storage_io::StorageIoPlan,
    strategy::StrategyChoice,
    utils::{Partition, SetPartition},
};
use commonware_utils::NZU32;
use std::{
    collections::{BTreeSet, HashSet},
    fmt,
    num::NonZeroUsize,
    panic::{self, AssertUnwindSafe},
    process::Command,
};

/// The engine modes of the cases: each handoff at single-view terms, at
/// three-view terms and at the longest term length the inputs draw.
const MODES: [(Handoff<()>, u32); 9] = [
    (Handoff::Wait, 1),
    (Handoff::Stage(()), 1),
    (Handoff::Vote(()), 1),
    (Handoff::Wait, 3),
    (Handoff::Stage(()), 3),
    (Handoff::Vote(()), 3),
    (Handoff::Wait, 5),
    (Handoff::Stage(()), 5),
    (Handoff::Vote(()), 5),
];

/// The containers a case requires per view of its term length, so a run
/// spans at least four terms.
const CONTAINERS_PER_TERM_VIEW: u64 = 4;

/// The containers a case requires on top of [`CONTAINERS_PER_TERM_VIEW`].
const EXTRA_CONTAINERS: u64 = 4;

/// The two pairs {0, 1} and {2, 3} of [`SetPartition::N4`]: neither holds a
/// quorum of four validators.
const SPLIT: usize = 5;

/// The timer and retention knobs of the pairwise set.
const PAIRWISE: [Knob; 6] = [
    Knob::LeaderTimeout,
    Knob::CertificationGap,
    Knob::TimeoutRetry,
    Knob::SkipMargin,
    Knob::FetchTimeout,
    Knob::ViewRetention,
];

/// The network of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Network {
    /// Connected, with the slow certifier pair: the run is checked as quiet.
    Quiet,
    /// The two pairs of [`SPLIT`] until GST, then connected.
    SplitThenHeal,
}

/// One validation run of a plan.
#[derive(Clone, Copy, Debug)]
struct Case {
    network: Network,
    handoff: Handoff<()>,
    term: u32,
    /// The runtime tape is its eight bytes.
    seed: u64,
}

impl Case {
    /// The input of the case under `plan`.
    fn input(&self, plan: KnobPlan) -> FuzzInput {
        let term = u64::from(self.term);
        FuzzInput {
            required_containers: CONTAINERS_PER_TERM_VIEW * term + EXTRA_CONTAINERS,
            term_length: TermLength::new(NZU32!(self.term)),
            optimistic_views: ViewDelta::new(if term == 1 { 0 } else { term }),
            slow_certifiers: self.network == Network::Quiet,
            handoff: self.handoff,
            degraded_network: false,
            degraded_victim: N4F0C4.n as usize - 1,
            configuration: N4F0C4,
            partition: match self.network {
                Network::Quiet => Partition::Connected,
                Network::SplitThenHeal => Partition::Static(SetPartition::n4(SPLIT)),
            },
            strategy: StrategyChoice::AnyScope,
            mailbox_size: DEFAULT_MAILBOX_SIZE,
            forwarding: ForwardPolicy::Disabled,
            certify: CertifyChoice::Always,
            block_filter: BlockFilterChoice::None,
            reporting: ReporterWiring::Solo,
            sizes_enable: false,
            knobs: plan,
            congestion: CongestionPlan::default(),
            hetero: HeteroPlan::default(),
            channel_cut: ChannelCutPlan::default(),
            storage_io: StorageIoPlan::default(),
            fault_profile: FaultProfilePlan::default(),
            tape: Vec::new(),
            raw_bytes: self.seed.to_be_bytes().to_vec(),
        }
    }

    /// The checks a passing run of the case must have reached.
    fn witnesses(&self) -> &'static [&'static str] {
        match self.network {
            Network::Quiet => &[
                labels::oracle::QUIET_CHECKED,
                labels::oracle::LIVENESS_CHECKED,
            ],
            Network::SplitThenHeal => &[
                labels::mode::PARTITION_STATIC,
                labels::oracle::LIVENESS_CHECKED,
            ],
        }
    }

    /// Runs `plan` on the case. The error names the case, the plan's knob
    /// vector and why the run fails the class: its panic, or a check it
    /// passed without reaching.
    fn run(&self, plan: KnobPlan) -> Result<(), String> {
        self.run_sized(plan, Sizes::default())
    }

    /// [`Self::run`] with the size plan `sizes` in place ([`sizes::force`]);
    /// a case with sizes also names them, and its run must have armed them.
    fn run_sized(&self, plan: KnobPlan, sizes: Sizes) -> Result<(), String> {
        self.check_sized(plan, sizes).map_err(|why| {
            if sizes != Sizes::default() {
                format!("{self} {plan} sizes={sizes:?}: {why}")
            } else {
                format!("{self} {plan}: {why}")
            }
        })
    }

    /// The input of the case under `plan` and `sizes`: the input's mailbox
    /// capacity is the size plan's mailbox, which the Simplex runs read from
    /// the input alone.
    fn sized_input(&self, plan: KnobPlan, sizes: Sizes) -> FuzzInput {
        let mut input = self.input(plan);
        input.sizes_enable = sizes != Sizes::default();
        input.mailbox_size = sizes.mailbox.unwrap_or(DEFAULT_MAILBOX_SIZE);
        input
    }

    /// Runs `plan` on the case with `sizes` in place ([`sizes::force`]). The
    /// error is why the run fails the class: a run that answered handoff
    /// requests per request is blind whatever its outcome; else its panic, or
    /// a check it passed without reaching (`blind:`); a run with sizes must
    /// have armed them.
    fn check_sized(&self, plan: KnobPlan, sizes: Sizes) -> Result<(), String> {
        let sized = sizes != Sizes::default();
        let input = self.sized_input(plan, sizes);
        let _sizes = sized.then(|| sizes::force(sizes));
        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            fuzz::<SimplexCertificateMock, Standard, CodeCoverage>(input)
        }));
        if reach::count(labels::mode::HANDOFF_PER_REQUEST) != 0 {
            return Err(format!(
                "blind: the run answered handoff requests per request, not with {}",
                name(self.handoff)
            ));
        }
        if let Err(payload) = result {
            return Err(panic_text(payload));
        }
        if sized && reach::count(labels::mode::SIZES_ARMED) == 0 {
            return Err(format!(
                "blind: the run passed without {}",
                labels::mode::SIZES_ARMED
            ));
        }
        for label in self.witnesses() {
            if reach::count(label) == 0 {
                return Err(format!("blind: the run passed without {label}"));
            }
        }
        Ok(())
    }
}

impl fmt::Display for Case {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let network = match self.network {
            Network::Quiet => "quiet",
            Network::SplitThenHeal => "split_then_heal",
        };
        let handoff = name(self.handoff);
        write!(
            f,
            "network={network} handoff={handoff} term={} seed={}",
            self.term, self.seed
        )
    }
}

/// The name of `handoff`.
const fn name(handoff: Handoff<()>) -> &'static str {
    match handoff {
        Handoff::Wait => "wait",
        Handoff::Stage(()) => "stage",
        Handoff::Vote(()) => "vote",
    }
}

/// The text of a panic payload.
fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
        })
        .unwrap_or_else(|| "<a panic without text>".to_owned())
}

/// The runtime seeds, in order, whose tape keeps the case's own handoff: for
/// one tape in four the runner answers each handoff request with a drawn
/// decision instead ([`block_relay::arm_per_request`]).
fn static_handoff_seeds() -> impl Iterator<Item = u64> {
    (0..).filter(|seed: &u64| block_relay::arm_per_request(&seed.to_be_bytes()).is_none())
}

/// Every plan of `plans` in every mode of [`MODES`], each case on the next of
/// [`static_handoff_seeds`].
fn cases(plans: &[KnobPlan], network: Network) -> Vec<(KnobPlan, Case)> {
    plans
        .iter()
        .flat_map(|plan| MODES.map(|mode| (*plan, mode)))
        .zip(static_handoff_seeds())
        .map(|((plan, (handoff, term)), seed)| {
            let case = Case {
                network,
                handoff,
                term,
                seed,
            };
            (plan, case)
        })
        .collect()
}

/// Runs every case of `plans` on `network` ([`cases`]) and panics with every
/// failed one.
fn sweep(plans: &[KnobPlan], network: Network) {
    let cases = cases(plans, network);
    assert!(!cases.is_empty());
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|(plan, case)| case.run(*plan).err())
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} cases fail the liveness-safe class:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

/// Every liveness-safe value of every knob, alone.
fn every_safe_value() -> Vec<KnobPlan> {
    Knob::ALL
        .into_iter()
        .flat_map(|knob| {
            let (safe, _) = knob.counts();
            (0..safe).map(move |index| KnobPlan::DEFAULT.with(knob, Pick::Safe(index)))
        })
        .collect()
}

/// The liveness-safe picks of `knob` with its smallest and its largest value.
fn extremes(knob: Knob) -> [Pick; 2] {
    let (safe, _) = knob.counts();
    let raw = |pick: &Pick| knob.value(*pick).raw().expect("a timer or a count");
    let smallest = (0..safe).map(Pick::Safe).min_by_key(raw);
    let largest = (0..safe).map(Pick::Safe).max_by_key(raw);
    [
        smallest.expect("a liveness-safe value"),
        largest.expect("a liveness-safe value"),
    ]
}

/// The pairwise set: plans of three knobs of [`PAIRWISE`] at extremes that
/// together hold every pair of extremes of two of them. Built greedily: each
/// row is the first that holds the most pairs no earlier row holds.
fn pairwise_set() -> Vec<KnobPlan> {
    let count = PAIRWISE.len();
    let mut open = BTreeSet::new();
    for a in 0..count {
        for b in a + 1..count {
            for ends in 0..4 {
                open.insert((a, b, ends & 1, ends >> 1));
            }
        }
    }
    let mut rows = Vec::new();
    while !open.is_empty() {
        let mut best: Option<(usize, [(usize, usize); 3])> = None;
        for a in 0..count {
            for b in a + 1..count {
                for c in b + 1..count {
                    for ends in 0..8 {
                        let row = [(a, ends & 1), (b, (ends >> 1) & 1), (c, ends >> 2)];
                        let held = pairs(&row).filter(|pair| open.contains(pair)).count();
                        if best.is_none_or(|(most, _)| held > most) {
                            best = Some((held, row));
                        }
                    }
                }
            }
        }
        let (_, row) = best.expect("a row");
        for pair in pairs(&row) {
            open.remove(&pair);
        }
        rows.push(row.iter().fold(KnobPlan::DEFAULT, |plan, (knob, end)| {
            let knob = PAIRWISE[*knob];
            plan.with(knob, extremes(knob)[*end])
        }));
    }
    rows
}

/// The pairs of extremes of two knobs a row holds, as `(a, b, end of a, end
/// of b)` with `a < b`.
fn pairs(row: &[(usize, usize); 3]) -> impl Iterator<Item = (usize, usize, usize, usize)> + '_ {
    (0..3).flat_map(move |i| (i + 1..3).map(move |j| (row[i].0, row[j].0, row[i].1, row[j].1)))
}

/// The pairwise cases hold every pair of extremes of two of its knobs in
/// every handoff at every term length of [`MODES`], each plan is a
/// liveness-safe plan the knob extension could draw, and the set has fewer
/// plans than there are such pairs.
#[test]
fn the_pairwise_cases_hold_every_pair_of_extremes_in_every_mode() {
    let set = pairwise_set();
    let mut held = HashSet::new();
    for (plan, case) in cases(&set, Network::Quiet) {
        assert!(plan.is_liveness_safe(), "{plan}");
        assert_eq!(plan.changed().count(), MAX_CHANGED, "{plan}");
        let changed: Vec<Knob> = plan.changed().collect();
        for (i, a) in changed.iter().enumerate() {
            for b in &changed[i + 1..] {
                held.insert((
                    *a,
                    plan.pick(*a),
                    *b,
                    plan.pick(*b),
                    name(case.handoff),
                    case.term,
                ));
            }
        }
    }
    for (i, a) in PAIRWISE.iter().enumerate() {
        for b in &PAIRWISE[i + 1..] {
            for x in extremes(*a) {
                for y in extremes(*b) {
                    for (handoff, term) in MODES {
                        assert!(
                            held.contains(&(*a, x, *b, y, name(handoff), term)),
                            "{a}={x:?} {b}={y:?} {handoff:?} {term}"
                        );
                    }
                }
            }
        }
    }
    let knob_pairs = PAIRWISE.len() * (PAIRWISE.len() - 1) / 2;
    assert!(set.len() < knob_pairs * 4, "{}", set.len());
}

/// The extremes are distinct liveness-safe values, the smaller first.
#[test]
fn the_extremes_are_the_ends_of_each_safe_table() {
    for knob in PAIRWISE {
        let [low, high] = extremes(knob).map(|pick| knob.value(pick).raw().expect("a value"));
        assert!(low < high, "{knob}");
        let (safe, _) = knob.counts();
        for index in 0..safe {
            let value = knob.value(Pick::Safe(index)).raw().expect("a value");
            assert!((low..=high).contains(&value), "{knob}");
        }
    }
}

#[commonware_macros::test_group("slow")]
#[test]
fn every_liveness_safe_value_keeps_a_quiet_run_quiet() {
    sweep(&every_safe_value(), Network::Quiet);
}

#[commonware_macros::test_group("slow")]
#[test]
fn every_liveness_safe_value_makes_progress_after_a_heal() {
    sweep(&every_safe_value(), Network::SplitThenHeal);
}

#[commonware_macros::test_group("slow")]
#[test]
fn the_pairwise_set_keeps_a_quiet_run_quiet() {
    sweep(&pairwise_set(), Network::Quiet);
}

#[commonware_macros::test_group("slow")]
#[test]
fn the_pairwise_set_makes_progress_after_a_heal() {
    sweep(&pairwise_set(), Network::SplitThenHeal);
}

/// Planted fault: a leader timeout of 30 ms. A slow incoming leader of a
/// waiting handoff certifies its parent for about 80 ms before it proposes,
/// so its peers nullify the views it leads. The planted pick claims the
/// unlisted value as liveness-safe, so the quiet case must report it with its
/// knob vector. The healthy side is the same case at the default plan.
#[test]
fn a_leader_timeout_below_the_certifier_lag_fails_the_quiet_case() {
    let (plan, case) = planted_case();
    case.run(KnobPlan::DEFAULT)
        .expect("the default plan passes the quiet case");
    assert!(plan.is_liveness_safe(), "{plan}");
    let failure = case.run(plan).expect_err("the planted timeout must fail");
    assert!(
        failure.starts_with(&format!("{case} {plan}: quiet run:")),
        "{failure}"
    );
}

/// The planted case of [`a_leader_timeout_below_the_certifier_lag_fails_the_quiet_case`].
fn planted_case() -> (KnobPlan, Case) {
    let case = Case {
        network: Network::Quiet,
        handoff: Handoff::Wait,
        term: 1,
        seed: first_static_seed(),
    };
    (
        KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Planted(30)),
        case,
    )
}

/// The first of [`static_handoff_seeds`].
fn first_static_seed() -> u64 {
    static_handoff_seeds().next().expect("a seed")
}

/// Set in a child process's environment, so
/// [`a_child_process_runs_the_planted_case`] runs only there.
const CHILD_ENV: &str = "KNOBS_VALIDATION_TEST_CHILD";

/// The entry of the child process of
/// [`a_failed_run_prints_its_knob_vector`], a no-op outside it: the planted
/// case, uncaught, so the run prints its own failure line.
#[test]
fn a_child_process_runs_the_planted_case() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let (plan, case) = planted_case();
    fuzz::<SimplexCertificateMock, Standard, CodeCoverage>(case.input(plan));
}

/// A failed run's own failure line, and its configuration line in the fuzz
/// log, name its plan's knob vector, every value the plan resolves to.
#[test]
fn a_failed_run_prints_its_knob_vector() {
    let output = Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "--exact",
            "integration::knobs_validation::a_child_process_runs_the_planted_case",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, "1")
        .env(FUZZ_LOG_ENV, "1")
        .output()
        .expect("the child process runs");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let (plan, case) = planted_case();
    let vector = plan.to_string();
    assert!(
        vector.contains(",track_historical_votes=false,certification_timeout=1030ms,"),
        "{vector}"
    );
    let raw_bytes = case.input(plan).raw_bytes;
    assert!(
        stderr.contains(&format!("Panicked with raw_bytes: {raw_bytes:?} {plan} ")),
        "{stderr}"
    );
    let configuration = stderr
        .lines()
        .find(|line| line.starts_with("consensus fuzz configuration: "))
        .expect("the fuzz log prints the configuration");
    assert!(
        configuration.contains(&format!(" {plan} input=")),
        "{configuration}"
    );
}

/// An aggressive plan makes the run safety-only, so a case on either network
/// reports it as blind: it passed without its liveness check.
#[test]
fn a_case_reports_a_run_without_its_checks() {
    let plan = KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Aggressive(0));
    for network in [Network::Quiet, Network::SplitThenHeal] {
        let case = Case {
            network,
            handoff: Handoff::Wait,
            term: 1,
            seed: first_static_seed(),
        };
        let failure = case.run(plan).expect_err("a safety-only run is blind");
        assert!(
            failure.starts_with(&format!("{case} {plan}: blind:")),
            "{failure}"
        );
    }
}

/// A run whose tape answers handoff requests per request does not run in its
/// case's handoff, so the case reports it as blind whatever its outcome.
#[test]
fn a_case_reports_a_run_outside_its_handoff() {
    let seed = (0..)
        .find(|seed: &u64| block_relay::arm_per_request(&seed.to_be_bytes()).is_some())
        .expect("a tape that answers per request");
    let case = Case {
        network: Network::Quiet,
        handoff: Handoff::Wait,
        term: 1,
        seed,
    };
    let failure = case
        .run(KnobPlan::DEFAULT)
        .expect_err("a run outside its handoff is blind");
    assert!(
        failure.starts_with(&format!(
            "{case} {}: blind: the run answered handoff requests per request",
            KnobPlan::DEFAULT
        )),
        "{failure}"
    );
}

/// Every case of the sweeps runs on a tape that keeps its own handoff.
#[test]
fn every_case_keeps_its_handoff() {
    for network in [Network::Quiet, Network::SplitThenHeal] {
        for (_, case) in cases(&every_safe_value(), network)
            .into_iter()
            .chain(cases(&pairwise_set(), network))
        {
            assert!(
                block_relay::arm_per_request(&case.seed.to_be_bytes()).is_none(),
                "{case}"
            );
        }
    }
}

/// A size of the Simplex runs the sizes pairwise set varies: the engines'
/// stores ([`Sizes`]) and the mailbox capacity, which a Simplex run reads
/// from its input ([`Case::sized_input`]); the other sizes are Marshal's and
/// glue's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Size {
    ViewsPerSection,
    SmallBuffers,
    OnePageCache,
    Mailbox,
}

/// The sizes of the sizes pairwise set.
const SIZES: [Size; 4] = [
    Size::ViewsPerSection,
    Size::SmallBuffers,
    Size::OnePageCache,
    Size::Mailbox,
];

/// The smallest mailbox capacity of a size plan, the smallest a Simplex
/// input draws too.
const SMALLEST_MAILBOX: NonZeroUsize = MAILBOX_SIZES[0];

/// A knob or a size of the sizes pairwise set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Factor {
    Knob(Knob),
    Size(Size),
}

impl Factor {
    /// `plan` and `sizes` with the factor at its end `end`: a knob at its
    /// smallest (0) or largest (1) liveness-safe value, a size at its default
    /// (0) or its smallest value (1).
    fn set(self, (plan, sizes): (KnobPlan, Sizes), end: usize) -> (KnobPlan, Sizes) {
        let small = end == 1;
        match self {
            Self::Knob(knob) => (plan.with(knob, extremes(knob)[end]), sizes),
            Self::Size(Size::ViewsPerSection) => (
                plan,
                Sizes {
                    views_per_section: small.then_some(VIEWS_PER_SECTION[0]),
                    ..sizes
                },
            ),
            Self::Size(Size::SmallBuffers) => (
                plan,
                Sizes {
                    small_buffers: small,
                    ..sizes
                },
            ),
            Self::Size(Size::OnePageCache) => (
                plan,
                Sizes {
                    one_page_cache: small,
                    ..sizes
                },
            ),
            Self::Size(Size::Mailbox) => (
                plan,
                Sizes {
                    mailbox: small.then_some(SMALLEST_MAILBOX),
                    ..sizes
                },
            ),
        }
    }

    /// The end the factor holds in `plan` and `sizes`, if it holds one.
    fn end(self, plan: &KnobPlan, sizes: &Sizes) -> Option<usize> {
        match self {
            Self::Knob(knob) => extremes(knob)
                .iter()
                .position(|pick| *pick == plan.pick(knob)),
            Self::Size(Size::ViewsPerSection) => match sizes.views_per_section {
                None => Some(0),
                Some(views) if views == VIEWS_PER_SECTION[0] => Some(1),
                Some(_) => None,
            },
            Self::Size(Size::SmallBuffers) => Some(usize::from(sizes.small_buffers)),
            Self::Size(Size::OnePageCache) => Some(usize::from(sizes.one_page_cache)),
            Self::Size(Size::Mailbox) => match sizes.mailbox {
                None => Some(0),
                Some(mailbox) if mailbox == SMALLEST_MAILBOX => Some(1),
                Some(_) => None,
            },
        }
    }
}

/// The factors of the sizes pairwise set: the [`PAIRWISE`] knobs, then the
/// [`SIZES`].
fn size_factors() -> Vec<Factor> {
    PAIRWISE
        .into_iter()
        .map(Factor::Knob)
        .chain(SIZES.into_iter().map(Factor::Size))
        .collect()
}

/// The sizes pairwise set: plans and sizes of three factors at their ends,
/// at least one of them a size at its smallest value, that together hold
/// every pair of ends of two factors of which one is a size. Built greedily: each row is the first
/// that holds the most pairs no earlier row holds.
fn sizes_pairwise_set() -> Vec<(KnobPlan, Sizes)> {
    let factors = size_factors();
    let count = factors.len();
    let is_size = |at: usize| matches!(factors[at], Factor::Size(_));
    let mut open = BTreeSet::new();
    for a in 0..count {
        for b in a + 1..count {
            if is_size(a) || is_size(b) {
                for ends in 0..4 {
                    open.insert((a, b, ends & 1, ends >> 1));
                }
            }
        }
    }
    let mut rows = Vec::new();
    while !open.is_empty() {
        let mut best: Option<(usize, [(usize, usize); 3])> = None;
        for a in 0..count {
            for b in a + 1..count {
                for c in b + 1..count {
                    if !(is_size(a) || is_size(b) || is_size(c)) {
                        continue;
                    }
                    for ends in 0..8 {
                        let row = [(a, ends & 1), (b, (ends >> 1) & 1), (c, ends >> 2)];
                        if !row.iter().any(|(at, end)| is_size(*at) && *end == 1) {
                            continue;
                        }
                        let held = pairs(&row).filter(|pair| open.contains(pair)).count();
                        if best.is_none_or(|(most, _)| held > most) {
                            best = Some((held, row));
                        }
                    }
                }
            }
        }
        let (_, row) = best.expect("a row");
        for pair in pairs(&row) {
            open.remove(&pair);
        }
        rows.push(row.iter().fold(
            (KnobPlan::DEFAULT, Sizes::default()),
            |state, (factor, end)| factors[*factor].set(state, *end),
        ));
    }
    rows
}

/// Every row of `rows` in every mode of [`MODES`], each case on the next of
/// [`static_handoff_seeds`].
fn sized_cases(rows: &[(KnobPlan, Sizes)], network: Network) -> Vec<(KnobPlan, Sizes, Case)> {
    rows.iter()
        .flat_map(|row| MODES.map(|mode| (*row, mode)))
        .zip(static_handoff_seeds())
        .map(|(((plan, sizes), (handoff, term)), seed)| {
            let case = Case {
                network,
                handoff,
                term,
                seed,
            };
            (plan, sizes, case)
        })
        .collect()
}

/// Runs every case of `rows` on `network` ([`sized_cases`]) and panics with
/// every failed one.
fn sized_sweep(rows: &[(KnobPlan, Sizes)], network: Network) {
    let cases = sized_cases(rows, network);
    assert!(!cases.is_empty());
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|(plan, sizes, case)| case.run_sized(*plan, *sizes).err())
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} cases fail the liveness-safe class:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

/// The sizes pairwise cases hold every pair of ends of a size and another
/// factor in every handoff at every term length of [`MODES`], each row
/// changes some size and at most [`MAX_CHANGED`] knobs to liveness-safe
/// values, and every case keeps its handoff.
#[test]
fn the_sizes_pairwise_cases_hold_every_pair_with_a_size_in_every_mode() {
    let factors = size_factors();
    let mut held = HashSet::new();
    for network in [Network::Quiet, Network::SplitThenHeal] {
        for (plan, sizes, case) in sized_cases(&sizes_pairwise_set(), network) {
            assert!(plan.is_liveness_safe(), "{plan}");
            assert!(plan.changed().count() <= MAX_CHANGED, "{plan}");
            assert_ne!(sizes, Sizes::default(), "{plan}");
            assert!(
                block_relay::arm_per_request(&case.seed.to_be_bytes()).is_none(),
                "{case}"
            );
            let input = case.sized_input(plan, sizes);
            assert!(input.sizes_enable, "{case}");
            assert_eq!(
                input.mailbox_size,
                match Factor::Size(Size::Mailbox).end(&plan, &sizes) {
                    Some(1) => SMALLEST_MAILBOX,
                    _ => DEFAULT_MAILBOX_SIZE,
                },
                "{case}"
            );
            for (i, a) in factors.iter().enumerate() {
                for b in &factors[i + 1..] {
                    if let (Some(x), Some(y)) = (a.end(&plan, &sizes), b.end(&plan, &sizes)) {
                        held.insert((*a, x, *b, y, name(case.handoff), case.term));
                    }
                }
            }
        }
    }
    for (i, a) in factors.iter().enumerate() {
        for b in &factors[i + 1..] {
            if !matches!(a, Factor::Size(_)) && !matches!(b, Factor::Size(_)) {
                continue;
            }
            for x in 0..2 {
                for y in 0..2 {
                    for (handoff, term) in MODES {
                        assert!(
                            held.contains(&(*a, x, *b, y, name(handoff), term)),
                            "{a:?}={x} {b:?}={y} {handoff:?} {term}"
                        );
                    }
                }
            }
        }
    }
}

#[commonware_macros::test_group("slow")]
#[test]
fn the_sizes_pairwise_set_keeps_a_quiet_run_quiet() {
    sized_sweep(&sizes_pairwise_set(), Network::Quiet);
}

#[commonware_macros::test_group("slow")]
#[test]
fn the_sizes_pairwise_set_makes_progress_after_a_heal() {
    sized_sweep(&sizes_pairwise_set(), Network::SplitThenHeal);
}

/// Planted fault under the smallest sizes: every size takes its smallest
/// value, which the production configuration accepts, and the planted leader
/// timeout of [`planted_case`] fails the quiet case. The sizes have no
/// unsafe value, so the planted knob is the unsafe part of the combination.
/// The healthy side is the same case and sizes at the default plan.
#[test]
fn the_smallest_sizes_with_a_planted_leader_timeout_fail_the_quiet_case() {
    let (plan, case) = planted_case();
    let smallest = Sizes::SMALLEST;
    assert_eq!(smallest.mailbox, Some(SMALLEST_MAILBOX));
    case.check_sized(KnobPlan::DEFAULT, smallest)
        .expect("the default plan passes the quiet case under the smallest sizes");
    let failure = case
        .check_sized(plan, smallest)
        .expect_err("the planted timeout must fail");
    assert!(failure.starts_with("quiet run: reporter "), "{failure}");
    assert!(
        reach::count(labels::mode::SIZES_ARMED) > 0,
        "the planted run armed no sizes"
    );
}

/// The override every target of the classification child reads: a name no
/// knob has, so a target that parses the variable fails on it.
const BAD_PIN: &str = "leadr_timeout=250ms";

/// The [`CHILD_ENV`] value that starts only the targets that reject the
/// override.
const REJECTING: &str = "rejecting";

/// The targets whose input carries the knob extension, in its tuple or in the
/// tagged plans stream of the floor and blackout runners: their decoders pin
/// the override on the plan they draw.
const KNOB_TARGETS: [&str; 25] = [
    "exp_simplex_bls12381_vrf_audit",
    "exp_simplex_bls12381_vrf_chaos",
    "exp_simplex_bls12381_vrf_twins_mutator",
    "exp_simplex_cert_mock",
    "exp_simplex_cert_mock_attributable_audit",
    "exp_simplex_cert_mock_attributable_n7_audit",
    "exp_simplex_cert_mock_audit",
    "exp_simplex_cert_mock_blackout",
    "exp_simplex_cert_mock_byzantine_first_leader",
    "exp_simplex_cert_mock_chaos",
    "exp_simplex_cert_mock_chaos_hosts",
    "exp_simplex_cert_mock_clog",
    "exp_simplex_cert_mock_compound",
    "exp_simplex_cert_mock_faulty_net",
    "exp_simplex_cert_mock_floor_audit",
    "exp_simplex_cert_mock_hb",
    "exp_simplex_cert_mock_hb_state_cov",
    "exp_simplex_cert_mock_shuffled_twins_mutator",
    "exp_simplex_cert_mock_slow",
    "exp_simplex_cert_mock_state_cov",
    "exp_simplex_cert_mock_twins_mutator",
    "exp_simplex_cert_mock_twins_mutator_audit",
    "exp_simplex_cert_mock_twins_mutator_hb",
    "exp_simplex_cert_mock_twins_mutator_state_cov",
    "exp_simplex_wots_c_blackout",
];

/// The entry of the classification child, a no-op outside it: the empty
/// input of every target of the crate's seed registry under the override,
/// each printing `target <name> <first line of its panic>`. With
/// [`CHILD_ENV`] set to [`REJECTING`] it starts only the targets outside
/// [`KNOB_TARGETS`].
#[test]
fn a_child_process_starts_every_target_under_the_override() {
    let Some(child) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    panic::set_hook(Box::new(|_| {}));
    for target in &seed_gen::TARGETS {
        if child == REJECTING && KNOB_TARGETS.contains(&target.name) {
            continue;
        }
        let outcome = panic::catch_unwind(|| (target.execute)(&[]));
        let line = match outcome {
            Ok(()) => "ran".to_owned(),
            Err(payload) => panic_text(payload).lines().next().unwrap_or("").to_owned(),
        };
        println!("target {} {line}", target.name);
    }
}

/// The stdout of the classification child started with [`CHILD_ENV`] set
/// to `child` under the override `text`, which must exit successfully.
fn classify(child: &str, text: &str) -> String {
    child_stdout(
        "integration::knobs_validation::a_child_process_starts_every_target_under_the_override",
        child,
        text,
    )
}

/// The stdout of the child process that runs only `test`, started with
/// [`CHILD_ENV`] set to `child` under the override `text`, which must exit
/// successfully.
fn child_stdout(test: &str, child: &str, text: &str) -> String {
    let output = Command::new(std::env::current_exe().expect("the test binary"))
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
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
fn outcome<'a>(stdout: &'a str, name: &str) -> &'a str {
    let prefix = format!("target {name} ");
    stdout
        .lines()
        .find_map(|line| line.split_once(&prefix).map(|(_, outcome)| outcome))
        .unwrap_or_else(|| panic!("{name} printed nothing: {stdout}"))
}

/// Whether `outcome` is the rejection of an override by a target that
/// applies none.
fn rejects(outcome: &str) -> bool {
    outcome.starts_with(&format!("{KNOB_OVERRIDE_ENV} is set, but target `"))
        && outcome.ends_with("` does not apply knob overrides")
}

/// Under an override, every target of the crate fails at its start: a
/// target whose input carries the knob extension on the override's text as
/// it decodes, every other target with the message naming the variable and
/// the target. No target runs. Every other target also rejects the
/// override set to the empty text.
#[test]
fn every_target_applies_or_rejects_the_override() {
    let stdout = classify("all", BAD_PIN);
    for target in &seed_gen::TARGETS {
        let outcome = outcome(&stdout, target.name);
        if KNOB_TARGETS.contains(&target.name) {
            assert!(
                outcome.starts_with(&format!("{KNOB_OVERRIDE_ENV}={BAD_PIN:?}: ")),
                "{}: {outcome}",
                target.name
            );
        } else {
            assert!(rejects(outcome), "{}: {outcome}", target.name);
        }
    }
    let stdout = classify(REJECTING, "");
    for target in &seed_gen::TARGETS {
        if !KNOB_TARGETS.contains(&target.name) {
            let outcome = outcome(&stdout, target.name);
            assert!(rejects(outcome), "{} \"\": {outcome}", target.name);
        }
    }
    for name in KNOB_TARGETS {
        assert!(
            seed_gen::TARGETS.iter().any(|target| target.name == name),
            "{name} is not a target"
        );
    }
}

/// The [`CHILD_ENV`] value of the floor decode child.
const FLOOR_DECODE: &str = "floor-decode";

/// The entry of the floor decode child, a no-op outside it: decodes a late
/// joiner (the empty input: the mode falls back to its first arm) and a
/// cluster bootstrap (first byte 0xff) under the override, each printing
/// `decode <name> <mode> <knob vector>` or `decode <name> <first line of its
/// panic>`. No run starts.
#[test]
fn a_child_process_decodes_floor_inputs_under_the_override() {
    if std::env::var(CHILD_ENV).ok().as_deref() != Some(FLOOR_DECODE) {
        return;
    }
    panic::set_hook(Box::new(|_| {}));
    for (name, raw) in [("late_joiner", &[][..]), ("bootstrap", &[0xff][..])] {
        let outcome =
            panic::catch_unwind(|| FloorFuzzInput::arbitrary(&mut Unstructured::new(raw)));
        let line = match outcome {
            Ok(Ok(input)) => format!("{:?} {}", input.mode, input.base.knobs),
            Ok(Err(error)) => format!("error {error}"),
            Err(payload) => panic_text(payload).lines().next().unwrap_or("").to_owned(),
        };
        println!("decode {name} {line}");
    }
}

/// Under an override that pins an aggressive or an unlisted value, a floor
/// late joiner, which draws its engine knobs in the liveness lane, fails as
/// it decodes, naming the variable, while a cluster bootstrap takes the
/// pinned plan; under a liveness-safe pin both take it. Decoding only: no
/// run starts.
#[test]
fn a_floor_late_joiner_refuses_an_override_that_is_not_liveness_safe() {
    let refusal = format!(
        "{KNOB_OVERRIDE_ENV} pins a value that is not liveness-safe on a floor late joiner"
    );
    for (text, refused) in [
        ("leader_timeout=20ms", true),
        ("leader_timeout=10ms", true),
        ("leader_timeout=2000ms", false),
    ] {
        let stdout = child_stdout(
            "integration::knobs_validation::a_child_process_decodes_floor_inputs_under_the_override",
            FLOOR_DECODE,
            text,
        );
        let decoded = |name: &str| {
            let prefix = format!("decode {name} ");
            stdout
                .lines()
                .find_map(|line| line.split_once(&prefix).map(|(_, outcome)| outcome))
                .unwrap_or_else(|| panic!("{name} printed nothing: {stdout}"))
        };
        let joiner = decoded("late_joiner");
        if refused {
            assert!(joiner.starts_with(&refusal), "{text}: {joiner}");
        } else {
            assert!(
                joiner.starts_with("LateJoiner ")
                    && joiner.contains("knobs=liveness_safe[")
                    && joiner.contains(text),
                "{text}: {joiner}"
            );
        }
        let bootstrap = decoded("bootstrap");
        assert!(
            bootstrap.starts_with("ClusterBootstrap ") && bootstrap.contains(text),
            "{text}: {bootstrap}"
        );
    }
}
