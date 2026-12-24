//! The pairwise matrix of mode interactions: one deterministic run per row of a
//! covering array over six factors, so every pull request runs each pair of
//! factor levels at least once in seconds while fuzzing keeps sampling the full
//! product.
//!
//! The factors are the handoff decision, the term length (1, 2 and 5), the
//! lookahead (zero, inside the term, above the term), the elector (round robin,
//! shuffled round robin, threshold VRF), the committee size (4 and 7) and the
//! fault family (none, a Disrupter, a twin, crash and restart, a cut healed at
//! GST). Seven-node committees run only the Standard families: the Twins and
//! Chaos runners build four nodes. The threshold VRF elector runs single-view
//! terms with no lookahead and never pipelines, whatever its row asks.
//!
//! Each row runs on the fixed input [`input`] builds through the runner its
//! fault family uses, with that runner's safety and progress checks; a row
//! passes when its run does not panic.

use crate::{
    Handoff, N4F0C4, N4F1C3, TwinsRole, chaos, run_audited_standard_once, run_twins,
    simplex::{
        Simplex, SimplexBls12381ThresholdVrf, SimplexCertificateMock,
        SimplexCertificateMockCustomRoundRobin,
    },
};
use commonware_consensus::{
    simplex::ForwardPolicy,
    types::{TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertifyChoice, DEFAULT_MAILBOX_SIZE, FuzzInput, N7F0C7, N7F2C5,
    ReporterWiring, block_relay,
    strategy::StrategyChoice,
    utils::{Partition, SetPartition},
};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Lookahead {
    Zero,
    /// One view short of the term's length (one view for single-view terms).
    Inside,
    /// The widest lookahead an input draws: the term's length plus two.
    Above,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Elector {
    RoundRobin,
    Shuffled,
    Vrf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fault {
    None,
    Disrupter,
    Twin,
    Crash,
    Cut,
}

#[derive(Clone, Copy, Debug)]
struct Row {
    handoff: Handoff<()>,
    term: u32,
    lookahead: Lookahead,
    elector: Elector,
    nodes: u32,
    fault: Fault,
}

const fn row(
    handoff: Handoff<()>,
    term: u32,
    lookahead: Lookahead,
    elector: Elector,
    nodes: u32,
    fault: Fault,
) -> Row {
    Row {
        handoff,
        term,
        lookahead,
        elector,
        nodes,
        fault,
    }
}

const WAIT: Handoff<()> = Handoff::Wait;
const STAGE: Handoff<()> = Handoff::Stage(());
const VOTE: Handoff<()> = Handoff::Vote(());

/// A covering array of strength two over the factors, without the pairs of a
/// seven-node committee with the Twins or Chaos families.
const MATRIX: [Row; 17] = [
    row(
        WAIT,
        5,
        Lookahead::Inside,
        Elector::RoundRobin,
        4,
        Fault::Crash,
    ),
    row(
        STAGE,
        5,
        Lookahead::Above,
        Elector::RoundRobin,
        7,
        Fault::Cut,
    ),
    row(
        STAGE,
        1,
        Lookahead::Above,
        Elector::RoundRobin,
        4,
        Fault::Disrupter,
    ),
    row(
        VOTE,
        2,
        Lookahead::Above,
        Elector::RoundRobin,
        7,
        Fault::None,
    ),
    row(
        WAIT,
        2,
        Lookahead::Zero,
        Elector::RoundRobin,
        4,
        Fault::Twin,
    ),
    row(
        VOTE,
        2,
        Lookahead::Inside,
        Elector::Shuffled,
        4,
        Fault::Crash,
    ),
    row(WAIT, 1, Lookahead::Zero, Elector::Shuffled, 7, Fault::Cut),
    row(
        VOTE,
        2,
        Lookahead::Zero,
        Elector::Shuffled,
        4,
        Fault::Disrupter,
    ),
    row(
        WAIT,
        5,
        Lookahead::Above,
        Elector::Shuffled,
        4,
        Fault::Disrupter,
    ),
    row(STAGE, 5, Lookahead::Zero, Elector::Shuffled, 4, Fault::None),
    row(VOTE, 5, Lookahead::Above, Elector::Shuffled, 4, Fault::Twin),
    row(VOTE, 1, Lookahead::Above, Elector::Vrf, 4, Fault::Crash),
    row(STAGE, 2, Lookahead::Zero, Elector::Vrf, 4, Fault::Crash),
    row(VOTE, 2, Lookahead::Inside, Elector::Vrf, 4, Fault::Cut),
    row(
        STAGE,
        5,
        Lookahead::Inside,
        Elector::Vrf,
        7,
        Fault::Disrupter,
    ),
    row(WAIT, 1, Lookahead::Inside, Elector::Vrf, 4, Fault::None),
    row(STAGE, 1, Lookahead::Inside, Elector::Vrf, 4, Fault::Twin),
];

/// Whether a committee of `nodes` runs the fault family `fault`.
const fn allowed(nodes: u32, fault: Fault) -> bool {
    nodes == 4 || matches!(fault, Fault::None | Fault::Disrupter | Fault::Cut)
}

/// The levels of a row, one per factor, as comparable values.
fn levels(row: &Row) -> [u32; 6] {
    let handoff = match row.handoff {
        Handoff::Wait => 0,
        Handoff::Stage(()) => 1,
        Handoff::Vote(()) => 2,
    };
    [
        handoff,
        row.term,
        row.lookahead as u32,
        row.elector as u32,
        row.nodes,
        row.fault as u32,
    ]
}

/// The fixed input of `row`: its handoff, term length, lookahead and committee,
/// connected for every family but the cut, which splits the committee so that no
/// side holds a quorum until GST.
fn input(row: &Row) -> FuzzInput {
    let lookahead = match row.lookahead {
        Lookahead::Zero => 0,
        Lookahead::Inside => u64::from(row.term.saturating_sub(1).max(1)),
        Lookahead::Above => u64::from(row.term) + 2,
    };
    let configuration = match (row.nodes, row.fault) {
        (4, Fault::Disrupter | Fault::Twin) => N4F1C3,
        (4, _) => N4F0C4,
        (_, Fault::Disrupter) => N7F2C5,
        _ => N7F0C7,
    };
    let partition = match (row.fault, row.nodes) {
        (Fault::Cut, 4) => Partition::Static(SetPartition::n4(5)),
        (Fault::Cut, _) => Partition::Static(SetPartition::from_blocks(&[0, 0, 0, 0, 1, 1, 1])),
        _ => Partition::Connected,
    };
    let required_containers = if row.elector == Elector::Vrf { 3 } else { 4 };
    FuzzInput {
        tape: Vec::new(),
        raw_bytes: 0u64.to_be_bytes().to_vec(),
        required_containers,
        term_length: TermLength::new(
            std::num::NonZeroU32::new(row.term).expect("terms hold a view"),
        ),
        optimistic_views: ViewDelta::new(lookahead),
        slow_certifiers: false,
        handoff: row.handoff,
        degraded_network: false,
        degraded_victim: configuration.n as usize - 1,
        configuration,
        partition,
        strategy: StrategyChoice::AnyScope,
        mailbox_size: DEFAULT_MAILBOX_SIZE,
        forwarding: ForwardPolicy::Disabled,
        certify: CertifyChoice::Always,
        block_filter: BlockFilterChoice::None,
        reporting: ReporterWiring::Solo,
        sizes_enable: true,
        knobs: commonware_consensus_fuzz_core::knobs::KnobPlan::default(),
        congestion: commonware_consensus_fuzz_core::congestion::CongestionPlan::default(),
    }
}

/// Runs `row` on `P` through its fault family's runner.
fn run<P: Simplex>(index: usize, row: &Row) {
    eprintln!("matrix row {index}: {row:?}");
    let input = input(row);
    match row.fault {
        Fault::None | Fault::Disrupter | Fault::Cut => {
            let _ = run_audited_standard_once::<P>(input);
        }
        Fault::Twin => {
            let _ = run_twins::<P>(input, TwinsRole::Campaign, false, false, false, None, None);
        }
        Fault::Crash => chaos::runner::run::<P>(input),
    }
}

/// Runs every row of `elector`.
fn run_elector(elector: Elector) {
    for (index, row) in MATRIX.iter().enumerate() {
        if row.elector != elector {
            continue;
        }
        match elector {
            Elector::RoundRobin => run::<SimplexCertificateMock>(index, row),
            Elector::Shuffled => run::<SimplexCertificateMockCustomRoundRobin>(index, row),
            Elector::Vrf => run::<SimplexBls12381ThresholdVrf>(index, row),
        }
    }
}

/// Every pair of levels of two factors that a run can take appears in some row,
/// and every row is one a run can take.
#[test]
fn the_matrix_covers_every_allowed_pair() {
    let domains: [Vec<u32>; 6] = [
        vec![0, 1, 2],
        vec![1, 2, 5],
        vec![0, 1, 2],
        vec![0, 1, 2],
        vec![4, 7],
        (0..5).collect(),
    ];
    let rows: Vec<[u32; 6]> = MATRIX.iter().map(levels).collect();
    for row in &MATRIX {
        assert!(allowed(row.nodes, row.fault), "{row:?}");
    }
    let fault_of = |level: u32| {
        [
            Fault::None,
            Fault::Disrupter,
            Fault::Twin,
            Fault::Crash,
            Fault::Cut,
        ][level as usize]
    };
    let mut missing = BTreeSet::new();
    for i in 0..6 {
        for j in i + 1..6 {
            for &a in &domains[i] {
                for &b in &domains[j] {
                    if i == 4 && j == 5 && !allowed(a, fault_of(b)) {
                        continue;
                    }
                    if !rows.iter().any(|row| row[i] == a && row[j] == b) {
                        missing.insert((i, a, j, b));
                    }
                }
            }
        }
    }
    assert!(missing.is_empty(), "uncovered pairs: {missing:?}");
}

/// The matrix input answers handoff requests with its row's decision: its tape
/// does not arm per-request answers.
#[test]
fn the_matrix_runs_its_rows_handoff() {
    for row in &MATRIX {
        assert!(block_relay::arm_per_request(input(row).runtime_tape()).is_none());
    }
}

#[test]
fn every_round_robin_row_passes() {
    run_elector(Elector::RoundRobin);
}

#[test]
fn every_shuffled_row_passes() {
    run_elector(Elector::Shuffled);
}

#[test]
fn every_threshold_vrf_row_passes() {
    run_elector(Elector::Vrf);
}

/// Every row holds its runner's checks under the smallest storage and mailbox
/// sizes (`sizes::Sizes::SMALLEST`): a journal section per view, buffers of
/// one and two pages, a one-page cache and mailboxes of one.
#[test]
fn every_row_passes_under_the_smallest_sizes() {
    let _sizes = commonware_consensus_fuzz_core::sizes::force(
        commonware_consensus_fuzz_core::sizes::Sizes::SMALLEST,
    );
    for elector in [Elector::RoundRobin, Elector::Shuffled, Elector::Vrf] {
        run_elector(elector);
    }
}
