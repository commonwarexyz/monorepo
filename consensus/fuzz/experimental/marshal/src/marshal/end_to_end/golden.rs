//! Ordinary end-to-end runs without a prefix hook, alone and under a clog.

use super::{
    FloorStart, HeightOffset, MarshalDisrupterInput, MarshalMode, MarshalTwinsInput,
    app::{ApplicationChoice, FaultTable},
    block_disrupter,
    coding_stack::FaultScope,
    runner::{force_poison, run_coding_disrupter, run_standard_disrupter},
    twins::{
        run_coding_twins, run_split_header_twins, run_standard_twins,
        stack::{DeferredMarshal, InlineMarshal, MarshalChoice},
    },
};
use arbitrary::{Arbitrary as _, Unstructured};
use commonware_consensus::{
    Handoff,
    simplex::ForwardPolicy,
    types::{TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    SimplexCertificateMock, SimplexCertificateMockByzantineFirstLeader,
    clog::{self, Clog, ClogPlan, Clogged, Dir},
    ingress,
    network::CertificatePoison,
    strategy::StrategyChoice,
    utils::{Partition, SetPartition},
};
use commonware_utils::{FuzzRng, NZU32, NZUsize};
use std::time::Duration;

fn disrupter_input(
    raw_bytes: Vec<u8>,
    required_containers: u64,
    partition: Partition,
    strategy: StrategyChoice,
) -> MarshalDisrupterInput {
    MarshalDisrupterInput {
        raw_bytes,
        required_containers,
        term_length: TermLength::ONE,
        optimistic_views: ViewDelta::zero(),
        handoff: Handoff::Wait,
        height_offset: HeightOffset::Zero,
        application: ApplicationChoice::AlwaysAccept,
        degraded_network: false,
        partition,
        strategy,
        forwarding: ForwardPolicy::Disabled,
    }
}

fn twins_input(raw_bytes: Vec<u8>, rounds: u8) -> MarshalTwinsInput {
    MarshalTwinsInput {
        marshal: MarshalMode::StandardDeferred,
        raw_bytes,
        rounds,
        case_selector: 0,
        sustained: false,
        strategy: StrategyChoice::AnyScope,
        trailing_blocks: 1,
        forwarding: ForwardPolicy::Disabled,
        floor: None,
        term_length: TermLength::ONE,
        optimistic_views: ViewDelta::zero(),
        handoff: Handoff::Wait,
        fault_table: FaultTable::Sampled,
        fault_scope: FaultScope::Term,
    }
}

/// The auditor state of each ordinary run, by name.
fn ordinary_runs() -> Vec<(&'static str, String)> {
    let small = |rounds| StrategyChoice::SmallScope {
        fault_rounds: rounds,
        fault_rounds_bound: rounds,
    };
    let mut runs = Vec::new();

    let (state, _, _) = run_standard_disrupter::<SimplexCertificateMock>(
        disrupter_input(vec![11], 2, Partition::Connected, StrategyChoice::AnyScope),
        None,
        None,
        None,
    );
    runs.push(("standard disrupter connected", state));
    let (state, _, _) = run_standard_disrupter::<SimplexCertificateMock>(
        disrupter_input(
            vec![12, 34],
            3,
            Partition::Static(SetPartition::n4(5)),
            small(1),
        ),
        None,
        None,
        None,
    );
    runs.push(("standard disrupter static", state));
    let mut poisoned = disrupter_input(vec![13], 4, Partition::Connected, StrategyChoice::AnyScope);
    force_poison(&mut poisoned);
    let (state, _, _) = run_standard_disrupter::<SimplexCertificateMock>(
        poisoned,
        Some(CertificatePoison::new()),
        None,
        None,
    );
    runs.push(("standard certificate poison", state));
    let mut dissemination =
        disrupter_input(vec![14], 2, Partition::Connected, StrategyChoice::AnyScope);
    dissemination.term_length = TermLength::new(NZU32!(2));
    let fault = block_disrupter::MarshalBroadcastFault::sample(&mut FuzzRng::new(
        dissemination.raw_bytes.clone(),
    ));
    let (state, _, _) = run_standard_disrupter::<SimplexCertificateMockByzantineFirstLeader>(
        dissemination,
        None,
        Some(fault),
        None,
    );
    runs.push(("standard block dissemination", state));
    let (state, _) = run_coding_disrupter::<SimplexCertificateMock>(
        disrupter_input(vec![15], 2, Partition::Connected, small(1)),
        false,
        None,
    );
    runs.push(("coding disrupter", state));
    let mut poisoned = disrupter_input(vec![16], 4, Partition::Connected, StrategyChoice::AnyScope);
    force_poison(&mut poisoned);
    let (state, _) = run_coding_disrupter::<SimplexCertificateMock>(poisoned, true, None);
    runs.push(("coding block poison", state));
    let mut poisoned = disrupter_input(vec![16], 4, Partition::Connected, StrategyChoice::AnyScope);
    poisoned.height_offset = HeightOffset::Two;
    force_poison(&mut poisoned);
    let (state, _) = run_coding_disrupter::<SimplexCertificateMock>(poisoned, true, None);
    runs.push(("coding block poison, nonzero height", state));

    let (floor, state, _) = run_standard_twins(twins_input(vec![0, 0b11_0000], 2), None);
    assert_eq!(floor, None);
    runs.push(("standard twins", state));
    // The faulty application (selector bit 0) over the deferred wrapper.
    let (floor, state, _) = run_standard_twins(twins_input(vec![0, 0b11_0001], 2), None);
    assert_eq!(floor, None);
    runs.push(("standard twins faulty", state));
    // A floor node anchored at height 3 (the input of the floor-join test).
    let mut floored = twins_input(vec![0, 0b11_0000], 1);
    floored.strategy = small(1);
    floored.trailing_blocks = 2;
    floored.floor = Some(FloorStart { slot: 1, height: 3 });
    let (floor, state, _) = run_standard_twins(floored, None);
    assert!(floor.is_some(), "no node joined from the floor");
    runs.push(("standard twins floor", state));
    let (_, state, _) = run_split_header_twins::<DeferredMarshal>(
        twins_input(vec![0; 4], 4),
        MarshalChoice::Deferred,
        None,
    );
    runs.push(("split header deferred", state));
    let (_, state, _) = run_split_header_twins::<InlineMarshal>(
        MarshalTwinsInput {
            marshal: MarshalMode::StandardInline,
            ..twins_input(vec![0; 4], 4)
        },
        MarshalChoice::Inline,
        None,
    );
    runs.push(("split header inline", state));
    let mut coding = twins_input(vec![0], 1);
    coding.marshal = MarshalMode::Coding;
    coding.strategy = small(1);
    let (state, _) = run_coding_twins::<SimplexCertificateMock>(coding, None);
    runs.push(("coding twins", state));
    // The faulty application (selector bit 0).
    let mut coding_faulty = twins_input(vec![1], 1);
    coding_faulty.marshal = MarshalMode::Coding;
    coding_faulty.strategy = small(1);
    let (state, _) = run_coding_twins::<SimplexCertificateMock>(coding_faulty, None);
    runs.push(("coding twins faulty", state));
    runs
}

/// Each ordinary run passes and ends in the same auditor state when it runs
/// again. A poison run never forges heights, so a nonzero height offset leaves
/// its state as it is.
#[test]
fn ordinary_marshal_runs_are_reproducible() {
    let runs = ordinary_runs();
    assert_eq!(runs, ordinary_runs());
    let state = |name: &str| {
        let (_, state) = runs.iter().find(|(run, _)| *run == name).expect("a run");
        state.clone()
    };
    assert_eq!(
        state("coding block poison, nonzero height"),
        state("coding block poison")
    );
}

/// The connected disrupter run of [`ordinary_marshal_runs_are_reproducible`] with one
/// honest node clogged in both directions from the start for 5 s: the run passes
/// with the hold and its release applied, RD-2 included, and differs from the
/// unclogged run. The
/// clog starts at once because this run ends its fault phase within a second.
#[test]
fn clogged_marshal_disrupter_run_passes() {
    let input = disrupter_input(vec![11], 2, Partition::Connected, StrategyChoice::AnyScope);
    let (unclogged, _, _) =
        run_standard_disrupter::<SimplexCertificateMock>(input.clone(), None, None, None);
    let clogged = Clogged {
        inner: input,
        plan: ClogPlan::new(vec![Clog {
            node: 3,
            dir: Dir::Both,
            start: Duration::ZERO,
            length: Duration::from_secs(5),
        }]),
    };
    // RD-2 is checked, as the clog target checks it.
    let state = ingress::checked(|| {
        clogged.run(|input| {
            let (state, _, _) =
                run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None);
            assert!(clog::clogged_run());
            state
        })
    });
    assert_ne!(state, unclogged);
    let log = clog::log();
    let calls: Vec<_> = log
        .iter()
        .map(|(_, node, send, receive)| (*node, *send, *receive))
        .collect();
    assert_eq!(calls, vec![(3, true, true), (3, false, false)]);
    assert!(clog::held_messages() > 0);
}

/// The same run with the disrupter's node clogged in both directions from the
/// start to the end of the clog window: the honest nodes complete phase 1
/// without it, and the release there ends the hold before the clog's end. (A
/// clog on an honest node holds phase 1 until the clog ends.)
#[test]
fn early_phase_one_release_lifts_the_clog() {
    const END: Duration = Duration::from_secs(30);
    let clogged = Clogged {
        inner: disrupter_input(vec![11], 2, Partition::Connected, StrategyChoice::AnyScope),
        plan: ClogPlan::new(vec![Clog {
            node: 0,
            dir: Dir::Both,
            start: Duration::ZERO,
            length: END,
        }]),
    };
    clogged.run(|input| {
        run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None);
        assert!(clog::clogged_run());
    });
    let log = clog::log();
    let calls: Vec<_> = log
        .iter()
        .map(|(_, node, send, receive)| (*node, *send, *receive))
        .collect();
    assert_eq!(calls, vec![(0, true, true), (0, false, false)]);
    assert!(clog::held_messages() > 0);
    assert!(log[1].0 < END, "lifted at the clog's end: {log:?}");
}

/// The `(node, send, receive)` calls of [`clog::log`].
fn hold_calls() -> Vec<(usize, bool, bool)> {
    clog::log()
        .iter()
        .map(|(_, node, send, receive)| (*node, *send, *receive))
        .collect()
}

/// The one-byte coding disrupter input `0x2e` with a receive clog on node 2
/// from 6.3 s to 15 s, while the disrupter bursts shards at it. The release
/// frees thousands of held shards, more than the shard channel's capacity, at
/// once. The run passes: no decoded shard is dropped at the shard engine's
/// mailbox, which holds that capacity.
#[test]
fn clogged_coding_disrupter_shard_burst_drops_nothing() {
    let clogged = Clogged {
        inner: MarshalDisrupterInput::arbitrary_take_rest(Unstructured::new(&[0x2e])).unwrap(),
        plan: ClogPlan::new(vec![Clog {
            node: 2,
            dir: Dir::Receive,
            start: Duration::from_millis(6_300),
            length: Duration::from_millis(8_700),
        }]),
    };
    clogged.run(|input| {
        run_coding_disrupter::<SimplexCertificateMock>(input, false, None);
        assert!(clog::clogged_run());
    });
    assert_eq!(hold_calls(), vec![(2, false, true), (2, false, false)]);
    assert!(clog::held_messages() > 4_096, "{}", clog::held_messages());
}

/// The coding disrupter run of [`ordinary_marshal_runs_are_reproducible`] with one
/// honest node clogged in both directions from the start for 5 s: the run passes
/// with the hold and its release applied, and differs from the unclogged run.
#[test]
fn clogged_coding_disrupter_run_passes() {
    let input = disrupter_input(
        vec![15],
        2,
        Partition::Connected,
        StrategyChoice::SmallScope {
            fault_rounds: 1,
            fault_rounds_bound: 1,
        },
    );
    let (unclogged, _) = run_coding_disrupter::<SimplexCertificateMock>(input.clone(), false, None);
    let clogged = Clogged {
        inner: input,
        plan: ClogPlan::new(vec![Clog {
            node: 3,
            dir: Dir::Both,
            start: Duration::ZERO,
            length: Duration::from_secs(5),
        }]),
    };
    let state = clogged.run(|input| {
        let (state, _) = run_coding_disrupter::<SimplexCertificateMock>(input, false, None);
        assert!(clog::clogged_run());
        state
    });
    assert_ne!(state, unclogged);
    assert_eq!(hold_calls(), vec![(3, true, true), (3, false, false)]);
    assert!(clog::held_messages() > 0);
}

/// The same coding run with the disrupter's node clogged in both directions
/// to the end of the clog window: the honest nodes complete phase 1 without
/// it, and the release there ends the hold before the clog's end.
#[test]
fn coding_early_phase_one_release_lifts_the_clog() {
    const END: Duration = Duration::from_secs(30);
    let clogged = Clogged {
        inner: disrupter_input(
            vec![15],
            2,
            Partition::Connected,
            StrategyChoice::SmallScope {
                fault_rounds: 1,
                fault_rounds_bound: 1,
            },
        ),
        plan: ClogPlan::new(vec![Clog {
            node: 0,
            dir: Dir::Both,
            start: Duration::ZERO,
            length: END,
        }]),
    };
    clogged.run(|input| {
        run_coding_disrupter::<SimplexCertificateMock>(input, false, None);
        assert!(clog::clogged_run());
    });
    let log = clog::log();
    assert_eq!(hold_calls(), vec![(0, true, true), (0, false, false)]);
    assert!(clog::held_messages() > 0);
    assert!(log[1].0 < END, "lifted at the clog's end: {log:?}");
}

/// The standard Twins run of [`ordinary_marshal_runs_are_reproducible`] with one
/// node clogged in both directions from the start for 5 s: the run passes with
/// the hold, its release and the wait for the last clog before the liveness
/// check, RD-2 included, and differs from the unclogged run.
#[test]
fn clogged_standard_twins_run_passes() {
    let input = twins_input(vec![0, 0b11_0000], 2);
    let (_, unclogged, _) = run_standard_twins(input.clone(), None);
    let clogged = Clogged {
        inner: input,
        plan: ClogPlan::new(vec![Clog {
            node: 1,
            dir: Dir::Both,
            start: Duration::ZERO,
            length: Duration::from_secs(5),
        }]),
    };
    // RD-2 is checked, as the clog target checks it.
    let state = ingress::checked(|| {
        clogged.run(|input| {
            let (floor, state, _) = run_standard_twins(input, None);
            assert_eq!(floor, None);
            assert!(clog::clogged_run());
            state
        })
    });
    assert_ne!(state, unclogged);
    assert_eq!(hold_calls(), vec![(1, true, true), (1, false, false)]);
    assert!(clog::held_messages() > 0);
}

/// The floor run of [`ordinary_marshal_runs_are_reproducible`] with one node
/// clogged in both directions from the start for 5 s: the floor node still
/// joins and the run passes, RD-2 included.
#[test]
fn clogged_standard_twins_floor_run_passes() {
    let mut floored = twins_input(vec![0, 0b11_0000], 1);
    floored.strategy = StrategyChoice::SmallScope {
        fault_rounds: 1,
        fault_rounds_bound: 1,
    };
    floored.trailing_blocks = 2;
    floored.floor = Some(FloorStart { slot: 1, height: 3 });
    // RD-2 is checked in both runs: the floor node's snapshot before its
    // replacement is an auditor event, so both runs carry it.
    let (_, unclogged, _) = ingress::checked(|| run_standard_twins(floored.clone(), None));
    let clogged = Clogged {
        inner: floored,
        plan: ClogPlan::new(vec![Clog {
            node: 2,
            dir: Dir::Both,
            start: Duration::ZERO,
            length: Duration::from_secs(5),
        }]),
    };
    let state = ingress::checked(|| {
        clogged.run(|input| {
            let (floor, state, _) = run_standard_twins(input, None);
            assert!(floor.is_some(), "no node joined from the floor");
            assert!(clog::clogged_run());
            state
        })
    });
    assert_ne!(state, unclogged);
    assert_eq!(hold_calls(), vec![(2, true, true), (2, false, false)]);
    assert!(clog::held_messages() > 0);
}

/// The input of [`clogged_standard_twins_run_passes`] with a 6-round prefix
/// and node 1 clogged on receive only for 20 s, run with RD-2 checked and every
/// clogged receiver reporting a capacity of 2, released paced (`unpaced` false)
/// or all in one poll (`unpaced` true). The others keep finalizing the prefix,
/// so the release frees more blocks than the mailbox holds.
fn planted_twins_run(unpaced: bool) {
    let clogged = Clogged {
        inner: twins_input(vec![0, 0b11_0000], 6),
        plan: ClogPlan::new(vec![Clog {
            node: 1,
            dir: Dir::Receive,
            start: Duration::ZERO,
            length: Duration::from_secs(20),
        }]),
    };
    let run = || {
        ingress::checked(|| {
            clogged.run(|input| {
                run_standard_twins(input, None);
            })
        })
    };
    clog::capacity(NZUsize!(2), || {
        if unpaced { clog::unpaced(run) } else { run() }
    });
}

/// The paced side of the RD-2 control on the standard Twins runner: with the
/// small mailbox the run passes.
#[test]
fn a_paced_release_keeps_rd2_at_a_small_capacity_on_twins() {
    planted_twins_run(false);
}

/// Planted-fault control of RD-2 on the standard Twins runner: the same run with
/// a release that frees everything held in one poll fails RD-2.
#[test]
#[should_panic(expected = "RD-2 violated")]
fn an_unpaced_release_fails_rd2_on_twins() {
    planted_twins_run(true);
}
