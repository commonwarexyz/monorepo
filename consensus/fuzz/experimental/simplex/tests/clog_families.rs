//! One clogged run per fault family: the empty input of the family's target,
//! with one node clogged in both directions. Each run passes, holds messages
//! and releases them. A family that releases clogs at its heal point gets a clog that
//! outlasts the heal, and the lift must come before the clog's own end; a family
//! that settles before its liveness wait gets a short clog, and the lift comes
//! at the clog's end.

#![cfg(feature = "mocks")]

use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus_fuzz_core::clog::{self, Clog, ClogPlan, Clogged, Dir};
use commonware_consensus_fuzz_simplex::{
    Chaos, ChaosTwins, CodeCoverage, FuzzInput, MalloryContainer, SimplexCertificateMock, blackout,
    evidence, flood, fuzz, fuzz_audit_notarize_omission, ghost,
};
use std::time::Duration;

/// The clogged node: not `BYZANTINE_IDX` (0), the fixed Byzantine slot of
/// several families below.
const NODE: u8 = 2;

/// How the family ends the clog.
enum Lift {
    /// A release call at the heal point, before the clog's end.
    Release,
    /// The clog's own end, which the liveness wait settles for.
    Natural,
}

/// Runs `entry` on the empty input of `I` with a clog of `length` from `start`,
/// and checks it as [`clogged_input`] does.
fn clogged<I: for<'a> Arbitrary<'a>>(
    start: Duration,
    length: Duration,
    lift: Lift,
    entry: impl FnOnce(I),
) {
    let inner = I::arbitrary_take_rest(Unstructured::new(&[])).expect("the empty input decodes");
    clogged_input(inner, start, length, lift, entry);
}

/// Runs `entry` on `inner` with a clog of `length` from `start`, and checks that
/// the run attached it, that the node was held and then released, that a
/// wrapped receiver held a message, and that the lift came as `lift` says.
fn clogged_input<I>(
    inner: I,
    start: Duration,
    length: Duration,
    lift: Lift,
    entry: impl FnOnce(I),
) {
    let plan = ClogPlan::new(vec![Clog {
        node: NODE,
        dir: Dir::Both,
        start,
        length,
    }]);
    Clogged { inner, plan }.run(|input| {
        entry(input);
        assert!(clog::clogged_run());
    });
    let log = clog::log();
    let calls: Vec<_> = log
        .iter()
        .map(|(_, node, send, receive)| (*node, *send, *receive))
        .collect();
    assert_eq!(
        calls,
        vec![
            (usize::from(NODE), true, true),
            (usize::from(NODE), false, false)
        ]
    );
    assert!(clog::held_messages() > 0, "nothing held: {log:?}");
    let (held, lifted) = (log[0].0, log[1].0);
    let end = start + length;
    assert!(held >= start, "{log:?}");
    match lift {
        Lift::Release => assert!(lifted < end, "lifted at the clog's end: {log:?}"),
        Lift::Natural => assert!(lifted >= end, "lifted before the clog's end: {log:?}"),
    }
}

/// A clog from 1 s to the end of the clog window, for release families.
const LONG: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(29));

/// A clog from 1 s for 5 s, for settle families.
const SHORT: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(5));

#[test]
fn clogged_mallory_run_passes() {
    // The empty input's episode ends within a second, so the clog starts at once.
    clogged(
        Duration::ZERO,
        Duration::from_secs(30),
        Lift::Release,
        fuzz::<SimplexCertificateMock, MalloryContainer, CodeCoverage>,
    );
}

#[test]
fn clogged_blackout_run_passes() {
    // The empty input's blackout cuts every link at once, and the release
    // follows the relink, so no message would reach a receiver while the clog
    // holds. Here the blackout starts after 3 s of traffic.
    let mut inner = blackout::FuzzInput::arbitrary_take_rest(Unstructured::new(&[]))
        .expect("the empty input decodes");
    inner.blackouts[0].start_ms = blackout::MAX_START_MS;
    clogged_input(inner, LONG.0, LONG.1, Lift::Release, blackout::fuzz);
}

#[test]
fn clogged_chaos_run_passes() {
    clogged(
        LONG.0,
        LONG.1,
        Lift::Release,
        fuzz::<SimplexCertificateMock, Chaos, CodeCoverage>,
    );
}

#[test]
fn clogged_chaos_twins_run_passes() {
    clogged::<FuzzInput>(
        LONG.0,
        LONG.1,
        Lift::Release,
        fuzz::<SimplexCertificateMock, ChaosTwins, CodeCoverage>,
    );
}

#[test]
fn clogged_flood_run_passes() {
    clogged(SHORT.0, SHORT.1, Lift::Natural, flood::fuzz);
}

#[test]
fn clogged_evidence_run_passes() {
    clogged(SHORT.0, SHORT.1, Lift::Natural, evidence::fuzz);
}

#[test]
fn clogged_ghost_run_passes() {
    clogged(
        SHORT.0,
        SHORT.1,
        Lift::Natural,
        ghost::fuzz::<SimplexCertificateMock>,
    );
}

/// The omission target's victim (node 0 for the empty input) with its receives
/// clogged from 0.1 s to 9.2 s: the run passes although the omission model may
/// see neither a notarize vote nor a finalization certificate to omit.
#[test]
fn clogged_notarize_omission_victim_run_passes() {
    let inner = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).expect("decodes");
    let plan = ClogPlan::new(vec![Clog {
        node: 0,
        dir: Dir::Receive,
        start: Duration::from_millis(100),
        length: Duration::from_millis(9_100),
    }]);
    Clogged { inner, plan }.run(|input| {
        fuzz_audit_notarize_omission::<SimplexCertificateMock>(input);
        assert!(clog::clogged_run());
    });
}
