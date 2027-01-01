//! One clogged run per fault family: the empty input of the family's target,
//! with one node clogged in both directions, runs without a panic. A family
//! that releases clogs at its heal point gets a clog that outlasts the heal; a
//! family that settles before its liveness wait gets a short clog.

#![cfg(feature = "mocks")]

use crate::{
    Chaos, ChaosTwins, CodeCoverage, FuzzInput, MalloryContainer, SimplexCertificateMock, blackout,
    evidence, flood, fuzz, fuzz_audit_notarize_omission, ghost,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus_fuzz_core::clog::{Clog, ClogPlan, Clogged, Dir};
use std::time::Duration;

/// The clogged node: not `BYZANTINE_IDX` (0), the fixed Byzantine slot of
/// several families below.
const NODE: u8 = 2;

/// Runs `entry` on the empty input of `I` with a clog of `length` from `start`,
/// as [`clogged_input`] does.
fn clogged<I: for<'a> Arbitrary<'a>>(start: Duration, length: Duration, entry: impl FnOnce(I)) {
    let inner = I::arbitrary_take_rest(Unstructured::new(&[])).expect("the empty input decodes");
    clogged_input(inner, start, length, entry);
}

/// Runs `entry` on `inner` with [`NODE`] clogged in both directions for
/// `length` from `start`.
fn clogged_input<I>(inner: I, start: Duration, length: Duration, entry: impl FnOnce(I)) {
    let plan = ClogPlan::new(vec![Clog {
        node: NODE,
        dir: Dir::Both,
        start,
        length,
    }]);
    Clogged { inner, plan }.run(entry);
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
    clogged_input(inner, LONG.0, LONG.1, blackout::fuzz);
}

#[test]
fn clogged_chaos_run_passes() {
    clogged(
        LONG.0,
        LONG.1,
        fuzz::<SimplexCertificateMock, Chaos, CodeCoverage>,
    );
}

#[test]
fn clogged_chaos_twins_run_passes() {
    clogged::<FuzzInput>(
        LONG.0,
        LONG.1,
        fuzz::<SimplexCertificateMock, ChaosTwins, CodeCoverage>,
    );
}

#[test]
fn clogged_flood_run_passes() {
    clogged(SHORT.0, SHORT.1, flood::fuzz);
}

#[test]
fn clogged_evidence_run_passes() {
    clogged(SHORT.0, SHORT.1, evidence::fuzz);
}

#[test]
fn clogged_ghost_run_passes() {
    clogged(SHORT.0, SHORT.1, ghost::fuzz::<SimplexCertificateMock>);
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
    Clogged { inner, plan }.run(fuzz_audit_notarize_omission::<SimplexCertificateMock>);
}
