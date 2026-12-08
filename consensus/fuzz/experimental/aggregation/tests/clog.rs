//! A clogged aggregation run: the empty input, a connected live configuration
//! that must reach its target height, with one node clogged in both directions
//! from 1 s for 5 s. The run passes its liveness assertion, holds messages
//! and releases them.

#![cfg(feature = "mocks")]

use arbitrary::{Arbitrary as _, Unstructured};
use commonware_consensus_fuzz_aggregation::aggregation::{FuzzInput, fuzz};
use commonware_consensus_fuzz_core::clog::{self, Clog, ClogPlan, Clogged, Dir};
use std::time::Duration;

#[test]
fn clogged_live_run_passes() {
    let inner = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).expect("decodes");
    assert!(inner.partition.is_connected());
    assert_eq!(inner.success_rate_percent, 100);
    let plan = ClogPlan::new(vec![Clog {
        node: 2,
        dir: Dir::Both,
        start: Duration::from_secs(1),
        length: Duration::from_secs(5),
    }]);
    Clogged { inner, plan }.run(|input| {
        fuzz(input);
        assert!(clog::clogged_run());
    });
    let log = clog::log();
    let calls: Vec<_> = log
        .iter()
        .map(|(_, node, send, receive)| (*node, *send, *receive))
        .collect();
    assert_eq!(calls, vec![(2, true, true), (2, false, false)]);
    assert!(clog::held_messages() > 0);
    // The liveness wait settles for the clog's own end.
    assert!(log[1].0 >= Duration::from_secs(6), "{log:?}");
}
