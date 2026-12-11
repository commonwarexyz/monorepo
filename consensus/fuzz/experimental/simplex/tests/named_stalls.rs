//! Planted stalls of the evidence and blame harnesses: with every link into an
//! honest node down, no honest node finalizes, and the run must fail at the end of
//! its window with the harness's named panic, not with the runtime's timeout.

use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus_fuzz_core::fuzz_runtime_timeout;
#[cfg(feature = "blame")]
use commonware_consensus_fuzz_simplex::blame;
use commonware_consensus_fuzz_simplex::evidence;
use std::panic::{self, AssertUnwindSafe};

fn panic_text(f: impl FnOnce()) -> String {
    let payload = panic::catch_unwind(AssertUnwindSafe(f)).expect_err("the control must panic");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&'static str>()
                .map(|s| (*s).to_owned())
        })
        .unwrap_or_else(|| "<non-string panic>".to_owned())
}

/// Checks the failure of a run whose three honest nodes (1 to 3) must each
/// finalize `required` containers and finalized none: the window is the old
/// runtime timeout, and every node is named with its count and voter gauges.
fn assert_named_stall(message: &str, failure: &str, required: u64) {
    assert!(
        message.starts_with(&format!(
            "{failure} within {:?}: phase=connected;",
            fuzz_runtime_timeout(required, 0)
        )),
        "{message}"
    );
    for node in 1..=3 {
        assert!(
            message.contains(&format!(
                " node{node}={{baseline=0 target={required} current=0}}"
            )),
            "{message}"
        );
        assert!(
            message.contains(&format!("node{node}={{current_view=")),
            "{message}"
        );
    }
    assert!(!message.contains(" node0={baseline="), "{message}");
    assert!(
        message.contains(" voter={node1={current_view="),
        "{message}"
    );
    assert!(message.contains(" tracked_views="), "{message}");
    assert!(!message.contains("=?"), "{message}");
    assert!(message.ends_with(" held=0"), "{message}");
}

#[test]
fn an_isolated_evidence_run_names_its_stall() {
    let input = evidence::FuzzInput::arbitrary(&mut Unstructured::new(&[]))
        .expect("the empty input decodes");
    let message = panic_text(|| {
        evidence::run_planted(&input, Some(evidence::Plant::Isolate));
    });
    assert_named_stall(&message, evidence::NO_PROGRESS, input.required_containers);
}

#[cfg(feature = "blame")]
#[test]
fn an_isolated_blame_run_names_its_stall() {
    let scenario = blame::fixed_scenarios()
        .into_iter()
        .next()
        .expect("there are fixed scenarios");
    let message = panic_text(|| {
        blame::run_planted(&scenario, Some(blame::Plant::Isolate));
    });
    assert_named_stall(&message, blame::NO_PROGRESS, blame::CONTAINERS);
}
