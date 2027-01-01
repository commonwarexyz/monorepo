//! Planted stalls of the evidence and blame harnesses: with every link into an
//! honest node down, no honest node finalizes, and the run must fail with the
//! harness's named panic, not with the runtime's timeout.

#[cfg(feature = "blame")]
use crate::blame;
use crate::evidence;
use arbitrary::{Arbitrary, Unstructured};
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

#[test]
fn an_isolated_evidence_run_names_its_stall() {
    let input = evidence::FuzzInput::arbitrary(&mut Unstructured::new(&[]))
        .expect("the empty input decodes");
    let message = panic_text(|| {
        evidence::run_planted(&input, Some(evidence::Plant::Isolate));
    });
    assert!(message.starts_with(evidence::NO_PROGRESS), "{message}");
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
    assert!(message.starts_with(blame::NO_PROGRESS), "{message}");
}
