//! Replays blackout inputs whose full restart has no downtime.
//!
//! With `down_ms = 0` the durable-vote check reads the voter journal in the same executor pass
//! that aborted the engines. The runtime destroys an aborted sub-task only when the executor polls
//! it again, so the voter of the aborted engine can still own the journal at that moment. The
//! read must wait for the journal instead of failing the run.

use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus_fuzz_simplex::blackout::{FuzzInput, fuzz};

/// Decodes `bytes` as the fuzz target does and runs the target body on the result.
///
/// Every input here must keep the shape that reaches the race: one blackout that crashes every
/// live validator and restarts them with no downtime.
fn replay(bytes: &[u8]) {
    let input =
        FuzzInput::arbitrary_take_rest(Unstructured::new(bytes)).expect("the input must decode");
    assert_eq!(input.blackouts.len(), 1, "one blackout");
    assert_eq!(input.blackouts[0].crash_mask, 0, "every live validator");
    assert_eq!(input.blackouts[0].down_ms, 0, "no downtime");
    fuzz(input);
}

#[test]
fn zero_downtime_restart_with_minimum_latency() {
    replay(&[
        0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x05,
    ]);
}

#[test]
fn zero_downtime_restart_after_a_late_start_with_stagger() {
    replay(&[
        0x00, 0x60, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xff, 0xff, 0x3a,
        0x91,
    ]);
}

#[test]
fn zero_downtime_restart_with_jitter() {
    replay(&[
        0xcd, 0x0b, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa3, 0x59,
        0x59, 0x59,
    ]);
}

#[test]
fn zero_downtime_restart_with_every_validator_present() {
    replay(&[
        0xff, 0xff, 0xff, 0xff, 0xdf, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0x2e,
    ]);
}
