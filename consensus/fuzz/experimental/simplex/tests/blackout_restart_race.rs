//! Runs blackout inputs whose restarts have no downtime.
//!
//! With `down_ms = 0` the durable-vote check reads the voter journal in the same executor pass
//! that aborted the engines. The runtime destroys an aborted sub-task only when the executor polls
//! it again, so the voter of the aborted engine can still own the journal at that moment. The
//! read must wait for the journal instead of failing the run.
//!
//! Only a blackout that stays inside its runtime aborts engines: one that crashes every live
//! validator crashes the runtime instead, which drops every task and closes every blob before
//! the restarts. The partial-set inputs reach the race; the replays below it keep inputs that
//! reached it before whole-set blackouts crashed the runtime, and now restart with no downtime
//! after a runtime crash.

use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus_fuzz_simplex::blackout::{Blackout, FuzzInput, fuzz};

/// Runs the target body, for each of a few seeds, on one blackout that isolates the live
/// validators long enough for their timeouts to sync, then crashes those of `crash_mask`, part
/// of the live set, and restarts them with no downtime.
fn partial(absent: bool, latency_ms: u64, jitter_ms: u64, crash_mask: u8) {
    for seed in 0..8u64 {
        let input = FuzzInput {
            raw_bytes: seed.to_be_bytes().to_vec(),
            absent,
            latency_ms,
            jitter_ms,
            blackouts: vec![Blackout {
                start_ms: 0,
                isolate_ms: 5_000,
                crash_mask,
                down_ms: 0,
                stagger_ms: 0,
                relink_first: false,
            }],
        };
        let live = commonware_consensus_fuzz_simplex::blackout::live_validators(absent);
        assert_ne!(
            input.blackouts[0].crash_set(absent),
            live,
            "part of the live set"
        );
        fuzz(input);
    }
}

#[test]
fn zero_downtime_partial_restart_with_minimum_latency() {
    partial(true, 1, 0, 0b011);
}

#[test]
fn zero_downtime_partial_restart_of_one_validator_with_jitter() {
    partial(true, 12, 20, 0b001);
}

#[test]
fn zero_downtime_partial_restart_with_every_validator_present() {
    partial(false, 6, 0, 0b111);
}

/// Decodes `bytes` as the fuzz target does and runs the target body on the result.
///
/// Every input here keeps one blackout that crashes every live validator and restarts them
/// with no downtime.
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
