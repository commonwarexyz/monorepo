use crate::blackout::{
    ABSENT_DRAW_MAX, ABSENT_PARTICIPANT, Blackout, CERTIFICATION_TIMEOUT, CutValue, FuzzInput,
    LEADER_TIMEOUT, MAX_BLACKOUTS, MAX_CRASH_MASK, MAX_DOWN_MS, MAX_ISOLATE_MS, MAX_JITTER_MS,
    MAX_LATENCY_MS, MAX_RAW_BYTES, MAX_STAGGER_MS, MAX_START_MS, MIN_BLACKOUTS, MIN_LATENCY_MS,
    PARTICIPANTS, Plant, all_nullified, fuzz, live_validators, own_nullify_at, run, run_observed,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::types::View;
use commonware_consensus_fuzz_core::yielding_sync;
use std::{
    collections::{HashMap, HashSet},
    panic::{self, AssertUnwindSafe},
    time::Duration,
};

const FIXED_LATENCY_MS: u64 = 10;
const FIXED_JITTER_MS: u64 = 10;

fn one_blackout(
    start_ms: u64,
    isolate_ms: u64,
    crash_mask: u8,
    down_ms: u64,
    stagger_ms: u64,
    relink_first: bool,
) -> Blackout {
    Blackout {
        start_ms,
        isolate_ms,
        crash_mask,
        down_ms,
        stagger_ms,
        relink_first,
    }
}

fn fixed_input(shape: usize, seed: u64) -> FuzzInput {
    match shape {
        1 => FuzzInput {
            raw_bytes: seed.to_be_bytes().to_vec(),
            absent: true,
            latency_ms: FIXED_LATENCY_MS,
            jitter_ms: FIXED_JITTER_MS,
            blackouts: vec![one_blackout(0, 5_000, 0, 0, 0, true)],
        },
        2 => FuzzInput {
            raw_bytes: seed.to_be_bytes().to_vec(),
            absent: true,
            latency_ms: FIXED_LATENCY_MS,
            jitter_ms: FIXED_JITTER_MS,
            blackouts: vec![one_blackout(2_000, 500, 0, 1_000, 1_000, false)],
        },
        _ => panic!("unknown fixed shape"),
    }
}

fn decode(bytes: &[u8]) -> FuzzInput {
    FuzzInput::arbitrary(&mut Unstructured::new(bytes)).expect("every byte string must decode")
}

fn panic_text(f: impl FnOnce()) -> String {
    let payload = panic::catch_unwind(AssertUnwindSafe(f)).expect_err("plant must panic");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&'static str>()
                .map(|text| (*text).to_owned())
        })
        .unwrap_or_else(|| "<non-string panic>".to_owned())
}

#[test]
fn blackout_public_entry_and_determinism() {
    let f1 = fixed_input(1, 0);
    let first = run(f1.clone());
    let second = run(f1.clone());
    assert_eq!(first, second);
    fuzz(f1);

    let f2 = fixed_input(2, 7);
    assert_eq!(run(f2.clone()), run(f2));
}

/// The committee size, the absent participant and the engine timeouts of the
/// blackout runner.
#[test]
fn blackout_committee_and_link_boundaries() {
    assert_eq!(PARTICIPANTS, 4);
    assert_eq!(ABSENT_PARTICIPANT, 0);
    assert_eq!(LEADER_TIMEOUT, Duration::from_secs(1));
    assert_eq!(CERTIFICATION_TIMEOUT, Duration::from_secs(2));
}

/// `own_nullify_at` finds an own nullify only at its view, and `all_nullified`
/// holds only when every cut value has a current view above zero and an own
/// nullify.
#[test]
fn blackout_cut_rules_and_report_values() {
    let me = 7u8;
    let mut nullifies = HashMap::<View, HashSet<u8>>::new();
    assert!(!own_nullify_at(&nullifies, &me, 0));
    nullifies.entry(View::new(3)).or_default().insert(me);
    assert!(!own_nullify_at(&nullifies, &me, 0));
    assert!(!own_nullify_at(&nullifies, &me, 4));
    assert!(own_nullify_at(&nullifies, &me, 3));

    assert!(!all_nullified(&[CutValue {
        validator: 1,
        current_view: 0,
        own_nullify: true,
    }]));
    assert!(!all_nullified(&[CutValue {
        validator: 1,
        current_view: 4,
        own_nullify: false,
    }]));
    assert!(all_nullified(&[
        CutValue {
            validator: 1,
            current_view: 4,
            own_nullify: true,
        },
        CutValue {
            validator: 2,
            current_view: 5,
            own_nullify: true,
        },
    ]));
}

/// The decoder's bounds, the empty input's decoding, the truncation of an
/// overlong input, and the bounds every decoded input keeps over fixed and
/// pseudo-random byte strings of up to 64 bytes.
#[test]
fn blackout_input_decode_and_baseline_activity() {
    assert_eq!(MAX_RAW_BYTES, 32_768);
    assert_eq!(ABSENT_DRAW_MAX, 7);
    assert_eq!(MIN_LATENCY_MS, 1);
    assert_eq!(MAX_LATENCY_MS, 50);
    assert_eq!(MAX_JITTER_MS, 50);
    assert_eq!(MIN_BLACKOUTS, 1);
    assert_eq!(MAX_BLACKOUTS, 3);
    assert_eq!(MAX_START_MS, 3_000);
    assert_eq!(MAX_ISOLATE_MS, 5_000);
    assert_eq!(MAX_CRASH_MASK, 0b111);
    assert_eq!(MAX_DOWN_MS, 3_000);
    assert_eq!(MAX_STAGGER_MS, 2_000);

    assert_eq!(
        decode(&[]),
        FuzzInput {
            raw_bytes: Vec::new(),
            absent: true,
            latency_ms: 1,
            jitter_ms: 0,
            blackouts: vec![one_blackout(0, 5_000, 0, 0, 0, true)],
        }
    );

    let overlong = vec![0xa5; MAX_RAW_BYTES + 1];
    assert_eq!(decode(&overlong).raw_bytes.len(), MAX_RAW_BYTES);

    let reference: Vec<u8> = (0..64).map(|value| value as u8).collect();
    let mut inputs = vec![Vec::new()];
    inputs.extend((1..=reference.len()).map(|length| reference[..length].to_vec()));
    inputs.extend((1..=64).map(|length| vec![0; length]));
    inputs.extend((1..=64).map(|length| vec![0xff; length]));
    let mut state = 0x7a57_0b1a_c0de_0001u64;
    for case in 0..1_000usize {
        let length = case % 65;
        let mut bytes = Vec::with_capacity(length);
        for _ in 0..length {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            bytes.push((state >> 56) as u8);
        }
        inputs.push(bytes);
    }
    for bytes in inputs {
        let input = decode(&bytes);
        assert!((MIN_LATENCY_MS..=MAX_LATENCY_MS).contains(&input.latency_ms));
        assert!(input.jitter_ms <= MAX_JITTER_MS);
        assert!((MIN_BLACKOUTS..=MAX_BLACKOUTS).contains(&input.blackouts.len()));
        assert!(!live_validators(input.absent).is_empty());
    }
}

/// Every crash mask selects the live validators its bits name, and a mask that
/// selects none crashes the whole live set.
#[test]
fn blackout_crash_masks_follow_the_adversary_model() {
    for absent in [true, false] {
        let live = live_validators(absent);
        for mask in 0..=MAX_CRASH_MASK {
            let blackout = one_blackout(0, 0, mask, 0, 0, true);
            let selected: Vec<_> = (0..3)
                .filter(|bit| mask & (1 << bit) != 0)
                .map(|bit| bit + 1)
                .filter(|validator| live.contains(validator))
                .collect();
            let expected = if selected.is_empty() {
                live.clone()
            } else {
                selected
            };
            assert_eq!(blackout.crash_set(absent), expected);
        }
    }
}

/// A planted control of the liveness check: silencing one validator's
/// finalizations from `T` on fails the run with the check's prefix.
#[test]
fn blackout_liveness_negative_control() {
    let text = panic_text(|| {
        run_observed(
            fixed_input(1, 0),
            Plant::SilenceFinalizations { validator: 2 },
        );
    });
    assert!(text.starts_with("blackout-liveness"), "{text}");
}

/// A planted control of the safety check: a finalize vote for a second payload
/// in one validator's reporter fails the run with the check's prefix.
#[test]
fn blackout_safety_negative_control() {
    let text = panic_text(|| {
        run_observed(
            fixed_input(1, 0),
            Plant::ConflictingFinalization { validator: 1 },
        );
    });
    assert!(
        text.starts_with("chaos: two payloads finalized in view "),
        "{text}"
    );
}

/// A live control of the engine check across a runtime crash: a validator's
/// engine returns on its own just before the whole-set blackout crashes the
/// runtime, and the next runtime's restart hides nothing.
#[test]
fn an_engine_return_before_a_runtime_crash_fails_a_blackout_run() {
    let text = panic_text(|| {
        run_observed(
            fixed_input(1, 0),
            Plant::ReturnBeforeRuntimeCrash { validator: 1 },
        );
    });
    assert!(text.starts_with("ENGINE-RETURNED violated"), "{text}");
}

/// A whole-set blackout that starts during the connected run and isolates nothing first.
fn in_flight_input(seed: u64) -> FuzzInput {
    FuzzInput {
        raw_bytes: seed.to_be_bytes().to_vec(),
        absent: true,
        latency_ms: FIXED_LATENCY_MS,
        jitter_ms: FIXED_JITTER_MS,
        blackouts: vec![one_blackout(2_000, 0, 0, 0, 0, true)],
    }
}

/// A planted control of the durability check after a runtime crash, with syncs
/// suspended as the fuzz entry runs: the input runs without a panic, and with a
/// vote planted in the reporter of a validator the crash stopped, and never
/// journaled, it fails with the check's prefix.
#[test]
fn blackout_runtime_crash_restart_checks_durable_votes() {
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let validator = live_validators(true)[0];
    run_observed(in_flight_input(0), Plant::None);
    let text = panic_text(|| {
        run_observed(in_flight_input(0), Plant::UndurableVote { validator });
    });
    assert!(
        text.starts_with("Invariant violation: validator "),
        "{text}"
    );
}
