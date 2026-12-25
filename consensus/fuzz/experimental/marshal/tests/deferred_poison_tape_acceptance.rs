use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{simplex::ForwardPolicy, types::View};
use commonware_consensus_fuzz_core::{
    PublicKeyOf, SimplexCertificateMock,
    network::{ActivityKind, CertificatePoison, LedgerRecord},
};
use commonware_consensus_fuzz_marshal::marshal::{
    MarshalDisrupterInput,
    poison_tape::{FuzzInput, RETRY_BOUND, RetryCheck, standard},
};
use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, deterministic};
use std::{any::Any, panic::AssertUnwindSafe, time::Duration};

const BASE_BYTES: [u8; 22] = [
    0x04, 0x07, 0x86, 0x00, 0x00, 0x00, 0x3c, 0x07, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x47, 0x21,
    0xfd, 0x07, 0xab, 0xe4, 0xe0, 0xb6,
];
const MAX_RAW_BYTES: usize = 32_768;

fn decode<T: for<'a> Arbitrary<'a>>(bytes: &[u8]) -> T {
    T::arbitrary(&mut Unstructured::new(bytes)).expect("the acceptance input must decode")
}

fn fixed_input(tape: &[u8]) -> FuzzInput {
    let base = decode::<MarshalDisrupterInput>(&BASE_BYTES);
    assert_eq!(base.required_containers, 7);
    assert!(matches!(base.forwarding, ForwardPolicy::Disabled));
    FuzzInput {
        raw_bytes: tape.to_vec(),
        base,
    }
}

fn assert_same_base(actual: &MarshalDisrupterInput, expected: &MarshalDisrupterInput) {
    assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
}

fn assert_decode(bytes: &[u8]) {
    let actual = decode::<FuzzInput>(bytes);
    let expected = decode::<MarshalDisrupterInput>(bytes);
    assert_eq!(actual.raw_bytes, bytes[..bytes.len().min(MAX_RAW_BYTES)]);
    assert_same_base(&actual.base, &expected);
}

fn panic_text(payload: Box<dyn Any + Send>) -> String {
    if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else {
        "non-string panic".to_string()
    }
}

#[test]
fn deferred_poison_tape_decoding_preserves_the_full_input_and_base() {
    assert_decode(&[]);
    assert_decode(&[0; 64]);
    assert_decode(&[0xff; 64]);

    for byte in 0..=u8::MAX {
        assert_decode(&[byte]);
    }
    for length in [15, 16, 17, 32_768, 32_769] {
        let bytes = (0..length)
            .map(|index| (index as u8).wrapping_mul(73).wrapping_add(19))
            .collect::<Vec<_>>();
        assert_decode(&bytes);
    }
    for case in 0..1_000usize {
        let length = case.wrapping_mul(73) % 257;
        let bytes = (0..length)
            .map(|index| {
                (case as u8)
                    .wrapping_mul(29)
                    .wrapping_add((index as u8).wrapping_mul(101))
            })
            .collect::<Vec<_>>();
        assert_decode(&bytes);
    }
}

#[test]
fn deferred_poison_tape_empty_input_runs_a_complete_scenario() {
    let input = decode::<FuzzInput>(&[]);
    let old = decode::<MarshalDisrupterInput>(&[]);
    assert!(input.raw_bytes.is_empty());
    assert_same_base(&input.base, &old);
    assert_eq!(input.base.required_containers, 1);
    assert!(matches!(input.base.forwarding, ForwardPolicy::Disabled));
    standard::fuzz(input.clone());
    let report = standard::run(input);
    let expected = match report.poisoned {
        None => RetryCheck::NotFired,
        Some((_, at)) if report.end < at + RETRY_BOUND => RetryCheck::NotMeasured,
        Some(_) => RetryCheck::Held,
    };
    assert_eq!(report.retry_check, expected);
}

#[test]
fn deferred_poison_tape_replays_deterministically() {
    let input = fixed_input(&[0x15]);
    assert_eq!(standard::run(input.clone()), standard::run(input));
}

#[test]
fn deferred_poison_tape_ledger_requires_the_run_clock_and_keeps_one_order() {
    type Key = PublicKeyOf<SimplexCertificateMock>;

    let poison = CertificatePoison::<Key>::with_ledger();
    assert!(poison.armed());
    assert!(poison.has_ledger());
    assert!(poison.ledger().is_empty());
    assert_eq!(poison.view(), None);
    assert_eq!(poison.retries_answered(), 0);
    let panic = std::panic::catch_unwind(AssertUnwindSafe(|| {
        poison.record_request(View::new(4));
    }))
    .expect_err("a ledger request without a clock must panic");
    assert!(panic_text(panic).starts_with("poison ledger: no clock"));
    let panic = std::panic::catch_unwind(AssertUnwindSafe(|| {
        poison.record_activity(ActivityKind::Certification, View::new(5));
    }))
    .expect_err("a ledger activity without a clock must panic");
    assert!(panic_text(panic).starts_with("poison ledger: no clock"));

    let unrecorded = CertificatePoison::<Key>::new();
    assert!(!unrecorded.has_ledger());
    unrecorded.record_request(View::new(1));
    unrecorded.record_activity(ActivityKind::Finalization, View::new(1));
    assert!(unrecorded.ledger().is_empty());
    let disarmed = CertificatePoison::<Key>::disarmed();
    assert!(!disarmed.armed());
    assert!(!disarmed.has_ledger());
    disarmed.record_request(View::new(1));
    assert!(disarmed.ledger().is_empty());
    disarmed.arm();
    assert!(disarmed.armed());

    let expected = vec![
        LedgerRecord::Request {
            view: View::new(4),
            at: Duration::ZERO,
        },
        LedgerRecord::Activity {
            kind: ActivityKind::Certification,
            view: View::new(5),
            at: Duration::from_millis(7),
        },
    ];
    let expected_in_run = expected.clone();
    let runner = deterministic::Runner::new(deterministic::Config::new());
    let recorded = poison.clone();
    runner.start(|context| async move {
        recorded.start_ledger(context.child("acceptance_ledger"));
        recorded.record_request(View::new(4));
        context.sleep(Duration::from_millis(7)).await;
        recorded.record_activity(ActivityKind::Certification, View::new(5));
        assert_eq!(recorded.ledger(), expected_in_run);
        recorded.stop_ledger();
    });
    assert_eq!(poison.ledger(), expected);
}
