use crate::evidence::{
    self, Classified, EvidenceType, Exported, FuzzInput, Logs, Obligation, Pair, PairKind, Plant,
    Raw, Reason, Recorded, Report, Rules, Scheme, Sequence, Taken,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Copying, DecodeExt, Encode};
use commonware_consensus::{
    Reporter, Viewable,
    simplex::{
        scheme::ed25519,
        types::{
            Activity, ConflictingFinalize, ConflictingNotarize, Finalization, Finalize,
            Notarization, Notarize, Nullification, Nullify, NullifyFinalize, Proposal, Vote,
        },
    },
    types::{Epoch, Round, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    EPOCH, MAX_RAW_BYTES, MAX_TERM_LENGTH, sample_optimistic_views, state_bounds,
};
use commonware_cryptography::{certificate::mocks::Fixture, sha256::Digest as Sha256Digest};
use commonware_p2p::{Message, Receiver};
use commonware_parallel::Sequential;
use commonware_runtime::IoBuf;
use commonware_utils::{NZU32, TestRng, iter::NonEmpty, sync::Mutex};
use futures::executor::block_on;
use std::{
    collections::VecDeque,
    io,
    num::NonZeroUsize,
    panic::{self, AssertUnwindSafe},
};

type Ballot = Vote<Scheme, Sha256Digest>;

fn term_length(value: u32) -> TermLength {
    TermLength::new(NZU32!(value))
}

fn decode_input(bytes: &[u8]) -> FuzzInput {
    FuzzInput::arbitrary(&mut Unstructured::new(bytes)).expect("the input must decode")
}

fn reference_decode(bytes: &[u8]) -> FuzzInput {
    let mut input = Unstructured::new(bytes);
    let required_containers = input.int_in_range(20..=40).unwrap();
    let term_length = TermLength::new(NZU32!(input.int_in_range(1..=MAX_TERM_LENGTH).unwrap()));
    let optimistic_views =
        ViewDelta::new(sample_optimistic_views(&mut input, term_length).unwrap());
    let latency_ms = input.int_in_range(1..=50).unwrap();
    let jitter_ms = input.int_in_range(0..=50).unwrap();
    let track_historical_votes = input.int_in_range(0..=7).unwrap() != 7;
    FuzzInput {
        raw_bytes: bytes[..bytes.len().min(MAX_RAW_BYTES)].to_vec(),
        required_containers,
        term_length,
        optimistic_views,
        latency_ms,
        jitter_ms,
        track_historical_votes,
    }
}

fn empty_input() -> FuzzInput {
    decode_input(&[])
}

fn panic_text(f: impl FnOnce()) -> String {
    let payload = panic::catch_unwind(AssertUnwindSafe(f)).expect_err("the control must panic");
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

fn fixture(namespace: &[u8]) -> Fixture<Scheme> {
    ed25519::fixture(&mut TestRng::new(7), namespace, 4)
}

fn round(view: u64) -> Round {
    Round::new(Epoch::new(EPOCH), View::new(view))
}

fn proposal(view: u64, payload: u8) -> Proposal<Sha256Digest> {
    Proposal::new(
        round(view),
        View::new(view.saturating_sub(1)),
        Sha256Digest::from([payload; 32]),
    )
}

fn ballot_activity(vote: &Ballot) -> Exported {
    match vote {
        Vote::Notarize(vote) => Activity::Notarize(vote.clone()),
        Vote::Nullify(vote) => Activity::Nullify(vote.clone()),
        Vote::Finalize(vote) => Activity::Finalize(vote.clone()),
    }
}

fn fault_activity(kind: PairKind, first: &Ballot, second: &Ballot) -> Exported {
    match (kind, first, second) {
        (PairKind::K1, Vote::Notarize(first), Vote::Notarize(second)) => {
            Activity::ConflictingNotarize(ConflictingNotarize::new(first.clone(), second.clone()))
        }
        (PairKind::K2, Vote::Finalize(first), Vote::Finalize(second)) => {
            Activity::ConflictingFinalize(ConflictingFinalize::new(first.clone(), second.clone()))
        }
        (PairKind::K3, Vote::Nullify(nullify), Vote::Finalize(finalize))
        | (PairKind::K4, Vote::Finalize(finalize), Vote::Nullify(nullify)) => {
            Activity::NullifyFinalize(NullifyFinalize::new(nullify.clone(), finalize.clone()))
        }
        _ => panic!("wrong vote shape for {kind:?}"),
    }
}

fn signed_pair(kind: PairKind, scheme: &Scheme, view: u64) -> (Ballot, Ballot) {
    match kind {
        PairKind::K1 => (
            Vote::Notarize(Notarize::sign(scheme, proposal(view, 1)).unwrap()),
            Vote::Notarize(Notarize::sign(scheme, proposal(view, 2)).unwrap()),
        ),
        PairKind::K2 => (
            Vote::Finalize(Finalize::sign(scheme, proposal(view, 1)).unwrap()),
            Vote::Finalize(Finalize::sign(scheme, proposal(view, 2)).unwrap()),
        ),
        PairKind::K3 => (
            Vote::Nullify(Nullify::sign::<Sha256Digest>(scheme, round(view)).unwrap()),
            Vote::Finalize(Finalize::sign(scheme, proposal(view, 2)).unwrap()),
        ),
        PairKind::K4 => (
            Vote::Finalize(Finalize::sign(scheme, proposal(view, 1)).unwrap()),
            Vote::Nullify(Nullify::sign::<Sha256Digest>(scheme, round(view)).unwrap()),
        ),
        PairKind::None => panic!("None has no pair"),
    }
}

#[derive(Clone)]
struct BuiltTrace {
    verifier: Scheme,
    rules: Rules,
    pair: Pair,
    logs: Logs,
}

fn built_trace_with(
    kind: PairKind,
    view: u64,
    gauge: u64,
    node: usize,
    signer: &Scheme,
    verifier: Scheme,
) -> BuiltTrace {
    let (first, second) = signed_pair(kind, signer, view);
    let evidence = fault_activity(kind, &first, &second);
    let first_bytes = first.encode().to_vec();
    let second_bytes = second.encode().to_vec();
    BuiltTrace {
        verifier,
        rules: Rules {
            equivocator: 0,
            track_historical_votes: true,
            term_length: term_length(5),
            optimistic_views: ViewDelta::new(5),
        },
        pair: Pair {
            kind,
            view: View::new(view),
            first: first_bytes.clone(),
            second: second_bytes.clone(),
        },
        logs: Logs {
            node,
            tap: vec![
                Taken {
                    seq: 0,
                    bytes: first_bytes,
                    gauge: view,
                },
                Taken {
                    seq: 3,
                    bytes: second_bytes,
                    gauge,
                },
                Taken {
                    seq: 6,
                    bytes: vec![0xff],
                    gauge,
                },
            ],
            raw: vec![
                Recorded {
                    seq: 1,
                    activity: ballot_activity(&first),
                },
                Recorded {
                    seq: 4,
                    activity: evidence.clone(),
                },
            ],
            forwarded: vec![evidence],
        },
    }
}

fn built_trace(kind: PairKind) -> BuiltTrace {
    let fixture = fixture(b"consensus-c4-acceptance");
    built_trace_with(kind, 8, 8, 1, &fixture.schemes[0], fixture.verifier)
}

fn classify(trace: &BuiltTrace) -> Classified {
    evidence::obligations(
        &trace.verifier,
        &trace.rules,
        std::slice::from_ref(&trace.pair),
        &trace.logs,
    )
}

fn only_reason(trace: &BuiltTrace) -> Reason {
    let classified = classify(trace);
    assert!(classified.obligations.is_empty());
    assert!(classified.untracked.is_empty());
    assert_eq!(classified.unmeasured.len(), 1);
    classified.unmeasured[0].reason
}

fn production_admits(current: u64, pending: u64, length: u32, lookahead: u64) -> bool {
    let term_length = term_length(length);
    let current = View::new(current);
    let pending = View::new(pending);
    if current.admits(pending, term_length) {
        return true;
    }
    let window = current
        .term_end(term_length)
        .min(current.saturating_add(ViewDelta::new(
            lookahead.saturating_mul(2).saturating_add(1),
        )));
    if current < pending && pending <= window {
        return true;
    }
    let next = current.next_term_start(term_length);
    let lane = lookahead.max(1).min(u64::from(length)).saturating_add(1);
    pending > next && pending <= next.saturating_add(ViewDelta::new(lane))
}

#[derive(Debug)]
struct QueueReceiver {
    messages: VecDeque<Message<evidence::PublicKey>>,
}

impl Receiver for QueueReceiver {
    type Error = io::Error;
    type Name = evidence::PublicKey;

    async fn recv(&mut self) -> Result<Message<Self::Name>, Self::Error> {
        self.messages
            .pop_front()
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "queue empty"))
    }

    fn capacity(&self) -> NonZeroUsize {
        NonZeroUsize::new(8).unwrap()
    }
}

fn decode_ballot(bytes: &[u8]) -> Ballot {
    Ballot::decode(Copying(bytes)).expect("the trace contains an encoded vote")
}

#[test]
fn evidence_at_002_admission_examples() {
    let cases: &[(u64, u64, u64, &[u64], u64)] = &[
        (20, 2, 10, &[11, 12, 13, 14, 15, 21, 22, 23, 24], 16),
        (20, 2, 19, &[20, 21, 22, 23, 24], 25),
        (1, 0, 5, &[6, 7, 8], 9),
        (5, 0, 5, &[6, 7, 8], 9),
        (5, 0, 6, &[7, 11, 12, 13], 8),
        (5, 0, 0, &[1, 2, 3], 4),
    ];
    for &(length, lookahead, current, admitted, rejected) in cases {
        for pending in current + 1..=rejected {
            assert_eq!(
                evidence::admits(current, pending, length, lookahead),
                admitted.contains(&pending),
                "L={length} k={lookahead} x={current} V={pending}"
            );
        }
        assert!(!evidence::admits(current, rejected, length, lookahead));
    }
}

#[test]
fn evidence_at_003_admission_matches_production_rule() {
    for length in 1u32..=7 {
        for lookahead in 0..=u64::from(length) + 2 {
            for current in 0..60 {
                for pending in 0..90 {
                    assert_eq!(
                        evidence::admits(current, pending, u64::from(length), lookahead),
                        production_admits(current, pending, length, lookahead),
                        "L={length} k={lookahead} x={current} V={pending}"
                    );
                }
            }
        }
    }
}

#[test]
fn evidence_at_004_005_current_view_selects_exactly_one_gauge() {
    let metrics = r#"
test_engine_voter_state_current_view{index="1",role="engine"} 0
test_engine_voter_state_tracked_views{index="1",role="engine"} 77
test_engine_voter_state_current_view{index="2",role="engine"} 1
test_engine_voter_state_current_view{index="3",role="engine"} 900
test_other_engine_voter_state_current_view_suffix{index="3"} 901
"#;
    assert_eq!(
        evidence::current_view(metrics, &state_bounds::Node::index(1)),
        0
    );
    assert_eq!(
        evidence::current_view(metrics, &state_bounds::Node::index(2)),
        1
    );
    assert_eq!(
        evidence::current_view(metrics, &state_bounds::Node::index(3)),
        900
    );

    for missing in ["", "test_engine_voter_state_current_view{index=\"2\"} 7"] {
        let text = panic_text(|| {
            evidence::current_view(missing, &state_bounds::Node::index(1));
        });
        assert!(text.contains("engine_voter_state_current_view"), "{text}");
    }
}

#[test]
fn evidence_at_006_tap_and_raw_share_order_without_changing_messages() {
    let fixture = fixture(b"consensus-c4-acceptance-tap");
    let b = fixture.participants[0].clone();
    let other = fixture.participants[2].clone();
    let trace = built_trace(PairKind::K1);
    let first = trace.pair.first.clone();
    let second = trace.pair.second.clone();
    let unrelated = vec![9, 8, 7];
    let receiver = QueueReceiver {
        messages: VecDeque::from([
            (b.clone(), IoBuf::from(first.clone())),
            (other, IoBuf::from(unrelated.clone())),
            (b.clone(), IoBuf::from(second.clone())),
        ]),
    };
    let gauges = Mutex::new(VecDeque::from([0, 19]));
    let sequence = Sequence::default();
    let tap_log = evidence::Log::default();
    let mut tap = evidence::Tap::new(receiver, b, sequence.clone(), tap_log.clone(), move || {
        gauges.lock().pop_front().unwrap()
    });
    let raw_log = evidence::Log::default();
    let forwarded = evidence::Log::default();
    let mut raw = Raw::new(sequence, raw_log.clone(), forwarded);

    let (_, got_first) = block_on(tap.recv()).unwrap();
    assert_eq!(got_first.as_ref(), first);
    raw.report(trace.logs.raw[0].activity.clone());
    let (_, got_unrelated) = block_on(tap.recv()).unwrap();
    assert_eq!(got_unrelated.as_ref(), unrelated);
    raw.report(trace.logs.raw[1].activity.clone());
    let (_, got_second) = block_on(tap.recv()).unwrap();
    assert_eq!(got_second.as_ref(), second);
    raw.report(trace.logs.raw[0].activity.clone());

    let taps = tap_log.entries();
    assert_eq!(taps.len(), 2);
    assert_eq!((taps[0].seq, taps[0].gauge), (0, 0));
    assert_eq!((taps[1].seq, taps[1].gauge), (3, 19));
    assert_eq!(taps[0].bytes, first);
    assert_eq!(taps[1].bytes, second);
    assert_eq!(
        raw_log
            .entries()
            .iter()
            .map(|entry| entry.seq)
            .collect::<Vec<_>>(),
        vec![1, 2, 4]
    );
}

#[test]
fn evidence_at_008_009_positive_obligations_and_tracking_gate() {
    for kind in PairKind::PAIRS {
        let trace = built_trace(kind);
        let classified = classify(&trace);
        assert_eq!(classified.obligations.len(), 1, "{kind:?}");
        assert!(classified.unmeasured.is_empty());
        assert!(classified.untracked.is_empty());
        assert_eq!(classified.obligations[0].kind, kind);

        let rules = Rules {
            track_historical_votes: false,
            ..trace.rules
        };
        let untracked = evidence::obligations(
            &trace.verifier,
            &rules,
            std::slice::from_ref(&trace.pair),
            &trace.logs,
        );
        assert!(untracked.obligations.is_empty());
        assert!(untracked.unmeasured.is_empty());
        assert_eq!(untracked.untracked.len(), 1);
    }
}

#[test]
fn evidence_at_010_o2_rejects_each_invalid_pair_shape() {
    let valid = built_trace(PairKind::K1);
    assert_eq!(classify(&valid).obligations.len(), 1);

    let mut missing_first = valid.clone();
    missing_first.logs.tap.remove(0);
    assert_eq!(only_reason(&missing_first), Reason::FirstNotTaken);

    let mut missing_second = valid.clone();
    missing_second.logs.tap.remove(1);
    assert_eq!(only_reason(&missing_second), Reason::SecondNotTaken);

    let mut reversed = valid.clone();
    reversed.logs.tap[0].seq = 3;
    reversed.logs.tap[1].seq = 0;
    assert_eq!(only_reason(&reversed), Reason::OutOfOrder);

    let mut corrupt_first = valid.clone();
    corrupt_first.pair.first = vec![0xff];
    corrupt_first.logs.tap[0].bytes = vec![0xff];
    assert_eq!(only_reason(&corrupt_first), Reason::FirstUndecodable);

    let mut corrupt_second = valid.clone();
    corrupt_second.pair.second = vec![0xff];
    corrupt_second.logs.tap[1].bytes = vec![0xff];
    assert_eq!(only_reason(&corrupt_second), Reason::SecondUndecodable);

    let keys = fixture(b"consensus-c4-acceptance");
    let foreign = built_trace_with(PairKind::K1, 8, 8, 1, &keys.schemes[1], keys.verifier);
    assert_eq!(only_reason(&foreign), Reason::ForeignSigner);

    let correct = fixture(b"consensus-c4-acceptance-valid");
    let wrong = fixture(b"consensus-c4-acceptance-wrong");
    let invalid = built_trace_with(PairKind::K1, 8, 8, 1, &wrong.schemes[0], correct.verifier);
    assert_eq!(only_reason(&invalid), Reason::InvalidSignature);
}

#[test]
fn evidence_at_011_o3_requires_first_vote_in_its_window() {
    let valid = built_trace(PairKind::K1);
    assert_eq!(classify(&valid).obligations.len(), 1);

    let mut missing = valid.clone();
    missing.logs.raw.remove(0);
    assert_eq!(only_reason(&missing), Reason::FirstNotRecorded);

    let mut too_early = valid.clone();
    too_early.logs.raw[0].seq = 0;
    assert_eq!(only_reason(&too_early), Reason::FirstNotRecorded);

    let mut too_late = valid.clone();
    too_late.logs.raw[0].seq = 3;
    assert_eq!(only_reason(&too_late), Reason::FirstNotRecorded);

    let mut different = valid.clone();
    different.logs.raw[0].activity = built_trace(PairKind::K2).logs.raw[0].activity.clone();
    assert_eq!(only_reason(&different), Reason::FirstNotRecorded);
}

#[test]
fn evidence_at_012_o4_checks_retention_and_every_admission_view() {
    let fixture = fixture(b"consensus-c4-acceptance");
    let make = |view, gauge| {
        built_trace_with(
            PairKind::K1,
            view,
            gauge,
            1,
            &fixture.schemes[0],
            fixture.verifier.clone(),
        )
    };

    let equality = make(8, 19);
    assert_eq!(classify(&equality).obligations.len(), 1);
    assert_eq!(only_reason(&make(8, 20)), Reason::NotRetained);
    assert_eq!(only_reason(&make(0, 0)), Reason::NotRetained);

    let mut admitted = make(8, 5);
    admitted.rules.optimistic_views = ViewDelta::zero();
    assert_eq!(classify(&admitted).obligations.len(), 1);
    let mut gap = make(8, 6);
    gap.rules.optimistic_views = ViewDelta::zero();
    assert_eq!(only_reason(&gap), Reason::NotAdmitted);
}

#[test]
fn evidence_at_013_o5_applies_only_to_k2() {
    for kind in PairKind::PAIRS {
        let mut trace = built_trace(kind);
        let fixture = fixture(b"consensus-c4-acceptance");
        let cross = Nullify::<Scheme>::sign::<Sha256Digest>(&fixture.schemes[0], round(8)).unwrap();
        trace.logs.raw.insert(
            1,
            Recorded {
                seq: 2,
                activity: Activity::Nullify(cross),
            },
        );
        if kind == PairKind::K2 {
            assert_eq!(only_reason(&trace), Reason::EarlierCrossVote);
        } else {
            assert_eq!(classify(&trace).obligations.len(), 1, "{kind:?}");
        }
    }
}

#[test]
fn evidence_at_014_report_keeps_kind_node_late_and_reason_dimensions() {
    let mut classified = Vec::new();
    for (offset, kind) in PairKind::PAIRS.into_iter().enumerate() {
        let mut trace = built_trace(kind);
        trace.logs.node = offset % 3 + 1;
        let mut item = classify(&trace);
        item.obligations[0].late = offset % 2 == 0;
        classified.push(item);
    }
    classified.push(Classified {
        node: 3,
        obligations: Vec::new(),
        unmeasured: vec![evidence::Unmeasured {
            node: 3,
            kind: PairKind::K4,
            view: View::new(8),
            reason: Reason::NotAdmitted,
        }],
        untracked: Vec::new(),
    });
    let report = Report::new(&classified);
    for (offset, kind) in PairKind::PAIRS.into_iter().enumerate() {
        assert_eq!(report.at(kind, offset % 3 + 1), 1);
        assert_eq!(report.late(kind), u64::from(offset % 2 == 0));
    }
    assert_eq!(
        report.kinds[&PairKind::K4].unmeasured[&Reason::NotAdmitted],
        1
    );
}

#[test]
fn evidence_at_025_026_input_decode_order_bounds_and_defaults() {
    let empty = empty_input();
    assert_eq!(empty.raw_bytes, Vec::<u8>::new());
    assert_eq!(empty.required_containers, 20);
    assert_eq!(empty.term_length, TermLength::ONE);
    assert_eq!(empty.optimistic_views, ViewDelta::zero());
    assert_eq!(empty.latency_ms, 1);
    assert_eq!(empty.jitter_ms, 0);
    assert!(empty.track_historical_votes);

    for value in 0u8..=7 {
        let input = decode_input(&[0, 0, 0, 0, 0, value]);
        assert_eq!(input.track_historical_votes, value != 7, "{value}");
    }

    let mut prefixes = vec![vec![]];
    for len in 1..=16 {
        prefixes.push(vec![0; len]);
        prefixes.push(vec![0xff; len]);
        prefixes.push((0..len).map(|value| value as u8).collect());
    }
    prefixes.extend((0u8..=u8::MAX).map(|value| vec![value]));
    for bytes in &prefixes {
        assert_eq!(decode_input(bytes), reference_decode(bytes), "{bytes:02x?}");
    }

    let long: Vec<u8> = (0..40_000).map(|value| value as u8).collect();
    let decoded = decode_input(&long);
    assert_eq!(decoded, reference_decode(&long));
    assert_eq!(decoded.raw_bytes, long[..MAX_RAW_BYTES]);
    assert!((20..=40).contains(&decoded.required_containers));
    assert!((1..=u64::from(MAX_TERM_LENGTH)).contains(&decoded.term_length.get()));
    assert!(decoded.optimistic_views.get() <= decoded.term_length.get() + 2);
    assert!((1..=50).contains(&decoded.latency_ms));
    assert!(decoded.jitter_ms <= 50);
}

#[test]
fn evidence_at_027_every_one_and_two_byte_input_decodes() {
    for first in 0u8..=u8::MAX {
        let input = decode_input(&[first]);
        assert!((20..=40).contains(&input.required_containers));
        for second in 0u8..=u8::MAX {
            let input = decode_input(&[first, second]);
            assert!((20..=40).contains(&input.required_containers));
            assert!((1..=u64::from(MAX_TERM_LENGTH)).contains(&input.term_length.get()));
        }
    }
    for len in 3..=16 {
        for input in [
            vec![0; len],
            vec![0xff; len],
            (0..len).map(|value| value as u8).collect(),
        ] {
            assert_eq!(decode_input(&input), reference_decode(&input));
        }
    }
}

#[test]
fn evidence_at_028_empty_input_runs_the_complete_baseline() {
    evidence::fuzz(empty_input());
}

/// Runs the first fixed input with `plant` and asserts that the panic text starts
/// with `prefix`: the fixed text that the invariant the plant breaks prints before
/// its first run-dependent value.
fn assert_planted_failure(plant: Plant, prefix: &str) {
    let input = evidence::fixed_corpus().into_iter().next().unwrap();
    let text = panic_text(|| {
        evidence::run_planted(&input, Some(plant));
    });
    assert!(text.starts_with(prefix), "{text}");
}

#[test]
fn evidence_at_033_drop_conflicting_notarize_fires_i1() {
    assert_planted_failure(
        Plant::DropBeforeRaw {
            node: 1,
            evidence: EvidenceType::ConflictingNotarize,
        },
        "C4-I1: node ",
    );
}

#[test]
fn evidence_at_034_drop_conflicting_finalize_fires_i1() {
    assert_planted_failure(
        Plant::DropBeforeRaw {
            node: 1,
            evidence: EvidenceType::ConflictingFinalize,
        },
        "C4-I1: node ",
    );
}

#[test]
fn evidence_at_035_drop_nullify_finalize_fires_i1() {
    assert_planted_failure(
        Plant::DropBeforeRaw {
            node: 1,
            evidence: EvidenceType::NullifyFinalize,
        },
        "C4-I1: node ",
    );
}

#[test]
fn evidence_at_036_drop_forwarded_conflicting_notarize_fires_only_i2() {
    assert_planted_failure(
        Plant::DropAfterExport {
            node: 1,
            evidence: EvidenceType::ConflictingNotarize,
        },
        "C4-I2: node ",
    );
}

#[test]
fn evidence_at_037_drop_forwarded_conflicting_finalize_fires_only_i2() {
    assert_planted_failure(
        Plant::DropAfterExport {
            node: 1,
            evidence: EvidenceType::ConflictingFinalize,
        },
        "C4-I2: node ",
    );
}

#[test]
fn evidence_at_038_drop_forwarded_nullify_finalize_fires_only_i2() {
    assert_planted_failure(
        Plant::DropAfterExport {
            node: 1,
            evidence: EvidenceType::NullifyFinalize,
        },
        "C4-I2: node ",
    );
}

#[test]
fn evidence_at_039_swallowed_block_at_node_1_fires_i3() {
    assert_planted_failure(Plant::SwallowBlock { node: 1 }, "C4-I3: node ");
}

#[test]
fn evidence_at_040_swallowed_block_at_node_2_fires_i3() {
    assert_planted_failure(Plant::SwallowBlock { node: 2 }, "C4-I3: node ");
}

#[test]
fn evidence_at_041_swallowed_block_at_node_3_fires_i3() {
    assert_planted_failure(Plant::SwallowBlock { node: 3 }, "C4-I3: node ");
}

#[test]
fn evidence_at_042_false_evidence_against_honest_signer_fires_i4() {
    assert_planted_failure(Plant::FalseEvidence { node: 1, signer: 2 }, "C4-I4: the ");
}

/// A report of one run with one obligation of each kind in `kinds` at node 1,
/// each of them late.
fn floor_report(kinds: &[PairKind]) -> Report {
    let mut report = Report::default();
    for kind in kinds {
        let counts = report.kinds.get_mut(kind).unwrap();
        counts.obligations.insert(1, 1);
        counts.late = 1;
    }
    report
}

#[test]
fn evidence_at_043_zeroed_k4_floor_fires_i5_only() {
    let mut reports: Vec<_> = PairKind::PAIRS
        .into_iter()
        .map(|kind| floor_report(&[kind]))
        .collect();
    evidence::check_floors(&reports).unwrap();

    for report in &mut reports {
        let k4 = report.kinds.get_mut(&PairKind::K4).unwrap();
        k4.obligations.values_mut().for_each(|count| *count = 0);
        k4.late = 0;
    }
    let error = evidence::check_floors(&reports).unwrap_err();
    assert!(error.starts_with("C4-I5 vacuous"), "{error}");
    assert!(error.contains("K4"), "{error}");
}

fn assert_equal_outcomes(left: &evidence::Outcome, right: &evidence::Outcome) {
    assert_eq!(left.report, right.report);
    assert_eq!(left.rules, right.rules);
    assert_eq!(left.participants, right.participants);
    assert_eq!(left.adversary, right.adversary);
    assert_eq!(left.pairs, right.pairs);
    assert_eq!(left.nodes, right.nodes);
    assert_eq!(left.blocked, right.blocked);
    assert_eq!(left.classified, right.classified);
    assert_eq!(left.finalized_at, right.finalized_at);
    assert_eq!(left.measured_at, right.measured_at);
    assert_eq!(left.metrics, right.metrics);
}

#[test]
fn evidence_at_046_replay_is_deterministic() {
    let corpus = evidence::fixed_corpus();
    let empty = empty_input();
    for input in [&empty, &corpus[0], &corpus[99]] {
        let first = evidence::run(input);
        let second = evidence::run(input);
        assert_equal_outcomes(&first, &second);
    }
}

#[test]
fn evidence_at_048_split_pair_is_unmeasured_at_every_node() {
    let base = built_trace(PairKind::K1);
    let mut logs = Vec::new();
    for node in 1..=3 {
        let mut node_logs = base.logs.clone();
        node_logs.node = node;
        if node <= 2 {
            node_logs
                .tap
                .retain(|entry| entry.bytes != base.pair.second);
        } else {
            node_logs.tap.retain(|entry| entry.bytes != base.pair.first);
            node_logs.raw.retain(|entry| {
                entry.activity != ballot_activity(&decode_ballot(&base.pair.first))
            });
        }
        node_logs
            .raw
            .retain(|entry| entry.activity != base.logs.forwarded[0]);
        node_logs.forwarded.clear();
        logs.push(node_logs);
    }
    let evaluation = evidence::evaluate(
        &base.verifier,
        &base.rules,
        std::slice::from_ref(&base.pair),
        &logs,
        &[],
    );
    assert!(evaluation.violations.is_empty());
    assert!(
        evaluation
            .classified
            .iter()
            .all(|node| node.obligations.is_empty() && node.unmeasured.len() == 1)
    );
    assert_eq!(
        evaluation.classified[0].unmeasured[0].reason,
        Reason::SecondNotTaken
    );
    assert_eq!(
        evaluation.classified[1].unmeasured[0].reason,
        Reason::SecondNotTaken
    );
    assert_eq!(
        evaluation.classified[2].unmeasured[0].reason,
        Reason::FirstNotTaken
    );
}

fn obligation_and_raw(kind: PairKind) -> (Obligation, Vec<Recorded>) {
    let trace = built_trace(kind);
    let obligation = classify(&trace).obligations.remove(0);
    (obligation, trace.logs.raw)
}

#[test]
fn evidence_at_058_i1_requires_exact_evidence_inside_sequence_bounds() {
    let (obligation, raw) = obligation_and_raw(PairKind::K1);
    evidence::check_exported(&obligation, &raw).unwrap();

    let wrong_type = built_trace(PairKind::K2).logs.forwarded[0].clone();
    let fixture = fixture(b"consensus-c4-acceptance");
    let foreign = built_trace_with(
        PairKind::K1,
        8,
        8,
        1,
        &fixture.schemes[1],
        fixture.verifier.clone(),
    )
    .logs
    .forwarded[0]
        .clone();
    let wrong_view = built_trace_with(
        PairKind::K1,
        9,
        9,
        1,
        &fixture.schemes[0],
        fixture.verifier.clone(),
    )
    .logs
    .forwarded[0]
        .clone();
    for activity in [wrong_type, foreign, wrong_view] {
        let changed = vec![Recorded { seq: 4, activity }];
        let error = evidence::check_exported(&obligation, &changed).unwrap_err();
        assert!(error.starts_with("C4-I1"), "{error}");
    }

    for sequence in [obligation.second_seq, obligation.next_seq.unwrap()] {
        let changed = vec![Recorded {
            seq: sequence,
            activity: obligation.evidence.clone(),
        }];
        let error = evidence::check_exported(&obligation, &changed).unwrap_err();
        assert!(error.starts_with("C4-I1"), "{error}");
    }

    let original = built_trace(PairKind::K1);
    let first = decode_ballot(&original.pair.first);
    let second = decode_ballot(&original.pair.second);
    let alternative_first =
        Vote::Notarize(Notarize::sign(&fixture.schemes[0], proposal(8, 3)).unwrap());
    let alternative_second =
        Vote::Notarize(Notarize::sign(&fixture.schemes[0], proposal(8, 4)).unwrap());
    for activity in [
        fault_activity(PairKind::K1, &alternative_first, &second),
        fault_activity(PairKind::K1, &first, &alternative_second),
    ] {
        let changed = vec![Recorded { seq: 4, activity }];
        let error = evidence::check_exported(&obligation, &changed).unwrap_err();
        assert!(error.starts_with("C4-I1"), "{error}");
    }
}

#[test]
fn evidence_at_059_i2_requires_forwarded_activity_equality() {
    let trace = built_trace(PairKind::K2);
    let obligation = classify(&trace).obligations.remove(0);
    evidence::check_exported(&obligation, &trace.logs.raw).unwrap();
    evidence::check_forwarded(&obligation, &trace.logs.forwarded).unwrap();

    let fixture = fixture(b"consensus-c4-acceptance");
    let mut variants = vec![
        built_trace(PairKind::K1).logs.forwarded[0].clone(),
        built_trace_with(
            PairKind::K2,
            8,
            8,
            1,
            &fixture.schemes[1],
            fixture.verifier.clone(),
        )
        .logs
        .forwarded[0]
            .clone(),
        built_trace_with(PairKind::K2, 9, 9, 1, &fixture.schemes[0], fixture.verifier)
            .logs
            .forwarded[0]
            .clone(),
    ];
    let first = decode_ballot(&trace.pair.first);
    let second = decode_ballot(&trace.pair.second);
    let alternative_first =
        Vote::Finalize(Finalize::sign(&fixture.schemes[0], proposal(8, 3)).unwrap());
    let alternative_second =
        Vote::Finalize(Finalize::sign(&fixture.schemes[0], proposal(8, 4)).unwrap());
    variants.extend([
        fault_activity(PairKind::K2, &alternative_first, &second),
        fault_activity(PairKind::K2, &first, &alternative_second),
    ]);
    for forwarded in variants
        .into_iter()
        .map(|activity| vec![activity])
        .chain([vec![]])
    {
        let error = evidence::check_forwarded(&obligation, &forwarded).unwrap_err();
        assert!(error.starts_with("C4-I2"), "{error}");
        evidence::check_exported(&obligation, &trace.logs.raw).unwrap();
    }
}

fn is_late_phase(kind: PairKind, view: View, activity: &Exported) -> bool {
    activity.view() == view
        && matches!(
            (kind, activity),
            (PairKind::K1, Activity::Notarization(_))
                | (PairKind::K2 | PairKind::K4, Activity::Finalization(_))
                | (PairKind::K3, Activity::Nullification(_))
        )
}

/// The certificate of the phase of a `kind` pair's first vote at `view`, as
/// [`built_trace`] signs that vote, assembled from the votes of participants 0
/// to 2.
fn first_phase_certificate(kind: PairKind, fixture: &Fixture<Scheme>, view: u64) -> Exported {
    let signers = &fixture.schemes[..3];
    let assembler = &fixture.schemes[0];
    match kind {
        PairKind::K1 => {
            let votes: Vec<_> = signers
                .iter()
                .map(|scheme| Notarize::sign(scheme, proposal(view, 1)).unwrap())
                .collect();
            Activity::Notarization(
                Notarization::from_notarizes(
                    assembler,
                    NonEmpty::try_new(votes.iter()).unwrap(),
                    &Sequential,
                )
                .unwrap(),
            )
        }
        PairKind::K2 | PairKind::K4 => {
            let votes: Vec<_> = signers
                .iter()
                .map(|scheme| Finalize::sign(scheme, proposal(view, 1)).unwrap())
                .collect();
            Activity::Finalization(
                Finalization::from_finalizes(
                    assembler,
                    NonEmpty::try_new(votes.iter()).unwrap(),
                    &Sequential,
                )
                .unwrap(),
            )
        }
        PairKind::K3 => {
            let votes: Vec<_> = signers
                .iter()
                .map(|scheme| Nullify::sign::<Sha256Digest>(scheme, round(view)).unwrap())
                .collect();
            Activity::Nullification(
                Nullification::from_nullifies(
                    assembler,
                    NonEmpty::try_new(votes.iter()).unwrap(),
                    &Sequential,
                )
                .unwrap(),
            )
        }
        PairKind::None => panic!("None has no pair"),
    }
}

#[test]
fn evidence_at_060_late_classification_uses_the_exact_prior_certificate() {
    let fixture = fixture(b"consensus-c4-acceptance");
    for kind in PairKind::PAIRS {
        let mut trace = built_trace(kind);
        let certificate = first_phase_certificate(kind, &fixture, trace.pair.view.get());
        // Between the node's first vote (tap entry 0) and its second (tap entry 3).
        trace.logs.raw.push(Recorded {
            seq: 2,
            activity: certificate.clone(),
        });
        trace.logs.raw.sort_by_key(|recorded| recorded.seq);
        let obligation = classify(&trace).obligations.remove(0);
        assert!(obligation.late, "{kind:?}");
        let raw = &trace.logs.raw;
        assert!(evidence::late(
            kind,
            obligation.view,
            obligation.second_seq,
            raw
        ));

        let without: Vec<_> = raw
            .iter()
            .filter(|entry| !is_late_phase(kind, obligation.view, &entry.activity))
            .cloned()
            .collect();
        assert!(!evidence::late(
            kind,
            obligation.view,
            obligation.second_seq,
            &without
        ));

        let mut at_boundary = without.clone();
        at_boundary.push(Recorded {
            seq: obligation.second_seq,
            activity: certificate,
        });
        assert!(!evidence::late(
            kind,
            obligation.view,
            obligation.second_seq,
            &at_boundary
        ));

        let mut wrong = without;
        wrong.push(Recorded {
            seq: obligation.second_seq.saturating_sub(1),
            activity: ballot_activity(&decode_ballot(&trace.pair.first)),
        });
        assert!(!evidence::late(
            kind,
            obligation.view,
            obligation.second_seq,
            &wrong
        ));
    }
}

#[test]
fn evidence_at_061_i4_checks_raw_and_forwarded_logs() {
    let clean = built_trace(PairKind::K1);
    evidence::check_honest_signers(&clean.logs, 0).unwrap();

    let fixture = fixture(b"consensus-c4-acceptance");
    let honest = built_trace_with(PairKind::K1, 8, 8, 1, &fixture.schemes[2], fixture.verifier)
        .logs
        .forwarded[0]
        .clone();
    let mut raw_only = clean.logs.clone();
    raw_only.raw.push(Recorded {
        seq: 5,
        activity: honest.clone(),
    });
    let error = evidence::check_honest_signers(&raw_only, 0).unwrap_err();
    assert!(error.starts_with("C4-I4"), "{error}");
    assert!(error.contains("signer 2"), "{error}");

    let mut forwarded_only = clean.logs;
    forwarded_only.forwarded.push(honest);
    let error = evidence::check_honest_signers(&forwarded_only, 0).unwrap_err();
    assert!(error.starts_with("C4-I4"), "{error}");
    assert!(error.contains("signer 2"), "{error}");
}
