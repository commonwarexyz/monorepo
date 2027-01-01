use crate::proposal_switch::{
    CANONICAL_STEPS, Checked, FuzzInput, MAX_EXTRA_STEPS, MAX_GAP_MS, MAX_RAW_BYTES, MAX_VIEW, Op,
    Options, PARTICIPANTS, PAYLOADS, PROPOSALS, Plant, Report, Roles, SCRIPTED, Step, assert_floor,
    fuzz, prop, run, run_observed,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{
    simplex::{
        elector::{Config as ElectorConfig, Elector as _, RoundRobin},
        scheme::secp256r1,
        types::Proposal,
    },
    types::{Epoch, Participant, Round, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    EPOCH, NAMESPACE,
    simplex::{Simplex, SimplexSecp256r1},
};
use commonware_cryptography::{
    certificate::{Roster as _, mocks::Fixture},
    ed25519::PublicKey,
    sha256::Digest,
};
use commonware_runtime::{Runner as _, deterministic};
use commonware_utils::{
    FuzzRng, TestRng, TryCollect as _,
    ordered::{Quorum as _, Set},
};
use rand_core::Rng as _;
use std::{
    collections::BTreeSet,
    panic::{self, AssertUnwindSafe},
    sync::OnceLock,
};

const RANDOM_VECTORS: usize = 1_000;
const EXPECTED_CORPUS: usize = 67_468;
const OUTBOUND_LABEL: &str = "outbound certificate invalid:";
const REPORTED_LABEL: &str = "reported invalid certificates:";
const VACUOUS_LABEL: &str = "proposal switch vacuous:";

type Scheme = secp256r1::Scheme<PublicKey>;

fn fixture() -> &'static Fixture<Scheme> {
    static FIXTURE: OnceLock<Fixture<Scheme>> = OnceLock::new();
    FIXTURE.get_or_init(|| secp256r1::fixture(&mut TestRng::new(7), NAMESPACE, 4))
}

fn roles() -> Roles {
    Roles::new(&fixture().participants)
}

fn decode(bytes: &[u8]) -> FuzzInput {
    FuzzInput::arbitrary(&mut Unstructured::new(bytes)).expect("every byte string must decode")
}

fn reference_decode(bytes: &[u8]) -> FuzzInput {
    let mut u = Unstructured::new(bytes);
    let extra = u
        .int_in_range(0..=MAX_EXTRA_STEPS)
        .expect("the extra count has an exhausted-input value");
    let mut steps = Vec::with_capacity(CANONICAL_STEPS + extra);
    for _ in 0..CANONICAL_STEPS + extra {
        let op = Op::ALL[u
            .int_in_range(0..=Op::ALL.len() - 1)
            .expect("the operation has an exhausted-input value")];
        let view = u
            .int_in_range(1..=MAX_VIEW)
            .expect("the view has an exhausted-input value");
        let s = u
            .int_in_range(0..=SCRIPTED - 1)
            .expect("the signer has an exhausted-input value");
        let p = u
            .int_in_range(0..=PROPOSALS - 1)
            .expect("the proposal has an exhausted-input value");
        let gap_ms = MAX_GAP_MS
            - u.int_in_range(0..=MAX_GAP_MS)
                .expect("the gap has an exhausted-input value");
        steps.push(Step {
            op,
            view,
            s,
            p,
            gap_ms,
        });
    }
    FuzzInput {
        raw_bytes: bytes[..bytes.len().min(MAX_RAW_BYTES)].to_vec(),
        steps,
    }
}

fn payload(p: usize) -> [u8; 32] {
    match p {
        0 => [1; 32],
        1 => [2; 32],
        2 => [3; 32],
        _ => panic!("unknown proposal"),
    }
}

fn round(view: u64) -> Round {
    Round::new(Epoch::new(EPOCH), View::new(view))
}

fn proposal(view: u64, p: usize) -> Proposal<Digest> {
    Proposal::new(round(view), View::new(view - 1), Digest::from(payload(p)))
}

fn fixed_input(shape: usize, seed: u64) -> FuzzInput {
    let roles = roles();
    let l1 = roles.position(roles.leaders[0]);
    let steps = match shape {
        1 => vec![Step::canonical(); CANONICAL_STEPS],
        2 => vec![
            Step::canonical(),
            Step::canonical(),
            Step::new(Op::Finalization, 1, roles.x, 1),
            Step::new(Op::Notarize, 1, roles.x, 1),
            Step::new(Op::Notarize, 1, roles.y, 1),
        ],
        4 => vec![
            Step::new(Op::LeaderNotarize, 1, 0, 1),
            Step::new(Op::Notarize, 1, roles.x, 1),
            Step::new(Op::Notarize, 1, roles.y, 1),
            Step::new(Op::Finalize, 1, l1, 1),
            Step::new(Op::Finalize, 1, roles.x, 1),
            Step::new(Op::Finalize, 1, roles.y, 1),
        ],
        _ => panic!("unknown fixed shape"),
    };
    FuzzInput::from_steps(seed, steps)
}

fn payload_text(payload: Box<dyn std::any::Any + Send>) -> String {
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

fn panic_text(f: impl FnOnce()) -> String {
    let payload = panic::catch_unwind(AssertUnwindSafe(f)).expect_err("the control must panic");
    payload_text(payload)
}

fn full_prefix() -> Vec<u8> {
    let fields = 1 + (CANONICAL_STEPS + MAX_EXTRA_STEPS) * 5;
    (0..=u8::MAX)
        .map(|byte| vec![byte; fields])
        .find(|bytes| reference_decode(bytes).steps.len() == CANONICAL_STEPS + MAX_EXTRA_STEPS)
        .expect("one first-byte value selects the maximum step count")
}

fn decode_corpus() -> Vec<Vec<u8>> {
    let mut corpus = Vec::new();
    corpus.push(Vec::new());
    for first in 0..=u8::MAX {
        corpus.push(vec![first]);
        for second in 0..=u8::MAX {
            corpus.push(vec![first, second]);
        }
    }
    for len in 1..=256 {
        corpus.push(vec![0; len]);
        corpus.push(vec![u8::MAX; len]);
    }
    let prefix = full_prefix();
    corpus.extend((0..=prefix.len()).map(|end| prefix[..end].to_vec()));
    let mut rng = TestRng::new(0x5eed);
    for case in 0..RANDOM_VECTORS {
        let len = case % 257;
        let mut bytes = vec![0; len];
        rng.fill_bytes(&mut bytes);
        corpus.push(bytes);
    }
    corpus.push(vec![0xa5; MAX_RAW_BYTES + 1]);
    corpus
}

fn assert_decode_bounds(bytes: &[u8]) {
    let input = decode(bytes);
    assert_eq!(input, reference_decode(bytes));
    assert_eq!(input.raw_bytes, bytes[..bytes.len().min(MAX_RAW_BYTES)]);
    assert!((CANONICAL_STEPS..=CANONICAL_STEPS + MAX_EXTRA_STEPS).contains(&input.steps.len()));
    for step in input.steps {
        assert!(Op::ALL.contains(&step.op));
        assert!((1..=MAX_VIEW).contains(&step.view));
        assert!(step.s < SCRIPTED);
        assert!(step.p < PROPOSALS);
        assert!(step.gap_ms <= MAX_GAP_MS);
    }
}

#[test]
fn proposal_switch_public_entry_and_panic_propagation() {
    let input = fixed_input(1, 0);
    let first = run(&input);
    let second = run(&input);
    assert_eq!(first, second);
    fuzz(input);

    let text = panic_text(|| {
        run_observed(
            &fixed_input(4, 0),
            Options {
                plant: Plant::RewriteFirstFinalization,
                ..Options::default()
            },
        );
    });
    assert!(text.starts_with(OUTBOUND_LABEL), "{text}");
}

/// The production scheme and elector of the runner: secp256r1 without batch
/// verification, the round-robin elector with a one-view term and no
/// optimistic views, fixture keys in index order, and participants 2 and 3
/// elected for views 1 and 2.
#[test]
fn proposal_switch_production_scheme_and_independent_election() {
    assert_eq!(
        std::any::TypeId::of::<<SimplexSecp256r1 as Simplex>::Scheme>(),
        std::any::TypeId::of::<Scheme>()
    );
    assert_eq!(
        std::any::TypeId::of::<<SimplexSecp256r1 as Simplex>::Elector>(),
        std::any::TypeId::of::<RoundRobin>()
    );
    assert!(!<Scheme as commonware_cryptography::certificate::Attester>::is_batchable());
    assert_eq!(
        SimplexSecp256r1::effective_term_length(TermLength::ONE),
        TermLength::ONE
    );

    let elected =
        deterministic::Runner::new(deterministic::Config::new().with_rng(FuzzRng::new(vec![0])))
            .start(|mut context| async move {
                let (participants, schemes) =
                    SimplexSecp256r1::setup(&mut context, NAMESPACE, PARTICIPANTS as u32);
                assert_eq!(participants.len(), PARTICIPANTS);
                assert_eq!(schemes.len(), PARTICIPANTS);
                let set: Set<_> = participants
                    .iter()
                    .cloned()
                    .try_collect()
                    .expect("participant keys are unique");
                let elector: <<SimplexSecp256r1 as Simplex>::Elector as ElectorConfig<
                    Scheme,
                >>::Elector = <SimplexSecp256r1 as Simplex>::elector(
                    TermLength::ONE,
                    ViewDelta::zero(),
                )
                .build(&set);
                assert_eq!(elector.terms().length(), TermLength::ONE);
                assert_eq!(elector.terms().optimistic_views(), ViewDelta::zero());
                for (index, scheme) in schemes.iter().enumerate() {
                    assert_eq!(
                        scheme.me().map(|membership| membership.index()),
                        Some(Participant::from_usize(index))
                    );
                    assert_eq!(
                        scheme.participants().key(Participant::from_usize(index)),
                        Some(&participants[index])
                    );
                }
                [1, 2].map(|view| {
                    let leader = elector.elect(round(view), ());
                    participants
                        .iter()
                        .position(|key| {
                            key == set.key(leader).expect("the leader is a participant")
                        })
                        .expect("the leader has a fixture index")
                })
            });
    assert_eq!(elected, [2, 3]);
}

/// The roles the runner derives from the fixture committee: participant 0 is
/// the victim, participants 2 and 3 lead views 1 and 2, every other index is
/// scripted in index order, and `x` and `y` name participants 1 and 3.
#[test]
fn proposal_switch_committee_network_and_resolver_wiring() {
    let roles = roles();
    assert_eq!(roles.victim, 0);
    assert_eq!(roles.leaders, [2, 3]);
    assert_eq!(roles.scripted, [1, 2, 3]);
    assert_eq!(roles.scripted[roles.x], 1);
    assert_eq!(roles.scripted[roles.y], 3);
    let expected_scripted: Vec<_> = (0..PARTICIPANTS)
        .filter(|index| *index != roles.victim)
        .collect();
    assert_eq!(roles.scripted, expected_scripted.as_slice());
}

/// The empty input decodes to the canonical five steps, runs to the same
/// report twice and with observation, and passes the fuzz entry; a fixed input
/// also runs to the same report twice.
#[test]
fn proposal_switch_empty_input_trace_and_determinism() {
    let input = decode(&[]);
    assert_eq!(input.raw_bytes, Vec::<u8>::new());
    assert_eq!(input.steps, vec![Step::canonical(); CANONICAL_STEPS]);
    let first = run(&input);
    let second = run(&input);
    assert_eq!(first, second);
    let (observed, _) = run_observed(&input, Options::default());
    assert_eq!(observed, first);
    fuzz(input);

    let input = fixed_input(2, 7);
    assert_eq!(run(&input), run(&input));
}

/// A planted control of the outbound check: the input runs without a panic,
/// and with a rewritten first finalization it fails with the check's label.
#[test]
fn proposal_switch_outbound_negative_control() {
    let input = fixed_input(4, 0);
    run(&input);
    let text = panic_text(|| {
        run_observed(
            &input,
            Options {
                plant: Plant::RewriteFirstFinalization,
                ..Options::default()
            },
        );
    });
    assert!(text.starts_with(OUTBOUND_LABEL), "{text}");
}

/// A planted control of the reporter check: the input runs without a panic,
/// and with a forged finalization in the victim's reporter it fails with the
/// check's label.
#[test]
fn proposal_switch_reporter_negative_control() {
    let input = fixed_input(4, 0);
    run(&input);
    let text = panic_text(|| {
        run_observed(
            &input,
            Options {
                plant: Plant::ReportForgedFinalization,
                ..Options::default()
            },
        );
    });
    assert!(text.starts_with(REPORTED_LABEL), "{text}");
}

/// The decoder's bounds and payloads, and on a fixed corpus of byte strings
/// that every decoded input matches a reference decoder and stays within them.
#[test]
fn proposal_switch_decoder_total_and_bounded() {
    assert_eq!(MAX_RAW_BYTES, 32_768);
    assert_eq!(CANONICAL_STEPS, 5);
    assert_eq!(MAX_EXTRA_STEPS, 27);
    assert_eq!(MAX_GAP_MS, 100);
    assert_eq!(MAX_VIEW, 2);
    assert_eq!(PROPOSALS, 3);
    assert_eq!(PAYLOADS, [payload(0), payload(1), payload(2)]);
    for view in 1..=MAX_VIEW {
        for p in 0..PROPOSALS {
            assert_eq!(prop(view, p), proposal(view, p));
        }
    }

    let corpus = decode_corpus();
    assert_eq!(corpus.len(), EXPECTED_CORPUS);
    for bytes in corpus {
        assert_decode_bounds(&bytes);
    }
    let overlong = decode(&vec![0xa5; MAX_RAW_BYTES + 1]);
    assert_eq!(overlong.raw_bytes.len(), MAX_RAW_BYTES);
}

/// The fields of a checked certificate record, and that `assert_floor` panics
/// with the vacuity label on a report without the required finalization.
#[test]
fn proposal_switch_checked_report_fields_are_structured() {
    let checked = Checked {
        at_ms: 525,
        receiver: 1,
        kind: crate::proposal_switch::CertificateKind::Finalization,
        view: 1,
        digest: Some(payload(1)),
        valid: true,
    };
    assert_eq!(checked.at_ms, 525);
    assert_eq!(checked.receiver, 1);
    assert_eq!(checked.view, 1);
    assert_eq!(checked.digest, Some(payload(1)));
    assert!(checked.valid);

    let missing_floor = Report {
        victim: 0,
        leaders: [2, 3],
        sent: Vec::new(),
        checked: Vec::new(),
        reported_votes: BTreeSet::new(),
        reported_certificates: BTreeSet::new(),
        invalid_certificates: 0,
        invalid_votes: 0,
    };
    let text = panic_text(|| assert_floor(&missing_floor, 1, payload(1)));
    assert!(text.starts_with(VACUOUS_LABEL), "{text}");
}
