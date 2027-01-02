use super::{
    mocks::Committee,
    route::namespaces,
    suite::{EngineOf, cert, private::Engine as _},
    *,
};
use crate::{
    Reporter,
    simplex::{
        scheme::{
            fallback::{self, stateless::Scheme as Fallback},
            reporter::AttributableReporter,
        },
        types::{
            Activity, ConflictingNotarize, Notarization, Notarize, Nullify, Proposal, Subject, Vote,
        },
    },
    types::{Epoch, Round, View},
};
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::{
    Decode, DecodeExt, Encode, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, ReadSize,
};
use commonware_cryptography::{
    Blake3, Digest, Hasher, Sha3_256, Sha256, Signer,
    blake3::Digest as Blake3Digest,
    certificate::{
        AssemblyError, Attestation, Attester, Signer as _, Signers, StatefulSigner as _, Verifier,
        individual, mocks::Fixture,
    },
    ed25519,
    sha256::Digest as Hash,
};
use commonware_cryptography_quasi::{
    QuasiBlake3Q1, QuasiBlake3Q2, QuasiBlake3Q16, QuasiSha3Q16, QuasiSha256Q16, SugarBlake3S2W1024,
    SugarBlake3S2W1024Compact, SugarBlake3S3W512K1Compact, SugarBlake3S3W1024,
    SugarSha3S3W512K1Compact, SugarSha256S3W512K1Compact,
    consensus::{self as quasi_consensus, EpochTree as QuasiEpochTree},
};
use commonware_cryptography_slh_dsa::{
    PrivateKey as SlhPrivateKey, PublicKey as SlhPublicKey, SlhDsaSha2_128s,
};
use commonware_cryptography_wots_c::{
    TreeLayout, WotsCBlake3W16, WotsCBlake3W512, WotsCSha3W16, WotsCSha256W16,
    consensus::{self as wots_consensus, EpochTree as WotsEpochTree},
};
use commonware_parallel::Sequential;
use commonware_utils::{
    Faults as _, N3f1, NZU32, NZUsize, Participant, TestRng, TryFromIterator as _, Widen,
    iter::NonEmpty, max, non_empty, ordered::Map, sync::Mutex,
};
use core::{
    iter::{empty, once},
    marker::PhantomData,
    num::NonZeroU32,
};
use rstest::rstest;
use std::sync::Arc;

/// Four-view `Notarize` tree layout.
type NotarizeLayout = TreeLayout<4, 0>;

/// Four-view Deterministic QUASI layout (2 slots per view).
type DecisionLayout = TreeLayout<8, 0>;

/// WOTS+C `Notarize` and Deterministic QUASI `Finalize`/`Nullify` suite over BLAKE3.
type TestWots = Wots<WotsCBlake3W16, NotarizeLayout, QuasiBlake3Q16, DecisionLayout>;

/// Salted Sugar-QUASI `Notarize` and Deterministic QUASI suite over BLAKE3.
type TestSugar = Sugar<SugarBlake3S3W512K1Compact, NotarizeLayout, QuasiBlake3Q16, DecisionLayout>;

/// Salted Sugar-QUASI `Notarize` and Deterministic QUASI suite over SHA-256.
type SugarSha256Suite =
    Sugar<SugarSha256S3W512K1Compact, NotarizeLayout, QuasiSha256Q16, DecisionLayout>;

/// Salted Sugar-QUASI `Notarize` and Deterministic QUASI suite over SHA3-256.
type SugarSha3Suite = Sugar<SugarSha3S3W512K1Compact, NotarizeLayout, QuasiSha3Q16, DecisionLayout>;

/// Ed25519-fallback scheme for [TestWots].
type WotsScheme = Scheme<ed25519::PublicKey, TestWots, ed25519::PrivateKey>;

/// Full certificate type for [WotsScheme].
type WotsCertificate = <WotsScheme as Verifier>::Certificate;

/// Light verifier for [TestWots] with Ed25519 fallback keys.
type WotsLight = LightVerifier<ed25519::PublicKey, TestWots, ed25519::PublicKey>;

/// Sugar suite paired with SLH-DSA fallback for framing and size-bound tests.
type SlhSuite = Sugar<SugarBlake3S2W1024Compact, NotarizeLayout, QuasiBlake3Q16, DecisionLayout>;

/// SLH-DSA-backed scheme for framing and size-bound tests.
type SlhScheme = Scheme<ed25519::PublicKey, SlhSuite, SlhPrivateKey<SlhDsaSha2_128s>>;

/// Light verifier for [SlhSuite] with SLH-DSA fallback keys.
type SlhLight = LightVerifier<ed25519::PublicKey, SlhSuite, SlhPublicKey<SlhDsaSha2_128s>>;

/// Vote proof type for [SlhScheme].
type SlhProof = <SlhScheme as Attester>::Signature;

/// Non-zero epoch shared across unit tests.
const EPOCH: Epoch = Epoch::new(7);

/// Application namespace shared across unit tests.
const NS: &[u8] = b"simplex-quasi-test";

/// Records activity kinds forwarded by [AttributableReporter].
#[derive(Clone, Default)]
struct Collector(Arc<Mutex<Vec<String>>>);

impl Reporter for Collector {
    type Activity = Activity<Scheme<ed25519::PublicKey, TestWots, ed25519::PrivateKey>, Hash>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let tag = match activity {
            Activity::Notarize(_) => "notarize",
            Activity::Notarization(_) => "notarization",
            Activity::Certification(_) => "certification",
            Activity::Nullify(_) => "nullify",
            Activity::Nullification(_) => "nullification",
            Activity::Finalize(_) => "finalize",
            Activity::Finalization(_) => "finalization",
            Activity::ConflictingNotarize(_) => "conflicting_notarize",
            Activity::ConflictingFinalize(_) => "conflicting_finalize",
            Activity::NullifyFinalize(_) => "nullify_finalize",
        };
        self.0.lock().push(tag.to_string());
        Feedback::Ok
    }
}

/// Builds a `Nullify` subject for `view` in [EPOCH].
fn timeout(view: u64) -> Subject<'static, Hash> {
    Subject::Nullify {
        round: Round::new(EPOCH, View::new(view)),
    }
}

/// Builds a deterministic proposal for `view` in [EPOCH].
fn proposal(view: u64) -> Proposal<Hash> {
    Proposal::new(
        Round::new(EPOCH, View::new(view)),
        View::new(view.saturating_sub(1)),
        Hash::from([view as u8; 32]),
    )
}

/// Signs `subject` directly with `scheme`'s stateless fallback key.
fn fallback_attestation<S: Suite, K: Signer, D: Digest>(
    scheme: &Scheme<ed25519::PublicKey, S, K>,
    subject: Subject<'_, D>,
) -> Attestation<Scheme<ed25519::PublicKey, S, K>> {
    let att = scheme.fallback.sign(subject).unwrap();
    Attestation {
        signer: att.signer,
        signature: Proof::Fallback(att.signature.get().unwrap().clone()).into(),
    }
}

/// Checks that checkpoints, roster digests, namespaces, and light proofs match
/// the suite's hash family across BLAKE3, SHA-256, and SHA3-256, and that a
/// light verifier under another application namespace rejects the proof.
#[rstest]
// Wots over BLAKE3 (n = 4, q = 3).
#[case::wots_blake3(
    PhantomData::<Wots<WotsCBlake3W16, NotarizeLayout, QuasiBlake3Q16, DecisionLayout>>,
    PhantomData::<Blake3>,
    4u32,
)]
// Wots over SHA-256 (n = 4, q = 3).
#[case::wots_sha256(
    PhantomData::<Wots<WotsCSha256W16, NotarizeLayout, QuasiSha256Q16, DecisionLayout>>,
    PhantomData::<Sha256>,
    4u32,
)]
// Wots over SHA3-256 (n = 4, q = 3).
#[case::wots_sha3(
    PhantomData::<Wots<WotsCSha3W16, NotarizeLayout, QuasiSha3Q16, DecisionLayout>>,
    PhantomData::<Sha3_256>,
    4u32,
)]
// Sugar over BLAKE3 (n = 6, q = 5).
#[case::sugar_blake3(PhantomData::<TestSugar>, PhantomData::<Blake3>, 6u32)]
// Sugar over SHA-256 (n = 6, q = 5).
#[case::sugar_sha256(PhantomData::<SugarSha256Suite>, PhantomData::<Sha256>, 6u32)]
// Sugar over SHA3-256 (n = 6, q = 5).
#[case::sugar_sha3(PhantomData::<SugarSha3Suite>, PhantomData::<Sha3_256>, 6u32)]
fn namespaces_and_checkpoint_match_selected_hash<S, H>(
    #[case] _suite: PhantomData<S>,
    #[case] _hasher: PhantomData<H>,
    #[case] n: u32,
) where
    S: Suite,
    H: Hasher<Digest = S::Digest>,
{
    let mut rng = TestRng::new(11);
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, n, n, n);

    // The checkpoint is 100 bytes and round-trips.
    let prover = verifier.prover(&Sequential).unwrap();
    let cp = prover.checkpoint();
    assert_eq!(cp.participants.get(), n);
    assert_eq!(cp.encode().len(), Checkpoint::<H::Digest>::SIZE);
    assert_eq!(Checkpoint::<H::Digest>::SIZE, 100);
    assert_eq!(Checkpoint::<H::Digest>::decode(cp.encode()).unwrap(), cp);

    // The roster digest uses the suite hasher.
    let expected_roster = H::hash(&[ROSTER_DOMAIN, &verifier.fallback.roster().encode()]);
    assert_eq!(cp.roster, expected_roster);

    // Each role namespace matches an independent derivation.
    let notarize_params = EngineOf::<S>::parameters();
    let decision_params = quasi_consensus::parameters::<S::Decision, S::DecisionLayout>();
    let epoch_bytes = EPOCH.get().to_be_bytes();
    let engine_tag = [EngineOf::<S>::TAG];
    let derived = namespaces::<S>(NS, EPOCH, &cp.roster);
    for (actual, domain) in [
        (derived.notarize, NOTARIZE_DOMAIN),
        (derived.decision, DECISION_DOMAIN),
        (derived.fallback, FALLBACK_DOMAIN),
    ] {
        let expected = H::hash(&[
            domain,
            &epoch_bytes,
            &engine_tag,
            notarize_params.as_ref(),
            decision_params.as_ref(),
            cp.roster.as_ref(),
            NS,
        ]);
        assert_eq!(actual, expected);
    }

    // Open a light verifier from the checkpoint.
    let light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(NS, EPOCH, cp)
        .expect("checkpoint must open");

    // One-time Notarize certificates verify on full and light verifiers.
    let prop1 = proposal(1);
    let n_votes: Vec<_> = schemes
        .iter()
        .map(|s| {
            s.sign_after(Subject::Notarize { proposal: &prop1 }, 0)
                .unwrap()
        })
        .collect();
    let n_cert = verifier
        .assemble(non_empty![@n_votes], &Sequential)
        .unwrap();
    assert!(verifier.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &prop1 },
        &n_cert,
        &Sequential
    ));
    let n_light = prover.prove(n_cert).unwrap();
    assert!(light.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &prop1 },
        &n_light,
        &Sequential
    ));

    // One-time Finalize certificates verify on full and light verifiers.
    let f_votes: Vec<_> = schemes
        .iter()
        .map(|s| {
            s.sign_after(Subject::Finalize { proposal: &prop1 }, 0)
                .unwrap()
        })
        .collect();
    let f_cert = verifier
        .assemble(non_empty![@f_votes], &Sequential)
        .unwrap();
    assert!(verifier.verify_certificate(
        &mut rng,
        Subject::Finalize { proposal: &prop1 },
        &f_cert,
        &Sequential
    ));
    let f_light = prover.prove(f_cert).unwrap();
    assert!(light.verify_certificate(
        &mut rng,
        Subject::Finalize { proposal: &prop1 },
        &f_light,
        &Sequential
    ));

    // A light verifier for another namespace rejects the certificate.
    let wrong_ns =
        LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(b"other", EPOCH, cp)
            .unwrap();
    assert!(!wrong_ns.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &prop1 },
        &n_light,
        &Sequential
    ));
}

/// Checks that fallback votes from one suite or layout are rejected by another
/// suite or layout sharing the same identities and fallback keys.
#[test]
fn fallback_namespaces_separate_suites_and_layouts() {
    type WideWots = Wots<WotsCBlake3W16, TreeLayout<8, 0>, QuasiBlake3Q16, DecisionLayout>;

    // Reuse one ordered identity and fallback roster across three suite and layout types.
    let mut rng = TestRng::new(19);
    let base_wots = Committee::<TestWots, ed25519::PrivateKey>::new(&mut rng, 6, 0, 0);
    let ids = base_wots.registrations.keys().clone();
    let fb_keys: Vec<_> = base_wots
        .registrations
        .values()
        .iter()
        .map(|r| r.fallback.clone())
        .collect();
    let sugar_regs = Map::from_parts(
        ids.clone(),
        fb_keys
            .iter()
            .cloned()
            .map(|fallback| Registration::<TestSugar, ed25519::PublicKey> {
                notarize: None,
                decision: None,
                fallback,
            })
            .collect(),
    )
    .unwrap();
    let wide_regs = Map::from_parts(
        ids,
        fb_keys
            .into_iter()
            .map(|fallback| Registration::<WideWots, ed25519::PublicKey> {
                notarize: None,
                decision: None,
                fallback,
            })
            .collect(),
    )
    .unwrap();

    // All three committees share the exact same fallback roster and digest,
    // yet derive distinct fallback namespaces.
    let wots_signer = Scheme::signer(
        NS,
        EPOCH,
        base_wots.registrations.clone(),
        Keys {
            notarize: None,
            decision: None,
            fallback: base_wots.keys[0].fallback.clone(),
        },
    )
    .unwrap();
    let wots_verifier = Scheme::<ed25519::PublicKey, TestWots, ed25519::PrivateKey>::verifier(
        NS,
        EPOCH,
        base_wots.registrations,
    )
    .unwrap();
    let sugar_verifier = Scheme::<ed25519::PublicKey, TestSugar, ed25519::PrivateKey>::verifier(
        NS, EPOCH, sugar_regs,
    )
    .unwrap();
    let wide_verifier =
        Scheme::<ed25519::PublicKey, WideWots, ed25519::PrivateKey>::verifier(NS, EPOCH, wide_regs)
            .unwrap();

    // Sign with the base suite and verify that the other suite and layout reject the signature.
    let subj = timeout(10);
    let att = wots_signer.sign_after(subj, 0).unwrap();
    let Proof::Fallback(sig) = att.signature.get().unwrap().clone() else {
        panic!("vote must be Proof::Fallback");
    };
    assert!(wots_verifier.verify_attestation(&mut rng, subj, &att, &Sequential));

    // Switching the suite engine tag must reject the fallback vote.
    let sugar_att = Attestation::<Scheme<ed25519::PublicKey, TestSugar, ed25519::PrivateKey>> {
        signer: att.signer,
        signature: Proof::Fallback(sig.clone()).into(),
    };
    assert!(!sugar_verifier.verify_attestation(&mut rng, subj, &sugar_att, &Sequential));

    // Switching the one-time layout must also reject the fallback vote.
    let wide_att = Attestation::<Scheme<ed25519::PublicKey, WideWots, ed25519::PrivateKey>> {
        signer: att.signer,
        signature: Proof::Fallback(sig).into(),
    };
    assert!(!wide_verifier.verify_attestation(&mut rng, subj, &wide_att, &Sequential));
}

/// Checks that each one-time slot signs once, that Finalize and Nullify exclude
/// each other, and that journal replay restores spent slots while fallback
/// votes remain stateless.
#[rstest]
// Wots (n = 4, q = 3).
#[case::wots(PhantomData::<TestWots>, 4u32)]
// Sugar (n = 6, q = 5).
#[case::sugar(PhantomData::<TestSugar>, 6u32)]
fn per_role_slots_mutual_exclusion_and_crash_replay<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    let mut rng = TestRng::new(22);
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, n, n, n);
    let s0 = &schemes[0];

    // In view 1, Notarize spends its slot 0 once.
    let p1 = proposal(1);
    let n1 = s0
        .sign_after(Subject::Notarize { proposal: &p1 }, 0)
        .unwrap();
    assert!(matches!(n1.signature.get().unwrap(), Proof::Notarize(_)));
    assert!(
        s0.sign_after(Subject::Notarize { proposal: &p1 }, 0)
            .is_none()
    );

    // Finalize in view 1 spends QUASI slot 0 and excludes Nullify slot 1.
    let f1 = s0
        .sign_after(Subject::Finalize { proposal: &p1 }, 0)
        .unwrap();
    match f1.signature.get().unwrap() {
        Proof::Decision(v) => assert_eq!(v.slot, 0),
        other => panic!("vote must be Proof::Decision, got {other:?}"),
    }
    assert!(s0.sign_after(timeout(1), 0).is_none());

    // In view 2, Nullify spends QUASI slot 3 and excludes Finalize slot 2.
    let nu2 = s0.sign_after(timeout(2), 0).unwrap();
    match nu2.signature.get().unwrap() {
        Proof::Decision(v) => assert_eq!(v.slot, 3),
        other => panic!("vote must be Proof::Decision, got {other:?}"),
    }
    let p2 = proposal(2);
    assert!(
        s0.sign_after(Subject::Finalize { proposal: &p2 }, 0)
            .is_none()
    );

    // Replaying the votes into a fresh scheme with the same keys blocks every spent slot.
    let mut rng2 = TestRng::new(22);
    let fresh = fixture::<S, ed25519::PrivateKey, _>(&mut rng2, NS, EPOCH, n, n, n);
    let r0 = &fresh.schemes[0];
    assert_eq!(r0.apply_signature(&n1.signature), None);
    assert_eq!(r0.apply_signature(&f1.signature), None);
    assert_eq!(r0.apply_signature(&nu2.signature), None);
    assert!(
        r0.sign_after(Subject::Notarize { proposal: &p1 }, 0)
            .is_none()
    );
    assert!(
        r0.sign_after(Subject::Finalize { proposal: &p1 }, 0)
            .is_none()
    );
    assert!(r0.sign_after(timeout(1), 0).is_none());
    assert!(
        r0.sign_after(Subject::Finalize { proposal: &p2 }, 0)
            .is_none()
    );
    assert!(r0.sign_after(timeout(2), 0).is_none());

    // Past the 4-view layout capacity, signing uses the stateless fallback key,
    // and replay is a no-op on signers and verifiers alike.
    let fb5 = s0.sign_after(timeout(5), 0).unwrap();
    assert!(matches!(fb5.signature.get().unwrap(), Proof::Fallback(_)));
    assert_eq!(r0.apply_signature(&fb5.signature), None);
    assert_eq!(verifier.apply_signature(&n1.signature), None);
    assert_eq!(verifier.apply_signature(&fb5.signature), None);
}

/// Checks that certificates cannot cross roles, views, or epochs, that wrong
/// assigned slots are rejected even when inner verification accepts them, and
/// that Notarize and Decision votes cannot be assembled together.
#[rstest]
// Wots (n = 4, q = 3).
#[case::wots(PhantomData::<TestWots>, 4u32)]
// Sugar (n = 6, q = 5).
#[case::sugar(PhantomData::<TestSugar>, 6u32)]
fn cross_role_cross_slot_and_cross_epoch_forgeries_rejected<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    let mut rng = TestRng::new(33);
    let committee = Committee::<S, ed25519::PrivateKey>::new(&mut rng, n, n, n);
    let verifier = Scheme::<ed25519::PublicKey, S, ed25519::PrivateKey>::verifier(
        NS,
        EPOCH,
        committee.registrations,
    )
    .unwrap();
    let prover = verifier.prover(&Sequential).unwrap();
    let light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        prover.checkpoint(),
    )
    .unwrap();

    // Sign the same view-1 subject at wrong in-range slots directly with the underlying slot
    // signers so the inner verifiers accept them while the outer assigned-slot guards reject them.
    let p1 = proposal(1);
    let n1_subj = Subject::Notarize { proposal: &p1 };
    let f1_subj = Subject::Finalize { proposal: &p1 };
    let q: usize = Widen::widen(N3f1::quorum(NonZeroU32::new(n).unwrap()));
    let mut wrong_slot_n = Vec::new();
    let mut wrong_slot_q = Vec::new();
    for (idx, keys) in committee.keys.into_iter().enumerate() {
        let p = Participant::new(u32::try_from(idx).unwrap());
        let mut ns =
            EngineOf::<S>::new_slot_signer(&verifier.notarize, keys.notarize.unwrap(), p).unwrap();
        let n_sig = EngineOf::<S>::sign(&mut ns, 1, n1_subj).unwrap();
        let (ok, bad) = EngineOf::<S>::verify_attestations(
            &verifier.notarize,
            &mut rng,
            n1_subj,
            vec![(p, n_sig.clone())],
            &Sequential,
        );
        assert!(bad.is_empty() && ok.len() == 1);
        wrong_slot_n.push(Attestation {
            signer: p,
            signature: Proof::Notarize(n_sig).into(),
        });
        let mut qs = verifier
            .decision
            .slot_signer(keys.decision.unwrap())
            .unwrap();
        let q_sig = qs.sign_exclusive(2, 3, f1_subj).unwrap();
        assert!(verifier.decision.verify_attestation(
            &mut rng,
            f1_subj,
            &Attestation {
                signer: p,
                signature: q_sig.clone().into(),
            },
            &Sequential
        ));
        wrong_slot_q.push(Attestation {
            signer: p,
            signature: Proof::Decision(q_sig).into(),
        });
    }

    // Outer attestation, optimistic assembly, full verification, and light
    // verification all reject the wrong-slot votes and certificates.
    for (subj, votes) in [(n1_subj, wrong_slot_n), (f1_subj, wrong_slot_q)] {
        assert!(!verifier.verify_attestation(&mut rng, subj, &votes[0], &Sequential));
        assert!(
            verifier
                .optimistic_assemble(&mut rng, subj, votes[..q].to_vec(), empty(), &Sequential)
                .is_err()
        );
        let wrong_cert = verifier
            .assemble(non_empty![@votes[..q].iter().cloned()], &Sequential)
            .unwrap();
        assert!(!verifier.verify_certificate(&mut rng, subj, &wrong_cert, &Sequential));
        let wrong_light = prover.prove(wrong_cert).unwrap();
        assert!(!light.verify_certificate(&mut rng, subj, &wrong_light, &Sequential));
    }

    // Assemble a valid view-1 Notarize certificate and verify cross-role,
    // cross-view, and cross-epoch rejection.
    let mut rng_valid = TestRng::new(33);
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng_valid, NS, EPOCH, n, n, n);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        prover.checkpoint(),
    )
    .unwrap();
    let p2 = proposal(2);
    let n_votes: Vec<_> = schemes
        .iter()
        .map(|s| s.sign_after(n1_subj, 0).unwrap())
        .collect();
    let n_cert = verifier
        .assemble(non_empty![@n_votes], &Sequential)
        .unwrap();
    let n_light = prover.prove(n_cert.clone()).unwrap();

    // The certificate must fail for another role, view, or epoch.
    assert!(!verifier.verify_certificate(&mut rng, f1_subj, &n_cert, &Sequential));
    assert!(!verifier.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &p2 },
        &n_cert,
        &Sequential
    ));
    let wrong_epoch = Proposal::new(
        Round::new(Epoch::new(8), View::new(1)),
        View::new(0),
        p1.payload,
    );
    assert!(!verifier.verify_certificate(
        &mut rng,
        Subject::Notarize {
            proposal: &wrong_epoch
        },
        &n_cert,
        &Sequential
    ));
    assert!(!light.verify_certificate(&mut rng, f1_subj, &n_light, &Sequential));

    // Notarize and Decision votes cannot share a certificate.
    let n2 = schemes[0]
        .sign_after(Subject::Notarize { proposal: &p2 }, 0)
        .unwrap();
    let f2 = schemes[1]
        .sign_after(Subject::Finalize { proposal: &p2 }, 0)
        .unwrap();
    assert!(matches!(
        verifier.assemble(non_empty![n2, f2], &Sequential),
        Err(AssemblyError::MalformedSignature(_))
    ));
}

/// Checks each role's layout boundary, asymmetric Notarize and QUASI windows,
/// fallback signing past layout capacity, and duplicate-signer rejection.
#[rstest]
// Wots (n = 4, q = 3).
#[case::wots(PhantomData::<TestWots>, 4u32)]
// Sugar (n = 6, q = 5).
#[case::sugar(PhantomData::<TestSugar>, 6u32)]
fn layout_boundary_fallback_and_duplicate_signer_rejection<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    let mut rng = TestRng::new(44);
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, n, n, n);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        prover.checkpoint(),
    )
    .unwrap();

    // At view 4, the last view of the 4-slot layout, one-time Notarize verifies
    // on full and light verifiers.
    let p4 = proposal(4);
    let n4_votes: Vec<_> = schemes
        .iter()
        .map(|s| {
            s.sign_after(Subject::Notarize { proposal: &p4 }, 0)
                .unwrap()
        })
        .collect();
    let n4_cert = verifier
        .assemble(non_empty![@n4_votes], &Sequential)
        .unwrap();
    assert!(matches!(n4_cert, Certificate::Notarize(_)));
    assert!(verifier.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &p4 },
        &n4_cert,
        &Sequential
    ));
    let n4_light = prover.prove(n4_cert).unwrap();
    assert!(light.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &p4 },
        &n4_light,
        &Sequential
    ));

    // Past the 4-view capacity (views 5, 100, and u64::MAX), signers use their
    // stateless fallback key and certificates verify on full and light verifiers.
    for view in [5u64, 100u64, u64::MAX] {
        let subj = timeout(view);
        let fb_votes: Vec<_> = schemes
            .iter()
            .map(|s| s.sign_after(subj, 0).unwrap())
            .collect();
        for v in &fb_votes {
            assert!(matches!(v.signature.get().unwrap(), Proof::Fallback(_)));
        }
        let fb_cert = verifier
            .assemble(non_empty![@fb_votes], &Sequential)
            .unwrap();
        assert!(matches!(fb_cert, Certificate::Fallback(_)));
        assert!(verifier.verify_certificate(&mut rng, subj, &fb_cert, &Sequential));
        let fb_light = prover.prove(fb_cert).unwrap();
        assert!(matches!(fb_light, Certificate::Fallback(_)));
        assert!(light.verify_certificate(&mut rng, subj, &fb_light, &Sequential));
    }

    // A signer cannot contribute both a one-time vote and a fallback vote.
    let p3 = proposal(3);
    let subj3 = Subject::Notarize { proposal: &p3 };
    let one_time_att = schemes[0].sign_after(subj3, 0).unwrap();
    let dup_fb_att = fallback_attestation(&schemes[0], subj3);
    assert!(matches!(
        verifier.assemble(non_empty![dup_fb_att, one_time_att], &Sequential),
        Err(AssemblyError::DuplicateSigner(_))
    ));

    // Asymmetric layouts route each role independently from its own slot count. Notarize covers
    // views 1..=2 while QUASI covers views 1..=4.
    type AsymSuite = Wots<WotsCBlake3W16, TreeLayout<2, 0>, QuasiBlake3Q16, TreeLayout<8, 0>>;
    let asym = fixture::<AsymSuite, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, 4, 4, 4);
    let n3 = asym.schemes[0]
        .sign_after(Subject::Notarize { proposal: &p3 }, 0)
        .unwrap();
    let f3 = asym.schemes[0]
        .sign_after(Subject::Finalize { proposal: &p3 }, 0)
        .unwrap();
    assert!(matches!(n3.signature.get().unwrap(), Proof::Fallback(_)));
    assert!(matches!(f3.signature.get().unwrap(), Proof::Decision(_)));
}

/// Checks committees with no one-time registrations, hybrid certificates from
/// partial registrations, rejection of unregistered one-time votes, and a
/// mid-epoch restart after losing one-time trees.
#[rstest]
// Wots (n = 4, q = 3).
#[case::wots(PhantomData::<TestWots>, 4u32)]
// Sugar (n = 6, q = 5).
#[case::sugar(PhantomData::<TestSugar>, 6u32)]
fn optional_registrations_zero_partial_hybrid_and_lost_keys<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    let mut rng = TestRng::new(51);
    let n_usize: usize = Widen::widen(n);
    let q: usize = Widen::widen(N3f1::quorum(NonZeroU32::new(n).unwrap()));

    // Without one-time registrations, validators sign with their fallback keys
    // from view 1 and the checkpoint is still 100 bytes.
    let zero = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, n, 0, 0);
    let zero_prover = zero.verifier.prover(&Sequential).unwrap();
    let zero_cp = zero_prover.checkpoint();
    assert_eq!(zero_cp.encode().len(), 100);
    let zero_light =
        LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(NS, EPOCH, zero_cp)
            .unwrap();

    // A fallback quorum verifies on full and light verifiers.
    let p1 = proposal(1);
    let n1_subj = Subject::Notarize { proposal: &p1 };
    let zero_votes: Vec<_> = zero.schemes[..q]
        .iter()
        .map(|s| s.sign_after(n1_subj, 0).unwrap())
        .collect();
    for v in &zero_votes {
        assert!(matches!(v.signature.get().unwrap(), Proof::Fallback(_)));
    }
    let zero_cert = zero
        .verifier
        .assemble(non_empty![@zero_votes], &Sequential)
        .unwrap();
    assert!(matches!(zero_cert, Certificate::Fallback(_)));
    assert!(
        zero.verifier
            .verify_certificate(&mut rng, n1_subj, &zero_cert, &Sequential)
    );
    let zero_lc = zero_prover.prove(zero_cert).unwrap();
    assert!(zero_light.verify_certificate(&mut rng, n1_subj, &zero_lc, &Sequential));

    // Validator n - 2 registers only Notarize and fallback keys, and validator
    // n - 1 registers only a fallback key. Build a matching full committee from
    // the same seed to test unregistered one-time vote rejection.
    let full = fixture::<S, ed25519::PrivateKey, _>(&mut TestRng::new(52), NS, EPOCH, n, n, n);
    let partial =
        fixture::<S, ed25519::PrivateKey, _>(&mut TestRng::new(52), NS, EPOCH, n, n - 1, n - 2);
    let partial_prover = partial.verifier.prover(&Sequential).unwrap();
    let partial_light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        partial_prover.checkpoint(),
    )
    .unwrap();

    // Pick a quorum containing one-time signers plus the fallback-only signer
    // for Notarize.
    let start = n_usize - q;
    let hybrid_n_votes: Vec<_> = partial.schemes[start..]
        .iter()
        .map(|s| s.sign_after(n1_subj, 0).unwrap())
        .collect();
    assert!(matches!(
        hybrid_n_votes[0].signature.get().unwrap(),
        Proof::Notarize(_)
    ));
    assert!(matches!(
        hybrid_n_votes[q - 2].signature.get().unwrap(),
        Proof::Notarize(_)
    ));
    assert!(matches!(
        hybrid_n_votes[q - 1].signature.get().unwrap(),
        Proof::Fallback(_)
    ));
    let hybrid_n_cert = partial
        .verifier
        .assemble(non_empty![@hybrid_n_votes], &Sequential)
        .unwrap();
    assert!(matches!(hybrid_n_cert, Certificate::HybridNotarize(_, _)));
    assert!(
        partial
            .verifier
            .verify_certificate(&mut rng, n1_subj, &hybrid_n_cert, &Sequential)
    );
    let hybrid_n_light = partial_prover.prove(hybrid_n_cert.clone()).unwrap();
    assert!(partial_light.verify_certificate(&mut rng, n1_subj, &hybrid_n_light, &Sequential));

    // The hybrid Notarize certificate is rejected for Finalize.
    let f1_subj = Subject::Finalize { proposal: &p1 };
    assert!(
        !partial
            .verifier
            .verify_certificate(&mut rng, f1_subj, &hybrid_n_cert, &Sequential)
    );
    assert!(!partial_light.verify_certificate(&mut rng, f1_subj, &hybrid_n_light, &Sequential));

    // The same signers form a hybrid Finalize certificate (with two fallback
    // signers) that verifies on both verifiers.
    let hybrid_q_votes: Vec<_> = partial.schemes[start..]
        .iter()
        .map(|s| s.sign_after(f1_subj, 0).unwrap())
        .collect();
    assert!(matches!(
        hybrid_q_votes[0].signature.get().unwrap(),
        Proof::Decision(_)
    ));
    assert!(matches!(
        hybrid_q_votes[q - 2].signature.get().unwrap(),
        Proof::Fallback(_)
    ));
    assert!(matches!(
        hybrid_q_votes[q - 1].signature.get().unwrap(),
        Proof::Fallback(_)
    ));
    let hybrid_q_cert = partial
        .verifier
        .assemble(non_empty![@hybrid_q_votes], &Sequential)
        .unwrap();
    assert!(matches!(hybrid_q_cert, Certificate::HybridDecision(_, _)));
    assert!(
        partial
            .verifier
            .verify_certificate(&mut rng, f1_subj, &hybrid_q_cert, &Sequential)
    );
    let hybrid_q_light = partial_prover.prove(hybrid_q_cert).unwrap();
    assert!(partial_light.verify_certificate(&mut rng, f1_subj, &hybrid_q_light, &Sequential));

    // A one-time vote from an unregistered validator fails attestation,
    // assembly, full verification, proving, and light verification.
    let p2 = proposal(2);
    let n2_subj = Subject::Notarize { proposal: &p2 };
    let unreg_vote = full.schemes[n_usize - 1].sign_after(n2_subj, 0).unwrap();
    assert!(matches!(
        unreg_vote.signature.get().unwrap(),
        Proof::Notarize(_)
    ));
    assert!(
        !partial
            .verifier
            .verify_attestation(&mut rng, n2_subj, &unreg_vote, &Sequential)
    );
    let mut forged_votes: Vec<_> = full.schemes[start..n_usize - 1]
        .iter()
        .map(|s| s.sign_after(n2_subj, 0).unwrap())
        .collect();
    forged_votes.push(unreg_vote);
    assert_eq!(
        partial
            .verifier
            .assemble(non_empty![@forged_votes.clone()], &Sequential)
            .unwrap_err(),
        AssemblyError::MalformedSignature(Participant::new(n - 1))
    );
    let full_cert = full
        .verifier
        .assemble(non_empty![@forged_votes], &Sequential)
        .unwrap();
    assert!(
        !partial
            .verifier
            .verify_certificate(&mut rng, n2_subj, &full_cert, &Sequential)
    );
    assert!(partial_prover.prove(full_cert.clone()).is_none());
    let full_light_cert = full
        .verifier
        .prover(&Sequential)
        .unwrap()
        .prove(full_cert)
        .unwrap();
    assert!(!partial_light.verify_certificate(&mut rng, n2_subj, &full_light_cert, &Sequential));

    // Register both roles, sign view-1 one-time votes with the original trees,
    // then reopen without trees, replay the old votes, and sign view 2 with
    // fallback.
    let built = Committee::<S, ed25519::PrivateKey>::new(&mut rng, n, n, n);
    let fb0 = built.keys[0].fallback.clone();
    let regs = built.registrations;
    let orig_s0 = Scheme::signer(
        NS,
        EPOCH,
        regs.clone(),
        built.keys.into_iter().next().unwrap(),
    )
    .unwrap();
    let old_n = orig_s0.sign_after(n1_subj, 0).unwrap();
    let old_f = orig_s0.sign_after(f1_subj, 0).unwrap();
    assert!(matches!(old_n.signature.get().unwrap(), Proof::Notarize(_)));
    assert!(matches!(old_f.signature.get().unwrap(), Proof::Decision(_)));

    // Reopen without trees and replay the old votes.
    let lost_s0 = Scheme::signer(
        NS,
        EPOCH,
        regs.clone(),
        Keys {
            notarize: None,
            decision: None,
            fallback: fb0,
        },
    )
    .unwrap();
    assert_eq!(lost_s0.apply_signature(&old_n.signature), None);
    assert_eq!(lost_s0.apply_signature(&old_f.signature), None);

    // View 2 votes use the fallback key.
    let lost_n2 = lost_s0.sign_after(n2_subj, 0).unwrap();
    let f2_subj = Subject::Finalize { proposal: &p2 };
    let lost_f2 = lost_s0.sign_after(f2_subj, 0).unwrap();
    assert!(matches!(
        lost_n2.signature.get().unwrap(),
        Proof::Fallback(_)
    ));
    assert!(matches!(
        lost_f2.signature.get().unwrap(),
        Proof::Fallback(_)
    ));

    // A fresh verifier accepts both fallback votes.
    let check_verifier =
        Scheme::<ed25519::PublicKey, S, ed25519::PrivateKey>::verifier(NS, EPOCH, regs).unwrap();
    assert!(check_verifier.verify_attestation(&mut rng, n2_subj, &lost_n2, &Sequential));
    assert!(check_verifier.verify_attestation(&mut rng, f2_subj, &lost_f2, &Sequential));
}

/// Checks that assemble drops a fallback vote when one-time votes reach quorum,
/// and that optimistic_assemble leaves a pending fallback vote unverified.
#[rstest]
// Wots (n = 4, q = 3).
#[case::wots(PhantomData::<TestWots>, 4u32)]
// Sugar (n = 6, q = 5).
#[case::sugar(PhantomData::<TestSugar>, 6u32)]
fn assembly_prefers_one_time_and_skips_fallback<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    let mut rng = TestRng::new(62);
    let q: usize = Widen::widen(N3f1::quorum(NonZeroU32::new(n).unwrap()));
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, n, n, n);

    let p1 = proposal(1);
    let subj = Subject::Notarize { proposal: &p1 };

    // Assembling q one-time votes and one fallback vote keeps only the q
    // one-time votes.
    let mut votes: Vec<_> = schemes[..q]
        .iter()
        .map(|s| s.sign_after(subj, 0).unwrap())
        .collect();
    votes.push(fallback_attestation(&schemes[q], subj));
    let cert = verifier.assemble(non_empty![@votes], &Sequential).unwrap();
    let Certificate::Notarize(ref inner) = cert else {
        panic!("certificate must be pure Notarize");
    };
    assert_eq!(EngineOf::<S>::certificate_parts(inner).0.count(), q);
    assert!(verifier.verify_certificate(&mut rng, subj, &cert, &Sequential));

    // The pending fallback vote signs a different subject, so optimistic
    // assembly succeeds only if it leaves that vote unverified.
    let p2 = proposal(2);
    let subj2 = Subject::Notarize { proposal: &p2 };
    let mut pending: Vec<_> = schemes[..q]
        .iter()
        .map(|s| s.sign_after(subj2, 0).unwrap())
        .collect();
    pending.push(fallback_attestation(&schemes[q], subj));
    let Ok(opt_cert) = verifier.optimistic_assemble(&mut rng, subj2, pending, empty(), &Sequential)
    else {
        panic!("pure one-time quorum must succeed without checking unneeded fallback");
    };
    assert!(matches!(opt_cert, Certificate::Notarize(_)));
    assert!(verifier.verify_certificate(&mut rng, subj2, &opt_cert, &Sequential));
}

/// Checks that shrink replaces fallback votes with one-time votes, trims
/// surplus signers across all variants, and reports invalid pending signers.
#[rstest]
// Wots (n = 4, q = 3).
#[case::wots(PhantomData::<TestWots>, 4u32)]
// Sugar (n = 6, q = 5).
#[case::sugar(PhantomData::<TestSugar>, 6u32)]
fn shrink_replaces_fallback_strips_surplus_and_reports_invalid<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    let mut rng = TestRng::new(73);
    let q: usize = Widen::widen(N3f1::quorum(NonZeroU32::new(n).unwrap()));
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, n, n, n);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        prover.checkpoint(),
    )
    .unwrap();

    // In view 1, build a Fallback certificate from fallback votes only.
    let p1 = proposal(1);
    let subj1 = Subject::Notarize { proposal: &p1 };
    let fb_votes: Vec<_> = schemes[..q]
        .iter()
        .map(|s| fallback_attestation(s, subj1))
        .collect();
    let fb_cert = verifier
        .assemble(non_empty![@fb_votes], &Sequential)
        .unwrap();
    assert!(matches!(fb_cert, Certificate::Fallback(_)));
    assert!(verifier.is_shrinkable(subj1, &fb_cert));

    // Collect q valid one-time votes and one from signer q over a different
    // proposal at the same slot.
    let one_time_votes: Vec<_> = schemes[..q]
        .iter()
        .map(|s| s.sign_after(subj1, 0).unwrap())
        .collect();
    let wrong_p1 = Proposal::new(p1.round, p1.parent, Hash::from([0xee; 32]));
    let bad_vote = schemes[q]
        .sign_after(
            Subject::Notarize {
                proposal: &wrong_p1,
            },
            0,
        )
        .unwrap();

    // A single one-time vote replaces one fallback vote to form HybridNotarize.
    let (partial_shrunk, partial_bad) = verifier.shrink(
        &mut rng,
        subj1,
        fb_cert.clone(),
        empty(),
        once(&one_time_votes[0]),
        &Sequential,
    );
    assert!(partial_bad.is_empty());
    assert!(matches!(partial_shrunk, Certificate::HybridNotarize(_, _)));
    assert!(verifier.is_shrinkable(subj1, &partial_shrunk));
    assert!(verifier.verify_certificate(&mut rng, subj1, &partial_shrunk, &Sequential));

    // One verified vote and the remaining pending votes shrink the certificate
    // to pure Notarize. The invalid signer is reported.
    let verified_local = [one_time_votes[0].clone()];
    let mut pending_local = one_time_votes[1..].to_vec();
    pending_local.push(bad_vote.clone());
    let (shrunk, invalid) = verifier.shrink(
        &mut rng,
        subj1,
        fb_cert,
        pending_local,
        verified_local.iter(),
        &Sequential,
    );
    assert_eq!(invalid, vec![bad_vote.signer]);
    assert!(matches!(shrunk, Certificate::Notarize(_)));
    assert!(!verifier.is_shrinkable(subj1, &shrunk));
    assert!(verifier.verify_certificate(&mut rng, subj1, &shrunk, &Sequential));
    let shrunk_light = prover.prove(shrunk.clone()).unwrap();
    assert!(matches!(shrunk_light, Certificate::Notarize(_)));
    assert!(light.verify_certificate(&mut rng, subj1, &shrunk_light, &Sequential));

    // Repeat shrinking on the Decision route (Nullify at view 1) with both
    // verified and pending Decision votes, an ignored pending fallback vote,
    // and invalid pending votes (wrong slot and corrupted signature).
    let null1 = timeout(1);
    let fb_null_votes: Vec<_> = schemes[..q]
        .iter()
        .map(|s| fallback_attestation(s, null1))
        .collect();
    let fb_null = verifier
        .assemble(non_empty![@fb_null_votes], &Sequential)
        .unwrap();
    assert!(matches!(fb_null, Certificate::Fallback(_)));
    assert!(verifier.is_shrinkable(null1, &fb_null));

    // One verified Decision vote replaces one fallback vote to form HybridDecision.
    let dec_votes: Vec<_> = schemes[..q]
        .iter()
        .map(|s| s.sign_after(null1, 0).unwrap())
        .collect();
    let (partial_dec, partial_dec_bad) = verifier.shrink(
        &mut rng,
        null1,
        fb_null.clone(),
        empty(),
        once(&dec_votes[0]),
        &Sequential,
    );
    assert!(partial_dec_bad.is_empty());
    assert!(matches!(partial_dec, Certificate::HybridDecision(_, _)));
    assert!(verifier.is_shrinkable(null1, &partial_dec));
    assert!(verifier.verify_certificate(&mut rng, null1, &partial_dec, &Sequential));
    let dec_wire = partial_dec.encode();
    assert_eq!(dec_wire.len(), partial_dec.encode_size());
    assert_eq!(
        <Scheme<ed25519::PublicKey, S, ed25519::PrivateKey> as Verifier>::Certificate::decode_cfg(
            dec_wire,
            &verifier.certificate_codec_config(),
        )
        .unwrap(),
        partial_dec
    );

    // Pending Decision votes finish shrinking to pure Decision while ignoring a pending fallback
    // vote and reporting a wrong-slot pending signer.
    let bad_slot_dec = schemes[q].sign_after(timeout(3), 0).unwrap();
    let bad_dec_signer = bad_slot_dec.signer;
    let mut pending_dec = dec_votes[1..].to_vec();
    pending_dec.push(fallback_attestation(&schemes[q], null1));
    pending_dec.push(bad_slot_dec);
    let (shrunk_dec, dec_invalid) = verifier.shrink(
        &mut rng,
        null1,
        fb_null.clone(),
        pending_dec,
        once(&dec_votes[0]),
        &Sequential,
    );
    assert_eq!(dec_invalid, vec![bad_dec_signer]);
    assert!(matches!(shrunk_dec, Certificate::Decision(_)));
    assert!(!verifier.is_shrinkable(null1, &shrunk_dec));
    assert!(verifier.verify_certificate(&mut rng, null1, &shrunk_dec, &Sequential));
    let shrunk_dec_light = prover.prove(shrunk_dec).unwrap();
    assert!(matches!(shrunk_dec_light, Certificate::Decision(_)));
    assert!(light.verify_certificate(&mut rng, null1, &shrunk_dec_light, &Sequential));

    // A pending Decision vote with the right slot and corrupted bytes is also reported invalid.
    let Proof::Decision(mut forged_dec_vote) = dec_votes[0].signature.get().unwrap().clone() else {
        panic!("vote must be Proof::Decision");
    };
    let mut forged_bytes = forged_dec_vote.encode_mut();
    let last = forged_bytes.len() - 1;
    forged_bytes[last] ^= 0x01;
    forged_dec_vote = DecodeExt::decode(forged_bytes.freeze()).unwrap();
    let forged_dec_att = Attestation::<Scheme<ed25519::PublicKey, S, ed25519::PrivateKey>> {
        signer: bad_dec_signer,
        signature: Proof::Decision(forged_dec_vote).into(),
    };
    let mut pending_forged = dec_votes[1..].to_vec();
    pending_forged.push(forged_dec_att);
    let (shrunk_forged, forged_invalid) = verifier.shrink(
        &mut rng,
        null1,
        fb_null.clone(),
        pending_forged,
        once(&dec_votes[0]),
        &Sequential,
    );
    assert_eq!(forged_invalid, vec![bad_dec_signer]);
    assert!(matches!(shrunk_forged, Certificate::Decision(_)));

    // Wrong-epoch subjects and mismatched certificate variants leave the
    // certificate untouched.
    let wrong_epoch = Subject::<Hash>::Nullify {
        round: Round::new(EPOCH.next(), View::new(1)),
    };
    assert!(!verifier.is_shrinkable(wrong_epoch, &fb_null));
    let (untouched_epoch, bad_epoch) = verifier.shrink(
        &mut rng,
        wrong_epoch,
        fb_null,
        empty(),
        empty(),
        &Sequential,
    );
    assert!(bad_epoch.is_empty());
    assert!(matches!(untouched_epoch, Certificate::Fallback(_)));
    let (untouched_mismatch, bad_mismatch) = verifier.shrink(
        &mut rng,
        null1,
        shrunk.clone(),
        empty(),
        empty(),
        &Sequential,
    );
    assert!(bad_mismatch.is_empty());
    assert_eq!(untouched_mismatch, shrunk);

    // Past the 4-view capacity, a Fallback certificate with all n signers
    // shrinks to exact quorum q.
    let subj10 = timeout(10);
    let all_fb10: Vec<_> = schemes
        .iter()
        .map(|s| s.sign_after(subj10, 0).unwrap())
        .collect();
    let bloated_fb = Certificate::Fallback(individual::Certificate::new(
        Signers::new(n, all_fb10.iter().map(|a| a.signer)).unwrap(),
        all_fb10
            .iter()
            .map(|a| {
                let Proof::Fallback(sig) = a.signature.get().unwrap() else {
                    panic!("vote must be Proof::Fallback");
                };
                sig.clone().into()
            })
            .collect(),
    ));
    assert!(verifier.is_shrinkable(subj10, &bloated_fb));
    let (trimmed_fb, bad_fb) =
        verifier.shrink(&mut rng, subj10, bloated_fb, empty(), empty(), &Sequential);
    assert!(bad_fb.is_empty());
    let Certificate::Fallback(ref fb_inner) = trimmed_fb else {
        panic!("certificate must be Fallback");
    };
    assert_eq!(fb_inner.signers().count(), q);
    assert!(!verifier.is_shrinkable(subj10, &trimmed_fb));
    assert!(verifier.verify_certificate(&mut rng, subj10, &trimmed_fb, &Sequential));
    let trimmed_fb_light = prover.prove(trimmed_fb).unwrap();
    assert!(light.verify_certificate(&mut rng, subj10, &trimmed_fb_light, &Sequential));

    // A Decision certificate with all n signers shrinks to exactly q.
    let f2_subj = Subject::Finalize {
        proposal: &proposal(2),
    };
    let all_q_votes: Vec<_> = schemes
        .iter()
        .map(|s| s.sign_after(f2_subj, 0).unwrap())
        .collect();
    let raw_quasi_atts = NonEmpty::try_new(all_q_votes.iter().map(|att| {
        let Proof::Decision(vote) = att.signature.get().unwrap() else {
            panic!("vote must be Proof::Decision");
        };
        Attestation {
            signer: att.signer,
            signature: vote.clone().into(),
        }
    }))
    .unwrap();
    let bloated = Certificate::Decision(
        verifier
            .decision
            .assemble(raw_quasi_atts, &Sequential)
            .unwrap(),
    );
    assert!(verifier.is_shrinkable(f2_subj, &bloated));
    let (trimmed, trimmed_bad) =
        verifier.shrink(&mut rng, f2_subj, bloated, empty(), empty(), &Sequential);
    assert!(trimmed_bad.is_empty());
    let Certificate::Decision(ref q_inner) = trimmed else {
        panic!("certificate must be Decision");
    };
    assert_eq!(q_inner.signatures().len(), q);
    assert!(!verifier.is_shrinkable(f2_subj, &trimmed));
    assert!(verifier.verify_certificate(&mut rng, f2_subj, &trimmed, &Sequential));
}

/// Checks that construction rejects empty committees, unsound committee sizes,
/// duplicate registrations, mismatched keys, and prefix trees.
#[test]
fn construction_rejects_unsound_committees_duplicates_and_bad_keys() {
    let mut rng = TestRng::new(55);

    // An empty committee is rejected.
    let empty_map: Map<ed25519::PublicKey, Registration<TestWots, ed25519::PublicKey>> =
        Map::try_from_iter(empty()).unwrap();
    assert_eq!(
        Scheme::<ed25519::PublicKey, TestWots, ed25519::PrivateKey>::verifier(
            NS, EPOCH, empty_map,
        )
        .unwrap_err(),
        Error::InvalidCommitteeSize
    );

    // S3* profiles need g = n - 3f >= 3. Committees of 4, 5, and 94 fall short.
    for bad_n in [NZU32!(4), NZU32!(5), NZU32!(94)] {
        assert_eq!(
            TestSugar::validate(bad_n),
            Err(Error::UnsupportedNotarizeCommittee {
                participants: bad_n.get(),
                slots: NotarizeLayout::SLOTS,
            })
        );
    }
    assert!(TestSugar::validate(NZU32!(6)).is_ok());

    // QUASI profiles set a minimum committee size. Q1 rejects n = 91 and Q16
    // rejects n = 1.
    type Q1Wots = Wots<WotsCBlake3W16, NotarizeLayout, QuasiBlake3Q1, DecisionLayout>;
    assert_eq!(
        Q1Wots::validate(NZU32!(91)),
        Err(Error::UnsupportedDecisionCommittee {
            participants: 91,
            slots: DecisionLayout::SLOTS,
        })
    );
    assert_eq!(
        TestWots::validate(NZU32!(1)),
        Err(Error::UnsupportedDecisionCommittee {
            participants: 1,
            slots: DecisionLayout::SLOTS,
        })
    );

    // Two validators cannot register the same fallback key.
    let built = Committee::<TestWots, ed25519::PrivateKey>::new(&mut rng, 4, 4, 4);
    let good_map = built.registrations;
    let mut dup_fb_regs: Vec<_> = good_map
        .keys()
        .iter()
        .cloned()
        .zip(good_map.values().iter().cloned())
        .collect();
    dup_fb_regs[1].1.fallback = dup_fb_regs[0].1.fallback.clone();
    let dup_map = Map::try_from_iter(dup_fb_regs).unwrap();
    assert_eq!(
        WotsScheme::verifier(NS, EPOCH, dup_map).unwrap_err(),
        Error::DuplicateRegistration
    );

    // Validator 0's trees cannot be opened with validator 1's fallback key,
    // whether mismatched on Notarize or on Decision.
    let mut iter = built.keys.into_iter();
    let k0 = iter.next().unwrap();
    let k1 = iter.next().unwrap();
    let (nt0, qt0, fb1) = (k0.notarize.unwrap(), k0.decision.unwrap(), k1.fallback);
    assert_eq!(
        Scheme::<ed25519::PublicKey, TestWots, ed25519::PrivateKey>::signer(
            NS,
            EPOCH,
            good_map.clone(),
            Keys {
                notarize: Some(nt0),
                decision: None,
                fallback: fb1.clone(),
            },
        )
        .unwrap_err(),
        Error::InvalidKeys
    );
    assert_eq!(
        Scheme::<ed25519::PublicKey, TestWots, ed25519::PrivateKey>::signer(
            NS,
            EPOCH,
            good_map.clone(),
            Keys {
                notarize: None,
                decision: Some(qt0),
                fallback: fb1.clone(),
            },
        )
        .unwrap_err(),
        Error::InvalidKeys
    );

    // Verifiers and signers both reject duplicate roots in either one-time role.
    enum Role {
        Notarize,
        Decision,
    }
    for (dup_kind, role) in [("notarize", Role::Notarize), ("decision", Role::Decision)] {
        let mut modified: Vec<_> = good_map
            .keys()
            .iter()
            .cloned()
            .zip(good_map.values().iter().cloned())
            .collect();
        match role {
            Role::Notarize => modified[1].1.notarize = modified[0].1.notarize.clone(),
            Role::Decision => modified[1].1.decision = modified[0].1.decision.clone(),
        }
        let dup_role_map = Map::try_from_iter(modified).unwrap();
        assert_eq!(
            Scheme::<ed25519::PublicKey, TestWots, ed25519::PrivateKey>::verifier(
                NS,
                EPOCH,
                dup_role_map.clone(),
            )
            .unwrap_err(),
            Error::DuplicateRegistration,
            "verifier must reject duplicate {dup_kind} roots"
        );
        assert_eq!(
            Scheme::<ed25519::PublicKey, TestWots, ed25519::PrivateKey>::signer(
                NS,
                EPOCH,
                dup_role_map,
                Keys {
                    notarize: None,
                    decision: None,
                    fallback: fb1.clone(),
                },
            )
            .unwrap_err(),
            Error::DuplicateRegistration,
            "signer must reject duplicate {dup_kind} roots"
        );
    }

    // Prefix trees with fewer slots than the full layout are rejected.
    let short_n = WotsEpochTree::<WotsCBlake3W16, NotarizeLayout>::build_prefix(
        &[0x11; 32],
        [0x21; 16],
        NZUsize!(2),
        &Sequential,
    );
    let short_q = QuasiEpochTree::<QuasiBlake3Q16, DecisionLayout>::build_prefix(
        &[0x12; 32],
        [0x22; 16],
        NZUsize!(4),
        &Sequential,
    );
    let mut prefix_entries: Vec<_> = good_map
        .keys()
        .iter()
        .cloned()
        .zip(good_map.values().iter().cloned())
        .collect();
    prefix_entries[1].1.notarize = Some(short_n.roots());
    prefix_entries[1].1.decision = Some(short_q.roots());
    let prefix_map = Map::try_from_iter(prefix_entries).unwrap();
    assert_eq!(
        Scheme::<ed25519::PublicKey, TestWots, ed25519::PrivateKey>::signer(
            NS,
            EPOCH,
            prefix_map.clone(),
            Keys {
                notarize: Some(short_n),
                decision: None,
                fallback: fb1.clone(),
            },
        )
        .unwrap_err(),
        Error::InvalidKeys
    );
    assert_eq!(
        Scheme::<ed25519::PublicKey, TestWots, ed25519::PrivateKey>::signer(
            NS,
            EPOCH,
            prefix_map,
            Keys {
                notarize: None,
                decision: Some(short_q),
                fallback: fb1,
            },
        )
        .unwrap_err(),
        Error::InvalidKeys
    );
}

/// Checks view 0 rejection, malformed hybrid certificates, tampered checkpoints
/// and rosters, mixed batch verdicts, optimistic assembly errors, shrinking
/// limits, and maximum certificate size bounds.
#[test]
fn negative_boundaries_pooled_batches_shrink_and_bounds() {
    let mut rng = TestRng::new(91);

    // Of 4 validators (quorum = 3), 0 and 1 register both one-time roles, 2
    // registers only QUASI, and 3 registers only a fallback key.
    let Fixture {
        schemes, verifier, ..
    } = fixture::<TestWots, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, 4, 2, 3);
    let prover = verifier.prover(&Sequential).unwrap();
    let cp = prover.checkpoint();
    let light =
        LightVerifier::<ed25519::PublicKey, TestWots, ed25519::PublicKey>::new(NS, EPOCH, cp)
            .unwrap();

    // View 0 is rejected when signing and when verifying votes and certificates.
    let p0 = proposal(0);
    let s0 = Subject::Notarize { proposal: &p0 };
    assert!(schemes[0].sign_after(s0, 0).is_none());
    let p1 = proposal(1);
    let s1 = Subject::Notarize { proposal: &p1 };
    let v0 = schemes[0].sign_after(s1, 0).unwrap();
    let v1 = schemes[1].sign_after(s1, 0).unwrap();
    let v2 = schemes[2].sign_after(s1, 0).unwrap();
    let v3 = schemes[3].sign_after(s1, 0).unwrap();
    assert!(!verifier.verify_attestation(&mut rng, s0, &v0, &Sequential));

    // A valid hybrid certificate is rejected for view 0 and fits the light size bound.
    let hybrid_notarize = verifier
        .assemble(non_empty![v0.clone(), v1.clone(), v2.clone()], &Sequential)
        .unwrap();
    assert!(matches!(hybrid_notarize, Certificate::HybridNotarize(_, _)));
    assert!(!verifier.verify_certificate(&mut rng, s0, &hybrid_notarize, &Sequential));
    let hybrid_notarize_light = prover.prove(hybrid_notarize.clone()).unwrap();
    assert!(!light.verify_certificate(&mut rng, s0, &hybrid_notarize_light, &Sequential));
    assert!(hybrid_notarize_light.encode_size() <= WotsLight::max_certificate_size(4));

    // An empty encoded Fallback certificate is rejected at decode time.
    let empty_fb =
        individual::Certificate::new(Signers::new(4, empty::<Participant>()).unwrap(), Vec::new());
    let empty_fb_wire = WotsCertificate::Fallback(empty_fb.clone()).encode();
    assert!(matches!(
        WotsCertificate::decode_cfg(empty_fb_wire, &verifier.certificate_codec_config()),
        Err(CodecError::Invalid(_, _))
    ));

    // A hybrid certificate with an empty fallback part is rejected by both
    // verification and prove.
    let Certificate::HybridNotarize(ref n_part, _) = hybrid_notarize else {
        panic!("certificate must be HybridNotarize");
    };
    let empty_fb_hybrid = Certificate::HybridNotarize(n_part.clone(), empty_fb);
    assert!(!verifier.verify_certificate(&mut rng, s1, &empty_fb_hybrid, &Sequential));
    assert!(prover.prove(empty_fb_hybrid).is_none());

    // Overlapping signers in HybridNotarize are rejected even when distinct signers reach quorum.
    let dup_fb_0 = schemes[0].fallback.sign(s1).unwrap();
    let dup_fb_2 = schemes[2].fallback.sign(s1).unwrap();
    let dup_fb_cert = individual::Certificate::new(
        Signers::new(4, [dup_fb_0.signer, dup_fb_2.signer]).unwrap(),
        vec![dup_fb_0.signature, dup_fb_2.signature],
    );
    let dup_hybrid = Certificate::HybridNotarize(n_part.clone(), dup_fb_cert);
    assert!(!verifier.verify_certificate(&mut rng, s1, &dup_hybrid, &Sequential));
    let dup_hybrid_light = prover.prove(dup_hybrid).unwrap();
    assert!(!light.verify_certificate(&mut rng, s1, &dup_hybrid_light, &Sequential));

    // Overlapping signers in HybridDecision are also rejected even when distinct signers reach
    // quorum.
    let f1 = Subject::Finalize { proposal: &p1 };
    let q0 = schemes[0].sign_after(f1, 0).unwrap();
    let q1 = schemes[1].sign_after(f1, 0).unwrap();
    let q_part = verifier
        .decision
        .assemble(
            non_empty![
                Attestation {
                    signer: q0.signer,
                    signature: match q0.signature.get().unwrap() {
                        Proof::Decision(v) => v.clone().into(),
                        other => panic!("vote must be Proof::Decision, got {other:?}"),
                    },
                },
                Attestation {
                    signer: q1.signer,
                    signature: match q1.signature.get().unwrap() {
                        Proof::Decision(v) => v.clone().into(),
                        other => panic!("vote must be Proof::Decision, got {other:?}"),
                    },
                },
            ],
            &Sequential,
        )
        .unwrap();
    let fb_f1_1 = schemes[1].fallback.sign(f1).unwrap();
    let fb_f1_2 = schemes[2].fallback.sign(f1).unwrap();
    let overlap_fb = individual::Certificate::new(
        Signers::new(4, [fb_f1_1.signer, fb_f1_2.signer]).unwrap(),
        vec![fb_f1_1.signature, fb_f1_2.signature],
    );
    let overlap_quasi = Certificate::HybridDecision(q_part, overlap_fb);
    assert!(!verifier.verify_certificate(&mut rng, f1, &overlap_quasi, &Sequential));
    let overlap_quasi_light = prover.prove(overlap_quasi).unwrap();
    assert!(!light.verify_certificate(&mut rng, f1, &overlap_quasi_light, &Sequential));

    // One-time votes must share one slot, and that slot must lie inside the
    // layout's capacity.
    let p_other = proposal(2);
    let s_other = Subject::Notarize { proposal: &p_other };
    let v1_slot1 = schemes[1].sign_after(s_other, 0).unwrap();
    assert_eq!(
        verifier
            .assemble(non_empty![v0.clone(), v1_slot1, v2.clone()], &Sequential)
            .unwrap_err(),
        AssemblyError::RecoveryFailed
    );
    let Proof::Notarize(mut oob_vote) = v0.signature.get().unwrap().clone() else {
        panic!("vote must be Proof::Notarize");
    };
    oob_vote.slot = u32::try_from(NotarizeLayout::SLOTS).unwrap();
    let oob_att = Attestation::<Scheme<ed25519::PublicKey, TestWots, ed25519::PrivateKey>> {
        signer: v0.signer,
        signature: Proof::Notarize(oob_vote).into(),
    };
    assert_eq!(
        verifier
            .assemble(non_empty![oob_att, v1.clone(), v2.clone()], &Sequential)
            .unwrap_err(),
        AssemblyError::MalformedSignature(v0.signer)
    );

    // Assembly rejects mixed and out-of-range Decision slots, then unknown signers, undecodable
    // signatures, and sub-quorum inputs.
    let p3 = proposal(3);
    let f3 = Subject::Finalize { proposal: &p3 };
    let d1_slot4 = schemes[1].sign_after(f3, 0).unwrap();
    assert_eq!(
        verifier
            .assemble(non_empty![q0.clone(), d1_slot4, v2.clone()], &Sequential)
            .unwrap_err(),
        AssemblyError::RecoveryFailed
    );
    let Proof::Decision(mut oob_dec) = q0.signature.get().unwrap().clone() else {
        panic!("vote must be Proof::Decision");
    };
    oob_dec.slot = u32::try_from(DecisionLayout::SLOTS).unwrap();
    let oob_dec_att = Attestation::<WotsScheme> {
        signer: q0.signer,
        signature: Proof::Decision(oob_dec).into(),
    };
    assert_eq!(
        verifier
            .assemble(non_empty![oob_dec_att], &Sequential)
            .unwrap_err(),
        AssemblyError::MalformedSignature(q0.signer)
    );
    let unknown_att = Attestation::<WotsScheme> {
        signer: Participant::new(4),
        signature: v0.signature.clone(),
    };
    assert_eq!(
        verifier
            .assemble(non_empty![unknown_att], &Sequential)
            .unwrap_err(),
        AssemblyError::UnknownSigner(Participant::new(4))
    );

    // Overwrite the slot, which follows the signer and the tag, so the vote no longer decodes.
    let mut bad_proof_wire = v0.encode_mut();
    let slot_offset = v0.signer.encode_size() + 1;
    bad_proof_wire[slot_offset..slot_offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    let undecodable_att = Attestation::<WotsScheme>::decode(bad_proof_wire.freeze()).unwrap();
    assert_eq!(
        verifier
            .assemble(non_empty![undecodable_att], &Sequential)
            .unwrap_err(),
        AssemblyError::MalformedSignature(v0.signer)
    );
    assert_eq!(
        verifier
            .assemble(non_empty![v0.clone(), v1.clone()], &Sequential)
            .unwrap_err(),
        AssemblyError::InsufficientAttestations(3, 2)
    );

    // Tampering with either the checkpoint's roster digest or the carried
    // roster under an unchanged checkpoint rejects light fallback proofs.
    let mut bad_cp = cp;
    let mut raw = [0u8; 32];
    raw.copy_from_slice(bad_cp.roster.as_ref());
    raw[0] ^= 0xff;
    bad_cp.roster = Blake3Digest::from(raw);
    let bad_light =
        LightVerifier::<ed25519::PublicKey, TestWots, ed25519::PublicKey>::new(NS, EPOCH, bad_cp)
            .unwrap();
    let fb_hybrid = verifier
        .assemble(non_empty![v0.clone(), v2.clone(), v3.clone()], &Sequential)
        .unwrap();
    let fb_hybrid_light = prover.prove(fb_hybrid.clone()).unwrap();
    assert!(light.verify_certificate(&mut rng, s1, &fb_hybrid_light, &Sequential));
    assert!(!bad_light.verify_certificate(&mut rng, s1, &fb_hybrid_light, &Sequential));

    // A roster from another committee fails against the unchanged checkpoint.
    let other_committee =
        fixture::<TestWots, ed25519::PrivateKey, _>(&mut TestRng::new(92), NS, EPOCH, 4, 0, 0);
    let swapped_roster_light = match fb_hybrid_light.clone() {
        Certificate::HybridNotarize(n_lc, fb_proof) => Certificate::HybridNotarize(
            n_lc,
            fallback::Proof::new(
                other_committee.verifier.fallback.roster().clone(),
                fb_proof.certificate().clone(),
            )
            .unwrap(),
        ),
        other => panic!("light certificate must be HybridNotarize, got {other:?}"),
    };
    assert!(!light.verify_certificate(&mut rng, s1, &swapped_roster_light, &Sequential));

    // Mixed batch verification returns an independent verdict per entry,
    // including when one inner signature is corrupted while slot, shape, and
    // fallback remain valid.
    let p2 = proposal(2);
    let s2 = Subject::Notarize { proposal: &p2 };
    let t2 = timeout(2);
    let q_votes: Vec<_> = schemes[..3]
        .iter()
        .map(|s| s.sign_after(t2, 0).unwrap())
        .collect();
    let pure_quasi = verifier
        .assemble(non_empty![@q_votes], &Sequential)
        .unwrap();
    assert!(matches!(pure_quasi, Certificate::Decision(_)));
    let pure_quasi_light = prover.prove(pure_quasi.clone()).unwrap();

    // Corrupt one signature inside the Notarize part and one inside the Decision
    // part without altering their slot or signer bitmap.
    let corrupted_notarize = match hybrid_notarize.clone() {
        Certificate::HybridNotarize(n_cert, f_cert) => {
            let mut sigs = n_cert.signatures().to_vec();
            let mut wire = sigs[0].encode_mut();
            let last = wire.len() - 1;
            wire[last] ^= 0x01;
            sigs[0] = DecodeExt::decode(wire.freeze()).unwrap();
            let bad_n = wots_consensus::Certificate::new(n_cert.signers().clone(), sigs);
            Certificate::HybridNotarize(bad_n, f_cert)
        }
        other => panic!("certificate must be HybridNotarize, got {other:?}"),
    };
    let corrupted_notarize_light = prover.prove(corrupted_notarize.clone()).unwrap();
    let corrupted_quasi = match pure_quasi.clone() {
        Certificate::Decision(q_cert) => {
            let mut sigs = q_cert.signatures().to_vec();
            let mut wire = sigs[0].encode_mut();
            let last = wire.len() - 1;
            wire[last] ^= 0x01;
            sigs[0] = DecodeExt::decode(wire.freeze()).unwrap();
            let bad_q = quasi_consensus::Certificate::new(q_cert.signers().clone(), sigs);
            Certificate::Decision(bad_q)
        }
        other => panic!("certificate must be Decision, got {other:?}"),
    };
    let corrupted_quasi_light = prover.prove(corrupted_quasi.clone()).unwrap();

    // Corrupt the fallback signature inside a hybrid certificate while keeping
    // the one-time part valid.
    let corrupted_fb_hybrid = match hybrid_notarize.clone() {
        Certificate::HybridNotarize(n_cert, f_cert) => {
            let mut sigs = f_cert.signatures().to_vec();
            let mut wire = sigs[0].encode_mut();
            let last = wire.len() - 1;
            wire[last] ^= 0x01;
            sigs[0] = DecodeExt::decode(wire.freeze()).unwrap();
            let bad_fb = individual::Certificate::new(f_cert.signers().clone(), sigs);
            Certificate::HybridNotarize(n_cert, bad_fb)
        }
        other => panic!("certificate must be HybridNotarize, got {other:?}"),
    };
    let corrupted_fb_hybrid_light = prover.prove(corrupted_fb_hybrid.clone()).unwrap();

    // Each verifier returns one independent verdict per entry.
    let full_results = verifier.verify_certificates(
        &mut rng,
        &[
            (s1, &hybrid_notarize),
            (s1, &corrupted_notarize),
            (t2, &pure_quasi),
            (t2, &corrupted_quasi),
            (s1, &fb_hybrid),
            (s1, &corrupted_fb_hybrid),
        ],
        &Sequential,
    );
    assert_eq!(full_results, vec![true, false, true, false, true, false]);
    let light_results = light.verify_certificates(
        &mut rng,
        &[
            (s1, &hybrid_notarize_light),
            (s1, &corrupted_notarize_light),
            (t2, &pure_quasi_light),
            (t2, &corrupted_quasi_light),
            (s1, &fb_hybrid_light),
            (s1, &corrupted_fb_hybrid_light),
        ],
        &Sequential,
    );
    assert_eq!(light_results, vec![true, false, true, false, true, false]);

    // A failed optimistic assembly returns results for every pending vote,
    // including fallback votes. An out-of-epoch subject marks every pending
    // signer invalid.
    let bad_v0 = Attestation {
        signer: v0.signer,
        signature: schemes[0].sign_after(s2, 0).unwrap().signature,
    };
    let opt_err = verifier
        .optimistic_assemble(
            &mut rng,
            s1,
            vec![bad_v0, v3.clone()],
            [&v1, &v2],
            &Sequential,
        )
        .unwrap_err();
    assert_eq!(opt_err.invalid, vec![v0.signer]);
    assert_eq!(opt_err.verified.len(), 1);
    assert_eq!(opt_err.verified[0].signer, v3.signer);

    // An out-of-epoch subject marks every pending signer invalid.
    let wrong_epoch = Subject::<Hash>::Nullify {
        round: Round::new(EPOCH.next(), View::new(1)),
    };
    let epoch_err = verifier
        .optimistic_assemble(
            &mut rng,
            wrong_epoch,
            vec![v0.clone(), v3.clone()],
            empty(),
            &Sequential,
        )
        .unwrap_err();
    assert!(epoch_err.verified.is_empty());
    assert_eq!(epoch_err.invalid, vec![v0.signer, v3.signer]);

    // A pending one-time vote replaces one fallback vote in HybridNotarize(1, 2)
    // to form HybridNotarize(2, 1). Only 2 validators registered Notarize roots,
    // so it cannot shrink further.
    assert!(verifier.is_shrinkable(s1, &fb_hybrid));
    let (shrunk_fb, invalid) =
        verifier.shrink(&mut rng, s1, fb_hybrid, vec![v1], empty(), &Sequential);
    assert!(invalid.is_empty());
    let Certificate::HybridNotarize(ref shrunk_n, ref shrunk_f) = shrunk_fb else {
        panic!("certificate must be HybridNotarize");
    };
    assert_eq!(shrunk_n.signers().count(), 2);
    assert_eq!(shrunk_f.signers().count(), 1);
    assert!(!verifier.is_shrinkable(s1, &shrunk_fb));
    assert!(verifier.verify_certificate(&mut rng, s1, &shrunk_fb, &Sequential));

    // Past the 4-view layout (view 5 > 4), an exact quorum of fallback votes
    // does not shrink.
    let s5 = timeout(5);
    let fb5_votes: Vec<_> = schemes[..3]
        .iter()
        .map(|s| s.sign_after(s5, 0).unwrap())
        .collect();
    let fb5_cert = verifier
        .assemble(non_empty![@fb5_votes], &Sequential)
        .unwrap();
    assert!(!verifier.is_shrinkable(s5, &fb5_cert));
    let (after_noop, inv_noop) = verifier.shrink(
        &mut rng,
        s5,
        fb5_cert.clone(),
        empty(),
        empty(),
        &Sequential,
    );
    assert!(inv_noop.is_empty());
    assert_eq!(after_noop, fb5_cert);

    // Without registered one-time roots, an exact quorum of fallback votes
    // cannot shrink.
    let zero_fx = fixture::<TestWots, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, 4, 0, 0);
    let z_votes: Vec<_> = zero_fx.schemes[..3]
        .iter()
        .map(|s| s.sign_after(s1, 0).unwrap())
        .collect();
    let z_cert = zero_fx
        .verifier
        .assemble(non_empty![@z_votes], &Sequential)
        .unwrap();
    assert!(!zero_fx.verifier.is_shrinkable(s1, &z_cert));

    // Registering only the other role does not make a Notarize fallback quorum
    // shrinkable.
    let quasi_only_fx = fixture::<TestWots, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, 4, 0, 4);
    let qo_votes: Vec<_> = quasi_only_fx.schemes[..3]
        .iter()
        .map(|s| s.sign_after(s1, 0).unwrap())
        .collect();
    let qo_cert = quasi_only_fx
        .verifier
        .assemble(non_empty![@qo_votes], &Sequential)
        .unwrap();
    assert!(!quasi_only_fx.verifier.is_shrinkable(s1, &qo_cert));

    // A maximally populated overlapping hybrid decodes under the committee
    // config, fails decode under a smaller config, and fails verification.
    let full_fx = fixture::<TestWots, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, 4, 4, 4);
    let all_n: Vec<_> = full_fx
        .schemes
        .iter()
        .map(
            |s| match s.sign_after(s1, 0).unwrap().signature.get().unwrap() {
                Proof::Notarize(v) => v.clone(),
                other => panic!("vote must be Proof::Notarize, got {other:?}"),
            },
        )
        .collect();
    let all_fb: Vec<_> = full_fx
        .schemes
        .iter()
        .map(|s| s.fallback.sign(s1).unwrap().signature)
        .collect();
    let all_signers = Signers::new(4, (0..4).map(Participant::new)).unwrap();
    let max_hybrid: WotsCertificate = Certificate::HybridNotarize(
        wots_consensus::Certificate::new(all_signers.clone(), all_n),
        individual::Certificate::new(all_signers, all_fb),
    );
    let max_wire = max_hybrid.encode();
    assert!(max_wire.len() <= WotsScheme::max_certificate_size(4));
    let decoded = WotsCertificate::decode_cfg(
        max_wire.clone(),
        &full_fx.verifier.certificate_codec_config(),
    )
    .unwrap();
    assert!(
        !full_fx
            .verifier
            .verify_certificate(&mut rng, s1, &decoded, &Sequential)
    );
    assert!(WotsCertificate::decode_cfg(max_wire, &3).is_err());

    // Size bounds match their declared saturating sums at u32::MAX participants.
    let slh_notarize = EngineOf::<SlhSuite>::max_certificate_size::<ed25519::PublicKey>(u32::MAX);
    let slh_quasi = cert::QuorumVerifier::<
        ed25519::PublicKey,
        <SlhSuite as Suite>::Decision,
        <SlhSuite as Suite>::DecisionLayout,
    >::max_certificate_size(u32::MAX);
    let slh_fb =
        Fallback::<ed25519::PublicKey, SlhPrivateKey<SlhDsaSha2_128s>>::max_certificate_size(
            u32::MAX,
        );
    assert_eq!(
        SlhScheme::max_certificate_size(u32::MAX),
        1usize.saturating_add(max(slh_notarize, slh_quasi).saturating_add(slh_fb))
    );
    let slh_light_n =
        EngineOf::<SlhSuite>::max_light_certificate_size::<ed25519::PublicKey>(u32::MAX);
    let slh_light_q = cert::LightVerifier::<
        ed25519::PublicKey,
        <SlhSuite as Suite>::Decision,
        <SlhSuite as Suite>::DecisionLayout,
    >::max_certificate_size(u32::MAX);
    let slh_light_fb =
        fallback::Proof::<ed25519::PublicKey, SlhPublicKey<SlhDsaSha2_128s>>::max_encode_size(
            u32::MAX,
        );
    assert_eq!(
        SlhLight::max_certificate_size(u32::MAX),
        1usize.saturating_add(max(slh_light_n, slh_light_q).saturating_add(slh_light_fb))
    );
    assert!(Notarization::<SlhScheme, Hash>::max_encode_size(u32::MAX) > 0);
}

/// Checks that AttributableReporter drops valid votes and valid fault proofs
/// from non-attributable QUASI schemes and forwards certificates.
#[test]
fn reporter_drops_votes_and_forwards_certificates() {
    // Both suites report non-attributable.
    assert!(!WotsScheme::is_attributable());
    assert!(!Scheme::<ed25519::PublicKey, TestSugar, ed25519::PrivateKey>::is_attributable());

    // Build a committee and an attributable reporter wrapping a collecting sink.
    let mut rng = TestRng::new(66);
    let Fixture {
        schemes, verifier, ..
    } = fixture::<TestWots, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, 4, 4, 4);
    let collector = Collector::default();
    let mut reporter = AttributableReporter::new(
        TestRng::new(67),
        verifier.clone(),
        collector.clone(),
        Sequential,
        true,
    );

    // Sign a quorum of Notarize votes and assemble their certificate.
    let p1 = proposal(1);
    let alt_p1 = Proposal::new(p1.round, p1.parent, Hash::from([0xee; 32]));
    let votes: Vec<_> = schemes
        .iter()
        .map(|s| Notarize::sign(s, p1.clone()).unwrap())
        .collect();
    let cert = Notarization::from_notarizes(&verifier, non_empty![@&votes], &Sequential).unwrap();

    // Build two cryptographically valid conflicting fallback votes from signer 0 so verification
    // passes and only the non-attributable filter drops the fault proof.
    let fb_v0 = Notarize {
        proposal: p1.clone(),
        attestation: fallback_attestation(&schemes[0], Subject::Notarize { proposal: &p1 }),
    };
    let fb_alt_v0 = Notarize {
        proposal: alt_p1.clone(),
        attestation: fallback_attestation(&schemes[0], Subject::Notarize { proposal: &alt_p1 }),
    };
    let conflict = ConflictingNotarize::new(fb_v0, fb_alt_v0);
    assert!(conflict.verify(&mut rng, &verifier, &Sequential));

    // Only the certificate should reach the inner reporter.
    reporter.report(Activity::Notarize(votes[0].clone()));
    reporter.report(Activity::ConflictingNotarize(conflict));
    reporter.report(Activity::Notarization(cert));
    assert_eq!(*collector.0.lock(), vec!["notarization"]);
}

/// Checks lazy framing of every Proof tag with SLH-DSA fallback, and that
/// peek_size and decode reject unknown tags.
#[test]
fn lazy_framing_slh_dsa_fallback_and_unknown_tag_rejection() {
    // The largest proof is the 1-byte tag plus one 7,856-byte SLH-DSA-SHA2-128s signature.
    assert_eq!(SlhProof::MAX_ENCODE_SIZE, 1 + 7_856);

    // Produce one sample proof for each tag using SLH-DSA as the stateless fallback.
    let mut rng = TestRng::new(77);
    let Fixture {
        schemes, verifier, ..
    } = fixture::<SlhSuite, SlhPrivateKey<SlhDsaSha2_128s>, _>(&mut rng, NS, EPOCH, 5, 5, 5);
    let notarize_sample = schemes[0]
        .sign_after(
            Subject::Notarize {
                proposal: &proposal(1),
            },
            0,
        )
        .unwrap()
        .signature
        .get()
        .unwrap()
        .clone();
    let quasi_sample = schemes[0]
        .sign_after(timeout(1), 0)
        .unwrap()
        .signature
        .get()
        .unwrap()
        .clone();
    let fallback_sample = schemes[0]
        .sign_after(timeout(5), 0)
        .unwrap()
        .signature
        .get()
        .unwrap()
        .clone();
    assert!(matches!(fallback_sample, Proof::Fallback(_)));

    // Every tag frames and decodes to its exact encoding.
    let samples = [notarize_sample, quasi_sample, fallback_sample];
    for proof in &samples {
        let encoded = proof.encode();
        assert_eq!(SlhProof::peek_size(&encoded, &()).unwrap(), encoded.len());
        assert_eq!(SlhProof::decode(encoded).unwrap(), *proof);
    }

    // Tag 3 is unknown to both peek_size and decode.
    let bad = Bytes::from_static(&[3u8; 32]);
    assert!(matches!(
        SlhProof::peek_size(&bad, &()),
        Err(CodecError::InvalidEnum(3))
    ));
    assert!(matches!(
        SlhProof::decode(bad),
        Err(CodecError::InvalidEnum(3))
    ));

    // Tag 5 is unknown to Certificate decoding.
    let bad_cert = Bytes::from_static(&[5u8; 32]);
    assert!(matches!(
        <SlhScheme as Verifier>::Certificate::decode_cfg(
            bad_cert,
            &verifier.certificate_codec_config(),
        ),
        Err(CodecError::InvalidEnum(5))
    ));

    // A fallback vote also round-trips inside a Vote.
    let v = Nullify::sign::<Hash>(&schemes[0], Round::new(EPOCH, View::new(20))).unwrap();
    let vote: Vote<SlhScheme, Hash> = Vote::Nullify(v.clone());
    let decoded = Vote::<SlhScheme, Hash>::decode(vote.encode()).unwrap();
    assert_eq!(decoded.encode(), vote.encode());
    assert!(v.verify::<_, Hash>(&mut rng, &verifier, &Sequential));
}

/// Checks exact full and light certificate sizes for Wots at n = 100 and
/// Sugar at n = 96, and validates large-layout committees.
#[test]
fn large_committees_end_to_end_and_exact_sizes() {
    // Wots at n = 100 (n = 3f + 1) with W512 Notarize and Q1
    // Finalize/Nullify over HEIGHT = 0 layouts.
    type Wots100 = Wots<WotsCBlake3W512, NotarizeLayout, QuasiBlake3Q1, DecisionLayout>;
    let mut rng = TestRng::new(88);
    let wots_fix = fixture::<Wots100, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, 100, 100, 100);
    let wots_prover = wots_fix.verifier.prover(&Sequential).unwrap();
    let wots_cp = wots_prover.checkpoint();
    assert_eq!(wots_cp.encode().len(), 100);
    let wots_lv =
        LightVerifier::<ed25519::PublicKey, Wots100, ed25519::PublicKey>::new(NS, EPOCH, wots_cp)
            .unwrap();

    // A Notarize quorum of 67 costs 1 tag byte, a 21-byte bitmap, and 244 bytes per W512 vote.
    // The light proof adds 3,442 bytes for signer metadata and the shared chunk path.
    let p1 = proposal(1);
    let n_atts: Vec<_> = wots_fix.schemes[..67]
        .iter()
        .map(|s| {
            s.sign_after(Subject::Notarize { proposal: &p1 }, 0)
                .unwrap()
        })
        .collect();
    let n_cert = wots_fix
        .verifier
        .assemble(non_empty![@n_atts], &Sequential)
        .unwrap();
    assert_eq!(n_cert.encode().len(), 1 + 21 + 67 * 244);
    let n_light = wots_prover.prove(n_cert).unwrap();
    assert_eq!(n_light.encode().len(), 1 + 21 + 67 * 244 + 3_442);
    assert!(wots_lv.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &p1 },
        &n_light,
        &Sequential
    ));

    // A Finalize quorum of 67 costs 1 tag byte, a 21-byte bitmap, and 36 bytes per Q1 vote.
    let f_atts: Vec<_> = wots_fix.schemes[..67]
        .iter()
        .map(|s| {
            s.sign_after(Subject::Finalize { proposal: &p1 }, 0)
                .unwrap()
        })
        .collect();
    let f_cert = wots_fix
        .verifier
        .assemble(non_empty![@f_atts], &Sequential)
        .unwrap();
    assert_eq!(f_cert.encode().len(), 1 + 21 + 67 * 36);
    let f_light = wots_prover.prove(f_cert).unwrap();

    // The 8-root QUASI layout carries 3 upper chunk siblings (32 B more than
    // the 2 siblings of the 4-root Notarize layout).
    assert_eq!(f_light.encode().len(), 1 + 21 + 67 * 36 + 3_474);
    assert!(wots_lv.verify_certificate(
        &mut rng,
        Subject::Finalize { proposal: &p1 },
        &f_light,
        &Sequential
    ));

    // Sugar at n = 96 (g = 3) with S3W1024 Notarize and Q1
    // Finalize/Nullify.
    type Sugar96 = Sugar<SugarBlake3S3W1024, NotarizeLayout, QuasiBlake3Q1, DecisionLayout>;
    let sugar_fix = fixture::<Sugar96, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, 96, 96, 96);
    let sugar_prover = sugar_fix.verifier.prover(&Sequential).unwrap();
    let sugar_lv = LightVerifier::<ed25519::PublicKey, Sugar96, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        sugar_prover.checkpoint(),
    )
    .unwrap();

    // A Sugar Notarize quorum of 65 costs 1 tag byte, a 20-byte bitmap, and 148 bytes per
    // S3W1024 vote, plus 3,378 bytes for the light proof.
    let s_atts: Vec<_> = sugar_fix.schemes[..65]
        .iter()
        .map(|s| {
            s.sign_after(Subject::Notarize { proposal: &p1 }, 0)
                .unwrap()
        })
        .collect();
    let s_cert = sugar_fix
        .verifier
        .assemble(non_empty![@s_atts], &Sequential)
        .unwrap();
    assert_eq!(s_cert.encode().len(), 1 + 20 + 65 * 148);
    let s_light = sugar_prover.prove(s_cert).unwrap();
    assert_eq!(s_light.encode().len(), 1 + 20 + 65 * 148 + 3_378);
    assert!(sugar_lv.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &p1 },
        &s_light,
        &Sequential
    ));

    // Layouts with 4,096 Notarize slots and 8,192 Decision slots validate at n = 100, 96, 63,
    // and 62.
    assert!(
        Wots::<WotsCBlake3W512, TreeLayout<4096, 0>, QuasiBlake3Q1, TreeLayout<8192, 0>>::validate(
            NZU32!(100)
        )
        .is_ok()
    );
    assert!(
        Sugar::<
            SugarBlake3S3W1024,
            TreeLayout<4096, 0>,
            QuasiBlake3Q1,
            TreeLayout<8192, 0>,
        >::validate(NZU32!(96))
        .is_ok()
    );
    assert!(
        Sugar::<
            SugarBlake3S3W1024,
            TreeLayout<4096, 0>,
            QuasiBlake3Q2,
            TreeLayout<8192, 0>,
        >::validate(NZU32!(63))
        .is_ok()
    );
    assert!(
        Sugar::<
            SugarBlake3S2W1024,
            TreeLayout<4096, 0>,
            QuasiBlake3Q2,
            TreeLayout<8192, 0>,
        >::validate(NZU32!(62))
        .is_ok()
    );
}

/// Checks that [Prover::new] builds a prover from public registrations alone, that
/// [LightVerifier] and [Scheme] expose matching metadata and checkpoints, and that
/// [Certificate] accessors and batched light verification work across all signing paths.
#[rstest]
// WOTS+C Notarize over a 4-validator N3f1 committee.
#[case::wots(PhantomData::<TestWots>, 4)]
// Salted Sugar-QUASI Notarize over a 6-validator g = 3 committee.
#[case::sugar(PhantomData::<TestSugar>, 6)]
fn standalone_prover_and_light_helpers<S: Suite>(#[case] _suite: PhantomData<S>, #[case] n: u32) {
    // Generate sorted committee keys and full registrations for every role.
    let mut rng = TestRng::new(900 + u64::from(n));
    let committee = Committee::<S, ed25519::PrivateKey>::new(&mut rng, n, n, n);

    // Construct a prover from public registrations alone, without naming a signing key type.
    let prover = Prover::<ed25519::PublicKey, S, ed25519::PublicKey>::new(
        committee.registrations.clone(),
        &Sequential,
    )
    .expect("public registrations must build a prover");
    let cloned = prover.clone();
    assert_eq!(prover.checkpoint(), cloned.checkpoint());
    assert_eq!(
        prover.checkpoint().roster,
        roster_commitment::<S>(prover.roster())
    );

    // Open a full verifier, check its epoch, and compare its prover checkpoint with the
    // standalone prover.
    let verifier = Scheme::<ed25519::PublicKey, S, ed25519::PrivateKey>::verifier(
        NS,
        EPOCH,
        committee.registrations.clone(),
    )
    .expect("verifier must open");
    assert_eq!(verifier.epoch(), EPOCH);
    assert_eq!(
        verifier.prover(&Sequential).unwrap().checkpoint(),
        prover.checkpoint()
    );

    // Open the light verifier from the checkpoint and check its stored metadata.
    let light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        prover.checkpoint(),
    )
    .expect("light verifier must open");
    assert_eq!(light.epoch(), EPOCH);
    assert_eq!(light.checkpoint(), prover.checkpoint());

    // Open per-validator signers to produce a quorum on each signing path.
    let signers: Vec<_> = committee
        .keys
        .into_iter()
        .map(|keys| {
            Scheme::<ed25519::PublicKey, S, ed25519::PrivateKey>::signer(
                NS,
                EPOCH,
                committee.registrations.clone(),
                keys,
            )
            .expect("signer must open")
        })
        .collect();
    let quorum: usize = Widen::widen(N3f1::quorum(NonZeroU32::new(n).unwrap()));

    // Assemble and prove a pure one-time Notarize certificate at view 1.
    let p1 = proposal(1);
    let notarize_sub = Subject::Notarize { proposal: &p1 };
    let n_votes: Vec<_> = signers[..quorum]
        .iter()
        .map(|s| s.sign_after(notarize_sub, 0).unwrap())
        .collect();
    let n_cert: FullCertificate<S, ed25519::PublicKey> = verifier
        .assemble(non_empty![@n_votes], &Sequential)
        .unwrap();
    assert!(
        n_cert.notarize().is_some() && n_cert.decision().is_none() && n_cert.fallback().is_none()
    );
    let n_light = prover.prove(n_cert).unwrap();
    assert!(
        n_light.notarize().is_some()
            && n_light.decision().is_none()
            && n_light.fallback().is_none()
    );

    // Assemble and prove a pure Deterministic QUASI decision certificate at view 1.
    let decision_sub = timeout(1);
    let d_votes: Vec<_> = signers[..quorum]
        .iter()
        .map(|s| s.sign_after(decision_sub, 0).unwrap())
        .collect();
    let d_cert: FullCertificate<S, ed25519::PublicKey> = verifier
        .assemble(non_empty![@d_votes], &Sequential)
        .unwrap();
    assert!(
        d_cert.notarize().is_none() && d_cert.decision().is_some() && d_cert.fallback().is_none()
    );
    let d_light = prover.prove(d_cert).unwrap();
    assert!(
        d_light.notarize().is_none()
            && d_light.decision().is_some()
            && d_light.fallback().is_none()
    );

    // Assemble and prove a stateless fallback certificate past the one-time window at view 10.
    let fb_sub = timeout(10);
    let fb_votes: Vec<_> = signers[..quorum]
        .iter()
        .map(|s| s.sign_after(fb_sub, 0).unwrap())
        .collect();
    let fb_cert: FullCertificate<S, ed25519::PublicKey> = verifier
        .assemble(non_empty![@fb_votes], &Sequential)
        .unwrap();
    assert!(
        fb_cert.notarize().is_none()
            && fb_cert.decision().is_none()
            && fb_cert.fallback().is_some()
    );
    let fb_light = prover.prove(fb_cert).unwrap();
    assert!(
        fb_light.notarize().is_none()
            && fb_light.decision().is_none()
            && fb_light.fallback().is_some()
    );

    // Batch-verify all three valid certificates alongside a mismatched subject.
    assert_eq!(
        light.verify_certificates(
            &mut rng,
            &[
                (notarize_sub, &n_light),
                (decision_sub, &d_light),
                (fb_sub, &fb_light),
                (timeout(2), &d_light),
            ],
            &Sequential,
        ),
        [true, true, true, false]
    );
}

#[cfg(feature = "arbitrary")]
mod conformance {
    use super::*;
    use commonware_codec::conformance::CodecConformance;
    use commonware_conformance::conformance_tests;
    use commonware_cryptography_quasi::consensus::VoteSignature as QuasiVoteSignature;
    use commonware_cryptography_wots_c::consensus::VoteSignature as WotsVoteSignature;

    type WotsVote = WotsVoteSignature<WotsCBlake3W16, NotarizeLayout>;
    type SugarVote = QuasiVoteSignature<SugarBlake3S3W1024, NotarizeLayout>;
    type DecisionVote = QuasiVoteSignature<QuasiBlake3Q1, DecisionLayout>;

    type WotsConfSuite = Wots<WotsCBlake3W16, NotarizeLayout, QuasiBlake3Q1, DecisionLayout>;
    type SugarConfSuite = Sugar<SugarBlake3S3W1024, NotarizeLayout, QuasiBlake3Q1, DecisionLayout>;

    type WotsScheme = Scheme<ed25519::PublicKey, WotsConfSuite, ed25519::PrivateKey>;
    type SugarScheme = Scheme<ed25519::PublicKey, SugarConfSuite, ed25519::PrivateKey>;
    type WotsCertificate = <WotsScheme as Verifier>::Certificate;
    type SugarCertificate = <SugarScheme as Verifier>::Certificate;
    type WotsLightCertificate =
        LightCertificate<ed25519::PublicKey, WotsConfSuite, ed25519::PublicKey>;
    type SugarLightCertificate =
        LightCertificate<ed25519::PublicKey, SugarConfSuite, ed25519::PublicKey>;

    conformance_tests! {
        CodecConformance<Checkpoint<Hash>>,
        CodecConformance<Proof<WotsVote, DecisionVote, ed25519::Signature>>,
        CodecConformance<Proof<SugarVote, DecisionVote, ed25519::Signature>>,
        CodecConformance<WotsCertificate>,
        CodecConformance<SugarCertificate>,
        CodecConformance<WotsLightCertificate>,
        CodecConformance<SugarLightCertificate>,
    }
}
