use super::*;
use crate::{
    simplex::{
        scheme::{Namespace, wots_c},
        types::{Finalize, Notarize, Nullify, Proposal, Vote},
    },
    types::{Round, View},
};
use bytes::Bytes;
use commonware_codec::{Decode, DecodeExt, Encode, EncodeSize, Error, MaxEncodeSize};
use commonware_cryptography::{
    Blake3, Hasher, Sha3_256, Sha256, Signer, Verifier as _,
    certificate::{
        AssemblyError, Attestation, Attester, Signer as _, Signers, StatefulSigner as _, Verifier,
        mocks::Fixture,
    },
    ed25519,
    sha256::Digest as Hash,
};
use commonware_cryptography_slh_dsa::{PrivateKey, PublicKey as SlhPublicKey, SlhDsaSha2_128s};
use commonware_cryptography_wots_c::{
    TreeLayout, WotsCBlake3W16, WotsCSha3W16, WotsCSha256W16, consensus::EpochTree,
};
use commonware_parallel::Sequential;
use commonware_utils::{NZUsize, Participant, TestRng, non_empty, ordered::Map, test_rng};
use core::{marker::PhantomData, slice::from_ref};
use rstest::rstest;

type Layout = TreeLayout<2, 3>;
type TestScheme = Scheme<ed25519::PublicKey, WotsCBlake3W16, Layout, ed25519::PrivateKey>;
type Light = LightVerifier<ed25519::PublicKey, WotsCBlake3W16, Layout, ed25519::PublicKey>;

/// A nonzero epoch shared by the registered trees and signed rounds.
const EPOCH: Epoch = Epoch::new(7);

/// The application namespace shared by the full and light verifiers.
const NS: &[u8] = b"simplex-fallback-test";

fn committee(policy: Policy) -> Fixture<TestScheme> {
    fixture(&mut TestRng::new(41), NS, EPOCH, policy, 4, 4)
}

/// Builds a 4-validator committee where only `registered` members have WOTS+C roots.
fn partial_committee(policy: Policy, registered: u32) -> Fixture<TestScheme> {
    fixture(&mut TestRng::new(41), NS, EPOCH, policy, 4, registered)
}

/// Builds a pure WOTS+C certificate from attested WOTS+C votes.
fn wots_certificate(
    n: u32,
    votes: &[Attestation<TestScheme>],
) -> consensus::Certificate<WotsCBlake3W16, Layout> {
    consensus::Certificate::new(
        Signers::new(n, votes.iter().map(|a| a.signer)).unwrap(),
        votes
            .iter()
            .map(|a| match a.signature.get().unwrap() {
                Proof::Wots(s) => s.clone(),
                Proof::Fallback(_) => unreachable!("vote signature must be WOTS+C"),
            })
            .collect(),
    )
}

fn timeout(view: u64) -> Subject<'static, Hash> {
    Subject::Nullify {
        round: Round::new(EPOCH, View::new(view)),
    }
}

fn proposal(view: u64) -> Proposal<Hash> {
    Proposal::new(
        Round::new(EPOCH, View::new(view)),
        View::new(view - 1),
        Hash([1; 32]),
    )
}

/// Signs `subject` directly with `scheme`'s stateless fallback key.
fn fallback_attestation(
    scheme: &TestScheme,
    subject: Subject<'_, Hash>,
) -> Attestation<TestScheme> {
    let att = scheme.fallback.sign(subject).unwrap();
    Attestation {
        signer: att.signer,
        signature: Proof::Fallback(att.signature.get().unwrap().clone()).into(),
    }
}

/// The roster commitment and both signing namespaces use the variant's own hash family.
#[rstest]
// BLAKE3 hasher.
#[case::blake3(PhantomData::<(WotsCBlake3W16, Blake3)>)]
// SHA-256 hasher.
#[case::sha256(PhantomData::<(WotsCSha256W16, Sha256)>)]
// SHA3-256 hasher.
#[case::sha3(PhantomData::<(WotsCSha3W16, Sha3_256)>)]
fn fallback_uses_the_selected_hash<V: Variant, H: Hasher<Digest = V::Digest>>(
    #[case] _suite: PhantomData<(V, H)>,
) {
    // Reconstruct the checkpoint and both signing namespaces with an independent hasher.
    type Tree = TreeLayout<2, 0>;
    let mut rng = test_rng();
    let Fixture {
        schemes, verifier, ..
    } = fixture::<V, Tree, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, Policy::Assigned, 1, 1);
    let roster = verifier.fallback.roster();
    let prover = verifier.prover(&Sequential).unwrap();
    let (tree, digest) = prover.checkpoint();
    assert_eq!(digest, H::hash(&[ROSTER_DOMAIN, &roster.encode()]));
    let namespace = |domain: &[u8]| {
        H::hash(&[
            domain,
            &EPOCH.get().to_be_bytes(),
            &[Policy::Assigned as u8],
            &consensus::parameters::<V, Tree>(),
            &digest,
            NS,
        ])
    };
    let primary = namespace(PRIMARY_DOMAIN);
    let secondary = namespace(SECONDARY_DOMAIN);

    // Verify the last WOTS+C vote directly against its tree.
    let vote = schemes[0].sign_after(timeout(1), 0).unwrap();
    let cert = verifier.assemble(non_empty![vote], &Sequential).unwrap();
    let Certificate::Wots(proof) = prover.prove(cert).unwrap() else {
        panic!("light certificate must be pure WOTS+C");
    };
    let wots = wots_c::LightVerifier::<ed25519::PublicKey, V, Tree>::new(&primary, tree);
    assert!(wots.verify_certificate(&mut rng, timeout(1), &proof, &Sequential));

    // The first fallback signature covers the raw round under the secondary namespace only.
    let vote = schemes[0].sign_after(timeout(2), 0).unwrap();
    let Proof::Fallback(signature) = vote.signature.get().unwrap() else {
        panic!("view 2 must use fallback");
    };
    let round = Round::new(EPOCH, View::new(2)).encode();
    let key = &roster.values()[0];
    assert!(key.verify(&Namespace::new(&secondary).nullify, &round, signature));
    assert!(!key.verify(&Namespace::new(&primary).nullify, &round, signature));
}

/// Assigned slots allow out-of-order votes, and a spent slot never leads to a fallback vote.
#[test]
fn assigned_slots_allow_late_votes_and_exclude_conflicts() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Assigned);
    let voter = &schemes[0];
    let clone = voter.clone();
    let mut rng = test_rng();

    // Finalize and nullify share the second slot of view 8 across all clones. A conflicting vote
    // must return `None` once that slot is spent.
    let last = proposal(8);
    let finalize = Subject::Finalize { proposal: &last };
    let vote = voter.sign_after(finalize, 0).unwrap();
    assert!(clone.sign_after(timeout(8), 0).is_none());
    assert!(matches!(vote.signature.get(), Some(Proof::Wots(s)) if s.slot == 15));
    assert!(verifier.verify_attestation(&mut rng, finalize, &vote, &Sequential));

    // Replay restores the spent slot without pinning a counter in the journal.
    let restarted = committee(Policy::Assigned).schemes.remove(0);
    assert_eq!(restarted.apply_signature(&vote.signature), None);
    assert_eq!(restarted.apply_signature(&vote.signature), None);
    assert!(restarted.sign_after(timeout(8), 0).is_none());
    assert!(restarted.sign_after(finalize, 0).is_none());
    let mut other = last.clone();
    other.payload = Hash([2; 32]);
    assert!(
        restarted
            .sign_after(Subject::Finalize { proposal: &other }, 0)
            .is_none()
    );

    // Spending slot 15 leaves slots 14 and 1 available after replay.
    for (subject, slot) in [
        (timeout(9), None),
        (Subject::Notarize { proposal: &last }, Some(14)),
        (timeout(1), Some(1)),
        (timeout(u64::MAX), None),
    ] {
        let att = restarted.sign_after(subject, 0).unwrap();
        match att.signature.get().unwrap() {
            Proof::Wots(s) => assert_eq!(Some(s.slot), slot),
            Proof::Fallback(_) => assert_eq!(slot, None),
        }
        assert!(verifier.verify_attestation(&mut rng, subject, &att, &Sequential));
        assert!(verifier.sign_after(subject, 0).is_none());
    }

    // View 0 and other epochs have no route, so signing must return None.
    assert!(voter.sign_after(timeout(0), 0).is_none());
    assert!(
        voter
            .sign_after::<Hash>(
                Subject::Nullify {
                    round: Round::new(EPOCH.next(), View::new(9)),
                },
                0
            )
            .is_none()
    );
}

/// WOTS+C and fallback certificates verify on both full and light paths, reject a different view,
/// and reject a mismatched roster commitment.
#[test]
fn certificates_verify_across_views_and_reject_mismatched_subjects() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Assigned);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, Policy::Assigned, prover.checkpoint());
    let mut rng = test_rng();

    // Assemble WOTS+C votes in view 8 and fallback votes in views 1 and 9.
    let wots8 = verifier
        .assemble(
            non_empty![@schemes[..3].iter().map(|s| s.sign_after(timeout(8), 0).unwrap())],
            &Sequential,
        )
        .unwrap();
    let fb1 = verifier
        .assemble(
            non_empty![@schemes[..3].iter().map(|s| fallback_attestation(s, timeout(1)))],
            &Sequential,
        )
        .unwrap();
    let fb9 = verifier
        .assemble(
            non_empty![@schemes[..3].iter().map(|s| s.sign_after(timeout(9), 0).unwrap())],
            &Sequential,
        )
        .unwrap();

    // Each certificate must verify only for its signed view, including fallback in view 1.
    let batch = [
        (timeout(1), &fb1),
        (timeout(8), &fb1),
        (timeout(8), &wots8),
        (timeout(9), &wots8),
        (timeout(9), &fb9),
        (timeout(8), &fb9),
    ];
    assert_eq!(
        verifier.verify_certificates(&mut rng, &batch, &Sequential),
        [true, false, true, false, true, false]
    );

    // Bound both decoders and require a valid proof under the same checkpoint.
    for (view, wrong_view, certificate) in [(1, 2, &fb1), (8, 9, &wots8), (9, 8, &fb9)] {
        let encoded = certificate.encode();
        assert!(encoded.len() <= TestScheme::max_certificate_size(4));
        assert!(<TestScheme as Verifier>::Certificate::decode_cfg(encoded.clone(), &3).is_err());
        let decoded = <TestScheme as Verifier>::Certificate::decode_cfg(encoded, &4).unwrap();
        assert_eq!(decoded, *certificate);
        let proof = prover.prove(decoded).unwrap();
        assert!(proof.encode_size() <= Light::max_certificate_size(4));
        let proof = <Light as Verifier>::Certificate::decode_cfg(
            proof.encode(),
            &light.certificate_codec_config(),
        )
        .unwrap();
        assert!(light.verify_certificate(&mut rng, timeout(view), &proof, &Sequential));
        assert!(!light.verify_certificate(&mut rng, timeout(wrong_view), &proof, &Sequential));
    }

    // Substituting the fallback registration changes the authenticated signing context.
    let (commitment, _) = prover.checkpoint();
    let wrong = Light::new(NS, EPOCH, Policy::Assigned, (commitment, Digest::EMPTY));
    let proof = prover.prove(fb9).unwrap();
    assert!(!wrong.verify_certificate(&mut rng, timeout(9), &proof, &Sequential));
}

/// Votes signed with a valid WOTS+C slot that does not match the subject's assigned slot are
/// rejected by full and light verifiers.
#[test]
fn wrong_assigned_slot_is_rejected() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Assigned);
    let subject = timeout(8);
    let mut rng = test_rng();

    // Sign the right subject with the wrong slot from the same tree.
    let mut wrong_slot = Vec::new();
    for scheme in &schemes[..3] {
        let mut signer = scheme.assigned.as_ref().unwrap().lock();
        let signature = signer.sign(0, subject).unwrap();
        let ordinary = Attestation {
            signer: signer.index(),
            signature: signature.clone().into(),
        };
        assert!(
            verifier
                .wots
                .verify_attestation(&mut rng, subject, &ordinary, &Sequential)
        );
        wrong_slot.push(Attestation::<TestScheme> {
            signer: signer.index(),
            signature: Proof::Wots(signature).into(),
        });
    }

    // The bad vote must fail on its own, and optimistic assembly must report its signer.
    let good = schemes[3].sign_after(subject, 0).unwrap();
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, Policy::Assigned, prover.checkpoint());
    let bad = &wrong_slot[0];
    assert!(!verifier.verify_attestation(&mut rng, subject, bad, &Sequential));
    let checked = verifier
        .optimistic_assemble(
            &mut rng,
            subject,
            [bad.clone(), good.clone()],
            [],
            &Sequential,
        )
        .unwrap_err();
    assert_eq!(checked.invalid, [bad.signer]);
    assert_eq!(checked.verified, from_ref(&good));

    // Under [Policy::Assigned], assembly must reject WOTS+C votes at different slots.
    for mixed_inputs in [[bad, &wrong_slot[1], &good], [&good, bad, &wrong_slot[1]]] {
        assert_eq!(
            verifier
                .assemble(non_empty![@mixed_inputs.into_iter().cloned()], &Sequential)
                .unwrap_err(),
            AssemblyError::RecoveryFailed
        );
    }

    // Assembly has no subject, so votes that share a wrong slot assemble but must fail
    // verification.
    let candidate = verifier
        .assemble(
            non_empty![bad.clone(), wrong_slot[1].clone(), wrong_slot[2].clone()],
            &Sequential,
        )
        .unwrap();
    assert!(!verifier.verify_certificate(&mut rng, subject, &candidate, &Sequential));
    assert_eq!(
        verifier.verify_certificates(&mut rng, &[(subject, &candidate)], &Sequential),
        [false]
    );
    let proof = prover.prove(candidate).unwrap();
    assert!(!light.verify_certificate(&mut rng, subject, &proof, &Sequential));
}

fn spend_pairs(signer: &TestScheme, through: u64) {
    for view in 1..=through {
        let p = proposal(view);
        signer
            .sign_after(Subject::Notarize { proposal: &p }, 0)
            .unwrap();
        signer
            .sign_after(Subject::Finalize { proposal: &p }, 0)
            .unwrap();
    }
}

/// Counter signers spend WOTS+C slots in order at any view, then fall back once exhausted.
#[test]
fn counter_spends_slots_at_any_view_then_falls_back() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Counter);
    let voter = &schemes[0];
    let mut rng = test_rng();

    // Votes past view `SLOTS / 2` must spend one-time keys without any finalization.
    let next = proposal(9);
    let future_notarize = Notarize::sign(&schemes[1], next.clone())
        .unwrap()
        .attestation;
    assert!(matches!(
        future_notarize.signature.get(),
        Some(Proof::Wots(s)) if s.slot == 0
    ));
    let future_finalize = Finalize::sign(&schemes[1], next.clone())
        .unwrap()
        .attestation;
    assert!(matches!(
        future_finalize.signature.get(),
        Some(Proof::Wots(s)) if s.slot == 1
    ));
    let future_nullify = Nullify::sign::<Hash>(&schemes[1], Round::new(EPOCH, View::new(10)))
        .unwrap()
        .attestation;
    assert!(matches!(
        future_nullify.signature.get(),
        Some(Proof::Wots(s)) if s.slot == 2
    ));

    // Spend slots 0 through 14 by view 8, then the last slot in view 9.
    spend_pairs(voter, 7);
    let slot14 = Notarize::sign(voter, proposal(8)).unwrap().attestation;
    assert!(matches!(slot14.signature.get(), Some(Proof::Wots(s)) if s.slot == 14));
    let slot15 = voter
        .sign_after(Subject::Notarize { proposal: &next }, 0)
        .unwrap();
    assert!(matches!(slot15.signature.get(), Some(Proof::Wots(s)) if s.slot == 15));
    assert_eq!(voter.next_slot(), Some(16));

    // Once exhausted, votes in every view must use the fallback key.
    for view in [1, 7, 8, 9, u64::MAX] {
        let vote = voter.sign_after(timeout(view), 0).unwrap();
        assert!(matches!(vote.signature.get(), Some(Proof::Fallback(_))));
        assert!(verifier.verify_attestation(&mut rng, timeout(view), &vote, &Sequential));
    }

    // Recovery must advance the counter past WOTS+C votes and ignore fallback votes.
    let fb = voter.sign_after(timeout(9), 0).unwrap();
    let restarted = committee(Policy::Counter).schemes.remove(0);
    assert_eq!(restarted.apply_signature(&slot14.signature), Some(14));
    assert_eq!(restarted.apply_signature(&fb.signature), None);
    assert_eq!(restarted.next_slot(), Some(15));
    let recovered_last = restarted.sign_after(timeout(8), 0).unwrap();
    assert!(matches!(
        recovered_last.signature.get(),
        Some(Proof::Wots(s)) if s.slot == 15
    ));
    assert!(verifier.verify_attestation(&mut rng, timeout(8), &recovered_last, &Sequential));

    // Repeated or out-of-order replay must never rewind an exhausted counter.
    let restarted = committee(Policy::Counter).schemes.remove(0);
    for vote in [&recovered_last, &slot14, &fb, &recovered_last] {
        restarted.apply_signature(&vote.signature);
        assert_eq!(restarted.next_slot(), Some(16));
    }
    let after = restarted.sign_after(timeout(7), 0).unwrap();
    assert!(matches!(after.signature.get(), Some(Proof::Fallback(_))));
    assert!(verifier.verify_attestation(&mut rng, timeout(7), &after, &Sequential));
}

/// Mixed WOTS+C and fallback quorums count each validator at most once and enforce shrinking
/// eligibility.
#[test]
fn counter_counts_each_identity_once_across_both_schemes() {
    let Fixture {
        schemes, verifier, ..
    } = partial_committee(Policy::Counter, 2);
    let mut rng = test_rng();
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, Policy::Counter, prover.checkpoint());

    // Validators 0 and 1 registered WOTS+C roots, and validators 2 and 3 registered only fallback
    // keys.
    let p1 = proposal(1);
    let subject = Subject::Notarize { proposal: &p1 };
    let a = schemes[0].sign_after(subject, 0).unwrap();
    let b = schemes[1].sign_after(subject, 0).unwrap();
    let c = schemes[2].sign_after(subject, 0).unwrap();
    assert!(matches!(a.signature.get(), Some(Proof::Wots(s)) if s.slot == 0));
    assert!(matches!(b.signature.get(), Some(Proof::Wots(s)) if s.slot == 0));
    assert!(matches!(c.signature.get(), Some(Proof::Fallback(_))));

    // A quorum of two WOTS+C votes and one fallback vote must assemble and verify.
    let mixed = verifier
        .optimistic_assemble(
            &mut rng,
            subject,
            [c.clone(), b.clone(), a.clone()],
            [],
            &Sequential,
        )
        .unwrap_or_else(|_| panic!("a valid mixed quorum must assemble"));
    assert!(verifier.verify_certificate(&mut rng, subject, &mixed, &Sequential));

    // Both registered WOTS+C validators already signed, so no third WOTS+C vote can exist.
    assert!(!verifier.is_shrinkable(subject, &mixed));

    // With a third registered WOTS+C validator, the same mix is shrinkable.
    let three_reg = partial_committee(Policy::Counter, 3);
    let mixed_three = three_reg
        .verifier
        .assemble(
            non_empty![
                three_reg.schemes[0].sign_after(subject, 0).unwrap(),
                three_reg.schemes[1].sign_after(subject, 0).unwrap(),
                three_reg.schemes[3].sign_after(subject, 0).unwrap(),
            ],
            &Sequential,
        )
        .unwrap();
    assert!(three_reg.verifier.is_shrinkable(subject, &mixed_three));

    // The mixed certificate must fit the size bounds, decode, and verify on the light path.
    let wire = mixed.encode();
    assert!(wire.len() <= TestScheme::max_certificate_size(4));
    let decoded = <TestScheme as Verifier>::Certificate::decode_cfg(wire, &4).unwrap();
    let proof = prover.prove(decoded).unwrap();
    assert!(proof.encode_size() <= Light::max_certificate_size(4));
    let proof = <Light as Verifier>::Certificate::decode_cfg(
        proof.encode(),
        &light.certificate_codec_config(),
    )
    .unwrap();
    assert!(light.verify_certificate(&mut rng, subject, &proof, &Sequential));

    // A fallback signature from signer 0 must not count alongside its WOTS+C vote.
    let duplicate = fallback_attestation(&schemes[0], subject);
    assert!(matches!(
        verifier.assemble(non_empty![a.clone(), b, duplicate, c.clone()], &Sequential),
        Err(AssemblyError::DuplicateSigner(i)) if i == a.signer
    ));
    assert!(matches!(
        verifier.assemble(non_empty![a.clone(), c.clone()], &Sequential),
        Err(AssemblyError::InsufficientAttestations(3, 2))
    ));

    // Bypass assembly to check overlapping signers, a missing vote and invalid signatures.
    let Certificate::Hybrid(mixed_wots, mixed_fb) = &mixed else {
        panic!("certificate must be hybrid");
    };
    let other = schemes[0].fallback.sign(subject).unwrap();
    let overlap = Certificate::Hybrid(
        mixed_wots.clone(),
        verifier
            .fallback
            .assemble(non_empty![other], &Sequential)
            .unwrap(),
    );
    let short = Certificate::Wots(mixed_wots.clone());
    let mut bad_sigs = mixed_wots.signatures().to_vec();
    bad_sigs[0].slot ^= 1;
    let wrong = Certificate::Hybrid(
        consensus::Certificate::new(mixed_wots.signers().clone(), bad_sigs),
        mixed_fb.clone(),
    );
    let wrong_view = Subject::Notarize {
        proposal: &proposal(2),
    };
    let bad_fallback = Certificate::Hybrid(
        mixed_wots.clone(),
        verifier
            .fallback
            .assemble(
                non_empty![schemes[2].fallback.sign(wrong_view).unwrap()],
                &Sequential,
            )
            .unwrap(),
    );
    for invalid in [&overlap, &short, &wrong, &bad_fallback] {
        assert_eq!(
            verifier.verify_certificates(
                &mut rng,
                &[(subject, invalid), (subject, &mixed)],
                &Sequential
            ),
            [false, true]
        );
        let proof = prover.prove(invalid.clone()).unwrap();
        assert!(!light.verify_certificate(&mut rng, subject, &proof, &Sequential));
    }

    // Both signature types must bind the counter policy.
    let fixed = partial_committee(Policy::Assigned, 2);
    assert!(
        !fixed
            .verifier
            .verify_attestation(&mut rng, subject, &a, &Sequential)
    );
    assert!(
        !fixed
            .verifier
            .verify_attestation(&mut rng, subject, &c, &Sequential)
    );
}

/// Committees accept zero, partial and full WOTS+C registrations, and a registered validator can
/// sign without its WOTS+C tree.
#[rstest]
// View-assigned slot schedule.
#[case::assigned(Policy::Assigned)]
// Counter-ordered slot schedule.
#[case::counter(Policy::Counter)]
fn optional_registrations_zero_partial_and_lost_state(#[case] policy: Policy) {
    let mut rng = test_rng();

    // Without WOTS+C registrations, every validator must sign with its fallback key from view 1.
    let zero = partial_committee(policy, 0);
    let prover = zero.verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, policy, prover.checkpoint());
    let subject = timeout(1);
    let votes: Vec<_> = zero.schemes[..3]
        .iter()
        .map(|s| {
            assert_eq!(s.next_slot(), None);
            let v = s.sign_after(subject, 0).unwrap();
            assert!(matches!(v.signature.get(), Some(Proof::Fallback(_))));
            v
        })
        .collect();
    let cert = zero
        .verifier
        .assemble(non_empty![@votes], &Sequential)
        .unwrap();
    assert!(matches!(cert, Certificate::Fallback(_)));

    // An exact fallback quorum cannot shrink when no validator registered WOTS+C roots.
    assert!(!zero.verifier.is_shrinkable(subject, &cert));

    // A fallback certificate above quorum must still shrink.
    let over_fb = Certificate::Fallback(
        zero.verifier
            .fallback
            .assemble(
                non_empty![
                    zero.schemes[0].fallback.sign(subject).unwrap(),
                    zero.schemes[1].fallback.sign(subject).unwrap(),
                    zero.schemes[2].fallback.sign(subject).unwrap(),
                    zero.schemes[3].fallback.sign(subject).unwrap(),
                ],
                &Sequential,
            )
            .unwrap(),
    );
    assert!(zero.verifier.is_shrinkable(subject, &over_fb));
    assert!(
        zero.verifier
            .verify_certificate(&mut rng, subject, &over_fb, &Sequential)
    );
    let (shrunk_fb, invalid) =
        zero.verifier
            .shrink(&mut rng, subject, over_fb, [], [], &Sequential);
    assert!(invalid.is_empty());
    assert!(matches!(&shrunk_fb, Certificate::Fallback(fb) if fb.signatures().len() == 3));
    assert!(
        zero.verifier
            .verify_certificate(&mut rng, subject, &shrunk_fb, &Sequential)
    );
    let proof = prover.prove(shrunk_fb).unwrap();
    assert!(light.verify_certificate(&mut rng, subject, &proof, &Sequential));

    // With partial registration, an unregistered validator's WOTS+C vote must fail verification.
    let full = committee(policy);
    let partial = partial_committee(policy, 2);
    let fake_wots_from_2 = full.schemes[2].sign_after(subject, 0).unwrap();
    assert!(matches!(
        fake_wots_from_2.signature.get(),
        Some(Proof::Wots(_))
    ));
    assert!(!partial.verifier.verify_attestation(
        &mut rng,
        subject,
        &fake_wots_from_2,
        &Sequential
    ));

    // Assembly must reject the unregistered signer before counting votes.
    let v0 = partial.schemes[0].sign_after(subject, 0).unwrap();
    let v1 = partial.schemes[1].sign_after(subject, 0).unwrap();
    assert!(matches!(
        partial
            .verifier
            .assemble(non_empty![v0.clone(), v1.clone(), fake_wots_from_2.clone()], &Sequential),
        Err(AssemblyError::MalformedSignature(p)) if p == Participant::new(2)
    ));

    // Bypass assembly and confirm full verification and partial proving reject the forged quorum.
    let forged_wots = wots_certificate(4, &[v0, v1, fake_wots_from_2]);
    let forged_cert = Certificate::Wots(forged_wots);
    assert!(
        !partial
            .verifier
            .verify_certificate(&mut rng, subject, &forged_cert, &Sequential)
    );
    let partial_prover = partial.verifier.prover(&Sequential).unwrap();
    assert!(partial_prover.prove(forged_cert.clone()).is_none());

    // A full-roster proof cannot open the partial checkpoint.
    let full_prover = full.verifier.prover(&Sequential).unwrap();
    let partial_light = Light::new(NS, EPOCH, policy, partial_prover.checkpoint());
    let full_light_proof = full_prover.prove(forged_cert).unwrap();
    assert!(!partial_light.verify_certificate(&mut rng, subject, &full_light_proof, &Sequential));

    // Prepare two registered identities to check the constructors.
    let mut names = [
        ed25519::PrivateKey::from_seed(1).public_key(),
        ed25519::PrivateKey::from_seed(2).public_key(),
    ];
    names.sort();
    let keys = [
        ed25519::PrivateKey::from_seed(3),
        ed25519::PrivateKey::from_seed(4),
    ];
    let tree_full = |count| {
        EpochTree::<WotsCBlake3W16, Layout>::build_prefix(
            &[0; 32],
            [1; 16],
            NZUsize!(count),
            &Sequential,
        )
    };
    let other = EpochTree::<WotsCBlake3W16, Layout>::build(&[2; 32], [3; 16]);
    let regs = |w0: Option<_>, w1: Option<_>| {
        Map::try_from([
            (
                names[0].clone(),
                Registration {
                    wots: w0,
                    fallback: keys[0].public_key(),
                },
            ),
            (
                names[1].clone(),
                Registration {
                    wots: w1,
                    fallback: keys[1].public_key(),
                },
            ),
        ])
        .unwrap()
    };

    // Local signer construction must reject a mismatched key and tree, a prefix tree, or a tree
    // for an unregistered validator.
    let full_regs = regs(Some(tree_full(2).roots()), Some(other.roots()));
    assert!(
        TestScheme::signer(
            NS,
            EPOCH,
            policy,
            full_regs.clone(),
            Some(tree_full(2)),
            keys[1].clone()
        )
        .is_none()
    );
    assert!(
        TestScheme::signer(
            NS,
            EPOCH,
            policy,
            regs(Some(tree_full(1).roots()), Some(other.roots())),
            Some(tree_full(1)),
            keys[0].clone()
        )
        .is_none()
    );
    assert!(
        TestScheme::signer(
            NS,
            EPOCH,
            policy,
            regs(None, Some(other.roots())),
            Some(tree_full(2)),
            keys[0].clone()
        )
        .is_none()
    );

    // Committee construction must reject duplicate WOTS+C root sets.
    assert!(
        TestScheme::verifier(
            NS,
            EPOCH,
            policy,
            regs(Some(other.roots()), Some(other.roots()))
        )
        .is_none()
    );

    // Fallback keys must stay unique even when no validator registers WOTS+C roots.
    let dup_fallback = Map::try_from([
        (
            names[0].clone(),
            Registration {
                wots: None,
                fallback: keys[0].public_key(),
            },
        ),
        (
            names[1].clone(),
            Registration {
                wots: None,
                fallback: keys[0].public_key(),
            },
        ),
    ])
    .unwrap();
    assert!(TestScheme::verifier(NS, EPOCH, policy, dup_fallback).is_none());

    // Spend one slot before losing the local WOTS+C tree.
    let with_tree = TestScheme::signer(
        NS,
        EPOCH,
        policy,
        full_regs.clone(),
        Some(tree_full(2)),
        keys[0].clone(),
    )
    .unwrap();
    let old_wots = with_tree.sign_after(timeout(1), 0).unwrap();
    assert!(matches!(old_wots.signature.get(), Some(Proof::Wots(_))));

    // Restart without a tree. Replay must not pin the journal, and new votes use the fallback key.
    let lost_state =
        TestScheme::signer(NS, EPOCH, policy, full_regs.clone(), None, keys[0].clone()).unwrap();
    assert_eq!(lost_state.next_slot(), None);
    assert_eq!(lost_state.apply_signature(&old_wots.signature), None);
    let fb_vote = lost_state.sign_after(timeout(2), 0).unwrap();
    assert!(matches!(fb_vote.signature.get(), Some(Proof::Fallback(_))));
    let verifier = TestScheme::verifier(NS, EPOCH, policy, full_regs).unwrap();
    assert!(verifier.verify_attestation(&mut rng, timeout(2), &fb_vote, &Sequential));
}

/// Assembly prefers WOTS+C votes and leaves unneeded fallback votes unchecked.
#[rstest]
// View-assigned slot schedule.
#[case::assigned(Policy::Assigned)]
// Counter-ordered slot schedule.
#[case::counter(Policy::Counter)]
fn assembly_prefers_wots_and_skips_fallback(#[case] policy: Policy) {
    let Fixture {
        schemes, verifier, ..
    } = committee(policy);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, policy, prover.checkpoint());
    let mut rng = test_rng();
    let subject = timeout(1);

    // Three WOTS+C votes and one fallback vote must assemble into a WOTS+C quorum. Its light proof
    // must omit the fallback roster.
    let w0 = schemes[0].sign_after(subject, 0).unwrap();
    let w1 = schemes[1].sign_after(subject, 0).unwrap();
    let w2 = schemes[2].sign_after(subject, 0).unwrap();
    let f3 = fallback_attestation(&schemes[3], subject);
    let cert = verifier
        .assemble(
            non_empty![f3.clone(), w2.clone(), w0.clone(), w1.clone()],
            &Sequential,
        )
        .unwrap();
    assert!(matches!(&cert, Certificate::Wots(w) if w.signatures().len() == 3));
    assert!(verifier.verify_certificate(&mut rng, subject, &cert, &Sequential));
    let proof = prover.prove(cert).unwrap();
    assert!(matches!(proof, Certificate::Wots(_)));
    assert!(light.verify_certificate(&mut rng, subject, &proof, &Sequential));

    // Two WOTS+C votes and two fallback votes must keep both WOTS+C votes and one fallback vote.
    let f2 = fallback_attestation(&schemes[2], subject);
    let mixed = verifier
        .assemble(
            non_empty![f3.clone(), f2, w1.clone(), w0.clone()],
            &Sequential,
        )
        .unwrap();
    assert!(matches!(
        &mixed,
        Certificate::Hybrid(w, fb) if w.signatures().len() == 2 && fb.signatures().len() == 1
    ));
    assert!(verifier.verify_certificate(&mut rng, subject, &mixed, &Sequential));
    assert!(verifier.is_shrinkable(subject, &mixed));

    // With three valid WOTS+C votes, optimistic assembly must succeed without checking an invalid
    // pending fallback vote.
    let bad_f3 = fallback_attestation(&schemes[3], timeout(2));
    let fast = verifier
        .optimistic_assemble(
            &mut rng,
            subject,
            [bad_f3, w0.clone(), w1.clone(), w2],
            [],
            &Sequential,
        )
        .unwrap_or_else(|_| {
            panic!("a WOTS+C quorum must assemble without checking fallback votes")
        });
    assert!(matches!(&fast, Certificate::Wots(w) if w.signatures().len() == 3));
    assert!(verifier.verify_certificate(&mut rng, subject, &fast, &Sequential));

    // With an invalid WOTS+C vote, optimistic assembly must still report a result for every pending
    // vote. The valid ones must then assemble.
    let bad_w2 = schemes[2].sign_after(timeout(2), 0).unwrap();
    let err = verifier
        .optimistic_assemble(
            &mut rng,
            subject,
            [w0.clone(), w1, bad_w2, f3.clone()],
            [],
            &Sequential,
        )
        .unwrap_err();
    assert_eq!(err.invalid, [Participant::new(2)]);
    assert_eq!(err.verified.len(), 3);
    let recovered = verifier
        .assemble(non_empty![@err.verified], &Sequential)
        .unwrap();
    assert!(matches!(
        &recovered,
        Certificate::Hybrid(w, fb) if w.signatures().len() == 2 && fb.signatures().len() == 1
    ));
    assert!(verifier.verify_certificate(&mut rng, subject, &recovered, &Sequential));

    // When all pending votes are fallback and one is invalid, optimistic assembly must report
    // the invalid fallback signer and keep the valid ones.
    let f0 = fallback_attestation(&schemes[0], subject);
    let f1 = fallback_attestation(&schemes[1], subject);
    let bad_f2 = fallback_attestation(&schemes[2], timeout(2));
    let fb_err = verifier
        .optimistic_assemble(&mut rng, subject, [f0, f1, bad_f2], [], &Sequential)
        .unwrap_err();
    assert_eq!(fb_err.invalid, [Participant::new(2)]);
    assert_eq!(fb_err.verified.len(), 2);

    // An out-of-epoch subject must mark every pending signer invalid.
    let wrong_epoch = Subject::<Hash>::Nullify {
        round: Round::new(EPOCH.next(), View::new(1)),
    };
    let wrong_err = verifier
        .optimistic_assemble(&mut rng, wrong_epoch, [w0, f3], [], &Sequential)
        .unwrap_err();
    assert!(wrong_err.verified.is_empty());
    assert_eq!(
        wrong_err.invalid,
        [Participant::new(0), Participant::new(3)]
    );
}

/// Shrinking replaces fallback signatures with WOTS+C ones, drops surplus signers and reports
/// invalid pending votes.
#[rstest]
// View-assigned slot schedule.
#[case::assigned(Policy::Assigned)]
// Counter-ordered slot schedule.
#[case::counter(Policy::Counter)]
fn shrink_prefers_wots_and_reports_invalid(#[case] policy: Policy) {
    let Fixture {
        schemes, verifier, ..
    } = committee(policy);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, policy, prover.checkpoint());
    let mut rng = test_rng();
    let subject = timeout(1);

    // Every validator can sign the subject with WOTS+C, and three also provide fallback votes.
    let w0 = schemes[0].sign_after(subject, 0).unwrap();
    let w1 = schemes[1].sign_after(subject, 0).unwrap();
    let w2 = schemes[2].sign_after(subject, 0).unwrap();
    let w3 = schemes[3].sign_after(subject, 0).unwrap();
    let f0 = fallback_attestation(&schemes[0], subject);
    let f1 = fallback_attestation(&schemes[1], subject);
    let f2 = fallback_attestation(&schemes[2], subject);

    // An exact WOTS+C quorum cannot shrink.
    let pure = verifier
        .assemble(non_empty![w0.clone(), w1.clone(), w2.clone()], &Sequential)
        .unwrap();
    assert!(!verifier.is_shrinkable(subject, &pure));

    // A pending WOTS+C vote must replace the only fallback signature, so that the light proof omits
    // the fallback roster.
    let mixed = verifier
        .assemble(non_empty![w0.clone(), w1.clone(), f2.clone()], &Sequential)
        .unwrap();
    assert!(verifier.is_shrinkable(subject, &mixed));
    let (shrunk, invalid) = verifier.shrink(
        &mut rng,
        subject,
        mixed.clone(),
        [w3.clone()],
        [],
        &Sequential,
    );
    assert!(invalid.is_empty());
    assert!(matches!(&shrunk, Certificate::Wots(w) if w.signatures().len() == 3));
    assert!(verifier.verify_certificate(&mut rng, subject, &shrunk, &Sequential));
    let light_proof = prover.prove(shrunk).unwrap();
    assert!(matches!(light_proof, Certificate::Wots(_)));
    assert!(light.verify_certificate(&mut rng, subject, &light_proof, &Sequential));

    // One verified and one pending WOTS+C vote must replace two of three fallback signatures.
    // Signer 1 appears in both sets and must keep only its WOTS+C signature.
    let all_fb = verifier
        .assemble(non_empty![f0, f1, f2.clone()], &Sequential)
        .unwrap();
    assert!(verifier.is_shrinkable(subject, &all_fb));
    if policy == Policy::Assigned {
        // Past view `SLOTS / 2`, an exact fallback quorum cannot shrink.
        assert!(!verifier.is_shrinkable(timeout(9), &all_fb));
    }
    let (partial_shrunk, invalid) =
        verifier.shrink(&mut rng, subject, all_fb, [w3.clone()], [&w1], &Sequential);
    assert!(invalid.is_empty());
    assert!(matches!(
        &partial_shrunk,
        Certificate::Hybrid(w, fb) if w.signatures().len() == 2 && fb.signatures().len() == 1
    ));
    assert!(verifier.verify_certificate(&mut rng, subject, &partial_shrunk, &Sequential));
    assert!(light.verify_certificate(
        &mut rng,
        subject,
        &prover.prove(partial_shrunk).unwrap(),
        &Sequential
    ));

    // A certificate with a WOTS+C quorum and a surplus fallback signature must shrink without local
    // votes.
    let Certificate::Wots(pure_wots) = &pure else {
        panic!("certificate must be pure WOTS+C");
    };
    let bloated = Certificate::Hybrid(
        pure_wots.clone(),
        verifier
            .fallback
            .assemble(
                non_empty![schemes[3].fallback.sign(subject).unwrap()],
                &Sequential,
            )
            .unwrap(),
    );
    assert!(verifier.verify_certificate(&mut rng, subject, &bloated, &Sequential));
    assert!(verifier.is_shrinkable(subject, &bloated));
    let (trimmed, invalid) = verifier.shrink(&mut rng, subject, bloated, [], [], &Sequential);
    assert!(invalid.is_empty());
    assert_eq!(trimmed, pure);

    // A certificate with four WOTS+C signatures must shrink to the quorum of three.
    let bloated_wots = Certificate::Wots(wots_certificate(4, &[w0, w1, w2, w3]));
    assert!(verifier.is_shrinkable(subject, &bloated_wots));
    let (trimmed_wots, invalid) =
        verifier.shrink(&mut rng, subject, bloated_wots, [], [], &Sequential);
    assert!(invalid.is_empty());
    assert!(matches!(&trimmed_wots, Certificate::Wots(w) if w.signatures().len() == 3));

    // An invalid pending WOTS+C vote must be reported and leave the certificate unchanged. The
    // pending fallback vote must be ignored.
    let bad_w3 = schemes[3].sign_after(timeout(2), 0).unwrap();
    let (unchanged, invalid) = verifier.shrink(
        &mut rng,
        subject,
        mixed.clone(),
        [bad_w3, f2],
        [],
        &Sequential,
    );
    assert_eq!(invalid, [Participant::new(3)]);
    assert_eq!(unchanged, mixed);

    // Out-of-epoch subjects are never shrinkable and leave the certificate untouched.
    let wrong_epoch = Subject::<Hash>::Nullify {
        round: Round::new(EPOCH.next(), View::new(1)),
    };
    assert!(!verifier.is_shrinkable(wrong_epoch, &mixed));
    let (untouched, invalid) =
        verifier.shrink(&mut rng, wrong_epoch, mixed.clone(), [], [], &Sequential);
    assert!(invalid.is_empty());
    assert_eq!(untouched, mixed);

    // Assembly must reject an in-memory WOTS+C vote whose slot is out of range.
    let w0_valid = schemes[0].sign_after(timeout(3), 0).unwrap();
    let Proof::Wots(mut oob_vote) = w0_valid.signature.get().unwrap().clone() else {
        panic!("the vote must be a WOTS+C signature");
    };
    oob_vote.slot = Layout::SLOTS as u32;
    let bad_att = Attestation::<TestScheme> {
        signer: w0_valid.signer,
        signature: Proof::Wots(oob_vote).into(),
    };
    assert_eq!(
        verifier
            .assemble(non_empty![bad_att], &Sequential)
            .unwrap_err(),
        AssemblyError::MalformedSignature(w0_valid.signer)
    );
}

/// Corrupting one lazily decoded WOTS+C attestation must leave the adjacent fallback attestation
/// valid.
#[test]
fn lazy_attestations_keep_adjacent_signatures_separate() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Assigned);
    let wots = schemes[0].sign_after(timeout(8), 0).unwrap();
    let fallback = schemes[0].sign_after(timeout(9), 0).unwrap();

    // Corrupt the slot without changing the first signature's width.
    //
    //   signer | tag 0 | slot | WOTS+C | path | signer | tag 1 | fallback
    let slot = wots.signer.encode_size() + 1;
    let mut bytes = (wots, fallback).encode_mut();
    bytes[slot..slot + 4].copy_from_slice(&u32::MAX.to_be_bytes());

    // Framing succeeds. Only the first signature fails to decode.
    let (first, second) =
        <(Attestation<TestScheme>, Attestation<TestScheme>)>::decode(bytes.freeze()).unwrap();
    let mut rng = test_rng();
    assert!(first.signature.get().is_none());
    assert!(!verifier.verify_attestation(&mut rng, timeout(8), &first, &Sequential));
    assert!(verifier.verify_attestation(&mut rng, timeout(9), &second, &Sequential));
}

/// WOTS+C votes keep their own width beside SLH-DSA fallback votes, unknown tags fail before
/// reading payloads, and size bounds stay positive at `u32::MAX`.
#[test]
fn slh_dsa_fallback_keeps_wots_votes_unpadded() {
    type SlhScheme =
        Scheme<ed25519::PublicKey, WotsCBlake3W16, TreeLayout<2, 0>, PrivateKey<SlhDsaSha2_128s>>;
    let Fixture {
        schemes, verifier, ..
    }: Fixture<SlhScheme> = fixture(&mut test_rng(), NS, EPOCH, Policy::Assigned, 1, 1);
    let mut rng = test_rng();

    // In a one-member committee, each vote alone forms a certificate.
    for (view, bytes) in [(1, 4 + 528), (2, 7856)] {
        let round = Round::new(EPOCH, View::new(view));
        let vote = Nullify::sign::<Hash>(&schemes[0], round).unwrap();
        let encoded = vote.attestation.encode();
        assert_eq!(
            encoded.len(),
            vote.attestation.signer.encode_size() + 1 + bytes
        );
        assert!(encoded.len() <= Attestation::<SlhScheme>::MAX_ENCODE_SIZE);
        let truncated = encoded.slice(..encoded.len() - 1);
        assert!(Attestation::<SlhScheme>::decode(truncated).is_err());
        let decoded = Attestation::<SlhScheme>::decode(encoded).unwrap();
        assert_eq!(decoded.signature.encode_inline_size(), 0);
        assert_eq!(decoded, vote.attestation);
        let cert = verifier.assemble(non_empty![decoded], &Sequential).unwrap();
        assert!(verifier.verify_certificate(&mut rng, timeout(view), &cert, &Sequential));
        let vote = Vote::<SlhScheme, Hash>::Nullify(vote);
        assert!(vote.encode_size() <= Vote::<SlhScheme, Hash>::MAX_ENCODE_SIZE);
    }

    // Lazy and direct reads report the same unknown tag before reading a payload.
    assert!(matches!(
        Attestation::<SlhScheme>::decode(Bytes::from_static(&[0, 2])),
        Err(Error::InvalidEnum(2))
    ));
    assert!(matches!(
        <SlhScheme as Attester>::Signature::decode(Bytes::from_static(&[2])),
        Err(Error::InvalidEnum(2))
    ));
    assert!(matches!(
        <SlhScheme as Verifier>::Certificate::decode_cfg(Bytes::from_static(&[3]), &1),
        Err(Error::InvalidEnum(3))
    ));

    // Both size bounds must remain positive without overflowing at u32::MAX participants.
    assert!(
        Scheme::<
            ed25519::PublicKey,
            WotsCBlake3W16,
            TreeLayout<2, 3>,
            PrivateKey<SlhDsaSha2_128s>,
        >::max_certificate_size(u32::MAX)
            > 0
    );
    assert!(
        LightVerifier::<
            ed25519::PublicKey,
            WotsCBlake3W16,
            TreeLayout<2, 3>,
            SlhPublicKey<SlhDsaSha2_128s>,
        >::max_certificate_size(u32::MAX)
            > 0
    );
}

/// Checks that [Prover::new] and [Scheme::prover] produce matching checkpoints, that
/// [LightVerifier] and [Scheme] expose their epoch and policy metadata, that batched light
/// verification handles pure and hybrid certificates, and that unbundled proof batches verify
/// against [wots_c::LightVerifier].
#[test]
fn standalone_prover_and_batched_light_verification() {
    // Build deterministic registrations, WOTS+C trees and fallback keys for four validators.
    let mut rng = test_rng();
    let mut participants = Vec::new();
    let mut trees = Vec::new();
    let mut keys = Vec::new();
    for i in 0u64..4 {
        let id = ed25519::PrivateKey::from_seed(100 + i).public_key();
        let fb = ed25519::PrivateKey::from_seed(200 + i);
        let tree = EpochTree::<WotsCBlake3W16, Layout>::build(&[i as u8; 32], [i as u8; 16]);
        let roots = tree.roots();
        participants.push((
            id,
            Registration {
                wots: Some(roots),
                fallback: fb.public_key(),
            },
        ));
        trees.push(tree);
        keys.push(fb);
    }
    let registrations = Map::try_from(participants).unwrap();

    // Build a prover from public registrations alone, without naming a signing key type.
    let prover = Prover::new(registrations.clone(), &Sequential).unwrap();
    let cloned_prover = prover.clone();
    assert_eq!(prover.checkpoint(), cloned_prover.checkpoint());
    assert_eq!(
        prover.checkpoint().1,
        roster_commitment::<WotsCBlake3W16>(prover.roster())
    );

    // Check the verifier's epoch and policy, and confirm its prover produces the same checkpoint.
    let verifier =
        TestScheme::verifier(NS, EPOCH, Policy::Assigned, registrations.clone()).unwrap();
    assert_eq!(verifier.epoch(), EPOCH);
    assert_eq!(verifier.policy(), Policy::Assigned);
    assert_eq!(
        verifier.prover(&Sequential).unwrap().checkpoint(),
        prover.checkpoint()
    );

    // Open the light verifier from the checkpoint and check its stored metadata.
    let light = Light::new(NS, EPOCH, Policy::Assigned, prover.checkpoint());
    assert_eq!(light.epoch(), EPOCH);
    assert_eq!(light.policy(), Policy::Assigned);
    assert_eq!(light.checkpoint(), prover.checkpoint());

    // Open per-validator signers to assemble certificates across all three signing paths.
    let signers: Vec<_> = trees
        .into_iter()
        .zip(keys)
        .map(|(tree, key)| {
            TestScheme::signer(
                NS,
                EPOCH,
                Policy::Assigned,
                registrations.clone(),
                Some(tree),
                key,
            )
            .unwrap()
        })
        .collect();

    // Assemble and prove a pure WOTS+C quorum certificate at view 1.
    let pure_wots_sub = timeout(1);
    let pure_wots_votes: Vec<_> = signers[..3]
        .iter()
        .map(|s| s.sign_after(pure_wots_sub, 0).unwrap())
        .collect();
    let pure_wots_cert = verifier
        .assemble(non_empty![@pure_wots_votes.into_iter()], &Sequential)
        .unwrap();
    assert!(pure_wots_cert.wots().is_some() && pure_wots_cert.fallback().is_none());
    let pure_wots_light = prover.prove(pure_wots_cert).unwrap();

    // Assemble and prove a pure fallback certificate past the assigned window at view 9.
    let pure_fb_sub = timeout(9);
    let pure_fb_votes: Vec<_> = signers[..3]
        .iter()
        .map(|s| s.sign_after(pure_fb_sub, 0).unwrap())
        .collect();
    let pure_fb_cert = verifier
        .assemble(non_empty![@pure_fb_votes.into_iter()], &Sequential)
        .unwrap();
    assert!(pure_fb_cert.wots().is_none() && pure_fb_cert.fallback().is_some());
    let pure_fb_light = prover.prove(pure_fb_cert).unwrap();

    // Assemble and prove a hybrid certificate at view 2 by dropping one validator's WOTS+C tree.
    let no_wots_signer = TestScheme::signer(
        NS,
        EPOCH,
        Policy::Assigned,
        registrations,
        None,
        ed25519::PrivateKey::from_seed(202),
    )
    .unwrap();
    let hybrid_sub = timeout(2);
    let hybrid_votes = [
        signers[0].sign_after(hybrid_sub, 0).unwrap(),
        signers[1].sign_after(hybrid_sub, 0).unwrap(),
        no_wots_signer.sign_after(hybrid_sub, 0).unwrap(),
    ];
    let hybrid_cert = verifier
        .assemble(non_empty![@hybrid_votes.into_iter()], &Sequential)
        .unwrap();
    assert!(hybrid_cert.wots().is_some() && hybrid_cert.fallback().is_some());
    let hybrid_light = prover.prove(hybrid_cert).unwrap();

    // Batch-verify valid and mismatched light certificates in one call.
    let verdicts = light.verify_certificates(
        &mut rng,
        &[
            (pure_wots_sub, &pure_wots_light),
            (pure_fb_sub, &pure_fb_light),
            (hybrid_sub, &hybrid_light),
            (timeout(3), &pure_wots_light),
            (timeout(10), &pure_fb_light),
        ],
        &Sequential,
    );
    assert_eq!(verdicts, [true, true, true, false, false]);

    // Rebuild a vote and proof, then batch-verify unbundled proofs against the WOTS+C verifier.
    let (wots_ns, _) =
        namespaces::<WotsCBlake3W16, Layout>(NS, EPOCH, Policy::Assigned, &prover.checkpoint().1);
    let bare_light = wots_c::LightVerifier::<ed25519::PublicKey, WotsCBlake3W16, Layout>::new(
        &wots_ns,
        prover.checkpoint().0,
    );
    let wots_part = pure_wots_light.wots().unwrap();
    let rebuilt_vote = consensus::VoteSignature::new(
        wots_part.certificate.signatures()[0].slot,
        wots_part.certificate.signatures()[0].signature.clone(),
        wots_part.certificate.signatures()[0].path.clone(),
    );
    assert_eq!(rebuilt_vote, wots_part.certificate.signatures()[0]);
    let rebuilt_proof = consensus::CertificateProof::new(
        wots_part.proof.signers.clone(),
        wots_part.proof.validator_proof.clone(),
    );
    assert_eq!(
        bare_light.verify_proofs(
            [
                (pure_wots_sub, &wots_part.certificate, &rebuilt_proof),
                (timeout(3), &wots_part.certificate, &rebuilt_proof),
            ],
            &Sequential,
        ),
        [true, false]
    );
}

#[cfg(feature = "arbitrary")]
mod conformance {
    use super::*;
    use crate::simplex::types::Artifact;
    use commonware_codec::conformance::CodecConformance;
    use commonware_conformance::conformance_tests;

    type Signature = <TestScheme as Attester>::Signature;
    type Certificate = <TestScheme as Verifier>::Certificate;
    type LightCertificate = <Light as Verifier>::Certificate;

    conformance_tests! {
        CodecConformance<Artifact<TestScheme, Hash>> => 64,
        CodecConformance<Signature> => 64,
        CodecConformance<Certificate> => 64,
        CodecConformance<LightCertificate> => 64,
    }
}
