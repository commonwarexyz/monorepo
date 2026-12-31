use super::*;
use crate::{
    simplex::{
        scheme::wots_c,
        types::{Finalize, Notarize, Nullify, Proposal, Vote},
    },
    types::{Round, View},
};
use commonware_codec::{Decode, DecodeExt, EncodeSize, Error, MaxEncodeSize};
use commonware_cryptography::{
    Blake3, Hasher, Sha3_256, Sha256, Verifier as _,
    certificate::{
        AssemblyError, Attestation, Attester, Signer as _, Signers, StatefulSigner as _, Verifier,
        mocks::Fixture,
    },
    ed25519,
    sha256::Digest as Hash,
};
use commonware_cryptography_slh_dsa::{PrivateKey, SlhDsaSha2_128s};
use commonware_cryptography_wots_c::{
    TreeLayout, WotsCBlake3W16, WotsCSha3W16, WotsCSha256W16, consensus::EpochTree,
};
use commonware_parallel::Sequential;
use commonware_utils::{Participant, TestRng, non_empty, ordered::Map, test_rng};
use core::marker::PhantomData;
use rstest::rstest;

type Layout = TreeLayout<2, 3>;
type TestScheme = Scheme<ed25519::PublicKey, WotsCBlake3W16, Layout, ed25519::PrivateKey>;
type Light = LightVerifier<ed25519::PublicKey, WotsCBlake3W16, Layout, ed25519::PublicKey>;

/// A nonzero epoch shared by the registered trees and signed rounds.
const EPOCH: Epoch = Epoch::new(7);

/// The application namespace shared by the full and light verifiers.
const NS: &[u8] = b"simplex-fallback-test";

fn committee(policy: Policy) -> Fixture<TestScheme> {
    fixture(&mut TestRng::new(41), NS, EPOCH, policy, 4)
}

fn partial_committee(policy: Policy, registered: u32) -> Fixture<TestScheme> {
    fixture_with_roots(&mut TestRng::new(41), NS, EPOCH, policy, 4, registered)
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

#[rstest]
#[case::blake3(PhantomData::<(WotsCBlake3W16, Blake3)>)]
#[case::sha256(PhantomData::<(WotsCSha256W16, Sha256)>)]
#[case::sha3(PhantomData::<(WotsCSha3W16, Sha3_256)>)]
fn fallback_uses_the_selected_hash<V: Variant, H: Hasher<Digest = V::Digest>>(
    #[case] _suite: PhantomData<(V, H)>,
) {
    // Reconstruct the checkpoint and both signing namespaces with an independent hasher.
    type Tree = TreeLayout<2, 0>;
    let mut rng = test_rng();
    let Fixture {
        schemes, verifier, ..
    } = fixture::<V, Tree, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, Policy::Assigned, 1);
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
    let proof = prover.prove(cert).unwrap().wots.unwrap();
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

/// The fixed schedule accepts out-of-order votes and never falls back after spending a slot.
#[test]
fn assigned_slots_allow_late_votes_and_exclude_conflicts() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Assigned);
    let voter = &schemes[0];
    let clone = voter.clone();
    let mut rng = test_rng();

    // Finalize and nullify share the second slot of view 8 across all clones.
    // Spending slot 15 must return None on conflict rather than falling back.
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

#[test]
fn certificates_verify_across_views_and_reject_mismatched_subjects() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Assigned);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, Policy::Assigned, prover.checkpoint()).unwrap();
    let mut rng = test_rng();

    // Build WOTS+C in view 8, fallback in view 1, and fallback in view 9.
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

    // Each certificate verifies only for its signed view. Fallback is valid from view 1.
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
    let wrong = Light::new(NS, EPOCH, Policy::Assigned, (commitment, Digest::EMPTY)).unwrap();
    let proof = prover.prove(fb9).unwrap();
    assert!(!wrong.verify_certificate(&mut rng, timeout(9), &proof, &Sequential));
}

#[test]
fn wrong_assigned_slot_and_unregistered_wots_are_rejected() {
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

    // Reject the bad vote individually and identify its signer during optimistic assembly.
    let good = schemes[3].sign_after(subject, 0).unwrap();
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, Policy::Assigned, prover.checkpoint()).unwrap();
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
    assert_eq!(checked.verified, std::slice::from_ref(&good));

    // Under Policy::Assigned, raw assembly rejects mixed WOTS+C slots.
    for mixed_inputs in [[bad, &wrong_slot[1], &good], [&good, bad, &wrong_slot[1]]] {
        assert_eq!(
            verifier
                .assemble(non_empty![@mixed_inputs.into_iter().cloned()], &Sequential)
                .unwrap_err(),
            AssemblyError::RecoveryFailed
        );
    }

    // Raw assembly has no subject, so uniform wrong-slot votes assemble and fail verification.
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

/// Counter signers spend WOTS+C slots in order at any view until exhausted, then fall back.
#[test]
fn counter_spends_slots_at_any_view_then_falls_back() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Counter);
    let voter = &schemes[0];
    let mut rng = test_rng();

    // Even direct calls beyond SLOTS/2 spend saved WOTS+C keys immediately without waiting
    // for a finalization watermark.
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

    // Spend 15 slots through view 8, then spend slot 15 on view 9 directly.
    spend_pairs(voter, 7);
    let slot14 = Notarize::sign(voter, proposal(8)).unwrap().attestation;
    assert!(matches!(slot14.signature.get(), Some(Proof::Wots(s)) if s.slot == 14));
    let slot15 = voter
        .sign_after(Subject::Notarize { proposal: &next }, 0)
        .unwrap();
    assert!(matches!(slot15.signature.get(), Some(Proof::Wots(s)) if s.slot == 15));
    assert_eq!(voter.next_slot(), Some(16));

    // Once exhausted, every view (including earlier view 7 and view 8) falls back cleanly.
    for view in [1, 7, 8, 9, u64::MAX] {
        let vote = voter.sign_after(timeout(view), 0).unwrap();
        assert!(matches!(vote.signature.get(), Some(Proof::Fallback(_))));
        assert!(verifier.verify_attestation(&mut rng, timeout(view), &vote, &Sequential));
    }

    // Recovery advances the counter past WOTS+C votes and ignores fallback votes.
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

    // Repeated or out-of-order replay never rewinds an exhausted counter.
    let restarted = committee(Policy::Counter).schemes.remove(0);
    for vote in [&recovered_last, &slot14, &fb, &recovered_last] {
        restarted.apply_signature(&vote.signature);
        assert_eq!(restarted.next_slot(), Some(16));
    }
    let after = restarted.sign_after(timeout(7), 0).unwrap();
    assert!(matches!(after.signature.get(), Some(Proof::Fallback(_))));
    assert!(verifier.verify_attestation(&mut rng, timeout(7), &after, &Sequential));
}

#[test]
fn counter_counts_each_identity_once_across_both_schemes() {
    let Fixture {
        schemes, verifier, ..
    } = partial_committee(Policy::Counter, 2);
    let mut rng = test_rng();
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, Policy::Counter, prover.checkpoint()).unwrap();

    // Validators 0 and 1 registered WOTS+C, and validators 2 and 3 registered fallback only.
    // Even in view 1, a mixed quorum of 2 WOTS+C + 1 fallback verifies on full and light paths.
    let p1 = proposal(1);
    let subject = Subject::Notarize { proposal: &p1 };
    let a = schemes[0].sign_after(subject, 0).unwrap();
    let b = schemes[1].sign_after(subject, 0).unwrap();
    let c = schemes[2].sign_after(subject, 0).unwrap();
    assert!(matches!(a.signature.get(), Some(Proof::Wots(s)) if s.slot == 0));
    assert!(matches!(b.signature.get(), Some(Proof::Wots(s)) if s.slot == 0));
    assert!(matches!(c.signature.get(), Some(Proof::Fallback(_))));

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

    // A fallback signature from signer 0 cannot count alongside its WOTS+C vote.
    let duplicate = fallback_attestation(&schemes[0], subject);
    assert!(matches!(
        verifier.assemble(non_empty![a.clone(), b, duplicate, c.clone()], &Sequential),
        Err(AssemblyError::DuplicateSigner(i)) if i == a.signer
    ));
    assert!(matches!(
        verifier.assemble(non_empty![a.clone(), c.clone()], &Sequential),
        Err(AssemblyError::InsufficientAttestations(3, 2))
    ));

    // Bypass assembly to check overlapping signers, missing vote and invalid signatures.
    let other = schemes[0].fallback.sign(subject).unwrap();
    let mut overlap = mixed.clone();
    overlap.fallback = Some(
        verifier
            .fallback
            .assemble(non_empty![other], &Sequential)
            .unwrap(),
    );
    let mut short = mixed.clone();
    short.fallback = None;
    let mut wrong = mixed.clone();
    let old_wots = wrong.wots.as_ref().unwrap();
    let mut bad_sigs = old_wots.signatures().to_vec();
    bad_sigs[0].slot ^= 1;
    wrong.wots = Some(consensus::Certificate::new(old_wots.signers().clone(), bad_sigs).unwrap());
    let mut bad_fallback = mixed.clone();
    let wrong_view = Subject::Notarize {
        proposal: &proposal(2),
    };
    bad_fallback.fallback = Some(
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

    // Both signatures bind the counter policy.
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

/// Optional registrations support zero, partial, and full WOTS+C sets, as well as
/// restarting a registered validator without its local WOTS+C tree.
#[rstest]
#[case::assigned(Policy::Assigned)]
#[case::counter(Policy::Counter)]
fn optional_registrations_zero_partial_and_lost_state(#[case] policy: Policy) {
    let mut rng = test_rng();

    // 1. Zero WOTS+C registrations: all validators sign fallback from view 1 (full + light).
    let zero = partial_committee(policy, 0);
    let prover = zero.verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, policy, prover.checkpoint()).unwrap();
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
    assert!(cert.wots.is_none());
    assert!(cert.fallback.is_some());
    // Exact fallback quorum with zero WOTS+C registrations cannot shrink.
    assert!(!zero.verifier.can_shrink_certificate(subject, &cert));
    // Over-quorum fallback certificate with zero registrations still trims surplus signers.
    let over_fb = Certificate {
        wots: None,
        fallback: Some(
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
        ),
    };
    assert!(zero.verifier.can_shrink_certificate(subject, &over_fb));
    assert!(
        zero.verifier
            .verify_certificate(&mut rng, subject, &cert, &Sequential)
    );
    let proof = prover.prove(cert).unwrap();
    assert!(light.verify_certificate(&mut rng, subject, &proof, &Sequential));

    // 2. Partial registration: an unregistered validator's WOTS+C vote is rejected on full,
    // assembly, super-tree proof, and light-client verification.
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
    let v0 = partial.schemes[0].sign_after(subject, 0).unwrap();
    let v1 = partial.schemes[1].sign_after(subject, 0).unwrap();
    assert!(matches!(
        partial
            .verifier
            .assemble(non_empty![v0.clone(), v1.clone(), fake_wots_from_2.clone()], &Sequential),
        Err(AssemblyError::MalformedSignature(p)) if p == Participant::new(2)
    ));
    let forged_wots = consensus::Certificate::new(
        Signers::new(
            4,
            [
                Participant::new(0),
                Participant::new(1),
                Participant::new(2),
            ],
        )
        .unwrap(),
        [v0, v1, fake_wots_from_2]
            .into_iter()
            .map(|a| match a.signature.get().unwrap() {
                Proof::Wots(s) => s.clone(),
                Proof::Fallback(_) => unreachable!(),
            })
            .collect(),
    )
    .unwrap();
    let forged_cert = Certificate {
        wots: Some(forged_wots),
        fallback: None,
    };
    assert!(
        !partial
            .verifier
            .verify_certificate(&mut rng, subject, &forged_cert, &Sequential)
    );
    let partial_prover = partial.verifier.prover(&Sequential).unwrap();
    assert!(partial_prover.prove(forged_cert.clone()).is_none());
    let full_prover = full.verifier.prover(&Sequential).unwrap();
    let partial_light = Light::new(NS, EPOCH, policy, partial_prover.checkpoint()).unwrap();
    let full_light_proof = full_prover.prove(forged_cert).unwrap();
    assert!(!partial_light.verify_certificate(&mut rng, subject, &full_light_proof, &Sequential));

    // 3. Constructor checks + lost WOTS+C tree (tree: None with registered wots: Some).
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
            [0; 32],
            [1; 16],
            core::num::NonZeroUsize::new(count).unwrap(),
            &Sequential,
        )
    };
    let other = EpochTree::<WotsCBlake3W16, Layout>::build([2; 32], [3; 16]);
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

    // Reject mismatched key/tree, prefix tree, tree for unregistered validator, duplicate roots,
    // and duplicate fallback keys.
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
    assert!(
        TestScheme::verifier(
            NS,
            EPOCH,
            policy,
            regs(Some(other.roots()), Some(other.roots()))
        )
        .is_none()
    );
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

    // A validator that registered WOTS+C roots can restart with tree: None after losing
    // its WOTS+C state, replay an old WOTS+C vote without pinning, and sign via fallback.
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

    let lost_state =
        TestScheme::signer(NS, EPOCH, policy, full_regs.clone(), None, keys[0].clone()).unwrap();
    assert_eq!(lost_state.next_slot(), None);
    assert_eq!(lost_state.apply_signature(&old_wots.signature), None);
    let fb_vote = lost_state.sign_after(timeout(2), 0).unwrap();
    assert!(matches!(fb_vote.signature.get(), Some(Proof::Fallback(_))));
    let verifier = TestScheme::verifier(NS, EPOCH, policy, full_regs).unwrap();
    assert!(verifier.verify_attestation(&mut rng, timeout(2), &fb_vote, &Sequential));
}

#[rstest]
#[case::assigned(Policy::Assigned)]
#[case::counter(Policy::Counter)]
fn assemble_and_optimistic_assemble_prefer_wots_and_skip_unneeded_fallback(#[case] policy: Policy) {
    let Fixture {
        schemes, verifier, ..
    } = committee(policy);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, policy, prover.checkpoint()).unwrap();
    let mut rng = test_rng();
    let subject = timeout(1);

    // Three WOTS+C votes plus one fallback vote: assemble (used by indexers and batcher)
    // selects pure WOTS+C of exact quorum size, eliminating FallbackProof and its roster.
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
    assert_eq!(cert.wots.as_ref().unwrap().signatures().len(), 3);
    assert!(cert.fallback.is_none());
    assert!(verifier.verify_certificate(&mut rng, subject, &cert, &Sequential));
    let proof = prover.prove(cert).unwrap();
    assert!(proof.fallback.is_none());
    assert!(light.verify_certificate(&mut rng, subject, &proof, &Sequential));

    // Two WOTS+C votes plus two fallback votes: assemble keeps both WOTS+C and 1 fallback.
    let f2 = fallback_attestation(&schemes[2], subject);
    let mixed = verifier
        .assemble(
            non_empty![f3.clone(), f2, w1.clone(), w0.clone()],
            &Sequential,
        )
        .unwrap();
    assert_eq!(mixed.wots.as_ref().unwrap().signatures().len(), 2);
    assert_eq!(mixed.fallback.as_ref().unwrap().signatures().len(), 1);
    assert!(verifier.verify_certificate(&mut rng, subject, &mixed, &Sequential));

    // optimistic_assemble verifies WOTS+C first: with 3 valid WOTS+C votes, an invalid
    // pending fallback vote is never needed and Ok returns a pure-WOTS+C certificate.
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
            panic!("pure WOTS+C quorum must succeed without checking unneeded fallback")
        });
    assert_eq!(fast.wots.as_ref().unwrap().signatures().len(), 3);
    assert!(fast.fallback.is_none());
    assert!(verifier.verify_certificate(&mut rng, subject, &fast, &Sequential));

    // When a pending WOTS+C vote is invalid, optimistic_assemble still verifies pending
    // fallback votes and reports full pending results so the caller can block and assemble.
    let bad_w2 = schemes[2].sign_after(timeout(2), 0).unwrap();
    let err = verifier
        .optimistic_assemble(&mut rng, subject, [w0, w1, bad_w2, f3], [], &Sequential)
        .unwrap_err();
    assert_eq!(err.invalid, [Participant::new(2)]);
    assert_eq!(err.verified.len(), 3);
    let recovered = verifier
        .assemble(non_empty![@err.verified], &Sequential)
        .unwrap();
    assert_eq!(recovered.wots.as_ref().unwrap().signatures().len(), 2);
    assert_eq!(recovered.fallback.as_ref().unwrap().signatures().len(), 1);
    assert!(verifier.verify_certificate(&mut rng, subject, &recovered, &Sequential));
}

#[rstest]
#[case::assigned(Policy::Assigned)]
#[case::counter(Policy::Counter)]
fn shrink_certificate_swaps_fallback_for_wots_strips_surplus_and_reports_invalid(
    #[case] policy: Policy,
) {
    let Fixture {
        schemes, verifier, ..
    } = committee(policy);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, policy, prover.checkpoint()).unwrap();
    let mut rng = test_rng();
    let subject = timeout(1);

    let w0 = schemes[0].sign_after(subject, 0).unwrap();
    let w1 = schemes[1].sign_after(subject, 0).unwrap();
    let w2 = schemes[2].sign_after(subject, 0).unwrap();
    let w3 = schemes[3].sign_after(subject, 0).unwrap();
    let f0 = fallback_attestation(&schemes[0], subject);
    let f1 = fallback_attestation(&schemes[1], subject);
    let f2 = fallback_attestation(&schemes[2], subject);

    // Pure exact-quorum WOTS+C certificate cannot be shrunk.
    let pure = verifier
        .assemble(non_empty![w0.clone(), w1.clone(), w2.clone()], &Sequential)
        .unwrap();
    assert!(!verifier.can_shrink_certificate(subject, &pure));

    // 1. Mixed (2 WOTS + 1 fallback) shrunk to pure WOTS (3 WOTS, fallback: None) with a local
    // pending WOTS+C vote, removing FallbackProof for light clients.
    let mixed = verifier
        .assemble(non_empty![w0.clone(), w1.clone(), f2.clone()], &Sequential)
        .unwrap();
    assert!(verifier.can_shrink_certificate(subject, &mixed));
    let (shrunk, invalid) = verifier.shrink_certificate(
        &mut rng,
        subject,
        mixed.clone(),
        [w3.clone()],
        [],
        &Sequential,
    );
    assert!(invalid.is_empty());
    assert_eq!(shrunk.wots.as_ref().unwrap().signatures().len(), 3);
    assert!(shrunk.fallback.is_none());
    assert!(verifier.verify_certificate(&mut rng, subject, &shrunk, &Sequential));
    let light_proof = prover.prove(shrunk).unwrap();
    assert!(light_proof.fallback.is_none());
    assert!(light.verify_certificate(&mut rng, subject, &light_proof, &Sequential));

    // 2. Pure fallback (3 fallback) shrunk using 1 verified + 1 pending WOTS+C vote
    // (including a signer already in fallback -> bitmaps stay strictly disjoint!).
    let all_fb = verifier
        .assemble(non_empty![f0, f1, f2.clone()], &Sequential)
        .unwrap();
    assert!(verifier.can_shrink_certificate(subject, &all_fb));
    if policy == Policy::Assigned {
        // Past the assigned window (view 9 > SLOTS / 2 = 8), exact fallback cannot shrink.
        assert!(!verifier.can_shrink_certificate(timeout(9), &all_fb));
    }
    let (partial_shrunk, invalid) =
        verifier.shrink_certificate(&mut rng, subject, all_fb, [w3.clone()], [&w1], &Sequential);
    assert!(invalid.is_empty());
    assert_eq!(partial_shrunk.wots.as_ref().unwrap().signatures().len(), 2);
    assert_eq!(
        partial_shrunk.fallback.as_ref().unwrap().signatures().len(),
        1
    );
    assert!(verifier.verify_certificate(&mut rng, subject, &partial_shrunk, &Sequential));
    assert!(light.verify_certificate(
        &mut rng,
        subject,
        &prover.prove(partial_shrunk).unwrap(),
        &Sequential
    ));

    // 3. Bloated peer certificate (3 WOTS + 1 surplus fallback) shrinks with zero local votes.
    let bloated = Certificate {
        wots: pure.wots.clone(),
        fallback: Some(
            verifier
                .fallback
                .assemble(
                    non_empty![schemes[3].fallback.sign(subject).unwrap()],
                    &Sequential,
                )
                .unwrap(),
        ),
    };
    assert!(verifier.verify_certificate(&mut rng, subject, &bloated, &Sequential));
    assert!(verifier.can_shrink_certificate(subject, &bloated));
    let (trimmed, invalid) =
        verifier.shrink_certificate(&mut rng, subject, bloated, [], [], &Sequential);
    assert!(invalid.is_empty());
    assert_eq!(trimmed, pure);

    // 4. Bloated 4-WOTS certificate trims to exact quorum 3.
    let bloated_wots = Certificate {
        wots: Some(
            consensus::Certificate::new(
                Signers::new(4, (0..4).map(Participant::new)).unwrap(),
                [w0, w1, w2, w3]
                    .into_iter()
                    .map(|a| match a.signature.get().unwrap() {
                        Proof::Wots(s) => s.clone(),
                        Proof::Fallback(_) => unreachable!(),
                    })
                    .collect(),
            )
            .unwrap(),
        ),
        fallback: None,
    };
    assert!(verifier.can_shrink_certificate(subject, &bloated_wots));
    let (trimmed_wots, invalid) =
        verifier.shrink_certificate(&mut rng, subject, bloated_wots, [], [], &Sequential);
    assert!(invalid.is_empty());
    assert_eq!(trimmed_wots.wots.as_ref().unwrap().signatures().len(), 3);
    assert!(trimmed_wots.fallback.is_none());

    // 5. Invalid pending WOTS+C candidate is reported and leaves the certificate unchanged.
    // A pending fallback candidate from a distinct signer is ignored since it cannot shrink.
    let bad_w3 = schemes[3].sign_after(timeout(2), 0).unwrap();
    let (unchanged, invalid) = verifier.shrink_certificate(
        &mut rng,
        subject,
        mixed.clone(),
        [bad_w3, f2],
        [],
        &Sequential,
    );
    assert_eq!(invalid, [Participant::new(3)]);
    assert_eq!(unchanged, mixed);

    // 6. Raw assemble rejects a ready WOTS+C vote whose slot is out of range.
    let w0_valid = schemes[0].sign_after(timeout(3), 0).unwrap();
    let Proof::Wots(mut oob_vote) = w0_valid.signature.get().unwrap().clone() else {
        panic!("expected wots vote");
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

#[test]
fn slh_dsa_fallback_keeps_wots_votes_unpadded() {
    type SlhScheme =
        Scheme<ed25519::PublicKey, WotsCBlake3W16, TreeLayout<2, 0>, PrivateKey<SlhDsaSha2_128s>>;
    let Fixture {
        schemes, verifier, ..
    }: Fixture<SlhScheme> = fixture(&mut test_rng(), NS, EPOCH, Policy::Assigned, 1);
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
        Attestation::<SlhScheme>::decode(bytes::Bytes::from_static(&[0, 2])),
        Err(Error::InvalidEnum(2))
    ));
    assert!(matches!(
        <SlhScheme as Attester>::Signature::decode(bytes::Bytes::from_static(&[2])),
        Err(Error::InvalidEnum(2))
    ));
}

#[cfg(feature = "arbitrary")]
mod conformance {
    use super::*;
    use crate::simplex::types::Artifact;
    use commonware_codec::conformance::CodecConformance;

    type Signature = <TestScheme as Attester>::Signature;
    type Certificate = <TestScheme as Verifier>::Certificate;
    type LightCertificate = <Light as Verifier>::Certificate;

    commonware_conformance::conformance_tests! {
        CodecConformance<Artifact<TestScheme, Hash>> => 64,
        CodecConformance<Signature> => 64,
        CodecConformance<Certificate> => 64,
        CodecConformance<LightCertificate> => 64,
        CodecConformance<FallbackProof<ed25519::PublicKey, ed25519::PublicKey>> => 64,
    }
}
