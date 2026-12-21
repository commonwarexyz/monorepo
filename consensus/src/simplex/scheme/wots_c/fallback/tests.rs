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
        AssemblyError, Attestation, Attester, Signer as _, StatefulSigner as _, Verifier,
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
use commonware_utils::{TestRng, non_empty, test_rng};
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

/// The fixed schedule accepts out-of-order votes but never signs twice in the same slot.
#[test]
fn assigned_slots_allow_late_votes_and_exclude_conflicts() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Assigned);
    let voter = &schemes[0];
    let clone = voter.clone();
    let mut rng = test_rng();

    // Finalize and nullify share the second slot of view 8 across all clones.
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
fn certificates_follow_the_signed_view_in_mixed_batches_and_light_proofs() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Assigned);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, Policy::Assigned, prover.checkpoint()).unwrap();
    let mut rng = test_rng();

    // The same quorum can switch schemes and still verify an earlier certificate.
    let build = |view| {
        let votes = schemes
            .iter()
            .take(3)
            .map(|s| s.sign_after(timeout(view), 0).unwrap());
        verifier.assemble(non_empty![@votes], &Sequential).unwrap()
    };
    let wots = build(8);
    let fallback = build(9);
    let batch = [
        (timeout(9), &fallback),
        (timeout(8), &fallback),
        (timeout(8), &wots),
        (timeout(9), &wots),
    ];
    assert_eq!(
        verifier.verify_certificates(&mut rng, &batch, &Sequential),
        [true, false, true, false]
    );

    // Bound both decoders and require a valid proof under the same checkpoint.
    for (view, certificate) in [(8, &wots), (9, &fallback)] {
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
        assert!(!light.verify_certificate(&mut rng, timeout(17 - view), &proof, &Sequential));
    }

    // Substituting the fallback registration changes the authenticated signing context.
    let (commitment, _) = prover.checkpoint();
    let wrong = Light::new(NS, EPOCH, Policy::Assigned, (commitment, Digest::EMPTY)).unwrap();
    let proof = prover.prove(fallback).unwrap();
    assert!(!wrong.verify_certificate(&mut rng, timeout(9), &proof, &Sequential));
}

#[test]
fn valid_signatures_under_the_wrong_key_are_rejected() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Assigned);
    let subject = timeout(8);
    let mut rng = test_rng();

    // Bypass the scheduling rule to model a signer using a real fallback key early.
    let mut early = Vec::new();
    let mut wrong_slot = Vec::new();
    for scheme in &schemes[..3] {
        let att = scheme.fallback.sign(subject).unwrap();
        assert!(
            verifier
                .fallback
                .verify_attestation(&mut rng, subject, &att, &Sequential)
        );
        early.push(Attestation::<TestScheme> {
            signer: att.signer,
            signature: Proof::Fallback(att.signature.get().unwrap().clone()).into(),
        });

        // Sign the right subject with another valid leaf from the same tree.
        let mut signer = scheme.assigned.as_ref().unwrap().lock();
        let signature = signer.sign(0, subject).unwrap();
        let ordinary = Attestation {
            signer: att.signer,
            signature: signature.clone().into(),
        };
        assert!(
            verifier
                .wots
                .verify_attestation(&mut rng, subject, &ordinary, &Sequential)
        );
        wrong_slot.push(Attestation::<TestScheme> {
            signer: att.signer,
            signature: Proof::Wots(signature).into(),
        });
    }

    // Reject the bad vote individually and identify its signer during assembly.
    let good = schemes[3].sign_after(subject, 0).unwrap();
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, Policy::Assigned, prover.checkpoint()).unwrap();
    for votes in [early, wrong_slot] {
        let bad = &votes[0];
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

        // Raw assembly has no subject. Only verification can identify a wrong key.
        for inputs in [
            [bad, &votes[1], &good],
            [&good, bad, &votes[1]],
            [bad, &votes[1], &votes[2]],
        ] {
            let candidate = verifier
                .assemble(non_empty![@inputs.into_iter().cloned()], &Sequential)
                .unwrap();
            assert!(!verifier.verify_certificate(&mut rng, subject, &candidate, &Sequential));
            assert_eq!(
                verifier.verify_certificates(&mut rng, &[(subject, &candidate)], &Sequential),
                [false]
            );
            let proof = prover.prove(candidate).unwrap();
            assert!(!light.verify_certificate(&mut rng, subject, &proof, &Sequential));
        }
    }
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

/// An optimistic vote across the cutoff must leave the last key for the current timeout.
#[test]
fn counter_protects_the_last_timeout_from_optimistic_votes() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Counter);
    let voter = &schemes[0];
    let mut rng = test_rng();

    // Leave exactly one key for the last mandatory WOTS+C vote.
    spend_pairs(voter, 7);
    let first = Notarize::sign(voter, proposal(8)).unwrap().attestation;
    assert!(matches!(first.signature.get(), Some(Proof::Wots(s)) if s.slot == 14));

    // The optimistic vote uses fallback even with a key left.
    let next = proposal(9);
    let future = Subject::Notarize { proposal: &next };
    let ahead = voter.sign_after(future, 7).unwrap();
    assert!(matches!(ahead.signature.get(), Some(Proof::Fallback(_))));
    assert!(verifier.verify_attestation(&mut rng, future, &ahead, &Sequential));
    assert_eq!(voter.next_slot(), Some(15));

    // A finalization covering view 8 releases the last key for the same proposal.
    let caught_up = &schemes[1];
    spend_pairs(caught_up, 7);
    Notarize::sign(caught_up, proposal(8)).unwrap();
    let on_time = caught_up.sign_after(future, 8).unwrap();
    assert!(matches!(on_time.signature.get(), Some(Proof::Wots(s)) if s.slot == 15));

    // A fallback vote cannot advance or erase the counter during recovery.
    let restarted = committee(Policy::Counter).schemes.remove(0);
    assert_eq!(restarted.apply_signature(&first.signature), Some(14));
    assert_eq!(restarted.apply_signature(&ahead.signature), None);
    assert_eq!(restarted.next_slot(), Some(15));
    let last = restarted.sign_after(timeout(8), 0).unwrap();
    assert!(matches!(last.signature.get(), Some(Proof::Wots(s)) if s.slot == 15));
    assert!(verifier.verify_attestation(&mut rng, timeout(8), &last, &Sequential));

    // Neither a late record nor repeated replay can rewind an exhausted counter.
    let restarted = committee(Policy::Counter).schemes.remove(0);
    for vote in [&last, &first, &ahead, &last] {
        restarted.apply_signature(&vote.signature);
        assert_eq!(restarted.next_slot(), Some(16));
    }
    assert!(restarted.sign_after(timeout(7), 0).is_none());
    for view in [9, 10, u64::MAX] {
        let vote = restarted.sign_after(timeout(view), 0).unwrap();
        assert!(matches!(vote.signature.get(), Some(Proof::Fallback(_))));
        assert!(verifier.verify_attestation(&mut rng, timeout(view), &vote, &Sequential));
    }
}

#[test]
fn counter_reserves_keys_until_the_window_is_finalized() {
    let Fixture { schemes, .. } = committee(Policy::Counter);

    // Direct vote constructors have no evidence that earlier votes have retired.
    let signer = &schemes[0];
    let next = proposal(9);
    let notarize = Notarize::sign(signer, next.clone()).unwrap();
    let finalize = Finalize::sign(signer, next.clone()).unwrap();
    let nullify = Nullify::sign::<Hash>(signer, Round::new(EPOCH, View::new(10))).unwrap();
    for vote in [
        notarize.attestation,
        finalize.attestation,
        nullify.attestation,
    ] {
        assert!(matches!(vote.signature.get(), Some(Proof::Fallback(_))));
    }
    assert_eq!(signer.next_slot(), Some(0));

    // Only the finalized position changes which key signs the same decisions.
    for (signer, finalized) in [(&schemes[1], 7), (&schemes[2], 8)] {
        for subject in [Subject::Finalize { proposal: &next }, timeout(10)] {
            let attestation = signer.sign_after(subject, finalized).unwrap();
            assert_eq!(
                matches!(attestation.signature.get().unwrap(), Proof::Wots(_)),
                finalized == 8
            );
        }
    }
}

#[test]
fn counter_counts_each_identity_once_across_both_schemes() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Counter);
    let mut rng = test_rng();
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, Policy::Counter, prover.checkpoint()).unwrap();

    // Three voters sign the same proposal. Only the third still needs
    // a key for an earlier view. Neither signature type alone has a quorum.
    //
    // signer       0         1          2           3
    // finalized    8         8          7
    // vote for 9   slot 2    slot 0     fallback    silent
    let last = proposal(8);
    schemes[0]
        .sign_after(Subject::Notarize { proposal: &last }, 0)
        .unwrap();
    schemes[0]
        .sign_after(Subject::Finalize { proposal: &last }, 0)
        .unwrap();
    let next = proposal(9);
    let late = Subject::Notarize { proposal: &next };
    let [a, b, c] = [(0, 8), (1, 8), (2, 7)]
        .map(|(i, finalized)| schemes[i].sign_after(late, finalized).unwrap());
    assert!(matches!(a.signature.get(), Some(Proof::Wots(s)) if s.slot == 2));
    assert!(matches!(b.signature.get(), Some(Proof::Wots(s)) if s.slot == 0));
    assert!(matches!(c.signature.get(), Some(Proof::Fallback(_))));
    let votes = [c.clone(), b.clone(), a.clone()];
    let mixed = verifier
        .optimistic_assemble(&mut rng, late, votes, [], &Sequential)
        .unwrap_or_else(|_| panic!("valid mixed quorum rejected"));
    assert!(verifier.verify_certificate(&mut rng, late, &mixed, &Sequential));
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
    assert!(light.verify_certificate(&mut rng, late, &proof, &Sequential));

    // A real fallback signature from signer 0 cannot count alongside its WOTS+C vote.
    let other = schemes[0].fallback.sign(late).unwrap();
    let duplicate = Attestation::<TestScheme> {
        signer: other.signer,
        signature: Proof::Fallback(other.signature.get().unwrap().clone()).into(),
    };
    assert!(matches!(
        verifier.assemble(non_empty![a.clone(), b, duplicate, c.clone()], &Sequential),
        Err(AssemblyError::DuplicateSigner(i)) if i == a.signer
    ));
    assert!(matches!(
        verifier.assemble(non_empty![a.clone(), c.clone()], &Sequential),
        Err(AssemblyError::InsufficientAttestations(3, 2))
    ));

    // Bypass assembly. Both constituent proofs are authentic, including the overlap.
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
    wrong.wots.as_mut().unwrap().signatures[0].slot ^= 1;
    let mut bad_fallback = mixed.clone();
    let wrong_view = Subject::Notarize {
        proposal: &proposal(10),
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
            verifier.verify_certificates(&mut rng, &[(late, invalid), (late, &mixed)], &Sequential),
            [false, true]
        );
        let proof = prover.prove(invalid.clone()).unwrap();
        assert!(!light.verify_certificate(&mut rng, late, &proof, &Sequential));
    }

    // A valid post-window WOTS+C proof cannot cross the epoch's allocation rule.
    let fixed = committee(Policy::Assigned);
    assert!(
        !fixed
            .verifier
            .verify_attestation(&mut rng, late, &a, &Sequential)
    );
    assert!(
        !fixed
            .verifier
            .verify_attestation(&mut rng, late, &c, &Sequential)
    );
}

#[test]
fn counter_rejects_authentic_fallback_before_the_public_cutoff() {
    let Fixture {
        schemes, verifier, ..
    } = committee(Policy::Counter);
    let mut rng = test_rng();
    let early = timeout(8);
    let mut votes = Vec::new();
    for scheme in &schemes[..3] {
        let fallback = scheme.fallback.sign(early).unwrap();
        let att = Attestation::<TestScheme> {
            signer: fallback.signer,
            signature: Proof::Fallback(fallback.signature.get().unwrap().clone()).into(),
        };
        assert!(!verifier.verify_attestation(&mut rng, early, &att, &Sequential));
        votes.push(att);
    }

    // A quorum of real signatures still fails the view check on both paths.
    let candidate = verifier.assemble(non_empty![@votes], &Sequential).unwrap();
    assert!(!verifier.verify_certificate(&mut rng, early, &candidate, &Sequential));
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, Policy::Counter, prover.checkpoint()).unwrap();
    assert!(!light.verify_certificate(
        &mut rng,
        early,
        &prover.prove(candidate).unwrap(),
        &Sequential
    ));
}

/// Both policies require a full tree and a fallback key for the same participant.
#[rstest]
// The fixed signer must be able to use every assigned slot.
#[case::assigned(Policy::Assigned)]
// The counter signer must have enough keys for the entire window.
#[case::counter(Policy::Counter)]
fn registration_requires_a_matching_full_tree_and_fallback_key(#[case] policy: Policy) {
    let names = [
        ed25519::PrivateKey::from_seed(1).public_key(),
        ed25519::PrivateKey::from_seed(2).public_key(),
    ];
    let keys = [
        ed25519::PrivateKey::from_seed(3),
        ed25519::PrivateKey::from_seed(4),
    ];
    let roster = BiMap::try_from([
        (names[0].clone(), keys[0].public_key()),
        (names[1].clone(), keys[1].public_key()),
    ])
    .unwrap();
    let tree = |count| {
        EpochTree::<WotsCBlake3W16, Layout>::build_prefix([0; 32], [1; 16], count, &Sequential)
    };
    let other = EpochTree::<WotsCBlake3W16, Layout>::build([2; 32], [3; 16]);
    let roots = |count| {
        BiMap::try_from([
            (names[0].clone(), tree(count).roots()),
            (names[1].clone(), other.roots()),
        ])
        .unwrap()
    };

    // Reject a mismatched fallback key and a tree with only one active root.
    assert!(
        TestScheme::signer(
            NS,
            EPOCH,
            policy,
            roots(2),
            roster.clone(),
            tree(2),
            keys[1].clone()
        )
        .is_none()
    );
    assert!(
        TestScheme::signer(
            NS,
            EPOCH,
            policy,
            roots(1),
            roster.clone(),
            tree(1),
            keys[0].clone()
        )
        .is_none()
    );

    // A verifier also requires the same participant list in both registrations.
    let different = BiMap::try_from([(names[0].clone(), keys[0].public_key())]).unwrap();
    assert!(TestScheme::verifier(NS, EPOCH, policy, roots(2), different).is_none());

    // Matching full registrations authorize signing.
    assert!(
        TestScheme::signer(
            NS,
            EPOCH,
            policy,
            roots(2),
            roster,
            tree(2),
            keys[0].clone()
        )
        .is_some()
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
