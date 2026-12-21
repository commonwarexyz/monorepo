use super::*;
use crate::{
    simplex::{
        scheme::wots_c,
        types::{Nullify, Proposal, Vote},
    },
    types::{Round, View},
};
use commonware_codec::{Decode, DecodeExt, EncodeSize, Error, MaxEncodeSize};
use commonware_cryptography::{
    Blake3, Hasher, Sha3_256, Sha256, Verifier as _,
    certificate::{
        AssemblyError, Attestation, Attester, Signer as _, Signers, StatefulSigner as _, Verifier,
        individual, mocks::Fixture,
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

fn committee() -> Fixture<TestScheme> {
    fixture(&mut TestRng::new(41), NS, EPOCH, 4)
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
    } = fixture::<V, Tree, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, 1);
    let roster = verifier.fallback.roster();
    let prover = verifier.prover(&Sequential).unwrap();
    let (tree, digest) = prover.checkpoint();
    assert_eq!(digest, H::hash(&[ROSTER_DOMAIN, &roster.encode()]));
    let namespace = |domain: &[u8]| {
        H::hash(&[
            domain,
            &EPOCH.get().to_be_bytes(),
            &[ASSIGNED],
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
    } = committee();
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
    let restarted = committee().schemes.remove(0);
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
    } = committee();
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, prover.checkpoint()).unwrap();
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

    // Two authentic signatures still fall short on either side of the cutoff.
    let mut short_wots = wots.clone();
    let c = short_wots.wots.as_mut().unwrap();
    let pair = Signers::new(4, c.signers.iter().take(2)).unwrap();
    c.signers = pair.clone();
    c.signatures.truncate(2);
    let mut short_fallback = fallback.clone();
    let signatures = fallback.fallback.as_ref().unwrap().signatures();
    short_fallback.fallback = Some(individual::Certificate::new(pair, signatures[..2].to_vec()));
    for (view, short) in [(8, short_wots), (9, short_fallback)] {
        assert!(!verifier.verify_certificate(&mut rng, timeout(view), &short, &Sequential));
        let proof = prover.prove(short).unwrap();
        assert!(!light.verify_certificate(&mut rng, timeout(view), &proof, &Sequential));
    }

    // A valid quorum cannot carry an extra signature type, even across the cutoff.
    let mixed = Certificate {
        wots: wots.wots.clone(),
        fallback: fallback.fallback.clone(),
    };
    let proof = prover.prove(mixed.clone()).unwrap();
    for view in [8, 9] {
        assert!(!verifier.verify_certificate(&mut rng, timeout(view), &mixed, &Sequential));
        assert!(!light.verify_certificate(&mut rng, timeout(view), &proof, &Sequential));
    }

    // Substituting the fallback registration changes the authenticated signing context.
    let (commitment, _) = prover.checkpoint();
    let wrong = Light::new(NS, EPOCH, (commitment, Digest::EMPTY)).unwrap();
    let proof = prover.prove(fallback).unwrap();
    assert!(!wrong.verify_certificate(&mut rng, timeout(9), &proof, &Sequential));
}

#[test]
fn valid_signatures_under_the_wrong_key_are_rejected() {
    let Fixture {
        schemes, verifier, ..
    } = committee();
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
    let light = Light::new(NS, EPOCH, prover.checkpoint()).unwrap();
    for votes in [&early, &wrong_slot] {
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
    }

    // Assembly has no subject, so a mixture cannot implicate any particular signer.
    for votes in [[&early[0], &early[1], &good], [&good, &early[0], &early[1]]] {
        assert_eq!(
            verifier.assemble(non_empty![@votes.into_iter().cloned()], &Sequential),
            Err(AssemblyError::RecoveryFailed)
        );
    }

    // A single signature type can assemble, but the signed view still rules out these keys.
    for votes in [
        [&early[0], &early[1], &early[2]],
        [&wrong_slot[0], &wrong_slot[1], &wrong_slot[2]],
        [&wrong_slot[0], &wrong_slot[1], &good],
        [&good, &wrong_slot[0], &wrong_slot[1]],
    ] {
        let candidate = verifier
            .assemble(non_empty![@votes.into_iter().cloned()], &Sequential)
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

#[test]
fn registration_requires_a_matching_full_tree_and_fallback_key() {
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
            roots(1),
            roster.clone(),
            tree(1),
            keys[0].clone()
        )
        .is_none()
    );

    // A verifier also requires the same participant list in both registrations.
    let different = BiMap::try_from([(names[0].clone(), keys[0].public_key())]).unwrap();
    assert!(TestScheme::verifier(NS, EPOCH, roots(2), different).is_none());

    // Matching full registrations authorize signing.
    assert!(TestScheme::signer(NS, EPOCH, roots(2), roster, tree(2), keys[0].clone()).is_some());
}

#[test]
fn lazy_attestations_keep_adjacent_signatures_separate() {
    let Fixture {
        schemes, verifier, ..
    } = committee();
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
    }: Fixture<SlhScheme> = fixture(&mut test_rng(), NS, EPOCH, 1);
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
