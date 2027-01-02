use super::*;
use commonware_codec::Encode as _;
use commonware_consensus::{
    simplex::{
        scheme::wots_c::fallback::{LightVerifier, Proof},
        types::Subject,
    },
    types::{Round, View},
};
use commonware_cryptography::{
    certificate::{Attester as _, StatefulSigner as _, Verifier as _},
    keccak256,
};
use commonware_evm_rules::DEFAULT_CHAIN_ID;
use commonware_utils::{non_empty, test_rng};

type Layout = TreeLayout<2, 3>;
type Preset = WotsCPreset<Layout>;
type Light = LightVerifier<Identity, WotsCKeccakW512, Layout, Identity>;

#[test]
fn boundary_proves_mixed_votes_and_preserves_the_local_counter() {
    // Only two of four names register trees. Every quorum needs at least
    // one of those votes and one fallback vote.
    let epoch = Epoch::new(7);
    let mut members = Vec::new();
    let mut presets = Vec::new();
    for i in 1..=4u8 {
        let key = IdentityKey::from_seed(u64::from(i));
        let seed = Secret::new([i; 32]);
        let name = key.public_key();
        let registration = (i <= 2).then(|| {
            let roots = roots::<Layout>(&seed, DEFAULT_CHAIN_ID, &name, epoch, &Sequential);
            alloy_primitives::Bytes::copy_from_slice(&roots.encode())
        });
        members.push((name, registration));
        presets.push(Preset::new(key, Some(seed)));
    }
    let committee = Committee {
        chain_id: DEFAULT_CHAIN_ID,
        epoch,
        members: Map::try_from(members).unwrap(),
    };
    let checkpoint = Preset::checkpoint(&committee).unwrap();
    let verifier = presets[0].verifier(&committee).unwrap();
    let subject = Subject::<keccak256::Digest>::Nullify {
        round: Round::new(epoch, View::new(1)),
    };
    assert!(verifier.sign_after(subject, 0).is_none());

    // A late validator can use its stable key in the very first view.
    let votes = presets
        .iter()
        .take(3)
        .map(|p| p.build(&committee).unwrap().sign_after(subject, 0).unwrap())
        .collect::<Vec<_>>();
    assert!(matches!(votes[0].signature.get(), Some(Proof::Wots(_))));
    assert!(matches!(votes[1].signature.get(), Some(Proof::Wots(_))));
    assert!(matches!(votes[2].signature.get(), Some(Proof::Fallback(_))));
    let certificate = verifier
        .assemble(non_empty![@votes.iter().cloned()], &Sequential)
        .unwrap();
    let mut rng = test_rng();
    assert!(verifier.verify_certificate(&mut rng, subject, &certificate, &Sequential));
    let proof = verifier
        .prover(&Sequential)
        .unwrap()
        .prove(certificate)
        .unwrap();
    let mut verify = |chain_id, checkpoint| {
        Light::new(&namespace(chain_id), epoch, Policy::Counter, checkpoint).verify_certificate(
            &mut rng,
            subject,
            &proof,
            &Sequential,
        )
    };
    assert!(verify(DEFAULT_CHAIN_ID, checkpoint));
    assert!(!verify(DEFAULT_CHAIN_ID + 1, checkpoint));
    let mut changed = checkpoint;
    changed.1 = keccak256::Digest([7; 32]);
    assert!(!verify(DEFAULT_CHAIN_ID, changed));
    changed = checkpoint;
    changed.0.root = keccak256::Digest([8; 32]);
    assert!(!verify(DEFAULT_CHAIN_ID, changed));

    // A clone sees the spent slot. On restart Simplex replays the durable
    // signature before signing, even when a public verifier was opened first.
    assert_eq!(
        presets[0].clone().build(&committee).unwrap().next_slot(),
        Some(1)
    );
    drop(presets);
    let key = IdentityKey::from_seed(1);
    let restored = Preset::new(key.clone(), Some(Secret::new([1; 32])));
    let live = restored.build(&committee).unwrap();
    assert_eq!(live.apply_signature(&votes[0].signature), Some(0));
    assert_eq!(live.next_slot(), Some(1));
    let fallback = Preset::new(key.clone(), None).build(&committee).unwrap();
    assert_eq!(fallback.next_slot(), None);
    let second = Subject::<keccak256::Digest>::Nullify {
        round: Round::new(epoch, View::new(2)),
    };
    let vote = fallback.sign_after(second, 0).unwrap();
    assert!(matches!(vote.signature.get(), Some(Proof::Fallback(_))));
    assert!(verifier.verify_attestation(&mut rng, second, &vote, &Sequential));

    // Neither a stale bootstrap record nor a conflicting live roster may
    // reset a counter. A later valid epoch can start without any roots.
    let mut next = committee.clone();
    next.epoch = epoch.next();
    assert!(restored.build(&next).is_err());
    let mut conflict = committee.clone();
    *conflict.members.get_value_mut(&key.public_key()).unwrap() = None;
    assert!(restored.build(&conflict).is_err());
    assert!(
        Preset::new(key, Some(Secret::new([7; 32])))
            .build(&committee)
            .is_err()
    );
    next.members = next.members.map_values(|_, _| None);
    assert_eq!(restored.build(&next).unwrap().next_slot(), None);
    assert!(restored.build(&committee).is_err());
}
