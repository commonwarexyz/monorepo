use super::*;
use crate::{
    Ed25519Preset, Fork, Forks, GenesisAccount, SchemeBuilder,
    consensus::Committee,
    state::{GenesisSnapshot, build_genesis_alloc},
    types::block::{BlockFormat, Coded},
};
use alloy_consensus::Header;
use alloy_primitives::Address;
use commonware_consensus::simplex::types::{
    Finalization, Finalize, Notarization, Notarize, Nullification, Nullify, Proposal, Vote,
};
use commonware_cryptography::{Signer as _, ed25519, keccak256};
use commonware_evm_rules::{AdminValidatorPolicy, ExtraData, Submission, ValidatorPeer};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, deterministic};
use commonware_utils::{non_empty, test_rng};
use std::{collections::BTreeMap, net::Ipv4Addr};

type Scheme = <Ed25519Preset as SchemeBuilder>::Scheme;
type Policy = AdminValidatorPolicy<ed25519::PublicKey>;

fn header(number: u64, epoch: u64, view: u64) -> Header {
    Header {
        number,
        extra_data: ExtraData::new(epoch, view).encode(),
        ..Default::default()
    }
}

fn registry(
    presets: &[Ed25519Preset],
    port: u16,
    proposers: &[usize],
) -> (Policy, BTreeMap<Address, GenesisAccount>) {
    let mut names: Vec<_> = presets.iter().map(SchemeBuilder::name).collect();
    names.sort();
    let peers = names
        .into_iter()
        .enumerate()
        .map(|(i, name)| {
            let mut peer =
                ValidatorPeer::symmetric(name.clone(), (Ipv4Addr::LOCALHOST, 1234).into());
            peer.proposer = proposers.contains(&i);
            if peer.proposer && i != 0 {
                peer.submission = Some(Submission::new("relay.example", port + i as u16).unwrap());
            }
            (name, peer)
        })
        .collect::<Vec<_>>();
    let observer = ed25519::PrivateKey::from_seed(9).public_key();
    let secondary = ValidatorPeer::secondary(observer.clone(), (Ipv4Addr::LOCALHOST, 1235).into());
    let policy = Policy::new(Address::ZERO, Map::try_from(peers).unwrap())
        .with_secondaries(Map::try_from([(observer, secondary)]).unwrap());
    let alloc = build_genesis_alloc(
        &BTreeMap::new(),
        &policy.system_accounts(),
        &policy.genesis_storage().unwrap(),
    );
    (policy, alloc)
}

fn schemes(presets: &[Ed25519Preset], committee: &Committee<ed25519::PublicKey>) -> Vec<Scheme> {
    presets
        .iter()
        .map(|p| p.build(committee).unwrap())
        .collect()
}

fn nullify(signers: &[Scheme], epoch: u64, view: u64) -> Bytes {
    let round = Round::new(Epoch::new(epoch), View::new(view));
    let votes: Vec<_> = signers
        .iter()
        .map(|s| Nullify::sign::<keccak256::Digest>(s, round).unwrap())
        .collect();
    let cert =
        Nullification::from_nullifies(&signers[0], non_empty![@votes.iter()], &Sequential).unwrap();
    encode_certificate(&Activity::<Scheme, keccak256::Digest>::Nullification(cert)).unwrap()
}

#[test]
fn certificates_and_finalized_state_advance_independently() {
    deterministic::Runner::default().start(|_| async move {
        // The observer has a handshake record but no voting seat.
        let presets: Vec<_> = (1..=4)
            .map(|i| Ed25519Preset::new(ed25519::PrivateKey::from_seed(i)))
            .collect();
        let observer = Ed25519Preset::new(ed25519::PrivateKey::from_seed(9));
        let (policy, alloc) = registry(&presets, 3000, &[0, 1, 2, 3]);
        let state = GenesisSnapshot(&alloc);
        let peers = policy.validators(0, &state).await.unwrap();
        let network = policy.peers(0, &state).await.unwrap();
        assert_eq!(network.secondaries.get(0), Some(&observer.name()));
        assert_eq!(network.validators, peers);
        assert_eq!(peers.len(), 4);
        let committee = Committee::from_peers::<Policy>(1, Epoch::zero(), &peers);
        let signers = schemes(&presets, &committee);
        let fork = Fork {
            blocks_per_epoch: 4,
            term_length: 4,
            ..Default::default()
        };
        let mut forks = Forks::new(fork).unwrap();
        forks
            .schedule(
                1,
                Fork {
                    rotate_epoch_leader: false,
                    term_length: 1,
                    ..fork
                },
            )
            .unwrap();
        let genesis = header(0, 0, 0);
        let mut verifier = RouteVerifier::<Ed25519Preset>::new(
            1,
            genesis.hash_slow(),
            &genesis,
            &forks,
            &policy,
            &observer,
            &state,
        )
        .await
        .unwrap();
        let mut rng = test_rng();
        assert_eq!((verifier.routes().view, verifier.routes().leader), (1, 1));
        assert_eq!(verifier.routes().validators[0], None);

        // A vote, an altered signed payload and malformed frames all leave view one intact.
        let round = Round::new(Epoch::zero(), View::new(1));
        let proposal = Proposal::new(round, View::zero(), keccak256::Digest([3; 32]));
        assert!(Notarize::sign(&observer.build(&committee).unwrap(), proposal.clone()).is_none());
        let votes: Vec<_> = signers
            .iter()
            .take(3)
            .map(|s| Notarize::sign(s, proposal.clone()).unwrap())
            .collect();
        let proof =
            Notarization::from_notarizes(&signers[0], non_empty![@votes.iter()], &Sequential)
                .unwrap();
        let raw = encode_certificate(&Activity::Notarization(proof.clone())).unwrap();
        assert!(encode_certificate(&Activity::Certification(proof.clone())).is_none());
        let mut forged = proof.clone();
        forged.proposal.payload = keccak256::Digest([4; 32]);
        let mut trailing = raw.to_vec();
        trailing.push(0);
        for invalid in [
            Vote::Notarize(votes[0].clone()).encode(),
            Certificate::Notarization(forged).encode(),
            raw.slice(..raw.len() - 1),
            trailing.into(),
            vec![0; Certificate::<Scheme, keccak256::Digest>::max_encode_size(4) + 1].into(),
        ] {
            assert!(!verifier.observe(&invalid, &mut rng, &Sequential));
        }
        assert!(verifier.observe(&raw, &mut rng, &Sequential));
        assert_eq!(verifier.routes().view, 2);

        // The same names can sign in another domain. Only this epoch and domain count.
        let other: Vec<_> = presets
            .iter()
            .cloned()
            .map(|p| p.with_namespace(b"other".to_vec()))
            .collect();
        let wrong = schemes(&other, &committee);
        assert!(!verifier.observe(&nullify(&wrong, 0, 3), &mut rng, &Sequential));
        assert!(!verifier.observe(&nullify(&signers, 1, 3), &mut rng, &Sequential));
        assert!(!verifier.observe(&nullify(&signers, 0, u64::MAX), &mut rng, &Sequential));
        let skip = nullify(&signers, 0, 3);
        assert!(verifier.observe(&skip, &mut rng, &Sequential));
        assert!(!verifier.observe(&raw, &mut rng, &Sequential));
        assert!(!verifier.observe(&skip, &mut rng, &Sequential));
        assert_eq!((verifier.routes().view, verifier.routes().leader), (5, 2));

        // A newly finalized address overrides the old one without rolling back the skip.
        let (_, edited) = registry(&presets, 4000, &[0, 1, 2, 3]);
        let updated = GenesisSnapshot(&edited);
        let first = header(1, 0, 1);
        assert!(
            verifier
                .refresh(&first, &forks, &policy, &observer, &updated)
                .await
                .unwrap()
        );
        assert_eq!(verifier.routes().view, 5);
        assert_eq!(
            verifier.routes().validators[2],
            Some(("relay.example".into(), 4002))
        );
        assert!(
            !verifier
                .refresh(&genesis, &forks, &policy, &observer, &state)
                .await
                .unwrap()
        );
        assert!(
            verifier
                .refresh(&header(2, 1, 5), &forks, &policy, &observer, &updated)
                .await
                .is_err()
        );
        assert_eq!(verifier.routes().height, 1);

        // Restart at an interior parent, then switch to the scheduled single-view terms.
        let second = header(2, 0, 5);
        let restored = RouteVerifier::<Ed25519Preset>::new(
            1,
            genesis.hash_slow(),
            &second,
            &forks,
            &policy,
            &observer,
            &updated,
        )
        .await
        .unwrap();
        assert_eq!(restored.routes().view, 6);

        // Keep every voting key, but restrict leadership to seats 0 and 3.
        // A snapshot cannot replace the schedule before the epoch boundary.
        let (_, restricted) = registry(&presets, 4000, &[0, 3]);
        let restricted = GenesisSnapshot(&restricted);
        let original = verifier.routes().clone();
        assert!(
            verifier
                .refresh(&second, &forks, &policy, &observer, &restricted)
                .await
                .is_err()
        );
        assert_eq!(verifier.routes(), &original);
        assert!(
            verifier
                .refresh(&second, &forks, &policy, &observer, &updated)
                .await
                .unwrap()
        );
        assert_eq!(verifier.routes(), restored.routes());

        // The boundary installs the new rules and proposer set together.
        assert!(
            verifier
                .refresh(&header(3, 0, 6), &forks, &policy, &observer, &restricted)
                .await
                .unwrap()
        );
        assert_eq!(
            (
                verifier.routes().epoch,
                verifier.routes().view,
                verifier.routes().leader
            ),
            (1, 1, 3)
        );
        assert_eq!(
            verifier.routes().validators,
            [None, None, None, Some(("relay.example".into(), 4003))]
        );

        // All four voters can sign. A proposer without a relay still takes
        // its turn, so RPC cannot silently substitute the other proposer.
        assert!(!verifier.observe(&skip, &mut rng, &Sequential));
        assert!(verifier.observe(&nullify(&signers, 1, 1), &mut rng, &Sequential));
        assert_eq!((verifier.routes().view, verifier.routes().leader), (2, 0));
        assert!(verifier.observe(&nullify(&signers, 1, 2), &mut rng, &Sequential));
        assert_eq!((verifier.routes().view, verifier.routes().leader), (3, 3));

        // Both formats use the same keys but sign different proposal commitments.
        let mut coded = RouteVerifier::<Ed25519Preset, Coded>::new(
            1,
            genesis.hash_slow(),
            &genesis,
            &forks,
            &policy,
            &observer,
            &state,
        )
        .await
        .unwrap();
        assert!(!coded.observe(&raw, &mut rng, &Sequential));
        let payload = <Coded as BlockFormat<ed25519::PublicKey>>::genesis_parent(4);
        let proposal = Proposal::new(round, View::zero(), payload);
        let votes: Vec<_> = signers
            .iter()
            .map(|s| Finalize::sign(s, proposal.clone()).unwrap())
            .collect();
        let cert =
            Finalization::from_finalizes(&signers[0], non_empty![@votes.iter()], &Sequential)
                .unwrap();
        let raw = encode_certificate(&Activity::Finalization(cert)).unwrap();
        assert!(coded.observe(&raw, &mut rng, &Sequential));
        assert_eq!(coded.routes().view, 2);
    });
}
