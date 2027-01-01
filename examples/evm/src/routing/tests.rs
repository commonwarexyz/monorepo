use super::*;
use commonware_consensus::{
    simplex::types::{Activity, Nullification, Nullify},
    types::{Round, View},
};
use commonware_cryptography::{Signer as _, ed25519, keccak256};
use commonware_evm::{
    Ed25519Preset, Fork, GenesisAccount,
    consensus::{Committee, encode_certificate},
    rules::{AdminValidatorPolicy, ExtraData, Submission, ValidatorPeer},
    state::{GenesisSnapshot, build_genesis_alloc},
};
use commonware_runtime::{Runner as _, deterministic};
use commonware_utils::{NZUsize, non_empty, ordered::Map};
use std::{collections::BTreeMap, net::Ipv4Addr};

type Policy = AdminValidatorPolicy<ed25519::PublicKey>;
type EdScheme = <Ed25519Preset as SchemeBuilder>::Scheme;

fn header(number: u64, epoch: u64, view: u64) -> Header {
    Header {
        number,
        extra_data: ExtraData::new(epoch, view).encode(),
        ..Default::default()
    }
}

fn registry(presets: &[Ed25519Preset], port: u16) -> Policy {
    let peers = presets
        .iter()
        .enumerate()
        .map(|(i, preset)| {
            let name = preset.name();
            let mut peer =
                ValidatorPeer::symmetric(name.clone(), (Ipv4Addr::LOCALHOST, 1234).into());
            peer.submission = Some(Submission::new("relay.example", port + i as u16).unwrap());
            (name, peer)
        })
        .collect::<Vec<_>>();
    Policy::new(Address::ZERO, Map::try_from(peers).unwrap())
}

fn allocation(policy: &Policy) -> BTreeMap<Address, GenesisAccount> {
    build_genesis_alloc(
        &BTreeMap::new(),
        &policy.system_accounts(),
        &policy.genesis_storage().unwrap(),
    )
}

fn nullification(signers: &[EdScheme], epoch: Epoch, view: u64) -> Bytes {
    let round = Round::new(epoch, View::new(view));
    let votes: Vec<_> = signers
        .iter()
        .map(|signer| Nullify::sign::<keccak256::Digest>(signer, round).unwrap())
        .collect();
    let proof =
        Nullification::from_nullifies(&signers[0], non_empty![@votes.iter()], &Sequential).unwrap();
    encode_certificate(&Activity::<EdScheme, keccak256::Digest>::Nullification(
        proof,
    ))
    .unwrap()
}

#[test]
fn relay_edit_keeps_the_live_view_and_rebootstrap_uses_published_state() {
    deterministic::Runner::default().start(|_| async move {
        // Fix seat order so the port identifies the elected seat at each height.
        let mut presets: Vec<_> = (1..=4)
            .map(|seed| Ed25519Preset::new(ed25519::PrivateKey::from_seed(seed)))
            .collect();
        presets.sort_by_key(SchemeBuilder::name);
        let policy = registry(&presets, 3000);
        let initial = allocation(&policy);
        let edited = allocation(&registry(&presets, 4000));
        let genesis = header(0, 0, 0);
        let chain = ChainIdentity::new(1, genesis.hash_slow());
        let forks = Forks::new(Fork {
            blocks_per_epoch: 4,
            term_length: 4,
            ..Default::default()
        })
        .unwrap();
        let observer = Ed25519Preset::new(ed25519::PrivateKey::from_seed(9));
        let mut election =
            IndexedElection::<_, _, Whole>::new(forks.clone(), policy.clone(), observer.clone());
        let initial = GenesisSnapshot(&initial);
        let edited = GenesisSnapshot(&edited);
        let epoch = Epoch::zero();
        let peers = policy.validators(epoch.get(), &initial).await.unwrap();
        let committee = Committee::from_peers::<Policy>(chain.chain_id, epoch, &peers);
        let signers: Vec<_> = presets
            .iter()
            .map(|p| p.build(&committee).unwrap())
            .collect();
        let certificate = nullification(&signers, epoch, 3);
        assert!(!election.advance(&certificate));

        // A bounded live feed can lose frames. Its remaining certificate is enough to elect.
        election
            .install_snapshot(chain, &genesis, &initial)
            .await
            .unwrap();
        assert_eq!(election.current(), (0, Some(("relay.example", 3001))));
        let wrong_domain: Vec<_> = presets
            .iter()
            .cloned()
            .map(|p| {
                p.with_namespace(b"_COMMONWARE_EVM_EXAMPLE_OTHER_CHAIN")
                    .build(&committee)
                    .unwrap()
            })
            .collect();
        assert!(!election.advance(&nullification(&wrong_domain, epoch, 3)));
        assert_eq!(election.current(), (0, Some(("relay.example", 3001))));
        let (send, mut receive) = ring::channel(NZUsize!(1));
        assert!(send.send_lossy(Bytes::from_static(b"invalid frame")));
        assert!(send.send_lossy(certificate.clone()));
        assert!(election.advance(&receive.recv().await.unwrap()));
        assert_eq!(election.current(), (0, Some(("relay.example", 3002))));

        // A finalized edit changes the address of the live leader, even behind its view.
        let edit = header(1, 0, 1);
        election
            .install_snapshot(chain, &edit, &edited)
            .await
            .unwrap();
        assert_eq!(election.current(), (0, Some(("relay.example", 4002))));
        assert!(!election.advance(&certificate));
        election
            .install_snapshot(chain, &genesis, &initial)
            .await
            .unwrap();
        assert_eq!(election.current(), (0, Some(("relay.example", 4002))));

        // A new follower starts at the published floor and consumes a fresh live certificate.
        drop(send);
        assert_eq!(receive.recv().await, None);
        let mut restarted = IndexedElection::<_, _, Whole>::new(forks, policy, observer);
        let tip = header(2, 0, 5);
        restarted
            .install_snapshot(chain, &tip, &edited)
            .await
            .unwrap();
        assert_eq!(restarted.current(), election.current());
        assert!(!restarted.advance(&certificate));
        assert!(restarted.advance(&nullification(&signers, epoch, 6)));
        assert_eq!(restarted.current(), (0, Some(("relay.example", 4003))));

        // A mismatched chain cannot install state even at a higher height.
        let wrong_chain = ChainIdentity::new(chain.chain_id + 1, chain.genesis);
        assert!(
            restarted
                .install_snapshot(wrong_chain, &header(3, 0, 9), &initial)
                .await
                .is_err()
        );
        assert_eq!(restarted.current(), (0, Some(("relay.example", 4003))));
    });
}
