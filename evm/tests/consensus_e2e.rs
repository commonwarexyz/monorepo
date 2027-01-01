//! Deterministic multi-validator consensus integration tests for `commonware-evm`.
//!
//! Spins up a full 4-validator cluster on `commonware_runtime::deterministic` +
//! `commonware_p2p::simulated`, exercising Simplex, Marshal, `glue::stateful`, 3-QMDB, and the
//! non-blocking outbox with real post-quantum (`FnDsa512Preset` and `MlDsa65Preset`) consensus.

// Checking Send for the validator traverses three QMDBs and the simulated network.
#![recursion_limit = "256"]

use alloy_primitives::{Address, B256, Bytes, U256, address};
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_consensus::types::Epoch;
use commonware_cryptography::{Secret, Signer as _, ed25519};
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FnDsaPrivateKey};
use commonware_cryptography_ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey};
use commonware_cryptography_wots_c::TreeLayout;
use commonware_evm::{
    ChannelSink, EvmConfig, EvmNode, FnDsa512Preset, Fork, Forks, GenesisAccount, MlDsa65Preset,
    OrchestratorConfig, OutboxEvent, SchemeBuilder, ValidatorNetwork, WotsCPreset, channels,
    consensus::{Committee, wots},
    lookup_peers, max_p2p_message_size,
    rules::{
        AdminValidatorPolicy, CwEvmTypes, DEFAULT_BLOCK_GAS_LIMIT, DEFAULT_CHAIN_ID, EpochPeers,
        PolicyError, StakingPolicy, StateSnapshot, StaticCommitteePolicy, ValidatorPeer,
        staking::voting,
    },
    types::{P2P_NAMESPACE, VotingCommitment},
};
use commonware_p2p::{
    Manager as _, Provider as _, Receiver as _, Recipients, Sender as _,
    authenticated::lookup,
    simulated::{Config as SimNetConfig, Link, Network},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_utils::{
    Array, NZU16, NZU32, NZUsize,
    ordered::{Map, Set},
    probability::Probability,
};
use evm2::precompiles::Precompile;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const ALICE: Address = address!("1111111111111111111111111111111111111111");

#[derive(Clone)]
struct DelayedCommittee<T> {
    policy: T,
    delayed: Option<Arc<deterministic::Context>>,
}

impl<P: Array, T: StakingPolicy<P>> StakingPolicy<P> for DelayedCommittee<T> {
    type Peer = T::Peer;

    fn genesis_storage(&self) -> Result<Vec<(Address, U256, U256)>, PolicyError> {
        self.policy.genesis_storage()
    }

    fn voting_profile(&self) -> Option<B256> {
        self.policy.voting_profile()
    }

    fn voting_key(peer: &Self::Peer) -> Option<Bytes> {
        T::voting_key(peer)
    }

    fn precompiles(&self) -> Vec<Precompile<CwEvmTypes>> {
        self.policy.precompiles()
    }

    fn system_accounts(&self) -> Vec<Address> {
        self.policy.system_accounts()
    }

    async fn activation(
        &self,
        epoch: u64,
        state: &impl StateSnapshot,
    ) -> Result<Option<(u64, B256)>, PolicyError> {
        self.policy.activation(epoch, state).await
    }

    async fn validators<R: StateSnapshot>(
        &self,
        epoch: u64,
        state: &R,
    ) -> Result<Map<P, Self::Peer>, PolicyError> {
        // Let the leader's first vote cross the link before followers finish
        // reading the next roster, well inside the leader timeout.
        if epoch == 1
            && let Some(clock) = &self.delayed
        {
            clock.sleep(Duration::from_millis(250)).await;
        }
        self.policy.validators(epoch, state).await
    }
}

struct Renewal {
    transactions: Vec<Bytes>,
    next: VotingCommitment,
}

/// Runs a 4-validator deterministic cluster using `presets` until every validator finalizes at
/// least `target_height` blocks, returning the finalized block hashes per validator.
fn run_cluster_e2e<SB, T>(
    presets: Vec<SB>,
    target_height: u64,
    epoch_length: u64,
    seed: u64,
    policy: impl FnOnce(Set<SB::Name>) -> T,
    renewal: Option<Renewal>,
) -> Vec<Vec<(u64, B256)>>
where
    SB: SchemeBuilder,
    T: StakingPolicy<SB::Name>,
    SB::Scheme: commonware_cryptography::certificate::UnboundedCodec,
    <SB::Scheme as commonware_cryptography::certificate::Verifier>::Certificate:
        commonware_codec::Read<
                Cfg: commonware_cryptography::certificate::ScopeCfg<
                    commonware_consensus::types::Epoch,
                >,
            >,
{
    let cfg = deterministic::Config::default().with_seed(seed);
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let participants_vec: Vec<SB::Name> = presets.iter().map(SchemeBuilder::name).collect();
        let participants = Set::try_from(participants_vec.clone()).expect("unique participants");
        let n = u32::try_from(participants_vec.len()).expect("small n");
        let policy = policy(participants.clone());
        let forks = Forks::new(Fork {
            blocks_per_epoch: epoch_length,
            rotate_epoch_leader: renewal.is_none(),
            require_access_lists: renewal.is_some(),
            ..Default::default()
        })
        .unwrap();

        let (network, oracle) = Network::new(
            context.child("sim_network"),
            SimNetConfig {
                max_size: max_p2p_message_size::<SB>(n, forks.limits())
                    .expect("valid network budget"),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(4),
                max_peers_per_set: NZUsize!(16),
            },
        );
        network.start();

        let mut manager = oracle.manager();
        let _ = manager.track(0, participants.clone());

        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(2),
            success_rate: Probability::try_from(1.0).expect("valid probability"),
        };
        for a in &participants_vec {
            for b in &participants_vec {
                if a != b {
                    oracle
                        .add_link(a.clone(), b.clone(), link.clone())
                        .await
                        .expect("add link");
                }
            }
        }

        let quota = Quota::per_second(NZU32!(10_000));
        let mut outbox_rxs = Vec::with_capacity(presets.len());
        let mut _handles = Vec::with_capacity(presets.len());

        const VAL_LABELS: [&str; 8] = [
            "validator_0",
            "validator_1",
            "validator_2",
            "validator_3",
            "validator_4",
            "validator_5",
            "validator_6",
            "validator_7",
        ];

        for (idx, preset) in presets.into_iter().enumerate() {
            let pk = preset.name();
            let ctrl = oracle.control(pk.clone());
            let votes = ctrl.register(channels::VOTES, quota).await.unwrap();
            let certificates = ctrl.register(channels::CERTIFICATES, quota).await.unwrap();
            let resolver = ctrl.register(channels::RESOLVER, quota).await.unwrap();
            let backfill = ctrl.register(channels::BACKFILL, quota).await.unwrap();
            let broadcast = ctrl.register(channels::BROADCAST, quota).await.unwrap();
            let qmdb_sync = ctrl.register(channels::QMDB_SYNC, quota).await.unwrap();
            let probe = ctrl.register(channels::PROBE, quota).await.unwrap();

            let evm_cfg = EvmConfig {
                forks: forks.clone(),
                empty_block_wait: if renewal.is_some() {
                    Duration::from_secs(1)
                } else {
                    Duration::ZERO
                },
                partition_prefix: format!("val-{idx}"),
                genesis_alloc: BTreeMap::from([(
                    ALICE,
                    GenesisAccount {
                        balance: U256::from(1_000_000_000_000_000_000u128),
                        nonce: 0,
                        code: Default::default(),
                        storage: BTreeMap::new(),
                    },
                )]),
                ..Default::default()
            };

            let (sink, rx) = ChannelSink::new();
            let page_cache = CacheRef::new(NZU16!(4096), NZUsize!(128));
            let tracked = Arc::new(AtomicU64::new(0));
            let observer = tracked.clone();
            let names = participants.clone();
            let delayed = (renewal.is_some() && &pk != names.get(1).unwrap())
                .then(|| Arc::new(context.child("committee")));
            let val_net = ValidatorNetwork {
                votes,
                certificates,
                resolver,
                backfill,
                broadcast,
                qmdb_sync,
                probe,
                peer_provider: oracle.manager(),
                blocker: oracle.control(pk),
                on_peers: Some(Box::new(move |epoch, members| {
                    assert_eq!(&names, members.validators.keys());
                    assert!(members.secondaries.is_empty());
                    assert_eq!(observer.fetch_add(1, Ordering::SeqCst), epoch.get());
                    Ok(())
                })),
            };

            let (node_handle, consensus_handle) = EvmNode::builder(
                evm_cfg,
                preset,
                DelayedCommittee {
                    policy: policy.clone(),
                    delayed,
                },
                Sequential,
            )
            .with_sink(sink)
            .start(
                context.child(VAL_LABELS[idx]),
                page_cache,
                val_net,
                if renewal.is_none() {
                    OrchestratorConfig::default()
                } else {
                    OrchestratorConfig {
                        leader_timeout: Duration::from_secs(4),
                        certification_timeout: Duration::from_secs(5),
                        optimistic_views: 3,
                        ..Default::default()
                    }
                },
            )
            .await
            .expect("validator start");

            outbox_rxs.push((node_handle, rx, tracked));
            _handles.push(consensus_handle);
        }

        // Wait for a live registry. Only the leader receives submissions.
        // Forged records must fail before competing for a place in the block.
        if let Some(r) = &renewal {
            let leader = &outbox_rxs[1].0;
            while leader.state().storage_snapshot().is_none() {
                context.sleep(Duration::from_millis(1)).await;
            }
            for (i, raw) in r.transactions.iter().enumerate() {
                let verdict = leader.submit_raw_tx(raw.clone()).await;
                assert_eq!(
                    verdict.is_ok(),
                    i < 2,
                    "registration {i} returned {verdict:?}"
                );
            }
            assert_eq!(leader.mempool().pool_status().0, 2);
        }

        // Wait for every validator to finalize at least `target_height` blocks and collect outbox
        // notifications.
        let mut results = vec![Vec::new(); outbox_rxs.len()];
        for _tick in 0..400 {
            context.sleep(Duration::from_millis(100)).await;
            for (idx, (_handle, rx, tracked)) in outbox_rxs.iter_mut().enumerate() {
                while let Ok(ev) = rx.try_recv() {
                    if let OutboxEvent::Block(b) = ev {
                        assert!(tracked.load(Ordering::SeqCst) > b.epoch);
                        if renewal.is_some() {
                            if b.number() == epoch_length {
                                assert_eq!(b.view, 1, "lost the first proposal of the new epoch");
                            }
                            assert_eq!(&b.leader[..], participants.get(1).unwrap().as_ref());
                        }
                        // Epoch zero's last block includes every registration. In the
                        // next epoch nobody renews, so the next checkpoint has no roots.
                        let expected = if let Some(r) = &renewal
                            && (b.number() + 1).is_multiple_of(epoch_length)
                        {
                            if b.epoch == 0 {
                                assert_eq!(b.receipts.len(), 2);
                                assert_eq!(
                                    b.receipts.iter().filter(|receipt| receipt.status).count(),
                                    2
                                );
                                Some(r.next)
                            } else {
                                let (_, checkpoint) = SB::voting().unwrap();
                                Some(
                                    checkpoint(&Committee {
                                        chain_id: DEFAULT_CHAIN_ID,
                                        epoch: Epoch::new(b.epoch + 1),
                                        members: Map::from_parts(
                                            participants.clone(),
                                            vec![None; participants.len()],
                                        )
                                        .unwrap(),
                                    })
                                    .unwrap(),
                                )
                            }
                        } else {
                            None
                        };
                        assert_eq!(b.voting_commitment, expected);
                        results[idx].push((b.number(), b.hash));
                    }
                }
            }
            if results
                .iter()
                .all(|blocks| blocks.last().is_some_and(|&(h, _)| h >= target_height))
            {
                break;
            }
        }

        results
    })
}

#[test]
fn four_validator_fndsa512_pq_consensus_reaches_finality() {
    let presets: Vec<FnDsa512Preset> = (1u64..=4)
        .map(|s| FnDsa512Preset::new(FnDsaPrivateKey::<FnDsa512>::from_seed(s)))
        .collect();
    // The on-chain registry supplies permanent voting keys. Cross two epoch
    // boundaries with no renewals, extra transactions or voting commitments.
    let per_validator = run_cluster_e2e(
        presets,
        4,
        2,
        42,
        |names| {
            let peers = names
                .iter()
                .enumerate()
                .map(|(i, name)| {
                    let peer = ValidatorPeer::symmetric(
                        name.clone(),
                        ([127, 0, 0, 1], 8000 + i as u16).into(),
                    );
                    (name.clone(), peer)
                })
                .collect::<Vec<_>>();
            AdminValidatorPolicy::new(ALICE, Map::try_from(peers).unwrap()).with_upgrade_signals()
        },
        None,
    );

    assert_eq!(per_validator.len(), 4);
    for (idx, blocks) in per_validator.iter().enumerate() {
        assert!(
            blocks.len() >= 4,
            "validator {idx} only finalized {} blocks",
            blocks.len()
        );
        // Verify strict ascending height order starting at 1.
        for (i, &(h, _)) in blocks.iter().enumerate() {
            assert_eq!(h, (i as u64) + 1);
        }
    }
    // Every validator agrees bit-for-bit on every Ethereum block hash (and thus 3-QMDB roots).
    let expected = &per_validator[0][..4];
    for (idx, blocks) in per_validator.iter().enumerate().skip(1) {
        assert_eq!(
            &blocks[..4],
            expected,
            "validator {idx} diverged from validator 0"
        );
    }
}

#[test]
fn four_validator_mldsa65_fips204_pq_consensus_reaches_finality() {
    let presets: Vec<MlDsa65Preset> = (11u64..=14)
        .map(|s| MlDsa65Preset::new(MlDsaPrivateKey::<MlDsa65>::from_seed(s)))
        .collect();
    let per_validator = run_cluster_e2e(presets, 3, 256, 99, StaticCommitteePolicy::new, None);

    assert_eq!(per_validator.len(), 4);
    let expected = &per_validator[0][..3];
    assert_eq!(expected.len(), 3);
    for (idx, blocks) in per_validator.iter().enumerate().skip(1) {
        assert_eq!(
            &blocks[..3],
            expected,
            "ML-DSA-65 validator {idx} diverged from validator 0"
        );
    }
}

#[test]
fn coded_wots_votes_renew_behind_stable_names() {
    type Tree = TreeLayout<4, 3>;
    type Preset = WotsCPreset<Tree>;

    // Every validator starts with WOTS+C. The first block is also the last
    // block of epoch zero, so it alone must supply epoch one's roots.
    let mut keys: Vec<_> = (1..=4).map(wots::IdentityKey::from_seed).collect();
    keys.sort_by_key(|key| key.public_key());
    let seeds: Vec<_> = (1..=4).map(|i| Secret::new([i; 32])).collect();
    let names = keys.iter().map(|k| k.public_key()).collect::<Vec<_>>();
    let roots = |i: usize, e: u64| {
        wots::roots::<Tree>(
            &seeds[i],
            DEFAULT_CHAIN_ID,
            &names[i],
            Epoch::new(e),
            &Sequential,
        )
    };
    let peers = Map::try_from(
        (0..4)
            .map(|i| {
                let mut peer = ValidatorPeer::symmetric(
                    names[i].clone(),
                    ([127, 0, 0, 1], 8000 + i as u16).into(),
                );
                peer.voting_roots = Some(Bytes::copy_from_slice(&roots(i, 0).encode()));
                (names[i].clone(), peer)
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let policy = AdminValidatorPolicy::new(ALICE, peers.clone()).with_wots::<Tree>();

    // Two renewals force every quorum of three to mix the two signature types.
    let fresh: Vec<_> = (0..4).map(|i| roots(i, 1)).collect();
    let next = Committee {
        chain_id: DEFAULT_CHAIN_ID,
        epoch: Epoch::new(1),
        members: Map::from_parts(
            peers.keys().clone(),
            fresh
                .iter()
                .enumerate()
                .map(|(i, r)| (i < 2).then(|| Bytes::copy_from_slice(&r.encode())))
                .collect(),
        )
        .unwrap(),
    };
    let mut renewal = Renewal {
        transactions: Vec::new(),
        next: Preset::checkpoint(&next).unwrap(),
    };

    // A replay, wrong index, foreign chain, future epoch, copied tree and
    // forged identity must all fail without occupying a registration slot.
    let record = |i: usize| voting::sign(&keys[i], DEFAULT_CHAIN_ID, 1, fresh[i].clone());
    let attempts = [
        (0, 0, record(0)),
        (1, 1, record(1)),
        (0, 0, record(0)),
        (
            0,
            0,
            voting::sign(
                &keys[0],
                DEFAULT_CHAIN_ID,
                1,
                wots::roots::<Tree>(
                    &Secret::new([99; 32]),
                    DEFAULT_CHAIN_ID,
                    &names[0],
                    Epoch::new(1),
                    &Sequential,
                ),
            ),
        ),
        (0, 2, record(2)),
        (
            2,
            2,
            voting::sign(&keys[2], DEFAULT_CHAIN_ID + 1, 1, fresh[2].clone()),
        ),
        (
            2,
            2,
            voting::sign(&keys[2], DEFAULT_CHAIN_ID, 2, roots(2, 2)),
        ),
        (
            2,
            2,
            voting::sign(&keys[2], DEFAULT_CHAIN_ID, 1, fresh[0].clone()),
        ),
        (
            3,
            3,
            voting::sign(&keys[2], DEFAULT_CHAIN_ID, 1, fresh[3].clone()),
        ),
    ];
    for (index, member, record) in attempts {
        let tx = voting::transaction(
            DEFAULT_CHAIN_ID,
            DEFAULT_BLOCK_GAS_LIMIT,
            index,
            &names[member],
            &record,
        );
        renewal.transactions.push(tx.encode_2718());
    }

    // All four must deliver a block using the new keys, then a block using
    // only fallback keys after the next missed registration period.
    let presets = keys
        .into_iter()
        .zip(seeds)
        .map(|(key, seed)| Preset::new(key, Some(seed)))
        .collect();
    let chains = run_cluster_e2e(presets, 5, 2, 501, move |_| policy, Some(renewal));
    assert_eq!(chains.len(), 4);
    for chain in &chains {
        assert_eq!(&chain[..5], &chains[0][..5]);
        assert_eq!(chain[4].0, 5);
    }
}

#[test]
fn lookup_refreshes_retained_addresses_and_retires_the_old_handshake_key() {
    lookup_key_rotation(false);
}

#[test]
fn secondary_authenticates_and_loses_access_when_its_key_expires() {
    lookup_key_rotation(true);
}

fn lookup_key_rotation(secondary: bool) {
    deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
        // Names, SLH-DSA handshake keys and listening sockets are independent.
        let names = [11, 12].map(|seed| ed25519::PrivateKey::from_seed(seed).public_key());
        let signers = [31, 32].map(|seed| wots::IdentityKey::decode(Copying(&[seed; 48])).unwrap());
        let sockets = [5011, 5012].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        let make_peers = |key, offset| {
            let mut first = ValidatorPeer::symmetric(signers[0].public_key(), sockets[0]);
            let mut second = ValidatorPeer::symmetric(key, sockets[1]);
            first.ingress.set_port(sockets[0].port() + offset);
            second.ingress.set_port(sockets[1].port() + offset);
            second.proposer = !secondary;
            let a = (names[0].clone(), first);
            let b = (names[1].clone(), second);
            if secondary {
                EpochPeers {
                    validators: Map::try_from([a]).unwrap(),
                    secondaries: Map::try_from([b]).unwrap(),
                }
            } else {
                EpochPeers::new(Map::try_from([a, b]).unwrap())
            }
        };

        // Only epoch four still names the lagging peer's handshake key.
        let replacement = wots::IdentityKey::decode(Copying(&[33; 48]))
            .unwrap()
            .public_key();
        let peers = make_peers(signers[1].public_key(), 0);
        let stale = make_peers(signers[1].public_key(), 100);
        let rotated = make_peers(replacement.clone(), 100);
        let latest = make_peers(replacement, 0);
        let epoch = Epoch::new(4);
        let mut nodes = signers.into_iter().enumerate().map(|(i, key)| {
            let bound = Duration::from_secs(30);
            let (handshake, entry) =
                wots::transport(names[i].clone(), key, bound, bound, Sequential);
            let network = lookup::Config::local(
                handshake,
                P2P_NAMESPACE,
                sockets[i],
                NZUsize!(2),
                128,
                NZUsize!(16),
            );
            let (mut network, manager) =
                lookup::Network::new(context.child("lookup").with_attribute("index", i), network);
            let mut update = lookup_peers(manager.clone(), entry);
            update(epoch, &stale).unwrap();
            if i == 0 {
                for e in 5..=7 {
                    update(Epoch::new(e), &rotated).unwrap();
                }
            }
            let (tx, rx) = network.register(0, Quota::per_second(NZU32!(100)));
            network.start();
            (tx, rx, update, manager)
        });
        let (mut sender, mut replies, mut first, mut manager) = nodes.next().unwrap();
        let (mut reply, mut receiver, mut second, _) = nodes.next().unwrap();
        context.sleep(Duration::from_secs(2)).await;
        assert!(sender.send(Recipients::All, b"stale", false).is_empty());

        // Only an address overwrite can repair the already tracked set.
        first(epoch, &peers).unwrap();
        second(epoch, &peers).unwrap();
        loop {
            if !sender.send(Recipients::All, b"updated", false).is_empty() {
                break;
            }
            context.sleep(Duration::from_millis(50)).await;
        }
        let (from, message) = receiver.recv().await.unwrap();
        assert_eq!(from, names[0]);
        assert_eq!(message.as_ref(), b"updated");
        assert!(!reply.send(Recipients::All, b"ack", false).is_empty());
        let (from, message) = replies.recv().await.unwrap();
        assert_eq!(from, names[1]);
        assert_eq!(message.as_ref(), b"ack");

        // Keep the names and corrected addresses. Losing the last set with
        // the old key must close the connection authenticated under it.
        first(Epoch::new(8), &latest).unwrap();
        assert!(manager.peer_set(4).await.is_none());
        for e in 5..=8 {
            let tracked = manager.peer_set(e).await.unwrap();
            assert_eq!(&tracked.primary, peers.validators.keys());
            assert_eq!(&tracked.secondary, peers.secondaries.keys());
        }
        context.sleep(Duration::from_secs(2)).await;
        assert!(sender.send(Recipients::All, b"expired", false).is_empty());
    });
}
