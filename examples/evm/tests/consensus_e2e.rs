//! Deterministic multi-validator consensus integration tests for `commonware-evm`.
//!
//! Spins up a full 4-validator cluster on `commonware_runtime::deterministic` +
//! `commonware_p2p::simulated`, exercising Simplex, Marshal, `glue::stateful`, 3-QMDB, and the
//! non-blocking outbox with real post-quantum (`FnDsa512Preset` and `MlDsa65Preset`) consensus.

// Checking Send for the validator traverses three QMDBs and the simulated network.
#![recursion_limit = "256"]

use alloy_primitives::{Address, B256, U256, address};
use commonware_consensus::types::Epoch;
use commonware_cryptography::{Secret, Signer as _, ed25519};
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FnDsaPrivateKey};
use commonware_cryptography_ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey};
use commonware_evm::{
    ChannelSink, EvmConfig, EvmNode, FnDsa512Preset, GenesisAccount, MlDsa65Preset,
    OrchestratorConfig, OutboxEvent, SchemeBuilder, ValidatorNetwork, WotsCPreset, channels,
    consensus::wots,
    max_p2p_message_size,
    rules::{FeePolicy, StaticCommitteePolicy},
};
use commonware_p2p::{
    Manager as _,
    simulated::{Config as SimNetConfig, Link, Network},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_utils::{NZU16, NZU32, NZUsize, ordered::Set, probability::Probability};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const ALICE: Address = address!("1111111111111111111111111111111111111111");

/// Runs a 4-validator deterministic cluster using `presets` until every validator finalizes at
/// least `target_height` blocks, returning the finalized block hashes per validator.
fn run_cluster_e2e<SB>(
    presets: Vec<SB>,
    target_height: u64,
    epoch_length: u64,
    seed: u64,
) -> Vec<Vec<(u64, B256)>>
where
    SB: SchemeBuilder,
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
        let schedule = presets[0].voting_commitments(epoch_length).unwrap();
        let participants_vec: Vec<SB::Name> = presets.iter().map(SchemeBuilder::name).collect();
        let participants = Set::try_from(participants_vec.clone()).expect("unique participants");
        let n = u32::try_from(participants_vec.len()).expect("small n");

        let (network, oracle) = Network::new(
            context.child("sim_network"),
            SimNetConfig {
                max_size: max_p2p_message_size::<SB>(n),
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

            let mut evm_cfg = EvmConfig::new(participants.clone());
            evm_cfg.blocks_per_epoch = epoch_length;
            evm_cfg.partition_prefix = format!("val-{idx}");
            evm_cfg.genesis_alloc = BTreeMap::from([(
                ALICE,
                GenesisAccount {
                    balance: U256::from(1_000_000_000_000_000_000u128),
                    nonce: 0,
                    code: Default::default(),
                    storage: BTreeMap::new(),
                },
            )]);

            let (sink, rx) = ChannelSink::new();
            let page_cache = CacheRef::new(NZU16!(4096), NZUsize!(128));
            let tracked = Arc::new(AtomicU64::new(0));
            let observer = tracked.clone();
            let names = participants.clone();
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
                on_epoch: Some(Box::new(move |epoch, members| {
                    assert_eq!(&names, members);
                    assert_eq!(observer.fetch_add(1, Ordering::SeqCst), epoch.get());
                })),
            };

            let (node_handle, consensus_handle) = EvmNode::builder(
                evm_cfg,
                preset,
                StaticCommitteePolicy::new(participants.clone()),
                Sequential,
            )
            .with_fee_policy(FeePolicy::Eip1559CoinbaseEndOfBlock)
            .with_sink(sink)
            .start(
                context.child(VAL_LABELS[idx]),
                page_cache,
                val_net,
                if schedule.is_empty() {
                    OrchestratorConfig::default()
                } else {
                    OrchestratorConfig {
                        rotate_epoch_leader: false,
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

        // Wait for every validator to finalize at least `target_height` blocks and collect outbox
        // notifications.
        let mut results = vec![Vec::new(); outbox_rxs.len()];
        for _tick in 0..400 {
            context.sleep(Duration::from_millis(100)).await;
            for (idx, (_handle, rx, tracked)) in outbox_rxs.iter_mut().enumerate() {
                while let Ok(ev) = rx.try_recv() {
                    if let OutboxEvent::Block(b) = ev {
                        assert!(tracked.load(Ordering::SeqCst) > b.epoch);
                        if !schedule.is_empty() {
                            assert_eq!(&b.leader[..], participants.get(1).unwrap().as_ref());
                        }
                        let next = (b.number() + 1) / epoch_length;
                        let expected = if (b.number() + 1).is_multiple_of(epoch_length) {
                            schedule.get(next as usize).copied()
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
    let per_validator = run_cluster_e2e(presets, 3, 256, 42);

    assert_eq!(per_validator.len(), 4);
    for (idx, blocks) in per_validator.iter().enumerate() {
        assert!(
            blocks.len() >= 3,
            "validator {idx} only finalized {} blocks",
            blocks.len()
        );
        // Verify strict ascending height order starting at 1.
        for (i, &(h, _)) in blocks.iter().enumerate() {
            assert_eq!(h, (i as u64) + 1);
        }
    }
    // Every validator agrees bit-for-bit on every Ethereum block hash (and thus 3-QMDB roots).
    let expected = &per_validator[0][..3];
    for (idx, blocks) in per_validator.iter().enumerate().skip(1) {
        assert_eq!(
            &blocks[..3],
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
    let per_validator = run_cluster_e2e(presets, 3, 256, 99);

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
    // The names carry no vote keys. The second epoch uses a fresh tree per name.
    let names: Vec<_> = (0..4)
        .map(|i| ed25519::PrivateKey::from_seed(i).public_key())
        .collect();
    let seeds: Vec<_> = (1..=4).map(|i| Secret::new([i; 32])).collect();
    let schedule: Vec<_> = (0..2)
        .map(|epoch| {
            let records: Vec<_> = names
                .iter()
                .zip(&seeds)
                .map(|(name, seed)| {
                    (
                        name.clone(),
                        wots::roots(seed, name, Epoch::new(epoch), &Sequential),
                    )
                })
                .collect();
            wots::Committee::try_from(records).unwrap()
        })
        .collect();
    let reused = vec![schedule[0].clone(), schedule[0].clone()];
    assert!(WotsCPreset::new(names[0].clone(), Some(&seeds[0]), reused).is_err());
    assert!(WotsCPreset::new(names[0].clone(), Some(&seeds[1]), schedule.clone()).is_err());

    // Height three closes epoch zero. A stale tree cannot certify the next two blocks.
    let presets = names
        .into_iter()
        .zip(&seeds)
        .map(|(name, seed)| WotsCPreset::new(name, Some(seed), schedule.clone()).unwrap())
        .collect();
    let chains = run_cluster_e2e(presets, 5, 4, 501);
    assert_eq!(chains.len(), 4);
    for chain in &chains {
        assert_eq!(&chain[..5], &chains[0][..5]);
        assert_eq!(chain[4].0, 5);
    }
}
