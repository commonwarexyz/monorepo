//! Standard Ethereum Osaka compatibility integration tests for `commonware-evm`.
//!
//! Verifies end-to-end across a 4-validator deterministic cluster:
//! - Standard EIP-2718 `0x00` (Legacy), `0x01` (EIP-2930), `0x02` (EIP-1559), and `0x04`
//!   (EIP-7702) transactions signed with real secp256k1 keys.
//! - True Keccak-256 `KECCAK256` opcode (reverting PR #5954's SHA-256 hack).
//! - Dynamic unlisted contract deployment, storage writes, and cross-contract calls via
//!   `PreloadedDb`'s runtime-agnostic fixpoint preload loop.
//! - EIP-2935 historical block hash persistence and `BLOCKHASH` opcode equivalence.
//! - EIP-1559 end-of-block priority tip settlement vs `FeePolicy::BurnAll`.
//! - Genesis `nonce = 1` on `0x200` / `0x201` / EIP-2935 (EIP-161 sweep protection).
//! - `AdminValidatorPolicy` epoch committee rotation via standard `0x02` tx to `0x200`.
//! - `EvmBlock` codec round-trip and EIP-2 high-s signature malleability rejection.

// Checking Send for the validator traverses three QMDBs and the simulated network.
#![recursion_limit = "256"]

use alloy_consensus::{
    SignableTransaction as _, Signed, TxEip1559, TxEip2930, TxEip7702, TxEnvelope, TxLegacy,
};
use alloy_eips::{
    eip2718::Encodable2718 as _,
    eip2930::{AccessList, AccessListItem},
    eip7702::{Authorization, SignedAuthorization},
};
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, address, keccak256};
use alloy_sol_types::SolCall as _;
use commonware_codec::{Copying, Encode as _, MaxEncodeSize as _, Read as _};
use commonware_coding::Scheme as _;
use commonware_coding_reed_solomon::ReedSolomon;
use commonware_consensus::{
    BoundedBlock as _,
    simplex::{
        marshal::{
            ancestry,
            coding::types::{CodedBlock, Shard, coding_config_for_participants},
        },
        types::Context,
    },
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    Digested, Digestible as _, Signer as _, ed25519, keccak256 as hash_suite,
};
use commonware_cryptography_keccak::Keccak256;
use commonware_cryptography_wots_c::consensus::EpochCommitment;
use commonware_evm::{
    BlockLimits, Bootstrap, ChannelSink, Ed25519Preset, EvmBlock, EvmConfig, EvmError, EvmNode,
    FinalizedBlock, GenesisAccount, Mempool, MempoolConfig, MempoolError, NodeHandle,
    OrchestratorConfig, OutboxEvent, SchemeBuilder, ValidatorNetwork, WotsCPreset, channels,
    lookup_peers, max_p2p_message_size,
    rules::{
        ACCOUNT_MANAGER_ADDRESS, AdminValidatorPolicy, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID,
        EIP2935_HISTORY_ADDRESS, FeePolicy, IValidatorManager, StakingPolicy as _,
        StaticCommitteePolicy, Submission, VALIDATOR_PRECOMPILE_ADDRESS, ValidatorPeer,
    },
    state::{EvmDatabases, PreloadedDb},
    types::{
        block::{Coded, CodingCommitment, Whole},
        shard::ShardHash,
    },
};
use commonware_glue::stateful::{Application as _, Input, db::DatabaseSet as _};
use commonware_p2p::{
    Manager as _, Provider as _,
    simulated::{Config as SimNetConfig, Link, Network},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::{merkle::mmr, qmdb::sync};
use commonware_utils::{
    NZU16, NZU32, NZUsize, non_empty_range,
    ordered::{Map, Set},
    probability::Probability,
    sync::Mutex,
};
use k256::ecdsa::SigningKey;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

const BENEFICIARY: Address = address!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
const RECIPIENT: Address = address!("2222222222222222222222222222222222222222");
const KECCAK_CONTRACT: Address = address!("3333333333333333333333333333333333333333");
const BLOCKHASH_CONTRACT: Address = address!("4444444444444444444444444444444444444444");
const DELEGATE_CONTRACT: Address = address!("5555555555555555555555555555555555555555");

fn signing_key_from_seed(seed_byte: u8) -> (SigningKey, Address) {
    let key = SigningKey::from_bytes(&[seed_byte; 32].into()).expect("valid secp256k1 key");
    let vk = key.verifying_key().to_sec1_point(false);
    let hash = keccak256(&vk.as_bytes()[1..]);
    let addr = Address::from_slice(&hash[12..]);
    (key, addr)
}

fn sign_prehash(key: &SigningKey, digest: B256) -> Signature {
    let (sig, recid) = key.sign_prehash_recoverable(digest.as_slice());
    let bytes = sig.to_bytes();
    let r = U256::from_be_slice(&bytes[..32]);
    let s = U256::from_be_slice(&bytes[32..64]);
    Signature::new(r, s, recid.is_y_odd())
}

fn sign_legacy(key: &SigningKey, tx: TxLegacy) -> Bytes {
    let sig = sign_prehash(key, tx.signature_hash());
    let env = TxEnvelope::Legacy(Signed::new_unchecked(tx, sig, B256::ZERO));
    let mut out = Vec::new();
    env.encode_2718(&mut out);
    Bytes::from(out)
}

fn sign_eip2930(key: &SigningKey, tx: TxEip2930) -> Bytes {
    let sig = sign_prehash(key, tx.signature_hash());
    let env = TxEnvelope::Eip2930(Signed::new_unchecked(tx, sig, B256::ZERO));
    let mut out = Vec::new();
    env.encode_2718(&mut out);
    Bytes::from(out)
}

fn sign_eip1559(key: &SigningKey, tx: TxEip1559) -> Bytes {
    let sig = sign_prehash(key, tx.signature_hash());
    let env = TxEnvelope::Eip1559(Signed::new_unchecked(tx, sig, B256::ZERO));
    let mut out = Vec::new();
    env.encode_2718(&mut out);
    Bytes::from(out)
}

fn sign_eip7702(key: &SigningKey, tx: TxEip7702) -> Bytes {
    let sig = sign_prehash(key, tx.signature_hash());
    let env = TxEnvelope::Eip7702(Signed::new_unchecked(tx, sig, B256::ZERO));
    let mut out = Vec::new();
    env.encode_2718(&mut out);
    Bytes::from(out)
}

/// Minimal contract bytecode:
/// `PUSH1 0x00; PUSH1 0x00; KECCAK256; PUSH1 0x00; SSTORE; STOP`
/// Computes `keccak256(b"")` and stores it in slot `0`.
const fn keccak_test_bytecode() -> Bytes {
    Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0x20, 0x60, 0x00, 0x55, 0x00])
}

/// Minimal contract bytecode:
/// `NUMBER; PUSH1 0x01; SWAP1; SUB; BLOCKHASH; PUSH1 0x00; SSTORE; STOP`
/// Stores `BLOCKHASH(block.number - 1)` in slot `0`.
const fn blockhash_test_bytecode() -> Bytes {
    Bytes::from_static(&[0x43, 0x60, 0x01, 0x90, 0x03, 0x40, 0x60, 0x00, 0x55, 0x00])
}

/// Minimal delegate bytecode:
/// `PUSH1 0x77; PUSH1 0x01; SSTORE; STOP`
/// Writes `0x77` to slot `1` of the calling/delegated EOA.
const fn delegate_test_bytecode() -> Bytes {
    Bytes::from_static(&[0x60, 0x77, 0x60, 0x01, 0x55, 0x00])
}

#[test]
fn proposal_during_apply_skips_captured_parent_nonce() {
    type Databases = EvmDatabases<deterministic::Context, Sequential>;
    deterministic::Runner::default().start(|context| async move {
        // Each proposal can afford exactly one of the two signed transfers.
        let (key, sender) = signing_key_from_seed(42);
        let preset = Ed25519Preset::new(ed25519::PrivateKey::from_seed(1));
        let leader = preset.name();
        let members = Set::try_from(vec![leader.clone()]).unwrap();
        let config = EvmConfig {
            block_gas_limit: 21_000,
            genesis_alloc: BTreeMap::from([(
                sender,
                GenesisAccount {
                    balance: U256::from(10u128.pow(19)),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let admission = PreloadedDb::from_genesis_alloc(&config.genesis_alloc, Default::default());
        let built = EvmNode::builder(
            config,
            preset,
            StaticCommitteePolicy::new(members),
            Sequential,
        )
        .build_components(&context, CacheRef::new(NZU16!(4096), NZUsize!(64)))
        .await
        .unwrap();
        let db = Databases::init(context.child("db"), built.db_config, None).await;
        let mut app = built.application;
        let txs = [0, 1].map(|nonce| {
            sign_eip1559(
                &key,
                TxEip1559 {
                    chain_id: DEFAULT_CHAIN_ID,
                    nonce,
                    max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) * 2,
                    max_priority_fee_per_gas: 1,
                    gas_limit: 21_000,
                    to: TxKind::Call(RECIPIENT),
                    value: U256::ONE,
                    ..Default::default()
                },
            )
        });
        for raw in &txs {
            built
                .mempool
                .submit_raw_tx_with_db(raw.clone(), &admission, 0)
                .unwrap();
        }

        // Build the parent. Its forkable batch outlives the capture call.
        let genesis = app.genesis().await;
        let round = |n, digest| Context {
            round: Round::new(Epoch::zero(), View::new(n)),
            leader: leader.clone(),
            parent: (View::new(n - 1), digest),
        };
        let proposal = Box::pin(app.clone().propose(
            (context.child("parent"), round(1, genesis.digest())),
            ancestry::from_iter([Digested::compute(genesis, &Sequential).await]),
            Databases::new_batches(&db.readers()).await.unwrap(),
            Input {
                upstream: (),
                provider: (),
            },
        ))
        .await
        .unwrap()
        .unwrap();
        assert_eq!(proposal.block.inner().transactions, txs[..1]);

        // A build already in flight can choose transactions after capture
        // and before the finalized hook prunes the pool.
        let mut builder = app.clone();
        let parent = proposal.block;
        let captured = app
            .capture(
                (context.child("capture"), parent.inner().context.clone()),
                &parent,
                &proposal.merkleized,
                db.readers(),
            )
            .await;
        assert_eq!(parent.inner().digest(), parent.digest());
        assert!(captured.is_some());
        assert_eq!(built.mempool.pool_status().0, 2);
        let child = Box::pin(builder.propose(
            (context.child("child"), round(2, parent.digest())),
            ancestry::from_iter([parent.clone()]),
            Databases::fork_batches(&proposal.merkleized),
            Input {
                upstream: (),
                provider: (),
            },
        ))
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            child.block.inner().transactions,
            txs[1..],
            "nonce one must fit during apply"
        );

        // Applying the parent removes only the first transfer from the shared pool.
        let db = Box::pin(db.apply(proposal.merkleized)).await;
        app.finalized(
            (context.child("applied"), parent.inner().context.clone()),
            &parent,
            captured,
            db.readers(),
        )
        .await;
        assert_eq!(built.mempool.pool_status(), (1, txs[1].len() as u64));
    });
}

fn run_osaka_scenario(
    fee_policy: FeePolicy,
    alloc: BTreeMap<Address, GenesisAccount>,
    txs_to_submit: Vec<Bytes>,
    target_height: u64,
    seed: u64,
) -> Vec<Arc<FinalizedBlock>> {
    let cfg = deterministic::Config::default().with_seed(seed);
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let presets: Vec<Ed25519Preset> = (1u64..=4)
            .map(|s| Ed25519Preset::new(ed25519::PrivateKey::from_seed(s)))
            .collect();
        let participants_vec: Vec<ed25519::PublicKey> =
            presets.iter().map(SchemeBuilder::name).collect();
        let participants = Set::try_from(participants_vec.clone()).expect("unique");
        let n = u32::try_from(participants_vec.len()).expect("small");

        let (network, oracle) = Network::new(
            context.child("sim_network"),
            SimNetConfig {
                max_size: max_p2p_message_size::<Ed25519Preset>(n, BlockLimits::default())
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
            latency: Duration::from_millis(5),
            jitter: Duration::from_millis(1),
            success_rate: Probability::try_from(1.0).expect("valid"),
        };
        for a in &participants_vec {
            for b in &participants_vec {
                if a != b {
                    oracle
                        .add_link(a.clone(), b.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        const LABELS: [&str; 4] = ["val_0", "val_1", "val_2", "val_3"];
        let quota = Quota::per_second(NZU32!(10_000));
        let mut nodes = Vec::new();
        let mut rxs = Vec::new();
        let mut _handles = Vec::new();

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
                partition_prefix: format!("osaka-{idx}"),
                beneficiary: BENEFICIARY,
                genesis_alloc: alloc.clone(),
                ..Default::default()
            };
            let admission = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

            let (sink, rx) = ChannelSink::new();
            let page_cache = CacheRef::new(NZU16!(4096), NZUsize!(128));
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
                on_peers: None,
            };

            let (node, handle) = EvmNode::builder(
                evm_cfg,
                preset,
                StaticCommitteePolicy::new(participants.clone()),
                Sequential,
            )
            .with_fee_policy(fee_policy)
            .with_sink(sink)
            .start(
                context.child(LABELS[idx]),
                page_cache,
                val_net,
                OrchestratorConfig::default(),
            )
            .await
            .expect("validator start");

            // Submit all transactions into every validator's mempool so any leader can include them.
            for raw in &txs_to_submit {
                node.mempool()
                    .submit_raw_tx_with_db(raw.clone(), &admission, 0)
                    .expect("valid test tx");
            }

            nodes.push(node);
            rxs.push(rx);
            _handles.push(handle);
        }

        let mut per_val: Vec<Vec<Arc<FinalizedBlock>>> = vec![Vec::new(); nodes.len()];
        for _ in 0..400 {
            context.sleep(Duration::from_millis(50)).await;
            for (idx, rx) in rxs.iter_mut().enumerate() {
                while let Ok(OutboxEvent::Block(b)) = rx.try_recv() {
                    per_val[idx].push(b);
                }
            }
            if per_val
                .iter()
                .all(|bs| bs.last().is_some_and(|b| b.number() >= target_height))
            {
                break;
            }
        }

        // All 4 validators must agree bit-for-bit on every block hash and 3-QMDB root.
        let ref_blocks = &per_val[0];
        assert!(ref_blocks.len() >= target_height as usize);
        for (idx, bs) in per_val.iter().enumerate().skip(1) {
            assert!(bs.len() >= target_height as usize);
            for h in 0..(target_height as usize) {
                assert_eq!(
                    bs[h].hash,
                    ref_blocks[h].hash,
                    "validator {idx} diverged at height {}",
                    h + 1
                );
                assert_eq!(bs[h].qmdb_roots, ref_blocks[h].qmdb_roots);
            }
        }

        ref_blocks.clone()
    })
}

#[test]
fn gas_floor_prices_zero_bytes_lists_and_authorizations() {
    let (key, sender) = signing_key_from_seed(0x31);
    let amount = 1_024;
    let fee = u128::from(DEFAULT_BASE_FEE) + 1;
    let alloc = BTreeMap::from([(
        sender,
        GenesisAccount {
            balance: U256::from(10u128.pow(19)),
            ..Default::default()
        },
    )]);
    let floor = |extra: usize| 21_000 + 64 * (amount + extra) as u64;

    // A single gas unit separates a fully priced all-zero input from rejection.
    let zero = Bytes::from(vec![0; amount]);
    let legacy = |limit| {
        sign_legacy(
            &key,
            TxLegacy {
                chain_id: Some(DEFAULT_CHAIN_ID),
                gas_price: fee,
                gas_limit: limit,
                to: TxKind::Call(RECIPIENT),
                input: zero.clone(),
                ..Default::default()
            },
        )
    };
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let pool = Mempool::new(MempoolConfig::default());
    assert!(
        pool.submit_raw_tx_with_db(legacy(floor(0) - 1), &db, 0)
            .is_err()
    );
    assert_eq!(pool.status(), (0, 0));
    let tx0 = legacy(floor(0));
    pool.submit_raw_tx_with_db(tx0.clone(), &db, 0).unwrap();

    // Compare raw data of the same length and separately priced RLP lists.
    let access = AccessList(vec![AccessListItem {
        address: RECIPIENT,
        storage_keys: vec![B256::ZERO],
    }]);
    let list_bytes = alloy_rlp::Encodable::length(&access);
    let tx1 = sign_eip2930(
        &key,
        TxEip2930 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 1,
            gas_price: fee,
            gas_limit: floor(list_bytes),
            to: TxKind::Call(RECIPIENT),
            access_list: access,
            input: zero.clone(),
            ..Default::default()
        },
    );
    let tx2 = sign_eip1559(
        &key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 2,
            max_fee_per_gas: fee,
            gas_limit: floor(0),
            to: TxKind::Call(RECIPIENT),
            input: Bytes::from(vec![0xff; amount]),
            ..Default::default()
        },
    );
    let auth = Authorization {
        chain_id: U256::from(DEFAULT_CHAIN_ID),
        address: DELEGATE_CONTRACT,
        nonce: 4,
    };
    let sig = sign_prehash(&key, auth.signature_hash());
    let auths = vec![SignedAuthorization::new_unchecked(
        auth,
        u8::from(sig.v()),
        sig.r(),
        sig.s(),
    )];
    let auth_bytes = alloy_rlp::list_length::<_, SignedAuthorization>(&auths);
    let tx4 = sign_eip7702(
        &key,
        TxEip7702 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 3,
            max_fee_per_gas: fee,
            gas_limit: floor(auth_bytes),
            to: RECIPIENT,
            input: zero,
            authorization_list: auths,
            ..Default::default()
        },
    );

    // The last bid fits exactly. Lowering the limit by one gas leaves it
    // queued without disturbing the prefix or requiring an execution retry.
    let txs = vec![tx0, tx1, tx2, tx4];
    for raw in &txs[1..] {
        pool.submit_raw_tx_with_db(raw.clone(), &db, 0).unwrap();
    }
    let budget = 2 * floor(0) + floor(list_bytes) + floor(auth_bytes);
    for (limit, count) in [(budget - 1, 3), (budget, 4)] {
        let limits = BlockLimits::new(limit).unwrap();
        let selected = pool.select_for_block(limits, DEFAULT_BASE_FEE);
        assert!(selected.iter().map(|tx| &tx.raw).eq(&txs[..count]));
        assert!(selected.iter().map(|tx| tx.raw.len()).sum::<usize>() <= limits.body());
    }

    // Receipt gas must reflect the floor even when the call executes no code.
    let blocks = run_osaka_scenario(FeePolicy::BurnAll, alloc, txs, 2, 631);
    let mut charged = Vec::new();
    for block in blocks {
        let mut previous = 0;
        for receipt in &block.receipts {
            assert!(receipt.status);
            charged.push((receipt.tx_type, receipt.cumulative_gas_used - previous));
            previous = receipt.cumulative_gas_used;
        }
    }
    assert_eq!(
        charged,
        [
            (0, floor(0)),
            (1, floor(list_bytes)),
            (2, floor(0)),
            (4, floor(auth_bytes))
        ]
    );
}

#[test]
fn osaka_all_tx_types_keccak_blockhash_and_tips_end_to_end() {
    let (alice_key, alice) = signing_key_from_seed(0x11);
    let (bob_key, bob) = signing_key_from_seed(0x22);

    let mut alloc = BTreeMap::new();
    alloc.insert(
        alice,
        GenesisAccount {
            balance: U256::from(10_000_000_000_000_000_000u128),
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        bob,
        GenesisAccount {
            balance: U256::from(10_000_000_000_000_000_000u128),
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        KECCAK_CONTRACT,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: keccak_test_bytecode(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        BLOCKHASH_CONTRACT,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: blockhash_test_bytecode(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        DELEGATE_CONTRACT,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: delegate_test_bytecode(),
            storage: BTreeMap::new(),
        },
    );

    // Tx 0 (Legacy 0x00): Alice sends 1_000 wei to RECIPIENT with priority tip above base fee.
    let tx0 = sign_legacy(
        &alice_key,
        TxLegacy {
            chain_id: Some(DEFAULT_CHAIN_ID),
            nonce: 0,
            gas_price: u128::from(DEFAULT_BASE_FEE) + 5_000_000_000u128,
            gas_limit: 21_000,
            to: TxKind::Call(RECIPIENT),
            value: U256::from(1_000u64),
            input: Bytes::new(),
        },
    );

    // Tx 1 (EIP-2930 0x01): Alice calls KECCAK_CONTRACT -> verifies real Keccak-256 (NOT SHA-256!).
    let tx1 = sign_eip2930(
        &alice_key,
        TxEip2930 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 1,
            gas_price: u128::from(DEFAULT_BASE_FEE) + 2_000_000_000u128,
            gas_limit: 100_000,
            to: TxKind::Call(KECCAK_CONTRACT),
            value: U256::ZERO,
            access_list: AccessList(vec![AccessListItem {
                address: KECCAK_CONTRACT,
                storage_keys: vec![B256::ZERO],
            }]),
            input: Bytes::new(),
        },
    );

    // Tx 2 (EIP-1559 0x02): Alice calls BLOCKHASH_CONTRACT -> verifies BLOCKHASH(number - 1).
    let tx2 = sign_eip1559(
        &alice_key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 2,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 3_000_000_000u128,
            max_priority_fee_per_gas: 3_000_000_000u128,
            gas_limit: 100_000,
            to: TxKind::Call(BLOCKHASH_CONTRACT),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        },
    );

    // Tx 3 (EIP-7702 0x04): Bob delegates his own EOA to DELEGATE_CONTRACT and invokes himself.
    let auth = Authorization {
        chain_id: U256::from(DEFAULT_CHAIN_ID),
        address: DELEGATE_CONTRACT,
        nonce: 1, // Sender's own nonce is incremented before authorization list processing!
    };
    let auth_sig = sign_prehash(&bob_key, auth.signature_hash());
    let signed_auth = SignedAuthorization::new_unchecked(
        auth,
        u8::from(auth_sig.v()),
        auth_sig.r(),
        auth_sig.s(),
    );
    let tx3 = sign_eip7702(
        &bob_key,
        TxEip7702 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 0,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000u128,
            max_priority_fee_per_gas: 1_000_000_000u128,
            gas_limit: 150_000,
            to: bob,
            value: U256::ZERO,
            access_list: AccessList::default(),
            authorization_list: vec![signed_auth],
            input: Bytes::new(),
        },
    );

    let blocks = run_osaka_scenario(
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        alloc,
        vec![tx0, tx1, tx2, tx3],
        3,
        77,
    );

    // Verify block 1 initialized genesis nonces >= 1 on system accounts (EIP-161 sweep protection).
    let b1 = &blocks[0];
    for sys_addr in [
        EIP2935_HISTORY_ADDRESS,
        VALIDATOR_PRECOMPILE_ADDRESS,
        ACCOUNT_MANAGER_ADDRESS,
    ] {
        let acc = b1
            .diff
            .accounts
            .iter()
            .find(|a| a.address == sys_addr)
            .expect("system account in block 1 diff");
        assert!(
            acc.exists && acc.nonce >= 1,
            "{sys_addr} must have nonce >= 1"
        );
    }

    // Aggregate all receipts and diffs across finalized blocks.
    let all_receipts: Vec<_> = blocks.iter().flat_map(|b| b.receipts.iter()).collect();
    assert_eq!(all_receipts.len(), 4, "all 4 EIP-2718 txs must execute");
    assert!(
        all_receipts.iter().all(|r| r.status),
        "all 4 txs must succeed"
    );

    // Verify tx types 0x00, 0x01, 0x02, 0x04 are all represented in receipts.
    let mut tx_types: Vec<u8> = all_receipts.iter().map(|r| r.tx_type).collect();
    tx_types.sort_unstable();
    assert_eq!(tx_types, vec![0x00, 0x01, 0x02, 0x04]);

    // Verify KECCAK256 contract wrote true Keccak-256 of empty bytes (0xc5d246...), NOT SHA-256!
    let expected_keccak = U256::from_be_bytes(keccak256([]).0);
    let keccak_slot = blocks
        .iter()
        .flat_map(|b| b.diff.storage.iter())
        .find(|s| s.address == KECCAK_CONTRACT && s.slot == U256::ZERO)
        .expect("KECCAK_CONTRACT slot 0 written");
    assert_eq!(keccak_slot.value, expected_keccak);

    // Verify BLOCKHASH contract wrote the parent Osaka header hash!
    let block_with_bh = blocks
        .iter()
        .find(|b| {
            b.diff
                .storage
                .iter()
                .any(|s| s.address == BLOCKHASH_CONTRACT && s.slot == U256::ZERO)
        })
        .expect("BLOCKHASH_CONTRACT executed");
    let bh_slot = block_with_bh
        .diff
        .storage
        .iter()
        .find(|s| s.address == BLOCKHASH_CONTRACT && s.slot == U256::ZERO)
        .unwrap();
    assert_eq!(
        B256::from(bh_slot.value.to_be_bytes::<32>()),
        block_with_bh.header.parent_hash
    );

    // Verify EIP-7702 delegated EOA wrote 0x77 to Bob's slot 1!
    let bob_slot = blocks
        .iter()
        .flat_map(|b| b.diff.storage.iter())
        .find(|s| s.address == bob && s.slot == U256::from(1u64))
        .expect("EIP-7702 delegated execution wrote Bob's slot 1");
    assert_eq!(bob_slot.value, U256::from(0x77u64));

    // Verify EIP-1559 end-of-block priority tips credited BENEFICIARY!
    let beneficiary_bal = blocks
        .iter()
        .rev()
        .flat_map(|b| b.diff.accounts.iter())
        .find(|a| a.address == BENEFICIARY)
        .map(|a| a.balance)
        .unwrap_or(U256::ZERO);
    assert!(
        beneficiary_bal > U256::ZERO,
        "beneficiary must receive end-of-block priority fees"
    );

    // Verify RECIPIENT received 1_000 wei!
    let recipient_bal = blocks
        .iter()
        .rev()
        .flat_map(|b| b.diff.accounts.iter())
        .find(|a| a.address == RECIPIENT)
        .map(|a| a.balance)
        .unwrap_or(U256::ZERO);
    assert_eq!(recipient_bal, U256::from(1_000u64));
}

#[test]
fn fee_policy_burn_all_leaves_beneficiary_zero() {
    let (alice_key, alice) = signing_key_from_seed(0x33);
    let alloc = BTreeMap::from([(
        alice,
        GenesisAccount {
            balance: U256::from(1_000_000_000_000_000_000u128),
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    )]);
    let tx = sign_eip1559(
        &alice_key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 0,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 5_000_000_000u128,
            max_priority_fee_per_gas: 5_000_000_000u128,
            gas_limit: 21_000,
            to: TxKind::Call(RECIPIENT),
            value: U256::from(500u64),
            access_list: AccessList::default(),
            input: Bytes::new(),
        },
    );

    let blocks = run_osaka_scenario(FeePolicy::BurnAll, alloc, vec![tx], 2, 88);
    let beneficiary_touched = blocks
        .iter()
        .flat_map(|b| b.diff.accounts.iter())
        .any(|a| a.address == BENEFICIARY && a.balance > U256::ZERO);
    assert!(
        !beneficiary_touched,
        "BurnAll must never credit beneficiary"
    );
}

// Simulation tracks names per node. The production lookup adapter still
// chooses which key to bind and when to replace the peer set.
#[derive(Clone)]
struct SimulatedEntry;

impl commonware_stream::Entry for SimulatedEntry {
    type Key = ed25519::PublicKey;
    type Suite = ();

    fn suite(&self, _: &Self::Key) {}
}

#[test]
fn bootstrap_rejects_incomplete_history_and_conflicting_genesis_keys() {
    deterministic::Runner::default().start(|context| async move {
        // A checkpoint at epoch one must also identify the genesis set.
        let preset = Ed25519Preset::new(ed25519::PrivateKey::from_seed(1));
        let peer = ValidatorPeer::symmetric(preset.name(), ([127, 0, 0, 1], 4100).into());
        let genesis = Map::try_from([(preset.name(), peer)]).unwrap();
        let policy = AdminValidatorPolicy::new(Address::ZERO, genesis.clone());
        let build = |previous| {
            EvmNode::builder(
                EvmConfig::default(),
                preset.clone(),
                policy.clone(),
                Sequential,
            )
            .with_bootstrap(Bootstrap {
                epoch: Epoch::new(1),
                validators: genesis.clone(),
                previous,
            })
        };
        let cache = CacheRef::new(NZU16!(4096), NZUsize!(128));
        let result = build(vec![])
            .build_components(&context, cache.clone())
            .await;
        assert!(matches!(result, Err(EvmError::Config(_))));

        // Keep the name and endpoint fixed while changing the historical key.
        let different = genesis.map_values(|_, peer| {
            ValidatorPeer::symmetric(ed25519::PrivateKey::from_seed(2).public_key(), peer.ingress)
        });
        let result = build(vec![different])
            .build_components(&context, cache.clone())
            .await;
        assert!(matches!(result, Err(EvmError::Policy(_))));

        // Restoring the original key makes the checkpoint valid.
        build(vec![genesis.clone()])
            .build_components(&context, cache)
            .await
            .unwrap();
    });
}

#[test]
fn admin_validator_policy_rotation_via_standard_eip1559_tx() {
    let config = deterministic::Config::default()
        .with_seed(123)
        .with_timeout(Some(Duration::from_secs(90)));
    let (height, checkpoint) = deterministic::Runner::new(config)
        .start_and_recover(|context| validator_rotation(context, None));

    // The joiner has no local blocks from the preceding three epochs.
    deterministic::Runner::from(checkpoint)
        .start(|context| validator_rotation(context, Some(height)));
}

async fn validator_rotation(context: deterministic::Context, restart: Option<u64>) -> u64 {
    // Four names at genesis. The fifth can only reach the chain once the
    // registry admits it and every incumbent tracks the new peer set.
    const EPOCH: u64 = 24;
    const LABELS: [&str; 5] = ["adm_0", "adm_1", "adm_2", "adm_3", "adm_4"];
    let presets: Vec<_> = (1..=5)
        .map(|seed| Ed25519Preset::new(ed25519::PrivateKey::from_seed(seed)))
        .collect();
    let names = presets.iter().map(SchemeBuilder::name).collect::<Vec<_>>();
    let mut entries = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let key = ed25519::PrivateKey::from_seed(20 + i as u64).public_key();
            (
                name.clone(),
                ValidatorPeer::symmetric(key, ([127, 0, 0, 1], 4100 + i as u16).into()),
            )
        })
        .collect::<Vec<_>>();
    entries[0].1.submission = Some(Submission::new("tx.old.example", 443).unwrap());
    entries[4].1.submission = Some(Submission::new("2001:db8::5", 8443).unwrap());
    let genesis = Map::try_from(&entries[..4]).unwrap();
    let (admin_key, admin) = signing_key_from_seed(0x44);
    let policy = AdminValidatorPolicy::new(admin, genesis.clone());

    // The new key takes effect in epoch three. The endpoint changes in
    // epoch two, including for the old key in each retained set.
    let rotated = ed25519::PrivateKey::from_seed(99).public_key();
    entries[0].1.ingress = "[2001:db8::1]:5100".parse().unwrap();
    entries[0].1.egress = [192, 0, 2, 7].into();
    entries[0].1.submission =
        Some(Submission::new("new-relay-for-the-first-validator.example", 8443).unwrap());
    let updated = Map::try_from(&entries[..4]).unwrap();
    let calls = [
        entries[4].1.registration(&names[4]).abi_encode(),
        IValidatorManager::setNetworkKeyCall {
            name: Bytes::copy_from_slice(names[0].as_ref()),
            networkKey: Bytes::copy_from_slice(rotated.as_ref()),
        }
        .abi_encode(),
        IValidatorManager::setAddressCall {
            name: Bytes::copy_from_slice(names[0].as_ref()),
            endpoint: entries[0].1.endpoint(),
        }
        .abi_encode(),
        IValidatorManager::setSubmissionCall {
            name: Bytes::copy_from_slice(names[0].as_ref()),
            host: "new-relay-for-the-first-validator.example".into(),
            port: 8443,
        }
        .abi_encode(),
    ];
    entries[0].1.network_key = rotated;
    let active = Map::try_from(entries.clone()).unwrap();
    let txs = calls
        .into_iter()
        .enumerate()
        .map(|(nonce, input)| {
            sign_eip1559(
                &admin_key,
                TxEip1559 {
                    chain_id: DEFAULT_CHAIN_ID,
                    nonce: nonce as u64,
                    max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
                    max_priority_fee_per_gas: 1_000_000_000,
                    gas_limit: 1_000_000,
                    to: TxKind::Call(VALIDATOR_PRECOMPILE_ADDRESS),
                    value: U256::ZERO,
                    access_list: AccessList::default(),
                    input: input.into(),
                },
            )
        })
        .collect::<Vec<_>>();

    // Each validator starts with an empty peer manager, including on a restart.
    let (network, oracle) = Network::new(
        context.child("sim_network"),
        SimNetConfig {
            max_size: max_p2p_message_size::<Ed25519Preset>(5, BlockLimits::default()).unwrap(),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(4),
            max_peers_per_set: NZUsize!(5),
        },
    );
    network.start();
    let link = Link {
        latency: Duration::from_millis(5),
        jitter: Duration::from_millis(1),
        success_rate: Probability::try_from(1.0).unwrap(),
    };
    for a in &names {
        for b in &names {
            if a != b {
                oracle
                    .add_link(a.clone(), b.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
    }
    let quota = Quota::per_second(NZU32!(10_000));
    let mut nodes: Vec<NodeHandle<deterministic::Context, Sequential>> = Vec::new();
    let mut events = Vec::new();
    let mut managers = Vec::new();
    let mut outputs = Vec::new();
    let mut handles = Vec::new();
    for (idx, preset) in presets.into_iter().enumerate() {
        let ctrl = oracle.control(preset.name());
        ctrl.reset_peer_sets();
        let manager = ctrl.socket_manager();
        managers.push(manager.clone());
        let mut lookup = lookup_peers(manager.clone(), SimulatedEntry);
        let history = Arc::new(Mutex::new(Vec::new()));
        events.push(history.clone());
        let network = ValidatorNetwork {
            votes: ctrl.register(channels::VOTES, quota).await.unwrap(),
            certificates: ctrl.register(channels::CERTIFICATES, quota).await.unwrap(),
            resolver: ctrl.register(channels::RESOLVER, quota).await.unwrap(),
            backfill: ctrl.register(channels::BACKFILL, quota).await.unwrap(),
            broadcast: ctrl.register(channels::BROADCAST, quota).await.unwrap(),
            qmdb_sync: ctrl.register(channels::QMDB_SYNC, quota).await.unwrap(),
            probe: ctrl.register(channels::PROBE, quota).await.unwrap(),
            peer_provider: manager,
            blocker: ctrl,
            on_peers: Some(Box::new(move |epoch, peers| {
                lookup(epoch, peers)?;
                history.lock().push((epoch.get(), peers.clone()));
                Ok(())
            })),
        };
        let config = EvmConfig {
            partition_prefix: format!("adm-{idx}"),
            term_length: 1,
            blocks_per_epoch: EPOCH,
            genesis_alloc: BTreeMap::from([(
                admin,
                GenesisAccount {
                    balance: U256::from(10_000_000_000_000_000_000u128),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let (sink, output) = ChannelSink::new();
        let mut builder =
            EvmNode::builder(config, preset, policy.clone(), Sequential).with_sink(sink);
        if idx == 4 && restart.is_none() {
            // Submit through the applied databases after two full epochs.
            while nodes.iter().any(|n| n.finalized_height() < 2 * EPOCH + 2) {
                context.sleep(Duration::from_millis(10)).await;
            }
            for node in &nodes {
                for tx in &txs {
                    node.submit_raw_tx(tx.clone()).await.unwrap();
                }
            }

            // The live relay changes before the new voter can join the committee.
            while nodes.iter().any(|n| n.finalized_height() < 2 * EPOCH + 8) {
                context.sleep(Duration::from_millis(10)).await;
            }
            for node in &nodes {
                let routes = node.routes().unwrap();
                assert_eq!(routes.epoch, 2);
                assert_eq!(routes.validators.len(), 4);
                assert_eq!(
                    routes.validators.into_iter().flatten().collect::<Vec<_>>(),
                    [("new-relay-for-the-first-validator.example".to_owned(), 8443)]
                );
            }

            // Take a checkpoint at epoch three, then join one epoch later.
            // Supply stale addresses to distinguish restored state from trusted input.
            while nodes.iter().any(|n| n.finalized_height() < 3 * EPOCH + 2) {
                context.sleep(Duration::from_millis(10)).await;
            }
            let snapshot = nodes[0].state().storage_snapshot().unwrap();
            let mut checkpoint = Bootstrap::from_snapshot(Epoch::new(3), &policy, &snapshot)
                .await
                .unwrap();
            for peers in checkpoint
                .previous
                .iter_mut()
                .chain([&mut checkpoint.validators])
            {
                for (_, peer) in peers.iter_pairs_mut() {
                    peer.ingress.set_port(4099);
                }
            }
            while nodes.iter().any(|n| n.finalized_height() < 4 * EPOCH + 2) {
                context.sleep(Duration::from_millis(10)).await;
            }
            builder = builder
                .with_bootstrap(checkpoint)
                .with_trusted_committee(Epoch::new(4), active.keys().clone());
        }
        let (node, handle) = builder
            .start(
                context.child(LABELS[idx]),
                CacheRef::new(NZU16!(4096), NZUsize!(128)),
                network,
                OrchestratorConfig::default(),
            )
            .await
            .unwrap();
        nodes.push(node);
        outputs.push(output);
        handles.push(handle);
    }

    // Require a common finalized block actually proposed by the joining node.
    let threshold = if restart.is_some() {
        5 * EPOCH
    } else {
        4 * EPOCH + 2
    };
    let mut proposed = BTreeMap::new();
    let mut edited = false;
    let height = 'wait: loop {
        context.sleep(Duration::from_millis(10)).await;
        for (i, rx) in outputs.iter_mut().enumerate() {
            while let Ok(event) = rx.try_recv() {
                let OutboxEvent::Block(block) = event else {
                    continue;
                };
                if !block.transactions.is_empty() {
                    assert_eq!(block.transactions, txs);
                    assert!(block.receipts.iter().all(|r| r.status));
                    edited = true;
                }
                if i == 4 && restart.is_none() {
                    assert!(
                        block.number() >= 4 * EPOCH,
                        "joining node replayed old epochs"
                    );
                }
                if block.number() > threshold && block.leader.as_ref() == names[4].as_ref() {
                    let voters = proposed
                        .entry((block.number(), block.hash))
                        .or_insert([false; 5]);
                    voters[i] = true;
                    if voters.iter().all(|seen| *seen) {
                        break 'wait block.number();
                    }
                }
            }
        }
    };

    // Check the order of registration and the address refresh of every overlapping set.
    let current = if restart.is_some() { 5 } else { 4 };
    assert_eq!((height + 1) / EPOCH, current);
    if restart.is_none() {
        assert!(edited);
        for changes in &events[..4] {
            let changes = changes.lock();
            for epoch in 0..=2 {
                assert!(changes.contains(&(epoch, genesis.clone())));
                assert!(changes.contains(&(epoch, updated.clone())));
            }
            assert!(changes.contains(&(3, active.clone())));
        }
        let updates = events[4].lock();
        for (i, (epoch, peers)) in updates[..4].iter().enumerate() {
            assert_eq!(*epoch, i as u64);
            assert!(
                peers
                    .values()
                    .iter()
                    .all(|peer| peer.ingress.port() == 4099)
            );
        }
        assert_eq!(
            updates[4..8].iter().map(|(e, _)| *e).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
    } else {
        for changes in &events {
            let changes = changes.lock();
            assert_eq!(
                changes[..4].iter().map(|(e, _)| *e).collect::<Vec<_>>(),
                [1, 2, 3, 4]
            );
        }
    }

    // Query each P2P manager independently. A callback alone cannot prove
    // the manager accepted the set or evicted its oldest entry.
    for ((node, updates), manager) in nodes.iter().zip(&events).zip(&mut managers) {
        // The observer must publish the same ordered endpoints after a restart or a sync.
        let routes = node.routes().expect("running validator");
        assert_eq!(routes.epoch, current);
        assert_eq!(routes.genesis, node.state().genesis_hash());
        assert_eq!(routes.chain_id, DEFAULT_CHAIN_ID);
        assert!(routes.view > 0);
        assert_eq!(
            u64::from(routes.leader),
            (current + routes.view) % active.len() as u64
        );
        assert_eq!(
            routes.validators,
            active
                .values()
                .iter()
                .map(|peer| {
                    peer.submission
                        .as_ref()
                        .map(|s| (s.host().to_owned(), s.port()))
                })
                .collect::<Vec<_>>()
        );

        // All five validators must see the spent nonce, including after sync and restart.
        assert_eq!(
            node.submit_raw_tx(txs[0].clone()).await,
            Err(MempoolError::InvalidNonce)
        );
        let snapshot = node.state().storage_snapshot().unwrap();
        for epoch in 0..=current + 1 {
            let tracked = manager.peer_set(epoch).await;
            if !(current - 3..=current).contains(&epoch) {
                assert!(tracked.is_none(), "unexpected retained epoch {epoch}");
                continue;
            }
            let expected = if epoch < 3 { &updated } else { &active };
            assert_eq!(&tracked.unwrap().primary, expected.keys());
            let resolved = policy.validators(epoch, &snapshot).await.unwrap();
            assert_eq!(&resolved, expected);
            let updates = updates.lock();
            let (_, last) = updates.iter().rev().find(|(e, _)| *e == epoch).unwrap();
            assert_eq!(last, expected);
        }
    }
    height
}

#[test]
fn mempool_rejects_eip2_high_s_malleable_signature() {
    let (alice_key, _) = signing_key_from_seed(0x55);
    let tx = TxEip1559 {
        chain_id: DEFAULT_CHAIN_ID,
        nonce: 0,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000u128,
        max_priority_fee_per_gas: 1_000_000_000u128,
        gas_limit: 21_000,
        to: TxKind::Call(RECIPIENT),
        value: U256::from(1u64),
        access_list: AccessList::default(),
        input: Bytes::new(),
    };
    let good_sig = sign_prehash(&alice_key, tx.signature_hash());
    // Compute malleable high-s = SECP256K1_N - s.
    let secp256k1_n = U256::from_be_bytes([
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ]);
    let malleable = Signature::new(good_sig.r(), secp256k1_n - good_sig.s(), !good_sig.v());
    let env = TxEnvelope::Eip1559(Signed::new_unchecked(tx, malleable, B256::ZERO));
    let mut raw = Vec::new();
    env.encode_2718(&mut raw);

    let mempool = Mempool::new(MempoolConfig {
        ..MempoolConfig::default()
    });
    let err = mempool
        .submit_raw_tx_with_db(Bytes::from(raw), &PreloadedDb::default(), 0)
        .unwrap_err();
    assert!(matches!(err, MempoolError::InvalidSignature(_)));
}

#[test]
fn network_budget_rejects_unsupported_shard_counts() {
    // The next committee needs more recovery shards than the coder supports.
    let limits = BlockLimits::default();
    assert!(max_p2p_message_size::<Ed25519Preset>(49_153, limits).is_ok());
    assert!(matches!(
        max_p2p_message_size::<Ed25519Preset>(49_154, limits),
        Err(EvmError::Config(_))
    ));
}

#[test]
fn network_budget_includes_block_framing_before_coding() {
    // Backfill can carry a complete block and a certificate in one message.
    type Block = EvmBlock<<WotsCPreset as SchemeBuilder>::Name, Coded>;
    let limits = BlockLimits::default();
    let payload = max_p2p_message_size::<WotsCPreset>(4, limits).unwrap();
    assert!(Block::max_encode_size(&limits) > limits.body());
    assert!(payload as usize > Block::max_encode_size(&limits));

    // Control messages cannot enter a block queue on the bundled network.
    let sizes = commonware_evm::NetworkLimits::new::<WotsCPreset>(4, limits).unwrap();
    assert_eq!(sizes.max_message_size(), payload);
    assert!(payload < 5_000_000);
    assert!(sizes.channel(commonware_evm::channels::VOTES) < 100_000);
    assert!(sizes.channel(commonware_evm::channels::QMDB_SYNC) < payload);

    // Even with the largest representable body the header and commitments
    // must fit inside the same frame.
    let gas = u64::from(u32::MAX) * 64 * 21_000 / (21_000 + 5 * 64);
    let limits = BlockLimits::new(gas).unwrap();
    assert!(matches!(
        max_p2p_message_size::<Ed25519Preset>(4, limits),
        Err(EvmError::Config(_))
    ));
}

#[test]
fn fixed_committee_broadcast_fits_every_encoded_shard() {
    type Name = <WotsCPreset as SchemeBuilder>::Name;
    type Block = EvmBlock<Name, Coded>;
    type Code = ReedSolomon<ShardHash>;

    // Code the full payload bound with the same committee that receives it.
    let limits = BlockLimits::new(3_000_000).unwrap();
    let application = Block::max_encode_size(&limits);
    let data = vec![0xab; CodedBlock::<Block, Code, Keccak256>::max_encode_size(application)];
    let config = coding_config_for_participants(50);
    let (root, shards) = Code::encode(&config, data.as_slice(), &Sequential).unwrap();
    let commitment = CodingCommitment::<Name>::from((root, root, root, config));

    // The network carries the proof, commitment and index alongside each shard.
    let fixed =
        commonware_evm::NetworkLimits::for_fixed_committee::<WotsCPreset>(50, limits).unwrap();
    let maximum = fixed.channel(channels::BROADCAST) as usize;
    for (index, shard) in shards.into_iter().enumerate() {
        let message = Shard::new(commitment, index.try_into().unwrap(), shard);
        assert!(message.encode().len() <= maximum);
    }

    // Changing committee size can require wider shards. Backfill is unchanged.
    let variable = commonware_evm::NetworkLimits::new::<WotsCPreset>(50, limits).unwrap();
    assert!(maximum < application);
    assert!(maximum < variable.channel(channels::BROADCAST) as usize);
    assert_eq!(
        fixed.channel(channels::BACKFILL),
        variable.channel(channels::BACKFILL)
    );
}

#[test]
fn evm_block_codec_roundtrip_and_digest_sensitivity() {
    let leader = ed25519::PrivateKey::from_seed(1).public_key();
    let root = hash_suite::Digest::from([0xaa; 32]);
    let target = sync::Target {
        root,
        range: non_empty_range!(mmr::Location::new(0), mmr::Location::new(5)),
    };
    let mut block = EvmBlock {
        context: Context {
            round: Round::new(Epoch::zero(), View::new(7)),
            leader,
            parent: (View::new(6), root),
        },
        parent: root,
        voting_commitment: None,
        header: alloy_consensus::Header {
            number: 7,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(DEFAULT_BASE_FEE),
            withdrawals_root: Some(B256::ZERO),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            requests_hash: Some(B256::ZERO),
            ..Default::default()
        },
        transactions: vec![Bytes::from_static(&[0x02, 0xc0])],
        accounts_root: root,
        storage_root: root,
        accounts_target: target.clone(),
        storage_target: target.clone(),
        code_target: target,
    };

    let encoded = block.encode();
    let decoded = EvmBlock::<ed25519::PublicKey, commonware_evm::types::block::Whole>::read_cfg(
        &mut Copying(encoded.as_ref()),
        &BlockLimits::new(block.header.gas_limit).unwrap(),
    )
    .expect("decode EvmBlock");
    assert_eq!(decoded, block);
    assert_eq!(decoded.digest(), block.digest());

    // Compute the expected commitment independently from the ordinary codec.
    let pool = commonware_parallel::Rayon::new(commonware_parallel::rayon::ThreadPoolBuilder::new(
        NZUsize!(4),
    ))
    .unwrap();
    let mut specimen = block.clone();
    for count in [0, 1, 2, 7, 8, 9, 127, 128, 129, 1025] {
        specimen.transactions = (0..count)
            .map(|i| {
                Bytes::from(vec![
                    (i % 253) as u8;
                    [0, 1, 135, 136, 137, 512, 677, 805][i % 8]
                ])
            })
            .collect();
        let mut reference = specimen.clone();
        reference.transactions = specimen
            .transactions
            .iter()
            .map(|x| Bytes::copy_from_slice(keccak256(x).as_slice()))
            .collect();
        let encoded = reference.encode();
        let expected = keccak256(
            [
                b"_COMMONWARE_EVM_BLOCK_TX_IDS_V1".as_slice(),
                encoded.as_ref(),
            ]
            .concat(),
        );
        assert_eq!(specimen.digest_across(&pool).as_ref(), expected.as_slice());
        assert_eq!(specimen.digest().as_ref(), expected.as_slice());
    }
    let original = specimen.digest();
    specimen.transactions.swap(1, 2);
    assert_ne!(original, specimen.digest());
    specimen.transactions.swap(1, 2);
    let mut last = specimen.transactions[3].to_vec();
    *last.last_mut().unwrap() ^= 1;
    specimen.transactions[3] = last.into();
    assert_ne!(original, specimen.digest());
    assert_eq!(specimen.eth_hash(), block.eth_hash());

    // The handoff is signed by Simplex alongside the Ethereum header.
    let orig_digest = block.digest();
    let header = block.eth_hash();
    block.voting_commitment = Some(EpochCommitment {
        participants: NZU32!(4),
        root,
    });
    assert_ne!(block.digest(), orig_digest);
    assert_eq!(block.eth_hash(), header);
    assert!(
        block.accounts_target.encode().len()
            <= sync::Target::<mmr::Family, hash_suite::Digest>::MAX_ENCODE_SIZE
    );

    // Changing only the receipts must also change the consensus digest.
    let orig_digest = block.digest();
    block.header.receipts_root = B256::repeat_byte(0xfe);
    assert_ne!(block.digest(), orig_digest);

    // The decoder trusts the configured budget even when the header claims more.
    let limits = BlockLimits::new(42_000).unwrap();
    let decode = |b: &EvmBlock<ed25519::PublicKey, Whole>| {
        let bytes = b.encode();
        EvmBlock::<ed25519::PublicKey, Whole>::read_cfg(&mut Copying(&bytes), &limits)
    };
    assert!(decode(&block).is_err());
    assert_eq!(limits.transactions(), 2);
    assert_eq!(limits.body(), 656);
    assert_eq!(BlockLimits::default().transactions(), 14_285);
    assert_eq!(commonware_evm::types::MAX_TX_BYTES, 262_144);
    assert!(BlockLimits::new(u64::MAX).is_err());
    assert!(max_p2p_message_size::<Ed25519Preset>(u32::MAX, limits).is_err());

    // Fill each independent allocation bound, then exceed just that bound.
    block.header.gas_limit = limits.gas();
    block.transactions = vec![Bytes::from(vec![1; limits.body() / 2]); 2];
    assert_eq!(decode(&block).unwrap(), block);
    assert!(
        block.encode().len() <= EvmBlock::<ed25519::PublicKey, Whole>::max_encode_size(&limits)
    );
    block.transactions[1] = Bytes::from(vec![1; limits.body() / 2 + 1]);
    assert!(decode(&block).is_err());
    block.transactions = vec![Bytes::from_static(&[1]); 3];
    assert!(decode(&block).is_err());
    block.transactions = vec![
        Bytes::from(vec![1; limits.body()]),
        Bytes::from_static(&[1]),
    ];
    assert!(decode(&block).is_err());
}
