//! Osaka execution and consensus integration tests for `commonware-evm`.
//!
//! A deterministic four-validator cluster checks PQ payments, gas accounting,
//! transaction and receipt roots, contract calls, and validator rotation.
//! Standalone admission also checks rejection of signed Ethereum envelopes.

// Checking Send for the validator traverses three QMDBs and the simulated network.
#![recursion_limit = "256"]

#[path = "support/wallet.rs"]
mod wallet;

use alloy_consensus::{
    SignableTransaction, Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxEnvelope, TxLegacy,
};
use alloy_eips::{
    eip2718::{Decodable2718 as _, Encodable2718 as _},
    eip2930::{AccessList, AccessListItem},
    eip7702::{Authorization, SignedAuthorization},
};
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, address, keccak256};
use alloy_sol_types::SolCall as _;
use alloy_trie::root::ordered_trie_root_encoded;
use commonware_codec::{Copying, Decode as _, Encode as _, MaxEncodeSize as _, Read as _};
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
    Digested, Digestible as _, Secret, Signer as _, ed25519, keccak256 as hash_suite,
};
use commonware_cryptography_keccak::Keccak256;
use commonware_cryptography_wots_c::{TreeLayout, consensus::EpochCommitment};
use commonware_evm::{
    BaseFee, BlockLimits, Bootstrap, ChannelSink, Ed25519Preset, EvmBlock, EvmConfig, EvmError,
    EvmNode, FinalizedBlock, Fork, Forks, GenesisAccount, Mempool, MempoolConfig, MempoolError,
    NodeHandle, OrchestratorConfig, OutboxEvent, PoolTx, SchemeBuilder, ValidatorNetwork,
    WotsCPreset, channels,
    consensus::wots,
    lookup_peers, max_p2p_message_size,
    rules::{
        ACCOUNT_MANAGER_ADDRESS, AdminValidatorPolicy, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID,
        EIP2935_HISTORY_ADDRESS, EpochPeers, FeePolicy, IValidatorManager, StakingPolicy as _,
        StaticCommitteePolicy, Submission, VALIDATOR_PRECOMPILE_ADDRESS, ValidatorPeer,
        compute_state_root,
        staking::{signals, voting},
    },
    state::{EvmDatabases, PreloadedDb},
    types::{
        block::{Coded, CodingCommitment, Whole},
        shard::ShardHash,
    },
};
use commonware_glue::stateful::{Application as _, Input, db::DatabaseSet as _};
use commonware_p2p::{
    Manager as _, Provider as _, Recipients,
    simulated::{Config as SimNetConfig, Link, Network},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, IoBuf, Quota, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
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
const DELEGATING_CONTRACT: Address = address!("6666666666666666666666666666666666666666");
const OPENING_GAS: u64 = 1_500_000;
const TIP: u128 = 1_000_000_000;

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

fn signed_ethereum<T: SignableTransaction<Signature>>(key: &SigningKey, tx: T) -> Bytes
where
    TxEnvelope: From<Signed<T>>,
{
    let sig = sign_prehash(key, tx.signature_hash());
    TxEnvelope::from(tx.into_signed(sig)).encoded_2718().into()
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
/// Writes `0x77` to slot `1` of the contract that calls through DELEGATECALL.
const fn delegate_test_bytecode() -> Bytes {
    Bytes::from_static(&[0x60, 0x77, 0x60, 0x01, 0x55, 0x00])
}

#[test]
fn proposal_during_apply_skips_captured_parent_nonce() {
    type Databases = EvmDatabases<deterministic::Context, Sequential>;
    deterministic::Runner::default().start(|context| async move {
        // Each proposal can afford exactly one of the two signed transfers.
        let key = wallet::wallet(0xe0);
        let sender = key.address();
        let preset = Ed25519Preset::new(ed25519::PrivateKey::from_seed(1));
        let leader = preset.name();
        let members = Set::try_from(vec![leader.clone()]).unwrap();
        let config = EvmConfig {
            forks: Forks::new(Fork {
                block_gas_limit: OPENING_GAS,
                ..Default::default()
            })
            .unwrap(),
            genesis_alloc: BTreeMap::from([(
                sender,
                GenesisAccount {
                    balance: U256::from(10u128.pow(19)),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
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
        let admission = PreloadedDb::from_genesis_alloc(app.genesis_alloc(), Default::default());
        let genesis = app.genesis().await;
        let txs = [0, 1].map(|nonce| {
            wallet::payment(
                &key,
                TxEip1559 {
                    chain_id: DEFAULT_CHAIN_ID,
                    nonce,
                    max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) * 2,
                    max_priority_fee_per_gas: 1,
                    gas_limit: OPENING_GAS,
                    to: TxKind::Call(RECIPIENT),
                    value: U256::ONE,
                    ..Default::default()
                },
            )
            .encode_2718()
        });
        for raw in &txs {
            built
                .mempool
                .submit_raw_tx_with_db_at(
                    raw.clone(),
                    &admission,
                    &genesis.header,
                    genesis.next_fork,
                )
                .unwrap();
        }

        // Build the parent. Its forkable batch outlives the capture call.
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
        let forks = Forks::new(Fork {
            fee_policy,
            ..Default::default()
        })
        .unwrap();

        let (network, oracle) = Network::new(
            context.child("sim_network"),
            SimNetConfig {
                max_size: max_p2p_message_size::<Ed25519Preset>(n, forks.limits())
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
                forks: forks.clone(),
                genesis_alloc: alloc.clone(),
                ..Default::default()
            };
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
            while node.state().readers().is_none() {
                context.sleep(Duration::from_millis(1)).await;
            }
            for raw in &txs_to_submit {
                node.submit_raw_tx(raw.clone())
                    .await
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

        // Rebuild the commitments from the finalized outputs.
        for block in ref_blocks {
            let roots = &block.qmdb_roots;
            assert_eq!(
                block.header.state_root,
                compute_state_root(
                    B256::from_slice(roots.accounts_root.as_ref()),
                    B256::from_slice(roots.storage_root.as_ref()),
                    B256::from_slice(roots.code_target.root.as_ref()),
                    block.next_fork,
                )
            );
            assert_eq!(
                block.header.transactions_root,
                ordered_trie_root_encoded(&block.transactions)
            );
            let receipts = block
                .receipts
                .iter()
                .map(|receipt| receipt.encoded_2718())
                .collect::<Vec<_>>();
            assert_eq!(
                block.header.receipts_root,
                ordered_trie_root_encoded(&receipts)
            );
            assert_eq!(
                block.header.gas_used,
                block.receipts.last().map_or(0, |r| r.cumulative_gas_used)
            );
        }

        ref_blocks.clone()
    })
}

#[test]
fn native_gas_floor_prices_calldata_witnesses_and_access_lists() {
    let key = wallet::wallet(0xe1);
    let other = wallet::wallet(0xe2);
    let alloc = [key.address(), other.address()]
        .into_iter()
        .map(|sender| {
            (
                sender,
                GenesisAccount {
                    balance: U256::from(10u128.pow(19)),
                    ..Default::default()
                },
            )
        })
        .collect();
    let call = |nonce, gas_limit, input, access_list| TxEip1559 {
        chain_id: DEFAULT_CHAIN_ID,
        nonce,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1,
        gas_limit,
        to: TxKind::Call(RECIPIENT),
        input,
        access_list,
        ..Default::default()
    };
    let opening = |key| {
        wallet::payment(
            key,
            call(0, OPENING_GAS, Bytes::new(), AccessList::default()),
        )
    };
    let open = opening(&key);

    // Use enough calldata for the floor to exceed intrinsic and authorization gas.
    let amount = 8_192;
    let zero = Bytes::from(vec![0; amount]);
    let nonzero = Bytes::from(vec![0xff; amount]);
    let list = AccessList(vec![AccessListItem {
        address: RECIPIENT,
        storage_keys: vec![B256::ZERO],
    }]);
    let witnesses = alloy_rlp::Encodable::length(&open.signers);
    let list_bytes = alloy_rlp::Encodable::length(&list);
    let floor = |extra| 21_000 + 64 * (amount + witnesses + extra) as u64;
    let txs = vec![
        open.encode_2718(),
        wallet::payment(&key, call(1, floor(0), zero.clone(), AccessList::default())).encode_2718(),
        wallet::payment(&key, call(2, floor(0), nonzero, AccessList::default())).encode_2718(),
        wallet::payment(&key, call(3, floor(list_bytes), zero.clone(), list.clone())).encode_2718(),
    ];

    // The same valid call from a separate wallet has one gas unit too few.
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let pool = Mempool::new(MempoolConfig::default());
    pool.submit_raw_tx_with_db(opening(&other).encode_2718(), &db, 0)
        .unwrap();
    let short = floor(list_bytes) - 1;
    let underpriced = wallet::payment(&other, call(1, short, zero, list)).encode_2718();
    assert_eq!(
        pool.submit_raw_tx_with_db(underpriced, &db, 0),
        Err(MempoolError::InvalidGasLimit(short))
    );
    assert_eq!(pool.status().0, 1);

    // An exact block budget admits the entire nonce prefix.
    let pool = Mempool::new(MempoolConfig::default());
    for raw in &txs {
        pool.submit_raw_tx_with_db(raw.clone(), &db, 0).unwrap();
    }
    let budget = OPENING_GAS + 2 * floor(0) + floor(list_bytes);
    for (limit, count) in [(budget - 1, 3), (budget, 4)] {
        let limits = BlockLimits::new(limit).unwrap();
        let selected = pool.select_for_block(limits, DEFAULT_BASE_FEE);
        assert!(selected.iter().map(|tx| &tx.raw).eq(&txs[..count]));
        assert!(selected.iter().map(|tx| tx.raw.len()).sum::<usize>() <= limits.body());
    }

    // Receipt gas reflects the floor even when the call executes no code.
    let blocks = run_osaka_scenario(FeePolicy::BurnAll, alloc, txs, 2, 631);
    let mut charged = Vec::new();
    for block in blocks {
        let mut previous = 0;
        for receipt in &block.receipts {
            assert!(receipt.status);
            assert_eq!(receipt.tx_type, 0x7a);
            charged.push(receipt.cumulative_gas_used - previous);
            previous = receipt.cumulative_gas_used;
        }
    }
    assert_eq!(&charged[1..], &[floor(0), floor(0), floor(list_bytes)]);
}

#[test]
fn osaka_native_payments_execute_keccak_blockhash_and_delegatecall() {
    let key = wallet::wallet(0xe3);
    let sender = key.address();
    let balance = U256::from(10u128.pow(19));
    let mut alloc = BTreeMap::from([(
        sender,
        GenesisAccount {
            balance,
            ..Default::default()
        },
    )]);

    // DELEGATECALL takes gas, target, and empty input and output ranges.
    let mut delegating = vec![0x5f, 0x5f, 0x5f, 0x5f, 0x73];
    delegating.extend_from_slice(DELEGATE_CONTRACT.as_slice());
    delegating.extend_from_slice(&[0x5a, 0xf4, 0x50, 0x00]);
    for (address, code) in [
        (KECCAK_CONTRACT, keccak_test_bytecode()),
        (BLOCKHASH_CONTRACT, blockhash_test_bytecode()),
        (DELEGATE_CONTRACT, delegate_test_bytecode()),
        (DELEGATING_CONTRACT, delegating.into()),
    ] {
        alloc.insert(
            address,
            GenesisAccount {
                nonce: 1,
                code,
                ..Default::default()
            },
        );
    }

    // The delegate target stays outside the signed access list and must be loaded at runtime.
    let access_list = AccessList(vec![AccessListItem {
        address: KECCAK_CONTRACT,
        storage_keys: vec![B256::ZERO],
    }]);
    let txs = [
        (RECIPIENT, U256::from(1_000u64), AccessList::default()),
        (KECCAK_CONTRACT, U256::ZERO, access_list),
        (BLOCKHASH_CONTRACT, U256::ZERO, AccessList::default()),
        (DELEGATING_CONTRACT, U256::ZERO, AccessList::default()),
    ]
    .into_iter()
    .enumerate()
    .map(|(nonce, (to, value, access_list))| {
        wallet::payment(
            &key,
            TxEip1559 {
                chain_id: DEFAULT_CHAIN_ID,
                nonce: nonce as u64,
                max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + TIP,
                max_priority_fee_per_gas: TIP,
                gas_limit: if nonce == 0 { OPENING_GAS } else { 500_000 },
                to: TxKind::Call(to),
                value,
                access_list,
                ..Default::default()
            },
        )
        .encode_2718()
    })
    .collect::<Vec<_>>();
    let blocks = run_osaka_scenario(
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        alloc,
        txs.clone(),
        3,
        77,
    );
    assert!(blocks.iter().flat_map(|b| &b.transactions).eq(&txs));

    // A nonzero genesis nonce protects each system account from EIP-161 clearing.
    let b1 = &blocks[0];
    for sys_addr in [EIP2935_HISTORY_ADDRESS, ACCOUNT_MANAGER_ADDRESS] {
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

    // Check the receipt type and status independently of the transaction list.
    let receipts = blocks.iter().flat_map(|b| &b.receipts).collect::<Vec<_>>();
    assert_eq!(receipts.len(), txs.len());
    assert!(receipts.iter().all(|r| r.status && r.tx_type == 0x7a));

    // The Keccak contract stores the hash of the empty string.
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
    let history_slot = U256::from((block_with_bh.number() - 1) % 8_191);
    let history = block_with_bh
        .diff
        .storage
        .iter()
        .find(|s| s.address == EIP2935_HISTORY_ADDRESS && s.slot == history_slot)
        .expect("EIP-2935 stored the parent hash");
    assert_eq!(history.value, bh_slot.value);

    // DELEGATECALL writes in the calling contract's context.
    let delegated = blocks
        .iter()
        .flat_map(|b| &b.diff.storage)
        .find(|s| s.address == DELEGATING_CONTRACT && s.slot == U256::ONE)
        .expect("delegate call wrote the caller's slot");
    assert_eq!(delegated.value, U256::from(0x77u64));
    assert!(
        blocks
            .iter()
            .flat_map(|b| &b.diff.storage)
            .all(|s| s.address != DELEGATE_CONTRACT)
    );

    let mut base_charge = U256::ZERO;
    let mut tips = U256::ZERO;
    for block in &blocks {
        let gas = U256::from(block.header.gas_used);
        let base_fee = block.header.base_fee_per_gas.unwrap();
        assert_eq!(base_fee, DEFAULT_BASE_FEE);
        base_charge += gas * U256::from(base_fee);
        tips += gas * U256::from(TIP);
    }
    let value = U256::from(1_000u64);
    assert_eq!(balance_after(&blocks, BENEFICIARY), Some(tips));
    assert_eq!(balance_after(&blocks, RECIPIENT), Some(value));
    assert_eq!(
        balance_after(&blocks, sender),
        Some(balance - value - base_charge - tips)
    );
}

fn balance_after(blocks: &[Arc<FinalizedBlock>], address: Address) -> Option<U256> {
    blocks
        .iter()
        .rev()
        .flat_map(|b| &b.diff.accounts)
        .find(|a| a.address == address)
        .map(|a| a.balance)
}

#[test]
fn fee_policy_burn_all_leaves_beneficiary_zero() {
    let key = wallet::wallet(0xe4);
    let sender = key.address();
    let balance = U256::from(10u128.pow(19));
    let alloc = BTreeMap::from([(
        sender,
        GenesisAccount {
            balance,
            ..Default::default()
        },
    )]);
    let value = U256::from(500u64);
    let gas_price = u128::from(DEFAULT_BASE_FEE) + TIP;
    let tx = wallet::payment(
        &key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            max_fee_per_gas: gas_price,
            max_priority_fee_per_gas: TIP,
            gas_limit: OPENING_GAS,
            to: TxKind::Call(RECIPIENT),
            value,
            ..Default::default()
        },
    )
    .encode_2718();

    let blocks = run_osaka_scenario(FeePolicy::BurnAll, alloc, vec![tx.clone()], 2, 88);
    let block = blocks.iter().find(|b| !b.transactions.is_empty()).unwrap();
    assert_eq!(block.transactions, [tx]);
    assert_eq!(block.receipts.len(), 1);
    assert!(block.receipts[0].status);
    assert_eq!(block.header.base_fee_per_gas, Some(DEFAULT_BASE_FEE));
    let fee = U256::from(block.header.gas_used) * U256::from(gas_price);
    assert_eq!(balance_after(&blocks, sender), Some(balance - value - fee));
    assert_eq!(balance_after(&blocks, RECIPIENT), Some(value));
    assert_eq!(
        balance_after(&blocks, BENEFICIARY).unwrap_or(U256::ZERO),
        U256::ZERO
    );
}

// Simulation tracks names per node. The production lookup adapter still
// chooses which key to bind and when to replace the peer set.
#[derive(Clone)]
struct SimulatedEntry;

impl commonware_stream::Entry for SimulatedEntry {
    type Key = wots::Identity;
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
                current: EpochPeers::new(genesis.clone()),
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
        let result = build(vec![EpochPeers::new(different)])
            .build_components(&context, cache.clone())
            .await;
        assert!(matches!(result, Err(EvmError::Policy(_))));

        // Restoring the original key makes the checkpoint valid.
        build(vec![EpochPeers::new(genesis.clone())])
            .build_components(&context, cache)
            .await
            .unwrap();
    });
}

#[test]
fn voting_profile_binds_tree_height_even_when_the_key_width_matches() {
    deterministic::Runner::default().start(|context| async move {
        // The registry holds no genesis roots. Only the profile distinguishes
        // a different subtree height from an intentional SLH-DSA start.
        let key = wots::IdentityKey::from_seed(13);
        let peer = ValidatorPeer::symmetric(key.public_key(), ([127, 0, 0, 1], 4100).into());
        let peers = Map::try_from([(key.public_key(), peer)]).unwrap();
        let policy =
            AdminValidatorPolicy::new(Address::ZERO, peers).with_wots::<TreeLayout<4, 4>>();
        let preset = WotsCPreset::<TreeLayout<4, 5>>::new(key, None);
        let cache = CacheRef::new(NZU16!(4096), NZUsize!(128));
        let result = EvmNode::builder(EvmConfig::default(), preset, policy, Sequential)
            .build_components(&context, cache)
            .await;
        assert!(matches!(result, Err(EvmError::Config(reason))
            if reason.contains("registration rules")));
    });
}

#[test]
fn admin_validator_policy_rotation_and_fork_survive_restart() {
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
    type Tree = TreeLayout<4, 5>;
    type Preset = WotsCPreset<Tree>;
    let identities: Vec<_> = (1..=5).map(wots::IdentityKey::from_seed).collect();
    let seeds: Vec<_> = (1..=5).map(|seed| Secret::new([seed; 32])).collect();
    let presets: Vec<_> = identities
        .iter()
        .zip(&seeds)
        .map(|(key, seed)| Preset::new(key.clone(), Some(seed.clone())))
        .collect();
    let names = presets.iter().map(SchemeBuilder::name).collect::<Vec<_>>();
    let mut entries = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let key = wots::IdentityKey::from_seed(20 + i as u64).public_key();
            (
                name.clone(),
                ValidatorPeer::symmetric(key, ([127, 0, 0, 1], 4100 + i as u16).into()),
            )
        })
        .collect::<Vec<_>>();
    entries[0].1.submission = Some(Submission::new("tx.old.example", 443).unwrap());
    entries[4].1.submission = Some(Submission::new("2001:db8::5", 8443).unwrap());
    let genesis = Map::try_from(&entries[..4]).unwrap();
    let admin_key = wallet::wallet(0xe5);
    let admin = admin_key.address();
    let policy = AdminValidatorPolicy::new(admin, genesis.clone()).with_wots::<Tree>();
    let initial = Fork {
        term_length: 1,
        blocks_per_epoch: EPOCH,
        ..Default::default()
    };
    let upgrade = Fork {
        block_gas_limit: 8_000_000,
        base_fee: BaseFee::Fixed(DEFAULT_BASE_FEE / 2),
        ..initial
    };
    let mut forks = Forks::new(initial).unwrap();
    let revision = forks.install(upgrade).unwrap();

    // The new key takes effect in epoch three. The endpoint changes in
    // epoch two, including for the old key in each retained set.
    let rotated = wots::IdentityKey::from_seed(99).public_key();
    entries[0].1.ingress = "[2001:db8::1]:5100".parse().unwrap();
    entries[0].1.egress = [192, 0, 2, 7].into();
    entries[0].1.submission =
        Some(Submission::new("new-relay-for-the-first-validator.example", 8443).unwrap());
    let updated = Map::try_from(&entries[..4]).unwrap();
    // The new validator may publish once the membership edit is visible.
    // It needs neither the admin's signature nor a funded account.
    let registration = |member: usize, index: u16, epoch: u64, active: Fork| {
        let name = &names[member];
        let roots = wots::roots::<Tree>(
            &seeds[member],
            DEFAULT_CHAIN_ID,
            name,
            Epoch::new(epoch),
            &Sequential,
        );
        let bytes = Bytes::copy_from_slice(&roots.encode());
        let record = voting::sign(&identities[member], DEFAULT_CHAIN_ID, epoch, roots);
        let tx = voting::transaction(
            DEFAULT_CHAIN_ID,
            active.block_gas_limit,
            index,
            name,
            &record,
        );
        (tx.encode_2718(), bytes)
    };
    let (joining, third_keys) = registration(4, 4, 3, initial);
    let index = genesis.position(&names[0]).unwrap() as u16;
    let (renewing, fourth_keys) = registration(0, index, 4, upgrade);
    let endorsements = identities[..4]
        .iter()
        .map(|key| {
            let name = key.public_key();
            let index = genesis.position(&name).unwrap() as u16;
            let signature = signals::sign(key, DEFAULT_CHAIN_ID, 2, revision);
            signals::transaction(
                DEFAULT_CHAIN_ID,
                initial.block_gas_limit,
                index,
                &name,
                2,
                revision,
                &signature,
            )
            .encode_2718()
        })
        .collect::<Vec<_>>();
    // A sixth name receives a handshake key without a voting seat.
    let secondary = wots::IdentityKey::from_seed(6).public_key();
    let observer = ValidatorPeer::secondary(
        wots::IdentityKey::from_seed(26).public_key(),
        ([127, 0, 0, 1], 4105).into(),
    );
    let calls = [
        observer.secondary_registration(&secondary).abi_encode(),
        entries[4].1.validator_registration(&names[4]).abi_encode(),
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
        IValidatorManager::setProposerCall {
            name: Bytes::copy_from_slice(names[0].as_ref()),
            proposer: false,
        }
        .abi_encode(),
        IValidatorManager::scheduleUpgradeCall {
            epoch: 3,
            rules: revision,
        }
        .abi_encode(),
    ];
    let secondaries = Map::try_from([(secondary.clone(), observer)]).unwrap();
    entries[0].1.network_key = rotated;
    entries[0].1.proposer = false;
    entries[0].1.submission = None;
    let active = Map::try_from(entries.clone()).unwrap();
    let leaders = active
        .iter()
        .filter(|&name| name != &names[0])
        .collect::<Vec<_>>();
    let mut third = active.clone();
    third.get_value_mut(&names[4]).unwrap().voting_roots = Some(third_keys);
    let mut fourth = active.clone();
    fourth.get_value_mut(&names[0]).unwrap().voting_roots = Some(fourth_keys);
    let mut txs = calls
        .into_iter()
        .enumerate()
        .map(|(nonce, input)| {
            wallet::payment(
                &admin_key,
                TxEip1559 {
                    chain_id: DEFAULT_CHAIN_ID,
                    nonce: nonce as u64,
                    max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
                    max_priority_fee_per_gas: 1_000_000_000,
                    gas_limit: 4_000_000,
                    to: TxKind::Call(VALIDATOR_PRECOMPILE_ADDRESS),
                    value: U256::ZERO,
                    access_list: AccessList::default(),
                    input: input.into(),
                },
            )
            .encode_2718()
        })
        .collect::<Vec<_>>();
    let payment = |nonce, gas_limit| {
        wallet::payment(
            &admin_key,
            TxEip1559 {
                chain_id: DEFAULT_CHAIN_ID,
                nonce,
                max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
                max_priority_fee_per_gas: 1_000_000_000,
                gas_limit,
                to: TxKind::Call(admin),
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: Bytes::new(),
            },
        )
        .encode_2718()
    };
    const HIGH_GAS: u64 = 10_000_000;
    txs.push(payment(txs.len() as u64, HIGH_GAS));
    let oversized = payment(txs.len() as u64, HIGH_GAS);

    // Each validator starts with an empty peer manager, including on a restart.
    let (network, oracle) = Network::new(
        context.child("sim_network"),
        SimNetConfig {
            max_size: max_p2p_message_size::<Preset>(5, forks.limits()).unwrap(),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(4),
            max_peers_per_set: NZUsize!(6),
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

        // The secondary never connects. Observe requests before the network
        // drops them so a successful retry cannot hide the wrong destination.
        let register = async |channel| {
            let (sender, receiver) = ctrl.register(channel, quota).await.unwrap();
            let secondary = secondary.clone();
            let (sender, _) =
                sender.split_with(move |_, to: &Recipients<wots::Identity>, _: &IoBuf| {
                    if channel == channels::QMDB_SYNC
                        && let Recipients::One(peer) = to
                    {
                        assert_ne!(peer, &secondary, "state sync requested from secondary");
                    }
                    Some(to.clone())
                });
            (sender, receiver)
        };
        let network = ValidatorNetwork {
            votes: register(channels::VOTES).await,
            certificates: register(channels::CERTIFICATES).await,
            resolver: register(channels::RESOLVER).await,
            backfill: register(channels::BACKFILL).await,
            broadcast: register(channels::BROADCAST).await,
            qmdb_sync: register(channels::QMDB_SYNC).await,
            probe: register(channels::PROBE).await,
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
            forks: forks.clone(),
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
                assert!(node.submit_raw_tx(joining.clone()).await.is_err());
                for signal in &endorsements {
                    node.submit_raw_tx(signal.clone()).await.unwrap();
                }
            }

            // Finalize the validators' choices before the admin schedules a revision.
            while nodes.iter().any(|n| n.finalized_height() < 2 * EPOCH + 5) {
                context.sleep(Duration::from_millis(10)).await;
            }
            for node in &nodes {
                assert_eq!(node.mempool().pool_status().0, 0);
                let snapshot = node.state().storage_snapshot().unwrap();
                assert_eq!(policy.activation(3, &snapshot).await.unwrap(), None);
                for tx in &txs {
                    node.submit_raw_tx(tx.clone()).await.unwrap();
                }
            }

            // The outgoing proposer keeps the updated relay through epoch two.
            while nodes.iter().any(|n| n.finalized_height() < 2 * EPOCH + 10) {
                context.sleep(Duration::from_millis(10)).await;
            }
            for node in &nodes {
                node.submit_raw_tx(joining.clone()).await.unwrap();
                let routes = node.routes().unwrap();
                assert_eq!(routes.epoch, 2);
                assert_eq!(routes.validators.len(), 4);
                assert_eq!(
                    routes.validators.into_iter().flatten().collect::<Vec<_>>(),
                    [("new-relay-for-the-first-validator.example".to_owned(), 8443)]
                );
            }

            // The same epoch is still open. The registry must reject a replay
            // even after the original hash has left every local queue.
            while nodes.iter().any(|n| n.finalized_height() < 2 * EPOCH + 14) {
                context.sleep(Duration::from_millis(10)).await;
            }
            for node in &nodes {
                assert_eq!(node.routes().unwrap().epoch, 2);
                assert_eq!(node.mempool().pool_status().0, 0);
                assert!(matches!(
                    node.submit_raw_tx(joining.clone()).await,
                    Err(MempoolError::InvalidTransaction(_))
                ));
                assert!(matches!(
                    node.submit_raw_tx(endorsements[0].clone()).await,
                    Err(MempoolError::InvalidTransaction(_))
                ));
                assert_eq!(node.mempool().pool_status().0, 0);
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
                .chain([&mut checkpoint.current])
            {
                for (_, peer) in peers
                    .validators
                    .iter_pairs_mut()
                    .chain(peers.secondaries.iter_pairs_mut())
                {
                    peer.ingress.set_port(4099);
                }
            }
            // Renew under the stable name after its network key has rotated.
            // This signer must recover its spent slots after the restart.
            for node in &nodes {
                assert!(node.submit_raw_tx(joining.clone()).await.is_err());
                node.submit_raw_tx(renewing.clone()).await.unwrap();
            }
            while nodes.iter().any(|n| n.finalized_height() < 4 * EPOCH + 2) {
                context.sleep(Duration::from_millis(10)).await;
            }
            builder = builder
                .with_bootstrap(checkpoint)
                .with_trusted_committee(Epoch::new(4), fourth.clone());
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
    let mut edited = [false; 3];
    let mut boundary = [[false; 2]; 4];
    let mut signalled = [[false; 4]; 4];
    let height = 'wait: loop {
        context.sleep(Duration::from_millis(10)).await;
        for (i, rx) in outputs.iter_mut().enumerate() {
            while let Ok(event) = rx.try_recv() {
                let OutboxEvent::Block(block) = event else {
                    continue;
                };
                let active = if block.epoch < 3 { initial } else { upgrade };
                let next = if block.number() < 3 * EPOCH - 1 {
                    initial.id()
                } else {
                    revision
                };
                assert_eq!(block.header.gas_limit, active.block_gas_limit);
                assert_eq!(
                    block.header.base_fee_per_gas,
                    Some(active.base_fee.initial())
                );
                assert_eq!(block.next_fork, next);
                if block.epoch >= 3 {
                    let index = (block.epoch + block.view) as usize % leaders.len();
                    assert_eq!(block.leader.as_ref(), leaders[index].as_ref());
                }
                if restart.is_none() && i < boundary.len() {
                    if block.number() == 3 * EPOCH - 1 {
                        boundary[i][0] = true;
                    }
                    if block.number() == 3 * EPOCH {
                        boundary[i][1] = true;
                    }
                }
                assert!(block.receipts.iter().all(|r| r.status));
                if block.epoch == 2 && block.transactions == txs {
                    edited[0] = true;
                } else {
                    for raw in &block.transactions {
                        match block.epoch {
                            2 if raw == &joining => edited[1] = true,
                            2 if i < signalled.len() => {
                                let signer = endorsements
                                    .iter()
                                    .position(|signal| raw == signal)
                                    .expect("unexpected registry edit");
                                assert!(!signalled[i][signer], "duplicate upgrade endorsement");
                                signalled[i][signer] = true;
                            }
                            3 if raw == &renewing => edited[2] = true,
                            _ => panic!("unexpected registry edit"),
                        }
                    }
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
        assert!(edited.into_iter().all(|seen| seen));
        assert!(boundary.into_iter().flatten().all(|seen| seen));
        assert!(signalled.into_iter().flatten().all(|seen| seen));
        for changes in &events[..4] {
            let changes = changes.lock();
            for epoch in 0..=2 {
                assert!(changes.contains(&(epoch, EpochPeers::new(genesis.clone()))));
                assert!(changes.contains(&(epoch, EpochPeers::new(updated.clone()))));
            }
            for (epoch, validators) in [(3, &third), (4, &fourth)] {
                assert!(changes.contains(&(
                    epoch,
                    EpochPeers {
                        validators: validators.clone(),
                        secondaries: secondaries.clone(),
                    }
                )));
            }
        }
        let updates = events[4].lock();
        for (i, (epoch, peers)) in updates[..4].iter().enumerate() {
            assert_eq!(*epoch, i as u64);
            assert!(
                peers
                    .validators
                    .values()
                    .iter()
                    .chain(peers.secondaries.values())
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
        let leader = leaders[(current + routes.view) as usize % leaders.len()];
        assert_eq!(active.get(routes.leader as usize), Some(leader));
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
        assert!(node.submit_raw_tx(renewing.clone()).await.is_err());
        assert_eq!(node.mempool().pool_status().0, 0);
        assert_eq!(
            node.submit_raw_tx(oversized.clone()).await,
            Err(MempoolError::InvalidGasLimit(HIGH_GAS))
        );
        let snapshot = node.state().storage_snapshot().unwrap();
        assert_eq!(
            policy.activation(current, &snapshot).await.unwrap(),
            Some((3, revision))
        );
        for epoch in 0..=current + 1 {
            let tracked = manager.peer_set(epoch).await;
            if !(current - 3..=current).contains(&epoch) {
                assert!(tracked.is_none(), "unexpected retained epoch {epoch}");
                continue;
            }
            let expected = match epoch {
                0..=2 => &updated,
                3 => &third,
                4 => &fourth,
                _ => &active,
            };
            let tracked = tracked.unwrap();
            let resolved = policy.peers(epoch, &snapshot).await.unwrap();
            assert_eq!(&tracked.primary, expected.keys());
            assert_eq!(&resolved.validators, expected);
            assert_eq!(
                &policy.validators(epoch, &snapshot).await.unwrap(),
                expected
            );
            if epoch < 3 {
                assert!(tracked.secondary.is_empty() && resolved.secondaries.is_empty());
            } else {
                assert_eq!(&tracked.secondary, secondaries.keys());
                assert_eq!(resolved.secondaries, secondaries);
            }
            let updates = updates.lock();
            let (_, last) = updates.iter().rev().find(|(e, _)| *e == epoch).unwrap();
            assert_eq!(last, &resolved);
        }
    }
    height
}

#[test]
fn mempool_rejects_signed_ethereum_envelopes() {
    let (key, sender) = signing_key_from_seed(0x55);
    let fee = u128::from(DEFAULT_BASE_FEE) + TIP;
    let value = U256::ONE;
    let gas_limit = 500_000;
    let authorization = Authorization {
        chain_id: U256::from(DEFAULT_CHAIN_ID),
        address: DELEGATE_CONTRACT,
        nonce: 1,
    };
    let sig = sign_prehash(&key, authorization.signature_hash());
    let signed_authorization =
        SignedAuthorization::new_unchecked(authorization, u8::from(sig.v()), sig.r(), sig.s());
    let mut blob_hash = B256::ZERO;
    blob_hash.0[0] = 1;
    let envelopes = [
        signed_ethereum(
            &key,
            TxLegacy {
                chain_id: Some(DEFAULT_CHAIN_ID),
                gas_price: fee,
                gas_limit,
                to: TxKind::Call(RECIPIENT),
                value,
                ..Default::default()
            },
        ),
        signed_ethereum(
            &key,
            TxEip2930 {
                chain_id: DEFAULT_CHAIN_ID,
                gas_price: fee,
                gas_limit,
                to: TxKind::Call(RECIPIENT),
                value,
                ..Default::default()
            },
        ),
        signed_ethereum(
            &key,
            TxEip1559 {
                chain_id: DEFAULT_CHAIN_ID,
                max_fee_per_gas: fee,
                max_priority_fee_per_gas: TIP,
                gas_limit,
                to: TxKind::Call(RECIPIENT),
                value,
                ..Default::default()
            },
        ),
        signed_ethereum(
            &key,
            TxEip4844 {
                chain_id: DEFAULT_CHAIN_ID,
                max_fee_per_gas: fee,
                max_priority_fee_per_gas: TIP,
                max_fee_per_blob_gas: fee,
                gas_limit,
                to: RECIPIENT,
                value,
                blob_versioned_hashes: vec![blob_hash],
                ..Default::default()
            },
        ),
        signed_ethereum(
            &key,
            TxEip7702 {
                chain_id: DEFAULT_CHAIN_ID,
                max_fee_per_gas: fee,
                max_priority_fee_per_gas: TIP,
                gas_limit,
                to: sender,
                value,
                authorization_list: vec![signed_authorization],
                ..Default::default()
            },
        ),
    ];

    let db = PreloadedDb::from_genesis_alloc(
        &BTreeMap::from([(
            sender,
            GenesisAccount {
                balance: U256::from(10u128.pow(19)),
                ..Default::default()
            },
        )]),
        Default::default(),
    );
    let pool = Mempool::new(MempoolConfig::default());
    for (kind, raw) in (0..=4).zip(envelopes) {
        let tx = TxEnvelope::decode_2718_exact(&raw).expect("valid Ethereum wire encoding");
        assert_eq!(tx.tx_type() as u8, kind);

        // A host-supplied sender cannot make a reserved transaction type eligible.
        let trusted = PoolTx {
            raw: raw.clone(),
            hash: keccak256(&raw),
            sender,
            nonce_key: 0,
            nonce: 0,
            value,
            gas_limit,
            max_fee_per_gas: fee,
            max_priority_fee_per_gas: TIP,
            tx_type: kind,
            authorization_hint: None,
        };
        assert!(matches!(
            pool.insert_validated(trusted),
            Err(MempoolError::InvalidEncoding(_))
        ));
        assert!(matches!(
            pool.submit_raw_tx_with_db(raw, &db, 0),
            Err(MempoolError::InvalidEncoding(_))
        ));
    }
    assert_eq!(pool.status(), (0, 0));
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
    let fork = Fork {
        block_gas_limit: 30_000_000,
        ..Default::default()
    };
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
        next_fork: fork.id(),
        voting_commitment: None,
        header: alloy_consensus::Header {
            number: 7,
            gas_limit: fork.block_gas_limit,
            base_fee_per_gas: Some(DEFAULT_BASE_FEE),
            withdrawals_root: Some(B256::ZERO),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            requests_hash: Some(B256::ZERO),
            ..Default::default()
        },
        transactions: vec![Bytes::from_static(&[0x7a, 0xc0])],
        supplemental: AccessList::default(),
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
    let mut handoff = block.clone();
    handoff.next_fork = Fork::default().id();
    assert_ne!(handoff.digest(), block.digest());

    // Compute the expected commitment independently from the ordinary codec.
    let pool = commonware_parallel::Rayon::new(commonware_parallel::rayon::ThreadPoolBuilder::new(
        NZUsize!(4),
    ))
    .unwrap();
    // Only the consensus digest changes when the prefetch keys change.
    let mut specimen = block.clone();
    specimen.supplemental = AccessList(vec![AccessListItem {
        address: Address::repeat_byte(7),
        storage_keys: vec![B256::ZERO, B256::with_last_byte(1)],
    }]);
    assert_ne!(specimen.digest(), block.digest());
    assert_eq!(specimen.eth_hash(), block.eth_hash());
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
                b"_COMMONWARE_EVM_BLOCK_TX_IDS_V3".as_slice(),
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
    block.voting_commitment = Some((
        EpochCommitment {
            participants: NZU32!(4),
            root,
        },
        root,
    ));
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

    // A block under a smaller fork budget uses its own transaction count bound.
    block.header.gas_limit = limits.gas() / 2;
    assert_eq!(decode(&block).unwrap(), block);
    block.transactions.push(Bytes::from_static(&[1]));
    assert!(decode(&block).is_err());

    // A four-slot list needs a multibyte length prefix. Fill the remaining
    // budget exactly and check the outer codec against the same bound.
    block.header.gas_limit = limits.gas();
    block.supplemental = AccessList(vec![AccessListItem {
        address: Address::repeat_byte(7),
        storage_keys: (1..=4).map(B256::with_last_byte).collect(),
    }]);
    let rlp = alloy_rlp::encode(&block.supplemental);
    assert!(rlp.len() >= 128);
    let available = limits.body() - rlp.as_slice().encode().len();
    block.transactions = vec![
        Bytes::from(vec![1; available - 1]),
        Bytes::from_static(&[1]),
    ];
    assert_eq!(decode(&block).unwrap(), block);
    assert!(
        block.encode().len() <= EvmBlock::<ed25519::PublicKey, Whole>::max_encode_size(&limits)
    );

    // Both an extra envelope byte and one extra key exhaust that same budget.
    block.transactions[1] = Bytes::from_static(&[1, 2]);
    assert!(decode(&block).is_err());
    block.transactions[1] = Bytes::from_static(&[1]);
    block.supplemental.0[0]
        .storage_keys
        .push(B256::with_last_byte(5));
    assert!(decode(&block).is_err());

    // More space cannot make a duplicate or a different order canonical.
    block.transactions.remove(0);
    let mut invalid = block.clone();
    invalid.supplemental.0[0].storage_keys.swap(0, 1);
    assert!(decode(&invalid).is_err());
    invalid.supplemental.0[0].storage_keys[0] = B256::with_last_byte(1);
    assert!(decode(&invalid).is_err());
    let item = block.supplemental[0].clone();
    invalid.supplemental = AccessList(vec![item.clone(), item]);
    assert!(decode(&invalid).is_err());
    invalid.supplemental.0[1].address = Address::ZERO;
    assert!(decode(&invalid).is_err());

    // The empty list also carries its RLP and length prefix.
    block.supplemental = AccessList::default();
    let empty = alloy_rlp::encode(&block.supplemental)
        .as_slice()
        .encode()
        .len();
    block.transactions = vec![Bytes::from(vec![1; limits.body() - empty])];
    assert_eq!(decode(&block).unwrap(), block);
    let mut extra = block.encode().to_vec();
    extra.extend_from_slice(B256::ZERO.as_slice());
    assert!(matches!(
        EvmBlock::<ed25519::PublicKey, Whole>::decode_cfg(extra, &limits),
        Err(commonware_codec::Error::ExtraData(32))
    ));
    block.transactions[0] = Bytes::from(vec![1; limits.body() - empty + 1]);
    assert!(decode(&block).is_err());
    block.transactions = vec![Bytes::from_static(&[1]); 3];
    assert!(decode(&block).is_err());
    block.transactions = vec![
        Bytes::from(vec![1; limits.body()]),
        Bytes::from_static(&[1]),
    ];
    assert!(decode(&block).is_err());
}
