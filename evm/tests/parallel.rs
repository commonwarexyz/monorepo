//! Compare independent execution and ordered replay against the same parent.
//! The workload mixes transfers, contended storage writes and reverts.

// Checking Send for the validator traverses three QMDBs and the simulated network.
#![recursion_limit = "256"]

use alloy_consensus::{
    SignableTransaction as _, Signed, TxEip1559, TxEnvelope, transaction::Recovered,
};
use alloy_eips::{
    eip2718::{Decodable2718 as _, Encodable2718 as _},
    eip2930::AccessList,
};
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, address, keccak256};
use commonware_cryptography::{Signer as _, ed25519};
use commonware_evm::{
    BlockLimits, ChannelSink, Ed25519Preset, EvmConfig, EvmNode, GenesisAccount,
    OrchestratorConfig, OutboxEvent, SchemeBuilder, ValidatorNetwork, channels,
    max_p2p_message_size,
    parallel::{execute_parallel, execute_sequential},
    rules::{
        CwEvmTypes, CwTxEnvelope, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT, DEFAULT_CHAIN_ID,
        EIP2935_HISTORY_ADDRESS, EIP2935_HISTORY_BYTECODE, FeePolicy, PolicyError, StakingPolicy,
        StateSnapshot, StaticCommitteePolicy,
    },
    state::PreloadedDb,
    types::{AccountRecord, StateDiff, StorageDiff},
};
use commonware_glue::stateful::ExecutionError;
use commonware_p2p::{
    Manager as _,
    simulated::{Config as SimNetConfig, Link, Network},
};
use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Strategizer as _, Supervisor as _, buffer::paged::CacheRef,
    deterministic,
};
use commonware_utils::{NZU16, NZU32, NZUsize, ordered::Set, probability::Probability};
use evm2::{ethereum::TxEnvelope as Evm2TxEnvelope, evm::SystemTx, precompiles::Precompile};
use k256::ecdsa::SigningKey;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

const BENEFICIARY: Address = address!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
const COUNTER_CONTRACT: Address = address!("6666666666666666666666666666666666666666");
const REVERT_CONTRACT: Address = address!("7777777777777777777777777777777777777777");
const RECIPIENT_BASE: u8 = 0xa0;

/// Hot counter bytecode:
/// `PUSH1 0x00; SLOAD; PUSH1 0x01; ADD; PUSH1 0x00; SSTORE; STOP`
/// Atomically increments slot 0 on every call (maximum write contention across transactions!).
const fn counter_bytecode() -> Bytes {
    Bytes::from_static(&[0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00])
}

/// Always-reverting bytecode:
/// `PUSH1 0x00; PUSH1 0x00; REVERT`
const fn revert_bytecode() -> Bytes {
    Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xfd])
}

fn key_from_seed(seed: u8) -> (SigningKey, Address) {
    let key = SigningKey::from_bytes(&[seed; 32].into()).expect("valid key");
    let vk = key.verifying_key().to_sec1_point(false);
    let addr = Address::from_slice(&keccak256(&vk.as_bytes()[1..])[12..]);
    (key, addr)
}

fn sign_eip1559(key: &SigningKey, tx: TxEip1559) -> Bytes {
    let (sig, recid) = key.sign_prehash_recoverable(tx.signature_hash().as_slice());
    let b = sig.to_bytes();
    let alloy_sig = Signature::new(
        U256::from_be_slice(&b[..32]),
        U256::from_be_slice(&b[32..64]),
        recid.is_y_odd(),
    );
    let env = TxEnvelope::Eip1559(Signed::new_unchecked(tx, alloy_sig, B256::ZERO));
    let mut out = Vec::new();
    env.encode_2718(&mut out);
    Bytes::from(out)
}

fn decode_tx(raw: &Bytes, sender: Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError> {
    let mut slice = raw.as_ref();
    let env =
        TxEnvelope::decode_2718(&mut slice).map_err(|e| ExecutionError::Invalid(e.to_string()))?;
    let evm_tx = match env {
        TxEnvelope::Legacy(s) => Evm2TxEnvelope::Legacy(s.into_parts().0),
        TxEnvelope::Eip2930(s) => Evm2TxEnvelope::Eip2930(s.into_parts().0),
        TxEnvelope::Eip1559(s) => Evm2TxEnvelope::Eip1559(s.into_parts().0),
        TxEnvelope::Eip4844(s) => Evm2TxEnvelope::Eip4844(s.into_parts().0),
        TxEnvelope::Eip7702(s) => Evm2TxEnvelope::Eip7702(s.into_parts().0.into()),
    };
    Ok(Recovered::new_unchecked(
        CwTxEnvelope::Ethereum(evm_tx),
        sender,
    ))
}

fn build_mixed_workload() -> (BTreeMap<Address, GenesisAccount>, Vec<(Bytes, Address)>) {
    let mut alloc = BTreeMap::new();
    alloc.insert(
        EIP2935_HISTORY_ADDRESS,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: EIP2935_HISTORY_BYTECODE,
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        COUNTER_CONTRACT,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: counter_bytecode(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        REVERT_CONTRACT,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: revert_bytecode(),
            storage: BTreeMap::new(),
        },
    );

    let mut txs = Vec::with_capacity(50);
    // 10 distinct senders, each submitting 5 txs (2 counter increments, 2 EOA transfers, 1 revert)
    // -> 50 total transactions with heavy intra-block contention on COUNTER_CONTRACT slot 0!
    for s in 1u8..=10 {
        let (key, sender) = key_from_seed(s);
        alloc.insert(
            sender,
            GenesisAccount {
                balance: U256::from(100_000_000_000_000_000_000u128),
                nonce: 0,
                code: Bytes::new(),
                storage: BTreeMap::new(),
            },
        );
        for n in 0u64..5 {
            let (to, value, gas_limit) = match n {
                0 | 2 => (TxKind::Call(COUNTER_CONTRACT), U256::ZERO, 100_000),
                1 | 3 => (
                    TxKind::Call(Address::repeat_byte(RECIPIENT_BASE + s)),
                    U256::from(1_000u64 * (n + 1)),
                    21_000,
                ),
                _ => (TxKind::Call(REVERT_CONTRACT), U256::ZERO, 60_000),
            };
            let raw = sign_eip1559(
                &key,
                TxEip1559 {
                    chain_id: DEFAULT_CHAIN_ID,
                    nonce: n,
                    max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 2_000_000_000u128,
                    max_priority_fee_per_gas: 2_000_000_000u128,
                    gas_limit,
                    to,
                    value,
                    access_list: AccessList::default(),
                    input: Bytes::new(),
                },
            );
            txs.push((raw, sender));
        }
    }
    (alloc, txs)
}

#[test]
fn parallel_and_sequential_execution_match_on_contended_contracts() {
    let (alloc, txs) = build_mixed_workload();
    let preloaded = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap());

    // Establish the ordered result including reverted calls.
    let proposer_out = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &preloaded,
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        false,
        decode_tx,
    )
    .expect("sequential execution succeeds");

    assert_eq!(proposer_out.receipts.len(), 50);
    // 20 counter calls + 20 EOA transfers succeed; 10 revert calls fail with status=false.
    let ok_count = proposer_out.receipts.iter().filter(|r| r.status).count();
    let rev_count = proposer_out.receipts.iter().filter(|r| !r.status).count();
    assert_eq!(ok_count, 40);
    assert_eq!(rev_count, 10);

    // Counter slot 0 must equal 20!
    let counter_val = proposer_out
        .diff
        .storage
        .iter()
        .find(|s| s.address == COUNTER_CONTRACT && s.slot == U256::ZERO)
        .expect("counter slot 0 written")
        .value;
    assert_eq!(counter_val, U256::from(20u64));

    // Replay the same signed calls without any storage hints.
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon pool");
    let follower_out = execute_parallel(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &rayon,
        Arc::new(preloaded.clone()),
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        decode_tx,
    )
    .expect("parallel execution must verify");

    assert_eq!(follower_out.gas_used, proposer_out.gas_used);
    assert_eq!(follower_out.receipts, proposer_out.receipts);
    assert_eq!(follower_out.diff, proposer_out.diff);
    assert_eq!(follower_out.committed_nonces, proposer_out.committed_nonces);
}

#[test]
fn four_validator_rayon_consensus_agrees_on_receipts_and_roots() {
    let (alloc, txs) = build_mixed_workload();
    let admission = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let raw_txs: Vec<Bytes> = txs.into_iter().map(|(r, _)| r).collect();

    let cfg = deterministic::Config::default().with_seed(2026);
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let presets: Vec<Ed25519Preset> = (1u64..=4)
            .map(|s| Ed25519Preset::new(ed25519::PrivateKey::from_seed(s)))
            .collect();
        let participants_vec: Vec<ed25519::PublicKey> =
            presets.iter().map(SchemeBuilder::name).collect();
        let participants = Set::try_from(participants_vec.clone()).unwrap();
        let n = u32::try_from(participants_vec.len()).unwrap();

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
            success_rate: Probability::try_from(1.0).unwrap(),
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

        const LABELS: [&str; 4] = ["par_0", "par_1", "par_2", "par_3"];
        let quota = Quota::per_second(NZU32!(10_000));
        let strategy = context.strategy(NZUsize!(4));
        let mut rxs = Vec::new();
        let mut _handles = Vec::new();

        for (idx, preset) in presets.into_iter().enumerate() {
            let pk = preset.name();
            let ctrl = oracle.control(pk.clone());
            let evm_cfg = EvmConfig {
                partition_prefix: format!("par-{idx}"),
                beneficiary: BENEFICIARY,
                genesis_alloc: alloc.clone(),
                ..Default::default()
            };

            let (sink, rx) = ChannelSink::new();
            let val_net = ValidatorNetwork {
                votes: ctrl.register(channels::VOTES, quota).await.unwrap(),
                certificates: ctrl.register(channels::CERTIFICATES, quota).await.unwrap(),
                resolver: ctrl.register(channels::RESOLVER, quota).await.unwrap(),
                backfill: ctrl.register(channels::BACKFILL, quota).await.unwrap(),
                broadcast: ctrl.register(channels::BROADCAST, quota).await.unwrap(),
                qmdb_sync: ctrl.register(channels::QMDB_SYNC, quota).await.unwrap(),
                probe: ctrl.register(channels::PROBE, quota).await.unwrap(),
                peer_provider: oracle.manager(),
                blocker: oracle.control(pk),
                on_peers: None,
            };

            let (node, handle) = EvmNode::builder(
                evm_cfg,
                preset,
                StaticCommitteePolicy::new(participants.clone()),
                strategy.clone(),
            )
            .with_sink(sink)
            .start(
                context.child(LABELS[idx]),
                CacheRef::new(NZU16!(4096), NZUsize!(128)),
                val_net,
                OrchestratorConfig::default(),
            )
            .await
            .unwrap();

            for raw in &raw_txs {
                node.mempool()
                    .submit_raw_tx_with_db(raw.clone(), &admission, 0)
                    .unwrap();
            }
            rxs.push(rx);
            _handles.push(handle);
        }

        let mut per_val = vec![Vec::new(); 4];
        for _ in 0..400 {
            context.sleep(Duration::from_millis(50)).await;
            for (idx, rx) in rxs.iter_mut().enumerate() {
                while let Ok(OutboxEvent::Block(b)) = rx.try_recv() {
                    per_val[idx].push(b);
                }
            }
            if per_val
                .iter()
                .all(|bs| bs.last().is_some_and(|b| b.number() >= 3))
            {
                break;
            }
        }

        let total_receipts: usize = per_val[0].iter().map(|b| b.receipts.len()).sum();
        assert_eq!(total_receipts, 50);
        for block in per_val.iter().flatten() {
            assert!(block.header.block_access_list_hash.is_none());
        }
        for idx in 1..4 {
            for h in 0..3 {
                assert_eq!(per_val[idx][h].hash, per_val[0][h].hash);
                assert_eq!(per_val[idx][h].receipts, per_val[0][h].receipts);
                assert_eq!(per_val[idx][h].qmdb_roots, per_val[0][h].qmdb_roots);
            }
        }
    });
}

#[derive(Clone)]
struct Payout;

impl StakingPolicy<ed25519::PublicKey> for Payout {
    fn precompiles(&self) -> Vec<Precompile<CwEvmTypes>> {
        Vec::new()
    }

    fn system_accounts(&self) -> Vec<Address> {
        Vec::new()
    }

    type Peer = ();

    async fn validators<R: StateSnapshot>(
        &self,
        _: u64,
        _: &R,
    ) -> Result<commonware_utils::ordered::Map<ed25519::PublicKey, ()>, PolicyError> {
        unreachable!("block execution does not change the committee")
    }

    fn on_block_end_system_tx(&self, _: u64, _: u64) -> Option<SystemTx> {
        Some(SystemTx::new(COUNTER_CONTRACT, Bytes::new()))
    }
}

#[test]
fn beneficiary_modified_in_block_matches_proposer_and_parallel_follower() {
    let key = ed25519::PrivateKey::from_seed(1).public_key();
    check_beneficiary(
        &StaticCommitteePolicy::new(Set::try_from(vec![key]).unwrap()),
        0,
    );
}

#[test]
fn beneficiary_receives_system_payout_before_tips() {
    check_beneficiary(&Payout, 700);
}

fn check_beneficiary(staking: &impl StakingPolicy<ed25519::PublicKey>, payout: u64) {
    // The user transfer, optional system payment and tips all credit the same account.
    let (sender_key, sender) = key_from_seed(0x42);
    let transfer_value = U256::from(1_234_567_890u64);
    let mut alloc = BTreeMap::new();
    alloc.insert(
        EIP2935_HISTORY_ADDRESS,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: EIP2935_HISTORY_BYTECODE,
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        sender,
        GenesisAccount {
            balance: U256::from(10_000_000_000_000_000_000u128),
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        BENEFICIARY,
        GenesisAccount {
            balance: U256::from(500u64),
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    if payout > 0 {
        // COINBASE SELFDESTRUCT transfers the entire contract balance.
        alloc.insert(
            COUNTER_CONTRACT,
            GenesisAccount {
                balance: U256::from(payout),
                nonce: 1,
                code: Bytes::from_static(&[0x41, 0xff]),
                ..Default::default()
            },
        );
    }
    let preloaded = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let tx = sign_eip1559(
        &sender_key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 0,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 2_000_000_000u128,
            max_priority_fee_per_gas: 2_000_000_000u128,
            gas_limit: 21_000,
            to: TxKind::Call(BENEFICIARY),
            value: transfer_value,
            access_list: AccessList::default(),
            input: Bytes::new(),
        },
    );
    let txs = vec![(tx, sender)];

    // Replay the proposed block against the same parent and compare the complete diff.
    let proposer_out = execute_sequential(
        DEFAULT_CHAIN_ID,
        staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &preloaded,
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        false,
        decode_tx,
    )
    .expect("proposer executes cleanly");

    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon pool");
    let follower_out = execute_parallel(
        DEFAULT_CHAIN_ID,
        staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &rayon,
        Arc::new(preloaded),
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        decode_tx,
    )
    .expect("follower must match proposer when beneficiary is modified in-block");

    // Check the final balance independently of both execution paths.
    assert_eq!(follower_out.diff, proposer_out.diff);
    let expected_tip = U256::from(21_000u64) * U256::from(2_000_000_000u64);
    let expected_bal = U256::from(500u64 + payout) + transfer_value + expected_tip;
    let final_bal = follower_out
        .diff
        .accounts
        .iter()
        .find(|a| a.address == BENEFICIARY)
        .expect("beneficiary updated")
        .balance;
    assert_eq!(final_bal, expected_bal);
}

#[test]
fn parallel_snapshot_updates_keep_positions_until_removals() {
    let pool = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
    let old = COUNTER_CONTRACT;
    let recreated = REVERT_CONTRACT;
    let key = |i: u64| (old, U256::from(i));
    let value = |i: u64| {
        if i.is_multiple_of(3) {
            U256::ZERO
        } else {
            U256::from(i + 1)
        }
    };

    // Interleave updates of existing keys with insertions and removals.
    // The map holds the original keys in reverse order.
    let mut changes: BTreeMap<_, _> = (0..4096).map(|i| (key(i), value(i))).collect();
    changes.insert((recreated, U256::ONE), U256::from(7));
    let diff = StateDiff::from_maps(
        BTreeMap::from([
            (BENEFICIARY, None),
            (
                recreated,
                Some(AccountRecord {
                    nonce: 1,
                    ..Default::default()
                }),
            ),
        ]),
        changes,
        BTreeMap::new(),
        [recreated].into_iter().collect(),
    );
    for complete in [true, false] {
        let mut db = PreloadedDb {
            complete,
            ..Default::default()
        };
        for i in (0usize..4096).step_by(2).rev() {
            db.storage.insert(key(i as u64), U256::MAX);
        }
        for a in [BENEFICIARY, recreated] {
            db.insert_storage(a, U256::ZERO, U256::MAX);
        }

        // Only the recreated account gets a new slot after the wipe.
        db.apply_diff_with_strategy(&diff, &pool);
        assert_eq!(db.accounts[&BENEFICIARY], None);
        assert_eq!(db.accounts[&recreated].unwrap().nonce, 1);
        assert_eq!(db.storage[&(recreated, U256::ONE)], U256::from(7));
        for a in [BENEFICIARY, recreated] {
            assert!(!db.storage.contains_key(&(a, U256::ZERO)));
            assert_eq!(db.cleared_storage.contains(&a), !complete);
        }

        // Only partial views must retain an explicitly loaded zero.
        for i in 0..4096 {
            let v = value(i);
            assert_eq!(
                db.storage.get(&key(i)).copied(),
                (!complete || !v.is_zero()).then_some(v)
            );
        }
    }
}

/// Post-block execution must preserve parent misses and known zeroes.
#[test]
fn incomplete_db_preserves_parent_misses_and_known_zero_slots() {
    use evm2::evm::DatabaseRef;

    let contract = address!("000000000000000000000000000000000000c0de");
    let wiped = address!("000000000000000000000000000000000000beef");
    let missing_addr = address!("000000000000000000000000000000000000dead");

    let mut parent = PreloadedDb::default();
    assert!(!parent.complete);
    parent.insert_storage(contract, U256::from(1u64), U256::from(77u64));
    parent.insert_storage(wiped, U256::from(2u64), U256::from(99u64));

    // Simulate a parallel-phase miss recorded on `parent`.
    let _ = parent.get_account(&missing_addr).unwrap();
    assert!(parent.misses.lock().accounts.contains(&missing_addr));

    // Clone isolated for post-block execution and apply a diff that zeroes `(contract, 1)` and
    // wipes all storage of `wiped`.
    let mut post_tx_db = parent.clone_isolated();
    let diff = StateDiff {
        accounts: Vec::new(),
        storage: vec![StorageDiff {
            address: contract,
            slot: U256::from(1u64),
            value: U256::ZERO,
        }],
        code: Vec::new(),
        cleared_storage: vec![wiped],
    };
    post_tx_db.apply_diff(&diff);

    // 1. Clearing `post_tx_db` misses must NOT discard `parent` misses!
    assert!(post_tx_db.take_misses().is_empty());
    let parent_misses = parent.take_misses();
    assert!(
        parent_misses.accounts.contains(&missing_addr),
        "parent miss tracker must remain isolated from post_tx_db"
    );

    // 2. Reading the zeroed slot or any slot on the wiped account must return ZERO with ZERO misses!
    assert_eq!(
        post_tx_db
            .get_storage(&contract, &U256::from(1u64))
            .unwrap(),
        U256::ZERO
    );
    assert_eq!(
        post_tx_db.get_storage(&wiped, &U256::from(2u64)).unwrap(),
        U256::ZERO
    );
    assert_eq!(
        post_tx_db.get_storage(&wiped, &U256::from(999u64)).unwrap(),
        U256::ZERO
    );
    assert!(
        post_tx_db.take_misses().is_empty(),
        "known-zero and cleared slots must not record false misses on incomplete DB"
    );
}

/// Replay cannot accept an unstaged read as a known empty account.
#[test]
fn replay_rejects_an_unstaged_account() {
    let (sender_key, sender) = key_from_seed(0x55);
    let recipient = address!("0000000000000000000000000000000000009999");

    let mut alloc = BTreeMap::new();
    alloc.insert(
        EIP2935_HISTORY_ADDRESS,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: EIP2935_HISTORY_BYTECODE,
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        sender,
        GenesisAccount {
            balance: U256::from(10_000_000_000_000_000_000u128),
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    let full_db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let tx = sign_eip1559(
        &sender_key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 0,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000u128,
            max_priority_fee_per_gas: 1_000_000_000u128,
            gas_limit: 21_000,
            to: TxKind::Call(recipient),
            value: U256::from(1_000u64),
            access_list: AccessList::default(),
            input: Bytes::new(),
        },
    );
    let txs = vec![(tx, sender)];

    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap());

    let proposer_out = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &full_db,
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        false,
        decode_tx,
    )
    .expect("proposer succeeds");
    assert!(proposer_out.receipts[0].status);

    // Declare the zero slots read by the history contract and signer check.
    // The only missing read is the recipient's account.
    let mut parent = full_db.clone_isolated();
    parent.complete = false;
    parent.insert_account(BENEFICIARY, None);
    parent.insert_account(commonware_evm_rules::ACCOUNT_MANAGER_ADDRESS, None);
    parent.insert_storage(EIP2935_HISTORY_ADDRESS, U256::ZERO, U256::ZERO);
    parent.insert_storage(
        commonware_evm_rules::ACCOUNT_MANAGER_ADDRESS,
        commonware_evm_rules::aa::slot_account_meta(sender),
        U256::ZERO,
    );

    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon pool");
    let replay = |db| {
        execute_parallel(
            DEFAULT_CHAIN_ID,
            &staking,
            FeePolicy::Eip1559CoinbaseEndOfBlock,
            &rayon,
            Arc::new(db),
            1,
            B256::repeat_byte(0x01),
            1_700_000_001,
            DEFAULT_BLOCK_GAS_LIMIT,
            DEFAULT_BASE_FEE,
            BENEFICIARY,
            Default::default(),
            &txs,
            decode_tx,
        )
    };
    assert!(
        matches!(replay(parent.clone_isolated()), Err(ExecutionError::Invalid(msg)) if msg.contains("unstaged state"))
    );

    // Explicit absence makes the exact same payment valid.
    parent.insert_account(recipient, None);
    let replayed = replay(parent).unwrap();
    assert_eq!(replayed.diff, proposer_out.diff);
    assert_eq!(replayed.receipts, proposer_out.receipts);
}

/// Registration gas depends on the parent's registration bit. Signature
/// verification also needs the bytes of the registered public key.
#[test]
fn replay_requires_the_registered_key_blob() {
    use alloy_sol_types::SolCall as _;
    use commonware_cryptography::Signer as _;
    use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FnDsaKey};
    use commonware_evm_rules::{
        ACCOUNT_MANAGER_ADDRESS, IAccountManager, KeyType, aa::key_blob_id, encode_key_blob,
        pop_digest,
    };

    let (sender_key, sender) = key_from_seed(0x66);
    let pq_signer = FnDsaKey::<FnDsa512>::from_seed(99);
    let pq_pubkey = Bytes::copy_from_slice(pq_signer.public_key().as_ref());
    let blob = encode_key_blob(KeyType::FnDsa512Draft, &pq_pubkey).expect("blob");
    let blob_hash = key_blob_id(&blob);
    let pop = pop_digest(
        DEFAULT_CHAIN_ID,
        sender,
        blob_hash,
        commonware_evm_rules::TxAuthRole::FullAccess as u8,
        1,
    );
    let pop_sig = Bytes::copy_from_slice(
        pq_signer
            .sign(commonware_evm_rules::AA_CRYPTO_NAMESPACE, pop.as_slice())
            .as_ref(),
    );

    let add_calldata = Bytes::from(
        IAccountManager::addFullAccessKeyCall {
            keyType: KeyType::FnDsa512Draft as u8,
            pubkey: pq_pubkey,
            weight: 1,
            validAfter: alloy_primitives::Uint::ZERO,
            validUntil: alloy_primitives::Uint::ZERO,
            popSig: pop_sig,
        }
        .abi_encode(),
    );

    let mut alloc = BTreeMap::new();
    alloc.insert(
        EIP2935_HISTORY_ADDRESS,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: EIP2935_HISTORY_BYTECODE,
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        ACCOUNT_MANAGER_ADDRESS,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        sender,
        GenesisAccount {
            balance: U256::from(10_000_000_000_000_000_000u128),
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );

    let raw_add_tx = sign_eip1559(
        &sender_key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 0,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000u128,
            max_priority_fee_per_gas: 1_000_000_000u128,
            gas_limit: 500_000,
            to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: add_calldata,
        },
    );
    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap());

    // Block 1: register the PQ key. Even if `CodeQmdb` already has `blob` (simulating historical
    // Exoware replay where `CODE` is unversioned while `STORAGE` is at N - 1), first registration
    // STILL sees `slot_key_blob_registered == 0` and charges identical gas!
    let mut b1_db_clean = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let mut b1_db_with_future_code = b1_db_clean.clone_isolated();
    b1_db_with_future_code.insert_code(blob_hash, blob.clone());
    let b1_clean = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &b1_db_clean,
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &[(raw_add_tx.clone(), sender)],
        false,
        decode_tx,
    )
    .expect("block 1 clean succeeds");
    let b1_replay = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &b1_db_with_future_code,
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &[(raw_add_tx, sender)],
        false,
        decode_tx,
    )
    .expect("block 1 replay with pre-populated global CODE succeeds identically");
    assert_eq!(
        b1_clean.gas_used, b1_replay.gas_used,
        "historical replay with global CODE table must charge identical registration gas"
    );
    assert_eq!(b1_clean.diff, b1_replay.diff);

    // Advance state to block 2 and call `IAccountManager.isValidSignature` (reads `CodeQmdb`!).
    b1_db_clean.apply_diff(&b1_clean.diff);
    let msg_hash = B256::repeat_byte(0xab);
    let eip_digest = commonware_evm_rules::eip1271_digest(DEFAULT_CHAIN_ID, sender, msg_hash);
    let raw_sig = pq_signer.sign(
        commonware_evm_rules::AA_CRYPTO_NAMESPACE,
        eip_digest.as_slice(),
    );
    let mut eip1271_sig = Vec::with_capacity(2 + raw_sig.as_ref().len());
    eip1271_sig.extend_from_slice(&1u16.to_be_bytes());
    eip1271_sig.extend_from_slice(raw_sig.as_ref());
    let verify_calldata = Bytes::from(
        IAccountManager::isValidSignatureCall {
            account: sender,
            hash: msg_hash,
            signature: Bytes::from(eip1271_sig),
        }
        .abi_encode(),
    );
    let raw_verify_tx = sign_eip1559(
        &sender_key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 1,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000u128,
            max_priority_fee_per_gas: 1_000_000_000u128,
            gas_limit: 500_000,
            to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: verify_calldata,
        },
    );
    let txs = vec![(raw_verify_tx, sender)];

    let proposer_out = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &b1_db_clean,
        2,
        B256::repeat_byte(0x02),
        1_700_000_002,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        false,
        decode_tx,
    )
    .expect("block 2 proposer succeeds");

    // Stage the next history slot and remove just the key blob.
    // Its registration bit and owner metadata remain in place.
    let mut missing_code_db = b1_db_clean.clone_isolated();
    missing_code_db.complete = false;
    missing_code_db.insert_storage(EIP2935_HISTORY_ADDRESS, U256::ONE, U256::ZERO);
    assert!(missing_code_db.codes.remove(&blob_hash).is_some());

    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon pool");
    let err = execute_parallel(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &rayon,
        Arc::new(missing_code_db.clone_isolated()),
        2,
        B256::repeat_byte(0x02),
        1_700_000_002,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        decode_tx,
    )
    .unwrap_err();
    assert!(
        matches!(err, ExecutionError::Invalid(_)),
        "follower missing CodeQmdb key blob must be rejected, got: {err:?}"
    );

    // Loading the one missing blob restores the ordered result.
    let mut preloaded_code_db = missing_code_db;
    preloaded_code_db.insert_code(blob_hash, blob);
    let follower_out = execute_parallel(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &rayon,
        Arc::new(preloaded_code_db),
        2,
        B256::repeat_byte(0x02),
        1_700_000_002,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        decode_tx,
    )
    .expect("follower with preloaded key blob matches proposer bit-for-bit");
    assert_eq!(follower_out.diff, proposer_out.diff);
    assert_eq!(follower_out.gas_used, proposer_out.gas_used);
}
