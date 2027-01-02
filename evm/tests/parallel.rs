//! Compare independent execution and ordered replay against the same parent.
//! The workload mixes transfers, contended storage writes and reverts.

// Checking Send for the validator traverses three QMDBs and the simulated network.
#![recursion_limit = "256"]

use alloy_consensus::{TxEip1559, transaction::Recovered};
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, logs_bloom};
use alloy_sol_types::SolCall as _;
use commonware_cryptography::{Signer as _, ed25519};
use commonware_evm::{
    ChannelSink, Ed25519Preset, EvmConfig, EvmNode, Fork, Forks, GenesisAccount,
    OrchestratorConfig, OutboxEvent, SchemeBuilder, ValidatorNetwork, channels,
    max_p2p_message_size,
    parallel::{execute_parallel, execute_sequential},
    rules::{
        ACCOUNT_MANAGER_ADDRESS, CwEvmTypes, CwTxEnvelope, DEFAULT_BASE_FEE,
        DEFAULT_BLOCK_GAS_LIMIT, DEFAULT_CHAIN_ID, EIP2935_HISTORY_ADDRESS,
        EIP2935_HISTORY_BYTECODE, FeePolicy, IAccountManager, PolicyError, StakingPolicy,
        StateSnapshot, StaticCommitteePolicy, TxAaNative, aa,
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
use evm2::{evm::SystemTx, precompiles::Precompile};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

#[path = "support/wallet.rs"]
mod wallet;

const BENEFICIARY: Address = address!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
const COUNTER_CONTRACT: Address = address!("6666666666666666666666666666666666666666");
const REVERT_CONTRACT: Address = address!("7777777777777777777777777777777777777777");
const RECIPIENT_BASE: u8 = 0xa0;

/// Increment storage slot zero on every call.
const fn counter_bytecode() -> Bytes {
    Bytes::from_static(&[0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00])
}

/// Read the balance at 0x48 and revert with empty data.
const fn revert_bytecode() -> Bytes {
    Bytes::from_static(&[0x60, 0x48, 0x31, 0x50, 0x5f, 0x5f, 0xfd])
}

fn decode_tx(raw: &Bytes, sender: Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError> {
    let tx = TxAaNative::decode_2718(raw).map_err(ExecutionError::Invalid)?;
    Ok(Recovered::new_unchecked(CwTxEnvelope::from(tx), sender))
}

fn build_mixed_workload() -> (BTreeMap<Address, GenesisAccount>, Vec<(Bytes, Address)>) {
    let mut alloc = BTreeMap::new();
    alloc.insert(
        ACCOUNT_MANAGER_ADDRESS,
        GenesisAccount {
            nonce: 1,
            ..Default::default()
        },
    );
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
    // Each of ten wallets increments the shared counter twice, pays twice, and reverts once.
    for s in 1u8..=10 {
        let key = wallet::wallet(s);
        let sender = key.address();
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
                0 => (TxKind::Call(COUNTER_CONTRACT), U256::ZERO, 1_500_000),
                2 => (TxKind::Call(COUNTER_CONTRACT), U256::ZERO, 200_000),
                1 | 3 => (
                    TxKind::Call(Address::repeat_byte(RECIPIENT_BASE + s)),
                    U256::from(1_000u64 * (n + 1)),
                    150_000,
                ),
                _ => (TxKind::Call(REVERT_CONTRACT), U256::ZERO, 150_000),
            };
            let raw = wallet::payment(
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
            txs.push((raw.encode_2718(), sender));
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
    // The 20 counter calls and 20 transfers succeed. The remaining ten calls revert.
    let ok_count = proposer_out.receipts.iter().filter(|r| r.status).count();
    let rev_count = proposer_out.receipts.iter().filter(|r| !r.status).count();
    assert_eq!(ok_count, 40);
    assert_eq!(rev_count, 10);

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
    .expect("parallel execution must verify");

    // Ten reverts read the same account. Twenty calls share one storage word.
    assert_eq!(
        proposer_out.supplemental,
        AccessList(vec![
            AccessListItem {
                address: Address::with_last_byte(0x48),
                storage_keys: vec![]
            },
            AccessListItem {
                address: COUNTER_CONTRACT,
                storage_keys: vec![B256::ZERO]
            },
        ])
    );
    assert_eq!(follower_out.supplemental, proposer_out.supplemental);
    assert_eq!(follower_out.gas_used, proposer_out.gas_used);
    assert_eq!(follower_out.receipts, proposer_out.receipts);
    assert_eq!(follower_out.diff, proposer_out.diff);
    assert_eq!(follower_out.committed_nonces, proposer_out.committed_nonces);
}

#[test]
fn only_included_calls_can_cover_an_earlier_read() {
    // The mixed workload reads a balance in a reverted call and repeatedly
    // touches the counter. A different wallet queries the final sender.
    let (mut alloc, mut txs) = build_mixed_workload();
    let caller = wallet::wallet(11);
    let last = wallet::wallet(12);
    let recipient = Address::with_last_byte(0x48);
    let counter = AccessListItem {
        address: COUNTER_CONTRACT,
        storage_keys: vec![B256::ZERO],
    };
    let config = IAccountManager::accountConfigCall {
        account: last.address(),
    };
    for (key, to, input, access_list) in [
        (
            &caller,
            ACCOUNT_MANAGER_ADDRESS,
            Bytes::from(config.abi_encode()),
            AccessList::default(),
        ),
        (
            &last,
            recipient,
            Bytes::new(),
            AccessList(vec![counter.clone()]),
        ),
    ] {
        let sender = key.address();
        alloc.insert(
            sender,
            GenesisAccount {
                balance: U256::from(10u128.pow(19)),
                ..Default::default()
            },
        );
        let tx = wallet::payment(
            key,
            TxEip1559 {
                chain_id: DEFAULT_CHAIN_ID,
                max_fee_per_gas: u128::from(DEFAULT_BASE_FEE),
                gas_limit: 1_500_000,
                to: TxKind::Call(to),
                input,
                access_list,
                ..Default::default()
            },
        );
        txs.push((tx.encode_2718(), sender));
    }

    // The last call needs its full signed reservation before it can start.
    let pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![pk]).unwrap());
    let run = |limit| {
        execute_sequential(
            DEFAULT_CHAIN_ID,
            &staking,
            FeePolicy::BurnAll,
            &PreloadedDb::from_genesis_alloc(&alloc, Default::default()),
            1,
            B256::repeat_byte(1),
            1_700_000_001,
            limit,
            DEFAULT_BASE_FEE,
            BENEFICIARY,
            Default::default(),
            &txs,
            true,
            decode_tx,
        )
        .unwrap()
    };
    let all = run(DEFAULT_BLOCK_GAS_LIMIT);
    assert_eq!(all.receipts.len(), txs.len());
    assert!(all.receipts.last().unwrap().status);
    assert!(all.supplemental.is_empty());

    // One less unit excludes its destination, authorization and signed hint.
    let prefix = &all.receipts[..txs.len() - 1];
    let before = prefix.last().unwrap();
    assert!(before.status);
    let short = run(before.cumulative_gas_used + 1_500_000 - 1);
    assert_eq!(short.receipts, prefix);
    assert_eq!(
        short.supplemental,
        AccessList(vec![
            AccessListItem {
                address: recipient,
                storage_keys: vec![]
            },
            AccessListItem {
                address: ACCOUNT_MANAGER_ADDRESS,
                storage_keys: vec![B256::from(aa::slot_account_meta(last.address()))],
            },
            counter,
        ])
    );
}

#[test]
fn four_validator_rayon_consensus_agrees_on_receipts_and_roots() {
    // Reading the parent hash forces ordered execution. Emit the new counter
    // as a topic so swapping two successful receipts is observable.
    let (mut alloc, txs) = build_mixed_workload();
    alloc.get_mut(&COUNTER_CONTRACT).unwrap().code = Bytes::from_static(&[
        // PUSH1 1 NUMBER SUB BLOCKHASH POP
        0x60, 0x01, 0x43, 0x03, 0x40, 0x50,
        // PUSH0 SLOAD PUSH1 1 ADD DUP1 PUSH0 SSTORE PUSH0 PUSH0 LOG1 STOP
        0x5f, 0x54, 0x60, 0x01, 0x01, 0x80, 0x5f, 0x55, 0x5f, 0x5f, 0xa1, 0x00,
    ]);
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
        // The openings alone reserve 15 million gas. Their unused gas
        // lets later payments execute in the same block.
        let forks = Forks::new(Fork {
            block_gas_limit: 10_000_000,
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
                forks: forks.clone(),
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

            while node.state().readers().is_none() {
                context.sleep(Duration::from_millis(1)).await;
            }
            for raw in &raw_txs {
                node.submit_raw_tx(raw.clone()).await.unwrap();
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
            if per_val.iter().all(|blocks| {
                blocks.len() >= 3 && blocks.iter().map(|b| b.receipts.len()).sum::<usize>() == 50
            }) {
                break;
            }
        }

        let last_payment_block = per_val[0]
            .iter()
            .rposition(|b| !b.receipts.is_empty())
            .expect("mixed workload finalized");
        let through = 3.max(last_payment_block + 1);
        assert!(per_val[0].iter().any(|block| {
            let reserved: u64 = block
                .transactions
                .iter()
                .map(|raw| TxAaNative::decode_2718(raw).unwrap().gas_limit)
                .sum();
            reserved > block.header.gas_limit && block.header.gas_used <= block.header.gas_limit
        }));

        // Gas starts over at each block. The counter spans the entire chain.
        let mut counter = 0u64;
        for block in &per_val[0][..through] {
            let mut gas = 0;
            assert_eq!(block.transactions.len(), block.receipts.len());
            for (raw, receipt) in block.transactions.iter().zip(&block.receipts) {
                let tx = TxAaNative::decode_2718(raw).unwrap();
                assert!(receipt.cumulative_gas_used > gas);
                gas = receipt.cumulative_gas_used;
                assert_eq!(receipt.status, tx.to != TxKind::Call(REVERT_CONTRACT));
                assert_eq!(receipt.logs_bloom, logs_bloom(&receipt.logs));
                if tx.to == TxKind::Call(COUNTER_CONTRACT) {
                    counter += 1;
                    let [log] = receipt.logs.as_slice() else {
                        panic!("expected one counter log");
                    };
                    assert_eq!(log.address, COUNTER_CONTRACT);
                    assert_eq!(log.data.topics(), &[B256::from(U256::from(counter))]);
                } else {
                    assert!(receipt.logs.is_empty());
                }
            }
            assert_eq!(gas, block.header.gas_used);
        }
        assert_eq!(counter, 20);

        // Every replica must agree on the receipts and committed state.
        for blocks in &per_val {
            assert_eq!(blocks.iter().map(|b| b.receipts.len()).sum::<usize>(), 50);
            for (block, reference) in blocks[..through].iter().zip(&per_val[0][..through]) {
                assert!(block.header.block_access_list_hash.is_none());
                assert_eq!(block.hash, reference.hash);
                assert_eq!(block.receipts, reference.receipts);
                assert_eq!(block.qmdb_roots, reference.qmdb_roots);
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
    // The payment, system payout and block tips share a beneficiary.
    let sender_key = wallet::wallet(0x42);
    let sender = sender_key.address();
    let transfer_value = U256::from(1_234_567_890u64);
    let mut alloc = BTreeMap::new();
    alloc.insert(
        ACCOUNT_MANAGER_ADDRESS,
        GenesisAccount {
            nonce: 1,
            ..Default::default()
        },
    );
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
        // Record the beneficiary balance before sending the system payout.
        alloc.insert(
            COUNTER_CONTRACT,
            GenesisAccount {
                balance: U256::from(payout),
                nonce: 1,
                code: Bytes::from_static(&[0x41, 0x31, 0x5f, 0x55, 0x41, 0xff]),
                ..Default::default()
            },
        );
    }
    let preloaded = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let tx = wallet::payment(
        &sender_key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 0,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 2_000_000_000u128,
            max_priority_fee_per_gas: 2_000_000_000u128,
            gas_limit: 1_500_000,
            to: TxKind::Call(BENEFICIARY),
            value: transfer_value,
            access_list: AccessList::default(),
            input: Bytes::new(),
        },
    );
    let txs = vec![(tx.encode_2718(), sender)];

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
    assert!(proposer_out.receipts[0].status);
    assert_eq!(follower_out.receipts, proposer_out.receipts);
    if payout > 0 {
        let before_payout = follower_out
            .diff
            .storage
            .iter()
            .find(|s| s.address == COUNTER_CONTRACT && s.slot == U256::ZERO)
            .expect("system call recorded the beneficiary balance");
        assert_eq!(before_payout.value, U256::from(500u64) + transfer_value);
    }
    let expected_tip = U256::from(proposer_out.gas_used) * U256::from(2_000_000_000u64);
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
    let sender_key = wallet::wallet(0x55);
    let sender = sender_key.address();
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
    alloc.insert(
        ACCOUNT_MANAGER_ADDRESS,
        GenesisAccount {
            nonce: 1,
            ..Default::default()
        },
    );
    let mut full_db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let open = wallet::payment(
        &sender_key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 0,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000u128,
            max_priority_fee_per_gas: 1_000_000_000u128,
            gas_limit: 1_500_000,
            to: TxKind::Call(BENEFICIARY),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        },
    );

    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap());

    // Open the wallet in an earlier block so only the payment's parent reads are at issue.
    let opening = execute_sequential(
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
        &[(open.encode_2718(), sender)],
        false,
        decode_tx,
    )
    .expect("wallet opens");
    assert!(opening.receipts[0].status);
    full_db.apply_diff(&opening.diff);

    let tx = wallet::payment(
        &sender_key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 1,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000u128,
            max_priority_fee_per_gas: 1_000_000_000u128,
            gas_limit: 150_000,
            to: TxKind::Call(recipient),
            value: U256::from(1_000u64),
            access_list: AccessList::default(),
            input: Bytes::new(),
        },
    );
    let txs = [(tx.encode_2718(), sender)];
    let proposer_out = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &full_db,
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
    .expect("proposer succeeds");
    assert!(proposer_out.receipts[0].status);

    // Supply the next history slot. Only the payment recipient is absent from the snapshot.
    let mut parent = full_db.clone_isolated();
    parent.complete = false;
    parent.insert_storage(EIP2935_HISTORY_ADDRESS, U256::ONE, U256::ZERO);

    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon pool");
    let replay = |db| {
        execute_parallel(
            DEFAULT_CHAIN_ID,
            &staking,
            FeePolicy::Eip1559CoinbaseEndOfBlock,
            &rayon,
            Arc::new(db),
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
    use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FnDsaKey};
    use commonware_evm_rules::{
        AA_CRYPTO_NAMESPACE, AaAuthMode, AaSignerWitness, KeyType, TxAuthRole, aa::key_blob_id,
        encode_key_blob, pop_digest,
    };

    let sender_key = wallet::wallet(0x66);
    let sender = sender_key.address();
    let pq_signer = FnDsaKey::<FnDsa512>::from_seed(99);
    let pq_pubkey = Bytes::copy_from_slice(pq_signer.public_key().as_ref());
    let blob = encode_key_blob(KeyType::FnDsa512Draft, &pq_pubkey).expect("blob");
    let blob_hash = key_blob_id(&blob);
    let pop = pop_digest(
        DEFAULT_CHAIN_ID,
        sender,
        blob_hash,
        TxAuthRole::FullAccess as u8,
        1,
    );
    let pop_sig =
        Bytes::copy_from_slice(pq_signer.sign(AA_CRYPTO_NAMESPACE, pop.as_slice()).as_ref());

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

    let raw_add_tx = wallet::payment(
        &sender_key,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 0,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000u128,
            max_priority_fee_per_gas: 1_000_000_000u128,
            gas_limit: 1_500_000,
            to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: add_calldata,
        },
    )
    .encode_2718();
    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap());

    // Register the second key during opening. In historical replay, the parent
    // registration bit is zero even if the unversioned code store already has the blob.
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

    // The second key can authorize a payment once its registration is committed.
    assert!(b1_clean.receipts[0].status);
    assert_eq!(b1_clean.receipts, b1_replay.receipts);
    assert!(
        b1_clean
            .diff
            .code
            .iter()
            .any(|entry| entry.hash == blob_hash)
    );
    b1_db_clean.apply_diff(&b1_clean.diff);
    let mut tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 1,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit: 500_000,
        to: TxKind::Call(BENEFICIARY),
        value: U256::ONE,
        data: Bytes::new(),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![AaSignerWitness {
            key_slot: 2,
            signature: Bytes::new(),
        }],
    };
    tx.signers[0].signature = Bytes::copy_from_slice(
        pq_signer
            .sign(AA_CRYPTO_NAMESPACE, tx.signing_digest().as_slice())
            .as_ref(),
    );
    let txs = [(tx.encode_2718(), sender)];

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
    assert!(proposer_out.receipts[0].status);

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
    assert_eq!(follower_out.receipts, proposer_out.receipts);
    assert_eq!(follower_out.gas_used, proposer_out.gas_used);
}
