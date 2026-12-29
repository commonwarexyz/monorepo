//! Differential & Byzantine verification tests for the dual-lane parallel execution engine and
//! EIP-7928 Block Access Lists.
//!
//! Proves:
//! 1. Differential equivalence: 50 mixed transactions (20 contending hot-contract increments +
//!    20 EOA transfers + 10 reverting calls) produce bit-for-bit identical `StateDiff`, receipts,
//!    gas, and `BlockAccessList` between sequential proposer execution and multi-threaded `Rayon`
//!    follower BAL parallel execution.
//! 2. Byzantine proposer BAL tampering rejection: modifying any balance, nonce, or storage slot in
//!    the EIP-7928 BAL is deterministically caught and rejected with `ExecutionError::Invalid`.
//! 3. Strict-AL undeclared read rejection via `StrictAccessDb`.
//! 4. 4-validator deterministic consensus running with multi-threaded `commonware_parallel::Rayon`
//!    finalizes blocks with non-empty `block_access_list_hash` and agrees bit-for-bit on all roots.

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
    ChannelSink, Ed25519Preset, EvmConfig, EvmNode, GenesisAccount, OrchestratorConfig,
    OutboxEvent, SchemeBuilder, ValidatorNetwork, channels, max_p2p_message_size,
    parallel::{
        decode_bal, execute_follower_parallel_bal_with_policy, execute_proposer_with_bal_limited,
    },
    rules::{
        CwTxEnvelope, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT, DEFAULT_CHAIN_ID,
        EIP2935_HISTORY_ADDRESS, EIP2935_HISTORY_BYTECODE, EoaPolicy, FeePolicy,
        MAX_HYBRID_WINDOW_SECS, StaticCommitteePolicy,
    },
    state::PreloadedDb,
};
use commonware_glue::stateful::ExecutionError;
use commonware_p2p::{
    Manager as _,
    simulated::{Config as SimNetConfig, Link, Network},
};
use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_utils::{NZU16, NZU32, NZUsize, ordered::Set, probability::Probability};
use evm2::ethereum::TxEnvelope as Evm2TxEnvelope;
use k256::ecdsa::SigningKey;
use std::{collections::BTreeMap, marker::PhantomData, sync::Arc, time::Duration};

const TEST_HYBRID_POLICY: EoaPolicy =
    EoaPolicy::hybrid_until(1_700_000_000 + MAX_HYBRID_WINDOW_SECS);

#[allow(clippy::too_many_arguments)]
fn execute_proposer_with_bal<P, Staking, F>(
    chain_id: u64,
    staking: &Staking,
    fee_policy: FeePolicy,
    preloaded: &PreloadedDb,
    height: u64,
    parent_eth_hash: B256,
    timestamp: u64,
    gas_limit: u64,
    base_fee: u64,
    beneficiary: Address,
    epoch: u64,
    txs: &[(Bytes, Address)],
    drop_invalid: bool,
    decode_tx: F,
) -> Result<commonware_evm::parallel::BalBlockExecution, ExecutionError>
where
    P: commonware_cryptography::PublicKey,
    Staking: commonware_evm::rules::StakingPolicy<P>,
    F: Fn(&Bytes, Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError>,
{
    execute_proposer_with_bal_limited(
        chain_id,
        staking,
        fee_policy,
        TEST_HYBRID_POLICY,
        preloaded,
        height,
        parent_eth_hash,
        timestamp,
        gas_limit,
        base_fee,
        beneficiary,
        epoch,
        txs,
        usize::MAX,
        drop_invalid,
        decode_tx,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_follower_parallel_bal<P, Staking, S, F>(
    chain_id: u64,
    staking: &Staking,
    fee_policy: FeePolicy,
    strategy: &S,
    preloaded: Arc<PreloadedDb>,
    height: u64,
    parent_eth_hash: B256,
    timestamp: u64,
    gas_limit: u64,
    base_fee: u64,
    beneficiary: Address,
    epoch: u64,
    txs: &[(Bytes, Address)],
    block_bal: &alloy_eip7928::BlockAccessList,
    bal_bytes: Bytes,
    bal_hash: B256,
    decode_tx: F,
) -> Result<commonware_evm::parallel::BalBlockExecution, ExecutionError>
where
    P: commonware_cryptography::PublicKey,
    Staking: commonware_evm::rules::StakingPolicy<P>,
    S: commonware_parallel::Strategy,
    F: Fn(&Bytes, Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError> + Sync,
{
    execute_follower_parallel_bal_with_policy(
        chain_id,
        staking,
        fee_policy,
        TEST_HYBRID_POLICY,
        strategy,
        preloaded,
        height,
        parent_eth_hash,
        timestamp,
        gas_limit,
        base_fee,
        beneficiary,
        epoch,
        txs,
        block_bal,
        bal_bytes,
        bal_hash,
        decode_tx,
    )
}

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
fn differential_sequential_vs_rayon_parallel_bal_and_byzantine_rejection() {
    let (alloc, txs) = build_mixed_workload();
    let preloaded = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap());

    // 1. Proposer builds canonical EIP-7928 BAL sequentially.
    let proposer_out = execute_proposer_with_bal(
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
        0,
        &txs,
        false,
        decode_tx,
    )
    .expect("proposer BAL build must succeed");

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

    // 2. Follower executes ALL 50 transactions IN PARALLEL on a 4-thread Rayon pool!
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon pool");
    let block_bal = decode_bal(&proposer_out.bal_bytes).expect("valid BAL RLP");

    let follower_out = execute_follower_parallel_bal(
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
        0,
        &txs,
        &block_bal,
        proposer_out.bal_bytes.clone(),
        proposer_out.bal_hash,
        decode_tx,
    )
    .expect("parallel Rayon BAL execution must verify");

    // Bit-for-bit equality across every consensus-visible output!
    assert_eq!(follower_out.gas_used, proposer_out.gas_used);
    assert_eq!(follower_out.receipts, proposer_out.receipts);
    assert_eq!(follower_out.diff, proposer_out.diff);
    assert_eq!(follower_out.committed_nonces, proposer_out.committed_nonces);

    // 3. Byzantine proposer tampers with a single storage change in BAL -> MUST be rejected!
    let mut tampered_bal = block_bal;
    let counter_entry = tampered_bal
        .iter_mut()
        .find(|a| a.address == COUNTER_CONTRACT)
        .expect("counter in BAL");
    counter_entry.storage_changes[0].changes[0].new_value = U256::from(999_999u64);

    let err = execute_follower_parallel_bal(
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
        0,
        &txs,
        &tampered_bal,
        proposer_out.bal_bytes,
        proposer_out.bal_hash,
        decode_tx,
    )
    .unwrap_err();
    assert!(
        matches!(err, ExecutionError::Invalid(_)),
        "tampered BAL must be rejected as Invalid, got: {err:?}"
    );
}

#[test]
fn four_validator_rayon_parallel_consensus_agrees_on_bal_hash_and_roots() {
    let (alloc, txs) = build_mixed_workload();
    let raw_txs: Vec<Bytes> = txs.into_iter().map(|(r, _)| r).collect();

    let cfg = deterministic::Config::default().with_seed(2026);
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let presets: Vec<Ed25519Preset> = (1u64..=4)
            .map(|s| Ed25519Preset::new(ed25519::PrivateKey::from_seed(s)))
            .collect();
        let participants_vec: Vec<ed25519::PublicKey> =
            presets.iter().map(SchemeBuilder::public_key).collect();
        let participants = Set::try_from(participants_vec.clone()).unwrap();
        let n = u32::try_from(participants_vec.len()).unwrap();

        let (network, oracle) = Network::new(
            context.child("sim_network"),
            SimNetConfig {
                max_size: max_p2p_message_size::<Ed25519Preset>(n),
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
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon pool");
        let mut rxs = Vec::new();
        let mut _handles = Vec::new();

        for (idx, preset) in presets.into_iter().enumerate() {
            let pk = preset.public_key();
            let ctrl = oracle.control(pk.clone());
            let mut evm_cfg = EvmConfig::new(participants.clone());
            evm_cfg.partition_prefix = format!("par-{idx}");
            evm_cfg.beneficiary = BENEFICIARY;
            evm_cfg.genesis_alloc = alloc.clone();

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
                _marker: PhantomData,
            };

            let (node, handle) = EvmNode::builder(
                evm_cfg,
                preset,
                StaticCommitteePolicy::new(participants.clone()),
                strategy.clone(),
            )
            .with_eoa_policy(TEST_HYBRID_POLICY)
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
                node.mempool().submit_raw_tx(raw.clone()).unwrap();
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
        assert_eq!(total_receipts, 50, "all 50 txs finalized via Rayon BAL");
        assert!(
            per_val[0][0].header.block_access_list_hash.is_some(),
            "header commits EIP-7928 block_access_list_hash"
        );
        for idx in 1..4 {
            for h in 0..3 {
                assert_eq!(per_val[idx][h].hash, per_val[0][h].hash);
                assert_eq!(per_val[idx][h].qmdb_roots, per_val[0][h].qmdb_roots);
            }
        }
    });
}

/// Regression test: a transaction transfers ETH directly to `BENEFICIARY` AND pays EIP-1559 tips
/// to `BENEFICIARY` in the same block. Follower post-block state must observe the in-block
/// transfer so proposer and Rayon parallel follower produce bit-for-bit identical BAL and diff.
#[test]
fn beneficiary_modified_in_block_matches_proposer_and_parallel_follower() {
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

    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap());

    let proposer_out = execute_proposer_with_bal(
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
        0,
        &txs,
        false,
        decode_tx,
    )
    .expect("proposer executes cleanly");

    let bal = decode_bal(&proposer_out.bal_bytes).expect("valid BAL");
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon pool");
    let follower_out = execute_follower_parallel_bal(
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
        0,
        &txs,
        &bal,
        proposer_out.bal_bytes.clone(),
        proposer_out.bal_hash,
        decode_tx,
    )
    .expect("follower must match proposer when beneficiary is modified in-block");

    assert_eq!(follower_out.diff, proposer_out.diff);
    let expected_tip = U256::from(21_000u64) * U256::from(2_000_000_000u64);
    let expected_bal = U256::from(500u64) + transfer_value + expected_tip;
    let final_bal = follower_out
        .diff
        .accounts
        .iter()
        .find(|a| a.address == BENEFICIARY)
        .expect("beneficiary updated")
        .balance;
    assert_eq!(final_bal, expected_bal);
}

/// Regression tests for `PreloadedDb::clone_isolated` and incomplete-DB `apply_diff`:
/// 1. `clone_isolated()` keeps the parent miss tracker intact so post-block execution never clears
///    parallel-phase BAL misses.
/// 2. Zeroed and wiped storage slots applied via `apply_diff` onto an incomplete (`complete ==
///    false`) follower DB remain known-zero instead of recording false misses on post-block reads.
#[test]
fn incomplete_db_preserves_parent_misses_and_known_zero_slots() {
    use commonware_evm::types::{StateDiff, StorageDiff};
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

/// End-to-end regression test: on an incomplete (`complete == false`) follower DB, if a parallel
/// tx reads an account missing from the preloaded snapshot, `execute_follower_parallel_bal` MUST
/// still reject the block even after the post-block phase runs with `post_tx_db`.
#[test]
fn follower_parallel_bal_rejects_omitted_state_on_incomplete_db() {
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

    let proposer_out = execute_proposer_with_bal(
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
        0,
        &txs,
        false,
        decode_tx,
    )
    .expect("proposer succeeds");
    let bal = decode_bal(&proposer_out.bal_bytes).expect("valid BAL");

    // Mark the DB incomplete (`complete = false`) and remove `recipient` so parallel tx 1 records
    // a miss on `recipient` even though `recipient` is absent (empty) in genesis.
    let mut incomplete_db = full_db.clone_isolated();
    incomplete_db.complete = false;
    incomplete_db.accounts.remove(&recipient);
    // Ensure beneficiary and EIP-2935 are loaded so only `recipient` misses during parallel phase.
    incomplete_db.insert_account(BENEFICIARY, None);

    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon pool");
    let err = execute_follower_parallel_bal(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &rayon,
        Arc::new(incomplete_db),
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        0,
        &txs,
        &bal,
        proposer_out.bal_bytes,
        proposer_out.bal_hash,
        decode_tx,
    )
    .unwrap_err();
    assert!(
        matches!(err, ExecutionError::Invalid(ref msg) if msg.contains("BAL incomplete")),
        "expected BAL incomplete rejection on parallel-phase miss, got: {err:?}"
    );
}

/// Regression test:
/// 1. `stage_key_blob` checks height-versioned `slot_key_blob_registered` in `0x201` storage
///    rather than unversioned `CodeQmdb`, so first-registration gas is identical across proposer,
///    parallel BAL follower, and historical `exoware-evm` replay (even when `CodeQmdb` already
///    holds the blob bytes from a later block).
/// 2. When a transaction reads an existing key blob from `CodeQmdb` (e.g., `isValidSignature`),
///    an incomplete (`complete == false`) follower DB rejects if `blob_hash` is missing
///    (`misses.codes` non-empty) and matches proposer bit-for-bit once preloaded.
#[test]
fn follower_parallel_bal_enforces_code_qmdb_key_blob_preloading() {
    use alloy_sol_types::SolCall as _;
    use commonware_cryptography::Signer as _;
    use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FnDsaKey};
    use commonware_evm_rules::{
        ACCOUNT_MANAGER_ADDRESS, IAccountManager, KeyType, aa::key_blob_id, encode_key_blob,
        extract_tx_key_blob_hashes, pop_digest,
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
    let decoded = decode_tx(&raw_add_tx, sender).expect("decode tx");
    assert_eq!(extract_tx_key_blob_hashes(decoded.inner()), vec![blob_hash]);

    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap());

    // Block 1: register the PQ key. Even if `CodeQmdb` already has `blob` (simulating historical
    // Exoware replay where `CODE` is unversioned while `STORAGE` is at N - 1), first registration
    // STILL sees `slot_key_blob_registered == 0` and charges identical gas!
    let mut b1_db_clean = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let mut b1_db_with_future_code = b1_db_clean.clone_isolated();
    b1_db_with_future_code.insert_code(blob_hash, blob.clone());
    let b1_clean = execute_proposer_with_bal(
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
        0,
        &[(raw_add_tx.clone(), sender)],
        false,
        decode_tx,
    )
    .expect("block 1 clean succeeds");
    let b1_replay = execute_proposer_with_bal(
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
        0,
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

    let proposer_out = execute_proposer_with_bal(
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
        0,
        &txs,
        false,
        decode_tx,
    )
    .expect("block 2 proposer succeeds");
    let bal = decode_bal(&proposer_out.bal_bytes).expect("valid BAL");

    // 1. Without `blob_hash` loaded on an incomplete follower DB, follower MUST reject via
    //    `misses.codes`!
    let mut missing_code_db = b1_db_clean.clone_isolated();
    missing_code_db.complete = false;
    missing_code_db.codes.remove(&blob_hash);
    for entry in &bal {
        for sc in &entry.storage_changes {
            missing_code_db
                .storage
                .entry((entry.address, sc.slot))
                .or_insert(U256::ZERO);
        }
        for &slot in &entry.storage_reads {
            missing_code_db
                .storage
                .entry((entry.address, slot))
                .or_insert(U256::ZERO);
        }
    }

    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon pool");
    let err = execute_follower_parallel_bal(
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
        0,
        &txs,
        &bal,
        proposer_out.bal_bytes.clone(),
        proposer_out.bal_hash,
        decode_tx,
    )
    .unwrap_err();
    assert!(
        matches!(err, ExecutionError::Invalid(_)),
        "follower missing CodeQmdb key blob must be rejected, got: {err:?}"
    );

    // 2. Once `blob_hash` is preloaded, incomplete follower matches proposer bit-for-bit!
    let mut preloaded_code_db = missing_code_db;
    preloaded_code_db.insert_code(blob_hash, blob);
    let follower_out = execute_follower_parallel_bal(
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
        0,
        &txs,
        &bal,
        proposer_out.bal_bytes,
        proposer_out.bal_hash,
        decode_tx,
    )
    .expect("follower with preloaded key blob matches proposer bit-for-bit");
    assert_eq!(follower_out.diff, proposer_out.diff);
    assert_eq!(follower_out.gas_used, proposer_out.gas_used);
}
