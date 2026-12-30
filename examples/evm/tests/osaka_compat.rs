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
use commonware_codec::{Copying, Encode as _, MaxEncodeSize as _, ReadExt as _};
use commonware_consensus::{
    simplex::{marshal::ancestry, types::Context},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{Digested, Digestible as _, Signer as _, blake3, ed25519};
use commonware_cryptography_wots_c::consensus::EpochCommitment;
use commonware_evm::{
    ChannelSink, Ed25519Preset, EvmBlock, EvmConfig, EvmNode, FinalizedBlock, GenesisAccount,
    Mempool, MempoolConfig, MempoolError, OrchestratorConfig, OutboxEvent, SchemeBuilder,
    ValidatorNetwork, channels, max_p2p_message_size,
    rules::{
        ACCOUNT_MANAGER_ADDRESS, AdminValidatorPolicy, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID,
        EIP2935_HISTORY_ADDRESS, FeePolicy, StaticCommitteePolicy, VALIDATOR_PRECOMPILE_ADDRESS,
        staking::IValidatorManager,
    },
    state::{EvmDatabases, PreloadedDb},
};
use commonware_glue::stateful::{Application as _, Input, db::DatabaseSet as _};
use commonware_p2p::{
    Manager as _,
    simulated::{Config as SimNetConfig, Link, Network},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::{merkle::mmr, qmdb::sync};
use commonware_utils::{
    NZU16, NZU32, NZUsize, non_empty_range, ordered::Set, probability::Probability,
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
        let mut config = EvmConfig::new(members.clone());
        config.block_gas_limit = 21_000;
        config.genesis_alloc.insert(
            sender,
            GenesisAccount {
                balance: U256::from(10u128.pow(19)),
                ..Default::default()
            },
        );
        let admission = PreloadedDb::from_genesis_alloc(&config.genesis_alloc, Default::default());
        let built = EvmNode::builder(
            config,
            preset,
            StaticCommitteePolicy::new(members),
            Sequential,
        )
        .build_components(&context, CacheRef::new(NZU16!(4096), NZUsize!(64)))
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
        assert_eq!(proposal.block.transactions, txs[..1]);

        // A build already in flight can choose transactions after capture
        // and before the finalized hook prunes the pool.
        let mut builder = app.clone();
        let parent = proposal.block;
        let captured = app
            .capture(
                (context.child("capture"), parent.context.clone()),
                &parent,
                &proposal.merkleized,
                db.readers(),
            )
            .await;
        assert!(captured.is_some());
        assert_eq!(built.mempool.pool_status().0, 2);
        let child = Box::pin(builder.propose(
            (context.child("child"), round(2, parent.digest())),
            ancestry::from_iter([Digested::compute(parent.clone(), &Sequential).await]),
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
            child.block.transactions,
            txs[1..],
            "nonce one must fit during apply"
        );

        // Applying the parent removes only the first transfer from the shared pool.
        let db = Box::pin(db.apply(proposal.merkleized)).await;
        app.finalized(
            (context.child("applied"), parent.context.clone()),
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

            let mut evm_cfg = EvmConfig::new(participants.clone());
            evm_cfg.partition_prefix = format!("osaka-{idx}");
            evm_cfg.beneficiary = BENEFICIARY;
            evm_cfg.genesis_alloc = alloc.clone();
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
                on_epoch: None,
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

#[test]
fn admin_validator_policy_rotation_via_standard_eip1559_tx() {
    let (admin_key, admin_addr) = signing_key_from_seed(0x44);
    let new_val = ed25519::PrivateKey::from_seed(999).public_key();
    let calldata = IValidatorManager::addValidatorCall {
        pubkey: Bytes::copy_from_slice(new_val.as_ref()),
    }
    .abi_encode();

    let cfg = deterministic::Config::default().with_seed(123);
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

        let tx = sign_eip1559(
            &admin_key,
            TxEip1559 {
                chain_id: DEFAULT_CHAIN_ID,
                nonce: 0,
                max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000u128,
                max_priority_fee_per_gas: 1_000_000_000u128,
                gas_limit: 1_000_000,
                to: TxKind::Call(VALIDATOR_PRECOMPILE_ADDRESS),
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: Bytes::from(calldata),
            },
        );

        const LABELS: [&str; 4] = ["adm_0", "adm_1", "adm_2", "adm_3"];
        let quota = Quota::per_second(NZU32!(10_000));
        let mut rxs = Vec::new();
        let mut _handles = Vec::new();

        for (idx, preset) in presets.into_iter().enumerate() {
            let pk = preset.name();
            let ctrl = oracle.control(pk.clone());
            let mut evm_cfg = EvmConfig::new(participants.clone());
            evm_cfg.partition_prefix = format!("adm-{idx}");
            evm_cfg.genesis_alloc = BTreeMap::from([(
                admin_addr,
                GenesisAccount {
                    balance: U256::from(10_000_000_000_000_000_000u128),
                    nonce: 0,
                    code: Bytes::new(),
                    storage: BTreeMap::new(),
                },
            )]);
            let admission =
                PreloadedDb::from_genesis_alloc(&evm_cfg.genesis_alloc, Default::default());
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
                on_epoch: None,
            };
            let (node, handle) = EvmNode::builder(
                evm_cfg,
                preset,
                AdminValidatorPolicy::new(admin_addr),
                Sequential,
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
            node.mempool()
                .submit_raw_tx_with_db(tx.clone(), &admission, 0)
                .unwrap();
            rxs.push(rx);
            _handles.push(handle);
        }

        let mut val0_blocks = Vec::new();
        for _ in 0..300 {
            context.sleep(Duration::from_millis(50)).await;
            while let Ok(OutboxEvent::Block(b)) = rxs[0].try_recv() {
                val0_blocks.push(b);
            }
            if val0_blocks.len() >= 2 {
                break;
            }
        }

        let tx_block = val0_blocks
            .iter()
            .find(|b| !b.receipts.is_empty())
            .expect("addValidator tx finalized");
        assert!(tx_block.receipts[0].status, "addValidator must succeed");
        // Storage slot 1 on 0x200 is validator count: 4 initial + 1 added = 5!
        let count_slot = tx_block
            .diff
            .storage
            .iter()
            .find(|s| s.address == VALIDATOR_PRECOMPILE_ADDRESS && s.slot == U256::from(1u64))
            .expect("validator count updated");
        assert_eq!(count_slot.value, U256::from(5u64));
    });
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
fn evm_block_codec_roundtrip_and_digest_sensitivity() {
    let leader = ed25519::PrivateKey::from_seed(1).public_key();
    let root = blake3::Digest::from([0xaa; 32]);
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
            ..Default::default()
        },
        transactions: vec![Bytes::from_static(&[0x02, 0xc0])],
        senders: vec![RECIPIENT],
        bal_bytes: Bytes::from_static(&[0xc0]),
        accounts_root: root,
        storage_root: root,
        accounts_target: target.clone(),
        storage_target: target.clone(),
        code_target: target,
    };

    let encoded = block.encode();
    let decoded = EvmBlock::<ed25519::PublicKey, commonware_evm::types::block::Whole>::read(
        &mut Copying(encoded.as_ref()),
    )
    .expect("decode EvmBlock");
    assert_eq!(decoded, block);
    assert_eq!(decoded.digest(), block.digest());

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
            <= sync::Target::<mmr::Family, blake3::Digest>::MAX_ENCODE_SIZE
    );

    // The sender list is independently bound to this commitment.
    let orig_digest = block.digest();
    block.senders[0] = BENEFICIARY;
    assert_ne!(block.digest(), orig_digest);
}
