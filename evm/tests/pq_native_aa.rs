//! Account management, direct PQ creation, session scope and signature checks
//! under sequential proposals, parallel replay and four-validator consensus.

// Checking Send for the validator traverses three QMDBs and the simulated network.
#![recursion_limit = "256"]

use alloy_consensus::{TxEip1559, transaction::Recovered};
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{
    Address, B256, Bytes, FixedBytes, KECCAK256_EMPTY, TxKind, U256, address, keccak256,
};
use alloy_sol_types::SolCall as _;
use commonware_codec::Encode as _;
use commonware_cryptography::{Signer as _, ed25519};
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FnDsaPrivateKey};
use commonware_cryptography_ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey};
use commonware_evm::{
    ChannelSink, Ed25519Preset, EvmConfig, EvmNode, Forks, GenesisAccount, Mempool, MempoolConfig,
    MempoolError, OrchestratorConfig, OutboxEvent, SchemeBuilder, ValidatorNetwork, channels,
    max_p2p_message_size,
    parallel::{execute_parallel, execute_sequential},
    rules::{
        AA_CRYPTO_NAMESPACE, ACCOUNT_MANAGER_ADDRESS, AaAuthMode, AaSignerWitness, BootstrapKey,
        BootstrapSpec, CwEvmTypes, CwTxEnvelope, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_CHAIN_ID, EIP2935_HISTORY_ADDRESS, EIP2935_HISTORY_BYTECODE,
        FNDSA512_VERIFY_ADDRESS, FeePolicy, IAccountManager, KeyType, MLDSA65_VERIFY_ADDRESS,
        StaticCommitteePolicy, TxAaNative, TxAuthRole,
        aa::{
            AccountMeta, EIP1271_MAGIC, eip1271_digest, encode_key_blob, key_blob_id, pop_digest,
            slot_account_meta, slot_key_escrow, slot_nonce_2d,
        },
        build_evm,
        tx::TX_AA_NATIVE_TYPE,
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
    Clock as _, Quota, Runner as _, Strategizer as _, Supervisor as _, buffer::paged::CacheRef,
    deterministic,
};
use commonware_utils::{NZU16, NZU32, NZUsize, ordered::Set, probability::Probability};
use evm2::{env::BlockEnv, evm::InMemoryDB};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

#[path = "support/wallet.rs"]
mod wallet;

const BENEFICIARY: Address = address!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
const RECEIVER: Address = address!("2222222222222222222222222222222222222222");
const GAME_CONTRACT: Address = address!("6666666666666666666666666666666666666666");
const DEPUTY_CONTRACT: Address = address!("8888888888888888888888888888888888888888");
const PRECOMPILE_PROBE: Address = address!("9999999999999999999999999999999999999999");

const GAME_SELECTOR: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

fn decode_cw_tx(raw: &Bytes, sender: Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError> {
    let tx = TxAaNative::decode_2718(raw).map_err(ExecutionError::Invalid)?;
    Ok(Recovered::new_unchecked(CwTxEnvelope::from(tx), sender))
}

/// Game contract: increments slot 0 on every call.
const fn game_contract_bytecode() -> Bytes {
    Bytes::from_static(&[0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00])
}

/// Forward calldata to the account manager and revert if the nested call fails.
const fn deputy_contract_bytecode() -> Bytes {
    Bytes::from_static(&[
        0x36, 0x60, 0x00, 0x60, 0x00, 0x37, // calldatacopy(0, 0, calldatasize)
        0x60, 0x00, 0x60, 0x00, 0x36, 0x60, 0x00, 0x60,
        0x00, // retSize=0, retOff=0, argSize=cds, argOff=0, val=0
        0x61, 0x02, 0x01, // PUSH2 0x0201 (IAccountManager)
        0x5a, 0xf1, // GAS; CALL
        0x60, 0x1c, 0x57, // JUMPI success (0x1c)
        0x60, 0x00, 0x60, 0x00, 0xfd, // REVERT(0, 0)
        0x5b, 0x00, // Successful nested call
    ])
}

/// Contract calling a 2-byte precompile address passed in first 2 bytes of calldata with the rest
/// of calldata, storing the first 32 bytes of return data (or 0 if empty) at slot 0.
const fn precompile_probe_bytecode() -> Bytes {
    Bytes::from_static(&[
        // Copy calldata[2..] to mem[0..]
        0x60, 0x02, 0x36, 0x03, // PUSH1 2; CALLDATASIZE; SUB => payload_len
        0x80, 0x60, 0x02, 0x60, 0x00, 0x37, // DUP1; PUSH1 2; PUSH1 0; CALLDATACOPY
        // Load target precompile addr from calldata[0..2] shifted right by 240 bits
        0x60, 0x00, 0x35, 0x60, 0xf0, 0x1c, // target_addr
        // STATICCALL(gas, target, 0, payload_len, 0x2000, 32)
        0x60, 0x20, 0x61, 0x20, 0x00, 0x83, 0x60, 0x00, 0x84, 0x5a, 0xfa, 0x50,
        // mem[0x2000..0x2020] is zero-initialized on empty return, or holds the 32-byte word.
        0x61, 0x20, 0x00, 0x51, 0x60, 0x00, 0x55, 0x00, // sstore(0, mload(0x2000)); stop
    ])
}

#[test]
fn weighted_pq_owners_can_raise_the_threshold_and_revoke_a_key() {
    let opening = wallet::wallet(0x11);
    let alice = opening.address();
    let fndsa = FnDsaPrivateKey::<FnDsa512>::from_seed(101);
    let mldsa = MlDsaPrivateKey::<MlDsa65>::from_seed(202);

    let alloc = BTreeMap::from([
        (
            EIP2935_HISTORY_ADDRESS,
            GenesisAccount {
                nonce: 1,
                code: EIP2935_HISTORY_BYTECODE,
                ..Default::default()
            },
        ),
        (
            ACCOUNT_MANAGER_ADDRESS,
            GenesisAccount {
                nonce: 1,
                ..Default::default()
            },
        ),
        (
            alice,
            GenesisAccount {
                balance: U256::from(100_000_000_000_000_000_000u128),
                ..Default::default()
            },
        ),
    ]);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap());
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();

    let propose = |db: &PreloadedDb, height: u64, txs: &[(Bytes, Address)], drop_invalid| {
        execute_sequential(
            DEFAULT_CHAIN_ID,
            &staking,
            FeePolicy::Eip1559CoinbaseEndOfBlock,
            db,
            height,
            B256::repeat_byte(height as u8),
            1_700_000_000 + height,
            DEFAULT_BLOCK_GAS_LIMIT,
            DEFAULT_BASE_FEE,
            BENEFICIARY,
            Default::default(),
            txs,
            drop_invalid,
            decode_cw_tx,
        )
        .unwrap()
    };
    let replay = |db: &PreloadedDb, height: u64, txs: &[(Bytes, Address)]| {
        execute_parallel(
            DEFAULT_CHAIN_ID,
            &staking,
            FeePolicy::Eip1559CoinbaseEndOfBlock,
            &rayon,
            Arc::new(db.clone_isolated()),
            height,
            B256::repeat_byte(height as u8),
            1_700_000_000 + height,
            DEFAULT_BLOCK_GAS_LIMIT,
            DEFAULT_BASE_FEE,
            BENEFICIARY,
            Default::default(),
            txs,
            decode_cw_tx,
        )
        .unwrap()
    };
    let manager_call = |nonce, gas_limit, input| {
        wallet::payment(
            &opening,
            TxEip1559 {
                chain_id: DEFAULT_CHAIN_ID,
                nonce,
                max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
                max_priority_fee_per_gas: 1_000_000_000,
                gas_limit,
                to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
                input,
                ..Default::default()
            },
        )
        .encode_2718()
    };

    // The opening key has weight one. Add two owners with weight two each.
    let owner = |key_type, pubkey: Bytes| {
        let id = key_blob_id(&encode_key_blob(key_type, &pubkey).unwrap());
        let digest = pop_digest(DEFAULT_CHAIN_ID, alice, id, TxAuthRole::FullAccess as u8, 2);
        let call = IAccountManager::addFullAccessKeyCall {
            keyType: key_type as u8,
            pubkey,
            weight: 2,
            validAfter: alloy_primitives::aliases::U48::ZERO,
            validUntil: alloy_primitives::aliases::U48::ZERO,
            popSig: Bytes::new(),
        };
        (id, digest, call)
    };
    let (fn_id, fn_pop, mut add_fn) = owner(
        KeyType::FnDsa512Draft,
        Bytes::copy_from_slice(&fndsa.public_key().encode()),
    );
    add_fn.popSig = fndsa
        .sign(AA_CRYPTO_NAMESPACE, fn_pop.as_slice())
        .encode()
        .into();
    let (ml_id, ml_pop, mut add_ml) = owner(
        KeyType::MlDsa65,
        Bytes::copy_from_slice(&mldsa.public_key().encode()),
    );
    add_ml.popSig = mldsa
        .sign(AA_CRYPTO_NAMESPACE, ml_pop.as_slice())
        .encode()
        .into();

    // Five total weight is insufficient for threshold six. The same caller can set threshold two.
    let threshold = |new_threshold| {
        IAccountManager::setThresholdCall {
            newThreshold: new_threshold,
        }
        .abi_encode()
        .into()
    };
    let b1_txs = [
        (
            manager_call(
                0,
                1_500_000,
                IAccountManager::txAuthCall {}.abi_encode().into(),
            ),
            alice,
        ),
        (
            manager_call(1, 1_000_000, add_fn.abi_encode().into()),
            alice,
        ),
        (
            manager_call(2, 1_000_000, add_ml.abi_encode().into()),
            alice,
        ),
        (manager_call(3, 300_000, threshold(6)), alice),
        (manager_call(4, 300_000, threshold(2)), alice),
    ];
    let b1 = propose(&db, 1, &b1_txs, false);
    let b1_replay = replay(&db, 1, &b1_txs);
    assert_eq!(
        b1.receipts.iter().map(|r| r.status).collect::<Vec<_>>(),
        [true, true, true, false, true]
    );
    assert_eq!(b1_replay.receipts, b1.receipts);
    assert_eq!(b1_replay.diff, b1.diff);
    for id in [fn_id, ml_id] {
        assert!(b1.diff.code.iter().any(|c| c.hash == id));
    }
    let account_meta = |diff: &commonware_evm::types::StateDiff| {
        let word = diff
            .storage
            .iter()
            .find(|s| s.address == ACCOUNT_MANAGER_ADDRESS && s.slot == slot_account_meta(alice))
            .expect("updated signer set")
            .value;
        AccountMeta::decode_word(word)
    };
    assert_eq!(
        account_meta(&b1.diff),
        AccountMeta {
            aa_enabled: true,
            threshold: 2,
            active_full_count: 3,
            active_full_weight: 5,
            unrestricted_weight: 5,
            next_slot: 4,
        }
    );
    db.apply_diff(&b1.diff);

    let registered = |nonce, to, value, data, key_slot| TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: alice,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 300_000,
        to: TxKind::Call(to),
        value,
        data,
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![AaSignerWitness {
            key_slot,
            signature: Bytes::new(),
        }],
    };
    let revoke = |slot| {
        let data = IAccountManager::revokeKeyCall { slot }.abi_encode().into();
        let mut tx = registered(5, ACCOUNT_MANAGER_ADDRESS, U256::ZERO, data, 3);
        tx.signers[0].signature = mldsa
            .sign(AA_CRYPTO_NAMESPACE, tx.signing_digest().as_slice())
            .encode()
            .into();
        (tx.encode_2718(), alice)
    };
    let mut old = registered(6, RECEIVER, U256::ONE, Bytes::new(), 2);
    old.signers[0].signature = fndsa
        .sign(AA_CRYPTO_NAMESPACE, old.signing_digest().as_slice())
        .encode()
        .into();
    let old_payment = old.encode_2718();

    // Both calls consume nonce five. Only revoking the real slot disables its signed payment.
    let slot_zero = propose(&db, 2, &[revoke(0), (old_payment.clone(), alice)], false);
    assert!(!slot_zero.receipts[0].status);
    assert!(slot_zero.receipts[1].status);
    let revocation = revoke(2);
    let removed = propose(
        &db,
        2,
        &[revocation.clone(), (old_payment.clone(), alice)],
        true,
    );
    assert!(removed.receipts[0].status);
    assert_eq!(removed.receipts.len(), 1);
    assert_eq!(removed.rejected_hashes, [keccak256(&old_payment)]);

    // The other weight-two owner can still pay with the exact same account nonce.
    let mut pay = registered(6, RECEIVER, U256::ONE, Bytes::new(), 3);
    pay.signers[0].signature = mldsa
        .sign(AA_CRYPTO_NAMESPACE, pay.signing_digest().as_slice())
        .encode()
        .into();
    let b2_txs = [revocation, (pay.encode_2718(), alice)];
    let b2 = propose(&db, 2, &b2_txs, false);
    let b2_replay = replay(&db, 2, &b2_txs);
    assert!(b2.receipts.iter().all(|r| r.status));
    assert_eq!(b2_replay.receipts, b2.receipts);
    assert_eq!(b2_replay.diff, b2.diff);
    assert_eq!(
        account_meta(&b2.diff),
        AccountMeta {
            aa_enabled: true,
            threshold: 2,
            active_full_count: 2,
            active_full_weight: 3,
            unrestricted_weight: 3,
            next_slot: 4,
        }
    );
}

#[test]
fn counterfactual_pq_multisig_rotation_and_session_lanes() {
    // Bootstrap requires both the FN-DSA and ML-DSA owners.
    let carol_fn = FnDsaPrivateKey::<FnDsa512>::from_seed(301);
    let carol_fn_pk = Bytes::copy_from_slice(&carol_fn.public_key().encode());
    let carol_ml = MlDsaPrivateKey::<MlDsa65>::from_seed(302);
    let carol_ml_pk = Bytes::copy_from_slice(&carol_ml.public_key().encode());
    // Rotate slot one to a fresh signer.
    let carol_fn2 = FnDsaPrivateKey::<FnDsa512>::from_seed(303);
    let carol_fn2_pk = Bytes::copy_from_slice(&carol_fn2.public_key().encode());
    // The same session credential has a separate nonce lane in each account.
    let sess_fn = FnDsaPrivateKey::<FnDsa512>::from_seed(402);
    let sess_fn_pk = Bytes::copy_from_slice(&sess_fn.public_key().encode());

    let spec = BootstrapSpec {
        salt: B256::repeat_byte(0x7a),
        threshold: 2,
        keys: vec![
            BootstrapKey {
                key_type: KeyType::FnDsa512Draft as u8,
                pubkey: carol_fn_pk,
                weight: 1,
            },
            BootstrapKey {
                key_type: KeyType::MlDsa65 as u8,
                pubkey: carol_ml_pk,
                weight: 1,
            },
        ],
    };
    let carol = spec.compute_address();
    let other_spec = BootstrapSpec {
        salt: B256::repeat_byte(0x44),
        ..spec.clone()
    };
    let other = other_spec.compute_address();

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
        carol,
        GenesisAccount {
            balance: U256::from(100_000_000_000_000_000_000u128),
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        other,
        GenesisAccount {
            balance: U256::from(100_000_000_000_000_000_000u128),
            ..Default::default()
        },
    );
    alloc.insert(
        GAME_CONTRACT,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: game_contract_bytecode(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        DEPUTY_CONTRACT,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: deputy_contract_bytecode(),
            storage: BTreeMap::new(),
        },
    );

    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap());
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();

    // Bootstrap the 2-of-2 account and make its first transfer.
    let mut boot_tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: carol,
        auth_mode: AaAuthMode::BootstrapPq as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 2_000_000,
        to: TxKind::Call(RECEIVER),
        value: U256::from(5_000u64),
        data: Bytes::new(),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: spec.to_rlp_bytes(),
        signers: vec![
            AaSignerWitness {
                key_slot: 1,
                signature: Bytes::new(),
            },
            AaSignerWitness {
                key_slot: 2,
                signature: Bytes::new(),
            },
        ],
    };
    let bd = boot_tx.signing_digest();
    boot_tx.signers[0].signature =
        Bytes::copy_from_slice(&carol_fn.sign(AA_CRYPTO_NAMESPACE, bd.as_slice()).encode());
    boot_tx.signers[1].signature =
        Bytes::copy_from_slice(&carol_ml.sign(AA_CRYPTO_NAMESPACE, bd.as_slice()).encode());

    let b1_txs = vec![(boot_tx.encode_2718(), carol)];
    let b1 = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &db,
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &b1_txs,
        false,
        decode_cw_tx,
    )
    .expect("block 1 must execute");
    assert!(
        b1.receipts[0].status,
        "BootstrapPq 2-of-2 activation succeeds"
    );
    let b1_fol = execute_parallel(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &rayon,
        Arc::new(db.clone()),
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &b1_txs,
        decode_cw_tx,
    )
    .expect("Rayon parallel follower matches BootstrapPq block");
    assert_eq!(b1_fol.diff, b1.diff);
    db.apply_diff(&b1.diff);

    // Replace the first signer at slot one.
    let fn2_blob = encode_key_blob(KeyType::FnDsa512Draft, &carol_fn2_pk).unwrap();
    let fn2_id = key_blob_id(&fn2_blob);
    let fn2_pop = pop_digest(
        DEFAULT_CHAIN_ID,
        carol,
        fn2_id,
        TxAuthRole::FullAccess as u8,
        1,
    );
    let fn2_pop_sig = Bytes::copy_from_slice(
        &carol_fn2
            .sign(AA_CRYPTO_NAMESPACE, fn2_pop.as_slice())
            .encode(),
    );
    let rot_call = IAccountManager::rotateKeyCall {
        slot: 1,
        newKeyType: KeyType::FnDsa512Draft as u8,
        newPubkey: carol_fn2_pk,
        popSig: fn2_pop_sig,
    }
    .abi_encode();
    let mut rot_tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: carol,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 1,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 500_000,
        to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
        value: U256::ZERO,
        data: Bytes::from(rot_call),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![
            AaSignerWitness {
                key_slot: 1,
                signature: Bytes::new(),
            },
            AaSignerWitness {
                key_slot: 2,
                signature: Bytes::new(),
            },
        ],
    };
    let rd = rot_tx.signing_digest();
    rot_tx.signers[0].signature =
        Bytes::copy_from_slice(&carol_fn.sign(AA_CRYPTO_NAMESPACE, rd.as_slice()).encode());
    rot_tx.signers[1].signature =
        Bytes::copy_from_slice(&carol_ml.sign(AA_CRYPTO_NAMESPACE, rd.as_slice()).encode());

    let b2_rot_txs = vec![(rot_tx.encode_2718(), carol)];
    let b2_rot = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &db,
        2,
        B256::repeat_byte(0x02),
        1_700_000_002,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &b2_rot_txs,
        false,
        decode_cw_tx,
    )
    .expect("block 2 rotateKey must execute");
    assert!(b2_rot.receipts[0].status, "rotateKey succeeds");
    let b2_rot_fol = execute_parallel(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &rayon,
        Arc::new(db.clone()),
        2,
        B256::repeat_byte(0x02),
        1_700_000_002,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &b2_rot_txs,
        decode_cw_tx,
    )
    .expect("Rayon parallel follower matches rotateKey block");
    assert_eq!(b2_rot_fol.diff, b2_rot.diff);
    db.apply_diff(&b2_rot.diff);

    // Spend with the rotated key after its key blob becomes available.
    let mut post_rot_tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: carol,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 2,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 300_000,
        to: TxKind::Call(RECEIVER),
        value: U256::from(7_000u64),
        data: Bytes::new(),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![
            AaSignerWitness {
                key_slot: 1,
                signature: Bytes::new(),
            },
            AaSignerWitness {
                key_slot: 2,
                signature: Bytes::new(),
            },
        ],
    };
    let prd = post_rot_tx.signing_digest();
    post_rot_tx.signers[0].signature =
        Bytes::copy_from_slice(&carol_fn2.sign(AA_CRYPTO_NAMESPACE, prd.as_slice()).encode());
    post_rot_tx.signers[1].signature =
        Bytes::copy_from_slice(&carol_ml.sign(AA_CRYPTO_NAMESPACE, prd.as_slice()).encode());

    // Route a valid owner registration through a contract to exercise the manager call-depth guard.
    let leaked_key = FnDsaPrivateKey::<FnDsa512>::from_seed(999);
    let leaked_pk = Bytes::copy_from_slice(&leaked_key.public_key().encode());
    let leaked_blob = encode_key_blob(KeyType::FnDsa512Draft, &leaked_pk).unwrap();
    let leaked_id = key_blob_id(&leaked_blob);
    let leaked_pop = pop_digest(
        DEFAULT_CHAIN_ID,
        carol,
        leaked_id,
        TxAuthRole::FullAccess as u8,
        1,
    );
    let leaked_pop_sig = Bytes::copy_from_slice(
        &leaked_key
            .sign(AA_CRYPTO_NAMESPACE, leaked_pop.as_slice())
            .encode(),
    );
    let deputy_call = IAccountManager::addFullAccessKeyCall {
        keyType: KeyType::FnDsa512Draft as u8,
        pubkey: leaked_pk,
        weight: 1,
        validAfter: alloy_primitives::aliases::U48::ZERO,
        validUntil: alloy_primitives::aliases::U48::ZERO,
        popSig: leaked_pop_sig,
    }
    .abi_encode();
    let mut deputy_tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: carol,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 3,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 900_000,
        to: TxKind::Call(DEPUTY_CONTRACT),
        value: U256::ZERO,
        data: Bytes::from(deputy_call),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![
            AaSignerWitness {
                key_slot: 1,
                signature: Bytes::new(),
            },
            AaSignerWitness {
                key_slot: 2,
                signature: Bytes::new(),
            },
        ],
    };
    let dd = deputy_tx.signing_digest();
    deputy_tx.signers[0].signature =
        Bytes::copy_from_slice(&carol_fn2.sign(AA_CRYPTO_NAMESPACE, dd.as_slice()).encode());
    deputy_tx.signers[1].signature =
        Bytes::copy_from_slice(&carol_ml.sign(AA_CRYPTO_NAMESPACE, dd.as_slice()).encode());

    let sfn_blob = encode_key_blob(KeyType::FnDsa512Draft, &sess_fn_pk).unwrap();
    let sfn_id = key_blob_id(&sfn_blob);
    let sfn_pop = pop_digest(
        DEFAULT_CHAIN_ID,
        carol,
        sfn_id,
        TxAuthRole::FunctionCall as u8,
        0,
    );
    let sfn_pop_sig = Bytes::copy_from_slice(
        &sess_fn
            .sign(AA_CRYPTO_NAMESPACE, sfn_pop.as_slice())
            .encode(),
    );
    let mut add_fc_call = IAccountManager::addFunctionCallKeyCall {
        keyType: KeyType::FnDsa512Draft as u8,
        pubkey: sess_fn_pk,
        target: GAME_CONTRACT,
        selectors: vec![FixedBytes(GAME_SELECTOR)],
        allowance: U256::from(1_000_000_000_000_000_000u128),
        validAfter: alloy_primitives::aliases::U48::ZERO,
        validUntil: alloy_primitives::aliases::U48::ZERO,
        popSig: sfn_pop_sig,
    };
    let mut add_fc_tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: carol,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 4,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 800_000,
        to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
        value: U256::ZERO,
        data: add_fc_call.abi_encode().into(),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![
            AaSignerWitness {
                key_slot: 1,
                signature: Bytes::new(),
            },
            AaSignerWitness {
                key_slot: 2,
                signature: Bytes::new(),
            },
        ],
    };
    let afd = add_fc_tx.signing_digest();
    add_fc_tx.signers[0].signature =
        Bytes::copy_from_slice(&carol_fn2.sign(AA_CRYPTO_NAMESPACE, afd.as_slice()).encode());
    add_fc_tx.signers[1].signature =
        Bytes::copy_from_slice(&carol_ml.sign(AA_CRYPTO_NAMESPACE, afd.as_slice()).encode());

    // The proof binds the account even when both registrations refer to the same key blob.
    let other_pop = pop_digest(
        DEFAULT_CHAIN_ID,
        other,
        sfn_id,
        TxAuthRole::FunctionCall as u8,
        0,
    );
    add_fc_call.popSig = sess_fn
        .sign(AA_CRYPTO_NAMESPACE, other_pop.as_slice())
        .encode()
        .into();
    let mut open_other = boot_tx;
    open_other.sender = other;
    open_other.to = TxKind::Call(ACCOUNT_MANAGER_ADDRESS);
    open_other.value = U256::ZERO;
    open_other.data = add_fc_call.abi_encode().into();
    open_other.bootstrap_spec = other_spec.to_rlp_bytes();
    let digest = open_other.signing_digest();
    open_other.signers[0].signature = carol_fn
        .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
        .encode()
        .into();
    open_other.signers[1].signature = carol_ml
        .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
        .encode()
        .into();
    let post_rotation = (post_rot_tx.encode_2718(), carol);
    let b3_txs = [
        post_rotation.clone(),
        (deputy_tx.encode_2718(), carol),
        (add_fc_tx.encode_2718(), carol),
        (open_other.encode_2718(), other),
    ];
    let mut direct = deputy_tx;
    direct.to = TxKind::Call(ACCOUNT_MANAGER_ADDRESS);
    let digest = direct.signing_digest();
    direct.signers[0].signature = carol_fn2
        .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
        .encode()
        .into();
    direct.signers[1].signature = carol_ml
        .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
        .encode()
        .into();
    let control = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &db,
        3,
        B256::repeat_byte(0x03),
        1_700_000_003,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &[post_rotation, (direct.encode_2718(), carol)],
        false,
        decode_cw_tx,
    )
    .expect("direct registration executes");
    assert!(control.receipts[1].status);
    assert!(control.diff.code.iter().any(|c| c.hash == leaked_id));

    let b3 = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &db,
        3,
        B256::repeat_byte(0x03),
        1_700_000_003,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &b3_txs,
        false,
        decode_cw_tx,
    )
    .expect("block 3 executes");
    assert!(b3.receipts[0].status, "rotated key spend succeeds");
    assert!(
        !b3.receipts[1].status,
        "nested account manager call reverts"
    );
    assert!(
        !b3.diff.code.iter().any(|c| c.hash == leaked_id),
        "reverted registration leaves no committed key blob"
    );
    assert!(b3.receipts[2].status, "Carol registers the session key");
    assert!(
        b3.receipts[3].status,
        "the second wallet opens and registers the same session key"
    );
    assert_eq!(b3.diff.code.iter().filter(|c| c.hash == sfn_id).count(), 1);
    let b3_fol = execute_parallel(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &rayon,
        Arc::new(db.clone()),
        3,
        B256::repeat_byte(0x03),
        1_700_000_003,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &b3_txs,
        decode_cw_tx,
    )
    .expect("Rayon parallel follower matches block 3");
    assert_eq!(b3_fol.diff, b3.diff);
    assert_eq!(b3_fol.receipts, b3.receipts);
    db.apply_diff(&b3.diff);

    // Execute the same credential in both wallets' independent nonce lanes.
    let mut sess_tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: carol,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 3,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 200_000,
        to: TxKind::Call(GAME_CONTRACT),
        value: U256::ZERO,
        data: Bytes::copy_from_slice(&GAME_SELECTOR),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![AaSignerWitness {
            key_slot: 3,
            signature: Bytes::new(),
        }],
    };
    let sd = sess_tx.signing_digest();
    sess_tx.signers[0].signature =
        Bytes::copy_from_slice(&sess_fn.sign(AA_CRYPTO_NAMESPACE, sd.as_slice()).encode());

    // A partial snapshot must distinguish an unloaded session nonce from a known zero.
    let raw = sess_tx.encode_2718();
    let mut partial = db.clone_isolated();
    partial.complete = false;
    let pool = Mempool::new(MempoolConfig::default());
    assert_eq!(
        pool.submit_raw_tx_with_db(raw.clone(), &partial, 1_700_000_004),
        Err(MempoolError::StateAuthenticationRequired)
    );
    partial.insert_storage(ACCOUNT_MANAGER_ADDRESS, slot_nonce_2d(carol, 3), U256::MAX);
    assert_eq!(
        pool.submit_raw_tx_with_db(raw.clone(), &partial, 1_700_000_004),
        Err(MempoolError::InvalidNonce)
    );
    partial.insert_storage(ACCOUNT_MANAGER_ADDRESS, slot_nonce_2d(carol, 3), U256::ZERO);
    pool.submit_raw_tx_with_db(raw.clone(), &partial, 1_700_000_004)
        .unwrap();
    assert_eq!(pool.pending_nonce(carol, 3), Some(1));
    assert_eq!(pool.pending_nonce(carol, 0), None);

    // The second wallet starts at nonce zero after both calls in Carol's lane.
    let mut other_session = sess_tx.clone();
    other_session.sender = other;
    other_session.signers[0].signature = sess_fn
        .sign(
            AA_CRYPTO_NAMESPACE,
            other_session.signing_digest().as_slice(),
        )
        .encode()
        .into();

    // A valid signature cannot authorize a selector outside the registered scope.
    let mut out_of_scope = other_session.clone();
    out_of_scope.data = Bytes::from_static(&[0x01, 0x02, 0x03, 0x04]);
    out_of_scope.signers[0].signature = sess_fn
        .sign(
            AA_CRYPTO_NAMESPACE,
            out_of_scope.signing_digest().as_slice(),
        )
        .encode()
        .into();
    assert!(matches!(
        execute_sequential(
            DEFAULT_CHAIN_ID,
            &staking,
            FeePolicy::Eip1559CoinbaseEndOfBlock,
            &db,
            4,
            B256::repeat_byte(0x04),
            1_700_000_004,
            DEFAULT_BLOCK_GAS_LIMIT,
            DEFAULT_BASE_FEE,
            BENEFICIARY,
            Default::default(),
            &[(out_of_scope.encode_2718(), other)],
            false,
            decode_cw_tx,
        ),
        Err(ExecutionError::Invalid(message)) if message.contains("FunctionCall selector not permitted")
    ));

    sess_tx.nonce = 1;
    let digest = sess_tx.signing_digest();
    sess_tx.signers[0].signature = Bytes::copy_from_slice(
        &sess_fn
            .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
            .encode(),
    );
    let b4_txs = [
        (raw, carol),
        (sess_tx.encode_2718(), carol),
        (other_session.encode_2718(), other),
    ];
    let b4 = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &db,
        4,
        B256::repeat_byte(0x04),
        1_700_000_004,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &b4_txs,
        false,
        decode_cw_tx,
    )
    .expect("block 4 session key execution succeeds");

    assert_eq!(b4.receipts.len(), 3);
    assert!(b4.receipts.iter().all(|r| r.status));
    let game_val = b4
        .diff
        .storage
        .iter()
        .find(|s| s.address == GAME_CONTRACT && s.slot == U256::ZERO)
        .expect("game counter incremented")
        .value;
    assert_eq!(game_val, U256::from(3));

    // Replay the block and check each wallet's nonce and gas allowance.
    let replay = execute_parallel(
        DEFAULT_CHAIN_ID,
        &staking,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &rayon,
        Arc::new(db.clone()),
        4,
        B256::repeat_byte(0x04),
        1_700_000_004,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &b4_txs,
        decode_cw_tx,
    )
    .unwrap();
    assert_eq!(replay.diff, b4.diff);
    assert_eq!(replay.receipts, b4.receipts);
    let price = U256::from(DEFAULT_BASE_FEE + 1_000_000_000);
    let carol_gas = b4.receipts[1].cumulative_gas_used;
    for (account, lane, nonce, gas) in [
        (carol, 3, 2, carol_gas),
        (other, 3, 1, b4.gas_used - carol_gas),
    ] {
        let stored = |slot| {
            replay
                .diff
                .storage
                .iter()
                .find(|s| s.address == ACCOUNT_MANAGER_ADDRESS && s.slot == slot)
                .unwrap()
                .value
        };
        assert_eq!(stored(slot_nonce_2d(account, lane)), U256::from(nonce));
        assert_eq!(
            stored(slot_key_escrow(account, lane)),
            U256::from(1_000_000_000_000_000_000u128) - U256::from(gas) * price
        );
    }

    // The gas allowance does not transfer funds to the manager.
    let am_bal = b4
        .diff
        .accounts
        .iter()
        .find(|a| a.address == ACCOUNT_MANAGER_ADDRESS)
        .map(|a| a.balance)
        .unwrap_or(U256::ZERO);
    assert_eq!(am_bal, U256::ZERO);
}

#[test]
fn native_pq_verify_precompiles_tx_auth_and_eip1271() {
    let fndsa = FnDsaPrivateKey::<FnDsa512>::from_seed(501);
    let fndsa_pk = Bytes::copy_from_slice(&fndsa.public_key().encode());
    let mldsa = MlDsaPrivateKey::<MlDsa65>::from_seed(502);
    let mldsa_pk = Bytes::copy_from_slice(&mldsa.public_key().encode());

    let msg_hash = keccak256(b"hello post-quantum ethereum");
    let fndsa_sig = Bytes::copy_from_slice(
        &fndsa
            .sign(AA_CRYPTO_NAMESPACE, msg_hash.as_slice())
            .encode(),
    );
    let mldsa_sig = Bytes::copy_from_slice(
        &mldsa
            .sign(AA_CRYPTO_NAMESPACE, msg_hash.as_slice())
            .encode(),
    );

    // Build precompile probe inputs: `target_2bytes || pk_len (u16 BE) || pk || msg_hash (32B) || sig`.
    let build_probe_input = |addr: Address, pk: &Bytes, hash: B256, sig: &Bytes| -> Bytes {
        let mut out = Vec::with_capacity(4 + pk.len() + 32 + sig.len());
        out.extend_from_slice(&addr.as_slice()[18..20]);
        out.extend_from_slice(&(pk.len() as u16).to_be_bytes());
        out.extend_from_slice(pk);
        out.extend_from_slice(hash.as_slice());
        out.extend_from_slice(sig);
        Bytes::from(out)
    };

    let spec = BootstrapSpec {
        salt: B256::repeat_byte(0x55),
        threshold: 1,
        keys: vec![BootstrapKey {
            key_type: KeyType::FnDsa512Draft as u8,
            pubkey: fndsa_pk.clone(),
            weight: 1,
        }],
    };
    let sender = spec.compute_address();

    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &sender,
        evm2::evm::AccountInfo::new(
            U256::from(100_000_000_000_000_000_000u128),
            0,
            KECCAK256_EMPTY,
            None,
        ),
    );
    db.insert_account_info(
        &ACCOUNT_MANAGER_ADDRESS,
        evm2::evm::AccountInfo::new(U256::ZERO, 1, KECCAK256_EMPTY, None),
    );
    db.insert_account_info(
        &PRECOMPILE_PROBE,
        evm2::evm::AccountInfo::new(
            U256::ZERO,
            1,
            keccak256(precompile_probe_bytecode()),
            Some(evm2::bytecode::Bytecode::new_legacy(
                precompile_probe_bytecode(),
            )),
        ),
    );

    let block_env = BlockEnv::<CwEvmTypes> {
        number: U256::from(1u64),
        beneficiary: BENEFICIARY,
        timestamp: U256::from(1_700_000_001u64),
        gas_limit: U256::from(DEFAULT_BLOCK_GAS_LIMIT),
        basefee: U256::from(DEFAULT_BASE_FEE),
        ..BlockEnv::<CwEvmTypes>::default()
    };
    let mut evm = build_evm(DEFAULT_CHAIN_ID, block_env, db, []);

    let make_tx = |nonce, to, data| {
        let mut tx = TxAaNative {
            chain_id: DEFAULT_CHAIN_ID,
            sender,
            auth_mode: if nonce == 0 {
                AaAuthMode::BootstrapPq as u8
            } else {
                AaAuthMode::Registered as u8
            },
            nonce_key: 0,
            nonce,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
            gas_limit: 1_500_000,
            to: TxKind::Call(to),
            value: U256::ZERO,
            data,
            access_list: AccessList::default(),
            access_mode: 0,
            bootstrap_spec: if nonce == 0 {
                spec.to_rlp_bytes()
            } else {
                Bytes::new()
            },
            signers: vec![AaSignerWitness {
                key_slot: 1,
                signature: Bytes::new(),
            }],
        };
        tx.signers[0].signature = fndsa
            .sign(AA_CRYPTO_NAMESPACE, tx.signing_digest().as_slice())
            .encode()
            .into();
        Recovered::new_unchecked(CwTxEnvelope::from(tx), sender)
    };

    // The opening call can already read the FN-DSA key it stages.
    let app_hash = keccak256(b"offchain-order-hash");
    let eip_digest = eip1271_digest(DEFAULT_CHAIN_ID, sender, app_hash);
    let mut eip_sig = Vec::new();
    eip_sig.extend_from_slice(&1u16.to_be_bytes());
    eip_sig.extend_from_slice(
        &fndsa
            .sign(AA_CRYPTO_NAMESPACE, eip_digest.as_slice())
            .encode(),
    );
    let valid = IAccountManager::isValidSignatureCall {
        account: sender,
        hash: app_hash,
        signature: Bytes::from(eip_sig),
    };
    let opening = evm
        .transact(&make_tx(
            0,
            ACCOUNT_MANAGER_ADDRESS,
            valid.abi_encode().into(),
        ))
        .unwrap()
        .commit();
    assert!(opening.is_success());
    let magic = IAccountManager::isValidSignatureCall::abi_decode_returns(&opening.output).unwrap();
    assert_eq!(magic, EIP1271_MAGIC);
    let id = key_blob_id(&encode_key_blob(KeyType::FnDsa512Draft, &fndsa_pk).unwrap());
    let [(staged_id, blob)] = opening.ext.new_key_blobs.as_slice() else {
        panic!("opening deposits one key blob");
    };
    assert_eq!(*staged_id, id);

    // Publish the staged blob before simulating the next block's registered calls.
    evm.overlay_db_mut()
        .cache
        .contracts
        .insert(id, evm2::bytecode::Bytecode::new_legacy(blob.clone()));

    // Each precompile accepts a valid signature and clears the result for a changed digest.
    let mut nonce = 1;
    for (address, pk, sig) in [
        (FNDSA512_VERIFY_ADDRESS, &fndsa_pk, &fndsa_sig),
        (MLDSA65_VERIFY_ADDRESS, &mldsa_pk, &mldsa_sig),
    ] {
        for (hash, expected) in [(msg_hash, U256::ONE), (B256::ZERO, U256::ZERO)] {
            let input = build_probe_input(address, pk, hash, sig);
            let result = evm
                .transact(&make_tx(nonce, PRECOMPILE_PROBE, input))
                .unwrap()
                .commit();
            assert!(result.is_success());
            let word = evm
                .state_mut()
                .storage_slot(&PRECOMPILE_PROBE, U256::ZERO)
                .unwrap()
                .current();
            assert_eq!(word, expected, "verification at {address}");
            nonce += 1;
        }
    }

    // A registered FN-DSA owner reports its slot and PQ weight through the manager ABI.
    let auth = evm
        .transact(&make_tx(
            nonce,
            ACCOUNT_MANAGER_ADDRESS,
            IAccountManager::txAuthCall {}.abi_encode().into(),
        ))
        .unwrap()
        .commit();
    assert!(auth.is_success());
    let info = IAccountManager::txAuthCall::abi_decode_returns(&auth.output).unwrap();
    assert_eq!(info.role, TxAuthRole::FullAccess as u8);
    assert_eq!(info.keySlot, 1);
    assert!(info.isPq);
    assert_eq!(info.pqWeight, 1);
}

#[test]
fn four_validator_consensus_finalizes_pq_from_block_0_0x7a_transactions() {
    let carol_fn = FnDsaPrivateKey::<FnDsa512>::from_seed(777);
    let carol_fn_pk = Bytes::copy_from_slice(&carol_fn.public_key().encode());
    let spec = BootstrapSpec {
        salt: B256::repeat_byte(0xab),
        threshold: 1,
        keys: vec![BootstrapKey {
            key_type: KeyType::FnDsa512Draft as u8,
            pubkey: carol_fn_pk,
            weight: 1,
        }],
    };
    let carol = spec.compute_address();

    let mut tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: carol,
        auth_mode: AaAuthMode::BootstrapPq as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 1_500_000,
        to: TxKind::Call(RECEIVER),
        value: U256::from(99_999u64),
        data: Bytes::new(),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: spec.to_rlp_bytes(),
        signers: vec![AaSignerWitness {
            key_slot: 1,
            signature: Bytes::new(),
        }],
    };
    let digest = tx.signing_digest();
    tx.signers[0].signature = Bytes::copy_from_slice(
        &carol_fn
            .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
            .encode(),
    );
    let raw_tx = tx.encode_2718();

    let cfg = deterministic::Config::default().with_seed(9001);
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let presets: Vec<Ed25519Preset> = (1u64..=4)
            .map(|s| Ed25519Preset::new(ed25519::PrivateKey::from_seed(s)))
            .collect();
        let participants_vec: Vec<ed25519::PublicKey> =
            presets.iter().map(SchemeBuilder::name).collect();
        let participants = Set::try_from(participants_vec.clone()).unwrap();
        let n = u32::try_from(participants_vec.len()).unwrap();
        let forks = Forks::default();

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

        const LABELS: [&str; 4] = ["pq_0", "pq_1", "pq_2", "pq_3"];
        let quota = Quota::per_second(NZU32!(10_000));
        let strategy = context.strategy(NZUsize!(4));
        let mut rxs = Vec::new();
        let mut _handles = Vec::new();

        for (idx, preset) in presets.into_iter().enumerate() {
            let pk = preset.name();
            let ctrl = oracle.control(pk.clone());
            let evm_cfg = EvmConfig {
                partition_prefix: format!("pqaa-{idx}"),
                beneficiary: BENEFICIARY,
                forks: forks.clone(),
                genesis_alloc: BTreeMap::from([(
                    carol,
                    GenesisAccount {
                        balance: U256::from(100_000_000_000_000_000_000u128),
                        nonce: 0,
                        code: Bytes::new(),
                        storage: BTreeMap::new(),
                    },
                )]),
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
            node.submit_raw_tx(raw_tx.clone()).await.unwrap();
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
                .all(|blocks| blocks.len() >= 2 && blocks.iter().any(|b| !b.receipts.is_empty()))
            {
                break;
            }
        }

        let position = per_val[0]
            .iter()
            .position(|b| !b.receipts.is_empty())
            .expect("0x7a BootstrapPq tx finalized");
        let b_with_tx = &per_val[0][position];
        assert_eq!(b_with_tx.receipts[0].tx_type, TX_AA_NATIVE_TYPE);
        assert!(b_with_tx.receipts[0].status);
        let recv_bal = b_with_tx
            .diff
            .accounts
            .iter()
            .find(|a| a.address == RECEIVER)
            .map(|a| a.balance)
            .unwrap_or(U256::ZERO);
        assert_eq!(recv_bal, U256::from(99_999u64));

        for blocks in &per_val[1..] {
            let block = &blocks[position];
            assert_eq!(block.hash, b_with_tx.hash);
            assert_eq!(block.qmdb_roots, b_with_tx.qmdb_roots);
            assert_eq!(block.receipts, b_with_tx.receipts);
        }
    });
}
