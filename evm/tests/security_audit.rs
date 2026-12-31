//! Adversarial transactions, block replay, mempool admission and validator changes.

// Checking Send for the validator traverses three QMDBs and the simulated network.
#![recursion_limit = "256"]

use alloy_consensus::{
    SignableTransaction as _, Signed, TxEip1559, TxEnvelope, transaction::Recovered,
};
use alloy_eips::{
    eip2718::{Decodable2718 as _, Encodable2718 as _},
    eip2930::AccessList,
};
use alloy_primitives::{
    Address, B256, Bytes, Signature, TxKind, U256, address, aliases::U48, keccak256,
};
use alloy_sol_types::SolCall as _;
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_consensus::{
    simplex::{marshal::ancestry, types::Context},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{Digested, Digestible as _, Secret, Signer as _, ed25519};
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FnDsaPrivateKey};
use commonware_cryptography_ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey};
use commonware_evm::{
    BlockLimits, BuiltEvmNode, ChannelSink, Ed25519Preset, EvmBlock, EvmConfig, EvmNode,
    GenesisAccount, Mempool, MempoolConfig, MempoolError, OrchestratorConfig, OutboxEvent,
    SchemeBuilder, ValidatorNetwork, channels,
    consensus::EvmApplication,
    max_p2p_message_size,
    parallel::{BlockExecution, execute_parallel, execute_sequential},
    rules::{
        AA_CRYPTO_NAMESPACE, ACCOUNT_MANAGER_ADDRESS, AaAuthMode, AaSignerWitness,
        AdminValidatorPolicy, BootstrapKey, BootstrapSpec, CwBlockEnv, CwEvmTypes, CwTxEnvelope,
        DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT, DEFAULT_CHAIN_ID, EIP2935_HISTORY_ADDRESS,
        EIP2935_HISTORY_BYTECODE, FeePolicy, IAccountManager, IValidatorManager, KeyType,
        StakingPolicy as _, StaticCommitteePolicy, TxAaNative, TxAuthRole,
        VALIDATOR_PRECOMPILE_ADDRESS, ValidatorPeer,
        aa::{
            AccountMeta, EIP1271_INVALID, EIP1271_MAGIC, eip1271_digest, encode_key_blob,
            key_blob_id, pop_digest, slot_account_meta, slot_active_key_id, slot_key_meta,
            tx::{MAX_AA_SIGNERS, MAX_BOOTSTRAP_KEYS},
            verification::{Batch as SignatureBatch, Check},
            verify_signature,
            wots::{self, wallet::Wallet},
        },
        compute_merkle_root,
        tx::TX_AA_NATIVE_TYPE,
    },
    state::{EvmDatabases, EvmUnmerkleized, GenesisSnapshot, PreloadedDb, build_genesis_alloc},
    types::{AccountRecord, CodeBytes, block::Whole, state::account_key},
};
use commonware_glue::stateful::{
    Application as _, ExecutionError, Finality, Input, Proposed, db::DatabaseSet as _,
};
use commonware_p2p::{
    Manager as _,
    simulated::{Config as SimNetConfig, Link, Network},
};
use commonware_parallel::{Rayon, Sequential, Strategy as _, rayon::ThreadPoolBuilder};
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Strategizer as _, Supervisor as _, buffer::paged::CacheRef,
    deterministic,
};
use commonware_utils::{
    NZU16, NZU32, NZUsize,
    ordered::{Map, Set},
    probability::Probability,
};
use evm2::ethereum::TxEnvelope as Evm2TxEnvelope;
use k256::ecdsa::SigningKey;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

const BENEFICIARY: Address = address!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
const RECEIVER: Address = address!("2222222222222222222222222222222222222222");
const ECRECOVER_PROBE: Address = address!("7777777777777777777777777777777777777777");
const PRECOMPILE_PROBE: Address = address!("9999999999999999999999999999999999999999");
const CHASE_CONTRACT: Address = address!("c4a5e00000000000000000000000000000000001");

const RICH: u128 = 100_000_000_000_000_000_000;

fn secp_key(seed: u8) -> (SigningKey, Address) {
    let key = SigningKey::from_bytes(&[seed; 32].into()).expect("valid key");
    let vk = key.verifying_key().to_sec1_point(false);
    let addr = Address::from_slice(&keccak256(&vk.as_bytes()[1..])[12..]);
    (key, addr)
}

fn sign_secp_digest(key: &SigningKey, digest: B256) -> Signature {
    let (sig, recid) = key.sign_prehash_recoverable(digest.as_slice());
    let b = sig.to_bytes();
    Signature::new(
        U256::from_be_slice(&b[..32]),
        U256::from_be_slice(&b[32..64]),
        recid.is_y_odd(),
    )
}

fn eip1559(key: &SigningKey, nonce: u64, to: Address, gas_limit: u64, input: Bytes) -> Bytes {
    let tx = TxEip1559 {
        chain_id: DEFAULT_CHAIN_ID,
        nonce,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit,
        to: TxKind::Call(to),
        value: U256::ZERO,
        access_list: AccessList::default(),
        input,
    };
    let sig = sign_secp_digest(key, tx.signature_hash());
    let env = TxEnvelope::Eip1559(Signed::new_unchecked(tx, sig, B256::ZERO));
    let mut out = Vec::new();
    env.encode_2718(&mut out);
    Bytes::from(out)
}

fn decode_cw_tx(raw: &Bytes, sender: Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError> {
    if raw.first().copied() == Some(TX_AA_NATIVE_TYPE) {
        let tx = TxAaNative::decode_2718(raw).map_err(ExecutionError::Invalid)?;
        return Ok(Recovered::new_unchecked(CwTxEnvelope::from(tx), sender));
    }
    let mut slice = raw.as_ref();
    let env =
        TxEnvelope::decode_2718(&mut slice).map_err(|e| ExecutionError::Invalid(e.to_string()))?;
    let evm_tx = match env {
        TxEnvelope::Legacy(s) => Evm2TxEnvelope::Legacy(s.into_parts().0),
        TxEnvelope::Eip2930(s) => Evm2TxEnvelope::Eip2930(s.into_parts().0),
        TxEnvelope::Eip1559(s) => Evm2TxEnvelope::Eip1559(s.into_parts().0),
        TxEnvelope::Eip4844(_) => {
            return Err(ExecutionError::Invalid("EIP-4844 disabled".into()));
        }
        TxEnvelope::Eip7702(s) => Evm2TxEnvelope::Eip7702(s.into_parts().0.into()),
    };
    Ok(Recovered::new_unchecked(
        CwTxEnvelope::Ethereum(evm_tx),
        sender,
    ))
}

fn base_alloc() -> BTreeMap<Address, GenesisAccount> {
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
    alloc
}

fn fund(alloc: &mut BTreeMap<Address, GenesisAccount>, addr: Address) {
    alloc.insert(
        addr,
        GenesisAccount {
            balance: U256::from(RICH),
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
}

fn deploy(alloc: &mut BTreeMap<Address, GenesisAccount>, addr: Address, code: Vec<u8>) {
    alloc.insert(
        addr,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: Bytes::from(code),
            storage: BTreeMap::new(),
        },
    );
}

fn staking() -> StaticCommitteePolicy<ed25519::PublicKey> {
    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap())
}

fn propose(
    db: &PreloadedDb,
    height: u64,
    txs: &[(Bytes, Address)],
    drop_invalid: bool,
) -> Result<BlockExecution, ExecutionError> {
    execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking(),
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
}

fn follow(
    db: &PreloadedDb,
    height: u64,
    txs: &[(Bytes, Address)],
) -> Result<BlockExecution, ExecutionError> {
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
    execute_parallel(
        DEFAULT_CHAIN_ID,
        &staking(),
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &rayon,
        Arc::new(db.clone()),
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
}

fn add_full_access_key_calldata(
    account: Address,
    kt: KeyType,
    pubkey: &Bytes,
    valid_until: u64,
    sign_pop: impl Fn(B256) -> Bytes,
) -> (B256, Bytes) {
    let blob = encode_key_blob(kt, pubkey).unwrap();
    let id = key_blob_id(&blob);
    let pop = pop_digest(
        DEFAULT_CHAIN_ID,
        account,
        id,
        TxAuthRole::FullAccess as u8,
        1,
    );
    let call = IAccountManager::addFullAccessKeyCall {
        keyType: kt as u8,
        pubkey: pubkey.clone(),
        weight: 1,
        validAfter: U48::ZERO,
        validUntil: U48::from(valid_until),
        popSig: sign_pop(pop),
    }
    .abi_encode();
    (id, Bytes::from(call))
}

fn aa_registered_tx(
    sender: Address,
    nonce: u64,
    to: Address,
    gas_limit: u64,
    data: Bytes,
    slot: u16,
    sign: impl Fn(B256) -> Bytes,
) -> Bytes {
    let mut tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit,
        to: TxKind::Call(to),
        value: U256::ZERO,
        data,
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![AaSignerWitness {
            key_slot: slot,
            signature: Bytes::new(),
        }],
    };
    tx.signers[0].signature = sign(tx.signing_digest());
    tx.encode_2718()
}

fn precompile_probe_bytecode() -> Vec<u8> {
    vec![
        0x60, 0x02, 0x36, 0x03, 0x80, 0x60, 0x02, 0x60, 0x00, 0x37, 0x60, 0x00, 0x35, 0x60, 0xf0,
        0x1c, 0x60, 0x20, 0x61, 0x20, 0x00, 0x83, 0x60, 0x00, 0x84, 0x5a, 0xfa, 0x50, 0x61, 0x20,
        0x00, 0x51, 0x60, 0x00, 0x55, 0x00,
    ]
}

fn counted_signatures(signatures: &[(u16, &[u8])]) -> Vec<u8> {
    let mut encoded = vec![0, 0, signatures.len() as u8];
    for (slot, signature) in signatures {
        encoded.extend_from_slice(&slot.to_be_bytes());
        encoded.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        encoded.extend_from_slice(signature);
    }
    encoded
}

fn contract_signature(
    db: &PreloadedDb,
    relayer: (&SigningKey, Address),
    owner: Address,
    hash: B256,
    signature: Bytes,
) -> [u8; 4] {
    let call = IAccountManager::isValidSignatureCall {
        account: owner,
        hash,
        signature,
    };
    let mut data = vec![0x02, 0x01];
    data.extend(call.abi_encode());
    let raw = eip1559(relayer.0, 0, PRECOMPILE_PROBE, 500_000, data.into());
    let result = propose(db, 3, &[(raw, relayer.1)], false).unwrap();
    assert!(result.receipts[0].status);
    let word = storage_value(&result, PRECOMPILE_PROBE, U256::ZERO).unwrap();
    word.to_be_bytes::<32>()[..4].try_into().unwrap()
}

fn ecrecover_probe_bytecode() -> Vec<u8> {
    vec![
        0x36, 0x60, 0x00, 0x60, 0x00, 0x37, 0x60, 0x20, 0x60, 0x80, 0x36, 0x60, 0x00, 0x60, 0x01,
        0x5a, 0xfa, 0x50, 0x60, 0x80, 0x51, 0x60, 0x00, 0x55, 0x00,
    ]
}

fn storage_value(out: &BlockExecution, addr: Address, slot: U256) -> Option<U256> {
    out.diff
        .storage
        .iter()
        .find(|s| s.address == addr && s.slot == slot)
        .map(|s| s.value)
}

// ---------------------------------------------------------------------------------------------
// C1: key-blob consensus determinism across proposer & parallel followers.
// ---------------------------------------------------------------------------------------------

#[test]
fn c1a_same_new_key_blob_registered_twice_in_one_block_matches_proposer_and_follower() {
    let (alice_k, alice) = secp_key(0x11);
    let (bob_k, bob) = secp_key(0x22);
    let shared = ed25519::PrivateKey::from_seed(4242);
    let shared_pk = Bytes::copy_from_slice(&shared.public_key().encode());
    let sign_pop =
        |d: B256| Bytes::copy_from_slice(&shared.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode());

    let mut alloc = base_alloc();
    fund(&mut alloc, alice);
    fund(&mut alloc, bob);
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    let (_, call_a) =
        add_full_access_key_calldata(alice, KeyType::Ed25519, &shared_pk, 0, sign_pop);
    let (_, call_b) = add_full_access_key_calldata(bob, KeyType::Ed25519, &shared_pk, 0, sign_pop);
    let txs = vec![
        (
            eip1559(&alice_k, 0, ACCOUNT_MANAGER_ADDRESS, 500_000, call_a),
            alice,
        ),
        (
            eip1559(&bob_k, 0, ACCOUNT_MANAGER_ADDRESS, 500_000, call_b),
            bob,
        ),
    ];

    let p = propose(&db, 1, &txs, false).expect("honest proposer builds the block");
    assert!(p.receipts[0].status && p.receipts[1].status);
    let f = follow(&db, 1, &txs).expect("honest follower MUST accept honest proposer block");
    assert_eq!(f.diff, p.diff);
}

#[test]
fn c1b_is_valid_signature_on_intra_block_key_matches_proposer_and_follower() {
    let (alice_k, alice) = secp_key(0x11);
    let (bob_k, bob) = secp_key(0x22);
    let key = ed25519::PrivateKey::from_seed(777);
    let key_pk = Bytes::copy_from_slice(&key.public_key().encode());

    let mut alloc = base_alloc();
    fund(&mut alloc, alice);
    fund(&mut alloc, bob);
    deploy(&mut alloc, PRECOMPILE_PROBE, precompile_probe_bytecode());
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    let (_, add_call) = add_full_access_key_calldata(alice, KeyType::Ed25519, &key_pk, 0, |d| {
        Bytes::copy_from_slice(&key.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode())
    });

    let app_hash = keccak256(b"order");
    let digest = eip1271_digest(DEFAULT_CHAIN_ID, alice, app_hash);
    let mut sig = Vec::new();
    sig.extend_from_slice(&1u16.to_be_bytes());
    sig.extend_from_slice(&key.sign(AA_CRYPTO_NAMESPACE, digest.as_slice()).encode());
    let mut probe_input = vec![0x02, 0x01];
    probe_input.extend_from_slice(
        &IAccountManager::isValidSignatureCall {
            account: alice,
            hash: app_hash,
            signature: Bytes::from(sig),
        }
        .abi_encode(),
    );

    let txs = vec![
        (
            eip1559(&alice_k, 0, ACCOUNT_MANAGER_ADDRESS, 500_000, add_call),
            alice,
        ),
        (
            eip1559(
                &bob_k,
                0,
                PRECOMPILE_PROBE,
                300_000,
                Bytes::from(probe_input),
            ),
            bob,
        ),
    ];

    let p = propose(&db, 1, &txs, false).expect("honest proposer builds the block");
    assert!(p.receipts[0].status && p.receipts[1].status);
    let f = follow(&db, 1, &txs).expect("honest follower MUST match proposer");
    assert_eq!(f.diff, p.diff);
}

#[test]
fn c1c_dropped_bootstrap_tx_must_not_leave_stale_staged_key_blob_on_proposer() {
    let victim_key = FnDsaPrivateKey::<FnDsa512>::from_seed(901);
    let victim_pk = Bytes::copy_from_slice(&victim_key.public_key().encode());
    let key_id = key_blob_id(&encode_key_blob(KeyType::FnDsa512Draft, &victim_pk).unwrap());

    let spec_with_salt = |salt: u8| BootstrapSpec {
        salt: B256::repeat_byte(salt),
        threshold: 1,
        keys: vec![BootstrapKey {
            key_type: KeyType::FnDsa512Draft as u8,
            pubkey: victim_pk.clone(),
            weight: 1,
        }],
    };
    let bootstrap_tx = |spec: &BootstrapSpec, signature: Option<Bytes>| {
        let mut tx = TxAaNative {
            chain_id: DEFAULT_CHAIN_ID,
            sender: spec.compute_address(),
            auth_mode: AaAuthMode::BootstrapPq as u8,
            nonce_key: 0,
            nonce: 0,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
            gas_limit: 500_000,
            to: TxKind::Call(RECEIVER),
            value: U256::ZERO,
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
        tx.signers[0].signature = signature.unwrap_or_else(|| {
            Bytes::copy_from_slice(
                &victim_key
                    .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
                    .encode(),
            )
        });
        (tx.encode_2718(), tx.sender)
    };

    let victim_spec = spec_with_salt(0x01);
    let victim = victim_spec.compute_address();
    let victim_tx = bootstrap_tx(&victim_spec, None);
    let attacker_tx = bootstrap_tx(&spec_with_salt(0x02), Some(Bytes::from(vec![0u8; 64])));

    // Both senders can pay. Only the victim has signed the transaction.
    let mut alloc = base_alloc();
    fund(&mut alloc, victim);
    fund(&mut alloc, attacker_tx.1);
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let mempool = Mempool::new(MempoolConfig::default());
    assert!(
        mempool
            .submit_raw_tx_with_db(attacker_tx.0.clone(), &db, 0)
            .is_err()
    );
    assert!(
        mempool
            .submit_raw_tx_with_db(victim_tx.0.clone(), &db, 0)
            .is_ok()
    );

    let control = propose(&db, 1, std::slice::from_ref(&victim_tx), true).unwrap();
    assert!(control.receipts[0].status);
    assert!(control.diff.code.iter().any(|c| c.hash == key_id));

    // Even if an attacker tx is injected directly into the proposer batch, it must NOT poison
    // the victim's subsequent activation!
    let batch = vec![attacker_tx, victim_tx];
    let p = propose(&db, 1, &batch, true).unwrap();
    assert_eq!(p.included_raws.len(), 1);
    assert_eq!(p.gas_used, control.gas_used);
    assert!(p.diff.code.iter().any(|c| c.hash == key_id));

    let included: Vec<(Bytes, Address)> = p
        .included_raws
        .iter()
        .cloned()
        .zip(p.included_senders.iter().copied())
        .collect();
    let f = follow(&db, 1, &included).expect("follower accepts clean block");
    assert_eq!(f.diff, p.diff);
}

// ---------------------------------------------------------------------------------------------
// Revoked keys lose both transaction and contract signature authority.
// ---------------------------------------------------------------------------------------------

#[test]
fn replay_uses_the_parent_signer_set_after_revocation() {
    let (alice_k, alice) = secp_key(0x11);
    let (bob_k, bob) = secp_key(0x22);
    let alice_pq = FnDsaPrivateKey::<FnDsa512>::from_seed(101);
    let alice_pq_pk = Bytes::copy_from_slice(&alice_pq.public_key().encode());

    let mut alloc = base_alloc();
    fund(&mut alloc, alice);
    fund(&mut alloc, bob);
    deploy(&mut alloc, ECRECOVER_PROBE, ecrecover_probe_bytecode());
    deploy(&mut alloc, PRECOMPILE_PROBE, precompile_probe_bytecode());
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    // The manager verifies an untagged signature over its account-bound digest.
    let hash = keccak256(b"order");
    let digest = eip1271_digest(DEFAULT_CHAIN_ID, alice, hash);
    let signature = Bytes::copy_from_slice(&sign_secp_digest(&alice_k, digest).as_rsy());
    let verify = |state: &PreloadedDb| {
        contract_signature(state, (&bob_k, bob), alice, hash, signature.clone())
    };
    assert_eq!(verify(&db), EIP1271_MAGIC.0);

    let (_, add_call) =
        add_full_access_key_calldata(alice, KeyType::FnDsa512Draft, &alice_pq_pk, 0, |d| {
            Bytes::copy_from_slice(&alice_pq.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode())
        });
    let b1 = propose(
        &db,
        1,
        &[(
            eip1559(&alice_k, 0, ACCOUNT_MANAGER_ADDRESS, 800_000, add_call),
            alice,
        )],
        false,
    )
    .unwrap();
    assert!(b1.receipts[0].status);
    db.apply_diff(&b1.diff);
    let before_removal = db.clone();
    assert_eq!(verify(&before_removal), EIP1271_MAGIC.0);

    // Adding a second owner preserves the original Ethereum authority.
    let permit_hash = keccak256(b"ERC2612 permit(alice -> attacker, MAX_UINT)");
    let permit_sig = sign_secp_digest(&alice_k, permit_hash);
    let mut input = [0u8; 128];
    input[0..32].copy_from_slice(permit_hash.as_slice());
    input[63] = 27 + u8::from(permit_sig.v());
    input[64..96].copy_from_slice(&permit_sig.r().to_be_bytes::<32>());
    input[96..128].copy_from_slice(&permit_sig.s().to_be_bytes::<32>());
    let alice_word = U256::from_be_slice(alice.as_slice());
    let before_revocation = propose(
        &db,
        2,
        &[(
            eip1559(
                &bob_k,
                0,
                ECRECOVER_PROBE,
                100_000,
                Bytes::copy_from_slice(&input),
            ),
            bob,
        )],
        false,
    )
    .unwrap();
    assert_eq!(
        storage_value(&before_revocation, ECRECOVER_PROBE, U256::ZERO),
        Some(alice_word),
        "the original owner still has full access"
    );

    // Revoke the original owner with the registered PQ key.
    let revoke = aa_registered_tx(
        alice,
        1,
        ACCOUNT_MANAGER_ADDRESS,
        200_000,
        Bytes::from(IAccountManager::revokeKeyCall { slot: 0 }.abi_encode()),
        1,
        |d| Bytes::copy_from_slice(&alice_pq.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode()),
    );
    let b2 = propose(&db, 2, &[(revoke, alice)], false).unwrap();
    assert!(b2.receipts[0].status);
    db.apply_diff(&b2.diff);

    let txs = vec![(
        eip1559(
            &bob_k,
            0,
            ECRECOVER_PROBE,
            100_000,
            Bytes::copy_from_slice(&input),
        ),
        bob,
    )];

    // Both ways of checking the removed key must now fail.
    assert_eq!(verify(&db), EIP1271_INVALID.0);
    let honest = propose(&db, 3, &txs, false).unwrap();
    assert_ne!(
        storage_value(&honest, ECRECOVER_PROBE, U256::ZERO),
        Some(alice_word)
    );

    // Change only the parent. The original key works before revocation.
    let stale = follow(&before_removal, 3, &txs).unwrap();
    let live = follow(&db, 3, &txs).unwrap();
    assert_eq!(
        storage_value(&stale, ECRECOVER_PROBE, U256::ZERO),
        Some(alice_word)
    );
    assert_ne!(live.diff, stale.diff);
    assert_eq!(live.diff, honest.diff);
    assert_eq!(live.receipts, honest.receipts);
}

// ---------------------------------------------------------------------------------------------
// H2 / H3 / H4 / M6 / M8 / M12 unit-level security regressions.
// ---------------------------------------------------------------------------------------------

#[test]
fn h2_mempool_rejects_unauthenticated_0x7a_nonce_squatting() {
    let (victim_k, victim) = secp_key(0x33);
    let mut alloc = base_alloc();
    fund(&mut alloc, victim);
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let mempool = Mempool::new(MempoolConfig::default());

    let forged = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: victim,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 0,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) * 10,
        gas_limit: 100_000,
        to: TxKind::Call(RECEIVER),
        value: U256::ZERO,
        data: Bytes::new(),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![AaSignerWitness {
            key_slot: 1,
            signature: Bytes::from(vec![0u8; 64]),
        }],
    };
    assert!(
        mempool
            .submit_raw_tx_with_db(forged.encode_2718(), &db, 0)
            .is_err()
    );

    let genuine = eip1559(&victim_k, 0, RECEIVER, 21_000, Bytes::new());
    assert!(mempool.submit_raw_tx_with_db(genuine, &db, 0).is_ok());
}

#[test]
fn h3_signature_encodings_must_be_canonical() {
    let digest = keccak256(b"digest");

    let ed = ed25519::PrivateKey::from_seed(5);
    let mut sig = ed
        .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
        .encode()
        .to_vec();
    sig.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    assert!(verify_signature(KeyType::Ed25519, &ed.public_key().encode(), digest, &sig).is_err());

    let fnk = FnDsaPrivateKey::<FnDsa512>::from_seed(6);
    let mut sig = fnk
        .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
        .encode()
        .to_vec();
    sig.extend_from_slice(&[0u8; 1024]);
    assert!(
        verify_signature(
            KeyType::FnDsa512Draft,
            &fnk.public_key().encode(),
            digest,
            &sig
        )
        .is_err()
    );

    let mlk = MlDsaPrivateKey::<MlDsa65>::from_seed(7);
    let mut sig = mlk
        .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
        .encode()
        .to_vec();
    sig.extend_from_slice(&[0u8; 1024]);
    assert!(verify_signature(KeyType::MlDsa65, &mlk.public_key().encode(), digest, &sig).is_err());

    let mut pk = ed.public_key().encode().to_vec();
    pk.push(0x00);
    let sig = ed.sign(AA_CRYPTO_NAMESPACE, digest.as_slice()).encode();
    assert!(verify_signature(KeyType::Ed25519, &pk, digest, &sig).is_err());

    // secp256k1: ONLY v in {0, 1} is accepted; v in {27, 28} MUST be rejected!
    let (k, addr) = secp_key(0x55);
    let s = sign_secp_digest(&k, digest);
    let mut raw = [0u8; 65];
    raw[..32].copy_from_slice(&s.r().to_be_bytes::<32>());
    raw[32..64].copy_from_slice(&s.s().to_be_bytes::<32>());
    raw[64] = u8::from(s.v());
    assert!(verify_signature(KeyType::Secp256k1, addr.as_slice(), digest, &raw).is_ok());
    raw[64] += 27;
    assert!(verify_signature(KeyType::Secp256k1, addr.as_slice(), digest, &raw).is_err());
}

#[test]
fn a_quorum_must_survive_expiry_and_cannot_be_bypassed_by_slot_zero() {
    let (alice_k, alice) = secp_key(0x41);
    let k1 = FnDsaPrivateKey::<FnDsa512>::from_seed(10);
    let k1_pk = Bytes::copy_from_slice(&k1.public_key().encode());
    let k2 = FnDsaPrivateKey::<FnDsa512>::from_seed(11);
    let k2_pk = Bytes::copy_from_slice(&k2.public_key().encode());
    let (relayer_key, relayer) = secp_key(70);

    let mut alloc = base_alloc();
    fund(&mut alloc, alice);
    fund(&mut alloc, relayer);
    deploy(&mut alloc, PRECOMPILE_PROBE, precompile_probe_bytecode());
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    // The second signer has an expiration date.
    let (_, add_expiring) =
        add_full_access_key_calldata(alice, KeyType::FnDsa512Draft, &k1_pk, 1_800_000_000, |d| {
            Bytes::copy_from_slice(&k1.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode())
        });
    let edit = |nonce, data| {
        (
            eip1559(&alice_k, nonce, ACCOUNT_MANAGER_ADDRESS, 800_000, data),
            alice,
        )
    };
    apply_checked(&mut db, 1, &[edit(0, add_expiring)], &[true]);

    // It can sign now, but cannot become the only remaining owner.
    let remove_last_owner = aa_registered_tx(
        alice,
        1,
        ACCOUNT_MANAGER_ADDRESS,
        200_000,
        Bytes::from(IAccountManager::revokeKeyCall { slot: 0 }.abi_encode()),
        1,
        |d| Bytes::copy_from_slice(&k1.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode()),
    );
    apply_checked(&mut db, 2, &[(remove_last_owner, alice)], &[false]);

    // The Ethereum signer and a second unrestricted owner can meet threshold two.
    let (_, add_k2) = add_full_access_key_calldata(alice, KeyType::FnDsa512Draft, &k2_pk, 0, |d| {
        Bytes::copy_from_slice(&k2.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode())
    });
    let set_thresh =
        Bytes::from(IAccountManager::setThresholdCall { newThreshold: 2 }.abi_encode());
    apply_checked(
        &mut db,
        3,
        &[edit(2, add_k2), edit(3, set_thresh)],
        &[true, true],
    );

    // The original key alone no longer meets the threshold.
    let classical_bypass = eip1559(&alice_k, 4, RECEIVER, 21_000, Bytes::new());
    let b4 = propose(&db, 4, &[(classical_bypass, alice)], false);
    assert!(
        b4.is_err(),
        "the original owner cannot bypass the threshold"
    );

    // Contract signatures can include slot zero exactly once.
    let hash = keccak256(b"order");
    let digest = eip1271_digest(DEFAULT_CHAIN_ID, alice, hash);
    let first = sign_secp_digest(&alice_k, digest).as_rsy();
    let second = k2.sign(AA_CRYPTO_NAMESPACE, digest.as_slice()).encode();
    let verify =
        |sig: Vec<u8>| contract_signature(&db, (&relayer_key, relayer), alice, hash, sig.into());
    let signed = counted_signatures(&[(0, &first), (2, &second)]);
    assert_eq!(verify(signed.clone()), EIP1271_MAGIC.0);
    assert_eq!(verify(first.to_vec()), EIP1271_INVALID.0);
    assert_eq!(
        verify(counted_signatures(&[(0, &first), (0, &first)])),
        EIP1271_INVALID.0
    );
    assert_eq!(
        verify(signed[..signed.len() - 1].to_vec()),
        EIP1271_INVALID.0
    );
    assert_eq!(
        verify([signed.as_slice(), &[0]].concat()),
        EIP1271_INVALID.0
    );

    // The same two owners can co-sign a registered transaction.
    let mut tx = TxAaNative {
        auth_mode: AaAuthMode::Registered as u8,
        sender: alice,
        nonce: 4,
        signers: [0, 2]
            .into_iter()
            .map(|key_slot| AaSignerWitness {
                key_slot,
                signature: Bytes::new(),
            })
            .collect(),
        ..payment_call(RECEIVER)
    };
    let digest = tx.signing_digest();
    tx.signers[0].signature = Bytes::copy_from_slice(&sign_secp_digest(&alice_k, digest).as_rsy());
    tx.signers[1].signature =
        Bytes::copy_from_slice(&k2.sign(AA_CRYPTO_NAMESPACE, digest.as_slice()).encode());
    apply_checked(&mut db, 4, &[(tx.encode_2718(), alice)], &[true]);
}

#[test]
fn timed_keys_share_the_full_access_weight_limit() {
    let (key, owner) = secp_key(75);
    let extra = ed25519::PrivateKey::from_seed(75);
    let public = Bytes::copy_from_slice(&extra.public_key().encode());
    let id = key_blob_id(&encode_key_blob(KeyType::Ed25519, &public).unwrap());
    let mut alloc = base_alloc();
    fund(&mut alloc, owner);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    // All owners can co-sign before expiry. Their total must still fit in a u16.
    let add = |nonce, weight| {
        let proof = pop_digest(
            DEFAULT_CHAIN_ID,
            owner,
            id,
            TxAuthRole::FullAccess as u8,
            weight,
        );
        let call = IAccountManager::addFullAccessKeyCall {
            keyType: KeyType::Ed25519 as u8,
            pubkey: public.clone(),
            weight,
            validAfter: U48::ZERO,
            validUntil: U48::from(1_800_000_000u64),
            popSig: Bytes::copy_from_slice(
                &extra.sign(AA_CRYPTO_NAMESPACE, proof.as_slice()).encode(),
            ),
        };
        let raw = eip1559(
            &key,
            nonce,
            ACCOUNT_MANAGER_ADDRESS,
            500_000,
            call.abi_encode().into(),
        );
        (raw, owner)
    };
    apply_checked(
        &mut db,
        1,
        &[add(0, u16::MAX), add(1, u16::MAX - 1)],
        &[false, true],
    );
}

#[test]
fn an_owner_quorum_must_fit_in_one_transaction() {
    let (key, owner) = secp_key(65);
    let mut alloc = base_alloc();
    fund(&mut alloc, owner);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let edit = |nonce, input| {
        (
            eip1559(&key, nonce, ACCOUNT_MANAGER_ADDRESS, 500_000, input),
            owner,
        )
    };

    // The implicit owner already counts. Re-registering it must not add weight.
    let (_, duplicate) = add_full_access_key_calldata(
        owner,
        KeyType::Secp256k1,
        &Bytes::copy_from_slice(owner.as_slice()),
        0,
        |d| Bytes::copy_from_slice(&sign_secp_digest(&key, d).as_rsy()),
    );
    apply_checked(&mut db, 1, &[edit(0, duplicate)], &[false]);

    // The original key and sixteen other keys each have weight one.
    let mut calls = Vec::new();
    for n in 1..=MAX_AA_SIGNERS as u64 {
        let extra = ed25519::PrivateKey::from_seed(n);
        let public = Bytes::copy_from_slice(&extra.public_key().encode());
        let (_, add) = add_full_access_key_calldata(owner, KeyType::Ed25519, &public, 0, |d| {
            Bytes::copy_from_slice(&extra.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode())
        });
        calls.push(edit(n, add));
    }
    apply_checked(&mut db, 2, &calls, &[true; MAX_AA_SIGNERS]);

    // A threshold of seventeen would make every future owner edit impossible.
    let threshold = |new| {
        IAccountManager::setThresholdCall { newThreshold: new }
            .abi_encode()
            .into()
    };
    let limit = MAX_AA_SIGNERS as u16;
    let nonce = u64::from(limit) + 1;
    apply_checked(
        &mut db,
        3,
        &[
            edit(nonce, threshold(limit + 1)),
            edit(nonce + 1, threshold(limit)),
        ],
        &[false, true],
    );
}

#[test]
fn m8_and_m12_merkle_non_duplication_and_codec_conformance() {
    let a = keccak256(b"a");
    let b = keccak256(b"b");
    let c = keccak256(b"c");
    assert_ne!(
        compute_merkle_root(&[a, b, c]),
        compute_merkle_root(&[a, b, c, c]),
        "[a, b, c] and [a, b, c, c] must never share a Merkle root"
    );

    // Codec round-trip & determinism conformance for AccountRecord & CodeBytes.
    let rec = AccountRecord {
        nonce: 42,
        balance: U256::from(123_456_789u64),
        code_hash: keccak256(b"code"),
    };
    let enc = rec.encode();
    assert_eq!(AccountRecord::decode(Copying(enc.as_ref())).unwrap(), rec);
    let mut padded = enc.to_vec();
    padded.push(0x00);
    assert!(AccountRecord::decode(Copying(padded.as_slice())).is_err());

    let code = CodeBytes::new(Bytes::from_static(&[0x60, 0x00, 0x00])).unwrap();
    let cenc = code.encode();
    assert_eq!(CodeBytes::decode(Copying(cenc.as_ref())).unwrap(), code);
}

// ---------------------------------------------------------------------------------------------
// C3 & C4: Consensus-level liveness across deep SLOAD chains and multi-epoch transitions.
// ---------------------------------------------------------------------------------------------

struct ClusterReport {
    heights: Vec<u64>,
    tx_finalized: bool,
}

fn run_cluster(
    seed: u64,
    prefix: &'static str,
    alloc: BTreeMap<Address, GenesisAccount>,
    blocks_per_epoch: Option<u64>,
    late_tx: Option<Bytes>,
    target_height: u64,
    ticks: usize,
) -> ClusterReport {
    let cfg = deterministic::Config::default().with_seed(seed);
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

        const LABELS: [&str; 4] = ["sec_0", "sec_1", "sec_2", "sec_3"];
        let quota = Quota::per_second(NZU32!(10_000));
        let strategy = context.strategy(NZUsize!(4));
        let mut rxs = Vec::new();
        let mut nodes = Vec::new();
        let mut _handles = Vec::new();

        for (idx, preset) in presets.into_iter().enumerate() {
            let pk = preset.name();
            let ctrl = oracle.control(pk.clone());
            let mut evm_cfg = EvmConfig {
                partition_prefix: format!("{prefix}-{idx}"),
                beneficiary: BENEFICIARY,
                genesis_alloc: alloc.clone(),
                ..Default::default()
            };
            if let Some(bpe) = blocks_per_epoch {
                evm_cfg.blocks_per_epoch = bpe;
            }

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

            rxs.push(rx);
            nodes.push(node);
            _handles.push(handle);
        }

        let admission = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
        let mut heights = vec![0u64; 4];
        let mut tx_finalized = false;
        let mut submitted = false;
        for _ in 0..ticks {
            context.sleep(Duration::from_millis(50)).await;
            for (idx, rx) in rxs.iter_mut().enumerate() {
                while let Ok(OutboxEvent::Block(b)) = rx.try_recv() {
                    heights[idx] = heights[idx].max(b.number());
                    if !b.receipts.is_empty() {
                        tx_finalized = true;
                    }
                }
            }
            let min_h = *heights.iter().min().unwrap();
            if let Some(raw) = &late_tx
                && !submitted
                && min_h >= 2
            {
                for node in &nodes {
                    node.mempool()
                        .submit_raw_tx_with_db(raw.clone(), &admission, 0)
                        .unwrap();
                }
                submitted = true;
            }
            let done = if late_tx.is_some() {
                tx_finalized
            } else {
                min_h >= target_height
            };
            if done {
                break;
            }
        }

        ClusterReport {
            heights,
            tx_finalized,
        }
    })
}

fn chase_contract(depth: u8) -> GenesisAccount {
    // Follow the next storage key returned by each SLOAD.
    let code = vec![
        0x60, 0x01, 0x60, depth, 0x5b, 0x90, 0x54, 0x90, 0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x04,
        0x57, 0x00,
    ];
    GenesisAccount {
        nonce: 1,
        code: Bytes::from(code),
        storage: (1u64..=u64::from(depth))
            .map(|i| (U256::from(i), U256::from(i + 1)))
            .collect(),
        ..Default::default()
    }
}

fn run_chase(depth: u8, seed: u64, prefix: &'static str) -> ClusterReport {
    let (eve_k, eve) = secp_key(0x77);
    let mut alloc = BTreeMap::new();
    fund(&mut alloc, eve);
    alloc.insert(CHASE_CONTRACT, chase_contract(depth));
    let tx = eip1559(&eve_k, 0, CHASE_CONTRACT, 400_000, Bytes::new());
    run_cluster(seed, prefix, alloc, None, Some(tx), 0, 1_200)
}

#[test]
fn c3_dependent_sload_chain_of_80_finalizes_without_halting() {
    let report = run_chase(80, 4242, "chase80");
    assert!(
        report.tx_finalized,
        "80-deep dependent SLOAD chain must finalize cleanly; heights = {:?}",
        report.heights
    );
}

#[test]
fn c4_chain_finalizes_cleanly_across_multiple_epoch_boundaries() {
    let mut alloc = BTreeMap::new();
    fund(&mut alloc, secp_key(0x11).1);
    let report = run_cluster(7, "epoch", alloc, Some(4), None, 10, 600);
    assert!(
        report.heights.iter().all(|&h| h >= 10),
        "chain must finalize across epoch boundaries (blocks_per_epoch=4); heights = {:?}",
        report.heights
    );
}

#[test]
fn astra_admin_validator_50_fndsa_rotation_65_disjoint_and_u256_max_get_validator() {
    use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FnDsaKey};

    let (admin_k, admin) = secp_key(0x77);

    // Cross the first 64 members to exercise disjoint snapshot and live ID ranges.
    let initial: Vec<_> = (1u64..=65)
        .map(|s| {
            let name = FnDsaKey::<FnDsa512>::from_seed(s).public_key();
            let peer =
                ValidatorPeer::symmetric(name.clone(), ([127, 0, 0, 1], 4000 + s as u16).into());
            (name, peer)
        })
        .collect();
    let policy = AdminValidatorPolicy::new(admin, Map::try_from(initial).unwrap());
    let new_val = FnDsaKey::<FnDsa512>::from_seed(999).public_key();

    let mut alloc = base_alloc();
    fund(&mut alloc, admin);
    let mut val_storage = BTreeMap::new();
    for (addr, slot, val) in policy.genesis_storage().unwrap() {
        assert_eq!(addr, VALIDATOR_PRECOMPILE_ADDRESS);
        val_storage.insert(slot, val);
    }
    alloc.insert(
        VALIDATOR_PRECOMPILE_ADDRESS,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: Bytes::new(),
            storage: val_storage,
        },
    );
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    // 1. Add 66th FN-DSA-512 validator in a single tx under Osaka's 16,777,216 per-tx gas cap!
    let add_call = Bytes::from(
        ValidatorPeer::symmetric(new_val.clone(), ([127, 0, 0, 1], 4200).into())
            .registration(&new_val)
            .abi_encode(),
    );
    let tx_add = eip1559(
        &admin_k,
        0,
        VALIDATOR_PRECOMPILE_ADDRESS,
        16_000_000,
        add_call,
    );

    // 2. Call `getValidator(U256::MAX)` — MUST revert cleanly without panicking!
    let bad_get =
        Bytes::from(IValidatorManager::getValidatorCall { index: U256::MAX }.abi_encode());
    let tx_get_max = eip1559(&admin_k, 1, VALIDATOR_PRECOMPILE_ADDRESS, 200_000, bad_get);

    let out = execute_sequential(
        DEFAULT_CHAIN_ID,
        &policy,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &db,
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        30_000_000,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &[(tx_add, admin), (tx_get_max, admin)],
        false,
        decode_cw_tx,
    )
    .expect("65->66 FN-DSA-512 rotation + getValidator(U256::MAX) executes cleanly");

    assert!(
        out.receipts[0].status,
        "65-member FN-DSA-512 committee rotation must succeed well under Osaka 16.77M tx gas cap"
    );
    assert!(
        out.receipts[0].cumulative_gas_used < 5_000_000,
        "65-member FN-DSA snapshot + add should use < 5M gas, used {}",
        out.receipts[0].cumulative_gas_used
    );
    assert!(
        !out.receipts[1].status,
        "getValidator(U256::MAX) must revert cleanly instead of panicking"
    );
}

#[test]
fn validator_history_preserves_active_keys_through_sparse_and_pending_edits() {
    deterministic::Runner::default().start(|_| async move {
        // Begin with one name and a distinct handshake key.
        let (key, admin) = secp_key(47);
        let public = |seed| ed25519::PrivateKey::from_seed(seed).public_key();
        let name = public(1);
        let mut peer = ValidatorPeer::symmetric(public(10), ([127, 0, 0, 1], 4001).into());
        let genesis = Map::try_from([(name.clone(), peer.clone())]).unwrap();
        let policy = AdminValidatorPolicy::new(admin, genesis);
        let mut alloc = build_genesis_alloc(
            &base_alloc(),
            &policy.system_accounts(),
            &policy.genesis_storage().unwrap(),
        );
        fund(&mut alloc, admin);
        let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

        // Each edit is a block. Only the last key written in an epoch becomes active.
        let mut expected = BTreeMap::from([(0, public(10))]);
        for (nonce, (epoch, seed)) in [
            (0u64, 11),
            (1, 12),
            (2, 13),
            (3, 14),
            (4, 15),
            (4, 16),
            (8, 17),
            (10, 18),
            (10, 19),
            (11, 20),
            (12, 21),
        ]
        .into_iter()
        .enumerate()
        {
            // Submit the edit through the registry and apply its actual storage writes.
            let call = IValidatorManager::setNetworkKeyCall {
                name: Bytes::copy_from_slice(name.as_ref()),
                networkKey: Bytes::copy_from_slice(public(seed).as_ref()),
            };
            let nonce = nonce as u64;
            let tx = eip1559(
                &key,
                nonce,
                VALIDATOR_PRECOMPILE_ADDRESS,
                1_000_000,
                call.abi_encode().into(),
            );
            let block = execute_sequential(
                DEFAULT_CHAIN_ID,
                &policy,
                FeePolicy::BurnAll,
                &db,
                nonce + 1,
                B256::repeat_byte(1),
                1_700_000_001 + nonce,
                DEFAULT_BLOCK_GAS_LIMIT,
                DEFAULT_BASE_FEE,
                BENEFICIARY,
                CwBlockEnv {
                    epoch,
                    ..Default::default()
                },
                &[(tx, admin)],
                false,
                decode_cw_tx,
            )
            .unwrap();
            assert!(block.receipts[0].status);
            db.apply_diff(&block.diff);
            for write in block.diff.storage {
                alloc
                    .get_mut(&write.address)
                    .unwrap()
                    .storage
                    .insert(write.slot, write.value);
            }

            // The pending roster coexists with the four most recent active rosters.
            expected.insert(epoch + 1, public(seed));
            let snapshot = GenesisSnapshot(&alloc);
            for requested in epoch.saturating_sub(3)..=epoch + 1 {
                peer.network_key = expected.range(..=requested).next_back().unwrap().1.clone();
                let roster = policy.validators(requested, &snapshot).await.unwrap();
                assert_eq!(
                    roster,
                    Map::try_from([(name.clone(), peer.clone())]).unwrap()
                );
            }
            if epoch == 4 {
                assert!(policy.validators(0, &snapshot).await.is_err());
            }
        }
    });
}

#[test]
fn replay_reads_an_earlier_validator_registration_in_the_same_block() {
    // A later query reads the name and key registered by the first transaction.
    let (key, admin) = secp_key(47);
    let [first, second] = [41, 42].map(|i| ed25519::PrivateKey::from_seed(i).public_key());
    let peer = |name: &ed25519::PublicKey, port| {
        ValidatorPeer::symmetric(name.clone(), ([127, 0, 0, 1], port).into())
    };
    let policy = AdminValidatorPolicy::new(
        admin,
        Map::try_from([(first.clone(), peer(&first, 4001))]).unwrap(),
    );
    let mut alloc = build_genesis_alloc(
        &base_alloc(),
        &policy.system_accounts(),
        &policy.genesis_storage().unwrap(),
    );
    fund(&mut alloc, admin);
    let db = Arc::new(PreloadedDb::from_genesis_alloc(&alloc, Default::default()));
    let add = peer(&second, 4002).registration(&second);
    let read = IValidatorManager::getPeerCall {
        name: add.name.clone(),
    };
    let txs = [add.abi_encode(), read.abi_encode()]
        .into_iter()
        .enumerate()
        .map(|(i, data)| {
            (
                eip1559(
                    &key,
                    i as u64,
                    VALIDATOR_PRECOMPILE_ADDRESS,
                    1_000_000,
                    data.into(),
                ),
                admin,
            )
        })
        .collect::<Vec<_>>();
    let fee = FeePolicy::BurnAll;
    let parent = B256::repeat_byte(1);
    let output = execute_sequential(
        DEFAULT_CHAIN_ID,
        &policy,
        fee,
        &db,
        1,
        parent,
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        false,
        decode_cw_tx,
    )
    .unwrap();
    assert!(output.receipts.iter().all(|r| r.status));

    // The registry query depends on the preceding registration.
    let replay = execute_parallel(
        DEFAULT_CHAIN_ID,
        &policy,
        fee,
        &Sequential,
        db,
        1,
        parent,
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        decode_cw_tx,
    )
    .unwrap();
    assert_eq!(replay.receipts, output.receipts);
    assert_eq!(replay.diff, output.diff);
    assert_eq!(
        storage_value(&replay, VALIDATOR_PRECOMPILE_ADDRESS, U256::ONE),
        Some(U256::from(2)),
    );
}

#[test]
fn astra_mempool_enforces_max_tx_bytes_and_replacement_byte_cap() {
    use commonware_evm::{
        mempool::{Mempool, MempoolConfig, MempoolError, PoolTx},
        types::MAX_TX_BYTES,
    };

    let cfg = MempoolConfig {
        max_txs: 16,
        max_bytes: 2048,
        ..MempoolConfig::default()
    };
    let pool = Mempool::new(cfg);
    let sender = address!("0000000000000000000000000000000000001234");

    // A transaction larger than the per-transaction gas budget cannot enter the pool.
    let huge = PoolTx {
        raw: Bytes::from(vec![0xaa; MAX_TX_BYTES + 1]),
        hash: B256::repeat_byte(0x01),
        sender,
        nonce_key: 0,
        nonce: 0,
        value: U256::ZERO,
        gas_limit: 21_000,
        max_fee_per_gas: 10_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        tx_type: 2,
        relayed_sender: false,
        wots_key_id: None,
    };
    assert!(matches!(
        pool.insert_validated(huge),
        Err(MempoolError::InvalidEncoding(_))
    ));

    // 2. Same-nonce replacement that exceeds `max_bytes` is rejected when nothing cheaper exists.
    let base_tx = PoolTx {
        raw: Bytes::from(vec![0x11; 1500]),
        hash: B256::repeat_byte(0x02),
        sender,
        nonce_key: 0,
        nonce: 0,
        value: U256::ZERO,
        gas_limit: 21_000,
        max_fee_per_gas: 10_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        tx_type: 2,
        relayed_sender: false,
        wots_key_id: None,
    };
    pool.insert_validated(base_tx).expect("initial insert fits");

    let bloated_replacement = PoolTx {
        raw: Bytes::from(vec![0x22; 2200]),
        hash: B256::repeat_byte(0x03),
        sender,
        nonce_key: 0,
        nonce: 0,
        value: U256::ZERO,
        gas_limit: 21_000,
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 2_000_000_000,
        tx_type: 2,
        relayed_sender: false,
        wots_key_id: None,
    };
    assert!(matches!(
        pool.insert_validated(bloated_replacement),
        Err(MempoolError::Full)
    ));
    assert_eq!(pool.status(), (1, 1500));
}

#[test]
fn ethereum_and_pq_accounts_share_a_block() {
    // An ordinary EOA still works alongside a new PQ wallet years after genesis.
    let timestamp = 1_900_000_000;
    let (classical_k, classical_addr) = secp_key(0x88);
    let classical_tx = eip1559(
        &classical_k,
        0,
        address!("0000000000000000000000000000000000009999"),
        21_000,
        Bytes::new(),
    );
    let pool = Mempool::new(MempoolConfig::default());

    let mut alloc = base_alloc();
    fund(&mut alloc, classical_addr);
    let pq_signer = FnDsaPrivateKey::<FnDsa512>::from_seed(777);
    let pq_pk = Bytes::copy_from_slice(&pq_signer.public_key().encode());
    let spec = BootstrapSpec {
        salt: B256::repeat_byte(0x77),
        threshold: 1,
        keys: vec![BootstrapKey {
            key_type: KeyType::FnDsa512Draft as u8,
            weight: 1,
            pubkey: pq_pk,
        }],
    };
    let pq_addr = spec.compute_address();
    fund(&mut alloc, pq_addr);
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    // Activate a PQ account at the same height.
    let mut aa_tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: pq_addr,
        auth_mode: AaAuthMode::BootstrapPq as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 500_000,
        to: TxKind::Call(address!("0000000000000000000000000000000000009999")),
        value: U256::from(1234u64),
        data: Bytes::new(),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: spec.to_rlp_bytes(),
        signers: vec![AaSignerWitness {
            key_slot: 1,
            signature: Bytes::new(),
        }],
    };
    let digest = aa_tx.signing_digest();
    aa_tx.signers[0].signature = Bytes::copy_from_slice(
        &pq_signer
            .sign(commonware_evm_rules::AA_CRYPTO_NAMESPACE, digest.as_slice())
            .encode(),
    );
    let raw_pq_tx = aa_tx.encode_2718();
    pool.submit_raw_tx_with_db(classical_tx.clone(), &db, timestamp)
        .unwrap();
    pool.submit_raw_tx_with_db(raw_pq_tx.clone(), &db, timestamp)
        .unwrap();
    assert_eq!(
        pool.select_for_block(BlockLimits::default(), DEFAULT_BASE_FEE)
            .len(),
        2
    );
    let txs = [(classical_tx, classical_addr), (raw_pq_tx, pq_addr)];

    // The execution order and resulting state must agree on every validator.

    let proposer_out = execute_sequential(
        DEFAULT_CHAIN_ID,
        &staking(),
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &db,
        1,
        B256::repeat_byte(0x01),
        timestamp,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        false,
        decode_cw_tx,
    )
    .expect("mixed block");
    assert_eq!(proposer_out.receipts.len(), 2);
    assert!(proposer_out.receipts.iter().all(|receipt| receipt.status));

    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon");
    let follower_out = execute_parallel(
        DEFAULT_CHAIN_ID,
        &staking(),
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &rayon,
        Arc::new(db),
        1,
        B256::repeat_byte(0x01),
        timestamp,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &txs,
        decode_cw_tx,
    )
    .expect("parallel replay");
    assert_eq!(follower_out.diff, proposer_out.diff);
}

#[test]
fn a_pq_account_starts_without_slot_zero_and_can_change_algorithms() {
    // The owner funds an address derived solely from a PQ public key.
    let pq = FnDsaPrivateKey::<FnDsa512>::from_seed(345);
    let spec = BootstrapSpec {
        salt: B256::repeat_byte(0x63),
        threshold: 1,
        keys: vec![BootstrapKey {
            key_type: KeyType::FnDsa512Draft as u8,
            weight: 1,
            pubkey: Bytes::copy_from_slice(&pq.public_key().encode()),
        }],
    };
    let owner = spec.compute_address();
    let mut alloc = base_alloc();
    fund(&mut alloc, owner);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let sign_pq =
        |d: B256| Bytes::copy_from_slice(&pq.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode());

    // First use creates exactly the signer set committed by the address.
    let mut tx = TxAaNative {
        sender: owner,
        auth_mode: AaAuthMode::BootstrapPq as u8,
        bootstrap_spec: spec.to_rlp_bytes(),
        signers: vec![AaSignerWitness {
            key_slot: 1,
            signature: Bytes::new(),
        }],
        ..payment_call(RECEIVER)
    };
    tx.signers[0].signature = sign_pq(tx.signing_digest());
    apply_checked(&mut db, 1, &[(tx.encode_2718(), owner)], &[true]);
    assert!(
        !db.storage
            .contains_key(&(ACCOUNT_MANAGER_ADDRESS, slot_key_meta(owner, 0)))
    );
    let meta =
        AccountMeta::decode_word(db.storage[&(ACCOUNT_MANAGER_ADDRESS, slot_account_meta(owner))]);
    assert!(meta.aa_enabled);
    assert_eq!(
        (meta.threshold, meta.active_full_count, meta.next_slot),
        (1, 1, 2)
    );
    assert!(propose(&db, 2, &[(tx.encode_2718(), owner)], false).is_err());

    // The only owner cannot disappear, but can rotate to a non-PQ key.
    let key = ed25519::PrivateKey::from_seed(346);
    let public = Bytes::copy_from_slice(&key.public_key().encode());
    let id = key_blob_id(&encode_key_blob(KeyType::Ed25519, &public).unwrap());
    let proof = pop_digest(DEFAULT_CHAIN_ID, owner, id, TxAuthRole::FullAccess as u8, 1);
    let sign =
        |d: B256| Bytes::copy_from_slice(&key.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode());
    let rotate = IAccountManager::rotateKeyCall {
        slot: 1,
        newKeyType: KeyType::Ed25519 as u8,
        newPubkey: public,
        popSig: sign(proof),
    };
    let edit = |nonce, data| {
        (
            aa_registered_tx(
                owner,
                nonce,
                ACCOUNT_MANAGER_ADDRESS,
                500_000,
                data,
                1,
                sign_pq,
            ),
            owner,
        )
    };
    let remove = IAccountManager::revokeKeyCall { slot: 1 }
        .abi_encode()
        .into();
    apply_checked(
        &mut db,
        2,
        &[edit(1, remove), edit(2, rotate.abi_encode().into())],
        &[false, true],
    );

    // Only the replacement signs for the same address.
    let old = aa_registered_tx(owner, 3, RECEIVER, 500_000, Bytes::new(), 1, sign_pq);
    let new = aa_registered_tx(owner, 3, RECEIVER, 500_000, Bytes::new(), 1, sign);
    let pool = Mempool::new(MempoolConfig::default());
    assert!(pool.submit_raw_tx_with_db(old, &db, 0).is_err());
    pool.submit_raw_tx_with_db(new.clone(), &db, 0).unwrap();
    apply_checked(&mut db, 3, &[(new, owner)], &[true]);
}

#[test]
fn mempool_per_sender_limit() {
    use commonware_evm::mempool::{Mempool, MempoolConfig, MempoolError, PoolTx};
    use std::sync::Barrier;

    // Concurrent submissions share the same sender quota.
    let pool = Arc::new(Mempool::new(MempoolConfig {
        max_txs: 64,
        max_txs_per_sender: 4,
        max_bytes: 64 * 1024,
        ..MempoolConfig::default()
    }));
    let sender = address!("000000000000000000000000000000000000beef");
    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for tid in 0..threads {
        let pool = Arc::clone(&pool);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let mut accepted = 0usize;
            for step in 0..8usize {
                let nonce = (tid * 8 + step) as u64;
                let mut hash = [0u8; 32];
                hash[0] = tid as u8;
                hash[1] = step as u8;
                let tx = PoolTx {
                    raw: Bytes::from(vec![0x7a; 100]),
                    hash: B256::from(hash),
                    sender,
                    nonce_key: 0,
                    nonce,
                    value: U256::ZERO,
                    gas_limit: 21_000,
                    max_fee_per_gas: 10_000_000_000,
                    max_priority_fee_per_gas: 1_000_000_000,
                    tx_type: 0x7a,
                    relayed_sender: false,
                    wots_key_id: None,
                };
                match pool.insert_validated(tx) {
                    Ok(_) => accepted += 1,
                    Err(MempoolError::SenderLimit) => {}
                    Err(other) => panic!("unexpected mempool error: {other:?}"),
                }
            }
            accepted
        }));
    }
    let total_accepted: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(total_accepted, 4);
    assert_eq!(pool.status(), (4, 400));
}

#[test]
fn bootstrap_admin_rotates_validators_without_classical_tx() {
    let admin_signer = FnDsaPrivateKey::<FnDsa512>::from_seed(555);
    let admin_pk = Bytes::copy_from_slice(&admin_signer.public_key().encode());
    let admin_spec = BootstrapSpec {
        salt: B256::repeat_byte(0x55),
        threshold: 1,
        keys: vec![BootstrapKey {
            key_type: KeyType::FnDsa512Draft as u8,
            weight: 1,
            pubkey: admin_pk,
        }],
    };
    let admin_addr = admin_spec.compute_address();
    let initial_val = FnDsaPrivateKey::<FnDsa512>::from_seed(1).public_key();
    let peer = ValidatorPeer::symmetric(initial_val.clone(), ([127, 0, 0, 1], 4100).into());
    let policy = AdminValidatorPolicy::from_bootstrap_spec(
        &admin_spec,
        Map::try_from([(initial_val, peer)]).unwrap(),
    );
    let new_val = FnDsaPrivateKey::<FnDsa512>::from_seed(2).public_key();

    let mut alloc = base_alloc();
    fund(&mut alloc, admin_addr);
    let mut val_storage = BTreeMap::new();
    for (addr, slot, val) in policy.genesis_storage().unwrap() {
        assert_eq!(addr, VALIDATOR_PRECOMPILE_ADDRESS);
        val_storage.insert(slot, val);
    }
    alloc.insert(
        VALIDATOR_PRECOMPILE_ADDRESS,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: Bytes::new(),
            storage: val_storage,
        },
    );
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    let add_call = Bytes::from(
        ValidatorPeer::symmetric(new_val.clone(), ([127, 0, 0, 1], 4200).into())
            .registration(&new_val)
            .abi_encode(),
    );
    let mut aa_tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: admin_addr,
        auth_mode: AaAuthMode::BootstrapPq as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 2_000_000,
        to: TxKind::Call(VALIDATOR_PRECOMPILE_ADDRESS),
        value: U256::ZERO,
        data: add_call,
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: admin_spec.to_rlp_bytes(),
        signers: vec![AaSignerWitness {
            key_slot: 1,
            signature: Bytes::new(),
        }],
    };
    let digest = aa_tx.signing_digest();
    aa_tx.signers[0].signature = Bytes::copy_from_slice(
        &admin_signer
            .sign(commonware_evm_rules::AA_CRYPTO_NAMESPACE, digest.as_slice())
            .encode(),
    );
    let raw_tx = aa_tx.encode_2718();

    // Execute the admin call on the proposer and replay it with the recorded accesses.
    let proposer_out = execute_sequential(
        DEFAULT_CHAIN_ID,
        &policy,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        &db,
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        Default::default(),
        &[(raw_tx.clone(), admin_addr)],
        false,
        decode_cw_tx,
    )
    .expect("bootstrap admin rotates validators");
    assert!(
        proposer_out.receipts[0].status,
        "the admin can add a validator on its first transaction"
    );

    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon");
    let follower_out = execute_parallel(
        DEFAULT_CHAIN_ID,
        &policy,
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
        &[(raw_tx, admin_addr)],
        decode_cw_tx,
    )
    .expect("parallel follower matches proposer bit-for-bit");
    assert_eq!(follower_out.diff, proposer_out.diff);
}

fn payment_call(target: Address) -> TxAaNative {
    TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: Address::ZERO,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1,
        gas_limit: 500_000,
        to: TxKind::Call(target),
        value: U256::from(17),
        data: Bytes::new(),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: Vec::new(),
    }
}

fn native_payment(wallet: &Wallet, target: Address, nonce: u64) -> TxAaNative {
    let call = TxAaNative {
        nonce,
        ..payment_call(target)
    };
    wallet.payment(call, 1, nonce, |_| true).unwrap()
}

#[cfg(feature = "submission")]
mod submission {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use commonware_evm::{
        NodeHandle,
        node::StateReader,
        submission::{VerifiedByRelay, relay},
    };
    use commonware_utils::sync::Mutex;
    use tower_service::Service as _;

    fn request(raw: Bytes) -> Request<Body> {
        Request::post("/v1/transactions")
            .body(Body::from(raw.0))
            .unwrap()
    }

    fn checked(raw: Bytes, proof: VerifiedByRelay) -> Request<Body> {
        let mut req = request(raw);
        req.extensions_mut().insert(proof);
        req
    }

    type Node = NodeHandle<deterministic::Context, Sequential>;

    async fn validator(
        context: &deterministic::Context,
        alloc: BTreeMap<Address, GenesisAccount>,
    ) -> (App, Digested<Block>, Databases, Node) {
        let built = proposer(context, alloc, DEFAULT_BLOCK_GAS_LIMIT).await;
        let mut app = built.application;
        let genesis = Digested::compute(app.genesis().await, &Sequential).await;
        let db = Databases::init(context.child("db"), built.db_config, None).await;
        let node = Node::new(
            built.mempool,
            built.finalized_height,
            StateReader::new(
                Arc::new(Mutex::new(Some(db.readers()))),
                genesis.inner().eth_hash(),
            ),
        );
        (app, genesis, db, node)
    }

    async fn apply(
        context: &deterministic::Context,
        app: &mut App,
        db: Databases,
        proposal: Proposed<App, deterministic::Context>,
    ) -> (Databases, Digested<Block>) {
        let block = proposal.block;
        let captured = app
            .capture(
                (context.child("capture"), block.inner().context.clone()),
                &block,
                &proposal.merkleized,
                db.readers(),
            )
            .await;
        let db = Box::pin(db.apply(proposal.merkleized)).await;
        app.finalized(
            (context.child("applied"), block.inner().context.clone()),
            &block,
            captured,
            db.readers(),
        )
        .await;
        (db, block)
    }

    #[test]
    fn admission_follows_the_pending_parent_and_waits_through_apply() {
        deterministic::Runner::default().start(|context| async move {
            // The first two payments reserve the available balance exactly.
            // After execution, the balance reflects the transfer and actual gas charge.
            let wallet = Wallet::native(&Secret::new([76; 32]), DEFAULT_CHAIN_ID);
            let mut alloc = BTreeMap::new();
            let payment = payment_call(RECEIVER);
            let cost =
                U256::from(payment.gas_limit) * U256::from(payment.max_fee_per_gas) + payment.value;
            alloc.insert(
                wallet.address(),
                GenesisAccount {
                    balance: cost * U256::from(2),
                    ..Default::default()
                },
            );
            let [first, next, third] =
                [0, 1, 2].map(|nonce| native_payment(&wallet, RECEIVER, nonce).encode_2718());
            let (mut app, genesis, db, node) = validator(&context, alloc).await;
            let (mut relay, _worker) = relay(context.child("ingress"), &node, Sequential);

            // The second payment fits only if admission excludes the first
            // reservation from its parent's already debited balance.
            assert_eq!(
                relay.call(request(first.clone())).await.unwrap().status(),
                StatusCode::OK
            );
            let proposal = build_next(
                &context,
                &app,
                &genesis,
                Databases::new_batches(&db.readers()).await.unwrap(),
            )
            .await;
            assert_eq!(
                proposal.block.inner().transactions,
                std::slice::from_ref(&first)
            );
            assert_eq!(node.finalized_height(), 0);
            assert_eq!(
                relay.call(request(next.clone())).await.unwrap().status(),
                StatusCode::OK
            );
            assert_eq!(node.mempool().pool_status().0, 2);
            assert_eq!(
                node.submit_raw_tx(third.clone()).await,
                Err(MempoolError::InsufficientFunds)
            );

            // A child starts at nonce one. A sibling can still include both.
            let child = build_next(
                &context,
                &app,
                &proposal.block,
                Databases::fork_batches(&proposal.merkleized),
            )
            .await;
            assert_eq!(
                child.block.inner().transactions,
                std::slice::from_ref(&next)
            );
            let sibling = build_next(
                &context,
                &app,
                &genesis,
                Databases::new_batches(&db.readers()).await.unwrap(),
            )
            .await;
            assert_eq!(
                sibling.block.inner().transactions,
                [first.clone(), next.clone()]
            );

            // A request inside apply waits for one coherent view. The child
            // remains forkable after its parent becomes the applied block.
            let block = proposal.block;
            let captured = app
                .capture(
                    (context.child("capture"), block.inner().context.clone()),
                    &block,
                    &proposal.merkleized,
                    db.readers(),
                )
                .await;
            let mut during = std::pin::pin!(node.submit_raw_tx(third.clone()));
            assert!(futures::poll!(&mut during).is_pending());
            let db = Box::pin(db.apply(proposal.merkleized)).await;
            assert!(futures::poll!(&mut during).is_pending());
            app.finalized(
                (context.child("applied"), block.inner().context.clone()),
                &block,
                captured,
                db.readers(),
            )
            .await;
            assert_eq!(during.await.unwrap(), keccak256(&third));
            assert_eq!(node.finalized_height(), 1);
            assert_eq!(node.mempool().pool_status().0, 2);
            assert_eq!(
                relay.call(request(next)).await.unwrap().status(),
                StatusCode::OK
            );
            assert_eq!(
                relay.call(request(first)).await.unwrap().status(),
                StatusCode::CONFLICT
            );

            // No external indexer runs in this test.
            let grandchild = build_next(
                &context,
                &app,
                &child.block,
                Databases::fork_batches(&child.merkleized),
            )
            .await;
            assert_eq!(grandchild.block.inner().transactions, [third]);
        });
    }

    #[test]
    fn submission_relay_checks_signed_bytes_against_the_current_snapshot() {
        deterministic::Runner::default().start(|context| async move {
            // Submitting the opening returns the hash of the stored transaction.
            let wallet = Wallet::native(&Secret::new([37; 32]), DEFAULT_CHAIN_ID);
            let mut alloc = base_alloc();
            fund(&mut alloc, wallet.address());
            let raw = wallet
                .payment(payment_call(RECEIVER), 1, 0, |_| true)
                .unwrap()
                .encode_2718();
            let hash = keccak256(&raw);
            let built = proposer(&context, alloc, DEFAULT_BLOCK_GAS_LIMIT).await;
            let db = Databases::init(context.child("db"), built.db_config, None).await;
            let slot = Arc::new(Mutex::new(None));
            let node = Node::new(
                built.mempool,
                built.finalized_height,
                StateReader::new(slot.clone(), B256::ZERO),
            );
            let (mut router, _worker) = relay(context.child("ingress"), &node, Sequential);

            // No database has been handed to the validator during initial sync.
            let reply = router.call(request(raw.clone())).await.unwrap();
            assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(node.mempool().pool_status().0, 0);
            *slot.lock() = Some(db.readers());

            // An altered signature cannot reserve the nonce.
            let mut forged = raw.to_vec();
            *forged.last_mut().unwrap() ^= 1;
            let mut spoofed = request(forged.into());
            spoofed
                .headers_mut()
                .insert("x-verified-by-relay", "true".parse().unwrap());
            let reply = router.call(spoofed).await.unwrap();
            assert_eq!(reply.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(node.mempool().pool_status().0, 0);

            // A repeated delivery returns the original hash and reserves no more funds.
            for _ in 0..2 {
                let reply = router.call(request(raw.clone())).await.unwrap();
                assert_eq!(reply.status(), StatusCode::OK);
                assert_eq!(
                    to_bytes(reply.into_body(), 32).await.unwrap().as_ref(),
                    hash.as_slice()
                );
                assert_eq!(node.mempool().pending_tx(hash).unwrap().raw, raw);
                assert_eq!(node.mempool().pool_status().0, 1);
            }
        });
    }

    fn registration(owner: Address) -> (Bytes, impl Fn(u64) -> Bytes) {
        let extra = ed25519::PrivateKey::from_seed(77);
        let public = Bytes::copy_from_slice(&extra.public_key().encode());
        let sign = move |digest: B256| {
            Bytes::copy_from_slice(&extra.sign(AA_CRYPTO_NAMESPACE, digest.as_slice()).encode())
        };
        let (_, add) = add_full_access_key_calldata(owner, KeyType::Ed25519, &public, 0, &sign);
        (add, move |nonce| {
            aa_registered_tx(owner, nonce, RECEIVER, 200_000, Bytes::new(), 1, &sign)
        })
    }

    #[test]
    fn admission_uses_only_the_selected_branch_for_registered_keys() {
        deterministic::Runner::default().start(|context| async move {
            // Only A installs the key. A later round builds B on genesis.
            //
            //   genesis --+-- A1 (register) --> A2 (use)
            //             +-- B1 (transfer)
            let (key, owner) = secp_key(97);
            let (add, signed) = registration(owner);
            let mut alloc = BTreeMap::new();
            fund(&mut alloc, owner);
            let remote = proposer(&context.child("remote"), alloc.clone(), DEFAULT_BLOCK_GAS_LIMIT).await;
            let (mut app, genesis, db, node) = validator(&context, alloc).await;
            let unregistered = |result| assert!(matches!(result,
                Err(MempoolError::InvalidTransaction(reason)) if reason.contains("AA not enabled")
            ));

            // A queued registration has no authority. Its executed block has
            // both the manager slot and the public key in the pending QMDBs.
            node.submit_raw_tx(eip1559(&key, 0, ACCOUNT_MANAGER_ADDRESS, 500_000, add)).await.unwrap();
            unregistered(node.submit_raw_tx(signed(1)).await);
            let a = build_next(&context, &app, &genesis, Databases::new_batches(&db.readers()).await.unwrap()).await;
            node.submit_raw_tx(signed(1)).await.unwrap();
            let child = build_next(&context, &app, &a.block, Databases::fork_batches(&a.merkleized)).await;
            assert_eq!(child.block.inner().transactions, [signed(1)]);
            assert_eq!(node.finalized_height(), 0);

            // A follower switches to the more recent round even though A is taller.
            let snapshot = PreloadedDb::from_genesis_alloc(app.genesis_alloc(), Default::default());
            let transfer = eip1559(&key, 0, RECEIVER, 60_000, Bytes::new());
            remote.mempool.submit_raw_tx_with_db(transfer.clone(), &snapshot, 0).unwrap();
            let mut b = build_at_view(&context, &remote.application, &genesis,
                Databases::new_batches(&db.readers()).await.unwrap(), View::new(3)).await;
            assert_eq!(b.block.inner().transactions, [transfer]);
            b.merkleized = Box::pin(app.process(
                (context.child("receive"), b.block.inner().context.clone()),
                ancestry::from_iter([
                    b.block.clone(),
                    genesis,
                ]),
                Databases::new_batches(&db.readers()).await.unwrap(),
                Finality::Candidate,
            )).await.unwrap().unwrap();
            unregistered(node.submit_raw_tx(signed(2)).await);
            assert_eq!(node.mempool().pool_status().0, 2);

            // After B1 finalizes, cached A2 has the right height but the wrong
            // parent digest. Only finalizing the rejection retires A's payment.
            let (db, b) = apply(&context, &mut app, db, b).await;
            unregistered(node.submit_raw_tx(signed(2)).await);
            let b2 = build_next(&context, &app, &b, Databases::new_batches(&db.readers()).await.unwrap()).await;
            assert!(b2.block.inner().transactions.is_empty());
            assert!(node.mempool().pending_tx(keccak256(signed(1))).is_some());
            let _ = apply(&context, &mut app, db, b2).await;
            assert_eq!(node.mempool().pool_status().0, 0);
        });
    }

    #[test]
    fn admission_can_extend_an_opening_before_either_payment_executes() {
        deterministic::Runner::default().start(|context| async move {
            // Materialize genesis first so admission must load individual slots.
            let wallet = Wallet::native(&Secret::new([94; 32]), DEFAULT_CHAIN_ID);
            let mut alloc = BTreeMap::new();
            fund(&mut alloc, wallet.address());
            let (mut app, genesis, db, node) = validator(&context, alloc).await;
            let empty = build_next(
                &context,
                &app,
                &genesis,
                Databases::new_batches(&db.readers()).await.unwrap(),
            )
            .await;
            let (db, block) = apply(&context, &mut app, db, empty).await;

            // The second submission sees only the first payment in the pool.
            let raws = [0, 1].map(|nonce| native_payment(&wallet, RECEIVER, nonce).encode_2718());
            for raw in &raws {
                assert_eq!(node.submit_raw_tx(raw.clone()).await, Ok(keccak256(raw)));
            }
            let next = build_next(
                &context,
                &app,
                &block,
                Databases::new_batches(&db.readers()).await.unwrap(),
            )
            .await;
            assert_eq!(next.block.inner().transactions, raws);
            let _ = apply(&context, &mut app, db, next).await;
            assert_eq!(node.mempool().pool_status().0, 0);
        });
    }

    #[test]
    fn submission_does_not_treat_a_malformed_witness_as_missing_state() {
        deterministic::Runner::default().start(|context| async move {
            // A native account has no implicit Ethereum owner in slot zero.
            let wallet = Wallet::native(&Secret::new([95; 32]), DEFAULT_CHAIN_ID);
            let mut alloc = BTreeMap::new();
            fund(&mut alloc, wallet.address());
            let (mut app, genesis, db, node) = validator(&context, alloc).await;
            node.submit_raw_tx(native_payment(&wallet, RECEIVER, 0).encode_2718())
                .await
                .unwrap();
            let opening = build_next(
                &context,
                &app,
                &genesis,
                Databases::new_batches(&db.readers()).await.unwrap(),
            )
            .await;
            let (_db, _) = apply(&context, &mut app, db, opening).await;

            // Witness length alone cannot select the WOTS+C storage reads.
            let mut wrong = native_payment(&wallet, RECEIVER, 1);
            wrong.auth_mode = AaAuthMode::ImplicitSecp256k1 as u8;
            wrong.signers[0].key_slot = 0;
            let (mut ingress, _worker) = relay(context.child("relay"), &node, Sequential);
            let response = ingress.call(request(wrong.encode_2718())).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

            // A nonzero nonce key cannot select a session in implicit mode.
            wrong.nonce_key = 1;
            let response = ingress.call(request(wrong.encode_2718())).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(node.mempool().pool_status().0, 0);
        });
    }

    #[test]
    fn a_confirmed_wots_session_rotation_releases_the_old_bid() {
        deterministic::Runner::default().start(|context| async move {
            // The owner manages slot 1. The session has its own nonce.
            let (key, owner) = secp_key(99);
            let wallet = |i| Wallet::registered(&Secret::new([75; 32]), DEFAULT_CHAIN_ID, owner, i);
            let old_key = wallet(0);
            let new_key = wallet(1);
            let mut alloc = BTreeMap::new();
            fund(&mut alloc, owner);
            let (mut app, genesis, db, node) = validator(&context, alloc).await;
            let add = IAccountManager::addFunctionCallKeyCall {
                keyType: KeyType::WotsC as u8,
                pubkey: old_key.public_key(),
                target: RECEIVER,
                selectors: vec![[1, 2, 3, 4].into()],
                allowance: U256::from(RICH),
                validAfter: U48::ZERO,
                validUntil: U48::ZERO,
                popSig: old_key
                    .proof(TxAuthRole::FunctionCall, 0, |_| true)
                    .unwrap(),
            };
            let first = eip1559(
                &key,
                0,
                ACCOUNT_MANAGER_ADDRESS,
                1_500_000,
                add.abi_encode().into(),
            );
            let mut snapshot =
                PreloadedDb::from_genesis_alloc(app.genesis_alloc(), Default::default());
            apply_checked(&mut snapshot, 1, &[(first.clone(), owner)], &[true]);
            node.submit_raw_tx(first).await.unwrap();
            let opening = build_next(
                &context,
                &app,
                &genesis,
                Databases::new_batches(&db.readers()).await.unwrap(),
            )
            .await;
            let (db, block) = apply(&context, &mut app, db, opening).await;

            // Rotating the slot leaves both session transactions at nonce zero.
            let rotate = IAccountManager::rotateKeyCall {
                slot: 1,
                newKeyType: KeyType::WotsC as u8,
                newPubkey: new_key.public_key(),
                popSig: new_key
                    .proof(TxAuthRole::FunctionCall, 0, |_| true)
                    .unwrap(),
            };
            let edit = eip1559(
                &key,
                1,
                ACCOUNT_MANAGER_ADDRESS,
                1_500_000,
                rotate.abi_encode().into(),
            );
            node.submit_raw_tx(edit.clone()).await.unwrap();
            let parent = build_next(
                &context,
                &app,
                &block,
                Databases::new_batches(&db.readers()).await.unwrap(),
            )
            .await;
            assert_eq!(parent.block.inner().transactions, [edit]);
            let child = build_next(
                &context,
                &app,
                &parent.block,
                Databases::fork_batches(&parent.merkleized),
            )
            .await;
            assert!(child.block.inner().transactions.is_empty());

            // Admit a session call against the applied state while rotation is pending.
            let payment = |key: &Wallet| {
                let mut tx = TxAaNative {
                    sender: owner,
                    nonce_key: 1,
                    value: U256::ZERO,
                    data: Bytes::from_static(&[1, 2, 3, 4]),
                    signers: vec![AaSignerWitness {
                        key_slot: 1,
                        signature: Bytes::new(),
                    }],
                    ..payment_call(RECEIVER)
                };
                tx.signers[0].signature = key.cosign(&tx, 1, |_| true).unwrap();
                tx.encode_2718()
            };
            let old = payment(&old_key);
            let hash = node
                .mempool()
                .submit_raw_tx_with_db(old, &snapshot, 0)
                .unwrap();
            assert!(node.mempool().pending_tx(hash).is_some());

            // A change on a speculative branch cannot retire an applied key.
            let fresh = payment(&new_key);
            assert_eq!(
                node.submit_raw_tx(fresh.clone()).await,
                Err(MempoolError::ReplacementUnderpriced)
            );
            assert!(node.mempool().pending_tx(hash).is_some());

            // After finalization the same signed bytes can use session nonce zero.
            let (_db, _) = apply(&context, &mut app, db, parent).await;
            assert_eq!(
                node.submit_raw_tx(fresh.clone()).await,
                Ok(keccak256(&fresh))
            );
            assert!(node.mempool().pending_tx(hash).is_none());
            let next = build_next(
                &context,
                &app,
                &child.block,
                Databases::fork_batches(&child.merkleized),
            )
            .await;
            assert_eq!(next.block.inner().transactions, [fresh]);
        });
    }

    #[test]
    fn admission_reads_the_applied_owner_and_registered_key() {
        deterministic::Runner::default().start(|context| async move {
            // Register a second signer, leaving the Ethereum owner in slot zero.
            let (key, owner) = secp_key(96);
            let (add, signed) = registration(owner);
            let mut alloc = BTreeMap::new();
            fund(&mut alloc, owner);
            let (mut app, genesis, db, node) = validator(&context, alloc).await;
            node.submit_raw_tx(eip1559(&key, 0, ACCOUNT_MANAGER_ADDRESS, 500_000, add))
                .await
                .unwrap();
            let proposal = build_next(
                &context,
                &app,
                &genesis,
                Databases::new_batches(&db.readers()).await.unwrap(),
            )
            .await;
            let (db, block) = apply(&context, &mut app, db, proposal).await;

            // The second signer needs the committed blob. The original signer
            // needs the reverse lookup and the preceding pending nonce.
            let registered = signed(1);
            let ordinary = eip1559(&key, 2, RECEIVER, 60_000, Bytes::new());
            assert_eq!(
                node.submit_raw_tx(ordinary.clone()).await,
                Err(MempoolError::InvalidNonce)
            );
            node.submit_raw_tx(registered.clone()).await.unwrap();
            node.submit_raw_tx(ordinary.clone()).await.unwrap();
            let child = build_next(
                &context,
                &app,
                &block,
                Databases::new_batches(&db.readers()).await.unwrap(),
            )
            .await;
            assert_eq!(child.block.inner().transactions, [registered, ordinary]);
        });
    }

    #[test]
    fn trusted_relay_verdict_is_limited_to_admission() {
        deterministic::Runner::default().start(|context| async move {
            // Two bad verdicts and a valid payment share the same proposal.
            let wallet = Wallet::native(&Secret::new([38; 32]), DEFAULT_CHAIN_ID);
            let (key, _) = secp_key(51);
            let (_, wrong_sender) = secp_key(52);
            let (honest, owner) = secp_key(53);
            let mut alloc = BTreeMap::new();
            for address in [wallet.address(), wrong_sender, owner] {
                fund(&mut alloc, address);
            }
            let (mut app, genesis, db, node) = validator(&context, alloc).await;
            let (mut ingress, _worker) = relay(context.child("relay"), &node, Sequential);
            let verdict = |raw: &Bytes, sender| VerifiedByRelay {
                hash: keccak256(raw),
                sender,
                genesis: genesis.inner().eth_hash(),
                chain_id: DEFAULT_CHAIN_ID,
            };

            // Change one fact at a time. A mismatched verdict must fall back to local verification.
            let payment = wallet
                .payment(payment_call(RECEIVER), 1, 0, |_| true)
                .unwrap()
                .encode_2718();
            let mut forged = payment.to_vec();
            *forged.last_mut().unwrap() ^= 1;
            let forged: Bytes = forged.into();
            let proof = verdict(&forged, wallet.address());
            for mismatch in [
                VerifiedByRelay {
                    hash: keccak256(&payment),
                    ..proof
                },
                VerifiedByRelay {
                    sender: owner,
                    ..proof
                },
                VerifiedByRelay {
                    genesis: B256::ZERO,
                    ..proof
                },
                VerifiedByRelay {
                    chain_id: DEFAULT_CHAIN_ID + 1,
                    ..proof
                },
            ] {
                assert_eq!(
                    ingress
                        .call(checked(forged.clone(), mismatch))
                        .await
                        .unwrap()
                        .status(),
                    StatusCode::UNPROCESSABLE_ENTITY
                );
            }
            assert_eq!(node.mempool().pool_status().0, 0);

            // A matching verdict delegates the check for this request only. The neighboring
            // ordinary request in the same batch must still verify its own witness.
            let mut adjacent = payment.to_vec();
            *adjacent.last_mut().unwrap() ^= 2;
            let (trusted, ordinary) = futures::join!(
                ingress.call(checked(forged.clone(), proof)),
                ingress.call(request(adjacent.into()))
            );
            assert_eq!(trusted.unwrap().status(), StatusCode::OK);
            assert_eq!(ordinary.unwrap().status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert!(node.mempool().pending_tx(proof.hash).is_some());

            // An Ethereum envelope carries no sender. Check the relayer's claim at proposal.
            let wrong = eip1559(&key, 0, RECEIVER, 60_000, Bytes::new());
            let good = eip1559(&honest, 0, RECEIVER, 60_000, Bytes::new());
            for (raw, sender) in [(&wrong, wrong_sender), (&good, owner)] {
                assert_eq!(
                    ingress
                        .call(checked(raw.clone(), verdict(raw, sender)))
                        .await
                        .unwrap()
                        .status(),
                    StatusCode::OK
                );
                let admitted = node.mempool().pending_tx(keccak256(raw)).unwrap();
                assert_eq!(admitted.sender, sender);
                assert!(admitted.relayed_sender);
            }

            // Forged AA and misattributed Ethereum bytes cannot enter the proposed block.
            let proposed = build_next(
                &context,
                &app,
                &genesis,
                Databases::new_batches(&db.readers()).await.unwrap(),
            )
            .await;
            assert_eq!(proposed.block.inner().transactions, [good]);
            assert_eq!(
                proposed.block.inner().header.transactions_root,
                commonware_evm_rules::compute_transactions_root(
                    &proposed.block.inner().transactions
                )
            );
            let (_db, _) = apply(&context, &mut app, db, proposed).await;
            assert_eq!(node.mempool().pool_status().0, 0);
        });
    }

    #[test]
    fn trusted_relay_uses_local_state_across_heights() {
        deterministic::Runner::default().start(|context| async move {
            // The relayer checked both requests before the first payment advanced the key.
            let wallet = Wallet::native(&Secret::new([39; 32]), DEFAULT_CHAIN_ID);
            let owner = wallet.address();
            let mut alloc = BTreeMap::new();
            fund(&mut alloc, owner);
            let (mut app, genesis, db, node) = validator(&context, alloc).await;
            let (mut ingress, _worker) = relay(context.child("relay"), &node, Sequential);
            let signed = |nonce| {
                let tx = native_payment(&wallet, RECEIVER, nonce).encode_2718();
                let verdict = VerifiedByRelay {
                    hash: keccak256(&tx),
                    sender: owner,
                    chain_id: DEFAULT_CHAIN_ID,
                    genesis: genesis.inner().eth_hash(),
                };
                (tx, verdict)
            };
            let (spent, old) = signed(0);
            let (live, current) = signed(1);
            node.submit_raw_tx(spent.clone()).await.unwrap();
            let proposed = build_next(
                &context,
                &app,
                &genesis,
                Databases::new_batches(&db.readers()).await.unwrap(),
            )
            .await;
            assert_eq!(
                proposed.block.inner().transactions,
                std::slice::from_ref(&spent)
            );
            let (_db, _) = apply(&context, &mut app, db, proposed).await;

            // One verdict is stale. The successor now names the live spending key.
            assert_eq!(
                ingress.call(checked(spent, old)).await.unwrap().status(),
                StatusCode::CONFLICT
            );
            assert_eq!(
                ingress.call(checked(live, current)).await.unwrap().status(),
                StatusCode::OK
            );
            assert_eq!(node.mempool().pool_status().0, 1);
        });
    }
}

fn implicit_call(key: &SigningKey, sender: Address, nonce: u64, fee: u128, data: Bytes) -> Bytes {
    let mut tx = TxAaNative {
        sender,
        auth_mode: AaAuthMode::ImplicitSecp256k1 as u8,
        nonce,
        max_fee_per_gas: fee,
        max_priority_fee_per_gas: fee - u128::from(DEFAULT_BASE_FEE),
        data,
        signers: vec![AaSignerWitness {
            key_slot: 0,
            signature: Bytes::new(),
        }],
        ..payment_call(RECEIVER)
    };
    let sig = sign_secp_digest(key, tx.signing_digest());
    tx.signers[0].signature = Bytes::copy_from_slice(&sig.as_rsy());
    tx.encode_2718()
}

#[test]
fn mempool_unfunded_or_gapped_aa_cannot_starve_another_sender() {
    // A single high bid can claim the entire selection budget.
    let (key, sender) = secp_key(61);
    let wallet = Wallet::native(&Secret::new([62; 32]), DEFAULT_CHAIN_ID);
    let honest = wallet
        .payment(payment_call(RECEIVER), 1, 0, |_| true)
        .unwrap();
    let bid = u128::from(DEFAULT_BASE_FEE) * 3;
    for nonce in [0, 1] {
        let mut alloc = base_alloc();
        fund(&mut alloc, wallet.address());
        if nonce != 0 {
            fund(&mut alloc, sender);
        }
        let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
        let pool = Mempool::new(MempoolConfig::default());
        let high = implicit_call(&key, sender, nonce, bid, Bytes::new());
        let ready = honest.encode_2718();
        let attempted = pool.submit_raw_tx_with_db(high, &db, 0);
        pool.submit_raw_tx_with_db(ready.clone(), &db, 0).unwrap();

        // Use the same selection, rejection and pruning rules as the validator.
        let mut included = Vec::new();
        for _ in 0..2 {
            let selected = pool.select_for_block(
                BlockLimits::new(honest.gas_limit).unwrap(),
                DEFAULT_BASE_FEE,
            );
            let candidates = selected
                .iter()
                .map(|tx| (tx.raw.clone(), tx.sender))
                .collect::<Vec<_>>();
            let block = propose(&db, 1, &candidates, true).unwrap();
            pool.evict_hashes(&block.rejected_hashes);
            pool.prune_nonces(&block.committed_nonces);
            included.extend(block.included_raws);
        }
        assert_eq!(included, [ready]);
        assert!(attempted.is_err());
        assert_eq!(pool.status(), (0, 0));
    }
}

#[test]
fn oversized_entries_do_not_shift_hashes_in_a_mixed_batch() {
    // Interleave good calls, a truncated envelope and two size errors.
    let (key, sender) = secp_key(163);
    let mut alloc = base_alloc();
    fund(&mut alloc, sender);
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let pool = Mempool::new(MempoolConfig {
        max_bytes: 8192,
        ..Default::default()
    });
    let mut messages = (0..17)
        .map(|nonce| eip1559(&key, nonce, RECEIVER, 21000, Bytes::new()))
        .collect::<Vec<_>>();
    messages.insert(0, Bytes::from(vec![0; 8193]));
    messages.insert(7, Bytes::from_static(&[TX_AA_NATIVE_TYPE]));
    messages.insert(
        9,
        Bytes::from(vec![0; commonware_evm::types::MAX_TX_BYTES + 1]),
    );

    // Every valid result must still name the exact signed bytes.
    let pool_threads = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
    let results = pool.submit_batch_with_db(&messages, &db, 0, &pool_threads);
    assert_eq!(messages.len(), results.len());
    for (i, (raw, result)) in messages.iter().zip(results).enumerate() {
        match i {
            0 => assert_eq!(result, Err(MempoolError::Full)),
            7 | 9 => assert!(matches!(result, Err(MempoolError::InvalidEncoding(_)))),
            _ => assert_eq!(result, Ok(keccak256(raw))),
        }
    }
}

#[test]
fn mempool_finalized_ethereum_and_aa_replays_cannot_hide_the_current_nonce() {
    // Both transaction types consume the same account nonce.
    let (key, sender) = secp_key(83);
    let mut alloc = base_alloc();
    fund(&mut alloc, sender);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let transfer = |nonce| eip1559(&key, nonce, RECEIVER, 21_000, Bytes::new());
    let aa = implicit_call(
        &key,
        sender,
        2,
        2 * u128::from(DEFAULT_BASE_FEE),
        Bytes::new(),
    );
    let history = [transfer(0), transfer(1), aa, transfer(3)].map(|raw| (raw, sender));
    apply_checked(&mut db, 1, &history, &[true; 4]);

    // Nonadjacent replays would fill the queue and stop selection at the first gap.
    let pool = Mempool::new(MempoolConfig {
        max_txs_per_sender: 2,
        ..Default::default()
    });
    let current = transfer(4);
    let raws = [history[0].0.clone(), history[2].0.clone(), current.clone()];
    let results = pool.submit_batch_with_db(&raws, &db, 0, &Sequential);
    assert_eq!(results[0], Err(MempoolError::InvalidNonce));
    assert_eq!(results[1], Err(MempoolError::InvalidNonce));
    assert_eq!(results[2], Ok(keccak256(&current)));
    let selected = pool.select_for_block(BlockLimits::new(21_000).unwrap(), DEFAULT_BASE_FEE);
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].raw, current);
}

#[test]
fn mempool_nonce_chain_cannot_outbid_another_sender_with_the_same_funds_twice() {
    // The sender can cover either transaction in isolation.
    let (key, sender) = secp_key(81);
    let (other_key, other) = secp_key(82);
    let fee = u128::from(DEFAULT_BASE_FEE);
    let bid = 3 * fee;
    let call = payment_call(RECEIVER);
    let cost = U256::from(call.gas_limit) * U256::from(bid) + call.value;
    let mut alloc = base_alloc();
    fund(&mut alloc, other);
    alloc.insert(
        sender,
        GenesisAccount {
            balance: cost,
            ..Default::default()
        },
    );
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let pool = Mempool::new(MempoolConfig {
        max_txs: 2,
        ..MempoolConfig::default()
    });
    let low = implicit_call(&other_key, other, 0, 2 * fee, Bytes::new());
    let queued = pool.submit_raw_tx_with_db(low, &db, 0).unwrap();
    let head = implicit_call(&key, sender, 0, bid, Bytes::new());
    pool.submit_raw_tx_with_db(head, &db, 0).unwrap();

    // Only a fully funded prefix can displace the other sender.
    let next = implicit_call(&key, sender, 1, bid, Bytes::new());
    assert_eq!(
        pool.submit_raw_tx_with_db(next.clone(), &db, 0),
        Err(MempoolError::InsufficientFunds)
    );
    assert!(pool.get_tx(queued).is_some());
    db.accounts
        .get_mut(&sender)
        .unwrap()
        .as_mut()
        .unwrap()
        .balance += cost;
    pool.submit_raw_tx_with_db(next, &db, 0).unwrap();
    assert!(pool.get_tx(queued).is_none());
    assert_eq!(pool.pending_nonce(sender, 0), Some(2));
}

#[test]
fn mempool_wots_successors_reserve_the_entire_prefix() {
    // A valid successor cannot displace another wallet with money already reserved.
    let payer = Wallet::native(&Secret::new([84; 32]), DEFAULT_CHAIN_ID);
    let (key, other) = secp_key(85);
    let fee = u128::from(DEFAULT_BASE_FEE);
    let call = TxAaNative {
        max_fee_per_gas: 3 * fee,
        max_priority_fee_per_gas: 2 * fee,
        ..payment_call(RECEIVER)
    };
    let cost = U256::from(call.gas_limit) * U256::from(call.max_fee_per_gas) + call.value;
    let payments = [0, 1].map(|nonce| {
        payer
            .payment(
                TxAaNative {
                    nonce,
                    ..call.clone()
                },
                1,
                nonce,
                |_| true,
            )
            .unwrap()
            .encode_2718()
    });
    let mut alloc = base_alloc();
    fund(&mut alloc, other);
    alloc.insert(
        payer.address(),
        GenesisAccount {
            balance: cost,
            ..Default::default()
        },
    );
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let pool = Mempool::new(MempoolConfig {
        max_txs: 2,
        ..MempoolConfig::default()
    });
    let low = implicit_call(&key, other, 0, 2 * fee, Bytes::new());
    let queued = pool.submit_raw_tx_with_db(low, &db, 0).unwrap();

    // The first bid consumes the entire available balance.
    let bids = pool.submit_batch_with_db(&payments, &db, 0, &Sequential);
    assert_eq!(bids[0], Ok(keccak256(&payments[0])));
    assert!(
        pool.get_tx(queued).is_some(),
        "an unfunded payment displaced another sender"
    );
    assert_eq!(bids[1], Err(MempoolError::InsufficientFunds));

    // Funding the prefix allows the same bytes to displace the cheap bid.
    db.accounts
        .get_mut(&payer.address())
        .unwrap()
        .as_mut()
        .unwrap()
        .balance += cost;
    pool.submit_raw_tx_with_db(payments[1].clone(), &db, 0)
        .unwrap();
    assert!(pool.get_tx(queued).is_none());
    assert_eq!(pool.pending_nonce(payer.address(), 0), Some(2));
}

#[test]
fn mempool_failed_admission_preserves_cheaper_transactions() {
    // A large bid beats one of the two queued senders. Both would have to leave to fit it.
    let mut alloc = base_alloc();
    let fee = u128::from(DEFAULT_BASE_FEE);
    let mut call = |seed, price, len| {
        let (key, sender) = secp_key(seed);
        fund(&mut alloc, sender);
        implicit_call(&key, sender, 0, price, vec![1; len].into())
    };
    let low = call(71, 2 * fee, 0);
    let high = call(72, 4 * fee, 0);
    let middle = call(73, 3 * fee, 500);
    let best = call(74, 5 * fee, 500);
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let pool = Mempool::new(MempoolConfig {
        max_bytes: best.len().max(middle.len()),
        ..MempoolConfig::default()
    });
    let submit = |raw| pool.submit_raw_tx_with_db(raw, &db, 0);
    let a = submit(low).unwrap();
    let b = submit(high).unwrap();
    let before = pool.status();

    // Rejection is atomic, including the byte counter and both hash lookups.
    assert_eq!(submit(middle), Err(MempoolError::Full));
    assert_eq!(pool.status(), before);
    assert!(pool.get_tx(a).is_some() && pool.get_tx(b).is_some());

    // The same space is available to a bid that beats both tails.
    let hash = submit(best.clone()).unwrap();
    assert_eq!(pool.status(), (1, best.len() as u64));
    assert!(pool.get_tx(hash).is_some());
    assert!(pool.get_tx(a).is_none() && pool.get_tx(b).is_none());
}

#[test]
fn mempool_rejects_underfunded_openings_and_missing_state() {
    // A genuine opening signature alone cannot fund the account.
    let signer = FnDsaPrivateKey::<FnDsa512>::from_seed(779);
    let spec = BootstrapSpec {
        salt: B256::ZERO,
        threshold: 1,
        keys: vec![BootstrapKey {
            key_type: KeyType::FnDsa512Draft as u8,
            weight: 1,
            pubkey: Bytes::copy_from_slice(&signer.public_key().encode()),
        }],
    };
    let owner = spec.compute_address();
    let mut tx = TxAaNative {
        sender: owner,
        auth_mode: AaAuthMode::BootstrapPq as u8,
        bootstrap_spec: spec.to_rlp_bytes(),
        signers: vec![AaSignerWitness {
            key_slot: 1,
            signature: Bytes::new(),
        }],
        ..payment_call(RECEIVER)
    };
    tx.signers[0].signature = Bytes::copy_from_slice(
        &signer
            .sign(AA_CRYPTO_NAMESPACE, tx.signing_digest().as_slice())
            .encode(),
    );
    let raw = tx.encode_2718();
    let mut alloc = base_alloc();
    let empty = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let pool = Mempool::new(MempoolConfig::default());
    assert!(pool.submit_raw_tx_with_db(raw.clone(), &empty, 0).is_err());
    assert_eq!(pool.status(), (0, 0));

    // An unloaded policy cannot be interpreted as permission to activate the wallet.
    fund(&mut alloc, owner);
    let mut funded = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    funded.complete = false;
    assert_eq!(
        pool.submit_raw_tx_with_db(raw.clone(), &funded, 0),
        Err(MempoolError::StateAuthenticationRequired)
    );
    funded.complete = true;
    let hash = pool.submit_raw_tx_with_db(raw.clone(), &funded, 0).unwrap();
    assert_eq!(
        pool.submit_raw_tx_with_db(raw.clone(), &funded, 0),
        Err(MempoolError::AlreadyKnown(hash))
    );

    // Finalized bytes remain publicly available, but cannot reopen the account.
    apply_checked(&mut funded, 1, &[(raw.clone(), owner)], &[true]);
    pool.prune_nonces(&[((owner, 0), 1)]);
    assert!(pool.submit_raw_tx_with_db(raw, &funded, 1).is_err());
    assert_eq!(pool.status(), (0, 0));
}

#[test]
fn gas_floor_covers_native_witnesses_and_opening_keys() {
    // Use enough cheap zero bytes that the floor dominates key installation.
    let wallet = Wallet::native(&Secret::new([98; 32]), DEFAULT_CHAIN_ID);
    let mut alloc = base_alloc();
    fund(&mut alloc, wallet.address());
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    for step in 0..=1 {
        let call = TxAaNative {
            gas_limit: 2_000_000,
            data: vec![0; 16_384].into(),
            ..payment_call(RECEIVER)
        };
        let payment = wallet
            .payment(
                TxAaNative {
                    nonce: step,
                    ..call
                },
                1,
                step,
                |_| true,
            )
            .unwrap();
        assert_eq!(payment.bootstrap_spec.is_empty(), step != 0);
        let bytes = payment.data.len()
            + payment.bootstrap_spec.len()
            + alloy_rlp::Encodable::length(&payment.signers);
        let expected = 21_000 + 64 * bytes as u64;

        // Both the proposer and the follower must settle the same price.
        let txs = [(payment.encode_2718(), wallet.address())];
        let block = propose(&db, step + 1, &txs, false).unwrap();
        let replay = follow(&db, step + 1, &txs).unwrap();
        assert_eq!(replay.receipts, block.receipts);
        assert_eq!(block.receipts.len(), 1);
        assert!(block.receipts[0].status);
        assert_eq!(block.gas_used, expected);
        db.apply_diff(&block.diff);
    }
}

#[test]
fn state_pricing_meters_a_wallet_once_across_admission_and_execution() {
    // A single owner allocates metadata, three key words, a blob marker
    // and two spending words. A payment replaces the existing spending head.
    let wallet = Wallet::native(&Secret::new([48; 32]), DEFAULT_CHAIN_ID);
    let mut alloc = BTreeMap::new();
    fund(&mut alloc, wallet.address());
    fund(&mut alloc, RECEIVER);
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let price = commonware_evm_rules::evm::STATE_GAS_PER_BYTE;
    let block = evm2::env::BlockEnv::<CwEvmTypes> {
        gas_limit: U256::from(DEFAULT_BLOCK_GAS_LIMIT),
        ext: CwBlockEnv {
            epoch: 1,
            state_gas_per_byte: price,
        },
        ..Default::default()
    };
    let pool = Mempool::new(MempoolConfig {
        state_gas_per_byte: price,
        ..Default::default()
    });
    let mut evm =
        commonware_evm_rules::build_evm(DEFAULT_CHAIN_ID, block, evm2::evm::DbRef::new(&db), []);
    let key_size = encode_key_blob(KeyType::WotsC, &wallet.public_key())
        .unwrap()
        .len();
    let mut signed = Vec::new();
    let mut expected_gas = 0;
    for nonce in 0..2 {
        let tx = wallet
            .payment(
                TxAaNative {
                    nonce,
                    gas_limit: 1_500_000,
                    ..payment_call(RECEIVER)
                },
                1,
                nonce,
                |_| true,
            )
            .unwrap();
        signed.push((tx.encode_2718(), wallet.address()));
        pool.submit_raw_tx_with_db(tx.encode_2718(), &db, 0)
            .unwrap();
        let tx = Recovered::new_unchecked(CwTxEnvelope::from(tx), wallet.address());
        let result = evm.transact(&tx).unwrap().commit();
        let bytes = if nonce == 0 {
            7 * 64 + key_size as u64
        } else {
            0
        };
        expected_gas += result.tx_gas_used();
        assert!(result.is_success());
        assert_eq!(result.state_gas_spent(), bytes * u64::from(price));
    }

    // Replaying the signed block must charge the validator's price on both paths.
    let policy = staking();
    let sequential = execute_sequential(
        DEFAULT_CHAIN_ID,
        &policy,
        FeePolicy::BurnAll,
        &db,
        1,
        B256::ZERO,
        1,
        DEFAULT_BLOCK_GAS_LIMIT,
        0,
        BENEFICIARY,
        block.ext,
        &signed,
        false,
        decode_cw_tx,
    )
    .unwrap();
    let replay = execute_parallel(
        DEFAULT_CHAIN_ID,
        &policy,
        FeePolicy::BurnAll,
        &Sequential,
        Arc::new(db.clone_isolated()),
        1,
        B256::ZERO,
        1,
        DEFAULT_BLOCK_GAS_LIMIT,
        0,
        BENEFICIARY,
        block.ext,
        &signed,
        decode_cw_tx,
    )
    .unwrap();
    assert_eq!(sequential.gas_used, expected_gas);
    assert_eq!(replay.receipts, sequential.receipts);
    assert_eq!(replay.diff, sequential.diff);

    // A separate low-budget opening must fail before reserving any capacity.
    let small = Wallet::native(&Secret::new([50; 32]), DEFAULT_CHAIN_ID);
    fund(&mut alloc, small.address());
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let raw = native_payment(&small, RECEIVER, 0).encode_2718();
    let before = pool.status();
    assert!(pool.submit_raw_tx_with_db(raw.clone(), &db, 0).is_err());
    assert_eq!(pool.status(), before);
    Mempool::new(MempoolConfig::default())
        .submit_raw_tx_with_db(raw, &db, 0)
        .unwrap();
}

#[test]
fn mempool_checks_witness_gas_before_reserving_a_payment() {
    let wallet = Wallet::native(&Secret::new([64; 32]), DEFAULT_CHAIN_ID);
    let other = Wallet::native(&Secret::new([65; 32]), DEFAULT_CHAIN_ID);
    let mut alloc = base_alloc();
    fund(&mut alloc, other.address());
    fund(&mut alloc, wallet.address());
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let pool = Mempool::new(MempoolConfig::default());

    // Both calls carry genuine signatures. Only the second can pay for activation.
    let low = TxAaNative {
        gas_limit: 100_000,
        ..payment_call(RECEIVER)
    };
    let cheap = wallet.payment(low, 1, 0, |_| true).unwrap().encode_2718();
    let good = native_payment(&other, RECEIVER, 0).encode_2718();
    let calls = [cheap.clone(), good.clone()];
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
    let result = pool.submit_batch_with_db(&calls, &db, 0, &rayon);
    assert!(result[0].is_err());
    assert_eq!(result[1], Ok(keccak256(&good)));
    assert!(pool.submit_raw_tx_with_db(cheap, &db, 0).is_err());
    assert_eq!(pool.status(), (1, good.len() as u64));
}

#[test]
fn mempool_requires_every_aa_list_to_fit_before_decoding_it() {
    let mut spec = BootstrapSpec {
        salt: B256::ZERO,
        threshold: 1,
        keys: vec![
            BootstrapKey {
                key_type: KeyType::WotsC as u8,
                pubkey: Bytes::from_static(&[1]),
                weight: 1,
            };
            MAX_BOOTSTRAP_KEYS
        ],
    };
    let mut tx = TxAaNative {
        signers: vec![
            AaSignerWitness {
                key_slot: 1,
                signature: Bytes::from_static(&[1])
            };
            MAX_AA_SIGNERS
        ],
        ..payment_call(RECEIVER)
    };

    // The codec bounds lists even before the handler checks individual entries.
    assert_eq!(TxAaNative::decode_2718(&tx.encode_2718()).unwrap(), tx);
    assert_eq!(
        BootstrapSpec::from_rlp_bytes(&spec.to_rlp_bytes()).unwrap(),
        spec
    );
    tx.signers.push(tx.signers[0].clone());
    spec.keys.push(spec.keys[0].clone());
    assert!(TxAaNative::decode_2718(&tx.encode_2718()).is_err());
    assert!(BootstrapSpec::from_rlp_bytes(&spec.to_rlp_bytes()).is_err());
}

type Databases = EvmDatabases<deterministic::Context, Sequential>;
type Policy = StaticCommitteePolicy<ed25519::PublicKey>;
type App = EvmApplication<
    deterministic::Context,
    <Ed25519Preset as SchemeBuilder>::Scheme,
    Policy,
    Sequential,
>;

async fn proposer(
    context: &deterministic::Context,
    alloc: BTreeMap<Address, GenesisAccount>,
    gas: u64,
) -> BuiltEvmNode<deterministic::Context, Ed25519Preset, Policy, Sequential> {
    let preset = Ed25519Preset::new(ed25519::PrivateKey::from_seed(1));
    let members = Set::try_from(vec![preset.name()]).unwrap();
    let config = EvmConfig {
        block_gas_limit: gas,
        genesis_alloc: alloc,
        ..Default::default()
    };
    EvmNode::builder(
        config,
        preset,
        StaticCommitteePolicy::new(members),
        Sequential,
    )
    .build_components(context, CacheRef::new(NZU16!(4096), NZUsize!(64)))
    .await
    .unwrap()
}

type Block = EvmBlock<ed25519::PublicKey, Whole>;

async fn build_next(
    context: &deterministic::Context,
    app: &App,
    parent: &Digested<Block>,
    batches: EvmUnmerkleized<deterministic::Context, Sequential>,
) -> Proposed<App, deterministic::Context> {
    build_at_view(
        context,
        app,
        parent,
        batches,
        parent.inner().context.round.view().next(),
    )
    .await
}

async fn build_at_view(
    context: &deterministic::Context,
    app: &App,
    parent: &Digested<Block>,
    batches: EvmUnmerkleized<deterministic::Context, Sequential>,
    view: View,
) -> Proposed<App, deterministic::Context> {
    let round = Context {
        round: Round::new(Epoch::zero(), view),
        leader: parent.inner().context.leader.clone(),
        parent: (parent.inner().context.round.view(), parent.digest()),
    };
    Box::pin(app.clone().propose(
        (context.child("build"), round),
        ancestry::from_iter([parent.clone()]),
        batches,
        Input {
            upstream: (),
            provider: (),
        },
    ))
    .await
    .unwrap()
    .unwrap()
}

#[test]
fn child_execution_uses_the_named_parent_even_after_a_replacement() {
    deterministic::Runner::default().start(|context| async move {
        // Both branches consume nonce zero. Only B credits the receiver.
        //
        //             +-- A (+0)  --> same payment (+17)
        //     genesis |
        //             +-- B (+17) --> same payment (+17)
        let (key, sender) = secp_key(86);
        let mut alloc = BTreeMap::new();
        fund(&mut alloc, sender);
        fund(&mut alloc, RECEIVER);
        let gas = payment_call(RECEIVER).gas_limit;
        let built = proposer(&context, alloc, gas).await;
        let db = Databases::init(context.child("db"), built.db_config, None).await;
        let mut app = built.application;
        let genesis = Digested::compute(app.genesis().await, &Sequential).await;
        let base = PreloadedDb::from_genesis_alloc(app.genesis_alloc(), Default::default());
        let submit = |raw| built.mempool.submit_raw_tx_with_db(raw, &base, 0).unwrap();
        let fee = u128::from(DEFAULT_BASE_FEE);
        let a = eip1559(&key, 0, RECEIVER, gas, Bytes::new());
        let b = implicit_call(&key, sender, 0, 4 * fee, Bytes::new());
        let payment = implicit_call(&key, sender, 1, 2 * fee, Bytes::new());

        // Check the predicted execution on A, then replace A's transaction.
        submit(a.clone());
        submit(payment.clone());
        let left = build_next(
            &context,
            &app,
            &genesis,
            Databases::new_batches(&db.readers()).await.unwrap(),
        )
        .await;
        assert_eq!(left.block.inner().transactions, [a]);
        let warm = build_next(
            &context,
            &app,
            &left.block,
            Databases::fork_batches(&left.merkleized),
        )
        .await;
        assert_eq!(
            warm.block.inner().transactions,
            std::slice::from_ref(&payment)
        );
        submit(b.clone());
        let right = build_at_view(
            &context,
            &app,
            &genesis,
            Databases::new_batches(&db.readers()).await.unwrap(),
            View::new(3),
        )
        .await;
        assert_eq!(right.block.inner().transactions, [b]);

        // The last cached parent is B. Build on A first with identical
        // signed bytes and compare the result to the warm execution.
        for (parent, credit) in [(&left, 17u64), (&right, 34)] {
            let child = build_at_view(
                &context,
                &app,
                &parent.block,
                Databases::fork_batches(&parent.merkleized),
                View::new(4),
            )
            .await;
            assert_eq!(
                child.block.inner().transactions,
                std::slice::from_ref(&payment)
            );
            let (accounts, _, _) = Databases::fork_batches(&child.merkleized);
            let account = accounts.get(&account_key(RECEIVER)).await.unwrap().unwrap();
            assert_eq!(account.balance, U256::from(RICH) + U256::from(credit));
            if credit == 17 {
                assert_eq!(
                    child.block.inner().accounts_root,
                    warm.block.inner().accounts_root
                );
                assert_eq!(
                    child.block.inner().storage_root,
                    warm.block.inner().storage_root
                );
                assert_eq!(
                    child.block.inner().header.receipts_root,
                    warm.block.inner().header.receipts_root
                );
            }
        }
    });
}

#[test]
fn a_late_bid_waits_for_the_next_selection() {
    deterministic::Runner::default().start(|context| async move {
        // Each block fits one bid. C arrives after B has started executing.
        //
        //     pool       selected      included
        //     A B             -            A
        //       B C           B            B
        //         C           C            C
        let mut alloc = BTreeMap::new();
        let [a, b, c] = [(51, 4), (52, 2), (53, 3)].map(|(seed, multiplier)| {
            let (key, sender) = secp_key(seed);
            fund(&mut alloc, sender);
            implicit_call(
                &key,
                sender,
                0,
                multiplier * u128::from(DEFAULT_BASE_FEE),
                Bytes::new(),
            )
        });
        let built = proposer(&context, alloc, payment_call(RECEIVER).gas_limit).await;
        let db = Databases::init(context.child("db"), built.db_config, None).await;
        let mut app = built.application;
        let mut parent = Digested::compute(app.genesis().await, &Sequential).await;
        let mut batches = Databases::new_batches(&db.readers()).await.unwrap();
        let snapshot = PreloadedDb::from_genesis_alloc(app.genesis_alloc(), Default::default());
        let submit = |raw| {
            built
                .mempool
                .submit_raw_tx_with_db(raw, &snapshot, 0)
                .unwrap()
        };
        submit(a.clone());
        submit(b.clone());

        // Cross a clock tick while B is waiting for its proposal request.
        for (i, expected) in [a, b, c.clone()].into_iter().enumerate() {
            if i == 1 {
                context.sleep(Duration::from_secs(2)).await;
                submit(c.clone());
            }
            let proposed = build_next(&context, &app, &parent, batches).await;
            parent = proposed.block;
            assert_eq!(parent.inner().transactions, [expected]);
            assert_eq!(
                parent.inner().header.transactions_root,
                commonware_evm_rules::compute_transactions_root(&parent.inner().transactions)
            );
            batches = Databases::fork_batches(&proposed.merkleized);
        }
    });
}

#[test]
fn dynamic_reads_resume_without_restarting_or_deferring_calls() {
    deterministic::Runner::default().start(|context| async move {
        // Each call follows a different chain of 200 dependent storage reads.
        let mut alloc = BTreeMap::new();
        let txs = [51u8, 52, 53].map(|seed| {
            let wallet = Wallet::native(&Secret::new([seed; 32]), DEFAULT_CHAIN_ID);
            fund(&mut alloc, wallet.address());
            let contract = Address::repeat_byte(seed);
            alloc.insert(contract, chase_contract(200));
            let call = TxAaNative {
                gas_limit: 1_200_000,
                ..payment_call(contract)
            };
            wallet.payment(call, 1, 0, |_| true).unwrap().encode_2718()
        });

        // Materialize genesis so subsequent proposals have to expand their QMDB reads.
        let built = proposer(&context, alloc, 5_000_000).await;
        let db = Databases::init(context.child("db"), built.db_config, None).await;
        let mut app = built.application;
        let genesis = Digested::compute(app.genesis().await, &Sequential).await;
        let parent = build_next(
            &context,
            &app,
            &genesis,
            Databases::new_batches(&db.readers()).await.unwrap(),
        )
        .await;
        let snapshot = PreloadedDb::from_genesis_alloc(app.genesis_alloc(), Default::default());
        for raw in &txs {
            built
                .mempool
                .submit_raw_tx_with_db(raw.clone(), &snapshot, 0)
                .unwrap();
        }

        // Their gas reservations fit in one block, irrespective of read depth.
        let block = build_next(
            &context,
            &app,
            &parent.block,
            Databases::fork_batches(&parent.merkleized),
        ).await.block.inner().clone();
        assert_eq!(block.transactions.len(), txs.len());
        assert!(block.header.gas_used > 3 * 200 * 2_100);

        // Keep every signed transaction fixed and change one header field.
        assert!(block.header.block_access_list_hash.is_none());
        let mut cases = [block.clone(), block.clone(), block.clone(), block.clone(), block.clone()];
        cases[1].header.transactions_root = B256::ZERO;
        cases[2].header.receipts_root = B256::ZERO;
        cases[3].header.state_root = B256::ZERO;
        cases[4].header.block_access_list_hash = Some(B256::ZERO);
        for (i, candidate) in cases.into_iter().enumerate() {
            let result = Box::pin(app.process(
                (context.child("replay"), candidate.context.clone()),
                ancestry::from_iter([
                    Digested::compute(candidate, &Sequential).await,
                    parent.block.clone(),
                ]),
                Databases::fork_batches(&parent.merkleized),
                Finality::Candidate,
            )).await;
            if i == 0 {
                assert!(result.unwrap().is_some());
            } else {
                assert!(matches!(result, Err(ExecutionError::Invalid(ref why)) if why == "Osaka header verification mismatch"));
            }
        }
        let mut included = block.transactions;
        included.sort();
        let mut expected = txs;
        expected.sort();
        assert_eq!(included, expected);
    });
}

#[test]
fn mempool_payment_that_lost_its_funding_cannot_block_other_wallets() {
    deterministic::Runner::default().start(|context| async move {
        // The remote leader spends the balance reserved locally for a successor.
        let (key, payer) = secp_key(92);
        let other = Wallet::native(&Secret::new([93; 32]), DEFAULT_CHAIN_ID);
        let fee = u128::from(DEFAULT_BASE_FEE);
        let gas = payment_call(RECEIVER).gas_limit;
        let first = implicit_call(&key, payer, 0, 5 * fee, vec![0; 6_000].into());
        let local = implicit_call(&key, payer, 0, 2 * fee, Bytes::new());
        let stale = implicit_call(&key, payer, 1, 3 * fee, Bytes::new());
        let ready = other
            .payment(
                TxAaNative {
                    max_fee_per_gas: 2 * fee,
                    ..payment_call(RECEIVER)
                },
                1,
                0,
                |_| true,
            )
            .unwrap()
            .encode_2718();
        let mut alloc = BTreeMap::new();
        fund(&mut alloc, other.address());
        alloc.insert(
            payer,
            GenesisAccount {
                balance: U256::from(gas) * U256::from(5 * fee) + U256::from(34),
                ..Default::default()
            },
        );
        let remote = proposer(&context.child("remote"), alloc.clone(), gas).await;
        let built = proposer(&context, alloc, gas).await;
        let mut db = Databases::init(context.child("db"), built.db_config, None).await;
        let mut app = built.application;
        let snapshot = PreloadedDb::from_genesis_alloc(app.genesis_alloc(), Default::default());
        let pool = built.mempool;
        remote
            .mempool
            .submit_raw_tx_with_db(first.clone(), &snapshot, 0)
            .unwrap();
        for tx in [local, stale.clone(), ready.clone()] {
            pool.submit_raw_tx_with_db(tx, &snapshot, 0).unwrap();
        }

        // The expensive replacement must actually spend enough to strand nonce one.
        let genesis = Digested::compute(app.genesis().await, &Sequential).await;
        let mut parent = build_next(
            &context,
            &remote.application,
            &genesis,
            Databases::new_batches(&db.readers()).await.unwrap(),
        )
        .await;
        assert_eq!(parent.block.inner().transactions, [first]);
        parent.merkleized = Box::pin(app.process(
            (
                context.child("receive"),
                parent.block.inner().context.clone(),
            ),
            ancestry::from_iter([parent.block.clone(), genesis]),
            Databases::new_batches(&db.readers()).await.unwrap(),
            Finality::Candidate,
        ))
        .await
        .unwrap()
        .unwrap();
        let child = build_next(
            &context,
            &app,
            &parent.block,
            Databases::fork_batches(&parent.merkleized),
        )
        .await;
        assert!(child.block.inner().transactions.is_empty());
        assert_eq!(
            child.block.inner().header.transactions_root,
            commonware_evm_rules::compute_transactions_root::<Bytes>(&[])
        );
        let next = build_next(
            &context,
            &app,
            &child.block,
            Databases::fork_batches(&child.merkleized),
        )
        .await;
        assert_eq!(
            next.block.inner().transactions,
            std::slice::from_ref(&ready)
        );
        assert_eq!(pool.pool_status().0, 3);

        // A speculative rejection must leave the candidate available on sibling branches.
        let stale_hash = keccak256(stale);
        for proposal in [parent, child] {
            assert!(pool.pending_tx(stale_hash).is_some());
            let block = proposal.block;
            let captured = app
                .capture(
                    (context.child("capture"), block.inner().context.clone()),
                    &block,
                    &proposal.merkleized,
                    db.readers(),
                )
                .await;
            db = Box::pin(db.apply(proposal.merkleized)).await;
            app.finalized(
                (context.child("applied"), block.inner().context.clone()),
                &block,
                captured,
                db.readers(),
            )
            .await;
        }
        assert!(pool.pending_tx(stale_hash).is_none());
        assert!(pool.pending_tx(keccak256(ready)).is_some());
        assert_eq!(pool.pool_status().0, 1);
    });
}

fn apply_checked(db: &mut PreloadedDb, height: u64, txs: &[(Bytes, Address)], expected: &[bool]) {
    let p = propose(db, height, txs, false).unwrap();
    let f = follow(db, height, txs).unwrap();
    assert_eq!(
        p.receipts.iter().map(|r| r.status).collect::<Vec<_>>(),
        expected
    );
    assert_eq!(p.receipts, f.receipts);
    assert_eq!(p.diff, f.diff);
    assert_eq!(p.committed_nonces, f.committed_nonces);
    db.apply_diff(&p.diff);
}

fn wots_cursor(db: &PreloadedDb, wallet: &Wallet) -> u64 {
    let slot = wots::slot_head(wallet.address(), wallet.key_id());
    wots::cursor(db.storage[&(ACCOUNT_MANAGER_ADDRESS, slot)]).unwrap()
}

#[test]
fn wots_pending_prefix_opens_once_and_survives_a_revert() {
    let wallet = Wallet::native(&Secret::new([37; 32]), DEFAULT_CHAIN_ID);
    let owner = wallet.address();
    let mut alloc = base_alloc();
    fund(&mut alloc, owner);
    deploy(&mut alloc, CHASE_CONTRACT, vec![0x5f, 0x5f, 0xfd]);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let pool = Mempool::new(MempoolConfig {
        max_txs_per_sender: 18,
        ..Default::default()
    });

    // Fill the queue in order. The last bid is beyond the sender limit.
    let payments = (0..=18)
        .map(|nonce| {
            let target = if nonce == 0 { CHASE_CONTRACT } else { RECEIVER };
            let tx = native_payment(&wallet, target, nonce);
            assert_eq!(tx.nonce_key, 0);
            assert_eq!(tx.nonce, nonce);
            assert_eq!(
                tx.auth_mode,
                if nonce == 0 {
                    AaAuthMode::BootstrapPq
                } else {
                    AaAuthMode::Registered
                } as u8
            );
            tx.encode_2718()
        })
        .collect::<Vec<_>>();
    assert_eq!(wallet.public_key().len(), 32);
    assert_eq!(wots::WITNESS_LEN, 264);
    assert!(
        pool.submit_raw_tx_with_db(payments[1].clone(), &db, 0)
            .is_err()
    );
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
    let results = pool.submit_batch_with_db(&payments, &db, 0, &rayon);
    for (raw, result) in payments.iter().zip(&results[..18]) {
        assert_eq!(*result, Ok(keccak256(raw)));
    }
    assert_eq!(results[18], Err(MempoolError::InvalidNonce));
    assert_eq!(pool.pending_nonce(owner, 0), Some(18));

    // Execution consumes both the account nonce and spending key on a revert.
    let selected = pool
        .select_for_block(BlockLimits::default(), DEFAULT_BASE_FEE)
        .into_iter()
        .map(|tx| (tx.raw.clone(), tx.sender))
        .collect::<Vec<_>>();
    assert_eq!(selected.len(), 18);
    assert!(
        selected
            .iter()
            .zip(&payments)
            .all(|((raw, _), want)| raw == want)
    );
    let mut expected = [true; 18];
    expected[0] = false;
    apply_checked(&mut db, 1, &selected, &expected);
    assert_eq!(db.accounts[&owner].as_ref().unwrap().nonce, 18);
    assert_eq!(wots_cursor(&db, &wallet), 18);
    assert_eq!(
        db.accounts[&RECEIVER].as_ref().unwrap().balance,
        U256::from(17 * 17)
    );

    // Finalizing a prefix releases capacity without invalidating its successor.
    pool.prune_nonces(&[((owner, 0), 18)]);
    pool.submit_raw_tx_with_db(payments[18].clone(), &db, 1)
        .unwrap();
    assert!(
        pool.submit_raw_tx_with_db(payments[0].clone(), &db, 1)
            .is_err()
    );
}

#[test]
fn wots_pending_children_need_an_admitted_predecessor() {
    let wallet = Wallet::native(&Secret::new([43; 32]), DEFAULT_CHAIN_ID);
    let mut alloc = base_alloc();
    fund(&mut alloc, wallet.address());
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let pool = Mempool::new(MempoolConfig::default());
    let [first, second, third] =
        [0, 1, 2].map(|n| native_payment(&wallet, RECEIVER, n).encode_2718());

    // The successor still verifies mathematically when only the opening
    // signature is corrupted. The opening never enters the queue.
    let mut forged = first.to_vec();
    *forged.last_mut().unwrap() ^= 1;
    let invalid = pool.submit_batch_with_db(
        &[forged.into(), second.clone(), third.clone()],
        &db,
        0,
        &Sequential,
    );
    assert!(invalid.iter().all(Result::is_err));
    assert_eq!(pool.status(), (0, 0));

    // Alter the middle signature and preserve both its proposed successor
    // and the last transaction. Only the first payment can reserve funds.
    let mut forged = second.to_vec();
    *forged.last_mut().unwrap() ^= 1;
    let results = pool.submit_batch_with_db(
        &[first.clone(), forged.into(), third.clone()],
        &db,
        0,
        &Sequential,
    );
    assert_eq!(results[0], Ok(keccak256(&first)));
    assert!(results[1].is_err() && results[2].is_err());
    assert_eq!(pool.pending_nonce(wallet.address(), 0), Some(1));

    // A client can retry the original bytes. Evicting the middle payment
    // breaks the chain, so its dependent cannot keep a reservation.
    let hash = pool.submit_raw_tx_with_db(second, &db, 0).unwrap();
    pool.submit_raw_tx_with_db(third.clone(), &db, 0).unwrap();
    pool.evict_hashes(&[hash]);
    assert!(pool.get_tx(keccak256(&third)).is_none());
    assert_eq!(pool.status(), (1, first.len() as u64));
}

#[test]
fn wots_a_forged_duplicate_cannot_redirect_the_next_signature() {
    let wallet = Wallet::native(&Secret::new([48; 32]), DEFAULT_CHAIN_ID);
    let mut alloc = base_alloc();
    fund(&mut alloc, wallet.address());
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let first = native_payment(&wallet, RECEIVER, 0);
    let next = native_payment(&wallet, RECEIVER, 1).encode_2718();

    // Tamper only with the successor key. The valid opening is submitted
    // either in the same batch or in a preceding request.
    let mut forged = first.clone();
    let mut sig = forged.signers[0].signature.to_vec();
    sig[8] ^= 1;
    forged.signers[0].signature = sig.into();
    for together in [true, false] {
        let pool = Mempool::new(MempoolConfig::default());
        let mut inputs = vec![forged.encode_2718(), next.clone()];
        if together {
            inputs.insert(0, first.encode_2718());
        } else {
            pool.submit_raw_tx_with_db(first.encode_2718(), &db, 0)
                .unwrap();
        }

        // The failed duplicate cannot replace the first reservation or
        // supply the verification key for the next payment.
        let results = pool.submit_batch_with_db(&inputs, &db, 0, &Sequential);
        assert!(results[inputs.len() - 2].is_err());
        assert_eq!(results.last(), Some(&Ok(keccak256(&next))));
        assert_eq!(pool.status().0, 2);
    }
}

#[test]
fn wots_uses_the_account_nonce_across_changes_of_signer() {
    // Enrollment consumes the first key before the first WOTS+C transaction.
    let (key, owner) = secp_key(61);
    let wallet = Wallet::registered(&Secret::new([101; 32]), DEFAULT_CHAIN_ID, owner, 0);
    let mut alloc = base_alloc();
    fund(&mut alloc, owner);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let (_, add) =
        add_full_access_key_calldata(owner, KeyType::WotsC, &wallet.public_key(), 0, |_| {
            wallet.proof(TxAuthRole::FullAccess, 1, |_| true).unwrap()
        });
    apply_checked(
        &mut db,
        1,
        &[(
            eip1559(&key, 0, ACCOUNT_MANAGER_ADDRESS, 600_000, add),
            owner,
        )],
        &[true],
    );

    // The middle transaction uses the Ethereum key. It takes nonce two
    // without advancing the WOTS+C signing step.
    let payment = |nonce, step| {
        wallet
            .payment(
                TxAaNative {
                    nonce,
                    ..payment_call(RECEIVER)
                },
                1,
                step,
                |_| true,
            )
            .unwrap()
            .encode_2718()
    };
    let txs = [
        payment(1, 1),
        eip1559(&key, 2, RECEIVER, 60_000, Bytes::new()),
        payment(3, 2),
    ];
    let pool = Mempool::new(MempoolConfig::default());
    let results = pool.submit_batch_with_db(&txs, &db, 0, &Sequential);
    assert_eq!(results, txs.each_ref().map(|tx| Ok(keccak256(tx))));
    apply_checked(&mut db, 2, &txs.map(|raw| (raw, owner)), &[true; 3]);
    assert_eq!(db.accounts[&owner].as_ref().unwrap().nonce, 4);
    assert_eq!(wots_cursor(&db, &wallet), 3);
}

#[test]
fn wots_batch_checks_each_successive_head_even_when_the_call_reverts() {
    let wallet = Wallet::native(&Secret::new([47; 32]), DEFAULT_CHAIN_ID);
    let owner = wallet.address();
    let mut alloc = base_alloc();
    fund(&mut alloc, owner);
    deploy(&mut alloc, CHASE_CONTRACT, vec![0x5f, 0x5f, 0xfd]);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let payment = |step, target| {
        let tx = native_payment(&wallet, target, step);
        (tx.encode_2718(), owner)
    };
    apply_checked(&mut db, 1, &[payment(0, RECEIVER)], &[true]);

    // Exercise both full groups and the partial group. Each payment needs
    // its predecessor's successor, including the call that reverts.
    let txs: Vec<_> = (1..=257)
        .map(|step| payment(step, if step == 1 { CHASE_CONTRACT } else { RECEIVER }))
        .collect();
    let ordered = propose(&db, 2, &txs, false).unwrap();
    let replay = follow(&db, 2, &txs).unwrap();
    assert_eq!(ordered.diff, replay.diff);
    assert_eq!(ordered.receipts, replay.receipts);
    assert!(!replay.receipts[0].status);
    assert!(replay.receipts[1..].iter().all(|r| r.status));

    // A forged signature leaves the EVM call and the successor unchanged.
    let forged = |raw: &Bytes| {
        let mut tx = TxAaNative::decode_2718(raw).unwrap();
        let mut signature = tx.signers[0].signature.to_vec();
        let byte = signature.iter_mut().rev().find(|b| **b != 0).unwrap();
        *byte = if *byte == 1 { 2 } else { 1 };
        tx.signers[0].signature = signature.into();
        tx.encode_2718()
    };
    for i in [0, 128, 256] {
        let mut bad = txs.clone();
        bad[i].0 = forged(&txs[i].0);
        assert!(
            matches!(follow(&db, 2, &bad), Err(ExecutionError::Invalid(reason))
            if reason.contains("signature"))
        );
    }
    assert_eq!(wots_cursor(&db, &wallet), 1);

    // A single submission spans several verification batches. A forged
    // link can never supply a key to the following batch.
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
    let mut raws: Vec<_> = txs.iter().map(|(raw, _)| raw.clone()).collect();
    let pool = Mempool::new(MempoolConfig::default());
    raws[127] = forged(&raws[127]);
    let results = pool.submit_batch_with_db(&raws, &db, 0, &rayon);
    assert!(results[..127].iter().all(Result::is_ok));
    assert!(results[127..].iter().all(Result::is_err));
    assert_eq!(pool.status().0, 127);

    // The valid suffix extends the original prefix. With one predecessor
    // retired, the same stale view can no longer authorize the suffix.
    raws[127] = txs[127].0.clone();
    let suffix = &raws[127..];
    let results = pool.submit_batch_with_db(suffix, &db, 0, &rayon);
    assert_eq!(results.len(), suffix.len());
    for (result, raw) in results.iter().zip(suffix) {
        assert_eq!(*result, Ok(keccak256(raw)));
    }
    assert_eq!(pool.pending_nonce(owner, 0), Some(258));
    pool.evict_hashes(&[keccak256(&suffix[0])]);
    pool.prune_nonces(&[((owner, 0), 2)]);
    assert!(
        pool.submit_batch_with_db(suffix, &db, 0, &rayon)
            .iter()
            .all(Result::is_err)
    );
    assert_eq!(pool.status().0, 126);

    // A forged signature cannot reserve the nonce. Both valid payments
    // can then enter the same batch in order.
    let pool = Mempool::new(MempoolConfig::default());
    let inputs = [
        forged(&txs[0].0),
        Bytes::new(),
        txs[0].0.clone(),
        txs[1].0.clone(),
    ];
    let admitted = pool.submit_batch_with_db(&inputs, &db, 0, &rayon);
    assert_eq!(admitted.len(), inputs.len());
    assert!(admitted[0].is_err() && admitted[1].is_err());
    assert_eq!(admitted[2], Ok(keccak256(&txs[0].0)));
    assert_eq!(admitted[3], Ok(keccak256(&txs[1].0)));
    assert_eq!(pool.status().0, 2);
    db.apply_diff(&replay.diff);
    assert_eq!(wots_cursor(&db, &wallet), 1 + txs.len() as u64);
}

#[test]
fn mixed_witnesses_must_all_pass_even_above_threshold() {
    // Either owner alone is enough. Both slots are bound into this payment.
    let wallet = Wallet::native(&Secret::new([73; 32]), DEFAULT_CHAIN_ID);
    let owner = wallet.address();
    let second = MlDsaPrivateKey::<MlDsa65>::from_seed(74);
    let sign = |digest: B256| {
        Bytes::copy_from_slice(&second.sign(AA_CRYPTO_NAMESPACE, digest.as_slice()).encode())
    };
    let (_, add) = add_full_access_key_calldata(
        owner,
        KeyType::MlDsa65,
        &Bytes::copy_from_slice(&second.public_key().encode()),
        0,
        sign,
    );
    let mut alloc = base_alloc();
    fund(&mut alloc, owner);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let opening = TxAaNative {
        value: U256::ZERO,
        gas_limit: 2_000_000,
        data: add,
        ..payment_call(ACCOUNT_MANAGER_ADDRESS)
    };
    let opening = wallet.payment(opening, 1, 0, |_| true).unwrap();
    apply_checked(&mut db, 1, &[(opening.encode_2718(), owner)], &[true]);

    // Prepare local evidence that matches this exact pair of witnesses.
    let mut tx = TxAaNative {
        sender: owner,
        nonce: 1,
        signers: (1..=2)
            .map(|key_slot| AaSignerWitness {
                key_slot,
                signature: Bytes::new(),
            })
            .collect(),
        ..payment_call(RECEIVER)
    };
    tx.signers[0].signature = wallet.cosign(&tx, 1, |_| true).unwrap();
    tx.signers[1].signature = sign(tx.signing_digest());
    let raw = tx.encode_2718();
    let block = evm2::env::BlockEnv::<CwEvmTypes> {
        gas_limit: U256::from(DEFAULT_BLOCK_GAS_LIMIT),
        ..Default::default()
    };
    let mut evm =
        commonware_evm_rules::build_evm(DEFAULT_CHAIN_ID, block, evm2::evm::DbRef::new(&db), []);
    let checks = Check::prepare(&mut evm, &decode_cw_tx(&raw, owner).unwrap()).unwrap();
    let verified: Vec<_> = Check::authenticate(checks)
        .into_iter()
        .map(Option::unwrap)
        .collect();
    assert_eq!(verified.len(), 2);

    // The detached call succeeds with either signature corrupted. The final
    // verdict must still reject the block and leave the nonce available.
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
    let pool = Mempool::new(MempoolConfig::default());
    for bad in 0..2 {
        let mut altered = tx.clone();
        let mut bytes = altered.signers[bad].signature.to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        altered.signers[bad].signature = bytes.into();
        let forged = altered.encode_2718();
        let signed = decode_cw_tx(&forged, owner).unwrap();
        let checks = Check::authenticate(Check::prepare(&mut evm, &signed).unwrap());
        assert!(checks[bad].is_none());
        assert!(checks[1 - bad].is_some());
        let mut batch = SignatureBatch::new(&rayon);
        batch.transact(&mut evm, &signed, &verified).unwrap();
        assert!(rayon.block_on(batch.finish()).is_err());
        assert!(matches!(
            pool.submit_raw_tx_with_db(forged.clone(), &db, 0),
            Err(MempoolError::InvalidSignature(_))
        ));
        assert_eq!(pool.status().0, 0);
        assert!(matches!(
            follow(&db, 2, &[(forged, owner)]),
            Err(ExecutionError::Invalid(_))
        ));
    }

    // The original payment consumes exactly one account nonce and one position.
    pool.submit_raw_tx_with_db(raw.clone(), &db, 0).unwrap();
    drop(evm);
    apply_checked(&mut db, 2, &[(raw, owner)], &[true]);
    assert_eq!(db.accounts[&owner].as_ref().unwrap().nonce, 2);
    assert_eq!(wots_cursor(&db, &wallet), 2);
}

#[test]
fn wots_second_owner_can_replace_a_lost_spending_key() {
    let first = Wallet::native(&Secret::new([31; 32]), DEFAULT_CHAIN_ID);
    let owner = first.address();
    let backup = Wallet::registered(&Secret::new([32; 32]), DEFAULT_CHAIN_ID, owner, 0);
    let fresh = Wallet::registered(&Secret::new([33; 32]), DEFAULT_CHAIN_ID, owner, 0);
    let mut alloc = base_alloc();
    fund(&mut alloc, owner);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let manage = |nonce, data| TxAaNative {
        nonce,
        value: U256::ZERO,
        gas_limit: 2_000_000,
        data,
        ..payment_call(ACCOUNT_MANAGER_ADDRESS)
    };

    // The first transaction opens slot 1 and adds an independent owner in slot 2.
    let (_, add) =
        add_full_access_key_calldata(owner, KeyType::WotsC, &backup.public_key(), 0, |_| {
            backup.proof(TxAuthRole::FullAccess, 1, |_| true).unwrap()
        });
    let opening = first.payment(manage(0, add), 1, 0, |_| true).unwrap();
    apply_checked(&mut db, 1, &[(opening.encode_2718(), owner)], &[true]);
    assert_eq!(wots_cursor(&db, &first), 1);
    assert_eq!(wots_cursor(&db, &backup), 1);

    // A previously signed call names the nonce immediately after the edit.
    let pay = || TxAaNative {
        nonce: 2,
        ..payment_call(RECEIVER)
    };
    let old = first.payment(pay(), 1, 1, |_| true).unwrap().encode_2718();
    drop(first);

    // Only slot 2 authorizes the edit. The incoming key proves possession.
    let rotate = IAccountManager::rotateKeyCall {
        slot: 1,
        newKeyType: KeyType::WotsC as u8,
        newPubkey: fresh.public_key(),
        popSig: fresh.proof(TxAuthRole::FullAccess, 1, |_| true).unwrap(),
    };
    let edit = backup
        .payment(manage(1, rotate.abi_encode().into()), 2, 1, |_| true)
        .unwrap();
    let pool = Mempool::new(MempoolConfig::default());
    pool.submit_raw_tx_with_db(edit.encode_2718(), &db, 0)
        .unwrap();
    apply_checked(&mut db, 2, &[(edit.encode_2718(), owner)], &[true]);
    assert_eq!(wots_cursor(&db, &backup), 2);
    assert_eq!(wots_cursor(&db, &fresh), 1);

    // Both messages use slot 1, nonce 2 and signing position 1. Only the new key works.
    assert!(pool.submit_raw_tx_with_db(old.clone(), &db, 0).is_err());
    assert!(follow(&db, 3, &[(old, owner)]).is_err());
    let tx = fresh.payment(pay(), 1, 1, |_| true).unwrap().encode_2718();
    pool.submit_raw_tx_with_db(tx.clone(), &db, 0).unwrap();
    apply_checked(&mut db, 3, &[(tx, owner)], &[true]);
    assert_eq!(db.accounts[&owner].as_ref().unwrap().nonce, 3);
    assert_eq!(wots_cursor(&db, &fresh), 2);
    assert_eq!(wots_cursor(&db, &backup), 2);
}

#[test]
fn slot_zero_works_for_registered_transactions_and_contract_signatures() {
    let (key, owner) = secp_key(68);
    let (sender, relayer) = secp_key(69);
    let replacement = MlDsaPrivateKey::<MlDsa65>::from_seed(68);
    let public = Bytes::copy_from_slice(&replacement.public_key().encode());
    let id = key_blob_id(&encode_key_blob(KeyType::MlDsa65, &public).unwrap());
    let sign = |digest: B256| {
        Bytes::copy_from_slice(
            &replacement
                .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
                .encode(),
        )
    };
    let mut alloc = base_alloc();
    fund(&mut alloc, owner);
    fund(&mut alloc, relayer);
    deploy(&mut alloc, PRECOMPILE_PROBE, precompile_probe_bytecode());
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    // Replace the Ethereum key without adding a second owner first.
    let call = IAccountManager::rotateKeyCall {
        slot: 0,
        newKeyType: KeyType::MlDsa65 as u8,
        newPubkey: public,
        popSig: sign(pop_digest(
            DEFAULT_CHAIN_ID,
            owner,
            id,
            TxAuthRole::FullAccess as u8,
            1,
        )),
    };
    apply_checked(
        &mut db,
        1,
        &[(
            eip1559(
                &key,
                0,
                ACCOUNT_MANAGER_ADDRESS,
                900_000,
                call.abi_encode().into(),
            ),
            owner,
        )],
        &[true],
    );

    // The old EOA now sends a registered call with one slot-zero witness.
    let raw = aa_registered_tx(owner, 1, RECEIVER, 500_000, Bytes::new(), 0, sign);
    let pool = Mempool::new(MempoolConfig::default());
    pool.submit_raw_tx_with_db(raw.clone(), &db, 0).unwrap();
    apply_checked(&mut db, 2, &[(raw, owner)], &[true]);

    // The zero prefix selects the counted format, even for one witness.
    let hash = keccak256(b"order");
    let signature = sign(eip1271_digest(DEFAULT_CHAIN_ID, owner, hash));
    let mut counted = counted_signatures(&[(0, &signature)]);
    let probe =
        |bytes: Vec<u8>| contract_signature(&db, (&sender, relayer), owner, hash, bytes.into());
    assert_eq!(probe(counted.clone()), EIP1271_MAGIC.0);
    counted[4] = 1;
    assert_eq!(probe(counted), EIP1271_INVALID.0);
}

#[test]
fn direct_rotation_to_wots_can_restore_the_ethereum_signer() {
    let (key, owner) = secp_key(67);
    let wallet = Wallet::registered(&Secret::new([114; 32]), DEFAULT_CHAIN_ID, owner, 0);
    let mut alloc = base_alloc();
    fund(&mut alloc, owner);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    // A bad proof leaves the Ethereum key usable. The real proof replaces it.
    let mut rotation = IAccountManager::rotateKeyCall {
        slot: 0,
        newKeyType: KeyType::WotsC as u8,
        newPubkey: wallet.public_key(),
        popSig: Bytes::new(),
    };
    let edit = |nonce, data| {
        (
            eip1559(&key, nonce, ACCOUNT_MANAGER_ADDRESS, 700_000, data),
            owner,
        )
    };
    let invalid = edit(0, rotation.abi_encode().into());
    rotation.popSig = wallet.proof(TxAuthRole::FullAccess, 1, |_| true).unwrap();
    apply_checked(
        &mut db,
        1,
        &[invalid, edit(1, rotation.abi_encode().into())],
        &[false, true],
    );
    assert_eq!(wots_cursor(&db, &wallet), 1);

    // Both Ethereum signing modes have the right nonce and a valid signature.
    let ethereum = eip1559(&key, 2, RECEIVER, 21_000, Bytes::new());
    let implicit = implicit_call(
        &key,
        owner,
        2,
        u128::from(DEFAULT_BASE_FEE) + 1,
        Bytes::new(),
    );
    let pool = Mempool::new(MempoolConfig::default());
    for raw in [&ethereum, &implicit] {
        assert!(matches!(
            pool.submit_raw_tx_with_db(raw.clone(), &db, 0),
            Err(MempoolError::InvalidTransaction(_))
        ));
        assert!(propose(&db, 2, &[(raw.clone(), owner)], false).is_err());
    }

    // A slot-zero payment uses account nonce two and signing position one.
    let (id, add) = add_full_access_key_calldata(
        owner,
        KeyType::Secp256k1,
        &Bytes::copy_from_slice(owner.as_slice()),
        0,
        |d| Bytes::copy_from_slice(&sign_secp_digest(&key, d).as_rsy()),
    );
    let call = TxAaNative {
        value: U256::ZERO,
        data: add,
        ..payment_call(ACCOUNT_MANAGER_ADDRESS)
    };
    let tx = wallet
        .payment(TxAaNative { nonce: 2, ..call }, 0, 1, |_| true)
        .unwrap();
    let hash = pool
        .submit_raw_tx_with_db(tx.encode_2718(), &db, 0)
        .unwrap();
    assert_eq!(
        pool.get_tx(hash).unwrap().wots_key_id,
        Some(wallet.key_id())
    );
    assert_eq!(pool.pending_nonce(owner, 0), Some(3));
    assert_eq!(pool.pending_nonce(owner, 1), None);
    apply_checked(&mut db, 2, &[(tx.encode_2718(), owner)], &[true]);
    assert_eq!(
        db.storage[&(ACCOUNT_MANAGER_ADDRESS, slot_active_key_id(owner, id))],
        U256::from(2)
    );

    // The restored owner must sign for the next ordinary nonce.
    let ethereum = eip1559(&key, 3, RECEIVER, 21_000, Bytes::new());
    let implicit = implicit_call(
        &key,
        owner,
        3,
        u128::from(DEFAULT_BASE_FEE) + 1,
        Bytes::new(),
    );
    for raw in [&ethereum, &implicit] {
        Mempool::new(MempoolConfig::default())
            .submit_raw_tx_with_db(raw.clone(), &db, 0)
            .unwrap();
    }
    apply_checked(&mut db, 3, &[(implicit, owner)], &[true]);
    let revoke = IAccountManager::revokeKeyCall { slot: 0 }
        .abi_encode()
        .into();
    apply_checked(&mut db, 4, &[edit(4, revoke)], &[true]);
}

#[test]
fn wots_enrollment_consumes_a_position_and_cannot_be_replayed() {
    let (key, owner) = secp_key(60);
    let wallet = Wallet::registered(&Secret::new([99; 32]), DEFAULT_CHAIN_ID, owner, 0);
    let mut alloc = base_alloc();
    fund(&mut alloc, owner);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let proof = wallet.proof(TxAuthRole::FullAccess, 1, |_| true).unwrap();
    let (_, add) =
        add_full_access_key_calldata(owner, KeyType::WotsC, &wallet.public_key(), 0, |_| {
            proof.clone()
        });
    let call = |nonce, data| {
        (
            eip1559(&key, nonce, ACCOUNT_MANAGER_ADDRESS, 600_000, data),
            owner,
        )
    };

    // A proof is itself a use of position zero. The next payment starts at step one.
    apply_checked(&mut db, 1, &[call(0, add.clone())], &[true]);
    assert_eq!(wots_cursor(&db, &wallet), 1);
    let tx = wallet
        .payment(
            TxAaNative {
                nonce: 1,
                ..payment_call(RECEIVER)
            },
            1,
            1,
            |_| true,
        )
        .unwrap();
    let pending = wallet
        .payment(
            TxAaNative {
                nonce: 4,
                ..payment_call(RECEIVER)
            },
            1,
            2,
            |_| true,
        )
        .unwrap();
    let revoke = IAccountManager::revokeKeyCall { slot: 1 }
        .abi_encode()
        .into();
    apply_checked(
        &mut db,
        2,
        &[(tx.encode_2718(), owner), call(2, revoke), call(3, add)],
        &[true, true, false],
    );
    assert!(propose(&db, 3, &[(pending.encode_2718(), owner)], false).is_err());
}

#[test]
fn wots_witness_advances_the_full_position_without_wrapping() {
    let mut bytes = [0; wots::WITNESS_LEN];
    for position in [u64::from(u32::MAX), u64::MAX - 1] {
        bytes[..8].copy_from_slice(&position.to_be_bytes());
        let witness = wots::Witness::parse(&bytes).unwrap();
        assert_eq!(witness.cursor(), position);
        assert_eq!(wots::cursor(witness.successor()), Some(position + 1));
    }
    bytes[..8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(wots::Witness::parse(&bytes).is_err());
}

#[test]
fn wots_reservations_bind_the_message_and_retries_reproduce_the_bytes() {
    let wallet = Wallet::native(&Secret::new([111; 32]), DEFAULT_CHAIN_ID);
    let mut reserved = None;
    let mut reserve = |record| *reserved.get_or_insert(record) == record;
    let first = wallet
        .payment(payment_call(RECEIVER), 1, 0, &mut reserve)
        .unwrap();
    assert_eq!(
        first,
        wallet
            .payment(payment_call(RECEIVER), 1, 0, &mut reserve)
            .unwrap()
    );
    assert!(
        wallet
            .payment(payment_call(CHASE_CONTRACT), 1, 0, &mut reserve)
            .is_err()
    );
    assert!(
        wallet
            .payment(payment_call(RECEIVER), 2, 0, |_| unreachable!())
            .is_err()
    );
    assert!(
        wallet
            .payment(
                TxAaNative {
                    nonce: 1,
                    ..payment_call(RECEIVER)
                },
                1,
                u64::MAX,
                |_| unreachable!()
            )
            .is_err()
    );
    let signature = &first.signers[0].signature;
    assert_eq!(signature.len(), wots::WITNESS_LEN);
    assert!(wots::Witness::parse(&signature[..signature.len() - 1]).is_err());
    assert!(
        verify_signature(
            KeyType::WotsC,
            &wallet.public_key(),
            first.signing_digest(),
            signature
        )
        .is_err()
    );
}
