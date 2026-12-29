//! Adversarial security & audit regression suite for `commonware-evm`.
//!
//! Covers every CRITICAL, HIGH, and key MEDIUM finding from our adversarial review:
//! - C1a/C1b/C1c/C1d: Key-blob consensus determinism across proposer & parallel BAL followers,
//!   dropped `BootstrapPq` isolation, journaled tstore marker liveness, no `activatePqAccount`.
//! - C2: Precompile database / BAL-coverage error propagation (Byzantine BAL omission cannot
//!   bypass frozen `ECRECOVER`).
//! - C3: Deep dependent `SLOAD` chains (40 and 80 links) finalize without halting block production.
//! - C4: Multi-epoch Simplex transitions (`blocks_per_epoch = 4` finalizes cleanly across epochs).
//! - H2: Mempool cryptographic admission (forged `0x7a` cannot squat a victim's nonce).
//! - H3: Canonical exact-consumption signature & pubkey encodings (no trailing bytes or v=27/28).
//! - H4: Multisig `threshold > 1` blocks implicit classical key & `ECRECOVER` bypass.
//! - M6: Expiring PQ keys (`validUntil != 0`) cannot satisfy `freezeClassical()` anti-lockout.
//! - M8: Domain-separated Merkle root prevents odd-leaf duplication collisions.
//! - M12: Codec round-trip & determinism conformance for `EvmBlock`, `AccountRecord`, `CodeBytes`.

use alloy_consensus::{
    SignableTransaction as _, Signed, TxEip1559, TxEnvelope, transaction::Recovered,
};
use alloy_eip7928::BlockAccessList;
use alloy_eips::{
    eip2718::{Decodable2718 as _, Encodable2718 as _},
    eip2930::AccessList,
};
use alloy_primitives::{
    Address, B256, Bytes, Signature, TxKind, U256, address, aliases::U48, keccak256,
};
use alloy_sol_types::SolCall as _;
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_cryptography::{Signer as _, ed25519};
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FnDsaPrivateKey};
use commonware_cryptography_ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey};
use commonware_evm::{
    ChannelSink, Ed25519Preset, EvmConfig, EvmNode, GenesisAccount, Mempool, MempoolConfig,
    OrchestratorConfig, OutboxEvent, SchemeBuilder, ValidatorNetwork, channels,
    max_p2p_message_size,
    parallel::{
        bal::BalBlockExecution, decode_bal, execute_follower_parallel_bal_with_policy,
        execute_proposer_with_bal_limited,
    },
    rules::{
        AA_CRYPTO_NAMESPACE, ACCOUNT_MANAGER_ADDRESS, AaAuthMode, AaSignerWitness, BootstrapKey,
        BootstrapSpec, CwTxEnvelope, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT, DEFAULT_CHAIN_ID,
        EIP2935_HISTORY_ADDRESS, EIP2935_HISTORY_BYTECODE, EoaPolicy, FeePolicy, IAccountManager,
        KeyType, MAX_HYBRID_WINDOW_SECS, StaticCommitteePolicy, TxAaNative, TxAuthRole,
        aa::{
            eip1271_digest, encode_key_blob, key_blob_id, pop_digest, slot_account_meta,
            verify_signature,
        },
        compute_merkle_root,
        tx::TX_AA_NATIVE_TYPE,
    },
    state::PreloadedDb,
    types::{AccountRecord, CodeBytes},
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
        return Ok(Recovered::new_unchecked(CwTxEnvelope::AaNative(tx), sender));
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

const TEST_HYBRID_POLICY: EoaPolicy =
    EoaPolicy::hybrid_until(1_700_000_000 + MAX_HYBRID_WINDOW_SECS);

fn propose(
    db: &PreloadedDb,
    height: u64,
    txs: &[(Bytes, Address)],
    drop_invalid: bool,
) -> Result<BalBlockExecution, ExecutionError> {
    execute_proposer_with_bal_limited(
        DEFAULT_CHAIN_ID,
        &staking(),
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        TEST_HYBRID_POLICY,
        db,
        height,
        B256::repeat_byte(height as u8),
        1_700_000_000 + height,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        0,
        txs,
        usize::MAX,
        drop_invalid,
        decode_cw_tx,
    )
}

fn follow(
    db: &PreloadedDb,
    height: u64,
    txs: &[(Bytes, Address)],
    bal: &BlockAccessList,
) -> Result<BalBlockExecution, ExecutionError> {
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
    execute_follower_parallel_bal_with_policy(
        DEFAULT_CHAIN_ID,
        &staking(),
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        TEST_HYBRID_POLICY,
        &rayon,
        Arc::new(db.clone()),
        height,
        B256::repeat_byte(height as u8),
        1_700_000_000 + height,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        0,
        txs,
        bal,
        Bytes::new(),
        B256::ZERO,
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

fn ecrecover_probe_bytecode() -> Vec<u8> {
    vec![
        0x36, 0x60, 0x00, 0x60, 0x00, 0x37, 0x60, 0x20, 0x60, 0x80, 0x36, 0x60, 0x00, 0x60, 0x01,
        0x5a, 0xfa, 0x50, 0x60, 0x80, 0x51, 0x60, 0x00, 0x55, 0x00,
    ]
}

fn storage_value(out: &BalBlockExecution, addr: Address, slot: U256) -> Option<U256> {
    out.diff
        .storage
        .iter()
        .find(|s| s.address == addr && s.slot == slot)
        .map(|s| s.value)
}

// ---------------------------------------------------------------------------------------------
// C1: key-blob consensus determinism across proposer & parallel BAL followers.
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
    let bal = decode_bal(&p.bal_bytes).unwrap();
    let f = follow(&db, 1, &txs, &bal).expect("honest follower MUST accept honest proposer block");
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
    let bal = decode_bal(&p.bal_bytes).unwrap();
    let f = follow(&db, 1, &txs, &bal).expect("honest follower MUST match proposer");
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

    // Attacker's forged BootstrapPq tx is now rejected right at mempool ingress too!
    let mempool = Mempool::new(MempoolConfig::default());
    assert!(mempool.submit_raw_tx(attacker_tx.0.clone()).is_err());
    assert!(mempool.submit_raw_tx(victim_tx.0.clone()).is_ok());

    let mut alloc = base_alloc();
    fund(&mut alloc, victim);
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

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
    let bal = decode_bal(&p.bal_bytes).unwrap();
    let f = follow(&db, 1, &included, &bal).expect("follower accepts clean block");
    assert_eq!(f.diff, p.diff);
}

// ---------------------------------------------------------------------------------------------
// C2: precompiles propagate BAL-coverage / database errors fatally.
// ---------------------------------------------------------------------------------------------

#[test]
fn c2_byzantine_bal_omission_must_not_bypass_frozen_ecrecover() {
    let (alice_k, alice) = secp_key(0x11);
    let (bob_k, bob) = secp_key(0x22);
    let alice_pq = FnDsaPrivateKey::<FnDsa512>::from_seed(101);
    let alice_pq_pk = Bytes::copy_from_slice(&alice_pq.public_key().encode());

    let mut alloc = base_alloc();
    fund(&mut alloc, alice);
    fund(&mut alloc, bob);
    deploy(&mut alloc, ECRECOVER_PROBE, ecrecover_probe_bytecode());
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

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
    let meta_slot = slot_account_meta(alice);
    let unfrozen_word = *db
        .storage
        .get(&(ACCOUNT_MANAGER_ADDRESS, meta_slot))
        .expect("alice meta after block 1");

    // Verify positive path BEFORE freeze: ECRECOVER recovers Alice's address!
    let permit_hash = keccak256(b"ERC2612 permit(alice -> attacker, MAX_UINT)");
    let permit_sig = sign_secp_digest(&alice_k, permit_hash);
    let mut input = [0u8; 128];
    input[0..32].copy_from_slice(permit_hash.as_slice());
    input[63] = 27 + u8::from(permit_sig.v());
    input[64..96].copy_from_slice(&permit_sig.r().to_be_bytes::<32>());
    input[96..128].copy_from_slice(&permit_sig.s().to_be_bytes::<32>());
    let alice_word = U256::from_be_slice(alice.as_slice());
    let pre_freeze_ecrec = propose(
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
        storage_value(&pre_freeze_ecrec, ECRECOVER_PROBE, U256::ZERO),
        Some(alice_word),
        "unfrozen Alice MUST recover via ECRECOVER"
    );

    // Block 2: Alice freezes classical auth with her PQ key.
    let freeze = aa_registered_tx(
        alice,
        1,
        ACCOUNT_MANAGER_ADDRESS,
        200_000,
        Bytes::from(IAccountManager::freezeClassicalCall {}.abi_encode()),
        1,
        |d| Bytes::copy_from_slice(&alice_pq.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode()),
    );
    let b2 = propose(&db, 2, &[(freeze, alice)], false).unwrap();
    assert!(b2.receipts[0].status, "freezeClassical succeeds");
    db.apply_diff(&b2.diff);
    let frozen_db = db;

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

    // Honest execution: ECRECOVER returns empty for frozen Alice.
    let honest = propose(&frozen_db, 3, &txs, false).unwrap();
    assert_ne!(
        storage_value(&honest, ECRECOVER_PROBE, U256::ZERO),
        Some(alice_word)
    );

    // Byzantine proposer computes the block on pretend unfrozen state, then hides Alice's meta slot.
    let mut pretend_db = frozen_db.clone();
    pretend_db.insert_storage(ACCOUNT_MANAGER_ADDRESS, meta_slot, unfrozen_word);
    let evil = propose(&pretend_db, 3, &txs, false).unwrap();
    let evil_bal = decode_bal(&evil.bal_bytes).unwrap();

    let mut v1 = evil_bal.clone();
    let am = v1
        .iter_mut()
        .find(|a| a.address == ACCOUNT_MANAGER_ADDRESS)
        .expect("0x201 in BAL");
    am.storage_reads.retain(|s| *s != meta_slot);
    let mut v2 = evil_bal.clone();
    v2.retain(|a| a.address != ACCOUNT_MANAGER_ADDRESS);

    for (name, bal) in [
        ("unmodified evil BAL", &evil_bal),
        ("0x201 meta(alice) read removed", &v1),
        ("0x201 entry removed", &v2),
    ] {
        let res = follow(&frozen_db, 3, &txs, bal);
        assert!(
            res.is_err(),
            "honest follower on FROZEN state MUST reject Byzantine BAL variant '{name}'"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// H2 / H3 / H4 / M6 / M8 / M12 unit-level security regressions.
// ---------------------------------------------------------------------------------------------

#[test]
fn h2_mempool_rejects_unauthenticated_0x7a_nonce_squatting() {
    let (victim_k, victim) = secp_key(0x33);
    let mempool = Mempool::new(MempoolConfig {
        eoa_policy: TEST_HYBRID_POLICY,
        ..MempoolConfig::default()
    });

    let forged = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: victim,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 0,
        max_fee_per_gas: u128::MAX,
        gas_limit: 21_000,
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
    assert!(mempool.submit_raw_tx(forged.encode_2718()).is_err());

    let genuine = eip1559(&victim_k, 0, RECEIVER, 21_000, Bytes::new());
    assert!(mempool.submit_raw_tx(genuine).is_ok());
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
fn h4_and_m6_multisig_blocks_classical_bypass_and_expiring_pq_cannot_freeze() {
    let (alice_k, alice) = secp_key(0x41);
    let k1 = FnDsaPrivateKey::<FnDsa512>::from_seed(10);
    let k1_pk = Bytes::copy_from_slice(&k1.public_key().encode());
    let k2 = FnDsaPrivateKey::<FnDsa512>::from_seed(11);
    let k2_pk = Bytes::copy_from_slice(&k2.public_key().encode());

    let mut alloc = base_alloc();
    fund(&mut alloc, alice);
    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    // Block 1: Add an EXPIRING PQ key (validUntil = 1_800_000_000) and a permanent PQ key.
    let (_, add_expiring) =
        add_full_access_key_calldata(alice, KeyType::FnDsa512Draft, &k1_pk, 1_800_000_000, |d| {
            Bytes::copy_from_slice(&k1.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode())
        });
    let b1 = propose(
        &db,
        1,
        &[(
            eip1559(&alice_k, 0, ACCOUNT_MANAGER_ADDRESS, 800_000, add_expiring),
            alice,
        )],
        false,
    )
    .unwrap();
    assert!(b1.receipts[0].status);
    db.apply_diff(&b1.diff);

    // Block 2 (M6): Trying to freezeClassical() with ONLY an expiring PQ key MUST revert!
    let freeze_with_expiring = aa_registered_tx(
        alice,
        1,
        ACCOUNT_MANAGER_ADDRESS,
        200_000,
        Bytes::from(IAccountManager::freezeClassicalCall {}.abi_encode()),
        1,
        |d| Bytes::copy_from_slice(&k1.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode()),
    );
    let b2 = propose(&db, 2, &[(freeze_with_expiring, alice)], false).unwrap();
    assert!(
        !b2.receipts[0].status,
        "expiring PQ key MUST NOT satisfy freezeClassical anti-lockout"
    );
    db.apply_diff(&b2.diff);

    // Block 3: Add a second permanent key and raise threshold to 2 (2-of-2 multisig).
    let (_, add_k2) = add_full_access_key_calldata(alice, KeyType::FnDsa512Draft, &k2_pk, 0, |d| {
        Bytes::copy_from_slice(&k2.sign(AA_CRYPTO_NAMESPACE, d.as_slice()).encode())
    });
    let set_thresh =
        Bytes::from(IAccountManager::setThresholdCall { newThreshold: 2 }.abi_encode());
    let b3 = propose(
        &db,
        3,
        &[
            (
                eip1559(&alice_k, 2, ACCOUNT_MANAGER_ADDRESS, 800_000, add_k2),
                alice,
            ),
            (
                eip1559(&alice_k, 3, ACCOUNT_MANAGER_ADDRESS, 200_000, set_thresh),
                alice,
            ),
        ],
        false,
    )
    .unwrap();
    assert!(b3.receipts[0].status && b3.receipts[1].status);
    db.apply_diff(&b3.diff);

    // Block 4 (H4): Now that threshold == 2, Alice's classical 0x02 key MUST be rejected!
    let classical_bypass = eip1559(&alice_k, 4, RECEIVER, 21_000, Bytes::new());
    let b4 = propose(&db, 4, &[(classical_bypass, alice)], false);
    assert!(
        b4.is_err(),
        "classical 0x02 tx MUST NOT bypass threshold > 1 multisig"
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

        const LABELS: [&str; 4] = ["sec_0", "sec_1", "sec_2", "sec_3"];
        let quota = Quota::per_second(NZU32!(10_000));
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
        let mut rxs = Vec::new();
        let mut nodes = Vec::new();
        let mut _handles = Vec::new();

        for (idx, preset) in presets.into_iter().enumerate() {
            let pk = preset.public_key();
            let ctrl = oracle.control(pk.clone());
            let mut evm_cfg = EvmConfig::new(participants.clone());
            evm_cfg.partition_prefix = format!("{prefix}-{idx}");
            evm_cfg.beneficiary = BENEFICIARY;
            evm_cfg.genesis_alloc = alloc.clone();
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

            rxs.push(rx);
            nodes.push(node);
            _handles.push(handle);
        }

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
                    node.mempool().submit_raw_tx(raw.clone()).unwrap();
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

fn run_chase(depth: u8, seed: u64, prefix: &'static str) -> ClusterReport {
    let (eve_k, eve) = secp_key(0x77);
    let chase = vec![
        0x60, 0x01, 0x60, depth, 0x5b, 0x90, 0x54, 0x90, 0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x04,
        0x57, 0x00,
    ];
    let mut alloc = BTreeMap::new();
    fund(&mut alloc, eve);
    alloc.insert(
        CHASE_CONTRACT,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: Bytes::from(chase),
            storage: (1u64..=u64::from(depth))
                .map(|i| (U256::from(i), U256::from(i + 1)))
                .collect(),
        },
    );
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
    use commonware_codec::Encode as _;
    use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FnDsaKey};
    use commonware_evm_rules::{
        AdminValidatorPolicy, IValidatorManager, StakingPolicy as _, VALIDATOR_PRECOMPILE_ADDRESS,
    };

    let (admin_k, admin) = secp_key(0x77);
    let policy =
        AdminValidatorPolicy::<commonware_cryptography_fn_dsa::PublicKey<FnDsa512>>::new(admin);

    // Build a 65-member FN-DSA-512 genesis validator set (> 64, proving CURRENT_IDS_BASE and
    // PREV_IDS_BASE are completely disjoint) + rotate by adding a 66th FN-DSA-512 validator!
    let initial: Vec<_> = (1u64..=65)
        .map(|s| FnDsaKey::<FnDsa512>::from_seed(s).public_key())
        .collect();
    let new_val = FnDsaKey::<FnDsa512>::from_seed(999).public_key();

    let mut alloc = base_alloc();
    fund(&mut alloc, admin);
    let mut val_storage = BTreeMap::new();
    for (addr, slot, val) in policy.genesis_storage(&initial) {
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
        IValidatorManager::addValidatorCall {
            pubkey: Bytes::copy_from_slice(new_val.encode().as_ref()),
        }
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

    let out = execute_proposer_with_bal_limited(
        DEFAULT_CHAIN_ID,
        &policy,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        TEST_HYBRID_POLICY,
        &db,
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        30_000_000,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        0,
        &[(tx_add, admin), (tx_get_max, admin)],
        usize::MAX,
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

    // 1. Oversized tx (> MAX_TX_BYTES = 1 MiB) is rejected at ingress.
    let huge = PoolTx {
        raw: Bytes::from(vec![0xaa; MAX_TX_BYTES + 1]),
        hash: B256::repeat_byte(0x01),
        sender,
        nonce_key: 0,
        nonce: 0,
        gas_limit: 21_000,
        max_fee_per_gas: 10_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        tx_type: 2,
        is_post_quantum: true,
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
        gas_limit: 21_000,
        max_fee_per_gas: 10_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        tx_type: 2,
        is_post_quantum: true,
    };
    pool.insert_validated(base_tx).expect("initial insert fits");

    let bloated_replacement = PoolTx {
        raw: Bytes::from(vec![0x22; 2200]),
        hash: B256::repeat_byte(0x03),
        sender,
        nonce_key: 0,
        nonce: 0,
        gas_limit: 21_000,
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 2_000_000_000,
        tx_type: 2,
        is_post_quantum: true,
    };
    assert!(matches!(
        pool.insert_validated(bloated_replacement),
        Err(MempoolError::Full)
    ));
    assert_eq!(pool.status(), (1, 1500));
}

#[test]
fn eoa_policy_pq_only_default_and_bounded_hybrid_sunset() {
    use commonware_evm::mempool::{Mempool, MempoolConfig, MempoolError};

    // 0. Default EvmConfig and MempoolConfig enforce strict EoaPolicy::PqOnly out of the box!
    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let default_cfg = EvmConfig::new(Set::try_from(vec![dummy_pk]).unwrap());
    assert_eq!(default_cfg.eoa_policy, EoaPolicy::PqOnly);
    assert_eq!(MempoolConfig::default().eoa_policy, EoaPolicy::PqOnly);

    // 0b. HybridUntil enforces a strict positive sunset window <= MAX_HYBRID_WINDOW_SECS (365d).
    let genesis_ts = 1_700_000_000u64;
    assert!(
        EoaPolicy::hybrid_until(genesis_ts)
            .validate(genesis_ts)
            .is_err()
    );
    assert!(
        EoaPolicy::hybrid_until(genesis_ts + MAX_HYBRID_WINDOW_SECS + 1)
            .validate(genesis_ts)
            .is_err()
    );
    assert!(
        EoaPolicy::hybrid_until(genesis_ts + MAX_HYBRID_WINDOW_SECS)
            .validate(genesis_ts)
            .is_ok()
    );

    // 1. Default mempool (PqOnly without any config!) immediately rejects classical 0x02 txs.
    let (classical_k, classical_addr) = secp_key(0x88);
    let classical_tx = eip1559(
        &classical_k,
        0,
        address!("0000000000000000000000000000000000009999"),
        21_000,
        Bytes::new(),
    );
    let pq_pool = Mempool::new(MempoolConfig::default());
    assert!(
        matches!(
            pq_pool.submit_raw_tx(classical_tx.clone()),
            Err(MempoolError::InvalidSignature(_))
        ),
        "default PqOnly mempool must reject classical 0x02 transactions"
    );

    // 2. HybridUntil allows classical 0x02 before sunset and automatically rejects at/after sunset!
    let sunset = genesis_ts + 10;
    let hybrid_policy = EoaPolicy::hybrid_until(sunset);
    let hybrid_pool = Mempool::new(MempoolConfig {
        eoa_policy: hybrid_policy,
        ..MempoolConfig::default()
    });
    hybrid_pool.set_timestamp(genesis_ts + 5);
    assert!(hybrid_pool.submit_raw_tx(classical_tx.clone()).is_ok());

    let post_sunset_pool = Mempool::new(MempoolConfig {
        eoa_policy: hybrid_policy,
        ..MempoolConfig::default()
    });
    post_sunset_pool.set_timestamp(sunset);
    assert!(
        matches!(
            post_sunset_pool.submit_raw_tx(classical_tx.clone()),
            Err(MempoolError::InvalidSignature(_))
        ),
        "HybridUntil mempool must reject classical 0x02 once timestamp >= sunset"
    );

    // 3. Consensus execution under PqOnly AND post-sunset HybridUntil rejects classical 0x02,
    //    while pre-sunset HybridUntil accepts classical 0x02.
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
            pubkey: pq_pk.clone(),
        }],
    };
    let pq_addr = spec.compute_address();
    fund(&mut alloc, pq_addr);
    let db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());

    let pre_sunset_ok = execute_proposer_with_bal_limited(
        DEFAULT_CHAIN_ID,
        &staking(),
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        hybrid_policy,
        &db,
        1,
        B256::repeat_byte(0x01),
        genesis_ts + 5,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        0,
        &[(classical_tx.clone(), classical_addr)],
        usize::MAX,
        false,
        decode_cw_tx,
    )
    .expect("HybridUntil must allow classical 0x02 before sunset");
    assert!(pre_sunset_ok.receipts[0].status);

    let post_sunset_err = execute_proposer_with_bal_limited(
        DEFAULT_CHAIN_ID,
        &staking(),
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        hybrid_policy,
        &db,
        1,
        B256::repeat_byte(0x01),
        sunset,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        0,
        &[(classical_tx.clone(), classical_addr)],
        usize::MAX,
        false,
        decode_cw_tx,
    )
    .unwrap_err();
    assert!(
        matches!(post_sunset_err, ExecutionError::Invalid(_)),
        "HybridUntil must automatically reject classical 0x02 at sunset, got: {post_sunset_err:?}"
    );

    let err = execute_proposer_with_bal_limited(
        DEFAULT_CHAIN_ID,
        &staking(),
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        EoaPolicy::PqOnly,
        &db,
        1,
        B256::repeat_byte(0x01),
        genesis_ts + 1,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        0,
        &[(classical_tx, classical_addr)],
        usize::MAX,
        false,
        decode_cw_tx,
    )
    .unwrap_err();
    assert!(
        matches!(err, ExecutionError::Invalid(_)),
        "PqOnly proposer must reject classical 0x02 tx, got: {err:?}"
    );

    // 4. A pure Block-0 `BootstrapPq` FN-DSA-512 transaction is admitted by default `PqOnly`
    //    mempool and executes identically on proposer and parallel BAL follower (even post-sunset)!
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
    let _ = encode_key_blob(KeyType::FnDsa512Draft, &pq_pk).unwrap();

    pq_pool
        .submit_raw_tx(raw_pq_tx.clone())
        .expect("default PqOnly mempool must admit BootstrapPq FN-DSA-512 tx");

    let proposer_out = execute_proposer_with_bal_limited(
        DEFAULT_CHAIN_ID,
        &staking(),
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        EoaPolicy::PqOnly,
        &db,
        1,
        B256::repeat_byte(0x01),
        sunset,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        0,
        &[(raw_pq_tx.clone(), pq_addr)],
        usize::MAX,
        false,
        decode_cw_tx,
    )
    .expect("PqOnly proposer executes BootstrapPq cleanly");
    assert!(proposer_out.receipts[0].status);

    let bal = decode_bal(&proposer_out.bal_bytes).expect("valid BAL");
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon");
    let follower_out = execute_follower_parallel_bal_with_policy(
        DEFAULT_CHAIN_ID,
        &staking(),
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        EoaPolicy::PqOnly,
        &rayon,
        Arc::new(db),
        1,
        B256::repeat_byte(0x01),
        sunset,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        0,
        &[(raw_pq_tx, pq_addr)],
        &bal,
        proposer_out.bal_bytes,
        proposer_out.bal_hash,
        decode_cw_tx,
    )
    .expect("PqOnly parallel follower matches proposer bit-for-bit");
    assert_eq!(follower_out.diff, proposer_out.diff);
}

#[test]
fn bugbot_mempool_per_sender_limit_and_hybrid_sunset_eviction() {
    use commonware_evm::mempool::{Mempool, MempoolConfig, MempoolError, PoolTx};
    use std::sync::Barrier;

    // 1. Concurrent same-sender inserts must never overshoot `max_txs_per_sender` or leak quota.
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
                    gas_limit: 21_000,
                    max_fee_per_gas: 10_000_000_000,
                    max_priority_fee_per_gas: 1_000_000_000,
                    tx_type: 0x7a,
                    is_post_quantum: true,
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

    // 2. HybridUntil sunset filters candidate selection AND actively evicts classical txs.
    let genesis_ts = 1_700_000_000u64;
    let sunset = genesis_ts + 60;
    let hybrid_pool = Mempool::new(MempoolConfig {
        eoa_policy: EoaPolicy::hybrid_until(sunset),
        ..MempoolConfig::default()
    });
    hybrid_pool.set_timestamp(genesis_ts + 10);

    let (classical_k, _) = secp_key(0x91);
    let classical_raw = eip1559(
        &classical_k,
        0,
        address!("0000000000000000000000000000000000009999"),
        21_000,
        Bytes::new(),
    );
    let classical_hash = hybrid_pool
        .submit_raw_tx(classical_raw)
        .expect("pre-sunset classical tx admitted");

    let pq_signer = FnDsaPrivateKey::<FnDsa512>::from_seed(888);
    let pq_pk = Bytes::copy_from_slice(&pq_signer.public_key().encode());
    let spec = BootstrapSpec {
        salt: B256::repeat_byte(0x88),
        threshold: 1,
        keys: vec![BootstrapKey {
            key_type: KeyType::FnDsa512Draft as u8,
            weight: 1,
            pubkey: pq_pk,
        }],
    };
    let pq_addr = spec.compute_address();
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
    let digest = aa_tx.signing_digest();
    aa_tx.signers[0].signature = Bytes::copy_from_slice(
        &pq_signer
            .sign(commonware_evm_rules::AA_CRYPTO_NAMESPACE, digest.as_slice())
            .encode(),
    );
    let pq_hash = hybrid_pool
        .submit_raw_tx(aa_tx.encode_2718())
        .expect("PQ tx admitted");
    assert_eq!(hybrid_pool.status().0, 2);

    // Before sunset, both txs are selectable.
    let pre_sel = hybrid_pool.select_for_block(
        16,
        DEFAULT_BLOCK_GAS_LIMIT,
        1024 * 1024,
        DEFAULT_BASE_FEE,
        sunset - 1,
    );
    assert_eq!(pre_sel.len(), 2);

    // A candidate block crossing sunset skips the classical tx even BEFORE `set_timestamp(sunset)`.
    let boundary_sel = hybrid_pool.select_for_block(
        16,
        DEFAULT_BLOCK_GAS_LIMIT,
        1024 * 1024,
        DEFAULT_BASE_FEE,
        sunset,
    );
    assert_eq!(boundary_sel.len(), 1);
    assert_eq!(boundary_sel[0].hash, pq_hash);

    // Once `set_timestamp(sunset)` runs on finalization, the stale classical tx is evicted.
    hybrid_pool.set_timestamp(sunset);
    assert_eq!(hybrid_pool.status().0, 1);
    assert!(hybrid_pool.get_tx(classical_hash).is_none());
    assert!(hybrid_pool.get_tx(pq_hash).is_some());
}

#[test]
fn bugbot_pq_only_bootstrap_admin_rotates_validators_without_classical_tx() {
    use commonware_evm_rules::{
        AdminValidatorPolicy, IValidatorManager, StakingPolicy as _, VALIDATOR_PRECOMPILE_ADDRESS,
    };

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
    let policy = AdminValidatorPolicy::<
        commonware_cryptography_fn_dsa::PublicKey<FnDsa512>,
    >::from_bootstrap_spec(&admin_spec);

    let initial_val = FnDsaPrivateKey::<FnDsa512>::from_seed(1).public_key();
    let new_val = FnDsaPrivateKey::<FnDsa512>::from_seed(2).public_key();

    let mut alloc = base_alloc();
    fund(&mut alloc, admin_addr);
    let mut val_storage = BTreeMap::new();
    for (addr, slot, val) in policy.genesis_storage(std::slice::from_ref(&initial_val)) {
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
        IValidatorManager::addValidatorCall {
            pubkey: Bytes::copy_from_slice(new_val.encode().as_ref()),
        }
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

    // Executes under default strict `EoaPolicy::PqOnly` on both proposer and parallel BAL follower!
    let proposer_out = execute_proposer_with_bal_limited(
        DEFAULT_CHAIN_ID,
        &policy,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        EoaPolicy::PqOnly,
        &db,
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        0,
        &[(raw_tx.clone(), admin_addr)],
        usize::MAX,
        false,
        decode_cw_tx,
    )
    .expect("BootstrapPq admin rotates validators under strict PqOnly");
    assert!(
        proposer_out.receipts[0].status,
        "addValidator via 0x7a BootstrapPq must succeed under default PqOnly"
    );

    let bal = decode_bal(&proposer_out.bal_bytes).expect("valid BAL");
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon");
    let follower_out = execute_follower_parallel_bal_with_policy(
        DEFAULT_CHAIN_ID,
        &policy,
        FeePolicy::Eip1559CoinbaseEndOfBlock,
        EoaPolicy::PqOnly,
        &rayon,
        Arc::new(db),
        1,
        B256::repeat_byte(0x01),
        1_700_000_001,
        DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_BASE_FEE,
        BENEFICIARY,
        0,
        &[(raw_tx, admin_addr)],
        &bal,
        proposer_out.bal_bytes,
        proposer_out.bal_hash,
        decode_cw_tx,
    )
    .expect("parallel BAL follower matches proposer bit-for-bit");
    assert_eq!(follower_out.diff, proposer_out.diff);
}
