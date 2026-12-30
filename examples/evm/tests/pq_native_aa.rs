//! Comprehensive Post-Quantum & Native Account Abstraction E2E test suite.
//!
//! Covers every security invariant and migration phase across 4-validator consensus + `Rayon`
//! parallel EIP-7928 BAL verification:
//! 1. Owner migration from a classical EOA to frozen FN-DSA-512 and ML-DSA-65 keys,
//!    including EIP-7702 atomic delegation clearing, EIP-7702 freeze veto, classical tx rejection,
//!    and frozen-aware `ECRECOVER (0x01)`.
//! 2. Counterfactual PQ-from-Block-0 (`BootstrapPq` 2-of-2 FN-DSA-512 + ML-DSA-65) + nonce=1.
//! 3. Scoped `FunctionCall` session keys with 2D parallel nonces & storage-only escrow
//!    (`0x201.balance == 0` always).
//! 4. Confused-deputy depth-0 guard & revert-safe `CodeQmdb` key blob rollback.
//! 5. Intra-block `rotateKey` warm-proposer vs `Rayon` parallel BAL follower bit-for-bit agreement.
//! 6. Native `FNDSA512_VERIFY (0x0202)`, `MLDSA65_VERIFY (0x0203)`, `txAuth()`, and EIP-1271
//!    `isValidSignature()`.

// Checking Send for the validator traverses three QMDBs and the simulated network.
#![recursion_limit = "256"]

use alloy_consensus::{
    SignableTransaction as _, Signed, TxEip1559, TxEip7702, TxEnvelope, transaction::Recovered,
};
use alloy_eips::{
    eip2718::{Decodable2718 as _, Encodable2718 as _},
    eip2930::AccessList,
    eip7702::{Authorization, SignedAuthorization},
};
use alloy_primitives::{
    Address, B256, Bytes, FixedBytes, KECCAK256_EMPTY, Signature, TxKind, U256, address, keccak256,
};
use alloy_sol_types::SolCall as _;
use commonware_codec::Encode as _;
use commonware_cryptography::{Signer as _, ed25519};
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FnDsaPrivateKey};
use commonware_cryptography_ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey};
use commonware_evm::{
    BlockLimits, ChannelSink, Ed25519Preset, EvmConfig, EvmNode, GenesisAccount, Mempool,
    MempoolConfig, MempoolError, OrchestratorConfig, OutboxEvent, SchemeBuilder, ValidatorNetwork,
    channels, max_p2p_message_size,
    parallel::{decode_bal, encode_bal, execute_follower_parallel_bal, execute_proposer_with_bal},
    rules::{
        AA_CRYPTO_NAMESPACE, ACCOUNT_MANAGER_ADDRESS, AaAuthMode, AaSignerWitness, BootstrapKey,
        BootstrapSpec, CwEvmTypes, CwTxEnvelope, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_CHAIN_ID, EIP2935_HISTORY_ADDRESS, EIP2935_HISTORY_BYTECODE,
        FNDSA512_VERIFY_ADDRESS, FeePolicy, IAccountManager, KeyType, MLDSA65_VERIFY_ADDRESS,
        StaticCommitteePolicy, TxAaNative, TxAuthRole,
        aa::{
            EIP1271_MAGIC, eip1271_digest, encode_key_blob, key_blob_id, pop_digest, slot_nonce_2d,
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
use evm2::{env::BlockEnv, ethereum::TxEnvelope as Evm2TxEnvelope, evm::InMemoryDB};
use k256::ecdsa::SigningKey;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

const BENEFICIARY: Address = address!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
const RECEIVER: Address = address!("2222222222222222222222222222222222222222");
const DELEGATE_TARGET: Address = address!("5555555555555555555555555555555555555555");
const GAME_CONTRACT: Address = address!("6666666666666666666666666666666666666666");
const ECRECOVER_PROBE: Address = address!("7777777777777777777777777777777777777777");
const DEPUTY_CONTRACT: Address = address!("8888888888888888888888888888888888888888");
const PRECOMPILE_PROBE: Address = address!("9999999999999999999999999999999999999999");

const GAME_SELECTOR: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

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

fn sign_eip1559(key: &SigningKey, tx: TxEip1559) -> Bytes {
    let sig = sign_secp_digest(key, tx.signature_hash());
    let env = TxEnvelope::Eip1559(Signed::new_unchecked(tx, sig, B256::ZERO));
    let mut out = Vec::new();
    env.encode_2718(&mut out);
    Bytes::from(out)
}

fn sign_eip7702(key: &SigningKey, tx: TxEip7702) -> Bytes {
    let sig = sign_secp_digest(key, tx.signature_hash());
    let env = TxEnvelope::Eip7702(Signed::new_unchecked(tx, sig, B256::ZERO));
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
        TxEnvelope::Eip4844(s) => Evm2TxEnvelope::Eip4844(s.into_parts().0),
        TxEnvelope::Eip7702(s) => Evm2TxEnvelope::Eip7702(s.into_parts().0.into()),
    };
    Ok(Recovered::new_unchecked(
        CwTxEnvelope::Ethereum(evm_tx),
        sender,
    ))
}

/// Game contract: increments slot 0 on every call.
const fn game_contract_bytecode() -> Bytes {
    Bytes::from_static(&[0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00])
}

/// Contract that forwards its 128-byte calldata to `ECRECOVER (0x01)` via `STATICCALL` and
/// stores the 32-byte result (or 0 if empty) into slot 0!
///
/// Bytecode:
/// `calldatacopy(0, 0, cds); staticcall(gas, 1, 0, cds, 0x80, 32); sstore(0, mload(0x80)); stop`
const fn ecrecover_probe_bytecode() -> Bytes {
    Bytes::from_static(&[
        0x36, 0x60, 0x00, 0x60, 0x00, 0x37, // calldatacopy(0, 0, calldatasize)
        0x60, 0x20, 0x60, 0x80, 0x36, 0x60, 0x00, 0x60, 0x01, 0x5a, 0xfa,
        0x50, // staticcall(gas, 1, 0, calldatasize, 0x80, 32)
        0x60, 0x80, 0x51, 0x60, 0x00, 0x55, 0x00, // sstore(0, mload(0x80)); stop
    ])
}

/// Malicious confused-deputy contract: forwards its calldata directly to `IAccountManager (0x201)`
/// via a nested `CALL` (depth == 1) and bubbles up revert if `0x201` reverts!
const fn deputy_contract_bytecode() -> Bytes {
    Bytes::from_static(&[
        0x36, 0x60, 0x00, 0x60, 0x00, 0x37, // calldatacopy(0, 0, calldatasize)
        0x60, 0x00, 0x60, 0x00, 0x36, 0x60, 0x00, 0x60,
        0x00, // retSize=0, retOff=0, argSize=cds, argOff=0, val=0
        0x61, 0x02, 0x01, // PUSH2 0x0201 (IAccountManager)
        0x5a, 0xf1, // GAS; CALL
        0x60, 0x1a, 0x57, // JUMPI success (0x1a)
        0x60, 0x00, 0x60, 0x00, 0xfd, // REVERT(0, 0)
        0x5b, 0x00, // JUMPDEST(0x1a); STOP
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
fn full_three_phase_pq_migration_with_ecrecover_and_eip7702_hardening() {
    let (alice_secp, alice) = secp_key(0x11);
    let (bob_secp, bob) = secp_key(0x22);

    // Real Post-Quantum keys for Alice: FN-DSA-512 (Falcon) + ML-DSA-65 (NIST FIPS 204)!
    let alice_fndsa = FnDsaPrivateKey::<FnDsa512>::from_seed(101);
    let alice_fndsa_pk = Bytes::copy_from_slice(&alice_fndsa.public_key().encode());
    let alice_mldsa = MlDsaPrivateKey::<MlDsa65>::from_seed(202);
    let alice_mldsa_pk = Bytes::copy_from_slice(&alice_mldsa.public_key().encode());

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
        alice,
        GenesisAccount {
            balance: U256::from(100_000_000_000_000_000_000u128),
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        bob,
        GenesisAccount {
            balance: U256::from(100_000_000_000_000_000_000u128),
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        DELEGATE_TARGET,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: game_contract_bytecode(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        ECRECOVER_PROBE,
        GenesisAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: ecrecover_probe_bytecode(),
            storage: BTreeMap::new(),
        },
    );

    let mut db = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let dummy_pk = ed25519::PrivateKey::from_seed(1).public_key();
    let staking = StaticCommitteePolicy::new(Set::try_from(vec![dummy_pk]).unwrap());
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();

    // ---- BLOCK 1 (Phase 1 -> Phase 2): Pre-Q EIP-7702 delegation + Register FN-DSA-512 & ML-DSA-65 ----
    // Tx 0: Alice delegates via standard EIP-7702 (0x04) before freezing.
    let auth = Authorization {
        chain_id: U256::from(DEFAULT_CHAIN_ID),
        address: DELEGATE_TARGET,
        nonce: 1,
    };
    let auth_sig = sign_secp_digest(&alice_secp, auth.signature_hash());
    let tx0_7702 = sign_eip7702(
        &alice_secp,
        TxEip7702 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 0,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 150_000,
            to: alice,
            value: U256::ZERO,
            access_list: AccessList::default(),
            authorization_list: vec![SignedAuthorization::new_unchecked(
                auth,
                u8::from(auth_sig.v()),
                auth_sig.r(),
                auth_sig.s(),
            )],
            input: Bytes::new(),
        },
    );

    // Tx 1: Alice registers FN-DSA-512 FullAccess key (slot 1) via standard classical 0x02 tx!
    let fndsa_blob = encode_key_blob(KeyType::FnDsa512Draft, &alice_fndsa_pk).unwrap();
    let fndsa_id = key_blob_id(&fndsa_blob);
    let fndsa_pop = pop_digest(
        DEFAULT_CHAIN_ID,
        alice,
        fndsa_id,
        TxAuthRole::FullAccess as u8,
        1,
    );
    let fndsa_pop_sig = Bytes::copy_from_slice(
        &alice_fndsa
            .sign(AA_CRYPTO_NAMESPACE, fndsa_pop.as_slice())
            .encode(),
    );
    let add_fndsa_call = IAccountManager::addFullAccessKeyCall {
        keyType: KeyType::FnDsa512Draft as u8,
        pubkey: alice_fndsa_pk,
        weight: 1,
        validAfter: alloy_primitives::aliases::U48::ZERO,
        validUntil: alloy_primitives::aliases::U48::ZERO,
        popSig: fndsa_pop_sig,
    }
    .abi_encode();
    let tx1_add_fndsa = sign_eip1559(
        &alice_secp,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 2, // 0 bumped by tx0 + 1 bumped by self-delegation!
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 500_000,
            to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::from(add_fndsa_call),
        },
    );

    // Tx 2: Alice registers ML-DSA-65 FullAccess key (slot 2) via standard classical 0x02 tx!
    let mldsa_blob = encode_key_blob(KeyType::MlDsa65, &alice_mldsa_pk).unwrap();
    let mldsa_id = key_blob_id(&mldsa_blob);
    let mldsa_pop = pop_digest(
        DEFAULT_CHAIN_ID,
        alice,
        mldsa_id,
        TxAuthRole::FullAccess as u8,
        1,
    );
    let mldsa_pop_sig = Bytes::copy_from_slice(
        &alice_mldsa
            .sign(AA_CRYPTO_NAMESPACE, mldsa_pop.as_slice())
            .encode(),
    );
    let add_mldsa_call = IAccountManager::addFullAccessKeyCall {
        keyType: KeyType::MlDsa65 as u8,
        pubkey: alice_mldsa_pk,
        weight: 1,
        validAfter: alloy_primitives::aliases::U48::ZERO,
        validUntil: alloy_primitives::aliases::U48::ZERO,
        popSig: mldsa_pop_sig,
    }
    .abi_encode();
    let tx2_add_mldsa = sign_eip1559(
        &alice_secp,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 3,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 800_000,
            to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::from(add_mldsa_call),
        },
    );

    // Tx 3: Classical 0x02 call to `freezeClassical()` MUST REVERT (must be signed by PQ key!).
    let freeze_data = Bytes::from(IAccountManager::freezeClassicalCall {}.abi_encode());
    let tx3_classical_freeze_fail = sign_eip1559(
        &alice_secp,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 4,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 100_000,
            to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: freeze_data.clone(),
        },
    );

    let b1_txs = vec![
        (tx0_7702, alice),
        (tx1_add_fndsa, alice),
        (tx2_add_mldsa, alice),
        (tx3_classical_freeze_fail, alice),
    ];
    let b1 = execute_proposer_with_bal(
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
        0,
        &b1_txs,
        false,
        decode_cw_tx,
    )
    .expect("block 1 must execute");

    assert!(b1.receipts[0].status, "EIP-7702 pre-Q delegation succeeds");
    assert!(
        b1.receipts[1].status,
        "addFullAccessKey FN-DSA-512 succeeds"
    );
    assert!(b1.receipts[2].status, "addFullAccessKey ML-DSA-65 succeeds");
    assert!(
        !b1.receipts[3].status,
        "classical 0x02 freezeClassical MUST revert"
    );
    // Both 0xefaa01 key blobs committed to CodeQmdb!
    assert!(b1.diff.code.iter().any(|c| c.hash == fndsa_id));
    assert!(b1.diff.code.iter().any(|c| c.hash == mldsa_id));
    // Verify Rayon parallel BAL follower agrees bit-for-bit on Block 1!
    let b1_bal = decode_bal(&b1.bal_bytes).unwrap();
    let b1_fol = execute_follower_parallel_bal(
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
        0,
        &b1_txs,
        &b1_bal,
        b1.bal_bytes.clone(),
        b1.bal_hash,
        decode_cw_tx,
    )
    .unwrap();
    assert_eq!(b1_fol.diff, b1.diff);
    db.apply_diff(&b1.diff);

    // ---- BLOCK 2 (Phase 3): PQ-signed 0x7a `freezeClassical()` + post-freeze hardening! ----
    // Tx 0: Alice signs `freezeClassical()` using her **FN-DSA-512** key (slot 1)!
    let mut freeze_tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: alice,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 5,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 200_000,
        to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
        value: U256::ZERO,
        data: freeze_data,
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![AaSignerWitness {
            key_slot: 1,
            signature: Bytes::new(),
        }],
    };
    let fd = freeze_tx.signing_digest();
    freeze_tx.signers[0].signature = Bytes::copy_from_slice(
        &alice_fndsa
            .sign(AA_CRYPTO_NAMESPACE, fd.as_slice())
            .encode(),
    );
    let tx_pq_freeze = freeze_tx.encode_2718();

    // Tx 1: Alice signs a value transfer using her **ML-DSA-65 (FIPS 204)** key (slot 2) AFTER freeze!
    let mut mldsa_tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: alice,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 6,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 300_000,
        to: TxKind::Call(RECEIVER),
        value: U256::from(12_345u64),
        data: Bytes::new(),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![AaSignerWitness {
            key_slot: 2,
            signature: Bytes::new(),
        }],
    };
    let md = mldsa_tx.signing_digest();
    mldsa_tx.signers[0].signature = Bytes::copy_from_slice(
        &alice_mldsa
            .sign(AA_CRYPTO_NAMESPACE, md.as_slice())
            .encode(),
    );
    let tx_mldsa_send = mldsa_tx.encode_2718();

    // Tx 2: Bob tries to re-delegate frozen Alice via EIP-7702 (0x04) using Alice's compromised
    // secp256k1 key! The authorization MUST be vetoed so Alice's code stays empty!
    let attack_auth = Authorization {
        chain_id: U256::from(DEFAULT_CHAIN_ID),
        address: DELEGATE_TARGET,
        nonce: 7, // Alice's exact current nonce after tx 0 + tx 1!
    };
    let attack_auth_sig = sign_secp_digest(&alice_secp, attack_auth.signature_hash());
    let tx_bob_7702_attack = sign_eip7702(
        &bob_secp,
        TxEip7702 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 0,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 150_000,
            to: RECEIVER,
            value: U256::ZERO,
            access_list: AccessList::default(),
            authorization_list: vec![SignedAuthorization::new_unchecked(
                attack_auth,
                u8::from(attack_auth_sig.v()),
                attack_auth_sig.r(),
                attack_auth_sig.s(),
            )],
            input: Bytes::new(),
        },
    );

    // Tx 3: Bob calls ECRECOVER_PROBE with Alice's valid secp256k1 permit signature -> MUST return 0!
    let permit_hash = keccak256(b"ERC2612 permit(alice -> attacker, MAX_UINT)");
    let alice_permit_sig = sign_secp_digest(&alice_secp, permit_hash);
    let mut ecrec_input = [0u8; 128];
    ecrec_input[0..32].copy_from_slice(permit_hash.as_slice());
    ecrec_input[63] = 27 + u8::from(alice_permit_sig.v());
    ecrec_input[64..96].copy_from_slice(&alice_permit_sig.r().to_be_bytes::<32>());
    ecrec_input[96..128].copy_from_slice(&alice_permit_sig.s().to_be_bytes::<32>());
    let tx_ecrecover_frozen = sign_eip1559(
        &bob_secp,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 1,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 100_000,
            to: TxKind::Call(ECRECOVER_PROBE),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::copy_from_slice(&ecrec_input),
        },
    );

    let b2_txs = vec![
        (tx_pq_freeze, alice),
        (tx_mldsa_send, alice),
        (tx_bob_7702_attack, bob),
        (tx_ecrecover_frozen, bob),
    ];
    let b2 = execute_proposer_with_bal(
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
        0,
        &b2_txs,
        false,
        decode_cw_tx,
    )
    .expect("block 2 must execute");

    assert!(b2.receipts[0].status, "PQ-signed freezeClassical succeeds");
    assert!(b2.receipts[1].status, "ML-DSA-65 0x7a transfer succeeds");
    assert!(
        b2.receipts[2].status,
        "outer 0x04 tx succeeds while vetoing frozen auth"
    );
    assert!(b2.receipts[3].status, "ECRECOVER_PROBE succeeds");

    // 1. Verify EIP-7702 delegation was atomically cleared AND NOT re-attached by Bob's attack!
    let alice_acc = b2
        .diff
        .accounts
        .iter()
        .find(|a| a.address == alice)
        .expect("alice updated");
    assert_eq!(
        alice_acc.code_hash, KECCAK256_EMPTY,
        "EIP-7702 delegation MUST be cleared on freeze and vetoed against re-attachment"
    );
    assert_eq!(
        alice_acc.nonce, 7,
        "vetoed EIP-7702 auth must not bump Alice's nonce"
    );

    // 2. Verify frozen-aware ECRECOVER returned 0 (empty bytes) for Alice's permit signature!
    let ecrec_slot = b2
        .diff
        .storage
        .iter()
        .find(|s| s.address == ECRECOVER_PROBE && s.slot == U256::ZERO)
        .map(|s| s.value)
        .unwrap_or(U256::ZERO);
    assert_eq!(
        ecrec_slot,
        U256::ZERO,
        "frozen-aware ECRECOVER MUST zero out frozen account's classical signature"
    );

    // 3. Verify Rayon parallel BAL follower agrees bit-for-bit on Block 2!
    let b2_bal = decode_bal(&b2.bal_bytes).unwrap();
    let b2_fol = execute_follower_parallel_bal(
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
        0,
        &b2_txs,
        &b2_bal,
        b2.bal_bytes.clone(),
        b2.bal_hash,
        decode_cw_tx,
    )
    .unwrap();
    assert_eq!(b2_fol.diff, b2.diff);
    db.apply_diff(&b2.diff);

    // 4. Verify any classical 0x02 tx from frozen Alice is REJECTED at protocol level!
    let tx_classical_after_freeze = sign_eip1559(
        &alice_secp,
        TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 7,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 21_000,
            to: TxKind::Call(RECEIVER),
            value: U256::from(1u64),
            access_list: AccessList::default(),
            input: Bytes::new(),
        },
    );
    let err = execute_proposer_with_bal(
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
        0,
        &[(tx_classical_after_freeze, alice)],
        false,
        decode_cw_tx,
    )
    .unwrap_err();
    assert!(
        matches!(err, ExecutionError::Invalid(_)),
        "classical 0x02 tx from frozen account MUST be rejected: {err:?}"
    );
}

#[test]
fn counterfactual_pq_from_block_0_and_2d_session_keys_and_intrablock_rotate() {
    // Carol creates a 2-of-2 PQ-from-Block-0 account (FN-DSA-512 + ML-DSA-65, threshold = 2)!
    let carol_fn = FnDsaPrivateKey::<FnDsa512>::from_seed(301);
    let carol_fn_pk = Bytes::copy_from_slice(&carol_fn.public_key().encode());
    let carol_ml = MlDsaPrivateKey::<MlDsa65>::from_seed(302);
    let carol_ml_pk = Bytes::copy_from_slice(&carol_ml.public_key().encode());
    // Rotation key for intra-block rotateKey test:
    let carol_fn2 = FnDsaPrivateKey::<FnDsa512>::from_seed(303);
    let carol_fn2_pk = Bytes::copy_from_slice(&carol_fn2.public_key().encode());
    // Session keys for 2D parallel FunctionCall lanes:
    let sess_ed = ed25519::PrivateKey::from_seed(401);
    let sess_ed_pk = Bytes::copy_from_slice(&sess_ed.public_key().encode());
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
            nonce: 0, // Counterfactual: funded BEFORE activation!
            code: Bytes::new(),
            storage: BTreeMap::new(),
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

    // ---- BLOCK 1: Counterfactual BootstrapPq (2-of-2) Activation ----
    // Tx 0: Carol atomically activates her 2-of-2 PQ account AND sends 5_000 wei to RECEIVER!
    let mut boot_tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: carol,
        auth_mode: AaAuthMode::BootstrapPq as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 1_200_000,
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
    let b1 = execute_proposer_with_bal(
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
        0,
        &b1_txs,
        false,
        decode_cw_tx,
    )
    .expect("block 1 must execute");
    assert!(
        b1.receipts[0].status,
        "BootstrapPq 2-of-2 activation succeeds"
    );
    let b1_bal = decode_bal(&b1.bal_bytes).unwrap();
    let b1_fol = execute_follower_parallel_bal(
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
        0,
        &b1_txs,
        &b1_bal,
        b1.bal_bytes.clone(),
        b1.bal_hash,
        decode_cw_tx,
    )
    .expect("Rayon parallel BAL follower matches BootstrapPq block");
    assert_eq!(b1_fol.diff, b1.diff);
    db.apply_diff(&b1.diff);

    // ---- BLOCK 2: rotateKey (slot 1 -> carol_fn2) + Confused-Deputy Depth-0 Revert ----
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
    let b2_rot = execute_proposer_with_bal(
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
        0,
        &b2_rot_txs,
        false,
        decode_cw_tx,
    )
    .expect("block 2 rotateKey must execute");
    assert!(b2_rot.receipts[0].status, "rotateKey succeeds");
    let b2_rot_bal = decode_bal(&b2_rot.bal_bytes).unwrap();
    let b2_rot_fol = execute_follower_parallel_bal(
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
        0,
        &b2_rot_txs,
        &b2_rot_bal,
        b2_rot.bal_bytes.clone(),
        b2_rot.bal_hash,
        decode_cw_tx,
    )
    .expect("Rayon parallel BAL follower matches rotateKey block");
    assert_eq!(b2_rot_fol.diff, b2_rot.diff);
    db.apply_diff(&b2_rot.diff);

    // ---- BLOCK 3: Spend with newly rotated `carol_fn2`, confused-deputy revert, addFunctionCallKey ----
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

    // Confused-deputy depth-0 attack — Carol calls DEPUTY_CONTRACT which nested-CALLs
    // `0x201.addFullAccessKey`! MUST REVERT AND MUST NOT LEAK KEY BLOB TO CodeQmdb!
    let leaked_key = ed25519::PrivateKey::from_seed(999);
    let leaked_pk = Bytes::copy_from_slice(&leaked_key.public_key().encode());
    let leaked_blob = encode_key_blob(KeyType::Ed25519, &leaked_pk).unwrap();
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
        keyType: KeyType::Ed25519 as u8,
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
        gas_limit: 500_000,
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
    let add_fc_call = IAccountManager::addFunctionCallKeyCall {
        keyType: KeyType::FnDsa512Draft as u8,
        pubkey: sess_fn_pk,
        target: GAME_CONTRACT,
        selectors: vec![FixedBytes(GAME_SELECTOR)],
        allowance: U256::from(1_000_000_000_000_000_000u128),
        validAfter: alloy_primitives::aliases::U48::ZERO,
        validUntil: alloy_primitives::aliases::U48::ZERO,
        popSig: sfn_pop_sig,
    }
    .abi_encode();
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
        data: Bytes::from(add_fc_call),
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

    let b3_txs = vec![
        (post_rot_tx.encode_2718(), carol),
        (deputy_tx.encode_2718(), carol),
        (add_fc_tx.encode_2718(), carol),
    ];
    let b3 = execute_proposer_with_bal(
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
        0,
        &b3_txs,
        false,
        decode_cw_tx,
    )
    .expect("block 3 executes");
    assert!(b3.receipts[0].status, "rotated key spend succeeds");
    assert!(
        !b3.receipts[1].status,
        "confused-deputy nested CALL to 0x201 MUST revert"
    );
    assert!(
        !b3.diff.code.iter().any(|c| c.hash == leaked_id),
        "reverted frame MUST NOT leak key blob to CodeQmdb"
    );
    assert!(b3.receipts[2].status, "addFunctionCallKey succeeds");
    let b3_bal = decode_bal(&b3.bal_bytes).unwrap();
    let b3_fol = execute_follower_parallel_bal(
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
        0,
        &b3_txs,
        &b3_bal,
        b3.bal_bytes.clone(),
        b3.bal_hash,
        decode_cw_tx,
    )
    .expect("Rayon parallel BAL follower matches block 3");
    assert_eq!(b3_fol.diff, b3.diff);
    db.apply_diff(&b3.diff);

    // ---- BLOCK 4: Execute PQ FunctionCall Session Key in 2D Nonce Lane ----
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

    let _ = sess_ed_pk;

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

    // The second call consumes the lane nonce written by the first.
    sess_tx.nonce = 1;
    let digest = sess_tx.signing_digest();
    sess_tx.signers[0].signature = Bytes::copy_from_slice(
        &sess_fn
            .sign(AA_CRYPTO_NAMESPACE, digest.as_slice())
            .encode(),
    );
    let b4_txs = vec![(raw, carol), (sess_tx.encode_2718(), carol)];
    let b4 = execute_proposer_with_bal(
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
        0,
        &b4_txs,
        false,
        decode_cw_tx,
    )
    .expect("block 4 session key execution succeeds");

    assert_eq!(b4.receipts.len(), 2);
    assert!(b4.receipts.iter().all(|r| r.status));
    let game_val = b4
        .diff
        .storage
        .iter()
        .find(|s| s.address == GAME_CONTRACT && s.slot == U256::ZERO)
        .expect("game counter incremented")
        .value;
    assert_eq!(game_val, U256::from(2u64));

    // A peer can claim an oversized intermediate nonce before the access
    // list has been checked against the first transaction.
    let replay = |bal: &alloy_eip7928::BlockAccessList| {
        let (bytes, hash) = encode_bal(bal);
        execute_follower_parallel_bal(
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
            0,
            &b4_txs,
            bal,
            bytes,
            hash,
            decode_cw_tx,
        )
    };
    let mut bal = decode_bal(&b4.bal_bytes).unwrap();
    assert_eq!(replay(&bal).unwrap().diff, b4.diff);
    let session = bal
        .iter_mut()
        .find(|a| a.address == ACCOUNT_MANAGER_ADDRESS)
        .unwrap()
        .storage_changes
        .iter_mut()
        .find(|s| s.slot == slot_nonce_2d(carol, 3))
        .unwrap();
    session.changes[0].new_value = U256::MAX;
    assert!(matches!(replay(&bal), Err(ExecutionError::Invalid(_))));

    // The gas allowance does not transfer funds to the manager.
    let am_bal = b4
        .diff
        .accounts
        .iter()
        .find(|a| a.address == ACCOUNT_MANAGER_ADDRESS)
        .map(|a| a.balance)
        .unwrap_or(U256::ZERO);
    assert_eq!(am_bal, U256::ZERO, "IAccountManager balance MUST remain 0");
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
    let build_probe_input = |addr: Address, pk: &Bytes, sig: &Bytes| -> Bytes {
        let mut out = Vec::with_capacity(4 + pk.len() + 32 + sig.len());
        out.extend_from_slice(&addr.as_slice()[18..20]);
        out.extend_from_slice(&(pk.len() as u16).to_be_bytes());
        out.extend_from_slice(pk);
        out.extend_from_slice(msg_hash.as_slice());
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

    // 1. Activate counterfactual PQ account AND invoke FNDSA512_VERIFY (0x0202) via PRECOMPILE_PROBE!
    let mut tx1 = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender,
        auth_mode: AaAuthMode::BootstrapPq as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 500_000,
        to: TxKind::Call(PRECOMPILE_PROBE),
        value: U256::ZERO,
        data: build_probe_input(FNDSA512_VERIFY_ADDRESS, &fndsa_pk, &fndsa_sig),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: spec.to_rlp_bytes(),
        signers: vec![AaSignerWitness {
            key_slot: 1,
            signature: Bytes::new(),
        }],
    };
    let d1 = tx1.signing_digest();
    tx1.signers[0].signature =
        Bytes::copy_from_slice(&fndsa.sign(AA_CRYPTO_NAMESPACE, d1.as_slice()).encode());
    let res1 = evm
        .transact(&Recovered::new_unchecked(
            CwTxEnvelope::AaNative(tx1),
            sender,
        ))
        .unwrap()
        .commit();
    assert!(res1.is_success());
    // Commit block 1's new `CodeQmdb` key blobs before block 2 transactions use them!
    for (key_id, blob) in &res1.ext.new_key_blobs {
        evm.overlay_db_mut()
            .cache
            .contracts
            .insert(*key_id, evm2::bytecode::Bytecode::new_legacy(blob.clone()));
    }
    let slot0 = evm
        .state_mut()
        .storage_slot(&PRECOMPILE_PROBE, U256::ZERO)
        .unwrap()
        .current();
    assert_eq!(slot0, U256::ONE, "FNDSA512_VERIFY (0x0202) returned 1");

    // 2. Invoke MLDSA65_VERIFY (0x0203) via PRECOMPILE_PROBE!
    let mut tx2 = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 1,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 500_000,
        to: TxKind::Call(PRECOMPILE_PROBE),
        value: U256::ZERO,
        data: build_probe_input(MLDSA65_VERIFY_ADDRESS, &mldsa_pk, &mldsa_sig),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![AaSignerWitness {
            key_slot: 1,
            signature: Bytes::new(),
        }],
    };
    let d2 = tx2.signing_digest();
    tx2.signers[0].signature =
        Bytes::copy_from_slice(&fndsa.sign(AA_CRYPTO_NAMESPACE, d2.as_slice()).encode());
    let res2 = evm
        .transact(&Recovered::new_unchecked(
            CwTxEnvelope::AaNative(tx2),
            sender,
        ))
        .unwrap()
        .commit();
    assert!(res2.is_success());
    let slot0_ml = evm
        .state_mut()
        .storage_slot(&PRECOMPILE_PROBE, U256::ZERO)
        .unwrap()
        .current();
    assert_eq!(slot0_ml, U256::ONE, "MLDSA65_VERIFY (0x0203) returned 1");

    // 3. Call EIP-1271 `IAccountManager.isValidSignature(sender, app_hash, slot||fndsa_sig)`!
    let app_hash = keccak256(b"offchain-order-hash");
    let eip_digest = eip1271_digest(DEFAULT_CHAIN_ID, sender, app_hash);
    let mut eip_sig = Vec::new();
    eip_sig.extend_from_slice(&1u16.to_be_bytes());
    eip_sig.extend_from_slice(
        &fndsa
            .sign(AA_CRYPTO_NAMESPACE, eip_digest.as_slice())
            .encode(),
    );
    let is_valid_call = IAccountManager::isValidSignatureCall {
        account: sender,
        hash: app_hash,
        signature: Bytes::from(eip_sig),
    }
    .abi_encode();
    let mut tx3 = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 2,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1_000_000_000,
        gas_limit: 200_000,
        to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
        value: U256::ZERO,
        data: Bytes::from(is_valid_call),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![AaSignerWitness {
            key_slot: 1,
            signature: Bytes::new(),
        }],
    };
    let d3 = tx3.signing_digest();
    tx3.signers[0].signature =
        Bytes::copy_from_slice(&fndsa.sign(AA_CRYPTO_NAMESPACE, d3.as_slice()).encode());
    let res3 = evm
        .transact(&Recovered::new_unchecked(
            CwTxEnvelope::AaNative(tx3),
            sender,
        ))
        .unwrap()
        .commit();
    assert!(res3.is_success());
    let magic = IAccountManager::isValidSignatureCall::abi_decode_returns(&res3.output).unwrap();
    assert_eq!(magic, EIP1271_MAGIC, "EIP-1271 returns 0x1626ba7e magic");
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
        gas_limit: 500_000,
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

            node.mempool()
                .submit_raw_tx_with_db(raw_tx.clone(), &admission, 0)
                .unwrap();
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
                .all(|bs| bs.last().is_some_and(|b| b.number() >= 2))
            {
                break;
            }
        }

        let b_with_tx = per_val[0]
            .iter()
            .find(|b| !b.receipts.is_empty())
            .expect("0x7a BootstrapPq tx finalized");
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

        for idx in 1..4 {
            assert_eq!(per_val[idx][0].hash, per_val[0][0].hash);
            assert_eq!(per_val[idx][0].qmdb_roots, per_val[0][0].qmdb_roots);
        }
    });
}
