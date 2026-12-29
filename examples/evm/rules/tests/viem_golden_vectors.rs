//! Deterministic Rust <-> TypeScript golden vectors for `@commonware/evm-viem`.
//!
//! Run `UPDATE_VIEM_GOLDEN=1 cargo test -p commonware-evm-rules --test viem_golden_vectors`
//! to regenerate `examples/evm/viem/test/fixtures/rust-golden-vectors.json`.
//! In normal CI (`cargo test`), this test verifies that the committed fixture has not drifted
//! from the canonical Rust execution rules.

use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::{B256, Bytes, TxKind, U256, address, b256, hex, keccak256};
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_cryptography::{Signer as _, ed25519};
use commonware_cryptography_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, PrivateKey as MlDsaPrivateKey};
use commonware_evm_rules::{
    AA_CRYPTO_NAMESPACE, BootstrapKey, BootstrapSpec, DEFAULT_CHAIN_ID, KeyType, TxAaNative,
    aa::{
        crypto::{eip1271_digest, encode_key_blob, key_blob_id, pop_digest, verify_signature},
        storage::{slot_account_meta, slot_nonce_2d},
        tx::{AaAuthMode, AaSignerWitness},
    },
};
use std::path::PathBuf;

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn b256_hex(v: B256) -> String {
    hex0x(v.as_slice())
}

fn u256_hex(v: U256) -> String {
    hex0x(&v.to_be_bytes::<32>())
}

fn build_golden_json() -> String {
    let seed1 = [0x11u8; 32];
    let seed2 = [0x22u8; 32];
    let seed_ed = [0x33u8; 32];

    let ml65_1 = MlDsaPrivateKey::<MlDsa65>::decode(Copying(&seed1[..])).expect("ml-dsa-65 seed1");
    let ml65_2 = MlDsaPrivateKey::<MlDsa65>::decode(Copying(&seed2[..])).expect("ml-dsa-65 seed2");
    let ml44_1 = MlDsaPrivateKey::<MlDsa44>::decode(Copying(&seed1[..])).expect("ml-dsa-44 seed1");
    let ml87_1 = MlDsaPrivateKey::<MlDsa87>::decode(Copying(&seed1[..])).expect("ml-dsa-87 seed1");
    let ed_1 = ed25519::PrivateKey::decode(Copying(&seed_ed[..])).expect("ed25519 seed");

    let pk65_1 = Bytes::copy_from_slice(&ml65_1.public_key().encode());
    let pk65_2 = Bytes::copy_from_slice(&ml65_2.public_key().encode());
    let pk44_1 = Bytes::copy_from_slice(&ml44_1.public_key().encode());
    let pk87_1 = Bytes::copy_from_slice(&ml87_1.public_key().encode());
    let pk_ed = Bytes::copy_from_slice(&ed_1.public_key().encode());

    let blob65_1 = encode_key_blob(KeyType::MlDsa65, &pk65_1).unwrap();
    let key_id_65_1 = key_blob_id(&blob65_1);

    // 1. Single-key ML-DSA-65 BootstrapSpec
    let salt = b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let spec_single = BootstrapSpec {
        salt,
        threshold: 1,
        keys: vec![BootstrapKey {
            key_type: KeyType::MlDsa65 as u8,
            pubkey: pk65_1.clone(),
            weight: 1,
        }],
    };
    let spec_single_rlp = spec_single.to_rlp_bytes();
    let addr_single = spec_single.compute_address();

    // 2. 2-of-2 ML-DSA-65 multisig BootstrapSpec
    let spec_multisig = BootstrapSpec {
        salt: b256!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        threshold: 2,
        keys: vec![
            BootstrapKey {
                key_type: KeyType::MlDsa65 as u8,
                pubkey: pk65_1.clone(),
                weight: 1,
            },
            BootstrapKey {
                key_type: KeyType::MlDsa65 as u8,
                pubkey: pk65_2.clone(),
                weight: 1,
            },
        ],
    };
    let addr_multisig = spec_multisig.compute_address();

    // 3. PoP digest + deterministic ML-DSA-65 signature
    let pop_account = address!("1234567890abcdef1234567890abcdef12345678");
    let pop_dig = pop_digest(DEFAULT_CHAIN_ID, pop_account, key_id_65_1, 0, 1);
    let pop_sig = Bytes::copy_from_slice(
        &ml65_1
            .sign(AA_CRYPTO_NAMESPACE, pop_dig.as_slice())
            .encode(),
    );
    verify_signature(KeyType::MlDsa65, &pk65_1, pop_dig, &pop_sig).expect("pop verifies");

    // 4. EIP-1271 digest + ML-DSA-65 & Ed25519 signatures
    let app_hash = b256!("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    let eip1271_dig = eip1271_digest(DEFAULT_CHAIN_ID, addr_single, app_hash);
    let eip1271_sig_ml65 = Bytes::copy_from_slice(
        &ml65_1
            .sign(AA_CRYPTO_NAMESPACE, eip1271_dig.as_slice())
            .encode(),
    );
    let eip1271_sig_ed = Bytes::copy_from_slice(
        &ed_1
            .sign(AA_CRYPTO_NAMESPACE, eip1271_dig.as_slice())
            .encode(),
    );
    verify_signature(KeyType::MlDsa65, &pk65_1, eip1271_dig, &eip1271_sig_ml65)
        .expect("eip1271 ml65 verifies");
    verify_signature(KeyType::Ed25519, &pk_ed, eip1271_dig, &eip1271_sig_ed)
        .expect("eip1271 ed25519 verifies");

    // 5. BootstrapPq 0x7a transaction (ML-DSA-65)
    let recipient = address!("000000000000000000000000000000000000dead");
    let mut tx_bootstrap = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: addr_single,
        auth_mode: AaAuthMode::BootstrapPq as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 1_500_000_000,
        max_fee_per_gas: 30_000_000_000,
        gas_limit: 900_000,
        to: TxKind::Call(recipient),
        value: U256::from(1_000_000_000_000_000_000u128),
        data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        access_list: AccessList(vec![AccessListItem {
            address: recipient,
            storage_keys: vec![b256!(
                "0000000000000000000000000000000000000000000000000000000000000001"
            )],
        }]),
        access_mode: 0,
        bootstrap_spec: spec_single_rlp.clone(),
        signers: vec![AaSignerWitness {
            key_slot: 1,
            signature: Bytes::new(),
        }],
    };
    let bootstrap_digest = tx_bootstrap.signing_digest();
    tx_bootstrap.signers[0].signature = Bytes::copy_from_slice(
        &ml65_1
            .sign(AA_CRYPTO_NAMESPACE, bootstrap_digest.as_slice())
            .encode(),
    );
    let bootstrap_raw = tx_bootstrap.encode_2718();
    let bootstrap_hash = keccak256(&bootstrap_raw);
    let (bootstrap_wgas, bootstrap_wfloor) = tx_bootstrap.witness_data_gas();
    tx_bootstrap
        .validate_stateless(DEFAULT_CHAIN_ID)
        .expect("bootstrap stateless");
    assert!(
        tx_bootstrap
            .authenticate_stateless()
            .expect("bootstrap auth")
    );

    // 6. Registered 2-of-2 multisig CREATE transaction (to = Create, nonce_key = 0)
    let mut tx_multisig_create = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: addr_multisig,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce: 7,
        max_priority_fee_per_gas: 2_000_000_000,
        max_fee_per_gas: 40_000_000_000,
        gas_limit: 1_200_000,
        to: TxKind::Create,
        value: U256::ZERO,
        data: Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]),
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
    let multisig_digest = tx_multisig_create.signing_digest();
    tx_multisig_create.signers[0].signature = Bytes::copy_from_slice(
        &ml65_1
            .sign(AA_CRYPTO_NAMESPACE, multisig_digest.as_slice())
            .encode(),
    );
    tx_multisig_create.signers[1].signature = Bytes::copy_from_slice(
        &ml65_2
            .sign(AA_CRYPTO_NAMESPACE, multisig_digest.as_slice())
            .encode(),
    );
    let multisig_raw = tx_multisig_create.encode_2718();
    let multisig_hash = keccak256(&multisig_raw);
    let (multisig_wgas, multisig_wfloor) = tx_multisig_create.witness_data_gas();
    tx_multisig_create
        .validate_stateless(DEFAULT_CHAIN_ID)
        .expect("multisig stateless");

    // 7. Registered 2D session-key tx (nonce_key = 3, key_slot = 3, value = 0)
    let mut tx_session = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: addr_single,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 3,
        nonce: 42,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 25_000_000_000,
        gas_limit: 500_000,
        to: TxKind::Call(recipient),
        value: U256::ZERO,
        data: Bytes::from_static(&[0x12, 0x34, 0x56, 0x78, 0x00, 0x2a]),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![AaSignerWitness {
            key_slot: 3,
            signature: Bytes::new(),
        }],
    };
    let session_digest = tx_session.signing_digest();
    tx_session.signers[0].signature = Bytes::copy_from_slice(
        &ml65_2
            .sign(AA_CRYPTO_NAMESPACE, session_digest.as_slice())
            .encode(),
    );
    let session_raw = tx_session.encode_2718();
    let session_hash = keccak256(&session_raw);
    tx_session
        .validate_stateless(DEFAULT_CHAIN_ID)
        .expect("session stateless");

    // 8. Storage slots
    let meta_slot = slot_account_meta(addr_single);
    let nonce_2d_slot = slot_nonce_2d(addr_single, 3);

    format!(
        r#"{{
  "chainId": {chain_id},
  "seeds": {{
    "mlDsa1": "{seed1}",
    "mlDsa2": "{seed2}",
    "ed25519": "{seed_ed}"
  }},
  "publicKeys": {{
    "mlDsa44_1": "{pk44_1}",
    "mlDsa65_1": "{pk65_1}",
    "mlDsa65_2": "{pk65_2}",
    "mlDsa87_1": "{pk87_1}",
    "ed25519_1": "{pk_ed}"
  }},
  "keyBlob": {{
    "mlDsa65_1": "{blob65_1}",
    "mlDsa65_1_id": "{key_id_65_1}"
  }},
  "bootstrap": {{
    "singleSalt": "{salt}",
    "singleRlp": "{spec_single_rlp}",
    "singleAddress": "{addr_single}",
    "multisigAddress": "{addr_multisig}"
  }},
  "pop": {{
    "account": "{pop_account}",
    "role": 0,
    "weight": 1,
    "digest": "{pop_dig}",
    "mlDsa65Sig": "{pop_sig}"
  }},
  "eip1271": {{
    "account": "{addr_single}",
    "appHash": "{app_hash}",
    "digest": "{eip1271_dig}",
    "mlDsa65Sig": "{eip1271_sig_ml65}",
    "ed25519Sig": "{eip1271_sig_ed}"
  }},
  "slots": {{
    "accountMeta": "{meta_slot}",
    "nonce2dSlot3": "{nonce_2d_slot}"
  }},
  "transactions": {{
    "bootstrapPq": {{
      "signingDigest": "{bootstrap_digest}",
      "raw2718": "{bootstrap_raw}",
      "txHash": "{bootstrap_hash}",
      "witnessStandardGas": {bootstrap_wgas},
      "witnessFloorExtraGas": {bootstrap_wfloor}
    }},
    "multisigCreate": {{
      "signingDigest": "{multisig_digest}",
      "raw2718": "{multisig_raw}",
      "txHash": "{multisig_hash}",
      "witnessStandardGas": {multisig_wgas},
      "witnessFloorExtraGas": {multisig_wfloor}
    }},
    "session2d": {{
      "signingDigest": "{session_digest}",
      "raw2718": "{session_raw}",
      "txHash": "{session_hash}"
    }}
  }}
}}
"#,
        chain_id = DEFAULT_CHAIN_ID,
        seed1 = hex0x(&seed1),
        seed2 = hex0x(&seed2),
        seed_ed = hex0x(&seed_ed),
        pk44_1 = hex0x(&pk44_1),
        pk65_1 = hex0x(&pk65_1),
        pk65_2 = hex0x(&pk65_2),
        pk87_1 = hex0x(&pk87_1),
        pk_ed = hex0x(&pk_ed),
        blob65_1 = hex0x(&blob65_1),
        key_id_65_1 = b256_hex(key_id_65_1),
        salt = b256_hex(salt),
        spec_single_rlp = hex0x(&spec_single_rlp),
        addr_single = hex0x(addr_single.as_slice()),
        addr_multisig = hex0x(addr_multisig.as_slice()),
        pop_account = hex0x(pop_account.as_slice()),
        pop_dig = b256_hex(pop_dig),
        pop_sig = hex0x(&pop_sig),
        app_hash = b256_hex(app_hash),
        eip1271_dig = b256_hex(eip1271_dig),
        eip1271_sig_ml65 = hex0x(&eip1271_sig_ml65),
        eip1271_sig_ed = hex0x(&eip1271_sig_ed),
        meta_slot = u256_hex(meta_slot),
        nonce_2d_slot = u256_hex(nonce_2d_slot),
        bootstrap_digest = b256_hex(bootstrap_digest),
        bootstrap_raw = hex0x(&bootstrap_raw),
        bootstrap_hash = b256_hex(bootstrap_hash),
        bootstrap_wgas = bootstrap_wgas,
        bootstrap_wfloor = bootstrap_wfloor,
        multisig_digest = b256_hex(multisig_digest),
        multisig_raw = hex0x(&multisig_raw),
        multisig_hash = b256_hex(multisig_hash),
        multisig_wgas = multisig_wgas,
        multisig_wfloor = multisig_wfloor,
        session_digest = b256_hex(session_digest),
        session_raw = hex0x(&session_raw),
        session_hash = b256_hex(session_hash),
    )
}

#[test]
fn viem_golden_vectors_match_rust_rules() {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../viem/test/fixtures/rust-golden-vectors.json");
    let generated = build_golden_json();

    if std::env::var_os("UPDATE_VIEM_GOLDEN").is_some() {
        if let Some(parent) = fixture_path.parent() {
            std::fs::create_dir_all(parent).expect("create fixture dir");
        }
        std::fs::write(&fixture_path, &generated).expect("write golden fixture");
        return;
    }

    let committed = std::fs::read_to_string(&fixture_path).unwrap_or_else(|e| {
        panic!(
            "missing {} ({e}); regenerate with UPDATE_VIEM_GOLDEN=1 cargo test -p commonware-evm-rules --test viem_golden_vectors",
            fixture_path.display()
        )
    });
    assert_eq!(
        committed, generated,
        "examples/evm/viem/test/fixtures/rust-golden-vectors.json drifted from commonware-evm-rules; regenerate with UPDATE_VIEM_GOLDEN=1"
    );
}
