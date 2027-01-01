//! Pure `evm2` execution wiring: `TxRegistry`, `TxHandlerHooks`, `Precompiles`, and EIP-2935
//! system call helper.

pub(crate) mod access;
mod extension;

pub use self::{
    access::{handler as prepaid_handler, with_list, with_paid_list},
    extension::ExtensionRegistry,
};
use crate::{
    ACTIVE_SPEC, CwEvmExt, CwEvmTypes, CwTxEnvelope, EIP2935_HISTORY_ADDRESS, KEY_BLOB_TSTORE_ADDR,
};
use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_rlp::Encodable as _;
use evm2::{
    Evm, ExecutionConfig, SpecId,
    env::BlockEnv,
    ethereum,
    evm::{
        DynDatabase, SystemTx, TxResult,
        handler::{GasSettlement, TxHandlerHooks},
    },
    precompiles::{Precompile, Precompiles},
    registry::{HandlerResult, TxRegistry},
    version::{EvmFeatures, GasId, Version},
};
use std::borrow::Cow;

/// Minimum charged gas for an Osaka transaction, including after refunds.
pub const BASE_GAS: u64 = Version::base(ACTIVE_SPEC)
    .gas_params
    .get(GasId::TxFloorCostBase);

/// EIP-7976 charges the same floor for zero and nonzero bytes.
pub const DATA_FLOOR_PER_BYTE: u64 = 64;

/// Osaka's upper bound on a single transaction's gas limit.
pub const TX_GAS_CAP: u64 = Version::base(ACTIVE_SPEC).tx_gas_limit_cap;

/// Largest serialized transaction that can pay the byte floor.
pub const MAX_TX_BYTES: usize = (TX_GAS_CAP / DATA_FLOOR_PER_BYTE) as usize;

/// Chain-specific data floor, account authorization, fees and key publication.
pub struct CwHooks;

impl TxHandlerHooks<CwEvmTypes> for CwHooks {
    fn adjust_intrinsic_gas(
        host: &mut Evm<'_, CwEvmTypes>,
        tx: &CwTxEnvelope,
        _intrinsic: &mut u64,
        _initial_state_gas: &mut u64,
        floor: &mut u64,
    ) -> HandlerResult<()> {
        if host.block().ext.require_access_lists && tx.access_list().is_none() {
            return Err(evm2::registry::HandlerError::external(access::MissingList));
        }
        if let CwTxEnvelope::Custom(custom) = tx {
            *floor = (*floor).max(custom.gas_floor());
            if tx.as_aa_native().is_none() {
                return Ok(());
            }
        }

        // Price the encoded lists, including repeated entries and their RLP framing.
        let mut bytes = tx.input().len();
        if let Some(list) = tx.access_list().filter(|a| !a.is_empty()) {
            bytes += list.length();
        }
        if let Some(aa) = tx.as_aa_native() {
            bytes += aa.bootstrap_spec.len() + aa.signers.length();
        }

        // The base pays for the fixed fields. Execution still pays the
        // ordinary Osaka intrinsic costs whenever the floor does not bind.
        *floor = (*floor)
            .max(BASE_GAS.saturating_add((bytes as u64).saturating_mul(DATA_FLOOR_PER_BYTE)));
        Ok(())
    }

    fn settle_transaction(
        host: &mut Evm<'_, CwEvmTypes>,
        envelope: &CwTxEnvelope,
        mut settlement: GasSettlement<CwEvmTypes>,
    ) -> HandlerResult<TxResult<CwEvmTypes>> {
        if let CwTxEnvelope::Custom(custom) = envelope {
            settlement.floor_gas = settlement.floor_gas.max(custom.gas_floor());
        }
        let caller = settlement.caller;
        let gas_price = settlement.gas_price;
        let gas_limit = settlement.gas_limit;
        let mut result = ethereum::finalize_gas(host, settlement)?;

        let mut priority_fee = U256::ZERO;
        if host.feature(EvmFeatures::FEE_CHARGE) {
            let gas_used = result.tx_gas_used();
            let gas_remaining = gas_limit.saturating_sub(gas_used);
            let caller_refund = U256::from(gas_remaining).saturating_mul(gas_price);
            host.state_mut()
                .account(&caller)?
                .add_balance(caller_refund);

            let tip_per_gas = if host.spec_id().enables(SpecId::LONDON) {
                gas_price.saturating_sub(host.block().basefee)
            } else {
                gas_price
            };
            priority_fee = U256::from(gas_used).saturating_mul(tip_per_gas);
        }

        // Drain surviving (non-reverted) CodeQmdb key blobs marked in transient storage.
        let live_blobs = host
            .state_mut()
            .take_transient_storage(&KEY_BLOB_TSTORE_ADDR);
        let mut new_key_blobs = Vec::with_capacity(live_blobs.len());
        if !live_blobs.is_empty() {
            let mut entries: Vec<(B256, Bytes)> = Vec::with_capacity(live_blobs.len());
            for (slot_word, val) in live_blobs {
                if val.is_zero() {
                    continue;
                }
                let pk_hash = B256::from(slot_word.to_be_bytes::<32>());
                if let Some(blob) = host.ext().staged_key_blobs.get(&pk_hash) {
                    entries.push((pk_hash, blob.clone()));
                }
            }
            entries.sort_by_key(|(hash, _)| *hash);
            // Keep new keys out of the shared code cache until the next block.
            // Only the registering transaction can use a staged key.
            new_key_blobs.extend(entries);
        }
        host.ext_mut().staged_key_blobs.clear();

        result.ext.priority_fee = priority_fee;
        result.ext.new_key_blobs = new_key_blobs;
        Ok(result)
    }
}

/// Install only the transaction types selected for this block.
/// No handler accepts a recovered Ethereum sender as authorization.
pub fn cw_tx_registry(
    extension: Option<crate::Extension>,
    precompiles: &mut Precompiles<CwEvmTypes>,
) -> TxRegistry<CwEvmTypes, TxResult<CwEvmTypes>> {
    let mut registry = TxRegistry::new();
    if let Some(extension) = extension {
        (extension.configure)(&mut ExtensionRegistry(&mut registry), precompiles);
    }
    registry
}

/// Keep SHA-256, RIPEMD-160, identity, modular exponentiation and BLAKE2f.
/// The selected hard fork determines their availability and gas schedules.
pub fn cw_precompiles(
    spec_id: SpecId,
    extra: impl IntoIterator<Item = Precompile<CwEvmTypes>>,
) -> Precompiles<CwEvmTypes> {
    let base = Precompiles::base(spec_id);
    let standard = [2, 3, 4, 5, 9]
        .into_iter()
        .filter_map(|n| base.as_map().get(&Address::with_last_byte(n)));
    Precompiles::new(Cow::Owned(Precompiles::map(standard.chain(extra))))
}

/// Reference price from EIP-8037 in gas per state byte.
pub const STATE_GAS_PER_BYTE: u16 = 1_530;

/// Price new state through evm2's frame-aware state gas meter. The chain
/// keeps its Osaka instruction set, total transaction cap and single block
/// gas budget. EIP-2780 meters recipients at execution.
pub fn version(chain_id: u64, state_gas_per_byte: u16) -> Version {
    let mut version = Version::new(ACTIVE_SPEC);
    version.chain_id = chain_id;
    version.features.remove(EvmFeatures::EIP7702);
    if state_gas_per_byte == 0 {
        return version;
    }

    // The intrinsic part covers fixed work. Runtime charges depend on
    // whether a recipient account already exists.
    version
        .features
        .insert(EvmFeatures::EIP8037 | EvmFeatures::EIP2780);
    version.tx_total_gas_cap = TX_GAS_CAP;
    let params = &mut version.gas_params;
    let runtime = &Version::base(SpecId::AMSTERDAM).gas_params;
    for id in [
        GasId::TxBaseStipend,
        GasId::TxCreateAccessCost,
        GasId::TxValueCost,
    ] {
        params[id] = runtime[id];
    }

    // State sizes follow EIP-8037. Ordinary execution costs remain separate.
    let price = u32::from(state_gas_per_byte);
    params[GasId::NewAccountState] = 120 * price;
    params[GasId::CreateState] = 120 * price;
    params[GasId::SstoreSetState] = 64 * price;
    params[GasId::CodeDepositState] = price;
    version
}

/// Construct the Osaka EVM and install the extension selected for this block.
pub fn build_evm<'a>(
    chain_id: u64,
    block_env: BlockEnv<CwEvmTypes>,
    db: impl DynDatabase + 'a,
    extra_precompiles: impl IntoIterator<Item = Precompile<CwEvmTypes>>,
) -> Evm<'a, CwEvmTypes> {
    let version = version(chain_id, block_env.ext.state_gas_per_byte);
    let config = ExecutionConfig::for_spec_and_version(ACTIVE_SPEC, version);
    let mut precompiles = cw_precompiles(ACTIVE_SPEC, extra_precompiles);
    let registry = cw_tx_registry(block_env.ext.extension, &mut precompiles);
    Evm::new_with_execution_config_and_ext(
        config,
        ACTIVE_SPEC,
        block_env,
        registry,
        db,
        precompiles,
        CwEvmExt::default(),
    )
}

/// Executes the pre-block EIP-2935 parent block hash system call for `block_number > 0`.
pub fn run_eip2935_system_call(
    evm: &mut Evm<'_, CwEvmTypes>,
    block_number: u64,
    parent_hash: B256,
) -> HandlerResult<Option<TxResult<CwEvmTypes>>> {
    if block_number == 0 {
        return Ok(None);
    }
    let tx = SystemTx::new(
        EIP2935_HISTORY_ADDRESS,
        Bytes::copy_from_slice(parent_hash.as_slice()),
    );
    let executed = evm.system_call(tx)?;
    Ok(Some(executed.commit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AA_CRYPTO_NAMESPACE, ACCOUNT_MANAGER_ADDRESS, AaAuthMode, AaSignerWitness, CwBlockEnv,
        DEFAULT_CHAIN_ID, EIP2935_HISTORY_BYTECODE, KeyType, TxAaNative, TxAuthRole,
        aa::{self, AccountMeta, KeySlotMeta},
        staking::{
            AdminValidatorPolicy, EpochPeers, IValidatorManager as Manager, StakingPolicy as _,
            Submission, ValidatorPeer,
        },
    };
    use alloy_consensus::{TxEip1559, TxEip4844, TxEip7702, transaction::Recovered};
    use alloy_primitives::{TxKind, bytes, keccak256};
    use alloy_sol_types::SolCall as _;
    use commonware_codec::Encode as _;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey};
    use commonware_utils::ordered::Map;
    use evm2::{
        bytecode::Bytecode,
        ethereum::TxEnvelope,
        evm::{AccountInfo, InMemoryDB},
        registry::HandlerError,
    };

    // The parent has already published the owner's key. Only the user call
    // can incur new state charges in the transaction under test.
    pub(super) fn registered(
        db: &mut InMemoryDB,
        sender: Address,
    ) -> impl Fn(TxEip1559) -> Recovered<CwTxEnvelope> + use<> {
        let key = PrivateKey::<FnDsa512>::from_seed(41);
        let blob = aa::encode_key_blob(KeyType::FnDsa512Draft, &key.public_key().encode()).unwrap();
        let id = aa::key_blob_id(&blob);
        db.cache.contracts.insert(id, Bytecode::new_legacy(blob));
        let meta = AccountMeta {
            aa_enabled: true,
            threshold: 1,
            active_full_count: 1,
            active_full_weight: 1,
            unrestricted_weight: 1,
            next_slot: 2,
        };
        let owner = KeySlotMeta {
            active: true,
            role: TxAuthRole::FullAccess,
            key_type: KeyType::FnDsa512Draft,
            weight: 1,
            valid_after: 0,
            valid_until: 0,
            selector_count: 0,
        };
        db.insert_account_info(
            &ACCOUNT_MANAGER_ADDRESS,
            AccountInfo::default().with_nonce(1),
        );
        for (slot, value) in [
            (aa::slot_account_meta(sender), meta.encode_word()),
            (aa::slot_key_meta(sender, 1), owner.encode_word()),
            (aa::slot_key_id(sender, 1), U256::from_be_bytes(id.0)),
            (aa::slot_active_key_id(sender, id), U256::ONE),
            (aa::slot_key_blob_registered(id), U256::ONE),
        ] {
            db.insert_account_storage(&ACCOUNT_MANAGER_ADDRESS, &slot, &value);
        }

        // Sign the full call, including the nonce, gas limit and declared reads.
        move |call| {
            let mut tx = TxAaNative {
                chain_id: call.chain_id,
                sender,
                auth_mode: AaAuthMode::Registered as u8,
                nonce_key: 0,
                nonce: call.nonce,
                max_priority_fee_per_gas: call.max_priority_fee_per_gas,
                max_fee_per_gas: call.max_fee_per_gas,
                gas_limit: call.gas_limit,
                to: call.to,
                value: call.value,
                data: call.input,
                access_list: call.access_list,
                access_mode: 0,
                bootstrap_spec: Bytes::new(),
                signers: vec![AaSignerWitness {
                    key_slot: 1,
                    signature: Bytes::new(),
                }],
            };
            let sig = key.sign(AA_CRYPTO_NAMESPACE, tx.signing_digest().as_slice());
            tx.signers[0].signature = Bytes::copy_from_slice(&sig.encode());
            Recovered::new_unchecked(tx.into(), sender)
        }
    }

    #[test]
    fn recovered_ethereum_senders_cannot_authorize_transactions() {
        let mut evm = build_evm(
            DEFAULT_CHAIN_ID,
            BlockEnv::<CwEvmTypes>::default(),
            InMemoryDB::default(),
            [],
        );

        // A sender supplied outside the decoder still needs a registered handler.
        let envelopes = [
            TxEnvelope::Legacy(Default::default()),
            TxEnvelope::Eip2930(Default::default()),
            TxEnvelope::Eip1559(Default::default()),
            TxEnvelope::Eip4844(TxEip4844::default().into()),
            TxEnvelope::from(TxEip7702::default()),
        ];
        for (ty, envelope) in (0..=4).zip(envelopes) {
            let tx = Recovered::new_unchecked(envelope.into(), Address::repeat_byte(9));
            assert!(!evm.registry().contains(ty));
            assert!(matches!(
                evm.validate_tx(&tx),
                Err(HandlerError::UnsupportedTransactionType(id)) if id == ty
            ));
            assert!(matches!(
                evm.transact(&tx),
                Err(HandlerError::UnsupportedTransactionType(id)) if id == ty
            ));
        }
    }

    #[test]
    fn standard_precompiles_exclude_curve_operations() {
        for extension in [None, Some(crate::NATIVE_AA)] {
            for price in [0, STATE_GAS_PER_BYTE] {
                let block = BlockEnv::<CwEvmTypes> {
                    ext: CwBlockEnv {
                        state_gas_per_byte: price,
                        extension,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let mut evm = build_evm(DEFAULT_CHAIN_ID, block, InMemoryDB::default(), []);
                assert!(!evm.feature(EvmFeatures::EIP7702));

                // Account for every installed address, including those above 0xff.
                let mut allowed = [2, 3, 4, 5, 9].map(Address::with_last_byte).to_vec();
                if extension.is_some() {
                    allowed.extend([
                        ACCOUNT_MANAGER_ADDRESS,
                        crate::FNDSA512_VERIFY_ADDRESS,
                        crate::MLDSA65_VERIFY_ADDRESS,
                    ]);
                }
                let mut actual = evm.precompiles().addresses();
                actual.sort_unstable();
                assert_eq!(actual, allowed);

                // Empty input would return one from the BN254 pairing check.
                // Calling the vacant address returns no data. Identity still echoes.
                for (id, data) in [(8, Bytes::new()), (4, bytes!("010203"))] {
                    let tx = SystemTx::new(Address::with_last_byte(id), data.clone());
                    let result = evm.system_call(tx).unwrap().commit();
                    assert!(result.is_success());
                    assert_eq!(result.output, data);
                }
            }
        }
    }

    #[test]
    fn state_pricing_charges_growth_and_rolls_back_reverted_slots() {
        let owner = Address::repeat_byte(41);
        let bob = Address::repeat_byte(42);
        let store = Address::repeat_byte(43);
        let reverting = Address::repeat_byte(44);
        for price in [0, 500, STATE_GAS_PER_BYTE] {
            // Two contracts perform the same write. Only one keeps it.
            let mut db = InMemoryDB::default();
            db.insert_account_info(
                &owner,
                AccountInfo::default().with_balance(U256::from(10u64.pow(18))),
            );
            for (address, code) in [
                (store, bytes!("60015f5500")),
                (reverting, bytes!("60015f555f5ffd")),
            ] {
                db.insert_account_info(
                    &address,
                    AccountInfo::new(
                        U256::ZERO,
                        1,
                        keccak256(&code),
                        Some(Bytecode::new_legacy(code)),
                    ),
                );
            }
            let block = BlockEnv::<CwEvmTypes> {
                ext: CwBlockEnv {
                    state_gas_per_byte: price,
                    ..Default::default()
                },
                gas_limit: U256::from(30_000_000),
                ..Default::default()
            };
            let sign = registered(&mut db, owner);
            let mut evm = build_evm(DEFAULT_CHAIN_ID, block, db, []);
            let mut run = |nonce, to, value, input, gas_limit| {
                let tx = TxEip1559 {
                    chain_id: DEFAULT_CHAIN_ID,
                    nonce,
                    to,
                    value,
                    input,
                    gas_limit,
                    max_fee_per_gas: 2_000_000_000,
                    ..Default::default()
                };
                evm.transact(&sign(tx)).unwrap().commit()
            };

            // An existing account or slot incurs no second creation charge.
            let price = u64::from(price);
            for (nonce, to, value, size) in [
                (0, bob, U256::ONE, 120),
                (1, bob, U256::ONE, 0),
                (2, store, U256::ZERO, 64),
                (3, store, U256::ZERO, 0),
            ] {
                let receipt = run(nonce, TxKind::Call(to), value, Bytes::new(), 1_000_000);
                assert!(receipt.is_success());
                assert_eq!(receipt.state_gas_spent(), size * price);
                assert!(receipt.tx_gas_used() >= BASE_GAS.max(size * price));
            }

            // Reversion returns the charge. Creation deposits one byte of code.
            let rollback = run(
                4,
                TxKind::Call(reverting),
                U256::ZERO,
                Bytes::new(),
                1_000_000,
            );
            assert!(rollback.is_revert());
            assert_eq!(rollback.state_gas_spent(), 0);
            let code = run(5, TxKind::Create, U256::ZERO, bytes!("60015ff3"), 1_000_000);
            assert!(code.is_success());
            assert_eq!(code.state_gas_spent(), 121 * price);

            // A valid transfer can run out of gas before it creates a recipient.
            let target = Address::repeat_byte(45);
            let low = run(6, TxKind::Call(target), U256::ONE, Bytes::new(), 80_000);
            assert_eq!(low.is_success(), price == 0);
            assert_eq!(
                evm.read_account_info(&target).unwrap().is_some(),
                price == 0
            );
        }
    }

    #[test]
    fn eip2935_system_call_persists_parent_hash() {
        let mut db = InMemoryDB::default();
        let hist_info = AccountInfo::new(
            U256::ZERO,
            1,
            keccak256(&EIP2935_HISTORY_BYTECODE),
            Some(Bytecode::new_legacy(EIP2935_HISTORY_BYTECODE)),
        );
        db.insert_account_info(&EIP2935_HISTORY_ADDRESS, hist_info);
        let block = BlockEnv::<CwEvmTypes> {
            number: U256::from(5u64),
            timestamp: U256::from(1_700_000_005u64),
            gas_limit: U256::from(30_000_000u64),
            basefee: U256::from(1_000_000_000u64),
            ..BlockEnv::<CwEvmTypes>::default()
        };
        let parent_hash = B256::repeat_byte(0xab);
        let mut evm = build_evm(13_370, block, db, []);
        let res = run_eip2935_system_call(&mut evm, 5, parent_hash)
            .unwrap()
            .expect("system call executed");
        assert!(res.is_success());

        let slot = U256::from(4u64);
        let stored = evm
            .state_mut()
            .storage_slot(&EIP2935_HISTORY_ADDRESS, slot)
            .unwrap()
            .current();
        assert_eq!(B256::from(stored.to_be_bytes::<32>()), parent_hash);
    }

    #[test]
    fn admin_validator_precompile_genesis_and_mutation() {
        let admin = Address::with_last_byte(0xaa);
        let v1 = ed25519::PrivateKey::from_seed(1).public_key();
        let v2 = ed25519::PrivateKey::from_seed(2).public_key();
        let mut peer = ValidatorPeer::symmetric(v1.clone(), ([127, 0, 0, 1], 3100).into());
        peer.submission = Some(Submission::new("Tx.Example.com", 443).unwrap());
        let policy =
            AdminValidatorPolicy::new(admin, Map::try_from([(v1.clone(), peer.clone())]).unwrap());

        let mut db = InMemoryDB::default();
        let val_info = AccountInfo::new(
            U256::ZERO,
            1,
            alloy_primitives::KECCAK256_EMPTY,
            Some(Bytecode::default()),
        );
        db.insert_account_info(&crate::VALIDATOR_PRECOMPILE_ADDRESS, val_info);
        for (addr, slot, val) in policy.genesis_storage().unwrap() {
            db.insert_account_storage(&addr, &slot, &val);
        }
        let block = BlockEnv::<CwEvmTypes> {
            number: U256::from(1u64),
            gas_limit: U256::from(30_000_000u64),
            ext: Default::default(),
            ..BlockEnv::<CwEvmTypes>::default()
        };
        let mut evm = build_evm(13_370, block, db, policy.precompiles());
        let mut call = |caller, input: Vec<u8>| {
            let tx = SystemTx::new(crate::VALIDATOR_PRECOMPILE_ADDRESS, input.into())
                .with_caller(caller);
            evm.system_call(tx).unwrap().commit()
        };

        // The registry stores the public relay separately from the P2P socket.
        let query = |name: &ed25519::PublicKey| {
            Manager::getSubmissionCall {
                name: Bytes::copy_from_slice(name.as_ref()),
            }
            .abi_encode()
        };
        let relay = |output: &Bytes| {
            let value = Manager::getSubmissionCall::abi_decode_returns(output).unwrap();
            (value.host, value.port)
        };
        assert_eq!(
            relay(&call(admin, query(&v1)).output),
            ("tx.example.com".into(), 443)
        );
        let set = |host: &str, port| {
            Manager::setSubmissionCall {
                name: Bytes::copy_from_slice(v1.as_ref()),
                host: host.to_owned(),
                port,
            }
            .abi_encode()
        };
        assert!(!call(Address::ZERO, set("relay.example", 443)).is_success());
        for (host, port) in [
            ("", 443),
            ("relay.example", 0),
            ("https://tx", 443),
            ("tx:99", 99),
            ("127.1", 443),
            ("bad..host", 443),
        ] {
            assert!(!call(admin, set(host, port)).is_success());
        }
        assert_eq!(
            relay(&call(admin, query(&v1)).output),
            ("tx.example.com".into(), 443)
        );
        for (host, port) in [("2001:db8::1", 8443), ("192.0.2.1", 443), ("", 0)] {
            assert!(call(admin, set(host, port)).is_success());
            assert_eq!(relay(&call(admin, query(&v1)).output), (host.into(), port));
        }

        // Both the admin's authority and the new member's role matter.
        let mut second = ValidatorPeer::symmetric(v2.clone(), ([127, 0, 0, 1], 3101).into());
        second.submission = Some(Submission::new("relay.example", 8443).unwrap());
        let register = second.validator_registration(&v2);
        assert!(!call(Address::ZERO, register.abi_encode()).is_success());
        second.proposer = false;
        assert!(!call(admin, second.validator_registration(&v2).abi_encode()).is_success());
        assert!(call(admin, register.abi_encode()).is_success());
        assert_eq!(
            relay(&call(admin, query(&v2)).output),
            ("relay.example".into(), 8443)
        );
        assert!(!call(admin, register.abi_encode()).is_success());
        let count = call(admin, Manager::getValidatorCountCall {}.abi_encode());
        assert_eq!(
            Manager::getValidatorCountCall::abi_decode_returns(&count.output).unwrap(),
            U256::from(2)
        );

        // Demotion removes the pending relay. Changing role requires the admin,
        // and neither promotion nor an idempotent edit can restore an old relay.
        let role = |name: &ed25519::PublicKey, proposer| {
            Manager::setProposerCall {
                name: Bytes::copy_from_slice(name.as_ref()),
                proposer,
            }
            .abi_encode()
        };
        let eligible = Manager::isProposerCall {
            name: Bytes::copy_from_slice(v1.as_ref()),
        };
        let is_proposer =
            |result: &Bytes| Manager::isProposerCall::abi_decode_returns(result).unwrap();
        assert!(call(admin, set("relay.example", 443)).is_success());
        assert!(!call(Address::ZERO, role(&v1, false)).is_success());
        assert!(call(admin, role(&v1, true)).is_success());
        assert_eq!(relay(&call(admin, query(&v1)).output).1, 443);
        assert!(call(admin, role(&v1, false)).is_success());
        assert!(!is_proposer(&call(admin, eligible.abi_encode()).output));
        assert!(!call(admin, set("relay.example", 443)).is_success());
        assert_eq!(relay(&call(admin, query(&v1)).output), (String::new(), 0));
        assert!(!call(admin, role(&v2, false)).is_success());
        assert!(call(admin, role(&v1, true)).is_success());
        assert!(is_proposer(&call(admin, eligible.abi_encode()).output));
        assert_eq!(relay(&call(admin, query(&v1)).output), (String::new(), 0));
        assert!(call(admin, set("relay.example", 443)).is_success());

        // Invalid credentials and port zero leave the registered peer intact.
        let name = Bytes::copy_from_slice(v2.as_ref());
        let get_peer = Manager::getPeerCall { name: name.clone() }.abi_encode();
        let before = call(admin, get_peer.clone()).output;
        for key in [Bytes::new(), Bytes::copy_from_slice(v1.as_ref())] {
            let rotate = Manager::setNetworkKeyCall {
                name: name.clone(),
                networkKey: key,
            };
            assert!(!call(admin, rotate.abi_encode()).is_success());
        }
        let mut address = Manager::setAddressCall {
            name,
            endpoint: second.endpoint(),
        };
        address.endpoint.port = 0;
        assert!(!call(admin, address.abi_encode()).is_success());
        assert_eq!(call(admin, get_peer.clone()).output, before);

        // A duplicate in the last record reverts the first record's address edit.
        let mut first = second.endpoint();
        first.port = 9000;
        let mut replace = Manager::setValidatorsCall {
            names: [v2.as_ref(), v1.as_ref()].concat().into(),
            networkKeys: [v2.as_ref(), v2.as_ref()].concat().into(),
            endpoints: vec![first, peer.endpoint()],
            proposers: vec![true, true],
        };
        assert!(!call(admin, replace.abi_encode()).is_success());
        assert_eq!(call(admin, get_peer.clone()).output, before);
        replace.networkKeys = replace.names.clone();
        replace.proposers.pop();
        assert!(!call(admin, replace.abi_encode()).is_success());
        replace.proposers.push(false);
        assert!(call(admin, replace.abi_encode()).is_success());
        assert_eq!(relay(&call(admin, query(&v2)).output).1, 8443);
        assert_eq!(relay(&call(admin, query(&v1)).output).1, 0);
        assert!(!call(admin, set("relay.example", 443)).is_success());
        replace.proposers[0] = false;
        assert!(!call(admin, replace.abi_encode()).is_success());
        assert_eq!(relay(&call(admin, query(&v2)).output).1, 8443);
        replace.proposers[1] = true;
        assert!(call(admin, replace.abi_encode()).is_success());
        assert_eq!(relay(&call(admin, query(&v1)).output).1, 0);
        let result = call(admin, get_peer);
        let stored = Manager::getPeerCall::abi_decode_returns(&result.output).unwrap();
        assert_eq!(stored.endpoint.port, 9000);
        assert_eq!(stored.networkKey.as_ref(), v2.as_ref());

        // The last member cannot be removed.
        let remove = |name: &ed25519::PublicKey| {
            Manager::removeValidatorCall {
                name: Bytes::copy_from_slice(name.as_ref()),
            }
            .abi_encode()
        };
        assert!(!call(admin, remove(&v1)).is_success());
        assert!(call(admin, remove(&v2)).is_success());
        assert!(!call(admin, remove(&v1)).is_success());

        // A returning voter cannot inherit the same name's old public relay.
        second.submission = None;
        assert!(call(admin, second.validator_registration(&v2).abi_encode()).is_success());
        assert_eq!(relay(&call(admin, query(&v2)).output).1, 0);
        assert!(call(admin, role(&v2, true)).is_success());
        assert_eq!(relay(&call(admin, query(&v2)).output).1, 0);

        // Adding a fourth voter raises the fault budget from zero to one.
        // Removing a proposer from five voters must still leave two.
        assert!(call(admin, role(&v2, false)).is_success());
        let [v3, v4, v5] = [3, 4, 5].map(|seed| ed25519::PrivateKey::from_seed(seed).public_key());
        let add = |name: &ed25519::PublicKey, proposer| {
            let mut peer = ValidatorPeer::symmetric(name.clone(), ([127, 0, 0, 1], 3120).into());
            peer.proposer = proposer;
            peer.validator_registration(name).abi_encode()
        };
        assert!(call(admin, add(&v3, false)).is_success());
        assert!(!call(admin, add(&v4, false)).is_success());
        assert!(call(admin, add(&v4, true)).is_success());
        assert!(!call(admin, role(&v4, false)).is_success());
        assert!(call(admin, add(&v5, false)).is_success());
        assert!(!call(admin, remove(&v4)).is_success());
        assert!(call(admin, role(&v3, true)).is_success());
        assert!(call(admin, remove(&v4)).is_success());
    }

    #[test]
    fn proposer_roles_bind_bootstrap_and_cover_the_fault_budget() {
        // With four voters, a single eligible leader could be the one faulty node.
        let mut peers = Map::try_from(
            (0..4)
                .map(|i| {
                    let name = ed25519::PrivateKey::from_seed(i).public_key();
                    let mut peer = ValidatorPeer::symmetric(
                        name.clone(),
                        ([127, 0, 0, 1], 3100 + i as u16).into(),
                    );
                    peer.proposer = i == 0;
                    (name, peer)
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let policy = |peers| AdminValidatorPolicy::new(Address::ZERO, peers);
        assert!(policy(peers.clone()).genesis_storage().is_err());
        let name = ed25519::PrivateKey::from_seed(1).public_key();
        peers.get_value_mut(&name).unwrap().proposer = true;
        let registry = policy(peers.clone());
        registry.genesis_storage().unwrap();

        // Both rosters are individually valid, but the roles disagree.
        let voter = ed25519::PrivateKey::from_seed(2).public_key();
        let mut other = peers.clone();
        other.get_value_mut(&voter).unwrap().proposer = true;
        let other = EpochPeers::new(other);
        registry.validate_bootstrap(&other, None).unwrap();
        assert!(
            registry
                .validate_bootstrap(&other, Some(&EpochPeers::new(peers.clone())))
                .is_err()
        );

        // A public relay is invalid on a vote-only seat, including at genesis.
        peers.get_value_mut(&voter).unwrap().submission =
            Some(Submission::new("relay.example", 443).unwrap());
        assert!(
            registry
                .validate_bootstrap(&EpochPeers::new(peers.clone()), None)
                .is_err()
        );
        assert!(policy(peers).genesis_storage().is_err());
    }

    #[test]
    fn secondary_credentials_are_disjoint_and_bound_to_the_checkpoint() {
        let public = |seed| ed25519::PrivateKey::from_seed(seed).public_key();
        let voter = public(1);
        let observer = public(2);
        let network_key = public(3);
        let socket = ([127, 0, 0, 1], 4000).into();
        let validator = ValidatorPeer::symmetric(voter.clone(), socket);
        let validators = Map::try_from([(voter.clone(), validator)]).unwrap();
        let policy = AdminValidatorPolicy::new(Address::ZERO, validators.clone());
        let secondary = ValidatorPeer::secondary(network_key.clone(), socket);
        let members = |name, peer| Map::try_from([(name, peer)]).unwrap();
        let roster = |peer| EpochPeers {
            validators: validators.clone(),
            secondaries: members(observer.clone(), peer),
        };
        let active = roster(secondary.clone());
        policy.validate_bootstrap(&active, None).unwrap();

        // A checkpoint may have an older address, but it must have the right role and key.
        let mut stale = secondary.clone();
        stale.ingress.set_port(4100);
        policy
            .validate_bootstrap(&roster(stale.clone()), Some(&active))
            .unwrap();
        stale.network_key = public(4);
        assert!(
            policy
                .validate_bootstrap(&roster(stale), Some(&active))
                .is_err()
        );
        assert!(
            policy
                .validate_bootstrap(&EpochPeers::new(validators.clone()), Some(&active))
                .is_err()
        );
        assert!(
            policy
                .clone()
                .with_secondaries(members(voter.clone(), secondary.clone()))
                .genesis_storage()
                .is_err()
        );

        // Genesis and a trusted join reject the same malformed credentials.
        let mut roots = secondary.clone();
        roots.voting_roots = Some(Bytes::from_static(b"roots"));
        let mut relay = secondary;
        relay.submission = Some(Submission::new("tx.example", 443).unwrap());
        for peer in [
            ValidatorPeer::symmetric(network_key, socket),
            ValidatorPeer::secondary(voter, socket),
            roots,
            relay,
        ] {
            let invalid = roster(peer);
            assert!(policy.validate_bootstrap(&invalid, None).is_err());
            assert!(
                policy
                    .clone()
                    .with_secondaries(invalid.secondaries)
                    .genesis_storage()
                    .is_err()
            );
        }
    }

    #[test]
    fn registry_rejects_invalid_genesis_and_conflicting_bootstrap_credentials() {
        let names = [2, 3].map(|seed| ed25519::PrivateKey::from_seed(seed).public_key());
        let peer = ValidatorPeer::symmetric(names[0].clone(), ([127, 0, 0, 1], 4100).into());
        let invalid = Map::try_from(names.clone().map(|name| (name, peer.clone()))).unwrap();
        let policy = AdminValidatorPolicy::new(Address::ZERO, invalid);
        assert!(policy.genesis_storage().is_err());

        // A stale address can be refreshed, but the same epoch cannot change keys.
        let map = |record| EpochPeers::new(Map::try_from([(names[0].clone(), record)]).unwrap());
        let active = map(peer.clone());
        let policy = AdminValidatorPolicy::new(Address::ZERO, active.validators.clone());
        let mut stale = peer;
        stale.ingress.set_port(4200);
        assert!(
            policy
                .validate_bootstrap(&map(stale.clone()), Some(&active))
                .is_ok()
        );
        stale.network_key = names[1].clone();
        assert!(
            policy
                .validate_bootstrap(&map(stale.clone()), Some(&active))
                .is_err()
        );
        stale.egress = [224, 0, 0, 1].into();
        assert!(policy.validate_bootstrap(&map(stale), None).is_err());
    }
}
