//! Pure `evm2` execution wiring: `TxRegistry`, `TxHandlerHooks`, `Precompiles`, and EIP-2935
//! system call helper.

use crate::{
    ACTIVE_SPEC, CwEvmExt, CwEvmTypes, CwTxEnvelope, EIP2935_HISTORY_ADDRESS, KEY_BLOB_TSTORE_ADDR,
    aa::{
        AaError, aa_precompiles,
        eip7702::{execute_eip7702, prepare_eip7702},
        storage::ethereum_signer,
        tx::{execute_aa_native, prepare_aa_native},
    },
    tx::TX_AA_NATIVE_TYPE,
};
use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_rlp::Encodable as _;
use evm2::{
    Evm, ExecutionConfig, SpecId,
    env::BlockEnv,
    ethereum::{self, eip1559, eip2930, legacy},
    evm::{
        DynDatabase, SystemTx, TxResult,
        handler::{GasSettlement, TxHandlerHooks},
    },
    precompiles::{Precompile, Precompiles},
    registry::{HandlerResult, TxRegistry, handler},
    version::{EvmFeatures, GasId, Version},
};

/// Minimum charged gas for an Osaka transaction, including after refunds.
pub const BASE_GAS: u64 = Version::base(ACTIVE_SPEC)
    .gas_params
    .get(GasId::TxFloorCostBase);

/// EIP-7976 charges the same floor for zero and nonzero bytes.
pub const DATA_FLOOR_PER_BYTE: u64 = 64;

/// Osaka's upper bound on a single transaction's gas limit.
pub const TX_GAS_CAP: u64 = Version::base(ACTIVE_SPEC).tx_gas_limit_cap;

/// Chain-specific data floor, account authorization, fees and key publication.
pub struct CwHooks;

impl TxHandlerHooks<CwEvmTypes> for CwHooks {
    fn adjust_intrinsic_gas(
        _host: &mut Evm<'_, CwEvmTypes>,
        tx: &CwTxEnvelope,
        _intrinsic: &mut u64,
        _initial_state_gas: &mut u64,
        floor: &mut u64,
    ) -> HandlerResult<()> {
        // Price the encoded lists, including repeated entries and their RLP framing.
        let mut bytes = tx.input().len();
        if let Some(list) = tx.access_list().filter(|a| !a.is_empty()) {
            bytes += list.length();
        }
        if let Some(auths) = tx.authorization_list().filter(|a| !a.is_empty()) {
            bytes += alloy_rlp::list_length::<_, alloy_eips::eip7702::SignedAuthorization>(auths);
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

    fn before_execution(
        host: &mut Evm<'_, CwEvmTypes>,
        envelope: &CwTxEnvelope,
        caller: Address,
        upfront_fee: U256,
    ) -> HandlerResult<()> {
        // `0x7a` BootstrapPq stages key blobs during `prepare_aa_native` (which already cleared
        // `staged_key_blobs` at entry); clear unconditionally for all classical transactions so
        // no stale staged entries can ever survive a failed handler.
        if matches!(envelope, CwTxEnvelope::Ethereum(_)) {
            host.ext_mut().staged_key_blobs.clear();
            if ethereum_signer(host, caller)?.is_none() {
                return Err(AaError::EthereumSignerUnauthorized.into_handler_err());
            }
        }
        ethereum::charge_upfront(host, caller, upfront_fee)?;
        Ok(())
    }

    fn settle_transaction(
        host: &mut Evm<'_, CwEvmTypes>,
        _envelope: &CwTxEnvelope,
        settlement: GasSettlement<CwEvmTypes>,
    ) -> HandlerResult<TxResult<CwEvmTypes>> {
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
            // Do NOT insert newly staged key blobs into `overlay_db_mut().cache.contracts`:
            // committed `CodeQmdb` lookups must depend strictly on parent block state so sequential
            // proposers and parallel EIP-7928 BAL followers observe identical `is_new` deposit gas
            // and key-blob visibility (new keys become active at block N + 1; `BootstrapPq` uses
            // its own staged key inside the activating tx via the live tstore marker).
            new_key_blobs.extend(entries);
        }
        host.ext_mut().staged_key_blobs.clear();

        result.ext.priority_fee = priority_fee;
        result.ext.new_key_blobs = new_key_blobs;
        Ok(result)
    }
}

/// Builds the standard `CwEvmTypes` transaction registry.
pub fn cw_tx_registry() -> TxRegistry<CwEvmTypes, TxResult<CwEvmTypes>> {
    let mut reg = TxRegistry::<CwEvmTypes, TxResult<CwEvmTypes>>::new();
    reg.register(
        0,
        CwTxEnvelope::as_legacy,
        handler(
            legacy::prepare_with_hooks::<CwEvmTypes, CwHooks>,
            legacy::execute_prepared::<CwEvmTypes, CwHooks>,
        ),
    );
    reg.register(
        1,
        CwTxEnvelope::as_eip2930,
        handler(
            eip2930::prepare_with_hooks::<CwEvmTypes, CwHooks>,
            eip2930::execute_prepared::<CwEvmTypes, CwHooks>,
        ),
    );
    reg.register(
        2,
        CwTxEnvelope::as_eip1559,
        handler(
            eip1559::prepare_with_hooks::<CwEvmTypes, CwHooks>,
            eip1559::execute_prepared::<CwEvmTypes, CwHooks>,
        ),
    );
    reg.register(
        4,
        CwTxEnvelope::as_eip7702,
        handler(prepare_eip7702, execute_eip7702),
    );
    reg.register(
        TX_AA_NATIVE_TYPE,
        CwTxEnvelope::as_aa_native,
        handler(prepare_aa_native, execute_aa_native),
    );
    reg
}

/// Builds the precompile table combining Osaka base precompiles, Native AA & PQ precompiles
/// (`0x01` signer-aware `ECRECOVER`, `0x201` `IAccountManager`, `0x0202` `FNDSA512_VERIFY`,
/// `0x0203` `MLDSA65_VERIFY`), and `extra` custom precompiles.
pub fn cw_precompiles(
    spec_id: SpecId,
    extra: impl IntoIterator<Item = Precompile<CwEvmTypes>>,
) -> Precompiles<CwEvmTypes> {
    let mut precompiles = Precompiles::<CwEvmTypes>::base(spec_id);
    let map = precompiles.as_map_mut();
    for precompile in aa_precompiles() {
        map.insert(precompile);
    }
    for precompile in extra {
        map.insert(precompile);
    }
    precompiles
}

/// Constructs the Osaka EVM with the account manager and chain precompiles.
pub fn build_evm<'a>(
    chain_id: u64,
    block_env: BlockEnv<CwEvmTypes>,
    db: impl DynDatabase + 'a,
    extra_precompiles: impl IntoIterator<Item = Precompile<CwEvmTypes>>,
) -> Evm<'a, CwEvmTypes> {
    let mut version = Version::new(ACTIVE_SPEC);
    version.chain_id = chain_id;
    let config = ExecutionConfig::for_spec_and_version(ACTIVE_SPEC, version);
    Evm::new_with_execution_config_and_ext(
        config,
        ACTIVE_SPEC,
        block_env,
        cw_tx_registry(),
        db,
        cw_precompiles(ACTIVE_SPEC, extra_precompiles),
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
        EIP2935_HISTORY_BYTECODE,
        staking::{
            AdminValidatorPolicy, IValidatorManager as Manager, StakingPolicy as _, Submission,
            ValidatorPeer,
        },
    };
    use alloy_primitives::keccak256;
    use alloy_sol_types::SolCall as _;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_utils::ordered::Map;
    use evm2::{
        bytecode::Bytecode,
        evm::{AccountInfo, InMemoryDB},
    };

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
            ext: 0,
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

        // Changing only the caller must change the result.
        let mut second = ValidatorPeer::symmetric(v2.clone(), ([127, 0, 0, 1], 3101).into());
        second.submission = Some(Submission::new("relay.example", 8443).unwrap());
        let register = second.registration(&v2);
        assert!(!call(Address::ZERO, register.abi_encode()).is_success());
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

        // Invalid credentials and port zero leave the registered peer intact.
        let name = Bytes::copy_from_slice(v2.as_ref());
        let query = Manager::getPeerCall { name: name.clone() }.abi_encode();
        let before = call(admin, query.clone()).output;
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
        assert_eq!(call(admin, query.clone()).output, before);

        // A duplicate in the last record reverts the first record's address edit.
        let mut first = second.endpoint();
        first.port = 9000;
        let mut replace = Manager::setValidatorsCall {
            names: [v2.as_ref(), v1.as_ref()].concat().into(),
            networkKeys: [v2.as_ref(), v2.as_ref()].concat().into(),
            endpoints: vec![first, peer.endpoint()],
        };
        assert!(!call(admin, replace.abi_encode()).is_success());
        assert_eq!(call(admin, query.clone()).output, before);
        replace.networkKeys = replace.names.clone();
        assert!(call(admin, replace.abi_encode()).is_success());
        let result = call(admin, query);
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
        assert!(call(admin, remove(&v2)).is_success());
        assert!(!call(admin, remove(&v1)).is_success());
    }

    #[test]
    fn registry_rejects_invalid_genesis_and_conflicting_bootstrap_credentials() {
        let names = [2, 3].map(|seed| ed25519::PrivateKey::from_seed(seed).public_key());
        let peer = ValidatorPeer::symmetric(names[0].clone(), ([127, 0, 0, 1], 4100).into());
        let invalid = Map::try_from(names.clone().map(|name| (name, peer.clone()))).unwrap();
        let policy = AdminValidatorPolicy::new(Address::ZERO, invalid);
        assert!(policy.genesis_storage().is_err());

        // A stale address can be refreshed, but the same epoch cannot change keys.
        let map = |record| Map::try_from([(names[0].clone(), record)]).unwrap();
        let active = map(peer.clone());
        let policy = AdminValidatorPolicy::new(Address::ZERO, active.clone());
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
