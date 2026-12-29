//! Pure `evm2` execution wiring: `TxRegistry`, `TxHandlerHooks`, `Precompiles`, and EIP-2935
//! system call helper.

use crate::{
    ACTIVE_SPEC, CwEvmExt, CwEvmTypes, CwTxEnvelope, EIP2935_HISTORY_ADDRESS, EoaPolicy,
    KEY_BLOB_TSTORE_ADDR,
    aa::{
        AaError, aa_precompiles,
        eip7702::{execute_eip7702_with_freeze_veto, prepare_eip7702_with_freeze_veto},
        storage::read_account_meta,
        tx::{execute_aa_native, prepare_aa_native},
    },
    tx::TX_AA_NATIVE_TYPE,
};
use alloy_primitives::{Address, B256, Bytes, U256};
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
    version::{EvmFeatures, Version},
};

/// Pure `evm2` transaction hooks implementing:
/// 1. End-of-block priority fee accumulation (zero intra-block coinbase WAW contention).
/// 2. Revert-safe `CodeQmdb` key-blob promotion via journaled transient storage.
/// 3. Classical-tx rejection once an account freezes classical ECDSA OR raises multisig
///    `threshold > 1`.
pub struct CwHooks;

impl TxHandlerHooks<CwEvmTypes> for CwHooks {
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
            let block_ts = host.block().timestamp.to::<u64>();
            if !host.ext().eoa_policy.allows_classical_at(block_ts) {
                return Err(AaError::ClassicalFrozen.into_handler_err());
            }
            let meta = read_account_meta(host, caller)?;
            if meta.frozen || meta.threshold > 1 {
                return Err(AaError::ClassicalFrozen.into_handler_err());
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
        handler(
            prepare_eip7702_with_freeze_veto,
            execute_eip7702_with_freeze_veto,
        ),
    );
    reg.register(
        TX_AA_NATIVE_TYPE,
        CwTxEnvelope::as_aa_native,
        handler(prepare_aa_native, execute_aa_native),
    );
    reg
}

/// Builds the precompile table combining Osaka base precompiles, Native AA & PQ precompiles
/// (`0x01` frozen-aware `ECRECOVER`, `0x201` `IAccountManager`, `0x0202` `FNDSA512_VERIFY`,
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

/// Constructs a configured Osaka [`Evm`] instance with `chain_id`, `block_env`, `db`, and `extra`
/// precompiles using the default [`EoaPolicy::PqOnly`].
pub fn build_evm<'a>(
    chain_id: u64,
    block_env: BlockEnv<CwEvmTypes>,
    db: impl DynDatabase + 'a,
    extra_precompiles: impl IntoIterator<Item = Precompile<CwEvmTypes>>,
) -> Evm<'a, CwEvmTypes> {
    build_evm_with_policy(
        chain_id,
        block_env,
        db,
        extra_precompiles,
        EoaPolicy::PqOnly,
    )
}

/// Constructs a configured Osaka [`Evm`] instance with an explicit [`EoaPolicy`].
pub fn build_evm_with_policy<'a>(
    chain_id: u64,
    block_env: BlockEnv<CwEvmTypes>,
    db: impl DynDatabase + 'a,
    extra_precompiles: impl IntoIterator<Item = Precompile<CwEvmTypes>>,
    eoa_policy: EoaPolicy,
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
        CwEvmExt {
            eoa_policy,
            ..CwEvmExt::default()
        },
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
        staking::{AdminValidatorPolicy, StakingPolicy as _},
    };
    use alloy_primitives::keccak256;
    use alloy_sol_types::SolCall as _;
    use commonware_cryptography::{Signer as _, ed25519};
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
        let policy = AdminValidatorPolicy::<ed25519::PublicKey>::new(admin);

        let mut db = InMemoryDB::default();
        let val_info = AccountInfo::new(
            U256::ZERO,
            1,
            alloy_primitives::KECCAK256_EMPTY,
            Some(Bytecode::default()),
        );
        db.insert_account_info(&crate::VALIDATOR_PRECOMPILE_ADDRESS, val_info);
        for (addr, slot, val) in policy.genesis_storage(&[v1]) {
            db.insert_account_storage(&addr, &slot, &val);
        }
        let block = BlockEnv::<CwEvmTypes> {
            number: U256::from(1u64),
            gas_limit: U256::from(30_000_000u64),
            ext: 0,
            ..BlockEnv::<CwEvmTypes>::default()
        };
        let mut evm = build_evm(13_370, block, db, policy.precompiles());
        let call = crate::IValidatorManager::addValidatorCall {
            pubkey: Bytes::from(commonware_codec::Encode::encode(&v2).to_vec()),
        };
        let tx = SystemTx::new(
            crate::VALIDATOR_PRECOMPILE_ADDRESS,
            Bytes::from(call.abi_encode()),
        )
        .with_caller(admin);
        let out = evm.system_call(tx).unwrap().commit();
        assert!(out.is_success());

        let count_call = crate::IValidatorManager::getValidatorCountCall {};
        let count_tx = SystemTx::new(
            crate::VALIDATOR_PRECOMPILE_ADDRESS,
            Bytes::from(count_call.abi_encode()),
        );
        let out = evm.system_call(count_tx).unwrap().commit();
        assert!(out.is_success());
        let count =
            crate::IValidatorManager::getValidatorCountCall::abi_decode_returns(&out.output)
                .unwrap();
        assert_eq!(count, U256::from(2u64));
    }
}
