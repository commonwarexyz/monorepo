//! Custom EIP-7702 (`0x04`) execution handler with full-predicate post-quantum freeze veto.
//!
//! Standard EIP-7702 allows any secp256k1 signature to attach arbitrary delegation code
//! (`0xef0100 || target`) to an EOA. Once an account calls `IAccountManager.freezeClassical()`,
//! this handler deterministically skips/vetoes any EIP-7702 authorization whose recovered
//! `authority` has `legacy_ecdsa_disabled == true`, closing the quantum delegation vector
//! completely while preserving standard EIP-7702 semantics for pre-Q EOAs.

use crate::{CwEvmTypes, aa::storage::read_account_meta, evm::CwHooks};
use alloy_primitives::{Address, U256};
use evm2::{
    env::TxEnvExt,
    ethereum::{
        LazyTxEip7702, access_list_counts, effective_gas_price,
        eip7702::{
            AuthAccounting as _, AuthRefunds, RuntimeAuthCharges, eip7702_authorization_gas,
            validate_one_auth,
        },
        execute_initial_frame, halted_initial_frame, initial_gas_and_reservoir,
        intrinsic_and_floor_gas, prepare_initial_frame, validate_block_gas_limit,
        validate_chain_id, validate_create_initcode, validate_execution_gas_limit_cap,
        validate_floor_gas, validate_gas_price, validate_intrinsic_gas,
        validate_nonce_not_overflow, validate_priority_fee, validate_sender_and_bump_nonce,
        validate_tx_gas_limit_cap, warm_access_list, warm_base_accounts,
    },
    evm::{
        TxResult,
        handler::{GasSettlement, TxHandlerHooks as _},
    },
    interpreter::{GasTracker, MessageResult},
    registry::{HandlerError, HandlerResult, TxRequest},
    version::EvmFeatures,
};

/// Prepared state for an EIP-7702 (`0x04`) transaction.
pub struct PreparedEip7702 {
    caller: Address,
    gas_price: U256,
    intrinsic: u64,
    initial_state_gas: u64,
    floor_gas: u64,
    sender_nonce: u64,
}

/// Validates and prepares an EIP-7702 (`0x04`) transaction using [`CwHooks`].
pub fn prepare_eip7702_with_freeze_veto(
    req: &mut TxRequest<'_, '_, CwEvmTypes, LazyTxEip7702>,
) -> HandlerResult<PreparedEip7702> {
    let caller = req.tx.signer();
    let tx = req.tx.inner();
    let auth_count = tx.authorizations().len();
    if auth_count == 0 {
        return Err(HandlerError::EmptyAuthorizationList);
    }

    let max_fee_per_gas = U256::from(tx.max_fee_per_gas);
    let max_priority_fee_per_gas = U256::from(tx.max_priority_fee_per_gas);
    let gas_price = effective_gas_price(
        max_fee_per_gas,
        max_priority_fee_per_gas,
        req.host.block().basefee,
    );

    validate_priority_fee(
        req.host.version(),
        max_fee_per_gas,
        max_priority_fee_per_gas,
    )?;
    validate_gas_price(req.host.version(), gas_price, req.host.block().basefee)?;
    validate_chain_id(req.host.version(), Some(tx.chain_id), false)?;
    validate_tx_gas_limit_cap(req.host.version(), tx.gas_limit)?;
    validate_block_gas_limit(req.host.version(), tx.gas_limit, req.host.block().gas_limit)?;
    validate_create_initcode(req.host.version(), tx.to.into(), &tx.input)?;
    validate_nonce_not_overflow(tx.nonce)?;

    let (al_accounts, al_slots) = access_list_counts(&tx.access_list);
    let (mut intrinsic, mut floor_gas) = intrinsic_and_floor_gas(
        req.host.version(),
        caller,
        tx.to.into(),
        &tx.input,
        al_accounts,
        al_slots,
        tx.value,
    );
    intrinsic += eip7702_authorization_gas(req.host.version(), auth_count);
    let mut initial_state_gas = 0;
    CwHooks::adjust_intrinsic_gas(
        req.host,
        req.envelope,
        &mut intrinsic,
        &mut initial_state_gas,
        &mut floor_gas,
    )?;
    validate_intrinsic_gas(tx.gas_limit, intrinsic, initial_state_gas)?;
    validate_floor_gas(tx.gas_limit, floor_gas)?;
    validate_execution_gas_limit_cap(req.host.version(), tx.gas_limit, intrinsic, floor_gas)?;

    let max_gas_cost = U256::from(tx.gas_limit) * max_fee_per_gas;
    let sender_nonce = validate_sender_and_bump_nonce(
        req.host,
        caller,
        tx.nonce,
        max_gas_cost.saturating_add(tx.value),
    )?;

    warm_base_accounts(req.host, tx.to.into());
    warm_access_list(req.host, &tx.access_list);

    let effective_gas_cost = U256::from(tx.gas_limit) * gas_price;
    CwHooks::before_execution(req.host, req.envelope, caller, effective_gas_cost)?;

    Ok(PreparedEip7702 {
        caller,
        gas_price,
        intrinsic,
        initial_state_gas,
        floor_gas,
        sender_nonce,
    })
}

/// Executes a prepared EIP-7702 (`0x04`) transaction with post-quantum freeze veto on every
/// authorization tuple in `authorization_list`.
pub fn execute_eip7702_with_freeze_veto(
    req: TxRequest<'_, '_, CwEvmTypes, LazyTxEip7702>,
    prepared: PreparedEip7702,
) -> HandlerResult<TxResult<CwEvmTypes>> {
    let PreparedEip7702 {
        caller,
        gas_price,
        intrinsic,
        initial_state_gas,
        floor_gas,
        sender_nonce,
    } = prepared;
    let tx = req.tx.inner();
    let envelope = req.envelope;
    let chain_id = req.host.version().chain_id;

    *req.host.tx_env_mut() = TxEnvExt {
        origin: caller,
        gas_price,
        chain_id: U256::from(chain_id),
        ..TxEnvExt::default()
    };

    let (execution_gas_limit, reservoir) = initial_gas_and_reservoir(
        req.host.version(),
        tx.gas_limit,
        intrinsic,
        initial_state_gas,
    );
    let mut tx_gas =
        GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, reservoir);
    let runtime_checkpoint = req.host.state_mut().checkpoint();

    let (auth_oog, execution_refund) = if req.host.feature(EvmFeatures::EIP2780) {
        let mut charges =
            RuntimeAuthCharges::new(req.host.version(), &mut tx_gas, caller, tx.to, tx.value);
        let mut oog = false;
        for auth in tx.authorizations() {
            let Some((authority, facts)) = validate_one_auth(req.host, chain_id, &auth)? else {
                charges.rejected();
                continue;
            };
            // PQ freeze & multisig veto: skip delegation cleanly if authority froze classical
            // ECDSA or enabled a multi-key threshold (`threshold > 1`)!
            let auth_meta = read_account_meta(req.host, authority)?;
            if auth_meta.frozen || auth_meta.threshold > 1 {
                charges.rejected();
                continue;
            }
            if charges.accepted(authority, &facts).is_err() {
                oog = true;
                break;
            }
            req.host
                .state_mut()
                .account(&authority)?
                .set_delegation(*auth.address());
        }
        (oog, 0u64)
    } else {
        let mut refunds = AuthRefunds::new(req.host.version());
        for auth in tx.authorizations() {
            let Some((authority, facts)) = validate_one_auth(req.host, chain_id, &auth)? else {
                refunds.rejected();
                continue;
            };
            // PQ freeze & multisig veto: skip delegation cleanly if authority froze classical
            // ECDSA or enabled a multi-key threshold (`threshold > 1`)!
            let auth_meta = read_account_meta(req.host, authority)?;
            if auth_meta.frozen || auth_meta.threshold > 1 {
                refunds.rejected();
                continue;
            }
            let _ = refunds.accepted(authority, &facts);
            req.host
                .state_mut()
                .account(&authority)?
                .set_delegation(*auth.address());
        }
        (false, refunds.execution_refund)
    };

    let settle = |host: &mut evm2::Evm<'_, CwEvmTypes>, mut result: MessageResult<CwEvmTypes>| {
        result.gas.set_refunded(
            result
                .gas
                .refunded()
                .saturating_add(i64::try_from(execution_refund).unwrap_or(i64::MAX)),
        );
        CwHooks::settle_transaction(
            host,
            envelope,
            GasSettlement {
                caller,
                gas_price,
                gas_limit: tx.gas_limit,
                floor_gas,
                initial_state_gas,
                result,
            },
        )
    };

    let frame = if auth_oog {
        halted_initial_frame(
            req.host,
            caller,
            tx.nonce,
            tx.to.into(),
            &tx.input,
            tx.value,
            &GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, reservoir),
        )
    } else {
        prepare_initial_frame(
            req.host,
            caller,
            sender_nonce,
            tx.to.into(),
            &tx.input,
            tx.value,
            &mut tx_gas,
        )?
    };
    if frame.runtime_oog {
        let features = req.host.version().features;
        req.host.state_mut().rollback(runtime_checkpoint, features);
    }

    let result =
        execute_initial_frame(req.host, frame, &mut tx_gas, execution_gas_limit, reservoir)?;
    settle(req.host, result)
}
