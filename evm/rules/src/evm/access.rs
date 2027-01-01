//! Restrict execution to the dependencies signed by this transaction.

use crate::{CwEvmTypes, CwHooks, CwTxEnvelope};
use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, U256};
use evm2::{
    Evm,
    ethereum::{
        access_list_counts, effective_gas_price, intrinsic_and_floor_gas, runtime_oog_result,
    },
    evm::{
        Bal, BalContext, BalError, TxResult,
        handler::{GasSettlement, TxHandlerHooks as _},
    },
    registry::{self, HandlerError, HandlerResult, TxHandler, TxRequest},
};
use std::{mem, sync::Arc};

#[derive(Debug, thiserror::Error)]
#[error("the chain requires a transaction with an access list")]
pub(super) struct MissingList;

// The same host can run another transaction or a system call after an error.
struct Scope<'tx, 'db> {
    host: &'tx mut Evm<'db, CwEvmTypes>,
    previous: BalContext,
}

impl Drop for Scope<'_, '_> {
    fn drop(&mut self) {
        self.host.state_mut().overlay_db_mut().bal_context = mem::take(&mut self.previous);
    }
}

type Request<'a, 'db, T> = TxRequest<'a, 'db, CwEvmTypes, T>;
type Output = TxResult<CwEvmTypes>;

/// Enforce the signed list after standard evm2 preparation prepays through
/// [`CwHooks`]. Validation stops before the user call. Use [`with_paid_list`]
/// for custom pricing or authorization that consumes state gas.
pub fn handler<T, P>(
    prepare: impl Fn(&mut TxRequest<'_, '_, CwEvmTypes, T>) -> HandlerResult<P>,
    execute: impl Fn(TxRequest<'_, '_, CwEvmTypes, T>, P) -> HandlerResult<TxResult<CwEvmTypes>>,
) -> impl TxHandler<CwEvmTypes, T, TxResult<CwEvmTypes>> {
    registry::handler(prepare, move |req, prepared| {
        let caller = req.tx.signer();
        let tx = req.envelope;
        checked(
            req,
            |req| execute(req, prepared),
            |host, _| {
                // evm2 keeps the prepared fields private. Recover the floor
                // and price from the signed fields only on a violation.
                let (accounts, slots) = tx.access_list().map_or((0, 0), access_list_counts);
                let (mut intrinsic, mut floor) = intrinsic_and_floor_gas(
                    host.version(),
                    caller,
                    tx.kind(),
                    tx.input(),
                    accounts,
                    slots,
                    tx.value(),
                );
                let mut state = 0;
                CwHooks::adjust_intrinsic_gas(host, tx, &mut intrinsic, &mut state, &mut floor)?;
                let price = effective_gas_price(
                    U256::from(tx.max_fee_per_gas()),
                    U256::from(tx.priority_fee_or_price()),
                    host.block().basefee,
                );
                halt(host, tx, caller, price, state, floor)
            },
        )
    })
}

/// Run a prepaid transaction under its signed access list.
///
/// Authenticate the signer, consume the nonce and charge the full gas limit
/// at `gas_price` before entry. Pass the state gas spent on those effects and
/// the validated transaction floor. The callback executes the user call and
/// settles its normal result. It must use journaled state and propagate read
/// errors. A denied read rolls back the call and settles a full-gas halt
/// through [`CwHooks`]. Apply any session allowance debit to the returned
/// gas usage. Other errors propagate to the transaction handler.
pub fn with_paid_list<T>(
    req: TxRequest<'_, '_, CwEvmTypes, T>,
    gas_price: U256,
    initial_state_gas: u64,
    floor_gas: u64,
    run: impl FnOnce(TxRequest<'_, '_, CwEvmTypes, T>) -> HandlerResult<TxResult<CwEvmTypes>>,
) -> HandlerResult<TxResult<CwEvmTypes>> {
    let caller = req.tx.signer();
    let tx = req.envelope;
    checked(req, run, |host, _| {
        halt(host, tx, caller, gas_price, initial_state_gas, floor_gas)
    })
}

fn halt(
    host: &mut Evm<'_, CwEvmTypes>,
    tx: &CwTxEnvelope,
    caller: Address,
    gas_price: U256,
    initial_state_gas: u64,
    floor_gas: u64,
) -> HandlerResult<Output> {
    // Only authorization state survives. The payer spends the full gas limit.
    let gas_limit = tx.gas_limit();
    CwHooks::settle_transaction(
        host,
        tx,
        GasSettlement {
            caller,
            gas_price,
            gas_limit,
            floor_gas,
            initial_state_gas,
            result: runtime_oog_result(gas_limit, 0),
        },
    )
}

/// Restrict an unpaid operation to the signed list when required by the block.
///
/// Use this for authorization that must fail on an undeclared read. Propagate
/// the error so the EVM discards the transaction. Once the signer has prepaid
/// for execution, use [`with_paid_list`] instead.
pub fn with_list<T, O>(
    req: TxRequest<'_, '_, CwEvmTypes, T>,
    run: impl FnOnce(TxRequest<'_, '_, CwEvmTypes, T>) -> HandlerResult<O>,
) -> HandlerResult<O> {
    checked(req, run, |_, missing| Err(HandlerError::external(missing)))
}

fn checked<T, O>(
    req: Request<'_, '_, T>,
    run: impl FnOnce(Request<'_, '_, T>) -> HandlerResult<O>,
    denied: impl FnOnce(&mut Evm<'_, CwEvmTypes>, BalError) -> HandlerResult<O>,
) -> HandlerResult<O> {
    if !req.host.block().ext.require_access_lists {
        return run(req);
    }

    // The sender and the initial destination are implicit. Every other
    // account and all additional state slots come from the signed list.
    let sender = req.tx.signer();
    let tx = req.envelope;
    let list = tx
        .access_list()
        .ok_or_else(|| HandlerError::external(MissingList))?;
    let target = tx.to().unwrap_or_else(|| sender.create(tx.nonce()));
    let mut allowed = Bal::new();
    allowed.accounts.entry(sender).or_default();
    allowed.accounts.entry(target).or_default();
    for item in list.iter() {
        allowed
            .accounts
            .entry(item.address)
            .or_default()
            .storage
            .update_reads(
                item.storage_keys
                    .iter()
                    .map(|word| U256::from_be_bytes(word.0)),
            );
    }

    // The database checks coverage before reading accepted block or parent state.
    //
    //   new load --> signed keys --> earlier writes --> parent state
    //                |
    //                +--> undeclared access stops here
    let ctx = &mut req.host.state_mut().overlay_db_mut().bal_context;
    if ctx.bal().is_some() {
        return Err(HandlerError::Fatal(
            "transaction and block read lists cannot share an overlay".into(),
        ));
    }
    let previous = mem::replace(ctx, BalContext::new().with_bal(Arc::new(allowed)));
    let scope = Scope {
        host: req.host,
        previous,
    };

    // A database error can unwind several EVM frames without reverting
    // their writes. Cover the whole call, including first-frame setup.
    let checkpoint = scope.host.state().checkpoint();
    let outcome = run(TxRequest {
        host: scope.host,
        ..req
    });
    if let Err(HandlerError::Database(error)) = &outcome
        && !error.is_fatal()
        && let Some(&missing) = error.downcast_ref::<BalError>()
        && scope.denies(missing)
    {
        let features = scope.host.version().features;
        scope.host.state_mut().rollback(checkpoint, features);
        drop(scope);
        return denied(req.host, missing);
    }
    outcome
}

impl Scope<'_, '_> {
    // A backing database may enforce its own list. A missing parent value
    // for a declared key must propagate even if it has the same error type.
    fn denies(&self, missing: BalError) -> bool {
        let ctx = &self.host.state().overlay_db().bal_context;
        match missing {
            BalError::AccountNotFound { address } => ctx.get_bal_account(&address).is_err(),
            BalError::SlotNotFound { address, slot } => {
                ctx.bal_storage(&address, &slot).err() == Some(missing)
            }
        }
    }
}

#[cfg(test)]
mod tests;
