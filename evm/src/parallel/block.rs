//! Execute scheduled transactions and validate their observed order.

mod independent;
mod ordered;
mod pipeline;
use crate::{
    BlockLimits,
    state::{PreloadedDb, preload::Preload, state_diff_from_accumulator},
    types::StateDiff,
};
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use commonware_evm_rules::{
    CanonicalReceipt, CwBlockEnv, CwEvmTypes, CwTxEnvelope, EIP2935_HISTORY_ADDRESS, FeePolicy,
    StakingPolicy, aa::verification, build_evm,
};
use commonware_glue::stateful::ExecutionError;
use commonware_parallel::Strategy;
use evm2::{
    BlockStateAccumulator,
    env::BlockEnv,
    evm::{
        AccountChangeRef, DatabaseRef as _, DbRef, PendingState, StateChangeSink as _,
        StateChangeSource as _, SystemTx, TxResultWithState,
    },
};
pub(crate) use ordered::execute_ordered;
pub(crate) use pipeline::{Prepared, execute_staged};
use std::{collections::BTreeMap, sync::Arc};

// Only a proposer has a source of additional transactions. The selector
// receives the cumulative gas charged by the execution so far.
pub(crate) struct Refill<'a> {
    pub(crate) next: &'a mut (dyn FnMut(u64) -> Vec<InputTx> + Send + 'a),
    pub(crate) expired: &'a (dyn Fn() -> bool + Sync + 'a),
}

pub(crate) struct InputTx {
    pub(crate) raw: Bytes,
    pub(crate) tx: Arc<Recovered<CwTxEnvelope>>,
    pub(crate) hint: Option<B256>,
    pub(crate) verified: Option<Arc<[verification::Verified]>>,
}

/// Transactions, receipts and state changes in execution order.
#[derive(Clone, Debug)]
pub struct BlockExecution {
    /// Included raw EIP-2718 transaction bytes.
    pub included_raws: Vec<Bytes>,
    /// Canonical additional reads of the included calls, independent of cache state.
    pub supplemental: AccessList,
    /// Pre-recovered senders parallel to `included_raws`.
    pub included_senders: Vec<Address>,
    /// Canonical receipts for included transactions.
    pub receipts: Vec<CanonicalReceipt>,
    /// Deduplicated state diff across the full block.
    pub diff: StateDiff,
    /// Cumulative gas used across included transactions.
    pub gas_used: u64,
    /// Rejected candidates to retire if this proposal finalizes. Empty on followers.
    pub rejected_hashes: Vec<B256>,
    /// Highest committed nonce per `(sender, nonce_key)` for mempool pruning.
    pub committed_nonces: Vec<((Address, u16), u64)>,
}

/// Run transactions in order with the parent snapshot and chain pricing.
/// Proposers can skip invalid candidates and retire them at finality.
#[allow(clippy::too_many_arguments)]
pub fn execute_sequential<P, Staking, F>(
    chain_id: u64,
    staking: &Staking,
    fee_policy: FeePolicy,
    preloaded: &PreloadedDb,
    height: u64,
    parent_eth_hash: B256,
    timestamp: u64,
    gas_limit: u64,
    base_fee: u64,
    beneficiary: Address,
    ext: CwBlockEnv,
    txs: &[(Bytes, Address)],
    drop_invalid: bool,
    decode_tx: F,
) -> Result<BlockExecution, ExecutionError>
where
    P: commonware_utils::Array,
    Staking: StakingPolicy<P>,
    F: Fn(&Bytes, Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError>,
{
    let _ = preloaded.take_misses();
    let block_env = BlockEnv::<CwEvmTypes> {
        number: U256::from(height),
        beneficiary,
        timestamp: U256::from(timestamp),
        gas_limit: U256::from(gas_limit),
        basefee: U256::from(base_fee),
        ext,
        ..BlockEnv::<CwEvmTypes>::default()
    };

    let mut evm = build_evm(
        chain_id,
        block_env,
        DbRef::new(preloaded),
        staking.precompiles(),
    );

    let mut accumulator = BlockStateAccumulator::new();
    let mut extra_key_blobs: BTreeMap<B256, Bytes> = BTreeMap::new();

    // Record the parent hash before any transaction reads the history contract.
    if height > 0 {
        let sys_tx = SystemTx::new(
            EIP2935_HISTORY_ADDRESS,
            Bytes::copy_from_slice(parent_eth_hash.as_slice()),
        );
        let _ = evm
            .system_call(sys_tx)
            .map_err(|e| ExecutionError::Invalid(format!("eip2935 failed: {e}")))?
            .commit_to(&mut accumulator);
    }

    // Reserve the full signed gas limit and enough space for each selected call.
    let limits = BlockLimits::new(gas_limit).map_err(|e| ExecutionError::Invalid(e.to_string()))?;
    let mut remaining = limits.body();
    let mut included_raws = Vec::with_capacity(txs.len());
    let mut included = Vec::with_capacity(txs.len());
    let mut extra = AccessList::default();
    let mut included_senders = Vec::with_capacity(txs.len());
    let mut receipts = Vec::with_capacity(txs.len());
    let mut rejected_hashes = Vec::new();
    let mut committed_nonces: BTreeMap<(Address, u16), u64> = BTreeMap::new();
    let mut cumulative_gas = 0u64;
    let mut total_priority_fee = U256::ZERO;

    for (raw, sender) in txs {
        let recovered = match decode_tx(raw, *sender) {
            Ok(r) => r,
            Err(err) => {
                if drop_invalid {
                    rejected_hashes.push(keccak256(raw));
                    continue;
                }
                return Err(err);
            }
        };
        let tx_type = alloy_eips::eip2718::Typed2718::ty(recovered.inner());
        let tx_gas_limit = recovered.inner().gas_limit();

        // Reserve the full gas limit before spending any of it.
        if tx_gas_limit > gas_limit - cumulative_gas {
            if drop_invalid {
                // The transaction can still fit in a later block.
                continue;
            }
            return Err(ExecutionError::Invalid("block gas limit exceeded".into()));
        }

        let outcome = match evm.transact(&recovered) {
            Ok(executed) => {
                let reads = Preload::unlisted(
                    &recovered,
                    executed.changes(),
                    executed.result().ext.authorization_slots,
                );
                if drop_invalid {
                    let Some(left) = BlockLimits::reserve(remaining, raw, &extra, &reads) else {
                        if !included.is_empty() {
                            break;
                        }
                        rejected_hashes.push(keccak256(raw));
                        continue;
                    };
                    remaining = left;
                }
                extra.0.extend(reads.0);
                executed.commit_to(&mut accumulator)
            }
            Err(err) => {
                if drop_invalid {
                    // A stale balance or nonce must not reserve the next block's budget.
                    rejected_hashes.push(keccak256(raw));
                    continue;
                }
                return Err(ExecutionError::Invalid(format!(
                    "tx execution failed: {err}"
                )));
            }
        };

        let tx_gas = outcome.tx_gas_used();
        for (h, blob) in &outcome.ext.new_key_blobs {
            extra_key_blobs.entry(*h).or_insert_with(|| blob.clone());
        }
        total_priority_fee = total_priority_fee.saturating_add(outcome.ext.priority_fee);
        cumulative_gas = cumulative_gas.saturating_add(tx_gas);
        receipts.push(CanonicalReceipt::new(
            tx_type,
            outcome.is_success(),
            cumulative_gas,
            outcome.logs,
        ));
        included_raws.push(raw.clone());
        included_senders.push(*sender);

        let tx = recovered.inner();
        if let Some((key, nonce)) = explicit_nonce(tx) {
            committed_nonces.insert((*sender, key), nonce);
        } else if let Some(info) = evm
            .read_account_info(sender)
            .map_err(|e| ExecutionError::Invalid(format!("failed to read sender nonce: {e}")))?
        {
            committed_nonces.insert((*sender, 0), info.nonce);
        }
        included.push(recovered);
    }

    // A validator checks the exact union, including declarations by later calls.
    let supplemental = Preload::supplemental(extra, included.iter());
    if !limits.fits(included_raws.iter(), &supplemental) {
        return Err(ExecutionError::Invalid(
            "block body exceeds byte budget".into(),
        ));
    }

    // Run the staking hook before crediting the block tip.
    if let Some(sys_tx) = staking.on_block_end_system_tx(ext.epoch, height) {
        let _ = evm
            .system_call(sys_tx)
            .map_err(|e| ExecutionError::Invalid(format!("on_block_end_system_tx failed: {e}")))?
            .commit_to(&mut accumulator);
    }

    if !total_priority_fee.is_zero()
        && let Some(recipient) = fee_policy.tip_recipient(beneficiary)
    {
        let original = evm
            .read_account_info(&recipient)
            .map_err(|e| ExecutionError::Invalid(format!("coinbase read failed: {e}")))?;
        let mut current = original.clone().unwrap_or_default();
        current.balance = current.balance.saturating_add(total_priority_fee);
        let change = AccountChangeRef {
            address: recipient,
            original: original.as_ref(),
            current: Some(&current),
            created: original.is_none(),
            selfdestructed: false,
        };
        let _ = accumulator.account(change);
    }

    if !preloaded.take_misses().is_empty() {
        return Err(ExecutionError::Invalid(
            "execution read unstaged state".into(),
        ));
    }

    let extra_vec: Vec<(B256, Bytes)> = extra_key_blobs.into_iter().collect();
    let diff = state_diff_from_accumulator(&accumulator, &extra_vec);

    Ok(BlockExecution {
        supplemental,
        included_raws,
        included_senders,
        receipts,
        diff,
        gas_used: cumulative_gas,
        rejected_hashes,
        committed_nonces: committed_nonces.into_iter().collect(),
    })
}

// A storage counter advances once even on a paid failure. Validator
// submissions use the epoch as a synthetic nonce. For an ordinary call
// read the actual account nonce, which can also change during execution.
fn explicit_nonce(tx: &CwTxEnvelope) -> Option<(u16, u64)> {
    let key = tx.nonce_key();
    (key != 0
        || tx
            .as_aa_native()
            .is_some_and(|aa| aa.auth_mode == commonware_evm_rules::AaAuthMode::VoteKeys as u8))
    .then(|| (key, tx.nonce().saturating_add(1)))
}

struct ParallelTxOutcome {
    extra: AccessList,
    tx_type: u8,
    tx_gas_limit: u64,
    tx_gas: u64,
    status: bool,
    logs: Vec<alloy_primitives::Log>,
    priority_fee: U256,
    new_key_blobs: Vec<(B256, Bytes)>,
    sender: Address,
    nonce_key: u16,
    sender_nonce: Option<u64>,
}

fn outcome(
    input: &InputTx,
    detached: TxResultWithState<CwEvmTypes>,
) -> (ParallelTxOutcome, PendingState) {
    let recovered = &input.tx;
    let sender = recovered.signer();
    let tx_type = alloy_eips::eip2718::Typed2718::ty(recovered.inner());
    let tx_gas_limit = recovered.inner().gas_limit();

    let (nonce_key, sender_nonce) = match explicit_nonce(recovered.inner()) {
        Some((key, nonce)) => (key, Some(nonce)),
        None => (
            0,
            detached
                .pending_state
                .account_changes_for(&sender)
                .and_then(|a| a.current.map(|info| info.nonce)),
        ),
    };

    (
        ParallelTxOutcome {
            extra: Preload::unlisted(
                recovered,
                detached.pending_state.changes(),
                detached.result.ext.authorization_slots,
            ),
            tx_type,
            tx_gas_limit,
            tx_gas: detached.result.tx_gas_used(),
            status: detached.result.is_success(),
            logs: detached.result.logs,
            priority_fee: detached.result.ext.priority_fee,
            new_key_blobs: detached.result.ext.new_key_blobs,
            sender,
            nonce_key,
            sender_nonce,
        },
        detached.pending_state,
    )
}

/// Replay against the parent with the supplied epoch and state price.
/// Replay in block order if speculation encounters a conflict.
#[allow(clippy::too_many_arguments)]
pub fn execute_parallel<P, Staking, S, F>(
    chain_id: u64,
    staking: &Staking,
    fee_policy: FeePolicy,
    strategy: &S,
    preloaded: Arc<PreloadedDb>,
    height: u64,
    parent_eth_hash: B256,
    timestamp: u64,
    gas_limit: u64,
    base_fee: u64,
    beneficiary: Address,
    ext: CwBlockEnv,
    txs: &[(Bytes, Address)],
    decode_tx: F,
) -> Result<BlockExecution, ExecutionError>
where
    P: commonware_utils::Array,
    Staking: StakingPolicy<P>,
    S: Strategy,
    F: Fn(&Bytes, Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError> + Sync,
{
    let transactions = strategy.try_map_collect_vec(txs, |(raw, sender)| {
        decode_tx(raw, *sender).map(|tx| InputTx {
            raw: raw.clone(),
            tx: Arc::new(tx),
            hint: None,
            verified: None,
        })
    })?;
    match execute_groups(
        chain_id,
        staking,
        fee_policy,
        strategy,
        Arc::clone(&preloaded),
        height,
        parent_eth_hash,
        timestamp,
        gas_limit,
        base_fee,
        beneficiary,
        ext,
        transactions,
    ) {
        Err(ExecutionError::Invalid(_)) => execute_sequential(
            chain_id,
            staking,
            fee_policy,
            &preloaded,
            height,
            parent_eth_hash,
            timestamp,
            gas_limit,
            base_fee,
            beneficiary,
            ext,
            txs,
            false,
            decode_tx,
        ),
        result => result,
    }
}

/// A conflict or missed read requires ordered execution on the same parent.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_groups<P, Staking, S>(
    chain_id: u64,
    staking: &Staking,
    fee_policy: FeePolicy,
    strategy: &S,
    preloaded: Arc<PreloadedDb>,
    height: u64,
    parent_eth_hash: B256,
    timestamp: u64,
    gas_limit: u64,
    base_fee: u64,
    beneficiary: Address,
    ext: CwBlockEnv,
    mut txs: Vec<InputTx>,
) -> Result<BlockExecution, ExecutionError>
where
    P: commonware_utils::Array,
    Staking: StakingPolicy<P>,
    S: Strategy,
{
    let _ = preloaded.take_misses();
    let block_env = BlockEnv::<CwEvmTypes> {
        number: U256::from(height),
        beneficiary,
        timestamp: U256::from(timestamp),
        gas_limit: U256::from(gas_limit),
        basefee: U256::from(base_fee),
        ext,
        ..BlockEnv::<CwEvmTypes>::default()
    };

    let execution = independent::Execution::new(txs.len())
        .run(
            chain_id,
            block_env,
            strategy,
            strategy,
            &preloaded,
            &staking.precompiles(),
            &txs,
            0..txs.len(),
        )
        .ok_or_else(|| ExecutionError::Invalid("conflicting or invalid candidate".into()))?;
    let settled = settle(execution, &txs, gas_limit, strategy)?;
    let mut result = finish_groups(
        chain_id,
        staking,
        fee_policy,
        strategy,
        preloaded,
        block_env,
        parent_eth_hash,
        &mut txs,
        settled,
    )?;
    result.diff.sort_keys(strategy);
    Ok(result)
}

// Gas, logs and nonces are final for this transaction order. They can
// guide the next selection while the parent header is still being built.
struct Settled {
    supplemental: AccessList,
    checks: verification::Verification,
    changes: independent::Changes,
    receipts: Vec<CanonicalReceipt>,
    committed_nonces: Vec<((Address, u16), u64)>,
    cumulative_gas: u64,
    total_priority_fee: U256,
    extra_key_blobs: Vec<(B256, Bytes)>,
}

fn settle(
    execution: independent::Execution,
    txs: &[InputTx],
    gas_limit: u64,
    strategy: &impl Strategy,
) -> Result<Settled, ExecutionError> {
    // Assign cumulative gas before distributing the log bloom work.
    if execution.pending() {
        return Err(ExecutionError::Invalid("incomplete parent reads".into()));
    }
    let (mut per_tx_results, changes, checks) = execution.finish();
    let mut extra_key_blobs = BTreeMap::new();
    let mut committed_nonces = Vec::with_capacity(per_tx_results.len());
    let mut extra = AccessList::default();
    let mut cumulative_gas = 0u64;
    let mut total_priority_fee = U256::ZERO;
    for out in &mut per_tx_results {
        if out.tx_gas_limit > gas_limit - cumulative_gas {
            return Err(ExecutionError::Invalid("block gas limit exceeded".into()));
        }
        extra.0.append(&mut out.extra.0);
        cumulative_gas += out.tx_gas;
        out.tx_gas = cumulative_gas;
        total_priority_fee = total_priority_fee.saturating_add(out.priority_fee);
        for (h, blob) in out.new_key_blobs.drain(..) {
            extra_key_blobs.entry(h).or_insert(blob);
        }
        if let Some(nonce) = out.sender_nonce {
            committed_nonces.push(((out.sender, out.nonce_key), nonce));
        }
    }

    // The final order fixes the supplemental list and each lane's last
    // nonce. Both can be computed alongside the receipt blooms.
    //
    //   in order     A1  B2  A3
    //   reversed     A3  B2  A1
    //   stable sort  A3  A1  B2
    //   distinct     A3      B2
    let (receipts, (committed_nonces, supplemental)) = strategy.join(
        || {
            strategy.map_collect_vec(per_tx_results, |out| {
                CanonicalReceipt::new(out.tx_type, out.status, out.tx_gas, out.logs)
            })
        },
        || {
            committed_nonces.reverse();
            strategy.sort_by(&mut committed_nonces, |a, b| a.0.cmp(&b.0));
            committed_nonces.dedup_by_key(|entry| entry.0);
            let supplemental =
                Preload::supplemental(extra, txs.iter().map(|input| input.tx.as_ref()));
            (committed_nonces, supplemental)
        },
    );

    Ok(Settled {
        supplemental,
        checks,
        changes,
        receipts,
        committed_nonces,
        cumulative_gas,
        total_priority_fee,
        extra_key_blobs: extra_key_blobs.into_iter().collect(),
    })
}

#[allow(clippy::too_many_arguments)]
fn finish_groups<P, Staking>(
    chain_id: u64,
    staking: &Staking,
    fee_policy: FeePolicy,
    strategy: &impl Strategy,
    preloaded: Arc<PreloadedDb>,
    block_env: BlockEnv<CwEvmTypes>,
    parent_eth_hash: B256,
    txs: &mut Vec<InputTx>,
    settled: Settled,
) -> Result<BlockExecution, ExecutionError>
where
    P: commonware_utils::Array,
    Staking: StakingPolicy<P>,
{
    let height = block_env.number.to::<u64>();
    let beneficiary = block_env.beneficiary;
    let ext = block_env.ext;
    let Settled {
        supplemental,
        checks,
        receipts,
        changes,
        total_priority_fee,
        committed_nonces,
        cumulative_gas,
        extra_key_blobs,
    } = settled;

    // An oversized proposal must be packed again in order. The transaction
    // bytes alone cannot predict how many extra keys execution will touch.
    let limits = BlockLimits::new(block_env.gas_limit.to())
        .map_err(|e| ExecutionError::Invalid(e.to_string()))?;
    if !limits.fits(txs.iter().map(|input| &input.raw), &supplemental) {
        return Err(ExecutionError::Invalid(
            "block body exceeds byte budget".into(),
        ));
    }

    // A proposer must be able to drop a bad candidate. A follower with
    // a complete view can pass its checks on to the seal instead.
    strategy
        .block_on(checks.finish())
        .map_err(|_| ExecutionError::Invalid("invalid account signature".into()))?;
    let mut accumulator = BlockStateAccumulator::new();

    // Apply history first. Any call that observed the ring or BLOCKHASH
    // already forced ordered replay, so its effects are disjoint here.
    if height > 0 {
        let mut sys_evm = build_evm(
            chain_id,
            block_env,
            DbRef::new(Arc::clone(&preloaded)),
            staking.precompiles(),
        );
        let sys_tx = SystemTx::new(
            EIP2935_HISTORY_ADDRESS,
            Bytes::copy_from_slice(parent_eth_hash.as_slice()),
        );
        let detached = sys_evm
            .system_call(sys_tx)
            .map_err(|e| ExecutionError::Invalid(format!("eip2935 failed: {e}")))?
            .detach();
        let _ = detached.pending_state.visit(&mut accumulator);
    }

    // Only the optional system call needs a full post-transaction snapshot.
    // Newly registered key blobs remain unavailable to later calls in this block.
    let indexed = if let Some(sys_tx) = staking.on_block_end_system_tx(ext.epoch, height) {
        changes.apply(&preloaded, &mut accumulator);
        let mut snapshot = preloaded.clone_isolated();
        snapshot.apply_diff(&state_diff_from_accumulator(&accumulator, &[]));
        let mut post_evm = build_evm(
            chain_id,
            block_env,
            DbRef::new(&snapshot),
            staking.precompiles(),
        );
        let detached = post_evm
            .system_call(sys_tx)
            .map_err(|e| ExecutionError::Invalid(format!("on_block_end_system_tx failed: {e}")))?
            .detach();
        if !snapshot.take_misses().is_empty() {
            return Err(ExecutionError::Invalid(
                "end-of-block call read unstaged state".into(),
            ));
        }
        let _ = detached.pending_state.visit(&mut accumulator);
        None
    } else {
        Some(changes)
    };

    // Credit the recipient after any system call. A deletion in the accumulator
    // overrides the parent just as a balance update does.
    if !total_priority_fee.is_zero()
        && let Some(recipient) = fee_policy.tip_recipient(beneficiary)
    {
        let original = indexed
            .as_ref()
            .and_then(|changes| changes.account(recipient))
            .or_else(|| {
                accumulator
                    .accounts()
                    .find(|(address, _)| *address == recipient)
                    .map_or_else(
                        || {
                            preloaded
                                .get_account(&recipient)
                                .expect("infallible snapshot")
                        },
                        |(_, delta)| delta.current.clone().filter(|info| !info.is_empty()),
                    )
            });
        let mut current = original.clone().unwrap_or_default();
        current.balance = current.balance.saturating_add(total_priority_fee);
        let change = AccountChangeRef {
            address: recipient,
            original: original.as_ref(),
            current: Some(&current),
            created: original.is_none(),
            selfdestructed: false,
        };
        let _ = accumulator.account(change);
    }

    // Leave misses for the caller to expand before replay.
    if !preloaded.misses.lock().is_empty() {
        return Err(ExecutionError::Invalid(
            "execution read unstaged state".into(),
        ));
    }

    // Take the inputs only after the last fallible check. Ordered replay
    // needs every envelope if a system call or state read fails.
    let inputs = std::mem::take(txs);
    let included_senders = inputs.iter().map(|tx| tx.tx.signer()).collect();
    let (included_raws, diff) = strategy.join(
        || strategy.map_collect_vec(inputs, |tx| tx.raw),
        || {
            let system = state_diff_from_accumulator(&accumulator, &extra_key_blobs);
            match indexed {
                Some(changes) => changes.finish(&preloaded, system, strategy),
                None => system,
            }
        },
    );
    Ok(BlockExecution {
        supplemental,
        included_raws,
        included_senders,
        receipts,
        diff,
        gas_used: cumulative_gas,
        rejected_hashes: Vec::new(),
        committed_nonces,
    })
}
