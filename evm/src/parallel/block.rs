//! Execute independent groups over one parent and merge disjoint changes.

mod independent;
mod ordered;

use crate::{
    state::{PreloadedDb, state_diff_from_accumulator},
    types::StateDiff,
};
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use commonware_evm_rules::{
    CanonicalReceipt, CwBlockEnv, CwEvmTypes, CwTxEnvelope, EIP2935_HISTORY_ADDRESS, FeePolicy,
    StakingPolicy, aa::wots, build_evm,
};
use commonware_glue::stateful::ExecutionError;
use commonware_parallel::Strategy;
use evm2::{
    BlockStateAccumulator,
    env::BlockEnv,
    evm::{
        AccountChangeRef, DatabaseRef as _, DbRef, PendingState, StateChangeSink as _,
        StateChangeSource as _, SystemTx,
    },
};
pub(crate) use ordered::execute_ordered;
use std::{collections::BTreeMap, sync::Arc};

pub(crate) struct InputTx {
    pub(crate) raw: Bytes,
    pub(crate) tx: Recovered<CwTxEnvelope>,
    pub(crate) hint: Option<B256>,
}

/// Transactions, receipts and state changes in execution order.
#[derive(Clone, Debug)]
pub struct BlockExecution {
    /// Included raw EIP-2718 transaction bytes.
    pub included_raws: Vec<Bytes>,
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

    let mut included_raws = Vec::with_capacity(txs.len());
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
            Ok(executed) => executed.commit_to(&mut accumulator),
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

        match recovered.inner() {
            CwTxEnvelope::AaNative(aa_tx) => {
                committed_nonces.insert((*sender, aa_tx.nonce_key), aa_tx.nonce.saturating_add(1));
            }
            CwTxEnvelope::Ethereum(_) => {
                if let Ok(Some(info)) = evm.read_account_info(sender) {
                    committed_nonces.insert((*sender, 0), info.nonce);
                }
            }
        }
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
        included_raws,
        included_senders,
        receipts,
        diff,
        gas_used: cumulative_gas,
        rejected_hashes,
        committed_nonces: committed_nonces.into_iter().collect(),
    })
}

struct ParallelTxOutcome {
    tx_type: u8,
    tx_gas_limit: u64,
    tx_gas: u64,
    status: bool,
    logs: Vec<alloy_primitives::Log>,
    priority_fee: U256,
    new_key_blobs: Vec<(B256, Bytes)>,
    pending_state: PendingState,
    sender: Address,
    nonce_key: u16,
    sender_nonce: Option<u64>,
}

fn execute_detached(
    batch: &wots::Batch<'_>,
    evm: &mut evm2::Evm<'_, CwEvmTypes>,
    i: usize,
    recovered: &Recovered<CwTxEnvelope>,
) -> Result<ParallelTxOutcome, ExecutionError> {
    let sender = recovered.signer();
    let tx_type = alloy_eips::eip2718::Typed2718::ty(recovered.inner());
    let tx_gas_limit = recovered.inner().gas_limit();

    let detached = batch
        .transact(evm, recovered)
        .map_err(|e| ExecutionError::Invalid(format!("parallel tx {i} failed: {e}")))?;

    let (nonce_key, sender_nonce) = match recovered.inner() {
        CwTxEnvelope::AaNative(aa_tx) => (aa_tx.nonce_key, Some(aa_tx.nonce.saturating_add(1))),
        CwTxEnvelope::Ethereum(_) => (
            0u16,
            detached
                .pending_state
                .account_changes_for(&sender)
                .and_then(|a| a.current.map(|info| info.nonce)),
        ),
    };

    Ok(ParallelTxOutcome {
        tx_type,
        tx_gas_limit,
        tx_gas: detached.result.tx_gas_used(),
        status: detached.result.is_success(),
        logs: detached.result.logs,
        priority_fee: detached.result.ext.priority_fee,
        new_key_blobs: detached.result.ext.new_key_blobs,
        pending_state: detached.pending_state,
        sender,
        nonce_key,
        sender_nonce,
    })
}

/// Replay against the parent with the supplied epoch and state price.
/// Fall back to block order when groups cannot execute independently.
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
            tx,
            hint: None,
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
        &transactions,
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

/// Use isolated overlays for disjoint groups. A conflict or missed read
/// requires ordered execution against the same parent.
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
    txs: &[InputTx],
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

    let mut accumulator = BlockStateAccumulator::new();

    // The history update precedes all user transactions.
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

    // Only publish a group after every deferred signature verifies.
    let precompiles = staking.precompiles();
    let (mut per_tx_results, changes) = wots::verify_while(strategy, |batch| {
        independent::execute(
            batch,
            chain_id,
            block_env,
            strategy,
            &preloaded,
            &precompiles,
            txs,
        )
    })
    .map_err(|_| ExecutionError::Invalid("invalid WOTS+C payment signature".into()))?
    .ok_or_else(|| ExecutionError::Invalid("dependent or invalid candidate group".into()))?;

    // Assign cumulative gas before distributing the log bloom work.
    let mut extra_key_blobs = BTreeMap::new();
    let mut committed_nonces = BTreeMap::new();
    let mut cumulative_gas = 0u64;
    let mut total_priority_fee = U256::ZERO;
    for out in &mut per_tx_results {
        if out.tx_gas_limit > gas_limit - cumulative_gas {
            return Err(ExecutionError::Invalid("block gas limit exceeded".into()));
        }
        cumulative_gas += out.tx_gas;
        out.tx_gas = cumulative_gas;
        total_priority_fee = total_priority_fee.saturating_add(out.priority_fee);
        for (h, blob) in out.new_key_blobs.drain(..) {
            extra_key_blobs.entry(h).or_insert(blob);
        }
        if let Some(nonce) = out.sender_nonce {
            committed_nonces.insert((out.sender, out.nonce_key), nonce);
        }
    }

    // Only the optional system call needs a full post-transaction snapshot.
    // Newly registered key blobs remain unavailable to later calls in this block.
    let mut indexed = Some(changes);
    if let Some(sys_tx) = staking.on_block_end_system_tx(ext.epoch, height) {
        indexed = None;
        for out in &per_tx_results {
            let _ = out.pending_state.visit(&mut accumulator);
        }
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
    }

    // Credit the recipient after any system call. A deletion in the accumulator
    // overrides the parent just as a balance update does.
    if !total_priority_fee.is_zero()
        && let Some(recipient) = fee_policy.tip_recipient(beneficiary)
    {
        let original = match indexed
            .as_ref()
            .and_then(|changes| changes.account(&preloaded, recipient))
        {
            Some(account) => Some(account),
            None => match accumulator
                .accounts()
                .find(|(address, _)| *address == recipient)
            {
                Some((_, delta)) => delta.current.clone().filter(|info| !info.is_empty()),
                None => preloaded
                    .get_account(&recipient)
                    .expect("infallible snapshot"),
            },
        };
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

    // Bloom filters and the state diff depend on separate execution outputs.
    let (receipts, diff) = strategy.join(
        || {
            strategy.map_collect_vec(per_tx_results, |out| {
                CanonicalReceipt::new(out.tx_type, out.status, out.tx_gas, out.logs)
            })
        },
        || {
            let extra_vec: Vec<_> = extra_key_blobs.into_iter().collect();
            let system = state_diff_from_accumulator(&accumulator, &extra_vec);
            match indexed {
                Some(changes) => changes.finish(&preloaded, system, strategy),
                None => system,
            }
        },
    );
    Ok(BlockExecution {
        included_raws: txs.iter().map(|input| input.raw.clone()).collect(),
        included_senders: txs.iter().map(|input| input.tx.signer()).collect(),
        receipts,
        diff,
        gas_used: cumulative_gas,
        rejected_hashes: Vec::new(),
        committed_nonces: committed_nonces.into_iter().collect(),
    })
}
