//! EIP-7928 proposer-built Block Access Lists (BAL) and parallel follower execution + strict BAL
//! verification via `evm2::evm::bal`.
//!
//! # Protocol
//! - **Proposer**: Executes the block once with `evm2`'s native `BalContext` builder enabled
//!   (index `0` = EIP-2935 system call, indices `1..=N` = transactions `0..N`, index `N + 1` =
//!   optional end-of-block staking `SystemTx` + single priority tip credit), RLP-encodes the
//!   canonical EIP-7928 [`BlockAccessList`], embeds it in `block.bal_bytes`, and commits
//!   `keccak256(&bal_bytes)` in `header.block_access_list_hash`.
//! - **Follower**: Verifies `keccak256(&bal_bytes) == header.block_access_list_hash`, decodes the
//!   BAL, preloads 100% of referenced accounts, storage slots, and `0x201` key blobs in a single
//!   QMDB round, executes all `N` transactions **in parallel across `Strategy`**, rejects any
//!   unloaded read outside the BAL, folds each detached [`PendingState`] in order into both
//!   [`BlockStateAccumulator`] and a fresh [`BalContext`] builder, and **strictly checks
//!   `rebuilt_bal == block_bal`**. Any discrepancy rejects the block with
//!   [`ExecutionError::Invalid`].

use crate::{
    state::{PreloadedDb, state_diff_from_accumulator},
    types::StateDiff,
};
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_eip7928::BlockAccessList;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_rlp::{Decodable as _, Encodable as _};
use commonware_evm_rules::{
    AaError, CanonicalReceipt, CwEvmTypes, CwTxEnvelope, EIP2935_HISTORY_ADDRESS, FeePolicy,
    StakingPolicy, build_evm,
};
use commonware_glue::stateful::ExecutionError;
use commonware_parallel::Strategy;
use evm2::{
    BlockStateAccumulator,
    env::BlockEnv,
    evm::{
        AccountChangeRef, Bal, BalContext, BlockAccessIndex, DbRef, PendingState,
        StateChangeSink as _, StateChangeSource as _, SystemTx,
    },
    registry::HandlerError,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Result of executing a block (proposer BAL build or follower parallel BAL verification).
#[derive(Clone, Debug)]
pub struct BalBlockExecution {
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
    /// Canonical EIP-7928 RLP-encoded Block Access List bytes.
    pub bal_bytes: Bytes,
    /// `keccak256(&bal_bytes)` committed in `header.block_access_list_hash`.
    pub bal_hash: B256,
    /// Permanently invalid transaction hashes to evict from the mempool (always empty on follower).
    pub rejected_hashes: Vec<B256>,
    /// Highest committed nonce per `(sender, nonce_key)` for mempool pruning.
    pub committed_nonces: Vec<((Address, u16), u64)>,
}

/// RLP-encodes an EIP-7928 [`BlockAccessList`] and returns `(bal_bytes, keccak256(&bal_bytes))`.
pub fn encode_bal(bal: &BlockAccessList) -> (Bytes, B256) {
    let mut out = Vec::new();
    bal.encode(&mut out);
    let bytes = Bytes::from(out);
    let hash = keccak256(&bytes);
    (bytes, hash)
}

/// Decodes a canonical EIP-7928 [`BlockAccessList`] from `raw`, rejecting trailing bytes.
pub fn decode_bal(raw: &Bytes) -> Result<BlockAccessList, ExecutionError> {
    let mut slice = raw.as_ref();
    let bal = BlockAccessList::decode(&mut slice)
        .map_err(|e| ExecutionError::Invalid(format!("invalid EIP-7928 BAL RLP: {e}")))?;
    if !slice.is_empty() {
        return Err(ExecutionError::Invalid(
            "trailing bytes in EIP-7928 BAL RLP".into(),
        ));
    }
    Ok(bal)
}

/// Extracts every account address and `(address, slot)` referenced by `bal` so followers can
/// batch-preload 100% of block state from QMDB in a single `get_many()` round.
pub fn extract_bal_preload_keys(bal: &BlockAccessList) -> (Vec<Address>, Vec<(Address, U256)>) {
    let mut addrs = BTreeSet::new();
    let mut slots = BTreeSet::new();
    for acc in bal {
        addrs.insert(acc.address);
        for &slot in &acc.storage_reads {
            slots.insert((acc.address, slot));
        }
        for sc in &acc.storage_changes {
            slots.insert((acc.address, sc.slot));
        }
    }
    (addrs.into_iter().collect(), slots.into_iter().collect())
}

/// Returns `true` iff a transaction execution error is permanent (the tx can never succeed in a
/// future block and should be evicted from the mempool) rather than transient (future nonce gap,
/// temporary insufficient balance, or base fee spike).
fn is_permanent_tx_error(err: &HandlerError) -> bool {
    match err {
        HandlerError::InvalidNonce { expected, got } => *got < *expected,
        HandlerError::External(ext) => ext.downcast_ref::<AaError>().is_none_or(|aa| match aa {
            AaError::ClassicalFrozen => true,
            // Missing key blob may exist once a preceding registration block finalizes.
            AaError::KeyBlobNotFound(_) => false,
            AaError::Invalid(msg) => !msg.contains("insufficient balance"),
        }),
        HandlerError::InsufficientFunds { .. } | HandlerError::GasLimitMoreThanBlock { .. } => {
            false
        }
        other => !other.to_string().contains("basefee"),
    }
}

/// Executes a single transaction against `working_db` strictly to discover any unloaded QMDB
/// state misses and (once zero misses remain) return its `StateDiff` to advance `working_db`.
///
/// Used by the proposer's per-transaction preload loop so a deep dependent `SLOAD` chain only
/// re-runs that single transaction rather than the entire block, and can never halt block
/// production.
#[allow(clippy::too_many_arguments)]
pub fn probe_single_tx_for_preload<P, Staking, F>(
    chain_id: u64,
    staking: &Staking,
    working_db: &PreloadedDb,
    height: u64,
    timestamp: u64,
    gas_limit: u64,
    base_fee: u64,
    beneficiary: Address,
    epoch: u64,
    raw: &Bytes,
    sender: Address,
    decode_tx: &F,
) -> Result<Option<StateDiff>, ExecutionError>
where
    P: commonware_cryptography::PublicKey,
    Staking: StakingPolicy<P>,
    F: Fn(&Bytes, Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError>,
{
    let recovered = decode_tx(raw, sender)?;
    let block_env = BlockEnv::<CwEvmTypes> {
        number: U256::from(height),
        beneficiary,
        timestamp: U256::from(timestamp),
        gas_limit: U256::from(gas_limit),
        basefee: U256::from(base_fee),
        ext: epoch,
        ..BlockEnv::<CwEvmTypes>::default()
    };
    let mut evm = build_evm(
        chain_id,
        block_env,
        DbRef::new(Arc::new(working_db.clone())),
        staking.precompiles(),
    );
    let mut acc = BlockStateAccumulator::new();
    Ok(evm.transact(&recovered).ok().map(|executed| {
        let outcome = executed.commit_to(&mut acc);
        state_diff_from_accumulator(&acc, &outcome.ext.new_key_blobs)
    }))
}

/// Executes the pre-block EIP-2935 system call against `working_db` to capture its `StateDiff`
/// for the proposer's per-tx preload working copy.
#[allow(clippy::too_many_arguments)]
pub fn probe_eip2935_for_preload<P, Staking>(
    chain_id: u64,
    staking: &Staking,
    working_db: &PreloadedDb,
    height: u64,
    parent_eth_hash: B256,
    timestamp: u64,
    gas_limit: u64,
    base_fee: u64,
    beneficiary: Address,
    epoch: u64,
) -> Option<StateDiff>
where
    P: commonware_cryptography::PublicKey,
    Staking: StakingPolicy<P>,
{
    if height == 0 {
        return None;
    }
    let block_env = BlockEnv::<CwEvmTypes> {
        number: U256::from(height),
        beneficiary,
        timestamp: U256::from(timestamp),
        gas_limit: U256::from(gas_limit),
        basefee: U256::from(base_fee),
        ext: epoch,
        ..BlockEnv::<CwEvmTypes>::default()
    };
    let mut evm = build_evm(
        chain_id,
        block_env,
        DbRef::new(Arc::new(working_db.clone())),
        staking.precompiles(),
    );
    let mut acc = BlockStateAccumulator::new();
    let sys_tx = SystemTx::new(
        EIP2935_HISTORY_ADDRESS,
        Bytes::copy_from_slice(parent_eth_hash.as_slice()),
    );
    let _ = evm.system_call(sys_tx).ok()?.commit_to(&mut acc);
    Some(state_diff_from_accumulator(&acc, &[]))
}

/// Proposer-side execution with `evm2`'s native EIP-7928 BAL builder enabled.
#[allow(clippy::too_many_arguments)]
pub fn execute_proposer_with_bal<P, Staking, F>(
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
    epoch: u64,
    txs: &[(Bytes, Address)],
    drop_invalid: bool,
    decode_tx: F,
) -> Result<BalBlockExecution, ExecutionError>
where
    P: commonware_cryptography::PublicKey,
    Staking: StakingPolicy<P>,
    F: Fn(&Bytes, Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError>,
{
    let block_env = BlockEnv::<CwEvmTypes> {
        number: U256::from(height),
        beneficiary,
        timestamp: U256::from(timestamp),
        gas_limit: U256::from(gas_limit),
        basefee: U256::from(base_fee),
        ext: epoch,
        ..BlockEnv::<CwEvmTypes>::default()
    };

    let mut evm = build_evm(
        chain_id,
        block_env,
        DbRef::new(Arc::new(preloaded.clone())),
        staking.precompiles(),
    );
    evm.overlay_db_mut().bal_context.enable_bal_builder();

    let mut accumulator = BlockStateAccumulator::new();
    let mut extra_key_blobs: BTreeMap<B256, Bytes> = BTreeMap::new();

    // Index 0: pre-block EIP-2935 system call.
    evm.overlay_db_mut()
        .bal_context
        .set_bal_index(BlockAccessIndex::new(0));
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

        // Standard Ethereum block gas limit rule: `cumulative_gas + tx.gas_limit <= block.gas_limit`
        // checked BEFORE execution so proposer and standard Ethereum clients never diverge.
        if cumulative_gas.saturating_add(tx_gas_limit) > gas_limit {
            if drop_invalid {
                // Do not evict: tx may fit in the next block.
                continue;
            }
            return Err(ExecutionError::Invalid("block gas limit exceeded".into()));
        }

        // Set BAL index = included_tx_index + 1 (EIP-7928: index 0 is pre-block, 1..=N are txs).
        let tx_bal_idx = (included_raws.len() + 1) as u64;
        evm.overlay_db_mut()
            .bal_context
            .set_bal_index(BlockAccessIndex::new(tx_bal_idx));

        let outcome = match evm.transact(&recovered) {
            Ok(executed) => executed.commit_to(&mut accumulator),
            Err(err) => {
                if drop_invalid {
                    if is_permanent_tx_error(&err) {
                        rejected_hashes.push(keccak256(raw));
                    }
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

    // Index N + 1: optional post-block staking system tx + single end-of-block priority tip credit.
    let post_bal_idx = (included_raws.len() + 1) as u64;
    evm.overlay_db_mut()
        .bal_context
        .set_bal_index(BlockAccessIndex::new(post_bal_idx));

    if let Some(sys_tx) = staking.on_block_end_system_tx(epoch, height) {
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
        let _ = evm.overlay_db_mut().account(change);
        let _ = accumulator.account(change);
    }

    let alloy_bal = evm
        .overlay_db_mut()
        .bal_context
        .take_alloy_bal()
        .unwrap_or_default();
    let (bal_bytes, bal_hash) = encode_bal(&alloy_bal);
    let extra_vec: Vec<(B256, Bytes)> = extra_key_blobs.into_iter().collect();
    let diff = state_diff_from_accumulator(&accumulator, &extra_vec);

    Ok(BalBlockExecution {
        included_raws,
        included_senders,
        receipts,
        diff,
        gas_used: cumulative_gas,
        bal_bytes,
        bal_hash,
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

#[allow(clippy::too_many_arguments)]
fn run_single_bal_tx<F>(
    chain_id: u64,
    block_env: BlockEnv<CwEvmTypes>,
    preloaded: Arc<PreloadedDb>,
    precompiles: Vec<evm2::precompiles::Precompile<CwEvmTypes>>,
    parsed_bal: Arc<Bal>,
    i: usize,
    raw: &Bytes,
    sender: Address,
    decode_tx: &F,
) -> Result<ParallelTxOutcome, ExecutionError>
where
    F: Fn(&Bytes, Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError>,
{
    let recovered = decode_tx(raw, sender)?;
    let tx_type = alloy_eips::eip2718::Typed2718::ty(recovered.inner());
    let tx_gas_limit = recovered.inner().gas_limit();
    let bal_idx = (i + 1) as u64;

    let mut evm = build_evm(chain_id, block_env, DbRef::new(preloaded), precompiles);
    evm.overlay_db_mut().bal_context.set_bal(parsed_bal);
    evm.overlay_db_mut()
        .bal_context
        .set_bal_index(BlockAccessIndex::new(bal_idx));

    let executed = evm
        .transact(&recovered)
        .map_err(|e| ExecutionError::Invalid(format!("parallel tx {i} failed: {e}")))?;

    let (nonce_key, sender_nonce) = match recovered.inner() {
        CwTxEnvelope::AaNative(aa_tx) => (aa_tx.nonce_key, Some(aa_tx.nonce.saturating_add(1))),
        CwTxEnvelope::Ethereum(_) => (
            0u16,
            executed
                .account_changes()
                .find(|a| a.address == sender)
                .and_then(|a| a.current.map(|info| info.nonce)),
        ),
    };
    let detached = executed.detach();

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

/// Follower-side parallel execution using the proposer's EIP-7928 [`BlockAccessList`].
///
/// All `N` transactions execute concurrently across `strategy` reading from `Arc<Bal>` at their
/// exact `BlockAccessIndex`. Detached [`PendingState`]s are folded in transaction order into both
/// [`BlockStateAccumulator`] and a rebuilt [`BalContext`], and the block is rejected unless:
/// 1. Zero reads fell outside the preloaded BAL (`misses.is_empty()`), AND
/// 2. The rebuilt [`BlockAccessList`] matches `block_bal` **bit-for-bit**.
#[allow(clippy::too_many_arguments)]
pub fn execute_follower_parallel_bal<P, Staking, S, F>(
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
    epoch: u64,
    txs: &[(Bytes, Address)],
    block_bal: &BlockAccessList,
    bal_bytes: Bytes,
    bal_hash: B256,
    decode_tx: F,
) -> Result<BalBlockExecution, ExecutionError>
where
    P: commonware_cryptography::PublicKey,
    Staking: StakingPolicy<P>,
    S: Strategy,
    F: Fn(&Bytes, Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError> + Sync,
{
    let _ = preloaded.take_misses();
    let parsed_bal = Arc::new(
        Bal::try_from(block_bal.as_slice())
            .map_err(|e| ExecutionError::Invalid(format!("invalid EIP-7928 BAL content: {e}")))?,
    );

    let block_env = BlockEnv::<CwEvmTypes> {
        number: U256::from(height),
        beneficiary,
        timestamp: U256::from(timestamp),
        gas_limit: U256::from(gas_limit),
        basefee: U256::from(base_fee),
        ext: epoch,
        ..BlockEnv::<CwEvmTypes>::default()
    };

    let mut accumulator = BlockStateAccumulator::new();
    let mut rebuilt_ctx = BalContext::new().with_bal_builder();

    // 1. Index 0: pre-block EIP-2935 system call (reads against base preloaded DB).
    rebuilt_ctx.set_bal_index(BlockAccessIndex::new(0));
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
        rebuilt_ctx.commit_pending(&detached.pending_state);
    }

    // 2. Indices 1..=N: execute EVERY transaction in parallel via `strategy` using the attached BAL!
    let indexed_txs: Vec<(usize, &Bytes, Address)> = txs
        .iter()
        .enumerate()
        .map(|(i, (raw, sender))| (i, raw, *sender))
        .collect();

    let precompiles = staking.precompiles();
    let per_tx_results: Vec<Result<ParallelTxOutcome, ExecutionError>> =
        strategy.map_collect_vec(&indexed_txs, |&(i, raw, sender)| {
            run_single_bal_tx(
                chain_id,
                block_env,
                Arc::clone(&preloaded),
                precompiles.clone(),
                Arc::clone(&parsed_bal),
                i,
                raw,
                sender,
                &decode_tx,
            )
        });

    // 3. Deterministic ordered fold of all parallel outcomes into `accumulator` + `rebuilt_ctx`.
    let mut receipts = Vec::with_capacity(txs.len());
    let mut extra_key_blobs: BTreeMap<B256, Bytes> = BTreeMap::new();
    let mut committed_nonces: BTreeMap<(Address, u16), u64> = BTreeMap::new();
    let mut cumulative_gas = 0u64;
    let mut total_priority_fee = U256::ZERO;

    for (i, res) in per_tx_results.into_iter().enumerate() {
        let out = res?;
        // Standard pre-execution block gas limit rule (matches proposer & Ethereum).
        if cumulative_gas.saturating_add(out.tx_gas_limit) > gas_limit {
            return Err(ExecutionError::Invalid("block gas limit exceeded".into()));
        }
        cumulative_gas = cumulative_gas.saturating_add(out.tx_gas);
        total_priority_fee = total_priority_fee.saturating_add(out.priority_fee);
        for (h, blob) in out.new_key_blobs {
            extra_key_blobs.entry(h).or_insert(blob);
        }
        receipts.push(CanonicalReceipt::new(
            out.tx_type,
            out.status,
            cumulative_gas,
            out.logs,
        ));
        if let Some(nonce) = out.sender_nonce {
            committed_nonces.insert((out.sender, out.nonce_key), nonce);
        }

        let bal_idx = (i + 1) as u64;
        let _ = out.pending_state.visit(&mut accumulator);
        rebuilt_ctx.set_bal_index(BlockAccessIndex::new(bal_idx));
        rebuilt_ctx.commit_pending(&out.pending_state);
    }

    // 4. Index N + 1: optional post-block staking system tx + single end-of-block priority tip credit.
    //    Build a post-tx database snapshot reflecting all transactions `1..=N` so post-block
    //    hooks and coinbase tip credits observe the EXACT same post-tx state as the proposer
    //    (e.g., when a transaction in the block transferred ETH to `beneficiary` or modified
    //    staking state).
    let extra_vec: Vec<(B256, Bytes)> = extra_key_blobs.into_iter().collect();
    let post_tx_diff = state_diff_from_accumulator(&accumulator, &extra_vec);
    let mut post_tx_db = (*preloaded).clone();
    post_tx_db.apply_diff(&post_tx_diff);
    let _ = post_tx_db.take_misses();
    let post_tx_db = Arc::new(post_tx_db);

    let post_bal_idx = (txs.len() + 1) as u64;
    let mut post_evm = build_evm(
        chain_id,
        block_env,
        DbRef::new(Arc::clone(&post_tx_db)),
        staking.precompiles(),
    );

    rebuilt_ctx.set_bal_index(BlockAccessIndex::new(post_bal_idx));
    if let Some(sys_tx) = staking.on_block_end_system_tx(epoch, height) {
        let detached = post_evm
            .system_call(sys_tx)
            .map_err(|e| ExecutionError::Invalid(format!("on_block_end_system_tx failed: {e}")))?
            .detach();
        let _ = detached.pending_state.visit(&mut accumulator);
        rebuilt_ctx.commit_pending(&detached.pending_state);
    }

    if !total_priority_fee.is_zero()
        && let Some(recipient) = fee_policy.tip_recipient(beneficiary)
    {
        let original = post_evm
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
        let _ = rebuilt_ctx.account(change);
        let _ = accumulator.account(change);
    }

    // Defense-in-depth: reject any block that read accounts or storage slots absent from the BAL.
    let misses = preloaded.take_misses();
    let post_misses = post_tx_db.take_misses();
    if !misses.accounts.is_empty()
        || !misses.storage.is_empty()
        || !post_misses.accounts.is_empty()
        || !post_misses.storage.is_empty()
    {
        return Err(ExecutionError::Invalid(
            "EIP-7928 BAL incomplete: follower missed state outside BAL".into(),
        ));
    }

    // 5. CRITICAL SECURITY GATE: verify rebuilt BAL matches proposer's BAL bit-for-bit!
    let rebuilt_alloy_bal = rebuilt_ctx.take_alloy_bal().unwrap_or_default();
    if rebuilt_alloy_bal != *block_bal {
        return Err(ExecutionError::Invalid(
            "EIP-7928 BAL verification mismatch: proposer BAL does not match execution".into(),
        ));
    }

    let diff = state_diff_from_accumulator(&accumulator, &extra_vec);
    Ok(BalBlockExecution {
        included_raws: txs.iter().map(|(r, _)| r.clone()).collect(),
        included_senders: txs.iter().map(|(_, s)| *s).collect(),
        receipts,
        diff,
        gas_used: cumulative_gas,
        bal_bytes,
        bal_hash,
        rejected_hashes: Vec::new(),
        committed_nonces: committed_nonces.into_iter().collect(),
    })
}
