//! Lane 2: EIP-7928 proposer-built Block Access Lists (BAL) and parallel follower execution +
//! strict BAL verification via `evm2::evm::bal`.
//!
//! # Protocol
//! - **Proposer**: Executes the block once with `evm2`'s native `BalContext` builder enabled
//!   (index `0` = EIP-2935 system call, indices `1..=N` = transactions `0..N`, index `N + 1` =
//!   end-of-block staking hook + single priority tip credit), RLP-encodes the canonical EIP-7928
//!   [`BlockAccessList`], embeds it in `block.bal_bytes`, and commits `keccak256(&bal_bytes)` in
//!   `header.block_access_list_hash`.
//! - **Follower**: Verifies `keccak256(&bal_bytes) == header.block_access_list_hash`, decodes the
//!   BAL, preloads 100% of referenced accounts & slots in a single QMDB `get_many()` round,
//!   executes all `N` transactions **in parallel across `Strategy`**, folds each detached
//!   [`PendingState`] in order into both [`BlockStateAccumulator`] and a
//!   fresh [`BalContext`] builder, and **strictly checks `rebuilt_bal == block_bal`**. Any
//!   discrepancy rejects the block with [`ExecutionError::Invalid`].

use crate::{
    state::{PreloadedDb, state_diff_from_accumulator},
    types::StateDiff,
};
use alloy_consensus::transaction::Recovered;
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
    /// Transaction hashes dropped during block building (always empty on follower).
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
    let mut extra_key_blobs: Vec<(B256, Bytes)> = Vec::new();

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

        // Set BAL index = included_tx_index + 1 (EIP-7928: index 0 is pre-block, 1..=N are txs).
        let tx_bal_idx = (included_raws.len() + 1) as u64;
        evm.overlay_db_mut()
            .bal_context
            .set_bal_index(BlockAccessIndex::new(tx_bal_idx));

        let outcome = match evm.transact(&recovered) {
            Ok(executed) => {
                let tx_gas = executed.result().tx_gas_used();
                if cumulative_gas.saturating_add(tx_gas) > gas_limit {
                    let _ = executed.discard();
                    if drop_invalid {
                        break;
                    }
                    return Err(ExecutionError::Invalid("block gas limit exceeded".into()));
                }
                executed.commit_to(&mut accumulator)
            }
            Err(err) => {
                if drop_invalid {
                    rejected_hashes.push(keccak256(raw));
                    continue;
                }
                return Err(ExecutionError::Invalid(format!(
                    "tx execution failed: {err}"
                )));
            }
        };

        let tx_gas = outcome.tx_gas_used();
        extra_key_blobs.extend(outcome.ext.new_key_blobs.iter().cloned());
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

    // Index N + 1: post-block staking hook + single end-of-block priority tip credit.
    let post_bal_idx = (included_raws.len() + 1) as u64;
    evm.overlay_db_mut()
        .bal_context
        .set_bal_index(BlockAccessIndex::new(post_bal_idx));

    staking
        .on_block_end(epoch, height, &mut evm)
        .map_err(|e| ExecutionError::Invalid(format!("on_block_end failed: {e}")))?;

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
    let diff = state_diff_from_accumulator(&accumulator, &extra_key_blobs);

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

enum ParallelTxResult {
    Ok(ParallelTxOutcome),
    /// Tx referenced a `CodeQmdb` key blob registered by an earlier tx in the same block.
    MissingIntraBlockKeyBlob(B256),
    Err(ExecutionError),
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
) -> ParallelTxResult
where
    F: Fn(&Bytes, Address) -> Result<Recovered<CwTxEnvelope>, ExecutionError>,
{
    let recovered = match decode_tx(raw, sender) {
        Ok(r) => r,
        Err(e) => return ParallelTxResult::Err(e),
    };
    let tx_type = alloy_eips::eip2718::Typed2718::ty(recovered.inner());
    let bal_idx = (i + 1) as u64;

    let mut evm = build_evm(chain_id, block_env, DbRef::new(preloaded), precompiles);
    evm.overlay_db_mut().bal_context.set_bal(parsed_bal);
    evm.overlay_db_mut()
        .bal_context
        .set_bal_index(BlockAccessIndex::new(bal_idx));

    let executed = match evm.transact(&recovered) {
        Ok(ex) => ex,
        Err(evm2::registry::HandlerError::External(ref ext)) => {
            if let Some(AaError::KeyBlobNotFound(key_id)) = ext.downcast_ref::<AaError>() {
                return ParallelTxResult::MissingIntraBlockKeyBlob(*key_id);
            }
            return ParallelTxResult::Err(ExecutionError::Invalid(format!(
                "parallel tx {i} failed: {ext}"
            )));
        }
        Err(e) => {
            return ParallelTxResult::Err(ExecutionError::Invalid(format!(
                "parallel tx {i} failed: {e}"
            )));
        }
    };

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

    ParallelTxResult::Ok(ParallelTxOutcome {
        tx_type,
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
/// [`BlockStateAccumulator`] and a rebuilt [`BalContext`], and the block is rejected unless the
/// rebuilt [`BlockAccessList`] matches `block_bal` **bit-for-bit**.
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
    let per_tx_results: Vec<ParallelTxResult> =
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
    let mut extra_key_blobs: Vec<(B256, Bytes)> = Vec::new();
    let mut committed_nonces: BTreeMap<(Address, u16), u64> = BTreeMap::new();
    let mut cumulative_gas = 0u64;
    let mut total_priority_fee = U256::ZERO;

    for (i, res) in per_tx_results.into_iter().enumerate() {
        let out = match res {
            ParallelTxResult::Ok(o) => o,
            ParallelTxResult::Err(e) => return Err(e),
            ParallelTxResult::MissingIntraBlockKeyBlob(missing_id) => {
                // An earlier tx `0..i` in this block registered `missing_id`: inject accumulated
                // intra-block key blobs into a cloned snapshot and re-run ONLY tx `i` against the
                // exact attached BAL at index `i + 1`.
                if !extra_key_blobs.iter().any(|(h, _)| *h == missing_id) {
                    return Err(ExecutionError::Invalid(format!(
                        "AA key blob {missing_id} missing from CodeQmdb and prior block txs"
                    )));
                }
                let mut patched_db = (*preloaded).clone();
                for (h, blob) in &extra_key_blobs {
                    patched_db.insert_code(*h, blob.clone());
                }
                let (raw, sender) = &txs[i];
                match run_single_bal_tx(
                    chain_id,
                    block_env,
                    Arc::new(patched_db),
                    precompiles.clone(),
                    Arc::clone(&parsed_bal),
                    i,
                    raw,
                    *sender,
                    &decode_tx,
                ) {
                    ParallelTxResult::Ok(o) => o,
                    ParallelTxResult::Err(e) => return Err(e),
                    ParallelTxResult::MissingIntraBlockKeyBlob(id) => {
                        return Err(ExecutionError::Invalid(format!(
                            "AA key blob {id} still missing after intra-block patch"
                        )));
                    }
                }
            }
        };
        if cumulative_gas.saturating_add(out.tx_gas) > gas_limit {
            return Err(ExecutionError::Invalid("block gas limit exceeded".into()));
        }
        cumulative_gas = cumulative_gas.saturating_add(out.tx_gas);
        total_priority_fee = total_priority_fee.saturating_add(out.priority_fee);
        extra_key_blobs.extend(out.new_key_blobs);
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

    // 4. Index N + 1: post-block staking hook + single end-of-block priority tip credit.
    let post_bal_idx = (txs.len() + 1) as u64;
    let mut post_evm = build_evm(
        chain_id,
        block_env,
        DbRef::new(preloaded),
        staking.precompiles(),
    );
    post_evm.overlay_db_mut().bal_context.set_bal(parsed_bal);
    post_evm
        .overlay_db_mut()
        .bal_context
        .set_bal_index(BlockAccessIndex::new(post_bal_idx));

    staking
        .on_block_end(epoch, height, &mut post_evm)
        .map_err(|e| ExecutionError::Invalid(format!("on_block_end failed: {e}")))?;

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
        rebuilt_ctx.set_bal_index(BlockAccessIndex::new(post_bal_idx));
        let _ = rebuilt_ctx.account(change);
        let _ = accumulator.account(change);
    }

    // 5. CRITICAL SECURITY GATE: verify rebuilt BAL matches proposer's BAL bit-for-bit!
    let rebuilt_alloy_bal = rebuilt_ctx.take_alloy_bal().unwrap_or_default();
    if rebuilt_alloy_bal != *block_bal {
        return Err(ExecutionError::Invalid(
            "EIP-7928 BAL verification mismatch: proposer BAL does not match execution".into(),
        ));
    }

    let diff = state_diff_from_accumulator(&accumulator, &extra_key_blobs);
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
