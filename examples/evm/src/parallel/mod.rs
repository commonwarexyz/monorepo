//! Dependency-based parallel EVM execution with scatter/gather over
//! [`commonware_parallel::Strategy`].
//!
//! ```text
//!   PrewarmSnapshot (immutable QMDB reads)
//!          +
//!   WaveOverlay (StateDiff from waves 0..w-1)
//!          |
//!          v  SCATTER (commonware_parallel::Strategy::map_collect_vec)
//!   +-------------+  +-------------+  +-------------+
//!   | Worker tx_a |  | Worker tx_b |  | Worker tx_c |   (disjoint writes)
//!   |  evm2::Evm  |  |  evm2::Evm  |  |  evm2::Evm  |
//!   +------+------+  +------+------+  +------+------+
//!          |                |                |
//!          v                v                v
//!       PendingState     PendingState     PendingState
//!          \                |                /
//!           +-------> GATHER (fold) <-------+
//!                           |
//!                           v
//!               Updated WaveOverlay + Receipts
//! ```

pub mod scheduler;

use crate::{
    evm::{BlockContext, CommonwareEvmTypes, EvmTx, build_evm, execute_detached},
    state::{
        AccessListDbView, ChunkAccessListDbView, PrewarmSnapshot, SeqAccessListDbView, StateDiff,
        TxAccessRights,
    },
    types::{
        AccountRecord, CompactEoaReceipt, CompactEoaReceiptChunk, LogRecord, Receipt,
        ReceiptStatus, UnsignedTx, VerifiedTx, VerifiedTxRef,
    },
};
pub use scheduler::WaveSchedule;

/// Osaka EIP-7825 per-transaction gas limit cap (2^24).
const OSAKA_TX_GAS_LIMIT_CAP: u64 = 16_777_216;

/// Fast-path execution for valid pure-EOA value transfers with empty calldata.
///
/// Returns Some(summary) and appends exact state mutations to chunk_diff when
/// the transaction is a valid non-precompile EOA-to-EOA transfer. Returns None
/// for any contract call, precompile call, CREATE, or invalid/edge-case tx so
/// the caller falls back to full evm2 execution with 100% identical semantics.
#[inline]
const fn apply_hc_update_to_record(
    rec: &mut AccountRecord,
    hc_update: (Option<[u8; 16]>, [u8; 16]),
) {
    let (label_opt, next_key) = hc_update;
    if let Some(label) = label_opt {
        rec.hc_label = label;
    }
    rec.hc_key = next_key;
}

/// Preserves existing hash-chain account state `(hc_label, hc_key)` across `evm2`
/// account updates and applies every executed transaction's key rotation in block order.
fn finalize_hash_chain_accounts(
    snapshot: &PrewarmSnapshot,
    overlay: &mut StateDiff,
    updates: impl Iterator<Item = (Address, (Option<[u8; 16]>, [u8; 16]))>,
) {
    for (addr, opt_rec) in overlay.accounts.iter_mut() {
        if let Some(rec) = opt_rec.as_mut()
            && rec.hc_label == [0u8; 16]
            && let Some(Some(prev)) = snapshot.get_account(addr)
            && prev.hc_label != [0u8; 16]
        {
            rec.hc_label = prev.hc_label;
            rec.hc_key = prev.hc_key;
        }
    }
    for (sender, hc_update) in updates {
        if let Some(Some(rec)) = overlay.accounts.get_mut(&sender) {
            apply_hc_update_to_record(rec, hc_update);
        }
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn try_execute_eoa_fast_path(
    orig_idx: usize,
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    overlay: &StateDiff,
    rights: &TxAccessRights,
    sender: Address,
    tx: &UnsignedTx,
    sender_hc_update: (Option<[u8; 16]>, [u8; 16]),
    chunk_diff: &mut FlatDiff,
) -> Option<TxExecSummary> {
    let dest = tx.to?;
    if !tx.data.is_empty() {
        return None;
    }
    // Exclude all Ethereum precompiles (0x0001..0xffff) and our Validator precompile (0x...0100).
    if dest.as_slice()[..18] == [0u8; 18] {
        return None;
    }
    if tx.chain_id != block_ctx.chain_id
        || tx.nonce == u64::MAX
        || tx.max_fee_per_gas < block_ctx.base_fee
        || tx.gas_limit > block_ctx.gas_limit
        || tx.gas_limit > OSAKA_TX_GAS_LIMIT_CAP
    {
        return None;
    }

    let access_list_gas = (tx.access_list.len() as u64)
        .checked_mul(2_400)?
        .checked_add((tx.total_storage_keys() as u64).checked_mul(1_900)?)?;
    // For empty calldata Call, Osaka EIP-7623 floor gas is 21,000 <= intrinsic.
    let gas_used = 21_000u64.checked_add(access_list_gas)?;
    if tx.gas_limit < gas_used {
        return None;
    }

    if !rights.can_read_account(&sender)
        || !rights.can_read_account(&dest)
        || !rights.can_write_account(&sender)
    {
        return None;
    }
    if !tx.value.is_zero() && dest != sender && !rights.can_write_account(&dest) {
        return None;
    }

    let lookup_account = |addr: &Address| -> AccountRecord {
        if let Some(opt) = overlay.accounts.get(addr) {
            return opt.unwrap_or_default();
        }
        snapshot.get_account(addr).flatten().unwrap_or_default()
    };

    let sender_acc = lookup_account(&sender);
    if sender_acc.code_hash != KECCAK256_EMPTY || sender_acc.nonce != tx.nonce {
        return None;
    }
    let dest_acc = if dest == sender {
        sender_acc
    } else {
        let d = lookup_account(&dest);
        if d.code_hash != KECCAK256_EMPTY {
            return None;
        }
        d
    };

    let gas_price = U256::from(tx.max_fee_per_gas);
    let max_gas_cost = U256::from(tx.gas_limit).checked_mul(gas_price)?;
    let upfront_needed = max_gas_cost.checked_add(tx.value)?;
    if sender_acc.balance < upfront_needed {
        return None;
    }

    let fee_burned = U256::from(gas_used).checked_mul(gas_price)?;
    let new_nonce = sender_acc.nonce.checked_add(1)?;

    if dest == sender {
        let mut new_sender = AccountRecord {
            nonce: new_nonce,
            balance: sender_acc.balance - fee_burned,
            code_hash: KECCAK256_EMPTY,
            hc_label: sender_acc.hc_label,
            hc_key: sender_acc.hc_key,
        };
        apply_hc_update_to_record(&mut new_sender, sender_hc_update);
        chunk_diff.accounts.push((sender, Some(new_sender)));
    } else {
        let mut new_sender = AccountRecord {
            nonce: new_nonce,
            balance: sender_acc.balance - fee_burned - tx.value,
            code_hash: KECCAK256_EMPTY,
            hc_label: sender_acc.hc_label,
            hc_key: sender_acc.hc_key,
        };
        apply_hc_update_to_record(&mut new_sender, sender_hc_update);
        chunk_diff.accounts.push((sender, Some(new_sender)));
        if !tx.value.is_zero() {
            let new_dest_balance = dest_acc.balance.checked_add(tx.value)?;
            let new_dest = AccountRecord {
                nonce: dest_acc.nonce,
                balance: new_dest_balance,
                code_hash: KECCAK256_EMPTY,
                hc_label: dest_acc.hc_label,
                hc_key: dest_acc.hc_key,
            };
            chunk_diff.accounts.push((dest, Some(new_dest)));
        }
    }

    Some(TxExecSummary {
        orig_idx,
        gas_used,
        effective_gas_price: tx.max_fee_per_gas,
        status: ReceiptStatus::Success,
        created_address: None,
        logs: Vec::new(),
    })
}
use ahash::AHashMap;
use alloy_consensus::transaction::Recovered;
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use commonware_cryptography::{Hasher, PublicKey};
use commonware_parallel::Strategy;
use commonware_storage::qmdb::current::batch::Slot;
use evm2::{
    PendingState, TxResultWithState,
    bytecode::Bytecode,
    evm::{AccountChangeRef, DbRef, StateChangeSink, StateChangeSource, StorageChange},
};
use std::{cell::RefCell, convert::Infallible, rc::Rc, sync::Arc};

/// Flat, HashMap-free per-tx or per-chunk state diff extracted on worker threads
/// so PendingState maps are visited and dropped in parallel instead of serially.
#[derive(Default)]
struct FlatDiff {
    accounts: Vec<(Address, Option<AccountRecord>)>,
    storage: Vec<((Address, U256), U256)>,
    bytecodes: Vec<(B256, Bytes)>,
}

impl FlatDiff {
    fn with_capacity(accounts: usize, storage: usize) -> Self {
        Self {
            accounts: Vec::with_capacity(accounts),
            storage: Vec::with_capacity(storage),
            bytecodes: Vec::new(),
        }
    }

    #[inline]
    fn fold_pending(&mut self, pending: &PendingState) {
        let Ok(()) = pending.visit(self);
    }

    #[inline]
    fn merge_into(self, target: &mut StateDiff) {
        if !self.accounts.is_empty() {
            target.accounts.reserve(self.accounts.len());
            for (addr, rec) in self.accounts {
                target.accounts.insert(addr, rec);
            }
        }
        if !self.storage.is_empty() {
            target.storage.reserve(self.storage.len());
            for (key, val) in self.storage {
                target.storage.insert(key, val);
            }
        }
        if !self.bytecodes.is_empty() {
            for (hash, code) in self.bytecodes {
                target.bytecodes.entry(hash).or_insert(code);
            }
        }
    }
}

impl StateChangeSink for FlatDiff {
    type Error = Infallible;

    fn bytecode(&mut self, code_hash: B256, code: &Bytecode) -> Result<(), Self::Error> {
        if code_hash != KECCAK256_EMPTY {
            self.bytecodes.push((code_hash, code.original_bytes()));
        }
        Ok(())
    }

    fn account(&mut self, change: AccountChangeRef<'_>) -> Result<(), Self::Error> {
        let rec = change
            .current
            .map(AccountRecord::from_evm_account_info)
            .filter(|r| !r.is_empty());
        self.accounts.push((change.address, rec));
        Ok(())
    }

    fn storage(&mut self, change: StorageChange) -> Result<(), Self::Error> {
        self.storage
            .push(((change.address, change.key), change.current));
        Ok(())
    }
}

/// Compact execution summary extracted on worker threads before dropping TxResultWithState.
struct TxExecSummary {
    orig_idx: usize,
    gas_used: u64,
    effective_gas_price: u128,
    status: ReceiptStatus,
    created_address: Option<Address>,
    logs: Vec<LogRecord>,
}

impl TxExecSummary {
    #[inline]
    fn from_outcome(orig_idx: usize, outcome: &TxResultWithState<CommonwareEvmTypes>) -> Self {
        Self {
            orig_idx,
            gas_used: outcome.result.tx_gas_used(),
            effective_gas_price: outcome.result.ext.effective_gas_price,
            status: if outcome.result.is_success() {
                ReceiptStatus::Success
            } else {
                ReceiptStatus::Failure
            },
            created_address: outcome.result.created_address,
            logs: if outcome.result.logs.is_empty() {
                Vec::new()
            } else {
                outcome.result.logs.iter().map(LogRecord::from).collect()
            },
        }
    }
}

/// Lean proposal execution output referencing accepted indices into the caller's
/// `Arc<VerifiedTx>` slice to eliminate intermediate `VerifiedTx` deep clones.
pub struct ProposeArcExecutionOutput<H: Hasher> {
    /// Original indices of accepted transactions in canonical order.
    pub accepted_indices: Vec<usize>,
    /// Candidate transactions rejected during block building.
    pub rejected_txs: Vec<(Address, u64)>,
    /// Ordered execution receipts matching accepted_indices.
    pub receipts: Vec<Receipt<H::Digest>>,
    /// Total gas consumed by all accepted transactions.
    pub gas_used: u64,
    /// Coalesced block-level state diff ready for QMDB staged merkleization.
    pub state_diff: StateDiff,
    /// Number of parallel execution waves scheduled.
    pub wave_count: usize,
    /// Number of transactions scheduled in each wave.
    pub wave_sizes: Vec<usize>,
}

/// Lean verification execution output omitting the unused accepted_txs clone.
pub struct VerifyLeanExecutionOutput<H: Hasher> {
    /// Ordered execution receipts matching the block's transactions.
    pub receipts: Vec<Receipt<H::Digest>>,
    /// Total gas consumed by all transactions.
    pub gas_used: u64,
    /// Coalesced block-level state diff ready for QMDB staged merkleization.
    pub state_diff: StateDiff,
    /// Number of parallel execution waves scheduled.
    pub wave_count: usize,
    /// Number of transactions scheduled in each wave.
    pub wave_sizes: Vec<usize>,
}

/// Output of executing a full block (either during proposal or verification).
#[derive(Clone, Debug)]
pub struct BlockExecutionOutput<H: Hasher> {
    /// Accepted transactions included in the block, in canonical block order.
    pub accepted_txs: Vec<VerifiedTx<H>>,
    /// Candidate transactions rejected during block building (empty on verify).
    pub rejected_txs: Vec<(Address, u64)>,
    /// Ordered execution receipts matching `accepted_txs`.
    pub receipts: Vec<Receipt<H::Digest>>,
    /// Total gas consumed by all accepted transactions.
    pub gas_used: u64,
    /// Coalesced block-level state diff ready for QMDB staged merkleization.
    pub state_diff: StateDiff,
    /// Number of parallel execution waves scheduled.
    pub wave_count: usize,
    /// Number of transactions scheduled in each wave.
    pub wave_sizes: Vec<usize>,
}

/// Resets transaction substate and clears cached accounts/storage on a reused
/// evm2::Evm while retaining allocated buffers and analyzed contract bytecodes.
///
/// Clearing accounts and storage ensures strict per-transaction read-access-list
/// enforcement and exact visibility of cross-wave overlay mutations.
#[inline]
fn reset_evm_for_next_tx(evm: &mut evm2::Evm<'_, CommonwareEvmTypes>) {
    let state = evm.state_mut();
    state.clear_transaction_state();
    let cache = &mut state.overlay_db_mut().cache;
    cache.accounts.clear();
    cache.storage.clear();
}

/// Executes a single transaction against immutable `(snapshot, overlay)` and
/// verifies that all resulting state writes respect its mandatory access list.
fn execute_one<ValP: PublicKey>(
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    overlay: &StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    sender: Address,
    tx: &crate::types::UnsignedTx,
) -> Result<TxResultWithState<CommonwareEvmTypes>, String> {
    let rights = TxAccessRights::from_tx(sender, tx, block_ctx.beneficiary);
    let view = AccessListDbView::new(snapshot, overlay, &rights, block_hashes);
    let outcome = execute_detached::<ValP>(block_ctx, DbRef::new(view), sender, tx)
        .map_err(|e| e.to_string())?;
    rights
        .verify_writes(&outcome.pending_state)
        .map_err(|e| e.to_string())?;
    Ok(outcome)
}

/// Executes a chunk of conflict-free transactions sequentially on one worker
/// thread, reusing a single `evm2::Evm` and [`TxAccessRights`] table across
/// the chunk while enforcing strict per-transaction state isolation.
/// Chunk-level proposal result accumulating all accepted diffs into one
/// FlatDiff per worker chunk instead of allocating per transaction.
struct ChunkProposeBatch {
    accepted: Vec<TxExecSummary>,
    rejected: Vec<(Address, u64)>,
    chunk_diff: FlatDiff,
    chunk_gas: u64,
}

fn execute_chunk_propose_generic<H: Hasher, ValP: PublicKey, T: AsRef<VerifiedTx<H>>>(
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    overlay: &StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    candidates: &[T],
    chunk: &[usize],
) -> ChunkProposeBatch {
    let rights = Rc::new(RefCell::new(TxAccessRights::empty(block_ctx.beneficiary)));
    let mut evm: Option<evm2::Evm<'_, CommonwareEvmTypes>> = None;
    let mut reusable_tx = EvmTx::default();
    let mut accepted = Vec::with_capacity(chunk.len());
    let mut rejected = Vec::new();
    let mut chunk_diff = FlatDiff::with_capacity(chunk.len().saturating_mul(2), chunk.len());
    let mut chunk_gas = 0u64;

    for &idx in chunk {
        let vtx = candidates[idx].as_ref();
        rights
            .borrow_mut()
            .reset_for_tx(vtx.sender, vtx.tx(), block_ctx.beneficiary);
        if let Some(summary) = try_execute_eoa_fast_path(
            idx,
            block_ctx,
            snapshot,
            overlay,
            &rights.borrow(),
            vtx.sender,
            vtx.tx(),
            vtx.signed.auth.hash_chain_update(),
            &mut chunk_diff,
        ) {
            chunk_gas = chunk_gas.saturating_add(summary.gas_used);
            accepted.push(summary);
            continue;
        }
        let evm_ref = evm.get_or_insert_with(|| {
            let view =
                ChunkAccessListDbView::new(snapshot, overlay, Rc::clone(&rights), block_hashes);
            build_evm::<ValP>(block_ctx, DbRef::new(view), false)
        });
        reset_evm_for_next_tx(evm_ref);
        reusable_tx.reset_from(vtx.tx());
        let recovered = Recovered::new_unchecked(std::mem::take(&mut reusable_tx), vtx.sender);
        let tx_res = evm_ref.transact(&recovered);
        reusable_tx = recovered.into_inner();
        match tx_res {
            Ok(executed) => {
                let outcome = executed.detach();
                if rights
                    .borrow()
                    .verify_writes(&outcome.pending_state)
                    .is_ok()
                {
                    let summary = TxExecSummary::from_outcome(idx, &outcome);
                    chunk_gas = chunk_gas.saturating_add(summary.gas_used);
                    chunk_diff.fold_pending(&outcome.pending_state);
                    accepted.push(summary);
                } else {
                    rejected.push((vtx.sender, vtx.tx().nonce));
                }
            }
            Err(_) => {
                rejected.push((vtx.sender, vtx.tx().nonce));
            }
        }
    }
    ChunkProposeBatch {
        accepted,
        rejected,
        chunk_diff,
        chunk_gas,
    }
}

/// Borrowed transaction view trait uniting VerifiedTx and VerifiedTxRef on verify paths.
trait VerifyTxInput<H: Hasher> {
    fn sender(&self) -> Address;
    fn hash(&self) -> H::Digest;
    fn tx(&self) -> &UnsignedTx;
    fn hc_update(&self) -> (Option<[u8; 16]>, [u8; 16]);
}

impl<H: Hasher> VerifyTxInput<H> for VerifiedTx<H> {
    #[inline]
    fn sender(&self) -> Address {
        self.sender
    }
    #[inline]
    fn hash(&self) -> H::Digest {
        self.hash
    }
    #[inline]
    fn tx(&self) -> &UnsignedTx {
        self.tx()
    }
    #[inline]
    fn hc_update(&self) -> (Option<[u8; 16]>, [u8; 16]) {
        self.signed.auth.hash_chain_update()
    }
}

impl<H: Hasher> VerifyTxInput<H> for VerifiedTxRef<'_, H> {
    #[inline]
    fn sender(&self) -> Address {
        self.sender
    }
    #[inline]
    fn hash(&self) -> H::Digest {
        self.hash
    }
    #[inline]
    fn tx(&self) -> &UnsignedTx {
        self.tx()
    }
    #[inline]
    fn hc_update(&self) -> (Option<[u8; 16]>, [u8; 16]) {
        self.signed.auth.hash_chain_update()
    }
}

/// Verification chunk worker: runs EOA fast path when eligible, otherwise lazily
/// initializes one evm2 instance per chunk and folds all PendingStates in parallel.
fn execute_chunk_verify_generic<H: Hasher, ValP: PublicKey, T: VerifyTxInput<H>>(
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    overlay: &StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    txs: &[T],
    chunk: &[usize],
) -> Result<(Vec<TxExecSummary>, FlatDiff), String> {
    let rights = Rc::new(RefCell::new(TxAccessRights::empty(block_ctx.beneficiary)));
    let mut evm: Option<evm2::Evm<'_, CommonwareEvmTypes>> = None;
    let mut reusable_tx = EvmTx::default();
    let mut summaries = Vec::with_capacity(chunk.len());
    let mut chunk_diff = FlatDiff::with_capacity(chunk.len().saturating_mul(2), chunk.len());
    for &idx in chunk {
        let vtx = &txs[idx];
        let sender = vtx.sender();
        let tx = vtx.tx();
        rights
            .borrow_mut()
            .reset_for_tx(sender, tx, block_ctx.beneficiary);
        if let Some(summary) = try_execute_eoa_fast_path(
            idx,
            block_ctx,
            snapshot,
            overlay,
            &rights.borrow(),
            sender,
            tx,
            vtx.hc_update(),
            &mut chunk_diff,
        ) {
            summaries.push(summary);
            continue;
        }
        let evm_ref = evm.get_or_insert_with(|| {
            let view =
                ChunkAccessListDbView::new(snapshot, overlay, Rc::clone(&rights), block_hashes);
            build_evm::<ValP>(block_ctx, DbRef::new(view), false)
        });
        reset_evm_for_next_tx(evm_ref);
        reusable_tx.reset_from(tx);
        let recovered = Recovered::new_unchecked(std::mem::take(&mut reusable_tx), sender);
        let tx_res = evm_ref.transact(&recovered);
        reusable_tx = recovered.into_inner();
        let outcome = tx_res.map_err(|e| e.to_string())?.detach();
        rights
            .borrow()
            .verify_writes(&outcome.pending_state)
            .map_err(|e| e.to_string())?;
        chunk_diff.fold_pending(&outcome.pending_state);
        summaries.push(TxExecSummary::from_outcome(idx, &outcome));
    }
    Ok((summaries, chunk_diff))
}

/// Executes candidate transactions during block **proposal** using dependency
/// waves and scatter/gather on `strategy`.
///
/// Transactions that fail execution validation (for example stale nonce,
/// insufficient balance, gas exhaustion over block limit, or access-list
/// violation) are skipped and reported in `rejected_txs` so valid concurrent
/// transactions in the same wave still commit.
pub fn execute_block_propose<H, ValP, S>(
    strategy: &S,
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    initial_overlay: StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    candidates: &[VerifiedTx<H>],
) -> BlockExecutionOutput<H>
where
    H: Hasher,
    ValP: PublicKey,
    S: Strategy,
{
    let schedule_inputs: Vec<(Address, &crate::types::UnsignedTx)> =
        candidates.iter().map(|tx| (tx.sender, tx.tx())).collect();
    let schedule = WaveSchedule::build(&schedule_inputs);
    execute_block_propose_scheduled::<H, ValP, S>(
        strategy,
        block_ctx,
        snapshot,
        initial_overlay,
        block_hashes,
        candidates,
        &schedule,
    )
}

/// Executes candidate transactions using a pre-built [`WaveSchedule`].
/// Executes Arc-wrapped candidate transactions without cloning VerifiedTx
/// before or after execution, folding PendingStates on worker threads in parallel.
pub fn execute_block_propose_arcs<H, ValP, S>(
    strategy: &S,
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    initial_overlay: StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    candidates: &[Arc<VerifiedTx<H>>],
    schedule: &WaveSchedule,
) -> ProposeArcExecutionOutput<H>
where
    H: Hasher,
    ValP: PublicKey,
    S: Strategy,
{
    execute_block_propose_generic::<H, ValP, S, _>(
        strategy,
        block_ctx,
        snapshot,
        initial_overlay,
        block_hashes,
        candidates,
        schedule,
    )
}

fn execute_block_propose_generic<H, ValP, S, T>(
    strategy: &S,
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    initial_overlay: StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    candidates: &[T],
    schedule: &WaveSchedule,
) -> ProposeArcExecutionOutput<H>
where
    H: Hasher,
    ValP: PublicKey,
    S: Strategy,
    T: AsRef<VerifiedTx<H>> + Sync,
{
    let wave_count = schedule.num_waves();
    let wave_sizes: Vec<usize> = schedule.waves().map(<[usize]>::len).collect();

    if let Some(bins) = schedule.component_bins() {
        let has_base = !initial_overlay.accounts.is_empty()
            || !initial_overlay.storage.is_empty()
            || !initial_overlay.bytecodes.is_empty();
        let base_opt = has_base.then_some(&initial_overlay);
        struct ComponentProposeBin {
            accepted: Vec<TxExecSummary>,
            rejected: Vec<(Address, u64)>,
            diff: StateDiff,
            gas_used: u64,
        }
        let run_bin = |bin: &Vec<usize>| {
            let local_overlay = Rc::new(RefCell::new(StateDiff {
                accounts: AHashMap::with_capacity(bin.len().saturating_mul(2)),
                storage: AHashMap::with_capacity(bin.len()),
                bytecodes: AHashMap::new(),
            }));
            let rights = Rc::new(RefCell::new(TxAccessRights::empty(block_ctx.beneficiary)));
            let view = SeqAccessListDbView::with_base_overlay(
                snapshot,
                base_opt,
                Rc::clone(&local_overlay),
                Rc::clone(&rights),
                block_hashes,
            );
            let mut evm = build_evm::<ValP>(block_ctx, DbRef::new(view), false);
            let mut reusable_tx = EvmTx::default();
            let mut accepted = Vec::with_capacity(bin.len());
            let mut rejected = Vec::new();
            let mut gas_used = 0u64;

            for &idx in bin {
                let vtx = candidates[idx].as_ref();
                rights
                    .borrow_mut()
                    .reset_for_tx(vtx.sender, vtx.tx(), block_ctx.beneficiary);
                reset_evm_for_next_tx(&mut evm);
                reusable_tx.reset_from(vtx.tx());
                let recovered =
                    Recovered::new_unchecked(std::mem::take(&mut reusable_tx), vtx.sender);
                let tx_res = evm.transact(&recovered);
                reusable_tx = recovered.into_inner();
                match tx_res {
                    Ok(executed) => {
                        let outcome = executed.detach();
                        if rights
                            .borrow()
                            .verify_writes(&outcome.pending_state)
                            .is_err()
                        {
                            rejected.push((vtx.sender, vtx.tx().nonce));
                            continue;
                        }
                        let tx_gas = outcome.result.tx_gas_used();
                        gas_used = gas_used.saturating_add(tx_gas);
                        local_overlay
                            .borrow_mut()
                            .apply_pending(&outcome.pending_state);
                        accepted.push(TxExecSummary::from_outcome(idx, &outcome));
                    }
                    Err(_) => {
                        rejected.push((vtx.sender, vtx.tx().nonce));
                    }
                }
            }
            drop(evm);
            let mut diff = Rc::try_unwrap(local_overlay)
                .expect("unique component overlay ownership")
                .into_inner();
            finalize_hash_chain_accounts(
                snapshot,
                &mut diff,
                accepted.iter().map(|s| {
                    let v = candidates[s.orig_idx].as_ref();
                    (v.sender, v.signed.auth.hash_chain_update())
                }),
            );
            ComponentProposeBin {
                accepted,
                rejected,
                diff,
                gas_used,
            }
        };
        let bin_results: Vec<ComponentProposeBin> = if bins.len() <= 1 {
            bins.iter().map(run_bin).collect()
        } else {
            strategy.map_collect_vec(bins, run_bin)
        };

        let total_gas: u64 = bin_results
            .iter()
            .try_fold(0u64, |acc, b| acc.checked_add(b.gas_used))
            .unwrap_or(u64::MAX);
        if total_gas <= block_ctx.gas_limit {
            let total_acc: usize = bin_results.iter().map(|b| b.diff.accounts.len()).sum();
            let total_sto: usize = bin_results.iter().map(|b| b.diff.storage.len()).sum();
            let total_accepted: usize = bin_results.iter().map(|b| b.accepted.len()).sum();
            let mut iter = bin_results.into_iter();
            let mut accepted_summaries = Vec::with_capacity(total_accepted);
            let mut rejected_txs = Vec::new();
            let mut overlay = if !has_base {
                if let Some(first) = iter.next() {
                    accepted_summaries.extend(first.accepted);
                    rejected_txs.extend(first.rejected);
                    first.diff
                } else {
                    initial_overlay
                }
            } else {
                initial_overlay
            };
            let acc_extra = total_acc.saturating_sub(overlay.accounts.len());
            let sto_extra = total_sto.saturating_sub(overlay.storage.len());
            overlay.accounts.reserve(acc_extra);
            overlay.storage.reserve(sto_extra);
            for b in iter {
                overlay.extend_from(b.diff);
                accepted_summaries.extend(b.accepted);
                rejected_txs.extend(b.rejected);
            }
            accepted_summaries.sort_unstable_by_key(|s| s.orig_idx);
            let mut accepted_indices = Vec::with_capacity(accepted_summaries.len());
            let mut receipts = Vec::with_capacity(accepted_summaries.len());
            let mut cumulative_gas = 0u64;
            for (tx_index, summary) in accepted_summaries.into_iter().enumerate() {
                let vtx = candidates[summary.orig_idx].as_ref();
                cumulative_gas += summary.gas_used;
                receipts.push(Receipt {
                    tx_hash: vtx.hash,
                    tx_index: tx_index as u32,
                    status: summary.status,
                    gas_used: summary.gas_used,
                    cumulative_gas_used: cumulative_gas,
                    effective_gas_price: summary.effective_gas_price,
                    from: vtx.sender,
                    to: vtx.tx().to,
                    contract_address: summary.created_address,
                    logs: summary.logs,
                });
                accepted_indices.push(summary.orig_idx);
            }
            return ProposeArcExecutionOutput {
                accepted_indices,
                rejected_txs,
                receipts,
                gas_used: cumulative_gas,
                state_diff: overlay,
                wave_count,
                wave_sizes,
            };
        }
    }

    const SEQ_WAVE_THRESHOLD: usize = 64;
    let mut initial_overlay = initial_overlay;
    initial_overlay
        .accounts
        .reserve(candidates.len().saturating_mul(2));
    let overlay = Rc::new(RefCell::new(initial_overlay));
    let seq_rights = Rc::new(RefCell::new(TxAccessRights::empty(block_ctx.beneficiary)));
    let mut seq_evm: Option<evm2::Evm<'_, CommonwareEvmTypes>> = None;
    let mut seq_reusable_tx = EvmTx::default();
    let mut accepted_summaries: Vec<TxExecSummary> = Vec::with_capacity(candidates.len());
    let mut rejected_txs = Vec::new();
    let mut block_gas_used = 0u64;

    for wave in schedule.waves() {
        if wave.len() <= SEQ_WAVE_THRESHOLD {
            let evm_ref = seq_evm.get_or_insert_with(|| {
                let view = SeqAccessListDbView::new(
                    snapshot,
                    Rc::clone(&overlay),
                    Rc::clone(&seq_rights),
                    block_hashes,
                );
                build_evm::<ValP>(block_ctx, DbRef::new(view), false)
            });
            for &idx in wave {
                let vtx = candidates[idx].as_ref();
                seq_rights
                    .borrow_mut()
                    .reset_for_tx(vtx.sender, vtx.tx(), block_ctx.beneficiary);
                reset_evm_for_next_tx(evm_ref);
                seq_reusable_tx.reset_from(vtx.tx());
                let recovered =
                    Recovered::new_unchecked(std::mem::take(&mut seq_reusable_tx), vtx.sender);
                let tx_res = evm_ref.transact(&recovered);
                seq_reusable_tx = recovered.into_inner();
                match tx_res {
                    Ok(executed) => {
                        let outcome = executed.detach();
                        if seq_rights
                            .borrow()
                            .verify_writes(&outcome.pending_state)
                            .is_err()
                        {
                            rejected_txs.push((vtx.sender, vtx.tx().nonce));
                            continue;
                        }
                        let tx_gas = outcome.result.tx_gas_used();
                        if block_gas_used.saturating_add(tx_gas) > block_ctx.gas_limit {
                            rejected_txs.push((vtx.sender, vtx.tx().nonce));
                            continue;
                        }
                        block_gas_used += tx_gas;
                        overlay.borrow_mut().apply_pending(&outcome.pending_state);
                        accepted_summaries.push(TxExecSummary::from_outcome(idx, &outcome));
                    }
                    Err(_) => {
                        rejected_txs.push((vtx.sender, vtx.tx().nonce));
                    }
                }
            }
            continue;
        }

        let chunk_size = wave.len().div_ceil(24).max(32);
        let chunks: Vec<&[usize]> = wave.chunks(chunk_size).collect();
        let wave_chunks = {
            let overlay_guard = overlay.borrow();
            let overlay_ref: &StateDiff = &overlay_guard;
            let run_chunk = |chunk: &&[usize]| {
                execute_chunk_propose_generic::<H, ValP, T>(
                    block_ctx,
                    snapshot,
                    overlay_ref,
                    block_hashes,
                    candidates,
                    chunk,
                )
            };
            if chunks.len() <= 1 {
                chunks.iter().map(run_chunk).collect()
            } else {
                strategy.map_collect_vec(&chunks, run_chunk)
            }
        };

        for (chunk, batch) in chunks.into_iter().zip(wave_chunks) {
            if block_gas_used.saturating_add(batch.chunk_gas) <= block_ctx.gas_limit {
                block_gas_used += batch.chunk_gas;
                batch.chunk_diff.merge_into(&mut overlay.borrow_mut());
                accepted_summaries.extend(batch.accepted);
                rejected_txs.extend(batch.rejected);
            } else {
                // Rare boundary chunk exceeding block gas limit: replay tx-by-tx for exact admission.
                for &idx in chunk {
                    let vtx = candidates[idx].as_ref();
                    let res = {
                        let overlay_ref = overlay.borrow();
                        execute_one::<ValP>(
                            block_ctx,
                            snapshot,
                            &overlay_ref,
                            block_hashes,
                            vtx.sender,
                            vtx.tx(),
                        )
                    };
                    match res {
                        Ok(outcome) => {
                            let tx_gas = outcome.result.tx_gas_used();
                            if block_gas_used.saturating_add(tx_gas) > block_ctx.gas_limit {
                                rejected_txs.push((vtx.sender, vtx.tx().nonce));
                                continue;
                            }
                            block_gas_used += tx_gas;
                            overlay.borrow_mut().apply_pending(&outcome.pending_state);
                            accepted_summaries.push(TxExecSummary::from_outcome(idx, &outcome));
                        }
                        Err(_) => {
                            rejected_txs.push((vtx.sender, vtx.tx().nonce));
                        }
                    }
                }
            }
        }
    }
    drop(seq_evm);
    let mut overlay = Rc::try_unwrap(overlay)
        .expect("unique overlay ownership")
        .into_inner();

    if wave_count > 1 {
        accepted_summaries.sort_unstable_by_key(|s| s.orig_idx);
    }
    let mut accepted_indices = Vec::with_capacity(accepted_summaries.len());
    let mut receipts = Vec::with_capacity(accepted_summaries.len());
    let mut cumulative_gas = 0u64;
    for (tx_index, summary) in accepted_summaries.into_iter().enumerate() {
        let vtx = candidates[summary.orig_idx].as_ref();
        cumulative_gas += summary.gas_used;
        receipts.push(Receipt {
            tx_hash: vtx.hash,
            tx_index: tx_index as u32,
            status: summary.status,
            gas_used: summary.gas_used,
            cumulative_gas_used: cumulative_gas,
            effective_gas_price: summary.effective_gas_price,
            from: vtx.sender,
            to: vtx.tx().to,
            contract_address: summary.created_address,
            logs: summary.logs,
        });
        accepted_indices.push(summary.orig_idx);
    }

    finalize_hash_chain_accounts(
        snapshot,
        &mut overlay,
        accepted_indices.iter().map(|&i| {
            let v = candidates[i].as_ref();
            (v.sender, v.signed.auth.hash_chain_update())
        }),
    );
    ProposeArcExecutionOutput {
        accepted_indices,
        rejected_txs,
        receipts,
        gas_used: cumulative_gas,
        state_diff: overlay,
        wave_count,
        wave_sizes,
    }
}

pub fn execute_block_propose_scheduled<H, ValP, S>(
    strategy: &S,
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    initial_overlay: StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    candidates: &[VerifiedTx<H>],
    schedule: &WaveSchedule,
) -> BlockExecutionOutput<H>
where
    H: Hasher,
    ValP: PublicKey,
    S: Strategy,
{
    let lean = execute_block_propose_generic::<H, ValP, S, _>(
        strategy,
        block_ctx,
        snapshot,
        initial_overlay,
        block_hashes,
        candidates,
        schedule,
    );
    let accepted_txs = lean
        .accepted_indices
        .into_iter()
        .map(|i| candidates[i].clone())
        .collect();
    BlockExecutionOutput {
        accepted_txs,
        rejected_txs: lean.rejected_txs,
        receipts: lean.receipts,
        gas_used: lean.gas_used,
        state_diff: lean.state_diff,
        wave_count: lean.wave_count,
        wave_sizes: lean.wave_sizes,
    }
}

/// Executes all transactions in an existing block during **verification**.
///
/// Returns `None` if any transaction fails validation/execution, violates its
/// mandatory access list, or causes total block gas to exceed `block_ctx.gas_limit`.
pub fn execute_block_verify<H, ValP, S>(
    strategy: &S,
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    initial_overlay: StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    txs: &[VerifiedTx<H>],
) -> Option<BlockExecutionOutput<H>>
where
    H: Hasher,
    ValP: PublicKey,
    S: Strategy,
{
    let schedule_inputs: Vec<(Address, &crate::types::UnsignedTx)> =
        txs.iter().map(|tx| (tx.sender, tx.tx())).collect();
    let schedule = WaveSchedule::build(&schedule_inputs);
    execute_block_verify_scheduled::<H, ValP, S>(
        strategy,
        block_ctx,
        snapshot,
        initial_overlay,
        block_hashes,
        txs,
        &schedule,
    )
}

/// Executes all transactions in an existing block using a pre-built [`WaveSchedule`].
/// Verification execution returning only receipts, state diff, and gas
/// without cloning the verified transaction vector.
/// Zero-clone verification execution operating directly on borrowed VerifiedTxRef views.
pub fn execute_block_verify_refs<H, ValP, S>(
    strategy: &S,
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    initial_overlay: StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    txs: &[VerifiedTxRef<'_, H>],
    schedule: &WaveSchedule,
) -> Option<VerifyLeanExecutionOutput<H>>
where
    H: Hasher,
    ValP: PublicKey,
    S: Strategy,
{
    execute_block_verify_generic::<H, ValP, S, VerifiedTxRef<'_, H>>(
        strategy,
        block_ctx,
        snapshot,
        initial_overlay,
        block_hashes,
        txs,
        schedule,
    )
}

pub fn execute_block_verify_lean<H, ValP, S>(
    strategy: &S,
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    initial_overlay: StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    txs: &[VerifiedTx<H>],
    schedule: &WaveSchedule,
) -> Option<VerifyLeanExecutionOutput<H>>
where
    H: Hasher,
    ValP: PublicKey,
    S: Strategy,
{
    execute_block_verify_generic::<H, ValP, S, VerifiedTx<H>>(
        strategy,
        block_ctx,
        snapshot,
        initial_overlay,
        block_hashes,
        txs,
        schedule,
    )
}

fn execute_block_verify_generic<H, ValP, S, T>(
    strategy: &S,
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    initial_overlay: StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    txs: &[T],
    schedule: &WaveSchedule,
) -> Option<VerifyLeanExecutionOutput<H>>
where
    H: Hasher,
    ValP: PublicKey,
    S: Strategy,
    T: VerifyTxInput<H> + Sync,
{
    let wave_count = schedule.num_waves();
    let wave_sizes: Vec<usize> = schedule.waves().map(<[usize]>::len).collect();

    if let Some(bins) = schedule.component_bins() {
        let has_base = !initial_overlay.accounts.is_empty()
            || !initial_overlay.storage.is_empty()
            || !initial_overlay.bytecodes.is_empty();
        let base_opt = has_base.then_some(&initial_overlay);
        let run_bin = |bin: &Vec<usize>| {
            let local_overlay = Rc::new(RefCell::new(StateDiff {
                accounts: AHashMap::with_capacity(bin.len().saturating_mul(2)),
                storage: AHashMap::with_capacity(bin.len()),
                bytecodes: AHashMap::new(),
            }));
            let rights = Rc::new(RefCell::new(TxAccessRights::empty(block_ctx.beneficiary)));
            let view = SeqAccessListDbView::with_base_overlay(
                snapshot,
                base_opt,
                Rc::clone(&local_overlay),
                Rc::clone(&rights),
                block_hashes,
            );
            let mut evm = build_evm::<ValP>(block_ctx, DbRef::new(view), false);
            let mut reusable_tx = EvmTx::default();
            let mut bin_summaries = Vec::with_capacity(bin.len());

            for &idx in bin {
                let vtx = &txs[idx];
                rights
                    .borrow_mut()
                    .reset_for_tx(vtx.sender(), vtx.tx(), block_ctx.beneficiary);
                reset_evm_for_next_tx(&mut evm);
                reusable_tx.reset_from(vtx.tx());
                let recovered =
                    Recovered::new_unchecked(std::mem::take(&mut reusable_tx), vtx.sender());
                let tx_res = evm.transact(&recovered);
                reusable_tx = recovered.into_inner();
                let outcome = tx_res.map_err(|_| ())?.detach();
                rights
                    .borrow()
                    .verify_writes(&outcome.pending_state)
                    .map_err(|_| ())?;
                local_overlay
                    .borrow_mut()
                    .apply_pending(&outcome.pending_state);
                bin_summaries.push(TxExecSummary::from_outcome(idx, &outcome));
            }
            drop(evm);
            let mut diff = Rc::try_unwrap(local_overlay)
                .expect("unique component overlay ownership")
                .into_inner();
            finalize_hash_chain_accounts(
                snapshot,
                &mut diff,
                bin_summaries.iter().map(|s| {
                    let v = &txs[s.orig_idx];
                    (v.sender(), v.hc_update())
                }),
            );
            Ok::<_, ()>((bin_summaries, diff))
        };
        let bin_results: Vec<(Vec<TxExecSummary>, StateDiff)> = if bins.len() <= 1 {
            bins.iter()
                .map(run_bin)
                .collect::<Result<Vec<_>, _>>()
                .ok()?
        } else {
            strategy.try_map_collect_vec(bins, run_bin).ok()?
        };

        let total_acc: usize = bin_results.iter().map(|(_, d)| d.accounts.len()).sum();
        let total_sto: usize = bin_results.iter().map(|(_, d)| d.storage.len()).sum();
        let mut summaries: Vec<Option<TxExecSummary>> = (0..txs.len()).map(|_| None).collect();
        let mut iter = bin_results.into_iter();
        let mut overlay = if !has_base {
            if let Some((first_summaries, first_diff)) = iter.next() {
                for summary in first_summaries {
                    let orig_idx = summary.orig_idx;
                    summaries[orig_idx] = Some(summary);
                }
                first_diff
            } else {
                initial_overlay
            }
        } else {
            initial_overlay
        };
        let acc_extra = total_acc.saturating_sub(overlay.accounts.len());
        let sto_extra = total_sto.saturating_sub(overlay.storage.len());
        overlay.accounts.reserve(acc_extra);
        overlay.storage.reserve(sto_extra);
        for (bin_summaries, diff) in iter {
            overlay.extend_from(diff);
            for summary in bin_summaries {
                let orig_idx = summary.orig_idx;
                summaries[orig_idx] = Some(summary);
            }
        }

        let mut receipts = Vec::with_capacity(txs.len());
        let mut cumulative_gas = 0u64;
        for (tx_index, (vtx, maybe_summary)) in txs.iter().zip(summaries).enumerate() {
            let summary = maybe_summary?;
            cumulative_gas = cumulative_gas.checked_add(summary.gas_used)?;
            if cumulative_gas > block_ctx.gas_limit {
                return None;
            }
            receipts.push(Receipt {
                tx_hash: vtx.hash(),
                tx_index: tx_index as u32,
                status: summary.status,
                gas_used: summary.gas_used,
                cumulative_gas_used: cumulative_gas,
                effective_gas_price: summary.effective_gas_price,
                from: vtx.sender(),
                to: vtx.tx().to,
                contract_address: summary.created_address,
                logs: summary.logs,
            });
        }
        return Some(VerifyLeanExecutionOutput {
            receipts,
            gas_used: cumulative_gas,
            state_diff: overlay,
            wave_count,
            wave_sizes,
        });
    }

    const SEQ_WAVE_THRESHOLD: usize = 64;
    let mut initial_overlay = initial_overlay;
    initial_overlay
        .accounts
        .reserve(txs.len().saturating_mul(2));
    let overlay = Rc::new(RefCell::new(initial_overlay));
    let seq_rights = Rc::new(RefCell::new(TxAccessRights::empty(block_ctx.beneficiary)));
    let mut seq_evm: Option<evm2::Evm<'_, CommonwareEvmTypes>> = None;
    let mut seq_reusable_tx = EvmTx::default();
    let mut summaries: Vec<Option<TxExecSummary>> = (0..txs.len()).map(|_| None).collect();

    for wave in schedule.waves() {
        if wave.len() <= SEQ_WAVE_THRESHOLD {
            let evm_ref = seq_evm.get_or_insert_with(|| {
                let view = SeqAccessListDbView::new(
                    snapshot,
                    Rc::clone(&overlay),
                    Rc::clone(&seq_rights),
                    block_hashes,
                );
                build_evm::<ValP>(block_ctx, DbRef::new(view), false)
            });
            for &idx in wave {
                let vtx = &txs[idx];
                seq_rights
                    .borrow_mut()
                    .reset_for_tx(vtx.sender(), vtx.tx(), block_ctx.beneficiary);
                reset_evm_for_next_tx(evm_ref);
                seq_reusable_tx.reset_from(vtx.tx());
                let recovered =
                    Recovered::new_unchecked(std::mem::take(&mut seq_reusable_tx), vtx.sender());
                let tx_res = evm_ref.transact(&recovered);
                seq_reusable_tx = recovered.into_inner();
                let outcome = tx_res.ok()?.detach();
                seq_rights
                    .borrow()
                    .verify_writes(&outcome.pending_state)
                    .ok()?;
                overlay.borrow_mut().apply_pending(&outcome.pending_state);
                summaries[idx] = Some(TxExecSummary::from_outcome(idx, &outcome));
            }
            continue;
        }

        let chunk_size = wave.len().div_ceil(24).max(32);
        let chunks: Vec<&[usize]> = wave.chunks(chunk_size).collect();
        let wave_chunks = {
            let overlay_guard = overlay.borrow();
            let overlay_ref: &StateDiff = &overlay_guard;
            let run_chunk = |chunk: &&[usize]| {
                execute_chunk_verify_generic::<H, ValP, T>(
                    block_ctx,
                    snapshot,
                    overlay_ref,
                    block_hashes,
                    txs,
                    chunk,
                )
            };
            if chunks.len() <= 1 {
                chunks
                    .iter()
                    .map(run_chunk)
                    .collect::<Result<Vec<_>, _>>()
                    .ok()?
            } else {
                strategy.try_map_collect_vec(&chunks, run_chunk).ok()?
            }
        };

        let mut overlay_mut = overlay.borrow_mut();
        for (chunk_summaries, chunk_diff) in wave_chunks {
            chunk_diff.merge_into(&mut overlay_mut);
            for summary in chunk_summaries {
                let orig_idx = summary.orig_idx;
                summaries[orig_idx] = Some(summary);
            }
        }
    }
    drop(seq_evm);
    let mut overlay = Rc::try_unwrap(overlay)
        .expect("unique overlay ownership")
        .into_inner();

    let mut receipts = Vec::with_capacity(txs.len());
    let mut cumulative_gas = 0u64;
    for (tx_index, (vtx, maybe_summary)) in txs.iter().zip(summaries).enumerate() {
        let summary = maybe_summary?;
        cumulative_gas = cumulative_gas.checked_add(summary.gas_used)?;
        if cumulative_gas > block_ctx.gas_limit {
            return None;
        }
        receipts.push(Receipt {
            tx_hash: vtx.hash(),
            tx_index: tx_index as u32,
            status: summary.status,
            gas_used: summary.gas_used,
            cumulative_gas_used: cumulative_gas,
            effective_gas_price: summary.effective_gas_price,
            from: vtx.sender(),
            to: vtx.tx().to,
            contract_address: summary.created_address,
            logs: summary.logs,
        });
    }

    finalize_hash_chain_accounts(
        snapshot,
        &mut overlay,
        txs.iter().map(|v| (v.sender(), v.hc_update())),
    );
    Some(VerifyLeanExecutionOutput {
        receipts,
        gas_used: cumulative_gas,
        state_diff: overlay,
        wave_count,
        wave_sizes,
    })
}

/// Zero-HashMap direct-slot output for single-wave pure-EOA proposal blocks.
pub struct FastEoaProposeOutput<H: Hasher> {
    pub accepted_indices: Vec<usize>,
    pub rejected_txs: Vec<(Address, u64)>,
    pub receipts: Vec<Receipt<H::Digest>>,
    pub compact_receipt_chunks: Vec<CompactEoaReceiptChunk<H::Digest>>,
    pub compact_receipt_count: usize,
    pub gas_used: u64,
    pub acc_slots: Vec<Slot<AccountRecord>>,
    pub state_diff: StateDiff,
}

/// Zero-HashMap direct-slot output for single-wave pure-EOA verification blocks.
pub struct FastEoaVerifyOutput<H: Hasher> {
    pub receipts: Vec<Receipt<H::Digest>>,
    pub compact_receipt_chunks: Vec<CompactEoaReceiptChunk<H::Digest>>,
    pub compact_receipt_count: usize,
    pub gas_used: u64,
    pub acc_slots: Vec<Slot<AccountRecord>>,
    pub state_diff: StateDiff,
}

const ACC_SLOT_SLABS: usize = 16;
type AccSlotSlabs = Box<[Vec<(u32, AccountRecord)>; ACC_SLOT_SLABS]>;

fn assemble_acc_slots_parallel<S: Strategy>(
    strategy: &S,
    num_slots: usize,
    slab_stride: usize,
    chunk_slabs: &[AccSlotSlabs],
) -> Vec<Slot<AccountRecord>> {
    let slab_ids: [usize; ACC_SLOT_SLABS] = std::array::from_fn(|i| i);
    let built: Vec<Vec<Slot<AccountRecord>>> = strategy.map_collect_vec(&slab_ids, |&s| {
        let start = s * slab_stride;
        if start >= num_slots {
            return Vec::new();
        }
        let end = (start + slab_stride).min(num_slots);
        let mut local = vec![Slot::Keep; end - start];
        for c in chunk_slabs {
            for &(slot, rec) in &c[s] {
                local[(slot as usize) - start] = Slot::Put(rec);
            }
        }
        local
    });
    let mut acc_slots = Vec::with_capacity(num_slots);
    for slab in built {
        acc_slots.extend(slab);
    }
    acc_slots
}

/// Evaluates one pure-EOA transfer directly against pre-warmed slot records.
/// Returns `Ok((gas_used, s_rec, opt_d_rec))` on success, `Err(())` on rejection.
#[inline]
fn eval_eoa_direct_slot(
    block_ctx: &BlockContext,
    sender_acc: AccountRecord,
    dest_acc: AccountRecord,
    same_account: bool,
    tx: &UnsignedTx,
    sender_hc_update: (Option<[u8; 16]>, [u8; 16]),
) -> Result<(u64, AccountRecord, Option<AccountRecord>), ()> {
    let dest = tx.to.ok_or(())?;
    if !tx.data.is_empty() || dest.as_slice()[..18] == [0u8; 18] {
        return Err(());
    }
    if tx.chain_id != block_ctx.chain_id
        || tx.nonce == u64::MAX
        || tx.max_fee_per_gas < block_ctx.base_fee
        || tx.gas_limit > block_ctx.gas_limit
        || tx.gas_limit > OSAKA_TX_GAS_LIMIT_CAP
    {
        return Err(());
    }
    let access_list_gas = (tx.access_list.len() as u64)
        .checked_mul(2_400)
        .and_then(|g| g.checked_add((tx.total_storage_keys() as u64).checked_mul(1_900)?))
        .ok_or(())?;
    let gas_used = 21_000u64.checked_add(access_list_gas).ok_or(())?;
    if tx.gas_limit < gas_used {
        return Err(());
    }
    if sender_acc.code_hash != KECCAK256_EMPTY
        || dest_acc.code_hash != KECCAK256_EMPTY
        || sender_acc.nonce != tx.nonce
    {
        return Err(());
    }
    let gas_price = U256::from(tx.max_fee_per_gas);
    let max_gas_cost = U256::from(tx.gas_limit).checked_mul(gas_price).ok_or(())?;
    let upfront_needed = max_gas_cost.checked_add(tx.value).ok_or(())?;
    if sender_acc.balance < upfront_needed {
        return Err(());
    }
    let fee_burned = U256::from(gas_used).checked_mul(gas_price).ok_or(())?;
    let new_nonce = sender_acc.nonce.checked_add(1).ok_or(())?;
    if same_account {
        let mut new_sender = AccountRecord {
            nonce: new_nonce,
            balance: sender_acc.balance - fee_burned,
            code_hash: KECCAK256_EMPTY,
            hc_label: sender_acc.hc_label,
            hc_key: sender_acc.hc_key,
        };
        apply_hc_update_to_record(&mut new_sender, sender_hc_update);
        Ok((gas_used, new_sender, None))
    } else {
        let mut new_sender = AccountRecord {
            nonce: new_nonce,
            balance: sender_acc.balance - fee_burned - tx.value,
            code_hash: KECCAK256_EMPTY,
            hc_label: sender_acc.hc_label,
            hc_key: sender_acc.hc_key,
        };
        apply_hc_update_to_record(&mut new_sender, sender_hc_update);
        let new_dest = if !tx.value.is_zero() {
            let new_dest_balance = dest_acc.balance.checked_add(tx.value).ok_or(())?;
            Some(AccountRecord {
                nonce: dest_acc.nonce,
                balance: new_dest_balance,
                code_hash: KECCAK256_EMPTY,
                hc_label: dest_acc.hc_label,
                hc_key: dest_acc.hc_key,
            })
        } else {
            None
        };
        Ok((gas_used, new_sender, new_dest))
    }
}

/// Direct slot-indexed parallel proposal execution for conflict-free single-wave
/// pure-EOA blocks. Eliminates `snapshot.accounts`, `overlay.accounts`, serial
/// `Receipt` assembly, and (on validators) `StateDiff` construction entirely.
#[allow(clippy::too_many_arguments)]
pub fn execute_block_propose_fast_eoa<H, S>(
    strategy: &S,
    block_ctx: &BlockContext,
    rw_acc_vals: &[Option<AccountRecord>],
    eoa_fast_slots: &[(u32, u32)],
    candidates: &[Arc<VerifiedTx<H>>],
    need_state_diff: bool,
    writable_addrs: &[Address],
) -> Option<FastEoaProposeOutput<H>>
where
    H: Hasher,
    S: Strategy,
{
    let n = candidates.len();
    debug_assert_eq!(eoa_fast_slots.len(), n);
    let chunk_size = n.div_ceil(24).max(256);
    let ranges: Vec<std::ops::Range<usize>> = (0..n)
        .step_by(chunk_size)
        .map(|s| s..(s + chunk_size).min(n))
        .collect();

    let num_slots = rw_acc_vals.len();
    let use_parallel_slabs = !need_state_diff && num_slots > 8_192;
    let slab_stride = num_slots.div_ceil(ACC_SLOT_SLABS).max(1);

    struct FastProposeChunk<D: commonware_cryptography::Digest> {
        accepted: Vec<usize>,
        rejected: Vec<(Address, u64)>,
        receipts: Vec<Receipt<D>>,
        compact_receipts: Vec<CompactEoaReceipt<D>>,
        updates: Vec<(u32, AccountRecord)>,
        slab_updates: Option<AccSlotSlabs>,
        chunk_gas: u64,
    }

    let run_range = |range: &std::ops::Range<usize>| {
        let len = range.len();
        let mut accepted = Vec::with_capacity(len);
        let mut rejected = Vec::new();
        let mut receipts = if need_state_diff {
            Vec::with_capacity(len)
        } else {
            Vec::new()
        };
        let mut compact_receipts = if need_state_diff {
            Vec::new()
        } else {
            Vec::with_capacity(len)
        };
        let mut updates = if use_parallel_slabs {
            Vec::new()
        } else {
            Vec::with_capacity(len.saturating_mul(2))
        };
        let per_slab_cap = (len * 2).div_ceil(ACC_SLOT_SLABS).saturating_add(4);
        let mut slab_updates = use_parallel_slabs
            .then(|| Box::new(std::array::from_fn(|_| Vec::with_capacity(per_slab_cap))));
        let mut chunk_gas = 0u64;

        for idx in range.clone() {
            let vtx = candidates[idx].as_ref();
            let tx = vtx.tx();
            let (s_slot, d_slot) = eoa_fast_slots[idx];
            let sender_acc = rw_acc_vals[s_slot as usize].unwrap_or_default();
            let same = s_slot == d_slot;
            let dest_acc = if same {
                sender_acc
            } else {
                rw_acc_vals[d_slot as usize].unwrap_or_default()
            };
            match eval_eoa_direct_slot(
                block_ctx,
                sender_acc,
                dest_acc,
                same,
                tx,
                vtx.signed.auth.hash_chain_update(),
            ) {
                Ok((gas_used, new_sender, new_dest)) => {
                    chunk_gas = chunk_gas.saturating_add(gas_used);
                    if let Some(slabs) = slab_updates.as_mut() {
                        slabs[(s_slot as usize) / slab_stride].push((s_slot, new_sender));
                        if let Some(d_rec) = new_dest {
                            slabs[(d_slot as usize) / slab_stride].push((d_slot, d_rec));
                        }
                    } else {
                        updates.push((s_slot, new_sender));
                        if let Some(d_rec) = new_dest {
                            updates.push((d_slot, d_rec));
                        }
                    }
                    accepted.push(idx);
                    if need_state_diff {
                        receipts.push(Receipt {
                            tx_hash: vtx.hash,
                            tx_index: 0,
                            status: ReceiptStatus::Success,
                            gas_used,
                            cumulative_gas_used: chunk_gas,
                            effective_gas_price: tx.max_fee_per_gas,
                            from: vtx.sender,
                            to: tx.to,
                            contract_address: None,
                            logs: Vec::new(),
                        });
                    } else {
                        compact_receipts.push(CompactEoaReceipt {
                            tx_hash: vtx.hash,
                            tx_index: 0,
                            gas_used,
                            cumulative_gas_used: chunk_gas,
                            effective_gas_price: tx.max_fee_per_gas,
                            from: vtx.sender,
                            to: tx.to.expect("fast EOA has destination"),
                        });
                    }
                }
                Err(()) => {
                    rejected.push((vtx.sender, tx.nonce));
                }
            }
        }
        FastProposeChunk {
            accepted,
            rejected,
            receipts,
            compact_receipts,
            updates,
            slab_updates,
            chunk_gas,
        }
    };
    let chunks: Vec<FastProposeChunk<H::Digest>> = if ranges.len() <= 1 {
        ranges.iter().map(run_range).collect()
    } else {
        strategy.map_collect_vec(&ranges, run_range)
    };

    let total_gas: u64 = chunks.iter().map(|c| c.chunk_gas).sum();
    if total_gas > block_ctx.gas_limit {
        return None;
    }

    let total_accepted: usize = chunks.iter().map(|c| c.accepted.len()).sum();
    let mut accepted_indices = Vec::with_capacity(total_accepted);
    let mut rejected_txs = Vec::new();
    let mut receipts = if need_state_diff {
        Vec::with_capacity(total_accepted)
    } else {
        Vec::new()
    };
    let mut compact_receipt_chunks = if need_state_diff {
        Vec::new()
    } else {
        Vec::with_capacity(chunks.len())
    };
    let mut state_diff = if need_state_diff {
        StateDiff {
            accounts: AHashMap::with_capacity(num_slots),
            storage: AHashMap::new(),
            bytecodes: AHashMap::new(),
        }
    } else {
        StateDiff::default()
    };

    let mut base_tx_index = 0u32;
    let mut base_cum_gas = 0u64;
    let acc_slots = if use_parallel_slabs {
        let mut all_slabs = Vec::with_capacity(chunks.len());
        for c in chunks {
            all_slabs.push(c.slab_updates.expect("parallel slab updates"));
            let c_len = c.accepted.len() as u32;
            compact_receipt_chunks.push((base_tx_index, base_cum_gas, c.compact_receipts));
            base_tx_index += c_len;
            base_cum_gas += c.chunk_gas;
            accepted_indices.extend(c.accepted);
            rejected_txs.extend(c.rejected);
        }
        assemble_acc_slots_parallel(strategy, num_slots, slab_stride, &all_slabs)
    } else {
        let mut acc_slots = vec![Slot::Keep; num_slots];
        for mut c in chunks {
            for (slot, rec) in c.updates {
                let idx = slot as usize;
                acc_slots[idx] = Slot::Put(rec);
                if need_state_diff {
                    state_diff.accounts.insert(writable_addrs[idx], Some(rec));
                }
            }
            let c_len = c.accepted.len() as u32;
            if need_state_diff {
                for (local_i, r) in c.receipts.iter_mut().enumerate() {
                    r.tx_index = base_tx_index + local_i as u32;
                    r.cumulative_gas_used += base_cum_gas;
                }
                receipts.extend(c.receipts);
            } else {
                compact_receipt_chunks.push((base_tx_index, base_cum_gas, c.compact_receipts));
            }
            base_tx_index += c_len;
            base_cum_gas += c.chunk_gas;
            accepted_indices.extend(c.accepted);
            rejected_txs.extend(c.rejected);
        }
        acc_slots
    };

    Some(FastEoaProposeOutput {
        accepted_indices,
        rejected_txs,
        receipts,
        compact_receipt_chunks,
        compact_receipt_count: if need_state_diff { 0 } else { total_accepted },
        gas_used: total_gas,
        acc_slots,
        state_diff,
    })
}

/// Direct slot-indexed parallel verification execution for conflict-free
/// single-wave pure-EOA blocks.
#[allow(clippy::too_many_arguments)]
pub fn execute_block_verify_fast_eoa<H, S>(
    strategy: &S,
    block_ctx: &BlockContext,
    rw_acc_vals: &[Option<AccountRecord>],
    eoa_fast_slots: &[(u32, u32)],
    txs: &[VerifiedTxRef<'_, H>],
    need_state_diff: bool,
    writable_addrs: &[Address],
) -> Option<FastEoaVerifyOutput<H>>
where
    H: Hasher,
    S: Strategy,
{
    let n = txs.len();
    debug_assert_eq!(eoa_fast_slots.len(), n);
    let chunk_size = n.div_ceil(24).max(256);
    let ranges: Vec<std::ops::Range<usize>> = (0..n)
        .step_by(chunk_size)
        .map(|s| s..(s + chunk_size).min(n))
        .collect();

    let num_slots = rw_acc_vals.len();
    let use_parallel_slabs = !need_state_diff && num_slots > 8_192;
    let slab_stride = num_slots.div_ceil(ACC_SLOT_SLABS).max(1);

    struct FastVerifyChunk<D: commonware_cryptography::Digest> {
        receipts: Vec<Receipt<D>>,
        compact_receipts: Vec<CompactEoaReceipt<D>>,
        updates: Vec<(u32, AccountRecord)>,
        slab_updates: Option<AccSlotSlabs>,
        chunk_gas: u64,
    }

    let run_range = |range: &std::ops::Range<usize>| {
        let len = range.len();
        let mut receipts = if need_state_diff {
            Vec::with_capacity(len)
        } else {
            Vec::new()
        };
        let mut compact_receipts = if need_state_diff {
            Vec::new()
        } else {
            Vec::with_capacity(len)
        };
        let mut updates = if use_parallel_slabs {
            Vec::new()
        } else {
            Vec::with_capacity(len.saturating_mul(2))
        };
        let per_slab_cap = (len * 2).div_ceil(ACC_SLOT_SLABS).saturating_add(4);
        let mut slab_updates = use_parallel_slabs
            .then(|| Box::new(std::array::from_fn(|_| Vec::with_capacity(per_slab_cap))));
        let mut chunk_gas = 0u64;

        for idx in range.clone() {
            let vtx = &txs[idx];
            let tx = vtx.tx();
            let (s_slot, d_slot) = eoa_fast_slots[idx];
            let sender_acc = rw_acc_vals[s_slot as usize].unwrap_or_default();
            let same = s_slot == d_slot;
            let dest_acc = if same {
                sender_acc
            } else {
                rw_acc_vals[d_slot as usize].unwrap_or_default()
            };
            let (gas_used, new_sender, new_dest) = eval_eoa_direct_slot(
                block_ctx,
                sender_acc,
                dest_acc,
                same,
                tx,
                vtx.signed.auth.hash_chain_update(),
            )?;
            chunk_gas = chunk_gas.checked_add(gas_used).ok_or(())?;
            if let Some(slabs) = slab_updates.as_mut() {
                slabs[(s_slot as usize) / slab_stride].push((s_slot, new_sender));
                if let Some(d_rec) = new_dest {
                    slabs[(d_slot as usize) / slab_stride].push((d_slot, d_rec));
                }
            } else {
                updates.push((s_slot, new_sender));
                if let Some(d_rec) = new_dest {
                    updates.push((d_slot, d_rec));
                }
            }
            if need_state_diff {
                receipts.push(Receipt {
                    tx_hash: vtx.hash,
                    tx_index: idx as u32,
                    status: ReceiptStatus::Success,
                    gas_used,
                    cumulative_gas_used: chunk_gas,
                    effective_gas_price: tx.max_fee_per_gas,
                    from: vtx.sender,
                    to: tx.to,
                    contract_address: None,
                    logs: Vec::new(),
                });
            } else {
                compact_receipts.push(CompactEoaReceipt {
                    tx_hash: vtx.hash,
                    tx_index: idx as u32,
                    gas_used,
                    cumulative_gas_used: chunk_gas,
                    effective_gas_price: tx.max_fee_per_gas,
                    from: vtx.sender,
                    to: tx.to.expect("fast EOA has destination"),
                });
            }
        }
        Ok::<_, ()>(FastVerifyChunk {
            receipts,
            compact_receipts,
            updates,
            slab_updates,
            chunk_gas,
        })
    };
    let chunks: Vec<FastVerifyChunk<H::Digest>> = if ranges.len() <= 1 {
        ranges
            .iter()
            .map(run_range)
            .collect::<Result<Vec<_>, _>>()
            .ok()?
    } else {
        strategy.try_map_collect_vec(&ranges, run_range).ok()?
    };

    let mut total_gas = 0u64;
    for c in &chunks {
        total_gas = total_gas.checked_add(c.chunk_gas)?;
    }
    if total_gas > block_ctx.gas_limit {
        return None;
    }

    let mut receipts = if need_state_diff {
        Vec::with_capacity(n)
    } else {
        Vec::new()
    };
    let mut compact_receipt_chunks = if need_state_diff {
        Vec::new()
    } else {
        Vec::with_capacity(chunks.len())
    };
    let mut state_diff = if need_state_diff {
        StateDiff {
            accounts: AHashMap::with_capacity(num_slots),
            storage: AHashMap::new(),
            bytecodes: AHashMap::new(),
        }
    } else {
        StateDiff::default()
    };

    let mut base_tx_index = 0u32;
    let mut base_cum_gas = 0u64;
    let acc_slots = if use_parallel_slabs {
        let mut all_slabs = Vec::with_capacity(chunks.len());
        for c in chunks {
            all_slabs.push(c.slab_updates.expect("parallel slab updates"));
            let c_len = c.compact_receipts.len() as u32;
            compact_receipt_chunks.push((base_tx_index, base_cum_gas, c.compact_receipts));
            base_tx_index += c_len;
            base_cum_gas += c.chunk_gas;
        }
        assemble_acc_slots_parallel(strategy, num_slots, slab_stride, &all_slabs)
    } else {
        let mut acc_slots = vec![Slot::Keep; num_slots];
        for mut c in chunks {
            for (slot, rec) in c.updates {
                let idx = slot as usize;
                acc_slots[idx] = Slot::Put(rec);
                if need_state_diff {
                    state_diff.accounts.insert(writable_addrs[idx], Some(rec));
                }
            }
            let c_len = if need_state_diff {
                c.receipts.len() as u32
            } else {
                c.compact_receipts.len() as u32
            };
            if need_state_diff {
                if base_cum_gas != 0 {
                    for r in &mut c.receipts {
                        r.cumulative_gas_used += base_cum_gas;
                    }
                }
                receipts.extend(c.receipts);
            } else {
                compact_receipt_chunks.push((base_tx_index, base_cum_gas, c.compact_receipts));
            }
            base_tx_index += c_len;
            base_cum_gas += c.chunk_gas;
        }
        acc_slots
    };

    Some(FastEoaVerifyOutput {
        receipts,
        compact_receipt_chunks,
        compact_receipt_count: if need_state_diff { 0 } else { n },
        gas_used: total_gas,
        acc_slots,
        state_diff,
    })
}

pub fn execute_block_verify_scheduled<H, ValP, S>(
    strategy: &S,
    block_ctx: &BlockContext,
    snapshot: &PrewarmSnapshot,
    initial_overlay: StateDiff,
    block_hashes: &AHashMap<u64, B256>,
    txs: &[VerifiedTx<H>],
    schedule: &WaveSchedule,
) -> Option<BlockExecutionOutput<H>>
where
    H: Hasher,
    ValP: PublicKey,
    S: Strategy,
{
    let lean = execute_block_verify_lean::<H, ValP, S>(
        strategy,
        block_ctx,
        snapshot,
        initial_overlay,
        block_hashes,
        txs,
        schedule,
    )?;
    Some(BlockExecutionOutput {
        accepted_txs: txs.to_vec(),
        rejected_txs: Vec::new(),
        receipts: lean.receipts,
        gas_used: lean.gas_used,
        state_diff: lean.state_diff,
        wave_count: lean.wave_count,
        wave_sizes: lean.wave_sizes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AccessListEntry, AccessMode, AccountRecord, HashChainAccount, UnsignedTx};
    use alloy_primitives::{Bytes, U256, keccak256};
    use commonware_cryptography::{Sha256, ed25519};
    use commonware_parallel::{Rayon, Sequential};
    use commonware_utils::NZUsize;
    use evm2::interpreter::op;

    fn hc_acct(seed: u64) -> HashChainAccount {
        HashChainAccount::from_seed(seed)
    }

    fn sign_init(tx: UnsignedTx, acct: &HashChainAccount) -> VerifiedTx<Sha256> {
        let next_key = acct.key_hash(tx.nonce + 1);
        tx.sign_hash_chain_init::<Sha256>(acct, next_key)
            .verify::<Sha256>()
            .expect("valid WOTS+C init tx")
    }

    /// Runtime bytecode that reads slot `calldataload(0)`, adds 1, and stores it back.
    fn counter_bytecode() -> Bytes {
        Bytes::from_static(&[
            op::PUSH0,
            op::CALLDATALOAD,
            op::DUP1,
            op::SLOAD,
            op::PUSH1,
            1,
            op::ADD,
            op::SWAP1,
            op::SSTORE,
            op::STOP,
        ])
    }

    #[test]
    fn parallel_rayon_matches_sequential_for_disjoint_and_conflicting_waves() {
        let contract = Address::repeat_byte(0xc0);
        let code = counter_bytecode();
        let code_hash = keccak256(&code);

        let mut snapshot = PrewarmSnapshot::default();
        snapshot.bytecodes.insert(code_hash, code);
        snapshot.insert_account(
            contract,
            Some(AccountRecord::new_contract(1, U256::ZERO, code_hash)),
        );

        // 16 distinct senders calling the same counter contract: 8 disjoint slots, 2 increments each.
        let accts: Vec<_> = (0..16u64).map(hc_acct).collect();
        let mut txs = Vec::new();
        for (i, acct) in accts.iter().enumerate() {
            let sender = acct.address();
            snapshot.insert_account(
                sender,
                Some(AccountRecord::new_eoa(
                    0,
                    U256::from(10_000_000_000_000_000_000_u128),
                )),
            );
            let slot = U256::from((i % 8) as u64);
            let tx = sign_init(
                UnsignedTx {
                    chain_id: 13370,
                    nonce: 0,
                    gas_limit: 100_000,
                    max_fee_per_gas: 1_000_000_000,
                    to: Some(contract),
                    value: U256::ZERO,
                    data: Bytes::copy_from_slice(&slot.to_be_bytes::<32>()),
                    access_list: vec![AccessListEntry::read(
                        contract,
                        vec![(slot, AccessMode::Write)],
                    )],
                },
                acct,
            );
            txs.push(tx);
        }

        let block_ctx = BlockContext {
            chain_id: 13370,
            epoch: 0,
            number: 1,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee: 1_000_000_000,
            beneficiary: Address::repeat_byte(0x01),
            max_participants: crate::types::MAX_PARTICIPANTS.get() as usize,
        };
        let block_hashes = AHashMap::new();

        let seq_out = execute_block_verify::<Sha256, ed25519::PublicKey, _>(
            &Sequential,
            &block_ctx,
            &snapshot,
            StateDiff::default(),
            &block_hashes,
            &txs,
        )
        .expect("sequential verify");
        let rayon = Rayon::new(commonware_parallel::rayon::ThreadPoolBuilder::new(
            NZUsize!(4),
        ))
        .expect("rayon pool");
        let par_out = execute_block_verify::<Sha256, ed25519::PublicKey, _>(
            &rayon,
            &block_ctx,
            &snapshot,
            StateDiff::default(),
            &block_hashes,
            &txs,
        )
        .expect("parallel verify");

        assert_eq!(seq_out.wave_count, 2);
        assert_eq!(par_out.wave_count, 2);
        assert_eq!(seq_out.gas_used, par_out.gas_used);
        assert_eq!(seq_out.receipts, par_out.receipts);
        assert_eq!(seq_out.state_diff, par_out.state_diff);
        for slot in 0..8u64 {
            assert_eq!(
                par_out
                    .state_diff
                    .storage
                    .get(&(contract, U256::from(slot))),
                Some(&U256::from(2))
            );
        }
    }

    #[test]
    fn rejects_undeclared_storage_access() {
        let contract = Address::repeat_byte(0xc1);
        let code = counter_bytecode();
        let code_hash = keccak256(&code);
        let acct = hc_acct(55);
        let sender = acct.address();

        let mut snapshot = PrewarmSnapshot::default();
        snapshot.bytecodes.insert(code_hash, code);
        snapshot.insert_account(
            contract,
            Some(AccountRecord::new_contract(1, U256::ZERO, code_hash)),
        );
        snapshot.insert_account(
            sender,
            Some(AccountRecord::new_eoa(
                0,
                U256::from(10_000_000_000_000_000_000_u128),
            )),
        );

        // Declares slot 0 as Read only, but contract executes SSTORE on slot 0 -> rejected!
        let bad_tx = sign_init(
            UnsignedTx {
                chain_id: 13370,
                nonce: 0,
                gas_limit: 100_000,
                max_fee_per_gas: 1_000_000_000,
                to: Some(contract),
                value: U256::ZERO,
                data: Bytes::copy_from_slice(&U256::ZERO.to_be_bytes::<32>()),
                access_list: vec![AccessListEntry::read(
                    contract,
                    vec![(U256::ZERO, AccessMode::Read)],
                )],
            },
            &acct,
        );

        let block_ctx = BlockContext {
            chain_id: 13370,
            epoch: 0,
            number: 1,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee: 1_000_000_000,
            beneficiary: Address::repeat_byte(0x01),
            max_participants: crate::types::MAX_PARTICIPANTS.get() as usize,
        };
        let verified = execute_block_verify::<Sha256, ed25519::PublicKey, _>(
            &Sequential,
            &block_ctx,
            &snapshot,
            StateDiff::default(),
            &AHashMap::new(),
            &[bad_tx],
        );
        assert!(verified.is_none());
    }

    #[test]
    fn value_transfers_to_precompile_address_schedule_and_match_propose_verify() {
        let target = alloy_primitives::address!("0000000000000000000000000000000000000004");
        let shared = Address::repeat_byte(0x99);
        let acct_r = hc_acct(301);
        let acct_a = hc_acct(302);
        let acct_b = hc_acct(303);
        let sender_r = acct_r.address();
        let sender_a = acct_a.address();
        let sender_b = acct_b.address();

        let mut snapshot = PrewarmSnapshot::default();
        let ten_eth = U256::from(10_000_000_000_000_000_000_u128);
        // sender_r is unfunded -> rejected at execution while sharing `shared` with A.
        snapshot.insert_account(sender_r, None);
        snapshot.insert_account(sender_a, Some(AccountRecord::new_eoa(0, ten_eth)));
        snapshot.insert_account(sender_b, Some(AccountRecord::new_eoa(0, ten_eth)));
        snapshot.insert_account(target, None);
        snapshot.insert_account(shared, None);

        let tx_r = sign_init(
            UnsignedTx {
                chain_id: 13370,
                nonce: 0,
                gas_limit: 40_000,
                max_fee_per_gas: 1_000_000_000,
                to: Some(shared),
                value: U256::from(1u64),
                data: Bytes::new(),
                access_list: vec![AccessListEntry::write(shared, vec![])],
            },
            &acct_r,
        );
        let tx_a = sign_init(
            UnsignedTx {
                chain_id: 13370,
                nonce: 0,
                gas_limit: 50_000,
                max_fee_per_gas: 1_000_000_000,
                to: Some(target),
                value: U256::from(100u64),
                data: Bytes::new(),
                access_list: vec![
                    AccessListEntry::write(shared, vec![]),
                    AccessListEntry::write(target, vec![]),
                ],
            },
            &acct_a,
        );
        let tx_b = sign_init(
            UnsignedTx {
                chain_id: 13370,
                nonce: 0,
                gas_limit: 40_000,
                max_fee_per_gas: 1_000_000_000,
                to: Some(target),
                value: U256::from(250u64),
                data: Bytes::new(),
                access_list: vec![AccessListEntry::write(target, vec![])],
            },
            &acct_b,
        );

        let block_ctx = BlockContext {
            chain_id: 13370,
            epoch: 0,
            number: 1,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee: 1_000_000_000,
            beneficiary: Address::repeat_byte(0x01),
            max_participants: crate::types::MAX_PARTICIPANTS.get() as usize,
        };
        let rayon = Rayon::new(commonware_parallel::rayon::ThreadPoolBuilder::new(
            NZUsize!(4),
        ))
        .expect("rayon pool");
        let proposed = execute_block_propose::<Sha256, ed25519::PublicKey, _>(
            &rayon,
            &block_ctx,
            &snapshot,
            StateDiff::default(),
            &AHashMap::new(),
            &[tx_r, tx_a, tx_b],
        );
        assert_eq!(proposed.accepted_txs.len(), 2);
        assert_eq!(proposed.rejected_txs.len(), 1);
        let verified = execute_block_verify::<Sha256, ed25519::PublicKey, _>(
            &rayon,
            &block_ctx,
            &snapshot,
            StateDiff::default(),
            &AHashMap::new(),
            &proposed.accepted_txs,
        )
        .expect("verify must succeed");

        assert_eq!(proposed.state_diff, verified.state_diff);
        assert_eq!(
            verified
                .state_diff
                .accounts
                .get(&target)
                .and_then(|o| o.map(|a| a.balance)),
            Some(U256::from(350u64)),
            "both value transfers to 0x04 must accumulate without lost updates"
        );
    }

    #[test]
    fn eoa_fast_path_matches_evm2_bit_for_bit() {
        let s1 = hc_acct(101);
        let s2 = hc_acct(102);
        let s3 = hc_acct(103);
        let s4 = hc_acct(104);
        let a1 = s1.address();
        let a2 = s2.address();
        let a3 = s3.address();
        let a4 = s4.address();
        let new_dest = Address::repeat_byte(0x99);
        let zero_dest = Address::repeat_byte(0x88);
        let existing_dest = Address::repeat_byte(0x77);

        let mut snapshot = PrewarmSnapshot::default();
        for a in [a1, a2, a3, a4] {
            snapshot.insert_account(
                a,
                Some(AccountRecord::new_eoa(
                    0,
                    U256::from(10_000_000_000_000_000u64),
                )),
            );
        }
        snapshot.insert_account(
            existing_dest,
            Some(AccountRecord::new_eoa(3, U256::from(500u64))),
        );
        snapshot.insert_account(new_dest, None);
        snapshot.insert_account(zero_dest, None);

        let txs = vec![
            sign_init(
                UnsignedTx {
                    chain_id: 13370,
                    nonce: 0,
                    gas_limit: 30_000,
                    max_fee_per_gas: 2_000_000_000,
                    to: Some(new_dest),
                    value: U256::from(12345u64),
                    data: Bytes::new(),
                    access_list: vec![AccessListEntry::write(new_dest, vec![])],
                },
                &s1,
            ),
            sign_init(
                UnsignedTx {
                    chain_id: 13370,
                    nonce: 0,
                    gas_limit: 30_000,
                    max_fee_per_gas: 1_500_000_000,
                    to: Some(zero_dest),
                    value: U256::ZERO,
                    data: Bytes::new(),
                    access_list: vec![AccessListEntry::read(zero_dest, vec![])],
                },
                &s2,
            ),
            sign_init(
                UnsignedTx {
                    chain_id: 13370,
                    nonce: 0,
                    gas_limit: 40_000,
                    max_fee_per_gas: 1_000_000_000,
                    to: Some(a3),
                    value: U256::from(999u64),
                    data: Bytes::new(),
                    access_list: vec![AccessListEntry::write(
                        a3,
                        vec![(U256::from(1u64), AccessMode::Read)],
                    )],
                },
                &s3,
            ),
            sign_init(
                UnsignedTx {
                    chain_id: 13370,
                    nonce: 0,
                    gas_limit: 30_000,
                    max_fee_per_gas: 1_000_000_000,
                    to: Some(existing_dest),
                    value: U256::from(700u64),
                    data: Bytes::new(),
                    access_list: vec![AccessListEntry::write(existing_dest, vec![])],
                },
                &s4,
            ),
        ];

        let block_ctx = BlockContext {
            chain_id: 13370,
            epoch: 0,
            number: 1,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee: 1_000_000_000,
            beneficiary: Address::repeat_byte(0x01),
            max_participants: crate::types::MAX_PARTICIPANTS.get() as usize,
        };

        let mut expected_diff = StateDiff::default();
        let mut expected_gas = 0u64;
        for vtx in &txs {
            let outcome = execute_one::<ed25519::PublicKey>(
                &block_ctx,
                &snapshot,
                &expected_diff,
                &AHashMap::new(),
                vtx.sender,
                vtx.tx(),
            )
            .expect("evm2 ground truth");
            expected_gas += outcome.result.tx_gas_used();
            expected_diff.apply_pending(&outcome.pending_state);
        }
        finalize_hash_chain_accounts(
            &snapshot,
            &mut expected_diff,
            txs.iter()
                .map(|v| (v.sender, v.signed.auth.hash_chain_update())),
        );

        let proposed = execute_block_propose::<Sha256, ed25519::PublicKey, _>(
            &Sequential,
            &block_ctx,
            &snapshot,
            StateDiff::default(),
            &AHashMap::new(),
            &txs,
        );
        let verified = execute_block_verify::<Sha256, ed25519::PublicKey, _>(
            &Sequential,
            &block_ctx,
            &snapshot,
            StateDiff::default(),
            &AHashMap::new(),
            &txs,
        )
        .expect("verify");

        assert_eq!(proposed.gas_used, expected_gas);
        assert_eq!(verified.gas_used, expected_gas);
        assert_eq!(proposed.state_diff, expected_diff);
        assert_eq!(verified.state_diff, expected_diff);
        assert_eq!(proposed.receipts, verified.receipts);
        assert!(!proposed.state_diff.accounts.contains_key(&zero_dest));
    }

    #[test]
    fn fast_eoa_direct_slot_matches_evm2_bit_for_bit() {
        let mut snapshot = PrewarmSnapshot::default();
        let mut txs = Vec::new();
        for i in 0..16u64 {
            let acct = hc_acct(500 + i);
            let sender = acct.address();
            let dest = Address::from_slice(&[(i as u8) + 1; 20]);
            snapshot.insert_account(
                sender,
                Some(AccountRecord::new_eoa(
                    0,
                    U256::from(10_000_000_000_000_000u64),
                )),
            );
            snapshot.insert_account(
                dest,
                if i % 2 == 0 {
                    Some(AccountRecord::new_eoa(0, U256::from(777u64)))
                } else {
                    None
                },
            );
            let value = if i == 3 {
                U256::ZERO
            } else {
                U256::from(1_000 + i)
            };
            let tx = sign_init(
                UnsignedTx {
                    chain_id: 13370,
                    nonce: 0,
                    gas_limit: 26_000,
                    max_fee_per_gas: 1_000_000_000,
                    to: Some(dest),
                    value,
                    data: Bytes::new(),
                    access_list: vec![
                        AccessListEntry::write(sender, Vec::new()),
                        AccessListEntry::write(dest, Vec::new()),
                    ],
                },
                &acct,
            );
            txs.push(tx);
        }

        let (plan, schedule) = WaveSchedule::plan_and_schedule(
            txs.iter().map(|t| (t.sender, t.tx())),
            std::iter::empty(),
            std::iter::empty(),
            crate::types::MAX_PARTICIPANTS.get() as usize,
            crate::evm::pubkey_words::<ed25519::PublicKey>(),
        );
        assert_eq!(schedule.num_waves(), 1);
        let eoa_slots = plan
            .eoa_fast_slots
            .as_deref()
            .expect("expected direct-slot fast-EOA plan");
        let rw_acc_vals: Vec<Option<AccountRecord>> = plan
            .writable_accounts
            .iter()
            .map(|a| snapshot.get_account(a).flatten())
            .collect();

        let block_ctx = BlockContext {
            chain_id: 13370,
            epoch: 0,
            number: 5,
            timestamp: 1_700_000_000,
            gas_limit: 300_000_000,
            base_fee: 1_000_000_000,
            beneficiary: Address::repeat_byte(0xfe),
            max_participants: crate::types::MAX_PARTICIPANTS.get() as usize,
        };

        let expected = execute_block_verify::<Sha256, ed25519::PublicKey, _>(
            &Sequential,
            &block_ctx,
            &snapshot,
            StateDiff::default(),
            &AHashMap::new(),
            &txs,
        )
        .expect("standard verify");

        let arc_txs: Vec<Arc<VerifiedTx<Sha256>>> = txs.iter().cloned().map(Arc::new).collect();
        let fast_propose = execute_block_propose_fast_eoa::<Sha256, _>(
            &Sequential,
            &block_ctx,
            &rw_acc_vals,
            eoa_slots,
            &arc_txs,
            true,
            &plan.writable_accounts,
        )
        .expect("fast propose");

        let ref_txs: Vec<VerifiedTxRef<'_, Sha256>> = txs
            .iter()
            .map(|t| VerifiedTxRef::new(&t.signed, t.sender, t.hash))
            .collect();
        let fast_verify = execute_block_verify_fast_eoa::<Sha256, _>(
            &Sequential,
            &block_ctx,
            &rw_acc_vals,
            eoa_slots,
            &ref_txs,
            true,
            &plan.writable_accounts,
        )
        .expect("fast verify");

        assert_eq!(fast_propose.gas_used, expected.gas_used);
        assert_eq!(fast_verify.gas_used, expected.gas_used);
        assert_eq!(fast_propose.receipts, expected.receipts);
        assert_eq!(fast_verify.receipts, expected.receipts);
        assert_eq!(fast_propose.state_diff, expected.state_diff);
        assert_eq!(fast_verify.state_diff, expected.state_diff);
    }

    #[test]
    fn connected_components_match_sequential_and_handle_gas_overflow() {
        // Build 320 transactions across 8 hot chains (32 txs each) + 64 tail
        // single-tx transfers, sharing a read-only contract address so all 8
        // hot chains + 64 tail components are disconnected in conflict space.
        let rayon = commonware_parallel::Rayon::new(
            commonware_parallel::rayon::ThreadPoolBuilder::new(commonware_utils::NZUsize!(4)),
        )
        .unwrap();
        let mut snapshot = PrewarmSnapshot::default();
        let shared_ro = Address::repeat_byte(0xee);
        snapshot.insert_account(shared_ro, Some(AccountRecord::new_eoa(0, U256::from(1u64))));

        let mut txs = Vec::with_capacity(320);
        let mut hot_dests = Vec::with_capacity(8);
        for m in 0..8u8 {
            let d = Address::from_slice(&[0xa0 + m; 20]);
            snapshot.insert_account(d, Some(AccountRecord::new_eoa(0, U256::from(500u64))));
            hot_dests.push(d);
        }

        let mut seed = 9_000u64;
        for step in 0..32u64 {
            for (m, &dest) in hot_dests.iter().enumerate() {
                seed += 1;
                let acct = hc_acct(seed);
                let sender = acct.address();
                snapshot.insert_account(
                    sender,
                    Some(AccountRecord::new_eoa(
                        0,
                        U256::from(10_000_000_000_000_000u64),
                    )),
                );
                let tx = sign_init(
                    UnsignedTx {
                        chain_id: 13370,
                        nonce: 0,
                        gas_limit: 30_000,
                        max_fee_per_gas: 1_000_000_000,
                        to: Some(dest),
                        value: U256::from(100 + step + m as u64),
                        data: Bytes::new(),
                        access_list: vec![
                            AccessListEntry::write(dest, Vec::new()),
                            AccessListEntry::read(shared_ro, Vec::new()),
                        ],
                    },
                    &acct,
                );
                txs.push(tx);
            }
        }
        for t in 0..64u64 {
            seed += 1;
            let acct = hc_acct(seed);
            let sender = acct.address();
            let dest = Address::from_slice(&[0x40 + (t as u8); 20]);
            snapshot.insert_account(
                sender,
                Some(AccountRecord::new_eoa(
                    0,
                    U256::from(10_000_000_000_000_000u64),
                )),
            );
            snapshot.insert_account(dest, None);
            let tx = sign_init(
                UnsignedTx {
                    chain_id: 13370,
                    nonce: 0,
                    gas_limit: 30_000,
                    max_fee_per_gas: 1_000_000_000,
                    to: Some(dest),
                    value: U256::from(50 + t),
                    data: Bytes::new(),
                    access_list: vec![
                        AccessListEntry::write(dest, Vec::new()),
                        AccessListEntry::read(shared_ro, Vec::new()),
                    ],
                },
                &acct,
            );
            txs.push(tx);
        }

        let sched_in: Vec<(Address, &UnsignedTx)> =
            txs.iter().map(|t| (t.sender, t.tx())).collect();
        let (_seq_plan, seq_sched) = WaveSchedule::plan_and_schedule(
            sched_in.iter().copied(),
            std::iter::empty(),
            std::iter::empty(),
            crate::types::MAX_PARTICIPANTS.get() as usize,
            crate::evm::pubkey_words::<ed25519::PublicKey>(),
        );
        let (_par_plan, par_sched) = WaveSchedule::plan_and_schedule_parallel(
            &rayon,
            &sched_in,
            Vec::new(),
            Vec::new(),
            crate::types::MAX_PARTICIPANTS.get() as usize,
            crate::evm::pubkey_words::<ed25519::PublicKey>(),
        );
        assert_eq!(par_sched, seq_sched);
        assert!(
            par_sched.component_bins().is_some(),
            "expected connected-component bins for 8-hot-chain + 64-tail graph"
        );

        let block_ctx = BlockContext {
            chain_id: 13370,
            epoch: 0,
            number: 10,
            timestamp: 1_700_000_000,
            gas_limit: 300_000_000,
            base_fee: 1_000_000_000,
            beneficiary: Address::repeat_byte(0xfd),
            max_participants: crate::types::MAX_PARTICIPANTS.get() as usize,
        };
        let block_hashes = AHashMap::new();
        let seq_propose = execute_block_propose_scheduled::<Sha256, ed25519::PublicKey, _>(
            &Sequential,
            &block_ctx,
            &snapshot,
            StateDiff::default(),
            &block_hashes,
            &txs,
            &seq_sched,
        );
        let comp_propose = execute_block_propose_scheduled::<Sha256, ed25519::PublicKey, _>(
            &rayon,
            &block_ctx,
            &snapshot,
            StateDiff::default(),
            &block_hashes,
            &txs,
            &par_sched,
        );
        let comp_verify = execute_block_verify_scheduled::<Sha256, ed25519::PublicKey, _>(
            &rayon,
            &block_ctx,
            &snapshot,
            StateDiff::default(),
            &block_hashes,
            &txs,
            &par_sched,
        )
        .expect("component verify");

        assert_eq!(comp_propose.gas_used, seq_propose.gas_used);
        assert_eq!(comp_propose.receipts, seq_propose.receipts);
        assert_eq!(comp_propose.state_diff, seq_propose.state_diff);
        assert_eq!(comp_verify.gas_used, seq_propose.gas_used);
        assert_eq!(comp_verify.receipts, seq_propose.receipts);
        assert_eq!(comp_verify.state_diff, seq_propose.state_diff);

        // Tight block gas limit forces propose overflow fallback to canonical waves.
        let mut tight_ctx = block_ctx;
        tight_ctx.gas_limit = 1_500_000;
        let seq_tight = execute_block_propose_scheduled::<Sha256, ed25519::PublicKey, _>(
            &Sequential,
            &tight_ctx,
            &snapshot,
            StateDiff::default(),
            &block_hashes,
            &txs,
            &seq_sched,
        );
        let comp_tight = execute_block_propose_scheduled::<Sha256, ed25519::PublicKey, _>(
            &rayon,
            &tight_ctx,
            &snapshot,
            StateDiff::default(),
            &block_hashes,
            &txs,
            &par_sched,
        );
        assert_eq!(comp_tight.gas_used, seq_tight.gas_used);
        assert_eq!(comp_tight.receipts, seq_tight.receipts);
        assert_eq!(comp_tight.state_diff, seq_tight.state_diff);
    }
}
