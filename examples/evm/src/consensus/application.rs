//! `glue::stateful::Application<E>` implementation bridging Simplex + `marshal::coding` with
//! 3-QMDB authenticated state, `evm2` execution, and the non-blocking durable outbox.

use crate::{
    consensus::{FinalizedHeightTracker, SchemeBuilder},
    mempool::Mempool,
    metrics::EvmMetrics,
    node::{EvmConfig, EvmContext},
    outbox::OutboxSender,
    state::{
        EvmDatabases, EvmMerkleized, EvmReaders, EvmUnmerkleized, GenesisAccount, PreloadedDb,
        commit_diff_to_qmdb, load_misses_into_db, merge_genesis_and_diff, preload_from_batches,
        state_diff_from_accumulator,
    },
    types::{EvmBlock, FinalizedBlock, MAX_BLOCK_BODY_BYTES, QmdbRoots, StateDiff},
};
use ahash::AHashMap;
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use commonware_codec::Read;
use commonware_consensus::{
    Handoff,
    simplex::{marshal::ancestry::Ancestry, types::Context},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    Digestible as _, blake3,
    certificate::{ScopeCfg, Verifier},
};
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS, CanonicalReceipt, CwEvmTypes, CwTxEnvelope, EIP2935_HISTORY_ADDRESS,
    ExtraData, FeePolicy, StakingPolicy, VALIDATOR_PRECOMPILE_ADDRESS, build_evm,
    compute_merkle_root, compute_receipts_root, compute_state_root, eip1559_next_base_fee,
    header::{OsakaHeaderInput, build_osaka_header},
    tx::recover_eth_tx_sender,
};
use commonware_glue::stateful::{
    Application, ExecutionError, Finality, Input, Proposed,
    db::{DatabaseSet, Merkleized as _},
};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Metrics, Spawner};
use commonware_storage::Context as StorageContext;
use commonware_utils::sync::Mutex;
use evm2::{
    BlockStateAccumulator,
    env::BlockEnv,
    ethereum::TxEnvelope,
    evm::{AccountChangeRef, AccountInfo, DbRef, StateChangeSink as _},
};
use futures::StreamExt as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::UNIX_EPOCH,
};

/// Result of executing a block's transactions against a preloaded state snapshot.
struct BlockExecutionOutput {
    included_raws: Vec<Bytes>,
    included_senders: Vec<Address>,
    receipts: Vec<CanonicalReceipt>,
    diff: StateDiff,
    gas_used: u64,
    rejected_hashes: Vec<B256>,
    committed_nonces: Vec<((Address, u16), u64)>,
}

/// Maximum number of dynamic QMDB preload fixpoint rounds per block.
const MAX_PRELOAD_ROUNDS: usize = 64;

/// Cached execution output between `propose`/`process` and `capture`/`finalized`.
#[derive(Clone, Debug)]
pub struct CachedOutcome {
    receipts: Vec<CanonicalReceipt>,
    diff: StateDiff,
    committed_nonces: Vec<((Address, u16), u64)>,
}

/// Core `glue::stateful::Application<E>` implementation for `commonware-evm`.
pub struct EvmApplication<E, SB, Staking, S>
where
    E: StorageContext + Spawner + Clock + Metrics,
    SB: SchemeBuilder,
    Staking: StakingPolicy<SB::PublicKey>,
    S: Strategy,
{
    config: Arc<EvmConfig<SB::PublicKey>>,
    genesis_alloc: Arc<BTreeMap<Address, GenesisAccount>>,
    staking: Staking,
    fee_policy: FeePolicy,
    mempool: Arc<Mempool>,
    outbox: OutboxSender,
    finalized_height: FinalizedHeightTracker,
    metrics: EvmMetrics,
    strategy: S,
    cached_outcomes: Arc<Mutex<AHashMap<blake3::Digest, CachedOutcome>>>,
    recent_eth_hashes: Arc<Mutex<BTreeMap<u64, B256>>>,
    _marker: std::marker::PhantomData<(E, SB)>,
}

impl<E, SB, Staking, S> Clone for EvmApplication<E, SB, Staking, S>
where
    E: StorageContext + Spawner + Clock + Metrics,
    SB: SchemeBuilder,
    Staking: StakingPolicy<SB::PublicKey>,
    S: Strategy,
{
    fn clone(&self) -> Self {
        Self {
            config: Arc::clone(&self.config),
            genesis_alloc: Arc::clone(&self.genesis_alloc),
            staking: self.staking.clone(),
            fee_policy: self.fee_policy,
            mempool: Arc::clone(&self.mempool),
            outbox: self.outbox.clone(),
            finalized_height: self.finalized_height.clone(),
            metrics: self.metrics.clone(),
            strategy: self.strategy.clone(),
            cached_outcomes: Arc::clone(&self.cached_outcomes),
            recent_eth_hashes: Arc::clone(&self.recent_eth_hashes),
            _marker: std::marker::PhantomData,
        }
    }
}

impl<E, SB, Staking, S> EvmApplication<E, SB, Staking, S>
where
    E: StorageContext + Spawner + Clock + Metrics,
    SB: SchemeBuilder,
    Staking: StakingPolicy<SB::PublicKey>,
    S: Strategy,
{
    /// Creates a new [`EvmApplication`] instance.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: EvmConfig<SB::PublicKey>,
        genesis_alloc: BTreeMap<Address, GenesisAccount>,
        staking: Staking,
        fee_policy: FeePolicy,
        mempool: Arc<Mempool>,
        outbox: OutboxSender,
        finalized_height: FinalizedHeightTracker,
        metrics: EvmMetrics,
        strategy: S,
    ) -> Self {
        Self {
            config: Arc::new(config),
            genesis_alloc: Arc::new(genesis_alloc),
            staking,
            fee_policy,
            mempool,
            outbox,
            finalized_height,
            metrics,
            strategy,
            cached_outcomes: Arc::new(Mutex::new(AHashMap::new())),
            recent_eth_hashes: Arc::new(Mutex::new(BTreeMap::new())),
            _marker: std::marker::PhantomData,
        }
    }

    /// Returns the deterministic genesis allocation (including system accounts and EIP-2935).
    pub fn genesis_alloc(&self) -> &BTreeMap<Address, GenesisAccount> {
        &self.genesis_alloc
    }

    fn recent_hashes_map(&self) -> AHashMap<u64, B256> {
        let guard = self.recent_eth_hashes.lock();
        guard.iter().map(|(&h, &hash)| (h, hash)).collect()
    }

    fn record_eth_hash(&self, height: u64, hash: B256) {
        let mut guard = self.recent_eth_hashes.lock();
        guard.insert(height, hash);
        while guard.len() > 260 {
            let oldest = *guard.keys().next().expect("non-empty");
            guard.remove(&oldest);
        }
    }

    /// Decodes a standard EIP-2718 raw transaction into `evm2`'s [`TxEnvelope`].
    fn decode_eth_tx(
        raw: &Bytes,
        sender: Address,
    ) -> Result<Recovered<CwTxEnvelope>, ExecutionError> {
        let mut slice = raw.as_ref();
        let envelope = alloy_consensus::TxEnvelope::decode_2718(&mut slice)
            .map_err(|e| ExecutionError::Invalid(format!("tx decode failed: {e}")))?;
        if !slice.is_empty() {
            return Err(ExecutionError::Invalid("trailing tx bytes".into()));
        }
        let evm_tx = match envelope {
            alloy_consensus::TxEnvelope::Legacy(s) => TxEnvelope::Legacy(s.into_parts().0),
            alloy_consensus::TxEnvelope::Eip2930(s) => TxEnvelope::Eip2930(s.into_parts().0),
            alloy_consensus::TxEnvelope::Eip1559(s) => TxEnvelope::Eip1559(s.into_parts().0),
            alloy_consensus::TxEnvelope::Eip4844(s) => TxEnvelope::Eip4844(s.into_parts().0),
            alloy_consensus::TxEnvelope::Eip7702(s) => TxEnvelope::Eip7702(s.into_parts().0.into()),
        };
        Ok(Recovered::new_unchecked(
            CwTxEnvelope::Ethereum(evm_tx),
            sender,
        ))
    }

    /// Collects the set of addresses & storage slots to preload for `txs`.
    fn collect_preload_keys(
        &self,
        txs: &[(Bytes, Address)],
        beneficiary: Address,
    ) -> (Vec<Address>, Vec<(Address, U256)>) {
        let mut addrs: BTreeSet<Address> = BTreeSet::new();
        let mut slots: BTreeSet<(Address, U256)> = BTreeSet::new();

        addrs.insert(EIP2935_HISTORY_ADDRESS);
        addrs.insert(VALIDATOR_PRECOMPILE_ADDRESS);
        addrs.insert(ACCOUNT_MANAGER_ADDRESS);
        if let Some(recipient) = self.fee_policy.tip_recipient(beneficiary) {
            addrs.insert(recipient);
        }
        for addr in self.staking.system_accounts() {
            addrs.insert(addr);
        }

        for (raw, sender) in txs {
            addrs.insert(*sender);
            let mut slice = raw.as_ref();
            if let Ok(env) = alloy_consensus::TxEnvelope::decode_2718(&mut slice) {
                if let Some(to) = env.to() {
                    addrs.insert(to);
                }
                if let Some(al) = env.access_list() {
                    for item in al.iter() {
                        addrs.insert(item.address);
                        for &slot in &item.storage_keys {
                            slots.insert((item.address, U256::from_be_bytes(slot.0)));
                        }
                    }
                }
            }
        }
        (addrs.into_iter().collect(), slots.into_iter().collect())
    }

    /// Cryptographically verifies that every transaction in `block` recovers to the claimed
    /// sender in `senders` and matches this chain's `chain_id` (when replay-protected).
    fn verify_block_senders(
        &self,
        transactions: &[Bytes],
        senders: &[Address],
    ) -> Result<(), ExecutionError> {
        if transactions.len() != senders.len() {
            return Err(ExecutionError::Invalid("tx/sender length mismatch".into()));
        }
        let chain_id = self.config.chain_id;
        let pairs: Vec<(&Bytes, Address)> =
            transactions.iter().zip(senders.iter().copied()).collect();
        let results: Vec<Result<(), ExecutionError>> =
            self.strategy.map_collect_vec(&pairs, |&(raw, claimed)| {
                let mut slice = raw.as_ref();
                let envelope = alloy_consensus::TxEnvelope::decode_2718(&mut slice)
                    .map_err(|e| ExecutionError::Invalid(format!("tx decode failed: {e}")))?;
                if !slice.is_empty() {
                    return Err(ExecutionError::Invalid("trailing tx bytes".into()));
                }
                if let Some(tx_cid) = envelope.chain_id()
                    && tx_cid != chain_id
                {
                    return Err(ExecutionError::Invalid(format!(
                        "chain_id mismatch: expected {chain_id}, got {tx_cid}"
                    )));
                }
                let recovered = recover_eth_tx_sender(&envelope).map_err(|e| {
                    ExecutionError::Invalid(format!("signature recovery failed: {e}"))
                })?;
                if recovered != claimed {
                    return Err(ExecutionError::Invalid(format!(
                        "sender mismatch: claimed {claimed}, recovered {recovered}"
                    )));
                }
                Ok(())
            });
        for res in results {
            res?;
        }
        Ok(())
    }

    /// Executes `txs` against QMDB `batches` using a runtime-agnostic batched fixpoint preload
    /// loop so arbitrary dynamic contract calls and storage reads always observe exact QMDB state.
    #[allow(clippy::too_many_arguments)]
    async fn execute_with_preload(
        &self,
        batches: &EvmUnmerkleized<E, S>,
        height: u64,
        parent_eth_hash: B256,
        timestamp: u64,
        gas_limit: u64,
        base_fee: u64,
        beneficiary: Address,
        epoch: u64,
        txs: &[(Bytes, Address)],
        drop_invalid: bool,
    ) -> Result<BlockExecutionOutput, ExecutionError> {
        let mut block_hashes = self.recent_hashes_map();
        if height > 0 {
            block_hashes.insert(height - 1, parent_eth_hash);
        }
        let mut preloaded = if height == 1 && !self.genesis_alloc.is_empty() {
            PreloadedDb::from_genesis_alloc(&self.genesis_alloc, block_hashes)
        } else {
            let (addrs, slots) = self.collect_preload_keys(txs, beneficiary);
            preload_from_batches(batches, &addrs, &slots, &[], block_hashes).await?
        };

        for _round in 0..MAX_PRELOAD_ROUNDS {
            let _ = preloaded.take_misses();
            let output = self.execute_txs(
                &preloaded,
                height,
                parent_eth_hash,
                timestamp,
                gas_limit,
                base_fee,
                beneficiary,
                epoch,
                txs,
                drop_invalid,
            );
            let misses = preloaded.take_misses();
            if misses.is_empty() {
                return output;
            }
            load_misses_into_db(batches, &mut preloaded, &misses).await?;
        }

        Err(ExecutionError::Invalid(
            "exceeded maximum dynamic state preload rounds".into(),
        ))
    }

    /// Executes a batch of transactions sequentially against `preloaded`, returning receipts,
    /// deduplicated [`StateDiff`], total gas used, and committed nonces.
    #[allow(clippy::too_many_arguments)]
    fn execute_txs(
        &self,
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
    ) -> Result<BlockExecutionOutput, ExecutionError> {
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
            self.config.chain_id,
            block_env,
            DbRef::new(Arc::new(preloaded.clone())),
            self.staking.precompiles(),
        );
        let mut accumulator = BlockStateAccumulator::new();
        let mut extra_key_blobs: Vec<(B256, Bytes)> = Vec::new();

        // Pre-block EIP-2935 system call.
        if height > 0 {
            let sys_tx = evm2::evm::SystemTx::new(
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
            let recovered = match Self::decode_eth_tx(raw, *sender) {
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

            let outcome = {
                match evm.transact(&recovered) {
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
                }
            };
            let tx_gas = outcome.tx_gas_used();
            extra_key_blobs.extend(outcome.ext.new_key_blobs.iter().cloned());
            total_priority_fee = total_priority_fee.saturating_add(outcome.ext.priority_fee);
            cumulative_gas = cumulative_gas.saturating_add(tx_gas);
            let status = outcome.is_success();
            let logs = outcome.logs;
            receipts.push(CanonicalReceipt::new(tx_type, status, cumulative_gas, logs));
            included_raws.push(raw.clone());
            included_senders.push(*sender);

            if let Ok(Some(info)) = evm.read_account_info(sender) {
                committed_nonces.insert((*sender, 0), info.nonce);
            }
        }

        // End-of-block staking hook (deterministic inside block execution).
        self.staking
            .on_block_end(epoch, height, &mut evm)
            .map_err(|e| ExecutionError::Invalid(format!("on_block_end failed: {e}")))?;

        // Single end-of-block priority tip credit (eliminates intra-block coinbase WAW).
        if !total_priority_fee.is_zero()
            && let Some(recipient) = self.fee_policy.tip_recipient(beneficiary)
        {
            let original = evm
                .read_account_info(&recipient)
                .map_err(|e| ExecutionError::Invalid(format!("coinbase read failed: {e}")))?;
            let mut current = original.clone().unwrap_or_else(AccountInfo::default);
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

        let diff = state_diff_from_accumulator(&accumulator, &extra_key_blobs);
        Ok(BlockExecutionOutput {
            included_raws,
            included_senders,
            receipts,
            diff,
            gas_used: cumulative_gas,
            rejected_hashes,
            committed_nonces: committed_nonces.into_iter().collect(),
        })
    }
}

impl<E, SB, Staking, S> Application<E> for EvmApplication<E, SB, Staking, S>
where
    E: StorageContext + Spawner + Clock + Metrics,
    SB: SchemeBuilder,
    <SB::Scheme as Verifier>::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
    Staking: StakingPolicy<SB::PublicKey>,
    S: Strategy,
{
    type Verifier = SB::Scheme;
    type Context = EvmContext<SB::PublicKey>;
    type Block = EvmBlock<SB::PublicKey, blake3::Digest>;
    type Databases = EvmDatabases<E, S>;
    type Captured = Option<CachedOutcome>;
    type Provider = ();
    type Input = ();

    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<E>>::SyncTargets {
        (
            block.accounts_target.clone(),
            block.storage_target.clone(),
            block.code_target.clone(),
        )
    }

    async fn genesis(&mut self) -> Self::Block {
        let (acc_target, stor_target, code_target) =
            <EvmDatabases<E, S> as DatabaseSet<E>>::initial_sync_targets();
        let state_root = compute_state_root(
            B256::from_slice(acc_target.root.as_ref()),
            B256::from_slice(stor_target.root.as_ref()),
            B256::from_slice(code_target.root.as_ref()),
        );
        let header = build_osaka_header(OsakaHeaderInput {
            parent_hash: B256::ZERO,
            beneficiary: self.config.beneficiary,
            state_root,
            transactions_root: compute_merkle_root(&[]),
            receipts_root: compute_merkle_root(&[]),
            logs_bloom: alloy_primitives::Bloom::ZERO,
            number: 0,
            gas_limit: self.config.block_gas_limit,
            gas_used: 0,
            timestamp: self.config.genesis_timestamp,
            base_fee_per_gas: self.config.min_base_fee,
            extra_data: ExtraData::new(0, 0),
        });
        let eth_hash = header.hash_slow();
        self.record_eth_hash(0, eth_hash);

        let zero_digest = blake3::Digest::from([0u8; 32]);
        let genesis_leader = self
            .config
            .initial_validators
            .iter()
            .next()
            .expect("non-empty initial validators")
            .clone();
        EvmBlock {
            context: Context {
                round: Round::new(Epoch::zero(), View::zero()),
                leader: genesis_leader,
                parent: (View::zero(), zero_digest),
            },
            parent: zero_digest,
            header,
            transactions: Vec::new(),
            senders: Vec::new(),
            bal_bytes: Bytes::new(),
            accounts_root: acc_target.root,
            storage_root: stor_target.root,
            accounts_target: acc_target,
            storage_target: stor_target,
            code_target,
        }
    }

    async fn prepare(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: EvmUnmerkleized<E, S>,
        input: Input<Self::Input, Self::Provider>,
    ) -> Result<Handoff<Proposed<Self, E>>, ExecutionError> {
        let proposed =
            <Self as Application<E>>::propose(self, context, ancestry, batches, input).await?;
        Ok(proposed.map_or(Handoff::Wait, Handoff::Stage))
    }

    async fn propose(
        &mut self,
        (env, consensus_ctx): (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
        batches: EvmUnmerkleized<E, S>,
        _input: Input<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, E>>, ExecutionError> {
        let Some(parent_digested) = ancestry.next().await else {
            return Ok(None);
        };
        let parent_digest = parent_digested.digest();
        let parent = parent_digested.inner();
        let parent_eth_hash = parent.eth_hash();
        let height = parent.number().saturating_add(1);
        let base_fee = eip1559_next_base_fee(&parent.header, self.config.min_base_fee);
        let now_secs = env
            .current()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let timestamp = now_secs.max(parent.header.timestamp.saturating_add(1));
        let epoch = consensus_ctx.round.epoch().get();
        let view = consensus_ctx.round.view().get();

        // Select candidate transactions from mempool.
        let candidates = self.mempool.select_for_block(
            self.config.max_block_txs,
            self.config.block_gas_limit,
            MAX_BLOCK_BODY_BYTES,
            base_fee,
        );
        let candidate_pairs: Vec<(Bytes, Address)> = candidates
            .iter()
            .map(|tx| (tx.raw.clone(), tx.sender))
            .collect();

        let output = self
            .execute_with_preload(
                &batches,
                height,
                parent_eth_hash,
                timestamp,
                self.config.block_gas_limit,
                base_fee,
                self.config.beneficiary,
                epoch,
                &candidate_pairs,
                true,
            )
            .await?;
        self.mempool.evict_hashes(&output.rejected_hashes);

        let diff = if height == 1 && !self.genesis_alloc.is_empty() {
            merge_genesis_and_diff(&self.genesis_alloc, &output.diff)
        } else {
            output.diff
        };
        let (acc_m, stor_m, code_m) = commit_diff_to_qmdb(&diff, batches).await?;
        let included_raws = output.included_raws;
        let included_senders = output.included_senders;
        let receipts = output.receipts;
        let gas_used = output.gas_used;
        let committed_nonces = output.committed_nonces;

        let accounts_root = acc_m.root();
        let storage_root = stor_m.root();
        let accounts_target = acc_m.target();
        let storage_target = stor_m.target();
        let code_target = code_m.target();

        let state_root = compute_state_root(
            B256::from_slice(accounts_root.as_ref()),
            B256::from_slice(storage_root.as_ref()),
            B256::from_slice(code_target.root.as_ref()),
        );
        let tx_hashes: Vec<B256> = included_raws.iter().map(keccak256).collect();
        let transactions_root = compute_merkle_root(&tx_hashes);
        let (logs_bloom, receipts_root) = compute_receipts_root(&receipts);

        let header = build_osaka_header(OsakaHeaderInput {
            parent_hash: parent_eth_hash,
            beneficiary: self.config.beneficiary,
            state_root,
            transactions_root,
            receipts_root,
            logs_bloom,
            number: height,
            gas_limit: self.config.block_gas_limit,
            gas_used,
            timestamp,
            base_fee_per_gas: base_fee,
            extra_data: ExtraData::new(epoch, view),
        });

        let block = EvmBlock {
            context: consensus_ctx,
            parent: parent_digest,
            header,
            transactions: included_raws,
            senders: included_senders,
            bal_bytes: Bytes::new(),
            accounts_root,
            storage_root,
            accounts_target,
            storage_target,
            code_target,
        };
        let digest = block.digest();
        self.cached_outcomes.lock().insert(
            digest,
            CachedOutcome {
                receipts,
                diff,
                committed_nonces,
            },
        );
        self.metrics.blocks_proposed.inc();

        Ok(Some(Proposed {
            block,
            merkleized: (acc_m, stor_m, code_m),
        }))
    }

    async fn process(
        &mut self,
        (_env, consensus_ctx): (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
        batches: EvmUnmerkleized<E, S>,
        _finality: Finality,
    ) -> Result<Option<EvmMerkleized<E, S>>, ExecutionError> {
        let Some(block_digested) = ancestry.next().await else {
            return Ok(None);
        };
        let Some(parent_digested) = ancestry.next().await else {
            return Ok(None);
        };
        let block_digest = block_digested.digest();
        let block = block_digested.inner();
        let parent = parent_digested.inner();

        if block.number() != parent.number().saturating_add(1) {
            return Err(ExecutionError::Invalid(
                "non-contiguous block height".into(),
            ));
        }
        if block.header.parent_hash != parent.eth_hash() {
            return Err(ExecutionError::Invalid("parent_hash mismatch".into()));
        }
        if block.header.timestamp <= parent.header.timestamp {
            return Err(ExecutionError::Invalid(
                "block timestamp must strictly advance".into(),
            ));
        }
        if block.header.gas_limit != self.config.block_gas_limit {
            return Err(ExecutionError::Invalid("gas_limit mismatch".into()));
        }
        if block.transactions.len() != block.senders.len() {
            return Err(ExecutionError::Invalid("tx/sender length mismatch".into()));
        }

        let expected_base_fee = eip1559_next_base_fee(&parent.header, self.config.min_base_fee);
        if block.header.base_fee_per_gas != Some(expected_base_fee) {
            return Err(ExecutionError::Invalid("base_fee_per_gas mismatch".into()));
        }
        let extra = ExtraData::decode(&block.header.extra_data)
            .map_err(|e| ExecutionError::Invalid(format!("invalid extra_data: {e}")))?;
        if extra.epoch != consensus_ctx.round.epoch().get() {
            return Err(ExecutionError::Invalid("extra_data epoch mismatch".into()));
        }

        self.verify_block_senders(&block.transactions, &block.senders)?;

        let tx_pairs: Vec<(Bytes, Address)> = block
            .transactions
            .iter()
            .cloned()
            .zip(block.senders.iter().copied())
            .collect();

        let output = self
            .execute_with_preload(
                &batches,
                block.number(),
                block.header.parent_hash,
                block.header.timestamp,
                block.header.gas_limit,
                expected_base_fee,
                block.header.beneficiary,
                extra.epoch,
                &tx_pairs,
                false,
            )
            .await?;

        let gas_used = output.gas_used;
        let receipts = output.receipts;
        let committed_nonces = output.committed_nonces;
        let diff = if block.number() == 1 && !self.genesis_alloc.is_empty() {
            merge_genesis_and_diff(&self.genesis_alloc, &output.diff)
        } else {
            output.diff
        };

        if gas_used != block.header.gas_used {
            return Err(ExecutionError::Invalid("gas_used mismatch".into()));
        }
        let (logs_bloom, receipts_root) = compute_receipts_root(&receipts);
        if logs_bloom != block.header.logs_bloom || receipts_root != block.header.receipts_root {
            return Err(ExecutionError::Invalid("receipts/bloom mismatch".into()));
        }
        let tx_hashes: Vec<B256> = block.transactions.iter().map(keccak256).collect();
        if compute_merkle_root(&tx_hashes) != block.header.transactions_root {
            return Err(ExecutionError::Invalid("transactions_root mismatch".into()));
        }

        let (acc_m, stor_m, code_m) = commit_diff_to_qmdb(&diff, batches).await?;
        // Critical for qmdb::current: Stateful checks only sync_targets (ops roots), so we MUST
        // explicitly verify canonical accounts_root and storage_root here.
        if acc_m.root() != block.accounts_root || stor_m.root() != block.storage_root {
            return Err(ExecutionError::Invalid(
                "QMDB canonical root mismatch".into(),
            ));
        }
        let expected_state_root = compute_state_root(
            B256::from_slice(acc_m.root().as_ref()),
            B256::from_slice(stor_m.root().as_ref()),
            B256::from_slice(code_m.target().root.as_ref()),
        );
        if expected_state_root != block.header.state_root {
            return Err(ExecutionError::Invalid("state_root mismatch".into()));
        }

        self.cached_outcomes.lock().insert(
            block_digest,
            CachedOutcome {
                receipts,
                diff,
                committed_nonces,
            },
        );
        self.metrics.blocks_verified.inc();

        Ok(Some((acc_m, stor_m, code_m)))
    }

    async fn capture(
        &mut self,
        _context: (E, Self::Context),
        block: &Self::Block,
        _batches: &EvmMerkleized<E, S>,
        _readers: EvmReaders<E, S>,
    ) -> Self::Captured {
        self.cached_outcomes.lock().remove(&block.digest())
    }

    async fn finalized(
        &mut self,
        _context: (E, Self::Context),
        block: &Self::Block,
        captured: Self::Captured,
        _readers: EvmReaders<E, S>,
    ) {
        let height = block.number();
        let eth_hash = block.eth_hash();
        self.record_eth_hash(height, eth_hash);
        self.finalized_height.advance(height);

        let next_base_fee = eip1559_next_base_fee(&block.header, self.config.min_base_fee);
        self.mempool.set_base_fee(next_base_fee);

        let (receipts, diff, committed_nonces) = match captured {
            Some(outcome) => (outcome.receipts, outcome.diff, outcome.committed_nonces),
            None => (Vec::new(), StateDiff::default(), Vec::new()),
        };

        if !committed_nonces.is_empty() {
            self.mempool.prune_nonces(&committed_nonces);
        }

        let extra = ExtraData::decode(&block.header.extra_data).unwrap_or_default();
        let finalized = Arc::new(FinalizedBlock {
            header: block.header.clone(),
            hash: eth_hash,
            transactions: block.transactions.clone(),
            senders: block.senders.clone(),
            receipts,
            diff,
            qmdb_roots: QmdbRoots {
                accounts_root: block.accounts_root,
                storage_root: block.storage_root,
                accounts_target: block.accounts_target.clone(),
                storage_target: block.storage_target.clone(),
                code_target: block.code_target.clone(),
            },
            epoch: extra.epoch,
            view: extra.view,
        });

        // Non-blocking append into outbox (NEVER awaits network I/O inside finalized()).
        self.outbox.push_block(finalized);

        self.metrics.blocks_finalized.inc();
        self.metrics
            .txs_finalized
            .inc_by(block.transactions.len() as u64);
        self.metrics.gas_used_total.inc_by(block.header.gas_used);
        self.metrics.finalized_height.set(height as i64);
        self.metrics.mempool_txs.set(self.mempool.status().0 as i64);
        self.metrics
            .outbox_pending
            .set(self.outbox.pending() as i64);
    }
}
