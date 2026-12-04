//! `glue::stateful::Application` implementation combining QMDB pre-warming,
//! dependency-scheduled parallel `evm2` execution, and 3-QMDB merkleization.

use crate::{
    consensus::provider::{
        CachedExecution, EvmThresholdScheme, FinalizedBlockEvent, FinalizedHeightTracker,
        GenesisState, PendingExecutionCache,
    },
    evm::{BlockContext, VALIDATOR_PRECOMPILE_ADDRESS},
    mempool::{
        Mempool, ShardedNonceMap, VerifiedSigCache, mempool_shard_index,
        validate::{build_unchecked_block_tx_refs, validate_block_txs_batch_refs_cached},
    },
    metrics::EvmAppMetrics,
    parallel::{
        WaveSchedule, execute_block_propose_arcs, execute_block_propose_fast_eoa,
        execute_block_verify_fast_eoa, execute_block_verify_refs,
    },
    state::{EvmDatabases, EvmMerkleized, EvmUnmerkleized, PrewarmedBatches, StateDiff},
    types::{
        Block, DEFAULT_BLOCKS_PER_EPOCH, DEFAULT_TERM_LENGTH, Header, MAX_BLOCK_BODY_BYTES,
        MAX_BLOCK_TXS, MAX_PARTICIPANTS, MAX_TIMESTAMP_STEP_SECS, VerifiedTxRef, derive_address,
        max_validators_for_epoch, receipts_root_compact_eoa_chunks_parallel,
        receipts_root_parallel, txs_root_from_hashes,
    },
};
use ahash::AHashMap;
use alloy_primitives::{Address, B256};
use commonware_coding::Scheme as CodingScheme;
use commonware_consensus::{
    Heightable as _,
    marshal::ancestry::Ancestry,
    simplex::types::Context,
    types::{Epoch, Height, TermLength, coding::Commitment},
};
use commonware_cryptography::{
    BatchVerifier, Digestible as _, Hasher, Signer,
    bls12381::primitives::variant::{MinSig, Variant},
};
use commonware_glue::{
    dkg::{network::Directory, reshare::Input as ReshareInput},
    stateful::{
        Application, Finality, Input, Proposed,
        db::{DatabaseSet, Merkleized as _},
    },
};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Spawner};
use commonware_storage::Context as StorageContext;
use commonware_utils::{
    channel::{mpsc, oneshot},
    sequence::Unit,
};
use futures::StreamExt as _;
use rand_core::CryptoRng;
use std::{
    marker::PhantomData,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};
use tracing::{Instrument as _, debug, info_span, warn};

/// Stateful EVM application driven by `glue::stateful`, `glue::dkg`, and
/// erasure-coded Simplex.
fn elapsed_secs(clock: &impl Clock, start: std::time::SystemTime) -> f64 {
    clock
        .current()
        .duration_since(start)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Finalized block event paired with a durability acknowledgement channel.
pub type IndexerDelivery<H, P, CS, V = MinSig, Dir = Unit> =
    (FinalizedBlockEvent<H, P, CS, V, Dir>, oneshot::Sender<()>);

/// Bounded channel sender delivering finalized blocks to the Secondary Indexer.
pub type FinalizedEventSender<H, P, CS, V = MinSig, Dir = Unit> =
    mpsc::Sender<IndexerDelivery<H, P, CS, V, Dir>>;

pub struct EvmApplication<
    E,
    H: Hasher,
    C: Signer,
    CS: CodingScheme,
    S: Strategy,
    V: Variant = MinSig,
    Dir: Directory<C::PublicKey> = Unit,
> {
    genesis_block: Block<H, C::PublicKey, CS, V, Dir>,
    genesis_state: GenesisState<C::PublicKey>,
    blocks_per_epoch: NonZeroU64,
    term_length: TermLength,
    empty_block_delay: Duration,
    strategy: S,
    finalized_tracker: FinalizedHeightTracker,
    execution_cache: PendingExecutionCache<H>,
    /// Optional closed local mempool pruned when blocks finalize.
    mempool: Option<Mempool<H, C::PublicKey>>,
    /// Bounded cache of verified transaction digests shared with mempool (when present).
    sig_cache: Arc<VerifiedSigCache<H, C::PublicKey>>,
    /// Optional finalized-block stream consumed by the Secondary Indexer node.
    indexer_tx: Option<FinalizedEventSender<H, C::PublicKey, CS, V, Dir>>,
    metrics: EvmAppMetrics,
    _marker: PhantomData<(E, C)>,
}

impl<E, H, C, CS, S, V, Dir> Clone for EvmApplication<E, H, C, CS, S, V, Dir>
where
    H: Hasher,
    C: Signer,
    CS: CodingScheme,
    S: Strategy,
    V: Variant,
    Dir: Directory<C::PublicKey>,
{
    fn clone(&self) -> Self {
        Self {
            genesis_block: self.genesis_block.clone(),
            genesis_state: self.genesis_state.clone(),
            blocks_per_epoch: self.blocks_per_epoch,
            term_length: self.term_length,
            empty_block_delay: self.empty_block_delay,
            strategy: self.strategy.clone(),
            finalized_tracker: self.finalized_tracker.clone(),
            execution_cache: self.execution_cache.clone(),
            mempool: self.mempool.clone(),
            sig_cache: Arc::clone(&self.sig_cache),
            indexer_tx: self.indexer_tx.clone(),
            metrics: self.metrics.clone(),
            _marker: PhantomData,
        }
    }
}

impl<E, H, C, CS, S, V, Dir> EvmApplication<E, H, C, CS, S, V, Dir>
where
    E: Spawner + StorageContext,
    H: Hasher,
    C: Signer,
    CS: CodingScheme,
    S: Strategy,
    V: Variant,
    Dir: Directory<C::PublicKey>,
{
    /// Creates a new [`EvmApplication`] instance with unregistered default metrics.
    pub fn new(
        genesis_block: Block<H, C::PublicKey, CS, V, Dir>,
        genesis_state: GenesisState<C::PublicKey>,
        strategy: S,
        finalized_tracker: FinalizedHeightTracker,
        mempool: Option<Mempool<H, C::PublicKey>>,
        indexer_tx: Option<FinalizedEventSender<H, C::PublicKey, CS, V, Dir>>,
    ) -> Self {
        Self::with_metrics(
            genesis_block,
            genesis_state,
            DEFAULT_BLOCKS_PER_EPOCH,
            strategy,
            finalized_tracker,
            mempool,
            indexer_tx,
            EvmAppMetrics::default(),
        )
    }

    /// Creates a new [`EvmApplication`] wired to registered Prometheus [`EvmAppMetrics`].
    #[allow(clippy::too_many_arguments)]
    pub fn with_metrics(
        genesis_block: Block<H, C::PublicKey, CS, V, Dir>,
        genesis_state: GenesisState<C::PublicKey>,
        blocks_per_epoch: NonZeroU64,
        strategy: S,
        finalized_tracker: FinalizedHeightTracker,
        mempool: Option<Mempool<H, C::PublicKey>>,
        indexer_tx: Option<FinalizedEventSender<H, C::PublicKey, CS, V, Dir>>,
        metrics: EvmAppMetrics,
    ) -> Self {
        Self {
            genesis_block,
            genesis_state,
            blocks_per_epoch,
            term_length: DEFAULT_TERM_LENGTH,
            empty_block_delay: Duration::ZERO,
            strategy,
            finalized_tracker,
            execution_cache: PendingExecutionCache::default(),
            sig_cache: mempool
                .as_ref()
                .map(Mempool::verified_sig_cache)
                .unwrap_or_else(|| Arc::new(VerifiedSigCache::new())),
            mempool,
            indexer_tx,
            metrics,
            _marker: PhantomData,
        }
    }

    /// Sets the stable-leader term length used to compute the on-chain
    /// validator-set cap for the epoch's DKG inclusion window.
    pub const fn with_term_length(mut self, term_length: TermLength) -> Self {
        self.term_length = term_length;
        self
    }

    /// Sets an optional pacing delay applied only when proposing an empty block
    /// after height 1, preventing idle clusters from flooding empty blocks while
    /// adding zero latency when transactions are pending.
    pub const fn with_empty_block_delay(mut self, delay: Duration) -> Self {
        self.empty_block_delay = delay;
        self
    }

    fn make_block_ctx(
        &self,
        epoch: Epoch,
        height: Height,
        timestamp: u64,
        leader: &C::PublicKey,
    ) -> BlockContext {
        BlockContext {
            chain_id: self.genesis_state.chain_id,
            epoch: epoch.get(),
            number: height.get(),
            timestamp,
            gas_limit: self.genesis_state.block_gas_limit,
            base_fee: self.genesis_state.base_fee,
            beneficiary: derive_address::<H, C::PublicKey>(leader),
            max_participants: max_validators_for_epoch(
                self.blocks_per_epoch.get(),
                self.term_length.get(),
            ),
        }
    }

    fn initial_seed_for_height(
        &self,
        height: Height,
    ) -> (
        StateDiff,
        Vec<Address>,
        Vec<(Address, alloy_primitives::U256)>,
    ) {
        if height == Height::new(1) {
            (
                self.genesis_state.to_state_diff(),
                self.genesis_state.seed_accounts(),
                self.genesis_state.seed_storage(),
            )
        } else {
            (StateDiff::default(), Vec::new(), Vec::new())
        }
    }

    async fn execute_and_merkleize_verify(
        &self,
        runtime_ctx: &E,
        block: &Block<H, C::PublicKey, CS, V, Dir>,
        batches: EvmUnmerkleized<E, H, S>,
        verified_txs: &[VerifiedTxRef<'_, H, C::PublicKey>],
    ) -> Option<(EvmMerkleized<E, H, S>, H::Digest, CachedExecution<H>, u64)> {
        let height_u64 = block.height().get();
        let tx_count = verified_txs.len();
        let need_full = self.indexer_tx.is_some();
        let (initial_overlay, seed_accs, seed_stos) = self.initial_seed_for_height(block.height());
        let sched_start = runtime_ctx.current();
        let (plan, schedule) = info_span!(
            "evm.plan_and_schedule",
            height = height_u64,
            tx_count = tx_count
        )
        .in_scope(|| {
            let sched_inputs: Vec<(Address, &crate::types::UnsignedTx)> =
                verified_txs.iter().map(|tx| (tx.sender, tx.tx())).collect();
            WaveSchedule::plan_and_schedule_parallel(
                &self.strategy,
                &sched_inputs,
                seed_accs,
                seed_stos,
                MAX_PARTICIPANTS.get() as usize,
            )
        });
        self.metrics
            .schedule_duration
            .observe(elapsed_secs(runtime_ctx, sched_start));
        let ro_keys = plan.read_only_accounts.len() + plan.read_only_storage.len();
        let rw_keys = plan.writable_accounts.len() + plan.writable_storage.len();
        let prewarm_start = runtime_ctx.current();
        let mut prewarmed =
            PrewarmedBatches::prewarm_with_runtime(&self.strategy, runtime_ctx, batches, &plan)
                .instrument(info_span!(
                    "evm.prewarm",
                    height = height_u64,
                    ro_keys = ro_keys,
                    rw_keys = rw_keys
                ))
                .await
                .expect("QMDB prewarm failed");
        self.metrics
            .prewarm_duration
            .observe(elapsed_secs(runtime_ctx, prewarm_start));
        self.metrics.prewarm_ro_keys.inc_by(ro_keys as u64);
        self.metrics.prewarm_rw_staged_keys.inc_by(rw_keys as u64);
        self.metrics
            .prewarm_bytecodes
            .inc_by(prewarmed.snapshot.bytecodes.len() as u64);
        let block_ctx = self.make_block_ctx(
            block.header.context.round.epoch(),
            block.height(),
            block.header.timestamp,
            &block.header.context.leader,
        );

        let fast_result = if let (Some(rw_acc_vals), Some(eoa_slots)) = (
            prewarmed.fast_eoa_accounts(),
            plan.eoa_fast_slots.as_deref(),
        ) {
            let exec_start = runtime_ctx.current();
            let res = info_span!(
                "evm.execute",
                height = height_u64,
                tx_count = tx_count,
                waves = 1usize,
                mode = "verify_fast_eoa"
            )
            .in_scope(|| {
                execute_block_verify_fast_eoa::<H, C::PublicKey, S>(
                    &self.strategy,
                    &block_ctx,
                    rw_acc_vals,
                    eoa_slots,
                    verified_txs,
                    need_full,
                    prewarmed.writable_account_addrs(),
                )
            });
            if res.is_some() {
                self.metrics
                    .execute_duration
                    .observe(elapsed_secs(runtime_ctx, exec_start));
                self.metrics.waves_per_block.observe(1.0);
                self.metrics.wave_parallelism.observe(tx_count as f64);
            }
            res
        } else {
            None
        };

        if let Some(fast) = fast_result {
            let merk_start = runtime_ctx.current();
            let acc_slot_count = fast.acc_slots.len();
            let receipts = fast.receipts;
            let compact_receipt_chunks = fast.compact_receipt_chunks;
            let compact_receipt_count = fast.compact_receipt_count;
            let state_diff = fast.state_diff;
            let gas_used = fast.gas_used;
            let comm_strategy = self.strategy.clone();
            let comm_handle =
                runtime_ctx
                    .child("verify_commitments")
                    .shared(true)
                    .spawn(move |_| async move {
                        info_span!(
                            "evm.verify_commitments",
                            height = height_u64,
                            tx_count = tx_count
                        )
                        .in_scope(|| {
                            if need_full {
                                let root =
                                    receipts_root_parallel::<H, S>(&comm_strategy, &receipts);
                                let ok_count = receipts.len() as u64;
                                (root, ok_count, 0u64, Some(receipts))
                            } else {
                                let root = receipts_root_compact_eoa_chunks_parallel::<H, S>(
                                    &comm_strategy,
                                    &compact_receipt_chunks,
                                    compact_receipt_count,
                                );
                                let ok_count = compact_receipt_count as u64;
                                (root, ok_count, 0u64, None)
                            }
                        })
                    });
            let (merk_res, comm_res) = futures::join!(
                prewarmed
                    .merkleize_direct_account_slots(fast.acc_slots)
                    .instrument(info_span!(
                        "evm.merkleize",
                        height = height_u64,
                        accounts = acc_slot_count,
                        storage = 0usize
                    )),
                comm_handle
            );
            let merkleized = merk_res.expect("QMDB merkleize failed");
            let (computed_receipts_root, ok_count, reverted_count, retained_receipts) =
                comm_res.expect("verify commitment task panicked");
            self.metrics
                .merkleize_duration
                .observe(elapsed_secs(runtime_ctx, merk_start));
            self.metrics.blocks_verified.inc();
            let cached = CachedExecution {
                ok_count,
                reverted_count,
                precompile_mutated: false,
                committed_nonces: Vec::new(),
                full: retained_receipts.map(|r| (r, state_diff)),
            };
            return Some((merkleized, computed_receipts_root, cached, gas_used));
        }

        prewarmed.ensure_snapshot_materialized();
        let block_hashes = AHashMap::<u64, B256>::new();
        let waves = schedule.num_waves();
        let exec_start = runtime_ctx.current();
        let verify_mode = if schedule.component_bins().is_some() {
            "verify_components"
        } else {
            "verify"
        };
        let output = info_span!(
            "evm.execute",
            height = height_u64,
            tx_count = tx_count,
            waves = waves,
            mode = verify_mode
        )
        .in_scope(|| {
            execute_block_verify_refs::<H, C::PublicKey, S>(
                &self.strategy,
                &block_ctx,
                &prewarmed.snapshot,
                initial_overlay,
                &block_hashes,
                verified_txs,
                &schedule,
            )
        })?;
        self.metrics
            .execute_duration
            .observe(elapsed_secs(runtime_ctx, exec_start));
        self.metrics
            .waves_per_block
            .observe(output.wave_count as f64);
        for &w in &output.wave_sizes {
            self.metrics.wave_parallelism.observe(w as f64);
        }
        let precompile_mutated = height_u64 > 1
            && output
                .state_diff
                .storage
                .keys()
                .any(|(addr, _)| *addr == VALIDATOR_PRECOMPILE_ADDRESS);
        let receipts = output.receipts;
        let state_diff = output.state_diff;
        let gas_used = output.gas_used;
        let merk_start = runtime_ctx.current();
        let comm_strategy = self.strategy.clone();
        let comm_handle =
            runtime_ctx
                .child("verify_commitments")
                .shared(true)
                .spawn(move |_| async move {
                    info_span!(
                        "evm.verify_commitments",
                        height = height_u64,
                        tx_count = tx_count
                    )
                    .in_scope(|| {
                        let root = receipts_root_parallel::<H, S>(&comm_strategy, &receipts);
                        let mut ok = 0u64;
                        let mut rev = 0u64;
                        for r in &receipts {
                            match r.status {
                                crate::types::ReceiptStatus::Success => ok += 1,
                                crate::types::ReceiptStatus::Failure => rev += 1,
                            }
                        }
                        let retained = need_full.then_some(receipts);
                        (root, ok, rev, retained)
                    })
                });
        let (merk_res, comm_res) = futures::join!(
            prewarmed
                .merkleize_with_runtime(&self.strategy, runtime_ctx, &state_diff)
                .instrument(info_span!(
                    "evm.merkleize",
                    height = height_u64,
                    accounts = state_diff.accounts.len(),
                    storage = state_diff.storage.len()
                )),
            comm_handle
        );
        let merkleized = merk_res.expect("QMDB merkleize failed");
        let (computed_receipts_root, ok_count, reverted_count, retained_receipts) =
            comm_res.expect("verify commitment task panicked");
        self.metrics
            .merkleize_duration
            .observe(elapsed_secs(runtime_ctx, merk_start));
        self.metrics.blocks_verified.inc();
        let cached = CachedExecution {
            ok_count,
            reverted_count,
            precompile_mutated,
            committed_nonces: Vec::new(),
            full: retained_receipts.map(|r| (r, state_diff)),
        };
        Some((merkleized, computed_receipts_root, cached, gas_used))
    }
}

impl<E, H, C, CS, S, V, Dir> Application<E> for EvmApplication<E, H, C, CS, S, V, Dir>
where
    E: Spawner + StorageContext + CryptoRng,
    H: Hasher,
    C: Signer,
    C::PublicKey: BatchVerifier,
    CS: CodingScheme,
    S: Strategy,
    V: Variant,
    Dir: Directory<C::PublicKey>,
{
    type SigningScheme = EvmThresholdScheme<C::PublicKey, V>;
    type Context = Context<Commitment<Block<H, C::PublicKey, CS, V, Dir>, CS, H>, C::PublicKey>;
    type Block = Block<H, C::PublicKey, CS, V, Dir>;
    type Databases = EvmDatabases<E, H, S>;
    type Captured = Option<CachedExecution<H>>;
    type Provider = Mempool<H, C::PublicKey>;
    type Input = ReshareInput<(), V, C, Dir>;

    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<E>>::SyncTargets {
        (
            block.header.accounts_target.clone(),
            block.header.storage_target.clone(),
            block.header.code_target.clone(),
        )
    }

    async fn genesis(&mut self) -> Self::Block {
        self.genesis_block.clone()
    }

    async fn propose(
        &mut self,
        context: (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        input: Input<Self::Input, Self::Provider>,
    ) -> Option<Proposed<Self, E>> {
        let (runtime_ctx, consensus_ctx) = context;
        let parent = ancestry.next().await?;
        let height = parent.height().next();
        let height_u64 = height.get();
        let parent_digest = parent.digest();
        let min_nonce_layers = self
            .execution_cache
            .next_nonce_layers_sharded(&parent_digest);
        let mut candidate_arcs =
            info_span!("evm.mempool.select", height = height_u64).in_scope(|| {
                input.provider.select_for_block_after_sharded(
                    &self.strategy,
                    self.genesis_state.block_gas_limit,
                    MAX_BLOCK_TXS,
                    MAX_BLOCK_BODY_BYTES,
                    &min_nonce_layers,
                )
            });
        if candidate_arcs.is_empty()
            && parent.height() > Height::zero()
            && !self.empty_block_delay.is_zero()
        {
            runtime_ctx.sleep(self.empty_block_delay).await;
            let min_nonce_layers = self
                .execution_cache
                .next_nonce_layers_sharded(&parent_digest);
            candidate_arcs = info_span!("evm.mempool.select", height = height_u64).in_scope(|| {
                input.provider.select_for_block_after_sharded(
                    &self.strategy,
                    self.genesis_state.block_gas_limit,
                    MAX_BLOCK_TXS,
                    MAX_BLOCK_BODY_BYTES,
                    &min_nonce_layers,
                )
            });
        }
        let tx_count = candidate_arcs.len();

        let now_secs = runtime_ctx
            .current()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let parent_ts = parent.inner().header.timestamp;
        let timestamp = if parent.height() == Height::zero() {
            now_secs.max(parent_ts)
        } else {
            now_secs.clamp(parent_ts, parent_ts.saturating_add(MAX_TIMESTAMP_STEP_SECS))
        };

        // Fused single-pass access planning + wave scheduling prior to QMDB pre-warming.
        let (initial_overlay, seed_accs, seed_stos) = self.initial_seed_for_height(height);
        let sched_start = runtime_ctx.current();
        let (plan, schedule) = info_span!(
            "evm.plan_and_schedule",
            height = height_u64,
            tx_count = tx_count
        )
        .in_scope(|| {
            let sched_inputs: Vec<(Address, &crate::types::UnsignedTx)> = candidate_arcs
                .iter()
                .map(|tx| (tx.sender, tx.tx()))
                .collect();
            WaveSchedule::plan_and_schedule_parallel(
                &self.strategy,
                &sched_inputs,
                seed_accs,
                seed_stos,
                MAX_PARTICIPANTS.get() as usize,
            )
        });
        self.metrics
            .schedule_duration
            .observe(elapsed_secs(&runtime_ctx, sched_start));
        let ro_keys = plan.read_only_accounts.len() + plan.read_only_storage.len();
        let rw_keys = plan.writable_accounts.len() + plan.writable_storage.len();
        let need_full = self.indexer_tx.is_some();
        let prewarm_start = runtime_ctx.current();
        let mut prewarmed =
            PrewarmedBatches::prewarm_with_runtime(&self.strategy, &runtime_ctx, batches, &plan)
                .instrument(info_span!(
                    "evm.prewarm",
                    height = height_u64,
                    ro_keys = ro_keys,
                    rw_keys = rw_keys
                ))
                .await
                .expect("QMDB prewarm failed");
        self.metrics
            .prewarm_duration
            .observe(elapsed_secs(&runtime_ctx, prewarm_start));
        self.metrics.prewarm_ro_keys.inc_by(ro_keys as u64);
        self.metrics.prewarm_rw_staged_keys.inc_by(rw_keys as u64);
        self.metrics
            .prewarm_bytecodes
            .inc_by(prewarmed.snapshot.bytecodes.len() as u64);

        let block_ctx = self.make_block_ctx(
            consensus_ctx.round.epoch(),
            height,
            timestamp,
            &consensus_ctx.leader,
        );

        let fast_exec = if let (Some(rw_acc_vals), Some(eoa_slots)) = (
            prewarmed.fast_eoa_accounts(),
            plan.eoa_fast_slots.as_deref(),
        ) {
            let exec_start = runtime_ctx.current();
            let res = info_span!(
                "evm.execute",
                height = height_u64,
                tx_count = tx_count,
                waves = 1usize,
                mode = "propose_fast_eoa"
            )
            .in_scope(|| {
                execute_block_propose_fast_eoa::<H, C::PublicKey, S>(
                    &self.strategy,
                    &block_ctx,
                    rw_acc_vals,
                    eoa_slots,
                    &candidate_arcs,
                    need_full,
                    prewarmed.writable_account_addrs(),
                )
            });
            if res.is_some() {
                self.metrics
                    .execute_duration
                    .observe(elapsed_secs(&runtime_ctx, exec_start));
                self.metrics.waves_per_block.observe(1.0);
                self.metrics.wave_parallelism.observe(tx_count as f64);
            }
            res
        } else {
            None
        };

        let (
            accepted_indices,
            rejected_txs,
            receipts,
            compact_receipt_chunks,
            compact_receipt_count,
            gas_used,
            direct_acc_slots,
            state_diff,
            precompile_mutated,
        ) = if let Some(fast) = fast_exec {
            (
                fast.accepted_indices,
                fast.rejected_txs,
                fast.receipts,
                fast.compact_receipt_chunks,
                fast.compact_receipt_count,
                fast.gas_used,
                Some(fast.acc_slots),
                fast.state_diff,
                false,
            )
        } else {
            prewarmed.ensure_snapshot_materialized();
            let block_hashes = AHashMap::<u64, B256>::new();
            let waves = schedule.num_waves();
            let propose_mode = if schedule.component_bins().is_some() {
                "propose_components"
            } else {
                "propose"
            };
            let exec_start = runtime_ctx.current();
            let exec = info_span!(
                "evm.execute",
                height = height_u64,
                tx_count = tx_count,
                waves = waves,
                mode = propose_mode
            )
            .in_scope(|| {
                execute_block_propose_arcs::<H, C::PublicKey, S>(
                    &self.strategy,
                    &block_ctx,
                    &prewarmed.snapshot,
                    initial_overlay,
                    &block_hashes,
                    &candidate_arcs,
                    &schedule,
                )
            });
            self.metrics
                .execute_duration
                .observe(elapsed_secs(&runtime_ctx, exec_start));
            self.metrics.waves_per_block.observe(exec.wave_count as f64);
            for &w in &exec.wave_sizes {
                self.metrics.wave_parallelism.observe(w as f64);
            }
            let precompile_mutated = height_u64 > 1
                && exec
                    .state_diff
                    .storage
                    .keys()
                    .any(|(addr, _)| *addr == VALIDATOR_PRECOMPILE_ADDRESS);
            (
                exec.accepted_indices,
                exec.rejected_txs,
                exec.receipts,
                Vec::new(),
                0usize,
                exec.gas_used,
                None,
                exec.state_diff,
                precompile_mutated,
            )
        };

        if !rejected_txs.is_empty() {
            self.metrics.txs_rejected.inc_by(rejected_txs.len() as u64);
            input.provider.evict(&rejected_txs);
        }

        let merk_start = runtime_ctx.current();
        let accepted_count = accepted_indices.len();
        let comm_strategy = self.strategy.clone();
        // Pipeline tx commitments, receipt root, SignedTx cloning, nonce delta
        // tracking, and validator receipt cleanup concurrently with 3-QMDB
        // merkleization using the runtime's shared CPU spawner.
        let comm_handle =
            runtime_ctx
                .child("commitments")
                .shared(true)
                .spawn(move |_| async move {
                    info_span!(
                        "evm.commitments",
                        height = height_u64,
                        tx_count = accepted_count
                    )
                    .in_scope(|| {
                        let computed_txs_root = txs_root_from_hashes::<H>(
                            accepted_indices.iter().map(|&i| candidate_arcs[i].hash),
                        );
                        let use_compact = !need_full && compact_receipt_count > 0;
                        let computed_receipts_root = if use_compact {
                            receipts_root_compact_eoa_chunks_parallel::<H, S>(
                                &comm_strategy,
                                &compact_receipt_chunks,
                                compact_receipt_count,
                            )
                        } else {
                            receipts_root_parallel::<H, S>(&comm_strategy, &receipts)
                        };
                        let (signed_txs, preencoded_bytes) =
                            Block::<H, C::PublicKey, CS, V, Dir>::clone_and_encode_txs_parallel(
                                &comm_strategy,
                                &candidate_arcs,
                                &accepted_indices,
                            );
                        let preencoded_txs = Some(preencoded_bytes);
                        let per_shard_hint = accepted_count.div_ceil(64).max(4);
                        let mut next_nonces: ShardedNonceMap =
                            std::array::from_fn(|_| AHashMap::with_capacity(per_shard_hint));
                        let mut committed_nonces = Vec::with_capacity(accepted_count);
                        for &i in &accepted_indices {
                            let v = &candidate_arcs[i];
                            let nonce = v.tx().nonce;
                            committed_nonces.push((v.sender, nonce));
                            let next_nonce = nonce.saturating_add(1);
                            next_nonces[mempool_shard_index(&v.sender)]
                                .entry(v.sender)
                                .and_modify(|cur: &mut u64| *cur = (*cur).max(next_nonce))
                                .or_insert(next_nonce);
                        }
                        let (ok_count, reverted_count) = if use_compact {
                            (compact_receipt_count as u64, 0u64)
                        } else {
                            let mut ok = 0u64;
                            let mut rev = 0u64;
                            for r in &receipts {
                                match r.status {
                                    crate::types::ReceiptStatus::Success => ok += 1,
                                    crate::types::ReceiptStatus::Failure => rev += 1,
                                }
                            }
                            (ok, rev)
                        };
                        let retained_receipts = need_full.then_some(receipts);
                        (
                            computed_txs_root,
                            computed_receipts_root,
                            signed_txs,
                            preencoded_txs,
                            Arc::new(next_nonces),
                            committed_nonces,
                            ok_count,
                            reverted_count,
                            retained_receipts,
                        )
                    })
                });

        let (merk_res, comm_res) = if let Some(acc_slots) = direct_acc_slots {
            let slot_count = acc_slots.len();
            futures::join!(
                prewarmed
                    .merkleize_direct_account_slots(acc_slots)
                    .instrument(info_span!(
                        "evm.merkleize",
                        height = height_u64,
                        accounts = slot_count,
                        storage = 0usize
                    )),
                comm_handle
            )
        } else {
            futures::join!(
                prewarmed
                    .merkleize_with_runtime(&self.strategy, &runtime_ctx, &state_diff)
                    .instrument(info_span!(
                        "evm.merkleize",
                        height = height_u64,
                        accounts = state_diff.accounts.len(),
                        storage = state_diff.storage.len()
                    )),
                comm_handle
            )
        };
        let merkleized = merk_res.expect("QMDB merkleize failed");
        let (
            computed_txs_root,
            computed_receipts_root,
            signed_txs,
            preencoded_txs,
            next_nonces,
            committed_nonces,
            ok_count,
            reverted_count,
            retained_receipts,
        ) = comm_res.expect("commitment task panicked");
        self.metrics
            .merkleize_duration
            .observe(elapsed_secs(&runtime_ctx, merk_start));
        self.metrics.blocks_proposed.inc();
        let (m_accounts, m_storage, m_code) = &merkleized;

        let block = Block {
            header: Header {
                context: consensus_ctx,
                parent: parent.digest(),
                height,
                timestamp,
                gas_limit: self.genesis_state.block_gas_limit,
                gas_used,
                base_fee: self.genesis_state.base_fee,
                accounts_root: m_accounts.root(),
                accounts_target: m_accounts.target(),
                storage_root: m_storage.root(),
                storage_target: m_storage.target(),
                code_target: m_code.target(),
                txs_root: computed_txs_root,
                receipts_root: computed_receipts_root,
            },
            transactions: signed_txs,
            payload: input.upstream.payload,
            preencoded_txs,
        };
        let digest = block.digest();
        self.execution_cache.record_next_nonces_sharded(
            digest,
            height,
            &parent_digest,
            next_nonces,
        );
        self.execution_cache.insert(
            digest,
            height,
            CachedExecution {
                ok_count,
                reverted_count,
                precompile_mutated,
                committed_nonces,
                full: retained_receipts.map(|r| (r, state_diff)),
            },
        );
        Some(Proposed { block, merkleized })
    }

    async fn process(
        &mut self,
        mut context: (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        finality: Finality,
    ) -> Option<<Self::Databases as DatabaseSet<E>>::Merkleized> {
        let tip = ancestry.next().await?;
        let block = tip.inner();
        let digest = tip.digest();

        if finality == Finality::Candidate {
            let parent = ancestry.next().await?;
            if block.height() != parent.height().next() {
                debug!("rejecting block: non-contiguous height");
                return None;
            }
            if block.header.parent != parent.digest() {
                debug!("rejecting block: parent digest mismatch");
                return None;
            }
            if block.header.timestamp < parent.inner().header.timestamp {
                debug!("rejecting block: timestamp regressed");
                return None;
            }
            if parent.height() > Height::zero()
                && block.header.timestamp
                    > parent
                        .inner()
                        .header
                        .timestamp
                        .saturating_add(MAX_TIMESTAMP_STEP_SECS)
            {
                debug!("rejecting block: timestamp exceeds MAX_TIMESTAMP_STEP_SECS");
                return None;
            }
            // Following Alto/Constantinople: never reject a block for being ahead of
            // local wall-clock time; wait until the local clock reaches its timestamp.
            let target_time = UNIX_EPOCH + std::time::Duration::from_secs(block.header.timestamp);
            if target_time > context.0.current() {
                context.0.sleep_until(target_time).await;
            }
            if block.header.gas_limit != self.genesis_state.block_gas_limit
                || block.header.base_fee != self.genesis_state.base_fee
            {
                debug!("rejecting block: gas parameters mismatch");
                return None;
            }
        }

        let validation_cfg = crate::mempool::StaticValidationConfig {
            chain_id: self.genesis_state.chain_id,
            min_base_fee: self.genesis_state.base_fee,
            max_tx_gas_limit: self.genesis_state.block_gas_limit,
            block_gas_limit: self.genesis_state.block_gas_limit,
        };
        let height_u64 = block.height().get();
        let tx_count = block.transactions.len();
        let verified_txs: Vec<VerifiedTxRef<'_, H, C::PublicKey>> =
            match info_span!("evm.tx_verify", height = height_u64, tx_count = tx_count).in_scope(
                || {
                    if finality == Finality::Candidate {
                        validate_block_txs_batch_refs_cached::<H, C::PublicKey, _, _>(
                            &mut context.0,
                            &self.strategy,
                            &block.transactions,
                            &validation_cfg,
                            Some(&self.sig_cache),
                        )
                    } else {
                        Ok(build_unchecked_block_tx_refs::<H, C::PublicKey, _>(
                            &self.strategy,
                            &block.transactions,
                        ))
                    }
                },
            ) {
                Ok(v) => v,
                Err(err) => {
                    debug!(?err, "rejecting candidate block: invalid transaction");
                    return None;
                }
            };
        if finality == Finality::Candidate
            && txs_root_from_hashes::<H>(verified_txs.iter().map(|v| v.hash))
                != block.header.txs_root
        {
            debug!("rejecting block: txs_root mismatch");
            return None;
        }

        let (merkleized, computed_receipts_root, cached, gas_used) = self
            .execute_and_merkleize_verify(&context.0, block, batches, &verified_txs)
            .await?;

        // Verify canonical roots of both qmdb::current instances plus execution commitments.
        let (m_accounts, m_storage, _m_code) = &merkleized;
        if gas_used != block.header.gas_used {
            warn!(
                expected = block.header.gas_used,
                got = gas_used,
                "rejecting block: gas_used mismatch"
            );
            return None;
        }
        if computed_receipts_root != block.header.receipts_root {
            warn!("rejecting block: receipts_root mismatch");
            return None;
        }
        if m_accounts.root() != block.header.accounts_root {
            warn!("rejecting block: canonical accounts_root mismatch");
            return None;
        }
        if m_storage.root() != block.header.storage_root {
            warn!("rejecting block: canonical storage_root mismatch");
            return None;
        }

        self.execution_cache.insert(digest, block.height(), cached);
        Some(merkleized)
    }

    async fn capture(
        &mut self,
        _context: (E, Self::Context),
        block: &Self::Block,
        _batches: &<Self::Databases as DatabaseSet<E>>::Merkleized,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) -> Self::Captured {
        let digest = block.digest();
        self.execution_cache.remove(&digest)
    }

    async fn finalized(
        &mut self,
        context: (E, Self::Context),
        block: &Self::Block,
        captured: Self::Captured,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
        let height = block.height();
        self.finalized_tracker.advance(height);
        self.metrics.blocks_finalized.inc();
        self.metrics.finalized_height.set(height.get() as i64);
        self.metrics
            .current_epoch
            .set(block.header.context.round.epoch().get() as i64);
        self.metrics.gas_used_total.inc_by(block.header.gas_used);
        self.metrics
            .block_gas_used
            .observe(block.header.gas_used as f64);

        if let Some(entry) = &captured {
            self.metrics.txs_succeeded.inc_by(entry.ok_count);
            self.metrics.txs_reverted.inc_by(entry.reverted_count);
            if entry.precompile_mutated {
                self.metrics.precompile_mutations.inc();
            }
        }

        if let Some(mempool) = &self.mempool
            && !block.transactions.is_empty()
            && !mempool.is_empty()
        {
            self.execution_cache.begin_async_prune(height);
            let committed: Vec<(Address, u64)> = if let Some(entry) = &captured
                && !entry.committed_nonces.is_empty()
            {
                entry.committed_nonces.clone()
            } else {
                block
                    .transactions
                    .iter()
                    .map(|tx| (tx.sender::<H>(), tx.tx.nonce))
                    .collect()
            };
            let mp = mempool.clone();
            let strategy = self.strategy.clone();
            let exec_cache = self.execution_cache.clone();
            let tx_len = block.transactions.len() as u64;
            context
                .0
                .child("mempool_prune")
                .shared(true)
                .spawn(move |_| async move {
                    mp.prune_sender_nonces_parallel(&strategy, &committed, tx_len);
                    exec_cache.finish_async_prune(height);
                });
        } else {
            self.execution_cache.prune_through(height);
        }

        if let Some(tx) = &self.indexer_tx {
            let (receipts, state_diff) = match captured.and_then(|c| c.full) {
                Some(pair) => pair,
                None if block.transactions.is_empty() => (Vec::new(), StateDiff::default()),
                None => panic!(
                    "missing cached execution artifacts for finalized non-empty block at height {}",
                    block.height().get()
                ),
            };
            let (ack_tx, ack_rx) = oneshot::channel();
            tx.send((
                FinalizedBlockEvent {
                    block: block.clone(),
                    block_hash: block.digest(),
                    receipts,
                    state_diff,
                },
                ack_tx,
            ))
            .await
            .expect("secondary indexer channel closed");
            ack_rx
                .await
                .expect("secondary indexer dropped block without acknowledging Exoware commit");
        }
    }
}
