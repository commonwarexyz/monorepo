//! `glue::stateful::Application<E>` implementation bridging Simplex + `marshal` with 3-QMDB
//! authenticated state, `evm2` parallel execution, multi-epoch committee transitions,
//! and the bounded non-blocking outbox.

use crate::{
    consensus::{FinalizedHeightTracker, provider::Applied},
    mempool::{Ancestors, Branch, Mempool, decode},
    metrics::EvmMetrics,
    node::{Bootstrap, EvmConfig, Genesis},
    outbox::OutboxSender,
    parallel::{BlockExecution, InputTx, execute_groups, execute_ordered},
    state::{
        EvmDatabases, EvmMerkleized, EvmReaders, EvmUnmerkleized, GenesisAccount, PreloadedDb,
        QmdbStateSnapshot, StagedState, compute_genesis_alloc_commitment, merge_genesis_and_diff,
        preload::Preload, preload_recent_block_hashes_from_ring,
    },
    types::{
        BlockLimits, EvmBlock, FinalizedBlock, QmdbRoots, StateDiff,
        block::{BlockFormat, Whole},
    },
};
use ahash::AHashMap;
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_primitives::{Address, B256, Bloom, Bytes, U256};
use commonware_codec::{EncodeSize as _, Read};
use commonware_consensus::{
    Handoff, Heightable as _,
    simplex::{marshal::ancestry::Ancestry, types::Context},
    types::{Epoch, Epocher as _, FixedEpocher, Round, View},
};
use commonware_cryptography::{
    Digestible as _, blake3,
    certificate::{Roster, ScopeCfg, Verifier},
};
use commonware_cryptography_wots_c::consensus::EpochCommitment;
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS, CanonicalReceipt, CwBlockEnv, CwEvmTypes, EIP2935_HISTORY_ADDRESS,
    ExtraData, FeePolicy, PolicyError, StakingPolicy, VALIDATOR_PRECOMPILE_ADDRESS,
    compute_receipts_root, compute_state_root, compute_transactions_root, eip1559_next_base_fee,
    header::{OsakaHeaderInput, build_osaka_header},
};
use commonware_glue::stateful::{
    Application, ExecutionError, Finality, Input, Proposed,
    db::{DatabaseSet, Merkleized as _},
};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Metrics, Spawner, Supervisor};
use commonware_storage::Context as StorageContext;
use commonware_utils::{
    NZU64,
    channel::{mpsc, oneshot},
    sync::{Mutex, OwnedAsyncMutexGuard},
};
use evm2::env::BlockEnv;
use futures::StreamExt as _;
use std::{collections::BTreeMap, num::NonZeroU64, sync::Arc, time::UNIX_EPOCH};
use tracing::warn;

/// Hard safety ceiling preventing timestamp saturation at `u64::MAX`.
const MAX_VALID_TIMESTAMP: u64 = u64::MAX - 86_400;

/// Maximum unfinalized execution outcomes cached in memory during finality stalls.
const MAX_CACHED_OUTCOMES: usize = 64;

/// A finalized address refresh or the first roster of a new epoch.
pub(crate) struct ValidatorUpdate<N, Peer> {
    pub height: commonware_consensus::types::Height,
    pub peers: Bootstrap<N, Peer>,
    pub ack: oneshot::Sender<()>,
}

/// Cached execution output between `propose`/`process` and `capture`/`finalized`.
#[derive(Clone, Debug)]
pub struct CachedOutcome {
    parent: blake3::Digest,
    height: u64,
    senders: Vec<Address>,
    receipts: Vec<CanonicalReceipt>,
    diff: StateDiff,
    committed_nonces: Vec<((Address, u16), u64)>,
    rejected_hashes: Vec<B256>,
}

impl CachedOutcome {
    pub(crate) fn wrote(&self, address: Address, slot: U256) -> bool {
        self.diff
            .storage
            .binary_search_by_key(&(address, slot), |s| (s.address, s.slot))
            .is_ok()
    }
}

// The three merkleized batches are shared with Stateful. Admission only
// forks them while the applied parent is pinned by the view lock.
pub(crate) struct Executed<B> {
    outcome: Arc<CachedOutcome>,
    batches: B,
    round: Round,
    timestamp: u64,
    base_fee: u64,
}

impl<B: Clone> FinalizedHeightTracker<B> {
    /// Prefer the latest executed round with a complete path to the applied block.
    /// An earlier round may finish executing after a competing proposal.
    pub(crate) fn pending(
        &self,
        applied: &Applied,
        senders: &[Address],
    ) -> Option<(B, u64, u64, Branch)> {
        let cache = self.executed.lock();
        let height = self.get();
        let mut tips: Vec<_> = cache
            .iter()
            .filter(|(_, b)| b.outcome.height > height)
            .collect();
        tips.sort_unstable_by_key(|(digest, b)| (b.round, b.outcome.height, **digest));

        // A cache eviction or a losing fork can break the link to the applied state.
        //
        //   applied A --> B --> C    eligible
        //           X --> Y          missing or superseded root
        let mut path = Vec::new();
        'tips: for (_, tip) in tips.into_iter().rev() {
            path.clear();
            let mut block = tip;
            loop {
                let outcome = &block.outcome;
                path.push(outcome);
                if outcome.height == height + 1 {
                    if applied
                        .digest
                        .is_some_and(|digest| digest != outcome.parent)
                    {
                        continue 'tips;
                    }
                    break;
                }
                let Some(parent) = cache.get(&outcome.parent) else {
                    continue 'tips;
                };
                if parent.outcome.height != outcome.height - 1 || parent.round >= block.round {
                    continue 'tips;
                }
                block = parent;
            }

            // Each block's nonce floors are sorted by sender and lane. Inspect
            // only the submitting wallets, newest block first.
            let mut covered = BTreeMap::new();
            for outcome in &path {
                let floors = &outcome.committed_nonces;
                for &sender in senders {
                    let start = floors.partition_point(|((address, _), _)| *address < sender);
                    for &(key, nonce) in &floors[start..] {
                        if key.0 != sender {
                            break;
                        }
                        covered.entry(key).or_insert(nonce);
                    }
                }
            }

            // A slow signature check must not keep a block's receipts or diff alive.
            let branch = Branch::Pending {
                covered,
                path: path.into_iter().map(Arc::downgrade).collect(),
            };
            return Some((tip.batches.clone(), tip.timestamp, tip.base_fee, branch));
        }
        None
    }
}

/// A worker owns the executed transaction bytes and receipts until both
/// ordered tries are ready. QMDB can commit the state diff concurrently.
struct BlockTries {
    transactions: Vec<Bytes>,
    receipts: Vec<CanonicalReceipt>,
    transactions_root: B256,
    receipts_root: B256,
    logs_bloom: Bloom,
}

impl BlockTries {
    fn start<S: Strategy>(
        strategy: &S,
        transactions: Vec<Bytes>,
        receipts: Vec<CanonicalReceipt>,
    ) -> impl Future<Output = Self> + Send + 'static + use<S> {
        strategy.spawn(transactions.len(), move |pool| {
            let (transactions_root, (logs_bloom, receipts_root)) = pool.join(
                || compute_transactions_root(&transactions),
                || compute_receipts_root(&receipts),
            );
            Self {
                transactions,
                receipts,
                transactions_root,
                receipts_root,
                logs_bloom,
            }
        })
    }
}

/// Execution depends only on the certificate verifier and its stable names.
/// A host can use an indexed verifier across changes of signing scheme.
pub struct EvmApplication<E, V, Staking, S, F = Whole>
where
    E: StorageContext + Spawner + Supervisor + Clock + Metrics,
    V: Roster,
    Staking: StakingPolicy<V::Name>,
    S: Strategy,
{
    config: Arc<EvmConfig>,
    epocher: FixedEpocher,
    voting_commitments: Arc<[EpochCommitment<blake3::Digest>]>,
    pub(crate) genesis: Arc<Genesis<V::Name, Staking::Peer>>,
    staking: Staking,
    fee_policy: FeePolicy,
    mempool: Arc<Mempool>,
    outbox: OutboxSender,
    finalized_height: FinalizedHeightTracker<EvmMerkleized<E, S>>,
    metrics: EvmMetrics,
    strategy: S,
    recent_eth_hashes: Arc<Mutex<BTreeMap<u64, B256>>>,
    last_outbox_height: Arc<Mutex<Option<u64>>>,
    validator_updates: Option<mpsc::Sender<ValidatorUpdate<V::Name, Staking::Peer>>>,
    applying: Option<OwnedAsyncMutexGuard<Option<Applied>>>,
    _marker: std::marker::PhantomData<(E, V, F)>,
}

impl<E, V, Staking, S, F> Clone for EvmApplication<E, V, Staking, S, F>
where
    E: StorageContext + Spawner + Supervisor + Clock + Metrics,
    V: Roster,
    Staking: StakingPolicy<V::Name>,
    S: Strategy,
{
    fn clone(&self) -> Self {
        Self {
            config: Arc::clone(&self.config),
            epocher: self.epocher.clone(),
            voting_commitments: self.voting_commitments.clone(),
            genesis: Arc::clone(&self.genesis),
            staking: self.staking.clone(),
            fee_policy: self.fee_policy,
            mempool: Arc::clone(&self.mempool),
            outbox: self.outbox.clone(),
            finalized_height: self.finalized_height.clone(),
            metrics: self.metrics.clone(),
            strategy: self.strategy.clone(),
            recent_eth_hashes: Arc::clone(&self.recent_eth_hashes),
            last_outbox_height: Arc::clone(&self.last_outbox_height),
            validator_updates: self.validator_updates.clone(),
            applying: None,
            _marker: std::marker::PhantomData,
        }
    }
}

impl<E, V, Staking, S, F> EvmApplication<E, V, Staking, S, F>
where
    E: StorageContext + Spawner + Supervisor + Clock + Metrics,
    V: Roster,
    Staking: StakingPolicy<V::Name>,
    S: Strategy,
{
    /// Creates a new [`EvmApplication`] instance.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: EvmConfig,
        voting_commitments: Arc<[EpochCommitment<blake3::Digest>]>,
        genesis: Genesis<V::Name, Staking::Peer>,
        staking: Staking,
        fee_policy: FeePolicy,
        mempool: Arc<Mempool>,
        outbox: OutboxSender,
        finalized_height: FinalizedHeightTracker<EvmMerkleized<E, S>>,
        metrics: EvmMetrics,
        strategy: S,
    ) -> Self {
        let epoch_len = NonZeroU64::new(config.blocks_per_epoch).unwrap_or(NZU64!(u64::MAX));
        let epocher = FixedEpocher::new(epoch_len);
        Self {
            config: Arc::new(config),
            epocher,
            voting_commitments,
            genesis: Arc::new(genesis),
            staking,
            fee_policy,
            mempool,
            outbox,
            finalized_height,
            metrics,
            strategy,
            recent_eth_hashes: Arc::new(Mutex::new(BTreeMap::new())),
            last_outbox_height: Arc::new(Mutex::new(None)),
            validator_updates: None,
            applying: None,
            _marker: std::marker::PhantomData,
        }
    }

    pub(crate) fn set_validator_updates(
        &mut self,
        tx: mpsc::Sender<ValidatorUpdate<V::Name, Staking::Peer>>,
    ) {
        self.validator_updates = Some(tx);
    }

    /// Returns a reference to the configured staking policy.
    pub const fn staking(&self) -> &Staking {
        &self.staking
    }

    fn voting_commitment(&self, height: u64) -> Option<EpochCommitment<blake3::Digest>> {
        let height = commonware_consensus::types::Height::new(height.checked_add(1)?);
        let next = self.epocher.containing(height)?;
        if next.first() != height {
            return None;
        }
        self.voting_commitments
            .get(usize::try_from(next.epoch().get()).ok()?)
            .copied()
    }

    fn insert_cached_outcome(
        &self,
        digest: blake3::Digest,
        header: &alloy_consensus::Header,
        round: Round,
        batches: &EvmMerkleized<E, S>,
        outcome: CachedOutcome,
    ) {
        let mut cache = self.finalized_height.executed.lock();
        // Replay sees only included transactions. Preserve the local proposer's rejections.
        if outcome.rejected_hashes.is_empty() && cache.contains_key(&digest) {
            return;
        }
        if cache.len() >= MAX_CACHED_OUTCOMES
            && let Some(oldest_digest) = cache
                .iter()
                .min_by_key(|(_, v)| v.outcome.height)
                .map(|(&k, _)| k)
        {
            cache.remove(&oldest_digest);
        }
        cache.insert(
            digest,
            Executed {
                outcome: Arc::new(outcome),
                batches: batches.clone(),
                round,
                timestamp: header.timestamp,
                base_fee: eip1559_next_base_fee(header, self.config.min_base_fee),
            },
        );
    }

    /// Returns the deterministic genesis allocation (including system accounts and EIP-2935).
    pub fn genesis_alloc(&self) -> &BTreeMap<Address, GenesisAccount> {
        &self.genesis.alloc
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

    /// Decode once for staging, conflict detection and execution. Only locally
    /// checked Ethereum envelopes may reuse a recovered address.
    fn input(
        &self,
        raw: &Bytes,
        approved: Option<Address>,
        hint: Option<B256>,
    ) -> Result<InputTx, ExecutionError> {
        let (tx, sender) = decode(raw, self.config.chain_id, approved)
            .map_err(|err| ExecutionError::Invalid(err.to_string()))?;
        Ok(InputTx {
            raw: raw.clone(),
            tx: Recovered::new_unchecked(tx, sender),
            hint,
        })
    }

    /// Derive a common parent snapshot from signed inputs. Wallet hints only
    /// accelerate the first read. The parent determines every live key.
    async fn stage_parent(
        &self,
        batches: EvmUnmerkleized<E, S>,
        height: u64,
        parent_eth_hash: B256,
        txs: &[InputTx],
        beneficiary: Address,
    ) -> Result<StagedState<E, S>, ExecutionError> {
        let mut block_hashes = self.recent_hashes_map();
        block_hashes.insert(height - 1, parent_eth_hash);
        preload_recent_block_hashes_from_ring(&batches, height, &mut block_hashes).await?;

        // The first commit includes the allocation. A complete genesis view
        // has no staged slots and no parent records to fetch.
        if height == 1 && !self.genesis.alloc.is_empty() {
            let db = PreloadedDb::from_genesis_alloc(&self.genesis.alloc, block_hashes);
            return StagedState::stage(batches, Vec::new(), Vec::new(), db, &self.strategy).await;
        }

        // Derive declared accesses and wallet state in parallel.
        let mut keys = self.strategy.fold(
            txs,
            Preload::default,
            |mut keys, input| {
                keys.add(&input.tx, input.hint);
                keys
            },
            Preload::merge,
        );

        // System calls and fee settlement use the same parent.
        keys.accounts.extend([
            EIP2935_HISTORY_ADDRESS,
            VALIDATOR_PRECOMPILE_ADDRESS,
            ACCOUNT_MANAGER_ADDRESS,
        ]);
        keys.storage
            .push((EIP2935_HISTORY_ADDRESS, U256::from((height - 1) % 8191)));
        keys.accounts
            .extend(self.fee_policy.tip_recipient(beneficiary));
        keys.accounts.extend(self.staking.system_accounts());
        keys.dedup(&self.strategy);
        let db = PreloadedDb {
            block_hashes,
            ..Default::default()
        };
        keys.stage(batches, db, &self.strategy).await
    }

    /// A proposal may omit an invalid candidate. Replay must execute every
    /// signed envelope at its original position or reject the whole block.
    #[allow(clippy::too_many_arguments)]
    async fn execute(
        &self,
        env: &E,
        batches: EvmUnmerkleized<E, S>,
        height: u64,
        parent_eth_hash: B256,
        timestamp: u64,
        base_fee: u64,
        beneficiary: Address,
        epoch: u64,
        txs: Vec<InputTx>,
        proposing: bool,
    ) -> Result<(BlockExecution, StagedState<E, S>), ExecutionError> {
        let mut staged = self
            .stage_parent(batches, height, parent_eth_hash, &txs, beneficiary)
            .await?;
        let chain_id = self.config.chain_id;
        let gas_limit = self.config.block_gas_limit;
        let ext = CwBlockEnv {
            epoch,
            state_gas_per_byte: self.config.state_gas_per_byte,
        };
        let fee_policy = self.fee_policy;
        let staking = self.staking.clone();
        let strategy = self.strategy.clone();

        // Bound speculative work even for a malicious block. Ethereum permits
        // later transactions to reuse unspent gas, so check those blocks in order.
        let reserved = txs.iter().try_fold(gas_limit, |left, input| {
            left.checked_sub(input.tx.inner().gas_limit())
        });
        let txs = if reserved.is_some() {
            let snapshot = Arc::clone(staged.snapshot());
            let (result, txs) = env
                .child("parallel_execution")
                .shared(true)
                .spawn(move |_| async move {
                    let result = execute_groups(
                        chain_id,
                        &staking,
                        fee_policy,
                        &strategy,
                        snapshot,
                        height,
                        parent_eth_hash,
                        timestamp,
                        gas_limit,
                        base_fee,
                        beneficiary,
                        ext,
                        &txs,
                    );
                    (result, txs)
                })
                .await
                .map_err(|_| ExecutionError::Closed)?;
            match result {
                Ok(output) => return Ok((output, staged)),
                Err(ExecutionError::Invalid(_)) => {}
                Err(error) => return Err(error),
            }

            // Batch all misses observed in the discarded pass. Only the
            // ordered execution can establish the remaining dynamic reads.
            let misses = staged.snapshot().take_misses();
            if !misses.is_empty() {
                staged = staged.expand(misses).await?;
            }
            txs
        } else {
            txs
        };

        // Pause on a dynamic lookup and resume at the same EVM instruction.
        let block_env = BlockEnv::<CwEvmTypes> {
            number: U256::from(height),
            timestamp: U256::from(timestamp),
            gas_limit: U256::from(gas_limit),
            basefee: U256::from(base_fee),
            beneficiary,
            ext,
            ..Default::default()
        };
        let staking = self.staking.clone();
        env.child("ordered_execution")
            .shared(true)
            .spawn(move |_| async move {
                execute_ordered(
                    chain_id,
                    &staking,
                    fee_policy,
                    staged,
                    block_env,
                    parent_eth_hash,
                    txs,
                    proposing,
                )
                .await
            })
            .await
            .map_err(|_| ExecutionError::Closed)?
    }
}

impl<E, V, Staking, S, F> Application<E> for EvmApplication<E, V, Staking, S, F>
where
    E: StorageContext + Spawner + Supervisor + Clock + Metrics,
    V: Roster,
    F: BlockFormat<V::Name>,
    <V as Verifier>::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
    Staking: StakingPolicy<V::Name>,
    S: Strategy,
{
    type Verifier = V;
    type Context = Context<F::Commitment, V::Name>;
    type Block = EvmBlock<V::Name, F>;
    type Databases = EvmDatabases<E, S>;
    type Captured = (blake3::Digest, Option<Arc<CachedOutcome>>);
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
        let genesis_alloc_root = compute_genesis_alloc_commitment(
            self.config.chain_id,
            self.config.state_gas_per_byte,
            &self.genesis.alloc,
        );
        let state_root = compute_state_root(
            genesis_alloc_root,
            B256::from_slice(stor_target.root.as_ref()),
            B256::from_slice(code_target.root.as_ref()),
        );
        let header = build_osaka_header(OsakaHeaderInput {
            parent_hash: B256::ZERO,
            // Chain-wide deterministic genesis beneficiary (independent of per-validator
            // proposal `self.config.beneficiary` so all validators agree on genesis hash).
            beneficiary: Address::ZERO,
            state_root,
            transactions_root: compute_transactions_root::<Bytes>(&[]),
            receipts_root: compute_receipts_root(&[]).1,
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
            .genesis
            .validators
            .iter()
            .next()
            .expect("non-empty initial validators")
            .clone();
        EvmBlock {
            context: Context {
                round: Round::new(Epoch::zero(), View::zero()),
                leader: genesis_leader,
                parent: (
                    View::zero(),
                    F::genesis_parent(self.genesis.validators.len()),
                ),
            },
            parent: zero_digest,
            voting_commitment: self.voting_commitments.first().copied(),
            header,
            transactions: Vec::new(),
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
        // Monotonic non-decreasing Unix seconds: never drifts ahead of wall clock at >1 block/s.
        let timestamp = now_secs
            .max(parent.header.timestamp)
            .min(MAX_VALID_TIMESTAMP);
        let epoch = consensus_ctx.round.epoch().get();
        let view = consensus_ctx.round.view().get();

        // A pipelined leader can build on several unfinalized blocks. Only
        // follow this parent's ancestors, leaving sibling proposals eligible.
        let mut ancestors = Ancestors::default();
        {
            let cache = self.finalized_height.executed.lock();
            let mut digest = parent_digest;
            while let Some(Executed { outcome, .. }) = cache.get(&digest) {
                for &(key, nonce) in &outcome.committed_nonces {
                    ancestors.consumed.entry(key).or_insert(nonce);
                }
                ancestors
                    .rejected
                    .extend(outcome.rejected_hashes.iter().copied());
                digest = outcome.parent;
            }
        }

        // Select against the same gas budget used by execution and block decoding.
        let limits = BlockLimits::new(self.config.block_gas_limit)
            .map_err(|err| ExecutionError::Invalid(err.to_string()))?;
        let candidates = self
            .mempool
            .select_after(&self.strategy, &ancestors, limits, base_fee);

        // A relay verdict is local to admission. Recover its Ethereum signer
        // before proposing and retire misattributed entries on finalization.
        let (inputs, rejected) = self.strategy.map_partition_collect_vec(candidates, |tx| {
            let approved = (!tx.relayed_sender).then_some(tx.sender);
            let input = self
                .input(&tx.raw, approved, tx.wots_key_id)
                .ok()
                .filter(|input| input.tx.signer() == tx.sender);
            (tx.hash, input)
        });
        let (mut output, staged) = self
            .execute(
                &env,
                batches,
                height,
                parent_eth_hash,
                timestamp,
                base_fee,
                self.config.beneficiary,
                epoch,
                inputs,
                true,
            )
            .await?;
        output.rejected_hashes.extend(rejected);

        let diff = if height == 1 && !self.genesis.alloc.is_empty() {
            merge_genesis_and_diff(&self.genesis.alloc, &output.diff)
        } else {
            output.diff
        };
        let included_senders = output.included_senders;
        let gas_used = output.gas_used;
        let committed_nonces = output.committed_nonces;
        debug_assert!(limits.fits(&output.included_raws));

        // Commit exactly the included transaction list, after any candidate rejections.
        let tries = BlockTries::start(&self.strategy, output.included_raws, output.receipts);
        let (acc_m, stor_m, code_m) = staged.commit(&diff).await?;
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
        let BlockTries {
            transactions,
            receipts,
            transactions_root,
            receipts_root,
            logs_bloom,
        } = tries.await;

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
            voting_commitment: self.voting_commitment(height),
            header,
            transactions,
            accounts_root,
            storage_root,
            accounts_target,
            storage_target,
            code_target,
        };
        let digest = block.digest();
        let merkleized = (acc_m, stor_m, code_m);
        self.insert_cached_outcome(
            digest,
            &block.header,
            block.context.round,
            &merkleized,
            CachedOutcome {
                parent: parent_digest,
                height,
                senders: included_senders,
                receipts,
                diff,
                committed_nonces,
                rejected_hashes: output.rejected_hashes,
            },
        );
        self.metrics.blocks_proposed.inc();

        Ok(Some(Proposed { block, merkleized }))
    }

    async fn process(
        &mut self,
        (env, consensus_ctx): (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
        batches: EvmUnmerkleized<E, S>,
        finality: Finality,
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

        let expected_height = parent.number().saturating_add(1);
        if block.number() != expected_height {
            return Err(ExecutionError::Invalid(
                "non-contiguous block height".into(),
            ));
        }
        if block.voting_commitment != self.voting_commitment(expected_height) {
            return Err(ExecutionError::Invalid(
                "unexpected voting commitment".into(),
            ));
        }
        if block.header.parent_hash != parent.eth_hash() {
            return Err(ExecutionError::Invalid("parent_hash mismatch".into()));
        }
        if block.header.timestamp < parent.header.timestamp
            || block.header.timestamp > MAX_VALID_TIMESTAMP
        {
            return Err(ExecutionError::Invalid(
                "block timestamp out of monotonic bounds".into(),
            ));
        }
        if matches!(finality, Finality::Candidate) {
            let now_secs = env
                .current()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let reference = if now_secs >= self.config.genesis_timestamp {
                now_secs
            } else {
                parent.header.timestamp
            };
            let max_allowed = reference.saturating_add(self.config.max_timestamp_drift_secs);
            if block.header.timestamp > max_allowed {
                return Err(ExecutionError::Invalid(format!(
                    "block timestamp {} exceeds drift bound {}",
                    block.header.timestamp, max_allowed
                )));
            }
        }
        if block.header.gas_limit != self.config.block_gas_limit {
            return Err(ExecutionError::Invalid("gas_limit mismatch".into()));
        }
        let limits = BlockLimits::new(self.config.block_gas_limit)
            .map_err(|err| ExecutionError::Invalid(err.to_string()))?;
        if !limits.fits(&block.transactions) {
            return Err(ExecutionError::Invalid(
                "block exceeds gas-derived wire limits".into(),
            ));
        }
        let expected_base_fee = eip1559_next_base_fee(&parent.header, self.config.min_base_fee);
        if block.header.base_fee_per_gas != Some(expected_base_fee) {
            return Err(ExecutionError::Invalid("base_fee_per_gas mismatch".into()));
        }
        let extra = ExtraData::decode(&block.header.extra_data)
            .map_err(|e| ExecutionError::Invalid(format!("invalid extra_data: {e}")))?;
        if extra.epoch != consensus_ctx.round.epoch().get()
            || extra.view != consensus_ctx.round.view().get()
        {
            return Err(ExecutionError::Invalid(
                "extra_data epoch/view mismatch".into(),
            ));
        }

        // Recover signed senders locally. Native authorization always runs
        // against this block's parent and the preceding writes in its group.
        let inputs = self
            .strategy
            .try_map_collect_vec(&block.transactions, |raw| self.input(raw, None, None))?;
        let (output, staged) = self
            .execute(
                &env,
                batches,
                block.number(),
                block.header.parent_hash,
                block.header.timestamp,
                expected_base_fee,
                block.header.beneficiary,
                extra.epoch,
                inputs,
                false,
            )
            .await?;
        let gas_used = output.gas_used;
        let committed_nonces = output.committed_nonces;
        let diff = if block.number() == 1 && !self.genesis.alloc.is_empty() {
            merge_genesis_and_diff(&self.genesis.alloc, &output.diff)
        } else {
            output.diff
        };

        // Followers execute every input or reject the block. Stateful checks
        // the operations roots, leaving the two current roots to the application.
        let tries = BlockTries::start(&self.strategy, output.included_raws, output.receipts);
        let (acc_m, stor_m, code_m) = staged.commit(&diff).await?;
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
        let BlockTries {
            receipts,
            transactions_root,
            receipts_root,
            logs_bloom,
            ..
        } = tries.await;

        // Full Osaka header reconstruction & exact equality check validates EVERY header field
        // (`ommers_hash`, `difficulty`, `nonce`, `mix_hash`, `withdrawals_root`, `blob_gas_used`,
        // `excess_blob_gas`, `parent_beacon_block_root`, `requests_hash`, `extra_data`, etc.).
        let rebuilt_header = build_osaka_header(OsakaHeaderInput {
            parent_hash: parent.eth_hash(),
            beneficiary: block.header.beneficiary,
            state_root: expected_state_root,
            transactions_root,
            receipts_root,
            logs_bloom,
            number: expected_height,
            gas_limit: self.config.block_gas_limit,
            gas_used,
            timestamp: block.header.timestamp,
            base_fee_per_gas: expected_base_fee,
            extra_data: extra,
        });
        if rebuilt_header != block.header {
            return Err(ExecutionError::Invalid(
                "Osaka header verification mismatch".into(),
            ));
        }

        // A pending view must satisfy the same commitments as a voting parent.
        let merkleized = (acc_m, stor_m, code_m);
        if !EvmDatabases::<E, S>::matches_sync_targets(&merkleized, &Self::sync_targets(block)) {
            return Err(ExecutionError::Invalid("QMDB sync target mismatch".into()));
        }
        self.insert_cached_outcome(
            block_digest,
            &block.header,
            block.context.round,
            &merkleized,
            CachedOutcome {
                parent: block.parent,
                height: expected_height,
                senders: output.included_senders,
                receipts,
                diff,
                committed_nonces,
                rejected_hashes: output.rejected_hashes,
            },
        );
        self.metrics.blocks_verified.inc();

        Ok(Some(merkleized))
    }

    async fn capture(
        &mut self,
        _context: (E, Self::Context),
        block: &Self::Block,
        _batches: &EvmMerkleized<E, S>,
        _readers: EvmReaders<E, S>,
    ) -> Self::Captured {
        // Admission and startup must see all three stores on the same side of apply.
        // If apply is interrupted, no timestamp authorizes reads of a partial view.
        //
        //   capture ---- apply ---- prune pool ---- publish view ---- outbox
        //   |<------------------ apply lock ------------------>|
        let mut view = self.finalized_height.view.clone().lock_owned().await;
        *view = None;
        self.applying = Some(view);

        // Active builders still need the parent's nonces while its batches apply.
        let digest = block.digest();
        let outcome = self
            .finalized_height
            .executed
            .lock()
            .get(&digest)
            .map(|b| Arc::clone(&b.outcome));
        (digest, outcome)
    }

    async fn finalized(
        &mut self,
        (context, _): (E, Self::Context),
        block: &Self::Block,
        (digest, captured): Self::Captured,
        readers: EvmReaders<E, S>,
    ) {
        let finalized_at = context.current();
        let height = block.number();
        let eth_hash = block.eth_hash();
        self.record_eth_hash(height, eth_hash);

        // A builder must see the parent's nonce floors or a pool that has
        // already dropped the corresponding transactions.
        //
        //     capture --> apply --> prune pool --> remove floors
        //     |<---------- cached floors --------->|
        if let Some(outcome) = &captured {
            self.mempool.prune_nonces(&outcome.committed_nonces);
            self.mempool.evict_hashes(&outcome.rejected_hashes);
        }
        self.finalized_height
            .executed
            .lock()
            .retain(|_, block| block.outcome.height > height);

        let next_base_fee = eip1559_next_base_fee(&block.header, self.config.min_base_fee);
        self.mempool.set_base_fee(next_base_fee);

        // Release admission before notifying any external consumer.
        self.finalized_height.advance(height);
        *self.applying.take().expect("capture precedes apply") = Some(Applied {
            digest: Some(digest),
            timestamp: block.header.timestamp,
            genesis: None,
        });

        // Emit explicit state-sync gap if height jumped over skipped heights.
        {
            let mut last = self.last_outbox_height.lock();
            if let Some(prev) = *last
                && height > prev.saturating_add(1)
            {
                self.outbox.push_gap(prev, height.saturating_sub(1));
            }
            *last = Some(height);
        }

        // A missing outcome cannot tell us whether peer addresses changed.
        let refresh = captured.as_ref().is_none_or(|outcome| {
            outcome
                .diff
                .storage
                .iter()
                .any(|write| self.staking.changes_address(write.address, write.slot))
        });

        match captured {
            Some(outcome) => {
                let outcome = Arc::unwrap_or_clone(outcome);
                let extra = match ExtraData::decode(&block.header.extra_data) {
                    Ok(e) => e,
                    Err(err) => {
                        warn!(height, ?err, "malformed extra_data in finalized block");
                        ExtraData::new(
                            block.context.round.epoch().get(),
                            block.context.round.view().get(),
                        )
                    }
                };
                let finalized = Arc::new(FinalizedBlock {
                    finalized_at,
                    header: block.header.clone(),
                    hash: eth_hash,
                    transactions: block.transactions.clone(),
                    senders: outcome.senders,
                    receipts: outcome.receipts,
                    diff: outcome.diff,
                    qmdb_roots: QmdbRoots {
                        accounts_root: block.accounts_root,
                        storage_root: block.storage_root,
                        accounts_target: block.accounts_target.clone(),
                        storage_target: block.storage_target.clone(),
                        code_target: block.code_target.clone(),
                    },
                    voting_commitment: block.voting_commitment,
                    leader: Bytes::copy_from_slice(block.context.leader.as_ref()),
                    encoded_bytes: block.encode_size(),
                    epoch: extra.epoch,
                    view: extra.view,
                });
                self.outbox.push_block(finalized);
            }
            None => {
                // A restart can drop the cached receipts and diff. Consumers must backfill.
                warn!(
                    height,
                    "missing cached execution outcome on finalization; emitting outbox gap"
                );
                self.outbox.push_gap(height, height);
            }
        }

        // A name absent from the active set may still have a live connection
        // under an older key. Address edits must reach those sets too.
        if let Some(updates) = &mut self.validator_updates
            && let Some(info) = self.epocher.containing(block.height())
            && (refresh || block.height() == info.last())
        {
            let epoch = if block.height() == info.last() {
                info.epoch().next()
            } else {
                info.epoch()
            };
            let snapshot = QmdbStateSnapshot::new(readers.1);
            let result = if refresh {
                Bootstrap::from_snapshot(epoch, &self.staking, &snapshot).await
            } else {
                self.staking
                    .validators(epoch.get(), &snapshot)
                    .await
                    .map(|validators| Bootstrap {
                        epoch,
                        validators,
                        previous: Vec::new(),
                    })
            };
            let peers = match result {
                Ok(peers) => peers,
                Err(PolicyError::Closed) => return,
                Err(err) => {
                    panic!("failed to resolve finalized validators at height {height}: {err}")
                }
            };

            // Keep this view current until the driver has installed the update.
            let (ack, done) = oneshot::channel();
            let update = ValidatorUpdate {
                height: block.height(),
                peers,
                ack,
            };
            if updates.send(update).await.is_err() || done.await.is_err() {
                return;
            }
        }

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
