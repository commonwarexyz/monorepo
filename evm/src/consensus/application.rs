//! `glue::stateful::Application<E>` implementation bridging Simplex + `marshal` with 3-QMDB
//! authenticated state, `evm2` parallel execution, multi-epoch committee transitions,
//! and the bounded non-blocking outbox.

mod replay;

use crate::{
    Fork,
    consensus::{
        Committee, FinalizedHeightTracker, incoming::Incoming, presets::Checkpoint,
        provider::Applied,
    },
    mempool::{Ancestors, Branch, Mempool, Queued, decode},
    metrics::EvmMetrics,
    node::{Bootstrap, EvmConfig, Genesis},
    outbox::OutboxSender,
    parallel::{BlockExecution, InputTx, Prepared, Refill, execute_staged, trie},
    state::{
        BoundarySnapshot, Commit, EvmDatabases, EvmMerkleized, EvmReaders, EvmUnmerkleized,
        GenesisAccount, Image, PreloadedDb, QmdbStateSnapshot, StorageQmdb,
        compute_genesis_alloc_commitment, merge_genesis_and_diff, preload::Preload,
        preload_recent_block_hashes_from_ring,
    },
    types::{
        BlockLimits, EvmBlock, FinalizedBlock, QmdbRoots, StateDiff, VotingCommitment,
        block::{BlockFormat, Whole},
        state::{storage_db_key, storage_value_u256},
    },
};
use ahash::AHashMap;
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bloom, Bytes, U256};
use commonware_codec::{EncodeSize as _, Read};
use commonware_consensus::{
    Handoff, Heightable as _,
    simplex::{marshal::ancestry::Ancestry, types::Context},
    types::{Epoch, Epocher as _, Height, Round, View},
};
use commonware_cryptography::{
    Digested, Digestible as _,
    certificate::{Roster, ScopeCfg, Verifier},
    keccak256,
};
use commonware_evm_rules::{
    BASE_SYSTEM_ACCOUNTS, CanonicalReceipt, CwEvmTypes, EIP2935_HISTORY_ADDRESS, Extension,
    ExtraData, FeePolicy, PolicyError, StakingPolicy, compute_receipts_root, compute_state_root,
    compute_transactions_root, eip1559_next_base_fee,
    fee::next_base_fee,
    header::{OsakaHeaderInput, build_osaka_header},
};
use commonware_glue::stateful::{
    Application, ExecutionError, Finality, Input, Proposed,
    db::{DatabaseSet, Merkleized as _, qmdb::Merkleized},
};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Metrics, Spawner, Supervisor};
use commonware_storage::Context as StorageContext;
use commonware_utils::{
    channel::{mpsc, oneshot},
    sync::{AsyncMutex, Mutex, OwnedAsyncRwLockWriteGuard},
};
use evm2::env::BlockEnv;
use futures::{
    FutureExt as _, StreamExt as _,
    future::{BoxFuture, MaybeDone, maybe_done},
};
use std::{
    collections::{BTreeMap, VecDeque},
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::warn;

/// Hard safety ceiling preventing timestamp saturation at `u64::MAX`.
const MAX_VALID_TIMESTAMP: u64 = u64::MAX - 86_400;

/// Maximum unfinalized execution outcomes cached in memory during finality stalls.
const MAX_CACHED_OUTCOMES: usize = 64;

/// A finalized address refresh or the first roster of a new epoch.
pub(crate) struct ValidatorUpdate<N, Peer> {
    pub height: commonware_consensus::types::Height,
    pub peers: Bootstrap<N, Peer>,
    pub next_fork: B256,
    pub ack: oneshot::Sender<()>,
}

/// Cached execution output between `propose`/`process` and `capture`/`finalized`.
#[derive(Clone, Debug)]
pub struct CachedOutcome {
    parent: keccak256::Digest,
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
    next_fork: B256,
}

impl<B: Clone> FinalizedHeightTracker<B> {
    /// Prefer the latest executed round with a complete path to the applied block.
    /// An earlier round may finish executing after a competing proposal.
    pub(crate) fn pending(
        &self,
        applied: &Applied,
        senders: &[Address],
    ) -> Option<(B, u64, u64, Branch, B256)> {
        let cache = self.executed.lock();
        let height = applied.height;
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
            return Some((
                tip.batches.clone(),
                tip.timestamp,
                tip.base_fee,
                branch,
                tip.next_fork,
            ));
        }
        None
    }
}

// Only cancellation and shutdown can end a worker quietly.
fn worker_error(error: commonware_runtime::Error) -> ExecutionError {
    if error.is_closed_or_aborted() {
        ExecutionError::Closed
    } else {
        ExecutionError::Fatal(Box::new(error))
    }
}

type Receipts = (Vec<CanonicalReceipt>, Bloom, B256);
type ReceiptWork = MaybeDone<BoxFuture<'static, Result<Receipts, ExecutionError>>>;

/// Build the receipt trie while QMDB commits the final state.
fn receipt_trie<S: Strategy>(
    receipts: Vec<CanonicalReceipt>,
    strategy: &S,
) -> impl Future<Output = (Vec<CanonicalReceipt>, Bloom, B256)> + Send + 'static + use<S> {
    strategy.spawn(receipts.len(), move |pool| {
        let mut bloom = Bloom::ZERO;
        for receipt in &receipts {
            bloom.accrue_bloom(&receipt.logs_bloom);
        }
        let root = trie::root(&receipts, CanonicalReceipt::encoded_2718, &pool);
        (receipts, bloom, root)
    })
}

async fn receipts_done(mut trie: ReceiptWork) -> Result<Receipts, ExecutionError> {
    Pin::new(&mut trie).await;
    Pin::new(&mut trie)
        .take_output()
        .expect("receipt worker finished")
}

// Consuming the last buffered block subscribes to its parent. The EVM
// needs only the immediate parent, which may still be in flight.
async fn read_parent<B: commonware_consensus::Block>(
    mut ancestry: impl Ancestry<B>,
) -> Option<Digested<B>> {
    match ancestry.peek() {
        Some(block) => Some(block.clone()),
        None => ancestry.next().await,
    }
}

// Keep a local preview open until the proposal request. A follower
// has the complete transaction sequence as soon as the block arrives.
//
//   parent N   seal state and receipts ---------> encode and disperse
//   child N+1  update reads ----+
//              select ----------+--> execute prefix --> refill --> seal
struct Preview {
    // A received block can only be reused for its own digest. A local
    // selection belongs to the next proposal in this leader's term.
    received: Option<keccak256::Digest>,
    block: BlockEnv<CwEvmTypes>,
    inputs: Vec<InputTx>,
    rejected: Vec<B256>,
    prepared: Result<Prepared, Preload>,
}

#[derive(Default)]
struct Ready {
    image: Option<Image>,
    preview: Option<Preview>,
}

struct Next {
    parent: keccak256::Digest,
    worker: AsyncMutex<Option<BoxFuture<'static, Result<Ready, ExecutionError>>>>,
}

// Only a local proposal draws additional transactions from the pool.
enum Source<'a> {
    Proposal(Box<Selection>),
    Block(keccak256::Digest, &'a AccessList),
}

struct Selection {
    ancestors: Ancestors,
    limits: BlockLimits,
    fork: Fork,
    deadline: SystemTime,
}

impl Selection {
    // This cursor excludes rows already tried in the current proposal. Only
    // the nonces returned by execution can advance the next block's floor.
    fn reserve(&mut self, inputs: &[InputTx]) {
        for input in inputs {
            let tx = input.tx.inner();
            if let Some(next) = tx.nonce().checked_add(1) {
                self.ancestors
                    .consumed
                    .insert((input.tx.signer(), tx.nonce_key()), next);
            } else {
                self.ancestors
                    .rejected
                    .insert(alloy_primitives::keccak256(&input.raw));
            }
        }
    }
}

// Only the first waiter can use the positions from the worker's batch.
// A replacement caller accepts the computed values and resolves fresh
// positions on its own fork.
struct Execution<E: StorageContext + Spawner, S: Strategy> {
    output: BlockExecution,
    root: B256,
    trie: ReceiptWork,
    successor: BoxFuture<'static, Ready>,
    staged: Option<Commit<E, S>>,
}

type ReplayCache<E, S> = Arc<replay::Cache<Result<Execution<E, S>, ExecutionError>>>;

/// Execution depends only on the certificate verifier and its stable names.
/// A host can use an indexed verifier across changes of signing scheme.
pub struct EvmApplication<E, V, Staking, S, F = Whole>
where
    E: StorageContext + Spawner + Supervisor + Clock + Metrics,
    V: Roster,
    F: BlockFormat<V::Name>,
    Staking: StakingPolicy<V::Name>,
    S: Strategy,
{
    config: Arc<EvmConfig>,
    voting: Option<Checkpoint<V::Name>>,
    pub(crate) genesis: Arc<Genesis<V::Name, Staking::Peer>>,
    staking: Staking,
    mempool: Arc<Mempool>,
    builder: Arc<E>,
    next: Arc<Mutex<Option<Arc<Next>>>>,
    pub(super) leader_timeout: Duration,
    pub(super) incoming: Arc<Incoming<EvmBlock<V::Name, F>>>,
    replay: ReplayCache<E, S>,
    outbox: OutboxSender,
    finalized_height: FinalizedHeightTracker<EvmMerkleized<E, S>>,
    metrics: EvmMetrics,
    // Transaction execution can use a separate pool from consensus,
    // signature verification and commitments.
    strategy: S,
    shared: S,
    recent_eth_hashes: Arc<Mutex<BTreeMap<u64, B256>>>,
    last_outbox_height: Arc<Mutex<Option<u64>>>,
    validator_updates: Option<mpsc::Sender<ValidatorUpdate<V::Name, Staking::Peer>>>,
    applying: Option<OwnedAsyncRwLockWriteGuard<Option<Applied>>>,
    _marker: std::marker::PhantomData<(E, V, F)>,
}

impl<E, V, Staking, S, F> Clone for EvmApplication<E, V, Staking, S, F>
where
    E: StorageContext + Spawner + Supervisor + Clock + Metrics,
    V: Roster,
    F: BlockFormat<V::Name>,
    Staking: StakingPolicy<V::Name>,
    S: Strategy,
{
    fn clone(&self) -> Self {
        Self {
            config: Arc::clone(&self.config),
            voting: self.voting,
            genesis: Arc::clone(&self.genesis),
            staking: self.staking.clone(),
            mempool: Arc::clone(&self.mempool),
            builder: Arc::clone(&self.builder),
            next: Arc::clone(&self.next),
            leader_timeout: self.leader_timeout,
            incoming: Arc::clone(&self.incoming),
            replay: Arc::clone(&self.replay),
            outbox: self.outbox.clone(),
            finalized_height: self.finalized_height.clone(),
            metrics: self.metrics.clone(),
            strategy: self.strategy.clone(),
            shared: self.shared.clone(),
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
    F: BlockFormat<V::Name>,
    Staking: StakingPolicy<V::Name>,
    S: Strategy,
{
    /// Creates a new [`EvmApplication`] instance.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        builder: E,
        config: EvmConfig,
        voting: Option<Checkpoint<V::Name>>,
        genesis: Genesis<V::Name, Staking::Peer>,
        staking: Staking,
        mempool: Arc<Mempool>,
        outbox: OutboxSender,
        finalized_height: FinalizedHeightTracker<EvmMerkleized<E, S>>,
        metrics: EvmMetrics,
        strategy: S,
        shared: S,
    ) -> Self {
        Self {
            config: Arc::new(config),
            voting,
            genesis: Arc::new(genesis),
            staking,
            mempool,
            builder: Arc::new(builder),
            next: Arc::default(),
            leader_timeout: super::OrchestratorConfig::default().leader_timeout,
            incoming: Arc::default(),
            replay: Arc::default(),
            outbox,
            finalized_height,
            metrics,
            strategy,
            shared,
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

    // The parent has already passed execution or is a certified sync anchor.
    // A missing local implementation cannot make a certified parent invalid.
    fn rules(&self, height: u64, epoch: Epoch, id: B256) -> Result<Fork, ExecutionError> {
        let info = self.config.forks.containing(Height::new(height));
        if !info.is_some_and(|info| info.epoch() == epoch) {
            return Err(ExecutionError::Invalid(
                "height outside consensus epoch".into(),
            ));
        }
        self.config.forks.resolve(epoch.get(), id).map_err(|error| {
            tracing::error!(%error, "cannot execute the active protocol revision");
            ExecutionError::Closed
        })
    }

    // The final transaction can change both the rules and the voting keys.
    //
    //   last block of e --> seal storage --> resolve e+1 --> bind to header and proposal
    //                            ^
    //   applied state -----------|  may still be several blocks behind
    async fn child_rules(
        &self,
        height: u64,
        current: B256,
        storage: &Merkleized<StorageQmdb<E, S>>,
    ) -> Result<(B256, Option<VotingCommitment>), ExecutionError> {
        let Some(child) = height.checked_add(1).map(Height::new) else {
            return Ok((current, None));
        };
        let Some(next) = self
            .config
            .forks
            .containing(child)
            .filter(|info| info.first() == child)
        else {
            return Ok((current, None));
        };

        // Both decisions read the same speculative branch.
        let snapshot = BoundarySnapshot(storage);
        let epoch = next.epoch();
        let policy_error = |err| match err {
            PolicyError::Closed => ExecutionError::Closed,
            PolicyError::Stale => ExecutionError::Stale,
            PolicyError::State(cause) => ExecutionError::Fatal(cause),
            other => ExecutionError::Invalid(other.to_string()),
        };
        let id = self
            .config
            .forks
            .active(epoch.get(), &self.staking, &snapshot)
            .await
            .map_err(policy_error)?;
        let Some(checkpoint) = self.voting else {
            return Ok((id, None));
        };
        let validators = self
            .staking
            .validators(epoch.get(), &snapshot)
            .await
            .map_err(policy_error)?;
        let committee = Committee::from_peers::<Staking>(self.config.chain_id, epoch, &validators);
        let votes = checkpoint(&committee).map_err(|e| ExecutionError::Invalid(e.to_string()))?;
        Ok((id, Some(votes)))
    }

    fn insert_cached_outcome(
        &self,
        digest: keccak256::Digest,
        block: &EvmBlock<V::Name, F>,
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
                round: block.context.round,
                timestamp: block.header.timestamp,
                // Admission resolves the child's pricing rule from next_fork.
                base_fee: eip1559_next_base_fee(&block.header, 0),
                next_fork: block.next_fork,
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

    /// Decode once for staging, conflict detection and execution.
    fn input(
        chain_id: u64,
        raw: &Bytes,
        hint: Option<B256>,
        extension: Option<Extension>,
    ) -> Result<InputTx, ExecutionError> {
        let (tx, sender) = decode(raw, chain_id, extension)
            .map_err(|err| ExecutionError::Invalid(err.to_string()))?;
        Ok(InputTx {
            raw: raw.clone(),
            tx: Arc::new(Recovered::new_unchecked(tx, sender)),
            hint,
            verified: None,
        })
    }

    fn system_reads(&self, height: u64, beneficiary: Address, fees: FeePolicy) -> Preload {
        // System calls and fee settlement use the same parent as every worker.
        let mut keys = Preload::default();
        keys.accounts.push(EIP2935_HISTORY_ADDRESS);
        keys.accounts.extend(BASE_SYSTEM_ACCOUNTS);
        keys.storage
            .push((EIP2935_HISTORY_ADDRESS, U256::from((height - 1) % 8191)));
        keys.accounts.extend(fees.tip_recipient(beneficiary));
        keys.accounts.extend(self.staking.system_accounts());
        keys
    }

    // A different revision must decode the original bytes before use.
    fn decode_candidates(
        chain_id: u64,
        selected: (Vec<Arc<Queued>>, Vec<B256>),
        fork: Fork,
        strategy: &impl Strategy,
    ) -> (Vec<InputTx>, Vec<B256>) {
        let (entries, mut rejected) = selected;
        let id = fork.id();
        let (inputs, malformed) = strategy.map_partition_collect_vec(&entries, |entry| {
            let tx = &entry.tx;
            let input = match entry.decoded(id) {
                Some((recovered, verified)) if recovered.inner().chain_id() == Some(chain_id) => {
                    Some(InputTx {
                        raw: tx.raw.clone(),
                        tx: recovered,
                        hint: tx.authorization_hint,
                        verified,
                    })
                }
                _ => Self::input(chain_id, &tx.raw, tx.authorization_hint, fork.extension)
                    .ok()
                    .filter(|input| tx.matches_decoded(&input.tx)),
            };
            (tx.hash, input)
        });
        rejected.extend(malformed);
        (inputs, rejected)
    }

    fn set_parent(&self, parent: keccak256::Digest, worker: BoxFuture<'static, Ready>) {
        self.set_next(parent, async move { Ok(worker.await) }.boxed());
    }

    fn set_next(
        &self,
        parent: keccak256::Digest,
        worker: BoxFuture<'static, Result<Ready, ExecutionError>>,
    ) {
        *self.next.lock() = Some(Arc::new(Next {
            parent,
            worker: AsyncMutex::new(Some(worker)),
        }));
    }

    // Keep the worker in its slot while waiting. A second waiter can
    // resume a canceled call. A sibling never waits for this parent.
    async fn take_parent(&self, parent: keccak256::Digest) -> Result<Ready, ExecutionError> {
        let Some(next) = self
            .next
            .lock()
            .as_ref()
            .filter(|n| n.parent == parent)
            .cloned()
        else {
            return Ok(Ready::default());
        };
        let mut slot = next.worker.lock().await;
        let Some(worker) = slot.as_mut() else {
            return Ok(Ready::default());
        };
        let ready = worker.await;
        *slot = None;
        ready
    }

    fn seal(
        &self,
        staged: Commit<E, S>,
        diff: StateDiff,
    ) -> BoxFuture<'static, Result<(EvmMerkleized<E, S>, StateDiff), ExecutionError>> {
        let pool = self.shared.clone();
        let task = self
            .builder
            .child("seal")
            .shared(true)
            .spawn(move |_| async move {
                let commitment = staged.commit(diff, &pool).await;
                if let Err(ExecutionError::Fatal(cause)) = &commitment {
                    panic!("proposal commitment failed with {cause:?}");
                }
                commitment
            })
            .abort_on_drop();
        async move { task.join().await.map_err(worker_error)? }.boxed()
    }

    fn block_env(
        &self,
        fork: Fork,
        height: u64,
        timestamp: u64,
        base_fee: u64,
        beneficiary: Address,
        epoch: u64,
    ) -> BlockEnv<CwEvmTypes> {
        BlockEnv::<CwEvmTypes> {
            number: U256::from(height),
            timestamp: U256::from(timestamp),
            gas_limit: U256::from(fork.block_gas_limit),
            basefee: U256::from(base_fee),
            beneficiary,
            ext: fork.environment(epoch),
            ..Default::default()
        }
    }

    // Only the user transactions can run ahead. The caller of process
    // checks the header, parent and clock before consuming the result.
    fn preview_received(
        chain: u64,
        parent: BlockEnv<CwEvmTypes>,
        incoming: (keccak256::Digest, Arc<EvmBlock<V::Name, F>>),
        image: &Image,
        staking: &Staking,
        strategy: &S,
        signatures: &S,
    ) -> Option<Preview> {
        let (digest, child) = incoming;
        let header = &child.header;
        let limits = BlockLimits::new(parent.gas_limit.to()).ok()?;
        if child.transactions.is_empty()
            || child.context.round.epoch().get() != parent.ext.epoch
            || header.number != parent.number.to::<u64>().checked_add(1)?
            || header.gas_limit != limits.gas()
            || !limits.fits(child.transactions.iter(), &child.supplemental)
        {
            return None;
        }
        let block = BlockEnv::<CwEvmTypes> {
            number: U256::from(header.number),
            timestamp: U256::from(header.timestamp),
            gas_limit: parent.gas_limit,
            basefee: U256::from(header.base_fee_per_gas?),
            beneficiary: header.beneficiary,
            ext: parent.ext,
            ..Default::default()
        };
        let inputs = strategy
            .try_map_collect_vec(&child.transactions, |raw| {
                Self::input(chain, raw, None, block.ext.extension)
            })
            .ok()?;
        let prepared = Prepared::run(
            chain, staking, strategy, signatures, &image.db, block, &inputs,
        );
        Some(Preview {
            received: Some(digest),
            block,
            inputs,
            rejected: Vec::new(),
            prepared,
        })
    }

    // Race the next offer against the seal. The replay slot owns the
    // image on both sides of every await, even if this waiter leaves.
    //
    //   image     advance --> ready ------------------> execute child
    //   hint                          child arrives ------^
    //   seal               [------------------------------------]
    async fn follow(
        &self,
        parent: keccak256::Digest,
        block: BlockEnv<CwEvmTypes>,
        worker: &mut BoxFuture<'static, Ready>,
    ) {
        self.incoming.available(parent).await;
        let mut ready = worker.as_mut().await;
        if ready.image.is_some()
            && ready.preview.is_none()
            && let Some(child) = self.incoming.child(parent)
        {
            let chain = self.config.chain_id;
            let signatures = self.shared.clone();
            let staking = self.staking.clone();
            *worker = self
                .strategy
                .spawn(child.1.transactions.len(), move |pool| {
                    let image = ready.image.as_ref().expect("parent image");
                    ready.preview = Self::preview_received(
                        chain,
                        block,
                        child,
                        image,
                        &staking,
                        &pool,
                        &signatures,
                    );
                    ready
                })
                .boxed();
        } else {
            *worker = futures::future::ready(ready).boxed();
        }
    }

    fn select_next(
        &self,
        ancestors: Ancestors,
        limits: BlockLimits,
        base_fee: u64,
        fork: Fork,
    ) -> impl Future<Output = (Vec<InputTx>, Vec<B256>)> + Send + 'static + use<E, V, Staking, S, F>
    {
        let pool = Arc::clone(&self.mempool);
        let chain = self.config.chain_id;
        self.strategy
            .spawn(pool.status().0 as usize, move |strategy| {
                let entries = pool.select_after(&strategy, &ancestors, limits, base_fee);
                Self::decode_candidates(chain, entries, fork, &strategy)
            })
    }

    fn start_child(
        &self,
        parent: BoxFuture<'static, Ready>,
        selection: impl Future<Output = (Vec<InputTx>, Vec<B256>)> + Send + 'static,
        block: BlockEnv<CwEvmTypes>,
    ) -> BoxFuture<'static, Ready> {
        // The selection and decoded image are independent. Join them before
        // dispatching the child so no worker waits for a job on its own stack.
        let chain = self.config.chain_id;
        let strategy = self.strategy.clone();
        let staking = self.staking.clone();
        let signatures = self.shared.clone();
        async move {
            let (mut ready, (inputs, rejected)) = futures::join!(parent, selection);
            if ready.image.is_none() || (inputs.is_empty() && rejected.is_empty()) {
                return ready;
            }

            // A read of the parent's hash still requires the sealed header.
            strategy
                .spawn(inputs.len(), move |strategy| {
                    let image = ready.image.as_ref().expect("decoded parent");
                    let prepared = Prepared::run(
                        chain,
                        &staking,
                        &strategy,
                        &signatures,
                        &image.db,
                        block,
                        &inputs,
                    );
                    ready.preview = Some(Preview {
                        received: None,
                        block,
                        inputs,
                        rejected,
                        prepared,
                    });
                    ready
                })
                .await
        }
        .boxed()
    }

    // After a restart the decoded view may lack the next history slot.
    // Fetch it before detaching the in-memory work from this request.
    async fn history(
        image: &mut Option<Image>,
        batches: &EvmUnmerkleized<E, S>,
        height: u64,
        parent: B256,
    ) -> Result<(), ExecutionError> {
        let Some(view) = image else { return Ok(()) };
        view.parent(height, parent);
        let slot = U256::from((height - 1) % 8191);
        if view
            .db
            .loaded_storage(&EIP2935_HISTORY_ADDRESS, &slot)
            .is_none()
        {
            let key = storage_db_key(EIP2935_HISTORY_ADDRESS, slot);
            let previous = batches
                .1
                .get(&key)
                .await
                .map_err(crate::state::map_batch_err)?;
            view.db.insert_storage(
                EIP2935_HISTORY_ADDRESS,
                slot,
                previous.as_ref().map_or(U256::ZERO, storage_value_u256),
            );
        }
        Ok(())
    }

    /// Resolve missing reads against the supplied parent. A preview can
    /// finish on its own image or replay from the same QMDB batches.
    #[allow(clippy::too_many_arguments)]
    fn execute(
        &self,
        env: &E,
        batches: EvmUnmerkleized<E, S>,
        parent: B256,
        block: BlockEnv<CwEvmTypes>,
        mut txs: Vec<InputTx>,
        mut image: Option<Image>,
        attempt: Option<Result<Prepared, Preload>>,
        source: Source<'_>,
    ) -> BoxFuture<'static, Result<Execution<E, S>, ExecutionError>> {
        let pool = Arc::clone(&self.mempool);
        let incoming = Arc::clone(&self.incoming);
        let budget = self.config.state_cache_bytes;
        let height = block.number.to::<u64>();
        let mut block_hashes = self.recent_hashes_map();
        block_hashes.insert(height - 1, parent);
        let mut keys = self.system_reads(height, block.beneficiary, block.ext.fee_policy);
        let (received, mut selection) = match source {
            Source::Block(digest, supplemental) => {
                keys.access_list(supplemental);
                (Some(digest), None)
            }
            Source::Proposal(selection) => (None, Some(selection)),
        };
        let genesis = Arc::clone(&self.genesis);
        let chain = self.config.chain_id;
        let fees = block.ext.fee_policy;
        let staking = self.staking.clone();
        let strategy = self.strategy.clone();
        let signatures = self.shared.clone();
        let worker = env
            .child("execution")
            .shared(true)
            .spawn(move |ctx| async move {
                // Advance a private cursor. A replay has neither a pool
                // selection nor a deadline and must consume the entire body.
                let mut rejected = Vec::new();
                let deadline = selection.as_ref().map(|s| s.deadline);
                let expired = || deadline.is_some_and(|deadline| ctx.current() >= deadline);
                let mut next = selection.as_mut().map(|selection| {
                    selection.reserve(&txs);
                    let mut pending = VecDeque::new();
                    let strategy = &strategy;
                    let rejected = &mut rejected;
                    let ctx = &ctx;
                    move |gas| {
                        if ctx.current() >= selection.deadline {
                            return Vec::new();
                        }

                        // Only gas charged by earlier calls reduces the next budget.
                        let entries = pool.select_remaining(
                            strategy,
                            &selection.ancestors,
                            selection.limits,
                            block.basefee.to(),
                            gas,
                            &mut pending,
                        );
                        let (inputs, invalid) =
                            Self::decode_candidates(chain, entries, selection.fork, strategy);
                        if ctx.current() >= selection.deadline {
                            return Vec::new();
                        }
                        // Rebuild nonce prefixes after a failed decode.
                        if !invalid.is_empty() {
                            pending.clear();
                            selection.ancestors.rejected.extend(invalid.iter().copied());
                        }
                        rejected.extend(invalid);
                        selection.reserve(&inputs);
                        inputs
                    }
                });
                let mut proposal = next.as_mut().map(|next| Refill {
                    next,
                    expired: &expired,
                });
                let mut refill = proposal.as_mut();

                // History is known only once the parent header is complete.
                Self::history(&mut image, &batches, height, parent).await?;
                let mut result = None;
                if let Some(view) = &mut image {
                    let trial = attempt.unwrap_or_else(|| {
                        Prepared::run(
                            chain,
                            &staking,
                            &strategy,
                            &signatures,
                            &view.db,
                            block,
                            &txs,
                        )
                    });
                    match trial {
                        Err(observed) => keys.extend(vec![observed]),
                        Ok(mut trial) => {
                            if received.is_some() {
                                trial.include_reads(&keys, &view.db);
                            }
                            let finished = trial
                                .finish::<_, E, S>(
                                    refill.as_deref_mut(),
                                    chain,
                                    &staking,
                                    fees,
                                    &strategy,
                                    &signatures,
                                    view,
                                    &batches,
                                    block,
                                    parent,
                                    &mut txs,
                                )
                                .await;
                            match finished {
                                Ok(pair) => result = Some(pair),
                                Err(ExecutionError::Invalid(_)) => {
                                    let _ = view.db.take_misses();
                                }
                                Err(error) => return Err(error),
                            }
                        }
                    }
                }

                // A fork without decoded state starts from its own batches.
                let (mut output, staged, root, checks) =
                    if let Some((output, root, checks)) = result {
                        (output, Commit::Changed(batches), root, checks)
                    } else {
                        preload_recent_block_hashes_from_ring(&batches, height, &mut block_hashes)
                            .await?;
                        let db = if height == 1 && !genesis.alloc.is_empty() {
                            PreloadedDb::from_genesis_alloc(&genesis.alloc, block_hashes)
                        } else {
                            PreloadedDb {
                                block_hashes,
                                ..Default::default()
                            }
                        };
                        let (output, staged, root) = execute_staged(
                            chain,
                            &staking,
                            fees,
                            &strategy,
                            &signatures,
                            batches,
                            db,
                            keys,
                            block,
                            parent,
                            txs,
                            refill,
                        )
                        .await?;
                        (output, Commit::Loaded(staged), root, Default::default())
                    };

                output.rejected_hashes.extend(rejected);

                // Both the original and any resumed seal include the allocation.
                if height == 1 && !genesis.alloc.is_empty() {
                    output.diff = merge_genesis_and_diff(&genesis.alloc, &output.diff);
                }

                // Advance the private view while the caller seals this block.
                // Cancellation leaves the work with the replay result. Only
                // a validated parent publishes it for the next request.
                let loaded = staged.reads();
                let diff = output.diff.clone();
                let commitments = signatures.clone();
                let successor = strategy
                    .spawn(diff.accounts.len() + diff.storage.len(), move |pool| {
                        let image = image
                            .unwrap_or_default()
                            .advance(loaded, &diff, &pool, budget);
                        let preview = image.as_ref().and_then(|image| {
                            let child = incoming.child(received?)?;
                            Self::preview_received(
                                chain,
                                block,
                                child,
                                image,
                                &staking,
                                &pool,
                                &signatures,
                            )
                        });
                        Ready { image, preview }
                    })
                    .boxed();

                // Keep the verdict with this execution across a canceled
                // seal. Both callers wait here before publishing the batch.
                //
                //   signatures  [------------------]+
                //   receipts           [-----------]+--> verified receipts --+
                //   QMDB                [--------------------] --------------+--> check roots
                let receipts = std::mem::take(&mut output.receipts);
                let trie = receipt_trie(receipts, &commitments);
                let verified = async move {
                    checks
                        .finish()
                        .await
                        .map_err(|_| ExecutionError::Invalid("invalid account signature".into()))?;
                    Ok(trie.await)
                };
                Ok(Execution {
                    output,
                    root,
                    trie: maybe_done(verified.boxed()),
                    successor,
                    staged: Some(staged),
                })
            })
            .abort_on_drop();

        async move { worker.join().await.map_err(worker_error)? }.boxed()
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
    type Captured = Option<Arc<CachedOutcome>>;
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
        let fork = self.config.forks.genesis();
        let next_fork = fork.id();
        let genesis_alloc_root =
            compute_genesis_alloc_commitment(self.config.chain_id, &self.genesis.alloc);
        let state_root = compute_state_root(
            genesis_alloc_root,
            B256::from_slice(stor_target.root.as_ref()),
            B256::from_slice(code_target.root.as_ref()),
            next_fork,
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
            gas_limit: fork.block_gas_limit,
            gas_used: 0,
            timestamp: self.config.genesis_timestamp,
            base_fee_per_gas: fork.base_fee.initial(),
            extra_data: ExtraData::new(0, 0),
        });
        let eth_hash = header.hash_slow();
        self.record_eth_hash(0, eth_hash);

        let zero_digest = keccak256::Digest::from([0u8; 32]);
        let genesis_leader = self
            .genesis
            .peers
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
                    F::genesis_parent(self.genesis.peers.validators.len()),
                ),
            },
            parent: zero_digest,
            next_fork,
            voting_commitment: self.voting.map(|checkpoint| {
                let committee = Committee::from_peers::<Staking>(
                    self.config.chain_id,
                    Epoch::zero(),
                    &self.genesis.peers.validators,
                );
                checkpoint(&committee).expect("validated genesis committee")
            }),
            header,
            transactions: Vec::new(),
            supplemental: AccessList::default(),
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
        ancestry: impl Ancestry<Self::Block>,
        batches: EvmUnmerkleized<E, S>,
        _input: Input<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, E>>, ExecutionError> {
        // Leave the second half of the leader timeout for sealing and
        // dissemination. Simplex owns cancellation of the proposal.
        let started = env.current();
        let deadline = started
            .checked_add(self.leader_timeout / 2)
            .unwrap_or(started);
        let Some(parent_digested) = read_parent(ancestry).await else {
            return Ok(None);
        };
        let parent_digest = parent_digested.digest();
        let parent = parent_digested.inner();
        let parent_eth_hash = parent.eth_hash();
        let height = parent.number().saturating_add(1);
        let fork = self.rules(height, consensus_ctx.round.epoch(), parent.next_fork)?;
        let base_fee = fork.base_fee.next(&parent.header);

        // An idle chain still advances epochs and consumes voting keys.
        // Wake on admission and sample the clock after the wait.
        if parent.transactions.is_empty() {
            self.mempool
                .wait_for_pending(&env, self.config.empty_block_wait)
                .await;
        }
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

        // Reuse private work only on its own parent and the predicted
        // round. The exact block environment includes the fee and epoch.
        let limits = BlockLimits::new(fork.block_gas_limit)
            .map_err(|err| ExecutionError::Invalid(err.to_string()))?;
        let matches = |block: &BlockEnv<CwEvmTypes>| {
            parent.context.round.epoch() == consensus_ctx.round.epoch()
                && parent.context.round.view().get().checked_add(1) == Some(view)
                && parent.context.leader == consensus_ctx.leader
                && block.timestamp <= U256::from(timestamp)
                && *block
                    == self.block_env(
                        fork,
                        height,
                        block.timestamp.to(),
                        base_fee,
                        self.config.beneficiary,
                        epoch,
                    )
        };
        let Ready { image, preview } = self.take_parent(parent_digest).await?;
        let (block, inputs, rejected, attempt) = match preview
            .filter(|p| p.received.is_none() && matches(&p.block))
        {
            Some(p) => (p.block, p.inputs, p.rejected, Some(p.prepared)),
            None => {
                let block = self.block_env(
                    fork,
                    height,
                    timestamp,
                    base_fee,
                    self.config.beneficiary,
                    epoch,
                );
                let entries =
                    self.mempool
                        .select_after(&self.strategy, &ancestors, limits, base_fee);
                let (inputs, rejected) =
                    Self::decode_candidates(self.config.chain_id, entries, fork, &self.strategy);
                (block, inputs, rejected, None)
            }
        };

        // Seal exactly once, after the last batch. History, tips and the
        // validator hook all belong to the complete block.
        ancestors.rejected.extend(rejected.iter().copied());
        let Execution {
            mut output,
            root: transactions_root,
            trie,
            successor,
            staged,
        } = self
            .execute(
                &env,
                batches,
                parent_eth_hash,
                block,
                inputs,
                image,
                attempt,
                Source::Proposal(Box::new(Selection {
                    ancestors: ancestors.clone(),
                    limits,
                    fork,
                    deadline,
                })),
            )
            .await?;
        output.rejected_hashes.extend(rejected);
        let mut commit = self.seal(
            staged.expect("proposer owns its batches"),
            std::mem::take(&mut output.diff),
        );
        let timestamp = block.timestamp.to::<u64>();
        let included_senders = output.included_senders;
        let gas_used = output.gas_used;
        let committed_nonces = output.committed_nonces;
        assert!(limits.fits(output.included_raws.iter(), &output.supplemental));
        let transactions = output.included_raws;

        // The child can prepare a prefix while this block commits.
        let next = height.checked_add(1).filter(|&next| {
            fork.term_length > 1
                && !transactions.is_empty()
                && self.mempool.status().0 > transactions.len() as u64
                && self
                    .config
                    .forks
                    .containing(commonware_consensus::types::Height::new(next))
                    .is_some_and(|info| info.epoch() == consensus_ctx.round.epoch())
        });
        let mut worker = if let Some(next) = next {
            ancestors.consumed.extend(committed_nonces.iter().copied());
            ancestors
                .rejected
                .extend(output.rejected_hashes.iter().copied());
            let fee =
                fork.base_fee
                    .resolve(next_base_fee(base_fee, fork.block_gas_limit, gas_used, 0));
            let selection = self.select_next(ancestors, limits, fee, fork);
            let clock = env
                .current()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let block_env = self.block_env(
                fork,
                next,
                clock.max(timestamp).min(MAX_VALID_TIMESTAMP),
                fee,
                self.config.beneficiary,
                epoch,
            );
            self.start_child(successor, selection, block_env)
        } else {
            successor
        };

        // The parent's commitment is the only prerequisite for its header.
        // Carry the child's work across the handoff even if it is waiting
        // for a queue lock or its private view.
        //
        //   parent    seal -----------------> header --> publish
        //   child     select -> execute ---------------+--> refill on request
        let ((acc_m, stor_m, code_m), diff) = commonware_macros::select! {
            result = &mut commit => result?,
            ready = worker.as_mut() => {
                worker = futures::future::ready(ready).boxed();
                commit.await?
            },
        };
        let accounts_root = acc_m.root();
        let storage_root = stor_m.root();
        let accounts_target = acc_m.target();
        let storage_target = stor_m.target();
        let code_target = code_m.target();

        let (next_fork, voting_commitment) =
            self.child_rules(height, parent.next_fork, &stor_m).await?;
        let state_root = compute_state_root(
            B256::from_slice(accounts_root.as_ref()),
            B256::from_slice(storage_root.as_ref()),
            B256::from_slice(code_target.root.as_ref()),
            next_fork,
        );
        let (receipts, logs_bloom, receipts_root) = receipts_done(trie).await?;

        let header = build_osaka_header(OsakaHeaderInput {
            parent_hash: parent_eth_hash,
            beneficiary: self.config.beneficiary,
            state_root,
            transactions_root,
            receipts_root,
            logs_bloom,
            number: height,
            gas_limit: fork.block_gas_limit,
            gas_used,
            timestamp,
            base_fee_per_gas: base_fee,
            extra_data: ExtraData::new(epoch, view),
        });

        let block = EvmBlock {
            context: consensus_ctx,
            parent: parent_digest,
            next_fork,
            voting_commitment,
            header,
            transactions,
            supplemental: output.supplemental,
            accounts_root,
            storage_root,
            accounts_target,
            storage_target,
            code_target,
        };
        let block = Digested::compute(block, &self.shared).await;
        let digest = block.digest();
        let merkleized = (acc_m, stor_m, code_m);
        self.insert_cached_outcome(
            digest,
            block.inner(),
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
        if next.is_some() {
            // The node owns the preview across proposal requests.
            let task = self
                .builder
                .child("candidate")
                .spawn(move |_| worker)
                .abort_on_drop();
            self.set_next(
                digest,
                async move { task.join().await.map_err(worker_error) }.boxed(),
            );
        } else {
            self.set_parent(digest, worker);
        }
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
        let Some(parent_digested) = read_parent(ancestry).await else {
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
        let fork = self.rules(
            expected_height,
            consensus_ctx.round.epoch(),
            parent.next_fork,
        )?;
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
            let max_allowed = reference.saturating_add(fork.max_timestamp_drift_secs);
            if block.header.timestamp > max_allowed {
                return Err(ExecutionError::Invalid(format!(
                    "block timestamp {} exceeds drift bound {}",
                    block.header.timestamp, max_allowed
                )));
            }
        }
        if block.header.gas_limit != fork.block_gas_limit {
            return Err(ExecutionError::Invalid("gas_limit mismatch".into()));
        }
        let limits = BlockLimits::new(fork.block_gas_limit)
            .map_err(|err| ExecutionError::Invalid(err.to_string()))?;
        if !limits.fits(block.transactions.iter(), &block.supplemental) {
            return Err(ExecutionError::Invalid(
                "block exceeds gas-derived wire limits".into(),
            ));
        }
        let expected_base_fee = fork.base_fee.next(&parent.header);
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

        // A resumed worker already owns its view. A new worker can
        // reconstruct a missing view from the supplied parent batches.
        let parent_digest = parent_digested.digest();
        let Ready { image, preview } = self.take_parent(parent_digest).await?;
        let env_block = self.block_env(
            fork,
            expected_height,
            block.header.timestamp,
            expected_base_fee,
            block.header.beneficiary,
            extra.epoch,
        );

        // The worker owns its storage reads until completion. Only the
        // caller seals, so interruption cannot strand a half-sealed batch.
        let mut batches = Some(batches);
        let mut pending = self
            .replay
            .run(parent_digest, block_digest, || {
                // The block digest binds the ordered envelopes. A resumed
                // execution has already recovered these senders locally.
                let (inputs, attempt) = match preview
                    .filter(|p| p.received == Some(block_digest) && p.block == env_block)
                {
                    Some(preview) => (preview.inputs, Some(preview.prepared)),
                    None => match self
                        .strategy
                        .try_map_collect_vec(&block.transactions, |raw| {
                            Self::input(self.config.chain_id, raw, None, fork.extension)
                        }) {
                        Ok(inputs) => (inputs, None),
                        Err(error) => return futures::future::ready(Err(error)).boxed(),
                    },
                };
                self.execute(
                    &env,
                    batches.take().expect("worker starts once"),
                    block.header.parent_hash,
                    env_block,
                    inputs,
                    image,
                    attempt,
                    Source::Block(block_digest, &block.supplemental),
                )
            })
            .await;
        let Ok(done) = pending.get() else {
            return Err(pending.take().err().expect("execution failed"));
        };

        // Compare the transaction journals even on a warm or resumed replay.
        // A cache hit cannot excuse an omitted key.
        if done.output.supplemental != block.supplemental {
            return Err(ExecutionError::Invalid(
                "supplemental access list mismatch".into(),
            ));
        }

        // Reuse execution across a canceled seal without reusing the
        // canceled caller's journal positions or relying on its roots.
        let staged = match batches {
            Some(fresh) => Commit::Changed(fresh),
            None => done
                .staged
                .take()
                .expect("first caller owns the staged positions"),
        };
        let ((acc_m, stor_m, code_m), diff) = {
            let mut seal = std::pin::pin!(async {
                let commitment = staged
                    .commit(done.output.diff.clone(), &self.shared)
                    .await?;
                Pin::new(&mut done.trie).await;
                Ok::<_, ExecutionError>(commitment)
            });
            commonware_macros::select! {
                _ = self.follow(block_digest, env_block, &mut done.successor) => seal.await?,
                result = &mut seal => result?,
            }
        };

        // Only authenticated writes can select the next committee.
        if matches!(done.trie, MaybeDone::Done(Err(_))) {
            return Err(receipts_done(pending.take()?.trie).await.unwrap_err());
        }
        if acc_m.root() != block.accounts_root || stor_m.root() != block.storage_root {
            return Err(ExecutionError::Invalid(
                "QMDB canonical root mismatch".into(),
            ));
        }

        // The epoch lookup can suspend after sealing. Keep the execution
        // and its decoded state available until the last await.
        //
        //   verify      execute --> seal --> read next rules --X
        //   finalize       reuse --> seal --> read next rules --> take
        let (next_fork, voting_commitment) = self
            .child_rules(expected_height, parent.next_fork, &stor_m)
            .await?;
        let Execution {
            output,
            root: transactions_root,
            mut trie,
            successor: worker,
            ..
        } = pending.take()?;
        let (receipts, logs_bloom, receipts_root) = Pin::new(&mut trie)
            .take_output()
            .expect("receipt worker finished")?;
        let gas_used = output.gas_used;
        let committed_nonces = output.committed_nonces;
        if block.next_fork != next_fork || block.voting_commitment != voting_commitment {
            return Err(ExecutionError::Invalid(
                "unexpected child rules or voting commitment".into(),
            ));
        }
        let expected_state_root = compute_state_root(
            B256::from_slice(acc_m.root().as_ref()),
            B256::from_slice(stor_m.root().as_ref()),
            B256::from_slice(code_m.target().root.as_ref()),
            next_fork,
        );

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
            gas_limit: fork.block_gas_limit,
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
            block,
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
        self.set_parent(block_digest, worker);
        self.metrics.blocks_verified.inc();

        Ok(Some(merkleized))
    }

    async fn capture(
        &mut self,
        _context: (E, Self::Context),
        block: &Digested<Self::Block>,
        _batches: &EvmMerkleized<E, S>,
        _readers: EvmReaders<E, S>,
    ) -> Self::Captured {
        // Admission and startup must see all three stores on the same side of apply.
        // If apply is interrupted, no timestamp authorizes reads of a partial view.
        //
        //   capture ---- apply ---- prune pool ---- publish view ---- outbox
        //   |<------------------ apply lock ------------------>|
        let mut view = self.finalized_height.view.clone().write_owned().await;
        *view = None;
        self.applying = Some(view);

        // Active builders still need the parent's nonces while its batches apply.
        self.finalized_height
            .executed
            .lock()
            .get(&block.digest())
            .map(|b| Arc::clone(&b.outcome))
    }

    async fn finalized(
        &mut self,
        (context, _): (E, Self::Context),
        block: &Digested<Self::Block>,
        captured: Self::Captured,
        readers: EvmReaders<E, S>,
    ) {
        let digest = block.digest();
        let block = block.inner();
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
            self.mempool
                .prune_finalized(&outcome.committed_nonces, &self.strategy);
            self.mempool.evict_hashes(&outcome.rejected_hashes);
        }
        self.finalized_height
            .executed
            .lock()
            .retain(|_, block| block.outcome.height > height);

        // Publish the authenticated parent even when the child needs missing
        // code. Admission can name the revision the operator needs to install.
        let mut base_fee = eip1559_next_base_fee(&block.header, 0);
        if let Some(info) = self
            .config
            .forks
            .containing(Height::new(height.saturating_add(1)))
            && let Ok(fork) = self
                .config
                .forks
                .resolve(info.epoch().get(), block.next_fork)
        {
            base_fee = fork.base_fee.resolve(base_fee);
            self.mempool.set_base_fee(base_fee);
        }
        let view = Some(Applied {
            height,
            next_fork: block.next_fork,
            base_fee,
            digest: Some(digest),
            timestamp: block.header.timestamp,
            genesis: None,
        });
        self.finalized_height.advance(height);
        *self.applying.take().expect("capture precedes apply") = view;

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
                    next_fork: block.next_fork,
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
            && let Some(info) = self.config.forks.containing(block.height())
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
                    .peers(epoch.get(), &snapshot)
                    .await
                    .map(|current| Bootstrap {
                        epoch,
                        current,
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
                next_fork: block.next_fork,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BaseFee, BuiltEvmNode, Ed25519Preset, EvmNode, Forks, SchemeBuilder};
    use alloy_eips::eip2930::AccessListItem;
    use commonware_codec::{Decode as _, Encode as _};
    use commonware_consensus::{BoundedBlock as _, simplex::marshal::ancestry};
    use commonware_cryptography::{Secret, Signer as _, ed25519};
    use commonware_evm_rules::{
        ACCOUNT_MANAGER_ADDRESS, AdminValidatorPolicy, DEFAULT_BASE_FEE, StateSnapshot,
        StaticCommitteePolicy, TxAaNative, VALIDATOR_PRECOMPILE_ADDRESS, ValidatorPeer,
        aa::{AaAuthMode, wots::wallet::Wallet},
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, buffer::paged::CacheRef, deterministic};
    use commonware_utils::{
        NZU16, NZUsize,
        ordered::{Map, Set},
    };
    use core::task::Poll;
    use evm2::precompiles::Precompile;

    type Databases = EvmDatabases<deterministic::Context, Sequential>;

    async fn validator(
        context: &deterministic::Context,
        config: EvmConfig,
    ) -> BuiltEvmNode<
        deterministic::Context,
        Ed25519Preset,
        StaticCommitteePolicy<ed25519::PublicKey>,
        Sequential,
    > {
        let preset = Ed25519Preset::new(ed25519::PrivateKey::from_seed(1));
        let validators = Set::try_from(vec![preset.name()]).unwrap();
        EvmNode::builder(
            config,
            preset,
            StaticCommitteePolicy::new(validators),
            Sequential,
        )
        .build_components(context, CacheRef::new(NZU16!(4096), NZUsize!(64)))
        .await
        .unwrap()
    }

    #[test]
    fn staking_policy_owns_its_genesis_accounts_and_preload() {
        deterministic::Runner::default().start(|context| async move {
            // No contract backs a static committee.
            let static_node = validator(&context.child("fixed"), EvmConfig::default()).await;
            let app = &static_node.application;
            let reads = app.system_reads(1, Address::ZERO, app.config.forks.genesis().fee_policy);
            assert!(app.genesis_alloc().contains_key(&ACCOUNT_MANAGER_ADDRESS));
            assert!(reads.accounts.contains(&ACCOUNT_MANAGER_ADDRESS));
            assert!(
                !app.genesis_alloc()
                    .contains_key(&VALIDATOR_PRECOMPILE_ADDRESS)
            );
            assert!(!reads.accounts.contains(&VALIDATOR_PRECOMPILE_ADDRESS));

            // The on-chain policy installs its registry and requests it once per block.
            let preset = Ed25519Preset::new(ed25519::PrivateKey::from_seed(1));
            let peer = ValidatorPeer::symmetric(preset.name(), ([127, 0, 0, 1], 4100).into());
            let members = Map::try_from([(preset.name(), peer)]).unwrap();
            let policy = AdminValidatorPolicy::new(Address::ZERO, members);
            let built = EvmNode::builder(EvmConfig::default(), preset, policy, Sequential)
                .build_components(
                    &context.child("registry"),
                    CacheRef::new(NZU16!(4096), NZUsize!(64)),
                )
                .await
                .unwrap();
            let app = &built.application;
            assert_eq!(app.genesis_alloc()[&VALIDATOR_PRECOMPILE_ADDRESS].nonce, 1);
            let reads = app.system_reads(1, Address::ZERO, app.config.forks.genesis().fee_policy);
            assert_eq!(
                reads
                    .accounts
                    .iter()
                    .filter(|&&a| a == VALIDATOR_PRECOMPILE_ADDRESS)
                    .count(),
                1
            );
        });
    }

    #[derive(Clone)]
    struct BoundaryPolicy {
        committee: StaticCommitteePolicy<ed25519::PublicKey>,
        pause: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    }

    impl StakingPolicy<ed25519::PublicKey> for BoundaryPolicy {
        type Peer = ();

        fn precompiles(&self) -> Vec<Precompile<CwEvmTypes>> {
            self.committee.precompiles()
        }

        fn system_accounts(&self) -> Vec<Address> {
            self.committee.system_accounts()
        }

        async fn validators<R: StateSnapshot>(
            &self,
            epoch: u64,
            state: &R,
        ) -> Result<Map<ed25519::PublicKey, ()>, PolicyError> {
            self.committee.validators(epoch, state).await
        }

        async fn activation(
            &self,
            epoch: u64,
            _state: &impl StateSnapshot,
        ) -> Result<Option<(u64, B256)>, PolicyError> {
            let pause = self.pause.lock().take();
            if let Some(started) = pause {
                assert_eq!(epoch, 1);
                started.send(()).unwrap();
                futures::future::pending::<()>().await;
            }
            Ok(None)
        }
    }

    #[test]
    fn cold_replay_keeps_writes_when_the_sealing_caller_leaves() {
        deterministic::Runner::default().start(|context| async move {
            // The first non-genesis block selects the next epoch's rules.
            let preset = Ed25519Preset::new(ed25519::PrivateKey::from_seed(1));
            let config = EvmConfig {
                forks: Forks::new(Fork {
                    blocks_per_epoch: 2,
                    ..Default::default()
                })
                .unwrap(),
                ..Default::default()
            };
            let policy = BoundaryPolicy {
                committee: StaticCommitteePolicy::new(Set::try_from(vec![preset.name()]).unwrap()),
                pause: Arc::default(),
            };
            let built = EvmNode::builder(config, preset, policy, Sequential)
                .build_components(&context, CacheRef::new(NZU16!(4096), NZUsize!(64)))
                .await
                .unwrap();
            let db = Databases::init(context.child("db"), built.db_config, None).await;
            let mut app = built.application;
            let genesis = Digested::compute(app.genesis().await, &Sequential).await;
            let round = Context {
                round: Round::new(Epoch::zero(), View::new(1)),
                leader: genesis.inner().context.leader.clone(),
                parent: (View::zero(), genesis.digest()),
            };

            // Propose a real history write from the genesis allocation.
            let proposal = Box::pin(app.clone().propose(
                (context.child("build"), round.clone()),
                ancestry::from_iter([genesis.clone()]),
                Databases::new_batches(&db.readers()).await.unwrap(),
                Input {
                    upstream: (),
                    provider: (),
                },
            ))
            .await
            .unwrap()
            .unwrap();
            let expected = proposal.merkleized;
            let block = proposal.block;
            let chain = || ancestry::from_iter([block.clone(), genesis.clone()]);

            // Drop the candidate before the deterministic worker gets to run.
            let mut verifier = app.clone();
            let verify = Box::pin(verifier.process(
                (context.child("verify"), round.clone()),
                chain(),
                Databases::new_batches(&db.readers()).await.unwrap(),
                Finality::Candidate,
            ));
            assert!(verify.now_or_never().is_none());

            // A second waiter takes the positions and leaves during sealing.
            let mut sealing = app
                .replay
                .run(genesis.digest(), block.digest(), || {
                    panic!("lost the candidate")
                })
                .await;
            let done = sealing.get().as_mut().unwrap();
            assert!(!done.output.diff.storage.is_empty());
            assert!(matches!(done.staged.take(), Some(Commit::Loaded(_))));
            drop(sealing);

            // Cancel once more after sealing, inside the epoch lookup.
            let (started, waiting) = oneshot::channel();
            *app.staking.pause.lock() = Some(started);
            {
                let mut boundary = Box::pin(verifier.process(
                    (context.child("boundary"), round.clone()),
                    chain(),
                    Databases::new_batches(&db.readers()).await.unwrap(),
                    Finality::Candidate,
                ));
                commonware_macros::select! {
                    result = waiting => result.unwrap(),
                    _ = &mut boundary => panic!("missed the boundary lookup"),
                }
            }
            let mut retained = app
                .replay
                .run(genesis.digest(), block.digest(), || {
                    panic!("epoch lookup discarded the execution")
                })
                .await;
            let done = retained.get().as_mut().unwrap();
            assert!(Pin::new(&mut done.trie).output_mut().is_some());
            drop(retained);

            // Finalization consumes those writes and resolves its own positions.
            let actual = Box::pin(app.process(
                (context.child("finalize"), round),
                chain(),
                Databases::new_batches(&db.readers()).await.unwrap(),
                Finality::Finalized,
            ))
            .await
            .unwrap()
            .unwrap();
            let remaining = app.replay.run(genesis.digest(), block.digest(), || {
                futures::future::pending().boxed()
            });
            assert!(remaining.now_or_never().is_none(), "unclaimed execution");
            assert_eq!(expected.0.root(), actual.0.root());
            assert_eq!(expected.1.root(), actual.1.root());
            assert_eq!(expected.2.target(), actual.2.target());
            assert_eq!(expected.0.target(), actual.0.target());
            assert_eq!(expected.1.target(), actual.1.target());
        });
    }

    fn payment(wallet: &Wallet, config: &EvmConfig, nonce: u64) -> Bytes {
        payment_to(wallet, config, nonce, Address::repeat_byte(0x52), 1)
    }

    fn payment_to(
        wallet: &Wallet,
        config: &EvmConfig,
        nonce: u64,
        target: Address,
        tip: u128,
    ) -> Bytes {
        let call = TxAaNative {
            chain_id: config.chain_id,
            sender: wallet.address(),
            auth_mode: AaAuthMode::BootstrapPq as u8,
            nonce_key: 0,
            nonce,
            max_priority_fee_per_gas: tip,
            max_fee_per_gas: u128::from(config.forks.genesis().base_fee.initial()) * 2 + tip,
            gas_limit: 500_000,
            to: alloy_primitives::TxKind::Call(target),
            value: U256::from(17),
            data: Bytes::new(),
            access_list: Default::default(),
            access_mode: 0,
            bootstrap_spec: Bytes::new(),
            signers: Vec::new(),
        };
        wallet
            .payment(call, 1, nonce, |_| true)
            .unwrap()
            .encode_2718()
    }

    #[test]
    fn ready_payment_passes_a_cold_call_but_its_next_nonce_waits() {
        deterministic::Runner::default().start(|context| async move {
            // The first read names the second slot. Its nonzero value causes a paid revert.
            let mut config = EvmConfig::default();
            let target = Address::repeat_byte(0x53);
            let account = config.genesis_alloc.entry(target).or_default();
            account.code = Bytes::from_static(&[
                0x5f, 0x54, 0x54, 0x15, 0x60, 0x0a, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x00,
            ]);
            account.storage.insert(U256::ZERO, U256::ONE);
            account.storage.insert(U256::ONE, U256::from(9));
            let [a, b] = [71, 72].map(|seed| {
                let wallet = Wallet::native(&Secret::new([seed; 32]), config.chain_id);
                config
                    .genesis_alloc
                    .entry(wallet.address())
                    .or_default()
                    .balance = U256::MAX;
                wallet
            });
            let openings = [payment(&a, &config, 0), payment(&b, &config, 0)];
            let cold = payment_to(&a, &config, 1, target, 2);
            let next = payment(&a, &config, 2);
            let hot = payment(&b, &config, 1);
            let built = validator(&context, config).await;
            let db = Databases::init(context.child("db"), built.db_config, None).await;
            let mut app = built.application;
            let state = PreloadedDb::from_genesis_alloc(&app.genesis.alloc, Default::default());
            let genesis = Digested::compute(app.genesis().await, &Sequential).await;
            let turn = |view, parent| Context {
                round: Round::new(Epoch::zero(), View::new(view)),
                leader: genesis.inner().context.leader.clone(),
                parent: (View::new(view - 1), parent),
            };
            let submit = |raws: &[Bytes]| {
                for result in app.mempool.submit_batch_with_db_at(
                    raws,
                    &state,
                    &genesis.inner().header,
                    genesis.inner().next_fork,
                    &Sequential,
                ) {
                    result.unwrap();
                }
            };

            // Both wallets open on the same unfinalized parent.
            submit(&openings);
            let parent = Box::pin(app.clone().propose(
                (context.child("open"), turn(1, genesis.digest())),
                ancestry::from_iter([genesis.clone()]),
                Databases::new_batches(&db.readers()).await.unwrap(),
                Input {
                    upstream: (),
                    provider: (),
                },
            ))
            .await
            .unwrap()
            .unwrap();
            let digest = parent.block.digest();
            let ready = app.take_parent(digest).await.unwrap();
            let image = ready.image.unwrap();
            submit(&[cold.clone(), hot.clone(), next.clone()]);

            // Change only the proposer's decoded working set.
            //
            //   fee order    A1    B1    A2
            //   cold A1      B1    A1    A2
            let propose = |miss: bool, expired: bool| {
                let mut node = app.clone();
                node.next = Arc::default();
                if expired {
                    node.leader_timeout = Duration::from_nanos(1);
                }
                let mut view = Image::default();
                view.db = image.db.clone_isolated();
                if miss {
                    view.db.complete = false;
                    view.db.cleared_storage.insert(ACCOUNT_MANAGER_ADDRESS);
                    for key in [U256::ZERO, U256::ONE] {
                        assert!(view.db.storage.swap_remove(&(target, key)).is_some());
                    }
                }
                node.set_parent(
                    digest,
                    futures::future::ready(Ready {
                        image: Some(view),
                        preview: None,
                    })
                    .boxed(),
                );
                let chain = ancestry::from_iter([parent.block.clone()]);
                let batches = Databases::fork_batches(&parent.merkleized);
                let env = (context.child("build"), turn(2, digest));
                async move {
                    Box::pin(node.propose(
                        env,
                        chain,
                        batches,
                        Input {
                            upstream: (),
                            provider: (),
                        },
                    ))
                    .await
                    .unwrap()
                    .unwrap()
                }
            };
            let warm = propose(false, false).await;
            assert_eq!(
                warm.block.inner().transactions,
                [cold.clone(), hot.clone(), next.clone()]
            );
            let child = propose(true, false).await;
            assert_eq!(
                child.block.inner().transactions,
                [hot.clone(), cold.clone(), next.clone()]
            );
            // Both reads survive the revert. Only the order of the payments
            // differs between the two proposals.
            let expected = AccessList(vec![AccessListItem {
                address: target,
                storage_keys: vec![B256::ZERO, B256::with_last_byte(1)],
            }]);
            assert_eq!(warm.block.inner().supplemental, expected);
            assert_eq!(child.block.inner().supplemental, expected);
            let outcome = app.finalized_height.executed.lock()[&child.block.digest()]
                .outcome
                .clone();
            assert_eq!(
                outcome
                    .receipts
                    .iter()
                    .map(|r| r.status)
                    .collect::<Vec<_>>(),
                [true, false, true]
            );
            assert!(outcome.rejected_hashes.is_empty());

            // Replay the cold proposal from the wire without the proposer's state reads.
            type Block = EvmBlock<ed25519::PublicKey, Whole>;
            let limits = BlockLimits::new(parent.block.inner().header.gas_limit).unwrap();
            let encoded = child.block.inner().encode();
            assert!(encoded.len() <= Block::max_encode_size(&limits));
            let decoded = Block::decode_cfg(encoded, &limits).unwrap();
            assert_eq!(decoded, *child.block.inner());
            let received = Digested::compute(decoded, &Sequential).await;

            // A replica with no preview checks the exact sequence and all roots.
            let mut follower = validator(&context.child("follower"), (*app.config).clone())
                .await
                .application;
            let replay = Box::pin(follower.process(
                (context.child("replay"), turn(2, digest)),
                ancestry::from_iter([received, parent.block.clone()]),
                Databases::fork_batches(&parent.merkleized),
                Finality::Candidate,
            ))
            .await
            .unwrap()
            .unwrap();
            assert_eq!(replay.0.target(), child.merkleized.0.target());
            assert_eq!(replay.1.target(), child.merkleized.1.target());
            assert_eq!(replay.2.target(), child.merkleized.2.target());

            // A validator with both slots in its image still rejects an omission.
            let mut omitted = child.block.inner().clone();
            omitted.supplemental.0[0].storage_keys.pop();
            let omitted = Digested::compute(omitted, &Sequential).await;
            let mut cached = Image::default();
            cached.db = image.db.clone_isolated();
            follower.set_parent(digest, futures::future::ready(Ready {
                image: Some(cached),
                preview: None,
            }).boxed());
            let result = Box::pin(follower.process(
                (context.child("warm"), turn(2, digest)),
                ancestry::from_iter([omitted, parent.block.clone()]),
                Databases::fork_batches(&parent.merkleized),
                Finality::Candidate,
            )).await;
            assert!(matches!(
                result,
                Err(ExecutionError::Invalid(ref reason)) if reason == "supplemental access list mismatch"
            ));

            // An expired selection can seal the ready payment without retiring A.
            let short = propose(true, true).await;
            assert_eq!(short.block.inner().transactions, [hot]);
            assert!(short.block.inner().supplemental.is_empty());
            let outcome = app.finalized_height.executed.lock()[&short.block.digest()]
                .outcome
                .clone();
            assert!(outcome.rejected_hashes.is_empty());
            assert_eq!(outcome.committed_nonces, [((b.address(), 0), 2)]);
        });
    }

    #[test]
    fn a_preview_advances_past_each_unfinalized_payment() {
        deterministic::Runner::default().start(|context| async move {
            // Spend 1 consumes all gas on INVALID. The next preview must
            // keep the fixed price. A skipped view invalidates the last selection.
            //
            //   pool     [opening, spend 1, spend 2, spend 3]
            //   block 1   opening  --> prepare 1
            //   block 2                 spend 1 --> prepare 2
            //   block 3                             spend 2 --> prepare 3
            //   view 5                                          empty
            let mut config = EvmConfig {
                beneficiary: Address::repeat_byte(0x33),
                forks: crate::Forks::new(Fork {
                    block_gas_limit: 500_000,
                    base_fee: BaseFee::Fixed(DEFAULT_BASE_FEE),
                    ..Default::default()
                })
                .unwrap(),
                ..Default::default()
            };
            let wallet = Wallet::native(&Secret::new([14; 32]), config.chain_id);
            let invalid = Address::repeat_byte(0x53);
            config.genesis_alloc.entry(invalid).or_default().code = Bytes::from_static(&[0xfe]);
            config
                .genesis_alloc
                .entry(wallet.address())
                .or_default()
                .balance = U256::MAX;
            let raws = [
                payment(&wallet, &config, 0),
                payment_to(&wallet, &config, 1, invalid, 1),
                payment(&wallet, &config, 2),
                payment(&wallet, &config, 3),
            ];
            let built = validator(&context, config).await;
            let db = Databases::init(context.child("db"), built.db_config, None).await;
            let mut app = built.application;
            let state = PreloadedDb::from_genesis_alloc(&app.genesis.alloc, Default::default());
            let mut parent = Digested::compute(app.genesis().await, &Sequential).await;
            for result in app.mempool.submit_batch_with_db_at(
                &raws,
                &state,
                &parent.inner().header,
                parent.inner().next_fork,
                &Sequential,
            ) {
                result.unwrap();
            }

            // Check both the private selection and the eventual block.
            let mut batches = Databases::new_batches(&db.readers()).await.unwrap();
            let mut balance = U256::MAX;
            let mut tips = U256::ZERO;
            for (index, raw) in raws.iter().enumerate() {
                let skipped = index == 3;
                let view = index as u64 + 1 + u64::from(skipped);
                if skipped {
                    app.mempool
                        .evict_hashes(&[alloy_primitives::keccak256(raw)]);
                }
                let round = Context {
                    round: Round::new(Epoch::zero(), View::new(view)),
                    leader: parent.inner().context.leader.clone(),
                    parent: (parent.inner().context.round.view(), parent.digest()),
                };
                let proposal = Box::pin(app.propose(
                    (context.child("build"), round),
                    ancestry::from_iter([parent]),
                    batches,
                    Input {
                        upstream: (),
                        provider: (),
                    },
                ))
                .await
                .unwrap()
                .unwrap();
                if skipped {
                    assert!(proposal.block.inner().transactions.is_empty());
                    assert_eq!(app.mempool.status().0, 3);
                    break;
                }
                assert_eq!(
                    proposal.block.inner().transactions.as_slice(),
                    std::slice::from_ref(raw)
                );
                assert_eq!(app.mempool.status().0, 4);
                batches = Databases::fork_batches(&proposal.merkleized);
                parent = proposal.block;

                // The failed call pays for gas and its tip but transfers no value.
                let header = &parent.inner().header;
                assert_eq!(header.base_fee_per_gas, Some(DEFAULT_BASE_FEE));
                let outcome = app.finalized_height.executed.lock()[&parent.digest()]
                    .outcome
                    .clone();
                assert_eq!(outcome.receipts[0].status, index != 1);
                if index == 1 {
                    assert_eq!(header.gas_used, header.gas_limit);
                } else {
                    balance -= U256::from(17);
                }
                let gas = U256::from(header.gas_used);
                balance -= gas * U256::from(DEFAULT_BASE_FEE + 1);
                tips += gas;
                let paid = |address| {
                    outcome
                        .diff
                        .accounts
                        .iter()
                        .find(|a| a.address == address)
                        .unwrap()
                        .balance
                };
                assert_eq!(paid(wallet.address()), balance);
                assert_eq!(paid(app.config.beneficiary), tips);

                // The preview prices the next nonce before this parent finalizes.
                if let Some(next) = raws.get(index + 1) {
                    let ready = app.take_parent(parent.digest()).await.unwrap();
                    let preview = ready.preview.as_ref().expect("missing candidate");
                    assert!(preview.prepared.is_ok());
                    assert_eq!(preview.inputs.len(), 1);
                    assert_eq!(&preview.inputs[0].raw, next);
                    assert_eq!(preview.block.number, U256::from(view + 1));
                    assert_eq!(preview.block.basefee, U256::from(DEFAULT_BASE_FEE));
                    assert_eq!(app.finalized_height.executed.lock().len(), view as usize);
                    app.set_parent(parent.digest(), futures::future::ready(ready).boxed());
                }
            }
        });
    }

    #[test]
    fn a_late_nonce_uses_gas_released_by_the_preview() {
        // PUSH0 PUSH0 REVERT
        assert!(late_payments(Bytes::from_static(&[0x5f, 0x5f, 0xfd])));
    }

    #[test]
    fn a_history_read_keeps_late_payments_in_ordered_execution() {
        // Reading block one's hash requires the sealed parent.
        // PUSH1 1 BLOCKHASH POP PUSH0 PUSH0 REVERT
        assert!(!late_payments(Bytes::from_static(&[
            0x60, 0x01, 0x40, 0x50, 0x5f, 0x5f, 0xfd,
        ])));
    }

    // Return whether the preview completed without the parent's header.
    fn late_payments(code: Bytes) -> bool {
        deterministic::Runner::default().start(|context| async move {
            // Every call reverts after authentication. Each signed limit
            // fits alone, but two reservations exceed the entire block.
            let mut config = EvmConfig {
                beneficiary: Address::repeat_byte(0x33),
                forks: Forks::new(Fork {
                    block_gas_limit: 700_000,
                    ..Default::default()
                })
                .unwrap(),
                ..Default::default()
            };
            let wallet = Wallet::native(&Secret::new([72; 32]), config.chain_id);
            config
                .genesis_alloc
                .entry(wallet.address())
                .or_default()
                .balance = U256::MAX;
            config
                .genesis_alloc
                .entry(Address::repeat_byte(0x52))
                .or_default()
                .code = code;
            let raws = [0, 1, 2, 3].map(|nonce| payment(&wallet, &config, nonce));
            let built = validator(&context, config).await;
            let db = Databases::init(context.child("db"), built.db_config, None).await;
            let mut app = built.application;
            let state = PreloadedDb::from_genesis_alloc(&app.genesis.alloc, Default::default());
            let genesis = Digested::compute(app.genesis().await, &Sequential).await;
            let submit = |raws: &[Bytes]| {
                for result in app.mempool.submit_batch_with_db_at(
                    raws,
                    &state,
                    &genesis.inner().header,
                    genesis.inner().next_fork,
                    &Sequential,
                ) {
                    result.unwrap();
                }
            };
            let turn = |view, parent| Context {
                round: Round::new(Epoch::zero(), View::new(view)),
                leader: genesis.inner().context.leader.clone(),
                parent: (View::new(view - 1), parent),
            };

            // Close the refill window for the opening, then let the leader
            // prepare nonce one before the remaining bids arrive.
            //
            //   proposal 1      opening
            //   preview  2              [1]
            //   proposal 2              [1] --> [2] --> [3]
            submit(&raws[..2]);
            let mut first = app.clone();
            first.leader_timeout = Duration::from_nanos(1);
            let parent = Box::pin(first.propose(
                (context.child("opening"), turn(1, genesis.digest())),
                ancestry::from_iter([genesis.clone()]),
                Databases::new_batches(&db.readers()).await.unwrap(),
                Input {
                    upstream: (),
                    provider: (),
                },
            ))
            .await
            .unwrap()
            .unwrap();
            assert_eq!(parent.block.inner().transactions, raws[..1]);
            let digest = parent.block.digest();
            let ready = app.take_parent(digest).await.unwrap();
            let preview = ready.preview.as_ref().unwrap();
            let prepared = preview.prepared.is_ok();
            assert_eq!(preview.inputs.len(), 1);
            assert_eq!(preview.inputs[0].raw, raws[1]);
            app.set_parent(digest, futures::future::ready(ready).boxed());
            submit(&raws[2..]);

            // Rebuild on the same parent without the preview. Only the
            // deadline distinguishes the two cold proposals.
            let propose = |mut node: EvmApplication<_, _, _, _>| {
                let inputs = ancestry::from_iter([parent.block.clone()]);
                let batches = Databases::fork_batches(&parent.merkleized);
                let env = (context.child("child"), turn(2, digest));
                async move {
                    Box::pin(node.propose(
                        env,
                        inputs,
                        batches,
                        Input {
                            upstream: (),
                            provider: (),
                        },
                    ))
                    .await
                    .unwrap()
                    .unwrap()
                }
            };
            let mut cold = app.clone();
            cold.next = Arc::default();
            let mut expired = cold.clone();
            expired.leader_timeout = Duration::from_nanos(1);
            let limited = propose(expired).await;
            assert_eq!(limited.block.inner().transactions, raws[1..2]);
            assert!(limited.block.inner().header.gas_used + 500_000 <= 700_000);
            let rebuilt = propose(cold).await;

            // Check each receipt and the single end-of-block tip.
            let child = propose(app.clone()).await;
            let block = child.block.inner();
            assert_eq!(block.transactions, raws[1..]);
            assert_eq!(rebuilt.block.inner().transactions, block.transactions);
            assert_eq!(rebuilt.block.inner().header, block.header);
            let outcome = app.finalized_height.executed.lock()[&child.block.digest()]
                .outcome
                .clone();
            assert_eq!(outcome.committed_nonces, [((wallet.address(), 0), 4)]);
            assert!(outcome.rejected_hashes.is_empty());
            assert_eq!(outcome.receipts.len(), 3);
            let mut gas = 0;
            for receipt in &outcome.receipts {
                assert!(!receipt.status);
                assert!(gas + 500_000 <= block.header.gas_limit);
                assert!(receipt.cumulative_gas_used > gas);
                gas = receipt.cumulative_gas_used;
            }
            assert_eq!(gas, block.header.gas_used);
            let tip = outcome
                .diff
                .accounts
                .iter()
                .find(|a| a.address == app.config.beneficiary)
                .unwrap();
            assert_eq!(
                tip.balance,
                U256::from(parent.block.inner().header.gas_used + gas)
            );

            // A cold follower receives only the final ordered bytes.
            let mut follower = validator(&context.child("follower"), (*app.config).clone())
                .await
                .application;
            let replay = Box::pin(follower.process(
                (context.child("replay"), turn(2, digest)),
                ancestry::from_iter([child.block, parent.block]),
                Databases::fork_batches(&parent.merkleized),
                Finality::Candidate,
            ))
            .await
            .unwrap()
            .unwrap();
            assert_eq!(replay.0.target(), child.merkleized.0.target());
            assert_eq!(replay.1.target(), child.merkleized.1.target());
            assert_eq!(replay.2.target(), child.merkleized.2.target());
            prepared
        })
    }

    #[test]
    fn a_wrong_payment_signature_vetoes_an_otherwise_matching_block() {
        deterministic::Runner::default().start(|context| async move {
            // The registered payments span multiple gas reservations and
            // end with a partial batch of signature checks.
            let mut config = EvmConfig {
                forks: Forks::new(Fork {
                    block_gas_limit: 9_500_000,
                    ..Default::default()
                })
                .unwrap(),
                ..Default::default()
            };
            let wallet = Wallet::native(&Secret::new([17; 32]), config.chain_id);
            config
                .genesis_alloc
                .entry(wallet.address())
                .or_default()
                .balance = U256::MAX;

            // The follower receives signed bytes without the leader's pool evidence.
            let mut follower = validator(&context.child("follower"), config.clone())
                .await
                .application;
            let built = validator(&context.child("leader"), config).await;
            let db = Databases::init(context.child("db"), built.db_config, None).await;
            let mut app = built.application;
            let state = PreloadedDb::from_genesis_alloc(&app.genesis.alloc, Default::default());
            let genesis = Digested::compute(app.genesis().await, &Sequential).await;
            let turn = |view, parent| Context {
                round: Round::new(Epoch::zero(), View::new(view)),
                leader: genesis.inner().context.leader.clone(),
                parent: (View::new(view - 1), parent),
            };

            // Submit the opening and the subsequent payments separately.
            //
            //   parent    K0 --> K1
            //   child     K1 --> K2 --> ... --> K130
            let submit = |range: std::ops::Range<u64>| {
                let txs = range
                    .map(|n| payment(&wallet, &app.config, n))
                    .collect::<Vec<_>>();
                for result in app.mempool.submit_batch_with_db_at(
                    &txs,
                    &state,
                    &genesis.inner().header,
                    genesis.inner().next_fork,
                    &Sequential,
                ) {
                    result.unwrap();
                }
            };
            submit(0..1);
            let first = Box::pin(app.clone().propose(
                (context.child("first"), turn(1, genesis.digest())),
                ancestry::from_iter([genesis.clone()]),
                Databases::new_batches(&db.readers()).await.unwrap(),
                Input {
                    upstream: (),
                    provider: (),
                },
            ))
            .await
            .unwrap()
            .unwrap();
            let parent = first.block;
            submit(1..130);
            let second = Box::pin(app.clone().propose(
                (context.child("second"), turn(2, parent.digest())),
                ancestry::from_iter([parent.clone()]),
                Databases::fork_batches(&first.merkleized),
                Input {
                    upstream: (),
                    provider: (),
                },
            ))
            .await
            .unwrap()
            .unwrap();
            let child = second.block;
            assert_eq!(child.inner().transactions.len(), 129);

            // Change one nonzero signature byte without changing intrinsic
            // gas, nonce, successor or call. Commit to the modified bytes.
            let mut wrong = child.inner().clone();
            let mut raw = wrong.transactions[128].to_vec();
            let byte = raw.iter_mut().rfind(|b| **b > 1).unwrap();
            *byte ^= 1;
            wrong.transactions[128] = raw.into();
            wrong.header.transactions_root = compute_transactions_root(&wrong.transactions);
            let wrong = Digested::compute(wrong, &Sequential).await;
            let digest = wrong.digest();

            // Give the follower the child early. If verification were
            // skipped, every state root and receipt would still match.
            follower.incoming.offer(&wrong);
            let batches = Box::pin(follower.process(
                (context.child("open"), parent.inner().context.clone()),
                ancestry::from_iter([parent.clone(), genesis]),
                Databases::new_batches(&db.readers()).await.unwrap(),
                Finality::Candidate,
            ))
            .await
            .unwrap()
            .unwrap();
            let ready = follower.take_parent(parent.digest()).await.unwrap();
            let preview = ready.preview.as_ref().expect("queued payment block");
            assert_eq!(preview.received, Some(digest));
            assert!(preview.prepared.is_ok());
            follower.set_parent(parent.digest(), futures::future::ready(ready).boxed());

            // Only the signature can veto this execution.
            let result = Box::pin(follower.process(
                (context.child("forged"), wrong.inner().context.clone()),
                ancestry::from_iter([wrong, parent.clone()]),
                Databases::fork_batches(&batches),
                Finality::Candidate,
            ))
            .await;
            assert!(matches!(
                result,
                Err(ExecutionError::Invalid(ref s)) if s == "invalid account signature"
            ));
            assert!(
                !follower
                    .finalized_height
                    .executed
                    .lock()
                    .contains_key(&digest)
            );
            assert!(follower.take_parent(digest).await.unwrap().image.is_none());

            // The same parent remains usable with the authentic signature.
            let actual = Box::pin(follower.process(
                (context.child("accepted"), child.inner().context.clone()),
                ancestry::from_iter([child, parent]),
                Databases::fork_batches(&batches),
                Finality::Finalized,
            ))
            .await
            .unwrap()
            .unwrap();
            assert_eq!(actual.0.root(), second.merkleized.0.root());
            assert_eq!(actual.1.root(), second.merkleized.1.root());
        });
    }

    #[test]
    fn a_sibling_cannot_borrow_a_preview_even_with_the_same_header() {
        deterministic::Runner::default().start(|context| async move {
            // Build an empty parent and a child with a funded WOTS+C payment.
            let mut config = EvmConfig::default();
            let wallet = Wallet::native(&Secret::new([13; 32]), config.chain_id);
            config
                .genesis_alloc
                .entry(wallet.address())
                .or_default()
                .balance = U256::MAX;
            let built = validator(&context, config).await;
            let db = Databases::init(context.child("db"), built.db_config, None).await;
            let mut app = built.application;
            let genesis = Digested::compute(app.genesis().await, &Sequential).await;
            let round = |view, parent| Context {
                round: Round::new(Epoch::zero(), View::new(view)),
                leader: genesis.inner().context.leader.clone(),
                parent: (View::new(view - 1), parent),
            };
            let first = Box::pin(app.clone().propose(
                (context.child("first"), round(1, genesis.digest())),
                ancestry::from_iter([genesis.clone()]),
                Databases::new_batches(&db.readers()).await.unwrap(),
                Input {
                    upstream: (),
                    provider: (),
                },
            ))
            .await
            .unwrap()
            .unwrap();
            let parent = first.block;
            let state = PreloadedDb::from_genesis_alloc(&app.genesis.alloc, Default::default());
            app.mempool
                .submit_raw_tx_with_db_at(
                    payment(&wallet, &app.config, 0),
                    &state,
                    &parent.inner().header,
                    parent.inner().next_fork,
                )
                .unwrap();
            let second = Box::pin(app.clone().propose(
                (context.child("second"), round(2, parent.digest())),
                ancestry::from_iter([parent.clone()]),
                Databases::fork_batches(&first.merkleized),
                Input {
                    upstream: (),
                    provider: (),
                },
            ))
            .await
            .unwrap()
            .unwrap();
            let child = second.block;
            assert_eq!(child.inner().transactions.len(), 1);

            // Offer the child before replaying its parent. The follower
            // must finish the payment work and keep it private.
            let batches = Box::pin(app.process(
                (context.child("process"), parent.inner().context.clone()),
                ancestry::from_iter([parent.clone(), genesis]),
                Databases::new_batches(&db.readers()).await.unwrap(),
                Finality::Candidate,
            ))
            .await
            .unwrap()
            .unwrap();
            let ready = app.take_parent(parent.digest()).await.unwrap();
            // The child arrives after the parent's image is ready. A
            // canceled wait and an unrelated offer must leave it intact.
            assert!(ready.preview.is_none());
            let env = app.block_env(
                app.config.forks.genesis(),
                1,
                parent.inner().header.timestamp,
                app.config.forks.genesis().base_fee.initial(),
                Address::ZERO,
                0,
            );
            let mut worker = futures::future::ready(ready).boxed();
            assert!(
                app.follow(parent.digest(), env, &mut worker)
                    .now_or_never()
                    .is_none()
            );
            let mut waiting = Box::pin(app.follow(parent.digest(), env, &mut worker));
            assert!(futures::poll!(&mut waiting).is_pending());
            app.incoming.offer(&parent);
            assert!(futures::poll!(&mut waiting).is_pending());
            app.incoming.offer(&child);
            waiting.await;
            let ready = worker.await;
            let preview = ready.preview.as_ref().expect("queued child");
            assert_eq!(preview.received, Some(child.digest()));
            assert!(preview.prepared.is_ok());
            app.set_parent(parent.digest(), futures::future::ready(ready).boxed());

            // Keep the header and sender but change the signed bytes. Using
            // the original computation would reproduce every expected root.
            let mut sibling = child.inner().clone();
            let mut raw = sibling.transactions[0].to_vec();
            *raw.last_mut().unwrap() ^= 1;
            sibling.transactions[0] = raw.into();
            let sibling = Digested::compute(sibling, &Sequential).await;
            let invalid = Box::pin(app.process(
                (context.child("sibling"), sibling.inner().context.clone()),
                ancestry::from_iter([sibling, parent.clone()]),
                Databases::fork_batches(&batches),
                Finality::Candidate,
            ))
            .await;
            assert!(matches!(invalid, Err(ExecutionError::Invalid(_))));

            // The sibling never publishes a successor or poisons the winner.
            let actual = Box::pin(app.process(
                (context.child("winner"), child.inner().context.clone()),
                ancestry::from_iter([child, parent]),
                Databases::fork_batches(&batches),
                Finality::Finalized,
            ))
            .await
            .unwrap()
            .unwrap();
            assert_eq!(actual.0.root(), second.merkleized.0.root());
            assert_eq!(actual.1.root(), second.merkleized.1.root());
        });
    }

    #[test]
    fn canceling_a_parent_wait_preserves_its_decoded_state() {
        deterministic::Runner::default().start(|context| async move {
            let app = validator(&context, EvmConfig::default()).await.application;
            let parent = keccak256::Digest::from([3; 32]);
            let other = keccak256::Digest::from([4; 32]);
            let (tx, rx) = oneshot::channel();
            app.set_parent(parent, async move { rx.await.unwrap() }.boxed());

            // Finality cancels the caller while the parent is still applying
            // its writes to the decoded view.
            assert!(app.take_parent(parent).now_or_never().is_none());
            assert!(
                tx.send(Ready {
                    image: Some(Image::default()),
                    preview: None,
                })
                .is_ok(),
                "canceled caller discarded the parent worker"
            );

            // A sibling cannot consume the view, and the replacement
            // caller can claim it just once.
            assert!(app.take_parent(other).await.unwrap().image.is_none());
            assert!(app.take_parent(parent).await.unwrap().image.is_some());
            assert!(app.take_parent(parent).await.unwrap().image.is_none());
        });
    }

    #[test]
    fn pending_parent_releases_the_worker() {
        deterministic::Runner::default().start(|context| async move {
            let preset = Ed25519Preset::new(ed25519::PrivateKey::from_seed(1));
            let validators = Set::try_from(vec![preset.name()]).unwrap();
            let built = EvmNode::builder(
                EvmConfig::default(),
                preset,
                StaticCommitteePolicy::new(validators),
                Sequential,
            )
            .build_components(&context, CacheRef::new(NZU16!(4096), NZUsize!(64)))
            .await
            .unwrap();
            let app = built.application;
            let limits = BlockLimits::new(app.config.forks.genesis().block_gas_limit).unwrap();

            // The parent can finish only after its worker returns from
            // polling the child. A nested blocking wait traps that worker.
            let (tx, mut rx) = oneshot::channel();
            let mut waiting = false;
            let parent = futures::future::poll_fn(move |cx| match Pin::new(&mut rx).poll(cx) {
                Poll::Ready(result) => Poll::Ready(result.unwrap()),
                Poll::Pending => {
                    assert!(!waiting, "child polled its parent again without yielding");
                    waiting = true;
                    Poll::Pending
                }
            });
            let block = app.block_env(app.config.forks.genesis(), 2, 1, 1, Address::ZERO, 0);
            let mut child = Box::pin(async {
                app.start_child(
                    parent.boxed(),
                    app.select_next(Ancestors::default(), limits, 1, app.config.forks.genesis()),
                    block,
                )
                .await
            });
            assert!(futures::poll!(&mut child).is_pending());
            assert!(tx.send(Ready::default()).is_ok());
            assert!(child.await.preview.is_none());
        });
    }
}
