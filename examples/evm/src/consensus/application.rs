//! `glue::stateful::Application<E>` implementation bridging Simplex + `marshal` with 3-QMDB
//! authenticated state, `evm2` parallel EIP-7928 BAL execution, multi-epoch committee transitions,
//! and the bounded non-blocking outbox.

use crate::{
    consensus::FinalizedHeightTracker,
    mempool::{Ancestors, Mempool, PoolTx},
    metrics::EvmMetrics,
    node::{Bootstrap, EvmConfig, Genesis},
    outbox::OutboxSender,
    parallel::{
        BalBlockExecution, decode_bal, execute_follower_parallel_bal, execute_proposer_with_bal,
        extract_bal_preload_keys, probe_eip2935_for_preload, probe_post_block_for_preload,
        probe_single_tx_for_preload,
    },
    state::{
        EvmDatabases, EvmMerkleized, EvmReaders, EvmUnmerkleized, GenesisAccount, PreloadedDb,
        QmdbStateSnapshot, StagedState, StateMisses, compute_genesis_alloc_commitment,
        merge_genesis_and_diff, preload_recent_block_hashes_from_ring,
    },
    types::{
        BlockLimits, EvmBlock, FinalizedBlock, QmdbRoots, StateDiff,
        block::{BlockFormat, Whole},
    },
};
use ahash::AHashMap;
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{Address, B256, Bloom, Bytes, U256, keccak256};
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
    ACCOUNT_MANAGER_ADDRESS, CanonicalReceipt, CwTxEnvelope, EIP2935_HISTORY_ADDRESS, ExtraData,
    FeePolicy, PolicyError, StakingPolicy, TxAaNative, VALIDATOR_PRECOMPILE_ADDRESS,
    aa::{
        AaAuthMode, BootstrapSpec, KeyType, encode_key_blob, key_blob_id,
        probe::ProbeSignatures,
        slot_active_key_id, slot_key_blob_registered,
        storage::{
            slot_account_meta, slot_key_escrow, slot_key_id, slot_key_meta, slot_key_selectors,
            slot_key_target, slot_nonce_2d,
        },
        wots,
    },
    compute_receipts_root, compute_state_root, compute_transactions_root, eip1559_next_base_fee,
    header::{OsakaHeaderInput, build_osaka_header},
    tx::{TX_AA_NATIVE_TYPE, recover_eth_tx_sender},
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
    sync::{AsyncMutex, Mutex, OwnedAsyncMutexGuard},
};
use evm2::ethereum::TxEnvelope;
use futures::StreamExt as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    sync::{Arc, Weak},
    time::UNIX_EPOCH,
};
use tracing::warn;

/// Maximum passes for any one candidate. All candidates share the extra
/// passes beyond their first, so one block can afford one full dependency chain.
const MAX_TX_PRELOAD_ROUNDS: usize = 512;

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
    receipts: Vec<CanonicalReceipt>,
    diff: StateDiff,
    committed_nonces: Vec<((Address, u32), u64)>,
    rejected_hashes: Vec<B256>,
}

/// A rotation between admission and proposal can change the key in this slot.
struct PaymentLane {
    owner: Address,
    id_slot: U256,
    lane: u8,
    hint: Option<B256>,
}

impl PaymentLane {
    fn slots(&self, id: B256) -> [(Address, U256); 2] {
        [
            wots::slot_header(self.owner, id),
            wots::slot_lane(self.owner, id, self.lane),
        ]
        .map(|slot| (ACCOUNT_MANAGER_ADDRESS, slot))
    }

    fn missing(&self, parent: &PreloadedDb) -> Option<[(Address, U256); 2]> {
        let word = parent.storage[&(ACCOUNT_MANAGER_ADDRESS, self.id_slot)];
        let id = B256::from(word.to_be_bytes::<32>());
        if word.is_zero() || self.hint == Some(id) {
            return None;
        }
        Some(self.slots(id))
    }
}

#[derive(Default)]
struct Preload {
    accounts: Vec<Address>,
    storage: Vec<(Address, U256)>,
    lanes: Vec<PaymentLane>,
}

impl Preload {
    fn payment(&mut self, lane: PaymentLane) {
        if let Some(id) = lane.hint {
            self.storage.extend(lane.slots(id));
        }
        self.lanes.push(lane);
    }

    fn add(&mut self, tx: &PoolTx) {
        let PoolTx { raw, sender, .. } = tx;

        // Every sender has an account policy, including implicit Ethereum signers.
        self.accounts.push(*sender);
        self.storage
            .push((ACCOUNT_MANAGER_ADDRESS, slot_account_meta(*sender)));

        // Native witnesses identify the slots that authorize the call.
        if raw.first().copied() == Some(TX_AA_NATIVE_TYPE) {
            if let Ok(aa_tx) = TxAaNative::decode_2718(raw) {
                if let alloy_primitives::TxKind::Call(to) = aa_tx.to {
                    self.accounts.push(to);
                }
                for item in aa_tx.access_list.iter() {
                    self.accounts.push(item.address);
                    for &slot in &item.storage_keys {
                        self.storage
                            .push((item.address, U256::from_be_bytes(slot.0)));
                    }
                }

                // On the first use a single payment can install every lane.
                if aa_tx.is_wots_payment()
                    && !aa_tx.bootstrap_spec.is_empty()
                    && let Ok(spec) = BootstrapSpec::from_rlp_bytes(&aa_tx.bootstrap_spec)
                    && let [key] = spec.keys.as_slice()
                    && let Ok(blob) = encode_key_blob(KeyType::WotsC, &key.pubkey)
                {
                    let id = key_blob_id(&blob);
                    for slot in [
                        slot_active_key_id(*sender, id),
                        slot_key_blob_registered(id),
                        wots::slot_header(*sender, id),
                    ] {
                        self.storage.push((ACCOUNT_MANAGER_ADDRESS, slot));
                    }
                    for lane in 0..wots::LANES {
                        self.storage.push((
                            ACCOUNT_MANAGER_ADDRESS,
                            wots::slot_lane(*sender, id, lane as u8),
                        ));
                    }
                }

                // Sessions use a nonce slot. Payments keep a counter in the live head.
                if aa_tx.nonce_key != 0 && !aa_tx.is_wots_payment() {
                    self.storage.push((
                        ACCOUNT_MANAGER_ADDRESS,
                        slot_nonce_2d(*sender, aa_tx.nonce_key),
                    ));
                }
                for w in &aa_tx.signers {
                    if aa_tx.auth_mode != AaAuthMode::ImplicitSecp256k1 as u8 {
                        self.storage
                            .push((ACCOUNT_MANAGER_ADDRESS, slot_key_meta(*sender, w.key_slot)));
                        let id_slot = slot_key_id(*sender, w.key_slot);
                        self.storage.push((ACCOUNT_MANAGER_ADDRESS, id_slot));
                        if aa_tx.is_wots_payment() {
                            if let Ok(proof) = wots::Witness::parse(&w.signature) {
                                self.payment(PaymentLane {
                                    owner: *sender,
                                    id_slot,
                                    lane: proof.lane(),
                                    hint: tx.wots_key_id,
                                });
                            }
                        } else if aa_tx.nonce_key != 0 {
                            for slot in [slot_key_target, slot_key_selectors, slot_key_escrow] {
                                self.storage
                                    .push((ACCOUNT_MANAGER_ADDRESS, slot(*sender, w.key_slot)));
                            }
                        }
                    }
                }
            }
            return;
        }

        // Ethereum transactions can also name accounts and storage slots.
        let mut slice = raw.as_ref();
        if let Ok(env) = alloy_consensus::TxEnvelope::decode_2718(&mut slice) {
            if let Some(to) = env.to() {
                self.accounts.push(to);
            }
            if let Some(al) = env.access_list() {
                for item in al.iter() {
                    self.accounts.push(item.address);
                    for &slot in &item.storage_keys {
                        self.storage
                            .push((item.address, U256::from_be_bytes(slot.0)));
                    }
                }
            }
        }
    }

    fn merge(mut self, other: Self) -> Self {
        self.accounts.extend(other.accounts);
        self.storage.extend(other.storage);
        self.lanes.extend(other.lanes);
        self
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
    finalized_height: FinalizedHeightTracker,
    metrics: EvmMetrics,
    strategy: S,
    cached_outcomes: Arc<Mutex<AHashMap<blake3::Digest, Arc<CachedOutcome>>>>,
    recent_eth_hashes: Arc<Mutex<BTreeMap<u64, B256>>>,
    last_outbox_height: Arc<Mutex<Option<u64>>>,
    validator_updates: Option<mpsc::Sender<ValidatorUpdate<V::Name, Staking::Peer>>>,
    startup: Weak<AsyncMutex<()>>,
    applying: Option<OwnedAsyncMutexGuard<()>>,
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
            cached_outcomes: Arc::clone(&self.cached_outcomes),
            recent_eth_hashes: Arc::clone(&self.recent_eth_hashes),
            last_outbox_height: Arc::clone(&self.last_outbox_height),
            validator_updates: self.validator_updates.clone(),
            startup: self.startup.clone(),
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
        finalized_height: FinalizedHeightTracker,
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
            cached_outcomes: Arc::new(Mutex::new(AHashMap::new())),
            recent_eth_hashes: Arc::new(Mutex::new(BTreeMap::new())),
            last_outbox_height: Arc::new(Mutex::new(None)),
            validator_updates: None,
            startup: Weak::new(),
            applying: None,
            _marker: std::marker::PhantomData,
        }
    }

    /// Coordinate the startup snapshot with block application. Later updates
    /// wait for the peer manager before the next block applies.
    pub(crate) fn set_validator_updates(
        &mut self,
        tx: mpsc::Sender<ValidatorUpdate<V::Name, Staking::Peer>>,
    ) -> Arc<AsyncMutex<()>> {
        self.validator_updates = Some(tx);
        let startup = Arc::new(AsyncMutex::new(()));
        self.startup = Arc::downgrade(&startup);
        startup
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

    fn insert_cached_outcome(&self, digest: blake3::Digest, outcome: CachedOutcome) {
        let mut cache = self.cached_outcomes.lock();
        // Replay sees only included transactions. Preserve the local proposer's rejections.
        if outcome.rejected_hashes.is_empty() && cache.contains_key(&digest) {
            return;
        }
        if cache.len() >= MAX_CACHED_OUTCOMES
            && let Some(oldest_digest) = cache.iter().min_by_key(|(_, v)| v.height).map(|(&k, _)| k)
        {
            cache.remove(&oldest_digest);
        }
        cache.insert(digest, Arc::new(outcome));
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

    /// Decodes either a standard EIP-2718 Ethereum transaction (`0x00`/`0x01`/`0x02`/`0x04`) or a
    /// unified Native AA / Post-Quantum transaction (`0x7a`) into `CwTxEnvelope`.
    fn decode_eth_tx(
        raw: &Bytes,
        sender: Address,
    ) -> Result<Recovered<CwTxEnvelope>, ExecutionError> {
        if raw.first().copied() == Some(TX_AA_NATIVE_TYPE) {
            let aa_tx = TxAaNative::decode_2718(raw)
                .map_err(|e| ExecutionError::Invalid(format!("0x7a decode failed: {e}")))?;
            if aa_tx.sender != sender {
                return Err(ExecutionError::Invalid(
                    "0x7a tx.sender does not match block sender".into(),
                ));
            }
            return Ok(Recovered::new_unchecked(
                CwTxEnvelope::AaNative(aa_tx),
                sender,
            ));
        }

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
            alloy_consensus::TxEnvelope::Eip4844(_) => {
                return Err(ExecutionError::Invalid(
                    "EIP-4844 blob transactions (type 0x03) are not enabled".into(),
                ));
            }
            alloy_consensus::TxEnvelope::Eip7702(s) => TxEnvelope::Eip7702(s.into_parts().0.into()),
        };
        Ok(Recovered::new_unchecked(
            CwTxEnvelope::Ethereum(evm_tx),
            sender,
        ))
    }

    /// Derive each transaction's parent reads independently. Only the
    /// deduplicated keys are passed to the staged QMDB batches.
    fn collect_preload_keys(
        &self,
        txs: &[Arc<PoolTx>],
        beneficiary: Address,
        height: u64,
        lanes: &mut Vec<PaymentLane>,
    ) -> (Vec<Address>, Vec<(Address, U256)>) {
        // Compute slot hashes and decode access lists on the worker pool.
        let mut keys = self.strategy.fold(
            txs,
            Preload::default,
            |mut keys, tx| {
                keys.add(tx);
                keys
            },
            Preload::merge,
        );

        // System calls and fee settlement also use the parent snapshot.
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

        // Sort before deduplication so the assigned slots are independent of worker order.
        self.strategy.sort_unstable_by(&mut keys.accounts, Ord::cmp);
        keys.accounts.dedup();
        self.strategy.sort_unstable_by(&mut keys.storage, Ord::cmp);
        keys.storage.dedup();
        *lanes = keys.lanes;
        (keys.accounts, keys.storage)
    }

    // A relayer may supply an Ethereum sender for local admission. Every
    // producer and follower must bind that sender to the original envelope.
    fn verify_ethereum_sender(
        raw: &[u8],
        claimed: Address,
        chain_id: u64,
    ) -> Result<(), ExecutionError> {
        let mut slice = raw;
        let envelope = alloy_consensus::TxEnvelope::decode_2718(&mut slice)
            .map_err(|e| ExecutionError::Invalid(format!("tx decode failed: {e}")))?;
        if !slice.is_empty() {
            return Err(ExecutionError::Invalid("trailing tx bytes".into()));
        }
        if matches!(envelope, alloy_consensus::TxEnvelope::Eip4844(_)) {
            return Err(ExecutionError::Invalid(
                "EIP-4844 blob transactions (type 0x03) are not enabled".into(),
            ));
        }
        if envelope.chain_id() != Some(chain_id) {
            return Err(ExecutionError::Invalid(format!(
                "chain_id mismatch: expected Some({chain_id}), got {:?}",
                envelope.chain_id()
            )));
        }
        let recovered = recover_eth_tx_sender(&envelope)
            .map_err(|e| ExecutionError::Invalid(format!("signature recovery failed: {e}")))?;
        if recovered != claimed {
            return Err(ExecutionError::Invalid(format!(
                "sender mismatch: claimed {claimed}, recovered {recovered}"
            )));
        }
        Ok(())
    }

    /// Recover the standard senders independently of replay. The AA handler
    /// checks its explicit sender and authorizes it against live account state.
    fn verify_block_senders(
        strategy: &S,
        chain_id: u64,
        pairs: &[(Bytes, Address)],
    ) -> Result<(), ExecutionError> {
        let standard = pairs
            .iter()
            .filter(|(raw, _)| raw.first() != Some(&TX_AA_NATIVE_TYPE));
        strategy.try_map_collect_vec(standard, |(raw, claimed)| {
            Self::verify_ethereum_sender(raw, *claimed, chain_id)
        })?;
        Ok(())
    }

    /// Bind the EVM snapshot and staged writes to one parent batch.
    async fn stage_parent(
        &self,
        batches: EvmUnmerkleized<E, S>,
        height: u64,
        parent_eth_hash: B256,
        keys: impl FnOnce() -> (Vec<Address>, Vec<(Address, U256)>),
    ) -> Result<(StagedState<E, S>, PreloadedDb), ExecutionError> {
        let mut block_hashes = self.recent_hashes_map();
        if let Some(parent) = height.checked_sub(1) {
            block_hashes.insert(parent, parent_eth_hash);
        }
        preload_recent_block_hashes_from_ring(&batches, height, &mut block_hashes).await?;

        // The allocation is committed with block one. There is no parent QMDB
        // state to look up for that block.
        let (mut db, (accounts, storage)) = if height == 1 && !self.genesis.alloc.is_empty() {
            (
                PreloadedDb::from_genesis_alloc(&self.genesis.alloc, block_hashes),
                Default::default(),
            )
        } else {
            (
                PreloadedDb {
                    block_hashes,
                    ..PreloadedDb::default()
                },
                keys(),
            )
        };
        let staged =
            StagedState::stage(batches, accounts, storage, &mut db, &self.strategy).await?;
        Ok((staged, db))
    }

    /// Accept an independent parallel pass directly. For dynamic dependencies
    /// discover missing state one transaction at a time before ordered execution.
    #[allow(clippy::too_many_arguments)]
    async fn execute_proposer_with_preload(
        &self,
        env: &E,
        batches: EvmUnmerkleized<E, S>,
        height: u64,
        parent_eth_hash: B256,
        timestamp: u64,
        gas_limit: u64,
        base_fee: u64,
        beneficiary: Address,
        epoch: u64,
        txs: &[Arc<PoolTx>],
    ) -> Result<(BalBlockExecution, StagedState<E, S>), ExecutionError> {
        let mut lanes = Vec::new();
        let (mut staged, mut parent_db) = self
            .stage_parent(batches, height, parent_eth_hash, || {
                self.collect_preload_keys(txs, beneficiary, height, &mut lanes)
            })
            .await?;

        // Resolve missing or stale hints together against the proposal parent.
        if !lanes.is_empty() {
            let heads = self
                .strategy
                .map_collect_vec(lanes, |lane| lane.missing(&parent_db));
            let missing = StateMisses {
                storage: heads
                    .into_iter()
                    .flatten()
                    .flatten()
                    .filter(|key| !parent_db.storage.contains_key(key))
                    .collect(),
                ..Default::default()
            };
            if !missing.is_empty() {
                staged = staged.expand(&mut parent_db, None, missing).await?;
            }
        }

        // A missing read or a conflict discards the entire speculative pass.
        // No candidate is evicted until the ordered pass sees the complete state.
        let chain_id = self.config.chain_id;
        let fee_policy = self.fee_policy;
        let staking = self.staking.clone();
        let strategy = self.strategy.clone();
        let db = Arc::new(parent_db);
        let snapshot = Arc::clone(&db);
        let candidates = txs
            .iter()
            .map(|tx| (tx.raw.clone(), tx.sender))
            .collect::<Vec<_>>();
        let result = env
            .child("parallel_proposal")
            .shared(true)
            .spawn(move |_| async move {
                crate::parallel::bal::execute_parallel(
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
                    epoch,
                    &candidates,
                    None,
                    Self::decode_eth_tx,
                )
            })
            .await
            .map_err(|_| ExecutionError::Closed)?;
        match result {
            Ok(output) => return Ok((output, staged)),
            Err(ExecutionError::Invalid(_)) => {}
            Err(error) => return Err(error),
        }

        // Advance a private copy as each candidate's dependency chain converges.
        let mut parent_db = Arc::into_inner(db).expect("proposal workers have joined");
        let misses = parent_db.take_misses();
        if !misses.is_empty() {
            staged = staged.expand(&mut parent_db, None, misses).await?;
        }
        let mut working_db = parent_db.clone_isolated();
        if height > 0 {
            for _ in 0..8 {
                let _ = working_db.take_misses();
                let maybe_diff = probe_eip2935_for_preload(
                    self.config.chain_id,
                    &self.staking,
                    &working_db,
                    height,
                    parent_eth_hash,
                    timestamp,
                    gas_limit,
                    base_fee,
                    beneficiary,
                    epoch,
                );
                let misses = working_db.take_misses();
                if misses.is_empty() {
                    if let Some(d) = maybe_diff {
                        working_db.apply_diff(&d);
                    }
                    break;
                }
                staged = staged
                    .expand(&mut parent_db, Some(&mut working_db), misses)
                    .await?;
            }
        }

        // Each candidate gets one pass. Only unresolved reads spend the
        // shared retry budget. Deferred candidates keep their place in the pool.
        let mut ready_txs = Vec::with_capacity(txs.len());
        let mut preload_evicted = Vec::new();
        let mut retries = MAX_TX_PRELOAD_ROUNDS - 1;
        'candidates: for tx in txs {
            let Ok(recovered) = Self::decode_eth_tx(&tx.raw, tx.sender) else {
                preload_evicted.push(tx.hash);
                continue;
            };

            // Keep verified signatures only for the lifetime of this candidate.
            let mut signatures = ProbeSignatures::default();
            for round in 1..=MAX_TX_PRELOAD_ROUNDS {
                let _ = working_db.take_misses();
                let diff = probe_single_tx_for_preload(
                    self.config.chain_id,
                    &self.staking,
                    &working_db,
                    height,
                    timestamp,
                    gas_limit,
                    base_fee,
                    beneficiary,
                    epoch,
                    &recovered,
                    &mut signatures,
                );
                let misses = working_db.take_misses();
                if misses.is_empty() {
                    if let Some(diff) = diff {
                        working_db.apply_diff(&diff);
                    }
                    ready_txs.push((tx.raw.clone(), tx.sender));
                    break;
                }

                // Only reaching the individual limit disqualifies this candidate.
                if round == MAX_TX_PRELOAD_ROUNDS {
                    warn!(tx_hash = %tx.hash, "transaction exceeded preload limit");
                    preload_evicted.push(tx.hash);
                    break;
                }
                if retries == 0 {
                    break 'candidates;
                }
                retries -= 1;
                staged = staged
                    .expand(&mut parent_db, Some(&mut working_db), misses)
                    .await?;
            }
        }

        // The staking hook sees the final included prefix, followed by the tip credit.
        for _ in 0..MAX_TX_PRELOAD_ROUNDS {
            let _ = working_db.take_misses();
            probe_post_block_for_preload(
                self.config.chain_id,
                &self.staking,
                self.fee_policy,
                &working_db,
                height,
                timestamp,
                gas_limit,
                base_fee,
                beneficiary,
                epoch,
            );
            let misses = working_db.take_misses();
            if misses.is_empty() {
                break;
            }
            staged = staged
                .expand(&mut parent_db, Some(&mut working_db), misses)
                .await?;
        }

        // Build the canonical access list from the original parent.
        let staking = self.staking.clone();
        let mut output = env
            .child("propose_exec")
            .shared(true)
            .spawn(move |_| async move {
                execute_proposer_with_bal(
                    chain_id,
                    &staking,
                    fee_policy,
                    &parent_db,
                    height,
                    parent_eth_hash,
                    timestamp,
                    gas_limit,
                    base_fee,
                    beneficiary,
                    epoch,
                    &ready_txs,
                    true,
                    Self::decode_eth_tx,
                )
            })
            .await
            .map_err(|_| ExecutionError::Closed)??;
        output.rejected_hashes.extend(preload_evicted);
        Ok((output, staged))
    }

    /// Replay against the declared block access list. An undeclared read
    /// invalidates the block instead of expanding the snapshot.
    #[allow(clippy::too_many_arguments)]
    async fn execute_follower_with_bal(
        &self,
        env: &E,
        batches: EvmUnmerkleized<E, S>,
        height: u64,
        parent_eth_hash: B256,
        timestamp: u64,
        gas_limit: u64,
        base_fee: u64,
        beneficiary: Address,
        epoch: u64,
        txs: Vec<(Bytes, Address)>,
        bal_bytes: Bytes,
        bal_hash: B256,
    ) -> Result<(BalBlockExecution, StagedState<E, S>), ExecutionError> {
        let block_bal = decode_bal(&bal_bytes)?;
        let (staged, mut db) = self
            .stage_parent(batches, height, parent_eth_hash, || {
                let (mut addrs, mut slots) = extract_bal_preload_keys(&block_bal);
                addrs.push(EIP2935_HISTORY_ADDRESS);
                addrs.sort_unstable();
                addrs.dedup();
                slots.sort_unstable();
                slots.dedup();

                (addrs, slots)
            })
            .await?;

        // Key blobs live in the immutable code database. Manager storage and
        // transaction inputs supply the candidate hashes for the whole block.
        if !db.complete {
            let mut key_blob_hashes: BTreeSet<B256> = BTreeSet::new();
            for (&(addr, _), &val) in &db.storage {
                if addr == ACCOUNT_MANAGER_ADDRESS && !val.is_zero() {
                    let h = B256::from(val.to_be_bytes::<32>());
                    if !db.codes.contains_key(&h) {
                        key_blob_hashes.insert(h);
                    }
                }
            }
            for (raw, sender) in &txs {
                if let Ok(recovered) = Self::decode_eth_tx(raw, *sender) {
                    for h in commonware_evm_rules::extract_tx_key_blob_hashes(recovered.inner()) {
                        if !db.codes.contains_key(&h) {
                            key_blob_hashes.insert(h);
                        }
                    }
                }
            }
            staged.load_code(key_blob_hashes, &mut db, None).await?;
        }

        let chain_id = self.config.chain_id;
        let staking = self.staking.clone();
        let fee_policy = self.fee_policy;
        let strategy = self.strategy.clone();
        let output = env
            .child("follow_exec")
            .shared(true)
            .spawn(move |_| async move {
                // Neither branch publishes results. Reject a bad signature even
                // if replay produces exactly the proposed access list.
                let (signatures, execution) = strategy.join(
                    || Self::verify_block_senders(&strategy, chain_id, &txs),
                    || {
                        execute_follower_parallel_bal(
                            chain_id,
                            &staking,
                            fee_policy,
                            &strategy,
                            Arc::new(db),
                            height,
                            parent_eth_hash,
                            timestamp,
                            gas_limit,
                            base_fee,
                            beneficiary,
                            epoch,
                            &txs,
                            &block_bal,
                            bal_bytes,
                            bal_hash,
                            Self::decode_eth_tx,
                        )
                    },
                );
                signatures?;
                execution
            })
            .await
            .map_err(|_| ExecutionError::Closed)??;
        Ok((output, staged))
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
        let genesis_alloc_root =
            compute_genesis_alloc_commitment(self.config.chain_id, &self.genesis.alloc);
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
            block_access_list_hash: None,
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
            let cache = self.cached_outcomes.lock();
            let mut digest = parent_digest;
            while let Some(outcome) = cache.get(&digest) {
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
        let mut candidates =
            self.mempool
                .select_after(&self.strategy, &ancestors, limits, base_fee);

        // Check only the senders whose recovery was delegated at admission.
        // As with failed AA witnesses, retire them when this proposal finalizes.
        let relayed = candidates.iter().filter(|tx| tx.relayed_sender);
        let rejected: BTreeSet<_> = self
            .strategy
            .map_collect_vec(relayed, |tx| {
                Self::verify_ethereum_sender(&tx.raw, tx.sender, self.config.chain_id)
                    .is_err()
                    .then_some(tx.hash)
            })
            .into_iter()
            .flatten()
            .collect();
        if !rejected.is_empty() {
            candidates.retain(|tx| !rejected.contains(&tx.hash));
        }
        let (mut output, staged) = self
            .execute_proposer_with_preload(
                &env,
                batches,
                height,
                parent_eth_hash,
                timestamp,
                self.config.block_gas_limit,
                base_fee,
                self.config.beneficiary,
                epoch,
                &candidates,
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
        let bal_bytes = output.bal_bytes;
        let bal_hash = output.bal_hash;
        let committed_nonces = output.committed_nonces;
        if !limits.fits(&output.included_raws, &bal_bytes) {
            return Err(ExecutionError::Invalid(
                "proposed block exceeds wire codec tx/BAL size bounds".into(),
            ));
        }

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
            block_access_list_hash: Some(bal_hash),
        });

        let block = EvmBlock {
            context: consensus_ctx,
            parent: parent_digest,
            voting_commitment: self.voting_commitment(height),
            header,
            transactions,
            senders: included_senders,
            bal_bytes,
            accounts_root,
            storage_root,
            accounts_target,
            storage_target,
            code_target,
        };
        let digest = block.digest();
        self.insert_cached_outcome(
            digest,
            CachedOutcome {
                parent: parent_digest,
                height,
                receipts,
                diff,
                committed_nonces,
                rejected_hashes: output.rejected_hashes,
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
        if !limits.fits(&block.transactions, &block.bal_bytes) {
            return Err(ExecutionError::Invalid(
                "block exceeds gas-derived wire limits".into(),
            ));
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
        if extra.epoch != consensus_ctx.round.epoch().get()
            || extra.view != consensus_ctx.round.view().get()
        {
            return Err(ExecutionError::Invalid(
                "extra_data epoch/view mismatch".into(),
            ));
        }

        // Reject BAL-less blocks unconditionally!
        let Some(expected_bal_hash) = block.header.block_access_list_hash else {
            return Err(ExecutionError::Invalid(
                "missing header.block_access_list_hash".into(),
            ));
        };
        if block.bal_bytes.is_empty() {
            return Err(ExecutionError::Invalid("missing EIP-7928 bal_bytes".into()));
        }
        if keccak256(&block.bal_bytes) != expected_bal_hash {
            return Err(ExecutionError::Invalid(
                "block_access_list_hash does not match bal_bytes".into(),
            ));
        }

        let tx_pairs: Vec<(Bytes, Address)> = block
            .transactions
            .iter()
            .cloned()
            .zip(block.senders.iter().copied())
            .collect();

        let (output, staged) = self
            .execute_follower_with_bal(
                &env,
                batches,
                block.number(),
                block.header.parent_hash,
                block.header.timestamp,
                block.header.gas_limit,
                expected_base_fee,
                block.header.beneficiary,
                extra.epoch,
                tx_pairs,
                block.bal_bytes.clone(),
                expected_bal_hash,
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
            block_access_list_hash: Some(expected_bal_hash),
        });
        if rebuilt_header != block.header {
            return Err(ExecutionError::Invalid(
                "Osaka header verification mismatch".into(),
            ));
        }

        self.insert_cached_outcome(
            block_digest,
            CachedOutcome {
                parent: block.parent,
                height: expected_height,
                receipts,
                diff,
                committed_nonces,
                rejected_hashes: output.rejected_hashes,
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
        // A startup read spans many slots. Keep it on one side of apply.
        //
        //   capture ---- apply ---- publish height ---- notify driver
        //   |<----------- startup lock ---------->|
        if let Some(startup) = self.startup.upgrade() {
            self.applying = Some(startup.lock_owned().await);
        }

        // Active builders still need the parent's nonces while its batches apply.
        self.cached_outcomes.lock().get(&block.digest()).cloned()
    }

    async fn finalized(
        &mut self,
        _context: (E, Self::Context),
        block: &Self::Block,
        captured: Self::Captured,
        readers: EvmReaders<E, S>,
    ) {
        let height = block.number();
        let eth_hash = block.eth_hash();
        self.record_eth_hash(height, eth_hash);
        self.finalized_height.advance(height);
        drop(self.applying.take());

        // A builder must see the parent's nonce floors or a pool that has
        // already dropped the corresponding transactions.
        //
        //     capture --> apply --> prune pool --> remove floors
        //     |<---------- cached floors --------->|
        if let Some(outcome) = &captured {
            self.mempool.prune_nonces(&outcome.committed_nonces);
            self.mempool.evict_hashes(&outcome.rejected_hashes);
        }
        self.cached_outcomes
            .lock()
            .retain(|_, outcome| outcome.height > height);

        let next_base_fee = eip1559_next_base_fee(&block.header, self.config.min_base_fee);
        self.mempool.set_base_fee(next_base_fee);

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
                    header: block.header.clone(),
                    hash: eth_hash,
                    transactions: block.transactions.clone(),
                    senders: block.senders.clone(),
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
                    access_list_bytes: block.bal_bytes.len(),
                    encoded_bytes: block.encode_size(),
                    epoch: extra.epoch,
                    view: extra.view,
                });
                self.outbox.push_block(finalized);
            }
            None => {
                // Never fabricate empty receipts/diffs if a restart dropped in-memory cache;
                // emit a gap so downstream Exoware indexers re-sync cleanly.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payment_preload_follows_the_parent_after_rotation() {
        // The transaction names slot two and lane three. Only the parent knows the live ID.
        let owner = Address::repeat_byte(1);
        let id_slot = slot_key_id(owner, 2);
        let live = B256::repeat_byte(2);
        let old = B256::repeat_byte(3);
        let mut parent = PreloadedDb::default();
        parent.insert_storage(
            ACCOUNT_MANAGER_ADDRESS,
            id_slot,
            U256::from_be_bytes(live.0),
        );
        let slots = |id| {
            [
                (ACCOUNT_MANAGER_ADDRESS, wots::slot_header(owner, id)),
                (ACCOUNT_MANAGER_ADDRESS, wots::slot_lane(owner, id, 3)),
            ]
        };

        // A matching hint puts both reads in the first batch. A stale or
        // missing hint must expand that batch with the parent's slots.
        for hint in [Some(live), Some(old), None] {
            let mut keys = Preload::default();
            keys.payment(PaymentLane {
                owner,
                id_slot,
                lane: 3,
                hint,
            });
            assert_eq!(
                keys.storage,
                hint.into_iter().flat_map(slots).collect::<Vec<_>>()
            );
            let missing = keys.lanes[0].missing(&parent);
            assert_eq!(missing, (hint != Some(live)).then(|| slots(live)));
        }
    }
}
