//! Closed, non-gossiping local mempool with DoS-resistant static analysis.
//!
//! Unlike Ethereum's open P2P transaction gossip pool, this mempool is assumed
//! to sit behind a closed/trusted submission boundary (no P2P tx gossip). It
//! still runs full static analysis (size bounds, intrinsic/floor gas, fee
//! floor, canonical mandatory access lists, and signature verification) before
//! admitting transactions so invalid payloads never reach the proposer.
//!
//! The pool is partitioned into 64 sender-address shards with lock-free atomic
//! capacity counters so high-concurrency HTTP ingress, proposer selection, and
//! parallel finalized-block pruning never contend on a single global mutex.

pub mod validate;

use crate::{
    metrics::MempoolMetrics,
    types::{HASH_CHAIN_SIG_SIZE, HashChainKeyRegistry, SignedTx, VerifiedTx},
};
use ahash::{AHashMap, AHashSet};
use alloy_primitives::Address;
use commonware_codec::EncodeSize as _;
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_utils::sync::Mutex;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BinaryHeap},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering},
    },
};
use thiserror::Error;
pub use validate::{
    StaticValidationConfig, StaticValidationError, VerifiedSigCache, validate_tx_static,
    validate_tx_static_cached, validate_tx_static_with_registry,
};

/// Number of sender-address shards partitioning the local mempool and
/// ancestor nonce delta layers.
pub const MEMPOOL_SHARDS: usize = 64;

/// Shard-partitioned per-sender next-expected nonce map aligned 1:1 with
/// [`Mempool`] shards so parallel selection probes only L1-resident maps.
pub type ShardedNonceMap = [AHashMap<Address, u64>; MEMPOOL_SHARDS];

const NUM_SHARDS: usize = MEMPOOL_SHARDS;
const FEE_UNSET: u64 = 0;
const FEE_MIXED: u64 = u64::MAX;

/// Maps a sender address to its deterministic mempool / nonce-layer shard.
#[inline]
pub fn mempool_shard_index(addr: &Address) -> usize {
    (addr.as_slice()[0] as usize) & (NUM_SHARDS - 1)
}

#[inline]
fn shard_index(addr: &Address) -> usize {
    mempool_shard_index(addr)
}

type PickedTx<H> = (Arc<VerifiedTx<H>>, u64, usize);

struct ShardSelectPass<H: Hasher> {
    shard_idx: usize,
    picked: Vec<PickedTx<H>>,
    /// Senders picked in Pass 0 that still have deeper nonces (`(addr, next_min_nonce)`).
    deeper_senders: Vec<(Address, u64)>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct MixedFeeHead {
    fee: u128,
    depth: u32,
    addr: Address,
    queue_idx: u32,
}

impl Ord for MixedFeeHead {
    fn cmp(&self, other: &Self) -> Ordering {
        self.fee
            .cmp(&other.fee)
            .then_with(|| other.depth.cmp(&self.depth))
            .then_with(|| other.addr.cmp(&self.addr))
            .then_with(|| other.queue_idx.cmp(&self.queue_idx))
    }
}

impl PartialOrd for MixedFeeHead {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Configuration bounds for [`Mempool`].
#[derive(Clone, Copy, Debug)]
pub struct MempoolConfig {
    /// Static transaction validation rules.
    pub validation: StaticValidationConfig,
    /// Maximum total transactions buffered in the pool.
    pub max_txs: usize,
    /// Maximum buffered transactions per sender address.
    pub max_txs_per_sender: usize,
    /// Maximum total encoded transaction bytes buffered in the pool.
    pub max_bytes: usize,
    /// Minimum percentage bump required to replace a same-nonce transaction.
    pub replacement_bump_percent: u128,
}

impl MempoolConfig {
    /// Sensible defaults for a local closed mempool.
    pub const fn default_for_chain(
        chain_id: u64,
        min_base_fee: u128,
        block_gas_limit: u64,
    ) -> Self {
        Self {
            validation: StaticValidationConfig {
                chain_id,
                min_base_fee,
                max_tx_gas_limit: if block_gas_limit < 16_777_216 {
                    block_gas_limit
                } else {
                    16_777_216
                },
                block_gas_limit,
            },
            max_txs: 524_288,
            max_txs_per_sender: 16_384,
            max_bytes: 256 * 1024 * 1024,
            replacement_bump_percent: 10,
        }
    }
}

/// Errors returned when submitting a transaction to [`Mempool`].
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum MempoolError {
    #[error(transparent)]
    Static(#[from] StaticValidationError),
    #[error("duplicate transaction")]
    Duplicate,
    #[error("sender queue limit ({0}) reached")]
    SenderQueueFull(usize),
    #[error("mempool is full")]
    PoolFull,
    #[error("replacement fee {got} is below required bump {required}")]
    ReplacementUnderpriced { got: u128, required: u128 },
}

struct PoolEntry<H: Hasher> {
    tx: Arc<VerifiedTx<H>>,
    encoded_size: usize,
}

struct MempoolShard<H: Hasher> {
    by_sender: AHashMap<Address, BTreeMap<u64, PoolEntry<H>>>,
    hashes: AHashSet<H::Digest>,
}

impl<H: Hasher> Default for MempoolShard<H> {
    fn default() -> Self {
        Self {
            by_sender: AHashMap::new(),
            hashes: AHashSet::new(),
        }
    }
}

struct MempoolShared<H: Hasher> {
    shards: [Mutex<MempoolShard<H>>; NUM_SHARDS],
    sig_cache: Arc<VerifiedSigCache<H>>,
    hc_registry: Arc<HashChainKeyRegistry>,
    total_txs: AtomicUsize,
    total_bytes: AtomicUsize,
    total_senders: AtomicUsize,
    fee_state: AtomicU64,
    select_cursor: AtomicUsize,
}

/// RAII capacity reservation acquired before signature verification so
/// backpressured HTTP batches reject in microseconds without wasting CPU.
pub struct MempoolReservation<H: Hasher> {
    shared: Arc<MempoolShared<H>>,
    txs: usize,
    bytes: usize,
    active: bool,
}

impl<H: Hasher> Drop for MempoolReservation<H> {
    fn drop(&mut self) {
        if self.active {
            self.shared
                .total_txs
                .fetch_sub(self.txs, AtomicOrdering::Release);
            self.shared
                .total_bytes
                .fetch_sub(self.bytes, AtomicOrdering::Release);
        }
    }
}

/// Thread-safe handle to the sharded closed local transaction mempool.
pub struct Mempool<H: Hasher> {
    config: MempoolConfig,
    shared: Arc<MempoolShared<H>>,
    metrics: MempoolMetrics,
}

impl<H: Hasher> Clone for Mempool<H> {
    fn clone(&self) -> Self {
        Self {
            config: self.config,
            shared: Arc::clone(&self.shared),
            metrics: self.metrics.clone(),
        }
    }
}

impl<H: Hasher> Mempool<H> {
    /// Creates a new empty mempool with the given bounds.
    pub fn new(config: MempoolConfig) -> Self {
        Self::with_metrics(config, MempoolMetrics::default())
    }

    /// Creates a new empty mempool wired to Prometheus [`MempoolMetrics`].
    pub fn with_metrics(config: MempoolConfig, metrics: MempoolMetrics) -> Self {
        let shards = std::array::from_fn(|_| Mutex::new(MempoolShard::default()));
        Self {
            config,
            shared: Arc::new(MempoolShared {
                shards,
                sig_cache: Arc::new(VerifiedSigCache::new()),
                hc_registry: Arc::new(HashChainKeyRegistry::new()),
                total_txs: AtomicUsize::new(0),
                total_bytes: AtomicUsize::new(0),
                total_senders: AtomicUsize::new(0),
                fee_state: AtomicU64::new(FEE_UNSET),
                select_cursor: AtomicUsize::new(0),
            }),
            metrics,
        }
    }

    #[inline]
    fn record_fee(&self, fee: u128) {
        let encoded = if fee > 0 && fee < u64::MAX as u128 {
            fee as u64
        } else {
            FEE_MIXED
        };
        let cur = self.shared.fee_state.load(AtomicOrdering::Relaxed);
        if cur == encoded || cur == FEE_MIXED {
            return;
        }
        if cur == FEE_UNSET {
            if let Err(actual) = self.shared.fee_state.compare_exchange(
                FEE_UNSET,
                encoded,
                AtomicOrdering::Relaxed,
                AtomicOrdering::Relaxed,
            ) && actual != encoded
            {
                self.shared
                    .fee_state
                    .store(FEE_MIXED, AtomicOrdering::Relaxed);
            }
        } else {
            self.shared
                .fee_state
                .store(FEE_MIXED, AtomicOrdering::Relaxed);
        }
    }

    #[inline]
    fn sync_gauges(&self) {
        self.metrics
            .pending_txs
            .set(self.shared.total_txs.load(AtomicOrdering::Relaxed) as i64);
        self.metrics
            .pending_senders
            .set(self.shared.total_senders.load(AtomicOrdering::Relaxed) as i64);
    }

    /// Returns the static validation configuration.
    #[inline]
    pub const fn validation_config(&self) -> &StaticValidationConfig {
        &self.config.validation
    }

    /// Returns the shared cache of cryptographically verified transaction digests.
    #[inline]
    pub fn verified_sig_cache(&self) -> Arc<VerifiedSigCache<H>> {
        Arc::clone(&self.shared.sig_cache)
    }

    /// Returns the shared WOTS+C hash-chain key registry.
    #[inline]
    pub fn hash_chain_registry(&self) -> Arc<HashChainKeyRegistry> {
        Arc::clone(&self.shared.hc_registry)
    }

    /// Validates `signed` statically (including signature verification) and
    /// inserts it into the mempool. Returns the transaction hash on success.
    pub fn insert(&self, signed: SignedTx) -> Result<H::Digest, MempoolError> {
        let res = self.insert_inner(signed);
        match &res {
            Ok(_) => {
                self.metrics.admitted_total.inc();
            }
            Err(_) => {
                self.metrics.rejected_total.inc();
            }
        }
        res
    }

    fn insert_into_shard(
        &self,
        shard: &mut MempoolShard<H>,
        verified: VerifiedTx<H>,
        encoded_size: usize,
        capacity_reserved: bool,
    ) -> Result<(H::Digest, isize, isize, isize), MempoolError> {
        let hash = verified.hash;
        let sender = verified.sender;
        let nonce = verified.tx().nonce;
        let fee = verified.tx().max_fee_per_gas;

        if shard.hashes.contains(&hash) {
            return Err(MempoolError::Duplicate);
        }

        let existing = shard
            .by_sender
            .get(&sender)
            .and_then(|q| q.get(&nonce))
            .map(|e| (e.tx.tx().max_fee_per_gas, e.encoded_size));
        if let Some((old_fee, old_size)) = existing {
            let bump = old_fee
                .saturating_mul(self.config.replacement_bump_percent)
                .div_ceil(100);
            let required = old_fee.saturating_add(bump.max(1));
            if fee < required {
                return Err(MempoolError::ReplacementUnderpriced { got: fee, required });
            }
            if !capacity_reserved {
                let cur_bytes = self.shared.total_bytes.load(AtomicOrdering::Relaxed);
                let new_total_bytes = cur_bytes
                    .saturating_sub(old_size)
                    .saturating_add(encoded_size);
                if new_total_bytes > self.config.max_bytes {
                    return Err(MempoolError::PoolFull);
                }
            }
            let old = shard
                .by_sender
                .entry(sender)
                .or_default()
                .insert(
                    nonce,
                    PoolEntry {
                        tx: Arc::new(verified),
                        encoded_size,
                    },
                )
                .expect("existing entry");
            shard.hashes.remove(&old.tx.hash);
            shard.hashes.insert(hash);
            self.record_fee(fee);
            let byte_delta = encoded_size as isize - old_size as isize;
            Ok((hash, 0, byte_delta, 0))
        } else {
            if !capacity_reserved {
                let cur_txs = self.shared.total_txs.load(AtomicOrdering::Relaxed);
                let cur_bytes = self.shared.total_bytes.load(AtomicOrdering::Relaxed);
                if cur_txs >= self.config.max_txs
                    || cur_bytes.saturating_add(encoded_size) > self.config.max_bytes
                {
                    return Err(MempoolError::PoolFull);
                }
            }
            let (was_empty, sender_len) = shard
                .by_sender
                .get(&sender)
                .map_or((true, 0), |q| (q.is_empty(), q.len()));
            if sender_len >= self.config.max_txs_per_sender {
                return Err(MempoolError::SenderQueueFull(
                    self.config.max_txs_per_sender,
                ));
            }
            shard.by_sender.entry(sender).or_default().insert(
                nonce,
                PoolEntry {
                    tx: Arc::new(verified),
                    encoded_size,
                },
            );
            shard.hashes.insert(hash);
            self.record_fee(fee);
            Ok((hash, 1, encoded_size as isize, i8::from(was_empty) as isize))
        }
    }

    #[inline]
    fn apply_atomic_deltas(&self, tx_delta: isize, byte_delta: isize, sender_delta: isize) {
        if tx_delta > 0 {
            self.shared
                .total_txs
                .fetch_add(tx_delta as usize, AtomicOrdering::Relaxed);
        } else if tx_delta < 0 {
            let sub = (-tx_delta) as usize;
            let _ = self.shared.total_txs.try_update(
                AtomicOrdering::Relaxed,
                AtomicOrdering::Relaxed,
                |cur| Some(cur.saturating_sub(sub)),
            );
        }
        if byte_delta > 0 {
            self.shared
                .total_bytes
                .fetch_add(byte_delta as usize, AtomicOrdering::Relaxed);
        } else if byte_delta < 0 {
            let sub = (-byte_delta) as usize;
            let _ = self.shared.total_bytes.try_update(
                AtomicOrdering::Relaxed,
                AtomicOrdering::Relaxed,
                |cur| Some(cur.saturating_sub(sub)),
            );
        }
        if sender_delta > 0 {
            self.shared
                .total_senders
                .fetch_add(sender_delta as usize, AtomicOrdering::Relaxed);
        } else if sender_delta < 0 {
            let sub = (-sender_delta) as usize;
            let _ = self.shared.total_senders.try_update(
                AtomicOrdering::Relaxed,
                AtomicOrdering::Relaxed,
                |cur| Some(cur.saturating_sub(sub)),
            );
        }
    }

    fn insert_inner(&self, signed: SignedTx) -> Result<H::Digest, MempoolError> {
        let verified = validate_tx_static_with_registry::<H>(
            signed,
            &self.config.validation,
            Some(&self.shared.sig_cache),
            Some(&self.shared.hc_registry),
        )?;
        let encoded_size = verified.signed.encode_size();
        let s_idx = shard_index(&verified.sender);
        let res = {
            let mut shard = self.shared.shards[s_idx].lock();
            self.insert_into_shard(&mut shard, verified, encoded_size, false)
        };
        match res {
            Ok((hash, dt, db, ds)) => {
                self.apply_atomic_deltas(dt, db, ds);
                self.sync_gauges();
                Ok(hash)
            }
            Err(err) => Err(err),
        }
    }

    /// Lock-free O(1) capacity check performed before decoding or signature
    /// verification so backpressured batches are rejected in nanoseconds.
    #[inline]
    pub fn has_capacity(&self, tx_count: usize, approx_bytes: usize) -> bool {
        self.shared
            .total_txs
            .load(AtomicOrdering::Relaxed)
            .saturating_add(tx_count)
            <= self.config.max_txs
            && self
                .shared
                .total_bytes
                .load(AtomicOrdering::Relaxed)
                .saturating_add(approx_bytes)
                <= self.config.max_bytes
    }

    /// Atomically reserves mempool capacity for an incoming batch before
    /// signature verification. Dropping the returned guard releases capacity.
    pub fn try_reserve(&self, tx_count: usize, bytes: usize) -> Option<MempoolReservation<H>> {
        if tx_count == 0 {
            return Some(MempoolReservation {
                shared: Arc::clone(&self.shared),
                txs: 0,
                bytes: 0,
                active: false,
            });
        }
        if self
            .shared
            .total_txs
            .try_update(AtomicOrdering::AcqRel, AtomicOrdering::Acquire, |cur| {
                (cur.saturating_add(tx_count) <= self.config.max_txs).then(|| cur + tx_count)
            })
            .is_err()
        {
            return None;
        }
        if self
            .shared
            .total_bytes
            .try_update(AtomicOrdering::AcqRel, AtomicOrdering::Acquire, |cur| {
                (cur.saturating_add(bytes) <= self.config.max_bytes).then(|| cur + bytes)
            })
            .is_err()
        {
            self.shared
                .total_txs
                .fetch_sub(tx_count, AtomicOrdering::Release);
            return None;
        }
        Some(MempoolReservation {
            shared: Arc::clone(&self.shared),
            txs: tx_count,
            bytes,
            active: true,
        })
    }

    /// Inserts a batch of already-verified transactions grouped by sender shard
    /// so concurrent HTTP ingress workers avoid global mutex contention.
    pub fn insert_verified_batch(
        &self,
        verified: Vec<(VerifiedTx<H>, usize)>,
    ) -> Result<(usize, usize, Option<H::Digest>), MempoolError> {
        if verified.is_empty() {
            return Ok((0, 0, None));
        }
        let batch_len = verified.len();
        let batch_bytes: usize = verified.iter().map(|(_, sz)| *sz).sum();
        let Some(reservation) = self.try_reserve(batch_len, batch_bytes) else {
            self.metrics.rejected_total.inc_by(batch_len as u64);
            return Err(MempoolError::PoolFull);
        };
        self.insert_verified_batch_reserved(verified, reservation)
    }

    /// Inserts a batch using a pre-acquired [`MempoolReservation`], reconciling
    /// the reserved counters with the exact accepted transaction count and bytes.
    pub fn insert_verified_batch_reserved(
        &self,
        verified: Vec<(VerifiedTx<H>, usize)>,
        mut reservation: MempoolReservation<H>,
    ) -> Result<(usize, usize, Option<H::Digest>), MempoolError> {
        let batch_len = reservation.txs;
        let batch_bytes = reservation.bytes;
        reservation.active = false;
        if verified.is_empty() {
            if batch_len > 0 {
                self.shared
                    .total_txs
                    .fetch_sub(batch_len, AtomicOrdering::Release);
            }
            if batch_bytes > 0 {
                self.shared
                    .total_bytes
                    .fetch_sub(batch_bytes, AtomicOrdering::Release);
            }
            return Ok((0, 0, None));
        }

        // Group entries by shard so each touched shard mutex is acquired once.
        let mut by_shard: [Vec<(VerifiedTx<H>, usize)>; NUM_SHARDS] =
            std::array::from_fn(|_| Vec::new());
        for (vtx, sz) in verified {
            let idx = shard_index(&vtx.sender);
            by_shard[idx].push((vtx, sz));
        }

        let mut accepted = 0usize;
        let mut rejected = 0usize;
        let mut first_hash = None;
        let mut total_dt = 0isize;
        let mut total_db = 0isize;
        let mut total_ds = 0isize;

        for (s_idx, group) in by_shard.into_iter().enumerate() {
            if group.is_empty() {
                continue;
            }
            let mut shard = self.shared.shards[s_idx].lock();
            for (vtx, encoded_size) in group {
                match self.insert_into_shard(&mut shard, vtx, encoded_size, true) {
                    Ok((h, dt, db, ds)) => {
                        accepted += 1;
                        total_dt += dt;
                        total_db += db;
                        total_ds += ds;
                        if first_hash.is_none() {
                            first_hash = Some(h);
                        }
                    }
                    Err(_) => {
                        rejected += 1;
                    }
                }
            }
        }

        // Reconcile pre-reserved capacity against actual net inserted delta.
        self.apply_atomic_deltas(
            total_dt - batch_len as isize,
            total_db - batch_bytes as isize,
            total_ds,
        );
        if accepted > 0 {
            self.metrics.admitted_total.inc_by(accepted as u64);
        }
        if rejected > 0 {
            self.metrics.rejected_total.inc_by(rejected as u64);
        }
        self.sync_gauges();
        Ok((accepted, rejected, first_hash))
    }

    /// Selects candidate transactions for block proposal, ordered by
    /// highest `max_fee_per_gas` while preserving per-sender nonce order and
    /// respecting `gas_limit`, `max_txs`, and `max_body_bytes`.
    pub fn select_for_block(
        &self,
        gas_limit: u64,
        max_txs: usize,
        max_body_bytes: usize,
    ) -> Vec<VerifiedTx<H>> {
        self.select_for_block_after(gas_limit, max_txs, max_body_bytes, None)
            .into_iter()
            .map(|tx| (*tx).clone())
            .collect()
    }

    /// Selects candidate transactions as cheap `Arc` handles using zero-allocation
    /// `BTreeMap::range` iterators, skipping any sender nonces below `min_nonces`
    /// (already included in unfinalized optimistic ancestor blocks).
    pub fn select_for_block_after(
        &self,
        gas_limit: u64,
        max_txs: usize,
        max_body_bytes: usize,
        min_nonces: Option<&AHashMap<Address, u64>>,
    ) -> Vec<Arc<VerifiedTx<H>>> {
        let single: Vec<&AHashMap<Address, u64>> = min_nonces.into_iter().collect();
        self.select_for_block_after_slices(gas_limit, max_txs, max_body_bytes, &single)
    }

    /// Selects candidate transactions skipping any sender nonces below the
    /// maximum recorded across the ancestor delta layers in `min_nonce_layers`.
    pub fn select_for_block_after_layers(
        &self,
        gas_limit: u64,
        max_txs: usize,
        max_body_bytes: usize,
        min_nonce_layers: &[Arc<AHashMap<Address, u64>>],
    ) -> Vec<Arc<VerifiedTx<H>>> {
        let refs: Vec<&AHashMap<Address, u64>> = min_nonce_layers.iter().map(Arc::as_ref).collect();
        self.select_for_block_after_slices(gas_limit, max_txs, max_body_bytes, &refs)
    }

    /// Parallel shard-aligned transaction selection using L1-resident sharded
    /// ancestor nonce delta layers.
    pub fn select_for_block_after_sharded<S: Strategy>(
        &self,
        strategy: &S,
        gas_limit: u64,
        max_txs: usize,
        max_body_bytes: usize,
        min_nonce_layers: &[Arc<ShardedNonceMap>],
    ) -> Vec<Arc<VerifiedTx<H>>> {
        #[inline]
        fn lookup_sharded_min_nonce(
            layers: &[Arc<ShardedNonceMap>],
            shard_idx: usize,
            addr: &Address,
        ) -> u64 {
            for layer in layers {
                if let Some(&n) = layer[shard_idx].get(addr) {
                    return n;
                }
            }
            0
        }

        let total = self.shared.total_txs.load(AtomicOrdering::Relaxed);
        if total == 0 || max_txs == 0 {
            return Vec::new();
        }

        let fee_state = self.shared.fee_state.load(AtomicOrdering::Relaxed);
        if fee_state != FEE_UNSET && fee_state != FEE_MIXED {
            const SELECT_WAVE_SHARDS: usize = 16;
            let start = self.shared.select_cursor.load(AtomicOrdering::Relaxed) & (NUM_SHARDS - 1);
            let ordered_shards: [usize; NUM_SHARDS] =
                std::array::from_fn(|offset| (start + offset) & (NUM_SHARDS - 1));

            let mut selected = Vec::with_capacity(max_txs.min(total));
            let mut used_gas = 0u64;
            let mut used_bytes = 0usize;
            let mut min_gas_seen = u64::MAX;
            let mut min_bytes_seen = usize::MAX;
            let mut consecutive_skips = 0usize;
            let mut shards_with_depth: Vec<(usize, Vec<(Address, u64)>)> = Vec::new();
            let mut full = false;
            let mut next_cursor = (start + 1) & (NUM_SHARDS - 1);

            for (wave_idx, wave) in ordered_shards.chunks(SELECT_WAVE_SHARDS).enumerate() {
                let pass0: Vec<ShardSelectPass<H>> = strategy.map_collect_vec(wave, |&s_idx| {
                    let shard = self.shared.shards[s_idx].lock();
                    if shard.by_sender.is_empty() {
                        return ShardSelectPass {
                            shard_idx: s_idx,
                            picked: Vec::new(),
                            deeper_senders: Vec::new(),
                        };
                    }
                    let mut picked = Vec::with_capacity(shard.by_sender.len());
                    let mut deeper_senders = Vec::new();
                    for (addr, q) in &shard.by_sender {
                        if q.is_empty() {
                            continue;
                        }
                        let min_nonce = lookup_sharded_min_nonce(min_nonce_layers, s_idx, addr);
                        let (first_nonce, entry, has_more) = if min_nonce == 0 {
                            let mut it = q.iter();
                            let Some((&n, e)) = it.next() else {
                                continue;
                            };
                            (n, e, it.next().is_some())
                        } else {
                            let mut range = q.range(min_nonce..);
                            let Some((&n, e)) = range.next() else {
                                continue;
                            };
                            (n, e, range.next().is_some())
                        };
                        let tx_gas = entry.tx.tx().gas_limit;
                        if tx_gas <= gas_limit && entry.encoded_size <= max_body_bytes {
                            picked.push((Arc::clone(&entry.tx), tx_gas, entry.encoded_size));
                            if has_more {
                                deeper_senders.push((*addr, first_nonce.saturating_add(1)));
                            }
                        }
                    }
                    ShardSelectPass {
                        shard_idx: s_idx,
                        picked,
                        deeper_senders,
                    }
                });

                let wave_base = wave_idx * SELECT_WAVE_SHARDS;
                for (pos, group) in pass0.into_iter().enumerate() {
                    if full {
                        break;
                    }
                    for (tx, tx_gas, sz) in group.picked {
                        min_gas_seen = min_gas_seen.min(tx_gas);
                        min_bytes_seen = min_bytes_seen.min(sz);
                        if used_gas.saturating_add(tx_gas) <= gas_limit
                            && used_bytes.saturating_add(sz) <= max_body_bytes
                        {
                            used_gas += tx_gas;
                            used_bytes += sz;
                            selected.push(tx);
                            consecutive_skips = 0;
                            if selected.len() >= max_txs
                                || used_gas.saturating_add(21_000) > gas_limit
                                || used_bytes.saturating_add(HASH_CHAIN_SIG_SIZE) > max_body_bytes
                            {
                                next_cursor = (start + wave_base + pos + 1) & (NUM_SHARDS - 1);
                                full = true;
                                break;
                            }
                        } else {
                            consecutive_skips += 1;
                            if consecutive_skips >= 64
                                && (used_gas.saturating_add(min_gas_seen) > gas_limit
                                    || used_bytes.saturating_add(min_bytes_seen) > max_body_bytes)
                            {
                                next_cursor = (start + wave_base + pos + 1) & (NUM_SHARDS - 1);
                                full = true;
                                break;
                            }
                        }
                    }
                    if !full && !group.deeper_senders.is_empty() {
                        shards_with_depth.push((group.shard_idx, group.deeper_senders));
                    }
                }
                if full {
                    break;
                }
            }
            self.shared
                .select_cursor
                .store(next_cursor, AtomicOrdering::Relaxed);

            // Multi-depth follow-up: lock each shard with deeper senders ONCE and
            // pull contiguous nonces ONLY for senders already admitted in Pass 0
            // (never skipping ahead on newly-arrived senders mid-selection).
            let min_fit_gas = if min_gas_seen == u64::MAX {
                21_000
            } else {
                min_gas_seen.max(21_000)
            };
            let min_fit_bytes = if min_bytes_seen == usize::MAX {
                HASH_CHAIN_SIG_SIZE
            } else {
                min_bytes_seen.max(HASH_CHAIN_SIG_SIZE)
            };
            if !full
                && selected.len() < max_txs
                && used_gas.saturating_add(min_fit_gas) <= gas_limit
                && used_bytes.saturating_add(min_fit_bytes) <= max_body_bytes
                && !shards_with_depth.is_empty()
            {
                let rem_txs = max_txs.saturating_sub(selected.len());
                let rem_gas_txs = (gas_limit.saturating_sub(used_gas) / min_fit_gas) as usize;
                let rem_byte_txs = max_body_bytes.saturating_sub(used_bytes) / min_fit_bytes;
                let deeper_sender_count: usize =
                    shards_with_depth.iter().map(|(_, v)| v.len()).sum();
                let max_per_sender = rem_txs
                    .min(rem_gas_txs)
                    .min(rem_byte_txs)
                    .div_ceil(deeper_sender_count.max(1))
                    .saturating_add(2)
                    .clamp(1, 64);
                let shard_queues: Vec<Vec<Vec<PickedTx<H>>>> =
                    strategy.map_collect_vec(&shards_with_depth, |(s_idx, senders)| {
                        let shard = self.shared.shards[*s_idx].lock();
                        let mut queues = Vec::with_capacity(senders.len());
                        for &(addr, start_nonce) in senders {
                            let Some(q) = shard.by_sender.get(&addr) else {
                                continue;
                            };
                            let items: Vec<PickedTx<H>> = q
                                .range(start_nonce..)
                                .take(max_per_sender)
                                .map(|(_, e)| {
                                    (Arc::clone(&e.tx), e.tx.tx().gas_limit, e.encoded_size)
                                })
                                .collect();
                            if !items.is_empty() {
                                queues.push(items);
                            }
                        }
                        queues
                    });
                let mut flat_queues: Vec<Vec<PickedTx<H>>> =
                    Vec::with_capacity(deeper_sender_count);
                for sq in shard_queues {
                    flat_queues.extend(sq);
                }
                let mut depth_idx = 0usize;
                let mut depth_skips = 0usize;
                while !full
                    && selected.len() < max_txs
                    && used_gas.saturating_add(min_fit_gas) <= gas_limit
                    && used_bytes.saturating_add(min_fit_bytes) <= max_body_bytes
                {
                    let mut progressed = false;
                    for q in &flat_queues {
                        let Some((tx, tx_gas, sz)) = q.get(depth_idx) else {
                            continue;
                        };
                        if used_gas.saturating_add(*tx_gas) <= gas_limit
                            && used_bytes.saturating_add(*sz) <= max_body_bytes
                        {
                            used_gas += *tx_gas;
                            used_bytes += *sz;
                            selected.push(Arc::clone(tx));
                            progressed = true;
                            depth_skips = 0;
                            if selected.len() >= max_txs
                                || used_gas.saturating_add(21_000) > gas_limit
                                || used_bytes.saturating_add(HASH_CHAIN_SIG_SIZE) > max_body_bytes
                            {
                                full = true;
                                break;
                            }
                        } else {
                            depth_skips += 1;
                            if depth_skips >= 64
                                && (used_gas.saturating_add(min_fit_gas) > gas_limit
                                    || used_bytes.saturating_add(min_fit_bytes) > max_body_bytes)
                            {
                                full = true;
                                break;
                            }
                        }
                    }
                    if !progressed {
                        break;
                    }
                    depth_idx += 1;
                }
            }
            return selected;
        }

        let shard_ids: [usize; NUM_SHARDS] = std::array::from_fn(|i| i);
        type SenderQueueEntry<H> = (Address, Vec<(Arc<VerifiedTx<H>>, usize)>);
        let shard_queues: Vec<Vec<SenderQueueEntry<H>>> =
            strategy.map_collect_vec(&shard_ids, |&s_idx| {
                let shard = self.shared.shards[s_idx].lock();
                if shard.by_sender.is_empty() {
                    return Vec::new();
                }
                let mut out = Vec::with_capacity(shard.by_sender.len());
                for (addr, q) in &shard.by_sender {
                    if q.is_empty() {
                        continue;
                    }
                    let min_nonce = lookup_sharded_min_nonce(min_nonce_layers, s_idx, addr);
                    let items: Vec<(Arc<VerifiedTx<H>>, usize)> = q
                        .range(min_nonce..)
                        .map(|(_, e)| (Arc::clone(&e.tx), e.encoded_size))
                        .collect();
                    if !items.is_empty() {
                        out.push((*addr, items));
                    }
                }
                out
            });

        type SenderQueueSnapshot<H> = (Vec<(Arc<VerifiedTx<H>>, usize)>, usize);
        let mut queues: Vec<SenderQueueSnapshot<H>> = Vec::new();
        let mut heap = BinaryHeap::new();
        for group in shard_queues {
            for (addr, items) in group {
                let fee = items[0].0.tx().max_fee_per_gas;
                let queue_idx = queues.len() as u32;
                queues.push((items, 0));
                heap.push(MixedFeeHead {
                    fee,
                    depth: 0,
                    addr,
                    queue_idx,
                });
            }
        }

        let mut selected = Vec::with_capacity(max_txs.min(total));
        let mut used_gas = 0u64;
        let mut used_bytes = 0usize;
        while selected.len() < max_txs {
            let Some(head) = heap.pop() else {
                break;
            };
            let idx = head.queue_idx as usize;
            let (ref items, ref mut pos) = queues[idx];
            let (ref tx, encoded_size) = items[*pos];
            let tx_gas = tx.tx().gas_limit;
            if used_gas.saturating_add(tx_gas) > gas_limit
                || used_bytes.saturating_add(encoded_size) > max_body_bytes
            {
                continue;
            }
            used_gas = used_gas.saturating_add(tx_gas);
            used_bytes = used_bytes.saturating_add(encoded_size);
            selected.push(Arc::clone(tx));
            *pos += 1;
            if let Some((next_tx, _)) = items.get(*pos) {
                heap.push(MixedFeeHead {
                    fee: next_tx.tx().max_fee_per_gas,
                    depth: head.depth + 1,
                    addr: head.addr,
                    queue_idx: head.queue_idx,
                });
            }
        }
        selected
    }

    fn select_for_block_after_slices(
        &self,
        gas_limit: u64,
        max_txs: usize,
        max_body_bytes: usize,
        min_nonce_layers: &[&AHashMap<Address, u64>],
    ) -> Vec<Arc<VerifiedTx<H>>> {
        #[inline]
        fn lookup_min_nonce(layers: &[&AHashMap<Address, u64>], addr: &Address) -> u64 {
            for layer in layers {
                if let Some(&n) = layer.get(addr) {
                    return n;
                }
            }
            0
        }

        let total = self.shared.total_txs.load(AtomicOrdering::Relaxed);
        if total == 0 || max_txs == 0 {
            return Vec::new();
        }

        let mut selected = Vec::with_capacity(max_txs.min(total));
        let mut used_gas = 0u64;
        let mut used_bytes = 0usize;

        let fee_state = self.shared.fee_state.load(AtomicOrdering::Relaxed);
        if fee_state != FEE_UNSET && fee_state != FEE_MIXED {
            // Fast uniform-fee path: scan shards one lock at a time starting from a
            // rotating cursor so every shard is serviced fairly and HTTP ingress
            // never stalls behind full-pool selection. Pass 0 picks at most 1 tx per
            // sender to maximize single-wave parallel execution; higher passes only
            // run if the block still has headroom.
            let start = self
                .shared
                .select_cursor
                .fetch_add(1, AtomicOrdering::Relaxed)
                & (NUM_SHARDS - 1);
            let mut shards_with_depth: Vec<usize> = Vec::new();

            for offset in 0..NUM_SHARDS {
                let s_idx = (start + offset) & (NUM_SHARDS - 1);
                let shard = self.shared.shards[s_idx].lock();
                if shard.by_sender.is_empty() {
                    continue;
                }
                let mut shard_has_more = false;
                for (addr, q) in &shard.by_sender {
                    if q.is_empty() {
                        continue;
                    }
                    let min_nonce = lookup_min_nonce(min_nonce_layers, addr);
                    let mut range = q.range(min_nonce..);
                    let Some((_, entry)) = range.next() else {
                        continue;
                    };
                    let tx_gas = entry.tx.tx().gas_limit;
                    if used_gas.saturating_add(tx_gas) <= gas_limit
                        && used_bytes.saturating_add(entry.encoded_size) <= max_body_bytes
                    {
                        used_gas += tx_gas;
                        used_bytes += entry.encoded_size;
                        selected.push(Arc::clone(&entry.tx));
                        if selected.len() >= max_txs || used_gas.saturating_add(21_000) > gas_limit
                        {
                            return selected;
                        }
                        if range.next().is_some() {
                            shard_has_more = true;
                        }
                    }
                }
                if shard_has_more {
                    shards_with_depth.push(s_idx);
                }
            }

            let mut depth = 1usize;
            while selected.len() < max_txs
                && used_gas.saturating_add(21_000) <= gas_limit
                && !shards_with_depth.is_empty()
            {
                let mut next_shards = Vec::new();
                let mut progressed = false;
                for s_idx in shards_with_depth {
                    let shard = self.shared.shards[s_idx].lock();
                    let mut shard_has_more = false;
                    for (addr, q) in &shard.by_sender {
                        if q.len() <= depth {
                            continue;
                        }
                        let min_nonce = lookup_min_nonce(min_nonce_layers, addr);
                        let mut range = q.range(min_nonce..);
                        let Some((_, entry)) = range.nth(depth) else {
                            continue;
                        };
                        let tx_gas = entry.tx.tx().gas_limit;
                        if used_gas.saturating_add(tx_gas) <= gas_limit
                            && used_bytes.saturating_add(entry.encoded_size) <= max_body_bytes
                        {
                            used_gas += tx_gas;
                            used_bytes += entry.encoded_size;
                            selected.push(Arc::clone(&entry.tx));
                            progressed = true;
                            if selected.len() >= max_txs
                                || used_gas.saturating_add(21_000) > gas_limit
                            {
                                return selected;
                            }
                            if range.next().is_some() {
                                shard_has_more = true;
                            }
                        }
                    }
                    if shard_has_more {
                        next_shards.push(s_idx);
                    }
                }
                if !progressed {
                    break;
                }
                shards_with_depth = next_shards;
                depth += 1;
            }
            return selected;
        }

        // Mixed-fee path: snapshot eligible per-sender queues across shards
        // (Arc clones only) and select globally by highest max_fee_per_gas.
        #[derive(Clone, Copy, Eq, PartialEq)]
        struct CandidateHead {
            fee: u128,
            depth: u32,
            addr: Address,
            queue_idx: u32,
        }

        impl Ord for CandidateHead {
            fn cmp(&self, other: &Self) -> Ordering {
                self.fee
                    .cmp(&other.fee)
                    .then_with(|| other.depth.cmp(&self.depth))
                    .then_with(|| other.addr.cmp(&self.addr))
                    .then_with(|| other.queue_idx.cmp(&self.queue_idx))
            }
        }

        impl PartialOrd for CandidateHead {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        type SenderQueueSnapshot<H> = (Vec<(Arc<VerifiedTx<H>>, usize)>, usize);
        let mut queues: Vec<SenderQueueSnapshot<H>> = Vec::new();
        let mut heap = BinaryHeap::new();
        for shard_lock in &self.shared.shards {
            let shard = shard_lock.lock();
            for (addr, q) in &shard.by_sender {
                if q.is_empty() {
                    continue;
                }
                let min_nonce = lookup_min_nonce(min_nonce_layers, addr);
                let items: Vec<(Arc<VerifiedTx<H>>, usize)> = q
                    .range(min_nonce..)
                    .map(|(_, e)| (Arc::clone(&e.tx), e.encoded_size))
                    .collect();
                if let Some((first, _)) = items.first() {
                    let fee = first.tx().max_fee_per_gas;
                    let queue_idx = queues.len() as u32;
                    queues.push((items, 0));
                    heap.push(CandidateHead {
                        fee,
                        depth: 0,
                        addr: *addr,
                        queue_idx,
                    });
                }
            }
        }

        while selected.len() < max_txs {
            let Some(head) = heap.pop() else {
                break;
            };
            let idx = head.queue_idx as usize;
            let (ref items, ref mut pos) = queues[idx];
            let (ref tx, encoded_size) = items[*pos];
            let tx_gas = tx.tx().gas_limit;
            if used_gas.saturating_add(tx_gas) > gas_limit
                || used_bytes.saturating_add(encoded_size) > max_body_bytes
            {
                continue;
            }
            used_gas = used_gas.saturating_add(tx_gas);
            used_bytes = used_bytes.saturating_add(encoded_size);
            selected.push(Arc::clone(tx));
            *pos += 1;
            if let Some((next_tx, _)) = items.get(*pos) {
                heap.push(CandidateHead {
                    fee: next_tx.tx().max_fee_per_gas,
                    depth: head.depth + 1,
                    addr: head.addr,
                    queue_idx: head.queue_idx,
                });
            }
        }
        selected
    }

    /// Removes transactions committed in a finalized block (by hash and by
    /// sender's newly committed nonce).
    pub fn prune_finalized(&self, finalized_txs: &[(Address, u64, H::Digest)]) {
        if finalized_txs.is_empty() {
            return;
        }
        let mut by_shard: [Vec<(Address, u64, H::Digest)>; NUM_SHARDS] =
            std::array::from_fn(|_| Vec::new());
        for &item in finalized_txs {
            by_shard[shard_index(&item.0)].push(item);
        }
        let mut removed_txs = 0isize;
        let mut removed_bytes = 0isize;
        let mut removed_senders = 0isize;
        for (s_idx, items) in by_shard.into_iter().enumerate() {
            if items.is_empty() {
                continue;
            }
            let mut shard_guard = self.shared.shards[s_idx].lock();
            let shard = &mut *shard_guard;
            for (sender, committed_nonce, hash) in items {
                shard.hashes.remove(&hash);
                let mut empty = false;
                if let Some(queue) = shard.by_sender.get_mut(&sender) {
                    while let Some(entry) = queue.first_entry() {
                        if *entry.key() <= committed_nonce {
                            let removed = entry.remove();
                            shard.hashes.remove(&removed.tx.hash);
                            removed_txs += 1;
                            removed_bytes += removed.encoded_size as isize;
                        } else {
                            break;
                        }
                    }
                    empty = queue.is_empty();
                }
                if empty && shard.by_sender.remove(&sender).is_some() {
                    removed_senders += 1;
                }
            }
        }
        self.apply_atomic_deltas(-removed_txs, -removed_bytes, -removed_senders);
        if self.shared.total_txs.load(AtomicOrdering::Relaxed) == 0 {
            self.shared
                .fee_state
                .store(FEE_UNSET, AtomicOrdering::Relaxed);
        }
        self.metrics.pruned_total.inc_by(finalized_txs.len() as u64);
        self.sync_gauges();
    }

    /// Removes all queued transactions up to each sender's latest committed nonce
    /// without needing to re-hash finalized block transactions.
    pub fn prune_sender_nonces(&self, committed: &[(Address, u64)], tx_count: u64) {
        self.prune_sender_nonces_parallel(&commonware_parallel::Sequential, committed, tx_count);
    }

    /// Parallel shard-partitioned counterpart of [`Self::prune_sender_nonces`].
    pub fn prune_sender_nonces_parallel<S: Strategy>(
        &self,
        strategy: &S,
        committed: &[(Address, u64)],
        tx_count: u64,
    ) {
        if committed.is_empty() || self.shared.total_txs.load(AtomicOrdering::Relaxed) == 0 {
            return;
        }
        let mut by_shard: [Vec<(Address, u64)>; NUM_SHARDS] = std::array::from_fn(|_| Vec::new());
        for &(sender, max_nonce) in committed {
            by_shard[shard_index(&sender)].push((sender, max_nonce));
        }
        let work: Vec<(usize, Vec<(Address, u64)>)> = by_shard
            .into_iter()
            .enumerate()
            .filter(|(_, v)| !v.is_empty())
            .collect();
        let deltas: Vec<(isize, isize, isize)> =
            strategy.map_collect_vec(&work, |(s_idx, items)| {
                let mut shard_guard = self.shared.shards[*s_idx].lock();
                let shard = &mut *shard_guard;
                if shard.by_sender.is_empty() {
                    return (0, 0, 0);
                }
                let mut rt = 0isize;
                let mut rb = 0isize;
                let mut rs = 0isize;
                for &(sender, max_nonce) in items {
                    let mut empty = false;
                    if let Some(queue) = shard.by_sender.get_mut(&sender) {
                        while let Some(entry) = queue.first_entry() {
                            if *entry.key() <= max_nonce {
                                let removed = entry.remove();
                                shard.hashes.remove(&removed.tx.hash);
                                rt += 1;
                                rb += removed.encoded_size as isize;
                            } else {
                                break;
                            }
                        }
                        empty = queue.is_empty();
                    }
                    if empty && shard.by_sender.remove(&sender).is_some() {
                        rs += 1;
                    }
                }
                (rt, rb, rs)
            });
        let mut removed_txs = 0isize;
        let mut removed_bytes = 0isize;
        let mut removed_senders = 0isize;
        for (rt, rb, rs) in deltas {
            removed_txs += rt;
            removed_bytes += rb;
            removed_senders += rs;
        }
        self.apply_atomic_deltas(-removed_txs, -removed_bytes, -removed_senders);
        if self.shared.total_txs.load(AtomicOrdering::Relaxed) == 0 {
            self.shared
                .fee_state
                .store(FEE_UNSET, AtomicOrdering::Relaxed);
        }
        self.metrics.pruned_total.inc_by(tx_count);
        self.sync_gauges();
    }

    /// Removes specific transactions that failed execution during block building.
    pub fn evict(&self, bad_txs: &[(Address, u64)]) {
        if bad_txs.is_empty() {
            return;
        }
        let mut by_shard: [Vec<(Address, u64)>; NUM_SHARDS] = std::array::from_fn(|_| Vec::new());
        for &item in bad_txs {
            by_shard[shard_index(&item.0)].push(item);
        }
        let mut evicted = 0u64;
        let mut removed_bytes = 0isize;
        let mut removed_senders = 0isize;
        for (s_idx, items) in by_shard.into_iter().enumerate() {
            if items.is_empty() {
                continue;
            }
            let mut shard_guard = self.shared.shards[s_idx].lock();
            let shard = &mut *shard_guard;
            for (sender, nonce) in items {
                let mut empty = false;
                if let Some(queue) = shard.by_sender.get_mut(&sender) {
                    if let Some(removed) = queue.remove(&nonce) {
                        shard.hashes.remove(&removed.tx.hash);
                        evicted += 1;
                        removed_bytes += removed.encoded_size as isize;
                    }
                    empty = queue.is_empty();
                }
                if empty && shard.by_sender.remove(&sender).is_some() {
                    removed_senders += 1;
                }
            }
        }
        self.apply_atomic_deltas(-(evicted as isize), -removed_bytes, -removed_senders);
        self.metrics.evicted_total.inc_by(evicted);
        self.sync_gauges();
    }

    /// Returns the number of transactions currently buffered in the mempool.
    #[inline]
    pub fn len(&self) -> usize {
        self.shared.total_txs.load(AtomicOrdering::Relaxed)
    }

    /// Returns whether the mempool is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AccessListEntry, HashChainAccount, UnsignedTx};
    use alloy_primitives::{Bytes, U256};
    use commonware_cryptography::Sha256;

    fn make_tx(acct: &HashChainAccount, nonce: u64, fee: u128) -> SignedTx {
        let to = Address::repeat_byte(0x99);
        let next_k = acct.key_hash(nonce + 1);
        UnsignedTx {
            chain_id: 13370,
            nonce,
            gas_limit: 50_000,
            max_fee_per_gas: fee,
            to: Some(to),
            value: U256::from(10),
            data: Bytes::new(),
            access_list: vec![AccessListEntry::write(to, vec![])],
        }
        .sign_hash_chain_auto::<Sha256>(acct, next_k)
    }

    #[test]
    fn mempool_orders_by_fee_preserves_nonce_and_replaces() {
        let pool = Mempool::<Sha256>::new(MempoolConfig::default_for_chain(
            13370,
            1_000_000_000,
            30_000_000,
        ));
        let alice = HashChainAccount::from_seed(1);
        let bob = HashChainAccount::from_seed(2);

        let h_a0 = pool.insert(make_tx(&alice, 0, 1_000_000_000)).unwrap();
        let _h_a1 = pool.insert(make_tx(&alice, 1, 5_000_000_000)).unwrap();
        let h_b0 = pool.insert(make_tx(&bob, 0, 2_000_000_000)).unwrap();

        // Bob's nonce 0 (2 gwei) precedes Alice's nonce 0 (1 gwei), which precedes Alice's nonce 1 (5 gwei).
        let picked = pool.select_for_block(30_000_000, 10, 1024 * 1024);
        assert_eq!(picked.len(), 3);
        assert_eq!(picked[0].hash, h_b0);
        assert_eq!(picked[1].hash, h_a0);
        assert_eq!(picked[2].tx().nonce, 1);

        // Replacement under 10% bump fails; >=10% bump succeeds.
        assert!(matches!(
            pool.insert(make_tx(&alice, 0, 1_050_000_000)),
            Err(MempoolError::ReplacementUnderpriced { .. })
        ));
        let h_a0_new = pool.insert(make_tx(&alice, 0, 1_100_000_000)).unwrap();
        assert_ne!(h_a0_new, h_a0);
        assert_eq!(pool.len(), 3);

        // Prune Alice's nonce 0 and 1.
        pool.prune_finalized(&[(picked[1].sender, 1, h_a0_new)]);
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn sharded_parallel_select_respects_ancestor_layers_and_depth() {
        let pool = Mempool::<Sha256>::new(MempoolConfig::default_for_chain(
            13370,
            1_000_000_000,
            30_000_000,
        ));
        let mut senders = Vec::new();
        for seed in 10..26u64 {
            let acct = HashChainAccount::from_seed(seed);
            for nonce in 0..3u64 {
                pool.insert(make_tx(&acct, nonce, 1_000_000_000)).unwrap();
            }
            senders.push(acct.address());
        }

        let mut layer0: ShardedNonceMap = std::array::from_fn(|_| AHashMap::new());
        let mut layer1: ShardedNonceMap = std::array::from_fn(|_| AHashMap::new());
        for (i, &addr) in senders.iter().enumerate() {
            let s = mempool_shard_index(&addr);
            layer1[s].insert(addr, 1);
            if i < 8 {
                layer0[s].insert(addr, 2);
            }
        }
        let layers = vec![Arc::new(layer0), Arc::new(layer1)];
        let picked = pool.select_for_block_after_sharded(
            &commonware_parallel::Sequential,
            30_000_000,
            100,
            1024 * 1024,
            &layers,
        );
        assert_eq!(picked.len(), 24);
        let mut seen: AHashMap<Address, Vec<u64>> = AHashMap::new();
        for tx in &picked {
            seen.entry(tx.sender).or_default().push(tx.tx().nonce);
        }
        for (i, addr) in senders.iter().enumerate() {
            let nonces = seen.get(addr).expect("sender picked");
            if i < 8 {
                assert_eq!(nonces.as_slice(), &[2]);
            } else {
                assert_eq!(nonces.as_slice(), &[1, 2]);
            }
        }
    }
}
