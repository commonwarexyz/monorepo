//! Runtime-agnostic 64-shard transaction mempool backed by `commonware_utils` sync & channel
//! primitives (zero `tokio` dependency).

use ahash::{AHashMap, AHashSet};
use alloy_consensus::Transaction as _;
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{Address, B256, Bytes, keccak256};
use commonware_evm_rules::{
    DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, TxAaNative, eip1559_effective_gas_price,
    tx::{TX_AA_NATIVE_TYPE, recover_eth_tx_sender},
};
use commonware_utils::{channel::ring, sync::Mutex};
use evm2::ethereum::TxEnvelope;
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

/// Number of independent mempool shards keyed by sender address.
pub const MEMPOOL_SHARDS: usize = 64;

/// Configuration for [`Mempool`].
#[derive(Clone, Debug)]
pub struct MempoolConfig {
    /// Expected chain ID.
    pub chain_id: u64,
    /// Maximum total queued transactions across all shards.
    pub max_txs: usize,
    /// Maximum queued transactions per `(sender, nonce_key)`.
    pub max_txs_per_sender: usize,
    /// Maximum total raw transaction bytes across all shards.
    pub max_bytes: usize,
    /// Minimum fee bump percentage required to replace an existing transaction at the same nonce.
    pub replacement_bump_percent: u128,
    /// Maximum gas limit permitted on a single transaction.
    pub max_tx_gas_limit: u64,
    /// Pending notification ring buffer capacity.
    pub pending_channel_capacity: NonZeroUsize,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            chain_id: DEFAULT_CHAIN_ID,
            max_txs: 262_144,
            max_txs_per_sender: 4_096,
            max_bytes: 256 * 1024 * 1024,
            replacement_bump_percent: 10,
            max_tx_gas_limit: 30_000_000,
            pending_channel_capacity: NonZeroUsize::new(16_384).expect("nonzero"),
        }
    }
}

/// Errors rejected during mempool ingress.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MempoolError {
    /// Raw transaction failed EIP-2718 decoding.
    #[error("invalid transaction encoding: {0}")]
    InvalidEncoding(String),
    /// Chain ID mismatch.
    #[error("wrong chain id: expected {expected}, got {got:?}")]
    WrongChainId {
        /// Configured chain ID.
        expected: u64,
        /// Transaction chain ID.
        got: Option<u64>,
    },
    /// Signature recovery or AA verification failed.
    #[error("invalid transaction signature: {0}")]
    InvalidSignature(String),
    /// Gas limit below intrinsic minimum or above cap.
    #[error("invalid gas limit: {0}")]
    InvalidGasLimit(u64),
    /// Transaction already exists in the mempool.
    #[error("transaction already known: {0}")]
    AlreadyKnown(B256),
    /// Replacement fee bump is below the required threshold.
    #[error("replacement transaction underpriced")]
    ReplacementUnderpriced,
    /// Mempool capacity limit reached.
    #[error("mempool full")]
    Full,
    /// Sender queue limit reached.
    #[error("sender transaction limit reached")]
    SenderLimit,
}

/// Validated transaction stored in the mempool.
#[derive(Clone, Debug)]
pub struct PoolTx {
    /// Canonical raw EIP-2718 bytes.
    pub raw: Bytes,
    /// Canonical `keccak256(raw)`.
    pub hash: B256,
    /// Recovered or validated sender address.
    pub sender: Address,
    /// Nonce channel (`0` = canonical `AccountRecord.nonce`; `1..=65535` = AA key slot).
    pub nonce_key: u16,
    /// Transaction nonce on `nonce_key`.
    pub nonce: u64,
    /// Transaction gas limit.
    pub gas_limit: u64,
    /// Maximum fee per gas (wei).
    pub max_fee_per_gas: u128,
    /// Maximum priority fee per gas (wei).
    pub max_priority_fee_per_gas: u128,
    /// EIP-2718 type byte.
    pub tx_type: u8,
}

impl PoolTx {
    /// Computes effective gas price at `base_fee`.
    pub const fn effective_gas_price(&self, base_fee: u64) -> u128 {
        eip1559_effective_gas_price(
            self.max_fee_per_gas,
            self.max_priority_fee_per_gas,
            base_fee,
        )
    }
}

#[derive(Default)]
struct ShardState {
    by_sender: AHashMap<(Address, u16), BTreeMap<u64, Arc<PoolTx>>>,
    by_hash: AHashMap<B256, (Address, u16, u64)>,
}

/// Sharded, runtime-agnostic EVM transaction mempool.
pub struct Mempool {
    config: MempoolConfig,
    shards: Box<[Mutex<ShardState>; MEMPOOL_SHARDS]>,
    total_txs: AtomicUsize,
    total_bytes: AtomicUsize,
    base_fee: AtomicU64,
    pending_subscribers: Mutex<Vec<ring::Sender<B256>>>,
}

impl Mempool {
    /// Creates a new sharded mempool.
    pub fn new(config: MempoolConfig) -> Self {
        let shards: Vec<Mutex<ShardState>> = (0..MEMPOOL_SHARDS)
            .map(|_| Mutex::new(ShardState::default()))
            .collect();
        let shards: Box<[Mutex<ShardState>; MEMPOOL_SHARDS]> = shards
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!());
        Self {
            config,
            shards,
            total_txs: AtomicUsize::new(0),
            total_bytes: AtomicUsize::new(0),
            base_fee: AtomicU64::new(DEFAULT_BASE_FEE),
            pending_subscribers: Mutex::new(Vec::new()),
        }
    }

    const fn shard_index(sender: Address) -> usize {
        let b = sender.0.0;
        ((b[0] as usize) ^ (b[19] as usize)) & (MEMPOOL_SHARDS - 1)
    }

    /// Updates the current chain base fee used for block selection ordering.
    pub fn set_base_fee(&self, base_fee: u64) {
        self.base_fee.store(base_fee, Ordering::Relaxed);
    }

    /// Returns the current base fee tracked by the mempool.
    pub fn base_fee(&self) -> u64 {
        self.base_fee.load(Ordering::Relaxed)
    }

    /// Returns `(pending_count, total_bytes)`.
    pub fn status(&self) -> (u64, u64) {
        (
            self.total_txs.load(Ordering::Relaxed) as u64,
            self.total_bytes.load(Ordering::Relaxed) as u64,
        )
    }

    /// Subscribes to newly admitted transaction hashes.
    pub fn subscribe_pending(&self) -> ring::Receiver<B256> {
        let (tx, rx) = ring::channel(self.config.pending_channel_capacity);
        self.pending_subscribers.lock().push(tx);
        rx
    }

    /// Decodes and admits either a standard Ethereum EIP-2718 raw transaction (`0x00..=0x04`) or
    /// a unified Native AA / Post-Quantum transaction (`0x7a`).
    pub fn submit_raw_tx(&self, raw: Bytes) -> Result<B256, MempoolError> {
        if raw.first().copied() == Some(TX_AA_NATIVE_TYPE) {
            let tx = TxAaNative::decode_2718(&raw).map_err(MempoolError::InvalidEncoding)?;
            tx.validate_stateless(self.config.chain_id)
                .map_err(MempoolError::InvalidSignature)?;
            if tx.gas_limit < 21_000 || tx.gas_limit > self.config.max_tx_gas_limit {
                return Err(MempoolError::InvalidGasLimit(tx.gas_limit));
            }
            let hash = keccak256(&raw);
            let pool_tx = PoolTx {
                raw,
                hash,
                sender: tx.sender,
                nonce_key: tx.nonce_key,
                nonce: tx.nonce,
                gas_limit: tx.gas_limit,
                max_fee_per_gas: tx.max_fee_per_gas,
                max_priority_fee_per_gas: tx.max_priority_fee_per_gas,
                tx_type: TX_AA_NATIVE_TYPE,
            };
            return self.insert_validated(pool_tx);
        }

        let mut slice = raw.as_ref();
        let envelope = alloy_consensus::TxEnvelope::decode_2718(&mut slice)
            .map_err(|e| MempoolError::InvalidEncoding(e.to_string()))?;
        if !slice.is_empty() {
            return Err(MempoolError::InvalidEncoding(format!(
                "{} trailing bytes",
                slice.len()
            )));
        }
        let chain_id = envelope.chain_id();
        if chain_id != Some(self.config.chain_id) {
            return Err(MempoolError::WrongChainId {
                expected: self.config.chain_id,
                got: chain_id,
            });
        }
        let gas_limit = envelope.gas_limit();
        if gas_limit < 21_000 || gas_limit > self.config.max_tx_gas_limit {
            return Err(MempoolError::InvalidGasLimit(gas_limit));
        }
        // Recover secp256k1 signer via commonware-evm-rules (enforces EIP-2 low-s).
        let hash = keccak256(&raw);
        let sender = recover_eth_tx_sender(&envelope).map_err(MempoolError::InvalidSignature)?;

        // Validate that evm2 can convert the envelope cleanly.
        let _evm_env: TxEnvelope = match envelope.clone() {
            alloy_consensus::TxEnvelope::Legacy(s) => TxEnvelope::Legacy(s.into_parts().0),
            alloy_consensus::TxEnvelope::Eip2930(s) => TxEnvelope::Eip2930(s.into_parts().0),
            alloy_consensus::TxEnvelope::Eip1559(s) => TxEnvelope::Eip1559(s.into_parts().0),
            alloy_consensus::TxEnvelope::Eip4844(s) => TxEnvelope::Eip4844(s.into_parts().0),
            alloy_consensus::TxEnvelope::Eip7702(s) => TxEnvelope::Eip7702(s.into_parts().0.into()),
        };

        let tx_type = envelope.tx_type() as u8;
        let max_fee = envelope.max_fee_per_gas();
        let max_priority = envelope.max_priority_fee_per_gas().unwrap_or(max_fee);
        let pool_tx = PoolTx {
            raw,
            hash,
            sender,
            nonce_key: 0,
            nonce: envelope.nonce(),
            gas_limit,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: max_priority,
            tx_type,
        };
        self.insert_validated(pool_tx)
    }

    /// Inserts an already-validated [`PoolTx`] into its sender shard.
    pub fn insert_validated(&self, tx: PoolTx) -> Result<B256, MempoolError> {
        let tx_bytes = tx.raw.len();
        let hash = tx.hash;
        let shard_idx = Self::shard_index(tx.sender);
        let mut shard = self.shards[shard_idx].lock();

        if shard.by_hash.contains_key(&hash) {
            return Err(MempoolError::AlreadyKnown(hash));
        }

        let key = (tx.sender, tx.nonce_key);
        let replacing_bytes =
            if let Some(existing) = shard.by_sender.get(&key).and_then(|m| m.get(&tx.nonce)) {
                let min_new = existing
                    .max_fee_per_gas
                    .saturating_mul(100 + self.config.replacement_bump_percent)
                    / 100;
                if tx.max_fee_per_gas < min_new {
                    return Err(MempoolError::ReplacementUnderpriced);
                }
                Some((existing.hash, existing.raw.len()))
            } else {
                let cur_txs = self.total_txs.load(Ordering::Relaxed);
                let cur_bytes = self.total_bytes.load(Ordering::Relaxed);
                if cur_txs >= self.config.max_txs
                    || cur_bytes.saturating_add(tx_bytes) > self.config.max_bytes
                {
                    return Err(MempoolError::Full);
                }
                let sender_len = shard.by_sender.get(&key).map_or(0, BTreeMap::len);
                if sender_len >= self.config.max_txs_per_sender {
                    return Err(MempoolError::SenderLimit);
                }
                None
            };

        if let Some((old_hash, old_bytes)) = replacing_bytes {
            shard.by_hash.remove(&old_hash);
            self.total_bytes.fetch_sub(old_bytes, Ordering::Relaxed);
            self.total_bytes.fetch_add(tx_bytes, Ordering::Relaxed);
        } else {
            self.total_txs.fetch_add(1, Ordering::Relaxed);
            self.total_bytes.fetch_add(tx_bytes, Ordering::Relaxed);
        }

        let nonce = tx.nonce;
        shard.by_hash.insert(hash, (tx.sender, tx.nonce_key, nonce));
        shard
            .by_sender
            .entry(key)
            .or_default()
            .insert(nonce, Arc::new(tx));
        drop(shard);

        self.pending_subscribers
            .lock()
            .retain(|sub| sub.send_lossy(hash));
        Ok(hash)
    }

    /// Returns the next pending nonce for `(sender, nonce_key)` if any queued tx exists.
    pub fn pending_nonce(&self, sender: Address, nonce_key: u16) -> Option<u64> {
        let shard = self.shards[Self::shard_index(sender)].lock();
        shard
            .by_sender
            .get(&(sender, nonce_key))
            .and_then(|map| map.keys().next_back().map(|n| n.saturating_add(1)))
    }

    /// Looks up a pending transaction by hash across shards.
    pub fn get_tx(&self, hash: B256) -> Option<Arc<PoolTx>> {
        for shard in self.shards.iter() {
            let guard = shard.lock();
            if let Some(&(sender, nonce_key, nonce)) = guard.by_hash.get(&hash) {
                return guard
                    .by_sender
                    .get(&(sender, nonce_key))
                    .and_then(|m| m.get(&nonce).cloned());
            }
        }
        None
    }

    /// Selects candidate transactions for a new block ordered by effective fee descending while
    /// preserving per-sender nonce ordering and block gas/byte/count caps.
    pub fn select_for_block(
        &self,
        max_txs: usize,
        max_gas: u64,
        max_bytes: usize,
        base_fee: u64,
    ) -> Vec<Arc<PoolTx>> {
        let mut sender_queues: Vec<Vec<Arc<PoolTx>>> = Vec::new();
        for shard in self.shards.iter() {
            let guard = shard.lock();
            for txs in guard.by_sender.values() {
                if !txs.is_empty() {
                    sender_queues.push(txs.values().cloned().collect());
                }
            }
        }
        // Sort queues by head effective gas price descending, then hash ascending for determinism.
        sender_queues.sort_by(|a, b| {
            b[0].effective_gas_price(base_fee)
                .cmp(&a[0].effective_gas_price(base_fee))
                .then_with(|| a[0].hash.cmp(&b[0].hash))
        });

        let mut selected = Vec::new();
        let mut total_gas = 0u64;
        let mut total_bytes = 0usize;
        let mut depth = 0usize;

        // Round-robin by nonce depth to maximize single-wave parallelism across distinct senders.
        loop {
            let mut progressed = false;
            for queue in &sender_queues {
                if selected.len() >= max_txs {
                    return selected;
                }
                if let Some(tx) = queue.get(depth) {
                    if tx.max_fee_per_gas < base_fee as u128 {
                        continue;
                    }
                    let next_gas = total_gas.saturating_add(tx.gas_limit);
                    let next_bytes = total_bytes.saturating_add(tx.raw.len());
                    if next_gas <= max_gas && next_bytes <= max_bytes {
                        total_gas = next_gas;
                        total_bytes = next_bytes;
                        selected.push(Arc::clone(tx));
                        progressed = true;
                    }
                }
            }
            if !progressed {
                break;
            }
            depth += 1;
        }
        selected
    }

    /// Removes all transactions with `nonce < committed_next_nonce` for each `(sender, nonce_key)`.
    pub fn prune_nonces(&self, committed: &[((Address, u16), u64)]) {
        for &((sender, nonce_key), next_nonce) in committed {
            let mut shard = self.shards[Self::shard_index(sender)].lock();
            let mut removed_hashes = Vec::new();
            let mut removed_bytes = 0usize;
            if let Some(map) = shard.by_sender.get_mut(&(sender, nonce_key)) {
                let keep = map.split_off(&next_nonce);
                for tx in map.values() {
                    removed_hashes.push(tx.hash);
                    removed_bytes += tx.raw.len();
                }
                *map = keep;
                if map.is_empty() {
                    shard.by_sender.remove(&(sender, nonce_key));
                }
            }
            let count = removed_hashes.len();
            for h in removed_hashes {
                shard.by_hash.remove(&h);
            }
            if count > 0 {
                self.total_txs.fetch_sub(count, Ordering::Relaxed);
                self.total_bytes.fetch_sub(removed_bytes, Ordering::Relaxed);
            }
        }
    }

    /// Evicts specific invalid/rejected transaction hashes from the mempool.
    pub fn evict_hashes(&self, hashes: &[B256]) {
        if hashes.is_empty() {
            return;
        }
        let target: AHashSet<B256> = hashes.iter().copied().collect();
        for shard in self.shards.iter() {
            let mut guard = shard.lock();
            let mut to_remove = Vec::new();
            for &h in &target {
                if let Some(&loc) = guard.by_hash.get(&h) {
                    to_remove.push((h, loc));
                }
            }
            let mut removed_count = 0usize;
            let mut removed_bytes = 0usize;
            for (h, (sender, nonce_key, nonce)) in to_remove {
                guard.by_hash.remove(&h);
                if let Some(map) = guard.by_sender.get_mut(&(sender, nonce_key)) {
                    if let Some(tx) = map.remove(&nonce) {
                        removed_count += 1;
                        removed_bytes += tx.raw.len();
                    }
                    if map.is_empty() {
                        guard.by_sender.remove(&(sender, nonce_key));
                    }
                }
            }
            if removed_count > 0 {
                self.total_txs.fetch_sub(removed_count, Ordering::Relaxed);
                self.total_bytes.fetch_sub(removed_bytes, Ordering::Relaxed);
            }
        }
    }
}

/// Cheaply cloneable external handle to the validator's mempool (wires 1:1 to `exoware-evm`
/// `RpcExtensions`).
#[derive(Clone)]
pub struct MempoolHandle {
    inner: Arc<Mempool>,
}

impl MempoolHandle {
    /// Creates a handle wrapping `mempool`.
    pub const fn new(inner: Arc<Mempool>) -> Self {
        Self { inner }
    }

    /// Submits a raw EIP-2718 transaction to the mempool.
    pub fn submit_raw_tx(&self, raw: Bytes) -> Result<B256, MempoolError> {
        self.inner.submit_raw_tx(raw)
    }

    /// Inserts an already-validated [`PoolTx`] (used for custom `0x7a` ingress).
    pub fn insert_validated(&self, tx: PoolTx) -> Result<B256, MempoolError> {
        self.inner.insert_validated(tx)
    }

    /// Returns the next pending nonce for `(sender, nonce_key)`.
    pub fn pending_nonce(&self, sender: Address, nonce_key: u16) -> Option<u64> {
        self.inner.pending_nonce(sender, nonce_key)
    }

    /// Looks up a pending transaction by hash.
    pub fn pending_tx(&self, hash: B256) -> Option<Arc<PoolTx>> {
        self.inner.get_tx(hash)
    }

    /// Subscribes to newly admitted transaction hashes.
    pub fn subscribe_pending(&self) -> ring::Receiver<B256> {
        self.inner.subscribe_pending()
    }

    /// Returns `(pending_tx_count, total_bytes)`.
    pub fn pool_status(&self) -> (u64, u64) {
        self.inner.status()
    }
}
