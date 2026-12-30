//! Runtime-agnostic 64-shard transaction mempool backed by `commonware_utils` sync & channel
//! primitives (zero `tokio` dependency).
//!
//! Enforces cryptographic sender authentication BEFORE admitting any transaction into a shard:
//! - Standard Ethereum `0x00`/`0x01`/`0x02`/`0x04`: secp256k1 signature recovery + EIP-2 low-s +
//!   explicit `chain_id` check (EIP-4844 type 3 rejected).
//! - `0x7a` `ImplicitSecp256k1` & `BootstrapPq`: full stateless cryptographic authentication.
//! - Registered and WOTS+C payment lanes use committed state via
//!   [`Mempool::submit_raw_tx_with_db`] so a forged witness cannot reserve a nonce.

use crate::{state::PreloadedDb, types::MAX_TX_BYTES};
use ahash::{AHashMap, AHashSet};
use alloy_consensus::Transaction as _;
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, TxAaNative, TxAuthRole,
    aa::{
        AaSignerWitness, AccountMeta, KeySlotMeta, KeyType,
        crypto::{decode_key_blob, verify_signature},
        storage::{
            selector_allowed, slot_account_meta, slot_key_escrow, slot_key_id, slot_key_meta,
            slot_key_selectors, slot_key_target, slot_nonce_2d,
        },
        tx::{AaAuthMode, is_forbidden_session_target},
        wots,
    },
    eip1559_effective_gas_price,
    tx::{TX_AA_NATIVE_TYPE, recover_eth_tx_sender},
};
use commonware_parallel::{Sequential, Strategy};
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

/// Osaka EIP-7825 per-transaction gas limit cap (`2^24 = 16,777,216`).
pub const EIP7825_MAX_TX_GAS_LIMIT: u64 = 16_777_216;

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
    /// Maximum gas limit permitted on a single transaction (defaults to EIP-7825 `16,777,216`).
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
            max_tx_gas_limit: EIP7825_MAX_TX_GAS_LIMIT,
            pending_channel_capacity: NonZeroUsize::new(16_384).expect("nonzero"),
        }
    }
}

/// Errors rejected during mempool ingress.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MempoolError {
    /// Raw transaction failed EIP-2718 decoding or uses an unsupported tx type (e.g., EIP-4844).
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
    /// `0x7a` `Registered` transactions require state-backed authentication against `0x201` +
    /// `CodeQmdb` before admission (`submit_raw_tx_with_db` or `insert_validated`).
    #[error("0x7a Registered transaction requires state-backed authentication")]
    StateAuthenticationRequired,
    /// Gas limit below intrinsic minimum or above cap.
    #[error("invalid gas limit: {0}")]
    InvalidGasLimit(u64),
    /// Transaction already exists in the mempool.
    #[error("transaction already known: {0}")]
    AlreadyKnown(B256),
    /// Replacement fee bump is below the required threshold.
    #[error("replacement transaction underpriced")]
    ReplacementUnderpriced,
    /// Mempool capacity limit reached and incoming tx did not outbid the lowest-fee queued tx.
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
    /// Account, session or WOTS+C payment queue from [`TxAaNative::pool_lane`].
    pub nonce_key: u32,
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
    /// Optional hint for preloading a WOTS+C payment. The parent state
    /// determines which key and lane actually authorize the transaction.
    pub wots_key_id: Option<B256>,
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
    by_sender: AHashMap<(Address, u32), BTreeMap<u64, Arc<PoolTx>>>,
    by_hash: AHashMap<B256, (Address, u32, u64)>,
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

    /// Decodes, cryptographically authenticates, and admits either a standard Ethereum EIP-2718
    /// transaction (`0x00`/`0x01`/`0x02`/`0x04`) or a statelessly-authenticable `0x7a`
    /// (`ImplicitSecp256k1` / `BootstrapPq`) transaction.
    ///
    /// `0x7a` `Registered` transactions return [`MempoolError::StateAuthenticationRequired`] so
    /// unauthenticated callers cannot squat a victim's nonce; admit them via
    /// [`Self::submit_raw_tx_with_db`] against committed `0x201` + `CodeQmdb` state.
    pub fn submit_raw_tx(&self, raw: Bytes) -> Result<B256, MempoolError> {
        self.submit(raw, None)
    }

    /// Authenticates any transaction (including `0x7a` `Registered` single-key, multisig, and
    /// `FunctionCall` transactions) against `state` (`0x201` storage + `CodeQmdb` key blobs +
    /// sender nonce/balance) and admits it to the mempool.
    pub fn submit_raw_tx_with_db(
        &self,
        raw: Bytes,
        state: &PreloadedDb,
        current_timestamp: u64,
    ) -> Result<B256, MempoolError> {
        self.submit(raw, Some((state, current_timestamp)))
    }

    fn submit(
        &self,
        raw: Bytes,
        snapshot: Option<(&PreloadedDb, u64)>,
    ) -> Result<B256, MempoolError> {
        let mut payments = Vec::new();
        let tx = self.prepare(raw, snapshot, &mut payments)?;
        for payment in payments {
            payment
                .verify()
                .map_err(|e| MempoolError::InvalidSignature(e.to_string()))?;
        }
        self.insert_validated(tx)
    }

    /// Admits each transaction independently against the same committed snapshot.
    /// Verdicts are in input order. Competing submissions can race across workers.
    pub fn submit_batch_with_db(
        &self,
        raws: &[Bytes],
        state: &PreloadedDb,
        timestamp: u64,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        let groups = strategy.map_collect_vec(raws.chunks(16), |group| {
            // Each request owns exactly the signature checks it appended.
            let mut payments = Vec::with_capacity(group.len());
            let txs = group
                .iter()
                .map(|raw| {
                    let start = payments.len();
                    match self.prepare(raw.clone(), Some((state, timestamp)), &mut payments) {
                        Ok(tx) => Ok((tx, start..payments.len())),
                        Err(e) => {
                            payments.truncate(start);
                            Err(e)
                        }
                    }
                })
                .collect::<Vec<_>>();

            // No reservation is visible until every required signature succeeds.
            let valid = wots::Payment::verify_batch(&payments);
            txs.into_iter()
                .map(|request| {
                    let (tx, checks) = request?;
                    if valid[checks].iter().any(|&ok| !ok) {
                        return Err(MempoolError::InvalidSignature(
                            "invalid WOTS+C payment".into(),
                        ));
                    }
                    self.insert_validated(tx)
                })
                .collect::<Vec<_>>()
        });
        groups.into_iter().flatten().collect()
    }

    fn prepare(
        &self,
        raw: Bytes,
        snapshot: Option<(&PreloadedDb, u64)>,
        payments: &mut Vec<wots::Payment>,
    ) -> Result<PoolTx, MempoolError> {
        if raw.len() > MAX_TX_BYTES {
            return Err(MempoolError::InvalidEncoding(format!(
                "tx size {} exceeds MAX_TX_BYTES ({MAX_TX_BYTES})",
                raw.len()
            )));
        }
        if raw.first().copied() != Some(TX_AA_NATIVE_TYPE) {
            return self.prepare_standard_eth_tx(raw, snapshot.map(|(state, _)| state));
        }

        let tx = TxAaNative::decode_2718(&raw).map_err(MempoolError::InvalidEncoding)?;
        tx.validate_stateless(self.config.chain_id)
            .map_err(MempoolError::InvalidSignature)?;
        if tx.gas_limit < 21_000 || tx.gas_limit > self.config.max_tx_gas_limit {
            return Err(MempoolError::InvalidGasLimit(tx.gas_limit));
        }
        // Retain the key ID only as a hint for the proposer's first read.
        let mut wots_key_id = None;
        if !tx
            .authenticate_stateless()
            .map_err(MempoolError::InvalidSignature)?
        {
            let (state, timestamp) = snapshot.ok_or(MempoolError::StateAuthenticationRequired)?;
            wots_key_id = prepare_registered_aa(&tx, state, timestamp, payments)
                .map_err(MempoolError::InvalidSignature)?;
        } else if tx.auth_mode == AaAuthMode::ImplicitSecp256k1 as u8
            && let Some((state, _)) = snapshot
        {
            check_classical(state, tx.sender)?;
        }

        let hash = keccak256(&raw);
        Ok(PoolTx {
            raw,
            hash,
            sender: tx.sender,
            nonce_key: tx.pool_lane(),
            nonce: tx.nonce,
            gas_limit: tx.gas_limit,
            max_fee_per_gas: tx.max_fee_per_gas,
            max_priority_fee_per_gas: tx.max_priority_fee_per_gas,
            tx_type: TX_AA_NATIVE_TYPE,
            wots_key_id,
        })
    }

    fn prepare_standard_eth_tx(
        &self,
        raw: Bytes,
        state: Option<&PreloadedDb>,
    ) -> Result<PoolTx, MempoolError> {
        let mut slice = raw.as_ref();
        let envelope = alloy_consensus::TxEnvelope::decode_2718(&mut slice)
            .map_err(|e| MempoolError::InvalidEncoding(e.to_string()))?;
        if !slice.is_empty() {
            return Err(MempoolError::InvalidEncoding(format!(
                "{} trailing bytes",
                slice.len()
            )));
        }
        if matches!(envelope, alloy_consensus::TxEnvelope::Eip4844(_)) {
            return Err(MempoolError::InvalidEncoding(
                "EIP-4844 blob transactions (type 0x03) are not enabled".into(),
            ));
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

        if let Some(state) = state {
            check_classical(state, sender)?;
        }

        // Validate that evm2 can convert the envelope cleanly.
        let _evm_env: TxEnvelope = match envelope.clone() {
            alloy_consensus::TxEnvelope::Legacy(s) => TxEnvelope::Legacy(s.into_parts().0),
            alloy_consensus::TxEnvelope::Eip2930(s) => TxEnvelope::Eip2930(s.into_parts().0),
            alloy_consensus::TxEnvelope::Eip1559(s) => TxEnvelope::Eip1559(s.into_parts().0),
            alloy_consensus::TxEnvelope::Eip7702(s) => TxEnvelope::Eip7702(s.into_parts().0.into()),
            alloy_consensus::TxEnvelope::Eip4844(_) => unreachable!(),
        };

        let tx_type = envelope.tx_type() as u8;
        let max_fee = envelope.max_fee_per_gas();
        let max_priority = envelope.max_priority_fee_per_gas().unwrap_or(max_fee);
        Ok(PoolTx {
            raw,
            hash,
            sender,
            nonce_key: 0,
            nonce: envelope.nonce(),
            gas_limit,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: max_priority,
            tx_type,
            wots_key_id: None,
        })
    }

    /// Attempts to evict the lowest-fee transaction from any shard (strictly lower `max_fee_per_gas`
    /// than `incoming_fee`, excluding `skip` so a replacement never evicts itself) to make room
    /// for a higher-paying transaction.
    fn try_evict_cheaper(&self, incoming_fee: u128, skip: Option<((Address, u32), u64)>) -> bool {
        let mut best: Option<(usize, (Address, u32), u64, u128)> = None;
        for (idx, shard) in self.shards.iter().enumerate() {
            let guard = shard.lock();
            for (&key, map) in &guard.by_sender {
                if let Some((&nonce, tx)) = map.iter().next_back()
                    && skip != Some((key, nonce))
                    && tx.max_fee_per_gas < incoming_fee
                {
                    let is_cheaper = match best {
                        None => true,
                        Some((_, _, _, cur_fee)) => tx.max_fee_per_gas < cur_fee,
                    };
                    if is_cheaper {
                        best = Some((idx, key, nonce, tx.max_fee_per_gas));
                    }
                }
            }
        }
        let Some((idx, key, nonce, _)) = best else {
            return false;
        };
        let mut guard = self.shards[idx].lock();
        let evicted = {
            let Some(map) = guard.by_sender.get_mut(&key) else {
                return false;
            };
            let removed = map.remove(&nonce);
            let empty = map.is_empty();
            (removed, empty)
        };
        if let (Some(evicted), empty) = evicted {
            guard.by_hash.remove(&evicted.hash);
            if empty {
                guard.by_sender.remove(&key);
            }
            self.total_txs.fetch_sub(1, Ordering::Relaxed);
            self.total_bytes
                .fetch_sub(evicted.raw.len(), Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Atomically reserves `(tx_delta, byte_delta)` against global pool limits (`max_txs`,
    /// `max_bytes`), preventing concurrent cross-shard inserts from overshooting configured caps.
    fn try_reserve_capacity(&self, tx_delta: usize, byte_delta: usize) -> bool {
        if tx_delta > 0
            && self
                .total_txs
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    let next = cur.checked_add(tx_delta)?;
                    (next <= self.config.max_txs).then_some(next)
                })
                .is_err()
        {
            return false;
        }
        if byte_delta > 0
            && self
                .total_bytes
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    let next = cur.checked_add(byte_delta)?;
                    (next <= self.config.max_bytes).then_some(next)
                })
                .is_err()
        {
            if tx_delta > 0 {
                self.total_txs.fetch_sub(tx_delta, Ordering::AcqRel);
            }
            return false;
        }
        true
    }

    /// Inserts an already-validated [`PoolTx`] into its sender shard, using fee-based eviction if
    /// the pool is at capacity and the incoming tx pays strictly more than the cheapest queued tx.
    pub fn insert_validated(&self, tx: PoolTx) -> Result<B256, MempoolError> {
        let tx_bytes = tx.raw.len();
        if tx_bytes > MAX_TX_BYTES {
            return Err(MempoolError::InvalidEncoding(format!(
                "tx size {tx_bytes} exceeds MAX_TX_BYTES ({MAX_TX_BYTES})"
            )));
        }
        if tx_bytes > self.config.max_bytes {
            return Err(MempoolError::Full);
        }
        let hash = tx.hash;
        let incoming_fee = tx.max_fee_per_gas;
        let shard_idx = Self::shard_index(tx.sender);
        let key = (tx.sender, tx.nonce_key);

        loop {
            let (tx_delta, byte_delta, old_entry) = {
                let shard = self.shards[shard_idx].lock();
                if shard.by_hash.contains_key(&hash) {
                    return Err(MempoolError::AlreadyKnown(hash));
                }
                if let Some(existing) = shard.by_sender.get(&key).and_then(|m| m.get(&tx.nonce)) {
                    let min_new = existing
                        .max_fee_per_gas
                        .saturating_mul(100 + self.config.replacement_bump_percent)
                        / 100;
                    if tx.max_fee_per_gas < min_new {
                        return Err(MempoolError::ReplacementUnderpriced);
                    }
                    let extra_bytes = tx_bytes.saturating_sub(existing.raw.len());
                    (
                        0usize,
                        extra_bytes,
                        Some((existing.hash, existing.raw.len())),
                    )
                } else {
                    let sender_len = shard.by_sender.get(&key).map_or(0, BTreeMap::len);
                    if sender_len >= self.config.max_txs_per_sender {
                        return Err(MempoolError::SenderLimit);
                    }
                    (1usize, tx_bytes, None)
                }
            };

            if !self.try_reserve_capacity(tx_delta, byte_delta) {
                let skip = old_entry.map(|_| (key, tx.nonce));
                if !self.try_evict_cheaper(incoming_fee, skip) {
                    return Err(MempoolError::Full);
                }
                continue;
            }

            let mut shard = self.shards[shard_idx].lock();
            if shard.by_hash.contains_key(&hash) {
                if tx_delta > 0 {
                    self.total_txs.fetch_sub(tx_delta, Ordering::AcqRel);
                }
                if byte_delta > 0 {
                    self.total_bytes.fetch_sub(byte_delta, Ordering::AcqRel);
                }
                return Err(MempoolError::AlreadyKnown(hash));
            }

            let current_existing = shard
                .by_sender
                .get(&key)
                .and_then(|m| m.get(&tx.nonce))
                .map(|e| (e.hash, e.raw.len()));
            if current_existing != old_entry {
                drop(shard);
                if tx_delta > 0 {
                    self.total_txs.fetch_sub(tx_delta, Ordering::AcqRel);
                }
                if byte_delta > 0 {
                    self.total_bytes.fetch_sub(byte_delta, Ordering::AcqRel);
                }
                continue;
            }
            if old_entry.is_none() {
                let sender_len = shard.by_sender.get(&key).map_or(0, BTreeMap::len);
                if sender_len >= self.config.max_txs_per_sender {
                    drop(shard);
                    if tx_delta > 0 {
                        self.total_txs.fetch_sub(tx_delta, Ordering::AcqRel);
                    }
                    if byte_delta > 0 {
                        self.total_bytes.fetch_sub(byte_delta, Ordering::AcqRel);
                    }
                    return Err(MempoolError::SenderLimit);
                }
            }

            if let Some((old_hash, old_bytes)) = old_entry {
                shard.by_hash.remove(&old_hash);
                let freed = old_bytes.saturating_sub(tx_bytes);
                if freed > 0 {
                    self.total_bytes.fetch_sub(freed, Ordering::AcqRel);
                }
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
            return Ok(hash);
        }
    }

    /// Returns the next pending nonce for `(sender, nonce_key)` if any queued tx exists.
    pub fn pending_nonce(&self, sender: Address, nonce_key: u32) -> Option<u64> {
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

    /// Selects contiguous nonce prefixes in fee order within the block limits.
    pub fn select_for_block(
        &self,
        max_txs: usize,
        max_gas: u64,
        max_bytes: usize,
        base_fee: u64,
    ) -> Vec<Arc<PoolTx>> {
        self.select_after(
            &Sequential,
            &AHashMap::new(),
            max_txs,
            max_gas,
            max_bytes,
            base_fee,
        )
    }

    /// Ignore a speculative parent's consumed nonces only for this proposal.
    /// Finalization owns removal from the shared pool.
    pub(crate) fn select_after(
        &self,
        strategy: &impl Strategy,
        consumed: &AHashMap<(Address, u32), u64>,
        max_txs: usize,
        max_gas: u64,
        max_bytes: usize,
        base_fee: u64,
    ) -> Vec<Arc<PoolTx>> {
        // Snapshot each shard under its own lock. A single flat buffer holds
        // all its contiguous lane prefixes, including single-payment lanes.
        let shards = strategy.map_collect_vec(self.shards.as_slice(), |shard| {
            let guard = shard.lock();
            let mut entries = Vec::with_capacity(guard.by_sender.len());
            let mut ranges = Vec::with_capacity(guard.by_sender.len());
            for (key, txs) in &guard.by_sender {
                let start = entries.len();
                let floor = consumed.get(key).copied().unwrap_or_default();
                let mut expected = None;
                for (&nonce, tx) in txs.range(floor..) {
                    if expected.is_some_and(|n| nonce != n)
                        || tx.max_fee_per_gas < u128::from(base_fee)
                    {
                        break;
                    }
                    entries.push(Arc::clone(tx));
                    expected = nonce.checked_add(1);
                }
                if entries.len() > start {
                    ranges.push(start..entries.len());
                }
            }
            (entries, ranges)
        });

        // Cache each sort key once. The head hash breaks fee ties across shards.
        let mut lanes = shards
            .iter()
            .flat_map(|(entries, ranges)| {
                ranges.iter().map(|range| {
                    let queue = &entries[range.clone()];
                    let head = &queue[0];
                    (head.effective_gas_price(base_fee), head.hash, queue)
                })
            })
            .collect::<Vec<_>>();
        strategy.sort_unstable_by(&mut lanes, |a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        // Take one transaction per lane per round. A head that does not fit
        // blocks its successors for the rest of this proposal.
        let mut selected = Vec::new();
        let mut gas_left = max_gas;
        let mut bytes_left = max_bytes;
        while !lanes.is_empty() && selected.len() < max_txs {
            lanes.retain_mut(|(_, _, queue)| {
                if selected.len() == max_txs {
                    return false;
                }
                let (tx, rest) = queue.split_first().expect("nonempty lane");
                if tx.gas_limit > gas_left || tx.raw.len() > bytes_left {
                    return false;
                }
                gas_left -= tx.gas_limit;
                bytes_left -= tx.raw.len();
                selected.push(Arc::clone(tx));
                *queue = rest;
                !rest.is_empty()
            });
        }
        selected
    }

    /// Removes all transactions with `nonce < committed_next_nonce` for each `(sender, nonce_key)`.
    pub fn prune_nonces(&self, committed: &[((Address, u32), u64)]) {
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

fn check_classical(db: &PreloadedDb, sender: Address) -> Result<(), MempoolError> {
    let word = db
        .storage
        .get(&(ACCOUNT_MANAGER_ADDRESS, slot_account_meta(sender)))
        .copied()
        .unwrap_or_default();
    let meta = AccountMeta::decode_word(word);
    if meta.frozen || meta.threshold > 1 {
        return Err(MempoolError::InvalidSignature(
            "classical access disabled".into(),
        ));
    }
    Ok(())
}

fn prepare_slot(
    tx: &TxAaNative,
    db: &PreloadedDb,
    digest: B256,
    witness: &AaSignerWitness,
    kind: KeyType,
    payments: &mut Vec<wots::Payment>,
) -> Result<Option<B256>, String> {
    let word = |slot| {
        db.storage
            .get(&(ACCOUNT_MANAGER_ADDRESS, slot))
            .copied()
            .ok_or_else(|| "missing key state".to_string())
    };
    let id = B256::from(word(slot_key_id(tx.sender, witness.key_slot))?.to_be_bytes::<32>());
    if kind == KeyType::WotsC {
        let proof = wots::Witness::parse(&witness.signature).map_err(|e| e.to_string())?;
        let header = word(wots::slot_header(tx.sender, id))?;
        let lane = word(wots::slot_lane(tx.sender, id, proof.lane()))?;
        payments.push(
            proof
                .payment(digest, header, lane)
                .map_err(|e| e.to_string())?,
        );
        return Ok(tx.is_wots_payment().then_some(id));
    }
    if tx.is_wots_payment() {
        return Err("payment lane requires WOTS+C".into());
    }

    let blob = db
        .codes
        .get(&id)
        .ok_or_else(|| format!("key blob {id} not found"))?
        .original_bytes();
    let (stored, pk) = decode_key_blob(&blob).map_err(|e| e.to_string())?;
    if stored != kind {
        return Err("key blob type mismatch".into());
    }
    verify_signature(kind, pk, digest, &witness.signature).map_err(|e| e.to_string())?;
    Ok(None)
}

/// Check account policy and bind any outstanding WOTS+C checks to this snapshot.
fn prepare_registered_aa(
    tx: &TxAaNative,
    db: &PreloadedDb,
    timestamp: u64,
    payments: &mut Vec<wots::Payment>,
) -> Result<Option<B256>, String> {
    let caller = tx.sender;
    let acc = db
        .accounts
        .get(&caller)
        .and_then(Option::as_ref)
        .ok_or_else(|| "sender account not found".to_string())?;
    let max_cost = U256::from(tx.gas_limit)
        .saturating_mul(U256::from(tx.max_fee_per_gas))
        .saturating_add(tx.value);
    if acc.balance < max_cost {
        return Err("insufficient balance".into());
    }
    let expected_nonce = if tx.is_wots_payment() {
        tx.nonce
    } else if tx.nonce_key == 0 {
        acc.nonce
    } else {
        db.storage
            .get(&(ACCOUNT_MANAGER_ADDRESS, slot_nonce_2d(caller, tx.nonce_key)))
            .copied()
            .unwrap_or(U256::ZERO)
            .to::<u64>()
    };
    if tx.nonce < expected_nonce {
        return Err(format!(
            "nonce too low: expected >= {expected_nonce}, got {}",
            tx.nonce
        ));
    }

    let meta_word = db
        .storage
        .get(&(ACCOUNT_MANAGER_ADDRESS, slot_account_meta(caller)))
        .copied()
        .unwrap_or(U256::ZERO);
    let meta = AccountMeta::decode_word(meta_word);
    if !meta.aa_enabled {
        if tx.is_wots_payment()
            && acc.nonce == 0
            && (acc.code_hash == B256::ZERO || acc.code_hash == alloy_primitives::KECCAK256_EMPTY)
        {
            tx.authenticate_opening()?;
            return Ok(None);
        }
        return Err("AA not enabled on account".into());
    }

    let digest = tx.signing_digest();
    if tx.nonce_key == 0 || tx.is_wots_payment() {
        // Only a single-witness payment has a lane to preload.
        let mut wots_key_id = None;
        let mut total_weight: u16 = 0;
        for w in &tx.signers {
            let kword = db
                .storage
                .get(&(ACCOUNT_MANAGER_ADDRESS, slot_key_meta(caller, w.key_slot)))
                .copied()
                .unwrap_or(U256::ZERO);
            let kmeta = KeySlotMeta::decode_word(kword)
                .ok_or_else(|| format!("unknown key slot {}", w.key_slot))?;
            if !kmeta.is_valid_at(timestamp)
                || kmeta.role != TxAuthRole::FullAccess
                || (meta.frozen && !kmeta.key_type.is_post_quantum())
            {
                return Err(format!("key slot {} unauthorized", w.key_slot));
            }
            wots_key_id = prepare_slot(tx, db, digest, w, kmeta.key_type, payments)?;
            total_weight = total_weight
                .checked_add(kmeta.weight)
                .ok_or_else(|| "weight overflow".to_string())?;
        }
        if total_weight < meta.threshold.max(1) {
            return Err("insufficient multisig weight".into());
        }
        Ok(wots_key_id)
    } else {
        let slot = tx.nonce_key;
        let kword = db
            .storage
            .get(&(ACCOUNT_MANAGER_ADDRESS, slot_key_meta(caller, slot)))
            .copied()
            .unwrap_or(U256::ZERO);
        let kmeta = KeySlotMeta::decode_word(kword)
            .ok_or_else(|| format!("unknown FunctionCall slot {slot}"))?;
        if !kmeta.is_valid_at(timestamp)
            || kmeta.role != TxAuthRole::FunctionCall
            || (meta.frozen && !kmeta.key_type.is_post_quantum())
        {
            return Err("FunctionCall slot unauthorized".into());
        }
        let TxKind::Call(target) = tx.to else {
            return Err("FunctionCall cannot create contracts".into());
        };
        let allowed_word = db
            .storage
            .get(&(ACCOUNT_MANAGER_ADDRESS, slot_key_target(caller, slot)))
            .copied()
            .unwrap_or(U256::ZERO);
        let allowed_target = Address::from_word(B256::from(allowed_word.to_be_bytes::<32>()));
        if target != allowed_target || target == caller || is_forbidden_session_target(target) {
            return Err("FunctionCall target mismatch".into());
        }
        let sel_word = db
            .storage
            .get(&(ACCOUNT_MANAGER_ADDRESS, slot_key_selectors(caller, slot)))
            .copied()
            .unwrap_or(U256::ZERO);
        let mut sel = [0u8; 4];
        sel.copy_from_slice(&tx.data[..4]);
        if !selector_allowed(sel_word, kmeta.selector_count, sel) {
            return Err("FunctionCall selector not permitted".into());
        }
        let allowance = db
            .storage
            .get(&(ACCOUNT_MANAGER_ADDRESS, slot_key_escrow(caller, slot)))
            .copied()
            .unwrap_or(U256::ZERO);
        let max_gas_cost = U256::from(tx.gas_limit).saturating_mul(U256::from(tx.max_fee_per_gas));
        if allowance < max_gas_cost {
            return Err("insufficient FunctionCall allowance".into());
        }
        prepare_slot(tx, db, digest, &tx.signers[0], kmeta.key_type, payments)
    }
}

/// Shared handle to a validator's local mempool.
#[derive(Clone)]
pub struct MempoolHandle {
    inner: Arc<Mempool>,
}

impl MempoolHandle {
    /// Creates a handle wrapping `mempool`.
    pub const fn new(inner: Arc<Mempool>) -> Self {
        Self { inner }
    }

    /// Submits a raw EIP-2718 transaction (standard `0x00..=0x04` or statelessly-authenticated
    /// `0x7a` `ImplicitSecp256k1` / `BootstrapPq`) to the mempool.
    pub fn submit_raw_tx(&self, raw: Bytes) -> Result<B256, MempoolError> {
        self.inner.submit_raw_tx(raw)
    }

    /// Submits a raw transaction authenticated against `state` (supports all `0x7a` modes
    /// including `Registered` single-key, multisig, and `FunctionCall` session keys).
    pub fn submit_raw_tx_with_db(
        &self,
        raw: Bytes,
        state: &PreloadedDb,
        current_timestamp: u64,
    ) -> Result<B256, MempoolError> {
        self.inner
            .submit_raw_tx_with_db(raw, state, current_timestamp)
    }

    /// Checks a group of submissions against one snapshot. See [`Mempool::submit_batch_with_db`].
    pub fn submit_batch_with_db(
        &self,
        raws: &[Bytes],
        state: &PreloadedDb,
        timestamp: u64,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        self.inner
            .submit_batch_with_db(raws, state, timestamp, strategy)
    }

    /// Inserts an already-validated [`PoolTx`] (used for custom state-verified `0x7a` ingress).
    pub fn insert_validated(&self, tx: PoolTx) -> Result<B256, MempoolError> {
        self.inner.insert_validated(tx)
    }

    /// Returns the next pending nonce for `(sender, nonce_key)`.
    pub fn pending_nonce(&self, sender: Address, nonce_key: u32) -> Option<u64> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
    use commonware_utils::NZUsize;

    #[test]
    fn sharded_selection_keeps_fee_order_and_contiguous_rounds() {
        // The high-fee tail of lane 1 cannot jump ahead of another lane's head.
        // Lane 3 has a gap. Lane 4 has an underpriced head.
        let pool = Mempool::new(MempoolConfig::default());
        for (lane, nonce, id, fee, bytes) in [
            (1, 0, 3, 20, 1),
            (1, 1, 4, 80, 1),
            (2, 0, 1, 30, 3),
            (2, 1, 5, 60, 1),
            (3, 0, 2, 20, 1),
            (3, 2, 6, 90, 1),
            (4, 0, 7, 9, 1),
            (4, 1, 8, 99, 1),
        ] {
            pool.insert_validated(PoolTx {
                raw: Bytes::from(vec![id; bytes]),
                hash: B256::repeat_byte(id),
                sender: Address::with_last_byte(lane),
                nonce_key: 0,
                nonce,
                gas_limit: 21_000,
                max_fee_per_gas: fee,
                max_priority_fee_per_gas: fee,
                tx_type: TX_AA_NATIVE_TYPE,
                wots_key_id: None,
            })
            .unwrap();
        }

        // A rejected head blocks the whole lane even if a successor would fit.
        let workers = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
        let select = |gas, bytes| {
            pool.select_after(&workers, &AHashMap::new(), 20, gas, bytes, 10)
                .into_iter()
                .map(|tx| tx.raw[0])
                .collect::<Vec<_>>()
        };
        assert_eq!(select(210_000, 20), [1, 2, 3, 5, 4]);
        assert_eq!(select(63_000, 20), [1, 2, 3]);
        assert_eq!(select(210_000, 2), [2, 3]);
    }

    #[test]
    fn speculative_selection_keeps_other_forks_and_lanes_live() {
        // Only the first lane is consumed on the proposed branch.
        let pool = Mempool::new(MempoolConfig::default());
        let sender = Address::repeat_byte(42);
        for (lane, nonce, id) in [(1, 0, 1), (1, 1, 2), (2, 0, 3)] {
            pool.insert_validated(PoolTx {
                raw: Bytes::from(vec![id]),
                hash: B256::repeat_byte(id),
                sender,
                nonce_key: lane,
                nonce,
                gas_limit: 21_000,
                max_fee_per_gas: u128::from(DEFAULT_BASE_FEE),
                max_priority_fee_per_gas: 0,
                tx_type: TX_AA_NATIVE_TYPE,
                wots_key_id: None,
            })
            .unwrap();
        }

        // A different parent still sees the original head until it finalizes.
        let consumed = [((sender, 1), 1)];
        let ids = |txs: Vec<Arc<PoolTx>>| txs.iter().map(|tx| tx.raw[0]).collect::<Vec<_>>();
        let after = pool.select_after(
            &Sequential,
            &consumed.into_iter().collect(),
            2,
            42_000,
            2,
            DEFAULT_BASE_FEE,
        );
        assert_eq!(ids(after), [2, 3]);
        assert_eq!(
            ids(pool.select_for_block(2, 42_000, 2, DEFAULT_BASE_FEE)),
            [1, 3]
        );
        pool.prune_nonces(&consumed);
        assert_eq!(
            ids(pool.select_for_block(2, 42_000, 2, DEFAULT_BASE_FEE)),
            [2, 3]
        );
    }
}
