//! Runtime-agnostic 64-shard transaction mempool backed by `commonware_utils` sync & channel
//! primitives (zero `tokio` dependency).
//!
//! Enforces cryptographic sender authentication BEFORE admitting any transaction into a shard:
//! - Standard Ethereum `0x00`/`0x01`/`0x02`/`0x04`: secp256k1 signature recovery + EIP-2 low-s +
//!   explicit `chain_id` check (EIP-4844 type 3 rejected).
//! - `0x7a` `ImplicitSecp256k1` & `BootstrapPq`: full stateless cryptographic authentication.
//! - `0x7a` `Registered`: requires state-backed authentication via
//!   [`Mempool::submit_raw_tx_with_db`] (or `NodeHandle::submit_raw_tx_authenticated`) so an
//!   unauthenticated attacker can NEVER squat a victim's nonce with a forged witness.

use crate::{state::PreloadedDb, types::MAX_TX_BYTES};
use ahash::{AHashMap, AHashSet};
use alloy_consensus::Transaction as _;
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, EoaPolicy, TxAaNative, TxAuthRole,
    aa::{
        AccountMeta, KeySlotMeta,
        crypto::{decode_key_blob, verify_signature},
        storage::{
            selector_allowed, slot_account_meta, slot_key_escrow, slot_key_id, slot_key_meta,
            slot_key_selectors, slot_key_target, slot_nonce_2d,
        },
        tx::{AaAuthMode, is_forbidden_session_target},
    },
    eip1559_effective_gas_price,
    tx::{TX_AA_NATIVE_TYPE, recover_eth_tx_sender},
};
use commonware_utils::{channel::ring, sync::Mutex};
use evm2::ethereum::TxEnvelope;
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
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
    /// Chain-wide EOA transaction-origination policy ([`EoaPolicy::PqOnly`] default or
    /// [`EoaPolicy::HybridUntil`] with a bounded classical onboarding window).
    pub eoa_policy: EoaPolicy,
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
            eoa_policy: EoaPolicy::PqOnly,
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
    /// `true` iff this transaction is authenticated solely by post-quantum keys (`0x7a`
    /// `BootstrapPq` with PQ-only keys, or `0x7a` `Registered` signed by PQ keys), so it remains
    /// valid under [`EoaPolicy::PqOnly`] and past an [`EoaPolicy::HybridUntil`] sunset.
    pub is_post_quantum: bool,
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
    current_timestamp: AtomicU64,
    has_classical: AtomicBool,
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
            current_timestamp: AtomicU64::new(0),
            has_classical: AtomicBool::new(false),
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

    /// Updates the latest consensus block timestamp used to enforce [`EoaPolicy::HybridUntil`]
    /// sunset cutoffs at mempool ingress, and actively evicts any queued classical transactions
    /// once `timestamp` crosses sunset.
    pub fn set_timestamp(&self, timestamp: u64) {
        self.current_timestamp.store(timestamp, Ordering::Release);
        if !self.config.eoa_policy.allows_classical_at(timestamp) {
            self.evict_classical_txs();
        }
    }

    /// Evicts all queued non-post-quantum transactions across all shards (called once an
    /// [`EoaPolicy::HybridUntil`] sunset timestamp is reached).
    pub fn evict_classical_txs(&self) {
        if !self.has_classical.swap(false, Ordering::AcqRel) {
            return;
        }
        for shard in self.shards.iter() {
            let mut guard = shard.lock();
            let mut removed_hashes = Vec::new();
            let mut removed_bytes = 0usize;
            guard.by_sender.retain(|_, map| {
                map.retain(|_, tx| {
                    if tx.is_post_quantum {
                        true
                    } else {
                        removed_hashes.push(tx.hash);
                        removed_bytes += tx.raw.len();
                        false
                    }
                });
                !map.is_empty()
            });
            let count = removed_hashes.len();
            for h in removed_hashes {
                guard.by_hash.remove(&h);
            }
            if count > 0 {
                self.total_txs.fetch_sub(count, Ordering::Relaxed);
                self.total_bytes.fetch_sub(removed_bytes, Ordering::Relaxed);
            }
        }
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
        if raw.first().copied() == Some(TX_AA_NATIVE_TYPE) {
            let tx = TxAaNative::decode_2718(&raw).map_err(MempoolError::InvalidEncoding)?;
            tx.validate_stateless(self.config.chain_id)
                .map_err(MempoolError::InvalidSignature)?;
            if tx.gas_limit < 21_000 || tx.gas_limit > self.config.max_tx_gas_limit {
                return Err(MempoolError::InvalidGasLimit(tx.gas_limit));
            }
            let ts = self.current_timestamp.load(Ordering::Acquire);
            let mode = AaAuthMode::from_u8(tx.auth_mode)
                .ok_or_else(|| MempoolError::InvalidSignature("invalid auth_mode".into()))?;
            let is_post_quantum = match mode {
                AaAuthMode::ImplicitSecp256k1 => false,
                AaAuthMode::BootstrapPq => {
                    let spec =
                        commonware_evm_rules::BootstrapSpec::from_rlp_bytes(&tx.bootstrap_spec)
                            .map_err(MempoolError::InvalidSignature)?;
                    spec.keys.iter().all(|k| {
                        commonware_evm_rules::KeyType::from_u8(k.key_type)
                            .is_some_and(commonware_evm_rules::KeyType::is_post_quantum)
                    })
                }
                AaAuthMode::Registered => return Err(MempoolError::StateAuthenticationRequired),
            };
            if !self.config.eoa_policy.allows_classical_at(ts) && !is_post_quantum {
                return Err(MempoolError::InvalidSignature(
                    "classical transactions disabled under current EoaPolicy".into(),
                ));
            }
            let stateless_ok = tx
                .authenticate_stateless()
                .map_err(MempoolError::InvalidSignature)?;
            if !stateless_ok {
                return Err(MempoolError::StateAuthenticationRequired);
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
                is_post_quantum,
            };
            return self.insert_validated(pool_tx);
        }

        self.submit_standard_eth_tx(raw)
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
        if raw.first().copied() != Some(TX_AA_NATIVE_TYPE) {
            return self.submit_standard_eth_tx_at(raw, current_timestamp);
        }

        let tx = TxAaNative::decode_2718(&raw).map_err(MempoolError::InvalidEncoding)?;
        tx.validate_stateless(self.config.chain_id)
            .map_err(MempoolError::InvalidSignature)?;
        if tx.gas_limit < 21_000 || tx.gas_limit > self.config.max_tx_gas_limit {
            return Err(MempoolError::InvalidGasLimit(tx.gas_limit));
        }
        let mode = AaAuthMode::from_u8(tx.auth_mode)
            .ok_or_else(|| MempoolError::InvalidSignature("invalid auth_mode".into()))?;
        let pq_only = !self
            .config
            .eoa_policy
            .allows_classical_at(current_timestamp);
        let is_post_quantum = match mode {
            AaAuthMode::ImplicitSecp256k1 => {
                if pq_only {
                    return Err(MempoolError::InvalidSignature(
                        "classical transactions disabled under EoaPolicy::PqOnly".into(),
                    ));
                }
                tx.authenticate_stateless()
                    .map_err(MempoolError::InvalidSignature)?;
                false
            }
            AaAuthMode::BootstrapPq => {
                let spec = commonware_evm_rules::BootstrapSpec::from_rlp_bytes(&tx.bootstrap_spec)
                    .map_err(MempoolError::InvalidSignature)?;
                let all_pq = spec.keys.iter().all(|k| {
                    commonware_evm_rules::KeyType::from_u8(k.key_type)
                        .is_some_and(commonware_evm_rules::KeyType::is_post_quantum)
                });
                if pq_only && !all_pq {
                    return Err(MempoolError::InvalidSignature(
                        "non-PQ bootstrap key disabled under EoaPolicy::PqOnly".into(),
                    ));
                }
                tx.authenticate_stateless()
                    .map_err(MempoolError::InvalidSignature)?;
                all_pq
            }
            AaAuthMode::Registered => {
                authenticate_registered_aa_against_db(&tx, state, current_timestamp, pq_only)
                    .map_err(MempoolError::InvalidSignature)?
            }
        };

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
            is_post_quantum,
        };
        self.insert_validated(pool_tx)
    }

    fn submit_standard_eth_tx(&self, raw: Bytes) -> Result<B256, MempoolError> {
        let ts = self.current_timestamp.load(Ordering::Acquire);
        self.submit_standard_eth_tx_at(raw, ts)
    }

    fn submit_standard_eth_tx_at(&self, raw: Bytes, timestamp: u64) -> Result<B256, MempoolError> {
        if !self.config.eoa_policy.allows_classical_at(timestamp) {
            return Err(MempoolError::InvalidSignature(
                "classical transactions disabled under current EoaPolicy".into(),
            ));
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
            is_post_quantum: false,
        };
        self.insert_validated(pool_tx)
    }

    /// Attempts to evict the lowest-fee transaction from any shard (strictly lower `max_fee_per_gas`
    /// than `incoming_fee`, excluding `skip` so a replacement never evicts itself) to make room
    /// for a higher-paying transaction.
    fn try_evict_cheaper(&self, incoming_fee: u128, skip: Option<((Address, u16), u64)>) -> bool {
        let mut best: Option<(usize, (Address, u16), u64, u128)> = None;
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

            let is_pq = tx.is_post_quantum;
            let nonce = tx.nonce;
            shard.by_hash.insert(hash, (tx.sender, tx.nonce_key, nonce));
            shard
                .by_sender
                .entry(key)
                .or_default()
                .insert(nonce, Arc::new(tx));
            drop(shard);
            if !is_pq {
                self.has_classical.store(true, Ordering::Release);
            }

            self.pending_subscribers
                .lock()
                .retain(|sub| sub.send_lossy(hash));
            return Ok(hash);
        }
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

    /// Selects candidate transactions for a new block at `block_timestamp`, ordered by effective
    /// fee descending while preserving strict contiguous per-`(sender, nonce_key)` nonce chains,
    /// enforcing [`EoaPolicy`] at `block_timestamp`, and respecting block gas/byte caps.
    pub fn select_for_block(
        &self,
        max_txs: usize,
        max_gas: u64,
        max_bytes: usize,
        base_fee: u64,
        block_timestamp: u64,
    ) -> Vec<Arc<PoolTx>> {
        let allow_classical = self.config.eoa_policy.allows_classical_at(block_timestamp);
        // Extract contiguous nonce prefixes per `(sender, nonce_key)` lane so we never emit
        // nonce `k + 2` after skipping a missing, underpriced, or post-sunset classical tx.
        let mut sender_queues: Vec<Vec<Arc<PoolTx>>> = Vec::new();
        for shard in self.shards.iter() {
            let guard = shard.lock();
            for txs in guard.by_sender.values() {
                if txs.is_empty() {
                    continue;
                }
                let mut contiguous = Vec::new();
                let mut expected_nonce: Option<u64> = None;
                for (&nonce, tx) in txs {
                    if let Some(exp) = expected_nonce
                        && nonce != exp
                    {
                        break;
                    }
                    if tx.max_fee_per_gas < u128::from(base_fee) {
                        break;
                    }
                    if !allow_classical && !tx.is_post_quantum {
                        break;
                    }
                    contiguous.push(Arc::clone(tx));
                    expected_nonce = Some(nonce.saturating_add(1));
                }
                if !contiguous.is_empty() {
                    sender_queues.push(contiguous);
                }
            }
        }

        // Sort lanes by head effective gas price descending, then hash ascending for determinism.
        sender_queues.sort_by(|a, b| {
            b[0].effective_gas_price(base_fee)
                .cmp(&a[0].effective_gas_price(base_fee))
                .then_with(|| a[0].hash.cmp(&b[0].hash))
        });

        let mut selected = Vec::new();
        let mut total_gas = 0u64;
        let mut total_bytes = 0usize;
        let mut cursors = vec![0usize; sender_queues.len()];
        let mut stalled = vec![false; sender_queues.len()];

        // Round-robin across lanes by depth while respecting strict per-lane contiguity.
        loop {
            let mut progressed = false;
            for (idx, queue) in sender_queues.iter().enumerate() {
                if selected.len() >= max_txs {
                    return selected;
                }
                if stalled[idx] {
                    continue;
                }
                let Some(tx) = queue.get(cursors[idx]) else {
                    stalled[idx] = true;
                    continue;
                };
                let next_gas = total_gas.saturating_add(tx.gas_limit);
                let next_bytes = total_bytes.saturating_add(tx.raw.len());
                if next_gas <= max_gas && next_bytes <= max_bytes {
                    total_gas = next_gas;
                    total_bytes = next_bytes;
                    selected.push(Arc::clone(tx));
                    cursors[idx] += 1;
                    progressed = true;
                } else {
                    // Do not advance past a tx that didn't fit (keeps sender nonces contiguous).
                    stalled[idx] = true;
                }
            }
            if !progressed {
                break;
            }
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

/// Verifies a `0x7a` `Registered` transaction against a committed [`PreloadedDb`] snapshot
/// (nonce, balance, `0x201` key metadata, `CodeQmdb` key blobs, and full PQ/classical signatures).
/// Returns `Ok(true)` iff every authorizing signer key is post-quantum.
fn authenticate_registered_aa_against_db(
    tx: &TxAaNative,
    db: &PreloadedDb,
    timestamp: u64,
    pq_only: bool,
) -> Result<bool, String> {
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
    let expected_nonce = if tx.nonce_key == 0 {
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
        return Err("AA not enabled on account".into());
    }

    let digest = tx.signing_digest();
    if tx.nonce_key == 0 {
        let mut total_weight: u16 = 0;
        let mut all_pq = true;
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
                || ((meta.frozen || pq_only) && !kmeta.key_type.is_post_quantum())
            {
                return Err(format!("key slot {} unauthorized", w.key_slot));
            }
            all_pq &= kmeta.key_type.is_post_quantum();
            let kid_word = db
                .storage
                .get(&(ACCOUNT_MANAGER_ADDRESS, slot_key_id(caller, w.key_slot)))
                .copied()
                .unwrap_or(U256::ZERO);
            let key_id = B256::from(kid_word.to_be_bytes::<32>());
            let bc = db
                .codes
                .get(&key_id)
                .ok_or_else(|| format!("key blob {key_id} not found"))?;
            let raw_blob = bc.original_bytes();
            let (kt, pk) = decode_key_blob(&raw_blob).map_err(|e| e.to_string())?;
            if kt != kmeta.key_type {
                return Err("key blob type mismatch".into());
            }
            verify_signature(kt, pk, digest, &w.signature).map_err(|e| e.to_string())?;
            total_weight = total_weight
                .checked_add(kmeta.weight)
                .ok_or_else(|| "weight overflow".to_string())?;
        }
        if total_weight < meta.threshold.max(1) {
            return Err("insufficient multisig weight".into());
        }
        Ok(all_pq)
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
            || ((meta.frozen || pq_only) && !kmeta.key_type.is_post_quantum())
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
        let kid_word = db
            .storage
            .get(&(ACCOUNT_MANAGER_ADDRESS, slot_key_id(caller, slot)))
            .copied()
            .unwrap_or(U256::ZERO);
        let key_id = B256::from(kid_word.to_be_bytes::<32>());
        let bc = db
            .codes
            .get(&key_id)
            .ok_or_else(|| format!("key blob {key_id} not found"))?;
        let raw_blob = bc.original_bytes();
        let (kt, pk) = decode_key_blob(&raw_blob).map_err(|e| e.to_string())?;
        if kt != kmeta.key_type {
            return Err("key blob type mismatch".into());
        }
        verify_signature(kt, pk, digest, &tx.signers[0].signature).map_err(|e| e.to_string())?;
        Ok(kmeta.key_type.is_post_quantum())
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

    /// Inserts an already-validated [`PoolTx`] (used for custom state-verified `0x7a` ingress).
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
