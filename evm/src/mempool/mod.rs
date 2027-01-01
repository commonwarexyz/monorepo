//! Transaction queues sharded by sender. Every raw submission is checked
//! against one executed parent before it can reserve a nonce or displace a bid.

mod admission;
pub(crate) use admission::decode;
mod pending;

use crate::{
    BaseFee, BlockLimits, Fork, Forks, consensus::application::CachedOutcome, state::PreloadedDb,
    types::MAX_TX_BYTES,
};
use ahash::{AHashMap, AHashSet};
use alloy_consensus::{Header, Transaction as _, transaction::Recovered};
use alloy_eips::eip2718::Typed2718 as _;
use alloy_primitives::{Address, B256, Bytes, U256, U512};
use commonware_evm_rules::{
    AaAuthMode, CwEvmTypes, CwTxEnvelope, DEFAULT_CHAIN_ID, SigningKey,
    aa::verification::Verified,
    eip1559_effective_gas_price,
    evm::{BASE_GAS, DATA_FLOOR_PER_BYTE},
    tx::custom_type,
};
use commonware_macros::select;
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::Clock;
use commonware_utils::{
    channel::ring,
    sync::{Mutex, Notify},
};
use evm2::precompiles::Precompile;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque},
    num::NonZeroUsize,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

/// Number of independent mempool shards keyed by sender address.
pub const MEMPOOL_SHARDS: usize = 64;

/// Osaka EIP-7825 per-transaction gas limit cap (`2^24 = 16,777,216`).
pub const EIP7825_MAX_TX_GAS_LIMIT: u64 = commonware_evm_rules::evm::TX_GAS_CAP;

/// Local admission limits for [`Mempool`].
#[derive(Clone, Debug)]
pub struct MempoolConfig {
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
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum MempoolError {
    /// The parent selected a revision this node cannot execute.
    #[error("install the rules selected by the parent: {0}")]
    MissingRules(String),
    /// The selected revision changed while admission decoded the batch.
    #[error("the active fork changed during admission. Resubmit the transaction")]
    ForkChanged,
    /// A scheduled pool requires the node to choose the authorization snapshot.
    #[error("submit through the node to use the active fork and its state")]
    NodeAdmissionRequired,
    /// Raw transaction failed EIP-2718 decoding or uses an unsupported tx type (e.g., EIP-4844).
    #[error("invalid transaction encoding: {0}")]
    InvalidEncoding(String),
    /// Account signature verification failed.
    #[error("invalid transaction signature: {0}")]
    InvalidSignature(String),
    /// A required account, slot or public key is missing from the snapshot.
    #[error("transaction authentication requires additional state")]
    StateAuthenticationRequired,
    /// The transaction cannot be prepared under the current execution rules.
    #[error("invalid transaction: {0}")]
    InvalidTransaction(String),
    /// The nonce is stale or its predecessors are missing.
    #[error("transaction does not extend the pending nonce sequence")]
    InvalidNonce,
    /// Pending payments exceed the sender balance or a session allowance.
    #[error("insufficient funds for pending transactions")]
    InsufficientFunds,
    /// Gas limit below intrinsic minimum or above cap.
    #[error("invalid gas limit: {0}")]
    InvalidGasLimit(u64),
    /// Transaction already exists in the mempool.
    #[error("transaction already known: {0}")]
    AlreadyKnown(B256),
    /// Replacement fee bump is below the required threshold.
    #[error("replacement transaction underpriced")]
    ReplacementUnderpriced,
    /// There is insufficient space even after considering cheaper lane tails.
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
    /// Account to charge, or the identifier of a validator publishing its roots.
    pub sender: Address,
    /// Zero for the account nonce or the slot number for a session.
    pub nonce_key: u16,
    /// Transaction nonce on `nonce_key`.
    pub nonce: u64,
    /// Native amount sent by the transaction.
    pub value: U256,
    /// Transaction gas limit.
    pub gas_limit: u64,
    /// Maximum fee per gas (wei).
    pub max_fee_per_gas: u128,
    /// Maximum priority fee per gas (wei).
    pub max_priority_fee_per_gas: u128,
    /// EIP-2718 type byte.
    pub tx_type: u8,
    /// Optional hint for preloading authorization state. The selected parent
    /// determines which credential actually authorizes the transaction.
    pub authorization_hint: Option<B256>,
}

impl PoolTx {
    fn max_cost(&self) -> U512 {
        let gas = U256::from(self.gas_limit) * U256::from(self.max_fee_per_gas);
        U512::from(gas) + U512::from(self.value)
    }

    /// Computes effective gas price at `base_fee`.
    pub const fn effective_gas_price(&self, base_fee: u64) -> u128 {
        eip1559_effective_gas_price(
            self.max_fee_per_gas,
            self.max_priority_fee_per_gas,
            base_fee,
        )
    }

    /// A fresh decode must match the lane and resource budget used for selection.
    pub(crate) fn matches_decoded(&self, recovered: &Recovered<CwTxEnvelope>) -> bool {
        let tx = recovered.inner();
        self.sender == recovered.signer()
            && self.nonce == tx.nonce()
            && self.nonce_key == tx.nonce_key()
            && self.value == tx.value()
            && self.gas_limit == tx.gas_limit()
            && self.max_fee_per_gas == tx.max_fee_per_gas()
            && self.max_priority_fee_per_gas == tx.priority_fee_or_price()
            && self.tx_type == tx.ty()
    }
}

type QueueKey = (Address, u16);

fn registration(tx: &CwTxEnvelope) -> bool {
    tx.as_aa_native()
        .is_some_and(|tx| tx.auth_mode == AaAuthMode::VoteKeys as u8)
}

pub(crate) struct Queued {
    pub(crate) tx: Arc<PoolTx>,
    /// The rules that decoded the envelope and authorized it for admission.
    fork: Option<B256>,
    /// Standalone host insertions have no locally decoded envelope.
    recovered: Option<Arc<Recovered<CwTxEnvelope>>>,
    verified: Option<Arc<[Verified]>>,
    keys: Box<[SigningKey]>,
}

impl Queued {
    /// Reuse the locally checked envelope and witnesses under the same rules.
    pub(crate) fn decoded(
        &self,
        fork: B256,
    ) -> Option<(Arc<Recovered<CwTxEnvelope>>, Option<Arc<[Verified]>>)> {
        if self.fork != Some(fork) {
            return None;
        }
        Some((Arc::clone(self.recovered.as_ref()?), self.verified.clone()))
    }

    fn registration(&self) -> bool {
        self.recovered
            .as_ref()
            .is_some_and(|r| registration(r.inner()))
    }

    fn bid(&self) -> (bool, u128) {
        (self.registration(), self.tx.max_fee_per_gas)
    }

    fn changes_key(&self) -> bool {
        self.keys.iter().any(|key| key.before != key.after)
    }

    fn signing_key(&self, key: &SigningKey) -> Option<&SigningKey> {
        self.keys
            .iter()
            .find(|k| k.address == key.address && k.slot == key.slot)
    }
}

#[derive(Default)]
struct Queue {
    entries: BTreeMap<u64, Arc<Queued>>,
    reserved: U512,
}

impl Queue {
    fn remove(&mut self, nonce: u64) -> Arc<PoolTx> {
        let tx = Arc::clone(&self.entries.remove(&nonce).expect("indexed nonce").tx);
        self.reserved -= tx.max_cost();
        tx
    }
}

/// Pool entries made ineligible by this proposal's unfinalized ancestors.
#[derive(Clone, Default)]
pub(crate) struct Ancestors {
    pub(crate) consumed: AHashMap<QueueKey, u64>,
    pub(crate) rejected: AHashSet<B256>,
}

// Pending ancestors have already spent some of the funds that the pool
// still holds for sibling proposals. Applied state has no such overlap.
pub(crate) enum Branch {
    Applied,
    Retained,
    Pending {
        covered: BTreeMap<QueueKey, u64>,
        path: Vec<Weak<CachedOutcome>>,
    },
}

impl Branch {
    fn spent(&self, shard: &ShardState, lane: QueueKey) -> (U512, U512) {
        let mut wallet = U512::ZERO;
        let mut session = U512::ZERO;
        if let Self::Pending { covered, .. } = self {
            for (&key, &floor) in covered.range((lane.0, 0)..=(lane.0, u16::MAX)) {
                let Some(queue) = shard.by_sender.get(&key) else {
                    continue;
                };
                let amount = if queue
                    .entries
                    .last_key_value()
                    .is_some_and(|(&n, _)| n < floor)
                {
                    queue.reserved
                } else {
                    queue
                        .entries
                        .range(..floor)
                        .map(|(_, entry)| entry.tx.max_cost())
                        .sum()
                };
                wallet += amount;
                if key == lane {
                    session = amount;
                }
            }
        }
        (wallet, session)
    }
}

// A raw submission must extend the nonce sequence of its chosen parent.
struct Position {
    fork: B256,
    recovered: Arc<Recovered<CwTxEnvelope>>,
    floor: u64,
    balance: U256,
    allowance: U256,
    prefix: Vec<Arc<Queued>>,
    keys: Vec<SigningKey>,
    verified: Option<Arc<[Verified]>>,
}

#[derive(Default)]
struct ShardState {
    by_sender: AHashMap<QueueKey, Queue>,
    by_hash: AHashMap<B256, (Address, u16, u64)>,
    // All lanes of an address spend the same balance under this shard's lock.
    reserved: AHashMap<Address, U512>,
    // A higher bid can displace only the tail of another lane.
    tails: BTreeSet<((bool, u128), QueueKey)>,
}

impl ShardState {
    fn edit<R>(&mut self, key: QueueKey, change: impl FnOnce(&mut Queue) -> R) -> R {
        // Replace this lane's contribution to the balance and the eviction index together.
        let queue = self.by_sender.entry(key).or_default();
        let total = self.reserved.entry(key.0).or_default();
        *total -= queue.reserved;
        if let Some((_, tail)) = queue.entries.last_key_value() {
            self.tails.remove(&(tail.bid(), key));
        }
        let result = change(queue);
        *total += queue.reserved;
        if total.is_zero() {
            self.reserved.remove(&key.0);
        }
        if let Some((_, tail)) = queue.entries.last_key_value() {
            self.tails.insert((tail.bid(), key));
        } else {
            self.by_sender.remove(&key);
        }
        result
    }

    fn remove(&mut self, key: QueueKey, nonce: u64) -> Arc<PoolTx> {
        let tx = self.edit(key, |q| q.remove(nonce));
        self.by_hash.remove(&tx.hash);
        tx
    }

    fn put(&mut self, tx: PoolTx, old: Option<&PoolTx>, position: Option<Position>) {
        let key = (tx.sender, tx.nonce_key);
        if let Some(old) = old {
            self.by_hash.remove(&old.hash);
        }
        self.by_hash
            .insert(tx.hash, (tx.sender, tx.nonce_key, tx.nonce));
        self.edit(key, |queue| {
            if let Some(old) = old {
                queue.remove(old.nonce);
            }
            queue.reserved += tx.max_cost();
            let (keys, verified, recovered, fork) = position
                .map(|p| {
                    (
                        p.keys.into_boxed_slice(),
                        p.verified,
                        Some(p.recovered),
                        Some(p.fork),
                    )
                })
                .unwrap_or_default();
            queue.entries.insert(
                tx.nonce,
                Arc::new(Queued {
                    tx: Arc::new(tx),
                    fork,
                    keys,
                    verified,
                    recovered,
                }),
            );
        });
    }
}

enum Rules {
    Static(Fork),
    Scheduled(Forks),
}

/// Sharded, runtime-agnostic EVM transaction mempool.
pub struct Mempool {
    config: MempoolConfig,
    chain_id: u64,
    rules: Rules,
    precompiles: Vec<Precompile<CwEvmTypes>>,
    shards: Box<[Mutex<ShardState>; MEMPOOL_SHARDS]>,
    total_txs: AtomicUsize,
    total_bytes: AtomicUsize,
    base_fee: AtomicU64,
    pending_subscribers: Mutex<Vec<ring::Sender<B256>>>,
    ready: Notify,
}

impl Mempool {
    /// Creates a standalone pool using the default chain and fork rules.
    pub fn new(config: MempoolConfig) -> Self {
        Self::with_rules(config, DEFAULT_CHAIN_ID, Fork::default())
    }

    /// Creates a standalone pool for state supplied by the host.
    pub fn with_rules(config: MempoolConfig, chain_id: u64, rules: Fork) -> Self {
        Self::build(config, chain_id, Rules::Static(rules), Vec::new())
    }

    pub(crate) fn with_forks(
        config: MempoolConfig,
        chain_id: u64,
        forks: Forks,
        precompiles: Vec<Precompile<CwEvmTypes>>,
    ) -> Self {
        Self::build(config, chain_id, Rules::Scheduled(forks), precompiles)
    }

    fn build(
        config: MempoolConfig,
        chain_id: u64,
        rules: Rules,
        precompiles: Vec<Precompile<CwEvmTypes>>,
    ) -> Self {
        let shards: Vec<Mutex<ShardState>> = (0..MEMPOOL_SHARDS)
            .map(|_| Mutex::new(ShardState::default()))
            .collect();
        let shards: Box<[Mutex<ShardState>; MEMPOOL_SHARDS]> = shards
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!());
        let base_fee = match &rules {
            Rules::Static(rules) => rules.base_fee.initial(),
            Rules::Scheduled(forks) => forks.genesis().base_fee.initial(),
        };
        Self {
            config,
            chain_id,
            rules,
            precompiles,
            shards,
            total_txs: AtomicUsize::new(0),
            total_bytes: AtomicUsize::new(0),
            base_fee: AtomicU64::new(base_fee),
            pending_subscribers: Mutex::new(Vec::new()),
            ready: Notify::new(),
        }
    }

    const fn shard_index(sender: Address) -> usize {
        let b = sender.0.0;
        ((b[0] as usize) ^ (b[19] as usize)) & (MEMPOOL_SHARDS - 1)
    }

    fn standalone_fee(&self, supplied: u64) -> u64 {
        match &self.rules {
            Rules::Static(Fork {
                base_fee: BaseFee::Fixed(price),
                ..
            }) => *price,
            _ => supplied,
        }
    }

    /// Update the tracked price. A standalone fixed fee takes precedence.
    pub fn set_base_fee(&self, base_fee: u64) {
        self.base_fee
            .store(self.standalone_fee(base_fee), Ordering::Relaxed);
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

    // Subscribe before checking the queue so a concurrent admission
    // either wakes this proposal or is already visible to it.
    pub(crate) async fn wait_for_pending(&self, clock: &impl Clock, limit: Duration) {
        if limit.is_zero() {
            return;
        }
        let next = self.ready.notified();
        if self.total_txs.load(Ordering::Acquire) == 0 {
            select! {
                _ = next => {},
                _ = clock.sleep(limit) => {},
            }
        }
    }

    fn publish(&self, hashes: impl IntoIterator<Item = B256>) {
        self.ready.notify_waiters();
        let mut subscribers = self.pending_subscribers.lock();
        for hash in hashes {
            subscribers.retain(|sub| sub.send_lossy(hash));
        }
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

    /// Only for trusted hosts that have already checked the bytes, authorization,
    /// funding and nonce sequence. Use [`Self::submit_raw_tx_with_db`] for untrusted input.
    pub fn insert_validated(&self, tx: PoolTx) -> Result<B256, MempoolError> {
        if matches!(self.rules, Rules::Scheduled(_)) {
            return Err(MempoolError::NodeAdmissionRequired);
        }
        if !custom_type(tx.tx_type) || tx.raw.first() != Some(&tx.tx_type) {
            return Err(MempoolError::InvalidEncoding(
                "invalid custom transaction type".into(),
            ));
        }
        self.insert(tx, None, &Branch::Applied)
    }

    // Check the live queue under the same lock that publishes the replacement.
    fn replacement(
        &self,
        shard: &ShardState,
        tx: &PoolTx,
        position: Option<&Position>,
        branch: &Branch,
        cost: U512,
    ) -> Result<Option<Arc<PoolTx>>, MempoolError> {
        if shard.by_hash.contains_key(&tx.hash) {
            return Err(MempoolError::AlreadyKnown(tx.hash));
        }
        let queue = shard.by_sender.get(&(tx.sender, tx.nonce_key));
        let entries = queue.map(|q| &q.entries);
        let old = entries.and_then(|q| q.get(&tx.nonce));

        // A higher bid cannot authorize a different use of the same one-time key.
        if let Some(previous) = old {
            if previous.registration() || !self.outbids(tx, &previous.tx) || previous.changes_key()
            {
                return Err(MempoolError::ReplacementUnderpriced);
            }
        } else if entries.map_or(0, BTreeMap::len) >= self.config.max_txs_per_sender {
            return Err(MempoolError::SenderLimit);
        }

        // The selected parent already reflects consumed bids. Sum reservations
        // at double width because sibling branches can spend the same balance.
        let (spent, lane_spent) = branch.spent(shard, (tx.sender, tx.nonce_key));
        let released = old.map_or(U512::ZERO, |previous| previous.tx.max_cost());
        let balance = if let Some(position) = position {
            position.check_queue(queue, tx.nonce)?;
            let pending = queue.map_or(U512::ZERO, |q| q.reserved) - lane_spent - released;
            if pending + cost > U512::from(position.allowance) {
                return Err(MempoolError::InsufficientFunds);
            }
            position.balance
        } else {
            U256::MAX
        };
        let pending =
            shard.reserved.get(&tx.sender).copied().unwrap_or_default() - spent - released;
        if pending + cost > U512::from(balance) {
            return Err(MempoolError::InsufficientFunds);
        }
        Ok(old.map(|entry| Arc::clone(&entry.tx)))
    }

    // Compare the increase before division to avoid rounding the required bump down.
    fn outbids(&self, tx: &PoolTx, old: &PoolTx) -> bool {
        tx.max_fee_per_gas
            .checked_sub(old.max_fee_per_gas)
            .is_some_and(|bump| {
                U256::from(bump) * U256::from(100)
                    >= U256::from(old.max_fee_per_gas)
                        * U256::from(self.config.replacement_bump_percent)
            })
    }

    fn insert(
        &self,
        tx: PoolTx,
        position: Option<Position>,
        branch: &Branch,
    ) -> Result<B256, MempoolError> {
        let size = tx.raw.len();
        if size == 0 || size > MAX_TX_BYTES {
            return Err(MempoolError::InvalidEncoding(format!(
                "transaction length must be in 1..={MAX_TX_BYTES}"
            )));
        }
        // Standalone insertion bypasses the EVM handler. Its gas reservation
        // must still cover the transaction and every byte in the envelope.
        if position.is_none()
            && (tx.gas_limit < BASE_GAS || tx.gas_limit < size as u64 * DATA_FLOOR_PER_BYTE)
        {
            return Err(MempoolError::InvalidGasLimit(tx.gas_limit));
        }
        if size > self.config.max_bytes {
            return Err(MempoolError::Full);
        }

        // A normal admission holds only the sender shard. All capacity changes
        // happen under a shard lock, including refunds from smaller replacements.
        let hash = tx.hash;
        let mut shard = self.shards[Self::shard_index(tx.sender)].lock();

        if let Some(position) = &position
            && tx.nonce == position.floor
            && !position.keys.is_empty()
        {
            self.retire_keys(&mut shard, (tx.sender, tx.nonce_key), position, branch);
        }

        // The slow path drops the sender lock before acquiring all shards in order.
        let old = self.replacement(&shard, &tx, position.as_ref(), branch, tx.max_cost())?;
        let previous = old.as_ref().map_or(0, |t| t.raw.len());
        if self.try_reserve_capacity(usize::from(old.is_none()), size.saturating_sub(previous)) {
            shard.put(tx, old.as_deref(), position);
            if previous > size {
                self.total_bytes
                    .fetch_sub(previous - size, Ordering::Relaxed);
            }
            drop(shard);
        } else {
            drop(shard);
            self.insert_at_capacity(tx, position, branch)?;
        }

        self.publish([hash]);
        Ok(hash)
    }

    fn insert_at_capacity(
        &self,
        tx: PoolTx,
        position: Option<Position>,
        branch: &Branch,
    ) -> Result<(), MempoolError> {
        // Lock in shard order, then recheck the bid. A competing insertion,
        // replacement or finalization may have changed the required space.
        let mut shards = self
            .shards
            .iter()
            .map(|shard| shard.lock())
            .collect::<Vec<_>>();
        let target = Self::shard_index(tx.sender);
        let old = self.replacement(
            &shards[target],
            &tx,
            position.as_ref(),
            branch,
            tx.max_cost(),
        )?;
        let mut count = self.total_txs.load(Ordering::Relaxed) - usize::from(old.is_some());
        let mut bytes =
            self.total_bytes.load(Ordering::Relaxed) - old.as_ref().map_or(0, |t| t.raw.len());

        // Merge the sorted tails. A planned removal also exposes its predecessor.
        // Never evict a prerequisite of the incoming transaction.
        let key = (tx.sender, tx.nonce_key);
        let bid = (
            position
                .as_ref()
                .is_some_and(|pos| registration(pos.recovered.inner())),
            tx.max_fee_per_gas,
        );
        let mut tails = shards
            .iter()
            .map(|s| s.tails.iter().filter(|(_, k)| *k != key))
            .collect::<Vec<_>>();
        let mut bids = BinaryHeap::new();
        for (i, it) in tails.iter_mut().enumerate() {
            if let Some(&(bid, lane)) = it.next() {
                bids.push(Reverse((bid, lane, i, None)));
            }
        }
        let mut victims = Vec::new();
        while count >= self.config.max_txs || bytes > self.config.max_bytes - tx.raw.len() {
            let Some(Reverse((lowest_bid, lane, i, cursor))) = bids.pop() else {
                return Err(MempoolError::Full);
            };
            if lowest_bid >= bid {
                return Err(MempoolError::Full);
            }
            let queue = &shards[i].by_sender[&lane].entries;
            let nonce = cursor.unwrap_or_else(|| {
                if let Some(&(bid, next)) = tails[i].next() {
                    bids.push(Reverse((bid, next, i, None)));
                }
                *queue.last_key_value().expect("indexed tail").0
            });
            victims.push((i, lane, nonce));
            count -= 1;
            bytes -= queue[&nonce].tx.raw.len();
            if let Some((&n, previous)) = queue.range(..nonce).next_back() {
                bids.push(Reverse((previous.bid(), lane, i, Some(n))));
            }
        }

        // Nothing is removed until the entire bid fits.
        for (i, lane, nonce) in victims {
            shards[i].remove(lane, nonce);
        }
        self.total_txs.store(count + 1, Ordering::Relaxed);
        self.total_bytes
            .store(bytes + tx.raw.len(), Ordering::Relaxed);
        shards[target].put(tx, old.as_deref(), position);
        Ok(())
    }

    /// Returns the next pending nonce for `(sender, nonce_key)` if any queued tx exists.
    pub fn pending_nonce(&self, sender: Address, nonce_key: u16) -> Option<u64> {
        let shard = self.shards[Self::shard_index(sender)].lock();
        shard
            .by_sender
            .get(&(sender, nonce_key))
            .and_then(|map| map.entries.keys().next_back().map(|n| n.saturating_add(1)))
    }

    /// Looks up a pending transaction by hash across shards.
    pub fn get_tx(&self, hash: B256) -> Option<Arc<PoolTx>> {
        for shard in self.shards.iter() {
            let guard = shard.lock();
            if let Some(&(sender, nonce_key, nonce)) = guard.by_hash.get(&hash) {
                return guard
                    .by_sender
                    .get(&(sender, nonce_key))
                    .and_then(|m| m.entries.get(&nonce).map(|entry| Arc::clone(&entry.tx)));
            }
        }
        None
    }

    /// Select contiguous nonce prefixes at the fixed or supplied base fee.
    pub fn select_for_block(&self, limits: BlockLimits, base_fee: u64) -> Vec<Arc<PoolTx>> {
        self.select_after(
            &Sequential,
            &Ancestors::default(),
            limits,
            self.standalone_fee(base_fee),
        )
        .0
        .into_iter()
        .map(|entry| Arc::clone(&entry.tx))
        .collect()
    }

    /// Select from the parent's nonce prefixes. Report heads that exceed the
    /// entire budget so finalization can release their reservations.
    pub(crate) fn select_after(
        &self,
        strategy: &impl Strategy,
        ancestors: &Ancestors,
        limits: BlockLimits,
        base_fee: u64,
    ) -> (Vec<Arc<Queued>>, Vec<B256>) {
        self.rank(strategy, ancestors, limits, base_fee, limits.gas(), |tx| {
            tx.gas_limit
        })
    }

    /// Reuse the proposal's ranked suffix until it runs out or its head
    /// no longer fits. A fresh selection can then pick up smaller or new bids.
    pub(crate) fn select_remaining(
        &self,
        strategy: &impl Strategy,
        ancestors: &Ancestors,
        limits: BlockLimits,
        base_fee: u64,
        gas_used: u64,
        pending: &mut VecDeque<Arc<Queued>>,
    ) -> (Vec<Arc<Queued>>, Vec<B256>) {
        let mut gas_left = limits.gas() - gas_used;
        let mut oversized = Vec::new();
        if pending
            .front()
            .is_none_or(|head| head.tx.gas_limit > gas_left)
        {
            // Rank at most one block's worth of candidates. Every accepted
            // transaction pays the base floor even after a refund.
            let (ranked, invalid) =
                self.rank(strategy, ancestors, limits, base_fee, gas_left, |_| {
                    BASE_GAS
                });
            *pending = ranked.into();
            oversized = invalid;
        }

        // Reserve the full signed limit before dispatching each batch.
        let mut selected = Vec::new();
        while let Some(head) = pending.front()
            && head.tx.gas_limit <= gas_left
        {
            gas_left -= head.tx.gas_limit;
            selected.push(pending.pop_front().expect("ranked head"));
        }
        (selected, oversized)
    }

    // Only a bid that exceeds the entire block budget can be retired.
    // A bid too large for the remainder can still start the next block.
    fn rank(
        &self,
        strategy: &impl Strategy,
        ancestors: &Ancestors,
        limits: BlockLimits,
        base_fee: u64,
        mut gas_left: u64,
        reserve: impl Fn(&PoolTx) -> u64,
    ) -> (Vec<Arc<Queued>>, Vec<B256>) {
        if gas_left < BASE_GAS {
            return (Vec::new(), Vec::new());
        }

        // Snapshot each shard under its own lock. A single flat buffer holds
        // all its contiguous lane prefixes, including single-payment lanes.
        let shards = strategy.map_collect_vec(self.shards.as_slice(), |shard| {
            let guard = shard.lock();
            let mut entries = Vec::with_capacity(guard.by_sender.len());
            let mut ranges = Vec::with_capacity(guard.by_sender.len());
            let mut oversized = Vec::new();
            for (key, txs) in &guard.by_sender {
                let start = entries.len();
                let mut expected = ancestors.consumed.get(key).copied();
                for (&nonce, entry) in txs.entries.range(expected.unwrap_or_default()..) {
                    let tx = &entry.tx;
                    if expected.is_some_and(|n| nonce != n) || ancestors.rejected.contains(&tx.hash)
                    {
                        break;
                    }
                    if tx.gas_limit > limits.gas() {
                        oversized.push(tx.hash);
                        break;
                    }
                    if tx.gas_limit > gas_left {
                        break;
                    }
                    if tx.max_fee_per_gas < u128::from(base_fee) && !entry.registration() {
                        break;
                    }
                    entries.push(Arc::clone(entry));
                    expected = nonce.checked_add(1);
                }
                if entries.len() > start {
                    ranges.push(start..entries.len());
                }
            }
            (entries, ranges, oversized)
        });

        // Give the bounded, once-per-epoch registrations room even when
        // ordinary bids fill the block. They reserve the same gas and bytes.
        let mut lanes = shards
            .iter()
            .flat_map(|(entries, ranges, _)| {
                ranges.iter().map(|range| {
                    let queue = &entries[range.clone()];
                    let head = &queue[0].tx;
                    (
                        (queue[0].registration(), head.effective_gas_price(base_fee)),
                        head.hash,
                        queue,
                    )
                })
            })
            .collect::<Vec<_>>();
        strategy.sort_unstable_by(&mut lanes, |a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        // Take one transaction per lane per round. Stop each lane at
        // the first nonce that cannot fit behind the selected prefix.
        let mut selected = Vec::new();
        while !lanes.is_empty() {
            lanes.retain_mut(|(_, _, queue)| {
                let (entry, rest) = queue.split_first().expect("nonempty lane");
                let tx = &entry.tx;
                if tx.gas_limit > gas_left {
                    return false;
                }
                gas_left -= reserve(tx);
                selected.push(Arc::clone(entry));
                *queue = rest;
                !rest.is_empty()
            });
        }
        let oversized = shards
            .into_iter()
            .flat_map(|(_, _, hashes)| hashes)
            .collect();
        (selected, oversized)
    }

    /// Removes all transactions with `nonce < committed_next_nonce` for each `(sender, nonce_key)`.
    pub fn prune_nonces(&self, committed: &[(QueueKey, u64)]) {
        self.prune_finalized(committed, &Sequential);
    }

    /// Retire disjoint senders concurrently. Each shard releases its
    /// reservations and the corresponding capacity before unlocking.
    pub(crate) fn prune_finalized(&self, committed: &[(QueueKey, u64)], strategy: &impl Strategy) {
        if committed.is_empty() {
            return;
        }

        // A sender's nonce sequences and shared balance stay together.
        let mut partitions: [Vec<_>; MEMPOOL_SHARDS] = std::array::from_fn(|_| Vec::new());
        for &(key, floor) in committed {
            partitions[Self::shard_index(key.0)].push((key, floor));
        }
        strategy.map_collect_vec(self.shards.iter().zip(partitions), |(shard, pending)| {
            let mut guard = shard.lock();
            for (key, floor) in pending {
                self.prune_before(&mut guard, key, floor);
            }
        });
    }

    fn prune_before(&self, shard: &mut ShardState, key: QueueKey, floor: u64) {
        while let Some((&nonce, _)) = shard
            .by_sender
            .get(&key)
            .and_then(|q| q.entries.first_key_value())
            && nonce < floor
        {
            self.discard(shard, key, nonce);
        }
    }

    fn discard_suffix(&self, shard: &mut ShardState, key: QueueKey, first: u64) {
        while let Some((&nonce, _)) = shard
            .by_sender
            .get(&key)
            .and_then(|q| q.entries.last_key_value())
            && nonce >= first
        {
            self.discard(shard, key, nonce);
        }
    }

    /// Evicts a rejected payment and the queue suffix that depends on it.
    /// A replacement with a different hash is unaffected.
    pub fn evict_hashes(&self, hashes: &[B256]) {
        if hashes.is_empty() {
            return;
        }
        for shard in self.shards.iter() {
            let mut shard = shard.lock();
            for hash in hashes {
                if let Some(&(address, lane, nonce)) = shard.by_hash.get(hash) {
                    let key = (address, lane);
                    if !shard.by_sender[&key].entries[&nonce].changes_key() {
                        self.discard(&mut shard, key, nonce);
                    } else {
                        self.discard_suffix(&mut shard, key, nonce);
                    }
                }
            }
        }
    }

    fn discard(&self, shard: &mut ShardState, key: QueueKey, nonce: u64) {
        let removed = shard.remove(key, nonce);
        self.total_txs.fetch_sub(1, Ordering::Relaxed);
        self.total_bytes
            .fetch_sub(removed.raw.len(), Ordering::Relaxed);
    }
}

/// Shared handle to a validator's local mempool.
#[derive(Clone)]
pub struct MempoolHandle {
    pub(crate) inner: Arc<Mempool>,
}

impl MempoolHandle {
    /// Creates a handle wrapping `mempool`.
    pub const fn new(inner: Arc<Mempool>) -> Self {
        Self { inner }
    }

    /// Validates a raw transaction against a standalone pool's snapshot.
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

    /// Validates a transaction using a retained committed snapshot.
    /// See [`Mempool::submit_batch_with_db_at`] for the snapshot contract.
    pub fn submit_raw_tx_with_db_at(
        &self,
        raw: Bytes,
        state: &PreloadedDb,
        parent: &Header,
        next_fork: B256,
    ) -> Result<B256, MempoolError> {
        self.inner
            .submit_raw_tx_with_db_at(raw, state, parent, next_fork)
    }

    /// Validates a batch using a retained committed snapshot.
    /// See [`Mempool::submit_batch_with_db_at`] for the snapshot contract.
    pub fn submit_batch_with_db_at(
        &self,
        raws: &[Bytes],
        state: &PreloadedDb,
        parent: &Header,
        next_fork: B256,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        self.inner
            .submit_batch_with_db_at(raws, state, parent, next_fork, strategy)
    }

    /// Inserts a transaction checked by the host of a standalone pool.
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

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_evm_rules::{DEFAULT_BASE_FEE, tx::TX_AA_NATIVE_TYPE};
    use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::NZUsize;
    use futures::FutureExt as _;

    #[test]
    fn an_empty_pool_waits_only_until_admission_or_the_deadline() {
        deterministic::Runner::default().start(|context| async move {
            let pool = Mempool::new(MempoolConfig::default());
            let delay = Duration::from_secs(5);

            // A canceled proposal must not absorb a later notification.
            assert!(
                pool.wait_for_pending(&context, delay)
                    .now_or_never()
                    .is_none()
            );
            let mut next = Box::pin(pool.wait_for_pending(&context, delay));
            assert!(futures::poll!(&mut next).is_pending());

            // A published entry wakes the waiter before any clock advance.
            let tx = PoolTx {
                raw: Bytes::from_static(&[TX_AA_NATIVE_TYPE]),
                hash: B256::repeat_byte(1),
                sender: Address::ZERO,
                nonce_key: 0,
                nonce: 0,
                value: U256::ZERO,
                gas_limit: 21_000,
                max_fee_per_gas: 1,
                max_priority_fee_per_gas: 0,
                tx_type: TX_AA_NATIVE_TYPE,
                authorization_hint: None,
            };
            let hash = pool.insert_validated(tx).unwrap();
            assert!(next.now_or_never().is_some());
            assert!(
                pool.wait_for_pending(&context, delay)
                    .now_or_never()
                    .is_some()
            );

            // Empty proposals can still advance time without a new bid.
            pool.evict_hashes(&[hash]);
            assert!(
                pool.wait_for_pending(&context, Duration::ZERO)
                    .now_or_never()
                    .is_some()
            );
            let before = context.current();
            pool.wait_for_pending(&context, delay).await;
            assert!(context.current() >= before + delay);
        });
    }

    #[test]
    fn sharded_selection_keeps_fee_order_and_contiguous_rounds() {
        // Sender 1's high-fee tail must wait for other senders' first bids.
        // Sender 3 has a nonce gap. Sender 4 starts below the base fee.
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
                raw: Bytes::from(vec![TX_AA_NATIVE_TYPE; bytes]),
                hash: B256::repeat_byte(id),
                sender: Address::with_last_byte(lane),
                nonce_key: 0,
                nonce,
                value: U256::ZERO,
                gas_limit: 21_000,
                max_fee_per_gas: fee,
                max_priority_fee_per_gas: fee,
                tx_type: TX_AA_NATIVE_TYPE,
                authorization_hint: None,
            })
            .unwrap();
        }

        // A rejected head blocks the whole lane even if a successor would fit.
        let workers = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
        let select = |gas| {
            pool.select_after(
                &workers,
                &Ancestors::default(),
                BlockLimits::new(gas).unwrap(),
                10,
            )
            .0
            .into_iter()
            .map(|entry| entry.tx.hash[0])
            .collect::<Vec<_>>()
        };
        assert_eq!(select(210_000), [1, 2, 3, 5, 4]);
        assert_eq!(select(63_000), [1, 2, 3]);
        assert!(select(20_999).is_empty());
    }

    #[test]
    fn speculative_selection_keeps_other_forks_and_lanes_live() {
        // Only the first lane is consumed on the proposed branch.
        let pool = Mempool::new(MempoolConfig::default());
        let sender = Address::repeat_byte(42);
        for (lane, nonce, id) in [(1, 0, 1), (1, 1, 2), (2, 0, 3)] {
            pool.insert_validated(PoolTx {
                raw: Bytes::from_static(&[TX_AA_NATIVE_TYPE]),
                hash: B256::repeat_byte(id),
                sender,
                nonce_key: lane,
                nonce,
                value: U256::ZERO,
                gas_limit: 21_000,
                max_fee_per_gas: u128::from(DEFAULT_BASE_FEE),
                max_priority_fee_per_gas: 0,
                tx_type: TX_AA_NATIVE_TYPE,
                authorization_hint: None,
            })
            .unwrap();
        }

        // A different parent still sees the original head until it finalizes.
        let consumed = [((sender, 1), 1)];
        let ids =
            |entries: Vec<Arc<Queued>>| entries.iter().map(|e| e.tx.hash[0]).collect::<Vec<_>>();
        let mut ancestors = Ancestors {
            consumed: consumed.into_iter().collect(),
            ..Default::default()
        };
        let (after, _) = pool.select_after(
            &Sequential,
            &ancestors,
            BlockLimits::new(42_000).unwrap(),
            DEFAULT_BASE_FEE,
        );
        assert_eq!(ids(after), [2, 3]);
        ancestors.rejected.insert(B256::repeat_byte(2));
        let (eligible, _) = pool.select_after(
            &Sequential,
            &ancestors,
            BlockLimits::new(42_000).unwrap(),
            DEFAULT_BASE_FEE,
        );
        assert_eq!(ids(eligible), [3]);
        assert_eq!(
            ids(pool
                .select_after(
                    &Sequential,
                    &Ancestors::default(),
                    BlockLimits::new(42_000).unwrap(),
                    DEFAULT_BASE_FEE
                )
                .0),
            [1, 3]
        );
        pool.prune_nonces(&consumed);
        assert_eq!(
            ids(pool
                .select_after(
                    &Sequential,
                    &Ancestors::default(),
                    BlockLimits::new(42_000).unwrap(),
                    DEFAULT_BASE_FEE
                )
                .0),
            [2, 3]
        );
    }

    #[test]
    fn standalone_reservations_cover_the_wire_limits() {
        let pool = Mempool::new(MempoolConfig::default());
        let bid = |size, gas_limit| PoolTx {
            raw: Bytes::from(vec![TX_AA_NATIVE_TYPE; size]),
            hash: B256::repeat_byte(1),
            sender: Address::ZERO,
            nonce_key: 0,
            nonce: 0,
            value: U256::ZERO,
            gas_limit,
            max_fee_per_gas: 1,
            max_priority_fee_per_gas: 1,
            tx_type: TX_AA_NATIVE_TYPE,
            authorization_hint: None,
        };

        // Both minimums hold even when the host supplies the metadata.
        let limits = BlockLimits::new(BASE_GAS).unwrap();
        for tx in [bid(1, BASE_GAS - 1), bid(limits.body() + 1, BASE_GAS)] {
            let gas = tx.gas_limit;
            assert_eq!(
                pool.insert_validated(tx),
                Err(MempoolError::InvalidGasLimit(gas))
            );
        }
        assert_eq!(pool.status(), (0, 0));

        // The largest body covered by the minimum charge fits exactly once.
        let hash = pool.insert_validated(bid(limits.body(), BASE_GAS)).unwrap();
        let selected = pool.select_for_block(limits, 1);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].hash, hash);
    }

    #[test]
    fn smaller_fork_reports_oversized_heads_without_removing_them() {
        let pool = Mempool::new(MempoolConfig::default());
        let sender = Address::repeat_byte(9);
        for (nonce, gas_limit) in [(0, 65_000), (1, 21_000)] {
            let hash = B256::with_last_byte(nonce as u8 + 1);
            pool.insert_validated(PoolTx {
                raw: Bytes::from_static(&[TX_AA_NATIVE_TYPE]),
                hash,
                sender,
                nonce_key: 0,
                nonce,
                value: U256::ZERO,
                gas_limit,
                max_fee_per_gas: u128::from(DEFAULT_BASE_FEE),
                max_priority_fee_per_gas: 0,
                tx_type: TX_AA_NATIVE_TYPE,
                authorization_hint: None,
            })
            .unwrap();
        }
        let ancestors = Ancestors::default();
        let (small, oversized) = pool.select_after(
            &Sequential,
            &ancestors,
            BlockLimits::new(50_000).unwrap(),
            DEFAULT_BASE_FEE,
        );
        assert!(small.is_empty());
        assert_eq!(oversized, [B256::with_last_byte(1)]);

        let (large, oversized) = pool.select_after(
            &Sequential,
            &ancestors,
            BlockLimits::new(90_000).unwrap(),
            DEFAULT_BASE_FEE,
        );
        assert_eq!(large.iter().map(|e| e.tx.nonce).collect::<Vec<_>>(), [0, 1]);
        assert!(oversized.is_empty());

        // A bid too large for the remaining gas stays eligible. One
        // less gas charged by the prefix lets the same bid fit exactly.
        let refill = |charged| {
            let (entries, oversized) = pool.select_remaining(
                &Sequential,
                &ancestors,
                BlockLimits::new(90_000).unwrap(),
                DEFAULT_BASE_FEE,
                charged,
                &mut VecDeque::new(),
            );
            assert!(oversized.is_empty());
            entries.into_iter().map(|e| e.tx.nonce).collect::<Vec<_>>()
        };
        assert!(refill(25_001).is_empty());
        assert_eq!(refill(25_000), [0]);

        // The two limits total 86,000. Only the first fits in this batch.
        // Its refund makes the second affordable without another pool scan.
        let mut pending = VecDeque::new();
        let mut ancestors = ancestors;
        let next = |pending: &mut VecDeque<_>, ancestors: &Ancestors, charged| {
            let (entries, oversized) = pool.select_remaining(
                &Sequential,
                ancestors,
                BlockLimits::new(120_000).unwrap(),
                DEFAULT_BASE_FEE,
                charged,
                pending,
            );
            assert!(oversized.is_empty());
            entries.into_iter().map(|e| e.tx.nonce).collect::<Vec<_>>()
        };
        assert_eq!(next(&mut pending, &ancestors, 35_000), [0]);
        assert_eq!(pending.len(), 1);
        ancestors.consumed.insert((sender, 0), 1);

        // A later nonce arrives between the two batches. Once the ranked
        // suffix drains, the next scan starts at that nonce.
        pool.insert_validated(PoolTx {
            hash: B256::with_last_byte(3),
            nonce: 2,
            ..large[1].tx.as_ref().clone()
        })
        .unwrap();
        assert_eq!(next(&mut pending, &ancestors, 60_000), [1]);
        assert!(pending.is_empty());
        ancestors.consumed.insert((sender, 0), 2);
        assert_eq!(next(&mut pending, &ancestors, 81_000), [2]);
    }
}
