//! 3-QMDB authenticated state (`AccountsQmdb`, `StorageQmdb`, `CodeQmdb`), `evm2` database views,
//! and deduplicated `StateDiff` accumulation.

mod image;
pub(crate) mod preload;
mod staged;

use crate::types::{
    AccountDiff, AccountKey, AccountRecord, CodeBytes, CodeHashKey, MAX_CODE_SIZE, StateDiff,
    StorageSlotValue,
    state::{storage_db_key, storage_value_u256},
};
use ahash::{AHashMap, AHashSet, RandomState};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, keccak256, map::IndexMap};
use commonware_codec::RangeCfg;
use commonware_cryptography::keccak256;
use commonware_cryptography_keccak::Keccak256;
use commonware_evm_rules::{
    BASE_SYSTEM_ACCOUNTS, EIP2935_HISTORY_ADDRESS, EIP2935_HISTORY_BYTECODE, PolicyError,
    StateSnapshot,
};
use commonware_glue::stateful::{
    ExecutionError,
    db::{
        DatabaseSet, Reader, Single,
        qmdb::{BatchError, Merkleized},
    },
};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{Spawner, buffer::paged::CacheRef};
use commonware_storage::{
    Context as StorageContext, Error as _,
    journal::{
        authenticated::Config as MerkleConfig,
        contiguous::{fixed::Config as FixedLogConfig, variable::Config as VariableLogConfig},
    },
    merkle::mmr,
    qmdb::{Error as QmdbError, current::unordered::fixed::partitioned::p256, immutable::variable},
    translator::{FourCap, TwoCap},
};
use commonware_utils::{NZU64, NZUsize};
use evm2::{
    BlockStateAccumulator as EvmBlockStateAccumulator,
    bytecode::Bytecode,
    evm::{AccountInfo, DatabaseRef},
};
pub(crate) use image::Image;
pub(crate) use staged::{Commit, StagedState};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    future::Future,
    hash::Hash,
    num::NonZeroUsize,
    sync::Arc,
};

/// Partitioned `current::unordered::fixed` QMDB storing 72-byte [`AccountRecord`]s.
pub type AccountsQmdb<E, S> =
    p256::Db<mmr::Family, E, AccountKey, AccountRecord, Keccak256, FourCap, 32, S>;

/// Partitioned `current::unordered::fixed` QMDB storing 32-byte [`StorageSlotValue`]s keyed by
/// `Keccak256(address || slot_be)`.
pub type StorageQmdb<E, S> =
    p256::Db<mmr::Family, E, keccak256::Digest, StorageSlotValue, Keccak256, FourCap, 32, S>;

/// Append-only `immutable::variable` QMDB storing contract bytecodes and `0xefaa01` PQ key blobs.
///
/// The inactivity floor is never advanced (`Location::new(0)`), so all deployed bytecodes and
/// registered public keys remain permanently readable and verifiable.
pub type CodeQmdb<E, S> =
    variable::Db<mmr::Family, E, CodeHashKey, CodeBytes, Keccak256, TwoCap, S>;

/// 3-QMDB [`DatabaseSet`] managed by `glue::stateful::Stateful`.
pub type EvmDatabases<E, S> = (
    Single<AccountsQmdb<E, S>>,
    Single<StorageQmdb<E, S>>,
    Single<CodeQmdb<E, S>>,
);

/// Unmerkleized batch tuple for [`EvmDatabases`].
pub type EvmUnmerkleized<E, S> = <EvmDatabases<E, S> as DatabaseSet<E>>::Unmerkleized;

/// Merkleized batch tuple for [`EvmDatabases`].
pub type EvmMerkleized<E, S> = <EvmDatabases<E, S> as DatabaseSet<E>>::Merkleized;

/// Reader handle tuple for [`EvmDatabases`].
pub type EvmReaders<E, S> = <EvmDatabases<E, S> as DatabaseSet<E>>::Readers;

/// Builds the 3-QMDB configuration tuple for [`EvmDatabases`].
pub fn db_configs<E, S>(
    partition_prefix: &str,
    page_cache: CacheRef,
    strategy: S,
) -> <EvmDatabases<E, S> as DatabaseSet<E>>::Config
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    let io_buffer = NZUsize!(64 * 1024);
    let init_buffer = NZUsize!(1 << 20);
    let init_concurrency = NZUsize!(2);

    // Rolling a journal opens the next file and syncs its predecessor.
    // At 64 bytes or more per fixed operation a full file holds at least
    // 1 GiB. Code uses the same operation count with variable lengths.
    let items_per_blob = NZU64!(1 << 24);

    let accounts_cfg = p256::Config {
        merkle: MerkleConfig {
            partition: format!("{partition_prefix}-accounts-merkle"),
            replay_buffer: io_buffer,
            strategy: strategy.clone(),
            resident_height: Default::default(),
        },
        log: FixedLogConfig {
            partition: format!("{partition_prefix}-accounts-log"),
            items_per_blob,
            page_cache: page_cache.clone(),
            write_buffer: io_buffer,
            replay_buffer: io_buffer,
        },
        grafted_metadata_partition: format!("{partition_prefix}-accounts-grafted"),
        translator: FourCap,
        init_buffer,
        init_concurrency,
    };

    let storage_cfg = p256::Config {
        merkle: MerkleConfig {
            partition: format!("{partition_prefix}-storage-merkle"),
            replay_buffer: io_buffer,
            strategy: strategy.clone(),
            resident_height: Default::default(),
        },
        log: FixedLogConfig {
            partition: format!("{partition_prefix}-storage-log"),
            items_per_blob,
            page_cache: page_cache.clone(),
            write_buffer: io_buffer,
            replay_buffer: io_buffer,
        },
        grafted_metadata_partition: format!("{partition_prefix}-storage-grafted"),
        translator: FourCap,
        init_buffer,
        init_concurrency,
    };

    let code_cfg = variable::Config {
        merkle: MerkleConfig {
            partition: format!("{partition_prefix}-code-merkle"),
            replay_buffer: io_buffer,
            strategy,
            resident_height: Default::default(),
        },
        log: VariableLogConfig {
            partition: format!("{partition_prefix}-code-log"),
            items_per_section: items_per_blob,
            compression: None,
            codec_config: ((), ()),
            page_cache,
            write_buffer: io_buffer,
            replay_buffer: io_buffer,
        },
        translator: TwoCap,
        init_buffer,
        init_concurrency,
    };

    (accounts_cfg, storage_cfg, code_cfg)
}

/// Converts a `glue::stateful` [`BatchError`] into [`ExecutionError`], cleanly preserving
/// `StaleRead` / `StaleBatch` as [`ExecutionError::Stale`] rather than panicking.
pub fn map_batch_err(err: BatchError<mmr::Family>) -> ExecutionError {
    match err {
        BatchError::Closed(_) => ExecutionError::Closed,
        BatchError::Database(QmdbError::StaleRead | QmdbError::StaleBatch) => ExecutionError::Stale,
        other => ExecutionError::from(other),
    }
}

/// Async read-only [`StateSnapshot`] backed by a `glue::stateful` `StorageQmdb` [`Reader`].
pub struct QmdbStateSnapshot<E, S>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    storage: Reader<StorageQmdb<E, S>>,
}

impl<E, S> Clone for QmdbStateSnapshot<E, S>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    fn clone(&self) -> Self {
        Self {
            storage: self.storage.clone(),
        }
    }
}

impl<E, S> QmdbStateSnapshot<E, S>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    /// Wraps a `StorageQmdb` reader handle.
    pub const fn new(storage: Reader<StorageQmdb<E, S>>) -> Self {
        Self { storage }
    }
}

impl<E, S> StateSnapshot for QmdbStateSnapshot<E, S>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    fn storage(
        &self,
        address: Address,
        slot: U256,
    ) -> impl Future<Output = Result<U256, PolicyError>> + Send {
        let storage = self.storage.clone();
        async move {
            let key = storage_db_key(address, slot);
            let guard = storage.read().await.map_err(|_| PolicyError::Closed)?;
            let val = guard.get(&key).await.map_err(|e| {
                if e.is_closed_or_aborted() {
                    PolicyError::Closed
                } else {
                    PolicyError::State(Box::new(e))
                }
            })?;
            Ok(val.as_ref().map_or(U256::ZERO, storage_value_u256))
        }
    }
}

/// A boundary certifies the state after all its transactions. Reading the
/// applied database alone would omit registrations in the boundary itself.
pub(crate) struct BoundarySnapshot<'a, E: StorageContext + Spawner, S: Strategy>(
    pub &'a Merkleized<StorageQmdb<E, S>>,
);

impl<E: StorageContext + Spawner, S: Strategy> StateSnapshot for BoundarySnapshot<'_, E, S> {
    async fn storage(&self, address: Address, slot: U256) -> Result<U256, PolicyError> {
        let value =
            self.0.get(&storage_db_key(address, slot)).await.map_err(
                |err| match map_batch_err(err) {
                    ExecutionError::Closed => PolicyError::Closed,
                    ExecutionError::Stale => PolicyError::Stale,
                    ExecutionError::Fatal(cause) => PolicyError::State(cause),
                    other => PolicyError::State(Box::new(other)),
                },
            )?;
        Ok(value.as_ref().map_or(U256::ZERO, storage_value_u256))
    }
}

/// Read policy storage from the same allocation that the genesis block commits to.
pub struct GenesisSnapshot<'a>(pub &'a BTreeMap<Address, GenesisAccount>);

impl StateSnapshot for GenesisSnapshot<'_> {
    async fn storage(&self, address: Address, slot: U256) -> Result<U256, PolicyError> {
        Ok(self
            .0
            .get(&address)
            .and_then(|a| a.storage.get(&slot))
            .copied()
            .unwrap_or_default())
    }
}

/// An account in the initial state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenesisAccount {
    /// Initial account nonce.
    pub nonce: u64,
    /// Initial native balance in wei.
    pub balance: U256,
    /// Initial contract bytecode (empty for EOAs).
    pub code: Bytes,
    /// Initial storage slot overrides.
    pub storage: BTreeMap<U256, U256>,
}

/// Commits the chain ID and ordered initial allocation. The genesis state root
/// binds this commitment to the first epoch's rules.
pub fn compute_genesis_alloc_commitment(
    chain_id: u64,
    alloc: &BTreeMap<Address, GenesisAccount>,
) -> B256 {
    let mut buf = Vec::from(&b"_COMMONWARE_EVM_GENESIS_ALLOC_V4"[..]);
    buf.extend_from_slice(&chain_id.to_be_bytes());
    for (&addr, g) in alloc {
        buf.extend_from_slice(addr.as_slice());
        buf.extend_from_slice(&g.nonce.to_be_bytes());
        buf.extend_from_slice(&g.balance.to_be_bytes::<32>());
        buf.extend_from_slice(&(g.code.len() as u64).to_be_bytes());
        buf.extend_from_slice(&g.code);
        buf.extend_from_slice(&(g.storage.len() as u64).to_be_bytes());
        for (&slot, &val) in &g.storage {
            buf.extend_from_slice(&slot.to_be_bytes::<32>());
            buf.extend_from_slice(&val.to_be_bytes::<32>());
        }
    }
    keccak256(&buf)
}

/// Populates any missing heights in the 256-block `BLOCKHASH` window (`height.saturating_sub(256)..height`)
/// from the persisted EIP-2935 history ring in `StorageQmdb` in one batched `get_many` call.
///
/// This gives freshly restarted validators the same history as live peers.
pub async fn preload_recent_block_hashes_from_ring<E, S>(
    batches: &EvmUnmerkleized<E, S>,
    height: u64,
    block_hashes: &mut AHashMap<u64, B256>,
) -> Result<(), ExecutionError>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    if height <= 1 {
        return Ok(());
    }
    let start = height.saturating_sub(256);
    let missing: Vec<u64> = (start..height)
        .filter(|n| !block_hashes.contains_key(n))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let (_, stor_batch, _) = batches;
    let skeys: Vec<keccak256::Digest> = missing
        .iter()
        .map(|&n| storage_db_key(EIP2935_HISTORY_ADDRESS, U256::from(n % 8191)))
        .collect();
    let svals = stor_batch.get_many(&skeys).await.map_err(map_batch_err)?;
    for (num, maybe_val) in missing.into_iter().zip(svals) {
        let word = maybe_val.as_ref().map_or(U256::ZERO, storage_value_u256);
        block_hashes.insert(num, B256::from(word.to_be_bytes::<32>()));
    }
    Ok(())
}

/// Combine user allocations with the EIP-2935 contract and policy state.
/// A nonzero nonce keeps each system account's storage alive under EIP-161.
pub fn build_genesis_alloc(
    user_alloc: &BTreeMap<Address, GenesisAccount>,
    policy_system_accounts: &[Address],
    policy_storage: &[(Address, U256, U256)],
) -> BTreeMap<Address, GenesisAccount> {
    let mut alloc = user_alloc.clone();

    // 1. Deploy EIP-2935 history storage contract.
    let hist = alloc.entry(EIP2935_HISTORY_ADDRESS).or_default();
    if hist.nonce == 0 {
        hist.nonce = 1;
    }
    hist.code = EIP2935_HISTORY_BYTECODE;

    // 2. Ensure all system precompile accounts have nonce >= 1.
    for &addr in BASE_SYSTEM_ACCOUNTS
        .iter()
        .chain(policy_system_accounts.iter())
    {
        let entry = alloc.entry(addr).or_default();
        if entry.nonce == 0 {
            entry.nonce = 1;
        }
    }

    // 3. Install staking policy genesis storage slots.
    for &(addr, slot, value) in policy_storage {
        let entry = alloc.entry(addr).or_default();
        if entry.nonce == 0 {
            entry.nonce = 1;
        }
        if !value.is_zero() {
            entry.storage.insert(slot, value);
        }
    }

    alloc
}

/// In-memory pre-warmed state snapshot implementing `evm2::evm::DatabaseRef`.
///
/// When `complete` is `false`, any lookup missing from the cache is recorded in `misses` so the
/// executor can expand the staged read set before retrying the transaction.
#[derive(Clone, Debug, Default)]
pub struct PreloadedDb {
    /// Loaded accounts (`None` = confirmed absent).
    pub accounts: IndexMap<Address, Option<AccountRecord>, RandomState>,
    /// Loaded storage slots (present key = confirmed loaded).
    pub storage: IndexMap<(Address, U256), U256, RandomState>,
    /// Accounts whose entire storage was wiped by an applied diff (so absent slots are known zero).
    pub cleared_storage: AHashSet<Address>,
    /// Loaded bytecodes / PQ key blobs keyed by Keccak-256 hash.
    pub codes: AHashMap<B256, Bytecode>,
    /// Recent block hashes (last 256 blocks) for `BLOCKHASH`.
    pub block_hashes: AHashMap<u64, B256>,
    /// If `true`, absent entries are guaranteed absent in underlying state (e.g. genesis block 1).
    pub complete: bool,
    /// Missed keys recorded during a speculative EVM pass.
    pub misses: Arc<commonware_utils::sync::Mutex<StateMisses>>,
}

/// Keys read by `evm2` that were not yet loaded into [`PreloadedDb`].
#[derive(Clone, Debug, Default)]
pub struct StateMisses {
    /// Account addresses not yet loaded from `AccountsQmdb`.
    pub accounts: BTreeSet<Address>,
    /// `(address, slot)` pairs not yet loaded from `StorageQmdb`.
    pub storage: BTreeSet<(Address, U256)>,
    /// Code hashes not yet loaded from `CodeQmdb`.
    pub codes: BTreeSet<B256>,
}

impl StateMisses {
    /// Returns `true` when no keys were missed.
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.storage.is_empty() && self.codes.is_empty()
    }
}

impl PreloadedDb {
    /// Reserve half the decoded state budget for storage keys and values.
    /// Leave the other half for accounts and code. The split is an
    /// allocation hint. Only the total retained bytes limit the cache.
    pub fn reserve_storage(&mut self, budget: usize) {
        let slots = budget / 2 / size_of::<((Address, U256), U256)>();
        let additional = slots.saturating_sub(self.storage.len());

        // A large configured ceiling need not fit in a single allocation.
        // The table can still grow incrementally as values arrive.
        let _ = self.storage.try_reserve_exact(additional);
    }

    /// Constructs a complete in-memory [`PreloadedDb`] seeded directly from a genesis allocation.
    pub fn from_genesis_alloc(
        alloc: &BTreeMap<Address, GenesisAccount>,
        block_hashes: AHashMap<u64, B256>,
    ) -> Self {
        let mut db = Self {
            block_hashes,
            complete: true,
            ..Self::default()
        };
        for (&addr, g) in alloc {
            let code_hash = if g.code.is_empty() {
                KECCAK256_EMPTY
            } else {
                let h = keccak256(&g.code);
                db.insert_code(h, g.code.clone());
                h
            };
            let rec = AccountRecord {
                nonce: g.nonce,
                balance: g.balance,
                code_hash,
            };
            if !rec.is_empty() || !g.storage.is_empty() {
                db.insert_account(addr, Some(rec));
                for (&slot, &val) in &g.storage {
                    if !val.is_zero() {
                        db.insert_storage(addr, slot, val);
                    }
                }
            }
        }
        db
    }

    /// Returns a cloned snapshot with an isolated, empty miss tracker so callers can apply
    /// post-transaction diffs without mutating or clearing the parent snapshot's recorded misses.
    pub fn clone_isolated(&self) -> Self {
        Self {
            accounts: self.accounts.clone(),
            storage: self.storage.clone(),
            cleared_storage: self.cleared_storage.clone(),
            codes: self.codes.clone(),
            block_hashes: self.block_hashes.clone(),
            complete: self.complete,
            misses: Arc::new(commonware_utils::sync::Mutex::new(StateMisses::default())),
        }
    }

    /// Takes and clears any recorded misses from the last execution pass.
    pub fn take_misses(&self) -> StateMisses {
        std::mem::take(&mut *self.misses.lock())
    }

    /// Inserts an account record into the snapshot.
    pub fn insert_account(&mut self, addr: Address, rec: Option<AccountRecord>) {
        self.accounts.insert(addr, rec);
    }

    /// Inserts a storage slot value into the snapshot.
    pub fn insert_storage(&mut self, addr: Address, slot: U256, value: U256) {
        self.storage.insert((addr, slot), value);
    }

    /// Cache bytecode or a key blob by its Keccak-256 hash. Empty bytes
    /// record an absent hash until a deployment supplies its contents.
    pub fn insert_code(&mut self, hash: B256, raw: Bytes) {
        self.cache_code(hash, || Bytecode::new_legacy(raw));
    }

    // A deployment can fill a cached miss. Once present, the same hash
    // reuses the decoded code and its jump table without growing the cache.
    fn cache_code(&mut self, hash: B256, load: impl FnOnce() -> Bytecode) -> usize {
        let code = self.codes.entry(hash).or_default();
        if !code.is_empty() {
            return 0;
        }
        *code = load();
        code.len()
    }

    /// Advances an in-memory snapshot by one block.
    pub fn apply_diff(&mut self, diff: &StateDiff) {
        self.apply_diff_with_strategy(diff, &Sequential);
    }

    /// Advances a snapshot using the supplied workers to locate existing keys.
    pub fn apply_diff_with_strategy(&mut self, diff: &StateDiff, strategy: &impl Strategy) {
        // A recreated account can write new values after a storage wipe.
        let cleared = diff
            .cleared_storage
            .iter()
            .copied()
            .chain(
                diff.accounts
                    .iter()
                    .filter(|a| !a.exists)
                    .map(|a| a.address),
            )
            .collect::<AHashSet<_>>();
        if !cleared.is_empty() {
            self.storage.retain(|(addr, _), _| !cleared.contains(addr));
            if !self.complete {
                self.cleared_storage.extend(cleared);
            }
        }

        // A partial snapshot needs explicit zeroes to distinguish loaded
        // slots from missing reads. Compact a complete view only after the
        // last positional update, since removal can move another slot.
        self.apply_values(diff, strategy, AccountDiff::record);
        if self.complete {
            for s in diff.storage.iter().filter(|s| s.value.is_zero()) {
                let key = (s.address, s.slot);
                if self.storage.get(&key).is_some_and(U256::is_zero) {
                    self.storage.swap_remove(&key);
                }
            }
        }
        for code in &diff.code {
            self.insert_code(code.hash, code.code.clone());
        }
    }

    fn apply_values(
        &mut self,
        diff: &StateDiff,
        strategy: &impl Strategy,
        record: impl Fn(&AccountDiff) -> Option<AccountRecord> + Sync,
    ) {
        strategy.join(
            || {
                update_entries(
                    &mut self.accounts,
                    &diff.accounts,
                    strategy,
                    |a| a.address,
                    &record,
                )
            },
            || {
                update_entries(
                    &mut self.storage,
                    &diff.storage,
                    strategy,
                    |s| (s.address, s.slot),
                    |s| s.value,
                )
            },
        );
    }

    pub(crate) fn account_record(&self, address: &Address) -> Option<AccountRecord> {
        self.accounts.get(address).copied().unwrap_or_else(|| {
            if !self.complete {
                self.misses.lock().accounts.insert(*address);
            }
            None
        })
    }

    // The outer option distinguishes a missing read from a known empty value.
    pub(crate) fn loaded_account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.accounts
            .get(address)
            .map(|record| record.map(|r| r.to_account_info()))
            .or(self.complete.then_some(None))
    }

    pub(crate) fn loaded_code(&self, hash: &B256) -> Option<Bytecode> {
        if *hash == KECCAK256_EMPTY || *hash == B256::ZERO {
            return Some(Bytecode::default());
        }
        self.codes
            .get(hash)
            .cloned()
            .or_else(|| self.complete.then(Bytecode::default))
    }

    pub(crate) fn loaded_storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        self.storage.get(&(*address, *slot)).copied().or_else(|| {
            (self.complete || self.cleared_storage.contains(address)).then_some(U256::ZERO)
        })
    }
}

// Parallel lookups use one immutable map. Insertion appends to an
// IndexMap, so existing positions remain valid until the last update.
//
//   before       A   B   C
//   changes      C=3   D=4   A=1
//   positions      2     -     0
//   after        A   B   C   D
fn update_entries<K: Hash + Eq + Send + Sync, V: Send + Sync, T: Sync>(
    map: &mut IndexMap<K, V, RandomState>,
    changes: &[T],
    strategy: &impl Strategy,
    key: impl Fn(&T) -> K + Sync,
    value: impl Fn(&T) -> V + Sync,
) {
    strategy.run_batches(changes.len(), NonZeroUsize::MIN, 1, |batches| {
        if batches.is_whole() {
            for change in changes {
                map.insert(key(change), value(change));
            }
            return;
        }

        // Finish every lookup before mutating the table.
        let positions = batches.map_collect_vec(
            |ranges| ranges,
            |range| {
                changes[range]
                    .iter()
                    .map(|c| map.get_index_of(&key(c)))
                    .collect::<Vec<_>>()
            },
        );
        for (change, index) in changes.iter().zip(positions.into_iter().flatten()) {
            let v = value(change);
            if let Some(index) = index {
                *map.get_index_mut(index)
                    .expect("append preserves positions")
                    .1 = v;
            } else {
                map.insert(key(change), v);
            }
        }
    });
}

impl DatabaseRef for PreloadedDb {
    type Error = Infallible;

    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        Ok(self.account_record(address).map(|a| a.to_account_info()))
    }

    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        Ok(self.loaded_code(code_hash).unwrap_or_else(|| {
            self.misses.lock().codes.insert(*code_hash);
            Bytecode::default()
        }))
    }

    fn get_storage(&self, address: &Address, index: &U256) -> Result<U256, Self::Error> {
        Ok(self.loaded_storage(address, index).unwrap_or_else(|| {
            self.misses.lock().storage.insert((*address, *index));
            U256::ZERO
        }))
    }

    fn get_block_hash(&self, number: &U256) -> Result<B256, Self::Error> {
        let num = number.to::<u64>();
        if let Some(&hash) = self.block_hashes.get(&num) {
            return Ok(hash);
        }
        // Fallback to the EIP-2935 historical block hash ring buffer (`slot = num % 8191`) so
        // `BLOCKHASH` remains deterministic immediately after restart or state sync.
        let slot = U256::from(num % 8191);
        let word = self.get_storage(&EIP2935_HISTORY_ADDRESS, &slot)?;
        Ok(B256::from(word.to_be_bytes::<32>()))
    }
}

/// Merges a genesis allocation with block-1's execution [`StateDiff`] into a single canonical,
/// deduplicated [`StateDiff`] so block 1 commits atomically in one 3-QMDB batch.
pub fn merge_genesis_and_diff(
    alloc: &BTreeMap<Address, GenesisAccount>,
    diff: &StateDiff,
) -> StateDiff {
    let mut accounts: BTreeMap<Address, Option<AccountRecord>> = BTreeMap::new();
    let mut storage: BTreeMap<(Address, U256), U256> = BTreeMap::new();
    let mut code: BTreeMap<B256, Bytes> = BTreeMap::new();
    let mut cleared_storage: BTreeSet<Address> = BTreeSet::new();

    for (&addr, g) in alloc {
        let code_hash = if g.code.is_empty() {
            KECCAK256_EMPTY
        } else {
            let h = keccak256(&g.code);
            code.entry(h).or_insert_with(|| g.code.clone());
            h
        };
        let rec = AccountRecord {
            nonce: g.nonce,
            balance: g.balance,
            code_hash,
        };
        if !rec.is_empty() || !g.storage.is_empty() {
            accounts.insert(addr, Some(rec));
            for (&slot, &val) in &g.storage {
                if !val.is_zero() {
                    storage.insert((addr, slot), val);
                }
            }
        }
    }

    for &cleared in &diff.cleared_storage {
        cleared_storage.insert(cleared);
        storage.retain(|(addr, _), _| *addr != cleared);
    }
    for acc in &diff.accounts {
        if acc.exists {
            accounts.insert(
                acc.address,
                Some(AccountRecord {
                    nonce: acc.nonce,
                    balance: acc.balance,
                    code_hash: acc.code_hash,
                }),
            );
        } else {
            accounts.insert(acc.address, None);
        }
    }
    for slot in &diff.storage {
        storage.insert((slot.address, slot.slot), slot.value);
    }
    for c in &diff.code {
        code.entry(c.hash).or_insert_with(|| c.code.clone());
    }

    StateDiff::from_maps(accounts, storage, code, cleared_storage)
}

/// Converts an `evm2` [`EvmBlockStateAccumulator`] plus any transaction-emitted `CodeQmdb` key
/// blobs into a canonical, strictly deduplicated [`StateDiff`].
pub fn state_diff_from_accumulator(
    acc: &EvmBlockStateAccumulator,
    extra_code: &[(B256, Bytes)],
) -> StateDiff {
    // evm2 already deduplicates the block and exposes both key sets in
    // canonical order. Preserve this order without building a second index.
    let mut code = BTreeMap::new();
    let mut cleared_storage: BTreeSet<_> = acc.storage_wipes().collect();
    let mut deleted = AHashSet::new();
    let accounts = acc
        .accounts_sorted()
        .into_iter()
        .map(|(address, delta)| {
            let record = delta
                .current
                .as_ref()
                .filter(|info| !info.is_empty())
                .map(|info| {
                    if let Some(bc) = &info.code {
                        let raw = bc.original_bytes();
                        if !raw.is_empty() {
                            code.entry(info.code_hash).or_insert(raw);
                        }
                    }
                    AccountRecord {
                        nonce: info.nonce,
                        balance: info.balance,
                        code_hash: info.code_hash,
                    }
                });
            if record.is_none() {
                cleared_storage.insert(address);
                deleted.insert(address);
            }
            (address, record)
        })
        .collect::<Vec<_>>();

    // An account recreated after a wipe keeps its new slots. Only a final
    // deletion suppresses all nonzero writes to the address.
    let storage = acc.storage_sorted().into_iter().map(|(key, delta)| {
        let address = key.address();
        let value = if deleted.contains(&address) {
            U256::ZERO
        } else {
            delta.current
        };
        ((address, key.key()), value)
    });

    // Include contract creations and any surviving key deposits.
    for (&hash, bc) in acc.code() {
        let raw = bc.original_bytes();
        if hash != KECCAK256_EMPTY && !raw.is_empty() {
            code.entry(hash).or_insert(raw);
        }
    }

    for (hash, blob) in extra_code {
        if *hash != KECCAK256_EMPTY && !blob.is_empty() {
            code.entry(*hash).or_insert_with(|| blob.clone());
        }
    }

    StateDiff::from_sorted(accounts, storage, code, cleared_storage)
}

/// Codec config helper for `CodeQmdb` variable-length operations.
pub const fn code_op_codec_config() -> ((), ()) {
    ((), ())
}

/// Maximum encoded size of a single `CodeQmdb` value (`MAX_CODE_SIZE` + length prefix).
pub const fn max_code_op_bytes() -> NonZeroUsize {
    NZUsize!(MAX_CODE_SIZE + 128)
}

/// Helper to construct a `RangeCfg` for variable-length code decoding.
pub fn code_range_cfg() -> RangeCfg<usize> {
    RangeCfg::from(..=MAX_CODE_SIZE)
}
