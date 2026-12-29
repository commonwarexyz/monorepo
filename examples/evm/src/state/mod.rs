//! 3-QMDB authenticated state (`AccountsQmdb`, `StorageQmdb`, `CodeQmdb`), `evm2` database views,
//! and deduplicated `StateDiff` accumulation.

use crate::types::{
    AccountKey, AccountRecord, CodeBytes, CodeHashKey, MAX_CODE_SIZE, StateDiff, StorageSlotValue,
    state::{account_key, code_hash_key, storage_db_key, storage_slot_value, storage_value_u256},
};
use ahash::{AHashMap, AHashSet};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use commonware_codec::RangeCfg;
use commonware_cryptography::blake3;
use commonware_evm_rules::{
    BASE_SYSTEM_ACCOUNTS, EIP2935_HISTORY_ADDRESS, EIP2935_HISTORY_BYTECODE, EoaPolicy,
    PolicyError, StateSnapshot,
};
use commonware_glue::stateful::{
    ExecutionError,
    db::{DatabaseSet, Reader, Single, Unmerkleized as GlueUnmerkleized, qmdb::BatchError},
};
use commonware_parallel::Strategy;
use commonware_runtime::{Spawner, buffer::paged::CacheRef};
use commonware_storage::{
    Context as StorageContext,
    journal::{
        authenticated::Config as MerkleConfig,
        contiguous::{fixed::Config as FixedLogConfig, variable::Config as VariableLogConfig},
    },
    merkle::mmr,
    qmdb::{
        Error as QmdbError,
        current::{batch::Slot, unordered::fixed::partitioned::p256},
        immutable::variable,
    },
    translator::TwoCap,
};
use commonware_utils::{NZU64, NZUsize};
use evm2::{
    BlockStateAccumulator as EvmBlockStateAccumulator,
    bytecode::Bytecode,
    evm::{AccountInfo, DatabaseRef},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    future::Future,
    num::NonZeroUsize,
    sync::Arc,
};

/// Partitioned `current::unordered::fixed` QMDB storing 72-byte [`AccountRecord`]s.
pub type AccountsQmdb<E, S> =
    p256::Db<mmr::Family, E, AccountKey, AccountRecord, blake3::Blake3, TwoCap, 32, S>;

/// Partitioned `current::unordered::fixed` QMDB storing 32-byte [`StorageSlotValue`]s keyed by
/// `Blake3(address || slot_be)`.
pub type StorageQmdb<E, S> =
    p256::Db<mmr::Family, E, blake3::Digest, StorageSlotValue, blake3::Blake3, TwoCap, 32, S>;

/// Append-only `immutable::variable` QMDB storing contract bytecodes and `0xefaa01` PQ key blobs.
///
/// The inactivity floor is never advanced (`Location::new(0)`), so all deployed bytecodes and
/// registered public keys remain permanently readable and verifiable.
pub type CodeQmdb<E, S> =
    variable::Db<mmr::Family, E, CodeHashKey, CodeBytes, blake3::Blake3, TwoCap, S>;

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

    let accounts_cfg = p256::Config {
        merkle: MerkleConfig {
            partition: format!("{partition_prefix}-accounts-merkle"),
            replay_buffer: io_buffer,
            strategy: strategy.clone(),
            resident_height: Default::default(),
        },
        log: FixedLogConfig {
            partition: format!("{partition_prefix}-accounts-log"),
            items_per_blob: NZU64!(100_000),
            page_cache: page_cache.clone(),
            write_buffer: io_buffer,
            replay_buffer: io_buffer,
        },
        grafted_metadata_partition: format!("{partition_prefix}-accounts-grafted"),
        translator: TwoCap,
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
            items_per_blob: NZU64!(100_000),
            page_cache: page_cache.clone(),
            write_buffer: io_buffer,
            replay_buffer: io_buffer,
        },
        grafted_metadata_partition: format!("{partition_prefix}-storage-grafted"),
        translator: TwoCap,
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
            items_per_section: NZU64!(16_384),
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
            let guard = storage
                .read()
                .await
                .map_err(|e| PolicyError::State(e.to_string()))?;
            let val = guard
                .get(&key)
                .await
                .map_err(|e| PolicyError::State(e.to_string()))?;
            Ok(val.as_ref().map_or(U256::ZERO, storage_value_u256))
        }
    }
}

/// Genesis account allocation entry (mirrors `exoware-evm` `GenesisAccount`).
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

/// Computes a canonical 32-byte commitment over `(chain_id, eoa_policy, genesis_alloc)` so
/// genesis block hashes commit uniquely to the initialized allocation and EOA policy while
/// remaining independent of any single validator's local proposal fee recipient.
pub fn compute_genesis_alloc_commitment(
    chain_id: u64,
    eoa_policy: EoaPolicy,
    alloc: &BTreeMap<Address, GenesisAccount>,
) -> B256 {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"_COMMONWARE_EVM_GENESIS_ALLOC_V1");
    buf.extend_from_slice(&chain_id.to_be_bytes());
    buf.extend_from_slice(&eoa_policy.encode_commitment_bytes());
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
/// Ensures `BLOCKHASH` resolution is identical across warm and freshly restarted nodes without
/// triggering untracked BAL misses on cold followers.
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
    let skeys: Vec<blake3::Digest> = missing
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

/// Builds the complete genesis allocation including:
/// - Canonical EIP-2935 history storage contract (`nonce = 1` + runtime bytecode)
/// - Base system accounts (`0x200`, `0x201`) and policy system accounts initialized with `nonce = 1`
///   so neither EIP-161 nor `exoware-evm` `ACCOUNT_CLEAR` ever wipes precompile storage
/// - Staking policy genesis storage entries
/// - Caller-supplied user genesis accounts.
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
/// async execution loop can batch-fetch all missed keys via QMDB `get_many` without ever blocking
/// a runtime thread.
#[derive(Clone, Debug, Default)]
pub struct PreloadedDb {
    /// Loaded accounts (`None` = confirmed absent).
    pub accounts: AHashMap<Address, Option<AccountRecord>>,
    /// Loaded storage slots (present key = confirmed loaded).
    pub storage: AHashMap<(Address, U256), U256>,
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

    /// Decodes raw bytes from `CodeQmdb` into an `evm2` [`Bytecode`], preserving EIP-7702
    /// delegation designators (`0xef0100 || 20B target`) while safely wrapping `0xefaa01` PQ key
    /// blobs and regular contract bytecode via `Bytecode::new_legacy`.
    fn decode_stored_code(raw: Bytes) -> Bytecode {
        if raw.len() == 23 && raw[..3] == [0xef, 0x01, 0x00] {
            Bytecode::new_eip7702(Address::from_slice(&raw[3..23]))
        } else {
            Bytecode::new_legacy(raw)
        }
    }

    /// Inserts bytecode or a `0xefaa01` PQ key blob into the snapshot.
    pub fn insert_code(&mut self, hash: B256, raw: Bytes) {
        self.codes.insert(hash, Self::decode_stored_code(raw));
    }

    /// Applies a [`StateDiff`] in-place to advance an in-memory snapshot across blocks.
    pub fn apply_diff(&mut self, diff: &StateDiff) {
        for &cleared in &diff.cleared_storage {
            self.storage.retain(|(addr, _), _| *addr != cleared);
            if !self.complete {
                self.cleared_storage.insert(cleared);
            }
        }
        for acc in &diff.accounts {
            if acc.exists {
                self.accounts.insert(
                    acc.address,
                    Some(AccountRecord {
                        nonce: acc.nonce,
                        balance: acc.balance,
                        code_hash: acc.code_hash,
                    }),
                );
            } else {
                self.accounts.insert(acc.address, None);
                self.storage.retain(|(addr, _), _| *addr != acc.address);
                if !self.complete {
                    self.cleared_storage.insert(acc.address);
                }
            }
        }
        for slot in &diff.storage {
            if slot.value.is_zero() {
                if self.complete {
                    self.storage.remove(&(slot.address, slot.slot));
                } else {
                    // Keep the zeroed slot marked as loaded so incomplete (`complete == false`)
                    // snapshots do not misreport subsequent reads of the slot as cache misses.
                    self.storage.insert((slot.address, slot.slot), U256::ZERO);
                }
            } else {
                self.storage.insert((slot.address, slot.slot), slot.value);
            }
        }
        for code in &diff.code {
            self.codes
                .insert(code.hash, Self::decode_stored_code(code.code.clone()));
        }
    }
}

impl DatabaseRef for PreloadedDb {
    type Error = Infallible;

    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        if let Some(opt) = self.accounts.get(address) {
            return Ok(opt.map(|rec| rec.to_account_info()));
        }
        if !self.complete {
            self.misses.lock().accounts.insert(*address);
        }
        Ok(None)
    }

    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        if *code_hash == KECCAK256_EMPTY || *code_hash == B256::ZERO {
            return Ok(Bytecode::default());
        }
        if let Some(bc) = self.codes.get(code_hash) {
            return Ok(bc.clone());
        }
        if !self.complete {
            self.misses.lock().codes.insert(*code_hash);
        }
        Ok(Bytecode::default())
    }

    fn get_storage(&self, address: &Address, index: &U256) -> Result<U256, Self::Error> {
        if let Some(&val) = self.storage.get(&(*address, *index)) {
            return Ok(val);
        }
        if self.cleared_storage.contains(address) {
            return Ok(U256::ZERO);
        }
        if !self.complete {
            self.misses.lock().storage.insert((*address, *index));
        }
        Ok(U256::ZERO)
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
    let mut accounts = BTreeMap::new();
    let mut storage = BTreeMap::new();
    let mut code = BTreeMap::new();
    let mut cleared_storage = BTreeSet::new();

    for addr in acc.storage_wipes_sorted() {
        cleared_storage.insert(addr);
    }

    for (address, delta) in acc.accounts_sorted() {
        match &delta.current {
            Some(info) => {
                let rec = AccountRecord {
                    nonce: info.nonce,
                    balance: info.balance,
                    code_hash: info.code_hash,
                };
                if rec.is_empty() {
                    accounts.insert(address, None);
                    cleared_storage.insert(address);
                } else {
                    if let Some(bc) = &info.code {
                        let raw = bc.original_bytes();
                        if !raw.is_empty() {
                            code.entry(info.code_hash).or_insert(raw);
                        }
                    }
                    accounts.insert(address, Some(rec));
                }
            }
            None => {
                accounts.insert(address, None);
                cleared_storage.insert(address);
            }
        }
    }

    for (key, delta) in acc.storage_sorted() {
        let addr = key.address();
        // If an account ends the block deleted (e.g., same-tx CREATE + SELFDESTRUCT under
        // EIP-6780), ensure no orphaned non-zero storage slot is written to `StorageQmdb`.
        let value = if matches!(accounts.get(&addr), Some(None)) {
            U256::ZERO
        } else {
            delta.current
        };
        storage.insert((addr, key.key()), value);
    }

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

    StateDiff::from_maps(accounts, storage, code, cleared_storage)
}

/// Commits a deduplicated [`StateDiff`] into the 3-QMDB batch tuple and merkleizes all three DBs.
///
/// Uses `CurrentStaged::merkleize(slots, unstaged)` so pre-staged and dynamically discovered
/// mutations commit cleanly in a single pass per database, propagating `StaleRead`/`StaleBatch`
/// as [`ExecutionError::Stale`].
pub async fn commit_diff_to_qmdb<E, S>(
    diff: &StateDiff,
    batches: EvmUnmerkleized<E, S>,
) -> Result<EvmMerkleized<E, S>, ExecutionError>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    let (acc_batch, stor_batch, mut code_batch) = batches;

    // 1. Accounts: stage modified keys and emit Put/Delete slots.
    let acc_keys: Vec<AccountKey> = diff
        .accounts
        .iter()
        .map(|a| account_key(a.address))
        .collect();
    let (acc_staged, _) = acc_batch.stage(&acc_keys).await.map_err(map_batch_err)?;
    let acc_slots: Vec<Slot<AccountRecord>> = diff
        .accounts
        .iter()
        .map(|a| {
            if a.exists {
                let rec = AccountRecord {
                    nonce: a.nonce,
                    balance: a.balance,
                    code_hash: a.code_hash,
                };
                if rec.is_empty() {
                    Slot::Delete
                } else {
                    Slot::Put(rec)
                }
            } else {
                Slot::Delete
            }
        })
        .collect();

    // 2. Storage: stage modified keys and emit Put/Delete slots.
    //    Under Osaka (EIP-6780 + EIP-161), `SELFDESTRUCT` can only destroy contracts created in
    //    the same transaction and empty accounts never hold committed slots, so `diff.cleared_storage`
    //    cannot refer to pre-existing committed `StorageQmdb` entries (while remaining populated
    //    in `StateDiff` for in-memory `PreloadedDb::apply_diff` snapshots and downstream indexers).
    let stor_keys: Vec<blake3::Digest> = diff
        .storage
        .iter()
        .map(|s| storage_db_key(s.address, s.slot))
        .collect();
    let (stor_staged, _) = stor_batch.stage(&stor_keys).await.map_err(map_batch_err)?;
    let stor_slots: Vec<Slot<StorageSlotValue>> = diff
        .storage
        .iter()
        .map(|s| {
            if s.value.is_zero() {
                Slot::Delete
            } else {
                Slot::Put(storage_slot_value(s.value))
            }
        })
        .collect();

    // 3. CodeQmdb: deduplicate against existing entries before appending (floor stays at 0).
    if !diff.code.is_empty() {
        let code_keys: Vec<CodeHashKey> = diff.code.iter().map(|c| code_hash_key(c.hash)).collect();
        let existing = code_batch
            .get_many(&code_keys)
            .await
            .map_err(map_batch_err)?;
        for (entry, maybe_existing) in diff.code.iter().zip(existing) {
            if maybe_existing.is_none() {
                let code_bytes = CodeBytes::new(entry.code.clone())
                    .map_err(|e| ExecutionError::Invalid(e.to_string()))?;
                code_batch = code_batch.set(code_hash_key(entry.hash), code_bytes);
            }
        }
    }

    let acc_m = acc_staged
        .merkleize(acc_slots, Vec::new())
        .await
        .map_err(map_batch_err)?;
    let stor_m = stor_staged
        .merkleize(stor_slots, Vec::new())
        .await
        .map_err(map_batch_err)?;
    let code_m = GlueUnmerkleized::merkleize(code_batch)
        .await
        .map_err(map_batch_err)?;

    Ok((acc_m, stor_m, code_m))
}

/// Loads `misses` from `batches` directly into `db` in a single batched round per QMDB.
pub async fn load_misses_into_db<E, S>(
    batches: &EvmUnmerkleized<E, S>,
    db: &mut PreloadedDb,
    misses: &StateMisses,
) -> Result<(), ExecutionError>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    let (acc_batch, stor_batch, code_batch) = batches;
    let mut code_hashes: BTreeSet<B256> = misses.codes.clone();

    if !misses.accounts.is_empty() {
        let addrs: Vec<Address> = misses.accounts.iter().copied().collect();
        let acc_keys: Vec<AccountKey> = addrs.iter().map(|&a| account_key(a)).collect();
        let acc_vals = acc_batch.get_many(&acc_keys).await.map_err(map_batch_err)?;
        for (addr, maybe_rec) in addrs.into_iter().zip(acc_vals) {
            if let Some(rec) = &maybe_rec
                && rec.code_hash != KECCAK256_EMPTY
                && rec.code_hash != B256::ZERO
                && !db.codes.contains_key(&rec.code_hash)
            {
                code_hashes.insert(rec.code_hash);
            }
            db.insert_account(addr, maybe_rec);
        }
    }

    if !misses.storage.is_empty() {
        let skeys_pairs: Vec<(Address, U256)> = misses.storage.iter().copied().collect();
        let skeys: Vec<blake3::Digest> = skeys_pairs
            .iter()
            .map(|&(a, s)| storage_db_key(a, s))
            .collect();
        let svals = stor_batch.get_many(&skeys).await.map_err(map_batch_err)?;
        for ((addr, slot), maybe_val) in skeys_pairs.into_iter().zip(svals) {
            let val = maybe_val.as_ref().map_or(U256::ZERO, storage_value_u256);
            db.insert_storage(addr, slot, val);
        }
    }

    if !code_hashes.is_empty() {
        let ckeys: Vec<CodeHashKey> = code_hashes.iter().map(|&h| code_hash_key(h)).collect();
        let cvals = code_batch.get_many(&ckeys).await.map_err(map_batch_err)?;
        for (hash, maybe_code) in code_hashes.into_iter().zip(cvals) {
            db.insert_code(hash, maybe_code.map_or_else(Bytes::new, |c| c.0));
        }
    }

    Ok(())
}

/// Loads a set of accounts, storage slots, and their bytecodes from `batches` into a
/// [`PreloadedDb`].
pub async fn preload_from_batches<E, S>(
    batches: &EvmUnmerkleized<E, S>,
    addresses: &[Address],
    storage_keys: &[(Address, U256)],
    extra_code_hashes: &[B256],
    block_hashes: AHashMap<u64, B256>,
) -> Result<PreloadedDb, ExecutionError>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    let mut db = PreloadedDb {
        block_hashes,
        ..PreloadedDb::default()
    };
    let misses = StateMisses {
        accounts: addresses.iter().copied().collect(),
        storage: storage_keys.iter().copied().collect(),
        codes: extra_code_hashes.iter().copied().collect(),
    };
    load_misses_into_db(batches, &mut db, &misses).await?;
    Ok(db)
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
