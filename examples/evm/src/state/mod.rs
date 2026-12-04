//! Three-QMDB state layer managed by `glue::stateful` with batch pre-warming.
//!
//! ```text
//!                     glue::stateful::DatabaseSet
//!   +---------------------------------------------------------------+
//!   | (Shared<AccountsQmdb>, Shared<StorageQmdb>, Shared<CodeQmdb>) |
//!   +---------------------------------------------------------------+
//!         |                        |                        |
//!         v                        v                        v
//!   Accounts (fixed cur)     Storage (fixed cur)      Bytecode (imm var)
//!   get_many (RO)            get_many (RO)            get_many (code_hashes)
//!   stage    (RW)            stage    (RW)            set      (new code)
//!         \                        |                        /
//!          +-----> PrewarmSnapshot (zero-I/O in-memory) <--+
//!                                  |
//!                       parallel evm2 scatter/gather
//!                                  |
//!                                  v
//!                              StateDiff
//!                                  |
//!          +-----------------------+-----------------------+
//!          v                       v                       v
//!   staged.merkleize        staged.merkleize        code.merkleize
//!   (Slot::Put/Delete/Keep) (Slot::Put/Delete/Keep) (deduped new code)
//! ```

pub mod db_view;

use crate::types::{
    AccountKey, AccountRecord, CodeBytes, CodeHashKey, IO_BUFFER_SIZE, MAX_PARTICIPANTS,
    StorageSlotValue, account_key, code_hash_key, storage_db_key, storage_slot_value,
    storage_value_to_u256,
};
use ahash::{AHashMap, AHashSet};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use commonware_cryptography::Hasher;
use commonware_glue::stateful::db::{
    Shared, Unmerkleized as UnmerkleizedTrait,
    current::CurrentStaged,
    qmdb::{Merkleized, Unmerkleized},
};
use commonware_parallel::Strategy;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_storage::{
    Context as StorageContext,
    journal::{
        authenticated::{Config as MerkleConfig, ResidentHeight},
        contiguous::{fixed::Config as FixedLogConfig, variable::Config as VariableLogConfig},
    },
    mmr,
    qmdb::{
        Error as QmdbError,
        any::unordered::fixed::Update as FixedUpdate,
        current::{batch::Slot, unordered::fixed as current_fixed},
        immutable::variable as immutable_variable,
    },
    translator::{FourCap, TwoCap},
};
use commonware_utils::{NZU64, NZUsize};
pub use db_view::{
    AccessListDbView, AccessViolationError, BlockAccessPlan, ChunkAccessListDbView,
    SeqAccessListDbView, ShardBucketRanges, TxAccessRights,
};
use evm2::{
    PendingState,
    bytecode::Bytecode,
    evm::{AccountChangeRef, StateChangeSink, StateChangeSource, StorageChange},
};
use futures::try_join;
use std::convert::Infallible;

/// Bitmap chunk size (in bytes) for `qmdb::current` databases.
pub const CURRENT_CHUNK_SIZE: usize = 32;

/// Accounts QMDB: fixed-size `qmdb::current::unordered::fixed::Db` using `FourCap`
/// (4.29B buckets) to avoid index bucket collisions at tens of thousands of active accounts.
pub type AccountsQmdb<E, H, S> =
    current_fixed::Db<mmr::Family, E, AccountKey, AccountRecord, H, FourCap, CURRENT_CHUNK_SIZE, S>;

/// Storage QMDB: fixed-size `qmdb::current::unordered::fixed::Db` keyed by
/// `H::hash(address || slot_be)` with `FourCap` for collision-free index lookups.
pub type StorageQmdb<E, H, S> = current_fixed::Db<
    mmr::Family,
    E,
    <H as Hasher>::Digest,
    StorageSlotValue,
    H,
    FourCap,
    CURRENT_CHUNK_SIZE,
    S,
>;

/// Contract bytecode QMDB: variable-size `qmdb::immutable::variable::Db`.
pub type CodeQmdb<E, H, S> =
    immutable_variable::Db<mmr::Family, E, CodeHashKey, CodeBytes, H, TwoCap, S>;

/// Three-QMDB `DatabaseSet` managed by `glue::stateful`.
pub type EvmDatabases<E, H, S> = (
    Shared<AccountsQmdb<E, H, S>>,
    Shared<StorageQmdb<E, H, S>>,
    Shared<CodeQmdb<E, H, S>>,
);

/// Unmerkleized batch tuple handed to `Application::propose` and `Application::process`.
pub type EvmUnmerkleized<E, H, S> = (
    Unmerkleized<AccountsQmdb<E, H, S>>,
    Unmerkleized<StorageQmdb<E, H, S>>,
    Unmerkleized<CodeQmdb<E, H, S>>,
);

/// Merkleized batch tuple returned by `Application::propose` and `Application::process`.
pub type EvmMerkleized<E, H, S> = (
    Merkleized<AccountsQmdb<E, H, S>>,
    Merkleized<StorageQmdb<E, H, S>>,
    Merkleized<CodeQmdb<E, H, S>>,
);

/// Tuple of QMDB configurations for all three databases.
pub type EvmDbConfigs<S> = (
    current_fixed::Config<FourCap, S>,
    current_fixed::Config<FourCap, S>,
    immutable_variable::Config<TwoCap, ((), ()), S>,
);

/// Builds QMDB configurations for all three databases under `prefix`.
pub fn db_configs<S>(prefix: &str, page_cache: CacheRef, strategy: S) -> EvmDbConfigs<S>
where
    S: Strategy,
{
    let resident_all =
        ResidentHeight::new(ResidentHeight::MAX).expect("max resident height is valid");
    let accounts = current_fixed::Config {
        merkle: MerkleConfig {
            partition: format!("{prefix}-accounts-mmr"),
            replay_buffer: IO_BUFFER_SIZE,
            strategy: strategy.clone(),
            resident_height: resident_all,
        },
        log: FixedLogConfig {
            partition: format!("{prefix}-accounts-log"),
            items_per_blob: NZU64!(1 << 20),
            page_cache: page_cache.clone(),
            write_buffer: NZUsize!(8 * 1024 * 1024),
            replay_buffer: IO_BUFFER_SIZE,
        },
        grafted_metadata_partition: format!("{prefix}-accounts-grafted"),
        translator: FourCap,
        init_cache: Some(NZUsize!(262_144)),
        init_buffer: NZUsize!(1 << 20),
        init_concurrency: NZUsize!(4),
    };

    let storage = current_fixed::Config {
        merkle: MerkleConfig {
            partition: format!("{prefix}-storage-mmr"),
            replay_buffer: IO_BUFFER_SIZE,
            strategy: strategy.clone(),
            resident_height: resident_all,
        },
        log: FixedLogConfig {
            partition: format!("{prefix}-storage-log"),
            items_per_blob: NZU64!(1 << 20),
            page_cache: page_cache.clone(),
            write_buffer: NZUsize!(8 * 1024 * 1024),
            replay_buffer: IO_BUFFER_SIZE,
        },
        grafted_metadata_partition: format!("{prefix}-storage-grafted"),
        translator: FourCap,
        init_cache: Some(NZUsize!(262_144)),
        init_buffer: NZUsize!(1 << 20),
        init_concurrency: NZUsize!(2),
    };

    let code = immutable_variable::Config {
        merkle: MerkleConfig {
            partition: format!("{prefix}-code-mmr"),
            replay_buffer: IO_BUFFER_SIZE,
            strategy,
            resident_height: Default::default(),
        },
        log: VariableLogConfig {
            partition: format!("{prefix}-code-log"),
            items_per_section: NZU64!(256),
            compression: None,
            codec_config: ((), ()),
            page_cache,
            write_buffer: IO_BUFFER_SIZE,
            replay_buffer: IO_BUFFER_SIZE,
        },
        translator: TwoCap,
        init_buffer: NZUsize!(1 << 20),
        init_concurrency: NZUsize!(2),
    };

    (accounts, storage, code)
}

/// Number of hash shards for [`PrewarmSnapshot`] accounts and storage maps.
/// Must be a power of two and matches the parallel scheduler bucket count.
pub const SNAPSHOT_SHARDS: usize = 32;

/// Maps an account address to its shard in `0..SNAPSHOT_SHARDS`.
#[inline]
pub fn account_shard(addr: &Address) -> usize {
    (addr.as_slice()[0] as usize) & (SNAPSHOT_SHARDS - 1)
}

/// Maps a storage key `(address, slot)` to its shard in `0..SNAPSHOT_SHARDS`.
#[inline]
pub fn storage_shard(addr: &Address, slot: &U256) -> usize {
    let limbs = slot.as_limbs();
    let h = (addr.as_slice()[0] as u64) ^ limbs[0] ^ (limbs[0] >> 6) ^ limbs[3];
    (h as usize) & (SNAPSHOT_SHARDS - 1)
}

/// Read-only in-memory snapshot populated from all three QMDBs prior to
/// parallel EVM execution.
///
/// Accounts and storage are 32-way sharded so snapshot construction runs in
/// parallel across workers and per-tx lookups probe L1/L2-sized hash tables.
#[derive(Clone, Debug)]
pub struct PrewarmSnapshot {
    /// 32-sharded pre-warmed accounts (`None` means absent/empty in QMDB).
    accounts: Box<[AHashMap<Address, Option<AccountRecord>>; SNAPSHOT_SHARDS]>,
    /// 32-sharded pre-warmed storage slots.
    storage: Box<[AHashMap<(Address, U256), U256>; SNAPSHOT_SHARDS]>,
    /// Pre-warmed contract bytecodes keyed by Keccak-256 code hash.
    pub bytecodes: AHashMap<B256, Bytes>,
    /// Pre-analyzed `evm2` bytecodes built once per block to avoid per-tx jumpdest analysis.
    pub analyzed_bytecodes: AHashMap<B256, Bytecode>,
}

impl Default for PrewarmSnapshot {
    fn default() -> Self {
        Self {
            accounts: Box::new(std::array::from_fn(|_| AHashMap::new())),
            storage: Box::new(std::array::from_fn(|_| AHashMap::new())),
            bytecodes: AHashMap::new(),
            analyzed_bytecodes: AHashMap::new(),
        }
    }
}

impl PrewarmSnapshot {
    /// Looks up a pre-warmed account entry.
    #[inline]
    pub fn get_account(&self, addr: &Address) -> Option<Option<AccountRecord>> {
        self.accounts[account_shard(addr)].get(addr).copied()
    }

    /// Inserts or updates a pre-warmed account entry.
    #[inline]
    pub fn insert_account(&mut self, addr: Address, val: Option<AccountRecord>) {
        self.accounts[account_shard(&addr)].insert(addr, val);
    }

    /// Looks up a pre-warmed storage slot value.
    #[inline]
    pub fn get_storage(&self, addr: &Address, slot: &U256) -> Option<U256> {
        self.storage[storage_shard(addr, slot)]
            .get(&(*addr, *slot))
            .copied()
    }

    /// Inserts or updates a pre-warmed storage slot value.
    #[inline]
    pub fn insert_storage(&mut self, key: (Address, U256), val: U256) {
        self.storage[storage_shard(&key.0, &key.1)].insert(key, val);
    }
}

/// Coalesced block-level state diff produced by scatter/gather execution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateDiff {
    /// Account mutations (`Some(record)` = upsert, `None` = delete).
    pub accounts: AHashMap<Address, Option<AccountRecord>>,
    /// Storage slot mutations (`U256::ZERO` deletes the slot from QMDB).
    pub storage: AHashMap<(Address, U256), U256>,
    /// Newly deployed contract bytecodes keyed by Keccak-256 code hash.
    pub bytecodes: AHashMap<B256, Bytes>,
}

impl StateDiff {
    /// Folds a single transaction's detached [`PendingState`] into this diff.
    pub fn apply_pending(&mut self, pending: &PendingState) {
        let Ok(()) = pending.visit(self);
    }

    /// Merges another [`StateDiff`] on top of `self` (later writes win).
    pub fn extend_from(&mut self, other: Self) {
        self.accounts.extend(other.accounts);
        self.storage.extend(other.storage);
        self.bytecodes.extend(other.bytecodes);
    }
}

impl StateChangeSink for StateDiff {
    type Error = Infallible;

    fn bytecode(&mut self, code_hash: B256, code: &Bytecode) -> Result<(), Self::Error> {
        if code_hash != KECCAK256_EMPTY {
            self.bytecodes
                .entry(code_hash)
                .or_insert_with(|| code.original_bytes());
        }
        Ok(())
    }

    fn account(&mut self, change: AccountChangeRef<'_>) -> Result<(), Self::Error> {
        match change.current {
            Some(info) => {
                let rec = AccountRecord::from_evm_account_info(info);
                if rec.is_empty() {
                    self.accounts.insert(change.address, None);
                } else {
                    self.accounts.insert(change.address, Some(rec));
                }
            }
            None => {
                self.accounts.insert(change.address, None);
            }
        }
        Ok(())
    }

    fn storage(&mut self, change: StorageChange) -> Result<(), Self::Error> {
        self.storage
            .insert((change.address, change.key), change.current);
        Ok(())
    }
}

type AccountsStaged<E, H, S> = CurrentStaged<
    mmr::Family,
    E,
    commonware_storage::journal::contiguous::fixed::Journal<
        E,
        current_fixed::Operation<mmr::Family, AccountKey, AccountRecord>,
    >,
    commonware_storage::index::unordered::Index<FourCap, mmr::Location>,
    H,
    FixedUpdate<AccountKey, AccountRecord>,
    CURRENT_CHUNK_SIZE,
    S,
>;

type StorageStaged<E, H, S> = CurrentStaged<
    mmr::Family,
    E,
    commonware_storage::journal::contiguous::fixed::Journal<
        E,
        current_fixed::Operation<mmr::Family, <H as Hasher>::Digest, StorageSlotValue>,
    >,
    commonware_storage::index::unordered::Index<FourCap, mmr::Location>,
    H,
    FixedUpdate<<H as Hasher>::Digest, StorageSlotValue>,
    CURRENT_CHUNK_SIZE,
    S,
>;

/// Holds the pre-warmed in-memory snapshot alongside the staged QMDB batch
/// handles so merkleization reuses every pre-resolved journal location.
pub struct PrewarmedBatches<E, H, S>
where
    E: StorageContext + commonware_runtime::Spawner,
    H: Hasher,
    S: Strategy,
{
    /// Read-only in-memory snapshot served to parallel EVM workers.
    pub snapshot: PrewarmSnapshot,
    staged_accounts: AccountsStaged<E, H, S>,
    /// Writable account addresses in exact staged slot order `0..W`.
    rw_acc_addrs: Vec<Address>,
    /// Pre-warmed writable account records in exact staged slot order `0..W`.
    rw_acc_vals: Vec<Option<AccountRecord>>,
    /// True when `snapshot.accounts` was skipped because the block is pure-EOA slot-indexed.
    fast_eoa_ready: bool,
    staged_storage: StorageStaged<E, H, S>,
    rw_sto_entries: Vec<((Address, U256), U256)>,
    code_batch: Unmerkleized<CodeQmdb<E, H, S>>,
    existing_code_hashes: AHashSet<B256>,
}

impl<E, H, S> PrewarmedBatches<E, H, S>
where
    E: StorageContext + commonware_runtime::Spawner,
    H: Hasher,
    S: Strategy,
{
    /// Pre-warms all three QMDBs in parallel from `plan` prior to execution.
    ///
    /// 1. Read-only keys use `get_many` (no staged-slot overhead).
    /// 2. Writable keys use `stage` (locations retained for zero-reprobe merkleize).
    /// 3. Distinct non-empty `code_hash`es discovered in loaded accounts are
    ///    fetched in a single `code_batch.get_many` round-trip.
    pub async fn prewarm(
        batches: EvmUnmerkleized<E, H, S>,
        plan: &BlockAccessPlan,
    ) -> Result<Self, QmdbError<mmr::Family>> {
        Self::prewarm_with_strategy(&commonware_parallel::Sequential, batches, plan).await
    }

    #[allow(clippy::type_complexity)]
    fn build_prewarm_keys<P: Strategy>(
        strategy: &P,
        plan: &BlockAccessPlan,
    ) -> (
        Vec<AccountKey>,
        Vec<AccountKey>,
        Vec<H::Digest>,
        Vec<H::Digest>,
    ) {
        let ro_acc_keys: Vec<AccountKey> = plan
            .read_only_accounts
            .iter()
            .copied()
            .map(account_key)
            .collect();
        let rw_acc_keys: Vec<AccountKey> = if plan.writable_accounts.len() <= 256 {
            plan.writable_accounts
                .iter()
                .copied()
                .map(account_key)
                .collect()
        } else {
            let chunk_size = plan.writable_accounts.len().div_ceil(24).max(128);
            let chunks: Vec<&[Address]> = plan.writable_accounts.chunks(chunk_size).collect();
            let groups = strategy.map_collect_vec(&chunks, |chunk| {
                chunk.iter().copied().map(account_key).collect::<Vec<_>>()
            });
            let mut out = Vec::with_capacity(plan.writable_accounts.len());
            for g in groups {
                out.extend(g);
            }
            out
        };
        let ro_sto_keys: Vec<H::Digest> = if plan.read_only_storage.len() <= 256 {
            plan.read_only_storage
                .iter()
                .map(|&(addr, slot)| storage_db_key::<H>(addr, slot))
                .collect()
        } else {
            let chunk_size = plan.read_only_storage.len().div_ceil(24).max(128);
            let chunks: Vec<&[(Address, U256)]> =
                plan.read_only_storage.chunks(chunk_size).collect();
            let groups = strategy.map_collect_vec(&chunks, |chunk| {
                chunk
                    .iter()
                    .map(|&(addr, slot)| storage_db_key::<H>(addr, slot))
                    .collect::<Vec<_>>()
            });
            let mut out = Vec::with_capacity(plan.read_only_storage.len());
            for g in groups {
                out.extend(g);
            }
            out
        };
        let rw_sto_keys: Vec<H::Digest> = if plan.writable_storage.len() <= 256 {
            plan.writable_storage
                .iter()
                .map(|&(addr, slot)| storage_db_key::<H>(addr, slot))
                .collect()
        } else {
            let chunk_size = plan.writable_storage.len().div_ceil(24).max(128);
            let chunks: Vec<&[(Address, U256)]> =
                plan.writable_storage.chunks(chunk_size).collect();
            let groups = strategy.map_collect_vec(&chunks, |chunk| {
                chunk
                    .iter()
                    .map(|&(addr, slot)| storage_db_key::<H>(addr, slot))
                    .collect::<Vec<_>>()
            });
            let mut out = Vec::with_capacity(plan.writable_storage.len());
            for g in groups {
                out.extend(g);
            }
            out
        };
        (ro_acc_keys, rw_acc_keys, ro_sto_keys, rw_sto_keys)
    }

    /// Parallel counterpart of [`Self::prewarm`] that hashes storage QMDB keys
    /// and builds the 32-sharded [`PrewarmSnapshot`] across `strategy` workers.
    pub async fn prewarm_with_strategy<P: Strategy>(
        strategy: &P,
        batches: EvmUnmerkleized<E, H, S>,
        plan: &BlockAccessPlan,
    ) -> Result<Self, QmdbError<mmr::Family>> {
        let (accounts_batch, storage_batch, code_batch) = batches;
        let (ro_acc_keys, rw_acc_keys, ro_sto_keys, rw_sto_keys) =
            Self::build_prewarm_keys(strategy, plan);
        let (
            (ro_acc_vals, staged_accounts, rw_acc_vals),
            (ro_sto_vals, staged_storage, rw_sto_vals),
        ) = try_join!(
            async {
                let ro = if ro_acc_keys.is_empty() {
                    Vec::new()
                } else {
                    accounts_batch.get_many(&ro_acc_keys).await?
                };
                let (staged, rw) = accounts_batch.stage(&rw_acc_keys).await?;
                Ok::<_, QmdbError<mmr::Family>>((ro, staged, rw))
            },
            async {
                let ro = if ro_sto_keys.is_empty() {
                    Vec::new()
                } else {
                    storage_batch.get_many(&ro_sto_keys).await?
                };
                let (staged, rw) = storage_batch.stage(&rw_sto_keys).await?;
                Ok::<_, QmdbError<mmr::Family>>((ro, staged, rw))
            }
        )?;
        Self::finish_prewarm(
            strategy,
            plan,
            ro_acc_vals,
            staged_accounts,
            rw_acc_vals,
            ro_sto_vals,
            staged_storage,
            rw_sto_vals,
            code_batch,
        )
        .await
    }

    /// Parallel counterpart of [`Self::prewarm_with_strategy`] that also spawns
    /// accounts staging on a shared runtime worker so accounts and storage QMDB
    /// index lookups run concurrently across OS threads.
    pub async fn prewarm_with_runtime<P: Strategy>(
        strategy: &P,
        runtime_ctx: &E,
        batches: EvmUnmerkleized<E, H, S>,
        plan: &BlockAccessPlan,
    ) -> Result<Self, QmdbError<mmr::Family>> {
        let (accounts_batch, storage_batch, code_batch) = batches;
        let (ro_acc_keys, rw_acc_keys, ro_sto_keys, rw_sto_keys) =
            Self::build_prewarm_keys(strategy, plan);
        let (
            (ro_acc_vals, staged_accounts, rw_acc_vals),
            (ro_sto_vals, staged_storage, rw_sto_vals),
        ) = if rw_acc_keys.len() > 256 && rw_sto_keys.len() > 256 {
            let acc_handle =
                runtime_ctx
                    .child("prewarm_accounts")
                    .shared(true)
                    .spawn(move |_| async move {
                        let ro = if ro_acc_keys.is_empty() {
                            Vec::new()
                        } else {
                            accounts_batch.get_many(&ro_acc_keys).await?
                        };
                        let (staged, rw) = accounts_batch.stage(&rw_acc_keys).await?;
                        Ok::<_, QmdbError<mmr::Family>>((ro, staged, rw))
                    });
            let sto_fut = async {
                let ro = if ro_sto_keys.is_empty() {
                    Vec::new()
                } else {
                    storage_batch.get_many(&ro_sto_keys).await?
                };
                let (staged, rw) = storage_batch.stage(&rw_sto_keys).await?;
                Ok::<_, QmdbError<mmr::Family>>((ro, staged, rw))
            };
            let (sto_res, acc_join) = futures::join!(sto_fut, acc_handle);
            let acc_res = acc_join.expect("prewarm accounts task panicked")?;
            (acc_res, sto_res?)
        } else {
            try_join!(
                async {
                    let ro = if ro_acc_keys.is_empty() {
                        Vec::new()
                    } else {
                        accounts_batch.get_many(&ro_acc_keys).await?
                    };
                    let (staged, rw) = accounts_batch.stage(&rw_acc_keys).await?;
                    Ok::<_, QmdbError<mmr::Family>>((ro, staged, rw))
                },
                async {
                    let ro = if ro_sto_keys.is_empty() {
                        Vec::new()
                    } else {
                        storage_batch.get_many(&ro_sto_keys).await?
                    };
                    let (staged, rw) = storage_batch.stage(&rw_sto_keys).await?;
                    Ok::<_, QmdbError<mmr::Family>>((ro, staged, rw))
                }
            )?
        };
        Self::finish_prewarm(
            strategy,
            plan,
            ro_acc_vals,
            staged_accounts,
            rw_acc_vals,
            ro_sto_vals,
            staged_storage,
            rw_sto_vals,
            code_batch,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_prewarm<P: Strategy>(
        strategy: &P,
        plan: &BlockAccessPlan,
        ro_acc_vals: Vec<Option<AccountRecord>>,
        staged_accounts: AccountsStaged<E, H, S>,
        rw_acc_vals: Vec<Option<AccountRecord>>,
        ro_sto_vals: Vec<Option<StorageSlotValue>>,
        staged_storage: StorageStaged<E, H, S>,
        rw_sto_vals: Vec<Option<StorageSlotValue>>,
        code_batch: Unmerkleized<CodeQmdb<E, H, S>>,
    ) -> Result<Self, QmdbError<mmr::Family>> {
        let rw_acc_addrs = plan.writable_accounts.clone();

        // Fast pure-EOA path: when every account is writable, there is no storage,
        // and no loaded account holds contract bytecode, skip constructing the
        // snapshot maps entirely and expose the flat slot-indexed rw_acc_vals slice.
        let fast_eoa_ready = plan.eoa_fast_slots.is_some()
            && plan.read_only_accounts.is_empty()
            && plan.read_only_storage.is_empty()
            && plan.writable_storage.is_empty()
            && rw_acc_vals
                .iter()
                .all(|v| v.is_none_or(|rec| rec.code_hash == KECCAK256_EMPTY));

        if fast_eoa_ready {
            return Ok(Self {
                snapshot: PrewarmSnapshot::default(),
                staged_accounts,
                rw_acc_addrs,
                rw_acc_vals,
                fast_eoa_ready: true,
                staged_storage,
                rw_sto_entries: Vec::new(),
                code_batch,
                existing_code_hashes: AHashSet::new(),
            });
        }

        let (accounts, storage, rw_sto_entries, code_hashes_needed) = if let Some(buckets) =
            plan.shard_buckets.as_ref()
        {
            let shard_ids: [usize; SNAPSHOT_SHARDS] = std::array::from_fn(|i| i);
            struct ShardBuilt {
                acc_map: AHashMap<Address, Option<AccountRecord>>,
                sto_map: AHashMap<(Address, U256), U256>,
                sto_entries: Vec<((Address, U256), U256)>,
                codes: Vec<B256>,
            }
            let built: Vec<ShardBuilt> = strategy.map_collect_vec(&shard_ids, |&b| {
                let acc_r = buckets.acc_ro[b].clone();
                let acc_w = buckets.acc_rw[b].clone();
                let mut acc_map = AHashMap::with_capacity(acc_r.len() + acc_w.len());
                let mut codes = Vec::new();
                for i in acc_r {
                    let addr = plan.read_only_accounts[i];
                    let val = ro_acc_vals[i];
                    if let Some(rec) = val
                        && rec.code_hash != KECCAK256_EMPTY
                    {
                        codes.push(rec.code_hash);
                    }
                    acc_map.insert(addr, val);
                }
                for i in acc_w {
                    let addr = rw_acc_addrs[i];
                    let val = rw_acc_vals[i];
                    if let Some(rec) = val
                        && rec.code_hash != KECCAK256_EMPTY
                    {
                        codes.push(rec.code_hash);
                    }
                    acc_map.insert(addr, val);
                }

                let sto_r = buckets.sto_ro[b].clone();
                let sto_w = buckets.sto_rw[b].clone();
                let mut sto_map = AHashMap::with_capacity(sto_r.len() + sto_w.len());
                for i in sto_r {
                    if let Some(ref raw) = ro_sto_vals[i] {
                        sto_map.insert(plan.read_only_storage[i], storage_value_to_u256(raw));
                    }
                }
                let mut sto_entries = Vec::with_capacity(sto_w.len());
                for i in sto_w {
                    let key = plan.writable_storage[i];
                    let u = rw_sto_vals[i].as_ref().map_or(U256::ZERO, |raw| {
                        let decoded = storage_value_to_u256(raw);
                        sto_map.insert(key, decoded);
                        decoded
                    });
                    sto_entries.push((key, u));
                }
                ShardBuilt {
                    acc_map,
                    sto_map,
                    sto_entries,
                    codes,
                }
            });

            let mut acc_vec = Vec::with_capacity(SNAPSHOT_SHARDS);
            let mut sto_vec = Vec::with_capacity(SNAPSHOT_SHARDS);
            let mut rw_sto_entries = Vec::with_capacity(plan.writable_storage.len());
            let mut code_hashes_needed = AHashSet::new();
            for item in built {
                acc_vec.push(item.acc_map);
                sto_vec.push(item.sto_map);
                rw_sto_entries.extend(item.sto_entries);
                code_hashes_needed.extend(item.codes);
            }
            let accounts: Box<[AHashMap<Address, Option<AccountRecord>>; SNAPSHOT_SHARDS]> =
                acc_vec
                    .into_boxed_slice()
                    .try_into()
                    .expect("32 account shards");
            let storage: Box<[AHashMap<(Address, U256), U256>; SNAPSHOT_SHARDS]> = sto_vec
                .into_boxed_slice()
                .try_into()
                .expect("32 storage shards");
            (accounts, storage, rw_sto_entries, code_hashes_needed)
        } else {
            let mut accounts: Box<[AHashMap<Address, Option<AccountRecord>>; SNAPSHOT_SHARDS]> =
                Box::new(std::array::from_fn(|_| AHashMap::new()));
            let mut code_hashes_needed = AHashSet::new();

            for (&addr, val) in plan.read_only_accounts.iter().zip(ro_acc_vals) {
                if let Some(rec) = val
                    && rec.code_hash != KECCAK256_EMPTY
                {
                    code_hashes_needed.insert(rec.code_hash);
                }
                accounts[account_shard(&addr)].insert(addr, val);
            }
            for (&addr, &val) in rw_acc_addrs.iter().zip(&rw_acc_vals) {
                if let Some(rec) = val
                    && rec.code_hash != KECCAK256_EMPTY
                {
                    code_hashes_needed.insert(rec.code_hash);
                }
                accounts[account_shard(&addr)].insert(addr, val);
            }

            let mut storage: Box<[AHashMap<(Address, U256), U256>; SNAPSHOT_SHARDS]> =
                Box::new(std::array::from_fn(|_| AHashMap::new()));
            for (&key, val) in plan.read_only_storage.iter().zip(ro_sto_vals) {
                if let Some(raw) = val {
                    storage[storage_shard(&key.0, &key.1)].insert(key, storage_value_to_u256(&raw));
                }
            }
            let mut rw_sto_entries = Vec::with_capacity(plan.writable_storage.len());
            for (&key, val) in plan.writable_storage.iter().zip(rw_sto_vals) {
                let u = val.map_or(U256::ZERO, |raw| {
                    let decoded = storage_value_to_u256(&raw);
                    storage[storage_shard(&key.0, &key.1)].insert(key, decoded);
                    decoded
                });
                rw_sto_entries.push((key, u));
            }
            (accounts, storage, rw_sto_entries, code_hashes_needed)
        };

        // Batch-load all referenced contract bytecodes in one QMDB round-trip.
        let mut bytecodes = AHashMap::with_capacity(code_hashes_needed.len());
        let mut analyzed_bytecodes = AHashMap::with_capacity(code_hashes_needed.len());
        let mut existing_code_hashes = AHashSet::with_capacity(code_hashes_needed.len());
        if !code_hashes_needed.is_empty() {
            let hashes: Vec<B256> = code_hashes_needed.into_iter().collect();
            let keys: Vec<CodeHashKey> = hashes.iter().copied().map(code_hash_key).collect();
            let loaded = code_batch.get_many(&keys).await?;
            for (hash, opt_code) in hashes.into_iter().zip(loaded) {
                if let Some(code) = opt_code {
                    existing_code_hashes.insert(hash);
                    analyzed_bytecodes.insert(hash, Bytecode::new_legacy(code.0.clone()));
                    bytecodes.insert(hash, code.0);
                }
            }
        }

        Ok(Self {
            snapshot: PrewarmSnapshot {
                accounts,
                storage,
                bytecodes,
                analyzed_bytecodes,
            },
            staged_accounts,
            rw_acc_addrs,
            rw_acc_vals,
            fast_eoa_ready: false,
            staged_storage,
            rw_sto_entries,
            code_batch,
            existing_code_hashes,
        })
    }

    /// Returns the flat slot-indexed pre-warmed account slice when the block is
    /// eligible for zero-HashMap pure-EOA execution.
    #[inline]
    pub fn fast_eoa_accounts(&self) -> Option<&[Option<AccountRecord>]> {
        self.fast_eoa_ready.then_some(self.rw_acc_vals.as_slice())
    }

    /// Writable account addresses in exact staged slot order `0..W`.
    #[inline]
    pub fn writable_account_addrs(&self) -> &[Address] {
        &self.rw_acc_addrs
    }

    /// Lazily populates `snapshot.accounts` if a fast-EOA block falls back to
    /// full `evm2` execution.
    pub fn ensure_snapshot_materialized(&mut self) {
        if self.fast_eoa_ready {
            for (&addr, &val) in self.rw_acc_addrs.iter().zip(&self.rw_acc_vals) {
                self.snapshot.insert_account(addr, val);
            }
            self.fast_eoa_ready = false;
        }
    }

    /// Persists any not-yet-stored sender public keys (or other immutable code
    /// entries) into `CodeQmdb` in deterministic sorted-key order.
    ///
    /// No-ops immediately with zero I/O when `entries` is empty.
    pub async fn register_code_entries(
        mut self,
        entries: &[(CodeHashKey, Bytes)],
    ) -> Result<Self, QmdbError<mmr::Family>> {
        if entries.is_empty() {
            return Ok(self);
        }
        let keys: Vec<CodeHashKey> = entries.iter().map(|(k, _)| k.clone()).collect();
        let existing = self.code_batch.get_many(&keys).await?;
        for ((key, bytes), found) in entries.iter().zip(existing) {
            if found.is_none() {
                self.code_batch = self
                    .code_batch
                    .set(key.clone(), CodeBytes::new(bytes.clone()));
            }
        }
        Ok(self)
    }

    /// Directly merkleizes pre-computed account `Slot` mutations from the
    /// slot-indexed fast-EOA path with zero `StateDiff` map probing.
    pub async fn merkleize_direct_account_slots(
        self,
        acc_slots: Vec<Slot<AccountRecord>>,
    ) -> Result<EvmMerkleized<E, H, S>, QmdbError<mmr::Family>> {
        let (m_accounts, m_storage, m_code) = try_join!(
            self.staged_accounts.merkleize(acc_slots, Vec::new()),
            self.staged_storage.merkleize(Vec::new(), Vec::new()),
            self.code_batch.merkleize(),
        )?;
        Ok((m_accounts, m_storage, m_code))
    }

    /// Applies `diff` to the staged QMDB batches and merkleizes all three
    /// databases concurrently.
    ///
    /// Because every writable account and storage slot was pre-staged, this
    /// avoids index re-probes and journal re-reads on the commit path. Newly
    /// deployed bytecodes are checked against `CodeQmdb` so duplicate keys are
    /// never written to the immutable database.
    pub async fn merkleize(
        self,
        diff: &StateDiff,
    ) -> Result<EvmMerkleized<E, H, S>, QmdbError<mmr::Family>> {
        self.merkleize_with_strategy(&commonware_parallel::Sequential, diff)
            .await
    }

    /// Parallel counterpart of merkleize that maps staged account and storage
    /// slots across strategy workers before invoking QMDB merkleization.
    pub async fn merkleize_with_strategy<P: Strategy>(
        mut self,
        strategy: &P,
        diff: &StateDiff,
    ) -> Result<EvmMerkleized<E, H, S>, QmdbError<mmr::Family>> {
        // Map account changes directly into staged slots in parallel chunks.
        let rw_len = self.rw_acc_addrs.len();
        let (acc_slots, matched_accs) = if rw_len <= 256 {
            let mut slots = Vec::with_capacity(rw_len);
            let mut matched = 0usize;
            for (&addr, &original) in self.rw_acc_addrs.iter().zip(&self.rw_acc_vals) {
                if let Some(&opt_rec) = diff.accounts.get(&addr) {
                    matched += 1;
                    let normalized = opt_rec.filter(|r| !r.is_empty());
                    if normalized != original {
                        slots.push(normalized.map_or(Slot::Delete, Slot::Put));
                    } else {
                        slots.push(Slot::Keep);
                    }
                } else {
                    slots.push(Slot::Keep);
                }
            }
            (slots, matched)
        } else {
            let chunk_size = rw_len.div_ceil(24).max(128);
            let ranges: Vec<std::ops::Range<usize>> = (0..rw_len)
                .step_by(chunk_size)
                .map(|start| start..(start + chunk_size).min(rw_len))
                .collect();
            let addrs = &self.rw_acc_addrs;
            let vals = &self.rw_acc_vals;
            let groups = strategy.map_collect_vec(&ranges, |range| {
                let mut local_slots = Vec::with_capacity(range.len());
                let mut local_matched = 0usize;
                for i in range.clone() {
                    let addr = addrs[i];
                    let original = vals[i];
                    if let Some(&opt_rec) = diff.accounts.get(&addr) {
                        local_matched += 1;
                        let normalized = opt_rec.filter(|r| !r.is_empty());
                        if normalized != original {
                            local_slots.push(normalized.map_or(Slot::Delete, Slot::Put));
                        } else {
                            local_slots.push(Slot::Keep);
                        }
                    } else {
                        local_slots.push(Slot::Keep);
                    }
                }
                (local_slots, local_matched)
            });
            let mut slots = Vec::with_capacity(rw_len);
            let mut matched = 0usize;
            for (g, m) in groups {
                slots.extend(g);
                matched += m;
            }
            (slots, matched)
        };

        let unstaged_accounts = if matched_accs == diff.accounts.len() {
            Vec::new()
        } else {
            let staged_set: AHashSet<Address> = self.rw_acc_addrs.iter().copied().collect();
            let mut unstaged: Vec<(Address, Option<AccountRecord>)> = Vec::new();
            for (&addr, &opt_rec) in &diff.accounts {
                if !staged_set.contains(&addr) {
                    let normalized = opt_rec.filter(|r| !r.is_empty());
                    let original = self.snapshot.get_account(&addr).flatten();
                    if normalized != original {
                        unstaged.push((addr, normalized));
                    }
                }
            }
            unstaged.sort_unstable_by_key(|(a, _)| *a);
            unstaged
                .into_iter()
                .map(|(a, v)| (account_key(a), v))
                .collect()
        };

        // Map storage changes directly into staged slots in parallel chunks.
        let (sto_slots, matched_stos) = if self.rw_sto_entries.len() <= 256 {
            let mut slots = Vec::with_capacity(self.rw_sto_entries.len());
            let mut matched = 0usize;
            for &(key, original) in &self.rw_sto_entries {
                if let Some(&val) = diff.storage.get(&key) {
                    matched += 1;
                    if val != original {
                        let encoded = (!val.is_zero()).then(|| storage_slot_value(val));
                        slots.push(encoded.map_or(Slot::Delete, Slot::Put));
                    } else {
                        slots.push(Slot::Keep);
                    }
                } else {
                    slots.push(Slot::Keep);
                }
            }
            (slots, matched)
        } else {
            let chunk_size = self.rw_sto_entries.len().div_ceil(24).max(128);
            let chunks: Vec<&[((Address, U256), U256)]> =
                self.rw_sto_entries.chunks(chunk_size).collect();
            let groups = strategy.map_collect_vec(&chunks, |chunk| {
                let mut local_slots = Vec::with_capacity(chunk.len());
                let mut local_matched = 0usize;
                for &(key, original) in *chunk {
                    if let Some(&val) = diff.storage.get(&key) {
                        local_matched += 1;
                        if val != original {
                            let encoded = (!val.is_zero()).then(|| storage_slot_value(val));
                            local_slots.push(encoded.map_or(Slot::Delete, Slot::Put));
                        } else {
                            local_slots.push(Slot::Keep);
                        }
                    } else {
                        local_slots.push(Slot::Keep);
                    }
                }
                (local_slots, local_matched)
            });
            let mut slots = Vec::with_capacity(self.rw_sto_entries.len());
            let mut matched = 0usize;
            for (g, m) in groups {
                slots.extend(g);
                matched += m;
            }
            (slots, matched)
        };

        let unstaged_storage = if matched_stos == diff.storage.len() {
            Vec::new()
        } else {
            let staged_set: AHashSet<(Address, U256)> =
                self.rw_sto_entries.iter().map(|(k, _)| *k).collect();
            let mut unstaged: Vec<((Address, U256), Option<StorageSlotValue>)> = Vec::new();
            for (&key, &val) in &diff.storage {
                if !staged_set.contains(&key) {
                    let original = self
                        .snapshot
                        .get_storage(&key.0, &key.1)
                        .unwrap_or(U256::ZERO);
                    if val != original {
                        let encoded = (!val.is_zero()).then(|| storage_slot_value(val));
                        unstaged.push((key, encoded));
                    }
                }
            }
            unstaged.sort_unstable_by_key(|(k, _)| *k);
            unstaged
                .into_iter()
                .map(|((addr, slot), v)| (storage_db_key::<H>(addr, slot), v))
                .collect()
        };

        // Filter newly deployed bytecodes against immutable CodeQmdb so an
        // already-stored code hash is never re-inserted.
        let mut candidate_codes: Vec<(B256, Bytes)> = diff
            .bytecodes
            .iter()
            .filter(|(h, _)| **h != KECCAK256_EMPTY && !self.existing_code_hashes.contains(*h))
            .map(|(&h, b)| (h, b.clone()))
            .collect();
        candidate_codes.sort_unstable_by_key(|(h, _)| *h);
        if !candidate_codes.is_empty() {
            let keys: Vec<CodeHashKey> = candidate_codes
                .iter()
                .map(|(h, _)| code_hash_key(*h))
                .collect();
            let existing = self.code_batch.get_many(&keys).await?;
            for ((hash, bytes), found) in candidate_codes.into_iter().zip(existing) {
                if found.is_none() {
                    self.code_batch = self
                        .code_batch
                        .set(code_hash_key(hash), CodeBytes::new(bytes));
                }
            }
        }

        let (m_accounts, m_storage, m_code) = try_join!(
            self.staged_accounts.merkleize(acc_slots, unstaged_accounts),
            self.staged_storage.merkleize(sto_slots, unstaged_storage),
            self.code_batch.merkleize(),
        )?;
        Ok((m_accounts, m_storage, m_code))
    }

    /// Parallel counterpart of [`Self::merkleize_with_strategy`] that spawns
    /// accounts QMDB merkleization on a shared runtime worker so accounts and
    /// storage QMDB merkleizers run concurrently across OS threads from t=0.
    pub async fn merkleize_with_runtime<P: Strategy>(
        mut self,
        strategy: &P,
        runtime_ctx: &E,
        diff: &StateDiff,
    ) -> Result<EvmMerkleized<E, H, S>, QmdbError<mmr::Family>> {
        let rw_len = self.rw_acc_addrs.len();
        let (acc_slots, matched_accs) = if rw_len <= 256 {
            let mut slots = Vec::with_capacity(rw_len);
            let mut matched = 0usize;
            for (&addr, &original) in self.rw_acc_addrs.iter().zip(&self.rw_acc_vals) {
                if let Some(&opt_rec) = diff.accounts.get(&addr) {
                    matched += 1;
                    let normalized = opt_rec.filter(|r| !r.is_empty());
                    if normalized != original {
                        slots.push(normalized.map_or(Slot::Delete, Slot::Put));
                    } else {
                        slots.push(Slot::Keep);
                    }
                } else {
                    slots.push(Slot::Keep);
                }
            }
            (slots, matched)
        } else {
            let chunk_size = rw_len.div_ceil(24).max(128);
            let ranges: Vec<std::ops::Range<usize>> = (0..rw_len)
                .step_by(chunk_size)
                .map(|start| start..(start + chunk_size).min(rw_len))
                .collect();
            let addrs = &self.rw_acc_addrs;
            let vals = &self.rw_acc_vals;
            let groups = strategy.map_collect_vec(&ranges, |range| {
                let mut local_slots = Vec::with_capacity(range.len());
                let mut local_matched = 0usize;
                for i in range.clone() {
                    let addr = addrs[i];
                    let original = vals[i];
                    if let Some(&opt_rec) = diff.accounts.get(&addr) {
                        local_matched += 1;
                        let normalized = opt_rec.filter(|r| !r.is_empty());
                        if normalized != original {
                            local_slots.push(normalized.map_or(Slot::Delete, Slot::Put));
                        } else {
                            local_slots.push(Slot::Keep);
                        }
                    } else {
                        local_slots.push(Slot::Keep);
                    }
                }
                (local_slots, local_matched)
            });
            let mut slots = Vec::with_capacity(rw_len);
            let mut matched = 0usize;
            for (g, m) in groups {
                slots.extend(g);
                matched += m;
            }
            (slots, matched)
        };

        let unstaged_accounts = if matched_accs == diff.accounts.len() {
            Vec::new()
        } else {
            let staged_set: AHashSet<Address> = self.rw_acc_addrs.iter().copied().collect();
            let mut unstaged: Vec<(Address, Option<AccountRecord>)> = Vec::new();
            for (&addr, &opt_rec) in &diff.accounts {
                if !staged_set.contains(&addr) {
                    let normalized = opt_rec.filter(|r| !r.is_empty());
                    let original = self.snapshot.get_account(&addr).flatten();
                    if normalized != original {
                        unstaged.push((addr, normalized));
                    }
                }
            }
            unstaged.sort_unstable_by_key(|(a, _)| *a);
            unstaged
                .into_iter()
                .map(|(a, v)| (account_key(a), v))
                .collect()
        };

        let (sto_slots, matched_stos) = if self.rw_sto_entries.len() <= 256 {
            let mut slots = Vec::with_capacity(self.rw_sto_entries.len());
            let mut matched = 0usize;
            for &(key, original) in &self.rw_sto_entries {
                if let Some(&val) = diff.storage.get(&key) {
                    matched += 1;
                    if val != original {
                        let encoded = (!val.is_zero()).then(|| storage_slot_value(val));
                        slots.push(encoded.map_or(Slot::Delete, Slot::Put));
                    } else {
                        slots.push(Slot::Keep);
                    }
                } else {
                    slots.push(Slot::Keep);
                }
            }
            (slots, matched)
        } else {
            let chunk_size = self.rw_sto_entries.len().div_ceil(24).max(128);
            let chunks: Vec<&[((Address, U256), U256)]> =
                self.rw_sto_entries.chunks(chunk_size).collect();
            let groups = strategy.map_collect_vec(&chunks, |chunk| {
                let mut local_slots = Vec::with_capacity(chunk.len());
                let mut local_matched = 0usize;
                for &(key, original) in *chunk {
                    if let Some(&val) = diff.storage.get(&key) {
                        local_matched += 1;
                        if val != original {
                            let encoded = (!val.is_zero()).then(|| storage_slot_value(val));
                            local_slots.push(encoded.map_or(Slot::Delete, Slot::Put));
                        } else {
                            local_slots.push(Slot::Keep);
                        }
                    } else {
                        local_slots.push(Slot::Keep);
                    }
                }
                (local_slots, local_matched)
            });
            let mut slots = Vec::with_capacity(self.rw_sto_entries.len());
            let mut matched = 0usize;
            for (g, m) in groups {
                slots.extend(g);
                matched += m;
            }
            (slots, matched)
        };

        let unstaged_storage = if matched_stos == diff.storage.len() {
            Vec::new()
        } else {
            let staged_set: AHashSet<(Address, U256)> =
                self.rw_sto_entries.iter().map(|(k, _)| *k).collect();
            let mut unstaged: Vec<((Address, U256), Option<StorageSlotValue>)> = Vec::new();
            for (&key, &val) in &diff.storage {
                if !staged_set.contains(&key) {
                    let original = self
                        .snapshot
                        .get_storage(&key.0, &key.1)
                        .unwrap_or(U256::ZERO);
                    if val != original {
                        let encoded = (!val.is_zero()).then(|| storage_slot_value(val));
                        unstaged.push((key, encoded));
                    }
                }
            }
            unstaged.sort_unstable_by_key(|(k, _)| *k);
            unstaged
                .into_iter()
                .map(|((addr, slot), v)| (storage_db_key::<H>(addr, slot), v))
                .collect()
        };

        let mut candidate_codes: Vec<(B256, Bytes)> = diff
            .bytecodes
            .iter()
            .filter(|(h, _)| **h != KECCAK256_EMPTY && !self.existing_code_hashes.contains(*h))
            .map(|(&h, b)| (h, b.clone()))
            .collect();
        candidate_codes.sort_unstable_by_key(|(h, _)| *h);
        if !candidate_codes.is_empty() {
            let keys: Vec<CodeHashKey> = candidate_codes
                .iter()
                .map(|(h, _)| code_hash_key(*h))
                .collect();
            let existing = self.code_batch.get_many(&keys).await?;
            for ((hash, bytes), found) in candidate_codes.into_iter().zip(existing) {
                if found.is_none() {
                    self.code_batch = self
                        .code_batch
                        .set(code_hash_key(hash), CodeBytes::new(bytes));
                }
            }
        }

        if (!acc_slots.is_empty() || !unstaged_accounts.is_empty())
            && (!sto_slots.is_empty() || !unstaged_storage.is_empty())
        {
            let staged_accounts = self.staged_accounts;
            let acc_handle =
                runtime_ctx
                    .child("merkleize_accounts")
                    .shared(true)
                    .spawn(move |_| async move {
                        staged_accounts
                            .merkleize(acc_slots, unstaged_accounts)
                            .await
                    });
            let sto_code_fut = async {
                try_join!(
                    self.staged_storage.merkleize(sto_slots, unstaged_storage),
                    self.code_batch.merkleize(),
                )
            };
            let (sto_code_res, acc_join) = futures::join!(sto_code_fut, acc_handle);
            let m_accounts = acc_join.expect("merkleize accounts task panicked")?;
            let (m_storage, m_code) = sto_code_res?;
            return Ok((m_accounts, m_storage, m_code));
        }

        let (m_accounts, m_storage, m_code) = try_join!(
            self.staged_accounts.merkleize(acc_slots, unstaged_accounts),
            self.staged_storage.merkleize(sto_slots, unstaged_storage),
            self.code_batch.merkleize(),
        )?;
        Ok((m_accounts, m_storage, m_code))
    }
}

/// Convenience helper to construct a [`BlockAccessPlan`] covering `txs` and
/// any extra genesis seed entries, generic over validator/P2P key type `P`.
pub fn plan_block_access<'a, P: commonware_cryptography::PublicKey>(
    txs: impl IntoIterator<Item = (Address, &'a crate::types::UnsignedTx)>,
    extra_accounts: impl IntoIterator<Item = Address>,
    extra_storage: impl IntoIterator<Item = (Address, U256)>,
) -> BlockAccessPlan {
    BlockAccessPlan::build::<P>(
        txs,
        extra_accounts,
        extra_storage,
        MAX_PARTICIPANTS.get() as usize,
    )
}
