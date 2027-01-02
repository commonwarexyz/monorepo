//! Stage reads in the same account and storage batches that commit the block.
//!
//! ```text
//! stage [A, B]  ->  expand [C]  ->  merkleize [Keep, Put, Delete]
//! slots  0  1              2                   A     B    C
//! ```
//!
//! Slot numbers and journal locations are local to one parent.

use super::{CodeQmdb, EvmMerkleized, EvmUnmerkleized, PreloadedDb, StateMisses, map_batch_err};
use crate::types::{
    AccountDiff, AccountKey, AccountRecord, CodeBytes, StateDiff, StorageDiff, StorageSlotValue,
    state::{
        account_key, code_hash_key, storage_db_key, storage_db_keys, storage_slot_value,
        storage_value_u256,
    },
};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use commonware_cryptography::keccak256;
use commonware_cryptography_keccak::Keccak256;
use commonware_glue::stateful::{
    ExecutionError,
    db::{Unmerkleized as _, current::CurrentStaged, qmdb::Unmerkleized},
};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::Spawner;
use commonware_storage::{
    Context,
    index::partitioned::unordered::Index,
    journal::contiguous::fixed::Journal,
    mmr,
    qmdb::current::{batch::Slot, unordered::fixed},
    translator::FourCap,
};
use std::{collections::BTreeSet, hash::Hash, sync::Arc};

type Staged<E, S, K, V> = CurrentStaged<
    mmr::Family,
    E,
    Journal<E, fixed::Operation<mmr::Family, K, V>>,
    Index<FourCap, mmr::Location, 1>,
    Keccak256,
    fixed::Update<K, V>,
    32,
    S,
>;

type StorageKey = (Address, U256);
type Writes<K, V> = (Vec<Slot<V>>, Vec<(K, Option<V>)>);

pub(crate) struct StagedState<E: Context + Spawner, S: Strategy> {
    accounts: Staged<E, S, AccountKey, AccountRecord>,
    storage: Staged<E, S, keccak256::Digest, StorageSlotValue>,
    code: Unmerkleized<CodeQmdb<E, S>>,
    // Insertion order matches QMDB slot order. Only expansion can append keys.
    snapshot: Arc<PreloadedDb>,
}

impl<E: Context + Spawner, S: Strategy> StagedState<E, S> {
    /// Both input lists contain unique keys in the order used to stage them.
    pub(crate) async fn stage(
        batches: EvmUnmerkleized<E, S>,
        addresses: Vec<Address>,
        slots: Vec<StorageKey>,
        db: PreloadedDb,
        strategy: &impl Strategy,
    ) -> Result<Self, ExecutionError> {
        // Only the immutable code database can be read independently of the staged slots.
        let (accounts, storage, code) = batches;
        let account_keys: Vec<_> = addresses.iter().copied().map(account_key).collect();
        let storage_keys = storage_db_keys(slots.iter().copied(), strategy);
        let ((accounts, records), (storage, values)) =
            futures::try_join!(accounts.stage(&account_keys), storage.stage(&storage_keys))
                .map_err(map_batch_err)?;

        let mut state = Self {
            accounts,
            storage,
            code,
            snapshot: Arc::new(db),
        };
        state
            .append(addresses, records, slots, values, BTreeSet::new())
            .await?;
        Ok(state)
    }

    pub(crate) const fn snapshot(&self) -> &Arc<PreloadedDb> {
        &self.snapshot
    }

    pub(crate) fn into_snapshot(self) -> PreloadedDb {
        Arc::into_inner(self.snapshot).expect("execution workers have joined")
    }

    /// Resume one SLOAD without building a read set or joining unrelated databases.
    pub(crate) async fn expand_storage(
        mut self,
        address: Address,
        slot: U256,
    ) -> Result<Self, ExecutionError> {
        let key = storage_db_key(address, slot);
        let (storage, range, mut values) =
            self.storage.expand(&[key]).await.map_err(map_batch_err)?;
        let parent = Arc::get_mut(&mut self.snapshot).expect("execution workers have joined");
        assert_eq!(range.start, parent.storage.len());
        let value = values.pop().expect("one staged slot");
        parent.insert_storage(
            address,
            slot,
            value.as_ref().map_or(U256::ZERO, storage_value_u256),
        );
        self.storage = storage;
        Ok(self)
    }

    /// Expansion only appends missing keys. Previously assigned slots stay valid.
    pub(crate) async fn expand(self, misses: StateMisses) -> Result<Self, ExecutionError> {
        let (state, ()) = self
            .expand_while(
                misses.accounts.into_iter().collect(),
                misses.storage.into_iter().collect(),
                misses.codes,
                &Sequential,
                std::future::ready(()),
            )
            .await?;
        Ok(state)
    }

    /// Resolve the next batch while a worker reads the current snapshot.
    /// The worker must release its reference before returning.
    pub(crate) async fn expand_while<T>(
        mut self,
        mut addresses: Vec<Address>,
        mut slots: Vec<StorageKey>,
        codes: BTreeSet<B256>,
        strategy: &impl Strategy,
        worker: impl Future<Output = T>,
    ) -> Result<(Self, T), ExecutionError> {
        // A key can be shared across batches or requested by a dynamic read
        // in the previous batch before its declared use in this one.
        addresses.retain(|a| !self.snapshot.accounts.contains_key(a));
        slots.retain(|key| !self.snapshot.storage.contains_key(key));
        let account_keys: Vec<_> = addresses.iter().copied().map(account_key).collect();
        let storage_keys = storage_db_keys(slots.iter().copied(), strategy);

        // QMDB owns the journal positions. Neither read mutates the EVM snapshot.
        let (accounts, storage) = futures::try_join!(
            async {
                if account_keys.is_empty() {
                    return Ok((self.accounts, Vec::new()));
                }
                let (next, range, records) = self.accounts.expand(&account_keys).await?;
                assert_eq!(range.start, self.snapshot.accounts.len());
                Ok((next, records))
            },
            async {
                if storage_keys.is_empty() {
                    return Ok((self.storage, Vec::new()));
                }
                let (next, range, values) = self.storage.expand(&storage_keys).await?;
                assert_eq!(range.start, self.snapshot.storage.len());
                Ok((next, values))
            },
        )
        .map_err(map_batch_err)?;
        self.accounts = accounts.0;
        self.storage = storage.0;

        // Only the joined worker can have borrowed the previous prefix.
        let result = worker.await;
        self.append(addresses, accounts.1, slots, storage.1, codes)
            .await?;
        Ok((self, result))
    }

    async fn append(
        &mut self,
        addresses: Vec<Address>,
        records: Vec<Option<AccountRecord>>,
        slots: Vec<StorageKey>,
        values: Vec<Option<StorageSlotValue>>,
        mut codes: BTreeSet<B256>,
    ) -> Result<(), ExecutionError> {
        // Insertion order identifies both the conflict owner and the final
        // QMDB write. An absent record still takes one position.
        let parent = Arc::get_mut(&mut self.snapshot).expect("execution workers have joined");
        parent.accounts.reserve(addresses.len());
        for (address, record) in addresses.into_iter().zip(records) {
            collect_code(record.as_ref(), &mut codes);
            parent.insert_account(address, record);
        }
        parent.storage.reserve(slots.len());
        for ((address, slot), value) in slots.into_iter().zip(values) {
            parent.insert_storage(
                address,
                slot,
                value.as_ref().map_or(U256::ZERO, storage_value_u256),
            );
        }
        self.load_code(codes).await
    }

    async fn load_code(&mut self, mut hashes: BTreeSet<B256>) -> Result<(), ExecutionError> {
        let parent = Arc::get_mut(&mut self.snapshot).expect("execution workers have joined");
        hashes.retain(|hash| !parent.codes.contains_key(hash));
        if hashes.is_empty() {
            return Ok(());
        }

        // A code hash can be shared by many accounts. Decode each blob once.
        let keys: Vec<_> = hashes.iter().copied().map(code_hash_key).collect();
        let values = self.code.get_many(&keys).await.map_err(map_batch_err)?;
        for (hash, value) in hashes.into_iter().zip(values) {
            parent.insert_code(hash, value.map_or_else(Bytes::new, |code| code.0));
        }
        Ok(())
    }
}

/// A warm execution only needs QMDB positions for the final writes.
/// A cold execution already acquired positions when it loaded the reads.
pub(crate) enum Commit<E: Context + Spawner, S: Strategy> {
    Loaded(StagedState<E, S>),
    Changed(EvmUnmerkleized<E, S>),
}

impl<E: Context + Spawner, S: Strategy> Commit<E, S> {
    pub(crate) fn reads(&self) -> Option<Arc<PreloadedDb>> {
        match self {
            Self::Loaded(staged) => Some(Arc::clone(staged.snapshot())),
            Self::Changed(_) => None,
        }
    }

    pub(crate) async fn commit(
        self,
        mut diff: StateDiff,
        strategy: &impl Strategy,
    ) -> Result<(EvmMerkleized<E, S>, StateDiff), ExecutionError> {
        // Positions are local to the supplied batch, even when the EVM
        // already knows the value of every key.
        let (accounts, storage, mut code, account_writes, storage_writes) = match self {
            Self::Loaded(staged) => {
                let accounts = writes(
                    staged.accounts.len(),
                    &staged.snapshot.accounts,
                    diff.accounts.iter().map(|a| (a.address, record(a))),
                    account_key,
                );
                let storage = writes(
                    staged.storage.len(),
                    &staged.snapshot.storage,
                    diff.storage.iter().map(|s| ((s.address, s.slot), word(s))),
                    |(address, slot)| storage_db_key(address, slot),
                );
                (
                    staged.accounts,
                    staged.storage,
                    staged.code,
                    accounts,
                    storage,
                )
            }
            Self::Changed((accounts, storage, code)) => {
                // The diff has one entry per changed key. Its positions are
                // the QMDB write positions until the export sort below.
                let addresses = diff
                    .accounts
                    .iter()
                    .map(|a| account_key(a.address))
                    .collect::<Vec<_>>();
                let slots =
                    storage_db_keys(diff.storage.iter().map(|s| (s.address, s.slot)), strategy);
                let ((accounts, _), (storage, _)) =
                    futures::try_join!(accounts.stage(&addresses), storage.stage(&slots))
                        .map_err(map_batch_err)?;
                let a = diff
                    .accounts
                    .iter()
                    .map(|a| record(a).map_or(Slot::Delete, Slot::Put))
                    .collect();
                let s = diff
                    .storage
                    .iter()
                    .map(|s| word(s).map_or(Slot::Delete, Slot::Put))
                    .collect();
                (accounts, storage, code, (a, Vec::new()), (s, Vec::new()))
            }
        };

        // Code is append-only. Skip blobs already present in the parent.
        if !diff.code.is_empty() {
            let keys: Vec<_> = diff.code.iter().map(|c| code_hash_key(c.hash)).collect();
            let existing = code.get_many(&keys).await.map_err(map_batch_err)?;
            for ((key, entry), previous) in keys.into_iter().zip(&diff.code).zip(existing) {
                if previous.is_none() {
                    let bytes = CodeBytes::new(entry.code.clone())
                        .map_err(|e| ExecutionError::Invalid(e.to_string()))?;
                    code = code.set(key, bytes);
                }
            }
        }

        // QMDB consumes positions. The cache and the sink consume sorted keys.
        let ordered = strategy.spawn(diff.accounts.len() + diff.storage.len(), move |pool| {
            diff.sort_keys(&pool);
            diff
        });
        let roots = futures::try_join!(
            accounts.merkleize(account_writes.0, account_writes.1),
            storage.merkleize(storage_writes.0, storage_writes.1),
            code.merkleize(),
        )
        .map_err(map_batch_err)?;
        Ok((roots, ordered.await))
    }
}

pub(super) fn record(a: &AccountDiff) -> Option<AccountRecord> {
    a.record().filter(|record| !record.is_empty())
}

fn word(s: &StorageDiff) -> Option<StorageSlotValue> {
    (!s.value.is_zero()).then(|| storage_slot_value(s.value))
}

fn collect_code(record: Option<&AccountRecord>, hashes: &mut BTreeSet<B256>) {
    if let Some(record) = record
        && record.code_hash != KECCAK256_EMPTY
        && record.code_hash != B256::ZERO
    {
        hashes.insert(record.code_hash);
    }
}

fn writes<K: Hash + Eq, V, D>(
    count: usize,
    indices: &alloy_primitives::map::IndexMap<K, impl Sized, ahash::RandomState>,
    changes: impl Iterator<Item = (K, Option<V>)>,
    db_key: impl Fn(K) -> D,
) -> Writes<D, V> {
    // Genesis and writes that never read their previous value can be unstaged.
    let mut slots = std::iter::repeat_with(|| Slot::Keep)
        .take(count)
        .collect::<Vec<_>>();
    let mut unstaged = Vec::new();
    for (key, value) in changes {
        if let Some(index) = indices.get_index_of(&key).filter(|&index| index < count) {
            slots[index] = value.map_or(Slot::Delete, Slot::Put);
        } else {
            unstaged.push((db_key(key), value));
        }
    }
    (slots, unstaged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{EvmDatabases, GenesisAccount, db_configs, merge_genesis_and_diff};
    use alloy_primitives::{bytes, keccak256};
    use commonware_glue::stateful::db::{DatabaseSet, Merkleized as _};
    use commonware_runtime::{
        Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use commonware_utils::{NZU16, NZUsize};
    use evm2::evm::DatabaseRef as _;

    type Databases = EvmDatabases<deterministic::Context, Sequential>;

    #[test]
    fn batch_keys_follow_the_original_storage_slots() {
        let keys = (0..513u64)
            .map(|n| (Address::repeat_byte(n as u8), U256::from(n)))
            .collect::<Vec<_>>();
        let actual = storage_db_keys(keys.iter().copied(), &Sequential);
        let expected = keys
            .into_iter()
            .map(|(address, slot)| storage_db_key(address, slot))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }

    #[test]
    fn identical_code_is_stored_once_per_branch_across_restart() {
        deterministic::Runner::default().start(|context| async move {
            let config = || {
                let cache = CacheRef::new(NZU16!(4096), NZUsize!(64));
                db_configs::<deterministic::Context, _>("code", cache, Sequential)
            };
            let commit = |batch: Commit<deterministic::Context, Sequential>, diff| async move {
                Box::pin(batch.commit(diff, &Sequential)).await.unwrap()
            };
            let db = Databases::init(context.child("initial"), config(), None).await;
            let [a, b, c, d, e, f] = [1, 2, 3, 4, 5, 6].map(Address::repeat_byte);
            let runtime = bytes!("602a5f5260205ff3");
            let hash = keccak256(&runtime);
            let record = AccountRecord {
                nonce: 1,
                code_hash: hash,
                ..Default::default()
            };
            let deploy = |address| {
                StateDiff::from_maps(
                    [(address, Some(record))].into(),
                    Default::default(),
                    [(hash, runtime.clone())].into(),
                    Default::default(),
                )
            };

            // Two genesis contracts and the first deployment share one Set.
            //
            //   initial --+-- A, B, C --> empty --> D
            //             +-- D
            let genesis = GenesisAccount {
                nonce: 1,
                code: runtime.clone(),
                ..Default::default()
            };
            let diff =
                merge_genesis_and_diff(&[(a, genesis.clone()), (b, genesis)].into(), &deploy(c));
            assert_eq!(diff.code.len(), 1);
            let initial = db.committed_targets().await.2;
            let batches = Databases::new_batches(&db.readers()).await.unwrap();
            let (first, _) = commit(Commit::Changed(batches), diff).await;
            assert_eq!(first.2.target().range.end(), initial.range.end() + 2);

            // A sibling with no copy in its ancestry needs its own Set.
            let sibling = Databases::new_batches(&db.readers()).await.unwrap();
            let (sibling, _) = commit(Commit::Changed(sibling), deploy(d)).await;
            assert_eq!(sibling.2.target(), first.2.target());
            drop(sibling);

            // An unapplied grandparent supplies the shared code. The next
            // account still appears in the diff, but only the Commit is added.
            let gap = Commit::Changed(Databases::fork_batches(&first));
            let (gap, _) = commit(gap, StateDiff::default()).await;
            let empty = Databases::fork_batches(&gap)
                .2
                .merkleize()
                .await
                .unwrap()
                .target();
            let staged = StagedState::stage(
                Databases::fork_batches(&gap),
                vec![a, b, c, d],
                vec![],
                PreloadedDb::default(),
                &Sequential,
            )
            .await
            .unwrap();
            for address in [a, b, c] {
                assert_eq!(staged.snapshot().accounts[&address], Some(record));
            }
            assert_eq!(staged.snapshot().codes.len(), 1);
            let (again, exported) = commit(Commit::Loaded(staged), deploy(d)).await;
            assert_eq!(again.2.target(), empty);
            assert_eq!(exported, deploy(d));

            // Rebuild the index from the durable target with an empty page cache.
            let db = db.apply(first).await.apply(gap).await.apply(again).await;
            let targets = db.committed_targets().await;
            let (db, snapshots, sync) = db.finalize().await;
            assert!(sync.durable().await);
            drop((db, snapshots));
            let db = Databases::init(context.child("reopen"), config(), Some(targets)).await;
            let batches = Databases::new_batches(&db.readers()).await.unwrap();
            assert_eq!(batches.0.get(&account_key(d)).await.unwrap(), Some(record));
            let code = batches.2.get(&code_hash_key(hash)).await.unwrap().unwrap();
            assert_eq!(code.0, runtime);

            // A mixed batch adds only the new runtime and the block's Commit.
            let other = bytes!("602b5f5260205ff3");
            let new_hash = keccak256(&other);
            let fresh = AccountRecord {
                code_hash: new_hash,
                ..record
            };
            let diff = StateDiff::from_maps(
                [(e, Some(record)), (f, Some(fresh))].into(),
                Default::default(),
                [(hash, runtime), (new_hash, other.clone())].into(),
                Default::default(),
            );
            let reference = Databases::new_batches(&db.readers())
                .await
                .unwrap()
                .2
                .set(code_hash_key(new_hash), CodeBytes::new(other).unwrap())
                .merkleize()
                .await
                .unwrap();
            let (mixed, exported) = commit(Commit::Changed(batches), diff).await;
            assert_eq!(mixed.2.target(), reference.target());
            assert_eq!(mixed.2.target().range.end(), empty.range.end() + 2);
            assert_eq!(exported.code.len(), 2);
        });
    }

    #[test]
    fn staged_and_expanded_reads_match_explicit_writes() {
        deterministic::Runner::default().start(|context| async move {
            // Execute over a pending parent, before any of its writes are applied.
            let cache = CacheRef::new(NZU16!(4096), NZUsize!(64));
            let config = db_configs::<deterministic::Context, _>("staged", cache, Sequential);
            let db = Databases::init(context, config, None).await;
            let (accounts, storage, code) = Databases::new_batches(&db.readers()).await.unwrap();
            let [a, b, c] = [1, 2, 3].map(Address::repeat_byte);
            let record = AccountRecord {
                nonce: 1,
                ..Default::default()
            };
            let accounts = accounts
                .write(account_key(a), Some(record))
                .write(account_key(b), Some(record));
            let storage = storage.write(
                storage_db_key(a, U256::ZERO),
                Some(storage_slot_value(U256::ONE)),
            );
            let parent = (
                accounts.merkleize().await.unwrap(),
                storage.merkleize().await.unwrap(),
                code.merkleize().await.unwrap(),
            );

            // Expand a missing account and a slot without renumbering the original reads.
            let staged = StagedState::stage(
                Databases::fork_batches(&parent),
                vec![b],
                vec![(a, U256::ONE)],
                PreloadedDb::default(),
                &Sequential,
            )
            .await
            .unwrap();
            assert_eq!(staged.snapshot().accounts.get_index_of(&b), Some(0));

            // A worker reads the previous prefix while QMDB resolves the
            // next one. A speculative zero must still force ordered replay.
            let prefix = Arc::clone(staged.snapshot());
            let worker = async move {
                assert_eq!(prefix.get_storage(&a, &U256::ZERO).unwrap(), U256::ZERO);
                assert_eq!(prefix.accounts.get_index_of(&b), Some(0));
                assert!(!prefix.accounts.contains_key(&a));
            };
            let (staged, ()) = staged
                .expand_while(
                    vec![a, b],
                    vec![(a, U256::ZERO), (a, U256::ONE)],
                    BTreeSet::new(),
                    &Sequential,
                    worker,
                )
                .await
                .unwrap();
            let misses = staged.snapshot().take_misses();
            assert_eq!(misses.storage, [(a, U256::ZERO)].into());
            let staged = staged.expand(misses).await.unwrap();
            assert_eq!(staged.storage.len(), 2);
            assert_eq!(staged.accounts.len(), 2);
            let db = staged.snapshot();
            assert_eq!(db.accounts.get_index_of(&b), Some(0));
            assert_eq!(db.accounts.get_index_of(&a), Some(1));
            assert_eq!(db.accounts[&b], Some(record));
            assert_eq!(db.accounts[&a], Some(record));
            assert_eq!(db.storage[&(a, U256::ZERO)], U256::ONE);
            assert_eq!(db.storage[&(a, U256::ONE)], U256::ZERO);

            // Keep a, delete b, create an unread c and update both storage slots.
            let diff = StateDiff::from_maps(
                [(b, None), (c, Some(record))].into(),
                [((a, U256::ZERO), U256::ZERO), ((a, U256::ONE), U256::ONE)].into(),
                Default::default(),
                Default::default(),
            );
            let mut input = diff.clone();
            input.storage.reverse();
            // A decoded parent needs positions only for writes. Both paths
            // must publish the same diff and commit the same journal.
            let (warm, sorted) = Box::pin(
                Commit::Changed(Databases::fork_batches(&parent))
                    .commit(input.clone(), &Sequential),
            )
            .await
            .unwrap();
            assert_eq!(sorted, diff);
            let (actual, published) = Box::pin(Commit::Loaded(staged).commit(input, &Sequential))
                .await
                .unwrap();
            assert_eq!(published, diff);
            assert_eq!(actual.0.root(), warm.0.root());
            assert_eq!(actual.1.root(), warm.1.root());
            assert_eq!(actual.0.target(), warm.0.target());
            assert_eq!(actual.1.target(), warm.1.target());

            // Check both paths against explicit writes to the same parent.
            let (accounts, storage, _) = Databases::fork_batches(&parent);
            let accounts = accounts
                .write(account_key(b), None)
                .write(account_key(c), Some(record));
            let storage = storage.write(storage_db_key(a, U256::ZERO), None).write(
                storage_db_key(a, U256::ONE),
                Some(storage_slot_value(U256::ONE)),
            );
            assert_eq!(actual.0.root(), accounts.merkleize().await.unwrap().root());
            assert_eq!(actual.1.root(), storage.merkleize().await.unwrap().root());
        });
    }
}
