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
    AccountKey, AccountRecord, CodeBytes, StateDiff, StorageSlotValue,
    state::{account_key, code_hash_key, storage_db_key, storage_slot_value, storage_value_u256},
};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use commonware_cryptography::blake3;
use commonware_cryptography_blake3::Blake3;
use commonware_glue::stateful::{
    ExecutionError,
    db::{Unmerkleized as _, current::CurrentStaged, qmdb::Unmerkleized},
};
use commonware_parallel::Strategy;
use commonware_runtime::Spawner;
use commonware_storage::{
    Context,
    index::partitioned::unordered::Index,
    journal::contiguous::fixed::Journal,
    mmr,
    qmdb::current::{batch::Slot, unordered::fixed},
    translator::TwoCap,
};
use std::{collections::BTreeSet, hash::Hash, sync::Arc};

type Staged<E, S, K, V> = CurrentStaged<
    mmr::Family,
    E,
    Journal<E, fixed::Operation<mmr::Family, K, V>>,
    Index<TwoCap, mmr::Location, 1>,
    Blake3,
    fixed::Update<K, V>,
    32,
    S,
>;

type StorageKey = (Address, U256);
type Writes<K, V> = (Vec<Slot<V>>, Vec<(K, Option<V>)>);

pub(crate) struct StagedState<E: Context + Spawner, S: Strategy> {
    accounts: Staged<E, S, AccountKey, AccountRecord>,
    storage: Staged<E, S, blake3::Digest, StorageSlotValue>,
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
        mut db: PreloadedDb,
        strategy: &impl Strategy,
    ) -> Result<Self, ExecutionError> {
        // Only the immutable code database can be read independently of the staged slots.
        let (accounts, storage, code) = batches;
        let account_keys: Vec<_> = addresses.iter().copied().map(account_key).collect();
        let storage_keys = strategy.map_collect_vec(&slots, |&(a, s)| storage_db_key(a, s));
        let ((accounts, records), (storage, values)) =
            futures::try_join!(accounts.stage(&account_keys), storage.stage(&storage_keys))
                .map_err(map_batch_err)?;

        // Resolve each key once. The position returned by the snapshot lookup
        // identifies both the conflict owner and the final QMDB write.
        let mut hashes = BTreeSet::new();
        db.accounts.reserve(addresses.len());
        for (address, record) in addresses.into_iter().zip(records) {
            collect_code(record.as_ref(), &mut hashes);
            db.insert_account(address, record);
        }
        db.storage.reserve(slots.len());
        for ((address, slot), value) in slots.into_iter().zip(values) {
            db.insert_storage(
                address,
                slot,
                value.as_ref().map_or(U256::ZERO, storage_value_u256),
            );
        }
        let mut state = Self {
            accounts,
            storage,
            code,
            snapshot: Arc::new(db),
        };
        state.load_code(hashes).await?;
        Ok(state)
    }

    pub(crate) const fn snapshot(&self) -> &Arc<PreloadedDb> {
        &self.snapshot
    }

    pub(crate) fn into_snapshot(self) -> PreloadedDb {
        Arc::into_inner(self.snapshot).expect("execution workers have joined")
    }

    /// Expansion only appends missing keys. Previously assigned slots stay valid.
    pub(crate) async fn expand(mut self, misses: StateMisses) -> Result<Self, ExecutionError> {
        let StateMisses {
            accounts,
            storage,
            mut codes,
        } = misses;
        let parent = Arc::get_mut(&mut self.snapshot).expect("execution workers have joined");

        // Account records can name bytecode that was unknown before this read.
        if !accounts.is_empty() {
            let keys: Vec<_> = accounts.iter().copied().map(account_key).collect();
            let (next, range, records) =
                self.accounts.expand(&keys).await.map_err(map_batch_err)?;
            self.accounts = next;
            for ((address, index), record) in accounts.into_iter().zip(range).zip(records) {
                assert_eq!(parent.accounts.len(), index);
                collect_code(record.as_ref(), &mut codes);
                parent.insert_account(address, record);
            }
        }

        // A staged zero is distinct from an unrequested slot.
        if !storage.is_empty() {
            let keys: Vec<_> = storage.iter().map(|&(a, s)| storage_db_key(a, s)).collect();
            let (next, range, values) = self.storage.expand(&keys).await.map_err(map_batch_err)?;
            self.storage = next;
            for ((key, index), value) in storage.into_iter().zip(range).zip(values) {
                assert_eq!(parent.storage.len(), index);
                parent.insert_storage(
                    key.0,
                    key.1,
                    value.as_ref().map_or(U256::ZERO, storage_value_u256),
                );
            }
        }
        self.load_code(codes).await?;
        Ok(self)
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

    pub(crate) async fn commit(
        mut self,
        diff: &StateDiff,
    ) -> Result<EvmMerkleized<E, S>, ExecutionError> {
        // Unread writes include the allocation applied with the first block.
        let (accounts, extra_accounts) = writes(
            self.accounts.len(),
            &self.snapshot.accounts,
            diff.accounts.iter().map(|a| {
                let record = AccountRecord {
                    nonce: a.nonce,
                    balance: a.balance,
                    code_hash: a.code_hash,
                };
                (
                    a.address,
                    (a.exists && !record.is_empty()).then_some(record),
                )
            }),
            account_key,
        );

        // Osaka only deletes contracts created in the same transaction. Clearing
        // their storage cannot remove a slot committed by an earlier block.
        let (storage, extra_storage) = writes(
            self.storage.len(),
            &self.snapshot.storage,
            diff.storage.iter().map(|s| {
                (
                    (s.address, s.slot),
                    (!s.value.is_zero()).then(|| storage_slot_value(s.value)),
                )
            }),
            |(address, slot)| storage_db_key(address, slot),
        );

        // Code is append-only. Skip blobs already present in the parent.
        if !diff.code.is_empty() {
            let keys: Vec<_> = diff.code.iter().map(|c| code_hash_key(c.hash)).collect();
            let existing = self.code.get_many(&keys).await.map_err(map_batch_err)?;
            for ((key, entry), previous) in keys.into_iter().zip(&diff.code).zip(existing) {
                if previous.is_none() {
                    let bytes = CodeBytes::new(entry.code.clone())
                        .map_err(|e| ExecutionError::Invalid(e.to_string()))?;
                    self.code = self.code.set(key, bytes);
                }
            }
        }

        // All three roots must describe the same block.
        futures::try_join!(
            self.accounts.merkleize(accounts, extra_accounts),
            self.storage.merkleize(storage, extra_storage),
            self.code.merkleize(),
        )
        .map_err(map_batch_err)
    }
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
    // The initial reads and the diff use the same key order. Walk them
    // together, skipping unmodified slots without hashing each write again.
    let mut changes = changes.peekable();
    let mut slots = indices
        .keys()
        .take(count)
        .map(
            |key| match changes.next_if(|(candidate, _)| candidate == key) {
                Some((_, value)) => value.map_or(Slot::Delete, Slot::Put),
                None => Slot::Keep,
            },
        )
        .collect::<Vec<_>>();
    assert_eq!(slots.len(), count);

    // Expansion appends keys out of order. Unread writes, including the
    // genesis allocation, have no position in the staged batch.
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
    use crate::state::{EvmDatabases, db_configs};
    use commonware_glue::stateful::db::{DatabaseSet, Merkleized as _};
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, buffer::paged::CacheRef, deterministic};
    use commonware_utils::{NZU16, NZUsize};

    type Databases = EvmDatabases<deterministic::Context, Sequential>;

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
            let misses = StateMisses {
                accounts: [a].into(),
                storage: [(a, U256::ZERO)].into(),
                ..Default::default()
            };
            let staged = staged.expand(misses).await.unwrap();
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
            let actual = Box::pin(staged.commit(&diff)).await.unwrap();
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
