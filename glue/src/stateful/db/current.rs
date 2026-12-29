//! [`Qmdb`] implementations for QMDB [`current`](commonware_storage::qmdb::current) databases.
//!
//! Batch reads consult the database at the time of the read for keys their batch chain does not
//! write, and return a `StaleRead` error once the database is at no state of that chain.

use crate::stateful::db::{
    Reader,
    qmdb::{BatchError, Merkleized, Qmdb, Unmerkleized},
};
use commonware_codec::Codec;
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_runtime::{Error as RuntimeError, Handle};
use commonware_storage::{
    Context,
    index::{Ordered as OrderedIndex, Unordered as UnorderedIndex},
    journal::{
        authenticated,
        contiguous::{Contiguous, Mutable, Snapshottable, variable},
    },
    merkle::{Graftable, Location},
    qmdb::{
        Error,
        any::{
            operation::{Operation, Update},
            ordered, unordered,
        },
        current::{
            Db,
            batch::{MerkleizedBatch, Slot, Staged, UnmerkleizedBatch},
        },
        operation::Key,
        sync,
        value::ValueEncoding,
    },
};
use core::borrow::Borrow;
use std::{ops::Range, sync::Arc};

/// A staged batch returned by [`Unmerkleized::stage`].
///
/// Reads return [`BatchError::Closed`] if the database is closed. If its state falls outside the
/// batch's chain, reads return [`Error::StaleRead`] wrapped in [`BatchError::Database`]. See the
/// batch validity rules on [`MerkleizedBatch`].
pub struct CurrentStaged<F, E, C, I, H, U, const N: usize, S>
where
    F: Graftable,
    E: Context,
    U: Update,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    S: Strategy,
    Operation<F, U>: Codec,
{
    staged: Staged<F, H, U, N, S>,
    db: Reader<Db<F, E, C, I, H, U, N, S>>,
}

impl<F, E, C, I, H, U, const N: usize, S> Unmerkleized<Db<F, E, C, I, H, U, N, S>>
where
    Db<F, E, C, I, H, U, N, S>: Qmdb<Batch = UnmerkleizedBatch<F, H, U, N, S>>,
    F: Graftable,
    E: Context,
    U: Update,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>> + 'static,
    H: Hasher,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// Sets the metadata committed by [`merkleize`](crate::stateful::db::Unmerkleized::merkleize).
    /// `None` clears it.
    ///
    /// The metadata carries over to a batch returned by [`Self::stage`].
    pub fn with_metadata(mut self, metadata: impl Into<Option<U::Value>>) -> Self {
        self.batch = self.batch.with_metadata(metadata);
        self
    }

    /// Reads a value by key, falling back to applied state.
    pub async fn get(&self, key: &U::Key) -> Result<Option<U::Value>, BatchError<F>> {
        let db = self.db.read().await?;
        Ok(self.batch.get(key, &db).await?)
    }

    /// Reads multiple values by key, falling back to applied state.
    ///
    /// Returns results in the same order as `keys`.
    pub async fn get_many(
        &self,
        keys: &[impl Borrow<U::Key> + Sync],
    ) -> Result<Vec<Option<U::Value>>, BatchError<F>> {
        let db = self.db.read().await?;
        Ok(self.batch.get_many(keys, &db).await?)
    }

    /// Reads multiple values and returns `(staged, values)` for the same keys.
    ///
    /// Returns results in the same order as `keys`.
    pub async fn stage(
        self,
        keys: &[impl Borrow<U::Key> + Sync],
    ) -> Result<(CurrentStaged<F, E, C, I, H, U, N, S>, Vec<Option<U::Value>>), BatchError<F>> {
        let Self { batch, db } = self;
        let (staged, values) = {
            let guard = db.read().await?;
            batch.stage(keys, &guard).await?
        };
        Ok((CurrentStaged { staged, db }, values))
    }

    /// Records an upsert (`Some`) or a delete (`None`) of `key`.
    pub fn write(mut self, key: U::Key, value: Option<U::Value>) -> Self {
        self.batch = self.batch.write(key, value);
        self
    }
}

impl<F, E, C, I, H, U, const N: usize, S> CurrentStaged<F, E, C, I, H, U, N, S>
where
    F: Graftable,
    E: Context,
    U: Update,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>> + 'static,
    H: Hasher,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// Sets the metadata committed by [`merkleize`](Self::merkleize), replacing any metadata set
    /// before staging. `None` clears it.
    pub fn with_metadata(mut self, metadata: impl Into<Option<U::Value>>) -> Self {
        self.staged = self.staged.with_metadata(metadata);
        self
    }

    /// The number of staged read slots: the keys passed to `stage` plus every
    /// [`expand`](Self::expand) range. [`merkleize`](Self::merkleize) takes one [`Slot`] per
    /// staged read.
    pub const fn len(&self) -> usize {
        self.staged.len()
    }

    /// Whether no reads are staged.
    pub const fn is_empty(&self) -> bool {
        self.staged.is_empty()
    }

    /// Expands this staged batch with more reads, returning `(self, range, values)`.
    ///
    /// Existing slots keep their positions. Newly read keys are appended to the staged read set
    /// and assigned the returned range of slots. Expansion does not deduplicate against previously
    /// staged keys and does not observe values computed for earlier staged slots but not yet
    /// passed to `merkleize`.
    pub async fn expand(
        self,
        keys: &[impl Borrow<U::Key> + Sync],
    ) -> Result<(Self, Range<usize>, Vec<Option<U::Value>>), BatchError<F>> {
        let Self { staged, db } = self;
        let (staged, range, values) = {
            let guard = db.read().await?;
            staged.expand(keys, &guard).await?
        };
        Ok((Self { staged, db }, range, values))
    }
}

impl<F, E, C, I, H, K, V, const N: usize, S>
    CurrentStaged<F, E, C, I, H, unordered::Update<K, V>, N, S>
where
    Db<F, E, C, I, H, unordered::Update<K, V>, N, S>:
        Qmdb<MerkleizedBatch = MerkleizedBatch<F, H, unordered::Update<K, V>, N, S>>,
    F: Graftable,
    E: Context,
    K: Key,
    V: ValueEncoding,
    C: Mutable<Item = Operation<F, unordered::Update<K, V>>>,
    I: UnorderedIndex<Value = Location<F>> + 'static,
    H: Hasher,
    S: Strategy,
    Operation<F, unordered::Update<K, V>>: Codec,
{
    /// Applies `slots` to staged reads and `unstaged` writes to unread keys, then merkleizes.
    ///
    /// `slots` holds one [`Slot`] per staged read, in the order of the keys passed to `stage`
    /// followed by each [`expand`](Self::expand) range. A key staged in several slots takes its
    /// last put or delete, and an unstaged write to a staged key wins. Metadata set through
    /// [`with_metadata`](Self::with_metadata), or before staging, is committed with the batch.
    ///
    /// # Panics
    ///
    /// Panics if `slots` does not hold one entry per staged read.
    pub async fn merkleize(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
    ) -> Result<Merkleized<Db<F, E, C, I, H, unordered::Update<K, V>, N, S>>, BatchError<F>> {
        let Self { staged, db } = self;
        let inner = {
            let guard = db.read().await?;
            staged.merkleize(slots, unstaged, &guard).await?
        };
        Ok(Merkleized::new(inner, db))
    }
}

impl<F, E, C, I, H, K, V, const N: usize, S>
    CurrentStaged<F, E, C, I, H, ordered::Update<K, V>, N, S>
where
    Db<F, E, C, I, H, ordered::Update<K, V>, N, S>:
        Qmdb<MerkleizedBatch = MerkleizedBatch<F, H, ordered::Update<K, V>, N, S>>,
    F: Graftable,
    E: Context,
    K: Key,
    V: ValueEncoding,
    C: Mutable<Item = Operation<F, ordered::Update<K, V>>>,
    I: OrderedIndex<Value = Location<F>> + 'static,
    H: Hasher,
    S: Strategy,
    Operation<F, ordered::Update<K, V>>: Codec,
{
    /// Applies `slots` to staged reads and `unstaged` writes to unread keys, then merkleizes.
    ///
    /// `slots` holds one [`Slot`] per staged read, in the order of the keys passed to `stage`
    /// followed by each [`expand`](Self::expand) range. A key staged in several slots takes its
    /// last put or delete, and an unstaged write to a staged key wins. Metadata set through
    /// [`with_metadata`](Self::with_metadata), or before staging, is committed with the batch.
    ///
    /// # Panics
    ///
    /// Panics if `slots` does not hold one entry per staged read.
    pub async fn merkleize(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
    ) -> Result<Merkleized<Db<F, E, C, I, H, ordered::Update<K, V>, N, S>>, BatchError<F>> {
        let Self { staged, db } = self;
        let inner = {
            let guard = db.read().await?;
            staged.merkleize(slots, unstaged, &guard).await?
        };
        Ok(Merkleized::new(inner, db))
    }
}

type VariableLog<F, E, U> = variable::Journal<E, Operation<F, U>>;
type VariableDb<F, E, I, H, U, const N: usize, S> = Db<F, E, VariableLog<F, E, U>, I, H, U, N, S>;

impl<F, E, I, H, K, V, const N: usize, S>
    CurrentStaged<F, E, VariableLog<F, E, ordered::Update<K, V>>, I, H, ordered::Update<K, V>, N, S>
where
    VariableDb<F, E, I, H, ordered::Update<K, V>, N, S>:
        Qmdb<Family = F, MerkleizedBatch = MerkleizedBatch<F, H, ordered::Update<K, V>, N, S>>,
    F: Graftable,
    E: Context,
    K: Key,
    V: ValueEncoding,
    I: OrderedIndex<Value = Location<F>> + 'static,
    H: Hasher,
    S: Strategy,
    Operation<F, ordered::Update<K, V>>: Codec,
{
    /// Like [`Self::merkleize`], also encode this batch's journal entries for a later apply.
    ///
    /// Use this when batches are usually applied in order. Clones share the encoded bytes until
    /// the batch is applied or all clones are dropped. Preparing a batch never publishes it.
    /// If apply includes pending ancestors, storage appends the whole chain in one call and
    /// discards this batch's encoding.
    ///
    /// # Errors
    ///
    /// Returns [`BatchError::Closed`] if the database is closed, or [`BatchError::Database`]
    /// if merkleization or encoding fails.
    ///
    /// # Panics
    ///
    /// Panics if the slot count differs from the staged read count.
    pub async fn merkleize_prepared(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
    ) -> Result<Merkleized<VariableDb<F, E, I, H, ordered::Update<K, V>, N, S>>, BatchError<F>>
    {
        let Self { staged, db } = self;
        let proposal = {
            let guard = db.read().await?;
            staged.merkleize_prepared(slots, unstaged, &guard).await?
        };
        let inner = Arc::clone(proposal.tip());
        Ok(Merkleized::prepared(
            inner,
            db,
            Box::new(move |db| Box::pin(proposal.apply(db))),
        ))
    }
}

impl<F, E, C, I, H, U, const N: usize, S> Merkleized<Db<F, E, C, I, H, U, N, S>>
where
    Db<F, E, C, I, H, U, N, S>: Qmdb<MerkleizedBatch = MerkleizedBatch<F, H, U, N, S>>,
    F: Graftable,
    E: Context,
    U: Update,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>> + 'static,
    H: Hasher,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// Reads a value by key, falling back to applied state.
    pub async fn get(&self, key: &U::Key) -> Result<Option<U::Value>, BatchError<F>> {
        let db = self.db.read().await?;
        Ok(self.inner.get(key, &db).await?)
    }

    /// Reads multiple values by key, falling back to applied state.
    ///
    /// Returns results in the same order as `keys`.
    pub async fn get_many(
        &self,
        keys: &[impl Borrow<U::Key> + Sync],
    ) -> Result<Vec<Option<U::Value>>, BatchError<F>> {
        let db = self.db.read().await?;
        Ok(self.inner.get_many(keys, &db).await?)
    }
}

impl<F, E, C, I, H, K, V, const N: usize, S> Qmdb
    for Db<F, E, C, I, H, unordered::Update<K, V>, N, S>
where
    Self: sync::Database<Family = F, Context = E, Digest = H::Digest, Hasher = H, Config: Send>,
    F: Graftable,
    E: Context,
    K: Key,
    V: ValueEncoding,
    C: Mutable<Item = Operation<F, unordered::Update<K, V>>> + Snapshottable,
    I: UnorderedIndex<Value = Location<F>> + 'static,
    H: Hasher,
    S: Strategy,
    Operation<F, unordered::Update<K, V>>: Codec,
{
    type Batch = UnmerkleizedBatch<F, H, unordered::Update<K, V>, N, S>;
    type MerkleizedBatch = MerkleizedBatch<F, H, unordered::Update<K, V>, N, S>;
    type Snapshot = Arc<authenticated::Snapshot<F, C::Reader, H, S>>;

    fn new_batch(&self) -> Self::Batch {
        self.new_batch()
    }

    fn new_child(parent: &Arc<Self::MerkleizedBatch>) -> Self::Batch {
        parent.new_batch()
    }

    async fn merkleize(&self, batch: Self::Batch) -> Result<Arc<Self::MerkleizedBatch>, Error<F>> {
        batch.merkleize(self).await
    }

    async fn apply_batch(self, batch: Arc<Self::MerkleizedBatch>) -> Result<Self, Error<F>> {
        self.apply_batch(batch).await
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Error<F>> {
        self.start_sync().await
    }

    async fn snapshot(self) -> Result<(Self, Self::Snapshot), Error<F>> {
        let (db, snapshot) = self.snapshot().await?;
        Ok((db, Arc::new(snapshot)))
    }

    fn prefetch_floor(
        &self,
        batch: &Arc<Self::MerkleizedBatch>,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static {
        self.prefetch_child_floor(batch)
    }
}

impl<F, E, C, I, H, K, V, const N: usize, S> Qmdb for Db<F, E, C, I, H, ordered::Update<K, V>, N, S>
where
    Self: sync::Database<Family = F, Context = E, Digest = H::Digest, Hasher = H, Config: Send>,
    F: Graftable,
    E: Context,
    K: Key,
    V: ValueEncoding,
    C: Mutable<Item = Operation<F, ordered::Update<K, V>>> + Snapshottable,
    I: OrderedIndex<Value = Location<F>> + 'static,
    H: Hasher,
    S: Strategy,
    Operation<F, ordered::Update<K, V>>: Codec,
{
    type Batch = UnmerkleizedBatch<F, H, ordered::Update<K, V>, N, S>;
    type MerkleizedBatch = MerkleizedBatch<F, H, ordered::Update<K, V>, N, S>;
    type Snapshot = Arc<authenticated::Snapshot<F, C::Reader, H, S>>;

    fn new_batch(&self) -> Self::Batch {
        self.new_batch()
    }

    fn new_child(parent: &Arc<Self::MerkleizedBatch>) -> Self::Batch {
        parent.new_batch()
    }

    async fn merkleize(&self, batch: Self::Batch) -> Result<Arc<Self::MerkleizedBatch>, Error<F>> {
        batch.merkleize(self).await
    }

    async fn apply_batch(self, batch: Arc<Self::MerkleizedBatch>) -> Result<Self, Error<F>> {
        self.apply_batch(batch).await
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Error<F>> {
        self.start_sync().await
    }

    async fn snapshot(self) -> Result<(Self, Self::Snapshot), Error<F>> {
        let (db, snapshot) = self.snapshot().await?;
        Ok((db, Arc::new(snapshot)))
    }

    fn prefetch_floor(
        &self,
        batch: &Arc<Self::MerkleizedBatch>,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static {
        self.prefetch_child_floor(batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{
        db::{
            DatabaseSet, InitError, ManagedDb, Reader, Single, StateSyncDb, Unmerkleized,
            cell::tests::split,
        },
        tests::mocks::apply_durably,
    };
    use commonware_codec::FixedSize;
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Metrics as _, Runner as _, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic::{
            self, Config as DeterministicConfig, FaultConfig, PartialWriteMode, WriteConfig,
        },
        telemetry::metrics::metric_samples,
    };
    use commonware_storage::{
        journal::{
            authenticated::Config as MerkleConfig,
            contiguous::{
                fixed::Config as FixedJournalConfig, variable::Config as VariableJournalConfig,
            },
        },
        merkle::{mmb, mmr},
        qmdb::{
            any::unordered::fixed::Operation as FixedOperation,
            current::{
                Config as CurrentConfig,
                ordered::{fixed as ordered_fixed, variable as ordered_variable},
                unordered::{fixed, variable},
            },
        },
        translator::TwoCap,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, non_empty_range, probability};
    use rstest::rstest;
    use std::num::{NonZeroU16, NonZeroUsize};

    type FixedDb = fixed::Db<
        mmr::Family,
        deterministic::Context,
        Digest,
        Digest,
        Sha256,
        TwoCap,
        64,
        Sequential,
    >;
    type OrderedFixedDb = ordered_fixed::Db<
        mmr::Family,
        deterministic::Context,
        Digest,
        Digest,
        Sha256,
        TwoCap,
        64,
        Sequential,
    >;
    type OrderedVariableDb = ordered_variable::Db<
        mmr::Family,
        deterministic::Context,
        Digest,
        Digest,
        Sha256,
        TwoCap,
        64,
        Sequential,
    >;

    /// The unordered variable wrapper accepts variable-length keys.
    type VariableDb = variable::Db<
        mmr::Family,
        deterministic::Context,
        Vec<u8>,
        Digest,
        Sha256,
        TwoCap,
        64,
        Sequential,
    >;

    const PAGE_SIZE: NonZeroU16 = NZU16!(101);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(11);

    fn fixed_config(suffix: &str) -> CurrentConfig<TwoCap, FixedJournalConfig, Sequential> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        CurrentConfig {
            merkle: MerkleConfig {
                partition: format!("stateful-current-metadata-{suffix}"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: Default::default(),
            },
            log: FixedJournalConfig {
                partition: format!("stateful-current-log-{suffix}"),
                items_per_blob: NZU64!(7),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            grafted_metadata_partition: format!("stateful-current-grafted-{suffix}"),
            translator: TwoCap,
            init_buffer: NZUsize!(1 << 21),
            init_concurrency: NZUsize!(2),
        }
    }

    fn variable_config(
        suffix: &str,
    ) -> CurrentConfig<TwoCap, VariableJournalConfig<((), ())>, Sequential> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        CurrentConfig {
            merkle: MerkleConfig {
                partition: format!("stateful-current-metadata-{suffix}"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: Default::default(),
            },
            log: VariableJournalConfig {
                partition: format!("stateful-current-log-{suffix}"),
                items_per_section: NZU64!(7),
                compression: None,
                codec_config: ((), ()),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            grafted_metadata_partition: format!("stateful-current-grafted-{suffix}"),
            translator: TwoCap,
            init_buffer: NZUsize!(1 << 21),
            init_concurrency: NZUsize!(2),
        }
    }

    fn assert_managed_db<T: ManagedDb<deterministic::Context>>() {}

    fn assert_state_sync_db<T, R>()
    where
        T: StateSyncDb<deterministic::Context, R>,
    {
    }

    fn assert_database_set<T: crate::stateful::db::DatabaseSet<deterministic::Context>>() {}

    #[test]
    fn ordered_current_db_trait_impls_compile() {
        assert_managed_db::<OrderedFixedDb>();
        assert_managed_db::<OrderedVariableDb>();
        assert_state_sync_db::<OrderedFixedDb, Arc<OrderedFixedDb>>();
        assert_state_sync_db::<OrderedVariableDb, Arc<OrderedVariableDb>>();
        assert_database_set::<Single<OrderedFixedDb>>();
        assert_database_set::<Single<OrderedVariableDb>>();
    }

    #[test]
    fn variable_current_db_trait_impls_compile() {
        assert_managed_db::<VariableDb>();
        assert_state_sync_db::<VariableDb, Arc<VariableDb>>();
        assert_database_set::<Single<VariableDb>>();
    }

    #[test]
    fn ordered_fixed_managed_db_applies_batch_and_proves_exclusion() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_config("ordered-fixed-managed-db");
            let db = <OrderedFixedDb as ManagedDb<_>>::init(context.child("db"), config, None)
                .await
                .unwrap();
            let (writer, reader) = split(db);
            let key = Sha256::hash(&[b"key"]);
            let value = Sha256::hash(&[b"value"]);
            let metadata = Sha256::hash(&[b"metadata"]);
            let missing = Sha256::hash(&[b"missing"]);

            let batch = ManagedDb::new_batch(reader.clone())
                .await
                .unwrap()
                .write(key, Some(value))
                .with_metadata(metadata);
            let merkleized = crate::stateful::db::Unmerkleized::merkleize(batch)
                .await
                .unwrap();
            let expected_root = merkleized.root();

            let _writer = apply_durably(writer, merkleized).await;

            let guard = reader.read().await.unwrap();
            assert_eq!(guard.root(), expected_root);
            assert_eq!(guard.get(&key).await.unwrap(), Some(value));

            let proof = guard.exclusion_proof(&missing).await.unwrap();
            assert!(proof.verify::<Sha256>(&missing, &guard.root()));
        });
    }

    /// The glue staged wrapper (`CurrentUnmerkleized::stage` -> `CurrentStaged::expand` ->
    /// `CurrentStaged::merkleize`) must return the same values and root as an explicit `get_many` +
    /// `write` + `merkleize`, including a staged delete, an unstaged write, and metadata flow (both
    /// set on the staged handle via `with_metadata` and carried from before staging). This guards
    /// metadata flow and db-handle pairing through the wrapper.
    #[test]
    fn ordered_fixed_staged_merkleize_matches_explicit_writes() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_config("ordered-fixed-glue-staged");
            let db = <OrderedFixedDb as ManagedDb<_>>::init(context.child("db"), config, None)
                .await
                .unwrap();
            let (writer, reader) = split(db);

            let key = |i: u64| Sha256::hash(&[&i.to_be_bytes()]);
            let val = |i: u64| Sha256::hash(&[&(i + 10_000).to_be_bytes()]);
            let metadata = Sha256::hash(&[b"metadata"]);

            // Seed keys 0..50 and persist them.
            let mut seed = ManagedDb::new_batch(reader.clone()).await.unwrap();
            for i in 0..50u64 {
                seed = seed.write(key(i), Some(val(i)));
            }
            let merkleized = crate::stateful::db::Unmerkleized::merkleize(seed)
                .await
                .unwrap();
            let _writer = apply_durably(writer, merkleized).await;

            // Read set: key(1) updated, key(2) deleted, key(999) missing -> created.
            let keys = [key(1), key(2), key(999)];
            let slots = vec![Slot::Put(val(1_000)), Slot::Delete, Slot::Put(val(1_001))];
            let unstaged = vec![(key(3), Some(val(1_002)))];

            // Explicit path.
            let mut explicit = ManagedDb::new_batch(reader.clone()).await.unwrap();
            let explicit_values = explicit.get_many(&keys).await.unwrap();
            for (key, slot) in keys.iter().zip(&slots) {
                let value = match slot {
                    Slot::Put(value) => Some(*value),
                    Slot::Delete => None,
                    Slot::Keep => unreachable!("every staged read must be written"),
                };
                explicit = explicit.write(*key, value);
            }
            for (k, v) in &unstaged {
                explicit = explicit.write(*k, *v);
            }
            let explicit_root =
                crate::stateful::db::Unmerkleized::merkleize(explicit.with_metadata(metadata))
                    .await
                    .unwrap()
                    .root();

            // Staged path, with metadata set on the staged handle.
            let staged_batch = ManagedDb::new_batch(reader.clone()).await.unwrap();
            let split = 2;
            let (staged, mut staged_values) = staged_batch.stage(&keys[..split]).await.unwrap();
            let (staged, range, suffix_values) = staged.expand(&keys[split..]).await.unwrap();
            assert_eq!(range, split..keys.len());
            assert_eq!(staged.len(), keys.len());
            assert!(!staged.is_empty());
            staged_values.extend(suffix_values);
            let staged_root = staged
                .with_metadata(metadata)
                .merkleize(slots.clone(), unstaged.clone())
                .await
                .unwrap()
                .root();

            assert_eq!(explicit_values, staged_values);
            assert_eq!(explicit_root, staged_root);

            // Metadata set before staging must be carried through to staged merkleize.
            let carried_batch = ManagedDb::new_batch(reader.clone())
                .await
                .unwrap()
                .with_metadata(metadata);
            let (staged, carried_values) = carried_batch.stage(&keys.each_ref()).await.unwrap();
            let carried_root = staged
                .merkleize(slots.clone(), unstaged.clone())
                .await
                .unwrap()
                .root();
            assert_eq!(explicit_values, carried_values);
            assert_eq!(explicit_root, carried_root);
        });
    }

    #[rstest]
    #[case::in_order(true)]
    #[case::together(false)]
    fn prepared_batches_survive_cache_clones(#[case] apply_parent_first: bool) {
        fn assert_send<T: Send>(_: &T) {}

        type Set = Single<
            ordered_variable::partitioned::p256::Db<
                mmb::Family,
                deterministic::Context,
                Digest,
                Digest,
                Sha256,
                TwoCap,
                32,
                Sequential,
            >,
        >;
        deterministic::Runner::default().start(|context| async move {
            let mut set = Set::init(context.child("db"), variable_config("prepared"), None).await;
            let reader = set.reader();
            let initial = set.committed_targets().await;
            let key = Sha256::hash(&[b"key"]);
            let value = Sha256::hash(&[b"value"]);
            let staged = async || {
                Set::new_batches(&reader)
                    .await
                    .unwrap()
                    .stage(&[key])
                    .await
                    .unwrap()
                    .0
            };
            let appends = || {
                metric_samples(&context.encode(), "append_prepared_calls_total")
                    .map(|(_, value)| value.parse::<u64>().unwrap())
                    .sum::<u64>()
            };
            let before = appends();
            let slots = vec![Slot::Put(value)];
            let reference = staged()
                .await
                .merkleize(slots.clone(), vec![])
                .await
                .unwrap();
            let prepared = staged().await.merkleize_prepared(slots, vec![]);
            // Application::process must be able to await this future in a Send task.
            assert_send(&prepared);
            let parent = prepared.await.unwrap();
            assert_eq!(parent.root(), reference.root());
            assert!(Set::matches_sync_targets(&parent, &reference.target()));

            // Discard a competing proposal while the winner is still speculative.
            let rejected = staged()
                .await
                .merkleize_prepared(vec![Slot::Delete], vec![])
                .await
                .unwrap();
            assert_ne!(rejected.root(), parent.root());
            drop(rejected);
            let (child, values) = Set::fork_batches(&parent).stage(&[key]).await.unwrap();
            assert_eq!(values, [Some(value)]);
            let child = child
                .merkleize_prepared(vec![Slot::Delete], vec![])
                .await
                .unwrap();
            assert_eq!(set.committed_targets().await, initial);
            assert_eq!(appends(), before);

            // Apply a clone while the cache still holds the original at each height.
            if apply_parent_first {
                set = set.apply(parent.clone()).await;
                assert_eq!(set.committed_targets().await, parent.target());
                assert_eq!(parent.get(&key).await.unwrap(), Some(value));
                assert_eq!(appends(), before + 1);
            }
            set = set.apply(child.clone()).await;
            assert_eq!(set.committed_targets().await, child.target());
            assert_eq!(reader.read().await.unwrap().root(), child.root());
            assert_eq!(child.get(&key).await.unwrap(), None);
            // A combined append re-encodes the pending suffix instead of reusing either batch.
            assert_eq!(appends() - before, if apply_parent_first { 2 } else { 0 });
        });
    }

    #[test]
    fn ordered_variable_managed_db_applies_batch_and_proves_exclusion() {
        deterministic::Runner::default().start(|context| async move {
            let config = variable_config("ordered-variable-managed-db");
            let db = <OrderedVariableDb as ManagedDb<_>>::init(context.child("db"), config, None)
                .await
                .unwrap();
            let (writer, reader) = split(db);
            let key = Sha256::hash(&[b"key"]);
            let value = Sha256::hash(&[b"value"]);
            let metadata = Sha256::hash(&[b"metadata"]);
            let missing = Sha256::hash(&[b"missing"]);

            let batch = ManagedDb::new_batch(reader.clone())
                .await
                .unwrap()
                .write(key, Some(value))
                .with_metadata(metadata);
            let merkleized = crate::stateful::db::Unmerkleized::merkleize(batch)
                .await
                .unwrap();
            let expected_root = merkleized.root();

            let _writer = apply_durably(writer, merkleized).await;

            let guard = reader.read().await.unwrap();
            assert_eq!(guard.root(), expected_root);
            assert_eq!(guard.get(&key).await.unwrap(), Some(value));

            let proof = guard.exclusion_proof(&missing).await.unwrap();
            assert!(proof.verify::<Sha256>(&missing, &guard.root()));
        });
    }

    #[test]
    fn ordered_managed_db_matches_sync_target_rejects_wrong_ops_root_and_range() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_config("ordered-matches-sync-target");
            let db =
                <OrderedFixedDb as ManagedDb<_>>::init(context.child("db"), config.clone(), None)
                    .await
                    .unwrap();
            let (_writer, reader) = split(db);

            let key = Sha256::hash(&[b"key"]);
            let value = Sha256::hash(&[b"value"]);
            let metadata = Sha256::hash(&[b"metadata"]);

            let batch = ManagedDb::new_batch(reader.clone())
                .await
                .unwrap()
                .write(key, Some(value))
                .with_metadata(metadata);
            let merkleized = crate::stateful::db::Unmerkleized::merkleize(batch)
                .await
                .unwrap();

            let verification_db = <OrderedFixedDb as ManagedDb<_>>::init(
                context.child("verification_db"),
                fixed_config("ordered-matches-sync-target-verification"),
                None,
            )
            .await
            .unwrap();
            let verification_db = verification_db
                .apply_batch(merkleized.inner.clone())
                .await
                .unwrap();
            let verification_db = verification_db.sync().await.unwrap();

            let valid_target = <OrderedFixedDb as ManagedDb<_>>::sync_target(&verification_db);
            assert!(<OrderedFixedDb as ManagedDb<_>>::matches_sync_target(
                &merkleized,
                &valid_target,
            ));

            let mut wrong_root = valid_target.clone();
            wrong_root.root = Sha256::hash(&[b"wrong ops root"]);
            assert!(!<OrderedFixedDb as ManagedDb<_>>::matches_sync_target(
                &merkleized,
                &wrong_root,
            ));

            let mut wrong_range = valid_target.clone();
            wrong_range.range =
                non_empty_range!(valid_target.range.start(), valid_target.range.end() + 1);
            assert!(!<OrderedFixedDb as ManagedDb<_>>::matches_sync_target(
                &merkleized,
                &wrong_range,
            ));
        });
    }

    #[test]
    fn ordered_managed_db_bounded_initialization_to_target_round_trips() {
        deterministic::Runner::default().start(|context| async move {
            // Finalize two distinct checkpoints so bounded initialization must discard a suffix.
            let config = fixed_config("ordered-bounded-init-round-trip");
            let db =
                <OrderedFixedDb as ManagedDb<_>>::init(context.child("db"), config.clone(), None)
                    .await
                    .unwrap();
            let (mut writer, reader) = split(db);

            let key1 = Sha256::hash(&[b"key1"]);
            let value1 = Sha256::hash(&[b"value1"]);
            let metadata1 = Sha256::hash(&[b"metadata1"]);
            let batch1 = ManagedDb::new_batch(reader.clone())
                .await
                .unwrap()
                .write(key1, Some(value1))
                .with_metadata(metadata1);
            let merkleized1 = crate::stateful::db::Unmerkleized::merkleize(batch1)
                .await
                .unwrap();
            writer = apply_durably(writer, merkleized1).await;
            let target_after_first = {
                let guard = reader.read().await.unwrap();
                <OrderedFixedDb as ManagedDb<_>>::sync_target(&guard)
            };

            let key2 = Sha256::hash(&[b"key2"]);
            let value2 = Sha256::hash(&[b"value2"]);
            let metadata2 = Sha256::hash(&[b"metadata2"]);
            let batch2 = ManagedDb::new_batch(reader.clone())
                .await
                .unwrap()
                .write(key2, Some(value2))
                .with_metadata(metadata2);
            let merkleized2 = crate::stateful::db::Unmerkleized::merkleize(batch2)
                .await
                .unwrap();
            let writer = apply_durably(writer, merkleized2).await;

            // Reopen at the first checkpoint and verify the complete recovered target.
            drop((writer, reader));
            let db = <OrderedFixedDb as ManagedDb<_>>::init(
                context.child("cap"),
                config.clone(),
                Some(target_after_first.clone()),
            )
            .await
            .unwrap();
            let target_after_reopen = <OrderedFixedDb as ManagedDb<_>>::sync_target(&db);
            assert_eq!(target_after_reopen, target_after_first);
            drop(db);

            // Root, end, and floor mismatches must each report both sides of the comparison.
            let mut wrong_root = target_after_first.clone();
            wrong_root.root = Sha256::hash(&[b"wrong initialization root"]);
            let mut behind = target_after_first.clone();
            behind.range = non_empty_range!(behind.range.start(), behind.range.end() + 1);
            let mut wrong_floor = target_after_first.clone();
            wrong_floor.range =
                non_empty_range!(wrong_floor.range.start() + 1, wrong_floor.range.end());
            for (index, target) in [wrong_root, behind, wrong_floor].into_iter().enumerate() {
                assert!(matches!(
                    <OrderedFixedDb as ManagedDb<_>>::init(
                        context.child("mismatch").with_attribute("case", index),
                        config.clone(),
                        Some(target.clone()),
                    )
                    .await,
                    Err(InitError::TargetMismatch { expected, recovered })
                        if expected == target && recovered == target_after_first
                ));
                let reopened = <OrderedFixedDb as ManagedDb<_>>::init(
                    context.child("restart").with_attribute("case", index),
                    config.clone(),
                    None,
                )
                .await
                .unwrap();
                assert_eq!(
                    <OrderedFixedDb as ManagedDb<_>>::sync_target(&reopened),
                    target_after_first
                );
                drop(reopened);
            }
        });
    }

    #[test]
    fn managed_db_matches_sync_target_rejects_wrong_ops_root_and_range() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_config("matches-sync-target");
            let db = FixedDb::init(context.child("db"), config.clone(), None)
                .await
                .unwrap();
            let (_writer, reader) = split(db);

            let key = Sha256::hash(&[b"key"]);
            let value = Sha256::hash(&[b"value"]);
            let metadata = Sha256::hash(&[b"metadata"]);

            let batch = ManagedDb::new_batch(reader.clone())
                .await
                .unwrap()
                .write(key, Some(value))
                .with_metadata(metadata);
            let merkleized = crate::stateful::db::Unmerkleized::merkleize(batch)
                .await
                .unwrap();

            let verification_db = FixedDb::init(
                context.child("verification_db"),
                fixed_config("matches-sync-target-verification"),
                None,
            )
            .await
            .unwrap();
            let verification_db = verification_db
                .apply_batch(merkleized.inner.clone())
                .await
                .unwrap();
            let verification_db = verification_db.sync().await.unwrap();

            let valid_target = <FixedDb as ManagedDb<_>>::sync_target(&verification_db);
            assert!(<FixedDb as ManagedDb<_>>::matches_sync_target(
                &merkleized,
                &valid_target,
            ));

            let mut wrong_root = valid_target.clone();
            wrong_root.root = Sha256::hash(&[b"wrong ops root"]);
            assert!(!<FixedDb as ManagedDb<_>>::matches_sync_target(
                &merkleized,
                &wrong_root,
            ));

            let mut wrong_range = valid_target.clone();
            wrong_range.range =
                non_empty_range!(valid_target.range.start(), valid_target.range.end() + 1);
            assert!(!<FixedDb as ManagedDb<_>>::matches_sync_target(
                &merkleized,
                &wrong_range,
            ));
        });
    }

    /// Finalize two targets, reopen at the first, apply a batch of `writes` keys without
    /// finalizing, then crash before any sync. Recovery must yield the first target or the applied
    /// batch. The configured write buffer keeps a batch within it in memory and writes a larger one
    /// to the blob whole, so `written` selects which history each case recovers. The first target
    /// must reopen, and the discarded second target must be rejected.
    #[rstest]
    #[case::buffered(1, false)]
    #[case::written(4, true)]
    fn managed_db_bounded_init_then_apply_crash_recovers_history(
        #[case] writes: u8,
        #[case] written: bool,
    ) {
        type FixedOp = FixedOperation<mmr::Family, Digest, Digest>;

        // Operations the journal write buffer holds.
        const CAPACITY: u64 = 4;

        // One operation per page makes the initialization truncation page aligned, so the write
        // buffer is empty when the applied batch arrives. A buffer of `CAPACITY` pages keeps an
        // append of at most `CAPACITY` operations in memory, and a larger append bypasses it and
        // writes every page to the blob at once. One blob keeps the applied batch over the
        // discarded second target's bytes.
        fn config() -> fixed::Config<TwoCap, Sequential> {
            let size = <FixedOp as FixedSize>::SIZE;
            let page_size = NonZeroU16::new(size as u16).unwrap();
            let mut config = fixed_config("bounded-init-crash");
            config.log.page_cache = CacheRef::new(page_size, PAGE_CACHE_SIZE);
            config.log.write_buffer = NonZeroUsize::new(CAPACITY as usize * size).unwrap();
            config.log.items_per_blob = NZU64!(1000);
            config
        }

        // Batch `id` writes `writes` keys and metadata that no other batch uses.
        async fn batch(
            reader: &Reader<FixedDb>,
            id: u8,
            writes: u8,
        ) -> <FixedDb as ManagedDb<deterministic::Context>>::Merkleized {
            let mut batch = ManagedDb::new_batch(reader.clone()).await.unwrap();
            for i in 0..writes {
                batch = batch.write(
                    Sha256::hash(&[b"key", &[id, i]]),
                    Some(Sha256::hash(&[b"value", &[id, i]])),
                );
            }
            let batch = batch.with_metadata(Sha256::hash(&[b"metadata", &[id]]));
            Unmerkleized::merkleize(batch).await.unwrap()
        }

        // Keep unsynced writes and drop unsynced resizes at the crash.
        let runtime = DeterministicConfig::default().with_storage_fault_config(
            FaultConfig::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            }),
        );
        let ((first, second, applied), checkpoint) = deterministic::Runner::new(runtime)
            .start_and_recover(|context| async move {
                let db = FixedDb::init(context.child("db"), config(), None)
                    .await
                    .unwrap();
                let (mut writer, reader) = split(db);

                // Finalize two targets. The second writes one more key than the applied batch
                // below, so the applied batch cannot cover all of its operations.
                let mut targets = Vec::new();
                for (id, count) in [(1, 1), (2, writes + 1)] {
                    let merkleized = batch(&reader, id, count).await;
                    writer = apply_durably(writer, merkleized).await;
                    let guard = reader.read().await.unwrap();
                    targets.push(<FixedDb as ManagedDb<_>>::sync_target(&guard));
                }
                let second = targets.pop().unwrap();
                let first = targets.pop().unwrap();
                assert_ne!(first, second);
                drop((writer, reader));

                // Reopen at the first target, discarding the second. Initialization syncs the
                // truncated journal before returning.
                let db = <FixedDb as ManagedDb<_>>::init(
                    context.child("bounded"),
                    config(),
                    Some(first.clone()),
                )
                .await
                .unwrap();
                assert_eq!(<FixedDb as ManagedDb<_>>::sync_target(&db), first);
                let (writer, reader) = split(db);

                // Apply over the discarded target's bytes, then crash without finalizing. The
                // batch is one journal append of its updates, floor walk moves, and commit: three
                // operations for one key and six for four keys. Only the written case exceeds
                // `CAPACITY`.
                let merkleized = batch(&reader, 3, writes).await;
                let (_writer, applied) = writer
                    .mutate(|database| async move {
                        let database = <FixedDb as ManagedDb<_>>::apply(database, merkleized)
                            .await
                            .unwrap();
                        let applied = <FixedDb as ManagedDb<_>>::sync_target(&database);
                        (database, applied)
                    })
                    .await;
                assert_ne!(applied, first);
                assert!(applied.range.end() < second.range.end());
                let ops = *(applied.range.end() - first.range.end());
                assert_eq!(ops > CAPACITY, written);
                (first, second, applied)
            });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            // Only the first target, or the applied batch on top of it, is a legitimate history.
            let db = FixedDb::init(context.child("recover"), config(), None)
                .await
                .unwrap();
            let recovered = <FixedDb as ManagedDb<_>>::sync_target(&db);
            assert!(
                recovered == first || recovered == applied,
                "recovered {recovered:?} from neither history"
            );

            // The crash drops a buffered batch and keeps a written one whole, so each case
            // recovers its own history.
            assert_eq!(
                recovered == applied,
                written,
                "write buffer geometry does not select this case's history"
            );
            drop(db);

            // The first target reopens and durably discards anything above it.
            let db = <FixedDb as ManagedDb<_>>::init(
                context.child("first"),
                config(),
                Some(first.clone()),
            )
            .await
            .unwrap();
            assert_eq!(<FixedDb as ManagedDb<_>>::sync_target(&db), first);
            drop(db);

            // The discarded second target cannot be restored.
            assert!(matches!(
                <FixedDb as ManagedDb<_>>::init(
                    context.child("second"),
                    config(),
                    Some(second.clone()),
                )
                .await,
                Err(InitError::TargetMismatch { expected, recovered })
                    if expected == second && recovered == first
            ));

            // A rejected initialization leaves the first target in place.
            let db = FixedDb::init(context.child("restart"), config(), None)
                .await
                .unwrap();
            assert_eq!(<FixedDb as ManagedDb<_>>::sync_target(&db), first);
        });
    }

    /// Pruning to the oldest retained target keeps every retained target initializable, so a
    /// restart whose marshal anchor lags the databases opens at that older target. The pruned
    /// target's range starts a whole chunk above zero, so the prune moves the bitmap.
    #[test]
    fn database_set_current_prune_keeps_recovery_targets_initializable() {
        deterministic::Runner::default().start(|context| async move {
            type DbSet = Single<FixedDb>;
            let config = fixed_config("current-prune-recovery-window");
            let mut databases =
                <DbSet as DatabaseSet<_>>::init(context.child("db"), config.clone(), None).await;

            // Four generations rewrite the same keys. H1 through H3 are durable, and H4 is
            // applied without a barrier of its own when the prune to H2 runs.
            let mut targets = Vec::new();
            for generation in 0..4u64 {
                let mut batch = ManagedDb::new_batch(databases.reader()).await.unwrap();
                for i in 0..384u64 {
                    batch = batch.write(
                        Sha256::hash(&[&i.to_be_bytes()]),
                        Some(Sha256::hash(&[&(generation * 1_000 + i).to_le_bytes()])),
                    );
                }
                let batch = Unmerkleized::merkleize(batch).await.unwrap();
                databases = <DbSet as DatabaseSet<_>>::apply(databases, batch).await;
                if generation < 3 {
                    let barrier;
                    (databases, _, barrier) = <DbSet as DatabaseSet<_>>::finalize(databases).await;
                    assert!(barrier.durable().await);
                }
                targets.push(<DbSet as DatabaseSet<_>>::committed_targets(&databases).await);
            }
            assert!(*targets[1].range.start() > Location::<mmr::Family>::new(0));
            let databases = <DbSet as DatabaseSet<_>>::prune(databases, &targets[1]).await;
            drop(databases);

            // An unbounded reopen recovers H4, which the prune committed.
            let reopened =
                <DbSet as DatabaseSet<_>>::init(context.child("reopen"), config.clone(), None)
                    .await;
            assert_eq!(
                <DbSet as DatabaseSet<_>>::committed_targets(&reopened).await,
                targets[3]
            );
            drop(reopened);

            // H3 and H2 stay inside the retained window, so bounded initialization at either
            // succeeds and reports it.
            for (name, target) in [("h3", &targets[2]), ("h2", &targets[1])] {
                let db = <FixedDb as ManagedDb<_>>::init(
                    context.child(name),
                    config.clone(),
                    Some(target.clone()),
                )
                .await
                .unwrap();
                assert_eq!(<FixedDb as ManagedDb<_>>::sync_target(&db), *target);
            }
        });
    }
}
