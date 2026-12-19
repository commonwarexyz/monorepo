//! [`Qmdb`] implementation for QMDB [`any`](commonware_storage::qmdb::any) databases.
//!
//! Batch reads consult the database at the time of the read for keys their batch chain does not
//! write, and return a `StaleRead` error once the database is at no state of that chain.

use crate::stateful::db::{
    Reader,
    qmdb::{BatchError, Merkleized, Qmdb, Unmerkleized, floor_candidates},
};
use commonware_codec::Codec;
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_runtime::Handle;
use commonware_storage::{
    Context,
    index::{Ordered as OrderedIndex, Unordered as UnorderedIndex},
    journal::{
        authenticated,
        contiguous::{Contiguous, Mutable, Snapshottable},
    },
    merkle::{Family, Location},
    qmdb::{
        Error,
        any::{
            Db,
            batch::{MerkleizedBatch, Slot, Staged, UnmerkleizedBatch},
            operation::{Operation, Update},
            ordered, unordered,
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
pub struct AnyStaged<F, E, C, I, H, U, S>
where
    F: Family,
    E: Context,
    U: Update,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    S: Strategy,
    Operation<F, U>: Codec,
{
    staged: Staged<F, H, U, S>,
    db: Reader<Db<F, E, C, I, H, U, S>>,
}

impl<F, E, C, I, H, U, S> Unmerkleized<Db<F, E, C, I, H, U, S>>
where
    Db<F, E, C, I, H, U, S>: Qmdb<Batch = UnmerkleizedBatch<F, H, U, S>>,
    F: Family,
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
    ) -> Result<(AnyStaged<F, E, C, I, H, U, S>, Vec<Option<U::Value>>), BatchError<F>> {
        let Self { batch, db } = self;
        let (staged, values) = {
            let guard = db.read().await?;
            batch.stage(keys, &guard).await?
        };
        Ok((AnyStaged { staged, db }, values))
    }

    /// Records an upsert (`Some`) or a delete (`None`) of `key`.
    pub fn write(mut self, key: U::Key, value: Option<U::Value>) -> Self {
        self.batch = self.batch.write(key, value);
        self
    }
}

impl<F, E, C, I, H, U, S> AnyStaged<F, E, C, I, H, U, S>
where
    F: Family,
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

impl<F, E, C, I, H, K, V, S> AnyStaged<F, E, C, I, H, unordered::Update<K, V>, S>
where
    Db<F, E, C, I, H, unordered::Update<K, V>, S>:
        Qmdb<MerkleizedBatch = MerkleizedBatch<F, H, unordered::Update<K, V>, S>>,
    F: Family,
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
    ) -> Result<Merkleized<Db<F, E, C, I, H, unordered::Update<K, V>, S>>, BatchError<F>> {
        let Self { staged, db } = self;
        let inner = {
            let guard = db.read().await?;
            staged.merkleize(slots, unstaged, &guard).await?
        };
        Ok(Merkleized { inner, db })
    }
}

impl<F, E, C, I, H, K, V, S> AnyStaged<F, E, C, I, H, ordered::Update<K, V>, S>
where
    Db<F, E, C, I, H, ordered::Update<K, V>, S>:
        Qmdb<MerkleizedBatch = MerkleizedBatch<F, H, ordered::Update<K, V>, S>>,
    F: Family,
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
    ) -> Result<Merkleized<Db<F, E, C, I, H, ordered::Update<K, V>, S>>, BatchError<F>> {
        let Self { staged, db } = self;
        let inner = {
            let guard = db.read().await?;
            staged.merkleize(slots, unstaged, &guard).await?
        };
        Ok(Merkleized { inner, db })
    }
}

impl<F, E, C, I, H, U, S> Merkleized<Db<F, E, C, I, H, U, S>>
where
    Db<F, E, C, I, H, U, S>: Qmdb<MerkleizedBatch = MerkleizedBatch<F, H, U, S>>,
    F: Family,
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

impl<F, E, C, I, H, K, V, S> Qmdb for Db<F, E, C, I, H, unordered::Update<K, V>, S>
where
    Self: sync::Database<Family = F, Context = E, Digest = H::Digest, Hasher = H, Config: Send>,
    F: Family,
    E: Context,
    K: Key,
    V: ValueEncoding,
    C: Mutable<Item = Operation<F, unordered::Update<K, V>>> + Snapshottable,
    I: UnorderedIndex<Value = Location<F>> + 'static,
    H: Hasher,
    S: Strategy,
    Operation<F, unordered::Update<K, V>>: Codec,
{
    type Batch = UnmerkleizedBatch<F, H, unordered::Update<K, V>, S>;
    type MerkleizedBatch = MerkleizedBatch<F, H, unordered::Update<K, V>, S>;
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
    ) -> impl Future<Output = Result<(), Error<F>>> + Send + 'static {
        let bounds = batch.bounds();
        Db::prefetch_floor(
            self,
            bounds.inactivity_floor,
            floor_candidates(bounds, Db::bounds(self).end),
        )
    }
}

impl<F, E, C, I, H, K, V, S> Qmdb for Db<F, E, C, I, H, ordered::Update<K, V>, S>
where
    Self: sync::Database<Family = F, Context = E, Digest = H::Digest, Hasher = H, Config: Send>,
    F: Family,
    E: Context,
    K: Key,
    V: ValueEncoding,
    C: Mutable<Item = Operation<F, ordered::Update<K, V>>> + Snapshottable,
    I: OrderedIndex<Value = Location<F>> + 'static,
    H: Hasher,
    S: Strategy,
    Operation<F, ordered::Update<K, V>>: Codec,
{
    type Batch = UnmerkleizedBatch<F, H, ordered::Update<K, V>, S>;
    type MerkleizedBatch = MerkleizedBatch<F, H, ordered::Update<K, V>, S>;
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
    ) -> impl Future<Output = Result<(), Error<F>>> + Send + 'static {
        let bounds = batch.bounds();
        Db::prefetch_floor(
            self,
            bounds.inactivity_floor,
            floor_candidates(bounds, Db::bounds(self).end),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{
        ExecutionError,
        db::{Closed, DatabaseSet, ManagedDb, Merkleized as _, Single, cell::tests::split},
        tests::mocks::apply_durably,
    };
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Metrics as _, Runner as _, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic,
        mocks::{
            DelayedReadContext, DelayedSyncContext, Gates, PendingSyncs, RecordingContext,
            drive_pending_syncs, release_pending_syncs,
        },
        telemetry::metrics::metric_samples,
    };
    use commonware_storage::{
        journal::{
            authenticated::Config as MerkleConfig, contiguous::fixed::Config as FixedJournalConfig,
        },
        merkle::mmr,
        qmdb::{self, any::unordered::fixed},
        translator::TwoCap,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, probability};
    use futures::join;
    use std::num::{NonZeroU16, NonZeroUsize};

    /// Ordered databases get the same [`Qmdb`] support as unordered ones.
    #[test]
    fn ordered_any_is_qmdb() {
        fn assert_qmdb<D: Qmdb>() {}
        assert_qmdb::<
            qmdb::any::ordered::fixed::Db<
                mmr::Family,
                deterministic::Context,
                Digest,
                Digest,
                Sha256,
                TwoCap,
                Sequential,
            >,
        >();
    }

    type UnorderedFixedDb =
        fixed::Db<mmr::Family, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>;

    type GatedFixedDb = fixed::Db<
        mmr::Family,
        DelayedReadContext<deterministic::Context>,
        Digest,
        Digest,
        Sha256,
        TwoCap,
        Sequential,
    >;

    const PAGE_SIZE: NonZeroU16 = NZU16!(101);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(11);

    fn fixed_config(suffix: &str) -> fixed::Config<TwoCap, Sequential> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        fixed::Config {
            merkle: MerkleConfig {
                partition: format!("stateful-any-metadata-{suffix}"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: Default::default(),
            },
            log: FixedJournalConfig {
                partition: format!("stateful-any-log-{suffix}"),
                items_per_blob: NZU64!(7),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            translator: TwoCap,
            init_buffer: NZUsize!(1 << 21),
            init_concurrency: NZUsize!(2),
        }
    }

    #[test]
    fn batches_report_closed_after_the_writer_drops() {
        deterministic::Runner::default().start(|context| async move {
            // Keep batches on both sides of merkleization when the writer closes.
            let db = <UnorderedFixedDb as ManagedDb<_>>::init(
                context.child("db"),
                fixed_config("closed"),
                None,
            )
            .await
            .unwrap();
            let (writer, reader) = split(db);
            let key = Sha256::hash(&[b"key"]);
            let pending = ManagedDb::new_batch(reader.clone()).await.unwrap();
            let batch = ManagedDb::new_batch(reader.clone())
                .await
                .unwrap()
                .write(key, Some(key));
            let sealed = crate::stateful::db::Unmerkleized::merkleize(batch)
                .await
                .unwrap();
            drop(writer);

            // New forks and existing batches fail without waiting or reading stale data.
            assert!(matches!(ManagedDb::new_batch(reader).await, Err(Closed)));
            assert!(matches!(
                pending.get(&key).await,
                Err(BatchError::Closed(_))
            ));
            assert!(matches!(
                pending.get_many(&[key]).await,
                Err(BatchError::Closed(_))
            ));
            assert!(matches!(sealed.get(&key).await, Err(BatchError::Closed(_))));
            assert!(matches!(
                sealed.get_many(&[key]).await,
                Err(BatchError::Closed(_))
            ));
            let Err(error) = crate::stateful::db::Unmerkleized::merkleize(pending).await else {
                panic!("merkleization must fail after the database closes");
            };
            assert!(matches!(
                ExecutionError::from(error),
                ExecutionError::Closed
            ));
        });
    }

    #[test]
    fn unmerkleized_batch_refuses_after_competing_finalization() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_config("unordered-fixed-stale-refusal");
            let db = <UnorderedFixedDb as ManagedDb<_>>::init(context.child("db"), config, None)
                .await
                .unwrap();
            let (writer, reader) = split(db);

            let key = Sha256::hash(&[b"key"]);
            let value = Sha256::hash(&[b"winner"]);
            let pre_finalization = ManagedDb::new_batch(reader.clone()).await.unwrap();
            let winner = ManagedDb::new_batch(reader.clone())
                .await
                .unwrap()
                .write(key, Some(value));
            let winner = crate::stateful::db::Unmerkleized::merkleize(winner)
                .await
                .unwrap();

            let _writer = apply_durably(writer, winner).await;

            // `winner` is a sibling built on the same state, so applying it moves the database to
            // a state outside `pre_finalization`'s chain and reads through `pre_finalization`
            // return `StaleRead`.
            assert!(matches!(
                pre_finalization.get(&key).await,
                Err(BatchError::Database(qmdb::Error::StaleRead))
            ));
        });
    }

    /// Prefetching the floor after a pending batch lets merkleizing a child that writes no more
    /// keys raise its inactivity floor without reading the log from storage.
    #[test]
    fn prefetch_floor_covers_child_floor_raise() {
        deterministic::Runner::default().start(|context| async move {
            // The prefetch budget covers the child's floor raise but not the parent's as well.
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(64));
            let mut config = fixed_config("unordered-fixed-prefetch-floor");
            config.log.page_cache = cache.clone();
            let db = <UnorderedFixedDb as ManagedDb<_>>::init(context.child("db"), config, None)
                .await
                .unwrap();
            let db = Single::from(db);
            let reader = db.reader();

            // Creating keys supersedes nothing, so the floor stays below the seeded keys.
            let key = |i: u64| Sha256::hash(&[&i.to_be_bytes()]);
            let seed = ManagedDb::new_batch(reader.clone()).await.unwrap();
            let seed = (0..300).fold(seed, |batch, i| batch.write(key(i), Some(key(i + 1000))));
            let seed = crate::stateful::db::Unmerkleized::merkleize(seed)
                .await
                .unwrap();
            let db = db.apply(seed).await;

            // The pending parent and its child each update keys their floor raises do not reach.
            // The parent's raise passes about three times as many operations as the child's.
            let parent = ManagedDb::new_batch(reader.clone()).await.unwrap();
            let parent =
                (150..210).fold(parent, |batch, i| batch.write(key(i), Some(key(i + 2000))));
            let parent = crate::stateful::db::Unmerkleized::merkleize(parent)
                .await
                .unwrap();
            let child_keys: Vec<_> = (240..260).map(key).collect();
            let child = || {
                child_keys.iter().fold(parent.new_batch(), |batch, key| {
                    batch.write(*key, Some(Sha256::hash(&[b"child"])))
                })
            };
            let misses = || {
                metric_samples(&context.encode(), "log_journal_cache_misses_total")
                    .map(|(_, value)| value.parse::<u64>().unwrap())
                    .sum::<u64>()
            };

            // With only its keys prefetched, the child reads its floor candidates from storage.
            cache.clear();
            let prefetch = reader.read().await.unwrap().prefetch(&child_keys);
            prefetch.await.unwrap();
            let before = misses();
            drop(
                crate::stateful::db::Unmerkleized::merkleize(child())
                    .await
                    .unwrap(),
            );
            assert!(
                misses() > before,
                "the floor raise must read cold candidates"
            );

            // Prefetching the floor after the parent starts where the child's floor raise does, so
            // the operations the parent's raise passed do not exhaust the budget first.
            cache.clear();
            let prefetch = reader.read().await.unwrap().prefetch(&child_keys);
            prefetch.await.unwrap();
            Single::<UnorderedFixedDb>::prefetch_floors(&reader, &parent).await;
            let before = misses();
            drop(
                crate::stateful::db::Unmerkleized::merkleize(child())
                    .await
                    .unwrap(),
            );
            assert_eq!(misses(), before, "a prefetched floor raise must not miss");

            // A closed database skips the prefetch.
            drop(db);
            Single::<UnorderedFixedDb>::prefetch_floors(&reader, &parent).await;
        });
    }

    /// A failed storage read while prefetching the floor is fatal.
    #[test]
    #[should_panic(expected = "database prefetch failed")]
    fn failed_floor_prefetch_panics() {
        deterministic::Runner::default().start(|context| async move {
            // The page cache is cold, so the prefetch reads the floor candidates from storage.
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(64));
            let mut config = fixed_config("unordered-fixed-prefetch-floor-failed");
            config.log.page_cache = cache.clone();
            let db = <UnorderedFixedDb as ManagedDb<_>>::init(context.child("db"), config, None)
                .await
                .unwrap();
            let db = Single::from(db);
            let reader = db.reader();
            let key = |i: u64| Sha256::hash(&[&i.to_be_bytes()]);
            let seed = ManagedDb::new_batch(reader.clone()).await.unwrap();
            let seed = (0..300).fold(seed, |batch, i| batch.write(key(i), Some(key(i + 1000))));
            let seed = crate::stateful::db::Unmerkleized::merkleize(seed)
                .await
                .unwrap();
            let _db = db.apply(seed).await;
            let parent = ManagedDb::new_batch(reader.clone()).await.unwrap();
            let parent =
                (150..210).fold(parent, |batch, i| batch.write(key(i), Some(key(i + 2000))));
            let parent = crate::stateful::db::Unmerkleized::merkleize(parent)
                .await
                .unwrap();

            // Fail every read, then prefetch the floor after the parent.
            cache.clear();
            context.storage().set_read_rate(Some(probability!(1.0)));
            Single::<UnorderedFixedDb>::prefetch_floors(&reader, &parent).await;
        });
    }

    /// A floor prefetch whose read the runtime closes ends without a panic.
    #[test]
    fn closed_floor_prefetch_ends_quietly() {
        deterministic::Runner::default().start(|context| async move {
            // The page cache is cold, so the prefetch reads the floor candidates from storage.
            let gates = Gates::default();
            let storage = DelayedReadContext {
                inner: context.child("db"),
                pending: gates.clone(),
            };
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(64));
            let mut config = fixed_config("unordered-fixed-prefetch-floor-closed");
            config.log.page_cache = cache.clone();
            let db = <GatedFixedDb as ManagedDb<_>>::init(storage, config, None)
                .await
                .unwrap();
            let db = Single::from(db);
            let reader = db.reader();
            let key = |i: u64| Sha256::hash(&[&i.to_be_bytes()]);
            let seed = ManagedDb::new_batch(reader.clone()).await.unwrap();
            let seed = (0..300).fold(seed, |batch, i| batch.write(key(i), Some(key(i + 1000))));
            let seed = crate::stateful::db::Unmerkleized::merkleize(seed)
                .await
                .unwrap();
            let _db = db.apply(seed).await;
            let parent = ManagedDb::new_batch(reader.clone()).await.unwrap();
            let parent =
                (150..210).fold(parent, |batch, i| batch.write(key(i), Some(key(i + 2000))));
            let parent = crate::stateful::db::Unmerkleized::merkleize(parent)
                .await
                .unwrap();

            // Close the first read of the prefetch as a stopping runtime does.
            cache.clear();
            let closed = gates.arm();
            let close = async move {
                closed.blocked.await.unwrap();
                drop(closed.release);
            };
            join!(
                Single::<GatedFixedDb>::prefetch_floors(&reader, &parent),
                close
            );
        });
    }

    /// The glue staged wrapper (`AnyUnmerkleized::stage` -> `AnyStaged::expand` ->
    /// `AnyStaged::merkleize`) must return the same values and root as an explicit `get_many` +
    /// `write` + `merkleize`, including a staged delete, an unstaged write, and metadata flow (both
    /// set on the staged handle via `with_metadata` and carried from before staging). This guards
    /// metadata flow and db-handle pairing through the wrapper.
    #[test]
    fn unordered_fixed_staged_merkleize_matches_explicit_writes() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_config("unordered-fixed-glue-staged");
            let db = <UnorderedFixedDb as ManagedDb<_>>::init(context.child("db"), config, None)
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

    type DelayedFixedDb = fixed::Db<
        mmr::Family,
        DelayedSyncContext<RecordingContext<deterministic::Context>>,
        Digest,
        Digest,
        Sha256,
        TwoCap,
        Sequential,
    >;

    #[test]
    fn apply_does_not_finalize() {
        deterministic::Runner::default().start(|context| async move {
            // The update and commit span a full page and a partial page in one blob.
            let (context, recordings) = RecordingContext::new(context);
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let config = fixed_config("unordered-fixed-deferred");
            let db = drive_pending_syncs(
                &pending,
                <DelayedFixedDb as ManagedDb<_>>::init(delayed.child("db"), config, None),
            )
            .await
            .unwrap();
            let db = Single::from(db);
            let reader = db.reader();

            // Build the parent batch.
            let key = Sha256::hash(&[b"key"]);
            let value = Sha256::hash(&[b"value"]);
            let batch = ManagedDb::new_batch(reader.clone())
                .await
                .unwrap()
                .write(key, Some(value));
            let merkleized = crate::stateful::db::Unmerkleized::merkleize(batch)
                .await
                .unwrap();

            // Apply makes the parent visible without starting durability.
            let end = merkleized.target().range.end();
            let starts = pending.starts();
            let db = db.apply(merkleized).await.unwrap();
            assert_eq!(pending.starts(), starts, "apply must not start durability");
            {
                let guard = reader.read().await.unwrap();
                assert_eq!(guard.get(&key).await.unwrap(), Some(value));
            }

            // The snapshot and the barrier share one write, including the partial page.
            recordings.clear();
            let (_db, snapshot, barrier) = db.finalize().await.unwrap();
            assert_eq!(recordings.snapshot().writes.len(), 1);
            assert!(
                pending.starts() > pending.completions(),
                "finalize must leave its flush parked",
            );

            // Serving and child execution can both read the parent before it is durable.
            assert_eq!(snapshot.size(), end);
            assert!(matches!(
                snapshot.read(*end - 1).await.unwrap(),
                Operation::Commit(..)
            ));
            let child = ManagedDb::new_batch(reader).await.unwrap();
            assert_eq!(child.get(&key).await.unwrap(), Some(value));

            // Only releasing the pending flush completes the barrier.
            let mut durable = std::pin::pin!(barrier.durable());
            assert!(futures::poll!(&mut durable).is_pending());
            release_pending_syncs(&pending);
            assert!(durable.await);
        });
    }
}
