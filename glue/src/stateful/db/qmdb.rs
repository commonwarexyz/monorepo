//! [`ManagedDb`] and [`StateSyncDb`] implementations for QMDB databases.
//!
//! Every database that implements [`Qmdb`] gets both traits. Batches add family-specific methods
//! to [`Unmerkleized`] and [`Merkleized`]:
//!
//! - [`any`](commonware_storage::qmdb::any) and [`current`](commonware_storage::qmdb::current)
//!   batches upsert and delete keys (`write`), read them (`get`, `get_many`), and stage reads
//!   (`stage`).
//! - [`immutable`](commonware_storage::qmdb::immutable) batches accept new keyed values (`set`)
//!   but no updates or deletions.
//! - [`keyless`](commonware_storage::qmdb::keyless) batches are append-only (`append`) and read
//!   operations by location rather than by key.
//! - [`compact`](commonware_storage::qmdb::compact) databases retain only the current Merkle
//!   peaks. Their batches `append` (keyless operations) or `set` (immutable operations) and
//!   merkleize, but support no historical reads.
//!
//! Batch reads consult the database at the time of the read for data their batch chain does not
//! hold, and return a `StaleRead` error once the database is at no state of that chain.
//! Methods that use the batch's own [`Reader`] report failures through [`BatchError`].
//! Storage methods that take a database explicitly return the storage error directly.

use super::{
    Closed, InitError, ManagedDb, Merkleized as MerkleizedTrait, Reader, StateSyncDb,
    SyncEngineConfig, Unmerkleized as UnmerkleizedTrait, validate_initialization,
};
use commonware_runtime::{Error as RuntimeError, Handle};
use commonware_storage::{
    merkle::Family,
    qmdb::{
        Error,
        sync::{self, MerkleizedBatch as _},
    },
};
use commonware_utils::{
    channel::{mpsc, ring},
    sync::Mutex,
};
use futures::future::BoxFuture;
use std::{future::Future, ops::Deref, sync::Arc};
use thiserror::Error as ThisError;

/// Why a batch operation that reads its database failed.
#[derive(Debug, ThisError)]
pub enum BatchError<F: Family> {
    /// The database is closed.
    #[error(transparent)]
    Closed(#[from] Closed),

    /// The database refused the operation.
    #[error(transparent)]
    Database(#[from] Error<F>),
}

/// A QMDB database that glue can manage and state-sync.
pub trait Qmdb: sync::Database<Config: Send> + Sync {
    /// Storage batch before merkleization.
    type Batch: Send;

    /// Storage batch after merkleization.
    type MerkleizedBatch: sync::MerkleizedBatch<Family = Self::Family, Digest = Self::Digest>
        + Send
        + Sync;

    /// Owned immutable snapshot of applied state, served to peers (see [`ManagedDb::Snapshot`]).
    type Snapshot: Clone + Send + Sync + 'static;

    /// Batch rooted at the applied state.
    fn new_batch(&self) -> Self::Batch;

    /// Batch rooted at `parent`.
    fn new_child(parent: &Arc<Self::MerkleizedBatch>) -> Self::Batch;

    /// Merkleize `batch` against the applied state.
    fn merkleize(
        &self,
        batch: Self::Batch,
    ) -> impl Future<Output = Result<Arc<Self::MerkleizedBatch>, Error<Self::Family>>> + Send;

    /// Apply a merkleized batch.
    fn apply_batch(
        self,
        batch: Arc<Self::MerkleizedBatch>,
    ) -> impl Future<Output = Result<Self, Error<Self::Family>>> + Send;

    /// Begin persisting every applied batch. The handle resolves once they are durable.
    fn start_sync(
        self,
    ) -> impl Future<Output = Result<(Self, Handle<()>), Error<Self::Family>>> + Send;

    /// Capture a snapshot of the applied state (see [`ManagedDb::snapshot`]).
    /// Immediately after [`Self::start_sync`], capture must not wait for its handle.
    fn snapshot(
        self,
    ) -> impl Future<Output = Result<(Self, Self::Snapshot), Error<Self::Family>>> + Send;

    /// Warm what a child of `batch` reads to raise the inactivity floor (see
    /// [`ManagedDb::prefetch_floor`]). The default implementation reads nothing.
    fn prefetch_floor(
        &self,
        _batch: &Arc<Self::MerkleizedBatch>,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static {
        async { Ok(()) }
    }
}

/// A [`Qmdb`] batch before merkleization, reading through to its database's applied state.
pub struct Unmerkleized<D: Qmdb> {
    pub(super) batch: D::Batch,
    pub(super) db: Reader<D>,
}

impl<D: Qmdb> Deref for Unmerkleized<D> {
    type Target = D::Batch;

    fn deref(&self) -> &D::Batch {
        &self.batch
    }
}

impl<D: Qmdb> UnmerkleizedTrait for Unmerkleized<D> {
    type Merkleized = Merkleized<D>;
    type Error = BatchError<D::Family>;

    async fn merkleize(self) -> Result<Merkleized<D>, BatchError<D::Family>> {
        let Self { batch, db } = self;
        let inner = {
            let guard = db.read().await?;
            guard.merkleize(batch).await?
        };
        Ok(Merkleized::new(inner, db))
    }
}

// The actor may apply a clone while the original batch remains in the execution cache.
// Share one encoding across all clones and release it as soon as any one of them applies.
type ApplyFuture<D> = BoxFuture<'static, Result<D, Error<<D as sync::Database>::Family>>>;
type ApplyOnce<D> = Box<dyn FnOnce(D) -> ApplyFuture<D> + Send>;
type PendingApply<D> = Arc<Mutex<Option<ApplyOnce<D>>>>;

/// A [`Qmdb`] batch after merkleization, reading through to its database's applied state.
pub struct Merkleized<D: Qmdb> {
    pub(super) inner: Arc<D::MerkleizedBatch>,
    prepared: Option<PendingApply<D>>,
    pub(super) db: Reader<D>,
}

impl<D: Qmdb> Merkleized<D> {
    pub(super) fn new(inner: Arc<D::MerkleizedBatch>, db: Reader<D>) -> Self {
        Self {
            inner,
            db,
            prepared: None,
        }
    }

    pub(super) fn prepared(
        inner: Arc<D::MerkleizedBatch>,
        db: Reader<D>,
        apply: ApplyOnce<D>,
    ) -> Self {
        Self {
            inner,
            db,
            prepared: Some(Arc::new(Mutex::new(Some(apply)))),
        }
    }

    /// Sync target reached once this batch is applied.
    pub fn target(&self) -> sync::Target<D::Family, D::Digest> {
        self.inner.target()
    }
}

impl<D: Qmdb> Clone for Merkleized<D> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            prepared: self.prepared.clone(),
            db: self.db.clone(),
        }
    }
}

impl<D: Qmdb> Deref for Merkleized<D> {
    type Target = D::MerkleizedBatch;

    fn deref(&self) -> &D::MerkleizedBatch {
        &self.inner
    }
}

impl<D: Qmdb> MerkleizedTrait for Merkleized<D> {
    type Digest = D::Digest;
    type Unmerkleized = Unmerkleized<D>;

    fn root(&self) -> D::Digest {
        self.inner.root()
    }

    fn new_batch(&self) -> Unmerkleized<D> {
        Unmerkleized {
            batch: D::new_child(&self.inner),
            db: self.db.clone(),
        }
    }
}

impl<D: Qmdb> ManagedDb<D::Context> for D {
    type Unmerkleized = Unmerkleized<D>;
    type Merkleized = Merkleized<D>;
    type Error = Error<D::Family>;
    type Config = D::Config;
    type SyncTarget = sync::Target<D::Family, D::Digest>;
    type Snapshot = D::Snapshot;

    async fn init(
        context: D::Context,
        config: D::Config,
        expected: Option<Self::SyncTarget>,
    ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
        let db = <D as sync::Database>::init(
            context,
            config,
            expected.as_ref().map(|target| target.range.end()),
        )
        .await
        .map_err(InitError::Database)?;
        validate_initialization(db, expected)
    }

    fn initial_sync_target() -> Self::SyncTarget {
        D::initial_target()
    }

    async fn new_batch(db: Reader<Self>) -> Result<Unmerkleized<D>, Closed> {
        let batch = Qmdb::new_batch(&*db.read().await?);
        Ok(Unmerkleized { batch, db })
    }

    fn matches_sync_target(batch: &Merkleized<D>, target: &Self::SyncTarget) -> bool {
        batch.target() == *target
    }

    async fn apply(self, batch: Merkleized<D>) -> Result<Self, Error<D::Family>> {
        // Take the proposal without holding the lock across the await.
        let prepared = batch.prepared.and_then(|slot| slot.lock().take());
        if let Some(apply) = prepared {
            return apply(self).await;
        }
        Qmdb::apply_batch(self, batch.inner).await
    }

    async fn snapshot(self) -> Result<(Self, D::Snapshot), Error<D::Family>> {
        Qmdb::snapshot(self).await
    }

    async fn finalize(self) -> Result<(Self, D::Snapshot, Handle<()>), Error<D::Family>> {
        // With no intervening append, capture has no pages left to flush.
        //
        // start_sync   write [full pages | partial page] together -> sync pending
        // snapshot            share        copy
        let (db, handle) = Qmdb::start_sync(self).await?;
        let (db, snapshot) = Qmdb::snapshot(db).await?;
        Ok((db, snapshot, handle))
    }

    async fn prune(self, target: &Self::SyncTarget) -> Result<Self, Error<D::Family>> {
        sync::Database::prune_to_target(self, target).await
    }

    fn prefetch_floor(
        &self,
        batch: &Merkleized<D>,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static {
        Qmdb::prefetch_floor(self, &batch.inner)
    }

    fn sync_target(&self) -> Self::SyncTarget {
        sync::Database::target(self)
    }
}

impl<D, R> StateSyncDb<D::Context, R> for D
where
    D: Qmdb,
    R: sync::SourceFor<D>,
{
    type SyncError = sync::Error<D::Family, R::Error, D::Digest>;

    async fn sync_db(
        context: D::Context,
        config: D::Config,
        source: R,
        target: Self::SyncTarget,
        tip_updates: ring::Receiver<Self::SyncTarget>,
        finish: Option<mpsc::Receiver<()>>,
        reached_target: Option<ring::Sender<Self::SyncTarget>>,
        sync_config: SyncEngineConfig,
    ) -> Result<Self, Self::SyncError> {
        sync::sync(sync::Config {
            context,
            source,
            target,
            max_outstanding_requests: sync_config.max_outstanding_requests,
            fetch_batch_size: sync_config.fetch_batch_size,
            apply_batch_size: sync_config.apply_batch_size,
            db_config: config,
            update_rx: Some(tip_updates),
            finish_rx: finish,
            reached_target_tx: reached_target,
        })
        .await
    }
}
