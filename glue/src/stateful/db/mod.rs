//! Database batch lifecycle and state sync for [`Stateful`](super::Stateful).
//!
//! `db` defines the traits a storage backend implements to be driven by
//! [`Stateful`](super::Stateful) and implements them for QMDB databases through [`qmdb::Qmdb`]
//! ([`any`], [`current`], [`immutable`](commonware_storage::qmdb::immutable),
//! [`keyless`](commonware_storage::qmdb::keyless), and
//! [`compact`](commonware_storage::qmdb::compact)). [`p2p`] fetches and serves state sync data
//! over the network.
//!
//! # Batch Lifecycle
//!
//! A block's state changes pass through three stages:
//! 1. [`Unmerkleized`]: a mutable batch (concrete types expose reads and writes).
//! 2. [`Merkleized`]: a sealed batch with a computed state root.
//! 3. Applied: [`ManagedDb::apply`] exposes the batch as a recoverable checkpoint.
//!    [`ManagedDb::finalize`] captures that state for peers and starts persisting it.
//!    A [`Barrier`] observes completion. Batches applied while it is pending can share
//!    the next barrier.
//!
//! [`DatabaseSet`] groups one or more [`ManagedDb`] instances into one unit for execution and
//! commit. [`Single`] implements it for one database, and tuples of up to eight [`Single`]
//! databases implement it for several.
//!
//! # Read access and mutation
//!
//! Each database has one [`Writer`]. A batch takes a [`ReadGuard`] through its [`Reader`] for each
//! storage call. [`ManagedDb::apply`] holds the write lock, so the batch must not acquire a read
//! guard during apply. Once the writer drops, new reads return [`Closed`].
//!
//! # State Sync
//!
//! [`StateSyncDb`] builds one database by syncing it from peers. [`StateSyncSet`] syncs every
//! database in a set to the targets carried by a finalized block, following newer tips until the
//! databases converge.
//!
//! ## Anchors
//!
//! Each set of sync targets is paired with an [`Anchor`], the finalized block that carries them. A
//! running sync handles each tip update as follows:
//!
//! - Upon a tip at or below the height of the most recently adopted anchor (initially the one
//!   passed to [`StateSyncSet::sync`]): ignore it.
//! - Upon a tip at a greater height: adopt its anchor. If its targets differ from the current
//!   targets, send them to the databases (tuple sets follow the
//!   [convergence rules](#convergence-tuple-sets)).
//!
//! Queued tips are coalesced: a tip superseded by a newer one before the sync dispatches it may
//! never reach the databases, and a target already sent to a database can likewise be replaced
//! before the database takes it. [`StateSyncSet::sync`] returns an anchor whose targets every
//! database reached. Tips delivered after convergence are not observed, so the returned anchor can
//! trail the latest tip sent.
//!
//! ## Convergence (tuple sets)
//!
//! A tuple set assigns a _generation_ each time it dispatches a tip to its databases, and tracks
//! the generation each database is assigned and whether it has reached that generation's target.
//!
//! - Upon a tip while some database is still seeking its target: start a new generation and send
//!   its targets only to the seeking databases. Databases that already reached their target stay
//!   frozen at their generation, so they cannot run ahead to a newer anchor. A reached database
//!   whose target is unchanged in the new generation counts as reached for it.
//! - Upon every database reaching the same generation with a tip pending: start a new generation
//!   for all databases.
//! - Upon every database reaching the same generation with no tip pending: finish at that
//!   generation's anchor.
//! - Upon every database reaching its target, at different generations: _regroup_. Send the
//!   highest generation's targets to the databases behind it and mark them seeking again.
//!
//! The coordinator retains state only for generations assigned to some database, so its memory
//! is bounded by the number of databases however long sync runs.
//!
//! ### Chasing a moving tip
//!
//! ```text
//! time ------------------------------------------------------------------------------->
//!
//! tips:          A0      A1                A2 A3
//! generation:    g0      g1                g2 = A3 (A2 is superseded before dispatch)
//!
//! db0 (slow):    g0 ---- g1 -------------- g2 ------- reached g2
//! db1 (fast):    g0 ---- g1 -- reached g1 -- frozen ------------ regroup -- reached g2
//! db2 (fast):    g0 ---- g1 -- reached g1 -- frozen ------------ regroup -- reached g2
//!
//! finish at A3 only when:
//! - every database has reported the same generation
//! - no newer tip update is pending
//! ```
//!
//! # Serving
//!
//! [`Stateful`](super::Stateful) publishes snapshots of the whole set at one applied height through
//! a [`Publisher`]. It publishes at startup, at state sync handoff, when a barrier starts and after
//! pruning. Blocks applied during a barrier become visible when the next barrier starts.
//!
//! [`p2p`] resolvers can serve a snapshot before it is durable because peers verify the data
//! against a finalized root. After a crash, replay restores that state. A read that starts during
//! an unpublished apply can retry once after publication.
//!
//! # Failures
//!
//! Handle expected absence before passing a result to [`settle`]. [`StorageError`] identifies
//! calls the runtime interrupted, whose outcome is unknown.
//!
//! ```text
//! missing or pruned data    -> handle the miss
//! closed or aborted call    -> stop without claiming progress
//! other storage error       -> panic
//! ```
//!
//! [`DatabaseSet`] panics if a database fails to open, apply, capture a snapshot, finalize or
//! prune. An interrupted call returns [`Shutdown`] and consumes the set. Its owner stops without
//! reporting progress. [`Barrier::durable`] panics on a deferred sync failure and reports an
//! interrupted sync as not durable. Storage failures remain fatal during shutdown.
//! [`StateSyncSet::sync`] reports state sync failures and interruptions to its caller.
//!
//! Cancelling a mutation drops its [`Writer`]. Queued and future reads through that cell return
//! [`Closed`].

use commonware_actor::mailbox::{self, Policy};
use commonware_consensus::{
    CertifiableBlock, Epochable, Heightable, Roundable, Viewable,
    types::{Height, Round},
};
use commonware_cryptography::{Digest, Digested, Digestible};
use commonware_macros::select;
use commonware_runtime::{Handle, Metrics, Spawner};
use commonware_storage::settle::{Shutdown, StorageError, settle};
use commonware_utils::{
    NZUsize,
    channel::{fallible::AsyncFallibleExt, mpsc, oneshot, ring},
};
use futures::{
    FutureExt as _,
    future::{BoxFuture, Either, pending},
    join,
};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt::{self, Debug, Display, Formatter},
    future::{Future, poll_fn},
    num::{NonZeroU64, NonZeroUsize},
    task::Poll,
};

pub mod any;
mod cell;
mod compact;
pub mod current;
mod immutable;
mod keyless;
pub mod p2p;
pub mod qmdb;
mod snapshot;

pub use cell::{Closed, ReadGuard, Reader, Writer};
pub use snapshot::{Publisher, Subscriber};

/// Mutable batch state before merkleization.
///
/// Concrete types expose reads and writes (`get`, `write`, `set`, `append`, and so on) as
/// inherent methods. Batches carry a [`Reader`] to the database they were created from.
///
/// A losing batch can still be in use while the winner applies. Once applying another
/// batch leaves the database at a state that this batch and
/// its ancestors never produce, its reads and [`Self::merkleize`] must refuse, and the refusal
/// must reach the application as an error it maps to
/// [`ExecutionError::Stale`](super::ExecutionError::Stale) (the QMDB families return
/// [`StaleRead`](commonware_storage::qmdb::Error::StaleRead) and
/// [`StaleBatch`](commonware_storage::qmdb::Error::StaleBatch)).
///
/// QMDB checks the commitments (size and root) already recorded on the batch's
/// chain. An unsealed batch has no commitment of its own. A child of a sealed
/// sibling can remain usable if that sibling's commitment matches the applied
/// state. [`Stateful`](super::Stateful) checks block ancestry before caching a result.
pub trait Unmerkleized: Sized + Send {
    /// The sealed batch returned by [`Self::merkleize`].
    type Merkleized: Merkleized;

    /// Error returned by [`Self::merkleize`].
    type Error: Send;

    /// Computes the state root over every mutation and seals the batch.
    ///
    /// # Errors
    ///
    /// Returns an error if the database is at a state this batch and its ancestors never
    /// produce (see the trait docs), if the database is closed, or if the batch is invalid for
    /// its inputs, such as an inactivity floor that regresses or passes its commit.
    fn merkleize(self) -> impl Future<Output = Result<Self::Merkleized, Self::Error>> + Send;
}

/// A sealed batch with a computed state root.
pub trait Merkleized: Clone + Send + Sync {
    /// Digest type of the state root returned by [`Self::root`].
    type Digest: Digest;

    /// The child batch returned by [`Self::new_batch`].
    type Unmerkleized: Send;

    /// Returns the state root of the database with this batch applied.
    fn root(&self) -> Self::Digest;

    /// Creates a child batch whose reads see this batch's pending changes before the applied
    /// database state.
    fn new_batch(&self) -> Self::Unmerkleized;
}

/// A database whose batches [`Stateful`](super::Stateful) builds, applies, persists, and prunes.
///
/// Applying a batch and persisting it are separate steps: [`Self::apply`] exposes a batch as a
/// recoverable checkpoint, and [`Self::finalize`] starts making applied checkpoints durable.
///
/// Batches carry a [`Reader`] to their database. Reads acquire a short guard per call and fall
/// back from pending batch state to applied state.
///
/// # Ownership
///
/// Mutating methods take the database by value and return it on success. If a mutating method
/// returns an error or its future is dropped, the instance is lost. Durable state remains
/// recoverable on restart. State that was not yet durable may or may not be recovered.
pub trait ManagedDb<E>: Send + Sync + Sized {
    /// A batch of mutations that has not been merkleized.
    type Unmerkleized: Unmerkleized<Merkleized = Self::Merkleized>;

    /// A merkleized batch that has not been applied.
    ///
    /// Constrained so that [`Merkleized::new_batch`] produces the same
    /// [`Unmerkleized`] type as [`ManagedDb::new_batch`](Self::new_batch).
    type Merkleized: Merkleized<Unmerkleized = Self::Unmerkleized>;

    /// Error returned by [`Self::apply`], [`Self::finalize`], [`Self::snapshot`], and
    /// [`Self::prune`], and carried by [`InitError::Database`] from [`Self::init`].
    type Error: StorageError;

    /// Configuration passed to [`Self::init`].
    type Config: Send;

    /// Recovery and state sync target for this database.
    ///
    /// Typically a database-specific state commitment plus the operation range needed to reach it.
    type SyncTarget: Clone + Debug + PartialEq + Send + Sync;

    /// Owned immutable snapshot of applied state.
    type Snapshot: Clone + Send + Sync + 'static;

    /// Opens the database at `expected`, or at its latest checkpoint when `expected` is `None`.
    ///
    /// State beyond the selected checkpoint must be durably discarded before this returns.
    /// Returns [`InitError::TargetMismatch`] if the recovered target is not `expected`.
    fn init(
        context: E,
        config: Self::Config,
        expected: Option<Self::SyncTarget>,
    ) -> impl Future<Output = Result<Self, InitError<Self::Error, Self::SyncTarget>>> + Send;

    /// Returns the sync target of a new, empty database.
    ///
    /// It must equal [`Self::sync_target`] after [`Self::init`] opens an empty partition.
    fn initial_sync_target() -> Self::SyncTarget;

    /// Creates a batch over the applied state of `db`.
    ///
    /// The batch keeps `db` and takes read access through it on every
    /// read, so it stays valid across applies of compatible batches.
    ///
    /// # Errors
    ///
    /// Returns [`Closed`] if the database is closed.
    fn new_batch(
        db: Reader<Self>,
    ) -> impl Future<Output = Result<Self::Unmerkleized, Closed>> + Send;

    /// Returns whether applying `batch` yields a database whose [`Self::sync_target`] is
    /// `target`.
    fn matches_sync_target(batch: &Self::Merkleized, target: &Self::SyncTarget) -> bool;

    /// Applies `batch` to the database.
    ///
    /// The returned database must expose `batch` as an independently recoverable checkpoint. The
    /// checkpoint need not be durable until the handle returned by [`Self::finalize`] resolves.
    fn apply(
        self,
        batch: Self::Merkleized,
    ) -> impl Future<Output = Result<Self, Self::Error>> + Send;

    /// Captures the applied state and starts persisting every checkpoint through that state.
    ///
    /// The snapshot must be usable while the handle is pending. If [`Self::snapshot`] can
    /// wait for an active sync, capture first. The handle resolves once the checkpoints
    /// are durable. Await it before finalizing again to cover later batches.
    fn finalize(
        self,
    ) -> impl Future<Output = Result<(Self, Self::Snapshot, Handle<()>), Self::Error>> + Send;

    /// Captures a snapshot of the current applied state.
    ///
    /// The snapshot reflects every batch applied before this call and nothing applied after it,
    /// including state that may not yet be durable. It may wait for a pending sync.
    fn snapshot(self) -> impl Future<Output = Result<(Self, Self::Snapshot), Self::Error>> + Send;

    /// Prunes the database to a previously finalized sync target.
    ///
    /// Callers must await every handle returned by [`Self::finalize`] before pruning. History below
    /// the target may be readable again after a restart, until a later prune covers it. The
    /// default implementation does nothing, for databases without prunable history.
    fn prune(
        self,
        _target: &Self::SyncTarget,
    ) -> impl Future<Output = Result<Self, Self::Error>> + Send {
        async { Ok(self) }
    }

    /// Returns a future that reads into the cache the storage a child of `batch` is likely to
    /// read when it raises the inactivity floor, so processing the child waits on fewer reads.
    ///
    /// The future does not borrow the database, so callers can release their read access before
    /// awaiting it. Warmed pages can be evicted before they are read, and the future can be
    /// dropped at any point. A failed read panics, and a read cut off by shutdown ends the future
    /// quietly. Callers must finish or drop it before reopening the database. The default
    /// implementation reads nothing, for databases without an inactivity floor.
    fn prefetch_floor(
        &self,
        _batch: &Self::Merkleized,
    ) -> impl Future<Output = ()> + Send + 'static {
        async {}
    }

    /// Returns the target of the latest applied checkpoint (which need not be durable yet).
    fn sync_target(&self) -> Self::SyncTarget;
}

/// A durability barrier returned by [`DatabaseSet::finalize`].
///
/// Deferred sync failures surface only through [`Self::durable`], so every barrier must be
/// awaited. A barrier must resolve before [`DatabaseSet::prune`] runs.
///
/// # Examples
///
/// ```
/// use commonware_glue::stateful::db::Barrier;
/// use commonware_runtime::Handle;
///
/// struct CustomDatabaseSet;
///
/// # async fn example() {
/// let barrier = Barrier::from_handles::<CustomDatabaseSet>([
///     Handle::ready(Ok(())),
/// ]);
/// assert!(barrier.durable().await);
/// # }
/// ```
#[must_use = "await `durable` to surface deferred sync failures"]
pub struct Barrier {
    syncs: Vec<(&'static str, Option<usize>, Handle<()>)>,
}

impl Barrier {
    /// Builds a barrier from deferred sync handles owned by `T`.
    ///
    /// Failures identify `T` and the handle's zero-based position in the
    /// provided iteration. An empty barrier is immediately durable.
    pub fn from_handles<T: ?Sized>(handles: impl IntoIterator<Item = Handle<()>>) -> Self {
        let db_type = std::any::type_name::<T>();
        Self {
            syncs: handles
                .into_iter()
                .enumerate()
                .map(|(index, handle)| (db_type, Some(index), handle))
                .collect(),
        }
    }

    /// Returns `true` if every sync succeeds. A sync the runtime interrupted returns `false`
    /// unless another sync fails.
    ///
    /// # Panics
    ///
    /// Panics if a sync fails, because the database has already advanced past the state that
    /// failed to persist.
    pub async fn durable(mut self) -> bool {
        // A ready failure must win over the next block or shutdown. Check every
        // unfinished sync directly because a stream can yield before reaching it.
        let mut durable = true;
        poll_fn(|cx| {
            self.syncs.retain_mut(|(db_type, index, handle)| {
                let Poll::Ready(result) = handle.poll_sync(cx) else {
                    return true;
                };
                let operation = Operation {
                    failure: "database sync failed",
                    index: *index,
                    db_type,
                };
                durable &= settle(result, operation).is_ok();
                false
            });

            // A stopped worker cannot rule out a later failure from another database.
            if self.syncs.is_empty() {
                Poll::Ready(durable)
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

/// A group of [`ManagedDb`] instances executed and committed as one unit.
///
/// A storage failure panics. An interrupted operation returns [`Shutdown`] and leaves the
/// caller without a live set. Deferred sync failures surface through [`Barrier`].
pub trait DatabaseSet<E>: Send + Sync + Sized + 'static {
    /// One [`ManagedDb::Unmerkleized`] per database in the set.
    type Unmerkleized: Send;

    /// One [`ManagedDb::Merkleized`] per database in the set.
    type Merkleized: Clone + Send + Sync;

    /// One [`Reader`] per database.
    type Readers: Clone + Send + Sync + 'static;

    /// One [`ManagedDb::Snapshot`] per database, shaped like [`Self::Unmerkleized`].
    type Snapshots: Clone + Send + Sync + 'static;

    /// Configuration needed to construct the database set.
    type Config: Send;

    /// Per-database sync targets carried by a finalized block.
    ///
    /// For a single-database set this is one target. For multi-database sets it is a tuple of
    /// targets, one per database.
    type SyncTargets: Clone + PartialEq + Send + Sync;

    /// Opens every database in the set, each at its target in `expected` when supplied.
    /// A database that does not match its expected target fails to open.
    fn init(
        context: E,
        config: Self::Config,
        expected: Option<Self::SyncTargets>,
    ) -> impl Future<Output = Result<Self, Shutdown>> + Send;

    /// Returns the sync targets of a new, empty set.
    fn initial_sync_targets() -> Self::SyncTargets;

    /// Returns read-only handles for every database in the set.
    fn readers(&self) -> Self::Readers;

    /// Creates a batch over each database's applied state.
    ///
    /// Each member forks under its own read guard. If an apply runs between forks, the batches can
    /// reflect different heights. Recheck the anchor after forking when a consistent set is
    /// required.
    ///
    /// # Errors
    ///
    /// Returns [`Closed`] if a database is closed.
    fn new_batches(
        readers: &Self::Readers,
    ) -> impl Future<Output = Result<Self::Unmerkleized, Closed>> + Send;

    /// Creates child batches of a pending merkleized parent.
    ///
    /// Construction takes no lock. Reads see `parent`'s pending changes before falling back to the
    /// applied state.
    fn fork_batches(parent: &Self::Merkleized) -> Self::Unmerkleized;

    /// Returns whether applying `batches` yields `targets` (see
    /// [`ManagedDb::matches_sync_target`]).
    fn matches_sync_targets(batches: &Self::Merkleized, targets: &Self::SyncTargets) -> bool;

    /// Choose storage for the next floor raise without waiting for database access.
    /// Skip busy or closed members. The returned reads hold no guards and can be
    /// dropped at any time (see [`ManagedDb::prefetch_floor`]).
    fn prefetch_floors(
        _readers: &Self::Readers,
        _batches: &Self::Merkleized,
    ) -> impl Future<Output = ()> + Send + 'static {
        async {}
    }

    /// Returns the targets of the latest applied checkpoints (which need not be durable yet).
    fn committed_targets(&self) -> impl Future<Output = Self::SyncTargets> + Send;

    /// Applies each batch to its database.
    ///
    /// Returns once every database exposes its batch as an independently recoverable checkpoint.
    /// Durability starts separately with [`Self::finalize`].
    fn apply(
        self,
        batches: Self::Merkleized,
    ) -> impl Future<Output = Result<Self, Shutdown>> + Send;

    /// Captures the applied state of every member and starts persisting it.
    ///
    /// The snapshots are usable immediately. Await the returned [`Barrier`] before finalizing
    /// again. It covers only the batches applied before this call. Later batches need a new
    /// barrier.
    fn finalize(
        self,
    ) -> impl Future<Output = Result<(Self, Self::Snapshots, Barrier), Shutdown>> + Send;

    /// Captures a snapshot of every database's current applied state.
    ///
    /// A snapshot can include state that is not yet durably persisted.
    fn snapshot(self) -> impl Future<Output = Result<(Self, Self::Snapshots), Shutdown>> + Send;

    /// Prunes each database to its target in `targets` (see [`ManagedDb::prune`] for the
    /// durability contract).
    fn prune(
        self,
        targets: &Self::SyncTargets,
    ) -> impl Future<Output = Result<Self, Shutdown>> + Send;
}

/// The snapshot set a [`DatabaseSet`] captures for publication.
pub type SnapshotsOf<D, E> = <D as DatabaseSet<E>>::Snapshots;

/// The readers of a [`DatabaseSet`].
pub type ReadersOf<D, E> = <D as DatabaseSet<E>>::Readers;

/// The set holds its [`Writer`] and cannot be borrowed during a mutation.
const WRITER_HELD: &str = "a set holds its writer between mutations";

/// A one-database set.
///
/// The database lives in a cell. The set holds the sole [`Writer`] and derives
/// [`Reader`]s from it.
pub struct Single<T> {
    writer: Writer<T>,
}

impl<T> From<T> for Single<T> {
    fn from(database: T) -> Self {
        Self::new("stateful.db", database)
    }
}

impl<T> Single<T> {
    /// Create a set whose cell is identified by `label` in lock traces.
    fn new(label: &'static str, database: T) -> Self {
        Self {
            writer: Writer::new(label, database),
        }
    }

    /// A reader over the set's database.
    ///
    /// Same reader as [`DatabaseSet::readers`], reachable without naming the
    /// runtime the set is used with.
    pub fn reader(&self) -> Reader<T> {
        self.writer.reader()
    }
}

impl<E, T> DatabaseSet<E> for Single<T>
where
    E: Send + Sync,
    T: ManagedDb<E> + 'static,
{
    type Unmerkleized = T::Unmerkleized;
    type Merkleized = T::Merkleized;
    type Readers = Reader<T>;
    type Snapshots = T::Snapshot;
    type Config = T::Config;
    type SyncTargets = T::SyncTarget;

    async fn init(
        context: E,
        config: Self::Config,
        expected: Option<Self::SyncTargets>,
    ) -> Result<Self, Shutdown> {
        let operation = describe::<T>("database initialization must succeed", None);
        settle(T::init(context, config, expected).await, operation).map(Self::from)
    }

    fn initial_sync_targets() -> Self::SyncTargets {
        T::initial_sync_target()
    }

    fn readers(&self) -> Self::Readers {
        self.reader()
    }

    async fn new_batches(readers: &Self::Readers) -> Result<Self::Unmerkleized, Closed> {
        T::new_batch(readers.clone()).await
    }

    fn fork_batches(parent: &Self::Merkleized) -> Self::Unmerkleized {
        parent.new_batch()
    }

    fn matches_sync_targets(batches: &Self::Merkleized, targets: &Self::SyncTargets) -> bool {
        T::matches_sync_target(batches, targets)
    }

    fn prefetch_floors(
        readers: &Self::Readers,
        batches: &Self::Merkleized,
    ) -> impl Future<Output = ()> + Send + 'static {
        prefetch_floor::<E, T>(readers, batches)
    }

    async fn committed_targets(&self) -> Self::SyncTargets {
        self.reader().read().await.expect(WRITER_HELD).sync_target()
    }

    async fn apply(self, batches: Self::Merkleized) -> Result<Self, Shutdown> {
        apply(self, batches, None).await
    }

    async fn finalize(self) -> Result<(Self, Self::Snapshots, Barrier), Shutdown> {
        let (member, snapshot, handle) = finalize(self, None).await?;
        let barrier = Barrier {
            syncs: vec![(core::any::type_name::<T>(), None, handle)],
        };
        Ok((member, snapshot, barrier))
    }

    async fn snapshot(self) -> Result<(Self, Self::Snapshots), Shutdown> {
        snapshot(self, None).await
    }

    async fn prune(self, targets: &Self::SyncTargets) -> Result<Self, Shutdown> {
        prune(self, targets, None).await
    }
}

/// Parameters for a one-time state-sync pass.
#[derive(Clone, Copy, Debug)]
pub struct SyncEngineConfig {
    /// Maximum operations fetched per source request.
    ///
    /// A peer rejects operations requests above its [`p2p::Config::max_serve_ops`]. Keep
    /// this limit within every peer's capacity so a large gap can make progress.
    pub fetch_batch_size: NonZeroU64,

    /// Number of operations applied per local apply step.
    pub apply_batch_size: NonZeroU64,

    /// Maximum number of outstanding source requests. The request for the pinned nodes counts
    /// toward it.
    pub max_outstanding_requests: NonZeroUsize,
}

/// A [`ManagedDb`] that can be built by syncing it from peers.
pub trait StateSyncDb<E, R>: ManagedDb<E> {
    /// Error returned by [`Self::sync_db`].
    type SyncError: StorageError;

    /// Syncs a new database from `source` to `target` and returns it.
    ///
    /// The caller sends valid targets of the same database on `tip_updates` in advancing order; a
    /// target may be superseded by a newer one before it is read.
    ///
    /// Implementations must follow these rules:
    /// - Adopt a target from `tip_updates` only if it advances the current target.
    /// - When `finish` is `Some`, complete only once it has signaled and the current target is
    ///   reached. When `finish` is `None`, complete as soon as the current target is reached.
    /// - When `reached_target` is `Some`, report each reached target on it at most once, in the
    ///   order reached. Reports never wait, so an observer that falls behind skips intermediate
    ///   reports.
    ///
    /// A target the database cannot reach, such as a compact target covering more than its last
    /// commit, fails the sync whether it is `target` or arrives on `tip_updates`. Targets come
    /// from [`Application::sync_targets`](super::Application::sync_targets), so a malformed one is
    /// a caller bug.
    #[allow(clippy::too_many_arguments)]
    fn sync_db(
        context: E,
        config: Self::Config,
        source: R,
        target: Self::SyncTarget,
        tip_updates: ring::Receiver<Self::SyncTarget>,
        finish: Option<mpsc::Receiver<()>>,
        reached_target: Option<ring::Sender<Self::SyncTarget>>,
        sync_config: SyncEngineConfig,
    ) -> impl Future<Output = Result<Self, Self::SyncError>> + Send;

    /// Returns whether `err` only reports that `finish` closed before it signaled.
    ///
    /// The caller closes `finish` to abandon a sync it no longer needs, so such an error has no
    /// cause of its own. An error this does not recognize counts as the database's own.
    fn finish_closed(_err: &Self::SyncError) -> bool {
        false
    }
}

/// The finalized block that carries a set of sync targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor<D: Digest> {
    /// Height of the block.
    pub height: Height,
    /// Consensus round of the block.
    pub round: Round,
    /// Digest of the block.
    pub digest: D,
}

impl<D: Digest> Anchor<D> {
    /// Builds the anchor of `block`.
    pub fn from_block<B>(block: &Digested<B>) -> Self
    where
        B: CertifiableBlock<Digest = D>,
        B::Context: Epochable + Viewable,
    {
        Self {
            height: block.height(),
            round: block.context().round(),
            digest: block.digest(),
        }
    }
}

/// A finalized tip delivered to a running [`StateSyncSet::sync`].
///
/// See [Anchors](crate::stateful::db#anchors) for how a sync handles each update.
pub struct TipUpdate<D: Digest, T> {
    anchor: Anchor<D>,
    targets: T,
    observed: Option<oneshot::Sender<()>>,
}

impl<D: Digest, T> TipUpdate<D, T> {
    /// Creates an update for the block identified by `anchor`, which carries `targets`.
    pub const fn new(anchor: Anchor<D>, targets: T) -> Self {
        Self {
            anchor,
            targets,
            observed: None,
        }
    }

    /// Creates an update and a receiver that resolves once a sync has handled it, whether or not
    /// the sync adopted it.
    ///
    /// The receiver errors if the update is dropped unhandled.
    pub(crate) fn with_observation(anchor: Anchor<D>, targets: T) -> (Self, oneshot::Receiver<()>) {
        let (observed, receiver) = oneshot::channel();
        (
            Self {
                anchor,
                targets,
                observed: Some(observed),
            },
            receiver,
        )
    }

    /// Passes the update to `record`, then resolves its observer.
    pub(crate) fn record<R>(self, record: impl FnOnce(Anchor<D>, T) -> R) -> R {
        let result = record(self.anchor, self.targets);
        if let Some(observed) = self.observed {
            let _ = observed.send(());
        }
        result
    }
}

/// A [`DatabaseSet`] that can be built by one-time state sync.
pub trait StateSyncSet<E, R>: DatabaseSet<E> {
    /// Error returned if any database in the set fails state sync.
    type Error: StorageError;

    /// Syncs every database from `sources` to `targets`, carried by `anchor`, and returns the
    /// synced set with an anchor whose targets every database reached.
    ///
    /// Updates on `tip_updates` follow the [module rules](crate::stateful::db#anchors). The
    /// returned anchor, not the latest tip delivered, identifies the synced state.
    ///
    /// `D` is the block digest type of each [`Anchor`].
    fn sync<D: Digest>(
        context: E,
        config: Self::Config,
        sources: R,
        anchor: Anchor<D>,
        targets: Self::SyncTargets,
        tip_updates: ring::Receiver<TipUpdate<D, Self::SyncTargets>>,
        sync_config: SyncEngineConfig,
    ) -> impl Future<Output = Result<(Self, Anchor<D>), Self::Error>> + Send;
}

/// An error opening a [`ManagedDb`].
#[derive(Debug, thiserror::Error)]
pub enum InitError<E: Debug, T: Debug> {
    /// The database failed to open or recover.
    #[error("database initialization failed: {0:?}")]
    Database(E),
    /// The opened database's [`ManagedDb::sync_target`] is not the expected target.
    #[error("database target mismatch: expected {expected:?}, recovered {recovered:?}")]
    TargetMismatch {
        /// The target requested by the caller.
        expected: T,
        /// The target recovered from storage.
        recovered: T,
    },
}

impl<E: StorageError, T: Debug + Send> StorageError for InitError<E, T> {
    fn is_closed_or_aborted(&self) -> bool {
        matches!(self, Self::Database(err) if err.is_closed_or_aborted())
    }
}

/// Validates the requested sync target before returning the database.
fn validate_initialization<E, T>(
    db: T,
    expected: Option<T::SyncTarget>,
) -> Result<T, InitError<T::Error, T::SyncTarget>>
where
    T: ManagedDb<E>,
{
    let Some(expected) = expected else {
        return Ok(db);
    };
    let recovered = db.sync_target();
    if recovered != expected {
        return Err(InitError::TargetMismatch {
            expected,
            recovered,
        });
    }
    Ok(db)
}

impl<E, T, R> StateSyncSet<E, R> for Single<T>
where
    E: Send + Sync,
    T: StateSyncDb<E, R> + 'static,
    R: Send + 'static,
{
    type Error = T::SyncError;

    async fn sync<D: Digest>(
        context: E,
        config: Self::Config,
        source: R,
        anchor: Anchor<D>,
        target: Self::SyncTargets,
        tip_updates: ring::Receiver<TipUpdate<D, Self::SyncTargets>>,
        sync_config: SyncEngineConfig,
    ) -> Result<(Self, Anchor<D>), Self::Error> {
        let (target_tx, target_rx) = ring::channel(NZUsize!(1));
        let (finish_tx, finish_rx) = mpsc::channel(1);
        let (reached_tx, mut reached_rx) = ring::channel(NZUsize!(1));
        let mut current_target = target.clone();
        let sync = T::sync_db(
            context,
            config,
            source,
            target,
            target_rx,
            Some(finish_rx),
            Some(reached_tx),
            sync_config,
        );

        let coordinator = async {
            let mut current_anchor = anchor;
            let mut tip_updates = Some(tip_updates);
            let mut last_reached = None;
            loop {
                if !dispatch_queued_tips(
                    &mut tip_updates,
                    &target_tx,
                    &mut current_anchor,
                    &mut current_target,
                ) {
                    return (current_anchor, current_target);
                }

                // Finish once the database has reached the newest adopted target. Queued tips are
                // adopted first, so a report for a target they replaced cannot finish the sync.
                if last_reached.as_ref() == Some(&current_target) {
                    let _ = finish_tx.send_lossy(()).await;
                    return (current_anchor, current_target);
                }

                // Wait for a progress report or a newer tip. Once the tip channel closes, only the
                // database can end the wait.
                let update_future = tip_updates.as_mut().map_or_else(
                    || Either::Right(pending()),
                    |updates| Either::Left(updates.recv()),
                );
                select! {
                    reached = reached_rx.recv() => {
                        let Some(reached) = reached else {
                            return (current_anchor, current_target);
                        };
                        last_reached = Some(reached);
                    },
                    update = update_future => {
                        let Some(update) = update else {
                            tip_updates = None;
                            continue;
                        };
                        let target = update.record(|new_anchor, new_target| {
                            if new_anchor.height <= current_anchor.height {
                                return None;
                            }
                            current_anchor = new_anchor;
                            if new_target == current_target {
                                return None;
                            }
                            current_target = new_target.clone();
                            Some(new_target)
                        });
                        let Some(new_target) = target else {
                            continue;
                        };
                        if !target_tx.send_lossy(new_target) {
                            return (current_anchor, current_target);
                        }
                    },
                }
            }
        };

        let (db_result, (converged_anchor, converged_target)) = join!(sync, coordinator);
        let database = db_result?;
        assert!(
            T::sync_target(&database) == converged_target,
            "state sync database target does not match the coordinator target",
        );
        Ok((Self::from(database), converged_anchor))
    }
}

/// Records every queued tip, then sends the newest adopted target to the database if it changed.
///
/// Returns `false` if the database has dropped its target receiver.
fn dispatch_queued_tips<D, T>(
    tip_updates: &mut Option<ring::Receiver<TipUpdate<D, T>>>,
    target_tx: &ring::Sender<T>,
    current_anchor: &mut Anchor<D>,
    current_target: &mut T,
) -> bool
where
    D: Digest,
    T: Clone + PartialEq,
{
    let mut latest = None;
    loop {
        let update = match tip_updates.as_mut().map(ring::Receiver::try_recv) {
            Some(Ok(update)) => update,
            Some(Err(ring::TryRecvError::Empty)) => break,
            Some(Err(ring::TryRecvError::Disconnected)) => {
                *tip_updates = None;
                break;
            }
            None => break,
        };

        update.record(|new_anchor, new_target| {
            let latest_height = latest
                .as_ref()
                .map_or(current_anchor.height, |(anchor, _): &(Anchor<D>, T)| {
                    anchor.height
                });
            if new_anchor.height > latest_height {
                latest = Some((new_anchor, new_target));
            }
        });
    }

    let Some((new_anchor, new_target)) = latest else {
        return true;
    };
    *current_anchor = new_anchor;
    if new_target == *current_target {
        return true;
    }
    *current_target = new_target.clone();
    target_tx.send_lossy(new_target)
}

macro_rules! impl_database_set {
    ($($T:ident : $idx:tt),+) => {
        impl<E: Metrics, $($T: ManagedDb<E> + 'static),+> DatabaseSet<E>
            for ($(Single<$T>,)+)
        {
            type Unmerkleized = ($($T::Unmerkleized,)+);
            type Merkleized = ($($T::Merkleized,)+);
            type Readers = ($(Reader<$T>,)+);
            type Snapshots = ($($T::Snapshot,)+);
            type Config = ($($T::Config,)+);
            type SyncTargets = ($($T::SyncTarget,)+);

            async fn init(context: E, config: Self::Config, expected: Option<Self::SyncTargets>) -> Result<Self, Shutdown> {
                let databases = join!($(
                    async {
                        let result = $T::init(
                            context.child(concat!("db_", stringify!($idx))),
                            config.$idx,
                            expected.as_ref().map(|targets| targets.$idx.clone()),
                        )
                        .await;
                        settle(result, describe::<$T>("database init failed", Some($idx)))
                    },
                )+);
                Ok(($(Single::new(concat!("stateful.db.", stringify!($idx)), databases.$idx?),)+))
            }

            fn initial_sync_targets() -> Self::SyncTargets {
                ($($T::initial_sync_target(),)+)
            }

            fn readers(&self) -> Self::Readers {
                ($(self.$idx.reader(),)+)
            }

            async fn new_batches(readers: &Self::Readers) -> Result<Self::Unmerkleized, Closed> {
                let batches = join!($(
                    $T::new_batch(readers.$idx.clone()),
                )+);
                Ok(($(batches.$idx?,)+))
            }

            fn fork_batches(parent: &Self::Merkleized) -> Self::Unmerkleized {
                ($(parent.$idx.new_batch(),)+)
            }

            fn matches_sync_targets(batches: &Self::Merkleized, targets: &Self::SyncTargets) -> bool {
                $($T::matches_sync_target(&batches.$idx, &targets.$idx))&&+
            }

            fn prefetch_floors(
                readers: &Self::Readers,
                batches: &Self::Merkleized,
            ) -> impl Future<Output = ()> + Send + 'static {
                let prefetches = ($(prefetch_floor::<E, $T>(&readers.$idx, &batches.$idx),)+);
                async move {
                    join!($(prefetches.$idx,)+);
                }
            }

            async fn committed_targets(&self) -> Self::SyncTargets {
                join!($(
                    async { self.$idx.reader().read().await.expect(WRITER_HELD).sync_target() },
                )+)
            }

            async fn apply(self, batches: Self::Merkleized) -> Result<Self, Shutdown> {
                let members = join!($(
                    apply(self.$idx, batches.$idx, Some($idx)),
                )+);
                Ok(($(members.$idx?,)+))
            }

            async fn finalize(self) -> Result<(Self, Self::Snapshots, Barrier), Shutdown> {
                // Each member captures its snapshot at the same applied height.
                let results = join!($(
                    finalize(self.$idx, Some($idx)),
                )+);

                // A stopped member cannot hide a failure from a sync that already started.
                let mut barrier = Barrier { syncs: Vec::with_capacity([$($idx),+].len()) };
                let results = ($(results.$idx.map(|(member, snapshot, handle)| {
                    barrier.syncs.push((core::any::type_name::<$T>(), Some($idx), handle));
                    (member, snapshot)
                }),)+);
                if $(results.$idx.is_err())||+ {
                    drop(results);
                    let _ = barrier.durable().await;
                    return Err(Shutdown);
                }
                let results = ($(results.$idx?,)+);
                Ok((
                    ($(results.$idx.0,)+),
                    ($(results.$idx.1,)+),
                    barrier,
                ))
            }

            async fn snapshot(self) -> Result<(Self, Self::Snapshots), Shutdown> {
                let results = join!($(
                    snapshot(self.$idx, Some($idx)),
                )+);
                let results = ($(results.$idx?,)+);
                Ok((($(results.$idx.0,)+), ($(results.$idx.1,)+)))
            }

            async fn prune(self, targets: &Self::SyncTargets) -> Result<Self, Shutdown> {
                let members = join!($(
                    prune(self.$idx, &targets.$idx, Some($idx)),
                )+);
                Ok(($(members.$idx?,)+))
            }
        }
    };
}

impl_database_set!(DB1: 0, DB2: 1);
impl_database_set!(DB1: 0, DB2: 1, DB3: 2);
impl_database_set!(DB1: 0, DB2: 1, DB3: 2, DB4: 3);
impl_database_set!(DB1: 0, DB2: 1, DB3: 2, DB4: 3, DB5: 4);
impl_database_set!(DB1: 0, DB2: 1, DB3: 2, DB4: 3, DB5: 4, DB6: 5);
impl_database_set!(DB1: 0, DB2: 1, DB3: 2, DB4: 3, DB5: 4, DB6: 5, DB7: 6);
impl_database_set!(DB1: 0, DB2: 1, DB3: 2, DB4: 3, DB5: 4, DB6: 5, DB7: 6, DB8: 7);

struct DbSyncChannels<T> {
    target_tx: ring::Sender<T>,
    target_rx: ring::Receiver<T>,
    finish_tx: mpsc::Sender<()>,
    finish_rx: mpsc::Receiver<()>,
    generation_tx: ring::Sender<(usize, T)>,
    generation_rx: ring::Receiver<(usize, T)>,
    reached_tx: ring::Sender<T>,
    reached_rx: ring::Receiver<T>,
}

impl<T> DbSyncChannels<T> {
    fn new() -> Self {
        let (target_tx, target_rx) = ring::channel(NZUsize!(1));
        let (finish_tx, finish_rx) = mpsc::channel(1);
        let (generation_tx, generation_rx) = ring::channel(NZUsize!(1));
        let (reached_tx, reached_rx) = ring::channel(NZUsize!(1));
        Self {
            target_tx,
            target_rx,
            finish_tx,
            finish_rx,
            generation_tx,
            generation_rx,
            reached_tx,
            reached_rx,
        }
    }
}

struct CoordinatorSyncSenders<T> {
    target_tx: ring::Sender<T>,
    finish_tx: mpsc::Sender<()>,
    generation_tx: ring::Sender<(usize, T)>,
}

/// Why one database of a set stopped syncing, from the least to the most significant reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SyncStop {
    /// The set abandoned the sync after another database stopped (see
    /// [`StateSyncDb::finish_closed`]).
    Abandoned,
    /// The runtime interrupted the sync.
    Interrupted,
    /// The sync failed.
    Failed,
}

/// Why a set of several databases failed state sync.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{message}")]
pub struct SetSyncError {
    message: String,
    stop: SyncStop,
}

impl SetSyncError {
    fn failed(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            stop: SyncStop::Failed,
        }
    }
}

impl StorageError for SetSyncError {
    fn is_closed_or_aborted(&self) -> bool {
        self.stop == SyncStop::Interrupted
    }
}

/// The supervisor can stop the coordinator and database tasks while their caller is still live.
async fn sync_task<T: Send + 'static>(handle: Handle<T>) -> Result<T, SetSyncError> {
    settle(handle.await, "state sync task failed").map_err(|_| SetSyncError {
        stop: SyncStop::Interrupted,
        message: "state sync task interrupted".into(),
    })
}

/// Reports that database `index` reached the targets of `generation`.
struct ReachedEvent {
    index: usize,
    generation: usize,
}

/// Keeps the newest pending event for each database once the ready queue is full, so one
/// database's reports cannot evict another database's only event. A database reports
/// non-decreasing generations, so its newest event is also its highest.
impl Policy for ReachedEvent {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        overflow.retain(|event| event.index != message.index);
        overflow.push_back(message);
    }
}

macro_rules! impl_state_sync_set {
    ($($T:ident : $R:ident : $idx:tt),+) => {
        impl<E, $($T, $R),+> StateSyncSet<E, ($($R,)+)> for ($(Single<$T>,)+)
        where
            E: Spawner + Metrics,
            $(
                $T: StateSyncDb<E, $R> + 'static,
                $R: Send + 'static,
            )+
        {
            type Error = SetSyncError;

            async fn sync<D: Digest>(
                context: E,
                config: Self::Config,
                sources: ($($R,)+),
                anchor: Anchor<D>,
                targets: Self::SyncTargets,
                tip_updates: ring::Receiver<TipUpdate<D, Self::SyncTargets>>,
                sync_config: SyncEngineConfig,
            ) -> Result<(Self, Anchor<D>), Self::Error> {
                let db_channels = ($(
                    DbSyncChannels::<<$T as ManagedDb<E>>::SyncTarget>::new(),
                )+);
                let coordinator_senders = ($(
                    CoordinatorSyncSenders {
                        target_tx: db_channels.$idx.target_tx,
                        finish_tx: db_channels.$idx.finish_tx,
                        generation_tx: db_channels.$idx.generation_tx,
                    },
                )+);
                let db_count = [$($idx,)+].len();
                let (reached_event_tx, mut reached_event_rx) = mailbox::new::<ReachedEvent>(
                    context.child("reached_events"),
                    NonZeroUsize::new(db_count).expect("tuple sets hold at least two databases"),
                );
                let (completion_tx, mut completion_rx) = ring::channel(NZUsize!(1));
                let coordinator_targets = targets.clone();
                let initial_targets = targets.clone();

                // The coordinator applies the convergence rules and dispatches each generation.
                let coordinator_handle = context.child("coordinator").spawn({
                    move |_context| async move {
                        // Move the senders into the body so they drop when it returns.
                        let coordinator_senders = coordinator_senders;
                        let mut tip_updates = Some(tip_updates);
                        let mut state = CoordinatorState::new(db_count, anchor, coordinator_targets);
                        let mut last_dispatched_targets = initial_targets;

                        loop {
                            loop {
                                match reached_event_rx.try_recv() {
                                    Ok(ReachedEvent { index, generation }) => {
                                        state.record_reached(index, generation)
                                    }
                                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return None,
                                }
                            }

                            if let Some(updates) = tip_updates.as_mut() {
                                loop {
                                    match updates.try_recv() {
                                        Ok(update) => {
                                            update.record(|anchor, targets| {
                                                state.record_tip_update(anchor, targets);
                                            });
                                        }
                                        Err(ring::TryRecvError::Empty) => break,
                                        Err(ring::TryRecvError::Disconnected) => {
                                            tip_updates = None;
                                            break;
                                        }
                                    }
                                }
                            }

                            match state.next_action() {
                                CoordinatorAction::Converged { anchor, targets } => {
                                    $(
                                        let _ = coordinator_senders.$idx.finish_tx.send_lossy(()).await;
                                    )+
                                    return Some((anchor, targets));
                                }
                                CoordinatorAction::Dispatch {
                                    generation,
                                    targets: dispatch_targets,
                                } => {
                                    $(
                                        let dispatch_target = dispatch_targets.$idx.clone();
                                        if !coordinator_senders.$idx
                                            .generation_tx
                                            .send_lossy((generation, dispatch_target.clone()))
                                        {
                                            return None;
                                        }
                                        if state.should_dispatch($idx) {
                                            if dispatch_target != last_dispatched_targets.$idx {
                                                if !coordinator_senders.$idx
                                                    .target_tx
                                                    .send_lossy(dispatch_target.clone())
                                                {
                                                    return None;
                                                }
                                                last_dispatched_targets.$idx = dispatch_target;
                                            }
                                        } else if dispatch_target == last_dispatched_targets.$idx {
                                            state.mark_reached_same_target($idx, generation);
                                        }
                                    )+
                                    continue;
                                }
                                CoordinatorAction::Wait => {}
                            }

                            let update_future = tip_updates.as_mut().map_or_else(
                                || Either::Right(pending()),
                                |updates| Either::Left(updates.recv()),
                            );
                            select! {
                                reached_event = reached_event_rx.recv() => {
                                    let ReachedEvent { index, generation } = reached_event?;
                                    state.record_reached(index, generation);
                                },
                                _ = completion_rx.recv() => {
                                    return None;
                                },
                                update = update_future => {
                                    let Some(update) = update else {
                                        tip_updates = None;
                                        continue;
                                    };
                                    update.record(|anchor, targets| {
                                        state.record_tip_update(anchor, targets);
                                    });
                                },
                            };
                        }
                    }
                });

                // Each database task runs its sync and reports the assigned generations whose
                // targets it has reached.
                let db_handles = (
                    $(
                        context.child(concat!("db_", stringify!($idx))).spawn({
                            let mut reached_target_rx = db_channels.$idx.reached_rx;
                            let mut generation_rx = Some(db_channels.$idx.generation_rx);
                            let mut current_generation = 0usize;
                            let mut current_target = targets.$idx.clone();
                            let mut last_reached_target = None;
                            let mut last_reported_generation = None;
                            let reached_event_sender = reached_event_tx.clone();
                            let completion_signal = completion_tx.clone();
                            let config = config.$idx;
                            let source = sources.$idx;
                            let target = targets.$idx;
                            let target_rx = db_channels.$idx.target_rx;
                            let finish_rx = db_channels.$idx.finish_rx;
                            let reached_tx = db_channels.$idx.reached_tx;
                            move |context| async move {
                                let sync = $T::sync_db(
                                    context,
                                    config,
                                    source,
                                    target,
                                    target_rx,
                                    Some(finish_rx),
                                    Some(reached_tx),
                                    sync_config,
                                );
                                let forward_reached = async move {
                                    loop {
                                        drain_generation_updates(
                                            &mut generation_rx,
                                            &mut current_generation,
                                            &mut current_target,
                                            &last_reached_target,
                                            &mut last_reported_generation,
                                            &reached_event_sender,
                                            $idx,
                                        );

                                        let update_future = generation_rx.as_mut().map_or_else(
                                            || Either::Right(pending()),
                                            |updates| Either::Left(updates.recv()),
                                        );
                                        select! {
                                            reached_target = reached_target_rx.recv() => {
                                                let Some(reached_target) = reached_target else {
                                                    return;
                                                };

                                                last_reached_target = Some(reached_target.clone());
                                                drain_generation_updates(
                                                    &mut generation_rx,
                                                    &mut current_generation,
                                                    &mut current_target,
                                                    &last_reached_target,
                                                    &mut last_reported_generation,
                                                    &reached_event_sender,
                                                    $idx,
                                                );

                                                if reached_target != current_target {
                                                    continue;
                                                }

                                                if last_reported_generation != Some(current_generation) {
                                                    let event = ReachedEvent {
                                                        index: $idx,
                                                        generation: current_generation,
                                                    };
                                                    if !reached_event_sender
                                                        .enqueue(event)
                                                        .accepted()
                                                    {
                                                        return;
                                                    }
                                                    last_reported_generation = Some(current_generation);
                                                }
                                            },
                                            update = update_future => {
                                                let Some((generation, target)) = update else {
                                                    generation_rx = None;
                                                    continue;
                                                };
                                                current_generation = generation;
                                                current_target = target;
                                                if last_reached_target.as_ref() == Some(&current_target)
                                                    && last_reported_generation != Some(current_generation)
                                                {
                                                    let event = ReachedEvent {
                                                        index: $idx,
                                                        generation: current_generation,
                                                    };
                                                    if !reached_event_sender
                                                        .enqueue(event)
                                                        .accepted()
                                                    {
                                                        return;
                                                    }
                                                    last_reported_generation = Some(current_generation);
                                                }
                                            },
                                        };
                                    }
                                };
                                let (sync_result, _) = join!(sync, forward_reached);
                                let result = sync_result.map_err(|err| SetSyncError {
                                    stop: if err.is_closed_or_aborted() {
                                        SyncStop::Interrupted
                                    } else if <$T as StateSyncDb<E, $R>>::finish_closed(&err) {
                                        SyncStop::Abandoned
                                    } else {
                                        SyncStop::Failed
                                    },
                                    message: format!(
                                        "state sync failed (index {}, db {}): {err:?}",
                                        $idx,
                                        core::any::type_name::<$T>(),
                                    ),
                                });

                                let _ = completion_signal.send_lossy(());
                                result
                            }
                        }),
                    )+
                );

                // A failure outranks an interruption, which outranks a peer losing its
                // finish channel. Only publish the set after every task succeeds.
                let (synced, converged_anchor) = join!(
                    async { join!($(async { sync_task(db_handles.$idx).await? },)+) },
                    sync_task(coordinator_handle),
                );
                let errors = [$(synced.$idx.as_ref().err(),)+ converged_anchor.as_ref().err()];
                if let Some(err) = errors.into_iter().flatten().max_by_key(|err| err.stop) {
                    return Err(err.clone());
                }

                let synced = ($(
                    Single::new(concat!("stateful.db.", stringify!($idx)), synced.$idx?),
                )+);
                let Some((converged_anchor, converged_targets)) = converged_anchor? else {
                    return Err(SetSyncError::failed(
                        "state sync coordinator did not report a converged anchor",
                    ));
                };
                if <Self as DatabaseSet<E>>::committed_targets(&synced).await != converged_targets {
                    return Err(SetSyncError::failed(
                        "state sync database targets do not match the coordinator target set",
                    ));
                }

                Ok((synced, converged_anchor))
            }
        }
    };
}

impl_state_sync_set!(DB1: R1: 0, DB2: R2: 1);
impl_state_sync_set!(DB1: R1: 0, DB2: R2: 1, DB3: R3: 2);
impl_state_sync_set!(DB1: R1: 0, DB2: R2: 1, DB3: R3: 2, DB4: R4: 3);
impl_state_sync_set!(DB1: R1: 0, DB2: R2: 1, DB3: R3: 2, DB4: R4: 3, DB5: R5: 4);
impl_state_sync_set!(DB1: R1: 0, DB2: R2: 1, DB3: R3: 2, DB4: R4: 3, DB5: R5: 4, DB6: R6: 5);
impl_state_sync_set!(
    DB1: R1: 0,
    DB2: R2: 1,
    DB3: R3: 2,
    DB4: R4: 3,
    DB5: R5: 4,
    DB6: R6: 5,
    DB7: R7: 6
);
impl_state_sync_set!(
    DB1: R1: 0,
    DB2: R2: 1,
    DB3: R3: 2,
    DB4: R4: 3,
    DB5: R5: 4,
    DB6: R6: 5,
    DB7: R7: 6,
    DB8: R8: 7
);

/// Applies the generation assignments waiting for database `idx`, reporting each one whose target
/// the database has already reached. An assignment replaced before it is read is skipped. The
/// coordinator only accepts reports for a database's current generation, so a skipped assignment
/// needs no report.
fn drain_generation_updates<T>(
    generation_rx: &mut Option<ring::Receiver<(usize, T)>>,
    current_generation: &mut usize,
    current_target: &mut T,
    last_reached_target: &Option<T>,
    last_reported_generation: &mut Option<usize>,
    reached_event_sender: &mailbox::Sender<ReachedEvent>,
    idx: usize,
) where
    T: Clone + PartialEq,
{
    if let Some(updates) = generation_rx.as_mut() {
        loop {
            match updates.try_recv() {
                Ok((generation, target)) => {
                    *current_generation = generation;
                    *current_target = target;

                    if last_reached_target.as_ref() == Some(current_target)
                        && *last_reported_generation != Some(*current_generation)
                    {
                        let event = ReachedEvent {
                            index: idx,
                            generation: *current_generation,
                        };
                        if !reached_event_sender.enqueue(event).accepted() {
                            return;
                        }
                        *last_reported_generation = Some(*current_generation);
                    }
                }
                Err(ring::TryRecvError::Empty) => break,
                Err(ring::TryRecvError::Disconnected) => {
                    *generation_rx = None;
                    break;
                }
            }
        }
    }
}

/// Per-database sync tracking state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DbSyncState {
    /// Database is still syncing toward its assigned generation's targets.
    Seeking { generation: usize },
    /// Database reported it reached its assigned generation's targets.
    Reached { generation: usize },
}

impl DbSyncState {
    const fn generation(self) -> usize {
        match self {
            Self::Seeking { generation } | Self::Reached { generation } => generation,
        }
    }

    const fn is_reached(self) -> bool {
        matches!(self, Self::Reached { .. })
    }
}

/// What the coordinator should do after processing events.
enum CoordinatorAction<D: Digest, T> {
    /// Nothing to do until the next event.
    Wait,
    /// Dispatch `targets` as `generation` to the databases still seeking.
    Dispatch { generation: usize, targets: T },
    /// Every database reached the targets of one generation, carried by `anchor`.
    Converged { anchor: Anchor<D>, targets: T },
}

/// State machine for tuple-set sync convergence (see the
/// [module docs](crate::stateful::db#convergence-tuple-sets)).
///
/// Tracks each database's assigned generation and whether it has reached it, and decides when to
/// dispatch, regroup, or finish.
struct CoordinatorState<D: Digest, T> {
    dbs: Vec<DbSyncState>,
    generation_state: BTreeMap<usize, (Anchor<D>, T)>,
    current_generation: usize,
    latest_tip: Option<(Anchor<D>, T)>,
    last_dispatched_anchor: Anchor<D>,
}

impl<D: Digest, T: Clone> CoordinatorState<D, T> {
    fn new(db_count: usize, anchor: Anchor<D>, targets: T) -> Self {
        let dbs = vec![DbSyncState::Seeking { generation: 0 }; db_count];
        let mut generation_state = BTreeMap::new();
        generation_state.insert(0, (anchor, targets));
        Self {
            dbs,
            generation_state,
            current_generation: 0,
            latest_tip: None,
            last_dispatched_anchor: anchor,
        }
    }

    /// Records that database `idx` reached `generation`.
    ///
    /// Reached events can arrive late. An event for a generation the database is no longer
    /// assigned is ignored.
    fn record_reached(&mut self, idx: usize, generation: usize) {
        if self.dbs[idx].generation() != generation {
            return;
        }
        if self.dbs[idx].is_reached() {
            return;
        }
        self.dbs[idx] = DbSyncState::Reached { generation };
    }

    /// Records a tip as the pending dispatch, replacing any earlier pending tip.
    ///
    /// A tip at or below the height of the pending or last dispatched anchor is ignored. Targets
    /// are not compared.
    fn record_tip_update(&mut self, anchor: Anchor<D>, targets: T) {
        let current_height = self
            .latest_tip
            .as_ref()
            .map_or(self.last_dispatched_anchor.height, |(latest_anchor, _)| {
                latest_anchor.height
            });
        if anchor.height <= current_height {
            return;
        }
        self.latest_tip = Some((anchor, targets));
    }

    /// Returns the next coordinator action, updating assignments for a `Dispatch`.
    ///
    /// Returns `Converged` when every database reached the same generation and no tip is pending.
    /// Returns `Dispatch` for a pending tip (a new generation) or a regroup (every database
    /// reached, at different generations), and `Wait` otherwise. After a `Dispatch`,
    /// [`Self::should_dispatch`] identifies the databases that receive the targets.
    fn next_action(&mut self) -> CoordinatorAction<D, T> {
        let all_reached = self.dbs.iter().all(|db| db.is_reached());

        if all_reached {
            let min_gen = self.dbs.iter().map(|db| db.generation()).min().unwrap();
            let max_gen = self.dbs.iter().map(|db| db.generation()).max().unwrap();

            if min_gen == max_gen {
                if let Some((anchor, targets)) = self.latest_tip.take() {
                    let generation = self.current_generation + 1;
                    self.current_generation = generation;
                    self.dbs.fill(DbSyncState::Seeking { generation });
                    self.generation_state
                        .insert(generation, (anchor, targets.clone()));
                    self.last_dispatched_anchor = anchor;
                    self.prune_generations();
                    return CoordinatorAction::Dispatch {
                        generation,
                        targets,
                    };
                }

                let (anchor, targets) = self
                    .generation_state
                    .get(&min_gen)
                    .expect("missing state for converged generation")
                    .clone();
                return CoordinatorAction::Converged { anchor, targets };
            }

            // Regroup: reset behind databases to seek the highest generation.
            let (_anchor, targets) = self
                .generation_state
                .get(&max_gen)
                .expect("missing state for regroup generation")
                .clone();
            for db in &mut self.dbs {
                if db.generation() != max_gen {
                    *db = DbSyncState::Seeking {
                        generation: max_gen,
                    };
                }
            }
            self.prune_generations();
            return CoordinatorAction::Dispatch {
                generation: max_gen,
                targets,
            };
        }

        // With some database still seeking, a pending tip starts a new generation for the
        // seeking databases only.
        let Some((anchor, targets)) = self.latest_tip.take() else {
            return CoordinatorAction::Wait;
        };

        let generation = self.current_generation + 1;
        self.current_generation = generation;
        for db in &mut self.dbs {
            if !db.is_reached() {
                *db = DbSyncState::Seeking { generation };
            }
        }
        self.generation_state
            .insert(generation, (anchor, targets.clone()));
        self.last_dispatched_anchor = anchor;

        self.prune_generations();
        CoordinatorAction::Dispatch {
            generation,
            targets,
        }
    }

    /// Drops the state of generations no database is assigned.
    fn prune_generations(&mut self) {
        self.generation_state
            .retain(|r#gen, _| self.dbs.iter().any(|db| db.generation() == *r#gen));
    }

    /// Returns whether database `idx` receives a dispatch's targets (it has not reached its
    /// generation).
    fn should_dispatch(&self, idx: usize) -> bool {
        !self.dbs[idx].is_reached()
    }

    /// Marks a reached database as reached for `generation` (no effect on a seeking database).
    ///
    /// Callers must only use this when the database's target is unchanged in `generation`.
    fn mark_reached_same_target(&mut self, idx: usize, generation: usize) {
        if !self.dbs[idx].is_reached() {
            return;
        }
        self.dbs[idx] = DbSyncState::Reached { generation };
    }
}

/// Names a failed database call. The text is formatted only when a failure is reported.
struct Operation<'a> {
    failure: &'a str,
    index: Option<usize>,
    db_type: &'a str,
}

impl Display for Operation<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{} (", self.failure)?;
        if let Some(index) = self.index {
            write!(f, "index {index}, ")?;
        }
        write!(f, "type {})", self.db_type)
    }
}

/// Names a failed call on database `T`, at `index` of its set if the set holds several.
fn describe<T>(failure: &'static str, index: Option<usize>) -> Operation<'static> {
    Operation {
        failure,
        index,
        db_type: core::any::type_name::<T>(),
    }
}

#[tracing::instrument(name = "stateful.db.apply", level = "info", skip_all, fields(index = index))]
async fn apply<E, T: ManagedDb<E>>(
    member: Single<T>,
    batch: T::Merkleized,
    index: Option<usize>,
) -> Result<Single<T>, Shutdown> {
    // Mutable apply failures are fatal because the batch may already have been
    // applied to other databases in the same set, leaving partially applied state.
    let Single { writer } = member;
    let (writer, ()) = writer
        .try_mutate(|database| async move {
            let operation = describe::<T>("database apply failed", index);
            settle(database.apply(batch).await, operation).map(|db| (db, ()))
        })
        .await?;
    Ok(Single { writer })
}

#[tracing::instrument(name = "stateful.db.snapshot", level = "info", skip_all, fields(index = index))]
async fn snapshot<E, T: ManagedDb<E>>(
    member: Single<T>,
    index: Option<usize>,
) -> Result<(Single<T>, T::Snapshot), Shutdown> {
    let Single { writer } = member;
    let (writer, snapshot) = writer
        .try_mutate(|database| async move {
            let operation = describe::<T>("snapshot capture must succeed", index);
            settle(database.snapshot().await, operation)
        })
        .await?;
    Ok((Single { writer }, snapshot))
}

#[allow(clippy::type_complexity)]
#[tracing::instrument(name = "stateful.db.finalize", level = "info", skip_all, fields(index = index))]
async fn finalize<E, T: ManagedDb<E>>(
    member: Single<T>,
    index: Option<usize>,
) -> Result<(Single<T>, T::Snapshot, Handle<()>), Shutdown> {
    let Single { writer } = member;
    let (writer, (snapshot, handle)) = writer
        .try_mutate(|database| async move {
            let operation = describe::<T>("database finalize failed", index);
            let (database, snapshot, handle) = settle(database.finalize().await, operation)?;
            Ok((database, (snapshot, handle)))
        })
        .await?;
    Ok((Single { writer }, snapshot, handle))
}

/// Drop the guard once the database has chosen the reads.
fn prefetch_floor<E, T: ManagedDb<E>>(
    reader: &Reader<T>,
    batch: &T::Merkleized,
) -> BoxFuture<'static, ()> {
    reader.try_read().map_or_else(
        || async {}.boxed(),
        |database| T::prefetch_floor(&database, batch).boxed(),
    )
}

#[tracing::instrument(name = "stateful.db.prune", level = "info", skip_all, fields(index = index))]
async fn prune<E, T: ManagedDb<E>>(
    member: Single<T>,
    target: &T::SyncTarget,
    index: Option<usize>,
) -> Result<Single<T>, Shutdown> {
    // Prune failures are fatal because pruning may already have discarded part
    // of the retained history before the error surfaced.
    let Single { writer } = member;
    let (writer, ()) = writer
        .try_mutate(|database| async move {
            let operation = describe::<T>("database prune failed", index);
            settle(database.prune(target).await, operation).map(|db| (db, ()))
        })
        .await?;
    Ok(Single { writer })
}

#[cfg(test)]
mod tests {
    use super::{
        Anchor, Barrier, Closed, CoordinatorAction, CoordinatorState, DatabaseSet, InitError,
        ManagedDb, ReachedEvent, Reader, Shutdown, Single, StateSyncDb, StateSyncSet, StorageError,
        SyncEngineConfig, TipUpdate, cell::tests::split, dispatch_queued_tips,
        drain_generation_updates, mailbox,
    };
    use crate::stateful::tests::mocks::{
        TestDb as GatedDb, TestMerkleized, TestUnmerkleized, anchor as mock_anchor,
    };
    use commonware_cryptography::sha256;
    use commonware_macros::select;
    use commonware_runtime::{
        Clock, Error as RuntimeError, Handle, Runner as _, Spawner as _, Supervisor as _,
        deterministic, reschedule,
    };
    use commonware_utils::{
        NZU64, NZUsize,
        channel::{mpsc, oneshot, ring},
    };
    use futures::{FutureExt, SinkExt, pin_mut};
    use std::{
        convert::Infallible,
        num::{NonZeroU64, NonZeroUsize},
        ops::RangeInclusive,
        panic::AssertUnwindSafe,
        sync::{
            Arc,
            atomic::{AtomicU64, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    mod managed_db_lifecycle {
        use super::{DatabaseSet, ManagedDb, Single, split};
        use crate::stateful::{db::Unmerkleized, tests::mocks::apply_durably};
        use commonware_cryptography::{Sha256, sha256::Digest};
        use commonware_parallel::Sequential;
        use commonware_runtime::{
            Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
        };
        use commonware_storage::{
            journal::{
                authenticated::Config as MerkleConfig,
                contiguous::{
                    fixed::Config as FixedJournalConfig, variable::Config as VariableJournalConfig,
                },
            },
            merkle::mmr,
            qmdb::{
                any as storage_any, current as storage_current, immutable as storage_immutable,
                keyless as storage_keyless,
            },
            translator::TwoCap,
        };
        use commonware_utils::{NZU16, NZU64, NZUsize, sequence::U64};
        use rstest::rstest;
        use std::{fmt::Debug, marker::PhantomData};

        type Context = deterministic::Context;

        type AnyFixed = storage_any::unordered::fixed::Db<
            mmr::Family,
            Context,
            Digest,
            U64,
            Sha256,
            TwoCap,
            Sequential,
        >;
        type AnyVariable = storage_any::unordered::variable::Db<
            mmr::Family,
            Context,
            Digest,
            U64,
            Sha256,
            TwoCap,
            Sequential,
        >;

        type CurrentUnorderedFixed = storage_current::unordered::fixed::Db<
            mmr::Family,
            Context,
            Digest,
            U64,
            Sha256,
            TwoCap,
            64,
            Sequential,
        >;
        type CurrentOrderedFixed = storage_current::ordered::fixed::Db<
            mmr::Family,
            Context,
            Digest,
            U64,
            Sha256,
            TwoCap,
            64,
            Sequential,
        >;
        type CurrentUnorderedVariable = storage_current::unordered::variable::Db<
            mmr::Family,
            Context,
            Digest,
            U64,
            Sha256,
            TwoCap,
            64,
            Sequential,
        >;
        type CurrentOrderedVariable = storage_current::ordered::variable::Db<
            mmr::Family,
            Context,
            Digest,
            U64,
            Sha256,
            TwoCap,
            64,
            Sequential,
        >;

        type ImmutableFixed = storage_immutable::fixed::Db<
            mmr::Family,
            Context,
            Digest,
            U64,
            Sha256,
            TwoCap,
            Sequential,
        >;
        type ImmutableVariable = storage_immutable::variable::Db<
            mmr::Family,
            Context,
            Digest,
            U64,
            Sha256,
            TwoCap,
            Sequential,
        >;
        type ImmutableCompactFixed = storage_immutable::fixed::CompactDb<
            mmr::Family,
            Context,
            Digest,
            U64,
            Sha256,
            Sequential,
        >;
        type ImmutableCompactVariable = storage_immutable::variable::CompactDb<
            mmr::Family,
            Context,
            Digest,
            U64,
            Sha256,
            Sequential,
        >;

        type KeylessFixed =
            storage_keyless::fixed::Db<mmr::Family, Context, U64, Sha256, Sequential>;
        type KeylessVariable =
            storage_keyless::variable::Db<mmr::Family, Context, U64, Sha256, Sequential>;
        type KeylessCompactFixed =
            storage_keyless::fixed::CompactDb<mmr::Family, Context, U64, Sha256, Sequential>;
        type KeylessCompactVariable =
            storage_keyless::variable::CompactDb<mmr::Family, Context, U64, Sha256, Sequential>;

        fn page_cache() -> CacheRef {
            CacheRef::new(NZU16!(101), NZUsize!(11))
        }

        fn merkle_config(suffix: &str) -> MerkleConfig<Sequential> {
            MerkleConfig {
                partition: format!("initial-target-{suffix}-merkle-metadata"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: Default::default(),
            }
        }

        fn fixed_journal_config(suffix: &str) -> FixedJournalConfig {
            FixedJournalConfig {
                partition: format!("initial-target-{suffix}-log"),
                items_per_blob: NZU64!(7),
                page_cache: page_cache(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            }
        }

        fn variable_journal_config<C>(suffix: &str, codec_config: C) -> VariableJournalConfig<C> {
            VariableJournalConfig {
                partition: format!("initial-target-{suffix}-log"),
                items_per_section: NZU64!(7),
                compression: None,
                codec_config,
                page_cache: page_cache(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            }
        }

        fn any_fixed_config(
            suffix: &str,
        ) -> storage_any::Config<TwoCap, FixedJournalConfig, Sequential> {
            storage_any::Config {
                merkle: merkle_config(suffix),
                log: fixed_journal_config(suffix),
                translator: TwoCap,
                init_buffer: NZUsize!(1 << 21),
                init_concurrency: NZUsize!(2),
            }
        }

        fn any_variable_config(
            suffix: &str,
        ) -> storage_any::Config<TwoCap, VariableJournalConfig<((), ())>, Sequential> {
            storage_any::Config {
                merkle: merkle_config(suffix),
                log: variable_journal_config(suffix, ((), ())),
                translator: TwoCap,
                init_buffer: NZUsize!(1 << 21),
                init_concurrency: NZUsize!(2),
            }
        }

        fn current_fixed_config(
            suffix: &str,
        ) -> storage_current::Config<TwoCap, FixedJournalConfig, Sequential> {
            storage_current::Config {
                merkle: merkle_config(suffix),
                log: fixed_journal_config(suffix),
                grafted_metadata_partition: format!("initial-target-{suffix}-grafted-metadata"),
                translator: TwoCap,
                init_buffer: NZUsize!(1 << 21),
                init_concurrency: NZUsize!(2),
            }
        }

        fn current_variable_config(
            suffix: &str,
        ) -> storage_current::Config<TwoCap, VariableJournalConfig<((), ())>, Sequential> {
            storage_current::Config {
                merkle: merkle_config(suffix),
                log: variable_journal_config(suffix, ((), ())),
                grafted_metadata_partition: format!("initial-target-{suffix}-grafted-metadata"),
                translator: TwoCap,
                init_buffer: NZUsize!(1 << 21),
                init_concurrency: NZUsize!(2),
            }
        }

        fn immutable_fixed_config(
            suffix: &str,
        ) -> storage_immutable::fixed::Config<TwoCap, Sequential> {
            storage_immutable::Config {
                merkle: merkle_config(suffix),
                log: fixed_journal_config(suffix),
                translator: TwoCap,
                init_buffer: NZUsize!(1 << 21),
                init_concurrency: NZUsize!(2),
            }
        }

        fn immutable_variable_config(
            suffix: &str,
        ) -> storage_immutable::variable::Config<TwoCap, ((), ()), Sequential> {
            storage_immutable::Config {
                merkle: merkle_config(suffix),
                log: variable_journal_config(suffix, ((), ())),
                translator: TwoCap,
                init_buffer: NZUsize!(1 << 21),
                init_concurrency: NZUsize!(2),
            }
        }

        fn keyless_fixed_config(suffix: &str) -> storage_keyless::fixed::Config<Sequential> {
            storage_keyless::Config {
                merkle: merkle_config(suffix),
                log: fixed_journal_config(suffix),
                init_concurrency: NZUsize!(2),
            }
        }

        fn keyless_variable_config(
            suffix: &str,
        ) -> storage_keyless::variable::Config<(), Sequential> {
            storage_keyless::Config {
                merkle: merkle_config(suffix),
                log: variable_journal_config(suffix, ()),
                init_concurrency: NZUsize!(2),
            }
        }

        fn immutable_compact_fixed_config(
            suffix: &str,
        ) -> storage_immutable::fixed::CompactConfig<Sequential> {
            storage_immutable::CompactConfig {
                strategy: Sequential,
                witness: variable_journal_config(suffix, ()),
            }
        }

        fn immutable_compact_variable_config(
            suffix: &str,
        ) -> storage_immutable::variable::CompactConfig<((), ()), Sequential> {
            storage_immutable::CompactConfig {
                strategy: Sequential,
                witness: variable_journal_config(suffix, ((), ())),
            }
        }

        fn keyless_compact_fixed_config(
            suffix: &str,
        ) -> storage_keyless::fixed::CompactConfig<Sequential> {
            storage_keyless::CompactConfig {
                strategy: Sequential,
                witness: variable_journal_config(suffix, ()),
            }
        }

        fn keyless_compact_variable_config(
            suffix: &str,
        ) -> storage_keyless::variable::CompactConfig<(), Sequential> {
            storage_keyless::CompactConfig {
                strategy: Sequential,
                witness: variable_journal_config(suffix, ()),
            }
        }

        async fn assert_initial_sync_target_and_apply<T>(context: Context, config: T::Config)
        where
            T: ManagedDb<Context> + 'static,
            <T::Unmerkleized as Unmerkleized>::Error: Debug,
        {
            let initial = T::initial_sync_target();
            let db = T::init(context, config, None).await.unwrap();
            assert_eq!(initial, db.sync_target());
            let (writer, reader) = split(db);
            let batch = T::new_batch(reader)
                .await
                .unwrap()
                .merkleize()
                .await
                .expect("empty batch must merkleize");
            let _writer = apply_durably(writer, batch).await;
        }

        #[rstest]
        #[case::any(PhantomData::<AnyFixed>, any_fixed_config)]
        #[case::current(PhantomData::<CurrentUnorderedFixed>, current_fixed_config)]
        #[case::immutable(PhantomData::<ImmutableFixed>, immutable_fixed_config)]
        #[case::immutable_compact(
            PhantomData::<ImmutableCompactFixed>, immutable_compact_fixed_config
        )]
        #[case::keyless(PhantomData::<KeylessFixed>, keyless_fixed_config)]
        #[case::keyless_compact(
            PhantomData::<KeylessCompactFixed>, keyless_compact_fixed_config
        )]
        fn merkleize_stale_batch_returns_error<T>(
            #[case] _db: PhantomData<T>,
            #[case] config: fn(&str) -> T::Config,
        ) where
            T: ManagedDb<Context> + 'static,
            T::Unmerkleized: Unmerkleized<
                    Merkleized = T::Merkleized,
                    Error = crate::stateful::db::qmdb::BatchError<mmr::Family>,
                >,
        {
            deterministic::Runner::default().start(|context| async move {
                let config = config("db");
                let database = T::init(context.child("db"), config, None).await.unwrap();
                let (writer, reader) = split(database);
                let stale = T::new_batch(reader.clone()).await.unwrap();
                let winner = T::new_batch(reader.clone())
                    .await
                    .unwrap()
                    .merkleize()
                    .await
                    .unwrap();

                // Batch creation releases the read guard, permitting a sibling to be applied.
                let (_writer, ()) = writer
                    .mutate(
                        |database| async move { (T::apply(database, winner).await.unwrap(), ()) },
                    )
                    .await;

                let error = match stale.merkleize().await {
                    Err(error) => error,
                    Ok(_) => panic!("stale batch must refuse merkleization"),
                };
                assert!(matches!(
                    error,
                    crate::stateful::db::qmdb::BatchError::Database(
                        commonware_storage::qmdb::Error::StaleBatch
                    )
                ));
                assert!(matches!(
                    crate::stateful::ExecutionError::from(error),
                    crate::stateful::ExecutionError::Stale,
                ));
                assert!(
                    T::new_batch(reader)
                        .await
                        .unwrap()
                        .merkleize()
                        .await
                        .is_ok()
                );
            });
        }

        /// A consuming apply that storage refuses, here with `StaleBatch` for a sibling of the
        /// applied batch, panics instead of surfacing as a recoverable `Stale`.
        #[test]
        #[should_panic(expected = "database apply failed")]
        fn refused_apply_panics_instead_of_going_stale() {
            deterministic::Runner::default().start(|context| async move {
                let config = any_fixed_config("db");
                let database =
                    <AnyFixed as ManagedDb<Context>>::init(context.child("db"), config, None)
                        .await
                        .unwrap();
                let set = Single::from(database);
                let reader = DatabaseSet::<Context>::readers(&set);
                let winner = <AnyFixed as ManagedDb<Context>>::new_batch(reader.clone())
                    .await
                    .unwrap()
                    .merkleize()
                    .await
                    .unwrap();
                let loser = <AnyFixed as ManagedDb<Context>>::new_batch(reader)
                    .await
                    .unwrap()
                    .merkleize()
                    .await
                    .unwrap();
                let set = DatabaseSet::<Context>::apply(set, winner).await.unwrap();
                let _ = DatabaseSet::<Context>::apply(set, loser).await.unwrap();
            });
        }

        #[rstest]
        #[case::any_fixed(PhantomData::<AnyFixed>, any_fixed_config)]
        #[case::any_variable(PhantomData::<AnyVariable>, any_variable_config)]
        #[case::current_unordered_fixed(
            PhantomData::<CurrentUnorderedFixed>,
            current_fixed_config
        )]
        #[case::current_ordered_fixed(
            PhantomData::<CurrentOrderedFixed>,
            current_fixed_config
        )]
        #[case::current_unordered_variable(
            PhantomData::<CurrentUnorderedVariable>,
            current_variable_config
        )]
        #[case::current_ordered_variable(
            PhantomData::<CurrentOrderedVariable>,
            current_variable_config
        )]
        #[case::immutable_fixed(PhantomData::<ImmutableFixed>, immutable_fixed_config)]
        #[case::immutable_variable(
            PhantomData::<ImmutableVariable>,
            immutable_variable_config
        )]
        #[case::immutable_compact_fixed(
            PhantomData::<ImmutableCompactFixed>,
            immutable_compact_fixed_config
        )]
        #[case::immutable_compact_variable(
            PhantomData::<ImmutableCompactVariable>,
            immutable_compact_variable_config
        )]
        #[case::keyless_fixed(PhantomData::<KeylessFixed>, keyless_fixed_config)]
        #[case::keyless_variable(PhantomData::<KeylessVariable>, keyless_variable_config)]
        #[case::keyless_compact_fixed(
            PhantomData::<KeylessCompactFixed>,
            keyless_compact_fixed_config
        )]
        #[case::keyless_compact_variable(
            PhantomData::<KeylessCompactVariable>,
            keyless_compact_variable_config
        )]
        fn initial_sync_target_and_empty_apply_match_initialized_database<T>(
            #[case] _db: PhantomData<T>,
            #[case] config: fn(&str) -> T::Config,
        ) where
            T: ManagedDb<Context> + 'static,
            <T::Unmerkleized as Unmerkleized>::Error: Debug,
        {
            deterministic::Runner::default().start(|context| async move {
                let config = config("db");
                assert_initial_sync_target_and_apply::<T>(context.child("db"), config).await;
            });
        }

        async fn assert_bounded_init_restores_finalized_target<T>(
            context: Context,
            config: T::Config,
        ) where
            T: ManagedDb<Context> + 'static,
            <T::Unmerkleized as Unmerkleized>::Error: Debug,
            T::Config: Clone,
        {
            let db = T::init(context.child("initial"), config.clone(), None)
                .await
                .unwrap();
            let (writer, reader) = split(db);
            let batch = T::new_batch(reader.clone())
                .await
                .unwrap()
                .merkleize()
                .await
                .expect("first batch must merkleize");
            let writer = apply_durably(writer, batch).await;
            let target = reader.read().await.unwrap().sync_target();

            let batch = T::new_batch(reader.clone())
                .await
                .unwrap()
                .merkleize()
                .await
                .expect("second batch must merkleize");
            let writer = apply_durably(writer, batch).await;

            drop(writer);
            drop(reader);
            let db = T::init(
                context.child("bounded"),
                config.clone(),
                Some(target.clone()),
            )
            .await
            .unwrap();
            assert_eq!(db.sync_target(), target);
            drop(db);
            let db = T::init(context.child("reopened"), config, None)
                .await
                .unwrap();
            assert_eq!(db.sync_target(), target);
        }

        #[rstest]
        #[case::any_fixed(PhantomData::<AnyFixed>, any_fixed_config)]
        #[case::any_variable(PhantomData::<AnyVariable>, any_variable_config)]
        #[case::current_unordered_fixed(
            PhantomData::<CurrentUnorderedFixed>,
            current_fixed_config
        )]
        #[case::current_ordered_fixed(
            PhantomData::<CurrentOrderedFixed>,
            current_fixed_config
        )]
        #[case::current_unordered_variable(
            PhantomData::<CurrentUnorderedVariable>,
            current_variable_config
        )]
        #[case::current_ordered_variable(
            PhantomData::<CurrentOrderedVariable>,
            current_variable_config
        )]
        #[case::immutable_fixed(PhantomData::<ImmutableFixed>, immutable_fixed_config)]
        #[case::immutable_variable(
            PhantomData::<ImmutableVariable>,
            immutable_variable_config
        )]
        #[case::immutable_compact_fixed(
            PhantomData::<ImmutableCompactFixed>,
            immutable_compact_fixed_config
        )]
        #[case::immutable_compact_variable(
            PhantomData::<ImmutableCompactVariable>,
            immutable_compact_variable_config
        )]
        #[case::keyless_fixed(PhantomData::<KeylessFixed>, keyless_fixed_config)]
        #[case::keyless_variable(PhantomData::<KeylessVariable>, keyless_variable_config)]
        #[case::keyless_compact_fixed(
            PhantomData::<KeylessCompactFixed>,
            keyless_compact_fixed_config
        )]
        #[case::keyless_compact_variable(
            PhantomData::<KeylessCompactVariable>,
            keyless_compact_variable_config
        )]
        fn bounded_initialization_restores_earlier_finalized_sync_target<T>(
            #[case] _db: PhantomData<T>,
            #[case] config: fn(&str) -> T::Config,
        ) where
            T: ManagedDb<Context> + 'static,
            <T::Unmerkleized as Unmerkleized>::Error: Debug,
            T::Config: Clone,
        {
            deterministic::Runner::default().start(|context| async move {
                let config = config("db");
                assert_bounded_init_restores_finalized_target::<T>(context.child("db"), config)
                    .await;
            });
        }
    }

    /// Test batches carry no state and match any sync target.
    macro_rules! test_batches {
        () => {
            type Unmerkleized = TestUnmerkleized;
            type Merkleized = TestMerkleized;

            async fn new_batch(_reader: Reader<Self>) -> Result<Self::Unmerkleized, Closed> {
                Ok(TestUnmerkleized)
            }

            fn matches_sync_target(_batch: &Self::Merkleized, _target: &Self::SyncTarget) -> bool {
                true
            }
        };
    }

    macro_rules! ready_apply {
        () => {
            async fn apply(self, _batch: Self::Merkleized) -> Result<Self, Self::Error> {
                Ok(self)
            }
        };
    }

    /// A mock with nothing to serve can return a unit snapshot at either capture point.
    macro_rules! unit_snapshot {
        () => {
            type Snapshot = ();

            async fn finalize(self) -> Result<(Self, Self::Snapshot, Handle<()>), Self::Error> {
                Ok((self, (), Handle::ready(Ok(()))))
            }

            async fn snapshot(self) -> Result<(Self, Self::Snapshot), Self::Error> {
                Ok((self, ()))
            }
        };
    }

    #[derive(Default)]
    struct TestDb;

    struct InitializationDb {
        /// Restart target selected during initialization.
        current_target: u64,
    }

    struct PruneCountingDb {
        prune_count: Arc<AtomicUsize>,
    }

    impl<E: Send> ManagedDb<E> for TestDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = ();
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {}

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            Ok(Self)
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {}
    }

    impl<E: Send> ManagedDb<E> for InitializationDb {
        test_batches!();
        type Error = Infallible;
        type Config = u64;
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            0
        }

        async fn init(
            _context: E,
            config: Self::Config,
            expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            let target = expected.unwrap_or(config);
            assert!(
                target <= config,
                "database is behind its initialization target"
            );
            Ok(Self {
                current_target: target,
            })
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            self.current_target
        }
    }

    impl<E: Send> ManagedDb<E> for PruneCountingDb {
        test_batches!();
        type Error = Infallible;
        type Config = Arc<AtomicUsize>;
        type SyncTarget = ();
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {}

        async fn init(
            _context: E,
            prune_count: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            Ok(Self { prune_count })
        }

        ready_apply!();

        async fn prune(self, _target: &Self::SyncTarget) -> Result<Self, Self::Error> {
            self.prune_count.fetch_add(1, Ordering::SeqCst);
            Ok(self)
        }

        fn sync_target(&self) -> Self::SyncTarget {}
    }

    struct BlockingApplyDb {
        started: Option<oneshot::Sender<()>>,
        release: Option<oneshot::Receiver<()>>,
    }

    impl BlockingApplyDb {
        fn new(started: oneshot::Sender<()>, release: oneshot::Receiver<()>) -> Self {
            Self {
                started: Some(started),
                release: Some(release),
            }
        }
    }

    /// Implements [`StorageError`] for mock errors that are never a shutdown.
    macro_rules! storage_failures {
        ($($error:ty),+) => {
            $(
                impl StorageError for $error {
                    fn is_closed_or_aborted(&self) -> bool {
                        false
                    }
                }
            )+
        };
    }

    #[derive(Debug, thiserror::Error)]
    #[error("apply failed")]
    struct TestApplyError;

    #[derive(Debug, thiserror::Error)]
    #[error("{0}")]
    struct StartupError(&'static str);

    #[derive(Debug, thiserror::Error)]
    #[error("sync failed")]
    struct TestSyncError;

    #[derive(Debug, thiserror::Error)]
    #[error("finish channel closed")]
    struct FinishClosedSyncError;

    storage_failures!(
        TestApplyError,
        StartupError,
        TestSyncError,
        FinishClosedSyncError
    );

    struct FailingApplyDb;

    /// A database whose storage calls the runtime interrupts. Its configuration selects whether
    /// that includes opening it.
    struct InterruptedDb;

    impl<E: Send> ManagedDb<E> for InterruptedDb {
        test_batches!();
        type Error = RuntimeError;
        type Config = bool;
        type SyncTarget = ();
        type Snapshot = ();

        async fn finalize(self) -> Result<(Self, Self::Snapshot, Handle<()>), Self::Error> {
            Err(RuntimeError::Closed)
        }

        async fn snapshot(self) -> Result<(Self, Self::Snapshot), Self::Error> {
            Err(RuntimeError::Aborted)
        }

        fn initial_sync_target() -> Self::SyncTarget {}

        async fn init(
            _context: E,
            interrupted: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            if interrupted {
                return Err(InitError::Database(RuntimeError::Closed));
            }
            Ok(Self)
        }

        async fn apply(self, _batch: Self::Merkleized) -> Result<Self, Self::Error> {
            Err(RuntimeError::Closed)
        }

        async fn prune(self, _target: &Self::SyncTarget) -> Result<Self, Self::Error> {
            Err(RuntimeError::Aborted)
        }

        fn sync_target(&self) -> Self::SyncTarget {}
    }

    impl<E: Send> StateSyncDb<E, ()> for InterruptedDb {
        type SyncError = RuntimeError;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            _source: (),
            _target: Self::SyncTarget,
            _tip_updates: ring::Receiver<Self::SyncTarget>,
            _finish: Option<mpsc::Receiver<()>>,
            _reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            Err(RuntimeError::Closed)
        }
    }

    struct SlowSyncDb {
        final_target: u64,
    }

    struct RejectDuplicateTargetSyncDb {
        final_target: u64,
    }

    struct StaleReachedSyncDb {
        final_target: u64,
    }

    struct FastSyncDb {
        final_target: u64,
    }

    struct ImmediateStateSyncDb;

    struct FailingStateSyncDb;

    struct MismatchedTargetSyncDb {
        final_target: u64,
    }

    struct FinishClosedSyncDb {
        final_target: u64,
    }

    struct ObservedSlowSyncDb {
        final_target: u64,
    }

    struct ObservedFastSyncDb {
        final_target: u64,
    }

    struct DistinctObservedFastSyncDb {
        final_target: u64,
    }

    /// Observes an [`ObservedFastSyncDb`]: `ready` resolves once the database is syncing, and
    /// `update_count` counts the targets it takes.
    struct FastSyncObserver {
        ready: oneshot::Sender<()>,
        update_count: Arc<AtomicUsize>,
    }

    impl<E: Send> ManagedDb<E> for FailingApplyDb {
        test_batches!();
        type Error = TestApplyError;
        type Config = ();
        type SyncTarget = ();
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {}

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            Ok(Self)
        }

        async fn apply(self, _batch: Self::Merkleized) -> Result<Self, Self::Error> {
            Err(TestApplyError)
        }

        fn sync_target(&self) -> Self::SyncTarget {}
    }

    /// Database mock that can fail after recording its selected restart target.
    struct RecoverableStartupDb(u64);

    impl<E: Send> ManagedDb<E> for RecoverableStartupDb {
        test_batches!();
        type Error = StartupError;
        type Config = (Arc<AtomicU64>, bool);
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> u64 {
            0
        }

        async fn init(
            _context: E,
            (state, fail): Self::Config,
            expected: Option<u64>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            let retained = state.load(Ordering::Relaxed);
            let selected = expected.unwrap_or(retained);
            if selected > retained {
                return Err(InitError::Database(StartupError("database is behind")));
            }
            state.store(selected, Ordering::Relaxed);
            if fail {
                return Err(InitError::Database(StartupError(
                    "initialization interrupted after durable repair",
                )));
            }
            Ok(Self(selected))
        }

        ready_apply!();

        fn sync_target(&self) -> u64 {
            self.0
        }
    }

    struct FailingSnapshotDb;

    impl<E: Send> ManagedDb<E> for FailingSnapshotDb {
        test_batches!();
        type Error = TestApplyError;
        type Config = ();
        type SyncTarget = ();
        type Snapshot = ();

        async fn finalize(self) -> Result<(Self, Self::Snapshot, Handle<()>), Self::Error> {
            Ok((self, (), Handle::ready(Err(RuntimeError::WriteFailed))))
        }

        async fn snapshot(self) -> Result<(Self, Self::Snapshot), Self::Error> {
            Err(TestApplyError)
        }

        fn initial_sync_target() -> Self::SyncTarget {}

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            Ok(Self)
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {}
    }

    #[test]
    fn tuple_initialization_retries_partial_failure_and_rejects_behind() {
        deterministic::Runner::default().start(|context| async move {
            type DbSet = (Single<RecoverableStartupDb>, Single<RecoverableStartupDb>);
            let left = Arc::new(AtomicU64::new(3));
            let right = Arc::new(AtomicU64::new(2));
            let result = std::panic::AssertUnwindSafe(<DbSet as DatabaseSet<_>>::init(
                context.child("interrupted"),
                ((left.clone(), false), (right.clone(), true)),
                Some((1, 1)),
            ))
            .catch_unwind()
            .await;
            assert!(result.is_err());
            assert_eq!(left.load(Ordering::Relaxed), 1);
            assert_eq!(right.load(Ordering::Relaxed), 1);
            let recovered = <DbSet as DatabaseSet<_>>::init(
                context.child("retry"),
                ((left.clone(), false), (right.clone(), false)),
                Some((1, 1)),
            )
            .await
            .unwrap();
            assert_eq!(recovered.0.reader().read().await.unwrap().0, 1);
            assert_eq!(recovered.1.reader().read().await.unwrap().0, 1);
            drop(recovered);
            let result = std::panic::AssertUnwindSafe(<DbSet as DatabaseSet<_>>::init(
                context.child("behind"),
                ((left, false), (right, false)),
                Some((1, 2)),
            ))
            .catch_unwind()
            .await;
            assert!(result.is_err());
        });
    }

    #[test]
    fn tuple_initialization_validates_ahead_and_aligned_databases() {
        deterministic::Runner::default().start(|context| async move {
            type DbSet = (Single<InitializationDb>, Single<InitializationDb>);
            let (left, right) = <DbSet as DatabaseSet<_>>::init(context, (2, 1), Some((1, 1)))
                .await
                .unwrap();
            for database in [left, right] {
                let reader = database.reader();
                let db = reader.read().await.unwrap();
                assert_eq!(db.current_target, 1);
            }
        });
    }

    #[test]
    fn database_set_prune_calls_managed_db_prune() {
        deterministic::Runner::default().start(|_context| async move {
            let prune_count = Arc::new(AtomicUsize::new(0));
            let database = Single::from(PruneCountingDb {
                prune_count: prune_count.clone(),
            });

            let _database = DatabaseSet::<deterministic::Context>::prune(database, &())
                .await
                .unwrap();

            assert_eq!(prune_count.load(Ordering::SeqCst), 1);
        });
    }

    impl<E: Send> ManagedDb<E> for BlockingApplyDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = ();
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {}

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!("BlockingApplyDb is constructed directly in tests")
        }

        async fn apply(mut self, _batch: Self::Merkleized) -> Result<Self, Self::Error> {
            if let Some(started) = self.started.take() {
                let _ = started.send(());
            }
            if let Some(release) = self.release.take() {
                let _ = release.await;
            }
            Ok(self)
        }

        fn sync_target(&self) -> Self::SyncTarget {}
    }

    impl<E: Send> ManagedDb<E> for SlowSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!("SlowSyncDb is only constructed through state sync in tests")
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!("SlowSyncDb is only constructed through state sync in tests")
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            self.final_target
        }
    }

    impl<E: Send> ManagedDb<E> for RejectDuplicateTargetSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!(
                "RejectDuplicateTargetSyncDb is only constructed through state sync in tests"
            )
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!(
                "RejectDuplicateTargetSyncDb is only constructed through state sync in tests"
            )
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            self.final_target
        }
    }

    impl<E: Send> ManagedDb<E> for FastSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!("FastSyncDb is only constructed through state sync in tests")
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!("FastSyncDb is only constructed through state sync in tests")
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            self.final_target
        }
    }

    impl<E: Send> ManagedDb<E> for FailingStateSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!("FailingStateSyncDb is only constructed through state sync in tests")
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!("FailingStateSyncDb is only constructed through state sync in tests")
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            0
        }
    }

    impl<E: Send> ManagedDb<E> for MismatchedTargetSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!("MismatchedTargetSyncDb is only constructed through state sync in tests")
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!("MismatchedTargetSyncDb is only constructed through state sync in tests")
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            self.final_target
        }
    }

    impl<E: Send> ManagedDb<E> for ImmediateStateSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!("ImmediateStateSyncDb is only constructed through state sync in tests")
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!("ImmediateStateSyncDb is only constructed through state sync in tests")
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            0
        }
    }

    impl<E: Send> ManagedDb<E> for FinishClosedSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!("FinishClosedSyncDb is only constructed through state sync in tests")
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!("FinishClosedSyncDb is only constructed through state sync in tests")
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            self.final_target
        }
    }

    impl<E: Send> ManagedDb<E> for ObservedSlowSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!("ObservedSlowSyncDb is only constructed through state sync in tests")
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!("ObservedSlowSyncDb is only constructed through state sync in tests")
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            self.final_target
        }
    }

    impl<E: Send> ManagedDb<E> for ObservedFastSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!("ObservedFastSyncDb is only constructed through state sync in tests")
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!("ObservedFastSyncDb is only constructed through state sync in tests")
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            self.final_target
        }
    }

    impl<E: Send> ManagedDb<E> for DistinctObservedFastSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!(
                "DistinctObservedFastSyncDb is only constructed through state sync in tests"
            )
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!(
                "DistinctObservedFastSyncDb is only constructed through state sync in tests"
            )
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            self.final_target
        }
    }

    impl<E: Send> StateSyncDb<E, oneshot::Receiver<()>> for SlowSyncDb {
        type SyncError = Infallible;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            release: oneshot::Receiver<()>,
            target: Self::SyncTarget,
            tip_updates: ring::Receiver<Self::SyncTarget>,
            mut finish: Option<mpsc::Receiver<()>>,
            reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            let _ = release.await;
            let mut final_target = target;
            let mut tip_updates = Some(tip_updates);

            loop {
                if let Some(reached_target) = reached_target.as_ref()
                    && !reached_target.send_lossy(final_target)
                {
                    break;
                }

                if finish.is_none() && tip_updates.is_none() {
                    break;
                }

                let finish_signal = finish.as_mut().map_or_else(
                    || futures::future::Either::Right(futures::future::pending()),
                    |finish_rx| futures::future::Either::Left(finish_rx.recv()),
                );
                let update_signal = tip_updates.as_mut().map_or_else(
                    || futures::future::Either::Right(futures::future::pending()),
                    |update_rx| futures::future::Either::Left(update_rx.recv()),
                );

                select! {
                    _ = finish_signal => {
                        break;
                    },
                    update = update_signal => match update {
                        Some(update) => {
                            final_target = update;
                        }
                        None => {
                            tip_updates = None;
                            if finish.is_none() {
                                break;
                            }
                        }
                    },
                }
            }

            Ok(Self { final_target })
        }
    }

    impl<E: Send> StateSyncDb<E, oneshot::Receiver<()>> for RejectDuplicateTargetSyncDb {
        type SyncError = Infallible;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            mut release: oneshot::Receiver<()>,
            target: Self::SyncTarget,
            mut tip_updates: ring::Receiver<Self::SyncTarget>,
            mut finish: Option<mpsc::Receiver<()>>,
            reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            let mut final_target = target;
            loop {
                select! {
                    _ = &mut release => break,
                    update = tip_updates.recv() => {
                        let Some(update) = update else {
                            break;
                        };
                        assert_ne!(
                            update, final_target,
                            "state sync must not send duplicate target updates"
                        );
                        final_target = update;
                    },
                }
            }

            // Targets queued before the release are taken now; a repeat of the current target is
            // a coordinator bug.
            while let Ok(update) = tip_updates.try_recv() {
                assert_ne!(
                    update, final_target,
                    "state sync must not send duplicate target updates"
                );
                final_target = update;
            }

            if let Some(reached_target) = reached_target.as_ref() {
                let _ = reached_target.send_lossy(final_target);
            }
            if let Some(finish_rx) = finish.as_mut() {
                let _ = finish_rx.recv().await;
            }

            Ok(Self { final_target })
        }
    }

    impl<E: Send> ManagedDb<E> for StaleReachedSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!("StaleReachedSyncDb is only constructed through state sync in tests")
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!("StaleReachedSyncDb is only constructed through state sync in tests")
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            self.final_target
        }
    }

    impl<E> StateSyncDb<E, ()> for StaleReachedSyncDb
    where
        E: Clock,
    {
        type SyncError = Infallible;

        async fn sync_db(
            context: E,
            _config: Self::Config,
            _resolver: (),
            target: Self::SyncTarget,
            mut tip_updates: ring::Receiver<Self::SyncTarget>,
            mut finish: Option<mpsc::Receiver<()>>,
            reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            let update = tip_updates.recv().await.expect("expected forwarded tip");
            if let Some(reached_target) = reached_target.as_ref() {
                let _ = reached_target.send_lossy(target);
            }

            // Hold at the stale target for a settle window. A coordinator that finishes on the
            // stale report sends finish within it, and the database then completes at a target
            // the coordinator did not converge on. A correct coordinator ignores the report, so
            // only the window ends the hold.
            let finish_signal = finish.as_mut().map_or_else(
                || futures::future::Either::Right(futures::future::pending()),
                |finish_rx| futures::future::Either::Left(finish_rx.recv()),
            );
            select! {
                _ = finish_signal => Ok(Self {
                    final_target: target
                }),
                _ = context.sleep(Duration::from_millis(10)) => {
                    if let Some(reached_target) = reached_target.as_ref() {
                        let _ = reached_target.send_lossy(update);
                    }
                    if let Some(finish_rx) = finish.as_mut() {
                        let _ = finish_rx.recv().await;
                    }
                    Ok(Self {
                        final_target: update,
                    })
                },
            }
        }
    }

    impl<E: Send> StateSyncDb<E, oneshot::Sender<()>> for FastSyncDb {
        type SyncError = Infallible;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            done: oneshot::Sender<()>,
            target: Self::SyncTarget,
            tip_updates: ring::Receiver<Self::SyncTarget>,
            mut finish: Option<mpsc::Receiver<()>>,
            reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            let _ = done.send(());
            let mut final_target = target;
            let mut tip_updates = Some(tip_updates);

            loop {
                if let Some(reached_target) = reached_target.as_ref()
                    && !reached_target.send_lossy(final_target)
                {
                    break;
                }

                if finish.is_none() && tip_updates.is_none() {
                    break;
                }

                let finish_signal = finish.as_mut().map_or_else(
                    || futures::future::Either::Right(futures::future::pending()),
                    |finish_rx| futures::future::Either::Left(finish_rx.recv()),
                );
                let update_signal = tip_updates.as_mut().map_or_else(
                    || futures::future::Either::Right(futures::future::pending()),
                    |update_rx| futures::future::Either::Left(update_rx.recv()),
                );

                select! {
                    _ = finish_signal => {
                        break;
                    },
                    update = update_signal => match update {
                        Some(update) => {
                            final_target = update;
                        }
                        None => {
                            tip_updates = None;
                            if finish.is_none() {
                                break;
                            }
                        }
                    },
                }
            }

            Ok(Self { final_target })
        }
    }

    impl<E: Send> StateSyncDb<E, ()> for FailingStateSyncDb {
        type SyncError = TestSyncError;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            _resolver: (),
            _target: Self::SyncTarget,
            _tip_updates: ring::Receiver<Self::SyncTarget>,
            _finish: Option<mpsc::Receiver<()>>,
            _reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            Err(TestSyncError)
        }
    }

    impl<E: Send> StateSyncDb<E, ()> for ImmediateStateSyncDb {
        type SyncError = Infallible;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            _resolver: (),
            _target: Self::SyncTarget,
            _tip_updates: ring::Receiver<Self::SyncTarget>,
            _finish: Option<mpsc::Receiver<()>>,
            _reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            Ok(Self)
        }
    }

    impl<E: Send> StateSyncDb<E, ()> for MismatchedTargetSyncDb {
        type SyncError = Infallible;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            _resolver: (),
            target: Self::SyncTarget,
            _tip_updates: ring::Receiver<Self::SyncTarget>,
            mut finish: Option<mpsc::Receiver<()>>,
            reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            if let Some(reached_target) = reached_target.as_ref() {
                let _ = reached_target.send_lossy(target);
            }
            if let Some(finish_rx) = finish.as_mut() {
                let _ = finish_rx.recv().await;
            }
            Ok(Self {
                final_target: target + 1,
            })
        }
    }

    impl<E: Send> StateSyncDb<E, ()> for FinishClosedSyncDb {
        type SyncError = FinishClosedSyncError;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            _resolver: (),
            target: Self::SyncTarget,
            _tip_updates: ring::Receiver<Self::SyncTarget>,
            mut finish: Option<mpsc::Receiver<()>>,
            _reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            let Some(finish_rx) = finish.as_mut() else {
                panic!("finish receiver should be provided");
            };
            match finish_rx.recv().await {
                Some(()) => Ok(Self {
                    final_target: target,
                }),
                None => Err(FinishClosedSyncError),
            }
        }

        fn finish_closed(_err: &Self::SyncError) -> bool {
            true
        }
    }

    impl<E: Send> StateSyncDb<E, ()> for ObservedSlowSyncDb {
        type SyncError = Infallible;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            _resolver: (),
            target: Self::SyncTarget,
            tip_updates: ring::Receiver<Self::SyncTarget>,
            mut finish: Option<mpsc::Receiver<()>>,
            reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            let mut final_target = target;
            let mut tip_updates = Some(tip_updates);
            let mut reported_target = None;
            let mut observed_update = false;
            loop {
                if let Some(update_rx) = tip_updates.as_mut() {
                    loop {
                        match update_rx.try_recv() {
                            Ok(update) => {
                                final_target = update;
                                observed_update = true;
                                reported_target = None;
                            }
                            Err(ring::TryRecvError::Empty) => {
                                break;
                            }
                            Err(ring::TryRecvError::Disconnected) => {
                                tip_updates = None;
                                break;
                            }
                        }
                    }
                }

                if observed_update && reported_target != Some(final_target) {
                    if let Some(reached_target) = reached_target.as_ref()
                        && !reached_target.send_lossy(final_target)
                    {
                        break;
                    }
                    reported_target = Some(final_target);
                }

                if finish.is_none() && tip_updates.is_none() {
                    break;
                }

                let finish_signal = finish.as_mut().map_or_else(
                    || futures::future::Either::Right(futures::future::pending()),
                    |finish_rx| futures::future::Either::Left(finish_rx.recv()),
                );
                let update_signal = tip_updates.as_mut().map_or_else(
                    || futures::future::Either::Right(futures::future::pending()),
                    |update_rx| futures::future::Either::Left(update_rx.recv()),
                );

                select! {
                    _ = finish_signal => {
                        break;
                    },
                    update = update_signal => match update {
                        Some(update) => {
                            final_target = update;
                            observed_update = true;
                            reported_target = None;
                        }
                        None => {
                            tip_updates = None;
                            if finish.is_none() {
                                break;
                            }
                        }
                    },
                }
            }

            Ok(Self { final_target })
        }
    }

    impl<E: Send> StateSyncDb<E, FastSyncObserver> for ObservedFastSyncDb {
        type SyncError = Infallible;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            observer: FastSyncObserver,
            target: Self::SyncTarget,
            tip_updates: ring::Receiver<Self::SyncTarget>,
            mut finish: Option<mpsc::Receiver<()>>,
            reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            let mut final_target = target;
            let mut tip_updates = Some(tip_updates);
            let mut reported_target = None;
            let _ = observer.ready.send(());

            loop {
                if reported_target != Some(final_target) {
                    if let Some(reached_target) = reached_target.as_ref()
                        && !reached_target.send_lossy(final_target)
                    {
                        break;
                    }
                    reported_target = Some(final_target);
                }

                if finish.is_none() && tip_updates.is_none() {
                    break;
                }

                let finish_signal = finish.as_mut().map_or_else(
                    || futures::future::Either::Right(futures::future::pending()),
                    |finish_rx| futures::future::Either::Left(finish_rx.recv()),
                );
                let update_signal = tip_updates.as_mut().map_or_else(
                    || futures::future::Either::Right(futures::future::pending()),
                    |update_rx| futures::future::Either::Left(update_rx.recv()),
                );

                select! {
                    _ = finish_signal => {
                        break;
                    },
                    update = update_signal => match update {
                        Some(update) => {
                            observer.update_count.fetch_add(1, Ordering::SeqCst);
                            final_target = update;
                            reported_target = None;
                        }
                        None => {
                            tip_updates = None;
                            if finish.is_none() {
                                break;
                            }
                        }
                    },
                }
            }

            Ok(Self { final_target })
        }
    }

    impl<E: Send> StateSyncDb<E, FastSyncObserver> for DistinctObservedFastSyncDb {
        type SyncError = Infallible;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            observer: FastSyncObserver,
            target: Self::SyncTarget,
            tip_updates: ring::Receiver<Self::SyncTarget>,
            mut finish: Option<mpsc::Receiver<()>>,
            reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            let mut final_target = target;
            let mut tip_updates = Some(tip_updates);
            let mut reported_target = None;
            let _ = observer.ready.send(());

            loop {
                if reported_target != Some(final_target) {
                    if let Some(reached_target) = reached_target.as_ref()
                        && !reached_target.send_lossy(final_target)
                    {
                        break;
                    }
                    reported_target = Some(final_target);
                }

                if finish.is_none() && tip_updates.is_none() {
                    break;
                }

                let finish_signal = finish.as_mut().map_or_else(
                    || futures::future::Either::Right(futures::future::pending()),
                    |finish_rx| futures::future::Either::Left(finish_rx.recv()),
                );
                let update_signal = tip_updates.as_mut().map_or_else(
                    || futures::future::Either::Right(futures::future::pending()),
                    |update_rx| futures::future::Either::Left(update_rx.recv()),
                );

                select! {
                    _ = finish_signal => {
                        break;
                    },
                    update = update_signal => match update {
                        Some(update) => {
                            observer.update_count.fetch_add(1, Ordering::SeqCst);
                            if update != final_target {
                                final_target = update;
                                reported_target = None;
                            }
                        }
                        None => {
                            tip_updates = None;
                            if finish.is_none() {
                                break;
                            }
                        }
                    },
                }
            }

            Ok(Self { final_target })
        }
    }

    #[test]
    fn tuple_apply_does_not_hold_ready_writer_while_waiting_for_reader() {
        deterministic::Runner::default().start(|_context| async move {
            type DbSet = (Single<TestDb>, Single<TestDb>);

            let databases: DbSet = (Single::from(TestDb), Single::from(TestDb));
            let readers = <DbSet as DatabaseSet<deterministic::Context>>::readers(&databases);
            let reader1 = readers.0.read().await.unwrap();

            let apply = <DbSet as DatabaseSet<deterministic::Context>>::apply(
                databases,
                (TestMerkleized, TestMerkleized),
            );
            pin_mut!(apply);
            assert!(apply.as_mut().now_or_never().is_none());

            let reader2 = readers.1.read();
            pin_mut!(reader2);
            assert!(
                matches!(reader2.as_mut().now_or_never(), Some(Ok(_))),
                "tuple apply must not hold one writer while waiting for another database's reader",
            );

            drop(reader1);
            let _databases = apply.await;
        });
    }

    #[test]
    fn tuple_apply_runs_databases_in_parallel() {
        deterministic::Runner::default().start(|_context| async move {
            let (started1_tx, started1_rx) = oneshot::channel();
            let (started2_tx, started2_rx) = oneshot::channel();
            let (release1_tx, release1_rx) = oneshot::channel();
            let (release2_tx, release2_rx) = oneshot::channel();

            let databases = (
                Single::from(BlockingApplyDb::new(started1_tx, release1_rx)),
                Single::from(BlockingApplyDb::new(started2_tx, release2_rx)),
            );

            let apply = DatabaseSet::<deterministic::Context>::apply(
                databases,
                (TestMerkleized, TestMerkleized),
            );
            pin_mut!(apply);
            assert!(apply.as_mut().now_or_never().is_none());

            let started1 = started1_rx;
            let started2 = started2_rx;
            pin_mut!(started1);
            pin_mut!(started2);
            assert!(matches!(started1.as_mut().now_or_never(), Some(Ok(()))));
            assert!(
                matches!(started2.as_mut().now_or_never(), Some(Ok(()))),
                "tuple apply should start on all databases concurrently"
            );

            let _ = release1_tx.send(());
            let _ = release2_tx.send(());
            apply.await.unwrap();
        });
    }

    #[test]
    #[should_panic(
        expected = "database apply failed (index 1, type commonware_glue::stateful::db::tests::FailingApplyDb)"
    )]
    fn tuple_apply_panic_identifies_failing_database() {
        deterministic::Runner::default().start(|_context| async move {
            let databases = (Single::from(TestDb), Single::from(FailingApplyDb));
            let _ = DatabaseSet::<deterministic::Context>::apply(
                databases,
                (TestMerkleized, TestMerkleized),
            )
            .await
            .unwrap();
        });
    }

    #[test]
    #[should_panic(
        expected = "snapshot capture must succeed (index 1, type commonware_glue::stateful::db::tests::FailingSnapshotDb)"
    )]
    fn tuple_snapshot_panic_identifies_failing_database() {
        deterministic::Runner::default().start(|_context| async move {
            let databases = (Single::from(TestDb), Single::from(FailingSnapshotDb));
            let _ = DatabaseSet::<deterministic::Context>::snapshot(databases)
                .await
                .unwrap();
        });
    }

    /// An interrupted finalize cannot hide a failed sync from another database.
    #[test]
    #[should_panic(expected = "database sync failed (index 0")]
    fn interrupted_finalize_observes_a_failed_sibling_sync() {
        deterministic::Runner::default().start(|_context| async move {
            let databases = (Single::from(FailingSnapshotDb), Single::from(InterruptedDb));
            let _ = DatabaseSet::<deterministic::Context>::finalize(databases).now_or_never();
        });
    }

    /// An interrupted database call returns shutdown for both single and tuple sets.
    #[test]
    fn interrupted_database_call_releases_the_owner() {
        deterministic::Runner::default().start(|context| async move {
            // In a tuple the first database completes and the second reports interruption.
            type Set = (Single<TestDb>, Single<InterruptedDb>);
            let set = || (Single::from(TestDb), Single::from(InterruptedDb));
            let batches = (TestMerkleized, TestMerkleized);
            assert!(matches!(
                DatabaseSet::<deterministic::Context>::apply(set(), batches).now_or_never(),
                Some(Err(Shutdown))
            ));
            assert!(matches!(
                DatabaseSet::<deterministic::Context>::finalize(set()).now_or_never(),
                Some(Err(Shutdown))
            ));
            assert!(matches!(
                DatabaseSet::<deterministic::Context>::snapshot(set()).now_or_never(),
                Some(Err(Shutdown))
            ));
            assert!(matches!(
                DatabaseSet::<deterministic::Context>::prune(set(), &((), ())).now_or_never(),
                Some(Err(Shutdown))
            ));
            assert!(matches!(
                <Set as DatabaseSet<_>>::init(context.child("set"), ((), true), None)
                    .now_or_never(),
                Some(Err(Shutdown))
            ));

            // The single-database implementation must also release the owner immediately.
            let single = || Single::from(InterruptedDb);
            assert!(matches!(
                DatabaseSet::<deterministic::Context>::apply(single(), TestMerkleized)
                    .now_or_never(),
                Some(Err(Shutdown))
            ));
            assert!(matches!(
                DatabaseSet::<deterministic::Context>::finalize(single()).now_or_never(),
                Some(Err(Shutdown))
            ));
            assert!(matches!(
                DatabaseSet::<deterministic::Context>::snapshot(single()).now_or_never(),
                Some(Err(Shutdown))
            ));
            assert!(matches!(
                DatabaseSet::<deterministic::Context>::prune(single(), &()).now_or_never(),
                Some(Err(Shutdown))
            ));
            assert!(matches!(
                <Single<InterruptedDb> as DatabaseSet<_>>::init(
                    context.child("single"),
                    true,
                    None
                )
                .now_or_never(),
                Some(Err(Shutdown))
            ));
        });
    }

    /// A closed task supervisor interrupts state sync even while its caller is live.
    #[test]
    fn tuple_state_sync_stops_when_its_supervisor_closes() {
        deterministic::Runner::default().start(|context| async move {
            // The caller outlives the supervisor that owns the database tasks.
            let supervisor = context.child("supervisor");
            let child = supervisor.child("sync");
            let owner = supervisor.spawn(|_| std::future::pending::<()>());
            owner.abort();

            let (_tips, tips) = ring::channel(NZUsize!(1));
            let result =
                <(Single<ImmediateStateSyncDb>, Single<ImmediateStateSyncDb>) as StateSyncSet<
                    _,
                    ((), ()),
                >>::sync(
                    child,
                    ((), ()),
                    ((), ()),
                    anchor(0),
                    (0, 0),
                    tips,
                    SyncEngineConfig {
                        fetch_batch_size: NZU64!(1),
                        apply_batch_size: NZU64!(1),
                        max_outstanding_requests: NZUsize!(1),
                    },
                )
                .await;
            assert!(result.is_err_and(|err| err.is_closed_or_aborted()));
        });
    }

    /// State sync reports an interruption to its caller as one, in a set of one or of several,
    /// unless another database of the set failed.
    #[test]
    fn interrupted_state_sync_is_reported_as_interrupted() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let sync_config = SyncEngineConfig {
                fetch_batch_size: NZU64!(1),
                apply_batch_size: NZU64!(1),
                max_outstanding_requests: NZUsize!(1),
            };
            let (_tips, tip_updates) = ring::channel(NZUsize!(1));
            let result = <Single<InterruptedDb> as StateSyncSet<_, ()>>::sync(
                context.child("single"),
                false,
                (),
                anchor(0),
                (),
                tip_updates,
                sync_config,
            )
            .await;
            assert!(result.is_err_and(|err| err.is_closed_or_aborted()));

            let (_tips, tip_updates) = ring::channel(NZUsize!(1));
            let result = <(Single<ImmediateStateSyncDb>, Single<InterruptedDb>) as StateSyncSet<
                _,
                ((), ()),
            >>::sync(
                context.child("interrupted"),
                ((), false),
                ((), ()),
                anchor(0),
                (0, ()),
                tip_updates,
                sync_config,
            )
            .await;
            assert!(result.is_err_and(|err| err.is_closed_or_aborted()));

            let (_tips, tip_updates) = ring::channel(NZUsize!(1));
            let result = <(Single<InterruptedDb>, Single<FailingStateSyncDb>) as StateSyncSet<
                _,
                ((), ()),
            >>::sync(
                context.child("failed"),
                (false, ()),
                ((), ()),
                anchor(0),
                ((), 0),
                tip_updates,
                sync_config,
            )
            .await;
            assert!(result.is_err_and(|err| !err.is_closed_or_aborted()));
        });
    }

    #[test]
    #[should_panic(
        expected = "database sync failed (index 1, type commonware_glue::stateful::db::tests::TestDb)"
    )]
    fn barrier_panics_on_flush_failure() {
        deterministic::Runner::default().start(|_context| async move {
            let barrier = Barrier::from_handles::<TestDb>([
                Handle::ready(Ok(())),
                Handle::ready(Err(RuntimeError::WriteFailed)),
            ]);
            let _ = barrier.durable().await;
        });
    }

    #[rstest::rstest]
    #[case(30)]
    #[case(31)]
    #[case(64)]
    fn barrier_panics_on_later_failure(
        #[case] count: usize,
        #[values(false, true)] shutdown: bool,
    ) {
        deterministic::Runner::default().start(|context| async move {
            // The first handle stays pending and the last one fails. With `shutdown`, the second
            // handle also reports `Closed`, and the barrier must still panic on the failure.
            let (pending_tx, pending_rx) = oneshot::channel();
            let mut handles = vec![Handle::from_receiver(pending_rx)];
            handles.extend((1..count).map(|index| {
                Handle::ready(if index == count - 1 {
                    Err(RuntimeError::WriteFailed)
                } else if shutdown && index == 1 {
                    Err(RuntimeError::Closed)
                } else {
                    Ok(())
                })
            }));

            // Catching the unwind lets the test inspect the panic message. The timeout fails the
            // test if the failure is held behind the pending handle.
            let barrier = Barrier::from_handles::<TestDb>(handles);
            let mut durable = Box::pin(AssertUnwindSafe(barrier.durable()).catch_unwind());
            let result = select! {
                result = &mut durable => result,
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("barrier must panic without waiting for the pending sync")
                }
            };
            let panic = result
                .expect_err("sync failure must panic even when another sync reports shutdown");
            let message = panic
                .downcast_ref::<String>()
                .expect("panic payload must be a String");
            assert!(message.contains(&format!(
                "database sync failed (index {}, type {}):",
                count - 1,
                std::any::type_name::<TestDb>(),
            )));

            // The pending handle is dropped by the time the panic surfaces, before the outer
            // future is dropped.
            assert!(pending_tx.send(Ok(())).is_err());
            drop(durable);
        });
    }

    /// Shutdown leaves one poll to find a failed flush, even after earlier writers yield.
    #[rstest::rstest]
    #[should_panic(expected = "database sync failed (index 63, type")]
    fn shutdown_observes_a_failure_behind_yielding_flushes(#[values(false, true)] parked: bool) {
        // Each writer can wake the actor and still need another poll to finish.
        let (releases, writers): (Vec<_>, Vec<_>) = (0..63).map(|_| oneshot::channel()).unzip();
        let (failed, last) = oneshot::channel();
        let writes = writers.into_iter().map(|writer| {
            Handle::from_future(async move {
                writer.await.unwrap();
                reschedule().await;
                Ok(())
            })
        });
        let barrier = Barrier::from_handles::<TestDb>(writes.chain([Handle::from_receiver(last)]));
        let mut flush = std::pin::pin!(barrier.durable());
        if parked {
            assert!((&mut flush).now_or_never().is_none());
        }

        // Queue the failure last, then make the actor's final check.
        for release in releases {
            release.send(()).unwrap();
        }
        failed.send(Err(RuntimeError::WriteFailed)).unwrap();
        let _ = flush.now_or_never();
    }

    /// The tuple must include both databases' flushes in the barrier it returns.
    #[rstest::rstest]
    fn tuple_finalize_waits_for_both_databases(#[values(false, true)] reverse: bool) {
        deterministic::Runner::default().start(|_| async move {
            // Give each database an independently controlled flush.
            let (left, l) = oneshot::channel();
            let (right, r) = oneshot::channel();
            let databases = (
                Single::from(GatedDb::with_sync(Handle::from_receiver(l))),
                Single::from(GatedDb::with_sync(Handle::from_receiver(r))),
            );
            let (_databases, _, barrier) =
                DatabaseSet::<deterministic::Context>::finalize(databases)
                    .await
                    .unwrap();

            // Either database can be the last to persist its changes.
            let (first, last) = if reverse {
                (right, left)
            } else {
                (left, right)
            };
            let mut durable = std::pin::pin!(barrier.durable());
            first.send(Ok(())).unwrap();
            assert!(durable.as_mut().now_or_never().is_none());
            last.send(Ok(())).unwrap();
            assert!(durable.await);
        });
    }

    #[rstest::rstest]
    #[case(1)]
    #[case(30)]
    #[case(31)]
    #[case(64)]
    fn barrier_waits_for_every_handle(#[case] count: usize, #[values(false, true)] shutdown: bool) {
        deterministic::Runner::default().start(|context| async move {
            // The first handle stays pending, so the barrier must not resolve before it completes.
            let (pending_tx, pending_rx) = oneshot::channel();
            let handles = std::iter::once(Handle::from_receiver(pending_rx))
                .chain((1..count).map(|_| Handle::ready(Ok(()))));
            let mut durable = Box::pin(Barrier::from_handles::<TestDb>(handles).durable());
            assert!(durable.as_mut().now_or_never().is_none());

            // Once the pending handle completes, the barrier must resolve. It is durable unless
            // that handle reports `Aborted`.
            pending_tx
                .send(if shutdown {
                    Err(RuntimeError::Aborted)
                } else {
                    Ok(())
                })
                .unwrap();
            let result = select! {
                result = durable => result,
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("barrier must resolve once every handle completes")
                }
            };
            assert_eq!(result, !shutdown);
        });
    }

    #[rstest::rstest]
    #[case(1)]
    #[case(30)]
    #[case(31)]
    #[case(64)]
    fn barrier_cancellation_releases_handles(
        #[case] count: usize,
        #[values(false, true)] poll: bool,
    ) {
        deterministic::Runner::default().start(|_context| async move {
            // Dropping the barrier future, with or without a first poll, must drop every handle.
            let (senders, handles): (Vec<_>, Vec<_>) = (0..count)
                .map(|_| {
                    let (sender, receiver) = oneshot::channel();
                    (sender, Handle::from_receiver(receiver))
                })
                .unzip();
            let mut durable = Box::pin(Barrier::from_handles::<TestDb>(handles).durable());
            if poll {
                assert!(durable.as_mut().now_or_never().is_none());
            }
            drop(durable);
            for sender in senders {
                assert!(sender.send(Ok(())).is_err());
            }
        });
    }

    #[test]
    fn barrier_empty_is_durable() {
        deterministic::Runner::default().start(|_context| async move {
            assert!(Barrier::from_handles::<TestDb>([]).durable().await);
        });
    }

    #[test]
    fn barrier_reports_shutdown_as_not_durable() {
        deterministic::Runner::default().start(|_context| async move {
            let barrier = Barrier {
                syncs: vec![
                    ("db0", Some(0), Handle::ready(Ok(()))),
                    ("db1", Some(1), Handle::ready(Err(RuntimeError::Closed))),
                ],
            };
            assert!(!barrier.durable().await);

            let barrier = Barrier {
                syncs: vec![("db0", None, Handle::ready(Err(RuntimeError::Aborted)))],
            };
            assert!(!barrier.durable().await);
        });
    }

    type TestAnchor = Anchor<sha256::Digest>;

    fn anchor(n: u64) -> TestAnchor {
        mock_anchor(n, n as u8)
    }

    #[test]
    fn tip_update_observation_follows_recording() {
        deterministic::Runner::default().start(|_context| async move {
            let (update, mut observed) = TipUpdate::with_observation(anchor(1), 7u64);
            let mut recorded = None;

            update.record(|new_anchor, new_target| {
                assert!((&mut observed).now_or_never().is_none());
                recorded = Some((new_anchor, new_target));
            });

            assert_eq!(recorded, Some((anchor(1), 7)));
            observed.await.expect("recorded update should be observed");
        });
    }

    #[test]
    fn dispatch_queued_tips_keeps_highest_recorded_target() {
        deterministic::Runner::default().start(|_context| async move {
            let (mut tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(4).unwrap());
            let (target_tx, mut target_rx) = ring::channel(NZUsize!(1));
            let (newer_update, newer_observed) = TipUpdate::with_observation(anchor(2), 2u64);
            let (older_update, older_observed) = TipUpdate::with_observation(anchor(1), 1u64);

            let _ = tip_tx.send(newer_update).await;
            let _ = tip_tx.send(older_update).await;

            let mut tip_updates = Some(tip_rx);
            let mut current_anchor = anchor(0);
            let mut current_target = 0u64;
            assert!(dispatch_queued_tips(
                &mut tip_updates,
                &target_tx,
                &mut current_anchor,
                &mut current_target,
            ));

            newer_observed
                .await
                .expect("newer update should be observed");
            older_observed
                .await
                .expect("older update should also be observed");
            assert_eq!(current_anchor, anchor(2));
            assert_eq!(current_target, 2);
            assert_eq!(target_rx.recv().await, Some(2));
            assert!(matches!(
                target_rx.try_recv(),
                Err(ring::TryRecvError::Empty)
            ));
        });
    }

    #[test]
    fn dispatch_queued_tips_advances_anchor_without_duplicate_target() {
        deterministic::Runner::default().start(|_context| async move {
            let (mut tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(1).unwrap());
            let (target_tx, mut target_rx) = ring::channel(NZUsize!(1));
            let (update, observed) = TipUpdate::with_observation(anchor(3), 7u64);

            let _ = tip_tx.send(update).await;

            let mut tip_updates = Some(tip_rx);
            let mut current_anchor = anchor(2);
            let mut current_target = 7u64;
            assert!(dispatch_queued_tips(
                &mut tip_updates,
                &target_tx,
                &mut current_anchor,
                &mut current_target,
            ));

            observed.await.expect("update should be observed");
            assert_eq!(current_anchor, anchor(3));
            assert_eq!(current_target, 7);
            assert!(matches!(
                target_rx.try_recv(),
                Err(ring::TryRecvError::Empty)
            ));
        });
    }

    #[test]
    fn single_state_sync_handles_closed_tip_updates_channel() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(1).unwrap());
            let (release, release_rx) = oneshot::channel();
            let sync = <Single<SlowSyncDb> as StateSyncSet<_, _>>::sync(
                context.child("sync"),
                (),
                release_rx,
                anchor(0),
                0,
                tip_rx,
                SyncEngineConfig {
                    fetch_batch_size: NonZeroU64::new(1).unwrap(),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
            );
            pin_mut!(sync);

            // The tip channel closes while the coordinator waits for tips and reports.
            assert!(sync.as_mut().now_or_never().is_none());
            drop(tip_tx);
            assert!(sync.as_mut().now_or_never().is_none());

            // Once released, the database reports the initial target and the sync finishes there.
            release.send(()).unwrap();
            let (_database, converged_anchor) = sync.await.expect("sync should succeed");
            assert_eq!(converged_anchor, anchor(0));
        });
    }

    #[test]
    fn single_state_sync_preserves_db_error_when_target_channel_closes() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(1).unwrap());
            let _ = tip_tx.send(TipUpdate::new(anchor(1), 1u64)).await;

            let result =
                <Single<FailingStateSyncDb> as StateSyncSet<deterministic::Context, ()>>::sync(
                    context,
                    (),
                    (),
                    anchor(0),
                    0,
                    tip_rx,
                    SyncEngineConfig {
                        fetch_batch_size: NonZeroU64::new(1).unwrap(),
                        apply_batch_size: NZU64!(1),
                        max_outstanding_requests: NZUsize!(1),
                    },
                )
                .await;

            assert!(matches!(result, Err(TestSyncError)));
        });
    }

    #[test]
    fn single_state_sync_ignores_backward_tip_updates() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(4).unwrap());
            let source = ();

            let sync = context
                .child("single_state_sync_ignores_backward_tip_updates")
                .spawn(move |context| async move {
                    <Single<ObservedSlowSyncDb> as StateSyncSet<deterministic::Context, ()>>::sync(
                        context,
                        (),
                        source,
                        anchor(0),
                        0,
                        tip_rx,
                        SyncEngineConfig {
                            fetch_batch_size: NonZeroU64::new(1).unwrap(),
                            apply_batch_size: NZU64!(1),
                            max_outstanding_requests: NZUsize!(1),
                        },
                    )
                    .await
                    .expect("single state sync should succeed")
                });

            let _ = tip_tx.send(TipUpdate::new(anchor(2), 2)).await;
            let _ = tip_tx.send(TipUpdate::new(anchor(1), 1)).await;
            drop(tip_tx);

            let (database, converged_anchor) = sync.await.expect("sync task should complete");
            let final_target = database.reader().read().await.unwrap().final_target;
            assert_eq!(
                final_target, 2,
                "single-db sync target must never move backward"
            );
            assert_eq!(
                converged_anchor,
                anchor(2),
                "converged anchor must remain on the highest seen tip"
            );
        });
    }

    #[test]
    fn single_state_sync_advances_anchor_without_duplicate_target_update() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(4).unwrap());
            let (release, release_rx) = oneshot::channel();
            let sync = <Single<RejectDuplicateTargetSyncDb> as StateSyncSet<_, _>>::sync(
                context.child("sync"),
                (),
                release_rx,
                anchor(7),
                7,
                tip_rx,
                SyncEngineConfig {
                    fetch_batch_size: NonZeroU64::new(1).unwrap(),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
            );
            pin_mut!(sync);

            // Park the coordinator so the tip reaches its select arm rather than the initial
            // drain. The tip advances the anchor but repeats the target.
            assert!(sync.as_mut().now_or_never().is_none());
            let (update, mut observed) = TipUpdate::with_observation(anchor(9), 7);
            assert!(tip_tx.send_lossy(update));
            assert!(sync.as_mut().now_or_never().is_none());
            assert_eq!(
                (&mut observed).now_or_never(),
                Some(Ok(())),
                "the coordinator records a tip that repeats the target"
            );

            // The database never receives a duplicate target and finishes at its initial one.
            release.send(()).unwrap();
            drop(tip_tx);
            let (database, converged_anchor) = sync.await.expect("sync should succeed");
            assert_eq!(database.reader().read().await.unwrap().final_target, 7);
            assert_eq!(converged_anchor, anchor(9));
        });
    }

    #[test]
    fn single_state_sync_ignores_stale_reached_after_forwarded_tip() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(4).unwrap());

            let sync =
                context
                    .child("single_state_sync_stale_reached")
                    .spawn(move |context| async move {
                        <Single<StaleReachedSyncDb> as StateSyncSet<
                            deterministic::Context,
                            (),
                        >>::sync(
                            context,
                            (),
                            (),
                            anchor(0),
                            0,
                            tip_rx,
                            SyncEngineConfig {
                                fetch_batch_size: NonZeroU64::new(1).unwrap(),
                                apply_batch_size: NZU64!(1),
                                max_outstanding_requests: NZUsize!(1),
                            },
                        )
                        .await
                        .expect("single state sync should succeed")
                    });

            let _ = tip_tx.send(TipUpdate::new(anchor(2), 2)).await;

            let (database, converged_anchor) = sync.await.expect("sync task should complete");
            let final_target = database.reader().read().await.unwrap().final_target;
            assert_eq!(
                final_target, 2,
                "single-db sync must not finish on a stale reached target",
            );
            assert_eq!(
                converged_anchor,
                anchor(2),
                "converged anchor must match the target the database reached",
            );
        });
    }

    #[test]
    fn tuple_state_sync_converges_before_finish() {
        deterministic::Runner::default().start(|context| async move {
            let (mut tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(4).unwrap());
            let (slow_release, slow_release_for_sync) = oneshot::channel();
            let (fast_done_for_sync, fast_done) = oneshot::channel();
            let sync = context
                .child("tuple_state_sync")
                .spawn(move |context| async move {
                    <(Single<SlowSyncDb>, Single<FastSyncDb>) as StateSyncSet<
                        deterministic::Context,
                        (oneshot::Receiver<()>, oneshot::Sender<()>),
                    >>::sync(
                        context,
                        ((), ()),
                        (slow_release_for_sync, fast_done_for_sync),
                        anchor(0),
                        (0, 0),
                        tip_rx,
                        SyncEngineConfig {
                            fetch_batch_size: NonZeroU64::new(1).unwrap(),
                            apply_batch_size: NZU64!(1),
                            max_outstanding_requests: NZUsize!(1),
                        },
                    )
                    .await
                    .expect("tuple state sync should succeed")
                });

            fast_done.await.expect("the fast database should start");
            let _ = tip_tx.send(TipUpdate::new(anchor(1), (1, 1))).await;
            let _ = tip_tx.send(TipUpdate::new(anchor(2), (2, 2))).await;
            slow_release.send(()).unwrap();
            drop(tip_tx);

            let (synced, converged_anchor) = sync.await.expect("sync task should complete");
            let slow_target = synced.0.reader().read().await.unwrap().final_target;
            let fast_target = synced.1.reader().read().await.unwrap().final_target;

            assert_eq!(
                slow_target, fast_target,
                "all databases should finish on the same converged target set"
            );
            assert_eq!(
                converged_anchor.height.get(),
                slow_target,
                "returned anchor height should match the converged generation"
            );
        });
    }

    #[test]
    fn tuple_state_sync_ignores_backward_tip_updates() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(8).unwrap());
            let (slow_release, slow_release_for_sync) = oneshot::channel();
            let (fast_done_for_sync, fast_done) = oneshot::channel();
            let sync = context
                .child("tuple_state_sync_ignores_backward_tip_updates")
                .spawn(move |context| async move {
                    <(Single<SlowSyncDb>, Single<FastSyncDb>) as StateSyncSet<
                        deterministic::Context,
                        (oneshot::Receiver<()>, oneshot::Sender<()>),
                    >>::sync(
                        context,
                        ((), ()),
                        (slow_release_for_sync, fast_done_for_sync),
                        anchor(0),
                        (0, 0),
                        tip_rx,
                        SyncEngineConfig {
                            fetch_batch_size: NonZeroU64::new(1).unwrap(),
                            apply_batch_size: NZU64!(1),
                            max_outstanding_requests: NZUsize!(1),
                        },
                    )
                    .await
                    .expect("tuple state sync should succeed")
                });

            fast_done.await.expect("the fast database should start");

            let _ = tip_tx.send(TipUpdate::new(anchor(2), (2, 2))).await;
            let (backward, observed) = TipUpdate::with_observation(anchor(1), (1, 1));
            let _ = tip_tx.send(backward).await;
            drop(tip_tx);
            observed
                .await
                .expect("the coordinator records the backward tip");
            slow_release.send(()).unwrap();

            let (synced, converged_anchor) = sync.await.expect("sync task should complete");
            let slow_target = synced.0.reader().read().await.unwrap().final_target;
            let fast_target = synced.1.reader().read().await.unwrap().final_target;
            assert_eq!(
                slow_target, 2,
                "slow database target must never move backward"
            );
            assert_eq!(
                fast_target, 2,
                "fast database target must never move backward"
            );
            assert_eq!(
                converged_anchor,
                anchor(2),
                "converged anchor must remain on the highest seen tip"
            );
        });
    }

    #[test]
    fn tuple_state_sync_rejects_database_target_mismatch() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (_tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(1).unwrap());
            let (fast_done, _fast_started) = oneshot::channel();

            let result = <(Single<MismatchedTargetSyncDb>, Single<FastSyncDb>) as StateSyncSet<
                deterministic::Context,
                ((), oneshot::Sender<()>),
            >>::sync(
                context,
                ((), ()),
                ((), fast_done),
                anchor(7),
                (7, 7),
                tip_rx,
                SyncEngineConfig {
                    fetch_batch_size: NonZeroU64::new(1).unwrap(),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
            )
            .await;

            let err = match result {
                Ok(_) => panic!("tuple state sync should reject a mismatched database target"),
                Err(err) => err,
            };
            assert!(
                err.to_string().contains("database targets do not match"),
                "error should identify the target mismatch, got: {err}"
            );
        });
    }

    #[test]
    fn tuple_state_sync_returns_db_error_instead_of_panicking_when_anchor_missing() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (_tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(1).unwrap());

            let result =
                <(Single<ImmediateStateSyncDb>, Single<FailingStateSyncDb>) as StateSyncSet<
                    deterministic::Context,
                    ((), ()),
                >>::sync(
                    context,
                    ((), ()),
                    ((), ()),
                    anchor(0),
                    (0, 0),
                    tip_rx,
                    SyncEngineConfig {
                        fetch_batch_size: NonZeroU64::new(1).unwrap(),
                        apply_batch_size: NZU64!(1),
                        max_outstanding_requests: NZUsize!(1),
                    },
                )
                .await;

            let err = match result {
                Ok(_) => panic!("tuple state sync should return the database sync error"),
                Err(err) => err,
            };
            assert!(
                err.to_string().contains("state sync failed (index 1, db"),
                "error should include failing database index: {err}"
            );
            assert!(
                err.to_string().contains("FailingStateSyncDb"),
                "error should include failing database type: {err}"
            );
        });
    }

    #[test]
    fn tuple_state_sync_returns_db_error_when_other_database_waits_for_finish() {
        deterministic::Runner::timed(Duration::from_secs(1)).start(|context| async move {
            let (_tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(1).unwrap());
            let (release_tx, release) = oneshot::channel();
            release_tx.send(()).unwrap();

            let result = <(Single<SlowSyncDb>, Single<FailingStateSyncDb>) as StateSyncSet<
                deterministic::Context,
                (oneshot::Receiver<()>, ()),
            >>::sync(
                context,
                ((), ()),
                (release, ()),
                anchor(0),
                (0, 0),
                tip_rx,
                SyncEngineConfig {
                    fetch_batch_size: NonZeroU64::new(1).unwrap(),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
            )
            .await;

            let err = match result {
                Ok(_) => panic!("tuple state sync should return the database sync error"),
                Err(err) => err,
            };
            assert!(
                err.to_string().contains("state sync failed (index 1, db"),
                "error should include failing database index: {err}"
            );
            assert!(
                err.to_string().contains("FailingStateSyncDb"),
                "error should include failing database type: {err}"
            );
        });
    }

    /// A database the runtime interrupted ends the set's sync as interrupted. The sibling it
    /// leaves waiting reports only its closed finish channel, which is not a failure of its own.
    #[test]
    fn tuple_state_sync_stays_interrupted_when_peer_finish_channel_closes() {
        deterministic::Runner::timed(Duration::from_secs(1)).start(|context| async move {
            let (_tip_tx, tip_rx) = ring::channel(NZUsize!(1));
            let result = <(Single<InterruptedDb>, Single<FinishClosedSyncDb>) as StateSyncSet<
                deterministic::Context,
                ((), ()),
            >>::sync(
                context,
                (false, ()),
                ((), ()),
                anchor(0),
                ((), 0),
                tip_rx,
                SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
            )
            .await;
            let Err(err) = result else {
                panic!("an interrupted state sync must not complete");
            };
            assert!(err.is_closed_or_aborted(), "{err}");
        });
    }

    #[test]
    fn tuple_state_sync_preserves_original_failure_when_peer_finish_channel_closes() {
        deterministic::Runner::timed(Duration::from_secs(1)).start(|context| async move {
            let (_tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(1).unwrap());

            let result =
                <(Single<FinishClosedSyncDb>, Single<FailingStateSyncDb>) as StateSyncSet<
                    deterministic::Context,
                    ((), ()),
                >>::sync(
                    context,
                    ((), ()),
                    ((), ()),
                    anchor(0),
                    (0, 0),
                    tip_rx,
                    SyncEngineConfig {
                        fetch_batch_size: NonZeroU64::new(1).unwrap(),
                        apply_batch_size: NZU64!(1),
                        max_outstanding_requests: NZUsize!(1),
                    },
                )
                .await;

            let err = match result {
                Ok(_) => panic!("tuple state sync should return the database sync error"),
                Err(err) => err,
            };
            assert!(
                err.to_string().contains("state sync failed (index 1, db"),
                "error should include failing database index: {err}"
            );
            assert!(
                err.to_string().contains("FailingStateSyncDb"),
                "error should include failing database type: {err}"
            );
        });
    }

    #[test]
    fn coordinator_rejects_stale_reached_event_from_older_generation() {
        let mut state = CoordinatorState::new(2, anchor(0), (0u64, 0u64));

        state.record_tip_update(anchor(1), (1, 1));
        match state.next_action() {
            CoordinatorAction::Dispatch {
                generation,
                targets: (left, right),
            } => {
                assert_eq!(generation, 1, "coordinator should dispatch generation 1");
                assert_eq!((left, right), (1, 1));
            }
            CoordinatorAction::Wait => panic!("coordinator should dispatch the newer tip"),
            CoordinatorAction::Converged { anchor, .. } => {
                panic!("coordinator converged too early at {anchor:?}")
            }
        }

        // This reached event belongs to generation 0 but arrives after the
        // coordinator has already advanced the database to generation 1.
        state.record_reached(1, 0);

        // Only database 0 has actually reached generation 1 so far.
        state.record_reached(0, 1);

        match state.next_action() {
            CoordinatorAction::Wait => {}
            CoordinatorAction::Dispatch { targets, .. } => {
                panic!(
                    "coordinator should wait for a fresh reached event, got dispatch {targets:?}"
                )
            }
            CoordinatorAction::Converged { anchor, .. } => {
                panic!("stale reached event must not allow convergence at {anchor:?}")
            }
        }
    }

    #[test]
    fn coordinator_dispatches_pending_tip_before_converging() {
        let mut state = CoordinatorState::new(2, anchor(0), (0u64, 0u64));

        state.record_tip_update(anchor(1), (1, 1));
        match state.next_action() {
            CoordinatorAction::Dispatch {
                generation,
                targets: (left, right),
            } => {
                assert_eq!(generation, 1, "coordinator should dispatch generation 1");
                assert_eq!((left, right), (1, 1));
            }
            CoordinatorAction::Wait => panic!("coordinator should dispatch the newer tip"),
            CoordinatorAction::Converged { anchor, .. } => {
                panic!("coordinator converged too early at {anchor:?}")
            }
        }

        state.record_reached(0, 1);
        state.record_reached(1, 1);
        state.record_tip_update(anchor(2), (2, 2));

        match state.next_action() {
            CoordinatorAction::Dispatch {
                generation,
                targets: (left, right),
            } => {
                assert_eq!(generation, 2, "coordinator should advance to generation 2");
                assert_eq!((left, right), (2, 2));
            }
            CoordinatorAction::Wait => panic!("coordinator should dispatch the pending tip"),
            CoordinatorAction::Converged { anchor, .. } => {
                panic!("coordinator should not converge with a pending tip: {anchor:?}")
            }
        }
    }

    #[test]
    fn tuple_state_sync_stops_updates_after_reached_until_regroup() {
        deterministic::Runner::default().start(|context| async move {
            let (mut tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(32).unwrap());
            let (fast_ready_tx, fast_ready) = oneshot::channel();
            let fast_update_count = Arc::new(AtomicUsize::new(0));

            let slow_source = ();
            let fast_source = FastSyncObserver {
                ready: fast_ready_tx,
                update_count: fast_update_count.clone(),
            };
            let sync = context.child("tuple_state_sync_algorithm").spawn(
                move |context| async move {
                    <(
                        Single<ObservedSlowSyncDb>,
                        Single<ObservedFastSyncDb>,
                    ) as StateSyncSet<
                        deterministic::Context,
                        ((), FastSyncObserver),
                    >>::sync(
                        context,
                        ((), ()),
                        (slow_source, fast_source),
                        anchor(0),
                        (0, 0),
                        tip_rx,
                        SyncEngineConfig {
                            fetch_batch_size: NonZeroU64::new(1).unwrap(),
                            apply_batch_size: NZU64!(1),
                            max_outstanding_requests: NZUsize!(1),
                        },
                    )
                    .await
                    .expect("tuple state sync should succeed")
                },
            );

            fast_ready.await.expect("the fast database should start");

            for target in 1..=16u64 {
                let _ = tip_tx.send(TipUpdate::new(anchor(target), (target, target))).await;
            }
            drop(tip_tx);

            let (synced, converged_anchor) = sync.await.expect("sync task should complete");
            let slow_target = synced.0.reader().read().await.unwrap().final_target;
            let fast_target = synced.1.reader().read().await.unwrap().final_target;

            assert_eq!(
                slow_target, fast_target,
                "all databases should finish on the same converged target set"
            );
            assert_eq!(
                converged_anchor.height.get(), slow_target,
                "returned anchor height should match the converged generation"
            );
            assert_eq!(
                fast_update_count.load(Ordering::SeqCst),
                1,
                "a reached database must not receive tip updates before regroup; only regroup retarget should be observed"
            );
        });
    }

    #[test]
    fn tuple_state_sync_allows_noop_database_while_other_catches_up() {
        deterministic::Runner::default().start(|context| async move {
            let (tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(4).unwrap());
            let (slow_release, slow_source) = oneshot::channel();
            let (fast_ready_tx, fast_ready) = oneshot::channel();
            let fast_update_count = Arc::new(AtomicUsize::new(0));
            let target = 7u64;

            let sync = context.child("tuple_state_sync_noop").spawn({
                let fast_source = FastSyncObserver {
                    ready: fast_ready_tx,
                    update_count: fast_update_count.clone(),
                };
                move |context| async move {
                    <(Single<SlowSyncDb>, Single<ObservedFastSyncDb>) as StateSyncSet<
                        deterministic::Context,
                        (oneshot::Receiver<()>, FastSyncObserver),
                    >>::sync(
                        context,
                        ((), ()),
                        (slow_source, fast_source),
                        anchor(target),
                        (target, target),
                        tip_rx,
                        SyncEngineConfig {
                            fetch_batch_size: NonZeroU64::new(1).unwrap(),
                            apply_batch_size: NZU64!(1),
                            max_outstanding_requests: NZUsize!(1),
                        },
                    )
                    .await
                    .expect("tuple state sync should succeed")
                }
            });

            fast_ready.await.expect("the fast database should start");

            drop(tip_tx);
            slow_release.send(()).unwrap();

            let (synced, converged_anchor) = sync.await.expect("sync task should complete");
            let slow_target = synced.0.reader().read().await.unwrap().final_target;
            let fast_target = synced.1.reader().read().await.unwrap().final_target;

            assert_eq!(slow_target, target);
            assert_eq!(fast_target, target);
            assert_eq!(converged_anchor, anchor(target));
            assert_eq!(
                fast_update_count.load(Ordering::SeqCst),
                0,
                "already-at-target database should not receive tip updates"
            );
        });
    }

    #[test]
    fn tuple_state_sync_regroup_completes_when_database_target_is_unchanged() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut tip_tx, tip_rx) = ring::channel(NonZeroUsize::new(4).unwrap());
            let (slow_release, slow_source) = oneshot::channel();
            let (fast_ready_tx, fast_ready) = oneshot::channel();
            let fast_update_count = Arc::new(AtomicUsize::new(0));

            let sync = context
                .child("tuple_state_sync_regroup_unchanged_target")
                .spawn({
                    let fast_source = FastSyncObserver {
                        ready: fast_ready_tx,
                        update_count: fast_update_count.clone(),
                    };
                    move |context| async move {
                        <(Single<SlowSyncDb>, Single<DistinctObservedFastSyncDb>) as StateSyncSet<
                            deterministic::Context,
                            (oneshot::Receiver<()>, FastSyncObserver),
                        >>::sync(
                            context,
                            ((), ()),
                            (slow_source, fast_source),
                            anchor(0),
                            (0, 7),
                            tip_rx,
                            SyncEngineConfig {
                                fetch_batch_size: NonZeroU64::new(1).unwrap(),
                                apply_batch_size: NZU64!(1),
                                max_outstanding_requests: NZUsize!(1),
                            },
                        )
                        .await
                        .expect("tuple state sync should succeed")
                    }
                });

            fast_ready.await.expect("the fast database should start");

            let (update, observed) = TipUpdate::with_observation(anchor(9), (9, 7));
            let _ = tip_tx.send(update).await;
            observed.await.expect("the coordinator records the tip");
            slow_release.send(()).unwrap();
            drop(tip_tx);

            let (synced, converged_anchor) = sync.await.expect("sync task should complete");
            let slow_target = synced.0.reader().read().await.unwrap().final_target;
            let fast_target = synced.1.reader().read().await.unwrap().final_target;

            assert_eq!(slow_target, 9);
            assert_eq!(fast_target, 7);
            assert_eq!(converged_anchor, anchor(9));
            assert_eq!(
                fast_update_count.load(Ordering::SeqCst),
                0,
                "the unchanged-target database should not receive duplicate target updates",
            );
        });
    }

    #[test]
    fn single_state_sync_records_tips_while_database_is_held() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut tips, tip_rx) = ring::channel(NZUsize!(4));
            let (release, release_rx) = oneshot::channel();
            let sync = <Single<SlowSyncDb> as StateSyncSet<_, _>>::sync(
                context.child("sync"),
                (),
                release_rx,
                anchor(0),
                0,
                tip_rx,
                SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
            );
            pin_mut!(sync);

            // The coordinator records every tip while the database takes no targets. A coordinator
            // that waited for target capacity would stop before recording the third.
            for target in [1, 2, 3] {
                let (update, mut observed) = TipUpdate::with_observation(anchor(target), target);
                tips.send(update).await.unwrap();
                assert!(sync.as_mut().now_or_never().is_none());
                assert_eq!((&mut observed).now_or_never(), Some(Ok(())));
            }

            // Once released, the database takes the newest target and the sync converges there.
            release.send(()).unwrap();
            let (database, converged) = sync.await.unwrap();
            assert_eq!(converged, anchor(3));
            assert_eq!(database.reader().read().await.unwrap().final_target, 3);
        });
    }

    #[test]
    fn reached_events_keep_the_newest_event_per_database() {
        deterministic::Runner::default().start(|context| async move {
            let (sender, mut receiver) =
                mailbox::new::<ReachedEvent>(context.child("reached_events"), NZUsize!(2));

            // Fill the ready queue, then overflow with events for both databases. Database 0's
            // newer overflow event replaces its older one.
            for (index, generation) in [(0, 0), (1, 0), (0, 1), (1, 1), (0, 2)] {
                assert!(
                    sender
                        .enqueue(ReachedEvent { index, generation })
                        .accepted()
                );
            }
            drop(sender);

            // The ready events arrive first, then each database's newest overflow event.
            let mut received = Vec::new();
            while let Some(ReachedEvent { index, generation }) = receiver.recv().await {
                received.push((index, generation));
            }
            assert_eq!(received, [(0, 0), (1, 0), (1, 1), (0, 2)]);
        });
    }

    /// Gates for [`LaggingReportSyncDb`]: `started` resolves once the database is syncing, and each
    /// message on `report` makes it adopt the newest queued target and report every target it reached.
    struct ReportGates {
        started: oneshot::Sender<()>,
        report: mpsc::Receiver<()>,
    }

    /// Adopts targets and reports them only when told to, so the coordinator can queue several
    /// targets before one is taken and can replace a reported target before the report arrives.
    struct LaggingReportSyncDb {
        final_target: u64,
    }

    impl<E: Send> ManagedDb<E> for LaggingReportSyncDb {
        test_batches!();
        type Error = Infallible;
        type Config = ();
        type SyncTarget = u64;
        unit_snapshot!();

        fn initial_sync_target() -> Self::SyncTarget {
            unreachable!("LaggingReportSyncDb is only constructed through state sync in tests")
        }

        async fn init(
            _context: E,
            _config: Self::Config,
            _expected: Option<Self::SyncTarget>,
        ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
            unreachable!("LaggingReportSyncDb is only constructed through state sync in tests")
        }

        ready_apply!();

        fn sync_target(&self) -> Self::SyncTarget {
            self.final_target
        }
    }

    impl<E: Send> StateSyncDb<E, ReportGates> for LaggingReportSyncDb {
        type SyncError = Infallible;

        async fn sync_db(
            _context: E,
            _config: Self::Config,
            gates: ReportGates,
            target: Self::SyncTarget,
            mut tip_updates: ring::Receiver<Self::SyncTarget>,
            finish: Option<mpsc::Receiver<()>>,
            reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            let ReportGates {
                started,
                mut report,
            } = gates;
            let mut finish = finish.expect("state sync passes a finish channel");
            let reached_target = reached_target.expect("state sync passes a report channel");
            let mut current = target;

            // Every target reached and not yet reported, in the order reached.
            let mut unreported = vec![target];
            let _ = started.send(());
            loop {
                select! {
                    // Like the engine, a requested finish completes at the current target without
                    // adopting a queued update.
                    _ = finish.recv() => break,
                    trigger = report.recv() => {
                        if trigger.is_none() {
                            break;
                        }
                        while let Ok(update) = tip_updates.try_recv() {
                            if update > current {
                                current = update;
                                unreported.push(update);
                            }
                        }
                        for reached in unreported.drain(..) {
                            let _ = reached_target.send_lossy(reached);
                        }
                    },
                }
            }
            Ok(Self {
                final_target: current,
            })
        }
    }

    /// Starts a single-database sync of [`LaggingReportSyncDb`] and returns once it is running, so
    /// the coordinator is parked before the test sends anything.
    async fn start_lagging_sync(
        context: deterministic::Context,
        tip_rx: ring::Receiver<TipUpdate<sha256::Digest, u64>>,
        report: mpsc::Receiver<()>,
    ) -> Handle<(Single<LaggingReportSyncDb>, Anchor<sha256::Digest>)> {
        let (started_tx, started_rx) = oneshot::channel();
        let sync = context.child("sync").spawn(move |context| async move {
            <Single<LaggingReportSyncDb> as StateSyncSet<_, _>>::sync(
                context,
                (),
                ReportGates {
                    started: started_tx,
                    report,
                },
                anchor(0),
                0,
                tip_rx,
                SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
            )
            .await
            .expect("single state sync should succeed")
        });
        started_rx.await.expect("sync should start");
        sync
    }

    /// Sends a burst of tips without yielding, then waits until the coordinator has recorded the
    /// last one, which it dispatches in the same step.
    async fn send_tip_burst(
        tip_tx: &ring::Sender<TipUpdate<sha256::Digest, u64>>,
        heights: RangeInclusive<u64>,
    ) {
        let mut observed = None;
        for height in heights {
            let (update, observed_rx) = TipUpdate::with_observation(anchor(height), height);
            assert!(tip_tx.send_lossy(update));
            observed = Some(observed_rx);
        }
        observed
            .expect("a burst holds at least one tip")
            .await
            .expect("the coordinator records the last tip of a burst");
    }

    #[test]
    fn single_state_sync_converges_with_late_reports_after_evicted_targets() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (tip_tx, tip_rx) = ring::channel(NZUsize!(2));
            let (report_tx, report_rx) = mpsc::channel(1);
            let sync = start_lagging_sync(context, tip_rx, report_rx).await;

            // Each burst overflows the two-slot tip ring, and the two dispatches overflow the
            // one-slot target ring before the database takes a target.
            send_tip_burst(&tip_tx, 1..=3).await;
            send_tip_burst(&tip_tx, 4..=6).await;

            // A third burst and a report request are queued without yielding, and the fourth burst
            // joins them before the coordinator runs, so it evicts the third. The coordinator reads
            // the report of its current target first but adopts the queued tips before checking
            // for a finish, so the sync continues to the newest target.
            for height in 7..=9u64 {
                assert!(tip_tx.send_lossy(TipUpdate::new(anchor(height), height)));
            }
            report_tx.try_send(()).unwrap();
            send_tip_burst(&tip_tx, 10..=12).await;

            // The database adopts the newest target and reports it, which finishes the sync there.
            report_tx.try_send(()).unwrap();
            drop(tip_tx);
            let (database, converged) = sync.await.expect("sync task should complete");
            assert_eq!(database.reader().read().await.unwrap().final_target, 12);
            assert_eq!(converged, anchor(12));
        });
    }

    #[test]
    fn single_state_sync_adopts_queued_tip_before_finishing() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (tip_tx, tip_rx) = ring::channel(NZUsize!(1));
            let (report_tx, report_rx) = mpsc::channel(1);
            let sync = start_lagging_sync(context, tip_rx, report_rx).await;

            // A report of the initial target and a newer tip reach the coordinator in the same
            // step. The report matches the target it last sent, but the queued tip is adopted
            // first, so the sync must not finish.
            let (update, observed) = TipUpdate::with_observation(anchor(1), 1);
            assert!(tip_tx.send_lossy(update));
            drop(tip_tx);
            report_tx.try_send(()).unwrap();
            observed
                .await
                .expect("the coordinator records the queued tip instead of finishing");

            // The database takes the tip's target and reports it, which finishes the sync there.
            report_tx.try_send(()).unwrap();
            let (database, converged) = sync.await.expect("sync task should complete");
            assert_eq!(database.reader().read().await.unwrap().final_target, 1);
            assert_eq!(converged, anchor(1));
        });
    }

    #[test]
    fn tuple_state_sync_converges_after_evicted_targets() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (tip_tx, tip_rx) = ring::channel(NZUsize!(4));
            let (slow_release, slow_source) = oneshot::channel();
            let (fast_ready_tx, fast_ready) = oneshot::channel();
            let fast_update_count = Arc::new(AtomicUsize::new(0));

            let sync = context.child("sync").spawn({
                let fast_source = FastSyncObserver {
                    ready: fast_ready_tx,
                    update_count: fast_update_count.clone(),
                };
                move |context| async move {
                    <(Single<SlowSyncDb>, Single<ObservedFastSyncDb>) as StateSyncSet<
                        deterministic::Context,
                        (oneshot::Receiver<()>, FastSyncObserver),
                    >>::sync(
                        context,
                        ((), ()),
                        (slow_source, fast_source),
                        anchor(0),
                        (0, 0),
                        tip_rx,
                        SyncEngineConfig {
                            fetch_batch_size: NZU64!(1),
                            apply_batch_size: NZU64!(1),
                            max_outstanding_requests: NZUsize!(1),
                        },
                    )
                    .await
                    .expect("tuple state sync should succeed")
                }
            });

            // The fast database reaches the initial target at once and freezes there.
            fast_ready.await.expect("the fast database should start");

            // Each tip is recorded and dispatched as its own generation while the slow database
            // takes no targets, so its one-slot target ring keeps only the newest target.
            for target in 1..=3u64 {
                let (update, observed) =
                    TipUpdate::with_observation(anchor(target), (target, target));
                assert!(tip_tx.send_lossy(update));
                observed.await.unwrap();
            }
            drop(tip_tx);

            // Once released, the slow database takes only the newest target. The frozen database
            // is regrouped to it once, and the set converges at the newest generation.
            slow_release.send(()).unwrap();
            let (synced, converged_anchor) = sync.await.expect("sync task should complete");
            assert_eq!(synced.0.reader().read().await.unwrap().final_target, 3);
            assert_eq!(synced.1.reader().read().await.unwrap().final_target, 3);
            assert_eq!(converged_anchor, anchor(3));
            assert_eq!(
                fast_update_count.load(Ordering::SeqCst),
                1,
                "the reached database is retargeted once, at regroup"
            );
        });
    }

    #[test]
    fn generation_drain_reports_only_the_newest_assignment() {
        deterministic::Runner::default().start(|context| async move {
            let (sender, mut receiver) =
                mailbox::new::<ReachedEvent>(context.child("reached_events"), NZUsize!(2));

            // Two assignments arrive before the forwarder reads them, so the one-slot ring keeps
            // only the newest, whose target the database has already reached.
            let (generation_tx, generation_rx) = ring::channel(NZUsize!(1));
            assert!(generation_tx.send_lossy((1, 1u64)));
            assert!(generation_tx.send_lossy((2, 2u64)));
            let mut generation_rx = Some(generation_rx);
            let mut current_generation = 0;
            let mut current_target = 0u64;
            let mut last_reported_generation = None;
            drain_generation_updates(
                &mut generation_rx,
                &mut current_generation,
                &mut current_target,
                &Some(2u64),
                &mut last_reported_generation,
                &sender,
                7,
            );

            // The skipped assignment is never reported; the newest one is reported once.
            assert_eq!((current_generation, current_target), (2, 2));
            assert_eq!(last_reported_generation, Some(2));
            let ReachedEvent { index, generation } = receiver.recv().await.unwrap();
            assert_eq!((index, generation), (7, 2));
            assert!(matches!(
                receiver.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Empty)
            ));
        });
    }

    #[test]
    fn tuple_state_sync_ignores_stale_reached_after_forwarded_tip() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (tip_tx, tip_rx) = ring::channel(NZUsize!(4));
            let (fast_ready_tx, fast_ready) = oneshot::channel();
            let fast_update_count = Arc::new(AtomicUsize::new(0));

            let sync = context.child("sync").spawn({
                let fast_source = FastSyncObserver {
                    ready: fast_ready_tx,
                    update_count: fast_update_count.clone(),
                };
                move |context| async move {
                    <(Single<StaleReachedSyncDb>, Single<ObservedFastSyncDb>) as StateSyncSet<
                        deterministic::Context,
                        ((), FastSyncObserver),
                    >>::sync(
                        context,
                        ((), ()),
                        ((), fast_source),
                        anchor(0),
                        (0, 0),
                        tip_rx,
                        SyncEngineConfig {
                            fetch_batch_size: NZU64!(1),
                            apply_batch_size: NZU64!(1),
                            max_outstanding_requests: NZUsize!(1),
                        },
                    )
                    .await
                    .expect("tuple state sync should succeed")
                }
            });

            // The stale database reports the initial target only after it takes the forwarded
            // tip, then holds at the initial target longer than a regroup takes. A forwarder that
            // accepted the stale report would converge the set and finish it at mismatched
            // targets.
            fast_ready.await.expect("the fast database should start");
            assert!(tip_tx.send_lossy(TipUpdate::new(anchor(1), (1, 1))));
            drop(tip_tx);

            let (synced, converged) = sync.await.expect("sync task should complete");
            assert_eq!(synced.0.reader().read().await.unwrap().final_target, 1);
            assert_eq!(synced.1.reader().read().await.unwrap().final_target, 1);
            assert_eq!(converged, anchor(1));
            assert_eq!(
                fast_update_count.load(Ordering::SeqCst),
                1,
                "the reached database is retargeted once, at regroup"
            );
        });
    }
}
