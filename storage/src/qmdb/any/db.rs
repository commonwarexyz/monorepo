//! A shared, generic implementation of the _Any_ QMDB.
//!
//! The impl blocks in this file define shared functionality across all Any QMDB variants.

use super::operation::{Operation, update::Update};
use crate::{
    Context,
    index::Unordered as UnorderedIndex,
    journal::{
        authenticated,
        contiguous::{Contiguous, Mutable},
    },
    merkle::{Family, Location, Proof},
    qmdb::{Error, bitmap::Candidates as _, chain::Commitment, metrics::Metrics},
};
use commonware_codec::{Codec, CodecShared};
use commonware_cryptography::Hasher;
use commonware_macros::boxed;
use commonware_parallel::Strategy;
use commonware_runtime::{Handle, Spawner};
use commonware_utils::{bitmap, sync::Mutex};
use core::{
    borrow::Borrow,
    future::Future,
    num::{NonZeroU64, NonZeroUsize},
    task::Poll,
};
use futures::future::BoxFuture;
use std::sync::Arc;

/// Runs best-effort warming tasks (see the floor prefetch armed by [`Db::apply_batch`]). Built
/// at init, where the runtime's spawner is available.
///
/// Warming tasks are supervised children of the captured context. If the task that owned
/// that context exits, later spawns are silent no-ops (mandatory supervision aborts the
/// subtree); [`Db::set_floor_prefetch_context`] re-arms under a live context.
///
/// Dropping the spawner drops any running or stashed warming future before returning, so the
/// blob handles those futures hold are released by the time the database is dropped.
pub(crate) struct WarmSpawner {
    state: Arc<Mutex<WarmState>>,
    spawn: Box<dyn Fn(Arc<Mutex<WarmState>>) -> Handle<()> + Send + Sync>,
}

/// Coalesced single-flight state for the warming task.
struct WarmState {
    /// A warming pass is running.
    running: bool,
    /// The newest stashed request, drained by the running pass.
    pending: Option<BoxFuture<'static, ()>>,
    /// The request the running pass is driving. It is polled only under this lock, so the
    /// spawner's drop can take and drop it between polls.
    current: Option<BoxFuture<'static, ()>>,
    /// The running pass's task, aborted when the spawner is dropped.
    task: Option<Handle<()>>,
    /// The spawner was dropped: no further requests are accepted or driven.
    closed: bool,
}

impl WarmSpawner {
    /// Run `fut` on the warming task, coalescing with any request already stashed.
    pub(crate) fn submit(&self, fut: BoxFuture<'static, ()>) {
        // Stash the newest request and claim the runner slot in one critical section.
        {
            let mut state = self.state.lock();
            if state.closed {
                return;
            }
            state.pending = Some(fut);
            if state.running {
                return;
            }
            state.running = true;
        }
        let task = (self.spawn)(Arc::clone(&self.state));
        self.state.lock().task = Some(task);
    }
}

impl Drop for WarmSpawner {
    fn drop(&mut self) {
        let (current, pending, task) = {
            let mut state = self.state.lock();
            state.closed = true;
            (
                state.current.take(),
                state.pending.take(),
                state.task.take(),
            )
        };
        if let Some(task) = task {
            task.abort();
        }
        drop(current);
        drop(pending);
    }
}

/// Build a [`WarmSpawner`] whose tasks are supervised children of `context`.
///
/// At most one warming pass runs at a time. The newest request stashed while a pass runs
/// is coalesced: the running task drains it next, so a window that advanced past the
/// active pass is still warmed rather than dropped. Requests stashed while a pass is
/// aborted mid-flight are picked up by the next arm.
pub(crate) fn warm_spawner<E: Spawner>(context: E) -> WarmSpawner {
    /// Marks the pass not-running if it is aborted mid-flight. Disarmed on voluntary
    /// release, so a successor's claim is never erased by this guard's drop.
    struct InFlight(Option<Arc<Mutex<WarmState>>>);
    impl InFlight {
        fn disarm(&mut self) {
            self.0 = None;
        }
    }
    impl Drop for InFlight {
        fn drop(&mut self) {
            if let Some(state) = self.0.take() {
                state.lock().running = false;
            }
        }
    }

    let state = Arc::new(Mutex::new(WarmState {
        running: false,
        pending: None,
        current: None,
        task: None,
        closed: false,
    }));
    let spawn = move |state: Arc<Mutex<WarmState>>| {
        let mut guard = InFlight(Some(Arc::clone(&state)));
        context.child("warm").spawn(move |_| async move {
            loop {
                // Take the next request or release the slot, atomically: a stash landing
                // after the release claims the slot itself.
                {
                    let mut state = state.lock();
                    if state.closed {
                        return;
                    }
                    let Some(next) = state.pending.take() else {
                        state.running = false;
                        guard.disarm();
                        return;
                    };
                    state.current = Some(next);
                }

                // Drive the request under the lock, so a concurrent drop of the spawner
                // waits out at most one poll before taking it.
                futures::future::poll_fn(|cx| {
                    let mut state = state.lock();
                    let Some(current) = state.current.as_mut() else {
                        return Poll::Ready(());
                    };
                    let result = current.as_mut().poll(cx);
                    if result.is_ready() {
                        state.current = None;
                    }
                    result
                })
                .await;
            }
        })
    };
    WarmSpawner {
        state,
        spawn: Box::new(spawn),
    }
}

/// One shard's output from the fused [`Db::get_many_map`] path: mapped results for the shard's
/// keys plus `(global key index, position)` pairs for page-cache misses.
type ShardReads<T> = (Vec<Option<T>>, Vec<(usize, u64)>);

/// Whether two `(key index, position)` candidates share a position.
const fn same_position(a: &(usize, u64), b: &(usize, u64)) -> bool {
    a.1 == b.1
}

/// Collapse position-sorted `(key index, position)` candidates into deduplicated positions.
fn dedup_positions(candidates: &[(usize, u64)]) -> Vec<u64> {
    let mut positions = Vec::with_capacity(candidates.len());
    positions.extend(candidates.chunk_by(same_position).map(|group| group[0].1));
    positions
}

/// Match the operations read for the deduplicated positions of position-sorted
/// `(key index, position)` candidates back to those candidates, filling each unresolved key
/// slot whose operation carries its exact key. `ops` yields one slot per deduplicated
/// position, in order: the operation read there, or `None` when the page cache could not
/// serve it, which is reported to `on_miss` with each candidate's key index and position.
fn match_read_ops<F: Family, U: Update, T>(
    keys: &[impl Borrow<U::Key>],
    candidates: &[(usize, u64)],
    ops: impl Iterator<Item = Option<Operation<F, U>>>,
    map: &impl Fn(U, Location<F>) -> T,
    results: &mut [Option<T>],
    mut on_miss: impl FnMut(usize, u64),
) {
    for (group, op) in candidates.chunk_by(same_position).zip(ops) {
        let pos = group[0].1;
        let Some(op) = op else {
            for &(key_idx, _) in group {
                on_miss(key_idx, pos);
            }
            continue;
        };
        let Operation::Update(data) = op else {
            unreachable!("location does not reference update operation. loc={pos}");
        };

        // The candidates sharing this position match the update only for repeated input
        // keys. Defer each match so every slot but the last takes a clone and the last
        // takes the update itself.
        let loc = Location::new(pos);
        let mut pending = None;
        for &(key_idx, _) in group {
            if results[key_idx].is_some() || data.key() != keys[key_idx].borrow() {
                continue;
            }
            if let Some(prev) = pending.replace(key_idx) {
                results[prev] = Some(map(data.clone(), loc));
            }
        }
        if let Some(last) = pending {
            results[last] = Some(map(data, loc));
        }
    }
}

/// Batch read `keys`, which must not be empty, through `index` and `reader`, mapping each
/// matched update through `map` along with the location it was read from. A key repeated in
/// `keys` receives a clone of its update in every slot but the last.
///
/// Positions the page cache holds are served without awaiting, split across `strategy` when the
/// batch is large enough. One batched read then serves the rest.
pub(crate) async fn read_many_map<F, R, I, U, S, T>(
    index: &I,
    reader: &R,
    strategy: &S,
    keys: &[impl Borrow<U::Key> + Sync],
    map: impl Fn(U, Location<F>) -> T + Send + Sync,
) -> Result<Vec<Option<T>>, crate::journal::Error>
where
    F: Family,
    R: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    U: Update,
    S: Strategy,
    T: Send,
{
    // One fused pass resolves everything the page cache can serve: probe the index, sort
    // candidate locations, read cached operations, and match them back to keys, collecting
    // misses. The strategy policy decides per batch size whether the pass runs on the
    // calling thread or sharded across the pool.
    let (mut results, mut misses) =
        strategy.run_batches(keys.len(), NonZeroUsize::MIN, 1, |batches| {
            let mut shards = batches
                .map_collect_vec(
                    |ranges| ranges,
                    |range| resolve_cached(index, reader, &keys[range.clone()], &map, range.start),
                )
                .into_iter();

            // The first shard's vectors are kept and the rest appended, so a whole-input
            // run moves nothing and a split run reserves the results buffer once.
            let (mut results, mut misses) = shards
                .next()
                .expect("run_batches must supply a batch for nonempty keys");
            results.reserve(keys.len() - results.len());
            for (shard_results, shard_misses) in shards {
                results.extend(shard_results);
                misses.extend(shard_misses);
            }
            (results, misses)
        });
    if misses.is_empty() {
        return Ok(results);
    }

    // Shard probes have already served their hits. One batched read serves the remaining
    // candidates, reading each distinct missed position once.
    misses.sort_unstable_by_key(|&(_, pos)| pos);
    let positions = dedup_positions(&misses);
    let ops = reader.read_many(&positions).await?;
    assert_eq!(
        ops.len(),
        positions.len(),
        "read_many returns one operation per position"
    );
    match_read_ops(
        keys,
        &misses,
        ops.into_iter().map(Some),
        &map,
        &mut results,
        |_, pos| unreachable!("read_many returns one operation per position, pos={pos}"),
    );
    Ok(results)
}

/// Probe the index for `keys`, serve page-cache hits synchronously, and match them back to
/// keys. Returns per-key results plus `(base + key index, position)` pairs for positions
/// the cache could not serve. A miss is recorded even when its key already resolved so the
/// fallback read still validates the position.
fn resolve_cached<F, R, I, U, T>(
    index: &I,
    reader: &R,
    keys: &[impl Borrow<U::Key>],
    map: &(impl Fn(U, Location<F>) -> T + Send + Sync),
    base: usize,
) -> ShardReads<T>
where
    F: Family,
    R: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    U: Update,
    T: Send,
{
    // Probe the in-memory index with the bytes a write indexes each key by. Each key may map
    // to multiple locations due to hash collisions.
    let mut candidates: Vec<(usize, u64)> = Vec::with_capacity(keys.len());
    index.get_many(keys.iter().map(Borrow::borrow), |key_idx, &loc| {
        candidates.push((key_idx, *loc))
    });

    // Sort by position and deduplicate for the batched cache read.
    candidates.sort_unstable_by_key(|&(_, pos)| pos);
    let positions = dedup_positions(&candidates);

    let served = reader.try_read_many_sync(&positions);
    assert_eq!(
        served.len(),
        positions.len(),
        "try_read_many_sync returns one slot per position"
    );
    let mut results: Vec<Option<T>> = (0..keys.len()).map(|_| None).collect();
    let mut misses: Vec<(usize, u64)> = Vec::new();
    match_read_ops(
        keys,
        &candidates,
        served.into_iter(),
        map,
        &mut results,
        |key_idx, pos| misses.push((base + key_idx, pos)),
    );
    (results, misses)
}

/// Type alias for the authenticated journal used by [Db].
pub(crate) type AuthenticatedLog<F, E, C, H, S> = authenticated::Journal<F, E, C, H, S>;

/// An "Any" QMDB implementation generic over ordered/unordered keys and variable/fixed values.
/// Consider using one of the following specialized variants instead, which may be more ergonomic:
/// - [crate::qmdb::any::ordered::fixed::Db]
/// - [crate::qmdb::any::ordered::variable::Db]
/// - [crate::qmdb::any::unordered::fixed::Db]
/// - [crate::qmdb::any::unordered::variable::Db]
///
/// `N` is the activity bitmap's chunk size in bytes. Leave it at its default. A database can
/// only be opened with that chunk size.
pub struct Db<
    F: Family,
    E: Context,
    C: Contiguous<Item: CodecShared>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: Send + Sync,
    S: Strategy,
    const N: usize = { crate::qmdb::any::BITMAP_CHUNK_BYTES },
> {
    /// A (pruned) log of all operations in order of their application. The index of each
    /// operation in the log is called its _location_, which is a stable identifier.
    ///
    /// # Invariants
    ///
    /// - The log is never pruned beyond the inactivity floor.
    /// - There is always at least one commit operation in the log.
    pub(crate) log: AuthenticatedLog<F, E, C, H, S>,

    /// Cached operations root for this database.
    pub(crate) root: H::Digest,

    /// A location before which all operations are "inactive" (that is, operations before this point
    /// are over keys that have been updated by some operation at or after this point).
    pub(crate) inactivity_floor_loc: Location<F>,

    /// An index of all currently active operations in the form of a map from each key to the
    /// location in the log containing its most recent update.
    ///
    /// # Invariant
    ///
    /// - Only references `Operation::Update`s.
    pub(crate) index: I,

    /// The number of active keys in the index.
    pub(crate) active_keys: usize,

    /// Spawns detached best-effort work armed by [`Self::apply_batch`] (floor prefetch).
    pub(crate) floor_prefetch_spawn: WarmSpawner,

    /// Adaptive floor-prefetch window: an EWMA of the per-batch inactivity-floor advance,
    /// in operations. Zero until the first advance is observed.
    pub(crate) floor_prefetch_target: u64,

    /// Activity bitmap over the applied operations. Rebuilt from the journal on init and never
    /// persisted. The floor walk draws its candidates below the database's size from its set
    /// bits. When wrapped by `current::Db`, it also supplies grafted-tree leaves and proofs.
    ///
    /// # Invariants
    ///
    /// - `bitmap.len() == log.size()`.
    /// - For every unpruned location `i`, `bitmap[i] == 1` if and only if `index` maps a
    ///   key to `i` or `i` is the last commit.
    pub(crate) bitmap: bitmap::Prunable<N>,

    /// Metrics for this database.
    pub(crate) metrics: Metrics<E>,

    /// Marker for the update type parameter.
    pub(crate) _update: core::marker::PhantomData<U>,
}

impl<F, E, C, I, H, U, const N: usize, S> std::fmt::Debug for Db<F, E, C, I, H, U, S, N>
where
    F: Family,
    E: Context,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: Update,
    S: Strategy,
    Operation<F, U>: Codec,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db")
            .field("bounds", &self.bounds())
            .field("inactivity_floor", &self.inactivity_floor())
            .finish_non_exhaustive()
    }
}

// Shared read-only functionality.
impl<F, E, C, I, H, U, const N: usize, S> Db<F, E, C, I, H, U, S, N>
where
    F: Family,
    E: Context,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: Update,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// Return the inactivity floor location. This is the location before which all operations are
    /// known to be inactive. Operations before this point can be safely pruned.
    pub const fn inactivity_floor(&self) -> Location<F> {
        self.inactivity_floor_loc
    }

    /// Return the most recent location from which this database can safely be synced, and the
    /// upper bound on [`Self::prune`]'s `loc`. For `any`, this equals the inactivity floor.
    pub const fn sync_boundary(&self) -> Location<F> {
        self.inactivity_floor_loc
    }

    /// Whether the index currently has no active keys.
    pub const fn is_empty(&self) -> bool {
        self.active_keys == 0
    }

    /// Get the metadata associated with the last commit.
    pub async fn get_metadata(&self) -> Result<Option<U::Value>, crate::qmdb::Error<F>> {
        // The log always ends with a commit operation.
        match self.log.read(*self.log.size() - 1).await? {
            Operation::Commit(metadata, _) => Ok(metadata),
            _ => unreachable!("last commit is not a Commit operation"),
        }
    }

    /// Return the canonical QMDB operations root.
    pub const fn root(&self) -> H::Digest {
        self.root
    }

    /// The [`Commitment`] for the database's current state.
    pub(crate) fn commitment(&self) -> Commitment<F, H::Digest> {
        Commitment {
            size: self.log.size(),
            root: self.root,
        }
    }

    /// Return a reference to the merkleization strategy.
    pub const fn strategy(&self) -> &S {
        self.log.strategy()
    }

    /// Get the value of `key` in the db, or None if it has no value.
    pub async fn get(&self, key: &U::Key) -> Result<Option<U::Value>, crate::qmdb::Error<F>> {
        let _timer = self.metrics.get_timer();
        self.metrics.get_calls.inc();
        self.metrics.lookups_requested.inc();

        let update = self.get_with_loc(key).await?;
        Ok(update.map(|(update, _)| update.into_value()))
    }

    /// Returns the update for `key` and its location, or None if the key is not active.
    // Explicit Send avoids the borrowed-iterator inference limitation (rust-lang/rust#100013).
    #[allow(clippy::manual_async_fn, clippy::type_complexity)]
    pub(crate) fn get_with_loc(
        &self,
        key: &U::Key,
    ) -> impl Future<Output = Result<Option<(U, Location<F>)>, crate::qmdb::Error<F>>> + Send {
        async move {
            // Translated keys can collide, so read candidates until the full key matches.
            for loc in self.index.get(key.as_ref()).copied() {
                let update = self.read_update(loc).await?;
                if update.key() == key {
                    return Ok(Some((update, loc)));
                }
            }

            Ok(None)
        }
    }

    /// Reads the update at `loc`, which must hold one, as every index location does.
    pub(crate) async fn read_update(&self, loc: Location<F>) -> Result<U, crate::qmdb::Error<F>> {
        match self.log.read(*loc).await? {
            Operation::Update(update) => Ok(update),
            _ => unreachable!("location does not reference update operation. loc={loc}"),
        }
    }

    /// Batch read multiple keys.
    ///
    /// Returns results in the same order as the input keys.
    pub async fn get_many(
        &self,
        keys: &[impl Borrow<U::Key> + Sync],
    ) -> Result<Vec<Option<U::Value>>, crate::qmdb::Error<F>> {
        self.get_many_map(keys, |data, _| data.into_value()).await
    }

    /// Return a future that reads the storage holding the applied operations of `keys` into
    /// the page cache, so later reads of those keys can avoid storage I/O.
    ///
    /// The keys are looked up in the index before this returns, and every operation the index
    /// holds for a key's translated key is read. Keys absent from the index are skipped, but an
    /// absent key whose translated key collides with an indexed key's causes that key's
    /// operations to be read. Unapplied batches are ignored.
    ///
    /// Only the keys' own operations are read. The neighbor an ordered index reads when a key is
    /// created or deleted is not, and [Self::prefetch_floor] warms the operations read by raising
    /// the inactivity floor.
    ///
    /// The future does not borrow the database, so it can run alongside any database operation,
    /// and it can be dropped at any point. Prefetching is best effort. Failures are logged.
    /// A prefetch may hold backing blobs open before it is first polled. Finish or drop
    /// outstanding prefetches before reopening the same database.
    ///
    /// With the built-in [fixed](crate::journal::contiguous::fixed) and
    /// [variable](crate::journal::contiguous::variable) journals, each call to `prefetch`,
    /// `prefetch_floor`, or `prefetch_neighbors` gets its own page budget, even for the same
    /// block. Warmed pages are not pinned. Together the calls can warm more pages than Main
    /// holds, evicting each other's pages before they are read and potentially costing more
    /// reads than skipping prefetch.
    /// Warmed pages can also displace Main residents not read since the eviction sweep last
    /// passed them, so prefetching many cold keys evicts the existing working set faster than
    /// reading them on demand would.
    pub fn prefetch<Q: Borrow<U::Key>>(
        &self,
        keys: &[Q],
    ) -> impl Future<Output = ()> + Send + 'static + use<F, E, C, I, H, U, N, S, Q> {
        let mut positions = Vec::with_capacity(keys.len());
        self.index
            .get_many(keys.iter().map(Borrow::borrow), |_, &loc| {
                positions.push(*loc)
            });
        positions.sort_unstable();
        positions.dedup();
        self.log.prefetch(&positions)
    }

    /// Return a future that reads the first `candidates` active operations at or above the
    /// inactivity floor into the page cache, so a later batch can raise the floor without
    /// storage I/O.
    ///
    /// A batch raises the floor by reading active operations in location order from the floor of
    /// the state it builds on, up to the `entries` of its policy's
    /// [Limits](crate::qmdb::floor::Limits). It passes the operations its own writes supersede
    /// without counting them, so its walk spans at most its entries plus the keys it updates or
    /// deletes. The next batch continues where that one stopped, so warming that span for a batch
    /// and for the batch after it covers both. Otherwise behaves like [Self::prefetch].
    pub fn prefetch_floor(
        &self,
        candidates: usize,
    ) -> impl Future<Output = ()> + Send + 'static + use<F, E, C, I, H, U, N, S> {
        let candidates = candidates.min(self.active_keys);
        let mut locations = Vec::with_capacity(candidates);
        (&self.bitmap).fill(
            self.inactivity_floor_loc,
            *self.log.size(),
            candidates,
            &mut locations,
        );
        let positions: Vec<u64> = locations.iter().map(|loc| **loc).collect();
        self.log.prefetch(&positions)
    }

    /// Like [`Self::get_many`] but maps each matched update through `map`, which takes the
    /// update by value along with the committed location it was read from. A key repeated in
    /// `keys` receives a clone of its update in every slot but the last.
    pub(crate) async fn get_many_map<T: Send>(
        &self,
        keys: &[impl Borrow<U::Key> + Sync],
        map: impl Fn(U, Location<F>) -> T + Send + Sync,
    ) -> Result<Vec<Option<T>>, crate::qmdb::Error<F>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }

        let _timer = self.metrics.get_many_timer();
        self.metrics.get_many_calls.inc();
        self.metrics.lookups_requested.inc_by(keys.len() as u64);

        Ok(read_many_map(&self.index, &self.log, self.strategy(), keys, map).await?)
    }

    /// Return the retained operation range `[start, end)`.
    pub fn bounds(&self) -> std::ops::Range<Location<F>> {
        let bounds = self.log.bounds();
        Location::new(bounds.start)..Location::new(bounds.end)
    }

    /// Update state gauges from the current database state.
    pub(crate) fn update_metrics(&self) {
        let bounds = self.log.bounds();
        self.metrics.update(
            bounds.end,
            bounds.start,
            *self.inactivity_floor_loc,
            bounds.end - 1,
        );
    }

    /// Return the pinned Merkle nodes for a lower operation boundary of `loc`.
    pub async fn pinned_nodes_at(
        &self,
        loc: Location<F>,
    ) -> Result<Vec<H::Digest>, crate::qmdb::Error<F>> {
        self.log.pinned_nodes_at(loc).await.map_err(Into::into)
    }
}

// Functionality requiring a mutable journal.
impl<F, E, C, I, H, U, const N: usize, S> Db<F, E, C, I, H, U, S, N>
where
    F: Family,
    E: Context,
    C: Mutable<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: Update,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// Prune the bitmap to `prune_loc`, rounded down to a chunk boundary. Skips the
    /// inactivity-floor check.
    pub(crate) fn prune_bitmap(&mut self, prune_loc: Location<F>) {
        self.bitmap.prune_to_bit(*prune_loc);
    }

    /// Prune the operations log to `prune_loc`. Does not touch the bitmap.
    ///
    /// # Errors
    ///
    /// - Returns [crate::qmdb::Error::PruneBeyondMinRequired] if `prune_loc` > inactivity floor.
    /// - Returns [`crate::merkle::Error::LocationOverflow`] if `prune_loc` > [`crate::merkle::Family::MAX_LEAVES`].
    #[boxed]
    pub(crate) async fn prune_log(mut self, prune_loc: Location<F>) -> Result<Self, Error<F>> {
        if prune_loc > self.inactivity_floor_loc {
            return Err(crate::qmdb::Error::PruneBeyondMinRequired(
                prune_loc,
                self.inactivity_floor_loc,
            ));
        }

        (self.log, _) = self.log.prune(prune_loc).await?;
        Ok(self)
    }

    /// Prune historical operations prior to `prune_loc`. This does not affect the db's root or
    /// index.
    ///
    /// The retained start in [`Self::bounds`] can remain below `prune_loc`.
    ///
    /// `prune` requires no prior commit. After a crash, the database remains recoverable;
    /// uncommitted operations are not guaranteed to survive.
    #[tracing::instrument(
        name = "qmdb.any.db.prune",
        level = "info",
        skip_all,
        fields(
            requested_loc = *prune_loc,
            inactivity_floor = *self.inactivity_floor_loc,
        ),
    )]
    #[boxed]
    pub async fn prune(self, prune_loc: Location<F>) -> Result<Self, crate::qmdb::Error<F>> {
        let _timer = self.metrics.prune_timer();
        self.metrics.prune_calls.inc();
        let mut db = self.prune_log(prune_loc).await?;
        db.prune_bitmap(prune_loc);
        db.update_metrics();
        Ok(db)
    }

    /// Returns a historical proof for `historical_size` operations, anchored at `start_loc`
    /// and bounded by `max_ops`.
    ///
    /// # Contract
    ///
    /// `historical_size` must be a commit-boundary size: the operation at `historical_size - 1`
    /// must itself be a commit op declaring the governing inactivity floor.
    ///
    /// # Errors
    ///
    /// - [`Error::NotCommitBoundary`] if `historical_size` is zero or its last operation is
    ///   retained and is not a commit.
    /// - [`crate::merkle::Error::RangeOutOfBounds`] if the size exceeds the tip or `start_loc`
    ///   is at or beyond the requested commit boundary.
    /// - [`crate::journal::Error::ItemPruned`] or [`crate::merkle::Error::ElementPruned`] if a
    ///   required operation or Merkle node has been pruned.
    #[allow(clippy::type_complexity)]
    #[tracing::instrument(
        name = "qmdb.any.db.historical_proof",
        level = "info",
        skip_all,
        fields(
            historical_size = *historical_size,
            start_loc = *start_loc,
            max_ops = max_ops.get(),
        ),
    )]
    pub async fn historical_proof(
        &self,
        historical_size: Location<F>,
        start_loc: Location<F>,
        max_ops: NonZeroU64,
    ) -> Result<(Proof<F, H::Digest>, Vec<Operation<F, U>>), crate::qmdb::Error<F>> {
        if historical_size > self.log.size() {
            return Err(crate::qmdb::Error::Merkle(
                crate::merkle::Error::RangeOutOfBounds(historical_size),
            ));
        }

        let inactive_peaks = crate::qmdb::inactive_peaks_at(&self.log, historical_size).await?;
        self.log
            .historical_proof(historical_size, start_loc, max_ops, inactive_peaks)
            .await
            .map_err(Into::into)
    }

    /// Returns a proof of the operations starting at `start_loc`, ending at the last operation
    /// or after `max_ops` operations, whichever comes first, along with those operations. The
    /// proof verifies against the current root.
    ///
    /// # Errors
    ///
    /// - Returns [`crate::qmdb::Error::Merkle`] with [`crate::merkle::Error::RangeOutOfBounds`]
    ///   if `start_loc` >= the number of operations.
    /// - Returns [`crate::qmdb::Error::Journal`] with [`crate::journal::Error::ItemPruned`] or
    ///   [`crate::qmdb::Error::Merkle`] with [`crate::merkle::Error::ElementPruned`] if a
    ///   required operation or Merkle node has been pruned.
    pub async fn proof(
        &self,
        start_loc: Location<F>,
        max_ops: NonZeroU64,
    ) -> Result<(Proof<F, H::Digest>, Vec<Operation<F, U>>), crate::qmdb::Error<F>> {
        self.historical_proof(self.log.size(), start_loc, max_ops)
            .await
    }

    /// Returns a [Db] initialized from `log`. `bitmap = None` allocates a fresh bitmap;
    /// `Some(b)` adopts a pre-allocated bitmap (used by `current::Db`, which sizes pruned chunks
    /// from grafted metadata). `init_concurrency` is the index build's task budget (see
    /// [crate::qmdb::any::Config::init_concurrency]).
    ///
    /// # Supervision
    ///
    /// `floor_prefetch_spawn` must be built (see [`warm_spawner`]) from a context whose
    /// node is never spawn-consumed, and whose owning task outlives the database;
    /// otherwise its spawns become silent no-ops (mandatory supervision).
    ///
    /// # Panics
    ///
    /// Panics if the last operation is not a commit operation. Empty logs are handled
    /// upstream by [`crate::qmdb::any::init_with_bitmap`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn init_from_log(
        context: E,
        mut index: I,
        log: AuthenticatedLog<F, E, C, H, S>,
        bitmap: Option<bitmap::Prunable<N>>,
        init_concurrency: NonZeroUsize,
        init_buffer: NonZeroUsize,
        cache_size: Option<NonZeroUsize>,
        metrics: Metrics<E>,
        floor_prefetch_spawn: WarmSpawner,
    ) -> Result<Self, crate::qmdb::Error<F>>
    where
        E: Spawner,
        I: crate::qmdb::IndexBuild<F>,
        C: 'static,
    {
        // Share the log so the index build can hand each parallel worker its own reader. Sole
        // ownership is recovered (`Arc::into_inner`) once the build has dropped every worker clone.
        let log = Arc::new(log);
        let (inactivity_floor_loc, active_keys, activity) = {
            let bounds = log.bounds();
            if bounds.end == 0 {
                return Err(Error::HistoricalFloorPruned(Location::new(bounds.end)));
            }
            let inactivity_floor_loc =
                crate::qmdb::find_inactivity_floor_at::<F, _>(&*log, Location::new(bounds.end))
                    .await?;

            // Build the index, collecting each replayed location's activity status.
            let (active_keys, activity) = index
                .build_index(
                    context,
                    inactivity_floor_loc,
                    &log,
                    init_concurrency,
                    init_buffer,
                    cache_size,
                )
                .await?;
            (inactivity_floor_loc, active_keys, activity)
        };

        // The build has returned, so every worker clone of the log is dropped. Reclaim it.
        let log = Arc::into_inner(log).expect("index build retained a log reference");
        Self::from_index(
            log,
            index,
            inactivity_floor_loc,
            active_keys,
            &activity,
            bitmap,
            metrics,
            floor_prefetch_spawn,
        )
    }

    /// Build a [Db] from `log` and an `index` already rebuilt from `inactivity_floor_loc`.
    /// `activity` says which locations from the floor are active, and `active_keys` counts the
    /// active keys.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_index(
        log: AuthenticatedLog<F, E, C, H, S>,
        index: I,
        inactivity_floor_loc: Location<F>,
        active_keys: usize,
        activity: &bitmap::BitMap,
        bitmap: Option<bitmap::Prunable<N>>,
        metrics: Metrics<E>,
        floor_prefetch_spawn: WarmSpawner,
    ) -> Result<Self, crate::qmdb::Error<F>> {
        // Seed the bitmap so its pruned prefix matches the retained log boundary. Bits in
        // [pruned_bits, bounds.start) correspond to pruned operations and remain 0.
        let mut bitmap = bitmap.unwrap_or_else(|| {
            let pruned_chunks =
                (log.bounds().start / bitmap::Prunable::<N>::CHUNK_SIZE_BITS) as usize;
            bitmap::Prunable::<N>::new_with_pruned_chunks(pruned_chunks)
                .expect("pruned chunk count fits in u64 bits")
        });

        // A caller-supplied bitmap must be pruned to a chunk boundary at or below the inactivity
        // floor. Anything past it would make `extend_to` silently leave gaps.
        assert!(
            bitmap.pruned_bits() <= *inactivity_floor_loc,
            "bitmap pruned_bits {} exceeds inactivity_floor_loc {}",
            bitmap.pruned_bits(),
            *inactivity_floor_loc,
        );

        // Extend the bitmap up to the inactivity floor (zero-fill), then append the replayed
        // suffix.
        bitmap.extend_to(*inactivity_floor_loc);
        bitmap.extend_from_bitmap(activity);

        // The bitmap must have exactly one bit per retained log location.
        if bitmap.len() != log.size() {
            return Err(crate::qmdb::Error::DataCorrupted(
                "bitmap length diverged from log size during init",
            ));
        }

        let inactive_peaks = F::inactive_peaks(log.merkle.leaves(), inactivity_floor_loc);
        let root = log.root(inactive_peaks)?;

        let db = Self {
            log,
            root,
            inactivity_floor_loc,
            index,
            active_keys,
            floor_prefetch_spawn,
            floor_prefetch_target: 0,
            bitmap,
            metrics,
            _update: core::marker::PhantomData,
        };
        db.update_metrics();
        Ok(db)
    }

    /// Re-arm the automatic floor prefetch under `context`'s supervision.
    ///
    /// Prefetch tasks are supervised children of the context captured at init. If the
    /// initializing task has exited (for example, the database was built on a setup or
    /// sync task and handed to a long-lived owner), those spawns become silent no-ops. The
    /// long-lived owner calls this once to adopt the prefetch under its own context.
    pub fn set_floor_prefetch_context(&mut self, context: E)
    where
        E: Spawner,
    {
        self.floor_prefetch_spawn = warm_spawner(context.child("floor_prefetch"));
    }

    /// Return a future that warms caches for up to `max_items` operations starting at the
    /// inactivity floor, or None when none of that range is prefetchable. Floor-raise
    /// candidate scans begin at the floor, so running this ahead of the next merkleize
    /// keeps their reads warm. The future is owned and best effort: the caller chooses
    /// where to run it.
    pub fn start_floor_prefetch(&self, max_items: u64) -> Option<BoxFuture<'static, ()>> {
        use crate::journal::contiguous::Contiguous as _;
        self.log
            .start_prefetch(*self.inactivity_floor_loc, max_items)
    }

    /// Sync all database state to disk.
    #[tracing::instrument(
        name = "qmdb.any.db.sync",
        level = "info",
        skip_all,
        fields(
            db_size = *self.log.size(),
            inactivity_floor = *self.inactivity_floor_loc,
            active_keys = self.active_keys as u64,
        ),
    )]
    #[boxed]
    pub async fn sync(mut self) -> Result<Self, crate::qmdb::Error<F>> {
        let _timer = self.metrics.sync_timer();
        self.metrics.sync_calls.inc();
        self.log = self.log.sync().await?;
        Ok(self)
    }

    /// Begin durably persisting the journal state published by prior [`Db::apply_batch`] calls.
    ///
    /// Awaiting the returned [Handle] provides the same durability guarantee as [Self::commit].
    /// Also makes a best-effort attempt to bound the recovery needed on startup. Use
    /// [Self::sync] to guarantee none is needed. A new call waits for the current tail's prior
    /// data sync (and offsets sync for variable journals) before starting its own (joining any
    /// pending rollover on the returned handle), and for the prior watermark sync only if it
    /// starts a new one. Failures of the deferred durability work surface on the returned handle.
    /// A failed data sync also fails the next durability operation. A failed offsets or
    /// recovery-watermark sync is not observed by [Self::commit] and resurfaces on the next
    /// [Self::sync].
    #[tracing::instrument(
        name = "qmdb.any.db.start_sync",
        level = "info",
        skip_all,
        fields(
            db_size = *self.log.size(),
            inactivity_floor = *self.inactivity_floor_loc,
            active_keys = self.active_keys as u64,
        ),
    )]
    #[boxed]
    pub async fn start_sync(mut self) -> Result<(Self, Handle<()>), crate::qmdb::Error<F>> {
        self.metrics.start_sync_calls.inc();
        let (log, handle) = self.log.start_sync().await?;
        self.log = log;
        Ok((self, handle))
    }

    /// Durably commit the journal state published by prior [`Db::apply_batch`]
    /// calls.
    #[tracing::instrument(
        name = "qmdb.any.db.commit",
        level = "info",
        skip_all,
        fields(
            db_size = *self.log.size(),
            inactivity_floor = *self.inactivity_floor_loc,
            active_keys = self.active_keys as u64,
        ),
    )]
    #[boxed]
    pub async fn commit(mut self) -> Result<Self, crate::qmdb::Error<F>> {
        let _timer = self.metrics.commit_timer();
        self.metrics.commit_calls.inc();
        self.log = self.log.commit().await?;
        Ok(self)
    }

    /// Destroy the db, removing all data from disk.
    #[boxed]
    pub async fn destroy(self) -> Result<(), crate::qmdb::Error<F>> {
        // Destructure before the await boundary to avoid stack growth from
        // retaining the entire `self` in the future.
        let Self { log, .. } = self;
        log.destroy().await.map_err(Into::into)
    }
}

#[commonware_macros::stability(ALPHA)]
impl<F, E, C, I, H, U, const N: usize, S> Db<F, E, C, I, H, U, S, N>
where
    F: Family,
    E: Context,
    C: crate::journal::contiguous::Snapshottable<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: Update,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// Capture an owned immutable snapshot of the database's operations log, with bounds
    /// frozen at capture. The snapshot includes applied-but-uncommitted operations.
    ///
    /// Capture behaves as
    /// [`authenticated::Journal::snapshot`](crate::journal::authenticated::Journal::snapshot)
    /// describes.
    ///
    /// # Errors
    ///
    /// Returns an error if the capture fails, which consumes the database.
    #[boxed]
    pub async fn snapshot(
        mut self,
    ) -> Result<
        (
            Self,
            crate::journal::authenticated::Snapshot<F, C::Reader, H, S>,
        ),
        crate::qmdb::Error<F>,
    > {
        let log;
        (self.log, log) = self.log.snapshot().await?;
        Ok((self, log))
    }
}
