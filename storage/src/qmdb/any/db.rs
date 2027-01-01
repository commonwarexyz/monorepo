//! A shared, generic implementation of the _Any_ QMDB.
//!
//! The impl blocks in this file define shared functionality across all Any QMDB variants.

use super::{
    batch::MerkleizedBatch,
    operation::{Operation, update::Update},
};
use crate::{
    Context,
    index::Unordered as UnorderedIndex,
    journal::{
        authenticated,
        contiguous::{Contiguous, Mutable},
    },
    merkle::{Family, Location, Proof},
    qmdb::{
        Error,
        bitmap::fill_from,
        candidate::{self, Buckets, Candidate, Reads, same_position},
        chain::Commitment,
        metrics::Metrics,
        operation::KeyConfig,
    },
};
use commonware_codec::{Codec, CodecShared};
use commonware_cryptography::Hasher;
use commonware_macros::boxed;
use commonware_parallel::Strategy;
use commonware_runtime::{Error as RuntimeError, Handle, Spawner};
use commonware_utils::bitmap;
use core::{
    borrow::Borrow,
    future::Future,
    num::{NonZeroU64, NonZeroUsize},
};
use std::{ops::Range, sync::Arc};

/// A crowded shard defers its input range before reading any journal pages.
/// The caller can then visit its buckets once across all shards.
type ShardReads<T> = Result<(Vec<Option<T>>, Vec<Candidate>), Range<usize>>;

/// Match each operation to its group of slots. On a cache miss, preserve
/// every slot in the group for a single batched read of the position.
fn match_read_ops<F: Family, U: Update, T>(
    keys: &[impl Borrow<U::Key>],
    candidates: &[Candidate],
    ops: impl Iterator<Item = Option<Operation<F, U>>>,
    map: &impl Fn(U, Location<F>) -> T,
    results: &mut [Option<T>],
    mut on_miss: impl FnMut(usize, u64),
) {
    for (op, group) in ops.zip(candidates.chunk_by(same_position)) {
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

        // Several slots can match one update when a key repeats. Defer each
        // assignment so the last matching slot can take ownership.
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
/// matched update through `map` along with its location. A repeated key receives
/// a result in every slot.
///
/// Shards probe the page cache without awaiting. Batched reads serve the remaining
/// positions and any shards that deferred their crowded buckets.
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
    // Keep the fused index and cache probe for ordinary batches. A worker
    // retains scratch space proportional to the number of keys it was given.
    let (mut results, misses, crowded) =
        strategy.run_batches(keys.len(), NonZeroUsize::MIN, 1, |batches| {
            let shards = batches.map_collect_vec(
                |ranges| ranges,
                |range| resolve_cached(index, reader, &keys[range.clone()], &map, range.start),
            );

            // Gather large buckets once across all deferred shards.
            let mut crowded = None;
            let mut shards = shards.into_iter().map(|shard| {
                shard.unwrap_or_else(|range| {
                    let buckets = crowded.get_or_insert_with(Buckets::default);
                    for key in &keys[range.clone()] {
                        buckets.gather(index.get(key.borrow().as_ref()).map(|loc| **loc));
                    }
                    (
                        core::iter::repeat_with(|| None).take(range.len()).collect(),
                        Vec::new(),
                    )
                })
            });

            // Keep the first shard's buffers so a whole-input run moves nothing.
            let (mut results, mut misses) = shards
                .next()
                .expect("run_batches must supply a batch for nonempty keys");
            results.reserve(keys.len() - results.len());
            for (shard_results, shard_misses) in shards {
                results.extend(shard_results);
                misses.extend(shard_misses);
            }
            (results, misses, crowded)
        });

    // A cold position can occur in both an ordinary and a deferred shard.
    if let Some(Buckets { mut positions, .. }) = crowded {
        positions.extend(misses.into_iter().map(|(_, pos)| pos));
        candidate::read_crowded(
            reader,
            keys,
            positions,
            &mut results,
            |op| match op {
                Operation::Update(data) => data.key(),
                _ => unreachable!("location does not reference an update"),
            },
            |op, pos| match op {
                Operation::Update(data) => map(data, Location::new(pos)),
                _ => unreachable!("location does not reference an update"),
            },
        )
        .await?;
        return Ok(results);
    }
    if misses.is_empty() {
        return Ok(results);
    }

    // A few extra positions can span reads without losing their request slots.
    let reads = Reads::new(misses, keys.len());
    for (chunk, slots) in reads.chunks() {
        let ops = reader.read_many(chunk).await?;
        assert_eq!(
            ops.len(),
            chunk.len(),
            "read_many returns one operation per position"
        );
        match_read_ops(
            keys,
            slots,
            ops.into_iter().map(Some),
            &map,
            &mut results,
            |_, pos| unreachable!("read_many returns one operation per position, pos={pos}"),
        );
    }
    Ok(results)
}

/// Probe the index for `keys`, serve page-cache hits synchronously, and match them back to
/// keys. A miss is recorded even when its key already resolved so the fallback
/// read still validates the position.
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
    // Do not materialize a large bucket independently on every worker.
    // Defer the shard before reading any pages if its candidates exceed the budget.
    let limit = candidate::limit(keys.len());
    let mut candidates = Vec::with_capacity(keys.len());
    let mut crowded = false;
    index.get_many(keys.iter().map(Borrow::borrow), |slot, &loc| {
        if candidates.len() == limit {
            crowded = true;
        } else {
            candidates.push((slot, *loc));
        }
    });

    if crowded {
        return Err(base..base + keys.len());
    }

    // Retain the global slots of every position the cache declined.
    let reads = Reads::new(candidates, keys.len());
    let mut results: Vec<Option<T>> = (0..keys.len()).map(|_| None).collect();
    let mut misses = Vec::new();
    for (chunk, slots) in reads.chunks() {
        let served = reader.try_read_many_sync(chunk);
        assert_eq!(
            served.len(),
            chunk.len(),
            "try_read_many_sync returns one slot per position"
        );
        match_read_ops(
            keys,
            slots,
            served.into_iter(),
            map,
            &mut results,
            |key_idx, pos| misses.push((base + key_idx, pos)),
        );
    }
    Ok((results, misses))
}

/// Append `position` to `positions`, sorting and deduplicating the buffer first if it is full. The
/// caller sorts and deduplicates the result.
///
/// For `d` distinct positions, the capacity stays within the larger of its initial value and
/// `4 * d`. A compaction leaves the buffer at most half full, so the pushes since the previous one
/// number at least half of the entries it sorts.
///
/// ```text
/// full        | c a a b a b c b |
/// compacted   | a b c . . . . . |                     at most half full: keep the capacity
///
/// full        | c a d b e a c b |
/// compacted   | a b c d e . . . . . . . . . . . |     more than half full: double it
/// ```
pub(super) fn push_position<T: Ord>(positions: &mut Vec<T>, position: T) {
    if positions.len() == positions.capacity() {
        positions.sort_unstable();
        positions.dedup();
        positions.reserve(positions.len());
    }
    positions.push(position);
}

/// Return the ascending positions `index` holds for the translated keys of `keys`.
fn key_positions<F: Family, K: AsRef<[u8]>>(
    index: &impl UnorderedIndex<Value = Location<F>>,
    keys: impl ExactSizeIterator<Item = K>,
) -> Vec<u64> {
    // Extra slack (*3/2) avoids compactions when index collisions cause a few keys to have more
    // than one location.
    let mut positions = Vec::with_capacity(keys.len() * 3 / 2);
    index.get_many(keys, |_, &loc| push_position(&mut positions, *loc));
    positions.sort_unstable();
    positions.dedup();
    positions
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
    /// created or deleted is not, and [Self::prefetch_child_floor] warms the operations read by
    /// raising the inactivity floor.
    ///
    /// The future does not borrow the database, so it can run alongside any database operation,
    /// and it can be dropped at any point. The first read error ends the prefetch.
    /// A prefetch may hold backing blobs open before it is first polled. Finish or drop
    /// outstanding prefetches before reopening the same database.
    ///
    /// With the built-in [fixed](crate::journal::contiguous::fixed) and
    /// [variable](crate::journal::contiguous::variable) journals, each call to `prefetch`,
    /// `prefetch_child_floor`, `prefetch_floor`, or `prefetch_neighbors` gets its own page
    /// budget, even for the same block. Warmed pages are not pinned. Together the calls can warm
    /// more pages than Main holds, evicting each other's pages before they are read and
    /// potentially costing more reads than skipping prefetch.
    /// Warmed pages can also displace Main residents not read since the eviction sweep last
    /// passed them, so prefetching many cold keys evicts the existing working set faster than
    /// reading them on demand would.
    pub fn prefetch<Q: Borrow<U::Key>>(
        &self,
        keys: &[Q],
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static + use<F, E, C, I, H, U, N, S, Q>
    {
        let positions = key_positions(&self.index, keys.iter().map(Borrow::borrow));
        self.log.prefetch(&positions)
    }

    /// Return a future that reads the operations a child of `batch` is likely to read when it
    /// raises the inactivity floor into the page cache, so merkleizing the child can avoid storage
    /// I/O.
    ///
    /// The child's [walk](crate::qmdb::floor) starts at the floor of `batch`. The operations read
    /// are those it can pass if the child appends no more operations than `batch` did, including
    /// the ones superseded by `batch` or by an ancestor this database has not applied. The walk of
    /// a child that appends more can go further. Otherwise behaves like [Self::prefetch].
    pub fn prefetch_child_floor(
        &self,
        batch: &MerkleizedBatch<F, H, U, S>,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static + use<F, E, C, I, H, U, N, S>
    {
        // Each operation the walk passes that this database counts as active was superseded by an
        // operation past the database's tip, or is decided by the walk, which appends at least one
        // operation for it. The operations past the database's tip therefore bound the count.
        //
        //   database's tip                      tip of `batch`
        //        | unapplied ancestors | `batch` | child, sized as `batch` |
        //        |<---------- pending ---------->|<------ appended ------->|
        let bounds = batch.bounds();
        let pending = (*bounds.tip.size).saturating_sub(*self.log.size());
        let appended = *bounds.tip.size - *bounds.base.size;
        let candidates = usize::try_from(pending.saturating_add(appended)).unwrap_or(usize::MAX);
        self.prefetch_floor(bounds.inactivity_floor, candidates)
    }

    /// Return a future that reads the first `candidates` operations at or above `floor` that this
    /// database counts as active, and possibly the inactive operations between them, into the page
    /// cache, so a later batch can raise the floor without storage I/O. A `floor` below the
    /// inactivity floor reads from the inactivity floor. For a child of a merkleized batch,
    /// [Self::prefetch_child_floor] chooses both.
    ///
    /// A batch raises the floor by reading active operations in location order from the floor of
    /// the state it builds on, which `floor` should be, up to the `entries` of its policy's
    /// [Limits](crate::qmdb::floor::Limits). It passes without counting the operations that it or
    /// an ancestor this database has not applied supersedes, which this database still counts as
    /// active, so its walk spans at most its entries plus those operations. The next batch
    /// continues where that one stopped, so warming that span for a batch and for the batch after
    /// it covers both. Otherwise behaves like [Self::prefetch].
    pub fn prefetch_floor(
        &self,
        floor: Location<F>,
        candidates: usize,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static + use<F, E, C, I, H, U, N, S>
    {
        let candidates = candidates.min(self.active_keys);
        let mut positions = Vec::with_capacity(candidates);
        fill_from(
            &self.bitmap,
            *floor.max(self.inactivity_floor_loc),
            *self.log.size(),
            candidates,
            &mut positions,
        );
        self.log.prefetch_dense(&positions)
    }

    /// Like [`Self::get_many`] but maps each matched update through `map`, which takes the
    /// update by value along with its committed location. Each matching request gets
    /// an owned update, including repeated keys.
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

    /// Return the readable operation range `[start, end)`.
    pub fn bounds(&self) -> std::ops::Range<Location<F>> {
        let bounds = self.log.bounds();
        Location::new(bounds.start)..Location::new(bounds.end)
    }

    /// Update state gauges from the current database state.
    pub(crate) fn update_metrics(&self)
    where
        C: Mutable<Item = Operation<F, U>>,
    {
        let bounds = self.log.bounds();
        self.metrics.update(
            bounds.end,
            bounds.start,
            *self.log.retained_start(),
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
    /// Afterwards [`Self::bounds`] starts at `prune_loc`, unless it already started higher. The
    /// log may retain operations below `prune_loc` for blob alignment, and a reopened database
    /// may start at the oldest of them.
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
    ///   readable and is not a commit.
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
        metrics: Metrics<E>,
    ) -> Result<Self, crate::qmdb::Error<F>>
    where
        E: Spawner,
        I: crate::qmdb::IndexBuild<F>,
        C: 'static,
        Operation<F, U>: Codec<Cfg: KeyConfig<U::Key>>,
    {
        // Share the log so the index build can hand it to each of its tasks. Sole ownership
        // is recovered (`Arc::into_inner`) once the build has dropped every task's clone.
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
        )
    }

    /// Build a [Db] from `log` and an `index` already rebuilt from `inactivity_floor_loc`.
    /// `activity` says which locations from the floor are active, and `active_keys` counts the
    /// active keys.
    pub(crate) fn from_index(
        log: AuthenticatedLog<F, E, C, H, S>,
        index: I,
        inactivity_floor_loc: Location<F>,
        active_keys: usize,
        activity: &bitmap::BitMap,
        bitmap: Option<bitmap::Prunable<N>>,
        metrics: Metrics<E>,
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
            bitmap,
            metrics,
            _update: core::marker::PhantomData,
        };
        db.update_metrics();
        Ok(db)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        index::{ordered, partitioned, unordered},
        merkle::mmr,
        qmdb::any::{
            test::{colliding_digest, fixed_db_config, fixed_db_config_with_strategy},
            unordered::fixed,
        },
        translator::{OneCap, TwoCap},
    };
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_parallel::{Sequential, mocks::Explorer};
    use commonware_runtime::{Runner as _, Strategizer as _, Supervisor as _, deterministic};
    use commonware_utils::NZUsize;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn a_repeated_key_keeps_direct_slots() {
        struct Query<'a>(Digest, &'a AtomicUsize);
        impl Borrow<Digest> for Query<'_> {
            fn borrow(&self) -> &Digest {
                self.1.fetch_add(1, Ordering::Relaxed);
                &self.0
            }
        }

        deterministic::Runner::default().start(|context| async move {
            // Give each distinct key its own bucket.
            type TestDb = fixed::Db<
                mmr::Family,
                deterministic::Context,
                Digest,
                Digest,
                Sha256,
                OneCap,
                Sequential,
            >;
            let config = fixed_db_config::<OneCap>("direct-slots");
            let db = TestDb::init(context, config, None).await.unwrap();
            let keys: Vec<_> = (0..64).map(|i| colliding_digest(i, 0)).collect();
            let batch = keys
                .iter()
                .fold(db.new_batch(), |batch, &key| batch.write(key, Some(key)));
            let batch = batch.merkleize(&db).await.unwrap();
            let db = db.apply_batch(batch).await.unwrap();

            // One duplicate needs no full-key comparisons between unrelated requests.
            let borrows = AtomicUsize::new(0);
            let queries: Vec<_> = keys
                .iter()
                .chain([&keys[3]])
                .map(|&key| Query(key, &borrows))
                .collect();
            let values = db.get_many(&queries).await.unwrap();
            assert!(values.iter().copied().eq(queries.iter().map(|q| Some(q.0))));

            // Each slot supplies its key to the index and to the exact match.
            let count = borrows.load(Ordering::Relaxed);
            assert!(count <= 2 * queries.len(), "{count} key accesses");

            // Repeated pairs span groups. The first slot of the next group
            // must still see its operation.
            let repeated: Vec<_> = keys.iter().chain(&keys).copied().collect();
            let values = db.get_many(&repeated).await.unwrap();
            assert!(values.into_iter().eq(repeated.into_iter().map(Some)));

            // One extra record needs one extra comparison, even when its
            // position pushes the journal read into a second group.
            let sibling = colliding_digest(1, 1);
            let batch = db.new_batch().write(sibling, Some(sibling));
            let batch = batch.merkleize(&db).await.unwrap();
            let db = db.apply_batch(batch).await.unwrap();
            borrows.store(0, Ordering::Relaxed);
            let values = db.get_many(&queries[..keys.len()]).await.unwrap();
            assert!(values.into_iter().eq(keys.iter().copied().map(Some)));
            let count = borrows.load(Ordering::Relaxed);
            assert!(count <= 2 * keys.len() + 1, "{count} key accesses");
        });
    }

    #[test]
    fn shared_bucket_bounds_cold_read_candidates() {
        deterministic::Runner::default().start(|context| async move {
            // Seed a crowded bucket and two singletons, then evict their journal pages.
            type TestDb = fixed::Db<
                mmr::Family,
                deterministic::Context,
                Digest,
                Digest,
                Sha256,
                OneCap,
                Explorer,
            >;
            let strategy = Explorer::parallel(&context.strategy(NZUsize!(4)));
            let config = fixed_db_config_with_strategy::<OneCap, _>("cold-candidates", strategy);
            let cache = config.log.page_cache.clone();
            let db = TestDb::init(context, config, None).await.unwrap();
            let keys: Vec<_> = (0..64).map(|i| colliding_digest(1, i)).collect();
            let seed = keys
                .iter()
                .fold(db.new_batch(), |batch, &key| batch.write(key, Some(key)));
            let single = colliding_digest(2, 0);
            let other = colliding_digest(3, 0);
            let seed = seed
                .write(single, Some(single))
                .write(other, Some(other))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap().sync().await.unwrap();
            cache.clear();

            // Probe both present and absent keys, including repeated slots.
            let mut queries = keys.clone();
            queries.extend([keys[0], colliding_digest(1, 100), keys[0]]);
            for (base, chunk) in queries.chunks(16).enumerate() {
                let start = base * 16;
                let shard = resolve_cached(
                    &db.index,
                    &db.log,
                    chunk,
                    &|data, _| data.into_value(),
                    start,
                );
                assert!(matches!(shard, Err(range) if range == (start..start + chunk.len())));
            }

            // The merged read matches full keys and scatters repeats back to their slots.
            let mut expected: Vec<_> = keys.iter().copied().map(Some).collect();
            expected.extend([Some(keys[0]), None, Some(keys[0])]);
            assert_eq!(db.get_many(&queries).await.unwrap(), expected);

            // The two kinds of shard share one cold position. Only the last
            // shard requests the other singleton.
            cache.clear();
            let mut mixed = vec![single; 64];
            mixed[1] = keys[3];
            mixed[63] = other;
            let values = db.get_many(&mixed).await.unwrap();
            assert!(values.into_iter().eq(mixed.into_iter().map(Some)));
        });
    }

    /// Check [key_positions] over an empty `index` that translates keys to their first two bytes.
    fn check_key_positions(mut index: impl UnorderedIndex<Value = Location<mmr::Family>>) {
        // Interleave the locations of a large and a small bucket, and fill one that no key probes.
        let mut expected = Vec::new();
        for i in 0..64u8 {
            let loc = 2 * u64::from(i);
            index.insert(&[1, 0, i], Location::new(loc));
            expected.push(loc);
        }
        for i in 0..3u8 {
            let loc = 2 * u64::from(i) + 1;
            index.insert(&[3, 0, i], Location::new(loc));
            expected.push(loc);
        }
        index.insert(&[5, 0, 0], Location::new(7));
        expected.sort_unstable();

        // Probe the large bucket with present and absent keys, the small one with a repeated key,
        // and an empty one. The probes do not ascend.
        let keys: Vec<[u8; 3]> = [[3, 0, 0], [2, 0, 0]]
            .into_iter()
            .chain((0..128).map(|i| [1, 0, i]))
            .chain([[3, 0, 0]])
            .collect();
        let positions = key_positions(&index, keys.iter());
        assert_eq!(positions, expected);

        // The capacity shows how many positions were held at once, even if some were removed.
        let limit = 2 * keys.len() + 4 * expected.len();
        let capacity = positions.capacity();
        assert!(capacity <= limit, "capacity={capacity} limit={limit}");
    }

    /// Repeated positions neither grow the buffer past its bound nor make most pushes sort it,
    /// including when the distinct positions nearly fill it.
    #[test]
    fn test_push_position_bounds_buffer_and_sorting() {
        const PUSHES: usize = 1024;
        for initial in [0, 1, 64] {
            for distinct in 1..=130 {
                // Cycle through the distinct positions and count the entries full buffers sort.
                let mut positions = Vec::with_capacity(initial);
                let initial = positions.capacity();
                let mut sorted = 0;
                for i in 0..PUSHES {
                    if positions.len() == positions.capacity() {
                        sorted += positions.len();
                    }
                    push_position(&mut positions, (i % distinct) as u64);
                }
                let capacity = positions.capacity();
                let case = format!("initial={initial} distinct={distinct}");
                assert!(sorted <= 2 * PUSHES, "{case} sorted={sorted}");
                assert!(
                    capacity <= initial.max(4 * distinct),
                    "{case} capacity={capacity}"
                );

                // No position is lost.
                positions.sort_unstable();
                positions.dedup();
                assert!(positions.into_iter().eq(0..distinct as u64), "{case}");
            }
        }
    }

    #[test]
    fn test_key_positions_bounds_buffer() {
        deterministic::Runner::default().start(|context| async move {
            check_key_positions(unordered::Index::new(context.child("unordered"), TwoCap));
            check_key_positions(ordered::Index::new(context.child("ordered"), TwoCap));
            check_key_positions(partitioned::unordered::Index::<_, _, 1>::new(
                context.child("partitioned_unordered"),
                OneCap,
            ));
            check_key_positions(partitioned::ordered::Index::<_, _, 1>::new(
                context.child("partitioned_ordered"),
                OneCap,
            ));
        });
    }
}
