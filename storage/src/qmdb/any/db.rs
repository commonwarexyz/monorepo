//! A shared, generic implementation of the _Any_ QMDB.
//!
//! The impl blocks in this file define shared functionality across all Any QMDB variants.

use super::operation::{Operation, update::Update};
use crate::{
    Context,
    index::{Liveness, Ordered as OrderedIndex, Unordered as UnorderedIndex},
    journal::{
        authenticated,
        contiguous::{Contiguous, Mutable},
    },
    merkle::{Family, Location, Proof},
    qmdb::{Error, bitmap::Shared, chain::Commitment, metrics::Metrics},
};
use commonware_codec::{Codec, CodecShared};
use commonware_cryptography::Hasher;
use commonware_macros::boxed;
use commonware_parallel::Strategy;
use commonware_runtime::{Handle, Spawner};
use commonware_utils::bitmap;
use core::{
    borrow::Borrow,
    future::Future,
    num::{NonZeroU64, NonZeroUsize},
};
use std::sync::Arc;

/// One shard's output from the fused [`Db::get_many_map`] path: mapped results for the shard's
/// keys, `(global key index, position)` pairs for page-cache misses, and the global indices of
/// the keys the index could not look up without waiting.
type ShardReads<T> = (Vec<Option<T>>, Vec<(usize, u64)>, Vec<usize>);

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
/// batch is large enough. One batched read then serves the rest. An index that keeps entries in
/// storage reads the pages its lookups need alongside that read, followed by a batched read of
/// the positions those pages hold. `live` reports which index locations are current, for an
/// index that keeps stale ones.
pub(crate) async fn read_many_map<F, R, I, U, S, T>(
    index: &I,
    live: &impl Liveness<Location<F>>,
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
    let (mut results, mut misses, unprobed) =
        strategy.run_batches(keys.len(), NonZeroUsize::MIN, 1, |batches| {
            let mut shards = batches
                .map_collect_vec(
                    |ranges| ranges,
                    |range| {
                        resolve_cached(index, live, reader, &keys[range.clone()], &map, range.start)
                    },
                )
                .into_iter();

            // The first shard's vectors are kept and the rest appended, so a whole-input
            // run moves nothing and a split run reserves the results buffer once.
            let (mut results, mut misses, mut unprobed) = shards
                .next()
                .expect("run_batches must supply a batch for nonempty keys");
            results.reserve(keys.len() - results.len());
            for (shard_results, shard_misses, shard_unprobed) in shards {
                results.extend(shard_results);
                misses.extend(shard_misses);
                unprobed.extend(shard_unprobed);
            }
            (results, misses, unprobed)
        });

    // Shard probes have already served their hits. One batched read serves the candidates
    // they missed.
    let first = read_candidates(reader, &mut misses);
    if unprobed.is_empty() {
        let ops = first.await?;
        fill_read(keys, &misses, ops, &map, &mut results);
        return Ok(results);
    }

    // An index that keeps entries in storage could not look up every key without waiting. While
    // the missed candidates are read, it reads the pages the rest need, and the candidates those
    // pages hold are read in turn.
    let pending: Vec<&[u8]> = unprobed
        .iter()
        .map(|&key_idx| keys[key_idx].borrow().as_ref())
        .collect();
    let rest = async {
        let mut found = Vec::new();
        index
            .lookup_many(&pending, live, |at, loc| found.push((unprobed[at], **loc)))
            .await?;
        let ops = read_candidates(reader, &mut found).await?;
        Ok::<_, crate::journal::Error>((found, ops))
    };
    let (first, rest) = futures::join!(first, rest);
    fill_read(keys, &misses, first?, &map, &mut results);
    let (found, ops) = rest?;
    fill_read(keys, &found, ops, &map, &mut results);
    Ok(results)
}

/// Read the operations at the positions of `candidates`, `(key index, position)` pairs, each
/// distinct position once. Sorts `candidates` by position and returns the operation at each
/// distinct position, in that order.
async fn read_candidates<F, R, U>(
    reader: &R,
    candidates: &mut [(usize, u64)],
) -> Result<Vec<Operation<F, U>>, crate::journal::Error>
where
    F: Family,
    R: Contiguous<Item = Operation<F, U>>,
    U: Update,
{
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    candidates.sort_unstable_by_key(|&(_, pos)| pos);
    let positions = dedup_positions(candidates);
    let ops = reader.read_many(&positions).await?;
    assert_eq!(
        ops.len(),
        positions.len(),
        "read_many returns one operation per position"
    );
    Ok(ops)
}

/// Fill each unresolved key slot whose exact key is carried by one of `ops`, the operations
/// [read_candidates] returned for `candidates`.
fn fill_read<F: Family, U: Update, T>(
    keys: &[impl Borrow<U::Key>],
    candidates: &[(usize, u64)],
    ops: Vec<Operation<F, U>>,
    map: &impl Fn(U, Location<F>) -> T,
    results: &mut [Option<T>],
) {
    match_read_ops(
        keys,
        candidates,
        ops.into_iter().map(Some),
        map,
        results,
        |_, pos| unreachable!("read_many returns one operation per position, pos={pos}"),
    );
}

/// Look up `keys` in an index that keeps its entries in storage. The lookups it can answer
/// without waiting run across `strategy`, and one more lookup reads the pages the rest need.
/// Returns every `(key index, location)` found, in no particular order.
pub(crate) async fn lookup_stored<F, I, S>(
    index: &I,
    live: &impl Liveness<Location<F>>,
    strategy: &S,
    keys: &[&[u8]],
) -> Result<Vec<(usize, Location<F>)>, commonware_runtime::Error>
where
    F: Family,
    I: UnorderedIndex<Value = Location<F>>,
    S: Strategy,
{
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let (mut found, missed) = strategy.run_batches(keys.len(), NonZeroUsize::MIN, 1, |batches| {
        let mut shards = batches
            .map_collect_vec(
                |ranges| ranges,
                |range| {
                    let mut found = Vec::with_capacity(range.len());
                    let mut missed = Vec::new();
                    index.lookup_ready(
                        &keys[range.clone()],
                        live,
                        |at, loc| found.push((range.start + at, *loc)),
                        &mut missed,
                    );
                    for at in &mut missed {
                        *at += range.start;
                    }
                    (found, missed)
                },
            )
            .into_iter();
        let (mut found, mut missed) = shards
            .next()
            .expect("run_batches must supply a batch for nonempty keys");
        for (shard_found, shard_missed) in shards {
            found.extend(shard_found);
            missed.extend(shard_missed);
        }
        (found, missed)
    });
    if !missed.is_empty() {
        let pending: Vec<&[u8]> = missed.iter().map(|&at| keys[at]).collect();
        index
            .lookup_many(&pending, live, |at, loc| found.push((missed[at], *loc)))
            .await?;
    }
    Ok(found)
}

/// Like [lookup_stored], for the locations under the translated key that precedes each key's
/// (see [OrderedIndex::lookup_prev_many]). Returns the locations found, in no particular order.
pub(crate) async fn lookup_prev_stored<F, I, S>(
    index: &I,
    live: &impl Liveness<Location<F>>,
    strategy: &S,
    keys: &[&[u8]],
) -> Result<Vec<Location<F>>, commonware_runtime::Error>
where
    F: Family,
    I: OrderedIndex<Value = Location<F>>,
    S: Strategy,
{
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let (mut found, missed) = strategy.run_batches(keys.len(), NonZeroUsize::MIN, 1, |batches| {
        let mut shards = batches
            .map_collect_vec(
                |ranges| ranges,
                |range| {
                    let mut found = Vec::with_capacity(range.len());
                    let mut missed = Vec::new();
                    index.lookup_prev_ready(
                        &keys[range.clone()],
                        live,
                        |_, loc, _| found.push(*loc),
                        &mut missed,
                    );
                    for at in &mut missed {
                        *at += range.start;
                    }
                    (found, missed)
                },
            )
            .into_iter();
        let (mut found, mut missed) = shards
            .next()
            .expect("run_batches must supply a batch for nonempty keys");
        for (shard_found, shard_missed) in shards {
            found.extend(shard_found);
            missed.extend(shard_missed);
        }
        (found, missed)
    });
    if !missed.is_empty() {
        let pending: Vec<&[u8]> = missed.iter().map(|&at| keys[at]).collect();
        index
            .lookup_prev_many(&pending, live, |_, loc, _| found.push(*loc))
            .await?;
    }
    Ok(found)
}

/// Probe the index for `keys`, serve page-cache hits synchronously, and match them back to
/// keys. Returns per-key results plus `(base + key index, position)` pairs for positions
/// the cache could not serve. A miss is recorded even when its key already resolved so the
/// fallback read still validates the position.
fn resolve_cached<F, R, I, U, T>(
    index: &I,
    live: &impl Liveness<Location<F>>,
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
    // Probe the index with the bytes a write indexes each key by. Each key may map to multiple
    // locations due to hash collisions. An index that keeps entries in storage answers only for
    // the keys whose entries it can reach without waiting.
    let mut candidates: Vec<(usize, u64)> = Vec::with_capacity(keys.len());
    let mut unprobed = Vec::new();
    if I::ON_DISK {
        let probes: Vec<&[u8]> = keys.iter().map(|key| key.borrow().as_ref()).collect();
        index.lookup_ready(
            &probes,
            live,
            |key_idx, loc| candidates.push((key_idx, **loc)),
            &mut unprobed,
        );
        for key_idx in &mut unprobed {
            *key_idx += base;
        }
    } else {
        index.get_many(keys.iter().map(Borrow::borrow), |key_idx, &loc| {
            candidates.push((key_idx, *loc))
        });
    }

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
    (results, misses, unprobed)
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
    pub(crate) bitmap: Arc<Shared<N>>,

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
            if I::ON_DISK {
                let mut locs = Vec::new();
                self.index
                    .lookup_many(&[key], self.liveness(), |_, loc| locs.push(*loc))
                    .await?;
                for loc in locs {
                    let update = self.read_update(loc).await?;
                    if update.key() == key {
                        return Ok(Some((update, loc)));
                    }
                }
                return Ok(None);
            }
            for loc in self.index.get(key.as_ref()).copied() {
                let update = self.read_update(loc).await?;
                if update.key() == key {
                    return Ok(Some((update, loc)));
                }
            }

            Ok(None)
        }
    }

    /// Reports which index locations still hold an active operation. An index that keeps stale
    /// locations consults it on every lookup.
    pub(crate) fn liveness(&self) -> &Shared<N> {
        &self.bitmap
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

        Ok(read_many_map(
            &self.index,
            self.liveness(),
            &self.log,
            self.strategy(),
            keys,
            map,
        )
        .await?)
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
        self.bitmap.write().prune_to_bit(*prune_loc);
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

    /// Returns a [Db] initialized from `log`. `shared_bitmap = None` allocates a fresh bitmap;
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
        shared_bitmap: Option<Arc<Shared<N>>>,
        init_concurrency: NonZeroUsize,
        init_buffer: NonZeroUsize,
        scratch_partition: &str,
        metrics: Metrics<E>,
    ) -> Result<Self, crate::qmdb::Error<F>>
    where
        E: Spawner,
        I: crate::qmdb::IndexBuild<F>,
        C: 'static,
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
                    scratch_partition,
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
            shared_bitmap,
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
        shared_bitmap: Option<Arc<Shared<N>>>,
        metrics: Metrics<E>,
    ) -> Result<Self, crate::qmdb::Error<F>> {
        // Seed the bitmap so its pruned prefix matches the retained log boundary. Bits in
        // [pruned_bits, bounds.start) correspond to pruned operations and remain 0.
        let bitmap = shared_bitmap.unwrap_or_else(|| {
            let pruned_chunks =
                (log.bounds().start / bitmap::Prunable::<N>::CHUNK_SIZE_BITS) as usize;
            let bm = bitmap::Prunable::<N>::new_with_pruned_chunks(pruned_chunks)
                .expect("pruned chunk count fits in u64 bits");
            Arc::new(Shared::new(bm))
        });

        // Extend the bitmap up to the inactivity floor (zero-fill), then append the replayed
        // suffix, all under a single lock acquisition.
        {
            // A caller-supplied bitmap must be pruned to a chunk boundary at or below the
            // inactivity floor. Anything past it would make `extend_to` silently leave gaps.
            let mut guard = bitmap.write();
            assert!(
                guard.pruned_bits() <= *inactivity_floor_loc,
                "shared_bitmap pruned_bits {} exceeds inactivity_floor_loc {}",
                guard.pruned_bits(),
                *inactivity_floor_loc,
            );
            guard.extend_to(*inactivity_floor_loc);
            guard.extend_from_bitmap(activity);
        }

        // The bitmap must have exactly one bit per retained log location.
        if bitmap::Readable::<N>::len(bitmap.as_ref()) != log.size() {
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
    /// [Self::sync] to guarantee none is needed. A new sync waits for the prior sync before
    /// starting. Failures of the deferred durability work surface on the returned handle. A
    /// failed data sync also fails the next durability operation. A failed recovery-watermark
    /// sync is not observed by [Self::commit]. It resurfaces on the next [Self::sync].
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
