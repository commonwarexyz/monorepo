//! A shared, generic implementation of the _Current_ QMDB.
//!
//! The impl blocks in this file define shared functionality across all Current QMDB variants.

use crate::{
    Context,
    index::Unordered as UnorderedIndex,
    journal::contiguous::{Contiguous, Mutable},
    merkle::{
        self, Graftable, Location, Position, Readable, hasher::Hasher as _, mem::Mem,
        storage::Storage as MerkleStorage,
    },
    metadata::{Config as MConfig, Metadata},
    qmdb::{
        self, Error,
        any::{
            self,
            operation::{Operation, update::Update},
        },
        current::{
            grafting,
            proof::{OpsRootWitness, RangeProof, RangeProofSpec, constant::OperationProof},
        },
    },
};
use commonware_codec::{Codec, CodecShared, Copying, DecodeExt};
use commonware_cryptography::{Digest, DigestOf, Hasher};
use commonware_macros::boxed;
use commonware_parallel::Strategy;
use commonware_runtime::{
    Handle, Removal,
    telemetry::metrics::{
        Counter, Gauge, GaugeExt as _, MetricsExt as _,
        histogram::{ScopedTimer, Timed},
    },
};
use commonware_utils::{Widen, bitmap, sequence::prefixed_u64::U64};
use core::{borrow::Borrow, num::NonZeroU64};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};
use tracing::{error, warn};

/// Ops-tree roots at the grafting height for the graftable bitmap chunks not wholly below the
/// inactivity floor.
///
/// Merkleization re-grafts a dirty chunk from its retained root without reading the ops tree,
/// which need not hold that node in memory when its resident height exceeds the grafting height.
/// Roots are stored densely from chunk `start`. The ops tree only appends, so a retained root
/// never changes.
pub(super) struct GraftRoots<D> {
    start: usize,
    roots: VecDeque<D>,
}

impl<D: Copy> GraftRoots<D> {
    fn get(&self, chunk: usize) -> Option<D> {
        self.roots.get(chunk.checked_sub(self.start)?).copied()
    }

    /// Return the ops root covering `chunk`: its retained root, or else the root `ops_tree` holds
    /// for a chunk the database has not yet grafted.
    ///
    /// Returns [`merkle::Error::ElementPruned`] if `ops_tree` lacks that root.
    ///
    /// # Panics
    ///
    /// Panics if `chunk` lies below the retained roots. [`Self::release_below_floor`] releases
    /// only chunks that no batch can dirty.
    pub(super) fn get_or_read<F: Graftable, const N: usize>(
        &self,
        chunk: usize,
        ops_tree: &impl Readable<Family = F, Digest = D>,
    ) -> Result<D, merkle::Error<F>> {
        if let Some(digest) = self.get(chunk) {
            return Ok(digest);
        }
        assert!(
            chunk >= self.end(),
            "graft root {chunk} must be retained or not yet grafted by the database ({}..{} retained)",
            self.start,
            self.end()
        );
        let pos = graft_root_position::<F, N>(chunk);
        ops_tree
            .get_node(pos)
            .ok_or(merkle::Error::ElementPruned(pos))
    }

    fn end(&self) -> usize {
        self.start + self.roots.len()
    }

    /// Read the roots of chunks `end()..leaves` from `ops_tree` and retain them.
    ///
    /// # Panics
    ///
    /// Panics if `ops_tree` lacks any of those roots.
    fn extend_to<F: Graftable, const N: usize>(
        &mut self,
        leaves: usize,
        ops_tree: &impl Readable<Family = F, Digest = D>,
    ) {
        let chunks = self.end()..leaves;
        self.roots.extend(chunks.map(|chunk| {
            ops_tree
                .get_node(graft_root_position::<F, N>(chunk))
                .expect("newly graftable root must be available")
        }));
    }

    /// Release the roots of chunks wholly below `floor`. A batch sets or clears bits only at
    /// locations it appends or that are active at its parent's tip. All of those lie at or above
    /// the inactivity floor, so merkleization never re-grafts a chunk wholly below it.
    fn release_below_floor<const N: usize>(&mut self, floor: Location<impl Graftable>) {
        let chunk = usize::try_from(*floor / bitmap::Prunable::<N>::CHUNK_SIZE_BITS)
            .unwrap_or(usize::MAX)
            .min(self.end());
        if chunk <= self.start {
            return;
        }
        self.roots.drain(..chunk - self.start);
        self.start = chunk;

        // Give memory back once releases leave the buffer less than a quarter full, keeping room
        // for the remaining roots to double before the next reallocation.
        if self.roots.len() < self.roots.capacity() / 4 {
            self.roots.shrink_to(self.roots.len() * 2);
        }
    }
}

/// Position of the immutable ops root covering a bitmap chunk.
fn graft_root_position<F: Graftable, const N: usize>(chunk: usize) -> Position<F> {
    let height = grafting::height::<N>();
    F::subtree_root_position(Location::new((chunk as u64) << height), height)
}

/// Prefix used for the metadata key for grafted tree pinned nodes.
const NODE_PREFIX: u8 = 0;

/// Prefix used for the metadata key for the number of pruned bitmap chunks.
const PRUNED_CHUNKS_PREFIX: u8 = 1;

/// `(position, digest)` pairs for a grafted tree's pinned nodes, in `Family::nodes_to_pin` order.
type GraftedPinnedNodes<F, D> = Vec<(Position<F>, D)>;

/// Metrics for the Current layer.
pub(crate) struct Metrics<E: Context> {
    /// Pruned bitmap chunks.
    pruned_chunks: Gauge,
    /// Most recent safe sync/prune boundary location.
    sync_boundary: Gauge,
    /// Current-layer apply-batch calls.
    pub apply_batch_calls: Counter,
    /// Duration of Current-layer apply-batch calls.
    apply_batch_duration: Timed,
    /// Current-layer sync calls.
    pub sync_calls: Counter,
    /// Duration of Current-layer sync calls.
    sync_duration: Timed,
    /// Current-layer prune calls.
    pub prune_calls: Counter,
    /// Duration of Current-layer prune calls.
    prune_duration: Timed,
    /// Clock used by the duration timers.
    clock: Arc<E>,
}

impl<E: Context> Metrics<E> {
    /// Register the full metric set under `context`, retaining it as the timers' clock.
    pub fn new(context: E) -> Self {
        Self {
            pruned_chunks: context.gauge("pruned_chunks", "Number of pruned bitmap chunks"),
            sync_boundary: context
                .gauge("sync_boundary", "Most recent safe sync boundary location"),
            apply_batch_calls: context.counter("apply_batch_calls", "Number of apply-batch calls"),
            apply_batch_duration: Timed::register(
                &context,
                "apply_batch_duration",
                "Duration of apply-batch calls",
            ),
            sync_calls: context.counter("sync_calls", "Number of sync calls"),
            sync_duration: Timed::register(&context, "sync_duration", "Duration of sync calls"),
            prune_calls: context.counter("prune_calls", "Number of prune calls"),
            prune_duration: Timed::register(&context, "prune_duration", "Duration of prune calls"),
            clock: Arc::new(context),
        }
    }

    pub fn apply_batch_timer(&self) -> ScopedTimer<E> {
        self.apply_batch_duration.scoped(&self.clock)
    }

    pub fn sync_timer(&self) -> ScopedTimer<E> {
        self.sync_duration.scoped(&self.clock)
    }

    pub fn prune_timer(&self) -> ScopedTimer<E> {
        self.prune_duration.scoped(&self.clock)
    }

    /// Update Current-specific state gauges.
    pub fn update(&self, pruned_chunks: u64, sync_boundary: u64) {
        let _ = self.pruned_chunks.try_set(pruned_chunks);
        let _ = self.sync_boundary.try_set(sync_boundary);
    }
}

/// A Current QMDB implementation generic over ordered/unordered keys and variable/fixed values.
pub struct Db<
    F: merkle::Graftable,
    E: Context,
    C: Contiguous<Item: CodecShared>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: Send + Sync,
    const N: usize,
    S: Strategy,
> {
    /// An authenticated database that provides the ability to prove whether a key ever had a
    /// specific value. Owns the activity-status bitmap (`any.bitmap`) that this layer reads to
    /// install grafted-tree updates and serve proofs.
    pub(super) any: any::Db<F, E, C, I, H, U, S, N>,

    /// Each leaf corresponds to a complete bitmap chunk at the grafting height.
    /// See the [grafted leaf formula](super) in the module documentation.
    ///
    /// Internal nodes are hashed using their position in the ops tree rather than their
    /// grafted position.
    ///
    /// Held in an [`Arc`] so merkleize can hand a zero-copy, immutable view to the
    /// grafted-layer hashing job running off the calling task. Mutations go through
    /// [`Arc::make_mut`]: they are in-place while no view is held and copy-on-write
    /// otherwise, so a view never observes later mutations.
    pub(super) grafted_tree: Arc<Mem<F, H::Digest>>,

    /// Ops-tree roots at the grafting height, held whatever the ops tree's resident height.
    pub(super) graft_roots: GraftRoots<H::Digest>,

    /// Persists:
    /// - The number of pruned bitmap chunks at key [PRUNED_CHUNKS_PREFIX]
    /// - The grafted tree pinned nodes at key [NODE_PREFIX]
    pub(super) metadata: Metadata<E, U64, Vec<u8>>,

    /// Strategy used to parallelize batch operations across the ops tree, the grafted tree,
    /// and grafted leaf computation.
    pub(super) strategy: S,

    /// The cached canonical root.
    /// See the [Root structure](super) section in the module documentation.
    pub(super) root: DigestOf<H>,

    /// Witness binding the ops root to `root`.
    pub(super) ops_root_witness: OpsRootWitness<F, H::Digest>,

    /// Metrics for the Current layer.
    pub(super) metrics: Metrics<E>,

    /// Test-only: park [Self::prune] after the pruning-metadata sync, before the log prune,
    /// raising the flag once parked so tests can drop the pending future at that exact point.
    #[cfg(test)]
    pub(super) halt_before_prune_log: Option<Arc<AtomicBool>>,
}

impl<F, E, C, I, H, U, const N: usize, S> std::fmt::Debug for Db<F, E, C, I, H, U, N, S>
where
    F: merkle::Graftable,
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
impl<F, E, C, I, H, U, const N: usize, S> Db<F, E, C, I, H, U, N, S>
where
    F: merkle::Graftable,
    E: Context,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: Update,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// Return the inactivity floor location. This is the location before which all operations are
    /// known to be inactive.
    ///
    /// [`Self::prune`] and sync accept locations only up to [`Self::sync_boundary`], which can be
    /// below this floor.
    pub const fn inactivity_floor(&self) -> Location<F> {
        self.any.inactivity_floor()
    }

    /// Whether the index currently has no active keys.
    pub const fn is_empty(&self) -> bool {
        self.any.is_empty()
    }

    /// Get the value of `key` in the db, or None if it has no value.
    pub async fn get(&self, key: &U::Key) -> Result<Option<U::Value>, Error<F>> {
        self.any.get(key).await
    }

    /// Get the metadata associated with the last commit.
    pub async fn get_metadata(&self) -> Result<Option<U::Value>, Error<F>> {
        self.any.get_metadata().await
    }

    /// Batch read multiple keys, returning results in the same order as the input keys.
    pub async fn get_many(
        &self,
        keys: &[impl Borrow<U::Key> + Sync],
    ) -> Result<Vec<Option<U::Value>>, Error<F>> {
        self.any.get_many(keys).await
    }

    /// Return a future that reads the storage holding the applied operations of `keys` into
    /// the page cache. Merkleizing a change to the keys reads no Merkle node from storage. See
    /// [`any::Db::prefetch`](crate::qmdb::any::Db::prefetch).
    pub fn prefetch<Q: Borrow<U::Key>>(
        &self,
        keys: &[Q],
    ) -> impl Future<Output = ()> + Send + 'static + use<F, E, C, I, H, U, N, S, Q> {
        self.any.prefetch(keys)
    }

    /// Return a future that reads the first `candidates` active operations at or above the
    /// inactivity floor into the page cache. See
    /// [`any::Db::prefetch_floor`](crate::qmdb::any::Db::prefetch_floor).
    pub fn prefetch_floor(
        &self,
        candidates: usize,
    ) -> impl Future<Output = ()> + Send + 'static + use<F, E, C, I, H, U, N, S> {
        self.any.prefetch_floor(candidates)
    }

    /// Return the readable operation range `[start, end)`.
    ///
    /// Proofs against [`Self::root`] also require the operations' bitmap chunks to be retained.
    pub fn bounds(&self) -> std::ops::Range<Location<F>> {
        self.any.bounds()
    }

    /// Returns a read-only view of the activity bitmap.
    ///
    /// Pruning does not renumber the retained chunks. Only chunks at or after `pruned_chunks()`
    /// that contain a bit below `len()` are readable. Calling `get_chunk()` or `get_bit()` for a
    /// pruned or out-of-bounds location panics.
    pub fn bitmap(&self) -> &impl bitmap::Readable<N> {
        &self.any.bitmap
    }

    /// Returns a virtual [`crate::merkle::storage::Storage`] view over the grafted tree and ops
    /// tree.
    ///
    /// Positions and `size()` use ops-tree coordinates. Positions at or above the grafting height
    /// return bitmap-authenticated grafted nodes, while positions below it use the ops tree.
    pub fn grafted_storage(&self) -> impl MerkleStorage<F, Digest = H::Digest> + '_ {
        grafting::Storage::<F, H, _, _>::new(
            &self.grafted_tree,
            grafting::height::<N>(),
            &self.any.log,
        )
    }

    /// Returns the canonical root.
    /// See the [Root structure](super) section in the module documentation.
    pub const fn root(&self) -> H::Digest {
        self.root
    }

    /// Return a reference to the merkleization strategy.
    pub const fn strategy(&self) -> &S {
        &self.strategy
    }

    /// Returns the ops tree root.
    ///
    /// This is the root of the raw operations log, without the activity bitmap. It is used as the
    /// sync target because the sync engine verifies batches against the ops root, not the canonical
    /// root.
    ///
    /// External consumers that receive a trusted canonical `current` root should use
    /// [`Self::ops_root_witness`] to authenticate this ops root against it.
    ///
    /// See the [Root structure](super) section in the module documentation.
    pub const fn ops_root(&self) -> H::Digest {
        self.any.root()
    }

    /// Returns the cached witness binding [`Self::ops_root`] to [`Self::root`].
    pub const fn ops_root_witness(&self) -> &OpsRootWitness<F, H::Digest> {
        &self.ops_root_witness
    }

    /// View of the grafted tree for use in batch chains.
    pub(super) fn grafted_batch(&self) -> Arc<merkle::batch::MerkleizedBatch<F, H::Digest, S>> {
        merkle::batch::MerkleizedBatch::from_mem_with_strategy(
            &self.grafted_tree,
            self.strategy.clone(),
        )
    }

    /// Returns a proof for the operation at `loc`.
    pub(super) async fn operation_proof(
        &self,
        loc: Location<F>,
    ) -> Result<OperationProof<F, H::Digest, N>, Error<F>> {
        let storage = self.grafted_storage();
        let ops_root = self.any.root();
        OperationProof::new::<H, _>(
            &self.any.bitmap,
            &storage,
            self.any.inactivity_floor_loc,
            loc,
            ops_root,
        )
        .await
    }

    /// Returns a proof that the specified range of operations are part of the database, along with
    /// the operations from the range. A truncated range (from hitting the max) can be detected by
    /// looking at the length of the returned operations vector. Also returns the bitmap chunks
    /// required to verify the proof.
    ///
    /// # Errors
    ///
    /// Returns [Error::OperationPruned] if `start_loc` falls in a pruned bitmap chunk. Returns
    /// [`Error::Journal`] with [`crate::journal::Error::ItemPruned`] or [`Error::Merkle`] with
    /// [`crate::merkle::Error::ElementPruned`] if a required operation or Merkle node has been
    /// pruned. Returns [`crate::merkle::Error::RangeOutOfBounds`] if `start_loc` >= number of
    /// leaves in the tree.
    #[allow(clippy::type_complexity)]
    #[tracing::instrument(
        name = "qmdb.current.db.range_proof",
        level = "info",
        skip_all,
        fields(
            start_loc = *start_loc,
            max_ops = max_ops.get(),
        ),
    )]
    pub async fn range_proof(
        &self,
        start_loc: Location<F>,
        max_ops: NonZeroU64,
    ) -> Result<(RangeProof<F, H::Digest>, Vec<Operation<F, U>>, Vec<[u8; N]>), Error<F>> {
        let storage = self.grafted_storage();
        let ops_root = self.any.root();
        RangeProof::new_with_ops::<H, _, _, N>(
            &self.any.bitmap,
            &storage,
            &self.any.log,
            RangeProofSpec {
                start_loc,
                max_ops,
                inactivity_floor: self.any.inactivity_floor_loc,
                ops_root,
            },
        )
        .await
    }
}

// Functionality requiring a mutable journal.
impl<F, E, C, I, H, U, const N: usize, S> Db<F, E, C, I, H, U, N, S>
where
    F: merkle::Graftable,
    E: Context,
    C: Mutable<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: Update,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// Returns an ops-level historical proof for the specified range.
    ///
    /// Unlike [`range_proof`](Self::range_proof) which returns grafted proofs incorporating the
    /// activity bitmap, this returns ops-tree Merkle proofs suitable for state sync. Direct
    /// verifiers should use [`crate::qmdb::ProofExt::verify`]. Commit-boundary requirements and
    /// errors follow [`crate::qmdb::any::Db::historical_proof`].
    pub async fn ops_historical_proof(
        &self,
        historical_size: Location<F>,
        start_loc: Location<F>,
        max_ops: NonZeroU64,
    ) -> Result<(merkle::Proof<F, H::Digest>, Vec<Operation<F, U>>), Error<F>> {
        self.any
            .historical_proof(historical_size, start_loc, max_ops)
            .await
    }

    /// Return ops-tree pinned nodes for a lower operation boundary of `loc`.
    ///
    /// These belong to the operations tree authenticated by [`Self::ops_root`].
    pub async fn ops_pinned_nodes_at(&self, loc: Location<F>) -> Result<Vec<H::Digest>, Error<F>> {
        self.any.pinned_nodes_at(loc).await
    }

    /// Returns the most recent location from which this database can safely be synced, and the
    /// upper bound on [`Self::prune`]'s `prune_loc`.
    ///
    /// Callers constructing a sync [`Target`](crate::qmdb::sync::Target) may use as `range.start`
    /// any location at or below this value that this database can still prove. Not every
    /// location in [`Self::bounds`] is provable. Values *above* this boundary are unsafe: the
    /// receiver's grafted-pin derivation requires absorption-settled state for every fully pruned
    /// chunk, which this value guarantees.
    ///
    /// # Computation
    ///
    /// Starts from the inactivity floor (the most chunks we could possibly prune) and walks
    /// backward until two conditions hold for the youngest chunk that would be pruned:
    ///
    /// 1. **Settled**: the chunk's ops subtree root at height `gh` has been born in the ops
    ///    tree (its `peak_birth_size <= ops_leaves`).
    ///
    /// 2. **Absorbed**: the chunk-pair parent at height `gh+1` has been born. This guarantees
    ///    that the ops tree has no individual height-`gh` peaks for pruned chunks, so
    ///    `compute_grafted_root` never queries a discarded grafted leaf.
    ///
    /// Because older chunk-pairs have strictly earlier birth times, checking only the youngest
    /// pair is sufficient: if the youngest pair's parent is born, all older pairs' parents are
    /// too. In the worst case the loop decrements twice (once past the unsettled chunk, once
    /// to land on the older pair boundary).
    ///
    /// For families without delayed merges (e.g. MMR), `peak_birth_size` at height `gh` equals
    /// the chunk's last leaf, so condition (1) always holds and the function returns the
    /// inactivity floor rounded down to the nearest chunk boundary.
    pub fn sync_boundary(&self) -> Location<F> {
        sync_boundary::<F, N>(
            *self.any.inactivity_floor_loc / bitmap::Prunable::<N>::CHUNK_SIZE_BITS,
            *self.any.log.size(),
        )
    }

    /// Update Current-specific state gauges.
    pub(super) fn update_metrics(&self) {
        self.metrics.update(
            self.any.bitmap.pruned_chunks() as u64,
            *self.sync_boundary(),
        );
    }

    /// Read the grafted tree's pinned-node digests for pruning boundary `loc`, in
    /// `Family::nodes_to_pin` order, as `(position, digest)` pairs.
    ///
    /// Errors with [`Error::DataCorrupted`] if any pinned node is absent from the grafted tree.
    fn grafted_pinned_nodes(
        &self,
        loc: Location<F>,
    ) -> Result<GraftedPinnedNodes<F, H::Digest>, Error<F>> {
        F::nodes_to_pin(loc)
            .map(|pos| {
                let digest = self
                    .grafted_tree
                    .get_node(pos)
                    .ok_or(Error::<F>::DataCorrupted("missing grafted pinned node"))?;
                Ok((pos, digest))
            })
            .collect()
    }

    /// Prune the grafted tree to match the pruned chunks of the DB's bitmap.
    fn prune_grafted_tree_to_bitmap(&mut self) -> Result<(), Error<F>> {
        let pruned_chunks = self.any.bitmap.pruned_chunks() as u64;
        if pruned_chunks == 0 {
            return Ok(());
        }

        let prune_loc = Location::<F>::new(pruned_chunks);
        if prune_loc <= self.grafted_tree.bounds().start {
            return Ok(());
        }

        let prune_pos = Position::try_from(prune_loc)
            .map_err(|_| Error::<F>::DataCorrupted("prune location overflow"))?;
        let size = self.grafted_tree.size();

        let pinned: BTreeMap<_, _> = self.grafted_pinned_nodes(prune_loc)?.into_iter().collect();

        let mut retained = Vec::with_capacity((*size - *prune_pos) as usize);
        for p in *prune_pos..*size {
            let digest = self
                .grafted_tree
                .get_node(Position::new(p))
                .ok_or(Error::<F>::DataCorrupted("missing retained grafted node"))?;
            retained.push(digest);
        }

        self.grafted_tree = Arc::new(Mem::from_pruned_with_retained(prune_pos, pinned, retained));
        Ok(())
    }

    /// Prunes historical operations prior to `prune_loc`. This does not affect the db's root or
    /// index.
    ///
    /// `prune` requires no prior commit. After a crash, the database remains recoverable;
    /// uncommitted operations are not guaranteed to survive. A reopened database may start at the
    /// oldest operation the log still stores, below `prune_loc`.
    ///
    /// Deletion of the released storage may continue after this call returns (see
    /// [`Self::wait_for_removals`]).
    ///
    /// `prune_loc` must be at most [`Self::sync_boundary`]: the ops log's lower bound must not
    /// advance past the point where the grafting overlay has been pruned. The bitmap and grafted
    /// tree advance to `prune_loc` rounded down to a chunk boundary and never move backwards.
    /// The log may retain operations below `prune_loc` for section or blob alignment, so bounded
    /// initialization can reject a commit the log still holds when the bitmap boundary lies
    /// above that commit's inactivity floor. Callers that must keep an older commit
    /// initializable prune no further than the sync boundary observed at that commit.
    ///
    /// # Errors
    ///
    /// - Returns [Error::PruneBeyondMinRequired] if `prune_loc` > [`Self::sync_boundary`].
    /// - Returns [Error::DataCorrupted] if internal grafted-tree state is inconsistent (a pinned
    ///   or retained node is missing, or the prune location overflows a [Position]).
    #[tracing::instrument(name = "qmdb.current.db.prune", level = "info", skip_all)]
    #[boxed]
    pub async fn prune(mut self, prune_loc: Location<F>) -> Result<Self, Error<F>> {
        let _timer = self.metrics.prune_timer();
        self.metrics.prune_calls.inc();
        let sync_boundary = self.sync_boundary();
        if prune_loc > sync_boundary {
            return Err(Error::PruneBeyondMinRequired(prune_loc, sync_boundary));
        }

        // The sync boundary may be advanced by applied-but-uncommitted operations, and the
        // pruning metadata persisted below durably records it. Commit the log first so
        // recovery can replay to that boundary: otherwise a crash before the log prune
        // recovers the older durable floor alongside newer pruning metadata and fails to
        // initialize the bitmap.
        self.any.log = self.any.log.commit().await?;

        // Prune the bitmap only to `prune_loc`, as `any::Db::prune` does. Restarts initialize
        // bounded at retained commits whose floors may precede the database's sync boundary, and
        // initialization rejects a commit whose floor the bitmap has pruned.
        self.any.prune_bitmap(prune_loc);
        self.prune_grafted_tree_to_bitmap()?;

        // Persist grafted tree pruning state before pruning the ops log. If the subsequent
        // `any.prune_log` fails, the metadata is ahead of the log, which is safe: on recovery,
        // `build_grafted_tree` will recompute from the (un-pruned) log and the metadata
        // simply records peaks that haven't been pruned yet. The reverse order would be unsafe:
        // a pruned log with stale metadata would lose peak digests permanently.
        self = self.sync_metadata().await?;

        #[cfg(test)]
        if let Some(halted) = &self.halt_before_prune_log {
            halted.store(true, Ordering::Release);
            std::future::pending::<()>().await;
        }

        self.any = self.any.prune_log(prune_loc).await?;
        self.any.update_metrics();
        self.update_metrics();
        Ok(self)
    }

    /// A [Removal] that completes once the storage released by every earlier prune is deleted.
    /// Deletion may continue after a prune returns. Opening the database resumes a deletion that
    /// a crash or a shutdown interrupted, and the [Removal] covers it as well.
    pub fn removals(&self) -> Removal {
        self.any.removals()
    }

    /// Wait until the storage released by every earlier prune is deleted, surfacing a deletion
    /// failure.
    pub async fn wait_for_removals(&self) -> Result<(), Error<F>> {
        self.any.wait_for_removals().await
    }

    /// Sync the metadata to disk.
    pub(crate) async fn sync_metadata(mut self) -> Result<Self, Error<F>> {
        self.metadata.clear();

        let pruned_chunks_u64 = self.any.bitmap.pruned_chunks() as u64;

        // Write the number of pruned chunks.
        let key = U64::new(PRUNED_CHUNKS_PREFIX, 0);
        self.metadata
            .put(key, pruned_chunks_u64.to_be_bytes().to_vec());

        // Write the pinned nodes of the grafted tree.
        let pruned_chunks = Location::<F>::new(pruned_chunks_u64);
        for (i, (_, digest)) in self
            .grafted_pinned_nodes(pruned_chunks)?
            .into_iter()
            .enumerate()
        {
            let key = U64::new(NODE_PREFIX, i as u64);
            self.metadata.put(key, digest.to_vec());
        }

        self.metadata = self.metadata.sync().await?;

        Ok(self)
    }

    /// Begin durably persisting the journal state published by prior [`Db::apply_batch`] calls.
    ///
    /// Awaiting the returned [Handle] provides the same durability guarantee as [Self::commit],
    /// plus a best-effort attempt to bound the recovery needed on startup.
    /// Bitmap metadata is not persisted by this call or by [Self::commit]. A new call waits for
    /// the current tail's prior data sync (and offsets sync for variable journals) before
    /// starting its own (joining any pending rollover on the returned handle), and for the prior
    /// watermark sync only if it starts a new one. Failures surface as described on
    /// [`any::Db::start_sync`](crate::qmdb::any::Db::start_sync).
    #[tracing::instrument(name = "qmdb.current.db.start_sync", level = "info", skip_all)]
    #[boxed]
    pub async fn start_sync(mut self) -> Result<(Self, Handle<()>), Error<F>> {
        let (any, handle) = self.any.start_sync().await?;
        self.any = any;
        Ok((self, handle))
    }

    /// Durably commit the journal state published by prior [`Db::apply_batch`]
    /// calls.
    #[tracing::instrument(name = "qmdb.current.db.commit", level = "info", skip_all)]
    #[boxed]
    pub async fn commit(mut self) -> Result<Self, Error<F>> {
        self.any = self.any.commit().await?;
        Ok(self)
    }

    /// Sync all database state to disk.
    #[tracing::instrument(name = "qmdb.current.db.sync", level = "info", skip_all)]
    #[boxed]
    pub async fn sync(mut self) -> Result<Self, Error<F>> {
        let _timer = self.metrics.sync_timer();
        self.metrics.sync_calls.inc();
        self.any = self.any.sync().await?;

        // Write the bitmap pruning boundary to disk so that next startup doesn't have to
        // re-Merkleize the inactive portion up to the inactivity floor.
        self = self.sync_metadata().await?;
        self.update_metrics();
        Ok(self)
    }

    /// Destroy the db, removing all data from disk.
    #[boxed]
    pub async fn destroy(self) -> Result<(), Error<F>> {
        // Destructure before the await boundary to avoid stack growth from
        // retaining the entire `self` in the future.
        let Self { any, metadata, .. } = self;

        // Delete the log before the grafted metadata. If destroy stops while the old log still
        // exists, the metadata is needed to reopen it.
        any.destroy().await?;
        metadata.destroy().await?;
        Ok(())
    }

    /// Check that `batch` can be applied to the database in its current state, without
    /// applying it.
    ///
    /// [`Self::apply_batch`] runs the same validation but consumes the database when it
    /// fails; callers that want to reject a bad batch and keep the handle can check first.
    pub fn validate_batch(
        &self,
        batch: &super::batch::MerkleizedBatch<F, H::Digest, U, N, S>,
    ) -> Result<(), Error<F>> {
        self.any.validate_batch(&batch.inner)
    }

    /// Apply a batch to the database.
    ///
    /// This publishes the batch to the in-memory Current view and appends it to the journal. Call
    /// [`Db::commit`] or [`Db::sync`], or await the handle returned by [`Db::start_sync`], to make
    /// the applied state durable.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleBatch`] if the database is at neither the batch's recorded database
    /// boundary nor an ancestor's tip.
    #[tracing::instrument(name = "qmdb.current.db.apply_batch", level = "info", skip_all)]
    #[boxed]
    pub async fn apply_batch(
        mut self,
        batch: Arc<super::batch::MerkleizedBatch<F, H::Digest, U, N, S>>,
    ) -> Result<Self, Error<F>>
    where
        I: 'static,
    {
        let _timer = self.metrics.apply_batch_timer();
        self.metrics.apply_batch_calls.inc();
        self.any = self.any.apply_batch(Arc::clone(&batch.inner)).await?;

        // Retain the roots of chunks that became graftable in the operations just applied, then
        // release the roots of chunks wholly below the new inactivity floor. The batch retains
        // these nodes independently of the ops tree's resident height.
        self.graft_roots
            .extend_to::<F, N>(*batch.grafted.leaves() as usize, &batch.inner.journal_batch);
        self.graft_roots
            .release_below_floor::<N>(self.any.inactivity_floor_loc);
        Arc::make_mut(&mut self.grafted_tree).apply_batch(&batch.grafted)?;
        self.root = batch.canonical_root;
        self.ops_root_witness = batch.ops_root_witness.clone();
        self.update_metrics();
        Ok(self)
    }
}

#[commonware_macros::stability(ALPHA)]
impl<F, E, C, I, H, U, const N: usize, S> Db<F, E, C, I, H, U, N, S>
where
    F: merkle::Graftable,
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
    /// It serves the ops-tree proofs state sync needs. Grafted proofs require the live bitmap,
    /// which keeps no history, so those remain live-only.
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
        Error<F>,
    > {
        let log;
        (self.any, log) = self.any.snapshot().await?;
        Ok((self, log))
    }
}

/// Compute the safe sync boundary from the chunk-aligned inactivity floor and the current
/// ops-tree size.
///
/// `floor_chunks` is the inactivity floor expressed in bitmap chunks (`floor / CHUNK_SIZE_BITS`),
/// not the number of physically pruned chunks. Shared by the DB and speculative batch wrappers,
/// which both derive it from the inactivity floor so they report the same range start.
pub(crate) fn sync_boundary<F: Graftable, const N: usize>(
    mut floor_chunks: u64,
    ops_leaves: u64,
) -> Location<F> {
    let chunk_bits = bitmap::Prunable::<N>::CHUNK_SIZE_BITS;
    let grafting_height = grafting::height::<N>();

    while floor_chunks > 0 {
        let required_ops = pair_absorption_threshold::<F, N>(floor_chunks).unwrap_or_else(|| {
            let youngest_start = (floor_chunks - 1) * chunk_bits;
            let pos = F::subtree_root_position(Location::<F>::new(youngest_start), grafting_height);
            F::peak_birth_size(pos, grafting_height)
        });

        if ops_leaves >= required_ops {
            break;
        }
        floor_chunks -= 1;
    }

    Location::new(floor_chunks * chunk_bits)
}

/// For the youngest of `chunk_count` chunks, return the `peak_birth_size` of its
/// chunk-pair parent at height `gh+1`. Returns `None` for families without delayed merges
/// (where `peak_birth_size` at height `gh` equals the chunk boundary).
pub(super) fn pair_absorption_threshold<F: Graftable, const N: usize>(
    chunk_count: u64,
) -> Option<u64> {
    if chunk_count == 0 {
        return None;
    }

    let grafting_height = grafting::height::<N>();
    let youngest = chunk_count - 1;
    let youngest_start = youngest << grafting_height;
    let youngest_end = (youngest + 1) << grafting_height;
    let youngest_pos =
        F::subtree_root_position(Location::<F>::new(youngest_start), grafting_height);

    if F::peak_birth_size(youngest_pos, grafting_height) <= youngest_end {
        return None;
    }

    let pair_chunk = youngest & !1;
    let pair_start = pair_chunk << grafting_height;
    let pair_pos = F::subtree_root_position(Location::<F>::new(pair_start), grafting_height + 1);
    Some(F::peak_birth_size(pair_pos, grafting_height + 1))
}

/// The bitmap's incomplete trailing chunk and the number of bits in it, or `None` if the bitmap
/// is empty or its bits end exactly on a chunk boundary.
pub(super) fn partial_chunk<B: bitmap::Readable<N>, const N: usize>(
    bitmap: &B,
) -> Option<([u8; N], u64)> {
    let next_bit = bitmap.len() % bitmap::Prunable::<N>::CHUNK_SIZE_BITS;
    if next_bit == 0 {
        return None;
    }
    let (last_chunk, _) = bitmap.last_chunk();
    Some((last_chunk, next_bit))
}

/// Return the graftable chunk count, enforcing the pending and pruning invariants.
///
/// Returns [`Error::DataCorrupted`] if `complete` and `ops_leaves` imply more than one
/// pending chunk, or if pruning has advanced past the graftable chunk boundary.
pub(super) fn graftable_chunk_window<F: merkle::Graftable>(
    ops_leaves: Location<F>,
    complete: u64,
    pruned: u64,
    grafting_height: u32,
) -> Result<u64, Error<F>> {
    let graftable = grafting::graftable_chunks::<F>(*ops_leaves, grafting_height).min(complete);
    let pending = complete - graftable;
    if pending > 1 {
        return Err(Error::DataCorrupted("multiple pending bitmap chunks"));
    }

    if pruned > graftable {
        return Err(Error::DataCorrupted(
            "pruned chunks exceed graftable chunks",
        ));
    }

    Ok(graftable)
}

/// Returns the bytes of the "pending" chunk if the bitmap currently has one, else `None`.
///
/// A chunk is pending when its bits are fully written to the bitmap but its h=G ancestor
/// has not yet been born in the ops tree. At most one chunk is ever in this state (the most
/// recently completed one); see [`super::grafting::graftable_chunks`] for the structural
/// argument.
///
/// The caller must pass a consistent snapshot of `ops_leaves` (the ops tree's leaf count)
/// and the bitmap state. Both inputs are used to derive `graftable_chunks`; deriving them from
/// independent snapshots can violate the pending-window or pruning invariants.
///
/// Returns [`Error::DataCorrupted`] when those invariants are violated.
pub(super) fn pending_chunk<F: merkle::Graftable, B: bitmap::Readable<N>, const N: usize>(
    bitmap: &B,
    ops_leaves: Location<F>,
    grafting_height: u32,
) -> Result<Option<[u8; N]>, Error<F>> {
    let complete = Widen::widen(bitmap.complete_chunks());
    let graftable = graftable_chunk_window(
        ops_leaves,
        complete,
        Widen::widen(bitmap.pruned_chunks()),
        grafting_height,
    )?;
    if complete - graftable != 1 {
        return Ok(None);
    }
    Ok(Some(bitmap.get_chunk(graftable as usize)))
}

/// Compute the canonical root from the ops root, grafted tree root, and optional pending /
/// partial chunk digests.
///
/// See [Canonical root structure](super::proof#canonical-root-structure) for the full layout.
/// The pending and partial inputs are independent: either, both, or neither may be set, and
/// pending precedes partial in hash order when both are present.
///
/// # Collision resistance
///
/// `pending` contributes `D` bytes when present; `partial` contributes `D + 8` bytes (`D` =
/// digest size). Different fixed lengths, so the two cannot produce the same input bytes,
/// even when their digests are identical. Collisions reduce to H.
pub(super) fn combine_roots<H: Hasher>(
    ops_root: &H::Digest,
    grafted_root: &H::Digest,
    pending: Option<&H::Digest>,
    partial: Option<(u64, &H::Digest)>,
) -> H::Digest {
    let hasher = qmdb::hasher::<H>();
    match (pending, partial) {
        (None, None) => hasher.hash(&[ops_root.as_ref(), grafted_root.as_ref()]),
        (Some(pe), None) => hasher.hash(&[ops_root.as_ref(), grafted_root.as_ref(), pe.as_ref()]),
        (None, Some((nb, p))) => {
            let nb_bytes = nb.to_be_bytes();
            hasher.hash(&[
                ops_root.as_ref(),
                grafted_root.as_ref(),
                nb_bytes.as_slice(),
                p.as_ref(),
            ])
        }
        (Some(pe), Some((nb, p))) => {
            let nb_bytes = nb.to_be_bytes();
            hasher.hash(&[
                ops_root.as_ref(),
                grafted_root.as_ref(),
                pe.as_ref(),
                nb_bytes.as_slice(),
                p.as_ref(),
            ])
        }
    }
}

/// Gather the components that bind an ops root to a canonical [Db] root using nodes held in memory.
///
/// See the [Root structure](super) section in the module documentation.
///
/// `ops_leaves`, `status`, and `storage` must describe the same snapshot so the pending
/// chunk is identified at the correct grafting boundary.
pub(super) fn compute_ops_root_witness<
    F: merkle::Graftable,
    H: Hasher,
    B: bitmap::Readable<N>,
    S: Readable<Family = F, Digest = H::Digest>,
    const N: usize,
>(
    status: &B,
    storage: &S,
    ops_leaves: Location<F>,
    inactivity_floor: Location<F>,
) -> Result<OpsRootWitness<F, H::Digest>, Error<F>> {
    let grafting_height = grafting::height::<N>();
    let grafted_root = compute_grafted_root::<F, H>(storage, inactivity_floor, grafting_height)?;
    let hasher = qmdb::hasher::<H>();

    // The partial chunk is at `status.complete_chunks()`, while a pending chunk is at the
    // graftable boundary. In MMB at grafting height >= 3, both can coexist.
    let pending_chunk_digest = pending_chunk::<F, B, N>(status, ops_leaves, grafting_height)?
        .map(|chunk| hasher.digest(&chunk))
        .try_into()
        .expect("pending_chunk must be consistent with family");
    let partial_chunk =
        partial_chunk::<B, N>(status).map(|(chunk, next_bit)| (next_bit, hasher.digest(&chunk)));
    Ok(OpsRootWitness {
        grafted_root,
        pending_chunk_digest,
        partial_chunk,
    })
}

/// Rebuild the grafted overlay tree from the ops tree and bitmap, and compute the witness that
/// binds the ops root to the canonical db root. Returns the grafted tree, the retained graft roots,
/// and the witness.
pub(super) async fn rebuild_grafted_tree<F, H, S, const N: usize>(
    bitmap: &impl bitmap::Readable<N>,
    pinned_nodes: Vec<H::Digest>,
    ops_tree: &(impl MerkleStorage<F, Digest = H::Digest> + Readable<Family = F, Digest = H::Digest>),
    inactivity_floor: Location<F>,
    strategy: &S,
) -> Result<
    (
        Mem<F, H::Digest>,
        GraftRoots<H::Digest>,
        OpsRootWitness<F, H::Digest>,
    ),
    Error<F>,
>
where
    F: merkle::Graftable,
    H: Hasher,
    S: Strategy,
{
    let ops_leaves = Location::<F>::try_from(MerkleStorage::size(ops_tree))?;
    let (grafted_tree, mut graft_roots) =
        build_grafted_tree::<F, H, S, N>(bitmap, pinned_nodes, ops_tree, ops_leaves, strategy)
            .await?;
    graft_roots.release_below_floor::<N>(inactivity_floor);
    let storage =
        grafting::Storage::<F, H, _, _>::new(&grafted_tree, grafting::height::<N>(), ops_tree);
    let witness =
        compute_ops_root_witness::<F, H, _, _, N>(bitmap, &storage, ops_leaves, inactivity_floor)?;
    Ok((grafted_tree, graft_roots, witness))
}

/// Compute the root of the grafted structure from its peaks held in memory.
///
/// Only **graftable** chunks (those whose h=G ancestor has been born in the ops tree) are
/// committed by the grafted tree. The most recently completed but ungraftable chunk, if
/// any, is hashed into the canonical root directly by [`combine_roots`] as the pending
/// chunk, not by this function.
fn compute_grafted_root<F: merkle::Graftable, H: Hasher>(
    storage: &impl Readable<Family = F, Digest = H::Digest>,
    inactivity_floor: Location<F>,
    grafting_height: u32,
) -> Result<H::Digest, Error<F>> {
    let size = storage.size();
    let leaves = Location::try_from(size)?;

    // Collect peak digests of the grafted structure, which has at most `MAX_PINNED_NODES` peaks.
    let mut peaks = [H::Digest::EMPTY; merkle::MAX_PINNED_NODES];
    let mut count = 0;
    for (peak_pos, _) in F::peaks(size) {
        peaks[count] = storage
            .get_node(peak_pos)
            .ok_or_else(|| merkle::Error::<F>::MissingNode(peak_pos))?;
        count += 1;
    }

    let inactive_peaks =
        grafting::chunk_aligned_inactive_peaks::<F>(leaves, inactivity_floor, grafting_height)?;
    let hasher = qmdb::hasher::<H>();

    // Every peak the storage layer surfaces is either a grafted-tree node (graftable chunks already
    // incorporate `hash(chunk || h_G_node)`), an ops node above G (hashed normally), or an ops node
    // below G (raw, because its chunk is pending and its digest is hashed directly into the
    // canonical root rather than through the tree). Bagging is a straight fold; no per-chunk
    // transformation is needed.
    Ok(hasher.root(leaves, inactive_peaks, peaks[..count].iter())?)
}

/// Resolve each bitmap chunk's covering ops-tree node, returning
/// `(chunk_idx, chunk_ops_digest, chunk)` triples ready for
/// [`grafting::grafted_leaf_digests`].
///
/// Callers must pass only **graftable** chunks (those whose h=G ancestor has already been born in
/// the ops tree). Each graftable chunk has exactly one covering ops node at height G, looked up via
/// [`merkle::Family::subtree_root_position`]. Chunk indices must be strictly increasing.
pub(super) async fn read_graft_inputs<F: merkle::Graftable, D: Digest, const N: usize>(
    ops_tree: &impl MerkleStorage<F, Digest = D>,
    chunks: impl IntoIterator<Item = (usize, [u8; N])>,
) -> Result<Vec<(usize, D, [u8; N])>, Error<F>> {
    // Each graftable chunk has a single h=G ancestor at the deterministic
    // `subtree_root_position(chunk_idx << G, G)`. Its digest is filled in once read.
    let mut inputs: Vec<(usize, D, [u8; N])> = chunks
        .into_iter()
        .map(|(chunk_idx, chunk)| (chunk_idx, D::EMPTY, chunk))
        .collect();
    let positions: Vec<Position<F>> = inputs
        .iter()
        .map(|&(chunk_idx, ..)| graft_root_position::<F, N>(chunk_idx))
        .collect();

    // Chunk indices ascend and subtree roots ascend with their leaf ranges, satisfying
    // `get_nodes`'s ordering requirement.
    let nodes = ops_tree.get_nodes(&positions).await?;
    assert_eq!(
        nodes.len(),
        inputs.len(),
        "get_nodes must return one node per position"
    );
    for (input, digest) in inputs.iter_mut().zip(nodes) {
        input.1 = digest;
    }
    Ok(inputs)
}

/// Build a grafted [Mem] from scratch using bitmap chunks and the ops tree, and return it with
/// the graft roots it read.
///
/// For each non-pruned **graftable** chunk (index in `pruned_chunks..graftable_chunks`), reads the
/// ops tree node at the grafting height to compute the grafted leaf (see the
/// [grafted leaf formula](super) in the module documentation).
///
/// The most recently completed chunk may not yet be graftable (its h=G ancestor not yet born);
/// that chunk is **excluded** from the grafted tree and its digest is hashed directly into
/// the canonical root as the pending chunk. The caller must ensure that all ops tree nodes
/// for chunks `>= pruned_chunks` are still accessible in the ops tree (i.e., not pruned from
/// the journal).
///
/// `ops_leaves` must be a single consistent snapshot of `ops_tree.size()` taken in the same
/// instant as the bitmap state.
pub(super) async fn build_grafted_tree<
    F: merkle::Graftable,
    H: Hasher,
    S: Strategy,
    const N: usize,
>(
    bitmap: &impl bitmap::Readable<N>,
    pinned_nodes: Vec<H::Digest>,
    ops_tree: &impl MerkleStorage<F, Digest = H::Digest>,
    ops_leaves: Location<F>,
    strategy: &S,
) -> Result<(Mem<F, H::Digest>, GraftRoots<H::Digest>), Error<F>> {
    let grafting_height = grafting::height::<N>();
    let pruned_chunks = bitmap.pruned_chunks();
    let complete_chunks = bitmap.complete_chunks();
    let graftable_chunks = grafting::graftable_chunks::<F>(*ops_leaves, grafting_height)
        .min(complete_chunks as u64) as usize;
    assert!(
        pruned_chunks <= graftable_chunks && graftable_chunks <= complete_chunks,
        "invariant violated: pruned={pruned_chunks} graftable={graftable_chunks} complete={complete_chunks}"
    );

    // Compute grafted leaves for each unpruned graftable chunk. The pending chunk (if any)
    // sits at index `graftable_chunks` and is excluded; its digest is hashed directly into
    // the canonical root.
    let inputs = read_graft_inputs::<F, _, N>(
        ops_tree,
        (pruned_chunks..graftable_chunks).map(|chunk_idx| (chunk_idx, bitmap.get_chunk(chunk_idx))),
    )
    .await?;
    let graft_roots = GraftRoots {
        start: pruned_chunks,
        roots: inputs.iter().map(|(_, digest, _)| *digest).collect(),
    };
    let leaves = grafting::grafted_leaf_digests::<H, _, N>(strategy, inputs);

    // Build the base grafted tree: either from pruned components or empty.
    let mut grafted_tree = if pruned_chunks > 0 {
        let grafted_pruning_boundary = Location::<F>::new(pruned_chunks as u64);
        Mem::from_components(Vec::new(), grafted_pruning_boundary, pinned_nodes)
            .map_err(|_| Error::<F>::DataCorrupted("grafted tree rebuild failed"))?
    } else {
        Mem::new()
    };

    // Add each grafted leaf digest.
    if !leaves.is_empty() {
        let batch = {
            let batch = grafted_tree.new_batch_with_strategy(strategy.clone());
            let batch = batch.add_leaf_digests(leaves.iter().map(|&(_, digest)| digest));
            let grafted_hasher = grafting::hasher::<F, H>(grafting_height);
            batch.merkleize(&grafted_tree, &grafted_hasher)
        };
        grafted_tree.apply_batch(&batch)?;
    }

    Ok((grafted_tree, graft_roots))
}

/// Load the metadata and recover the pruning state persisted by previous runs.
///
/// The metadata store holds two kinds of entries (keyed by prefix):
/// - **Pruned chunks count** ([PRUNED_CHUNKS_PREFIX]): the number of bitmap chunks that have been
///   pruned. This tells us where the active portion of the bitmap begins.
/// - **Pinned node digests** ([NODE_PREFIX]): grafted tree digests at peak positions whose
///   underlying data has been pruned. These are needed to recompute the grafted tree root without
///   the pruned chunks.
///
/// Returns `(metadata_handle, pruned_chunks, pinned_node_digests)`.
pub(super) async fn init_metadata<F: merkle::Graftable, E: Context, D: Digest>(
    context: E,
    partition: &str,
) -> Result<(Metadata<E, U64, Vec<u8>>, usize, Vec<D>), Error<F>> {
    let metadata_cfg = MConfig {
        partition: partition.into(),
        codec_config: ((0..).into(), ()),
    };
    let metadata =
        Metadata::<_, U64, Vec<u8>>::init(context.child("metadata"), metadata_cfg).await?;

    let key = U64::new(PRUNED_CHUNKS_PREFIX, 0);
    let pruned_chunks = match metadata.get(&key) {
        Some(bytes) => u64::from_be_bytes(bytes.as_slice().try_into().map_err(|_| {
            error!("pruned chunks value not a valid u64");
            Error::<F>::DataCorrupted("pruned chunks value not a valid u64")
        })?),
        None => {
            warn!("bitmap metadata does not contain pruned chunks, initializing as empty");
            0
        }
    } as usize;

    // Load pinned nodes if database was pruned. We use nodes_to_pin on the grafted leaf count
    // to determine how many peaks to read. (Multiplying pruned_chunks by chunk_size is a
    // left-shift, preserving popcount, so the peak count is the same in grafted or ops space.)
    let pinned_nodes = if pruned_chunks > 0 {
        let pruned_loc = Location::<F>::new(pruned_chunks as u64);
        if !pruned_loc.is_valid() {
            return Err(Error::DataCorrupted("pruned chunks exceeds MAX_LEAVES"));
        }
        let mut pinned = Vec::new();
        for (index, _pos) in F::nodes_to_pin(pruned_loc).enumerate() {
            let metadata_key = U64::new(NODE_PREFIX, index as u64);
            let Some(bytes) = metadata.get(&metadata_key) else {
                return Err(Error::DataCorrupted(
                    "missing pinned node in grafted tree metadata",
                ));
            };
            let digest = D::decode(Copying(bytes))
                .map_err(|_| Error::<F>::DataCorrupted("invalid pinned node digest"))?;
            pinned.push(digest);
        }
        pinned
    } else {
        Vec::new()
    };

    Ok((metadata, pruned_chunks, pinned_nodes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        journal::contiguous::{fixed::Config as FConfig, variable::Config as VConfig},
        merkle::{Bagging::ForwardFold, hasher::Standard as StandardHasher, mmb, mmr},
        qmdb::{
            any::{
                test::{Choice, Inspect as _, Script, test_any_db_start_sync_recovery},
                traits::{DbAny, UnmerkleizedBatch as _},
            },
            current::{
                BitmapPrunedBits, Config, MerkleConfig,
                tests::{fixed_config, variable_config},
                unordered::{fixed, variable},
            },
            floor::Hold,
            sync::source::tests::{assert_snapshot_serves, serve_encoded, snapshot_requests},
        },
        translator::{OneCap, TwoCap},
    };
    use commonware_codec::FixedSize as _;
    use commonware_cryptography::{Crc32, Sha256, crc32, sha256};
    use commonware_macros::test_traced;
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Error as RuntimeError, Runner as _, Storage as _, Supervisor as _, deterministic,
        mocks::{DeferredRemoveContext, MutationFaultContext, MutationFaults},
        reschedule,
    };
    use commonware_utils::{NZU64, bitmap::Prunable as PrunableBitMap, probability};
    use std::future::Future;

    const N: usize = sha256::Digest::SIZE;

    #[test]
    fn partial_chunk_single_bit() {
        let mut bm = PrunableBitMap::<N>::new();
        bm.push(true);
        let result = partial_chunk::<PrunableBitMap<N>, N>(&bm);
        assert!(result.is_some());
        let (chunk, next_bit) = result.unwrap();
        assert_eq!(next_bit, 1);
        assert_eq!(chunk[0], 1); // bit 0 set
    }

    #[test]
    fn partial_chunk_aligned() {
        let mut bm = PrunableBitMap::<N>::new();
        for _ in 0..PrunableBitMap::<N>::CHUNK_SIZE_BITS {
            bm.push(true);
        }
        let result = partial_chunk::<PrunableBitMap<N>, N>(&bm);
        assert!(result.is_none());
    }

    #[test]
    fn partial_chunk_partial() {
        let mut bm = PrunableBitMap::<N>::new();
        for _ in 0..(PrunableBitMap::<N>::CHUNK_SIZE_BITS + 5) {
            bm.push(true);
        }
        let result = partial_chunk::<PrunableBitMap<N>, N>(&bm);
        assert!(result.is_some());
        let (_chunk, next_bit) = result.unwrap();
        assert_eq!(next_bit, 5);
    }

    #[test]
    fn partial_chunk_empty() {
        // An empty bitmap has no partial chunk, and must not panic on `last_chunk`.
        let bm = PrunableBitMap::<N>::new();
        assert!(partial_chunk::<PrunableBitMap<N>, N>(&bm).is_none());
    }

    #[test]
    fn partial_chunk_fully_pruned() {
        // A fully-pruned bitmap is chunk-aligned but its backing store is empty; still no partial
        // chunk, and must not panic on `last_chunk`.
        let bm = PrunableBitMap::<N>::new_with_pruned_chunks(1).unwrap();
        assert!(partial_chunk::<PrunableBitMap<N>, N>(&bm).is_none());
    }

    #[test]
    fn combine_roots_deterministic() {
        let ops = Sha256::hash(&[b"ops"]);
        let grafted = Sha256::hash(&[b"grafted"]);
        let r1 = combine_roots::<Sha256>(&ops, &grafted, None, None);
        let r2 = combine_roots::<Sha256>(&ops, &grafted, None, None);
        assert_eq!(r1, r2);
    }

    #[test]
    fn combine_roots_with_partial_differs() {
        let ops = Sha256::hash(&[b"ops"]);
        let grafted = Sha256::hash(&[b"grafted"]);
        let partial_digest = Sha256::hash(&[b"partial"]);

        let without = combine_roots::<Sha256>(&ops, &grafted, None, None);
        let with = combine_roots::<Sha256>(&ops, &grafted, None, Some((5, &partial_digest)));
        assert_ne!(without, with);
    }

    #[test]
    fn combine_roots_with_pending_differs() {
        let ops = Sha256::hash(&[b"ops"]);
        let grafted = Sha256::hash(&[b"grafted"]);
        let pending_digest = Sha256::hash(&[b"pending"]);

        let without = combine_roots::<Sha256>(&ops, &grafted, None, None);
        let with = combine_roots::<Sha256>(&ops, &grafted, Some(&pending_digest), None);
        assert_ne!(without, with);
    }

    #[test]
    fn combine_roots_pending_and_partial_independent() {
        let ops = Sha256::hash(&[b"ops"]);
        let grafted = Sha256::hash(&[b"grafted"]);
        let pending_digest = Sha256::hash(&[b"pending"]);
        let partial_digest = Sha256::hash(&[b"partial"]);

        let only_pending = combine_roots::<Sha256>(&ops, &grafted, Some(&pending_digest), None);
        let only_partial =
            combine_roots::<Sha256>(&ops, &grafted, None, Some((5, &partial_digest)));
        let both = combine_roots::<Sha256>(
            &ops,
            &grafted,
            Some(&pending_digest),
            Some((5, &partial_digest)),
        );
        assert_ne!(only_pending, only_partial);
        assert_ne!(only_pending, both);
        assert_ne!(only_partial, both);
    }

    #[test]
    fn combine_roots_different_ops_root() {
        let ops_a = Sha256::hash(&[b"ops_a"]);
        let ops_b = Sha256::hash(&[b"ops_b"]);
        let grafted = Sha256::hash(&[b"grafted"]);

        let r1 = combine_roots::<Sha256>(&ops_a, &grafted, None, None);
        let r2 = combine_roots::<Sha256>(&ops_b, &grafted, None, None);
        assert_ne!(r1, r2);
    }

    /// Pin the canonical-root format down to the byte. A change to `combine_roots`'s hash
    /// pre-image (e.g., reordering, dropping a length tag, swapping pending/partial order)
    /// would silently break wire compatibility; this test catches that.
    #[test]
    fn combine_roots_format_golden() {
        let hasher = StandardHasher::<Sha256>::new(ForwardFold);
        let ops = Sha256::hash(&[b"ops"]);
        let grafted = Sha256::hash(&[b"grafted"]);
        let pending = Sha256::hash(&[b"pending"]);
        let partial = Sha256::hash(&[b"partial"]);
        let next_bit: u64 = 0x1122_3344_5566_7788;

        // Neither pending nor partial.
        assert_eq!(
            combine_roots::<Sha256>(&ops, &grafted, None, None),
            hasher.hash(&[ops.as_ref(), grafted.as_ref()])
        );

        // Pending only.
        assert_eq!(
            combine_roots::<Sha256>(&ops, &grafted, Some(&pending), None),
            hasher.hash(&[ops.as_ref(), grafted.as_ref(), pending.as_ref()])
        );

        // Partial only.
        assert_eq!(
            combine_roots::<Sha256>(&ops, &grafted, None, Some((next_bit, &partial))),
            hasher.hash(&[
                ops.as_ref(),
                grafted.as_ref(),
                next_bit.to_be_bytes().as_slice(),
                partial.as_ref(),
            ])
        );

        // Both: pending precedes partial.
        assert_eq!(
            combine_roots::<Sha256>(&ops, &grafted, Some(&pending), Some((next_bit, &partial))),
            hasher.hash(&[
                ops.as_ref(),
                grafted.as_ref(),
                pending.as_ref(),
                next_bit.to_be_bytes().as_slice(),
                partial.as_ref(),
            ])
        );
    }

    type MmrDb = fixed::Db<
        mmr::Family,
        deterministic::Context,
        sha256::Digest,
        sha256::Digest,
        Sha256,
        OneCap,
        32,
        commonware_parallel::Sequential,
    >;
    /// [MmrDb] over storage whose deletions park until a test releases them.
    type DeferredMmrDb = fixed::Db<
        mmr::Family,
        DeferredRemoveContext<deterministic::Context>,
        sha256::Digest,
        sha256::Digest,
        Sha256,
        OneCap,
        32,
        commonware_parallel::Sequential,
    >;
    type MmbDb = fixed::Db<
        mmb::Family,
        deterministic::Context,
        sha256::Digest,
        sha256::Digest,
        Sha256,
        OneCap,
        32,
        commonware_parallel::Sequential,
    >;

    #[boxed]
    async fn populate_fixed_db<F, DB>(db: DB, start: u64, count: u64) -> DB
    where
        F: merkle::Graftable,
        DB: DbAny<Family = F, Key = sha256::Digest, Value = sha256::Digest>,
    {
        let mut batch = db.new_batch();
        for idx in start..start + count {
            let key = Sha256::hash(&[&idx.to_be_bytes()]);
            let value = Sha256::hash(&[&(idx + count).to_be_bytes()]);
            batch = batch.write(key, Some(value));
        }
        let merkleized = batch.merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        db.commit().await.unwrap()
    }

    /// A child batch must read and merkleize to the same canonical root, including the grafted
    /// and bitmap layers, whether its parent is unapplied or already applied.
    #[test_traced]
    fn test_merkleize_after_compatible_ancestor_apply_matches() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            let db = MmrDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>("resume-after-apply"),
                None,
            )
            .await
            .unwrap();

            // Churn so activity bits and the floor have real work to do.
            let db = populate_fixed_db::<mmr::Family, _>(db, 0, 40).await;
            let db = populate_fixed_db::<mmr::Family, _>(db, 0, 40).await;

            let hot = Sha256::hash(&[&0u64.to_be_bytes()]);
            let cold = Sha256::hash(&[&1u64.to_be_bytes()]);
            let untouched = Sha256::hash(&[&2u64.to_be_bytes()]);

            // The children's parent, merkleized but not yet applied.
            let parent_write = Sha256::hash(&[b"parent-write"]);
            let parent = db
                .new_batch()
                .write(hot, Some(parent_write))
                .merkleize(&db)
                .await
                .unwrap();

            // Two identical children built on the unapplied parent.
            let child_write = Sha256::hash(&[b"child-write"]);
            let build =
                |parent: &Arc<crate::qmdb::current::batch::MerkleizedBatch<_, _, _, 32, _>>| {
                    parent
                        .new_batch::<Sha256>()
                        .write(cold, Some(child_write))
                        .write(hot, Some(child_write))
                };

            // Path A. Merkleize while the parent is unapplied.
            let child_pre = build(&parent);
            let read_pre = child_pre.get(&untouched, &db).await.unwrap();

            // No batch in the chain writes key 2, so the database answers it.
            assert_eq!(read_pre, Some(Sha256::hash(&[&42u64.to_be_bytes()])));
            let root_pre = child_pre.merkleize(&db).await.unwrap().root();

            // Apply the parent.
            let db = db.apply_batch(parent.clone()).await.unwrap();

            // Path B. An identical child reads and merkleizes against the post-apply database.
            let child_post = build(&parent);
            let read_post = child_post.get(&untouched, &db).await.unwrap();
            assert_eq!(
                read_pre, read_post,
                "a database read must not change when the parent is applied"
            );
            let child_post = child_post.merkleize(&db).await.unwrap();
            assert_eq!(
                root_pre,
                child_post.root(),
                "canonical root must not depend on whether the parent is applied",
            );

            // The post-merkleized child applies cleanly and lands the same root.
            let db = db.apply_batch(child_post).await.unwrap();
            assert_eq!(db.root(), root_pre);
            assert_eq!(db.get(&hot).await.unwrap(), Some(child_write));
            assert_eq!(db.get(&cold).await.unwrap(), Some(child_write));

            db.destroy().await.unwrap();
        });
    }

    /// After one sibling is applied, reads through the other and through its child return
    /// `StaleRead`, while merkleizing the child returns `StaleBatch`. The test covers the current
    /// layer's delegation to the inner batch and its bitmap work.
    #[test_traced]
    fn test_stale_fork_reads_and_merkleizes_refuse() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            let db = MmrDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>("stale-fork-refuse"),
                None,
            )
            .await
            .unwrap();
            let db = populate_fixed_db::<mmr::Family, _>(db, 0, 8).await;

            let hot = Sha256::hash(&[&0u64.to_be_bytes()]);
            let winner = db
                .new_batch()
                .write(hot, Some(Sha256::hash(&[b"winner"])))
                .merkleize(&db)
                .await
                .unwrap();
            let loser = db
                .new_batch()
                .write(hot, Some(Sha256::hash(&[b"loser"])))
                .merkleize(&db)
                .await
                .unwrap();
            assert_ne!(winner.root(), loser.root());

            let child = loser
                .new_batch::<Sha256>()
                .write(hot, Some(Sha256::hash(&[b"child"])));
            let db = db.apply_batch(winner).await.unwrap();

            assert!(matches!(child.get(&hot, &db).await, Err(Error::StaleRead)));
            assert!(matches!(loser.get(&hot, &db).await, Err(Error::StaleRead)));
            assert!(matches!(child.merkleize(&db).await, Err(Error::StaleBatch)));

            db.destroy().await.unwrap();
        });
    }

    /// A child built before its parent was applied merkleizes to the same root after the
    /// database prunes past the chain's recorded database boundary, including the grafted and
    /// bitmap layers.
    #[test_traced]
    fn test_current_merkleize_across_prune() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            let db = MmrDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>("across-prune"),
                None,
            )
            .await
            .unwrap();
            let db = populate_fixed_db::<mmr::Family, _>(db, 0, 140).await;
            let base = db.bounds().end;

            // The parent rewrites every active key, so its floor raise moves past the chain's
            // recorded boundary and far enough that the chunk-quantized sync boundary lands
            // beyond it.
            let mut parent = db.new_batch();
            for idx in 0..140u64 {
                let key = Sha256::hash(&[&idx.to_be_bytes()]);
                parent = parent.write(key, Some(Sha256::hash(&[b"rewrite"])));
            }
            let parent = parent.merkleize(&db).await.unwrap();

            // Two identical children built before the apply.
            let build =
                |parent: &Arc<crate::qmdb::current::batch::MerkleizedBatch<_, _, _, 32, _>>| {
                    let mut child = parent.new_batch::<Sha256>();
                    for idx in 100..140u64 {
                        let key = Sha256::hash(&[&idx.to_be_bytes()]);
                        child = child.write(key, Some(Sha256::fill(1)));
                    }
                    child
                };
            let child = build(&parent);
            let expected = build(&parent).merkleize(&db).await.unwrap().root();

            // Apply the parent and prune past the chain's recorded boundary.
            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();
            let boundary = db.sync_boundary();
            assert!(boundary > base);
            let db = db.prune(boundary).await.unwrap();
            assert!(*db.bounds().start > 0, "the prune must remove history");

            // The child built before the apply still merkleizes to the same root.
            let merkleized = child.merkleize(&db).await.unwrap();
            assert_eq!(merkleized.root(), expected);

            db.destroy().await.unwrap();
        });
    }

    /// A snapshot serves what the operations log served at capture while the database updates
    /// the captured keys, flipping their activity bits and raising the floor past a bitmap chunk,
    /// and prunes past them.
    #[test_traced]
    fn test_snapshot_serves_like_live_log() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            let db = MmrDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>("snapshot-churn"),
                None,
            )
            .await
            .unwrap();
            let db = populate_fixed_db::<mmr::Family, _>(db, 0, 10).await;
            let earlier = db.bounds().end;
            let db = populate_fixed_db::<mmr::Family, _>(db, 10, 10).await;
            let latest = db.bounds().end;
            let requests = snapshot_requests(earlier, latest);
            let expected = serve_encoded(&db.any, &requests).await;
            let (mut db, snapshot) = db.snapshot().await.unwrap();

            let mut rounds = 0;
            while db.sync_boundary() <= latest {
                rounds += 1;
                assert!(
                    rounds <= 64,
                    "floor never rose past the captured operations"
                );
                db = populate_fixed_db::<mmr::Family, _>(db, 0, 20).await;
            }
            let boundary = db.sync_boundary();
            db = db.prune(boundary).await.unwrap();
            assert!(db.bounds().start >= latest);
            assert_snapshot_serves(&snapshot, &requests, &expected, latest).await;

            db.destroy().await.unwrap();
        });
    }
    /// Reading a retained graft root never consults the fallback tree, even after a prefix release.
    #[test]
    fn test_retained_graft_reads() {
        struct NoReads;
        impl Readable for NoReads {
            type Family = mmr::Family;
            type Digest = sha256::Digest;

            fn size(&self) -> Position<mmr::Family> {
                unreachable!()
            }

            fn get_node(&self, _: Position<mmr::Family>) -> Option<Self::Digest> {
                panic!("retained graft reads must not reach the fallback tree")
            }
        }
        let digest = Sha256::hash(&[b"ops"]);
        let mut graft_roots = GraftRoots {
            start: 4,
            roots: VecDeque::from([digest; 3]),
        };
        graft_roots.release_below_floor::<32>(Location::<mmr::Family>::new(5 * 256));
        assert!(graft_roots.get(4).is_none());
        for chunk in 5..7 {
            assert_eq!(
                graft_roots
                    .get_or_read::<mmr::Family, 32>(chunk, &NoReads)
                    .unwrap(),
                digest
            );
        }
    }

    type GraftRootsDb<F> = fixed::Db<
        F,
        deterministic::Context,
        sha256::Digest,
        sha256::Digest,
        Sha256,
        OneCap,
        32,
        commonware_parallel::Sequential,
    >;

    /// Retains graft roots across commits, releases them as the inactivity floor advances, and
    /// rebuilds the same roots on reopen both before and after a prune.
    async fn graft_roots_lifecycle<F: Graftable>(ctx: deterministic::Context) {
        // Roots are retained from the chunk containing the inactivity floor, capped at the end of
        // the retained roots.
        fn retained_start<F: Graftable>(db: &GraftRootsDb<F>) -> usize {
            let floor_chunk = (*db.any.inactivity_floor_loc / 256) as usize;
            floor_chunk.min(db.graft_roots.end())
        }

        let config = fixed_config::<OneCap>("graft-roots");
        let mut db = GraftRootsDb::<F>::init(ctx.child("initial"), config.clone(), None)
            .await
            .unwrap();
        assert_eq!(db.graft_roots.end(), 0);

        // Each round overwrites the same keys, deactivating the previous round's operations so
        // the inactivity floor advances.
        for round in 0u64..4 {
            let mut batch = db.new_batch();
            for idx in 0u64..1024 {
                batch = batch.write(
                    Sha256::hash(&[&idx.to_be_bytes()]),
                    Some(Sha256::hash(&[&round.to_be_bytes()])),
                );
            }
            let parent = batch.merkleize(&db).await.unwrap();

            // Apply a child of the unapplied parent after dropping the parent. Applying the child
            // also retains the roots the parent made graftable.
            let child = parent
                .new_batch::<Sha256>()
                .write(
                    Sha256::hash(&[b"child"]),
                    Some(Sha256::hash(&[&round.to_be_bytes()])),
                )
                .merkleize(&db)
                .await
                .unwrap();
            drop(parent);
            db = db.apply_batch(child).await.unwrap();
            db = db.commit().await.unwrap();

            // The retained roots run from the retained start to the grafted tree's leaf count and
            // match the ops tree.
            assert_eq!(db.graft_roots.end(), *db.grafted_tree.leaves() as usize);
            assert_eq!(db.graft_roots.start, retained_start(&db));
            for chunk in db.graft_roots.start..db.graft_roots.end() {
                let pos = graft_root_position::<F, 32>(chunk);
                assert_eq!(
                    db.graft_roots.get(chunk),
                    db.any
                        .log
                        .merkle
                        .get_node(&db.any.log.journal, &db.any.log.hasher, pos)
                        .await
                        .unwrap()
                );
            }
        }
        assert!(
            db.graft_roots.start > db.any.bitmap.pruned_chunks(),
            "the advancing floor must release roots before any prune"
        );

        // Reopening before any prune rebuilds the same roots.
        let (start, roots, root) = (
            db.graft_roots.start,
            db.graft_roots.roots.clone(),
            db.root(),
        );
        drop(db);
        let mut db = GraftRootsDb::<F>::init(ctx.child("unpruned"), config.clone(), None)
            .await
            .unwrap();
        assert_eq!(db.root(), root);
        assert_eq!(db.graft_roots.start, start);
        assert_eq!(db.graft_roots.roots, roots);

        // Pruning to the sync boundary leaves the retained roots unchanged, since the floor has
        // already passed every pruned chunk, and reopening after the prune rebuilds the same roots.
        let boundary = db.sync_boundary();
        assert!(*boundary >= 256);
        db = db.prune(boundary).await.unwrap();
        assert_eq!(db.graft_roots.start, start);
        assert_eq!(db.graft_roots.roots, roots);
        assert!(db.graft_roots.start >= db.any.bitmap.pruned_chunks());
        let root = db.root();
        drop(db);
        let db = GraftRootsDb::<F>::init(ctx.child("reopened"), config, None)
            .await
            .unwrap();
        assert_eq!(db.root(), root);
        assert_eq!(db.graft_roots.start, start);
        assert_eq!(db.graft_roots.roots, roots);
        db.destroy().await.unwrap();
    }

    #[test]
    fn test_graft_roots_lifecycle_mmr() {
        deterministic::Runner::default().start(graft_roots_lifecycle::<mmr::Family>);
    }

    #[test]
    fn test_graft_roots_lifecycle_mmb() {
        deterministic::Runner::default().start(graft_roots_lifecycle::<mmb::Family>);
    }

    /// A child that dirties chunks only its unapplied parent made graftable reads their ops roots
    /// from the chain, and merkleizes to the root a reopened database rebuilds from storage.
    async fn graft_roots_from_unapplied_parent<F: Graftable>(ctx: deterministic::Context) {
        let config = fixed_config::<OneCap>("graft-roots-unapplied-parent");
        let db = GraftRootsDb::<F>::init(ctx.child("initial"), config.clone(), None)
            .await
            .unwrap();
        let keys: Vec<_> = (0u64..1024)
            .map(|idx| Sha256::hash(&[&idx.to_be_bytes()]))
            .collect();
        let mut parent = db.new_batch();
        for &key in &keys {
            parent = parent.write(key, Some(Sha256::hash(&[b"parent"])));
        }
        let parent = parent.merkleize(&db).await.unwrap();

        // Rewriting every key deactivates the parent's operations. That dirties every chunk the
        // parent made graftable, and the database retains none of their roots yet.
        let mut child = parent.new_batch::<Sha256>();
        for &key in &keys {
            child = child.write(key, Some(Sha256::hash(&[b"child"])));
        }
        assert_eq!(db.graft_roots.end(), 0);
        let child = child.merkleize(&db).await.unwrap();
        let root = child.root();

        // Applying the chain and reopening both reproduce the child's merkleized root.
        let db = db.apply_batch(parent).await.unwrap();
        assert!(
            db.graft_roots.end() > 0,
            "the parent must make chunks graftable"
        );
        let db = db.apply_batch(child).await.unwrap();
        let db = db.commit().await.unwrap();
        assert_eq!(db.root(), root);
        drop(db);
        let db = GraftRootsDb::<F>::init(ctx.child("reopened"), config, None)
            .await
            .unwrap();
        assert_eq!(db.root(), root);
        db.destroy().await.unwrap();
    }

    #[test]
    fn test_graft_roots_from_unapplied_parent_mmr() {
        deterministic::Runner::default().start(graft_roots_from_unapplied_parent::<mmr::Family>);
    }

    #[test]
    fn test_graft_roots_from_unapplied_parent_mmb() {
        deterministic::Runner::default().start(graft_roots_from_unapplied_parent::<mmb::Family>);
    }

    /// `operations()` on a current batch must cover exactly the batch's own applied range
    /// in the ops log.
    #[test_traced]
    fn test_operations_match_applied_range() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            let db = MmrDb::init(
                ctx.child("db"),
                fixed_config::<OneCap>("operations-match-applied-range"),
                None,
            )
            .await
            .unwrap();
            let db = populate_fixed_db::<mmr::Family, _>(db, 0, 8).await;

            let mut batch = db.new_batch();
            for idx in 0..4u64 {
                let key = Sha256::hash(&[&idx.to_be_bytes()]);
                let value = Sha256::hash(&[&(idx + 100).to_be_bytes()]);
                batch = batch.write(key, Some(value));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            let (start, ops) = merkleized.operations();
            let applied_start = db.bounds().end;
            let db = db.apply_batch(merkleized).await.unwrap();
            let range = applied_start..db.bounds().end;
            assert_eq!(start, range.start);
            assert_eq!(*start + ops.len() as u64, *range.end);
            db.destroy().await.unwrap();
        });
    }

    /// State committed via an awaited start_sync handle is recovered on reopen, including the
    /// grafted bitmap contribution to the root.
    #[test_traced]
    fn test_start_sync_recovery() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            let db = MmrDb::init(
                ctx.child("first"),
                fixed_config::<OneCap>("start-sync-recovery"),
                None,
            )
            .await
            .unwrap();
            test_any_db_start_sync_recovery(
                ctx,
                db,
                |ctx| {
                    Box::pin(async move {
                        MmrDb::init(ctx, fixed_config::<OneCap>("start-sync-recovery"), None)
                            .await
                            .unwrap()
                    })
                },
                |i| Sha256::hash(&[&i.to_be_bytes()]),
            )
            .await;
        });
    }

    /// A prune dropped between the pruning-metadata sync and the log prune must remain
    /// recoverable: the metadata durably records a bitmap boundary derived from a floor that
    /// may exist only in buffered operations, and reopening panics if the recovered floor
    /// lies below that boundary.
    ///
    /// The floor advances past the durable commit's floor through proportional rewrites of every
    /// key, or with `fixed`, through a fixed policy that replaces or evicts every update.
    async fn prune_dropped_before_log_prune(ctx: deterministic::Context, fixed: bool) {
        // Discard unsynced data on reopen so recovery relies only on what prune durably synced.
        ctx.storage_fault_config().write().reopen_flush_rate = probability!(0.0);
        let partition = if fixed {
            "prune-park-fixed"
        } else {
            "prune-park"
        };
        let db = MmrDb::init(
            ctx.child("storage"),
            fixed_config::<OneCap>(partition),
            None,
        )
        .await
        .unwrap();

        // Establish a durable state, then apply (but do not commit) a batch that advances the
        // in-memory floor well past the durable commit's floor.
        let db = populate_fixed_db::<mmr::Family, _>(db, 0, 512).await;
        let durable_floor = db.inactivity_floor();
        let keys: Vec<_> = (0..512u64)
            .map(|idx| Sha256::hash(&[&idx.to_be_bytes()]))
            .collect();
        let (merkleized, expected) = if fixed {
            // Replace every update of a key with an even first byte and evict the rest.
            let replacement = Sha256::hash(&[b"fixed-prune-value"]);
            let value = |key: &sha256::Digest| (key.as_ref()[0] % 2 == 0).then_some(replacement);
            let mut policy = Script::new(usize::MAX, u64::MAX, |key: &sha256::Digest| {
                value(key).map_or(Choice::Evict, Choice::Replace)
            });
            let merkleized = db
                .new_batch()
                .merkleize_with(&db, &mut policy)
                .await
                .unwrap();
            let mut visited: Vec<_> = policy.visited.iter().map(|(_, key, _)| *key).collect();
            visited.sort();
            let mut sorted = keys.clone();
            sorted.sort();
            assert_eq!(visited, sorted);
            let expected: Vec<_> = keys.iter().map(|key| (*key, value(key))).collect();
            (merkleized, expected)
        } else {
            let expected: Vec<_> = (0..512u64)
                .zip(&keys)
                .map(|(idx, key)| (*key, Some(Sha256::hash(&[&(idx + 1024).to_be_bytes()]))))
                .collect();
            let merkleized = expected
                .iter()
                .fold(db.new_batch(), |batch, (key, value)| {
                    batch.write(*key, *value)
                })
                .merkleize(&db)
                .await
                .unwrap();
            (merkleized, expected)
        };
        assert!(expected.iter().any(|(_, value)| value.is_some()));
        let mut db = db.apply_batch(merkleized).await.unwrap();
        assert!(db.sync_boundary() > durable_floor);
        for (key, value) in &expected {
            assert_eq!(db.get(key).await.unwrap(), *value);
        }
        db.assert_exact().await;
        let bounds = db.bounds();
        let floor = db.inactivity_floor();
        let root = db.root();

        // Drop the production prune future while it is parked after the metadata sync, before
        // the log prune: a genuine cancellation at that await.
        let halted = Arc::new(AtomicBool::new(false));
        db.halt_before_prune_log = Some(halted.clone());
        let boundary = db.sync_boundary();
        {
            let fut = db.prune(boundary);
            futures::pin_mut!(fut);
            while !halted.load(Ordering::Acquire) {
                assert!(
                    futures::poll!(fut.as_mut()).is_pending(),
                    "prune must park before the log prune"
                );
                reschedule().await;
            }
        }

        // Reopening must succeed and recover the post-batch state: prune committed the buffered
        // operations before durably recording the pruning metadata that depends on them.
        // Asserting the advanced floor, root, and persisted pruned boundary proves the drop
        // happened after both the commit and the metadata sync.
        let db = MmrDb::init(ctx.child("reopen"), fixed_config::<OneCap>(partition), None)
            .await
            .expect("prune crash must leave the db recoverable");
        assert_eq!(db.bounds(), bounds);
        assert_eq!(db.inactivity_floor(), floor);
        assert_eq!(db.root(), root);
        assert!(db.any.bitmap.pruned_bits() > *durable_floor);
        for (key, value) in &expected {
            assert_eq!(db.get(key).await.unwrap(), *value);
        }
        db.assert_exact().await;
        db.destroy().await.unwrap();
    }

    /// A destroy waiting on a deletion that fails reports it before removing anything, so the
    /// database reopens as it was.
    #[test_traced]
    fn test_destroy_reports_pending_removal_failure() {
        deterministic::Runner::default().start(|ctx| async move {
            let partition = "destroy-pending-failure";
            let (context, removes) = DeferredRemoveContext::new(ctx.child("deferred"));
            let db = DeferredMmrDb::init(context, fixed_config::<OneCap>(partition), None)
                .await
                .unwrap();
            let db = populate_fixed_db::<mmr::Family, _>(db, 0, 512).await;
            let db = populate_fixed_db::<mmr::Family, _>(db, 0, 512).await;
            let boundary = db.sync_boundary();
            let db = db.prune(boundary).await.unwrap();
            assert!(!removes.is_empty());
            let root = db.root();
            let destroy = db.destroy();
            futures::pin_mut!(destroy);
            assert!(futures::poll!(&mut destroy).is_pending());

            // Fail the deletion once the destroy waits on it.
            ctx.storage_fault_config().write().remove_rate = Some(probability!(1.0));
            removes.release(&ctx).await;
            *ctx.storage_fault_config().write() = deterministic::FaultConfig::default();
            assert!(matches!(
                destroy.await,
                Err(Error::Journal(crate::journal::Error::Removal(_)))
            ));

            let db = MmrDb::init(ctx.child("reopen"), fixed_config::<OneCap>(partition), None)
                .await
                .unwrap();
            assert_eq!(db.root(), root);
            db.destroy().await.unwrap();
        });
    }

    /// A proportional rewrite of every key leaves its prune recoverable when dropped between the
    /// metadata sync and the log prune.
    #[test_traced]
    fn test_current_prune_dropped_before_log_prune() {
        deterministic::Runner::default()
            .start(|ctx| async move { prune_dropped_before_log_prune(ctx, false).await });
    }

    /// A fixed policy that replaces or evicts every update leaves its prune recoverable when
    /// dropped between the metadata sync and the log prune.
    #[test_traced]
    fn test_current_fixed_policy_prune_dropped_before_log_prune() {
        deterministic::Runner::default()
            .start(|ctx| async move { prune_dropped_before_log_prune(ctx, true).await });
    }

    #[test_traced]
    fn test_ops_root_witness_verifies_without_partial_chunk() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            let mut db = MmrDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>("ops-root-witness-full"),
                None,
            )
            .await
            .unwrap();
            let mut next_idx = 0;
            db = populate_fixed_db::<mmr::Family, _>(db, next_idx, 256).await;
            next_idx += 256;
            while partial_chunk::<_, 32>(&db.any.bitmap).is_some() {
                db = populate_fixed_db::<mmr::Family, _>(db, next_idx, 1).await;
                next_idx += 1;
            }
            let witness = db.ops_root_witness().clone();
            let ops_root = db.ops_root();
            let canonical_root = db.root();

            assert!(witness.partial_chunk.is_none());
            assert!(witness.verify::<Sha256>(&ops_root, &canonical_root));

            let wrong_ops_root = Sha256::hash(&[b"wrong ops root"]);
            assert!(!witness.verify::<Sha256>(&wrong_ops_root, &canonical_root));

            let wrong_canonical_root = Sha256::hash(&[b"wrong canonical root"]);
            assert!(!witness.verify::<Sha256>(&ops_root, &wrong_canonical_root));

            let mut tampered = witness;
            tampered.grafted_root = Sha256::hash(&[b"wrong grafted root"]);
            assert!(!tampered.verify::<Sha256>(&ops_root, &canonical_root));
        });
    }

    #[test_traced]
    fn test_ops_root_witness_verifies_with_partial_chunk() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            let db = MmbDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>("ops-root-witness-partial"),
                None,
            )
            .await
            .unwrap();
            let db = populate_fixed_db::<mmb::Family, _>(db, 0, 260).await;
            let witness = db.ops_root_witness().clone();
            let ops_root = db.ops_root();
            let canonical_root = db.root();

            assert!(witness.partial_chunk.is_some());
            assert!(witness.verify::<Sha256>(&ops_root, &canonical_root));

            let wrong_ops_root = Sha256::hash(&[b"wrong ops root"]);
            assert!(!witness.verify::<Sha256>(&wrong_ops_root, &canonical_root));

            let wrong_canonical_root = Sha256::hash(&[b"wrong canonical root"]);
            assert!(!witness.verify::<Sha256>(&ops_root, &wrong_canonical_root));

            let mut tampered = witness.clone();
            tampered.grafted_root = Sha256::hash(&[b"wrong grafted root"]);
            assert!(!tampered.verify::<Sha256>(&ops_root, &canonical_root));

            let mut tampered = witness.clone();
            tampered.partial_chunk.as_mut().unwrap().0 += 1;
            assert!(!tampered.verify::<Sha256>(&ops_root, &canonical_root));

            let mut tampered = witness;
            tampered.partial_chunk.as_mut().unwrap().1 = Sha256::hash(&[b"wrong partial chunk"]);
            assert!(!tampered.verify::<Sha256>(&ops_root, &canonical_root));
        });
    }

    #[test_traced]
    fn test_ops_root_witness_verifies_on_fresh_db() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            let db = MmrDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>("ops-root-witness-fresh"),
                None,
            )
            .await
            .unwrap();
            let witness = db.ops_root_witness();
            let ops_root = db.ops_root();
            let canonical_root = db.root();

            assert!(witness.verify::<Sha256>(&ops_root, &canonical_root));
        });
    }

    /// Apply `writes` keys under the given ops-tree `resident_height` and return the root. With
    /// `descendant`, the applied batch is a child whose parent holds the writes and is dropped
    /// first. The applied and reopened roots must match the merkleized root.
    async fn run<F: crate::merkle::Graftable>(
        context: deterministic::Context,
        resident_height: u32,
        writes: u16,
        descendant: bool,
    ) -> crc32::Digest {
        // CRC32's four-byte digest permits 16-byte bitmap chunks, which graft at height 7.
        type TestDb<F> = fixed::Db<
            F,
            deterministic::Context,
            sha256::Digest,
            sha256::Digest,
            Crc32,
            TwoCap,
            16,
            Sequential,
        >;

        // Open a database whose ops tree caches nodes at or above `resident_height`. At height 8
        // the resident cache excludes the height-7 graft roots.
        let mut cfg = fixed_config::<TwoCap>("graft-height");
        cfg.merkle.resident_height =
            crate::journal::authenticated::ResidentHeight::new(resident_height).unwrap();
        let db = TestDb::<F>::init(context.child("initial"), cfg.clone(), None)
            .await
            .unwrap();

        // Write enough keys that applying the batch completes bitmap chunks and must record their
        // graft roots.
        let mut batch = db.new_batch();
        for i in 0..writes {
            let key = Sha256::hash(&[&i.to_be_bytes()]);
            batch = batch.write(key, Some(key));
        }
        let parent = batch.merkleize_with(&db, &mut Hold).await.unwrap();

        // A child applied after its parent is dropped must still supply the graft roots for
        // chunks the parent completed.
        let batch = if descendant {
            let child = parent
                .new_batch::<Crc32>()
                .write(Sha256::hash(&[b"child"]), Some(Sha256::hash(&[b"value"])))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            drop(parent);
            child
        } else {
            parent
        };

        // The applied root matches the merkleized root, and each numbered key is readable.
        db.validate_batch(&batch).unwrap();
        let expected = batch.root();
        let db = db.apply_batch(batch).await.unwrap();
        assert_eq!(db.root(), expected);
        for i in 0..writes {
            let key = Sha256::hash(&[&i.to_be_bytes()]);
            assert_eq!(db.get(&key).await.unwrap(), Some(key));
        }

        // A committed database reopens with the same root.
        let db = db.commit().await.unwrap();
        drop(db);
        let db = TestDb::<F>::init(context.child("reopen"), cfg, None)
            .await
            .unwrap();
        assert_eq!(db.root(), expected);
        db.destroy().await.unwrap();
        expected
    }

    #[test]
    fn test_graft_roots_below_resident_height_mmr() {
        deterministic::Runner::default().start(|context| async move {
            // Resident height 7 caches the height-7 graft roots and height 8 excludes them. Both
            // must produce the same root.
            let expected = run::<mmr::Family>(context.child("control"), 7, 254, false).await;
            assert_eq!(
                run::<mmr::Family>(context.child("candidate"), 8, 254, false).await,
                expected
            );
        });
    }

    #[test]
    fn test_graft_roots_below_resident_height_mmb() {
        deterministic::Runner::default().start(|context| async move {
            // Resident height 7 caches the height-7 graft roots and height 8 excludes them. Both
            // must produce the same root.
            let expected =
                run::<crate::merkle::mmb::Family>(context.child("control"), 7, 381, false).await;
            assert_eq!(
                run::<crate::merkle::mmb::Family>(context.child("candidate"), 8, 381, false).await,
                expected
            );
        });
    }

    #[test]
    fn test_graft_roots_with_dropped_ancestor_mmr() {
        deterministic::Runner::default().start(|context| async move {
            // Resident height 8 excludes the height-7 graft roots from the resident cache, so a
            // child applied after its parent is dropped must carry them. Both heights must produce
            // the same root.
            let expected = run::<mmr::Family>(context.child("control"), 7, 254, true).await;
            assert_eq!(
                run::<mmr::Family>(context.child("candidate"), 8, 254, true).await,
                expected
            );
        });
    }

    #[test]
    fn test_graft_roots_with_dropped_ancestor_mmb() {
        deterministic::Runner::default().start(|context| async move {
            // Resident height 8 excludes the height-7 graft roots from the resident cache, so a
            // child applied after its parent is dropped must carry them. Both heights must produce
            // the same root.
            let expected =
                run::<crate::merkle::mmb::Family>(context.child("control"), 7, 381, true).await;
            assert_eq!(
                run::<crate::merkle::mmb::Family>(context.child("candidate"), 8, 381, true).await,
                expected
            );
        });
    }

    /// The context a database under an interrupted destroy runs on. It can stop the destroy
    /// before any mutation.
    type FaultedContext = MutationFaultContext<deterministic::Context>;

    type FixedDb<F> = fixed::Db<
        F,
        FaultedContext,
        sha256::Digest,
        sha256::Digest,
        Sha256,
        OneCap,
        32,
        commonware_parallel::Sequential,
    >;

    type VariableDb<F> = variable::Db<
        F,
        FaultedContext,
        sha256::Digest,
        sha256::Digest,
        Sha256,
        OneCap,
        32,
        commonware_parallel::Sequential,
    >;

    type FixedDbConfig = Config<OneCap, FConfig, Sequential>;
    type VariableDbConfig = Config<OneCap, VConfig<((), ())>, Sequential>;

    /// Operations each log blob holds in the destroy configurations.
    const LOG_ITEMS_PER_BLOB: u64 = 512;

    /// Partitions of the operations log, then of the frontier. Destroy removes them in that order
    /// before the grafted metadata.
    type Stages = [Vec<String>; 2];

    /// Where an interrupted destroy stopped, in the order destroy reaches each outcome.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Interrupted {
        /// Destroy stopped before the log's clear was staged, and the database reopens at its
        /// last commit.
        Unchanged,
        /// Destroy stopped while removing the log, and the database reopens new.
        InLog,
        /// Destroy stopped after removing the log, while removing the frontier, and the database
        /// reopens new.
        InFrontier,
        /// Destroy stopped after removing the log and the frontier, while removing the grafted
        /// metadata, and the database reopens new.
        InGraftedMetadata,
        /// Destroy completed.
        Completed,
    }

    /// Returns whether `partition` exists in `ctx`'s storage.
    async fn partition_exists(ctx: &FaultedContext, partition: &str) -> bool {
        match ctx.scan(partition).await {
            Ok(_) => true,
            Err(RuntimeError::PartitionMissing(_)) => false,
            Err(err) => panic!("scan of {partition} must succeed: {err}"),
        }
    }

    /// Stop the destroy of a pruned database holding several commits before its first mutation,
    /// then its second, and so on until one destroy completes. Reopen the database after each
    /// and require that destroy stopped at each of its outcomes, in order.
    ///
    /// With `reorder`, pending storage mutations land in any order the blob contract allows.
    fn interrupted_destroy_reopens<F, DB, Fut>(
        stages: &Stages,
        reorder: bool,
        open: impl Fn(FaultedContext) -> Fut,
    ) where
        F: merkle::Graftable,
        DB: DbAny<Family = F, Key = sha256::Digest, Value = sha256::Digest, Digest = sha256::Digest>
            + BitmapPrunedBits,
        Fut: Future<Output = Result<DB, Error<F>>>,
    {
        let open = &open;
        let mut outcomes = Vec::new();
        let mut interrupted = 0;
        loop {
            let outcome = deterministic::Runner::default().start(|ctx| async move {
                ctx.storage_fault_config().write().reorder_rate = if reorder {
                    probability!(0.75)
                } else {
                    probability!(0.0)
                };

                // Record the digest of empty storage and the state of a new database. A
                // completed destroy must restore the former.
                let empty = ctx.storage_audit();
                let faults = MutationFaults::default();
                let ctx = MutationFaultContext {
                    inner: ctx,
                    faults: faults.clone(),
                };
                let db = open(ctx.child("first")).await.unwrap();
                let fresh = (db.bounds(), db.root());

                // Commit twice and prune to the sync boundary, so the grafted metadata records
                // pruned chunks above a pruned log and frontier.
                let db = populate_fixed_db::<F, _>(db, 0, 384).await;
                let db = populate_fixed_db::<F, _>(db, 0, 384).await;
                let boundary = db.sync_boundary();
                let db = db.prune(boundary).await.unwrap();
                let db = db.sync().await.unwrap();

                // The reopened log starts at the start of the blob holding the pruning boundary.
                let bounds = db.bounds();
                let start = Location::new(*bounds.start - *bounds.start % LOG_ITEMS_PER_BLOB);
                let committed = (start..bounds.end, db.root());
                assert!(db.pruned_bits() > 0 && committed.0.start > 0);

                // Destroy fails exactly when one of its mutations was refused.
                faults.allow(interrupted);
                let destroyed = db.destroy().await.is_ok();
                let stopped = faults.failed();
                faults.disarm();
                let scenario = format!("stopped after {interrupted} mutations");
                assert_eq!(destroyed, !stopped, "{scenario}");
                if destroyed {
                    assert_eq!(ctx.inner.storage_audit(), empty, "{scenario}");
                    return Interrupted::Completed;
                }

                // Removing its last partition is the last step of each stage, so destroy
                // finished exactly the leading stages whose partitions are all gone.
                let mut finished = 0;
                for stage in stages {
                    let mut removed = true;
                    for partition in stage {
                        removed &= !partition_exists(&ctx, partition).await;
                    }
                    if !removed {
                        break;
                    }
                    finished += 1;
                }

                // The reopened database is exactly the last commit or a new database.
                let db = open(ctx.child("second"))
                    .await
                    .unwrap_or_else(|err| panic!("{scenario}: must reopen: {err}"));
                let reopened = (db.bounds(), db.root());
                let outcome = match (reopened == committed, finished) {
                    (true, 0) => Interrupted::Unchanged,
                    (true, _) => {
                        panic!("{scenario}: must not reopen at its last commit without its log")
                    }
                    (false, 0) => Interrupted::InLog,
                    (false, 1) => Interrupted::InFrontier,
                    (false, _) => Interrupted::InGraftedMetadata,
                };
                assert!(
                    outcome == Interrupted::Unchanged || reopened == fresh,
                    "{scenario}: must reopen at its last commit or new, not with bounds {:?}",
                    reopened.0
                );

                // A reopen makes its repairs durable before it returns, so opening again
                // without a sync in between finds the same database.
                drop(db);
                let db = open(ctx.child("third"))
                    .await
                    .unwrap_or_else(|err| panic!("{scenario}: must reopen twice: {err}"));
                assert_eq!(
                    (db.bounds(), db.root()),
                    reopened,
                    "{scenario}: must reopen unchanged"
                );

                // A retried destroy completes and leaves no blob behind.
                db.destroy().await.unwrap();
                assert_eq!(ctx.inner.storage_audit(), empty, "{scenario}");
                outcome
            });
            outcomes.push(outcome);
            if outcome == Interrupted::Completed {
                break;
            }
            interrupted += 1;
        }

        // Nothing changes before the first mutation, and a later stop never leaves destroy at
        // an earlier outcome.
        assert_eq!(outcomes[0], Interrupted::Unchanged);
        assert!(outcomes.is_sorted(), "{outcomes:?}");

        // A stage no stop point interrupts is a stage whose recovery this does not exercise.
        for outcome in [
            Interrupted::Unchanged,
            Interrupted::InLog,
            Interrupted::InFrontier,
            Interrupted::InGraftedMetadata,
            Interrupted::Completed,
        ] {
            assert!(
                outcomes.contains(&outcome),
                "a stop point must reach {outcome:?}: {outcomes:?}"
            );
        }

        // Destroy stages the log's clear, then removes every partition of the log, the frontier
        // and the grafted metadata, so it can stop at least once before each.
        let partitions: u64 = stages.iter().map(|stage| stage.len() as u64).sum();
        assert!(interrupted >= partitions + 2, "{interrupted}");
    }

    /// Partitions of the frontier configured by `cfg`.
    fn merkle_partitions(cfg: &MerkleConfig<Sequential>) -> Vec<String> {
        vec![cfg.partition.clone()]
    }

    /// A configuration of a database over a fixed log, and the partitions of its log and
    /// frontier. Its log keeps few blobs once pruned, so destroy has few places to stop.
    fn fixed_destroy_config() -> (FixedDbConfig, Stages) {
        let mut cfg = fixed_config::<OneCap>("interrupted-destroy");
        cfg.log.items_per_blob = NZU64!(LOG_ITEMS_PER_BLOB);
        let log = &cfg.log.partition;
        let stages = [
            vec![format!("{log}-blobs"), format!("{log}-metadata")],
            merkle_partitions(&cfg.merkle),
        ];
        (cfg, stages)
    }

    /// A configuration of a database over a variable log, and the partitions of its log and
    /// frontier. Its log keeps few blobs once pruned, so destroy has few places to stop.
    fn variable_destroy_config() -> (VariableDbConfig, Stages) {
        let mut cfg = variable_config::<OneCap>("interrupted-destroy");
        cfg.log.items_per_section = NZU64!(LOG_ITEMS_PER_BLOB);
        let log = &cfg.log.partition;
        let stages = [
            vec![
                format!("{log}_data"),
                format!("{log}_offsets-blobs"),
                format!("{log}_offsets-metadata"),
            ],
            merkle_partitions(&cfg.merkle),
        ];
        (cfg, stages)
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5668.
    ///
    /// A destroy interrupted at any point leaves a database over a fixed log that reopens at its
    /// last commit or as a new database, and that a retried destroy removes.
    #[test]
    fn issue_5668_regression_interrupted_destroy_reopens_fixed_mmr() {
        let (cfg, stages) = fixed_destroy_config();
        for reorder in [false, true] {
            interrupted_destroy_reopens(&stages, reorder, |ctx| {
                FixedDb::<mmr::Family>::init(ctx, cfg.clone(), None)
            });
        }
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5668.
    ///
    /// A destroy interrupted at any point leaves a database over a fixed log that reopens at its
    /// last commit or as a new database, and that a retried destroy removes.
    #[test]
    fn issue_5668_regression_interrupted_destroy_reopens_fixed_mmb() {
        let (cfg, stages) = fixed_destroy_config();
        for reorder in [false, true] {
            interrupted_destroy_reopens(&stages, reorder, |ctx| {
                FixedDb::<mmb::Family>::init(ctx, cfg.clone(), None)
            });
        }
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5668.
    ///
    /// A destroy interrupted at any point leaves a database over a variable log that reopens at its
    /// last commit or as a new database, and that a retried destroy removes.
    #[test]
    fn issue_5668_regression_interrupted_destroy_reopens_variable_mmr() {
        let (cfg, stages) = variable_destroy_config();
        for reorder in [false, true] {
            interrupted_destroy_reopens(&stages, reorder, |ctx| {
                VariableDb::<mmr::Family>::init(ctx, cfg.clone(), None)
            });
        }
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5668.
    ///
    /// A destroy interrupted at any point leaves a database over a variable log that reopens at its
    /// last commit or as a new database, and that a retried destroy removes.
    #[test]
    fn issue_5668_regression_interrupted_destroy_reopens_variable_mmb() {
        let (cfg, stages) = variable_destroy_config();
        for reorder in [false, true] {
            interrupted_destroy_reopens(&stages, reorder, |ctx| {
                VariableDb::<mmb::Family>::init(ctx, cfg.clone(), None)
            });
        }
    }
}
