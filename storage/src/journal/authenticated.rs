//! Authenticated journal implementation.
//!
//! An authenticated journal maintains a contiguous journal of items alongside a Merkle-family
//! structure. The item at index i in the journal corresponds to the leaf at Location i in the
//! Merkle structure. This structure enables efficient proofs that an item is included in the
//! journal at a specific location.
//!
//! # Persistence
//!
//! Only the operations and the frontier are durable. The frontier is one metadata record holding
//! the durable boundary and the digests pinned there. Startup replays the retained operations to
//! rebuild the Merkle digests kept in memory.
//!
//! ```text
//!             pins     resident nodes, at or above the resident height
//! memory:     P   P    R       R       R       R       R       R
//!                     / \     / \     / \     / \     / \     / \
//!                     lower nodes, rebuilt from their region when needed
//! disk:       pruned | o o o o o o o o o o o o o o o o o o o o o o o o |
//!                    ^ durable boundary                               ^ end
//! frontier:   the durable boundary and the pins P
//! ```
//!
//! Items before the Merkle structure's start are not readable, even when a backing blob still
//! holds them.
//!
//! Nodes at or above [`Config::resident_height`] stay in memory. A lower node is rebuilt when
//! needed from the operations in its aligned region of leaves.
//!
//! A prune raises the boundary in memory to the requested location. The frontier follows only
//! when the prune releases an operation blob. Such a prune commits the operations, writes the
//! frontier at the first operation still stored, then releases operation blobs. A reopened journal
//! starts at the frontier, so it may expose operations that a prune inside a blob had hidden.
//!
//! A state sync writes its boundary only after its root is verified, then releases the operation
//! blobs before it.
//!
//! Storage deletes released blobs in the background, and the deletion may finish after the call
//! that released them returns. Operations in a blob wholly below the frontier are pruned history
//! whether or not storage has deleted that blob. Startup submits again a deletion that a crash
//! interrupted.
//!
//! # Ownership
//!
//! Mutating methods take the journal by value and return it on success. If a mutating
//! method returns an error, or its future is dropped before it finishes, the journal is
//! gone: state that was not yet durable is discarded, but everything already on disk stays
//! recoverable.

use crate::{
    Context,
    journal::{
        Error as JournalError,
        contiguous::{Batch, Contiguous, Many, Mutable},
    },
    merkle::{
        self, Bagging, Family, Location, Position, Proof, Readable, batch,
        hasher::Standard as StandardHasher, mem::Mem,
    },
};
use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use commonware_codec::{Encode, EncodeShared};
use commonware_cryptography::{Digest, Hasher};
use commonware_macros::boxed;
use commonware_parallel::Strategy;
use commonware_runtime::{Handle, ReadOptions, Removal, Spawner};
use commonware_utils::{NZU64, channel::mpsc};
use core::{
    borrow::Borrow,
    num::{NonZeroU64, NonZeroUsize},
    ops::Range,
};
use futures::Stream;
use thiserror::Error;
use tracing::{debug, warn};

mod config;
mod frontier;
mod metrics;
mod tree;
#[cfg(test)]
pub(crate) use config::tests::low_resident_height;
pub use config::{Config, ResidentHeight};
pub(crate) use frontier::Frontier;
pub(crate) use tree::{Chunk, ChunkHasher};
use tree::{ChunkPlan, Tree};

/// Errors that can occur when interacting with an authenticated journal.
#[derive(Error, Debug)]
pub enum Error<F: Family> {
    #[error("merkle error: {0}")]
    Merkle(#[from] merkle::Error<F>),

    #[error("journal error: {0}")]
    Journal(#[from] super::Error),
}

/// Strong ref to an ancestor [`MerkleizedBatch`] in the journal-batch chain.
type MerkleizedParent<F, H, Item, S> = Arc<MerkleizedBatch<F, <H as Hasher>::Digest, Item, S>>;

/// A speculative batch whose root digest has not yet been computed,
/// in contrast to [`MerkleizedBatch`].
pub struct UnmerkleizedBatch<F: Family, H: Hasher, Item: Send + Sync, S: Strategy> {
    // The inner batch of Merkle leaf digests.
    inner: batch::UnmerkleizedBatch<F, H::Digest, S>,
    // The hasher to use for hashing the items.
    hasher: StandardHasher<H>,
    // The items to append from this batch.
    items: Vec<Item>,
    // This batch's parent, or None if the parent is the journal itself.
    parent: Option<MerkleizedParent<F, H, Item, S>>,
}

type MerkleizedBatchArc<F, H, Item, S> = Arc<MerkleizedBatch<F, <H as Hasher>::Digest, Item, S>>;

impl<F: Family, H: Hasher, Item: Encode + Send + Sync, S: Strategy>
    UnmerkleizedBatch<F, H, Item, S>
{
    /// Add an item to the batch.
    #[allow(clippy::should_implement_trait)]
    pub fn add(mut self, item: Item) -> Self {
        let encoded = item.encode();
        self.inner = self.inner.add(&self.hasher, &encoded);
        self.items.push(item);
        self
    }

    /// Collect the items of `parent` and the ancestors still reachable through its parent chain,
    /// in root-to-tip order. Skips ancestors without items.
    fn collect_ancestor_items(parent: &MerkleizedParent<F, H, Item, S>) -> Vec<Arc<Vec<Item>>> {
        let mut items = Vec::new();
        if !parent.items.is_empty() {
            items.push(Arc::clone(&parent.items));
        }
        let mut current = parent.parent.as_ref().and_then(Weak::upgrade);
        while let Some(batch) = current {
            if !batch.items.is_empty() {
                items.push(Arc::clone(&batch.items));
            }
            current = batch.parent.as_ref().and_then(Weak::upgrade);
        }
        items.reverse();
        items
    }

    /// Merkleize the batch.
    /// `base` provides committed node data as fallback during hash computation.
    pub fn merkleize(self, base: &Mem<F, H::Digest>) -> MerkleizedBatchArc<F, H, Item, S> {
        let Self {
            inner,
            hasher,
            items,
            parent,
        } = self;

        let ancestor_items = parent
            .as_ref()
            .map_or_else(Vec::new, Self::collect_ancestor_items);
        let items = Arc::new(items);
        let merkle = inner.merkleize(base, &hasher);
        Arc::new(MerkleizedBatch {
            inner: merkle,
            bagging: hasher.root_bagging(),
            items,
            parent: parent.as_ref().map(Arc::downgrade),
            ancestor_items,
        })
    }

    /// Add caller-supplied items to the batch.
    ///
    /// # Panics
    ///
    /// Panics if items were previously added via [`add`](Self::add).
    pub(crate) fn add_many(mut self, items: Vec<Item>) -> Self {
        assert!(
            self.items.is_empty(),
            "add_many expects no items added via add"
        );

        self.inner = self.inner.add_many(&self.hasher, &items);
        self.items = items;
        self
    }
}

/// A speculative batch whose root digest has been computed, in contrast to [`UnmerkleizedBatch`].
#[derive(Clone, Debug)]
pub struct MerkleizedBatch<F: Family, D: Digest, Item: Send + Sync, S: Strategy> {
    /// The inner batch of Merkle leaf digests.
    pub(crate) inner: Arc<batch::MerkleizedBatch<F, D, S>>,
    /// The peak bagging policy inherited from the parent journal or batch.
    bagging: Bagging,
    /// The items to append from this batch.
    items: Arc<Vec<Item>>,
    /// This batch's parent, or None if the parent is the journal itself.
    parent: Option<Weak<Self>>,
    /// Ancestor item batches collected at merkleize time (root-to-tip order).
    pub(crate) ancestor_items: Vec<Arc<Vec<Item>>>,
}

impl<F: Family, D: Digest, Item: Send + Sync, S: Strategy> MerkleizedBatch<F, D, Item, S> {
    /// The number of items visible through this batch, including ancestors.
    pub(crate) fn size(&self) -> u64 {
        *self.inner.leaves()
    }

    /// Compute the root digest after this batch is applied using `inactive_peaks` and the bagging
    /// carried by `hasher`.
    pub fn root(
        &self,
        hasher: &impl merkle::hasher::Hasher<F, Digest = D>,
        inactive_peaks: usize,
    ) -> Result<D, merkle::Error<F>> {
        self.inner.root(hasher, inactive_peaks)
    }

    /// Inclusion proof for the element at `loc`.
    pub fn proof(
        &self,
        base: &Mem<F, D>,
        hasher: &impl merkle::hasher::Hasher<F, Digest = D>,
        loc: Location<F>,
        inactive_peaks: usize,
    ) -> Result<Proof<F, D>, merkle::Error<F>> {
        self.inner.proof(base, hasher, loc, inactive_peaks)
    }

    /// Inclusion proof for all elements in `range`.
    pub fn range_proof(
        &self,
        base: &Mem<F, D>,
        hasher: &impl merkle::hasher::Hasher<F, Digest = D>,
        range: core::ops::Range<Location<F>>,
        inactive_peaks: usize,
    ) -> Result<Proof<F, D>, merkle::Error<F>> {
        self.inner.range_proof(base, hasher, range, inactive_peaks)
    }

    /// The items added in this batch.
    pub(crate) const fn items(&self) -> &Arc<Vec<Item>> {
        &self.items
    }

    /// Create a new speculative batch of operations with this batch as its parent.
    ///
    /// The child must be merkleized before unapplied ancestor batches are dropped. Applying a
    /// sibling fork to the base invalidates it.
    pub fn new_batch<H: Hasher<Digest = D>>(self: &Arc<Self>) -> UnmerkleizedBatch<F, H, Item, S>
    where
        Item: Encode,
    {
        UnmerkleizedBatch {
            inner: self.inner.new_batch(),
            hasher: StandardHasher::new(self.bagging),
            items: Vec::new(),
            parent: Some(Arc::clone(self)),
        }
    }
}

impl<F: Family, D: Digest, Item: Send + Sync, S: Strategy> Readable
    for MerkleizedBatch<F, D, Item, S>
{
    type Family = F;
    type Digest = D;

    fn size(&self) -> Position<F> {
        self.inner.size()
    }

    fn get_node(&self, pos: Position<F>) -> Option<D> {
        self.inner.get_node(pos)
    }
}

/// An append-only data structure that maintains a sequential journal of items alongside a
/// Merkle-family structure. The item at index i in the journal corresponds to the leaf at Location
/// i in the Merkle structure. This structure enables efficient proofs that an item is included in
/// the journal at a specific location.
pub struct Journal<F, E, C, H, S>
where
    F: Family,
    E: Context,
    C: Contiguous<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    /// Merkle structure where each leaf is an item digest.
    /// Invariant: leaf i corresponds to item i in the journal.
    pub(crate) merkle: Tree<F, H::Digest, S>,

    /// Durable pruning boundary and the digests pinned there.
    pub(crate) frontier: Frontier<F, E, H::Digest>,

    /// Whether the frontier is this journal's durable boundary. It is not from
    /// [Self::from_components] until [Self::persist_boundary], and nothing is pruned meanwhile.
    pub(crate) boundary_recorded: bool,

    /// Journal of items.
    /// Invariant: item i corresponds to leaf i in the Merkle structure.
    pub(crate) journal: C,

    /// Hasher and peak-bagging mode for the Merkle structure's digests and roots.
    pub(crate) hasher: StandardHasher<H>,
}

impl<F, E, C, H, S> core::fmt::Debug for Journal<F, E, C, H, S>
where
    F: Family,
    E: Context,
    C: Contiguous<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Journal")
            .field("size", &self.size())
            .finish_non_exhaustive()
    }
}

impl<F, E, C, H, S> Journal<F, E, C, H, S>
where
    F: Family,
    E: Context,
    C: Contiguous<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    /// Returns the Location of the next item appended to the journal.
    pub fn size(&self) -> Location<F> {
        Location::new(self.journal.bounds().end)
    }

    /// Compute the root of the Merkle structure using `inactive_peaks` and the bagging carried by
    /// the journal's hasher.
    pub fn root(&self, inactive_peaks: usize) -> Result<H::Digest, Error<F>> {
        self.merkle
            .root(&self.hasher, inactive_peaks)
            .map_err(Into::into)
    }

    /// Return a reference to the merkleization strategy.
    pub const fn strategy(&self) -> &S {
        self.merkle.strategy()
    }

    /// Create a speculative batch atop this journal.
    pub fn new_batch(&self) -> UnmerkleizedBatch<F, H, C::Item, S> {
        let root = self.merkle.to_batch();
        UnmerkleizedBatch {
            inner: root.new_batch(),
            hasher: StandardHasher::new(self.hasher.root_bagging()),
            items: Vec::new(),
            parent: None,
        }
    }

    /// Add `items` to `batch`, merkleize, and compute the post-apply root, all as one CPU-bound job
    /// submitted through [`Strategy::spawn`].
    ///
    /// The job hashes against an immutable view of the committed Merkle state, so a parallel
    /// strategy can host the batch's dominant CPU phase on its own pool instead of occupying the
    /// calling task. If the job's caller is cancelled, the job still runs to completion
    /// against its view and the result is discarded.
    pub(crate) async fn merkleize(
        &self,
        batch: UnmerkleizedBatch<F, H, C::Item, S>,
        items: Vec<C::Item>,
        inactive_peaks: usize,
    ) -> Result<(MerkleizedBatchArc<F, H, C::Item, S>, H::Digest), merkle::Error<F>>
    where
        C::Item: 'static,
    {
        let ancestors = batch.inner.retain_ancestors();
        let mem = self.merkle.view();
        let hasher = self.hasher.clone();
        let strategy = self.strategy().clone();
        strategy
            .spawn(items.len(), move |_| {
                let merkleized = batch.add_many(items).merkleize(&mem);
                let root = merkleized.root(&hasher, inactive_peaks)?;
                drop(ancestors);
                Ok((merkleized, root))
            })
            .await
    }

    /// Create an owned [`MerkleizedBatch`] representing the current committed state.
    ///
    /// The batch has no items (the committed items are on disk, not in memory).
    /// This is the starting point for building owned batch chains.
    pub(crate) fn to_merkleized_batch(&self) -> Arc<MerkleizedBatch<F, H::Digest, C::Item, S>> {
        Arc::new(MerkleizedBatch {
            inner: self.merkle.to_batch(),
            bagging: self.hasher.root_bagging(),
            items: Arc::new(Vec::new()),
            parent: None,
            ancestor_items: Vec::new(),
        })
    }

    /// Generate a proof of inclusion for items starting at `start_loc`.
    ///
    /// Returns a proof and the items corresponding to the leaves in the range `start_loc..end_loc`,
    /// where `end_loc` is the minimum of the current item count and `start_loc + max_ops`.
    ///
    /// # Errors
    ///
    /// - Returns [Error::Merkle] with [merkle::Error::RangeOutOfBounds] if `start_loc` >= current
    ///   item count.
    /// - Returns [Error::Journal] with [crate::journal::Error::ItemPruned] or [Error::Merkle] with
    ///   [merkle::Error::ElementPruned] if a required item or Merkle node has been pruned.
    pub async fn proof(
        &self,
        start_loc: Location<F>,
        max_ops: NonZeroU64,
        inactive_peaks: usize,
    ) -> Result<(Proof<F, H::Digest>, Vec<C::Item>), Error<F>> {
        self.historical_proof(self.size(), start_loc, max_ops, inactive_peaks)
            .await
    }

    /// Inclusion proof for the items `batch` appends, anchored at the batch's speculative tip.
    ///
    /// Nodes below the batch chain are read from this journal's
    /// [Merkle store][crate::merkle::mem::Mem], which retains them at least until
    /// the batch's changes are flushed by a commit, a sync, a start_sync, or a prune that raises
    /// the boundary. A node discarded by that flush yields [merkle::Error::ElementPruned].
    pub fn speculative_proof(
        &self,
        batch: &MerkleizedBatch<F, H::Digest, C::Item, S>,
        inactive_peaks: usize,
    ) -> Result<Proof<F, H::Digest>, Error<F>> {
        let end = batch.size();
        let start = Location::new(end - batch.items().len() as u64);
        batch
            .range_proof(
                self.merkle.mem(),
                &self.hasher,
                start..Location::new(end),
                inactive_peaks,
            )
            .map_err(Error::Merkle)
    }

    /// Merkle frontier at the first item `batch` appends ([`Family::nodes_to_pin`]).
    ///
    /// Nodes below the batch chain are read from this journal's
    /// [Merkle store][crate::merkle::mem::Mem], which retains them at least until
    /// the batch's changes are flushed by a commit, a sync, a start_sync, or a prune that raises
    /// the boundary. A node discarded by that flush yields [merkle::Error::ElementPruned].
    pub fn speculative_pinned_nodes(
        &self,
        batch: &MerkleizedBatch<F, H::Digest, C::Item, S>,
    ) -> Result<Vec<H::Digest>, Error<F>> {
        let start = Location::new(batch.size() - batch.items().len() as u64);
        batch
            .inner
            .pinned_nodes_at(self.merkle.mem(), start)
            .map_err(Error::Merkle)
    }

    /// Generate a historical proof with respect to the state of the Merkle structure when it had
    /// `historical_leaves` leaves.
    ///
    /// Returns a proof and the items corresponding to the leaves in the range `start_loc..end_loc`,
    /// where `end_loc` is the minimum of `historical_leaves` and `start_loc + max_ops`.
    ///
    /// # Errors
    ///
    /// - Returns [Error::Merkle] with [merkle::Error::RangeOutOfBounds] if `start_loc` >=
    ///   `historical_leaves` or `historical_leaves` > number of items in the journal.
    /// - Returns [Error::Journal] with [crate::journal::Error::ItemPruned] or [Error::Merkle] with
    ///   [merkle::Error::ElementPruned] if a required item or Merkle node has been pruned.
    pub async fn historical_proof(
        &self,
        historical_leaves: Location<F>,
        start_loc: Location<F>,
        max_ops: NonZeroU64,
        inactive_peaks: usize,
    ) -> Result<(Proof<F, H::Digest>, Vec<C::Item>), Error<F>> {
        historical_proof(
            self,
            &self.journal,
            self.bounds(),
            &self.hasher,
            historical_leaves,
            start_loc,
            max_ops,
            inactive_peaks,
        )
        .await
    }

    /// Return the digests [`Family::nodes_to_pin`] lists for `location`, in that order.
    ///
    /// Returns [`merkle::Error::ElementPruned`] if a node was pruned,
    /// [`merkle::Error::LocationOverflow`] if `location` exceeds the family limit, or
    /// [`merkle::Error::RangeOutOfBounds`] if a valid `location` is past the journal's end.
    pub async fn pinned_nodes_at(
        &self,
        location: Location<F>,
    ) -> Result<Vec<H::Digest>, merkle::Error<F>> {
        pinned_nodes_at(&self.merkle, &self.journal, &self.hasher, location).await
    }

    /// Like [`Contiguous::read_many`], but returns the items partitioned into the shards the
    /// probe ran with. Concatenating the shards yields the items in `positions` order.
    ///
    /// Large batches shard the page-cache probe across the strategy pool. Each shard
    /// assembles its own hits while they are still cache-hot on the probing worker, so bulk
    /// callers that can consume partitioned results (e.g. the floor raise, which classifies
    /// candidates in chunks) skip the serial reassembly a flat result would require.
    pub(crate) async fn read_many_sharded<P: Borrow<u64> + Sync>(
        &self,
        positions: &[P],
    ) -> Result<Vec<Vec<C::Item>>, JournalError> {
        if positions.is_empty() {
            return Ok(Vec::new());
        }

        // Probe page-cache hits synchronously and complete the misses with one batched read.
        // The strategy policy decides per batch size whether the probe runs on the calling
        // thread or sharded across the pool (one scratch buffer per shard and one cache-lock
        // acquisition per blob a shard touches). The sortedness assert keeps contract
        // violations deterministic: past it, a non-increasing batch would only trip per-shard
        // validation when an inversion lands inside a single shard.
        assert!(
            positions.is_sorted_by(|a, b| a.borrow() < b.borrow()),
            "positions must be strictly increasing"
        );
        let first = *positions[0].borrow();
        if first < self.bounds().start {
            return Err(JournalError::ItemPruned(first));
        }
        let strategy = self.strategy();
        let journal = &self.journal;

        // Each shard yields its hits densely plus the shard-local indices it declined. Collecting
        // the hits out of the probe's own vector lets them reuse its buffer.
        let probe = |positions: &[P]| -> (Vec<C::Item>, Vec<usize>) {
            let probed = journal.try_read_many_sync(positions);
            let mut missed =
                Vec::with_capacity(probed.iter().filter(|item| item.is_none()).count());
            let hits = probed
                .into_iter()
                .enumerate()
                .filter_map(|(idx, item)| {
                    if item.is_none() {
                        missed.push(idx);
                    }
                    item
                })
                .collect();
            (hits, missed)
        };
        let shards: Vec<(Vec<C::Item>, Vec<usize>)> =
            strategy.run_batches(positions.len(), NonZeroUsize::MIN, 1, |batches| {
                batches.map_collect_vec(|ranges| ranges, |range| probe(&positions[range]))
            });

        // The declined positions are a strictly increasing subsequence of `positions`, so one
        // batched read serves them all. Each shard covers the slice of `positions` starting
        // at the previous shards' total item count, whatever geometry the probe ran with.
        let miss_count = shards.iter().map(|(_, missed)| missed.len()).sum();
        let mut misses: Vec<u64> = Vec::with_capacity(miss_count);
        let mut offset = 0;
        for (hits, missed) in &shards {
            misses.extend(missed.iter().map(|idx| *positions[offset + idx].borrow()));
            offset += hits.len() + missed.len();
        }
        if misses.is_empty() {
            return Ok(shards.into_iter().map(|(hits, _)| hits).collect());
        }
        let mut fetched = journal.read_many(&misses).await?.into_iter();

        // Weave the fetched items back into each shard that declined positions.
        let mut result = Vec::with_capacity(shards.len());
        for (hits, missed) in shards {
            if missed.is_empty() {
                result.push(hits);
                continue;
            }
            let total = hits.len() + missed.len();
            let mut woven = Vec::with_capacity(total);
            let mut hits = hits.into_iter();
            let mut missed = missed.into_iter().peekable();
            for idx in 0..total {
                if missed.next_if_eq(&idx).is_some() {
                    woven.push(fetched.next().expect("one fetched item per miss"));
                } else {
                    woven.push(hits.next().expect("one probed item per hit"));
                }
            }
            result.push(woven);
        }
        Ok(result)
    }
}

impl<F, E, C, H, S> Journal<F, E, C, H, S>
where
    F: Family,
    E: Context,
    C: Mutable<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    /// Begin durably persisting the journal.
    ///
    /// Awaiting the returned [Handle] provides the same durability guarantee as [Self::commit].
    /// Also tries to advance the recovery watermark to bound startup recovery. Use
    /// [Self::sync] to guarantee the backing journal needs none.
    pub async fn start_sync(mut self) -> Result<(Self, Handle<()>), Error<F>> {
        let handle;
        (self.journal, handle) = self.journal.start_sync().await?;
        self.merkle.flush();
        Ok((self, handle))
    }

    /// Durably persist the journal. Unlike [Self::sync], it may leave recovery work for startup
    /// after a crash.
    pub async fn commit(mut self) -> Result<Self, Error<F>> {
        self.journal = self.journal.commit().await?;
        self.merkle.flush();
        Ok(self)
    }

    /// Build a journal from synced operations starting at `start`, whose pinned digests are `pins`,
    /// using the frontier opened under `context`. Nothing is written until
    /// [Self::persist_boundary], so the frontier and the operations before `start` stay as they
    /// were until the caller has verified the root. The operations must be durable.
    ///
    /// Returns [Error::Merkle] with [`merkle::Error::RangeOutOfBounds`] if `start` lies outside
    /// the retained operation range. Its end is a valid start for a fully pruned journal.
    #[boxed]
    pub async fn from_components(
        context: E,
        config: &Config<S>,
        journal: C,
        hasher: StandardHasher<H>,
        start: Location<F>,
        pins: Vec<H::Digest>,
        apply_batch_size: NonZeroU64,
    ) -> Result<Self, Error<F>> {
        let merkle = Tree::new(start, pins, config, &context)?;
        let bounds = journal.bounds();
        if *start < bounds.start || *start > bounds.end {
            return Err(merkle::Error::RangeOutOfBounds(start).into());
        }
        let frontier = Frontier::open(context.child("frontier"), config.partition.clone()).await?;
        let merkle = Self::align(merkle, &journal, &hasher, apply_batch_size).await?;
        Ok(Self {
            merkle,
            frontier,
            boundary_recorded: false,
            journal,
            hasher,
        })
    }

    /// Record the boundary of a journal built by [Self::from_components] before pruning older
    /// operations. Deletion of the blobs that prune releases may continue after this call returns.
    ///
    /// The boundary is recorded once. A later call changes nothing, since [Self::prune] then owns
    /// the frontier and writes it only after committing the operations below it.
    pub async fn persist_boundary(mut self) -> Result<Self, Error<F>> {
        self.check_removals()?;
        if self.boundary_recorded {
            return Ok(self);
        }
        let boundary = self.merkle.bounds().start;
        let pins = self.pinned_nodes_at(boundary).await?;
        self.frontier = self.frontier.set(boundary, pins).await?;
        self.boundary_recorded = true;
        (self.journal, _) = self.journal.prune(*boundary).await?;
        Ok(self)
    }

    /// Align the Merkle structure with the journal.
    ///
    /// The Merkle structure must not extend past the journal end. Missing leaves are read and
    /// added in batches of `apply_batch_size` to bound peak memory use. Each batch's items are
    /// buffered in memory so their leaves can be hashed across the strategy.
    async fn align(
        merkle: Tree<F, H::Digest, S>,
        journal: &C,
        hasher: &StandardHasher<H>,
        apply_batch_size: NonZeroU64,
    ) -> Result<Tree<F, H::Digest, S>, Error<F>> {
        let end = Location::new(journal.bounds().end);
        merkle.replay(journal, hasher, end, apply_batch_size).await
    }

    /// Append an item to the journal and update the Merkle structure.
    pub async fn append(mut self, item: &C::Item) -> Result<(Self, Location<F>), Error<F>> {
        let encoded_item = item.encode();

        // Append item to the journal, then update the Merkle structure state.
        let loc;
        (self.journal, loc) = self.journal.append(item).await?;
        let unmerkleized_batch = self.merkle.new_batch().add(&self.hasher, &encoded_item);
        let batch = unmerkleized_batch.merkleize(self.merkle.mem(), &self.hasher);
        self.merkle = self.merkle.apply_batch(&batch)?;

        Ok((self, Location::new(loc)))
    }

    /// Apply a batch to the journal.
    ///
    /// A batch is valid if the journal has not been modified since the batch
    /// chain was created, or if only ancestors of this batch have been applied.
    /// Already-committed ancestors are skipped automatically.
    /// Applying a batch from a different fork returns an error.
    pub async fn apply_batch(
        mut self,
        batch: &MerkleizedBatch<F, H::Digest, C::Item, S>,
    ) -> Result<Self, Error<F>> {
        // Validate before appending any item, so a rejected batch writes nothing.
        let start = self.merkle.mem().validate_batch(&batch.inner)?;

        // Items are collected over the journal batch chain and Merkle records over the inner
        // chain. A journal batch can be dropped while its Merkle batch stays alive, so the item
        // list can be shorter, but both lists end at this batch's parent, so the ancestors still
        // to replay are the newest `remaining` entries of each. Reject the batch before appending
        // anything if their items are gone.
        let remaining = batch.inner.ancestor_count() - start;
        let first = batch.ancestor_items.len().checked_sub(remaining).ok_or(
            merkle::Error::AncestorDropped {
                expected: batch.inner.size(),
                actual: self.merkle.size(),
            },
        )?;

        // Append the remaining ancestor items in root-to-tip order, then this batch's items, in
        // one append_many call so the journal's write lock is taken once.
        let mut batches: Vec<&[C::Item]> = Vec::with_capacity(remaining + 1);
        batches.extend(
            batch.ancestor_items[first..]
                .iter()
                .map(|items| items.as_slice()),
        );
        if !batch.items.is_empty() {
            batches.push(&batch.items);
        }
        if !batches.is_empty() {
            (self.journal, _) = self.journal.append_many(Many::Nested(&batches)).await?;
        }

        self.merkle = self.merkle.apply_batch(&batch.inner)?;
        assert_eq!(*self.merkle.leaves(), self.journal.bounds().end);
        Ok(self)
    }

    /// Prune items before `prune_loc`, capped at the journal's end. They stop being readable and
    /// provable, though the backing journal may keep some of them for blob alignment.
    ///
    /// The frontier moves only when the prune releases a blob, to the first item the backing
    /// journal still stores. A reopened journal starts at the frontier, so items before `prune_loc`
    /// can be readable again until a later prune covers them.
    ///
    /// Deletion of the released blobs may continue after this call returns, on the terms of
    /// [Mutable::prune].
    ///
    /// # Returns
    /// The earliest readable item. It is `prune_loc` capped at the journal's end, or the existing
    /// boundary if that is later. A journal built by [Self::from_components] prunes nothing until
    /// [Self::persist_boundary] records its boundary.
    #[boxed]
    pub async fn prune(mut self, prune_loc: Location<F>) -> Result<(Self, Location<F>), Error<F>> {
        // The boundary of synced operations is written only once their root is verified. The
        // backing journal is not pruned, so its own check for a failed deletion does not run.
        if !self.boundary_recorded {
            self.check_removals()?;
            let start = Location::new(self.bounds().start);
            return Ok((self, start));
        }

        // The frontier must reach the retained start before a blob below it is released.
        let recorded = self.frontier.location();
        let retained = Location::new(self.journal.prune_target(*prune_loc));
        let old = self.merkle.bounds().start;
        let boundary = prune_loc.min(self.size()).max(old);
        let mut boundary_pins = None;
        if retained > recorded {
            // The frontier must never get ahead of durable operations, and the new boundary may be
            // justified by a buffered append (e.g. a commit operation), so commit first.
            let pins = self.pinned_nodes_at(retained).await?;
            self.journal = self.journal.commit().await?;
            if boundary == retained && boundary > old {
                boundary_pins = Some(pins.clone());
            }
            self.frontier = self.frontier.set(retained, pins).await?;
        }

        // The Merkle structure rises with the backing journal's boundary. Its pins may be rebuilt
        // from operations before the new boundary, so they are read while those are readable. A
        // boundary at the new frontier reuses the frontier's pins.
        if boundary > old {
            let pins = match boundary_pins {
                Some(pins) => pins,
                None => self.pinned_nodes_at(boundary).await?,
            };
            self.merkle.prune(boundary, pins);
            debug!(size = ?self.journal.bounds().end, ?prune_loc, ?boundary, "pruned inactive ops");
        }
        (self.journal, _) = self.journal.prune(*boundary).await?;
        let start = Location::new(self.bounds().start);
        Ok((self, start))
    }

    /// A [Removal] that completes once every operation blob released by an earlier prune is
    /// deleted.
    pub fn removals(&self) -> Removal {
        self.journal.removals()
    }

    /// Wait until every operation blob released by an earlier prune is deleted, surfacing a
    /// deletion failure.
    pub async fn wait_for_removals(&self) -> Result<(), Error<F>> {
        self.removals()
            .await
            .map_err(|err| Error::Journal(JournalError::Removal(err)))
    }

    /// Return the failure of an operation blob deletion that already finished, without waiting.
    fn check_removals(&self) -> Result<(), Error<F>> {
        match self.removals().peek() {
            Some(Err(err)) => Err(Error::Journal(JournalError::Removal(err))),
            _ => Ok(()),
        }
    }

    /// The first item the backing journal still stores, at most the start of [Self::bounds].
    pub(crate) fn retained_start(&self) -> Location<F> {
        // Pruning to zero releases nothing, so its target is the current retained start.
        Location::new(self.journal.prune_target(0))
    }

    /// Destroy the authenticated journal, removing all data from disk.
    #[boxed]
    pub async fn destroy(self) -> Result<(), Error<F>> {
        // Destructure before the first await boundary to avoid stack growth from retaining the
        // entire `self` in the future.
        let Self {
            journal, frontier, ..
        } = self;

        // The journal is the source of truth, so it goes first. Reopening an empty journal
        // discards whatever frontier remains beside it. The journal reports a failed deletion
        // before it changes anything, which leaves the frontier in place as well.
        journal.destroy().await?;
        frontier.destroy().await?;
        Ok(())
    }

    /// Durably persist the journal, ensuring the backing journal needs no recovery on startup,
    /// except for storage an earlier prune released whose deletion a crash interrupts. Startup
    /// still replays the retained operations to rebuild the Merkle digests.
    pub async fn sync(mut self) -> Result<Self, Error<F>> {
        self.journal = self.journal.sync().await?;
        self.merkle.flush();
        Ok(self)
    }
}

/// A journal whose operations [Journal::prepare] has selected but not yet published.
pub(crate) struct Recovery<F, E, C, H, S>
where
    F: Family,
    E: Context,
    C: Backing<E>,
    H: Hasher,
    S: Strategy,
{
    /// Context of the tasks that replay the selected operations or append their digests.
    context: E,
    /// Operation journal awaiting finalization at `selected_end`.
    journal: C::Recovery,
    /// Durable frontier.
    frontier: Frontier<F, E, H::Digest>,
    /// Digests at the pruning boundary, before the selected operations are replayed.
    merkle: Tree<F, H::Digest, S>,
    /// Hasher and peak-bagging mode retained for Merkle alignment and the published journal.
    hasher: StandardHasher<H>,
    /// Exclusive operation end chosen for publication.
    selected_end: u64,
}

impl<F, E, C, H, S> Recovery<F, E, C, H, S>
where
    F: Family,
    E: Context,
    C: Backing<E, Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    /// Range selected for publication.
    pub(crate) fn bounds(&self) -> Range<u64> {
        *self.merkle.bounds().start..self.selected_end
    }

    /// Whether storage was empty before commit selection.
    pub(crate) fn is_fresh(&self) -> bool {
        self.journal.bounds() == (0..0)
    }

    /// Read an operation to validate its recovery requirements.
    pub(crate) async fn read(&self, pos: u64) -> Result<C::Item, JournalError> {
        if pos < self.bounds().start {
            return Err(JournalError::ItemPruned(pos));
        }
        self.journal.read(pos).await
    }

    /// Persist the selected operations and rebuild their Merkle digests.
    pub(crate) async fn finish(self) -> Result<Journal<F, E, C, H, S>, Error<F>> {
        let journal = Self::persist(self.journal, self.selected_end).await?;
        let merkle =
            Journal::<F, E, C, H, S>::align(self.merkle, &journal, &self.hasher, APPLY_BATCH_SIZE)
                .await?;
        Self::assemble(journal, merkle, self.frontier, self.hasher).await
    }

    /// Like [Self::finish], but runs `read` over the selected operations on this task, so they are
    /// read twice. The journal replays them on `tasks` tasks of its own while `read` runs, or after
    /// it on this task when `tasks` is 1. `read` must drop every clone of the journal before it
    /// completes.
    pub(crate) async fn finish_with<T, X, Fut>(
        self,
        tasks: NonZeroUsize,
        read: impl FnOnce(Arc<C>) -> Fut,
    ) -> Result<(Journal<F, E, C, H, S>, T), X>
    where
        E: Spawner,
        C: 'static,
        Fut: Future<Output = Result<T, X>>,
        X: From<Error<F>>,
    {
        let journal = Arc::new(Self::persist(self.journal, self.selected_end).await?);
        if tasks.get() == 1 {
            let value = read(journal.clone()).await?;
            let journal = Arc::into_inner(journal).expect("read must drop every journal clone");
            let merkle = Journal::<F, E, C, H, S>::align(
                self.merkle,
                &journal,
                &self.hasher,
                APPLY_BATCH_SIZE,
            )
            .await?;
            return Ok((
                Self::assemble(journal, merkle, self.frontier, self.hasher).await?,
                value,
            ));
        }

        // Dedicated, so the replay progresses while `read` keeps this task busy, even on a runtime
        // with one pool worker. The replay's subtree tasks each hold a clone of `released` until
        // they drop the journal, so `released_rx` closing means none of them holds it.
        let (released, mut released_rx) = mpsc::channel::<()>(1);
        let replay = {
            let (journal, merkle, hasher) = (journal.clone(), self.merkle, self.hasher.clone());
            self.context
                .dedicated()
                .spawn(move |context| async move {
                    let end = Location::new(journal.bounds().end);
                    let merkle = merkle
                        .replay_subtrees(
                            context,
                            &journal,
                            &hasher,
                            end,
                            SUBTREE_HEIGHT,
                            tasks,
                            released,
                        )
                        .await;
                    drop(journal);
                    merkle
                })
                .abort_on_drop()
        };
        let value = match read(journal.clone()).await {
            Ok(value) => value,
            Err(error) => {
                // Release every replay clone of the journal, its subtree tasks' included, before
                // returning.
                replay.abort().await;
                while released_rx.recv().await.is_some() {}
                return Err(error);
            }
        };
        let merkle = replay.join().await.map_err(JournalError::from);
        let merkle = match merkle.map_err(Error::from).and_then(|merkle| merkle) {
            Ok(merkle) => merkle,
            Err(error) => {
                while released_rx.recv().await.is_some() {}
                return Err(error.into());
            }
        };
        let journal = Arc::into_inner(journal).expect("read must drop every journal clone");
        Ok((
            Self::assemble(journal, merkle, self.frontier, self.hasher).await?,
            value,
        ))
    }

    /// Like [Self::finish], but the journal does not replay the operations. Instead `read` must
    /// hash every chunk of the [LeafSink] it receives while it scans them, and send them in order.
    /// A task of its own appends them to the Merkle structure, so they are read once.
    pub(crate) async fn finish_hashing<T, X, Fut>(
        self,
        read: impl FnOnce(Arc<C>, LeafSink<F, StandardHasher<H>>) -> Fut,
    ) -> Result<(Journal<F, E, C, H, S>, T), X>
    where
        E: Spawner,
        C: 'static,
        Fut: Future<Output = Result<T, X>>,
        X: From<Error<F>>,
    {
        let journal = Arc::new(Self::persist(self.journal, self.selected_end).await?);
        let end = Location::new(journal.bounds().end);
        self.merkle
            .check_replay_end(journal.as_ref(), end)
            .map_err(Error::from)?;
        let (tx, mut rx) = mpsc::channel(BUFFERED_CHUNKS);
        let sink = LeafSink {
            plan: self.merkle.chunk_plan(end, SUBTREE_HEIGHT),
            hasher: self.hasher.clone(),
            tx,
        };

        // Append each chunk in order as the reader sends it.
        let append = {
            let (merkle, hasher) = (self.merkle, self.hasher.clone());
            self.context
                .dedicated()
                .spawn(move |_| async move {
                    let mut merkle = merkle;
                    while let Some(chunk) = rx.recv().await {
                        merkle = merkle.apply_chunk(&hasher, chunk).await?;
                    }
                    if merkle.leaves() != end {
                        return Err(merkle::Error::DataCorrupted(
                            "chunks ended before the journal",
                        )
                        .into());
                    }
                    Ok::<_, Error<F>>(merkle)
                })
                .abort_on_drop()
        };
        let value = match read(journal.clone(), sink).await {
            Ok(value) => value,
            Err(error) => {
                append.abort().await;
                return Err(error);
            }
        };
        let merkle = append.join().await.map_err(JournalError::from);
        let merkle = merkle.map_err(Error::from)??;
        let journal = Arc::into_inner(journal).expect("read must drop every journal clone");
        Ok((
            Self::assemble(journal, merkle, self.frontier, self.hasher).await?,
            value,
        ))
    }

    /// Persist the selected operations.
    async fn persist(journal: C::Recovery, selected_end: u64) -> Result<C, Error<F>> {
        let bounds = journal.bounds();
        if selected_end < bounds.end {
            warn!(
                journal_size = bounds.end,
                rewound_items = bounds.end - selected_end,
                "rewinding journal items"
            );
        }
        let journal = journal.finish(selected_end).await?;
        Ok(journal.sync().await?)
    }

    /// Release operations below the boundary, left by a crash during pruning or by a sync, and
    /// publish the journal. Their deletion may continue after this returns.
    async fn assemble(
        journal: C,
        merkle: Tree<F, H::Digest, S>,
        frontier: Frontier<F, E, H::Digest>,
        hasher: StandardHasher<H>,
    ) -> Result<Journal<F, E, C, H, S>, Error<F>> {
        let (journal, _) = journal.prune(*merkle.bounds().start).await?;

        // Record genesis over a frontier that [Journal::prepare] discarded.
        let frontier = if *merkle.bounds().start == 0 {
            frontier.reset().await?
        } else {
            frontier
        };
        Ok(Journal {
            journal,
            merkle,
            frontier,
            boundary_recorded: true,
            hasher,
        })
    }
}

/// The number of items to apply to the Merkle structure in a single batch.
const APPLY_BATCH_SIZE: NonZeroU64 = NZU64!(1 << 16);

/// The height of the aligned subtrees a replay at initialization hashes whole, apart from the
/// tree it appends them to. Small in tests, so ordinary logs span many subtrees.
#[cfg(not(test))]
const SUBTREE_HEIGHT: u32 = 17;
#[cfg(test)]
const SUBTREE_HEIGHT: u32 = 4;

/// Chunks a [LeafSink] buffers ahead of the Merkle structure appending them.
const BUFFERED_CHUNKS: usize = 8;

/// Where a reader that scans a recovering journal's operations sends them hashed, chunk by chunk,
/// so the journal rebuilds its Merkle structure without reading them again.
pub(crate) struct LeafSink<F: Family, H: merkle::hasher::Hasher<F>> {
    plan: ChunkPlan,
    hasher: H,
    tx: mpsc::Sender<Chunk<F, H::Digest>>,
}

impl<F: Family, H: merkle::hasher::Hasher<F>> LeafSink<F, H> {
    /// The chunks to scan, hash and send, in position order. Together they cover every operation
    /// from the journal's pruning boundary to its end.
    pub(crate) fn chunks(&self) -> impl Iterator<Item = Range<u64>> + Send + 'static {
        self.plan.chunks()
    }

    /// A hasher for `chunk`, one of [Self::chunks].
    pub(crate) fn chunk_hasher(&self, chunk: Range<u64>) -> ChunkHasher<F, H> {
        self.plan.hasher(chunk, self.hasher.clone())
    }

    /// Send the next chunk's digests. Returns false if the journal no longer wants them.
    pub(crate) async fn send(&self, chunk: Chunk<F, H::Digest>) -> bool {
        self.tx.send(chunk).await.is_ok()
    }
}

impl<F, E, C, H, S> Journal<F, E, C, H, S>
where
    F: Family,
    E: Context,
    C: Backing<E, Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    /// Create an authenticated journal ending at its last matching item.
    ///
    /// An empty retained range preserves its append position.
    #[boxed]
    pub async fn new(
        context: E,
        merkle_cfg: Config<S>,
        journal_cfg: C::Config,
        predicate: fn(&C::Item) -> bool,
        bagging: merkle::Bagging,
    ) -> Result<Self, Error<F>> {
        Self::prepare(context, merkle_cfg, journal_cfg, None, predicate, bagging)
            .await?
            .finish()
            .await
    }

    /// Recover a journal whose last matching item ends at or below `max_size`.
    ///
    /// Initialization durably discards the suffix before returning. When the journal's history
    /// starts at its first item and no item matches at or below `max_size`, it is emptied and its
    /// frontier discarded, whatever that frontier recorded. If that emptying is interrupted, repeat
    /// this call with the same `max_size` before any other open. Until then [Self::new] can fail or
    /// find the journal fully pruned at the old frontier. A cap below retained history, or pruned
    /// history with no matching retained item, returns a pruning error.
    ///
    /// History starts at the first item only while the frontier lies inside the first operation
    /// blob. Operations in a blob wholly below the frontier are pruned history whether or not
    /// storage has deleted that blob, so the open never passes them to `predicate` and selects and
    /// rejects as it does once the blob is deleted. One blob is the exception: the newest blob in
    /// storage when it is full, has no successor and the frontier is at its end, which a prune
    /// leaves when it fails to create that successor. Its operations are still searched. When it is
    /// also the first blob, history still starts at the first item, so an open capped below the
    /// frontier that matches nothing empties the journal.
    #[boxed]
    pub async fn init_at_most(
        context: E,
        merkle_cfg: Config<S>,
        journal_cfg: C::Config,
        max_size: u64,
        predicate: fn(&C::Item) -> bool,
        bagging: merkle::Bagging,
    ) -> Result<Self, Error<F>> {
        Self::prepare(
            context,
            merkle_cfg,
            journal_cfg,
            Some(max_size),
            predicate,
            bagging,
        )
        .await?
        .finish()
        .await
    }

    /// Select and validate component availability before deliberately discarding history.
    pub(crate) async fn prepare(
        context: E,
        merkle_cfg: Config<S>,
        journal_cfg: C::Config,
        max_size: Option<u64>,
        predicate: fn(&C::Item) -> bool,
        bagging: merkle::Bagging,
    ) -> Result<Recovery<F, E, C, H, S>, Error<F>> {
        let frontier =
            Frontier::open(context.child("frontier"), merkle_cfg.partition.clone()).await?;
        let journal = C::recover(context.child("journal"), journal_cfg, max_size).await?;
        let bounds = journal.bounds();

        // An unbounded reopen preserves a fully pruned journal's append position. Other
        // selections need a retained matching item, except for empty genesis. History starts
        // where the journal starts once storage deletes every blob wholly below the frontier. The
        // search reads nothing below that start, so a released blob that still awaits deletion
        // changes neither the selection nor the position a rejection names.
        let (boundary, pins) = frontier.boundary();
        let retained_start = journal.retained_start_at(*boundary);
        let fully_pruned = max_size.is_none() && *boundary == bounds.end;
        let selected_end = if fully_pruned {
            bounds.end
        } else {
            last_matching_from(
                &journal,
                retained_start,
                max_size.unwrap_or(u64::MAX),
                predicate,
            )
            .await?
        };

        // A selection that is empty while history starts at position zero leaves nothing to
        // authenticate, so the frontier beside it is discarded, whatever it recorded.
        // [Recovery::assemble] records genesis once the emptied journal is durable. A released
        // first blob that still awaits deletion does not count as history.
        let (boundary, pins) = if retained_start == 0 && selected_end == 0 {
            (Location::new(0), Vec::new())
        } else {
            if *boundary < bounds.start
                || (*boundary > bounds.end && max_size.is_none_or(|max| max >= *boundary))
            {
                return Err(
                    merkle::Error::DataCorrupted("frontier outside operation journal").into(),
                );
            }
            if !fully_pruned && *boundary != 0 && selected_end <= *boundary {
                return Err(JournalError::ItemPruned(*boundary).into());
            }
            (boundary, pins)
        };
        let merkle_context = context.child("merkle");
        let merkle = Tree::new(boundary, pins, &merkle_cfg, &merkle_context)?;
        Ok(Recovery {
            context: context.child("replay"),
            journal,
            frontier,
            merkle,
            hasher: StandardHasher::<H>::new(bagging),
            selected_end,
        })
    }
}

impl<F, E, C, H, S> Contiguous for Journal<F, E, C, H, S>
where
    F: Family,
    E: Context,
    C: Contiguous<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    type Item = C::Item;

    fn bounds(&self) -> Range<u64> {
        let mut bounds = self.journal.bounds();
        bounds.start = bounds.start.max(*self.merkle.bounds().start);
        bounds
    }

    async fn read(&self, position: u64) -> Result<C::Item, JournalError> {
        if position < self.bounds().start {
            return Err(JournalError::ItemPruned(position));
        }
        self.journal.read(position).await
    }

    async fn read_many(
        &self,
        positions: &[impl Borrow<u64> + Sync],
    ) -> Result<Vec<C::Item>, JournalError> {
        let mut shards = self.read_many_sharded(positions).await?;
        if shards.len() == 1 {
            return Ok(shards.pop().expect("length checked"));
        }
        let mut items = Vec::with_capacity(positions.len());
        for shard in shards {
            items.extend(shard);
        }
        Ok(items)
    }

    fn try_read_sync(&self, position: u64) -> Option<C::Item> {
        if position < self.bounds().start {
            return None;
        }
        self.journal.try_read_sync(position)
    }

    fn try_read_many_sync(&self, positions: &[impl Borrow<u64> + Sync]) -> Vec<Option<C::Item>> {
        let mut items = self.journal.try_read_many_sync(positions);
        let start = self.bounds().start;
        for (position, item) in positions.iter().zip(&mut items) {
            if *position.borrow() >= start {
                break;
            }
            *item = None;
        }
        items
    }

    fn prefetch(
        &self,
        positions: &[u64],
    ) -> impl Future<Output = ()> + Send + 'static + use<F, E, C, H, S> {
        let start = self.bounds().start;
        let first = positions.partition_point(|&position| position < start);
        self.journal.prefetch(&positions[first..])
    }

    async fn replay(
        &self,
        range: Range<u64>,
        buffer: NonZeroUsize,
        read_options: ReadOptions,
    ) -> Result<impl Stream<Item = Result<Batch<C::Item>, JournalError>> + Send, JournalError> {
        if range.start < self.bounds().start {
            return Err(JournalError::ItemPruned(range.start));
        }
        self.journal.replay(range, buffer, read_options).await
    }
}

impl<F, E, C, H, S> merkle::storage::Storage<F> for Journal<F, E, C, H, S>
where
    F: Family,
    E: Context,
    C: Contiguous<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    type Digest = H::Digest;

    fn size(&self) -> Position<F> {
        self.merkle.size()
    }

    async fn get_node(&self, position: Position<F>) -> Result<Option<H::Digest>, merkle::Error<F>> {
        self.merkle
            .get_node(&self.journal, &self.hasher, position)
            .await
    }

    async fn get_nodes(
        &self,
        positions: &[Position<F>],
    ) -> Result<Vec<H::Digest>, merkle::Error<F>> {
        self.merkle
            .get_nodes(&self.journal, &self.hasher, positions)
            .await
    }
}

/// Prove `items` from `start_loc` against `merkle` when it had `historical_leaves` leaves. `bounds`
/// are the readable item positions. Shared by [Journal::historical_proof] and
/// [Snapshot::historical_proof].
#[allow(clippy::too_many_arguments)]
async fn historical_proof<F, M, C, H>(
    merkle: &M,
    items: &C,
    bounds: Range<u64>,
    hasher: &StandardHasher<H>,
    historical_leaves: Location<F>,
    start_loc: Location<F>,
    max_ops: NonZeroU64,
    inactive_peaks: usize,
) -> Result<(Proof<F, H::Digest>, Vec<C::Item>), Error<F>>
where
    F: Family,
    M: merkle::storage::Storage<F, Digest = H::Digest>,
    C: Contiguous,
    H: Hasher,
{
    if *start_loc < bounds.start {
        return Err(JournalError::ItemPruned(*start_loc).into());
    }

    if *historical_leaves > bounds.end {
        return Err(merkle::Error::RangeOutOfBounds(Location::new(bounds.end)).into());
    }
    if start_loc >= historical_leaves {
        return Err(merkle::Error::RangeOutOfBounds(start_loc).into());
    }

    let end_loc = std::cmp::min(historical_leaves, start_loc.saturating_add(max_ops.get()));

    let hasher = hasher.clone();
    let proof = merkle::verification::historical_range_proof(
        &hasher,
        merkle,
        historical_leaves,
        start_loc..end_loc,
        inactive_peaks,
    )
    .await?;

    let positions: Vec<u64> = (*start_loc..*end_loc).collect();
    let ops = items.read_many(&positions).await?;

    Ok((proof, ops))
}

/// The digests [`Family::nodes_to_pin`] lists for `location` in `merkle`, whose leaves are
/// `items`. Shared by [Journal::pinned_nodes_at] and [Snapshot::pinned_nodes_at].
async fn pinned_nodes_at<F, D, C, H, S>(
    merkle: &Tree<F, D, S>,
    items: &C,
    hasher: &StandardHasher<H>,
    location: Location<F>,
) -> Result<Vec<D>, merkle::Error<F>>
where
    F: Family,
    D: Digest,
    C: Contiguous<Item: EncodeShared>,
    H: Hasher<Digest = D>,
    S: Strategy,
{
    if !location.is_valid() {
        return Err(merkle::Error::LocationOverflow(location));
    }
    if location > Location::new(items.bounds().end) {
        return Err(merkle::Error::RangeOutOfBounds(location));
    }
    merkle.pinned_nodes_at(items, hasher, location).await
}

#[commonware_macros::stability(ALPHA)]
impl<F, E, C, H, S> Journal<F, E, C, H, S>
where
    F: Family,
    E: Context,
    C: crate::journal::contiguous::Snapshottable<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    /// Capture an owned immutable [Snapshot] of the journal and its Merkle structure.
    ///
    /// See [`Snapshottable::snapshot`](crate::journal::contiguous::Snapshottable::snapshot) for
    /// blob behavior. Capture copies a bounded amount of in-memory Merkle state and shares the
    /// rest with the journal.
    ///
    /// # Errors
    ///
    /// Returns an error if the capture fails, which consumes the journal.
    pub async fn snapshot(mut self) -> Result<(Self, Snapshot<F, C::Reader, H, S>), Error<F>> {
        let reader;
        (self.journal, reader) = self.journal.snapshot().await?;
        debug_assert_eq!(reader.bounds().end, *self.merkle.leaves());
        let snapshot = Snapshot {
            merkle: self.merkle.snapshot(),
            journal: reader,
            hasher: self.hasher.clone(),
        };
        Ok((self, snapshot))
    }
}

/// Owned immutable snapshot of an authenticated journal, with bounds frozen at capture.
///
/// The snapshot reflects the journal's size at capture, including applied operations that are
/// not yet durable. It proves and reads exactly what the journal did at capture while the journal
/// keeps appending and pruning.
///
/// A long-lived snapshot holds what the journal has since released: resident Merkle segments the
/// journal trimmed, which the journal's `resident_bytes` metric no longer counts, and the storage
/// of blobs it pruned.
#[commonware_macros::stability(ALPHA)]
pub struct Snapshot<F, R, H, S>
where
    F: Family,
    R: Contiguous<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    /// The journal's Merkle structure at capture.
    merkle: Tree<F, H::Digest, S>,

    /// The journal's items at capture.
    journal: R,

    /// Hasher and peak-bagging mode for the Merkle structure's digests and roots.
    hasher: StandardHasher<H>,
}

#[commonware_macros::stability(ALPHA)]
impl<F, R, H, S> Snapshot<F, R, H, S>
where
    F: Family,
    R: Contiguous<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    /// Returns the Location one past the last captured item.
    pub fn size(&self) -> Location<F> {
        Location::new(self.journal.bounds().end)
    }

    /// Generate a proof of inclusion for items starting at `start_loc`, as [Journal::proof]
    /// does at capture.
    pub async fn proof(
        &self,
        start_loc: Location<F>,
        max_ops: NonZeroU64,
        inactive_peaks: usize,
    ) -> Result<(Proof<F, H::Digest>, Vec<R::Item>), Error<F>> {
        self.historical_proof(self.size(), start_loc, max_ops, inactive_peaks)
            .await
    }

    /// Generate a historical proof as [Journal::historical_proof] does at capture.
    pub async fn historical_proof(
        &self,
        historical_leaves: Location<F>,
        start_loc: Location<F>,
        max_ops: NonZeroU64,
        inactive_peaks: usize,
    ) -> Result<(Proof<F, H::Digest>, Vec<R::Item>), Error<F>> {
        historical_proof(
            self,
            &self.journal,
            self.bounds(),
            &self.hasher,
            historical_leaves,
            start_loc,
            max_ops,
            inactive_peaks,
        )
        .await
    }

    /// Return the digests [`Family::nodes_to_pin`] lists for `location`, as
    /// [Journal::pinned_nodes_at] does at capture.
    pub async fn pinned_nodes_at(
        &self,
        location: Location<F>,
    ) -> Result<Vec<H::Digest>, merkle::Error<F>> {
        pinned_nodes_at(&self.merkle, &self.journal, &self.hasher, location).await
    }
}

#[commonware_macros::stability(ALPHA)]
impl<F, R, H, S> Contiguous for Snapshot<F, R, H, S>
where
    F: Family,
    R: Contiguous<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    type Item = R::Item;

    fn bounds(&self) -> Range<u64> {
        let mut bounds = self.journal.bounds();
        bounds.start = bounds.start.max(*self.merkle.bounds().start);
        bounds
    }

    async fn read(&self, position: u64) -> Result<R::Item, JournalError> {
        if position < self.bounds().start {
            return Err(JournalError::ItemPruned(position));
        }
        self.journal.read(position).await
    }

    async fn read_many(
        &self,
        positions: &[impl Borrow<u64> + Sync],
    ) -> Result<Vec<R::Item>, JournalError> {
        if let Some(position) = positions.first() {
            let position = *position.borrow();
            if position < self.bounds().start {
                return Err(JournalError::ItemPruned(position));
            }
        }
        self.journal.read_many(positions).await
    }

    fn try_read_sync(&self, position: u64) -> Option<R::Item> {
        if position < self.bounds().start {
            return None;
        }
        self.journal.try_read_sync(position)
    }

    fn try_read_many_sync(&self, positions: &[impl Borrow<u64> + Sync]) -> Vec<Option<R::Item>> {
        let mut items = self.journal.try_read_many_sync(positions);
        let start = self.bounds().start;
        for (position, item) in positions.iter().zip(&mut items) {
            if *position.borrow() >= start {
                break;
            }
            *item = None;
        }
        items
    }

    async fn replay(
        &self,
        range: Range<u64>,
        buffer: NonZeroUsize,
        read_options: ReadOptions,
    ) -> Result<impl Stream<Item = Result<Batch<R::Item>, JournalError>> + Send, JournalError> {
        if range.start < self.bounds().start {
            return Err(JournalError::ItemPruned(range.start));
        }
        self.journal.replay(range, buffer, read_options).await
    }
}

#[commonware_macros::stability(ALPHA)]
impl<F, R, H, S> merkle::storage::Storage<F> for Snapshot<F, R, H, S>
where
    F: Family,
    R: Contiguous<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    type Digest = H::Digest;

    fn size(&self) -> Position<F> {
        self.merkle.size()
    }

    async fn get_node(&self, position: Position<F>) -> Result<Option<H::Digest>, merkle::Error<F>> {
        self.merkle
            .get_node(&self.journal, &self.hasher, position)
            .await
    }

    async fn get_nodes(
        &self,
        positions: &[Position<F>],
    ) -> Result<Vec<H::Digest>, merkle::Error<F>> {
        self.merkle
            .get_nodes(&self.journal, &self.hasher, positions)
            .await
    }
}

/// The nodes held in memory, resident or pinned, which include every peak. A node rebuilt from
/// operations reads as absent.
impl<F, E, C, H, S> Readable for Journal<F, E, C, H, S>
where
    F: Family,
    E: Context,
    C: Contiguous<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    type Family = F;
    type Digest = H::Digest;

    fn size(&self) -> Position<F> {
        Readable::size(&self.merkle)
    }

    fn get_node(&self, pos: Position<F>) -> Option<H::Digest> {
        Readable::get_node(&self.merkle, pos)
    }
}

/// A journal under initialization, with read access before its retained end is finalized.
///
/// Finishing consumes this owner. A live journal cannot regain recovery access. Opening may
/// repair torn storage, but selecting a prefix does not itself discard journal history.
pub trait BackingRecovery: Send + Sync + Sized {
    /// The live journal produced after recovery finishes.
    type Journal: Mutable;

    /// Available item positions, including the retained pruning boundary.
    fn bounds(&self) -> Range<u64>;

    /// The start [Self::bounds] has once storage holds none of the blobs that lie wholly below
    /// `position`, the newest blob excepted. It is the first position of the blob that holds
    /// `position`, or of the newest blob in storage when `position` lies past it, and at least
    /// the start of [Self::bounds]. Blobs the opening cap excludes count as stored.
    ///
    /// The newest blob is excepted even when it is full and storage holds no successor, as after a
    /// prune that wrote its frontier at that blob's end and then failed to create the successor.
    /// A position at that end then maps to the blob's first position.
    fn retained_start_at(&self, position: u64) -> u64;

    /// Read a retained item for initialization validation.
    fn read(
        &self,
        position: u64,
    ) -> impl Future<Output = Result<<Self::Journal as Contiguous>::Item, JournalError>> + Send;

    /// Discard stored items and establish an empty journal at `size` during initialization.
    fn reset(self, size: u64) -> impl Future<Output = Result<Self, JournalError>> + Send;

    /// Durably retain the items in `bounds().start..min(size, bounds().end)` and publish the live
    /// journal. Returns [JournalError::ItemPruned] if `size` lies below the retained start.
    fn finish(self, size: u64) -> impl Future<Output = Result<Self::Journal, JournalError>> + Send;

    /// Select the latest retained item satisfying `predicate` below an exclusive ceiling.
    fn last_matching<P>(
        &self,
        ceiling: u64,
        predicate: P,
    ) -> impl Future<Output = Result<u64, JournalError>> + Send
    where
        P: FnMut(&<Self::Journal as Contiguous>::Item) -> bool + Send,
    {
        last_matching_from(self, self.bounds().start, ceiling, predicate)
    }
}

/// Select the latest item of `journal` in `floor..ceiling` satisfying `predicate`, reading
/// nothing below `floor`, and return the exclusive end after it.
///
/// A `ceiling` below `floor` is rejected as pruned at `ceiling`. A search that matches nothing
/// is rejected as pruned at `floor`, unless `floor` is zero, where it selects the empty prefix.
async fn last_matching_from<J, P>(
    journal: &J,
    floor: u64,
    ceiling: u64,
    mut predicate: P,
) -> Result<u64, JournalError>
where
    J: BackingRecovery,
    P: FnMut(&<J::Journal as Contiguous>::Item) -> bool + Send,
{
    // A ceiling below retained history cannot select a supported prefix.
    if ceiling < floor {
        return Err(JournalError::ItemPruned(ceiling));
    }

    // Search backward and return the exclusive end immediately after the latest match.
    let mut end = journal.bounds().end.min(ceiling);
    while end > floor {
        if predicate(&journal.read(end - 1).await?) {
            return Ok(end);
        }
        end -= 1;
    }

    // Only an unpruned journal can establish genesis when no retained item matches.
    if floor != 0 {
        return Err(JournalError::ItemPruned(floor));
    }
    Ok(0)
}

/// A [Mutable] journal that can back an authenticated [Journal].
pub trait Backing<E: Context>: Mutable {
    /// The configuration needed to initialize this journal.
    type Config: Clone + Send + Sync;

    /// Initialization-owned storage used to select and validate the retained prefix.
    type Recovery: BackingRecovery<Journal = Self>;

    /// Open recovery storage for an optional exclusive item end. Implementations may inspect
    /// later storage to validate recovery boundaries. Returns [JournalError::ItemPruned] when
    /// `max_size` lies below the retained start.
    fn recover(
        context: E,
        cfg: Self::Config,
        max_size: Option<u64>,
    ) -> impl Future<Output = Result<Self::Recovery, JournalError>> + Send;

    /// Open recovery storage reset to an empty journal at `size`, discarding stored items
    /// without reading them. Returns [JournalError::SizeOverflow] for `u64::MAX`.
    fn clear(
        context: E,
        cfg: Self::Config,
        size: u64,
    ) -> impl Future<Output = Result<Self::Recovery, JournalError>> + Send;

    /// Positions stored items may occupy, determined without reading them.
    ///
    /// The start is the retained start and the end bounds every stored item. A pending reset
    /// yields an empty span at its target.
    fn span(
        context: E,
        cfg: &Self::Config,
    ) -> impl Future<Output = Result<Range<u64>, JournalError>> + Send;
}

/// Whether `span` contains `position` or is empty exactly at it.
fn covers(span: &Range<u64>, position: u64) -> bool {
    position == span.start || span.contains(&position)
}

/// A [Backing] journal's storage, as [Stored::open] leaves it.
pub(crate) enum Stored<E: Context, J: Backing<E>> {
    /// Recovery opened bounded at the requested end.
    Opened(J::Recovery),

    /// Storage whose span cannot hold the requested position, left unopened.
    Unopened { context: E, cfg: J::Config },
}

impl<E: Context, J: Backing<E>> Stored<E, J> {
    /// Open recovery bounded at `max_size` when [Backing::span] contains `position` or is empty
    /// exactly at it. Otherwise return the storage unopened.
    pub(crate) async fn open(
        context: E,
        cfg: J::Config,
        position: u64,
        max_size: u64,
    ) -> Result<Self, JournalError> {
        if !covers(&J::span(context.child("span"), &cfg).await?, position) {
            return Ok(Self::Unopened { context, cfg });
        }
        let recovery = J::recover(context, cfg, Some(max_size)).await?;
        Ok(Self::Opened(recovery))
    }
}

/// Durably reset the frontier under `config` to genesis before a state sync appends operations
/// in place of every operation the journal held.
pub(crate) async fn discard_frontier<F, E, H, S>(
    context: E,
    config: &Config<S>,
) -> Result<(), Error<F>>
where
    F: Family,
    E: Context,
    H: Hasher,
    S: Strategy,
{
    Frontier::<F, E, H::Digest>::open(context, config.partition.clone())
        .await?
        .reset()
        .await?;
    Ok(())
}

/// The digests pinned at `location`, computed from the local frontier if its rebuilt root matches
/// `expected_root`. Returns `None` if the frontier cannot cover `location` or its root differs.
pub(crate) async fn pinned_nodes_from_frontier<F, E, C, H, S>(
    context: E,
    config: &Config<S>,
    journal: &C,
    hasher: &StandardHasher<H>,
    location: Location<F>,
    expected_root: H::Digest,
    inactive_peaks: usize,
) -> Result<Option<Vec<H::Digest>>, Error<F>>
where
    F: Family,
    E: Context,
    C: Contiguous<Item: EncodeShared>,
    H: Hasher,
    S: Strategy,
{
    let frontier =
        Frontier::<F, E, H::Digest>::open(context.child("frontier"), config.partition.clone())
            .await?;
    let (boundary, pins) = frontier.boundary();
    let bounds = journal.bounds();
    if boundary > location || bounds.start > *boundary || bounds.end < *location {
        return Ok(None);
    }
    let tree = Tree::new(boundary, pins, config, &context)?
        .replay(journal, hasher, Location::new(bounds.end), APPLY_BATCH_SIZE)
        .await?;
    if tree.root(hasher, inactive_peaks)? != expected_root {
        return Ok(None);
    }
    Ok(Some(tree.pinned_nodes_at(journal, hasher, location).await?))
}

/// Recover the portion useful for state sync, or reset an unusable local range.
pub(crate) async fn init_sync<E: Context, J: Backing<E>>(
    context: E,
    cfg: J::Config,
    range: Range<u64>,
) -> Result<J, JournalError> {
    assert!(!range.is_empty(), "range must not be empty");

    // Storage whose span cannot hold the sync start is cleared without reading stored items.
    // The span end reflects blob capacity, which can overstate the recovered end when the tail
    // is short or has a gap, so an opened prefix that does not cover the sync start is reset.
    let pending = match Stored::<E, J>::open(context, cfg, range.start, range.end).await? {
        Stored::Opened(pending) if covers(&pending.bounds(), range.start) => pending,
        Stored::Opened(pending) => pending.reset(range.start).await?,
        Stored::Unopened { context, cfg } => J::clear(context, cfg, range.start).await?,
    };

    // Operations before the sync start stay until the synced journal records its boundary, since
    // local pins for the target may be rebuilt from them.
    pending.finish(range.end).await
}

#[cfg(test)]
mod tests {
    use super::{Config as MerkleConfig, *};
    use crate::{
        journal::contiguous::{
            fixed::{Config as JConfig, Journal as ContiguousJournal},
            tests::replay_items,
            variable::{Config as VConfig, Journal as VariableJournal},
        },
        merkle::{
            Bagging::{BackwardFold, ForwardFold},
            mmb, mmr,
        },
        qmdb::{
            any::operation::{Unordered as Op, update::Unordered as Update},
            operation::Committable,
            value::FixedEncoding,
        },
        utils::{
            detached::{DropMonitor, block_strategy},
            task_metrics::{self, RUNNING},
        },
    };
    use commonware_codec::{Encode, FixedSize};
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_macros::{test_collect_traces, test_traced};
    use commonware_parallel::{Rayon, Sequential, mocks::Explorer, rayon::ThreadPoolBuilder};
    use commonware_runtime::{
        Clock as _, Error as RuntimeError, Metrics as _, Runner as _, Storage as _,
        Strategizer as _, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic::{self, Context},
        mocks::{
            DelayedSyncContext, MutationFaultContext, MutationFaults, PendingSyncs,
            ReadGateContext, RecordingContext, drive_pending_syncs,
        },
        reschedule,
        telemetry::traces::collector::TraceStorage,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, probability};
    use futures::{FutureExt as _, StreamExt as _};
    use rstest::rstest;
    use std::{
        collections::{BTreeMap, BTreeSet},
        future::Future,
        marker::PhantomData,
        num::{NonZeroU16, NonZeroU64, NonZeroUsize},
        time::Duration,
    };

    const PAGE_SIZE: NonZeroU16 = NZU16!(101);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(11);

    /// Generic operation type for testing, parameterized by Merkle family.
    type TestOp<F> = Op<F, Digest, FixedEncoding<Digest>>;

    /// Generic authenticated journal type for testing, parameterized by Merkle family.
    type TestJournal<F> = Journal<
        F,
        deterministic::Context,
        ContiguousJournal<deterministic::Context, TestOp<F>>,
        Sha256,
        Sequential,
    >;

    type RecordingTestJournal<F> = Journal<
        F,
        RecordingContext<deterministic::Context>,
        ContiguousJournal<RecordingContext<deterministic::Context>, TestOp<F>>,
        Sha256,
        Sequential,
    >;

    fn journal_root<F: Family>(journal: &TestJournal<F>) -> Digest {
        journal.root(0).unwrap()
    }

    fn batch_root<F: Family>(
        journal: &TestJournal<F>,
        batch: &MerkleizedBatch<F, Digest, TestOp<F>, Sequential>,
    ) -> Digest {
        batch.root(&journal.hasher, 0).unwrap()
    }

    fn merkleize_with<F: Family + PartialEq>(
        batch: UnmerkleizedBatch<F, Sha256, TestOp<F>, Sequential>,
        base: &Mem<F, Digest>,
        items: Vec<TestOp<F>>,
    ) -> MerkleizedBatchArc<F, Sha256, TestOp<F>, Sequential> {
        batch.add_many(items).merkleize(base)
    }

    /// Create Merkle configuration for tests with the given strategy.
    fn merkle_config_with<S: Strategy>(suffix: &str, strategy: S) -> MerkleConfig<S> {
        MerkleConfig {
            partition: format!("mmr-metadata-{suffix}"),
            replay_buffer: NZUsize!(1024),
            strategy,
            resident_height: Default::default(),
        }
    }

    /// Create Merkle configuration for tests.
    fn merkle_config(suffix: &str) -> MerkleConfig<Sequential> {
        merkle_config_with(suffix, Sequential)
    }

    /// Create journal configuration for tests.
    fn journal_config(suffix: &str) -> JConfig {
        JConfig {
            partition: format!("journal-{suffix}"),
            items_per_blob: NZU64!(7),
            write_buffer: NZUsize!(1024),
            replay_buffer: NZUsize!(1024),
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
        }
    }

    /// Create a new empty authenticated journal.
    async fn create_empty_journal<F: Family + PartialEq>(
        context: Context,
        suffix: &str,
    ) -> TestJournal<F> {
        let merkle_cfg = merkle_config(suffix);
        let journal_cfg = journal_config(suffix);
        TestJournal::<F>::new(
            context,
            merkle_cfg,
            journal_cfg,
            |op: &TestOp<F>| op.is_commit(),
            ForwardFold,
        )
        .await
        .unwrap()
    }

    #[test]
    fn test_batches_inherit_journal_bagging() {
        deterministic::Runner::default().start(|context| async move {
            let merkle_cfg = merkle_config("batch-bagging");
            let journal_cfg = journal_config("batch-bagging");
            let journal = TestJournal::<mmr::Family>::new(
                context,
                merkle_cfg,
                journal_cfg,
                |op: &TestOp<mmr::Family>| op.is_commit(),
                BackwardFold,
            )
            .await
            .unwrap();

            let batch = journal.new_batch();
            assert_eq!(batch.hasher.root_bagging(), BackwardFold);

            let merkleized = batch.merkleize(journal.merkle.mem());
            let child: UnmerkleizedBatch<mmr::Family, Sha256, TestOp<mmr::Family>, Sequential> =
                merkleized.new_batch();
            assert_eq!(child.hasher.root_bagging(), BackwardFold);
        });
    }

    /// Large batched reads shard across the strategy pool and match per-position reads.
    #[test]
    fn test_read_many_shards_across_strategy_pool() {
        deterministic::Runner::default().start(|context| async move {
            // The most parallel shape of a parallelism-2 strategy splits the probe into two
            // shards. The tiny test page cache pushes most positions through the batched miss
            // fallback while the write buffer serves the tail synchronously.
            let strategy = Explorer::parallel(&context.strategy(NZUsize!(2)));
            let merkle_cfg = merkle_config_with("shard", strategy);
            let journal_cfg = journal_config("shard");
            type ShardedJournal = Journal<
                mmr::Family,
                Context,
                ContiguousJournal<Context, TestOp<mmr::Family>>,
                Sha256,
                Explorer,
            >;
            let mut journal = ShardedJournal::new(
                context,
                merkle_cfg,
                journal_cfg,
                |op: &TestOp<mmr::Family>| op.is_commit(),
                ForwardFold,
            )
            .await
            .unwrap();

            let count = 4200u64;
            for i in 0..count {
                let op = create_operation::<mmr::Family>((i % 251) as u8);
                (journal, _) = journal.append(&op).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            let positions: Vec<u64> = (0..count).collect();
            let shards = journal.read_many_sharded(&positions).await.unwrap();
            assert_eq!(shards.len(), 2, "the probe must run in two shards");
            let batch = Contiguous::read_many(&journal, &positions).await.unwrap();
            assert_eq!(batch.len(), positions.len());
            for &pos in &positions {
                let single = Contiguous::read(&journal, pos).await.unwrap();
                assert_eq!(batch[pos as usize], single);
            }

            // An empty batch is a no-op, even with a multi-threaded strategy.
            assert!(
                Contiguous::read_many(&journal, &[] as &[u64])
                    .await
                    .unwrap()
                    .is_empty()
            );
        });
    }

    /// A non-increasing batch panics deterministically, even when fully cached.
    #[test]
    #[should_panic(expected = "positions must be strictly increasing")]
    fn test_read_many_rejects_unsorted_positions() {
        deterministic::Runner::default().start(|context| async move {
            let mut journal = create_empty_journal::<mmr::Family>(context, "unsorted").await;
            for i in 0..2u8 {
                let op = create_operation::<mmr::Family>(i);
                (journal, _) = journal.append(&op).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            let _ = Contiguous::read_many(&journal, &[1, 0]).await;
        });
    }

    /// Create a test operation with predictable values based on index.
    fn create_operation<F: Family + PartialEq>(index: u8) -> TestOp<F> {
        TestOp::<F>::Update(Update(
            Sha256::fill(index),
            Sha256::fill(index.wrapping_add(1)),
        ))
    }

    /// Create an authenticated journal with N committed operations.
    ///
    /// Operations are added and then synced to ensure they are committed.
    async fn create_journal_with_ops<F: Family + PartialEq>(
        context: Context,
        suffix: &str,
        count: usize,
    ) -> TestJournal<F> {
        let mut journal = create_empty_journal::<F>(context, suffix).await;

        for i in 0..count {
            let op = create_operation::<F>(i as u8);
            let loc;
            (journal, loc) = journal.append(&op).await.unwrap();
            assert_eq!(loc, Location::<F>::new(i as u64));
        }

        journal = journal.sync().await.unwrap();
        journal
    }

    /// Create separate Merkle and journal components for testing alignment.
    ///
    /// These components are created independently and can be manipulated separately to test
    /// scenarios where the Merkle structure and journal are out of sync (e.g., one ahead of the
    /// other).
    async fn create_components<F: Family + PartialEq>(
        context: Context,
        suffix: &str,
    ) -> (
        Tree<F, Digest, Sequential>,
        ContiguousJournal<deterministic::Context, TestOp<F>>,
        StandardHasher<Sha256>,
    ) {
        let hasher = StandardHasher::new(ForwardFold);
        let merkle = Tree::new(
            Location::new(0),
            Vec::new(),
            &merkle_config(suffix),
            &context,
        )
        .unwrap();
        let journal = ContiguousJournal::init(context.child("journal"), journal_config(suffix))
            .await
            .unwrap();
        (merkle, journal, hasher)
    }

    /// Verify that a proof correctly proves the given operations are included in the Merkle
    /// structure.
    fn verify_proof<F: Family + PartialEq>(
        proof: &Proof<F, <Sha256 as commonware_cryptography::Hasher>::Digest>,
        hasher: &StandardHasher<Sha256>,
        start_loc: Location<F>,
        operations: &[TestOp<F>],
        root: &<Sha256 as commonware_cryptography::Hasher>::Digest,
    ) -> bool {
        let encoded_ops: Vec<_> = operations.iter().map(|op| op.encode()).collect();
        proof.verify_range_inclusion(hasher, start_loc, &encoded_ops, root)
    }

    /// Verify that new() creates an empty authenticated journal.
    async fn test_new_creates_empty_journal_inner<F: Family + PartialEq>(context: Context) {
        let journal = create_empty_journal::<F>(context, "new-empty").await;

        let bounds = journal.bounds();
        assert_eq!(bounds.end, 0);
        assert_eq!(bounds.start, 0);
        assert!(bounds.is_empty());
    }

    #[test_traced("INFO")]
    fn test_new_creates_empty_journal_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_new_creates_empty_journal_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_new_creates_empty_journal_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_new_creates_empty_journal_inner::<mmb::Family>);
    }

    /// Verify that align() correctly handles empty Merkle and journal components.
    async fn test_align_with_empty_mmr_and_journal_inner<F: Family + PartialEq>(context: Context) {
        let (merkle, journal, hasher) = create_components::<F>(context, "align-empty").await;

        let merkle = TestJournal::<F>::align(merkle, &journal, &hasher, APPLY_BATCH_SIZE)
            .await
            .unwrap();

        assert_eq!(merkle.leaves(), Location::<F>::new(0));
        assert_eq!(journal.size(), 0);
    }

    #[test_traced("INFO")]
    fn test_align_with_empty_mmr_and_journal_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_align_with_empty_mmr_and_journal_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_align_with_empty_mmr_and_journal_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_align_with_empty_mmr_and_journal_inner::<mmb::Family>);
    }

    /// Verify that align() replays journal operations when journal is ahead of Merkle.
    async fn test_align_when_journal_ahead_inner<F: Family + PartialEq>(context: Context) {
        let (merkle, mut journal, hasher) = create_components::<F>(context, "journal-ahead").await;

        // Add 20 operations to journal only
        for i in 0..20 {
            let op = create_operation::<F>(i as u8);
            (journal, _) = journal.append(&op).await.unwrap();
        }

        // Add commit
        let commit_op = TestOp::<F>::Commit(None, Location::<F>::new(0));
        let (journal, _) = journal.append(&commit_op).await.unwrap();
        let journal = journal.sync().await.unwrap();

        // Journal has 21 operations, Merkle has 0 leaves
        let merkle = TestJournal::<F>::align(merkle, &journal, &hasher, APPLY_BATCH_SIZE)
            .await
            .unwrap();

        // Merkle should have been replayed to match journal
        assert_eq!(merkle.leaves(), Location::<F>::new(21));
        assert_eq!(journal.size(), 21);
    }

    #[test_traced("WARN")]
    fn test_align_when_journal_ahead_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_align_when_journal_ahead_inner::<mmr::Family>);
    }

    #[test_traced("WARN")]
    fn test_align_when_journal_ahead_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_align_when_journal_ahead_inner::<mmb::Family>);
    }

    /// Builds a journal that is ahead of its Merkle structure, replays it on `strategy`, and
    /// returns the resulting Merkle state.
    async fn test_align_replay_parallel_matches_serial_inner<F: Family + PartialEq, S: Strategy>(
        context: Context,
        strategy: S,
    ) -> (Location<F>, Digest) {
        type ReplayJournal<F, S> = Journal<
            F,
            deterministic::Context,
            ContiguousJournal<deterministic::Context, TestOp<F>>,
            Sha256,
            S,
        >;

        // Build a journal that is ahead of the Merkle structure.
        let mut journal = ContiguousJournal::init(
            context.child("journal"),
            journal_config("replay-strategies"),
        )
        .await
        .unwrap();
        for i in 0..20 {
            (journal, _) = journal
                .append(&create_operation::<F>(i as u8))
                .await
                .unwrap();
        }
        let commit_op = TestOp::<F>::Commit(None, Location::<F>::new(0));
        let (journal, _) = journal.append(&commit_op).await.unwrap();
        let journal = journal.sync().await.unwrap();

        // Replay in batches of seven, so the 21 leaves take three batches and the strategy picks
        // the shape that hashes each one.
        let hasher = StandardHasher::<Sha256>::new(ForwardFold);
        let merkle = Tree::new(
            Location::new(0),
            Vec::new(),
            &merkle_config_with("replay", strategy),
            &context,
        )
        .unwrap();
        let merkle = ReplayJournal::<F, S>::align(merkle, &journal, &hasher, NZU64!(7))
            .await
            .unwrap();

        assert_eq!(merkle.leaves(), Location::<F>::new(21));
        (merkle.leaves(), merkle.root(&hasher, 0).unwrap())
    }

    /// Replays on the runtime's pool in its most parallel shape and in seeded shapes, each of
    /// which must match a serial replay. The pool must be the runtime's, since the replay awaits
    /// jobs it hands off.
    fn align_replay_shapes<F: Family + PartialEq>() {
        let serial = deterministic::Runner::default().start(|context| {
            test_align_replay_parallel_matches_serial_inner::<F, _>(context, Sequential)
        });
        for seed in [None, Some(0), Some(1), Some(2), Some(3)] {
            let replayed = deterministic::Runner::default().start(|context| async move {
                let pool = context.strategy(NZUsize!(2));
                let strategy = seed.map_or_else(
                    || Explorer::parallel(&pool),
                    |seed| Explorer::seeded(&pool, seed),
                );
                test_align_replay_parallel_matches_serial_inner::<F, _>(context, strategy).await
            });
            assert_eq!(replayed, serial, "seed {seed:?}");
        }
    }

    #[test_traced("WARN")]
    fn test_align_replay_parallel_matches_serial_mmr() {
        align_replay_shapes::<mmr::Family>();
    }

    #[test_traced("WARN")]
    fn test_align_replay_parallel_matches_serial_mmb() {
        align_replay_shapes::<mmb::Family>();
    }

    /// Initialization discards a persisted suffix that contains no complete commit.
    async fn test_align_with_mismatched_committed_ops_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let mut journal = create_empty_journal::<F>(context.child("first"), "mismatched").await;

        // Add 20 uncommitted operations
        for i in 0..20 {
            let loc;
            (journal, loc) = journal
                .append(&create_operation::<F>(i as u8))
                .await
                .unwrap();
            assert_eq!(loc, Location::<F>::new(i as u64));
        }

        let size_before = journal.size();
        assert_eq!(size_before, 20);

        // A persisted suffix without a commit must be discarded on restart.
        journal.sync().await.unwrap();
        let journal = create_empty_journal::<F>(context.child("second"), "mismatched").await;

        // Uncommitted operations should be gone
        assert_eq!(journal.size(), 0);
    }

    #[test_collect_traces("INFO")]
    fn test_align_with_mismatched_committed_ops_mmr(traces: TraceStorage) {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_align_with_mismatched_committed_ops_inner::<mmr::Family>(context)
        });
        traces
            .get_by_level(tracing::Level::WARN)
            .expect_event(|event| {
                let metadata = &event.metadata;
                metadata.content == "rewinding journal items"
                    && metadata.expect_field_exact("journal_size", "20").is_ok()
                    && metadata.expect_field_exact("rewound_items", "20").is_ok()
            })
            .unwrap();
    }

    #[test_traced("INFO")]
    fn test_align_with_mismatched_committed_ops_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_align_with_mismatched_committed_ops_inner::<mmb::Family>(context)
        });
    }

    async fn test_initialization_selection_inner<F: Family + PartialEq>(context: Context) {
        // Select the latest complete commit at or below each cap, both before and after pruning.
        for start in [0, 7] {
            for cap in [0, 1, 2, 3, 4, 7, 8, 11, 12, 14, 15, 100] {
                let suffix = format!("select-{start}-{cap}");
                let cfg = journal_config(&suffix);
                let mut journal = ContiguousJournal::init(context.child("create"), cfg.clone())
                    .await
                    .unwrap();
                for i in 0..15 {
                    let op = if [1, 3, 10, 13].contains(&i) {
                        TestOp::<F>::Commit(None, Location::new(0))
                    } else {
                        create_operation::<F>(i)
                    };
                    (journal, _) = journal.append(&op).await.unwrap();
                }
                journal = journal.sync().await.unwrap();
                if start > 0 {
                    (journal, _) = journal.prune(start).await.unwrap();
                }
                drop(journal);
                let pending = <ContiguousJournal<_, TestOp<F>> as Backing<_>>::recover(
                    context.child("select"),
                    cfg.clone(),
                    Some(cap),
                )
                .await;

                // Derive the expected exclusive end from the retained commit candidates.
                let expected = [2, 4, 11, 14]
                    .into_iter()
                    .filter(|end| *end <= cap && *end > start)
                    .max();
                if cap < start {
                    assert!(matches!(pending, Err(JournalError::ItemPruned(_))));
                    continue;
                }
                let pending = pending.unwrap();
                let selected = pending.last_matching(cap, |op| op.is_commit()).await;
                if expected.is_none() && start > 0 {
                    assert!(matches!(selected, Err(JournalError::ItemPruned(_))));
                    continue;
                }
                let size = selected.unwrap();
                assert_eq!(size, expected.unwrap_or(0));

                // Publication makes the selected end authoritative on reopen.
                drop(pending.finish(size).await.unwrap());
                let journal =
                    ContiguousJournal::<_, TestOp<F>>::init(context.child("restart"), cfg)
                        .await
                        .unwrap();
                assert_eq!(journal.size(), size);
            }
        }

        // Bound both authenticated components to every prefix around the durable tip.
        for cap in [0, 1, 2, 3, 4, 5, 6, 7, 8, 100] {
            let suffix = format!("authenticated-cap-{cap}");
            let mc = merkle_config(&suffix);
            let jc = journal_config(&suffix);
            let mut journal = TestJournal::<F>::new(
                context.child("create_auth"),
                mc.clone(),
                jc.clone(),
                |_| true,
                ForwardFold,
            )
            .await
            .unwrap();
            let mut roots = vec![journal_root(&journal)];
            for i in 0..8 {
                (journal, _) = journal.append(&create_operation::<F>(i)).await.unwrap();
                roots.push(journal_root(&journal));
            }
            _ = journal.sync().await.unwrap();
            let journal = TestJournal::<F>::init_at_most(
                context.child("cap_auth"),
                mc.clone(),
                jc.clone(),
                cap,
                |_| true,
                ForwardFold,
            )
            .await
            .unwrap();
            let size = cap.min(8);
            assert_eq!(*journal.size(), size);
            assert_eq!(journal_root(&journal), roots[size as usize]);
            drop(journal);
            let journal =
                TestJournal::<F>::new(context.child("restart_auth"), mc, jc, |_| true, ForwardFold)
                    .await
                    .unwrap();
            assert_eq!(*journal.size(), size);
            assert_eq!(journal_root(&journal), roots[size as usize]);
        }
    }

    #[test_traced("INFO")]
    fn test_initialization_selection_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_initialization_selection_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_initialization_selection_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_initialization_selection_inner::<mmb::Family>);
    }

    /// Commit A then B, reopen at A, append an equal-length branch without syncing, then crash
    /// with the appends retained and any unsynced resize lost. Recovery must yield A or a prefix
    /// of the new branch, never B's operations.
    fn init_at_most_equal_length_branch_crash_inner<F: Family + PartialEq>() {
        const A: u64 = 4;

        fn is_commit<F: Family>(op: &TestOp<F>) -> bool {
            op.is_commit()
        }

        // One operation per page makes the reopen bound page aligned in the operation journal.
        // The two-page write buffer floor flushes the branch in whole-buffer bursts.
        fn journal_cfg<F: Family + PartialEq>(suffix: &str) -> JConfig {
            let page = NonZeroU16::new(<TestOp<F> as FixedSize>::SIZE as u16).unwrap();
            JConfig {
                partition: format!("journal-{suffix}"),
                items_per_blob: NZU64!(1000),
                write_buffer: NZUsize!(1),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(page, PAGE_CACHE_SIZE),
            }
        }

        // End each branch at a commit so initialization can select it as a complete state.
        fn branch<F: Family + PartialEq>(first: u8, len: u64) -> Vec<TestOp<F>> {
            let mut ops: Vec<TestOp<F>> = (0..len - 1)
                .map(|i| create_operation::<F>(first + i as u8))
                .collect();
            ops.push(TestOp::<F>::Commit(None, Location::new(0)));
            ops
        }

        // A three-operation branch is flushed whole and a five-operation branch only in part,
        // so recovery sees the new commit in the first case and only A's commit in the second.
        for len in [3u64, 5] {
            let suffix = format!("equal-length-branch-{len}");
            let crash_suffix = suffix.clone();
            let (roots, checkpoint) =
                deterministic::Runner::default().start_and_recover(move |context| async move {
                    let mc = merkle_config(&crash_suffix);
                    let jc = journal_cfg::<F>(&crash_suffix);
                    let mut journal = TestJournal::<F>::new(
                        context.child("create"),
                        mc.clone(),
                        jc.clone(),
                        is_commit::<F>,
                        ForwardFold,
                    )
                    .await
                    .unwrap();
                    for op in branch::<F>(0, A) {
                        (journal, _) = journal.append(&op).await.unwrap();
                    }
                    let mut journal = journal.sync().await.unwrap();
                    let root_a = journal_root(&journal);
                    for op in branch::<F>(50, len) {
                        (journal, _) = journal.append(&op).await.unwrap();
                    }
                    let journal = journal.sync().await.unwrap();
                    assert_eq!(*journal.size(), A + len);
                    drop(journal);

                    // Keep unsynced writes and drop unsynced resizes at the crash.
                    *context.storage_fault_config().write() = deterministic::FaultConfig {
                        write_rate: Some(deterministic::WriteConfig {
                            failure_rate: probability!(0.0),
                            retention_rate: probability!(1.0),
                            mode: deterministic::PartialWriteMode::Prefix,
                        }),
                        resize_rate: Some(deterministic::ResizeConfig {
                            failure_rate: probability!(0.0),
                            partial_rate: probability!(0.0),
                        }),
                        ..Default::default()
                    };
                    let mut journal = TestJournal::<F>::init_at_most(
                        context.child("cap"),
                        mc,
                        jc,
                        A,
                        is_commit::<F>,
                        ForwardFold,
                    )
                    .await
                    .unwrap();
                    assert_eq!(*journal.size(), A);
                    assert_eq!(journal_root(&journal), root_a);
                    let mut roots = vec![root_a];
                    for op in branch::<F>(100, len) {
                        (journal, _) = journal.append(&op).await.unwrap();
                        roots.push(journal_root(&journal));
                    }
                    drop(journal);
                    roots
                });

            // Recover the selected base commit or a prefix of its replacement branch, with no
            // operations from the discarded branch.
            deterministic::Runner::from(checkpoint).start(move |context| async move {
                *context.storage_fault_config().write() = deterministic::FaultConfig::default();
                let journal = TestJournal::<F>::new(
                    context.child("reopen"),
                    merkle_config(&suffix),
                    journal_cfg::<F>(&suffix),
                    is_commit::<F>,
                    ForwardFold,
                )
                .await
                .unwrap();
                let size = *journal.size();
                assert!(
                    (A..=A + len).contains(&size),
                    "recovered size {size} is not a prefix of the new branch"
                );
                let expected = branch::<F>(100, len);
                for pos in A..size {
                    assert_eq!(
                        journal.read(pos).await.unwrap(),
                        expected[(pos - A) as usize],
                        "operation at retained position {pos} was never written there"
                    );
                }

                // The recovered root and proof must authenticate that same operation history.
                let root = journal_root(&journal);
                assert_eq!(
                    root,
                    roots[(size - A) as usize],
                    "root does not match the recovered operations"
                );
                let (proof, ops) = journal
                    .proof(Location::new(0), NonZeroU64::new(size).unwrap(), 0)
                    .await
                    .unwrap();
                assert_eq!(ops.len() as u64, size);
                assert!(verify_proof(
                    &proof,
                    &StandardHasher::new(ForwardFold),
                    Location::new(0),
                    &ops,
                    &root
                ));
                journal.destroy().await.unwrap();
            });
        }
    }

    #[test_traced("INFO")]
    fn test_init_at_most_equal_length_branch_crash_mmr() {
        init_at_most_equal_length_branch_crash_inner::<mmr::Family>();
    }

    #[test_traced("INFO")]
    fn test_init_at_most_equal_length_branch_crash_mmb() {
        init_at_most_equal_length_branch_crash_inner::<mmb::Family>();
    }

    /// Verify that append() increments the operation count, returns correct locations, and
    /// operations can be read back correctly.
    async fn test_apply_op_and_read_operations_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_empty_journal::<F>(context, "apply_op").await;

        assert_eq!(journal.size(), 0);

        // Add 50 operations
        let expected_ops: Vec<_> = (0..50).map(|i| create_operation::<F>(i as u8)).collect();
        for (i, op) in expected_ops.iter().enumerate() {
            let loc;
            (journal, loc) = journal.append(op).await.unwrap();
            assert_eq!(loc, Location::<F>::new(i as u64));
            assert_eq!(journal.size(), (i + 1) as u64);
        }

        assert_eq!(journal.size(), 50);

        // Verify all operations can be read back correctly
        journal = journal.sync().await.unwrap();
        for (i, expected_op) in expected_ops.iter().enumerate() {
            let read_op = journal.read(*Location::<F>::new(i as u64)).await.unwrap();
            assert_eq!(read_op, *expected_op);
        }
    }

    #[test_traced("INFO")]
    fn test_apply_op_and_read_operations_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_op_and_read_operations_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_apply_op_and_read_operations_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_op_and_read_operations_inner::<mmb::Family>);
    }

    /// Verify that read() returns correct operations at various positions.
    async fn test_read_operations_at_various_positions_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let journal = create_journal_with_ops::<F>(context, "read", 50).await;

        // Verify reading first operation
        let first_op = journal.read(*Location::<F>::new(0)).await.unwrap();
        assert_eq!(first_op, create_operation::<F>(0));

        // Verify reading middle operation
        let middle_op = journal.read(*Location::<F>::new(25)).await.unwrap();
        assert_eq!(middle_op, create_operation::<F>(25));

        // Verify reading last operation
        let last_op = journal.read(*Location::<F>::new(49)).await.unwrap();
        assert_eq!(last_op, create_operation::<F>(49));

        // Verify all operations match expected values
        for i in 0..50 {
            let op = journal.read(*Location::<F>::new(i)).await.unwrap();
            assert_eq!(op, create_operation::<F>(i as u8));
        }
    }

    #[test_traced("INFO")]
    fn test_read_operations_at_various_positions_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_read_operations_at_various_positions_inner::<mmr::Family>(context)
        });
    }

    #[test_traced("INFO")]
    fn test_read_operations_at_various_positions_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_read_operations_at_various_positions_inner::<mmb::Family>(context)
        });
    }

    /// Verify that read() returns an error for pruned operations.
    async fn test_read_pruned_operation_returns_error_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let mut journal = create_journal_with_ops::<F>(context, "read_pruned", 100).await;

        // Add commit and prune
        (journal, _) = journal
            .append(&TestOp::<F>::Commit(None, Location::<F>::new(50)))
            .await
            .unwrap();
        journal = journal.sync().await.unwrap();
        let pruned_boundary;
        (journal, pruned_boundary) = journal.prune(Location::<F>::new(50)).await.unwrap();

        // Try to read an operation before the pruned boundary
        let read_loc = Location::<F>::new(0);
        if read_loc < pruned_boundary {
            let result = journal.read(*read_loc).await;
            assert!(matches!(result, Err(crate::journal::Error::ItemPruned(_))));
        }
    }

    #[test_traced("INFO")]
    fn test_read_pruned_operation_returns_error_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_read_pruned_operation_returns_error_inner::<mmr::Family>(context)
        });
    }

    #[test_traced("INFO")]
    fn test_read_pruned_operation_returns_error_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_read_pruned_operation_returns_error_inner::<mmb::Family>(context)
        });
    }

    /// Verify that read() returns an error for out-of-range locations.
    async fn test_read_out_of_range_returns_error_inner<F: Family + PartialEq>(context: Context) {
        let journal = create_journal_with_ops::<F>(context, "read_oob", 3).await;

        // Try to read beyond the end
        let result = journal.read(*Location::<F>::new(10)).await;
        assert!(matches!(
            result,
            Err(crate::journal::Error::ItemOutOfRange(_))
        ));
    }

    #[test_traced("INFO")]
    fn test_read_out_of_range_returns_error_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_read_out_of_range_returns_error_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_read_out_of_range_returns_error_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_read_out_of_range_returns_error_inner::<mmb::Family>);
    }

    /// Verify that we can read all operations back correctly.
    async fn test_read_all_operations_back_correctly_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let journal = create_journal_with_ops::<F>(context, "read_all", 50).await;

        assert_eq!(journal.size(), 50);

        // Verify all operations can be read back and match expected values
        for i in 0..50 {
            let op = journal.read(*Location::<F>::new(i)).await.unwrap();
            assert_eq!(op, create_operation::<F>(i as u8));
        }
    }

    #[test_traced("INFO")]
    fn test_read_all_operations_back_correctly_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_read_all_operations_back_correctly_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_read_all_operations_back_correctly_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_read_all_operations_back_correctly_inner::<mmb::Family>);
    }

    /// Verify that sync() persists operations.
    async fn test_sync_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_empty_journal::<F>(context.child("first"), "close_pending").await;

        // Add 20 operations
        let expected_ops: Vec<_> = (0..20).map(|i| create_operation::<F>(i as u8)).collect();
        for (i, op) in expected_ops.iter().enumerate() {
            let loc;
            (journal, loc) = journal.append(op).await.unwrap();
            assert_eq!(loc, Location::<F>::new(i as u64),);
        }

        // Add commit operation to commit the operations
        let commit_loc;
        (journal, commit_loc) = journal
            .append(&TestOp::<F>::Commit(None, Location::<F>::new(0)))
            .await
            .unwrap();
        assert_eq!(
            commit_loc,
            Location::<F>::new(20),
            "commit should be at location 20"
        );
        journal.sync().await.unwrap();

        // Reopen and verify the operations persisted
        let journal = create_empty_journal::<F>(context.child("second"), "close_pending").await;
        assert_eq!(journal.size(), 21);

        // Verify all operations can be read back
        for (i, expected_op) in expected_ops.iter().enumerate() {
            let read_op = journal.read(*Location::<F>::new(i as u64)).await.unwrap();
            assert_eq!(read_op, *expected_op);
        }
    }

    #[test_traced("INFO")]
    fn test_sync_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_sync_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_sync_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_sync_inner::<mmb::Family>);
    }

    /// Awaiting a start_sync handle provides commit-level durability: committed operations
    /// survive a reopen, with recovery re-aligning the Merkle structure.
    async fn test_start_sync_durability_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_empty_journal::<F>(context.child("first"), "start_sync").await;
        let expected_ops: Vec<_> = (0..5).map(|i| create_operation::<F>(i as u8)).collect();
        for op in expected_ops.iter() {
            (journal, _) = journal.append(op).await.unwrap();
        }
        (journal, _) = journal
            .append(&TestOp::<F>::Commit(None, Location::<F>::new(0)))
            .await
            .unwrap();

        let handle;
        (journal, handle) = journal.start_sync().await.unwrap();
        handle.await.unwrap();
        let root = journal_root(&journal);
        drop(journal);

        let journal = create_empty_journal::<F>(context.child("second"), "start_sync").await;
        assert_eq!(journal.size(), 6);
        assert_eq!(journal_root(&journal), root);
        for (i, expected_op) in expected_ops.iter().enumerate() {
            let read_op = journal.read(*Location::<F>::new(i as u64)).await.unwrap();
            assert_eq!(read_op, *expected_op);
        }
    }

    #[test_traced("INFO")]
    fn test_start_sync_durability_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_start_sync_durability_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_start_sync_durability_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_start_sync_durability_inner::<mmb::Family>);
    }

    /// Delayed-sync context for exercising in-flight sync handles.
    type DelayedCtx = DelayedSyncContext<deterministic::Context>;

    /// Authenticated journal over a delayed-sync storage backend.
    type DelayedTestJournal<F> =
        Journal<F, DelayedCtx, ContiguousJournal<DelayedCtx, TestOp<F>>, Sha256, Sequential>;

    /// Open an authenticated journal whose blob syncs park on `pending`.
    ///
    /// `new` durably persists the recovered journal, so while syncs park the returned future
    /// must be driven with [drive_pending_syncs] (or the mock unblocked first).
    fn open_delayed_journal(
        context: &Context,
        label: &'static str,
        suffix: &str,
        pending: &PendingSyncs,
    ) -> impl Future<Output = Result<DelayedTestJournal<mmr::Family>, Error<mmr::Family>>> {
        DelayedTestJournal::<mmr::Family>::new(
            DelayedCtx {
                inner: context.child(label),
                pending: pending.clone(),
            },
            merkle_config(suffix),
            journal_config(suffix),
            |op: &TestOp<mmr::Family>| op.is_commit(),
            ForwardFold,
        )
    }

    /// A sync handle must not block journal use while the backend sync is pending.
    #[test_traced("INFO")]
    fn test_start_sync_overlaps_work() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let open = open_delayed_journal(&context, "first", "start_sync_overlap", &pending);
            let mut journal = drive_pending_syncs(&pending, open).await.unwrap();
            for i in 0..4 {
                (journal, _) = journal
                    .append(&create_operation::<mmr::Family>(i))
                    .await
                    .unwrap();
            }

            let starts_before = pending.starts();
            let entered_before = pending.entered();
            let completions_before = pending.completions();
            let handle;
            (journal, handle) = journal.start_sync().await.unwrap();
            assert!(pending.starts() > starts_before);
            assert_eq!(pending.completions(), completions_before);

            // Observe the sync while the journal keeps working.
            let waiter = context
                .child("await_sync")
                .spawn(|_| async move { handle.await.unwrap() });
            while pending.entered() == entered_before {
                reschedule().await;
            }

            // Appends and reads complete before the sync does.
            (journal, _) = journal
                .append(&create_operation::<mmr::Family>(4))
                .await
                .unwrap();
            let read_op = journal.read(0).await.unwrap();
            assert_eq!(read_op, create_operation::<mmr::Family>(0));
            assert_eq!(
                pending.completions(),
                completions_before,
                "the journal made progress while the sync was still in flight"
            );

            pending.unblock();
            waiter.await.unwrap();

            // The mid-sync append is durable after the next sync.
            (journal, _) = journal
                .append(&TestOp::<mmr::Family>::Commit(None, Location::new(0)))
                .await
                .unwrap();
            let handle;
            (journal, handle) = journal.start_sync().await.unwrap();
            handle.await.unwrap();
            let root = journal.root(0).unwrap();
            drop(journal);

            let journal = open_delayed_journal(&context, "second", "start_sync_overlap", &pending)
                .await
                .unwrap();
            assert_eq!(journal.size(), 6);
            assert_eq!(journal.root(0).unwrap(), root);
        });
    }

    /// A sync begun by `start_sync` that fails in flight surfaces the error through both the
    /// returned handle and the next durability operation.
    #[test_traced("INFO")]
    fn test_start_sync_failure_propagates() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Pass syncs through so opening the journal doesn't park.
            let pending = PendingSyncs::default();
            pending.unblock();
            let mut journal = open_delayed_journal(&context, "first", "start_sync_fail", &pending)
                .await
                .unwrap();
            for i in 0..4 {
                (journal, _) = journal
                    .append(&create_operation::<mmr::Family>(i))
                    .await
                    .unwrap();
            }

            // Arm all future syncs to resolve to an injected error.
            pending.arm_fail();

            let handle;
            (journal, handle) = journal.start_sync().await.unwrap();
            assert!(
                handle.await.is_err(),
                "the sync handle surfaces the failure"
            );
            let starts_before = pending.starts();
            // A failed mutable method consumes the journal per the failures-are-fatal contract.
            assert!(
                matches!(
                    journal.commit().await,
                    Err(Error::Journal(JournalError::Runtime(_)))
                ),
                "the next durability op surfaces the failed in-flight sync"
            );
            assert_eq!(
                pending.starts(),
                starts_before,
                "the surfaced error is the retained failure, not a fresh sync's"
            );
        });
    }

    /// A prune that crosses a blob waits for the in-flight sync before persisting its frontier.
    #[test_traced("INFO")]
    fn test_start_sync_prune_waits() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let open = open_delayed_journal(&context, "first", "start_sync_prune", &pending);
            let mut journal = drive_pending_syncs(&pending, open).await.unwrap();
            for i in 0..20 {
                let op = create_operation::<mmr::Family>(i);
                (journal, _) = drive_pending_syncs(&pending, journal.append(&op))
                    .await
                    .unwrap();
            }
            let handle;
            (journal, handle) = journal.start_sync().await.unwrap();
            let in_flight = pending.lock().len();
            assert!(in_flight > 0);

            // While the operation sync is parked, the prune starts no durability work. Its
            // frontier write must follow the operations that justify it.
            pending.arm();
            let mut prune = std::pin::pin!(journal.prune(Location::new(14)));
            assert!(
                prune.as_mut().now_or_never().is_none(),
                "prune finished while the in-flight sync was pending"
            );
            assert_eq!(
                pending.calls(),
                0,
                "prune synced while the in-flight sync was pending"
            );

            pending.unblock();
            let (journal, boundary) = prune.await.unwrap();
            assert_eq!(boundary, Location::new(14));
            assert_eq!(journal.journal.bounds().start, 14);
            handle.await.unwrap();
            drop(journal);
            let frontier = Frontier::<mmr::Family, _, Digest>::open(
                context.child("after"),
                merkle_config("start_sync_prune").partition,
            )
            .await
            .unwrap();
            assert_eq!(frontier.boundary().0, Location::new(14));
        });
    }

    /// A prune whose commit fails leaves the frontier and the operations where they were.
    #[test]
    fn test_failed_prune_keeps_frontier() {
        deterministic::Runner::default().start(|context| async move {
            let pending = PendingSyncs::default();
            pending.unblock();
            let mut journal = open_delayed_journal(&context, "initial", "prune-failure", &pending)
                .await
                .unwrap();
            for i in 0..50 {
                (journal, _) = journal.append(&create_operation(i)).await.unwrap();
            }
            (journal, _) = journal
                .append(&TestOp::Commit(None, Location::new(0)))
                .await
                .unwrap();
            pending.arm_fail();
            assert!(matches!(
                journal.prune(Location::new(21)).await,
                Err(Error::Journal(JournalError::Runtime(_)))
            ));
            let frontier = Frontier::<mmr::Family, _, <Sha256 as Hasher>::Digest>::open(
                context.child("reopen"),
                merkle_config("prune-failure").partition,
            )
            .await
            .unwrap();
            assert_eq!(frontier.boundary().0, Location::new(0));
            let raw = ContiguousJournal::<_, TestOp<mmr::Family>>::init(
                context.child("raw"),
                journal_config("prune-failure"),
            )
            .await
            .unwrap();
            assert_eq!(raw.bounds().start, 0);
        });
    }

    /// A frontier written ahead of its operations' deletion opens at that boundary and finishes the
    /// deletion, and a frontier outside the retained operations is corrupt.
    async fn frontier_before_deletion<F: Family + PartialEq>(context: Context) {
        // Establish durable operations and the pins needed to prune partway through a blob.
        let mut journal =
            create_journal_with_ops::<F>(context.child("initial"), "ahead", 100).await;
        let root = journal.root(0).unwrap();
        let boundary = Location::new(45);
        let pins = journal.pinned_nodes_at(boundary).await.unwrap();

        // Persist the frontier while leaving all operation blobs in place.
        journal.frontier = journal.frontier.set(boundary, pins).await.unwrap();
        drop(journal);

        // Use the same stored state for capped selection and complete recovery.
        let prepare = |label: &'static str, max_size| {
            TestJournal::<F>::prepare(
                context.child(label),
                merkle_config("ahead"),
                journal_config("ahead"),
                max_size,
                |_| true,
                ForwardFold,
            )
        };
        let open = |label: &'static str| {
            TestJournal::<F>::new(
                context.child(label),
                merkle_config("ahead"),
                journal_config("ahead"),
                |_| true,
                ForwardFold,
            )
        };

        // A capped selection needs a retained item at or above the frontier.
        assert!(matches!(
            prepare("below", Some(44)).await,
            Err(Error::Journal(JournalError::ItemPruned(45)))
        ));
        assert!(matches!(
            prepare("at", Some(45)).await,
            Err(Error::Journal(JournalError::ItemPruned(45)))
        ));

        // Recovery keeps the blob padding below the authenticated range.
        let journal = open("recovered").await.unwrap();
        assert_eq!(journal.merkle.bounds().start, boundary);
        assert_eq!(journal.retained_start(), Location::new(42));
        assert_eq!(journal.journal.bounds(), 45..100);
        assert_eq!(journal.bounds(), 45..100);
        assert_eq!(journal.root(0).unwrap(), root);
        let (proof, ops) = journal.proof(boundary, NZU64!(10), 0).await.unwrap();
        assert!(verify_proof(&proof, &journal.hasher, boundary, &ops, &root));

        // A same-blob prune preserves the frontier, while crossing a blob advances it to the
        // retained start. Both raise the boundary in memory to the request.
        let (journal, start) = journal.prune(Location::new(46)).await.unwrap();
        assert_eq!(start, Location::new(46));
        assert_eq!(journal.frontier.boundary().0, boundary);
        let (journal, start) = journal.prune(Location::new(60)).await.unwrap();
        assert_eq!(start, Location::new(60));
        assert_eq!(journal.frontier.boundary().0, Location::new(56));
        assert_eq!(journal.root(0).unwrap(), root);
        drop(journal);

        // The later frontier and root survive another reopen.
        let mut journal = open("again").await.unwrap();
        assert_eq!(journal.bounds(), 56..100);
        assert_eq!(journal.root(0).unwrap(), root);

        // A frontier below the retained operations cannot be rebuilt.
        journal.frontier = journal
            .frontier
            .set(Location::new(0), Vec::new())
            .await
            .unwrap();
        drop(journal);
        assert!(matches!(
            open("corrupt").await,
            Err(Error::Merkle(merkle::Error::DataCorrupted(_)))
        ));

        // A frontier past the operations is corrupt, whatever the cap.
        let past = Location::new(110);
        let pins = F::nodes_to_pin(past).map(|_| Sha256::fill(0)).collect();
        let frontier =
            Frontier::<F, _, Digest>::open(context.child("past"), merkle_config("ahead").partition)
                .await
                .unwrap();
        drop(frontier.set(past, pins).await.unwrap());
        assert!(matches!(
            prepare("past", Some(120)).await,
            Err(Error::Merkle(merkle::Error::DataCorrupted(_)))
        ));
    }

    #[test]
    fn test_frontier_before_deletion_mmr() {
        deterministic::Runner::default().start(frontier_before_deletion::<mmr::Family>);
    }
    #[test]
    fn test_frontier_before_deletion_mmb() {
        deterministic::Runner::default().start(frontier_before_deletion::<mmb::Family>);
    }

    /// Pins at a location whose digests are pruned are [`merkle::Error::ElementPruned`], and pins
    /// past the end are [`merkle::Error::RangeOutOfBounds`].
    async fn pinned_nodes_at_errors<F: Family + PartialEq>(context: Context) {
        let journal = create_journal_with_ops::<F>(context.child("initial"), "pins", 100).await;
        let (journal, boundary) = journal.prune(Location::new(45)).await.unwrap();
        assert!(*boundary > 1);
        journal.pinned_nodes_at(boundary).await.unwrap();
        assert!(matches!(
            journal.pinned_nodes_at(Location::new(1)).await,
            Err(merkle::Error::ElementPruned(_))
        ));
        assert!(matches!(
            journal.pinned_nodes_at(Location::new(101)).await,
            Err(merkle::Error::RangeOutOfBounds(_))
        ));
    }

    #[test]
    fn test_pinned_nodes_at_errors_mmr() {
        deterministic::Runner::default().start(pinned_nodes_at_errors::<mmr::Family>);
    }
    #[test]
    fn test_pinned_nodes_at_errors_mmb() {
        deterministic::Runner::default().start(pinned_nodes_at_errors::<mmb::Family>);
    }

    /// A frontier beside retained operations whose pins don't match its boundary, or whose boundary
    /// is not a valid location, fails the open instead of panicking. An invalid location fails to
    /// decode.
    #[test]
    fn test_malformed_frontier_fails_open() {
        deterministic::Runner::default().start(|context| async move {
            type F = mmr::Family;
            let records = [
                (Location::new(8), Vec::new()),
                (Location::new(8), vec![Sha256::fill(1); 2]),
                (Location::new(u64::MAX), Vec::new()),
            ];
            for (index, (boundary, pins)) in records.into_iter().enumerate() {
                let suffix = format!("malformed-frontier-{index}");
                let journal = create_journal_with_ops::<F>(context.child("ops"), &suffix, 10);
                drop(journal.await);
                let frontier = Frontier::<F, _, Digest>::open(
                    context.child("write"),
                    merkle_config(&suffix).partition,
                )
                .await
                .unwrap();
                drop(frontier.set(boundary, pins).await.unwrap());
                let result = TestJournal::<F>::new(
                    context.child("open"),
                    merkle_config(&suffix),
                    journal_config(&suffix),
                    |_| true,
                    ForwardFold,
                )
                .await;
                assert!(matches!(
                    result,
                    Err(Error::Merkle(merkle::Error::InvalidPinnedNodes))
                        | Err(Error::Journal(JournalError::Metadata(
                            crate::metadata::Error::Corruption(_)
                        )))
                ));
            }
        });
    }

    /// A read that fails while the replay's subtree tasks hold the journal returns only once they
    /// have released it, so the journal reopens at once.
    #[test_traced]
    fn test_finish_with_failed_read_releases_journal() {
        // An authenticated journal over a context whose reads can be parked.
        type Gated = ReadGateContext<deterministic::Context>;
        type GatedJournal = Journal<
            mmr::Family,
            Gated,
            ContiguousJournal<Gated, TestOp<mmr::Family>>,
            Sha256,
            Sequential,
        >;

        // The executor's poll order decides whether an aborted subtree task still holds the journal
        // once `finish_with` resumes, so cover several seeds.
        for seed in 0..8u64 {
            deterministic::Runner::seeded(seed).start(|context| async move {
                // Write the operations the recovery replays.
                let (merkle_cfg, journal_cfg) =
                    (merkle_config("failed-read"), journal_config("failed-read"));
                let initial = context.child("initial");
                drop(create_journal_with_ops::<mmr::Family>(initial, "failed-read", 200).await);

                // Open the recovery over storage whose reads of the operations can be parked.
                let (gated, gate) = ReadGateContext::new(
                    context.child("failed"),
                    format!("{}-blobs", journal_cfg.partition),
                );
                let recovery = GatedJournal::prepare(
                    gated,
                    merkle_cfg.clone(),
                    journal_cfg.clone(),
                    None,
                    |_| true,
                    ForwardFold,
                )
                .await
                .unwrap();

                // Fail once every subtree task is parked in a read, holding the journal.
                let tasks = NZUsize!(2);
                let subtrees = tasks.get();
                let observer = context.child("observer");
                let result: Result<(_, ()), Error<mmr::Family>> = recovery
                    .finish_with(tasks, |journal| async move {
                        drop(journal);
                        gate.arm();
                        let parked: Vec<_> = (0..subtrees).map(|_| gate.parked()).collect();
                        for parked in parked {
                            parked.await.unwrap();
                        }
                        assert_eq!(
                            task_metrics::tasks(&observer.encode(), RUNNING, "replay_chunk"),
                            subtrees as u64,
                            "the replay must run exactly {subtrees} tasks at once"
                        );
                        Err(Error::Merkle(merkle::Error::DataCorrupted("read")))
                    })
                    .await;
                assert!(matches!(
                    result,
                    Err(Error::Merkle(merkle::Error::DataCorrupted(_)))
                ));

                // The journal reopens at once, so no subtree task still holds it.
                TestJournal::<mmr::Family>::new(
                    context.child("reopened"),
                    merkle_cfg,
                    journal_cfg,
                    |_| true,
                    ForwardFold,
                )
                .await
                .unwrap();
            });
        }
    }

    /// A journal built from synced operations records the synced boundary, and reopens there with
    /// the same root.
    async fn from_components_records_boundary<F: Family + PartialEq>(context: Context) {
        // Cover empty history, the full range, a retained suffix, and a fully pruned journal.
        for (start, count) in [(0, 0), (0, 50), (20, 50), (50, 50)] {
            // Keep the durable operations and the pins for this import boundary.
            let suffix = format!("import-{start}-{count}");
            let journal =
                create_journal_with_ops::<F>(context.child("source"), &suffix, count).await;
            let root = journal.root(0).unwrap();
            let start = Location::new(start);
            let pins = journal.pinned_nodes_at(start).await.unwrap();
            let Journal {
                journal: ops,
                frontier,
                hasher,
                ..
            } = journal;
            drop(frontier);

            // Importing the components keeps the root and writes nothing until the boundary is
            // persisted.
            let journal = TestJournal::<F>::from_components(
                context.child("import"),
                &merkle_config(&suffix),
                ops,
                hasher,
                start,
                pins.clone(),
                NZU64!(7),
            )
            .await
            .unwrap();
            assert_eq!(journal.root(0).unwrap(), root);
            assert_eq!(journal.frontier.boundary(), Default::default());
            let journal = journal.persist_boundary().await.unwrap();
            assert_eq!(journal.frontier.boundary(), (start, pins));
            drop(journal);

            // Recovery must rebuild the same root from the persisted boundary.
            let journal = TestJournal::<F>::new(
                context.child("reopen"),
                merkle_config(&suffix),
                journal_config(&suffix),
                |_| true,
                ForwardFold,
            )
            .await
            .unwrap();
            assert_eq!(journal.merkle.bounds().start, start);
            assert_eq!(journal.root(0).unwrap(), root);
        }
    }

    #[test]
    fn test_from_components_records_boundary_mmr() {
        // Imported boundaries and roots must survive recovery across the valid range.
        deterministic::Runner::default().start(from_components_records_boundary::<mmr::Family>);
    }

    #[test]
    fn test_from_components_records_boundary_mmb() {
        // Imported boundaries and roots must survive recovery across the valid range.
        deterministic::Runner::default().start(from_components_records_boundary::<mmb::Family>);
    }

    /// A journal built from synced operations prunes nothing until its boundary is persisted, so a
    /// sync whose root is not yet verified never moves the frontier or deletes operations.
    async fn import_prunes_nothing_before_persist<F: Family + PartialEq>(context: Context) {
        let suffix = "import-prune";
        let journal = create_journal_with_ops::<F>(context.child("source"), suffix, 50).await;
        let start = Location::new(20);
        let pins = journal.pinned_nodes_at(start).await.unwrap();
        let Journal {
            journal: ops,
            frontier,
            hasher,
            ..
        } = journal;
        drop(frontier);

        let journal = TestJournal::<F>::from_components(
            context.child("import"),
            &merkle_config(suffix),
            ops,
            hasher,
            start,
            pins.clone(),
            NZU64!(7),
        )
        .await
        .unwrap();
        let retained = journal.journal.bounds();
        let (journal, pruned) = journal.prune(Location::new(40)).await.unwrap();
        assert_eq!(pruned, Location::new(20));
        assert_eq!(journal.frontier.boundary(), Default::default());
        assert_eq!(journal.journal.bounds(), retained);

        let journal = journal.persist_boundary().await.unwrap();
        assert_eq!(journal.frontier.boundary(), (start, pins));
        // The boundary sits mid-blob, so a prune before it leaves the start there.
        let (journal, pruned) = journal.prune(Location::new(15)).await.unwrap();
        assert_eq!(pruned, Location::new(20));
        assert_eq!(journal.frontier.boundary().0, start);

        let (journal, pruned) = journal.prune(Location::new(40)).await.unwrap();
        assert_eq!(pruned, Location::new(40));
        assert_eq!(journal.frontier.boundary().0, Location::new(35));
        journal.destroy().await.unwrap();
    }

    #[test]
    fn test_import_prunes_nothing_before_persist_mmr() {
        deterministic::Runner::default().start(import_prunes_nothing_before_persist::<mmr::Family>);
    }

    #[test]
    fn test_import_prunes_nothing_before_persist_mmb() {
        deterministic::Runner::default().start(import_prunes_nothing_before_persist::<mmb::Family>);
    }

    #[test]
    fn test_prefetch_skips_positions_below_authenticated_bound() {
        deterministic::Runner::default().start(|context| async move {
            let suffix = "prefetch-bound";
            let cfg = journal_config(suffix);
            let cache = cfg.page_cache.clone();
            let merkle = merkle_config(suffix);
            let mut source = TestJournal::<mmr::Family>::new(
                context.child("source"),
                merkle.clone(),
                cfg,
                |op: &TestOp<mmr::Family>| op.is_commit(),
                ForwardFold,
            )
            .await
            .unwrap();
            for i in 0..50 {
                (source, _) = source.append(&create_operation(i)).await.unwrap();
            }
            let source = source.sync().await.unwrap();
            let start = Location::new(20);
            let pins = source.pinned_nodes_at(start).await.unwrap();
            let Journal {
                journal: ops,
                frontier,
                hasher,
                ..
            } = source;
            drop(frontier);
            let journal = TestJournal::<mmr::Family>::from_components(
                context.child("import"),
                &merkle,
                ops,
                hasher,
                start,
                pins,
                NZU64!(7),
            )
            .await
            .unwrap();

            // Until the import records its boundary, the operation journal keeps the operations
            // below it readable.
            assert_eq!(journal.journal.bounds().start, 0);
            assert_eq!(journal.bounds().start, 20);
            cache.clear();
            assert!(journal.journal.try_read_sync(14).is_none());
            journal.prefetch(&[14]).await;
            assert!(journal.journal.try_read_sync(14).is_none());
            journal.prefetch(&[21]).await;
            assert!(journal.try_read_sync(21).is_some());
            journal.destroy().await.unwrap();
        });
    }

    /// An import outside the durable operation range leaves the existing frontier recoverable.
    async fn from_components_rejects_outside_bounds<F: Family + PartialEq>(
        context: Context,
        below: bool,
    ) {
        // Supply valid pins so rejection depends on operation availability.
        let start = Location::new(if below { 15 } else { 21 });
        let source = create_journal_with_ops::<F>(context.child("pins"), "pins", 21).await;
        let pins = source.pinned_nodes_at(start).await.unwrap();
        drop(source);

        // The import falls below a pruned prefix or above the durable end.
        let config = merkle_config("invalid-components");
        let mut raw_config = journal_config("invalid-components");
        raw_config.items_per_blob = if below { NZU64!(8) } else { NZU64!(32) };
        let mut journal = TestJournal::<F>::new(
            context.child("initial"),
            config.clone(),
            raw_config.clone(),
            |_| true,
            ForwardFold,
        )
        .await
        .unwrap();
        for i in 0..20 {
            (journal, _) = journal.append(&create_operation::<F>(i)).await.unwrap();
        }
        journal = journal.sync().await.unwrap();

        // Remove the blob containing the proposed start in the lower-bound case.
        if below {
            (journal, _) = journal.prune(Location::new(16)).await.unwrap();
        }

        // Keep the existing state to verify that rejection does not replace its frontier.
        let root = journal.root(0).unwrap();
        let bounds = journal.bounds();
        let Journal {
            journal: ops,
            frontier,
            hasher,
            ..
        } = journal;
        drop(frontier);

        // Reject the import before writing the supplied frontier.
        assert!(matches!(
            TestJournal::<F>::from_components(
                context.child("invalid"),
                &config,
                ops,
                hasher,
                start,
                pins,
                NZU64!(7),
            )
            .await,
            Err(Error::Merkle(merkle::Error::RangeOutOfBounds(_)))
        ));

        // The original operation range and root must remain recoverable.
        let reopened = TestJournal::<F>::new(
            context.child("reopen"),
            config,
            raw_config,
            |_| true,
            ForwardFold,
        )
        .await
        .unwrap();
        assert_eq!(reopened.bounds(), bounds);
        assert_eq!(reopened.root(0).unwrap(), root);
    }

    #[test]
    fn test_from_components_rejects_below_bounds_mmr() {
        // An import below the durable range must leave the existing state recoverable.
        deterministic::Runner::default()
            .start(|context| from_components_rejects_outside_bounds::<mmr::Family>(context, true));
    }

    #[test]
    fn test_from_components_rejects_below_bounds_mmb() {
        // An import below the durable range must leave the existing state recoverable.
        deterministic::Runner::default()
            .start(|context| from_components_rejects_outside_bounds::<mmb::Family>(context, true));
    }

    #[test]
    fn test_from_components_rejects_above_bounds_mmr() {
        // An import above the durable range must leave the existing state recoverable.
        deterministic::Runner::default()
            .start(|context| from_components_rejects_outside_bounds::<mmr::Family>(context, false));
    }

    #[test]
    fn test_from_components_rejects_above_bounds_mmb() {
        // An import above the durable range must leave the existing state recoverable.
        deterministic::Runner::default()
            .start(|context| from_components_rejects_outside_bounds::<mmb::Family>(context, false));
    }

    /// A prune that stays within the oldest blob raises the boundary and writes no frontier.
    #[test_traced("INFO")]
    fn test_same_blob_prune_does_not_write_frontier() {
        deterministic::Runner::default().start(|context| async move {
            let (recording, writes) = RecordingContext::new(context);
            let cfg = merkle_config("commit-frontier");
            let raw_cfg = journal_config("commit-frontier");
            let mut journal = RecordingTestJournal::<mmr::Family>::new(
                recording,
                cfg,
                raw_cfg,
                |_| true,
                ForwardFold,
            )
            .await
            .unwrap();
            for i in 0..6 {
                (journal, _) = journal.append(&create_operation(i)).await.unwrap();
            }
            journal = journal.commit().await.unwrap();
            writes.clear();
            let (journal, start) = journal.prune(Location::new(5)).await.unwrap();
            assert_eq!(start, Location::new(5));
            assert!(
                writes.snapshot().writes.is_empty(),
                "same-blob pruning must not write frontier metadata"
            );
            drop(journal);
        });
    }

    /// A journal whose boundary is already recorded keeps its frontier when `persist_boundary`
    /// is called after a prune inside a blob. A crash that loses the uncommitted operations then
    /// reopens the journal with its durable ones.
    #[test_traced]
    fn test_persist_boundary_after_in_blob_prune_keeps_frontier() {
        type F = mmr::Family;
        let suffix = "persist-boundary-in-blob";
        let open = move |context: Context| {
            TestJournal::<F>::new(
                context,
                merkle_config(suffix),
                journal_config(suffix),
                |_| true,
                ForwardFold,
            )
        };
        let executor = deterministic::Runner::default();
        let (root, checkpoint) = executor.start_and_recover(move |context| async move {
            // Commit two operations and buffer four more.
            let mut journal = open(context.child("first")).await.unwrap();
            for i in 0..2 {
                (journal, _) = journal.append(&create_operation::<F>(i)).await.unwrap();
            }
            journal = journal.commit().await.unwrap();
            let root = journal.root(0).unwrap();
            for i in 2..6 {
                (journal, _) = journal.append(&create_operation::<F>(i)).await.unwrap();
            }

            // A prune inside the first blob commits nothing and leaves the frontier alone, and
            // so must the call that follows it.
            let (journal, start) = journal.prune(Location::new(4)).await.unwrap();
            assert_eq!(start, Location::new(4));
            let journal = journal.persist_boundary().await.unwrap();
            assert_eq!(journal.frontier.location(), Location::new(0));
            drop(journal);
            root
        });
        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let journal = open(context.child("second")).await.unwrap();
            assert_eq!(journal.bounds(), 0..2);
            assert_eq!(journal.root(0).unwrap(), root);
        });
    }

    /// A journal built by `from_components` over a backing journal whose earlier deletion failed
    /// reports that failure from a prune made before its boundary is recorded, although that
    /// prune changes nothing.
    #[test_traced]
    fn test_prune_before_boundary_is_recorded_reports_failed_deletion() {
        deterministic::Runner::default().start(|context| async move {
            type F = mmr::Family;
            type Ops = ContiguousJournal<ParkedContext, TestOp<F>>;
            let suffix = "prune-before-boundary";
            let (parked, removes) = ParkedContext::new(context.child("first"));
            let mut journal = ParkedJournal::<F, Ops>::new(
                parked.child("source"),
                merkle_config(suffix),
                journal_config(suffix),
                any_op::<F>,
                ForwardFold,
            )
            .await
            .unwrap();
            for i in 0..15 {
                (journal, _) = journal.append(&create_operation::<F>(i)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();
            let start = Location::new(7);
            let pins = journal.pinned_nodes_at(start).await.unwrap();
            let Journal {
                journal: ops,
                frontier,
                hasher,
                ..
            } = journal;
            drop(frontier);

            // The plain backing journal releases its first blob, whose deletion parks.
            let (ops, pruned) = ops.prune(7).await.unwrap();
            assert!(pruned);
            assert!(!removes.is_empty());
            let journal = ParkedJournal::<F, Ops>::from_components(
                parked.child("import"),
                &merkle_config(suffix),
                ops,
                hasher,
                start,
                pins,
                NZU64!(7),
            )
            .await
            .unwrap();

            // Storage refuses the deletion.
            context.storage_fault_config().write().remove_rate = Some(probability!(1.0));
            removes.release(&context).await;
            *context.storage_fault_config().write() = deterministic::FaultConfig::default();
            assert!(matches!(
                journal.wait_for_removals().await,
                Err(Error::Journal(JournalError::Removal(_)))
            ));

            assert!(matches!(
                journal.prune(Location::new(10)).await,
                Err(Error::Journal(JournalError::Removal(_)))
            ));
        });
    }

    /// Check that `journal` starts at `boundary`, rejects reads and proofs before it, and serves
    /// the same proofs and pins at and after it as `unpruned`, a journal of the same operations.
    async fn assert_boundary<F: Family + PartialEq>(
        journal: &TestJournal<F>,
        unpruned: &TestJournal<F>,
        boundary: u64,
    ) {
        let start = Location::new(boundary);
        assert_eq!(journal.bounds().start, boundary);
        assert_eq!(journal.merkle.bounds().start, start);
        assert_eq!(journal.journal.bounds().start, boundary);
        assert_eq!(journal.root(0).unwrap(), unpruned.root(0).unwrap());
        let before = boundary - 1;
        assert!(matches!(
            journal.read(before).await,
            Err(JournalError::ItemPruned(pos)) if pos == before
        ));
        assert!(matches!(
            journal.proof(Location::new(before), NZU64!(1), 0).await,
            Err(Error::Journal(JournalError::ItemPruned(pos))) if pos == before
        ));

        // Proofs at the boundary rebuild their digests from the pins and from the operations at
        // or after it.
        let end = journal.size();
        for size in [start + 1, start + 5, end] {
            if size > end {
                continue;
            }
            assert_eq!(
                journal
                    .historical_proof(size, start, NZU64!(10), 0)
                    .await
                    .unwrap(),
                unpruned
                    .historical_proof(size, start, NZU64!(10), 0)
                    .await
                    .unwrap(),
                "proof at {boundary} of size {size}"
            );
        }
        for location in [start, start + 1, end] {
            if location > end {
                continue;
            }
            assert_eq!(
                journal.pinned_nodes_at(location).await.unwrap(),
                unpruned.pinned_nodes_at(location).await.unwrap(),
                "pins at {location} above {boundary}"
            );
        }
    }

    /// A prune raises the boundary in memory to the requested location, and proofs and pins there
    /// never read the operations before it. The frontier moves only when a blob is released, to
    /// the retained start, and a reopened journal starts at the frontier.
    async fn prune_raises_boundary_in_memory<F: Family + PartialEq>(
        context: Context,
        resident_height: ResidentHeight,
    ) {
        let suffix = format!("exact-raise-{}", resident_height.get());
        let unpruned_suffix = format!("{suffix}-unpruned");
        let open = |label: &'static str, suffix: &str| {
            let mut merkle_cfg = merkle_config(suffix);
            merkle_cfg.resident_height = resident_height;
            TestJournal::<F>::new(
                context.child(label),
                merkle_cfg,
                journal_config(suffix),
                |_| true,
                ForwardFold,
            )
        };
        let mut journal = open("first", &suffix).await.unwrap();
        let mut unpruned = open("unpruned", &unpruned_suffix).await.unwrap();
        for i in 0..100 {
            let op = create_operation::<F>(i);
            (journal, _) = journal.append(&op).await.unwrap();
            (unpruned, _) = unpruned.append(&op).await.unwrap();
        }
        journal = journal.sync().await.unwrap();
        unpruned = unpruned.sync().await.unwrap();

        // Each blob holds 7 operations. A prune inside the oldest blob leaves the frontier where
        // it was. A prune that releases blobs moves it to the start of the oldest blob left.
        for (request, frontier) in [(3, 0), (45, 42), (47, 42), (60, 56)] {
            let boundary;
            (journal, boundary) = journal.prune(Location::new(request)).await.unwrap();
            assert_eq!(boundary, Location::new(request));
            assert_eq!(journal.frontier.boundary().0, Location::new(frontier));
            assert_eq!(journal.retained_start(), Location::new(frontier));
            assert_boundary(&journal, &unpruned, request).await;

            // A prune to an earlier location changes nothing.
            let unchanged;
            (journal, unchanged) = journal.prune(Location::new(request - 1)).await.unwrap();
            assert_eq!(unchanged, Location::new(request));
            assert_eq!(journal.frontier.boundary().0, Location::new(frontier));
        }

        // A reopened journal starts at the frontier and reads the operations a prune inside the
        // blob had hidden.
        drop(journal.sync().await.unwrap());
        let journal = open("second", &suffix).await.unwrap();
        assert_boundary(&journal, &unpruned, 56).await;

        // A prune past the end stops there, and a reopened journal still starts at the frontier.
        let (journal, boundary) = journal.prune(Location::new(200)).await.unwrap();
        assert_eq!(boundary, Location::new(100));
        assert_eq!(journal.bounds(), 100..100);
        assert_eq!(journal.merkle.bounds().start, Location::new(100));
        assert_eq!(journal.frontier.boundary().0, Location::new(98));
        assert_eq!(journal.root(0).unwrap(), unpruned.root(0).unwrap());
        drop(journal.sync().await.unwrap());
        let journal = open("third", &suffix).await.unwrap();
        assert_boundary(&journal, &unpruned, 98).await;
        journal.destroy().await.unwrap();
        unpruned.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_prune_raises_boundary_in_memory_mmr() {
        for resident_height in [ResidentHeight::default(), low_resident_height()] {
            deterministic::Runner::default().start(|context| {
                prune_raises_boundary_in_memory::<mmr::Family>(context, resident_height)
            });
        }
    }

    #[test_traced("INFO")]
    fn test_prune_raises_boundary_in_memory_mmb() {
        for resident_height in [ResidentHeight::default(), low_resident_height()] {
            deterministic::Runner::default().start(|context| {
                prune_raises_boundary_in_memory::<mmb::Family>(context, resident_height)
            });
        }
    }

    /// A prune inside a blob and a later prune to the next blob's start each leave the Merkle
    /// structure pinning only the nodes its new boundary and its tip need.
    async fn prune_replaces_pins<F: Family + PartialEq>(context: Context) {
        // Fill three operation blobs of 7 with 20 operations and a commit.
        let mut journal = create_journal_with_ops::<F>(context, "prune_replaces_pins", 20).await;
        (journal, _) = journal
            .append(&TestOp::<F>::Commit(None, Location::<F>::new(20)))
            .await
            .unwrap();
        journal = journal.sync().await.unwrap();

        // Pruning to 3 raises the boundary inside the first blob. Pruning to 7 releases that blob.
        // Neither keeps a node pinned only for an earlier boundary.
        for request in [3, 7] {
            let boundary;
            (journal, boundary) = journal.prune(Location::<F>::new(request)).await.unwrap();
            assert_eq!(boundary, Location::<F>::new(request));
            let expected: BTreeSet<_> = F::nodes_to_pin(boundary)
                .chain(F::nodes_to_pin(journal.merkle.leaves()))
                .collect();
            let pinned: BTreeSet<_> = journal.merkle.mem().pinned_nodes().into_keys().collect();
            assert_eq!(pinned, expected, "pins after pruning to {request}");
        }
        journal.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_prune_replaces_pins_mmr() {
        deterministic::Runner::default().start(prune_replaces_pins::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_prune_replaces_pins_mmb() {
        deterministic::Runner::default().start(prune_replaces_pins::<mmb::Family>);
    }

    /// Verify that pruning an empty journal returns the boundary.
    async fn test_prune_empty_journal_inner<F: Family + PartialEq>(context: Context) {
        let journal = create_empty_journal::<F>(context, "prune_empty").await;

        let (_, boundary) = journal.prune(Location::<F>::new(0)).await.unwrap();

        assert_eq!(boundary, Location::<F>::new(0));
    }

    #[test_traced("INFO")]
    fn test_prune_empty_journal_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_prune_empty_journal_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_prune_empty_journal_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_prune_empty_journal_inner::<mmb::Family>);
    }

    /// Verify that pruning to a specific location works correctly.
    async fn test_prune_to_location_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_journal_with_ops::<F>(context, "prune_to", 100).await;

        // Add commit at position 50
        (journal, _) = journal
            .append(&TestOp::<F>::Commit(None, Location::<F>::new(50)))
            .await
            .unwrap();
        journal = journal.sync().await.unwrap();

        let (_, boundary) = journal.prune(Location::<F>::new(50)).await.unwrap();

        // The boundary is the requested location.
        assert_eq!(boundary, Location::<F>::new(50));
    }

    #[test_traced("INFO")]
    fn test_prune_to_location_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_prune_to_location_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_prune_to_location_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_prune_to_location_inner::<mmb::Family>);
    }

    /// Verify that prune() returns the boundary it set.
    async fn test_prune_returns_actual_boundary_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_journal_with_ops::<F>(context, "prune_boundary", 100).await;

        (journal, _) = journal
            .append(&TestOp::<F>::Commit(None, Location::<F>::new(50)))
            .await
            .unwrap();
        journal = journal.sync().await.unwrap();

        let requested = Location::<F>::new(50);
        let (journal, actual) = journal.prune(requested).await.unwrap();

        // The boundary is the requested position and starts the readable range.
        let bounds = journal.bounds();
        assert!(!bounds.is_empty());
        assert_eq!(actual, requested);
        assert_eq!(actual, bounds.start);
    }

    #[test_traced("INFO")]
    fn test_prune_returns_actual_boundary_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_prune_returns_actual_boundary_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_prune_returns_actual_boundary_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_prune_returns_actual_boundary_inner::<mmb::Family>);
    }

    /// Verify that pruning doesn't change the operation count.
    async fn test_prune_preserves_operation_count_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_journal_with_ops::<F>(context, "prune_count", 100).await;

        (journal, _) = journal
            .append(&TestOp::<F>::Commit(None, Location::<F>::new(50)))
            .await
            .unwrap();
        journal = journal.sync().await.unwrap();

        let count_before = journal.size();
        let (journal, _) = journal.prune(Location::<F>::new(50)).await.unwrap();
        let count_after = journal.size();

        assert_eq!(count_before, count_after);
    }

    #[test_traced("INFO")]
    fn test_prune_preserves_operation_count_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_prune_preserves_operation_count_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_prune_preserves_operation_count_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_prune_preserves_operation_count_inner::<mmb::Family>);
    }

    /// Verify bounds() for empty journal, no pruning, and after pruning.
    async fn test_bounds_empty_and_pruned_inner<F: Family + PartialEq>(context: Context) {
        // Test empty journal
        let journal = create_empty_journal::<F>(context.child("empty"), "oldest").await;
        assert!(journal.bounds().is_empty());
        journal.destroy().await.unwrap();

        // Test no pruning
        let journal = create_journal_with_ops::<F>(context.child("no_prune"), "oldest", 100).await;
        let bounds = journal.bounds();
        assert!(!bounds.is_empty());
        assert_eq!(bounds.start, 0);
        journal.destroy().await.unwrap();

        // Test after pruning
        let mut journal =
            create_journal_with_ops::<F>(context.child("pruned"), "oldest", 100).await;
        (journal, _) = journal
            .append(&TestOp::<F>::Commit(None, Location::<F>::new(50)))
            .await
            .unwrap();
        journal = journal.sync().await.unwrap();

        let (journal, pruned_boundary) = journal.prune(Location::<F>::new(50)).await.unwrap();

        // The boundary is the requested location and starts the readable range.
        let bounds = journal.bounds();
        assert!(!bounds.is_empty());
        assert_eq!(bounds.start, pruned_boundary);
        assert_eq!(pruned_boundary, Location::<F>::new(50));
        journal.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_bounds_empty_and_pruned_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_bounds_empty_and_pruned_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_bounds_empty_and_pruned_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_bounds_empty_and_pruned_inner::<mmb::Family>);
    }

    /// Verify bounds().start for empty journal, no pruning, and after pruning.
    async fn test_bounds_start_after_prune_inner<F: Family + PartialEq>(context: Context) {
        // Test empty journal
        let journal = create_empty_journal::<F>(context.child("empty"), "boundary").await;
        assert_eq!(journal.bounds().start, 0);

        // Test no pruning
        drop(journal);
        let journal =
            create_journal_with_ops::<F>(context.child("no_prune"), "boundary", 100).await;
        assert_eq!(journal.bounds().start, 0);

        // Test after pruning
        drop(journal);
        let mut journal =
            create_journal_with_ops::<F>(context.child("pruned"), "boundary", 100).await;
        (journal, _) = journal
            .append(&TestOp::<F>::Commit(None, Location::<F>::new(50)))
            .await
            .unwrap();
        journal = journal.sync().await.unwrap();

        let (journal, pruned_boundary) = journal.prune(Location::<F>::new(50)).await.unwrap();

        assert_eq!(journal.bounds().start, pruned_boundary);
    }

    #[test_traced("INFO")]
    fn test_bounds_start_after_prune_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_bounds_start_after_prune_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_bounds_start_after_prune_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_bounds_start_after_prune_inner::<mmb::Family>);
    }

    /// Verify that Merkle prunes to the requested location with the journal, and that a reopen
    /// starts both at the frontier.
    async fn test_mmr_prunes_to_journal_boundary_inner<F: Family + PartialEq>(context: Context) {
        let mut journal =
            create_journal_with_ops::<F>(context.child("ops"), "mmr_boundary", 50).await;

        (journal, _) = journal
            .append(&TestOp::<F>::Commit(None, Location::<F>::new(25)))
            .await
            .unwrap();
        journal = journal.sync().await.unwrap();

        let (journal, pruned_boundary) = journal.prune(Location::<F>::new(25)).await.unwrap();

        // Verify Merkle and journal remain in sync
        let bounds = journal.bounds();
        assert!(!bounds.is_empty());
        assert_eq!(pruned_boundary, bounds.start);
        assert_eq!(pruned_boundary, journal.merkle.bounds().start);

        // The boundary is the requested location.
        assert_eq!(pruned_boundary, Location::<F>::new(25));

        // Verify operation count is unchanged
        assert_eq!(journal.size(), 51);

        // A reopen starts the journal and the Merkle structure at 21, where the oldest retained
        // operation blob starts.
        drop(journal.sync().await.unwrap());
        let journal = create_empty_journal::<F>(context.child("reopen"), "mmr_boundary").await;
        assert_eq!(journal.bounds().start, 21);
        assert_eq!(journal.merkle.bounds().start, Location::<F>::new(21));
        journal.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_mmr_prunes_to_journal_boundary_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_mmr_prunes_to_journal_boundary_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_mmr_prunes_to_journal_boundary_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_mmr_prunes_to_journal_boundary_inner::<mmb::Family>);
    }

    /// Verify proof() for multiple operations.
    async fn test_proof_multiple_operations_inner<F: Family + PartialEq>(context: Context) {
        let journal = create_journal_with_ops::<F>(context, "proof_multi", 50).await;

        let (proof, ops) = journal
            .proof(Location::<F>::new(0), NZU64!(50), 0)
            .await
            .unwrap();

        assert_eq!(ops.len(), 50);
        for (i, op) in ops.iter().enumerate() {
            assert_eq!(*op, create_operation::<F>(i as u8));
        }

        // Verify the proof is valid
        let hasher = StandardHasher::new(ForwardFold);
        let root = journal_root(&journal);
        assert!(verify_proof(
            &proof,
            &hasher,
            Location::<F>::new(0),
            &ops,
            &root
        ));
    }

    #[test_traced("INFO")]
    fn test_proof_multiple_operations_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_proof_multiple_operations_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_proof_multiple_operations_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_proof_multiple_operations_inner::<mmb::Family>);
    }

    /// Verify that historical_proof() respects the max_ops limit.
    async fn test_historical_proof_limited_by_max_ops_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let journal = create_journal_with_ops::<F>(context, "proof_limit", 50).await;

        let size = journal.size();
        let (proof, ops) = journal
            .historical_proof(size, Location::<F>::new(0), NZU64!(20), 0)
            .await
            .unwrap();

        // Should return only 20 operations despite 50 being available
        assert_eq!(ops.len(), 20);
        for (i, op) in ops.iter().enumerate() {
            assert_eq!(*op, create_operation::<F>(i as u8));
        }

        // Verify the proof is valid
        let hasher = StandardHasher::new(ForwardFold);
        let root = journal_root(&journal);
        assert!(verify_proof(
            &proof,
            &hasher,
            Location::<F>::new(0),
            &ops,
            &root
        ));
    }

    #[test_traced("INFO")]
    fn test_historical_proof_limited_by_max_ops_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_historical_proof_limited_by_max_ops_inner::<mmr::Family>(context)
        });
    }

    #[test_traced("INFO")]
    fn test_historical_proof_limited_by_max_ops_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_historical_proof_limited_by_max_ops_inner::<mmb::Family>(context)
        });
    }

    /// Verify historical_proof() at the end of the journal.
    async fn test_historical_proof_at_end_of_journal_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let journal = create_journal_with_ops::<F>(context, "proof_end", 50).await;

        let size = journal.size();
        // Request proof starting near the end
        let (proof, ops) = journal
            .historical_proof(size, Location::<F>::new(40), NZU64!(20), 0)
            .await
            .unwrap();

        // Should return only 10 operations (positions 40-49)
        assert_eq!(ops.len(), 10);
        for (i, op) in ops.iter().enumerate() {
            assert_eq!(*op, create_operation::<F>((40 + i) as u8));
        }

        // Verify the proof is valid
        let hasher = StandardHasher::new(ForwardFold);
        let root = journal_root(&journal);
        assert!(verify_proof(
            &proof,
            &hasher,
            Location::<F>::new(40),
            &ops,
            &root
        ));
    }

    #[test_traced("INFO")]
    fn test_historical_proof_at_end_of_journal_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_historical_proof_at_end_of_journal_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_historical_proof_at_end_of_journal_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_historical_proof_at_end_of_journal_inner::<mmb::Family>);
    }

    /// Verify that historical_proof() returns an error for invalid size.
    async fn test_historical_proof_out_of_range_returns_error_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let journal = create_journal_with_ops::<F>(context, "proof_oob", 5).await;

        // Request proof with size > actual journal size
        let result = journal
            .historical_proof(Location::<F>::new(10), Location::<F>::new(0), NZU64!(1), 0)
            .await;

        assert!(matches!(
            result,
            Err(Error::Merkle(merkle::Error::RangeOutOfBounds(_)))
        ));
    }

    #[test_traced("INFO")]
    fn test_historical_proof_out_of_range_returns_error_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_historical_proof_out_of_range_returns_error_inner::<mmr::Family>(context)
        });
    }

    #[test_traced("INFO")]
    fn test_historical_proof_out_of_range_returns_error_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_historical_proof_out_of_range_returns_error_inner::<mmb::Family>(context)
        });
    }

    /// Verify that historical_proof() returns an error when start_loc >= size.
    async fn test_historical_proof_start_too_large_returns_error_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let journal = create_journal_with_ops::<F>(context, "proof_start_oob", 5).await;

        let size = journal.size();
        // Request proof starting at size (should fail)
        let result = journal.historical_proof(size, size, NZU64!(1), 0).await;

        assert!(matches!(
            result,
            Err(Error::Merkle(merkle::Error::RangeOutOfBounds(_)))
        ));
    }

    #[test_traced("INFO")]
    fn test_historical_proof_start_too_large_returns_error_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_historical_proof_start_too_large_returns_error_inner::<mmr::Family>(context)
        });
    }

    #[test_traced("INFO")]
    fn test_historical_proof_start_too_large_returns_error_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_historical_proof_start_too_large_returns_error_inner::<mmb::Family>(context)
        });
    }

    /// Verify historical_proof() for a truly historical state (before more operations added).
    async fn test_historical_proof_truly_historical_inner<F: Family + PartialEq>(context: Context) {
        // Create journal with initial operations
        let mut journal = create_journal_with_ops::<F>(context, "proof_historical", 50).await;

        // Capture root at historical state
        let hasher = StandardHasher::new(ForwardFold);
        let historical_root = journal_root(&journal);
        let historical_size = journal.size();

        // Add more operations after the historical state
        for i in 50..100 {
            (journal, _) = journal
                .append(&create_operation::<F>(i as u8))
                .await
                .unwrap();
        }
        let journal = journal.sync().await.unwrap();

        // Generate proof for the historical state
        let (proof, ops) = journal
            .historical_proof(historical_size, Location::<F>::new(0), NZU64!(50), 0)
            .await
            .unwrap();

        // Verify operations match expected historical operations
        assert_eq!(ops.len(), 50);
        for (i, op) in ops.iter().enumerate() {
            assert_eq!(*op, create_operation::<F>(i as u8));
        }

        // Verify the proof is valid against the historical root
        assert!(verify_proof(
            &proof,
            &hasher,
            Location::<F>::new(0),
            &ops,
            &historical_root
        ));
    }

    #[test_traced("INFO")]
    fn test_historical_proof_truly_historical_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_historical_proof_truly_historical_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_historical_proof_truly_historical_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_historical_proof_truly_historical_inner::<mmb::Family>);
    }

    /// Verify that historical_proof() returns an error when start_loc is pruned.
    async fn test_historical_proof_pruned_location_returns_error_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let mut journal = create_journal_with_ops::<F>(context, "proof_pruned", 50).await;

        (journal, _) = journal
            .append(&TestOp::<F>::Commit(None, Location::<F>::new(25)))
            .await
            .unwrap();
        journal = journal.sync().await.unwrap();
        let pruned_boundary;
        (journal, pruned_boundary) = journal.prune(Location::<F>::new(25)).await.unwrap();

        // Try to get proof starting at a location before the pruned boundary
        let size = journal.size();
        let start_loc = Location::<F>::new(0);
        if start_loc < pruned_boundary {
            let result = journal
                .historical_proof(size, start_loc, NZU64!(1), 0)
                .await;

            // Should fail when trying to read pruned operations
            assert!(result.is_err());
        }
    }

    #[test_traced("INFO")]
    fn test_historical_proof_pruned_location_returns_error_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_historical_proof_pruned_location_returns_error_inner::<mmr::Family>(context)
        });
    }

    #[test_traced("INFO")]
    fn test_historical_proof_pruned_location_returns_error_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(|context| {
            test_historical_proof_pruned_location_returns_error_inner::<mmb::Family>(context)
        });
    }

    /// Verify replay() with empty journal and multiple operations.
    async fn test_replay_operations_inner<F: Family + PartialEq>(context: Context) {
        // Test empty journal
        {
            let journal = create_empty_journal::<F>(context.child("empty"), "replay").await;
            let stream = replay_items(
                &journal,
                0..journal.bounds().end,
                NZUsize!(10),
                ReadOptions::default(),
            )
            .await
            .unwrap();
            futures::pin_mut!(stream);
            assert!(stream.next().await.is_none());
        }

        // Test replaying all operations
        let journal = create_journal_with_ops::<F>(context.child("with_ops"), "replay", 50).await;
        let stream = replay_items(
            &journal,
            0..journal.bounds().end,
            NZUsize!(100),
            ReadOptions::default(),
        )
        .await
        .unwrap();
        futures::pin_mut!(stream);

        for i in 0..50 {
            let (pos, op) = stream.next().await.unwrap().unwrap();
            assert_eq!(pos, i);
            assert_eq!(op, create_operation::<F>(i as u8));
        }

        assert!(stream.next().await.is_none());
    }

    #[test_traced("INFO")]
    fn test_replay_operations_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_replay_operations_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_replay_operations_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_replay_operations_inner::<mmb::Family>);
    }

    #[test_traced("INFO")]
    fn test_replay_propagates_read_options_to_backing_journal() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let merkle_cfg = merkle_config("replay-options");
            let journal_cfg = journal_config("replay-options");
            let page_cache = journal_cfg.page_cache.clone();
            let mut journal = RecordingTestJournal::<mmr::Family>::new(
                context,
                merkle_cfg,
                journal_cfg,
                |op| op.is_commit(),
                ForwardFold,
            )
            .await
            .unwrap();

            for i in 0..8 {
                let operation = create_operation::<mmr::Family>(i);
                (journal, _) = journal.append(&operation).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            // Evict cached pages so the first replay item requires a backing read through the
            // authenticated wrapper.
            page_cache.clear();
            let stream = replay_items(
                &journal,
                0..journal.bounds().end,
                NZUsize!(100),
                ReadOptions::DONT_CACHE,
            )
            .await
            .unwrap();
            recordings.clear();
            futures::pin_mut!(stream);
            let (position, operation) = stream.next().await.unwrap().unwrap();
            assert_eq!(position, 0);
            assert_eq!(operation, create_operation::<mmr::Family>(0));

            // The authenticated wrapper forwards DONT_CACHE unchanged to the backing journal.
            let reads = recordings.snapshot().reads;
            assert!(!reads.is_empty());
            assert!(
                reads
                    .iter()
                    .all(|options| *options == ReadOptions::DONT_CACHE)
            );
        });
    }

    /// Verify replay() starting from a middle location.
    async fn test_replay_from_middle_inner<F: Family + PartialEq>(context: Context) {
        let journal = create_journal_with_ops::<F>(context, "replay_middle", 50).await;
        let stream = replay_items(
            &journal,
            25..journal.bounds().end,
            NZUsize!(100),
            ReadOptions::default(),
        )
        .await
        .unwrap();
        futures::pin_mut!(stream);

        let mut count = 0;
        while let Some(result) = stream.next().await {
            let (pos, op) = result.unwrap();
            assert_eq!(pos, 25 + count);
            assert_eq!(op, create_operation::<F>((25 + count) as u8));
            count += 1;
        }

        // Should have replayed positions 25-49 (25 operations)
        assert_eq!(count, 25);
    }

    #[test_traced("INFO")]
    fn test_replay_from_middle_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_replay_from_middle_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_replay_from_middle_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_replay_from_middle_inner::<mmb::Family>);
    }

    /// Verify the speculative batch API: fork two batches, verify independent roots, apply one.
    async fn test_speculative_batch_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_journal_with_ops::<F>(context, "speculative_batch", 10).await;
        let original_root = journal_root(&journal);

        // Fork two independent speculative batches.
        let b1 = journal.new_batch();
        let b2 = journal.new_batch();

        // Add different items to each batch.
        let op_a = create_operation::<F>(100);
        let op_b = create_operation::<F>(200);
        let b1 = b1.add(op_a.clone());
        let b2 = b2.add(op_b);

        // Merkleize and verify independent roots.
        let m1 = b1.merkleize(journal.merkle.mem());
        let m2 = b2.merkleize(journal.merkle.mem());
        assert_ne!(batch_root(&journal, &m1), batch_root(&journal, &m2));
        assert_ne!(batch_root(&journal, &m1), original_root);
        assert_ne!(batch_root(&journal, &m2), original_root);

        // Journal root should be unchanged (batches are speculative).
        assert_eq!(journal_root(&journal), original_root);

        // Apply batch 1.
        let expected_root = batch_root(&journal, &m1);
        journal = journal.apply_batch(&m1).await.unwrap();

        // Journal should now match the applied batch's root.
        assert_eq!(journal_root(&journal), expected_root);
        assert_eq!(*journal.size(), 11);
    }

    #[test_traced("INFO")]
    fn test_speculative_batch_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_speculative_batch_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_speculative_batch_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_speculative_batch_inner::<mmb::Family>);
    }

    /// Verify stacking: create batch A, merkleize, create batch B from merkleized A,
    /// merkleize, and apply. Verify root and items.
    async fn test_speculative_batch_stacking_inner<F: Family + PartialEq>(context: Context) {
        // Seed the journal with history shared by both batches.
        let mut journal = create_journal_with_ops::<F>(context, "batch_stacking", 10).await;

        let op_a = create_operation::<F>(100);
        let op_b = create_operation::<F>(200);

        // Build a child batch whose root includes its parent operation.
        let (merkleized_a, merkleized_b) = {
            let batch_a = journal.new_batch().add(op_a.clone());
            let merkleized_a = batch_a.merkleize(journal.merkle.mem());

            let batch_b = merkleized_a.new_batch::<Sha256>().add(op_b.clone());
            let merkleized_b = batch_b.merkleize(journal.merkle.mem());
            (merkleized_a, merkleized_b)
        };

        // Applying the child must leave its parent proof valid at the parent root.
        let expected_root = batch_root(&journal, &merkleized_b);
        journal = journal.apply_batch(&merkleized_b).await.unwrap();
        let proof = journal.speculative_proof(&merkleized_a, 0).unwrap();
        assert!(verify_proof(
            &proof,
            &journal.hasher,
            Location::new(10),
            core::slice::from_ref(&op_a),
            &batch_root(&journal, &merkleized_a),
        ));
        drop(merkleized_a);

        // The child retains its proof and pins after the separate parent handle is dropped.
        let proof = journal.speculative_proof(&merkleized_b, 0).unwrap();
        assert!(verify_proof(
            &proof,
            &journal.hasher,
            Location::new(11),
            core::slice::from_ref(&op_b),
            &expected_root,
        ));
        assert_eq!(
            journal.speculative_pinned_nodes(&merkleized_b).unwrap(),
            journal.pinned_nodes_at(Location::new(11)).await.unwrap(),
        );

        // The applied chain must publish both operations under the child root.
        assert_eq!(journal_root(&journal), expected_root);
        assert_eq!(*journal.size(), 12);

        // Verify both items were appended correctly.
        let read_a = journal.read(*Location::<F>::new(10)).await.unwrap();
        assert_eq!(read_a, op_a);
        let read_b = journal.read(*Location::<F>::new(11)).await.unwrap();
        assert_eq!(read_b, op_b);
    }

    #[test_traced("INFO")]
    fn test_speculative_batch_stacking_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_speculative_batch_stacking_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_speculative_batch_stacking_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_speculative_batch_stacking_inner::<mmb::Family>);
    }

    /// Verify sequential batch application: apply batch A, then build and apply batch B
    /// from the committed state. Verify root and items.
    async fn test_speculative_batch_sequential_inner<F: Family + PartialEq>(context: Context) {
        // Seed the common history for two successive batch applications.
        let mut journal = create_journal_with_ops::<F>(context, "batch_sequential", 10).await;

        let op_a = create_operation::<F>(100);
        let op_b = create_operation::<F>(200);

        // Publish the first batch before constructing the next one.
        let batch_a = journal.new_batch().add(op_a.clone());
        let merkleized_a = batch_a.merkleize(journal.merkle.mem());
        journal = journal.apply_batch(&merkleized_a).await.unwrap();
        assert_eq!(*journal.size(), 11);

        // Build the second batch from the journal containing the first batch.
        let batch_b = journal.new_batch().add(op_b.clone());
        let merkleized_b = batch_b.merkleize(journal.merkle.mem());
        let expected_root = batch_root(&journal, &merkleized_b);
        journal = journal.apply_batch(&merkleized_b).await.unwrap();

        assert_eq!(journal_root(&journal), expected_root);
        assert_eq!(*journal.size(), 12);

        // The first batch proof must still verify at its own root after the second is applied.
        let proof = journal.speculative_proof(&merkleized_a, 0).unwrap();
        assert!(verify_proof(
            &proof,
            &journal.hasher,
            Location::new(10),
            core::slice::from_ref(&op_a),
            &batch_root(&journal, &merkleized_a),
        ));

        // Verify both items were appended correctly.
        let read_a = journal.read(*Location::<F>::new(10)).await.unwrap();
        assert_eq!(read_a, op_a);
        let read_b = journal.read(*Location::<F>::new(11)).await.unwrap();
        assert_eq!(read_b, op_b);
    }

    #[test_traced("INFO")]
    fn test_speculative_batch_sequential_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_speculative_batch_sequential_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_speculative_batch_sequential_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_speculative_batch_sequential_inner::<mmb::Family>);
    }

    async fn test_stale_batch_sibling_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_empty_journal::<F>(context.child("open"), "stale-sibling").await;
        let op_a = create_operation::<F>(1);
        let op_b = create_operation::<F>(2);

        // Create two batches from the same base.
        let batch_a = journal.new_batch().add(op_a.clone());
        let merkleized_a = batch_a.merkleize(journal.merkle.mem());
        let batch_b = journal.new_batch().add(op_b);
        let merkleized_b = batch_b.merkleize(journal.merkle.mem());

        // Apply A, then commit and sync so the recovered state below includes it (reopen
        // selects the last commit operation during initialization).
        journal = journal.apply_batch(&merkleized_a).await.unwrap();
        let commit_op = TestOp::<F>::Commit(None, Location::<F>::new(0));
        (journal, _) = journal.append(&commit_op).await.unwrap();
        journal = journal.sync().await.unwrap();
        let root_a = journal_root(&journal);
        let size_a = journal.size();
        let (_, ops) = journal
            .proof(Location::<F>::new(0), NZU64!(1), 0)
            .await
            .unwrap();
        assert_eq!(ops, vec![op_a.clone()]);

        // Applying B must fail (stale).
        let result = journal.apply_batch(&merkleized_b).await;
        assert!(
            matches!(
                result,
                Err(super::Error::Merkle(merkle::Error::StaleBatch { .. }))
            ),
            "expected StaleBatch, got {result:?}"
        );

        // The eager reject mutated nothing: reopening recovers exactly A's state.
        let journal = create_empty_journal::<F>(context.child("reopen"), "stale-sibling").await;
        assert_eq!(journal_root(&journal), root_a);
        assert_eq!(journal.size(), size_a);
        let (_, ops) = journal
            .proof(Location::<F>::new(0), NZU64!(1), 0)
            .await
            .unwrap();
        assert_eq!(ops, vec![op_a]);
        journal.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_stale_batch_sibling_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_stale_batch_sibling_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_stale_batch_sibling_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_stale_batch_sibling_inner::<mmb::Family>);
    }

    async fn test_stale_batch_chained_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_journal_with_ops::<F>(context, "stale-chained", 5).await;

        // Parent batch, then fork two children.
        let parent_batch = journal.new_batch().add(create_operation::<F>(10));
        let parent = parent_batch.merkleize(journal.merkle.mem());
        let batch_a = parent.new_batch::<Sha256>().add(create_operation::<F>(20));
        let child_a = batch_a.merkleize(journal.merkle.mem());
        let batch_b = parent.new_batch::<Sha256>().add(create_operation::<F>(30));
        let child_b = batch_b.merkleize(journal.merkle.mem());

        // Apply child_a, then child_b should be stale.
        journal = journal.apply_batch(&child_a).await.unwrap();
        let result = journal.apply_batch(&child_b).await;
        drop(parent);
        assert!(
            matches!(
                result,
                Err(super::Error::Merkle(merkle::Error::StaleBatch { .. }))
            ),
            "expected StaleBatch for sibling, got {result:?}"
        );
    }

    #[test_traced("INFO")]
    fn test_stale_batch_chained_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_stale_batch_chained_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_stale_batch_chained_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_stale_batch_chained_inner::<mmb::Family>);
    }

    async fn test_stale_batch_parent_before_child_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_empty_journal::<F>(context, "stale-parent-first").await;

        // Create parent, then child.
        let parent_batch = journal.new_batch().add(create_operation::<F>(1));
        let parent = parent_batch.merkleize(journal.merkle.mem());
        let child_batch = parent.new_batch::<Sha256>().add(create_operation::<F>(2));
        let child = child_batch.merkleize(journal.merkle.mem());

        let expected_root = batch_root(&journal, &child);

        // Apply parent, then child (sequential commit).
        journal = journal.apply_batch(&parent).await.unwrap();
        journal = journal.apply_batch(&child).await.unwrap();

        assert_eq!(journal_root(&journal), expected_root);
        assert_eq!(*journal.size(), 2);
    }

    /// A retained child of one fork must be rejected without writing to storage once a sibling of
    /// its parent has been applied, and reopening must recover the sibling's state.
    async fn test_stale_batch_interior_fork_inner<F: Family + PartialEq>(context: Context) {
        // Record storage writes so the test can show that a rejected batch wrote nothing.
        let (storage, recordings) = RecordingContext::new(context.child("open"));
        let merkle_cfg = merkle_config("stale-interior");
        let journal_cfg = journal_config("stale-interior");
        let mut journal = RecordingTestJournal::<F>::new(
            storage,
            merkle_cfg,
            journal_cfg,
            |op| op.is_commit(),
            ForwardFold,
        )
        .await
        .unwrap();
        for i in 0..4 {
            (journal, _) = journal.append(&create_operation::<F>(i)).await.unwrap();
        }
        let commit_op = TestOp::<F>::Commit(None, Location::<F>::new(0));

        // Retain the chain A -> B, then apply a sibling of A with the same length.
        let batch_a = journal
            .new_batch()
            .add(create_operation::<F>(10))
            .add(commit_op.clone());
        let a = batch_a.merkleize(journal.merkle.mem());
        let batch_b = a.new_batch::<Sha256>().add(create_operation::<F>(20));
        let b = batch_b.merkleize(journal.merkle.mem());
        let op_sibling = create_operation::<F>(30);
        let batch_sibling = journal.new_batch().add(op_sibling.clone()).add(commit_op);
        let sibling = batch_sibling.merkleize(journal.merkle.mem());
        journal = journal.apply_batch(&sibling).await.unwrap();
        journal = journal.sync().await.unwrap();
        let root = journal.root(0).unwrap();
        let size = journal.size();
        recordings.clear();

        // The journal's size lies inside B's chain, but the sibling, not A, produced that state.
        // Applying B must fail before writing anything, so items and root stay in sync.
        let result = journal.apply_batch(&b).await;
        assert!(
            matches!(
                result,
                Err(super::Error::Merkle(merkle::Error::StaleBatch { .. }))
            ),
            "applying B must fail with StaleBatch, got {result:?}"
        );
        assert!(
            recordings.snapshot().writes.is_empty(),
            "a rejected batch must not write to storage"
        );

        // Reopening recovers exactly the sibling's state.
        let journal = create_empty_journal::<F>(context.child("reopen"), "stale-interior").await;
        assert_eq!(journal_root(&journal), root);
        assert_eq!(journal.size(), size);
        let (_, ops) = journal
            .proof(Location::<F>::new(4), NZU64!(1), 0)
            .await
            .unwrap();
        assert_eq!(ops, vec![op_sibling]);
        journal.destroy().await.unwrap();
    }

    /// Applying an empty child after its parent must succeed and leave the journal unchanged.
    async fn test_apply_batch_empty_child_after_parent_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let mut journal = create_journal_with_ops::<F>(context, "empty-child", 4).await;
        let parent = journal
            .new_batch()
            .add(create_operation::<F>(10))
            .merkleize(journal.merkle.mem());
        let child = parent.new_batch::<Sha256>().merkleize(journal.merkle.mem());
        journal = journal.apply_batch(&parent).await.unwrap();
        let root = journal_root(&journal);
        let size = journal.size();

        // The journal is already at the empty child's tip, so applying it changes nothing.
        journal = journal.apply_batch(&child).await.unwrap();
        assert_eq!(journal_root(&journal), root);
        assert_eq!(journal.size(), size);
        journal.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_apply_batch_empty_child_after_parent_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_empty_child_after_parent_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_apply_batch_empty_child_after_parent_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_empty_child_after_parent_inner::<mmb::Family>);
    }

    /// A descendant must be rejected with `AncestorDropped` when an ancestor's journal batch was
    /// dropped before the descendant was merkleized, even though its Merkle batch was retained.
    async fn test_apply_batch_rejects_dropped_journal_ancestor_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let mut journal =
            create_journal_with_ops::<F>(context.child("open"), "dropped-items", 4).await;
        let commit_op = TestOp::<F>::Commit(None, Location::<F>::new(0));
        let seed = journal
            .new_batch()
            .add(create_operation::<F>(5))
            .add(commit_op.clone())
            .merkleize(journal.merkle.mem());
        journal = journal.apply_batch(&seed).await.unwrap();
        journal = journal.sync().await.unwrap();
        let root = journal_root(&journal);
        let size = journal.size();

        // In the chain A -> B -> C, A's Merkle batch outlives its journal batch, so C retains
        // A's Merkle data but not A's items.
        let a = journal
            .new_batch()
            .add(create_operation::<F>(10))
            .merkleize(journal.merkle.mem());
        let b = a
            .new_batch::<Sha256>()
            .add(create_operation::<F>(20))
            .merkleize(journal.merkle.mem());
        let a_merkle = Arc::clone(&a.inner);
        drop(a);
        let c = b
            .new_batch::<Sha256>()
            .add(create_operation::<F>(30))
            .add(commit_op)
            .merkleize(journal.merkle.mem());

        // The Merkle structure is at C's fork point, but the journal lacks A's items and must
        // reject C before appending anything.
        let result = journal.apply_batch(&c).await;
        assert!(
            matches!(
                result,
                Err(super::Error::Merkle(merkle::Error::AncestorDropped { .. }))
            ),
            "applying C must fail with AncestorDropped, got {result:?}"
        );
        drop(a_merkle);

        // Reopening recovers the state from before the rejected batch.
        let journal = create_empty_journal::<F>(context.child("reopen"), "dropped-items").await;
        assert_eq!(journal_root(&journal), root);
        assert_eq!(journal.size(), size);
        journal.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_apply_batch_rejects_dropped_journal_ancestor_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_rejects_dropped_journal_ancestor_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_apply_batch_rejects_dropped_journal_ancestor_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_rejects_dropped_journal_ancestor_inner::<mmb::Family>);
    }

    #[test_traced("INFO")]
    fn test_stale_batch_interior_fork_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_stale_batch_interior_fork_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_stale_batch_interior_fork_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_stale_batch_interior_fork_inner::<mmb::Family>);
    }

    #[test_traced("INFO")]
    fn test_stale_batch_parent_before_child_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_stale_batch_parent_before_child_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_stale_batch_parent_before_child_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_stale_batch_parent_before_child_inner::<mmb::Family>);
    }

    async fn test_stale_batch_child_before_parent_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_empty_journal::<F>(context, "stale-child-first").await;

        // Create parent, then child.
        let parent_batch = journal.new_batch().add(create_operation::<F>(1));
        let parent = parent_batch.merkleize(journal.merkle.mem());
        let child_batch = parent.new_batch::<Sha256>().add(create_operation::<F>(2));
        let child = child_batch.merkleize(journal.merkle.mem());

        // Applying the child first (full chain) makes the parent stale.
        journal = journal.apply_batch(&child).await.unwrap();
        let result = journal.apply_batch(&parent).await;
        assert!(
            matches!(
                result,
                Err(super::Error::Merkle(merkle::Error::StaleBatch { .. }))
            ),
            "expected StaleBatch for parent after child applied, got {result:?}"
        );
    }

    #[test_traced("INFO")]
    fn test_stale_batch_child_before_parent_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_stale_batch_child_before_parent_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_stale_batch_child_before_parent_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_stale_batch_child_before_parent_inner::<mmb::Family>);
    }

    /// Apply parent then child: child skips already-committed ancestor items.
    async fn test_apply_batch_skip_ancestor_items_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_journal_with_ops::<F>(context, "rp-skip", 3).await;

        // Parent: 2 items.
        let parent_batch = journal
            .new_batch()
            .add(create_operation::<F>(10))
            .add(create_operation::<F>(11));
        let parent = parent_batch.merkleize(journal.merkle.mem());

        // Child: 3 more items.
        let child_batch = parent
            .new_batch::<Sha256>()
            .add(create_operation::<F>(20))
            .add(create_operation::<F>(21))
            .add(create_operation::<F>(22));
        let child = child_batch.merkleize(journal.merkle.mem());

        // Apply parent.
        journal = journal.apply_batch(&parent).await.unwrap();

        // Apply child (ancestor items already committed, skipped automatically).
        journal = journal.apply_batch(&child).await.unwrap();

        // Verify all items are present.
        let (_, ops) = journal
            .proof(Location::<F>::new(3), NZU64!(5), 0)
            .await
            .unwrap();
        assert_eq!(ops.len(), 5);
    }

    #[test_traced("INFO")]
    fn test_apply_batch_skip_ancestor_items_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_skip_ancestor_items_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_apply_batch_skip_ancestor_items_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_skip_ancestor_items_inner::<mmb::Family>);
    }

    /// `apply_batch` works correctly across a 3-level chain.
    async fn test_apply_batch_cross_batch_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_journal_with_ops::<F>(context, "rp-cross", 2).await;

        // Grandparent: 3 items.
        let grandparent_batch = journal
            .new_batch()
            .add(create_operation::<F>(3))
            .add(create_operation::<F>(4))
            .add(create_operation::<F>(5));
        let grandparent = grandparent_batch.merkleize(journal.merkle.mem());

        // Parent: 2 items.
        let parent_batch = grandparent
            .new_batch::<Sha256>()
            .add(create_operation::<F>(6))
            .add(create_operation::<F>(7));
        let parent = parent_batch.merkleize(journal.merkle.mem());

        // Child: 1 item.
        let child_batch = parent.new_batch::<Sha256>().add(create_operation::<F>(8));
        let child = child_batch.merkleize(journal.merkle.mem());

        // Apply grandparent, then parent, then child sequentially.
        journal = journal.apply_batch(&grandparent).await.unwrap();

        // Apply parent (ancestor items already committed, skipped automatically).
        journal = journal.apply_batch(&parent).await.unwrap();

        // Apply child (ancestor items already committed, skipped automatically).
        journal = journal.apply_batch(&child).await.unwrap();

        // All 8 items (2 base + 3 + 2 + 1) should be present.
        assert_eq!(*journal.size(), 8);

        // Verify the actual items at each location.
        let (_, ops) = journal
            .proof(Location::<F>::new(2), NZU64!(6), 0)
            .await
            .unwrap();
        for (i, op) in ops.iter().enumerate() {
            assert_eq!(*op, create_operation::<F>((i + 3) as u8));
        }
    }

    #[test_traced("INFO")]
    fn test_apply_batch_cross_batch_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_cross_batch_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_apply_batch_cross_batch_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_cross_batch_inner::<mmb::Family>);
    }

    /// merkleize_with produces the same root as add + merkleize.
    async fn test_merkleize_with_matches_add_inner<F: Family + PartialEq>(context: Context) {
        let journal = create_journal_with_ops::<F>(context, "mw-matches", 5).await;

        let ops = vec![
            create_operation::<F>(10),
            create_operation::<F>(11),
            create_operation::<F>(12),
        ];

        // add + merkleize
        let mut batch = journal.new_batch();
        for op in &ops {
            batch = batch.add(op.clone());
        }
        let expected = batch.merkleize(journal.merkle.mem());

        // merkleize_with
        let batch = journal.new_batch();
        let actual = merkleize_with(batch, journal.merkle.mem(), ops);

        assert_eq!(
            batch_root(&journal, &actual),
            batch_root(&journal, &expected)
        );
    }

    #[test_traced("INFO")]
    fn test_merkleize_with_matches_add_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_merkleize_with_matches_add_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_merkleize_with_matches_add_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_merkleize_with_matches_add_inner::<mmb::Family>);
    }

    /// merkleize_with items are readable after apply.
    async fn test_merkleize_with_apply_inner<F: Family + PartialEq>(context: Context) {
        let mut journal = create_journal_with_ops::<F>(context, "mw-apply", 5).await;

        let ops = vec![create_operation::<F>(10), create_operation::<F>(11)];
        let batch = journal.new_batch();
        let merkleized = merkleize_with(batch, journal.merkle.mem(), ops.clone());

        let expected_root = batch_root(&journal, &merkleized);
        journal = journal.apply_batch(&merkleized).await.unwrap();

        assert_eq!(journal_root(&journal), expected_root);
        assert_eq!(*journal.size(), 7);

        assert_eq!(journal.read(5).await.unwrap(), ops[0]);
        assert_eq!(journal.read(6).await.unwrap(), ops[1]);
    }

    #[test_traced("INFO")]
    fn test_merkleize_with_apply_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_merkleize_with_apply_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_merkleize_with_apply_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_merkleize_with_apply_inner::<mmb::Family>);
    }

    /// Apply C (grandchild of A) after only A is committed. B's journal items
    /// must still be applied, so skip only A's items.
    async fn test_apply_batch_skips_only_committed_ancestor_items_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let mut journal = create_empty_journal::<F>(context.child("storage"), "skip-partial").await;

        // Build chain: A -> B -> C
        let a_batch = journal.new_batch().add(create_operation::<F>(1));
        let a = a_batch.merkleize(journal.merkle.mem());
        let b_batch = a.new_batch::<Sha256>().add(create_operation::<F>(2));
        let b = b_batch.merkleize(journal.merkle.mem());
        let c_batch = b.new_batch::<Sha256>().add(create_operation::<F>(3));
        let c = c_batch.merkleize(journal.merkle.mem());

        // Apply A, then apply C directly (skipping B's apply_batch).
        journal = journal.apply_batch(&a).await.unwrap();
        journal = journal.apply_batch(&c).await.unwrap();

        // All 3 items should be in the journal.
        assert_eq!(*journal.size(), 3);

        // Build a reference that applies all three sequentially.
        let mut reference =
            create_empty_journal::<F>(context.child("ref"), "skip-partial-ref").await;
        for i in 1..=3u8 {
            (reference, _) = reference.append(&create_operation::<F>(i)).await.unwrap();
        }
        assert_eq!(journal_root(&journal), journal_root(&reference));
    }

    #[test_traced("INFO")]
    fn test_apply_batch_skips_only_committed_ancestor_items_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_skips_only_committed_ancestor_items_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_apply_batch_skips_only_committed_ancestor_items_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_skips_only_committed_ancestor_items_inner::<mmb::Family>);
    }

    /// A descendant whose uncommitted ancestor was dropped must fail before
    /// appending any of its retained journal items.
    async fn test_apply_batch_detects_dropped_uncommitted_ancestor_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let journal =
            create_empty_journal::<F>(context.child("storage"), "dropped-uncommitted").await;

        let a_batch = journal.new_batch().add(create_operation::<F>(1));
        let a = a_batch.merkleize(journal.merkle.mem());
        let b_batch = a.new_batch::<Sha256>().add(create_operation::<F>(2));
        let b = b_batch.merkleize(journal.merkle.mem());

        drop(a);
        let c_batch = b.new_batch::<Sha256>().add(create_operation::<F>(3));
        let c = c_batch.merkleize(journal.merkle.mem());
        drop(b);

        assert_eq!(c.ancestor_items.len(), 1);

        let result = journal.apply_batch(&c).await;
        assert!(
            matches!(
                result,
                Err(super::Error::Merkle(merkle::Error::AncestorDropped { expected, .. }))
                    if expected == c.inner.size()
            ),
            "expected AncestorDropped, got {result:?}"
        );
    }

    #[test_traced("INFO")]
    fn test_apply_batch_detects_dropped_uncommitted_ancestor_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_detects_dropped_uncommitted_ancestor_inner::<mmb::Family>);
    }

    /// A dropped committed prefix must not shift the remaining uncommitted
    /// ancestor items back to the original fork point.
    async fn test_apply_batch_after_committed_ancestor_dropped_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let mut journal =
            create_empty_journal::<F>(context.child("storage"), "dropped-committed").await;

        let mut a_batch = journal.new_batch();
        for i in 0..8u8 {
            a_batch = a_batch.add(create_operation::<F>(i));
        }
        let a = a_batch.merkleize(journal.merkle.mem());
        let b_batch = a.new_batch::<Sha256>().add(create_operation::<F>(8));
        let b = b_batch.merkleize(journal.merkle.mem());

        journal = journal.apply_batch(&a).await.unwrap();
        drop(a);

        let c_batch = b.new_batch::<Sha256>().add(create_operation::<F>(9));
        let c = c_batch.merkleize(journal.merkle.mem());

        // Only B remains in the retained ancestor suffix.
        assert_eq!(c.ancestor_items.len(), 1);
        assert_eq!(journal.merkle.mem().validate_batch(&c.inner).unwrap(), 0);

        drop(b);
        journal = journal.apply_batch(&c).await.unwrap();
        assert_eq!(*journal.size(), 10);

        let mut reference =
            create_empty_journal::<F>(context.child("reference"), "dropped-committed-ref").await;
        for i in 0..10u8 {
            (reference, _) = reference.append(&create_operation::<F>(i)).await.unwrap();
        }
        assert_eq!(journal_root(&journal), journal_root(&reference));
    }

    #[test_traced("INFO")]
    fn test_apply_batch_after_committed_ancestor_dropped_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_apply_batch_after_committed_ancestor_dropped_inner::<mmb::Family>);
    }

    /// A captured snapshot keeps serving the same bytes and proofs while the live journal
    /// appends, syncs, and prunes past it.
    async fn test_snapshot_frozen_across_append_and_prune_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let mut journal = create_journal_with_ops::<F>(context, "snapshot-frozen", 50).await;

        // Leave some operations buffered and unsynced, as a capture before `start_sync` does.
        for i in 0..5u8 {
            (journal, _) = journal
                .append(&create_operation::<F>(i.wrapping_add(200)))
                .await
                .unwrap();
        }

        let size = journal.size();
        let live_proof;
        let live_ops;
        (live_proof, live_ops) = journal
            .proof(Location::new(0), NZU64!(10), 0)
            .await
            .unwrap();
        let (live_historical, live_historical_ops) = journal
            .historical_proof(size, Location::new(5), NZU64!(5), 0)
            .await
            .unwrap();

        // A size between the journal's last flush and the capture.
        let earlier = Location::new(53);
        let (live_earlier, live_earlier_ops) = journal
            .historical_proof(earlier, Location::new(5), NZU64!(5), 0)
            .await
            .unwrap();

        let live_pins = journal.pinned_nodes_at(Location::new(5)).await.unwrap();
        let live_tip_pins = journal.pinned_nodes_at(size).await.unwrap();

        let snapshot;
        (journal, snapshot) = journal.snapshot().await.unwrap();
        assert_eq!(snapshot.size(), size);

        // At capture, snapshot output matches the live journal byte-for-byte.
        let (snapshot_proof, snapshot_ops) = snapshot
            .proof(Location::new(0), NZU64!(10), 0)
            .await
            .unwrap();
        assert_eq!(live_proof.encode(), snapshot_proof.encode());
        assert_eq!(
            live_ops.iter().map(Encode::encode).collect::<Vec<_>>(),
            snapshot_ops.iter().map(Encode::encode).collect::<Vec<_>>()
        );

        // Advance the live journal well past the snapshot by appending, syncing, and pruning.
        for i in 0..30u8 {
            (journal, _) = journal
                .append(&create_operation::<F>(i.wrapping_add(50)))
                .await
                .unwrap();
        }
        journal = journal.sync().await.unwrap();
        (journal, _) = journal.prune(Location::new(20)).await.unwrap();
        assert!(journal.size() > size);

        // The snapshot still serves the same proof and the same bytes, including for locations
        // the live journal has since pruned.
        let (snapshot_proof2, snapshot_ops2) = snapshot
            .proof(Location::new(0), NZU64!(10), 0)
            .await
            .unwrap();
        assert_eq!(snapshot_proof.encode(), snapshot_proof2.encode());
        assert_eq!(
            snapshot_ops.iter().map(Encode::encode).collect::<Vec<_>>(),
            snapshot_ops2.iter().map(Encode::encode).collect::<Vec<_>>()
        );
        // Pinned nodes below the live journal's new boundary are rebuilt from the snapshot's
        // frozen operations.
        assert!(matches!(
            journal.pinned_nodes_at(Location::new(5)).await,
            Err(merkle::Error::ElementPruned(_))
        ));
        assert_eq!(
            snapshot.pinned_nodes_at(Location::new(5)).await.unwrap(),
            live_pins
        );
        assert_eq!(snapshot.pinned_nodes_at(size).await.unwrap(), live_tip_pins);
        assert!(matches!(
            snapshot.pinned_nodes_at(size + 1).await,
            Err(merkle::Error::RangeOutOfBounds(_))
        ));
        let pruned_reads = snapshot.read_many(&[0, 1, 2]).await.unwrap();
        assert_eq!(
            pruned_reads.iter().map(Encode::encode).collect::<Vec<_>>(),
            live_ops[..3].iter().map(Encode::encode).collect::<Vec<_>>()
        );

        // The operations buffered at capture read back from the snapshot.
        let buffered_reads = snapshot.read_many(&[50, 51, 52, 53, 54]).await.unwrap();
        assert_eq!(
            buffered_reads
                .iter()
                .map(Encode::encode)
                .collect::<Vec<_>>(),
            (0..5u8)
                .map(|i| create_operation::<F>(i.wrapping_add(200)).encode())
                .collect::<Vec<_>>()
        );

        // Replay and the synchronous probes serve the same frozen items as `read_many`.
        let positions = (0..*size).collect::<Vec<_>>();
        let expected = snapshot
            .read_many(&positions)
            .await
            .unwrap()
            .iter()
            .map(Encode::encode)
            .collect::<Vec<_>>();
        let borrowed_positions: Vec<&u64> = positions.iter().collect();
        assert_eq!(
            snapshot
                .read_many(&borrowed_positions)
                .await
                .unwrap()
                .iter()
                .map(Encode::encode)
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            snapshot.try_read_many_sync(&borrowed_positions),
            snapshot.try_read_many_sync(&positions)
        );
        let replayed = replay_items(&snapshot, 0..*size, NZUsize!(7), ReadOptions::default())
            .await
            .unwrap()
            .map(|entry| entry.unwrap().1.encode())
            .collect::<Vec<_>>()
            .await;
        assert_eq!(replayed, expected);
        for (position, item) in snapshot.try_read_many_sync(&positions).iter().enumerate() {
            if let Some(item) = item {
                assert_eq!(item.encode(), expected[position]);
            }
            if let Some(item) = snapshot.try_read_sync(position as u64) {
                assert_eq!(item.encode(), expected[position]);
            }
        }
        assert!(snapshot.try_read_sync(*size - 1).is_some());
        assert!(snapshot.try_read_sync(*size).is_none());

        // After the live journal is destroyed, historical proofs at or below the frozen size
        // match the capture-time proof, while anything above is rejected.
        journal.destroy().await.unwrap();
        let (historical, historical_ops) = snapshot
            .historical_proof(size, Location::new(5), NZU64!(5), 0)
            .await
            .unwrap();
        assert_eq!(historical.encode(), live_historical.encode());
        assert_eq!(
            historical_ops
                .iter()
                .map(Encode::encode)
                .collect::<Vec<_>>(),
            live_historical_ops
                .iter()
                .map(Encode::encode)
                .collect::<Vec<_>>()
        );
        let (historical, historical_ops) = snapshot
            .historical_proof(earlier, Location::new(5), NZU64!(5), 0)
            .await
            .unwrap();
        assert_eq!(historical.encode(), live_earlier.encode());
        assert_eq!(
            historical_ops
                .iter()
                .map(Encode::encode)
                .collect::<Vec<_>>(),
            live_earlier_ops
                .iter()
                .map(Encode::encode)
                .collect::<Vec<_>>()
        );
        assert!(matches!(
            snapshot.proof(size, NZU64!(1), 0).await,
            Err(Error::Merkle(merkle::Error::RangeOutOfBounds(_)))
        ));
        assert!(matches!(
            snapshot
                .historical_proof(size + 1, Location::new(0), NZU64!(1), 0)
                .await,
            Err(Error::Merkle(merkle::Error::RangeOutOfBounds(_)))
        ));
    }

    #[test_traced("INFO")]
    fn test_snapshot_frozen_across_append_and_prune_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_snapshot_frozen_across_append_and_prune_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_snapshot_frozen_across_append_and_prune_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_snapshot_frozen_across_append_and_prune_inner::<mmb::Family>);
    }

    /// A snapshot captured after bounded recovery exposes only the selected prefix, even after
    /// the writer replaces the discarded suffix and prunes the captured operations.
    async fn test_snapshot_after_bounded_initialization_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let suffix = "snapshot-bounded";
        let journal = create_journal_with_ops::<F>(context.child("seed"), suffix, 50).await;
        let size = Location::new(30);
        let (expected_proof, expected_ops) = journal
            .historical_proof(size, Location::new(0), NZU64!(100), 0)
            .await
            .unwrap();
        drop(journal);

        let journal = TestJournal::<F>::init_at_most(
            context.child("recover"),
            merkle_config(suffix),
            journal_config(suffix),
            *size,
            |_| true,
            ForwardFold,
        )
        .await
        .unwrap();
        let (mut journal, snapshot) = journal.snapshot().await.unwrap();
        assert_eq!(snapshot.bounds(), 0..*size);
        assert!(matches!(
            snapshot.read(*size).await,
            Err(crate::journal::Error::ItemOutOfRange(_))
        ));
        assert!(matches!(
            snapshot
                .historical_proof(size + 1, Location::new(0), NZU64!(1), 0)
                .await,
            Err(Error::Merkle(merkle::Error::RangeOutOfBounds(_)))
        ));

        for i in 100..130u8 {
            (journal, _) = journal.append(&create_operation::<F>(i)).await.unwrap();
        }
        journal = journal.sync().await.unwrap();
        (journal, _) = journal.prune(Location::new(20)).await.unwrap();
        let (proof, ops) = snapshot
            .proof(Location::new(0), NZU64!(100), 0)
            .await
            .unwrap();
        assert_eq!(proof.encode(), expected_proof.encode());
        assert_eq!(
            ops.iter().map(Encode::encode).collect::<Vec<_>>(),
            expected_ops.iter().map(Encode::encode).collect::<Vec<_>>()
        );
        journal.destroy().await.unwrap();
    }

    #[test]
    fn test_snapshot_after_bounded_initialization_mmr() {
        deterministic::Runner::default()
            .start(test_snapshot_after_bounded_initialization_inner::<mmr::Family>);
    }

    #[test]
    fn test_snapshot_after_bounded_initialization_mmb() {
        deterministic::Runner::default()
            .start(test_snapshot_after_bounded_initialization_inner::<mmb::Family>);
    }

    /// A snapshot pins exactly the peaks of its size and the boundary pins, however many appends
    /// the journal has applied since its last flush. A capture leaves the journal's own pins as
    /// they were, and the snapshot still proves its size and earlier sizes.
    #[rstest]
    #[case::mmr(PhantomData::<mmr::Family>)]
    #[case::mmb(PhantomData::<mmb::Family>)]
    #[test_traced]
    fn test_snapshot_pins_own_peaks_and_boundary<F: Family + PartialEq>(
        #[case] _family: PhantomData<F>,
    ) {
        const ROUNDS: usize = 64;
        deterministic::Runner::default().start(|context| async move {
            // Prune to a boundary inside the journal, so the boundary pins are not empty.
            let mut journal = create_journal_with_ops::<F>(context, "snapshot-pins", 50).await;
            let boundary;
            (journal, boundary) = journal.prune(Location::new(20)).await.unwrap();
            let base = journal.size();
            assert!(*boundary > 0 && boundary < base);
            let boundary_pins: Vec<_> = F::nodes_to_pin(boundary).collect();
            assert!(!boundary_pins.is_empty());

            // Each round appends one item and captures a snapshot, with no flush in between.
            // Entry `i` of `roots` is the root at size `base + i`.
            let mut roots = vec![journal_root(&journal)];
            let mut snapshots = Vec::with_capacity(ROUNDS);
            for round in 0..ROUNDS {
                (journal, _) = journal
                    .append(&create_operation::<F>(100 + round as u8))
                    .await
                    .unwrap();
                roots.push(journal_root(&journal));

                // A capture leaves the journal's pins unchanged.
                let held = journal.merkle.mem().pinned_nodes();
                let snapshot;
                (journal, snapshot) = journal.snapshot().await.unwrap();
                assert_eq!(journal.merkle.mem().pinned_nodes(), held, "round {round}");

                // The journal's map is not shared, so its next append copies nothing.
                assert!(!Arc::ptr_eq(
                    &journal.merkle.view(),
                    &snapshot.merkle.view()
                ));

                // The journal's digests at capture for the positions the snapshot must pin.
                let expected: BTreeMap<_, _> = F::nodes_to_pin(snapshot.size())
                    .chain(boundary_pins.iter().copied())
                    .map(|pos| (pos, held[&pos]))
                    .collect();
                snapshots.push((snapshot, expected));
            }

            // Every snapshot pins those positions and no others, with the digests held at capture.
            for (snapshot, expected) in &snapshots {
                assert_eq!(
                    snapshot.merkle.mem().pinned_nodes(),
                    *expected,
                    "size {}",
                    snapshot.size()
                );
            }

            // The first, middle and last snapshots prove their own size and an earlier size from
            // the boundary on, against the roots the journal reported at those sizes.
            for index in [0, ROUNDS / 2, ROUNDS - 1] {
                let (snapshot, _) = &snapshots[index];
                let (proof, ops) = snapshot.proof(boundary, NZU64!(1000), 0).await.unwrap();
                assert_eq!(ops.len() as u64, *snapshot.size() - *boundary);
                assert!(verify_proof(
                    &proof,
                    &journal.hasher,
                    boundary,
                    &ops,
                    &roots[index + 1]
                ));

                let earlier = base + (index / 2) as u64;
                let (proof, ops) = snapshot
                    .historical_proof(earlier, boundary, NZU64!(1000), 0)
                    .await
                    .unwrap();
                assert_eq!(ops.len() as u64, *earlier - *boundary);
                assert!(verify_proof(
                    &proof,
                    &journal.hasher,
                    boundary,
                    &ops,
                    &roots[index / 2]
                ));

                // The journal still holds the pins of the earlier size, and the snapshot
                // rebuilds them.
                assert_eq!(
                    snapshot.pinned_nodes_at(earlier).await.unwrap(),
                    journal.pinned_nodes_at(earlier).await.unwrap()
                );
            }
        });
    }

    /// A capture leaves the journal's pins of earlier sizes in place, so an applied batch keeps
    /// serving its speculative proof and pinned nodes after it.
    #[rstest]
    #[case::mmr(PhantomData::<mmr::Family>)]
    #[case::mmb(PhantomData::<mmb::Family>)]
    #[test_traced]
    fn test_snapshot_keeps_speculative_reads<F: Family + PartialEq>(
        #[case] _family: PhantomData<F>,
    ) {
        deterministic::Runner::default().start(|context| async move {
            // Apply a batch whose proof and pinned nodes read peaks of the size before it.
            let mut journal =
                create_journal_with_ops::<F>(context, "snapshot-speculative", 10).await;
            let ops: Vec<_> = (100..103).map(create_operation::<F>).collect();
            let batch = journal
                .new_batch()
                .add_many(ops.clone())
                .merkleize(journal.merkle.mem());
            journal = journal.apply_batch(&batch).await.unwrap();

            // The current size has merged a peak of the earlier size, so only the pins of the
            // earlier size still hold it.
            let merged = F::nodes_to_pin(Location::new(10))
                .any(|pos| F::nodes_to_pin(Location::new(13)).all(|tip| tip != pos));
            assert!(merged);

            // Record what the journal serves for the batch before the capture.
            let proof = journal.speculative_proof(&batch, 0).unwrap();
            let pins = journal.speculative_pinned_nodes(&batch).unwrap();
            assert!(verify_proof(
                &proof,
                &journal.hasher,
                Location::new(10),
                &ops,
                &batch_root(&journal, &batch)
            ));

            // A capture changes neither read.
            let _snapshot;
            (journal, _snapshot) = journal.snapshot().await.unwrap();
            assert_eq!(journal.speculative_proof(&batch, 0).unwrap(), proof);
            assert_eq!(journal.speculative_pinned_nodes(&batch).unwrap(), pins);
        });
    }

    /// Merkleization retains a speculative suffix after its committed prefix is released.
    async fn test_merkleize_after_committed_prefix_dropped_inner<F: Family + PartialEq>(
        context: Context,
    ) {
        let mut journal =
            create_empty_journal::<F>(context.child("storage"), "committed-prefix").await;

        // Build a speculative suffix over a prefix that will be committed independently.
        let prefix_items = (0..8u8).map(create_operation::<F>).collect();
        let (prefix, _) = journal
            .merkleize(journal.new_batch(), prefix_items, 0)
            .await
            .unwrap();
        let pending_items = (8..10u8).map(create_operation::<F>).collect();
        let (pending, _) = journal
            .merkleize(prefix.new_batch::<Sha256>(), pending_items, 0)
            .await
            .unwrap();

        // Commit and release the prefix. Its Merkle nodes now resolve through the view.
        journal = journal.apply_batch(&prefix).await.unwrap();
        drop(prefix);

        // The child batch is the pending suffix's only remaining owner. Merkleization must retain
        // that suffix through root computation.
        let child_batch = pending.new_batch::<Sha256>();
        drop(pending);
        let (child, expected_root) = journal
            .merkleize(child_batch, vec![create_operation::<F>(10)], 0)
            .await
            .unwrap();
        journal = journal.apply_batch(&child).await.unwrap();

        assert_eq!(journal_root(&journal), expected_root);
        assert_eq!(*journal.size(), 11);
    }

    #[test_traced("INFO")]
    fn test_merkleize_after_committed_prefix_dropped_mmr() {
        let executor = deterministic::Runner::default();
        executor.start(test_merkleize_after_committed_prefix_dropped_inner::<mmr::Family>);
    }

    #[test_traced("INFO")]
    fn test_merkleize_after_committed_prefix_dropped_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(test_merkleize_after_committed_prefix_dropped_inner::<mmb::Family>);
    }

    /// A detached merkleization job owns the full ancestor chain after its waiter is dropped.
    #[test_traced("INFO")]
    fn test_merkleize_retains_ancestors_after_cancellation() {
        deterministic::Runner::default().start(|context| async move {
            let pool = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
            let strategy = Explorer::parallel(&pool);
            let merkle_cfg = merkle_config_with("cancelled-merkleize", strategy);
            let journal_cfg = journal_config("cancelled-merkleize");
            type ParallelJournal = Journal<
                mmr::Family,
                Context,
                ContiguousJournal<Context, DropMonitor<TestOp<mmr::Family>>>,
                Sha256,
                Explorer,
            >;
            let journal = ParallelJournal::new(
                context,
                merkle_cfg,
                journal_cfg,
                |_: &DropMonitor<TestOp<mmr::Family>>| false,
                ForwardFold,
            )
            .await
            .unwrap();

            let a_items = (0..8u8)
                .map(create_operation::<mmr::Family>)
                .map(DropMonitor::untracked)
                .collect();
            let a_batch = journal.new_batch().add_many(a_items);
            let a = a_batch.merkleize(journal.merkle.mem());
            let b_items = (8..10u8)
                .map(create_operation::<mmr::Family>)
                .map(DropMonitor::untracked)
                .collect();
            let b_batch = a.new_batch::<Sha256>().add_many(b_items);
            let b = b_batch.merkleize(journal.merkle.mem());

            let ancestor = Arc::downgrade(&a.inner);
            let c_batch = b.new_batch::<Sha256>();
            drop(b);

            let release = block_strategy(&pool, 2);
            let (item, clean_drop) = DropMonitor::tracked(create_operation::<mmr::Family>(10));
            let mut merkleize = Box::pin(journal.merkleize(c_batch, vec![item], 0));
            assert!(futures::poll!(merkleize.as_mut()).is_pending());
            drop(merkleize);
            drop(a);

            assert!(ancestor.upgrade().is_some());
            drop(release);
            assert!(
                clean_drop
                    .recv_timeout(Duration::from_secs(10))
                    .expect("detached merkleization did not finish"),
                "detached merkleization panicked"
            );
            assert!(ancestor.upgrade().is_none());
        });
    }

    /// A fully pruned authenticated journal preserves its append position and root across reopen.
    async fn fully_pruned_authenticated_reopens<F: Family + PartialEq>(context: Context) {
        // Fill exactly one operation blob, then prune the complete durable prefix.
        let merkle_cfg = merkle_config("fully-pruned-reopen");
        let journal_cfg = journal_config("fully-pruned-reopen");
        assert_eq!(journal_cfg.items_per_blob.get(), 7);
        let mut journal = TestJournal::<F>::new(
            context.child("seed"),
            merkle_cfg.clone(),
            journal_cfg.clone(),
            |_| true,
            ForwardFold,
        )
        .await
        .unwrap();
        for i in 0u8..7 {
            let (next, pos) = journal.append(&create_operation::<F>(i)).await.unwrap();
            journal = next;
            assert_eq!(*pos, u64::from(i));
        }
        let journal = journal.sync().await.unwrap();
        let root = journal.root(0).unwrap();
        let (journal, boundary) = journal.prune(Location::new(7)).await.unwrap();
        assert_eq!(*boundary, 7);
        assert_eq!(journal.bounds(), 7..7);
        assert_eq!(journal.root(0).unwrap(), root);
        drop(journal);

        // Reopen at the retained boundary and append at that position.
        let journal = TestJournal::<F>::new(
            context.child("reopen"),
            merkle_cfg,
            journal_cfg,
            |_| true,
            ForwardFold,
        )
        .await
        .unwrap();
        assert_eq!(journal.bounds(), 7..7);
        assert_eq!(journal.root(0).unwrap(), root);
        let (journal, pos) = journal.append(&create_operation::<F>(7)).await.unwrap();
        assert_eq!(*pos, 7);
        assert_eq!(journal.bounds(), 7..8);
        journal.destroy().await.unwrap();
    }

    #[test]
    fn test_fully_pruned_authenticated_reopens_mmr() {
        deterministic::Runner::default().start(fully_pruned_authenticated_reopens::<mmr::Family>);
    }

    #[test]
    fn test_fully_pruned_authenticated_reopens_mmb() {
        deterministic::Runner::default().start(fully_pruned_authenticated_reopens::<mmb::Family>);
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5668.
    ///
    /// A destroy dropped while the operation journal's clear is still being staged has removed
    /// nothing. Reopening discards the staged clear and recovers the last commit when the reopen
    /// does not flush, or flushes the staged clear and recovers an empty journal when it does.
    #[rstest]
    #[case::discard(false)]
    #[case::flush(true)]
    #[test_traced("INFO")]
    fn issue_5668_regression_destroy_stages_journal_clear_before_removal(
        #[case] reopen_flush: bool,
    ) {
        let faults = deterministic::FaultConfig::default().reopen_flush(if reopen_flush {
            probability!(1.0)
        } else {
            probability!(0.0)
        });
        let executor = deterministic::Runner::new(
            deterministic::Config::new().with_storage_fault_config(faults),
        );
        executor.start(|context| async move {
            // Commit and prune, so the retained operations depend on the frontier's pins.
            let pending = PendingSyncs::default();
            let setup = async {
                let mut journal =
                    open_delayed_journal(&context, "first", "destroy_staged", &pending)
                        .await
                        .unwrap();
                for i in 0..30 {
                    (journal, _) = journal
                        .append(&create_operation::<mmr::Family>(i))
                        .await
                        .unwrap();
                }
                (journal, _) = journal
                    .append(&TestOp::<mmr::Family>::Commit(None, Location::new(0)))
                    .await
                    .unwrap();
                journal = journal.sync().await.unwrap();
                (journal, _) = journal.prune(Location::new(20)).await.unwrap();
                journal.sync().await.unwrap()
            };
            let journal = drive_pending_syncs(&pending, setup).await;

            // A reopen starts at the frontier.
            let bounds = *journal.frontier.boundary().0..journal.bounds().end;
            let root = journal.root(0).unwrap();
            assert!(bounds.start > 0);

            // Drive destroy until its first durability operation parks on the gate, then drop it.
            pending.arm();
            {
                let destroy = journal.destroy();
                futures::pin_mut!(destroy);
                while pending.calls() == 0 {
                    assert!(
                        futures::poll!(destroy.as_mut()).is_pending(),
                        "destroy must park at the armed sync gate"
                    );
                    reschedule().await;
                }
                assert_eq!(pending.calls(), 1);
            }

            // Reopening either discards the unsynced clear (recovering the last commit) or
            // flushes it (recovering an empty journal).
            let journal = TestJournal::<mmr::Family>::new(
                context.child("second"),
                merkle_config("destroy_staged"),
                journal_config("destroy_staged"),
                |op: &TestOp<mmr::Family>| op.is_commit(),
                ForwardFold,
            )
            .await
            .expect("an interrupted destroy must reopen");
            if reopen_flush {
                assert!(journal.bounds().is_empty());
                assert_eq!(*journal.size(), 0);
            } else {
                assert_eq!(journal.bounds(), bounds);
                assert_eq!(journal.root(0).unwrap(), root);
            }
            journal.destroy().await.unwrap();
        });
    }

    /// Create variable journal configuration for tests.
    fn variable_journal_config(suffix: &str) -> VConfig<()> {
        VConfig {
            partition: format!("journal-{suffix}"),
            items_per_section: NZU64!(7),
            compression: None,
            codec_config: (),
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            write_buffer: NZUsize!(1024),
            replay_buffer: NZUsize!(1024),
        }
    }

    /// Where an interrupted destroy stopped, in the order destroy reaches each outcome.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Interrupted {
        /// Destroy stopped before the operation journal's clear was staged, and the journal
        /// reopens at its last commit.
        Unchanged,
        /// Destroy stopped while removing the operation journal, and the journal reopens empty.
        InJournal,
        /// Destroy stopped after removing the operation journal, while removing the frontier,
        /// and the journal reopens empty.
        InFrontier,
        /// Destroy completed.
        Completed,
    }

    /// The context a journal under an interrupted destroy runs on. It can stop the destroy
    /// before any mutation.
    type FaultedContext = MutationFaultContext<Context>;

    /// Returns whether `partition` exists in `context`'s storage.
    async fn partition_exists(context: &FaultedContext, partition: &str) -> bool {
        match context.scan(partition).await {
            Ok(_) => true,
            Err(RuntimeError::PartitionMissing(_)) => false,
            Err(err) => panic!("scan of {partition} must succeed: {err}"),
        }
    }

    /// Stop the destroy of a twice-committed, pruned journal before its first mutation, then its
    /// second, and so on until one destroy completes. Reopen the journal after each and require
    /// that destroy stopped at each of its outcomes, in order.
    ///
    /// `journal_partitions` names every partition of the operation journal configured by
    /// `journal_cfg`. Destroy removes them before the frontier. With `reorder`, pending
    /// storage mutations land in any order the blob contract allows.
    fn interrupted_destroy_reopens<F, C>(
        journal_cfg: C::Config,
        journal_partitions: &[String],
        reorder: bool,
    ) where
        F: Family + PartialEq,
        C: Backing<FaultedContext, Item = TestOp<F>>,
    {
        let mut outcomes = Vec::new();
        let mut interrupted = 0;
        loop {
            let journal_cfg = journal_cfg.clone();
            let outcome = deterministic::Runner::default().start(|context| async move {
                context.storage_fault_config().write().reorder_rate = if reorder {
                    probability!(0.75)
                } else {
                    probability!(0.0)
                };

                // Record the digest of empty storage. A completed destroy must restore it.
                let empty = context.storage_audit();

                let faults = MutationFaults::default();
                let context = MutationFaultContext {
                    inner: context,
                    faults: faults.clone(),
                };

                let merkle_cfg = merkle_config("interrupted-destroy");
                let open = |context| {
                    Journal::<F, FaultedContext, C, Sha256, Sequential>::new(
                        context,
                        merkle_cfg.clone(),
                        journal_cfg.clone(),
                        |op: &TestOp<F>| op.is_commit(),
                        ForwardFold,
                    )
                };

                // Commit twice around a prune, so the frontier holds a boundary and pins that
                // the retained operations cannot rebuild.
                let ops: Vec<TestOp<F>> = (0..102u8)
                    .map(|i| match i {
                        50 => TestOp::<F>::Commit(None, Location::new(0)),
                        101 => TestOp::<F>::Commit(None, Location::new(40)),
                        _ => create_operation::<F>(i),
                    })
                    .collect();
                let mut journal = open(context.child("first")).await.unwrap();
                let fresh_root = journal.root(0).unwrap();
                for op in &ops[..51] {
                    (journal, _) = journal.append(op).await.unwrap();
                }
                journal = journal.sync().await.unwrap();
                (journal, _) = journal.prune(Location::new(40)).await.unwrap();
                for op in &ops[51..] {
                    (journal, _) = journal.append(op).await.unwrap();
                }
                let journal = journal.sync().await.unwrap();

                // A reopen starts at the frontier.
                let bounds = *journal.frontier.boundary().0..journal.bounds().end;
                let root = journal.root(0).unwrap();
                assert!(bounds.start > 0 && bounds.end == 102);

                // Destroy fails exactly when one of its mutations was refused.
                faults.allow(interrupted);
                let destroyed = journal.destroy().await.is_ok();
                let stopped = faults.failed();
                faults.disarm();
                let scenario = format!("stopped after {interrupted} mutations");
                assert_eq!(destroyed, !stopped, "{scenario}");
                if destroyed {
                    assert_eq!(context.inner.storage_audit(), empty, "{scenario}");
                    return Interrupted::Completed;
                }

                // Removing its last partition is the last step of the operation journal's
                // removal, so destroy finished it exactly when all its partitions are gone.
                let mut journal_removed = true;
                for partition in journal_partitions {
                    journal_removed &= !partition_exists(&context, partition).await;
                }

                // The reopened journal is exactly the last commit or empty.
                let mut journal = open(context.child("second"))
                    .await
                    .unwrap_or_else(|err| panic!("{scenario}: must reopen: {err}"));
                let outcome = if journal.bounds() == bounds {
                    assert!(
                        !journal_removed,
                        "{scenario}: reopened at its last commit without its operation journal"
                    );
                    assert_eq!(journal.root(0).unwrap(), root, "{scenario}");
                    for pos in bounds {
                        let index = usize::try_from(pos).expect("position must fit in usize");
                        assert_eq!(journal.read(pos).await.unwrap(), ops[index], "{scenario}");
                    }
                    Interrupted::Unchanged
                } else {
                    assert_eq!(journal.bounds(), 0..0, "{scenario}");
                    assert_eq!(journal.root(0).unwrap(), fresh_root, "{scenario}");

                    // An emptied journal keeps nothing of its past, so other operations
                    // committed to it reopen under their own root.
                    for i in 150..190u8 {
                        (journal, _) = journal.append(&create_operation::<F>(i)).await.unwrap();
                    }
                    (journal, _) = journal
                        .append(&TestOp::<F>::Commit(None, Location::new(0)))
                        .await
                        .unwrap();
                    journal = journal.sync().await.unwrap();
                    let reused = journal.root(0).unwrap();
                    drop(journal);
                    journal = open(context.child("third")).await.unwrap();
                    assert_eq!(journal.bounds(), 0..41, "{scenario}");
                    assert_eq!(journal.root(0).unwrap(), reused, "{scenario}");
                    if journal_removed {
                        Interrupted::InFrontier
                    } else {
                        Interrupted::InJournal
                    }
                };

                // A retried destroy completes and leaves no blob behind.
                journal.destroy().await.unwrap();
                assert_eq!(context.inner.storage_audit(), empty, "{scenario}");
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
            Interrupted::InJournal,
            Interrupted::InFrontier,
            Interrupted::Completed,
        ] {
            assert!(
                outcomes.contains(&outcome),
                "a stop point must reach {outcome:?}: {outcomes:?}"
            );
        }

        // Destroy stages the operation journal's clear and removes each of its partitions, then
        // removes the frontier, so it can stop at least once before each.
        assert!(
            interrupted >= journal_partitions.len() as u64 + 2,
            "{interrupted}"
        );
    }

    /// A fixed operation journal that keeps few blobs once pruned, and its partitions.
    fn fixed_destroy_config() -> (JConfig, Vec<String>) {
        let mut cfg = journal_config("interrupted-destroy");
        cfg.items_per_blob = NZU64!(32);
        let partition = &cfg.partition;
        let partitions = vec![
            format!("{partition}-blobs"),
            format!("{partition}-metadata"),
        ];
        (cfg, partitions)
    }

    /// A variable operation journal that keeps few blobs once pruned, and its partitions.
    fn variable_destroy_config() -> (VConfig<()>, Vec<String>) {
        let mut cfg = variable_journal_config("interrupted-destroy");
        cfg.items_per_section = NZU64!(32);
        let partition = &cfg.partition;
        let partitions = vec![
            format!("{partition}_data"),
            format!("{partition}_offsets-blobs"),
            format!("{partition}_offsets-metadata"),
        ];
        (cfg, partitions)
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5668.
    ///
    /// A destroy interrupted at any point leaves a journal over a fixed operation journal that
    /// reopens at its last commit or empty, and that a retried destroy removes.
    #[test]
    fn issue_5668_regression_interrupted_destroy_reopens_fixed_mmr() {
        let (cfg, partitions) = fixed_destroy_config();
        for reorder in [false, true] {
            interrupted_destroy_reopens::<
                mmr::Family,
                ContiguousJournal<FaultedContext, TestOp<mmr::Family>>,
            >(cfg.clone(), &partitions, reorder);
        }
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5668.
    ///
    /// A destroy interrupted at any point leaves a journal over a fixed operation journal that
    /// reopens at its last commit or empty, and that a retried destroy removes.
    #[test]
    fn issue_5668_regression_interrupted_destroy_reopens_fixed_mmb() {
        let (cfg, partitions) = fixed_destroy_config();
        for reorder in [false, true] {
            interrupted_destroy_reopens::<
                mmb::Family,
                ContiguousJournal<FaultedContext, TestOp<mmb::Family>>,
            >(cfg.clone(), &partitions, reorder);
        }
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5668.
    ///
    /// A destroy interrupted at any point leaves a journal over a variable operation journal that
    /// reopens at its last commit or empty, and that a retried destroy removes.
    #[test]
    fn issue_5668_regression_interrupted_destroy_reopens_variable_mmr() {
        let (cfg, partitions) = variable_destroy_config();
        for reorder in [false, true] {
            interrupted_destroy_reopens::<
                mmr::Family,
                VariableJournal<FaultedContext, TestOp<mmr::Family>>,
            >(cfg.clone(), &partitions, reorder);
        }
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5668.
    ///
    /// A destroy interrupted at any point leaves a journal over a variable operation journal that
    /// reopens at its last commit or empty, and that a retried destroy removes.
    #[test]
    fn issue_5668_regression_interrupted_destroy_reopens_variable_mmb() {
        let (cfg, partitions) = variable_destroy_config();
        for reorder in [false, true] {
            interrupted_destroy_reopens::<
                mmb::Family,
                VariableJournal<FaultedContext, TestOp<mmb::Family>>,
            >(cfg.clone(), &partitions, reorder);
        }
    }

    /// A bounded open that selects no item empties the journal and discards a frontier recorded
    /// above the journal's start. A cap that selects a commit below the frontier's boundary still
    /// fails and changes nothing.
    #[test_traced]
    fn test_init_at_most_without_match_empties_journal_beside_frontier() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let fresh =
                create_empty_journal::<mmr::Family>(context.child("fresh"), "no-match-fresh").await;
            let fresh_root = fresh.root(0).unwrap();
            fresh.destroy().await.unwrap();

            // The first log blob holds nine operations, so the tenth starts a second blob.
            let journal_cfg = |suffix: &'static str| JConfig {
                items_per_blob: NZU64!(9),
                ..journal_config(suffix)
            };
            let open = |context: Context, suffix: &'static str| async move {
                TestJournal::<mmr::Family>::new(
                    context,
                    merkle_config(suffix),
                    journal_cfg(suffix),
                    |op: &TestOp<mmr::Family>| op.is_commit(),
                    ForwardFold,
                )
                .await
                .unwrap()
            };
            let open_at_most = |context: Context, suffix: &'static str, max_size: u64| {
                TestJournal::<mmr::Family>::init_at_most(
                    context,
                    merkle_config(suffix),
                    journal_cfg(suffix),
                    max_size,
                    |op: &TestOp<mmr::Family>| op.is_commit(),
                    ForwardFold,
                )
            };

            for (suffix, max_size) in [("no-match-one", 1), ("no-match-zero", 0)] {
                // Commit twice to a log that starts at zero, then record a frontier above the
                // log's start and inside its first blob, as a state sync that starts inside the
                // first blob does.
                let mut journal = open(context.child("first"), suffix).await;
                for i in 0..10u8 {
                    let op = match i {
                        1 | 9 => TestOp::<mmr::Family>::Commit(None, Location::new(0)),
                        _ => create_operation::<mmr::Family>(i),
                    };
                    (journal, _) = journal.append(&op).await.unwrap();
                }
                journal = journal.sync().await.unwrap();
                let boundary = Location::new(8);
                let pins = journal.pinned_nodes_at(boundary).await.unwrap();
                journal.frontier = journal.frontier.set(boundary, pins).await.unwrap();
                drop(journal);

                // The first commit ends at two, below the frontier's boundary, and the frontier
                // keeps it.
                assert!(matches!(
                    open_at_most(context.child("below_boundary"), suffix, 3).await,
                    Err(Error::Journal(JournalError::ItemPruned(8)))
                ));
                let recovery = TestJournal::<mmr::Family>::prepare(
                    context.child("unchanged"),
                    merkle_config(suffix),
                    journal_cfg(suffix),
                    None,
                    |op: &TestOp<mmr::Family>| op.is_commit(),
                    ForwardFold,
                )
                .await
                .unwrap();
                assert_eq!(recovery.bounds(), 8..10);
                drop(recovery);

                // No commit ends at or below the cap, so the journal is emptied and the frontier
                // discarded.
                let journal = open_at_most(context.child("no_match"), suffix, max_size)
                    .await
                    .expect("a bounded open that selects no item must succeed");
                assert_eq!(journal.bounds(), 0..0);
                assert_eq!(journal.root(0).unwrap(), fresh_root);
                drop(journal);
                let journal = open(context.child("reopened"), suffix).await;
                assert_eq!(journal.bounds(), 0..0);
                assert_eq!(journal.root(0).unwrap(), fresh_root);
                journal.destroy().await.unwrap();
            }
        });
    }

    /// Storage that parks every deletion a prune submits, so the blobs a prune releases stay on
    /// disk.
    type ParkedContext = commonware_runtime::mocks::DeferredRemoveContext<Context>;

    /// The deletions a [ParkedContext] has parked.
    type ParkedRemoves = commonware_runtime::mocks::DeferredRemoves;

    /// A journal over `C` whose storage parks deletions.
    type ParkedJournal<F, C> = Journal<F, ParkedContext, C, Sha256, Sequential>;

    /// How an open ended. The selected end, the root and the Merkle bounds, or the error.
    type Opened = Result<(u64, Digest, String), String>;

    /// What an open must return.
    #[derive(Clone, Copy, Debug)]
    enum Expected {
        /// The journal ends at this position.
        End(u64),
        /// The open reports pruned history.
        ItemPruned,
    }

    impl Expected {
        fn matches(self, opened: &Opened) -> bool {
            match (self, opened) {
                (Self::End(end), Ok((opened, _, _))) => end == *opened,
                (Self::ItemPruned, Err(err)) => err.starts_with("ItemPruned("),
                _ => false,
            }
        }
    }

    /// One open of a stored journal. Its label, its cap, its predicate and its outcome.
    type OpenCase<F> = (&'static str, Option<u64>, fn(&TestOp<F>) -> bool, Expected);

    /// A commit an open's predicate can single out by `TAG`, its inactivity floor.
    fn tagged<F: Family + PartialEq, const TAG: u64>(op: &TestOp<F>) -> bool {
        matches!(op, TestOp::<F>::Commit(_, floor) if **floor == TAG)
    }

    fn any_op<F: Family + PartialEq>(_: &TestOp<F>) -> bool {
        true
    }

    fn no_op<F: Family + PartialEq>(_: &TestOp<F>) -> bool {
        false
    }

    /// Accepts every operation when `MATCH` is set and none otherwise. Panics on an operation the
    /// store of [opens_after_prune_ignore_released_blobs] keeps in a released blob: an update
    /// [create_operation] numbers below 49, or the commit tagged 1 at 48.
    fn retained<F: Family + PartialEq, const MATCH: bool>(op: &TestOp<F>) -> bool {
        let released = match op {
            TestOp::<F>::Update(Update(key, _)) => key.as_ref()[0] < 49,
            TestOp::<F>::Commit(_, floor) => **floor == 1,
            TestOp::<F>::Delete(_) => false,
        };
        assert!(
            !released,
            "predicate called on a released operation: {op:?}"
        );
        MATCH
    }

    /// The operations numbered `0..count`, with a commit tagged `tag` at each `(position, tag)`
    /// of `commits`.
    fn tagged_ops<F: Family + PartialEq>(count: u8, commits: &[(u8, u64)]) -> Vec<TestOp<F>> {
        (0..count)
            .map(|i| {
                commits
                    .iter()
                    .find(|(position, _)| *position == i)
                    .map_or_else(
                        || create_operation::<F>(i),
                        |(_, tag)| TestOp::<F>::Commit(None, Location::new(*tag)),
                    )
            })
            .collect()
    }

    /// Open the journal over `journal_cfg` with `max_size` and `predicate` and report how the
    /// open ended.
    async fn open_outcome<F, C>(
        context: ParkedContext,
        suffix: &str,
        journal_cfg: C::Config,
        max_size: Option<u64>,
        predicate: fn(&TestOp<F>) -> bool,
    ) -> Opened
    where
        F: Family + PartialEq,
        C: Backing<ParkedContext, Item = TestOp<F>>,
    {
        let prepared = ParkedJournal::<F, C>::prepare(
            context,
            merkle_config(suffix),
            journal_cfg,
            max_size,
            predicate,
            ForwardFold,
        )
        .await;
        let journal = match prepared {
            Ok(prepared) => prepared.finish().await,
            Err(err) => Err(err),
        };
        match journal {
            Ok(journal) => Ok((
                journal.bounds().end,
                journal.root(0).unwrap(),
                format!("{:?}", journal.merkle.bounds()),
            )),
            Err(Error::Journal(JournalError::ItemPruned(position))) => {
                Err(format!("ItemPruned({position})"))
            }
            Err(err) => Err(format!("{err:?}")),
        }
    }

    /// Run every case against the store at every stage of its deletions. `store` builds the store
    /// in a fresh runtime, leaves the deletions parked and returns their queue. The deletions
    /// then run until storage refuses one, after no removal, after one, and so on until every
    /// blob is deleted. Each open must return what the case expects, and the same at every stage,
    /// down to the position a pruning error names. A rejected open must leave every operation in
    /// place.
    fn opens_ignore_released_blobs<F, C, S, Fut>(
        suffix: &'static str,
        journal_cfg: C::Config,
        store: S,
        cases: &[OpenCase<F>],
    ) where
        F: Family + PartialEq,
        C: Backing<ParkedContext, Item = TestOp<F>>,
        S: Fn(Context, C::Config) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = (ParkedJournal<F, C>, ParkedRemoves)> + Send,
    {
        let mut failures = Vec::new();
        for &(label, max_size, predicate, expected) in cases {
            let mut outcomes = Vec::new();
            for removed in 0.. {
                let executor = deterministic::Runner::default();
                let ((stored, deleted), checkpoint) = executor.start_and_recover({
                    let store = store.clone();
                    let journal_cfg = journal_cfg.clone();
                    move |context| async move {
                        let (journal, removes) = store(context.child("store"), journal_cfg).await;

                        // Storage refuses the removal after `removed` blobs, which stops the
                        // batch and every batch that follows it.
                        let faults = MutationFaults::default();
                        faults.allow(removed);
                        let storage = MutationFaultContext {
                            inner: context.child("deletion"),
                            faults: faults.clone(),
                        };
                        removes.release(&storage).await;
                        let deleted = !faults.failed();
                        let waited = journal.wait_for_removals().await;
                        if deleted {
                            assert!(waited.is_ok(), "{waited:?}");
                        } else {
                            assert!(
                                matches!(waited, Err(Error::Journal(JournalError::Removal(_)))),
                                "{waited:?}"
                            );
                        }
                        ((journal.bounds().end, journal.root(0).unwrap()), deleted)
                    }
                });
                let journal_cfg = journal_cfg.clone();
                outcomes.push(deterministic::Runner::from(checkpoint).start(
                    move |context| async move {
                        let (opening, _) = ParkedContext::new(context.child("open"));
                        let opened = open_outcome::<F, C>(
                            opening,
                            suffix,
                            journal_cfg.clone(),
                            max_size,
                            predicate,
                        )
                        .await;
                        if opened.is_err() {
                            let (intact, _) = ParkedContext::new(context.child("intact"));
                            let (end, root, _) = open_outcome::<F, C>(
                                intact,
                                suffix,
                                journal_cfg,
                                None,
                                any_op::<F>,
                            )
                            .await
                            .expect("a rejected open leaves the journal as it was");
                            assert_eq!((end, root), stored, "{label}, {removed} blobs deleted");
                        }
                        opened
                    },
                ));
                if deleted {
                    break;
                }
            }

            // The last stage deleted every released blob.
            let deleted = outcomes.last().expect("the deletions ran at least once");
            if !expected.matches(deleted) {
                failures.push(format!(
                    "{label}: expected {expected:?} with the blobs deleted, got {deleted:?}"
                ));
            }
            for (removed, opened) in outcomes.iter().enumerate() {
                if opened != deleted {
                    failures.push(format!(
                        "{label}, {removed} blobs deleted: {opened:?}, with all deleted {deleted:?}"
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A prune writes the frontier at the journal's retained start, 49, and releases the blobs
    /// below it. Operations in those blobs are pruned history from then on. Every open, bounded
    /// or not, whatever it selects, returns what it returns once storage has deleted the blobs,
    /// including a selection that ends exactly at the frontier. No open passes an operation of
    /// those blobs to its predicate.
    fn opens_after_prune_ignore_released_blobs<F, C>(journal_cfg: C::Config)
    where
        F: Family + PartialEq,
        C: Backing<ParkedContext, Item = TestOp<F>>,
    {
        let suffix = "prune-released";

        // Commits sit at 48, the last operation of the released blobs, at 60 and at 100.
        let store = move |context: Context, journal_cfg: C::Config| async move {
            let (context, removes) = ParkedContext::new(context.child("first"));
            let mut journal = ParkedJournal::<F, C>::new(
                context,
                merkle_config(suffix),
                journal_cfg,
                any_op::<F>,
                ForwardFold,
            )
            .await
            .unwrap();
            for op in tagged_ops::<F>(101, &[(48, 1), (60, 2), (100, 3)]) {
                (journal, _) = journal.append(&op).await.unwrap();
            }
            journal = journal.sync().await.unwrap();
            let (journal, boundary) = journal.prune(Location::new(50)).await.unwrap();
            assert_eq!(boundary, Location::new(50));
            assert_eq!(journal.frontier.location(), Location::new(49));
            assert!(!removes.is_empty());
            (journal, removes)
        };
        let commit: fn(&TestOp<F>) -> bool = |op| op.is_commit();
        let cases: [OpenCase<F>; 21] = [
            ("unbounded, any commit", None, commit, Expected::End(101)),
            (
                "unbounded, no retained item",
                None,
                retained::<F, false>,
                Expected::ItemPruned,
            ),
            (
                "cap 30, any retained item",
                Some(30),
                retained::<F, true>,
                Expected::ItemPruned,
            ),
            (
                "cap 49, any retained item",
                Some(49),
                retained::<F, true>,
                Expected::ItemPruned,
            ),
            (
                "cap 55, no retained item",
                Some(55),
                retained::<F, false>,
                Expected::ItemPruned,
            ),
            (
                "cap 55, any retained item",
                Some(55),
                retained::<F, true>,
                Expected::End(55),
            ),
            (
                "unbounded, only the released commit",
                None,
                tagged::<F, 1>,
                Expected::ItemPruned,
            ),
            ("unbounded, no item", None, no_op::<F>, Expected::ItemPruned),
            (
                "cap 0, any item",
                Some(0),
                any_op::<F>,
                Expected::ItemPruned,
            ),
            ("cap 0, any commit", Some(0), commit, Expected::ItemPruned),
            (
                "cap 30, any item",
                Some(30),
                any_op::<F>,
                Expected::ItemPruned,
            ),
            (
                "cap 48, any item",
                Some(48),
                any_op::<F>,
                Expected::ItemPruned,
            ),
            ("cap 48, any commit", Some(48), commit, Expected::ItemPruned),
            (
                "cap 49, any item",
                Some(49),
                any_op::<F>,
                Expected::ItemPruned,
            ),
            ("cap 49, any commit", Some(49), commit, Expected::ItemPruned),
            ("cap 50, any item", Some(50), any_op::<F>, Expected::End(50)),
            ("cap 50, any commit", Some(50), commit, Expected::ItemPruned),
            ("cap 61, any commit", Some(61), commit, Expected::End(61)),
            ("cap 100, any commit", Some(100), commit, Expected::End(61)),
            (
                "cap 100, only the released commit",
                Some(100),
                tagged::<F, 1>,
                Expected::ItemPruned,
            ),
            ("cap 101, any commit", Some(101), commit, Expected::End(101)),
        ];
        opens_ignore_released_blobs::<F, C, _, _>(suffix, journal_cfg, store, &cases);
    }

    #[test_traced]
    fn test_opens_after_prune_ignore_released_blobs_fixed_mmr() {
        opens_after_prune_ignore_released_blobs::<
            mmr::Family,
            ContiguousJournal<ParkedContext, TestOp<mmr::Family>>,
        >(journal_config("prune-released"));
    }

    #[test_traced]
    fn test_opens_after_prune_ignore_released_blobs_fixed_mmb() {
        opens_after_prune_ignore_released_blobs::<
            mmb::Family,
            ContiguousJournal<ParkedContext, TestOp<mmb::Family>>,
        >(journal_config("prune-released"));
    }

    #[test_traced]
    fn test_opens_after_prune_ignore_released_blobs_variable_mmr() {
        opens_after_prune_ignore_released_blobs::<
            mmr::Family,
            VariableJournal<ParkedContext, TestOp<mmr::Family>>,
        >(variable_journal_config("prune-released"));
    }

    #[test_traced]
    fn test_opens_after_prune_ignore_released_blobs_variable_mmb() {
        opens_after_prune_ignore_released_blobs::<
            mmb::Family,
            VariableJournal<ParkedContext, TestOp<mmb::Family>>,
        >(variable_journal_config("prune-released"));
    }

    /// A prune to the journal's end, at a blob boundary, retains no operation and writes the
    /// frontier at the append position. An unbounded open keeps that position whatever its
    /// predicate matches, and a bounded open is rejected, with the released blobs on disk as once
    /// storage has deleted them.
    fn opens_after_full_prune_ignore_released_blobs<F, C>(journal_cfg: C::Config)
    where
        F: Family + PartialEq,
        C: Backing<ParkedContext, Item = TestOp<F>>,
    {
        let suffix = "full-prune-released";

        // Fourteen blobs of 7 hold 98 operations, the last of them a commit.
        let store = move |context: Context, journal_cfg: C::Config| async move {
            let (context, removes) = ParkedContext::new(context.child("first"));
            let mut journal = ParkedJournal::<F, C>::new(
                context,
                merkle_config(suffix),
                journal_cfg,
                any_op::<F>,
                ForwardFold,
            )
            .await
            .unwrap();
            for op in tagged_ops::<F>(98, &[(97, 1)]) {
                (journal, _) = journal.append(&op).await.unwrap();
            }
            journal = journal.sync().await.unwrap();
            let (journal, boundary) = journal.prune(Location::new(98)).await.unwrap();
            assert_eq!(boundary, Location::new(98));
            assert_eq!(journal.frontier.location(), Location::new(98));
            assert!(!removes.is_empty());
            (journal, removes)
        };
        let commit: fn(&TestOp<F>) -> bool = |op| op.is_commit();
        let cases: [OpenCase<F>; 4] = [
            ("unbounded, any commit", None, commit, Expected::End(98)),
            ("unbounded, no item", None, no_op::<F>, Expected::End(98)),
            (
                "cap 98, any item",
                Some(98),
                any_op::<F>,
                Expected::ItemPruned,
            ),
            (
                "cap 97, any item",
                Some(97),
                any_op::<F>,
                Expected::ItemPruned,
            ),
        ];
        opens_ignore_released_blobs::<F, C, _, _>(suffix, journal_cfg, store, &cases);
    }

    #[test_traced]
    fn test_opens_after_full_prune_ignore_released_blobs_fixed_mmr() {
        opens_after_full_prune_ignore_released_blobs::<
            mmr::Family,
            ContiguousJournal<ParkedContext, TestOp<mmr::Family>>,
        >(journal_config("full-prune-released"));
    }

    #[test_traced]
    fn test_opens_after_full_prune_ignore_released_blobs_fixed_mmb() {
        opens_after_full_prune_ignore_released_blobs::<
            mmb::Family,
            ContiguousJournal<ParkedContext, TestOp<mmb::Family>>,
        >(journal_config("full-prune-released"));
    }

    #[test_traced]
    fn test_opens_after_full_prune_ignore_released_blobs_variable_mmr() {
        opens_after_full_prune_ignore_released_blobs::<
            mmr::Family,
            VariableJournal<ParkedContext, TestOp<mmr::Family>>,
        >(variable_journal_config("full-prune-released"));
    }

    #[test_traced]
    fn test_opens_after_full_prune_ignore_released_blobs_variable_mmb() {
        opens_after_full_prune_ignore_released_blobs::<
            mmb::Family,
            VariableJournal<ParkedContext, TestOp<mmb::Family>>,
        >(variable_journal_config("full-prune-released"));
    }

    /// Store 21 operations in three blobs of 7, then build a journal over `start..21` from the
    /// stored operations as a state sync does and record its boundary, with every deletion
    /// parked. Commits sit at 5, 7, 9 and 20.
    async fn synced_store<F, C>(
        context: Context,
        suffix: &'static str,
        journal_cfg: C::Config,
        start: u64,
    ) -> (ParkedJournal<F, C>, ParkedRemoves)
    where
        F: Family + PartialEq,
        C: Backing<ParkedContext, Item = TestOp<F>>,
    {
        let (first, _) = ParkedContext::new(context.child("first"));
        let mut journal = ParkedJournal::<F, C>::new(
            first,
            merkle_config(suffix),
            journal_cfg.clone(),
            any_op::<F>,
            ForwardFold,
        )
        .await
        .unwrap();
        for op in tagged_ops::<F>(21, &[(5, 1), (7, 2), (9, 4), (20, 3)]) {
            (journal, _) = journal.append(&op).await.unwrap();
        }
        journal = journal.sync().await.unwrap();
        let start = Location::new(start);
        let pins = journal.pinned_nodes_at(start).await.unwrap();
        drop(journal);

        // The import records nothing and releases nothing until its boundary is persisted.
        let (context, removes) = ParkedContext::new(context.child("sync"));
        let synced = init_sync::<_, C>(context.child("items"), journal_cfg, *start..21)
            .await
            .unwrap();
        let journal = ParkedJournal::<F, C>::from_components(
            context.child("import"),
            &merkle_config(suffix),
            synced,
            StandardHasher::new(ForwardFold),
            start,
            pins,
            APPLY_BATCH_SIZE,
        )
        .await
        .unwrap();
        assert!(removes.is_empty());
        let journal = journal.persist_boundary().await.unwrap();
        assert_eq!(journal.bounds(), *start..21);
        (journal.sync().await.unwrap(), removes)
    }

    /// A state sync over `10..21` that reuses the stored operations writes the frontier at 10 and
    /// releases the first operation blob. Operations before 10 are pruned history from then on,
    /// including those the blob holding the frontier still stores. Every open returns what it
    /// returns once storage has deleted the released blob.
    fn opens_after_sync_ignore_released_blobs<F, C>(journal_cfg: C::Config)
    where
        F: Family + PartialEq,
        C: Backing<ParkedContext, Item = TestOp<F>>,
    {
        let suffix = "sync-released";
        let store = move |context: Context, journal_cfg: C::Config| async move {
            let (journal, removes) = synced_store::<F, C>(context, suffix, journal_cfg, 10).await;
            assert_eq!(journal.frontier.location(), Location::new(10));
            assert_eq!(journal.retained_start(), Location::new(7));
            assert!(!removes.is_empty());
            (journal, removes)
        };
        let commit: fn(&TestOp<F>) -> bool = |op| op.is_commit();
        let cases: [OpenCase<F>; 10] = [
            ("unbounded, any commit", None, commit, Expected::End(21)),
            (
                "unbounded, only the released commit",
                None,
                tagged::<F, 1>,
                Expected::ItemPruned,
            ),
            (
                "cap 6, any item",
                Some(6),
                any_op::<F>,
                Expected::ItemPruned,
            ),
            (
                "cap 20, only the last commit",
                Some(20),
                tagged::<F, 3>,
                Expected::ItemPruned,
            ),
            (
                "cap 10, only the released commit",
                Some(10),
                tagged::<F, 1>,
                Expected::ItemPruned,
            ),
            (
                "cap 8, the commit at 7",
                Some(8),
                tagged::<F, 2>,
                Expected::ItemPruned,
            ),
            (
                "cap 10, the commit at 9",
                Some(10),
                tagged::<F, 4>,
                Expected::ItemPruned,
            ),
            (
                "cap 10, any item",
                Some(10),
                any_op::<F>,
                Expected::ItemPruned,
            ),
            ("cap 11, any item", Some(11), any_op::<F>, Expected::End(11)),
            (
                "cap 21, the last commit",
                Some(21),
                tagged::<F, 3>,
                Expected::End(21),
            ),
        ];
        opens_ignore_released_blobs::<F, C, _, _>(suffix, journal_cfg, store, &cases);
    }

    #[test_traced]
    fn test_opens_after_sync_ignore_released_blobs_fixed_mmr() {
        opens_after_sync_ignore_released_blobs::<
            mmr::Family,
            ContiguousJournal<ParkedContext, TestOp<mmr::Family>>,
        >(journal_config("sync-released"));
    }

    #[test_traced]
    fn test_opens_after_sync_ignore_released_blobs_fixed_mmb() {
        opens_after_sync_ignore_released_blobs::<
            mmb::Family,
            ContiguousJournal<ParkedContext, TestOp<mmb::Family>>,
        >(journal_config("sync-released"));
    }

    #[test_traced]
    fn test_opens_after_sync_ignore_released_blobs_variable_mmr() {
        opens_after_sync_ignore_released_blobs::<
            mmr::Family,
            VariableJournal<ParkedContext, TestOp<mmr::Family>>,
        >(variable_journal_config("sync-released"));
    }

    #[test_traced]
    fn test_opens_after_sync_ignore_released_blobs_variable_mmb() {
        opens_after_sync_ignore_released_blobs::<
            mmb::Family,
            VariableJournal<ParkedContext, TestOp<mmb::Family>>,
        >(variable_journal_config("sync-released"));
    }

    /// A state sync over `3..21` that reuses the stored operations writes the frontier inside the
    /// first operation blob and releases nothing. History still starts at the first item, so an
    /// open that selects no item empties the journal and discards the frontier.
    fn open_without_match_after_sync_inside_first_blob_empties<F, C>(journal_cfg: C::Config)
    where
        F: Family + PartialEq,
        C: Backing<ParkedContext, Item = TestOp<F>>,
    {
        let suffix = "sync-inside-first-blob";
        let executor = deterministic::Runner::default();
        let (fresh_root, checkpoint) = executor.start_and_recover({
            let journal_cfg = journal_cfg.clone();
            move |context| async move {
                let fresh =
                    create_empty_journal::<F>(context.child("fresh"), "sync-inside-fresh").await;
                let fresh_root = fresh.root(0).unwrap();
                fresh.destroy().await.unwrap();
                let (journal, removes) =
                    synced_store::<F, C>(context, suffix, journal_cfg, 3).await;
                assert_eq!(journal.frontier.location(), Location::new(3));
                assert_eq!(journal.retained_start(), Location::new(0));
                assert!(removes.is_empty());
                drop(journal);
                fresh_root
            }
        });
        deterministic::Runner::from(checkpoint).start(move |context| async move {
            // The last commit ends at 21, so a cap of 20 selects no item.
            let (context, _) = ParkedContext::new(context.child("open"));
            let opened =
                open_outcome::<F, C>(context, suffix, journal_cfg, Some(20), tagged::<F, 3>).await;
            let (end, root, _) = opened.expect("a journal whose history starts at zero is emptied");
            assert_eq!(end, 0);
            assert_eq!(root, fresh_root);
        });
    }

    #[test_traced]
    fn test_open_without_match_after_sync_inside_first_blob_empties_fixed_mmr() {
        open_without_match_after_sync_inside_first_blob_empties::<
            mmr::Family,
            ContiguousJournal<ParkedContext, TestOp<mmr::Family>>,
        >(journal_config("sync-inside-first-blob"));
    }

    #[test_traced]
    fn test_open_without_match_after_sync_inside_first_blob_empties_fixed_mmb() {
        open_without_match_after_sync_inside_first_blob_empties::<
            mmb::Family,
            ContiguousJournal<ParkedContext, TestOp<mmb::Family>>,
        >(journal_config("sync-inside-first-blob"));
    }

    #[test_traced]
    fn test_open_without_match_after_sync_inside_first_blob_empties_variable_mmr() {
        open_without_match_after_sync_inside_first_blob_empties::<
            mmr::Family,
            VariableJournal<ParkedContext, TestOp<mmr::Family>>,
        >(variable_journal_config("sync-inside-first-blob"));
    }

    #[test_traced]
    fn test_open_without_match_after_sync_inside_first_blob_empties_variable_mmb() {
        open_without_match_after_sync_inside_first_blob_empties::<
            mmb::Family,
            VariableJournal<ParkedContext, TestOp<mmb::Family>>,
        >(variable_journal_config("sync-inside-first-blob"));
    }

    /// [BackingRecovery::retained_start_at] names the blob that holds a position, or the newest
    /// blob in storage when the position lies past it, counts the blobs an opening cap excludes,
    /// and never returns less than the recovered start.
    fn retained_start_at_follows_stored_blobs<C>(journal_cfg: fn(&str) -> C::Config)
    where
        C: Backing<Context, Item = TestOp<mmr::Family>>,
    {
        deterministic::Runner::default().start(|context| async move {
            // Thirty operations from zero fill four blobs of 7 and start a fifth at 28.
            let cfg = journal_cfg("retained-start-zero");
            let mut journal = C::clear(context.child("zero"), cfg.clone(), 0)
                .await
                .unwrap()
                .finish(0)
                .await
                .unwrap();
            for i in 0..30u8 {
                (journal, _) = journal.append(&create_operation(i)).await.unwrap();
            }
            drop(journal.sync().await.unwrap());
            for (label, max_size) in [("all", None), ("none", Some(0)), ("some", Some(10))] {
                let recovery = C::recover(
                    context.child("recover").with_attribute("cap", label),
                    cfg.clone(),
                    max_size,
                )
                .await
                .unwrap();
                for (position, start) in [
                    (0, 0),
                    (6, 0),
                    (7, 7),
                    (20, 14),
                    (28, 28),
                    (29, 28),
                    (1_000, 28),
                ] {
                    assert_eq!(
                        recovery.retained_start_at(position),
                        start,
                        "{label} {position}"
                    );
                }
            }

            // Twenty operations from 10 start inside the blob that holds 7..14.
            let cfg = journal_cfg("retained-start-inside");
            let mut journal = C::clear(context.child("inside"), cfg.clone(), 10)
                .await
                .unwrap()
                .finish(10)
                .await
                .unwrap();
            for i in 10..30u8 {
                (journal, _) = journal.append(&create_operation(i)).await.unwrap();
            }
            drop(journal.sync().await.unwrap());
            let recovery = C::recover(context.child("recover_inside"), cfg, None)
                .await
                .unwrap();
            assert_eq!(recovery.bounds(), 10..30);
            for (position, start) in [(0, 10), (13, 10), (14, 14), (1_000, 28)] {
                assert_eq!(recovery.retained_start_at(position), start, "{position}");
            }
        });
    }

    #[test_traced]
    fn test_retained_start_at_follows_stored_blobs_fixed() {
        retained_start_at_follows_stored_blobs::<ContiguousJournal<Context, TestOp<mmr::Family>>>(
            journal_config,
        );
    }

    #[test_traced]
    fn test_retained_start_at_follows_stored_blobs_variable() {
        retained_start_at_follows_stored_blobs::<VariableJournal<Context, TestOp<mmr::Family>>>(
            variable_journal_config,
        );
    }

    /// A prune returns once the blobs it releases are submitted for deletion. A reopen after a
    /// crash starts at the frontier and submits the deletion again without waiting for it.
    fn prune_and_reopen_leave_deletion_to_storage<F: Family + PartialEq>() {
        type Ops<F> = ContiguousJournal<ParkedContext, TestOp<F>>;
        let suffix = "leave-deletion";
        let partition = format!("journal-{suffix}-blobs");
        let executor = deterministic::Runner::default();
        let (root, checkpoint) = executor.start_and_recover({
            let partition = partition.clone();
            move |context| async move {
                let (parked, removes) = ParkedContext::new(context.child("first"));
                let mut journal = ParkedJournal::<F, Ops<F>>::new(
                    parked,
                    merkle_config(suffix),
                    journal_config(suffix),
                    any_op::<F>,
                    ForwardFold,
                )
                .await
                .unwrap();
                for op in tagged_ops::<F>(101, &[(100, 1)]) {
                    (journal, _) = journal.append(&op).await.unwrap();
                }
                journal = journal.sync().await.unwrap();

                // The prune returns with its deletion submitted and every blob still stored.
                let (journal, boundary) = journal.prune(Location::new(50)).await.unwrap();
                let removals = journal.removals();
                assert_eq!(boundary, Location::new(50));
                assert_eq!(removes.len(), 1);
                assert!(removals.peek().is_none());
                assert!(journal.removals().peek().is_none());
                assert_eq!(context.scan(&partition).await.unwrap().len(), 15);
                journal.root(0).unwrap()
            }
        });
        deterministic::Runner::from(checkpoint).start(|context| async move {
            // The reopened journal starts at the frontier and submits the deletion again.
            let (parked, removes) = ParkedContext::new(context.child("second"));
            let journal = ParkedJournal::<F, Ops<F>>::new(
                parked,
                merkle_config(suffix),
                journal_config(suffix),
                any_op::<F>,
                ForwardFold,
            )
            .await
            .unwrap();
            assert_eq!(journal.bounds(), 49..101);
            assert_eq!(journal.root(0).unwrap(), root);
            assert_eq!(removes.len(), 1);
            assert_eq!(context.scan(&partition).await.unwrap().len(), 15);

            // Storage deletes the released blobs and completes the removal.
            removes.release(&context).await;
            journal.wait_for_removals().await.unwrap();
            assert_eq!(context.scan(&partition).await.unwrap().len(), 8);
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_prune_and_reopen_leave_deletion_to_storage_mmr() {
        prune_and_reopen_leave_deletion_to_storage::<mmr::Family>();
    }

    #[test_traced]
    fn test_prune_and_reopen_leave_deletion_to_storage_mmb() {
        prune_and_reopen_leave_deletion_to_storage::<mmb::Family>();
    }

    /// A destroy waiting on a deletion that fails reports it before changing anything, so the
    /// journal and its frontier reopen as they were.
    fn destroy_reports_pending_removal_failure<F: Family + PartialEq>() {
        type Ops<F> = ContiguousJournal<ParkedContext, TestOp<F>>;
        deterministic::Runner::default().start(|context| async move {
            let suffix = "destroy-pending-failure";
            let (parked, removes) = ParkedContext::new(context.child("first"));
            let mut journal = ParkedJournal::<F, Ops<F>>::new(
                parked,
                merkle_config(suffix),
                journal_config(suffix),
                any_op::<F>,
                ForwardFold,
            )
            .await
            .unwrap();
            for op in tagged_ops::<F>(101, &[(100, 1)]) {
                (journal, _) = journal.append(&op).await.unwrap();
            }
            journal = journal.sync().await.unwrap();
            let root = journal.root(0).unwrap();
            let (journal, _) = journal.prune(Location::new(50)).await.unwrap();
            assert_eq!(removes.len(), 1);
            let destroy = context
                .child("destroy")
                .spawn(move |_| async move { journal.destroy().await });

            // Fail the deletion once the destroy waits on it.
            context.sleep(Duration::from_millis(10)).await;
            context.storage_fault_config().write().remove_rate = Some(probability!(1.0));
            removes.release(&context).await;
            *context.storage_fault_config().write() = deterministic::FaultConfig::default();
            assert!(matches!(
                destroy.await.unwrap(),
                Err(Error::Journal(JournalError::Removal(_)))
            ));

            // The journal reopens at its frontier with the same root and every operation from
            // there.
            let journal = create_empty_journal::<F>(context.child("reopen"), suffix).await;
            assert_eq!(journal.bounds(), 49..101);
            assert_eq!(journal.root(0).unwrap(), root);
            assert_eq!(journal.read(49).await.unwrap(), create_operation::<F>(49));
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_destroy_reports_pending_removal_failure_mmr() {
        destroy_reports_pending_removal_failure::<mmr::Family>();
    }

    #[test_traced]
    fn test_destroy_reports_pending_removal_failure_mmb() {
        destroy_reports_pending_removal_failure::<mmb::Family>();
    }

    /// Storage that parks the blob opens of the partitions it defers, so a blob's creation can stay
    /// in flight.
    type OpenParkedContext = commonware_runtime::mocks::DeferredOpenContext<Context>;

    /// The sorted indices of the blobs in `partition`.
    async fn blob_indices(context: &Context, partition: &str) -> Vec<u64> {
        let mut blobs: Vec<u64> = context
            .scan(partition)
            .await
            .unwrap()
            .into_iter()
            .map(|name| u64::from_be_bytes(name.try_into().unwrap()))
            .collect();
        blobs.sort_unstable();
        blobs
    }

    /// A crash can leave the operation journal with a sealed blob and no successor, since a
    /// rollover seals the full blob before its successor is created. Whether or not the successor
    /// exists at the crash, the reopened journal holds every synced operation and the same root
    /// beside a frontier still at genesis.
    #[test_traced]
    fn test_crash_before_successor_exists() {
        type Ops = ContiguousJournal<OpenParkedContext, TestOp<mmr::Family>>;
        let suffix = "pending_successor";
        let partition = format!("journal-{suffix}-blobs");
        for created in [false, true] {
            let executor = deterministic::Runner::default();
            let (root, checkpoint) = executor.start_and_recover({
                let partition = partition.clone();
                move |context| async move {
                    let (opening, opens) = OpenParkedContext::new(context.child("first"));
                    let mut journal = Journal::<mmr::Family, _, Ops, Sha256, Sequential>::new(
                        opening,
                        merkle_config(suffix),
                        journal_config(suffix),
                        |op: &TestOp<mmr::Family>| op.is_commit(),
                        ForwardFold,
                    )
                    .await
                    .unwrap();

                    // Seven operations fill the first blob. Polling the sync handle makes them
                    // durable and starts the successor's creation, which stays parked.
                    opens.defer(&partition);
                    for i in 0..6 {
                        (journal, _) = journal.append(&create_operation(i)).await.unwrap();
                    }
                    (journal, _) = journal
                        .append(&TestOp::Commit(None, Location::new(0)))
                        .await
                        .unwrap();
                    let mut handle;
                    (journal, handle) = journal.start_sync().await.unwrap();
                    assert!((&mut handle).now_or_never().is_none());
                    assert_eq!(opens.parked(&partition), 1);
                    let root = journal.root(0).unwrap();

                    // The successor exists at the crash only when `created` is set.
                    if created {
                        drop(context.open(&partition, &1u64.to_be_bytes()).await.unwrap());
                    }
                    let expected: &[u64] = if created { &[0, 1] } else { &[0] };
                    assert_eq!(blob_indices(&context, &partition).await, expected);
                    drop(journal);
                    root
                }
            });

            deterministic::Runner::from(checkpoint).start(|context| async move {
                let mut journal =
                    create_empty_journal::<mmr::Family>(context.child("second"), suffix).await;
                assert_eq!(journal.bounds(), 0..7, "created={created}");
                assert_eq!(journal.root(0).unwrap(), root, "created={created}");
                assert_eq!(journal.frontier.location(), Location::new(0));
                for i in 0..6 {
                    assert_eq!(journal.read(i.into()).await.unwrap(), create_operation(i));
                }

                // The reopened journal appends into the successor and stays durable.
                let location;
                (journal, location) = journal.append(&create_operation(7)).await.unwrap();
                assert_eq!(location, Location::new(7));
                journal = journal.sync().await.unwrap();
                journal.destroy().await.unwrap();
            });
        }
    }

    /// How a store of seven operations in one full blob ends.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FullBlob {
        /// A sync made the blob durable, and the successor's creation failed. No prune ran.
        Synced,
        /// A prune to 7 then wrote the frontier at the blob's end, found the successor's creation
        /// failed, and stopped before releasing the blob.
        PrunedWithoutSuccessor,
        /// A prune to 7 then wrote the frontier, created the successor and released the blob,
        /// whose deletion never ran.
        PrunedWithSuccessor,
    }

    /// Store seven operations, the last a commit, in the first blob of a journal over
    /// `journal_cfg` and leave the store as `image` describes. Returns the root.
    async fn store_full_blob<F, C>(
        context: &Context,
        suffix: &str,
        journal_cfg: C::Config,
        partitions: &[String],
        image: FullBlob,
    ) -> Digest
    where
        F: Family + PartialEq,
        C: Backing<ParkedContext, Item = TestOp<F>>,
    {
        let (parked, _) = ParkedContext::new(context.child("first"));
        let mut journal = ParkedJournal::<F, C>::new(
            parked,
            merkle_config(suffix),
            journal_cfg,
            |op: &TestOp<F>| op.is_commit(),
            ForwardFold,
        )
        .await
        .unwrap();
        for op in tagged_ops::<F>(7, &[(6, 0)]) {
            (journal, _) = journal.append(&op).await.unwrap();
        }
        let root = journal.root(0).unwrap();

        // Storage fails every creation unless the prune is to create the successor. The sync does
        // not report a failed creation.
        if image != FullBlob::PrunedWithSuccessor {
            context.storage_fault_config().write().open_rate = Some(probability!(1.0));
        }
        journal = journal.sync().await.unwrap();
        let successor = match image {
            FullBlob::Synced => false,
            FullBlob::PrunedWithoutSuccessor => {
                let result = journal.prune(Location::new(7)).await;
                assert!(
                    matches!(result, Err(Error::Journal(JournalError::Runtime(_)))),
                    "{result:?}"
                );
                false
            }
            FullBlob::PrunedWithSuccessor => {
                let (_, boundary) = journal.prune(Location::new(7)).await.unwrap();
                assert_eq!(boundary, Location::new(7));
                true
            }
        };
        *context.storage_fault_config().write() = deterministic::FaultConfig::default();
        let expected: &[u64] = if successor { &[0, 1] } else { &[0] };
        for partition in partitions {
            assert_eq!(
                blob_indices(context, partition).await,
                expected,
                "{partition}"
            );
        }
        root
    }

    /// An append that fills a blob leaves the blob's successor to be created later, so the newest
    /// stored blob can be full with no successor. Storage fails every creation here, so a sync
    /// makes the seven operations of the first blob durable and leaves that state. When `pruned`
    /// is set, a prune to 7 then writes the frontier at the blob's end and fails before it
    /// releases the blob.
    ///
    /// The full newest blob is never released history: recovery's retained start stays at its
    /// first operation. The reopen creates the successor. Without the frontier the journal
    /// reopens with every operation and the same root, and the next prune releases the blob. With
    /// it the reopen is fully pruned at 7, as after a prune interrupted before its release, and
    /// releases the blob itself.
    fn full_newest_blob_without_successor_is_retained<F, C>(
        journal_cfg: C::Config,
        partitions: Vec<String>,
    ) where
        F: Family + PartialEq,
        C: Backing<ParkedContext, Item = TestOp<F>>,
    {
        let suffix = "full-newest-blob";
        let commit: fn(&TestOp<F>) -> bool = |op| op.is_commit();
        let ops = tagged_ops::<F>(7, &[(6, 0)]);
        for pruned in [false, true] {
            let image = if pruned {
                FullBlob::PrunedWithoutSuccessor
            } else {
                FullBlob::Synced
            };
            let executor = deterministic::Runner::default();
            let (root, checkpoint) = executor.start_and_recover({
                let (journal_cfg, partitions) = (journal_cfg.clone(), partitions.clone());
                move |context| async move {
                    store_full_blob::<F, C>(&context, suffix, journal_cfg, &partitions, image).await
                }
            });

            let (journal_cfg, partitions, ops) =
                (journal_cfg.clone(), partitions.clone(), ops.clone());
            deterministic::Runner::from(checkpoint).start(move |context| async move {
                let (recovering, _) = ParkedContext::new(context.child("recover"));
                let recovery = C::recover(recovering, journal_cfg.clone(), None)
                    .await
                    .unwrap();
                assert_eq!(recovery.bounds(), 0..7, "pruned={pruned}");
                assert_eq!(recovery.retained_start_at(7), 0, "pruned={pruned}");
                drop(recovery);

                // An open bounded at the frontier is rejected, as after any prune to 7.
                if pruned {
                    let (opening, _) = ParkedContext::new(context.child("bounded"));
                    let opened =
                        open_outcome::<F, C>(opening, suffix, journal_cfg.clone(), Some(7), commit)
                            .await;
                    assert!(Expected::ItemPruned.matches(&opened), "{opened:?}");
                }

                // The reopen creates the successor and keeps the root.
                let (parked, removes) = ParkedContext::new(context.child("open"));
                let mut journal = ParkedJournal::<F, C>::new(
                    parked,
                    merkle_config(suffix),
                    journal_cfg,
                    commit,
                    ForwardFold,
                )
                .await
                .unwrap();
                assert_eq!(journal.root(0).unwrap(), root, "pruned={pruned}");
                for partition in &partitions {
                    assert_eq!(
                        blob_indices(&context, partition).await,
                        [0, 1],
                        "{partition}"
                    );
                }
                if !pruned {
                    assert_eq!(journal.bounds(), 0..7);
                    for (position, op) in ops.iter().enumerate() {
                        assert_eq!(journal.read(position as u64).await.unwrap(), *op);
                    }
                    assert!(removes.is_empty());
                    let boundary;
                    (journal, boundary) = journal.prune(Location::new(7)).await.unwrap();
                    assert_eq!(boundary, Location::new(7));
                }

                // The full blob is released, and the journal appends into its successor.
                assert_eq!(journal.bounds(), 7..7, "pruned={pruned}");
                assert_eq!(journal.frontier.location(), Location::new(7));
                assert_eq!(removes.len(), 1, "pruned={pruned}");
                removes.release(&context).await;
                journal.wait_for_removals().await.unwrap();
                for partition in &partitions {
                    assert_eq!(blob_indices(&context, partition).await, [1], "{partition}");
                }
                let (journal, location) = journal.append(&create_operation(7)).await.unwrap();
                assert_eq!(location, Location::new(7));
                journal.destroy().await.unwrap();
            });
        }
    }

    #[test_traced]
    fn test_full_newest_blob_without_successor_is_retained_fixed_mmr() {
        full_newest_blob_without_successor_is_retained::<
            mmr::Family,
            ContiguousJournal<ParkedContext, TestOp<mmr::Family>>,
        >(
            journal_config("full-newest-blob"),
            vec!["journal-full-newest-blob-blobs".into()],
        );
    }

    #[test_traced]
    fn test_full_newest_blob_without_successor_is_retained_fixed_mmb() {
        full_newest_blob_without_successor_is_retained::<
            mmb::Family,
            ContiguousJournal<ParkedContext, TestOp<mmb::Family>>,
        >(
            journal_config("full-newest-blob"),
            vec!["journal-full-newest-blob-blobs".into()],
        );
    }

    #[test_traced]
    fn test_full_newest_blob_without_successor_is_retained_variable_mmr() {
        full_newest_blob_without_successor_is_retained::<
            mmr::Family,
            VariableJournal<ParkedContext, TestOp<mmr::Family>>,
        >(
            variable_journal_config("full-newest-blob"),
            vec![
                "journal-full-newest-blob_data".into(),
                "journal-full-newest-blob_offsets-blobs".into(),
            ],
        );
    }

    #[test_traced]
    fn test_full_newest_blob_without_successor_is_retained_variable_mmb() {
        full_newest_blob_without_successor_is_retained::<
            mmb::Family,
            VariableJournal<ParkedContext, TestOp<mmb::Family>>,
        >(
            variable_journal_config("full-newest-blob"),
            vec![
                "journal-full-newest-blob_data".into(),
                "journal-full-newest-blob_offsets-blobs".into(),
            ],
        );
    }

    /// A frontier at the end of a full first blob, written by a prune to 7. Once storage holds the
    /// blob's successor, the blob's operations are pruned history: an open capped below the
    /// frontier that matches no operation is rejected as pruned and leaves the store to reopen
    /// unchanged. While storage holds the full blob without its successor, history still starts
    /// at the first operation (see [BackingRecovery::retained_start_at]), so the same open
    /// empties the journal and discards the frontier.
    fn capped_open_below_full_blob_frontier_depends_on_successor<C>(
        journal_cfg: C::Config,
        partitions: Vec<String>,
    ) where
        C: Backing<ParkedContext, Item = TestOp<mmr::Family>>,
    {
        let suffix = "full-blob-frontier";
        let commit: fn(&TestOp<mmr::Family>) -> bool = |op| op.is_commit();
        let images = [
            FullBlob::PrunedWithoutSuccessor,
            FullBlob::PrunedWithSuccessor,
        ];
        for (image, cap) in images
            .into_iter()
            .flat_map(|image| [(image, 0), (image, 3)])
        {
            let executor = deterministic::Runner::default();
            let (root, checkpoint) = executor.start_and_recover({
                let (journal_cfg, partitions) = (journal_cfg.clone(), partitions.clone());
                move |context| async move {
                    store_full_blob::<mmr::Family, C>(
                        &context,
                        suffix,
                        journal_cfg,
                        &partitions,
                        image,
                    )
                    .await
                }
            });

            let journal_cfg = journal_cfg.clone();
            deterministic::Runner::from(checkpoint).start(move |context| async move {
                let (opening, _) = ParkedContext::new(context.child("capped"));
                let capped = open_outcome::<mmr::Family, C>(
                    opening,
                    suffix,
                    journal_cfg.clone(),
                    Some(cap),
                    no_op::<mmr::Family>,
                )
                .await;
                let (opening, _) = ParkedContext::new(context.child("unbounded"));
                let reopened =
                    open_outcome::<mmr::Family, C>(opening, suffix, journal_cfg, None, commit)
                        .await
                        .unwrap();
                if image == FullBlob::PrunedWithSuccessor {
                    assert!(
                        Expected::ItemPruned.matches(&capped),
                        "{image:?}, cap {cap}: {capped:?}"
                    );
                    assert_eq!((reopened.0, reopened.1), (7, root), "{image:?}, cap {cap}");
                } else {
                    assert!(
                        Expected::End(0).matches(&capped),
                        "{image:?}, cap {cap}: {capped:?}"
                    );
                    assert_eq!(reopened.0, 0, "{image:?}, cap {cap}");
                    assert_ne!(reopened.1, root, "{image:?}, cap {cap}");
                }
            });
        }
    }

    #[test_traced]
    fn test_capped_open_below_full_blob_frontier_depends_on_successor_fixed() {
        capped_open_below_full_blob_frontier_depends_on_successor::<
            ContiguousJournal<ParkedContext, TestOp<mmr::Family>>,
        >(
            journal_config("full-blob-frontier"),
            vec!["journal-full-blob-frontier-blobs".into()],
        );
    }

    #[test_traced]
    fn test_capped_open_below_full_blob_frontier_depends_on_successor_variable() {
        capped_open_below_full_blob_frontier_depends_on_successor::<
            VariableJournal<ParkedContext, TestOp<mmr::Family>>,
        >(
            variable_journal_config("full-blob-frontier"),
            vec![
                "journal-full-blob-frontier_data".into(),
                "journal-full-blob-frontier_offsets-blobs".into(),
            ],
        );
    }
}
