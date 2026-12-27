//! Batch mutation API for Current QMDBs.
//!
//! Wraps the [`any::batch`] API.

#[commonware_macros::stability(ALPHA)]
use crate::journal::contiguous::{Many, variable};
pub use crate::qmdb::any::batch::Slot;
use crate::{
    Context,
    index::Unordered as UnorderedIndex,
    journal::contiguous::{Contiguous, Mutable},
    merkle::{
        self, Graftable, Location, Position, Readable,
        batch::MerkleizedBatch as GenericMerkleizedBatch, mem::Mem,
    },
    qmdb::{
        Error,
        any::{
            self,
            batch::{DiffEntry, Staged as AnyStaged},
            operation::{Operation, update},
        },
        bitmap::{Candidates, fill_from},
        chain::{Bounds, Compatible},
        current::{db::compute_ops_root_witness, grafting, proof::OpsRootWitness},
        floor::{Policy, Proportional},
        operation::Key,
        value::ValueEncoding,
    },
};
use ahash::AHashMap;
use commonware_codec::Codec;
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_utils::{
    Widen,
    bitmap::{self, Readable as _},
};
use core::{borrow::Borrow, num::NonZeroUsize, ops::Range};
use std::sync::Arc;

/// Speculative chunk-level bitmap overlay: materialized bytes for every chunk that differs from
/// the parent bitmap, which grafted leaf computation reads directly.
#[derive(Clone, Debug, Default)]
pub(crate) struct ChunkOverlay<const N: usize> {
    /// Dirty chunks: chunk_idx -> materialized chunk bytes.
    ///
    /// Iteration order is not observed by any consumer.
    pub(crate) chunks: AHashMap<usize, [u8; N]>,
    /// Total number of bits (parent + new operations).
    pub(crate) len: u64,
    /// The parent bitmap's dimensions, captured at construction.
    parent: Dimensions,
}

/// Parent-bitmap dimensions captured once per overlay. `chunk_mut` needs them on every newly
/// materialized chunk, so they are read once instead of per touched chunk. `len` is also the
/// size of the state the overlay was built on (see `BitmapView::trim_committed`).
#[derive(Clone, Copy, Debug, Default)]
struct Dimensions {
    len: u64,
    complete_chunks: usize,
    pruned_chunks: usize,
}

impl Dimensions {
    fn of<B: bitmap::Readable<N>, const N: usize>(base: &B) -> Self {
        Self {
            len: base.len(),
            complete_chunks: base.complete_chunks(),
            pruned_chunks: base.pruned_chunks(),
        }
    }
}

impl<const N: usize> ChunkOverlay<N> {
    const CHUNK_BITS: u64 = bitmap::Prunable::<N>::CHUNK_SIZE_BITS;

    /// Create an overlay of `len` total bits on top of `base`. The `base` handed to later
    /// `set_bit` / `clear_bit` / `chunk_mut` calls must be the bitmap given here.
    /// `capacity` estimates the number of distinct chunks the overlay will modify,
    /// including appended chunks.
    fn new<B: bitmap::Readable<N>>(base: &B, len: u64, capacity: usize) -> Self {
        // Every dirty chunk is unpruned and below len, including the final partial chunk.
        let parent = Dimensions::of(base);
        let max_chunks =
            usize::try_from(len.div_ceil(Self::CHUNK_BITS) - Widen::widen(parent.pruned_chunks))
                .unwrap_or(usize::MAX);
        Self {
            chunks: AHashMap::with_capacity(capacity.min(max_chunks)),
            len,
            parent,
        }
    }

    /// Load-or-create a chunk: returns a mutable reference to the materialized chunk bytes. On
    /// first access for an existing chunk, reads from `base`.
    fn chunk_mut<B: bitmap::Readable<N>>(&mut self, base: &B, idx: usize) -> &mut [u8; N] {
        let parent = self.parent;
        self.chunks.entry(idx).or_insert_with(|| {
            let base_has_partial = !parent.len.is_multiple_of(Self::CHUNK_BITS);
            if idx < parent.complete_chunks {
                base.get_chunk(idx)
            } else if idx == parent.complete_chunks && base_has_partial {
                base.last_chunk().0
            } else {
                bitmap::BitMap::<N>::EMPTY_CHUNK
            }
        })
    }

    /// Set a single bit (used for pushes and active operations).
    fn set_bit<B: bitmap::Readable<N>>(&mut self, base: &B, loc: u64) {
        let idx = bitmap::Prunable::<N>::to_chunk_index(loc);
        let rel = (loc % Self::CHUNK_BITS) as usize;
        let chunk = self.chunk_mut(base, idx);
        chunk[rel / 8] |= 1 << (rel % 8);
    }

    /// Clear a single bit (used for superseded locations). Skips locations in pruned chunks
    /// since those bits are already inactive.
    fn clear_bit<B: bitmap::Readable<N>>(&mut self, base: &B, loc: u64) {
        let idx = bitmap::Prunable::<N>::to_chunk_index(loc);
        if idx < self.parent.pruned_chunks {
            return;
        }
        let rel = (loc % Self::CHUNK_BITS) as usize;
        let chunk = self.chunk_mut(base, idx);
        chunk[rel / 8] &= !(1 << (rel % 8));
    }

    /// Get a dirty chunk's bytes, or `None` if unmodified.
    pub(crate) fn get(&self, idx: usize) -> Option<&[u8; N]> {
        self.chunks.get(&idx)
    }

    /// Number of complete chunks.
    pub(crate) const fn complete_chunks(&self) -> usize {
        (self.len / Self::CHUNK_BITS) as usize
    }
}

/// Bitmap-accelerated candidate scan over a [`BitmapView`]. Fills `out` with up to `limit` floor
/// candidates in `[floor, tip)`, returning the next scan location. Skips locations where the
/// view's bit is unset (including locations superseded by unapplied ancestors), avoiding I/O reads
/// for inactive operations. Produces the same sequence as repeatedly calling the `next_candidate`
/// test oracle over the view.
impl<F: Graftable, const N: usize> Candidates<F> for &BitmapView<'_, N> {
    const INCLUDES_ANCESTORS: bool = true;

    fn fill(
        &mut self,
        floor: Location<F>,
        tip: u64,
        limit: usize,
        out: &mut Vec<Location<F>>,
    ) -> Location<F> {
        Location::new(fill_from(*self, *floor, tip, limit, out))
    }
}

/// Reads nodes from a batch chain layered over the in-memory nodes of the tree it extends.
///
/// Nodes the chain appended or updated come from the chain, and every other position comes from
/// `base`.
struct Layered<'a, R: Readable, B> {
    batch: &'a R,
    base: &'a B,
}

impl<R: Readable, B: Readable<Family = R::Family, Digest = R::Digest>> Readable
    for Layered<'_, R, B>
{
    type Family = R::Family;
    type Digest = R::Digest;

    fn size(&self) -> Position<R::Family> {
        self.batch.size()
    }

    fn get_node(&self, pos: Position<R::Family>) -> Option<R::Digest> {
        if let Some(d) = self.batch.get_node(pos) {
            return Some(d);
        }
        self.base.get_node(pos)
    }
}

/// Result of merkleizing a batch.
type MerkleizeResult<F, H, U, const N: usize, S> =
    Result<Arc<MerkleizedBatch<F, H, U, N, S>>, Error<F>>;

#[commonware_macros::stability(ALPHA)]
type ProposalResult<F, H, U, const N: usize, S> = Result<Proposal<F, H, U, N, S>, Error<F>>;

#[commonware_macros::stability(ALPHA)]
type VariableDb<F, E, I, H, U, const N: usize, S> =
    super::db::Db<F, E, variable::Journal<E, Operation<F, U>>, I, H, U, N, S>;

/// A speculative tip with this batch's journal entries already encoded.
///
/// Inspect [Self::tip] before deciding whether to call [Self::apply]. Dropping a
/// proposal releases the extra buffer without changing the database. The tip
/// remains an ordinary speculative batch and can be used to build children.
#[commonware_macros::stability(ALPHA)]
pub struct Proposal<F: Graftable, H: Hasher, U: update::Update, const N: usize, S: Strategy>
where
    Operation<F, U>: Codec,
{
    tip: Arc<MerkleizedBatch<F, H, U, N, S>>,
    frames: Frames<Operation<F, U>>,
}

#[commonware_macros::stability(ALPHA)]
impl<F: Graftable, H: Hasher, U: update::Update, const N: usize, S: Strategy>
    Proposal<F, H, U, N, S>
where
    Operation<F, U>: Codec,
{
    /// Return the tip, including its root and the operation-root witness.
    pub const fn tip(&self) -> &Arc<MerkleizedBatch<F, H, U, N, S>> {
        &self.tip
    }

    /// Apply this proposal and any ancestors still pending. If a parent has
    /// already been applied, only the remaining suffix is appended. Use
    /// `commit` or `sync` to make the published state durable.
    ///
    /// # Errors
    ///
    /// A stale batch or a storage failure consumes the database.
    #[commonware_macros::boxed]
    pub async fn apply<E, I>(
        self,
        db: VariableDb<F, E, I, H, U, N, S>,
    ) -> Result<VariableDb<F, E, I, H, U, N, S>, Error<F>>
    where
        E: Context,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        db.apply_batch_using(self.tip, self.frames).await
    }

    async fn prepare<E, I>(
        inner: Arc<any::batch::MerkleizedBatch<F, H, U, S>>,
        db: &VariableDb<F, E, I, H, U, N, S>,
        parent: &Arc<GenericMerkleizedBatch<F, H::Digest, S>>,
        bitmap: BitmapView<'_, N>,
    ) -> Result<Self, Error<F>>
    where
        E: Context,
        I: UnorderedIndex<Value = Location<F>>,
    {
        // While a strategy job hashes the activity tree, this task can encode the operation log
        // without I/O. Parents can finalize before this batch. Encoding each batch once avoids
        // retaining another copy of every pending ancestor.
        let (_, items) = inner.operations();
        let (tip, encoded) = compute_current_layer_with(inner, db, parent, bitmap, || {
            db.any.log.journal.prepare_append(Many::Flat(&items))
        })
        .await?;
        Ok(Self {
            tip,
            frames: Frames {
                items,
                encoded: encoded?,
            },
        })
    }
}

/// Keep the source alive so a slice comparison identifies the exact operations.
#[commonware_macros::stability(ALPHA)]
struct Frames<T> {
    items: Arc<Vec<T>>,
    encoded: variable::PreparedAppend<T>,
}

#[commonware_macros::stability(ALPHA)]
impl<E: Context, T: commonware_codec::CodecShared>
    crate::journal::authenticated::AppendUsing<variable::Journal<E, T>> for Frames<T>
{
    async fn append(
        self,
        journal: variable::Journal<E, T>,
        items: Many<'_, T>,
    ) -> Result<(variable::Journal<E, T>, u64), crate::journal::Error> {
        if let Many::Nested([only]) = &items
            && std::ptr::eq(*only, self.items.as_slice())
        {
            return journal.append_prepared(self.encoded).await;
        }
        // Applying the youngest batch can include pending ancestors. Keep
        // the journal's one-call append of that entire validated suffix.
        drop(self);
        journal.append_many(items).await
    }
}

/// A speculative batch of mutations whose root digest has not yet been computed,
/// in contrast to [`MerkleizedBatch`].
///
/// Wraps a [`any::batch::UnmerkleizedBatch`] and adds bitmap and grafted tree parent state
/// needed to compute the current layer during [`merkleize`](Self::merkleize).
pub struct UnmerkleizedBatch<F, H, U, const N: usize, S: Strategy>
where
    F: Graftable,
    U: update::Update,
    H: Hasher,
    Operation<F, U>: Codec,
{
    /// The inner any-layer batch that handles mutations, journal, and floor walk.
    inner: any::batch::UnmerkleizedBatch<F, H, U, S>,

    /// Parent's grafted tree state.
    grafted_parent: Arc<merkle::batch::MerkleizedBatch<F, H::Digest, S>>,

    /// Parent's bitmap overlays, oldest first (see [`BitmapView`]).
    bitmap_parent: Overlays<N>,
}

/// Staged batch returned by [`UnmerkleizedBatch::stage`].
pub struct Staged<F, H, U, const N: usize, S: Strategy>
where
    F: Graftable,
    U: update::Update,
    H: Hasher,
    Operation<F, U>: Codec,
{
    inner: AnyStaged<F, H, U, S>,
    grafted_parent: Arc<merkle::batch::MerkleizedBatch<F, H::Digest, S>>,
    bitmap_parent: Overlays<N>,
}

/// A speculative batch of operations whose root digest has been computed, in contrast to
/// [`UnmerkleizedBatch`].
///
/// Wraps an [`any::batch::MerkleizedBatch`] and adds the bitmap and grafted tree state needed to
/// compute the canonical root.
///
/// # Batch validity
///
/// Reads through this batch succeed only while the DB is at a state of the batch's chain: its
/// recorded database boundary, an ancestor's tip, or this batch's own tip once it is applied.
///
/// Once the DB moves to any other state, for example because a sibling or one of this batch's
/// descendants was applied, this batch is stale, as is each of its descendants whose chain does
/// not include the new state. Reads through a stale batch return [`Error::StaleRead`], and
/// applying it or merkleizing a child of it returns [`Error::StaleBatch`] without changing the
/// database (see [`crate::qmdb::chain`]).
pub struct MerkleizedBatch<F: Graftable, H: Hasher, U: update::Update, const N: usize, S: Strategy>
{
    /// Inner any-layer batch (ops tree, diff, floor, commit loc, sizes).
    pub(crate) inner: Arc<any::batch::MerkleizedBatch<F, H, U, S>>,

    /// Grafted tree state.
    pub(crate) grafted: Arc<merkle::batch::MerkleizedBatch<F, H::Digest, S>>,

    /// This batch's bitmap overlays, oldest first (see [`BitmapView`]).
    pub(crate) bitmap: Overlays<N>,

    /// The canonical root, including the ops, grafted, pending, and partial contributions.
    pub(crate) canonical_root: H::Digest,

    /// Witness binding the ops root to `canonical_root`.
    pub(crate) ops_root_witness: OpsRootWitness<F, H::Digest>,

    /// Physical bitmap pruning boundary when the batch was merkleized.
    pruned_chunks: u64,
}

impl<F, H, U, const N: usize, S: Strategy> UnmerkleizedBatch<F, H, U, N, S>
where
    F: Graftable,
    U: update::Update,
    H: Hasher,
    Operation<F, U>: Codec,
{
    /// Set the metadata recorded in this batch's commit. Defaults to `None` and is not inherited by
    /// child batches. Carries over to the batch returned by [`Self::stage`].
    pub fn with_metadata(mut self, metadata: impl Into<Option<U::Value>>) -> Self {
        self.inner = self.inner.with_metadata(metadata);
        self
    }

    /// Record a mutation. Use `Some(value)` for update/create, `None` for delete.
    ///
    /// If the same key is written multiple times within a batch, the last
    /// value wins.
    pub fn write(mut self, key: U::Key, value: Option<U::Value>) -> Self {
        self.inner = self.inner.write(key, value);
        self
    }

    /// Read through: mutations -> ancestor diffs -> database.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get<E, C, I>(
        &self,
        key: &U::Key,
        db: &super::db::Db<F, E, C, I, H, U, N, S>,
    ) -> Result<Option<U::Value>, Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        self.inner.get(key, &db.any).await
    }

    /// Batch read multiple keys.
    ///
    /// Returns results in the same order as the input keys. Resolved locations are not retained,
    /// so writing a key read only through `get_many` requires an index re-probe and journal re-read
    /// during merkleize. Use [`stage`](Self::stage) for keys that may be written. When the writable
    /// subset is known and much smaller than the full read set, call `get_many` for the read-only
    /// keys first, then [`stage`](Self::stage) only the writable keys.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get_many<E, C, I>(
        &self,
        keys: &[impl Borrow<U::Key> + Sync],
        db: &super::db::Db<F, E, C, I, H, U, N, S>,
    ) -> Result<Vec<Option<U::Value>>, Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        self.inner.get_many(keys, &db.any).await
    }

    /// Batch read multiple keys and return `(staged, values)` for the same keys.
    ///
    /// Returns results in the same order as the input keys. The initial keys occupy staged read
    /// slots `0..keys.len()`, and each [`expand`](Staged::expand) appends another range of slots.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn stage<E, C, I>(
        self,
        keys: &[impl Borrow<U::Key> + Sync],
        db: &super::db::Db<F, E, C, I, H, U, N, S>,
    ) -> Result<(Staged<F, H, U, N, S>, Vec<Option<U::Value>>), Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        let Self {
            inner,
            grafted_parent,
            bitmap_parent,
        } = self;
        let (inner, values) = inner.stage(keys, &db.any).await?;
        Ok((
            Staged {
                inner,
                grafted_parent,
                bitmap_parent,
            },
            values,
        ))
    }
}

impl<F, H, U, const N: usize, S: Strategy> Staged<F, H, U, N, S>
where
    F: Graftable,
    U: update::Update,
    H: Hasher,
    Operation<F, U>: Codec,
{
    /// The number of staged read slots: the keys passed to [`stage`](UnmerkleizedBatch::stage)
    /// plus every [`expand`](Self::expand) range. [`merkleize`](Staged::merkleize) takes one
    /// [`Slot`] per staged read.
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether no reads are staged.
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Set the metadata recorded in the commit, replacing any set before staging.
    pub fn with_metadata(mut self, metadata: impl Into<Option<U::Value>>) -> Self {
        self.inner = self.inner.with_metadata(metadata);
        self
    }

    /// Expand this staged batch with more reads, returning `(self, range, values)`.
    ///
    /// Existing slots keep their positions. Newly read keys are appended to the staged read set
    /// and assigned the returned range of slots. The returned values are in the same order as
    /// `keys`.
    ///
    /// Expansion does not deduplicate against previously staged keys and does not observe values the
    /// caller has computed for earlier staged slots but not yet passed to
    /// [`merkleize`](Staged::merkleize).
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn expand<E, C, I>(
        self,
        keys: &[impl Borrow<U::Key> + Sync],
        db: &super::db::Db<F, E, C, I, H, U, N, S>,
    ) -> Result<(Self, Range<usize>, Vec<Option<U::Value>>), Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        let Self {
            inner,
            grafted_parent,
            bitmap_parent,
        } = self;
        let (inner, range, values) = inner.expand(keys, &db.any).await?;
        Ok((
            Self {
                inner,
                grafted_parent,
                bitmap_parent,
            },
            range,
            values,
        ))
    }
}

impl<F, K, V, H, const N: usize, S: Strategy> Staged<F, H, update::Unordered<K, V>, N, S>
where
    F: Graftable,
    K: Key,
    V: ValueEncoding,
    H: Hasher,
    Operation<F, update::Unordered<K, V>>: Codec,
{
    /// Apply `slots` to staged reads and `unstaged` writes to unread keys, advance the inactivity
    /// floor with [`Proportional`], then merkleize.
    ///
    /// Consumes the staged handle, `slots`, and `unstaged`. Call [`expand`](Staged::expand) before
    /// this method if more keys must be read into the staged read set.
    ///
    /// `slots` holds one [`Slot`] per staged read, in the order of the initial `stage` input
    /// followed by any [`expand`](Staged::expand) ranges. A key staged more than once takes its
    /// last put or delete. Metadata set before or after staging (see [`Self::with_metadata`]) is
    /// committed with the returned batch.
    ///
    /// The root is independent of slot order. Staging the keys in another order, or writing a key
    /// through a different slot, merkleizes to the same root when each key's final put or delete
    /// stays the same.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleBatch`] if `db` is not at a state of this batch's chain, an unapplied
    /// ancestor was dropped, or `db` is at a state older than one an earlier merkleize in this
    /// batch's chain ran against.
    ///
    /// # Panics
    ///
    /// Panics if `slots` does not hold one entry per staged read.
    pub async fn merkleize<E, C, I>(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
        db: &super::db::Db<F, E, C, I, H, update::Unordered<K, V>, N, S>,
    ) -> MerkleizeResult<F, H, update::Unordered<K, V>, N, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Unordered<K, V>>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        self.merkleize_with(slots, unstaged, db, &mut Proportional)
            .await
    }

    /// Like [`Self::merkleize`], but advances the inactivity floor with `policy` instead of
    /// [`Proportional`]. Has the same errors and panics.
    #[tracing::instrument(
        name = "qmdb.current.unordered.batch.merkleize.staged",
        level = "info",
        skip_all,
        fields(slots = slots.len() as u64, unstaged = unstaged.len() as u64),
    )]
    pub async fn merkleize_with<E, C, I, P>(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
        db: &super::db::Db<F, E, C, I, H, update::Unordered<K, V>, N, S>,
        policy: &mut P,
    ) -> MerkleizeResult<F, H, update::Unordered<K, V>, N, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Unordered<K, V>>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
        P: Policy<F, K, V::Value>,
    {
        let Self {
            inner,
            grafted_parent,
            bitmap_parent,
        } = self;
        let any = inner.compatible(&db.any).map_err(|_| Error::StaleBatch)?;
        let bitmap_parent =
            BitmapView::gated(bitmap_parent, Compatible::map(any, |any| &any.bitmap))
                .ok_or(Error::StaleBatch)?;

        let (prepared, staged) = inner
            .resolve_updates_prefetched(slots, unstaged, &db.any, &*policy, &bitmap_parent)
            .await?;
        let inner = prepared
            .walk_floor_and_merkleize(staged, &bitmap_parent, policy)
            .await?;
        compute_current_layer(inner, db, &grafted_parent, bitmap_parent).await
    }
}

impl<F, K, V, H, const N: usize, S: Strategy> Staged<F, H, update::Ordered<K, V>, N, S>
where
    F: Graftable,
    K: Key,
    V: ValueEncoding,
    H: Hasher,
    Operation<F, update::Ordered<K, V>>: Codec,
{
    /// Apply `slots` to staged reads and `unstaged` writes to unread keys, advance the inactivity
    /// floor with [`Proportional`], then merkleize.
    ///
    /// Consumes the staged handle, `slots`, and `unstaged`. Call [`expand`](Staged::expand) before
    /// this method if more keys must be read into the staged read set.
    ///
    /// `slots` holds one [`Slot`] per staged read, in the order of the initial `stage` input
    /// followed by any [`expand`](Staged::expand) ranges. A key staged more than once takes its
    /// last put or delete. Metadata set before or after staging (see [`Self::with_metadata`]) is
    /// committed with the returned batch.
    ///
    /// The root is independent of slot order. Staging the keys in another order, or writing a key
    /// through a different slot, merkleizes to the same root when each key's final put or delete
    /// stays the same.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleBatch`] if `db` is not at a state of this batch's chain, an unapplied
    /// ancestor was dropped, or `db` is at a state older than one an earlier merkleize in this
    /// batch's chain ran against.
    ///
    /// # Panics
    ///
    /// Panics if `slots` does not hold one entry per staged read.
    pub async fn merkleize<E, C, I>(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
        db: &super::db::Db<F, E, C, I, H, update::Ordered<K, V>, N, S>,
    ) -> MerkleizeResult<F, H, update::Ordered<K, V>, N, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Ordered<K, V>>>,
        I: crate::index::Ordered<Value = Location<F>> + 'static,
    {
        self.merkleize_with(slots, unstaged, db, &mut Proportional)
            .await
    }

    /// Like [`Self::merkleize`], but advances the inactivity floor with `policy` instead of
    /// [`Proportional`]. Has the same errors and panics.
    #[tracing::instrument(
        name = "qmdb.current.ordered.batch.merkleize.staged",
        level = "info",
        skip_all,
        fields(slots = slots.len() as u64, unstaged = unstaged.len() as u64),
    )]
    pub async fn merkleize_with<E, C, I, P>(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
        db: &super::db::Db<F, E, C, I, H, update::Ordered<K, V>, N, S>,
        policy: &mut P,
    ) -> MerkleizeResult<F, H, update::Ordered<K, V>, N, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Ordered<K, V>>>,
        I: crate::index::Ordered<Value = Location<F>> + 'static,
        P: Policy<F, K, V::Value>,
    {
        let Self {
            inner,
            grafted_parent,
            bitmap_parent,
        } = self;
        let any = inner.compatible(&db.any).map_err(|_| Error::StaleBatch)?;
        let bitmap_parent =
            BitmapView::gated(bitmap_parent, Compatible::map(any, |any| &any.bitmap))
                .ok_or(Error::StaleBatch)?;
        let (inner, staged) = inner.resolve_updates(slots, unstaged, db.any.strategy());
        let prepared = inner.prepare(&db.any)?;
        let inner = prepared
            .walk_floor_and_merkleize(staged, &bitmap_parent, policy)
            .await?;
        compute_current_layer(inner, db, &grafted_parent, bitmap_parent).await
    }

    /// Like [Self::merkleize], also encode this batch for a later append.
    /// Inspect [Proposal::tip] and either [apply](Proposal::apply) the proposal
    /// or drop it without updating the database. Intended for callers that
    /// usually apply one batch at a time, including in height order.
    ///
    /// # Errors
    ///
    /// Returns a merkleization or encoding error without changing the database.
    ///
    /// # Panics
    ///
    /// Panics unless `slots` holds one entry per staged read.
    #[commonware_macros::stability(ALPHA)]
    #[tracing::instrument(
        name = "qmdb.current.ordered.batch.merkleize_prepared.staged",
        level = "info",
        skip_all,
        fields(slots = slots.len() as u64, unstaged = unstaged.len() as u64),
    )]
    pub async fn merkleize_prepared<E, I>(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
        db: &VariableDb<F, E, I, H, update::Ordered<K, V>, N, S>,
    ) -> ProposalResult<F, H, update::Ordered<K, V>, N, S>
    where
        E: Context,
        I: crate::index::Ordered<Value = Location<F>> + 'static,
    {
        let Self {
            inner,
            grafted_parent,
            bitmap_parent,
        } = self;
        let any = inner.compatible(&db.any).map_err(|_| Error::StaleBatch)?;
        let bitmap_parent =
            BitmapView::gated(bitmap_parent, Compatible::map(any, |any| &any.bitmap))
                .ok_or(Error::StaleBatch)?;
        let (inner, staged) = inner.resolve_updates(slots, unstaged, db.any.strategy());
        let prepared = inner.prepare(&db.any)?;
        let inner = prepared
            .walk_floor_and_merkleize(staged, &bitmap_parent, &mut Proportional)
            .await?;
        Proposal::prepare(inner, db, &grafted_parent, bitmap_parent).await
    }
}

// Unordered merkleize.
impl<F, K, V, H, const N: usize, S: Strategy> UnmerkleizedBatch<F, H, update::Unordered<K, V>, N, S>
where
    F: Graftable,
    K: Key,
    V: ValueEncoding,
    H: Hasher,
    Operation<F, update::Unordered<K, V>>: Codec,
{
    /// Resolve mutations into operations, advance the inactivity floor with
    /// [`Proportional`], merkleize, and return an `Arc<MerkleizedBatch>`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleBatch`] if `db` is not at a state of this batch's chain, an unapplied
    /// ancestor was dropped, or `db` is at a state older than one an earlier merkleize in this
    /// batch's chain ran against.
    pub async fn merkleize<E, C, I>(
        self,
        db: &super::db::Db<F, E, C, I, H, update::Unordered<K, V>, N, S>,
    ) -> MerkleizeResult<F, H, update::Unordered<K, V>, N, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Unordered<K, V>>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        self.merkleize_with(db, &mut Proportional).await
    }

    /// Like [`Self::merkleize`], but advances the inactivity floor with `policy` instead of
    /// [`Proportional`]. Has the same errors.
    #[tracing::instrument(
        name = "qmdb.current.unordered.batch.merkleize",
        level = "info",
        skip_all
    )]
    pub async fn merkleize_with<E, C, I, P>(
        self,
        db: &super::db::Db<F, E, C, I, H, update::Unordered<K, V>, N, S>,
        policy: &mut P,
    ) -> MerkleizeResult<F, H, update::Unordered<K, V>, N, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Unordered<K, V>>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
        P: Policy<F, K, V::Value>,
    {
        let Self {
            inner,
            grafted_parent,
            bitmap_parent,
        } = self;
        let any = inner.compatible(&db.any).map_err(|_| Error::StaleBatch)?;
        let bitmap_parent =
            BitmapView::gated(bitmap_parent, Compatible::map(any, |any| &any.bitmap))
                .ok_or(Error::StaleBatch)?;
        let prepared = inner.prepare(&db.any)?;
        let inner = prepared
            .walk_floor_and_merkleize(Vec::new(), &bitmap_parent, policy)
            .await?;
        compute_current_layer(inner, db, &grafted_parent, bitmap_parent).await
    }
}

// Ordered merkleize.
impl<F, K, V, H, const N: usize, S: Strategy> UnmerkleizedBatch<F, H, update::Ordered<K, V>, N, S>
where
    F: Graftable,
    K: Key,
    V: ValueEncoding,
    H: Hasher,
    Operation<F, update::Ordered<K, V>>: Codec,
{
    /// Resolve mutations into operations, advance the inactivity floor with
    /// [`Proportional`], merkleize, and return an `Arc<MerkleizedBatch>`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleBatch`] if `db` is not at a state of this batch's chain, an unapplied
    /// ancestor was dropped, or `db` is at a state older than one an earlier merkleize in this
    /// batch's chain ran against.
    pub async fn merkleize<E, C, I>(
        self,
        db: &super::db::Db<F, E, C, I, H, update::Ordered<K, V>, N, S>,
    ) -> MerkleizeResult<F, H, update::Ordered<K, V>, N, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Ordered<K, V>>>,
        I: crate::index::Ordered<Value = Location<F>> + 'static,
    {
        self.merkleize_with(db, &mut Proportional).await
    }

    /// Like [`Self::merkleize`], but advances the inactivity floor with `policy` instead of
    /// [`Proportional`]. Has the same errors.
    #[tracing::instrument(
        name = "qmdb.current.ordered.batch.merkleize",
        level = "info",
        skip_all
    )]
    pub async fn merkleize_with<E, C, I, P>(
        self,
        db: &super::db::Db<F, E, C, I, H, update::Ordered<K, V>, N, S>,
        policy: &mut P,
    ) -> MerkleizeResult<F, H, update::Ordered<K, V>, N, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Ordered<K, V>>>,
        I: crate::index::Ordered<Value = Location<F>> + 'static,
        P: Policy<F, K, V::Value>,
    {
        let Self {
            inner,
            grafted_parent,
            bitmap_parent,
        } = self;
        let any = inner.compatible(&db.any).map_err(|_| Error::StaleBatch)?;
        let bitmap_parent =
            BitmapView::gated(bitmap_parent, Compatible::map(any, |any| &any.bitmap))
                .ok_or(Error::StaleBatch)?;
        let prepared = inner.prepare(&db.any)?;
        let inner = prepared
            .walk_floor_and_merkleize(Vec::new(), &bitmap_parent, policy)
            .await?;
        compute_current_layer(inner, db, &grafted_parent, bitmap_parent).await
    }

    /// Like [Self::merkleize], also encode this batch for a later append.
    /// Inspect [Proposal::tip] and either [apply](Proposal::apply) the proposal
    /// or drop it without updating the database. Intended for callers that
    /// usually apply one batch at a time, including in height order.
    ///
    /// # Errors
    ///
    /// Returns a merkleization or encoding error without changing the database.
    #[commonware_macros::stability(ALPHA)]
    #[tracing::instrument(
        name = "qmdb.current.ordered.batch.merkleize_prepared",
        level = "info",
        skip_all
    )]
    pub async fn merkleize_prepared<E, I>(
        self,
        db: &VariableDb<F, E, I, H, update::Ordered<K, V>, N, S>,
    ) -> ProposalResult<F, H, update::Ordered<K, V>, N, S>
    where
        E: Context,
        I: crate::index::Ordered<Value = Location<F>> + 'static,
    {
        let Self {
            inner,
            grafted_parent,
            bitmap_parent,
        } = self;
        let any = inner.compatible(&db.any).map_err(|_| Error::StaleBatch)?;
        let bitmap_parent =
            BitmapView::gated(bitmap_parent, Compatible::map(any, |any| &any.bitmap))
                .ok_or(Error::StaleBatch)?;
        let prepared = inner.prepare(&db.any)?;
        let inner = prepared
            .walk_floor_and_merkleize(Vec::new(), &bitmap_parent, &mut Proportional)
            .await?;
        Proposal::prepare(inner, db, &grafted_parent, bitmap_parent).await
    }
}

/// Replace each changed key's parent bit with its final bit.
/// Creations have no parent bit and deletions have no final bit.
///
/// ```text
///                    batch_base               commit
///                        |                       |
/// changes   [clear only] [set only ............. 1]
/// chunks    [parent] [partial parent] [new chunks]
/// ```
fn build_chunk_overlay<F: Graftable, K: Sync, B: bitmap::Readable<N> + Sync, const N: usize>(
    base: &B,
    batch_len: usize,
    batch_base: u64,
    diff: &[(K, DiffEntry<F>)],
    strategy: &impl Strategy,
) -> ChunkOverlay<N> {
    let total_bits = base.len() + batch_len as u64;
    let commit_loc = batch_base + batch_len as u64 - 1;
    let first = bitmap::Prunable::<N>::to_chunk_index(batch_base);
    let last = bitmap::Prunable::<N>::to_chunk_index(commit_loc);
    let appended = last - first + 1;
    let mut overlay = ChunkOverlay::new(base, total_bits, diff.len() + appended + 1);

    // Each worker reads both endpoints from the same entry.
    let changes = |range: Range<usize>| {
        diff[range].iter().map(|(_, entry)| {
            let new = entry
                .loc()
                .filter(|loc| (batch_base..=commit_loc).contains(&**loc));
            (new, entry.parent_loc())
        })
    };

    // A single range edits the overlay directly. Parallel ranges can touch the same chunk.
    strategy.run_batches(diff.len(), NonZeroUsize::MIN, 1, |batches| {
        if batches.is_whole() {
            for (new, old) in changes(0..diff.len()) {
                if let Some(loc) = new {
                    overlay.set_bit(base, *loc);
                }
                if let Some(loc) = old {
                    overlay.clear_bit(base, *loc);
                }
            }
            return;
        }

        // Sets cluster at the tip. Clears can reach anywhere in the parent.
        let parts = batches.map_collect_vec(
            |ranges| ranges,
            |range| {
                let mut sets = vec![[0u8; N]; appended];
                let mut clears = Vec::with_capacity(range.len());
                for (new, old) in changes(range) {
                    if let Some(loc) = new {
                        let i = bitmap::Prunable::<N>::to_chunk_index(*loc) - first;
                        let bit = (*loc % ChunkOverlay::<N>::CHUNK_BITS) as usize;
                        sets[i][bit / 8] |= 1 << (bit % 8);
                    }
                    clears.extend(old);
                }
                (sets, clears)
            },
        );

        // Sets and clears never overlap, even within the parent's partial chunk.
        for (sets, clears) in parts {
            for (i, mask) in sets.into_iter().enumerate() {
                let chunk = overlay.chunk_mut(base, first + i);
                for (byte, bits) in chunk.iter_mut().zip(mask) {
                    *byte |= bits;
                }
            }
            for loc in clears {
                overlay.clear_bit(base, *loc);
            }
        }
    });

    // Only the final commit stays active.
    overlay.set_bit(base, commit_loc);
    overlay.clear_bit(base, batch_base - 1);

    // Ensure all new complete chunks beyond the parent are materialized, so downstream consumers
    // don't read from the parent and panic on out-of-range indices. Uses chunk_mut to inherit the
    // parent's partial chunk data when idx == parent_complete (avoiding loss of existing bits).
    let parent_complete = overlay.parent.complete_chunks;
    let new_complete = overlay.complete_chunks();
    for idx in parent_complete..new_complete {
        overlay.chunk_mut(base, idx);
    }

    overlay
}

/// Merkleize grafted chunk digests while retaining the reachable ancestors.
///
/// Submits the work as one strategy job before returning. The returned future only waits for it.
fn merkleize_grafted_batch<F, H, S, const N: usize>(
    strategy: &S,
    grafted_parent: Arc<GenericMerkleizedBatch<F, H::Digest, S>>,
    grafted_tree: &Arc<Mem<F, H::Digest>>,
    graft_inputs: Vec<(usize, H::Digest, [u8; N])>,
    grafting_height: u32,
) -> impl Future<Output = Arc<GenericMerkleizedBatch<F, H::Digest, S>>> + Send + use<F, H, S, N>
where
    F: Graftable,
    H: Hasher,
    S: Strategy,
{
    let old_grafted_leaves = *grafted_parent.leaves() as usize;
    let mut grafted_batch = grafted_parent.new_batch();
    let ancestors = grafted_batch.retain_ancestors();
    let grafted_tree = Arc::clone(grafted_tree);
    strategy.spawn(graft_inputs.len(), move |strategy| {
        let new_leaves = grafting::grafted_leaf_digests::<H, _, N>(&strategy, graft_inputs);
        for (chunk_idx, digest) in new_leaves {
            if chunk_idx < old_grafted_leaves {
                grafted_batch = grafted_batch
                    .update_leaf_digest(Location::<F>::new(chunk_idx as u64), digest)
                    .expect("update_leaf_digest failed");
            } else {
                grafted_batch = grafted_batch.add_leaf_digest(digest);
            }
        }
        let grafted_hasher = grafting::hasher::<F, H>(grafting_height);
        let merkleized = grafted_batch.merkleize(&grafted_tree, &grafted_hasher);
        drop(ancestors);
        merkleized
    })
}

/// Compute the current layer (bitmap + grafted tree + canonical root) on top of a merkleized any
/// batch.
///
/// The any batch must have been prepared and merkleized against `db`.
///
/// Builds a chunk overlay from the diff, computes grafted leaves from dirty chunks, and
/// produces the `Arc<MerkleizedBatch>` directly.
async fn compute_current_layer<F, E, U, C, I, H, const N: usize, S>(
    inner: Arc<any::batch::MerkleizedBatch<F, H, U, S>>,
    db: &super::db::Db<F, E, C, I, H, U, N, S>,
    grafted_parent: &Arc<merkle::batch::MerkleizedBatch<F, H::Digest, S>>,
    bitmap: BitmapView<'_, N>,
) -> Result<Arc<MerkleizedBatch<F, H, U, N, S>>, Error<F>>
where
    F: Graftable,
    E: Context,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: update::Update,
    S: Strategy,
    Operation<F, U>: Codec,
{
    let (batch, ()) = compute_current_layer_with(inner, db, grafted_parent, bitmap, || ()).await?;
    Ok(batch)
}

/// Like [`compute_current_layer`], but also runs `work` on the calling task and returns its result.
/// `work` overlaps the grafted tree's hashing when the strategy hands that hashing to a worker.
async fn compute_current_layer_with<F, E, U, C, I, H, const N: usize, S, R>(
    inner: Arc<any::batch::MerkleizedBatch<F, H, U, S>>,
    db: &super::db::Db<F, E, C, I, H, U, N, S>,
    grafted_parent: &Arc<merkle::batch::MerkleizedBatch<F, H::Digest, S>>,
    mut bitmap: BitmapView<'_, N>,
    work: impl FnOnce() -> R + Send,
) -> Result<(Arc<MerkleizedBatch<F, H, U, N, S>>, R), Error<F>>
where
    F: Graftable,
    E: Context,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: update::Update,
    S: Strategy,
    Operation<F, U>: Codec,
    R: Send,
{
    let batch_len = inner.journal_batch.items().len();
    let batch_base = *inner.bounds.tip.size - batch_len as u64;

    // Build chunk overlay: materialized bytes for every dirty chunk.
    let overlay = build_chunk_overlay(&bitmap, batch_len, batch_base, &inner.diff, &db.strategy);

    let grafting_height = grafting::height::<N>();

    // Merkleization reads ops-tree nodes only from memory. Graft roots of chunks the database has
    // already grafted come from its retained roots, and all other nodes come from the batch chain
    // or the nodes the ops tree holds in memory.
    let ops_tree = Layered {
        batch: &inner.journal_batch,
        base: &db.any.log.merkle,
    };

    // Snapshot ops_leaves for the post-batch state (the canonical root we're about to compute
    // sees this many ops). Thread it through `graftable_chunks` derivation and root computation.
    let overlay_ops_leaves = inner.bounds.tip.size;

    // Distinguish three counters:
    //   - new_complete_chunks: chunks with all bits filled in the post-batch bitmap
    //   - graftable_overlay:      chunks committed by the grafted tree (have a single h=G ancestor)
    //   - graftable_parent:       grafted-tree leaf count from the parent (structural source of truth)
    //
    // The pending chunk (if any) sits at index `graftable_overlay` and is excluded from the
    // grafted tree; its digest is hashed directly into the canonical root.
    let new_complete_chunks = overlay.complete_chunks();
    let graftable_overlay = grafting::graftable_chunks::<F>(*overlay_ops_leaves, grafting_height)
        .min(new_complete_chunks as u64) as usize;
    let graftable_parent = *grafted_parent.leaves() as usize;
    let pruned_chunks = overlay.parent.pruned_chunks;
    assert!(
        pruned_chunks <= graftable_parent
            && graftable_parent <= graftable_overlay
            && graftable_overlay <= new_complete_chunks,
        "invariant violated: pruned={pruned_chunks} graftable_parent={graftable_parent} graftable_overlay={graftable_overlay} new_complete={new_complete_chunks}"
    );

    // Collect graft inputs for the chunks whose grafted leaf needs (re)computing:
    //   1) Dirty chunks (bits changed in this batch) already in the parent's grafted tree.
    //   2) Pending -> graftable transitions: chunks newly graftable because the ops tree built
    //      their h=G ancestor in this batch. Their bitmap bytes may not be dirty (the chunk
    //      became graftable via ops growth alone) but they need a grafted-leaf entry now.
    let mut chunk_indices_to_update: Vec<usize> = Vec::with_capacity(overlay.chunks.len());
    chunk_indices_to_update.extend(
        overlay
            .chunks
            .keys()
            .copied()
            .filter(|&idx| idx < graftable_parent && idx >= pruned_chunks),
    );
    db.strategy
        .sort_unstable_by(&mut chunk_indices_to_update, Ord::cmp);

    // Newly graftable chunks append after the sorted updates, in leaf order.
    chunk_indices_to_update.extend(graftable_parent..graftable_overlay);
    let graft_inputs = db
        .strategy
        .try_map_collect_vec(chunk_indices_to_update, |idx| {
            let chunk = overlay
                .get(idx)
                .copied()
                .unwrap_or_else(|| bitmap.get_chunk(idx));
            let digest = db.graft_roots.get_or_read::<F, N>(idx, &ops_tree)?;
            Ok::<_, Error<F>>((idx, digest, chunk))
        })?;

    // Run graft hashing and the grafted batch's build and merkleization as one strategy job,
    // against a view of the DB's grafted tree. An empty graft set hashes nothing, so it
    // merkleizes without submitting a job.
    let (grafted_batch, output) = if graft_inputs.is_empty() {
        let grafted_hasher = grafting::hasher::<F, H>(grafting_height);
        let grafted_batch = grafted_parent
            .new_batch()
            .merkleize(&db.grafted_tree, &grafted_hasher);
        (grafted_batch, work())
    } else {
        let job = merkleize_grafted_batch::<F, H, S, N>(
            &db.strategy,
            Arc::clone(grafted_parent),
            &db.grafted_tree,
            graft_inputs,
            grafting_height,
        );

        // The job needs no polling to run, so awaiting it after `work` keeps the overlap and lets
        // the strategy count `work` as overlap rather than as waiting.
        let output = work();
        (job.await, output)
    };

    // Layer this batch's overlay on before computing the canonical root, so that the root
    // witness sees newly completed chunks. The parent alone would miss chunks that transitioned
    // from partial to complete in this batch.
    bitmap.overlays.push(Arc::new(overlay));

    // Compute the canonical root. Grafted nodes the batch chain appended or updated come from the
    // chain, and every other grafted node comes from the database's grafted tree.
    let ops_root = inner.root();
    let grafted_tree = Layered {
        batch: &grafted_batch,
        base: &*db.grafted_tree,
    };
    let grafted_storage =
        grafting::Storage::<F, H, _, _>::new(&grafted_tree, grafting_height, &ops_tree);

    let ops_root_witness = compute_ops_root_witness::<F, H, _, _, N>(
        &bitmap,
        &grafted_storage,
        overlay_ops_leaves,
        inner.bounds.inactivity_floor,
    )?;
    let canonical_root = ops_root_witness.root::<H>(&ops_root);

    let batch = Arc::new(MerkleizedBatch {
        inner,
        grafted: grafted_batch,
        bitmap: bitmap.overlays,
        canonical_root,
        ops_root_witness,
        pruned_chunks: Widen::widen(pruned_chunks),
    });
    Ok((batch, output))
}

/// A batch's speculative bitmap overlays, oldest first. Read through [`BitmapView`].
pub(crate) type Overlays<const N: usize> = Vec<Arc<ChunkOverlay<N>>>;

/// A batch's bitmap, read as `overlays` over `committed`, a DB's bitmap at the state they were
/// built on. A chunk comes from the newest overlay that materialized it, else from the DB's bitmap.
///
/// Merkleize builds the view with [`Self::gated`], so the batch-chain gate (see
/// [`crate::qmdb::chain`]) has admitted the DB before any overlay is trimmed or read.
#[derive(Debug)]
pub(crate) struct BitmapView<'a, const N: usize> {
    overlays: Overlays<N>,
    committed: &'a bitmap::Prunable<N>,
}

impl<'a, const N: usize> BitmapView<'a, N> {
    const CHUNK_SIZE_BITS: u64 = bitmap::Prunable::<N>::CHUNK_SIZE_BITS;

    pub(crate) const fn over(overlays: Overlays<N>, committed: &'a bitmap::Prunable<N>) -> Self {
        Self {
            overlays,
            committed,
        }
    }

    /// View `overlays` over `committed`, the bitmap of a DB the batch-chain gate admitted, then
    /// [trim](Self::trim_committed) it. Without the gate, a same-size state off the chain would
    /// keep overlays built on another state.
    pub(crate) fn gated(
        overlays: Overlays<N>,
        committed: Compatible<'a, bitmap::Prunable<N>>,
    ) -> Option<Self> {
        Self::over(overlays, Compatible::into_ref(committed)).trim_committed()
    }

    /// Drop the overlays the DB's state already includes, those no longer than its bitmap. Returns
    /// `None` when the oldest remaining overlay was not built on that state, because the DB is at
    /// a state older than one an earlier merkleize trimmed against (for example after a bounded
    /// reopen at an ancestor). Reads would then mix two states.
    fn trim_committed(mut self) -> Option<Self> {
        let committed = self.committed.len();
        self.overlays.retain(|overlay| overlay.len > committed);
        if self
            .overlays
            .first()
            .is_some_and(|overlay| overlay.parent.len != committed)
        {
            return None;
        }
        Some(self)
    }
}

impl<const N: usize> bitmap::Readable<N> for BitmapView<'_, N> {
    fn complete_chunks(&self) -> usize {
        (self.len() / Self::CHUNK_SIZE_BITS) as usize
    }

    fn get_chunk(&self, idx: usize) -> [u8; N] {
        self.overlays
            .iter()
            .rev()
            .find_map(|overlay| overlay.get(idx).copied())
            .unwrap_or_else(|| *self.committed.get_chunk(idx))
    }

    fn last_chunk(&self) -> ([u8; N], u64) {
        let total = self.len();
        if total == 0 {
            return (bitmap::BitMap::<N>::EMPTY_CHUNK, 0);
        }
        let rem = total % Self::CHUNK_SIZE_BITS;
        let bits_in_last = if rem == 0 { Self::CHUNK_SIZE_BITS } else { rem };
        let idx = if rem == 0 {
            self.complete_chunks().saturating_sub(1)
        } else {
            self.complete_chunks()
        };
        (self.get_chunk(idx), bits_in_last)
    }

    fn pruned_chunks(&self) -> usize {
        self.committed.pruned_chunks()
    }

    fn len(&self) -> u64 {
        self.overlays
            .last()
            .map_or_else(|| self.committed.len(), |overlay| overlay.len)
    }
}

impl<F: Graftable, H: Hasher, U: update::Update, const N: usize, S: Strategy>
    MerkleizedBatch<F, H, U, N, S>
{
    /// Return the canonical root.
    pub const fn root(&self) -> H::Digest {
        self.canonical_root
    }

    /// Return the QMDB ops-only root.
    pub fn ops_root(&self) -> H::Digest {
        self.inner.root()
    }

    /// Return the witness binding [`Self::ops_root`] to [`Self::root`].
    pub const fn ops_root_witness(&self) -> &OpsRootWitness<F, H::Digest> {
        &self.ops_root_witness
    }

    /// Return the number of bitmap chunks pruned when this batch was merkleized.
    pub const fn pruned_chunks(&self) -> u64 {
        self.pruned_chunks
    }

    /// Return the bitmap chunks this batch wrote, ascending by index.
    ///
    /// No chunk is below [`Self::pruned_chunks`]. Replaying a chain's chunks in order reproduces
    /// each batch's unpruned chunks.
    pub fn chunks(&self) -> Vec<(u64, [u8; N])> {
        // A merkleized batch's newest overlay is its own. A batch from `Db::to_batch` has no
        // overlay, so it wrote no chunks. The sort gives equal results an equal order.
        let mut chunks: Vec<(u64, [u8; N])> = self.bitmap.last().map_or_else(Vec::new, |overlay| {
            overlay
                .chunks
                .iter()
                .map(|(&index, &chunk)| (Widen::widen(index), chunk))
                .collect()
        });
        chunks.sort_unstable_by_key(|(index, _)| *index);
        chunks
    }

    /// Return the grafted nodes this batch appended or overwrote, ascending by operations-tree
    /// position.
    ///
    /// Replaying a chain's nodes in order reproduces each batch's grafted tree.
    pub fn grafted_nodes(&self) -> Vec<(Position<F>, H::Digest)> {
        // The sort gives equal results an equal order.
        let mut nodes: Vec<(Position<F>, H::Digest)> = self
            .grafted
            .local_nodes()
            .map(|(pos, digest)| {
                (
                    grafting::grafted_to_ops_pos::<F>(pos, grafting::height::<N>()),
                    digest,
                )
            })
            .collect();
        nodes.sort_unstable_by_key(|(pos, _)| *pos);
        nodes
    }

    /// Return the ops-level [`Bounds`] of the batch.
    ///
    /// All commitments (`base`, `db`, `tip`, and `ancestors`) contain ops roots. In particular,
    /// `bounds().tip.root` equals [`Self::ops_root`], not [`Self::root`].
    pub fn bounds(&self) -> &Bounds<F, H::Digest> {
        self.inner.bounds()
    }

    /// Return the operations this batch appends to the ops log and the location of the first.
    ///
    /// The bitmap contributes to the canonical root but appends no operations.
    /// [`Self::ops_pinned_nodes`] is the frontier they extend.
    pub fn operations(&self) -> (Location<F>, Arc<Vec<Operation<F, U>>>) {
        self.inner.operations()
    }

    /// Return the batch's safe sync boundary.
    ///
    /// This equals the boundary [`super::Db::sync_boundary`] reports once this batch is applied.
    pub fn sync_boundary(&self) -> Location<F> {
        // Derive from the commit's chunk-aligned inactivity floor, the same quantity the DB uses
        // after apply. Deliberately not the physical bitmap pruning boundary, which can lag the
        // inactivity floor when pruning has not run.
        super::db::sync_boundary::<F, N>(
            *self.inner.bounds().inactivity_floor / bitmap::Prunable::<N>::CHUNK_SIZE_BITS,
            *self.inner.bounds().tip.size,
        )
    }
}

impl<F: Graftable, H: Hasher, U: update::Update, const N: usize, S: Strategy>
    MerkleizedBatch<F, H, U, N, S>
where
    Operation<F, U>: Codec,
{
    /// Create a new speculative batch of operations with this batch as its parent.
    ///
    /// Every unapplied ancestor in the chain must be held until the child (or any descendant) is
    /// merkleized. Otherwise, `merkleize` returns [`Error::StaleBatch`].
    ///
    /// A child can be created from a stale parent. While the database is at none of the chain's
    /// states, the child's reads return [`Error::StaleRead`], and merkleizing it returns
    /// [`Error::StaleBatch`].
    pub fn new_batch(self: &Arc<Self>) -> UnmerkleizedBatch<F, H, U, N, S> {
        UnmerkleizedBatch {
            inner: self.inner.new_batch(),
            grafted_parent: Arc::clone(&self.grafted),
            bitmap_parent: self.bitmap.clone(),
        }
    }

    /// Return the operations-tree frontier at this batch's first operation, with the order, errors,
    /// and retention of [`any::batch::MerkleizedBatch::pinned_nodes`]. Replaying
    /// [`Self::operations`] onto it at the batch's inactivity floor recomputes [`Self::ops_root`].
    pub fn ops_pinned_nodes<E, C, I>(
        &self,
        db: &super::db::Db<F, E, C, I, H, U, N, S>,
    ) -> Result<Vec<H::Digest>, Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>>,
    {
        self.inner.pinned_nodes(&db.any)
    }

    /// Read through: local diff -> ancestor diffs -> database.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get<E, C, I>(
        &self,
        key: &U::Key,
        db: &super::db::Db<F, E, C, I, H, U, N, S>,
    ) -> Result<Option<U::Value>, Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        self.inner.get(key, &db.any).await
    }

    /// Batch read multiple keys.
    ///
    /// Returns results in the same order as the input keys.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get_many<E, C, I>(
        &self,
        keys: &[impl Borrow<U::Key> + Sync],
        db: &super::db::Db<F, E, C, I, H, U, N, S>,
    ) -> Result<Vec<Option<U::Value>>, Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        self.inner.get_many(keys, &db.any).await
    }
}

impl<F, K, V, H, const N: usize, S: Strategy> MerkleizedBatch<F, H, update::Ordered<K, V>, N, S>
where
    F: Graftable,
    K: Key,
    V: ValueEncoding,
    H: Hasher,
    Operation<F, update::Ordered<K, V>>: Codec,
{
    /// Returns the smallest active key strictly greater than `key` in this batch's view.
    ///
    /// Includes this batch's changes and its ancestors' changes. The query key need not be
    /// active. Returns `None` if there is no greater key, without wrapping.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get_next_key<E, C, I>(
        &self,
        key: &K,
        db: &super::db::Db<F, E, C, I, H, update::Ordered<K, V>, N, S>,
    ) -> Result<Option<K>, Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, update::Ordered<K, V>>>,
        I: crate::index::Ordered<Value = Location<F>>,
    {
        self.inner.get_next_key(key, &db.any).await
    }

    /// Returns the largest active key strictly less than `key` in this batch's view.
    ///
    /// Includes this batch's changes and its ancestors' changes. The query key need not be
    /// active. Returns `None` if there is no smaller key, without wrapping.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get_prev_key<E, C, I>(
        &self,
        key: &K,
        db: &super::db::Db<F, E, C, I, H, update::Ordered<K, V>, N, S>,
    ) -> Result<Option<K>, Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, update::Ordered<K, V>>>,
        I: crate::index::Ordered<Value = Location<F>>,
    {
        self.inner.get_prev_key(key, &db.any).await
    }
}

impl<F, E, C, I, H, U, const N: usize, S> super::db::Db<F, E, C, I, H, U, N, S>
where
    F: Graftable,
    E: Context,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: update::Update,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// Create a new speculative batch of operations with this database as its parent.
    pub fn new_batch(&self) -> UnmerkleizedBatch<F, H, U, N, S> {
        UnmerkleizedBatch {
            inner: self.any.new_batch(),
            grafted_parent: self.grafted_batch(),
            bitmap_parent: Vec::new(),
        }
    }

    /// Create a [`MerkleizedBatch`] with no operations at the DB's current state.
    ///
    /// Once the DB moves to another state, reads through it return [`Error::StaleRead`] and
    /// applying it returns [`Error::StaleBatch`].
    pub fn to_batch(&self) -> Arc<MerkleizedBatch<F, H, U, N, S>> {
        let grafted = self.grafted_batch();
        Arc::new(MerkleizedBatch {
            inner: self.any.to_batch(),
            grafted,
            bitmap: Vec::new(),
            canonical_root: self.root,
            ops_root_witness: self.ops_root_witness.clone(),
            pruned_chunks: Widen::widen(self.any.bitmap.pruned_chunks()),
        })
    }
}

impl<F: Graftable, H: Hasher, U: update::Update, const N: usize, S: Strategy>
    crate::qmdb::sync::MerkleizedBatch for MerkleizedBatch<F, H, U, N, S>
where
    Operation<F, U>: Codec,
{
    type Family = F;
    type Digest = H::Digest;

    fn root(&self) -> H::Digest {
        self.root()
    }

    /// The root is the ops root, which the sync engine verifies against.
    fn target(&self) -> crate::qmdb::sync::Target<F, H::Digest> {
        crate::qmdb::sync::Target {
            root: self.ops_root(),
            range: commonware_utils::non_empty_range!(self.sync_boundary(), self.bounds().tip.size),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        merkle::Family as _,
        mmb, mmr,
        qmdb::{
            ProofExt,
            any::batch::tests::ReleaseAtLimits,
            current::{
                tests::{fixed_config, fixed_config_full},
                unordered::{fixed, proof::constant::KeyValueProof},
            },
            floor::Hold,
            value::FixedEncoding,
        },
        translator::OneCap,
        utils::detached::block_strategy,
    };
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_macros::test_traced;
    use commonware_parallel::{
        Rayon, Sequential,
        mocks::{Explorer, explore},
        rayon::ThreadPoolBuilder,
    };
    use commonware_runtime::{Runner as _, Strategizer as _, Supervisor as _, deterministic};
    use commonware_utils::{NZUsize, bitmap::Prunable as BitMap};
    use std::{
        cell::Cell,
        collections::BTreeMap,
        future::Future as _,
        task::Context as TaskContext,
        time::{Duration, Instant},
    };

    // N=4 -> CHUNK_SIZE_BITS = 32
    const N: usize = 4;
    type Bm = BitMap<N>;
    type GraftedBatch =
        Arc<GenericMerkleizedBatch<mmb::Family, <Sha256 as Hasher>::Digest, Explorer>>;
    type Location = mmr::Location;

    impl<F, H, U, const BYTES: usize, S: Strategy> Staged<F, H, U, BYTES, S>
    where
        F: Graftable,
        U: update::Update,
        H: Hasher,
        Operation<F, U>: Codec,
    {
        /// The location each staged read slot resolved to, or `None` for an unresolved slot.
        pub(crate) fn resolved_locs(&self) -> Vec<Option<crate::merkle::Location<F>>> {
            self.inner.resolved_locs()
        }
    }

    fn make_bitmap(bits: &[bool]) -> Bm {
        let mut bm = Bm::new();
        for &b in bits {
            bm.push(b);
        }
        bm
    }

    fn grafted_chain(
        strategy: &Explorer,
        mem: &Arc<Mem<mmb::Family, <Sha256 as Hasher>::Digest>>,
    ) -> (GraftedBatch, GraftedBatch) {
        let hasher = grafting::hasher::<mmb::Family, Sha256>(grafting::height::<1>());
        let a = mem
            .new_batch_with_strategy(strategy.clone())
            .add_leaf_digest(Sha256::hash(&[b"a-0"]))
            .add_leaf_digest(Sha256::hash(&[b"a-1"]))
            .merkleize(mem, &hasher);
        let b = a
            .new_batch()
            .add_leaf_digest(Sha256::hash(&[b"b-0"]))
            .merkleize(mem, &hasher);
        (a, b)
    }

    /// A detached grafted-tree merkleization owns the full ancestor chain after cancellation.
    #[test_traced]
    fn test_grafted_merkleize_retains_ancestors_after_cancellation() {
        let pool = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
        let strategy = Explorer::parallel(&pool);
        let mem = Arc::new(Mem::<mmb::Family, <Sha256 as Hasher>::Digest>::new());
        let grafting_height = grafting::height::<1>();
        let graft_inputs = || vec![(0, Sha256::hash(&[b"replacement"]), [1u8; 1])];
        let waker = futures::task::noop_waker();
        let mut context = TaskContext::from_waker(&waker);

        // Observe the worker result so a missing grandparent fails the test directly.
        let (a, b) = grafted_chain(&strategy, &mem);
        let ancestor = Arc::downgrade(&a);
        let release = block_strategy(&pool, 2);
        let mut merkleize = Box::pin(merkleize_grafted_batch::<mmb::Family, Sha256, _, 1>(
            &strategy,
            Arc::clone(&b),
            &mem,
            graft_inputs(),
            grafting_height,
        ));
        assert!(merkleize.as_mut().poll(&mut context).is_pending());
        drop(b);
        drop(a);
        drop(release);
        let _ = futures::executor::block_on(merkleize);
        assert!(ancestor.upgrade().is_none());

        // Drop the waiter while the worker is queued to prove the guard moved with it.
        let (a, b) = grafted_chain(&strategy, &mem);
        let ancestor = Arc::downgrade(&a);
        let release = block_strategy(&pool, 2);
        let mut merkleize = Box::pin(merkleize_grafted_batch::<mmb::Family, Sha256, _, 1>(
            &strategy,
            Arc::clone(&b),
            &mem,
            graft_inputs(),
            grafting_height,
        ));
        assert!(merkleize.as_mut().poll(&mut context).is_pending());
        drop(merkleize);
        drop(b);
        drop(a);
        assert!(ancestor.upgrade().is_some());

        drop(release);
        let deadline = Instant::now() + Duration::from_secs(10);
        while ancestor.upgrade().is_some() {
            assert!(
                Instant::now() < deadline,
                "detached grafted merkleization did not release its ancestors"
            );
            std::thread::yield_now();
        }
    }

    #[test]
    fn chunk_overlay_pushes() {
        use commonware_utils::sequence::FixedBytes;

        type K = FixedBytes<4>;

        let key1 = FixedBytes::from([1, 0, 0, 0]);
        let key2 = FixedBytes::from([2, 0, 0, 0]);

        // Base: 4 bits, all set (previous commit at loc 3).
        // Segment of 4 operations starting at base_size=4.
        // Diff: key1 active at loc=4 (in batch), key2 active at loc=99 (not in batch,
        // so superseded within this batch).
        let base = make_bitmap(&[true; 4]);
        let mut diff = vec![
            (
                key1,
                DiffEntry::Active {
                    loc: Location::new(4), // offset 0 in batch
                    parent_loc: None,
                },
            ),
            (
                key2,
                DiffEntry::Active {
                    loc: Location::new(99), // not in batch [4,8), so superseded
                    parent_loc: None,
                },
            ),
        ];
        diff.sort_by(|a, b| a.0.cmp(&b.0));

        let overlay = build_chunk_overlay::<mmr::Family, K, _, N>(&base, 4, 4, &diff, &Sequential);

        // Chunk 0 should have: bits 0-3 from base (all set), bit 4 set (key1), bits 5-6 false
        // (inactive), bit 7 set (Commit at loc 7). Also bit 3 cleared (previous commit).
        let c0 = overlay.get(0).expect("chunk 0 should be dirty");
        assert_ne!(c0[0] & (1 << 4), 0); // key1 active
        assert_eq!(c0[0] & (1 << 5), 0); // inactive
        assert_eq!(c0[0] & (1 << 6), 0); // inactive
        assert_ne!(c0[0] & (1 << 7), 0); // Commit
        assert_eq!(c0[0] & (1 << 3), 0); // previous commit cleared
    }

    #[test]
    fn chunk_overlay_clears() {
        use commonware_utils::sequence::FixedBytes;

        type K = FixedBytes<4>;

        let key1 = FixedBytes::from([1, 0, 0, 0]);
        let key2 = FixedBytes::from([2, 0, 0, 0]);
        let key3 = FixedBytes::from([3, 0, 0, 0]);

        // Base bitmap with 64 bits, all set.
        let base = make_bitmap(&[true; 64]);

        let mut diff: Vec<(K, DiffEntry<mmr::Family>)> = vec![
            (
                key1,
                DiffEntry::Active {
                    loc: Location::new(70),
                    parent_loc: Some(Location::new(5)),
                },
            ),
            (
                key2,
                DiffEntry::Deleted {
                    parent_loc: Some(Location::new(10)),
                },
            ),
            (
                key3,
                DiffEntry::Active {
                    loc: Location::new(71),
                    parent_loc: None,
                },
            ),
        ];
        diff.sort_by(|a, b| a.0.cmp(&b.0));

        // Segment of 8 ops starting at 64; previous commit at loc 63.
        let overlay = build_chunk_overlay::<mmr::Family, K, _, N>(&base, 8, 64, &diff, &Sequential);

        // Verify bits 5 and 10 are cleared in chunk 0.
        let c0 = overlay.get(0).expect("chunk 0 should be dirty");
        assert_eq!(c0[0] & (1 << 5), 0); // bit 5 cleared
        assert_eq!(c0[1] & (1 << 2), 0); // bit 10 = byte 1, bit 2 cleared

        // Other bits should still be set.
        assert_eq!(c0[0] & (1 << 4), 1 << 4); // bit 4 still set
        assert_eq!(c0[1] & (1 << 3), 1 << 3); // bit 11 still set
    }

    /// Regression: when the parent bitmap has a partial last chunk that becomes complete in the
    /// child (without any active bits landing in that chunk), the overlay must inherit the parent's
    /// partial chunk data, not zero it out.
    #[test]
    fn chunk_overlay_preserves_partial_parent_chunk() {
        use commonware_utils::sequence::FixedBytes;

        type K = FixedBytes<4>;

        // Base: 20 bits set (partial chunk 0, CHUNK_SIZE_BITS=32).
        let base = make_bitmap(&[true; 20]);
        assert_eq!(base.complete_chunks(), 0); // partial

        // Segment of 20 ops starting at loc 20. This pushes total to 40 bits, completing chunk 0
        // (32 bits) and starting chunk 1. Diff: only one active key at loc 35 (in chunk 1), plus
        // Commit at loc 39. No active bits land in chunk 0's new region (bits 20-31).
        let key1 = FixedBytes::from([1, 0, 0, 0]);
        let mut diff = vec![(
            key1,
            DiffEntry::Active {
                loc: Location::new(35),
                parent_loc: None,
            },
        )];
        diff.sort_by(|a, b| a.0.cmp(&b.0));

        let overlay =
            build_chunk_overlay::<mmr::Family, K, _, N>(&base, 20, 20, &diff, &Sequential);

        // Chunk 0 should be materialized and preserve the parent's first 20 bits.
        let c0 = overlay.get(0).expect("chunk 0 should be in overlay");
        // Bits 0-7 all set -> byte 0 = 0xFF
        assert_eq!(c0[0], 0xFF);
        // Bits 8-15 all set -> byte 1 = 0xFF
        assert_eq!(c0[1], 0xFF);
        // Bits 16-18 set, bit 19 cleared (previous commit), 20-23 not set -> byte 2 = 0x07
        assert_eq!(c0[2], 0x07);
    }

    #[test]
    fn chunk_overlay_matches_across_batch_shapes() {
        fn check<const BYTES: usize>() {
            // The parent has a pruned prefix and a partial last chunk.
            let bits = BitMap::<BYTES>::CHUNK_SIZE_BITS;
            let start = 4 * bits + 17;
            let mut base = BitMap::<BYTES>::new();
            for loc in 0..start {
                let active = (2 * bits..3 * bits).contains(&loc)
                    && loc != 2 * bits + 1
                    && loc != 2 * bits + 2;
                base.push(active || loc == 4 * bits - 1 || loc == 4 * bits + 3 || loc == start - 1);
            }
            base.prune_to_bit(bits);

            // The first two holes correspond to a recreation and a move to a later chunk.
            let diff: Vec<_> = (0..bits)
                .map(|key| {
                    let parent_loc = match key {
                        1 => None,
                        2 => Some(Location::new(4 * bits - 1)),
                        _ => Some(Location::new(2 * bits + key)),
                    };
                    let entry = if key % 5 == 0 {
                        DiffEntry::<mmr::Family>::Deleted { parent_loc }
                    } else {
                        DiffEntry::Active {
                            loc: Location::new(start + bits - key),
                            parent_loc,
                        }
                    };
                    (key, entry)
                })
                .collect();

            // The serial and split runs must materialize the same set of chunks, byte for byte.
            let len = bits as usize + 3;
            let chunks =
                explore(|strategy| build_chunk_overlay(&base, len, start, &diff, strategy).chunks);
            assert!(!chunks.contains_key(&1));
            assert_eq!(chunks[&2], [0; BYTES]);
            assert_eq!(chunks[&3], [0; BYTES]);
            assert_eq!(chunks[&4][0], 1 << 3);
            assert_eq!(chunks[&4][2] & 1, 0);
            assert_eq!(chunks[&5][2], 0b1001);
        }
        check::<32>();
        check::<512>();
    }

    /// Single-step oracle for [`Candidates::fill`]: return the next floor candidate in
    /// `[floor, tip)` over any [`bitmap::Readable`]. `fill_candidates_matches_oracle` checks
    /// that the production scan produces exactly this sequence over its constructed flat, layered,
    /// and pruned views.
    fn next_candidate<B: bitmap::Readable<N2>, const N2: usize>(
        bitmap: &B,
        floor: Location,
        tip: u64,
    ) -> Option<Location> {
        let floor = *floor;
        let bitmap_len = bitmap.len();
        let committed_end = bitmap_len.min(tip);
        if floor < committed_end
            && let Some(idx) = bitmap.ones_iter_from(floor).next()
            && idx < committed_end
        {
            return Some(Location::new(idx));
        }
        let candidate = floor.max(bitmap_len);
        (candidate < tip).then(|| Location::new(candidate))
    }

    #[test]
    fn bitmap_scan_all_active() {
        let bm = make_bitmap(&[true; 8]);
        for i in 0..8 {
            assert_eq!(
                next_candidate(&bm, Location::new(i), 8),
                Some(Location::new(i))
            );
        }
        assert_eq!(next_candidate(&bm, Location::new(8), 8), None);
    }

    #[test]
    fn bitmap_scan_all_inactive() {
        let bm = make_bitmap(&[false; 8]);
        assert_eq!(next_candidate(&bm, Location::new(0), 8), None);
    }

    #[test]
    fn bitmap_scan_skips_inactive() {
        // Pattern: inactive, inactive, active, inactive, active
        let bm = make_bitmap(&[false, false, true, false, true]);
        assert_eq!(
            next_candidate(&bm, Location::new(0), 5),
            Some(Location::new(2))
        );
        assert_eq!(
            next_candidate(&bm, Location::new(3), 5),
            Some(Location::new(4))
        );
        assert_eq!(next_candidate(&bm, Location::new(5), 5), None);
    }

    #[test]
    fn bitmap_scan_beyond_bitmap_len_returns_candidate() {
        // Bitmap has 4 bits, but tip is 8. Locations 4..8 are beyond the bitmap and should be
        // returned as candidates.
        let bm = make_bitmap(&[false; 4]);
        // All bitmap bits are unset, so 0..4 are skipped; loc 4 is beyond bitmap -> candidate.
        assert_eq!(
            next_candidate(&bm, Location::new(0), 8),
            Some(Location::new(4))
        );
        assert_eq!(
            next_candidate(&bm, Location::new(6), 8),
            Some(Location::new(6))
        );
    }

    #[test]
    fn bitmap_scan_respects_tip() {
        let bm = make_bitmap(&[false, false, false, true]);
        // Active bit at 3, but tip is 3 so it's excluded.
        assert_eq!(next_candidate(&bm, Location::new(0), 3), None);
        // With tip=4, bit 3 is included.
        assert_eq!(
            next_candidate(&bm, Location::new(0), 4),
            Some(Location::new(3))
        );
    }

    #[test]
    fn bitmap_scan_floor_at_tip() {
        let bm = make_bitmap(&[true; 4]);
        assert_eq!(next_candidate(&bm, Location::new(4), 4), None);
    }

    #[test]
    fn bitmap_scan_empty_bitmap() {
        let bm = Bm::new();
        // Empty bitmap, but tip > 0: all locations are beyond bitmap.
        assert_eq!(
            next_candidate(&bm, Location::new(0), 5),
            Some(Location::new(0))
        );
        // Empty bitmap, tip = 0: no candidates.
        assert_eq!(next_candidate(&bm, Location::new(0), 0), None);
    }

    #[test]
    fn fill_candidates_matches_oracle() {
        // Sequence parity plus split-resume for one (view, tip): the scan matches
        // single-stepping the oracle over the same view, and any split point resumes
        // seamlessly via the returned continuation.
        fn assert_matches(name: &str, mut view: &BitmapView<'_, N>, tip: u64) {
            for floor in 0..=tip {
                let mut want = Vec::new();
                let mut scan = Location::new(floor);
                while let Some(c) = next_candidate(view, scan, tip) {
                    want.push(c);
                    scan = c + 1;
                }
                for split in 0..=want.len() {
                    let mut got = Vec::new();
                    let next = view.fill(Location::new(floor), tip, split, &mut got);
                    view.fill(next, tip, want.len() + 1, &mut got);
                    assert_eq!(got, want, "{name} floor={floor} split={split}");
                }
            }
        }

        let bits = [true, false, true, true, false, false, true, false];
        let base = make_bitmap(&bits);

        // Flat committed base.
        let flat = Vec::new();

        // One layer: clears committed bits 3 and 6, appends 8..12 (only 9 set).
        let mut overlay = ChunkOverlay::new(&base, 12, 1);
        overlay.clear_bit(&base, 3);
        overlay.clear_bit(&base, 6);
        overlay.set_bit(&base, 9);
        let one_layer = vec![Arc::new(overlay)];

        // Two layers, mirroring `fill_candidates_filters_ancestor_clears`.
        let mut overlay1 = ChunkOverlay::new(&base, 12, 2);
        overlay1.clear_bit(&base, 3);
        overlay1.set_bit(&base, 9);
        let lower = vec![Arc::new(overlay1)];
        let lower_view = BitmapView::over(lower.clone(), &base);
        let mut overlay2 = ChunkOverlay::new(&lower_view, 14, 2);
        overlay2.clear_bit(&lower_view, 6);
        overlay2.clear_bit(&lower_view, 9);
        overlay2.set_bit(&lower_view, 13);
        let mut two_layer = lower;
        two_layer.push(Arc::new(overlay2));

        // Pruned base: 40 bits with chunk 0 pruned (33 and 38 set beyond the pruned
        // boundary), plus a layer clearing 38 and appending 40..46 (41 and 44 set).
        let pruned_base = {
            let mut bits = [false; 40];
            bits[33] = true;
            bits[38] = true;
            let mut bm = make_bitmap(&bits);
            bm.prune_to_bit(32);
            bm
        };
        let mut overlay = ChunkOverlay::new(&pruned_base, 46, 1);
        overlay.clear_bit(&pruned_base, 38);
        overlay.set_bit(&pruned_base, 41);
        overlay.set_bit(&pruned_base, 44);
        let pruned = vec![Arc::new(overlay)];

        for (name, overlays, committed_bitmap, committed) in [
            ("flat", flat, &base, 8),
            ("one-layer", one_layer, &base, 8),
            ("two-layer", two_layer, &base, 8),
            ("pruned-base", pruned, &pruned_base, 40),
        ] {
            let view = BitmapView::over(overlays, committed_bitmap);
            let len = bitmap::Readable::<N>::len(&view);
            for tip in [committed, len, len + 3] {
                assert_matches(name, &view, tip);
            }

            // Prefetch-then-scan handoff: the prefetch is clamped to `committed` and the
            // remaining scan resumes from the continuation with the post-batch tip. The
            // handoff emits exactly every set bit in `[floor, len)` and every location in
            // `[len, tip)`.
            let tip = len + 3;
            let cap = tip as usize;
            let pruned_bits = bitmap::Readable::<N>::pruned_bits(&view);
            for floor in pruned_bits..=committed {
                let mut got = Vec::new();
                let next = (&view).fill(Location::new(floor), committed, cap, &mut got);
                (&view).fill(next, tip, cap, &mut got);
                let want: Vec<Location> = (floor..tip)
                    .filter(|&loc| loc >= len || bitmap::Readable::<N>::get_bit(&view, loc))
                    .map(Location::new)
                    .collect();
                assert_eq!(got, want, "{name} floor={floor}");
            }
        }
    }

    #[test]
    fn fill_candidates_filters_ancestor_clears() {
        let bits = [true, false, true, true, false, false, true, false];
        let base = make_bitmap(&bits);

        // Layer 1 clears committed bit 3 and appends bits 8..12 (only 9 set).
        let mut overlay1 = ChunkOverlay::new(&base, 12, 2);
        overlay1.clear_bit(&base, 3);
        overlay1.set_bit(&base, 9);
        let one = vec![Arc::new(overlay1)];
        let one_view = BitmapView::over(one.clone(), &base);

        // Layer 2 (materialized against the layer-1 view, as `build_chunk_overlay` does)
        // clears bits 6 and 9, and appends bits 12..14 (only 13 set).
        let mut overlay2 = ChunkOverlay::new(&one_view, 14, 2);
        overlay2.clear_bit(&one_view, 6);
        overlay2.clear_bit(&one_view, 9);
        overlay2.set_bit(&one_view, 13);
        let mut two = one;
        two.push(Arc::new(overlay2));
        let two_view = BitmapView::over(two, &base);

        // Bits cleared by any layer are skipped (no wasted log reads), set bits (committed or
        // appended, from whichever layer materialized the chunk last) are emitted ascending, and
        // locations at or beyond the layered length up to `tip` are emitted sequentially.
        let scan = |mut view: &BitmapView<'_, N>, tip: u64| {
            let mut got = Vec::new();
            view.fill(Location::new(0), tip, 16, &mut got);
            got
        };
        let want = |locs: &[u64]| locs.iter().copied().map(Location::new).collect::<Vec<_>>();
        assert_eq!(scan(&one_view, 12), want(&[0, 2, 6, 9]));
        assert_eq!(scan(&two_view, 14), want(&[0, 2, 13]));
        assert_eq!(scan(&two_view, 16), want(&[0, 2, 13, 14, 15]));
    }

    #[test]
    fn fill_candidates_mixes_overlay_and_base_chunks() {
        // Base spans two chunks (N=4 -> 32-bit chunks): full chunk 0 plus a partial chunk 1.
        let mut bits = [false; 40];
        for i in [1, 30, 33, 35, 38] {
            bits[i] = true;
        }
        let base = make_bitmap(&bits);

        // Layer touches only chunk 1: clears committed bit 35 and appends bits 40..44
        // (only 41 set). Chunk 0 stays unmaterialized, so the scan must fall through to
        // the committed base there.
        let mut overlay = ChunkOverlay::new(&base, 44, 1);
        overlay.clear_bit(&base, 35);
        overlay.set_bit(&base, 41);
        let view = BitmapView::over(vec![Arc::new(overlay)], &base);

        // Chunk 0 bits come from the base, chunk 1 bits from the overlay (35 filtered,
        // the appended 41 emitted).
        let mut got = Vec::new();
        (&view).fill(Location::new(0), 44, 16, &mut got);
        let want: Vec<Location> = [1, 30, 33, 38, 41].into_iter().map(Location::new).collect();
        assert_eq!(got, want);
    }

    // `trim_committed` runs at merkleize to drop the overlays a prior apply has already applied to
    // the DB's bitmap. These tests cover distinct input shapes directly, without going through the
    // full Db/batch machinery, so the structural output can be asserted.

    /// Build a view over the DB bitmap `committed` with one overlay per length in `overlay_lens`
    /// (oldest first), each materialized against the view below it.
    fn make_view<'a>(committed: &'a Bm, overlay_lens: &[u64]) -> BitmapView<'a, N> {
        let mut view = BitmapView::over(Vec::new(), committed);
        for &len in overlay_lens {
            let overlay = ChunkOverlay::new(&view, len, 0);
            view.overlays.push(Arc::new(overlay));
        }
        view
    }

    /// Overlay lengths of a view, oldest first.
    fn overlay_lens(view: &BitmapView<'_, N>) -> Vec<u64> {
        view.overlays.iter().map(|overlay| overlay.len).collect()
    }

    /// No overlays: nothing to drop. Real-world trigger: merkleizing a batch from `Db::new_batch`.
    #[test]
    fn trim_committed_no_overlays() {
        let committed = make_bitmap(&[true; 64]);
        let result = make_view(&committed, &[]).trim_committed().unwrap();
        assert!(result.overlays.is_empty());
    }

    /// Every overlay has been applied by prior applies, so all are dropped. This is the
    /// steady-state "extend a just-applied batch" flow. After `apply_batch(A)`, `A`'s own overlay
    /// has `len == committed.len()`, and the child's merkleize should start from the DB's bitmap
    /// alone.
    #[test]
    fn trim_committed_all_committed() {
        // `committed.len() == 64` and the single overlay's `len == 64`, so it is applied.
        let committed = make_bitmap(&[true; 64]);
        let result = make_view(&committed, &[64]).trim_committed().unwrap();
        assert!(result.overlays.is_empty());
    }

    /// Every overlay is still speculative, so all are kept in order. Real-world trigger:
    /// speculating multiple batches deep (A, then B off A, then C off B) without `apply_batch`
    /// in between.
    #[test]
    fn trim_committed_none_committed() {
        // `committed.len() == 32` and both overlays have `len > 32`, so neither is applied.
        let committed = make_bitmap(&[true; 32]);
        let result = make_view(&committed, &[64, 96]).trim_committed().unwrap();
        assert_eq!(overlay_lens(&result), vec![64, 96]);
    }

    /// Exactly one overlay is unapplied (the newest) on top of an applied one. This is the
    /// dominant pattern in chained growth. Real-world trigger: apply parent A, keep B (built on A)
    /// held, then merkleize C built on B.
    #[test]
    fn trim_committed_exactly_one_uncommitted() {
        // `committed.len() == 64`, so the first overlay (`len == 64`) is applied and the second
        // (`96`) is not.
        let committed = make_bitmap(&[true; 64]);
        let result = make_view(&committed, &[64, 96]).trim_committed().unwrap();
        assert_eq!(overlay_lens(&result), vec![96]);
    }

    /// Two or more unapplied overlays on top of an applied one. Real-world trigger: build A, then
    /// B on A, then C on B, apply only A, and merkleize a child of C.
    #[test]
    fn trim_committed_multiple_uncommitted() {
        // `committed.len() == 64`, so the first overlay (64) is applied and the next two (96, 128)
        // are not.
        let committed = make_bitmap(&[true; 64]);
        let result = make_view(&committed, &[64, 96, 128])
            .trim_committed()
            .unwrap();
        assert_eq!(overlay_lens(&result), vec![96, 128]);
    }

    /// The oldest kept overlay must have been built on the DB's bitmap. Viewing overlays built on
    /// a 64-bit bitmap over a 32-bit one is what a bounded reopen at an ancestor state looks like,
    /// and must be refused.
    #[test]
    fn trim_committed_rejects_earlier_committed_prefix() {
        let committed = make_bitmap(&[true; 64]);
        let overlays = make_view(&committed, &[96]).overlays;
        let recovered = make_bitmap(&[true; 32]);
        assert!(
            BitmapView::over(overlays, &recovered)
                .trim_committed()
                .is_none()
        );
    }

    type TestDb<F, const N: usize, S = Sequential> =
        fixed::Db<F, deterministic::Context, Digest, Digest, Sha256, OneCap, N, S>;

    type TestUpdate = update::Unordered<Digest, FixedEncoding<Digest>>;

    /// What a batch wrote: its pruned boundary, chunks, and grafted nodes.
    #[derive(Debug, PartialEq)]
    struct Writes<F: Graftable, const N: usize> {
        pruned_chunks: u64,
        chunks: Vec<(u64, [u8; N])>,
        nodes: Vec<(Position<F>, Digest)>,
    }

    impl<F: Graftable, const N: usize> Writes<F, N> {
        fn of(batch: &MerkleizedBatch<F, Sha256, TestUpdate, N, impl Strategy>) -> Self {
            let writes = Self {
                pruned_chunks: batch.pruned_chunks(),
                chunks: batch.chunks(),
                nodes: batch.grafted_nodes(),
            };

            // Both lists ascend without repeats, and no chunk is below the pruned boundary.
            assert!(writes.chunks.windows(2).all(|pair| pair[0].0 < pair[1].0));
            assert!(writes.nodes.windows(2).all(|pair| pair[0].0 < pair[1].0));
            assert!(
                writes
                    .chunks
                    .iter()
                    .all(|(idx, _)| *idx >= writes.pruned_chunks)
            );
            writes
        }
    }

    /// A mirror that holds bitmap chunks by chunk index and grafted nodes by operations-tree
    /// position. It is seeded from the database and advanced only by applying writes.
    struct Mirror<F: Graftable, const N: usize> {
        chunks: BTreeMap<u64, [u8; N]>,
        nodes: BTreeMap<Position<F>, Digest>,
    }

    impl<F: Graftable, const N: usize> Mirror<F, N> {
        /// Seed a mirror with the database's unpruned bitmap chunks and grafted nodes.
        fn from_db(db: &TestDb<F, N>) -> Self {
            // Copy every unpruned chunk, including a trailing partial chunk.
            let bitmap = db.bitmap();
            let chunks = (bitmap.pruned_chunks() as u64..bitmap.len().div_ceil((N * 8) as u64))
                .map(|idx| (idx, bitmap.get_chunk(idx as usize)))
                .collect();

            // Copy every grafted node the database retains, keyed by operations-tree position.
            let nodes = (0..*db.grafted_tree.size())
                .filter_map(|pos| {
                    db.grafted_tree.get_node(Position::new(pos)).map(|digest| {
                        (
                            grafting::grafted_to_ops_pos::<F>(
                                Position::new(pos),
                                grafting::height::<N>(),
                            ),
                            digest,
                        )
                    })
                })
                .collect();
            Self { chunks, nodes }
        }

        /// Insert every chunk and node in `writes` into the mirror, replacing any existing entry.
        fn apply(&mut self, writes: &Writes<F, N>) {
            self.chunks.extend(writes.chunks.iter().copied());
            self.nodes.extend(writes.nodes.iter().copied());
        }

        /// Check that the mirror holds every unpruned chunk and grafted node `db` retains.
        fn check(&self, db: &TestDb<F, N>) {
            let expected = Self::from_db(db);
            for (idx, chunk) in &expected.chunks {
                assert_eq!(self.chunks.get(idx), Some(chunk));
            }
            for (pos, digest) in &expected.nodes {
                assert_eq!(self.nodes.get(pos), Some(digest));
            }
        }
    }

    /// Check that a batch's witness binds its operations root to its canonical root, and that an
    /// ops-level proof of its operations and pinned nodes verifies under that operations root.
    fn check_frontier<F: Graftable, const N: usize>(
        batch: &MerkleizedBatch<F, Sha256, TestUpdate, N, Sequential>,
        db: &TestDb<F, N>,
    ) {
        assert!(
            batch
                .ops_root_witness()
                .verify::<Sha256>(&batch.ops_root(), &batch.root())
        );
        let (start, operations) = batch.operations();
        let pins = batch.ops_pinned_nodes(db).unwrap();
        let proof = batch.inner.proof(&db.any).unwrap();
        assert!(proof.verify_with_pinned_nodes::<Sha256, _>(
            start,
            operations.iter(),
            &pins,
            &batch.ops_root(),
        ));
    }

    /// Write the hash of `round` to the key hashed from each index in `keys`.
    fn write_keys<F: Graftable, const N: usize>(
        mut batch: UnmerkleizedBatch<F, Sha256, TestUpdate, N, Sequential>,
        keys: Range<u64>,
        round: u64,
    ) -> UnmerkleizedBatch<F, Sha256, TestUpdate, N, Sequential> {
        let value = Sha256::hash(&[&round.to_be_bytes()]);
        for key in keys {
            batch = batch.write(Sha256::hash(&[&key.to_be_bytes()]), Some(value));
        }
        batch
    }

    /// Replay a parent and its child, both merkleized before either is applied, into a mirror.
    async fn replay_chained<F: Graftable, const N: usize>(ctx: deterministic::Context) {
        // The parent writes more than two chunks of operations, so it appends grafted nodes. The
        // child rewrites every key, so its writes both overwrite nodes the parent appended and
        // append nodes of their own.
        let mut db = TestDb::<F, N>::init(
            ctx.child("storage"),
            fixed_config::<OneCap>("chained"),
            None,
        )
        .await
        .unwrap();
        let mut mirror = Mirror::from_db(&db);
        let count = (N * 16 + 5) as u64;
        let parent = write_keys(db.new_batch(), 0..count, 0)
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap();
        let child = write_keys(parent.new_batch(), 0..count, 1)
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap();
        let parent_writes = Writes::of(&parent);
        let child_writes = Writes::of(&child);
        let parent_wrote = |pos: &Position<F>| {
            parent_writes
                .nodes
                .binary_search_by_key(pos, |&(p, _)| p)
                .is_ok()
        };
        assert!(child_writes.nodes.iter().any(|(pos, _)| parent_wrote(pos)));
        assert!(child_writes.nodes.iter().any(|(pos, _)| !parent_wrote(pos)));

        // Writes cover only their own batch: an empty child of the written parent writes the one
        // chunk its commit lands in.
        let empty = parent
            .new_batch()
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap();
        assert_eq!(Writes::of(&empty).chunks.len(), 1);

        // Each batch's frontier is checked before either is applied.
        check_frontier(&parent, &db);
        check_frontier(&child, &db);

        // Applying the parent's writes and then the child's keeps the mirror in step with the
        // database.
        db = db.apply_batch(parent).await.unwrap();
        mirror.apply(&parent_writes);
        mirror.check(&db);
        db = db.apply_batch(child).await.unwrap();
        mirror.apply(&child_writes);
        mirror.check(&db);

        // Rewriting every key leaves an earlier complete chunk all zero, so its grafted leaf is the
        // operations-tree subtree root it covers. Reading that root from the operations tree checks
        // the mirror independently of the writes, and the mirror holds it in place of the leaf the
        // parent grafted while the chunk was nonzero.
        let zero = mirror
            .chunks
            .iter()
            .find(|(idx, chunk)| **idx < db.bitmap().complete_chunks() as u64 && **chunk == [0; N])
            .map(|(&idx, _)| idx)
            .expect("a complete chunk must be all zero after every key is rewritten");
        let pos = F::subtree_root_position(
            merkle::Location::new(zero * (N * 8) as u64),
            grafting::height::<N>(),
        );
        let raw = merkle::storage::Storage::get_node(&db.any.log, pos)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mirror.nodes.get(&pos), Some(&raw));
        db.destroy().await.unwrap();
    }

    /// A child's writes overwrite and extend its unapplied parent's grafted nodes, and replaying
    /// both in order reproduces MMR and MMB databases and a database with 64-byte chunks.
    #[test_traced]
    fn test_writes_replay_chained_batches() {
        deterministic::Runner::default().start(|ctx| async move {
            replay_chained::<mmr::Family, 32>(ctx.child("mmr")).await;
            replay_chained::<mmb::Family, 32>(ctx.child("mmb")).await;
            replay_chained::<mmr::Family, 64>(ctx.child("mmr64")).await;
        });
    }

    /// Writes carry the grafted leaf of a chunk that becomes graftable through operations-tree
    /// growth alone.
    #[test_traced]
    fn test_writes_pending_chunk_becomes_graftable_without_bitmap_write() {
        deterministic::Runner::default().start(|ctx| async move {
            // In MMB, chunk 0 becomes graftable only once the operations tree reaches
            // `graftable_at` operations.
            let mut db = TestDb::<mmb::Family, 32>::init(
                ctx.child("pending"),
                fixed_config::<OneCap>("pending"),
                None,
            )
            .await
            .unwrap();
            let mut mirror = Mirror::from_db(&db);
            let height = grafting::height::<32>();
            let chunk_root = mmb::Family::subtree_root_position(mmb::Location::new(0), height);
            let graftable_at = mmb::Family::peak_birth_size(chunk_root, height);

            // With the genesis commit and its own commit, the parent ends one operation short of
            // `graftable_at`, leaving chunk 0 complete but pending. Its writes keep the mirror in
            // step.
            let parent = write_keys(db.new_batch(), 0..graftable_at - 3, 0)
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            assert_eq!(*parent.bounds().tip.size, graftable_at - 1);
            assert!(parent.ops_root_witness().pending_chunk_digest.is_some());
            let writes = Writes::of(&parent);
            db = db.apply_batch(Arc::clone(&parent)).await.unwrap();
            mirror.apply(&writes);
            mirror.check(&db);

            // An empty batch adds one commit, so it reaches `graftable_at` and grafts chunk 0.
            let transition = parent
                .new_batch()
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            assert_eq!(*transition.bounds().tip.size, graftable_at);
            assert!(transition.ops_root_witness().pending_chunk_digest.is_none());

            // The empty batch writes none of chunk 0's bits, yet chunk 0's grafted leaf is the only
            // node in its writes. The mirror holds no grafted nodes before applying those writes
            // and matches the database after.
            let writes = Writes::of(&transition);
            assert!(!writes.chunks.iter().any(|(idx, _)| *idx == 0));
            assert_eq!(writes.nodes.len(), 1);
            assert!(mirror.nodes.is_empty());
            db = db.apply_batch(transition).await.unwrap();
            mirror.apply(&writes);
            mirror.check(&db);
            db.destroy().await.unwrap();
        });
    }

    /// Rewrite chunk 0 as chunk 1 becomes graftable without a bitmap write.
    async fn mixed_graft(
        ctx: deterministic::Context,
        strategy: impl Strategy,
    ) -> (
        Writes<mmb::Family, 32>,
        Digest,
        KeyValueProof<mmb::Family, Digest, 32>,
    ) {
        let config = fixed_config_full("mixed", strategy, NZUsize!(2));
        let db = TestDb::<mmb::Family, 32, _>::init(ctx, config, None)
            .await
            .unwrap();

        // Stop one operation before the second chunk's root is born.
        let height = grafting::height::<32>();
        let chunk = 1 << height;
        let root_at = |start| mmb::Family::subtree_root_position(mmb::Location::new(start), height);
        let birth = mmb::Family::peak_birth_size(root_at(chunk), height);
        let mut keys: Vec<_> = (0..birth - 3)
            .map(|i| Sha256::hash(&[&i.to_be_bytes()]))
            .collect();
        keys.sort_unstable();
        let value = Digest::from([1; 32]);
        let seed = keys
            .iter()
            .fold(db.new_batch(), |batch, &key| batch.write(key, Some(value)));
        let seed = seed.merkleize_with(&db, &mut Hold).await.unwrap();
        assert_eq!(*seed.bounds().tip.size, birth - 1);
        assert!(seed.ops_root_witness().pending_chunk_digest.is_some());
        let db = db.apply_batch(seed).await.unwrap();

        // Only chunk 0 and the partial tail change bits. Both complete chunks need leaves.
        let batch = keys[..8].iter().fold(db.new_batch(), |batch, &key| {
            batch.write(key, Some(Digest::from([2; 32])))
        });
        let batch = batch.merkleize_with(&db, &mut Hold).await.unwrap();
        let writes = Writes::of(&batch);
        assert_eq!(
            writes.chunks.iter().map(|c| c.0).collect::<Vec<_>>(),
            [0, 2]
        );
        for pos in [root_at(0), root_at(chunk)] {
            assert!(writes.nodes.iter().any(|node| node.0 == pos));
        }

        // Prove an unchanged key from the newly grafted chunk against the applied root.
        let root = batch.root();
        let db = db.apply_batch(batch).await.unwrap();
        assert_eq!(db.root(), root);
        let key = keys[chunk as usize];
        let (proof, found) = db.key_value_proof(&key).await.unwrap();
        assert_eq!(found, value);
        assert!(proof.verify::<Sha256, FixedEncoding<Digest>, _>(key, value, &root));
        db.destroy().await.unwrap();
        (writes, root, proof)
    }

    #[test_traced]
    fn test_split_mmb_graft_matches_sequential() {
        deterministic::Runner::default().start(|ctx| async move {
            let serial = mixed_graft(ctx.child("serial"), Sequential).await;
            let strategy = Explorer::parallel(&ctx.strategy(NZUsize!(2)));
            let split = mixed_graft(ctx.child("split"), strategy).await;
            assert_eq!(split, serial);
        });
    }

    /// Saved writes are unchanged after apply, prune, staleness, and dropped ancestors, and a
    /// batch held unmerkleized across a prune records the new pruning boundary.
    #[test_traced]
    fn test_writes_survive_apply_prune_and_stale_ancestors() {
        deterministic::Runner::default().start(|ctx| async move {
            // Four rounds of rewriting the same 256 keys under a proportional floor policy
            // leave enough inactive operations below the floor for a later prune to remove
            // whole chunks.
            let mut db = TestDb::<mmr::Family, 32>::init(
                ctx.child("lifecycle"),
                fixed_config::<OneCap>("lifecycle"),
                None,
            )
            .await
            .unwrap();
            for round in 0..4u64 {
                let batch = write_keys(db.new_batch(), 0..256, round)
                    .merkleize(&db)
                    .await
                    .unwrap();
                db = db.apply_batch(batch).await.unwrap();
            }

            // Save the writes of an unapplied parent and a child that rewrites the first 16 keys,
            // and seed a mirror, before anything is pruned.
            let parent = db.new_batch().merkleize(&db).await.unwrap();
            let child = write_keys(parent.new_batch(), 0..16, 4)
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let saved = Writes::of(&child);
            let saved_parent = Writes::of(&parent);
            let mut mirror = Mirror::from_db(&db);
            assert_eq!(saved.pruned_chunks, 0);

            // The parent's saved writes keep the mirror in step.
            db = db.apply_batch(Arc::clone(&parent)).await.unwrap();
            mirror.apply(&saved_parent);
            mirror.check(&db);

            // Pruning to the sync boundary removes at least one chunk. A batch at the database's
            // own state writes nothing and keeps its writes across the prune, and a fresh batch at
            // the pruned state records the new boundary. A copy of the child is written before the
            // prune and held unmerkleized across it.
            let base = db.to_batch();
            let saved_base = Writes::of(&base);
            assert!(saved_base.chunks.is_empty() && saved_base.nodes.is_empty());
            let held = write_keys(parent.new_batch(), 0..16, 4);
            let boundary = db.sync_boundary();
            db = db.prune(boundary).await.unwrap();
            assert!(db.bitmap().pruned_chunks() > 0);
            assert_eq!(Writes::of(&base), saved_base);
            assert_eq!(
                db.to_batch().pruned_chunks(),
                db.bitmap().pruned_chunks() as u64
            );

            // A batch captures the pruning boundary when it is merkleized, so the held copy records
            // the new boundary.
            let post_prune = held.merkleize_with(&db, &mut Hold).await.unwrap();
            let post_grafts = Writes::of(&post_prune);
            assert_eq!(
                post_grafts.pruned_chunks,
                db.bitmap().pruned_chunks() as u64
            );

            // The post-prune child's writes keep the mirror in step.
            db = db.apply_batch(post_prune).await.unwrap();
            mirror.apply(&post_grafts);
            mirror.check(&db);

            // Once the database moves past the saved child's chain, reading the child's frontier
            // fails as stale. The child's writes stay unchanged after the parent is dropped and
            // the database is destroyed.
            let successor = db.new_batch().merkleize_with(&db, &mut Hold).await.unwrap();
            db = db.apply_batch(successor).await.unwrap();
            assert!(matches!(child.ops_pinned_nodes(&db), Err(Error::StaleRead)));
            drop(parent);
            db.destroy().await.unwrap();
            assert_eq!(Writes::of(&child), saved);
        });
    }

    /// Merkleize a grandchild that writes `keys` while the last handle to its unapplied
    /// grandparent is dropped. Its canonical root must be the one computed with the grandparent
    /// alive, and the one a rebuild from storage computes after the chain is applied. `grafts` is
    /// whether the grandchild writes grafted nodes of its own. `direct` applies the grandchild
    /// without first applying its parent.
    async fn dropped_grandparent<F: Graftable>(
        ctx: deterministic::Context,
        keys: Range<u64>,
        grafts: bool,
        direct: bool,
    ) {
        // Commit three grafted chunks (two grafted peaks) on both MMR and MMB, so the grandparent
        // can overwrite a grafted peak the grandchild leaves untouched.
        let partition = "dropped-grafted-ancestor";
        let mut db = TestDb::<F, 32>::init(
            ctx.child("storage"),
            fixed_config::<OneCap>(partition),
            None,
        )
        .await
        .unwrap();
        let seed = write_keys(db.new_batch(), 0..900, 0)
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap();
        db = db.apply_batch(seed).await.unwrap();
        db = db.commit().await.unwrap();
        assert_eq!(db.grafted_tree.peaks().count(), 2);

        // The grandparent overwrites grafted nodes, and the parent adds one key.
        let grandparent = write_keys(db.new_batch(), 0..8, 1)
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap();
        let grandparent_nodes = grandparent.grafted_nodes();
        assert!(!grandparent_nodes.is_empty());
        let parent = write_keys(grandparent.new_batch(), 1000..1001, 2)
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap();
        assert!(parent.grafted_nodes().is_empty());
        let expected = write_keys(parent.new_batch(), keys.clone(), 3)
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap()
            .root();

        // Drop the last grandparent handle while the child is merkleized.
        let dropped = Arc::downgrade(&grandparent);
        let mut policy = ReleaseAtLimits(Cell::new(vec![grandparent]));
        let child = write_keys(parent.new_batch(), keys, 3)
            .merkleize_with(&db, &mut policy)
            .await
            .unwrap();
        assert!(dropped.upgrade().is_none());
        let child_nodes = child.grafted_nodes();
        assert_eq!(!child_nodes.is_empty(), grafts);

        // The grandparent must overwrite a peak of the child's root that the child does not
        // rewrite, or the child recomputes it instead of reading it from the grandparent's record.
        let size = Position::try_from(child.bounds().tip.size).unwrap();
        let peaks: Vec<_> = F::peaks(size).map(|(pos, _)| pos).collect();
        assert!(
            grandparent_nodes
                .iter()
                .any(|(pos, _)| peaks.contains(pos) && child_nodes.iter().all(|(p, _)| p != pos))
        );
        assert_eq!(child.root(), expected);
        check_frontier(&child, &db);

        // The root the database reports after applying the chain survives a reopen.
        if direct {
            drop(parent);
        } else {
            db = db.apply_batch(parent).await.unwrap();
        }
        db = db.apply_batch(child).await.unwrap();
        assert_eq!(db.root(), expected);
        db = db.commit().await.unwrap();
        db = db.sync().await.unwrap();
        drop(db);
        let db =
            TestDb::<F, 32>::init(ctx.child("reopen"), fixed_config::<OneCap>(partition), None)
                .await
                .unwrap();
        assert_eq!(db.root(), expected);
        db.destroy().await.unwrap();
    }

    /// A batch must keep the grafted nodes of an unapplied ancestor that is dropped while the
    /// batch is merkleized, whether or not the batch hashes grafted leaves of its own.
    fn merkleize_keeps_grafted_nodes_of_ancestor_dropped_meanwhile<F: Graftable>() {
        // Adding a key touches no grafted chunk. Rewriting a committed key does.
        for (keys, grafts) in [(1001..1002, false), (500..501, true)] {
            for direct in [false, true] {
                let keys = keys.clone();
                deterministic::Runner::default()
                    .start(|ctx| dropped_grandparent::<F>(ctx, keys, grafts, direct));
            }
        }
    }

    #[test_traced]
    fn test_merkleize_keeps_grafted_nodes_of_ancestor_dropped_meanwhile_mmr() {
        merkleize_keeps_grafted_nodes_of_ancestor_dropped_meanwhile::<mmr::Family>();
    }

    #[test_traced]
    fn test_merkleize_keeps_grafted_nodes_of_ancestor_dropped_meanwhile_mmb() {
        merkleize_keeps_grafted_nodes_of_ancestor_dropped_meanwhile::<mmb::Family>();
    }
}
