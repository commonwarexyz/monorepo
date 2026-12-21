//! Batch mutation API for Keyless QMDBs.

use super::{Db, operation::Operation};
use crate::{
    Context,
    journal::{authenticated, contiguous::Mutable},
    merkle::{Family, Location, Proof},
    qmdb::{
        Error,
        chain::{self, Bounds, Commitment, Compatible},
        value::ValueEncoding,
    },
};
use commonware_codec::EncodeShared;
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_utils::iter::zip_eq;
use std::sync::{Arc, Weak};

/// Strong ref to an ancestor [`MerkleizedBatch`] in the keyless-batch chain.
type MerkleizedParent<F, H, V, S> = Arc<MerkleizedBatch<F, H, V, S>>;

/// Result of merkleizing a batch.
type MerkleizeResult<F, H, V, S> = Result<Arc<MerkleizedBatch<F, H, V, S>>, Error<F>>;

/// A speculative batch of operations whose root digest has not yet been computed, in contrast
/// to [`MerkleizedBatch`].
///
/// Consuming [`UnmerkleizedBatch::merkleize`] produces a result containing an
/// `Arc<MerkleizedBatch>`.
pub struct UnmerkleizedBatch<F, H, V, S: Strategy>
where
    F: Family,
    V: ValueEncoding,
    H: Hasher,
    Operation<F, V>: EncodeShared,
{
    /// Metadata for this batch's commit.
    metadata: Option<V::Value>,

    /// Application-declared floor, inherited when this batch is created.
    inactivity_floor: Location<F>,

    /// Authenticated journal batch for computing the speculative Merkle root.
    journal_batch: authenticated::UnmerkleizedBatch<F, H, Operation<F, V>, S>,

    /// Pending appends, held as the operations the batch records for them.
    appends: Vec<Operation<F, V>>,

    /// Parent batch in the chain. `None` for batches created directly from the DB.
    parent: Option<MerkleizedParent<F, H, V, S>>,

    /// The state immediately before this batch's operations.
    /// This batch's i-th operation lands at location `base.size + i`.
    base: Commitment<F, H::Digest>,
}

/// A speculative batch of operations whose root digest has been computed, in contrast to
/// [`UnmerkleizedBatch`]. Reads through it return [`crate::qmdb::Error::StaleRead`] once the
/// database is at no state of its chain, for example after a sibling or one of its descendants
/// is applied (see [`crate::qmdb::chain`]).
pub struct MerkleizedBatch<F: Family, H: Hasher, V: ValueEncoding, S: Strategy>
where
    Operation<F, V>: EncodeShared,
{
    /// Authenticated journal batch (Merkle state + local items).
    pub(super) journal_batch: Arc<authenticated::MerkleizedBatch<F, H, Operation<F, V>, S>>,

    /// The parent batch in the chain, if any.
    pub(super) parent: Option<Weak<Self>>,

    /// Position and floor bounds for this batch chain.
    pub(super) bounds: chain::Bounds<F, H::Digest>,
}

impl<F: Family, H: Hasher, V: ValueEncoding, S: Strategy> Clone for MerkleizedBatch<F, H, V, S>
where
    Operation<F, V>: EncodeShared,
{
    fn clone(&self) -> Self {
        Self {
            journal_batch: Arc::clone(&self.journal_batch),
            parent: self.parent.clone(),
            bounds: self.bounds.clone(),
        }
    }
}

/// Read the operation at `loc` from this batch's items or its retained ancestor items, or return
/// `None` when the caller must read from the database.
///
/// `loc` must be at or above the chain's recorded database boundary. Nonempty ancestor chunks
/// align with the newest end of the journal batch's ancestor chunks, and detached clones can hold
/// older chunks beyond those. A batch from [`Db::to_batch`] has no chunk, but its tip is its
/// recorded boundary, so no location in range selects it.
fn read_chain_op<'a, F: Family, H: Hasher, V: ValueEncoding, S: Strategy>(
    batch: &'a MerkleizedBatch<F, H, V, S>,
    loc: u64,
) -> Option<&'a Operation<F, V>>
where
    Operation<F, V>: EncodeShared,
{
    // A chunk holds one batch's operations and ends at that batch's tip, so it covers the
    // locations in `[end - items.len(), end)`.
    let read = |end: u64, items: &'a [Operation<F, V>]| -> Option<&'a Operation<F, V>> {
        let start = end - items.len() as u64;
        (start..end)
            .contains(&loc)
            .then(|| &items[(loc - start) as usize])
    };

    // This batch's own chunk ends at its tip.
    let journal = &batch.journal_batch;
    if let Some(op) = read(journal.size(), journal.items()) {
        return Some(op);
    }

    // The parent's chunk is the newest retained ancestor chunk and ends at the parent's tip.
    // Reads of a parent's appends are the common case, so check it before searching.
    let ancestors = &batch.bounds.ancestors;
    if let Some(parent) = ancestors.first()
        && let Some(items) = journal.ancestor_items.last()
        && let Some(op) = read(*parent.size, items)
    {
        return Some(op);
    }

    // Ancestor tips are newest first, so the ancestors whose tip lies above `loc` form a prefix
    // and the oldest of them owns `loc`. The journal keeps ancestor chunks oldest first and omits
    // empty ones, so the owner's chunk is counted from the newest end. Either subtraction fails
    // only for a location no retained chunk holds, and the database serves that location.
    let index = ancestors
        .partition_point(|state| loc < *state.size)
        .checked_sub(1)?;
    let chunk = journal.ancestor_items.len().checked_sub(index + 1)?;
    read(*ancestors[index].size, journal.ancestor_items.get(chunk)?)
}

/// Return [`Error::BelowInactivityFloor`] for a read of `loc` below `floor`.
///
/// Whether the journal can still read such a location depends on local pruning, so every database
/// at the same commitment rejects it alike. The journal can read every location at or above the
/// floor, unless the database was recovered or synced with its floor below `bounds().start` (see
/// [`Db::init`]).
pub(super) fn check_floor<F: Family>(loc: Location<F>, floor: Location<F>) -> Result<(), Error<F>> {
    if loc < floor {
        return Err(Error::BelowInactivityFloor(loc));
    }
    Ok(())
}

impl<F, H, V, S: Strategy> UnmerkleizedBatch<F, H, V, S>
where
    F: Family,
    V: ValueEncoding,
    H: Hasher,
    Operation<F, V>: EncodeShared,
{
    /// The location that the next appended value will be placed at.
    pub fn size(&self) -> Location<F> {
        self.base.size + self.appends.len() as u64
    }

    /// Set the metadata recorded in this batch's commit. Defaults to `None` and is not inherited by
    /// child batches.
    pub fn with_metadata(mut self, metadata: impl Into<Option<V::Value>>) -> Self {
        self.metadata = metadata.into();
        self
    }

    /// Set the inactivity floor recorded in this batch's commit. Defaults to the database or parent
    /// batch's floor when the batch is created.
    ///
    /// The floor must be at least the parent batch's (or database's) floor and at most this
    /// batch's commit location. Merkleizing the batch checks both bounds.
    /// A floor past the commit would let a later `prune(floor)` remove the last readable commit.
    pub const fn with_inactivity_floor(mut self, floor: Location<F>) -> Self {
        self.inactivity_floor = floor;
        self
    }

    /// The recorded database boundary for this batch chain.
    ///
    /// A batch created from the database uses its base. A child inherits its parent's `db`.
    fn db(&self) -> Commitment<F, H::Digest> {
        self.parent
            .as_ref()
            .map_or(self.base, |parent| parent.bounds.db)
    }

    /// The inactivity floor this batch builds on: its parent's, or `db`'s for a batch with no
    /// parent.
    fn floor<E, C>(&self, db: &Db<F, E, V, C, H, S>) -> Location<F>
    where
        E: Context,
        C: Mutable<Item = Operation<F, V>>,
    {
        self.parent.as_ref().map_or_else(
            || db.inactivity_floor(),
            |parent| parent.bounds.inactivity_floor,
        )
    }

    /// Check that `db` is at a state of this batch's chain and return the [`Compatible`]
    /// witness that database reads require.
    #[allow(clippy::type_complexity)]
    fn compatible<'a, E, C>(
        &self,
        db: &'a Db<F, E, V, C, H, S>,
    ) -> Result<Compatible<'a, Db<F, E, V, C, H, S>>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, V>>,
    {
        self.parent.as_ref().map_or_else(
            || self.base.compatible(db, db.commitment()),
            |parent| parent.bounds.compatible(db, db.commitment()),
        )
    }

    /// Append a value.
    pub fn append(mut self, value: V::Value) -> Self {
        self.appends.push(Operation::Append(value));
        self
    }

    /// Read a value at `loc`.
    ///
    /// Reads this batch's pending appends, then its chain's operations, then the database.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain,
    /// [`Error::LocationOutOfBounds`] if `loc` is at or past [`Self::size`], and
    /// [`Error::BelowInactivityFloor`] if `loc` is below the inactivity floor this batch builds on.
    ///
    /// Returns [`crate::journal::Error::ItemPruned`] (as [`Error::Journal`]) for a location
    /// between the floor and `db.bounds().start` that neither this batch nor its chain holds. Only
    /// a database recovered or synced with its floor below `db.bounds().start` has such locations
    /// (see [`Db::init`]).
    pub async fn get<E, C>(
        &self,
        loc: Location<F>,
        db: &Db<F, E, V, C, H, S>,
    ) -> Result<Option<V::Value>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, V>>,
    {
        let db = self.compatible(db)?;
        let size = self.size();
        if loc >= size {
            return Err(Error::LocationOutOfBounds(loc, size));
        }
        let loc_val = *loc;

        // Check this batch's pending appends.
        if loc_val >= self.base.size {
            let idx = (loc_val - *self.base.size) as usize;
            return Ok(self.appends[idx].as_value().cloned());
        }
        check_floor(loc, self.floor(&*db))?;

        if let Some(parent) = self.parent.as_ref()
            && loc_val >= parent.bounds.db.size
            && let Some(op) = read_chain_op(parent, loc_val)
        {
            return Ok(op.as_value().cloned());
        }

        // Fall through to base DB.
        db.get(loc).await
    }

    /// Batch read values at multiple locations.
    ///
    /// Locations must be strictly increasing. Returns results in the same order as the input
    /// locations, each as [`Self::get`] would.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain, including
    /// for an empty input. Otherwise returns [`Error::LocationOutOfOrder`] if the locations are
    /// not strictly increasing, [`Error::LocationOutOfBounds`] if any location is at or past
    /// [`Self::size`], or the error [`Self::get`] returns for a requested location.
    pub async fn get_many<E, C>(
        &self,
        locs: &[Location<F>],
        db: &Db<F, E, V, C, H, S>,
    ) -> Result<Vec<Option<V::Value>>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, V>>,
    {
        let db = self.compatible(db)?;
        if locs.is_empty() {
            return Ok(Vec::new());
        }
        super::db::check_locations(locs, self.size())?;
        check_floor(locs[0], self.floor(&*db))?;
        let mut results = Vec::with_capacity(locs.len());
        let mut db_indices = Vec::new();
        let mut db_locs = Vec::new();

        for (i, &loc) in locs.iter().enumerate() {
            let loc_val = *loc;

            // Check this batch's pending appends.
            if loc_val >= self.base.size {
                let idx = (loc_val - *self.base.size) as usize;
                results.push(self.appends[idx].as_value().cloned());
                continue;
            }

            // Check parent operation chain.
            if let Some(parent) = self.parent.as_ref()
                && loc_val >= parent.bounds.db.size
                && let Some(op) = read_chain_op(parent, loc_val)
            {
                results.push(op.as_value().cloned());
                continue;
            }

            // Need DB fallthrough, so record index for reassembly.
            db_indices.push(i);
            db_locs.push(loc);
            results.push(None);
        }

        if !db_locs.is_empty() {
            let db_results = db.get_many(&db_locs).await?;
            for (slot, value) in zip_eq(db_indices, db_results) {
                results[slot] = value;
            }
        }

        Ok(results)
    }

    /// Resolve appends into operations, merkleize, and return the batch.
    ///
    /// The commit records the batch's inactivity floor (see [`Self::with_inactivity_floor`]).
    ///
    /// # Errors
    ///
    /// - Returns [`Error::StaleBatch`] if `db` is not at a state of this batch's chain or an
    ///   unapplied ancestor was dropped.
    /// - Returns [`Error::FloorRegressed`] if `inactivity_floor` is below the floor this batch
    ///   builds on, and [`Error::FloorBeyondCommit`] if it is past the commit location.
    #[tracing::instrument(name = "qmdb.keyless.batch.merkleize", level = "info", skip_all)]
    pub async fn merkleize<E, C>(mut self, db: &Db<F, E, V, C, H, S>) -> MerkleizeResult<F, H, V, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, V>>,
    {
        let metadata = self.metadata.take();
        let inactivity_floor = self.inactivity_floor;
        let live_ancestors: Vec<_> =
            chain::parent_and_ancestors(self.parent.as_ref(), |parent| parent.ancestors())
                .collect();
        let boundary = chain::effective_boundary(
            self.db(),
            live_ancestors.last().map(|oldest| oldest.bounds.base),
        );

        let ancestors: Vec<_> = live_ancestors
            .iter()
            .map(|batch| batch.commitment())
            .collect();
        let db = chain::merkleizable(db, db.commitment(), boundary, ancestors.iter().copied())?;
        let start_floor = self.floor(&*db);

        // Build operations: one Append per value, then Commit.
        let mut ops = self.appends;
        ops.reserve_exact(1); // Keeps a full vector from doubling to fit the Commit.
        ops.push(Operation::Commit(metadata, inactivity_floor));

        let total_size = self.base.size + ops.len() as u64;
        chain::validate_merkleize_floor::<F>(start_floor, inactivity_floor, total_size - 1)?;
        let inactive_peaks = F::inactive_peaks(total_size, inactivity_floor);

        // Leaf and node hashing dominate merkleization, so run them as one job through the
        // strategy (see `Journal::merkleize`).
        let (journal, root) = db
            .journal
            .merkleize(self.journal_batch, ops, inactive_peaks)
            .await?;

        // Hold ancestor batches until the journal has captured their operations and nodes.
        drop(live_ancestors);

        Ok(Arc::new(MerkleizedBatch {
            journal_batch: journal,
            parent: self.parent.as_ref().map(Arc::downgrade),
            bounds: chain::Bounds {
                base: self.base,
                db: boundary,
                tip: Commitment {
                    size: total_size,
                    root,
                },
                ancestors,
                inactivity_floor,
            },
        }))
    }
}

impl<F: Family, H: Hasher, V: ValueEncoding, S: Strategy> MerkleizedBatch<F, H, V, S>
where
    Operation<F, V>: EncodeShared,
{
    /// Iterate over ancestor batches (parent first, then grandparent, etc.).
    pub(super) fn ancestors(&self) -> impl Iterator<Item = Arc<Self>> + use<F, H, V, S> {
        chain::ancestors(self.parent.as_ref(), |batch| batch.parent.as_ref())
    }

    /// The [`Commitment`] this batch commits to.
    pub(super) const fn commitment(&self) -> Commitment<F, H::Digest> {
        self.bounds.tip
    }

    /// Return the speculative root.
    pub const fn root(&self) -> H::Digest {
        self.bounds.tip.root
    }

    /// Return the [`Bounds`] of the batch.
    pub const fn bounds(&self) -> &Bounds<F, H::Digest> {
        &self.bounds
    }

    /// Return the operations this batch appends to the log and the location of the first.
    pub fn operations(&self) -> (Location<F>, Arc<Vec<Operation<F, V>>>) {
        (
            self.bounds.base.size,
            Arc::clone(self.journal_batch.items()),
        )
    }

    /// Inclusion proof for the operations returned by [`Self::operations`], anchored at
    /// this batch's tip. The pair verifies against [`Self::root`] via
    /// [`crate::qmdb::ProofExt::verify`]. Together with [`Self::pinned_nodes`] they verify via
    /// [`crate::qmdb::ProofExt::verify_with_pinned_nodes`].
    ///
    /// Nodes appended by unapplied ancestors come from the records this batch retained when it
    /// was merkleized. Nodes below the chain are read from `db`'s
    /// [Merkle store][crate::merkle::mem::Mem], which retains them at least until this batch's
    /// changes are flushed after apply, by a commit, a sync, a start_sync, or a prune that raises
    /// the pruning boundary.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain,
    /// [`crate::merkle::Error::ElementPruned`] if a required node has been pruned, and
    /// [`crate::merkle::Error::Empty`] if the batch has no operations (such as a batch from
    /// [`Db::to_batch`]).
    pub fn proof<E, C>(&self, db: &Db<F, E, V, C, H, S>) -> Result<Proof<F, H::Digest>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, V>>,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        let inactive_peaks = F::inactive_peaks(self.bounds.tip.size, self.bounds.inactivity_floor);
        db.journal
            .speculative_proof(&self.journal_batch, inactive_peaks)
            .map_err(Into::into)
    }

    /// The Merkle frontier at the first operation returned by [`Self::operations`]
    /// ([`Family::nodes_to_pin`]), which lets a consumer holding only this batch's base rebuild
    /// compact state and replay the operations. The operations, [`Self::proof`], and pinned
    /// nodes verify against [`Self::root`] via [`crate::qmdb::ProofExt::verify_with_pinned_nodes`].
    ///
    /// Nodes appended by unapplied ancestors come from the records this batch retained when it
    /// was merkleized. Nodes below the chain are read from `db`'s
    /// [Merkle store][crate::merkle::mem::Mem], which retains them at least until this batch's
    /// changes are flushed after apply, by a commit, a sync, a start_sync, or a prune that raises
    /// the pruning boundary.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain, and
    /// [`crate::merkle::Error::ElementPruned`] if a required node has been pruned.
    pub fn pinned_nodes<E, C>(&self, db: &Db<F, E, V, C, H, S>) -> Result<Vec<H::Digest>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, V>>,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        db.journal
            .speculative_pinned_nodes(&self.journal_batch)
            .map_err(Into::into)
    }

    /// Read a value at `loc`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain,
    /// [`Error::LocationOutOfBounds`] if `loc` is at or past the tip size in [`Self::bounds`], and
    /// [`Error::BelowInactivityFloor`] if `loc` is below this batch's inactivity floor.
    ///
    /// Returns [`crate::journal::Error::ItemPruned`] (as [`Error::Journal`]) for a location
    /// between the floor and `db.bounds().start` that neither this batch nor its chain holds. Only
    /// a database recovered or synced with its floor below `db.bounds().start` has such locations
    /// (see [`Db::init`]).
    pub async fn get<E, C>(
        &self,
        loc: Location<F>,
        db: &Db<F, E, V, C, H, S>,
    ) -> Result<Option<V::Value>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, V>>,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        let size = self.bounds.tip.size;
        if loc >= size {
            return Err(Error::LocationOutOfBounds(loc, size));
        }
        check_floor(loc, self.bounds.inactivity_floor)?;
        let loc_val = *loc;

        if loc_val >= self.bounds.db.size
            && let Some(op) = read_chain_op(self, loc_val)
        {
            return Ok(op.as_value().cloned());
        }

        // Fall through to base DB.
        db.get(loc).await
    }

    /// Batch read values at multiple locations.
    ///
    /// Locations must be strictly increasing. Returns results in the same order as the input
    /// locations, each as [`Self::get`] would.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain, including
    /// for an empty input. Otherwise returns [`Error::LocationOutOfOrder`] if the locations are
    /// not strictly increasing, [`Error::LocationOutOfBounds`] if any location is at or past
    /// the tip size in [`Self::bounds`], or the error [`Self::get`] returns for a requested
    /// location.
    pub async fn get_many<E, C>(
        &self,
        locs: &[Location<F>],
        db: &Db<F, E, V, C, H, S>,
    ) -> Result<Vec<Option<V::Value>>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, V>>,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        if locs.is_empty() {
            return Ok(Vec::new());
        }
        super::db::check_locations(locs, self.bounds.tip.size)?;
        check_floor(locs[0], self.bounds.inactivity_floor)?;
        let mut results = Vec::with_capacity(locs.len());
        let mut db_indices = Vec::new();
        let mut db_locs = Vec::new();

        for (i, &loc) in locs.iter().enumerate() {
            let loc_val = *loc;

            if loc_val >= self.bounds.db.size
                && let Some(op) = read_chain_op(self, loc_val)
            {
                results.push(op.as_value().cloned());
                continue;
            }

            db_indices.push(i);
            db_locs.push(loc);
            results.push(None);
        }

        if !db_locs.is_empty() {
            let db_results = db.get_many(&db_locs).await?;
            for (slot, value) in zip_eq(db_indices, db_results) {
                results[slot] = value;
            }
        }

        Ok(results)
    }

    /// Create a new speculative batch of operations with this batch as its parent.
    ///
    /// Every unapplied ancestor in the chain must be held until the child (or any descendant) is
    /// merkleized. Otherwise, `merkleize` returns [`Error::StaleBatch`].
    ///
    /// A child can be created from a stale parent. While the database is at none of the chain's
    /// states, the child's reads return [`Error::StaleRead`], and merkleizing it returns
    /// [`Error::StaleBatch`].
    pub fn new_batch(self: &Arc<Self>) -> UnmerkleizedBatch<F, H, V, S> {
        UnmerkleizedBatch {
            journal_batch: self.journal_batch.new_batch(),
            appends: Vec::new(),
            parent: Some(Arc::clone(self)),
            metadata: None,
            inactivity_floor: self.bounds.inactivity_floor,
            base: self.commitment(),
        }
    }
}

impl<F, E, V, C, H, S> Db<F, E, V, C, H, S>
where
    F: Family,
    E: Context,
    V: ValueEncoding,
    C: Mutable<Item = Operation<F, V>>,
    H: Hasher,
    S: Strategy,
    Operation<F, V>: EncodeShared,
{
    /// Create a new speculative batch of operations with this database as its parent.
    pub fn new_batch(&self) -> UnmerkleizedBatch<F, H, V, S> {
        UnmerkleizedBatch {
            journal_batch: self.journal.new_batch(),
            appends: Vec::new(),
            parent: None,
            metadata: None,
            inactivity_floor: self.inactivity_floor_loc,
            base: self.commitment(),
        }
    }

    /// Create an initial [`MerkleizedBatch`] from the DB's current state.
    pub fn to_batch(&self) -> Arc<MerkleizedBatch<F, H, V, S>> {
        Arc::new(MerkleizedBatch {
            journal_batch: self.journal.to_merkleized_batch(),
            parent: None,
            bounds: Bounds::from_db(self.commitment(), self.inactivity_floor_loc),
        })
    }
}

impl<F: Family, H: Hasher, V: ValueEncoding, S: Strategy> crate::qmdb::sync::MerkleizedBatch
    for MerkleizedBatch<F, H, V, S>
where
    Operation<F, V>: EncodeShared,
{
    type Family = F;
    type Digest = H::Digest;

    fn root(&self) -> H::Digest {
        self.root()
    }

    fn target(&self) -> crate::qmdb::sync::Target<F, H::Digest> {
        crate::qmdb::sync::Target {
            root: self.root(),
            range: commonware_utils::non_empty_range!(
                self.bounds.inactivity_floor,
                self.bounds.tip.size
            ),
        }
    }
}
