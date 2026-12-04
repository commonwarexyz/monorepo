//! Batch mutation API for Immutable QMDBs.

use super::Db;
use crate::{
    Context,
    journal::{authenticated, contiguous::Mutable},
    merkle::{Family, Location, Proof},
    qmdb::{
        Error,
        chain::{self, Bounds, Commitment, Compatible},
        immutable::operation::Operation,
        operation::Key,
        value::ValueEncoding,
    },
    translator::Translator,
};
use commonware_codec::EncodeShared;
use commonware_cryptography::{Digest, Hasher};
use commonware_parallel::Strategy;
use commonware_utils::{Widen, iter::zip_eq};
use core::borrow::Borrow;
use std::{
    collections::BTreeMap,
    iter,
    sync::{Arc, Weak},
};

/// Look up `key`'s value in a batch operation chunk starting at `base`, ignoring a set below
/// the inactivity `floor`.
///
/// Each non-empty immutable batch stores its `Operation::Set` entries in strictly sorted key
/// order followed by a single `Operation::Commit`. A reopened database indexes only operations
/// at or above its floor, so batch reads skip entries below `floor` to answer alike on every
/// database at the same commitment.
fn lookup_active<'a, F: Family, K: Key, V: ValueEncoding>(
    base: u64,
    items: &'a [Operation<F, K, V>],
    key: &K,
    floor: Location<F>,
) -> Option<&'a V::Value> {
    let sets = &items[..items.len().saturating_sub(1)];
    let idx = sets
        .binary_search_by(|op| {
            let Operation::Set(k, _) = op else {
                unreachable!("non-commit immutable batch operation must be a set");
            };
            k.cmp(key)
        })
        .ok()?;
    let loc = Location::new(base + Widen::widen(idx));
    if loc < floor {
        return None;
    }
    let Operation::Set(_, value) = &sets[idx] else {
        unreachable!("non-commit immutable batch operation must be a set");
    };
    Some(value)
}

/// Result of merkleizing a batch.
type MerkleizeResult<F, D, K, V, S> = Result<Arc<MerkleizedBatch<F, D, K, V, S>>, Error<F>>;

/// A speculative batch of operations whose root digest has not yet been computed, in contrast
/// to [`MerkleizedBatch`].
///
/// Consuming [`UnmerkleizedBatch::merkleize`] produces a merkleized batch.
/// Methods that need the DB (e.g. [`get`](Self::get)) accept it as a parameter.
#[allow(clippy::type_complexity)]
pub struct UnmerkleizedBatch<F, H, K, V, S: Strategy>
where
    F: Family,
    K: Key,
    V: ValueEncoding,
    H: Hasher,
{
    /// Metadata for this batch's commit.
    metadata: Option<V::Value>,

    /// Application-declared floor, inherited when this batch is created.
    inactivity_floor: Location<F>,

    /// Authenticated journal batch for computing the speculative Merkle root.
    journal_batch: authenticated::UnmerkleizedBatch<F, H, Operation<F, K, V>, S>,

    /// Pending mutations.
    mutations: BTreeMap<K, V::Value>,

    /// Parent batch in the chain. `None` for batches created directly from the DB.
    parent: Option<Arc<MerkleizedBatch<F, H::Digest, K, V, S>>>,

    /// The state immediately before this batch's operations.
    /// This batch's i-th operation lands at location `base.size + i`.
    base: Commitment<F, H::Digest>,
}

/// Merkleized authenticated-journal batch wrapping an [`Operation`] payload.
type JournalBatch<F, D, K, V, S> = Arc<authenticated::MerkleizedBatch<F, D, Operation<F, K, V>, S>>;

/// A speculative batch of operations whose root digest has been computed, in contrast to
/// [`UnmerkleizedBatch`]. Reads through it return [`crate::qmdb::Error::StaleRead`] once the
/// database is at no state of its chain, for example after a sibling or one of its descendants
/// is applied (see [`crate::qmdb::chain`]).
#[derive(Clone)]
pub struct MerkleizedBatch<F: Family, D: Digest, K: Key, V: ValueEncoding, S: Strategy> {
    /// Authenticated journal batch (Merkle state + local and retained ancestor operations).
    ///
    /// Each non-empty chunk stores `Operation::Set` entries in strictly sorted key order
    /// followed by one `Operation::Commit`, so reads binary-search the chunks and `apply_batch`
    /// indexes the unapplied ones.
    pub(super) journal_batch: JournalBatch<F, D, K, V, S>,

    /// The parent batch in the chain, if any.
    pub(super) parent: Option<Weak<Self>>,

    /// Position and floor bounds for this batch chain.
    pub(super) bounds: chain::Bounds<F, D>,
}

impl<F, H, K, V, S: Strategy> UnmerkleizedBatch<F, H, K, V, S>
where
    F: Family,
    K: Key,
    V: ValueEncoding,
    H: Hasher,
    Operation<F, K, V>: EncodeShared,
{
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
    pub const fn with_inactivity_floor(mut self, floor: Location<F>) -> Self {
        self.inactivity_floor = floor;
        self
    }

    /// The database boundary for this batch chain.
    ///
    /// A batch created from the database uses its base. A child inherits its parent's `db`.
    fn db(&self) -> Commitment<F, H::Digest> {
        self.parent
            .as_ref()
            .map_or(self.base, |parent| parent.bounds.db)
    }

    /// The inactivity floor this batch builds on: its parent's, or `db`'s for a batch with no
    /// parent.
    fn floor<E, C, T>(&self, db: &Db<F, E, K, V, C, H, T, S>) -> Location<F>
    where
        E: Context,
        C: Mutable<Item = Operation<F, K, V>>,
        C::Item: EncodeShared,
        T: Translator,
    {
        self.parent.as_ref().map_or_else(
            || db.inactivity_floor(),
            |parent| parent.bounds.inactivity_floor,
        )
    }

    /// Check that `db` is at a state of this batch's chain and return the [`Compatible`]
    /// witness that database reads require.
    #[allow(clippy::type_complexity)]
    fn compatible<'a, E, C, T>(
        &self,
        db: &'a Db<F, E, K, V, C, H, T, S>,
    ) -> Result<Compatible<'a, Db<F, E, K, V, C, H, T, S>>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, K, V>>,
        C::Item: EncodeShared,
        T: Translator,
    {
        self.parent.as_ref().map_or_else(
            || self.base.compatible(db, db.commitment()),
            |parent| parent.bounds.compatible(db, db.commitment()),
        )
    }

    /// Set a key to a value.
    ///
    /// The key must not already be set in the database history or in any ancestor batch.
    pub fn set(mut self, key: K, value: V::Value) -> Self {
        self.mutations.insert(key, value);
        self
    }

    /// Read through this batch's pending mutations, then the operations its ancestor batches
    /// retain, newest first, then the database.
    ///
    /// Only operations at or above the inactivity floor this batch builds on are read, so every
    /// database at the same commitment answers alike, however far it has pruned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get<E, C, T>(
        &self,
        key: &K,
        db: &Db<F, E, K, V, C, H, T, S>,
    ) -> Result<Option<V::Value>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, K, V>>,
        C::Item: EncodeShared,
        T: Translator,
    {
        let db = self.compatible(db)?;
        // Check this batch's pending mutations.
        if let Some(value) = self.mutations.get(key) {
            return Ok(Some(value.clone()));
        }
        let floor = self.floor(&*db);
        if let Some(parent) = self.parent.as_ref()
            && let Some(value) = parent.read_value(key, db.bounds().end, floor)
        {
            return Ok(Some(value.clone()));
        }
        // Fall through to base DB.
        db.get_from(key, floor).await
    }

    /// Batch read multiple keys.
    ///
    /// Returns results in the same order as the input keys, matching [`Self::get`] for each key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get_many<E, C, T>(
        &self,
        keys: &[impl Borrow<K> + Sync],
        db: &Db<F, E, K, V, C, H, T, S>,
    ) -> Result<Vec<Option<V::Value>>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, K, V>>,
        C::Item: EncodeShared,
        T: Translator,
    {
        let db = self.compatible(db)?;
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let floor = self.floor(&*db);

        let mut results: Vec<Option<V::Value>> = Vec::with_capacity(keys.len());
        let mut db_indices = Vec::new();
        let mut db_keys = Vec::new();
        let db_size = db.bounds().end;
        let mut min_end = None;

        for (i, key) in keys.iter().enumerate() {
            let key = key.borrow();
            // Check local mutations.
            if let Some(value) = self.mutations.get(key) {
                results.push(Some(value.clone()));
                continue;
            }

            // Check the parent's retained operation chunks.
            if let Some(parent) = self.parent.as_ref()
                && let Some(value) = parent.read_value_bounded(key, db_size, floor, &mut min_end)
            {
                results.push(Some(value.clone()));
                continue;
            }

            // Need DB fallthrough.
            db_indices.push(i);
            db_keys.push(key);
            results.push(None);
        }

        if !db_keys.is_empty() {
            let db_results = db.get_many_from(&db_keys, floor).await?;
            for (slot, value) in zip_eq(db_indices, db_results) {
                results[slot] = value;
            }
        }

        Ok(results)
    }

    /// Resolve mutations into operations and return a merkleized batch.
    ///
    /// The commit records the batch's inactivity floor (see [`Self::with_inactivity_floor`]), which
    /// declares every operation before it inactive.
    ///
    /// # Errors
    ///
    /// - Returns [`Error::StaleBatch`] if `db` is not at a state of this batch's chain or an
    ///   unapplied ancestor was dropped.
    /// - Returns [`Error::FloorRegressed`] if `inactivity_floor` is below the floor this batch
    ///   builds on, and [`Error::FloorBeyondCommit`] if it is past the commit location.
    #[tracing::instrument(name = "qmdb.immutable.batch.merkleize", level = "info", skip_all)]
    pub async fn merkleize<E, C, T>(
        mut self,
        db: &Db<F, E, K, V, C, H, T, S>,
    ) -> MerkleizeResult<F, H::Digest, K, V, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, K, V>>,
        C::Item: EncodeShared,
        T: Translator,
    {
        let metadata = self.metadata.take();
        let inactivity_floor = self.inactivity_floor;
        let base = self.base.size;

        let live_ancestors: Vec<_> =
            chain::parent_and_ancestors(self.parent.as_ref(), |parent| parent.ancestors())
                .collect();
        let boundary = chain::effective_boundary(
            self.db(),
            live_ancestors.last().map(|oldest| oldest.bounds.base),
        );

        // Compute the batch chain bounds.
        let ancestors: Vec<_> = live_ancestors
            .iter()
            .map(|batch| batch.commitment())
            .collect();
        let db = chain::merkleizable(db, db.commitment(), boundary, ancestors.iter().copied())?;
        let start_floor = self.floor(&*db);

        // Build operations: one Set per key, then Commit. `self.mutations` is a BTreeMap, so
        // iteration yields keys in sorted order, which speculative reads rely on for binary search.
        let mut ops: Vec<Operation<F, K, V>> = Vec::with_capacity(self.mutations.len() + 1);
        for (key, value) in self.mutations {
            ops.push(Operation::Set(key, value));
        }
        ops.push(Operation::Commit(metadata, inactivity_floor));

        let total_size = base + ops.len() as u64;
        chain::validate_merkleize_floor::<F>(start_floor, inactivity_floor, total_size - 1)?;
        let inactive_peaks = F::inactive_peaks(total_size, inactivity_floor);

        // Leaf and node hashing dominate merkleization, so run them as one job through the
        // strategy (see `Journal::merkleize`).
        let (journal, root) = db
            .journal
            .merkleize(self.journal_batch, ops, inactive_peaks)
            .await?;

        let batch = MerkleizedBatch {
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
        };

        // Reads and `apply_batch` inspect the operation chunks the journal batch collected when it
        // was merkleized above.
        if let Some(oldest) = live_ancestors.last() {
            let (base, _) = batch
                .chunks()
                .last()
                .expect("a batch retains its own operations");
            assert!(
                base <= *oldest.bounds.base.size,
                "retained ancestors must have retained operations"
            );
        }

        // Hold ancestor batches until the journal has captured their operations and nodes.
        drop(live_ancestors);

        Ok(Arc::new(batch))
    }
}

impl<F: Family, D: Digest, K: Key, V: ValueEncoding, S: Strategy> MerkleizedBatch<F, D, K, V, S>
where
    Operation<F, K, V>: EncodeShared,
{
    /// Return the speculative root.
    pub const fn root(&self) -> D {
        self.bounds.tip.root
    }

    /// Return the [`Bounds`] of the batch.
    pub const fn bounds(&self) -> &Bounds<F, D> {
        &self.bounds
    }

    /// Return the operations this batch appends to the log and the location of the first.
    #[allow(clippy::type_complexity)]
    pub fn operations(&self) -> (Location<F>, Arc<Vec<Operation<F, K, V>>>) {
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
    /// changes are flushed (by a commit or sync after apply).
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain,
    /// [`crate::merkle::Error::ElementPruned`] if a required node has been pruned, and
    /// [`crate::merkle::Error::Empty`] if the batch has no operations (such as a batch from
    /// [`Db::to_batch`]).
    pub fn proof<E, C, H, T>(
        &self,
        db: &Db<F, E, K, V, C, H, T, S>,
    ) -> Result<Proof<F, D>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, K, V>>,
        H: Hasher<Digest = D>,
        T: Translator,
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
    /// changes are flushed (by a commit or sync after apply).
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain, and
    /// [`crate::merkle::Error::ElementPruned`] if a required node has been pruned.
    pub fn pinned_nodes<E, C, H, T>(
        &self,
        db: &Db<F, E, K, V, C, H, T, S>,
    ) -> Result<Vec<D>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, K, V>>,
        H: Hasher<Digest = D>,
        T: Translator,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        db.journal
            .speculative_pinned_nodes(&self.journal_batch)
            .map_err(Into::into)
    }

    /// The retained operation chunks newest first, each with the location of its first
    /// operation: this batch's own operations, then each retained ancestor's.
    fn chunks(&self) -> impl Iterator<Item = (u64, &[Operation<F, K, V>])> {
        let mut base = *self.bounds.tip.size;
        iter::once(self.journal_batch.items())
            .chain(self.journal_batch.ancestor_items.iter().rev())
            .map(move |items| {
                base -= Widen::widen(items.len());
                (base, items.as_slice())
            })
    }

    /// Yield the retained operation chunks whose end location exceeds `min_end`, newest first.
    pub(super) fn chunks_above(
        &self,
        min_end: u64,
    ) -> impl Iterator<Item = (u64, &[Operation<F, K, V>])> {
        self.chunks()
            .take_while(move |(base, items)| base + Widen::widen(items.len()) > min_end)
    }

    /// Yield the unapplied operation chunks for a compatible database at `db_size`, newest first.
    pub(super) fn unapplied_chunks(
        &self,
        db_size: Location<F>,
    ) -> impl Iterator<Item = (u64, &[Operation<F, K, V>])> {
        self.chunks_above(*db_size)
    }

    /// The exclusive lower bound on the end location of the chunks a read consults in memory
    /// before falling back to a compatible database at `db_size` with inactivity floor `floor`. A
    /// chunk is consulted only if it ends above this bound.
    ///
    /// The walk stops at the first ancestor that is both unreachable and applied (the database
    /// holds that layer and every older one) and skips chunks entirely below `floor`. A reachable
    /// applied ancestor stays in the walk so its writes resolve from memory.
    pub(super) fn read_min_end(&self, db_size: Location<F>, floor: Location<F>) -> u64 {
        let mut reachable = iter::once_with(|| self.ancestors()).flatten();
        let mut min_end = *self.bounds.db.size;
        for state in &self.bounds.ancestors {
            if reachable.next().is_none() && state.size <= db_size {
                min_end = *state.size;
                break;
            }
        }
        min_end.max(*floor)
    }

    /// The operation chunks a read consults before a compatible database at `db_size`, newest
    /// first: this batch's own, then each ancestor's that ends above [`Self::read_min_end`].
    ///
    /// The ancestors are walked only down to the chunk yielded last, so a read that stops at its
    /// first match walks no further.
    pub(super) fn read_chunks(
        &self,
        db_size: Location<F>,
        floor: Location<F>,
    ) -> impl Iterator<Item = (u64, &[Operation<F, K, V>])> {
        let lowest_end = (*self.bounds.db.size).max(*floor);
        let mut reachable = iter::once_with(|| self.ancestors()).flatten();
        let mut states = self.bounds.ancestors.iter().peekable();
        let mut chunks = self.chunks();
        let own = chunks.next();
        own.into_iter()
            .chain(chunks.take_while(move |(base, items)| {
                let end = base + Widen::widen(items.len());
                if end <= lowest_end {
                    return false;
                }

                // The walk ends at the first ancestor that is both unreachable and applied, as in
                // [`Self::read_min_end`]. Ancestors that end below this chunk are left for the next.
                while let Some(state) = states.next_if(|state| *state.size >= end) {
                    if reachable.next().is_none() && state.size <= db_size {
                        return false;
                    }
                }
                true
            }))
    }

    /// The value set for `key`, at or above `floor`, in the chunks [`Self::read_chunks`] yields.
    fn read_value(&self, key: &K, db_size: Location<F>, floor: Location<F>) -> Option<&V::Value> {
        self.read_chunks(db_size, floor)
            .find_map(|(base, items)| lookup_active(base, items, key, floor))
    }

    /// Like [`Self::read_value`], for reads that share `db_size` and `floor`.
    ///
    /// This batch's own chunk is searched before the ancestors are walked to find
    /// [`Self::read_min_end`], so a key this batch sets costs no walk. `min_end` holds that bound
    /// once a read has computed it, so the reads that share it walk at most once.
    fn read_value_bounded(
        &self,
        key: &K,
        db_size: Location<F>,
        floor: Location<F>,
        min_end: &mut Option<u64>,
    ) -> Option<&V::Value> {
        let (base, items) = self
            .chunks()
            .next()
            .expect("a batch has its own operation chunk");
        lookup_active(base, items, key, floor).or_else(|| {
            // This batch's own chunk ends above the bound unless it is empty, so it is the first
            // chunk yielded, if any.
            let bound = *min_end.get_or_insert_with(|| self.read_min_end(db_size, floor));
            self.chunks_above(bound)
                .skip(1)
                .find_map(|(base, items)| lookup_active(base, items, key, floor))
        })
    }

    /// Iterate over ancestor batches (parent first, then grandparent, etc.).
    pub(super) fn ancestors(&self) -> impl Iterator<Item = Arc<Self>> + use<F, D, K, V, S> {
        chain::ancestors(self.parent.clone(), |batch| batch.parent.as_ref())
    }

    /// The [`Commitment`] this batch commits to.
    pub(super) const fn commitment(&self) -> Commitment<F, D> {
        self.bounds.tip
    }

    /// Read through this batch's operations, then the operations its ancestor batches retain,
    /// newest first, then the database.
    ///
    /// Only operations at or above this batch's inactivity floor are read, so every database at
    /// the same commitment answers alike, however far it has pruned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get<E, C, H, T>(
        &self,
        key: &K,
        db: &Db<F, E, K, V, C, H, T, S>,
    ) -> Result<Option<V::Value>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, K, V>>,
        C::Item: EncodeShared,
        H: Hasher<Digest = D>,
        T: Translator,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        let floor = self.bounds.inactivity_floor;
        if let Some(value) = self.read_value(key, db.bounds().end, floor) {
            return Ok(Some(value.clone()));
        }
        db.get_from(key, floor).await
    }

    /// Batch read multiple keys.
    ///
    /// Returns results in the same order as the input keys, matching [`Self::get`] for each key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get_many<E, C, H, T>(
        &self,
        keys: &[impl Borrow<K> + Sync],
        db: &Db<F, E, K, V, C, H, T, S>,
    ) -> Result<Vec<Option<V::Value>>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, K, V>>,
        C::Item: EncodeShared,
        H: Hasher<Digest = D>,
        T: Translator,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let floor = self.bounds.inactivity_floor;

        let mut results: Vec<Option<V::Value>> = Vec::with_capacity(keys.len());
        let mut db_indices = Vec::new();
        let mut db_keys = Vec::new();
        let db_size = db.bounds().end;
        let mut min_end = None;

        for (i, key) in keys.iter().enumerate() {
            let key = key.borrow();
            if let Some(value) = self.read_value_bounded(key, db_size, floor, &mut min_end) {
                results.push(Some(value.clone()));
                continue;
            }

            // Need DB fallthrough.
            db_indices.push(i);
            db_keys.push(key);
            results.push(None);
        }

        if !db_keys.is_empty() {
            let db_results = db.get_many_from(&db_keys, floor).await?;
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
    pub fn new_batch<H>(self: &Arc<Self>) -> UnmerkleizedBatch<F, H, K, V, S>
    where
        H: Hasher<Digest = D>,
    {
        UnmerkleizedBatch {
            journal_batch: self.journal_batch.new_batch::<H>(),
            mutations: BTreeMap::new(),
            parent: Some(Arc::clone(self)),
            metadata: None,
            inactivity_floor: self.bounds.inactivity_floor,
            base: self.commitment(),
        }
    }
}

impl<F, E, K, V, C, H, T, S> Db<F, E, K, V, C, H, T, S>
where
    F: Family,
    E: Context,
    K: Key,
    V: ValueEncoding,
    C: Mutable<Item = Operation<F, K, V>>,
    C::Item: EncodeShared,
    H: Hasher,
    T: Translator,
    S: Strategy,
{
    /// Create a new speculative batch of operations with this database as its parent.
    pub fn new_batch(&self) -> UnmerkleizedBatch<F, H, K, V, S> {
        UnmerkleizedBatch {
            journal_batch: self.journal.new_batch(),
            mutations: BTreeMap::new(),
            parent: None,
            metadata: None,
            inactivity_floor: self.inactivity_floor_loc,
            base: self.commitment(),
        }
    }

    /// Create an initial [`MerkleizedBatch`] from the DB's current state.
    pub fn to_batch(&self) -> Arc<MerkleizedBatch<F, H::Digest, K, V, S>> {
        Arc::new(MerkleizedBatch {
            journal_batch: self.journal.to_merkleized_batch(),
            parent: None,
            bounds: chain::Bounds::from_db(self.commitment(), self.inactivity_floor_loc),
        })
    }
}

impl<F: Family, D: Digest, K: Key, V: ValueEncoding, S: Strategy> crate::qmdb::sync::MerkleizedBatch
    for MerkleizedBatch<F, D, K, V, S>
where
    Operation<F, K, V>: EncodeShared,
{
    type Family = F;
    type Digest = D;

    fn root(&self) -> D {
        self.root()
    }

    fn target(&self) -> crate::qmdb::sync::Target<F, D> {
        crate::qmdb::sync::Target {
            root: self.root(),
            range: commonware_utils::non_empty_range!(
                self.bounds.inactivity_floor,
                self.bounds.tip.size
            ),
        }
    }
}
