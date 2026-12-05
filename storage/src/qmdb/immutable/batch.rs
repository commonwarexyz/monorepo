//! Batch mutation API for Immutable QMDBs.

use super::Db;
use crate::{
    Context,
    journal::{authenticated, contiguous::Mutable},
    merkle::{Family, Location, Proof},
    qmdb::{
        Error,
        any::batch::{PendingRead, lookup_sorted},
        chain::{self, Bounds, Commitment, Compatible},
        immutable::operation::Operation,
        operation::Key,
        value::ValueEncoding,
    },
    translator::Translator,
};
use commonware_codec::EncodeShared;
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_utils::{Widen, iter::zip_eq};
use core::borrow::Borrow;
use std::{
    collections::BTreeMap,
    iter,
    sync::{Arc, Weak},
};

/// The keys a batch sets, each with the location of its set operation. A read takes the value
/// from that operation (see [`MerkleizedBatch::value_at`]).
type DiffVec<K, F> = Vec<(K, Location<F>)>;

/// Look up the location of `key`'s set in `diff`, ignoring one below the inactivity `floor`.
///
/// A reopened database indexes only operations at or above its floor, so batch reads skip
/// entries below the floor to answer alike on every database at the same commitment.
fn lookup_active<K: Ord, F: Family>(
    diff: &[(K, Location<F>)],
    key: &K,
    floor: Location<F>,
) -> Option<Location<F>> {
    lookup_sorted(diff, key)
        .copied()
        .filter(|loc| *loc >= floor)
}

/// Result of merkleizing a batch.
type MerkleizeResult<F, H, K, V, S> = Result<Arc<MerkleizedBatch<F, H, K, V, S>>, Error<F>>;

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
    parent: Option<Arc<MerkleizedBatch<F, H, K, V, S>>>,

    /// The state immediately before this batch's operations.
    /// This batch's i-th operation lands at location `base.size + i`.
    base: Commitment<F, H::Digest>,
}

/// Merkleized authenticated-journal batch wrapping an [`Operation`] payload.
type JournalBatch<F, H, K, V, S> = Arc<authenticated::MerkleizedBatch<F, H, Operation<F, K, V>, S>>;

/// A speculative batch of operations whose root digest has been computed, in contrast to
/// [`UnmerkleizedBatch`]. Reads through it return [`crate::qmdb::Error::StaleRead`] once the
/// database is at no state of its chain, for example after a sibling or one of its descendants
/// is applied (see [`crate::qmdb::chain`]).
pub struct MerkleizedBatch<F: Family, H: Hasher, K: Key, V: ValueEncoding, S: Strategy> {
    /// Authenticated journal batch (Merkle state + local items).
    pub(super) journal_batch: JournalBatch<F, H, K, V, S>,

    /// This batch's local key-level changes only (not accumulated from ancestors).
    /// Sorted by key with no duplicates; queried via `lookup_sorted` (binary search).
    pub(super) diff: Arc<DiffVec<K, F>>,

    /// The parent batch in the chain, if any.
    pub(super) parent: Option<Weak<Self>>,

    /// Arc refs to the diffs of the reachable ancestors, collected during `merkleize()`. Reads
    /// consult them (see `read_diffs`), and `apply_batch` applies the unapplied ones. 1:1 with
    /// `bounds.ancestors` (same length, same ordering).
    pub(super) ancestor_diffs: Vec<Arc<DiffVec<K, F>>>,

    /// Position and floor bounds for this batch chain.
    pub(super) bounds: chain::Bounds<F, H::Digest>,
}

impl<F: Family, H: Hasher, K: Key, V: ValueEncoding, S: Strategy> Clone
    for MerkleizedBatch<F, H, K, V, S>
{
    fn clone(&self) -> Self {
        Self {
            journal_batch: Arc::clone(&self.journal_batch),
            diff: Arc::clone(&self.diff),
            parent: self.parent.clone(),
            ancestor_diffs: self.ancestor_diffs.clone(),
            bounds: self.bounds.clone(),
        }
    }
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

    /// Read through: mutations -> ancestor diffs -> database.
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
        if let Some(parent) = self.parent.as_ref() {
            for diff in parent.read_diffs(db.bounds().end) {
                if let Some(loc) = lookup_active(diff, key, floor) {
                    return Ok(Some(parent.value_at(loc).clone()));
                }
            }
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
        if self.mutations.is_empty() && self.parent.is_none() {
            return db.get_many_from(keys, floor).await;
        }

        let mut results: Vec<Option<V::Value>> = vec![None; keys.len()];
        let mut unresolved = Vec::new();

        for (slot, key) in keys.iter().enumerate() {
            let key = key.borrow();
            // Check local mutations.
            if let Some(value) = self.mutations.get(key) {
                results[slot] = Some(value.clone());
                continue;
            }

            // Check the parent's retained diff chain.
            if let Some(parent) = self.parent.as_ref()
                && let Some(loc) = parent
                    .read_diffs(db.bounds().end)
                    .find_map(|diff| lookup_active(diff, key, floor))
            {
                results[slot] = Some(parent.value_at(loc).clone());
                continue;
            }

            // Need DB fallthrough.
            unresolved.push(PendingRead { slot, key });
        }

        if !unresolved.is_empty() {
            let db_results = db.get_many_from(&unresolved, floor).await?;
            for (pending, value) in zip_eq(unresolved, db_results) {
                results[pending.slot] = value;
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
    ) -> MerkleizeResult<F, H, K, V, S>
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
        let mut ancestor_diffs = Vec::new();
        let mut ancestors = Vec::new();
        for batch in &live_ancestors {
            ancestor_diffs.push(Arc::clone(&batch.diff));
            ancestors.push(batch.commitment());
        }
        let db = chain::merkleizable(db, db.commitment(), boundary, ancestors.iter().copied())?;
        let start_floor = self.floor(&*db);

        // Build operations: one Set per key, then Commit. `self.mutations` is a BTreeMap, so
        // iteration yields keys in sorted order, which `diff` relies on for binary search.
        let mut ops: Vec<Operation<F, K, V>> = Vec::with_capacity(self.mutations.len() + 1);
        let mut diff: DiffVec<K, F> = Vec::with_capacity(self.mutations.len());

        for (key, value) in self.mutations {
            let loc = base + ops.len() as u64;
            diff.push((key.clone(), loc));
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
            diff: Arc::new(diff),
            parent: self.parent.as_ref().map(Arc::downgrade),
            ancestor_diffs,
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

        // Reads take each retained diff entry's value from the operation chunks the journal batch
        // collected when it was merkleized above (see [`MerkleizedBatch::value_at`]).
        if let Some(oldest) = live_ancestors.last() {
            let (base, _) = batch
                .chunks()
                .last()
                .expect("a batch retains its own operations");
            assert!(
                base <= *oldest.bounds.base.size,
                "retained diffs must have retained operations"
            );
        }

        // Hold ancestor batches until the journal has captured their operations and nodes.
        drop(live_ancestors);

        Ok(Arc::new(batch))
    }
}

impl<F: Family, H: Hasher, K: Key, V: ValueEncoding, S: Strategy> MerkleizedBatch<F, H, K, V, S>
where
    Operation<F, K, V>: EncodeShared,
{
    /// Return the speculative root.
    pub const fn root(&self) -> H::Digest {
        self.bounds.tip.root
    }

    /// Return the [`Bounds`] of the batch.
    pub const fn bounds(&self) -> &Bounds<F, H::Digest> {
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
    pub fn proof<E, C, T>(
        &self,
        db: &Db<F, E, K, V, C, H, T, S>,
    ) -> Result<Proof<F, H::Digest>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, K, V>>,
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
    pub fn pinned_nodes<E, C, T>(
        &self,
        db: &Db<F, E, K, V, C, H, T, S>,
    ) -> Result<Vec<H::Digest>, Error<F>>
    where
        E: Context,
        C: Mutable<Item = Operation<F, K, V>>,
        T: Translator,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        db.journal
            .speculative_pinned_nodes(&self.journal_batch)
            .map_err(Into::into)
    }

    /// Yield this batch's diff, then the ancestor diffs a read consults before a compatible
    /// database at `db_size` operations: each reachable or unapplied ancestor's, newest first.
    ///
    /// The walk ends at the first ancestor that is both unreachable and applied. The database
    /// holds that ancestor's writes and every older layer's. A reachable applied ancestor stays in
    /// the walk so its writes resolve from memory. The batch keeps every retained diff, because a
    /// bounded initialization can make those layers unapplied again.
    pub(super) fn read_diffs(
        &self,
        db_size: Location<F>,
    ) -> impl Iterator<Item = &[(K, Location<F>)]> {
        let mut reachable = iter::once_with(|| self.ancestors()).flatten();
        iter::once(self.diff.as_slice()).chain(
            self.ancestor_diffs
                .iter()
                .zip(&self.bounds.ancestors)
                .take_while(move |(_, state)| reachable.next().is_some() || state.size > db_size)
                .map(|(diff, _)| diff.as_slice()),
        )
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

    /// The value set at `loc`, the location of an entry in a diff that
    /// [`read_diffs`](Self::read_diffs) yields.
    ///
    /// The batch retains the operations of every ancestor whose diff it retains, so the value
    /// stays readable after its ancestor batch is dropped.
    fn value_at(&self, loc: Location<F>) -> &V::Value {
        let (base, items) = self
            .chunks()
            .find(|(base, _)| *loc >= *base)
            .expect("retained diff must have retained operations");
        let Operation::Set(_, value) = &items[(*loc - base) as usize] else {
            unreachable!("a diff entry must reference a set");
        };
        value
    }

    /// Iterate over ancestor batches (parent first, then grandparent, etc.).
    pub(super) fn ancestors(&self) -> impl Iterator<Item = Arc<Self>> + use<F, H, K, V, S> {
        chain::ancestors(self.parent.as_ref(), |batch| batch.parent.as_ref())
    }

    /// The [`Commitment`] this batch commits to.
    pub(super) const fn commitment(&self) -> Commitment<F, H::Digest> {
        self.bounds.tip
    }

    /// Read through: local diff -> ancestor diffs -> database.
    ///
    /// Only operations at or above this batch's inactivity floor are read, so every database at
    /// the same commitment answers alike, however far it has pruned.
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
        let db = self.bounds.compatible(db, db.commitment())?;
        let floor = self.bounds.inactivity_floor;
        for diff in self.read_diffs(db.bounds().end) {
            if let Some(loc) = lookup_active(diff, key, floor) {
                return Ok(Some(self.value_at(loc).clone()));
            }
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
        let db = self.bounds.compatible(db, db.commitment())?;
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let floor = self.bounds.inactivity_floor;

        let mut results: Vec<Option<V::Value>> = vec![None; keys.len()];
        let mut unresolved = Vec::new();

        for (slot, key) in keys.iter().enumerate() {
            let key = key.borrow();
            if let Some(loc) = self
                .read_diffs(db.bounds().end)
                .find_map(|diff| lookup_active(diff, key, floor))
            {
                results[slot] = Some(self.value_at(loc).clone());
                continue;
            }

            // Need DB fallthrough.
            unresolved.push(PendingRead { slot, key });
        }

        if !unresolved.is_empty() {
            let db_results = db.get_many_from(&unresolved, floor).await?;
            for (pending, value) in zip_eq(unresolved, db_results) {
                results[pending.slot] = value;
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
    pub fn new_batch(self: &Arc<Self>) -> UnmerkleizedBatch<F, H, K, V, S> {
        UnmerkleizedBatch {
            journal_batch: self.journal_batch.new_batch(),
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
    pub fn to_batch(&self) -> Arc<MerkleizedBatch<F, H, K, V, S>> {
        Arc::new(MerkleizedBatch {
            journal_batch: self.journal.to_merkleized_batch(),
            diff: Arc::new(Vec::new()),
            parent: None,
            ancestor_diffs: Vec::new(),
            bounds: chain::Bounds::from_db(self.commitment(), self.inactivity_floor_loc),
        })
    }
}

impl<F: Family, H: Hasher, K: Key, V: ValueEncoding, S: Strategy> crate::qmdb::sync::MerkleizedBatch
    for MerkleizedBatch<F, H, K, V, S>
where
    Operation<F, K, V>: EncodeShared,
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
