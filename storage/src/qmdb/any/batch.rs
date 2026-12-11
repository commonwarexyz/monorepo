//! Batch mutation API for Any QMDBs.

mod apply;

#[cfg(test)]
use crate::qmdb::bitmap::FnCandidates;
use crate::{
    Context,
    index::{Ordered as OrderedIndex, Unordered as UnorderedIndex},
    journal::{
        authenticated,
        contiguous::{Contiguous, Mutable},
    },
    merkle::{Family, Location, Proof},
    qmdb::{
        any::{
            db::Db,
            operation::{Operation, update},
            ordered::{Neighbors, find_next_key_ascending},
        },
        bitmap::Candidates,
        chain::{self, Bounds, Commitment, Compatible},
        floor::{Action, Entry, Limits, Policy, Proportional, Walk},
        operation::{Key, Operation as OperationTrait},
        value::ValueEncoding,
    },
};
use ahash::AHashSet;
use commonware_codec::Codec;
use commonware_cryptography::{Digest, Hasher};
use commonware_parallel::Strategy;
use commonware_utils::{
    Widen, bitmap,
    iter::zip_eq,
    prefetch::{self, Lookahead},
    range::contains_cyclic,
};
use core::{
    borrow::Borrow,
    cmp::Ordering,
    num::NonZeroUsize,
    ops::{
        Bound::{Excluded, Included},
        Range,
    },
};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    iter,
    mem::{self, MaybeUninit},
    sync::{Arc, Weak},
};
use tracing::debug;

type DiffVec<K, F> = Vec<(K, DiffEntry<F>)>;
type DiffSlice<K, F> = [(K, DiffEntry<F>)];

/// Sorted locations at the retained batch chain's recorded database boundary.
type AncestorBaseLocs<K, F> = Vec<(K, Option<Location<F>>)>;

/// A round of database floor candidates a staged merkleize selected and read while it resolved
/// its updates, and the location its selection stopped at. The floor walk takes it whole as its
/// first round.
type Prefetched<F, U> = (Round<F, U>, Location<F>);

/// Where a staged read or the floor walk's classification resolved its key's active operation: in
/// the database, or in an ancestor's retained diff. Either way, the resolved location orders a
/// staged write among this batch's emitted operations.
///
/// The variants differ in which database location the write supersedes: `Committed` supersedes
/// the resolved location itself, while `Ancestor` supersedes the database location it recorded
/// when it was resolved.
///
/// The recorded base stays correct while the resolving ancestor is reachable at merkleize,
/// because the ancestor's diff stays in the chain and `apply_batch` re-resolves the base if the
/// ancestor is applied first. If the ancestor is instead applied and unreachable at merkleize,
/// its application has made `loc` the key's location in the database, so merkleize supersedes
/// `loc` whenever it lies below the effective boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StagedLoc<F: Family> {
    /// Resolved in the database. The location doubles as the superseded database location.
    Committed(Location<F>),
    /// Resolved in an ancestor's retained diff at `loc`, superseding the key's DB index
    /// location `base_old_loc` (`None` when an ancestor created the key).
    Ancestor {
        loc: Location<F>,
        base_old_loc: Option<Location<F>>,
    },
}

impl<F: Family> StagedLoc<F> {
    /// The resolved location: orders the staged write among the batch's emitted operations.
    const fn loc(&self) -> Location<F> {
        match self {
            Self::Committed(loc) | Self::Ancestor { loc, .. } => *loc,
        }
    }

    /// The database location a write at this resolution supersedes. `boundary` is the effective
    /// boundary at merkleize.
    fn superseded(&self, boundary: Location<F>) -> Option<Location<F>> {
        match *self {
            Self::Committed(loc) => Some(loc),
            Self::Ancestor { loc, .. } if loc < boundary => Some(loc),
            Self::Ancestor { base_old_loc, .. } => base_old_loc,
        }
    }
}

/// Staged update entry: key, resolved location, cached payload from the old update, and
/// replacement value (`None` for delete).
type StagedUpdate<F, U> = (
    <U as update::Update>::Key,
    StagedLoc<F>,
    <U as update::Update>::Cached,
    Option<<U as update::Update>::Value>,
);

/// What a staged merkleize does with the key of one staged read slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot<V> {
    /// Leaves the key unchanged unless another slot or an unstaged write changes it.
    Keep,
    /// Sets the key to this value.
    Put(V),
    /// Deletes the key.
    Delete,
}

impl<V> Slot<V> {
    /// The mutation this slot records: `Some(Some(value))` puts, `Some(None)` deletes, and `None`
    /// keeps.
    fn into_mutation(self) -> Option<Option<V>> {
        match self {
            Self::Keep => None,
            Self::Put(value) => Some(Some(value)),
            Self::Delete => Some(None),
        }
    }

    /// Whether this is [`Slot::Keep`].
    const fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }

    /// Takes this slot, leaving [`Slot::Keep`] in its place.
    const fn take(&mut self) -> Self {
        mem::replace(self, Self::Keep)
    }

    /// Clones this slot's mutation without modifying it: `Some(Some(v))` puts,
    /// `Some(None)` deletes, and `None` keeps.
    fn clone_mutation(&self) -> Option<Option<V>>
    where
        V: Clone,
    {
        match self {
            Self::Keep => None,
            Self::Put(value) => Some(Some(value.clone())),
            Self::Delete => Some(None),
        }
    }
}

/// Unresolved read slot paired with its original key.
///
/// Implements [`Borrow<K>`] so a slice of pending reads can be passed to database batch-read
/// methods as their keys.
pub(crate) struct PendingRead<'a, K> {
    pub(crate) slot: usize,
    pub(crate) key: &'a K,
}

impl<K> Borrow<K> for PendingRead<'_, K> {
    #[inline]
    fn borrow(&self) -> &K {
        self.key
    }
}

/// Values resolved from in-memory batches plus the slots that still need database reads.
type UncommittedReadResolution<'a, K, V> = (Vec<Option<V>>, Vec<PendingRead<'a, K>>);

/// Number of staged updates the gather prefetches ahead of the one it moves.
///
/// The distance is long enough for a slot's cache lines to arrive before the gather reaches it, and
/// short enough that the lines in flight stay well within the cache.
const GATHER_PREFETCH_DISTANCE: usize = 16;

/// What happened to a key in this batch.
///
/// A read takes an active entry's value from the update at its `loc` (see
/// [`MerkleizedBatch::update_at`]).
#[derive(Clone)]
pub(crate) enum DiffEntry<F: Family> {
    /// Key was updated (existing) or created (new).
    Active {
        /// Location where this operation will be written.
        loc: Location<F>,
        /// The key's location in the DB index, or `None` if the key did not exist in the
        /// database. Resolved during merkleize (either from the index directly, or inherited
        /// from the nearest ancestor that touched this key).
        base_old_loc: Option<Location<F>>,
    },
    /// Key was deleted.
    Deleted {
        /// The key's location in the DB index, or `None` if the key never existed in the
        /// database: an ancestor batch created it, or this batch created and then evicted it.
        base_old_loc: Option<Location<F>>,
    },
}

impl<F: Family> DiffEntry<F> {
    /// The key's location in the base DB index, regardless of variant.
    pub(crate) const fn base_old_loc(&self) -> Option<Location<F>> {
        match self {
            Self::Active { base_old_loc, .. } | Self::Deleted { base_old_loc } => *base_old_loc,
        }
    }

    /// The location this batch writes if active, `None` if deleted.
    pub(crate) const fn loc(&self) -> Option<Location<F>> {
        match self {
            Self::Active { loc, .. } => Some(*loc),
            Self::Deleted { .. } => None,
        }
    }
}

/// Binary-search `entries` for `key`. `entries` must be sorted by key with no duplicates.
pub(crate) fn lookup_sorted<'a, K: Ord, V>(entries: &'a [(K, V)], key: &K) -> Option<&'a V> {
    entries
        .binary_search_by(|(candidate, _)| candidate.cmp(key))
        .ok()
        .map(|idx| &entries[idx].1)
}

/// Returns whether `items`, sorted and unique by `key`, holds an item keyed `target`, advancing
/// `cursor` past items keyed below it. Successive calls must use non-decreasing `target`s.
fn sorted_contains_by<T, Q: Ord>(
    items: &[T],
    cursor: &mut usize,
    target: &Q,
    key: impl Fn(&T) -> &Q,
) -> bool {
    while items.get(*cursor).is_some_and(|item| key(item) < target) {
        *cursor += 1;
    }
    items.get(*cursor).is_some_and(|item| key(item) == target)
}

/// Maps every candidate and its operation through `map`, in the batches `strategy` plans.
///
/// The first `split` candidates take their operations from the items of `committed`, in order,
/// and `memory` returns the operation of each later candidate. Returns one vector of results per
/// batch, whose concatenation follows candidate order.
///
/// # Panics
///
/// Panics if `split` exceeds the number of candidates or `committed` does not hold exactly
/// `split` items.
fn map_candidates<'a, L, O, R, S>(
    candidates: &'a [L],
    committed: &'a [Vec<O>],
    split: usize,
    strategy: &S,
    memory: impl Fn(&'a L) -> &'a O + Sync,
    map: impl Fn(&'a L, &'a O) -> R + Sync,
) -> Vec<Vec<R>>
where
    L: Sync,
    O: Sync,
    R: Send,
    S: Strategy,
{
    assert!(split <= candidates.len(), "split past the candidates");
    assert_eq!(
        committed.iter().map(Vec::len).sum::<usize>(),
        split,
        "one read per committed candidate"
    );
    strategy.run_batches(candidates.len(), NonZeroUsize::MIN, 1, |batches| {
        batches.map_collect_vec(
            |ranges| ranges,
            |range: Range<usize>| {
                // The batch's operations start among the committed ones or past them. The skip
                // takes one step per shard, not one per operation.
                let in_memory = candidates[range.start.max(split)..].iter().map(&memory);
                let ops = committed
                    .iter()
                    .flatten()
                    .skip(range.start)
                    .chain(in_memory);

                // The operations do not report how many remain, so the range sizes the results.
                let mut mapped = Vec::with_capacity(range.len());
                mapped.extend(
                    candidates[range]
                        .iter()
                        .zip(ops)
                        .map(|(candidate, op)| map(candidate, op)),
                );
                mapped
            },
        )
    })
}

/// Returns whether `staged` holds an update resolved at `target`, advancing `cursor` past updates
/// resolved below it. Successive calls must use non-decreasing `target`s.
fn contains_staged<F: Family, U: update::Update>(
    staged: &[StagedUpdate<F, U>],
    cursor: &mut usize,
    target: &Location<F>,
) -> bool {
    while staged
        .get(*cursor)
        .is_some_and(|(_, sloc, _, _)| sloc.loc() < *target)
    {
        *cursor += 1;
    }
    staged
        .get(*cursor)
        .is_some_and(|(_, sloc, _, _)| sloc.loc() == *target)
}

/// Merge the `less`-sorted vectors `a` and `b` into one sorted vector. On ties, the element from
/// `b` comes first.
fn merge_by<T>(a: Vec<T>, b: Vec<T>, less: impl Fn(&T, &T) -> bool) -> Vec<T> {
    if b.is_empty() {
        return a;
    }
    if a.is_empty() {
        return b;
    }
    let mut merged = Vec::with_capacity(a.len() + b.len());
    let mut a = a.into_iter().peekable();
    let mut b = b.into_iter().peekable();
    while let (Some(x), Some(y)) = (a.peek(), b.peek()) {
        if less(x, y) {
            merged.push(a.next().expect("peeked"));
        } else {
            merged.push(b.next().expect("peeked"));
        }
    }
    merged.extend(a);
    merged.extend(b);
    merged
}

/// Parallel version of [`merge_by`] that partitions two sorted vectors by pivot quantiles
/// across `strategy`, merges disjoint ranges in parallel, and writes directly into the output.
fn parallel_merge_by<T: Send + Sync, S: Strategy>(
    mut a: Vec<T>,
    mut b: Vec<T>,
    less: impl Fn(&T, &T) -> bool + Sync,
    strategy: &S,
) -> Vec<T> {
    if b.is_empty() {
        return a;
    }
    if a.is_empty() {
        return b;
    }
    const PARALLEL_MERGE_THRESHOLD: usize = 4096;
    if a.len() + b.len() < PARALLEL_MERGE_THRESHOLD {
        return merge_by(a, b, less);
    }

    let total_len = a.len() + b.len();
    let a_longer = a.len() >= b.len();
    let anchor_len = if a_longer { a.len() } else { b.len() };
    let mut out: Vec<T> = Vec::with_capacity(total_len);
    let out_uninit = &mut out.spare_capacity_mut()[..total_len];
    strategy.run_batches(total_len, NonZeroUsize::MIN, 1, |batches| {
        batches.map_collect_vec(
            |ranges| {
                let mut a_pts: Vec<usize> = Vec::with_capacity(ranges.len());
                let mut b_pts: Vec<usize> = Vec::with_capacity(ranges.len());
                let n_ranges = ranges.len();
                for idx in 1..n_ranges {
                    let pos = (idx * anchor_len) / n_ranges;
                    if pos > 0 && pos < anchor_len {
                        let pivot = if a_longer { &a[pos] } else { &b[pos] };
                        let ai = a.partition_point(|x| less(x, pivot));
                        let bi = b.partition_point(|y| less(y, pivot));
                        if a_pts.last().copied().unwrap_or(0) <= ai
                            && b_pts.last().copied().unwrap_or(0) <= bi
                        {
                            a_pts.push(ai);
                            b_pts.push(bi);
                        }
                    }
                }
                let mut parts: Vec<(Vec<T>, Vec<T>)> = Vec::with_capacity(a_pts.len() + 1);
                for (&ai, &bi) in a_pts.iter().zip(b_pts.iter()).rev() {
                    let a_tail = a.split_off(ai);
                    let b_tail = b.split_off(bi);
                    parts.push((a_tail, b_tail));
                }
                parts.push((a, b));
                parts.reverse();

                let mut rest = out_uninit;
                let mut jobs = Vec::with_capacity(parts.len());
                for (pa, pb) in parts {
                    let (dst, tail) = rest.split_at_mut(pa.len() + pb.len());
                    rest = tail;
                    jobs.push((pa, pb, dst));
                }
                assert!(rest.is_empty(), "merge parts must cover output");
                jobs
            },
            |(pa, pb, dst)| {
                let mut a_it = pa.into_iter().peekable();
                let mut b_it = pb.into_iter().peekable();
                let mut idx = 0usize;
                while let (Some(x), Some(y)) = (a_it.peek(), b_it.peek()) {
                    if less(x, y) {
                        dst[idx].write(a_it.next().expect("peeked"));
                    } else {
                        dst[idx].write(b_it.next().expect("peeked"));
                    }
                    idx += 1;
                }
                for x in a_it {
                    dst[idx].write(x);
                    idx += 1;
                }
                for y in b_it {
                    dst[idx].write(y);
                    idx += 1;
                }
                assert_eq!(
                    idx,
                    dst.len(),
                    "merge worker must initialize every output slot"
                );
            },
        )
    });
    // SAFETY: `jobs` partitioned `out.spare_capacity_mut()[..total_len]` into disjoint slices
    // whose lengths equal `pa.len() + pb.len()`, and every worker asserted full initialization.
    unsafe {
        out.set_len(total_len);
    }
    out
}

/// Compute `ancestor_base_locs` in parallel across `strategy` by partitioning the sorted
/// ancestor and dropped diffs on key quantiles, then running `DiffMerge` + `DiffCursors`
/// independently on each disjoint key interval.
fn compute_ancestor_base_locs<K: Ord + Clone + Send + Sync, F: Family, S: Strategy>(
    ancestor_diffs: &[Arc<DiffVec<K, F>>],
    dropped_diffs: &[Arc<DiffVec<K, F>>],
    strategy: &S,
) -> AncestorBaseLocs<K, F> {
    if dropped_diffs.iter().all(|d| d.is_empty()) || ancestor_diffs.iter().all(|d| d.is_empty()) {
        return Vec::new();
    }
    let total_anc: usize = ancestor_diffs.iter().map(|d| d.len()).sum();
    const PARALLEL_ABL_THRESHOLD: usize = 4096;
    if total_anc < PARALLEL_ABL_THRESHOLD {
        let mut dropped = DiffCursors::new(dropped_diffs.iter().map(|d| d.as_slice()));
        return DiffMerge::new(ancestor_diffs.iter().map(|d| d.as_slice()))
            .filter_map(|(key, _)| dropped.resolve(key).map(|entry| (key.clone(), entry.loc())))
            .collect();
    }

    fn slice_range<'a, K: Ord, F: Family>(
        d: &'a [(K, DiffEntry<F>)],
        lo: Option<&K>,
        hi: Option<&K>,
    ) -> &'a [(K, DiffEntry<F>)] {
        let start = lo.map_or(0, |k| d.partition_point(|(x, _)| x < k));
        let end = hi.map_or(d.len(), |k| d.partition_point(|(x, _)| x < k));
        &d[start..end]
    }

    // Use the longest ancestor diff as the quantile anchor for balanced key intervals.
    let anchor = ancestor_diffs
        .iter()
        .max_by_key(|d| d.len())
        .expect("non-empty ancestor_diffs");
    let parts: Vec<AncestorBaseLocs<K, F>> =
        strategy.run_batches(total_anc, NonZeroUsize::MIN, 1, |batches| {
            batches.map_collect_vec(
                |ranges| {
                    let n_ranges = ranges.len();
                    let mut pivots: Vec<&K> = Vec::with_capacity(n_ranges);
                    for idx in 1..n_ranges {
                        let pos = (idx * anchor.len()) / n_ranges;
                        if pos > 0 && pos < anchor.len() {
                            let k = &anchor[pos].0;
                            if pivots.last().is_none_or(|prev| *prev < k) {
                                pivots.push(k);
                            }
                        }
                    }
                    let num_parts = pivots.len() + 1;
                    (0..num_parts)
                        .map(|p| {
                            let lo = (p > 0).then(|| pivots[p - 1]);
                            let hi = (p + 1 < num_parts).then(|| pivots[p]);
                            (lo, hi)
                        })
                        .collect::<Vec<_>>()
                },
                |(lo, hi)| {
                    let mut dropped = DiffCursors::new(
                        dropped_diffs
                            .iter()
                            .map(|d| slice_range(d.as_slice(), lo, hi)),
                    );
                    DiffMerge::new(
                        ancestor_diffs
                            .iter()
                            .map(|d| slice_range(d.as_slice(), lo, hi)),
                    )
                    .filter_map(|(key, _)| {
                        dropped.resolve(key).map(|entry| (key.clone(), entry.loc()))
                    })
                    .collect()
                },
            )
        });

    if parts.len() == 1 {
        return parts.into_iter().next().expect("one part");
    }
    let total_out: usize = parts.iter().map(Vec::len).sum();
    if total_out == 0 {
        return Vec::new();
    }
    let mut out: AncestorBaseLocs<K, F> = Vec::with_capacity(total_out);
    let out_uninit = &mut out.spare_capacity_mut()[..total_out];
    let mut rest = out_uninit;
    let mut jobs = Vec::with_capacity(parts.len());
    for part in parts {
        let (dst, tail) = rest.split_at_mut(part.len());
        rest = tail;
        jobs.push((part, dst));
    }
    assert!(
        rest.is_empty(),
        "ancestor_base_locs parts must cover output"
    );
    strategy.map_collect_vec(jobs, |(part, dst)| {
        let mut written = 0usize;
        for (slot, item) in dst.iter_mut().zip(part) {
            slot.write(item);
            written += 1;
        }
        assert_eq!(written, dst.len(), "part length must match output slice");
    });
    // SAFETY: `jobs` partitioned `out.spare_capacity_mut()[..total_out]` into disjoint slices
    // matching each `part.len()`, and every worker asserted full initialization.
    unsafe {
        out.set_len(total_out);
    }
    out
}

/// Where this batch's inherited state comes from.
enum Base<F: Family, D: Digest, U: update::Update, S: Strategy> {
    /// Created from the DB via `db.new_batch()`.
    Db {
        state: Commitment<F, D>,
        inactivity_floor_loc: Location<F>,
        active_keys: usize,
    },
    /// Created from a parent batch via `parent.new_batch()`.
    Child(Arc<MerkleizedBatch<F, D, U, S>>),
}

impl<F: Family, D: Digest, U: update::Update, S: Strategy> Base<F, D, U, S> {
    /// The [Commitment] for the state off which this batch was created.
    fn base_state(&self) -> Commitment<F, D> {
        match self {
            Self::Db { state, .. } => *state,
            Self::Child(parent) => parent.commitment(),
        }
    }

    /// The database boundary for this batch chain.
    ///
    /// For `Db`, this is its state. For `Child`, it is inherited from the parent
    /// (which may be higher than the original DB size if ancestors were dropped before merkleize).
    fn db(&self) -> Commitment<F, D> {
        match self {
            Self::Db { state, .. } => *state,
            Self::Child(parent) => parent.bounds.db,
        }
    }

    fn inactivity_floor(&self) -> Location<F> {
        match self {
            Self::Db {
                inactivity_floor_loc,
                ..
            } => *inactivity_floor_loc,
            Self::Child(parent) => parent.bounds.inactivity_floor,
        }
    }

    fn active_keys(&self) -> usize {
        match self {
            Self::Db { active_keys, .. } => *active_keys,
            Self::Child(parent) => parent.total_active_keys,
        }
    }

    const fn parent(&self) -> Option<&Arc<MerkleizedBatch<F, D, U, S>>> {
        match self {
            Self::Db { .. } => None,
            Self::Child(parent) => Some(parent),
        }
    }
}

/// A speculative batch of operations whose root digest has not yet been computed,
/// in contrast to [`MerkleizedBatch`].
///
/// Methods that need the DB (e.g. `get`, `merkleize`) accept it as a parameter, so the batch is
/// lifetime-free and can be stored independently of the DB.
pub struct UnmerkleizedBatch<F: Family, H, U, S: Strategy>
where
    U: update::Update,
    H: Hasher,
    Operation<F, U>: Codec,
{
    /// Authenticated journal batch for computing the speculative Merkle root.
    journal_batch: authenticated::UnmerkleizedBatch<F, H, Operation<F, U>, S>,

    /// Metadata for this batch's commit.
    metadata: Option<U::Value>,

    /// Pending mutations. `Some(value)` for upsert, `None` for delete.
    mutations: BTreeMap<U::Key, Option<U::Value>>,

    /// The DB state or parent batch this batch was created from.
    base: Base<F, H::Digest, U, S>,
}

/// Pending mutations whose old locations were already resolved by staged reads. Entries are
/// sorted by location. Each value is `Some` for an update and `None` for a delete.
///
/// When a [collision sibling can hold a deleted key's predecessor link](update::Parts::SIBLINGS),
/// the deleted key is also a batch delete so that merkleize gathers its translated-key bucket. The entry's location and cached payload still spare merkleize a
/// read of the deleted update.
pub(crate) type StagedUpdates<F, U> = Vec<StagedUpdate<F, U>>;

/// A staged read slot's resolution: the location and cached payload of the update the read
/// resolved to in the database or an ancestor's diff, or `None` when the read resolved from batch
/// mutations or an ancestor's delete, or missed.
///
/// A key resolves the same way in every slot, including the slots later [`expand`](Staged::expand)
/// calls append. Every slot resolves to the same update at the same location, or no slot holds a
/// resolution. A read resolves the key's newest write in the batch's chain, and that chain is fixed
/// while the batch is staged. Applying ancestors or dropping their handles changes only whether a
/// retained diff or the database answers the read, and both resolve the same update at the same
/// location.
type StagedResolution<F, U> = Option<(StagedLoc<F>, <U as update::Update>::Cached)>;

/// Staged batch returned by [`UnmerkleizedBatch::stage`].
///
/// Owns the batch and the locations its reads resolved, so the staged reads cannot be paired with a
/// different batch.
pub struct Staged<F: Family, H, U, S: Strategy>
where
    U: update::Update,
    H: Hasher,
    Operation<F, U>: Codec,
{
    /// The batch the reads were staged through.
    batch: UnmerkleizedBatch<F, H, U, S>,
    /// The key of each staged read slot.
    keys: Vec<U::Key>,
    /// The resolution of each staged read slot, parallel to `keys`.
    resolutions: Vec<StagedResolution<F, U>>,
}

/// One round of floor candidates selected by [`Merkleizer::read_round`].
struct Round<F: Family, U: update::Update> {
    /// The selected candidates outside the inactive set, in ascending order.
    candidates: Vec<Location<F>>,
    /// The operations read from the database for the `candidates` below the effective boundary.
    /// The chunks' concatenation follows candidate order, and the in-memory candidates come after.
    committed: Vec<Vec<Operation<F, U>>>,
}

/// A decision a walk collected for emission after it: the decided
/// update's key and cached payload, how it moves in the diff, and the value to write for the
/// key, or `None` to delete it.
struct Decided<F: Family, U: update::Update> {
    key: U::Key,
    cached: U::Cached,
    mv: Move<F>,
    value: Option<U::Value>,
}

/// The batch state built by mutation emission, then advanced by the floor walk and its decisions.
struct Walked<F: Family, U: update::Update> {
    /// Location of the first operation in this batch.
    base: Location<F>,
    /// The operations the batch appends, in location order.
    ops: Vec<Operation<F, U>>,
    /// This batch's key-level changes, key-sorted once the walk has run.
    diff: DiffVec<U::Key, F>,
    /// New entries for keys `diff` lacks, in any order. A key appears in at most one of the two.
    floor_diff: DiffVec<U::Key, F>,
    /// The change in active keys since the base.
    active_keys_delta: isize,
}

impl<F: Family, U: update::Update> Walked<F, U> {
    /// Location of the next operation appended to this batch.
    fn next_loc(&self) -> Location<F> {
        self.base + Widen::widen(self.ops.len())
    }

    /// Append a delete and its diff entry for an existing key.
    fn push_delete(&mut self, key: U::Key, base_old_loc: Option<Location<F>>) {
        self.ops.push(Operation::Delete(key.clone()));
        self.diff.push((key, DiffEntry::Deleted { base_old_loc }));
        self.active_keys_delta -= 1;
    }

    /// Append an update and its diff entry without changing the active-key count.
    fn push_update(&mut self, update: U, base_old_loc: Option<Location<F>>) {
        let loc = self.next_loc();
        self.diff.push((
            update.key().clone(),
            DiffEntry::Active { loc, base_old_loc },
        ));
        self.ops.push(Operation::Update(update));
    }

    /// Append a create, including a key previously deleted by an ancestor.
    fn push_create(&mut self, update: U, base_old_loc: Option<Location<F>>) {
        self.push_update(update, base_old_loc);
        self.active_keys_delta += 1;
    }
}

/// A speculative batch of operations whose root digest has been computed,
/// in contrast to [`UnmerkleizedBatch`].
///
/// # Forking
///
/// Multiple children can share the same parent, forming a tree:
///
/// ```text
/// DB <-- B1 <-- B2 <-- B4
///                \
///                 B3
/// ```
///
/// # Applying batches
///
/// [`Db::apply_batch`] applies the batch and any unapplied ancestors automatically.
///
/// ```text
/// db.apply_batch(b1).await.unwrap();
/// db.apply_batch(b3).await.unwrap();  // Also applies b2's changes.
/// ```
///
/// # Batch validity
///
/// Reads through a `MerkleizedBatch` succeed only while the DB is at a state of the batch's
/// chain: its recorded database boundary, an ancestor's tip, or this batch's own tip once it is
/// applied.
///
/// Once the DB moves to any other state, for example because a sibling or one of this batch's
/// descendants was applied, reads return [`crate::qmdb::Error::StaleRead`], and applying the
/// batch or merkleizing a child of it returns [`crate::qmdb::Error::StaleBatch`] (see
/// [`crate::qmdb::chain`] for more details).
#[allow(clippy::type_complexity)]
#[derive(Clone)]
pub struct MerkleizedBatch<F: Family, D: Digest, U: update::Update, S: Strategy> {
    /// Merkleized authenticated journal batch (provides the speculative Merkle root).
    pub(crate) journal_batch: Arc<authenticated::MerkleizedBatch<F, D, Operation<F, U>, S>>,

    /// This batch's local key-level changes only (not accumulated from ancestors).
    /// Sorted by key with no duplicates; queried via `lookup_sorted` (binary search).
    pub(crate) diff: Arc<DiffVec<U::Key, F>>,

    /// The parent batch in the chain, if any.
    parent: Option<Weak<Self>>,

    /// Total active keys after this batch.
    pub(crate) total_active_keys: usize,

    /// Arc refs to the diffs of the reachable ancestors, collected during `finish()`. Reads
    /// consult them (see `read_diffs`), and `apply_batch` applies the unapplied ones. 1:1 with
    /// `bounds.ancestors` (same length, same ordering).
    pub(crate) ancestor_diffs: Vec<Arc<DiffVec<U::Key, F>>>,

    /// Locations at `bounds.db` for keys that both a reachable ancestor and an older, unreachable
    /// ancestor wrote. Keeping only these keys bounds this by the reachable ancestors' diffs
    /// rather than the database's history.
    ancestor_base_locs: AncestorBaseLocs<U::Key, F>,

    /// Position and floor bounds for this batch chain.
    pub(crate) bounds: chain::Bounds<F, D>,
}

/// Strong ref to an ancestor [`MerkleizedBatch`] collected during merkleize.
type AncestorBatch<F, D, U, S> = Arc<MerkleizedBatch<F, D, U, S>>;

/// Result of merkleizing a batch.
type MerkleizeResult<F, D, U, S> = Result<Arc<MerkleizedBatch<F, D, U, S>>, crate::qmdb::Error<F>>;

/// Batch-infrastructure state used during merkleization.
///
/// Created by [`UnmerkleizedBatch::into_parts()`], which separates the pending mutations
/// from the resolution/merkleization machinery. Helpers that need access to the parent
/// chain, DB index, or operation log are methods on this struct, eliminating parameter
/// threading.
struct Merkleizer<F: Family, H, U, S: Strategy>
where
    U: update::Update,
    H: Hasher,
    Operation<F, U>: Codec,
{
    journal_batch: authenticated::UnmerkleizedBatch<F, H, Operation<F, U>, S>,
    ancestors: Vec<AncestorBatch<F, H::Digest, U, S>>,
    base_state: Commitment<F, H::Digest>,
    db_state: Commitment<F, H::Digest>,
    base_inactivity_floor_loc: Location<F>,
    base_active_keys: usize,
}

/// A batch whose chain was validated against the database it will read.
///
/// Keeping the database borrow and retained ancestors together prevents later phases from
/// substituting a different database after validation.
pub(crate) struct Prepared<'a, F, E, C, I, H, U, const N: usize, S>
where
    F: Family,
    E: Context,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: update::Update,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// The database the batch was validated against.
    db: Compatible<'a, Db<F, E, C, I, H, U, S, N>>,
    /// Pending mutations. `Some(value)` for upsert, `None` for delete.
    mutations: BTreeMap<U::Key, Option<U::Value>>,
    /// Metadata for this batch's commit.
    metadata: Option<U::Value>,
    /// Merkleization state, including the retained ancestor chain.
    merkleizer: Merkleizer<F, H, U, S>,
    /// The committed floor candidates a staged merkleize read while it resolved its updates.
    prefetched: Option<Prefetched<F, U>>,
}

/// Result of validating a batch and binding it to the database it will read.
type PrepareResult<'a, F, E, C, I, H, U, const N: usize, S> =
    Result<Prepared<'a, F, E, C, I, H, U, N, S>, crate::qmdb::Error<F>>;

/// Look up a key in the ancestor chain (immediate parent first).
fn resolve_in_ancestors<'a, F: Family, D: Digest, U: update::Update, S: Strategy>(
    ancestors: &'a [Arc<MerkleizedBatch<F, D, U, S>>],
    key: &U::Key,
) -> Option<&'a DiffEntry<F>> {
    for batch in ancestors {
        if let Some(entry) = lookup_sorted(batch.diff.as_slice(), key) {
            return Some(entry);
        }
    }
    None
}

/// Resolve `key`'s operation at `loc` against the ancestor chain (immediate parent first).
/// Returns `None` when the nearest ancestor entry for `key` is not an update at `loc`. When no
/// ancestor writes `key`, `loc` must have its activity bit set, and the result is
/// [`StagedLoc::Committed`].
fn locate<F: Family, D: Digest, U: update::Update, S: Strategy>(
    ancestors: &[AncestorBatch<F, D, U, S>],
    loc: Location<F>,
    key: &U::Key,
) -> Option<StagedLoc<F>> {
    let Some(entry) = resolve_in_ancestors(ancestors, key) else {
        return Some(StagedLoc::Committed(loc));
    };
    (entry.loc() == Some(loc)).then(|| StagedLoc::Ancestor {
        loc,
        base_old_loc: entry.base_old_loc(),
    })
}

/// How an active floor candidate records its move when it is rewritten at the tip.
/// [`Merkleizer::classify`] yields it for a keyed operation when the nearest diff entry for its
/// key points at it, or when no diff holds its key. The latter holds for a candidate because,
/// below the database's size, candidates are only locations whose activity bit is set, and that
/// bit marks a key's active update.
///
/// Classification is a pure function of the state after the batch's writes: at most one
/// candidate per key can be active (the database's bitmap holds exactly one set bit per active
/// key, and each diff or ancestor entry resolves a key to a single location), and a move only
/// rewrites the moved key's own diff entry to a location above the walk's end.
///
/// Classifying all candidates against a single snapshot of the diff therefore yields the same
/// outcomes as the interleaved sequential walk, which lets the per-candidate work run sharded
/// across the strategy pool. Decisions that change other keys' entries are emitted after the
/// walk.
#[derive(Clone, Copy)]
enum Move<F: Family> {
    /// The key has a diff entry at this index; rewrite it in place.
    Existing {
        idx: usize,
        base_old_loc: Option<Location<F>>,
    },
    /// The key has no diff entry; stage a new one.
    New { base_old_loc: Option<Location<F>> },
}

/// Look up an active update operation in newest-first retained ancestor operation chunks.
#[inline]
fn update_in_chunks<'a, F: Family, U: update::Update>(
    chunks: &[(u64, &'a [Operation<F, U>])],
    loc: Location<F>,
) -> &'a U {
    for &(base, items) in chunks {
        if *loc >= base {
            let Operation::Update(update) = &items[(*loc - base) as usize] else {
                unreachable!("an active diff entry must reference an update");
            };
            return update;
        }
    }
    unreachable!("retained diff must have retained operations")
}

/// Streaming equivalent of [`resolve_in_ancestors`] for an ascending sequence of queries:
/// one cursor per key-sorted diff advances in a linear merge instead of binary-searching
/// each diff per key. Diffs must be ordered closest-first (the first hit wins).
pub(crate) struct DiffCursors<'a, K, F: Family> {
    diffs: Vec<(&'a DiffSlice<K, F>, usize)>,
}

impl<'a, K: Ord, F: Family> DiffCursors<'a, K, F> {
    pub(crate) fn new(diffs: impl IntoIterator<Item = &'a DiffSlice<K, F>>) -> Self {
        Self {
            diffs: diffs.into_iter().map(|diff| (diff, 0)).collect(),
        }
    }

    /// Create cursors pre-positioned at the first entry `>= start_key` in each diff.
    pub(crate) fn new_from(
        diffs: impl IntoIterator<Item = &'a DiffSlice<K, F>>,
        start_key: &K,
    ) -> Self {
        Self {
            diffs: diffs
                .into_iter()
                .map(|diff| {
                    let pos = diff.partition_point(|(k, _)| k < start_key);
                    (diff, pos)
                })
                .collect(),
        }
    }

    /// Resolve `key` against the diffs (closest-first). Queries must be non-decreasing:
    /// cursors only advance, so an out-of-order query could miss entries.
    ///
    /// # Panics
    ///
    /// Panics on any out-of-order query that would return a wrong result (the cursor has
    /// already advanced past an entry at or above the query).
    pub(crate) fn resolve(&mut self, key: &K) -> Option<&'a DiffEntry<F>> {
        for (diff, cursor) in &mut self.diffs {
            assert!(
                *cursor == 0 || diff[*cursor - 1].0 < *key,
                "queries must be non-decreasing"
            );
            while *cursor < diff.len() && diff[*cursor].0 < *key {
                *cursor += 1;
            }
            if let Some((k, entry)) = diff.get(*cursor)
                && k == key
            {
                return Some(entry);
            }
        }
        None
    }
}

/// The keys nearer ancestors hold while the ancestor diffs are walked nearest first: a key's
/// nearest entry, including a deletion, shadows the older entries for it.
///
/// A single ancestor cannot shadow itself and each diff's keys are unique, so a depth-1 chain
/// keeps no set. The set hashes with ahash, which resists adversarial keys yet runs several times
/// faster than SipHash on digest-sized keys, where hashing dominates the probe.
struct Shadow<'a, K> {
    seen: Option<AHashSet<&'a K>>,
}

impl<'a, K: Key> Shadow<'a, K> {
    /// Prepare to walk `diffs`, ordered nearest first.
    fn new<F: Family>(diffs: impl ExactSizeIterator<Item = &'a DiffSlice<K, F>>) -> Self {
        let seen =
            (diffs.len() > 1).then(|| AHashSet::with_capacity(diffs.map(|diff| diff.len()).sum()));
        Self { seen }
    }

    /// The updates in `diff`, the next diff of the walk, for keys no nearer diff holds.
    fn updates<F: Family>(
        &mut self,
        diff: &'a DiffSlice<K, F>,
    ) -> impl Iterator<Item = (&'a K, Location<F>)> {
        diff.iter().filter_map(move |(key, entry)| {
            if self.seen.as_mut().is_some_and(|seen| !seen.insert(key)) {
                return None;
            }
            entry.loc().map(|loc| (key, loc))
        })
    }
}

/// Resolve unresolved input slots against ancestor diffs, preserving final results by original
/// input slot. The caller keeps `pending` in input order so the database reads that follow can do
/// the same.
///
/// A deletion resolves its slot to `None`. For each slot an active entry resolves, `value_at` is
/// invoked (serially, in `pending` order) with the slot, the entry's location and its
/// `base_old_loc`, and returns the value of the update at that location. Staged reads record the
/// ancestor resolution in the same call.
fn resolve_pending_from_diffs<'a, K, F: Family, V, S: Strategy>(
    pending: &[PendingRead<'a, K>],
    diffs: &[&'a DiffSlice<K, F>],
    strategy: &S,
    resolved: &mut [bool],
    results: &mut [Option<V>],
    mut value_at: impl FnMut(usize, Location<F>, Option<Location<F>>) -> V,
) where
    K: Ord + Sync,
{
    if pending.is_empty() || diffs.is_empty() {
        return;
    }

    let resolve = |chunk: &[PendingRead<'a, K>]| -> Vec<(usize, &'a DiffEntry<F>)> {
        chunk
            .iter()
            .filter_map(|pending| {
                diffs
                    .iter()
                    .find_map(|diff| lookup_sorted(diff, pending.key))
                    .map(|entry| (pending.slot, entry))
            })
            .collect()
    };
    let shards = strategy.run_batches(pending.len(), NonZeroUsize::MIN, 1, |batches| {
        batches.map_collect_vec(|ranges| ranges, |range| resolve(&pending[range]))
    });

    for (slot, entry) in shards.into_iter().flatten() {
        resolved[slot] = true;
        results[slot] = match *entry {
            DiffEntry::Active { loc, base_old_loc } => Some(value_at(slot, loc, base_old_loc)),
            DiffEntry::Deleted { .. } => None,
        };
    }
}

/// Resolve `keys` against a local source (`local` returns `Some` when it owns the key, with the
/// inner `Option` distinguishing a value from a delete) and then against `diffs`, returning
/// per-slot results and the slots that still need database reads.
///
/// `value_at` is invoked with each slot an active diff entry resolves and returns the value of the
/// update the entry names (see [`resolve_pending_from_diffs`]). It is not invoked for a slot that
/// `local` resolves.
fn resolve_reads<'a, K, F: Family, V, S: Strategy>(
    keys: &'a [impl Borrow<K>],
    local: impl Fn(&K) -> Option<Option<V>>,
    diffs: &[&DiffSlice<K, F>],
    strategy: &S,
    value_at: impl FnMut(usize, Location<F>, Option<Location<F>>) -> V,
) -> UncommittedReadResolution<'a, K, V>
where
    K: Ord + Sync,
    V: Clone,
{
    let mut results = vec![None; keys.len()];
    let mut pending = Vec::with_capacity(keys.len());

    for (i, key) in keys.iter().enumerate() {
        let key = key.borrow();
        if let Some(value) = local(key) {
            results[i] = value;
        } else {
            pending.push(PendingRead { slot: i, key });
        }
    }

    // With no pending slot or no diff to consult, the diffs resolve nothing, and every pending
    // slot still needs a database read.
    if pending.is_empty() || diffs.is_empty() {
        return (results, pending);
    }
    let mut resolved = vec![false; keys.len()];
    resolve_pending_from_diffs(
        &pending,
        diffs,
        strategy,
        &mut resolved,
        &mut results,
        value_at,
    );

    pending.retain(|pending| !resolved[pending.slot]);
    (results, pending)
}

/// k-way sorted merge over diff slices in priority order. On equal keys, the lowest-indexed
/// stream wins and all tied cursors are advanced. Each input slice must be sorted by key.
struct DiffMerge<'a, K, F: Family> {
    cursors: Vec<(&'a DiffSlice<K, F>, usize)>,
}

impl<'a, K: Ord, F: Family> DiffMerge<'a, K, F> {
    fn new(streams: impl IntoIterator<Item = &'a DiffSlice<K, F>>) -> Self {
        Self {
            cursors: streams.into_iter().map(|s| (s, 0)).collect(),
        }
    }

    fn peek_key(cursor: &(&'a DiffSlice<K, F>, usize)) -> Option<&'a K> {
        cursor.0.get(cursor.1).map(|(k, _)| k)
    }

    fn next_general(&mut self) -> Option<(&'a K, &'a DiffEntry<F>)> {
        let n = self.cursors.len();
        let mut winner: Option<usize> = None;
        for level in 0..n {
            let Some(k) = Self::peek_key(&self.cursors[level]) else {
                continue;
            };
            let better = match winner {
                None => true,
                Some(w) => *k < *Self::peek_key(&self.cursors[w]).unwrap(),
            };
            if better {
                winner = Some(level);
            }
        }
        let level = winner?;
        let (slice, pos) = self.cursors[level];
        let winning_key = &slice[pos].0;
        for cursor in &mut self.cursors {
            if Self::peek_key(cursor).is_some_and(|k| k == winning_key) {
                cursor.1 += 1;
            }
        }
        Some((&slice[pos].0, &slice[pos].1))
    }
}

impl<'a, K: Ord, F: Family> Iterator for DiffMerge<'a, K, F> {
    type Item = (&'a K, &'a DiffEntry<F>);

    fn next(&mut self) -> Option<Self::Item> {
        match self.cursors.len() {
            0 => None,
            1 => {
                let (slice, pos) = &mut self.cursors[0];
                let (k, entry) = slice.get(*pos)?;
                *pos += 1;
                Some((k, entry))
            }
            2 => {
                let ka = Self::peek_key(&self.cursors[0]);
                let kb = Self::peek_key(&self.cursors[1]);
                let winner = match (ka, kb) {
                    (Some(a), Some(b)) => match a.cmp(b) {
                        Ordering::Less => 0,
                        Ordering::Greater => 1,
                        Ordering::Equal => {
                            self.cursors[1].1 += 1;
                            0
                        }
                    },
                    (Some(_), None) => 0,
                    (None, Some(_)) => 1,
                    (None, None) => return None,
                };
                let (slice, pos) = &mut self.cursors[winner];
                let (k, entry) = &slice[*pos];
                *pos += 1;
                Some((k, entry))
            }
            _ => self.next_general(),
        }
    }
}

/// Resolve `loc` to an op within the in-memory ancestor region
/// `[db_size, ancestors[0].journal_batch.size())`, walked parent-first.
///
/// # Panics
///
/// Panics if `loc` cannot be located in the chain: either it falls outside the region (including
/// when `ancestors` is empty), or the ancestor spans are non-contiguous (a bookkeeping invariant
/// violation).
fn read_op_from_ancestors<F: Family, D: Digest, U: update::Update, S: Strategy>(
    ancestors: &[Arc<MerkleizedBatch<F, D, U, S>>],
    loc: u64,
    db_size: u64,
) -> &Operation<F, U> {
    // ancestors is ordered parent-first: [parent, grandparent, ...].
    // Each batch's items span [next_batch.size(), this_batch.size()).
    // The last ancestor's base is db_size (the effective boundary).
    for (i, batch) in ancestors.iter().enumerate() {
        let batch_base = ancestors
            .get(i + 1)
            .map_or(db_size, |b| b.journal_batch.size());
        let batch_end = batch.journal_batch.size();
        if loc >= batch_base && loc < batch_end {
            return &batch.journal_batch.items()[(loc - batch_base) as usize];
        }
    }
    unreachable!("location {loc} not found in ancestor chain (db_size={db_size})")
}

/// Read helpers on [`Merkleizer`].
///
/// # Operation-location model
///
/// The operation space is divided into three contiguous regions:
///
/// ```text
///  [0 ........... db_size)  [db_size ..... base_size)  [base_size .. base_size+len)
///   database                ancestors (in mem)          this batch (in mem)
/// ```
///
/// `db_size` is the effective boundary between the database and the reachable ancestors. It equals
/// the chain's recorded database boundary when every ancestor is reachable, or a higher value once
/// an ancestor is dropped (see `into_parts`). For batches created directly from the DB, the
/// ancestor region is empty (`db_size == base_size`).
///
/// # Contract for all read methods
///
/// Callers must pass locations in the regions a method serves. `peek_uncommitted` serves the
/// ancestor and batch regions. `read_ops` and `read_live` serve the database and ancestor regions
/// and require strictly ascending locations. Passing any other location may panic (via `batch_ops`
/// indexing or the ancestor-chain walk) or make the `reader` return an error. In-memory locations
/// resolve synchronously, and only database locations await the `reader`.
impl<F: Family, H, U, S: Strategy> Merkleizer<F, H, U, S>
where
    U: update::Update,
    H: Hasher,
    Operation<F, U>: Codec,
{
    /// The operation at `loc` in the batch or ancestor regions (`loc` at or past `db_size`).
    fn peek_uncommitted<'o>(
        &'o self,
        loc: Location<F>,
        batch_ops: &'o [Operation<F, U>],
    ) -> &'o Operation<F, U> {
        if loc >= self.base_state.size {
            return &batch_ops[(*loc - *self.base_state.size) as usize];
        }
        read_op_from_ancestors(&self.ancestors, *loc, *self.db_state.size)
    }

    /// Read operations at strictly ascending locations in the database and ancestor regions.
    ///
    /// Returns one operation per location, in `locations` order. Ancestor locations resolve in
    /// memory. All database locations are served by one batched read, so page-cache hits in the
    /// same section can share a single lock acquisition.
    async fn read_ops<R: Contiguous<Item = Operation<F, U>>>(
        &self,
        locations: &[Location<F>],
        reader: &R,
    ) -> Result<Vec<Operation<F, U>>, crate::qmdb::Error<F>> {
        // Ascending input puts the database locations in a prefix that one batched read serves in
        // position order.
        let (committed, in_memory) =
            locations.split_at(locations.partition_point(|loc| *loc < self.db_state.size));
        let mut ops = reader.read_many(committed).await?;

        // The remaining locations lie in reachable ancestors and resolve in memory. Appending their
        // operations keeps the result in input order.
        ops.extend(in_memory.iter().map(|loc| {
            read_op_from_ancestors(&self.ancestors, **loc, *self.db_state.size).clone()
        }));
        Ok(ops)
    }

    /// Read the updates at `locations`, dropping those an ancestor has superseded.
    ///
    /// The key index reflects the database, so an ancestor that wrote the key elsewhere or
    /// deleted it supersedes the location the index holds. Admitting a superseded update would
    /// misclassify the key's mutation (a re-creation as an update, a redundant delete as active)
    /// or steer the ordered neighbor search with a dead link. The ancestor's diff supplies the
    /// key's state instead. Every location must hold an update, as index and ancestor-diff
    /// locations do.
    async fn read_live<R: Contiguous<Item = Operation<F, U>>>(
        &self,
        locations: &[Location<F>],
        reader: &R,
    ) -> Result<impl Iterator<Item = (U, Location<F>)>, crate::qmdb::Error<F>> {
        let ops = self.read_ops(locations, reader).await?;
        let live = zip_eq(ops, locations.iter().copied()).filter_map(|(op, loc)| {
            let Operation::Update(update) = op else {
                unreachable!("location does not reference update operation. loc={loc}");
            };
            locate(&self.ancestors, loc, update.key())
                .is_some()
                .then_some((update, loc))
        });
        Ok(live)
    }

    /// Select the next round of floor candidates from `scan` and read the committed ones. Floor
    /// walks and staged prefetches both read candidates through here.
    ///
    /// The round fills candidates below `last` from `source` until `need` of them may be active,
    /// passing the sorted `inactive` locations without counting them toward `need`. It reads the
    /// committed candidates it selects in one batch. `scan` moves past the round.
    async fn read_round<E, C>(
        &self,
        log: &authenticated::Journal<F, E, C, H, S>,
        scan: &mut Location<F>,
        last: Location<F>,
        need: usize,
        inactive: &[Location<F>],
        source: &mut impl Candidates<F>,
    ) -> Result<Round<F, U>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
    {
        // Reserve for the base's active keys plus the last commit below the database's size, and
        // for every location above it, since a retained log can be far longer than either, and
        // never for more than the locations left below `last`. Set bits of keys that unapplied
        // ancestors deleted can exceed the reservation, and the selection still asks `source` for
        // the full `need`.
        let uncommitted = (*last).saturating_sub((*self.db_state.size).max(**scan));
        let hint = self
            .base_active_keys
            .saturating_add(1)
            .saturating_add(usize::try_from(uncommitted).unwrap_or(usize::MAX));
        let remaining = usize::try_from((*last).saturating_sub(**scan)).unwrap_or(usize::MAX);
        let mut candidates = Vec::with_capacity(need.min(hint).min(remaining));
        let mut inactive_at = inactive.partition_point(|loc| *loc < *scan);
        while candidates.len() < need && *scan < last {
            let kept = candidates.len();
            let next = source.fill(*scan, *last, need, &mut candidates);
            if candidates.len() == kept {
                // No candidate remains below `last`.
                *scan = last;
                break;
            }
            assert!(candidates[kept..].is_sorted_by(|a, b| a < b));
            *scan = next;

            // With no listed location left ahead, every new candidate counts.
            if inactive_at == inactive.len() {
                continue;
            }

            // Keep the new candidates outside `inactive` in place, compacted after the earlier
            // ones.
            let mut write = kept;
            for at in kept..candidates.len() {
                let loc = candidates[at];
                if sorted_contains_by(inactive, &mut inactive_at, &loc, |item| item) {
                    continue;
                }
                candidates[write] = loc;
                write += 1;
            }
            candidates.truncate(write);
        }

        // Read the committed candidates in one batch.
        let split = candidates.partition_point(|loc| *loc < self.db_state.size);
        let committed = log.read_many_sharded(&candidates[..split]).await?;
        Ok(Round {
            candidates,
            committed,
        })
    }

    /// Gather existing-key locations for all keys in `mutations`.
    ///
    /// For each mutation key, checks the ancestor diffs first (returning the entry's location
    /// for Active entries, skipping Deleted entries). Keys not in the ancestor diffs are looked
    /// up in the DB index.
    ///
    /// When [`update::Parts::SIBLINGS`] is set, Active entries also scan the index bucket for
    /// collision siblings (other keys sharing the same translated-key bucket). The ordered path
    /// needs these so their `next_key` pointers are rewritten when a sibling is deleted. The
    /// unordered path skips them.
    fn gather_existing_locations<E, C, I, const N: usize>(
        &self,
        mutations: &BTreeMap<U::Key, Option<U::Value>>,
        db: Compatible<'_, Db<F, E, C, I, H, U, S, N>>,
    ) -> Vec<Location<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>>,
        U: update::Parts,
    {
        // Extra slack (*3/2) avoids re-allocations when index collisions cause more than one
        // location per key.
        let mut locations = Vec::with_capacity(mutations.len() * 3 / 2);
        if self.ancestors.is_empty() {
            db.index
                .get_many(mutations.keys(), |_, loc| locations.push(*loc));
        } else {
            // Keys whose committed locations still matter, each with the one location (if any) to
            // leave out of its own, probed together below.
            let mut probes = Vec::with_capacity(mutations.len());
            let mut ancestors = DiffCursors::new(self.ancestors.iter().map(|a| a.diff.as_slice()));
            for key in mutations.keys() {
                match ancestors.resolve(key) {
                    Some(DiffEntry::Deleted { .. }) => {
                        // No active operation remains. resolve_creates handles any recreation.
                    }
                    Some(DiffEntry::Active {
                        loc, base_old_loc, ..
                    }) => {
                        locations.push(*loc);
                        if U::SIBLINGS {
                            probes.push((key, *base_old_loc));
                        }
                    }
                    None => probes.push((key, None)),
                }
            }
            db.index
                .get_many(probes.iter().map(|(key, _)| key), |idx, loc| {
                    if Some(*loc) != probes[idx].1 {
                        locations.push(*loc);
                    }
                });
        }
        db.strategy()
            .sort_unstable_by(&mut locations, |a, b| a.cmp(b));
        locations.dedup();
        locations
    }

    /// Resolve remaining mutations into creates in key order. Re-created keys inherit
    /// the base location of the nearest ancestor deletion. Existing keys must already
    /// be resolved and removed from `mutations`. Deletes of absent keys are ignored.
    fn resolve_creates(
        &self,
        mutations: BTreeMap<U::Key, Option<U::Value>>,
    ) -> impl Iterator<Item = (U::Key, U::Value, Option<Location<F>>)> {
        let mut ancestors = DiffCursors::new(self.ancestors.iter().map(|a| a.diff.as_slice()));
        mutations.into_iter().filter_map(move |(key, value)| {
            let value = value?;
            let base_old_loc = match ancestors.resolve(&key) {
                Some(DiffEntry::Deleted { base_old_loc }) => *base_old_loc,
                _ => None,
            };
            Some((key, value, base_old_loc))
        })
    }

    /// Classify the operation on `key` at `loc` against the key-sorted batch `diff` and the
    /// ancestor diffs: `None` when it is not its key's active update, else how it moves (see
    /// [`Move`]). `anc_bounds` holds `(batch_base, batch_end)` for each ancestor in
    /// `self.ancestors` so locations owned by an ancestor skip searching older ancestors.
    fn classify(
        &self,
        diff: &DiffSlice<U::Key, F>,
        anc_bounds: &[(u64, u64)],
        loc: Location<F>,
        key: &U::Key,
    ) -> Option<Move<F>> {
        match diff.binary_search_by(|(k, _)| k.cmp(key)) {
            Ok(idx) if diff[idx].1.loc() == Some(loc) => Some(Move::Existing {
                idx,
                base_old_loc: diff[idx].1.base_old_loc(),
            }),
            Ok(_) => None,
            Err(_) => {
                let sloc = if *loc >= *self.db_state.size {
                    let mut owner = None;
                    for (i, &(base, end)) in anc_bounds.iter().enumerate() {
                        if *loc >= base && *loc < end {
                            owner = Some(i);
                            break;
                        }
                    }
                    if let Some(owner_idx) = owner {
                        for younger in &self.ancestors[..owner_idx] {
                            if lookup_sorted(younger.diff.as_slice(), key).is_some() {
                                return None;
                            }
                        }
                        let entry = lookup_sorted(self.ancestors[owner_idx].diff.as_slice(), key)?;
                        (entry.loc() == Some(loc)).then(|| StagedLoc::Ancestor {
                            loc,
                            base_old_loc: entry.base_old_loc(),
                        })?
                    } else {
                        locate(&self.ancestors, loc, key)?
                    }
                } else {
                    locate(&self.ancestors, loc, key)?
                };
                Some(Move::New {
                    base_old_loc: sloc.superseded(self.db_state.size),
                })
            }
        }
    }

    /// Start an empty [`Walked`] at this batch's first location, reserving `capacity` mutations
    /// plus the trailing commit. Building it here keeps its locations on the base that
    /// [`peek_uncommitted`](Self::peek_uncommitted) reads them back with.
    fn walked(&self, capacity: usize) -> Walked<F, U> {
        Walked {
            base: self.base_state.size,
            ops: Vec::with_capacity(capacity + 1),
            diff: Vec::with_capacity(capacity),
            floor_diff: Vec::new(),
            active_keys_delta: 0,
        }
    }

    /// Append `update` at the tip and record its new location in the diff or the floor diff of
    /// `walked` as `mv` directs.
    fn relocate(&self, walked: &mut Walked<F, U>, update: U, mv: Move<F>) {
        let loc = walked.next_loc();
        match mv {
            Move::Existing { idx, base_old_loc } => {
                walked.diff[idx].1 = DiffEntry::Active { loc, base_old_loc };
            }
            Move::New { base_old_loc } => walked.floor_diff.push((
                update.key().clone(),
                DiffEntry::Active { loc, base_old_loc },
            )),
        }
        walked.ops.push(Operation::Update(update));
    }

    /// Walk the floor from the inherited location over the operations below the tip of
    /// `walked.ops` under the limits `policy` sets for the writes, returning the floor it reached
    /// and the decisions it collected in ascending location order.
    ///
    /// `policy` decides each active update the walk reaches. The walk applies the decisions of a
    /// policy that never evicts as it makes them. Otherwise they wait for the caller to emit
    /// them: an ordered batch folds the link repairs its evictions require into the updates it
    /// emits, and an unordered batch emits them as they are. An empty state has no active
    /// update, so the walk does not run.
    ///
    /// `superseded_locs` holds the database locations the batch's writes supersede, in any order.
    /// The walk passes them and the database's last commit without reading them. Every other
    /// candidate it meets is read and classified, including updates that unapplied ancestors
    /// superseded.
    ///
    /// `walked.diff` may arrive in any order: it is key-sorted on the strategy pool, overlapping
    /// the first candidate read. The walk takes the `prefetched` round whole as its first, and
    /// `source` supplies the rest under the [`Candidates`] contract.
    async fn walk<E, C, I, P, const N: usize>(
        &self,
        walked: &mut Walked<F, U>,
        mut superseded_locs: Vec<Location<F>>,
        policy: &mut P,
        mut prefetched: Option<Prefetched<F, U>>,
        mut source: impl Candidates<F>,
        db: Compatible<'_, Db<F, E, C, I, H, U, S, N>>,
    ) -> Result<(Location<F>, Vec<Decided<F, U>>), crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>>,
        U: update::Parts,
        P: Policy<F, U::Key, U::Value>,
    {
        // Key-sort the diff as one job on the strategy: candidate classification is the earliest
        // consumer that needs it sorted, so the sort overlaps the first candidate read instead of
        // the calling task. An empty diff is already sorted and skips the job. While the job
        // runs, `walked.diff` is empty; the sorted diff replaces it at the first await.
        let mut diff_sort = None;
        if !walked.diff.is_empty() {
            let unsorted = mem::take(&mut walked.diff);
            diff_sort = Some(db.strategy().spawn(unsorted.len(), move |strategy| {
                let mut diff = unsorted;
                strategy.sort_unstable_by(&mut diff, |a, b| a.0.cmp(&b.0));
                diff
            }));
        }

        // Every write supersedes one update except a create, and a delete is itself inactive, so
        // the writes made `ops.len() - active_keys_delta` operations inactive: one per superseded
        // update and two per delete. The policy's limits follow from that count. The walk's own
        // effects lie above the tip, which it never reaches, and each moves one of the active keys.
        let active_keys =
            usize::try_from(self.base_active_keys as isize + walked.active_keys_delta)
                .expect("active_keys underflow");
        let made_inactive = usize::try_from(walked.ops.len() as isize - walked.active_keys_delta)
            .expect("a batch creates at most one key per write");
        let Limits { entries, skips } = policy.limits(made_inactive);
        let evicts = policy.evicts();
        let tip = walked.next_loc();
        let mut walk = Walk::new(self.base_inactivity_floor_loc, tip, entries, skips);
        let strategy = db.strategy();
        if !evicts {
            // The walk appends at most one moved op per entry or active key, plus the Commit.
            let moves = entries.min(active_keys);
            walked.ops.reserve(moves + 1);
            walked.floor_diff.reserve(moves);
        }

        // The unread inactive list is built only for a walk that runs. Locations are unique (each
        // database location belongs to exactly one key), so a presorted collection needs no sort,
        // and the database's last commit lies past every superseded location.
        let runs = active_keys > 0 && walk.entries > 0;
        let mut inactive = Vec::new();
        if runs {
            superseded_locs.push(self.db_state.size - 1);
            if !superseded_locs.is_sorted_by(|a, b| a < b) {
                strategy.sort_unstable_by(&mut superseded_locs, |a, b| a.cmp(b));
                superseded_locs.dedup();
            }
            inactive = superseded_locs;
        }

        // Precompute (batch_base, batch_end) bounds for each ancestor so classify() skips older
        // ancestor diffs when locating an in-memory operation.
        let anc_bounds: Vec<(u64, u64)> = self
            .ancestors
            .iter()
            .enumerate()
            .map(|(i, batch)| {
                let batch_base = self
                    .ancestors
                    .get(i + 1)
                    .map_or(*self.db_state.size, |b| b.journal_batch.size());
                (batch_base, batch.journal_batch.size())
            })
            .collect();
        let always_keeps = !evicts && policy.always_keeps();

        let mut decided = Vec::new();
        let mut scan = walk.floor;
        'walk: while runs && walk.entries > 0 {
            let round = match prefetched.take() {
                Some((round, next)) => {
                    scan = next;
                    round
                }
                None if scan < walk.end => {
                    self.read_round(
                        &db.log,
                        &mut scan,
                        walk.end,
                        walk.entries,
                        &inactive,
                        &mut source,
                    )
                    .await?
                }
                None => {
                    walk.exhaust();
                    break;
                }
            };

            // Candidates from `split` on are in memory, in the ancestors or this batch.
            let split = round
                .candidates
                .partition_point(|loc| *loc < self.db_state.size);

            // Classification is the first consumer of the sorted diff. By now the sort has
            // overlapped the fill and read above.
            if let Some(job) = diff_sort.take() {
                walked.diff = job.await;
            }

            // Classify each candidate, as a [`Move`], against the state after the writes. A
            // Commit has no key and is inactive. In-memory candidates resolve by reference, and
            // their operations follow those read from the database.
            let diff = &walked.diff;
            let ops = &walked.ops;
            let moves = map_candidates(
                &round.candidates,
                &round.committed,
                split,
                strategy,
                |loc| self.peek_uncommitted(*loc, ops),
                |loc, op| {
                    op.key()
                        .and_then(|key| self.classify(diff, &anc_bounds, *loc, key))
                },
            );

            if always_keeps {
                // Fast parallel relocation for stateless always-keep policies: determine the exact
                // accepted prefix in location order, then pack updates and diff entries in parallel.
                let mut accepted: Vec<(usize, Location<F>, Move<F>)> =
                    Vec::with_capacity(walk.entries.min(round.candidates.len()));
                let mut stop_walk = false;
                for (at, (&loc, mv)) in
                    zip_eq(&round.candidates, moves.into_iter().flatten()).enumerate()
                {
                    let Some(mv) = mv else {
                        continue;
                    };
                    if !walk.reach(loc) {
                        stop_walk = true;
                        break;
                    }
                    accepted.push((at, loc, mv));
                    walk.decide();
                    if walk.entries == 0 {
                        stop_walk = true;
                        break;
                    }
                }

                let mut shard_ends = Vec::with_capacity(round.committed.len());
                let mut acc_len = 0usize;
                for s in &round.committed {
                    acc_len += s.len();
                    shard_ends.push(acc_len);
                }

                if accepted.len() >= 1024 {
                    let base_out = walked.next_loc();
                    let n_acc = accepted.len();
                    let n_new = accepted
                        .iter()
                        .filter(|(_, _, mv)| matches!(mv, Move::New { .. }))
                        .count();
                    let old_ops_len = walked.ops.len();
                    let old_floor_len = walked.floor_diff.len();
                    walked.ops.reserve(n_acc);
                    walked.floor_diff.reserve(n_new);

                    // Split walked.ops into immutable read prefix (0..old_ops_len, needed if an
                    // accepted candidate lies in this batch's own writes) and disjoint uninit tail.
                    let (ops_init_ptr, ops_tail_uninit) = {
                        let ptr = walked.ops.as_mut_ptr();
                        // SAFETY: `old_ops_len + n_acc <= walked.ops.capacity()`. The prefix
                        // `0..old_ops_len` is initialized and read-only, while the disjoint suffix
                        // `old_ops_len..old_ops_len + n_acc` is exclusively written by workers.
                        unsafe {
                            (
                                core::slice::from_raw_parts(ptr, old_ops_len),
                                core::slice::from_raw_parts_mut(
                                    ptr.add(old_ops_len).cast::<MaybeUninit<Operation<F, U>>>(),
                                    n_acc,
                                ),
                            )
                        }
                    };
                    let floor_tail_uninit = &mut walked.floor_diff.spare_capacity_mut()[..n_new];
                    let committed = &round.committed;
                    let existing_parts: Vec<Vec<(usize, DiffEntry<F>)>> =
                        strategy.run_batches(n_acc, NonZeroUsize::MIN, 1, |batches| {
                            batches.map_collect_vec(
                                |ranges| {
                                    let mut ops_rest = ops_tail_uninit;
                                    let mut floor_rest = floor_tail_uninit;
                                    let mut jobs = Vec::with_capacity(ranges.len());
                                    for range in ranges {
                                        let r_new = if n_new == n_acc {
                                            range.len()
                                        } else {
                                            accepted[range.clone()]
                                                .iter()
                                                .filter(|(_, _, mv)| matches!(mv, Move::New { .. }))
                                                .count()
                                        };
                                        let (o_dst, o_tail) = ops_rest.split_at_mut(range.len());
                                        ops_rest = o_tail;
                                        let (f_dst, f_tail) = floor_rest.split_at_mut(r_new);
                                        floor_rest = f_tail;
                                        jobs.push((range, o_dst, f_dst));
                                    }
                                    assert!(ops_rest.is_empty(), "ops ranges must cover n_acc");
                                    assert!(floor_rest.is_empty(), "floor ranges must cover n_new");
                                    jobs
                                },
                                |(range, o_dst, f_dst)| {
                                    let mut l_existing = Vec::new();
                                    let mut f_idx = 0usize;
                                    for (offset, &(at, loc, mv)) in
                                        accepted[range.clone()].iter().enumerate()
                                    {
                                        let out_loc = base_out + (range.start + offset) as u64;
                                        let op_ref = if at < split {
                                            let s_idx = shard_ends.partition_point(|&e| e <= at);
                                            let prev =
                                                if s_idx == 0 { 0 } else { shard_ends[s_idx - 1] };
                                            &committed[s_idx][at - prev]
                                        } else {
                                            self.peek_uncommitted(loc, ops_init_ptr)
                                        };
                                        let Operation::Update(update) = op_ref else {
                                            unreachable!("active operations are updates")
                                        };
                                        match mv {
                                            Move::Existing { idx, base_old_loc } => {
                                                l_existing.push((
                                                    idx,
                                                    DiffEntry::Active {
                                                        loc: out_loc,
                                                        base_old_loc,
                                                    },
                                                ));
                                            }
                                            Move::New { base_old_loc } => {
                                                f_dst[f_idx].write((
                                                    update.key().clone(),
                                                    DiffEntry::Active {
                                                        loc: out_loc,
                                                        base_old_loc,
                                                    },
                                                ));
                                                f_idx += 1;
                                            }
                                        }
                                        o_dst[offset].write(Operation::Update(update.clone()));
                                    }
                                    assert_eq!(f_idx, f_dst.len(), "floor_diff slice must be full");
                                    l_existing
                                },
                            )
                        });
                    // SAFETY: Every worker initialized all slots in its disjoint `o_dst` and
                    // `f_dst` slices covering `n_acc` ops and `n_new` floor_diff entries.
                    unsafe {
                        walked.ops.set_len(old_ops_len + n_acc);
                        walked.floor_diff.set_len(old_floor_len + n_new);
                    }
                    for l_existing in existing_parts {
                        for (idx, entry) in l_existing {
                            walked.diff[idx].1 = entry;
                        }
                    }
                } else {
                    for (at, loc, mv) in accepted {
                        let op = if at < split {
                            let s_idx = shard_ends.partition_point(|&e| e <= at);
                            let prev = if s_idx == 0 { 0 } else { shard_ends[s_idx - 1] };
                            round.committed[s_idx][at - prev].clone()
                        } else {
                            self.peek_uncommitted(loc, &walked.ops).clone()
                        };
                        let Operation::Update(update) = op else {
                            unreachable!("active operations are updates")
                        };
                        self.relocate(walked, update, mv);
                    }
                }
                if stop_walk {
                    break 'walk;
                }
                continue;
            }

            // The round decides at most its candidates, the remaining entries, and the active
            // keys not yet decided.
            if evicts {
                decided.reserve(
                    round
                        .candidates
                        .len()
                        .min(walk.entries)
                        .min(active_keys - decided.len()),
                );
            }

            // Reach each active candidate in order, moving committed operations out of the read
            // and cloning in-memory ones.
            let mut reads = round.committed.into_iter().flatten();
            for (at, (loc, mv)) in zip_eq(round.candidates, moves.into_iter().flatten()).enumerate()
            {
                let read =
                    (at < split).then(|| reads.next().expect("one read per committed candidate"));
                let Some(mv) = mv else {
                    continue;
                };
                if !walk.reach(loc) {
                    break 'walk;
                }
                let op = read.unwrap_or_else(|| self.peek_uncommitted(loc, &walked.ops).clone());
                let Operation::Update(update) = op else {
                    unreachable!("active operations are updates")
                };
                let (key, value, cached) = update.into_parts();
                let action = policy.decide(Entry::new(loc, &key, value)).into_action();
                if evicts {
                    let value = match action {
                        Action::Write(value) => Some(value),
                        Action::Evict => None,
                        Action::Stop => break 'walk,
                    };
                    decided.push(Decided {
                        key,
                        cached,
                        mv,
                        value,
                    });
                } else {
                    match action {
                        Action::Write(value) => {
                            self.relocate(walked, U::from_parts(key, value, cached), mv)
                        }
                        Action::Stop => break 'walk,
                        Action::Evict => unreachable!("a policy that never evicts returned Evict"),
                    }
                }
                walk.decide();
                if walk.entries == 0 {
                    break 'walk;
                }
            }
        }

        // Every later phase needs the sorted diff.
        if let Some(job) = diff_sort.take() {
            walked.diff = job.await;
        }
        Ok((walk.floor, decided))
    }

    /// Append the effect of `decided` at the tip and record it in the diff: a value is written for
    /// the key as [`relocate`](Self::relocate) moves an update, and `None` deletes the key.
    fn emit(&self, walked: &mut Walked<F, U>, decided: Decided<F, U>)
    where
        U: update::Parts,
    {
        let Decided {
            key,
            cached,
            mv,
            value,
        } = decided;
        let Some(value) = value else {
            walked.active_keys_delta -= 1;
            match mv {
                Move::Existing { idx, base_old_loc } => {
                    walked.ops.push(Operation::Delete(key));
                    walked.diff[idx].1 = DiffEntry::Deleted { base_old_loc };
                }
                Move::New { base_old_loc } => {
                    walked.ops.push(Operation::Delete(key.clone()));
                    walked
                        .floor_diff
                        .push((key, DiffEntry::Deleted { base_old_loc }));
                }
            }
            return;
        };
        self.relocate(walked, U::from_parts(key, value, cached), mv);
    }

    /// Shared final phases of merkleization: the empty-state floor, the merge of the walk's new
    /// diff entries, the Commit, the journal merkleize, and the `MerkleizedBatch`. `floor`
    /// is the floor the walk reached.
    async fn finish<E, C, I, const N: usize>(
        self,
        walked: Walked<F, U>,
        mut floor: Location<F>,
        metadata: Option<U::Value>,
        db: Compatible<'_, Db<F, E, C, I, H, U, S, N>>,
    ) -> MerkleizeResult<F, H::Digest, U, S>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>>,
    {
        let commit_loc = walked.next_loc();
        let Walked {
            mut ops,
            mut diff,
            floor_diff,
            active_keys_delta,
            ..
        } = walked;
        let total_active_keys = self.base_active_keys as isize + active_keys_delta;
        assert!(total_active_keys >= 0, "active_keys underflow");
        if total_active_keys == 0 {
            // DB is empty after this batch; raise floor to tip.
            floor = commit_loc;
            debug!(tip = ?floor, "db is empty, raising floor to tip");
        }

        // Merge the walk's new diff entries as one job on the strategy: nothing below reads `diff`
        // until after the journal merkleization, so the merge overlaps the hashing instead of the
        // calling task. [`Walked`] keeps `floor_diff` to keys absent from `diff`, so the merge
        // inputs are disjoint.
        let mut diff_merge = None;
        if !floor_diff.is_empty() {
            let merge_len = floor_diff.len() + diff.len();
            diff_merge = Some(db.strategy().spawn(merge_len, move |strategy| {
                let mut floor_diff = floor_diff;
                strategy.sort_unstable_by(&mut floor_diff, |a, b| a.0.cmp(&b.0));
                let diff = parallel_merge_by(diff, floor_diff, |a, b| a.0 < b.0, &strategy);
                assert!(diff.is_sorted_by(|a, b| a.0 < b.0));
                diff
            }));
            diff = Vec::new();
        }

        // A retained ancestor's `base_old_loc` traces back to the recorded database boundary its
        // chain was created on. It depends only on `self.ancestors`, so compute it in parallel
        // and overlap it with journal merkleization.
        let ancestor_diffs: Vec<_> = self.ancestors.iter().map(|a| Arc::clone(&a.diff)).collect();
        let mut abl_job = None;
        if let Some(oldest) = self.ancestors.last()
            && !oldest.ancestor_diffs.iter().all(|d| d.is_empty())
        {
            let anc_for_abl = ancestor_diffs.clone();
            let dropped_for_abl = oldest.ancestor_diffs.clone();
            let abl_work: usize = anc_for_abl.iter().map(|d| d.len()).sum();
            abl_job = Some(db.strategy().spawn(abl_work, move |strategy| {
                compute_ancestor_base_locs(&anc_for_abl, &dropped_for_abl, &strategy)
            }));
        }

        // Commit operation.
        ops.push(Operation::Commit(metadata, floor));

        // Merkleize the journal batch.
        // The journal batch was created eagerly at batch construction time and its
        // parent already contains all prior batches' Merkle state, so we only
        // add THIS batch's operations. Parent operations are never re-cloned,
        // re-encoded, or re-hashed.
        let leaves = commit_loc + 1;
        let inactive_peaks = F::inactive_peaks(leaves, floor);

        // Leaf and node hashing dominate merkleization, so run them as one job through the
        // strategy (see `Journal::merkleize`).
        let (journal, root) = db
            .log
            .merkleize(self.journal_batch, ops, inactive_peaks)
            .await?;
        if let Some(job) = diff_merge.take() {
            diff = job.await;
        }
        let ancestor_base_locs = match abl_job {
            Some(job) => job.await,
            None => Vec::new(),
        };
        let ancestors: Vec<_> = self.ancestors.iter().map(|a| a.commitment()).collect();

        let batch = Arc::new(MerkleizedBatch {
            journal_batch: journal,
            diff: Arc::new(diff),
            parent: self.ancestors.first().map(Arc::downgrade),
            total_active_keys: total_active_keys as usize,
            ancestor_diffs,
            ancestor_base_locs,
            bounds: chain::Bounds {
                base: self.base_state,
                db: self.db_state,
                tip: Commitment {
                    size: commit_loc + 1,
                    root,
                },
                ancestors,
                inactivity_floor: floor,
            },
        });

        // Reads take each retained diff entry's value from the operation chunks the journal batch
        // collected when it was merkleized above (see [`MerkleizedBatch::update_at`]). The
        // ancestors whose diffs this batch retains stayed alive in `self.ancestors` across that
        // collection, so the chunks reach back at least to the oldest of them.
        if let Some(oldest) = self.ancestors.last() {
            let (base, _) = batch
                .chunks()
                .last()
                .expect("a batch retains its own operations");
            assert!(
                base <= *oldest.bounds.base.size,
                "retained diffs must have retained operations"
            );
        }
        Ok(batch)
    }
}

impl<F: Family, H, U, S: Strategy> Staged<F, H, U, S>
where
    U: update::Update,
    H: Hasher,
    Operation<F, U>: Codec,
{
    /// The number of staged read slots: the keys passed to [`stage`](UnmerkleizedBatch::stage)
    /// plus every [`expand`](Self::expand) range. [`merkleize`](Staged::merkleize) takes one
    /// [`Slot`] per staged read.
    pub const fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no reads are staged.
    pub const fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Check that `db` is at a state of this batch's chain, as
    /// [`UnmerkleizedBatch::compatible`] does.
    #[allow(clippy::type_complexity)]
    pub(crate) fn compatible<'a, E, C, I, const N: usize>(
        &self,
        db: &'a Db<F, E, C, I, H, U, S, N>,
    ) -> Result<Compatible<'a, Db<F, E, C, I, H, U, S, N>>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>>,
    {
        self.batch.compatible(db)
    }

    /// Set the metadata recorded in the commit, replacing any set before staging.
    pub fn with_metadata(mut self, metadata: impl Into<Option<U::Value>>) -> Self {
        self.batch.metadata = metadata.into();
        self
    }

    /// Expand this staged batch with more reads, returning `(self, range, values)`.
    ///
    /// Existing slots keep their positions. Newly read keys are appended to the staged read set
    /// and assigned the returned range of slots. The returned values are in the same order as
    /// `keys`.
    ///
    /// Expansion does not deduplicate against previously staged keys. Reading the same key again
    /// creates another staged slot in the returned range, and [`merkleize`](Staged::merkleize)
    /// applies the key's last put or delete.
    ///
    /// Expansion reads through the underlying batch, its ancestors' diffs, and the database. Values
    /// the caller has computed for earlier staged slots are not visible until they are passed to
    /// [`merkleize`](Staged::merkleize). Callers that need speculative read-your-writes behavior
    /// should maintain their own overlay while deciding which staged slots to update.
    ///
    /// # Errors
    ///
    /// Returns [`crate::qmdb::Error::StaleRead`] if `db` is not at a state of this batch's chain.
    #[allow(clippy::type_complexity)]
    #[tracing::instrument(
        name = "qmdb.any.batch.expand",
        level = "info",
        skip_all,
        fields(keys = keys.len() as u64, staged = self.keys.len() as u64),
    )]
    pub async fn expand<E, C, I, const N: usize>(
        mut self,
        keys: &[impl Borrow<U::Key> + Sync],
        db: &Db<F, E, C, I, H, U, S, N>,
    ) -> Result<(Self, Range<usize>, Vec<Option<U::Value>>), crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        let start = self.keys.len();
        let end = start
            .checked_add(keys.len())
            .expect("staged slot count must fit in usize");
        let db = self.batch.compatible(db)?;

        // Retain the keys first and resolve the reads against them, so each key is borrowed once.
        // Their resolutions are recorded in the slots the keys take.
        self.keys
            .extend(keys.iter().map(|key| key.borrow().clone()));
        self.resolutions.resize_with(end, || None);
        let values = self
            .batch
            .stage_reads(&self.keys[start..], &mut self.resolutions[start..], db)
            .await?;
        Ok((self, start..end, values))
    }

    /// Resolve the caller's slots and unstaged writes against the staged read set, returning the
    /// underlying batch (with fallback mutations recorded) and the staged updates to consume at
    /// merkleize.
    ///
    /// `slots` holds one [`Slot`] per staged read, in the order of the initial
    /// [`stage`](UnmerkleizedBatch::stage) input followed by any [`expand`](Staged::expand) ranges.
    /// A key staged in several slots takes its last put or delete. `unstaged` holds `(key, value)`
    /// writes (`None` deletes) for keys outside the staged read set. They apply last, so an
    /// unstaged write to a staged key wins.
    ///
    /// Puts and deletes of keys resolved in the database or an ancestor's diff reuse the staged
    /// location. Unresolved keys (missing, deleted by an ancestor, or resolved through this batch's
    /// own mutations) fall back to normal mutations.
    ///
    /// # Panics
    ///
    /// Panics if `slots` does not hold one entry per staged read.
    pub(crate) fn resolve_updates(
        self,
        slots: Vec<Slot<U::Value>>,
        unstaged: Vec<(U::Key, Option<U::Value>)>,
        strategy: &S,
    ) -> (UnmerkleizedBatch<F, H, U, S>, StagedUpdates<F, U>)
    where
        U: update::Parts,
    {
        assert_eq!(
            slots.len(),
            self.keys.len(),
            "slots must hold one entry per staged read"
        );
        let Self {
            mut batch,
            keys,
            resolutions,
        } = self;
        let mutations = mem::take(&mut batch.mutations);
        let (mutations, staged_updates) =
            Self::resolve_update_parts(mutations, keys, resolutions, slots, unstaged, strategy);
        batch.mutations = mutations;
        (batch, staged_updates)
    }

    /// Resolve the slots and unstaged writes using only owned data, so the work can run on a
    /// detached strategy job while the prepared batch retains its database borrow and ancestor
    /// chain.
    #[allow(clippy::type_complexity)]
    fn resolve_update_parts(
        mut mutations: BTreeMap<U::Key, Option<U::Value>>,
        keys: Vec<U::Key>,
        mut resolutions: Vec<StagedResolution<F, U>>,
        mut slots: Vec<Slot<U::Value>>,
        unstaged: Vec<(U::Key, Option<U::Value>)>,
        strategy: &S,
    ) -> (BTreeMap<U::Key, Option<U::Value>>, StagedUpdates<F, U>)
    where
        U: update::Parts,
    {
        // Puts and deletes in location-resolved slots are collected as `(location, slot)` pairs in
        // `order`, and the rest fall back to batch mutations. Mutations are inserted in slot order,
        // so a key staged in several unresolved slots takes its last put or delete.
        const PARALLEL_RESOLVE_THRESHOLD: usize = 4096;
        let mut order: Vec<(Location<F>, usize)>;
        if slots.len() < PARALLEL_RESOLVE_THRESHOLD {
            order = Vec::with_capacity(slots.len());
            for slot in 0..slots.len() {
                if slots[slot].is_keep() {
                    continue;
                }
                if let Some((sloc, _)) = &resolutions[slot] {
                    order.push((sloc.loc(), slot));
                } else {
                    let value = slots[slot]
                        .take()
                        .into_mutation()
                        .expect("a slot that is not kept must put or delete");
                    mutations.insert(keys[slot].clone(), value);
                }
            }
        } else {
            let parts = strategy.run_batches(slots.len(), NonZeroUsize::MIN, 1, |batches| {
                batches.map_collect_vec(
                    |ranges| ranges,
                    |range| {
                        let mut l_order = Vec::with_capacity(range.len());
                        let mut l_unresolved = Vec::new();
                        for slot in range {
                            if slots[slot].is_keep() {
                                continue;
                            }
                            if let Some((sloc, _)) = &resolutions[slot] {
                                l_order.push((sloc.loc(), slot));
                            } else {
                                l_unresolved.push(slot);
                            }
                        }
                        (l_order, l_unresolved)
                    },
                )
            });
            let total_order: usize = parts.iter().map(|(o, _)| o.len()).sum();
            order = Vec::with_capacity(total_order);
            for (l_order, l_unresolved) in parts {
                order.extend(l_order);
                for slot in l_unresolved {
                    let value = slots[slot]
                        .take()
                        .into_mutation()
                        .expect("a slot that is not kept must put or delete");
                    mutations.insert(keys[slot].clone(), value);
                }
            }
        }

        // A key resolves to the same location in every resolved slot, and no two keys share a
        // location. Sorting the pairs by location and then slot therefore groups each key's staged
        // writes with the last one at the end, and the dedup keeps only that last slot. The pairs
        // are distinct, so the unstable parallel sort is deterministic. Sorting these compact pairs
        // before gathering the staged updates keeps memory traffic low.
        strategy.sort_unstable_by(&mut order, |a, b| a.cmp(b));
        order.dedup_by(|later, earlier| {
            let same = later.0 == earlier.0;
            if same {
                earlier.1 = later.1;
            }
            same
        });

        // Unstaged writes apply last, so they win over a staged write to the same key.
        if !order.is_empty() && !unstaged.is_empty() {
            let unstaged_keys: AHashSet<&U::Key> = unstaged.iter().map(|(key, _)| key).collect();
            order.retain(|&(_, slot)| !unstaged_keys.contains(&keys[slot]));
        }

        // Gather each winning slot's resolution and value into the staged updates in location order.
        // Location order jumps between slots, so the gather prefetches each slot's key, resolution,
        // and `slots` entry `GATHER_PREFETCH_DISTANCE` entries ahead.
        //
        // A staged delete also writes a batch delete when a collision sibling can hold its
        // predecessor link, as [`StagedUpdates`] describes. No other staged write shares a key
        // with a mutation.
        let mut staged_updates: StagedUpdates<F, U> = Vec::with_capacity(order.len());
        if order.len() < PARALLEL_RESOLVE_THRESHOLD {
            let mut ahead = Lookahead::new(GATHER_PREFETCH_DISTANCE);
            let mut gather = order.into_iter();
            loop {
                if prefetch::ENABLED {
                    for &(_, slot) in ahead.advance(gather.as_slice()) {
                        prefetch::prefetch(&keys[slot]);
                        prefetch::prefetch(&resolutions[slot]);
                        prefetch::prefetch(&slots[slot]);
                    }
                }
                let Some((_, slot)) = gather.next() else {
                    break;
                };
                let value = slots[slot]
                    .take()
                    .into_mutation()
                    .expect("a staged update must put or delete");
                let (sloc, payload) = resolutions[slot]
                    .take()
                    .expect("a staged update must have a resolution");
                if value.is_none() && U::SIBLINGS {
                    mutations.insert(keys[slot].clone(), None);
                }
                staged_updates.push((keys[slot].clone(), sloc, payload, value));
            }
        } else {
            let total = order.len();
            let dst_uninit = &mut staged_updates.spare_capacity_mut()[..total];
            let keys_ref = &keys;
            let res_ref = &resolutions;
            let slots_ref = &slots;
            let delete_parts: Vec<Vec<U::Key>> =
                strategy.run_batches(total, NonZeroUsize::MIN, 1, |batches| {
                    batches.map_collect_vec(
                        |ranges| {
                            let mut rest = dst_uninit;
                            let mut jobs = Vec::with_capacity(ranges.len());
                            for range in ranges {
                                let (dst, tail) = rest.split_at_mut(range.len());
                                rest = tail;
                                jobs.push((range, dst));
                            }
                            assert!(rest.is_empty(), "staged gather slices must cover total");
                            jobs
                        },
                        |(range, dst)| {
                            let sub = &order[range];
                            let mut local_deletes: Vec<U::Key> = Vec::new();
                            let mut ahead = Lookahead::new(GATHER_PREFETCH_DISTANCE);
                            let mut iter = sub.iter();
                            let mut idx = 0usize;
                            loop {
                                if prefetch::ENABLED {
                                    for &(_, slot) in ahead.advance(iter.as_slice()) {
                                        prefetch::prefetch(&keys_ref[slot]);
                                        prefetch::prefetch(&res_ref[slot]);
                                        prefetch::prefetch(&slots_ref[slot]);
                                    }
                                }
                                let Some(&(_, slot)) = iter.next() else {
                                    break;
                                };
                                let value = slots_ref[slot]
                                    .clone_mutation()
                                    .expect("a staged update must put or delete");
                                let (sloc, payload) = res_ref[slot]
                                    .as_ref()
                                    .expect("a staged update must have a resolution");
                                if value.is_none() && U::SIBLINGS {
                                    local_deletes.push(keys_ref[slot].clone());
                                }
                                dst[idx].write((
                                    keys_ref[slot].clone(),
                                    *sloc,
                                    payload.clone(),
                                    value,
                                ));
                                idx += 1;
                            }
                            assert_eq!(idx, dst.len(), "staged gather worker must fill slice");
                            local_deletes
                        },
                    )
                });
            // SAFETY: `jobs` partitioned `staged_updates.spare_capacity_mut()[..total]` into
            // disjoint slices and every worker asserted full initialization.
            unsafe {
                staged_updates.set_len(total);
            }
            for local_deletes in delete_parts {
                for key in local_deletes {
                    mutations.insert(key, None);
                }
            }
        }
        mutations.extend(unstaged);
        (mutations, staged_updates)
    }
}

impl<F: Family, K, V, H, S: Strategy> Staged<F, H, update::Unordered<K, V>, S>
where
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
    /// `slots` holds one [`Slot`] per staged read, in the order of the initial
    /// [`stage`](UnmerkleizedBatch::stage) input followed by any [`expand`](Staged::expand) ranges.
    /// A key staged more than once takes its last put or delete. Metadata set before or after
    /// staging (see [`Self::with_metadata`]) is committed with the returned batch.
    ///
    /// The root is independent of slot order. Staging the keys in another order, or writing a key
    /// through a different slot, merkleizes to the same root when each key's final put or delete
    /// stays the same.
    ///
    /// # Errors
    ///
    /// Returns [`crate::qmdb::Error::StaleBatch`] if `db` is not at a state of this batch's chain
    /// or an unapplied ancestor was dropped.
    ///
    /// # Panics
    ///
    /// Panics if `slots` does not hold one entry per staged read.
    pub async fn merkleize<E, C, I, const N: usize>(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
        db: &Db<F, E, C, I, H, update::Unordered<K, V>, S, N>,
    ) -> MerkleizeResult<F, H::Digest, update::Unordered<K, V>, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Unordered<K, V>>>,
        I: UnorderedIndex<Value = Location<F>>,
    {
        self.merkleize_with(slots, unstaged, db, &mut Proportional)
            .await
    }

    /// Like [`Self::merkleize`], but advances the inactivity floor with `policy` instead of
    /// [`Proportional`]. Has the same errors and panics.
    #[tracing::instrument(
        name = "qmdb.any.unordered.batch.merkleize.staged",
        level = "info",
        skip_all,
        fields(slots = slots.len() as u64, unstaged = unstaged.len() as u64),
    )]
    pub async fn merkleize_with<E, C, I, P, const N: usize>(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
        db: &Db<F, E, C, I, H, update::Unordered<K, V>, S, N>,
        policy: &mut P,
    ) -> MerkleizeResult<F, H::Digest, update::Unordered<K, V>, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Unordered<K, V>>>,
        I: UnorderedIndex<Value = Location<F>>,
        P: Policy<F, K, V::Value>,
    {
        let fill: &bitmap::Prunable<N> = &db.bitmap;
        let (prepared, staged) = self
            .resolve_updates_prefetched(slots, unstaged, db, &*policy, fill)
            .await?;
        prepared
            .walk_floor_and_merkleize(staged, fill, policy)
            .await
    }

    /// Resolve the caller's slots and unstaged writes on the strategy pool while selecting and
    /// reading database floor candidates under `policy`'s limits, overlapping the two. Returns the
    /// prepared batch, holding the prefetched round, and the staged updates.
    ///
    /// Preparation validates the chain and retains the reachable ancestors before any
    /// supplied-database read.
    ///
    /// The prefetch selects candidates with [`Merkleizer::read_round`] from the base floor and the
    /// `source` the floor walk scans, without knowing which locations the resolution makes
    /// inactive, so it asks `policy` for the limits of an estimated count and may read locations the
    /// walk then passes. It selects up to those `entries` candidates below the walk's window end.
    /// The walk takes the round whole as its first and resumes where the prefetch stopped.
    ///
    /// The selection is clamped to the effective boundary: a speculative source (e.g. the current
    /// variant's parent bitmap) extends past it, but its candidate sequence below the boundary is
    /// identical and only database locations need the log read.
    pub(crate) async fn resolve_updates_prefetched<'a, E, C, I, const N: usize>(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
        db: &'a Db<F, E, C, I, H, update::Unordered<K, V>, S, N>,
        policy: &impl Policy<F, K, V::Value>,
        mut source: impl Candidates<F>,
    ) -> Result<
        (
            Prepared<'a, F, E, C, I, H, update::Unordered<K, V>, N, S>,
            StagedUpdates<F, update::Unordered<K, V>>,
        ),
        crate::qmdb::Error<F>,
    >
    where
        E: Context,
        C: Contiguous<Item = Operation<F, update::Unordered<K, V>>>,
        I: UnorderedIndex<Value = Location<F>>,
    {
        assert_eq!(
            slots.len(),
            self.keys.len(),
            "slots must hold one entry per staged read"
        );
        let Self {
            batch,
            keys,
            resolutions,
        } = self;
        let mut prepared = batch.prepare(db)?;
        let db = prepared.db;
        let floor = prepared.merkleizer.base_inactivity_floor_loc;
        let db_size = prepared.merkleizer.db_state.size;

        // Estimate the operations the writes will make inactive, which sets the policy's limits
        // for this prefetch: one per update of an existing key and two per delete of one.
        //
        // The estimate counts each put or delete in a location-resolved staged slot and each
        // unstaged write or prior mutation on a key present in the DB index. Fresh-key creates
        // make nothing inactive, so unresolved slots and writes missing from the index are
        // excluded (one in-memory probe per key).
        //
        // The estimate is approximate in both directions. Surplus candidates (a translated-key
        // collision, a key an ancestor already deleted, or a key that another slot or an unstaged
        // write also targets) are dropped by the walk once its entries run out. A shortfall (an
        // unstaged write or prior mutation whose key is active only in an ancestor's diff) makes
        // the walk read further rounds when the prefetched prefix runs out.
        let made_inactive = |value: &Option<V::Value>| if value.is_some() { 1 } else { 2 };
        let staged: usize = (0..slots.len())
            .filter(|&slot| !slots[slot].is_keep() && resolutions[slot].is_some())
            .map(|slot| match slots[slot] {
                Slot::Delete => 2,
                _ => 1,
            })
            .sum();
        let existing: usize = unstaged
            .iter()
            .map(|(key, value)| (key, value))
            .chain(&prepared.mutations)
            .filter(|&(key, _)| db.index.get(key.as_ref()).next().is_some())
            .map(|(_, value)| made_inactive(value))
            .sum();
        let Limits { entries, skips } = policy.limits(staged + existing);

        // The walk reads nothing at or past the end of its window. Below the effective boundary
        // the activity bitmap has one set bit per active key plus the last commit, which the walk
        // passes unread.
        let last = Walk::new(floor, db_size, entries, skips).end;
        let need = entries.min(db.active_keys);
        let inactive = [db_size - 1];

        // Overlap the serial update resolution with the candidate prefetch, which depends only on
        // the base floor, the candidate source, and the limits. Only owned update data moves into
        // the job, and the prepared batch retains the reachable ancestors.
        let resolve_len = slots.len() + unstaged.len();
        let mutations = mem::take(&mut prepared.mutations);
        let resolve = db.strategy().spawn(resolve_len, move |strategy| {
            Self::resolve_update_parts(mutations, keys, resolutions, slots, unstaged, &strategy)
        });

        // Select and read the committed candidates while the resolution job runs.
        let mut scan = floor;
        let round = prepared
            .merkleizer
            .read_round(&db.log, &mut scan, last, need, &inactive, &mut source)
            .await;

        // Join the resolution and return any read failure.
        let (mutations, staged_updates) = resolve.await;
        prepared.mutations = mutations;
        prepared.prefetched = Some((round?, scan));
        Ok((prepared, staged_updates))
    }
}

impl<F: Family, K, V, H, S: Strategy> Staged<F, H, update::Ordered<K, V>, S>
where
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
    /// `slots` holds one [`Slot`] per staged read, in the order of the initial
    /// [`stage`](UnmerkleizedBatch::stage) input followed by any [`expand`](Staged::expand) ranges.
    /// A key staged more than once takes its last put or delete. Metadata set before or after
    /// staging (see [`Self::with_metadata`]) is committed with the returned batch.
    ///
    /// The root is independent of slot order. Staging the keys in another order, or writing a key
    /// through a different slot, merkleizes to the same root when each key's final put or delete
    /// stays the same.
    ///
    /// # Errors
    ///
    /// Returns [`crate::qmdb::Error::StaleBatch`] if `db` is not at a state of this batch's chain
    /// or an unapplied ancestor was dropped.
    ///
    /// # Panics
    ///
    /// Panics if `slots` does not hold one entry per staged read.
    pub async fn merkleize<E, C, I, const N: usize>(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
        db: &Db<F, E, C, I, H, update::Ordered<K, V>, S, N>,
    ) -> MerkleizeResult<F, H::Digest, update::Ordered<K, V>, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Ordered<K, V>>>,
        I: OrderedIndex<Value = Location<F>>,
    {
        self.merkleize_with(slots, unstaged, db, &mut Proportional)
            .await
    }

    /// Like [`Self::merkleize`], but advances the inactivity floor with `policy` instead of
    /// [`Proportional`]. Has the same errors and panics.
    #[tracing::instrument(
        name = "qmdb.any.ordered.batch.merkleize.staged",
        level = "info",
        skip_all,
        fields(slots = slots.len() as u64, unstaged = unstaged.len() as u64),
    )]
    pub async fn merkleize_with<E, C, I, P, const N: usize>(
        self,
        slots: Vec<Slot<V::Value>>,
        unstaged: Vec<(K, Option<V::Value>)>,
        db: &Db<F, E, C, I, H, update::Ordered<K, V>, S, N>,
        policy: &mut P,
    ) -> MerkleizeResult<F, H::Digest, update::Ordered<K, V>, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Ordered<K, V>>>,
        I: OrderedIndex<Value = Location<F>>,
        P: Policy<F, K, V::Value>,
    {
        let fill: &bitmap::Prunable<N> = &db.bitmap;
        let (batch, staged) = self.resolve_updates(slots, unstaged, db.strategy());
        let prepared = batch.prepare(db)?;
        prepared
            .walk_floor_and_merkleize(staged, fill, policy)
            .await
    }
}

impl<F: Family, H, U, S: Strategy> UnmerkleizedBatch<F, H, U, S>
where
    U: update::Update,
    H: Hasher,
    Operation<F, U>: Codec,
{
    /// Set the metadata recorded in this batch's commit. Defaults to `None` and is not inherited by
    /// child batches. Carries over to the batch returned by [`Self::stage`].
    pub fn with_metadata(mut self, metadata: impl Into<Option<U::Value>>) -> Self {
        self.metadata = metadata.into();
        self
    }

    /// Record a mutation. Use `Some(value)` for update/create, `None` for delete.
    ///
    /// If the same key is written multiple times within a batch, the last value wins.
    pub fn write(mut self, key: U::Key, value: Option<U::Value>) -> Self {
        self.mutations.insert(key, value);
        self
    }

    /// Split into pending mutations and the merkleization machinery.
    #[allow(clippy::type_complexity)]
    fn into_parts(
        self,
    ) -> (
        BTreeMap<U::Key, Option<U::Value>>,
        Option<U::Value>,
        Merkleizer<F, H, U, S>,
    ) {
        let base_state = self.base.base_state();
        let db = self.base.db();
        let base_inactivity_floor_loc = self.base.inactivity_floor();
        let base_active_keys = self.base.active_keys();
        let ancestors: Vec<_> = match self.base {
            Base::Db { .. } => Vec::new(),
            Base::Child(parent) => {
                let rest = parent.ancestors();
                iter::once(parent).chain(rest).collect()
            }
        };
        let db_state =
            chain::effective_boundary(db, ancestors.last().map(|oldest| oldest.bounds.base));
        let m = Merkleizer {
            journal_batch: self.journal_batch,
            ancestors,
            base_state,
            db_state,
            base_inactivity_floor_loc,
            base_active_keys,
        };
        (self.mutations, self.metadata, m)
    }

    /// Check that `db` is at a state of this batch's chain and return the [`Compatible`]
    /// witness that database reads require.
    #[allow(clippy::type_complexity)]
    pub(crate) fn compatible<'a, E, C, I, const N: usize>(
        &self,
        db: &'a Db<F, E, C, I, H, U, S, N>,
    ) -> Result<Compatible<'a, Db<F, E, C, I, H, U, S, N>>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>>,
    {
        match &self.base {
            Base::Db { state, .. } => state.compatible(db, db.commitment()),
            Base::Child(parent) => parent.bounds.compatible(db, db.commitment()),
        }
    }

    /// Validate this batch and bind its retained chain to the exact database used by all
    /// subsequent merkleization reads.
    pub(crate) fn prepare<'a, E, C, I, const N: usize>(
        self,
        db: &'a Db<F, E, C, I, H, U, S, N>,
    ) -> PrepareResult<'a, F, E, C, I, H, U, N, S>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>>,
    {
        let (mutations, metadata, merkleizer) = self.into_parts();
        let db = chain::merkleizable(
            db,
            db.commitment(),
            merkleizer.db_state,
            merkleizer
                .ancestors
                .iter()
                .map(|ancestor| ancestor.commitment()),
        )?;
        Ok(Prepared {
            db,
            mutations,
            metadata,
            merkleizer,
            prefetched: None,
        })
    }

    /// Return true when reads can bypass in-memory resolution and go directly to the DB.
    fn reads_committed_only(&self) -> bool {
        self.mutations.is_empty() && self.base.parent().is_none()
    }

    /// Resolve `keys` in parallel against this batch's mutations and reachable ancestor diffs.
    /// When `resolutions` is `Some`, records each ancestor-resolved slot's `(StagedLoc, Cached)`
    /// directly in place on the worker threads.
    fn resolve_uncommitted_reads<'a>(
        &self,
        keys: &'a [impl Borrow<U::Key> + Sync],
        strategy: &S,
        db_size: Location<F>,
        mut resolutions: Option<&mut [StagedResolution<F, U>]>,
    ) -> UncommittedReadResolution<'a, U::Key, U::Value> {
        let parent = self.base.parent();
        let diffs: Vec<_> =
            parent.map_or_else(Vec::new, |parent| parent.read_diffs(db_size).collect());

        if self.mutations.is_empty() && diffs.is_empty() {
            let results = vec![None; keys.len()];
            let unresolved = keys
                .iter()
                .enumerate()
                .map(|(slot, key)| PendingRead {
                    slot,
                    key: key.borrow(),
                })
                .collect();
            return (results, unresolved);
        }

        let chunks: Vec<(u64, &[Operation<F, U>])> =
            parent.map_or_else(Vec::new, |p| p.chunks().collect());
        let mutations = &self.mutations;
        let has_mutations = !mutations.is_empty();
        let mut results = vec![None; keys.len()];

        let unresolved_shards: Vec<Vec<PendingRead<'a, U::Key>>> =
            strategy.run_batches(keys.len(), NonZeroUsize::MIN, 1, |batches| {
                let mut res_rest: &mut [Option<U::Value>] = &mut results;
                let mut staged_rest: Option<&mut [StagedResolution<F, U>]> = resolutions.take();
                batches.map_collect_vec(
                    |ranges| {
                        ranges.into_iter().map(move |range| {
                            let len = range.len();
                            let res_slice = res_rest
                                .split_off_mut(..len)
                                .expect("range fits in results");
                            let st_slice = staged_rest.as_mut().map(|s| {
                                s.split_off_mut(..len).expect("range fits in resolutions")
                            });
                            (range, res_slice, st_slice)
                        })
                    },
                    |(range, res_slice, mut st_slice)| {
                        let mut local_unresolved = Vec::new();
                        let sub = &keys[range.clone()];
                        let sub_sorted = sub.len() >= 16
                            && !diffs.is_empty()
                            && sub.is_sorted_by(|a, b| a.borrow() <= b.borrow());
                        if sub_sorted {
                            let mut cursors =
                                DiffCursors::new_from(diffs.iter().copied(), sub[0].borrow());
                            for (offset, key_ref) in sub.iter().enumerate() {
                                let key = key_ref.borrow();
                                if has_mutations && let Some(val) = mutations.get(key) {
                                    res_slice[offset] = val.clone();
                                    continue;
                                }
                                if let Some(entry) = cursors.resolve(key) {
                                    match *entry {
                                        DiffEntry::Active { loc, base_old_loc } => {
                                            let update = update_in_chunks(&chunks, loc);
                                            if let Some(st) = st_slice.as_deref_mut() {
                                                st[offset] = Some((
                                                    StagedLoc::Ancestor { loc, base_old_loc },
                                                    update.cached(),
                                                ));
                                            }
                                            res_slice[offset] = Some(update.value().clone());
                                        }
                                        DiffEntry::Deleted { .. } => {}
                                    }
                                } else {
                                    local_unresolved.push(PendingRead {
                                        slot: range.start + offset,
                                        key,
                                    });
                                }
                            }
                        } else {
                            for (offset, key_ref) in sub.iter().enumerate() {
                                let key = key_ref.borrow();
                                if has_mutations && let Some(val) = mutations.get(key) {
                                    res_slice[offset] = val.clone();
                                    continue;
                                }
                                if let Some(entry) =
                                    diffs.iter().find_map(|d| lookup_sorted(d, key))
                                {
                                    match *entry {
                                        DiffEntry::Active { loc, base_old_loc } => {
                                            let update = update_in_chunks(&chunks, loc);
                                            if let Some(st) = st_slice.as_deref_mut() {
                                                st[offset] = Some((
                                                    StagedLoc::Ancestor { loc, base_old_loc },
                                                    update.cached(),
                                                ));
                                            }
                                            res_slice[offset] = Some(update.value().clone());
                                        }
                                        DiffEntry::Deleted { .. } => {}
                                    }
                                } else {
                                    local_unresolved.push(PendingRead {
                                        slot: range.start + offset,
                                        key,
                                    });
                                }
                            }
                        }
                        local_unresolved
                    },
                )
            });

        let total_unres: usize = unresolved_shards.iter().map(Vec::len).sum();
        let mut unresolved = Vec::with_capacity(total_unres);
        for shard in unresolved_shards {
            unresolved.extend(shard);
        }
        (results, unresolved)
    }

    /// Read unresolved slots from the database and merge them back into `results`.
    async fn fill_committed_reads<E, C, I, T: Send, const N: usize>(
        unresolved: Vec<PendingRead<'_, U::Key>>,
        db: Compatible<'_, Db<F, E, C, I, H, U, S, N>>,
        results: &mut [Option<U::Value>],
        map: impl Fn(U, Location<F>) -> T + Send + Sync,
        mut apply: impl FnMut(usize, T) -> U::Value,
    ) -> Result<(), crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        if unresolved.is_empty() {
            return Ok(());
        }

        let db_results = db.get_many_map(&unresolved, map).await?;
        for (pending, result) in unresolved.into_iter().zip(db_results) {
            results[pending.slot] = result.map(|value| apply(pending.slot, value));
        }
        Ok(())
    }

    /// Read through: mutations -> ancestor diffs -> database.
    ///
    /// # Errors
    ///
    /// Returns [`crate::qmdb::Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get<E, C, I, const N: usize>(
        &self,
        key: &U::Key,
        db: &Db<F, E, C, I, H, U, S, N>,
    ) -> Result<Option<U::Value>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        let mut values = self.get_many(&[key], db).await?;
        Ok(values.pop().expect("one result per key"))
    }

    /// Batch read multiple keys (mutations -> ancestor diffs -> database).
    ///
    /// Returns results in the same order as the input keys, with `None` for absent or deleted
    /// keys. Resolved locations are not retained, so writing a key read only through `get_many`
    /// requires an index re-probe and journal re-read during merkleize. Use
    /// [`stage`](Self::stage) for keys that may be written. When the writable subset is known and
    /// much smaller than the full read set, call `get_many` for the read-only keys first, then
    /// [`stage`](Self::stage) only the writable keys.
    ///
    /// # Errors
    ///
    /// Returns [`crate::qmdb::Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get_many<E, C, I, const N: usize>(
        &self,
        keys: &[impl Borrow<U::Key> + Sync],
        db: &Db<F, E, C, I, H, U, S, N>,
    ) -> Result<Vec<Option<U::Value>>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        let db = self.compatible(db)?;
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        if self.reads_committed_only() {
            return db.get_many(keys).await;
        }

        let (mut results, unresolved) =
            self.resolve_uncommitted_reads(keys, db.strategy(), db.bounds().end, None);
        Self::fill_committed_reads(
            unresolved,
            db,
            &mut results,
            |data, _| data.into_value(),
            |_, value| value,
        )
        .await?;

        Ok(results)
    }

    /// Batch read multiple keys and return `(staged, values)` for the same keys.
    ///
    /// Returns results in the same order as the input keys. The initial keys occupy staged read
    /// slots `0..keys.len()`, and each [`expand`](Staged::expand) appends another range of slots.
    /// Unlike [`get_many`](Self::get_many), the resolved locations are reused at merkleize, so
    /// keys that are read and then written skip the index re-probe and journal re-read.
    ///
    /// # Errors
    ///
    /// Returns [`crate::qmdb::Error::StaleRead`] if `db` is not at a state of this batch's chain.
    #[allow(clippy::type_complexity)]
    #[tracing::instrument(
        name = "qmdb.any.batch.stage",
        level = "info",
        skip_all,
        fields(keys = keys.len() as u64),
    )]
    pub async fn stage<E, C, I, const N: usize>(
        self,
        keys: &[impl Borrow<U::Key> + Sync],
        db: &Db<F, E, C, I, H, U, S, N>,
    ) -> Result<(Staged<F, H, U, S>, Vec<Option<U::Value>>), crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        let db = self.compatible(db)?;

        // Clone the keys first and resolve the reads against the clones the staged batch keeps, so
        // each key is borrowed once.
        let keys: Vec<U::Key> = keys.iter().map(|key| key.borrow().clone()).collect();
        let mut resolutions: Vec<StagedResolution<F, U>> =
            iter::repeat_with(|| None).take(keys.len()).collect();
        let results = self.stage_reads(&keys, &mut resolutions, db).await?;
        Ok((
            Staged {
                batch: self,
                keys,
                resolutions,
            },
            results,
        ))
    }

    /// Read keys through this batch and return their values, recording one resolution per key in
    /// `resolutions`, which holds an empty slot for each. Slots resolved in the database or an
    /// ancestor's diff carry the location and cached payload they resolved to.
    async fn stage_reads<E, C, I, const N: usize>(
        &self,
        keys: &[U::Key],
        resolutions: &mut [StagedResolution<F, U>],
        db: Compatible<'_, Db<F, E, C, I, H, U, S, N>>,
    ) -> Result<Vec<Option<U::Value>>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
    {
        // Record ancestor-diff resolutions so the staged write reuses the resolved location at
        // merkleize. A write that falls back to a normal mutation pays for location gathering, a
        // journal re-read, and per-key re-resolution through the ancestors, and that cost grows
        // with ancestor overlap. The cached payload comes from the resolved update (see
        // `MerkleizedBatch::update_at`).
        let (mut results, unresolved) =
            self.resolve_uncommitted_reads(keys, db.strategy(), db.bounds().end, Some(resolutions));
        Self::fill_committed_reads(
            unresolved,
            db,
            &mut results,
            |data, loc| {
                let (value, payload) = data.into_value_and_cached();
                (value, loc, payload)
            },
            |slot, (value, loc, payload)| {
                resolutions[slot] = Some((StagedLoc::Committed(loc), payload));
                value
            },
        )
        .await?;
        Ok(results)
    }
}

// Unordered-specific methods.
impl<F: Family, K, V, H, S: Strategy> UnmerkleizedBatch<F, H, update::Unordered<K, V>, S>
where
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
    /// Returns [`crate::qmdb::Error::StaleBatch`] if `db` is not at a state of this batch's chain
    /// or an unapplied ancestor was dropped.
    pub async fn merkleize<E, C, I, const N: usize>(
        self,
        db: &Db<F, E, C, I, H, update::Unordered<K, V>, S, N>,
    ) -> MerkleizeResult<F, H::Digest, update::Unordered<K, V>, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Unordered<K, V>>>,
        I: UnorderedIndex<Value = Location<F>>,
    {
        self.merkleize_with(db, &mut Proportional).await
    }

    /// Like [`Self::merkleize`], but advances the inactivity floor with `policy` instead of
    /// [`Proportional`]. Has the same errors.
    #[tracing::instrument(
        name = "qmdb.any.unordered.batch.merkleize",
        level = "info",
        skip_all,
        fields(mutations = self.mutations.len() as u64),
    )]
    pub async fn merkleize_with<E, C, I, P, const N: usize>(
        self,
        db: &Db<F, E, C, I, H, update::Unordered<K, V>, S, N>,
        policy: &mut P,
    ) -> MerkleizeResult<F, H::Digest, update::Unordered<K, V>, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Unordered<K, V>>>,
        I: UnorderedIndex<Value = Location<F>>,
        P: Policy<F, K, V::Value>,
    {
        let fill: &bitmap::Prunable<N> = &db.bitmap;
        let prepared = self.prepare(db)?;
        prepared
            .walk_floor_and_merkleize(Vec::new(), fill, policy)
            .await
    }
}

impl<'a, F, K, V, E, C, I, H, const N: usize, S>
    Prepared<'a, F, E, C, I, H, update::Unordered<K, V>, N, S>
where
    F: Family,
    K: Key,
    V: ValueEncoding,
    E: Context,
    C: Mutable<Item = Operation<F, update::Unordered<K, V>>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    S: Strategy,
    Operation<F, update::Unordered<K, V>>: Codec,
{
    /// Complete a prepared merkleization, consuming staged updates recorded by
    /// [`Staged::merkleize`] (loaded keys skip the journal re-read their resolution would otherwise
    /// require) and walking the floor with `policy` over the candidates `source` supplies under
    /// the [`Candidates`] contract.
    pub(crate) async fn walk_floor_and_merkleize<T: Candidates<F>, P>(
        self,
        staged_updates: StagedUpdates<F, update::Unordered<K, V>>,
        source: T,
        policy: &mut P,
    ) -> MerkleizeResult<F, H::Digest, update::Unordered<K, V>, S>
    where
        P: Policy<F, K, V::Value>,
    {
        let Self {
            db,
            mut mutations,
            metadata,
            merkleizer: m,
            prefetched,
        } = self;

        // Resolve existing keys. Staged records already resolved their exact locations, so those
        // need no read.
        let mut locations = m.gather_existing_locations(&mutations, db);
        if !staged_updates.is_empty() {
            let mut staged_at = 0;
            locations.retain(|loc| {
                !contains_staged::<F, update::Unordered<K, V>>(&staged_updates, &mut staged_at, loc)
            });
        }
        let results = m.read_ops(&locations, &db.log).await?;

        // Generate user mutation operations.
        let mut walked = m.walked(mutations.len() + staged_updates.len());

        // Locations superseded by this batch (both committed and ancestor locations), which the
        // floor walk passes without reading or classifying.
        let mut superseded_locs: Vec<Location<F>> = Vec::with_capacity(walked.diff.capacity() + 1);

        const PARALLEL_EMIT_THRESHOLD: usize = 4096;
        if locations.is_empty()
            && mutations.is_empty()
            && staged_updates.len() >= PARALLEL_EMIT_THRESHOLD
        {
            // Fast path: all writes are staged updates in ascending location order with no
            // unstaged mutations. Build ops, diff, and superseded_locs in parallel.
            let mut staged = staged_updates;
            let total = staged.len();
            let base_loc = walked.base;
            let db_size = m.db_state.size;
            walked.ops.reserve(total);
            walked.diff.reserve(total);
            let ops_uninit = &mut walked.ops.spare_capacity_mut()[..total];
            let diff_uninit = &mut walked.diff.spare_capacity_mut()[..total];
            let built = db
                .strategy()
                .run_batches(total, NonZeroUsize::MIN, 1, |batches| {
                    batches.map_collect_vec(
                        |ranges| {
                            let mut chunks = Vec::with_capacity(ranges.len());
                            for range in ranges.into_iter().skip(1).rev() {
                                let tail = staged.split_off(range.start);
                                chunks.push((range.start, tail));
                            }
                            chunks.push((0, staged));
                            chunks.reverse();

                            let mut o_rest = ops_uninit;
                            let mut d_rest = diff_uninit;
                            let mut jobs = Vec::with_capacity(chunks.len());
                            for (start_idx, chunk) in chunks {
                                let len = chunk.len();
                                let (o_dst, o_tail) = o_rest.split_at_mut(len);
                                o_rest = o_tail;
                                let (d_dst, d_tail) = d_rest.split_at_mut(len);
                                d_rest = d_tail;
                                jobs.push((start_idx, chunk, o_dst, d_dst));
                            }
                            assert!(o_rest.is_empty(), "ops slices must cover total");
                            assert!(d_rest.is_empty(), "diff slices must cover total");
                            jobs
                        },
                        |(start_idx, chunk, o_dst, d_dst)| {
                            let mut l_sup = Vec::with_capacity(chunk.len());
                            let mut l_delta = 0isize;
                            for (off, (key, sloc, (), mutation)) in chunk.into_iter().enumerate() {
                                let loc = base_loc + (start_idx + off) as u64;
                                let base_old_loc = sloc.superseded(db_size);
                                let active_old = sloc.loc();
                                l_sup.push(active_old);
                                if let Some(b) = base_old_loc
                                    && b != active_old
                                {
                                    l_sup.push(b);
                                }
                                match mutation {
                                    Some(value) => {
                                        d_dst[off].write((
                                            key.clone(),
                                            DiffEntry::Active { loc, base_old_loc },
                                        ));
                                        o_dst[off].write(Operation::Update(update::Unordered(
                                            key, value,
                                        )));
                                    }
                                    None => {
                                        l_delta -= 1;
                                        d_dst[off].write((
                                            key.clone(),
                                            DiffEntry::Deleted { base_old_loc },
                                        ));
                                        o_dst[off].write(Operation::Delete(key));
                                    }
                                }
                            }
                            (l_sup, l_delta)
                        },
                    )
                });
            // SAFETY: `jobs` partitioned `walked.ops` and `walked.diff` spare capacity into
            // disjoint slices of total length `total`, and every worker initialized every slot.
            unsafe {
                walked.ops.set_len(total);
                walked.diff.set_len(total);
            }
            for (l_sup, l_delta) in built {
                superseded_locs.extend(l_sup);
                walked.active_keys_delta += l_delta;
            }
        } else {
            // Write a user mutation at the next batch location, preserving the previous committed
            // location of the key it supersedes.
            let mut emit = |key: K,
                            active_old: Location<F>,
                            base_old_loc: Option<Location<F>>,
                            mutation: Option<V::Value>| {
                superseded_locs.push(active_old);
                if let Some(b) = base_old_loc
                    && b != active_old
                {
                    superseded_locs.push(b);
                }
                match mutation {
                    Some(value) => walked.push_update(update::Unordered(key, value), base_old_loc),
                    None => walked.push_delete(key, base_old_loc),
                }
            };

            let mut cached = staged_updates.into_iter().peekable();
            for (op, &old_loc) in zip_eq(results, &locations) {
                while cached
                    .peek()
                    .is_some_and(|&(_, sloc, (), _)| sloc.loc() < old_loc)
                {
                    let (key, sloc, (), mutation) = cached.next().expect("peeked entry exists");
                    emit(key, sloc.loc(), sloc.superseded(m.db_state.size), mutation);
                }

                let key = op.into_key().expect("updates should have a key");

                // A key resolved via the ancestor diff must only match at its ancestor-diff
                // location so a stale index collision cannot consume it at the wrong position.
                let base_old_loc = if let Some(entry) = resolve_in_ancestors(&m.ancestors, &key) {
                    if entry.loc() != Some(old_loc) {
                        continue;
                    }
                    entry.base_old_loc()
                } else {
                    Some(old_loc)
                };

                let Some(mutation) = mutations.remove(&key) else {
                    continue;
                };

                emit(key, old_loc, base_old_loc, mutation);
            }
            for (key, sloc, (), mutation) in cached {
                emit(key, sloc.loc(), sloc.superseded(m.db_state.size), mutation);
            }

            // Process all creates in key order, including parent-deleted keys being
            // re-created, so operation order is independent of ancestor commit state.
            for (key, value, base_old_loc) in m.resolve_creates(mutations) {
                superseded_locs.extend(base_old_loc);
                walked.push_create(update::Unordered(key, value), base_old_loc);
            }
        }

        // Remaining phases: floor walk, its decisions, Commit, journal, diff merge. Each
        // decision appends one operation, and the Commit follows.
        let (floor, decided) = m
            .walk(&mut walked, superseded_locs, policy, prefetched, source, db)
            .await?;
        walked.ops.reserve(decided.len() + 1);
        walked.floor_diff.reserve(decided.len());
        for decided in decided {
            m.emit(&mut walked, decided);
        }
        m.finish(walked, floor, metadata, db).await
    }
}

// Ordered-specific methods.
impl<F: Family, K, V, H, S: Strategy> UnmerkleizedBatch<F, H, update::Ordered<K, V>, S>
where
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
    /// Returns [`crate::qmdb::Error::StaleBatch`] if `db` is not at a state of this batch's chain
    /// or an unapplied ancestor was dropped.
    pub async fn merkleize<E, C, I, const N: usize>(
        self,
        db: &Db<F, E, C, I, H, update::Ordered<K, V>, S, N>,
    ) -> MerkleizeResult<F, H::Digest, update::Ordered<K, V>, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Ordered<K, V>>>,
        I: OrderedIndex<Value = Location<F>>,
    {
        self.merkleize_with(db, &mut Proportional).await
    }

    /// Like [`Self::merkleize`], but advances the inactivity floor with `policy` instead of
    /// [`Proportional`]. Has the same errors.
    #[tracing::instrument(
        name = "qmdb.any.ordered.batch.merkleize",
        level = "info",
        skip_all,
        fields(mutations = self.mutations.len() as u64),
    )]
    pub async fn merkleize_with<E, C, I, P, const N: usize>(
        self,
        db: &Db<F, E, C, I, H, update::Ordered<K, V>, S, N>,
        policy: &mut P,
    ) -> MerkleizeResult<F, H::Digest, update::Ordered<K, V>, S>
    where
        E: Context,
        C: Mutable<Item = Operation<F, update::Ordered<K, V>>>,
        I: OrderedIndex<Value = Location<F>>,
        P: Policy<F, K, V::Value>,
    {
        let fill: &bitmap::Prunable<N> = &db.bitmap;
        let prepared = self.prepare(db)?;
        prepared
            .walk_floor_and_merkleize(Vec::new(), fill, policy)
            .await
    }
}

impl<'a, F, K, V, E, C, I, H, const N: usize, S>
    Prepared<'a, F, E, C, I, H, update::Ordered<K, V>, N, S>
where
    F: Family,
    K: Key,
    V: ValueEncoding,
    E: Context,
    C: Mutable<Item = Operation<F, update::Ordered<K, V>>>,
    I: OrderedIndex<Value = Location<F>>,
    H: Hasher,
    S: Strategy,
    Operation<F, update::Ordered<K, V>>: Codec,
{
    /// Complete a prepared merkleization, consuming staged updates recorded by
    /// [`Staged::merkleize`] (loaded keys skip the journal re-read their resolution would otherwise
    /// require: the caller's new value and the cached next key feed op generation directly, and
    /// updates also skip the index probe) and walking the floor with `policy` over the candidates
    /// `source` supplies under the [`Candidates`] contract.
    pub(crate) async fn walk_floor_and_merkleize<T: Candidates<F>, P>(
        self,
        staged_updates: StagedUpdates<F, update::Ordered<K, V>>,
        source: T,
        policy: &mut P,
    ) -> MerkleizeResult<F, H::Digest, update::Ordered<K, V>, S>
    where
        P: Policy<F, K, V::Value>,
    {
        let Self {
            db,
            mut mutations,
            metadata,
            merkleizer: m,
            prefetched,
        } = self;

        // Resolve existing keys. Staged records already resolved their exact locations, so those
        // need no read. Other locations in their buckets still hold collision siblings.
        let mut locations = m.gather_existing_locations(&mutations, db);
        if !staged_updates.is_empty() {
            let mut staged_at = 0;
            locations.retain(|loc| {
                !contains_staged::<F, update::Ordered<K, V>>(&staged_updates, &mut staged_at, loc)
            });
        }

        // Classify mutations into deleted, created, updated, collecting the successor and
        // predecessor candidates the link rewrites consult once they are sorted below. Each read
        // location and staged record contributes at most one successor candidate. A staged record
        // also yields at most one update, while a read location may hold a collision sibling.
        let mut neighbors: Neighbors<K, (Cow<'_, V::Value>, Location<F>)> = Neighbors::new();
        neighbors
            .next
            .reserve(locations.len() + staged_updates.len());
        let mut deleted: Vec<(K, Location<F>)> = Vec::new();
        let mut updated: Vec<(K, V::Value, Location<F>)> = Vec::with_capacity(staged_updates.len());
        for (update, old_loc) in m.read_live(&locations, &db.log).await? {
            let update::Ordered {
                key,
                value,
                next_key,
            } = update;
            neighbors.next.push(next_key);
            match mutations.remove(&key) {
                // Index collision: this operation's key does not match the mutation key (the
                // index uses a compressed translated key that can collide). The mutation will be
                // handled as a create below, which this key may precede.
                None => neighbors
                    .prev
                    .push((key, Some((Cow::Owned(value), old_loc)))),
                Some(Some(new_value)) => updated.push((key, new_value, old_loc)),
                Some(None) => deleted.push((key, old_loc)),
            }
        }

        // Keep creates in key order for candidate lookups and operation emission,
        // including keys re-created after an ancestor deleted them.
        let mut created: Vec<(K, V::Value, Option<Location<F>>)> =
            Vec::with_capacity(mutations.len());
        for (key, value, base_old_loc) in m.resolve_creates(mutations) {
            neighbors.next.push(key.clone());
            created.push((key, value, base_old_loc));
        }

        // Look up prev_translated_key for created/deleted keys, including staged deletes. The
        // bucket before a key usually holds one location.
        let mut prev_locations = Vec::with_capacity(deleted.len() + created.len());
        for key in deleted
            .iter()
            .map(|(k, _)| k)
            .chain(created.iter().map(|(k, _, _)| k))
            .chain(
                staged_updates
                    .iter()
                    .filter(|(.., value)| value.is_none())
                    .map(|(key, ..)| key),
            )
        {
            let Some((iter, _)) = db.index.prev_translated_key(key.as_ref()) else {
                continue;
            };
            prev_locations.extend(iter.copied());
        }
        prev_locations.sort();
        prev_locations.dedup();
        if !staged_updates.is_empty() {
            let mut staged_at = 0;
            prev_locations.retain(|loc| {
                !contains_staged::<F, update::Ordered<K, V>>(&staged_updates, &mut staged_at, loc)
            });
        }

        // Those updates may precede the created and deleted keys, and their successors may
        // follow the created keys.
        neighbors.prev.reserve(prev_locations.len());
        for (update, old_loc) in m.read_live(&prev_locations, &db.log).await? {
            neighbors.next.push(update.next_key);
            neighbors
                .prev
                .push((update.key, Some((Cow::Owned(update.value), old_loc))));
        }

        // Merge staged-resolved records. They skip the journal re-read, and updates also skip the
        // index probe. Each record's cached successor feeds the successor candidates as the skipped
        // read would have. The cached successor is the key's successor at the parent's tip, because
        // a create or delete next to the key rewrites the key's update in the batch that makes it.
        //
        // An ancestor-resolved record's superseded base is re-resolved through the reachable
        // ancestors' diffs when its operation is emitted below. If none of them holds the key, its
        // resolving ancestor is applied and unreachable, and the resolved location is the key's
        // database location.
        for (key, sloc, old_next, value) in staged_updates {
            let loc = sloc.loc();
            neighbors.next.push(old_next);
            if let Some(value) = value {
                updated.push((key, value, loc));
            } else {
                deleted.push((key, loc));
            }
        }
        db.strategy().sort_by(&mut deleted, |a, b| a.0.cmp(&b.0));
        db.strategy().sort_by(&mut updated, |a, b| a.0.cmp(&b.0));

        // Add the ancestors' active updates of keys this batch leaves alone: they may precede or
        // follow this batch's mutations but are invisible to the base-DB-only
        // `prev_translated_key` lookup above. Existing-key updates preserve membership, so their
        // resolved successors suffice and no predecessor is rewritten.
        //
        // Each diff is key-sorted, as are `updated`/`created`/`deleted`, so the held check
        // advances three cursors in a sorted merge instead of three binary searches per key.
        let changes_membership = !created.is_empty() || !deleted.is_empty();
        if changes_membership {
            // List each key this batch updates as a possible predecessor, without the value and
            // location a rewrite needs: the update emitted below already names the key's new
            // successor. Pushed after the candidates read above, it is the one kept for its key.
            // A created key is not listed, having no earlier operation to rewrite, and a deleted
            // key is never a predecessor.
            neighbors
                .prev
                .extend(updated.iter().map(|(key, ..)| (key.clone(), None)));

            let mut shadow = Shadow::new(m.ancestors.iter().map(|a| a.diff.as_slice()));
            for batch in &m.ancestors {
                let (mut ui, mut ci, mut di) = (0, 0, 0);
                for (key, loc) in shadow.updates(&batch.diff) {
                    if sorted_contains_by(&updated, &mut ui, key, |(k, ..)| k)
                        || sorted_contains_by(&created, &mut ci, key, |(k, ..)| k)
                        || sorted_contains_by(&deleted, &mut di, key, |(k, _)| k)
                    {
                        continue;
                    }
                    let data = batch.update_at(loc);
                    neighbors.next.push(data.key.clone());
                    neighbors.next.push(data.next_key.clone());
                    neighbors
                        .prev
                        .push((data.key.clone(), Some((Cow::Borrowed(&data.value), loc))));
                }
            }
        }

        // Resolved operations can still reference keys deleted by this batch. Only membership
        // changes consult the predecessor candidates.
        let is_deleted = |key: &K| deleted.binary_search_by(|(k, _)| k.cmp(key)).is_ok();
        neighbors.finish_next(db.strategy(), is_deleted);
        if changes_membership {
            neighbors.finish_prev(db.strategy(), is_deleted);
        }

        // Generate operations.
        let mut walked = m.walked(deleted.len() + updated.len() + created.len());

        // Process deletes.
        let mut ancestors = DiffCursors::new(m.ancestors.iter().map(|a| a.diff.as_slice()));
        for (key, old_loc) in deleted {
            let base_old_loc = ancestors
                .resolve(&key)
                .map_or(Some(old_loc), DiffEntry::base_old_loc);
            walked.push_delete(key, base_old_loc);
        }
        let deleted_range = 0..walked.diff.len();

        // Process updates of existing keys.
        let mut ancestors = DiffCursors::new(m.ancestors.iter().map(|a| a.diff.as_slice()));
        let mut next_idx = 0;
        for (key, value, old_loc) in updated {
            let next_key = find_next_key_ascending(&key, &neighbors.next, &mut next_idx);
            let base_old_loc = ancestors
                .resolve(&key)
                .map_or(Some(old_loc), DiffEntry::base_old_loc);
            walked.push_update(
                update::Ordered {
                    key,
                    value,
                    next_key,
                },
                base_old_loc,
            );
        }

        // Process creates.
        let created_range = walked.diff.len()..walked.diff.len() + created.len();
        let mut next_idx = 0;
        for (key, value, base_old_loc) in created {
            let next_key = find_next_key_ascending(&key, &neighbors.next, &mut next_idx);
            walked.push_create(
                update::Ordered {
                    key,
                    value,
                    next_key,
                },
                base_old_loc,
            );
        }

        // Update predecessors of created and deleted keys.
        if !neighbors.prev.is_empty() {
            // The create/delete ranges stay fixed as predecessor rewrites are appended.
            for idx in created_range.chain(deleted_range) {
                // `claim` never returns a key this batch writes, as arranged where the candidates
                // are listed, so the rewrite below cannot repeat one of its operations.
                let Some((prev_key, (prev_value, prev_loc), prev_next_key)) =
                    neighbors.claim(&walked.diff[idx].0)
                else {
                    continue;
                };
                let prev_value = prev_value.into_owned();

                // Preserve the ordered links across creates and deletes by rewriting the
                // predecessor with its existing value and its successor in the final key set.
                let prev_base_old_loc = resolve_in_ancestors(&m.ancestors, prev_key)
                    .map_or(Some(prev_loc), DiffEntry::base_old_loc);
                walked.push_update(
                    update::Ordered {
                        key: prev_key.clone(),
                        value: prev_value,
                        next_key: prev_next_key,
                    },
                    prev_base_old_loc,
                );
            }
        }

        // Release the candidate keys and values before the remaining phases run.
        drop(neighbors);

        // Database locations superseded by this batch, which the floor walk sorts itself. The walk
        // appends one location.
        let mut superseded_locs = Vec::with_capacity(walked.diff.len() + 1);
        superseded_locs.extend(
            walked
                .diff
                .iter()
                .filter_map(|(_, entry)| entry.base_old_loc()),
        );

        // Remaining phases: floor walk, its decisions and link repairs, Commit, journal, diff
        // merge.
        let (floor, decided) = m
            .walk(&mut walked, superseded_locs, policy, prefetched, source, db)
            .await?;
        let decided = m.repair_links(&walked, decided, db).await?;
        walked.ops.reserve(decided.len() + 1);
        walked.floor_diff.reserve(decided.len());
        for decided in decided {
            m.emit(&mut walked, decided);
        }
        m.finish(walked, floor, metadata, db).await
    }
}

/// Where an evicted key's possible predecessor holds its value: a committed update read for the
/// repair, an update in memory in this batch or an ancestor, or a decision the walk collected.
enum Prev<F: Family, V> {
    Committed(V, Location<F>),
    Memory(Location<F>),
    Decided(usize),
}

impl<F: Family, K, V, H, S: Strategy> Merkleizer<F, H, update::Ordered<K, V>, S>
where
    K: Key,
    V: ValueEncoding,
    H: Hasher,
    Operation<F, update::Ordered<K, V>>: Codec,
{
    /// Extend the walk's `decided` updates with the rewrite of each evicted key's predecessor, so
    /// that its link passes the key.
    ///
    /// An evicted key's predecessor in the final key set is the largest remaining key below it,
    /// wrapping to the largest key. It lies among the active updates that may precede the evicted
    /// keys: the database's updates in their translated-key buckets and the buckets before those
    /// (stale ones excluded, as during write resolution), this batch's writes, the reachable
    /// ancestors' updates, and the updates the walk kept or replaced. Each evicted key's
    /// successor is in its cached link, so the predecessor's new successor is the first remaining
    /// key after it among those.
    ///
    /// A kept or replaced predecessor's rewrite folds into its decision. Every other predecessor
    /// is decided once as a kept update with its new link, in key order after the walk's
    /// decisions.
    #[allow(clippy::type_complexity)]
    async fn repair_links<E, C, I, const N: usize>(
        &self,
        walked: &Walked<F, update::Ordered<K, V>>,
        mut decided: Vec<Decided<F, update::Ordered<K, V>>>,
        db: Compatible<'_, Db<F, E, C, I, H, update::Ordered<K, V>, S, N>>,
    ) -> Result<Vec<Decided<F, update::Ordered<K, V>>>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, update::Ordered<K, V>>>,
        I: OrderedIndex<Value = Location<F>>,
    {
        // The evicted keys and their remaining successors. No successor remains when the walk
        // evicted nothing or every key, and neither needs a link.
        let mut evicted: Vec<K> = Vec::new();
        let mut neighbors: Neighbors<K, Prev<F, V::Value>> = Neighbors::new();
        for decided in &decided {
            if decided.value.is_none() {
                evicted.push(decided.key.clone());
                neighbors.next.push(decided.cached.clone());
            }
        }
        evicted.sort();
        let is_evicted = |key: &K| evicted.binary_search(key).is_ok();
        neighbors.finish_next(db.strategy(), is_evicted);
        if neighbors.next.is_empty() {
            return Ok(decided);
        }

        // Committed updates in each evicted key's bucket and the previous bucket, for keys this
        // batch leaves alone.
        let mut locations = Vec::new();
        for key in &evicted {
            locations.extend(db.index.get(key.as_ref()).copied());
            if let Some((bucket, _)) = db.index.prev_translated_key(key.as_ref()) {
                locations.extend(bucket.copied());
            }
        }
        locations.sort_unstable();
        locations.dedup();
        for (update, loc) in self.read_live(&locations, &db.log).await? {
            if lookup_sorted(&walked.diff, &update.key).is_none() {
                neighbors
                    .prev
                    .push((update.key, Some(Prev::Committed(update.value, loc))));
            }
        }

        // This batch's writes.
        for (key, entry) in &walked.diff {
            if let Some(loc) = entry.loc() {
                neighbors.prev.push((key.clone(), Some(Prev::Memory(loc))));
            }
        }

        // Reachable ancestors' updates of keys this batch leaves alone. Each diff is key-sorted, as
        // is this batch's, so one cursor per diff skips the keys this batch holds.
        let mut shadow = Shadow::new(self.ancestors.iter().map(|a| a.diff.as_slice()));
        for batch in &self.ancestors {
            let mut at = 0;
            for (key, loc) in shadow.updates(&batch.diff) {
                if !sorted_contains_by(&walked.diff, &mut at, key, |(held, _)| held) {
                    neighbors.prev.push((key.clone(), Some(Prev::Memory(loc))));
                }
            }
        }

        // The updates the walk kept or replaced come last so they win the deduplication
        // below, which keeps the last push per key.
        for (idx, decided) in decided.iter().enumerate() {
            if decided.value.is_some() {
                neighbors
                    .prev
                    .push((decided.key.clone(), Some(Prev::Decided(idx))));
            }
        }
        neighbors.finish_prev(db.strategy(), is_evicted);

        // Rewrite each evicted key's predecessor once. An undecided predecessor is an active
        // update the walk left in place, so its rewrite joins the decisions as a kept update
        // with its new link. Classifying it now reads the same state as classifying it after
        // the walk's decisions emit, since emitting a decision changes only the decided key's
        // own entry.
        let walked_decisions = decided.len();
        for key in &evicted {
            let Some((prev_key, source, next_key)) = neighbors.claim(key) else {
                continue;
            };
            let (value, loc) = match source {
                Prev::Decided(idx) => {
                    decided[idx].cached = next_key;
                    continue;
                }
                Prev::Committed(value, loc) => (value, loc),
                Prev::Memory(loc) => match self.peek_uncommitted(loc, &walked.ops) {
                    Operation::Update(update) => (update.value.clone(), loc),
                    _ => unreachable!("active operations are updates"),
                },
            };
            let mv = self
                .classify(&walked.diff, &[], loc, prev_key)
                .expect("rewritten predecessor is active");
            decided.push(Decided {
                key: prev_key.clone(),
                cached: next_key,
                mv,
                value: Some(value),
            });
        }
        decided[walked_decisions..].sort_by(|a, b| a.key.cmp(&b.key));
        Ok(decided)
    }
}

impl<F, K, V, D, S> MerkleizedBatch<F, D, update::Ordered<K, V>, S>
where
    F: Family,
    K: Key,
    V: ValueEncoding,
    D: Digest,
    S: Strategy,
    Operation<F, update::Ordered<K, V>>: Codec,
{
    /// Returns the smallest active key strictly greater than `key` in this batch's view.
    ///
    /// Includes this batch's changes and its ancestors' changes. The query key need not be
    /// active. Returns `None` if there is no greater key, without wrapping.
    ///
    /// # Errors
    ///
    /// Returns [`crate::qmdb::Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get_next_key<E, C, I, H, const N: usize>(
        &self,
        key: &K,
        db: &Db<F, E, C, I, H, update::Ordered<K, V>, S, N>,
    ) -> Result<Option<K>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, update::Ordered<K, V>>>,
        I: OrderedIndex<Value = Location<F>>,
        H: Hasher<Digest = D>,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        if self.total_active_keys == 0 {
            return Ok(None);
        }
        if let Some(next) = self.find_cyclic_neighbor::<true>(key, db.bounds().end) {
            return Ok((next > key).then(|| next.clone()));
        }
        db.get_next_key(key).await
    }

    /// Returns the largest active key strictly less than `key` in this batch's view.
    ///
    /// Includes this batch's changes and its ancestors' changes. The query key need not be
    /// active. Returns `None` if there is no smaller key, without wrapping.
    ///
    /// # Errors
    ///
    /// Returns [`crate::qmdb::Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get_prev_key<E, C, I, H, const N: usize>(
        &self,
        key: &K,
        db: &Db<F, E, C, I, H, update::Ordered<K, V>, S, N>,
    ) -> Result<Option<K>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, update::Ordered<K, V>>>,
        I: OrderedIndex<Value = Location<F>>,
        H: Hasher<Digest = D>,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        if self.total_active_keys == 0 {
            return Ok(None);
        }
        if let Some(prev) = self.find_cyclic_neighbor::<false>(key, db.bounds().end) {
            return Ok((prev < key).then(|| prev.clone()));
        }
        db.get_prev_key(key).await
    }

    /// Find a cyclic neighbor in the diffs `read_diffs` yields, if one owns the query's span.
    fn find_cyclic_neighbor<const NEXT: bool>(&self, key: &K, db_size: Location<F>) -> Option<&K> {
        // Diffs and their operation chunks are both visited newest first, so one cursor over the
        // chunks serves every diff.
        let mut chunks = self.chunks();
        let find = |diff: &DiffSlice<K, F>| {
            let end = diff.partition_point(|(candidate, _)| {
                if NEXT {
                    candidate <= key
                } else {
                    candidate < key
                }
            });

            // Search below the query first, wrapping only when that side has no active entry.
            // An earlier key cannot own the span past a later active key in this layer.
            let loc = diff[..end]
                .iter()
                .rev()
                .chain(diff[end..].iter().rev())
                .find_map(|(_, entry)| entry.loc())?;

            // Each diff's locations fall in its own chunk. A diff with no active entry returns
            // before advancing the cursor, so skip ahead to the chunk holding this location.
            let (base, items) = chunks
                .find(|(base, _)| *loc >= *base)
                .expect("retained diff must have retained operations");
            let Operation::Update(data) = &items[(*loc - base) as usize] else {
                unreachable!("an active diff entry must reference an update");
            };

            // Successor queries use [start, end). Predecessor queries use (start, end].
            // Match the cyclic owner before the public methods suppress linear wraparound.
            let bounds = if NEXT {
                (Included(&data.key), Excluded(&data.next_key))
            } else {
                (Excluded(&data.key), Included(&data.next_key))
            };
            contains_cyclic(bounds, key).then_some(if NEXT { &data.next_key } else { &data.key })
        };

        // Membership changes emit affected predecessors and created keys, so the newest
        // matching layer owns the query's span in the final batch view.
        self.read_diffs(db_size).find_map(find)
    }
}

impl<F: Family, D: Digest, U: update::Update, S: Strategy> MerkleizedBatch<F, D, U, S> {
    /// Yield this batch's diff, then the ancestor diffs a read consults before a compatible
    /// database at `db_size` operations: each reachable or unapplied ancestor's, newest first.
    ///
    /// The walk ends at the first ancestor that is both unreachable and applied. The database
    /// holds that ancestor's writes and every older layer's, and an older retained diff could
    /// return a value the database has since overwritten.
    ///
    /// A reachable applied ancestor stays in the walk so that a staged read records its diff entry
    /// rather than a database location. The merkleizer's effective boundary lies below every
    /// reachable ancestor, so only the entry carries the key's location at the recorded boundary,
    /// and applying the child at that boundary needs it (see [`StagedLoc`]). The batch keeps every
    /// retained diff, because a bounded initialization can make those layers unapplied again.
    fn read_diffs(&self, db_size: Location<F>) -> impl Iterator<Item = &DiffSlice<U::Key, F>> {
        let mut reachable = iter::once_with(|| self.ancestors()).flatten();
        iter::once(self.diff.as_slice()).chain(
            self.ancestor_diffs
                .iter()
                .zip(&self.bounds.ancestors)
                .take_while(move |(_, state)| reachable.next().is_some() || state.size > db_size)
                .map(|(diff, _)| diff.as_slice()),
        )
    }

    /// Return the speculative root.
    pub const fn root(&self) -> D {
        self.bounds.tip.root
    }

    /// Return the [`Bounds`] of the batch.
    pub const fn bounds(&self) -> &Bounds<F, D> {
        &self.bounds
    }

    /// Return the operations this batch appends to the log and the location of the first.
    ///
    /// Includes the floor walk's operations and the trailing commit.
    pub fn operations(&self) -> (Location<F>, Arc<Vec<Operation<F, U>>>) {
        (
            self.bounds.base.size,
            Arc::clone(self.journal_batch.items()),
        )
    }

    /// The retained operation chunks newest first, each with the location of its first
    /// operation: this batch's own operations, then each retained ancestor's.
    fn chunks(&self) -> impl Iterator<Item = (u64, &[Operation<F, U>])> {
        let mut base = *self.bounds.tip.size;
        iter::once(self.journal_batch.items())
            .chain(self.journal_batch.ancestor_items.iter().rev())
            .map(move |items| {
                base -= Widen::widen(items.len());
                (base, items.as_slice())
            })
    }

    /// The update at `loc`, the location of an active entry in a diff that
    /// [`read_diffs`](Self::read_diffs) yields.
    ///
    /// The batch retains the operations of every ancestor whose diff it retains, so the update
    /// stays readable after its ancestor batch is dropped.
    fn update_at(&self, loc: Location<F>) -> &U {
        let (base, items) = self
            .chunks()
            .find(|(base, _)| *loc >= *base)
            .expect("retained diff must have retained operations");
        let Operation::Update(update) = &items[(*loc - base) as usize] else {
            unreachable!("an active diff entry must reference an update");
        };
        update
    }

    /// Iterate over reachable ancestor batches (parent first, then grandparent, etc.). Stops at
    /// the first dropped ancestor.
    pub(crate) fn ancestors(&self) -> impl Iterator<Item = Arc<Self>> + use<F, D, U, S> {
        chain::ancestors(self.parent.as_ref(), |batch| batch.parent.as_ref())
    }

    /// The [`Commitment`] this batch commits to.
    pub(crate) const fn commitment(&self) -> Commitment<F, D> {
        self.bounds.tip
    }
}

impl<F: Family, D: Digest, U: update::Update, S: Strategy> MerkleizedBatch<F, D, U, S>
where
    Operation<F, U>: Codec,
{
    /// Create a new speculative batch of operations with this batch as its parent.
    ///
    /// Every unapplied ancestor in the chain must be held until the child (or any descendant) is
    /// merkleized. Otherwise, `merkleize` returns [`crate::qmdb::Error::StaleBatch`].
    ///
    /// A child can be created from a stale parent. While the database is at none of the chain's
    /// states, the child's reads return [`crate::qmdb::Error::StaleRead`], and merkleizing it
    /// returns [`crate::qmdb::Error::StaleBatch`].
    #[tracing::instrument(
        name = "qmdb.any.batch.new.from_batch",
        level = "debug",
        skip_all,
        fields(
            base_size = *self.bounds.base.size,
            total_size = *self.bounds.tip.size,
            ancestor_batches = self.ancestor_diffs.len() as u64,
        ),
    )]
    pub fn new_batch<H>(self: &Arc<Self>) -> UnmerkleizedBatch<F, H, U, S>
    where
        H: Hasher<Digest = D>,
    {
        UnmerkleizedBatch {
            journal_batch: self.journal_batch.new_batch::<H>(),
            mutations: BTreeMap::new(),
            metadata: None,
            base: Base::Child(Arc::clone(self)),
        }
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
    /// Returns [`crate::qmdb::Error::StaleRead`] if `db` is not at a state of this batch's chain,
    /// [`crate::merkle::Error::ElementPruned`] if a required node has been pruned, and
    /// [`crate::merkle::Error::Empty`] if the batch has no operations (such as a batch from
    /// [`Db::to_batch`]).
    pub fn proof<E, C, I, H, const N: usize>(
        &self,
        db: &Db<F, E, C, I, H, U, S, N>,
    ) -> Result<Proof<F, D>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>>,
        H: Hasher<Digest = D>,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        let inactive_peaks = F::inactive_peaks(self.bounds.tip.size, self.bounds.inactivity_floor);
        db.log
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
    /// Returns [`crate::qmdb::Error::StaleRead`] if `db` is not at a state of this batch's chain,
    /// and [`crate::merkle::Error::ElementPruned`] if a required node has been pruned.
    pub fn pinned_nodes<E, C, I, H, const N: usize>(
        &self,
        db: &Db<F, E, C, I, H, U, S, N>,
    ) -> Result<Vec<D>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>>,
        H: Hasher<Digest = D>,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        db.log
            .speculative_pinned_nodes(&self.journal_batch)
            .map_err(Into::into)
    }

    /// Read through: local diff -> ancestor diffs -> database.
    ///
    /// # Errors
    ///
    /// Returns [`crate::qmdb::Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get<E, C, I, H, const N: usize>(
        &self,
        key: &U::Key,
        db: &Db<F, E, C, I, H, U, S, N>,
    ) -> Result<Option<U::Value>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
        H: Hasher<Digest = D>,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        for diff in self.read_diffs(db.bounds().end) {
            if let Some(entry) = lookup_sorted(diff, key) {
                return Ok(entry.loc().map(|loc| self.update_at(loc).value().clone()));
            }
        }
        db.get(key).await
    }

    /// Batch read multiple keys.
    ///
    /// Returns results in the same order as the input keys.
    ///
    /// # Errors
    ///
    /// Returns [`crate::qmdb::Error::StaleRead`] if `db` is not at a state of this batch's chain.
    pub async fn get_many<E, C, I, H, const N: usize>(
        &self,
        keys: &[impl Borrow<U::Key> + Sync],
        db: &Db<F, E, C, I, H, U, S, N>,
    ) -> Result<Vec<Option<U::Value>>, crate::qmdb::Error<F>>
    where
        E: Context,
        C: Contiguous<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
        H: Hasher<Digest = D>,
    {
        let db = self.bounds.compatible(db, db.commitment())?;
        if keys.is_empty() {
            return Ok(Vec::new());
        }

        let diffs: Vec<_> = self.read_diffs(db.bounds().end).skip(1).collect();
        let value_at = |loc| self.update_at(loc).value().clone();
        let (mut results, unresolved) = resolve_reads(
            keys,
            |key| lookup_sorted(self.diff.as_slice(), key).map(|entry| entry.loc().map(value_at)),
            &diffs,
            db.strategy(),
            |_, loc, _| value_at(loc),
        );

        if !unresolved.is_empty() {
            let db_results = db.get_many(&unresolved).await?;
            for (pending, value) in unresolved.into_iter().zip(db_results) {
                results[pending.slot] = value;
            }
        }

        Ok(results)
    }
}

impl<F, E, C, I, H, U, const N: usize, S> Db<F, E, C, I, H, U, S, N>
where
    F: Family,
    E: Context,
    C: Contiguous<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: update::Update,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// Create a new speculative batch of operations with this database as its parent.
    #[tracing::instrument(
        name = "qmdb.any.batch.new.from_db",
        level = "debug",
        skip_all,
        fields(
            base_size = *self.log.size(),
            inactivity_floor = *self.inactivity_floor_loc,
            active_keys = self.active_keys as u64,
        ),
    )]
    pub fn new_batch(&self) -> UnmerkleizedBatch<F, H, U, S> {
        UnmerkleizedBatch {
            journal_batch: self.log.new_batch(),
            mutations: BTreeMap::new(),
            metadata: None,
            base: Base::Db {
                state: self.commitment(),
                inactivity_floor_loc: self.inactivity_floor_loc,
                active_keys: self.active_keys,
            },
        }
    }

    /// Create an initial [`MerkleizedBatch`] from the DB's current state.
    ///
    /// This is the starting point for building owned batch chains.
    #[tracing::instrument(
        name = "qmdb.any.db.to_batch",
        level = "info",
        skip_all,
        fields(
            db_size = *self.log.size(),
            inactivity_floor = *self.inactivity_floor_loc,
            active_keys = self.active_keys as u64,
        ),
    )]
    pub fn to_batch(&self) -> Arc<MerkleizedBatch<F, H::Digest, U, S>> {
        Arc::new(MerkleizedBatch {
            journal_batch: self.log.to_merkleized_batch(),
            diff: Arc::new(Vec::new()),
            parent: None,
            total_active_keys: self.active_keys,
            ancestor_diffs: Vec::new(),
            ancestor_base_locs: Vec::new(),
            bounds: chain::Bounds::from_db(self.commitment(), self.inactivity_floor_loc),
        })
    }
}

impl<F: Family, D: Digest, U: update::Update, S: Strategy> crate::qmdb::sync::MerkleizedBatch
    for MerkleizedBatch<F, D, U, S>
where
    Operation<F, U>: Codec,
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        mmr,
        qmdb::{
            ProofExt as _,
            any::{
                BITMAP_CHUNK_BYTES,
                ordered::fixed::Db as OrderedFixedDb,
                test::{
                    Choice, Inspect as _, Script, assert_links, assert_same, colliding_digest,
                    fixed_db_config,
                },
                traits::{DbAny, MerkleizedBatch as _, UnmerkleizedBatch as _},
                unordered::fixed::Db as UnorderedFixedDb,
            },
            current,
            floor::{Bounded, Decision, Entry, Hold, Limits, Policy, Proportional},
            value::FixedEncoding,
        },
        translator::OneCap,
    };
    use commonware_codec::{Buf, FixedSize, Read, Write};
    use commonware_cryptography::{Sha256, sha256};
    use commonware_parallel::{
        Sequential,
        mocks::{Explorer, explore},
    };
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{bitmap::Readable as _, test_rng};
    use rand::RngExt as _;
    use std::{
        cell::Cell,
        fmt::Debug,
        sync::atomic::{AtomicUsize, Ordering as AtomicOrdering},
    };

    type AnyUnorderedOf<V> = UnorderedFixedDb<
        mmr::Family,
        deterministic::Context,
        sha256::Digest,
        V,
        Sha256,
        OneCap,
        Sequential,
    >;
    type AnyOrderedOf<V> = OrderedFixedDb<
        mmr::Family,
        deterministic::Context,
        sha256::Digest,
        V,
        Sha256,
        OneCap,
        Sequential,
    >;
    type CurrentUnorderedOf<V> = current::unordered::fixed::Db<
        mmr::Family,
        deterministic::Context,
        sha256::Digest,
        V,
        Sha256,
        OneCap,
        32,
        Sequential,
    >;
    type CurrentOrderedOf<V> = current::ordered::fixed::Db<
        mmr::Family,
        deterministic::Context,
        sha256::Digest,
        V,
        Sha256,
        OneCap,
        32,
        Sequential,
    >;
    type AnyUnordered = AnyUnorderedOf<sha256::Digest>;
    type AnyOrdered = AnyOrderedOf<sha256::Digest>;
    type CurrentUnordered = CurrentUnorderedOf<sha256::Digest>;
    type CurrentOrdered = CurrentOrderedOf<sha256::Digest>;

    /// A tagged value that counts the clones of its original. A decoded value starts a new
    /// count.
    pub(crate) struct CountedValue(pub(crate) u8, Arc<AtomicUsize>);

    impl CountedValue {
        pub(crate) fn new(tag: u8) -> Self {
            Self(tag, Arc::new(AtomicUsize::new(0)))
        }

        pub(crate) fn clones(&self) -> usize {
            self.1.load(AtomicOrdering::Relaxed)
        }
    }

    impl Clone for CountedValue {
        fn clone(&self) -> Self {
            self.1.fetch_add(1, AtomicOrdering::Relaxed);
            Self(self.0, self.1.clone())
        }
    }

    impl FixedSize for CountedValue {
        const SIZE: usize = 1;
    }

    impl Write for CountedValue {
        fn write(&self, buf: &mut impl bytes::BufMut) {
            self.0.write(buf);
        }
    }

    impl Read for CountedValue {
        type Cfg = ();

        fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, commonware_codec::Error> {
            Ok(Self::new(u8::read_cfg(buf, &())?))
        }
    }

    /// Keeps every update and records each decided key with its value's clone count at the
    /// decision.
    struct Probe {
        decided: Vec<(sha256::Digest, usize)>,
    }

    impl Policy<mmr::Family, sha256::Digest, CountedValue> for Probe {
        fn evicts(&self) -> bool {
            true
        }

        fn limits(&self, _: usize) -> Limits {
            Limits {
                entries: usize::MAX,
                skips: u64::MAX,
            }
        }

        fn decide<'a>(
            &mut self,
            entry: Entry<'a, mmr::Family, sha256::Digest, CountedValue>,
        ) -> Decision<'a, CountedValue> {
            self.decided.push((*entry.key(), entry.value().clones()));
            entry.keep()
        }
    }

    /// A walk over an unapplied ancestor's operations clones only the active update it decides,
    /// once, at the decision.
    #[test]
    fn policy_clones_only_decided_ancestor_update() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("policy-clones");
            let db = AnyUnorderedOf::<CountedValue>::init(context, config, None)
                .await
                .unwrap();
            let first = sha256::Digest::from([0; 32]);
            let second = sha256::Digest::from([1; 32]);
            let (first_value, second_value) = (CountedValue::new(0), CountedValue::new(1));
            let counts = [first_value.1.clone(), second_value.1.clone()];

            // An unapplied parent writes both keys and holds the floor. Merkleizing moves each
            // written value into its update operation, so nothing is cloned.
            let parent = db
                .new_batch()
                .write(first, Some(first_value))
                .write(second, Some(second_value))
                .with_metadata(Some(CountedValue::new(2)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            for count in &counts {
                assert_eq!(count.swap(0, AtomicOrdering::Relaxed), 0);
            }

            // The child deletes the first key, so only the second key's update is active.
            // Resolving the delete reads the first key's operation from the parent once, and the
            // walk clones the second key's update once, when the policy decides it.
            let mut policy = Probe {
                decided: Vec::new(),
            };
            let child = parent
                .new_batch::<Sha256>()
                .write(first, None)
                .merkleize_with(&db, &mut policy)
                .await
                .unwrap();
            assert_eq!(policy.decided, [(second, 1)]);
            let clones = counts.map(|count| count.load(AtomicOrdering::Relaxed));
            assert_eq!(clones, [1, 1]);

            // The walk passes the parent's commit and the child's delete to the tip after the
            // writes.
            assert_eq!(
                child.bounds().inactivity_floor,
                parent.bounds().tip.size + 1
            );
            drop((child, parent));
            db.destroy().await.unwrap();
        });
    }

    /// Evicts every update it reaches. Records each eviction's location, key, and value with the
    /// value's clone count before and after the eviction.
    #[derive(Default)]
    pub(crate) struct Evict {
        pub(crate) evicted: Vec<(
            Location<mmr::Family>,
            sha256::Digest,
            CountedValue,
            usize,
            usize,
        )>,
    }

    impl Policy<mmr::Family, sha256::Digest, CountedValue> for Evict {
        fn evicts(&self) -> bool {
            true
        }

        fn limits(&self, _: usize) -> Limits {
            Limits {
                entries: usize::MAX,
                skips: u64::MAX,
            }
        }

        fn decide<'a>(
            &mut self,
            entry: Entry<'a, mmr::Family, sha256::Digest, CountedValue>,
        ) -> Decision<'a, CountedValue> {
            let location = entry.location();
            let key = *entry.key();
            let before = entry.value().clones();
            let (decision, value) = entry.evict();
            let after = value.clones();
            self.evicted.push((location, key, value, before, after));
            decision
        }
    }

    /// A policy that evicts committed, unapplied-parent, colliding-key, and the batch's own updates
    /// owns each evicted value and receives them in location order. A committed value arrives
    /// unshared, and a parent value and the batch's own value each carry only the walk's clone.
    /// The evicted keys read `None` once the batch applies.
    async fn policy_evicts_owned<D>(db: D, child: fn(&D::Merkleized) -> D::Batch)
    where
        D: DbAny<Family = mmr::Family, Key = sha256::Digest, Value = CountedValue>,
    {
        let colliding = |i| colliding_digest(0xAA, i);
        let other = colliding_digest(0xBB, 0);

        // Commit three keys in one translated-key bucket and one other key with a held floor.
        let seed = [colliding(0), colliding(1), colliding(2), other]
            .into_iter()
            .zip(0u8..)
            .fold(db.new_batch(), |batch, (key, tag)| {
                batch.write(key, Some(CountedValue::new(tag)))
            })
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap();
        let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();
        let size = db.bounds().end;

        // An unapplied parent rewrites a colliding key and the other key with a held floor.
        let pending = [
            (colliding(2), CountedValue::new(12)),
            (other, CountedValue::new(13)),
        ];
        let counts: Vec<_> = pending.iter().map(|(_, value)| value.1.clone()).collect();
        let parent = pending
            .into_iter()
            .fold(db.new_batch(), |batch, (key, value)| {
                batch.write(key, Some(value))
            })
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap();

        // Merkleizing the parent cloned none of its values.
        for count in &counts {
            assert_eq!(count.load(AtomicOrdering::Relaxed), 0);
        }

        // The child rewrites the first colliding key, and the policy evicts every active update,
        // the rewrite among them.
        let written = CountedValue::new(20);
        let written_count = written.1.clone();
        let mut policy = Evict::default();
        let merkleized = child(&parent)
            .write(colliding(0), Some(written))
            .merkleize_with(&db, &mut policy)
            .await
            .unwrap();

        // Merkleize clones each `pending` value and the written value only for the walk's read.
        for count in &counts {
            assert_eq!(count.load(AtomicOrdering::Relaxed), 1);
        }
        assert_eq!(written_count.load(AtomicOrdering::Relaxed), 1);

        // Evictions arrive in location order with the committed update first. Evicting clones
        // nothing.
        assert!(policy.evicted.is_sorted_by(|a, b| a.0 < b.0));
        let mut evicted: Vec<_> = policy
            .evicted
            .iter()
            .map(|(loc, key, value, before, after)| (*loc >= size, *key, value.0, *before, *after))
            .collect();
        evicted[1..].sort();
        assert_eq!(
            evicted,
            [
                (false, colliding(1), 1, 0, 0),
                (true, colliding(0), 20, 1, 1),
                (true, colliding(2), 12, 1, 1),
                (true, other, 13, 1, 1),
            ]
        );

        // Applying the batch deletes every key and moves the floor to the commit.
        let applied_start = db.bounds().end;
        let db = db.apply_batch(merkleized).await.unwrap();
        let range = applied_start..db.bounds().end;
        drop(parent);
        for (_, key, ..) in &policy.evicted {
            assert!(db.get(key).await.unwrap().is_none());
        }
        assert_eq!(db.inactivity_floor() + 1, range.end);
        db.destroy().await.unwrap();
    }

    /// [`policy_evicts_owned`] on unordered and ordered Any and Current databases.
    #[test]
    fn policy_evicts_owned_every_variant() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("evict-any-unordered");
            let db =
                AnyUnorderedOf::<CountedValue>::init(context.child("any_unordered"), config, None)
                    .await
                    .unwrap();
            policy_evicts_owned(db, |batch| batch.new_batch::<Sha256>()).await;
            let config = fixed_db_config::<OneCap>("evict-any-ordered");
            let db = AnyOrderedOf::<CountedValue>::init(context.child("any_ordered"), config, None)
                .await
                .unwrap();
            policy_evicts_owned(db, |batch| batch.new_batch::<Sha256>()).await;
            let config = current::tests::fixed_config::<OneCap>("evict-current-unordered");
            let db = CurrentUnorderedOf::<CountedValue>::init(
                context.child("current_unordered"),
                config,
                None,
            )
            .await
            .unwrap();
            policy_evicts_owned(db, |batch| batch.new_batch::<Sha256>()).await;
            let config = current::tests::fixed_config::<OneCap>("evict-current-ordered");
            let db = CurrentOrderedOf::<CountedValue>::init(
                context.child("current_ordered"),
                config,
                None,
            )
            .await
            .unwrap();
            policy_evicts_owned(db, |batch| batch.new_batch::<Sha256>()).await;
        });
    }

    /// A round below the database's size reserves at most one candidate per active key plus one for
    /// the last commit, and no more than the locations it has left to scan. Over a log of 388
    /// operations with two active keys and the floor at 0, an ordinary round that may select every
    /// candidate, the staged prefetch, and a round after the prefetch over an inactive tail each
    /// reserve at most three. A staged child of a retained parent whose walk reached the database's
    /// size has nothing left to scan and reserves nothing.
    #[test]
    fn walk_reserves_candidates_by_live_keys() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("prefetch-capacity");
            let mut db = AnyUnordered::init(context, config, None).await.unwrap();

            // Write two keys, rewrite the second in each of 128 batches, then apply 128 empty
            // batches, all with a held floor.
            let keys = [colliding_digest(0xAA, 0), colliding_digest(0xAA, 1)];
            let batch = db
                .new_batch()
                .write(keys[0], Some(keys[0]))
                .write(keys[1], Some(keys[1]))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap();
            for round in 0..256 {
                let batch = if round < 128 {
                    db.new_batch().write(keys[1], Some(keys[1]))
                } else {
                    db.new_batch()
                };
                let batch = batch.merkleize_with(&db, &mut Hold).await.unwrap();
                db = db.apply_batch(batch).await.unwrap();
            }
            assert_eq!(db.active_keys, 2);
            assert_eq!((*db.inactivity_floor(), *db.bounds().end), (0, 388));
            let last = db.bounds().end;
            let inactive = [last - 1];

            // An ordinary round selects both active updates and passes the last commit.
            let prepared = db.new_batch().prepare(&db).unwrap();
            let mut scan = db.inactivity_floor();
            let mut source = &db.bitmap;
            let round = prepared
                .merkleizer
                .read_round(&db.log, &mut scan, last, usize::MAX, &inactive, &mut source)
                .await
                .unwrap();
            assert_eq!(round.candidates.len(), 2);
            assert!(
                round.candidates.capacity() <= 3,
                "ordinary capacity {}",
                round.candidates.capacity()
            );
            drop((round, prepared));

            // The staged prefetch selects both active updates.
            let policy = Bounded {
                entries: usize::MAX,
                skips: u64::MAX,
            };
            let (staged, _) = db.new_batch().stage(&keys[..0], &db).await.unwrap();
            let (prepared, _) = staged
                .resolve_updates_prefetched(Vec::new(), Vec::new(), &db, &policy, &db.bitmap)
                .await
                .unwrap();
            let (round, scan) = prepared.prefetched.as_ref().unwrap();
            let mut scan = *scan;
            assert_eq!(round.candidates.len(), 2);
            assert!(
                round.candidates.capacity() <= 3,
                "prefetch capacity {}",
                round.candidates.capacity()
            );

            // The round after the prefetch finds only inactive locations.
            let need = usize::MAX - round.candidates.len();
            let mut source = &db.bitmap;
            let tail = prepared
                .merkleizer
                .read_round(&db.log, &mut scan, last, need, &inactive, &mut source)
                .await
                .unwrap();
            assert!(tail.candidates.is_empty());
            assert!(
                tail.candidates.capacity() <= 3,
                "tail capacity {}",
                tail.candidates.capacity()
            );
            drop((tail, prepared));

            // A retained parent moves both keys, so its child's prefetch starts at the database's
            // size.
            let parent = db
                .new_batch()
                .merkleize_with(
                    &db,
                    &mut Bounded {
                        entries: usize::MAX,
                        skips: u64::MAX,
                    },
                )
                .await
                .unwrap();
            assert_eq!(parent.bounds().inactivity_floor, last);
            let (staged, _) = parent.new_batch().stage(&keys[..0], &db).await.unwrap();
            let (prepared, _) = staged
                .resolve_updates_prefetched(Vec::new(), Vec::new(), &db, &policy, &db.bitmap)
                .await
                .unwrap();
            let (round, scan) = prepared.prefetched.as_ref().unwrap();
            assert_eq!(*scan, last);
            assert!(round.candidates.is_empty());
            assert_eq!(round.candidates.capacity(), 0, "empty prefetch capacity");
            drop((prepared, parent));
            db.destroy().await.unwrap();
        });
    }

    /// Returns one entry from its `exact`th [`Policy::limits`] call and unbounded limits from every
    /// other call. Keeps every update and counts the limits calls and the decisions.
    pub(crate) struct Growing {
        pub(crate) exact: usize,
        pub(crate) reads: Cell<usize>,
        pub(crate) decided: usize,
    }

    impl Policy<mmr::Family, sha256::Digest, sha256::Digest> for Growing {
        fn evicts(&self) -> bool {
            false
        }

        fn limits(&self, _: usize) -> Limits {
            let reads = self.reads.get() + 1;
            self.reads.set(reads);
            let entries = if reads == self.exact { 1 } else { usize::MAX };
            Limits {
                entries,
                skips: u64::MAX,
            }
        }

        fn decide<'a>(
            &mut self,
            entry: Entry<'a, mmr::Family, sha256::Digest, sha256::Digest>,
        ) -> Decision<'a, sha256::Digest> {
            self.decided += 1;
            entry.keep()
        }
    }

    /// Seed four keys with a held floor, then merkleize an empty batch with [`Growing`] and return
    /// the database and the policy.
    async fn limits_read_unstaged<D>(db: D) -> (D, Growing)
    where
        D: DbAny<Family = mmr::Family, Key = sha256::Digest, Value = sha256::Digest>,
    {
        let seed = (0..4u8)
            .map(|i| sha256::Digest::from([i; 32]))
            .fold(db.new_batch(), |batch, key| batch.write(key, Some(key)))
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap();
        let db = db.apply_batch(seed).await.unwrap();
        let mut policy = Growing {
            exact: 1,
            reads: Cell::new(0),
            decided: 0,
        };
        drop(
            db.new_batch()
                .merkleize_with(&db, &mut policy)
                .await
                .unwrap(),
        );
        (db, policy)
    }

    /// Every merkleize entry point, unstaged and staged over unordered and ordered Any and Current
    /// databases, reads its policy's limits for the exact count once before the walk and decides
    /// under them. The unordered staged entry points read them once more before that, with an
    /// estimate for the prefetch; ordered staging has no prefetch.
    ///
    /// Four keys lie at 1..5 with a held floor, and the staged batch rewrites the first. The limits
    /// read for the exact count allow one entry, which decides the first active update. Any other
    /// read would allow every update.
    #[test]
    fn policy_reads_limits_per_phase() {
        deterministic::Runner::default().start(|context| async move {
            let key = sha256::Digest::from([0; 32]);
            let mut policies = Vec::new();

            // Merkleize the unstaged and the staged batch on `db` and record both policies.
            macro_rules! limits_read {
                ($label:literal, $db:expr, $staged_reads:literal) => {{
                    let (db, policy) = limits_read_unstaged($db).await;
                    policies.push((concat!($label, " unstaged"), policy));
                    let mut policy = Growing {
                        exact: $staged_reads,
                        reads: Cell::new(0),
                        decided: 0,
                    };
                    let (staged, _) = db.new_batch().stage(&[&key], &db).await.unwrap();
                    drop(
                        staged
                            .merkleize_with(vec![Slot::Put(key)], Vec::new(), &db, &mut policy)
                            .await
                            .unwrap(),
                    );
                    policies.push((concat!($label, " staged"), policy));
                    db.destroy().await.unwrap();
                }};
            }

            let config = fixed_db_config::<OneCap>("limits-any-unordered");
            limits_read!(
                "any unordered",
                AnyUnordered::init(context.child("any_unordered"), config, None)
                    .await
                    .unwrap(),
                2
            );
            let config = fixed_db_config::<OneCap>("limits-any-ordered");
            limits_read!(
                "any ordered",
                AnyOrdered::init(context.child("any_ordered"), config, None)
                    .await
                    .unwrap(),
                1
            );
            let config = current::tests::fixed_config::<OneCap>("limits-current-unordered");
            limits_read!(
                "current unordered",
                CurrentUnordered::init(context.child("current_unordered"), config, None)
                    .await
                    .unwrap(),
                2
            );
            let config = current::tests::fixed_config::<OneCap>("limits-current-ordered");
            limits_read!(
                "current ordered",
                CurrentOrdered::init(context.child("current_ordered"), config, None)
                    .await
                    .unwrap(),
                1
            );

            for (path, policy) in policies {
                assert_eq!(
                    (policy.reads.get(), policy.decided),
                    (policy.exact, 1),
                    "{path}: limits reads and decisions"
                );
            }
        });
    }

    /// The staged prefetch covers every entry of the [`Proportional`] walk for each unstaged or
    /// earlier write to an active key: one per update and two per delete, plus one for the previous
    /// commit.
    #[test]
    fn staged_prefetch_counts_unstaged_and_earlier_writes() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("staged-prefetch");
            let db = AnyUnordered::init(context, config, None).await.unwrap();

            // Seed 64 keys with a held floor, and stage the last eight.
            let keys: Vec<_> = (0..64u8).map(|i| sha256::Digest::from([i; 32])).collect();
            let seed = keys
                .iter()
                .fold(db.new_batch(), |batch, key| batch.write(*key, Some(*key)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();
            let staged_keys = &keys[56..];

            // An earlier delete, an unstaged update, and an unstaged delete of active keys.
            let (staged, _) = db
                .new_batch()
                .write(keys[0], None)
                .stage(staged_keys, &db)
                .await
                .unwrap();
            let update = Some(sha256::Digest::from([0xFF; 32]));
            let unstaged = vec![(keys[1], update), (keys[2], None)];
            let slots = vec![Slot::Keep; staged.len()];
            let (prepared, _) = staged
                .resolve_updates_prefetched(slots, unstaged, &db, &Proportional, &db.bitmap)
                .await
                .unwrap();
            assert_eq!(
                prepared.prefetched.as_ref().unwrap().0.candidates.len(),
                1 + 2 + 1 + 2
            );
            drop(prepared);
            db.destroy().await.unwrap();
        });
    }

    /// A fixed policy that keeps the updates the [`Proportional`] walk moves produces the same
    /// batch with the same journal reads when the batch's writes supersede updates in its window:
    /// with keys in their own translated-key buckets, all in one bucket, or a few in the written
    /// key's bucket, and when an unapplied parent rewrote the written keys.
    ///
    /// Each batch reads its resolution's reads, which a [`Hold`] batch with the same writes makes
    /// alone, plus one read for each of its entries: every scenario's walk moves only applied
    /// updates, and it passes the applied updates the batch's writes supersede, directly or
    /// through the parent's rewrites, without reading them.
    async fn policy_reads_writes_once<D, Fut>(
        context: deterministic::Context,
        open: impl Fn(deterministic::Context, &'static str) -> Fut,
        child: fn(&D::Merkleized) -> D::Batch,
    ) where
        D: DbAny<Family = mmr::Family, Key = sha256::Digest, Value = sha256::Digest>,
        Fut: core::future::Future<Output = D>,
    {
        // Each scenario names its keys, the indices of the keys an unapplied parent rewrites and of
        // those the batch writes, the updates the proportional walk moves for the batch, and the
        // applied updates its resolution reads: one in each written key's bucket, all 64 in the
        // shared bucket, the four in the written key's bucket, and none for keys the parent wrote.
        let distinct: Vec<_> = (0..32u8).map(|i| sha256::Digest::from([i; 32])).collect();
        let colliding: Vec<_> = (0..64).map(|i| colliding_digest(0xAA, i)).collect();
        let crowded: Vec<_> = (0..4)
            .map(|i| colliding_digest(0xAA, i))
            .chain([0xBB, 0xCC].map(|byte| sha256::Digest::from([byte; 32])))
            .collect();
        let scenarios = [
            ("distinct", distinct.clone(), vec![], vec![1, 3, 5, 7], 5, 4),
            ("colliding", colliding, vec![], vec![63], 2, 64),
            ("crowded", crowded, vec![], vec![3], 2, 4),
            ("pending", distinct, vec![1, 3], vec![1, 3], 3, 0),
        ];
        let items = || crate::qmdb::any::test::counter(&context, "log_journal_items_read_total");
        let rewrite = sha256::Digest::from([0xDD; 32]);
        let value = sha256::Digest::from([0xEE; 32]);
        for (partition, keys, rewritten, written, entries, resolution) in scenarios {
            // Seed the keys. The proportional walk moves the first one, so the floor is 2.
            let db = open(context.child(partition), partition).await;
            let seed = keys
                .iter()
                .fold(db.new_batch(), |batch, key| batch.write(*key, Some(*key)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();
            assert_eq!(*db.inactivity_floor(), 2);

            // An unapplied parent, if any, rewrites keys with a held floor.
            let parent = if rewritten.is_empty() {
                None
            } else {
                let parent = rewritten
                    .iter()
                    .fold(db.new_batch(), |batch, &i| {
                        batch.write(keys[i], Some(rewrite))
                    })
                    .merkleize_with(&db, &mut Hold)
                    .await
                    .unwrap();
                Some(parent)
            };

            // Keeping as many updates as the proportional walk moves produces the same batch.
            let write = || {
                let batch = parent.as_ref().map_or_else(|| db.new_batch(), child);
                written
                    .iter()
                    .fold(batch, |batch, &i| batch.write(keys[i], Some(value)))
            };
            let before = items();
            drop(write().merkleize_with(&db, &mut Hold).await.unwrap());
            assert_eq!(
                items() - before,
                resolution,
                "{partition}: resolution reads"
            );
            let before = items();
            let proportional = write().merkleize(&db).await.unwrap();
            let proportional_reads = items() - before;
            let before = items();
            let mut policy = Bounded {
                entries,
                skips: u64::MAX,
            };
            let kept = write().merkleize_with(&db, &mut policy).await.unwrap();
            assert_eq!(kept.root(), proportional.root(), "{partition}");
            let reads = items() - before;
            let expected = resolution + Widen::widen(entries);
            assert_eq!(
                (proportional_reads, reads),
                (expected, expected),
                "{partition}: reads"
            );
            drop((proportional, kept, parent));
            db.destroy().await.unwrap();
        }
    }

    /// [`policy_reads_writes_once`] on an unordered Any database.
    #[test]
    fn policy_reads_writes_once_unordered() {
        deterministic::Runner::default().start(|context| async move {
            let open = |context, partition| async move {
                let config = fixed_db_config::<OneCap>(partition);
                AnyUnordered::init(context, config, None).await.unwrap()
            };
            policy_reads_writes_once(context, open, |batch| batch.new_batch::<Sha256>()).await;
        });
    }

    /// [`policy_reads_writes_once`] on an ordered Any database.
    #[test]
    fn policy_reads_writes_once_ordered() {
        deterministic::Runner::default().start(|context| async move {
            let open = |context, partition| async move {
                let config = fixed_db_config::<OneCap>(partition);
                AnyOrdered::init(context, config, None).await.unwrap()
            };
            policy_reads_writes_once(context, open, |batch| batch.new_batch::<Sha256>()).await;
        });
    }

    /// A write a window walk merkleizes over: none, or a direct or staged write of the indexed
    /// seeded key.
    #[derive(Clone, Copy)]
    enum WindowWrite {
        None,
        Direct(usize),
        Staged(usize),
    }

    fn distinct(n: u8) -> Vec<sha256::Digest> {
        (1..=n).map(|i| sha256::Digest::from([i; 32])).collect()
    }

    /// A fixed walk reads only the candidates in its window, never past its end, and a staged
    /// walk decides what the unstaged walk with the same write decides. Each case seeds its keys
    /// at 1.. with a held floor, so the seed commit follows them.
    ///
    /// The staged prefetch reads the window's candidates even when the walk decides nothing,
    /// since the limits bound decisions and passed locations rather than reads. A staged write's
    /// applied location among the prefetched candidates is passed as inactive, never decided.
    #[rstest::rstest]
    // The window is [0, 100): the walk reads the 99 updates below it, finds the first beyond its
    // skips, and leaves the floor at the initial commit.
    #[case::within_window(distinct(100), WindowWrite::None, (100, 0, Choice::Keep), 99, Some(vec![]), Some(0))]
    // The staged write supersedes the update at 1, and one skip cannot also pass the initial
    // commit to reach the update at 2, so the floor advances by the skip. The prefetch reads both
    // candidates below the window's end at 3.
    #[case::past_staged_reach(distinct(4), WindowWrite::Staged(0), (2, 1, Choice::Keep), 2, Some(vec![]), Some(1))]
    // Rewriting the first key supersedes its update at 1. The prefetch reads it, and the walk
    // decides the following updates without reading the prefetched round again: one prefetched
    // inactive update plus exactly the updates the walk decides.
    #[case::passes_prefetched_write_1(distinct(4), WindowWrite::Staged(0), (1, u64::MAX, Choice::Keep), 2, Some(vec![2]), None)]
    #[case::passes_prefetched_write_3(distinct(4), WindowWrite::Staged(0), (3, u64::MAX, Choice::Keep), 4, Some(vec![2, 3, 4]), None)]
    // Resolving a write beside an update in its translated-key bucket reads both updates, and the
    // walk reads the first again to evict it.
    #[case::evicts_beside_write(vec![colliding_digest(0xAA, 0), colliding_digest(0xAA, 1)], WindowWrite::Direct(1), (1, u64::MAX, Choice::Evict), 3, None, None)]
    fn policy_reads_window(
        #[case] keys: Vec<sha256::Digest>,
        #[case] write: WindowWrite,
        #[case] (entries, skips, choice): (usize, u64, Choice),
        #[case] reads: u64,
        #[case] decided: Option<Vec<u64>>,
        #[case] floor: Option<u64>,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("window");
            let db = AnyUnordered::init(context.child("db"), config, None)
                .await
                .unwrap();
            let seed = keys
                .iter()
                .fold(db.new_batch(), |batch, key| batch.write(*key, Some(*key)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();

            let value = Some(sha256::Digest::from([0xEE; 32]));
            let decide = move |_: &sha256::Digest| choice;
            let items =
                || crate::qmdb::any::test::counter(&context, "log_journal_items_read_total");
            let mut policy = Script::new(entries, skips, decide);
            let merkleized = if let WindowWrite::Staged(i) = write {
                let (staged, _) = db.new_batch().stage(&[&keys[i]], &db).await.unwrap();
                let before = items();
                let merkleized = staged
                    .merkleize_with(
                        vec![value.map_or(Slot::Delete, Slot::Put)],
                        Vec::new(),
                        &db,
                        &mut policy,
                    )
                    .await
                    .unwrap();
                assert_eq!(items() - before, reads);

                // The unstaged walk with the same write decides the same updates.
                let mut twin = Script::new(entries, skips, decide);
                let written = db
                    .new_batch()
                    .write(keys[i], value)
                    .merkleize_with(&db, &mut twin)
                    .await
                    .unwrap();
                assert_eq!(policy.visited, twin.visited);
                assert_eq!(merkleized.root(), written.root());
                drop(written);
                merkleized
            } else {
                let batch = match write {
                    WindowWrite::Direct(i) => db.new_batch().write(keys[i], value),
                    _ => db.new_batch(),
                };
                let before = items();
                let merkleized = batch.merkleize_with(&db, &mut policy).await.unwrap();
                assert_eq!(items() - before, reads);
                merkleized
            };
            if let Some(decided) = decided {
                let decided: Vec<_> = decided.into_iter().map(loc).collect();
                assert_eq!(policy.locations(), decided);
            }
            if let Some(floor) = floor {
                assert_eq!(merkleized.bounds().inactivity_floor, loc(floor));
            }
            drop(merkleized);
            db.destroy().await.unwrap();
        });
    }

    /// A staged fixed walk matches the unstaged walk's decisions, root, and floor for each policy
    /// action and at its entries, skips, or window. An unapplied parent, an earlier write, and an
    /// unstaged write overriding a staged slot cover resolutions the prefetch cannot see.
    ///
    /// For each action, the staged batch decided under unbounded limits is also applied to its
    /// own database: every key holds the value the twin's decisions leave it, the activity bitmap
    /// is exact, and the root, floor, and values survive a sync and reopen.
    macro_rules! staged_fixed_walk_matches_unstaged_test {
        ($name:ident, $db:ty, $config:expr) => {
            #[test]
            fn $name() {
                deterministic::Runner::default().start(|context| async move {
                    let keys: Vec<_> = (0..16u8).map(|i| sha256::Digest::from([i; 32])).collect();
                    let rewrite = Some(sha256::Digest::from([0xDD; 32]));
                    let value = Some(sha256::Digest::from([0xEE; 32]));
                    let other = Some(sha256::Digest::from([0xEF; 32]));

                    // Commit 16 keys with a held floor. An unapplied parent rewrites the second and
                    // seventh keys.
                    let seed_keys = keys.clone();
                    let seed = move |db: $db| {
                        let keys = seed_keys.clone();
                        async move {
                            let seed = keys
                                .iter()
                                .fold(db.new_batch(), |batch, key| batch.write(*key, Some(*key)))
                                .merkleize_with(&db, &mut Hold)
                                .await
                                .unwrap();
                            let db = db.apply_batch(seed).await.unwrap();
                            let parent = db
                                .new_batch()
                                .write(keys[1], rewrite)
                                .write(keys[6], rewrite)
                                .merkleize_with(&db, &mut Hold)
                                .await
                                .unwrap();
                            (db, parent)
                        }
                    };
                    let config = $config("staged-fixed-unstaged");
                    let (db, parent) = seed(
                        <$db>::init(context.child("db"), config, None)
                            .await
                            .unwrap(),
                    )
                    .await;

                    // A child writes the tenth key and stages the first, second, fourth, and fifth.
                    // It updates or deletes each staged key, then writes the fifth and twelfth
                    // unstaged.
                    let read = [&keys[0], &keys[1], &keys[3], &keys[4]];
                    let slots =
                        [value, value, None, value].map(|v| v.map_or(Slot::Delete, Slot::Put));
                    let unstaged = vec![(keys[4], other), (keys[11], value)];
                    let written = [
                        (keys[9], value),
                        (keys[0], value),
                        (keys[1], value),
                        (keys[3], None),
                        (keys[4], other),
                        (keys[11], value),
                    ];
                    let actions = [
                        (Choice::Keep, "apply_keep", "reopen_keep"),
                        (Choice::Evict, "apply_evict", "reopen_evict"),
                        (Choice::Replace(keys[15]), "apply_replace", "reopen_replace"),
                        (Choice::Stop, "apply_stop", "reopen_stop"),
                    ];
                    for (choice, apply_label, reopen_label) in actions {
                        for entries in [0, 1, 3, 8, usize::MAX] {
                            for skips in [0, 2, 5, u64::MAX] {
                                let label =
                                    format!("choice={choice:?} entries={entries} skips={skips}");
                                let (staged, _) = parent
                                    .new_batch::<Sha256>()
                                    .write(keys[9], value)
                                    .stage(&read, &db)
                                    .await
                                    .unwrap();
                                let mut policy =
                                    Script::new(entries, skips, |_: &sha256::Digest| choice);
                                let staged = staged
                                    .merkleize_with(
                                        slots.to_vec(),
                                        unstaged.clone(),
                                        &db,
                                        &mut policy,
                                    )
                                    .await
                                    .unwrap();
                                let mut twin =
                                    Script::new(entries, skips, |_: &sha256::Digest| choice);
                                let twin_batch = written
                                    .into_iter()
                                    .fold(parent.new_batch::<Sha256>(), |batch, (key, value)| {
                                        batch.write(key, value)
                                    })
                                    .merkleize_with(&db, &mut twin)
                                    .await
                                    .unwrap();
                                assert_eq!(policy.visited, twin.visited, "{label}");
                                assert_eq!(staged.root(), twin_batch.root(), "{label}");
                                assert_eq!(
                                    staged.bounds().inactivity_floor,
                                    twin_batch.bounds().inactivity_floor,
                                    "{label}"
                                );
                                if entries != usize::MAX || skips != u64::MAX {
                                    continue;
                                }

                                // The state after the writes, then the twin's decisions.
                                let mut expected: BTreeMap<_, _> =
                                    keys.iter().map(|key| (*key, *key)).collect();
                                expected.insert(keys[1], rewrite.unwrap());
                                expected.insert(keys[6], rewrite.unwrap());
                                for (key, value) in written {
                                    match value {
                                        Some(value) => expected.insert(key, value),
                                        None => expected.remove(&key),
                                    };
                                }
                                for (_, key, _) in &twin.visited {
                                    match choice {
                                        Choice::Keep | Choice::Stop => {}
                                        Choice::Evict => {
                                            expected.remove(key);
                                        }
                                        Choice::Replace(value) => {
                                            expected.insert(*key, value);
                                        }
                                    }
                                }
                                drop((twin_batch, staged));

                                // Apply the same staged batch on a fresh database, then sync and
                                // reopen it.
                                let partition = format!("staged-fixed-{apply_label}");
                                let config = $config(&partition);
                                let (fresh, fresh_parent) = seed(
                                    <$db>::init(context.child(apply_label), config, None)
                                        .await
                                        .unwrap(),
                                )
                                .await;
                                let (staged, _) = fresh_parent
                                    .new_batch::<Sha256>()
                                    .write(keys[9], value)
                                    .stage(&read, &fresh)
                                    .await
                                    .unwrap();
                                let mut policy =
                                    Script::new(entries, skips, |_: &sha256::Digest| choice);
                                let staged = staged
                                    .merkleize_with(
                                        slots.to_vec(),
                                        unstaged.clone(),
                                        &fresh,
                                        &mut policy,
                                    )
                                    .await
                                    .unwrap();
                                assert_eq!(policy.visited, twin.visited, "{label}");
                                drop(fresh_parent);
                                let fresh = fresh.apply_batch(staged).await.unwrap();
                                let check = |db: $db| {
                                    let keys = keys.clone();
                                    let expected = expected.clone();
                                    let label = label.clone();
                                    async move {
                                        for key in &keys {
                                            assert_eq!(
                                                db.get(key).await.unwrap(),
                                                expected.get(key).copied(),
                                                "{label}: value of key {key:?}"
                                            );
                                        }
                                        db.assert_exact().await;
                                        db
                                    }
                                };
                                let fresh = check(fresh).await;
                                let (root, floor) = (fresh.root(), fresh.inactivity_floor());
                                drop(fresh.sync().await.unwrap());
                                let config = $config(&partition);
                                let reopened =
                                    <$db>::init(context.child(reopen_label), config, None)
                                        .await
                                        .unwrap();
                                assert_eq!(reopened.root(), root, "{label}: root after reopen");
                                assert_eq!(
                                    reopened.inactivity_floor(),
                                    floor,
                                    "{label}: floor after reopen"
                                );
                                check(reopened).await.destroy().await.unwrap();
                            }
                        }
                    }
                    drop(parent);
                    db.destroy().await.unwrap();
                });
            }
        };
    }

    staged_fixed_walk_matches_unstaged_test!(
        staged_fixed_walk_matches_unstaged,
        AnyUnordered,
        fixed_db_config::<OneCap>
    );

    staged_fixed_walk_matches_unstaged_test!(
        current_staged_fixed_walk_matches_unstaged,
        CurrentUnordered,
        current::tests::fixed_config::<OneCap>
    );

    /// A [`Proportional`] child of an unapplied parent that rewrote keys reads the applied
    /// locations the parent superseded and finds them inactive, reaches the parent's own updates,
    /// and produces the same batch whether it merkleizes directly or through a staged read set, as
    /// a fixed policy that keeps as many updates as it moves, and as a twin merkleized after the
    /// parent is applied. Each case seeds `n` keys at 1.. with a held floor, rewrites the
    /// `rewritten` ones in a held parent, and writes the `written` ones again in the child.
    ///
    /// `reads` pins, where a case states them, the journal reads of the direct and staged
    /// proportional walks and of the staged fixed walk. `moved` names the key whose parent
    /// update the walk moves first.
    #[rstest::rstest]
    // The previous commit's entry moves the update at 5. The walk reads the parent's superseded
    // updates at 1..5 one round at a time, since each round selects as many candidates as moves
    // remain, and then the update it moves.
    #[case::reads_superseded(8, &[0, 1, 2, 3], &[], 1, [Some(5), Some(5), None], None)]
    // No committed update below the parent at 4 and 5 is active, so the previous commit's entry
    // moves the parent's update at 4.
    #[case::reaches_parent(2, &[0, 1], &[], 1, [None, None, None], Some(0))]
    // The proportional walk moves three updates. A policy that keeps three prefetches 1, 2, and
    // 3, since the prefetch selects candidates before the resolution learns which ones the writes
    // supersede, finds 1 and 3 inactive, and reads 4 and 5 for its remaining entries.
    #[case::staged_prefetch(8, &[0, 2], &[0, 2], 3, [None, None, Some(5)], None)]
    fn proportional_over_pending_parent(
        #[case] n: u8,
        #[case] rewritten: &'static [usize],
        #[case] written: &'static [usize],
        #[case] entries: usize,
        #[case] reads: [Option<u64>; 3],
        #[case] moved: Option<usize>,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("proportional-parent");
            let db = AnyUnordered::init(context.child("db"), config, None)
                .await
                .unwrap();
            let keys = distinct(n);
            let seed = keys
                .iter()
                .fold(db.new_batch(), |batch, key| batch.write(*key, Some(*key)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();
            let rewrite = sha256::Digest::from([0xDD; 32]);
            let parent = rewritten
                .iter()
                .fold(db.new_batch(), |batch, &i| {
                    batch.write(keys[i], Some(rewrite))
                })
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();

            let value = Some(sha256::Digest::from([0xEE; 32]));
            let direct = || {
                written
                    .iter()
                    .fold(parent.new_batch::<Sha256>(), |batch, &i| {
                        batch.write(keys[i], value)
                    })
            };
            let staged_keys: Vec<_> = written.iter().map(|&i| &keys[i]).collect();
            let slots = vec![value.map_or(Slot::Delete, Slot::Put); written.len()];
            let mut fixed = Bounded {
                entries,
                skips: u64::MAX,
            };
            let items =
                || crate::qmdb::any::test::counter(&context, "log_journal_items_read_total");
            let before = items();
            let proportional = direct().merkleize(&db).await.unwrap();
            let mut measured = [items() - before; 3];
            let (batch, _) = parent
                .new_batch::<Sha256>()
                .stage(&staged_keys, &db)
                .await
                .unwrap();
            let before = items();
            let staged = batch
                .merkleize(slots.clone(), Vec::new(), &db)
                .await
                .unwrap();
            measured[1] = items() - before;
            let (batch, _) = parent
                .new_batch::<Sha256>()
                .stage(&staged_keys, &db)
                .await
                .unwrap();
            let before = items();
            let staged_kept = batch
                .merkleize_with(slots, Vec::new(), &db, &mut fixed)
                .await
                .unwrap();
            measured[2] = items() - before;
            let pinned = [0, 1, 2].map(|i| reads[i].map(|_| measured[i]));
            assert_eq!(pinned, reads);
            let kept = direct().merkleize_with(&db, &mut fixed).await.unwrap();
            for root in [staged.root(), staged_kept.root(), kept.root()] {
                assert_eq!(root, proportional.root());
            }
            if let Some(i) = moved {
                let (_, operations) = proportional.operations();
                assert_eq!(
                    operations[0],
                    Operation::Update(update::Unordered(keys[i], rewrite))
                );
            }
            drop((staged, staged_kept, kept));

            let db = db.apply_batch(parent).await.unwrap();
            let twin = written
                .iter()
                .fold(db.new_batch(), |batch, &i| batch.write(keys[i], value))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(twin.root(), proportional.root());
            drop((proportional, twin));
            db.destroy().await.unwrap();
        });
    }

    /// The staged prefetch covers every entry of the [`Proportional`] walk for the write to each
    /// staged slot: one per put and two per delete, plus one for the previous commit.
    #[rstest::rstest]
    #[case::update(Slot::Put(sha256::Digest::from([0xFF; 32])), 1)]
    #[case::delete(Slot::Delete, 2)]
    fn staged_prefetch_counts_writes(#[case] slot: Slot<sha256::Digest>, #[case] entries: usize) {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("staged-prefetch");
            let db = AnyUnordered::init(context.child("db"), config, None)
                .await
                .unwrap();

            // Seed 64 keys with a held floor, and stage the last eight.
            let keys: Vec<_> = (0..64u8).map(|i| sha256::Digest::from([i; 32])).collect();
            let seed = keys
                .iter()
                .fold(db.new_batch(), |batch, key| batch.write(*key, Some(*key)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();
            let staged_keys = &keys[56..];

            let (staged, _) = db.new_batch().stage(staged_keys, &db).await.unwrap();
            let (prepared, _) = staged
                .resolve_updates_prefetched(
                    vec![slot; staged_keys.len()],
                    Vec::new(),
                    &db,
                    &Proportional,
                    &db.bitmap,
                )
                .await
                .unwrap();
            assert_eq!(
                prepared.prefetched.as_ref().unwrap().0.candidates.len(),
                1 + entries * staged_keys.len()
            );
            drop(prepared);
            db.destroy().await.unwrap();
        });
    }

    /// A [`Proportional`] walk past updates its batch supersedes, interleaved with the updates it
    /// moves, reads exactly the updates it moves in one batched read.
    #[test]
    fn proportional_reads_past_superseded_updates_in_one_read() {
        deterministic::Runner::default().start(|context| async move {
            let partition = "proportional-one-read";
            let config = fixed_db_config::<OneCap>(partition);
            let db = AnyUnordered::init(context.child("db"), config, None)
                .await
                .unwrap();

            // Seed 64 keys in key order at 1..65 with a held floor, then commit and reopen so no
            // operation is cached.
            let keys: Vec<_> = (0..64u8).map(|i| sha256::Digest::from([i; 32])).collect();
            let seed = keys
                .iter()
                .fold(db.new_batch(), |batch, key| batch.write(*key, Some(*key)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();
            drop(db.commit().await.unwrap());
            let config = fixed_db_config::<OneCap>(partition);
            let db = AnyUnordered::init(context.child("cold"), config, None)
                .await
                .unwrap();

            // Updating every other one of the first 32 keys supersedes their updates at the odd
            // locations 1..32 and takes 17 entries with the previous commit. After one batched read
            // of the 16 written keys, the walk moves the updates at the even locations 2..=32 and
            // at 33 with one more.
            let names = [
                "log_journal_read_many_calls_total",
                "log_journal_items_read_total",
            ];
            let counters = || names.map(|name| crate::qmdb::any::test::counter(&context, name));
            let [batched, items] = counters();
            let value = Some(sha256::Digest::from([0xEE; 32]));
            let merkleized = keys[..32]
                .iter()
                .step_by(2)
                .fold(db.new_batch(), |batch, key| batch.write(*key, value))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(counters(), [batched + 2, items + 16 + 17]);
            assert_eq!(merkleized.bounds().inactivity_floor, Location::new(34));
            drop(merkleized);
            db.destroy().await.unwrap();
        });
    }

    /// A proportional walk whose candidates run out passes the superseded locations it skips
    /// unread after its last move and reaches the tip after the batch's writes.
    #[test]
    fn proportional_floor_passes_trailing_superseded_candidates() {
        deterministic::Runner::default().start(|context| async move {
            // Use a fresh database so the floor candidates have predictable operation locations.
            let config = fixed_db_config::<OneCap>("proportional-trailing");
            let db = AnyUnordered::init(context.child("db"), config, None)
                .await
                .unwrap();

            // Seed four keys at 1..5 with a held floor.
            let keys: Vec<_> = (1..5u8).map(|i| sha256::Digest::from([i; 32])).collect();
            let seed = keys
                .iter()
                .fold(db.new_batch(), |batch, key| batch.write(*key, Some(*key)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();

            // Deleting the last two keys supersedes their updates at 3 and 4 and takes five
            // entries. A source of only the applied updates (the commit at 5 and the deletes at 6
            // and 7 hold none) runs out after them, so the walk moves the updates at 1 and 2 and
            // its floor passes 3, 4, the commit, and both deletes to the tip at 8.
            let prepared = db
                .new_batch()
                .write(keys[2], None)
                .write(keys[3], None)
                .prepare(&db)
                .unwrap();
            let merkleized = prepared
                .walk_floor_and_merkleize(
                    Vec::new(),
                    FnCandidates(|floor, tip: u64, limit, out: &mut Vec<_>| {
                        (&db.bitmap).fill(floor, tip.min(5), limit, out)
                    }),
                    &mut Proportional,
                )
                .await
                .unwrap();
            assert_eq!(merkleized.bounds().inactivity_floor, Location::new(8));
            let (_, operations) = merkleized.operations();
            assert_eq!(
                operations[2..4],
                [keys[0], keys[1]].map(|key| Operation::Update(update::Unordered(key, key)))
            );
            drop(merkleized);
            db.destroy().await.unwrap();
        });
    }

    /// Evicting a key the walk reaches before its predecessor produces the same batch whether
    /// the two share a candidate round or not, and the predecessor links past the evicted key,
    /// whether it is an applied update or the batch's own write. Decisions are collected during
    /// the walk, so a round's classification never sees another round's link repair.
    #[test]
    fn eviction_before_predecessor_matches_across_rounds() {
        deterministic::Runner::default().start(|context| async move {
            // Use ordered keys so evicting the middle key requires relinking its predecessor.
            let config = fixed_db_config::<OneCap>("eviction-rounds");
            let db = AnyOrdered::init(context.child("db"), config, None)
                .await
                .unwrap();
            let [a, b, c] = [1u8, 2, 3].map(|byte| sha256::Digest::from([byte; 32]));

            // Seed the keys in key order at 1..4, then update the smallest so its active update
            // at 5 lies above the others: the walk reaches the evicted middle key at 2 before its
            // predecessor.
            let seed = [a, b, c]
                .into_iter()
                .fold(db.new_batch(), |batch, key| batch.write(key, Some(key)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();
            let moved = sha256::Digest::from([0xAA; 32]);
            let update = db
                .new_batch()
                .write(a, Some(moved))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(update).await.unwrap();
            assert_eq!(db.bounds().end, Location::new(7));
            let choose = |key: &sha256::Digest| {
                if *key == b {
                    Choice::Evict
                } else {
                    Choice::Keep
                }
            };
            let link = |key, value, next_key| {
                Operation::Update(update::Ordered {
                    key,
                    value,
                    next_key,
                })
            };

            // The predecessor is the applied update at 5, then the batch's own write at 7.
            // Each scenario walks once over one round holding every candidate, and once with a
            // prefetched round holding only the evicted key, so its predecessor is classified in
            // a later round.
            let again = sha256::Digest::from([0xBB; 32]);
            let mut applied = None;
            for write in [None, Some(again)] {
                let mut batches = Vec::new();
                for split in [false, true] {
                    let mut policy = Script::new(usize::MAX, u64::MAX, choose);
                    let batch = write.map_or_else(
                        || db.new_batch(),
                        |value| db.new_batch().write(a, Some(value)),
                    );
                    let mut prepared = batch.prepare(&db).unwrap();

                    // Split after the evicted key so its predecessor is visited in another round.
                    if split {
                        prepared.prefetched = Some((
                            Round {
                                candidates: vec![loc(2)],
                                committed: db.log.read_many_sharded(&[2]).await.unwrap(),
                            },
                            loc(3),
                        ));
                    }

                    // Candidate visits must retain their order across the prefetch boundary.
                    let merkleized = prepared
                        .walk_floor_and_merkleize(Vec::new(), &db.bitmap, &mut policy)
                        .await
                        .unwrap();
                    let predecessor = if write.is_some() { 7 } else { 5 };
                    assert_eq!(policy.locations(), [loc(2), loc(3), loc(predecessor)]);
                    batches.push(merkleized);
                }

                // The batch's operations and root must be independent of round boundaries.
                assert_same(&db, &batches[0], &batches[1]);

                // After its write, if any, the batch deletes the evicted key and rewrites the
                // kept update and the predecessor, which now links past the evicted key. The
                // floor lands at the tip after the writes.
                let merkleized = batches.pop().unwrap();
                drop(batches);
                let (start, ops) = merkleized.operations();
                assert_eq!(start, Location::new(7));
                let writes = usize::from(write.is_some());
                assert_eq!(
                    ops[writes..writes + 3],
                    [
                        Operation::Delete(b),
                        link(c, c, a),
                        link(a, write.unwrap_or(moved), c),
                    ]
                );
                assert_eq!(
                    merkleized.bounds().inactivity_floor,
                    Location::new(7 + Widen::widen(writes))
                );
                assert_eq!(merkleized.get_next_key(&a, &db).await.unwrap(), Some(c));
                assert_eq!(merkleized.get_prev_key(&c, &db).await.unwrap(), Some(a));
                applied = Some(merkleized);
            }

            // The applied database must expose the repaired links and omit the evicted key.
            let db = db.apply_batch(applied.unwrap()).await.unwrap();
            assert_links(&db, &BTreeMap::from([(a, again), (c, c)]), &[b]).await;
            db.destroy().await.unwrap();
        });
    }

    /// Evicting an ordered key whose predecessor lies in the previous translated-key bucket, with
    /// its update above the window end, reads the window's candidate, then the applied updates in
    /// the evicted key's bucket and in the previous bucket. The batch deletes the key and rewrites
    /// the predecessor to link past it.
    #[test]
    fn policy_ordered_eviction_reads_only_buckets() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("ordered-eviction-reads");
            let db = AnyOrdered::init(context.child("db"), config, None)
                .await
                .unwrap();

            // Seed the predecessor, the evicted key and its sibling, and a larger key in key order
            // at 1..5, then rewrite the predecessor at 6. Each prefix is a translated-key bucket.
            let predecessor = colliding_digest(0x10, 0);
            let evicted = colliding_digest(0x20, 0);
            let sibling = colliding_digest(0x20, 1);
            let larger = colliding_digest(0x30, 0);
            let seed = [predecessor, evicted, sibling, larger]
                .into_iter()
                .fold(db.new_batch(), |batch, key| batch.write(key, Some(key)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();
            let moved = sha256::Digest::from([0xAA; 32]);
            let rewrite = db
                .new_batch()
                .write(predecessor, Some(moved))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(rewrite).await.unwrap();
            assert_eq!(db.bounds().end, Location::new(8));

            // Two skips pass the initial commit and the superseded update at 1, and one entry
            // evicts the key at 2, so the window ends at 3, below the predecessor's update at 6.
            // The walk reads the evicted update. The repair reads the evicted key's bucket (2 and
            // 3) and the previous bucket (6).
            let items =
                || crate::qmdb::any::test::counter(&context, "log_journal_items_read_total");
            let before = items();
            let mut policy = Script::new(1, 2, |key: &sha256::Digest| {
                if *key == evicted {
                    Choice::Evict
                } else {
                    Choice::Keep
                }
            });
            let merkleized = db
                .new_batch()
                .merkleize_with(&db, &mut policy)
                .await
                .unwrap();
            assert_eq!(items() - before, 4);
            assert_eq!(policy.locations(), [loc(2)]);
            assert_eq!(merkleized.bounds().inactivity_floor, loc(3));
            let (start, ops) = merkleized.operations();
            assert_eq!(start, loc(8));
            assert_eq!(
                ops[..2],
                [
                    Operation::Delete(evicted),
                    Operation::Update(update::Ordered {
                        key: predecessor,
                        value: moved,
                        next_key: sibling,
                    }),
                ]
            );
            assert_eq!(ops.len(), 3);
            drop(merkleized);
            db.destroy().await.unwrap();
        });
    }

    /// A key the batch creates and the walk evicts ends deleted with no base location, leaving
    /// the active-key count unchanged.
    #[test]
    fn created_then_evicted_key_has_no_base() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("created-evicted");
            let db = AnyUnordered::init(context.child("db"), config, None)
                .await
                .unwrap();
            let [kept, created] = [1u8, 2].map(|byte| sha256::Digest::from([byte; 32]));
            let seed = db
                .new_batch()
                .write(kept, Some(kept))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();

            // The walk keeps the applied update and evicts the create at 3.
            let mut policy = Script::new(usize::MAX, u64::MAX, |key: &sha256::Digest| {
                if *key == created {
                    Choice::Evict
                } else {
                    Choice::Keep
                }
            });
            let merkleized = db
                .new_batch()
                .write(created, Some(created))
                .merkleize_with(&db, &mut policy)
                .await
                .unwrap();
            assert_eq!(policy.locations(), [loc(1), loc(3)]);
            let diff: Vec<_> = merkleized
                .diff
                .iter()
                .map(|(key, entry)| (*key, entry.loc(), entry.base_old_loc()))
                .collect();
            assert_eq!(
                diff,
                [(kept, Some(loc(4)), Some(loc(1))), (created, None, None)]
            );
            assert_eq!(merkleized.total_active_keys, 1);
            let (_, ops) = merkleized.operations();
            assert_eq!(
                ops[..3],
                [
                    Operation::Update(update::Unordered(created, created)),
                    Operation::Update(update::Unordered(kept, kept)),
                    Operation::Delete(created),
                ]
            );
            let db = db.apply_batch(merkleized).await.unwrap();
            assert_eq!(db.get(&created).await.unwrap(), None);
            assert_eq!(db.get(&kept).await.unwrap(), Some(kept));
            assert_eq!(db.active_keys, 1);
            db.destroy().await.unwrap();
        });
    }

    const BITMAP_CHUNK_BITS: u64 = bitmap::Prunable::<BITMAP_CHUNK_BYTES>::CHUNK_SIZE_BITS;

    fn loc(n: u64) -> Location<mmr::Family> {
        Location::new(n)
    }

    fn committed(n: u64) -> StagedLoc<mmr::Family> {
        StagedLoc::Committed(loc(n))
    }

    fn bitmap_with<F>(build: F) -> bitmap::Prunable<BITMAP_CHUNK_BYTES>
    where
        F: FnOnce(&mut bitmap::Prunable<BITMAP_CHUNK_BYTES>),
    {
        let mut bm = bitmap::Prunable::<BITMAP_CHUNK_BYTES>::new();
        build(&mut bm);
        bm
    }

    /// [`DiffCursors`] must resolve exactly like per-key `lookup_sorted` over the same diffs
    /// (closest-first) for any ascending query sequence, including queries absent from every
    /// diff and diffs with disjoint or overlapping key ranges.
    #[test]
    fn diff_cursors_matches_lookup_sorted() {
        let mut rng = test_rng();
        for _ in 0..50 {
            // Build 1-4 sorted diffs over a small key universe so overlaps are common.
            let num_diffs = rng.random_range(1..=4);
            let diffs: Vec<DiffVec<u64, mmr::Family>> = (0..num_diffs)
                .map(|d| {
                    let mut keys: Vec<u64> = (0..rng.random_range(0..30))
                        .map(|_| rng.random_range(0..50u64))
                        .collect();
                    keys.sort_unstable();
                    keys.dedup();
                    keys.into_iter()
                        .map(|k| {
                            (
                                k,
                                DiffEntry::Active {
                                    loc: loc(k * 1000 + d),
                                    base_old_loc: None,
                                },
                            )
                        })
                        .collect()
                })
                .collect();

            // Ascending queries spanning the universe (with gaps and duplicates).
            let mut queries: Vec<u64> = (0..rng.random_range(1..60))
                .map(|_| rng.random_range(0..55u64))
                .collect();
            queries.sort_unstable();

            let mut cursors = DiffCursors::new(diffs.iter().map(|d| d.as_slice()));
            for q in queries {
                let expected = diffs.iter().find_map(|d| lookup_sorted(d.as_slice(), &q));
                let actual = cursors.resolve(&q);
                assert_eq!(
                    expected.map(DiffEntry::loc),
                    actual.map(DiffEntry::loc),
                    "query {q} diverged"
                );
            }
        }
    }

    /// An out-of-order query that would return a wrong result must panic instead.
    #[test]
    #[should_panic(expected = "queries must be non-decreasing")]
    fn diff_cursors_rejects_out_of_order_query() {
        let diff: DiffVec<u64, mmr::Family> = vec![1, 5]
            .into_iter()
            .map(|k| {
                (
                    k,
                    DiffEntry::Active {
                        loc: loc(k),
                        base_old_loc: None,
                    },
                )
            })
            .collect();
        let mut cursors = DiffCursors::new([diff.as_slice()]);
        assert!(cursors.resolve(&5).is_some());
        cursors.resolve(&1);
    }

    /// `sorted_contains_by` matches `binary_search` for ascending queries over sorted, deduped
    /// items.
    #[test]
    fn sorted_contains_by_matches_binary_search() {
        let mut rng = test_rng();
        for _ in 0..50 {
            let mut items: Vec<u64> = (0..rng.random_range(0..40))
                .map(|_| rng.random_range(0..100u64))
                .collect();
            items.sort_unstable();
            items.dedup();

            let mut queries: Vec<u64> = (0..rng.random_range(1..80))
                .map(|_| rng.random_range(0..110u64))
                .collect();
            queries.sort_unstable();

            let mut cursor = 0;
            for q in queries {
                assert_eq!(
                    sorted_contains_by(&items, &mut cursor, &q, |item| item),
                    items.binary_search(&q).is_ok(),
                    "query {q} diverged"
                );
            }
        }
    }

    /// `merge_by` on keys matches `extend` + `sort_by_key` for disjoint, sorted diffs.
    #[test]
    fn merge_by_matches_sort() {
        let mut rng = test_rng();
        for _ in 0..50 {
            // Disjoint key sets: evens on one side, odds on the other.
            let mut build = |offset: u64| -> DiffVec<u64, mmr::Family> {
                let mut keys: Vec<u64> = (0..rng.random_range(0..30))
                    .map(|_| rng.random_range(0..50u64) * 2 + offset)
                    .collect();
                keys.sort_unstable();
                keys.dedup();
                keys.into_iter().map(|k| (k, active(k))).collect()
            };
            let a = build(0);
            let b = build(1);

            let mut reference = a.clone();
            reference.extend(b.clone());
            reference.sort_by_key(|x| x.0);

            let merged = merge_by(a, b, |x, y| x.0 < y.0);
            assert_eq!(merged.len(), reference.len());
            for ((mk, me), (rk, re)) in merged.iter().zip(&reference) {
                assert_eq!(mk, rk);
                assert_eq!(me.loc(), re.loc());
            }
        }
    }

    /// Shard lengths with empty shards at either end and between shards that hold items.
    const SHARD_LAYOUTS: [&[usize]; 6] =
        [&[], &[0], &[5], &[1, 2, 3], &[0, 2, 0, 0, 3, 0], &[4, 0, 1]];

    /// Shards of the lengths in `layout` whose items count up from `first`.
    fn counted_shards(layout: &[usize], first: u64) -> Vec<Vec<u64>> {
        let mut next = first;
        layout
            .iter()
            .map(|len| {
                let shard = (next..next + *len as u64).collect();
                next += *len as u64;
                shard
            })
            .collect()
    }

    /// Maps candidates whose committed operations arrive in each shard layout and are followed by
    /// in-memory ones, and returns the results for `explore` to compare across batch shapes.
    fn check_candidate_mapping(strategy: &Explorer) -> Vec<Vec<(usize, u64)>> {
        let mut outputs = Vec::new();
        for layout in SHARD_LAYOUTS {
            let split: usize = layout.iter().sum();
            for in_memory in [0, 1, 6] {
                // A committed operation is its candidate plus 1000, an in-memory one plus 2000.
                let candidates: Vec<usize> = (0..split + in_memory).collect();
                let committed = counted_shards(layout, 1000);
                let memory: Vec<u64> = candidates.iter().map(|c| 2000 + *c as u64).collect();
                let mapped: Vec<(usize, u64)> = map_candidates(
                    &candidates,
                    &committed,
                    split,
                    strategy,
                    |c| {
                        assert!(*c >= split, "a committed candidate has its read");
                        &memory[*c]
                    },
                    |c, op| (*c, *op),
                )
                .into_iter()
                .flatten()
                .collect();

                let expected: Vec<(usize, u64)> = candidates
                    .iter()
                    .map(|c| {
                        let source = if *c < split { 1000 } else { 2000 };
                        (*c, source + *c as u64)
                    })
                    .collect();
                assert_eq!(
                    mapped, expected,
                    "shards of {layout:?} with {in_memory} in memory"
                );
                outputs.push(mapped);
            }
        }
        outputs
    }

    #[test]
    fn candidates_map_alike_in_every_batch_shape() {
        // Each candidate meets its own operation in one batch, in the most batches the strategy
        // plans, and in the seeded batch counts between them.
        explore(check_candidate_mapping);
    }

    #[test]
    #[should_panic(expected = "one read per committed candidate")]
    fn map_candidates_rejects_a_missing_read() {
        let candidates = [0usize, 1, 2];
        let committed = vec![vec![1000u64]];
        map_candidates(
            &candidates,
            &committed,
            2,
            &Sequential,
            |_| unreachable!("the counts are checked before any operation is taken"),
            |c, op| (*c, *op),
        );
    }

    /// Single-step oracle for [`Candidates::fill`]: return the next floor candidate in
    /// `[floor, tip)`. `bitmap_fill_candidates_matches_oracle` checks that the production batch
    /// fill produces this exact sequence over its constructed chains.
    fn next_candidate<F: Family, const N: usize>(
        bitmap: &bitmap::Prunable<N>,
        floor: Location<F>,
        tip: u64,
    ) -> Option<Location<F>> {
        let floor = *floor;
        let bitmap_len = bitmap::Readable::<N>::len(bitmap);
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

    fn active(location: u64) -> DiffEntry<mmr::Family> {
        DiffEntry::Active {
            loc: loc(location),
            base_old_loc: None,
        }
    }

    fn deleted(base_old_loc: Option<u64>) -> DiffEntry<mmr::Family> {
        DiffEntry::Deleted {
            base_old_loc: base_old_loc.map(loc),
        }
    }

    #[test]
    fn diff_merge_returns_sorted_newest_entries() {
        let child = vec![(2, active(20)), (5, active(50))];
        let parent = vec![
            (1, active(11)),
            (2, active(12)),
            (4, deleted(Some(4))),
            (7, active(17)),
        ];
        let grandparent = vec![
            (2, active(102)),
            (3, active(103)),
            (4, active(104)),
            (6, active(106)),
        ];

        // Streams are priority ordered: child, parent, then grandparent. Equal keys should
        // yield only the newest entry while preserving ascending key order for resolver lookups.
        let merged: Vec<_> =
            DiffMerge::new([child.as_slice(), parent.as_slice(), grandparent.as_slice()])
                .map(|(key, entry)| (*key, entry.loc()))
                .collect();

        assert_eq!(
            merged,
            vec![
                (1, Some(loc(11))),
                (2, Some(loc(20))),
                (3, Some(loc(103))),
                (4, None),
                (5, Some(loc(50))),
                (6, Some(loc(106))),
                (7, Some(loc(17))),
            ]
        );
    }

    #[test]
    fn diff_merge_two_way_priority() {
        let a = vec![(1, active(10)), (3, active(30)), (5, deleted(Some(5)))];
        let b = vec![
            (2, active(20)),
            (3, active(300)),
            (4, active(40)),
            (5, active(50)),
        ];

        let merged: Vec<_> = DiffMerge::new([a.as_slice(), b.as_slice()])
            .map(|(key, entry)| (*key, entry.loc()))
            .collect();

        assert_eq!(
            merged,
            vec![
                (1, Some(loc(10))),
                (2, Some(loc(20))),
                (3, Some(loc(30))),
                (4, Some(loc(40))),
                (5, None),
            ]
        );
    }

    #[test]
    fn diff_merge_single_stream() {
        let a = vec![(1, active(10)), (3, active(30))];

        let merged: Vec<_> = DiffMerge::new([a.as_slice()])
            .map(|(key, entry)| (*key, entry.loc()))
            .collect();

        assert_eq!(merged, vec![(1, Some(loc(10))), (3, Some(loc(30)))]);
    }

    #[test]
    fn diff_cursors_use_nearest_touch() {
        let parent = vec![(2, active(20)), (5, deleted(Some(5)))];
        let grandparent = vec![(2, active(200)), (4, active(40)), (5, active(50))];
        let mut cursors = DiffCursors::new([parent.as_slice(), grandparent.as_slice()]);

        // Lookups are issued in ascending order, as they are from DiffMerge in apply_batch.
        assert_eq!(cursors.resolve(&1).map(DiffEntry::loc), None);
        assert_eq!(cursors.resolve(&2).map(DiffEntry::loc), Some(Some(loc(20))));
        assert_eq!(cursors.resolve(&4).map(DiffEntry::loc), Some(Some(loc(40))));
        assert_eq!(cursors.resolve(&5).map(DiffEntry::loc), Some(None));
        assert_eq!(cursors.resolve(&9).map(DiffEntry::loc), None);
    }

    #[test]
    fn bitmap_scan_empty() {
        let bitmap = bitmap_with(|_| {});
        assert_eq!(next_candidate(&bitmap, loc(0), 0), None);
    }

    #[test]
    fn bitmap_scan_uncommitted_tail() {
        let bitmap = bitmap_with(|_| {});
        assert_eq!(next_candidate(&bitmap, loc(0), 3), Some(loc(0)));
        assert_eq!(next_candidate(&bitmap, loc(1), 3), Some(loc(1)));
        assert_eq!(next_candidate(&bitmap, loc(2), 3), Some(loc(2)));
        assert_eq!(next_candidate(&bitmap, loc(3), 3), None);
    }

    #[test]
    fn bitmap_scan_committed_region() {
        let bitmap = bitmap_with(|bm| {
            bm.extend_to(10);
            bm.set_bit(*loc(3), true);
            bm.set_bit(*loc(7), true);
        });

        assert_eq!(next_candidate(&bitmap, loc(0), 10), Some(loc(3)));
        assert_eq!(next_candidate(&bitmap, loc(4), 10), Some(loc(7)));
        assert_eq!(next_candidate(&bitmap, loc(8), 10), None);
        assert_eq!(next_candidate(&bitmap, loc(0), 5), Some(loc(3)));
        assert_eq!(next_candidate(&bitmap, loc(4), 5), None);
    }

    #[test]
    fn bitmap_scan_transitions_into_tail() {
        let bitmap = bitmap_with(|bm| {
            bm.extend_to(5);
            bm.set_bit(*loc(2), true);
        });

        assert_eq!(next_candidate(&bitmap, loc(0), 8), Some(loc(2)));
        assert_eq!(next_candidate(&bitmap, loc(3), 8), Some(loc(5)));
        assert_eq!(next_candidate(&bitmap, loc(6), 8), Some(loc(6)));
        assert_eq!(next_candidate(&bitmap, loc(8), 8), None);
    }

    #[test]
    fn bitmap_scan_after_prune() {
        let bitmap = bitmap_with(|bm| {
            bm.extend_to(BITMAP_CHUNK_BITS * 3);
            bm.set_bit(*loc(BITMAP_CHUNK_BITS * 2 + 5), true);
            bm.prune_to_bit(BITMAP_CHUNK_BITS * 2);
        });

        assert_eq!(
            commonware_utils::bitmap::Readable::pruned_chunks(&bitmap),
            2
        );
        assert_eq!(
            next_candidate(&bitmap, loc(BITMAP_CHUNK_BITS * 2), BITMAP_CHUNK_BITS * 3),
            Some(loc(BITMAP_CHUNK_BITS * 2 + 5))
        );
    }

    #[test]
    fn bitmap_scan_after_truncate() {
        let bitmap = bitmap_with(|bm| {
            bm.extend_to(BITMAP_CHUNK_BITS * 2);
            bm.set_bit(*loc(BITMAP_CHUNK_BITS + 3), true);
            bm.truncate(BITMAP_CHUNK_BITS);
        });

        assert_eq!(
            commonware_utils::bitmap::Readable::<BITMAP_CHUNK_BYTES>::len(&bitmap),
            BITMAP_CHUNK_BITS
        );
        assert_eq!(next_candidate(&bitmap, loc(0), BITMAP_CHUNK_BITS), None);
    }

    /// [`Candidates::fill`] must produce the exact candidate sequence of repeatedly calling the
    /// `next_candidate` oracle, across committed bits, the committed-to-tail transition, pruned
    /// and truncated bitmaps, every batch limit, and tips below the bitmap length.
    #[test]
    fn bitmap_fill_candidates_matches_oracle() {
        let shapes: Vec<(&str, bitmap::Prunable<BITMAP_CHUNK_BYTES>)> = vec![
            ("empty", bitmap_with(|_| {})),
            (
                "committed_bits",
                bitmap_with(|bm| {
                    bm.extend_to(10);
                    bm.set_bit(3, true);
                    bm.set_bit(7, true);
                }),
            ),
            (
                "transition_into_tail",
                bitmap_with(|bm| {
                    bm.extend_to(5);
                    bm.set_bit(2, true);
                }),
            ),
            (
                "pruned",
                bitmap_with(|bm| {
                    bm.extend_to(BITMAP_CHUNK_BITS * 3);
                    bm.set_bit(BITMAP_CHUNK_BITS * 2 + 5, true);
                    bm.prune_to_bit(BITMAP_CHUNK_BITS * 2);
                }),
            ),
            (
                "truncated",
                bitmap_with(|bm| {
                    bm.extend_to(BITMAP_CHUNK_BITS * 2);
                    bm.set_bit(BITMAP_CHUNK_BITS + 3, true);
                    bm.truncate(BITMAP_CHUNK_BITS);
                }),
            ),
        ];

        for (name, bitmap) in shapes {
            let bitmap_len = bitmap::Readable::<BITMAP_CHUNK_BYTES>::len(&bitmap);
            let start = commonware_utils::bitmap::Readable::pruned_chunks(&bitmap) as u64
                * BITMAP_CHUNK_BITS;
            for tip in [
                start,
                bitmap_len.saturating_sub(2),
                bitmap_len,
                bitmap_len + 6,
            ] {
                // Oracle sequence: advance the floor one candidate at a time.
                let mut expected = Vec::new();
                let mut floor = loc(start);
                while let Some(candidate) = next_candidate(&bitmap, floor, tip) {
                    expected.push(candidate);
                    floor = loc(*candidate + 1);
                }

                for limit in 1..=expected.len().max(1) + 1 {
                    let mut actual = Vec::new();
                    let mut scan = loc(start);
                    loop {
                        let mut batch = Vec::new();
                        scan = (&bitmap).fill(scan, tip, limit, &mut batch);
                        if batch.is_empty() {
                            break;
                        }
                        actual.extend(batch);
                    }
                    assert_eq!(
                        actual, expected,
                        "shape={name} tip={tip} limit={limit} diverged from oracle"
                    );
                }
            }
        }
    }

    // Recreated keys replace their database locations when an unapplied chain is applied.
    // Fresh and recreated keys share key order. Absent deletes do not change the batch.
    macro_rules! recreated_keys_apply_pending_chain_test {
        ($name:ident, $db:ident) => {
            #[test]
            fn $name() {
                deterministic::Runner::default().start(|context| async move {
                    type TestDb = $db<
                        mmr::Family,
                        deterministic::Context,
                        sha256::Digest,
                        sha256::Digest,
                        Sha256,
                        OneCap,
                        Sequential,
                    >;

                    for existed in [false, true] {
                        let context = context.child("db").with_attribute("existed", existed);
                        let config = fixed_db_config::<OneCap>(stringify!($name));
                        let db = TestDb::init(context, config, None).await.unwrap();
                        let key = |i| colliding_digest(0xA0, i);
                        let value = |i| colliding_digest(0xB0, i);

                        let mut seed = db
                            .new_batch()
                            .write(key(6), Some(value(6)))
                            .write(key(8), Some(value(8)));
                        if existed {
                            seed = seed.write(key(2), Some(value(2)));
                        }
                        let seed = seed.merkleize(&db).await.unwrap();
                        let base_loc = lookup_sorted(&seed.diff, &key(2)).and_then(DiffEntry::loc);
                        assert_eq!(base_loc.is_some(), existed);
                        let db = db.apply_batch(seed).await.unwrap();

                        // The nearest ancestor deletes a key that an older ancestor updated
                        // or created. Its recreation must retain the original committed base.
                        let grandparent = db
                            .new_batch()
                            .write(key(2), Some(value(20)))
                            .merkleize(&db)
                            .await
                            .unwrap();
                        let parent = grandparent
                            .new_batch::<Sha256>()
                            .write(key(2), None)
                            .write(key(6), None)
                            .merkleize(&db)
                            .await
                            .unwrap();
                        let creates = || {
                            parent
                                .new_batch::<Sha256>()
                                .write(key(4), Some(value(34)))
                                .write(key(2), Some(value(32)))
                                .write(key(0), Some(value(30)))
                        };
                        let without_deletes = creates().merkleize(&db).await.unwrap();
                        let child = creates()
                            .write(key(3), None)
                            .write(key(6), None)
                            .merkleize(&db)
                            .await
                            .unwrap();

                        let (_, ops) = child.operations();
                        assert_eq!(child.root(), without_deletes.root());
                        assert_eq!(*ops, *without_deletes.operations().1);
                        assert_eq!(
                            ops[..3].iter().map(OperationTrait::key).collect::<Vec<_>>(),
                            vec![Some(&key(0)), Some(&key(2)), Some(&key(4))]
                        );
                        assert!(!ops.iter().any(OperationTrait::is_delete));

                        // Apply the entire chain at once, because applying the deletion first
                        // would remove the key's database location and mask a lost base location.
                        let db = db.apply_batch(Arc::clone(&child)).await.unwrap();
                        for i in [0, 2, 4] {
                            assert_eq!(db.get(&key(i)).await.unwrap(), Some(value(30 + i)));
                        }
                        assert_eq!(db.get(&key(8)).await.unwrap(), Some(value(8)));
                        for i in [3, 6] {
                            assert_eq!(db.get(&key(i)).await.unwrap(), None);
                        }
                        assert_eq!(db.active_keys, 4);
                        assert_eq!(db.index.items(), 4);
                        if let Some(base_loc) = base_loc {
                            assert!(!db.bitmap.get_bit(*base_loc));
                        }
                        for (i, expected_base) in [(0, None), (2, base_loc), (4, None)] {
                            let entry = lookup_sorted(&child.diff, &key(i)).unwrap();
                            assert_eq!(entry.base_old_loc(), expected_base);
                        }
                        db.destroy().await.unwrap();
                    }
                });
            }
        };
    }

    recreated_keys_apply_pending_chain_test!(
        unordered_recreated_keys_apply_pending_chain,
        UnorderedFixedDb
    );
    recreated_keys_apply_pending_chain_test!(
        ordered_recreated_keys_apply_pending_chain,
        OrderedFixedDb
    );

    /// `operations()` must cover exactly the batch's own applied range and match the
    /// operations a post-apply `historical_proof` recovers from the log, including
    /// the floor walk's moves and the trailing commit, for a db-based batch and for a chained
    /// batch applied after its ancestor.
    #[test]
    fn operations_match_applied_log() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("operations-match-applied-log");
            let db = TestDb::init(context, config, None).await.unwrap();

            let key_a = Sha256::hash(&[b"operations-a"]);
            let key_b = Sha256::hash(&[b"operations-b"]);

            let seed = db
                .new_batch()
                .write(key_a, Some(Sha256::hash(&[b"seed-a"])))
                .write(key_b, Some(Sha256::hash(&[b"seed-b"])))
                .merkleize(&db)
                .await
                .unwrap();
            let (seed_start, seed_ops) = seed.operations();
            let seed_root = seed.root();
            let seed_proof = seed.proof(&db).unwrap();
            let seed_pins = seed.pinned_nodes(&db).unwrap();
            let applied_start = db.bounds().end;
            let db = db.apply_batch(seed).await.unwrap();
            let seed_range = applied_start..db.bounds().end;
            assert_eq!(seed_start, seed_range.start);
            assert_eq!(*seed_start + seed_ops.len() as u64, *seed_range.end);

            // A chained batch's operations are its own suffix only, even though it was
            // merkleized on top of an unapplied ancestor.
            let parent = db
                .new_batch()
                .write(key_a, Some(Sha256::hash(&[b"parent-a"])))
                .merkleize(&db)
                .await
                .unwrap();
            let child = parent
                .new_batch::<Sha256>()
                .write(key_b, Some(Sha256::hash(&[b"child-b"])))
                .merkleize(&db)
                .await
                .unwrap();
            let (parent_start, parent_ops) = parent.operations();
            let (child_start, child_ops) = child.operations();
            let (parent_root, child_root) = (parent.root(), child.root());
            let (parent_proof, child_proof) =
                (parent.proof(&db).unwrap(), child.proof(&db).unwrap());
            let (parent_pins, child_pins) = (
                parent.pinned_nodes(&db).unwrap(),
                child.pinned_nodes(&db).unwrap(),
            );
            let applied_start = db.bounds().end;
            let db = db.apply_batch(parent).await.unwrap();
            let parent_range = applied_start..db.bounds().end;

            // With the database at the parent's tip, the child's proof and pinned nodes are
            // unchanged.
            assert_eq!(child.proof(&db).unwrap(), child_proof);
            assert_eq!(child.pinned_nodes(&db).unwrap(), child_pins);
            let applied_start = db.bounds().end;
            let db = db.apply_batch(child).await.unwrap();
            let child_range = applied_start..db.bounds().end;
            assert_eq!(parent_start, parent_range.start);
            assert_eq!(*parent_start + parent_ops.len() as u64, *parent_range.end);
            assert_eq!(child_start, child_range.start);
            assert_eq!(*child_start + child_ops.len() as u64, *child_range.end);

            // A write-free batch still captures its commit-only suffix.
            let empty = db.new_batch().merkleize(&db).await.unwrap();
            let (empty_start, empty_ops) = empty.operations();
            let (empty_root, empty_proof) = (empty.root(), empty.proof(&db).unwrap());
            let empty_pins = empty.pinned_nodes(&db).unwrap();
            let applied_start = db.bounds().end;
            let db = db.apply_batch(empty).await.unwrap();
            let empty_range = applied_start..db.bounds().end;
            assert_eq!(empty_start, empty_range.start);
            assert_eq!(*empty_start + empty_ops.len() as u64, *empty_range.end);

            // Every captured delta and proof must match what the log recovers for its
            // range, and verify against the batch's own root with and without the pins.
            for (start, ops, proof, pins, root) in [
                (seed_start, seed_ops, seed_proof, seed_pins, seed_root),
                (
                    parent_start,
                    parent_ops,
                    parent_proof,
                    parent_pins,
                    parent_root,
                ),
                (child_start, child_ops, child_proof, child_pins, child_root),
                (empty_start, empty_ops, empty_proof, empty_pins, empty_root),
            ] {
                let len = core::num::NonZeroU64::new(ops.len() as u64).unwrap();
                let end = Location::new(*start + ops.len() as u64);
                let (log_proof, log_ops) = db.historical_proof(end, start, len).await.unwrap();
                assert_eq!(log_ops, *ops);
                assert_eq!(log_proof, proof);
                assert!(proof.verify::<Sha256, _>(start, ops.iter(), &root));
                assert!(proof.verify_with_pinned_nodes::<Sha256, _>(
                    start,
                    ops.iter(),
                    &pins,
                    &root
                ));
            }

            // Flushing the applied batch prunes the store to its peaks. The late batch's base is
            // mid-mountain, so its artifacts return `ElementPruned` rather than unverifiable data.
            let late = db
                .new_batch()
                .write(key_a, Some(Sha256::hash(&[b"late-a"])))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(Arc::clone(&late)).await.unwrap();
            let db = db.commit().await.unwrap();
            assert!(matches!(
                late.proof(&db),
                Err(crate::qmdb::Error::Merkle(
                    crate::merkle::Error::ElementPruned(_)
                ))
            ));
            assert!(matches!(
                late.pinned_nodes(&db),
                Err(crate::qmdb::Error::Merkle(
                    crate::merkle::Error::ElementPruned(_)
                ))
            ));

            // A batch built on the flushed store reads every node below it from the pinned peaks.
            let flushed = db
                .new_batch()
                .write(key_b, Some(Sha256::hash(&[b"flushed-b"])))
                .merkleize(&db)
                .await
                .unwrap();
            let (flushed_start, flushed_ops) = flushed.operations();
            let flushed_root = flushed.root();
            let flushed_proof = flushed.proof(&db).unwrap();
            let flushed_pins = flushed.pinned_nodes(&db).unwrap();
            assert!(flushed_proof.verify_with_pinned_nodes::<Sha256, _>(
                flushed_start,
                flushed_ops.iter(),
                &flushed_pins,
                &flushed_root
            ));
            let applied_start = db.bounds().end;
            let db = db.apply_batch(flushed).await.unwrap();
            let flushed_range = applied_start..db.bounds().end;
            assert_eq!(flushed_start, flushed_range.start);
            assert_eq!(
                *flushed_start + flushed_ops.len() as u64,
                *flushed_range.end
            );

            db.destroy().await.unwrap();
        });
    }

    #[test]
    fn apply_batch_merges_committed_and_uncommitted_overlaps() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("mixed-ancestor-overlaps");
            let db = TestDb::init(context, config, None).await.unwrap();

            let key_update = Sha256::hash(&[b"update-through-all-layers"]);
            let key_recreate_then_delete = Sha256::hash(&[b"recreate-then-delete"]);
            let key_delete_from_uncommitted = Sha256::hash(&[b"delete-from-uncommitted"]);
            let key_uncommitted_create = Sha256::hash(&[b"uncommitted-create"]);

            let seed = db
                .new_batch()
                .write(key_update, Some(Sha256::hash(&[b"seed-update"])))
                .write(
                    key_recreate_then_delete,
                    Some(Sha256::hash(&[b"seed-recreate"])),
                )
                .write(
                    key_delete_from_uncommitted,
                    Some(Sha256::hash(&[b"seed-delete"])),
                )
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();

            let applied = db
                .new_batch()
                .write(key_update, Some(Sha256::hash(&[b"committed-update"])))
                .write(key_recreate_then_delete, None)
                .write(
                    key_delete_from_uncommitted,
                    Some(Sha256::hash(&[b"committed-delete-base"])),
                )
                .merkleize(&db)
                .await
                .unwrap();

            let pending = applied
                .new_batch::<Sha256>()
                .write(key_update, Some(Sha256::hash(&[b"uncommitted-update"])))
                .write(
                    key_recreate_then_delete,
                    Some(Sha256::hash(&[b"uncommitted-recreate"])),
                )
                .write(key_delete_from_uncommitted, None)
                .write(
                    key_uncommitted_create,
                    Some(Sha256::hash(&[b"uncommitted-create"])),
                )
                .merkleize(&db)
                .await
                .unwrap();

            let final_update = Sha256::hash(&[b"child-update"]);
            let child = pending
                .new_batch::<Sha256>()
                .write(key_update, Some(final_update))
                .write(key_recreate_then_delete, None)
                .merkleize(&db)
                .await
                .unwrap();
            let expected_root = child.root();

            // Apply only the first ancestor. Applying the child must combine applied
            // fixups from that ancestor with the unapplied parent diff.
            let db = db.apply_batch(applied).await.unwrap();
            let db = db.apply_batch(child).await.unwrap();

            assert_eq!(db.root(), expected_root);
            assert_eq!(db.get(&key_update).await.unwrap(), Some(final_update));
            assert_eq!(db.get(&key_recreate_then_delete).await.unwrap(), None);
            assert_eq!(db.get(&key_delete_from_uncommitted).await.unwrap(), None);
            assert_eq!(
                db.get(&key_uncommitted_create).await.unwrap(),
                Some(Sha256::hash(&[b"uncommitted-create"]))
            );

            db.destroy().await.unwrap();
        });
    }

    /// A child batch must read and merkleize identically whether its parent is unapplied or
    /// already applied.
    #[test]
    fn merkleize_after_compatible_ancestor_apply_matches() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("resume-after-apply");
            let db = TestDb::init(context, config, None).await.unwrap();

            // Seed with churn so floor maintenance has real work at every
            // later merkleize.
            let hot = Sha256::hash(&[b"hot"]);
            let cold = Sha256::hash(&[b"cold"]);
            let doomed = Sha256::hash(&[b"doomed"]);
            let untouched = Sha256::hash(&[b"untouched"]);
            let untouched_value = Sha256::hash(&[b"untouched-value"]);
            let mut db = db;
            for round in 0u64..4 {
                let batch = db
                    .new_batch()
                    .write(hot, Some(Sha256::hash(&[&round.to_be_bytes()])))
                    .write(cold, Some(Sha256::hash(&[b"cold-value"])))
                    .write(doomed, (round % 2 == 0).then_some(Sha256::hash(&[b"d"])))
                    .write(untouched, Some(untouched_value))
                    .merkleize(&db)
                    .await
                    .unwrap();
                db = db.apply_batch(batch).await.unwrap();
            }

            // The children's parent, merkleized but not yet applied.
            let parent_write = Sha256::hash(&[b"parent-write"]);
            let parent = db
                .new_batch()
                .write(hot, Some(parent_write))
                .write(doomed, None)
                .merkleize(&db)
                .await
                .unwrap();

            // Two identical children built on the unapplied parent.
            let child_write = Sha256::hash(&[b"child-write"]);
            let build = |parent: &Arc<MerkleizedBatch<_, _, _, _>>| {
                parent
                    .new_batch::<Sha256>()
                    .write(cold, Some(child_write))
                    .write(hot, Some(child_write))
            };

            // Path A. The child merkleizes while its parent is unapplied. Capture its root and a
            // read of a key that no batch in the chain touches, so the database answers the read.
            let child_pre = build(&parent);
            let read_pre = child_pre.get(&untouched, &db).await.unwrap();
            assert_eq!(read_pre, Some(untouched_value));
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
                "merkleize must not depend on whether the parent is applied",
            );

            // The post-merkleized child applies cleanly and lands the same root.
            let db = db.apply_batch(child_post).await.unwrap();
            assert_eq!(db.root(), root_pre);
            assert_eq!(db.get(&hot).await.unwrap(), Some(child_write));
            assert_eq!(db.get(&cold).await.unwrap(), Some(child_write));
            assert_eq!(db.get(&doomed).await.unwrap(), None);

            db.destroy().await.unwrap();
        });
    }

    /// A batch built before a prune must keep reading and merkleizing after it. Pruning discards
    /// only inactive operations below the inactivity floor and leaves the root unchanged.
    #[test]
    fn batch_reads_and_merkleizes_across_a_prune() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("prune-under-batch");
            let db = TestDb::init(context, config, None).await.unwrap();

            // Churn so the inactivity floor advances and history is prunable.
            let hot = Sha256::hash(&[b"hot"]);
            let cold = Sha256::hash(&[b"cold"]);
            let mut db = db;
            for round in 0u64..8 {
                let batch = db
                    .new_batch()
                    .write(hot, Some(Sha256::hash(&[&round.to_be_bytes()])))
                    .write(cold, Some(Sha256::hash(&[b"cold-value"])))
                    .merkleize(&db)
                    .await
                    .unwrap();
                db = db.apply_batch(batch).await.unwrap();
            }
            let floor = db.inactivity_floor();
            assert!(*floor > 0, "the test needs prunable history");

            // A batch built before the prune, plus the reference values it must
            // still produce afterward.
            let write = Sha256::hash(&[b"write"]);
            let build = || db.new_batch().write(hot, Some(write));
            let reference = build();
            let read_before = reference.get(&cold, &db).await.unwrap();
            let root_before = reference.merkleize(&db).await.unwrap().root();
            let batch = build();

            let db = db.prune(floor).await.unwrap();
            assert!(*db.bounds().start > 0, "the prune must remove history");

            assert_eq!(
                batch.get(&cold, &db).await.unwrap(),
                read_before,
                "a database read must not change across the prune",
            );
            let merkleized = batch.merkleize(&db).await.unwrap();
            assert_eq!(
                merkleized.root(),
                root_before,
                "pruning must not change what the batch merkleizes to",
            );

            // It still applies, because pruning leaves the database's size and root unchanged.
            let db = db.apply_batch(merkleized).await.unwrap();
            assert_eq!(db.get(&hot).await.unwrap(), Some(write));

            db.destroy().await.unwrap();
        });
    }

    /// Once one of two siblings is applied, reads through the other return `StaleRead` and
    /// merkleizing a child of it returns `StaleBatch`. The siblings write the same key with
    /// different values, and only `winner` writes `winner_only`, so an unchecked read through
    /// `loser` would mix both siblings' writes.
    #[test]
    fn stale_fork_reads_and_merkleizes_refuse() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("stale-fork");
            let db = TestDb::init(context, config, None).await.unwrap();

            let hot = Sha256::hash(&[b"hot"]);
            let cold = Sha256::hash(&[b"cold"]);
            let winner_only = Sha256::hash(&[b"winner-only"]);
            let mut db = db;
            for round in 0u64..4 {
                let batch = db
                    .new_batch()
                    .write(hot, Some(Sha256::hash(&[&round.to_be_bytes()])))
                    .write(cold, Some(Sha256::hash(&[b"cold-value"])))
                    .merkleize(&db)
                    .await
                    .unwrap();
                db = db.apply_batch(batch).await.unwrap();
            }

            // Two sibling batches built on the database. Only `winner` touches `winner_only`.
            let winner_write = Sha256::hash(&[b"winner"]);
            let winner = db
                .new_batch()
                .write(hot, Some(winner_write))
                .write(winner_only, Some(winner_write))
                .merkleize(&db)
                .await
                .unwrap();
            let loser_write = Sha256::hash(&[b"loser"]);
            let loser = db
                .new_batch()
                .write(hot, Some(loser_write))
                .merkleize(&db)
                .await
                .unwrap();

            // A child of `loser` built before anything is applied reads and merkleizes normally.
            let child_write = Sha256::hash(&[b"child"]);
            let build = || loser.new_batch::<Sha256>().write(cold, Some(child_write));
            let before = build();
            assert_eq!(before.get(&hot, &db).await.unwrap(), Some(loser_write));
            assert_eq!(before.get(&winner_only, &db).await.unwrap(), None);
            before.merkleize(&db).await.unwrap();

            // Apply `winner`. The chain of `loser` is stale, so reads through its child return
            // `StaleRead` and merkleizing the child returns `StaleBatch`, for keys the chain's
            // diffs cover and keys they do not.
            let child = build();
            let db = db.apply_batch(winner).await.unwrap();
            assert!(matches!(
                child.get(&hot, &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));
            assert!(matches!(
                child.get(&winner_only, &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));
            assert!(matches!(
                child.get_many(&[&hot, &cold], &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));
            assert!(matches!(
                child.stage(&[&hot], &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));
            let child = build();
            assert!(matches!(
                child.merkleize(&db).await,
                Err(crate::qmdb::Error::StaleBatch)
            ));

            // Reads through `loser` itself return `StaleRead` too, and validating it for apply
            // returns `StaleBatch`.
            assert!(matches!(
                loser.get(&hot, &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));
            assert!(matches!(
                db.validate_batch(&loser),
                Err(crate::qmdb::Error::StaleBatch)
            ));

            db.destroy().await.unwrap();
        });
    }

    /// Applying a batch's child moves the database to a state outside the parent's chain, so
    /// reads through the parent return `StaleRead` while the child keeps reading.
    #[test]
    fn descendant_apply_makes_parent_reads_stale() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("descendant-apply");
            let db = TestDb::init(context, config, None).await.unwrap();

            let key = Sha256::hash(&[b"key"]);
            let parent_write = Sha256::hash(&[b"parent"]);
            let parent = db
                .new_batch()
                .write(key, Some(parent_write))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(parent.get(&key, &db).await.unwrap(), Some(parent_write));
            let child_write = Sha256::hash(&[b"child"]);
            let child = parent
                .new_batch::<Sha256>()
                .write(key, Some(child_write))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(child.clone()).await.unwrap();
            assert_eq!(child.get(&key, &db).await.unwrap(), Some(child_write));
            assert!(matches!(
                parent.get(&key, &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));
            assert!(matches!(
                parent.get_many(&[&key], &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));

            db.destroy().await.unwrap();
        });
    }

    /// After a sibling is applied, staged batches built on the other sibling return `StaleRead` at
    /// expand and `StaleBatch` at merkleize, and reads through the other sibling's child return
    /// `StaleRead` even with no keys.
    #[test]
    fn staged_and_empty_reads_refuse_on_stale_fork() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("staged-stale-fork");
            let db = TestDb::init(context, config, None).await.unwrap();

            let hot = Sha256::hash(&[b"hot"]);
            let seed = db
                .new_batch()
                .write(hot, Some(Sha256::hash(&[b"seed"])))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();

            // Two sibling batches built on the database, with staged handles and an idle child
            // built on `loser` beforehand.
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
            let (staged_expand, _) = loser
                .new_batch::<Sha256>()
                .stage(&[&hot], &db)
                .await
                .unwrap();
            let (staged_merkleize, _) = loser
                .new_batch::<Sha256>()
                .stage(&[&hot], &db)
                .await
                .unwrap();
            let idle = loser.new_batch::<Sha256>();

            let db = db.apply_batch(winner).await.unwrap();

            // The staged batches return `StaleRead` at expand and `StaleBatch` at merkleize.
            assert!(matches!(
                staged_expand.expand(&[&hot], &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));
            assert!(matches!(
                staged_merkleize
                    .merkleize(vec![Slot::Keep], vec![], &db)
                    .await,
                Err(crate::qmdb::Error::StaleBatch)
            ));

            // Reads of no keys still return `StaleRead`.
            let no_keys: [&sha256::Digest; 0] = [];
            assert!(matches!(
                idle.get_many(&no_keys, &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));
            assert!(matches!(
                idle.stage(&no_keys, &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));

            db.destroy().await.unwrap();
        });
    }

    /// Reads through a sibling with the same operation count still return `StaleRead`, because
    /// states are compared by size and root.
    #[test]
    fn equal_size_sibling_reads_refuse() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("equal-size-sibling");
            let db = TestDb::init(context, config, None).await.unwrap();

            let hot = Sha256::hash(&[b"hot"]);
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
            assert_eq!(winner.bounds().tip.size, loser.bounds().tip.size);
            assert_ne!(winner.root(), loser.root());

            let db = db.apply_batch(winner).await.unwrap();
            assert!(matches!(
                loser.get(&hot, &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));
            assert!(matches!(
                loser.new_batch::<Sha256>().merkleize(&db).await,
                Err(crate::qmdb::Error::StaleBatch)
            ));

            db.destroy().await.unwrap();
        });
    }

    /// A batch's proof and pinned nodes return `StaleRead` once a sibling is applied.
    #[test]
    fn proof_refused_after_sibling_apply() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("proof-sibling");
            let db = TestDb::init(context, config, None).await.unwrap();

            // Two siblings write the same key with different values.
            let key = Sha256::hash(&[b"key"]);
            let batch = db
                .new_batch()
                .write(key, Some(Sha256::hash(&[b"batch"])))
                .merkleize(&db)
                .await
                .unwrap();
            let sibling = db
                .new_batch()
                .write(key, Some(Sha256::hash(&[b"sibling"])))
                .merkleize(&db)
                .await
                .unwrap();
            assert!(batch.proof(&db).is_ok());
            assert!(batch.pinned_nodes(&db).is_ok());

            // Applying the sibling moves the database off the batch's chain.
            let db = db.apply_batch(sibling).await.unwrap();
            assert!(matches!(
                batch.proof(&db),
                Err(crate::qmdb::Error::StaleRead)
            ));
            assert!(matches!(
                batch.pinned_nodes(&db),
                Err(crate::qmdb::Error::StaleRead)
            ));
            db.destroy().await.unwrap();
        });
    }

    /// Reads stay exact after the ancestor batches are dropped, because merkleization retains
    /// their diffs and operations. Every ancestor write, including a delete, must resolve from a
    /// retained diff, since the database has applied none of them.
    #[test]
    fn dropped_ancestor_reads_stay_exact() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("dropped-ancestors");
            let db = TestDb::init(context, config, None).await.unwrap();

            // Seed the database with a key the chain deletes and one it never touches.
            let doomed = Sha256::hash(&[b"doomed"]);
            let untouched = Sha256::hash(&[b"untouched"]);
            let untouched_value = Sha256::hash(&[b"untouched-value"]);
            let seed = db
                .new_batch()
                .write(doomed, Some(Sha256::hash(&[b"doomed-value"])))
                .write(untouched, Some(untouched_value))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();

            // A three-level unapplied chain. A deletes the seeded key.
            let key_a = Sha256::hash(&[b"key-a"]);
            let value_a = Sha256::hash(&[b"value-a"]);
            let key_b = Sha256::hash(&[b"key-b"]);
            let value_b = Sha256::hash(&[b"value-b"]);
            let key_c = Sha256::hash(&[b"key-c"]);
            let value_c = Sha256::hash(&[b"value-c"]);
            let a = db
                .new_batch()
                .write(key_a, Some(value_a))
                .write(doomed, None)
                .merkleize(&db)
                .await
                .unwrap();
            let b = a
                .new_batch::<Sha256>()
                .write(key_b, Some(value_b))
                .merkleize(&db)
                .await
                .unwrap();
            let c = b
                .new_batch::<Sha256>()
                .write(key_c, Some(value_c))
                .merkleize(&db)
                .await
                .unwrap();
            let child = c.new_batch::<Sha256>();
            drop(a);
            drop(b);

            // The merkleized batch and its unmerkleized child both resolve every
            // ancestor write from the retained diffs.
            for (key, expected) in [
                (key_a, Some(value_a)),
                (doomed, None),
                (key_b, Some(value_b)),
                (key_c, Some(value_c)),
                (untouched, Some(untouched_value)),
            ] {
                assert_eq!(c.get(&key, &db).await.unwrap(), expected);
                assert_eq!(child.get(&key, &db).await.unwrap(), expected);
            }
            let keys = [&key_a, &doomed, &key_b, &key_c, &untouched];
            let expected = vec![
                Some(value_a),
                None,
                Some(value_b),
                Some(value_c),
                Some(untouched_value),
            ];
            assert_eq!(c.get_many(&keys, &db).await.unwrap(), expected);
            assert_eq!(child.get_many(&keys, &db).await.unwrap(), expected);

            // Staging and expansion also read the retained diffs and operations. Merkleizing
            // returns `StaleBatch` until the dropped ancestors are applied, because it reaches
            // ancestors through weak links, which fail once their handles are dropped.
            let (staged, values) = child.stage(&keys, &db).await.unwrap();
            assert_eq!(values, expected);
            let (staged, _, values) = staged.expand(&keys, &db).await.unwrap();
            assert_eq!(values, expected);
            let slots = vec![Slot::Keep; staged.len()];
            assert!(matches!(
                staged.merkleize(slots, vec![], &db).await,
                Err(crate::qmdb::Error::StaleBatch)
            ));
            assert!(matches!(
                c.new_batch::<Sha256>().merkleize(&db).await,
                Err(crate::qmdb::Error::StaleBatch)
            ));
            let child = c.new_batch::<Sha256>();

            // Applying the chain lands the same values the reads reported.
            let db = db.apply_batch(c).await.unwrap();
            assert_eq!(db.get(&key_a).await.unwrap(), Some(value_a));
            assert_eq!(db.get(&doomed).await.unwrap(), None);
            assert_eq!(db.get(&key_b).await.unwrap(), Some(value_b));
            assert_eq!(db.get(&key_c).await.unwrap(), Some(value_c));
            assert_eq!(db.get(&untouched).await.unwrap(), Some(untouched_value));
            child.merkleize(&db).await.unwrap();

            db.destroy().await.unwrap();
        });
    }

    /// Holds the floor and drops the handles it owns when merkleization asks for its limits. By
    /// then the batch has collected its ancestors, and it has yet to merkleize its journal batch.
    struct ReleaseAtLimits<T>(Cell<Vec<T>>);

    impl<F: Family, K, V, T> Policy<F, K, V> for ReleaseAtLimits<T> {
        fn evicts(&self) -> bool {
            false
        }

        fn limits(&self, _: usize) -> Limits {
            drop(self.0.take());
            Limits {
                entries: 0,
                skips: 0,
            }
        }

        /// Not called with zero `entries`.
        fn decide<'a>(&mut self, entry: Entry<'a, F, K, V>) -> Decision<'a, V> {
            entry.stop()
        }
    }

    /// A batch retains the operations of every ancestor whose diff it retains, even when the last
    /// other handles to those ancestors are dropped while it is merkleized.
    #[test]
    fn ancestors_dropped_during_merkleize_keep_their_operations() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("dropped-during-merkleize");
            let db = AnyUnordered::init(context, config, None).await.unwrap();
            let key = |i: u8| Sha256::hash(&[&[b'k', i]]);
            let value = |i: u8| Sha256::hash(&[&[b'v', i]]);

            // A three-level unapplied chain and its child. Each batch writes its own key.
            let a = db
                .new_batch()
                .write(key(0), Some(value(0)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let b = a
                .new_batch::<Sha256>()
                .write(key(1), Some(value(1)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let c = b
                .new_batch::<Sha256>()
                .write(key(2), Some(value(2)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let child = c.new_batch::<Sha256>().write(key(3), Some(value(3)));
            let chain = [&a, &b, &c].map(Arc::downgrade);

            // The policy owns the only handles to the chain and drops them during merkleization.
            let mut policy = ReleaseAtLimits(Cell::new(vec![a, b, c]));
            let leaf = child.merkleize_with(&db, &mut policy).await.unwrap();
            assert!(chain.iter().all(|batch| batch.upgrade().is_none()));

            // The leaf retains all three diffs and the operations their entries name.
            assert_eq!(leaf.ancestor_diffs.len(), 3);
            assert_eq!(leaf.journal_batch.ancestor_items.len(), 3);
            let keys: Vec<_> = (0..4).map(key).collect();
            let expected: Vec<_> = (0..4).map(|i| Some(value(i))).collect();
            assert_eq!(leaf.get_many(&keys, &db).await.unwrap(), expected);
            let (_, values) = leaf.new_batch::<Sha256>().stage(&keys, &db).await.unwrap();
            assert_eq!(values, expected);

            // Applying the leaf applies the dropped ancestors from the operations it retains.
            let db = db.apply_batch(leaf).await.unwrap();
            assert_eq!(db.get_many(&keys).await.unwrap(), expected);
            db.destroy().await.unwrap();
        });
    }

    /// For every active entry of every diff `batch` retains, assert that the update the entry
    /// names has the entry's key and the value that key had after the diff's own batch. `states`
    /// maps each batch's tip to the keys and values after it.
    fn assert_entries_name_their_updates<F, D, U, S>(
        batch: &MerkleizedBatch<F, D, U, S>,
        states: &BTreeMap<Location<F>, BTreeMap<U::Key, U::Value>>,
    ) where
        F: Family,
        D: Digest,
        U: update::Update<Value: PartialEq + Debug>,
        S: Strategy,
    {
        let diffs = iter::once(&batch.diff).chain(&batch.ancestor_diffs);
        let tips = iter::once(&batch.bounds.tip).chain(&batch.bounds.ancestors);
        for (diff, tip) in diffs.zip(tips) {
            let state = &states[&tip.size];
            for (key, entry) in diff.iter() {
                if let Some(loc) = entry.loc() {
                    let update = batch.update_at(loc);
                    assert_eq!(update.key(), key, "wrong update at {loc}");
                    assert_eq!(Some(update.value()), state.get(key), "wrong value at {loc}");
                }
            }
        }
    }

    /// Assert that `batch` returns the next and the previous `live` key of each of `keys`.
    async fn assert_neighbors(
        batch: &MerkleizedBatch<
            mmr::Family,
            sha256::Digest,
            update::Ordered<sha256::Digest, FixedEncoding<sha256::Digest>>,
            Sequential,
        >,
        db: &AnyOrdered,
        live: &BTreeMap<sha256::Digest, sha256::Digest>,
        keys: &[sha256::Digest],
    ) {
        for key in keys {
            let next = live.keys().find(|candidate| *candidate > key).copied();
            let prev = live.keys().rfind(|candidate| *candidate < key).copied();
            assert_eq!(batch.get_next_key(key, db).await.unwrap(), next);
            assert_eq!(batch.get_prev_key(key, db).await.unwrap(), prev);
        }
    }

    /// What happens to the oldest batch of the chain before the leaf is merkleized.
    #[derive(Clone, Copy)]
    enum Oldest {
        /// It stays unapplied and held.
        Pending,
        /// It is applied and kept only as a detached clone, so the leaf retains its operations
        /// but not its diff.
        Detached,
        /// It is applied and still held, so reads still consult its diff.
        Applied,
    }

    /// Reads through the leaf of each chain shape take each value from the update its diff entry
    /// names. `$neighbors` and `$links` check an ordered database's neighbor reads and links.
    macro_rules! retained_updates_serve_reads {
        ($name:ident, $db:ty $(, $neighbors:ident, $links:ident)?) => {
            #[test]
            fn $name() {
                async fn run<P>(context: deterministic::Context, mut policy: P)
                where
                    P: Policy<mmr::Family, sha256::Digest, sha256::Digest>,
                {
                    type TestDb = $db;
                    let key = |i: u8| Sha256::hash(&[&[b'k', i]]);
                    let value = |batch: u8, i: u8| Sha256::hash(&[&[b'v', batch, i]]);
                    let keys: Vec<_> = (0..14).map(key).collect();

                    // Each batch's writes, as a key and whether the write is a put. Later
                    // batches rewrite keys of earlier ones, delete a key an earlier batch
                    // created and recreate one it deleted. Only the oldest batch writes key 13.
                    // The last batch is the leaf the reads go through.
                    let batches: [&[(u8, bool)]; 6] = [
                        &[(0, true), (1, true), (2, false), (10, true), (13, true)],
                        &[(0, true), (11, true)],
                        &[],
                        &[(10, false), (2, true), (3, true)],
                        &[(1, true)],
                        &[(0, true), (12, true), (4, false)],
                    ];

                    for (name, view, oldest, cloned) in [
                        ("direct", false, Oldest::Pending, false),
                        ("direct_detached", false, Oldest::Detached, false),
                        ("direct_applied", false, Oldest::Applied, false),
                        ("direct_cloned", false, Oldest::Pending, true),
                        ("view", true, Oldest::Pending, false),
                        ("view_detached", true, Oldest::Detached, false),
                        ("view_applied", true, Oldest::Applied, false),
                    ] {
                        let config = fixed_db_config::<OneCap>(name);
                        let mut db = TestDb::init(context.child(name), config, None)
                            .await
                            .unwrap();

                        // Seed the database with keys the chain rewrites, deletes and never
                        // writes.
                        let mut live = BTreeMap::new();
                        let seed = (0..8).fold(db.new_batch(), |batch, i| {
                            live.insert(key(i), value(0, i));
                            batch.write(key(i), Some(value(0, i)))
                        });
                        let seed = seed.merkleize_with(&db, &mut policy).await.unwrap();
                        db = db.apply_batch(seed).await.unwrap();

                        // The keys and values after each batch of the chain, by the batch's tip.
                        let mut states = BTreeMap::new();
                        let mut held = Vec::new();
                        if view {
                            let root = db.to_batch();
                            states.insert(root.bounds.tip.size, live.clone());
                            held.push(root);
                        }
                        let mut detached = None;
                        for (n, writes) in (1u8..).zip(batches) {
                            // Before the leaf is built, apply the oldest batch as `oldest` says.
                            if usize::from(n) == batches.len() {
                                match oldest {
                                    Oldest::Pending => {}
                                    Oldest::Detached => {
                                        let first = held.remove(usize::from(view));
                                        db = db.apply_batch(Arc::clone(&first)).await.unwrap();
                                        detached = Some(Arc::new((*first).clone()));
                                    }
                                    Oldest::Applied => {
                                        let first = Arc::clone(&held[usize::from(view)]);
                                        db = db.apply_batch(first).await.unwrap();
                                    }
                                }
                            }
                            let batch = held.last().map_or_else(
                                || db.new_batch(),
                                |parent| parent.new_batch::<Sha256>(),
                            );
                            let batch = writes.iter().fold(batch, |batch, &(i, put)| {
                                if put {
                                    live.insert(key(i), value(n, i));
                                } else {
                                    live.remove(&key(i));
                                }
                                batch.write(key(i), put.then(|| value(n, i)))
                            });
                            let batch = batch.merkleize_with(&db, &mut policy).await.unwrap();
                            states.insert(batch.bounds.tip.size, live.clone());

                            // A clone replaces the fourth batch, so the fifth is built on the
                            // clone. The clone shares the original's diff and operations and
                            // keeps its link to the third batch.
                            if cloned && n == 4 {
                                held.push(Arc::new((*batch).clone()));
                            } else {
                                held.push(batch);
                            }
                        }
                        let leaf = held.pop().unwrap();

                        // The batch from `to_batch` has a diff and no operations. The detached
                        // clone's operations stay retained without its diff.
                        let diffs = leaf.ancestor_diffs.len();
                        let chunks = leaf.journal_batch.ancestor_items.len();
                        assert_eq!(diffs, leaf.bounds.ancestors.len());
                        match (view, oldest) {
                            (false, Oldest::Pending | Oldest::Applied) => {
                                assert_eq!(chunks, diffs)
                            }
                            (true, Oldest::Pending | Oldest::Applied) => {
                                assert_eq!(chunks + 1, diffs)
                            }
                            (_, Oldest::Detached) => assert_eq!(chunks, diffs + 1),
                        }

                        // Reads stay exact with every handle held, after the held handles are
                        // dropped, and after the leaf is applied.
                        let expected: Vec<_> =
                            keys.iter().map(|key| live.get(key).copied()).collect();
                        for phase in 0..3 {
                            if phase == 1 {
                                held.clear();
                            } else if phase == 2 {
                                db = db.apply_batch(Arc::clone(&leaf)).await.unwrap();
                            }
                            for batch in held.iter().chain(&detached).chain([&leaf]) {
                                assert_entries_name_their_updates(batch, &states);
                            }

                            // While the handles are held, reads consult every retained diff,
                            // including an applied oldest batch's.
                            if phase == 0 {
                                assert_eq!(leaf.read_diffs(db.bounds().end).count(), diffs + 1);
                            }
                            let child = leaf.new_batch::<Sha256>();
                            for (k, v) in keys.iter().zip(&expected) {
                                assert_eq!(leaf.get(k, &db).await.unwrap(), *v);
                                assert_eq!(child.get(k, &db).await.unwrap(), *v);
                            }
                            assert_eq!(leaf.get_many(&keys, &db).await.unwrap(), expected);
                            assert_eq!(child.get_many(&keys, &db).await.unwrap(), expected);
                            let (staged, values) = child.stage(&keys, &db).await.unwrap();
                            assert_eq!(values, expected);
                            let (_, _, values) = staged.expand(&keys, &db).await.unwrap();
                            assert_eq!(values, expected);
                            $($neighbors(&leaf, &db, &live, &keys).await;)?
                        }

                        // The applied chain leaves exactly the live values, and an ordered
                        // database links each live key to the next.
                        assert_eq!(db.get_many(&keys).await.unwrap(), expected);
                        $(
                            let absent: Vec<_> = keys
                                .iter()
                                .filter(|key| !live.contains_key(*key))
                                .copied()
                                .collect();
                            $links(&db, &live, &absent).await;
                        )?
                        db.destroy().await.unwrap();
                    }
                }

                deterministic::Runner::default().start(|context| run(context, Hold));
                deterministic::Runner::default().start(|context| run(context, Proportional));
            }
        };
    }

    retained_updates_serve_reads!(retained_updates_serve_reads_unordered, AnyUnordered);
    retained_updates_serve_reads!(
        retained_updates_serve_reads_ordered,
        AnyOrdered,
        assert_neighbors,
        assert_links
    );

    /// After an applied ancestor is dropped and the database is reinitialized at the chain's
    /// recorded database boundary, retained diffs keep reads through the chain exact, while
    /// merkleizing a child returns `StaleBatch` because the dropped ancestor is unapplied again.
    #[test]
    fn dropped_applied_ancestor_reads_after_bounded_reinitialization() {
        for seed_size in [2u8, 64] {
            let runner = deterministic::Runner::default();
            runner.start(|context| async move {
                type TestDb = UnorderedFixedDb<
                    mmr::Family,
                    deterministic::Context,
                    sha256::Digest,
                    sha256::Digest,
                    Sha256,
                    OneCap,
                    Sequential,
                >;

                let config = fixed_db_config::<OneCap>("dropped-applied-reinitialize");
                let db = TestDb::init(context.child("initial"), config.clone(), None)
                    .await
                    .unwrap();
                let key = |i: u8| Sha256::hash(&[&[i]]);
                let mut seed = db.new_batch();
                for i in 0..seed_size {
                    seed = seed.write(key(i), Some(Sha256::fill(i)));
                }
                let seed = seed.merkleize(&db).await.unwrap();
                let db = db.apply_batch(seed).await.unwrap();
                let db = db.commit().await.unwrap();
                let target = db.bounds().end;
                let a = db
                    .new_batch()
                    .write(key(100), Some(Sha256::fill(100)))
                    .merkleize(&db)
                    .await
                    .unwrap();
                let b = a
                    .new_batch::<Sha256>()
                    .write(key(101), Some(Sha256::fill(101)))
                    .merkleize(&db)
                    .await
                    .unwrap();
                let db = db.apply_batch(a).await.unwrap();
                let db = db.commit().await.unwrap();
                drop(db);
                let db = TestDb::init(context, config, Some(target)).await.unwrap();
                assert_eq!(db.get(&key(100)).await.unwrap(), None);

                // Retained diffs keep reads exact after the database returns to the chain's
                // recorded boundary.
                let child = b
                    .new_batch::<Sha256>()
                    .write(key(102), Some(Sha256::fill(102)));
                assert_eq!(
                    child.get(&key(100), &db).await.unwrap(),
                    Some(Sha256::fill(100))
                );
                let keys = [key(100), key(101), key(102)];
                let refs: Vec<_> = keys.iter().collect();
                let expected = vec![
                    Some(Sha256::fill(100)),
                    Some(Sha256::fill(101)),
                    Some(Sha256::fill(102)),
                ];
                assert_eq!(child.get_many(&refs, &db).await.unwrap(), expected);
                let (staged, values) = child.stage(&refs, &db).await.unwrap();
                assert_eq!(values, expected);
                let slots = vec![Slot::Keep; staged.len()];
                assert!(matches!(
                    staged.merkleize(slots, vec![], &db).await,
                    Err(crate::qmdb::Error::StaleBatch)
                ));
                assert!(matches!(
                    b.new_batch::<Sha256>()
                        .write(key(102), Some(Sha256::fill(102)))
                        .merkleize(&db)
                        .await,
                    Err(crate::qmdb::Error::StaleBatch)
                ));

                // The same writes rebuilt as held batches merkleize, because no unapplied
                // ancestor is dropped.
                let control_a = db
                    .new_batch()
                    .write(key(100), Some(Sha256::fill(100)))
                    .merkleize(&db)
                    .await
                    .unwrap();
                let control_b = control_a
                    .new_batch::<Sha256>()
                    .write(key(101), Some(Sha256::fill(101)))
                    .merkleize(&db)
                    .await
                    .unwrap();
                control_b
                    .new_batch::<Sha256>()
                    .write(key(102), Some(Sha256::fill(102)))
                    .merkleize(&db)
                    .await
                    .unwrap();
                db.destroy().await.unwrap();
            });
        }
    }

    /// Reads through a batch still succeed after the batch itself is applied, because the
    /// database is then at the batch's tip. A child built on it reads and merkleizes too.
    #[test]
    fn merkleized_batch_reads_after_own_apply() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("own-apply-reads");
            let db = TestDb::init(context, config, None).await.unwrap();

            let hot = Sha256::hash(&[b"hot"]);
            let write = Sha256::hash(&[b"write"]);
            let batch = db
                .new_batch()
                .write(hot, Some(write))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(Arc::clone(&batch)).await.unwrap();

            assert_eq!(batch.get(&hot, &db).await.unwrap(), Some(write));
            let child = batch.new_batch::<Sha256>();
            assert_eq!(child.get(&hot, &db).await.unwrap(), Some(write));
            child.merkleize(&db).await.unwrap();

            db.destroy().await.unwrap();
        });
    }

    /// An applied batch cannot be applied again. At its own tip, `validate_batch` and
    /// `apply_batch` return `StaleBatch`, the refused apply leaves the committed state unchanged,
    /// and reads through the batch still succeed. A child of the applied batch stays applicable.
    #[test]
    fn reapplying_applied_batch_is_stale() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("reapply-stale");
            let db = TestDb::init(context.child("initial"), config.clone(), None)
                .await
                .unwrap();

            let hot = Sha256::hash(&[b"hot"]);
            let write = Sha256::hash(&[b"write"]);
            let batch = db
                .new_batch()
                .write(hot, Some(write))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(Arc::clone(&batch)).await.unwrap();
            let db = db.commit().await.unwrap();
            let size = db.bounds().end;
            let root = db.root();

            // The database is at the batch's tip, so the batch is readable but not applicable.
            assert_eq!(batch.get(&hot, &db).await.unwrap(), Some(write));
            assert!(matches!(
                db.validate_batch(&batch),
                Err(crate::qmdb::Error::StaleBatch)
            ));
            let child = batch
                .new_batch::<Sha256>()
                .write(hot, Some(Sha256::hash(&[b"child"])))
                .merkleize(&db)
                .await
                .unwrap();
            db.validate_batch(&child).unwrap();

            // The refused apply consumes the handle without touching committed state.
            assert!(matches!(
                db.apply_batch(batch).await.map(|_| ()),
                Err(crate::qmdb::Error::StaleBatch)
            ));
            let db = TestDb::init(context, config, None).await.unwrap();
            assert_eq!(db.bounds().end, size);
            assert_eq!(db.root(), root);
            assert_eq!(db.get(&hot).await.unwrap(), Some(write));

            db.destroy().await.unwrap();
        });
    }

    /// Reinitializing the database at an earlier target makes reads through a batch built on the
    /// later state return `StaleRead`. A batch built on the target state reads again, because
    /// states are compared by size and root.
    #[test]
    fn bounded_initialization_stales_tip_chains_and_revives_target_chains() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("bounded-init-stale");
            let db = TestDb::init(context.child("initial"), config.clone(), None)
                .await
                .unwrap();

            let hot = Sha256::hash(&[b"hot"]);
            let old_write = Sha256::hash(&[b"old"]);
            let first = db
                .new_batch()
                .write(hot, Some(old_write))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(first).await.unwrap();
            let db = db.commit().await.unwrap();
            let target = db.bounds().end;
            let old_chain = db.new_batch();

            let second = db
                .new_batch()
                .write(hot, Some(Sha256::hash(&[b"new"])))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(second).await.unwrap();
            let db = db.commit().await.unwrap();
            let tip_chain = db.new_batch();
            assert!(matches!(
                old_chain.get(&hot, &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));

            drop(db);
            let db = TestDb::init(context, config, Some(target)).await.unwrap();
            assert!(matches!(
                tip_chain.get(&hot, &db).await,
                Err(crate::qmdb::Error::StaleRead)
            ));
            assert_eq!(old_chain.get(&hot, &db).await.unwrap(), Some(old_write));

            db.destroy().await.unwrap();
        });
    }

    /// A child built before its parent was applied merkleizes to the same root after the
    /// database prunes past the chain's recorded database boundary.
    #[test]
    fn merkleize_across_prune_past_chain_base() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("across-prune");
            let db = TestDb::init(context, config, None).await.unwrap();

            // Seed committed keys.
            let key = |i: u8| Sha256::hash(&[&[i]]);
            let mut seed = db.new_batch();
            for i in 0..100u8 {
                seed = seed.write(key(i), Some(Sha256::fill(i)));
            }
            let seed = seed.merkleize(&db).await.unwrap();
            let db = db.apply_batch(seed).await.unwrap();
            let db = db.commit().await.unwrap();
            let base_floor = db.sync_boundary();

            // The parent rewrites every active key, so its floor raise moves past the chain's
            // recorded boundary.
            let mut parent = db.new_batch();
            for i in 0..100u8 {
                parent = parent.write(key(i), Some(Sha256::fill(i + 10)));
            }
            let parent = parent.merkleize(&db).await.unwrap();
            assert!(
                parent.bounds().inactivity_floor > db.bounds().end,
                "parent floor must pass the chain's recorded boundary for this test to bite"
            );

            // Two identical children built before the apply, writing enough fresh keys that
            // their merkleize merges deep over the database's Merkle nodes.
            let build = |parent: &Arc<MerkleizedBatch<_, _, _, _>>| {
                let mut child = parent.new_batch::<Sha256>();
                for i in 100..200u8 {
                    child = child.write(key(i), Some(Sha256::fill(i)));
                }
                child
            };
            let child = build(&parent);
            let expected = build(&parent).merkleize(&db).await.unwrap().root();

            // Apply the parent and prune past the chain's recorded boundary.
            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();
            let floor = db.sync_boundary();
            assert!(floor > base_floor);
            let db = db.prune(floor).await.unwrap();
            assert!(*db.bounds().start > 0, "the prune must remove history");

            // The child built before the apply still merkleizes to the same root.
            let merkleized = child.merkleize(&db).await.unwrap();
            assert_eq!(merkleized.root(), expected);

            db.destroy().await.unwrap();
        });
    }

    /// Instantiate the staged-vs-explicit bulk-update parity test for one `any` DB kind.
    ///
    /// The staged path (`stage` + `Staged::merkleize`) must produce a byte-identical root to an
    /// explicit `get_many` + `write` + `merkleize` applying the same logical writes in the same
    /// order (slot writes, then unstaged writes), while skipping the journal re-read for
    /// database-resolved updated keys. `$shift` offsets the colliding-digest prefixes so each
    /// instantiation uses disjoint key material.
    macro_rules! bulk_update_paths_match_explicit_writes_test {
        ($name:ident, $db:ident, $partition:literal, $shift:literal) => {
            #[test]
            fn $name() {
                let runner = deterministic::Runner::default();
                runner.start(|context| async move {
                    type TestDb = $db<
                        mmr::Family,
                        deterministic::Context,
                        sha256::Digest,
                        sha256::Digest,
                        Sha256,
                        OneCap,
                        Sequential,
                    >;

                    let config = fixed_db_config::<OneCap>($partition);
                    let db = TestDb::init(context, config, None).await.unwrap();

                    let k0 = colliding_digest(0x40 + $shift, 0);
                    let k1 = colliding_digest(0x40 + $shift, 1);
                    let k2 = colliding_digest(0x41 + $shift, 0);
                    let missing = colliding_digest(0x40 + $shift, 9);
                    let read_only = colliding_digest(0x41 + $shift, 1);
                    let unread_existing = colliding_digest(0x41 + $shift, 2);
                    let unread_missing = colliding_digest(0x40 + $shift, 10);
                    let del_read = colliding_digest(0x41 + $shift, 3);
                    let del_unread = colliding_digest(0x41 + $shift, 4);
                    let v0 = colliding_digest(0x50 + $shift, 0);
                    let v1 = colliding_digest(0x50 + $shift, 1);
                    let v2 = colliding_digest(0x51 + $shift, 0);
                    let read_only_value = colliding_digest(0x51 + $shift, 1);
                    let unread_existing_value = colliding_digest(0x51 + $shift, 2);
                    let del_read_value = colliding_digest(0x51 + $shift, 3);
                    let del_unread_value = colliding_digest(0x51 + $shift, 4);

                    let seed = db
                        .new_batch()
                        .write(k0, Some(v0))
                        .write(k1, Some(v1))
                        .write(k2, Some(v2))
                        .write(read_only, Some(read_only_value))
                        .write(unread_existing, Some(unread_existing_value))
                        .write(del_read, Some(del_read_value))
                        .write(del_unread, Some(del_unread_value))
                        .merkleize(&db)
                        .await
                        .unwrap();
                    let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

                    // Read set with duplicate slots for k0 (0,4), missing (2,5), and del_read at 7.
                    let keys = [k0, read_only, missing, k1, k0, missing, k2, del_read];

                    // Slot 1 only reads. Slot 7 deletes a database-resolved read key that shares
                    // its collision bucket with a staged update, an unstaged update, and an
                    // unstaged delete. Duplicate slots exercise last-write-wins by slot order.
                    let slots = vec![
                        Slot::Put(colliding_digest(0x60 + $shift, 0)),
                        Slot::Keep,
                        Slot::Put(colliding_digest(0x60 + $shift, 1)),
                        Slot::Put(colliding_digest(0x60 + $shift, 2)),
                        Slot::Put(colliding_digest(0x60 + $shift, 3)),
                        Slot::Put(colliding_digest(0x60 + $shift, 4)),
                        Slot::Put(colliding_digest(0x60 + $shift, 5)),
                        Slot::Delete,
                    ];

                    // Unstaged writes: set two unread keys, override k0 (overlaps slots 0/4), and
                    // delete one.
                    let unstaged = vec![
                        (unread_existing, Some(colliding_digest(0x60 + $shift, 6))),
                        (unread_missing, Some(colliding_digest(0x60 + $shift, 7))),
                        (k0, Some(colliding_digest(0x60 + $shift, 8))),
                        (del_unread, None),
                    ];
                    let loaded_values = vec![
                        Some(v0),
                        Some(read_only_value),
                        None,
                        Some(v1),
                        Some(v0),
                        None,
                        Some(v2),
                        Some(del_read_value),
                    ];

                    // Explicit path: read, then apply the same logical writes in the same order
                    // (slot writes, then unstaged writes). Its root must match the staged root byte
                    // for byte, though the staged path skips the journal re-read for
                    // database-resolved updated keys.
                    // Metadata is set before staging on one staged path and after expansion on the
                    // other, and must reach every root.
                    let metadata = colliding_digest(0x70 + $shift, 9);
                    let mut explicit = db.new_batch().with_metadata(metadata);
                    let explicit_values = explicit.get_many(&keys, &db).await.unwrap();
                    for (key, slot) in keys.iter().zip(&slots) {
                        if let Some(value) = slot.into_mutation() {
                            explicit = explicit.write(*key, value);
                        }
                    }
                    for (key, value) in &unstaged {
                        explicit = explicit.write(*key, *value);
                    }
                    let explicit = explicit.merkleize(&db).await.unwrap();

                    let (staged, staged_values) = db
                        .new_batch()
                        .with_metadata(metadata)
                        .stage(&keys, &db)
                        .await
                        .unwrap();
                    let staged_merkleized = staged
                        .merkleize(slots.clone(), unstaged.clone(), &db)
                        .await
                        .unwrap();

                    let split = 3;
                    let (staged, empty_values) =
                        db.new_batch().stage(&keys[..0], &db).await.unwrap();
                    assert!(empty_values.is_empty());
                    let (staged, range, mut expanded_values) =
                        staged.expand(&keys[..split], &db).await.unwrap();
                    assert_eq!(range, 0..split);
                    let borrowed_keys = keys.each_ref();
                    let (staged, range, empty_values) =
                        staged.expand(&borrowed_keys[..0], &db).await.unwrap();
                    assert_eq!(range, split..split);
                    assert!(empty_values.is_empty());
                    let (staged, range, suffix_values) =
                        staged.expand(&borrowed_keys[split..], &db).await.unwrap();
                    assert_eq!(range, split..keys.len());
                    expanded_values.extend(suffix_values);
                    let expanded = staged
                        .with_metadata(metadata)
                        .merkleize(slots.clone(), unstaged.clone(), &db)
                        .await
                        .unwrap();

                    assert_eq!(explicit_values, loaded_values);
                    assert_eq!(explicit_values, staged_values);
                    assert_eq!(explicit_values, expanded_values);

                    assert_eq!(explicit.root(), staged_merkleized.root());
                    assert_eq!(explicit.root(), expanded.root());

                    let db = db.apply_batch(expanded).await.unwrap();
                    assert_eq!(db.get_metadata().await.unwrap(), Some(metadata));
                    assert_eq!(db.get(&k0).await.unwrap(), unstaged[2].1);
                    assert_eq!(
                        db.get(&missing).await.unwrap(),
                        slots[5].into_mutation().unwrap()
                    );
                    assert_eq!(
                        db.get(&k1).await.unwrap(),
                        slots[3].into_mutation().unwrap()
                    );
                    assert_eq!(
                        db.get(&k2).await.unwrap(),
                        slots[6].into_mutation().unwrap()
                    );
                    assert_eq!(db.get(&read_only).await.unwrap(), Some(read_only_value));
                    assert_eq!(db.get(&unread_existing).await.unwrap(), unstaged[0].1);
                    assert_eq!(db.get(&unread_missing).await.unwrap(), unstaged[1].1);
                    assert_eq!(db.get(&del_read).await.unwrap(), None);
                    assert_eq!(db.get(&del_unread).await.unwrap(), None);

                    db.destroy().await.unwrap();
                });
            }
        };
    }

    bulk_update_paths_match_explicit_writes_test!(
        unordered_bulk_update_paths_match_explicit_writes,
        UnorderedFixedDb,
        "unordered-bulk-load-update",
        0
    );

    bulk_update_paths_match_explicit_writes_test!(
        ordered_bulk_update_paths_match_explicit_writes,
        OrderedFixedDb,
        "ordered-bulk-load-update",
        2
    );

    /// Build a [`Staged`] handle over `batch` with the given slot keys and resolutions.
    fn staged_with<F: Family, H: Hasher, U: update::Update, S: Strategy>(
        batch: UnmerkleizedBatch<F, H, U, S>,
        keys: Vec<U::Key>,
        resolutions: Vec<StagedResolution<F, U>>,
    ) -> Staged<F, H, U, S>
    where
        Operation<F, U>: Codec,
    {
        Staged {
            batch,
            keys,
            resolutions,
        }
    }

    impl<F: Family, H: Hasher, U: update::Update, S: Strategy> Staged<F, H, U, S>
    where
        Operation<F, U>: Codec,
    {
        /// The location each staged read slot resolved to, or `None` for an unresolved slot.
        pub(crate) fn resolved_locs(&self) -> Vec<Option<StagedLoc<F>>> {
            self.resolutions
                .iter()
                .map(|resolution| resolution.as_ref().map(|(sloc, _)| *sloc))
                .collect()
        }
    }

    #[test]
    fn unordered_staged_resolve_updates_collapses_duplicates_before_sorting() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;
            type TestUpdate = update::Unordered<sha256::Digest, FixedEncoding<sha256::Digest>>;

            let config = fixed_db_config::<OneCap>("unordered-staged-resolve-updates");
            let db = TestDb::init(context, config, None).await.unwrap();

            let k0 = colliding_digest(0x90, 0);
            let k1 = colliding_digest(0x90, 1);
            let k2 = colliding_digest(0x90, 2);
            let k3 = colliding_digest(0x90, 3);
            let old0 = colliding_digest(0x91, 0);
            let old1 = colliding_digest(0x91, 1);
            let new0 = colliding_digest(0x91, 2);
            let staged_k2 = colliding_digest(0x91, 3);
            let fallback = colliding_digest(0x91, 4);
            let upsert = colliding_digest(0x91, 5);

            let staged = staged_with::<mmr::Family, Sha256, TestUpdate, Sequential>(
                db.new_batch(),
                vec![k0, k1, k0, k2, k1, k3],
                vec![
                    Some((committed(30), ())),
                    Some((committed(10), ())),
                    Some((committed(30), ())),
                    Some((committed(40), ())),
                    Some((committed(10), ())),
                    None,
                ],
            );

            let (batch, staged_updates) = staged.resolve_updates(
                vec![
                    Slot::Put(old0),
                    Slot::Put(old1),
                    Slot::Put(new0),
                    Slot::Put(staged_k2),
                    Slot::Delete,
                    Slot::Put(fallback),
                ],
                vec![(k2, Some(upsert))],
                &Sequential,
            );

            assert_eq!(
                staged_updates,
                vec![
                    (k1, committed(10), (), None),
                    (k0, committed(30), (), Some(new0))
                ]
            );
            assert_eq!(batch.mutations.len(), 2);
            assert_eq!(batch.mutations.get(&k2), Some(&Some(upsert)));
            assert_eq!(batch.mutations.get(&k3), Some(&Some(fallback)));
            assert!(!batch.mutations.contains_key(&k0));
            assert!(!batch.mutations.contains_key(&k1));

            db.destroy().await.unwrap();
        });
    }

    #[test]
    fn unordered_staged_resolve_updates_collapses_duplicates_at_scale() {
        // The small collapse test above sits under the sort's insertion-sort threshold. This one
        // pins the same semantics at a size that exercises the real sort machinery: every key
        // written twice through duplicate slots (last write must win) and an unstaged write
        // overlapping a staged key (the unstaged write must win).
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;
            type TestUpdate = update::Unordered<sha256::Digest, FixedEncoding<sha256::Digest>>;

            let config = fixed_db_config::<OneCap>("unordered-staged-resolve-updates-scale");
            let db = TestDb::init(context, config, None).await.unwrap();

            let n: usize = 512;
            let keys: Vec<_> = (0..n).map(|i| colliding_digest(0xA0, i as u64)).collect();
            let old_values: Vec<_> = (0..n).map(|i| colliding_digest(0xB0, i as u64)).collect();
            let new_values: Vec<_> = (0..n).map(|i| colliding_digest(0xB1, i as u64)).collect();
            let overlapped = colliding_digest(0xB2, 2);
            let overlapped_write = colliding_digest(0xB3, 4);
            let upsert = colliding_digest(0xB3, 5);

            // Each key occupies two slots carrying the same resolution, and `overlapped` is
            // resolved at slot 2n.
            let mut staged_keys = keys.clone();
            staged_keys.extend(keys.iter().cloned());
            staged_keys.push(overlapped);
            let mut resolutions: Vec<Option<(StagedLoc<mmr::Family>, ())>> = (0..2 * n)
                .map(|slot| Some((committed(1_000 + (slot % n) as u64), ())))
                .collect();
            resolutions.push(Some((committed(502), ())));

            let staged = staged_with::<mmr::Family, Sha256, TestUpdate, Sequential>(
                db.new_batch(),
                staged_keys,
                resolutions,
            );

            // Slots run oldest first. Each key's old value precedes its new value, and the
            // overlapped write comes last.
            let slots: Vec<_> = old_values
                .iter()
                .chain(&new_values)
                .chain(&[overlapped_write])
                .map(|value| Slot::Put(*value))
                .collect();

            let (batch, staged_updates) =
                staged.resolve_updates(slots, vec![(overlapped, Some(upsert))], &Sequential);

            let expected: Vec<_> = (0..n)
                .map(|i| {
                    (
                        keys[i],
                        committed(1_000 + Widen::widen(i)),
                        (),
                        Some(new_values[i]),
                    )
                })
                .collect();
            assert_eq!(staged_updates, expected);
            assert_eq!(batch.mutations.len(), 1);
            assert_eq!(batch.mutations.get(&overlapped), Some(&Some(upsert)));

            db.destroy().await.unwrap();
        });
    }

    /// A staged read of a key the batch already wrote resolves through that write and records no
    /// location, so the slot's put falls back to a batch mutation that replaces the earlier write.
    macro_rules! staged_slot_of_written_key_falls_back_to_mutation {
        ($name:ident, $db:ty) => {
            #[test]
            fn $name() {
                deterministic::Runner::default().start(|context| async move {
                    type TestDb = $db;
                    let config = fixed_db_config::<OneCap>("staged-written-key");
                    let db = TestDb::init(context, config, None).await.unwrap();
                    let key = colliding_digest(0x95, 0);
                    let [old, prior, replacement] = [1, 2, 3].map(|i| colliding_digest(0x95, i));
                    let seed = db
                        .new_batch()
                        .write(key, Some(old))
                        .merkleize(&db)
                        .await
                        .unwrap();
                    let db = db.apply_batch(seed).await.unwrap();

                    // The staged read sees the batch's own write and records no location.
                    let (staged, values) = db
                        .new_batch()
                        .write(key, Some(prior))
                        .stage(&[&key], &db)
                        .await
                        .unwrap();
                    assert_eq!(values, vec![Some(prior)]);
                    assert_eq!(staged.resolved_locs(), vec![None]);

                    // The slot's put replaces the earlier write, matching a plain batch that writes
                    // the key twice.
                    let expected = db
                        .new_batch()
                        .write(key, Some(prior))
                        .write(key, Some(replacement))
                        .merkleize(&db)
                        .await
                        .unwrap();
                    let merkleized = staged
                        .merkleize(vec![Slot::Put(replacement)], Vec::new(), &db)
                        .await
                        .unwrap();
                    assert_eq!(merkleized.root(), expected.root());
                    let db = db.apply_batch(merkleized).await.unwrap();
                    assert_eq!(db.get(&key).await.unwrap(), Some(replacement));
                    drop(expected);
                    db.destroy().await.unwrap();
                });
            }
        };
    }

    staged_slot_of_written_key_falls_back_to_mutation!(
        staged_slot_of_written_key_falls_back_to_mutation_unordered,
        AnyUnordered
    );
    staged_slot_of_written_key_falls_back_to_mutation!(
        staged_slot_of_written_key_falls_back_to_mutation_ordered,
        AnyOrdered
    );

    /// An ordered staged delete is recorded at its resolved location and also stays a batch
    /// delete, so merkleize gathers its translated-key bucket.
    #[test]
    fn ordered_staged_resolve_updates_records_deletes() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestUpdate = update::Ordered<sha256::Digest, FixedEncoding<sha256::Digest>>;

            let config = fixed_db_config::<OneCap>("ordered-staged-resolve-updates");
            let db = AnyOrdered::init(context, config, None).await.unwrap();

            let delete_key = colliding_digest(0x92, 0);
            let update_a = colliding_digest(0x92, 1);
            let update_b = colliding_digest(0x92, 2);
            let next_delete = colliding_digest(0x93, 0);
            let next_a = colliding_digest(0x93, 1);
            let next_b = colliding_digest(0x93, 2);
            let value_a = colliding_digest(0x94, 0);
            let value_b = colliding_digest(0x94, 1);

            let staged = staged_with::<mmr::Family, Sha256, TestUpdate, Sequential>(
                db.new_batch(),
                vec![delete_key, update_a, update_b],
                vec![
                    Some((committed(11), next_delete)),
                    Some((committed(30), next_a)),
                    Some((committed(7), next_b)),
                ],
            );

            let (batch, staged_updates) = staged.resolve_updates(
                vec![Slot::Delete, Slot::Put(value_a), Slot::Put(value_b)],
                Vec::new(),
                &Sequential,
            );

            assert_eq!(
                staged_updates,
                vec![
                    (update_b, committed(7), next_b, Some(value_b)),
                    (delete_key, committed(11), next_delete, None),
                    (update_a, committed(30), next_a, Some(value_a)),
                ]
            );
            assert_eq!(batch.mutations.len(), 1);
            assert_eq!(batch.mutations.get(&delete_key), Some(&None));
            assert!(!batch.mutations.contains_key(&update_a));
            assert!(!batch.mutations.contains_key(&update_b));

            db.destroy().await.unwrap();
        });
    }

    /// A slot count that differs from the staged read count, above or below it, violates the
    /// caller contract and must panic.
    macro_rules! staged_merkleize_rejects_slot_count_mismatch {
        ($name:ident, $db:ty, $slots:expr) => {
            #[test]
            #[should_panic(expected = "slots must hold one entry per staged read")]
            fn $name() {
                let runner = deterministic::Runner::default();
                runner.start(|context| async move {
                    type TestDb = $db;
                    let config = fixed_db_config::<OneCap>("staged-bad-slot-count");
                    let db = TestDb::init(context, config, None).await.unwrap();

                    let k0 = colliding_digest(0x40, 0);
                    let (staged, _values) = db.new_batch().stage(&[k0], &db).await.unwrap();
                    let _ = staged.merkleize($slots, Vec::new(), &db).await;
                });
            }
        };
    }

    // Two slots and no slot for a single-key read set.
    staged_merkleize_rejects_slot_count_mismatch!(
        staged_merkleize_rejects_extra_slot_unordered,
        AnyUnordered,
        vec![Slot::Keep, Slot::Put(colliding_digest(0x50, 0))]
    );
    staged_merkleize_rejects_slot_count_mismatch!(
        staged_merkleize_rejects_extra_slot_ordered,
        AnyOrdered,
        vec![Slot::Keep, Slot::Put(colliding_digest(0x50, 0))]
    );
    staged_merkleize_rejects_slot_count_mismatch!(
        staged_merkleize_rejects_missing_slot_unordered,
        AnyUnordered,
        Vec::new()
    );
    staged_merkleize_rejects_slot_count_mismatch!(
        staged_merkleize_rejects_missing_slot_ordered,
        AnyOrdered,
        Vec::new()
    );

    /// Instantiate the staged-updates-survive-ancestor-commit test for one `any` DB kind.
    ///
    /// One staged handle stages a prefix before an ancestor batch commits and expands with the
    /// rest after it, so the handle holds cache entries resolved against both committed
    /// states. Merkleizing its updates must produce the same root and final state as explicit
    /// writes. `$key_prefix`/`$val_prefix` pick disjoint colliding-digest key material per
    /// instantiation, and `$read_label`/`$write_label` isolate each variant's storage.
    macro_rules! staged_updates_survive_ancestor_commit_test {
        (
            $name:ident, $db:ident, $key_prefix:literal, $val_prefix:literal,
            $read_label:literal, $write_label:literal
        ) => {
            #[test]
            fn $name() {
                let runner = deterministic::Runner::default();
                runner.start(|context| async move {
                    type TestDb = $db<
                        mmr::Family,
                        deterministic::Context,
                        sha256::Digest,
                        sha256::Digest,
                        Sha256,
                        OneCap,
                        Sequential,
                    >;

                    let key = |i| colliding_digest($key_prefix, i);
                    let val = |i| colliding_digest($val_prefix, i);
                    // Slots 0..9 are grandparent-touched keys, 9..19 are committed-only keys, and the
                    // final slot revisits a grandparent-touched key so the post-commit expansion below
                    // reads it from the freshly committed state.
                    let suffixes: Vec<u64> = (1..10).chain(20..30).chain([0]).collect();
                    let slots: Vec<_> = suffixes
                        .iter()
                        .map(|suffix| Slot::Put(val(suffix + 3_000)))
                        .collect();
                    let mut roots = Vec::new();

                    for staged_read in [false, true] {
                        let label = if staged_read {
                            $read_label
                        } else {
                            $write_label
                        };
                        let context = context.child(label);
                        let config = fixed_db_config::<OneCap>(label);
                        let db = TestDb::init(context, config, None).await.unwrap();

                        let mut seed = db.new_batch();
                        for i in 0..100u64 {
                            seed = seed.write(key(i), Some(val(i)));
                        }
                        let seed = seed.merkleize(&db).await.unwrap();
                        let mut db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

                        let mut grandparent = db.new_batch();
                        for i in 0..10u64 {
                            grandparent = grandparent.write(key(i), Some(val(i + 1_000)));
                        }
                        let grandparent = grandparent.merkleize(&db).await.unwrap();

                        let mut parent = grandparent.new_batch::<Sha256>();
                        for i in 50..60u64 {
                            parent = parent.write(key(i), Some(val(i + 2_000)));
                        }
                        let parent = parent.merkleize(&db).await.unwrap();

                        let child = if staged_read {
                            let keys: Vec<_> = suffixes.iter().map(|suffix| key(*suffix)).collect();
                            let child = parent.new_batch::<Sha256>();
                            // Stage a prefix before the ancestor commit and expand with the rest after
                            // it, so one staged handle holds cache entries resolved against both
                            // committed states.
                            let split = 15;
                            let (staged, mut values) =
                                child.stage(&keys[..split], &db).await.unwrap();

                            db = db.apply_batch(grandparent).await.unwrap();
                            db = db.commit().await.unwrap();

                            let (staged, range, suffix_values) =
                                staged.expand(&keys[split..], &db).await.unwrap();
                            assert_eq!(range, split..keys.len());
                            values.extend(suffix_values);
                            for (slot, suffix) in suffixes.iter().enumerate() {
                                let expected = if *suffix < 10 {
                                    val(suffix + 1_000)
                                } else {
                                    val(*suffix)
                                };
                                assert_eq!(values[slot], Some(expected));
                            }
                            staged
                                .merkleize(slots.clone(), Vec::new(), &db)
                                .await
                                .unwrap()
                        } else {
                            let mut child = parent.new_batch::<Sha256>();
                            db = db.apply_batch(grandparent).await.unwrap();
                            db = db.commit().await.unwrap();
                            for suffix in &suffixes {
                                child = child.write(key(*suffix), Some(val(suffix + 3_000)));
                            }
                            child.merkleize(&db).await.unwrap()
                        };

                        let db = db.apply_batch(parent).await.unwrap();
                        let db = db.apply_batch(child).await.unwrap().commit().await.unwrap();

                        for suffix in &suffixes {
                            assert_eq!(
                                db.get(&key(*suffix)).await.unwrap(),
                                Some(val(suffix + 3_000))
                            );
                        }
                        roots.push(db.root());
                        db.destroy().await.unwrap();
                    }

                    assert_eq!(roots[0], roots[1]);
                });
            }
        };
    }

    staged_updates_survive_ancestor_commit_test!(
        unordered_staged_updates_survive_ancestor_commit,
        UnorderedFixedDb,
        0x80,
        0x81,
        "unordered_staged_ancestor_read",
        "unordered_staged_ancestor_write"
    );

    staged_updates_survive_ancestor_commit_test!(
        ordered_staged_updates_survive_ancestor_commit,
        OrderedFixedDb,
        0x82,
        0x83,
        "ordered_staged_ancestor_read",
        "ordered_staged_ancestor_write"
    );

    #[test]
    fn read_ops_resolves_committed_and_ancestor_sources() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("read-locations-all-sources");
            let db = TestDb::init(context, config, None).await.unwrap();

            let key_db = colliding_digest(0x30, 0);
            let value_db = colliding_digest(0x30, 1);
            let key_db_second = colliding_digest(0x33, 0);
            let value_db_second = colliding_digest(0x33, 1);
            let key_parent = colliding_digest(0x31, 0);
            let value_parent = colliding_digest(0x31, 1);

            // Commit two keys to the DB so they're on disk.
            let seed = db
                .new_batch()
                .write(key_db, Some(value_db))
                .write(key_db_second, Some(value_db_second))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

            let committed_loc = db.index.get(&key_db).next().copied().unwrap();
            let committed_loc_second = db.index.get(&key_db_second).next().copied().unwrap();

            // Create a parent batch with an in-memory ancestor key.
            let parent = db
                .new_batch()
                .write(key_parent, Some(value_parent))
                .merkleize(&db)
                .await
                .unwrap();
            let parent_loc = lookup_sorted(parent.diff.as_slice(), &key_parent)
                .unwrap()
                .loc()
                .unwrap();

            // A child of the parent reads the parent as an ancestor.
            let child = parent.new_batch::<Sha256>();
            let (_mutations, _metadata, merkleizer) = child.into_parts();

            let mut committed = [
                (committed_loc, key_db, value_db),
                (committed_loc_second, key_db_second, value_db_second),
            ];
            committed.sort_unstable_by_key(|&(loc, _, _)| loc);
            let [
                (first_loc, first_key, first_value),
                (second_loc, second_key, second_value),
            ] = committed;
            let ops = merkleizer
                .read_ops(&[first_loc, second_loc, parent_loc], &db.log)
                .await
                .unwrap();
            assert_eq!(
                ops,
                vec![
                    Operation::Update(update::Unordered(first_key, first_value)),
                    Operation::Update(update::Unordered(second_key, second_value)),
                    Operation::Update(update::Unordered(key_parent, value_parent)),
                ]
            );

            db.destroy().await.unwrap();
        });
    }

    #[test]
    fn child_root_matches_between_pending_and_committed_paths_under_collisions() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("batch-collision-regression");
            let db = TestDb::init(context, config, None).await.unwrap();
            let key_a = colliding_digest(0xAA, 1);
            let key_b = colliding_digest(0xAA, 0);

            // Seed four colliding committed keys, then update only key_a.
            // The specific 4 / 1 / 0 shape is a concrete counterexample:
            // key_b remains outside parent.diff and is still resolved through
            // the committed index in the child.
            let mut initial = db.new_batch();
            for i in 0..4 {
                initial = initial.write(colliding_digest(0xAA, i), Some(colliding_digest(0xBB, i)));
            }
            let initial = initial.merkleize(&db).await.unwrap();
            let db = db.apply_batch(initial).await.unwrap();
            let db = db.commit().await.unwrap();

            // Update only key_a so the colliding sibling key_b remains outside
            // parent.diff and must still be resolved through the committed
            // index in the child.
            let parent = db
                .new_batch()
                .write(key_a, Some(colliding_digest(0xCC, 1)))
                .merkleize(&db)
                .await
                .unwrap();
            assert!(
                !parent.diff.iter().any(|(k, _)| k == &key_b),
                "regression requires a sibling collision to remain only in the committed index"
            );

            // Build the child while the parent is unapplied. The child mutates the parent-updated
            // key plus the colliding sibling that still resolves through the committed index.
            // Without the ancestor-diff location guard, the stale index entry for key_a can
            // consume key_a's mutation before the actual ancestor location.
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(key_a, Some(colliding_digest(0xDD, 1)))
                .write(key_b, Some(colliding_digest(0xDD, 0)))
                .merkleize(&db)
                .await
                .unwrap();

            let pending_root = pending_child.root();

            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(key_a, Some(colliding_digest(0xDD, 1)))
                .write(key_b, Some(colliding_digest(0xDD, 0)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(pending_root, committed_child.root());

            // Apply `pending_child`. The resulting root should match a child built directly from
            // the committed DB.
            let db = db.apply_batch(pending_child).await.unwrap();
            assert_eq!(db.root(), committed_child.root());

            db.destroy().await.unwrap();
        });
    }

    #[test]
    fn ordered_child_root_matches_between_pending_and_committed_paths_under_collisions() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = OrderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("ordered-batch-collision-regression");
            let db = TestDb::init(context, config, None).await.unwrap();
            let key_a = colliding_digest(0xAA, 1);
            let key_b = colliding_digest(0xAA, 0);

            // Match the unordered counterexample shape on the ordered path so
            // both variants exercise the same collision pattern.
            let mut initial = db.new_batch();
            for i in 0..4 {
                initial = initial.write(colliding_digest(0xAA, i), Some(colliding_digest(0xBB, i)));
            }
            let initial = initial.merkleize(&db).await.unwrap();
            let db = db.apply_batch(initial).await.unwrap().commit().await.unwrap();

            // Update only key_a so the colliding sibling key_b remains outside
            // parent.diff and must still be resolved through the committed
            // index in the child.
            let parent = db
                .new_batch()
                .write(key_a, Some(colliding_digest(0xCC, 1)))
                .merkleize(&db)
                .await
                .unwrap();
            assert!(
                !parent.diff.iter().any(|(k, _)| k == &key_b),
                "ordered regression requires a sibling collision to remain only in the committed index"
            );

            // Build the child while the parent is still pending, then rebuild
            // the same logical child after committing the parent.
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(key_a, Some(colliding_digest(0xDD, 1)))
                .write(key_b, Some(colliding_digest(0xDD, 0)))
                .merkleize(&db)
                .await
                .unwrap();

            let pending_root = pending_child.root();

            let db = db.apply_batch(parent).await.unwrap().commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(key_a, Some(colliding_digest(0xDD, 1)))
                .write(key_b, Some(colliding_digest(0xDD, 0)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(pending_root, committed_child.root());

            // Apply `pending_child`. The resulting root should match a child built directly from
            // the committed DB.
            let db = db.apply_batch(pending_child).await.unwrap();
            assert_eq!(db.root(), committed_child.root());

            db.destroy().await.unwrap();
        });
    }

    #[test]
    fn sequential_commit_basic() {
        // Build DB -> A -> B, commit A, then apply B. Verify B
        // produces the same DB state as building B directly from the committed DB.
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("seq-commit-basic");
            let db = TestDb::init(context, config, None).await.unwrap();

            // Seed an initial key.
            let seed = db
                .new_batch()
                .write(colliding_digest(0x01, 0), Some(colliding_digest(0x01, 1)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

            // Build batch A.
            let key_a = colliding_digest(0x02, 0);
            let val_a = colliding_digest(0x02, 1);
            let batch_a = db
                .new_batch()
                .write(key_a, Some(val_a))
                .merkleize(&db)
                .await
                .unwrap();

            // Build batch B as child of A.
            let key_b = colliding_digest(0x03, 0);
            let val_b = colliding_digest(0x03, 1);
            let batch_b = batch_a
                .new_batch::<Sha256>()
                .write(key_b, Some(val_b))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(batch_a).await.unwrap();
            let db = db.commit().await.unwrap();

            // Build the same logical B from committed DB for comparison.
            let committed_b = db
                .new_batch()
                .write(key_b, Some(val_b))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(batch_b.root(), committed_b.root());

            // Apply B.
            let db = db.apply_batch(batch_b).await.unwrap();
            assert_eq!(db.root(), committed_b.root());

            db.destroy().await.unwrap();
        });
    }

    #[test]
    fn sequential_commit_fixes_base_old_loc() {
        // Build DB -> A -> B where both touch the same key K.
        // Commit A, then apply B. Verify base_old_loc is adjusted.
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("seq-commit-base-old-loc");
            let db = TestDb::init(context, config, None).await.unwrap();

            // Seed an initial key so we have an existing entry.
            let key = colliding_digest(0x10, 0);
            let seed = db
                .new_batch()
                .write(key, Some(colliding_digest(0x10, 1)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

            // Build batch A that updates the key.
            let val_a = colliding_digest(0x10, 2);
            let batch_a = db
                .new_batch()
                .write(key, Some(val_a))
                .merkleize(&db)
                .await
                .unwrap();

            // A's diff should have base_old_loc pointing to the seed's location.
            let a_entry = lookup_sorted(batch_a.diff.as_slice(), &key).unwrap();
            let a_loc = a_entry.loc();
            assert!(a_loc.is_some());

            // Build batch B as child of A, also updating the same key.
            let val_b = colliding_digest(0x10, 3);
            let batch_b = batch_a
                .new_batch::<Sha256>()
                .write(key, Some(val_b))
                .merkleize(&db)
                .await
                .unwrap();

            // Commit A. The base_old_loc fixup is deferred to apply_batch,
            // which reads A's diff by reference.
            let db = db.apply_batch(batch_a).await.unwrap();
            let db = db.commit().await.unwrap();

            // Verify B produces the same root as a fresh build.
            let committed_b = db
                .new_batch()
                .write(key, Some(val_b))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(batch_b.root(), committed_b.root());

            let db = db.apply_batch(batch_b).await.unwrap();
            assert_eq!(db.root(), committed_b.root());

            db.destroy().await.unwrap();
        });
    }

    #[test]
    fn fork_apply_after_parent_committed() {
        // Two children of A: DB -> A -> B and DB -> A -> C.
        // Commit A, then apply B and C independently.
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("fork-after-commit");
            let db = TestDb::init(context, config, None).await.unwrap();

            // Seed.
            let seed = db
                .new_batch()
                .write(colliding_digest(0x20, 0), Some(colliding_digest(0x20, 1)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

            // Build batch A.
            let key_a = colliding_digest(0x21, 0);
            let val_a = colliding_digest(0x21, 1);
            let batch_a = db
                .new_batch()
                .write(key_a, Some(val_a))
                .merkleize(&db)
                .await
                .unwrap();

            // B and C are both children of A.
            let key_b = colliding_digest(0x22, 0);
            let val_b = colliding_digest(0x22, 1);
            let batch_b = batch_a
                .new_batch::<Sha256>()
                .write(key_b, Some(val_b))
                .merkleize(&db)
                .await
                .unwrap();
            let key_c = colliding_digest(0x23, 0);
            let val_c = colliding_digest(0x23, 1);
            let batch_c = batch_a
                .new_batch::<Sha256>()
                .write(key_c, Some(val_c))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(batch_a).await.unwrap();
            let db = db.commit().await.unwrap();

            // Verify both produce correct roots.
            let committed_b = db
                .new_batch()
                .write(key_b, Some(val_b))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(batch_b.root(), committed_b.root());

            let committed_c = db
                .new_batch()
                .write(key_c, Some(val_c))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(batch_c.root(), committed_c.root());

            db.destroy().await.unwrap();
        });
    }

    #[test]
    fn sequential_commit_three_deep() {
        // Build DB -> grandparent -> parent -> child, commit each
        // sequentially. Tests applying across batch boundaries.
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("ff-cross");
            let db = TestDb::init(context, config, None).await.unwrap();

            // Grandparent: 2 keys.
            let grandparent = db
                .new_batch()
                .write(colliding_digest(0x01, 0), Some(colliding_digest(0x01, 1)))
                .write(colliding_digest(0x02, 0), Some(colliding_digest(0x02, 1)))
                .merkleize(&db)
                .await
                .unwrap();

            // Parent: 1 key.
            let parent = grandparent
                .new_batch::<Sha256>()
                .write(colliding_digest(0x03, 0), Some(colliding_digest(0x03, 1)))
                .merkleize(&db)
                .await
                .unwrap();

            // Child: 1 key.
            let child = parent
                .new_batch::<Sha256>()
                .write(colliding_digest(0x04, 0), Some(colliding_digest(0x04, 1)))
                .merkleize(&db)
                .await
                .unwrap();

            // Commit grandparent.
            let db = db.apply_batch(grandparent).await.unwrap();
            let db = db.commit().await.unwrap();

            // Commit parent.
            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            // Commit child.
            let db = db.apply_batch(child).await.unwrap();

            // All 4 keys should be present.
            for i in 1..=4 {
                assert_eq!(
                    db.get(&colliding_digest(i, 0)).await.unwrap(),
                    Some(colliding_digest(i, 1))
                );
            }

            db.destroy().await.unwrap();
        });
    }

    /// Re-creating a deleted key that has a collision sibling must emit the same operation order
    /// whether the parent is unapplied or applied.
    #[test]
    fn recreate_deleted_key_with_collision_sibling_root_matches() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("recreate-deleted-collision");
            let db = TestDb::init(context, config, None).await.unwrap();

            // Two colliding keys: K0 (suffix 0) and K6 (suffix 6).
            let k0 = colliding_digest(0xAA, 0);
            let k6 = colliding_digest(0xAA, 6);

            // Seed both keys so the index bucket contains two entries.
            let initial = db
                .new_batch()
                .write(k0, Some(colliding_digest(0xBB, 0)))
                .write(k6, Some(colliding_digest(0xBB, 6)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(initial).await.unwrap();
            let db = db.commit().await.unwrap();

            // Parent: delete K0. K6 remains untouched.
            let parent = db.new_batch().write(k0, None).merkleize(&db).await.unwrap();

            // Child (unapplied parent): re-create K0 and write a new colliding key K29.
            let k29 = colliding_digest(0xAA, 29);
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(k0, Some(colliding_digest(0xCC, 0)))
                .write(k29, Some(colliding_digest(0xCC, 29)))
                .merkleize(&db)
                .await
                .unwrap();

            // Commit the parent, then rebuild the same child.
            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(k0, Some(colliding_digest(0xCC, 0)))
                .write(k29, Some(colliding_digest(0xCC, 29)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(
                pending_child.root(),
                committed_child.root(),
                "root depended on pending-vs-committed parent path \
                 when re-creating a deleted key with collision siblings"
            );

            db.destroy().await.unwrap();
        });
    }

    /// Ordered mirror of [`recreate_deleted_key_with_collision_sibling_root_matches`]:
    /// re-creating a key deleted by an unapplied parent must match the applied-parent
    /// path even though a colliding sibling's bucket scan exposes the deleted key's
    /// stale committed location to the classifier.
    #[test]
    fn ordered_recreate_deleted_key_with_collision_sibling_root_matches() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = OrderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("ordered-recreate-deleted-collision");
            let db = TestDb::init(context, config, None).await.unwrap();

            let k0 = colliding_digest(0xAA, 0);
            let k6 = colliding_digest(0xAA, 6);
            let k29 = colliding_digest(0xAA, 29);

            // Seed both keys so the index bucket contains two entries.
            let initial = db
                .new_batch()
                .write(k0, Some(colliding_digest(0xBB, 0)))
                .write(k6, Some(colliding_digest(0xBB, 6)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(initial).await.unwrap();
            let db = db.commit().await.unwrap();

            // Parent: delete k0. k6 remains untouched.
            let parent = db.new_batch().write(k0, None).merkleize(&db).await.unwrap();

            // Child (unapplied parent): re-create k0 and write a new colliding key k29.
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(k0, Some(colliding_digest(0xCC, 0)))
                .write(k29, Some(colliding_digest(0xCC, 29)))
                .merkleize(&db)
                .await
                .unwrap();

            // Commit the parent, then rebuild the same child.
            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(k0, Some(colliding_digest(0xCC, 0)))
                .write(k29, Some(colliding_digest(0xCC, 29)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(pending_child.root(), committed_child.root());
            assert_eq!(
                pending_child.total_active_keys,
                committed_child.total_active_keys
            );

            // Apply `pending_child`. The resulting DB must match a child built directly from the
            // committed DB.
            let db = db.apply_batch(pending_child).await.unwrap();
            assert_eq!(db.root(), committed_child.root());

            db.destroy().await.unwrap();
        });
    }

    /// Deleting a key already deleted by an unapplied parent must be a no-op: same root as the
    /// applied-parent path and no double decrement of the active-key count, even though the sibling
    /// update's bucket scan exposes the key's stale committed location.
    #[test]
    fn ordered_redundant_delete_with_collision_sibling_root_matches() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = OrderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("ordered-redundant-delete-collision");
            let db = TestDb::init(context, config, None).await.unwrap();

            let k0 = colliding_digest(0xAA, 0);
            let k6 = colliding_digest(0xAA, 6);

            let initial = db
                .new_batch()
                .write(k0, Some(colliding_digest(0xBB, 0)))
                .write(k6, Some(colliding_digest(0xBB, 6)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(initial).await.unwrap();
            let db = db.commit().await.unwrap();

            // Parent: delete k0.
            let parent = db.new_batch().write(k0, None).merkleize(&db).await.unwrap();

            // Child (unapplied parent): delete k0 again and update the colliding sibling k6.
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(k0, None)
                .write(k6, Some(colliding_digest(0xCC, 6)))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(k0, None)
                .write(k6, Some(colliding_digest(0xCC, 6)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(pending_child.root(), committed_child.root());
            assert_eq!(pending_child.total_active_keys, 1);
            assert_eq!(committed_child.total_active_keys, 1);

            db.destroy().await.unwrap();
        });
    }

    /// Reduced from a fuzzer counterexample: a parent deletes keys whose buckets the child
    /// later touches, and building the child on the unapplied parent must produce the same
    /// root as building it on the committed parent. The final key-value state is identical
    /// either way; a divergence means the emitted operation streams (next-key pointers or
    /// floor moves) depended on whether the parent was pending.
    #[test]
    fn ordered_stale_ancestor_candidates_root_matches() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = OrderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("ordered-stale-candidates");
            let db = TestDb::init(context, config, None).await.unwrap();

            let v = |n| colliding_digest(0xB0, n);
            let initial = db
                .new_batch()
                .write(colliding_digest(2, 23), Some(v(0)))
                .write(colliding_digest(3, 31), Some(v(1)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(initial).await.unwrap();
            let db = db.commit().await.unwrap();

            // Parent: delete the bucket-3 key and create in bucket 1.
            let parent = db
                .new_batch()
                .write(colliding_digest(3, 31), None)
                .write(colliding_digest(1, 9), Some(v(2)))
                .merkleize(&db)
                .await
                .unwrap();

            // Child: re-create the parent-deleted key and create in buckets 1 and 0.
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(colliding_digest(3, 31), Some(v(3)))
                .write(colliding_digest(1, 20), Some(v(4)))
                .write(colliding_digest(0, 0), Some(v(5)))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(colliding_digest(3, 31), Some(v(3)))
                .write(colliding_digest(1, 20), Some(v(4)))
                .write(colliding_digest(0, 0), Some(v(5)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(
                pending_child.root(),
                committed_child.root(),
                "child root depended on pending-vs-committed parent path"
            );
            assert_eq!(
                pending_child.total_active_keys,
                committed_child.total_active_keys
            );

            let db = db.apply_batch(pending_child).await.unwrap();
            assert_eq!(
                db.root(),
                committed_child.root(),
                "applied pending child root diverged"
            );

            db.destroy().await.unwrap();
        });
    }

    /// Pins the stale-ancestor guard's position above the classifier's candidate pushes.
    ///
    /// The classifier resolves each mutated key's prior state by scanning its translated
    /// bucket in the committed index, and the same loop pushes each entry it examines
    /// into the next/prev candidate sets that stitch the ordered links. In this scenario the
    /// child updates a sibling that collides with a parent-deleted key, so the scan pulls
    /// the deleted key's stale committed location into the loop. Excluding that operation
    /// before candidate insertion keeps predecessor selection and operation order identical
    /// between the unapplied and committed parent paths.
    #[test]
    fn ordered_stale_classifier_candidates_root_matches() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = OrderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("ordered-stale-classifier");
            let db = TestDb::init(context, config, None).await.unwrap();

            let v = |n| colliding_digest(0xB0, n);
            let initial = db
                .new_batch()
                .write(colliding_digest(1, 9), Some(v(0)))
                .write(colliding_digest(3, 10), Some(v(1)))
                .write(colliding_digest(3, 20), Some(v(2)))
                .write(colliding_digest(3, 31), Some(v(3)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(initial).await.unwrap();
            let db = db.commit().await.unwrap();

            // Parent: delete the last key of bucket 3.
            let parent = db
                .new_batch()
                .write(colliding_digest(3, 31), None)
                .merkleize(&db)
                .await
                .unwrap();

            // Child: update a colliding sibling (pulling the deleted key's stale committed
            // location into the classifier's read set), re-create the deleted key, and
            // create keys whose predecessor searches consult the candidate sets.
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(colliding_digest(3, 10), Some(v(4)))
                .write(colliding_digest(3, 31), Some(v(5)))
                .write(colliding_digest(1, 20), Some(v(6)))
                .write(colliding_digest(0, 0), Some(v(7)))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(colliding_digest(3, 10), Some(v(4)))
                .write(colliding_digest(3, 31), Some(v(5)))
                .write(colliding_digest(1, 20), Some(v(6)))
                .write(colliding_digest(0, 0), Some(v(7)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(
                pending_child.root(),
                committed_child.root(),
                "child root depended on pending-vs-committed parent path"
            );
            assert_eq!(
                pending_child.total_active_keys,
                committed_child.total_active_keys
            );

            let db = db.apply_batch(pending_child).await.unwrap();
            assert_eq!(
                db.root(),
                committed_child.root(),
                "applied pending child root diverged"
            );

            db.destroy().await.unwrap();
        });
    }

    /// While the parent's delete is pending, the deleted key's op remains in the
    /// pre-parent index, so a child write to the same bucket reads it during the
    /// bucket scan. That stale op must contribute no candidates: they reorder the
    /// predecessor rewrites, so the root differs from the applied-parent path.
    #[test]
    fn ordered_stale_sibling_scan_candidates_root_matches() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = OrderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;
            let config = fixed_db_config::<OneCap>("ordered-stale-sibling-scan");
            let db = TestDb::init(context, config, None).await.unwrap();
            let v = |n| colliding_digest(0xB0, n);
            let initial = db
                .new_batch()
                .write(colliding_digest(3, 1), Some(v(1)))
                .write(colliding_digest(3, 23), Some(v(2)))
                .write(colliding_digest(3, 31), Some(v(4)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(initial).await.unwrap();
            let db = db.commit().await.unwrap();

            // Parent: delete the bucket's largest key.
            let parent = db
                .new_batch()
                .write(colliding_digest(3, 31), None)
                .merkleize(&db)
                .await
                .unwrap();

            // Child: write a colliding sibling (its bucket scan reads the deleted
            // key's stale committed op), re-create the deleted key, and create a
            // new smallest key so the wraparound predecessor search consults the
            // candidate set.
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(colliding_digest(3, 7), Some(v(5)))
                .write(colliding_digest(3, 31), Some(v(6)))
                .write(colliding_digest(0, 0), Some(v(7)))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(colliding_digest(3, 7), Some(v(5)))
                .write(colliding_digest(3, 31), Some(v(6)))
                .write(colliding_digest(0, 0), Some(v(7)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(
                pending_child.root(),
                committed_child.root(),
                "child root depended on pending-vs-committed parent path"
            );
            let db = db.apply_batch(pending_child).await.unwrap();
            assert_eq!(db.root(), committed_child.root());

            db.destroy().await.unwrap();
        });
    }

    /// Redundant deletes of two parent-deleted keys must not drive the active-key
    /// count negative while a colliding create pulls their stale committed locations
    /// into the classifier's read set.
    #[test]
    fn ordered_redundant_delete_underflow_regression() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = OrderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("ordered-redundant-delete-underflow");
            let db = TestDb::init(context, config, None).await.unwrap();

            let k0 = colliding_digest(0xAA, 0);
            let k6 = colliding_digest(0xAA, 6);
            let k29 = colliding_digest(0xAA, 29);

            let initial = db
                .new_batch()
                .write(k0, Some(colliding_digest(0xBB, 0)))
                .write(k6, Some(colliding_digest(0xBB, 6)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(initial).await.unwrap();
            let db = db.commit().await.unwrap();

            // Parent: delete both keys.
            let parent = db
                .new_batch()
                .write(k0, None)
                .write(k6, None)
                .merkleize(&db)
                .await
                .unwrap();

            // Child (unapplied parent): delete both again and create the colliding k29,
            // whose bucket scan reintroduces both stale committed locations.
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(k0, None)
                .write(k6, None)
                .write(k29, Some(colliding_digest(0xCC, 29)))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(k0, None)
                .write(k6, None)
                .write(k29, Some(colliding_digest(0xCC, 29)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(pending_child.root(), committed_child.root());
            assert_eq!(pending_child.total_active_keys, 1);
            assert_eq!(committed_child.total_active_keys, 1);

            db.destroy().await.unwrap();
        });
    }

    /// An update-only child skips ancestor neighbor discovery, so the successors it emits
    /// must come from the resolved operations alone even when the unapplied parent changed
    /// membership around the updated keys.
    #[test]
    fn ordered_update_only_child_on_membership_changing_parent_root_matches() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = OrderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("ordered-update-only-child");
            let db = TestDb::init(context, config, None).await.unwrap();

            let v = |n| colliding_digest(0xB0, n);
            let initial = db
                .new_batch()
                .write(colliding_digest(1, 9), Some(v(0)))
                .write(colliding_digest(3, 10), Some(v(1)))
                .write(colliding_digest(3, 20), Some(v(2)))
                .write(colliding_digest(3, 31), Some(v(3)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(initial).await.unwrap();
            let db = db.commit().await.unwrap();

            // Parent: delete the middle bucket-3 key and create a new smallest key, rewriting
            // the successors of both remaining bucket-3 keys.
            let parent = db
                .new_batch()
                .write(colliding_digest(3, 20), None)
                .write(colliding_digest(0, 0), Some(v(4)))
                .merkleize(&db)
                .await
                .unwrap();

            // Child: overwrite only existing keys. Its bucket scan encounters the deleted
            // key's stale committed op alongside keys created or rewritten by the parent.
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(colliding_digest(0, 0), Some(v(5)))
                .write(colliding_digest(1, 9), Some(v(6)))
                .write(colliding_digest(3, 10), Some(v(7)))
                .write(colliding_digest(3, 31), Some(v(8)))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(colliding_digest(0, 0), Some(v(5)))
                .write(colliding_digest(1, 9), Some(v(6)))
                .write(colliding_digest(3, 10), Some(v(7)))
                .write(colliding_digest(3, 31), Some(v(8)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(
                pending_child.root(),
                committed_child.root(),
                "child root depended on pending-vs-committed parent path"
            );
            assert_eq!(
                pending_child.total_active_keys,
                committed_child.total_active_keys
            );

            let db = db.apply_batch(pending_child).await.unwrap();
            assert_eq!(
                db.root(),
                committed_child.root(),
                "applied pending child root diverged"
            );

            db.destroy().await.unwrap();
        });
    }

    /// Resolves pending reads against two ancestor diffs on `strategy` and checks the results.
    ///
    /// The nearest diff holding a key wins, a deletion resolves its key to `None` even when an
    /// older diff holds an update, and a key absent from both diffs stays unresolved. Slots without
    /// a pending read stay untouched, and `value_at` sees the slots that updates resolve, each
    /// with its entry's locations, in pending order.
    fn check_pending_resolution(strategy: &Explorer) {
        // Each update's value is its location, which is what `value_at` below returns, and its
        // base location is one more.
        let active = |value: u64| DiffEntry::<mmr::Family>::Active {
            loc: Location::new(value),
            base_old_loc: Some(Location::new(value + 1)),
        };
        let deleted = || DiffEntry::<mmr::Family>::Deleted { base_old_loc: None };
        let near = vec![(1u64, deleted()), (2, active(20)), (5, active(50))];
        let far = vec![
            (1u64, active(10)),
            (2, active(200)),
            (3, active(30)),
            (8, deleted()),
        ];
        let expected = |key: u64| match key {
            1 | 8 => Some(None),
            2 => Some(Some(20)),
            3 => Some(Some(30)),
            5 => Some(Some(50)),
            _ => None,
        };

        // Pending reads occupy the odd slots, so the even ones must come back untouched.
        let keys = [9u64, 1, 2, 1, 4, 0, 8, 3, 9, 5, 6];
        for len in [0, 1, 2, 3, 7, 11] {
            let pending: Vec<PendingRead<'_, u64>> = keys[..len]
                .iter()
                .enumerate()
                .map(|(i, key)| PendingRead {
                    slot: 2 * i + 1,
                    key,
                })
                .collect();
            let mut resolved = vec![false; 2 * len + 1];
            let mut results = vec![Some(u64::MAX); 2 * len + 1];
            let mut hits = Vec::new();
            resolve_pending_from_diffs(
                &pending,
                &[&near, &far],
                strategy,
                &mut resolved,
                &mut results,
                |slot, loc, base_old_loc| {
                    hits.push((slot, *loc, base_old_loc.map(|loc| *loc)));
                    *loc
                },
            );

            let mut expected_hits = Vec::new();
            for pending in &pending {
                let slot = pending.slot;
                let value = expected(*pending.key);
                assert_eq!(
                    resolved[slot],
                    value.is_some(),
                    "slot {slot} of {len} reads must resolve exactly when a diff holds its key"
                );
                assert_eq!(
                    results[slot],
                    value.unwrap_or(Some(u64::MAX)),
                    "slot {slot} of {len} reads must hold the nearest update's value or be untouched"
                );
                if let Some(Some(value)) = value {
                    expected_hits.push((slot, value, Some(value + 1)));
                }
            }
            for slot in (0..=2 * len).step_by(2) {
                assert!(!resolved[slot]);
                assert_eq!(results[slot], Some(u64::MAX));
            }
            assert_eq!(
                hits, expected_hits,
                "value_at must see every update resolving one of {len} reads, in pending order"
            );
        }
    }

    #[test]
    fn pending_reads_resolve_alike_in_every_batch_shape() {
        // The reads resolve alike in one batch, in the most batches the strategy plans, and in
        // the seeded batch counts between them.
        explore(check_pending_resolution);
    }

    #[test]
    fn get_many_resolves_mutation_parent_and_db() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            type TestDb = UnorderedFixedDb<
                mmr::Family,
                deterministic::Context,
                sha256::Digest,
                sha256::Digest,
                Sha256,
                OneCap,
                Sequential,
            >;

            let config = fixed_db_config::<OneCap>("get-many-basic");
            let db = TestDb::init(context, config, None).await.unwrap();

            let key_db = colliding_digest(0x40, 0);
            let val_db = colliding_digest(0x40, 1);
            let key_parent = colliding_digest(0x41, 0);
            let val_parent = colliding_digest(0x41, 1);
            let key_batch = colliding_digest(0x42, 0);
            let val_batch = colliding_digest(0x42, 1);
            let key_missing = colliding_digest(0x43, 0);

            // Commit one key to disk.
            let seed = db
                .new_batch()
                .write(key_db, Some(val_db))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

            // DB-level get_many.
            let results = db.get_many(&[&key_db, &key_missing]).await.unwrap();
            assert_eq!(results, vec![Some(val_db), None]);

            // Unmerkleized batch: mutation + DB fallthrough.
            let batch = db.new_batch().write(key_batch, Some(val_batch));
            let results = batch
                .get_many(&[&key_batch, &key_db, &key_missing], &db)
                .await
                .unwrap();
            assert_eq!(results, vec![Some(val_batch), Some(val_db), None]);

            // Merkleized parent + child unmerkleized batch.
            let parent = db
                .new_batch()
                .write(key_parent, Some(val_parent))
                .merkleize(&db)
                .await
                .unwrap();

            let child = parent
                .new_batch::<Sha256>()
                .write(key_batch, Some(val_batch));
            let results = child
                .get_many(&[&key_batch, &key_parent, &key_db, &key_missing], &db)
                .await
                .unwrap();
            assert_eq!(
                results,
                vec![Some(val_batch), Some(val_parent), Some(val_db), None]
            );

            // Merkleized batch get_many.
            let results = parent
                .get_many(&[&key_parent, &key_db, &key_missing], &db)
                .await
                .unwrap();
            assert_eq!(results, vec![Some(val_parent), Some(val_db), None]);

            // Empty input.
            let results: Vec<Option<sha256::Digest>> =
                db.get_many(&([] as [&sha256::Digest; 0])).await.unwrap();
            assert!(results.is_empty());

            db.destroy().await.unwrap();
        });
    }

    /// Define `$name` to run the staged ordered eviction differential on a `$db` opened with
    /// `$config`.
    macro_rules! staged_policy_matches_writes {
        ($name:ident, $db:ty, $($config:ident)::+) => {
            /// Staged writes under a policy that evicts and replaces updates in their keys'
            /// collision and predecessor buckets, and decides the batch's own writes, serve the
            /// same state as explicit writes of the decisions, from the database and from a child
            /// of an unapplied parent. Replacing an update keeps the key that shares its
            /// translated-key bucket available as a deleted key's predecessor.
            #[test]
            fn $name() {
                deterministic::Runner::default().start(|context| async move {
                    let value = |i| colliding_digest(0xA0, i);
                    let keys = [
                        (0x10, 0),
                        (0x10, 1),
                        (0x20, 0),
                        (0x20, 1),
                        (0x30, 0),
                        (0x30, 1),
                        (0x40, 0),
                        (0x50, 0),
                    ]
                    .map(|(prefix, suffix)| colliding_digest(prefix, suffix));
                    let [a0, a1, b0, b1, c0, c1, d, z] = keys;
                    let new = colliding_digest(0x21, 0);
                    let choose = |key: &sha256::Digest| {
                        if [a1, b1, z].contains(key) {
                            Choice::Evict
                        } else if *key == b0 {
                            Choice::Replace(value(102))
                        } else {
                            Choice::Keep
                        }
                    };
                    for pending in [false, true] {
                        let (label, partition) = if pending {
                            ("pending", "staged-policy-pending")
                        } else {
                            ("applied", "staged-policy")
                        };
                        let ctx = context.child(label);
                        let config = $($config)::+::<OneCap>(partition);
                        let db = <$db>::init(ctx, config, None).await.unwrap();

                        // Seed every key with a held floor.
                        let seed = keys
                            .iter()
                            .zip(0..)
                            .fold(db.new_batch(), |batch, (key, i)| {
                                batch.write(*key, Some(value(i)))
                            })
                            .merkleize_with(&db, &mut Hold)
                            .await
                            .unwrap();
                        let db = db.apply_batch(seed).await.unwrap();

                        // An unapplied parent, if any, updates a1, b0, and z with a held floor, so
                        // their decisions resolve in its diff.
                        let parent = if pending {
                            let parent = db
                                .new_batch()
                                .write(a1, Some(value(201)))
                                .write(b0, Some(value(202)))
                                .write(z, Some(value(207)))
                                .merkleize_with(&db, &mut Hold)
                                .await
                                .unwrap();
                            Some(parent)
                        } else {
                            None
                        };
                        let start = || {
                            parent
                                .as_ref()
                                .map_or_else(|| db.new_batch(), |p| p.new_batch::<Sha256>())
                        };

                        // Stage an update of a0, which collides with the evicted a1, and a delete
                        // of c0, whose predecessor bucket holds the replaced b0 and the evicted b1.
                        // Add an unstaged write of a key that sorts between that bucket and c0, so
                        // its predecessor lies there too. The policy decides the newest update of
                        // every active key, including the batch's update of a0, its create of the
                        // new key, and its rewrite of b1 as the new key's predecessor.
                        let (staged, _) = start().stage(&[&a0, &c0], &db).await.unwrap();
                        let mut policy = Script::new(usize::MAX, u64::MAX, choose);
                        let decided = staged
                            .merkleize_with(
                                vec![Slot::Put(value(100)), Slot::Delete],
                                vec![(new, Some(value(101)))],
                                &db,
                                &mut policy,
                            )
                            .await
                            .unwrap();
                        let mut visited: Vec<_> = policy
                            .visited
                            .iter()
                            .map(|(_, key, value)| (*key, *value))
                            .collect();
                        visited.sort();
                        let newest = |seed, parent| value(if pending { parent } else { seed });
                        assert_eq!(
                            visited,
                            [
                                (a0, value(100)),
                                (a1, newest(1, 201)),
                                (b0, newest(2, 202)),
                                (b1, value(3)),
                                (new, value(101)),
                                (c1, value(5)),
                                (d, value(6)),
                                (z, newest(7, 207)),
                            ]
                        );

                        // A twin writes the same keys and the decisions and keeps every update. It
                        // serves the same value for every key.
                        let written = [
                            (a0, Some(value(100))),
                            (c0, None),
                            (new, Some(value(101))),
                            (a1, None),
                            (b1, None),
                            (z, None),
                            (b0, Some(value(102))),
                        ]
                        .into_iter()
                        .fold(start(), |batch, (key, value)| batch.write(key, value))
                        .merkleize_with(
                            &db,
                            &mut Bounded {
                                entries: usize::MAX,
                                skips: u64::MAX,
                            },
                        )
                        .await
                        .unwrap();
                        for key in keys.iter().chain([&new]) {
                            assert_eq!(
                                db.read(&decided, key).await,
                                db.read(&written, key).await,
                                "{key} diverged from the twin"
                            );
                        }
                        drop(written);

                        // Apply the chain. The active keys link in key order, and the evicted and
                        // deleted keys are absent.
                        let db = match parent {
                            Some(parent) => db.apply_batch(parent).await.unwrap(),
                            None => db,
                        };
                        let db = db.apply_batch(decided).await.unwrap();
                        let live = BTreeMap::from([
                            (a0, value(100)),
                            (b0, value(102)),
                            (new, value(101)),
                            (c1, value(5)),
                            (d, value(6)),
                        ]);
                        assert_links(&db, &live, &[a1, b1, c0, z]).await;

                        // Recreate b1 with a held floor. A batch that deletes the new key under a
                        // policy that replaces b0 rewrites b1, which shares b0's translated-key
                        // bucket, as the new key's predecessor.
                        let recreate = db
                            .new_batch()
                            .write(b1, Some(value(3)))
                            .merkleize_with(&db, &mut Hold)
                            .await
                            .unwrap();
                        let db = db.apply_batch(recreate).await.unwrap();
                        let choose = |key: &sha256::Digest| {
                            if *key == b0 {
                                Choice::Replace(value(103))
                            } else {
                                Choice::Keep
                            }
                        };
                        let mut policy = Script::new(usize::MAX, u64::MAX, choose);
                        let decided = db
                            .new_batch()
                            .write(new, None)
                            .merkleize_with(&db, &mut policy)
                            .await
                            .unwrap();
                        let written = db
                            .new_batch()
                            .write(new, None)
                            .write(b0, Some(value(103)))
                            .merkleize_with(
                                &db,
                                &mut Bounded {
                                    entries: usize::MAX,
                                    skips: u64::MAX,
                                },
                            )
                            .await
                            .unwrap();
                        for key in keys.iter().chain([&new]) {
                            assert_eq!(
                                db.read(&decided, key).await,
                                db.read(&written, key).await,
                                "{key} diverged from the twin"
                            );
                        }
                        drop(written);
                        let db = db.apply_batch(decided).await.unwrap();
                        let live = BTreeMap::from([
                            (a0, value(100)),
                            (b0, value(103)),
                            (b1, value(3)),
                            (c1, value(5)),
                            (d, value(6)),
                        ]);
                        assert_links(&db, &live, &[a1, c0, new, z]).await;
                        db.destroy().await.unwrap();
                    }
                });
            }
        };
    }

    staged_policy_matches_writes!(
        policy_staged_evictions_match_writes_any_ordered,
        OrderedFixedDb<
            mmr::Family,
            deterministic::Context,
            sha256::Digest,
            sha256::Digest,
            Sha256,
            OneCap,
            Sequential,
        >,
        fixed_db_config
    );
    staged_policy_matches_writes!(
        policy_staged_evictions_match_writes_current_ordered,
        current::ordered::fixed::Db<
            mmr::Family,
            deterministic::Context,
            sha256::Digest,
            sha256::Digest,
            Sha256,
            OneCap,
            32,
            Sequential,
        >,
        current::tests::fixed_config
    );

    /// A policy that keeps every entry walks the direct path, and for every pair of limits, with
    /// and without writes, its batch matches the batch of a scripted policy that keeps each entry
    /// it decides.
    async fn compact_matches_scripted_keep<D>(db: D)
    where
        D: DbAny<Family = mmr::Family, Key = sha256::Digest, Value = sha256::Digest>
            + crate::qmdb::any::test::Inspect<mmr::Family>,
        Operation<mmr::Family, <D as crate::qmdb::any::test::Inspect<mmr::Family>>::Update>:
            commonware_codec::Codec,
    {
        let keys = distinct(6);
        let seed = keys
            .iter()
            .fold(db.new_batch(), |batch, key| batch.write(*key, Some(*key)))
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap();
        let db = db.apply_batch(seed).await.unwrap();
        let value = Some(sha256::Digest::from([0xEE; 32]));
        let writes: [&[(usize, Option<sha256::Digest>)]; 3] =
            [&[], &[(1, value)], &[(2, None), (4, value)]];
        for entries in [0, 1, 3, usize::MAX] {
            for skips in [0, 2, u64::MAX] {
                for writes in writes {
                    let batch = || {
                        writes.iter().fold(db.new_batch(), |batch, &(i, value)| {
                            batch.write(keys[i], value)
                        })
                    };
                    let compact = batch()
                        .merkleize_with(&db, &mut Bounded { entries, skips })
                        .await
                        .unwrap();
                    let mut keep = Script::new(entries, skips, crate::qmdb::any::test::keep);
                    let scripted = batch().merkleize_with(&db, &mut keep).await.unwrap();
                    assert_same(&db, &compact, &scripted);
                }
            }
        }
        db.destroy().await.unwrap();
    }

    /// [`compact_matches_scripted_keep`] on an unordered Any database.
    #[test]
    fn compact_matches_scripted_keep_unordered() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("compact-keep");
            let db = AnyUnordered::init(context.child("db"), config, None)
                .await
                .unwrap();
            compact_matches_scripted_keep(db).await;
        });
    }

    /// [`compact_matches_scripted_keep`] on an ordered Any database.
    #[test]
    fn compact_matches_scripted_keep_ordered() {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("compact-keep");
            let db = AnyOrdered::init(context.child("db"), config, None)
                .await
                .unwrap();
            compact_matches_scripted_keep(db).await;
        });
    }

    /// Keeps every update it decides under limits that shrink with the operations the batch made
    /// inactive, so the limits the prefetch reads under differ from the limits the walk runs
    /// under.
    struct Shrinking {
        from: usize,
        visited: Vec<u64>,
    }

    impl Policy<mmr::Family, sha256::Digest, sha256::Digest> for Shrinking {
        fn evicts(&self) -> bool {
            false
        }

        fn limits(&self, made_inactive: usize) -> Limits {
            Limits {
                entries: self.from.saturating_sub(made_inactive),
                skips: u64::MAX,
            }
        }

        fn decide<'a>(
            &mut self,
            entry: Entry<'a, mmr::Family, sha256::Digest, sha256::Digest>,
        ) -> Decision<'a, sha256::Digest> {
            self.visited.push(*entry.location());
            entry.keep()
        }
    }

    /// A staged walk under limits that depend on the exact count decides what the direct walk
    /// decides, including when the exact limits allow nothing after a nonempty prefetch. The
    /// child's unstaged write targets a key active only in its unapplied parent. The prefetch's
    /// estimate leaves that key out, and the exact count includes it.
    #[rstest::rstest]
    // The prefetch reads under two entries; the walk gets one and moves the update at 1.
    #[case::one_entry(2, vec![1], 2)]
    // The prefetch reads under one entry; the walk gets none and leaves the floor inherited.
    #[case::no_entry(1, vec![], 0)]
    fn argument_dependent_limits_match_direct(
        #[case] from: usize,
        #[case] visited: Vec<u64>,
        #[case] floor: u64,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("shrinking");
            let db = AnyUnordered::init(context.child("db"), config, None)
                .await
                .unwrap();
            let keys = distinct(4);
            let seed = keys
                .iter()
                .fold(db.new_batch(), |batch, key| batch.write(*key, Some(*key)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();
            let created = sha256::Digest::from([0xCC; 32]);
            let parent = db
                .new_batch()
                .write(created, Some(created))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();

            let value = Some(sha256::Digest::from([0xEE; 32]));
            let mut policy = Shrinking {
                from,
                visited: Vec::new(),
            };
            let (batch, _) = parent
                .new_batch::<Sha256>()
                .stage(&keys[..0], &db)
                .await
                .unwrap();
            let staged = batch
                .merkleize_with(Vec::new(), vec![(created, value)], &db, &mut policy)
                .await
                .unwrap();
            let mut twin = Shrinking {
                from,
                visited: Vec::new(),
            };
            let direct = parent
                .new_batch::<Sha256>()
                .write(created, value)
                .merkleize_with(&db, &mut twin)
                .await
                .unwrap();
            assert_eq!(policy.visited, visited);
            assert_eq!(twin.visited, visited);
            assert_eq!(staged.bounds().inactivity_floor, loc(floor));
            assert_eq!(staged.root(), direct.root());
            drop((staged, direct, parent));
            db.destroy().await.unwrap();
        });
    }

    fn balance(n: u64) -> sha256::Digest {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        sha256::Digest::from(bytes)
    }

    fn held(value: &sha256::Digest) -> u64 {
        u64::from_be_bytes(value.as_ref()[..8].try_into().unwrap())
    }

    /// Charges `rent` to each active update it walks, which holds a key the database keeps around
    /// without a recent write. A balance that covers the rent is replaced by the remainder. One
    /// that does not is evicted, or zeroed by a policy that only debits.
    struct Rent {
        rent: u64,
        entries: usize,
        evicts: bool,
        /// Each charged key with the balance it held.
        charged: Vec<(sha256::Digest, u64)>,
    }

    impl Policy<mmr::Family, sha256::Digest, sha256::Digest> for Rent {
        fn evicts(&self) -> bool {
            self.evicts
        }

        fn limits(&self, _: usize) -> Limits {
            Limits {
                entries: self.entries,
                skips: u64::MAX,
            }
        }

        fn decide<'a>(
            &mut self,
            entry: Entry<'a, mmr::Family, sha256::Digest, sha256::Digest>,
        ) -> Decision<'a, sha256::Digest> {
            let balance_held = held(entry.value());
            self.charged.push((*entry.key(), balance_held));
            match balance_held.checked_sub(self.rent) {
                Some(left) => entry.replace(balance(left)),
                None if self.evicts => entry.evict().0,
                None => entry.replace(balance(0)),
            }
        }
    }

    /// A rent policy charges the keys the database keeps around without recent writes: each batch
    /// walks the oldest active updates first, so its entries land on the keys written longest ago,
    /// and a charged key moves to the tip behind the untouched ones. Evicting the broke keys takes
    /// the deferred path, and zeroing them takes the direct one.
    async fn rent_charges_untouched_keys<D>(db: D, evicts: bool)
    where
        D: DbAny<Family = mmr::Family, Key = sha256::Digest, Value = sha256::Digest>,
    {
        let keys = distinct(5);
        let seed = keys
            .iter()
            .zip([12, 3, 7, 0, 20])
            .fold(db.new_batch(), |batch, (key, balance_held)| {
                batch.write(*key, Some(balance(balance_held)))
            })
            .merkleize_with(&db, &mut Hold)
            .await
            .unwrap();
        let db = db.apply_batch(seed).await.unwrap();
        let broke = if evicts { None } else { Some(balance(0)) };

        // The first batch charges the three oldest keys.
        let mut rent = Rent {
            rent: 5,
            entries: 3,
            evicts,
            charged: Vec::new(),
        };
        let batch = db.new_batch().merkleize_with(&db, &mut rent).await.unwrap();
        let db = db.apply_batch(batch).await.unwrap();
        assert_eq!(rent.charged, [(keys[0], 12), (keys[1], 3), (keys[2], 7)]);
        for (key, expected) in keys.iter().zip([
            Some(balance(7)),
            broke,
            Some(balance(2)),
            Some(balance(0)),
            Some(balance(20)),
        ]) {
            assert_eq!(db.get(key).await.unwrap(), expected, "after one charge");
        }

        // The second batch reaches the two keys it has not charged before the charged ones,
        // which the first walk moved to the tip.
        let mut rent = Rent {
            rent: 5,
            entries: 3,
            evicts,
            charged: Vec::new(),
        };
        let batch = db.new_batch().merkleize_with(&db, &mut rent).await.unwrap();
        let db = db.apply_batch(batch).await.unwrap();
        assert_eq!(rent.charged, [(keys[3], 0), (keys[4], 20), (keys[0], 7)]);
        for (key, expected) in keys.iter().zip([
            Some(balance(2)),
            broke,
            Some(balance(2)),
            broke,
            Some(balance(15)),
        ]) {
            assert_eq!(db.get(key).await.unwrap(), expected, "after two charges");
        }
        db.destroy().await.unwrap();
    }

    /// [`rent_charges_untouched_keys`] on an unordered Any database.
    #[rstest::rstest]
    #[case::evicting(true)]
    #[case::debiting(false)]
    fn rent_charges_untouched_keys_unordered(#[case] evicts: bool) {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("rent");
            let db = AnyUnordered::init(context.child("db"), config, None)
                .await
                .unwrap();
            rent_charges_untouched_keys(db, evicts).await;
        });
    }

    /// [`rent_charges_untouched_keys`] on an ordered Any database, whose evictions relink neighbors.
    #[rstest::rstest]
    #[case::evicting(true)]
    #[case::debiting(false)]
    fn rent_charges_untouched_keys_ordered(#[case] evicts: bool) {
        deterministic::Runner::default().start(|context| async move {
            let config = fixed_db_config::<OneCap>("rent");
            let db = AnyOrdered::init(context.child("db"), config, None)
                .await
                .unwrap();
            rent_charges_untouched_keys(db, evicts).await;
        });
    }

    /// A staged read through a reachable, already applied grandparent records the grandparent's
    /// diff entry rather than a database location, so the child supersedes the key's location at
    /// the chain's recorded boundary. A bounded reinitialization returns the database to that
    /// boundary, where the grandparent is unapplied again, and the child applies there.
    macro_rules! staged_read_through_reachable_applied_grandparent {
        ($name:ident, $db:ty) => {
            #[test]
            fn $name() {
                let runner = deterministic::Runner::default();
                runner.start(|context| async move {
                    type TestDb = $db;
                    let config = fixed_db_config::<OneCap>("reachable-applied-grandparent");
                    let db = TestDb::init(context.child("initial"), config.clone(), None)
                        .await
                        .unwrap();
                    let v = |n: u8| Sha256::fill(n);
                    let key = colliding_digest(0x10, 0);
                    let other = colliding_digest(0x20, 0);
                    let seed = db
                        .new_batch()
                        .write(key, Some(v(1)))
                        .write(other, Some(v(2)))
                        .merkleize(&db)
                        .await
                        .unwrap();
                    let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();
                    let boundary = db.bounds().end;

                    // The grandparent writes the key. The parent leaves it alone and holds the
                    // floor so its walk does not copy the key into its own diff.
                    let grandparent = db
                        .new_batch()
                        .write(key, Some(v(11)))
                        .merkleize(&db)
                        .await
                        .unwrap();
                    let parent = grandparent
                        .new_batch::<Sha256>()
                        .write(other, Some(v(12)))
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    assert!(lookup_sorted(parent.diff.as_slice(), &key).is_none());
                    let db = db.apply_batch(Arc::clone(&grandparent)).await.unwrap();

                    // Stage the key with the grandparent applied but still held, then merkleize.
                    let (staged, values) = parent.new_batch::<Sha256>().stage(&[&key], &db).await.unwrap();
                    assert_eq!(values, vec![Some(v(11))]);
                    let grandparent_loc = lookup_sorted(grandparent.diff.as_slice(), &key).unwrap().loc().unwrap();
                    assert!(
                        matches!(
                            staged.resolutions[0],
                            Some((StagedLoc::Ancestor { loc, .. }, _)) if loc == grandparent_loc
                        ),
                        "a read through a reachable applied ancestor must resolve from its diff: {:?}",
                        staged.resolutions[0].as_ref().map(|(sloc, _)| *sloc)
                    );
                    let child = staged
                        .merkleize(vec![Slot::Put(v(21))], vec![], &db)
                        .await
                        .unwrap();
                    let entry = lookup_sorted(child.diff.as_slice(), &key).unwrap();
                    let seeded = lookup_sorted(grandparent.diff.as_slice(), &key).unwrap().base_old_loc();
                    assert!(seeded.is_some_and(|loc| loc < boundary));
                    assert_eq!(entry.base_old_loc(), seeded, "the child must supersede the seeded location");

                    // Return the database to the chain's recorded boundary and apply the child
                    // there. That applies the grandparent and the parent as well.
                    let db = db.commit().await.unwrap();
                    drop(db);
                    let db = TestDb::init(context.child("reinit"), config, Some(boundary)).await.unwrap();
                    assert_eq!(db.bounds().end, boundary);
                    assert_eq!(child.get(&key, &db).await.unwrap(), Some(v(21)));
                    let db = db.apply_batch(child).await.unwrap();
                    assert_eq!(db.get(&key).await.unwrap(), Some(v(21)));
                    assert_eq!(db.get(&other).await.unwrap(), Some(v(12)));
                    drop((grandparent, parent));
                    db.destroy().await.unwrap();
                });
            }
        };
    }

    staged_read_through_reachable_applied_grandparent!(
        staged_read_through_reachable_applied_grandparent_unordered,
        AnyUnordered
    );
    staged_read_through_reachable_applied_grandparent!(
        staged_read_through_reachable_applied_grandparent_ordered,
        AnyOrdered
    );

    /// Staging a key through a reachable, already applied grandparent reads it from the
    /// grandparent's diff. After the grandparent is dropped, expanding the same key reads it from
    /// the unchanged database. Both slots must resolve to the grandparent's location, putting the
    /// key through one slot and deleting it through the other must merkleize to the same root as
    /// a plain put and delete, and the later write, the delete, must win.
    macro_rules! staged_expand_after_dropping_applied_grandparent {
        ($name:ident, $db:ty) => {
            #[test]
            fn $name() {
                let runner = deterministic::Runner::default();
                runner.start(|context| async move {
                    type TestDb = $db;
                    let config = fixed_db_config::<OneCap>("expand-after-dropped-grandparent");
                    let db = TestDb::init(context.child("db"), config, None)
                        .await
                        .unwrap();
                    let v = |n: u8| Sha256::fill(n);
                    let key = colliding_digest(0x10, 0);
                    let other = colliding_digest(0x20, 0);
                    let seed = db
                        .new_batch()
                        .write(key, Some(v(1)))
                        .write(other, Some(v(2)))
                        .merkleize(&db)
                        .await
                        .unwrap();
                    let db = db.apply_batch(seed).await.unwrap();

                    // The grandparent writes the key. The parent leaves it alone and holds the
                    // floor so its walk does not copy the key into its own diff.
                    let grandparent = db
                        .new_batch()
                        .write(key, Some(v(11)))
                        .merkleize(&db)
                        .await
                        .unwrap();
                    let parent = grandparent
                        .new_batch::<Sha256>()
                        .write(other, Some(v(12)))
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    assert!(lookup_sorted(parent.diff.as_slice(), &key).is_none());
                    let db = db.apply_batch(Arc::clone(&grandparent)).await.unwrap();

                    // Stage the key through the held grandparent, then drop the grandparent and
                    // expand the same key from the unchanged database.
                    let (staged, _) = parent
                        .new_batch::<Sha256>()
                        .stage(&[&key], &db)
                        .await
                        .unwrap();
                    let size = db.bounds().end;
                    let grandparent_loc = lookup_sorted(grandparent.diff.as_slice(), &key)
                        .and_then(DiffEntry::loc)
                        .unwrap();
                    drop(grandparent);
                    let (staged, _, values) = staged.expand(&[&key], &db).await.unwrap();
                    assert_eq!(values, vec![Some(v(11))]);
                    assert_eq!(db.bounds().end, size);
                    assert!(
                        matches!(
                            staged.resolutions[0],
                            Some((StagedLoc::Ancestor { loc, .. }, _)) if loc == grandparent_loc
                        ),
                        "the staged slot must resolve in the grandparent's diff"
                    );
                    assert_eq!(
                        staged.resolutions[1].as_ref().map(|(sloc, _)| *sloc),
                        Some(StagedLoc::Committed(grandparent_loc)),
                        "the expanded slot must resolve at the grandparent's database location"
                    );
                    assert_eq!(
                        staged.resolutions[0].as_ref().map(|(_, cached)| cached),
                        staged.resolutions[1].as_ref().map(|(_, cached)| cached),
                        "both slots must cache the payload of the same update"
                    );

                    // Writing the key through both slots matches a plain batch that puts and then
                    // deletes it, and the later write wins. For the ordered kind the delete relinks
                    // the key's predecessor through the cached successor.
                    let expected = parent
                        .new_batch::<Sha256>()
                        .write(key, Some(v(21)))
                        .write(key, None)
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    let merkleized = staged
                        .merkleize_with(
                            vec![Slot::Put(v(21)), Slot::Delete],
                            vec![],
                            &db,
                            &mut Hold,
                        )
                        .await
                        .unwrap();
                    assert_eq!(merkleized.root(), expected.root());
                    let db = db.apply_batch(merkleized).await.unwrap();
                    assert_eq!(db.get(&key).await.unwrap(), None);
                    drop((expected, parent));
                    db.destroy().await.unwrap();
                });
            }
        };
    }

    staged_expand_after_dropping_applied_grandparent!(
        staged_expand_after_dropping_applied_grandparent_unordered,
        AnyUnordered
    );
    staged_expand_after_dropping_applied_grandparent!(
        staged_expand_after_dropping_applied_grandparent_ordered,
        AnyOrdered
    );

    /// Staging a key through a dropped, unapplied grandparent reads it from the grandparent's diff,
    /// and the parent retains that diff with the grandparent's operations. Merkleizing a child of
    /// the parent returns `StaleBatch` until the database applies the grandparent. Applying the
    /// parent applies both, and expanding the key then reads it from the database. Both slots must
    /// resolve to the grandparent's location, writing the key through both slots must merkleize to
    /// the same root as writing it twice, and the later write must win.
    macro_rules! staged_expand_after_applying_dropped_grandparent {
        ($name:ident, $db:ty) => {
            #[test]
            fn $name() {
                let runner = deterministic::Runner::default();
                runner.start(|context| async move {
                    type TestDb = $db;
                    let config = fixed_db_config::<OneCap>("expand-after-applying-dropped");
                    let db = TestDb::init(context.child("db"), config, None)
                        .await
                        .unwrap();
                    let v = |n: u8| Sha256::fill(n);
                    let key = colliding_digest(0x10, 0);
                    let other = colliding_digest(0x20, 0);
                    let seed = db
                        .new_batch()
                        .write(key, Some(v(1)))
                        .write(other, Some(v(2)))
                        .merkleize(&db)
                        .await
                        .unwrap();
                    let db = db.apply_batch(seed).await.unwrap();

                    // The grandparent writes the key. The parent leaves it alone and holds the
                    // floor so its walk does not copy the key into its own diff.
                    let grandparent = db
                        .new_batch()
                        .write(key, Some(v(11)))
                        .merkleize(&db)
                        .await
                        .unwrap();
                    let parent = grandparent
                        .new_batch::<Sha256>()
                        .write(other, Some(v(12)))
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    assert!(lookup_sorted(parent.diff.as_slice(), &key).is_none());
                    let grandparent_loc = lookup_sorted(grandparent.diff.as_slice(), &key)
                        .and_then(DiffEntry::loc)
                        .unwrap();

                    // Drop the unapplied grandparent and stage the key through its retained diff.
                    drop(grandparent);
                    let (staged, values) = parent
                        .new_batch::<Sha256>()
                        .stage(&[&key], &db)
                        .await
                        .unwrap();
                    assert_eq!(values, vec![Some(v(11))]);
                    assert!(
                        matches!(
                            staged.resolutions[0],
                            Some((StagedLoc::Ancestor { loc, .. }, _)) if loc == grandparent_loc
                        ),
                        "a read through a dropped unapplied ancestor must resolve from its diff"
                    );
                    assert!(
                        matches!(
                            parent
                                .new_batch::<Sha256>()
                                .merkleize_with(&db, &mut Hold)
                                .await,
                            Err(crate::qmdb::Error::StaleBatch)
                        ),
                        "a child must not merkleize while a dropped ancestor is unapplied"
                    );

                    // Apply the parent along with the grandparent from its retained diff, and
                    // expand the same key from the database.
                    let db = db.apply_batch(Arc::clone(&parent)).await.unwrap();
                    let (staged, _, values) = staged.expand(&[&key], &db).await.unwrap();
                    assert_eq!(values, vec![Some(v(11))]);
                    assert_eq!(
                        staged.resolutions[1].as_ref().map(|(sloc, _)| *sloc),
                        Some(StagedLoc::Committed(grandparent_loc)),
                        "the expanded slot must resolve at the grandparent's database location"
                    );
                    assert_eq!(
                        staged.resolutions[0].as_ref().map(|(_, cached)| cached),
                        staged.resolutions[1].as_ref().map(|(_, cached)| cached),
                        "both slots must cache the payload of the same update"
                    );

                    // Writing the key through both slots matches a plain batch that writes it
                    // twice, and the later write wins.
                    let expected = parent
                        .new_batch::<Sha256>()
                        .write(key, Some(v(21)))
                        .write(key, Some(v(22)))
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    let merkleized = staged
                        .merkleize_with(
                            vec![Slot::Put(v(21)), Slot::Put(v(22))],
                            vec![],
                            &db,
                            &mut Hold,
                        )
                        .await
                        .unwrap();
                    assert_eq!(merkleized.root(), expected.root());
                    let db = db.apply_batch(merkleized).await.unwrap();
                    assert_eq!(db.get(&key).await.unwrap(), Some(v(22)));
                    drop((expected, parent));
                    db.destroy().await.unwrap();
                });
            }
        };
    }

    staged_expand_after_applying_dropped_grandparent!(
        staged_expand_after_applying_dropped_grandparent_unordered,
        AnyUnordered
    );
    staged_expand_after_applying_dropped_grandparent!(
        staged_expand_after_applying_dropped_grandparent_ordered,
        AnyOrdered
    );

    /// Staged writes through one or two pending ancestors must merkleize to the root of the
    /// explicit `get_many` + `write` + `merkleize` path, whether the keys are staged at once,
    /// staged and then expanded, or staged in another order. The reads cover keys the ancestors
    /// updated, created, deleted, and relinked, keys only the database holds, and a missing key,
    /// with one key read in three slots. The writes update, delete, and create keys next to them,
    /// so ordered links change around ancestor-resolved keys.
    ///
    /// `$relinked` is how a read of a1 resolves. An ordered ancestor's create of a5 rewrites a1's
    /// link, while an unordered ancestor leaves a1 in the database.
    macro_rules! staged_parity_through_pending_ancestors {
        ($name:ident, $db:ty, $relinked:literal) => {
            #[test]
            fn $name() {
                let runner = deterministic::Runner::default();
                runner.start(|context| async move {
                    type TestDb = $db;
                    let v = |n: u64| colliding_digest(0xF0, n);
                    let [a0, a1, a5, b0, b1, c0, c1, c5, d0, e0, missing, fresh] = [
                        (0x10, 0),
                        (0x10, 1),
                        (0x10, 5),
                        (0x20, 0),
                        (0x20, 1),
                        (0x30, 0),
                        (0x30, 1),
                        (0x30, 5),
                        (0x40, 0),
                        (0x50, 0),
                        (0x60, 0),
                        (0x20, 7),
                    ]
                    .map(|(prefix, suffix)| colliding_digest(prefix, suffix));

                    for depth in [1usize, 2] {
                        let config = fixed_db_config::<OneCap>(&format!("staged-pending-{depth}"));
                        let db = TestDb::init(
                            context.child("db").with_attribute("depth", depth),
                            config,
                            None,
                        )
                        .await
                        .unwrap();

                        // Seed every key except a5, c5, `missing`, and `fresh`.
                        let seed = [a0, a1, b0, b1, c0, c1, d0, e0]
                            .iter()
                            .zip(0..)
                            .fold(db.new_batch(), |batch, (key, i)| {
                                batch.write(*key, Some(v(i)))
                            })
                            .merkleize_with(&db, &mut Hold)
                            .await
                            .unwrap();
                        let db = db.apply_batch(seed).await.unwrap();

                        // The oldest ancestor updates a0, creates a5 (relinking a1), and deletes
                        // b1 (relinking b0). At depth 2 a newer ancestor updates c0, creates c5
                        // (relinking c1), and deletes d0. Every ancestor holds the floor, so its
                        // diff holds only these writes and relinks.
                        let mut ancestors = vec![
                            db.new_batch()
                                .write(a0, Some(v(100)))
                                .write(a5, Some(v(101)))
                                .write(b1, None)
                                .merkleize_with(&db, &mut Hold)
                                .await
                                .unwrap(),
                        ];
                        if depth == 2 {
                            let parent = ancestors[0]
                                .new_batch::<Sha256>()
                                .write(c0, Some(v(200)))
                                .write(c5, Some(v(201)))
                                .write(d0, None)
                                .merkleize_with(&db, &mut Hold)
                                .await
                                .unwrap();
                            ancestors.push(parent);
                        }
                        let tip = Arc::clone(ancestors.last().unwrap());

                        // a0 is read three times: its first two slots put and its last keeps, so
                        // the second put wins. a5 and c5 are deleted, b1 is recreated, e0 is
                        // deleted next to the ancestors' changes, and the missing key is created.
                        // The unstaged writes create a key after b0 and update the relinked b0.
                        let read_keys = [a0, a5, a1, b1, c0, c5, e0, missing, a0, a0];
                        let keys: Vec<_> = read_keys.iter().collect();
                        let slots = vec![
                            Slot::Put(v(300)),
                            Slot::Delete,
                            Slot::Put(v(301)),
                            Slot::Put(v(302)),
                            Slot::Put(v(303)),
                            Slot::Delete,
                            Slot::Delete,
                            Slot::Put(v(304)),
                            Slot::Put(v(305)),
                            Slot::Keep,
                        ];
                        let unstaged = vec![(fresh, Some(v(306))), (b0, Some(v(307)))];

                        // The explicit path reads the keys, writes the slots in order, and applies
                        // the unstaged writes last.
                        let mut explicit = tip.new_batch::<Sha256>();
                        let explicit_values = explicit.get_many(&keys, &db).await.unwrap();
                        for (key, slot) in read_keys.iter().zip(&slots) {
                            if let Some(value) = slot.into_mutation() {
                                explicit = explicit.write(*key, value);
                            }
                        }
                        for (key, value) in &unstaged {
                            explicit = explicit.write(*key, *value);
                        }
                        let explicit = explicit.merkleize(&db).await.unwrap();

                        // A key an ancestor updated, created, or relinked resolves in that
                        // ancestor's diff, a key only the database holds resolves there, and a
                        // deleted or missing key stays unresolved.
                        let (staged, staged_values) =
                            tip.new_batch::<Sha256>().stage(&keys, &db).await.unwrap();
                        let kinds: Vec<_> = staged
                            .resolutions
                            .iter()
                            .map(|resolution| match resolution {
                                Some((StagedLoc::Ancestor { .. }, _)) => "ancestor",
                                Some((StagedLoc::Committed(_), _)) => "committed",
                                None => "unresolved",
                            })
                            .collect();
                        let (c0_kind, c5_kind) = if depth == 2 {
                            ("ancestor", "ancestor")
                        } else {
                            ("committed", "unresolved")
                        };
                        assert_eq!(
                            kinds,
                            [
                                "ancestor",
                                "ancestor",
                                $relinked,
                                "unresolved",
                                c0_kind,
                                c5_kind,
                                "committed",
                                "unresolved",
                                "ancestor",
                                "ancestor",
                            ],
                            "each read must resolve at its key's newest update at depth {depth}"
                        );
                        let staged = staged
                            .merkleize(slots.clone(), unstaged.clone(), &db)
                            .await
                            .unwrap();

                        // Staging the reads in another order, each slot's write moving with its
                        // read, must merkleize to the same root. Swapping the first two slots
                        // keeps a0's last put in a later slot than its first.
                        let mut swapped_keys = keys.clone();
                        swapped_keys.swap(0, 1);
                        let mut swapped_slots = slots.clone();
                        swapped_slots.swap(0, 1);
                        let (swapped, _) = tip
                            .new_batch::<Sha256>()
                            .stage(&swapped_keys, &db)
                            .await
                            .unwrap();
                        let swapped = swapped
                            .merkleize(swapped_slots, unstaged.clone(), &db)
                            .await
                            .unwrap();

                        // Staging a prefix and expanding with the rest must agree.
                        let split = 4;
                        let (expanded, mut expanded_values) = tip
                            .new_batch::<Sha256>()
                            .stage(&keys[..split], &db)
                            .await
                            .unwrap();
                        let (expanded, _, suffix_values) =
                            expanded.expand(&keys[split..], &db).await.unwrap();
                        expanded_values.extend(suffix_values);
                        let expanded = expanded.merkleize(slots, unstaged, &db).await.unwrap();

                        // Both staged paths must match the explicit path.
                        assert_eq!(staged_values, explicit_values);
                        assert_eq!(expanded_values, explicit_values);
                        assert_eq!(
                            staged.root(),
                            explicit.root(),
                            "the staged root must match the explicit root at depth {depth}"
                        );
                        assert_eq!(
                            expanded.root(),
                            explicit.root(),
                            "the expanded root must match the explicit root at depth {depth}"
                        );
                        assert_eq!(
                            swapped.root(),
                            explicit.root(),
                            "the root must not depend on slot order at depth {depth}"
                        );

                        // Applying the staged batch applies the pending ancestors with it.
                        let db = db.apply_batch(staged).await.unwrap();
                        assert_eq!(db.root(), explicit.root());
                        for (key, value) in [
                            (a0, Some(v(305))),
                            (a5, None),
                            (a1, Some(v(301))),
                            (b1, Some(v(302))),
                            (c0, Some(v(303))),
                            (c5, None),
                            (e0, None),
                            (missing, Some(v(304))),
                            (fresh, Some(v(306))),
                            (b0, Some(v(307))),
                        ] {
                            assert_eq!(db.get(&key).await.unwrap(), value);
                        }
                        drop((ancestors, tip, explicit, expanded, swapped));
                        db.destroy().await.unwrap();
                    }
                });
            }
        };
    }

    staged_parity_through_pending_ancestors!(
        staged_parity_through_pending_ancestors_unordered,
        AnyUnordered,
        "committed"
    );
    staged_parity_through_pending_ancestors!(
        staged_parity_through_pending_ancestors_ordered,
        AnyOrdered,
        "ancestor"
    );

    /// Apply consumes the dropped-prefix fixups in key order with a cursor that skips fixup keys
    /// absent from the apply merge. `blocker` is written only by the dropped ancestor and by an
    /// applied reachable ancestor, so it precedes the merge's keys in the fixup list without
    /// appearing in the merge, and the later keys `created` (created by the dropped ancestor) and
    /// `updated` (seeded, then updated by it) must still take their fixups.
    macro_rules! apply_skips_fixups_for_keys_outside_the_merge {
        ($name:ident, $db:ty) => {
            #[test]
            fn $name() {
                let runner = deterministic::Runner::default();
                runner.start(|context| async move {
                    type TestDb = $db;
                    let config = fixed_db_config::<OneCap>("fixups-outside-merge");
                    let db = TestDb::init(context.child("db"), config.clone(), None)
                        .await
                        .unwrap();
                    let v = |n: u8| Sha256::fill(n);
                    let blocker = colliding_digest(0x10, 0);
                    let created = colliding_digest(0x20, 0);
                    let updated = colliding_digest(0x30, 0);
                    let own = colliding_digest(0x40, 0);
                    assert!(blocker < created && created < updated && updated < own);
                    let seed = db
                        .new_batch()
                        .write(updated, Some(v(1)))
                        .merkleize(&db)
                        .await
                        .unwrap();
                    let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

                    // X (to be dropped) writes all three keys. Y rewrites only the blocker. Z
                    // rewrites the other two. C, merkleized after X is applied and dropped, writes
                    // a key of its own. Y, Z, and C hold the floor so no walk copies the blocker
                    // into a diff that the apply merges.
                    let x = db
                        .new_batch()
                        .write(blocker, Some(v(10)))
                        .write(created, Some(v(11)))
                        .write(updated, Some(v(12)))
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    let y = x
                        .new_batch::<Sha256>()
                        .write(blocker, Some(v(20)))
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    let z = y
                        .new_batch::<Sha256>()
                        .write(created, Some(v(31)))
                        .write(updated, Some(v(32)))
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    let db = db.apply_batch(x).await.unwrap();
                    let db = db.apply_batch(Arc::clone(&y)).await.unwrap();
                    let c = z
                        .new_batch::<Sha256>()
                        .write(own, Some(v(40)))
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    let fixups: Vec<_> = c.ancestor_base_locs.iter().map(|(k, _)| *k).collect();
                    assert_eq!(
                        fixups,
                        vec![blocker, created, updated],
                        "fixup keys in key order"
                    );
                    assert!(
                        lookup_sorted(z.diff.as_slice(), &blocker).is_none()
                            && lookup_sorted(c.diff.as_slice(), &blocker).is_none(),
                        "the blocker must be absent from the apply merge"
                    );

                    // Applying C at Y's tip merges C with Z. Every key must end at exactly one
                    // index location, the location of its final write, with the superseded
                    // locations of the dropped ancestor cleared from the activity bitmap.
                    let x_created = c.ancestor_base_locs[1].1.unwrap();
                    let x_updated = c.ancestor_base_locs[2].1.unwrap();

                    // The final location of a key is C's own entry when its floor walk or a
                    // link rewrite moved the key, else Z's write.
                    let final_loc = |key: &sha256::Digest| {
                        lookup_sorted(c.diff.as_slice(), key)
                            .or_else(|| lookup_sorted(z.diff.as_slice(), key))
                            .unwrap()
                            .loc()
                            .unwrap()
                    };
                    let z_created = final_loc(&created);
                    let z_updated = final_loc(&updated);
                    let db = db.apply_batch(Arc::clone(&c)).await.unwrap();
                    let expected = [
                        (blocker, Some(v(20))),
                        (created, Some(v(31))),
                        (updated, Some(v(32))),
                        (own, Some(v(40))),
                    ];
                    for (key, value) in expected {
                        assert_eq!(db.get(&key).await.unwrap(), value, "live {key:?}");
                    }
                    let locs =
                        |key: &sha256::Digest| db.index.get(key).copied().collect::<Vec<_>>();
                    assert_eq!(locs(&created), vec![z_created]);
                    assert_eq!(locs(&updated), vec![z_updated]);
                    assert!(!db.bitmap.get_bit(*x_created));
                    assert!(!db.bitmap.get_bit(*x_updated));
                    assert!(db.bitmap.get_bit(*z_created));
                    assert!(db.bitmap.get_bit(*z_updated));
                    let root = db.root();
                    let db = db.commit().await.unwrap();
                    drop(db);
                    let db = TestDb::init(context.child("reopen"), config, None)
                        .await
                        .unwrap();
                    assert_eq!(db.root(), root);
                    for (key, value) in expected {
                        assert_eq!(db.get(&key).await.unwrap(), value, "reopened {key:?}");
                    }
                    drop((y, z, c));
                    db.destroy().await.unwrap();
                });
            }
        };
    }

    apply_skips_fixups_for_keys_outside_the_merge!(
        apply_skips_fixups_for_keys_outside_the_merge_unordered,
        AnyUnordered
    );
    apply_skips_fixups_for_keys_outside_the_merge!(
        apply_skips_fixups_for_keys_outside_the_merge_ordered,
        AnyOrdered
    );

    #[commonware_macros::test_group("miri")]
    #[test]
    fn parallel_merge_by_and_ancestor_base_locs_match_sequential() {
        let a: Vec<(u64, u64)> = (0..5_000u64).map(|i| (i * 2, i)).collect();
        let b: Vec<(u64, u64)> = (0..5_000u64).map(|i| (i * 2 + 1, i + 10_000)).collect();
        let expected = merge_by(a.clone(), b.clone(), |x, y| x.0 < y.0);
        let got_seq = parallel_merge_by(a.clone(), b.clone(), |x, y| x.0 < y.0, &Sequential);
        assert_eq!(got_seq, expected);

        let mk = |start: u64,
                  step: u64,
                  count: u64,
                  base: u64|
         -> Arc<DiffVec<u64, crate::mmr::Family>> {
            Arc::new(
                (0..count)
                    .map(|i| {
                        let k = start + i * step;
                        (
                            k,
                            DiffEntry::Active {
                                loc: Location::new(base + i),
                                base_old_loc: None,
                            },
                        )
                    })
                    .collect(),
            )
        };
        let anc = vec![mk(0, 2, 2_500, 100), mk(1, 2, 2_500, 5_000)];
        let dropped = vec![mk(0, 3, 2_000, 10), mk(1, 3, 2_000, 40)];
        let mut cursors = DiffCursors::new(dropped.iter().map(|d| d.as_slice()));
        let exp_abl: Vec<_> = DiffMerge::new(anc.iter().map(|d| d.as_slice()))
            .filter_map(|(k, _)| cursors.resolve(k).map(|e| (*k, e.loc())))
            .collect();
        let got_abl_seq = compute_ancestor_base_locs(&anc, &dropped, &Sequential);
        assert_eq!(got_abl_seq, exp_abl);

        #[cfg(not(miri))]
        {
            let pool = commonware_parallel::Rayon::new(
                commonware_parallel::rayon::ThreadPoolBuilder::new(commonware_utils::NZUsize!(4)),
            )
            .unwrap();
            let got_par = parallel_merge_by(a, b, |x, y| x.0 < y.0, &pool);
            assert_eq!(got_par, expected);

            let got_abl = compute_ancestor_base_locs(&anc, &dropped, &pool);
            assert_eq!(got_abl, exp_abl);
        }
    }
}
