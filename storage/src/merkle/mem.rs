//! Generic in-memory Merkle structure, parameterized by [`Family`].
//!
//! Both MMR and MMB share the same node storage, pruning, root computation, and proof logic.
//! This module provides the unified [`Mem`] struct; per-family modules re-export it as
//! `mmr::mem::Mmr` and `mmb::mem::Mmb` via type aliases.

use crate::merkle::{
    Error, Family, Location, MAX_PINNED_NODES, Position, Proof, RangePlan, Readable, batch,
    hasher::Hasher,
};
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use commonware_cryptography::Digest;
use commonware_parallel::Strategy;
use core::{iter, ops::Range};

/// Configuration for initializing a [`Mem`].
pub struct Config<F: Family, D: Digest> {
    /// The retained nodes.
    pub nodes: Vec<D>,

    /// The leaf location up to which pruning has been performed, or 0 if never pruned.
    pub pruning_boundary: Location<F>,

    /// The pinned nodes, in the order expected by [`Family::nodes_to_pin`].
    pub pinned_nodes: Vec<D>,
}

/// A basic, `no_std`-compatible Merkle structure where all nodes are stored in-memory.
///
/// Nodes are either _retained_, _pruned_, or _pinned_. Retained nodes are stored in the main deque.
/// Pruned nodes precede `pruning_boundary` and are no longer stored unless they are part of the
/// pruning-boundary pinned-node set, in which case they are kept in `pinned_nodes`.
///
/// Mutations go through the batch API: create an
/// [`UnmerkleizedBatch`](batch::UnmerkleizedBatch) via [`Self::new_batch`], accumulate changes,
/// merkleize, then apply the result via [`Self::apply_batch`]. Roots are computed explicitly with
/// [`Self::root`] from a caller-supplied `inactive_peaks` count, with the bagging policy carried
/// by the supplied [`Hasher`].
#[derive(Clone, Debug)]
pub struct Mem<F: Family, D: Digest> {
    /// The retained nodes, starting at `pruning_boundary`.
    nodes: VecDeque<D>,

    /// The highest position for which pruning has been performed, or 0 if never pruned.
    ///
    /// # Invariant
    ///
    /// This is always leaf-aligned (the position corresponding to some `Location`).
    pruning_boundary: Position<F>,

    /// Auxiliary map from node position to the digest of any pinned node.
    pinned_nodes: BTreeMap<Position<F>, D>,
}

impl<F: Family, D: Digest> Default for Mem<F, D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: Family, D: Digest> Mem<F, D> {
    /// Create a new, empty structure.
    pub const fn new() -> Self {
        Self {
            nodes: VecDeque::new(),
            pruning_boundary: Position::new(0),
            pinned_nodes: BTreeMap::new(),
        }
    }

    /// Return a [`Mem`] initialized with the given `config`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPinnedNodes`] if the number of pinned nodes doesn't match the
    /// expected count for `config.pruning_boundary`.
    ///
    /// Returns [`Error::InvalidSize`] if the resulting size is invalid.
    pub fn init(config: Config<F, D>) -> Result<Self, Error<F>> {
        let pruning_boundary = Position::try_from(config.pruning_boundary)?;

        let Some(size) = pruning_boundary.checked_add(config.nodes.len() as u64) else {
            return Err(Error::InvalidSize(u64::MAX));
        };
        if !size.is_valid_size() {
            return Err(Error::InvalidSize(*size));
        }

        if config.pinned_nodes.len() != F::nodes_to_pin(config.pruning_boundary).count() {
            return Err(Error::InvalidPinnedNodes);
        }

        let pinned_nodes = F::nodes_to_pin(config.pruning_boundary)
            .zip(config.pinned_nodes)
            .collect();
        let nodes = VecDeque::from(config.nodes);

        Ok(Self {
            nodes,
            pruning_boundary,
            pinned_nodes,
        })
    }

    /// Re-initialize with the given nodes, pruning boundary, and pinned nodes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPinnedNodes`] if the provided pinned node count is invalid for the
    /// given state.
    ///
    /// Returns [`Error::LocationOverflow`] if `pruning_boundary` exceeds [`Family::MAX_LEAVES`].
    pub fn from_components(
        nodes: Vec<D>,
        pruning_boundary: Location<F>,
        pinned_nodes: Vec<D>,
    ) -> Result<Self, Error<F>> {
        Self::init(Config {
            nodes,
            pruning_boundary,
            pinned_nodes,
        })
    }

    /// Compute the root digest for this structure using `inactive_peaks` and the bagging carried by
    /// `hasher`.
    pub fn root(
        &self,
        hasher: &impl Hasher<F, Digest = D>,
        inactive_peaks: usize,
    ) -> Result<D, Error<F>> {
        let size = self.size();
        let leaves = Location::try_from(size).expect("invalid merkle size");
        let mut peaks = [Position::<F>::default(); MAX_PINNED_NODES];
        let mut count = 0;
        for (pos, _) in F::peaks(size) {
            peaks[count] = pos;
            count += 1;
        }
        let peaks = peaks[..count]
            .iter()
            .map(|&pos| self.get_node_unchecked(pos));
        hasher.root(leaves, inactive_peaks, peaks)
    }

    /// Return the total number of nodes, irrespective of any pruning.
    pub fn size(&self) -> Position<F> {
        Position::new(self.nodes.len() as u64 + *self.pruning_boundary)
    }

    /// Return the total number of leaves.
    pub fn leaves(&self) -> Location<F> {
        Location::try_from(self.size()).expect("invalid merkle size")
    }

    /// Return the leaf location pruning has been performed up to, or 0 if never pruned.
    ///
    /// Nodes below this location are dropped except for those pinned for root computation and
    /// proof generation, which [`Self::get_node`] still returns.
    pub fn pruning_boundary(&self) -> Location<F> {
        Location::try_from(self.pruning_boundary).expect("valid pruning_boundary")
    }

    /// Returns `[start, end)` where `start` is the oldest retained leaf and `end` is the total
    /// leaf count.
    pub fn bounds(&self) -> Range<Location<F>> {
        self.pruning_boundary()..self.leaves()
    }

    /// Return a new iterator over the peaks.
    pub fn peak_iterator(&self) -> impl Iterator<Item = (Position<F>, u32)> + use<F, D> {
        F::peaks(self.size())
    }

    /// Return the digests of the peaks, oldest first.
    pub(crate) fn peaks(&self) -> impl Iterator<Item = D> + '_ {
        F::peaks(self.size()).map(|(pos, _)| *self.get_node_unchecked(pos))
    }

    /// Return the requested node if it is either retained or present in the pinned_nodes map, and
    /// panic otherwise.
    ///
    /// # Panics
    ///
    /// Panics if the requested node does not exist.
    pub(crate) fn get_node_unchecked(&self, pos: Position<F>) -> &D {
        if pos < self.pruning_boundary {
            return self
                .pinned_nodes
                .get(&pos)
                .expect("requested node is pruned and not pinned");
        }

        &self.nodes[self.pos_to_index(pos)]
    }

    /// Return the retained nodes at positions `[from_pos, size())`, in order, as up to two
    /// contiguous slices (the second is non-empty only when the range wraps the underlying ring
    /// buffer). Lets callers copy or encode a run of nodes without a per-position lookup.
    ///
    /// # Panics
    ///
    /// Panics if `from_pos` precedes the oldest retained position.
    #[cfg(feature = "std")]
    pub(crate) fn nodes_from(&self, from_pos: Position<F>) -> (&[D], &[D]) {
        let start = self.pos_to_index(from_pos);
        let (head, tail) = self.nodes.as_slices();
        if start >= head.len() {
            (&tail[start - head.len()..], &[])
        } else {
            (&head[start..], tail)
        }
    }

    /// Return the index of the element in the current nodes vector given its position.
    ///
    /// # Panics
    ///
    /// Panics if `pos` precedes the oldest retained position.
    fn pos_to_index(&self, pos: Position<F>) -> usize {
        assert!(
            pos >= self.pruning_boundary,
            "pos precedes oldest retained position"
        );
        (*pos - *self.pruning_boundary) as usize
    }

    /// Return the requested node or `None` if it is not stored.
    pub fn get_node(&self, pos: Position<F>) -> Option<D> {
        if pos < self.pruning_boundary {
            return self.pinned_nodes.get(&pos).copied();
        }

        self.nodes.get(self.pos_to_index(pos)).copied()
    }

    /// Get the nodes (position + digest) that need to be pinned when pruned to `prune_loc`.
    pub(crate) fn nodes_to_pin(&self, prune_loc: Location<F>) -> BTreeMap<Position<F>, D> {
        F::nodes_to_pin(prune_loc)
            .map(|pos| (pos, *self.get_node_unchecked(pos)))
            .collect()
    }

    /// Prune all nodes up to but not including the given leaf location, and pin the nodes still
    /// required for root computation and proof generation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LocationOverflow`] if `loc` exceeds [`Family::MAX_LEAVES`].
    /// Returns [`Error::LeafOutOfBounds`] if `loc` exceeds the current leaf count.
    pub fn prune(&mut self, loc: Location<F>) -> Result<(), Error<F>> {
        if loc > self.leaves() {
            return Err(Error::LeafOutOfBounds(loc));
        }

        let pos = Position::try_from(loc)?;
        if pos <= self.pruning_boundary {
            return Ok(());
        }

        self.prune_to_loc(loc);
        Ok(())
    }

    /// Prune all retained nodes.
    pub fn prune_all(&mut self) {
        if !self.nodes.is_empty() {
            self.prune_to_loc(self.leaves());
        }
    }

    /// Location-based pruning.
    fn prune_to_loc(&mut self, loc: Location<F>) {
        let pinned = self.nodes_to_pin(loc);
        let pos = Position::try_from(loc).expect("valid location");
        let retained_nodes = self.pos_to_index(pos);
        self.pinned_nodes = pinned;
        self.nodes.drain(0..retained_nodes);
        self.pruning_boundary = pos;
    }

    /// Give memory back after a large prune but leave room for the retained nodes
    /// to double before the next allocation.
    #[cfg(any(feature = "std", test))]
    pub(crate) fn shrink_if_sparse(&mut self) {
        if self.nodes.len() < self.nodes.capacity() / 4 {
            self.nodes.shrink_to(self.nodes.len() * 2);
        }
    }

    /// Return an inclusion proof for the element at location `loc`.
    ///
    /// The proof commits to `inactive_peaks`; peak bagging is selected by `hasher`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LocationOverflow`] if `loc` exceeds the valid range.
    /// Returns [`Error::LeafOutOfBounds`] if `loc` >= [`Self::leaves()`].
    /// Returns [`Error::ElementPruned`] if a required node is missing.
    pub fn proof(
        &self,
        hasher: &impl Hasher<F, Digest = D>,
        loc: Location<F>,
        inactive_peaks: usize,
    ) -> Result<Proof<F, D>, Error<F>> {
        if !loc.is_valid_index() {
            return Err(Error::LocationOverflow(loc));
        }
        self.range_proof(hasher, loc..loc + 1, inactive_peaks)
            .map_err(|e| match e {
                Error::RangeOutOfBounds(_) => Error::LeafOutOfBounds(loc),
                _ => e,
            })
    }

    /// Return an inclusion proof for all elements within the provided `range` of locations.
    ///
    /// The proof commits to `inactive_peaks`; peak bagging is selected by `hasher`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Empty`] if the range is empty.
    /// Returns [`Error::LocationOverflow`] if any location exceeds the valid range.
    /// Returns [`Error::RangeOutOfBounds`] if `range.end` > [`Self::leaves()`].
    /// Returns [`Error::ElementPruned`] if a required node is missing.
    pub fn range_proof(
        &self,
        hasher: &impl Hasher<F, Digest = D>,
        range: Range<Location<F>>,
        inactive_peaks: usize,
    ) -> Result<Proof<F, D>, Error<F>> {
        RangePlan::new(self.leaves(), range)?
            .build(hasher, inactive_peaks, |pos| self.get_node(pos))
    }

    /// Get the digests of nodes that need to be pinned at the provided pruning boundary.
    #[cfg(test)]
    pub(crate) fn node_digests_to_pin(&self, prune_loc: Location<F>) -> Vec<D> {
        F::nodes_to_pin(prune_loc)
            .map(|pos| *self.get_node_unchecked(pos))
            .collect()
    }

    /// Move the pruning boundary of a structure that retains no nodes forward to `leaves`, pinning
    /// `peaks`. Together with the nodes already pinned, which stay pinned, they must include every
    /// node [`Family::nodes_to_pin`] returns for `leaves`.
    #[cfg(any(feature = "std", test))]
    pub(crate) fn skip_to(
        &mut self,
        leaves: Location<F>,
        peaks: impl IntoIterator<Item = (Position<F>, D)>,
    ) -> Result<(), Error<F>> {
        let pos = Position::try_from(leaves)?;
        if !self.nodes.is_empty() || pos < self.pruning_boundary {
            return Err(Error::DataCorrupted("skip requires a pruned structure"));
        }
        self.pruning_boundary = pos;
        self.pinned_nodes.extend(peaks);
        debug_assert!(
            F::nodes_to_pin(leaves).all(|pos| self.pinned_nodes.contains_key(&pos)),
            "skip must pin every peak"
        );
        Ok(())
    }

    /// A copy that retains no nodes and pins only the peaks at the current size and `keep`.
    ///
    /// # Panics
    ///
    /// Panics if a peak at the current size is neither retained nor pinned.
    #[cfg(any(feature = "std", test))]
    pub(crate) fn compacted(&self, keep: &BTreeMap<Position<F>, D>) -> Self {
        let mut pinned_nodes = self.nodes_to_pin(self.leaves());
        pinned_nodes.extend(keep);
        Self {
            nodes: VecDeque::new(),
            pruning_boundary: self.size(),
            pinned_nodes,
        }
    }

    /// Pin extra nodes. It's up to the caller to ensure this set is valid.
    #[cfg(feature = "std")]
    pub(crate) fn add_pinned_nodes(&mut self, pinned_nodes: BTreeMap<Position<F>, D>) {
        self.pinned_nodes.extend(pinned_nodes);
    }

    /// Return the nodes this structure currently has pinned.
    #[cfg(test)]
    pub(crate) fn pinned_nodes(&self) -> BTreeMap<Position<F>, D> {
        self.pinned_nodes.clone()
    }

    /// Create a new speculative batch with this structure as its parent.
    pub fn new_batch(&self) -> batch::UnmerkleizedBatch<F, D, commonware_parallel::Sequential> {
        let root = batch::MerkleizedBatch::from_mem(self);
        root.new_batch()
    }

    /// Create a new speculative batch backed by `strategy` for merkleization.
    pub fn new_batch_with_strategy<S: Strategy>(
        &self,
        strategy: S,
    ) -> batch::UnmerkleizedBatch<F, D, S> {
        let root = batch::MerkleizedBatch::from_mem_with_strategy(self, strategy);
        root.new_batch()
    }

    /// Overwrite the node at `pos`, which may have been pruned since the batch carrying the
    /// overwrite was merkleized. A pinned node takes the new digest so the root and the proofs of
    /// retained leaves reflect it. Any other pruned node no longer contributes to either, so its
    /// digest is discarded.
    fn overwrite(&mut self, pos: Position<F>, digest: D) {
        if pos >= self.pruning_boundary {
            let index = self.pos_to_index(pos);
            self.nodes[index] = digest;
        } else if let Some(pinned) = self.pinned_nodes.get_mut(&pos) {
            *pinned = digest;
        }
    }

    /// Overwrites at each height are sorted and unique. Split the retained
    /// destination between workers so each writes its own range at every
    /// height. This also works when the deque wraps inside a worker's range.
    #[cfg(feature = "std")]
    fn overwrite_levels<S: Strategy>(&mut self, levels: &[Vec<(Position<F>, D)>], strategy: &S) {
        if levels.is_empty() {
            return;
        }
        let count = levels.iter().map(Vec::len).sum();
        strategy.run_batches(count, core::num::NonZeroUsize::MIN, 1, |batches| {
            if batches.is_whole() {
                for level in levels {
                    for &(pos, digest) in level {
                        self.overwrite(pos, digest);
                    }
                }
                return;
            }

            // A prune since the batch was built can have moved some writes
            // below the boundary. Update any remaining pins before splitting.
            let base = *self.pruning_boundary;
            for level in levels {
                for &(pos, digest) in level {
                    if *pos >= base {
                        break;
                    }
                    self.overwrite(pos, digest);
                }
            }

            // Let the strategy price the changes, not the size of the tree.
            // Map its contiguous ranges proportionally onto the retained nodes.
            let len = self.nodes.len();
            let (mut head, mut tail) = self.nodes.as_mut_slices();
            batches.map_collect_vec(
                |ranges| {
                    let mut jobs = Vec::with_capacity(ranges.len());
                    let mut start = 0;
                    for range in ranges {
                        let end = (range.end as u128 * len as u128 / count as u128) as usize;
                        let n = end - start;
                        let first = n.min(head.len());
                        let a = head.split_off_mut(..first).expect("range within head");
                        let b = tail.split_off_mut(..n - first).expect("range within tail");
                        jobs.push((base + start as u64, a, b));
                        start = end;
                    }
                    jobs
                },
                |(start, head, tail)| {
                    let mid = start + head.len() as u64;
                    for (begin, nodes) in [(start, head), (mid, tail)] {
                        if nodes.is_empty() {
                            continue;
                        }
                        let end = begin + nodes.len() as u64;
                        for level in levels {
                            let at = level.partition_point(|&(pos, _)| *pos < begin);
                            for &(pos, digest) in &level[at..] {
                                if *pos >= end {
                                    break;
                                }
                                nodes[(*pos - begin) as usize] = digest;
                            }
                        }
                    }
                },
            );
        });
    }

    /// Whether the structure has `size` nodes and the peaks `peaks`.
    pub(crate) fn is_at(&self, size: Position<F>, peaks: &[D]) -> bool {
        self.size() == size && self.peaks().eq(peaks.iter().copied())
    }

    /// Return how many of `batch`'s oldest retained ancestors the structure has applied.
    ///
    /// Returns `None` unless the structure's size and peaks match the pre-state of a retained
    /// ancestor or of `batch` itself (each record's pre-state is the previous record's tip).
    /// When multiple states match, returns the earliest.
    pub(crate) fn applied_ancestors<S: Strategy>(
        &self,
        batch: &batch::MerkleizedBatch<F, D, S>,
    ) -> Option<usize> {
        batch
            .ancestors
            .iter()
            .chain(iter::once(&batch.data))
            .position(|record| self.is_at(record.parent_size, &record.parent_peaks))
    }

    /// Check that `batch` can be applied and return the index of the first retained ancestor to
    /// replay.
    ///
    /// The structure must be at one of the states [`Self::applied_ancestors`] matches.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleBatch`] if no state matches.
    pub(crate) fn validate_batch<S: Strategy>(
        &self,
        batch: &batch::MerkleizedBatch<F, D, S>,
    ) -> Result<usize, Error<F>> {
        self.applied_ancestors(batch)
            .ok_or_else(|| Error::StaleBatch {
                expected: batch.ancestors.first().unwrap_or(&batch.data).parent_size,
                actual: self.size(),
            })
    }

    /// Apply a merkleized batch, replaying from the earliest matching state of the chain.
    /// See the [batch module](crate::merkle::batch) for the cost when overwrites repeat a state.
    ///
    /// Pruning this structure after the batch was merkleized does not invalidate the batch: prune
    /// and apply commute.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleBatch`] if the structure is at none of the states recorded by the
    /// batch's chain. The structure is unchanged on error.
    pub fn apply_batch<S: Strategy>(
        &mut self,
        batch: &batch::MerkleizedBatch<F, D, S>,
    ) -> Result<(), Error<F>> {
        let start = self.validate_batch(batch)?;
        for data in batch.ancestors[start..]
            .iter()
            .chain(iter::once(&batch.data))
        {
            match &data.overwrites {
                batch::Replacements::ByPosition(nodes) => {
                    for (&pos, &digest) in nodes {
                        self.overwrite(pos, digest);
                    }
                }
                #[cfg(feature = "std")]
                batch::Replacements::ByHeight(levels) => {
                    self.overwrite_levels(levels, batch.strategy())
                }
            }
            self.nodes.extend(&data.appended);
        }

        assert_eq!(self.size(), batch.size());

        Ok(())
    }

    /// Validate the entire unapplied chain before appending any of its nodes.
    #[cfg(feature = "std")]
    pub(super) fn apply_appends<S: Strategy>(
        &mut self,
        batch: &batch::MerkleizedBatch<F, D, S>,
    ) -> Result<(), Error<F>> {
        for nodes in batch.unapplied(self)? {
            self.nodes.extend(nodes);
        }
        assert_eq!(self.size(), batch.size());
        Ok(())
    }
}

impl<F: Family, D: Digest> Readable for Mem<F, D> {
    type Family = F;
    type Digest = D;

    fn size(&self) -> Position<F> {
        self.size()
    }

    fn get_node(&self, pos: Position<F>) -> Option<D> {
        self.get_node(pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::{
        Bagging, Bagging::ForwardFold, Error, Location, Position, hasher::Standard,
    };
    use commonware_cryptography::{Sha256, sha256};
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, Strategizer};
    use commonware_utils::NZUsize;

    type D = sha256::Digest;
    type H = Standard<Sha256>;

    fn plain_root<F: Family>(mem: &Mem<F, D>, hasher: &H) -> D {
        mem.root(hasher, 0).unwrap()
    }

    fn build<F: Family>(hasher: &H, n: u64) -> Mem<F, D> {
        let mut mem = Mem::new();
        let batch = {
            let mut batch = mem.new_batch();
            for i in 0u64..n {
                let element = hasher.digest(&i.to_be_bytes());
                batch = batch.add(hasher, &element);
            }
            batch.merkleize(&mem, hasher)
        };
        mem.apply_batch(&batch).unwrap();
        mem
    }

    fn build_raw<F: Family>(hasher: &H, n: u64) -> Mem<F, D> {
        let mut mem = Mem::new();
        let batch = {
            let mut batch = mem.new_batch();
            for i in 0u64..n {
                batch = batch.add(hasher, &i.to_be_bytes());
            }
            batch.merkleize(&mem, hasher)
        };
        mem.apply_batch(&batch).unwrap();
        mem
    }

    fn empty<F: Family>() {
        let mem = Mem::<F, D>::new();
        assert_eq!(*mem.leaves(), 0);
        assert_eq!(*mem.size(), 0);
        assert!(mem.bounds().is_empty());
    }

    #[test]
    fn shrink_after_pruning() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = build_raw::<crate::mmr::Family>(&hasher, 256);
        let capacity = mem.nodes.capacity();

        // Small advances reuse the allocation.
        mem.prune(Location::new(1)).unwrap();
        mem.shrink_if_sparse();
        assert_eq!(mem.nodes.capacity(), capacity);

        // A large cut releases excess space while leaving room for growth.
        mem.prune(Location::new(248)).unwrap();
        mem.shrink_if_sparse();
        assert!(mem.nodes.capacity() < capacity);
        assert!(mem.nodes.capacity() >= 2 * mem.nodes.len());
    }

    fn validity<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = Mem::<F, D>::new();
        for i in 0u64..256 {
            assert!(
                mem.size().is_valid_size(),
                "size should be valid at step {i}"
            );
            let old_size = mem.size();
            let batch = mem
                .new_batch()
                .add(&hasher, &i.to_be_bytes())
                .merkleize(&mem, &hasher);
            mem.apply_batch(&batch).unwrap();
            for size in *old_size + 1..*mem.size() {
                assert!(
                    !Position::<F>::new(size).is_valid_size(),
                    "size {size} should not be valid"
                );
            }
        }
    }

    /// Skipping a pruned structure ahead, pinning a reference's new peaks, reproduces the
    /// reference's root, and compacting keeps only its peaks.
    fn skip_to_then_compact<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let reference = build_raw::<F>(&hasher, 20);
        let mut mem = build_raw::<F>(&hasher, 7);
        mem.prune_all();
        let start = mem.size();
        let leaves = Location::new(20);
        let peaks: Vec<_> = F::nodes_to_pin(leaves)
            .filter(|&pos| pos >= start)
            .map(|pos| (pos, reference.get_node(pos).unwrap()))
            .collect();
        mem.skip_to(leaves, peaks).unwrap();
        assert_eq!(mem.size(), reference.size());
        assert_eq!(plain_root(&mem, &hasher), plain_root(&reference, &hasher));
        let mut mem = mem.compacted(&BTreeMap::new());
        assert_eq!(mem.pinned_nodes, reference.nodes_to_pin(leaves));
        assert_eq!(plain_root(&mem, &hasher), plain_root(&reference, &hasher));

        // A structure with retained nodes, or a move backward, is rejected.
        assert!(build_raw::<F>(&hasher, 7).skip_to(leaves, []).is_err());
        assert!(mem.skip_to(Location::new(7), []).is_err());
    }

    fn prune_all_then_append<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = Mem::<F, D>::new();
        for i in 0u64..256 {
            mem.prune_all();
            let batch = mem
                .new_batch()
                .add(&hasher, &i.to_be_bytes())
                .merkleize(&mem, &hasher);
            mem.apply_batch(&batch).unwrap();
            assert_eq!(*mem.leaves(), i + 1);
        }
    }

    fn range_proof_out_of_bounds<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mem = Mem::<F, D>::new();
        assert!(matches!(
            mem.range_proof(&hasher, Location::new(0)..Location::new(1), 0),
            Err(Error::RangeOutOfBounds(_))
        ));
        let mem = build::<F>(&hasher, 10);
        assert!(matches!(
            mem.range_proof(&hasher, Location::new(5)..Location::new(11), 0),
            Err(Error::RangeOutOfBounds(_))
        ));
        assert!(
            mem.range_proof(&hasher, Location::new(5)..Location::new(10), 0)
                .is_ok()
        );
    }

    fn proof_out_of_bounds<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mem = Mem::<F, D>::new();
        assert!(matches!(
            mem.proof(&hasher, Location::new(0), 0),
            Err(Error::LeafOutOfBounds(_))
        ));
        let mem = build::<F>(&hasher, 10);
        assert!(matches!(
            mem.proof(&hasher, Location::new(10), 0),
            Err(Error::LeafOutOfBounds(_))
        ));
        assert!(mem.proof(&hasher, Location::new(9), 0).is_ok());
    }

    fn init_pinned_nodes_validation<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);

        assert!(
            Mem::<F, D>::init(Config {
                nodes: vec![],
                pruning_boundary: Location::new(0),
                pinned_nodes: vec![],
            })
            .is_ok()
        );

        assert!(matches!(
            Mem::<F, D>::init(Config {
                nodes: vec![],
                pruning_boundary: Location::new(8),
                pinned_nodes: vec![],
            }),
            Err(Error::InvalidPinnedNodes)
        ));

        assert!(matches!(
            Mem::<F, D>::init(Config {
                nodes: vec![],
                pruning_boundary: Location::new(0),
                pinned_nodes: vec![hasher.digest(b"dummy")],
            }),
            Err(Error::InvalidPinnedNodes)
        ));

        let mem = build::<F>(&hasher, 50);
        let prune_loc = Location::<F>::new(25);
        let pinned_nodes = mem.node_digests_to_pin(prune_loc);
        assert!(
            Mem::<F, D>::init(Config {
                nodes: vec![],
                pruning_boundary: prune_loc,
                pinned_nodes,
            })
            .is_ok()
        );
    }

    fn root_stable_under_pruning<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut reference = Mem::<F, D>::new();
        let mut pruned = Mem::<F, D>::new();
        for i in 0u64..200 {
            let element = hasher.digest(&i.to_be_bytes());
            let cs = reference
                .new_batch()
                .add(&hasher, &element)
                .merkleize(&reference, &hasher);
            reference.apply_batch(&cs).unwrap();
            let cs = pruned
                .new_batch()
                .add(&hasher, &element)
                .merkleize(&pruned, &hasher);
            pruned.apply_batch(&cs).unwrap();
            pruned.prune_all();
            assert_eq!(
                plain_root(&pruned, &hasher),
                plain_root(&reference, &hasher)
            );
        }
    }

    fn do_batch_update<F: Family, S: Strategy>(hasher: &H, mut mem: Mem<F, D>, strategy: S) {
        let element = D::from(*b"01234567012345670123456701234567");
        let root = plain_root(&mem, hasher);

        let batch = {
            let mut batch = mem.new_batch_with_strategy(strategy);
            for leaf in [0u64, 1, 10, 50, 100, 150, 197, 198] {
                batch = batch
                    .update_leaf(hasher, Location::new(leaf), &element)
                    .unwrap();
            }
            batch.merkleize(&mem, hasher)
        };
        mem.apply_batch(&batch).unwrap();
        assert_ne!(plain_root(&mem, hasher), root);

        let batch = {
            let mut batch = mem.new_batch();
            for leaf in [0u64, 1, 10, 50, 100, 150, 197, 198] {
                let element = hasher.digest(&leaf.to_be_bytes());
                batch = batch
                    .update_leaf(hasher, Location::new(leaf), &element)
                    .unwrap();
            }
            batch.merkleize(&mem, hasher)
        };
        mem.apply_batch(&batch).unwrap();
        assert_eq!(plain_root(&mem, hasher), root);
    }

    fn batch_update_leaf<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mem = build::<F>(&hasher, 200);
        do_batch_update(&hasher, mem, Sequential);
    }

    fn batch_parallel_update_leaf<F: Family>() {
        let executor = commonware_runtime::tokio::Runner::default();
        executor.start(|ctx| async move {
            let hasher: H = Standard::new(ForwardFold);
            let mem = build::<F>(&hasher, 200);
            let strategy = ctx.strategy(NZUsize!(4));
            do_batch_update(&hasher, mem, strategy);
        });
    }

    fn root_changes_with_each_append<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = Mem::<F, D>::new();
        let mut prev_root = plain_root(&mem, &hasher);
        for i in 0u64..16 {
            let batch = {
                let batch = mem.new_batch();
                let batch = batch.add(&hasher, &i.to_be_bytes());
                batch.merkleize(&mem, &hasher)
            };
            mem.apply_batch(&batch).unwrap();
            assert_ne!(
                plain_root(&mem, &hasher),
                prev_root,
                "root should change after append {i}"
            );
            prev_root = plain_root(&mem, &hasher);
        }
    }

    fn single_element_proof_roundtrip<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mem = build_raw::<F>(&hasher, 16);
        let root = plain_root(&mem, &hasher);
        for i in 0u64..16 {
            let proof = mem
                .proof(&hasher, Location::new(i), 0)
                .unwrap_or_else(|e| panic!("loc={i}: {e:?}"));
            assert!(
                proof.verify_element_inclusion(&hasher, Location::new(i), &i.to_be_bytes(), &root),
                "loc={i}: proof should verify"
            );
        }
    }

    fn range_proof_roundtrip_exhaustive<F: Family>() {
        for n in 1u64..=24 {
            let hasher: H = Standard::new(ForwardFold);
            let mem = build_raw::<F>(&hasher, n);
            let root = plain_root(&mem, &hasher);

            for start in 0..n {
                for end in start + 1..=n {
                    let range = Location::new(start)..Location::new(end);
                    let proof = mem
                        .range_proof(&hasher, range.clone(), 0)
                        .unwrap_or_else(|e| panic!("n={n}, range={start}..{end}: {e:?}"));
                    let elements: Vec<_> = (start..end).map(|i| i.to_be_bytes()).collect();

                    assert!(
                        proof.verify_range_inclusion(&hasher, range.start, &elements, &root),
                        "n={n}, range={start}..{end}: range proof should verify"
                    );
                }
            }
        }
    }

    fn root_with_repeated_pruning<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = build::<F>(&hasher, 32);
        let root = plain_root(&mem, &hasher);

        for prune_leaf in 1..*mem.leaves() {
            let prune_loc = Location::new(prune_leaf);
            mem.prune(prune_loc).unwrap();
            assert_eq!(
                plain_root(&mem, &hasher),
                root,
                "root changed after pruning to {prune_loc}"
            );
            assert_eq!(mem.bounds().start, prune_loc);
            assert!(
                mem.proof(&hasher, prune_loc, 0).is_ok(),
                "boundary leaf {prune_loc} should remain provable"
            );
            assert!(
                mem.proof(&hasher, mem.leaves() - 1, 0).is_ok(),
                "latest leaf should remain provable after pruning to {prune_loc}"
            );
        }

        mem.prune_all();
        assert_eq!(
            plain_root(&mem, &hasher),
            root,
            "root changed after prune_all"
        );
        assert!(mem.bounds().is_empty(), "prune_all should retain no leaves");
    }

    fn append_after_partial_prune<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = build_raw::<F>(&hasher, 20);
        mem.prune(Location::new(7)).unwrap();

        let batch = {
            let mut batch = mem.new_batch();
            for i in 20u64..48 {
                batch = batch.add(&hasher, &i.to_be_bytes());
            }
            batch.merkleize(&mem, &hasher)
        };
        mem.apply_batch(&batch).unwrap();

        let root = plain_root(&mem, &hasher);
        for loc in *mem.bounds().start..*mem.leaves() {
            let proof = mem
                .proof(&hasher, Location::new(loc), 0)
                .unwrap_or_else(|e| panic!("loc={loc}: {e:?}"));
            assert!(
                proof.verify_element_inclusion(
                    &hasher,
                    Location::new(loc),
                    &loc.to_be_bytes(),
                    &root
                ),
                "loc={loc}: proof should verify after append on pruned structure"
            );
        }
    }

    fn update_leaf<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = build_raw::<F>(&hasher, 11);
        let root_before = plain_root(&mem, &hasher);

        let batch = {
            let batch = mem.new_batch();
            let batch = batch
                .update_leaf(&hasher, Location::new(5), b"updated-5")
                .unwrap();
            batch.merkleize(&mem, &hasher)
        };
        mem.apply_batch(&batch).unwrap();

        assert_ne!(
            plain_root(&mem, &hasher),
            root_before,
            "root should change after update"
        );
        assert_eq!(*mem.leaves(), 11);

        let proof = mem.proof(&hasher, Location::new(5), 0).unwrap();
        assert!(
            proof.verify_element_inclusion(
                &hasher,
                Location::new(5),
                b"updated-5",
                &plain_root(&mem, &hasher)
            ),
            "updated leaf should verify with new data"
        );

        assert!(
            !proof.verify_element_inclusion(
                &hasher,
                Location::new(5),
                &5u64.to_be_bytes(),
                &plain_root(&mem, &hasher)
            ),
            "old data should not verify"
        );

        for i in [0u64, 3, 7, 10] {
            let p = mem.proof(&hasher, Location::new(i), 0).unwrap();
            assert!(
                p.verify_element_inclusion(
                    &hasher,
                    Location::new(i),
                    &i.to_be_bytes(),
                    &plain_root(&mem, &hasher)
                ),
                "leaf {i} should still verify with original data"
            );
        }
    }

    fn update_leaf_every_position<F: Family>() {
        let n = 20u64;
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = build::<F>(&hasher, n);

        for update_loc in 0..n {
            let batch = {
                let batch = mem.new_batch();
                let batch = batch
                    .update_leaf(&hasher, Location::new(update_loc), b"new-value")
                    .unwrap();
                batch.merkleize(&mem, &hasher)
            };
            mem.apply_batch(&batch).unwrap();

            let proof = mem.proof(&hasher, Location::new(update_loc), 0).unwrap();
            assert!(
                proof.verify_element_inclusion(
                    &hasher,
                    Location::new(update_loc),
                    b"new-value",
                    &plain_root(&mem, &hasher)
                ),
                "update at {update_loc} should verify"
            );
        }
    }

    fn update_leaf_errors<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = build::<F>(&hasher, 10);

        {
            let batch = mem.new_batch();
            assert!(matches!(
                batch.update_leaf(&hasher, Location::new(10), b"x"),
                Err(Error::LeafOutOfBounds(_))
            ));
        }

        mem.prune(Location::new(5)).unwrap();
        {
            let batch = mem.new_batch();
            assert!(matches!(
                batch.update_leaf(&hasher, Location::new(3), b"x"),
                Err(Error::ElementPruned(_))
            ));
            let batch = mem.new_batch();
            assert!(batch.update_leaf(&hasher, Location::new(5), b"x").is_ok());
        }
    }

    fn update_leaf_with_append<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = build::<F>(&hasher, 8);

        let batch = {
            let batch = mem.new_batch();
            let batch = batch
                .update_leaf(&hasher, Location::new(3), b"updated-3")
                .unwrap();
            let batch = batch.add(&hasher, &100u64.to_be_bytes());
            let batch = batch.add(&hasher, &101u64.to_be_bytes());
            batch.merkleize(&mem, &hasher)
        };
        mem.apply_batch(&batch).unwrap();

        assert_eq!(*mem.leaves(), 10);

        let proof = mem.proof(&hasher, Location::new(3), 0).unwrap();
        assert!(proof.verify_element_inclusion(
            &hasher,
            Location::new(3),
            b"updated-3",
            &plain_root(&mem, &hasher)
        ));

        let proof = mem.proof(&hasher, Location::new(8), 0).unwrap();
        assert!(proof.verify_element_inclusion(
            &hasher,
            Location::new(8),
            &100u64.to_be_bytes(),
            &plain_root(&mem, &hasher)
        ));
    }

    fn update_leaf_under_merge_parent<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = build::<F>(&hasher, 2);
        let batch = {
            let batch = mem.new_batch();
            let batch = batch.add(&hasher, &2u64.to_be_bytes());
            let batch = batch
                .update_leaf(&hasher, Location::new(0), b"updated-0")
                .unwrap();
            batch.merkleize(&mem, &hasher)
        };
        mem.apply_batch(&batch).unwrap();

        let ref_hasher: H = Standard::new(ForwardFold);
        let mut ref_mem = build::<F>(&ref_hasher, 2);
        let cs = {
            let batch = ref_mem.new_batch();
            let batch = batch.add(&ref_hasher, &2u64.to_be_bytes());
            batch.merkleize(&ref_mem, &ref_hasher)
        };
        ref_mem.apply_batch(&cs).unwrap();
        let cs = {
            let batch = ref_mem.new_batch();
            let batch = batch
                .update_leaf(&ref_hasher, Location::new(0), b"updated-0")
                .unwrap();
            batch.merkleize(&ref_mem, &ref_hasher)
        };
        ref_mem.apply_batch(&cs).unwrap();

        assert_eq!(
            plain_root(&mem, &hasher),
            plain_root(&ref_mem, &hasher),
            "roots must match"
        );

        let proof = mem.proof(&hasher, Location::new(0), 0).unwrap();
        assert!(
            proof.verify_element_inclusion(
                &hasher,
                Location::new(0),
                b"updated-0",
                &plain_root(&mem, &hasher)
            ),
            "updated leaf should verify"
        );
    }

    /// Prune to every valid boundary in structures of size 1..=max_n, then update_leaf +
    /// merkleize each retained leaf and verify its inclusion proof. This exercises the pinned
    /// nodes produced by `nodes_to_pin` under re-merkleization.
    fn update_leaf_after_prune<F: Family>() {
        let max_n = 20u64;
        let hasher: H = Standard::new(ForwardFold);
        for n in 1..=max_n {
            for prune_to in 1..n {
                let mut mem = build_raw::<F>(&hasher, n);
                mem.prune(Location::new(prune_to)).unwrap();

                for update_loc in prune_to..n {
                    // Clone so each update starts from the same pruned state.
                    let mut m = mem.clone();
                    let batch = {
                        let batch = m.new_batch();
                        let batch = batch
                            .update_leaf(&hasher, Location::new(update_loc), b"new")
                            .unwrap();
                        batch.merkleize(&m, &hasher)
                    };
                    m.apply_batch(&batch).unwrap();

                    let proof = m.proof(&hasher, Location::new(update_loc), 0).unwrap();
                    assert!(
                        proof.verify_element_inclusion(
                            &hasher,
                            Location::new(update_loc),
                            b"new",
                            &plain_root(&m, &hasher)
                        ),
                        "n={n} prune={prune_to} update={update_loc}: proof should verify"
                    );
                }
            }
        }
    }

    /// Applying C (child of B, grandchild of A) after only A is applied
    /// must apply B's uncommitted data + C's data, skipping only A.
    fn apply_batch_skips_only_committed_ancestors<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = Mem::<F, D>::new();

        // Chain: Mem -> A -> B -> C
        let a = mem.new_batch().add(&hasher, b"a").merkleize(&mem, &hasher);
        let b = a.new_batch().add(&hasher, b"b").merkleize(&mem, &hasher);
        let c = b.new_batch().add(&hasher, b"c").merkleize(&mem, &hasher);

        // Apply A, then apply C directly (skipping B's apply_batch).
        // C's ancestor batches carry [A.data, B.data]. A is already committed
        // so only B + C should be applied.
        mem.apply_batch(&a).unwrap();
        mem.apply_batch(&c).unwrap();

        // Verify against a reference that applied all three in order.
        let mut reference = Mem::<F, D>::new();
        let full = {
            let mut batch = reference.new_batch();
            for leaf in [b"a".as_slice(), b"b", b"c"] {
                batch = batch.add(&hasher, leaf);
            }
            batch.merkleize(&reference, &hasher)
        };
        reference.apply_batch(&full).unwrap();
        assert_eq!(plain_root(&mem, &hasher), plain_root(&reference, &hasher));
    }

    /// A descendant merkleized after an uncommitted ancestor was dropped must retain that
    /// ancestor's record, which its parent still holds, and apply from the chain's fork state.
    fn apply_batch_after_uncommitted_ancestor_dropped<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        for overwrite in [false, true] {
            // A either appends a leaf or only overwrites one. B and C only append, so only A's
            // record carries A's nodes.
            let first = |mem: &Mem<F, D>| {
                let batch = mem.new_batch();
                if overwrite {
                    batch.update_leaf(&hasher, Location::new(0), b"a").unwrap()
                } else {
                    batch.add(&hasher, b"a")
                }
            };
            let mut mem = build_raw::<F>(&hasher, 10);
            let a = first(&mem).merkleize(&mem, &hasher);
            let b = a.new_batch().add(&hasher, b"b").merkleize(&mem, &hasher);
            drop(a);
            let c = b.new_batch().add(&hasher, b"c").merkleize(&mem, &hasher);
            assert_eq!(c.ancestors.len(), 2);
            assert_eq!(c.ancestors[0].parent_size, mem.size());

            drop(b);
            mem.apply_batch(&c).unwrap();

            let mut reference = build_raw::<F>(&hasher, 10);
            let expected = first(&reference)
                .add(&hasher, b"b")
                .add(&hasher, b"c")
                .merkleize(&reference, &hasher);
            reference.apply_batch(&expected).unwrap();
            assert_eq!(plain_root(&mem, &hasher), plain_root(&reference, &hasher));
        }
    }

    /// A descendant merkleized after a committed ancestor and a later uncommitted one were both
    /// dropped must leave out only the committed ancestor's record.
    fn apply_batch_after_committed_and_uncommitted_ancestors_dropped<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = Mem::<F, D>::new();

        let a = mem.new_batch().add(&hasher, b"a").merkleize(&mem, &hasher);
        let b = a.new_batch().add(&hasher, b"b").merkleize(&mem, &hasher);
        let c = b.new_batch().add(&hasher, b"c").merkleize(&mem, &hasher);
        mem.apply_batch(&a).unwrap();
        drop(a);
        drop(b);
        let d = c.new_batch().add(&hasher, b"d").merkleize(&mem, &hasher);
        assert_eq!(d.ancestors.len(), 2);
        assert_eq!(d.ancestors[0].parent_size, mem.size());

        drop(c);
        mem.apply_batch(&d).unwrap();

        let mut reference = Mem::<F, D>::new();
        let expected = reference
            .new_batch()
            .add(&hasher, b"a")
            .add(&hasher, b"b")
            .add(&hasher, b"c")
            .add(&hasher, b"d")
            .merkleize(&reference, &hasher);
        reference.apply_batch(&expected).unwrap();
        assert_eq!(plain_root(&mem, &hasher), plain_root(&reference, &hasher));
    }

    /// A descendant merkleized against a base that a sibling fork was applied to, which is at
    /// none of its chain's states, must keep every record its parent retains.
    fn merkleize_on_unmatched_base_retains_every_record<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = Mem::<F, D>::new();

        let a = mem.new_batch().add(&hasher, b"a").merkleize(&mem, &hasher);
        let b = a.new_batch().add(&hasher, b"b").merkleize(&mem, &hasher);
        let sibling = mem.new_batch().add(&hasher, b"s").merkleize(&mem, &hasher);
        mem.apply_batch(&sibling).unwrap();
        drop(a);
        let c = b.new_batch().add(&hasher, b"c").merkleize(&mem, &hasher);
        assert_eq!(c.ancestors.len(), 2);
        assert_eq!(c.ancestors[0].parent_size, Position::new(0));
    }

    /// A chain applied one batch at a time must not accumulate the records of committed
    /// ancestors whose batches were dropped, whether each batch is applied before or after its
    /// child is merkleized.
    fn retained_ancestors_stay_bounded<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let first = |mem: &Mem<F, D>| {
            mem.new_batch()
                .add(&hasher, &0u64.to_be_bytes())
                .merkleize(mem, &hasher)
        };

        // Apply each batch before merkleizing its child.
        let mut mem = Mem::<F, D>::new();
        let mut tip = first(&mem);
        for i in 1u64..16 {
            mem.apply_batch(&tip).unwrap();
            let child = tip
                .new_batch()
                .add(&hasher, &i.to_be_bytes())
                .merkleize(&mem, &hasher);
            assert!(child.ancestors.is_empty());
            tip = child;
        }
        mem.apply_batch(&tip).unwrap();
        let reference = build_raw::<F>(&hasher, 16);
        assert_eq!(plain_root(&mem, &hasher), plain_root(&reference, &hasher));

        // Merkleize each child before applying its parent.
        let mut mem = Mem::<F, D>::new();
        let mut tip = first(&mem);
        for i in 1u64..16 {
            let child = tip
                .new_batch()
                .add(&hasher, &i.to_be_bytes())
                .merkleize(&mem, &hasher);
            assert_eq!(child.ancestors.len(), 1);
            mem.apply_batch(&tip).unwrap();
            tip = child;
        }
        mem.apply_batch(&tip).unwrap();
        assert_eq!(plain_root(&mem, &hasher), plain_root(&reference, &hasher));
    }

    /// A descendant merkleized after its base committed an ancestor must leave out that
    /// ancestor's record even while the ancestor's batch is alive. It applies to the base.
    fn merkleize_leaves_out_live_committed_ancestor<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = Mem::<F, D>::new();

        let a = mem.new_batch().add(&hasher, b"a").merkleize(&mem, &hasher);
        let b = a.new_batch().add(&hasher, b"b").merkleize(&mem, &hasher);
        mem.apply_batch(&a).unwrap();
        let c = b.new_batch().add(&hasher, b"c").merkleize(&mem, &hasher);
        assert_eq!(c.ancestors.len(), 1);
        assert_eq!(c.ancestors[0].parent_size, mem.size());
        drop(a);
        mem.apply_batch(&c).unwrap();

        // A child merkleized after its direct parent is applied leaves out the parent too.
        let d = c.new_batch().add(&hasher, b"d").merkleize(&mem, &hasher);
        assert!(d.ancestors.is_empty());
        mem.apply_batch(&d).unwrap();

        let mut reference = Mem::<F, D>::new();
        let expected = reference
            .new_batch()
            .add(&hasher, b"a")
            .add(&hasher, b"b")
            .add(&hasher, b"c")
            .add(&hasher, b"d")
            .merkleize(&reference, &hasher);
        reference.apply_batch(&expected).unwrap();
        assert_eq!(plain_root(&mem, &hasher), plain_root(&reference, &hasher));
    }

    /// A chain whose overwrites return it to its fork state must keep the records between the two
    /// occurrences of that state while its base is at it. The tip must then apply, and prove
    /// against its root, after any prefix of the chain is applied.
    fn apply_batch_after_chain_returns_to_fork_state<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let base = build_raw::<F>(&hasher, 10);
        let a = base
            .new_batch()
            .update_leaf(&hasher, Location::new(0), b"a")
            .unwrap()
            .merkleize(&base, &hasher);

        // B restores leaf 0, so its tip has the size and peaks of the fork state.
        let b = a
            .new_batch()
            .update_leaf(&hasher, Location::new(0), &0u64.to_be_bytes())
            .unwrap()
            .merkleize(&base, &hasher);
        assert!(base.is_at(b.size(), &b.tip_peaks));
        let c = b.new_batch().add(&hasher, b"c").merkleize(&base, &hasher);
        let d = c.new_batch().add(&hasher, b"d").merkleize(&base, &hasher);
        let chain = [a, b, c, d];
        let tip = chain.last().unwrap();
        let root = tip.root(&hasher, 0).unwrap();
        let mut expected = base.clone();
        for batch in &chain {
            expected.apply_batch(batch).unwrap();
        }

        for applied in 0..chain.len() {
            let mut actual = base.clone();
            for batch in &chain[..applied] {
                actual.apply_batch(batch).unwrap();
            }
            let context = format!("applied={applied}");

            // Leaf 0 is the sibling of leaf 1, so this proof reads the digest that A and B
            // overwrite.
            let proof = tip.proof(&actual, &hasher, Location::new(1), 0).unwrap();
            assert!(
                proof.verify_element_inclusion(
                    &hasher,
                    Location::new(1),
                    &1u64.to_be_bytes(),
                    &root
                ),
                "{context}"
            );
            actual.apply_batch(tip).unwrap();
            assert_same_state(&hasher, &actual, &expected, root, &context);
        }
    }

    /// Dropping a committed ancestor before merkleizing a descendant must not
    /// shift the retained uncommitted suffix back to the original fork point.
    fn apply_batch_after_committed_ancestor_dropped<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = Mem::<F, D>::new();

        let a = {
            let mut batch = mem.new_batch();
            for i in 0u64..8 {
                batch = batch.add(&hasher, &i.to_be_bytes());
            }
            batch.merkleize(&mem, &hasher)
        };
        let b = a
            .new_batch()
            .add(&hasher, &8u64.to_be_bytes())
            .merkleize(&mem, &hasher);

        mem.apply_batch(&a).unwrap();
        drop(a);

        let c = b
            .new_batch()
            .add(&hasher, &9u64.to_be_bytes())
            .merkleize(&mem, &hasher);

        // Only the live, uncommitted suffix is retained, and its position starts
        // immediately after the committed ancestor.
        assert_eq!(c.ancestors.len(), 1);
        assert_eq!(c.ancestors[0].parent_size, mem.size());

        drop(b);
        mem.apply_batch(&c).unwrap();

        let reference = build_raw::<F>(&hasher, 10);
        assert_eq!(plain_root(&mem, &hasher), plain_root(&reference, &hasher));
    }

    /// A retained overwrite-only ancestor must not be skipped after an earlier
    /// committed ancestor is dropped, even though it does not change the size.
    fn apply_batch_after_committed_ancestor_dropped_with_overwrite<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = build_raw::<F>(&hasher, 10);

        let a = {
            let mut batch = mem.new_batch();
            for i in 100u64..105 {
                batch = batch.add(&hasher, &i.to_be_bytes());
            }
            batch.merkleize(&mem, &hasher)
        };
        let b = a
            .new_batch()
            .update_leaf(&hasher, Location::new(0), b"updated-0")
            .unwrap()
            .merkleize(&mem, &hasher);

        mem.apply_batch(&a).unwrap();
        drop(a);

        // Update a different peak so C's own overwrites do not carry B's
        // updated peak into the Mem if B is incorrectly skipped.
        let c = b
            .new_batch()
            .update_leaf(&hasher, Location::new(9), b"updated-9")
            .unwrap()
            .merkleize(&mem, &hasher);

        assert_eq!(c.ancestors.len(), 1);
        assert!(c.ancestors[0].appended.is_empty());
        assert_eq!(c.ancestors[0].parent_size, mem.size());

        drop(b);
        mem.apply_batch(&c).unwrap();

        let mut reference = build_raw::<F>(&hasher, 10);
        let expected = {
            let mut batch = reference.new_batch();
            for i in 100u64..105 {
                batch = batch.add(&hasher, &i.to_be_bytes());
            }
            batch
                .update_leaf(&hasher, Location::new(0), b"updated-0")
                .unwrap()
                .update_leaf(&hasher, Location::new(9), b"updated-9")
                .unwrap()
                .merkleize(&reference, &hasher)
        };
        reference.apply_batch(&expected).unwrap();

        assert_eq!(plain_root(&mem, &hasher), plain_root(&reference, &hasher));
    }

    /// Overwrite-only ancestor B must not be skipped when applying C after A.
    fn apply_batch_overwrite_only_ancestor<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = build_raw::<F>(&hasher, 10);

        let pos0 = Position::<F>::try_from(Location::new(0)).unwrap();

        // A: add 5 leaves.
        let a = {
            let mut b = mem.new_batch();
            for i in 100u64..105 {
                b = b.add(&hasher, &i.to_be_bytes());
            }
            b.merkleize(&mem, &hasher)
        };

        // B: overwrite leaf 0, no appends.
        let b = a
            .new_batch()
            .update_leaf(&hasher, Location::new(0), b"updated-0")
            .unwrap()
            .merkleize(&mem, &hasher);

        // C: add 5 more leaves.
        let c = {
            let mut batch = b.new_batch();
            for i in 200u64..205 {
                batch = batch.add(&hasher, &i.to_be_bytes());
            }
            batch.merkleize(&mem, &hasher)
        };

        // Apply A, then C (skipping B's apply_batch).
        mem.apply_batch(&a).unwrap();
        mem.apply_batch(&c).unwrap();

        // B's overwrite must have been applied.
        let updated = hasher.leaf_digest(pos0, b"updated-0");
        assert_eq!(
            mem.get_node(pos0),
            Some(updated),
            "overwrite-only ancestor B's overwrites were skipped"
        );
    }

    /// Applying a chain's tip after any prefix of the chain has been applied must replay exactly
    /// the remaining changes, even when several chain states have the same size. Applying the tip
    /// again must fail with `StaleBatch` and leave the state unchanged.
    fn apply_batch_from_each_chain_state<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        for append in [false, true] {
            let base = build_raw::<F>(&hasher, 10);
            let a = base
                .new_batch()
                .add(&hasher, b"a")
                .merkleize(&base, &hasher);
            let b = a
                .new_batch()
                .update_leaf(&hasher, Location::new(0), b"b")
                .unwrap()
                .merkleize(&base, &hasher);
            let empty = b.new_batch().merkleize(&base, &hasher);
            let c = empty
                .new_batch()
                .update_leaf(&hasher, Location::new(9), b"c")
                .unwrap()
                .merkleize(&base, &hasher);
            let d = c
                .new_batch()
                .update_leaf(&hasher, Location::new(0), b"d")
                .unwrap();
            let d = if append { d.add(&hasher, b"d") } else { d };
            let d = d.merkleize(&base, &hasher);
            let chain = [a, b, empty, c, d];
            let tip = chain.last().unwrap();
            let root = tip.root(&hasher, 0).unwrap();
            let mut expected = base.clone();
            for batch in &chain {
                expected.apply_batch(batch).unwrap();
            }

            for applied in 0..=chain.len() {
                let mut actual = base.clone();
                for batch in &chain[..applied] {
                    actual.apply_batch(batch).unwrap();
                }
                let result = actual.apply_batch(tip);
                if applied == chain.len() {
                    assert!(matches!(result, Err(Error::StaleBatch { .. })));
                } else {
                    result.unwrap();
                }
                let context = format!("append={append} applied={applied}");
                assert_same_state(&hasher, &actual, &expected, root, &context);
            }
        }
    }

    // Compare against the generic batch after pruning into the pending
    // updates. Both halves of the ring and the surviving pins must change.
    #[cfg(feature = "std")]
    fn apply_sorted_wrapped<F: Family>() {
        use commonware_parallel::mocks::{self, Explorer};

        let hasher: H = Standard::new(ForwardFold);
        let n = 4097;
        let mut actual = build_raw::<F>(&hasher, n);
        let mut expected = build_raw::<F>(&hasher, n);
        let strategy = Explorer::parallel(&mocks::inline(NZUsize!(7)));
        let parent = batch::MerkleizedBatch::from_mem_with_strategy(&actual, strategy);
        let mut reference = expected.new_batch();
        let mut changes = Vec::new();
        for i in (0..n).step_by(3).chain([n]) {
            let loc = Location::new(i);
            let digest = hasher.leaf_digest(F::location_to_position(loc), b"changed");
            changes.push((i as usize, digest));
            reference = if i < n {
                reference.update_leaf_digest(loc, digest).unwrap()
            } else {
                reference.add_leaf_digest(digest)
            };
        }
        let batch = parent.merkleize_sorted(&actual, &hasher, changes);
        let reference = reference.merkleize(&expected, &hasher);

        let cut = Location::new(513);
        actual.prune(cut).unwrap();
        let len = actual.nodes.len();
        let mut ring = VecDeque::with_capacity(len);
        // Advance the head while keeping the first node in the deque.
        let prefix = ring.capacity() - len / 2;
        ring.resize(prefix, D::EMPTY);
        ring.push_back(actual.nodes.pop_front().unwrap());
        ring.drain(..prefix);
        ring.append(&mut actual.nodes);
        actual.nodes = ring;
        assert!(!actual.nodes.as_slices().1.is_empty());

        actual.apply_batch(&batch).unwrap();
        expected.apply_batch(&reference).unwrap();
        expected.prune(cut).unwrap();
        let root = reference.root(&hasher, 0).unwrap();
        assert_same_state(&hasher, &actual, &expected, root, "wrapped");
    }

    #[cfg(feature = "std")]
    #[test]
    fn apply_sorted_wrapped_mmb() {
        apply_sorted_wrapped::<crate::mmb::Family>();
    }

    #[cfg(feature = "std")]
    #[test]
    fn apply_sorted_wrapped_mmr() {
        apply_sorted_wrapped::<crate::mmr::Family>();
    }

    /// Assert `actual` is observably identical to `expected` and has the given root.
    fn assert_same_state<F: Family>(
        hasher: &H,
        actual: &Mem<F, D>,
        expected: &Mem<F, D>,
        root: D,
        context: &str,
    ) {
        assert_eq!(plain_root(actual, hasher), root, "{context}: root");
        assert_eq!(actual.size(), expected.size(), "{context}: size");
        assert_eq!(actual.bounds(), expected.bounds(), "{context}: bounds");
        assert_eq!(
            actual.pinned_nodes(),
            expected.pinned_nodes(),
            "{context}: pinned nodes"
        );
        for pos in 0..*expected.size() {
            let pos = Position::<F>::new(pos);
            assert_eq!(
                actual.get_node(pos),
                expected.get_node(pos),
                "{context}: node {pos}"
            );
        }
    }

    /// Pruning past a leaf that a forked batch overwrites must not change what applying the
    /// batch installs: the result must match applying the batch first and pruning afterward.
    fn apply_batch_after_prune_matches_prune_after_apply<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        for n in 1..=12u64 {
            let mem = build_raw::<F>(&hasher, n);
            for update_loc in 0..n {
                for append in [false, true] {
                    let batch = {
                        let batch = mem
                            .new_batch()
                            .update_leaf(&hasher, Location::new(update_loc), b"new")
                            .unwrap();
                        let batch = if append {
                            batch.add(&hasher, b"appended")
                        } else {
                            batch
                        };
                        batch.merkleize(&mem, &hasher)
                    };
                    let root = batch.root(&hasher, 0).unwrap();
                    let case = format!("n={n} update={update_loc} append={append}");

                    for prune_to in (update_loc + 1)..=n {
                        let prune_to = Location::new(prune_to);
                        let mut expected = mem.clone();
                        expected.apply_batch(&batch).unwrap();
                        expected.prune(prune_to).unwrap();

                        let mut actual = mem.clone();
                        actual.prune(prune_to).unwrap();
                        actual.apply_batch(&batch).unwrap();

                        let context = format!("{case} prune={prune_to}");
                        assert_same_state(&hasher, &actual, &expected, root, &context);
                    }
                }
            }
        }
    }

    /// Pruning between applying a parent and applying its child must not drop overwrites below
    /// the new boundary, whether they belong to the child or to an unapplied overwrite-only
    /// ancestor in between. An applied overwrite-only parent leaves the size unchanged, and the
    /// child must still apply on top of it.
    fn apply_batch_chain_after_prune_matches_prune_after_apply<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        for n in 1..=12u64 {
            let mem = build_raw::<F>(&hasher, n);
            for update_loc in 0..n {
                for parent_append in [false, true] {
                    for (middle, append) in
                        [(false, false), (false, true), (true, false), (true, true)]
                    {
                        // Chain: Mem -> parent (append or overwrite only) [-> middle (overwrite
                        // only)] -> child.
                        let parent = {
                            let batch = mem.new_batch();
                            let batch = if parent_append {
                                batch.add(&hasher, b"parent")
                            } else {
                                batch
                                    .update_leaf(&hasher, Location::new(0), b"parent")
                                    .unwrap()
                            };
                            batch.merkleize(&mem, &hasher)
                        };
                        let child_parent = if middle {
                            parent
                                .new_batch()
                                .update_leaf(&hasher, Location::new(0), b"middle")
                                .unwrap()
                                .merkleize(&mem, &hasher)
                        } else {
                            parent.clone()
                        };
                        let child = {
                            let batch = child_parent
                                .new_batch()
                                .update_leaf(&hasher, Location::new(update_loc), b"child")
                                .unwrap();
                            let batch = if append {
                                batch.add(&hasher, b"appended")
                            } else {
                                batch
                            };
                            batch.merkleize(&mem, &hasher)
                        };
                        let root = child.root(&hasher, 0).unwrap();
                        let case = format!(
                            "n={n} update={update_loc} parent_append={parent_append} \
                             middle={middle} append={append}"
                        );

                        let leaves = n + u64::from(parent_append);
                        for prune_to in 1..=leaves {
                            let prune_to = Location::new(prune_to);
                            let mut expected = mem.clone();
                            expected.apply_batch(&parent).unwrap();
                            expected.apply_batch(&child).unwrap();
                            expected.prune(prune_to).unwrap();

                            let mut actual = mem.clone();
                            actual.apply_batch(&parent).unwrap();
                            actual.prune(prune_to).unwrap();
                            actual.apply_batch(&child).unwrap();

                            let context = format!("{case} prune={prune_to}");
                            assert_same_state(&hasher, &actual, &expected, root, &context);
                        }
                    }
                }
            }
        }
    }

    /// A retained child of one fork must be rejected once a sibling fork of the same length has
    /// been applied, for every base size from 0 to 7. The structure's size then lies inside the
    /// child's chain, so only the recorded peaks show that its history differs.
    fn apply_batch_rejects_sibling_fork_at_interior_size<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        for n in 0..8u64 {
            let mut mem = build_raw::<F>(&hasher, n);
            let a = mem.new_batch().add(&hasher, b"a").merkleize(&mem, &hasher);
            let b = a.new_batch().add(&hasher, b"b").merkleize(&mem, &hasher);
            let sibling = mem
                .new_batch()
                .add(&hasher, b"a-prime")
                .merkleize(&mem, &hasher);
            mem.apply_batch(&sibling).unwrap();
            let root = plain_root(&mem, &hasher);
            let size = mem.size();

            assert!(
                matches!(mem.apply_batch(&b), Err(Error::StaleBatch { .. })),
                "n={n}: a child of the losing fork must be rejected"
            );
            assert_eq!(
                mem.size(),
                size,
                "n={n}: a rejected batch must leave the size unchanged"
            );
            assert_eq!(plain_root(&mem, &hasher), root, "n={n}");
        }
    }

    /// Applying an overwrite-only sibling leaves the size unchanged, so the other fork's batches
    /// must be rejected by their recorded peaks.
    fn apply_batch_rejects_overwrite_sibling<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let mut mem = build_raw::<F>(&hasher, 8);
        let a = mem
            .new_batch()
            .update_leaf(&hasher, Location::new(0), b"a")
            .unwrap()
            .merkleize(&mem, &hasher);
        let b = a
            .new_batch()
            .update_leaf(&hasher, Location::new(1), b"b")
            .unwrap()
            .merkleize(&mem, &hasher);
        let sibling = mem
            .new_batch()
            .update_leaf(&hasher, Location::new(0), b"a-prime")
            .unwrap()
            .merkleize(&mem, &hasher);
        mem.apply_batch(&sibling).unwrap();
        let root = plain_root(&mem, &hasher);

        assert!(matches!(mem.apply_batch(&b), Err(Error::StaleBatch { .. })));
        assert!(matches!(mem.apply_batch(&a), Err(Error::StaleBatch { .. })));
        assert_eq!(plain_root(&mem, &hasher), root);
    }

    /// A child of empty ancestors must carry the writes of the last ancestor with writes once that
    /// ancestor has been dropped: from the structure when they are committed, and from the
    /// ancestor's retained record otherwise.
    fn apply_batch_after_empty_ancestors<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        for commit in [false, true] {
            let mut mem = build_raw::<F>(&hasher, 8);
            let a = mem
                .new_batch()
                .update_leaf(&hasher, Location::new(0), b"a")
                .unwrap()
                .merkleize(&mem, &hasher);
            let b = a.new_batch().merkleize(&mem, &hasher);
            let c = b.new_batch().merkleize(&mem, &hasher);
            if commit {
                mem.apply_batch(&a).unwrap();
            }
            drop(a);
            let d = c.new_batch().add(&hasher, b"d").merkleize(&mem, &hasher);
            assert_eq!(d.ancestors.len(), usize::from(!commit));
            drop(b);
            drop(c);
            mem.apply_batch(&d).unwrap();

            let mut reference = build_raw::<F>(&hasher, 8);
            let expected = reference
                .new_batch()
                .update_leaf(&hasher, Location::new(0), b"a")
                .unwrap()
                .add(&hasher, b"d")
                .merkleize(&reference, &hasher);
            reference.apply_batch(&expected).unwrap();
            assert_eq!(mem.size(), reference.size());
            assert_eq!(plain_root(&mem, &hasher), plain_root(&reference, &hasher));
        }
    }

    fn split_root_matches_recompute<F: Family>() {
        let hasher: H = Standard::new(ForwardFold);
        let plain = build::<F>(&hasher, 49);
        let inactive_peaks = 1;
        let peaks: Vec<_> = F::peaks(plain.size())
            .map(|(pos, _)| plain.get_node(pos).expect("peak should be present"))
            .collect();
        let expected = <crate::merkle::hasher::Standard<commonware_cryptography::Sha256> as crate::merkle::hasher::Hasher<F>>::root(
            &hasher,
            plain.leaves(),
            inactive_peaks,
            peaks.iter(),
        )
        .unwrap();

        assert_eq!(plain.root(&hasher, inactive_peaks).unwrap(), expected);
        let _ = Bagging::ForwardFold;
    }

    #[test]
    fn mmr_empty() {
        empty::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_validity() {
        validity::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_skip_to_then_compact() {
        skip_to_then_compact::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_prune_all_then_append() {
        prune_all_then_append::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_range_proof_oob() {
        range_proof_out_of_bounds::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_proof_oob() {
        proof_out_of_bounds::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_init_pinned_nodes() {
        init_pinned_nodes_validation::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_root_stable_under_pruning() {
        root_stable_under_pruning::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_batch_update_leaf() {
        batch_update_leaf::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_batch_parallel_update_leaf() {
        batch_parallel_update_leaf::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_root_changes_with_each_append() {
        root_changes_with_each_append::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_single_element_proof_roundtrip() {
        single_element_proof_roundtrip::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_range_proof_roundtrip_exhaustive() {
        range_proof_roundtrip_exhaustive::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_root_with_repeated_pruning() {
        root_with_repeated_pruning::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_append_after_partial_prune() {
        append_after_partial_prune::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_update_leaf() {
        update_leaf::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_update_leaf_every_position() {
        update_leaf_every_position::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_update_leaf_errors() {
        update_leaf_errors::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_update_leaf_with_append() {
        update_leaf_with_append::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_update_leaf_under_merge_parent() {
        update_leaf_under_merge_parent::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_update_leaf_after_prune() {
        update_leaf_after_prune::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_apply_batch_skips_only_committed_ancestors() {
        apply_batch_skips_only_committed_ancestors::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_apply_batch_after_uncommitted_ancestor_dropped() {
        apply_batch_after_uncommitted_ancestor_dropped::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_apply_batch_after_committed_and_uncommitted_ancestors_dropped() {
        apply_batch_after_committed_and_uncommitted_ancestors_dropped::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_merkleize_on_unmatched_base_retains_every_record() {
        merkleize_on_unmatched_base_retains_every_record::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_retained_ancestors_stay_bounded() {
        retained_ancestors_stay_bounded::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_merkleize_leaves_out_live_committed_ancestor() {
        merkleize_leaves_out_live_committed_ancestor::<crate::mmr::Family>();
    }

    #[test]
    fn mmr_apply_batch_after_chain_returns_to_fork_state() {
        apply_batch_after_chain_returns_to_fork_state::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_apply_batch_from_each_chain_state() {
        apply_batch_from_each_chain_state::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_apply_batch_overwrite_only_ancestor() {
        apply_batch_overwrite_only_ancestor::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_apply_batch_after_prune_matches_prune_after_apply() {
        apply_batch_after_prune_matches_prune_after_apply::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_apply_batch_chain_after_prune_matches_prune_after_apply() {
        apply_batch_chain_after_prune_matches_prune_after_apply::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_apply_batch_rejects_sibling_fork_at_interior_size() {
        apply_batch_rejects_sibling_fork_at_interior_size::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_apply_batch_rejects_overwrite_sibling() {
        apply_batch_rejects_overwrite_sibling::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_apply_batch_after_empty_ancestors() {
        apply_batch_after_empty_ancestors::<crate::mmr::Family>();
    }
    #[test]
    fn mmr_split_root_matches_recompute() {
        split_root_matches_recompute::<crate::mmr::Family>();
    }

    #[test]
    fn mmb_empty() {
        empty::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_validity() {
        validity::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_skip_to_then_compact() {
        skip_to_then_compact::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_prune_all_then_append() {
        prune_all_then_append::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_range_proof_oob() {
        range_proof_out_of_bounds::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_proof_oob() {
        proof_out_of_bounds::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_init_pinned_nodes() {
        init_pinned_nodes_validation::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_root_stable_under_pruning() {
        root_stable_under_pruning::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_batch_update_leaf() {
        batch_update_leaf::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_batch_parallel_update_leaf() {
        batch_parallel_update_leaf::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_root_changes_with_each_append() {
        root_changes_with_each_append::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_single_element_proof_roundtrip() {
        single_element_proof_roundtrip::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_range_proof_roundtrip_exhaustive() {
        range_proof_roundtrip_exhaustive::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_root_with_repeated_pruning() {
        root_with_repeated_pruning::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_append_after_partial_prune() {
        append_after_partial_prune::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_update_leaf() {
        update_leaf::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_update_leaf_every_position() {
        update_leaf_every_position::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_update_leaf_errors() {
        update_leaf_errors::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_update_leaf_with_append() {
        update_leaf_with_append::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_update_leaf_under_merge_parent() {
        update_leaf_under_merge_parent::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_update_leaf_after_prune() {
        update_leaf_after_prune::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_skips_only_committed_ancestors() {
        apply_batch_skips_only_committed_ancestors::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_after_uncommitted_ancestor_dropped() {
        apply_batch_after_uncommitted_ancestor_dropped::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_after_committed_and_uncommitted_ancestors_dropped() {
        apply_batch_after_committed_and_uncommitted_ancestors_dropped::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_merkleize_on_unmatched_base_retains_every_record() {
        merkleize_on_unmatched_base_retains_every_record::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_retained_ancestors_stay_bounded() {
        retained_ancestors_stay_bounded::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_merkleize_leaves_out_live_committed_ancestor() {
        merkleize_leaves_out_live_committed_ancestor::<crate::mmb::Family>();
    }

    #[test]
    fn mmb_apply_batch_after_chain_returns_to_fork_state() {
        apply_batch_after_chain_returns_to_fork_state::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_after_committed_ancestor_dropped() {
        apply_batch_after_committed_ancestor_dropped::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_after_committed_ancestor_dropped_with_overwrite() {
        apply_batch_after_committed_ancestor_dropped_with_overwrite::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_from_each_chain_state() {
        apply_batch_from_each_chain_state::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_overwrite_only_ancestor() {
        apply_batch_overwrite_only_ancestor::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_after_prune_matches_prune_after_apply() {
        apply_batch_after_prune_matches_prune_after_apply::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_chain_after_prune_matches_prune_after_apply() {
        apply_batch_chain_after_prune_matches_prune_after_apply::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_rejects_sibling_fork_at_interior_size() {
        apply_batch_rejects_sibling_fork_at_interior_size::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_rejects_overwrite_sibling() {
        apply_batch_rejects_overwrite_sibling::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_apply_batch_after_empty_ancestors() {
        apply_batch_after_empty_ancestors::<crate::mmb::Family>();
    }
    #[test]
    fn mmb_split_root_matches_recompute() {
        split_root_matches_recompute::<crate::mmb::Family>();
    }
}
