//! Verifier and storage for grafting bitmap chunks onto an operations tree.
//!
//! ## Overview
//!
//! An operations tree is built over a log of operations, and a bitmap tracks the activity
//! status of each operation. To authenticate both structures efficiently, we combine them: each
//! _graftable_ chunk of the bitmap is hashed together with the corresponding subtree root from the
//! ops tree to produce a single "grafted leaf" digest. These digests, along with their ancestor
//! nodes, are stored in an in-memory Merkle structure (using grafted-space positions internally,
//! with ops-space positions in hash pre-images).
//!
//! A chunk is _graftable_ once its height-`G` ancestor exists in the ops tree as a single node. In
//! MMR every complete chunk is immediately graftable. MMB's delayed merges allow at most one chunk
//! per database to be bit-complete but not yet graftable ("pending").
//!
//! ```text
//!   Why MMB has a pending state, illustrated at G = 2 (chunk size = 4 leaves):
//!
//!   At ops_leaves N = 4, chunk 0's four bits are complete, so we want to graft it.
//!
//!     MMR:  N = 4 forms a perfect 4-leaf subtree, so chunk 0 has a single
//!           h=2 ancestor -- graft directly as hash(chunk_0 || h=2_root).
//!
//!     MMB:  N = 4 has no h=2 node yet. Chunk 0's leaves are split across
//!           several h<2 peaks; there is no single ops node to graft onto.
//!           The h=2 ancestor is not born until N reaches birth_chunk_0 = 5
//!           (= 3 * 2^(G-1) - 1 for MMB at G=2). Until then, chunk 0's digest
//!           is hashed directly into the canonical root; once the ancestor is
//!           born, the chunk migrates into the grafted tree.
//! ```
//!
//! This is more efficient than maintaining two independent authenticated structures. An inclusion
//! proof for an operation and its activity status only requires one branch (which embeds the bitmap
//! chunk) plus the sub-branch from the ops tree below the grafting point, reducing proof size by up
//! to a factor of 2.
//!
//! ## Grafting height
//!
//! Each grafted leaf covers `2^h` ops-tree leaves, where `h` is the grafting height
//! (`log2(chunk_size_bits)`). For example, given an ops tree over 8 operations with grafting height
//! 2 (chunk size = 4 bits):
//!
//! ```text
//!    Height
//!      3              14
//!                   /    \
//!                  /      \
//!                 /        \
//!                /          \
//!      2        6            13       <-- grafting height: grafted leaf positions
//!             /   \        /    \
//!      1     2     5      9     12
//!           / \   / \    / \   /  \
//!      0   0   1 3   4  7   8 10  11
//! ```
//!
//! Nodes at the grafting height (positions 6 and 13) are "grafted leaves" whose digests combine the
//! bitmap chunk with the ops subtree root: `hash(chunk || ops_subtree_root)`. Nodes above the
//! grafting height (position 14) use standard hashing with ops-space positions.
//!
//! The grafted tree is incrementally maintained when grafted leaves change.

use crate::{
    hash_batch::HashBatch,
    merkle::{
        self, Family, Graftable, Location, Position, Readable, hasher::Hasher as HasherTrait,
        storage::Storage as StorageTrait,
    },
    qmdb,
};
use commonware_cryptography::{Digest, Hasher, StridedLayout};
use commonware_parallel::Strategy;
use commonware_utils::bitmap::BitMap;
use core::{cmp::Ordering, marker::PhantomData};
use tracing::debug;

/// Get the grafting height for a bitmap with chunk size determined by N.
pub const fn height<const N: usize>() -> u32 {
    BitMap::<N>::CHUNK_SIZE_BITS.trailing_zeros()
}

/// Return a [GraftedHasher] over QMDB's fixed Merkle hasher configuration.
pub(super) const fn hasher<F: Graftable, H: Hasher>(
    grafting_height: u32,
) -> GraftedHasher<F, merkle::hasher::Standard<H>> {
    GraftedHasher::new(qmdb::hasher(), grafting_height)
}

/// Return the number of bitmap chunks that have a corresponding height-G ancestor in the ops tree.
///
/// - For MMR, this is always the same as the number of complete_chunks.
/// - For MMB, this is either complete_chunks or complete_chunks - 1.
pub fn graftable_chunks<F: Graftable>(ops_leaves: u64, grafting_height: u32) -> u64 {
    let pos = F::subtree_root_position(Location::<F>::new(0), grafting_height);
    let birth_chunk_0 = F::peak_birth_size(pos, grafting_height);
    if ops_leaves < birth_chunk_0 {
        return 0;
    }
    let chunk_size = 1u64 << grafting_height;
    (ops_leaves - birth_chunk_0) / chunk_size + 1
}

// Compare a block at a time without materializing a zero bitmap the size of the chunk.
#[inline]
fn chunk_is_active(chunk: &[u8]) -> bool {
    let (blocks, tail) = chunk.as_chunks::<32>();
    blocks.iter().any(|b| *b != [0; 32]) || tail.iter().any(|&b| b != 0)
}

/// Returns the grafted leaf digest for a bitmap `chunk` and the root of the ops subtree it covers.
fn grafted_leaf_digest<H: Hasher>(
    chunk: &(impl AsRef<[u8]> + ?Sized),
    ops_subtree_root: H::Digest,
) -> H::Digest {
    let chunk = chunk.as_ref();

    // An all-zero chunk grafts to the ops subtree root itself (the zero-chunk identity). Any other
    // chunk grafts to `hash(chunk || ops_subtree_root)`.
    if chunk_is_active(chunk) {
        H::hash(&[chunk, ops_subtree_root.as_ref()])
    } else {
        ops_subtree_root
    }
}

/// Compute the grafted leaf digest of each resolved `(chunk_idx, chunk_ops_digest, chunk)` triple.
pub(super) fn grafted_leaf_digests<H: Hasher, S: Strategy, const N: usize>(
    strategy: &S,
    inputs: Vec<(usize, H::Digest, [u8; N])>,
) -> Vec<(usize, H::Digest)> {
    // Charge for the bitmap and its root. A zero chunk skips the hash after inspection.
    let bytes = N.saturating_add(H::Digest::EMPTY.as_ref().len());

    // A direct pair needs no packed buffer. Keep zero chunks out of both inputs.
    let Some(plan) = HashBatch::new::<H>(N, inputs.len()) else {
        let hash = |batch: &[(usize, H::Digest, [u8; N])], out: &mut [(usize, H::Digest)]| {
            let mut pending: Option<usize> = None;
            for (i, (index, root, chunk)) in batch.iter().enumerate() {
                out[i] = (*index, *root);
                if !chunk_is_active(chunk) {
                    continue;
                }
                let Some(j) = pending.take() else {
                    pending = Some(i);
                    continue;
                };
                let (_, a, left) = &batch[j];
                (out[j].1, out[i].1) =
                    H::hash_pair(&[left, a.as_ref()], &[chunk, root.as_ref()], strategy);
            }
            if let Some(i) = pending {
                let (_, root, chunk) = &batch[i];
                out[i].1 = H::hash(&[chunk, root.as_ref()]);
            }
        };

        // Let each range write its part of the result without a second copy.
        return strategy.run_batches(
            inputs.len(),
            core::num::NonZeroUsize::MIN,
            bytes,
            |batches| {
                let mut out = vec![(0, H::Digest::EMPTY); inputs.len()];
                if batches.is_whole() {
                    hash(&inputs, &mut out);
                } else {
                    batches.map_collect_vec(
                        |ranges| {
                            let inputs = inputs.as_slice();
                            let mut remaining = out.as_mut_slice();
                            ranges.into_iter().map(move |range| {
                                let slots = remaining.split_off_mut(..range.len()).unwrap();
                                (&inputs[range], slots)
                            })
                        },
                        |(batch, slots)| hash(batch, slots),
                    );
                }
                out
            },
        );
    };

    // Keep one output array per group so the strategy can collect directly into the result.
    // Only active positions need a new digest.
    //
    //   chunk    A    0    B    C    0
    //   active   0         2    3
    //   output   hA   r1   hB   hC   r4
    const GROUP: usize = 32;
    let mut result = strategy
        .map_init_collect_vec_with_multiplier(
            inputs.chunks(GROUP),
            bytes.saturating_mul(GROUP),
            || (Vec::new(), [0usize; GROUP], [H::Digest::EMPTY; GROUP]),
            |(scratch, active, hashes), batch| {
                let mut out = [(0, H::Digest::EMPTY); GROUP];
                let mut count = 0;
                for (i, (index, root, chunk)) in batch.iter().enumerate() {
                    out[i] = (*index, *root);
                    if chunk_is_active(chunk) {
                        active[count] = i;
                        count += 1;
                    }
                }

                // Hash the compact group and scatter each digest to its original slot.
                let hashes = &mut hashes[..count];
                plan.hash::<H, _>(strategy, scratch, hashes, |i, _| {
                    let (_, root, chunk) = &batch[active[i]];
                    (chunk, *root)
                });
                for (&i, &digest) in active.iter().zip(hashes.iter()) {
                    out[i].1 = digest;
                }
                out
            },
        )
        .into_flattened();

    // Only the last array can extend past the input.
    result.truncate(inputs.len());
    result
}

/// Return the number of root peaks whose covered leaves end on or before `inactivity_floor`, while
/// keeping the resulting boundary aligned to a complete bitmap chunk.
///
/// Current grafted roots treat bitmap chunks as the atomic grafting unit. If the exact inactivity
/// floor falls inside a root peak or inside a multi-peak chunk group, the partially covered chunk
/// stays in the graftable region and the inactive peak count is rounded down to the latest chunk
/// boundary expressible by whole root peaks.
pub(super) fn chunk_aligned_inactive_peaks<F: Family>(
    leaves: Location<F>,
    inactivity_floor: Location<F>,
    grafting_height: u32,
) -> Result<usize, merkle::Error<F>> {
    let size = Position::try_from(leaves)?;
    let chunk_size = 1u64 << grafting_height;
    let floor = *inactivity_floor;
    let mut leaf_end = 0u64;
    let mut aligned_count = 0usize;

    for (idx, (_pos, height)) in F::peaks(size).enumerate() {
        let next_leaf_end = leaf_end + (1u64 << height);
        if next_leaf_end > floor {
            break;
        }
        leaf_end = next_leaf_end;
        if leaf_end.is_multiple_of(chunk_size) {
            aligned_count = idx + 1;
        }
    }

    Ok(aligned_count)
}

// --- Coordinate conversion ---
//
// These functions convert between three coordinate spaces:
//
// 1. **Chunk index**: Sequential index (0, 1, 2, ...) of (complete) bitmap chunks.
// 2. **Ops position**: Position in the full operations tree.
// 3. **Grafted position**: Position in the grafted tree, whose leaves correspond 1:1 with chunks.
//
// All conversions go through the family's `subtree_root_position` and `leftmost_leaf`, which map
// between the leftmost leaf of a perfect subtree and that subtree's root at a given height.

/// Convert an ops-family position (at or above the grafting height) to a grafted-tree position.
///
/// An ops node at height `ops_h` maps to a grafted node at height `ops_h - grafting_height`.
/// The conversion descends to the leftmost ops leaf, divides by 2^h to get the chunk index
/// (= grafted leaf location), then climbs back up to the grafted height. The result always
/// lives in grafted-space, which is a Merkle tree over chunk indices.
///
/// # Panics
///
/// Panics if `ops_pos` is below the grafting height.
pub fn ops_to_grafted_pos<F: Graftable>(ops_pos: Position<F>, grafting_height: u32) -> Position<F> {
    try_ops_to_grafted_pos(ops_pos, grafting_height)
        .expect("ops node must be at or above the grafting height")
}

/// Map an ops position into the grafted tree if it reaches the grafting height.
fn try_ops_to_grafted_pos<F: Graftable>(
    ops_pos: Position<F>,
    grafting_height: u32,
) -> Option<Position<F>> {
    let ops_height = F::pos_to_height(ops_pos);
    let grafted_height = ops_height.checked_sub(grafting_height)?;

    let ops_leaf_loc = F::leftmost_leaf(ops_pos, ops_height);
    let chunk_idx = *ops_leaf_loc >> grafting_height;
    let grafted_leaf_loc = Location::<F>::new(chunk_idx);
    Some(F::subtree_root_position(grafted_leaf_loc, grafted_height))
}

/// Convert a grafted position to the ops-family position whose subtree covers the same ops-leaf
/// range.
pub fn grafted_to_ops_pos<F: Graftable>(
    grafted_pos: Position<F>,
    grafting_height: u32,
) -> Position<F> {
    let grafted_height = F::pos_to_height(grafted_pos);
    let grafted_leaf = F::leftmost_leaf(grafted_pos, grafted_height);
    let ops_leaf_start = Location::<F>::new(*grafted_leaf << grafting_height);
    let ops_height = grafted_height + grafting_height;
    F::subtree_root_position(ops_leaf_start, ops_height)
}

/// A hasher adapter that maps grafted-structure positions to ops-structure positions.
///
/// Both the grafted structure and ops structure use the same family `F`. The grafted
/// structure's leaves correspond 1:1 with bitmap chunks. The adapter converts each grafted
/// position before hashing a node, so the inner hasher always binds the ops-space position.
#[derive(Clone)]
pub(super) struct GraftedHasher<F: Graftable, H: HasherTrait<F>> {
    inner: H,
    grafting_height: u32,
    _family: PhantomData<F>,
}

impl<F: Graftable, H: HasherTrait<F>> GraftedHasher<F, H> {
    pub(super) const fn new(inner: H, grafting_height: u32) -> Self {
        Self {
            inner,
            grafting_height,
            _family: PhantomData,
        }
    }
}

impl<F: Graftable, H: HasherTrait<F>> HasherTrait<F> for GraftedHasher<F, H> {
    type Digest = H::Digest;

    fn hash(&self, parts: &[&[u8]]) -> Self::Digest {
        self.inner.hash(parts)
    }

    fn root_bagging(&self) -> merkle::Bagging {
        self.inner.root_bagging()
    }

    fn node_digest(
        &self,
        pos: Position<F>,
        left: &Self::Digest,
        right: &Self::Digest,
    ) -> Self::Digest {
        let ops_pos = grafted_to_ops_pos::<F>(pos, self.grafting_height);
        self.inner.node_digest(ops_pos, left, right)
    }

    fn node_digest_pair(
        &self,
        nodes: [(Position<F>, &Self::Digest, &Self::Digest); 2],
    ) -> (Self::Digest, Self::Digest) {
        let [
            (left_pos, left_left, left_right),
            (right_pos, right_left, right_right),
        ] = nodes;
        self.inner.node_digest_pair([
            (
                grafted_to_ops_pos::<F>(left_pos, self.grafting_height),
                left_left,
                left_right,
            ),
            (
                grafted_to_ops_pos::<F>(right_pos, self.grafting_height),
                right_left,
                right_right,
            ),
        ])
    }

    fn node_layout(&self) -> Option<StridedLayout> {
        // Remapping a group costs an extra copy of each child. Keep direct pairs
        // until the group fills the inner hasher's lanes.
        let layout = self.inner.node_layout()?;
        Some(StridedLayout::new(
            layout.stride(),
            layout.width(),
            layout.width(),
        ))
    }

    fn node_digest_many(
        &self,
        nodes: &[(Position<F>, Self::Digest, Self::Digest)],
        out: &mut [Self::Digest],
    ) {
        assert_eq!(nodes.len(), out.len());
        if nodes.is_empty() {
            return;
        }

        // Map one group at a time. Merkleization already passes a single group per call.
        const STACK_NODES: usize = 32;
        let scratch_len = if nodes.len() <= STACK_NODES {
            nodes.len()
        } else {
            self.node_layout()
                .map_or(STACK_NODES, |layout| layout.width().get())
                .min(nodes.len())
        };
        let empty = (Position::new(0), Self::Digest::EMPTY, Self::Digest::EMPTY);
        let mut stack = [empty; STACK_NODES];
        let mut heap;
        let mapped = if scratch_len <= stack.len() {
            &mut stack[..scratch_len]
        } else {
            heap = vec![empty; scratch_len];
            &mut heap[..]
        };
        for (nodes, out) in nodes.chunks(scratch_len).zip(out.chunks_mut(scratch_len)) {
            let mapped = &mut mapped[..nodes.len()];
            for (slot, &(pos, left, right)) in mapped.iter_mut().zip(nodes) {
                *slot = (grafted_to_ops_pos(pos, self.grafting_height), left, right);
            }
            self.inner.node_digest_many(mapped, out);
        }
    }
}

/// A [`merkle::hasher::Hasher`] implementation used for verifying proofs over grafted storage.
///
/// The ops structure uses family `F`, so this implements [`merkle::hasher::Hasher`] for that
/// family to match the proof.
/// Proof verification walks the tree from leaves to root, recomputing digests at each node.
/// Since a proof path crosses the grafting boundary (from ops leaves up through grafted peaks),
/// two different hashing behaviors are needed depending on the node's height relative to the
/// grafting height:
///
/// - **Below or above**: standard hash using ops-space positions (`F`).
/// - **At**: the children form an ops subtree root, which is combined with a bitmap chunk element
///   to reconstruct the grafted leaf digest.
pub struct Verifier<'a, F: Graftable, H: Hasher> {
    hasher: merkle::hasher::Standard<H>,
    grafting_height: u32,

    /// Bitmap chunks needed for grafted leaf reconstruction at the boundary.
    chunks: Vec<&'a [u8]>,

    /// The chunk index of `chunks[0]`.
    start_chunk_index: u64,

    /// Number of chunks with a corresponding height-G ancestor in the ops tree.
    graftable_chunks: u64,

    _ops_family: PhantomData<F>,
}

impl<F: Graftable, H: Hasher> Clone for Verifier<'_, F, H> {
    fn clone(&self) -> Self {
        Self {
            hasher: self.hasher.clone(),
            grafting_height: self.grafting_height,
            chunks: self.chunks.clone(),
            start_chunk_index: self.start_chunk_index,
            graftable_chunks: self.graftable_chunks,
            _ops_family: PhantomData,
        }
    }
}

impl<'a, F: Graftable, H: Hasher> Verifier<'a, F, H> {
    /// Create a new verifier using QMDB's fixed Merkle hasher configuration.
    ///
    /// `start_chunk_index` is the chunk index corresponding to `chunks[0]`.
    /// `graftable_chunks` is the number of chunks committed by the grafted tree; any chunk index
    /// in `chunks` at or beyond this boundary is treated as pending and **not** combined with
    /// the ops subtree root at the grafting height.
    pub const fn new(
        grafting_height: u32,
        start_chunk_index: u64,
        chunks: Vec<&'a [u8]>,
        graftable_chunks: u64,
    ) -> Self {
        Self {
            hasher: qmdb::hasher::<H>(),
            grafting_height,
            chunks,
            start_chunk_index,
            graftable_chunks,
            _ops_family: PhantomData,
        }
    }
}

impl<F: Graftable, H: Hasher> HasherTrait<F> for Verifier<'_, F, H> {
    type Digest = H::Digest;

    fn hash(&self, parts: &[&[u8]]) -> H::Digest {
        self.hasher.hash(parts)
    }

    fn root_bagging(&self) -> merkle::Bagging {
        <merkle::hasher::Standard<H> as HasherTrait<F>>::root_bagging(&self.hasher)
    }

    fn node_digest(
        &self,
        pos: merkle::Position<F>,
        left_digest: &H::Digest,
        right_digest: &H::Digest,
    ) -> H::Digest {
        match F::pos_to_height(pos).cmp(&self.grafting_height) {
            Ordering::Less | Ordering::Greater => {
                // Below or above grafting height: standard hash with ops-space position.
                self.hasher.node_digest(pos, left_digest, right_digest)
            }
            Ordering::Equal => {
                // At grafting height: compute ops subtree root, then combine with bitmap chunk.
                let ops_subtree_root = self.hasher.node_digest(pos, left_digest, right_digest);

                // Convert the F-family position to a chunk index using F's leftmost_leaf.
                let loc = F::leftmost_leaf(pos, self.grafting_height);
                let chunk_idx = *loc >> self.grafting_height;

                // Skip pending chunks. These will be incorporated in the root via the pending_chunk
                // digest field.
                if chunk_idx >= self.graftable_chunks {
                    debug!(?chunk_idx, "skipping pending chunk");
                    return ops_subtree_root;
                }

                let Some(local) = chunk_idx
                    .checked_sub(self.start_chunk_index)
                    .filter(|&l| l < self.chunks.len() as u64)
                    .map(|l| l as usize)
                else {
                    debug!(?pos, "chunk not available for grafted leaf");
                    return ops_subtree_root;
                };

                grafted_leaf_digest::<H>(self.chunks[local], ops_subtree_root)
            }
        }
    }

    fn node_digest_pair(
        &self,
        nodes: [(merkle::Position<F>, &H::Digest, &H::Digest); 2],
    ) -> (H::Digest, H::Digest) {
        let [
            (left_pos, left_left, left_right),
            (right_pos, right_left, right_right),
        ] = nodes;
        (
            self.node_digest(left_pos, left_left, left_right),
            self.node_digest(right_pos, right_left, right_right),
        )
    }
}

/// A virtual [StorageTrait] that presents a grafted tree and ops tree as a single combined Merkle
/// structure.
///
/// Nodes below the grafting height are served from the ops tree. Nodes at or above the grafting
/// height are served from the grafted tree (with ops-to-grafted position conversion). This allows
/// standard proof generation to work transparently over the combined structure.
///
/// Both the ops structure and the grafted structure use the same [Family] `F`. The combined storage
/// supports asynchronous storage reads and synchronous reads from memory when the ops tree does.
pub(super) struct Storage<
    'a,
    F: Graftable,
    H: Hasher,
    G: Readable<Family = F, Digest = H::Digest>,
    S,
> {
    grafted_tree: &'a G,
    grafting_height: u32,
    ops_tree: &'a S,
    grafted_hasher: GraftedHasher<F, merkle::hasher::Standard<H>>,
}

impl<'a, F: Graftable, H: Hasher, G: Readable<Family = F, Digest = H::Digest>, S>
    Storage<'a, F, H, G, S>
{
    /// Creates a new [Storage] instance.
    pub(super) const fn new(grafted_tree: &'a G, grafting_height: u32, ops_tree: &'a S) -> Self {
        Self {
            grafted_tree,
            grafting_height,
            ops_tree,
            grafted_hasher: hasher::<F, H>(grafting_height),
        }
    }

    /// Reconstruct a grafted node that is missing from the pruned grafted tree.
    ///
    /// After pruning, only the grafted tree's pinned peaks and retained nodes are available.
    /// As the ops tree grows, delayed merges create new ops peaks that map to grafted nodes
    /// above the pinned peaks (ancestors). This function reconstructs those ancestors by
    /// recursing into their children and hashing upward until it reaches available nodes
    /// (pinned peaks or retained nodes).
    ///
    /// Recursion depth is bounded by the height difference between the queried node and the
    /// nearest available descendant (a pinned peak or retained node). In practice it remains
    /// small because the settlement guard limits how far ahead the ops tree can grow before
    /// bitmap pruning advances.
    ///
    /// Returns `None` at height 0 (a grafted leaf), since leaves encode bitmap data and
    /// cannot be recomputed from the tree structure alone. The settlement guard in
    /// [`super::Db::sync_boundary`] ensures this case is unreachable for pruned chunks.
    fn reconstruct_grafted_node(&self, pos: Position<F>) -> Option<H::Digest> {
        if let Some(node) = self.grafted_tree.get_node(pos) {
            return Some(node);
        }

        let height = F::pos_to_height(pos);
        if height == 0 {
            return None;
        }
        let (left, right) = F::children(pos, height);
        let left_digest = self.reconstruct_grafted_node(left)?;
        let right_digest = self.reconstruct_grafted_node(right)?;
        Some(
            self.grafted_hasher
                .node_digest(pos, &left_digest, &right_digest),
        )
    }
}

impl<
    F: Graftable,
    H: Hasher,
    G: Readable<Family = F, Digest = H::Digest>,
    S: Readable<Family = F, Digest = H::Digest>,
> Readable for Storage<'_, F, H, G, S>
{
    type Family = F;
    type Digest = H::Digest;

    fn size(&self) -> Position<F> {
        self.ops_tree.size()
    }

    fn get_node(&self, pos: Position<F>) -> Option<H::Digest> {
        let Some(grafted_pos) = try_ops_to_grafted_pos(pos, self.grafting_height) else {
            return self.ops_tree.get_node(pos);
        };
        self.reconstruct_grafted_node(grafted_pos)
    }
}

impl<
    F: Graftable,
    H: Hasher,
    G: Readable<Family = F, Digest = H::Digest>,
    S: StorageTrait<F, Digest = H::Digest>,
> StorageTrait<F> for Storage<'_, F, H, G, S>
{
    type Digest = H::Digest;

    fn size(&self) -> Position<F> {
        self.ops_tree.size()
    }

    async fn get_node(&self, pos: Position<F>) -> Result<Option<H::Digest>, merkle::Error<F>> {
        let Some(grafted_pos) = try_ops_to_grafted_pos(pos, self.grafting_height) else {
            return self.ops_tree.get_node(pos).await;
        };
        Ok(self.reconstruct_grafted_node(grafted_pos))
    }

    async fn get_nodes(
        &self,
        positions: &[Position<F>],
    ) -> Result<Vec<H::Digest>, merkle::Error<F>> {
        let mut nodes = vec![None; positions.len()];
        let mut ops_positions = Vec::with_capacity(positions.len());
        let mut missing = None;
        for (slot, &pos) in nodes.iter_mut().zip(positions) {
            let Some(grafted_pos) = try_ops_to_grafted_pos(pos, self.grafting_height) else {
                ops_positions.push(pos);
                continue;
            };
            match self.reconstruct_grafted_node(grafted_pos) {
                Some(node) => *slot = Some(node),
                None => {
                    missing = Some(pos);
                    break;
                }
            }
        }

        // A pruned ops position below a missing grafted node is the lower one, so read ops first.
        let ops_nodes = if ops_positions.is_empty() {
            Vec::new()
        } else {
            self.ops_tree.get_nodes(&ops_positions).await?
        };
        if let Some(pos) = missing {
            return Err(merkle::Error::ElementPruned(pos));
        }
        let mut ops_nodes = ops_nodes.into_iter();
        Ok(nodes
            .into_iter()
            .map(|node| node.unwrap_or_else(|| ops_nodes.next().expect("one node per ops read")))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        merkle::{
            PendingChunk,
            conformance::build_test_mmr,
            hasher::{HINTED_PAIRS, HINTED_SLOTS, Hinted},
            mem::Mem,
        },
        mmb, mmr,
        mmr::{
            Location, Position, StandardHasher,
            iterator::{PeakIterator, pos_to_height},
            mem::Mmr,
            verification,
        },
    };
    use commonware_cryptography::{Sha256, sha256};
    use commonware_macros::test_traced;
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner, deterministic};
    use commonware_utils::bitmap::Prunable;

    /// MMR has no pending state, so every supplied chunk should be treated as graftable during
    /// verification. Tests use this sentinel to avoid threading the actual chunk count through
    /// every call site.
    const ALL_CHUNKS_GRAFTABLE: u64 = u64::MAX;

    /// Count chunks of `2^G` leaves in `0..ops_leaves` that have a single covering peak at height G.
    ///
    /// Used as the oracle for `graftable_chunks` property tests.
    fn count_single_peak_chunks<F: Graftable>(ops_leaves: u64, grafting_height: u32) -> u64 {
        let chunk_size = 1u64 << grafting_height;
        let total_complete = ops_leaves / chunk_size;
        if total_complete == 0 {
            return 0;
        }
        let size = F::location_to_position(crate::merkle::Location::<F>::new(ops_leaves));
        let mut count = 0u64;
        for chunk_idx in 0..total_complete {
            // chunk has a single covering peak iff chunk_peaks returns exactly one entry.
            let mut iter = F::chunk_peaks(size, chunk_idx, grafting_height);
            let _first = iter.next();
            if iter.next().is_none() {
                count += 1;
            }
        }
        count
    }

    fn graftable_chunks_matches_oracle<F: Graftable>() {
        for grafting_height in 0u32..=8 {
            let chunk_size = 1u64 << grafting_height;
            let n_max = (chunk_size * 80).min(2000);
            for ops_leaves in 0u64..=n_max {
                let graftable = graftable_chunks::<F>(ops_leaves, grafting_height);
                let oracle = count_single_peak_chunks::<F>(ops_leaves, grafting_height);
                assert_eq!(
                    graftable, oracle,
                    "mismatch: family graftable={graftable}, oracle={oracle}, ops_leaves={ops_leaves}, G={grafting_height}"
                );

                let complete = ops_leaves / chunk_size;
                assert!(
                    graftable <= complete,
                    "graftable {graftable} exceeded complete {complete} (ops_leaves={ops_leaves}, G={grafting_height})"
                );
                assert!(
                    complete - graftable <= 1,
                    "complete-graftable gap > 1: complete={complete}, graftable={graftable}, ops_leaves={ops_leaves}, G={grafting_height}"
                );
            }
        }
    }

    #[test]
    fn test_graftable_chunks_mmr_matches_chunk_peaks() {
        graftable_chunks_matches_oracle::<mmr::Family>();
    }

    #[test]
    fn test_graftable_chunks_mmb_matches_chunk_peaks() {
        graftable_chunks_matches_oracle::<mmb::Family>();
    }

    /// MMR has no pending state: graftable_chunks always equals complete_chunks.
    #[test]
    fn test_graftable_chunks_mmr_no_pending() {
        for grafting_height in 1u32..=8 {
            let chunk_size = 1u64 << grafting_height;
            let n_max = (chunk_size * 80).min(2000);
            for ops_leaves in 0u64..=n_max {
                let graftable = graftable_chunks::<mmr::Family>(ops_leaves, grafting_height);
                let complete = ops_leaves / chunk_size;
                assert_eq!(
                    graftable, complete,
                    "MMR has unexpected pending state: ops_leaves={ops_leaves}, G={grafting_height}, graftable={graftable}, complete={complete}"
                );
            }
        }
    }

    /// Sanity check: the MMB pending window has width `2^(G-1) - 1` per chunk, strictly less than
    /// `2^G`, so at most one chunk is pending at any moment.
    #[test]
    fn test_graftable_chunks_mmb_at_most_one_pending() {
        for grafting_height in 1u32..=8 {
            let chunk_size = 1u64 << grafting_height;
            let n_max = (chunk_size * 80).min(2000);
            for ops_leaves in 0u64..=n_max {
                let graftable = graftable_chunks::<mmb::Family>(ops_leaves, grafting_height);
                let complete = ops_leaves / chunk_size;
                let pending = complete.saturating_sub(graftable);
                assert!(
                    pending <= 1,
                    "MMB has {pending} pending chunks (ops_leaves={ops_leaves}, G={grafting_height}); should be <= 1"
                );
            }
        }
    }

    /// When `graftable_chunks: 0` is passed to a `Verifier`, every chunk index is treated as
    /// pending, so `node_digest` at height G returns the raw ops subtree root, never the
    /// chunk-combined digest. This is the boundary case for the graftable/pending check.
    #[test]
    fn test_verifier_graftable_chunks_zero_skips_chunk_combine() {
        const GH: u32 = 1;
        let chunk: [u8; 1] = [0xAB];
        let left = Sha256::fill(0x01);
        let right = Sha256::fill(0x02);

        // Position at h=G with chunk_idx 0; with graftable_chunks=0 the verifier must NOT
        // combine the chunk (chunk_idx >= graftable_chunks).
        let pos_at_g = mmr::Family::subtree_root_position(Location::new(0), GH);

        let standard = qmdb::hasher::<Sha256>();
        let expected_no_combine = <StandardHasher<Sha256> as HasherTrait<mmr::Family>>::node_digest(
            &standard, pos_at_g, &left, &right,
        );

        let v = Verifier::<mmr::Family, Sha256>::new(GH, 0, vec![&chunk], 0);
        let got = <Verifier<'_, mmr::Family, Sha256> as HasherTrait<mmr::Family>>::node_digest(
            &v, pos_at_g, &left, &right,
        );
        assert_eq!(
            got, expected_no_combine,
            "graftable_chunks=0 must skip chunk combination at the grafting height"
        );

        // Sanity: with graftable_chunks=1 the chunk IS combined, so the digest differs.
        let v_graftable = Verifier::<mmr::Family, Sha256>::new(GH, 0, vec![&chunk], 1);
        let got_graftable =
            <Verifier<'_, mmr::Family, Sha256> as HasherTrait<mmr::Family>>::node_digest(
                &v_graftable,
                pos_at_g,
                &left,
                &right,
            );
        assert_ne!(got, got_graftable);
    }

    type Wide = Hinted<4, 3, 128, 128>;
    type NoLayout = Hinted<4, 3, 128, 0>;

    fn check_grafted_node_batches<F: Graftable, H: Hasher<Digest = sha256::Digest>>(
        count: usize,
        slots: usize,
        pairs: usize,
    ) {
        for grafting_height in [0, 3, 6] {
            let inner = qmdb::hasher::<H>();
            let grafted = GraftedHasher::<F, _>::new(inner.clone(), grafting_height);
            let expected = HasherTrait::<F>::node_layout(&inner)
                .map(|layout| StridedLayout::new(layout.stride(), layout.width(), layout.width()));
            assert_eq!(grafted.node_layout(), expected);

            // Start from aligned leaf locations in each coordinate space.
            let (nodes, expected): (Vec<_>, Vec<_>) = (0..count)
                .map(|i| {
                    let h = 1 + (i % 3) as u32;
                    let first = (i as u64 + 1) << h;
                    let pos = F::subtree_root_position(merkle::Location::new(first), h);
                    let ops_pos = F::subtree_root_position(
                        merkle::Location::new(first << grafting_height),
                        h + grafting_height,
                    );
                    let left = Sha256::fill(i as u8);
                    let right = Sha256::fill(!(i as u8));
                    let expected = inner.node_digest(ops_pos, &left, &right);
                    assert_eq!(grafted.node_digest(pos, &left, &right), expected);
                    ((pos, left, right), expected)
                })
                .unzip();
            let pair = [&nodes[0], &nodes[1]].map(|(pos, left, right)| (*pos, left, right));
            assert_eq!(grafted.node_digest_pair(pair), (expected[0], expected[1]));

            // Count the inner hasher's wide and paired calls as well as checking their outputs.
            HINTED_SLOTS.with(|n| n.set(0));
            HINTED_PAIRS.with(|n| n.set(0));
            let mut out = vec![sha256::Digest::EMPTY; count];
            grafted.node_digest_many(&nodes, &mut out);
            assert_eq!(out, expected);
            assert_eq!(HINTED_SLOTS.with(core::cell::Cell::get), slots);
            assert_eq!(HINTED_PAIRS.with(core::cell::Cell::get), pairs);
        }
    }

    #[test]
    fn test_grafted_node_batches() {
        check_grafted_node_batches::<mmr::Family, Wide>(42, 40, 1);
        check_grafted_node_batches::<mmb::Family, Wide>(41, 40, 0);
        check_grafted_node_batches::<mmb::Family, NoLayout>(41, 0, 20);
        check_grafted_node_batches::<mmr::Family, Hinted<40, 3, 128, 128>>(43, 43, 0);
    }

    fn check_grafted_leaf_batches<const N: usize>() {
        // Discontiguous chunk indices and a last-byte bit distinguish slots and zero chunks.
        let inputs = (0..97)
            .map(|i| {
                let mut chunk = [0; N];
                if i % 3 != 0 {
                    chunk[N - 1] = i as u8;
                }
                (11 + 2 * i, Sha256::fill(i as u8), chunk)
            })
            .collect::<Vec<_>>();
        let expected = inputs
            .iter()
            .map(|&(idx, root, chunk)| {
                let digest = if chunk == [0; N] {
                    root
                } else {
                    Sha256::hash(&[&chunk, root.as_ref()])
                };
                (idx, digest)
            })
            .collect::<Vec<_>>();

        // The first three active chunks cannot pay for a four-slot buffer.
        // A warm buffer can also serve three active chunks at the end.
        //
        //   inputs   active   slots   pairs   singles
        //        5        3       0       1         1
        //       14        9       8       0         1
        //       16       10       8       1         0
        //       17       11      11       0         0
        for (n, slots, pairs) in [(5, 0, 1), (14, 8, 0), (16, 8, 1), (17, 11, 0)] {
            HINTED_SLOTS.with(|s| s.set(0));
            HINTED_PAIRS.with(|s| s.set(0));
            assert_eq!(
                grafted_leaf_digests::<Wide, _, N>(&Sequential, inputs[..n].to_vec()),
                expected[..n]
            );
            assert_eq!(HINTED_SLOTS.with(core::cell::Cell::get), slots);
            assert_eq!(HINTED_PAIRS.with(core::cell::Cell::get), pairs);
        }

        // A hasher without a layout must still receive pairs of active chunks.
        HINTED_PAIRS.with(|s| s.set(0));
        assert_eq!(
            grafted_leaf_digests::<NoLayout, _, N>(&Sequential, inputs[..17].to_vec()),
            expected[..17]
        );
        assert_eq!(HINTED_PAIRS.with(core::cell::Cell::get), 5);

        // Check the order across groups and a partial final array on every schedule.
        commonware_parallel::mocks::explore(|strategy| {
            assert_eq!(
                grafted_leaf_digests::<Wide, _, N>(strategy, inputs.clone()),
                expected
            );
            assert_eq!(
                grafted_leaf_digests::<NoLayout, _, N>(strategy, inputs.clone()),
                expected
            );
        });
    }

    #[test]
    fn test_grafted_leaf_batches() {
        check_grafted_leaf_batches::<32>();
        check_grafted_leaf_batches::<64>();
    }

    async fn check_grafted_rebuild<F: Graftable, const N: usize>(pending: bool) {
        const CHUNKS: usize = 17;
        let ops_hasher = qmdb::hasher::<Sha256>();
        let mut ops = Mem::<F, _>::new();
        let bitmap_chunks: Vec<_> = (0..CHUNKS)
            .map(|i| if i % 3 == 0 { [0; N] } else { [i as u8; N] })
            .collect();
        let mut bitmap = Prunable::new();
        for chunk in &bitmap_chunks {
            bitmap.push_chunk(chunk);
        }
        let digests = (0..CHUNKS * N * 8).map(|i| Sha256::hash(&[&i.to_be_bytes()]));
        let batch = ops
            .new_batch()
            .add_leaf_digests(digests)
            .merkleize(&ops, &ops_hasher);
        ops.apply_batch(&batch).unwrap();

        // Rebuild from the complete bitmap. At this MMB size the last chunk is pending.
        let floor = merkle::Location::new(0);
        let ops_root = ops.root(&ops_hasher, 0).unwrap();
        HINTED_SLOTS.with(|slots| slots.set(0));
        let (grafted, _, witness) = super::super::db::rebuild_grafted_tree::<F, Wide, _, N>(
            &bitmap,
            Vec::new(),
            &ops,
            floor,
            &Sequential,
        )
        .await
        .unwrap();
        let graftable = CHUNKS - usize::from(pending);
        let active = bitmap_chunks[..graftable]
            .iter()
            .filter(|chunk| **chunk != [0; N])
            .count();

        // Leaves can account for at most one slot per active chunk.
        assert!(HINTED_SLOTS.with(core::cell::Cell::get) > active);
        HINTED_SLOTS.with(|slots| slots.set(0));
        let (unbatched, _, unbatched_witness) = super::super::db::rebuild_grafted_tree::<
            F,
            NoLayout,
            _,
            N,
        >(
            &bitmap, Vec::new(), &ops, floor, &Sequential
        )
        .await
        .unwrap();
        assert_eq!(HINTED_SLOTS.with(core::cell::Cell::get), 0);
        assert_eq!(witness.grafted_root, unbatched_witness.grafted_root);
        assert_eq!(
            witness.root::<Sha256>(&ops_root),
            unbatched_witness.root::<Sha256>(&ops_root)
        );
        assert_eq!(*grafted.leaves(), graftable as u64);
        let pending_digest = pending.then(|| ops_hasher.digest(&bitmap_chunks[CHUNKS - 1]));
        assert_eq!(
            witness.pending_chunk_digest.as_ref(),
            pending_digest.as_ref()
        );

        // Compare every stored node and check the zero-chunk identity against the ops tree.
        assert_eq!(grafted.size(), unbatched.size());
        for pos in 0..*grafted.size() {
            let pos = merkle::Position::new(pos);
            assert_eq!(grafted.get_node(pos), unbatched.get_node(pos));
        }
        for (idx, chunk) in bitmap_chunks.iter().take(graftable).enumerate() {
            let ops_pos = F::subtree_root_position(
                merkle::Location::new((idx * N * 8) as u64),
                height::<N>(),
            );
            let root = ops.get_node(ops_pos).unwrap();
            let leaf = F::location_to_position(merkle::Location::new(idx as u64));
            let expected = if *chunk == [0; N] {
                root
            } else {
                ops_hasher.hash(&[chunk, &root])
            };
            assert_eq!(grafted.get_node(leaf), Some(expected));
        }
    }

    #[test_traced]
    fn test_grafted_rebuild_batches() {
        deterministic::Runner::default().start(|_| async move {
            check_grafted_rebuild::<mmr::Family, 32>(false).await;
            check_grafted_rebuild::<mmb::Family, 64>(true).await;
        });
    }

    /// Convert an ops-tree position at the grafting height back to its chunk index.
    fn ops_pos_to_chunk_idx(ops_pos: Position, grafting_height: u32) -> u64 {
        let loc = mmr::Family::leftmost_leaf(ops_pos, grafting_height);
        *loc >> grafting_height
    }

    /// Convert a chunk index to the ops position of the subtree root.
    fn chunk_idx_to_ops_pos(chunk_idx: u64, grafting_height: u32) -> Position {
        let first_leaf_loc = Location::new(chunk_idx << grafting_height);
        mmr::Family::subtree_root_position(first_leaf_loc, grafting_height)
    }

    /// Precompute grafted leaf digests and return an MMR-based grafted test tree.
    ///
    /// Each grafted leaf is `hash(chunk || ops_subtree_root)` where `ops_subtree_root` is the ops
    /// tree node at the mapped position.
    fn build_test_grafted_mmr(
        standard: &StandardHasher<Sha256>,
        ops_mmr: &Mmr<sha256::Digest>,
        chunks: &[sha256::Digest],
        grafting_height: u32,
    ) -> Mmr<sha256::Digest> {
        let grafted_hasher =
            GraftedHasher::<mmr::Family, _>::new(standard.clone(), grafting_height);
        let mut grafted_mmr = Mmr::new();
        if !chunks.is_empty() {
            let batch = {
                let mut batch = grafted_mmr.new_batch();
                for (i, chunk) in chunks.iter().enumerate() {
                    let ops_pos = chunk_idx_to_ops_pos(i as u64, grafting_height);
                    let ops_subtree_root = ops_mmr
                        .get_node(ops_pos)
                        .expect("ops tree missing node at mapped position");
                    batch = batch.add_leaf_digest(
                        standard.hash(&[chunk.as_ref(), ops_subtree_root.as_ref()]),
                    );
                }
                batch.merkleize(&grafted_mmr, &grafted_hasher)
            };
            grafted_mmr.apply_batch(&batch).unwrap();
        }
        grafted_mmr
    }

    #[test_traced]
    fn test_chunk_idx_to_ops_pos_roundtrip() {
        for grafting_height in 1..10 {
            for chunk_idx in 0..1000u64 {
                let ops_pos = chunk_idx_to_ops_pos(chunk_idx, grafting_height);
                assert_eq!(
                    pos_to_height(ops_pos),
                    grafting_height,
                    "chunk_idx_to_ops_pos should return a position at the grafting height"
                );
                let back = ops_pos_to_chunk_idx(ops_pos, grafting_height);
                assert_eq!(chunk_idx, back);
            }
        }
    }

    #[test_traced]
    fn test_ops_to_grafted_pos_leaves() {
        // For leaves (grafted height 0), ops_to_grafted_pos should agree with
        // ops_pos_to_chunk_idx -> Position::try_from(Location(chunk_idx)).
        for grafting_height in 1..8 {
            for chunk_idx in 0..200u64 {
                let ops_pos = chunk_idx_to_ops_pos(chunk_idx, grafting_height);
                let grafted_pos = ops_to_grafted_pos(ops_pos, grafting_height);
                let expected = *Position::try_from(Location::new(chunk_idx)).unwrap();
                assert_eq!(
                    grafted_pos, expected,
                    "leaf mismatch: chunk_idx={chunk_idx}, gh={grafting_height}"
                );
            }
        }
    }

    #[test_traced]
    fn test_ops_grafted_roundtrip() {
        // Test roundtrip: ops -> grafted -> ops for positions at various heights.
        for grafting_height in 1..6 {
            // Build grafted leaves first, then walk up to test internal nodes.
            for chunk_idx in 0..100u64 {
                let ops_pos = chunk_idx_to_ops_pos(chunk_idx, grafting_height);
                let grafted_pos = ops_to_grafted_pos(ops_pos, grafting_height);
                let back = grafted_to_ops_pos(grafted_pos, grafting_height);
                assert_eq!(
                    ops_pos, back,
                    "leaf roundtrip failed: chunk={chunk_idx}, gh={grafting_height}"
                );
            }

            // Test internal nodes: parent of adjacent grafted leaves.
            for chunk_idx in (0..100u64).step_by(2) {
                let left_ops = chunk_idx_to_ops_pos(chunk_idx, grafting_height);
                // Parent in ops-space: left + (1 << (grafting_height + 1))
                let parent_ops = Position::new(*left_ops + (1u64 << (grafting_height + 1)));
                if pos_to_height(parent_ops) < grafting_height {
                    continue;
                }
                let grafted_pos = ops_to_grafted_pos(parent_ops, grafting_height);
                let back = grafted_to_ops_pos(grafted_pos, grafting_height);
                assert_eq!(
                    parent_ops, back,
                    "internal roundtrip failed: chunk={chunk_idx}, gh={grafting_height}"
                );
            }
        }
    }

    #[test_traced]
    fn test_ops_to_grafted_pos_known_values() {
        // Grafting height 1: each grafted leaf covers 2 ops leaves.
        // ops_pos=2 (chunk 0) -> grafted leaf 0 -> grafted pos 0
        assert_eq!(ops_to_grafted_pos(Position::new(2), 1), 0);
        // ops_pos=5 (chunk 1) -> grafted leaf 1 -> grafted pos 1
        assert_eq!(ops_to_grafted_pos(Position::new(5), 1), 1);
        // ops_pos=6 (internal, height 2) -> grafted internal at height 1 -> grafted pos 2
        assert_eq!(ops_to_grafted_pos(Position::new(6), 1), 2);
        // ops_pos=9 (chunk 2) -> grafted leaf 2 -> grafted pos 3
        assert_eq!(ops_to_grafted_pos(Position::new(9), 1), 3);
        // ops_pos=12 (chunk 3) -> grafted leaf 3 -> grafted pos 4
        assert_eq!(ops_to_grafted_pos(Position::new(12), 1), 4);
        // ops_pos=13 (internal, height 2) -> grafted internal at height 1 -> grafted pos 5
        assert_eq!(ops_to_grafted_pos(Position::new(13), 1), 5);
        // ops_pos=14 (root, height 3) -> grafted root at height 2 -> grafted pos 6
        assert_eq!(ops_to_grafted_pos(Position::new(14), 1), 6);
    }

    #[test_traced]
    fn test_grafted_leaf_computation() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            const NUM_ELEMENTS: u64 = 200;

            let standard = qmdb::hasher::<Sha256>();
            let mmr = Mmr::new();
            let ops_mmr = build_test_mmr(&standard, mmr, NUM_ELEMENTS);

            // Generate the elements that build_test_mmr uses: sha256(i.to_be_bytes()).
            let elements: Vec<_> = (0..NUM_ELEMENTS)
                .map(|i| standard.digest(&i.to_be_bytes()))
                .collect();

            // Height 0 grafting (1:1 mapping).
            {
                assert_eq!(chunk_idx_to_ops_pos(0, 0), Position::new(0));
                assert_eq!(chunk_idx_to_ops_pos(1, 0), Position::new(1));

                let grafted = build_test_grafted_mmr(&standard, &ops_mmr, &elements, 0);
                let gp = ops_to_grafted_pos(chunk_idx_to_ops_pos(0, 0), 0);
                assert!(grafted.get_node(gp).is_some());
            }

            // Height 1 grafting (each grafted leaf covers 2 ops leaves).
            let ops_mmr = build_test_mmr(&standard, ops_mmr, NUM_ELEMENTS);
            {
                // Confirm chunk_idx_to_ops_pos mappings at height 1.
                assert_eq!(chunk_idx_to_ops_pos(0, 1), Position::new(2));
                assert_eq!(chunk_idx_to_ops_pos(1, 1), Position::new(5));
                assert_eq!(chunk_idx_to_ops_pos(2, 1), Position::new(9));
                assert_eq!(chunk_idx_to_ops_pos(3, 1), Position::new(12));
                assert_eq!(chunk_idx_to_ops_pos(4, 1), Position::new(17));

                let grafted = build_test_grafted_mmr(&standard, &ops_mmr, &elements, 1);
                let gp = ops_to_grafted_pos(chunk_idx_to_ops_pos(0, 1), 1);
                assert!(grafted.get_node(gp).is_some());
            }

            // Height 2 and 3 checks.
            assert_eq!(chunk_idx_to_ops_pos(0, 2), Position::new(6));
            assert_eq!(chunk_idx_to_ops_pos(1, 2), Position::new(13));
            assert_eq!(chunk_idx_to_ops_pos(0, 3), Position::new(14));
        });
    }

    #[test_traced]
    fn test_merkleize_grafted() {
        let standard = qmdb::hasher::<Sha256>();
        let grafting_height = 1u32;

        // Build ops MMR with 4 leaves.
        let mut ops_mmr = Mmr::new();
        let batch = {
            let mut batch = ops_mmr.new_batch();
            for i in 0u8..4 {
                batch = batch.add(&standard, &Sha256::fill(i));
            }
            batch.merkleize(&ops_mmr, &standard)
        };
        ops_mmr.apply_batch(&batch).unwrap();

        let c1 = Sha256::fill(0xF1);
        let c2 = Sha256::fill(0xF2);

        // Build grafted MMR with 2 leaves.
        let grafted_hasher = GraftedHasher::<mmr::Family, _>::new(standard, grafting_height);
        let mut grafted = Mmr::new();
        let pos0 = chunk_idx_to_ops_pos(0, grafting_height);
        let pos1 = chunk_idx_to_ops_pos(1, grafting_height);

        let batch = {
            let leaf_hasher = qmdb::hasher::<Sha256>();
            let sub0 = ops_mmr.get_node(pos0).unwrap();
            let batch = grafted
                .new_batch()
                .add_leaf_digest(leaf_hasher.hash(&[c1.as_ref(), sub0.as_ref()]));

            let sub1 = ops_mmr.get_node(pos1).unwrap();
            batch
                .add_leaf_digest(leaf_hasher.hash(&[c2.as_ref(), sub1.as_ref()]))
                .merkleize(&grafted, &grafted_hasher)
        };
        grafted.apply_batch(&batch).unwrap();

        // With 4 ops leaves and grafting height 1, the grafted tree has 2 leaves and 1 root.
        // All 3 nodes should be retrievable (via grafted-space positions).
        let gp0 = ops_to_grafted_pos(pos0, grafting_height);
        let gp1 = ops_to_grafted_pos(pos1, grafting_height);
        let gp_root = ops_to_grafted_pos(Position::new(6), grafting_height);
        assert!(grafted.get_node(gp0).is_some());
        assert!(grafted.get_node(gp1).is_some());
        assert!(grafted.get_node(gp_root).is_some());
    }

    /// Builds a small grafted structure, then generates and verifies proofs over it.
    #[test_traced]
    fn test_grafted_storage_proofs() {
        let executor = deterministic::Runner::default();
        const GRAFTING_HEIGHT: u32 = 1;
        executor.start(|_| async move {
            let b1 = Sha256::fill(0x01);
            let b2 = Sha256::fill(0x02);
            let b3 = Sha256::fill(0x03);
            let b4 = Sha256::fill(0x04);
            let hasher = qmdb::hasher::<Sha256>();

            // Build an ops MMR with 4 leaves.
            let mut ops_mmr = Mmr::new();
            let batch = {
                let mut batch = ops_mmr.new_batch();
                batch = batch.add(&hasher, &b1);
                batch = batch.add(&hasher, &b2);
                batch = batch.add(&hasher, &b3);
                batch = batch.add(&hasher, &b4);
                batch.merkleize(&ops_mmr, &hasher)
            };

            ops_mmr.apply_batch(&batch).unwrap();

            // Bitmap chunk elements (one per grafted leaf).
            let c1 = Sha256::fill(0xF1);
            let c2 = Sha256::fill(0xF2);

            // With grafting height 1, each grafted leaf covers 2 ops leaves, so 4 ops leaves
            // yield 2 grafted leaves.
            let grafted = build_test_grafted_mmr(&hasher, &ops_mmr, &[c1, c2], GRAFTING_HEIGHT);

            let ops_root = ops_mmr.root(&hasher, 0).unwrap();

            {
                let combined =
                    Storage::<mmr::Family, Sha256, _, _>::new(&grafted, GRAFTING_HEIGHT, &ops_mmr);
                assert_eq!(Readable::size(&combined), ops_mmr.size());

                // Compute the grafted root by iterating ops peaks.
                let grafted_root = {
                    let ops_size = ops_mmr.size();
                    let ops_leaves = Location::try_from(ops_size).unwrap();
                    let mut peaks = Vec::new();
                    for (peak_pos, peak_height) in PeakIterator::new(ops_size) {
                        if peak_height >= GRAFTING_HEIGHT {
                            let gp = ops_to_grafted_pos(peak_pos, GRAFTING_HEIGHT);
                            peaks.push(grafted.get_node(gp).unwrap());
                        } else {
                            peaks.push(Readable::get_node(&combined, peak_pos).unwrap());
                        }
                    }
                    hasher
                        .root(ops_leaves, 0, peaks.iter())
                        .expect("zero inactive peaks is always valid")
                };
                assert_ne!(grafted_root, ops_root);

                // Verify inclusion proofs for each of the 4 ops leaves.
                {
                    let loc = Location::new(0);
                    let proof = verification::range_proof(&hasher, &combined, loc..loc + 1, 0)
                        .await
                        .unwrap();

                    let verifier = Verifier::<mmr::Family, Sha256>::new(
                        GRAFTING_HEIGHT,
                        0,
                        vec![&c1],
                        ALL_CHUNKS_GRAFTABLE,
                    );
                    assert!(proof.verify_element_inclusion(&verifier, loc, &b1, &grafted_root));

                    let loc = Location::new(1);
                    let proof = verification::range_proof(&hasher, &combined, loc..loc + 1, 0)
                        .await
                        .unwrap();
                    assert!(proof.verify_element_inclusion(&verifier, loc, &b2, &grafted_root));

                    let loc = Location::new(2);
                    let proof = verification::range_proof(&hasher, &combined, loc..loc + 1, 0)
                        .await
                        .unwrap();
                    let verifier = Verifier::<mmr::Family, Sha256>::new(
                        GRAFTING_HEIGHT,
                        1,
                        vec![&c2],
                        ALL_CHUNKS_GRAFTABLE,
                    );
                    assert!(proof.verify_element_inclusion(&verifier, loc, &b3, &grafted_root));

                    let loc = Location::new(3);
                    let proof = verification::range_proof(&hasher, &combined, loc..loc + 1, 0)
                        .await
                        .unwrap();
                    assert!(proof.verify_element_inclusion(&verifier, loc, &b4, &grafted_root));
                }

                // Verify that manipulated inputs cause proof verification to fail.
                {
                    let loc = Location::new(3);
                    let proof = verification::range_proof(&hasher, &combined, loc..loc + 1, 0)
                        .await
                        .unwrap();
                    let verifier = Verifier::<mmr::Family, Sha256>::new(
                        GRAFTING_HEIGHT,
                        1,
                        vec![&c2],
                        ALL_CHUNKS_GRAFTABLE,
                    );
                    assert!(proof.verify_element_inclusion(&verifier, loc, &b4, &grafted_root));

                    // Wrong leaf element.
                    assert!(!proof.verify_element_inclusion(&verifier, loc, &b3, &grafted_root));

                    // Wrong root.
                    assert!(!proof.verify_element_inclusion(&verifier, loc, &b4, &ops_root));

                    // Wrong position.
                    assert!(!proof.verify_element_inclusion(
                        &verifier,
                        loc + 1,
                        &b4,
                        &grafted_root,
                    ));

                    // Wrong chunk element in the verifier.
                    let verifier = Verifier::<mmr::Family, Sha256>::new(
                        GRAFTING_HEIGHT,
                        0,
                        vec![&c1],
                        ALL_CHUNKS_GRAFTABLE,
                    );
                    assert!(!proof.verify_element_inclusion(&verifier, loc, &b4, &grafted_root));

                    // Wrong chunk index in the verifier.
                    let verifier = Verifier::<mmr::Family, Sha256>::new(
                        GRAFTING_HEIGHT,
                        2,
                        vec![&c2],
                        ALL_CHUNKS_GRAFTABLE,
                    );
                    assert!(!proof.verify_element_inclusion(&verifier, loc, &b4, &grafted_root));
                }

                // Verify range proofs.
                {
                    let proof = verification::range_proof(
                        &hasher,
                        &combined,
                        Location::new(0)..Location::new(4),
                        0,
                    )
                    .await
                    .unwrap();
                    let range = vec![&b1, &b2, &b3, &b4];
                    let verifier = Verifier::<mmr::Family, Sha256>::new(
                        GRAFTING_HEIGHT,
                        0,
                        vec![&c1, &c2],
                        ALL_CHUNKS_GRAFTABLE,
                    );
                    assert!(proof.verify_range_inclusion(
                        &verifier,
                        Location::new(0),
                        &range,
                        &grafted_root,
                    ));

                    // Fails with incomplete chunk elements.
                    let verifier = Verifier::<mmr::Family, Sha256>::new(
                        GRAFTING_HEIGHT,
                        0,
                        vec![&c1],
                        ALL_CHUNKS_GRAFTABLE,
                    );
                    assert!(!proof.verify_range_inclusion(
                        &verifier,
                        Location::new(0),
                        &range,
                        &grafted_root,
                    ));
                }
            }

            // Add a 5th ops leaf that has no corresponding grafted leaf (it falls below
            // the grafting height boundary since there's no complete chunk for it yet).
            let b5 = Sha256::fill(0x05);
            let batch = {
                let mut batch = ops_mmr.new_batch();
                batch = batch.add(&hasher, &b5);
                batch.merkleize(&ops_mmr, &hasher)
            };

            ops_mmr.apply_batch(&batch).unwrap();

            let combined =
                Storage::<mmr::Family, Sha256, _, _>::new(&grafted, GRAFTING_HEIGHT, &ops_mmr);
            assert_eq!(Readable::size(&combined), ops_mmr.size());

            // Compute the grafted root.
            let grafted_root = {
                let ops_size = ops_mmr.size();
                let ops_leaves = Location::try_from(ops_size).unwrap();
                let mut peaks = Vec::new();
                for (peak_pos, peak_height) in PeakIterator::new(ops_size) {
                    if peak_height >= GRAFTING_HEIGHT {
                        let gp = ops_to_grafted_pos(peak_pos, GRAFTING_HEIGHT);
                        peaks.push(grafted.get_node(gp).unwrap());
                    } else {
                        peaks.push(Readable::get_node(&combined, peak_pos).unwrap());
                    }
                }
                hasher
                    .root(ops_leaves, 0, peaks.iter())
                    .expect("zero inactive peaks is always valid")
            };

            // Verify inclusion proofs still work for both covered and uncovered ops leaves.
            let loc = Location::new(0);
            let proof = merkle::verification::range_proof(&hasher, &combined, loc..loc + 1, 0)
                .await
                .unwrap();

            let verifier = Verifier::<mmr::Family, Sha256>::new(
                GRAFTING_HEIGHT,
                0,
                vec![&c1],
                ALL_CHUNKS_GRAFTABLE,
            );
            assert!(proof.verify_element_inclusion(&verifier, loc, &b1, &grafted_root));

            let verifier = Verifier::<mmr::Family, Sha256>::new(
                GRAFTING_HEIGHT,
                0,
                vec![],
                ALL_CHUNKS_GRAFTABLE,
            );
            let loc = Location::new(4);
            let proof = merkle::verification::range_proof(&hasher, &combined, loc..loc + 1, 0)
                .await
                .unwrap();
            assert!(proof.verify_element_inclusion(&verifier, loc, &b5, &grafted_root));
        });
    }

    /// The combined storage's `get_nodes` must agree with `get_node` on every available
    /// position and name the lowest position `get_node` reports as absent. With memory-backed
    /// inputs, synchronous reads must agree with asynchronous reads too.
    async fn assert_get_nodes_matches_get_node<S>(combined: &S)
    where
        S: StorageTrait<mmr::Family, Digest = sha256::Digest>
            + Readable<Family = mmr::Family, Digest = sha256::Digest>,
    {
        let size = StorageTrait::size(combined);
        assert_eq!(Readable::size(combined), size);
        let all: Vec<Position> = (0..*size).map(Position::new).collect();
        let mut available = Vec::new();
        let mut first_absent = None;
        for &pos in &all {
            let node = StorageTrait::get_node(combined, pos).await.unwrap();
            assert_eq!(Readable::get_node(combined, pos), node, "position {pos}");
            match node {
                Some(node) => available.push((pos, node)),
                None => {
                    if first_absent.is_none() {
                        first_absent = Some(pos);
                    }
                }
            }
        }

        match (combined.get_nodes(&all).await, first_absent) {
            (Ok(nodes), None) => assert_eq!(nodes.len(), all.len()),
            (Err(merkle::Error::ElementPruned(pos)), Some(expected)) => assert_eq!(pos, expected),
            (other, expected) => panic!("expected first absent {expected:?}, got {other:?}"),
        }

        // Every available position, then a sparse subset (slot correspondence), then empty.
        let positions: Vec<_> = available.iter().map(|&(pos, _)| pos).collect();
        let batched = combined.get_nodes(&positions).await.unwrap();
        assert_eq!(batched.len(), available.len());
        for (slot, &(pos, node)) in available.iter().enumerate() {
            assert_eq!(batched[slot], node, "position {pos}");
        }
        let sparse: Vec<_> = positions.iter().copied().step_by(3).collect();
        let batched = combined.get_nodes(&sparse).await.unwrap();
        for (slot, &pos) in sparse.iter().enumerate() {
            let single = StorageTrait::get_node(combined, pos)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(batched[slot], single, "position {pos}");
        }
        assert!(combined.get_nodes(&[]).await.unwrap().is_empty());
    }

    #[test_traced]
    fn test_grafted_storage_get_nodes_matches_get_node() {
        const GRAFTING_HEIGHT: u32 = 1;
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let hasher = qmdb::hasher::<Sha256>();
            let mut ops_mmr = Mmr::new();
            let batch = {
                let mut batch = ops_mmr.new_batch();
                for i in 0u8..16 {
                    batch = batch.add(&hasher, &Sha256::fill(i));
                }
                batch.merkleize(&ops_mmr, &hasher)
            };
            ops_mmr.apply_batch(&batch).unwrap();
            let chunks: Vec<_> = (0xF0u8..0xF8).map(Sha256::fill).collect();
            let mut grafted = build_test_grafted_mmr(&hasher, &ops_mmr, &chunks, GRAFTING_HEIGHT);

            // Fully retained, then pruned on each side: a pruned grafted leaf is absent at the
            // grafting height and a pruned ops leaf is absent below it.
            let combined =
                Storage::<mmr::Family, Sha256, _, _>::new(&grafted, GRAFTING_HEIGHT, &ops_mmr);
            assert_get_nodes_matches_get_node(&combined).await;

            grafted.prune(Location::new(4)).unwrap();
            let combined =
                Storage::<mmr::Family, Sha256, _, _>::new(&grafted, GRAFTING_HEIGHT, &ops_mmr);
            assert_get_nodes_matches_get_node(&combined).await;

            ops_mmr.prune(Location::new(2)).unwrap();
            let combined =
                Storage::<mmr::Family, Sha256, _, _>::new(&grafted, GRAFTING_HEIGHT, &ops_mmr);
            assert_get_nodes_matches_get_node(&combined).await;
        });
    }

    #[test_traced]
    fn test_grafted_mmr_basic() {
        let grafting_height = 1u32;
        let standard = qmdb::hasher::<Sha256>();

        // Build a grafted MMR with 2 leaves.
        let d0 = Sha256::fill(0x01);
        let d1 = Sha256::fill(0x02);
        let grafted_hasher = GraftedHasher::<mmr::Family, _>::new(standard, grafting_height);
        let mut grafted = Mmr::new();
        let batch = grafted
            .new_batch()
            .add_leaf_digest(d0)
            .add_leaf_digest(d1)
            .merkleize(&grafted, &grafted_hasher);
        grafted.apply_batch(&batch).unwrap();

        // Check that grafted leaves are retrievable via grafted-space positions.
        let ops_pos_0 = chunk_idx_to_ops_pos(0, grafting_height);
        let ops_pos_1 = chunk_idx_to_ops_pos(1, grafting_height);
        let gp0 = ops_to_grafted_pos(ops_pos_0, grafting_height);
        let gp1 = ops_to_grafted_pos(ops_pos_1, grafting_height);
        assert_eq!(grafted.get_node(gp0), Some(d0));
        assert_eq!(grafted.get_node(gp1), Some(d1));

        // Internal node (grafted root) should also exist.
        let gp_root = ops_to_grafted_pos(Position::new(6), grafting_height);
        assert!(grafted.get_node(gp_root).is_some());

        // Non-existent position returns None.
        let gp_far = ops_to_grafted_pos(chunk_idx_to_ops_pos(5, grafting_height), grafting_height);
        assert_eq!(grafted.get_node(gp_far), None);
    }

    #[test_traced]
    fn test_grafted_mmr_with_pruning() {
        let grafting_height = 1u32;
        let standard = qmdb::hasher::<Sha256>();

        // Simulate pruning 4 chunks. The pruned sub-MMR has 4 grafted leaves,
        // mmr_size(4) = 7, with one peak at grafted position 6.
        let pinned_digest = Sha256::fill(0xAA);
        let grafted_pruning_boundary = Location::new(4);
        assert_eq!(*Position::try_from(grafted_pruning_boundary).unwrap(), 7);

        // Build a grafted MMR from pruned components + one new leaf.
        let d4 = Sha256::fill(0xBB);
        let grafted_hasher = GraftedHasher::<mmr::Family, _>::new(standard, grafting_height);
        let mut grafted =
            Mmr::from_components(Vec::new(), grafted_pruning_boundary, vec![pinned_digest])
                .unwrap();
        let batch = grafted
            .new_batch()
            .add_leaf_digest(d4)
            .merkleize(&grafted, &grafted_hasher);
        grafted.apply_batch(&batch).unwrap();

        // The pinned peak should be at grafted position 6.
        assert_eq!(grafted.get_node(Position::new(6)), Some(pinned_digest));

        // The new leaf at chunk 4 (grafted pos 7) should be retrievable.
        let ops_pos_4 = chunk_idx_to_ops_pos(4, grafting_height);
        let gp4 = ops_to_grafted_pos(ops_pos_4, grafting_height);
        assert_eq!(grafted.get_node(gp4), Some(d4));
    }

    /// For every `(leaf_count, chunk_idx)` with `chunk_idx < graftable_chunks(leaf_count, G)`,
    /// the chunk has exactly one h=G peak in the ops MMB. The pending chunk (at index
    /// `graftable_chunks`, if present) is the only chunk that may have multi-peak structure;
    /// its digest is hashed directly into the canonical root rather than being folded into the
    /// grafted root.
    #[test_traced]
    fn test_graftable_chunks_always_single_peak() {
        type F = mmb::Family;
        let grafting_height = 2u32;
        let mut exercised = 0usize;

        for leaf_count in 1..=200u64 {
            let size = F::location_to_position(mmb::Location::new(leaf_count));
            let complete_chunks = leaf_count / (1u64 << grafting_height);
            let graftable_chunks =
                graftable_chunks::<F>(leaf_count, grafting_height).min(complete_chunks);
            for chunk_idx in 0..graftable_chunks {
                let count = F::chunk_peaks(size, chunk_idx, grafting_height).count();
                assert_eq!(
                    count, 1,
                    "graftable chunk {chunk_idx} has {count} peaks (leaf_count={leaf_count}, graftable={graftable_chunks}, complete={complete_chunks})"
                );
                exercised += 1;
            }
        }
        assert!(exercised > 0);
    }

    /// At every MMB size, the chunk index `complete_chunks - 1` (the most recently completed
    /// chunk) is multi-peak iff it is also the pending chunk, i.e. iff
    /// `graftable_chunks < complete_chunks`. Earlier chunks are always single-peak (graftable) and
    /// never appear in a multi-peak state.
    #[test_traced]
    fn test_only_pending_chunk_can_be_multi_peak() {
        type F = mmb::Family;
        let grafting_height = 2u32;
        let mut exercised_pending = 0usize;

        for leaf_count in 1..=200u64 {
            let size = F::location_to_position(mmb::Location::new(leaf_count));
            let complete_chunks = leaf_count / (1u64 << grafting_height);
            let graftable_chunks =
                graftable_chunks::<F>(leaf_count, grafting_height).min(complete_chunks);
            for chunk_idx in 0..complete_chunks {
                let count = F::chunk_peaks(size, chunk_idx, grafting_height).count();
                if chunk_idx < graftable_chunks {
                    assert_eq!(
                        count, 1,
                        "graftable chunk {chunk_idx} has {count} peaks (leaf_count={leaf_count})"
                    );
                } else {
                    // chunk_idx is the pending chunk; multi-peak is allowed (and expected
                    // when this branch is taken, since graftable < complete).
                    assert!(
                        count >= 1,
                        "pending chunk {chunk_idx} has {count} peaks (leaf_count={leaf_count})"
                    );
                    if count > 1 {
                        exercised_pending += 1;
                    }
                }
            }
        }

        assert!(
            exercised_pending > 0,
            "expected to exercise at least one multi-peak pending chunk"
        );
    }
}
