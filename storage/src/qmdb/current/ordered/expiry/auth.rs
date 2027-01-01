//! The operation frontier, activity bits, and Current's grafted MMB.

use super::{Error, MAX_VALUE, Operation, Policy, roots::Roots};
use crate::{
    merkle::{Family as _, Readable},
    mmb::{Family, Location, MerkleizedBatch, Position, mem::Mmb},
    qmdb::{
        self,
        current::{
            batch::{BitmapView, ChunkOverlay, Layered},
            db::compute_ops_root_witness,
            grafting,
        },
    },
};
use commonware_cryptography::{Sha256, sha256::Digest};
use commonware_parallel::Sequential;
use commonware_utils::bitmap::{Prunable, Readable as _};
use std::{collections::VecDeque, sync::Arc};

type TreeBatch = Arc<MerkleizedBatch<Digest, Sequential>>;

// A view in chunk coordinates that exposes only raw operations digests.
// Before the activation cut all bits are clear, so the pinned grafts there
// are also raw operations digests. Later leaves come from the snapshot.
struct RawChunks<'a> {
    prefix: &'a Mmb<Digest>,
    roots: &'a Roots,
}

impl Readable for RawChunks<'_> {
    type Family = Family;
    type Digest = Digest;

    fn size(&self) -> Position {
        Family::location_to_position(Location::new(self.roots.end()))
    }

    fn get_node(&self, pos: Position) -> Option<Digest> {
        if pos < self.prefix.size() {
            return self.prefix.get_node(pos);
        }
        self.roots.get(*Family::position_to_location(pos)?).copied()
    }
}

pub(super) struct Summary<const N: usize> {
    pub bits: Prunable<N>,
    pub roots: Roots,
    pub grafted_pins: Vec<Digest>,
    pub frontier: Mmb<Digest>,
    // MMB can split the last chunk into multiple peaks at a pruning
    // boundary. Keep the pins from the original hashes until that boundary
    // is retired, so advancing the log never rehashes expired operations.
    pins: VecDeque<Vec<Digest>>,
    grafted: Mmb<Digest>,
}

pub(super) struct Changes<const N: usize> {
    pub ops: TreeBatch,
    pub root: Digest,
    overlay: Arc<ChunkOverlay<N>>,
    roots: Vec<Digest>,
    grafted: TreeBatch,
}

fn canonical<const N: usize>(
    bits: &impl commonware_utils::bitmap::Readable<N>,
    ops: &impl Readable<Family = Family, Digest = Digest>,
    grafts: &impl Readable<Family = Family, Digest = Digest>,
    floor: Location,
    ops_root: Digest,
) -> Result<Digest, Error> {
    let storage = grafting::Storage::<_, Sha256, _, _>::new(grafts, grafting::height::<N>(), ops);
    let witness = compute_ops_root_witness::<_, Sha256, _, _, N>(
        bits,
        &storage,
        Location::new(bits.len()),
        floor,
    )?;
    Ok(witness.root::<Sha256>(&ops_root))
}

fn graft<const N: usize>(
    tree: &Mmb<Digest>,
    inputs: Vec<(usize, Digest, [u8; N])>,
) -> Result<TreeBatch, Error> {
    let mut batch = tree.new_batch();
    for (idx, digest) in grafting::grafted_leaf_digests::<Sha256, _, N>(&Sequential, inputs) {
        let loc = Location::new(idx as u64);
        batch = if loc < tree.leaves() {
            batch.update_leaf_digest(loc, digest)?
        } else {
            batch.add_leaf_digest(digest)
        };
    }
    Ok(batch.merkleize(
        tree,
        &grafting::hasher::<Family, Sha256>(grafting::height::<N>()),
    ))
}

impl<const N: usize> Summary<N> {
    pub const WIDTH: u64 = {
        assert!(N.is_power_of_two(), "bitmap width must be a power of two");
        Prunable::<N>::CHUNK_SIZE_BITS
    };

    pub fn prepare(
        &self,
        items: &[Operation],
        clears: &[u64],
        floor: Location,
    ) -> Result<Changes<N>, Error> {
        let hasher = qmdb::hasher::<Sha256>();
        let start = self.bits.len();
        let end = start.checked_add(items.len() as u64).ok_or(Error::Size)?;
        if end > *Family::MAX_LEAVES || usize::try_from(end.div_ceil(Self::WIDTH)).is_err() {
            return Err(Error::Size);
        }
        let ops = self
            .frontier
            .new_batch()
            .add_many(&hasher, items)
            .merkleize(&self.frontier, &hasher);
        let mut overlay = ChunkOverlay::new(&self.bits, end, clears.len() + 1);
        for &loc in clears {
            overlay.clear_bit(&self.bits, loc);
        }
        for (loc, op) in (start..).zip(items) {
            if !matches!(op, Operation::Delete(_)) {
                overlay.set_bit(&self.bits, loc);
            }
        }
        for idx in self.bits.complete_chunks()..overlay.complete_chunks() {
            overlay.chunk_mut(&self.bits, idx);
        }
        let overlay = Arc::new(overlay);
        let bits = BitmapView::over(vec![Arc::clone(&overlay)], &self.bits);
        let height = grafting::height::<N>();
        let mut inputs = Vec::new();
        for (&idx, &chunk) in &overlay.chunks {
            if let Some(&root) = self.roots.get(idx as u64) {
                inputs.push((idx, root, chunk));
            }
        }
        // MMB can finish a subtree a few blocks after its last bit was written.
        let mut roots = Vec::new();
        for idx in self.roots.end()..grafting::graftable_chunks::<Family>(end, height) {
            let pos = Family::subtree_root_position(Location::new(idx * Self::WIDTH), height);
            let root = ops.get_node(pos).ok_or(Error::Snapshot)?;
            inputs.push((idx as usize, root, bits.get_chunk(idx as usize)));
            roots.push(root);
        }
        let grafted = graft(&self.grafted, inputs)?;
        let ops_root = ops.root(&hasher, Family::inactive_peaks(ops.leaves(), floor))?;
        let root = canonical(
            &bits,
            &Layered {
                batch: &ops,
                base: &self.frontier,
            },
            &Layered {
                batch: &grafted,
                base: &self.grafted,
            },
            floor,
            ops_root,
        )?;
        Ok(Changes {
            ops,
            root,
            overlay,
            roots,
            grafted,
        })
    }

    /// Only the current log start's pins travel with a snapshot. Subsequent
    /// boundaries are reconstructed from the retained operations on replay.
    pub fn pinned_nodes(&self) -> &[Digest] {
        self.pins.front().expect("pins at the log start")
    }

    pub fn prune(&mut self, chunks: usize) {
        self.pins.drain(..chunks);
    }

    fn append_ops(
        frontier: &mut Mmb<Digest>,
        pins: &mut VecDeque<Vec<Digest>>,
        ops: &TreeBatch,
        roots: &mut Roots,
    ) -> Result<(), Error> {
        roots.capture(*frontier.leaves(), ops)?;
        let first = *frontier.leaves() / Self::WIDTH + 1;
        for i in first..=*ops.leaves() / Self::WIDTH {
            pins.push_back(ops.pinned_nodes_at(frontier, Location::new(i * Self::WIDTH))?);
        }
        frontier.apply_batch(ops)?;
        frontier.prune_all();
        frontier.shrink_if_sparse();
        Ok(())
    }

    pub fn apply(&mut self, changes: Changes<N>) {
        // The parent header was checked before mutation.
        Self::append_ops(
            &mut self.frontier,
            &mut self.pins,
            &changes.ops,
            &mut self.roots,
        )
        .expect("matching operation frontier");
        self.grafted
            .apply_batch(&changes.grafted)
            .expect("matching grafted parent");
        self.roots.chunks.extend(changes.roots);
        self.bits.extend_to(changes.overlay.len);
        for (&idx, chunk) in &changes.overlay.chunks {
            self.bits.set_chunk_by_index(idx, chunk);
        }
    }

    /// Bind the supplied chunk roots to the operations frontier, replay the
    /// suffix and rebuild the grafts before checking the canonical root.
    pub fn rebuild(
        bits: Prunable<N>,
        roots: Vec<Digest>,
        pinned_nodes: Vec<Digest>,
        grafted_pins: Vec<Digest>,
        log: &VecDeque<Operation>,
        floor: Location,
        policy: Policy,
    ) -> Result<(Self, Digest), Error> {
        let size = bits.len();
        let start = size.checked_sub(log.len() as u64).ok_or(Error::Snapshot)?;
        let height = grafting::height::<N>();
        if size == 0
            || size > *Family::MAX_LEAVES
            || *floor >= size
            || !start.is_multiple_of(Self::WIDTH)
            || start / Self::WIDTH > grafting::graftable_chunks::<Family>(size, height)
        {
            return Err(Error::Snapshot);
        }
        let hasher = qmdb::hasher::<Sha256>();
        let base = bits.pruned_chunks() as u64;
        let mut roots = Roots::restore(policy, base..start / Self::WIDTH, roots)?;
        let mut frontier = Mmb::from_components(Vec::new(), Location::new(start), pinned_nodes)?;
        let mut grafted =
            Mmb::from_components(Vec::new(), Location::new(base), grafted_pins.clone())?;
        // An empty bitmap grafts to the supplied root verbatim. Checking the
        // grafts alone would let a peer substitute a grafted leaf for the raw
        // root and clear the whole chunk. Reconstruct every settled peak from
        // raw digests. Smaller peaks form the pending chunk during replay.
        if grafting::graftable_chunks::<Family>(start, height) > base {
            let chunks = RawChunks {
                prefix: &grafted,
                roots: &roots,
            };
            let raw = grafting::Storage::<_, Sha256, _, _>::new(&chunks, height, &frontier);
            for ((pos, h), pin) in frontier.peak_iterator().zip(frontier.peaks()) {
                if h >= height && raw.get_node(pos) != Some(pin) {
                    return Err(Error::Snapshot);
                }
            }
        }
        let mut pins = VecDeque::from([frontier.peaks().collect()]);
        let (a, b) = log.as_slices();
        for page in a.chunks(4096).chain(b.chunks(4096)) {
            for op in page {
                match op {
                    Operation::Update(record) if record.value.len() > MAX_VALUE => {
                        return Err(Error::Value);
                    }
                    Operation::Commit(Some(metadata), _) if metadata.len() > MAX_VALUE => {
                        return Err(Error::Value);
                    }
                    _ => {}
                }
            }
            let ops = frontier
                .new_batch()
                .add_many(&hasher, page)
                .merkleize(&frontier, &hasher);
            let before = grafting::graftable_chunks::<Family>(*frontier.leaves(), height);
            let after = grafting::graftable_chunks::<Family>(*ops.leaves(), height);
            for idx in before.max(base)..after {
                let pos = Family::subtree_root_position(Location::new(idx * Self::WIDTH), height);
                let root = ops.get_node(pos).ok_or(Error::Snapshot)?;
                // A root omitted from the log can still be pending at the
                // cut. Its delayed merge must agree with the supplied root.
                if let Some(expected) = roots.get(idx) {
                    if root != *expected {
                        return Err(Error::Snapshot);
                    }
                } else {
                    roots.chunks.push(root);
                }
            }
            Self::append_ops(&mut frontier, &mut pins, &ops, &mut roots)?;
        }
        let ops_root = frontier.root(&hasher, Family::inactive_peaks(frontier.leaves(), floor))?;
        // Bound temporary chunk staging independently of the length of history.
        for (page, group) in roots.chunks.chunks(1024).enumerate() {
            let inputs = (bits.pruned_chunks() + page * 1024..)
                .zip(group)
                .map(|(i, &root)| (i, root, *bits.get_chunk(i)))
                .collect();
            let page = graft(&grafted, inputs)?;
            grafted.apply_batch(&page)?;
        }
        let root = canonical(&bits, &frontier, &grafted, floor, ops_root)?;
        Ok((
            Self {
                bits,
                roots,
                frontier,
                grafted_pins,
                pins,
                grafted,
            },
            root,
        ))
    }
}
