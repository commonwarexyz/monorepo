//! The Merkle digests of an authenticated journal, held in memory or rebuilt from its operations.
//!
//! Digests live in two places:
//!
//! - `mem` holds no nodes, only pinned digests. It pins the peaks at its size, peaks at earlier
//!   sizes until [Tree::flush], and the digests pinned at the tree's boundary.
//! - `resident` holds every node at or above the resident height, at or past the boundary.
//!
//! A lower node is rebuilt ("filled") when read, from its region. A region is an aligned run of
//! `2^resident_height` leaves and the nodes above them up to the resident height.
//!
//! A node is born once the tree contains it. In an MMB some parents are born a few leaves after
//! their last leaf. A node's ordinal is its index among the nodes of its height.
//!
//! A filled digest is never served unchecked. Every region has a node above its rebuilt digests
//! that is resident or pinned, and a fill recomputes that node and compares it.

use super::{Config, metrics::Metrics};
use crate::{
    journal::{
        Error as JournalError,
        contiguous::{Batch, Contiguous},
    },
    merkle::{
        self, Family, Location, Position, Readable, batch,
        hasher::{Hasher, POSITION_LEN},
        mem::Mem,
    },
};
use commonware_codec::{Encode, EncodeShared};
use commonware_cryptography::{Digest, StridedLayout};
use commonware_parallel::Strategy;
use commonware_runtime::{
    AbortOnDrop, Metrics as RuntimeMetrics, ReadOptions, Spawner, telemetry::metrics::GaugeExt as _,
};
use commonware_utils::{channel::mpsc, radix::Map};
use futures::{Stream, StreamExt as _, TryStreamExt as _, pin_mut, stream};
use std::{
    collections::{BTreeMap, VecDeque},
    num::{NonZeroU64, NonZeroUsize},
    ops::Range,
    sync::Arc,
};

/// Encoded bytes after which a replay batch ends.
const REPLAY_BATCH_BYTES: usize = 8 * 1024 * 1024;

/// Regions filled concurrently by one request.
const CONCURRENT_FILLS: usize = 8;

/// Digests per sealed chunk of a [Level]. With 32-byte digests, 63 entries leave room for the
/// reference counts within 2048 bytes. A clone copies at most 62 tail digests per level.
const CHUNK_LEN: usize = 63;

/// The longest operation encoding whose leaf a [ChunkHasher] hashes together with others of its
/// length. A chunk hasher keeps a group of slots for each length up to this one, so it bounds
/// their memory. Longer operations hash on their own.
const MAX_GROUPED_LEN: usize = 512;

/// Born nodes of one resident height at or past the boundary, in ordinal order.
///
/// Nodes enter at the tail and leave from the front. Clones share sealed chunks
/// and copy only the unsealed tail.
///
/// ```text
/// ordinal:  origin                 first                          end
///             |                      |                             |
///             [ - - - - - ][ - - - - x x ][ x x x x x x ][ x x x ]
/// chunk:           0             1              2           tail
///               dropped       sealed         sealed
/// ```
///
/// Ordinals and chunk indices use `u64` because they keep increasing across prunes.
/// Only the count of resident digests must fit in `usize`.
#[derive(Clone)]
struct Level<D> {
    /// Ordinal of the first node.
    first: u64,
    /// Ordinal of the first digest of chunk 0. A chunk is dropped once `first` passes its last
    /// digest.
    origin: u64,
    /// Full chunks of [CHUNK_LEN] digests. Sealing or trimming copies only shared nodes on the
    /// affected map path.
    sealed: Map<Arc<[D; CHUNK_LEN]>>,
    /// Chunks sealed so far, including dropped ones.
    chunks: u64,
    /// Digests after the last sealed chunk, fewer than [CHUNK_LEN].
    tail: Vec<D>,
}

impl<D: Copy> Level<D> {
    const fn new(first: u64) -> Self {
        Self {
            first,
            origin: first,
            sealed: Map::new(),
            chunks: 0,
            tail: Vec::new(),
        }
    }

    fn get(&self, ordinal: u64) -> Option<D> {
        if ordinal < self.first {
            return None;
        }
        let index = ordinal - self.origin;
        let chunk = index / CHUNK_LEN as u64;
        if chunk < self.chunks {
            return Some(self.sealed.get(chunk)?[(index % CHUNK_LEN as u64) as usize]);
        }
        let index = usize::try_from(index - self.chunks * CHUNK_LEN as u64).ok()?;
        self.tail.get(index).copied()
    }

    /// The number of nodes held.
    const fn len(&self) -> usize {
        (self.end() - self.first) as usize
    }

    /// The number of nodes of this height born so far.
    const fn end(&self) -> u64 {
        self.origin + self.chunks * CHUNK_LEN as u64 + self.tail.len() as u64
    }

    /// The chunk that holds the first node, or the number of sealed chunks if the tail holds it.
    const fn first_chunk(&self) -> u64 {
        (self.first - self.origin) / CHUNK_LEN as u64
    }

    fn push(&mut self, digest: D) {
        self.tail.push(digest);
        if let Ok(chunk) = <[D; CHUNK_LEN]>::try_from(self.tail.as_slice()) {
            self.tail.clear();
            self.sealed.insert(self.chunks, Arc::new(chunk));
            self.chunks += 1;
        }
    }

    /// Drop the first `count` nodes, which must be held.
    fn drop_front(&mut self, count: usize) {
        let dropped = self.first_chunk();
        self.first += count as u64;

        // Unlink whole chunks. Snapshots keep any chunks they still reference.
        let first = self.first_chunk();
        if dropped < first {
            self.sealed.remove_below(first);
        }
    }

    /// Digests this level has room for.
    const fn capacity(&self) -> usize {
        (self.chunks - self.first_chunk()) as usize * CHUNK_LEN + self.tail.capacity()
    }
}

/// Nodes at or above `height`. Nodes of one height are born in ordinal order, including delayed
/// MMB parents.
///
/// Only heights with a node born need a level. With seven leaves and resident
/// height zero, MMR and MMB have the same counts.
///
/// ```text
/// node height     0     1     2      3
/// nodes born      7     3     1      0
/// level          [0]   [1]   [2]   (none)
/// ```
#[derive(Clone)]
struct Resident<D> {
    /// The lowest resident height.
    height: u32,
    /// Level `i` holds height `height + i`. A height past the last level has had no node born.
    levels: Vec<Level<D>>,
}

impl<D: Copy> Resident<D> {
    /// Empty levels for a tree pruned to `boundary`.
    fn new<F: Family>(height: u32, boundary: Position<F>) -> Self {
        // A peak contains a subtree at every lower height, so populated heights form a prefix.
        let levels = born(boundary)[height as usize..]
            .iter()
            .copied()
            .take_while(|&count| count > 0)
            .map(Level::new)
            .collect();
        Self { height, levels }
    }

    /// The node at `pos`, of height `h`.
    fn get<F: Family>(&self, pos: Position<F>, h: u32) -> Option<D> {
        let level = self.levels.get(h.checked_sub(self.height)? as usize)?;
        level.get(*F::leftmost_leaf(pos, h) >> h)
    }

    /// Add the nodes born by size `end`, whose digests `node` returns.
    fn extend<F: Family>(
        &mut self,
        end: Position<F>,
        node: impl Fn(Position<F>) -> Option<D>,
    ) -> Result<(), merkle::Error<F>> {
        self.extend_with(end, |height, ordinal| {
            let pos = F::subtree_root_position(Location::new(ordinal << height), height);
            node(pos).ok_or(merkle::Error::MissingNode(pos))
        })
    }

    /// Like [Self::extend], but `node` returns each digest by its height and ordinal.
    fn extend_with<F: Family>(
        &mut self,
        end: Position<F>,
        mut node: impl FnMut(u32, u64) -> Result<D, merkle::Error<F>>,
    ) -> Result<(), merkle::Error<F>> {
        let born = born(end);
        for (index, &to) in born[self.height as usize..].iter().enumerate() {
            if to == 0 {
                break;
            }
            if index == self.levels.len() {
                self.levels.push(Level::new(0));
            }
            let height = self.height + index as u32;
            let level = &mut self.levels[index];
            for ordinal in level.end()..to {
                level.push(node(height, ordinal)?);
            }
        }
        Ok(())
    }

    /// Drop nodes before `boundary`.
    fn trim<F: Family>(&mut self, boundary: Position<F>) {
        let born = born(boundary);
        for (level, &end) in self.levels.iter_mut().zip(&born[self.height as usize..]) {
            let stale = end.saturating_sub(level.first).min(level.len() as u64);
            level.drop_front(stale as usize);
        }
    }

    /// Digests the levels have room for.
    fn capacity(&self) -> usize {
        self.levels.iter().map(Level::capacity).sum()
    }
}

/// The number of nodes of each height born by `size`. Counting from the peaks, rather than from
/// the leaf count, leaves out MMB parents not yet born, whose positions can lie past the supported
/// range.
fn born<F: Family>(size: Position<F>) -> [u64; u64::BITS as usize] {
    let mut born = [0; u64::BITS as usize];
    for (_, peak) in F::peaks(size) {
        for h in 0..=peak {
            born[h as usize] += 1 << (peak - h);
        }
    }
    born
}

/// Digests of one aligned region of leaves, in height-major slots. Leaves come first, then
/// height-one nodes, and so on up to the region root. A slot is empty until rebuilt.
type Region<D> = Box<[Option<D>]>;

/// The layout of the regions below the resident height.
#[derive(Clone)]
struct Regions {
    /// The resident height, so each region spans `2^height` leaves.
    height: u32,
}

impl Regions {
    const fn width(&self) -> u64 {
        1 << self.height
    }

    fn empty<D: Digest>(&self) -> Region<D> {
        vec![None; (2usize << self.height) - 1].into_boxed_slice()
    }

    /// The first slot of height `h`.
    const fn row(&self, h: u32) -> usize {
        let width = 2 * self.width();
        (width - (width >> h)) as usize
    }

    /// The region and slot of `pos`, whose height `h` is below the resident height.
    fn locate<F: Family>(&self, pos: Position<F>, h: u32) -> (u64, usize) {
        let leaf = *F::leftmost_leaf(pos, h);
        let local = (leaf & (self.width() - 1)) >> h;
        (leaf >> self.height, self.row(h) + local as usize)
    }
}

/// Leaf encodings packed into one buffer, so hashing a batch allocates nothing per leaf.
struct Encoded<F: Family> {
    bytes: Vec<u8>,
    leaves: Vec<(Position<F>, Range<usize>)>,
}

impl<F: Family> Encoded<F> {
    const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            leaves: Vec::new(),
        }
    }

    fn push(&mut self, pos: Position<F>, item: &impl Encode) {
        let start = self.bytes.len();
        item.write(&mut self.bytes);
        self.leaves.push((pos, start..self.bytes.len()));
    }

    /// Hash each leaf, in push order.
    fn hash<D: Digest, H: Hasher<F, Digest = D>>(
        &self,
        strategy: &impl Strategy,
        hasher: &H,
    ) -> Vec<D> {
        strategy.map_init_collect_vec(
            &self.leaves,
            || hasher.clone(),
            |h, (pos, range)| h.leaf_digest(*pos, &self.bytes[range.clone()]),
        )
    }
}

/// How a replay of the leaves in `range` splits into chunks. Most are whole aligned subtrees of
/// `2^height` leaves, with partial chunks before the first and after the last.
#[derive(Clone)]
pub(crate) struct ChunkPlan {
    /// The leaves to replay.
    range: Range<u64>,
    /// The height of a whole subtree chunk.
    height: u32,
    /// The lowest height of a subtree's nodes that appending it reads. It is the resident height,
    /// or the subtree root's if lower.
    min_height: u32,
}

impl ChunkPlan {
    /// The chunks, in position order.
    pub(crate) fn chunks(&self) -> impl Iterator<Item = Range<u64>> + Send + 'static {
        let (mut next, end, width) = (self.range.start, self.range.end, 1u64 << self.height);
        std::iter::from_fn(move || {
            (next < end).then(|| {
                let stop = (next / width + 1).saturating_mul(width).min(end);
                let chunk = next..stop;
                next = stop;
                chunk
            })
        })
    }

    /// A hasher for `chunk`, one of [Self::chunks].
    pub(crate) fn hasher<F: Family, H: Hasher<F>>(
        &self,
        chunk: Range<u64>,
        hasher: H,
    ) -> ChunkHasher<F, H> {
        let width = 1u64 << self.height;
        // A root born past the largest supported size has no position, so its chunk is leaves.
        let born = chunk.start.saturating_add(F::birth_offset(self.height)) <= *F::MAX_LEAVES;
        ChunkHasher {
            is_subtree: chunk.start.is_multiple_of(width)
                && chunk.end - chunk.start == width
                && born,
            leaves: Vec::with_capacity((chunk.end - chunk.start) as usize),
            chunk,
            height: self.height,
            min_height: self.min_height,
            hasher,
            encoded: Vec::new(),
            groups: Vec::new(),
            digests: Vec::new(),
        }
    }
}

/// Hashes the operations of one replay chunk, given in position order.
///
/// Where the hasher has a [Hasher::leaf_layout] for an operation's encoded length, the operation
/// waits in that length's group of slots, and a full group hashes together. Operations of one
/// length fill one group wherever they sit in the chunk. Other operations hash as they arrive.
pub(crate) struct ChunkHasher<F: Family, H: Hasher<F>> {
    chunk: Range<u64>,
    is_subtree: bool,
    height: u32,
    min_height: u32,
    hasher: H,
    /// The digest of each operation pushed, in chunk order. An operation waiting in a group holds
    /// [Digest::EMPTY] until its group hashes.
    leaves: Vec<H::Digest>,
    /// The encoding of the operation [Self::push] is adding.
    encoded: Vec<u8>,
    /// The group of each encoded length up to [MAX_GROUPED_LEN], at its length's index, once an
    /// operation of that length has a layout. Empty until one does.
    groups: Vec<Option<LeafGroup>>,
    /// The digests of the group being hashed.
    digests: Vec<H::Digest>,
}

/// Operations of one encoded length waiting to hash together, written in place for
/// [Hasher::leaf_digests].
struct LeafGroup {
    /// The hasher's layout for operations of this length.
    layout: StridedLayout,
    /// Room for `layout.width` slots of `layout.stride` bytes, each holding an operation after the
    /// room for its position.
    buffer: Vec<u8>,
    /// The chunk index of the operation in each filled slot, in slot order.
    indices: Vec<usize>,
}

impl<F: Family, H: Hasher<F>> ChunkHasher<F, H> {
    /// Hash the chunk's next operation into its leaf.
    pub(crate) fn push(&mut self, item: &impl Encode) {
        let mut encoded = core::mem::take(&mut self.encoded);
        encoded.clear();
        item.write(&mut encoded);
        self.push_encoded(&encoded);
        self.encoded = encoded;
    }

    /// Hash the chunk's next operation, given as its encoding, into its leaf.
    pub(crate) fn push_encoded(&mut self, encoded: &[u8]) {
        let index = self.leaves.len();
        let len = encoded.len();
        if let Some(group) = self.group(len) {
            let start = group.indices.len() * group.layout.stride + POSITION_LEN;
            group.buffer[start..start + len].copy_from_slice(encoded);
            group.indices.push(index);
            let full = group.indices.len() == group.layout.width.get();
            self.leaves.push(H::Digest::EMPTY);
            if full {
                self.hash_group(len);
            }
            return;
        }
        let loc = Location::new(self.chunk.start + index as u64);
        let digest = self
            .hasher
            .leaf_digest(F::location_to_position(loc), encoded);
        self.leaves.push(digest);
    }

    /// The group of `len`-byte operations, opened if the hasher has a layout for them, or `None`
    /// if their leaves hash on their own.
    fn group(&mut self, len: usize) -> Option<&mut LeafGroup> {
        if len > MAX_GROUPED_LEN {
            return None;
        }
        if self.groups.get(len).is_none_or(Option::is_none) {
            let layout = self.hasher.leaf_layout(len)?;
            if self.groups.is_empty() {
                self.groups.resize_with(MAX_GROUPED_LEN + 1, || None);
            }
            self.groups[len] = Some(LeafGroup {
                layout,
                buffer: vec![0; layout.width.get() * layout.stride],
                indices: Vec::with_capacity(layout.width.get()),
            });
        }
        self.groups[len].as_mut()
    }

    /// Hash the leaves of the operations waiting in the group of `len`-byte operations.
    fn hash_group(&mut self, len: usize) {
        let Some(group) = self.groups.get_mut(len).and_then(Option::as_mut) else {
            return;
        };
        let filled = group.indices.len();
        if filled == 0 {
            return;
        }
        let stride = group.layout.stride;
        self.digests.clear();
        self.digests.resize(filled, H::Digest::EMPTY);
        let (start, indices) = (self.chunk.start, &group.indices);
        self.hasher.leaf_digests(
            &mut group.buffer[..filled * stride],
            stride,
            len,
            &mut self.digests,
            |i| F::location_to_position(Location::new(start + indices[i] as u64)),
        );
        for (&index, &digest) in group.indices.iter().zip(&self.digests) {
            self.leaves[index] = digest;
        }
        group.indices.clear();
    }

    /// The chunk's digests, once every operation in it has been pushed.
    pub(crate) fn finish(mut self) -> Result<Chunk<F, H::Digest>, merkle::Error<F>> {
        for len in 0..self.groups.len() {
            self.hash_group(len);
        }
        if self.leaves.len() as u64 != self.chunk.end - self.chunk.start {
            return Err(merkle::Error::DataCorrupted(
                "replay ended before its range",
            ));
        }
        if !self.is_subtree {
            return Ok(Chunk::Leaves {
                start: self.chunk.start,
                digests: self.leaves,
            });
        }
        let (start, height, min_height) = (self.chunk.start, self.height, self.min_height);

        // The tree's peaks at the subtree's end that lie in it below `min_height`.
        let end = F::location_to_position(Location::new(self.chunk.end));
        let mut low_peaks = [(Position::<F>::default(), 0); merkle::MAX_PINNED_NODES];
        let mut count = 0;
        for peak in
            F::peaks(end).filter(|&(pos, h)| h < min_height && *F::leftmost_leaf(pos, h) >= start)
        {
            low_peaks[count] = peak;
            count += 1;
        }
        let low_peaks = &low_peaks[..count];

        // Hash each height in place from the one below, keeping the rows from `min_height` up and
        // the low peaks.
        let mut level = self.leaves;
        let mut rows = Vec::with_capacity((2usize << height >> min_height) - 1);
        let mut peaks = Vec::with_capacity(low_peaks.len());
        for h in 0..=height {
            if h > 0 {
                hash_level(&self.hasher, &mut level, start, h);
            }
            for &(pos, _) in low_peaks.iter().filter(|&&(_, peak)| peak == h) {
                let index = (*F::leftmost_leaf(pos, h) - start) >> h;
                peaks.push((pos, level[index as usize]));
            }
            if h >= min_height {
                rows.extend_from_slice(&level);
            }
        }
        Ok(Chunk::Subtree(SubtreeNodes {
            start,
            height,
            min_height,
            rows,
            peaks,
        }))
    }
}

/// Replace `level`, the nodes of height `h - 1` of the aligned subtree whose first leaf is `start`,
/// with the nodes of height `h`, hashing two at a time.
fn hash_level<F: Family, H: Hasher<F>>(hasher: &H, level: &mut Vec<H::Digest>, start: u64, h: u32) {
    let pos = |i: usize| F::subtree_root_position(Location::new(start + ((i as u64) << h)), h);
    let count = level.len() / 2;
    let mut i = 0;
    while i + 1 < count {
        let (a, b) = hasher.node_digest_pair([
            (pos(i), &level[2 * i], &level[2 * i + 1]),
            (pos(i + 1), &level[2 * i + 2], &level[2 * i + 3]),
        ]);
        level[i] = a;
        level[i + 1] = b;
        i += 2;
    }
    if i < count {
        let digest = hasher.node_digest(pos(i), &level[2 * i], &level[2 * i + 1]);
        level[i] = digest;
    }
    level.truncate(count);
}

/// The digests of one replay chunk, as the tree appends them.
pub(crate) enum Chunk<F: Family, D> {
    /// A whole aligned subtree.
    Subtree(SubtreeNodes<F, D>),
    /// The leaves of a partial chunk.
    Leaves {
        /// The chunk's first leaf.
        start: u64,
        /// One digest per leaf from `start`, in position order.
        digests: Vec<D>,
    },
}

/// The nodes of one aligned subtree that appending it reads.
pub(crate) struct SubtreeNodes<F: Family, D> {
    /// The subtree's first leaf.
    start: u64,
    /// The height of the subtree's root, so it spans `2^height` leaves.
    height: u32,
    /// The lowest height in `rows`.
    min_height: u32,
    /// Every node from height `min_height` up to the root, one height after another.
    rows: Vec<D>,
    /// The tree's peaks at the subtree's end that lie in it below `min_height`.
    peaks: Vec<(Position<F>, D)>,
}

impl<F: Family, D: Digest> SubtreeNodes<F, D> {
    /// The node of height `h` whose leftmost leaf is `leaf`, born by the end of the subtree. A
    /// born node outside the subtree is hashed from its children, which were born with it or
    /// were peaks before the subtree, pinned in `mem`. `computed` holds the nodes hashed so far.
    fn node(
        &self,
        mem: &Mem<F, D>,
        hasher: &impl Hasher<F, Digest = D>,
        computed: &mut BTreeMap<Position<F>, D>,
        leaf: u64,
        h: u32,
    ) -> Result<D, merkle::Error<F>> {
        let inside = h <= self.height && leaf >= self.start && leaf - self.start < 1 << self.height;
        if inside && h >= self.min_height {
            let width = 2u64 << self.height;
            let slot = (width >> self.min_height) - (width >> h) + ((leaf - self.start) >> h);
            return Ok(self.rows[slot as usize]);
        }
        let pos = F::subtree_root_position(Location::new(leaf), h);
        if inside {
            return self
                .peaks
                .iter()
                .find(|&&(peak, _)| peak == pos)
                .map(|&(_, digest)| digest)
                .ok_or(merkle::Error::MissingNode(pos));
        }
        if let Some(digest) = computed.get(&pos).copied().or_else(|| mem.get_node(pos)) {
            return Ok(digest);
        }
        if h == 0 {
            return Err(merkle::Error::MissingNode(pos));
        }
        let left = self.node(mem, hasher, computed, leaf, h - 1)?;
        let right = self.node(mem, hasher, computed, leaf + (1 << (h - 1)), h - 1)?;
        let digest = hasher.node_digest(pos, &left, &right);
        computed.insert(pos, digest);
        Ok(digest)
    }
}

/// A replay task's clone of the journal, and its clone of the replay's `released` sender, which it
/// drops only after the journal. Fields drop in declaration order.
struct TaskJournal<C> {
    journal: Arc<C>,
    _released: mpsc::Sender<()>,
}

/// The Merkle digests of an authenticated journal. Only `mem` is shared with batches.
///
/// Cloning shares `mem` and the sealed resident chunks. Mutating one copy does not affect the
/// other.
#[derive(Clone)]
pub(crate) struct Tree<F: Family, D: Digest, S: Strategy> {
    /// Peaks of the current size and of earlier sizes until [Self::flush], plus the boundary pins.
    mem: Arc<Mem<F, D>>,
    /// Boxed to keep the database handles that move this tree by value small enough for
    /// debug-build test stacks.
    metrics: Box<Metrics>,
    /// First retained leaf.
    boundary: Location<F>,
    /// Digests pinned at the boundary, which [Self::flush] keeps pinned in `mem`.
    pins: BTreeMap<Position<F>, D>,
    /// Nodes at or above the resident height.
    resident: Resident<D>,
    /// The regions below the resident height that requests rebuild.
    regions: Regions,
    /// Hashes batches and region fills.
    strategy: S,
    /// Read buffer for a replay.
    replay_buffer: NonZeroUsize,
}

impl<F: Family, D: Digest, S: Strategy> Tree<F, D, S> {
    /// An empty tree pruned to `boundary`. `pins` are the digests [`Family::nodes_to_pin`] lists
    /// for it. Its metrics register under `context`.
    pub(crate) fn new(
        boundary: Location<F>,
        pins: Vec<D>,
        config: &Config<S>,
        context: &impl RuntimeMetrics,
    ) -> Result<Self, super::Error<F>> {
        let mem = Mem::from_components(Vec::new(), boundary, pins.clone())?;
        let height = config.resident_height.get();
        let tree = Self {
            mem: Arc::new(mem),
            metrics: Box::new(Metrics::new(context)),
            boundary,
            pins: F::nodes_to_pin(boundary).zip(pins).collect(),
            resident: Resident::new(height, F::location_to_position(boundary)),
            regions: Regions { height },
            strategy: config.strategy.clone(),
            replay_buffer: config.replay_buffer,
        };
        tree.update_metrics();
        Ok(tree)
    }

    fn update_metrics(&self) {
        let bytes = self.resident.capacity().saturating_mul(size_of::<D>());
        let _ = self.metrics.resident_bytes.try_set(bytes);
    }

    /// Check that `journal` holds every operation from the current size to `end`, so a replay to
    /// `end` can read them.
    pub(crate) fn check_replay_end<C: Contiguous>(
        &self,
        journal: &C,
        end: Location<F>,
    ) -> Result<(), merkle::Error<F>> {
        let bounds = journal.bounds();
        if !end.is_valid()
            || end < self.leaves()
            || *end > bounds.end
            || *self.leaves() < bounds.start
        {
            return Err(merkle::Error::RangeOutOfBounds(end));
        }
        Ok(())
    }

    /// Append the digests of the operations from the current size to `end`.
    pub(crate) async fn replay<C, H>(
        mut self,
        journal: &C,
        hasher: &H,
        end: Location<F>,
        batch_size: NonZeroU64,
    ) -> Result<Self, super::Error<F>>
    where
        C: Contiguous<Item: EncodeShared>,
        H: Hasher<F, Digest = D> + 'static,
    {
        self.check_replay_end(journal, end)?;

        // Each operation is read once, so its pages are not kept in the OS page cache.
        let stream = journal
            .replay(
                *self.leaves()..*end,
                self.replay_buffer,
                ReadOptions::DONT_CACHE,
            )
            .await?
            .fuse();
        pin_mut!(stream);
        let max_items = usize::try_from(batch_size.get()).unwrap_or(usize::MAX);
        let mut loc = self.leaves();
        let mut pending = Vec::new().into_iter();
        let mut next = Self::read_encoded(&mut stream, &mut pending, loc, max_items).await?;

        // Read each batch while the previous one hashes.
        while !next.leaves.is_empty() {
            loc += next.leaves.len() as u64;
            (self, next) = futures::try_join!(
                self.apply_encoded(hasher, next),
                Self::read_encoded(&mut stream, &mut pending, loc, max_items),
            )?;
        }
        if self.leaves() != end {
            return Err(merkle::Error::DataCorrupted("replay ended before its range").into());
        }
        Ok(self)
    }

    /// Read and encode up to `max_items` leaves from `loc`, ending early once the batch holds
    /// [REPLAY_BATCH_BYTES] bytes or `stream` ends. `pending` holds items read but not encoded.
    async fn read_encoded<I: Encode>(
        stream: &mut (impl Stream<Item = Result<Batch<I>, JournalError>> + Unpin),
        pending: &mut std::vec::IntoIter<I>,
        mut loc: Location<F>,
        max_items: usize,
    ) -> Result<Encoded<F>, super::Error<F>> {
        let mut encoded = Encoded::new();
        while encoded.leaves.len() < max_items && encoded.bytes.len() < REPLAY_BATCH_BYTES {
            if let Some(item) = pending.next() {
                encoded.push(F::location_to_position(loc), &item);
                loc += 1;
            } else if let Some(batch) = stream.next().await {
                *pending = batch?.items.into_iter();
            } else {
                break;
            }
        }
        Ok(encoded)
    }

    async fn apply_encoded<H>(
        self,
        hasher: &H,
        encoded: Encoded<F>,
    ) -> Result<Self, super::Error<F>>
    where
        H: Hasher<F, Digest = D> + 'static,
    {
        let digests = {
            let hasher = hasher.clone();
            self.strategy
                .spawn(encoded.leaves.len(), move |strategy| {
                    encoded.hash(&strategy, &hasher)
                })
                .await
        };
        Ok(self.apply_digests(hasher, digests).await?)
    }

    /// Append leaves with `digests`, hashing their parents on the strategy.
    async fn apply_digests<H>(
        mut self,
        hasher: &H,
        digests: Vec<D>,
    ) -> Result<Self, merkle::Error<F>>
    where
        H: Hasher<F, Digest = D> + 'static,
    {
        self.metrics.replayed_leaves.inc_by(digests.len() as u64);
        let mem = self.view();
        let hasher = hasher.clone();
        let batch = self.new_batch();
        let batch = self
            .strategy
            .spawn(digests.len(), move |_| {
                batch.add_leaf_digests(digests).merkleize(&mem, &hasher)
            })
            .await;
        self = self.apply_batch(&batch)?;
        self.flush();
        Ok(self)
    }

    /// How a replay from the current size to `end` splits into chunks, with whole subtrees of
    /// `2^height` leaves.
    pub(crate) fn chunk_plan(&self, end: Location<F>, height: u32) -> ChunkPlan {
        ChunkPlan {
            range: *self.leaves()..*end,
            height,
            min_height: self.resident.height.min(height),
        }
    }

    /// Append the next chunk of a replay that [Self::chunk_plan] planned.
    pub(crate) async fn apply_chunk<H>(
        self,
        hasher: &H,
        chunk: Chunk<F, D>,
    ) -> Result<Self, merkle::Error<F>>
    where
        H: Hasher<F, Digest = D> + 'static,
    {
        match chunk {
            Chunk::Subtree(subtree) => self.apply_subtree(hasher, &subtree),
            Chunk::Leaves { start, .. } if start != *self.leaves() => Err(
                merkle::Error::DataCorrupted("chunk does not start at the end"),
            ),
            Chunk::Leaves { digests, .. } => self.apply_digests(hasher, digests).await,
        }
    }

    /// Like [Self::replay], but the chunks of a [Self::chunk_plan] with subtrees of `2^height`
    /// leaves are read and hashed on tasks of their own spawned from `context`, `tasks` at once,
    /// and appended in order. Appending a whole subtree hashes only the nodes above its root.
    ///
    /// Each task holds a clone of `released` until it drops its clone of `journal`, so once every
    /// clone of `released` is dropped, no task still holds the journal, even after the replay is
    /// aborted or fails.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn replay_subtrees<E, C, H>(
        mut self,
        context: E,
        journal: &Arc<C>,
        hasher: &H,
        end: Location<F>,
        height: u32,
        tasks: NonZeroUsize,
        released: mpsc::Sender<()>,
    ) -> Result<Self, super::Error<F>>
    where
        E: Spawner,
        C: Contiguous<Item: EncodeShared> + 'static,
        H: Hasher<F, Digest = D> + 'static,
    {
        self.check_replay_end(journal.as_ref(), end)?;

        // Spawn a task that reads and hashes the next chunk, or return false if none is left.
        let plan = self.chunk_plan(end, height);
        let buffer = self.replay_buffer;
        let mut chunks = plan.chunks();
        let mut spawn_next = |pending: &mut VecDeque<AbortOnDrop<_>>| {
            let Some(chunk) = chunks.next() else {
                return false;
            };
            let task_journal = TaskJournal {
                journal: journal.clone(),
                _released: released.clone(),
            };
            let chunk_hasher = plan.hasher(chunk.clone(), hasher.clone());

            // A chunk hashes 2^height operations, too long to share a runtime worker.
            let task = context
                .child("replay_chunk")
                .dedicated()
                .spawn(move |_| Self::hash_chunk(task_journal, chunk, chunk_hasher, buffer));
            pending.push_back(task.abort_on_drop());
            true
        };

        // `pending` holds the running chunks in position order.
        let mut pending = VecDeque::new();
        for _ in 0..tasks.get() {
            if !spawn_next(&mut pending) {
                break;
            }
        }

        // Append the oldest chunk once its task finishes, and start the next chunk in its place,
        // so the tree grows in order while later chunks hash.
        while let Some(task) = pending.pop_front() {
            let appended = match task.join().await {
                Ok(Ok(chunk)) => {
                    spawn_next(&mut pending);
                    self.apply_chunk(hasher, chunk)
                        .await
                        .map_err(super::Error::from)
                }
                Ok(Err(error)) => Err(error),
                Err(error) => Err(JournalError::from(error).into()),
            };
            match appended {
                Ok(tree) => self = tree,
                Err(error) => {
                    // Join the rest, so none outlives the replay holding the journal.
                    for task in pending {
                        task.abort().await;
                    }
                    return Err(error);
                }
            }
        }
        Ok(self)
    }

    /// Read the operations in `chunk` from `task_journal`'s journal and hash them with `hasher`.
    /// `task_journal` is taken whole, so its `released` sender lives until its journal is dropped.
    async fn hash_chunk<C, H>(
        task_journal: TaskJournal<C>,
        chunk: Range<u64>,
        mut hasher: ChunkHasher<F, H>,
        buffer: NonZeroUsize,
    ) -> Result<Chunk<F, D>, super::Error<F>>
    where
        C: Contiguous<Item: EncodeShared>,
        H: Hasher<F, Digest = D>,
    {
        let stream = task_journal
            .journal
            .replay(chunk, buffer, ReadOptions::DONT_CACHE)
            .await?;
        pin_mut!(stream);
        while let Some(batch) = stream.next().await {
            for item in batch?.items {
                hasher.push(&item);
            }
        }
        Ok(hasher.finish()?)
    }

    /// Append the aligned subtree at the current size. Only the nodes the tree keeps are read:
    /// resident nodes and peaks born by the subtree's end, hashing the ones above its root.
    fn apply_subtree<H>(
        mut self,
        hasher: &H,
        subtree: &SubtreeNodes<F, D>,
    ) -> Result<Self, merkle::Error<F>>
    where
        H: Hasher<F, Digest = D>,
    {
        if subtree.start != *self.leaves() {
            return Err(merkle::Error::DataCorrupted(
                "chunk does not start at the end",
            ));
        }

        let width = 1u64 << subtree.height;
        let initial = self.size();
        let leaves = Location::new(subtree.start + width);

        // Record the resident nodes born by the new end, hashing those above the subtree's root.
        let mut computed = BTreeMap::new();
        let Self { mem, resident, .. } = &mut self;
        resident.extend_with(F::location_to_position(leaves), |h, ordinal| {
            subtree.node(mem, hasher, &mut computed, ordinal << h, h)
        })?;

        // Move `mem` to the new end without its leaves. It needs only the peaks there, and those
        // born before `initial` are already in it.
        let mut peaks = [(Position::<F>::default(), D::EMPTY); merkle::MAX_PINNED_NODES];
        let mut count = 0;
        for pos in F::nodes_to_pin(leaves).filter(|&pos| pos >= initial) {
            let h = F::pos_to_height(pos);
            let leaf = *F::leftmost_leaf(pos, h);
            peaks[count] = (pos, subtree.node(mem, hasher, &mut computed, leaf, h)?);
            count += 1;
        }
        Arc::make_mut(mem).skip_to(leaves, peaks[..count].iter().copied())?;

        self.metrics.replayed_leaves.inc_by(width);
        self.flush();
        Ok(self)
    }

    pub(crate) fn size(&self) -> Position<F> {
        self.mem.size()
    }

    pub(crate) fn leaves(&self) -> Location<F> {
        self.mem.leaves()
    }

    pub(crate) fn bounds(&self) -> Range<Location<F>> {
        self.boundary..self.leaves()
    }

    pub(crate) const fn strategy(&self) -> &S {
        &self.strategy
    }

    pub(crate) fn view(&self) -> Arc<Mem<F, D>> {
        Arc::clone(&self.mem)
    }

    pub(crate) fn mem(&self) -> &Mem<F, D> {
        &self.mem
    }

    pub(crate) fn root(
        &self,
        hasher: &impl Hasher<F, Digest = D>,
        inactive: usize,
    ) -> Result<D, merkle::Error<F>> {
        self.mem.root(hasher, inactive)
    }

    pub(crate) fn new_batch(&self) -> batch::UnmerkleizedBatch<F, D, S> {
        self.mem.new_batch_with_strategy(self.strategy.clone())
    }

    pub(crate) fn to_batch(&self) -> Arc<batch::MerkleizedBatch<F, D, S>> {
        batch::MerkleizedBatch::from_mem_with_strategy(&self.mem, self.strategy.clone())
    }

    /// Apply a batch of appends, keeping only its new resident nodes and peaks. Lower nodes can be
    /// rebuilt from operations, and batches keep their own nodes for speculative proofs.
    pub(crate) fn apply_batch(
        mut self,
        batch: &batch::MerkleizedBatch<F, D, S>,
    ) -> Result<Self, merkle::Error<F>> {
        // Collect resident nodes from each unapplied record before advancing the tree's tip.
        let initial = self.size();
        let mut end = initial;
        for run in batch.unapplied(&self.mem)? {
            let start = end;
            let node = |pos: Position<F>| {
                let index = usize::try_from((*pos).checked_sub(*start)?).ok()?;
                run.get(index).copied()
            };
            end = start + run.len() as u64;
            self.resident.extend(end, node)?;
        }

        // Pin the peaks at the new end alongside peaks from earlier published states. Batches
        // retain the appended nodes needed to prove intermediate states.
        let leaves = Location::try_from(end)?;
        let mut peaks = [(Position::<F>::default(), D::EMPTY); merkle::MAX_PINNED_NODES];
        let mut count = 0;
        for pos in F::nodes_to_pin(leaves).filter(|&pos| pos >= initial) {
            let digest = batch.get_node(pos).ok_or(merkle::Error::MissingNode(pos))?;
            peaks[count] = (pos, digest);
            count += 1;
        }
        Arc::make_mut(&mut self.mem).skip_to(leaves, peaks[..count].iter().copied())?;
        self.update_metrics();
        Ok(self)
    }

    /// Unpin peaks from sizes before the current one. Nothing is written.
    pub(crate) fn flush(&mut self) {
        self.mem = Arc::new(self.mem.compacted(&self.pins));
        self.update_metrics();
    }

    /// Return a snapshot copy of this tree with a compacted `mem`.
    ///
    /// The snapshot's `mem` keeps only the current peaks and boundary pins. `self` keeps earlier
    /// peaks for applied batches until [Self::flush].
    pub(crate) fn snapshot(&self) -> Self {
        Self {
            mem: Arc::new(self.mem.compacted(&self.pins)),
            ..self.clone()
        }
    }

    /// Drop nodes before `boundary`. `pins` are the digests [`Family::nodes_to_pin`] lists for it.
    pub(crate) fn prune(&mut self, boundary: Location<F>, pins: Vec<D>) {
        debug_assert_eq!(F::nodes_to_pin(boundary).count(), pins.len());
        self.boundary = boundary;
        self.pins = F::nodes_to_pin(boundary).zip(pins).collect();
        self.resident.trim(F::location_to_position(boundary));
        self.flush();
    }

    fn available(&self, pos: Position<F>) -> bool {
        pos < self.size()
            && (pos >= F::location_to_position(self.boundary) || self.pins.contains_key(&pos))
    }

    /// The node at `pos`, of height `h`, if resident or pinned.
    fn held(&self, pos: Position<F>, h: u32) -> Option<D> {
        self.resident.get(pos, h).or_else(|| self.mem.get_node(pos))
    }

    /// The digests at `positions`, which need not be sorted.
    pub(crate) async fn get_nodes<C, H>(
        &self,
        journal: &C,
        hasher: &H,
        positions: &[Position<F>],
    ) -> Result<Vec<D>, merkle::Error<F>>
    where
        C: Contiguous<Item: EncodeShared>,
        H: Hasher<F, Digest = D> + 'static,
    {
        // Serve each node held in memory. Group the rest by the region that rebuilds them, as
        // `(index in result, slot in region)` pairs, so each region is filled once.
        let mut result = vec![D::EMPTY; positions.len()];
        let mut fills = BTreeMap::<u64, Vec<(usize, usize)>>::new();
        let mut resident_hits = 0;
        for (index, &pos) in positions.iter().enumerate() {
            if !self.available(pos) {
                return Err(merkle::Error::ElementPruned(pos));
            }
            let h = F::pos_to_height(pos);
            if let Some(digest) = self.held(pos, h) {
                result[index] = digest;
                resident_hits += 1;
                continue;
            }
            if h >= self.resident.height {
                return Err(merkle::Error::MissingNode(pos));
            }
            let (region, slot) = self.regions.locate(pos, h);
            fills.entry(region).or_default().push((index, slot));
        }
        self.metrics.resident_hits.inc_by(resident_hits);
        if fills.is_empty() {
            return Ok(result);
        }

        // Rebuild up to `CONCURRENT_FILLS` regions at once, copying the wanted nodes out of each.
        let mut fills = stream::iter(fills)
            .map(|(region, wanted)| async move {
                let filled = self.fill_region(journal, hasher, region).await?;
                Ok::<_, merkle::Error<F>>((filled, wanted))
            })
            .buffer_unordered(CONCURRENT_FILLS);
        while let Some((filled, wanted)) = fills.try_next().await? {
            for (index, slot) in wanted {
                result[index] =
                    filled[slot].ok_or(merkle::Error::DataCorrupted("incomplete region fill"))?;
            }
        }
        Ok(result)
    }

    /// The digests [`Family::nodes_to_pin`] lists for `location`, in that order.
    pub(crate) async fn pinned_nodes_at<C, H>(
        &self,
        journal: &C,
        hasher: &H,
        location: Location<F>,
    ) -> Result<Vec<D>, merkle::Error<F>>
    where
        C: Contiguous<Item: EncodeShared>,
        H: Hasher<F, Digest = D> + 'static,
    {
        let positions: Vec<_> = F::nodes_to_pin(location).collect();
        self.get_nodes(journal, hasher, &positions).await
    }

    /// The digest at `pos`, or `None` if it is pruned or past the end.
    pub(crate) async fn get_node<C, H>(
        &self,
        journal: &C,
        hasher: &H,
        pos: Position<F>,
    ) -> Result<Option<D>, merkle::Error<F>>
    where
        C: Contiguous<Item: EncodeShared>,
        H: Hasher<F, Digest = D> + 'static,
    {
        if !self.available(pos) {
            return Ok(None);
        }
        Ok(self.get_nodes(journal, hasher, &[pos]).await?.pop())
    }

    /// Rebuild every born, available node of region `index`.
    async fn fill_region<C, H>(
        &self,
        journal: &C,
        hasher: &H,
        index: u64,
    ) -> Result<Region<D>, merkle::Error<F>>
    where
        C: Contiguous<Item: EncodeShared>,
        H: Hasher<F, Digest = D> + 'static,
    {
        self.metrics.region_fills.inc();
        let mut region = self.regions.empty();
        let height = self.regions.height;
        let width = self.regions.width();
        let base = index << height;
        let size = self.size();
        let boundary = F::location_to_position(self.boundary);

        // Read the leaves that are neither pinned nor pruned.
        let mut reads = Vec::new();
        for loc in base..(base + width).min(*self.leaves()) {
            let pos = F::location_to_position(Location::new(loc));
            if let Some(digest) = self.mem.get_node(pos) {
                region[(loc - base) as usize] = Some(digest);
            } else if pos >= boundary {
                reads.push(loc);
            }
        }
        if !reads.is_empty() {
            let items = journal.read_many(&reads).await?;
            let mut encoded = Encoded::new();
            for (&loc, item) in reads.iter().zip(items) {
                encoded.push(F::location_to_position(Location::new(loc)), &item);
            }
            self.metrics.filled_leaves.inc_by(reads.len() as u64);
            let hasher = hasher.clone();
            let digests = self
                .strategy
                .spawn(reads.len(), move |strategy| {
                    encoded.hash(&strategy, &hasher)
                })
                .await;
            for (&loc, digest) in reads.iter().zip(digests) {
                region[(loc - base) as usize] = Some(digest);
            }
        }

        // Hash parents bottom-up through the region root. Where a parent is already resident or
        // pinned, the hash must match it, which checks every digest beneath.
        let born = born(size);
        for h in 1..=height {
            let (row, below) = (self.regions.row(h), self.regions.row(h - 1));
            for i in 0..width >> h {
                if (base >> h) + i >= born[h as usize] {
                    break;
                }
                let pos = F::subtree_root_position(Location::new(base + (i << h)), h);
                let held = self.held(pos, h);
                if held.is_none() && pos < boundary {
                    continue;
                }
                let left = region[below + 2 * i as usize];
                let right = region[below + 2 * i as usize + 1];
                let digest = match (left, right, held) {
                    (Some(left), Some(right), held) => {
                        let digest = hasher.node_digest(pos, &left, &right);
                        if held.is_some_and(|held| held != digest) {
                            return Err(merkle::Error::DataCorrupted(
                                "rebuilt region does not match",
                            ));
                        }
                        digest
                    }
                    (_, _, Some(held)) => held,
                    _ => return Err(merkle::Error::MissingNode(pos)),
                };
                region[row + i as usize] = Some(digest);
            }
        }
        Ok(region)
    }
}

/// The nodes the tree holds in memory, resident or pinned. A node below the resident height that
/// is not pinned reads as absent, since it is rebuilt from operations.
impl<F: Family, D: Digest, S: Strategy> Readable for Tree<F, D, S> {
    type Family = F;
    type Digest = D;

    fn size(&self) -> Position<F> {
        self.size()
    }

    fn get_node(&self, pos: Position<F>) -> Option<D> {
        if pos >= self.size() {
            return None;
        }
        self.held(pos, F::pos_to_height(pos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        journal::{
            Error as JournalError,
            authenticated::{Journal, ResidentHeight},
            contiguous::{Batch, Many, Mutable},
        },
        merkle::{
            Bagging,
            hasher::{Hinted, Standard, Unbatched, Usable},
            mmb, mmr,
        },
    };
    use commonware_cryptography::{Sha256, sha256::Digest as D};
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Handle, ReadOptions, Runner as _, Supervisor as _, deterministic, reschedule,
    };
    use commonware_utils::{NZU64, TestRng};
    use rand::RngExt as _;
    use std::{
        ops::Range,
        sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    };

    struct Operations {
        /// The positions still readable through the journal.
        bounds: Range<u64>,
        /// The first item still stored, where `reads` starts.
        origin: u64,
        /// Blobs before this position are sealed and eligible for removal.
        sealed: u64,
        /// Reads of each location from `origin`, in location order.
        reads: Vec<AtomicUsize>,
        /// A location whose stored operation differs from the one replayed, or `u64::MAX`.
        corrupt: AtomicU64,
    }

    impl Operations {
        fn new(end: u64) -> Self {
            Self::range(0..end)
        }
        fn range(bounds: Range<u64>) -> Self {
            Self {
                origin: bounds.start,
                sealed: bounds.start,
                reads: bounds.clone().map(|_| AtomicUsize::new(0)).collect(),
                bounds,
                corrupt: AtomicU64::new(u64::MAX),
            }
        }
        fn item(&self, position: u64) -> u64 {
            if position == self.corrupt.load(Ordering::Relaxed) {
                position + 1
            } else {
                position
            }
        }
        fn clear_reads(&self) {
            for reads in &self.reads {
                reads.store(0, Ordering::Relaxed);
            }
        }
        fn reads(&self) -> usize {
            self.reads.iter().map(|r| r.load(Ordering::Relaxed)).sum()
        }
    }

    impl Contiguous for Operations {
        type Item = u64;
        fn bounds(&self) -> Range<u64> {
            self.bounds.clone()
        }
        async fn read(&self, position: u64) -> Result<u64, JournalError> {
            assert!(
                self.bounds.contains(&position),
                "read an unavailable operation at {position}"
            );
            self.reads[(position - self.origin) as usize].fetch_add(1, Ordering::Relaxed);
            Ok(self.item(position))
        }
        async fn read_many(
            &self,
            positions: &[impl core::borrow::Borrow<u64> + Sync],
        ) -> Result<Vec<u64>, JournalError> {
            // Yield like real I/O, so concurrent requests overlap.
            reschedule().await;
            let mut result = Vec::new();
            for position in positions {
                result.push(self.read(*position.borrow()).await?);
            }
            Ok(result)
        }
        fn try_read_sync(&self, _: u64) -> Option<u64> {
            None
        }
        fn try_read_many_sync(
            &self,
            positions: &[impl core::borrow::Borrow<u64> + Sync],
        ) -> Vec<Option<u64>> {
            vec![None; positions.len()]
        }
        async fn replay(
            &self,
            range: Range<u64>,
            _: NonZeroUsize,
            _: ReadOptions,
        ) -> Result<
            impl futures::Stream<Item = Result<Batch<u64>, JournalError>> + Send,
            JournalError,
        > {
            assert!(range.start >= self.bounds.start && range.end <= self.bounds.end);
            Ok(stream::iter(range).then(move |start| async move {
                let items = vec![self.read(start).await?];
                Ok(Batch { start, items })
            }))
        }
    }

    // Each operation occupies one blob. Appending seals the previous blobs, and a commit
    // seals them all. An unsealed blob stays on disk even when it becomes unreadable.
    impl Mutable for Operations {
        async fn append(mut self, item: &u64) -> Result<(Self, u64), JournalError> {
            assert_eq!(*item, self.bounds.end);
            self.sealed = self.bounds.end;
            self.reads.push(AtomicUsize::new(0));
            self.bounds.end += 1;
            Ok((self, *item))
        }

        async fn append_many(self, _: Many<'_, u64>) -> Result<(Self, u64), JournalError> {
            unreachable!()
        }

        fn prune_target(&self, position: u64) -> u64 {
            position.min(self.sealed).max(self.origin)
        }

        async fn prune(mut self, position: u64) -> Result<(Self, bool), JournalError> {
            let retained = self.prune_target(position);
            let removed = retained - self.origin;
            self.reads.drain(..removed as usize);
            self.origin = retained;
            self.bounds.start = position.clamp(self.bounds.start, self.bounds.end);
            Ok((self, removed != 0))
        }

        async fn start_sync(self) -> Result<(Self, Handle<()>), JournalError> {
            Ok((self, Handle::ready(Ok(()))))
        }

        async fn commit(mut self) -> Result<Self, JournalError> {
            self.sealed = self.bounds.end;
            Ok(self)
        }

        async fn sync(self) -> Result<Self, JournalError> {
            Ok(self)
        }

        async fn destroy(self) -> Result<(), JournalError> {
            Ok(())
        }
    }

    #[rstest::rstest]
    #[case(0, 0)]
    #[case(1, 2)]
    #[case(3, 3)]
    fn prune_covers_every_released_blob(#[case] request: u64, #[case] frontier: u64) {
        deterministic::Runner::default().start(move |context| async move {
            // Hide both operations while their blobs still back the durable frontier.
            let mut cfg = config(2);
            cfg.partition = "lower-prune".into();
            let journal = Journal::<mmr::Family, _, _, Sha256, _>::from_components(
                context,
                &cfg,
                Operations::new(2),
                Standard::new(Bagging::ForwardFold),
                Location::new(0),
                Vec::new(),
                NZU64!(1),
            )
            .await
            .unwrap();
            let journal = journal.persist_boundary().await.unwrap();
            let (journal, _) = journal.prune(Location::new(2)).await.unwrap();
            assert_eq!(journal.retained_start(), Location::new(0));

            // Appending seals the first two blobs. Committing seals the third.
            //
            // request   first stored   frontier   first readable
            //    0            0            0             2
            //    1            1            2             2
            //    3            3            3             3
            let (journal, _) = journal.append(&2).await.unwrap();
            let (journal, boundary) = journal.prune(Location::new(request)).await.unwrap();
            assert_eq!(boundary, Location::new(request.max(2)));
            assert_eq!(journal.retained_start(), Location::new(request));
            assert_eq!(journal.frontier.location(), Location::new(frontier));
        });
    }

    fn oracle<F: Family>(ops: &Operations, hasher: &Standard<Sha256>) -> Mem<F, D> {
        let mut mem = Mem::new();
        let mut batch = mem.new_batch();
        for loc in 0..ops.bounds.end {
            batch = batch.add(hasher, &ops.item(loc).encode());
        }
        mem.apply_batch(&batch.merkleize(&mem, hasher)).unwrap();
        mem
    }

    /// Digests `resident` holds.
    fn resident_len<D: Copy>(resident: &Resident<D>) -> usize {
        resident.levels.iter().map(Level::len).sum()
    }

    fn config(resident_height: u32) -> Config<Sequential> {
        Config {
            partition: String::new(),
            resident_height: ResidentHeight::new(resident_height).unwrap(),
            replay_buffer: NonZeroUsize::MIN,
            strategy: Sequential,
        }
    }

    /// Check that `level` holds exactly the ordinals in `held`, each read as its own value, and
    /// has room for little more.
    fn assert_holds(level: &Level<u64>, held: Range<u64>) {
        assert_eq!((level.first, level.end()), (held.start, held.end));
        assert_eq!(level.len() as u64, held.end - held.start);
        assert_eq!(level.get(held.start.wrapping_sub(1)), None);
        assert_eq!(level.get(held.end), None);
        for ordinal in held {
            assert_eq!(level.get(ordinal), Some(ordinal));
        }
        for chunk in 0..level.first_chunk() {
            assert!(
                level.sealed.get(chunk).is_none(),
                "trimmed chunk {chunk} must be absent"
            );
        }
        let capacity = level.capacity();
        assert!(capacity >= level.len());
        assert!(capacity <= level.len() + 2 * CHUNK_LEN);
    }

    /// Check every retained ordinal across trims inside a chunk, at a chunk boundary,
    /// across many chunks and into the tail.
    #[test]
    fn level_reads_across_chunks_and_drops_from_front() {
        let chunk = CHUNK_LEN as u64;
        let start = 7;
        let mut level = Level::new(start);
        let push_to = |level: &mut Level<u64>, end: u64| {
            for ordinal in level.end()..end {
                level.push(ordinal);
            }
        };

        // Grow from a single partial chunk to more than a thousand sealed chunks.
        for chunks in [0, 1, 2, 32, 33, 1024, 1025] {
            let end = start + chunks * chunk + 5;
            push_to(&mut level, end);
            assert_eq!(level.chunks, chunks);
            assert_holds(&level, start..end);
        }
        let end = level.end();

        // Each drop leaves exactly the later ordinals held.
        let mut first = start;
        for to in [
            3,
            chunk,
            2 * chunk + 1,
            32 * chunk - 1,
            35 * chunk,
            1024 * chunk + 9,
            end - start - 3,
        ] {
            level.drop_front((start + to - first) as usize);
            first = start + to;
            assert_holds(&level, first..end);
        }

        // A level with nothing held keeps appending, and drops chunks sealed later.
        level.drop_front((end - first) as usize);
        assert_holds(&level, end..end);
        let (first, end) = (end, end + 3 * chunk);
        push_to(&mut level, end);
        assert_holds(&level, first..end);
        level.drop_front(2 * CHUNK_LEN);
        assert_holds(&level, first + 2 * chunk..end);
    }

    /// A clone keeps serving its nodes while the original appends and drops past them. The clone
    /// shares the sealed chunks and copies less than one chunk.
    #[test]
    fn level_clone_is_frozen() {
        let chunk = CHUNK_LEN as u64;
        let captured = 31 * chunk + 3;
        let mut level = Level::new(0);
        for ordinal in 0..captured {
            level.push(ordinal);
        }
        let frozen = level.clone();
        assert!(frozen.tail.capacity() < CHUNK_LEN);

        // Appending to the original leaves the captured chunks shared.
        let end = 96 * chunk;
        for ordinal in captured..end {
            level.push(ordinal);
        }
        for index in 0..frozen.chunks {
            assert!(Arc::ptr_eq(
                level.sealed.get(index).unwrap(),
                frozen.sealed.get(index).unwrap()
            ));
        }

        // Trim past every chunk in the clone.
        let dropped = 64 * CHUNK_LEN;
        level.drop_front(dropped);
        assert_holds(&frozen, 0..captured);
        assert_holds(&level, dropped as u64..end);
    }

    /// Random appends, drops and clones leave a level and every clone holding exactly the ordinals
    /// each held when it was last changed.
    #[test]
    fn level_and_clones_match_model() {
        let mut rng = TestRng::new(0);
        let mut level = Level::new(11);
        let mut clones = VecDeque::new();
        for step in 0..1000 {
            // Append up to a few chunks, or drop up to everything held.
            if rng.random_bool(0.6) {
                let end = level.end();
                for ordinal in end..end + rng.random_range(0..4 * CHUNK_LEN as u64) {
                    level.push(ordinal);
                }
            } else {
                let count = rng.random_range(0..=level.len().min(8 * CHUNK_LEN));
                level.drop_front(count);
            }

            // Hold a few clones across later changes, and check the oldest when it retires.
            if step % 7 == 0 {
                clones.push_back((level.clone(), level.first..level.end()));
            }
            if clones.len() > 4 {
                let (clone, held) = clones.pop_front().unwrap();
                assert_holds(&clone, held);
            }
        }
        assert!(level.chunks > 1024);
        assert_holds(&level, level.first..level.end());
        for (clone, held) in clones {
            assert_holds(&clone, held);
        }
    }

    /// A level that has dropped `2^32` digests since it opened appends, reads and drops like a
    /// new one. Only the digests it holds are ever allocated.
    #[test]
    fn level_counts_past_u32() {
        // A level whose dropped chunks end four digests short of `2^32`.
        let chunk = CHUNK_LEN as u64;
        let dropped = (1u64 << 32) / chunk;
        let origin = 5;
        let first = origin + dropped * chunk;
        assert_eq!(first - origin, (1 << 32) - 4);
        let mut level = Level {
            first,
            origin,
            sealed: Map::new(),
            chunks: dropped,
            tail: Vec::new(),
        };

        // Appends seal chunks past the boundary.
        let end = first + 3 * chunk + 5;
        for ordinal in first..end {
            level.push(ordinal);
        }
        assert_eq!(level.chunks, dropped + 3);
        assert_eq!((level.end(), level.len() as u64), (end, end - first));
        assert_eq!(level.get(first - 1), None);
        assert_eq!(level.get(end), None);
        for ordinal in first..end {
            assert_eq!(level.get(ordinal), Some(ordinal));
        }
        assert_eq!(level.capacity(), 3 * CHUNK_LEN + level.tail.capacity());

        // A drop past the boundary releases the chunks before the new first node.
        level.drop_front(2 * CHUNK_LEN + 1);
        let first = first + 2 * chunk + 1;
        assert_eq!(level.first_chunk(), dropped + 2);
        assert!(level.sealed.get(dropped).is_none());
        assert!(level.sealed.get(dropped + 1).is_none());
        assert_eq!(level.get(first - 1), None);
        for ordinal in first..end {
            assert_eq!(level.get(ordinal), Some(ordinal));
        }
        assert_eq!(level.len() as u64, end - first);
    }

    /// A dropped chunk is freed once no clone holds it.
    #[test]
    fn level_frees_dropped_chunks() {
        let mut level = Level::new(0);
        for ordinal in 0..2 * CHUNK_LEN as u64 {
            level.push(ordinal);
        }
        let [first, second] = [0, 1]
            .map(|index| Arc::downgrade(level.sealed.get(index).expect("chunk must be sealed")));

        // A clone keeps the chunk the original drops.
        let frozen = level.clone();
        level.drop_front(CHUNK_LEN);
        assert!(first.upgrade().is_some());
        assert_eq!(frozen.get(0), Some(0));
        drop(frozen);
        assert!(first.upgrade().is_none());

        // With no clone, the drop itself frees the chunk.
        level.drop_front(CHUNK_LEN);
        assert!(second.upgrade().is_none());
    }

    /// A resident holds a level for exactly the heights that have had a node born, whether it
    /// starts empty or pruned, and both hold the same nodes from the boundary on.
    fn holds_populated_levels<F: Family>() {
        let height = 2;
        let size = |leaves: u64| F::location_to_position(Location::new(leaves));
        let node = |h: u32, ordinal: u64| Ok(u64::from(h) << 32 | ordinal);
        let populated = |leaves: u64| {
            let born = born(size(leaves));
            born[height as usize..].iter().filter(|&&b| b > 0).count()
        };
        let check = |resident: &Resident<u64>, leaves: u64| {
            assert_eq!(resident.levels.len(), populated(leaves), "{leaves} leaves");
            let born = born(size(leaves));
            for (level, &end) in resident.levels.iter().zip(&born[height as usize..]) {
                assert_eq!(level.end(), end, "{leaves} leaves");
            }
        };

        // An empty tree holds no level. Levels appear as the tree grows.
        let mut full = Resident::<u64>::new(height, size(0));
        assert!(full.levels.is_empty());
        for leaves in [1, 3, 4, 5, 8, 9, 64, 100, 1_000] {
            full.extend_with(size(leaves), node).unwrap();
            check(&full, leaves);
        }
        assert!(populated(1_000) > 5);

        // A tree pruned to a boundary starts with the levels born before it, all empty, and
        // then holds the same nodes as the tree that was never pruned.
        let mut pruned = Resident::<u64>::new(height, size(1_000));
        check(&pruned, 1_000);
        assert!(pruned.levels.iter().all(|level| level.len() == 0));
        for resident in [&mut full, &mut pruned] {
            resident.extend_with(size(5_000), node).unwrap();
            check(resident, 5_000);
        }
        for (full, pruned) in full.levels.iter().zip(&pruned.levels) {
            assert_eq!(pruned.get(pruned.first.wrapping_sub(1)), None);
            for ordinal in pruned.first..pruned.end() {
                assert_eq!(pruned.get(ordinal), full.get(ordinal));
                assert!(pruned.get(ordinal).is_some());
            }
        }

        // Trimming drops nodes and keeps the levels.
        full.trim(size(4_000));
        check(&full, 5_000);
    }
    #[test]
    fn holds_populated_levels_mmr() {
        holds_populated_levels::<mmr::Family>();
    }
    #[test]
    fn holds_populated_levels_mmb() {
        holds_populated_levels::<mmb::Family>();
    }

    /// A replay batch holds at most `max_items` items, carrying the rest of a journal batch over.
    #[test]
    fn read_encoded_splits_journal_batches() {
        deterministic::Runner::default().start(|_| async move {
            let items = (0..100u64).collect();
            let mut stream = stream::iter([Ok(Batch { start: 0, items })]);
            let mut pending = Vec::new().into_iter();
            let mut read = async |loc, max_items| {
                Tree::<mmr::Family, D, Sequential>::read_encoded(
                    &mut stream,
                    &mut pending,
                    Location::new(loc),
                    max_items,
                )
                .await
                .unwrap()
                .leaves
                .len()
            };
            assert_eq!(read(0, 1).await, 1);
            assert_eq!(read(1, 1000).await, 99);
            assert_eq!(read(100, 1000).await, 0);
        });
    }

    /// A tree of `ops` replayed from genesis through `end`.
    async fn replayed<F: Family>(
        context: &deterministic::Context,
        ops: &Operations,
        hasher: &Standard<Sha256>,
        resident_height: u32,
        end: u64,
    ) -> Tree<F, D, Sequential> {
        let cfg = config(resident_height);
        Tree::new(Location::new(0), Vec::new(), &cfg, context)
            .unwrap()
            .replay(ops, hasher, Location::new(end), NZU64!(7))
            .await
            .unwrap()
    }

    /// Every node at or past the boundary, and every pinned node, matches an in-memory oracle at
    /// each resident height, both as the boundary advances over one tree and in a tree opened at
    /// the boundary. Other nodes read as pruned.
    async fn matches_oracle<F: Family>(context: deterministic::Context) {
        let hasher = Standard::<Sha256>::new(Bagging::ForwardFold);
        let mut ops = Operations::new(513);
        let expected = oracle::<F>(&ops, &hasher);
        for height in 0..=8 {
            ops.bounds.start = 0;
            let mut tree = replayed::<F>(&context, &ops, &hasher, height, 513).await;
            assert_eq!(
                tree.root(&hasher, 0).unwrap(),
                expected.root(&hasher, 0).unwrap()
            );
            for boundary in [0, 1, 7, 31, 32, 33, 46, 47, 48, 255, 256, 257] {
                let boundary = Location::new(boundary);
                let first = F::location_to_position(boundary);
                let pinned: Vec<_> = F::nodes_to_pin(boundary).collect();
                let pins: Vec<_> = pinned
                    .iter()
                    .map(|&p| expected.get_node(p).unwrap())
                    .collect();
                tree.prune(boundary, pins.clone());
                let resident = (*first..*expected.size())
                    .filter(|&p| F::pos_to_height(Position::new(p)) >= height)
                    .count();
                assert_eq!(
                    resident_len(&tree.resident),
                    resident,
                    "pruned nodes retained"
                );
                ops.bounds.start = *boundary;
                let opened = Tree::new(boundary, pins, &config(height), &context)
                    .unwrap()
                    .replay(&ops, &hasher, Location::new(513), NZU64!(7))
                    .await
                    .unwrap();

                let positions: Vec<_> = (*first..*expected.size())
                    .map(Position::new)
                    .chain(pinned.iter().copied())
                    .collect();
                for tree in [&tree, &opened] {
                    ops.clear_reads();
                    let got = tree.get_nodes(&ops, &hasher, &positions).await.unwrap();
                    for (&pos, node) in positions.iter().zip(got) {
                        assert_eq!(
                            Some(node),
                            expected.get_node(pos),
                            "height {height}, boundary {boundary}, position {pos}"
                        );
                    }
                    for (loc, count) in ops.reads.iter().enumerate() {
                        assert!(
                            count.load(Ordering::Relaxed) <= 1,
                            "operation {loc} read twice in one request"
                        );
                    }
                    if height == 0 {
                        assert_eq!(ops.reads(), 0, "resident nodes need no reads");
                    }
                    for pos in (0..*first).map(Position::new) {
                        if !pinned.contains(&pos) {
                            assert!(matches!(tree.get_node(&ops, &hasher, pos).await, Ok(None)));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn matches_oracle_mmr() {
        deterministic::Runner::default().start(matches_oracle::<mmr::Family>);
    }
    #[test]
    fn matches_oracle_mmb() {
        deterministic::Runner::default().start(matches_oracle::<mmb::Family>);
    }

    /// A clone keeps its sealed chunks and tails while the original appends and prunes.
    async fn clone_is_frozen<F: Family>(context: deterministic::Context) {
        let hasher = Standard::<Sha256>::new(Bagging::ForwardFold);
        let span = 32 * CHUNK_LEN as u64;
        let ops = Operations::new(3 * span);
        let captured = 2 * span + 5;
        let expected = oracle::<F>(&Operations::new(captured), &hasher);
        let tree = replayed::<F>(&context, &ops, &hasher, 0, captured).await;
        let frozen = tree.clone();

        let mut tree = tree
            .replay(&ops, &hasher, Location::new(3 * span), NZU64!(7))
            .await
            .unwrap();
        let full = oracle::<F>(&ops, &hasher);
        for boundary in [5, span + 5] {
            let boundary = Location::new(boundary);
            let pins = F::nodes_to_pin(boundary)
                .map(|pos| full.get_node(pos).unwrap())
                .collect();
            tree.prune(boundary, pins);
        }

        ops.clear_reads();
        let positions: Vec<_> = (0..*expected.size()).map(Position::new).collect();
        let got = frozen.get_nodes(&ops, &hasher, &positions).await.unwrap();
        for (&pos, node) in positions.iter().zip(got) {
            assert_eq!(Some(node), expected.get_node(pos), "position {pos}");
        }
        assert_eq!(ops.reads(), 0, "resident nodes need no reads");
        assert_eq!(
            frozen.root(&hasher, 0).unwrap(),
            expected.root(&hasher, 0).unwrap()
        );
    }

    #[test]
    fn clone_is_frozen_mmr() {
        deterministic::Runner::default().start(clone_is_frozen::<mmr::Family>);
    }
    #[test]
    fn clone_is_frozen_mmb() {
        deterministic::Runner::default().start(clone_is_frozen::<mmb::Family>);
    }

    /// Replaying in aligned subtrees builds the same tree as replaying in batches: subtrees of
    /// several heights, opened at boundaries on and off subtree edges, replayed to ends before, on,
    /// and past them with one, several or unboundedly many subtrees in flight. Every node at or
    /// past the boundary matches an oracle.
    async fn subtrees_match_batches<F: Family>(context: deterministic::Context) {
        let hasher = Standard::<Sha256>::new(Bagging::ForwardFold);
        let total = 200;
        let expected = oracle::<F>(&Operations::new(total), &hasher);
        let concurrencies = [1, 3, usize::MAX];
        for (subtree, concurrency) in [1, 2, 4]
            .into_iter()
            .flat_map(|s| concurrencies.map(|c| (s, c)))
        {
            for resident in [0, 2, 5] {
                for boundary in [0, 1, 5, 16, 17, 45] {
                    for end in [boundary, boundary + 1, 16, 31, 64, 100, 129, total] {
                        if end < boundary {
                            continue;
                        }
                        let case = format!(
                            "subtree {subtree}, concurrency {concurrency}, resident {resident}, \
                             boundary {boundary}, end {end}"
                        );

                        // Open two trees at the boundary, pinned with the oracle's digests.
                        let pins: Vec<_> = F::nodes_to_pin(Location::new(boundary))
                            .map(|p| expected.get_node(p).unwrap())
                            .collect();
                        let ops = Arc::new(Operations::range(boundary..total));
                        let config = config(resident);
                        let open = || {
                            Tree::new(Location::new(boundary), pins.clone(), &config, &context)
                                .unwrap()
                        };

                        // Replay one in batches and the other in subtrees.
                        let batched = open()
                            .replay(&*ops, &hasher, Location::new(end), NZU64!(7))
                            .await
                            .unwrap();
                        let (released, _released_rx) = mpsc::channel(1);
                        let subtrees = open()
                            .replay_subtrees(
                                context.child("replay"),
                                &ops,
                                &hasher,
                                Location::new(end),
                                subtree,
                                NonZeroUsize::new(concurrency).unwrap(),
                                released,
                            )
                            .await
                            .unwrap();

                        // Both hold the same size, root, pins and resident nodes.
                        assert_eq!(subtrees.size(), batched.size(), "{case}");
                        assert_eq!(
                            subtrees.root(&hasher, 0).unwrap(),
                            batched.root(&hasher, 0).unwrap(),
                            "{case}"
                        );
                        assert_eq!(
                            subtrees.mem().pinned_nodes(),
                            batched.mem().pinned_nodes(),
                            "{case}"
                        );
                        assert_eq!(
                            resident_len(&subtrees.resident),
                            resident_len(&batched.resident),
                            "{case}"
                        );

                        // Every node from the boundary on, rebuilt or resident, matches the oracle.
                        let first = *F::location_to_position(Location::new(boundary));
                        let positions: Vec<_> =
                            (first..*subtrees.size()).map(Position::new).collect();
                        let got = subtrees
                            .get_nodes(&*ops, &hasher, &positions)
                            .await
                            .unwrap();
                        for (&pos, node) in positions.iter().zip(got) {
                            assert_eq!(
                                Some(node),
                                expected.get_node(pos),
                                "{case}, position {pos}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn subtrees_match_batches_mmr() {
        deterministic::Runner::default().start(subtrees_match_batches::<mmr::Family>);
    }
    #[test]
    fn subtrees_match_batches_mmb() {
        deterministic::Runner::default().start(subtrees_match_batches::<mmb::Family>);
    }

    /// A chunk, whole or partial, that does not start at the tree's end is rejected.
    async fn misplaced_chunks_are_rejected<F: Family>(context: deterministic::Context) {
        let hasher = Standard::<Sha256>::new(Bagging::ForwardFold);
        let tree =
            Tree::<F, D, Sequential>::new(Location::new(0), Vec::new(), &config(2), &context)
                .unwrap();
        let plan = tree.chunk_plan(Location::new(40), 4);
        let chunks: Vec<_> = plan.chunks().collect();
        assert_eq!(chunks, [0..16, 16..32, 32..40]);
        for chunk in [16..32, 32..40] {
            let mut chunk_hasher = plan.hasher::<F, _>(chunk.clone(), hasher.clone());
            for loc in chunk {
                chunk_hasher.push(&loc);
            }
            let chunk = chunk_hasher.finish().unwrap();
            let tree =
                Tree::<F, D, Sequential>::new(Location::new(0), Vec::new(), &config(2), &context)
                    .unwrap();
            assert!(matches!(
                tree.apply_chunk(&hasher, chunk).await,
                Err(merkle::Error::DataCorrupted(_))
            ));
        }
    }

    #[test]
    fn misplaced_chunks_are_rejected_mmr() {
        deterministic::Runner::default().start(misplaced_chunks_are_rejected::<mmr::Family>);
    }
    #[test]
    fn misplaced_chunks_are_rejected_mmb() {
        deterministic::Runner::default().start(misplaced_chunks_are_rejected::<mmb::Family>);
    }

    /// A chunk's leaf or subtree row digests, and the low peaks of a subtree.
    type ChunkDigests<F> = (Vec<D>, Vec<(Position<F>, D)>);

    /// The digests of each chunk of a plan over `range` with subtrees of `2^height` leaves, with
    /// the operation at location `i` taken from `items[i]`. Operations at even locations are
    /// pushed whole and the others as their encodings.
    fn chunk_digests<F: Family, H: Hasher<F, Digest = D>>(
        hasher: &H,
        items: &[impl Encode],
        range: Range<u64>,
        height: u32,
        min_height: u32,
    ) -> Vec<ChunkDigests<F>> {
        let plan = ChunkPlan {
            range,
            height,
            min_height,
        };
        plan.chunks()
            .map(|chunk| {
                let mut chunk_hasher = plan.hasher(chunk.clone(), hasher.clone());
                for loc in chunk {
                    let item = &items[loc as usize];
                    if loc % 2 == 0 {
                        chunk_hasher.push(item);
                    } else {
                        chunk_hasher.push_encoded(&item.encode());
                    }
                }
                match chunk_hasher.finish().unwrap() {
                    Chunk::Subtree(subtree) => (subtree.rows, subtree.peaks),
                    Chunk::Leaves { digests, .. } => (digests, Vec::new()),
                }
            })
            .collect()
    }

    /// Operations of `len` bytes, one for each of `lens`, whose bytes differ by location.
    fn operations(lens: impl IntoIterator<Item = usize>) -> Vec<Vec<u8>> {
        lens.into_iter()
            .enumerate()
            .map(|(i, len)| (0..len).map(|j| (i ^ j) as u8).collect())
            .collect()
    }

    /// Check that chunks hashed by `hasher` match hashing each leaf alone and each node in pairs.
    /// The operations are of one size, of runs of sizes, or of sizes that change at every
    /// operation, and the chunks are and are not multiples of 16 long.
    fn check_chunk_hasher<F: Family, H: Hasher<F, Digest = D>>(hasher: H) {
        let unbatched = Unbatched(Standard::<Sha256>::new(Bagging::ForwardFold));

        // Encoded sizes 8 and 97 (one and two blocks with the position), and runs whose encoded
        // sizes put the message at 105, 55, 56, 9, 119, 120, 310, 610, 105, 14, and 105 bytes:
        // across the one, two and three block boundaries, past the usable hints' 128 bytes, and
        // past [MAX_GROUPED_LEN], then back.
        let words: Vec<u64> = (0..400).collect();
        let fixed: Vec<Vec<u8>> = (0..400).map(|i| vec![i as u8; 96]).collect();
        let runs = [
            (96, 40),
            (46, 17),
            (47, 16),
            (0, 3),
            (110, 33),
            (111, 16),
            (300, 2),
            (600, 2),
            (96, 1),
            (5, 31),
            (96, 239),
        ];
        let mixed = operations(
            runs.iter()
                .flat_map(|&(len, count)| core::iter::repeat_n(len, count)),
        );
        assert_eq!(mixed.len(), 400);

        // Sizes that repeat only every seventh operation, one of them past [MAX_GROUPED_LEN].
        let interleaved = operations((0..400).map(|i| [96, 46, 300, 5, 600, 111, 0][i % 7]));

        // Subtrees of 256, 128, 16, and 4 leaves, with partial chunks before and after them.
        for (range, height, min_height) in [
            (0..400, 7, 3),
            (5..400, 7, 0),
            (3..300, 4, 2),
            (0..256, 8, 8),
            (7..100, 2, 1),
        ] {
            let context = format!("range={range:?} height={height} min_height={min_height}");
            for (name, items) in [
                ("fixed", &fixed),
                ("mixed", &mixed),
                ("interleaved", &interleaved),
            ] {
                let batched =
                    chunk_digests::<F, _>(&hasher, items, range.clone(), height, min_height);
                let expected =
                    chunk_digests::<F, _>(&unbatched, items, range.clone(), height, min_height);
                assert!(batched == expected, "{name} {context}");
            }
            let batched = chunk_digests::<F, _>(&hasher, &words, range.clone(), height, min_height);
            let expected = chunk_digests::<F, _>(&unbatched, &words, range, height, min_height);
            assert!(batched == expected, "words {context}");
        }
    }

    /// Chunks match the unbatched path with SHA-256, which hashes groups together where the CPU
    /// has a kernel for them, and with a hinted layout.
    fn chunk_hasher_matches_unbatched<F: Family>() {
        check_chunk_hasher::<F, _>(Standard::<Sha256>::new(Bagging::ForwardFold));
        check_chunk_hasher::<F, _>(Standard::<Usable>::new(Bagging::ForwardFold));
    }

    #[test]
    fn chunk_hasher_matches_unbatched_mmr() {
        chunk_hasher_matches_unbatched::<mmr::Family>();
    }

    #[test]
    fn chunk_hasher_matches_unbatched_mmb() {
        chunk_hasher_matches_unbatched::<mmb::Family>();
    }

    /// A hasher that forwards to `H` and counts the calls to [Hasher::leaf_digests].
    #[derive(Clone)]
    struct Counting<H> {
        inner: H,
        calls: Arc<AtomicUsize>,
    }

    impl<F: Family, H: Hasher<F>> Hasher<F> for Counting<H> {
        type Digest = H::Digest;

        fn hash(&self, parts: &[&[u8]]) -> Self::Digest {
            self.inner.hash(parts)
        }

        fn root_bagging(&self) -> Bagging {
            self.inner.root_bagging()
        }

        fn node_digest(
            &self,
            pos: Position<F>,
            left: &Self::Digest,
            right: &Self::Digest,
        ) -> Self::Digest {
            self.inner.node_digest(pos, left, right)
        }

        fn node_digest_pair(
            &self,
            nodes: [(Position<F>, &Self::Digest, &Self::Digest); 2],
        ) -> (Self::Digest, Self::Digest) {
            self.inner.node_digest_pair(nodes)
        }

        fn leaf_digest(&self, pos: Position<F>, element: &[u8]) -> Self::Digest {
            self.inner.leaf_digest(pos, element)
        }

        fn leaf_layout(&self, len: usize) -> Option<StridedLayout> {
            self.inner.leaf_layout(len)
        }

        fn leaf_digests(
            &self,
            buffer: &mut [u8],
            stride: usize,
            len: usize,
            out: &mut [Self::Digest],
            position: impl Fn(usize) -> Position<F>,
        ) {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.inner.leaf_digests(buffer, stride, len, out, position);
        }
    }

    /// Operations of one length fill one group wherever they sit in the chunk, and a length
    /// without a layout hashes on its own.
    fn chunk_hasher_groups_lengths_apart<F: Family>() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hasher = Counting {
            inner: Standard::<Usable>::new(Bagging::ForwardFold),
            calls: calls.clone(),
        };
        let unbatched = Unbatched(Standard::<Sha256>::new(Bagging::ForwardFold));

        // One subtree of four lengths with a layout of 4 slots, interleaved with a length past
        // the usable hints' 128 bytes. The first length has 52 operations and the others 51.
        let items = operations((0..256).map(|i| [3, 20, 50, 90, 200][i % 5]));
        let batched = chunk_digests::<F, _>(&hasher, &items, 0..256, 8, 0);
        let expected = chunk_digests::<F, _>(&unbatched, &items, 0..256, 8, 0);
        assert!(batched == expected);

        // Each length takes 13 groups, the last one partial for all but the first.
        assert_eq!(calls.load(Ordering::Relaxed), 4 * 13);
    }

    #[test]
    fn chunk_hasher_groups_lengths_apart_mmr() {
        chunk_hasher_groups_lengths_apart::<mmr::Family>();
    }

    #[test]
    fn chunk_hasher_groups_lengths_apart_mmb() {
        chunk_hasher_groups_lengths_apart::<mmb::Family>();
    }

    /// Operations of [MAX_GROUPED_LEN] bytes hash in groups, and longer ones hash on their own,
    /// even when the hasher has a layout for them.
    fn chunk_hasher_groups_up_to_max<F: Family>() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hasher = Counting {
            inner: Standard::<Hinted<4, 1024, 1024>>::new(Bagging::ForwardFold),
            calls: calls.clone(),
        };
        let unbatched = Unbatched(Standard::<Sha256>::new(Bagging::ForwardFold));

        // A length prefix of 2 bytes puts the encodings at [MAX_GROUPED_LEN] and one past it.
        let lens = [MAX_GROUPED_LEN - 2, MAX_GROUPED_LEN - 1];
        let items = operations((0..16).map(|i| lens[i % 2]));
        assert_eq!(items[0].encode().len(), MAX_GROUPED_LEN);
        assert_eq!(items[1].encode().len(), MAX_GROUPED_LEN + 1);
        let batched = chunk_digests::<F, _>(&hasher, &items, 0..16, 4, 0);
        let expected = chunk_digests::<F, _>(&unbatched, &items, 0..16, 4, 0);
        assert!(batched == expected);

        // The 8 operations at the limit fill two groups.
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn chunk_hasher_groups_up_to_max_mmr() {
        chunk_hasher_groups_up_to_max::<mmr::Family>();
    }

    #[test]
    fn chunk_hasher_groups_up_to_max_mmb() {
        chunk_hasher_groups_up_to_max::<mmb::Family>();
    }

    /// Appending up to the largest supported size matches an oracle, and rebuilding the regions
    /// there never places a node that is not born yet.
    async fn appends_near_maximum<F: Family>(context: deterministic::Context) {
        let hasher = Standard::<Sha256>::new(Bagging::ForwardFold);
        let boundary = Location::<F>::new(*F::MAX_LEAVES - 40);
        let ops = Operations::range(*boundary..*F::MAX_LEAVES);
        let pins: Vec<_> = F::nodes_to_pin(boundary).map(|_| Sha256::fill(7)).collect();
        let tree = Tree::<F, D, _>::new(boundary, pins.clone(), &config(5), &context).unwrap();
        let mut batch = tree.new_batch();
        for loc in ops.bounds.clone() {
            batch = batch.add(&hasher, &ops.item(loc).encode());
        }
        let batch = batch.merkleize(tree.mem(), &hasher);
        let mut tree = tree.apply_batch(&batch).unwrap();
        assert_eq!(*tree.leaves(), ops.bounds.end);

        // An oracle that retains every node past the same boundary.
        let mut expected = Mem::from_components(Vec::new(), boundary, pins).unwrap();
        let mut batch = expected.new_batch();
        for loc in ops.bounds.clone() {
            batch = batch.add(&hasher, &ops.item(loc).encode());
        }
        expected
            .apply_batch(&batch.merkleize(&expected, &hasher))
            .unwrap();
        assert_eq!(tree.size(), expected.size());

        // Every node past the boundary matches, before and after a prune near the end.
        for boundary in [boundary, Location::new(*F::MAX_LEAVES - 8)] {
            let pins: Vec<_> = F::nodes_to_pin(boundary)
                .map(|p| expected.get_node(p).unwrap())
                .collect();
            tree.prune(boundary, pins);
            let positions: Vec<_> = (*F::location_to_position(boundary)..*tree.size())
                .map(Position::new)
                .collect();
            let got = tree.get_nodes(&ops, &hasher, &positions).await.unwrap();
            for (&pos, node) in positions.iter().zip(got) {
                assert_eq!(Some(node), expected.get_node(pos), "position {pos}");
            }
        }
    }

    #[test]
    fn appends_near_maximum_mmr() {
        deterministic::Runner::default().start(appends_near_maximum::<mmr::Family>);
    }
    #[test]
    fn appends_near_maximum_mmb() {
        deterministic::Runner::default().start(appends_near_maximum::<mmb::Family>);
    }

    /// Replaying in subtrees up to the largest supported size builds the same tree as replaying
    /// in batches, including subtrees whose roots are born only past that size.
    async fn subtrees_near_maximum<F: Family>(context: deterministic::Context) {
        let hasher = Standard::<Sha256>::new(Bagging::ForwardFold);
        // Height 17 exercises the chunk width used by production initialization.
        for height in [4, 5, 6, 7, 17] {
            let width = 1u64 << height;
            let boundary = Location::<F>::new(*F::MAX_LEAVES / width * width - 2 * width);
            let ops = Arc::new(Operations::range(*boundary..*F::MAX_LEAVES));
            let pins: Vec<_> = F::nodes_to_pin(boundary).map(|_| Sha256::fill(7)).collect();
            let open =
                || Tree::<F, D, _>::new(boundary, pins.clone(), &config(5), &context).unwrap();
            let batched = open()
                .replay(&*ops, &hasher, F::MAX_LEAVES, NZU64!(7))
                .await
                .unwrap();
            let (released, _released_rx) = mpsc::channel(1);
            let subtrees = open()
                .replay_subtrees(
                    context.child("replay"),
                    &ops,
                    &hasher,
                    F::MAX_LEAVES,
                    height,
                    NonZeroUsize::new(2).unwrap(),
                    released,
                )
                .await
                .unwrap();
            assert_eq!(subtrees.size(), batched.size(), "height {height}");
            assert_eq!(
                subtrees.root(&hasher, 0).unwrap(),
                batched.root(&hasher, 0).unwrap(),
                "height {height}"
            );
        }
    }

    #[test]
    fn subtrees_near_maximum_mmr() {
        deterministic::Runner::default().start(subtrees_near_maximum::<mmr::Family>);
    }
    #[test]
    fn subtrees_near_maximum_mmb() {
        deterministic::Runner::default().start(subtrees_near_maximum::<mmb::Family>);
    }

    /// Each batch in an applied chain proves its leaves after its ancestors are dropped.
    async fn applied_chain<F: Family>(context: deterministic::Context) {
        // Start from an applied prefix so proofs need both base nodes and nodes from the chain.
        let hasher = Standard::<Sha256>::new(Bagging::ForwardFold);
        let ops = Operations::new(20);
        let tree = replayed::<F>(&context, &ops, &hasher, 2, 9).await;

        // Retain each intermediate batch while building a tip that includes every append.
        let (mut chain, mut tip, mut start) = (Vec::new(), tree.to_batch(), 9);
        for len in [3, 1, 2, 5] {
            let mut batch = tip.new_batch();
            for loc in start..start + len {
                batch = batch.add(&hasher, &ops.item(loc).encode());
            }
            tip = batch.merkleize(tree.mem(), &hasher);
            chain.push((
                Location::new(start)..Location::new(start + len),
                Arc::clone(&tip),
            ));
            start += len;
        }

        // Publish the final tip without separately applying intermediate batches.
        let tree = tree.apply_batch(&tip).unwrap();
        drop(tip);

        // Consume batches from oldest to newest, checking each proof after its ancestors drop.
        for (range, batch) in chain {
            let leaves: Vec<_> = (*range.start..*range.end)
                .map(|loc| ops.item(loc).encode())
                .collect();
            let root = batch.root(&hasher, 0).unwrap();
            let proof = batch
                .range_proof(tree.mem(), &hasher, range.clone(), 0)
                .unwrap();
            assert!(proof.verify_range_inclusion(&hasher, range.start, &leaves, &root));
        }

        // Compare reconstructed nodes with a tree that retains every node.
        let expected = oracle::<F>(&ops, &hasher);
        let positions: Vec<_> = (0..*expected.size()).map(Position::new).collect();
        let nodes = tree.get_nodes(&ops, &hasher, &positions).await.unwrap();
        for (pos, node) in positions.into_iter().zip(nodes) {
            assert_eq!(Some(node), expected.get_node(pos), "position {pos}");
        }
    }

    /// A chain that overwrites a node is rejected, since the tree applies only appended nodes.
    async fn rejects_overwrites<F: Family>(context: deterministic::Context) {
        let hasher = Standard::<Sha256>::new(Bagging::ForwardFold);
        let ops = Operations::new(4);
        let tree = replayed::<F>(&context, &ops, &hasher, 2, 2).await;
        let parent = tree
            .new_batch()
            .add(&hasher, &ops.item(2).encode())
            .add(&hasher, &ops.item(3).encode())
            .merkleize(tree.mem(), &hasher);
        let child = parent
            .new_batch()
            .update_leaf_digest(Location::new(3), Sha256::fill(1))
            .unwrap()
            .merkleize(tree.mem(), &hasher);
        assert!(matches!(
            tree.apply_batch(&child),
            Err(merkle::Error::DataCorrupted(_))
        ));
    }

    #[test]
    fn rejects_overwrites_mmr() {
        deterministic::Runner::default().start(rejects_overwrites::<mmr::Family>);
    }
    #[test]
    fn rejects_overwrites_mmb() {
        deterministic::Runner::default().start(rejects_overwrites::<mmb::Family>);
    }

    #[test]
    fn applied_chain_mmr() {
        deterministic::Runner::default().start(applied_chain::<mmr::Family>);
    }
    #[test]
    fn applied_chain_mmb() {
        deterministic::Runner::default().start(applied_chain::<mmb::Family>);
    }

    /// A stored operation that differs from the one replayed fails the check against its region's
    /// root, or against the peak above it while the region root is unborn.
    async fn corrupt_operation<F: Family>(context: deterministic::Context) {
        let hasher = Standard::<Sha256>::new(Bagging::ForwardFold);
        for leaves in [128, 40, 70] {
            let ops = Operations::new(leaves);
            let tree = replayed::<F>(&context, &ops, &hasher, 5, leaves).await;
            ops.corrupt.store(33, Ordering::Relaxed);
            let pos = F::location_to_position(Location::new(32));
            assert!(
                matches!(
                    tree.get_node(&ops, &hasher, pos).await,
                    Err(merkle::Error::DataCorrupted(_))
                ),
                "{leaves} leaves"
            );
        }
    }

    #[test]
    fn corrupt_operation_mmr() {
        deterministic::Runner::default().start(corrupt_operation::<mmr::Family>);
    }
    #[test]
    fn corrupt_operation_mmb() {
        deterministic::Runner::default().start(corrupt_operation::<mmb::Family>);
    }

    /// After a prune at any boundary, a corrupt operation retained in the boundary's region still
    /// fails a check.
    async fn corrupt_operation_after_prune<F: Family>(context: deterministic::Context) {
        let hasher = Standard::<Sha256>::new(Bagging::ForwardFold);
        let mut ops = Operations::new(100);
        let expected = oracle::<F>(&ops, &hasher);
        for boundary in 1..100 {
            ops.bounds.start = 0;
            let mut tree = replayed::<F>(&context, &ops, &hasher, 5, 100).await;
            let pins = F::nodes_to_pin(Location::new(boundary))
                .map(|p| expected.get_node(p).unwrap())
                .collect();
            tree.prune(Location::new(boundary), pins);
            ops.bounds.start = boundary;
            for corrupt in boundary..((boundary | 31) + 1).min(100) {
                ops.corrupt.store(corrupt, Ordering::Relaxed);
                let pos = F::location_to_position(Location::new(corrupt));
                assert!(
                    matches!(
                        tree.get_node(&ops, &hasher, pos).await,
                        Err(merkle::Error::DataCorrupted(_))
                    ),
                    "boundary {boundary}, corrupt {corrupt}"
                );
            }
            ops.corrupt.store(u64::MAX, Ordering::Relaxed);
        }
    }

    #[test]
    fn corrupt_operation_after_prune_mmr() {
        deterministic::Runner::default().start(corrupt_operation_after_prune::<mmr::Family>);
    }
    #[test]
    fn corrupt_operation_after_prune_mmb() {
        deterministic::Runner::default().start(corrupt_operation_after_prune::<mmb::Family>);
    }
}
