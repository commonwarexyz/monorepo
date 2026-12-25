use crate::{clog, slow};
use commonware_consensus::types::View;
use commonware_p2p::simulated::{Error, Link, Oracle, Receiver, Sender};
use commonware_runtime::{Clock, Quota, deterministic};
use commonware_utils::{Array, NZU32};
use rand::RngExt as _;
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    time::Duration,
};

/// FNV-1a hash for deterministic hashing.
///
/// Uses FNV-1a instead of `DefaultHasher` because `DefaultHasher` is not
/// guaranteed to be stable across Rust versions.
pub fn fnv1a_hash(bytes: &[u8]) -> u64 {
    fnv1a_hash_slices(&[bytes])
}

/// FNV-1a hash for a logical concatenation of byte slices.
pub fn fnv1a_hash_slices(slices: &[&[u8]]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;

    let mut hash = FNV_OFFSET;
    for slice in slices {
        for &byte in *slice {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    hash
}

/// Per-peer rate. Its burst sizes the derived channel capacities, so engines must stay below it
/// for one peer within one second of simulated time.
const TEST_QUOTA: Quota = Quota::per_second(NZU32!(1_024));

#[derive(Clone)]
pub enum Action {
    Link(Link),
    Update(Link),
    Unlink,
}

/// The most nodes a [`SetPartition`] can hold.
pub const MAX_PARTITION_NODES: usize = 8;

/// A set partition of `{0, ..., n - 1}` (`n` at most [`MAX_PARTITION_NODES`])
/// stored as block-id assignments in canonical form: each new block is
/// numbered sequentially as it first appears. Two nodes can communicate iff
/// they share a block id. The `n = 4` table [`Self::N4`] lists all Bell(4) = 15
/// canonical partitions of four nodes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SetPartition {
    /// Number of nodes.
    len: u8,
    /// Block id of each node; the slots at and above `len` are zero.
    blocks: [u8; MAX_PARTITION_NODES],
}

impl SetPartition {
    /// All 15 canonical set partitions of `{0, 1, 2, 3}` in canonical form
    /// (each new block is numbered sequentially as it appears).
    ///
    /// Index 0 is the trivial single-block partition (= fully connected);
    /// index 14 is the all-singleton "Isolated" partition.
    pub const N4: [Self; 15] = [
        Self::four([0, 0, 0, 0]), // {{0,1,2,3}}      - trivial / fully connected
        Self::four([0, 0, 0, 1]), // {{0,1,2},{3}}
        Self::four([0, 0, 1, 0]), // {{0,1,3},{2}}
        Self::four([0, 1, 0, 0]), // {{0,2,3},{1}}
        Self::four([0, 1, 1, 1]), // {{0},{1,2,3}}
        Self::four([0, 0, 1, 1]), // {{0,1},{2,3}}
        Self::four([0, 1, 0, 1]), // {{0,2},{1,3}}
        Self::four([0, 1, 1, 0]), // {{0,3},{1,2}}
        Self::four([0, 0, 1, 2]), // {{0,1},{2},{3}}
        Self::four([0, 1, 0, 2]), // {{0,2},{1},{3}}
        Self::four([0, 1, 2, 0]), // {{0,3},{1},{2}}
        Self::four([0, 1, 1, 2]), // {{0},{1,2},{3}}
        Self::four([0, 1, 2, 1]), // {{0},{1,3},{2}}
        Self::four([0, 1, 2, 2]), // {{0},{1},{2,3}}
        Self::four([0, 1, 2, 3]), // {{0},{1},{2},{3}} - Isolated
    ];

    /// A four-node partition from canonical block ids.
    const fn four(blocks: [u8; 4]) -> Self {
        Self {
            len: 4,
            blocks: [blocks[0], blocks[1], blocks[2], blocks[3], 0, 0, 0, 0],
        }
    }

    /// Returns the canonical partition at index `idx` in `N4`.
    pub const fn n4(idx: usize) -> Self {
        Self::N4[idx]
    }

    /// The partition with block ids `blocks` (node `i` in block `blocks[i]`),
    /// renumbered into canonical form: the first block to appear is 0, the next
    /// new one 1, and so on.
    ///
    /// # Panics
    ///
    /// Panics if `blocks` is empty or holds more than [`MAX_PARTITION_NODES`]
    /// nodes.
    pub fn from_blocks(blocks: &[u8]) -> Self {
        assert!(
            !blocks.is_empty() && blocks.len() <= MAX_PARTITION_NODES,
            "a set partition holds 1 to {MAX_PARTITION_NODES} nodes, not {}",
            blocks.len()
        );
        let mut renamed: [Option<u8>; 256] = [None; 256];
        let mut next = 0u8;
        let mut canonical = [0u8; MAX_PARTITION_NODES];
        for (slot, &block) in canonical.iter_mut().zip(blocks) {
            let id = renamed[usize::from(block)].get_or_insert_with(|| {
                let id = next;
                next += 1;
                id
            });
            *slot = *id;
        }
        Self {
            len: blocks.len() as u8,
            blocks: canonical,
        }
    }

    /// The single-block partition of `n` nodes: every pair is connected.
    ///
    /// # Panics
    ///
    /// Panics if `n` is 0 or above [`MAX_PARTITION_NODES`].
    pub fn connected_all(n: usize) -> Self {
        Self::from_blocks(&vec![0; n])
    }

    /// The all-singleton partition of `n` nodes: no pair is connected.
    ///
    /// # Panics
    ///
    /// Panics if `n` is 0 or above [`MAX_PARTITION_NODES`].
    pub fn isolated_all(n: usize) -> Self {
        let ids: Vec<u8> = (0..n).map(|i| i as u8).collect();
        Self::from_blocks(&ids)
    }

    /// Number of nodes the partition covers.
    pub const fn nodes(&self) -> usize {
        self.len as usize
    }

    /// The canonical block id of each node, in node order.
    pub fn blocks(&self) -> &[u8] {
        &self.blocks[..self.nodes()]
    }

    /// Number of blocks.
    pub fn block_count(&self) -> usize {
        self.blocks()
            .iter()
            .max()
            .map_or(0, |&max| usize::from(max) + 1)
    }

    /// A partition of `n` nodes with at least two blocks, drawn from `rng`.
    ///
    /// For `n = 4` it reads exactly what the strategies' partition draw reads
    /// and returns one of `N4[1..15]`, so a four-node schedule is unchanged.
    /// For `n = 5`, `6` and `7` it picks one of a fixed set of block shapes
    /// uniformly and then assigns the nodes to its blocks in a random order:
    /// - five nodes (quorum 4, `2f + 1 = 3`): 4+1 keeps a quorum on one side,
    ///   3+2 leaves no side a quorum though one holds `2f + 1` nodes, 2+2+1 and
    ///   2+1+1+1 split three or four ways, and 5 singletons isolate every node;
    /// - six nodes (quorum 5, `2f + 1 = 3`): 5+1 keeps a quorum on one side,
    ///   4+2 and 3+3 leave no side a quorum though 4 is above `2f + 1`, 3+2+1
    ///   and 2+2+2 split three ways, and 6 singletons isolate every node;
    /// - seven nodes (quorum 5): 5+2 and 6+1 keep a quorum on one side, 4+3
    ///   leaves no side a quorum, 3+2+2, 3+3+1 and 2+2+2+1 split three or four
    ///   ways, and 7 singletons isolate every node.
    ///
    /// Any other `n` from 2 to [`MAX_PARTITION_NODES`] gets a random block count
    /// from 2 to `n`, with the first two nodes of a random order in different
    /// blocks and every other node in a random block.
    ///
    /// # Panics
    ///
    /// Panics if `n` is below 2 or above [`MAX_PARTITION_NODES`].
    pub fn sample_nontrivial(n: usize, rng: &mut impl rand::Rng) -> Self {
        assert!(
            (2..=MAX_PARTITION_NODES).contains(&n),
            "a non-trivial set partition needs 2 to {MAX_PARTITION_NODES} nodes, not {n}"
        );
        if n == 4 {
            return Self::n4(rng.random_range(1..15));
        }
        let mut order = [0u8; MAX_PARTITION_NODES];
        for (i, slot) in order.iter_mut().enumerate().take(n) {
            *slot = i as u8;
        }
        for i in (1..n).rev() {
            order.swap(i, rng.random_range(0..=i));
        }
        const N5_SHAPES: [&[u8]; 5] = [
            &[4, 1],
            &[3, 2],
            &[2, 2, 1],
            &[2, 1, 1, 1],
            &[1, 1, 1, 1, 1],
        ];
        const N6_SHAPES: [&[u8]; 6] = [
            &[5, 1],
            &[4, 2],
            &[3, 3],
            &[3, 2, 1],
            &[2, 2, 2],
            &[1, 1, 1, 1, 1, 1],
        ];
        const N7_SHAPES: [&[u8]; 7] = [
            &[5, 2],
            &[6, 1],
            &[4, 3],
            &[3, 2, 2],
            &[3, 3, 1],
            &[2, 2, 2, 1],
            &[1, 1, 1, 1, 1, 1, 1],
        ];
        let shapes: &[&[u8]] = match n {
            5 => &N5_SHAPES,
            6 => &N6_SHAPES,
            7 => &N7_SHAPES,
            _ => &[],
        };
        let mut blocks = [0u8; MAX_PARTITION_NODES];
        if !shapes.is_empty() {
            let shape = shapes[rng.random_range(0..shapes.len())];
            let mut position = 0;
            for (block, &size) in shape.iter().enumerate() {
                for &node in &order[position..position + usize::from(size)] {
                    blocks[usize::from(node)] = block as u8;
                }
                position += usize::from(size);
            }
        } else {
            let count = rng.random_range(2..=n) as u8;
            for (rank, &node) in order[..n].iter().enumerate() {
                blocks[usize::from(node)] = match rank {
                    0 => 0,
                    1 => 1,
                    _ => rng.random_range(0..count),
                };
            }
        }
        Self::from_blocks(&blocks[..n])
    }

    /// True iff nodes `i` and `j` are in the same block (and thus permitted
    /// to communicate). Returns false for out-of-range indices.
    pub fn connected(&self, i: usize, j: usize) -> bool {
        let len = self.nodes();
        if i >= len || j >= len {
            return false;
        }
        self.blocks[i] == self.blocks[j]
    }
}

// Prints `SetPartition([0, 0, 1, 2])`: the block ids of the covered nodes only,
// as a tuple struct of the block array prints them.
impl fmt::Debug for SetPartition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SetPartition").field(&self.blocks()).finish()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Partition {
    /// Fully connected, no fault for the run.
    Connected,
    /// One set-partition fault active for the entire run.
    Static(SetPartition),
    /// Round-indexed schedule of set-partition faults; topology reverts to
    /// fully connected outside scheduled views.
    Adaptive(Vec<(View, SetPartition)>),
}

impl Partition {
    /// Returns the active set partition (if any). `Connected` and `Adaptive(_)`
    /// (no active overlay) return `None`, meaning a full mesh.
    pub fn set_partition(&self) -> Option<&SetPartition> {
        match self {
            Partition::Connected | Partition::Adaptive(_) => None,
            Partition::Static(p) => Some(p),
        }
    }

    pub fn is_connected(&self) -> bool {
        matches!(self, Partition::Connected)
    }

    pub fn schedule(&self) -> Option<&[(View, SetPartition)]> {
        match self {
            Partition::Adaptive(schedule) => Some(schedule),
            _ => None,
        }
    }
}

/// Updates an existing directed link in place so in-flight traffic is preserved,
/// adding the link when the pair currently has none.
pub async fn set_link<P: Array, E: Clock>(
    oracle: &Oracle<P, E>,
    sender: P,
    receiver: P,
    link: Link,
) -> Result<(), Error> {
    match oracle
        .update_link(sender.clone(), receiver.clone(), link.clone())
        .await
    {
        Err(Error::LinkMissing) => oracle.add_link(sender, receiver, link).await,
        other => other,
    }
}

pub async fn link_peers<P: Array, E: Clock>(
    oracle: &mut Oracle<P, E>,
    validators: &[P],
    action: Action,
    partition: Option<&SetPartition>,
) {
    for (i1, v1) in validators.iter().enumerate() {
        for (i2, v2) in validators.iter().enumerate() {
            if v2 == v1 {
                continue;
            }
            if let Some(p) = partition
                && !p.connected(i1, i2)
            {
                continue;
            }
            match action {
                Action::Link(ref link) => {
                    oracle
                        .add_link(v1.clone(), v2.clone(), slow::link(i1, i2, link))
                        .await
                        .unwrap();
                }
                Action::Update(ref link) => {
                    set_link(oracle, v1.clone(), v2.clone(), slow::link(i1, i2, link))
                        .await
                        .unwrap();
                }
                Action::Unlink => {
                    oracle.remove_link(v1.clone(), v2.clone()).await.ok();
                }
            }
        }
    }
}

/// How many standard deviations a message's latency can stray from its
/// link's mean. The simulated network draws the latency as `latency + z *
/// jitter`, with `z` standard normal, and the runtime's normal sampler stays
/// below 14 in magnitude: its tail is the logarithm of a uniform draw of at
/// most 53 bits.
const JITTER_SPAN: u32 = 14;

/// The longest latency a message sent on `link` can draw.
pub fn longest_latency(link: &Link) -> Duration {
    link.latency + link.jitter * JITTER_SPAN
}

/// The directed edges a run's network has before any network fault, each with
/// its healthy link. A pair absent from it is never linked: neither a partition
/// change nor a heal adds it.
#[derive(Clone, Debug)]
pub struct BaselineTopology {
    edges: BTreeMap<(usize, usize), Link>,
}

impl BaselineTopology {
    /// Every directed pair of `n` participants, each with `link`.
    pub fn full_mesh(n: usize, link: &Link) -> Self {
        Self::from_edges(
            (0..n)
                .flat_map(|sender| (0..n).map(move |receiver| (sender, receiver)))
                .filter(|(sender, receiver)| sender != receiver)
                .map(|edge| (edge, link.clone())),
        )
    }

    /// The edges of `edges`, each a `(sender, receiver)` pair of participant
    /// indices and its healthy link. A pair of a node with itself is left out.
    pub fn from_edges(edges: impl IntoIterator<Item = ((usize, usize), Link)>) -> Self {
        Self {
            edges: edges
                .into_iter()
                .filter(|((sender, receiver), _)| sender != receiver)
                .collect(),
        }
    }

    /// The healthy link from `sender` to `receiver`, or `None` when the pair
    /// is not an edge.
    pub fn link(&self, sender: usize, receiver: usize) -> Option<&Link> {
        self.edges.get(&(sender, receiver))
    }

    /// Whether `sender` to `receiver` is an edge.
    pub fn contains(&self, sender: usize, receiver: usize) -> bool {
        self.edges.contains_key(&(sender, receiver))
    }

    /// The edges in `(sender, receiver)` order.
    pub fn iter(&self) -> impl Iterator<Item = ((usize, usize), &Link)> {
        self.edges.iter().map(|(edge, link)| (*edge, link))
    }
}

/// Apply a set partition as the full network state over a full mesh of `link`
/// ([`apply_partition_over_topology`] with [`BaselineTopology::full_mesh`]).
pub async fn apply_partition<P: Array, E: Clock>(
    oracle: &Oracle<P, E>,
    validators: &[P],
    partition: Option<&SetPartition>,
    link: &Link,
) {
    apply_partition_over_topology(
        oracle,
        validators,
        &BaselineTopology::full_mesh(validators.len(), link),
        partition,
    )
    .await;
}

/// Apply a set partition as the full network state over `baseline`.
///
/// For every ordered pair (i, j), i != j: ensure a link exists if the pair is an
/// edge of `baseline` and `partition` permits it (updating an existing link in
/// place so in-flight traffic is preserved), and ensure the link is removed
/// otherwise. Used by the round-indexed network fault scheduler to toggle
/// topology mid-run and by the heal at GST. Each link is the edge's healthy
/// link passed through [`slow::link`] and installed by [`slow::install`].
pub async fn apply_partition_over_topology<P: Array, E: Clock>(
    oracle: &Oracle<P, E>,
    validators: &[P],
    baseline: &BaselineTopology,
    partition: Option<&SetPartition>,
) {
    for (i1, v1) in validators.iter().enumerate() {
        for (i2, v2) in validators.iter().enumerate() {
            if i1 == i2 {
                continue;
            }
            match baseline.link(i1, i2) {
                Some(link) if partition.is_none_or(|p| p.connected(i1, i2)) => {
                    slow::install(oracle, validators, i1, i2, link)
                        .await
                        .unwrap();
                }
                _ => {
                    oracle.remove_link(v1.clone(), v2.clone()).await.ok();
                }
            }
        }
    }
}

/// Registers channels 0, 1 and 2 of each validator. Each receiver goes through
/// [`clog::wrap`], so it joins the hold of a clogged run, paced by the clock of
/// `context`.
pub async fn register<P: Array, E: Clock>(
    context: &deterministic::Context,
    oracle: &mut Oracle<P, E>,
    validators: &[P],
) -> HashMap<
    P,
    (
        (Sender<P, E>, clog::Receiver<P>),
        (Sender<P, E>, clog::Receiver<P>),
        (Sender<P, E>, clog::Receiver<P>),
    ),
> {
    register_with(oracle, validators, |key, receiver| {
        clog::wrap(context, key, receiver)
    })
    .await
}

/// Registers channels 0, 1 and 2 of each validator, as [`register`] does, with
/// plain receivers that no clog holds.
pub async fn register_plain<P: Array, E: Clock>(
    context: &deterministic::Context,
    oracle: &mut Oracle<P, E>,
    validators: &[P],
) -> HashMap<
    P,
    (
        (Sender<P, E>, clog::Receiver<P>),
        (Sender<P, E>, clog::Receiver<P>),
        (Sender<P, E>, clog::Receiver<P>),
    ),
> {
    register_with(oracle, validators, |_, receiver| {
        clog::Receiver::plain(context, receiver)
    })
    .await
}

async fn register_with<P: Array, E: Clock>(
    oracle: &mut Oracle<P, E>,
    validators: &[P],
    wrap: impl Fn(&P, Receiver<P>) -> clog::Receiver<P>,
) -> HashMap<
    P,
    (
        (Sender<P, E>, clog::Receiver<P>),
        (Sender<P, E>, clog::Receiver<P>),
        (Sender<P, E>, clog::Receiver<P>),
    ),
> {
    let mut registrations = HashMap::new();
    for validator in validators.iter() {
        let control = oracle.control(validator.clone());
        let pending = control.register(0, TEST_QUOTA).await.unwrap();
        let recovered = control.register(1, TEST_QUOTA).await.unwrap();
        let resolver = control.register(2, TEST_QUOTA).await.unwrap();
        let wrapped = |(sender, receiver)| (sender, wrap(validator, receiver));
        registrations.insert(
            validator.clone(),
            (wrapped(pending), wrapped(recovered), wrapped(resolver)),
        );
    }
    registrations
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::{FuzzRng, TestRng};
    use std::collections::BTreeSet;

    /// The block ids of each four-node partition of `SetPartition::N4`, by
    /// index.
    const N4_BLOCKS: [[u8; 4]; 15] = [
        [0, 0, 0, 0],
        [0, 0, 0, 1],
        [0, 0, 1, 0],
        [0, 1, 0, 0],
        [0, 1, 1, 1],
        [0, 0, 1, 1],
        [0, 1, 0, 1],
        [0, 1, 1, 0],
        [0, 0, 1, 2],
        [0, 1, 0, 2],
        [0, 1, 2, 0],
        [0, 1, 1, 2],
        [0, 1, 2, 1],
        [0, 1, 2, 2],
        [0, 1, 2, 3],
    ];

    mod tuple_debug {
        /// A tuple struct of four block ids, for its derived `Debug`.
        #[derive(Debug)]
        pub(super) struct SetPartition(
            #[allow(dead_code, reason = "read by Debug")] pub(super) [u8; 4],
        );
    }

    #[test]
    fn set_partition_n4_matches_its_block_table() {
        for (idx, blocks) in N4_BLOCKS.iter().enumerate() {
            let partition = SetPartition::n4(idx);
            assert_eq!(partition.nodes(), 4);
            assert_eq!(partition.blocks(), blocks);
            assert_eq!(partition, SetPartition::from_blocks(blocks));
            // A four-node partition prints as a tuple struct of its block ids.
            let tuple = tuple_debug::SetPartition(*blocks);
            assert_eq!(format!("{partition:?}"), format!("{tuple:?}"));
            assert_eq!(format!("{partition:#?}"), format!("{tuple:#?}"));
            for i in 0..6 {
                for j in 0..6 {
                    let expected = i < 4 && j < 4 && blocks[i] == blocks[j];
                    assert_eq!(partition.connected(i, j), expected, "N4[{idx}] ({i}, {j})");
                }
            }
        }
    }

    #[test]
    fn set_partition_from_blocks_canonicalizes_and_bounds() {
        let partition = SetPartition::from_blocks(&[7, 7, 3, 9, 3, 7, 1]);
        assert_eq!(partition.blocks(), &[0, 0, 1, 2, 1, 0, 3]);
        assert_eq!(partition.nodes(), 7);
        assert_eq!(partition.block_count(), 4);
        assert_eq!(partition, SetPartition::from_blocks(&[0, 0, 1, 2, 1, 0, 3]));
        for i in 0..7 {
            assert!(partition.connected(i, i));
            assert!(!partition.connected(i, 7));
            assert!(!partition.connected(7, i));
            for j in 0..7 {
                assert_eq!(partition.connected(i, j), partition.connected(j, i));
                for k in 0..7 {
                    if partition.connected(i, j) && partition.connected(j, k) {
                        assert!(partition.connected(i, k));
                    }
                }
            }
        }
        assert!(partition.connected(0, 5));
        assert!(partition.connected(2, 4));
        assert!(!partition.connected(0, 2));
        assert!(!partition.connected(3, 6));

        let connected = SetPartition::connected_all(7);
        assert_eq!(connected.blocks(), &[0; 7]);
        assert_eq!(connected.block_count(), 1);
        let isolated = SetPartition::isolated_all(7);
        assert_eq!(isolated.blocks(), &[0, 1, 2, 3, 4, 5, 6]);
        assert_eq!(isolated.block_count(), 7);
        assert_eq!(SetPartition::isolated_all(4), SetPartition::n4(14));
        assert_eq!(SetPartition::connected_all(4), SetPartition::n4(0));
        assert_eq!(
            SetPartition::from_blocks(&[5; MAX_PARTITION_NODES]).nodes(),
            MAX_PARTITION_NODES
        );
        assert!(std::panic::catch_unwind(|| SetPartition::from_blocks(&[])).is_err());
        assert!(
            std::panic::catch_unwind(|| SetPartition::from_blocks(&[0; MAX_PARTITION_NODES + 1]))
                .is_err()
        );
    }

    #[test]
    fn sample_nontrivial_n4_reads_as_the_strategy_draw() {
        for seed in 0..64 {
            let bytes: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(31) ^ seed).collect();
            let mut sampled = FuzzRng::new(bytes.clone());
            let mut strategy = FuzzRng::new(bytes);
            let partition = SetPartition::sample_nontrivial(4, &mut sampled);
            assert_eq!(
                partition,
                crate::strategy::sample_network_fault(&mut strategy)
            );
            assert_eq!(sampled.random::<u64>(), strategy.random::<u64>());
        }
    }

    /// The block shapes (block sizes, largest first) of the partitions of `n`
    /// nodes that `sample_nontrivial` draws over 256 fixed seeds, each checked
    /// to cover `n` nodes in canonical form with at least two blocks.
    fn drawn_shapes(n: usize) -> BTreeSet<Vec<u8>> {
        let mut shapes = BTreeSet::new();
        for seed in 0..256 {
            let mut rng = TestRng::new(seed);
            let partition = SetPartition::sample_nontrivial(n, &mut rng);
            assert_eq!(partition.nodes(), n);
            assert_eq!(partition, SetPartition::from_blocks(partition.blocks()));
            assert!(partition.block_count() >= 2, "{partition:?}");
            let mut sizes = vec![0u8; partition.block_count()];
            for &block in partition.blocks() {
                sizes[usize::from(block)] += 1;
            }
            sizes.sort_unstable_by(|a, b| b.cmp(a));
            shapes.insert(sizes);
        }
        shapes
    }

    #[test]
    fn sample_nontrivial_n7_always_splits_seven_nodes() {
        let shapes = drawn_shapes(7);
        let expected: BTreeSet<Vec<u8>> = [
            vec![5, 2],
            vec![6, 1],
            vec![4, 3],
            vec![3, 2, 2],
            vec![3, 3, 1],
            vec![2, 2, 2, 1],
            vec![1; 7],
        ]
        .into_iter()
        .collect();
        assert_eq!(shapes, expected);
    }

    /// Five and six nodes reach every shape of their tables, among them the
    /// cuts that leave no side a quorum: 3+2 of five nodes and 4+2 of six.
    #[test]
    fn sample_nontrivial_n5_and_n6_reach_the_quorum_boundary_shapes() {
        let five: BTreeSet<Vec<u8>> = [
            vec![4, 1],
            vec![3, 2],
            vec![2, 2, 1],
            vec![2, 1, 1, 1],
            vec![1; 5],
        ]
        .into_iter()
        .collect();
        assert_eq!(drawn_shapes(5), five);
        let six: BTreeSet<Vec<u8>> = [
            vec![5, 1],
            vec![4, 2],
            vec![3, 3],
            vec![3, 2, 1],
            vec![2, 2, 2],
            vec![1; 6],
        ]
        .into_iter()
        .collect();
        assert_eq!(drawn_shapes(6), six);
    }

    #[test]
    fn sample_nontrivial_splits_every_supported_size() {
        for n in 2..=MAX_PARTITION_NODES {
            for seed in 0..32 {
                let partition = SetPartition::sample_nontrivial(n, &mut TestRng::new(seed));
                assert_eq!(partition.nodes(), n);
                assert!(partition.block_count() >= 2, "n = {n}: {partition:?}");
            }
            // An exhausted stream still splits.
            let partition = SetPartition::sample_nontrivial(n, &mut FuzzRng::new(Vec::new()));
            assert!(partition.block_count() >= 2, "n = {n}: {partition:?}");
        }
    }
}
