use crate::{clog, slow};
use commonware_consensus::types::View;
use commonware_p2p::simulated::{Error, Link, Oracle, Receiver, Sender};
use commonware_runtime::{Clock, Quota, deterministic};
use commonware_utils::{Array, NZU32};
use std::{
    collections::{BTreeMap, HashMap},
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

/// A set partition of `{0, 1, 2, 3}` (n = 4) stored as block-id assignments.
/// Two nodes can communicate iff they share a block id. Replaces the previous
/// hand-picked `NetworkFault` shapes with a uniform sample over Bell(4) = 15
/// canonical partitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetPartition([u8; 4]);

impl SetPartition {
    /// All 15 canonical set partitions of `{0, 1, 2, 3}` in canonical form
    /// (each new block is numbered sequentially as it appears).
    ///
    /// Index 0 is the trivial single-block partition (= fully connected);
    /// index 14 is the all-singleton "Isolated" partition.
    pub const N4: [Self; 15] = [
        Self([0, 0, 0, 0]), // {{0,1,2,3}}      - trivial / fully connected
        Self([0, 0, 0, 1]), // {{0,1,2},{3}}
        Self([0, 0, 1, 0]), // {{0,1,3},{2}}
        Self([0, 1, 0, 0]), // {{0,2,3},{1}}
        Self([0, 1, 1, 1]), // {{0},{1,2,3}}
        Self([0, 0, 1, 1]), // {{0,1},{2,3}}
        Self([0, 1, 0, 1]), // {{0,2},{1,3}}
        Self([0, 1, 1, 0]), // {{0,3},{1,2}}
        Self([0, 0, 1, 2]), // {{0,1},{2},{3}}
        Self([0, 1, 0, 2]), // {{0,2},{1},{3}}
        Self([0, 1, 2, 0]), // {{0,3},{1},{2}}
        Self([0, 1, 1, 2]), // {{0},{1,2},{3}}
        Self([0, 1, 2, 1]), // {{0},{1,3},{2}}
        Self([0, 1, 2, 2]), // {{0},{1},{2,3}}
        Self([0, 1, 2, 3]), // {{0},{1},{2},{3}} - Isolated
    ];

    /// Returns the canonical partition at index `idx` in `N4`.
    pub const fn n4(idx: usize) -> Self {
        Self::N4[idx]
    }

    /// True iff nodes `i` and `j` are in the same block (and thus permitted
    /// to communicate). Returns false for out-of-range indices.
    pub fn connected(&self, i: usize, j: usize) -> bool {
        if i >= self.0.len() || j >= self.0.len() {
            return false;
        }
        self.0[i] == self.0[j]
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
