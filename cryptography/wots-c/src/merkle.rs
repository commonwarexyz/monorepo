//! Shared epoch Merkle tree, signer state, and chunk-major super-tree primitives.

use crate::{
    consensus::EpochConfig,
    scheme::{Label, SEED_LEN},
    simd::MAX_N,
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, Error as CodecError, FixedSize, MaxEncodeSize, RangeCfg, Read, ReadExt, Write,
    varint::{MAX_U64_VARINT_SIZE, UInt},
};
use commonware_cryptography::{Digest, Hasher, PublicKey as IdentityPublicKey, Secret};
use commonware_parallel::Strategy;
#[cfg(feature = "std")]
use commonware_utils::sync::Mutex;
use commonware_utils::{Participant, bitmap::BitMap};
#[cfg(not(feature = "std"))]
use core::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use core::{
    fmt::Debug,
    hash::Hash,
    marker::PhantomData,
    mem::size_of,
    num::{NonZeroU32, NonZeroUsize},
};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};

/// Maximum one-time keys generated per batch during subtree construction.
const KEYGEN_LEAF_CHUNK: usize = 512;

/// Leaves of the next subtree generated on each signature.
#[cfg(feature = "std")]
const NEXT_SUBTREE_STEP_BATCH: usize = 8;

/// Number of slots covered by each registered subtree root.
#[inline(always)]
pub const fn slots_per_root<E: EpochConfig>() -> usize {
    E::SLOTS / E::NUM_ROOTS
}

/// Scheme-specific key derivation, signing, and recovery hooks for [EpochTreeCore] and
/// `SignerStateCore`.
pub trait EpochKeyEngine: Sized + Send + Sync + 'static {
    /// Fixed-width one-time public key and subtree node representation.
    type Key: Clone
        + Debug
        + Eq
        + Hash
        + AsRef<[u8]>
        + FixedSize
        + Read<Cfg = ()>
        + Write
        + Send
        + Sync
        + 'static;
    /// Fixed-width one-time signature representation.
    type Sig: Clone + Debug + Eq + Hash + FixedSize + Read<Cfg = ()> + Write + Send + Sync + 'static;
    /// Borrowed payload type passed to stateless signing and key recovery.
    type Payload: ?Sized;

    /// Width of a one-time key or subtree node in bytes.
    const NODE_LEN: usize;
    /// Domain separator for internal subtree nodes.
    const DOMAIN_NODE: &'static [u8];
    /// Domain separator for inactive prefix roots.
    const DOMAIN_EMPTY_ROOT: &'static [u8];

    /// Hashes `parts` and returns the truncated node bytes in `[..Self::NODE_LEN]`.
    fn hash_n(parts: &[&[u8]]) -> [u8; MAX_N];

    /// Decodes a key from `raw[..Self::NODE_LEN]`.
    fn decode_key(raw: &[u8]) -> Self::Key;

    /// Derives `count` consecutive one-time public keys starting at `start_counter`.
    fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<Self::Key>;

    /// Signs `payload` statelessly at `counter`.
    fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        payload: &Self::Payload,
    ) -> Self::Sig;

    /// Recovers the one-time public key from `signature` at `counter`.
    fn recover_key(
        label: Label,
        counter: u64,
        payload: &Self::Payload,
        signature: &Self::Sig,
    ) -> Option<Self::Key>;
}

/// Hashes two child nodes inside a per-validator epoch subtree.
#[inline]
pub(crate) fn hash_merkle_node<K: EpochKeyEngine>(
    label: &Label,
    root_idx: u32,
    height: u8,
    node_idx: u32,
    left: &[u8],
    right: &[u8],
) -> [u8; MAX_N] {
    K::hash_n(&[
        K::DOMAIN_NODE,
        label,
        &root_idx.to_le_bytes(),
        &[height],
        &node_idx.to_le_bytes(),
        &left[..K::NODE_LEN],
        &right[..K::NODE_LEN],
    ])
}

/// Derives the distinct placeholder commitment for an inactive prefix root.
#[inline]
pub(crate) fn empty_subtree_root<K: EpochKeyEngine>(label: &Label, root_idx: u32) -> K::Key {
    let raw = K::hash_n(&[K::DOMAIN_EMPTY_ROOT, label, &root_idx.to_le_bytes()]);
    K::decode_key(&raw[..K::NODE_LEN])
}

/// Reconstructs `(root_idx, root_bytes)` for `slot` and `leaf` using `path`.
#[inline]
pub fn compute_merkle_root_from_path<K: EpochKeyEngine, E: EpochConfig>(
    label: &Label,
    slot: u32,
    leaf: &[u8],
    path: &[K::Key],
) -> Option<(usize, [u8; MAX_N])> {
    let slot_usize = slot as usize;
    if slot_usize >= E::SLOTS || path.len() != E::SUBTREE_HEIGHT {
        return None;
    }
    let per_root = slots_per_root::<E>();
    let root_idx = slot_usize / per_root;
    let mut idx = (slot_usize % per_root) as u32;

    let mut cur = [0u8; MAX_N];
    cur[..K::NODE_LEN].copy_from_slice(&leaf[..K::NODE_LEN]);
    for (h, sib) in path.iter().enumerate() {
        let is_right = (idx & 1) == 1;
        idx >>= 1;
        cur = if is_right {
            hash_merkle_node::<K>(
                label,
                root_idx as u32,
                (h + 1) as u8,
                idx,
                sib.as_ref(),
                &cur[..K::NODE_LEN],
            )
        } else {
            hash_merkle_node::<K>(
                label,
                root_idx as u32,
                (h + 1) as u8,
                idx,
                &cur[..K::NODE_LEN],
                sib.as_ref(),
            )
        };
    }
    Some((root_idx, cur))
}

/// Verifies that `leaf` and `path` authenticate `slot` against `roots[root_idx]`.
#[inline]
pub fn verify_merkle_path<K: EpochKeyEngine, E: EpochConfig>(
    label: &Label,
    roots: &[K::Key],
    slot: u32,
    leaf: &[u8],
    path: &[K::Key],
) -> bool {
    compute_merkle_root_from_path::<K, E>(label, slot, leaf, path)
        .is_some_and(|(root_idx, cur)| cur[..K::NODE_LEN] == *roots[root_idx].as_ref())
}

/// Packed subtree of `2 * B - 1` nodes, each `K::NODE_LEN` bytes, where `B = SLOTS / NUM_ROOTS`.
///
/// ```text
///   leaves      first parents             root
///   0 .. B   |  B .. B + B/2  |  ...  |  2*B - 2
/// ```
#[derive(Clone)]
struct FlatSubtree<K: EpochKeyEngine, E: EpochConfig> {
    #[cfg(feature = "std")]
    root_idx: usize,
    nodes: Vec<u8>,
    _marker: PhantomData<(K, E)>,
}

impl<K: EpochKeyEngine, E: EpochConfig> FlatSubtree<K, E> {
    fn from_leaves(label: &Label, root_idx: usize, leaves: Vec<u8>) -> Self {
        let n = K::NODE_LEN;
        let per_root = slots_per_root::<E>();
        debug_assert_eq!(leaves.len(), per_root * n);
        let total_nodes = 2 * per_root - 1;
        let mut nodes = vec![0u8; total_nodes * n];
        nodes[..per_root * n].copy_from_slice(&leaves);

        let mut prev_off = 0usize;
        let mut prev_len = per_root;
        for h in 1..=E::SUBTREE_HEIGHT {
            let cur_off = prev_off + prev_len;
            let cur_len = prev_len >> 1;
            for i in 0..cur_len {
                let left_start = (prev_off + 2 * i) * n;
                let right_start = (prev_off + 2 * i + 1) * n;
                let parent = hash_merkle_node::<K>(
                    label,
                    root_idx as u32,
                    h as u8,
                    i as u32,
                    &nodes[left_start..left_start + n],
                    &nodes[right_start..right_start + n],
                );
                let dst = (cur_off + i) * n;
                nodes[dst..dst + n].copy_from_slice(&parent[..n]);
            }
            prev_off = cur_off;
            prev_len = cur_len;
        }
        Self {
            #[cfg(feature = "std")]
            root_idx,
            nodes,
            _marker: PhantomData,
        }
    }

    fn build(seed: &[u8; SEED_LEN], label: Label, root_idx: usize) -> Self {
        let n = K::NODE_LEN;
        let per_root = slots_per_root::<E>();
        let base_slot = (root_idx * per_root) as u64;
        let mut leaves = vec![0u8; per_root * n];
        let mut done = 0usize;
        while done < per_root {
            let chunk = (per_root - done).min(KEYGEN_LEAF_CHUNK);
            let pks = K::public_keys_batch(seed, label, base_slot + done as u64, chunk);
            for (k, pk) in pks.iter().enumerate() {
                let off = (done + k) * n;
                leaves[off..off + n].copy_from_slice(pk.as_ref());
            }
            done += chunk;
        }
        Self::from_leaves(&label, root_idx, leaves)
    }

    fn root(&self) -> K::Key {
        let n = K::NODE_LEN;
        let start = self.nodes.len() - n;
        K::decode_key(&self.nodes[start..])
    }

    fn merkle_path(&self, leaf_idx: usize) -> E::Path<K::Key> {
        let n = K::NODE_LEN;
        let per_root = slots_per_root::<E>();
        let mut level_off = 0usize;
        let mut level_len = per_root;
        let mut idx = leaf_idx;
        E::build_path(|_| {
            let sib = idx ^ 1;
            let start = (level_off + sib) * n;
            let node = K::decode_key(&self.nodes[start..start + n]);
            level_off += level_len;
            level_len >>= 1;
            idx >>= 1;
            node
        })
    }
}

fn compute_subtree_root<K: EpochKeyEngine, E: EpochConfig>(
    seed: &[u8; SEED_LEN],
    label: Label,
    root_idx: usize,
) -> K::Key {
    let n = K::NODE_LEN;
    let per_root = slots_per_root::<E>();
    let base_slot = (root_idx * per_root) as u64;
    let mut level = vec![0u8; per_root * n];
    let mut done = 0usize;
    while done < per_root {
        let chunk = (per_root - done).min(KEYGEN_LEAF_CHUNK);
        let pks = K::public_keys_batch(seed, label, base_slot + done as u64, chunk);
        for (k, pk) in pks.iter().enumerate() {
            let off = (done + k) * n;
            level[off..off + n].copy_from_slice(pk.as_ref());
        }
        done += chunk;
    }

    let mut cur_len = per_root;
    for h in 1..=E::SUBTREE_HEIGHT {
        let next_len = cur_len >> 1;
        for i in 0..next_len {
            let parent = hash_merkle_node::<K>(
                &label,
                root_idx as u32,
                h as u8,
                i as u32,
                &level[2 * i * n..(2 * i + 1) * n],
                &level[(2 * i + 1) * n..(2 * i + 2) * n],
            );
            level[i * n..(i + 1) * n].copy_from_slice(&parent[..n]);
        }
        cur_len = next_len;
    }
    K::decode_key(&level[..n])
}

/// Shared validator epoch tree storage backing `EpochTree` in both WOTS+C and QUASI.
pub struct EpochTreeCore<K: EpochKeyEngine, E: EpochConfig> {
    seed: Secret<[u8; SEED_LEN]>,
    label: Label,
    roots: Vec<K::Key>,
    active_roots: NonZeroUsize,
    verified_roots: bool,
    #[cfg(feature = "std")]
    initial_subtree: FlatSubtree<K, E>,
    _epoch: PhantomData<E>,
}

impl<K: EpochKeyEngine, E: EpochConfig> EpochTreeCore<K, E> {
    /// Builds `active_roots` subtrees and fills unused entries with distinct empty commitments.
    pub fn build_prefix(
        seed: [u8; SEED_LEN],
        label: Label,
        active_roots: NonZeroUsize,
        strategy: &impl Strategy,
    ) -> Self {
        let count = active_roots.get();
        assert!(
            count <= E::NUM_ROOTS,
            "active_roots must not exceed E::NUM_ROOTS"
        );

        let mut roots = Vec::with_capacity(E::NUM_ROOTS);
        let initial_subtree = if E::SUBTREE_HEIGHT == 0 {
            // Pure slot-major: batch keys in SIMD-wide chunks directly across active slots.
            let chunk_starts: Vec<(usize, usize)> = (0..count)
                .step_by(KEYGEN_LEAF_CHUNK)
                .map(|start| (start, (count - start).min(KEYGEN_LEAF_CHUNK)))
                .collect();
            let chunks = strategy.map_collect_vec(&chunk_starts, |&(start, len)| {
                K::public_keys_batch(&seed, label, start as u64, len)
            });
            for chunk in chunks {
                roots.extend(chunk);
            }
            FlatSubtree::<K, E>::from_leaves(&label, 0, roots[0].as_ref().to_vec())
        } else {
            let initial_subtree = FlatSubtree::<K, E>::build(&seed, label, 0);
            roots.push(initial_subtree.root());
            if count > 1 {
                let rest: Vec<usize> = (1..count).collect();
                let tail_roots = strategy
                    .map_collect_vec(&rest, |&r| compute_subtree_root::<K, E>(&seed, label, r));
                roots.extend(tail_roots);
            }
            initial_subtree
        };

        for r in count..E::NUM_ROOTS {
            roots.push(empty_subtree_root::<K>(&label, r as u32));
        }

        #[cfg(not(feature = "std"))]
        let _ = initial_subtree;
        Self {
            seed: Secret::new(seed),
            label,
            roots,
            active_roots,
            verified_roots: true,
            #[cfg(feature = "std")]
            initial_subtree,
            _epoch: PhantomData,
        }
    }

    /// Restores a tree with signing limited to the first `active_roots` subtrees.
    pub fn from_roots_prefix(
        seed: [u8; SEED_LEN],
        label: Label,
        roots: Vec<K::Key>,
        active_roots: NonZeroUsize,
    ) -> Option<Self> {
        let count = active_roots.get();
        if roots.len() != E::NUM_ROOTS || count > E::NUM_ROOTS {
            return None;
        }
        if (0..count).any(|r| roots[r] == empty_subtree_root::<K>(&label, r as u32)) {
            return None;
        }

        let initial_subtree = FlatSubtree::<K, E>::build(&seed, label, 0);
        if initial_subtree.root() != roots[0] {
            return None;
        }
        Some(Self {
            seed: Secret::new(seed),
            label,
            roots,
            active_roots,
            verified_roots: E::SUBTREE_HEIGHT > 0 || count == 1,
            #[cfg(feature = "std")]
            initial_subtree,
            _epoch: PhantomData,
        })
    }

    /// Returns the per-epoch label.
    pub const fn label(&self) -> Label {
        self.label
    }

    /// Returns the registered roots slice.
    pub fn roots(&self) -> &[K::Key] {
        &self.roots
    }

    /// Returns the number of active subtrees backed by real keys.
    pub const fn active_roots(&self) -> NonZeroUsize {
        self.active_roots
    }

    /// Returns the maximum number of signing slots available in this tree.
    pub const fn max_slots(&self) -> usize {
        self.active_roots.get() * slots_per_root::<E>()
    }
}

#[cfg(feature = "std")]
struct SlidingState<K: EpochKeyEngine, E: EpochConfig> {
    next_slot: u64,
    current: FlatSubtree<K, E>,
    previous: Option<FlatSubtree<K, E>>,
    next_root_idx: usize,
    next_leaves: Vec<u8>,
    next_built: usize,
}

#[cfg(feature = "std")]
impl<K: EpochKeyEngine, E: EpochConfig> SlidingState<K, E> {
    fn new(initial: FlatSubtree<K, E>, active_roots: usize) -> Self {
        let per_root = slots_per_root::<E>();
        let next_leaves = if E::SUBTREE_HEIGHT > 0 && active_roots > 1 {
            vec![0u8; per_root * K::NODE_LEN]
        } else {
            Vec::new()
        };
        Self {
            next_slot: 0,
            current: initial,
            previous: None,
            next_root_idx: 1,
            next_leaves,
            next_built: 0,
        }
    }

    fn subtree(
        &mut self,
        seed: &[u8; SEED_LEN],
        label: Label,
        roots: &[K::Key],
        active_roots: usize,
        target_root: usize,
        assigned: bool,
    ) -> Option<&FlatSubtree<K, E>> {
        if self.current.root_idx == target_root {
            return Some(&self.current);
        }
        if self
            .previous
            .as_ref()
            .is_some_and(|s| s.root_idx == target_root)
        {
            return self.previous.as_ref();
        }

        let per_root = slots_per_root::<E>();
        let n = K::NODE_LEN;

        let new_subtree = if target_root == self.next_root_idx && !self.next_leaves.is_empty() {
            if self.next_built < per_root {
                let base_slot = (target_root * per_root) as u64;
                let mut done = self.next_built;
                while done < per_root {
                    let chunk = (per_root - done).min(KEYGEN_LEAF_CHUNK);
                    let pks = K::public_keys_batch(seed, label, base_slot + done as u64, chunk);
                    for (k, pk) in pks.iter().enumerate() {
                        let off = (done + k) * n;
                        self.next_leaves[off..off + n].copy_from_slice(pk.as_ref());
                    }
                    done += chunk;
                }
            }
            let leaves = core::mem::take(&mut self.next_leaves);
            FlatSubtree::<K, E>::from_leaves(&label, target_root, leaves)
        } else {
            FlatSubtree::<K, E>::build(seed, label, target_root)
        };

        if new_subtree.root() != roots[target_root] {
            return None;
        }

        let old = core::mem::replace(&mut self.current, new_subtree);
        self.previous = assigned.then_some(old);
        self.next_root_idx = target_root + 1;
        self.next_built = 0;
        if self.next_root_idx < active_roots {
            if self.next_leaves.len() != per_root * n {
                self.next_leaves = vec![0u8; per_root * n];
            }
        } else {
            self.next_leaves.clear();
        }
        Some(&self.current)
    }

    fn step_next_subtree_batch(
        &mut self,
        seed: &[u8; SEED_LEN],
        label: Label,
        active_roots: usize,
        max_leaves: usize,
    ) -> usize {
        if E::SUBTREE_HEIGHT == 0 {
            return 0;
        }
        let per_root = slots_per_root::<E>();
        if max_leaves == 0
            || self.next_root_idx >= active_roots
            || self.next_built >= per_root
            || self.next_leaves.is_empty()
        {
            return 0;
        }

        let total = (per_root - self.next_built).min(max_leaves);
        let n = K::NODE_LEN;
        let mut built = 0;
        while built < total {
            let count = (total - built).min(KEYGEN_LEAF_CHUNK);
            let start_slot = (self.next_root_idx * per_root + self.next_built) as u64;
            let pks = K::public_keys_batch(seed, label, start_slot, count);
            for (k, pk) in pks.iter().enumerate() {
                let off = (self.next_built + k) * n;
                self.next_leaves[off..off + n].copy_from_slice(pk.as_ref());
            }
            self.next_built += count;
            built += count;
        }
        built
    }
}

/// Signature and Merkle path produced by [SlotSignerCore].
pub type SignedVote<K, E> = (
    <K as EpochKeyEngine>::Sig,
    <E as EpochConfig>::Path<<K as EpochKeyEngine>::Key>,
);

/// Slot, signature, and Merkle path produced by [CounterSignerCore].
pub type CounterSignedVote<K, E> = (
    u32,
    <K as EpochKeyEngine>::Sig,
    <E as EpochConfig>::Path<<K as EpochKeyEngine>::Key>,
);

/// Signer records and Merkle sibling digests returned by [ChunkMajorCore::prove].
pub type ChunkProofParts<P, H> = (Vec<ChunkSignerProof<P>>, Vec<<H as Hasher>::Digest>);

/// Internal stateful signer engine shared by [CounterSignerCore] and [SlotSignerCore].
struct SignerStateCore<K: EpochKeyEngine, E: EpochConfig> {
    index: Participant,
    seed: Secret<[u8; SEED_LEN]>,
    label: Label,
    roots: Vec<K::Key>,
    active_roots: usize,
    max_slots: u32,
    verified_roots: bool,
    #[cfg(feature = "std")]
    sliding: Mutex<SlidingState<K, E>>,
    #[cfg(not(feature = "std"))]
    next_slot: AtomicU32,
    _epoch: PhantomData<E>,
}

impl<K: EpochKeyEngine, E: EpochConfig> Debug for SignerStateCore<K, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignerState")
            .field("index", &self.index)
            .field("active_roots", &self.active_roots)
            .field("max_slots", &self.max_slots)
            .finish()
    }
}

impl<K: EpochKeyEngine, E: EpochConfig> SignerStateCore<K, E> {
    fn new(index: Participant, tree: EpochTreeCore<K, E>) -> Self {
        let max_slots = u32::try_from(tree.max_slots()).expect("the slot count must fit in u32");
        let active_roots = tree.active_roots.get();
        #[cfg(feature = "std")]
        let sliding = Mutex::new(SlidingState::new(tree.initial_subtree, active_roots));
        Self {
            index,
            seed: tree.seed,
            label: tree.label,
            roots: tree.roots,
            active_roots,
            max_slots,
            verified_roots: tree.verified_roots,
            #[cfg(feature = "std")]
            sliding,
            #[cfg(not(feature = "std"))]
            next_slot: AtomicU32::new(0),
            _epoch: PhantomData,
        }
    }

    const fn index(&self) -> Participant {
        self.index
    }

    const fn max_slots(&self) -> u32 {
        self.max_slots
    }

    fn disable(&self) {
        #[cfg(feature = "std")]
        {
            self.sliding.lock().next_slot = u64::from(self.max_slots);
        }
        #[cfg(not(feature = "std"))]
        {
            self.next_slot.store(self.max_slots, AtomicOrdering::SeqCst);
        }
    }

    fn prepare_next_subtree(&self, max_leaves: usize) -> usize {
        #[cfg(feature = "std")]
        {
            if E::SUBTREE_HEIGHT == 0 {
                return 0;
            }
            let mut guard = self.sliding.lock();
            self.seed.expose(|s| {
                guard.step_next_subtree_batch(s, self.label, self.active_roots, max_leaves)
            })
        }
        #[cfg(not(feature = "std"))]
        {
            let _ = max_leaves;
            0
        }
    }

    fn sign(
        &self,
        requested: Option<u32>,
        payload: &K::Payload,
    ) -> Option<CounterSignedVote<K, E>> {
        let per_root = slots_per_root::<E>();
        #[cfg(feature = "std")]
        let (slot, path) = {
            let mut guard = self.sliding.lock();
            if guard.next_slot >= u64::from(self.max_slots) {
                return None;
            }
            let slot = requested.unwrap_or(guard.next_slot as u32);
            if slot >= self.max_slots {
                return None;
            }

            let path = if E::SUBTREE_HEIGHT == 0 {
                E::build_path(|_| unreachable!("SUBTREE_HEIGHT is zero"))
            } else {
                let root_idx = slot as usize / per_root;
                let leaf_idx = slot as usize % per_root;
                let path = self.seed.expose(|s| {
                    guard
                        .subtree(
                            s,
                            self.label,
                            &self.roots,
                            self.active_roots,
                            root_idx,
                            requested.is_some(),
                        )
                        .map(|subtree| subtree.merkle_path(leaf_idx))
                });
                let Some(path) = path else {
                    guard.next_slot = u64::from(self.max_slots);
                    return None;
                };

                if guard.current.root_idx == root_idx && guard.next_built <= leaf_idx {
                    self.seed.expose(|s| {
                        guard.step_next_subtree_batch(
                            s,
                            self.label,
                            self.active_roots,
                            NEXT_SUBTREE_STEP_BATCH,
                        );
                    });
                }
                path
            };
            if requested.is_none() {
                guard.next_slot += 1;
            }
            (slot, path)
        };

        #[cfg(not(feature = "std"))]
        let (slot, path) = {
            let slot = match requested {
                Some(slot)
                    if slot < self.max_slots && self.next_slot() < u64::from(self.max_slots) =>
                {
                    slot
                }
                Some(_) => return None,
                None => self
                    .next_slot
                    .try_update(AtomicOrdering::SeqCst, AtomicOrdering::SeqCst, |cur| {
                        (cur < self.max_slots).then(|| cur + 1)
                    })
                    .ok()?,
            };

            let path = if E::SUBTREE_HEIGHT == 0 {
                E::build_path(|_| unreachable!("SUBTREE_HEIGHT is zero"))
            } else {
                let root_idx = slot as usize / per_root;
                let leaf_idx = slot as usize % per_root;
                let subtree = self
                    .seed
                    .expose(|s| FlatSubtree::<K, E>::build(s, self.label, root_idx));
                if subtree.root() != self.roots[root_idx] {
                    self.next_slot.store(self.max_slots, AtomicOrdering::SeqCst);
                    return None;
                }
                subtree.merkle_path(leaf_idx)
            };
            (slot, path)
        };

        // Run stateless signing outside the lock.
        let signature = self
            .seed
            .expose(|s| K::sign_stateless(s, self.label, u64::from(slot), payload));
        if E::SUBTREE_HEIGHT == 0 && !self.verified_roots {
            // Verify restored height-zero roots lazily outside the lock and fail closed on mismatch.
            if K::recover_key(self.label, u64::from(slot), payload, &signature)
                != Some(self.roots[slot as usize].clone())
            {
                self.disable();
                return None;
            }
        }
        Some((slot, signature, path))
    }

    fn recover_slot(&self, slot: u64) {
        let next = slot.saturating_add(1);
        #[cfg(feature = "std")]
        {
            let mut guard = self.sliding.lock();
            if next > guard.next_slot {
                guard.next_slot = next;
            }
        }
        #[cfg(not(feature = "std"))]
        {
            let next_u32 = u32::try_from(next).unwrap_or(u32::MAX);
            self.next_slot.fetch_max(next_u32, AtomicOrdering::SeqCst);
        }
    }

    /// Returns the cached current and previous subtree indices for white-box tests.
    #[cfg(all(test, feature = "std"))]
    pub(crate) fn cached_root_indices(&self) -> (usize, Option<usize>) {
        let cache = self.sliding.lock();
        (
            cache.current.root_idx,
            cache.previous.as_ref().map(|s| s.root_idx),
        )
    }

    fn next_slot(&self) -> u64 {
        #[cfg(feature = "std")]
        {
            self.sliding.lock().next_slot
        }
        #[cfg(not(feature = "std"))]
        {
            u64::from(self.next_slot.load(AtomicOrdering::SeqCst))
        }
    }
}

/// Counter-order one-time signer spending slots monotonically from `0` to `max_slots - 1`.
pub struct CounterSignerCore<K: EpochKeyEngine, E: EpochConfig> {
    state: SignerStateCore<K, E>,
}

impl<K: EpochKeyEngine, E: EpochConfig> Debug for CounterSignerCore<K, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.state.fmt(f)
    }
}

impl<K: EpochKeyEngine, E: EpochConfig> CounterSignerCore<K, E> {
    /// Initializes a counter-order signer from a validated [EpochTreeCore].
    pub fn new(index: Participant, tree: EpochTreeCore<K, E>) -> Self {
        Self {
            state: SignerStateCore::new(index, tree),
        }
    }

    /// Registered participant index of this signer.
    pub const fn index(&self) -> Participant {
        self.state.index()
    }

    /// Maximum number of active signing slots.
    pub const fn max_slots(&self) -> u32 {
        self.state.max_slots()
    }

    /// Precomputes up to `max_leaves` leaves of the next subtree (no-op when `HEIGHT == 0`).
    pub fn prepare_next_subtree(&self, max_leaves: usize) -> usize {
        self.state.prepare_next_subtree(max_leaves)
    }

    /// Reserves and signs the next unused counter slot.
    pub fn sign(&self, payload: &K::Payload) -> Option<CounterSignedVote<K, E>> {
        self.state.sign(None, payload)
    }

    /// Advances the counter floor monotonically past `slot`.
    pub fn recover_slot(&self, slot: u64) {
        self.state.recover_slot(slot);
    }

    /// Returns the next counter slot index.
    pub fn next_slot(&self) -> u64 {
        self.state.next_slot()
    }
}

/// Assigned-slot one-time signer enforcing single-use per slot with an owned spent bitmap.
pub struct SlotSignerCore<K: EpochKeyEngine, E: EpochConfig> {
    state: SignerStateCore<K, E>,
    spent: BitMap,
}

impl<K: EpochKeyEngine, E: EpochConfig> Debug for SlotSignerCore<K, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SlotSignerCore")
            .field("state", &self.state)
            .field("spent_count", &self.spent.count_ones())
            .finish()
    }
}

impl<K: EpochKeyEngine, E: EpochConfig> SlotSignerCore<K, E> {
    /// Initializes an assigned-slot signer from a validated [EpochTreeCore].
    pub fn new(index: Participant, tree: EpochTreeCore<K, E>) -> Self {
        let state = SignerStateCore::new(index, tree);
        let spent = BitMap::zeroes(u64::from(state.max_slots()));
        Self { state, spent }
    }

    /// Registered participant index of this signer.
    pub const fn index(&self) -> Participant {
        self.state.index()
    }

    /// Maximum number of active signing slots.
    pub const fn max_slots(&self) -> u32 {
        self.state.max_slots()
    }

    /// Returns whether `slot` is within range and already spent.
    pub fn is_spent(&self, slot: u32) -> bool {
        slot < self.state.max_slots() && self.spent.get(u64::from(slot))
    }

    /// Marks `slot` as spent. Returns `false` if out of range or already spent.
    pub fn mark_spent(&mut self, slot: u32) -> bool {
        let index = u64::from(slot);
        if slot >= self.state.max_slots() || self.spent.get(index) {
            return false;
        }
        self.spent.set(index, true);
        true
    }

    /// Marks `slot` spent and signs `payload` at `slot`.
    pub fn sign(&mut self, slot: u32, payload: &K::Payload) -> Option<SignedVote<K, E>> {
        if !self.mark_spent(slot) {
            return None;
        }
        let (_, sig, path) = self.state.sign(Some(slot), payload)?;
        Some((sig, path))
    }

    /// Returns the cached current and previous subtree indices for white-box tests.
    #[cfg(all(test, feature = "std"))]
    pub(crate) fn cached_root_indices(&self) -> (usize, Option<usize>) {
        self.state.cached_root_indices()
    }

    /// Atomically verifies neither `slot` nor `exclude` is spent, marks both spent, and signs
    /// `payload` at `slot`.
    pub fn sign_exclusive(
        &mut self,
        slot: u32,
        exclude: u32,
        payload: &K::Payload,
    ) -> Option<SignedVote<K, E>> {
        let limit = self.state.max_slots();
        if slot >= limit
            || exclude >= limit
            || self.spent.get(u64::from(slot))
            || self.spent.get(u64::from(exclude))
        {
            return None;
        }
        self.spent.set(u64::from(slot), true);
        self.spent.set(u64::from(exclude), true);
        let (_, sig, path) = self.state.sign(Some(slot), payload)?;
        Some((sig, path))
    }
}

/// Domain separators for one chunk-major super-tree family.
#[derive(Clone, Copy, Debug)]
pub struct SuperTreeDomains {
    /// Commits `(participant_idx, identity, label)`.
    pub signer_meta: &'static [u8],
    /// Commits `(chunk_idx, participant_idx, signer_meta, subtree_root)`.
    pub chunk_leaf: &'static [u8],
    /// Padding leaf inside a chunk tree.
    pub empty_chunk_leaf: &'static [u8],
    /// Internal node inside a chunk tree.
    pub chunk_node: &'static [u8],
    /// Internal node inside the upper chunk tree.
    pub super_node: &'static [u8],
    /// Final super-root binding parameters and participant count.
    pub super_root: &'static [u8],
}

/// Depth of a padded complete binary tree covering `leaves` items.
#[inline(always)]
pub(crate) const fn tree_depth(leaves: u32) -> usize {
    if leaves <= 1 {
        0
    } else {
        (leaves - 1).ilog2() as usize + 1
    }
}

/// Saturating encoded-size bound for a length-prefixed sequence of `count` fixed-width items,
/// reserving the maximum `UInt<u32>` length-prefix width.
#[inline]
pub(crate) const fn max_items_size_saturating(count: usize, item_size: usize) -> usize {
    UInt::<u32>::MAX_ENCODE_SIZE.saturating_add(count.saturating_mul(item_size))
}

/// Upper bound on deduplicated multiproof siblings for `queried` distinct leaves in a complete
/// binary tree over `leaves` elements (padded to the next power of two).
pub(crate) fn single_tree_max_hashes(leaves: u128, queried: u128) -> u128 {
    if leaves <= 1 || queried == 0 {
        return 0;
    }

    let depth = u128::from((leaves - 1).ilog2() + 1);
    let padded = 1u128 << depth;
    let by_depth = queried.saturating_mul(depth);
    (padded / 2)
        .min(padded.saturating_sub(queried))
        .min(by_depth)
}

/// Maximum deduplicated multiproof siblings over any non-empty subset of `participants` leaves.
#[inline]
pub(crate) const fn max_single_tree_hashes_for_committee(participants: u32) -> u128 {
    if participants <= 1 {
        0
    } else {
        1u128 << (tree_depth(participants) - 1)
    }
}

/// Upper bound on validator-major committee multiproof siblings for `signers` validators in a
/// committee of at most `max_participants`.
pub(crate) fn max_validator_proof_hashes(max_participants: usize, signers: usize) -> usize {
    let s = signers.min(max_participants);
    let best = single_tree_max_hashes(max_participants as u128, s as u128);
    usize::try_from(best.min(u128::from(u32::MAX))).unwrap_or(usize::MAX)
}

/// Upper bound on aligned single-chunk multiproof siblings for `signers` validators in a
/// committee of at most `max_participants`.
pub(crate) fn max_aligned_proof_hashes<E: EpochConfig>(
    max_participants: usize,
    signers: usize,
) -> usize {
    if max_participants == 0 || signers == 0 {
        return 0;
    }
    let s = signers.min(max_participants);
    let val = single_tree_max_hashes(max_participants as u128, s as u128);
    let upper = u128::from(E::NUM_ROOTS.trailing_zeros());
    let best = val.saturating_add(upper);
    usize::try_from(best.min(u128::from(u32::MAX))).unwrap_or(usize::MAX)
}

/// Upper bound on aligned single-chunk multiproof siblings over any valid signer count in
/// `1..=participants`.
pub(crate) fn max_aligned_proof_hashes_for_committee<E: EpochConfig>(participants: u32) -> usize {
    if participants == 0 {
        return 0;
    }
    let val = max_single_tree_hashes_for_committee(participants);
    let upper = u128::from(E::NUM_ROOTS.trailing_zeros());
    let best = val.saturating_add(upper);
    usize::try_from(best.min(u128::from(u32::MAX))).unwrap_or(usize::MAX)
}

/// Commits to a validator's participant index, identity key, and epoch label.
#[inline]
pub fn hash_signer_meta<P: IdentityPublicKey, H: Hasher>(
    domain: &[u8],
    participant_idx: u32,
    identity: &P,
    label: &Label,
) -> H::Digest {
    let id_bytes = identity.encode();
    let mut prefix = [0u8; MAX_U64_VARINT_SIZE];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(id_bytes.len() as u64).write(&mut cursor);
        MAX_U64_VARINT_SIZE - cursor.len()
    };
    H::hash(&[
        domain,
        &participant_idx.to_le_bytes(),
        &prefix[..prefix_len],
        id_bytes.as_ref(),
        label,
    ])
}

/// Hashes one occupied participant leaf inside chunk `chunk_idx`.
#[inline]
pub fn hash_chunk_leaf<H: Hasher>(
    domain: &[u8],
    chunk_idx: u32,
    participant_idx: u32,
    signer_meta: &H::Digest,
    subtree_root: &[u8],
) -> H::Digest {
    H::hash(&[
        domain,
        &chunk_idx.to_le_bytes(),
        &participant_idx.to_le_bytes(),
        signer_meta,
        subtree_root,
    ])
}

/// Hashes one padding leaf inside chunk `chunk_idx`.
#[inline]
pub(crate) fn hash_empty_chunk_leaf<H: Hasher>(
    domain: &[u8],
    chunk_idx: u32,
    leaf_idx: u32,
) -> H::Digest {
    H::hash(&[domain, &chunk_idx.to_le_bytes(), &leaf_idx.to_le_bytes()])
}

/// Hashes an internal node inside chunk `chunk_idx`.
#[inline]
pub(crate) fn hash_chunk_node<H: Hasher>(
    domain: &[u8],
    chunk_idx: u32,
    height: u8,
    node_idx: u32,
    left: &H::Digest,
    right: &H::Digest,
) -> H::Digest {
    H::hash(&[
        domain,
        &chunk_idx.to_le_bytes(),
        &[height],
        &node_idx.to_le_bytes(),
        left,
        right,
    ])
}

/// Hashes an internal node inside the upper tree over chunks.
#[inline]
pub(crate) fn hash_super_node<H: Hasher>(
    domain: &[u8],
    height: u8,
    node_idx: u32,
    left: &H::Digest,
    right: &H::Digest,
) -> H::Digest {
    H::hash(&[domain, &[height], &node_idx.to_le_bytes(), left, right])
}

/// Binds the upper tree root to canonical scheme parameters and participant count.
#[inline]
pub(crate) fn hash_super_root<H: Hasher>(
    domain: &[u8],
    params: &[u8],
    participants: NonZeroU32,
    chunks_tree_root: &H::Digest,
) -> H::Digest {
    H::hash(&[
        domain,
        params,
        &participants.get().to_le_bytes(),
        chunks_tree_root,
    ])
}

/// Builds a binary Merkle tree over `m` power-of-two leaves using `hash_node` for each parent.
///
/// ```text
///   index     0       1 .. m      m .. 2*m
///            unused   parents      leaves
///   root = nodes[1]
/// ```
pub(crate) fn build_binary_tree<D: Digest>(
    leaves: &[D],
    mut hash_node: impl FnMut(u8, u32, &D, &D) -> D,
) -> Vec<D> {
    let m = leaves.len();
    debug_assert!(m.is_power_of_two());
    let mut nodes = vec![D::EMPTY; 2 * m];
    nodes[m..].copy_from_slice(leaves);
    let depth = m.trailing_zeros() as usize;

    for h in 1..=depth {
        let count = m >> h;
        let start = count;
        for idx in 0..count {
            let k = start + idx;
            let left = nodes[2 * k];
            let right = nodes[2 * k + 1];
            nodes[k] = hash_node(h as u8, idx as u32, &left, &right);
        }
    }
    nodes
}

/// Evaluates a single subtree root inside chunk `chunk_idx` without heap allocation.
fn chunk_subtree_root<H: Hasher>(
    domains: &SuperTreeDomains,
    node_len: usize,
    chunk_idx: u32,
    height: u8,
    node_idx: u32,
    signer_metas: &[Option<H::Digest>],
    chunk_roots: &[u8],
) -> H::Digest {
    if height == 0 {
        let i = node_idx as usize;
        if let Some(Some(meta)) = signer_metas.get(i) {
            let off = i * node_len;
            hash_chunk_leaf::<H>(
                domains.chunk_leaf,
                chunk_idx,
                node_idx,
                meta,
                &chunk_roots[off..off + node_len],
            )
        } else {
            hash_empty_chunk_leaf::<H>(domains.empty_chunk_leaf, chunk_idx, node_idx)
        }
    } else {
        let left = chunk_subtree_root::<H>(
            domains,
            node_len,
            chunk_idx,
            height - 1,
            node_idx * 2,
            signer_metas,
            chunk_roots,
        );
        let right = chunk_subtree_root::<H>(
            domains,
            node_len,
            chunk_idx,
            height - 1,
            node_idx * 2 + 1,
            signer_metas,
            chunk_roots,
        );
        hash_chunk_node::<H>(
            domains.chunk_node,
            chunk_idx,
            height,
            node_idx,
            &left,
            &right,
        )
    }
}

/// Emits canonical multiproof siblings for `indices` inside chunk `chunk_idx`, evaluating only
/// the missing sibling subtrees instead of hashing selected signer branches.
#[allow(clippy::too_many_arguments)]
fn prove_chunk_multiproof_into<H: Hasher>(
    domains: &SuperTreeDomains,
    node_len: usize,
    chunk_idx: u32,
    depth: usize,
    indices: &[u32],
    signer_metas: &[Option<H::Digest>],
    chunk_roots: &[u8],
    proof: &mut Vec<H::Digest>,
) {
    let mut cur: Vec<u32> = indices.to_vec();
    let mut next = Vec::with_capacity(cur.len());

    for h in 0..depth {
        next.clear();
        let mut i = 0;
        while i < cur.len() {
            let idx = cur[i];
            if (idx & 1) == 0 && i + 1 < cur.len() && cur[i + 1] == idx + 1 {
                next.push(idx >> 1);
                i += 2;
            } else {
                proof.push(chunk_subtree_root::<H>(
                    domains,
                    node_len,
                    chunk_idx,
                    h as u8,
                    idx ^ 1,
                    signer_metas,
                    chunk_roots,
                ));
                next.push(idx >> 1);
                i += 1;
            }
        }
        core::mem::swap(&mut cur, &mut next);
    }
}

/// Extracts the Merkle authentication path for one `leaf_idx` from a packed binary `tree`.
pub(crate) fn extract_single_proof<T: Clone>(tree: &[T], leaf_idx: usize) -> Vec<T> {
    let m = tree.len() / 2;
    let depth = m.trailing_zeros() as usize;
    let mut path = Vec::with_capacity(depth);
    let mut k = m + leaf_idx;
    for _ in 0..depth {
        path.push(tree[k ^ 1].clone());
        k >>= 1;
    }
    path
}

/// Appends a canonical deduplicated Merkle multiproof for strictly ascending leaf `indices`.
pub(crate) fn prove_multiproof_into<D: Digest>(tree: &[D], indices: &[u32], proof: &mut Vec<D>) {
    let m = tree.len() / 2;
    let depth = m.trailing_zeros() as usize;
    let mut cur: Vec<u32> = indices.to_vec();
    let mut next = Vec::with_capacity(cur.len());

    for h in 0..depth {
        let level_start = m >> h;
        next.clear();
        let mut i = 0;
        while i < cur.len() {
            let idx = cur[i];
            if (idx & 1) == 0 && i + 1 < cur.len() && cur[i + 1] == idx + 1 {
                next.push(idx >> 1);
                i += 2;
            } else {
                proof.push(tree[level_start + ((idx as usize) ^ 1)]);
                next.push(idx >> 1);
                i += 1;
            }
        }
        core::mem::swap(&mut cur, &mut next);
    }
}

/// Reconstructs one binary Merkle tree root from strictly increasing `(index, digest)` leaves,
/// consuming siblings in canonical order from `proof_iter`.
pub(crate) fn verify_multiproof_from<'a, D: Digest>(
    depth: usize,
    leaves: Vec<(u32, D)>,
    proof_iter: &mut core::slice::Iter<'a, D>,
    mut hash_node: impl FnMut(u8, u32, &D, &D) -> D,
) -> Option<D> {
    if leaves.is_empty() {
        return None;
    }
    let mut cur = leaves;
    let mut next = Vec::with_capacity(cur.len());

    for h in 0..depth {
        let height = (h + 1) as u8;
        next.clear();
        let mut i = 0;
        while i < cur.len() {
            let (idx, hash) = cur[i];
            if (idx & 1) == 0 && i + 1 < cur.len() && cur[i + 1].0 == idx + 1 {
                let parent = hash_node(height, idx >> 1, &hash, &cur[i + 1].1);
                next.push((idx >> 1, parent));
                i += 2;
            } else {
                let sib = proof_iter.next()?;
                let parent = if (idx & 1) == 0 {
                    hash_node(height, idx >> 1, &hash, sib)
                } else {
                    hash_node(height, idx >> 1, sib, &hash)
                };
                next.push((idx >> 1, parent));
                i += 1;
            }
        }
        core::mem::swap(&mut cur, &mut next);
    }

    if cur.len() != 1 || cur[0].0 != 0 {
        return None;
    }
    Some(cur[0].1)
}

/// A light client's trusted committee size and the super-root that binds it.
/// Authenticate both fields together before using the count to decode proofs.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct EpochCommitment<D: Digest> {
    /// Number of validators before padding the tree.
    pub participants: NonZeroU32,
    /// Commitment to the committee, its size and the epoch parameters.
    pub root: D,
}

impl<D: Digest> Write for EpochCommitment<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.participants.write(buf);
        self.root.write(buf);
    }
}

impl<D: Digest> Read for EpochCommitment<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            participants: NonZeroU32::read(buf)?,
            root: D::read(buf)?,
        })
    }
}

impl<D: Digest> FixedSize for EpochCommitment<D> {
    const SIZE: usize = NonZeroU32::SIZE + D::SIZE;
}

/// A light client's trusted committee size and aligned chunk-major super-root.
/// Distinct from validator-major [EpochCommitment] so commitments cannot be mixed across layouts.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct AlignedEpochCommitment<D: Digest> {
    /// Number of validators before padding the chunk trees.
    pub participants: NonZeroU32,
    /// Chunk-major super-root committing to the committee, its size and the epoch parameters.
    pub root: D,
}

impl<D: Digest> Write for AlignedEpochCommitment<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.participants.write(buf);
        self.root.write(buf);
    }
}

impl<D: Digest> Read for AlignedEpochCommitment<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            participants: NonZeroU32::read(buf)?,
            root: D::read(buf)?,
        })
    }
}

impl<D: Digest> FixedSize for AlignedEpochCommitment<D> {
    const SIZE: usize = NonZeroU32::SIZE + D::SIZE;
}

/// Identifies one signing validator and its epoch label inside a chunk-major certificate proof.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ChunkSignerProof<P: IdentityPublicKey> {
    /// Signer's identity public key.
    pub identity: P,
    /// Per-epoch domain-separation label.
    pub label: Label,
}

impl<P: IdentityPublicKey> Write for ChunkSignerProof<P> {
    fn write(&self, buf: &mut impl BufMut) {
        self.identity.write(buf);
        buf.put_slice(&self.label);
    }
}

impl<P: IdentityPublicKey> Read for ChunkSignerProof<P> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            identity: P::read(buf)?,
            label: Label::read(buf)?,
        })
    }
}

impl<P: IdentityPublicKey> FixedSize for ChunkSignerProof<P> {
    const SIZE: usize = P::SIZE + crate::LABEL_LEN;
}

/// Decodes a bounded aligned single-chunk certificate proof.
pub fn read_aligned_proof<P: IdentityPublicKey, D: Digest, E: EpochConfig>(
    buf: &mut impl Buf,
    max_participants: usize,
    expected_signers: Option<usize>,
    context: &'static str,
) -> Result<(Vec<ChunkSignerProof<P>>, Vec<D>), CodecError> {
    let signers_len = usize::read_cfg(buf, &RangeCfg::from(1..=max_participants))?;
    if let Some(expected) = expected_signers
        && signers_len != expected
    {
        return Err(CodecError::Invalid(context, "signer proof count mismatch"));
    }
    let signers = commonware_codec::util::read_fixed_vec(buf, signers_len, &())?;

    let max_hashes = max_aligned_proof_hashes::<E>(max_participants, signers.len());
    let proof_len = usize::read_cfg(buf, &RangeCfg::from(0..=max_hashes))?;
    let proof = commonware_codec::util::read_fixed_vec(buf, proof_len, &())?;
    Ok((signers, proof))
}

/// Generates an arbitrary aligned single-chunk certificate proof with `count` signers.
#[cfg(feature = "arbitrary")]
pub fn arbitrary_aligned_proof<'a, P: IdentityPublicKey, D: Digest, E: EpochConfig>(
    u: &mut arbitrary::Unstructured<'a>,
    count: usize,
) -> arbitrary::Result<(Vec<ChunkSignerProof<P>>, Vec<D>)>
where
    P: arbitrary::Arbitrary<'a>,
    D: arbitrary::Arbitrary<'a>,
{
    let signers = (0..count)
        .map(|_| u.arbitrary())
        .collect::<arbitrary::Result<_>>()?;
    let len = u.int_in_range(0..=max_aligned_proof_hashes::<E>(8, count))?;
    let proof = (0..len)
        .map(|_| u.arbitrary())
        .collect::<arbitrary::Result<_>>()?;
    Ok((signers, proof))
}

/// Shared single-chunk aligned super-tree core backing WOTS+C and QUASI super-trees.
pub struct ChunkMajorCore<P: IdentityPublicKey, H: Hasher> {
    commitment: AlignedEpochCommitment<H::Digest>,
    identities: Vec<P>,
    labels: Vec<Option<Label>>,
    signer_metas: Vec<Option<H::Digest>>,
    chunk_roots_raw: Vec<u8>,
    chunks_tree: Vec<H::Digest>,
    node_len: usize,
    domains: SuperTreeDomains,
}

impl<P: IdentityPublicKey, H: Hasher> Clone for ChunkMajorCore<P, H> {
    fn clone(&self) -> Self {
        Self {
            commitment: self.commitment,
            identities: self.identities.clone(),
            labels: self.labels.clone(),
            signer_metas: self.signer_metas.clone(),
            chunk_roots_raw: self.chunk_roots_raw.clone(),
            chunks_tree: self.chunks_tree.clone(),
            node_len: self.node_len,
            domains: self.domains,
        }
    }
}

impl<P: IdentityPublicKey, H: Hasher> Debug for ChunkMajorCore<P, H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChunkMajorCore")
            .field("commitment", &self.commitment)
            .field("node_len", &self.node_len)
            .finish_non_exhaustive()
    }
}

impl<P: IdentityPublicKey, H: Hasher> ChunkMajorCore<P, H> {
    /// Builds a chunk-major commitment over `identities`, `labels`, and per-validator root
    /// slices (`roots[i]` has length `num_roots` with `node_len`-byte elements).
    #[allow(clippy::too_many_arguments)]
    pub fn build<K: AsRef<[u8]> + Sync>(
        identities: Vec<P>,
        labels: Vec<Label>,
        roots: &[&[K]],
        num_roots: usize,
        node_len: usize,
        params: &[u8],
        domains: SuperTreeDomains,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        if identities.len() != labels.len() || identities.len() != roots.len() {
            return None;
        }
        let registrations: Vec<Option<(Label, &[K])>> = labels
            .into_iter()
            .zip(roots.iter().copied())
            .map(Some)
            .collect();
        Self::build_optional(
            identities,
            &registrations,
            num_roots,
            node_len,
            params,
            domains,
            strategy,
        )
    }

    /// Builds a chunk-major commitment over `identities` with optional per-validator
    /// registrations. Unregistered positions hash to empty chunk leaves.
    #[allow(clippy::too_many_arguments)]
    pub fn build_optional<K: AsRef<[u8]> + Sync>(
        identities: Vec<P>,
        registrations: &[Option<(Label, &[K])>],
        num_roots: usize,
        node_len: usize,
        params: &[u8],
        domains: SuperTreeDomains,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        let n = identities.len();
        if registrations.len() != n
            || num_roots == 0
            || !num_roots.is_power_of_two()
            || node_len == 0
        {
            return None;
        }
        for entry in registrations {
            if let Some((_, participant_roots)) = entry
                && (participant_roots.len() != num_roots
                    || participant_roots
                        .iter()
                        .any(|root| root.as_ref().len() != node_len))
            {
                return None;
            }
        }
        let count = NonZeroU32::new(n.try_into().ok()?)?;
        let padded = n.checked_next_power_of_two()?;
        let val_depth = tree_depth(count.get());
        let digest_bytes = size_of::<H::Digest>();
        if n.checked_mul(digest_bytes)
            .is_none_or(|bytes| bytes > isize::MAX as usize)
        {
            return None;
        }
        if num_roots
            .checked_mul(2)
            .and_then(|nodes| nodes.checked_mul(digest_bytes))
            .is_none_or(|bytes| bytes > isize::MAX as usize)
        {
            return None;
        }
        if num_roots == 1
            && padded
                .checked_mul(2)
                .and_then(|nodes| nodes.checked_mul(digest_bytes))
                .is_none_or(|bytes| bytes > isize::MAX as usize)
        {
            return None;
        }
        let stride = n.checked_mul(node_len)?;
        let total_raw = num_roots.checked_mul(stride)?;
        if total_raw > isize::MAX as usize {
            return None;
        }

        let labels: Vec<Option<Label>> = registrations
            .iter()
            .map(|entry| entry.map(|(label, _)| label))
            .collect();
        let indices: Vec<u32> = (0..n as u32).collect();
        let signer_metas = strategy.map_collect_vec(&indices, |&idx| {
            let i = idx as usize;
            labels[i].as_ref().map(|label| {
                hash_signer_meta::<P, H>(domains.signer_meta, idx, &identities[i], label)
            })
        });

        let mut chunk_roots_raw = vec![0u8; total_raw];
        for (i, entry) in registrations.iter().enumerate() {
            let Some((_, participant_roots)) = entry else {
                continue;
            };
            for (r, root) in participant_roots.iter().enumerate() {
                let off = r * stride + i * node_len;
                chunk_roots_raw[off..off + node_len].copy_from_slice(root.as_ref());
            }
        }

        let chunk_roots: Vec<H::Digest> = if num_roots == 1 {
            let mut leaves = strategy.map_collect_vec(&indices, |&idx| {
                let i = idx as usize;
                signer_metas[i].as_ref().map_or_else(
                    || hash_empty_chunk_leaf::<H>(domains.empty_chunk_leaf, 0, idx),
                    |meta| {
                        let off = i * node_len;
                        hash_chunk_leaf::<H>(
                            domains.chunk_leaf,
                            0,
                            idx,
                            meta,
                            &chunk_roots_raw[off..off + node_len],
                        )
                    },
                )
            });
            leaves.reserve(padded - n);
            for pad_idx in n..padded {
                leaves.push(hash_empty_chunk_leaf::<H>(
                    domains.empty_chunk_leaf,
                    0,
                    pad_idx as u32,
                ));
            }
            vec![
                build_binary_tree(&leaves, |h, node_idx, left, right| {
                    hash_chunk_node::<H>(domains.chunk_node, 0, h, node_idx, left, right)
                })[1],
            ]
        } else {
            let chunk_indices: Vec<usize> = (0..num_roots).collect();
            strategy.map_collect_vec(&chunk_indices, |&r| {
                let start = r * stride;
                chunk_subtree_root::<H>(
                    &domains,
                    node_len,
                    r as u32,
                    val_depth as u8,
                    0,
                    &signer_metas,
                    &chunk_roots_raw[start..start + stride],
                )
            })
        };

        let chunks_tree = build_binary_tree(&chunk_roots, |h, node_idx, left, right| {
            hash_super_node::<H>(domains.super_node, h, node_idx, left, right)
        });

        Some(Self {
            commitment: AlignedEpochCommitment {
                participants: count,
                root: hash_super_root::<H>(domains.super_root, params, count, &chunks_tree[1]),
            },
            identities,
            labels,
            signer_metas,
            chunk_roots_raw,
            chunks_tree,
            node_len,
            domains,
        })
    }

    /// Returns the commitment to authenticate at the epoch boundary.
    pub const fn commitment(&self) -> AlignedEpochCommitment<H::Digest> {
        self.commitment
    }

    /// Proves strictly ascending `(participant_idx, chunk_idx)` pairs that all share one chunk.
    /// Returns `None` if empty, non-ascending, out of range, or spanning more than one chunk.
    pub fn prove(&self, signer_chunks: &[(u32, usize)]) -> Option<ChunkProofParts<P, H>> {
        let &(_, chunk_idx) = signer_chunks.first()?;
        let num_roots = self.chunks_tree.len() / 2;
        if chunk_idx >= num_roots {
            return None;
        }

        let n = self.signer_metas.len();
        let mut signers = Vec::with_capacity(signer_chunks.len());
        let mut indices = Vec::with_capacity(signer_chunks.len());
        let mut prev_signer: Option<u32> = None;
        for &(signer, c) in signer_chunks {
            if c != chunk_idx || prev_signer.is_some_and(|prev| signer <= prev) {
                return None;
            }
            prev_signer = Some(signer);
            let idx = signer as usize;
            if idx >= n {
                return None;
            }
            let label = self.labels[idx]?;
            signers.push(ChunkSignerProof {
                identity: self.identities[idx].clone(),
                label,
            });
            indices.push(signer);
        }

        let val_depth = tree_depth(self.commitment.participants.get());
        let stride = n * self.node_len;
        let start = chunk_idx * stride;
        let mut proof = Vec::new();
        prove_chunk_multiproof_into::<H>(
            &self.domains,
            self.node_len,
            chunk_idx as u32,
            val_depth,
            &indices,
            &self.signer_metas,
            &self.chunk_roots_raw[start..start + stride],
            &mut proof,
        );
        proof.extend(extract_single_proof(&self.chunks_tree, chunk_idx));

        Some((signers, proof))
    }

    /// Verifies recovered `(chunk_idx, participant_idx, leaf)` tuples in strictly ascending
    /// `participant_idx` order against `commitment`. Every signer must belong to the same chunk.
    pub fn verify_leaves(
        commitment: AlignedEpochCommitment<H::Digest>,
        num_roots: usize,
        params: &[u8],
        domains: SuperTreeDomains,
        leaves: &[Option<(u32, u32, H::Digest)>],
        proof: &[H::Digest],
    ) -> bool {
        if num_roots == 0 || !num_roots.is_power_of_two() {
            return false;
        }
        let Some(Some((chunk_idx, _, _))) = leaves.first() else {
            return false;
        };
        let chunk_idx = *chunk_idx;
        if (chunk_idx as usize) >= num_roots {
            return false;
        }

        let participants = commitment.participants.get();
        let mut chunk_leaves = Vec::with_capacity(leaves.len());
        let mut prev_participant: Option<u32> = None;
        for entry in leaves {
            let Some((c, participant_idx, leaf)) = *entry else {
                return false;
            };
            if c != chunk_idx
                || participant_idx >= participants
                || prev_participant.is_some_and(|prev| participant_idx <= prev)
            {
                return false;
            }
            prev_participant = Some(participant_idx);
            chunk_leaves.push((participant_idx, leaf));
        }

        let val_depth = tree_depth(participants);
        let chunks_depth = num_roots.trailing_zeros() as usize;
        let mut proof_iter = proof.iter();
        let Some(chunk_root) = verify_multiproof_from(
            val_depth,
            chunk_leaves,
            &mut proof_iter,
            |h, node_idx, left, right| {
                hash_chunk_node::<H>(domains.chunk_node, chunk_idx, h, node_idx, left, right)
            },
        ) else {
            return false;
        };

        let Some(chunks_root) = verify_multiproof_from(
            chunks_depth,
            vec![(chunk_idx, chunk_root)],
            &mut proof_iter,
            |h, node_idx, left, right| {
                hash_super_node::<H>(domains.super_node, h, node_idx, left, right)
            },
        ) else {
            return false;
        };
        if proof_iter.next().is_some() {
            return false;
        }

        hash_super_root::<H>(
            domains.super_root,
            params,
            commitment.participants,
            &chunks_root,
        ) == commitment.root
    }

    /// Upper bound on the encoded size of an aligned single-chunk certificate proof for
    /// `participants`.
    pub fn max_proof_size<E: EpochConfig>(participants: u32) -> usize {
        let n = participants as usize;
        let max_hashes = max_aligned_proof_hashes_for_committee::<E>(participants);
        max_items_size_saturating(n, ChunkSignerProof::<P>::SIZE)
            .saturating_add(max_items_size_saturating(max_hashes, H::Digest::SIZE))
    }
}
