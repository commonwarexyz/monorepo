//! Shared epoch Merkle tree, signer state, and chunk-major super-tree primitives.

use crate::{
    consensus::EpochConfig,
    scheme::{Label, SEED_LEN},
    simd::MAX_N,
};
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeMap, vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write,
    varint::{MAX_U64_VARINT_SIZE, UInt},
};
use commonware_cryptography::{Digest, Hasher, PublicKey as IdentityPublicKey, Secret};
use commonware_parallel::Strategy;
use commonware_utils::Participant;
#[cfg(feature = "std")]
use commonware_utils::sync::Mutex;
#[cfg(not(feature = "std"))]
use core::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use core::{fmt::Debug, hash::Hash, marker::PhantomData, mem::size_of, num::NonZeroU32};
#[cfg(feature = "std")]
use std::{collections::BTreeMap, vec, vec::Vec};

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
/// [SignerStateCore].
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
pub fn hash_merkle_node<K: EpochKeyEngine>(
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
pub fn empty_subtree_root<K: EpochKeyEngine>(label: &Label, root_idx: u32) -> K::Key {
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
    active_roots: usize,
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
        active_roots: usize,
        strategy: &impl Strategy,
    ) -> Self {
        assert!(
            active_roots >= 1 && active_roots <= E::NUM_ROOTS,
            "active_roots must be in 1..=E::NUM_ROOTS"
        );

        let mut roots = Vec::with_capacity(E::NUM_ROOTS);
        let initial_subtree = if E::SUBTREE_HEIGHT == 0 {
            // Pure slot-major: batch keys in SIMD-wide chunks directly across active slots.
            let chunk_starts: Vec<(usize, usize)> = (0..active_roots)
                .step_by(KEYGEN_LEAF_CHUNK)
                .map(|start| (start, (active_roots - start).min(KEYGEN_LEAF_CHUNK)))
                .collect();
            let chunks = strategy.map_collect_vec(&chunk_starts, |&(start, count)| {
                K::public_keys_batch(&seed, label, start as u64, count)
            });
            for chunk in chunks {
                roots.extend(chunk);
            }
            FlatSubtree::<K, E>::from_leaves(&label, 0, roots[0].as_ref().to_vec())
        } else {
            let initial_subtree = FlatSubtree::<K, E>::build(&seed, label, 0);
            roots.push(initial_subtree.root());
            if active_roots > 1 {
                let rest: Vec<usize> = (1..active_roots).collect();
                let tail_roots = strategy
                    .map_collect_vec(&rest, |&r| compute_subtree_root::<K, E>(&seed, label, r));
                roots.extend(tail_roots);
            }
            initial_subtree
        };

        for r in active_roots..E::NUM_ROOTS {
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
        active_roots: usize,
    ) -> Option<Self> {
        debug_assert_eq!(roots.len(), E::NUM_ROOTS);
        if active_roots == 0 || active_roots > E::NUM_ROOTS {
            return None;
        }
        if (0..active_roots).any(|r| roots[r] == empty_subtree_root::<K>(&label, r as u32)) {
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
            verified_roots: E::SUBTREE_HEIGHT > 0 || active_roots <= 1,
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
    pub const fn active_roots(&self) -> usize {
        self.active_roots
    }

    /// Returns the maximum number of signing slots available in this tree.
    pub const fn max_slots(&self) -> usize {
        self.active_roots * slots_per_root::<E>()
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

        let count = (per_root - self.next_built).min(max_leaves);
        let start_slot = (self.next_root_idx * per_root + self.next_built) as u64;
        let pks = K::public_keys_batch(seed, label, start_slot, count);
        let n = K::NODE_LEN;
        for (k, pk) in pks.iter().enumerate() {
            let off = (self.next_built + k) * n;
            self.next_leaves[off..off + n].copy_from_slice(pk.as_ref());
        }
        self.next_built += count;
        count
    }
}

/// Shared stateful signer engine supporting both counter-order and assigned-slot signing.
pub struct SignerStateCore<K: EpochKeyEngine, E: EpochConfig> {
    /// Registered participant index of this signer.
    pub index: Participant,
    seed: Secret<[u8; SEED_LEN]>,
    label: Label,
    roots: Vec<K::Key>,
    active_roots: usize,
    /// Maximum number of active signing slots.
    pub max_slots: u32,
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
    /// Initializes signer state from a validated [EpochTreeCore].
    pub fn new(index: Participant, tree: EpochTreeCore<K, E>) -> Self {
        let max_slots = u32::try_from(tree.max_slots()).expect("the slot count must fit in u32");
        let active_roots = tree.active_roots;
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

    /// Registered participant index of this signer.
    pub const fn index(&self) -> Participant {
        self.index
    }

    /// Maximum number of active signing slots.
    pub const fn max_slots(&self) -> u32 {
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

    /// Precomputes up to `max_leaves` leaves of the next subtree (no-op when `HEIGHT == 0`).
    pub fn prepare_next_subtree(&self, max_leaves: usize) -> usize {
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

    /// Reserves the next counter slot when `requested` is `None`, or signs at `Some(slot)`
    /// (caller must have already marked `slot` spent).
    pub fn sign(
        &self,
        requested: Option<u32>,
        payload: &K::Payload,
    ) -> Option<(u32, K::Sig, E::Path<K::Key>)> {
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

    /// Advances the counter floor monotonically past `slot`.
    pub fn recover_slot(&self, slot: u64) {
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

    /// Returns the next counter slot index.
    pub fn next_slot(&self) -> u64 {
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
pub const fn tree_depth(leaves: u32) -> usize {
    if leaves <= 1 {
        0
    } else {
        (leaves - 1).ilog2() as usize + 1
    }
}

/// Saturating encoded-size bound for a length-prefixed sequence of `count` fixed-width items.
#[inline]
pub fn max_items_size_saturating(count: usize, item_size: usize) -> usize {
    UInt(count as u64)
        .encode_size()
        .saturating_add(count.saturating_mul(item_size))
}

/// Upper bound on deduplicated multiproof siblings for `queried` distinct leaves in a complete
/// binary tree over `leaves` elements (padded to the next power of two).
pub fn single_tree_max_hashes(leaves: u128, queried: u128) -> u128 {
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

/// Exact upper bound on total multiproof siblings across all active chunk trees and the upper
/// chunk tree for `signers` signing validators in a committee of at most `max_participants`
/// with `num_roots` chunks.
pub fn max_chunk_major_proof_hashes_u128(
    max_participants: u128,
    signers: u128,
    num_roots: u128,
) -> u128 {
    let s = signers.min(max_participants);
    if max_participants == 0 || s == 0 {
        return 0;
    }

    let k_max = s.min(num_roots);
    let eval_k = |k: u128| -> u128 {
        let chunk_hashes = single_tree_max_hashes(num_roots, k);
        let q = s / k;
        let rem = s % k;
        let val_hashes = rem
            .saturating_mul(single_tree_max_hashes(max_participants, q + 1))
            .saturating_add((k - rem).saturating_mul(single_tree_max_hashes(max_participants, q)));
        chunk_hashes.saturating_add(val_hashes)
    };

    let mut best = eval_k(1).max(eval_k(k_max));
    if num_roots >= 2 {
        let half_r = num_roots / 2;
        if half_r >= 1 && half_r <= k_max {
            best = best.max(eval_k(half_r));
        }
    }
    if max_participants >= 2 {
        let depth = u128::from((max_participants - 1).ilog2() + 1);
        let padded = 1u128 << depth;
        let x_star = padded / (2 * depth);
        if x_star >= 1 {
            let k0 = s / x_star;
            for cand in [k0, k0.saturating_add(1)] {
                if cand >= 1 && cand <= k_max {
                    best = best.max(eval_k(cand));
                }
            }
        }
    }
    best
}

/// Upper bound on total chunk-major multiproof siblings for `signers` validators in a committee
/// of at most `max_participants`.
pub fn max_chunk_major_proof_hashes<E: EpochConfig>(
    max_participants: usize,
    signers: usize,
) -> usize {
    let best = max_chunk_major_proof_hashes_u128(
        max_participants as u128,
        signers as u128,
        E::NUM_ROOTS as u128,
    );
    usize::try_from(best.min(u128::from(u32::MAX))).unwrap_or(usize::MAX)
}

/// Upper bound on total chunk-major multiproof siblings over any valid signer count in
/// `1..=participants`.
pub fn max_chunk_major_proof_hashes_for_committee<E: EpochConfig>(participants: u32) -> usize {
    let n = u128::from(participants);
    let r = E::NUM_ROOTS as u128;
    if n == 0 {
        return 0;
    }

    let mut best = max_chunk_major_proof_hashes_u128(n, n, r);
    if n >= 2 {
        let depth = u128::from((n - 1).ilog2() + 1);
        let padded = 1u128 << depth;
        let half = padded / 2;
        let x_peak = half.div_ceil(depth);
        let k_bound = n.min(r).min(n / x_peak);
        if k_bound >= 1 {
            let cand =
                single_tree_max_hashes(r, k_bound).saturating_add(k_bound.saturating_mul(half));
            best = best.max(cand);
        }
    }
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
pub fn hash_empty_chunk_leaf<H: Hasher>(domain: &[u8], chunk_idx: u32, leaf_idx: u32) -> H::Digest {
    H::hash(&[domain, &chunk_idx.to_le_bytes(), &leaf_idx.to_le_bytes()])
}

/// Hashes an internal node inside chunk `chunk_idx`.
#[inline]
pub fn hash_chunk_node<H: Hasher>(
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
pub fn hash_super_node<H: Hasher>(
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
pub fn hash_super_root<H: Hasher>(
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
pub fn build_binary_tree<D: Digest>(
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
pub fn chunk_subtree_root<H: Hasher>(
    domains: &SuperTreeDomains,
    node_len: usize,
    chunk_idx: u32,
    height: u8,
    node_idx: u32,
    signer_metas: &[H::Digest],
    chunk_roots: &[u8],
) -> H::Digest {
    if height == 0 {
        let i = node_idx as usize;
        if i < signer_metas.len() {
            let off = i * node_len;
            hash_chunk_leaf::<H>(
                domains.chunk_leaf,
                chunk_idx,
                node_idx,
                &signer_metas[i],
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
pub fn prove_chunk_multiproof_into<H: Hasher>(
    domains: &SuperTreeDomains,
    node_len: usize,
    chunk_idx: u32,
    depth: usize,
    indices: &[u32],
    signer_metas: &[H::Digest],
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

/// Appends a canonical deduplicated Merkle multiproof for strictly ascending leaf `indices`.
pub fn prove_multiproof_into<D: Digest>(tree: &[D], indices: &[u32], proof: &mut Vec<D>) {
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
pub fn verify_multiproof_from<'a, D: Digest>(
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

/// Shared chunk-major super-tree core backing `EpochSuperTree` across WOTS+C and QUASI.
#[derive(Clone, Debug)]
pub struct ChunkMajorCore<P: IdentityPublicKey, H: Hasher> {
    commitment: EpochCommitment<H::Digest>,
    identities: Vec<P>,
    labels: Vec<Label>,
    signer_metas: Vec<H::Digest>,
    chunk_roots_raw: Vec<u8>,
    chunks_tree: Vec<H::Digest>,
    node_len: usize,
    domains: SuperTreeDomains,
}

impl<P: IdentityPublicKey, H: Hasher> ChunkMajorCore<P, H> {
    /// Builds a chunk-major commitment over `identities`, `labels`, and per-validator root
    /// slices (`roots_of(participant_idx)` has length `num_roots` with `node_len`-byte elements).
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
        let n = identities.len();
        debug_assert_eq!(labels.len(), n);
        debug_assert_eq!(roots.len(), n);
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

        let indices: Vec<u32> = (0..n as u32).collect();
        let signer_metas = strategy.map_collect_vec(&indices, |&idx| {
            let i = idx as usize;
            hash_signer_meta::<P, H>(domains.signer_meta, idx, &identities[i], &labels[i])
        });

        let mut chunk_roots_raw = vec![0u8; total_raw];
        for (i, participant_roots) in roots.iter().enumerate() {
            debug_assert_eq!(participant_roots.len(), num_roots);
            for (r, root) in participant_roots.iter().enumerate() {
                let off = r * stride + i * node_len;
                chunk_roots_raw[off..off + node_len].copy_from_slice(&root.as_ref()[..node_len]);
            }
        }

        let chunk_roots: Vec<H::Digest> = if num_roots == 1 {
            let mut leaves = strategy.map_collect_vec(&indices, |&idx| {
                let i = idx as usize;
                hash_chunk_leaf::<H>(
                    domains.chunk_leaf,
                    0,
                    idx,
                    &signer_metas[i],
                    &roots[i][0].as_ref()[..node_len],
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
            commitment: EpochCommitment {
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
    pub const fn commitment(&self) -> EpochCommitment<H::Digest> {
        self.commitment
    }

    /// Proves ascending `(participant_idx, chunk_idx)` pairs against this super-tree.
    pub fn prove(
        &self,
        signer_chunks: &[(u32, usize)],
    ) -> Option<(Vec<ChunkSignerProof<P>>, Vec<H::Digest>)> {
        if signer_chunks.is_empty() {
            return None;
        }
        let n = self.signer_metas.len();
        let mut signers = Vec::with_capacity(signer_chunks.len());
        let mut by_chunk: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
        for &(signer, chunk_idx) in signer_chunks {
            let idx = signer as usize;
            if idx >= n {
                return None;
            }
            by_chunk.entry(chunk_idx).or_default().push(signer);
            signers.push(ChunkSignerProof {
                identity: self.identities[idx].clone(),
                label: self.labels[idx],
            });
        }

        let val_depth = tree_depth(self.commitment.participants.get());
        let stride = n * self.node_len;
        let mut proof = Vec::new();
        let mut active_chunks = Vec::with_capacity(by_chunk.len());
        for (chunk_idx, chunk_signers) in by_chunk {
            let start = chunk_idx * stride;
            prove_chunk_multiproof_into::<H>(
                &self.domains,
                self.node_len,
                chunk_idx as u32,
                val_depth,
                &chunk_signers,
                &self.signer_metas,
                &self.chunk_roots_raw[start..start + stride],
                &mut proof,
            );
            active_chunks.push(chunk_idx as u32);
        }
        prove_multiproof_into(&self.chunks_tree, &active_chunks, &mut proof);

        Some((signers, proof))
    }

    /// Verifies recovered `(chunk_idx, participant_idx, leaf)` tuples against `commitment`.
    pub fn verify_leaves(
        commitment: EpochCommitment<H::Digest>,
        num_roots: usize,
        params: &[u8],
        domains: SuperTreeDomains,
        leaves: &[Option<(u32, u32, H::Digest)>],
        proof: &[H::Digest],
    ) -> bool {
        if leaves.is_empty() {
            return false;
        }

        let mut by_chunk: BTreeMap<u32, Vec<(u32, H::Digest)>> = BTreeMap::new();
        for entry in leaves {
            let Some((chunk_idx, participant_idx, leaf)) = *entry else {
                return false;
            };
            by_chunk
                .entry(chunk_idx)
                .or_default()
                .push((participant_idx, leaf));
        }

        let val_depth = tree_depth(commitment.participants.get());
        let chunks_depth = num_roots.trailing_zeros() as usize;
        let mut proof_iter = proof.iter();

        let mut chunk_roots = Vec::with_capacity(by_chunk.len());
        for (chunk_idx, chunk_leaves) in by_chunk {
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
            chunk_roots.push((chunk_idx, chunk_root));
        }

        let Some(chunks_root) = verify_multiproof_from(
            chunks_depth,
            chunk_roots,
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

    /// Upper bound on the encoded size of a chunk-major `CertificateProof` for `participants`.
    pub fn max_proof_size<E: EpochConfig>(participants: u32) -> usize {
        let n = participants as usize;
        let max_hashes = max_chunk_major_proof_hashes_for_committee::<E>(participants);
        max_items_size_saturating(n, ChunkSignerProof::<P>::SIZE)
            .saturating_add(max_items_size_saturating(max_hashes, H::Digest::SIZE))
    }
}
