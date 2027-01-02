//! Epoch Merkle trees, one-time signer state, and aligned (chunk-major) super-trees.

#![doc(hidden)]

use crate::{
    LABEL_LEN,
    consensus::EpochConfig,
    scheme::{Label, SEED_LEN, keep_seed},
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Result as ArbitraryResult, Unstructured};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, Error as CodecError, FixedSize, MaxEncodeSize, RangeCfg, Read,
    ReadExt, Write,
    util::read_fixed_vec,
    varint::{MAX_U64_VARINT_SIZE, UInt},
};
use commonware_cryptography::{Digest, Hasher, PublicKey as IdentityPublicKey, Secret};
use commonware_parallel::Strategy;
#[cfg(feature = "std")]
use commonware_utils::sync::{RwLock, RwLockWriteGuard};
use commonware_utils::{Array, MAX_ALLOCATION_BYTES, Participant, Widen, bitmap::BitMap};
#[cfg(feature = "std")]
use core::mem::{replace, take};
#[cfg(not(feature = "std"))]
use core::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use core::{
    fmt::{self, Debug, Formatter},
    marker::PhantomData,
    mem::{size_of, swap},
    num::{NonZeroU32, NonZeroUsize},
    slice::Iter,
};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};

/// Maximum one-time keys generated per batch during subtree construction.
const KEYGEN_LEAF_CHUNK: usize = 512;

/// Maximum leaves of the next subtree prepared on each signature.
#[cfg(feature = "std")]
const NEXT_SUBTREE_STEP_BATCH: usize = 8;

/// Number of slots covered by each registered subtree root.
#[inline(always)]
pub const fn slots_per_root<E: EpochConfig>() -> usize {
    E::SLOTS / E::NUM_ROOTS
}

/// Encodes `len` as a varint into `buf` and returns the written prefix slice.
#[inline]
pub fn encode_len_prefix(len: usize, buf: &mut [u8; MAX_U64_VARINT_SIZE]) -> &[u8] {
    let written = {
        let mut cursor: &mut [u8] = buf;
        UInt(Widen::widen(len)).write(&mut cursor);
        MAX_U64_VARINT_SIZE - cursor.len()
    };
    &buf[..written]
}

/// One-time key derivation, signing, and recovery for an epoch's Merkle trees.
pub trait EpochKeyEngine: Sized + Send + Sync + 'static {
    /// Hasher used for internal subtree nodes and inactive prefix roots.
    type Hasher: Hasher;

    /// Fixed-width one-time public key and subtree node representation.
    type PublicKey: Array;

    /// Fixed-width one-time signature representation.
    type Signature: Array;

    /// Borrowed payload type passed to stateless signing and key recovery.
    type Payload: ?Sized;

    /// Domain separator for internal subtree nodes.
    const DOMAIN_NODE: &'static [u8];

    /// Domain separator for inactive prefix roots.
    const DOMAIN_EMPTY_ROOT: &'static [u8];

    /// Derives `count` consecutive one-time public keys starting at `start_counter`.
    fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<Self::PublicKey>;

    /// Signs `payload` statelessly at `counter`.
    fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        payload: &Self::Payload,
    ) -> Self::Signature;

    /// Recovers the one-time public key from `signature` at `counter`.
    fn recover_key(
        label: Label,
        counter: u64,
        payload: &Self::Payload,
        signature: &Self::Signature,
    ) -> Option<Self::PublicKey>;
}

/// Decodes a subtree node or public key from the leading `K::PublicKey::SIZE` bytes of `raw`.
#[inline]
pub(crate) fn decode_key<K: EpochKeyEngine>(raw: &[u8]) -> K::PublicKey {
    const {
        assert!(K::PublicKey::SIZE <= <K::Hasher as Hasher>::Digest::SIZE);
    }
    K::PublicKey::decode(Copying(&raw[..K::PublicKey::SIZE]))
        .expect("the decoded node must have the public key width")
}

/// Hashes two child nodes inside a per-validator epoch subtree.
#[inline]
fn hash_node<K: EpochKeyEngine>(
    label: &Label,
    root_idx: u32,
    height: u8,
    node_idx: u32,
    left: &[u8],
    right: &[u8],
) -> <K::Hasher as Hasher>::Digest {
    let n = K::PublicKey::SIZE;
    K::Hasher::hash(&[
        K::DOMAIN_NODE,
        label,
        &root_idx.to_le_bytes(),
        &[height],
        &node_idx.to_le_bytes(),
        &left[..n],
        &right[..n],
    ])
}

/// Derives the distinct placeholder commitment for an inactive prefix root.
#[inline]
fn empty_subtree_root<K: EpochKeyEngine>(label: &Label, root_idx: u32) -> K::PublicKey {
    let digest = K::Hasher::hash(&[K::DOMAIN_EMPTY_ROOT, label, &root_idx.to_le_bytes()]);
    decode_key::<K>(digest.as_ref())
}

/// Reconstructs `(root_idx, root)` for `slot` and `leaf` using `path`.
#[inline]
pub fn root_from_path<K: EpochKeyEngine, E: EpochConfig>(
    label: &Label,
    slot: u32,
    leaf: &K::PublicKey,
    path: &[K::PublicKey],
) -> Option<(usize, K::PublicKey)> {
    // Check the slot and path length before calculating subtree indices.
    let slot_usize: usize = Widen::widen(slot);
    if slot_usize >= E::SLOTS || path.len() != E::SUBTREE_HEIGHT {
        return None;
    }
    let per_root = slots_per_root::<E>();
    let root_idx = slot_usize / per_root;
    let mut idx = (slot_usize % per_root) as u32;

    // The low bit selects the sibling side. Each step shifts the index to its parent.
    let mut cur = leaf.clone();
    for (h, sib) in path.iter().enumerate() {
        let is_right = (idx & 1) == 1;
        idx >>= 1;
        let parent = if is_right {
            hash_node::<K>(
                label,
                root_idx as u32,
                (h + 1) as u8,
                idx,
                sib.as_ref(),
                cur.as_ref(),
            )
        } else {
            hash_node::<K>(
                label,
                root_idx as u32,
                (h + 1) as u8,
                idx,
                cur.as_ref(),
                sib.as_ref(),
            )
        };
        cur = decode_key::<K>(parent.as_ref());
    }
    Some((root_idx, cur))
}

/// Verifies that `leaf` and `path` authenticate `slot` against `roots[root_idx]`.
#[inline]
pub fn verify_path<K: EpochKeyEngine, E: EpochConfig>(
    label: &Label,
    roots: &[K::PublicKey],
    slot: u32,
    leaf: &K::PublicKey,
    path: &[K::PublicKey],
) -> bool {
    if roots.len() != E::NUM_ROOTS {
        return false;
    }
    root_from_path::<K, E>(label, slot, leaf, path)
        .is_some_and(|(root_idx, cur)| cur == roots[root_idx])
}

/// Derives consecutive one-time public keys in bounded batches into a packed leaf buffer.
fn fill_leaves<K: EpochKeyEngine>(
    seed: &[u8; SEED_LEN],
    label: Label,
    start_slot: u64,
    out: &mut [u8],
) {
    let n = K::PublicKey::SIZE;
    debug_assert_eq!(out.len() % n, 0);
    let mut done = 0usize;
    for chunk in out.chunks_mut(KEYGEN_LEAF_CHUNK * n) {
        let count = chunk.len() / n;
        let offset: u64 = Widen::widen(done);
        let pks = K::public_keys_batch(seed, label, start_slot + offset, count);
        for (dst, pk) in chunk.chunks_exact_mut(n).zip(pks.iter()) {
            dst.copy_from_slice(pk.as_ref());
        }
        done += count;
    }
}

/// Packed subtree of `2 * B - 1` nodes, each `K::PublicKey::SIZE` bytes, where
/// `B = SLOTS / NUM_ROOTS`.
///
/// ```text
///   leaves      first parents             root
///   0 .. B   |  B .. B + B/2  |  ...  |  2*B - 2
/// ```
struct FlatSubtree<K: EpochKeyEngine, E: EpochConfig> {
    #[cfg(feature = "std")]
    root_idx: usize,
    nodes: Vec<u8>,
    _marker: PhantomData<(K, E)>,
}

/// Allocates a zeroed leaf buffer with enough spare capacity for all parent nodes.
fn alloc_leaf_buffer<K: EpochKeyEngine, E: EpochConfig>() -> Vec<u8> {
    let n = K::PublicKey::SIZE;
    let per_root = slots_per_root::<E>();
    let mut buf = Vec::with_capacity((2 * per_root - 1) * n);
    buf.resize(per_root * n, 0);
    buf
}

impl<K: EpochKeyEngine, E: EpochConfig> FlatSubtree<K, E> {
    /// Builds a flattened Merkle subtree from packed leaf bytes.
    fn from_leaves(label: &Label, root_idx: usize, mut nodes: Vec<u8>) -> Self {
        // Leaves occupy the prefix in slot order, and each parent level follows its children.
        let n = K::PublicKey::SIZE;
        let per_root = slots_per_root::<E>();
        debug_assert_eq!(nodes.len(), per_root * n);
        let total_nodes = 2 * per_root - 1;
        nodes.resize(total_nodes * n, 0);

        // Each parent level starts immediately after its child level.
        let mut prev_off = 0usize;
        let mut prev_len = per_root;
        for h in 1..=E::SUBTREE_HEIGHT {
            let cur_off = prev_off + prev_len;
            let cur_len = prev_len >> 1;
            for i in 0..cur_len {
                let left_start = (prev_off + 2 * i) * n;
                let right_start = (prev_off + 2 * i + 1) * n;
                let parent = hash_node::<K>(
                    label,
                    root_idx as u32,
                    h as u8,
                    i as u32,
                    &nodes[left_start..left_start + n],
                    &nodes[right_start..right_start + n],
                );
                let dst = (cur_off + i) * n;
                nodes[dst..dst + n].copy_from_slice(&parent.as_ref()[..n]);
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

    /// Derives every leaf in `root_idx` from `seed` and builds its flattened subtree.
    fn build(seed: &[u8; SEED_LEN], label: Label, root_idx: usize) -> Self {
        // Derive the subtree's leaves in bounded batches, then hash upward.
        let per_root = slots_per_root::<E>();
        let base_slot: u64 = Widen::widen(root_idx * per_root);
        let mut leaves = alloc_leaf_buffer::<K, E>();
        fill_leaves::<K>(seed, label, base_slot, &mut leaves);
        Self::from_leaves(&label, root_idx, leaves)
    }

    /// Returns the root commitment of this subtree.
    fn root(&self) -> K::PublicKey {
        let n = K::PublicKey::SIZE;
        let start = self.nodes.len() - n;
        decode_key::<K>(&self.nodes[start..])
    }

    /// Extracts the Merkle authentication path for `leaf_idx`.
    fn path(&self, leaf_idx: usize) -> E::Path<K::PublicKey> {
        let n = K::PublicKey::SIZE;
        let per_root = slots_per_root::<E>();
        let mut level_off = 0usize;
        let mut level_len = per_root;
        // Read the sibling at each level, starting next to the selected leaf.
        let mut idx = leaf_idx;
        E::build_path(|_| {
            let sib = idx ^ 1;
            let start = (level_off + sib) * n;
            let node = decode_key::<K>(&self.nodes[start..start + n]);
            level_off += level_len;
            level_len >>= 1;
            idx >>= 1;
            node
        })
    }
}

/// Computes one subtree root while keeping only a single level of nodes in memory.
fn compute_subtree_root<K: EpochKeyEngine, E: EpochConfig>(
    seed: &[u8; SEED_LEN],
    label: Label,
    root_idx: usize,
) -> K::PublicKey {
    // Derive the subtree's leaves in bounded batches.
    let n = K::PublicKey::SIZE;
    let per_root = slots_per_root::<E>();
    let base_slot: u64 = Widen::widen(root_idx * per_root);
    let mut level = vec![0u8; per_root * n];
    fill_leaves::<K>(seed, label, base_slot, &mut level);

    // Fold each level in place. Parent i overwrites only slots at or below 2*i.
    let mut cur_len = per_root;
    for h in 1..=E::SUBTREE_HEIGHT {
        let next_len = cur_len >> 1;
        for i in 0..next_len {
            let parent = hash_node::<K>(
                &label,
                root_idx as u32,
                h as u8,
                i as u32,
                &level[2 * i * n..(2 * i + 1) * n],
                &level[(2 * i + 1) * n..(2 * i + 2) * n],
            );
            level[i * n..(i + 1) * n].copy_from_slice(&parent.as_ref()[..n]);
        }
        cur_len = next_len;
    }
    decode_key::<K>(&level[..n])
}

/// One validator's secret seed and registered roots for an epoch.
///
/// The constructors borrow the seed, and the caller wipes its own copy. Everything else is public, as
/// each leaf is a one-time public key.
pub struct EpochTreeCore<K: EpochKeyEngine, E: EpochConfig> {
    /// Secret seed deriving every one-time key in the epoch.
    seed: Secret<[u8; SEED_LEN]>,
    /// Per-epoch domain-separation label.
    label: Label,
    /// Registered subtree roots. Only the first `active_roots` entries may sign.
    roots: Vec<K::PublicKey>,
    /// Number of leading subtrees backed by real keys from `seed`.
    active_roots: usize,
    /// Number of leading roots that construction derived from `seed`. At height zero, a signer
    /// recovers the key of each later root from its signature. Higher subtrees verify their root
    /// whenever they are rebuilt.
    ///
    /// A whole word leaves no padding behind it, which would take along old stack in a move.
    verified_roots: usize,
    /// Cached first subtree built during construction or restoration.
    #[cfg(feature = "std")]
    initial_subtree: FlatSubtree<K, E>,
    /// Binds the epoch tree layout `E` when `std` subtree caching is disabled.
    #[cfg(not(feature = "std"))]
    _epoch: PhantomData<E>,
}

impl<K: EpochKeyEngine, E: EpochConfig> EpochTreeCore<K, E> {
    /// Builds all subtrees, scheduling independent root computations through `strategy`.
    pub fn build_parallel(seed: &[u8; SEED_LEN], label: Label, strategy: &impl Strategy) -> Self {
        Self::build_roots(seed, label, E::NUM_ROOTS, strategy)
    }

    /// Builds `active_roots` subtrees and fills unused entries with distinct empty commitments.
    ///
    /// # Panics
    ///
    /// Panics if `active_roots` exceeds `E::NUM_ROOTS`.
    pub fn build_prefix(
        seed: &[u8; SEED_LEN],
        label: Label,
        active_roots: NonZeroUsize,
        strategy: &impl Strategy,
    ) -> Self {
        Self::build_roots(seed, label, active_roots.get(), strategy)
    }

    /// Builds the first `active_roots` subtrees and pads the rest with empty commitments.
    fn build_roots(
        seed: &[u8; SEED_LEN],
        label: Label,
        active_roots: usize,
        strategy: &impl Strategy,
    ) -> Self {
        const {
            assert!(
                E::NUM_ROOTS.is_power_of_two(),
                "NUM_ROOTS must be a power of two"
            );
        }
        assert!(
            active_roots >= 1 && active_roots <= E::NUM_ROOTS,
            "active_roots must be in 1..=E::NUM_ROOTS"
        );

        let mut roots = Vec::with_capacity(E::NUM_ROOTS);
        #[cfg(feature = "std")]
        let initial_subtree;
        if E::SUBTREE_HEIGHT == 0 {
            // With one slot per root, each public key is its own root, so derive the keys in
            // batches.
            let chunks =
                strategy.map_collect_vec((0..active_roots).step_by(KEYGEN_LEAF_CHUNK), |start| {
                    let len = (active_roots - start).min(KEYGEN_LEAF_CHUNK);
                    K::public_keys_batch(seed, label, Widen::widen(start), len)
                });
            for chunk in chunks {
                roots.extend(chunk);
            }
            #[cfg(feature = "std")]
            {
                initial_subtree =
                    FlatSubtree::<K, E>::from_leaves(&label, 0, roots[0].as_ref().to_vec());
            }
        } else {
            // Keep the first subtree ready for signing. Only the roots of the others need to
            // survive construction.
            #[cfg(feature = "std")]
            {
                initial_subtree = FlatSubtree::<K, E>::build(seed, label, 0);
                roots.push(initial_subtree.root());
                if active_roots > 1 {
                    let tail_roots = strategy.map_collect_vec(1..active_roots, |r| {
                        compute_subtree_root::<K, E>(seed, label, r)
                    });
                    roots.extend(tail_roots);
                }
            }
            #[cfg(not(feature = "std"))]
            {
                roots.extend(strategy.map_collect_vec(0..active_roots, |r| {
                    compute_subtree_root::<K, E>(seed, label, r)
                }));
            }
        }

        // Inactive entries still commit to the label and their own position.
        for r in active_roots..E::NUM_ROOTS {
            roots.push(empty_subtree_root::<K>(&label, r as u32));
        }

        Self {
            seed: keep_seed(seed),
            label,
            roots,
            active_roots,
            verified_roots: active_roots,
            #[cfg(feature = "std")]
            initial_subtree,
            #[cfg(not(feature = "std"))]
            _epoch: PhantomData,
        }
    }

    /// Restores a full tree from its seed and registered roots.
    ///
    /// Returns `None` if any root is an empty commitment or the first subtree does not match its
    /// root. Signers check each later subtree when they use it.
    ///
    /// # Panics
    ///
    /// Panics if `roots.len() != E::NUM_ROOTS`.
    pub fn from_roots(
        seed: &[u8; SEED_LEN],
        label: Label,
        roots: Vec<K::PublicKey>,
    ) -> Option<Self> {
        Self::from_roots_count(seed, label, roots, E::NUM_ROOTS)
    }

    /// Restores a tree with signing limited to the first `active_roots` subtrees.
    ///
    /// Returns `None` if an active root is an empty commitment or the first subtree does not match
    /// its root. Signers check each later subtree when they use it.
    ///
    /// # Panics
    ///
    /// Panics if `roots.len() != E::NUM_ROOTS` or `active_roots` exceeds `E::NUM_ROOTS`.
    pub fn from_roots_prefix(
        seed: &[u8; SEED_LEN],
        label: Label,
        roots: Vec<K::PublicKey>,
        active_roots: NonZeroUsize,
    ) -> Option<Self> {
        Self::from_roots_count(seed, label, roots, active_roots.get())
    }

    /// Restores a tree for the first `active_roots` subtrees after validating the root list.
    fn from_roots_count(
        seed: &[u8; SEED_LEN],
        label: Label,
        roots: Vec<K::PublicKey>,
        active_roots: usize,
    ) -> Option<Self> {
        const {
            assert!(
                E::NUM_ROOTS.is_power_of_two(),
                "NUM_ROOTS must be a power of two"
            );
        }
        assert_eq!(
            roots.len(),
            E::NUM_ROOTS,
            "roots length must equal E::NUM_ROOTS"
        );
        assert!(
            active_roots >= 1 && active_roots <= E::NUM_ROOTS,
            "active_roots must be in 1..=E::NUM_ROOTS"
        );
        // A shorter prefix may exclude published roots, but cannot activate an empty one.
        if (0..active_roots).any(|r| roots[r] == empty_subtree_root::<K>(&label, r as u32)) {
            return None;
        }

        let initial_subtree = FlatSubtree::<K, E>::build(seed, label, 0);
        if initial_subtree.root() != roots[0] {
            return None;
        }
        Some(Self {
            seed: keep_seed(seed),
            label,
            roots,
            active_roots,
            verified_roots: 1,
            #[cfg(feature = "std")]
            initial_subtree,
            #[cfg(not(feature = "std"))]
            _epoch: PhantomData,
        })
    }

    /// Returns the per-epoch label.
    pub const fn label(&self) -> Label {
        self.label
    }

    /// Returns the registered roots.
    pub fn roots(&self) -> &[K::PublicKey] {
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

/// Next counter slot and cached subtrees. Leaves of the next subtree accumulate while the current
/// subtree is in use.
#[cfg(feature = "std")]
struct SlidingState<K: EpochKeyEngine, E: EpochConfig> {
    /// First unspent counter slot. Recovery may advance it past `current`.
    next_slot: u64,
    /// Most recently activated subtree.
    current: FlatSubtree<K, E>,
    /// Previous subtree retained for delayed assigned votes.
    previous: Option<FlatSubtree<K, E>>,
    /// Subtree index being prepared ahead of `current`.
    next_root_idx: usize,
    /// Packed leaves for `next_root_idx`, empty once past the last active root.
    next_leaves: Vec<u8>,
    /// Number of initialized leaves at the start of `next_leaves`.
    next_built: usize,
}

#[cfg(feature = "std")]
impl<K: EpochKeyEngine, E: EpochConfig> SlidingState<K, E> {
    /// Initializes the sliding cache with subtree 0 and an optional buffer for subtree 1.
    fn new(initial: FlatSubtree<K, E>, active_roots: usize) -> Self {
        let next_leaves = if E::SUBTREE_HEIGHT > 0 && active_roots > 1 {
            alloc_leaf_buffer::<K, E>()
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

    /// Returns the subtree for `target_root`, building it if it is not cached. Returns `None` if
    /// the built root does not match the registered one.
    ///
    /// If `assigned` is set, the replaced subtree stays cached for out-of-order slots.
    fn subtree(
        &mut self,
        seed: &[u8; SEED_LEN],
        label: Label,
        roots: &[K::PublicKey],
        active_roots: usize,
        target_root: usize,
        assigned: bool,
    ) -> Option<&FlatSubtree<K, E>> {
        // Keep the current subtree ready when a delayed vote uses the previous one.
        //
        //   slot         14   16   15   17
        //   subtree       0    1    0    1
        //   current       0    1    1    1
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
        let n = K::PublicKey::SIZE;

        // Finish a partially prepared subtree or build the requested one from scratch.
        let new_subtree = if target_root == self.next_root_idx && !self.next_leaves.is_empty() {
            if self.next_built < per_root {
                let start_slot: u64 = Widen::widen(target_root * per_root + self.next_built);
                fill_leaves::<K>(
                    seed,
                    label,
                    start_slot,
                    &mut self.next_leaves[self.next_built * n..],
                );
            }
            let leaves = take(&mut self.next_leaves);
            FlatSubtree::<K, E>::from_leaves(&label, target_root, leaves)
        } else {
            FlatSubtree::<K, E>::build(seed, label, target_root)
        };

        // Never sign from a rebuilt subtree that disagrees with its registered root.
        if new_subtree.root() != roots[target_root] {
            return None;
        }

        // Counter signers only move forward and can drop the old subtree immediately.
        let old = replace(&mut self.current, new_subtree);
        self.previous = assigned.then_some(old);
        self.next_root_idx = target_root + 1;
        self.next_built = 0;
        if self.next_root_idx < active_roots {
            if self.next_leaves.len() != per_root * n {
                self.next_leaves = alloc_leaf_buffer::<K, E>();
            }
        } else {
            self.next_leaves.clear();
        }
        Some(&self.current)
    }

    /// Generates up to `max_leaves` leaves of the next subtree and returns the number generated.
    fn step_next_subtree_batch(
        &mut self,
        seed: &[u8; SEED_LEN],
        label: Label,
        active_roots: usize,
        max_leaves: usize,
    ) -> usize {
        let per_root = slots_per_root::<E>();
        if max_leaves == 0
            || self.next_root_idx >= active_roots
            || self.next_built >= per_root
            || self.next_leaves.is_empty()
        {
            return 0;
        }

        // Fill a consecutive run after the leaves already prepared.
        let total = (per_root - self.next_built).min(max_leaves);
        let n = K::PublicKey::SIZE;
        let start = self.next_built;
        let start_slot: u64 = Widen::widen(self.next_root_idx * per_root + start);
        fill_leaves::<K>(
            seed,
            label,
            start_slot,
            &mut self.next_leaves[start * n..(start + total) * n],
        );
        self.next_built += total;
        total
    }
}

/// Signature and Merkle path produced by [SlotSignerCore].
pub type SignedVote<K, E> = (
    <K as EpochKeyEngine>::Signature,
    <E as EpochConfig>::Path<<K as EpochKeyEngine>::PublicKey>,
);

/// Slot, signature, and Merkle path produced by [CounterSigner].
pub(crate) type CounterSignedVote<K, E> = (
    u32,
    <K as EpochKeyEngine>::Signature,
    <E as EpochConfig>::Path<<K as EpochKeyEngine>::PublicKey>,
);

/// A lock for state that moves with its signer. It has one way in, which is exclusive.
///
/// The state of this lock is a whole word. That of a mutex is one byte, and with 64-bit words a
/// move would take along old stack in the seven bytes between it and the value.
///
/// ```text
///     mutex        | state | 7 bytes of padding | value ...
///     this lock    | state, 8 bytes             | value ...
/// ```
#[cfg(feature = "std")]
struct WordLock<T>(RwLock<T>);

#[cfg(feature = "std")]
const _: () = assert!(
    size_of::<WordLock<()>>() == size_of::<usize>(),
    "the state of the lock must fill a word"
);

#[cfg(feature = "std")]
impl<T> WordLock<T> {
    const fn new(value: T) -> Self {
        Self(RwLock::new(value))
    }

    /// Waits for exclusive access to the value.
    fn lock(&self) -> RwLockWriteGuard<'_, T> {
        self.0.write()
    }
}

/// One-time signing state for a validator's epoch tree.
struct SignerState<K: EpochKeyEngine, E: EpochConfig> {
    /// Participant index of this signer in the committee.
    index: Participant,
    /// Secret seed deriving every one-time key in the epoch.
    seed: Secret<[u8; SEED_LEN]>,
    /// Per-epoch domain-separation label.
    label: Label,
    /// Registered subtree roots for this signer.
    roots: Vec<K::PublicKey>,
    /// Number of active subtrees backed by real keys.
    active_roots: usize,
    /// Exclusive upper bound on valid signing slots.
    max_slots: u32,
    /// Number of leading roots that construction derived from `seed`. At height zero, a signer
    /// recovers the key of each later root from its signature. Higher subtrees verify their root
    /// whenever they are rebuilt.
    ///
    /// A whole word leaves no padding behind it, which would take along old stack in a move.
    verified_roots: usize,
    /// Cached subtrees and next-subtree preparation buffer.
    #[cfg(feature = "std")]
    sliding: WordLock<SlidingState<K, E>>,
    /// Next unspent counter slot when `std` subtree caching is disabled.
    #[cfg(not(feature = "std"))]
    next_slot: AtomicU32,
    /// Binds the epoch tree layout `E` when `std` subtree caching is disabled.
    #[cfg(not(feature = "std"))]
    _epoch: PhantomData<E>,
}

impl<K: EpochKeyEngine, E: EpochConfig> Debug for SignerState<K, E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignerState")
            .field("index", &self.index)
            .field("active_roots", &self.active_roots)
            .field("max_slots", &self.max_slots)
            .finish()
    }
}

impl<K: EpochKeyEngine, E: EpochConfig> SignerState<K, E> {
    /// Opens signing state for `index` from `tree`.
    fn new(index: Participant, tree: EpochTreeCore<K, E>) -> Self {
        let max_slots = u32::try_from(tree.max_slots()).expect("the slot count must fit in u32");
        let active_roots = tree.active_roots;
        #[cfg(feature = "std")]
        let sliding = WordLock::new(SlidingState::new(tree.initial_subtree, active_roots));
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
            #[cfg(not(feature = "std"))]
            _epoch: PhantomData,
        }
    }

    const fn index(&self) -> Participant {
        self.index
    }

    const fn max_slots(&self) -> u32 {
        self.max_slots
    }

    /// Exhausts the counter so that every later signature fails.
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

    /// Builds up to `max_leaves` leaves of the next subtree when `std` caching is enabled.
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

    /// Signs at `requested`, or at the next counter slot if `None`. The caller must already have
    /// marked a requested slot as spent.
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
                E::build_path(|_| unreachable!("a height-zero path must be empty"))
            } else {
                let slot_usize: usize = Widen::widen(slot);
                let root_idx = slot_usize / per_root;
                let leaf_idx = slot_usize % per_root;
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
                        .map(|subtree| subtree.path(leaf_idx))
                });
                // A failed root check disables further signing with this tree.
                let Some(path) = path else {
                    guard.next_slot = u64::from(self.max_slots);
                    return None;
                };

                // Spread construction of the next subtree across the signatures made in this one.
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
            // Without a cache, only counter reservations need an atomic update.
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
                E::build_path(|_| unreachable!("a height-zero path must be empty"))
            } else {
                // Rebuild and check the reserved slot's subtree before signing.
                let slot_usize: usize = Widen::widen(slot);
                let root_idx = slot_usize / per_root;
                let leaf_idx = slot_usize % per_root;
                let subtree = self
                    .seed
                    .expose(|s| FlatSubtree::<K, E>::build(s, self.label, root_idx));
                if subtree.root() != self.roots[root_idx] {
                    self.disable();
                    return None;
                }
                subtree.path(leaf_idx)
            };
            (slot, path)
        };

        // Hash outside the lock.
        let signature = self
            .seed
            .expose(|s| K::sign_stateless(s, self.label, u64::from(slot), payload));
        let slot_usize: usize = Widen::widen(slot);
        if E::SUBTREE_HEIGHT == 0 && slot_usize >= self.verified_roots {
            // Restoration checks only root zero. Disable the signer if a later key disagrees.
            if K::recover_key(self.label, u64::from(slot), payload, &signature).as_ref()
                != Some(&self.roots[slot_usize])
            {
                self.disable();
                return None;
            }
        }
        Some((slot, signature, path))
    }

    /// Advances the counter monotonically past `slot`.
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

    /// Returns the cached current and previous subtree indices.
    #[cfg(all(test, feature = "std"))]
    fn cached_root_indices(&self) -> (usize, Option<usize>) {
        let cache = self.sliding.lock();
        (
            cache.current.root_idx,
            cache.previous.as_ref().map(|s| s.root_idx),
        )
    }

    /// Returns the next unspent counter slot.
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

/// Signer that spends one-time keys in order from slot 0.
pub(crate) struct CounterSigner<K: EpochKeyEngine, E: EpochConfig> {
    state: SignerState<K, E>,
}

impl<K: EpochKeyEngine, E: EpochConfig> Debug for CounterSigner<K, E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CounterSigner")
            .field("state", &self.state)
            .finish()
    }
}

impl<K: EpochKeyEngine, E: EpochConfig> CounterSigner<K, E> {
    /// Opens `tree` for the participant at `index`.
    pub(crate) fn new(index: Participant, tree: EpochTreeCore<K, E>) -> Self {
        Self {
            state: SignerState::new(index, tree),
        }
    }

    /// Registered participant index of this signer.
    pub(crate) const fn index(&self) -> Participant {
        self.state.index()
    }

    /// Generates up to `max_leaves` leaves of the next subtree and returns the number generated.
    ///
    /// Returns zero when `E::SUBTREE_HEIGHT == 0` or without `std`.
    pub(crate) fn prepare_next_subtree(&self, max_leaves: usize) -> usize {
        self.state.prepare_next_subtree(max_leaves)
    }

    /// Signs `payload` at the next unused slot.
    ///
    /// Returns `None` once the slots are exhausted or if the slot does not match its registered
    /// root. A mismatch disables the signer.
    pub(crate) fn sign(&self, payload: &K::Payload) -> Option<CounterSignedVote<K, E>> {
        self.state.sign(None, payload)
    }

    /// Advances the counter past `slot`. The counter never moves backward.
    pub(crate) fn recover_slot(&self, slot: u64) {
        self.state.recover_slot(slot);
    }

    /// Returns the next counter slot, including after exhaustion.
    pub(crate) fn next_slot(&self) -> u64 {
        self.state.next_slot()
    }
}

/// Signer that spends each requested slot at most once.
pub struct SlotSignerCore<K: EpochKeyEngine, E: EpochConfig> {
    state: SignerState<K, E>,
    spent: BitMap,
}

impl<K: EpochKeyEngine, E: EpochConfig> Debug for SlotSignerCore<K, E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotSignerCore")
            .field("state", &self.state)
            .field("spent_count", &self.spent.count_ones())
            .finish()
    }
}

impl<K: EpochKeyEngine, E: EpochConfig> SlotSignerCore<K, E> {
    /// Opens `tree` for the participant at `index` with every slot unspent.
    pub fn new(index: Participant, tree: EpochTreeCore<K, E>) -> Self {
        let state = SignerState::new(index, tree);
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

    /// Marks `slot` spent and signs `payload` at it. Returns `None` if `slot` is out of range or
    /// already spent, or if it does not match its registered root.
    pub fn sign(&mut self, slot: u32, payload: &K::Payload) -> Option<SignedVote<K, E>> {
        if !self.mark_spent(slot) {
            return None;
        }
        let (_, sig, path) = self.state.sign(Some(slot), payload)?;
        Some((sig, path))
    }

    /// Returns the cached current and previous subtree indices.
    #[cfg(all(test, feature = "std"))]
    pub(crate) fn cached_root_indices(&self) -> (usize, Option<usize>) {
        self.state.cached_root_indices()
    }

    /// Signs `payload` at `slot` after marking both `slot` and `exclude` spent.
    ///
    /// Returns `None` without spending either slot if one is out of range or already spent. Also
    /// returns `None` if `slot` fails a root check after both slots are marked spent.
    pub fn sign_exclusive(
        &mut self,
        slot: u32,
        exclude: u32,
        payload: &K::Payload,
    ) -> Option<SignedVote<K, E>> {
        // Validate both slots before changing either spent bit.
        let limit = self.state.max_slots();
        if slot >= limit
            || exclude >= limit
            || self.spent.get(u64::from(slot))
            || self.spent.get(u64::from(exclude))
        {
            return None;
        }

        // Consume the pair before attempting the signature.
        self.spent.set(u64::from(slot), true);
        self.spent.set(u64::from(exclude), true);
        let (_, sig, path) = self.state.sign(Some(slot), payload)?;
        Some((sig, path))
    }
}

/// Domain separators for one aligned (chunk-major) super-tree family.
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
    /// Commits the parameters and participant count with the upper chunk tree root.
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

/// Upper bound on the encoded size of `count` fixed-width items behind a length prefix. Saturates
/// on overflow.
#[inline]
pub(crate) const fn max_items_size_saturating(count: usize, item_size: usize) -> usize {
    UInt::<u32>::MAX_ENCODE_SIZE.saturating_add(count.saturating_mul(item_size))
}

/// Upper bound on deduplicated multiproof siblings for `queried` distinct leaves in a complete
/// binary tree over `leaves` elements (padded to the next power of two).
fn max_single_tree_hashes(leaves: u128, queried: u128) -> u128 {
    if leaves <= 1 || queried == 0 {
        return 0;
    }

    // Each signer contributes at most one sibling per level, each proof node covers at least one
    // distinct unsigned leaf, and each leaf pair contributes at most one proof hash.
    let depth = u128::from((leaves - 1).ilog2() + 1);
    let padded = 1u128 << depth;
    let by_depth = queried.saturating_mul(depth);
    (padded / 2)
        .min(padded.saturating_sub(queried))
        .min(by_depth)
}

/// Upper bound on deduplicated multiproof siblings over any non-empty subset of `participants`
/// leaves.
#[inline]
const fn max_single_tree_hashes_for_committee(participants: u32) -> u128 {
    if participants <= 1 {
        0
    } else {
        1u128 << (tree_depth(participants) - 1)
    }
}

/// Clamps `count` to `u32::MAX` and narrows it to `usize` with saturation.
#[inline]
fn clamp_u32_usize(count: u128) -> usize {
    usize::try_from(count.min(u128::from(u32::MAX))).unwrap_or(usize::MAX)
}

/// Upper bound on validator-major committee multiproof siblings for `signers` validators in a
/// committee of at most `max_participants`.
pub(crate) fn max_validator_proof_hashes(max_participants: usize, signers: usize) -> usize {
    let s = signers.min(max_participants);
    let n_u64: u64 = Widen::widen(max_participants);
    let s_u64: u64 = Widen::widen(s);
    clamp_u32_usize(max_single_tree_hashes(u128::from(n_u64), u128::from(s_u64)))
}

/// Upper bound on validator-major committee multiproof siblings over any valid signer count in
/// `1..=participants`.
pub(crate) fn max_validator_proof_hashes_for_committee(participants: u32) -> usize {
    clamp_u32_usize(max_single_tree_hashes_for_committee(participants))
}

/// Upper bound on aligned single-chunk multiproof siblings for `signers` validators in a
/// committee of at most `max_participants`.
fn max_aligned_proof_hashes<E: EpochConfig>(max_participants: usize, signers: usize) -> usize {
    if max_participants == 0 || signers == 0 {
        return 0;
    }
    let s = signers.min(max_participants);
    let n_u64: u64 = Widen::widen(max_participants);
    let s_u64: u64 = Widen::widen(s);
    let val = max_single_tree_hashes(u128::from(n_u64), u128::from(s_u64));
    let upper = u128::from(E::NUM_ROOTS.trailing_zeros());
    clamp_u32_usize(val.saturating_add(upper))
}

/// Upper bound on aligned single-chunk multiproof siblings over any valid signer count in
/// `1..=participants`.
fn max_aligned_proof_hashes_for_committee<E: EpochConfig>(participants: u32) -> usize {
    if participants == 0 {
        return 0;
    }
    let val = max_single_tree_hashes_for_committee(participants);
    let upper = u128::from(E::NUM_ROOTS.trailing_zeros());
    clamp_u32_usize(val.saturating_add(upper))
}

/// Commits to a validator's participant index, identity key, and epoch label.
#[inline]
pub fn hash_signer_meta<P: IdentityPublicKey, H: Hasher>(
    domain: &[u8],
    participant_idx: u32,
    identity: &P,
    label: &Label,
) -> H::Digest {
    let id_bytes = identity.as_ref();
    let mut prefix_buf = [0u8; MAX_U64_VARINT_SIZE];
    let prefix = encode_len_prefix(id_bytes.len(), &mut prefix_buf);
    H::hash(&[
        domain,
        &participant_idx.to_le_bytes(),
        prefix,
        id_bytes,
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
fn hash_empty_chunk_leaf<H: Hasher>(domain: &[u8], chunk_idx: u32, leaf_idx: u32) -> H::Digest {
    H::hash(&[domain, &chunk_idx.to_le_bytes(), &leaf_idx.to_le_bytes()])
}

/// Hashes an internal node inside chunk `chunk_idx`.
#[inline]
fn hash_chunk_node<H: Hasher>(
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

/// Hashes an internal node of a super-tree under `domain`.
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

/// Binds a super-tree root to canonical scheme parameters and participant count.
#[inline]
pub(crate) fn hash_super_root<H: Hasher>(
    domain: &[u8],
    params: &[u8],
    participants: NonZeroU32,
    tree_root: &H::Digest,
) -> H::Digest {
    H::hash(&[domain, params, &participants.get().to_le_bytes(), tree_root])
}

/// Builds a binary Merkle tree over `m` power-of-two leaves using `combine` for each parent.
///
/// ```text
///   index     0       1 .. m      m .. 2*m
///            unused   parents      leaves
///   root = nodes[1]
/// ```
pub(crate) fn build_binary_tree<T: Clone>(
    leaves: &[T],
    mut combine: impl FnMut(u8, u32, &T, &T) -> T,
) -> Vec<T> {
    let m = leaves.len();
    debug_assert!(m.is_power_of_two());
    let mut nodes = vec![leaves[0].clone(); 2 * m];
    nodes[m..].clone_from_slice(leaves);
    let depth: usize = Widen::widen(m.trailing_zeros());

    // A node at index k has children 2*k and 2*k + 1, so each level can be built in place.
    for h in 1..=depth {
        let count = m >> h;
        let start = count;
        for idx in 0..count {
            let k = start + idx;
            nodes[k] = combine(h as u8, idx as u32, &nodes[2 * k], &nodes[2 * k + 1]);
        }
    }
    nodes
}

/// Computes one subtree root inside chunk `chunk_idx` without storing its nodes.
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
        let i: usize = Widen::widen(node_idx);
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

/// Extracts the Merkle authentication path for one `leaf_idx` from a packed binary `tree`.
pub(crate) fn extract_single_proof<T: Clone>(tree: &[T], leaf_idx: usize) -> Vec<T> {
    let m = tree.len() / 2;
    let depth: usize = Widen::widen(m.trailing_zeros());
    let mut path = Vec::with_capacity(depth);
    let mut k = m + leaf_idx;
    for _ in 0..depth {
        path.push(tree[k ^ 1].clone());
        k >>= 1;
    }
    path
}

/// Builds a canonical deduplicated Merkle multiproof for strictly ascending leaf `indices`,
/// requesting each missing sibling at `(height, sibling_index)` from `sibling`.
pub(crate) fn prove_multiproof<D: Digest>(
    depth: usize,
    indices: &[u32],
    mut sibling: impl FnMut(usize, u32) -> D,
) -> Vec<D> {
    let mut proof = Vec::new();
    let mut cur: Vec<u32> = indices.to_vec();
    let mut next = Vec::with_capacity(cur.len());

    // Visit siblings from left to right at each level so the verifier can consume the proof in
    // the same order. Two known siblings need no proof hash.
    for h in 0..depth {
        next.clear();
        let mut i = 0;
        while i < cur.len() {
            let idx = cur[i];
            if (idx & 1) == 0 && i + 1 < cur.len() && cur[i + 1] == idx + 1 {
                next.push(idx >> 1);
                i += 2;
            } else {
                proof.push(sibling(h, idx ^ 1));
                next.push(idx >> 1);
                i += 1;
            }
        }
        swap(&mut cur, &mut next);
    }
    proof
}

/// Reconstructs one binary Merkle tree root from strictly increasing `(index, digest)` leaves,
/// consuming siblings in canonical order from `proof_iter`.
///
/// Returns `None` if `leaves` is empty, the proof is too short, or the paths do not converge on
/// the root. The caller checks for unused siblings.
pub(crate) fn verify_multiproof_from<'a, D: Digest>(
    depth: usize,
    leaves: Vec<(u32, D)>,
    proof_iter: &mut Iter<'a, D>,
    mut combine: impl FnMut(u8, u32, &D, &D) -> D,
) -> Option<D> {
    // An empty set cannot authenticate a root.
    if leaves.is_empty() {
        return None;
    }
    let mut cur = leaves;
    let mut next = Vec::with_capacity(cur.len());

    // Combine adjacent known siblings before taking any missing hash from the proof.
    for h in 0..depth {
        let height = (h + 1) as u8;
        next.clear();
        let mut i = 0;
        while i < cur.len() {
            let (idx, hash) = cur[i];
            if (idx & 1) == 0 && i + 1 < cur.len() && cur[i + 1].0 == idx + 1 {
                let parent = combine(height, idx >> 1, &hash, &cur[i + 1].1);
                next.push((idx >> 1, parent));
                i += 2;
            } else {
                let sib = proof_iter.next()?;
                let parent = if (idx & 1) == 0 {
                    combine(height, idx >> 1, &hash, sib)
                } else {
                    combine(height, idx >> 1, sib, &hash)
                };
                next.push((idx >> 1, parent));
                i += 1;
            }
        }
        swap(&mut cur, &mut next);
    }

    // All indices must converge on the root.
    if cur.len() != 1 || cur[0].0 != 0 {
        return None;
    }
    Some(cur[0].1)
}

/// A light client's trusted committee size and the super-root that binds it.
/// Authenticate both fields together before using the count to decode proofs.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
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

/// A light client's trusted committee size and aligned (chunk-major) super-root.
///
/// A separate type from the validator-major [EpochCommitment] prevents mixing the two layouts.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct AlignedEpochCommitment<D: Digest> {
    /// Number of validators before padding the chunk trees.
    pub participants: NonZeroU32,
    /// Commitment to the committee, its size and the epoch parameters.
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

/// Identifies one signing validator and its epoch label in an aligned certificate proof.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct AlignedSignerProof<P: IdentityPublicKey> {
    /// Signer's identity public key.
    pub identity: P,
    /// Per-epoch domain-separation label.
    pub label: Label,
}

impl<P: IdentityPublicKey> Write for AlignedSignerProof<P> {
    fn write(&self, buf: &mut impl BufMut) {
        self.identity.write(buf);
        buf.put_slice(&self.label);
    }
}

impl<P: IdentityPublicKey> Read for AlignedSignerProof<P> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            identity: P::read(buf)?,
            label: Label::read(buf)?,
        })
    }
}

impl<P: IdentityPublicKey> FixedSize for AlignedSignerProof<P> {
    const SIZE: usize = P::SIZE + LABEL_LEN;
}

/// Signer records and Merkle sibling digests returned by [AlignedSuperTreeCore::prove] and
/// [read_aligned_proof].
pub type AlignedProofParts<P, D> = (Vec<AlignedSignerProof<P>>, Vec<D>);

/// Decodes signer proof entries and bounded sibling digests, checking `expected_signers` before
/// allocating when provided.
pub(crate) fn read_proof_parts<S, D>(
    buf: &mut impl Buf,
    max_participants: usize,
    expected_signers: Option<usize>,
    context: &'static str,
    max_hashes: impl FnOnce(usize, usize) -> usize,
) -> Result<(Vec<S>, Vec<D>), CodecError>
where
    S: Read<Cfg = ()> + FixedSize,
    D: Digest,
{
    // Match the bundled signer count before allocating openings.
    let signers_len = usize::read_cfg(buf, &RangeCfg::from(1..=max_participants))?;
    if let Some(expected) = expected_signers
        && signers_len != expected
    {
        return Err(CodecError::Invalid(context, "signer proof count mismatch"));
    }
    let signers = read_fixed_vec(buf, signers_len, &())?;

    // Bound the shared siblings by both committee size and signer count.
    let max_hashes = max_hashes(max_participants, signers.len());
    let proof_len = usize::read_cfg(buf, &RangeCfg::from(0..=max_hashes))?;
    let proof = read_fixed_vec(buf, proof_len, &())?;
    Ok((signers, proof))
}

/// Generates arbitrary signer proof entries and sibling digests bounded by `max_hashes`.
#[cfg(feature = "arbitrary")]
pub(crate) fn arbitrary_proof_parts<'a, S, D>(
    u: &mut Unstructured<'a>,
    count: usize,
    max_hashes: impl FnOnce(usize, usize) -> usize,
) -> ArbitraryResult<(Vec<S>, Vec<D>)>
where
    S: Arbitrary<'a>,
    D: Digest + Arbitrary<'a>,
{
    let signers = (0..count)
        .map(|_| u.arbitrary())
        .collect::<ArbitraryResult<_>>()?;
    let len = u.int_in_range(0..=max_hashes(count.max(8), count))?;
    let proof = (0..len)
        .map(|_| u.arbitrary())
        .collect::<ArbitraryResult<_>>()?;
    Ok((signers, proof))
}

/// Decodes an aligned single-chunk certificate proof for at most `max_participants` validators.
///
/// Rejects a signer count that differs from `expected_signers`, if given.
pub fn read_aligned_proof<P: IdentityPublicKey, D: Digest, E: EpochConfig>(
    buf: &mut impl Buf,
    max_participants: usize,
    expected_signers: Option<usize>,
    context: &'static str,
) -> Result<AlignedProofParts<P, D>, CodecError> {
    read_proof_parts(
        buf,
        max_participants,
        expected_signers,
        context,
        max_aligned_proof_hashes::<E>,
    )
}

/// Generates an arbitrary aligned single-chunk certificate proof with `count` signers.
#[cfg(feature = "arbitrary")]
pub fn arbitrary_aligned_proof<'a, P, D, E>(
    u: &mut Unstructured<'a>,
    count: usize,
) -> ArbitraryResult<AlignedProofParts<P, D>>
where
    P: IdentityPublicKey + Arbitrary<'a>,
    D: Digest + Arbitrary<'a>,
    E: EpochConfig,
{
    arbitrary_proof_parts(u, count, max_aligned_proof_hashes::<E>)
}

/// An aligned (chunk-major) commitment to a committee's registered roots, with the data needed
/// to prove single-chunk certificates.
pub struct AlignedSuperTreeCore<P: IdentityPublicKey, H: Hasher> {
    commitment: AlignedEpochCommitment<H::Digest>,
    identities: Vec<P>,
    labels: Vec<Option<Label>>,
    signer_metas: Vec<Option<H::Digest>>,
    chunk_roots_raw: Vec<u8>,
    chunks_tree: Vec<H::Digest>,
    node_len: usize,
    domains: SuperTreeDomains,
}

impl<P: IdentityPublicKey, H: Hasher> Clone for AlignedSuperTreeCore<P, H> {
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

impl<P: IdentityPublicKey, H: Hasher> Debug for AlignedSuperTreeCore<P, H> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlignedSuperTreeCore")
            .field("commitment", &self.commitment)
            .field("node_len", &self.node_len)
            .finish_non_exhaustive()
    }
}

impl<P: IdentityPublicKey, H: Hasher> AlignedSuperTreeCore<P, H> {
    /// Builds an aligned commitment over `identities` with optional per-validator registrations.
    /// Unregistered positions hash to empty chunk leaves.
    ///
    /// Returns `None` if the committee is empty or exceeds `u32::MAX`, `num_roots` exceeds
    /// `u32::MAX`, or a tree would exceed allocation bounds.
    ///
    /// # Panics
    ///
    /// Panics if `registrations.len() != identities.len()`, `num_roots` is not a power of two,
    /// `node_len == 0`, or any registration has the wrong root count or node width.
    pub fn build<K: AsRef<[u8]> + Sync>(
        identities: Vec<P>,
        registrations: &[Option<(Label, &[K])>],
        num_roots: usize,
        node_len: usize,
        params: &[u8],
        domains: SuperTreeDomains,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        // Enforce caller-controlled structural invariants.
        let n = identities.len();
        assert_eq!(
            registrations.len(),
            n,
            "registrations length must match identities"
        );
        assert!(
            num_roots.is_power_of_two(),
            "num_roots must be a power of two"
        );
        assert!(node_len > 0, "node_len must be non-zero");
        for (_, participant_roots) in registrations.iter().flatten() {
            assert_eq!(
                participant_roots.len(),
                num_roots,
                "registration root count must match num_roots"
            );
            assert!(
                participant_roots
                    .iter()
                    .all(|root| root.as_ref().len() == node_len),
                "registered root width must match node_len"
            );
        }

        // Reject committee or chunk counts that exceed u32 or sizes exceeding allocation limits.
        let count = NonZeroU32::new(n.try_into().ok()?)?;
        u32::try_from(num_roots).ok()?;
        let padded = n.checked_next_power_of_two()?;
        let val_depth = tree_depth(count.get());
        let digest_bytes = size_of::<H::Digest>();
        let meta_entry_bytes = size_of::<Option<H::Digest>>().max(size_of::<Option<Label>>());
        if n.checked_mul(meta_entry_bytes)
            .is_none_or(|bytes| bytes > MAX_ALLOCATION_BYTES)
        {
            return None;
        }
        if num_roots
            .checked_mul(2)
            .and_then(|nodes| nodes.checked_mul(digest_bytes))
            .is_none_or(|bytes| bytes > MAX_ALLOCATION_BYTES)
        {
            return None;
        }
        if num_roots == 1
            && padded
                .checked_mul(2)
                .and_then(|nodes| nodes.checked_mul(digest_bytes))
                .is_none_or(|bytes| bytes > MAX_ALLOCATION_BYTES)
        {
            return None;
        }
        let stride = n.checked_mul(node_len)?;
        let total_raw = num_roots.checked_mul(stride)?;
        if total_raw > MAX_ALLOCATION_BYTES {
            return None;
        }

        // Commit each registered validator's index, identity and label.
        let labels: Vec<Option<Label>> = registrations
            .iter()
            .map(|entry| entry.map(|(label, _)| label))
            .collect();
        let signer_metas = strategy.map_collect_vec(0..n, |i| {
            labels[i].as_ref().map(|label| {
                hash_signer_meta::<P, H>(domains.signer_meta, i as u32, &identities[i], label)
            })
        });

        // Store roots by chunk so that each chunk's participant roots are contiguous.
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

        // Schedule participant leaves for a single chunk and whole chunks for multiple chunks.
        let chunk_roots: Vec<H::Digest> = if num_roots == 1 {
            let leaves = strategy.map_collect_vec(0..padded, |idx| {
                chunk_subtree_root::<H>(
                    &domains,
                    node_len,
                    0,
                    0,
                    idx as u32,
                    &signer_metas,
                    &chunk_roots_raw,
                )
            });
            vec![
                build_binary_tree(&leaves, |h, node_idx, left, right| {
                    hash_chunk_node::<H>(domains.chunk_node, 0, h, node_idx, left, right)
                })[1],
            ]
        } else {
            strategy.map_collect_vec(0..num_roots, |r| {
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

        // Commit all chunk roots under one upper tree and bind the committee count.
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
    ///
    /// Returns `None` if the pairs are empty, out of order or out of range, span more than one
    /// chunk, or include an unregistered participant.
    pub fn prove(&self, signer_chunks: &[(u32, usize)]) -> Option<AlignedProofParts<P, H::Digest>> {
        // Select the single shared chunk for this proof and collect ascending registered signers.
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
            let idx: usize = Widen::widen(signer);
            if idx >= n {
                return None;
            }
            let label = self.labels[idx]?;
            signers.push(AlignedSignerProof {
                identity: self.identities[idx].clone(),
                label,
            });
            indices.push(signer);
        }

        // Prove the signers within the chunk, then append the shared path above it.
        let val_depth = tree_depth(self.commitment.participants.get());
        let stride = n * self.node_len;
        let start = chunk_idx * stride;
        let chunk_slice = &self.chunk_roots_raw[start..start + stride];
        let mut proof = prove_multiproof(val_depth, &indices, |h, sib_idx| {
            chunk_subtree_root::<H>(
                &self.domains,
                self.node_len,
                chunk_idx as u32,
                h as u8,
                sib_idx,
                &self.signer_metas,
                chunk_slice,
            )
        });
        proof.extend(extract_single_proof(&self.chunks_tree, chunk_idx));

        Some((signers, proof))
    }

    /// Verifies recovered `(chunk_idx, participant_idx, leaf)` tuples against `commitment`.
    /// Participants must be strictly ascending and share one chunk.
    pub fn verify_leaves(
        commitment: AlignedEpochCommitment<H::Digest>,
        num_roots: usize,
        params: &[u8],
        domains: SuperTreeDomains,
        leaves: &[Option<(u32, u32, H::Digest)>],
        proof: &[H::Digest],
    ) -> bool {
        if !num_roots.is_power_of_two() {
            return false;
        }

        // Every leaf must be recovered, in range, in order, and in the same chunk.
        let Some(Some((chunk_idx, _, _))) = leaves.first() else {
            return false;
        };
        let chunk_idx = *chunk_idx;
        if Widen::widen(chunk_idx) >= num_roots {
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

        // Rebuild the chunk root, then the root over all chunks, and require that the proof is
        // fully consumed.
        let val_depth = tree_depth(participants);
        let chunks_depth: usize = Widen::widen(num_roots.trailing_zeros());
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

        // Climb the shared path above the chunk and reject any trailing siblings.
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

        // Bind the reconstructed root to the trusted committee size and parameters.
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
        let n: usize = Widen::widen(participants);
        let max_hashes = max_aligned_proof_hashes_for_committee::<E>(participants);
        max_items_size_saturating(n, AlignedSignerProof::<P>::SIZE)
            .saturating_add(max_items_size_saturating(max_hashes, H::Digest::SIZE))
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::TreeLayout;
    use commonware_cryptography::{Signer as _, blake3::Blake3, ed25519};
    use commonware_parallel::Sequential;

    /// Test domain separators for aligned super-tree unit checks.
    const TEST_DOMAINS: SuperTreeDomains = SuperTreeDomains {
        signer_meta: b"test/signer-meta",
        chunk_leaf: b"test/chunk-leaf",
        empty_chunk_leaf: b"test/empty-chunk-leaf",
        chunk_node: b"test/chunk-node",
        super_node: b"test/super-node",
        super_root: b"test/super-root",
    };

    /// Committee-wide sibling bounds match the maximum over every signer count and clamp without
    /// overflow at `u32::MAX` and `usize::MAX`.
    #[test]
    fn aligned_proof_hash_bounds_match_maximum_and_saturate() {
        let to_u128 = |x: usize| {
            let wide: u64 = Widen::widen(x);
            u128::from(wide)
        };

        // Check every signer count across small and non-power-of-two committee sizes.
        for n in [1u32, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 32, 33, 64, 100] {
            let n_usize: usize = Widen::widen(n);
            let mut exact_val = 0u128;
            for s in 1..=n {
                let s_usize: usize = Widen::widen(s);
                let v = max_single_tree_hashes(u128::from(n), u128::from(s));
                assert_eq!(to_u128(max_validator_proof_hashes(n_usize, s_usize)), v);
                assert_eq!(
                    to_u128(max_aligned_proof_hashes::<TreeLayout<64, 4>>(
                        n_usize, s_usize
                    )),
                    v + 6
                );
                exact_val = exact_val.max(v);
            }
            assert_eq!(
                to_u128(max_aligned_proof_hashes_for_committee::<TreeLayout<1, 4>>(
                    n
                )),
                exact_val
            );
            assert_eq!(
                to_u128(max_aligned_proof_hashes_for_committee::<TreeLayout<4, 4>>(
                    n
                )),
                exact_val + 2
            );
            assert_eq!(
                to_u128(max_aligned_proof_hashes_for_committee::<TreeLayout<64, 4>>(
                    n
                )),
                exact_val + 6
            );
        }

        // Bounds and saturating helpers must not overflow at extreme sizes.
        assert_eq!(
            max_aligned_proof_hashes::<TreeLayout<4096, 5>>(Widen::widen(u32::MAX), 67),
            67 * 32 + 12
        );
        assert_eq!(
            max_aligned_proof_hashes::<TreeLayout<4096, 5>>(Widen::widen(u32::MAX), 1),
            32 + 12
        );
        let _ = max_aligned_proof_hashes::<TreeLayout<4096, 5>>(usize::MAX, Widen::widen(u32::MAX));
        let _ = max_aligned_proof_hashes_for_committee::<TreeLayout<4096, 5>>(u32::MAX);
        assert_eq!(clamp_u32_usize(u128::MAX), u32::MAX as usize);
        assert_eq!(max_items_size_saturating(usize::MAX, 16), usize::MAX);
    }

    /// Chunk-major addressing separates chunk, participant, identity, label, and node domains.
    #[test]
    fn chunk_major_addressing_separates_domains() {
        let id_a = ed25519::PrivateKey::from_seed(1).public_key();
        let id_b = ed25519::PrivateKey::from_seed(2).public_key();
        let label_a = [0x11u8; LABEL_LEN];
        let label_b = [0x22u8; LABEL_LEN];
        let root_a = [0x33u8; 16];

        // Signer metadata binds participant index, identity, and label.
        let meta_p0 = hash_signer_meta::<_, Blake3>(TEST_DOMAINS.signer_meta, 0, &id_a, &label_a);
        let meta_p1 = hash_signer_meta::<_, Blake3>(TEST_DOMAINS.signer_meta, 1, &id_a, &label_a);
        let meta_id_b = hash_signer_meta::<_, Blake3>(TEST_DOMAINS.signer_meta, 0, &id_b, &label_a);
        let meta_lb = hash_signer_meta::<_, Blake3>(TEST_DOMAINS.signer_meta, 0, &id_a, &label_b);
        assert_ne!(meta_p0, meta_p1);
        assert_ne!(meta_p0, meta_id_b);
        assert_ne!(meta_p0, meta_lb);

        // Chunk leaves and padding leaves bind chunk and participant indices.
        let leaf_c0_p0 =
            hash_chunk_leaf::<Blake3>(TEST_DOMAINS.chunk_leaf, 0, 0, &meta_p0, &root_a);
        let leaf_c1_p0 =
            hash_chunk_leaf::<Blake3>(TEST_DOMAINS.chunk_leaf, 1, 0, &meta_p0, &root_a);
        let leaf_c0_p1 =
            hash_chunk_leaf::<Blake3>(TEST_DOMAINS.chunk_leaf, 0, 1, &meta_p0, &root_a);
        let empty_c0_p0 = hash_empty_chunk_leaf::<Blake3>(TEST_DOMAINS.empty_chunk_leaf, 0, 0);
        let empty_c1_p0 = hash_empty_chunk_leaf::<Blake3>(TEST_DOMAINS.empty_chunk_leaf, 1, 0);
        assert_ne!(leaf_c0_p0, leaf_c1_p0);
        assert_ne!(leaf_c0_p0, leaf_c0_p1);
        assert_ne!(leaf_c0_p0, empty_c0_p0);
        assert_ne!(empty_c0_p0, empty_c1_p0);

        // Chunk nodes separate chunk index and stay distinct from super-tree nodes.
        let n_c0 =
            hash_chunk_node::<Blake3>(TEST_DOMAINS.chunk_node, 0, 1, 0, &leaf_c0_p0, &leaf_c1_p0);
        let n_c1 =
            hash_chunk_node::<Blake3>(TEST_DOMAINS.chunk_node, 1, 1, 0, &leaf_c0_p0, &leaf_c1_p0);
        let super_n =
            hash_super_node::<Blake3>(TEST_DOMAINS.super_node, 1, 0, &leaf_c0_p0, &leaf_c1_p0);
        assert_ne!(n_c0, n_c1);
        assert_ne!(n_c0, super_n);
    }

    /// Aligned leaf verification rejects a padding position even with its authentic empty digest.
    #[test]
    fn aligned_chunk_major_rejects_padded_tail() {
        let params = b"test-params";

        // Commit three validators in a single chunk, leaving one padding leaf at index 3.
        let mut entries: Vec<_> = (0..3usize)
            .map(|i| {
                let pk = ed25519::PrivateKey::from_seed(Widen::widen(i + 1)).public_key();
                let label = [i as u8; LABEL_LEN];
                (pk, label)
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let raw_roots: Vec<Vec<[u8; 16]>> = (0..3usize).map(|p| vec![[p as u8; 16]]).collect();
        let registrations: Vec<_> = entries
            .iter()
            .zip(&raw_roots)
            .map(|((_, l), r)| Some((*l, r.as_slice())))
            .collect();

        let core = AlignedSuperTreeCore::<ed25519::PublicKey, Blake3>::build(
            entries.iter().map(|(pk, _)| pk.clone()).collect(),
            &registrations,
            1,
            16,
            params,
            TEST_DOMAINS,
            &Sequential,
        )
        .unwrap();

        // Swap validator 2's bottom sibling so the proof opens the padded position at index 3.
        let (_, proof_for_2) = core.prove(&[(2, 0)]).unwrap();
        let meta2 = hash_signer_meta::<_, Blake3>(
            TEST_DOMAINS.signer_meta,
            2,
            &entries[2].0,
            &entries[2].1,
        );
        let leaf2 =
            hash_chunk_leaf::<Blake3>(TEST_DOMAINS.chunk_leaf, 0, 2, &meta2, &raw_roots[2][0]);
        let empty3 = hash_empty_chunk_leaf::<Blake3>(TEST_DOMAINS.empty_chunk_leaf, 0, 3);
        let padded_proof = vec![leaf2, proof_for_2[1]];

        // The padding position (index 3) must be rejected even with its authentic leaf digest.
        assert!(
            !AlignedSuperTreeCore::<ed25519::PublicKey, Blake3>::verify_leaves(
                core.commitment(),
                1,
                params,
                TEST_DOMAINS,
                &[Some((0, 3, empty3))],
                &padded_proof,
            )
        );
    }
}
