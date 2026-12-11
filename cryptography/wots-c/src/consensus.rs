//! Epoch-registered Merkle-tree WOTS+C consensus signatures.
//!
//! Each validator commits once per epoch to `E::SLOTS` one-time WOTS+C keys partitioned across
//! `E::NUM_ROOTS` binary Merkle subtrees (`EpochRoots<V, E>`):
//!
//! ```text
//!   EpochRoots<V, E> = (label, [R_0, R_1, ..., R_{NUM_ROOTS - 1}])
//!
//!   subtree r (0 <= r < NUM_ROOTS):
//!            R_r                       (published once per epoch)
//!           /   \
//!          *     *                     SUBTREE_HEIGHT levels (16 B per level for N=16)
//!         / \   / \
//!     K(s0) K(s1) ... K(s_{B-1})       B = SLOTS / NUM_ROOTS one-time WOTS+C keys
//! ```
//!
//! Each vote (`Notarize`, `Nullify`, or `Finalize`) allocates the next monotonic `slot: u32`,
//! signs the subject's domain-separated digest under `K(slot)`, and attaches the
//! `E::SUBTREE_HEIGHT`-hash path to `R_{slot / B}`.
//!
//! - **Decoupled from view numbers**: Stable-leader view jumps do not waste signing slots.
//! - **Top-Bottom sliding memory**: Signers retain only the `E::NUM_ROOTS` published roots, the
//!   active subtree, and an incrementally built next-subtree leaf buffer (under 300 KiB RAM for
//!   `Epoch2p23Roots16384`, vs >500 MiB for a materialized full tree).
//! - **Retry-idempotent and crash-safe**: Active signed digests are cached so timeout retries reuse
//!   the exact same `(slot, signature)`, and startup journal replay advances `next_slot` past every
//!   locally produced signature via `recover_signature` and `recover_certificate`.

use crate::{
    scheme::{
        Label, PreparedKey, PublicKey, SEED_LEN, Signature, Variant, hash_message_digest,
        private::HashSuite, recover_public_keys_batch_digests,
    },
    simd::MAX_N,
};
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, sync::Arc, vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, Encode as _, EncodeSize, Error as CodecError, FixedSize, Read,
    ReadExt, Write,
};
use commonware_cryptography::{
    PublicKey as IdentityPublicKey, Secret, Signer as IdentitySigner,
    certificate::{
        AssemblyError, Attestation, Namespace, Scheme as CertificateScheme, Signers, Subject,
        Verification,
    },
};
use commonware_parallel::Strategy;
#[cfg(feature = "std")]
use commonware_utils::sync::Mutex;
use commonware_utils::{
    Faults, Participant,
    iter::NonEmpty,
    ordered::{BiMap, Quorum, Set},
};
#[cfg(not(feature = "std"))]
use core::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use core::{fmt::Debug, hash::Hash, marker::PhantomData};
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{collections::BTreeSet, sync::Arc, vec, vec::Vec};

const DOMAIN_NODE: &[u8] = b"_COMMONWARE_WOTS_C_CONSENSUS_NODE";
const DOMAIN_REGISTRATION: &[u8] = b"_COMMONWARE_WOTS_C_CONSENSUS_REGISTRATION";
const DOMAIN_EMPTY_ROOT: &[u8] = b"_COMMONWARE_WOTS_C_CONSENSUS_EMPTY_ROOT";

/// Maximum batch size for leaf keygen so temporary per-thread memory stays bounded.
const KEYGEN_LEAF_CHUNK: usize = 512;

/// Leaves built per incremental next-subtree step (8 * 14 = 112 = 7 full 16-lane SIMD waves
/// for W512, keeping inline signing free of subtree work on 7 out of 8 votes).
#[cfg(feature = "std")]
const NEXT_SUBTREE_STEP_BATCH: usize = 8;

/// Epoch Merkle-tree geometry configuration.
///
/// Sealed to the workspace's power-of-two epoch profiles.
pub trait EpochConfig:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + sealed::SealedEpoch
{
    /// Total number of one-time signing slots covered by one epoch tree (power of two).
    const SLOTS: usize;

    /// Number of Merkle subtree roots published per validator (power of two, `<= SLOTS`).
    const NUM_ROOTS: usize;

    /// Height of each Merkle subtree (`log2(SLOTS / NUM_ROOTS)`), equal to the Merkle path
    /// length in hashes.
    const SUBTREE_HEIGHT: usize;

    /// Inline fixed-size array of `SUBTREE_HEIGHT` Merkle sibling nodes (zero heap allocation).
    type Path<T: Clone + Debug + Eq + Hash + Send + Sync + 'static>: AsRef<[T]>
        + AsMut<[T]>
        + Clone
        + Debug
        + Eq
        + Hash
        + Send
        + Sync
        + 'static;

    /// Builds an inline path by invoking `f(level)` for each level in `0..SUBTREE_HEIGHT`.
    fn build_path<T>(f: impl FnMut(usize) -> T) -> Self::Path<T>
    where
        T: Clone + Debug + Eq + Hash + Send + Sync + 'static;
}

mod sealed {
    pub trait SealedEpoch {}
}

macro_rules! impl_epoch_config {
    ($ty:ident, $slots:expr, $roots:expr, $height:literal) => {
        impl sealed::SealedEpoch for $ty {}
        impl EpochConfig for $ty {
            const SLOTS: usize = $slots;
            const NUM_ROOTS: usize = $roots;
            const SUBTREE_HEIGHT: usize = $height;
            type Path<T: Clone + Debug + Eq + Hash + Send + Sync + 'static> = [T; $height];

            #[inline]
            fn build_path<T>(f: impl FnMut(usize) -> T) -> Self::Path<T>
            where
                T: Clone + Debug + Eq + Hash + Send + Sync + 'static,
            {
                core::array::from_fn(f)
            }
        }
    };
}

/// 7-day multi-root production profile: `2^23` (8,388,608) slots across 16,384 roots
/// (256 KiB/validator for `N = 16`, `SUBTREE_HEIGHT = 9` -> 144 B path, 388 B `W512` vote).
///
/// At 7 blocks/s (2 votes/block = 14 slots/s), covers 6.93 days of continuous consensus.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p23Roots16384;
impl_epoch_config!(Epoch2p23Roots16384, 1 << 23, 16_384, 9);

/// 7-day compact-root profile: `2^23` (8,388,608) slots across 4,096 roots
/// (64 KiB/validator for `N = 16`, `SUBTREE_HEIGHT = 11` -> 176 B path, 420 B `W512` vote).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p23Roots4096;
impl_epoch_config!(Epoch2p23Roots4096, 1 << 23, 4_096, 11);

/// 65,536-slot multi-root profile across 64 roots (1 KiB/validator, `SUBTREE_HEIGHT = 10`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p16Roots64;
impl_epoch_config!(Epoch2p16Roots64, 65_536, 64, 10);

/// Single-root 65,536-slot profile (`SUBTREE_HEIGHT = 16`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p16Root1;
impl_epoch_config!(Epoch2p16Root1, 65_536, 1, 16);

/// Single-root 16,384-slot profile (`SUBTREE_HEIGHT = 14`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p14Root1;
impl_epoch_config!(Epoch2p14Root1, 16_384, 1, 14);

/// Medium multi-root test profile: 1,024 slots across 4 roots (`SUBTREE_HEIGHT = 8`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p10Roots4;
impl_epoch_config!(Epoch2p10Roots4, 1_024, 4, 8);

/// Compact 256-slot single-root profile (`SUBTREE_HEIGHT = 8`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p8Root1;
impl_epoch_config!(Epoch2p8Root1, 256, 1, 8);

/// Small multi-root profile: 64 slots across 4 roots (`SUBTREE_HEIGHT = 4`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p6Roots4;
impl_epoch_config!(Epoch2p6Roots4, 64, 4, 4);

/// Minimal multi-root profile: 16 slots across 2 roots (`SUBTREE_HEIGHT = 3`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p4Roots2;
impl_epoch_config!(Epoch2p4Roots2, 16, 2, 3);

#[inline(always)]
const fn slots_per_root<E: EpochConfig>() -> usize {
    E::SLOTS / E::NUM_ROOTS
}

// ============================================================================
// Merkle Helpers
// ============================================================================

#[inline]
fn hash_merkle_node<V: Variant>(
    label: &Label,
    root_idx: u32,
    height: u8,
    node_idx: u32,
    left: &[u8],
    right: &[u8],
) -> [u8; MAX_N] {
    <V::Suite as HashSuite>::hash_n(
        &[
            DOMAIN_NODE,
            label,
            &root_idx.to_le_bytes(),
            &[height],
            &node_idx.to_le_bytes(),
            &left[..V::N],
            &right[..V::N],
        ],
        V::N,
    )
}

#[inline]
fn empty_subtree_root<V: Variant>(label: &Label, root_idx: u32) -> PublicKey<V> {
    let raw =
        <V::Suite as HashSuite>::hash_n(&[DOMAIN_EMPTY_ROOT, label, &root_idx.to_le_bytes()], V::N);
    PublicKey::decode(Copying(&raw[..V::N])).expect("hash output matches PublicKey size")
}

#[inline]
fn verify_merkle_path<V: Variant, E: EpochConfig>(
    roots: &EpochRoots<V, E>,
    slot: u32,
    leaf: &[u8],
    path: &[PublicKey<V>],
) -> bool {
    let slot_usize = slot as usize;
    if slot_usize >= E::SLOTS || path.len() != E::SUBTREE_HEIGHT {
        return false;
    }
    let per_root = slots_per_root::<E>();
    let root_idx = slot_usize / per_root;
    let mut idx = (slot_usize % per_root) as u32;

    let mut cur = [0u8; MAX_N];
    cur[..V::N].copy_from_slice(&leaf[..V::N]);
    for (h, sib) in path.iter().enumerate() {
        let is_right = (idx & 1) == 1;
        idx >>= 1;
        cur = if is_right {
            hash_merkle_node::<V>(
                &roots.label,
                root_idx as u32,
                (h + 1) as u8,
                idx,
                sib.as_ref(),
                &cur[..V::N],
            )
        } else {
            hash_merkle_node::<V>(
                &roots.label,
                root_idx as u32,
                (h + 1) as u8,
                idx,
                &cur[..V::N],
                sib.as_ref(),
            )
        };
    }
    cur[..V::N] == *roots.roots[root_idx].as_ref()
}

/// Packed flat binary Merkle subtree holding `2 * B - 1` nodes of `V::N` bytes each.
///
/// Level 0 (the `B = SLOTS / NUM_ROOTS` leaves) occupies indices `0..B`, level 1 occupies
/// `B..B + B/2`, and the root occupies index `2 * B - 2`.
#[derive(Clone)]
struct FlatSubtree<V: Variant, E: EpochConfig> {
    #[cfg(feature = "std")]
    root_idx: usize,
    nodes: Vec<u8>,
    _marker: PhantomData<(V, E)>,
}

impl<V: Variant, E: EpochConfig> FlatSubtree<V, E> {
    /// Builds all internal nodes above `leaves` (length `slots_per_root::<E>() * V::N`).
    fn from_leaves(label: &Label, root_idx: usize, leaves: Vec<u8>) -> Self {
        let n = V::N;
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
                let parent = hash_merkle_node::<V>(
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

    /// Computes every leaf of subtree `root_idx` in bounded SIMD chunks and folds the tree.
    fn build(seed: &[u8; SEED_LEN], label: Label, root_idx: usize) -> Self {
        let n = V::N;
        let per_root = slots_per_root::<E>();
        let base_slot = (root_idx * per_root) as u64;
        let mut leaves = vec![0u8; per_root * n];
        let mut done = 0usize;
        while done < per_root {
            let chunk = (per_root - done).min(KEYGEN_LEAF_CHUNK);
            let pks =
                PreparedKey::<V>::public_keys_batch(seed, label, base_slot + done as u64, chunk);
            for (k, pk) in pks.iter().enumerate() {
                let off = (done + k) * n;
                leaves[off..off + n].copy_from_slice(pk.as_ref());
            }
            done += chunk;
        }
        Self::from_leaves(&label, root_idx, leaves)
    }

    fn root(&self) -> PublicKey<V> {
        let n = V::N;
        let start = self.nodes.len() - n;
        PublicKey::decode(Copying(&self.nodes[start..])).expect("root matches PublicKey size")
    }

    fn merkle_path(&self, leaf_idx: usize) -> E::Path<PublicKey<V>> {
        let n = V::N;
        let mut idx = leaf_idx;
        let mut level_off = 0usize;
        let mut level_len = slots_per_root::<E>();
        E::build_path(|_| {
            let sib = idx ^ 1;
            let off = (level_off + sib) * n;
            let node = PublicKey::decode(Copying(&self.nodes[off..off + n]))
                .expect("node matches PublicKey size");
            level_off += level_len;
            level_len >>= 1;
            idx >>= 1;
            node
        })
    }
}

/// Computes only the `PublicKey<V>` root of subtree `root_idx` using bounded working memory.
fn compute_subtree_root<V: Variant, E: EpochConfig>(
    seed: &[u8; SEED_LEN],
    label: Label,
    root_idx: usize,
) -> PublicKey<V> {
    let n = V::N;
    let per_root = slots_per_root::<E>();
    let base_slot = (root_idx * per_root) as u64;
    let mut level = vec![0u8; per_root * n];
    let mut done = 0usize;
    while done < per_root {
        let chunk = (per_root - done).min(KEYGEN_LEAF_CHUNK);
        let pks = PreparedKey::<V>::public_keys_batch(seed, label, base_slot + done as u64, chunk);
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
            let parent = hash_merkle_node::<V>(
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
    PublicKey::decode(Copying(&level[..n])).expect("root matches PublicKey size")
}

// ============================================================================
// EpochRoots, EpochRegistration, EpochTree
// ============================================================================

/// Published per-validator epoch Merkle roots (`label` + `E::NUM_ROOTS` roots).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EpochRoots<V: Variant, E: EpochConfig> {
    /// Validator's per-epoch randomizer label.
    pub label: Label,
    /// `E::NUM_ROOTS` Merkle subtree roots.
    pub roots: Vec<PublicKey<V>>,
    _epoch: PhantomData<E>,
}

impl<V: Variant, E: EpochConfig> EpochRoots<V, E> {
    /// Constructs `EpochRoots` after verifying the root count matches `E::NUM_ROOTS`.
    pub fn new(label: Label, roots: Vec<PublicKey<V>>) -> Option<Self> {
        if roots.len() != E::NUM_ROOTS {
            return None;
        }
        Some(Self {
            label,
            roots,
            _epoch: PhantomData,
        })
    }
}

impl<V: Variant, E: EpochConfig> Write for EpochRoots<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.label);
        for root in &self.roots {
            root.write(buf);
        }
    }
}

impl<V: Variant, E: EpochConfig> Read for EpochRoots<V, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let label = Label::read(buf)?;
        let mut roots = Vec::with_capacity(E::NUM_ROOTS);
        for _ in 0..E::NUM_ROOTS {
            roots.push(PublicKey::read(buf)?);
        }
        Ok(Self {
            label,
            roots,
            _epoch: PhantomData,
        })
    }
}

impl<V: Variant, E: EpochConfig> FixedSize for EpochRoots<V, E> {
    const SIZE: usize = crate::LABEL_LEN + E::NUM_ROOTS * PublicKey::<V>::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, E: EpochConfig> arbitrary::Arbitrary<'_> for EpochRoots<V, E> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let label = u.arbitrary()?;
        let mut roots = Vec::with_capacity(E::NUM_ROOTS);
        for _ in 0..E::NUM_ROOTS {
            roots.push(u.arbitrary()?);
        }
        Ok(Self {
            label,
            roots,
            _epoch: PhantomData,
        })
    }
}

/// Identity-signed epoch registration binding a validator's long-term identity key to its
/// [EpochRoots] for a specific `epoch_id`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct EpochRegistration<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    /// Epoch identifier.
    pub epoch_id: u64,
    /// Validator's published epoch roots.
    pub roots: EpochRoots<V, E>,
    /// Signature over `(epoch_id, roots)` under the validator's identity key (e.g., SLH-DSA-B-128f).
    pub signature: P::Signature,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EpochRegistration<P, V, E> {
    fn registration_payload(epoch_id: u64, roots: &EpochRoots<V, E>) -> Vec<u8> {
        let mut payload =
            Vec::with_capacity(DOMAIN_REGISTRATION.len() + 8 + EpochRoots::<V, E>::SIZE);
        payload.extend_from_slice(DOMAIN_REGISTRATION);
        payload.extend_from_slice(&epoch_id.to_le_bytes());
        payload.extend_from_slice(&roots.encode());
        payload
    }

    /// Signs `(epoch_id, roots)` using `signer` under `namespace`.
    pub fn sign<S: IdentitySigner<PublicKey = P, Signature = P::Signature>>(
        signer: &S,
        namespace: &[u8],
        epoch_id: u64,
        roots: EpochRoots<V, E>,
    ) -> Self {
        let payload = Self::registration_payload(epoch_id, &roots);
        let signature = signer.sign(namespace, &payload);
        Self {
            epoch_id,
            roots,
            signature,
        }
    }

    /// Verifies that `identity` signed `(self.epoch_id, self.roots)` under `namespace`.
    pub fn verify(&self, identity: &P, namespace: &[u8]) -> bool {
        let payload = Self::registration_payload(self.epoch_id, &self.roots);
        identity.verify(namespace, &payload, &self.signature)
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Write for EpochRegistration<P, V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.epoch_id.write(buf);
        self.roots.write(buf);
        self.signature.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Read for EpochRegistration<P, V, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let epoch_id = u64::read(buf)?;
        let roots = EpochRoots::read(buf)?;
        let signature = P::Signature::read(buf)?;
        Ok(Self {
            epoch_id,
            roots,
            signature,
        })
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> FixedSize for EpochRegistration<P, V, E> {
    const SIZE: usize = u64::SIZE + EpochRoots::<V, E>::SIZE + P::Signature::SIZE;
}

/// Top-Bottom sliding epoch tree for one validator.
///
/// Retains only the secret seed, the `E::NUM_ROOTS` published roots, and the active subtree
/// (built lazily on demand with incremental next-subtree leaf stepping), keeping validator memory
/// under 300 KiB even for `Epoch2p23Roots16384`.
pub struct EpochTree<V: Variant, E: EpochConfig> {
    seed: Secret<[u8; SEED_LEN]>,
    label: Label,
    roots: Vec<PublicKey<V>>,
    active_roots: usize,
    #[cfg(feature = "std")]
    initial_subtree: FlatSubtree<V, E>,
    _epoch: PhantomData<E>,
}

impl<V: Variant, E: EpochConfig> EpochTree<V, E> {
    /// Builds all `E::NUM_ROOTS` subtrees sequentially.
    pub fn build(seed: [u8; SEED_LEN], label: Label) -> Self {
        Self::build_parallel(seed, label, &commonware_parallel::Sequential)
    }

    /// Builds all `E::NUM_ROOTS` subtrees in parallel using `strategy`.
    pub fn build_parallel(seed: [u8; SEED_LEN], label: Label, strategy: &impl Strategy) -> Self {
        Self::build_prefix(seed, label, E::NUM_ROOTS, strategy)
    }

    /// Builds the first `active_roots` subtrees genuinely in parallel and fills the remaining
    /// `active_roots..E::NUM_ROOTS` slots with domain-separated empty commitments.
    ///
    /// Useful for devnets and benchmarks that exercise the full `EpochRoots<V, E>` wire geometry
    /// without computing all `E::SLOTS` leaves upfront. Signing beyond
    /// `active_roots * (E::SLOTS / E::NUM_ROOTS)` slots fails closed (`None`).
    ///
    /// # Panics
    ///
    /// Panics if `active_roots == 0` or `active_roots > E::NUM_ROOTS`.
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
        let initial_subtree = FlatSubtree::<V, E>::build(&seed, label, 0);
        let mut roots = Vec::with_capacity(E::NUM_ROOTS);
        roots.push(initial_subtree.root());

        if active_roots > 1 {
            let rest: Vec<usize> = (1..active_roots).collect();
            let tail_roots =
                strategy.map_collect_vec(&rest, |&r| compute_subtree_root::<V, E>(&seed, label, r));
            roots.extend(tail_roots);
        }
        for r in active_roots..E::NUM_ROOTS {
            roots.push(empty_subtree_root::<V>(&label, r as u32));
        }

        Self {
            seed: Secret::new(seed),
            label,
            roots,
            active_roots,
            #[cfg(feature = "std")]
            initial_subtree,
            _epoch: PhantomData,
        }
    }

    /// Reconstructs an `EpochTree` immediately from its `seed` and previously published
    /// `EpochRoots` without recomputing all `E::NUM_ROOTS` subtrees.
    ///
    /// Recomputes subtree `0` and verifies that its root matches `roots.roots[0]`, returning
    /// `None` on mismatch.
    pub fn from_roots(seed: [u8; SEED_LEN], roots: EpochRoots<V, E>) -> Option<Self> {
        Self::from_roots_prefix(seed, roots, E::NUM_ROOTS)
    }

    /// Reconstructs a prefix-built `EpochTree` from `seed` and `roots`, capping signing at
    /// `active_roots` subtrees.
    pub fn from_roots_prefix(
        seed: [u8; SEED_LEN],
        roots: EpochRoots<V, E>,
        active_roots: usize,
    ) -> Option<Self> {
        if active_roots == 0 || active_roots > E::NUM_ROOTS || roots.roots.len() != E::NUM_ROOTS {
            return None;
        }
        let initial_subtree = FlatSubtree::<V, E>::build(&seed, roots.label, 0);
        if initial_subtree.root() != roots.roots[0] {
            return None;
        }
        Some(Self {
            seed: Secret::new(seed),
            label: roots.label,
            roots: roots.roots,
            active_roots,
            #[cfg(feature = "std")]
            initial_subtree,
            _epoch: PhantomData,
        })
    }

    /// Returns the public `EpochRoots` committed to by this tree.
    pub fn roots(&self) -> EpochRoots<V, E> {
        EpochRoots {
            label: self.label,
            roots: self.roots.clone(),
            _epoch: PhantomData,
        }
    }

    /// Returns the number of active subtrees backed by real WOTS+C keys.
    pub const fn active_roots(&self) -> usize {
        self.active_roots
    }

    /// Returns the maximum number of signing slots available in this tree.
    pub const fn max_slots(&self) -> usize {
        self.active_roots * slots_per_root::<E>()
    }
}

// ============================================================================
// Wire Payloads: VoteSignature (CodecFixed) & Certificate
// ============================================================================

/// Fixed-size individual vote signature (`slot || wots_c_sig || merkle_path`).
///
/// With `WotsCBlake3W512` (240 B) and `Epoch2p23Roots16384` (`SUBTREE_HEIGHT = 9`, 144 B path),
/// every vote is `4 + 240 + 144 = 388 B` with zero padding.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct VoteSignature<V: Variant, E: EpochConfig> {
    /// Monotonic one-time key slot in `0..E::SLOTS`.
    pub slot: u32,
    /// One-time WOTS+C signature under `K(slot)`.
    pub signature: Signature<V>,
    /// Inline Merkle authentication path of length `E::SUBTREE_HEIGHT`.
    pub path: E::Path<PublicKey<V>>,
    _epoch: PhantomData<E>,
}

impl<V: Variant, E: EpochConfig> Write for VoteSignature<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.slot.write(buf);
        self.signature.write(buf);
        for node in self.path.as_ref() {
            node.write(buf);
        }
    }
}

impl<V: Variant, E: EpochConfig> Read for VoteSignature<V, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let slot = u32::read(buf)?;
        if (slot as usize) >= E::SLOTS {
            return Err(CodecError::Invalid(
                "wots_c::consensus::VoteSignature",
                "slot out of range",
            ));
        }
        let signature = Signature::read(buf)?;
        let mut err = None;
        let path = E::build_path(|_| {
            if err.is_some() {
                return PublicKey::zero();
            }
            match PublicKey::read(buf) {
                Ok(node) => node,
                Err(e) => {
                    err = Some(e);
                    PublicKey::zero()
                }
            }
        });
        if let Some(e) = err {
            return Err(e);
        }
        Ok(Self {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        })
    }
}

impl<V: Variant, E: EpochConfig> FixedSize for VoteSignature<V, E> {
    const SIZE: usize = u32::SIZE + Signature::<V>::SIZE + E::SUBTREE_HEIGHT * PublicKey::<V>::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, E: EpochConfig> arbitrary::Arbitrary<'_> for VoteSignature<V, E> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let max_slot = (E::SLOTS - 1) as u32;
        let slot = u.int_in_range(0..=max_slot)?;
        let signature = u.arbitrary()?;
        let mut err = None;
        let path = E::build_path(|_| {
            if err.is_some() {
                return PublicKey::zero();
            }
            match u.arbitrary() {
                Ok(node) => node,
                Err(e) => {
                    err = Some(e);
                    PublicKey::zero()
                }
            }
        });
        if let Some(e) = err {
            return Err(e);
        }
        Ok(Self {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        })
    }
}

/// Self-contained consensus certificate pairing a signer bitmap with each signer's
/// [VoteSignature].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Certificate<V: Variant, E: EpochConfig> {
    /// Bitmap of participants who signed this certificate.
    pub signers: Signers,
    /// Per-signer vote signatures in ascending participant order matching `signers`.
    pub signatures: Vec<VoteSignature<V, E>>,
}

impl<V: Variant, E: EpochConfig> Write for Certificate<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.signers.write(buf);
        for sig in &self.signatures {
            sig.write(buf);
        }
    }
}

impl<V: Variant, E: EpochConfig> EncodeSize for Certificate<V, E> {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.signatures.len() * VoteSignature::<V, E>::SIZE
    }
}

impl<V: Variant, E: EpochConfig> Read for Certificate<V, E> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        let signers = Signers::read_cfg(buf, max_participants)?;
        let count = signers.count();
        if count == 0 {
            return Err(CodecError::Invalid(
                "wots_c::consensus::Certificate",
                "empty signers",
            ));
        }
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            signatures.push(VoteSignature::read(buf)?);
        }
        Ok(Self {
            signers,
            signatures,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, E: EpochConfig> arbitrary::Arbitrary<'_> for Certificate<V, E> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let count = u.int_in_range(1usize..=8usize)?;
        let signers = Signers::new(count as u32, (0..count as u32).map(Participant::new))
            .expect("valid signers");
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            signatures.push(u.arbitrary()?);
        }
        Ok(Self {
            signers,
            signatures,
        })
    }
}

// ============================================================================
// Signer State (Sliding Subtrees + Batched Next-Subtree Builder)
// ============================================================================

#[cfg(feature = "std")]
struct SlidingState<V: Variant, E: EpochConfig> {
    next_slot: u64,
    current: FlatSubtree<V, E>,
    /// Incrementally computed leaves for `current.root_idx + 1` (empty when none in flight).
    next_root_idx: usize,
    next_leaves: Vec<u8>,
    next_built: usize,
}

#[cfg(feature = "std")]
impl<V: Variant, E: EpochConfig> SlidingState<V, E> {
    fn new(initial: FlatSubtree<V, E>, active_roots: usize) -> Self {
        let per_root = slots_per_root::<E>();
        let next_leaves = if active_roots > 1 {
            vec![0u8; per_root * V::N]
        } else {
            Vec::new()
        };
        Self {
            next_slot: 0,
            current: initial,
            next_root_idx: 1,
            next_leaves,
            next_built: 0,
        }
    }

    fn ensure_subtree(
        &mut self,
        seed: &[u8; SEED_LEN],
        label: Label,
        roots: &[PublicKey<V>],
        active_roots: usize,
        target_root: usize,
    ) -> bool {
        if self.current.root_idx == target_root {
            return true;
        }
        let per_root = slots_per_root::<E>();
        let n = V::N;

        let new_subtree = if target_root == self.next_root_idx && !self.next_leaves.is_empty() {
            // Finish any unbuilt leaves of the prefetched subtree (usually 0 in steady state).
            if self.next_built < per_root {
                let base_slot = (target_root * per_root) as u64;
                let mut done = self.next_built;
                while done < per_root {
                    let chunk = (per_root - done).min(KEYGEN_LEAF_CHUNK);
                    let pks = PreparedKey::<V>::public_keys_batch(
                        seed,
                        label,
                        base_slot + done as u64,
                        chunk,
                    );
                    for (k, pk) in pks.iter().enumerate() {
                        let off = (done + k) * n;
                        self.next_leaves[off..off + n].copy_from_slice(pk.as_ref());
                    }
                    done += chunk;
                }
            }
            let leaves = core::mem::take(&mut self.next_leaves);
            FlatSubtree::<V, E>::from_leaves(&label, target_root, leaves)
        } else {
            FlatSubtree::<V, E>::build(seed, label, target_root)
        };

        if new_subtree.root() != roots[target_root] {
            return false;
        }

        self.current = new_subtree;
        self.next_root_idx = target_root + 1;
        self.next_built = 0;
        if self.next_root_idx < active_roots {
            if self.next_leaves.len() != per_root * n {
                self.next_leaves = vec![0u8; per_root * n];
            }
        } else {
            self.next_leaves.clear();
        }
        true
    }

    /// Advances the incremental build of `current.root_idx + 1` by up to `max_leaves` leaves
    /// using cross-key SIMD waves, returning the number of leaves built.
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
        let count = (per_root - self.next_built).min(max_leaves);
        let start_slot = (self.next_root_idx * per_root + self.next_built) as u64;
        let pks = PreparedKey::<V>::public_keys_batch(seed, label, start_slot, count);
        let n = V::N;
        for (k, pk) in pks.iter().enumerate() {
            let off = (self.next_built + k) * n;
            self.next_leaves[off..off + n].copy_from_slice(pk.as_ref());
        }
        self.next_built += count;
        count
    }
}

struct SignerState<V: Variant, E: EpochConfig> {
    index: Participant,
    seed: Secret<[u8; SEED_LEN]>,
    label: Label,
    roots: Vec<PublicKey<V>>,
    active_roots: usize,
    max_slots: u32,
    #[cfg(feature = "std")]
    sliding: Mutex<SlidingState<V, E>>,
    #[cfg(not(feature = "std"))]
    next_slot: AtomicU32,
    _epoch: PhantomData<E>,
}

impl<V: Variant, E: EpochConfig> Debug for SignerState<V, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignerState")
            .field("index", &self.index)
            .field("active_roots", &self.active_roots)
            .field("max_slots", &self.max_slots)
            .finish()
    }
}

impl<V: Variant, E: EpochConfig> SignerState<V, E> {
    fn new(index: Participant, tree: EpochTree<V, E>) -> Self {
        let max_slots = u32::try_from(tree.max_slots()).expect("epoch slots fit in u32");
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
            #[cfg(feature = "std")]
            sliding,
            #[cfg(not(feature = "std"))]
            next_slot: AtomicU32::new(0),
            _epoch: PhantomData,
        }
    }

    fn prepare_next_subtree(&self, max_leaves: usize) -> usize {
        #[cfg(feature = "std")]
        {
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

    fn sign_digest(&self, msg_digest: &[u8; 32]) -> Option<VoteSignature<V, E>> {
        #[cfg(feature = "std")]
        {
            // Claim the next monotonic slot and copy its inline Merkle path under the lock,
            // then drop the lock before salt grinding and WOTS+C chain signing.
            let (slot, path) = {
                let mut guard = self.sliding.lock();
                if guard.next_slot >= u64::from(self.max_slots) {
                    return None;
                }
                let slot = guard.next_slot as u32;
                let per_root = slots_per_root::<E>();
                let root_idx = (slot as usize) / per_root;
                let leaf_idx = (slot as usize) % per_root;

                let ok = self.seed.expose(|s| {
                    guard.ensure_subtree(s, self.label, &self.roots, self.active_roots, root_idx)
                });
                if !ok {
                    return None;
                }
                guard.next_slot += 1;
                let path = guard.current.merkle_path(leaf_idx);

                // If background preparation has not stayed ahead of `leaf_idx`, advance in a
                // full cross-key SIMD batch (leaving 7 of 8 votes free of subtree work).
                if guard.next_built <= leaf_idx {
                    self.seed.expose(|s| {
                        guard.step_next_subtree_batch(
                            s,
                            self.label,
                            self.active_roots,
                            NEXT_SUBTREE_STEP_BATCH,
                        );
                    });
                }
                (slot, path)
            };

            let signature = self.seed.expose(|s| {
                PreparedKey::<V>::sign_stateless_digest(s, self.label, u64::from(slot), msg_digest)
            });
            Some(VoteSignature {
                slot,
                signature,
                path,
                _epoch: PhantomData,
            })
        }
        #[cfg(not(feature = "std"))]
        {
            let slot = loop {
                let cur = self.next_slot.load(AtomicOrdering::SeqCst);
                if cur >= self.max_slots {
                    return None;
                }
                if self
                    .next_slot
                    .compare_exchange_weak(
                        cur,
                        cur + 1,
                        AtomicOrdering::SeqCst,
                        AtomicOrdering::SeqCst,
                    )
                    .is_ok()
                {
                    break cur;
                }
            };
            let per_root = slots_per_root::<E>();
            let root_idx = (slot as usize) / per_root;
            let leaf_idx = (slot as usize) % per_root;
            let (subtree, signature) = self.seed.expose(|s| {
                let subtree = FlatSubtree::<V, E>::build(s, self.label, root_idx);
                let signature = PreparedKey::<V>::sign_stateless_digest(
                    s,
                    self.label,
                    u64::from(slot),
                    msg_digest,
                );
                (subtree, signature)
            });
            if subtree.root() != self.roots[root_idx] {
                return None;
            }
            let path = subtree.merkle_path(leaf_idx);
            Some(VoteSignature {
                slot,
                signature,
                path,
                _epoch: PhantomData,
            })
        }
    }

    fn recover_slot(&self, slot: u32) {
        let next = u64::from(slot).saturating_add(1);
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

// ============================================================================
// Generic Consensus Scheme
// ============================================================================

/// Generic consensus WOTS+C certificate scheme parameterized over identity key `P`,
/// WOTS+C variant `V`, epoch geometry `E`, and subject namespace `N`.
#[derive(Clone, Debug)]
pub struct Generic<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> {
    participants: Arc<BiMap<P, EpochRoots<V, E>>>,
    signer: Option<Arc<SignerState<V, E>>>,
    namespace: N,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> Generic<P, V, E, N> {
    /// Creates a signing instance if `tree`'s roots match one of `participants`.
    pub fn signer(
        namespace: &[u8],
        participants: BiMap<P, EpochRoots<V, E>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        let roots = tree.roots();
        let index = participants
            .values()
            .iter()
            .position(|r| r == &roots)
            .map(Participant::from_usize)?;
        Some(Self {
            participants: Arc::new(participants),
            signer: Some(Arc::new(SignerState::new(index, tree))),
            namespace: N::derive(namespace),
        })
    }

    /// Creates a read-only verifier instance.
    pub fn verifier(namespace: &[u8], participants: BiMap<P, EpochRoots<V, E>>) -> Self {
        Self {
            participants: Arc::new(participants),
            signer: None,
            namespace: N::derive(namespace),
        }
    }

    /// Returns the ordered set of participant identity keys.
    pub fn participants(&self) -> &Set<P> {
        self.participants.keys()
    }

    /// Returns this instance's participant index if it holds signing material.
    pub fn signer_index(&self) -> Option<Participant> {
        self.signer.as_ref().map(|s| s.index)
    }

    /// Returns the next monotonic slot index that will be used by this signer, if any.
    pub fn next_slot(&self) -> Option<u64> {
        self.signer.as_ref().map(|s| s.next_slot())
    }

    /// Pre-computes up to `max_leaves` leaves of the next Merkle subtree off the signing path.
    ///
    /// Callers can invoke this from a background task to keep `sign()` free of subtree-building
    /// work. Returns the number of leaves built (0 if already complete or not a signer).
    pub fn prepare_next_subtree(&self, max_leaves: usize) -> usize {
        self.signer
            .as_ref()
            .map_or(0, |s| s.prepare_next_subtree(max_leaves))
    }

    /// Advances the local signer's slot counter past `signature.slot` during startup recovery.
    pub fn recover_signature(&self, signature: &VoteSignature<V, E>) {
        if let Some(signer) = &self.signer {
            signer.recover_slot(signature.slot);
        }
    }

    /// Advances the local signer's slot counter past any signature it contributed to `certificate`.
    pub fn recover_certificate(&self, certificate: &Certificate<V, E>) {
        let Some(signer) = &self.signer else {
            return;
        };
        for (participant, sig) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
        {
            if participant == signer.index {
                signer.recover_slot(sig.slot);
                break;
            }
        }
    }

    /// Signs `subject` using the next monotonic slot (or returns the cached signature on retry).
    pub fn sign<S>(&self, subject: impl Subject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
    {
        let signer = self.signer.as_ref()?;
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let msg_digest = hash_message_digest::<V::Suite>(ns, &msg);
        let vote = signer.sign_digest(&msg_digest)?;
        Some(Attestation {
            signer: signer.index,
            signature: vote.into(),
        })
    }

    /// Verifies a single attestation.
    pub fn verify_attestation<S>(
        &self,
        subject: impl Subject<Namespace = N>,
        attestation: &Attestation<S>,
    ) -> bool
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
    {
        let Some(roots) = self.participants.value(attestation.signer.into()) else {
            return false;
        };
        let Some(vote) = attestation.signature.get() else {
            return false;
        };
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let msg_digest = hash_message_digest::<V::Suite>(ns, &msg);
        let Some(pk) = vote.signature.recover_public_key_digest(
            roots.label,
            u64::from(vote.slot),
            &msg_digest,
        ) else {
            return false;
        };
        verify_merkle_path(roots, vote.slot, pk.as_ref(), vote.path.as_ref())
    }

    /// Batch-verifies attestations in parallel cross-signature SIMD waves.
    pub fn verify_attestations<S, R, I>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<S>
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
    {
        let items: Vec<Attestation<S>> = attestations.into_iter().collect();
        if items.is_empty() {
            return Verification::new(Vec::new(), Vec::new());
        }

        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let msg_digest = hash_message_digest::<V::Suite>(ns, &msg);

        let mut batch_indices = Vec::with_capacity(items.len());
        let mut batch_inputs = Vec::with_capacity(items.len());
        for (i, att) in items.iter().enumerate() {
            let Some(roots) = self.participants.value(att.signer.into()) else {
                continue;
            };
            let Some(vote) = att.signature.get() else {
                continue;
            };
            if (vote.slot as usize) >= E::SLOTS {
                continue;
            }
            batch_indices.push(i);
            batch_inputs.push((roots, msg_digest, vote));
        }

        let batch_ok = verify_votes_parallel::<V, E>(&batch_inputs, strategy);
        let mut ok_flags = vec![false; items.len()];
        for (item_idx, ok) in batch_indices.into_iter().zip(batch_ok) {
            ok_flags[item_idx] = ok;
        }

        let mut verified = Vec::with_capacity(items.len());
        let mut invalid = BTreeSet::new();
        for (att, ok) in items.into_iter().zip(ok_flags) {
            if ok {
                verified.push(att);
            } else {
                invalid.insert(att.signer);
            }
        }
        Verification::new(verified, invalid.into_iter().collect())
    }

    /// Assembles a candidate certificate from a quorum of unique signers.
    pub fn assemble<S, F, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Certificate<V, E>, AssemblyError>
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
        F: Faults,
        I: Iterator<Item = Attestation<S>>,
    {
        let mut entries: Vec<(Participant, VoteSignature<V, E>)> = Vec::new();
        let mut seen = BTreeSet::new();

        for att in attestations {
            if self.participants.value(att.signer.into()).is_none() {
                return Err(AssemblyError::UnknownSigner(att.signer));
            }
            if !seen.insert(att.signer) {
                return Err(AssemblyError::DuplicateSigner(att.signer));
            }
            let Some(vote) = att.signature.get().cloned() else {
                return Err(AssemblyError::MalformedSignature(att.signer));
            };
            entries.push((att.signer, vote));
        }

        let quorum = self.participants.quorum::<F>() as usize;
        if entries.len() < quorum {
            return Err(AssemblyError::InsufficientAttestations(
                quorum as u32,
                entries.len() as u32,
            ));
        }

        entries.sort_by_key(|(signer, _)| *signer);
        let signers = Signers::new(
            self.participants.len() as u32,
            entries.iter().map(|(s, _)| *s),
        )?;
        let signatures = entries.into_iter().map(|(_, v)| v).collect();

        Ok(Certificate {
            signers,
            signatures,
        })
    }

    /// Verifies pending attestations in a parallel SIMD batch and assembles a certificate.
    pub fn optimistic_assemble<'a, S, F, R, I, J>(
        &self,
        rng: &mut R,
        subject: impl Subject<Namespace = N>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Certificate<V, E>, Verification<S>>
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
        F: Faults,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
        J: IntoIterator<Item = &'a Attestation<S>>,
    {
        let result = self.verify_attestations(rng, subject, pending, strategy);
        if !result.invalid.is_empty() {
            return Err(result);
        }
        let Some(all) = NonEmpty::try_new(
            result
                .verified
                .iter()
                .cloned()
                .chain(verified.into_iter().cloned()),
        ) else {
            return Err(result);
        };
        self.assemble::<S, F, _>(all).map_err(|_| result)
    }

    /// Verifies a recovered certificate in parallel cross-signature SIMD waves.
    pub fn verify_certificate<F: Faults>(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<V, E>,
        strategy: &impl Strategy,
    ) -> bool {
        let mut batch_inputs = Vec::with_capacity(certificate.signatures.len());
        if !self.collect_certificate_votes::<F>(subject, certificate, &mut batch_inputs) {
            return false;
        }
        verify_votes_parallel::<V, E>(&batch_inputs, strategy)
            .into_iter()
            .all(|ok| ok)
    }

    /// Batch-verifies multiple certificates in one pooled parallel SIMD pass.
    pub fn verify_certificates<'a, F, S, I>(
        &self,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        F: Faults,
        S: Subject<Namespace = N>,
        I: Iterator<Item = (S, &'a Certificate<V, E>)>,
    {
        let mut batch_inputs = Vec::new();
        for (subject, certificate) in certificates {
            if !self.collect_certificate_votes::<F>(subject, certificate, &mut batch_inputs) {
                return false;
            }
        }
        verify_votes_parallel::<V, E>(&batch_inputs, strategy)
            .into_iter()
            .all(|ok| ok)
    }

    fn collect_certificate_votes<'a, F: Faults>(
        &'a self,
        subject: impl Subject<Namespace = N>,
        certificate: &'a Certificate<V, E>,
        out: &mut Vec<VoteCheckItem<'a, V, E>>,
    ) -> bool {
        if certificate.signers.len() != self.participants.len() {
            return false;
        }
        let quorum = self.participants.quorum::<F>() as usize;
        let count = certificate.signers.count();
        if count < quorum || certificate.signatures.len() != count {
            return false;
        }

        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let msg_digest = hash_message_digest::<V::Suite>(ns, &msg);

        out.reserve(count);
        for (signer, vote) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
        {
            let Some(roots) = self.participants.value(signer.into()) else {
                return false;
            };
            if (vote.slot as usize) >= E::SLOTS {
                return false;
            }
            out.push((roots, msg_digest, vote));
        }
        true
    }

    /// Consensus WOTS+C benefits from cross-signature SIMD batch verification.
    pub const fn is_batchable() -> bool {
        true
    }

    /// Individual WOTS+C votes are attributable to their signer.
    pub const fn is_attributable() -> bool {
        true
    }

    /// Upper bound on the encoded size of a certificate for at most `participants` validators.
    pub fn max_certificate_size(participants: u32) -> usize {
        commonware_utils::bitmap::BitMap::<1>::max_encode_size(u64::from(participants))
            + (participants as usize) * VoteSignature::<V, E>::SIZE
    }

    /// Bounded certificate codec config matching this scheme's participant count.
    pub fn certificate_codec_config(&self) -> usize {
        self.participants.len()
    }

    /// Unbounded certificate codec config for trusted local storage.
    pub const fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

type VoteCheckItem<'a, V, E> = (&'a EpochRoots<V, E>, [u8; 32], &'a VoteSignature<V, E>);

/// Runs WOTS+C public-key recovery and Merkle path checks for one chunk of votes.
fn verify_votes_chunk<V: Variant, E: EpochConfig>(chunk: &[VoteCheckItem<'_, V, E>]) -> Vec<bool> {
    let mut rec_inputs = Vec::with_capacity(chunk.len());
    for &(roots, msg_digest, vote) in chunk {
        rec_inputs.push((
            roots.label,
            u64::from(vote.slot),
            msg_digest,
            &vote.signature,
        ));
    }
    let recovered = recover_public_keys_batch_digests::<V>(&rec_inputs);
    chunk
        .iter()
        .zip(recovered)
        .map(|(&(roots, _, vote), pk_opt)| {
            pk_opt.is_some_and(|pk| {
                verify_merkle_path(roots, vote.slot, pk.as_ref(), vote.path.as_ref())
            })
        })
        .collect()
}

/// Splits WOTS+C recovery and Merkle path verification across `strategy` in SIMD-friendly chunks.
fn verify_votes_parallel<V: Variant, E: EpochConfig>(
    items: &[VoteCheckItem<'_, V, E>],
    strategy: &impl Strategy,
) -> Vec<bool> {
    if items.len() < 12 {
        return verify_votes_chunk(items);
    }
    let target_chunks = if items.len() <= 40 { 4 } else { 8 };
    let chunk_size = items.len().div_ceil(target_chunks).max(8);
    let chunks: Vec<&[VoteCheckItem<'_, V, E>]> = items.chunks(chunk_size).collect();
    let results = strategy.map_collect_vec(&chunks, |chunk| verify_votes_chunk(chunk));
    let mut out = Vec::with_capacity(items.len());
    for part in results {
        out.extend(part);
    }
    out
}

// ============================================================================
// Macro to Generate Protocol-Specific Consensus WOTS+C Schemes
// ============================================================================

/// Generates a consensus WOTS+C [commonware_cryptography::certificate::Scheme] wrapper for a
/// protocol's `Subject`, `Namespace`, and `Faults`.
#[macro_export]
macro_rules! impl_certificate_wots_c {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        /// Protocol-specific consensus WOTS+C signing and verification scheme.
        #[derive(Clone, Debug)]
        pub struct Scheme<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > {
            generic: $crate::consensus::Generic<P, V, E, $namespace>,
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > Scheme<P, V, E>
        {
            /// Creates a signing scheme if `tree` matches a registered participant.
            pub fn signer(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<
                    P,
                    $crate::consensus::EpochRoots<V, E>,
                >,
                tree: $crate::consensus::EpochTree<V, E>,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::consensus::Generic::signer(namespace, participants, tree)?,
                })
            }

            /// Creates a read-only verifier scheme.
            pub fn verifier(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<
                    P,
                    $crate::consensus::EpochRoots<V, E>,
                >,
            ) -> Self {
                Self {
                    generic: $crate::consensus::Generic::verifier(namespace, participants),
                }
            }

            /// Returns the next monotonic slot index that will be used by this signer, if any.
            pub fn next_slot(&self) -> Option<u64> {
                self.generic.next_slot()
            }

            /// Pre-computes up to `max_leaves` leaves of the next Merkle subtree off the signing path.
            pub fn prepare_next_subtree(&self, max_leaves: usize) -> usize {
                self.generic.prepare_next_subtree(max_leaves)
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::Verifier for Scheme<P, V, E>
        {
            type Subject<'a, D: commonware_cryptography::Digest> = $subject;
            type Faults = $faults;
            type PublicKey = P;
            type Certificate = $crate::consensus::Certificate<V, E>;

            fn verify_certificate<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                certificate: &Self::Certificate,
                strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: commonware_cryptography::Digest,
            {
                self.generic
                    .verify_certificate::<$faults>(subject, certificate, strategy)
            }

            fn verify_certificates<'a, R, D, I>(
                &self,
                _rng: &mut R,
                certificates: commonware_utils::iter::NonEmpty<I>,
                strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: commonware_cryptography::Digest,
                I: Iterator<Item = (Self::Subject<'a, D>, &'a Self::Certificate)>,
            {
                self.generic
                    .verify_certificates::<$faults, _, _>(certificates, strategy)
            }

            fn is_batchable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_batchable()
            }

            fn max_certificate_size(participants: u32) -> usize {
                $crate::consensus::Generic::<P, V, E, $namespace>::max_certificate_size(
                    participants,
                )
            }

            fn certificate_codec_config(&self) -> usize {
                self.generic.certificate_codec_config()
            }

            fn certificate_codec_config_unbounded() -> usize {
                $crate::consensus::Generic::<P, V, E, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::Scheme for Scheme<P, V, E>
        {
            type Signature = $crate::consensus::VoteSignature<V, E>;

            fn me(&self) -> Option<commonware_cryptography::certificate::Membership> {
                self.generic
                    .signer_index()
                    .map(commonware_cryptography::certificate::Membership::Signer)
            }

            fn participants(&self) -> &commonware_utils::ordered::Set<Self::PublicKey> {
                self.generic.participants()
            }

            fn sign<D: commonware_cryptography::Digest>(
                &self,
                subject: Self::Subject<'_, D>,
            ) -> Option<commonware_cryptography::certificate::Attestation<Self>> {
                self.generic.sign::<Self>(subject)
            }

            fn verify_attestation<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestation: &commonware_cryptography::certificate::Attestation<Self>,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: commonware_cryptography::Digest,
            {
                self.generic.verify_attestation::<Self>(subject, attestation)
            }

            fn verify_attestations<R, D, I>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestations: I,
                strategy: &impl commonware_parallel::Strategy,
            ) -> commonware_cryptography::certificate::Verification<Self>
            where
                R: rand_core::CryptoRng,
                D: commonware_cryptography::Digest,
                I: IntoIterator<Item = commonware_cryptography::certificate::Attestation<Self>>,
                I::IntoIter: Send,
            {
                self.generic
                    .verify_attestations::<Self, _, _>(rng, subject, attestations, strategy)
            }

            fn optimistic_assemble<'a, R, D, I, J>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                pending: I,
                verified: J,
                strategy: &impl commonware_parallel::Strategy,
            ) -> Result<
                Self::Certificate,
                commonware_cryptography::certificate::Verification<Self>,
            >
            where
                R: rand_core::CryptoRng,
                D: commonware_cryptography::Digest,
                I: IntoIterator<Item = commonware_cryptography::certificate::Attestation<Self>>,
                I::IntoIter: ExactSizeIterator + Send,
                J: IntoIterator<Item = &'a commonware_cryptography::certificate::Attestation<Self>>,
                J::IntoIter: Send,
            {
                self.generic.optimistic_assemble::<Self, $faults, _, _, _>(
                    rng, subject, pending, verified, strategy,
                )
            }

            fn assemble<I>(
                &self,
                attestations: commonware_utils::iter::NonEmpty<I>,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> Result<Self::Certificate, commonware_cryptography::certificate::AssemblyError>
            where
                I: Iterator<Item = commonware_cryptography::certificate::Attestation<Self>> + Send,
            {
                self.generic.assemble::<Self, $faults, _>(attestations)
            }

            fn recover_signature(&self, signature: &Self::Signature) {
                self.generic.recover_signature(signature);
            }

            fn recover_certificate(&self, certificate: &Self::Certificate) {
                self.generic.recover_certificate(certificate);
            }

            fn is_attributable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_attributable()
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        WotsCBlake3W16, WotsCBlake3W256, WotsCBlake3W512, WotsCSha3W16, WotsCSha256W256,
        WotsCSha256W512,
    };
    use bytes::Bytes;
    use commonware_codec::Decode as _;
    use commonware_cryptography::{
        Digest, certificate::Verifier as _, ed25519, sha256::Digest as Sha256Digest,
    };
    use commonware_cryptography_slh_dsa::{PrivateKey as SlhKey, SlhDsaBlake3_128f};
    use commonware_math::algebra::Random as _;
    use commonware_parallel::Sequential;
    use commonware_utils::{N3f1, TestRng, non_empty};
    use rand_core::Rng as _;
    use rstest::rstest;

    #[derive(Clone, Debug)]
    pub struct TestNs {
        notarize: Vec<u8>,
        nullify: Vec<u8>,
        finalize: Vec<u8>,
    }

    impl Namespace for TestNs {
        fn derive(namespace: &[u8]) -> Self {
            Self {
                notarize: [namespace, b"_NOT"].concat(),
                nullify: [namespace, b"_NUL"].concat(),
                finalize: [namespace, b"_FIN"].concat(),
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub enum TestSubject<'a, D: Digest> {
        Notarize { view: u64, payload: &'a D },
        Nullify { view: u64 },
        Finalize { view: u64, payload: &'a D },
    }

    impl<D: Digest> Subject for TestSubject<'_, D> {
        type Namespace = TestNs;

        fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
            match self {
                Self::Notarize { .. } => &derived.notarize,
                Self::Nullify { .. } => &derived.nullify,
                Self::Finalize { .. } => &derived.finalize,
            }
        }

        fn message(&self) -> Bytes {
            match self {
                Self::Notarize { view, payload } | Self::Finalize { view, payload } => {
                    let mut out = Vec::with_capacity(8 + D::SIZE);
                    out.extend_from_slice(&view.to_le_bytes());
                    out.extend_from_slice(payload.as_ref());
                    Bytes::from(out)
                }
                Self::Nullify { view } => Bytes::copy_from_slice(&view.to_le_bytes()),
            }
        }
    }

    impl_certificate_wots_c!(TestSubject<'a, D>, TestNs, N3f1);

    struct TestSetup<V: Variant, E: EpochConfig> {
        schemes: Vec<Scheme<ed25519::PublicKey, V, E>>,
        verifier: Scheme<ed25519::PublicKey, V, E>,
        seeds_roots: Vec<([u8; SEED_LEN], EpochRoots<V, E>)>,
        participants: BiMap<ed25519::PublicKey, EpochRoots<V, E>>,
    }

    fn setup<V: Variant, E: EpochConfig>(n: usize) -> TestSetup<V, E> {
        let mut rng = TestRng::new(42);
        let ns = b"test-wots-c-consensus";
        let mut pks = Vec::with_capacity(n);
        let mut trees = Vec::with_capacity(n);
        let mut seeds_roots = Vec::with_capacity(n);
        for _ in 0..n {
            let sk = ed25519::PrivateKey::random(&mut rng);
            let pk = sk.public_key();
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; crate::LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            let tree = EpochTree::<V, E>::build(seed, label);
            seeds_roots.push((seed, tree.roots()));
            pks.push((pk, tree.roots()));
            trees.push(tree);
        }
        let participants = BiMap::try_from(pks).unwrap();
        let mut schemes = Vec::with_capacity(n);
        for tree in trees {
            schemes.push(Scheme::signer(ns, participants.clone(), tree).unwrap());
        }
        let verifier = Scheme::verifier(ns, participants.clone());
        TestSetup {
            schemes,
            verifier,
            seeds_roots,
            participants,
        }
    }

    #[rstest]
    #[case::blake3_w512(PhantomData::<WotsCBlake3W512>)]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>)]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>)]
    #[case::sha256_w512(PhantomData::<WotsCSha256W512>)]
    #[case::sha256_w256(PhantomData::<WotsCSha256W256>)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>)]
    fn full_lifecycle_sliding_and_certificates<V: Variant>(#[case] _v: PhantomData<V>) {
        let mut rng = TestRng::new(7);
        let TestSetup {
            schemes, verifier, ..
        } = setup::<V, Epoch2p6Roots4>(4);
        let payload = Sha256Digest::from([0xAAu8; 32]);
        let wrong_payload = Sha256Digest::from([0xBBu8; 32]);

        // Exercise signing across all 4 subtrees (64 slots total: 21 views * 3 votes = 63 slots)
        // including large non-contiguous view jumps (stable-leader style).
        for step in 0..21u64 {
            let view = step * 1_000_000 + 7;
            let not_sub = TestSubject::Notarize {
                view,
                payload: &payload,
            };
            let not_atts: Vec<_> = schemes[..3]
                .iter()
                .map(|s| s.sign(not_sub).unwrap())
                .collect();
            for att in &not_atts {
                assert!(verifier.verify_attestation(&mut rng, not_sub, att, &Sequential));
                assert!(!verifier.verify_attestation(
                    &mut rng,
                    TestSubject::Notarize {
                        view,
                        payload: &wrong_payload,
                    },
                    att,
                    &Sequential,
                ));
            }
            let cert = verifier
                .optimistic_assemble(&mut rng, not_sub, not_atts, &[], &Sequential)
                .ok()
                .unwrap();
            let encoded = cert.encode();
            assert!(
                encoded.len()
                    <= Scheme::<ed25519::PublicKey, V, Epoch2p6Roots4>::max_certificate_size(4)
            );
            let decoded = Certificate::<V, Epoch2p6Roots4>::decode_cfg(
                encoded,
                &verifier.certificate_codec_config(),
            )
            .unwrap();
            assert!(verifier.verify_certificate(&mut rng, not_sub, &decoded, &Sequential));
            assert!(!verifier.verify_certificate(
                &mut rng,
                TestSubject::Notarize {
                    view: view + 1,
                    payload: &payload,
                },
                &decoded,
                &Sequential,
            ));

            // Nullify + Finalize also consume sequential slots and verify cleanly.
            let nul_sub = TestSubject::<Sha256Digest>::Nullify { view };
            let nul_atts: Vec<_> = schemes[..3]
                .iter()
                .map(|s| s.sign(nul_sub).unwrap())
                .collect();
            let nul_cert = verifier
                .optimistic_assemble(&mut rng, nul_sub, nul_atts, &[], &Sequential)
                .ok()
                .unwrap();
            assert!(verifier.verify_certificate(&mut rng, nul_sub, &nul_cert, &Sequential));

            let fin_sub = TestSubject::Finalize {
                view,
                payload: &payload,
            };
            let fin_atts: Vec<_> = schemes[..3]
                .iter()
                .map(|s| s.sign(fin_sub).unwrap())
                .collect();
            let fin_cert = verifier
                .optimistic_assemble(&mut rng, fin_sub, fin_atts, &[], &Sequential)
                .ok()
                .unwrap();
            assert!(verifier.verify_certificate(&mut rng, fin_sub, &fin_cert, &Sequential));
        }

        // 63 slots used; slot 63 succeeds, slot 64 fails closed (None).
        let last_sub = TestSubject::<Sha256Digest>::Nullify { view: 99_999_999 };
        let att = schemes[0].sign(last_sub).unwrap();
        assert_eq!(att.signature.get().unwrap().slot, 63);
        assert!(
            schemes[0]
                .sign(TestSubject::<Sha256Digest>::Nullify { view: 100_000_000 })
                .is_none()
        );
    }

    #[test]
    fn monotonic_slots_and_crash_recovery() {
        let mut rng = TestRng::new(99);
        let ns = b"test-wots-c-consensus";
        let TestSetup {
            schemes,
            verifier,
            seeds_roots,
            participants,
        } = setup::<WotsCBlake3W512, Epoch2p6Roots4>(4);

        // Pre-building the next subtree off the signing path completes cleanly (std only).
        #[cfg(feature = "std")]
        assert_eq!(schemes[0].prepare_next_subtree(16), 16);
        #[cfg(not(feature = "std"))]
        assert_eq!(schemes[0].prepare_next_subtree(16), 0);
        assert_eq!(schemes[0].prepare_next_subtree(16), 0);

        // Every sign call advances the monotonic slot counter by one.
        let nul = TestSubject::<Sha256Digest>::Nullify { view: 42 };
        let a1 = schemes[0].sign(nul).unwrap();
        assert_eq!(a1.signature.get().unwrap().slot, 0);
        assert_eq!(schemes[0].next_slot(), Some(1));

        // Sign through slot 20 (crossing into subtree 1).
        for v in 1..=20u64 {
            let _ = schemes[0]
                .sign(TestSubject::<Sha256Digest>::Nullify { view: v })
                .unwrap();
        }
        let att20 = schemes[0]
            .sign(TestSubject::<Sha256Digest>::Nullify { view: 100 })
            .unwrap();
        assert_eq!(att20.signature.get().unwrap().slot, 21);

        // Simulate restart from seed + published EpochRoots via from_roots and recover_signature.
        let (seed0, roots0) = &seeds_roots[0];
        let tree_restarted =
            EpochTree::<WotsCBlake3W512, Epoch2p6Roots4>::from_roots(*seed0, roots0.clone())
                .expect("from_roots matches");
        let restarted = Scheme::signer(ns, participants.clone(), tree_restarted).unwrap();
        restarted.recover_signature(att20.signature.get().unwrap());
        assert_eq!(restarted.next_slot(), Some(22));

        // Next signature jumps straight to subtree 1, slot 22, and verifies cleanly.
        let post_restart = TestSubject::<Sha256Digest>::Nullify { view: 101 };
        let att22 = restarted.sign(post_restart).unwrap();
        assert_eq!(att22.signature.get().unwrap().slot, 22);
        assert!(verifier.verify_attestation(&mut rng, post_restart, &att22, &Sequential));

        // Also verify recover_certificate advances past a certificate we signed.
        let cert_sub = TestSubject::<Sha256Digest>::Nullify { view: 500 };
        let mut atts = vec![restarted.sign(cert_sub).unwrap()];
        for s in &schemes[1..3] {
            atts.push(s.sign(cert_sub).unwrap());
        }
        let cert = verifier
            .assemble(non_empty![@atts.into_iter()], &Sequential)
            .unwrap();
        let tree_restarted2 =
            EpochTree::<WotsCBlake3W512, Epoch2p6Roots4>::from_roots(*seed0, roots0.clone())
                .unwrap();
        let restarted2 = Scheme::signer(ns, participants, tree_restarted2).unwrap();
        restarted2.recover_certificate(&cert);
        assert_eq!(restarted2.next_slot(), Some(24));
    }

    #[test]
    fn from_roots_rejects_mismatched_seed_and_prefix_caps_slots() {
        let mut rng = TestRng::new(123);
        let mut seed = [0u8; SEED_LEN];
        let mut label = [0u8; crate::LABEL_LEN];
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut label);

        // Prefix build with 2 of 4 active roots (32 active slots out of 64).
        let tree =
            EpochTree::<WotsCBlake3W512, Epoch2p6Roots4>::build_prefix(seed, label, 2, &Sequential);
        let roots = tree.roots();
        assert_eq!(roots.roots.len(), 4);
        assert_eq!(tree.max_slots(), 32);

        // Wrong seed rejected by from_roots.
        let mut bad_seed = seed;
        bad_seed[0] ^= 1;
        assert!(
            EpochTree::<WotsCBlake3W512, Epoch2p6Roots4>::from_roots(bad_seed, roots.clone())
                .is_none()
        );

        // Matching seed reconstructs cleanly and fails closed at slot 32.
        let sk = ed25519::PrivateKey::random(&mut rng);
        let participants = BiMap::try_from(vec![(sk.public_key(), roots.clone())]).unwrap();
        let rebuilt =
            EpochTree::<WotsCBlake3W512, Epoch2p6Roots4>::from_roots_prefix(seed, roots, 2)
                .unwrap();
        let scheme = Scheme::signer(b"prefix-test", participants, rebuilt).unwrap();
        for v in 0..32u64 {
            let att = scheme
                .sign(TestSubject::<Sha256Digest>::Nullify { view: v })
                .unwrap();
            assert!(scheme.verify_attestation(
                &mut rng,
                TestSubject::<Sha256Digest>::Nullify { view: v },
                &att,
                &Sequential,
            ));
        }
        assert!(
            scheme
                .sign(TestSubject::<Sha256Digest>::Nullify { view: 32 })
                .is_none()
        );
    }

    #[test]
    fn wire_sizes_match_w512_256kib_spec() {
        assert_eq!(
            EpochRoots::<WotsCBlake3W512, Epoch2p23Roots16384>::SIZE,
            16 + 16_384 * 16
        );
        assert_eq!(
            VoteSignature::<WotsCBlake3W512, Epoch2p23Roots16384>::SIZE,
            4 + 240 + 9 * 16
        );
        assert_eq!(
            VoteSignature::<WotsCBlake3W512, Epoch2p23Roots16384>::SIZE,
            388
        );
    }

    #[test]
    fn slh_dsa_epoch_registration_roundtrip() {
        let mut rng = TestRng::new(55);
        let id_sk = SlhKey::<SlhDsaBlake3_128f>::random(&mut rng);
        let id_pk = id_sk.public_key();
        let tree = EpochTree::<WotsCBlake3W512, Epoch2p4Roots2>::build([3u8; 32], [4u8; 16]);
        let reg = EpochRegistration::<_, WotsCBlake3W512, Epoch2p4Roots2>::sign(
            &id_sk,
            b"reg-ns",
            7,
            tree.roots(),
        );
        let encoded = reg.encode();
        assert_eq!(
            encoded.len(),
            EpochRegistration::<
                commonware_cryptography_slh_dsa::PublicKey<SlhDsaBlake3_128f>,
                WotsCBlake3W512,
                Epoch2p4Roots2,
            >::SIZE
        );
        let decoded = EpochRegistration::<
            commonware_cryptography_slh_dsa::PublicKey<SlhDsaBlake3_128f>,
            WotsCBlake3W512,
            Epoch2p4Roots2,
        >::decode(encoded)
        .unwrap();
        assert_eq!(decoded.epoch_id, 7);
        assert!(decoded.verify(&id_pk, b"reg-ns"));
        assert!(!decoded.verify(&id_pk, b"wrong-ns"));

        let other_pk = SlhKey::<SlhDsaBlake3_128f>::random(&mut rng).public_key();
        assert!(!decoded.verify(&other_pk, b"reg-ns"));
    }

    #[test]
    fn verify_certificates_batch_and_bisect() {
        let mut rng = TestRng::new(77);
        let TestSetup {
            schemes, verifier, ..
        } = setup::<WotsCBlake3W512, Epoch2p6Roots4>(4);
        let payload = Sha256Digest::from([0x55u8; 32]);

        let mut certs = Vec::new();
        for view in 1..=5u64 {
            let sub = TestSubject::Notarize {
                view,
                payload: &payload,
            };
            let atts: Vec<_> = schemes[..3].iter().map(|s| s.sign(sub).unwrap()).collect();
            let cert = verifier
                .assemble(non_empty![@atts.into_iter()], &Sequential)
                .unwrap();
            certs.push((view, cert));
        }

        let items: Vec<_> = certs
            .iter()
            .map(|(view, cert)| {
                (
                    TestSubject::Notarize {
                        view: *view,
                        payload: &payload,
                    },
                    cert,
                )
            })
            .collect();
        let (first, rest) = items.split_first().unwrap();
        assert!(verifier.verify_certificates(
            &mut rng,
            NonEmpty::new(*first, rest.iter().copied()),
            &Sequential,
        ));

        // Corrupt a single Merkle path node in certificate index 2; batch fails and bisect pinpoints it.
        let mut corrupted = certs.clone();
        corrupted[2].1.signatures[0].path[0] = PublicKey::zero();
        let bad_items: Vec<_> = corrupted
            .iter()
            .map(|(view, cert)| {
                (
                    TestSubject::Notarize {
                        view: *view,
                        payload: &payload,
                    },
                    cert,
                )
            })
            .collect();
        let (first, rest) = bad_items.split_first().unwrap();
        assert!(!verifier.verify_certificates(
            &mut rng,
            NonEmpty::new(*first, rest.iter().copied()),
            &Sequential,
        ));
        let results = verifier.verify_certificates_bisect(&mut rng, &bad_items, &Sequential);
        assert_eq!(results, vec![true, true, false, true, true]);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<EpochRoots<WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<VoteSignature<WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<Certificate<WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<EpochRoots<WotsCBlake3W256, Epoch2p4Roots2>> => 64,
            CodecConformance<VoteSignature<WotsCBlake3W256, Epoch2p4Roots2>> => 64,
            CodecConformance<Certificate<WotsCBlake3W256, Epoch2p4Roots2>> => 64,
        }
    }
}
