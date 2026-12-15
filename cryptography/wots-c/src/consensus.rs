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
//! - **Top-Bottom sliding memory**: With the `std` feature enabled, signers retain only the
//!   `E::NUM_ROOTS` published roots, the active subtree, and an incrementally built next-subtree
//!   leaf buffer (under 300 KiB RAM for 16-byte nodes on `Epoch2p23Roots16384`, vs ~256 MiB
//!   packed for a full tree of 16-byte nodes). Without `std`, signers keep no subtree cache and
//!   rebuild the active subtree on every `sign` call.
//! - **Monotonic and crash-safe**: Every `sign` call consumes a fresh monotonic slot. Callers
//!   own retry idempotence by retaining and retransmitting the signed vote (as Simplex `Round`
//!   does for nullify retries), and must map each epoch signing tree 1:1 to one durable partition
//!   and preserve the signature with the highest slot for recovery.
//!
//! # Light Clients
//!
//! Each [VoteSignature] deterministically recovers its subtree root `R_r` from
//! `(slot, WOTS+C sig, SUBTREE_HEIGHT path)`. Full validators store every participant's
//! [EpochRoots] and stop at `R_r`. Light clients instead store one 32-byte [EpochSuperRoot]
//! (plus the participant count) and verify unmodified [Certificate]s paired with an on-demand
//! [CertificateProof] produced by any full node's [EpochSuperTree]:
//!
//! ```text
//!   LightClientVerifier stores ONLY:  EpochSuperRoot (32 B) + n
//!                                              |
//!                          deduplicated validator multiproof (at most half the padded leaf count)
//!                                              |
//!                        +---------------------+---------------------+
//!                        v                                           v
//!              Validator 0 leaf                            Validator k leaf
//!         (idx, id, label, roots_root)                (idx, id, label, roots_root)
//!                        |                                           |
//!              log2(NUM_ROOTS) hashes                      log2(NUM_ROOTS) hashes
//!                        v                                           v
//!                   R_r (N bytes)                               R_r (N bytes)  <-- Full validators stop here
//!                        |                                           |
//!             SUBTREE_HEIGHT hashes                       SUBTREE_HEIGHT hashes
//!                        v                                           v
//!                    K(slot)                                     K(slot)       <-- Recovered from VoteSignature
//! ```
//!
//! To catch up across epochs from a single trusted `(epoch e, EpochSuperRoot_e, n_e)`, the
//! final boundary header of each epoch commits the next epoch's `(EpochSuperRoot_{e+1}, n_{e+1})`
//! under a quorum [LightCertificate]. A light client walks one boundary header per skipped epoch
//! without downloading intermediate blocks, then verifies any block header in the latest epoch:
//!
//! ```text
//!   Trusted checkpoint: (epoch e, EpochSuperRoot_e, n_e)
//!         |
//!         |  verify LightCertificate_e on epoch e's final boundary header
//!         |  header commits: (epoch e+1, EpochSuperRoot_{e+1}, n_{e+1})
//!         v
//!   (epoch e+1, EpochSuperRoot_{e+1}, n_{e+1})
//!         |
//!         |  verify LightCertificate_{e+1} on epoch e+1's final boundary header
//!         |  header commits: (epoch e+2, EpochSuperRoot_{e+2}, n_{e+2})
//!         v
//!         ...  (1 boundary header + LightCertificate per skipped epoch)
//!         |
//!         v
//!   (epoch E, EpochSuperRoot_E, n_E)        <-- latest epoch
//!         |
//!         |  verify LightCertificate_E on the latest header (or walk headers)
//!         v
//!   Verified latest block header (state root, height)
//! ```

use crate::{
    scheme::{
        HashFamily, Label, PreparedKey, PublicKey, SEED_LEN, Signature, Variant,
        private::HashSuite, recover_public_keys_batch_digests,
    },
    simd::MAX_N,
};
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, sync::Arc, vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read,
    ReadExt, Write, varint::UInt,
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
use core::{fmt::Debug, hash::Hash, marker::PhantomData, ops::Range};
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{collections::BTreeSet, sync::Arc, vec, vec::Vec};

const DOMAIN_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_NODE";
const DOMAIN_REGISTRATION: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_REGISTRATION";
const DOMAIN_VOTE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_VOTE";
const DOMAIN_EMPTY_ROOT: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_EMPTY_ROOT";
const DOMAIN_LC_ROOT_LEAF: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_ROOT_LEAF";
const DOMAIN_LC_ROOT_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_ROOT_NODE";
const DOMAIN_LC_VALIDATOR_LEAF: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_VALIDATOR_LEAF";
const DOMAIN_LC_EMPTY_LEAF: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_EMPTY_LEAF";
const DOMAIN_LC_SUPER_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_SUPER_NODE";
const DOMAIN_LC_SUPER_ROOT: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_SUPER_ROOT";

const fn consensus_suite_id<V: Variant, E: EpochConfig>() -> [u8; 17] {
    assert!(V::N <= u8::MAX as usize);
    assert!(V::W <= u16::MAX as usize);
    assert!(V::L <= u8::MAX as usize);
    assert!(E::SLOTS <= u32::MAX as usize);
    assert!(E::NUM_ROOTS <= u32::MAX as usize);
    let w = (V::W as u16).to_le_bytes();
    let s = V::TARGET_SUM.to_le_bytes();
    let slots = (E::SLOTS as u32).to_le_bytes();
    let roots = (E::NUM_ROOTS as u32).to_le_bytes();
    [
        V::Hash::ID,
        V::N as u8,
        w[0],
        w[1],
        V::L as u8,
        s[0],
        s[1],
        s[2],
        s[3],
        slots[0],
        slots[1],
        slots[2],
        slots[3],
        roots[0],
        roots[1],
        roots[2],
        roots[3],
    ]
}

/// Computes the per-signer domain-separated vote digest binding the WOTS+C variant, epoch
/// geometry, signer identity, length-prefixed subject namespace, and subject message.
fn vote_message_digest<P: IdentityPublicKey, V: Variant, E: EpochConfig>(
    namespace: &[u8],
    msg: &[u8],
    signer: &P,
) -> [u8; 32] {
    let suite = const { consensus_suite_id::<V, E>() };
    let mut prefix = [0u8; 10];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(namespace.len() as u64).write(&mut cursor);
        10 - cursor.len()
    };
    let signer_bytes = signer.encode();
    V::Suite::hash_32(&[
        DOMAIN_VOTE,
        &suite,
        signer_bytes.as_ref(),
        &prefix[..prefix_len],
        namespace,
        msg,
    ])
}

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
fn compute_merkle_root_from_path<V: Variant, E: EpochConfig>(
    label: &Label,
    slot: u32,
    leaf: &[u8],
    path: &[PublicKey<V>],
) -> Option<(usize, [u8; MAX_N])> {
    let slot_usize = slot as usize;
    if slot_usize >= E::SLOTS || path.len() != E::SUBTREE_HEIGHT {
        return None;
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
                label,
                root_idx as u32,
                (h + 1) as u8,
                idx,
                sib.as_ref(),
                &cur[..V::N],
            )
        } else {
            hash_merkle_node::<V>(
                label,
                root_idx as u32,
                (h + 1) as u8,
                idx,
                &cur[..V::N],
                sib.as_ref(),
            )
        };
    }
    Some((root_idx, cur))
}

#[inline]
fn verify_merkle_path<V: Variant, E: EpochConfig>(
    roots: &EpochRoots<V, E>,
    slot: u32,
    leaf: &[u8],
    path: &[PublicKey<V>],
) -> bool {
    compute_merkle_root_from_path::<V, E>(&roots.label, slot, leaf, path)
        .is_some_and(|(root_idx, cur)| cur[..V::N] == *roots.roots[root_idx].as_ref())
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
    roots: Vec<PublicKey<V>>,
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

    /// Returns the `E::NUM_ROOTS` Merkle subtree roots.
    pub fn roots(&self) -> &[PublicKey<V>] {
        &self.roots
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
        let roots = commonware_codec::util::read_fixed_vec(buf, E::NUM_ROOTS, &())?;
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
        let suite = const { consensus_suite_id::<V, E>() };
        let mut payload = Vec::with_capacity(
            DOMAIN_REGISTRATION.len() + suite.len() + 8 + EpochRoots::<V, E>::SIZE,
        );
        payload.extend_from_slice(DOMAIN_REGISTRATION);
        payload.extend_from_slice(&suite);
        payload.extend_from_slice(&epoch_id.to_le_bytes());
        roots.write(&mut payload);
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

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, V: Variant, E: EpochConfig> arbitrary::Arbitrary<'a>
    for EpochRegistration<P, V, E>
where
    P::Signature: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            epoch_id: u.arbitrary()?,
            roots: u.arbitrary()?,
            signature: u.arbitrary()?,
        })
    }
}

/// Top-Bottom sliding epoch tree for one validator.
///
/// Retains only the secret seed, the `E::NUM_ROOTS` published roots, and the active subtree
/// (subtree 0 is built upfront and subsequent subtrees are built incrementally in `std` builds).
/// For 16-byte variants at `Epoch2p23Roots16384`, this keeps validator memory under 300 KiB.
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
    ///
    /// Rejects `active_roots` outside `1..=E::NUM_ROOTS`, a mismatch on subtree `0`, or any
    /// empty-subtree sentinel inside `0..active_roots`.
    pub fn from_roots_prefix(
        seed: [u8; SEED_LEN],
        roots: EpochRoots<V, E>,
        active_roots: usize,
    ) -> Option<Self> {
        debug_assert_eq!(roots.roots.len(), E::NUM_ROOTS);
        if active_roots == 0 || active_roots > E::NUM_ROOTS {
            return None;
        }
        if (0..active_roots)
            .any(|r| roots.roots[r] == empty_subtree_root::<V>(&roots.label, r as u32))
        {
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
        let signatures = commonware_codec::util::read_fixed_vec(buf, count, &())?;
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
                    guard.next_slot = u64::from(self.max_slots);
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
            let subtree = self
                .seed
                .expose(|s| FlatSubtree::<V, E>::build(s, self.label, root_idx));
            if subtree.root() != self.roots[root_idx] {
                self.next_slot.store(self.max_slots, AtomicOrdering::SeqCst);
                return None;
            }
            let signature = self.seed.expose(|s| {
                PreparedKey::<V>::sign_stateless_digest(s, self.label, u64::from(slot), msg_digest)
            });
            let path = subtree.merkle_path(leaf_idx);
            Some(VoteSignature {
                slot,
                signature,
                path,
                _epoch: PhantomData,
            })
        }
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
    /// With `std`, callers can invoke this from a background task to keep `sign()` free of
    /// subtree-building work. Without `std`, this is a no-op returning 0. Returns the number of
    /// leaves built (0 if already complete, not a signer, or built without `std`).
    pub fn prepare_next_subtree(&self, max_leaves: usize) -> usize {
        self.signer
            .as_ref()
            .map_or(0, |s| s.prepare_next_subtree(max_leaves))
    }

    /// Returns whether this instance holds stateful signing material.
    pub const fn is_stateful(&self) -> bool {
        self.signer.is_some()
    }

    /// Advances the local signer's slot counter past `slot` during startup recovery.
    pub fn recover_slot(&self, slot: u64) {
        if let Some(signer) = &self.signer {
            signer.recover_slot(slot);
        }
    }

    /// Advances the local signer's slot counter past `signature.slot` and returns that slot.
    pub fn recover_signature(&self, signature: &VoteSignature<V, E>) -> Option<u64> {
        let signer = self.signer.as_ref()?;
        let slot = u64::from(signature.slot);
        signer.recover_slot(slot);
        Some(slot)
    }

    /// Signs `subject` using the next monotonic slot. Each call consumes a new slot. Callers
    /// that retry a vote must cache and retransmit the returned attestation.
    ///
    /// Without `std`, each call rebuilds the active `E::SLOTS / E::NUM_ROOTS`-leaf subtree to
    /// compute the authentication path.
    pub fn sign<S>(&self, subject: impl Subject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
    {
        let signer = self.signer.as_ref()?;
        let signer_pk = self.participants.get(signer.index.into())?;
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let msg_digest = vote_message_digest::<P, V, E>(ns, &msg, signer_pk);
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
        let idx: usize = attestation.signer.into();
        let (Some(signer_pk), Some(roots)) =
            (self.participants.get(idx), self.participants.value(idx))
        else {
            return false;
        };
        let Some(vote) = attestation.signature.get() else {
            return false;
        };
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let msg_digest = vote_message_digest::<P, V, E>(ns, &msg, signer_pk);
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

        let mut batch_indices = Vec::with_capacity(items.len());
        let mut batch_inputs = Vec::with_capacity(items.len());
        for (i, att) in items.iter().enumerate() {
            let idx: usize = att.signer.into();
            let (Some(signer_pk), Some(roots)) =
                (self.participants.get(idx), self.participants.value(idx))
            else {
                continue;
            };
            let Some(vote) = att.signature.get() else {
                continue;
            };
            if (vote.slot as usize) >= E::SLOTS {
                continue;
            }
            let msg_digest = vote_message_digest::<P, V, E>(ns, &msg, signer_pk);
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

    /// Verifies the pooled votes once and returns one verdict per certificate in input order.
    pub fn verify_certificates<'a, F, S, I>(
        &self,
        certificates: I,
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        F: Faults,
        S: Subject<Namespace = N>,
        I: IntoIterator<Item = (S, &'a Certificate<V, E>)>,
    {
        // Preserve input order even when a certificate fails before signature verification.
        let mut items = Vec::new();
        let spans: Vec<_> = certificates
            .into_iter()
            .map(|(subject, certificate)| {
                collect_vote_range(&mut items, |items| {
                    self.collect_certificate_votes::<F>(subject, certificate, items)
                })
            })
            .collect();

        // Every vote has its own verdict, so a bad neighbor never requires a retry.
        let valid = verify_votes_parallel::<V, E>(&items, strategy);
        spans
            .into_iter()
            .map(|span| span.is_some_and(|range| valid[range].iter().all(|&ok| ok)))
            .collect()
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

        out.reserve(count);
        for (signer, vote) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
        {
            let idx: usize = signer.into();
            let (Some(signer_pk), Some(roots)) =
                (self.participants.get(idx), self.participants.value(idx))
            else {
                return false;
            };
            if (vote.slot as usize) >= E::SLOTS {
                return false;
            }
            let msg_digest = vote_message_digest::<P, V, E>(ns, &msg, signer_pk);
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
            + participants as usize * VoteSignature::<V, E>::SIZE
    }

    /// Bounded certificate codec config matching this scheme's participant count.
    pub fn certificate_codec_config(&self) -> usize {
        self.participants.len()
    }

    /// Unbounded certificate codec config for trusted local storage.
    pub const fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }

    /// Builds an [EpochSuperTree] committing all registered participants for light-client proofs.
    pub fn epoch_super_tree(&self, strategy: &impl Strategy) -> Option<EpochSuperTree<P, V, E>> {
        EpochSuperTree::build(&self.participants, strategy)
    }
}

/// A malformed certificate contributes no votes, even if collection fails partway through.
fn collect_vote_range<T>(
    items: &mut Vec<T>,
    collect: impl FnOnce(&mut Vec<T>) -> bool,
) -> Option<Range<usize>> {
    let start = items.len();
    if collect(items) {
        Some(start..items.len())
    } else {
        items.truncate(start);
        None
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
// Light-Client Super-Root Commitment & Verifier
// ============================================================================

#[inline(always)]
const fn roots_tree_depth<E: EpochConfig>() -> usize {
    E::NUM_ROOTS.trailing_zeros() as usize
}

#[inline(always)]
const fn validator_tree_depth(participants: u32) -> usize {
    if participants <= 1 {
        0
    } else {
        (participants - 1).ilog2() as usize + 1
    }
}

/// Upper bound on deduplicated multiproof siblings for `signers` leaves in a tree with
/// at most `max_participants` leaves.
fn max_validator_proof_hashes(max_participants: usize, signers: usize) -> usize {
    if max_participants <= 1 || signers == 0 {
        return 0;
    }
    let depth = (max_participants - 1).ilog2() as usize + 1;
    let by_depth = signers.saturating_mul(depth);
    max_participants
        .checked_next_power_of_two()
        .map_or(by_depth, |padded| {
            (padded / 2)
                .min(padded.saturating_sub(signers))
                .min(by_depth)
        })
}

#[inline]
fn hash_root_leaf<V: Variant>(root_idx: u32, root: &[u8]) -> [u8; 32] {
    V::Suite::hash_32(&[DOMAIN_LC_ROOT_LEAF, &root_idx.to_le_bytes(), &root[..V::N]])
}

#[inline]
fn hash_upper_node<V: Variant>(
    domain: &[u8],
    height: u8,
    node_idx: u32,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    V::Suite::hash_32(&[domain, &[height], &node_idx.to_le_bytes(), left, right])
}

#[inline]
fn hash_validator_leaf<P: IdentityPublicKey, V: Variant>(
    participant_idx: u32,
    identity: &P,
    label: &Label,
    roots_root: &[u8; 32],
) -> [u8; 32] {
    let id_bytes = identity.encode();
    let mut prefix = [0u8; 10];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(id_bytes.len() as u64).write(&mut cursor);
        10 - cursor.len()
    };
    V::Suite::hash_32(&[
        DOMAIN_LC_VALIDATOR_LEAF,
        &participant_idx.to_le_bytes(),
        &prefix[..prefix_len],
        id_bytes.as_ref(),
        label,
        roots_root,
    ])
}

#[inline]
fn hash_empty_validator_leaf<V: Variant>(leaf_idx: u32) -> [u8; 32] {
    V::Suite::hash_32(&[DOMAIN_LC_EMPTY_LEAF, &leaf_idx.to_le_bytes()])
}

#[inline]
fn hash_super_root<V: Variant, E: EpochConfig>(
    participants: u32,
    validator_tree_root: &[u8; 32],
) -> EpochSuperRoot {
    let suite = const { consensus_suite_id::<V, E>() };
    EpochSuperRoot(V::Suite::hash_32(&[
        DOMAIN_LC_SUPER_ROOT,
        &suite,
        &participants.to_le_bytes(),
        validator_tree_root,
    ]))
}

/// Builds a 1-based flat binary Merkle tree over a power-of-two slice of 32-byte leaves.
///
/// Leaves live at `nodes[m..2*m]`, internal nodes at `nodes[1..m]`, and the root at `nodes[1]`.
fn build_binary_tree<V: Variant>(domain: &[u8], leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let m = leaves.len();
    debug_assert!(m.is_power_of_two());
    let mut nodes = vec![[0u8; 32]; 2 * m];
    nodes[m..].copy_from_slice(leaves);
    let depth = m.trailing_zeros() as usize;
    for h in 1..=depth {
        let count = m >> h;
        let start = count;
        for idx in 0..count {
            let k = start + idx;
            let left = nodes[2 * k];
            let right = nodes[2 * k + 1];
            nodes[k] = hash_upper_node::<V>(domain, h as u8, idx as u32, &left, &right);
        }
    }
    nodes
}

fn extract_single_proof(tree: &[[u8; 32]], leaf_idx: usize) -> Vec<[u8; 32]> {
    let m = tree.len() / 2;
    let depth = m.trailing_zeros() as usize;
    let mut path = Vec::with_capacity(depth);
    let mut k = m + leaf_idx;
    for _ in 0..depth {
        path.push(tree[k ^ 1]);
        k >>= 1;
    }
    path
}

fn eval_single_proof<V: Variant>(
    domain: &[u8],
    mut cur: [u8; 32],
    mut idx: u32,
    path: &[[u8; 32]],
) -> [u8; 32] {
    for (h, sib) in path.iter().enumerate() {
        let is_right = (idx & 1) == 1;
        idx >>= 1;
        cur = if is_right {
            hash_upper_node::<V>(domain, (h + 1) as u8, idx, sib, &cur)
        } else {
            hash_upper_node::<V>(domain, (h + 1) as u8, idx, &cur, sib)
        };
    }
    cur
}

/// Generates a canonical deduplicated Merkle multiproof for strictly ascending leaf `indices`.
fn prove_validator_multiproof(tree: &[[u8; 32]], indices: &[u32]) -> Vec<[u8; 32]> {
    let m = tree.len() / 2;
    let depth = m.trailing_zeros() as usize;
    let mut cur: Vec<u32> = indices.to_vec();
    let mut next = Vec::with_capacity(cur.len());
    let mut proof = Vec::new();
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
    proof
}

/// Folds strictly ascending `(idx, leaf)` pairs with a canonical deduplicated multiproof to the
/// root, returning `None` if the proof is malformed or has trailing nodes.
fn verify_validator_multiproof<V: Variant>(
    depth: usize,
    leaves: &[Option<(u32, [u8; 32])>],
    proof: &[[u8; 32]],
) -> Option<[u8; 32]> {
    if leaves.is_empty() {
        return None;
    }
    let mut cur = leaves.iter().copied().collect::<Option<Vec<_>>>()?;
    let mut next = Vec::with_capacity(cur.len());
    let mut proof_iter = proof.iter();
    for h in 0..depth {
        let height = (h + 1) as u8;
        next.clear();
        let mut i = 0;
        while i < cur.len() {
            let (idx, hash) = cur[i];
            if (idx & 1) == 0 && i + 1 < cur.len() && cur[i + 1].0 == idx + 1 {
                let parent = hash_upper_node::<V>(
                    DOMAIN_LC_SUPER_NODE,
                    height,
                    idx >> 1,
                    &hash,
                    &cur[i + 1].1,
                );
                next.push((idx >> 1, parent));
                i += 2;
            } else {
                let sib = proof_iter.next()?;
                let parent = if (idx & 1) == 0 {
                    hash_upper_node::<V>(DOMAIN_LC_SUPER_NODE, height, idx >> 1, &hash, sib)
                } else {
                    hash_upper_node::<V>(DOMAIN_LC_SUPER_NODE, height, idx >> 1, sib, &hash)
                };
                next.push((idx >> 1, parent));
                i += 1;
            }
        }
        core::mem::swap(&mut cur, &mut next);
    }
    if proof_iter.next().is_some() || cur.len() != 1 || cur[0].0 != 0 {
        return None;
    }
    Some(cur[0].1)
}

/// Single 32-byte commitment to an epoch's entire validator set, WOTS+C variant, epoch geometry,
/// and published [EpochRoots].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EpochSuperRoot([u8; 32]);

impl EpochSuperRoot {
    /// Returns the raw 32-byte commitment.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for EpochSuperRoot {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for EpochSuperRoot {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Write for EpochSuperRoot {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.0);
    }
}

impl Read for EpochSuperRoot {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self(<[u8; 32]>::read(buf)?))
    }
}

impl FixedSize for EpochSuperRoot {
    const SIZE: usize = 32;
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for EpochSuperRoot {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self(u.arbitrary()?))
    }
}

/// Per-signer upper proof opening a recovered subtree root `R_r` into the signer's validator leaf.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SignerProof<P: IdentityPublicKey, E: EpochConfig> {
    /// Signer's identity public key.
    pub identity: P,
    /// Per-epoch WOTS+C domain-separation label.
    pub label: Label,
    roots_path: Vec<[u8; 32]>,
    _epoch: PhantomData<E>,
}

impl<P: IdentityPublicKey, E: EpochConfig> SignerProof<P, E> {
    /// Constructs a [SignerProof] after validating that `roots_path` has length
    /// `E::NUM_ROOTS.trailing_zeros()`.
    pub fn new(identity: P, label: Label, roots_path: Vec<[u8; 32]>) -> Option<Self> {
        if roots_path.len() != roots_tree_depth::<E>() {
            return None;
        }
        Some(Self {
            identity,
            label,
            roots_path,
            _epoch: PhantomData,
        })
    }

    /// Returns the Merkle path from the vote's subtree root `R_r` to this validator's root hash.
    pub fn roots_path(&self) -> &[[u8; 32]] {
        &self.roots_path
    }
}

impl<P: IdentityPublicKey, E: EpochConfig> Write for SignerProof<P, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.identity.write(buf);
        buf.put_slice(&self.label);
        for node in &self.roots_path {
            buf.put_slice(node);
        }
    }
}

impl<P: IdentityPublicKey, E: EpochConfig> Read for SignerProof<P, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let identity = P::read(buf)?;
        let label = Label::read(buf)?;
        let roots_path = commonware_codec::util::read_fixed_vec(buf, roots_tree_depth::<E>(), &())?;
        Ok(Self {
            identity,
            label,
            roots_path,
            _epoch: PhantomData,
        })
    }
}

impl<P: IdentityPublicKey, E: EpochConfig> FixedSize for SignerProof<P, E> {
    const SIZE: usize = P::SIZE + crate::LABEL_LEN + roots_tree_depth::<E>() * 32;
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, E: EpochConfig> arbitrary::Arbitrary<'a> for SignerProof<P, E>
where
    P: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let identity = u.arbitrary()?;
        let label = u.arbitrary()?;
        let depth = roots_tree_depth::<E>();
        let mut roots_path = Vec::with_capacity(depth);
        for _ in 0..depth {
            roots_path.push(u.arbitrary()?);
        }
        Ok(Self {
            identity,
            label,
            roots_path,
            _epoch: PhantomData,
        })
    }
}

/// Upper Merkle proof pairing per-signer root openings with a deduplicated validator-tree
/// multiproof for an unmodified consensus [Certificate].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CertificateProof<P: IdentityPublicKey, E: EpochConfig> {
    /// Per-signer openings in ascending participant order matching `certificate.signers`.
    pub signers: Vec<SignerProof<P, E>>,
    /// Deduplicated sibling hashes folding the signer validator leaves to the validator tree root.
    pub validator_proof: Vec<[u8; 32]>,
}

impl<P: IdentityPublicKey, E: EpochConfig> Write for CertificateProof<P, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.signers.write(buf);
        self.validator_proof.write(buf);
    }
}

impl<P: IdentityPublicKey, E: EpochConfig> EncodeSize for CertificateProof<P, E> {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.validator_proof.encode_size()
    }
}

impl<P: IdentityPublicKey, E: EpochConfig> CertificateProof<P, E> {
    fn read_cfg_inner(
        buf: &mut impl Buf,
        max_participants: usize,
        expected_signers: Option<usize>,
    ) -> Result<Self, CodecError> {
        let signers_len = usize::read_cfg(buf, &RangeCfg::from(1..=max_participants))?;
        if let Some(expected) = expected_signers
            && signers_len != expected
        {
            return Err(CodecError::Invalid(
                "wots_c::consensus::LightCertificate",
                "signer proof count mismatch",
            ));
        }
        let signers = commonware_codec::util::read_fixed_vec(buf, signers_len, &())?;
        let max_hashes = max_validator_proof_hashes(max_participants, signers.len());
        let proof_len = usize::read_cfg(buf, &RangeCfg::from(0..=max_hashes))?;
        let validator_proof = commonware_codec::util::read_fixed_vec(buf, proof_len, &())?;
        Ok(Self {
            signers,
            validator_proof,
        })
    }
}

impl<P: IdentityPublicKey, E: EpochConfig> Read for CertificateProof<P, E> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        Self::read_cfg_inner(buf, *max_participants, None)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, E: EpochConfig> arbitrary::Arbitrary<'a> for CertificateProof<P, E>
where
    P: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let count = u.int_in_range(1usize..=8usize)?;
        let mut signers = Vec::with_capacity(count);
        for _ in 0..count {
            signers.push(u.arbitrary()?);
        }
        let max_hashes = max_validator_proof_hashes(8, count);
        let proof_len = u.int_in_range(0usize..=max_hashes)?;
        let mut validator_proof = Vec::with_capacity(proof_len);
        for _ in 0..proof_len {
            validator_proof.push(u.arbitrary()?);
        }
        Ok(Self {
            signers,
            validator_proof,
        })
    }
}

/// Consensus [Certificate] bundled with its upper [CertificateProof] for light-client
/// verification against an [EpochSuperRoot].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct LightCertificate<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    /// Unmodified consensus certificate.
    pub certificate: Certificate<V, E>,
    /// Upper Merkle proof opening each signer's recovered subtree root to the epoch super-root.
    pub proof: CertificateProof<P, E>,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Write for LightCertificate<P, V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.certificate.write(buf);
        self.proof.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EncodeSize for LightCertificate<P, V, E> {
    fn encode_size(&self) -> usize {
        self.certificate.encode_size() + self.proof.encode_size()
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Read for LightCertificate<P, V, E> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        let certificate = Certificate::<V, E>::read_cfg(buf, max_participants)?;
        let proof = CertificateProof::<P, E>::read_cfg_inner(
            buf,
            *max_participants,
            Some(certificate.signatures.len()),
        )?;
        Ok(Self { certificate, proof })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, V: Variant, E: EpochConfig> arbitrary::Arbitrary<'a>
    for LightCertificate<P, V, E>
where
    P: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let certificate = Certificate::<V, E>::arbitrary(u)?;
        let count = certificate.signatures.len();
        let mut signers = Vec::with_capacity(count);
        for _ in 0..count {
            signers.push(u.arbitrary()?);
        }
        let max_hashes = max_validator_proof_hashes(8, count);
        let proof_len = u.int_in_range(0usize..=max_hashes)?;
        let mut validator_proof = Vec::with_capacity(proof_len);
        for _ in 0..proof_len {
            validator_proof.push(u.arbitrary()?);
        }
        Ok(Self {
            certificate,
            proof: CertificateProof {
                signers,
                validator_proof,
            },
        })
    }
}

/// Full-node commitment tree over an epoch's validator set, used to compute [EpochSuperRoot] and
/// generate [CertificateProof]s for light clients.
#[derive(Clone, Debug)]
pub struct EpochSuperTree<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    participants: u32,
    identities: Vec<P>,
    labels: Vec<Label>,
    root_trees: Vec<Vec<[u8; 32]>>,
    validator_tree: Vec<[u8; 32]>,
    super_root: EpochSuperRoot,
    _phantom: PhantomData<(V, E)>,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EpochSuperTree<P, V, E> {
    /// Builds the epoch super-tree over `participants`.
    ///
    /// Returns `None` if `participants` is empty or exceeds `u32::MAX` (or cannot be padded to a
    /// power-of-two leaf array on the current target).
    pub fn build(
        participants: &BiMap<P, EpochRoots<V, E>>,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        let n = participants.len();
        if n == 0 {
            return None;
        }
        let n_u32 = u32::try_from(n).ok()?;
        let padded = n.checked_next_power_of_two()?;
        padded.checked_mul(2)?;

        let entries: Vec<(u32, &P, &EpochRoots<V, E>)> = participants
            .keys()
            .iter()
            .zip(participants.values())
            .enumerate()
            .map(|(i, (id, roots))| (i as u32, id, roots))
            .collect();

        let built = strategy.map_collect_vec(&entries, |&(idx, id, roots)| {
            let root_leaves: Vec<[u8; 32]> = roots
                .roots()
                .iter()
                .enumerate()
                .map(|(r, root)| hash_root_leaf::<V>(r as u32, root.as_ref()))
                .collect();
            let r_tree = build_binary_tree::<V>(DOMAIN_LC_ROOT_NODE, &root_leaves);
            let val_leaf = hash_validator_leaf::<P, V>(idx, id, &roots.label, &r_tree[1]);
            (r_tree, val_leaf)
        });

        let mut identities = Vec::with_capacity(n);
        let mut labels = Vec::with_capacity(n);
        let mut root_trees = Vec::with_capacity(n);
        let mut val_leaves = Vec::with_capacity(padded);
        for ((_, id, roots), (r_tree, val_leaf)) in entries.into_iter().zip(built) {
            identities.push(id.clone());
            labels.push(roots.label);
            root_trees.push(r_tree);
            val_leaves.push(val_leaf);
        }
        for pad_idx in n..padded {
            val_leaves.push(hash_empty_validator_leaf::<V>(pad_idx as u32));
        }

        let validator_tree = build_binary_tree::<V>(DOMAIN_LC_SUPER_NODE, &val_leaves);
        let super_root = hash_super_root::<V, E>(n_u32, &validator_tree[1]);
        Some(Self {
            participants: n_u32,
            identities,
            labels,
            root_trees,
            validator_tree,
            super_root,
            _phantom: PhantomData,
        })
    }

    /// Returns the single 32-byte commitment stored by light clients for this epoch.
    pub const fn root(&self) -> EpochSuperRoot {
        self.super_root
    }

    /// Returns the committed validator count for this epoch.
    pub const fn participants(&self) -> u32 {
        self.participants
    }

    /// Generates an upper [CertificateProof] for an unmodified consensus [Certificate].
    ///
    /// Returns `None` if `certificate` does not match this epoch's participant count, has no
    /// signers, has a mismatched signature count, or contains an out-of-range slot.
    pub fn prove(&self, certificate: &Certificate<V, E>) -> Option<CertificateProof<P, E>> {
        if certificate.signers.len() != self.participants as usize {
            return None;
        }
        let count = certificate.signers.count();
        if count == 0 || certificate.signatures.len() != count {
            return None;
        }

        let per_root = slots_per_root::<E>();
        let mut indices = Vec::with_capacity(count);
        let mut signers = Vec::with_capacity(count);
        for (signer, vote) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
        {
            let idx = usize::from(signer);
            if idx >= self.identities.len() || (vote.slot as usize) >= E::SLOTS {
                return None;
            }
            let root_idx = (vote.slot as usize) / per_root;
            indices.push(idx as u32);
            signers.push(SignerProof {
                identity: self.identities[idx].clone(),
                label: self.labels[idx],
                roots_path: extract_single_proof(&self.root_trees[idx], root_idx),
                _epoch: PhantomData,
            });
        }
        let validator_proof = prove_validator_multiproof(&self.validator_tree, &indices);
        Some(CertificateProof {
            signers,
            validator_proof,
        })
    }

    /// Wraps `certificate` with its upper [CertificateProof] as a self-contained
    /// [LightCertificate].
    pub fn prove_certificate(
        &self,
        certificate: Certificate<V, E>,
    ) -> Option<LightCertificate<P, V, E>> {
        let proof = self.prove(&certificate)?;
        Some(LightCertificate { certificate, proof })
    }
}

/// Constant-memory light-client verifier holding only the 32-byte [EpochSuperRoot], participant
/// count, and derived protocol namespace.
#[derive(Clone, Debug)]
pub struct LightClientVerifier<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> {
    namespace: N,
    super_root: EpochSuperRoot,
    participants: u32,
    _phantom: PhantomData<(P, V, E)>,
}

type LightVoteCheckItem<'a, P, V, E> = (
    u32,
    &'a SignerProof<P, E>,
    [u8; 32],
    &'a VoteSignature<V, E>,
);

/// Recovers WOTS+C keys, folds lower subtree paths to `R_r`, folds per-validator root paths to
/// `roots_root`, and computes each signer's validator leaf hash in one SIMD batch.
fn recover_validator_leaves_chunk<P: IdentityPublicKey, V: Variant, E: EpochConfig>(
    chunk: &[LightVoteCheckItem<'_, P, V, E>],
) -> Vec<Option<(u32, [u8; 32])>> {
    let mut rec_inputs = Vec::with_capacity(chunk.len());
    for &(_, signer_proof, msg_digest, vote) in chunk {
        rec_inputs.push((
            signer_proof.label,
            u64::from(vote.slot),
            msg_digest,
            &vote.signature,
        ));
    }
    let recovered = recover_public_keys_batch_digests::<V>(&rec_inputs);
    chunk
        .iter()
        .zip(recovered)
        .map(|(&(idx, signer_proof, _, vote), pk_opt)| {
            let pk = pk_opt?;
            let (root_idx, r_r) = compute_merkle_root_from_path::<V, E>(
                &signer_proof.label,
                vote.slot,
                pk.as_ref(),
                vote.path.as_ref(),
            )?;
            let roots_root = eval_single_proof::<V>(
                DOMAIN_LC_ROOT_NODE,
                hash_root_leaf::<V>(root_idx as u32, &r_r[..V::N]),
                root_idx as u32,
                signer_proof.roots_path(),
            );
            let leaf = hash_validator_leaf::<P, V>(
                idx,
                &signer_proof.identity,
                &signer_proof.label,
                &roots_root,
            );
            Some((idx, leaf))
        })
        .collect()
}

fn recover_validator_leaves_parallel<P: IdentityPublicKey, V: Variant, E: EpochConfig>(
    items: &[LightVoteCheckItem<'_, P, V, E>],
    strategy: &impl Strategy,
) -> Vec<Option<(u32, [u8; 32])>> {
    if items.len() < 12 {
        return recover_validator_leaves_chunk(items);
    }
    let target_chunks = if items.len() <= 40 { 4 } else { 8 };
    let chunk_size = items.len().div_ceil(target_chunks).max(8);
    let chunks: Vec<&[LightVoteCheckItem<'_, P, V, E>]> = items.chunks(chunk_size).collect();
    let results = strategy.map_collect_vec(&chunks, |chunk| recover_validator_leaves_chunk(chunk));
    let mut out = Vec::with_capacity(items.len());
    for part in results {
        out.extend(part);
    }
    out
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace>
    LightClientVerifier<P, V, E, N>
{
    /// Creates a light-client verifier anchored at `super_root` for `participants` validators.
    ///
    /// Returns `None` if `participants == 0`.
    pub fn new(namespace: &[u8], super_root: EpochSuperRoot, participants: u32) -> Option<Self> {
        if participants == 0 {
            return None;
        }
        Some(Self {
            namespace: N::derive(namespace),
            super_root,
            participants,
            _phantom: PhantomData,
        })
    }

    /// Returns the committed 32-byte [EpochSuperRoot].
    pub const fn super_root(&self) -> EpochSuperRoot {
        self.super_root
    }

    /// Returns the committed participant count.
    pub const fn participants(&self) -> u32 {
        self.participants
    }

    /// Bounded codec config for decoding [Certificate]s under this epoch.
    pub const fn certificate_codec_config(&self) -> usize {
        self.participants as usize
    }

    /// Bounded codec config for decoding [CertificateProof]s under this epoch.
    pub const fn proof_codec_config(&self) -> usize {
        self.participants as usize
    }

    /// Upper bound on the encoded size of a [CertificateProof] for `participants` validators.
    pub fn max_proof_size(participants: u32) -> usize {
        let n = participants as usize;
        let max_hashes = if participants <= 1 {
            0usize
        } else {
            1usize << (validator_tree_depth(participants) - 1)
        };
        commonware_codec::util::max_items_size(n, SignerProof::<P, E>::SIZE)
            + commonware_codec::util::max_items_size(max_hashes, 32)
    }

    /// Upper bound on the encoded size of a [LightCertificate] for `participants` validators.
    pub fn max_light_certificate_size(participants: u32) -> usize {
        Generic::<P, V, E, N>::max_certificate_size(participants)
            + Self::max_proof_size(participants)
    }

    /// Verifies an unmodified consensus [Certificate] and its upper [CertificateProof] against
    /// this verifier's [EpochSuperRoot].
    pub fn verify_certificate<F: Faults>(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<V, E>,
        proof: &CertificateProof<P, E>,
        strategy: &impl Strategy,
    ) -> bool {
        let mut items = Vec::with_capacity(certificate.signatures.len());
        if !self.collect_light_votes::<F>(subject, certificate, proof, &mut items) {
            return false;
        }
        let recovered = recover_validator_leaves_parallel(&items, strategy);
        self.verify_leaves(&recovered, &proof.validator_proof)
    }

    /// Verifies the pooled votes once and checks each certificate against its own proof.
    /// Results follow the input order.
    pub fn verify_certificates<'a, F, S, I>(
        &self,
        certificates: I,
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        F: Faults,
        S: Subject<Namespace = N>,
        I: IntoIterator<Item = (S, &'a Certificate<V, E>, &'a CertificateProof<P, E>)>,
    {
        // Bind each vote range to the proof from the same certificate.
        let mut items = Vec::new();
        let spans: Vec<_> = certificates
            .into_iter()
            .map(|(subject, certificate, proof)| {
                let span = collect_vote_range(&mut items, |items| {
                    self.collect_light_votes::<F>(subject, certificate, proof, items)
                });
                (span, &proof.validator_proof)
            })
            .collect();

        // A missing leaf invalidates only its own multiproof.
        let recovered = recover_validator_leaves_parallel(&items, strategy);
        spans
            .into_iter()
            .map(|(span, proof)| {
                span.is_some_and(|range| self.verify_leaves(&recovered[range], proof))
            })
            .collect()
    }

    fn verify_leaves(&self, leaves: &[Option<(u32, [u8; 32])>], proof: &[[u8; 32]]) -> bool {
        let depth = validator_tree_depth(self.participants);
        verify_validator_multiproof::<V>(depth, leaves, proof).is_some_and(|root| {
            hash_super_root::<V, E>(self.participants, &root) == self.super_root
        })
    }

    fn collect_light_votes<'a, F: Faults>(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &'a Certificate<V, E>,
        proof: &'a CertificateProof<P, E>,
        out: &mut Vec<LightVoteCheckItem<'a, P, V, E>>,
    ) -> bool {
        if certificate.signers.len() != self.participants as usize {
            return false;
        }
        let quorum = F::quorum(self.participants) as usize;
        let count = certificate.signers.count();
        if count < quorum || certificate.signatures.len() != count || proof.signers.len() != count {
            return false;
        }

        let expected_roots_depth = roots_tree_depth::<E>();
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();

        out.reserve(count);
        for ((signer, vote), signer_proof) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
            .zip(proof.signers.iter())
        {
            if (vote.slot as usize) >= E::SLOTS
                || signer_proof.roots_path().len() != expected_roots_depth
            {
                return false;
            }
            let Ok(idx) = u32::try_from(usize::from(signer)) else {
                return false;
            };
            if idx >= self.participants {
                return false;
            }
            let msg_digest = vote_message_digest::<P, V, E>(ns, &msg, &signer_proof.identity);
            out.push((idx, signer_proof, msg_digest, vote));
        }
        true
    }
}

#[doc(hidden)]
pub mod __private {
    #[cfg(not(feature = "std"))]
    pub use alloc::vec::Vec;
    #[cfg(feature = "std")]
    pub use std::vec::Vec;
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

            /// Advances the signer past a previously spent slot without ever moving backwards.
            pub fn recover_slot(&self, slot: u64) {
                self.generic.recover_slot(slot);
            }

            /// Pre-computes up to `max_leaves` leaves of the next Merkle subtree off the signing path.
            pub fn prepare_next_subtree(&self, max_leaves: usize) -> usize {
                self.generic.prepare_next_subtree(max_leaves)
            }

            /// Builds an [EpochSuperTree]($crate::consensus::EpochSuperTree) committing all
            /// registered participants for light-client proofs.
            pub fn epoch_super_tree(
                &self,
                strategy: &impl commonware_parallel::Strategy,
            ) -> Option<$crate::consensus::EpochSuperTree<P, V, E>> {
                self.generic.epoch_super_tree(strategy)
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::UnboundedCodec for Scheme<P, V, E>
        {
            fn certificate_codec_config_unbounded() -> usize {
                $crate::consensus::Generic::<P, V, E, $namespace>::certificate_codec_config_unbounded()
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

            fn verify_certificates<'a, R, D>(
                &self,
                _rng: &mut R,
                certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
                strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::consensus::__private::Vec<bool>
            where
                R: rand_core::CryptoRng,
                D: commonware_cryptography::Digest,
            {
                self.generic.verify_certificates::<$faults, _, _>(
                    certificates.iter().cloned(), strategy,
                )
            }

            fn max_certificate_size(participants: u32) -> usize {
                $crate::consensus::Generic::<P, V, E, $namespace>::max_certificate_size(
                    participants,
                )
            }

            fn certificate_codec_config(&self) -> usize {
                self.generic.certificate_codec_config()
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::Roster for Scheme<P, V, E>
        {
            type Name = P;

            fn me(&self) -> Option<commonware_cryptography::certificate::Membership> {
                self.generic
                    .signer_index()
                    .map(commonware_cryptography::certificate::Membership::Signer)
            }

            fn participants(&self) -> &commonware_utils::ordered::Set<Self::Name> {
                self.generic.participants()
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::Scheme for Scheme<P, V, E>
        {
            type Signature = $crate::consensus::VoteSignature<V, E>;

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

            fn is_stateful(&self) -> bool {
                self.generic.is_stateful()
            }

            fn recover_signature(&self, signature: &Self::Signature) -> Option<u64> {
                self.generic.recover_signature(signature)
            }

            fn is_attributable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_attributable()
            }

            fn is_batchable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_batchable()
            }
        }

        /// Protocol-specific light-client certificate verifier anchored at a single 32-byte
        /// [EpochSuperRoot]($crate::consensus::EpochSuperRoot).
        #[derive(Clone, Debug)]
        pub struct LightVerifier<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > {
            generic: $crate::consensus::LightClientVerifier<P, V, E, $namespace>,
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > LightVerifier<P, V, E>
        {
            /// Creates a light-client verifier anchored at `super_root` for `participants`
            /// validators.
            pub fn new(
                namespace: &[u8],
                super_root: $crate::consensus::EpochSuperRoot,
                participants: u32,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::consensus::LightClientVerifier::new(
                        namespace,
                        super_root,
                        participants,
                    )?,
                })
            }

            /// Returns the committed 32-byte [EpochSuperRoot]($crate::consensus::EpochSuperRoot).
            pub const fn super_root(&self) -> $crate::consensus::EpochSuperRoot {
                self.generic.super_root()
            }

            /// Returns the committed participant count.
            pub const fn participants(&self) -> u32 {
                self.generic.participants()
            }

            /// Bounded codec config for decoding [CertificateProof]($crate::consensus::CertificateProof)s.
            pub const fn proof_codec_config(&self) -> usize {
                self.generic.proof_codec_config()
            }

            /// Upper bound on the encoded size of a [CertificateProof]($crate::consensus::CertificateProof).
            pub fn max_proof_size(participants: u32) -> usize {
                $crate::consensus::LightClientVerifier::<P, V, E, $namespace>::max_proof_size(
                    participants,
                )
            }

            /// Verifies an unmodified [Certificate]($crate::consensus::Certificate) paired with a
            /// borrowed [CertificateProof]($crate::consensus::CertificateProof) without cloning.
            pub fn verify_proof<D: commonware_cryptography::Digest>(
                &self,
                subject: <Self as commonware_cryptography::certificate::Verifier>::Subject<'_, D>,
                certificate: &$crate::consensus::Certificate<V, E>,
                proof: &$crate::consensus::CertificateProof<P, E>,
                strategy: &impl commonware_parallel::Strategy,
            ) -> bool {
                self.generic
                    .verify_certificate::<$faults>(subject, certificate, proof, strategy)
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::UnboundedCodec for LightVerifier<P, V, E>
        {
            fn certificate_codec_config_unbounded() -> usize {
                u32::MAX as usize
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::Verifier for LightVerifier<P, V, E>
        {
            type Subject<'a, D: commonware_cryptography::Digest> = $subject;
            type Faults = $faults;
            type Certificate = $crate::consensus::LightCertificate<P, V, E>;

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
                self.generic.verify_certificate::<$faults>(
                    subject,
                    &certificate.certificate,
                    &certificate.proof,
                    strategy,
                )
            }

            fn verify_certificates<'a, R, D>(
                &self,
                _rng: &mut R,
                certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
                strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::consensus::__private::Vec<bool>
            where
                R: rand_core::CryptoRng,
                D: commonware_cryptography::Digest,
            {
                self.generic.verify_certificates::<$faults, _, _>(
                    certificates
                        .iter()
                        .cloned()
                        .map(|(subject, cert)| (subject, &cert.certificate, &cert.proof)),
                    strategy,
                )
            }

            fn max_certificate_size(participants: u32) -> usize {
                $crate::consensus::LightClientVerifier::<P, V, E, $namespace>::max_light_certificate_size(
                    participants,
                )
            }

            fn certificate_codec_config(&self) -> usize {
                self.generic.certificate_codec_config()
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
    use commonware_codec::{Decode as _, Encode as _};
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
        let restarted = Scheme::signer(ns, participants, tree_restarted).unwrap();
        restarted.recover_signature(att20.signature.get().unwrap());
        assert_eq!(restarted.next_slot(), Some(22));

        // Next signature jumps straight to subtree 1, slot 22, and verifies cleanly.
        let post_restart = TestSubject::<Sha256Digest>::Nullify { view: 101 };
        let att22 = restarted.sign(post_restart).unwrap();
        assert_eq!(att22.signature.get().unwrap().slot, 22);
        assert!(verifier.verify_attestation(&mut rng, post_restart, &att22, &Sequential));

        // Direct slot recovery advances monotonically and ignores stale watermarks.
        restarted.recover_slot(30);
        assert_eq!(restarted.next_slot(), Some(31));
        restarted.recover_slot(10);
        assert_eq!(restarted.next_slot(), Some(31));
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

    #[cfg(target_pointer_width = "32")]
    #[test]
    #[should_panic(expected = "attempt to add with overflow")]
    fn light_certificate_size_rejects_an_unrepresentable_sum() {
        // Both components fit in 32 bits, but their sum exceeds the address space.
        type Light = LightVerifier<ed25519::PublicKey, WotsCBlake3W512, Epoch2p4Roots2>;
        let _ = Light::max_certificate_size(12_000_000);
    }

    #[test]
    fn verify_certificates_isolates_invalid_votes_and_proofs() {
        // Assemble a batch of certificates for distinct subjects.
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

        // Every certificate verifies before corrupting any vote.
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
        assert_eq!(
            verifier.verify_certificates(&mut rng, &items, &Sequential),
            vec![true; 5]
        );

        // The light verifier knows only the committee commitment and size.
        let tree = verifier.epoch_super_tree(&Sequential).unwrap();
        let light = LightVerifier::<ed25519::PublicKey, WotsCBlake3W512, Epoch2p6Roots4>::new(
            b"test-wots-c-consensus",
            tree.root(),
            4,
        )
        .unwrap();
        let mut proofs: Vec<_> = certs
            .iter()
            .map(|(_, cert)| tree.prove_certificate(cert.clone()).unwrap())
            .collect();

        // An invalid last slot fails after two votes have already entered the pool.
        certs[1].1.signatures[2].slot = Epoch2p6Roots4::SLOTS as u32;
        certs[2].1.signatures[0].path[0] = PublicKey::zero();
        let full_items: Vec<_> = certs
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
        assert_eq!(
            verifier.verify_certificates(&mut rng, &full_items, &Sequential),
            [true, false, false, true, true]
        );

        // Fail during collection, key recovery and upper proof verification respectively.
        proofs[1].certificate.signatures[2].slot = Epoch2p6Roots4::SLOTS as u32;
        proofs[3].proof.validator_proof.push([0; 32]);
        let light_items: Vec<_> = proofs
            .iter()
            .enumerate()
            .map(|(i, cert)| {
                let view = if i == 2 { 99 } else { i as u64 + 1 };
                (
                    TestSubject::Notarize {
                        view,
                        payload: &payload,
                    },
                    cert,
                )
            })
            .collect();
        assert_eq!(
            light.verify_certificates(&mut rng, &light_items, &Sequential),
            [true, false, false, false, true]
        );
        assert!(
            verifier
                .verify_certificates(&mut rng, &full_items[..0], &Sequential)
                .is_empty()
        );
        assert!(
            light
                .verify_certificates(&mut rng, &light_items[..0], &Sequential)
                .is_empty()
        );
    }

    #[test]
    fn overlapping_roots_do_not_allow_vote_reattribution() {
        let mut rng = TestRng::new(91);
        let ns = b"wots-c-attribution-test";

        // Build four identities. Validator B copies A's label and root 0 with a distinct root 1.
        let mut ids: Vec<ed25519::PrivateKey> = (0..4)
            .map(|_| ed25519::PrivateKey::random(&mut rng))
            .collect();
        ids.sort_by_key(|k| k.public_key());

        let mut trees = Vec::new();
        let mut roots_list = Vec::new();
        for _ in 0..4 {
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; crate::LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            let tree = EpochTree::<WotsCBlake3W512, Epoch2p4Roots2>::build(seed, label);
            roots_list.push(tree.roots());
            trees.push(tree);
        }

        // Rogue validator 1 registers validator 0's label and root 0 alongside its own root 1.
        let rogue_roots = EpochRoots::<WotsCBlake3W512, Epoch2p4Roots2>::new(
            roots_list[0].label,
            vec![
                roots_list[0].roots[0].clone(),
                roots_list[1].roots[1].clone(),
            ],
        )
        .unwrap();
        let pairs: Vec<_> = ids
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let r = if i == 1 {
                    rogue_roots.clone()
                } else {
                    roots_list[i].clone()
                };
                (k.public_key(), r)
            })
            .collect();
        let participants = BiMap::try_from(pairs).expect("distinct whole EpochRoots accepted");

        let participants_for_c = participants.clone();
        let signer_a = Scheme::signer(ns, participants.clone(), trees.remove(0)).unwrap();
        let verifier = Scheme::verifier(ns, participants);
        let sub = TestSubject::<Sha256Digest>::Nullify { view: 7 };
        let att_a = signer_a.sign(sub).unwrap();
        assert_eq!(att_a.signer, Participant::new(0));
        assert!(verifier.verify_attestation(&mut rng, sub, &att_a, &Sequential));

        // Relabeling A's slot-0 vote to B must fail single, batch, and certificate verification.
        let forged_b = Attestation {
            signer: Participant::new(1),
            signature: att_a.signature.clone(),
        };
        assert!(!verifier.verify_attestation(&mut rng, sub, &forged_b, &Sequential));
        let batch = verifier.verify_attestations(
            &mut rng,
            sub,
            vec![att_a.clone(), forged_b.clone()],
            &Sequential,
        );
        assert_eq!(batch.verified.len(), 1);
        assert_eq!(batch.invalid, vec![Participant::new(1)]);

        let signer_c = Scheme::signer(ns, participants_for_c, trees.remove(1)).unwrap();
        let att_c = signer_c.sign(sub).unwrap();
        let forged_cert = verifier
            .assemble(non_empty![att_a, forged_b, att_c], &Sequential)
            .unwrap();
        assert!(!verifier.verify_certificate(&mut rng, sub, &forged_cert, &Sequential));
    }

    #[test]
    fn truncated_certificate_bitmap_fails_without_speculative_allocation() {
        // Large bitmap claiming 65,536 signers with no signature bytes must fail fast with
        // EndOfBuffer before allocating for signatures.
        let signers = Signers::new(65_536, (0..65_536).map(Participant::new)).unwrap();
        let encoded = signers.encode();
        let res = Certificate::<WotsCBlake3W512, Epoch2p6Roots4>::decode_cfg(encoded, &65_536);
        assert!(matches!(res, Err(CodecError::EndOfBuffer)));
    }

    #[test]
    fn truncated_certificate_proof_fails_without_speculative_allocation() {
        // Large signer count with no signer proof bytes must fail fast with EndOfBuffer before
        // allocating for SignerProof entries.
        let encoded = UInt(65_536u32).encode();
        let res =
            CertificateProof::<ed25519::PublicKey, Epoch2p6Roots4>::decode_cfg(encoded, &65_536);
        assert!(matches!(res, Err(CodecError::EndOfBuffer)));
    }

    #[test]
    fn light_client_verifies_64_validator_certificate_from_epoch_super_root() {
        type V = WotsCBlake3W16;
        type E = Epoch2p6Roots4;

        const N_VALIDATORS: usize = 64;
        const QUORUM: usize = 43; // N3f1 quorum for 64 validators (2f + 1 = 43).

        // Build 64 validators and commit all EpochRoots into a single 32-byte EpochSuperRoot.
        let mut rng = TestRng::new(6401);
        let ns = b"test-wots-c-consensus";
        let TestSetup {
            schemes,
            verifier: full_verifier,
            ..
        } = setup::<V, E>(N_VALIDATORS);
        let super_tree = full_verifier
            .epoch_super_tree(&Sequential)
            .expect("non-empty participant set");
        let super_root = super_tree.root();
        assert_eq!(super_tree.participants(), N_VALIDATORS as u32);

        // Assemble two unmodified consensus certificates from 43 signers spanning all 4 subtrees.
        let payload_a = Sha256Digest::from([0x42u8; 32]);
        let payload_b = Sha256Digest::from([0x43u8; 32]);
        let subject_a = TestSubject::Notarize {
            view: 42,
            payload: &payload_a,
        };
        let subject_b = TestSubject::Finalize {
            view: 42,
            payload: &payload_b,
        };

        let mut atts_a = Vec::with_capacity(QUORUM);
        let mut atts_b = Vec::with_capacity(QUORUM);
        for (i, scheme) in schemes.iter().take(QUORUM).enumerate() {
            // Advance signers into different subtrees (0..4) before signing.
            let skip = (i * 17) % (E::SLOTS - 2);
            if skip > 0 {
                scheme.recover_slot((skip - 1) as u64);
            }
            atts_a.push(scheme.sign(subject_a).unwrap());
            atts_b.push(scheme.sign(subject_b).unwrap());
        }
        let cert_a = full_verifier
            .assemble(NonEmpty::try_new(atts_a.into_iter()).unwrap(), &Sequential)
            .expect("43 of 64 validators meet quorum");
        let cert_b = full_verifier
            .assemble(NonEmpty::try_new(atts_b.into_iter()).unwrap(), &Sequential)
            .expect("43 of 64 validators meet quorum");
        assert!(full_verifier.verify_certificate(&mut rng, subject_a, &cert_a, &Sequential));

        // Confirm votes span all 4 subtrees of Epoch2p6Roots4.
        let per_root = slots_per_root::<E>();
        let mut used_subtrees = [false; E::NUM_ROOTS];
        for sig in &cert_a.signatures {
            used_subtrees[(sig.slot as usize) / per_root] = true;
        }
        assert_eq!(used_subtrees, [true; E::NUM_ROOTS]);

        // Full node generates upper proofs. Verify deduplication and codec round-trips.
        let proof_a = super_tree.prove(&cert_a).expect("valid certificate proof");
        let light_cert_a = super_tree
            .prove_certificate(cert_a.clone())
            .expect("valid light certificate");
        let light_cert_b = super_tree
            .prove_certificate(cert_b)
            .expect("valid light certificate");
        assert!(proof_a.validator_proof.len() <= N_VALIDATORS - QUORUM);

        // Light client holds ONLY the 32-byte EpochSuperRoot and participant count.
        let decoded_root = EpochSuperRoot::decode(super_root.encode()).unwrap();
        let lc =
            LightVerifier::<ed25519::PublicKey, V, E>::new(ns, decoded_root, N_VALIDATORS as u32)
                .unwrap();
        assert_eq!(lc.super_root(), super_root);
        assert_eq!(lc.participants(), N_VALIDATORS as u32);

        let encoded_proof = proof_a.encode();
        assert!(
            encoded_proof.len()
                <= LightVerifier::<ed25519::PublicKey, V, E>::max_proof_size(N_VALIDATORS as u32)
        );
        let decoded_proof = CertificateProof::<ed25519::PublicKey, E>::decode_cfg(
            encoded_proof,
            &lc.proof_codec_config(),
        )
        .unwrap();
        assert_eq!(decoded_proof, proof_a);

        let encoded_light = light_cert_a.encode();
        assert!(
            encoded_light.len()
                <= LightVerifier::<ed25519::PublicKey, V, E>::max_certificate_size(
                    N_VALIDATORS as u32
                )
        );
        let decoded_light = LightCertificate::<ed25519::PublicKey, V, E>::decode_cfg(
            encoded_light,
            &lc.certificate_codec_config(),
        )
        .unwrap();
        assert_eq!(decoded_light, light_cert_a);

        // Verify via borrowed proof, certificate::Verifier single, and pooled batch.
        assert!(lc.verify_proof(subject_a, &cert_a, &decoded_proof, &Sequential));
        assert!(lc.verify_certificate(&mut rng, subject_a, &decoded_light, &Sequential));
        assert_eq!(
            lc.verify_certificates(
                &mut rng,
                &[(subject_a, &decoded_light), (subject_b, &light_cert_b)],
                &Sequential,
            ),
            vec![true, true]
        );

        // Reject wrong subject, wrong super-root, wrong participant count, and tampered proofs.
        let wrong_payload = Sha256Digest::from([0x99u8; 32]);
        let wrong_subject = TestSubject::Notarize {
            view: 42,
            payload: &wrong_payload,
        };
        assert!(!lc.verify_certificate(&mut rng, wrong_subject, &decoded_light, &Sequential));

        let mut bad_root_bytes = *super_root.as_bytes();
        bad_root_bytes[0] ^= 1;
        let bad_lc = LightVerifier::<ed25519::PublicKey, V, E>::new(
            ns,
            EpochSuperRoot::from(bad_root_bytes),
            N_VALIDATORS as u32,
        )
        .unwrap();
        assert!(!bad_lc.verify_certificate(&mut rng, subject_a, &decoded_light, &Sequential));

        let wrong_n_lc = LightVerifier::<ed25519::PublicKey, V, E>::new(
            ns,
            super_root,
            (N_VALIDATORS - 1) as u32,
        )
        .unwrap();
        assert!(!wrong_n_lc.verify_certificate(&mut rng, subject_a, &decoded_light, &Sequential));

        let mut bad_sig = decoded_light.clone();
        let mut sig_bytes = bad_sig.certificate.signatures[0]
            .signature
            .as_ref()
            .to_vec();
        sig_bytes[0] ^= 1;
        bad_sig.certificate.signatures[0].signature =
            Signature::decode(Copying(sig_bytes.as_slice())).unwrap();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &bad_sig, &Sequential));

        let mut bad_roots_path = decoded_light.clone();
        let mut mutated_path = bad_roots_path.proof.signers[0].roots_path().to_vec();
        mutated_path[0][0] ^= 1;
        bad_roots_path.proof.signers[0] = SignerProof::new(
            bad_roots_path.proof.signers[0].identity.clone(),
            bad_roots_path.proof.signers[0].label,
            mutated_path,
        )
        .unwrap();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &bad_roots_path, &Sequential));

        let mut bad_val_proof = decoded_light.clone();
        bad_val_proof.proof.validator_proof[0][0] ^= 1;
        assert!(!lc.verify_certificate(&mut rng, subject_a, &bad_val_proof, &Sequential));

        let mut trailing_proof = decoded_light.clone();
        trailing_proof.proof.validator_proof.push([0u8; 32]);
        assert!(!lc.verify_certificate(&mut rng, subject_a, &trailing_proof, &Sequential));

        let mut swapped_signers = decoded_light.clone();
        swapped_signers.proof.signers.swap(0, 1);
        assert!(!lc.verify_certificate(&mut rng, subject_a, &swapped_signers, &Sequential));

        let short_cert = Certificate::<V, E> {
            signers: Signers::new(N_VALIDATORS as u32, cert_a.signers.iter().take(QUORUM - 1))
                .unwrap(),
            signatures: cert_a.signatures[..QUORUM - 1].to_vec(),
        };
        let short_light = super_tree.prove_certificate(short_cert).unwrap();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &short_light, &Sequential));
    }

    #[test]
    fn light_client_handles_non_power_of_two_and_single_validator_sets() {
        let mut rng = TestRng::new(77);
        let ns = b"test-wots-c-consensus";
        let payload = Sha256Digest::from([0x77u8; 32]);
        let subject = TestSubject::Notarize {
            view: 7,
            payload: &payload,
        };

        // Zero participants must be rejected.
        let empty =
            BiMap::<ed25519::PublicKey, EpochRoots<WotsCBlake3W16, Epoch2p8Root1>>::default();
        assert!(EpochSuperTree::build(&empty, &Sequential).is_none());
        assert!(
            LightVerifier::<ed25519::PublicKey, WotsCBlake3W16, Epoch2p8Root1>::new(
                ns,
                EpochSuperRoot::default(),
                0,
            )
            .is_none()
        );

        // Single-root profile (roots_depth = 0) with n = 1, 3, 5, 7 (including non-contiguous signers).
        for n in [1usize, 3, 5, 7] {
            let TestSetup {
                schemes,
                verifier: full_verifier,
                ..
            } = setup::<WotsCBlake3W16, Epoch2p8Root1>(n);
            let super_tree = full_verifier.epoch_super_tree(&Sequential).unwrap();
            let quorum = N3f1::quorum(n as u32) as usize;
            let lc = LightVerifier::<ed25519::PublicKey, WotsCBlake3W16, Epoch2p8Root1>::new(
                ns,
                super_tree.root(),
                n as u32,
            )
            .unwrap();

            // Select every signer modulo stride so non-adjacent leaf combinations are exercised.
            let atts: Vec<_> = schemes
                .iter()
                .rev()
                .take(quorum)
                .map(|s| s.sign(subject).unwrap())
                .collect();
            let cert = full_verifier
                .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
                .unwrap();
            let light_cert = super_tree.prove_certificate(cert).unwrap();
            assert!(light_cert.proof.signers[0].roots_path().is_empty());
            assert!(lc.verify_certificate(&mut rng, subject, &light_cert, &Sequential));

            // Full participation (all n signers) must also verify and round-trip codec cleanly.
            let all_atts: Vec<_> = schemes.iter().map(|s| s.sign(subject).unwrap()).collect();
            let all_cert = full_verifier
                .assemble(
                    NonEmpty::try_new(all_atts.into_iter()).unwrap(),
                    &Sequential,
                )
                .unwrap();
            let all_light = super_tree.prove_certificate(all_cert).unwrap();
            let roundtrip =
                LightCertificate::<ed25519::PublicKey, WotsCBlake3W16, Epoch2p8Root1>::decode_cfg(
                    all_light.encode(),
                    &lc.certificate_codec_config(),
                )
                .unwrap();
            assert_eq!(roundtrip, all_light);
            assert!(lc.verify_certificate(&mut rng, subject, &roundtrip, &Sequential));
        }
    }

    #[test]
    fn subtree_mismatch_fails_closed_and_from_roots_rejects_empty_prefix() {
        let seed = [0x5Au8; SEED_LEN];
        let label: Label = [0xA5u8; 16];

        // Prefix-built roots carry empty sentinels past active_roots: from_roots must reject them,
        // while from_roots_prefix with the matching active_roots succeeds.
        let prefix_tree =
            EpochTree::<WotsCBlake3W16, Epoch2p4Roots2>::build_prefix(seed, label, 1, &Sequential);
        let prefix_roots = prefix_tree.roots();
        assert!(
            EpochTree::<WotsCBlake3W16, Epoch2p4Roots2>::from_roots(seed, prefix_roots.clone())
                .is_none()
        );
        assert!(
            EpochTree::<WotsCBlake3W16, Epoch2p4Roots2>::from_roots_prefix(seed, prefix_roots, 1)
                .is_some()
        );

        // Corrupt subtree 1's root while keeping subtree 0 intact.
        let full = EpochTree::<WotsCBlake3W16, Epoch2p4Roots2>::build(seed, label);
        let mut corrupted_roots = full.roots();
        let mut bad_root_bytes = corrupted_roots.roots[1].as_ref().to_vec();
        bad_root_bytes[0] ^= 0xFF;
        corrupted_roots.roots[1] =
            PublicKey::decode(Copying(bad_root_bytes.as_slice())).expect("valid key length");

        let corrupted_tree =
            EpochTree::<WotsCBlake3W16, Epoch2p4Roots2>::from_roots(seed, corrupted_roots)
                .expect("subtree 0 still matches");
        let signer = SignerState::new(Participant::new(0), corrupted_tree);
        let digest = [0x11u8; 32];

        // Subtree 0 signs normally (8 slots for Epoch2p4Roots2).
        for expected_slot in 0..8u32 {
            let sig = signer.sign_digest(&digest).expect("subtree 0 signs");
            assert_eq!(sig.slot, expected_slot);
        }

        // Entering mismatched subtree 1 fails closed and exhausts next_slot on both std and no_std.
        assert!(signer.sign_digest(&digest).is_none());
        assert_eq!(signer.next_slot(), 16);
        assert!(signer.sign_digest(&digest).is_none());
        assert_eq!(signer.next_slot(), 16);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<EpochRoots<WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<EpochRegistration<ed25519::PublicKey, WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<VoteSignature<WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<Certificate<WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<EpochRoots<WotsCBlake3W256, Epoch2p4Roots2>> => 64,
            CodecConformance<EpochRegistration<ed25519::PublicKey, WotsCBlake3W256, Epoch2p4Roots2>> => 64,
            CodecConformance<VoteSignature<WotsCBlake3W256, Epoch2p4Roots2>> => 64,
            CodecConformance<Certificate<WotsCBlake3W256, Epoch2p4Roots2>> => 64,
            CodecConformance<EpochSuperRoot> => 64,
            CodecConformance<SignerProof<ed25519::PublicKey, Epoch2p4Roots2>> => 64,
            CodecConformance<CertificateProof<ed25519::PublicKey, Epoch2p4Roots2>> => 64,
            CodecConformance<LightCertificate<ed25519::PublicKey, WotsCBlake3W512, Epoch2p4Roots2>> => 64,
        }
    }
}
