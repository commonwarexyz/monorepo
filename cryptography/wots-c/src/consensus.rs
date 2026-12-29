//! WOTS+C consensus votes authenticated by Merkle roots registered for one epoch.
//!
//! A full tree divides `E::SLOTS` one-time keys among `E::NUM_ROOTS` subtrees. The validator
//! publishes a label and one root per subtree.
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
//! Each new vote signs the subject digest under `K(slot)` and carries the `E::SUBTREE_HEIGHT`
//! siblings on the path to `R_{slot / B}`. [Generic] spends slots in signing order.
//! [SlotSigner] lets a protocol assign slots to subjects before signing.
//!
//! The application selects the hash family. If several families share an identity key,
//! give each a distinct namespace for registrations and votes.
//!
//! # Recovery
//!
//! Use one durable partition per signing tree. Persist signed votes before releasing them.
//! Retransmit the original bytes on retry. Never reuse a tree across signing modes.
//!
//! With [Generic], retain the vote with the highest slot, even if a later view has finalized.
//! With [SlotSigner], retain each vote whose slot the protocol can still request. Recover
//! these slots before signing again.
//!
//! With `std`, the signer caches the active subtree and prepares leaves for the next one.
//! [SlotSigner] also keeps the last subtree it replaced for out-of-order votes. Without
//! `std`, the signer rebuilds the requested subtree for each signature.
//!
//! # Light Clients
//!
//! Full validators recover a one-time key from the signed subject and [VoteSignature], then check
//! its path against the signer's [EpochRoots]. Light clients keep an authenticated
//! [EpochCommitment]. A full node uses its [EpochSuperTree] to prove membership by adding a
//! [CertificateProof] to an ordinary [Certificate].
//!
//! [EpochSuperTree] arranges registered subtree roots in chunk-major order:
//!
//! ```text
//!   subject + signer identity + label + VoteSignature
//!                        |
//!                        v
//!                     K(slot)
//!                        |  SUBTREE_HEIGHT siblings from the vote
//!                        v
//!                     R_{i,r}  <- full validators compare with registered root r
//!                        |  bind chunk r, participant index i and signer metadata hash
//!                        v
//!                 chunk leaf (r, i)  (full V::Digest)
//!                        |  shared multiproof over signing participants in chunk r
//!                        v
//!                   chunk root r     (full V::Digest)
//!                        |  shared multiproof over active chunks in 0..NUM_ROOTS
//!                        v
//!                 chunk tree root    (full V::Digest)
//!                        |  bind chain parameters, tree dimensions and participant count
//!                        v
//!                 epoch super-root   (full V::Digest)
//! ```
//!
//! Every leaf and internal node in each per-chunk participant tree and in the upper chunk tree
//! uses the variant's full `V::Digest` (256 bits), addressed by `(chunk_idx, height, node_idx)`
//! inside each chunk tree and by `(height, node_idx)` in the upper chunk tree. Because honest
//! and Byzantine validators share internal nodes in both trees, keeping the full digest width
//! preserves 128-bit collision resistance everywhere above `R_{i,r}`. When signers vote in the
//! same chunk (or a small number of chunks), they share one chunk-tree opening instead of carrying
//! a separate `log2(NUM_ROOTS)` path per signer.
//!
//! Authenticate the next epoch's commitment in each certified boundary header. The
//! count bounds decoding before a proof arrives. Verification uses the same count
//! to compute quorum and reconstruct the super-root.
//!
//! ```text
//!   EpochCommitment = participant count (4 bytes) || root digest (32 bytes)
//!
//!   trusted (epoch e, commitment_e)
//!        |  verify the boundary header under epoch e
//!        v
//!   committed (epoch e+1, commitment_{e+1})
//!        |  repeat for each intervening boundary
//!        v
//!   latest trusted epoch -> verify a certified header in that epoch
//! ```

use crate::{
    TreeLayout,
    scheme::{
        Label, PreparedKey, PublicKey, SEED_LEN, Signature, Variant, private::HashSuite as _,
        recover_public_keys_batch_digests,
    },
    simd::MAX_N,
};
#[cfg(not(feature = "std"))]
use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec,
    vec::Vec,
};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read,
    ReadExt, Write,
    types::lazy::Lazy,
    varint::{MAX_U64_VARINT_SIZE, UInt},
};
use commonware_cryptography::{
    Digest, Hasher, PublicKey as IdentityPublicKey, Secret, Signer as IdentitySigner,
    certificate::{
        AssemblyError, Attestation, Attester, Namespace, Signers, Subject, Verification,
    },
};
use commonware_parallel::Strategy;
#[cfg(feature = "std")]
use commonware_utils::sync::Mutex;
use commonware_utils::{
    Faults, Participant,
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{BiMap, Quorum, Set},
};
#[cfg(not(feature = "std"))]
use core::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use core::{
    fmt::Debug,
    hash::Hash,
    marker::PhantomData,
    mem::size_of,
    num::{NonZeroU32, NonZeroUsize},
    ops::Range,
};
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec,
    vec::Vec,
};

/// Binds each subtree parent to its position and the epoch label.
const DOMAIN_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_NODE";

/// Separates signed root registrations from signed votes.
const DOMAIN_REGISTRATION: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_REGISTRATION";

/// Binds a subject to the signing identity and the epoch tree dimensions.
const DOMAIN_VOTE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_VOTE";

/// Marks a subtree with no signing keys in a partial tree.
const DOMAIN_EMPTY_ROOT: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_EMPTY_ROOT";

/// Binds a participant's index, identity public key and epoch label into a fixed-width digest.
const DOMAIN_LC_SIGNER_META: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_SIGNER_META";

/// Commits one participant's subtree root with its metadata inside a chunk tree.
const DOMAIN_LC_CHUNK_LEAF: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_CHUNK_LEAF";

/// Pads a chunk's participant tree without inventing signing identities.
const DOMAIN_LC_EMPTY_CHUNK_LEAF: &[u8] =
    b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_EMPTY_CHUNK_LEAF";

/// Combines siblings within one chunk's participant tree.
const DOMAIN_LC_CHUNK_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_CHUNK_NODE";

/// Combines siblings in the upper tree over chunk roots.
const DOMAIN_LC_SUPER_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_SUPER_NODE";

/// Commits the WOTS+C parameters and unpadded committee size with the upper chunk tree root.
const DOMAIN_LC_SUPER_ROOT: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_SUPER_ROOT";

/// Encodes the chain parameters and tree dimensions in little-endian order.
pub const fn parameters<V: Variant, E: EpochConfig>() -> [u8; 16] {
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

/// Binds the parameters, signer identity and subject to the vote. Prefixing the namespace length
/// separates it from the message even when either is empty.
fn vote_message_digest<P: IdentityPublicKey, V: Variant, E: EpochConfig>(
    namespace: &[u8],
    msg: &[u8],
    signer: &P,
) -> V::Digest {
    let params = const { parameters::<V, E>() };
    let mut prefix = [0u8; MAX_U64_VARINT_SIZE];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(namespace.len() as u64).write(&mut cursor);
        MAX_U64_VARINT_SIZE - cursor.len()
    };
    let signer_bytes = signer.encode();
    V::Hasher::hash(&[
        DOMAIN_VOTE,
        &params,
        signer_bytes.as_ref(),
        &prefix[..prefix_len],
        namespace,
        msg,
    ])
}

/// Limit temporary chain storage per worker while deriving leaves.
const KEYGEN_LEAF_CHUNK: usize = 512;

/// Leaves prepared in one step. A small batch lets keys share hash lanes and bounds the work that
/// one vote adds.
#[cfg(feature = "std")]
const NEXT_SUBTREE_STEP_BATCH: usize = 8;

/// Dimensions of a complete epoch tree. Both the slot count and the number of roots are powers of
/// two.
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

impl<const ROOTS: usize, const HEIGHT: usize> sealed::SealedEpoch for TreeLayout<ROOTS, HEIGHT> {}

impl<const ROOTS: usize, const HEIGHT: usize> EpochConfig for TreeLayout<ROOTS, HEIGHT> {
    const SLOTS: usize = Self::SLOTS;
    const NUM_ROOTS: usize = Self::SLOTS >> HEIGHT;
    const SUBTREE_HEIGHT: usize = HEIGHT;
    type Path<T: Clone + Debug + Eq + Hash + Send + Sync + 'static> = [T; HEIGHT];

    fn build_path<T>(f: impl FnMut(usize) -> T) -> Self::Path<T>
    where
        T: Clone + Debug + Eq + Hash + Send + Sync + 'static,
    {
        core::array::from_fn(f)
    }
}

#[inline(always)]
const fn slots_per_root<E: EpochConfig>() -> usize {
    E::SLOTS / E::NUM_ROOTS
}

#[inline]
fn hash_merkle_node<V: Variant>(
    label: &Label,
    root_idx: u32,
    height: u8,
    node_idx: u32,
    left: &[u8],
    right: &[u8],
) -> [u8; MAX_N] {
    V::Suite::hash_n(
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
    let raw = V::Suite::hash_n(&[DOMAIN_EMPTY_ROOT, label, &root_idx.to_le_bytes()], V::N);
    PublicKey::decode(Copying(&raw[..V::N])).expect("an empty root must have the public key width")
}

#[inline]
fn compute_merkle_root_from_path<V: Variant, E: EpochConfig>(
    label: &Label,
    slot: u32,
    leaf: &[u8],
    path: &[PublicKey<V>],
) -> Option<(usize, [u8; MAX_N])> {
    // Reject slots and paths outside the registered tree before deriving any indices.
    let slot_usize = slot as usize;
    if slot_usize >= E::SLOTS || path.len() != E::SUBTREE_HEIGHT {
        return None;
    }
    let per_root = slots_per_root::<E>();
    let root_idx = slot_usize / per_root;
    let mut idx = (slot_usize % per_root) as u32;

    // The low bit selects the sibling side. Each step shifts the index to its parent.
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

/// Packed subtree of `2 * B - 1` nodes, each `V::N` bytes. Here `B = SLOTS / NUM_ROOTS`.
///
/// ```text
///   leaves      first parents             root
///   0 .. B   |  B .. B + B/2  |  ...  |  2*B - 2
/// ```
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
        // The first level holds the one-time public keys in slot order.
        let n = V::N;
        let per_root = slots_per_root::<E>();
        debug_assert_eq!(leaves.len(), per_root * n);
        let total_nodes = 2 * per_root - 1;
        let mut nodes = vec![0u8; total_nodes * n];
        nodes[..per_root * n].copy_from_slice(&leaves);

        // Append each parent level directly after its children.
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

    /// Computes every leaf of subtree `root_idx` in bounded batches and folds the tree.
    fn build(seed: &[u8; SEED_LEN], label: Label, root_idx: usize) -> Self {
        // The subtree index selects a contiguous range of one-time keys.
        let n = V::N;
        let per_root = slots_per_root::<E>();
        let base_slot = (root_idx * per_root) as u64;
        let mut leaves = vec![0u8; per_root * n];
        let mut done = 0usize;

        // Derive leaves in bounded batches before retaining all levels for proofs.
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
        PublicKey::decode(Copying(&self.nodes[start..]))
            .expect("the final node must have the public key width")
    }

    fn merkle_path(&self, leaf_idx: usize) -> E::Path<PublicKey<V>> {
        let n = V::N;
        let mut idx = leaf_idx;
        let mut level_off = 0usize;
        let mut level_len = slots_per_root::<E>();

        // Read the sibling at each level, starting next to the selected leaf.
        E::build_path(|_| {
            let sib = idx ^ 1;
            let off = (level_off + sib) * n;
            let node = PublicKey::decode(Copying(&self.nodes[off..off + n]))
                .expect("a sibling must have the public key width");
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
    // Derive the leaves in slot order using a single level of storage.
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

    // Each pair can be overwritten once its parent has been computed.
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
    PublicKey::decode(Copying(&level[..n])).expect("the root must have the public key width")
}

/// Published per-validator epoch Merkle roots (`label` + `E::NUM_ROOTS` roots).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EpochRoots<V: Variant, E: EpochConfig> {
    /// Validator's per-epoch randomizer label.
    pub label: Label,
    /// `E::NUM_ROOTS` Merkle subtree roots.
    roots: Vec<PublicKey<V>>,

    /// Fixes the number of roots through the epoch configuration.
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

/// A validator's identity signature binds its [EpochRoots] to an epoch and WOTS+C parameters.
///
/// The same root bytes can be decoded under different hash families. The application
/// chooses the registration namespace that identifies the intended family.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct EpochRegistration<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    /// Epoch identifier.
    pub epoch_id: u64,
    /// Validator's published epoch roots.
    pub roots: EpochRoots<V, E>,
    /// Identity signature over the registration payload.
    pub signature: P::Signature,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EpochRegistration<P, V, E> {
    fn registration_payload(epoch_id: u64, roots: &EpochRoots<V, E>) -> Vec<u8> {
        // The signed epoch uses little-endian bytes. The wire encoding of the registration is
        // separate.
        let params = const { parameters::<V, E>() };
        let mut payload = Vec::with_capacity(
            DOMAIN_REGISTRATION.len() + params.len() + 8 + EpochRoots::<V, E>::SIZE,
        );
        payload.extend_from_slice(DOMAIN_REGISTRATION);
        payload.extend_from_slice(&params);
        payload.extend_from_slice(&epoch_id.to_le_bytes());
        roots.write(&mut payload);
        payload
    }

    /// Signs the parameters, epoch and roots under `namespace`.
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

    /// Checks the registration under `identity` and `namespace`.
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

/// One validator's secret seed and public commitments for an epoch. With `std` the tree also
/// retains the first subtree for the signer.
pub struct EpochTree<V: Variant, E: EpochConfig> {
    seed: Secret<[u8; SEED_LEN]>,
    label: Label,
    roots: Vec<PublicKey<V>>,
    active_roots: usize,
    verified_roots: bool,
    #[cfg(feature = "std")]
    initial_subtree: FlatSubtree<V, E>,
    _epoch: PhantomData<E>,
}

impl<V: Variant, E: EpochConfig> EpochTree<V, E> {
    /// Builds all `E::NUM_ROOTS` subtrees sequentially.
    pub fn build(seed: [u8; SEED_LEN], label: Label) -> Self {
        Self::build_parallel(seed, label, &commonware_parallel::Sequential)
    }

    /// Builds all subtrees with `strategy` scheduling the roots after the first.
    pub fn build_parallel(seed: [u8; SEED_LEN], label: Label, strategy: &impl Strategy) -> Self {
        Self::build_prefix(seed, label, E::NUM_ROOTS, strategy)
    }

    /// Builds `active_roots` subtrees and fills unused entries with distinct empty commitments. The
    /// registration keeps its full encoded size. Only the first
    /// `active_roots * (E::SLOTS / E::NUM_ROOTS)` slots can sign.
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

        let mut roots = Vec::with_capacity(E::NUM_ROOTS);
        let initial_subtree = if E::SUBTREE_HEIGHT == 0 {
            // Pure slot-major: batch keys in SIMD-wide chunks directly across active slots.
            let chunk_starts: Vec<(usize, usize)> = (0..active_roots)
                .step_by(KEYGEN_LEAF_CHUNK)
                .map(|start| (start, (active_roots - start).min(KEYGEN_LEAF_CHUNK)))
                .collect();
            let chunks = strategy.map_collect_vec(&chunk_starts, |&(start, count)| {
                PreparedKey::<V>::public_keys_batch(&seed, label, start as u64, count)
            });
            for chunk in chunks {
                roots.extend(chunk);
            }
            FlatSubtree::<V, E>::from_leaves(&label, 0, roots[0].as_ref().to_vec())
        } else {
            let initial_subtree = FlatSubtree::<V, E>::build(&seed, label, 0);
            roots.push(initial_subtree.root());
            if active_roots > 1 {
                let rest: Vec<usize> = (1..active_roots).collect();
                let tail_roots = strategy
                    .map_collect_vec(&rest, |&r| compute_subtree_root::<V, E>(&seed, label, r));
                roots.extend(tail_roots);
            }
            initial_subtree
        };

        // Inactive entries still commit to the label and their own position.
        for r in active_roots..E::NUM_ROOTS {
            roots.push(empty_subtree_root::<V>(&label, r as u32));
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

    /// Restores a full tree from its seed and registered roots. Returns `None` for an empty
    /// commitment or a mismatch in the first subtree. The signer checks each later subtree before
    /// using it.
    pub fn from_roots(seed: [u8; SEED_LEN], roots: EpochRoots<V, E>) -> Option<Self> {
        Self::from_roots_prefix(seed, roots, E::NUM_ROOTS)
    }

    /// Restores a tree with signing limited to the first `active_roots` subtrees. Returns `None` if
    /// the count falls outside `1..=E::NUM_ROOTS`, any active root is an empty commitment or the
    /// first subtree disagrees with its registration.
    pub fn from_roots_prefix(
        seed: [u8; SEED_LEN],
        roots: EpochRoots<V, E>,
        active_roots: usize,
    ) -> Option<Self> {
        // A shorter prefix may exclude published roots, but cannot activate an empty one.
        debug_assert_eq!(roots.roots.len(), E::NUM_ROOTS);
        if active_roots == 0 || active_roots > E::NUM_ROOTS {
            return None;
        }
        if (0..active_roots)
            .any(|r| roots.roots[r] == empty_subtree_root::<V>(&roots.label, r as u32))
        {
            return None;
        }

        // Check the seed against the first root before handing the tree to a signer.
        let initial_subtree = FlatSubtree::<V, E>::build(&seed, roots.label, 0);
        if initial_subtree.root() != roots.roots[0] {
            return None;
        }
        Some(Self {
            seed: Secret::new(seed),
            label: roots.label,
            roots: roots.roots,
            active_roots,
            verified_roots: E::SUBTREE_HEIGHT > 0 || active_roots <= 1,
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

/// A vote signature encodes as `slot || signature || path` without padding. For W512 and
/// `TreeLayout<16384, 9>` the fields occupy 4, 240 and 144 bytes respectively.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct VoteSignature<V: Variant, E: EpochConfig> {
    /// One-time key slot in `0..E::SLOTS`.
    pub slot: u32,
    /// One-time WOTS+C signature under `K(slot)`.
    pub signature: Signature<V>,
    /// Inline Merkle authentication path of length `E::SUBTREE_HEIGHT`.
    pub path: E::Path<PublicKey<V>>,

    /// Binds the path to its epoch tree dimensions.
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
        // An out-of-range slot cannot name a registered one-time key.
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

/// A signer bitmap followed by one [VoteSignature] per set bit.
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
        // The bitmap determines how many signatures must follow.
        let signers = Signers::read_cfg(buf, max_participants)?;
        let count = signers.count();
        if count == 0 {
            return Err(CodecError::Invalid(
                "wots_c::consensus::Certificate",
                "empty signers",
            ));
        }

        // Check that all fixed-size signatures fit before allocating their vector.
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
            .expect("consecutive indices must form a valid signer set");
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

/// Signing position and cached subtree data shared by every clone of a signer.
#[cfg(feature = "std")]
struct SlidingState<V: Variant, E: EpochConfig> {
    /// First unspent slot. Recovery may move it beyond the cached subtree.
    next_slot: u64,
    /// Complete subtree whose successor is being prepared.
    current: FlatSubtree<V, E>,
    /// A delayed vote can still need the subtree that `current` replaced.
    previous: Option<FlatSubtree<V, E>>,
    /// Index of the subtree immediately after `current`.
    next_root_idx: usize,
    /// Space for the next subtree's leaves, empty past the last active root.
    next_leaves: Vec<u8>,
    /// Number of initialized leaves at the start of `next_leaves`.
    next_built: usize,
}

#[cfg(feature = "std")]
impl<V: Variant, E: EpochConfig> SlidingState<V, E> {
    fn new(initial: FlatSubtree<V, E>, active_roots: usize) -> Self {
        let per_root = slots_per_root::<E>();
        let next_leaves = if E::SUBTREE_HEIGHT > 0 && active_roots > 1 {
            vec![0u8; per_root * V::N]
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
        roots: &[PublicKey<V>],
        active_roots: usize,
        target_root: usize,
        assigned: bool,
    ) -> Option<&FlatSubtree<V, E>> {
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

        // Finish a partially prepared subtree or build the requested one from scratch.
        let per_root = slots_per_root::<E>();
        let n = V::N;

        let new_subtree = if target_root == self.next_root_idx && !self.next_leaves.is_empty() {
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

        // Never sign from a rebuilt subtree that disagrees with its registered root.
        if new_subtree.root() != roots[target_root] {
            return None;
        }

        // Counter signers only move forward and can drop the old subtree immediately.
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

    /// Builds up to `max_leaves` more leaves for the next subtree and returns the number built.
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

        // Fill a consecutive run after the leaves already prepared.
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
    verified_roots: bool,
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

    /// Reserve the next counter slot for `None`. For `Some(slot)`, the caller must
    /// already have marked that slot spent.
    fn sign_digest(
        &self,
        requested: Option<u32>,
        digest: &V::Digest,
    ) -> Option<VoteSignature<V, E>> {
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
                // Pure slot-major layout carries no lower sibling hashes.
                E::build_path(|_| unreachable!("SUBTREE_HEIGHT is zero"))
            } else {
                let root_idx = slot as usize / per_root;
                let leaf_idx = slot as usize % per_root;

                // A failed root check disables further signing with this tree.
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

                // Prepare the next subtree in batches as signing advances.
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
                E::build_path(|_| unreachable!("SUBTREE_HEIGHT is zero"))
            } else {
                // Rebuild and check the reserved slot's subtree before signing.
                let root_idx = slot as usize / per_root;
                let leaf_idx = slot as usize % per_root;
                let subtree = self
                    .seed
                    .expose(|s| FlatSubtree::<V, E>::build(s, self.label, root_idx));
                if subtree.root() != self.roots[root_idx] {
                    self.next_slot.store(self.max_slots, AtomicOrdering::SeqCst);
                    return None;
                }
                subtree.merkle_path(leaf_idx)
            };
            (slot, path)
        };

        // The slot and its path are private to this attempt.
        let signature = self.seed.expose(|s| {
            PreparedKey::<V>::sign_stateless_digest(s, self.label, u64::from(slot), digest)
        });
        if E::SUBTREE_HEIGHT == 0 && !self.verified_roots {
            // Verify restored height-zero roots lazily outside the lock and fail closed on mismatch.
            if signature.recover_public_key_digest(self.label, u64::from(slot), digest)
                != Some(self.roots[slot as usize].clone())
            {
                self.disable();
                return None;
            }
        }
        Some(VoteSignature {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        })
    }

    fn recover_slot(&self, slot: u64) {
        // Replay can encounter the same vote twice or visit a lower slot later.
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

/// Signs once per protocol-assigned slot, in any order. Share one signer per tree.
/// Recover every slot that the protocol can still request before resuming signing.
#[derive(Debug)]
pub struct SlotSigner<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> {
    identity: P,
    signer: SignerState<V, E>,
    namespace: N,
    spent: BitMap,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> SlotSigner<P, V, E, N> {
    /// Opens a full tree at its registered participant index.
    pub fn new(
        namespace: &[u8],
        participants: &BiMap<P, EpochRoots<V, E>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        if tree.max_slots() != E::SLOTS {
            return None;
        }
        let identity = participants.get_key(&tree.roots())?.clone();
        let index = participants.position(&identity)?;
        Some(Self {
            identity,
            signer: SignerState::new(Participant::from_usize(index), tree),
            namespace: N::derive(namespace),
            spent: BitMap::zeroes(E::SLOTS as u64),
        })
    }

    /// Index of the registered signing tree.
    pub const fn index(&self) -> Participant {
        self.signer.index
    }

    /// Marks a slot as spent. Returns false for an invalid or already spent slot.
    pub fn mark_spent(&mut self, slot: u32) -> bool {
        let index = u64::from(slot);
        if slot as usize >= E::SLOTS || self.spent.get(index) {
            return false;
        }
        self.spent.set(index, true);
        true
    }

    /// Signs only with an unused slot. Persist the returned vote before releasing it.
    pub fn sign(
        &mut self,
        slot: u32,
        subject: impl Subject<Namespace = N>,
    ) -> Option<VoteSignature<V, E>> {
        if !self.mark_spent(slot) {
            return None;
        }
        let digest = vote_message_digest::<P, V, E>(
            subject.namespace(&self.namespace),
            &subject.message(),
            &self.identity,
        );
        self.signer.sign_digest(Some(slot), &digest)
    }
}

/// A WOTS+C committee with identity keys `P`, variant `V`, epoch tree `E` and subject namespace
/// `N`.
#[derive(Clone, Debug)]
pub struct Generic<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> {
    participants: Arc<BiMap<P, EpochRoots<V, E>>>,
    signer: Option<Arc<SignerState<V, E>>>,
    namespace: N,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> Generic<P, V, E, N> {
    /// Creates a signer for the participant whose label and full root list match `tree`.
    pub fn signer(
        namespace: &[u8],
        participants: BiMap<P, EpochRoots<V, E>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        // The entire registration identifies the signer. Two validators can share one subtree root.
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

    /// Returns the signer's slot counter, including after exhaustion, or `None` for a verifier.
    pub fn next_slot(&self) -> Option<u64> {
        self.signer.as_ref().map(|s| s.next_slot())
    }

    /// Builds up to `max_leaves` leaves of the next subtree and returns the number built. A
    /// background task can call this to reduce work during signing. A verifier or a build without
    /// `std` returns zero.
    pub fn prepare_next_subtree(&self, max_leaves: usize) -> usize {
        self.signer
            .as_ref()
            .map_or(0, |s| s.prepare_next_subtree(max_leaves))
    }

    /// Advances the signer past `slot` if it has not already passed it.
    pub fn recover_slot(&self, slot: u64) {
        if let Some(signer) = &self.signer {
            signer.recover_slot(slot);
        }
    }

    /// Returns the signed slot and advances the counter if needed. Replaying an earlier
    /// slot leaves the counter unchanged. A verifier returns `None`.
    ///
    /// # Panics
    ///
    /// A signer panics if its local signature cannot be decoded.
    pub fn apply_signature(&self, signature: &Lazy<VoteSignature<V, E>>) -> Option<u64> {
        let signer = self.signer.as_ref()?;
        let vote = signature
            .get()
            .expect("the journaled signature must decode");
        let slot = u64::from(vote.slot);
        signer.recover_slot(slot);
        Some(slot)
    }

    /// Spends the next slot to sign `subject`. Retransmit the returned attestation on retry. A
    /// verifier, an exhausted signer or a signer that detects a root mismatch returns `None`.
    ///
    /// Without `std`, signing rebuilds the active subtree to obtain the authentication path.
    pub fn sign<S>(&self, subject: impl Subject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: commonware_cryptography::certificate::StatefulSigner<Signature = VoteSignature<V, E>>,
    {
        // Include the registered identity even if another validator copied this subtree.
        let signer = self.signer.as_ref()?;
        let signer_pk = self.participants.get(signer.index.into())?;
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let msg_digest = vote_message_digest::<P, V, E>(ns, &msg, signer_pk);
        let vote = signer.sign_digest(None, &msg_digest)?;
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
        S: Attester<Signature = VoteSignature<V, E>>,
    {
        // Resolve the claimed signer before recovering its one-time key.
        let idx: usize = attestation.signer.into();
        let (Some(signer_pk), Some(roots)) =
            (self.participants.get(idx), self.participants.value(idx))
        else {
            return false;
        };
        let Some(vote) = attestation.signature.get() else {
            return false;
        };

        // The recovered key must lead to the root at the signed slot.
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

    /// Checks attestations in batches and reports valid votes and invalid signers.
    pub fn verify_attestations<S, R, I>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<S>
    where
        S: Attester<Signature = VoteSignature<V, E>>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
    {
        let items: Vec<Attestation<S>> = attestations.into_iter().collect();
        if items.is_empty() {
            return Verification::new(Vec::new(), Vec::new());
        }

        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();

        // Remember the original positions of votes that can enter the batch.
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

        // Scatter verdicts back into input order. Skipped entries remain invalid.
        let batch_ok = map_vote_batches::<V, _, _>(&batch_inputs, verify_votes_chunk, strategy);
        let mut ok_flags = vec![false; items.len()];
        for (item_idx, ok) in batch_indices.into_iter().zip(batch_ok) {
            ok_flags[item_idx] = ok;
        }

        // Preserve valid attestations and report each invalid signer once.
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
        S: Attester<Signature = VoteSignature<V, E>>,
        F: Faults,
        I: Iterator<Item = Attestation<S>>,
    {
        // Count each registered signer once and reject malformed signatures before assembly.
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

        // The bitmap enumerates signers in index order, so the signatures must follow that order.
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

    /// Verifies pending votes and combines them with the verified votes to form a certificate.
    pub fn optimistic_assemble<'a, S, F, R, I, J>(
        &self,
        rng: &mut R,
        subject: impl Subject<Namespace = N>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Certificate<V, E>, Verification<S>>
    where
        S: Attester<Signature = VoteSignature<V, E>>,
        F: Faults,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
        J: IntoIterator<Item = &'a Attestation<S>>,
    {
        // Return the individual verification results on any failure.
        let result = self.verify_attestations(rng, subject, pending, strategy);
        if !result.invalid.is_empty() {
            return Err(result);
        }

        // Only a fully valid batch can contribute to this assembly attempt.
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

    /// Verifies a quorum of distinct registered signers and their vote signatures.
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
        map_vote_batches::<V, _, _>(&batch_inputs, verify_votes_chunk, strategy)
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
        let valid = map_vote_batches::<V, _, _>(&items, verify_votes_chunk, strategy);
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
        // Check the roster size, quorum and signature count before pairing votes with signers.
        if certificate.signers.len() != self.participants.len() {
            return false;
        }
        let quorum = self.participants.quorum::<F>() as usize;
        let count = certificate.signers.count();
        if count < quorum || certificate.signatures.len() != count {
            return false;
        }

        // The bitmap fixes the identity and registered roots for each signature.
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

    /// Votes can share a batch of WOTS+C chain evaluations.
    pub const fn is_batchable() -> bool {
        true
    }

    /// Each vote binds the signer's identity to the signed subject.
    pub const fn is_attributable() -> bool {
        true
    }

    /// Upper bound on the encoded size of a certificate for at most `participants` validators.
    pub fn max_certificate_size(participants: u32) -> usize {
        commonware_utils::bitmap::BitMap::<1>::max_encode_size(u64::from(participants))
            .saturating_add((participants as usize).saturating_mul(VoteSignature::<V, E>::SIZE))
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

/// Keeps votes in input order so each certificate's range still selects its own results.
fn map_vote_batches<V: Variant, T: Sync, R: Clone + Send>(
    items: &[T],
    process: impl Fn(&[T]) -> Vec<R> + Sync,
    strategy: &impl Strategy,
) -> Vec<R> {
    // Every valid signature accounts for `TARGET_SUM` steps. Give the strategy the remaining chain
    // work per vote.
    let remaining = V::L * (V::W - 1) - V::TARGET_SUM as usize;
    strategy.run_batches(items.len(), NonZeroUsize::MIN, remaining, |batches| {
        if batches.is_whole() {
            return process(items);
        }
        batches
            .map_collect_vec(|ranges| ranges, |range| process(&items[range]))
            .concat()
    })
}

type VoteCheckItem<'a, V, E> = (
    &'a EpochRoots<V, E>,
    <V as Variant>::Digest,
    &'a VoteSignature<V, E>,
);

/// Runs WOTS+C public-key recovery and Merkle path checks for one chunk of votes.
fn verify_votes_chunk<V: Variant, E: EpochConfig>(chunk: &[VoteCheckItem<'_, V, E>]) -> Vec<bool> {
    // Recover the one-time keys together, keeping a verdict position for every vote.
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

    // Each signer supplies its own slot and authentication path.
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

#[inline(always)]
const fn chunks_tree_depth<E: EpochConfig>() -> usize {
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

/// Upper bound on deduplicated multiproof siblings for `queried` distinct leaves in a complete
/// binary tree over `leaves` elements (padded to the next power of two).
fn single_tree_max_hashes(leaves: u128, queried: u128) -> u128 {
    if leaves <= 1 || queried == 0 {
        return 0;
    }

    // Each queried leaf contributes at most one sibling per level, each proof node covers at
    // least one distinct non-queried leaf, and each leaf pair contributes at most one sibling.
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
fn max_proof_hashes_u128(max_participants: u128, signers: u128, num_roots: u128) -> u128 {
    let s = signers.min(max_participants);
    if max_participants == 0 || s == 0 {
        return 0;
    }

    // For a fixed active-chunk count k, concavity of single_tree_max_hashes implies the sum of
    // per-chunk participant multiproofs is maximized by the most balanced split of s into k parts.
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

    // Both terms are non-decreasing for k <= num_roots / 2. Beyond num_roots / 2, chunk_hashes
    // decreases at slope -1 while val_hashes stays non-decreasing at slope >= +1 until q drops
    // below floor(padded / (2 * depth)), after which val_hashes is constant at s * depth.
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

/// Upper bound on total multiproof siblings in a [CertificateProof] for `signers` validators in a
/// committee of at most `max_participants`.
fn max_proof_hashes<E: EpochConfig>(max_participants: usize, signers: usize) -> usize {
    let best = max_proof_hashes_u128(
        max_participants as u128,
        signers as u128,
        E::NUM_ROOTS as u128,
    );
    usize::try_from(best.min(u128::from(u32::MAX))).unwrap_or(usize::MAX)
}

/// Upper bound on total multiproof siblings in a [CertificateProof] over any valid signer count
/// in `1..=participants`.
fn max_proof_hashes_for_committee<E: EpochConfig>(participants: u32) -> usize {
    let n = u128::from(participants);
    let r = E::NUM_ROOTS as u128;
    if n == 0 {
        return 0;
    }

    // Swapping max over s and k: for each k, either k chunks can each hit the padded / 2 plateau
    // (giving k * (padded / 2), non-decreasing alongside chunk_hashes up to k_bound), or the
    // average signer count per chunk is below the plateau and s = n maximizes the sum.
    let mut best = max_proof_hashes_u128(n, n, r);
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

#[inline]
fn hash_signer_meta<P: IdentityPublicKey, V: Variant>(
    participant_idx: u32,
    identity: &P,
    label: &Label,
) -> V::Digest {
    // Length-prefix the identity separately from its participant index and epoch label.
    let id_bytes = identity.encode();
    let mut prefix = [0u8; MAX_U64_VARINT_SIZE];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(id_bytes.len() as u64).write(&mut cursor);
        MAX_U64_VARINT_SIZE - cursor.len()
    };
    V::Hasher::hash(&[
        DOMAIN_LC_SIGNER_META,
        &participant_idx.to_le_bytes(),
        &prefix[..prefix_len],
        id_bytes.as_ref(),
        label,
    ])
}

#[inline]
fn hash_chunk_leaf<V: Variant>(
    chunk_idx: u32,
    participant_idx: u32,
    signer_meta: &V::Digest,
    subtree_root: &[u8],
) -> V::Digest {
    V::Hasher::hash(&[
        DOMAIN_LC_CHUNK_LEAF,
        &chunk_idx.to_le_bytes(),
        &participant_idx.to_le_bytes(),
        signer_meta,
        &subtree_root[..V::N],
    ])
}

#[inline]
fn hash_empty_chunk_leaf<V: Variant>(chunk_idx: u32, leaf_idx: u32) -> V::Digest {
    V::Hasher::hash(&[
        DOMAIN_LC_EMPTY_CHUNK_LEAF,
        &chunk_idx.to_le_bytes(),
        &leaf_idx.to_le_bytes(),
    ])
}

#[inline]
fn hash_chunk_node<H: Hasher>(
    chunk_idx: u32,
    height: u8,
    node_idx: u32,
    left: &H::Digest,
    right: &H::Digest,
) -> H::Digest {
    H::hash(&[
        DOMAIN_LC_CHUNK_NODE,
        &chunk_idx.to_le_bytes(),
        &[height],
        &node_idx.to_le_bytes(),
        left,
        right,
    ])
}

#[inline]
fn hash_super_node<H: Hasher>(
    height: u8,
    node_idx: u32,
    left: &H::Digest,
    right: &H::Digest,
) -> H::Digest {
    H::hash(&[
        DOMAIN_LC_SUPER_NODE,
        &[height],
        &node_idx.to_le_bytes(),
        left,
        right,
    ])
}

#[inline]
fn hash_super_root<V: Variant, E: EpochConfig>(
    participants: NonZeroU32,
    chunks_tree_root: &V::Digest,
) -> V::Digest {
    let params = const { parameters::<V, E>() };
    V::Hasher::hash(&[
        DOMAIN_LC_SUPER_ROOT,
        &params,
        &participants.get().to_le_bytes(),
        chunks_tree_root,
    ])
}

/// Builds a binary Merkle tree over `m` power-of-two leaves using `hash_node` for each parent.
/// A single leaf is its own root.
///
/// ```text
///   index     0       1 .. m      m .. 2*m
///            unused   parents      leaves
///   root = nodes[1]
/// ```
fn build_binary_tree<D: Digest>(
    leaves: &[D],
    mut hash_node: impl FnMut(u8, u32, &D, &D) -> D,
) -> Vec<D> {
    let m = leaves.len();
    debug_assert!(m.is_power_of_two());
    let mut nodes = vec![D::EMPTY; 2 * m];
    nodes[m..].copy_from_slice(leaves);
    let depth = m.trailing_zeros() as usize;

    // A node at index k has children 2*k and 2*k + 1, so each level can be built in place.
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

#[inline]
fn max_items_size_saturating(count: usize, item_size: usize) -> usize {
    UInt(count as u64)
        .encode_size()
        .saturating_add(count.saturating_mul(item_size))
}

/// Evaluates a single subtree root inside chunk `chunk_idx` without heap allocation.
///
/// Recursion depth is bounded by `validator_tree_depth(u32::MAX) == 32`.
fn chunk_subtree_root<V: Variant>(
    chunk_idx: u32,
    height: u8,
    node_idx: u32,
    signer_metas: &[V::Digest],
    chunk_roots: &[u8],
) -> V::Digest {
    if height == 0 {
        let i = node_idx as usize;
        if i < signer_metas.len() {
            let off = i * V::N;
            hash_chunk_leaf::<V>(
                chunk_idx,
                node_idx,
                &signer_metas[i],
                &chunk_roots[off..off + V::N],
            )
        } else {
            hash_empty_chunk_leaf::<V>(chunk_idx, node_idx)
        }
    } else {
        let left = chunk_subtree_root::<V>(
            chunk_idx,
            height - 1,
            node_idx * 2,
            signer_metas,
            chunk_roots,
        );
        let right = chunk_subtree_root::<V>(
            chunk_idx,
            height - 1,
            node_idx * 2 + 1,
            signer_metas,
            chunk_roots,
        );
        hash_chunk_node::<V::Hasher>(chunk_idx, height, node_idx, &left, &right)
    }
}

/// Emits canonical multiproof siblings for `indices` inside chunk `chunk_idx`, evaluating only
/// the missing sibling subtrees instead of hashing selected signer branches.
fn prove_chunk_multiproof_into<V: Variant>(
    chunk_idx: u32,
    depth: usize,
    indices: &[u32],
    signer_metas: &[V::Digest],
    chunk_roots: &[u8],
    proof: &mut Vec<V::Digest>,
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
                proof.push(chunk_subtree_root::<V>(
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
fn prove_multiproof_into<D: Digest>(tree: &[D], indices: &[u32], proof: &mut Vec<D>) {
    let m = tree.len() / 2;
    let depth = m.trailing_zeros() as usize;
    let mut cur: Vec<u32> = indices.to_vec();
    let mut next = Vec::with_capacity(cur.len());

    // Visit siblings from left to right at each level so the verifier can consume the proof in the
    // same order.
    for h in 0..depth {
        let level_start = m >> h;
        next.clear();
        let mut i = 0;
        while i < cur.len() {
            let idx = cur[i];

            // Two known siblings need no proof hash. Otherwise supply the missing sibling.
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
fn verify_multiproof_from<'a, D: Digest>(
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

    // Combine adjacent siblings before taking any missing hash from the proof.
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

    // All indices must converge on the single root index 0.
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
    /// Commitment to the committee, its size and the WOTS+C parameters.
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

/// Identifies one signing validator and its epoch label inside a [CertificateProof].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct SignerProof<P: IdentityPublicKey> {
    /// Signer's identity public key.
    pub identity: P,
    /// Per-epoch WOTS+C domain-separation label.
    pub label: Label,
}

impl<P: IdentityPublicKey> Write for SignerProof<P> {
    fn write(&self, buf: &mut impl BufMut) {
        self.identity.write(buf);
        buf.put_slice(&self.label);
    }
}

impl<P: IdentityPublicKey> Read for SignerProof<P> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            identity: P::read(buf)?,
            label: Label::read(buf)?,
        })
    }
}

impl<P: IdentityPublicKey> FixedSize for SignerProof<P> {
    const SIZE: usize = P::SIZE + crate::LABEL_LEN;
}

/// Identifies the signing validators and carries the shared chunk-major Merkle multiproofs for a
/// [Certificate]. Every node in the upper chunk-major trees uses the variant's full digest,
/// independent of the payload digest.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CertificateProof<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    /// Per-signer identities and labels in ascending participant order matching
    /// `certificate.signers`.
    pub signers: Vec<SignerProof<P>>,
    /// Concatenated participant multiproofs for each active chunk in ascending chunk order,
    /// followed by the upper chunk-tree multiproof.
    pub proof: Vec<V::Digest>,
    /// Fixes the epoch layout (`E::NUM_ROOTS`) used to bound decoding.
    _epoch: PhantomData<E>,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Write for CertificateProof<P, V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.signers.write(buf);
        self.proof.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EncodeSize for CertificateProof<P, V, E> {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.proof.encode_size()
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> CertificateProof<P, V, E> {
    /// Constructs a [CertificateProof] from ordered signer metadata and canonical multiproof
    /// siblings.
    pub const fn new(signers: Vec<SignerProof<P>>, proof: Vec<V::Digest>) -> Self {
        Self {
            signers,
            proof,
            _epoch: PhantomData,
        }
    }

    fn read_cfg_inner(
        buf: &mut impl Buf,
        max_participants: usize,
        expected_signers: Option<usize>,
    ) -> Result<Self, CodecError> {
        // A bundled certificate fixes the number of openings before the decoder allocates them.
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

        // Bound the shared siblings by committee size, signer count and chunk count.
        let max_hashes = max_proof_hashes::<E>(max_participants, signers.len());
        let proof_len = usize::read_cfg(buf, &RangeCfg::from(0..=max_hashes))?;
        let proof = commonware_codec::util::read_fixed_vec(buf, proof_len, &())?;
        Ok(Self::new(signers, proof))
    }

    #[cfg(feature = "arbitrary")]
    fn arbitrary_with_signers<'a>(
        u: &mut arbitrary::Unstructured<'a>,
        count: usize,
    ) -> arbitrary::Result<Self>
    where
        P: arbitrary::Arbitrary<'a>,
        V::Digest: arbitrary::Arbitrary<'a>,
    {
        let signers = (0..count)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        let len = u.int_in_range(0..=max_proof_hashes::<E>(8, count))?;
        let proof = (0..len)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        Ok(Self::new(signers, proof))
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Read for CertificateProof<P, V, E> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        Self::read_cfg_inner(buf, *max_participants, None)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, V: Variant, E: EpochConfig> arbitrary::Arbitrary<'a>
    for CertificateProof<P, V, E>
where
    P: arbitrary::Arbitrary<'a>,
    V::Digest: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let count = u.int_in_range(1usize..=8usize)?;
        Self::arbitrary_with_signers(u, count)
    }
}

/// Consensus [Certificate] bundled with its upper [CertificateProof] for light-client
/// verification against an [EpochCommitment].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct LightCertificate<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    /// Unmodified consensus certificate.
    pub certificate: Certificate<V, E>,
    /// Upper Merkle proof opening each signer's recovered subtree root to the epoch super-root.
    pub proof: CertificateProof<P, V, E>,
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
        let proof = CertificateProof::<P, V, E>::read_cfg_inner(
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
    V::Digest: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let certificate = Certificate::<V, E>::arbitrary(u)?;
        let proof = CertificateProof::arbitrary_with_signers(u, certificate.signatures.len())?;
        Ok(Self { certificate, proof })
    }
}

/// A full node's chunk-major commitment to the committee. Retains the upper chunk tree,
/// precomputed signer metadata digests and packed transposed subtree roots so active chunk trees
/// can be rebuilt on demand during proof generation without keeping all chunk trees in memory.
#[derive(Clone, Debug)]
pub struct EpochSuperTree<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    commitment: EpochCommitment<V::Digest>,
    identities: Vec<P>,
    labels: Vec<Label>,
    signer_metas: Vec<V::Digest>,
    chunk_roots_raw: Vec<u8>,
    chunks_tree: Vec<V::Digest>,
    _phantom: PhantomData<E>,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EpochSuperTree<P, V, E> {
    /// Builds a chunk-major commitment to the ordered committee. Returns `None` if the committee
    /// is empty, its size exceeds `u32::MAX` or a padded tree or packed root buffer overflows
    /// `usize`.
    pub fn build(
        participants: &BiMap<P, EpochRoots<V, E>>,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        // Each padded chunk tree, the upper chunk tree and the transposed raw roots must fit.
        let n = participants.len();
        let count = NonZeroU32::new(n.try_into().ok()?)?;
        let padded = n.checked_next_power_of_two()?;
        let val_depth = validator_tree_depth(count.get());
        let digest_bytes = size_of::<V::Digest>();
        if n.checked_mul(digest_bytes)
            .is_none_or(|bytes| bytes > isize::MAX as usize)
        {
            return None;
        }
        if E::NUM_ROOTS
            .checked_mul(2)
            .and_then(|nodes| nodes.checked_mul(digest_bytes))
            .is_none_or(|bytes| bytes > isize::MAX as usize)
        {
            return None;
        }
        if E::NUM_ROOTS == 1
            && padded
                .checked_mul(2)
                .and_then(|nodes| nodes.checked_mul(digest_bytes))
                .is_none_or(|bytes| bytes > isize::MAX as usize)
        {
            return None;
        }
        let stride = n.checked_mul(V::N)?;
        let total_raw = E::NUM_ROOTS.checked_mul(stride)?;
        if total_raw > isize::MAX as usize {
            return None;
        }

        let entries: Vec<(u32, &P, &EpochRoots<V, E>)> = participants
            .keys()
            .iter()
            .zip(participants.values())
            .enumerate()
            .map(|(i, (id, roots))| (i as u32, id, roots))
            .collect();

        // Precompute each participant's metadata digest once across all chunks.
        let signer_metas = strategy.map_collect_vec(&entries, |&(idx, id, roots)| {
            hash_signer_meta::<P, V>(idx, id, &roots.label)
        });

        // Pack registered subtree roots in chunk-major order (chunk r at r * stride..(r + 1) * stride)
        // for cache-local chunk hashing during build and on-the-fly proving.
        let mut chunk_roots_raw = vec![0u8; total_raw];
        for (i, (_, _, roots)) in entries.iter().enumerate() {
            for (r, root) in roots.roots().iter().enumerate() {
                let off = r * stride + i * V::N;
                chunk_roots_raw[off..off + V::N].copy_from_slice(root.as_ref());
            }
        }

        // Compute only each chunk's root digest and discard the temporary participant tree.
        let chunk_roots: Vec<V::Digest> = if E::NUM_ROOTS == 1 {
            let mut leaves = strategy.map_collect_vec(&entries, |&(idx, _, roots)| {
                hash_chunk_leaf::<V>(
                    0,
                    idx,
                    &signer_metas[idx as usize],
                    roots.roots()[0].as_ref(),
                )
            });
            leaves.reserve(padded - n);
            for pad_idx in n..padded {
                leaves.push(hash_empty_chunk_leaf::<V>(0, pad_idx as u32));
            }
            vec![
                build_binary_tree(&leaves, |h, node_idx, left, right| {
                    hash_chunk_node::<V::Hasher>(0, h, node_idx, left, right)
                })[1],
            ]
        } else {
            let chunk_indices: Vec<usize> = (0..E::NUM_ROOTS).collect();
            strategy.map_collect_vec(&chunk_indices, |&r| {
                let start = r * stride;
                let chunk_slice = &chunk_roots_raw[start..start + stride];
                chunk_subtree_root::<V>(r as u32, val_depth as u8, 0, &signer_metas, chunk_slice)
            })
        };

        // Fold the chunk roots into the upper chunk tree and retain metadata in participant order.
        let chunks_tree = build_binary_tree(&chunk_roots, hash_super_node::<V::Hasher>);

        let mut identities = Vec::with_capacity(n);
        let mut labels = Vec::with_capacity(n);
        for (_, id, roots) in entries {
            identities.push(id.clone());
            labels.push(roots.label);
        }

        Some(Self {
            commitment: EpochCommitment {
                participants: count,
                root: hash_super_root::<V, E>(count, &chunks_tree[1]),
            },
            identities,
            labels,
            signer_metas,
            chunk_roots_raw,
            chunks_tree,
            _phantom: PhantomData,
        })
    }

    /// Returns the commitment to authenticate at the epoch boundary.
    pub const fn commitment(&self) -> EpochCommitment<V::Digest> {
        self.commitment
    }

    /// Constructs a [CertificateProof] for a [Certificate] without verifying signatures or quorum.
    ///
    /// Returns `None` for the wrong committee size, an empty signer set, a mismatched signature
    /// count or an out-of-range slot.
    pub fn prove(&self, certificate: &Certificate<V, E>) -> Option<CertificateProof<P, V, E>> {
        // Require one vote per set bit in a bitmap for this committee.
        if certificate.signers.len() != self.commitment.participants.get() as usize {
            return None;
        }
        let count = certificate.signers.count();
        if count == 0 || certificate.signatures.len() != count {
            return None;
        }

        // Group signing participants by chunk while preserving ascending participant order.
        let per_root = slots_per_root::<E>();
        let mut signers = Vec::with_capacity(count);
        let mut by_chunk: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
        for (signer, vote) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
        {
            if (vote.slot as usize) >= E::SLOTS {
                return None;
            }
            let idx = usize::from(signer);
            let chunk_idx = (vote.slot as usize) / per_root;
            by_chunk.entry(chunk_idx).or_default().push(signer.get());
            signers.push(SignerProof {
                identity: self.identities[idx].clone(),
                label: self.labels[idx],
            });
        }

        // Evaluate only missing sibling subtrees in each active chunk in ascending chunk order,
        // then open the active chunk roots to the epoch root.
        let n = self.signer_metas.len();
        let val_depth = validator_tree_depth(self.commitment.participants.get());
        let stride = n * V::N;
        let mut proof = Vec::new();
        let mut active_chunks = Vec::with_capacity(by_chunk.len());
        for (chunk_idx, chunk_signers) in by_chunk {
            let start = chunk_idx * stride;
            prove_chunk_multiproof_into::<V>(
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

        Some(CertificateProof::new(signers, proof))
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

/// Verifies light certificates against a trusted [EpochCommitment] and protocol namespace.
/// Only temporary verification buffers grow with the signer count.
#[derive(Clone, Debug)]
pub struct LightClientVerifier<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> {
    namespace: N,
    commitment: EpochCommitment<V::Digest>,
    _phantom: PhantomData<(P, V, E)>,
}

type LightVoteCheckItem<'a, P, V, E> = (
    u32,
    &'a SignerProof<P>,
    <V as Variant>::Digest,
    &'a VoteSignature<V, E>,
);

/// Recovers `(chunk_idx, participant_idx, chunk_leaf)` per vote. A failed key recovery or
/// invalid path shape leaves its position empty.
fn recover_chunk_leaves_chunk<P: IdentityPublicKey, V: Variant, E: EpochConfig>(
    chunk: &[LightVoteCheckItem<'_, P, V, E>],
) -> Vec<Option<(u32, u32, V::Digest)>> {
    // Recover one-time keys together and retain the signer order from the bitmap.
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

    // Each valid key authenticates a subtree root and then the corresponding chunk leaf.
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
            let chunk_idx = root_idx as u32;
            let signer_meta =
                hash_signer_meta::<P, V>(idx, &signer_proof.identity, &signer_proof.label);
            let leaf = hash_chunk_leaf::<V>(chunk_idx, idx, &signer_meta, &r_r[..V::N]);
            Some((chunk_idx, idx, leaf))
        })
        .collect()
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace>
    LightClientVerifier<P, V, E, N>
{
    /// Opens the authenticated commitment for this epoch.
    pub fn new(namespace: &[u8], commitment: EpochCommitment<V::Digest>) -> Self {
        Self {
            namespace: N::derive(namespace),
            commitment,
            _phantom: PhantomData,
        }
    }

    /// Returns the trusted epoch commitment.
    pub const fn commitment(&self) -> EpochCommitment<V::Digest> {
        self.commitment
    }

    /// Bounded codec config for decoding [Certificate]s under this epoch.
    pub const fn certificate_codec_config(&self) -> usize {
        self.commitment.participants.get() as usize
    }

    /// Bounded codec config for decoding [CertificateProof]s under this epoch.
    pub const fn proof_codec_config(&self) -> usize {
        self.commitment.participants.get() as usize
    }

    /// Upper bound on the encoded size of a [CertificateProof] for `participants` validators.
    pub fn max_proof_size(participants: u32) -> usize {
        let n = participants as usize;
        let max_hashes = max_proof_hashes_for_committee::<E>(participants);
        max_items_size_saturating(n, SignerProof::<P>::SIZE)
            .saturating_add(max_items_size_saturating(max_hashes, V::Digest::SIZE))
    }

    /// Upper bound on the encoded size of a [LightCertificate] for `participants` validators.
    pub fn max_light_certificate_size(participants: u32) -> usize {
        Generic::<P, V, E, N>::max_certificate_size(participants)
            .saturating_add(Self::max_proof_size(participants))
    }

    /// Verifies an unmodified consensus [Certificate] and its upper [CertificateProof] against
    /// this verifier's [EpochCommitment].
    pub fn verify_certificate<F: Faults>(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<V, E>,
        proof: &CertificateProof<P, V, E>,
        strategy: &impl Strategy,
    ) -> bool {
        // Match the vote and proof counts to the signer bitmap before recovering keys.
        let mut items = Vec::with_capacity(certificate.signatures.len());
        if !self.collect_light_votes::<F>(subject, certificate, proof, &mut items) {
            return false;
        }

        // Only a complete set of signer leaves can reconstruct the trusted root.
        let recovered = map_vote_batches::<V, _, _>(&items, recover_chunk_leaves_chunk, strategy);
        self.verify_leaves(&recovered, &proof.proof)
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
        I: IntoIterator<Item = (S, &'a Certificate<V, E>, &'a CertificateProof<P, V, E>)>,
    {
        // Bind each vote range to the proof from the same certificate.
        let mut items = Vec::new();
        let spans: Vec<_> = certificates
            .into_iter()
            .map(|(subject, certificate, proof)| {
                let span = collect_vote_range(&mut items, |items| {
                    self.collect_light_votes::<F>(subject, certificate, proof, items)
                });
                (span, &proof.proof)
            })
            .collect();

        // A missing leaf invalidates only its own multiproof.
        let recovered = map_vote_batches::<V, _, _>(&items, recover_chunk_leaves_chunk, strategy);
        spans
            .into_iter()
            .map(|(span, proof)| {
                span.is_some_and(|range| self.verify_leaves(&recovered[range], proof))
            })
            .collect()
    }

    fn verify_leaves(&self, leaves: &[Option<(u32, u32, V::Digest)>], proof: &[V::Digest]) -> bool {
        if leaves.is_empty() {
            return false;
        }

        // Group recovered leaves by chunk while preserving strictly ascending participant order.
        let mut by_chunk: BTreeMap<u32, Vec<(u32, V::Digest)>> = BTreeMap::new();
        for entry in leaves {
            let Some((chunk_idx, participant_idx, leaf)) = *entry else {
                return false;
            };
            by_chunk
                .entry(chunk_idx)
                .or_default()
                .push((participant_idx, leaf));
        }

        let val_depth = validator_tree_depth(self.commitment.participants.get());
        let chunks_depth = chunks_tree_depth::<E>();
        let mut proof_iter = proof.iter();

        // Reconstruct each active chunk root in ascending chunk order.
        let mut chunk_roots = Vec::with_capacity(by_chunk.len());
        for (chunk_idx, chunk_leaves) in by_chunk {
            let Some(chunk_root) = verify_multiproof_from(
                val_depth,
                chunk_leaves,
                &mut proof_iter,
                |h, node_idx, left, right| {
                    hash_chunk_node::<V::Hasher>(chunk_idx, h, node_idx, left, right)
                },
            ) else {
                return false;
            };
            chunk_roots.push((chunk_idx, chunk_root));
        }

        // Reconstruct the upper chunk tree root and verify no trailing siblings remain.
        let Some(chunks_root) = verify_multiproof_from(
            chunks_depth,
            chunk_roots,
            &mut proof_iter,
            hash_super_node::<V::Hasher>,
        ) else {
            return false;
        };
        if proof_iter.next().is_some() {
            return false;
        }

        hash_super_root::<V, E>(self.commitment.participants, &chunks_root) == self.commitment.root
    }

    fn collect_light_votes<'a, F: Faults>(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &'a Certificate<V, E>,
        proof: &'a CertificateProof<P, V, E>,
        out: &mut Vec<LightVoteCheckItem<'a, P, V, E>>,
    ) -> bool {
        // The bitmap must cover the committee and identify at least a quorum. Each set bit needs
        // one vote and one proof.
        if certificate.signers.len() != self.commitment.participants.get() as usize {
            return false;
        }
        let quorum = F::quorum(self.commitment.participants) as usize;
        let count = certificate.signers.count();
        if count < quorum || certificate.signatures.len() != count || proof.signers.len() != count {
            return false;
        }

        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();

        // Pair each vote with its own identity opening in ascending participant order.
        out.reserve(count);
        for ((signer, vote), signer_proof) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
            .zip(proof.signers.iter())
        {
            if (vote.slot as usize) >= E::SLOTS {
                return false;
            }
            let msg_digest = vote_message_digest::<P, V, E>(ns, &msg, &signer_proof.identity);
            out.push((signer.get(), signer_proof, msg_digest, vote));
        }
        true
    }
}

#[doc(hidden)]
pub mod __private {
    #[cfg(not(feature = "std"))]
    pub use alloc::vec::Vec;
    pub use commonware_codec::types::lazy::Lazy;
    #[cfg(feature = "std")]
    pub use std::vec::Vec;
}

/// Generates a WOTS+C [commonware_cryptography::certificate::StatefulSigner]
/// for the protocol's `Subject`, `Namespace` and `Faults`.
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

            /// Returns the signer's slot counter, including after exhaustion, or `None` for a
            /// verifier.
            pub fn next_slot(&self) -> Option<u64> {
                self.generic.next_slot()
            }

            /// Advances the signer past `slot` if it has not already passed it.
            pub fn recover_slot(&self, slot: u64) {
                self.generic.recover_slot(slot);
            }

            /// Builds up to `max_leaves` leaves for the next subtree. Returns zero without `std`.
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
        > commonware_cryptography::certificate::Attester for Scheme<P, V, E>
        {
            type Signature = $crate::consensus::VoteSignature<V, E>;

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
                I::IntoIter: ExactSizeIterator,
                J: IntoIterator<Item = &'a commonware_cryptography::certificate::Attestation<Self>>,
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
                I: Iterator<Item = commonware_cryptography::certificate::Attestation<Self>>,
            {
                self.generic.assemble::<Self, $faults, _>(attestations)
            }

            fn is_attributable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_attributable()
            }

            fn is_batchable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_batchable()
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::StatefulSigner for Scheme<P, V, E>
        {
            fn sign_after<D: commonware_cryptography::Digest>(
                &self,
                subject: Self::Subject<'_, D>,
                _finalized: u64,
            ) -> Option<commonware_cryptography::certificate::Attestation<Self>> {
                self.generic.sign::<Self>(subject)
            }

            fn apply_signature(
                &self,
                signature: &$crate::consensus::__private::Lazy<Self::Signature>,
            ) -> Option<u64> {
                self.generic.apply_signature(signature)
            }
        }

        /// Verifies certificates against an authenticated
        /// [EpochCommitment]($crate::consensus::EpochCommitment).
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
            /// Opens the authenticated commitment for this epoch.
            pub fn new(
                namespace: &[u8],
                commitment: $crate::consensus::EpochCommitment<V::Digest>,
            ) -> Self {
                Self {
                    generic: $crate::consensus::LightClientVerifier::new(namespace, commitment),
                }
            }

            /// Returns the trusted epoch commitment.
            pub const fn commitment(
                &self,
            ) -> $crate::consensus::EpochCommitment<V::Digest> {
                self.generic.commitment()
            }

            /// Returns the decoding limit for
            /// [CertificateProof]($crate::consensus::CertificateProof).
            pub const fn proof_codec_config(&self) -> usize {
                self.generic.proof_codec_config()
            }

            /// Bounds the encoded size of a
            /// [CertificateProof]($crate::consensus::CertificateProof).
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
                proof: &$crate::consensus::CertificateProof<P, V, E>,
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
        LABEL_LEN, WotsCBlake3_192, WotsCBlake3_256, WotsCBlake3W16, WotsCBlake3W256,
        WotsCBlake3W256Balanced, WotsCBlake3W512, WotsCBlake3W1024, WotsCBlake3W2048, WotsCSha3W16,
        WotsCSha256W16, WotsCSha256W256, WotsCSha256W512,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode as _, Encode as _};
    use commonware_cryptography::{
        certificate::{StatefulSigner as _, Verifier as _},
        ed25519,
        sha256::Digest as Sha256Digest,
    };
    use commonware_cryptography_slh_dsa::{
        PrivateKey as SlhKey, PublicKey as SlhPublicKey, SlhDsaBlake3_128f,
    };
    use commonware_macros::test_group;
    use commonware_math::algebra::Random as _;
    use commonware_parallel::{Sequential, mocks::explore};
    use commonware_utils::{N3f1, NZU32, TestRng, non_empty};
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
        // Derive the identities and signing trees from a reproducible sequence.
        let mut rng = TestRng::new(42);
        let ns = b"test-wots-c-consensus";
        let mut pks = Vec::with_capacity(n);
        let mut trees = Vec::with_capacity(n);
        let mut seeds_roots = Vec::with_capacity(n);

        // Retain the seed and registration for each tree so a restart can rebuild the same signer.
        for _ in 0..n {
            let sk = ed25519::PrivateKey::random(&mut rng);
            let pk = sk.public_key();
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            let tree = EpochTree::<V, E>::build(seed, label);
            seeds_roots.push((seed, tree.roots()));
            pks.push((pk, tree.roots()));
            trees.push(tree);
        }

        // Resolve each local tree against the same ordered committee.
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

    /// Exercises 64-slot sliding, subtree boundary transitions, quorum certificates, and exhaustion.
    fn run_full_lifecycle<V: Variant>(check_all_views: bool) {
        // Give each validator 64 slots and keep a second payload for negative checks.
        let mut rng = TestRng::new(7);
        let TestSetup {
            schemes, verifier, ..
        } = setup::<V, TreeLayout<4, 4>>(4);
        let payload = Sha256Digest::from([0xAAu8; 32]);
        let wrong_payload = Sha256Digest::from([0xBBu8; 32]);
        let per_root = slots_per_root::<TreeLayout<4, 4>>() as u64;

        // Signer 0 spends and verifies slots 0..63 across 21 widely spaced views so skipped views
        // cannot exhaust the epoch early. When `check_all_views` is true, signers 1 and 2 advance
        // alongside signer 0 and assemble quorum certificates on every view. Otherwise, signers 1
        // and 2 advance via recover_slot at the start, end, and subtree boundaries so quorum
        // certificates cover all four subtrees and cross-subtree transitions.
        for step in 0..21u64 {
            let view = step * 1_000_000 + 7;
            let first_slot = step * 3;
            let last_slot = first_slot + 2;
            let check_quorum = check_all_views
                || step == 0
                || step == 20
                || (first_slot / per_root) != (last_slot / per_root)
                || first_slot.is_multiple_of(per_root)
                || (last_slot + 1).is_multiple_of(per_root);

            let not_sub = TestSubject::Notarize {
                view,
                payload: &payload,
            };
            let nul_sub = TestSubject::<Sha256Digest>::Nullify { view };
            let fin_sub = TestSubject::Finalize {
                view,
                payload: &payload,
            };

            if !check_quorum {
                for (offset, sub) in [(0, not_sub), (1, nul_sub), (2, fin_sub)] {
                    let att = schemes[0].sign_after(sub, 0).unwrap();
                    assert_eq!(
                        att.signature.get().unwrap().slot as u64,
                        first_slot + offset
                    );
                    assert!(verifier.verify_attestation(&mut rng, sub, &att, &Sequential));
                }
                continue;
            }

            if !check_all_views && first_slot > 0 {
                for s in &schemes[1..3] {
                    s.recover_slot(first_slot - 1);
                }
            }

            let not_atts: Vec<_> = schemes[..3]
                .iter()
                .map(|s| s.sign_after(not_sub, 0).unwrap())
                .collect();
            for att in &not_atts {
                assert_eq!(att.signature.get().unwrap().slot as u64, first_slot);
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

            // The certificate must fit the advertised bound and remain bound to the signed view
            // after decoding.
            let cert = verifier
                .optimistic_assemble(&mut rng, not_sub, not_atts, &[], &Sequential)
                .ok()
                .unwrap();
            let encoded = cert.encode();
            assert!(
                encoded.len()
                    <= Scheme::<ed25519::PublicKey, V, TreeLayout<4, 4>>::max_certificate_size(4)
            );
            let decoded = Certificate::<V, TreeLayout<4, 4>>::decode_cfg(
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

            // Nullify and finalize each spend another slot, even with the same view number.
            let nul_atts: Vec<_> = schemes[..3]
                .iter()
                .map(|s| s.sign_after(nul_sub, 0).unwrap())
                .collect();
            let nul_cert = verifier
                .optimistic_assemble(&mut rng, nul_sub, nul_atts, &[], &Sequential)
                .ok()
                .unwrap();
            assert!(verifier.verify_certificate(&mut rng, nul_sub, &nul_cert, &Sequential));

            let fin_atts: Vec<_> = schemes[..3]
                .iter()
                .map(|s| s.sign_after(fin_sub, 0).unwrap())
                .collect();
            let fin_cert = verifier
                .optimistic_assemble(&mut rng, fin_sub, fin_atts, &[], &Sequential)
                .ok()
                .unwrap();
            assert!(verifier.verify_certificate(&mut rng, fin_sub, &fin_cert, &Sequential));
        }

        // Slot 63 is the final one-time key. The next signing attempt must fail.
        let last_sub = TestSubject::<Sha256Digest>::Nullify { view: 99_999_999 };
        let att = schemes[0].sign_after(last_sub, 0).unwrap();
        assert_eq!(att.signature.get().unwrap().slot, 63);
        assert!(
            schemes[0]
                .sign_after(
                    TestSubject::<Sha256Digest>::Nullify { view: 100_000_000 },
                    0
                )
                .is_none()
        );
    }

    #[rstest]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>, false)]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>, true)]
    #[case::sha256_w256(PhantomData::<WotsCSha256W256>, false)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>, false)]
    fn full_lifecycle_sliding_and_certificates<V: Variant>(
        #[case] _v: PhantomData<V>,
        #[case] check_all_views: bool,
    ) {
        run_full_lifecycle::<V>(check_all_views);
    }

    #[test_group("slow")]
    #[rstest]
    #[case::blake3_w2048(PhantomData::<WotsCBlake3W2048>)]
    #[case::blake3_w1024(PhantomData::<WotsCBlake3W1024>)]
    #[case::blake3_w512(PhantomData::<WotsCBlake3W512>)]
    #[case::sha256_w512(PhantomData::<WotsCSha256W512>)]
    fn full_lifecycle_sliding_and_certificates_w512<V: Variant>(#[case] _v: PhantomData<V>) {
        run_full_lifecycle::<V>(true);
    }

    #[test]
    fn assigned_slots_across_a_subtree_boundary() {
        // Slots 15 and 16 lie on opposite sides of a subtree boundary.
        let TestSetup {
            verifier,
            mut seeds_roots,
            participants,
            ..
        } = setup::<WotsCBlake3W16, TreeLayout<4, 4>>(1);
        let (seed, roots) = seeds_roots.pop().unwrap();
        let tree = EpochTree::from_roots(seed, roots).unwrap();
        let mut signer =
            SlotSigner::<_, _, _, TestNs>::new(b"test-wots-c-consensus", &participants, tree)
                .unwrap();
        let mut rng = TestRng::new(1);

        // A late decision must leave the forward cache in place.
        for slot in [14, 16, 15, 17] {
            let subject = TestSubject::<Sha256Digest>::Nullify { view: slot.into() };
            let signature = signer.sign(slot, subject).unwrap();
            assert_eq!(signature.slot, slot);
            let attestation = Attestation {
                signer: signer.index(),
                signature: signature.into(),
            };
            assert!(verifier.verify_attestation(&mut rng, subject, &attestation, &Sequential));
            #[cfg(feature = "std")]
            if slot == 15 {
                let cache = signer.signer.sliding.lock();
                assert_eq!(cache.current.root_idx, 1);
                assert_eq!(cache.previous.as_ref().unwrap().root_idx, 0);
            }
        }
    }

    #[test]
    #[should_panic(expected = "the journaled signature must decode")]
    fn signer_rejects_undecodable_recovery_record() {
        let setup = setup::<WotsCBlake3W16, TreeLayout<1, 1>>(1);
        let signature = Lazy::deferred(&mut Bytes::new(), ());
        setup.schemes[0].apply_signature(&signature);
    }

    #[test]
    fn monotonic_slots_and_crash_recovery() {
        // Retain the committee and registration data needed to recreate the first signer.
        let mut rng = TestRng::new(99);
        let ns = b"test-wots-c-consensus";
        let TestSetup {
            schemes,
            verifier,
            seeds_roots,
            participants,
        } = setup::<WotsCBlake3W512, TreeLayout<4, 4>>(4);

        // A verifier has no local signing state to restore.
        assert_eq!(
            verifier.apply_signature(&Lazy::deferred(&mut Bytes::new(), ())),
            None
        );

        // Preparing the next subtree must leave slot 0 available for the first signature.
        schemes[0].prepare_next_subtree(16);
        let nul = TestSubject::<Sha256Digest>::Nullify { view: 42 };
        let a1 = schemes[0].sign_after(nul, 0).unwrap();
        assert_eq!(a1.signature.get().unwrap().slot, 0);
        assert_eq!(schemes[0].next_slot(), Some(1));

        // Cross into subtree 1 and save the signature at slot 21 for recovery.
        for v in 1..=20u64 {
            let _ = schemes[0]
                .sign_after(TestSubject::<Sha256Digest>::Nullify { view: v }, 0)
                .unwrap();
        }
        let att20 = schemes[0]
            .sign_after(TestSubject::<Sha256Digest>::Nullify { view: 100 }, 0)
            .unwrap();
        assert_eq!(att20.signature.get().unwrap().slot, 21);

        // Restore the tree from its seed and roots, then recover the last spent slot.
        let (seed0, roots0) = &seeds_roots[0];
        let tree_restarted =
            EpochTree::<WotsCBlake3W512, TreeLayout<4, 4>>::from_roots(*seed0, roots0.clone())
                .expect("the seed must match the registered first root");
        let restarted = Scheme::signer(ns, participants, tree_restarted).unwrap();
        assert_eq!(restarted.apply_signature(&att20.signature), Some(21));
        assert_eq!(restarted.next_slot(), Some(22));

        // The first vote after recovery must use slot 22 in subtree 1.
        let post_restart = TestSubject::<Sha256Digest>::Nullify { view: 101 };
        let att22 = restarted.sign_after(post_restart, 0).unwrap();
        assert_eq!(att22.signature.get().unwrap().slot, 22);
        assert!(verifier.verify_attestation(&mut rng, post_restart, &att22, &Sequential));

        // Recovering an older slot must not make a spent key available again.
        restarted.recover_slot(30);
        assert_eq!(restarted.next_slot(), Some(31));
        restarted.recover_slot(10);
        assert_eq!(restarted.next_slot(), Some(31));
    }

    #[test]
    fn from_roots_rejects_mismatched_seed_and_prefix_caps_slots() {
        // Fix the label so the seed is the only input that changes during recovery.
        let mut rng = TestRng::new(123);
        let mut seed = [0u8; SEED_LEN];
        let mut label = [0u8; LABEL_LEN];
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut label);

        // Two active roots provide 32 of the 64 slots in the full tree.
        let tree = EpochTree::<WotsCBlake3W512, TreeLayout<4, 4>>::build_prefix(
            seed,
            label,
            2,
            &Sequential,
        );
        let roots = tree.roots();
        assert_eq!(roots.roots.len(), 4);
        assert_eq!(tree.max_slots(), 32);

        // A different seed fails the initial root check.
        let mut bad_seed = seed;
        bad_seed[0] ^= 1;
        assert!(
            EpochTree::<WotsCBlake3W512, TreeLayout<4, 4>>::from_roots(bad_seed, roots.clone())
                .is_none()
        );

        // The matching seed restores all 32 active slots. The next slot is outside the prefix.
        let sk = ed25519::PrivateKey::random(&mut rng);
        let participants = BiMap::try_from(vec![(sk.public_key(), roots.clone())]).unwrap();
        let rebuilt =
            EpochTree::<WotsCBlake3W512, TreeLayout<4, 4>>::from_roots_prefix(seed, roots, 2)
                .unwrap();
        let scheme = Scheme::signer(b"prefix-test", participants, rebuilt).unwrap();
        for v in 0..32u64 {
            let att = scheme
                .sign_after(TestSubject::<Sha256Digest>::Nullify { view: v }, 0)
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
                .sign_after(TestSubject::<Sha256Digest>::Nullify { view: 32 }, 0)
                .is_none()
        );
    }

    #[test]
    fn layout_controls_path_length_independently_of_profile() {
        type Keys = TreeLayout<4096, 5>;
        assert_eq!(Keys::SLOTS, 131_072);
        assert_eq!(
            EpochRoots::<WotsCBlake3W512, Keys>::SIZE,
            LABEL_LEN + 65_536
        );
        assert_eq!(VoteSignature::<WotsCBlake3W512, Keys>::SIZE, 324);
        assert_eq!(VoteSignature::<WotsCBlake3W1024, Keys>::SIZE, 292);
        assert_eq!(VoteSignature::<WotsCBlake3W2048, Keys>::SIZE, 276);
        assert_eq!(VoteSignature::<WotsCBlake3W256, Keys>::SIZE, 356);
        assert_eq!(
            VoteSignature::<WotsCBlake3W512, TreeLayout<256, 9>>::SIZE,
            388
        );
    }

    #[test]
    fn wire_sizes_match_w512_256kib_spec() {
        // The label is separate from the 256 KiB of published roots.
        assert_eq!(
            EpochRoots::<WotsCBlake3W512, TreeLayout<16384, 9>>::SIZE,
            16 + 16_384 * 16
        );

        // A slot number and nine siblings accompany each W512 signature.
        assert_eq!(
            VoteSignature::<WotsCBlake3W512, TreeLayout<16384, 9>>::SIZE,
            4 + 240 + 9 * 16
        );
        assert_eq!(
            VoteSignature::<WotsCBlake3W512, TreeLayout<16384, 9>>::SIZE,
            388
        );
    }

    #[test]
    fn slh_dsa_epoch_registration_roundtrip() {
        type Registration<V> =
            EpochRegistration<SlhPublicKey<SlhDsaBlake3_128f>, V, TreeLayout<2, 3>>;

        // Register the tree under a long-term SLH-DSA identity.
        let mut rng = TestRng::new(55);
        let id_sk = SlhKey::<SlhDsaBlake3_128f>::random(&mut rng);
        let id_pk = id_sk.public_key();
        let tree = EpochTree::<WotsCBlake3W512, TreeLayout<2, 3>>::build([3u8; 32], [4u8; 16]);
        let reg = Registration::<WotsCBlake3W512>::sign(&id_sk, b"reg-blake3", 7, tree.roots());

        // The fixed-size encoding must preserve the signed epoch and roots.
        let encoded = reg.encode();
        assert_eq!(encoded.len(), Registration::<WotsCBlake3W512>::SIZE);
        let decoded = Registration::<WotsCBlake3W512>::decode(encoded.clone()).unwrap();
        assert_eq!(decoded.epoch_id, 7);
        assert!(decoded.verify(&id_pk, b"reg-blake3"));

        // The application namespace distinguishes hash families with the same parameters.
        let other_hash = Registration::<WotsCSha256W512>::decode(encoded.clone()).unwrap();
        assert!(other_hash.verify(&id_pk, b"reg-blake3"));
        assert!(!other_hash.verify(&id_pk, b"reg-sha256"));

        // Changing the chain parameters or the registered identity invalidates the signature.
        let other_profile = Registration::<WotsCBlake3W256>::decode(encoded).unwrap();
        assert!(!other_profile.verify(&id_pk, b"reg-blake3"));
        let other_pk = SlhKey::<SlhDsaBlake3_128f>::random(&mut rng).public_key();
        assert!(!decoded.verify(&other_pk, b"reg-blake3"));
    }

    #[cfg(target_pointer_width = "32")]
    #[test]
    #[should_panic(expected = "attempt to add with overflow")]
    fn light_certificate_size_rejects_an_unrepresentable_sum() {
        // Both components fit in 32 bits, but their sum exceeds the address space.
        type Light = LightVerifier<ed25519::PublicKey, WotsCBlake3W512, TreeLayout<2, 3>>;
        let _ = Light::max_certificate_size(12_000_000);
    }

    #[test]
    fn verify_certificates_isolates_invalid_votes_and_proofs() {
        // Assemble a batch of certificates for distinct subjects.
        let mut rng = TestRng::new(77);
        let TestSetup {
            schemes, verifier, ..
        } = setup::<WotsCBlake3W512, TreeLayout<4, 4>>(4);
        let payload = Sha256Digest::from([0x55u8; 32]);

        // Keep the payload fixed and distinguish certificates by view.
        let mut certs = Vec::new();
        for view in 1..=5u64 {
            let sub = TestSubject::Notarize {
                view,
                payload: &payload,
            };
            let atts: Vec<_> = schemes[..3]
                .iter()
                .map(|s| s.sign_after(sub, 0).unwrap())
                .collect();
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
            explore(|strategy| verifier.verify_certificates(&mut rng, &items, strategy)),
            vec![true; 5]
        );

        // Verify the same batch from the epoch commitment.
        let tree = verifier.epoch_super_tree(&Sequential).unwrap();
        let light = LightVerifier::<ed25519::PublicKey, WotsCBlake3W512, TreeLayout<4, 4>>::new(
            b"test-wots-c-consensus",
            tree.commitment(),
        );
        let mut proofs: Vec<_> = certs
            .iter()
            .map(|(_, cert)| tree.prove_certificate(cert.clone()).unwrap())
            .collect();

        // An out-of-range final slot must discard the two votes already collected for this
        // certificate.
        certs[1].1.signatures[2].slot = TreeLayout::<4, 4>::SLOTS as u32;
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
            explore(|strategy| verifier.verify_certificates(&mut rng, &full_items, strategy)),
            [true, false, false, true, true]
        );

        // Isolate failures in collection, key recovery and proof verification.
        proofs[1].certificate.signatures[2].slot = TreeLayout::<4, 4>::SLOTS as u32;
        proofs[3]
            .proof
            .proof
            .push(<WotsCBlake3W512 as Variant>::Digest::EMPTY);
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
            explore(|strategy| light.verify_certificates(&mut rng, &light_items, strategy)),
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

        // Sort four identities so the participant indices are fixed.
        let mut ids: Vec<ed25519::PrivateKey> = (0..4)
            .map(|_| ed25519::PrivateKey::random(&mut rng))
            .collect();
        ids.sort_by_key(|k| k.public_key());

        // Give each identity an independent tree before introducing the overlap.
        let mut trees = Vec::new();
        let mut roots_list = Vec::new();
        for _ in 0..4 {
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            let tree = EpochTree::<WotsCBlake3W512, TreeLayout<2, 3>>::build(seed, label);
            roots_list.push(tree.roots());
            trees.push(tree);
        }

        // Validator 1 copies validator 0's label and first root but retains a distinct second root.
        let rogue_roots = EpochRoots::<WotsCBlake3W512, TreeLayout<2, 3>>::new(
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
        let participants = BiMap::try_from(pairs)
            .expect("registrations sharing only one root must remain distinct");

        // Confirm the original vote verifies under the identity that signed it.
        let participants_for_c = participants.clone();
        let signer_a = Scheme::signer(ns, participants.clone(), trees.remove(0)).unwrap();
        let verifier = Scheme::verifier(ns, participants);
        let sub = TestSubject::<Sha256Digest>::Nullify { view: 7 };
        let att_a = signer_a.sign_after(sub, 0).unwrap();
        assert_eq!(att_a.signer, Participant::new(0));
        assert!(verifier.verify_attestation(&mut rng, sub, &att_a, &Sequential));

        // Changing signer 0 to signer 1 must fail for a single vote, a batch and a certificate.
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

        // Add a third vote so the forged certificate has enough entries for a quorum.
        let signer_c = Scheme::signer(ns, participants_for_c, trees.remove(1)).unwrap();
        let att_c = signer_c.sign_after(sub, 0).unwrap();
        let forged_cert = verifier
            .assemble(non_empty![att_a, forged_b, att_c], &Sequential)
            .unwrap();
        assert!(!verifier.verify_certificate(&mut rng, sub, &forged_cert, &Sequential));
    }

    #[test]
    fn truncated_certificate_bitmap_fails_without_speculative_allocation() {
        // A bitmap alone must fail the byte-count check before the decoder allocates 65,536
        // signatures.
        let signers = Signers::new(65_536, (0..65_536).map(Participant::new)).unwrap();
        let encoded = signers.encode();
        let res = Certificate::<WotsCBlake3W512, TreeLayout<4, 4>>::decode_cfg(encoded, &65_536);
        assert!(matches!(res, Err(CodecError::EndOfBuffer)));
    }

    #[test]
    fn truncated_certificate_proof_fails_without_speculative_allocation() {
        // A length prefix alone must fail the byte-count check before the decoder allocates 65,536
        // signer proofs.
        let encoded = UInt(65_536u32).encode();
        let res =
            CertificateProof::<ed25519::PublicKey, WotsCBlake3W512, TreeLayout<4, 4>>::decode_cfg(
                encoded, &65_536,
            );
        assert!(matches!(res, Err(CodecError::EndOfBuffer)));
    }

    #[rstest]
    #[case::n16(PhantomData::<WotsCBlake3W512>)]
    #[case::n24(PhantomData::<WotsCBlake3_192>)]
    #[case::n32(PhantomData::<WotsCBlake3_256>)]
    fn standalone_proofs_use_fixed_signer_metadata_and_full_digest_width<V: Variant>(
        #[case] _variant: PhantomData<V>,
    ) {
        type Opening = SignerProof<ed25519::PublicKey>;
        type Proof<V> = CertificateProof<ed25519::PublicKey, V, TreeLayout<4, 3>>;

        // Signer metadata carries only identity and epoch label regardless of NUM_ROOTS.
        let identity = ed25519::PrivateKey::random(TestRng::new(9)).public_key();
        let label = [7; LABEL_LEN];
        let opening = Opening { identity, label };
        assert_eq!(Opening::SIZE, ed25519::PublicKey::SIZE + LABEL_LEN);

        // Every sibling in the chunk-major multiproof keeps the variant's full digest width.
        let proof = Proof::<V>::new(vec![opening], vec![V::Digest::EMPTY]);
        let bytes = proof.encode();
        assert_eq!(bytes.len(), 1 + Opening::SIZE + 1 + V::Digest::SIZE);
        assert_eq!(Proof::<V>::decode_cfg(bytes.clone(), &2).unwrap(), proof);
        assert!(Proof::<V>::decode_cfg(bytes.slice(..bytes.len() - 1), &2).is_err());

        // Reject proofs exceeding the bounded hash count for (max_participants, signers).
        let limit = max_proof_hashes::<TreeLayout<4, 3>>(2, 1);
        let too_long = Proof::<V>::new(proof.signers, vec![V::Digest::EMPTY; limit + 1]);
        assert!(Proof::<V>::decode_cfg(too_long.encode(), &2).is_err());
    }

    #[test]
    fn chunk_major_tree_addressing_separates_chunk_participant_label_height_and_position() {
        let mut rng = TestRng::new(131);
        let id_a = ed25519::PrivateKey::random(&mut rng).public_key();
        let id_b = ed25519::PrivateKey::random(&mut rng).public_key();
        let mut seed = [0u8; SEED_LEN];
        let mut label_a = [0u8; LABEL_LEN];
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut label_a);
        let mut label_b = label_a;
        label_b[0] ^= 1;

        let roots = EpochTree::<WotsCBlake3W16, TreeLayout<4, 2>>::build(seed, label_a).roots();

        // Signer metadata must separate participant index, identity and label.
        let meta_p0 = hash_signer_meta::<_, WotsCBlake3W16>(0, &id_a, &label_a);
        let meta_p1 = hash_signer_meta::<_, WotsCBlake3W16>(1, &id_a, &label_a);
        let meta_id_b = hash_signer_meta::<_, WotsCBlake3W16>(0, &id_b, &label_a);
        let meta_lb = hash_signer_meta::<_, WotsCBlake3W16>(0, &id_a, &label_b);
        assert_ne!(meta_p0, meta_p1);
        assert_ne!(meta_p0, meta_id_b);
        assert_ne!(meta_p0, meta_lb);

        // Chunk leaves must separate chunk index, participant index and empty padding leaves.
        let leaf_c0_p0 =
            hash_chunk_leaf::<WotsCBlake3W16>(0, 0, &meta_p0, roots.roots()[0].as_ref());
        let leaf_c1_p0 =
            hash_chunk_leaf::<WotsCBlake3W16>(1, 0, &meta_p0, roots.roots()[0].as_ref());
        let leaf_c0_p1 =
            hash_chunk_leaf::<WotsCBlake3W16>(0, 1, &meta_p0, roots.roots()[0].as_ref());
        let empty_c0_p0 = hash_empty_chunk_leaf::<WotsCBlake3W16>(0, 0);
        let empty_c1_p0 = hash_empty_chunk_leaf::<WotsCBlake3W16>(1, 0);
        let empty_c0_p1 = hash_empty_chunk_leaf::<WotsCBlake3W16>(0, 1);
        assert_ne!(leaf_c0_p0, leaf_c1_p0);
        assert_ne!(leaf_c0_p0, leaf_c0_p1);
        assert_ne!(leaf_c0_p0, empty_c0_p0);
        assert_ne!(empty_c0_p0, empty_c1_p0);
        assert_ne!(empty_c0_p0, empty_c0_p1);

        // Chunk internal nodes must separate chunk index, height, node index, child order and
        // upper chunk tree nodes.
        let a = leaf_c0_p0;
        let b = leaf_c1_p0;
        let n_c0 = hash_chunk_node::<<WotsCBlake3W16 as Variant>::Hasher>(0, 1, 0, &a, &b);
        assert_ne!(
            n_c0,
            hash_chunk_node::<<WotsCBlake3W16 as Variant>::Hasher>(1, 1, 0, &a, &b)
        );
        assert_ne!(
            n_c0,
            hash_chunk_node::<<WotsCBlake3W16 as Variant>::Hasher>(0, 2, 0, &a, &b)
        );
        assert_ne!(
            n_c0,
            hash_chunk_node::<<WotsCBlake3W16 as Variant>::Hasher>(0, 1, 1, &a, &b)
        );
        assert_ne!(
            n_c0,
            hash_chunk_node::<<WotsCBlake3W16 as Variant>::Hasher>(0, 1, 0, &b, &a)
        );
        assert_ne!(
            n_c0,
            hash_super_node::<<WotsCBlake3W16 as Variant>::Hasher>(1, 0, &a, &b)
        );
    }

    #[rstest]
    #[case::n24_full(PhantomData::<WotsCBlake3_192>, false)]
    #[case::n32_full(PhantomData::<WotsCBlake3_256>, false)]
    #[case::n16_partial_prefix(PhantomData::<WotsCBlake3W16>, true)]
    fn light_client_verifies_wide_nodes_and_partial_prefix_trees<V: Variant>(
        #[case] _variant: PhantomData<V>,
        #[case] partial_prefix: bool,
    ) {
        type E = TreeLayout<4, 1>;
        let ns = b"ns-wide-partial";
        let mut rng = TestRng::new(137);

        // Build either full 4-root trees (N=24/32) or 2-of-4 prefix trees (2 empty roots).
        let mut entries = Vec::with_capacity(4);
        let mut trees = Vec::with_capacity(4);
        for _ in 0..4 {
            let id = ed25519::PrivateKey::random(&mut rng).public_key();
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            let tree = if partial_prefix {
                EpochTree::<V, E>::build_prefix(seed, label, 2, &Sequential)
            } else {
                EpochTree::<V, E>::build(seed, label)
            };
            entries.push((id, tree.roots()));
            trees.push(tree);
        }

        let participants = BiMap::try_from(entries).unwrap();
        let schemes: Vec<_> = trees
            .into_iter()
            .map(|tree| Scheme::signer(ns, participants.clone(), tree).unwrap())
            .collect();
        let verifier = Scheme::verifier(ns, participants);
        let super_tree = verifier.epoch_super_tree(&Sequential).unwrap();
        assert_eq!(
            explore(|strategy| verifier.epoch_super_tree(strategy).unwrap().commitment()),
            super_tree.commitment()
        );
        let light = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, super_tree.commitment());

        // Sign in subtree 0 (the populated prefix) or subtree 2 (non-zero chunk index).
        let payload = Sha256Digest::from([0x77u8; 32]);
        let subject = TestSubject::Notarize {
            view: 9,
            payload: &payload,
        };
        let target_slot = if partial_prefix { 1u64 } else { 5u64 };
        let mut attns = Vec::with_capacity(3);
        for scheme in schemes.iter().take(3) {
            scheme.recover_slot(target_slot - 1);
            attns.push(scheme.sign_after(subject, 0).unwrap());
        }

        let cert = verifier
            .assemble(NonEmpty::try_new(attns.into_iter()).unwrap(), &Sequential)
            .unwrap();
        let proof = super_tree.prove(&cert).unwrap();
        let light_cert = super_tree.prove_certificate(cert.clone()).unwrap();
        assert!(light.verify_proof(subject, &cert, &proof, &Sequential));
        assert!(light.verify_certificate(&mut rng, subject, &light_cert, &Sequential));

        // Flip the final byte of both a chunk-tree sibling and an upper chunk sibling to exercise
        // the full V::Digest width at both levels.
        for idx in [0usize, light_cert.proof.proof.len() - 1] {
            let mut bad = light_cert.clone();
            let mut raw = bad.proof.proof[idx].as_ref().to_vec();
            raw[V::Digest::SIZE - 1] ^= 0x80;
            bad.proof.proof[idx] = V::Digest::decode(Copying(&raw[..])).unwrap();
            assert!(!light.verify_certificate(&mut rng, subject, &bad, &Sequential));
        }
    }

    #[test]
    fn epoch_commitment_encodes_count_and_root() {
        type Commitment = EpochCommitment<Sha256Digest>;
        let root = Sha256Digest::from([0x5a; Sha256Digest::SIZE]);
        for participants in [NonZeroU32::MIN, NonZeroU32::MAX] {
            let commitment = EpochCommitment { participants, root };
            let bytes = commitment.encode();
            assert_eq!(bytes.len(), 36);
            assert_eq!(&bytes[..4], &participants.get().to_be_bytes());
            assert_eq!(&bytes[4..], root.as_ref());
            assert_eq!(Commitment::decode(bytes.clone()).unwrap(), commitment);
            assert!(Commitment::decode(bytes.slice(..35)).is_err());
        }

        // A zero count is invalid even with a complete root.
        assert!(Commitment::decode((0u32, root).encode()).is_err());
    }

    #[rstest]
    #[case::blake3(PhantomData::<WotsCBlake3W16>)]
    #[case::sha256(PhantomData::<WotsCSha256W16>)]
    #[case::sha3(PhantomData::<WotsCSha3W16>)]
    fn light_client_verifies_64_validator_certificate_from_epoch_super_root<V: Variant>(
        #[case] _variant: PhantomData<V>,
    ) {
        type E = TreeLayout<4, 4>;

        /// Committee size for the multiproof and bitmap checks.
        const N_VALIDATORS: usize = 64;

        /// With 64 validators, `f = 21` and a quorum needs `2f + 1` votes.
        const QUORUM: usize = 43;

        // Commit the committee under one root.
        let mut rng = TestRng::new(6401);
        let ns = b"test-wots-c-consensus";
        let TestSetup {
            schemes,
            verifier: full_verifier,
            ..
        } = setup::<V, E>(N_VALIDATORS);
        let super_tree = full_verifier
            .epoch_super_tree(&Sequential)
            .expect("a nonempty committee must have a commitment");
        let commitment = super_tree.commitment();
        let participants = commitment.participants;
        assert_eq!(participants.get() as usize, N_VALIDATORS);

        // Collect two quorums with votes spread across all four subtrees.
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

        // Leave the last roster entry unsigned so both bitmap sizes can name
        // the same quorum. Key generation order differs from roster order.
        let smaller = NZU32!(63);
        let eligible = schemes
            .iter()
            .filter(|scheme| scheme.generic.signer_index().unwrap().get() < smaller.get());
        let mut atts_a = Vec::with_capacity(QUORUM);
        let mut atts_b = Vec::with_capacity(QUORUM);
        for (i, scheme) in eligible.take(QUORUM).enumerate() {
            // Stagger the first signing slot across the four subtrees.
            let skip = (i * 17) % (E::SLOTS - 2);
            if skip > 0 {
                scheme.recover_slot((skip - 1) as u64);
            }
            atts_a.push(scheme.sign_after(subject_a, 0).unwrap());
            atts_b.push(scheme.sign_after(subject_b, 0).unwrap());
        }
        let cert_a = full_verifier
            .assemble(NonEmpty::try_new(atts_a.into_iter()).unwrap(), &Sequential)
            .expect("43 of 64 validators must meet quorum");
        let cert_b = full_verifier
            .assemble(NonEmpty::try_new(atts_b.into_iter()).unwrap(), &Sequential)
            .expect("43 of 64 validators must meet quorum");
        assert!(full_verifier.verify_certificate(&mut rng, subject_a, &cert_a, &Sequential));

        // All four subtrees must contribute a path.
        let per_root = slots_per_root::<E>();
        let mut used_subtrees = [false; E::NUM_ROOTS];
        for sig in &cert_a.signatures {
            used_subtrees[(sig.slot as usize) / per_root] = true;
        }
        assert_eq!(used_subtrees, [true; E::NUM_ROOTS]);

        // The multi-chunk proof must stay within the joint hash bound.
        let proof_a = super_tree
            .prove(&cert_a)
            .expect("the registered signers must have a proof");
        let light_cert_a = super_tree
            .prove_certificate(cert_a.clone())
            .expect("the first quorum must admit a proof");
        let light_cert_b = super_tree
            .prove_certificate(cert_b)
            .expect("the second quorum must admit a proof");
        assert!(proof_a.proof.len() <= max_proof_hashes::<E>(N_VALIDATORS, QUORUM));

        // Build the verifier from the encoded checkpoint and the protocol namespace.
        let decoded = EpochCommitment::<V::Digest>::decode(commitment.encode()).unwrap();
        let lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, decoded);
        assert_eq!(lc.commitment(), commitment);

        // The standalone proof must round-trip within the checkpoint-derived size bound.
        let encoded_proof = proof_a.encode();
        assert!(
            encoded_proof.len()
                <= LightVerifier::<ed25519::PublicKey, V, E>::max_proof_size(participants.get())
        );
        let decoded_proof = CertificateProof::<ed25519::PublicKey, V, E>::decode_cfg(
            encoded_proof,
            &lc.proof_codec_config(),
        )
        .unwrap();
        assert_eq!(decoded_proof, proof_a);

        // The certificate and its attached proof must also fit their combined bound.
        let encoded_light = light_cert_a.encode();
        assert!(
            encoded_light.len()
                <= LightVerifier::<ed25519::PublicKey, V, E>::max_certificate_size(
                    participants.get()
                )
        );
        let decoded_light = LightCertificate::<ed25519::PublicKey, V, E>::decode_cfg(
            encoded_light,
            &lc.certificate_codec_config(),
        )
        .unwrap();
        assert_eq!(decoded_light, light_cert_a);

        // Check borrowed proofs, individual certificates and a pooled batch.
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

        // Keep the committee size fixed and change the trusted root.
        let invalid = EpochCommitment {
            root: V::Digest::EMPTY,
            ..commitment
        };
        let bad_lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, invalid);
        assert!(!bad_lc.verify_certificate(&mut rng, subject_a, &decoded_light, &Sequential));

        // The same 43 signers meet quorum for both 63 and 64 validators. The
        // original commitment requires a 64-bit bitmap.
        let mut resized = decoded_light.clone();
        resized.certificate.signers = Signers::new(smaller.get(), cert_a.signers.iter()).unwrap();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &resized, &Sequential));

        // With a matching bitmap and the same tree depth, only the count in
        // the super-root distinguishes the two committees.
        let wrong_count = EpochCommitment {
            participants: smaller,
            ..commitment
        };
        let wrong_lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, wrong_count);
        assert!(!wrong_lc.verify_certificate(&mut rng, subject_a, &resized, &Sequential));

        // Keep the proof intact and corrupt one signature without changing its length.
        let mut bad_sig = decoded_light.clone();
        let mut sig_bytes = bad_sig.certificate.signatures[0]
            .signature
            .as_ref()
            .to_vec();
        sig_bytes[0] ^= 1;
        bad_sig.certificate.signatures[0].signature =
            Signature::decode(Copying(sig_bytes.as_slice())).unwrap();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &bad_sig, &Sequential));

        // Corrupt a sibling in the shared multiproof.
        let mut bad_proof = decoded_light.clone();
        bad_proof.proof.proof[0] = V::Digest::EMPTY;
        assert!(!lc.verify_certificate(&mut rng, subject_a, &bad_proof, &Sequential));

        // Truncated proofs and trailing hashes must both fail.
        let mut truncated_proof = decoded_light.clone();
        truncated_proof.proof.proof.pop();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &truncated_proof, &Sequential));

        let mut trailing_proof = decoded_light.clone();
        trailing_proof.proof.proof.push(V::Digest::EMPTY);
        assert!(!lc.verify_certificate(&mut rng, subject_a, &trailing_proof, &Sequential));

        // Signer proofs must follow the participant order in the certificate bitmap.
        let mut swapped_signers = decoded_light.clone();
        swapped_signers.proof.signers.swap(0, 1);
        assert!(!lc.verify_certificate(&mut rng, subject_a, &swapped_signers, &Sequential));

        // Mutating a signer label or dropping a signer proof entry must fail.
        let mut bad_label = decoded_light.clone();
        bad_label.proof.signers[0].label[0] ^= 1;
        assert!(!lc.verify_certificate(&mut rng, subject_a, &bad_label, &Sequential));

        let mut short_signers = decoded_light.clone();
        short_signers.proof.signers.pop();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &short_signers, &Sequential));

        // A valid membership proof cannot make up for a missing quorum vote.
        let short_cert = Certificate::<V, E> {
            signers: Signers::new(participants.get(), cert_a.signers.iter().take(QUORUM - 1))
                .unwrap(),
            signatures: cert_a.signatures[..QUORUM - 1].to_vec(),
        };
        let short_light = super_tree.prove_certificate(short_cert).unwrap();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &short_light, &Sequential));
    }

    #[test]
    fn light_client_handles_non_power_of_two_and_single_validator_sets() {
        // Use the same subject for every committee size.
        let mut rng = TestRng::new(77);
        let ns = b"test-wots-c-consensus";
        let payload = Sha256Digest::from([0x77u8; 32]);
        let subject = TestSubject::Notarize {
            view: 7,
            payload: &payload,
        };

        // A checkpoint must name at least one participant.
        let empty =
            BiMap::<ed25519::PublicKey, EpochRoots<WotsCBlake3W16, TreeLayout<1, 8>>>::default();
        assert!(EpochSuperTree::build(&empty, &Sequential).is_none());

        // Exercise depth-0 chunk tree (NUM_ROOTS == 1) across n = 1, 3, 5, 7.
        for n in [1usize, 3, 5, 7] {
            let TestSetup {
                schemes,
                verifier: full_verifier,
                participants,
                ..
            } = setup::<WotsCBlake3W16, TreeLayout<1, 8>>(n);
            let super_tree = full_verifier.epoch_super_tree(&Sequential).unwrap();
            assert_eq!(
                explore(|strategy| full_verifier
                    .epoch_super_tree(strategy)
                    .unwrap()
                    .commitment()),
                super_tree.commitment()
            );
            let quorum = participants.quorum::<N3f1>() as usize;
            let lc = LightVerifier::<ed25519::PublicKey, WotsCBlake3W16, TreeLayout<1, 8>>::new(
                ns,
                super_tree.commitment(),
            );

            // Take a quorum in reverse fixture order. Assembly sorts votes by participant index.
            let atts: Vec<_> = schemes
                .iter()
                .rev()
                .take(quorum)
                .map(|s| s.sign_after(subject, 0).unwrap())
                .collect();
            let cert = full_verifier
                .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
                .unwrap();
            let light_cert = super_tree.prove_certificate(cert).unwrap();
            if n == 1 {
                assert!(light_cert.proof.proof.is_empty());
            }
            assert!(lc.verify_certificate(&mut rng, subject, &light_cert, &Sequential));

            // With every participant signing, the proof still needs to account for padding leaves.
            let all_atts: Vec<_> = schemes
                .iter()
                .map(|s| s.sign_after(subject, 0).unwrap())
                .collect();
            let all_cert = full_verifier
                .assemble(
                    NonEmpty::try_new(all_atts.into_iter()).unwrap(),
                    &Sequential,
                )
                .unwrap();
            let all_light = super_tree.prove_certificate(all_cert).unwrap();
            let roundtrip =
                LightCertificate::<ed25519::PublicKey, WotsCBlake3W16, TreeLayout<1, 8>>::decode_cfg(
                    all_light.encode(),
                    &lc.certificate_codec_config(),
                )
                .unwrap();
            assert_eq!(roundtrip, all_light);
            assert!(lc.verify_certificate(&mut rng, subject, &roundtrip, &Sequential));
        }

        // Exercise depth-0 validator tree (n == 1) paired with a multi-chunk upper tree (NUM_ROOTS == 4).
        let TestSetup {
            schemes,
            verifier: full_verifier,
            ..
        } = setup::<WotsCBlake3W16, TreeLayout<4, 2>>(1);
        let super_tree = full_verifier.epoch_super_tree(&Sequential).unwrap();
        let lc = LightVerifier::<ed25519::PublicKey, WotsCBlake3W16, TreeLayout<4, 2>>::new(
            ns,
            super_tree.commitment(),
        );
        // Sign in chunk 2 (slot 8) so only the 2 chunk-tree siblings are needed.
        schemes[0].recover_slot(7);
        let att = schemes[0].sign_after(subject, 0).unwrap();
        let cert = full_verifier
            .assemble(non_empty![att], &Sequential)
            .unwrap();
        let light_cert = super_tree.prove_certificate(cert).unwrap();
        assert_eq!(light_cert.proof.proof.len(), 2);
        let decoded =
            LightCertificate::<ed25519::PublicKey, WotsCBlake3W16, TreeLayout<4, 2>>::decode_cfg(
                light_cert.encode(),
                &lc.certificate_codec_config(),
            )
            .unwrap();
        assert_eq!(decoded, light_cert);
        assert!(lc.verify_certificate(&mut rng, subject, &decoded, &Sequential));

        // Corrupting either chunk sibling must fail.
        let mut bad = decoded;
        bad.proof.proof[1] = <WotsCBlake3W16 as Variant>::Digest::EMPTY;
        assert!(!lc.verify_certificate(&mut rng, subject, &bad, &Sequential));
    }

    #[test]
    fn max_proof_hashes_matches_exhaustive_brute_force_and_handles_u32_max() {
        // Exhaustively verify max_proof_hashes_u128 against every active-chunk count k and verify
        // max_proof_hashes_for_committee against every signer count s.
        for n in [1u32, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 32, 33, 64, 100] {
            for r in [1u128, 2, 4, 8, 16, 32, 64, 128] {
                let mut exact_over_s = 0u128;
                for s in 1..=u128::from(n) {
                    let k_max = s.min(r);
                    let mut exact_k = 0u128;
                    for k in 1..=k_max {
                        let q = s / k;
                        let rem = s % k;
                        let val = rem * single_tree_max_hashes(u128::from(n), q + 1)
                            + (k - rem) * single_tree_max_hashes(u128::from(n), q);
                        exact_k = exact_k.max(single_tree_max_hashes(r, k) + val);
                    }
                    let fast = max_proof_hashes_u128(u128::from(n), s, r);
                    assert_eq!(fast, exact_k, "mismatch for n={n}, s={s}, r={r}");
                    exact_over_s = exact_over_s.max(exact_k);
                }

                // Compare against the typed helper for matching layouts.
                match r {
                    1 => assert_eq!(
                        max_proof_hashes_for_committee::<TreeLayout<1, 4>>(n) as u128,
                        exact_over_s
                    ),
                    4 => assert_eq!(
                        max_proof_hashes_for_committee::<TreeLayout<4, 4>>(n) as u128,
                        exact_over_s
                    ),
                    64 => assert_eq!(
                        max_proof_hashes_for_committee::<TreeLayout<64, 4>>(n) as u128,
                        exact_over_s
                    ),
                    _ => {}
                }
            }
        }

        // Verify overflow safety at u32::MAX (used by UnboundedCodec) and usize::MAX.
        let unbounded_67 = max_proof_hashes::<TreeLayout<4096, 5>>(u32::MAX as usize, 67);
        assert_eq!(unbounded_67, 67 * 32 + 67 * 12);
        let unbounded_1 = max_proof_hashes::<TreeLayout<4096, 5>>(u32::MAX as usize, 1);
        assert_eq!(unbounded_1, 32 + 12);
        let _ = max_proof_hashes::<TreeLayout<4096, 5>>(usize::MAX, u32::MAX as usize);
        let _ = max_proof_hashes_for_committee::<TreeLayout<4096, 5>>(u32::MAX);

        // Verify widest decodable CertificateProof and LightCertificate fit their size bounds.
        type V = WotsCBlake3W512;
        type E = TreeLayout<8, 3>;
        for n in [1u32, 4, 7, 16, 100] {
            let max_hashes = max_proof_hashes_for_committee::<E>(n);
            let proof = CertificateProof::<ed25519::PublicKey, V, E>::new(
                vec![
                    SignerProof {
                        identity: ed25519::PrivateKey::from_seed(1).public_key(),
                        label: [0u8; LABEL_LEN],
                    };
                    n as usize
                ],
                vec![<V as Variant>::Digest::EMPTY; max_hashes],
            );
            assert!(
                proof.encode_size() <= LightVerifier::<ed25519::PublicKey, V, E>::max_proof_size(n)
            );
            let cert = Certificate::<V, E> {
                signers: Signers::new(n, (0..n).map(Participant::new)).unwrap(),
                signatures: vec![
                    VoteSignature {
                        slot: 0,
                        signature: Signature::decode(Copying(&[0u8; Signature::<V>::SIZE][..]))
                            .unwrap(),
                        path: [PublicKey::zero(), PublicKey::zero(), PublicKey::zero()],
                        _epoch: PhantomData,
                    };
                    n as usize
                ],
            };
            let light = LightCertificate {
                certificate: cert,
                proof,
            };
            assert!(
                light.encode_size()
                    <= LightVerifier::<ed25519::PublicKey, V, E>::max_certificate_size(n)
            );
        }
    }

    #[test]
    fn light_client_single_chunk_2_chunk_and_all_distinct_chunks() {
        type V = WotsCBlake3W16;
        type E = TreeLayout<8, 2>;
        const N: usize = 10;
        const QUORUM: usize = 7;

        let mut rng = TestRng::new(808);
        let ns = b"test-wots-c-consensus";
        let TestSetup {
            schemes,
            verifier: full_verifier,
            ..
        } = setup::<V, E>(N);
        let super_tree = full_verifier.epoch_super_tree(&Sequential).unwrap();
        let lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, super_tree.commitment());
        let per_root = slots_per_root::<E>();

        let payload = Sha256Digest::from([0xabu8; 32]);
        let sub_one = TestSubject::Notarize {
            view: 1,
            payload: &payload,
        };
        let sub_two = TestSubject::Notarize {
            view: 2,
            payload: &payload,
        };
        let sub_many = TestSubject::Notarize {
            view: 3,
            payload: &payload,
        };

        // 1. All 7 signers in chunk 0 (slots 0..4).
        let atts_one: Vec<_> = schemes[..QUORUM]
            .iter()
            .map(|s| s.sign_after(sub_one, 0).unwrap())
            .collect();
        let cert_one = full_verifier
            .assemble(
                NonEmpty::try_new(atts_one.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();
        let light_one = super_tree.prove_certificate(cert_one).unwrap();
        assert!(light_one.proof.proof.len() <= max_proof_hashes::<E>(N, QUORUM));
        // Exactly 3 upper chunk siblings at the tail of the proof for 1 active chunk out of 8.
        let one_val_siblings = light_one.proof.proof.len() - 3;
        assert!(lc.verify_certificate(&mut rng, sub_one, &light_one, &Sequential));

        // Corrupt a validator sibling and a chunk sibling independently.
        let mut bad_val = light_one.clone();
        bad_val.proof.proof[0] = <V as Variant>::Digest::EMPTY;
        assert!(!lc.verify_certificate(&mut rng, sub_one, &bad_val, &Sequential));

        let mut bad_chunk = light_one.clone();
        bad_chunk.proof.proof[one_val_siblings] = <V as Variant>::Digest::EMPTY;
        assert!(!lc.verify_certificate(&mut rng, sub_one, &bad_chunk, &Sequential));

        // 2. Split 7 signers across 2 chunks (chunks 1 and 2).
        let mut atts_two = Vec::with_capacity(QUORUM);
        for (i, scheme) in schemes[..QUORUM].iter().enumerate() {
            let chunk = if i < 3 { 1 } else { 2 };
            scheme.recover_slot((chunk * per_root - 1) as u64);
            atts_two.push(scheme.sign_after(sub_two, 0).unwrap());
        }
        let cert_two = full_verifier
            .assemble(
                NonEmpty::try_new(atts_two.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();
        let light_two = super_tree.prove_certificate(cert_two).unwrap();
        assert!(light_two.proof.proof.len() <= max_proof_hashes::<E>(N, QUORUM));
        assert!(lc.verify_certificate(&mut rng, sub_two, &light_two, &Sequential));

        // 3. Spread 7 signers across 7 distinct chunks (chunks 1..=7, maximally distinct).
        let mut atts_many = Vec::with_capacity(QUORUM);
        for (i, scheme) in schemes[..QUORUM].iter().enumerate() {
            let chunk = i + 1;
            let slot = chunk * per_root + 1;
            scheme.recover_slot((slot - 1) as u64);
            atts_many.push(scheme.sign_after(sub_many, 0).unwrap());
        }
        let cert_many = full_verifier
            .assemble(
                NonEmpty::try_new(atts_many.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();
        let light_many = super_tree.prove_certificate(cert_many).unwrap();
        assert!(light_many.proof.proof.len() <= max_proof_hashes::<E>(N, QUORUM));
        assert!(lc.verify_certificate(&mut rng, sub_many, &light_many, &Sequential));

        // Cross-chunk forgery attempt: move a valid vote's slot into another chunk while keeping
        // the signature and proof unchanged.
        let mut cross_chunk = light_two.clone();
        cross_chunk.certificate.signatures[0].slot += per_root as u32;
        assert!(!lc.verify_certificate(&mut rng, sub_two, &cross_chunk, &Sequential));

        // Pooled batch verification across 1-chunk, 2-chunk, all-distinct-chunk and invalid proofs.
        assert_eq!(
            explore(|strategy| {
                lc.verify_certificates(
                    &mut rng,
                    &[
                        (sub_one, &light_one),
                        (sub_two, &light_two),
                        (sub_many, &light_many),
                        (sub_two, &cross_chunk),
                        (sub_one, &bad_chunk),
                    ],
                    strategy,
                )
            }),
            vec![true, true, true, false, false]
        );
    }

    #[test]
    fn light_client_proof_size_100_validators_67_signers_4096_roots() {
        type V = WotsCBlake3W256Balanced;
        type E = TreeLayout<4096, 5>;
        const N: usize = 100;
        const QUORUM: usize = 67;

        let mut rng = TestRng::new(10067);
        let ns = b"test-wots-c-consensus";

        // Build only the first active subtree per validator (32 keys each) so the 4096-root
        // registration and EpochSuperTree are real while keeping test runtime fast.
        let mut entries = Vec::with_capacity(N);
        let mut trees = Vec::with_capacity(N);
        for _ in 0..N {
            let id = ed25519::PrivateKey::random(&mut rng).public_key();
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            let tree = EpochTree::<V, E>::build_prefix(seed, label, 1, &Sequential);
            entries.push((id, tree.roots()));
            trees.push(tree);
        }
        let participants = BiMap::try_from(entries).unwrap();
        let mut schemes: Vec<_> = trees
            .into_iter()
            .map(|tree| Scheme::signer(ns, participants.clone(), tree).unwrap())
            .collect();
        schemes.sort_by_key(|s| s.generic.signer_index().unwrap().get());
        let full_verifier = Scheme::verifier(ns, participants);
        let super_tree = full_verifier.epoch_super_tree(&Sequential).unwrap();
        let lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, super_tree.commitment());

        let payload = Sha256Digest::from([0x11u8; 32]);
        let subject = TestSubject::Notarize {
            view: 1,
            payload: &payload,
        };

        // Sign a contiguous quorum (participants 0..67) in chunk 0.
        let atts: Vec<_> = schemes[..QUORUM]
            .iter()
            .map(|s| s.sign_after(subject, 0).unwrap())
            .collect();
        let cert = full_verifier
            .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
            .unwrap();
        let light_cert = super_tree.prove_certificate(cert).unwrap();

        // 0..67 in a 128-leaf chunk tree needs 5 participant siblings plus 12 upper chunk siblings.
        assert_eq!(SignerProof::<ed25519::PublicKey>::SIZE, 48);
        assert_eq!(light_cert.proof.proof.len(), 5 + 12);
        assert_eq!(light_cert.proof.encode_size(), 3_762);
        assert_eq!(light_cert.certificate.encode_size(), 23_873);
        assert_eq!(light_cert.encode_size(), 27_635);

        let decoded = LightCertificate::<ed25519::PublicKey, V, E>::decode_cfg(
            light_cert.encode(),
            &lc.certificate_codec_config(),
        )
        .unwrap();
        assert_eq!(decoded, light_cert);
        assert!(lc.verify_certificate(&mut rng, subject, &decoded, &Sequential));

        // Also check a spread 67-of-100 quorum in chunk 0 (indices where i % 3 != 2, plus 99).
        let spread_sub = TestSubject::Finalize {
            view: 1,
            payload: &payload,
        };
        let spread_atts: Vec<_> = schemes
            .iter()
            .enumerate()
            .filter(|(i, _)| i % 3 != 2)
            .take(QUORUM)
            .map(|(_, s)| s.sign_after(spread_sub, 0).unwrap())
            .collect();
        assert_eq!(spread_atts.len(), QUORUM);
        let spread_cert = full_verifier
            .assemble(
                NonEmpty::try_new(spread_atts.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();
        let spread_light = super_tree.prove_certificate(spread_cert).unwrap();
        assert!(spread_light.proof.proof.len() <= max_proof_hashes::<E>(N, QUORUM));
        assert!(spread_light.proof.encode_size() <= 5_554);
        assert!(lc.verify_certificate(&mut rng, spread_sub, &spread_light, &Sequential));
    }

    #[test]
    fn light_client_slot_major_height_zero_end_to_end() {
        type V = WotsCBlake3W256Balanced;
        type E = TreeLayout<64, 0>;
        const N: usize = 10;
        const QUORUM: usize = 7;

        let mut rng = TestRng::new(6400);
        let ns = b"test-wots-c-consensus";
        let TestSetup {
            schemes,
            verifier: full_verifier,
            ..
        } = setup::<V, E>(N);

        // HEIGHT=0 eliminates per-vote lower Merkle paths completely (4-byte slot + WOTS sig).
        assert_eq!(E::SUBTREE_HEIGHT, 0);
        assert_eq!(VoteSignature::<V, E>::SIZE, 4 + Signature::<V>::SIZE);

        let super_tree = full_verifier.epoch_super_tree(&Sequential).unwrap();
        assert_eq!(
            explore(|strategy| full_verifier
                .epoch_super_tree(strategy)
                .unwrap()
                .commitment()),
            super_tree.commitment()
        );
        let lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, super_tree.commitment());

        // Single-slot synchronized signing (all 7 signers use slot 0 -> chunk 0).
        let payload = Sha256Digest::from([0x22u8; 32]);
        let sub_sync = TestSubject::Notarize {
            view: 1,
            payload: &payload,
        };
        let sync_atts: Vec<_> = schemes[..QUORUM]
            .iter()
            .map(|s| s.sign_after(sub_sync, 0).unwrap())
            .collect();
        let sync_cert = full_verifier
            .assemble(
                NonEmpty::try_new(sync_atts.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();
        let sync_light = super_tree.prove_certificate(sync_cert).unwrap();
        assert!(sync_light.proof.proof.len() <= max_proof_hashes::<E>(N, QUORUM));
        let decoded_sync = LightCertificate::<ed25519::PublicKey, V, E>::decode_cfg(
            sync_light.encode(),
            &lc.certificate_codec_config(),
        )
        .unwrap();
        assert_eq!(decoded_sync, sync_light);
        assert!(lc.verify_certificate(&mut rng, sub_sync, &decoded_sync, &Sequential));

        // Multi-slot signing across distinct slots (each slot is its own chunk when HEIGHT == 0).
        let sub_async = TestSubject::Finalize {
            view: 2,
            payload: &payload,
        };
        let mut async_atts = Vec::with_capacity(QUORUM);
        for (i, scheme) in schemes[..QUORUM].iter().enumerate() {
            let slot = (i * 5 + 3) as u64;
            scheme.recover_slot(slot - 1);
            async_atts.push(scheme.sign_after(sub_async, 0).unwrap());
        }
        let async_cert = full_verifier
            .assemble(
                NonEmpty::try_new(async_atts.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();
        let async_light = super_tree.prove_certificate(async_cert).unwrap();
        assert!(async_light.proof.proof.len() <= max_proof_hashes::<E>(N, QUORUM));
        let decoded_async = LightCertificate::<ed25519::PublicKey, V, E>::decode_cfg(
            async_light.encode(),
            &lc.certificate_codec_config(),
        )
        .unwrap();
        assert_eq!(decoded_async, async_light);
        assert!(lc.verify_certificate(&mut rng, sub_async, &decoded_async, &Sequential));

        // Mutating either a participant sibling or the upper slot-tree sibling must fail.
        let mut bad_val = decoded_sync.clone();
        bad_val.proof.proof[0] = <V as Variant>::Digest::EMPTY;
        assert!(!lc.verify_certificate(&mut rng, sub_sync, &bad_val, &Sequential));

        let mut bad_slot = decoded_sync;
        let last = bad_slot.proof.proof.len() - 1;
        bad_slot.proof.proof[last] = <V as Variant>::Digest::EMPTY;
        assert!(!lc.verify_certificate(&mut rng, sub_sync, &bad_slot, &Sequential));
    }

    #[test]
    fn subtree_mismatch_fails_closed_and_from_roots_rejects_empty_prefix() {
        // Keep the seed and label fixed while changing which roots are registered.
        let seed = [0x5Au8; SEED_LEN];
        let label: Label = [0xA5u8; 16];

        // An empty commitment can occupy an inactive position. Restoring the full tree would enable
        // that slot range and must fail.
        let prefix_tree = EpochTree::<WotsCBlake3W16, TreeLayout<2, 3>>::build_prefix(
            seed,
            label,
            1,
            &Sequential,
        );
        let prefix_roots = prefix_tree.roots();
        assert!(
            EpochTree::<WotsCBlake3W16, TreeLayout<2, 3>>::from_roots(seed, prefix_roots.clone())
                .is_none()
        );
        assert!(
            EpochTree::<WotsCBlake3W16, TreeLayout<2, 3>>::from_roots_prefix(seed, prefix_roots, 1)
                .is_some()
        );

        // Change the second root without changing the first.
        let full = EpochTree::<WotsCBlake3W16, TreeLayout<2, 3>>::build(seed, label);
        let mut corrupted_roots = full.roots();
        let mut bad_root_bytes = corrupted_roots.roots[1].as_ref().to_vec();
        bad_root_bytes[0] ^= 0xFF;
        corrupted_roots.roots[1] = PublicKey::decode(Copying(bad_root_bytes.as_slice()))
            .expect("changing one byte must preserve the key width");

        // Restoring the first subtree must succeed before the second root is checked.
        let corrupted_tree =
            EpochTree::<WotsCBlake3W16, TreeLayout<2, 3>>::from_roots(seed, corrupted_roots)
                .expect("the first subtree must still match");
        let signer = SignerState::new(Participant::new(0), corrupted_tree);
        let digest = [0x11u8; 32].into();

        // All eight slots in subtree 0 remain usable.
        for expected_slot in 0..8u32 {
            let sig = signer
                .sign_digest(None, &digest)
                .expect("each slot in the first subtree must sign");
            assert_eq!(sig.slot, expected_slot);
        }

        // The first attempt in subtree 1 detects the mismatch and disables further signing.
        assert!(signer.sign_digest(None, &digest).is_none());
        assert_eq!(signer.next_slot(), 16);
        assert!(signer.sign_digest(None, &digest).is_none());
        assert_eq!(signer.next_slot(), 16);

        // Repeat with HEIGHT = 0 (pure slot-major): restored slot 1 mismatch must fail closed.
        let full_h0 = EpochTree::<WotsCBlake3W16, TreeLayout<2, 0>>::build(seed, label);
        let mut bad_h0_roots = full_h0.roots();
        let mut bad_h0_bytes = bad_h0_roots.roots[1].as_ref().to_vec();
        bad_h0_bytes[0] ^= 0xFF;
        bad_h0_roots.roots[1] = PublicKey::decode(Copying(bad_h0_bytes.as_slice()))
            .expect("changing one byte must preserve the key width");
        let corrupted_h0 =
            EpochTree::<WotsCBlake3W16, TreeLayout<2, 0>>::from_roots(seed, bad_h0_roots)
                .expect("slot 0 must still match");
        let signer_h0 = SignerState::new(Participant::new(0), corrupted_h0);
        assert!(signer_h0.sign_digest(Some(0), &digest).is_some());
        assert!(signer_h0.sign_digest(Some(1), &digest).is_none());
        assert_eq!(signer_h0.next_slot(), 2);
        assert!(signer_h0.sign_digest(Some(0), &digest).is_none());
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        type Epoch2p4Roots2 = TreeLayout<2, 3>;

        commonware_conformance::conformance_tests! {
            CodecConformance<VoteSignature<WotsCBlake3W2048, Epoch2p4Roots2>> => 64,
            CodecConformance<Certificate<WotsCBlake3W2048, Epoch2p4Roots2>> => 64,
            CodecConformance<VoteSignature<WotsCBlake3W1024, Epoch2p4Roots2>> => 64,
            CodecConformance<Certificate<WotsCBlake3W1024, Epoch2p4Roots2>> => 64,
            CodecConformance<EpochRoots<WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<EpochRegistration<ed25519::PublicKey, WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<VoteSignature<WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<Certificate<WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<EpochRoots<WotsCBlake3W256, Epoch2p4Roots2>> => 64,
            CodecConformance<EpochRegistration<ed25519::PublicKey, WotsCBlake3W256, Epoch2p4Roots2>> => 64,
            CodecConformance<VoteSignature<WotsCBlake3W256, Epoch2p4Roots2>> => 64,
            CodecConformance<Certificate<WotsCBlake3W256, Epoch2p4Roots2>> => 64,
            CodecConformance<EpochCommitment<Sha256Digest>> => 64,
            CodecConformance<SignerProof<ed25519::PublicKey>> => 64,
            CodecConformance<CertificateProof<ed25519::PublicKey, WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<LightCertificate<ed25519::PublicKey, WotsCBlake3W512, Epoch2p4Roots2>> => 64,
        }
    }
}
