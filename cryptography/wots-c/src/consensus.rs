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
//! ```text
//!   subject + signer identity + label + VoteSignature
//!                        |
//!                        v
//!                     K(slot)
//!                        |  SUBTREE_HEIGHT siblings from the vote
//!                        v
//!                       R_r  <- full validators compare with registered root r
//!                        |  log2(NUM_ROOTS) addressed V::N-byte siblings per signer
//!                        v
//!              root of the signer's roots
//!                        |  bind participant index, identity and label
//!                        v
//!                 validator leaf
//!                        |  shared multiproof for the signing validators
//!                        v
//!                validator tree root
//!                        |  bind chain parameters, tree dimensions and participant count
//!                        v
//!                 epoch super-root
//! ```
//!
//! Each internal node in a validator's upper roots tree is truncated to `V::N` bytes and
//! addressed by `(participant_idx, label, height, node_idx)`. This preserves `8 * V::N`-bit
//! second-preimage resistance for honest validators while halving per-signer upper paths on
//! 16-byte profiles. On `N = 16` profiles with `NUM_ROOTS >= 2`, a Byzantine validator can search
//! `2^64` sibling pairs at registration to collide a node in its own roots tree and produce a vote
//! accepted by a light verifier but rejected by full validators (the same `2^64` self-collision
//! boundary as the `V::N`-byte lower subtree). Honest unforgeability and Simplex finalization
//! safety remain at 128 bits, and `N = 32` or `NUM_ROOTS == 1` gives 128-bit collision resistance.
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
use alloc::{collections::BTreeSet, sync::Arc, vec, vec::Vec};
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
    Faults, Participant, Widen,
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{Map, Quorum, Set},
};
#[cfg(not(feature = "std"))]
use core::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use core::{
    fmt::{self, Debug},
    hash::Hash,
    marker::PhantomData,
    num::{NonZeroU32, NonZeroUsize},
    ops::Range,
};
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{collections::BTreeSet, sync::Arc, vec, vec::Vec};

/// Binds each subtree parent to its position and the epoch label.
const DOMAIN_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_NODE";

/// Separates signed root registrations from signed votes.
const DOMAIN_REGISTRATION: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_REGISTRATION";

/// Binds a subject to the signing identity and the epoch tree dimensions.
const DOMAIN_VOTE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_VOTE";

/// Marks a subtree with no signing keys in a partial tree.
const DOMAIN_EMPTY_ROOT: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_EMPTY_ROOT";

/// Combines siblings within one validator's tree of roots, bound to participant index, label,
/// height and node index.
const DOMAIN_LC_ROOT_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_ROOT_NODE";

/// Commits the identity, index, label and roots of one validator.
const DOMAIN_LC_VALIDATOR_LEAF: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_VALIDATOR_LEAF";

/// Pads the validator tree without inventing signing identities.
const DOMAIN_LC_EMPTY_LEAF: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_EMPTY_LEAF";

/// Combines siblings in the committee tree.
const DOMAIN_LC_SUPER_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_SUPER_NODE";

/// Commits the WOTS+C parameters and unpadded committee size with the validator tree root.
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
    /// Constructs `EpochRoots` from `label` and `E::NUM_ROOTS` subtree roots.
    ///
    /// # Panics
    ///
    /// Panics if `roots.len() != E::NUM_ROOTS`.
    pub fn new(label: Label, roots: Vec<PublicKey<V>>) -> Self {
        assert_eq!(
            roots.len(),
            E::NUM_ROOTS,
            "roots length must equal E::NUM_ROOTS"
        );
        Self {
            label,
            roots,
            _epoch: PhantomData,
        }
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
        Self::build_roots(seed, label, E::NUM_ROOTS, strategy)
    }

    /// Builds `active_roots` subtrees and fills unused entries with distinct empty commitments. The
    /// registration keeps its full encoded size. Only the first
    /// `active_roots * (E::SLOTS / E::NUM_ROOTS)` slots can sign.
    ///
    /// # Panics
    ///
    /// Panics if `active_roots` exceeds `E::NUM_ROOTS`.
    pub fn build_prefix(
        seed: [u8; SEED_LEN],
        label: Label,
        active_roots: NonZeroUsize,
        strategy: &impl Strategy,
    ) -> Self {
        Self::build_roots(seed, label, active_roots.get(), strategy)
    }

    /// Builds the first `active_roots` subtrees and pads the rest with empty commitments.
    fn build_roots(
        seed: [u8; SEED_LEN],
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

        // Keep the first subtree ready for signing when caching is enabled.
        let initial_subtree = FlatSubtree::<V, E>::build(&seed, label, 0);
        let mut roots = Vec::with_capacity(E::NUM_ROOTS);
        roots.push(initial_subtree.root());

        // Only the roots of the other active subtrees need to survive construction.
        if active_roots > 1 {
            let rest: Vec<usize> = (1..active_roots).collect();
            let tail_roots =
                strategy.map_collect_vec(&rest, |&r| compute_subtree_root::<V, E>(&seed, label, r));
            roots.extend(tail_roots);
        }

        // Inactive entries still commit to the label and their own position.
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

    /// Restores a full tree from its seed and registered roots. Returns `None` for an empty
    /// commitment or a mismatch in the first subtree. The signer checks each later subtree before
    /// using it.
    pub fn from_roots(seed: [u8; SEED_LEN], roots: EpochRoots<V, E>) -> Option<Self> {
        Self::from_roots_count(seed, roots, E::NUM_ROOTS)
    }

    /// Restores a tree with signing limited to the first `active_roots` subtrees. Returns `None` if
    /// any active root is an empty commitment or the first subtree disagrees with its registration.
    ///
    /// # Panics
    ///
    /// Panics if `active_roots` exceeds `E::NUM_ROOTS`.
    pub fn from_roots_prefix(
        seed: [u8; SEED_LEN],
        roots: EpochRoots<V, E>,
        active_roots: NonZeroUsize,
    ) -> Option<Self> {
        Self::from_roots_count(seed, roots, active_roots.get())
    }

    /// Restores a tree for the first `active_roots` subtrees after validating the root list.
    fn from_roots_count(
        seed: [u8; SEED_LEN],
        roots: EpochRoots<V, E>,
        active_roots: usize,
    ) -> Option<Self> {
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
        assert_eq!(
            roots.roots.len(),
            E::NUM_ROOTS,
            "roots length must equal E::NUM_ROOTS"
        );

        // A shorter prefix may exclude published roots, but cannot activate an empty one.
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
            #[cfg(feature = "std")]
            initial_subtree,
            _epoch: PhantomData,
        })
    }

    /// Returns the public [EpochRoots] committed to by this tree.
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

impl<V: Variant, E: EpochConfig> VoteSignature<V, E> {
    /// Constructs a vote signature for `slot` in `0..E::SLOTS`.
    ///
    /// # Panics
    ///
    /// Panics if `slot >= E::SLOTS`.
    pub fn new(slot: u32, signature: Signature<V>, path: E::Path<PublicKey<V>>) -> Self {
        assert!(
            Widen::widen(slot) < E::SLOTS,
            "slot must be less than E::SLOTS"
        );
        Self {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        }
    }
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

/// A non-empty signer bitmap paired with one [VoteSignature] per set bit.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Certificate<V: Variant, E: EpochConfig> {
    signers: Signers,
    signatures: Vec<VoteSignature<V, E>>,
}

impl<V: Variant, E: EpochConfig> Certificate<V, E> {
    /// Pairs each set bit in `signers` with a vote signature in ascending participant order.
    ///
    /// # Panics
    ///
    /// Panics if `signers` is empty or `signatures.len() != signers.count()`.
    pub fn new(signers: Signers, signatures: Vec<VoteSignature<V, E>>) -> Self {
        let count = signers.count();
        assert!(count != 0, "certificate must have at least one signer");
        assert_eq!(
            signatures.len(),
            count,
            "signature count must match signer count"
        );
        Self {
            signers,
            signatures,
        }
    }

    /// Returns the bitmap of participants who signed this certificate.
    pub const fn signers(&self) -> &Signers {
        &self.signers
    }

    /// Returns the per-signer vote signatures in ascending participant order matching
    /// [Self::signers].
    pub fn signatures(&self) -> &[VoteSignature<V, E>] {
        &self.signatures
    }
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
        let next_leaves = if active_roots > 1 {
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
            if requested.is_none() {
                guard.next_slot += 1;
            }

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
            (slot, path)
        };

        #[cfg(not(feature = "std"))]
        let (slot, path) = {
            // Without a cache, only counter reservations need an atomic update.
            let slot = match requested {
                Some(slot) if self.next_slot() < u64::from(self.max_slots) => slot,
                Some(_) => return None,
                None => self
                    .next_slot
                    .try_update(AtomicOrdering::SeqCst, AtomicOrdering::SeqCst, |cur| {
                        (cur < self.max_slots).then(|| cur + 1)
                    })
                    .ok()?,
            };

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
            (slot, subtree.merkle_path(leaf_idx))
        };

        // The slot and its path are private to this attempt.
        let signature = self.seed.expose(|s| {
            PreparedKey::<V>::sign_stateless_digest(s, self.label, u64::from(slot), digest)
        });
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
    ///
    /// Returns `None` if `tree` is not a full tree, `participants` contains duplicate registered
    /// root sets, or `tree` does not match a registered participant.
    pub fn new(
        namespace: &[u8],
        participants: &Map<P, Option<EpochRoots<V, E>>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        committee_size(participants.len())?;
        if tree.max_slots() != E::SLOTS {
            return None;
        }
        let roots = participants.values();
        if !has_unique_roots(roots) {
            return None;
        }
        let index = signer_index(roots, &tree)?;
        let identity = participants.keys().get(usize::from(index))?.clone();
        Some(Self {
            identity,
            signer: SignerState::new(index, tree),
            namespace: N::derive(namespace),
            spent: BitMap::zeroes(Widen::widen(E::SLOTS)),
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

/// Rejects duplicate registered root sets while ignoring unregistered (`None`) positions.
fn has_unique_roots<V: Variant, E: EpochConfig>(roots: &[Option<EpochRoots<V, E>>]) -> bool {
    let mut seen = BTreeSet::new();
    roots.iter().flatten().all(|r| seen.insert(r))
}

#[inline(always)]
fn committee_size(participants: usize) -> Option<NonZeroU32> {
    NonZeroU32::new(u32::try_from(participants).ok()?)
}

/// Finds the participant index whose entire registered root set matches `tree`.
/// Two validators can share one subtree root, so the whole registration identifies the signer.
fn signer_index<V: Variant, E: EpochConfig>(
    roots: &[Option<EpochRoots<V, E>>],
    tree: &EpochTree<V, E>,
) -> Option<Participant> {
    roots
        .iter()
        .position(|r| {
            r.as_ref().is_some_and(|registered| {
                registered.label == tree.label && registered.roots == tree.roots
            })
        })
        .map(Participant::from_usize)
}

/// A WOTS+C committee with identity keys `P`, variant `V`, epoch tree `E` and subject namespace
/// `N`.
#[derive(Clone)]
pub struct Generic<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> {
    committee_size: NonZeroU32,
    participants: Arc<Map<P, Option<EpochRoots<V, E>>>>,
    signer: Option<Arc<SignerState<V, E>>>,
    namespace: N,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> fmt::Debug
    for Generic<P, V, E, N>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generic")
            .field("committee_size", &self.committee_size)
            .field("participants", self.participants.keys())
            .field("signer", &self.signer_index())
            .finish_non_exhaustive()
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> Generic<P, V, E, N> {
    /// Creates a signer for the participant whose label and full root list match `tree`.
    ///
    /// Returns `None` if [Self::verifier] would, or if `tree` does not match a registered
    /// participant.
    pub fn signer(
        namespace: &[u8],
        participants: Map<P, Option<EpochRoots<V, E>>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        let mut scheme = Self::verifier(namespace, participants)?;
        let index = signer_index(scheme.participants.values(), &tree)?;
        scheme.signer = Some(Arc::new(SignerState::new(index, tree)));
        Some(scheme)
    }

    /// Creates a read-only verifier when zero or more participants registered WOTS+C roots.
    ///
    /// Returns `None` if `participants` is empty, exceeds `u32::MAX`, or any two registered root
    /// sets are identical. Collectors should reject duplicate root sets as registrations arrive.
    pub fn verifier(
        namespace: &[u8],
        participants: Map<P, Option<EpochRoots<V, E>>>,
    ) -> Option<Self> {
        let committee_size = committee_size(participants.len())?;
        if !has_unique_roots(participants.values()) {
            return None;
        }
        Some(Self {
            committee_size,
            participants: Arc::new(participants),
            signer: None,
            namespace: N::derive(namespace),
        })
    }

    /// Returns whether `signer` registered WOTS+C roots in this committee.
    pub fn has_roots(&self, signer: Participant) -> bool {
        self.participants
            .values()
            .get(usize::from(signer))
            .is_some_and(Option::is_some)
    }

    /// Opens a [SlotSigner] for `tree` under this committee's namespace and registered roots.
    pub fn slot_signer(&self, tree: EpochTree<V, E>) -> Option<SlotSigner<P, V, E, N>> {
        if tree.max_slots() != E::SLOTS {
            return None;
        }
        let index = signer_index(self.participants.values(), &tree)?;
        let identity = self.participants.keys().get(usize::from(index))?.clone();
        Some(SlotSigner {
            identity,
            signer: SignerState::new(index, tree),
            namespace: self.namespace.clone(),
            spent: BitMap::zeroes(Widen::widen(E::SLOTS)),
        })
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
        let signer_pk = self.participants.keys().get(signer.index.into())?;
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
        let (Some(signer_pk), Some(Some(roots))) = (
            self.participants.keys().get(idx),
            self.participants.values().get(idx),
        ) else {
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
            let (Some(signer_pk), Some(Some(roots))) = (
                self.participants.keys().get(idx),
                self.participants.values().get(idx),
            ) else {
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
            if !self.has_roots(att.signer) {
                return Err(AssemblyError::UnknownSigner(att.signer));
            }
            if !seen.insert(att.signer) {
                return Err(AssemblyError::DuplicateSigner(att.signer));
            }
            let Some(vote) = att.signature.get().cloned() else {
                return Err(AssemblyError::MalformedSignature(att.signer));
            };
            if Widen::widen(vote.slot) >= E::SLOTS {
                return Err(AssemblyError::MalformedSignature(att.signer));
            }
            entries.push((att.signer, vote));
        }

        // Count only distinct registered signers toward the quorum.
        let quorum_u32 = F::quorum(self.committee_size);
        let quorum: usize = Widen::widen(quorum_u32);
        if entries.len() < quorum {
            return Err(AssemblyError::InsufficientAttestations(
                quorum_u32,
                u32::try_from(entries.len())
                    .expect("the number of entries below quorum must fit in u32"),
            ));
        }

        // The bitmap enumerates signers in index order, so the signatures must follow that order.
        entries.sort_by_key(|(signer, _)| *signer);
        let signers = Signers::new(self.committee_size.get(), entries.iter().map(|(s, _)| *s))?;
        let signatures = entries.into_iter().map(|(_, v)| v).collect();

        Ok(Certificate {
            signers,
            signatures,
        })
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
        let quorum: usize = Widen::widen(self.participants.keys().quorum::<F>());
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
            let (Some(signer_pk), Some(Some(roots))) = (
                self.participants.keys().get(idx),
                self.participants.values().get(idx),
            ) else {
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
        let n: usize = Widen::widen(participants);
        Signers::max_encode_size(participants)
            .saturating_add(n.saturating_mul(VoteSignature::<V, E>::SIZE))
    }

    /// Bounded certificate codec config matching this scheme's participant count.
    pub fn certificate_codec_config(&self) -> usize {
        self.participants.len()
    }

    /// Unbounded certificate codec config for trusted local storage.
    pub const fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }

    /// Builds an [EpochSuperTree] committing all participants for light-client proofs.
    /// Unregistered positions hash to empty validator leaves.
    pub fn epoch_super_tree(&self, strategy: &impl Strategy) -> Option<EpochSuperTree<P, V, E>> {
        EpochSuperTree::build_slice(
            self.participants.keys(),
            self.participants.values(),
            strategy,
        )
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

    // Each signer contributes at most one sibling per level. Each proof node also covers at least
    // one distinct leaf outside the signing set.
    let depth = (max_participants - 1).ilog2() as usize + 1;
    let by_depth = signers.saturating_mul(depth);

    // Each sibling pair contributes at most one proof hash. If neither leaf signs, a single
    // ancestor can cover the pair.
    max_participants
        .checked_next_power_of_two()
        .map_or(by_depth, |padded| {
            (padded / 2)
                .min(padded.saturating_sub(signers))
                .min(by_depth)
        })
}

#[inline]
fn hash_root_node<V: Variant>(
    participant_idx: u32,
    label: &Label,
    height: u8,
    node_idx: u32,
    left: &[u8],
    right: &[u8],
) -> [u8; MAX_N] {
    V::Suite::hash_n(
        &[
            DOMAIN_LC_ROOT_NODE,
            &participant_idx.to_le_bytes(),
            label,
            &[height],
            &node_idx.to_le_bytes(),
            &left[..V::N],
            &right[..V::N],
        ],
        V::N,
    )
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
fn hash_validator_leaf<P: IdentityPublicKey, V: Variant>(
    participant_idx: u32,
    identity: &P,
    label: &Label,
    roots_root: &[u8],
) -> V::Digest {
    // Length-prefix the identity separately from its label and root commitment.
    let id_bytes = identity.encode();
    let mut prefix = [0u8; MAX_U64_VARINT_SIZE];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(id_bytes.len() as u64).write(&mut cursor);
        MAX_U64_VARINT_SIZE - cursor.len()
    };
    V::Hasher::hash(&[
        DOMAIN_LC_VALIDATOR_LEAF,
        &participant_idx.to_le_bytes(),
        &prefix[..prefix_len],
        id_bytes.as_ref(),
        label,
        &roots_root[..V::N],
    ])
}

#[inline]
fn hash_empty_validator_leaf<V: Variant>(leaf_idx: u32) -> V::Digest {
    V::Hasher::hash(&[DOMAIN_LC_EMPTY_LEAF, &leaf_idx.to_le_bytes()])
}

#[inline]
fn hash_super_root<V: Variant, E: EpochConfig>(
    participants: NonZeroU32,
    validator_tree_root: &V::Digest,
) -> V::Digest {
    let params = const { parameters::<V, E>() };
    V::Hasher::hash(&[
        DOMAIN_LC_SUPER_ROOT,
        &params,
        &participants.get().to_le_bytes(),
        validator_tree_root,
    ])
}

/// Builds a validator's addressed binary Merkle tree over its registered `roots`.
/// A single root is its own commitment.
///
/// ```text
///   index     0       1 .. m      m .. 2*m
///            unused   parents      roots
///   root = nodes[1]
/// ```
fn build_roots_tree<V: Variant>(
    participant_idx: u32,
    label: &Label,
    roots: &[PublicKey<V>],
) -> Vec<PublicKey<V>> {
    let m = roots.len();
    debug_assert!(m.is_power_of_two());
    let mut nodes = vec![PublicKey::zero(); 2 * m];
    nodes[m..].clone_from_slice(roots);
    let depth = m.trailing_zeros() as usize;

    // A node at index k has children 2*k and 2*k + 1, so each level can be built in place.
    for h in 1..=depth {
        let count = m >> h;
        let start = count;
        for idx in 0..count {
            let k = start + idx;
            let parent = hash_root_node::<V>(
                participant_idx,
                label,
                h as u8,
                idx as u32,
                nodes[2 * k].as_ref(),
                nodes[2 * k + 1].as_ref(),
            );
            nodes[k] = PublicKey::decode(Copying(&parent[..V::N]))
                .expect("a root tree node must have the public key width");
        }
    }
    nodes
}

/// Builds the committee's binary Merkle tree over `m` validator leaves. A single leaf is its own
/// root.
///
/// ```text
///   index     0       1 .. m      m .. 2*m
///            unused   parents      leaves
///   root = nodes[1]
/// ```
fn build_validator_tree<H: Hasher>(leaves: &[H::Digest]) -> Vec<H::Digest> {
    let m = leaves.len();
    debug_assert!(m.is_power_of_two());
    let mut nodes = vec![H::Digest::EMPTY; 2 * m];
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
            nodes[k] = hash_super_node::<H>(h as u8, idx as u32, &left, &right);
        }
    }
    nodes
}

fn extract_single_proof<T: Clone>(tree: &[T], leaf_idx: usize) -> Vec<T> {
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

fn eval_roots_proof<V: Variant>(
    participant_idx: u32,
    label: &Label,
    mut cur: [u8; MAX_N],
    mut idx: u32,
    path: &[PublicKey<V>],
) -> [u8; MAX_N] {
    for (h, sib) in path.iter().enumerate() {
        let is_right = (idx & 1) == 1;
        idx >>= 1;
        cur = if is_right {
            hash_root_node::<V>(
                participant_idx,
                label,
                (h + 1) as u8,
                idx,
                sib.as_ref(),
                &cur[..V::N],
            )
        } else {
            hash_root_node::<V>(
                participant_idx,
                label,
                (h + 1) as u8,
                idx,
                &cur[..V::N],
                sib.as_ref(),
            )
        };
    }
    cur
}

/// Generates a canonical deduplicated Merkle multiproof for strictly ascending leaf `indices`.
fn prove_validator_multiproof<D: Digest>(tree: &[D], indices: &[u32]) -> Vec<D> {
    let m = tree.len() / 2;
    let depth = m.trailing_zeros() as usize;
    let mut cur: Vec<u32> = indices.to_vec();
    let mut next = Vec::with_capacity(cur.len());
    let mut proof = Vec::new();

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
    proof
}

/// Reconstructs the root from leaves in strictly increasing index order. Returns `None` if a leaf
/// is missing, the paths do not converge or the proof has too few or too many siblings.
fn verify_validator_multiproof<H: Hasher>(
    depth: usize,
    leaves: &[Option<(u32, H::Digest)>],
    proof: &[H::Digest],
) -> Option<H::Digest> {
    // An empty set or a failed vote cannot authenticate the committee root.
    if leaves.is_empty() {
        return None;
    }
    let mut cur = leaves.iter().copied().collect::<Option<Vec<_>>>()?;
    let mut next = Vec::with_capacity(cur.len());
    let mut proof_iter = proof.iter();

    // Combine adjacent siblings before taking any missing hash from the proof.
    for h in 0..depth {
        let height = (h + 1) as u8;
        next.clear();
        let mut i = 0;
        while i < cur.len() {
            let (idx, hash) = cur[i];
            if (idx & 1) == 0 && i + 1 < cur.len() && cur[i + 1].0 == idx + 1 {
                let parent = hash_super_node::<H>(height, idx >> 1, &hash, &cur[i + 1].1);
                next.push((idx >> 1, parent));
                i += 2;
            } else {
                let sib = proof_iter.next()?;
                let parent = if (idx & 1) == 0 {
                    hash_super_node::<H>(height, idx >> 1, &hash, sib)
                } else {
                    hash_super_node::<H>(height, idx >> 1, sib, &hash)
                };
                next.push((idx >> 1, parent));
                i += 1;
            }
        }
        core::mem::swap(&mut cur, &mut next);
    }

    // All indices must converge on the root and consume the proof exactly.
    if proof_iter.next().is_some() || cur.len() != 1 || cur[0].0 != 0 {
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

/// Opens one subtree root against the commitment to a signer's registered roots.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SignerProof<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    /// Signer's identity public key.
    pub identity: P,
    /// Per-epoch WOTS+C domain-separation label.
    pub label: Label,

    /// Addressed `V::N`-byte sibling nodes from the indexed subtree root to the commitment to all
    /// registered roots.
    roots_path: Vec<PublicKey<V>>,

    /// Fixes the expected depth of the path between registered roots.
    _epoch: PhantomData<E>,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> SignerProof<P, V, E> {
    /// Constructs a signer proof with one sibling per level of the signer's root tree.
    ///
    /// # Panics
    ///
    /// Panics if `roots_path.len() != roots_tree_depth::<E>()`.
    pub fn new(identity: P, label: Label, roots_path: Vec<PublicKey<V>>) -> Self {
        assert_eq!(
            roots_path.len(),
            roots_tree_depth::<E>(),
            "roots_path length must equal roots tree depth"
        );
        Self {
            identity,
            label,
            roots_path,
            _epoch: PhantomData,
        }
    }

    /// Returns the Merkle path from the vote's subtree root `R_r` to this validator's root hash.
    pub fn roots_path(&self) -> &[PublicKey<V>] {
        &self.roots_path
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Write for SignerProof<P, V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.identity.write(buf);
        buf.put_slice(&self.label);
        for node in &self.roots_path {
            node.write(buf);
        }
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Read for SignerProof<P, V, E> {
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

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> FixedSize for SignerProof<P, V, E> {
    const SIZE: usize = P::SIZE + crate::LABEL_LEN + roots_tree_depth::<E>() * PublicKey::<V>::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, V: Variant, E: EpochConfig> arbitrary::Arbitrary<'a>
    for SignerProof<P, V, E>
where
    P: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let identity = u.arbitrary()?;
        let label = u.arbitrary()?;
        let roots_path = (0..roots_tree_depth::<E>())
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        Ok(Self {
            identity,
            label,
            roots_path,
            _epoch: PhantomData,
        })
    }
}

/// Opens each signer's subtree root and shares one validator multiproof across the [Certificate].
/// Each signer's root path uses addressed `V::N`-byte nodes while the shared committee multiproof
/// uses the variant's full digest, independent of the payload digest.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CertificateProof<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    /// Per-signer openings in ascending participant order matching `certificate.signers`.
    pub signers: Vec<SignerProof<P, V, E>>,
    /// Siblings needed to reconstruct the validator tree from all signing leaves.
    pub validator_proof: Vec<V::Digest>,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Write for CertificateProof<P, V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.signers.write(buf);
        self.validator_proof.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EncodeSize for CertificateProof<P, V, E> {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.validator_proof.encode_size()
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> CertificateProof<P, V, E> {
    /// Constructs a proof from per-signer openings and shared validator multiproof siblings.
    pub const fn new(signers: Vec<SignerProof<P, V, E>>, validator_proof: Vec<V::Digest>) -> Self {
        Self {
            signers,
            validator_proof,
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

        // Bound the shared siblings by both committee size and signer count.
        let max_hashes = max_validator_proof_hashes(max_participants, signers.len());
        let proof_len = usize::read_cfg(buf, &RangeCfg::from(0..=max_hashes))?;
        let validator_proof = commonware_codec::util::read_fixed_vec(buf, proof_len, &())?;
        Ok(Self {
            signers,
            validator_proof,
        })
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
        let len = u.int_in_range(0..=max_validator_proof_hashes(8, count))?;
        let validator_proof = (0..len)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        Ok(Self {
            signers,
            validator_proof,
        })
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

#[derive(Clone, Debug)]
struct ValidatorOpening<P: IdentityPublicKey, V: Variant> {
    identity: P,
    label: Label,
    root_tree: Vec<PublicKey<V>>,
}

/// A full node's commitment to the committee. Retains the trees needed to produce
/// [CertificateProof]s against the [EpochCommitment].
#[derive(Clone, Debug)]
pub struct EpochSuperTree<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    commitment: EpochCommitment<V::Digest>,
    signers: Vec<Option<ValidatorOpening<P, V>>>,
    validator_tree: Vec<V::Digest>,
    _phantom: PhantomData<(V, E)>,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EpochSuperTree<P, V, E> {
    /// Builds a commitment when zero or more participants registered WOTS+C roots.
    ///
    /// Unregistered positions hash to empty validator leaves. Returns `None` if the committee is
    /// empty, any two registered root sets are identical, its size exceeds `u32::MAX` or the
    /// padded tree's node count overflows `usize`.
    pub fn build(
        participants: &Map<P, Option<EpochRoots<V, E>>>,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        let roots = participants.values();
        if !has_unique_roots(roots) {
            return None;
        }
        Self::build_slice(participants.keys(), roots, strategy)
    }

    fn build_slice(
        participants: &Set<P>,
        roots: &[Option<EpochRoots<V, E>>],
        strategy: &impl Strategy,
    ) -> Option<Self> {
        // The padded tree needs room for both the leaves and the internal nodes.
        let n = participants.len();
        assert_eq!(roots.len(), n, "roots length must match participant count");
        let count = NonZeroU32::new(n.try_into().ok()?)?;
        let padded = n.checked_next_power_of_two()?;
        padded.checked_mul(2)?;

        let entries: Vec<_> = participants
            .iter()
            .zip(roots.iter())
            .enumerate()
            .map(|(i, (id, root))| (i as u32, id, root.as_ref()))
            .collect();

        // Commit each registered validator's roots in subtree order and hash unregistered
        // positions to empty validator leaves.
        let built = strategy.map_collect_vec(&entries, |&(idx, id, roots)| {
            roots.map_or_else(
                || (None, hash_empty_validator_leaf::<V>(idx)),
                |roots| {
                    let root_tree = build_roots_tree::<V>(idx, &roots.label, roots.roots());
                    let val_leaf =
                        hash_validator_leaf::<P, V>(idx, id, &roots.label, root_tree[1].as_ref());
                    (
                        Some(ValidatorOpening {
                            identity: id.clone(),
                            label: roots.label,
                            root_tree,
                        }),
                        val_leaf,
                    )
                },
            )
        });

        // Keep per-validator openings in participant order for proof generation.
        let mut signers = Vec::with_capacity(n);
        let mut val_leaves = Vec::with_capacity(padded);
        for (opening, val_leaf) in built {
            signers.push(opening);
            val_leaves.push(val_leaf);
        }

        // Padding leaves have their own domain and index. Commit the actual participant count at
        // the root.
        for pad_idx in n..padded {
            val_leaves.push(hash_empty_validator_leaf::<V>(pad_idx as u32));
        }

        let validator_tree = build_validator_tree::<V::Hasher>(&val_leaves);
        Some(Self {
            commitment: EpochCommitment {
                participants: count,
                root: hash_super_root::<V, E>(count, &validator_tree[1]),
            },
            signers,
            validator_tree,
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
    /// count, an unregistered signer or an out-of-range slot.
    pub fn prove(&self, certificate: &Certificate<V, E>) -> Option<CertificateProof<P, V, E>> {
        // Require one vote per set bit in a bitmap for this committee.
        if certificate.signers.len() != self.commitment.participants.get() as usize {
            return None;
        }
        let count = certificate.signers.count();
        if count == 0 || certificate.signatures.len() != count {
            return None;
        }

        // Each vote selects a subtree of its signer by slot number.
        let per_root = slots_per_root::<E>();
        let mut indices = Vec::with_capacity(count);
        let mut signers = Vec::with_capacity(count);
        for (signer, vote) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
        {
            if (vote.slot as usize) >= E::SLOTS {
                return None;
            }
            let idx = usize::from(signer);
            let opening = self.signers.get(idx)?.as_ref()?;
            let root_idx = (vote.slot as usize) / per_root;
            indices.push(signer.get());
            signers.push(SignerProof {
                identity: opening.identity.clone(),
                label: opening.label,
                roots_path: extract_single_proof(&opening.root_tree, root_idx),
                _epoch: PhantomData,
            });
        }

        // Combine the validator paths so shared siblings appear only once.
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

/// Verifies light certificates against a trusted [EpochCommitment] and protocol namespace.
/// Only temporary verification buffers grow with the signer count.
#[derive(Clone)]
pub struct LightClientVerifier<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> {
    namespace: N,
    commitment: EpochCommitment<V::Digest>,
    _phantom: PhantomData<(P, V, E)>,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> fmt::Debug
    for LightClientVerifier<P, V, E, N>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LightClientVerifier")
            .field("commitment", &self.commitment)
            .finish_non_exhaustive()
    }
}

type LightVoteCheckItem<'a, P, V, E> = (
    u32,
    &'a SignerProof<P, V, E>,
    <V as Variant>::Digest,
    &'a VoteSignature<V, E>,
);

/// Recovers a validator leaf per vote. A failed key recovery or invalid path shape leaves its
/// position empty.
fn recover_validator_leaves_chunk<P: IdentityPublicKey, V: Variant, E: EpochConfig>(
    chunk: &[LightVoteCheckItem<'_, P, V, E>],
) -> Vec<Option<(u32, V::Digest)>> {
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

    // Each valid key authenticates a subtree root and then the corresponding validator leaf.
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
            let roots_root = eval_roots_proof::<V>(
                idx,
                &signer_proof.label,
                r_r,
                root_idx as u32,
                signer_proof.roots_path(),
            );
            let leaf = hash_validator_leaf::<P, V>(
                idx,
                &signer_proof.identity,
                &signer_proof.label,
                &roots_root[..V::N],
            );
            Some((idx, leaf))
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
        let n: usize = Widen::widen(participants);
        let max_hashes = if participants <= 1 {
            0usize
        } else {
            let shift = validator_tree_depth(participants) - 1;
            usize::try_from(1u64 << shift).unwrap_or(usize::MAX)
        };
        let signers_size = UInt(Widen::widen(n))
            .encode_size()
            .saturating_add(n.saturating_mul(SignerProof::<P, V, E>::SIZE));
        let hashes_size = UInt(Widen::widen(max_hashes))
            .encode_size()
            .saturating_add(max_hashes.saturating_mul(V::Digest::SIZE));
        signers_size.saturating_add(hashes_size)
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
        let recovered =
            map_vote_batches::<V, _, _>(&items, recover_validator_leaves_chunk, strategy);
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
                (span, &proof.validator_proof)
            })
            .collect();

        // A missing leaf invalidates only its own multiproof.
        let recovered =
            map_vote_batches::<V, _, _>(&items, recover_validator_leaves_chunk, strategy);
        spans
            .into_iter()
            .map(|(span, proof)| {
                span.is_some_and(|range| self.verify_leaves(&recovered[range], proof))
            })
            .collect()
    }

    fn verify_leaves(&self, leaves: &[Option<(u32, V::Digest)>], proof: &[V::Digest]) -> bool {
        let depth = validator_tree_depth(self.commitment.participants.get());
        verify_validator_multiproof::<V::Hasher>(depth, leaves, proof).is_some_and(|root| {
            hash_super_root::<V, E>(self.commitment.participants, &root) == self.commitment.root
        })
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
    pub use commonware_cryptography;
    pub use commonware_parallel;
    pub use commonware_utils;
    pub use rand_core;
    #[cfg(feature = "std")]
    pub use std::vec::Vec;
}

/// Generates a WOTS+C [commonware_cryptography::certificate::StatefulSigner] for the protocol's
/// `Subject`, `Namespace` and `Faults`, along with a `LightVerifier`.
#[macro_export]
macro_rules! impl_certificate_wots_c {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        /// Protocol-specific consensus WOTS+C signing and verification scheme.
        #[derive(Clone, Debug)]
        pub struct Scheme<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > {
            generic: $crate::consensus::Generic<P, V, E, $namespace>,
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > Scheme<P, V, E>
        {
            /// Creates a signing scheme if `tree` matches a registered participant.
            pub fn signer(
                namespace: &[u8],
                participants: $crate::consensus::__private::commonware_utils::ordered::Map<
                    P,
                    ::core::option::Option<$crate::consensus::EpochRoots<V, E>>,
                >,
                tree: $crate::consensus::EpochTree<V, E>,
            ) -> ::core::option::Option<Self> {
                ::core::option::Option::Some(Self {
                    generic: $crate::consensus::Generic::signer(namespace, participants, tree)?,
                })
            }

            /// Creates a read-only verifier when zero or more participants registered roots.
            pub fn verifier(
                namespace: &[u8],
                participants: $crate::consensus::__private::commonware_utils::ordered::Map<
                    P,
                    ::core::option::Option<$crate::consensus::EpochRoots<V, E>>,
                >,
            ) -> ::core::option::Option<Self> {
                ::core::option::Option::Some(Self {
                    generic: $crate::consensus::Generic::verifier(namespace, participants)?,
                })
            }

            /// Returns whether `signer` registered WOTS+C roots in this committee.
            pub fn has_roots(
                &self,
                signer: $crate::consensus::__private::commonware_utils::Participant,
            ) -> bool {
                self.generic.has_roots(signer)
            }

            /// Opens a [SlotSigner]($crate::consensus::SlotSigner) for `tree` under this
            /// committee's namespace.
            pub fn slot_signer(
                &self,
                tree: $crate::consensus::EpochTree<V, E>,
            ) -> ::core::option::Option<$crate::consensus::SlotSigner<P, V, E, $namespace>> {
                self.generic.slot_signer(tree)
            }

            /// Returns the signer's slot counter, including after exhaustion, or `None` for a
            /// verifier.
            pub fn next_slot(&self) -> ::core::option::Option<u64> {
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

            /// Builds an [EpochSuperTree]($crate::consensus::EpochSuperTree) over the whole
            /// committee.
            pub fn epoch_super_tree(
                &self,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> ::core::option::Option<$crate::consensus::EpochSuperTree<P, V, E>> {
                self.generic.epoch_super_tree(strategy)
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::UnboundedCodec
            for Scheme<P, V, E>
        {
            fn certificate_codec_config_unbounded() -> usize {
                $crate::consensus::Generic::<P, V, E, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::Verifier
            for Scheme<P, V, E>
        {
            type Subject<'a, D: $crate::consensus::__private::commonware_cryptography::Digest> =
                $subject;
            type Faults = $faults;
            type Certificate = $crate::consensus::Certificate<V, E>;

            fn verify_certificate<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                certificate: &Self::Certificate,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> bool
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
            {
                self.generic
                    .verify_certificate::<$faults>(subject, certificate, strategy)
            }

            fn verify_certificates<'a, R, D>(
                &self,
                _rng: &mut R,
                certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> $crate::consensus::__private::Vec<bool>
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
            {
                self.generic.verify_certificates::<$faults, _, _>(
                    certificates.iter().cloned(),
                    strategy,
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
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::Roster
            for Scheme<P, V, E>
        {
            type Name = P;

            fn me(
                &self,
            ) -> ::core::option::Option<
                $crate::consensus::__private::commonware_cryptography::certificate::Membership,
            > {
                self.generic.signer_index().map(
                    $crate::consensus::__private::commonware_cryptography::certificate::Membership::Signer,
                )
            }

            fn participants(
                &self,
            ) -> &$crate::consensus::__private::commonware_utils::ordered::Set<Self::Name> {
                self.generic.participants()
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::Attester
            for Scheme<P, V, E>
        {
            type Signature = $crate::consensus::VoteSignature<V, E>;

            fn verify_attestation<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestation: &$crate::consensus::__private::commonware_cryptography::certificate::Attestation<
                    Self,
                >,
                _strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> bool
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
            {
                self.generic.verify_attestation::<Self>(subject, attestation)
            }

            fn verify_attestations<R, D, I>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestations: I,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> $crate::consensus::__private::commonware_cryptography::certificate::Verification<
                Self,
            >
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
                I: ::core::iter::IntoIterator<
                    Item = $crate::consensus::__private::commonware_cryptography::certificate::Attestation<
                        Self,
                    >,
                >,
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
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> ::core::result::Result<
                Self::Certificate,
                $crate::consensus::__private::commonware_cryptography::certificate::Verification<
                    Self,
                >,
            >
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
                I: ::core::iter::IntoIterator<
                    Item = $crate::consensus::__private::commonware_cryptography::certificate::Attestation<
                        Self,
                    >,
                >,
                I::IntoIter: ::core::iter::ExactSizeIterator,
                J: ::core::iter::IntoIterator<
                    Item = &'a $crate::consensus::__private::commonware_cryptography::certificate::Attestation<
                        Self,
                    >,
                >,
            {
                $crate::consensus::__private::commonware_cryptography::certificate::verify_then_assemble::<
                    Self,
                    _,
                    D,
                    _,
                    _,
                >(self, rng, subject, pending, verified, strategy)
            }

            fn assemble<I>(
                &self,
                attestations: $crate::consensus::__private::commonware_utils::iter::NonEmpty<I>,
                _strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> ::core::result::Result<
                Self::Certificate,
                $crate::consensus::__private::commonware_cryptography::certificate::AssemblyError,
            >
            where
                I: ::core::iter::Iterator<
                    Item = $crate::consensus::__private::commonware_cryptography::certificate::Attestation<
                        Self,
                    >,
                >,
            {
                self.generic.assemble::<Self, $faults, _>(attestations)
            }

            fn is_attributable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_attributable()
            }

            fn is_batchable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_batchable()
            }

            fn is_shrinkable<
                D: $crate::consensus::__private::commonware_cryptography::Digest,
            >(
                &self,
                _subject: Self::Subject<'_, D>,
                _certificate: &Self::Certificate,
            ) -> bool {
                false
            }

            fn shrink<'a, R, D, I, J>(
                &self,
                _rng: &mut R,
                _subject: Self::Subject<'_, D>,
                certificate: Self::Certificate,
                _pending: I,
                _verified: J,
                _strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> (
                Self::Certificate,
                $crate::consensus::__private::Vec<
                    $crate::consensus::__private::commonware_utils::Participant,
                >,
            )
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
                I: ::core::iter::IntoIterator<
                    Item = $crate::consensus::__private::commonware_cryptography::certificate::Attestation<
                        Self,
                    >,
                >,
                J: ::core::iter::IntoIterator<
                    Item = &'a $crate::consensus::__private::commonware_cryptography::certificate::Attestation<
                        Self,
                    >,
                >,
            {
                (certificate, $crate::consensus::__private::Vec::new())
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::StatefulSigner
            for Scheme<P, V, E>
        {
            fn sign_after<D: $crate::consensus::__private::commonware_cryptography::Digest>(
                &self,
                subject: Self::Subject<'_, D>,
                _finalized: u64,
            ) -> ::core::option::Option<
                $crate::consensus::__private::commonware_cryptography::certificate::Attestation<
                    Self,
                >,
            > {
                self.generic.sign::<Self>(subject)
            }

            fn apply_signature(
                &self,
                signature: &$crate::consensus::__private::Lazy<Self::Signature>,
            ) -> ::core::option::Option<u64> {
                self.generic.apply_signature(signature)
            }
        }

        /// Verifies certificates against an authenticated
        /// [EpochCommitment]($crate::consensus::EpochCommitment).
        #[derive(Clone, Debug)]
        pub struct LightVerifier<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > {
            generic: $crate::consensus::LightClientVerifier<P, V, E, $namespace>,
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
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
            /// borrowed [CertificateProof]($crate::consensus::CertificateProof).
            pub fn verify_proof<D: $crate::consensus::__private::commonware_cryptography::Digest>(
                &self,
                subject: <Self as $crate::consensus::__private::commonware_cryptography::certificate::Verifier>::Subject<'_, D>,
                certificate: &$crate::consensus::Certificate<V, E>,
                proof: &$crate::consensus::CertificateProof<P, V, E>,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> bool {
                self.generic
                    .verify_certificate::<$faults>(subject, certificate, proof, strategy)
            }

            /// Batch-verifies unmodified [Certificate]($crate::consensus::Certificate)s paired
            /// with borrowed [CertificateProof]($crate::consensus::CertificateProof)s.
            pub fn verify_proofs<'a, D, I>(
                &self,
                certificates: I,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> $crate::consensus::__private::Vec<bool>
            where
                D: $crate::consensus::__private::commonware_cryptography::Digest,
                I: ::core::iter::IntoIterator<
                    Item = (
                        <Self as $crate::consensus::__private::commonware_cryptography::certificate::Verifier>::Subject<'a, D>,
                        &'a $crate::consensus::Certificate<V, E>,
                        &'a $crate::consensus::CertificateProof<P, V, E>,
                    ),
                >,
            {
                self.generic
                    .verify_certificates::<$faults, _, _>(certificates, strategy)
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::UnboundedCodec
            for LightVerifier<P, V, E>
        {
            fn certificate_codec_config_unbounded() -> usize {
                u32::MAX as usize
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::Verifier
            for LightVerifier<P, V, E>
        {
            type Subject<'a, D: $crate::consensus::__private::commonware_cryptography::Digest> =
                $subject;
            type Faults = $faults;
            type Certificate = $crate::consensus::LightCertificate<P, V, E>;

            fn verify_certificate<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                certificate: &Self::Certificate,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> bool
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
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
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> $crate::consensus::__private::Vec<bool>
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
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
        WotsCBlake3W512, WotsCBlake3W1024, WotsCBlake3W2048, WotsCSha3W16, WotsCSha256W16,
        WotsCSha256W256, WotsCSha256W512,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode as _, Encode as _};
    use commonware_cryptography::{
        certificate::{Roster as _, StatefulSigner as _, Verifier as _},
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
    use std::panic::catch_unwind;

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
        participants: Map<ed25519::PublicKey, Option<EpochRoots<V, E>>>,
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
            pks.push((pk, Some(tree.roots())));
            trees.push(tree);
        }

        // Resolve each local tree against the same ordered committee.
        let participants = Map::try_from(pks).unwrap();
        let mut schemes = Vec::with_capacity(n);
        for tree in trees {
            schemes.push(Scheme::signer(ns, participants.clone(), tree).unwrap());
        }
        let verifier = Scheme::verifier(ns, participants.clone()).unwrap();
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
            NonZeroUsize::new(2).unwrap(),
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
        let participants = Map::try_from(vec![(sk.public_key(), Some(roots.clone()))]).unwrap();
        let rebuilt = EpochTree::<WotsCBlake3W512, TreeLayout<4, 4>>::from_roots_prefix(
            seed,
            roots,
            NonZeroUsize::new(2).unwrap(),
        )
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
            .validator_proof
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
        );
        let pairs: Vec<_> = ids
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let r = if i == 1 {
                    rogue_roots.clone()
                } else {
                    roots_list[i].clone()
                };
                (k.public_key(), Some(r))
            })
            .collect();
        let participants = Map::try_from(pairs).expect("validator identities must be distinct");

        // Confirm the original vote verifies under the identity that signed it.
        let participants_for_c = participants.clone();
        let signer_a = Scheme::signer(ns, participants.clone(), trees.remove(0)).unwrap();
        let verifier = Scheme::verifier(ns, participants).unwrap();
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
    #[case::n16(PhantomData::<WotsCBlake3W512>, 16usize)]
    #[case::n24(PhantomData::<WotsCBlake3_192>, 24usize)]
    #[case::n32(PhantomData::<WotsCBlake3_256>, 32usize)]
    fn standalone_proofs_use_variant_node_and_digest_widths<V: Variant>(
        #[case] _variant: PhantomData<V>,
        #[case] node_bytes: usize,
    ) {
        type Opening<V> = SignerProof<ed25519::PublicKey, V, TreeLayout<4, 3>>;
        type Proof<V> = CertificateProof<ed25519::PublicKey, V, TreeLayout<4, 3>>;

        // Four registered roots require two V::N-byte siblings.
        let identity = ed25519::PrivateKey::random(TestRng::new(9)).public_key();
        let label = [7; LABEL_LEN];
        assert!(
            catch_unwind(|| Opening::<V>::new(identity.clone(), label, vec![PublicKey::zero()]))
                .is_err()
        );
        let opening =
            Opening::<V>::new(identity, label, vec![PublicKey::zero(), PublicKey::zero()]);
        assert_eq!(
            Opening::<V>::SIZE,
            ed25519::PublicKey::SIZE + LABEL_LEN + 2 * node_bytes
        );

        // The committee multiproof keeps the variant's full digest width.
        let proof = Proof::<V> {
            signers: vec![opening],
            validator_proof: vec![V::Digest::EMPTY],
        };
        let bytes = proof.encode();
        assert_eq!(bytes.len(), 1 + Opening::<V>::SIZE + 1 + V::Digest::SIZE);
        assert_eq!(Proof::<V>::decode_cfg(bytes.clone(), &2).unwrap(), proof);
        assert!(Proof::<V>::decode_cfg(bytes.slice(..bytes.len() - 1), &2).is_err());
    }

    #[test]
    fn roots_tree_addressing_separates_participant_index_label_height_and_position() {
        let mut rng = TestRng::new(131);
        let mut seed = [0u8; SEED_LEN];
        let mut label_a = [0u8; LABEL_LEN];
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut label_a);
        let mut label_b = label_a;
        label_b[0] ^= 1;

        let roots = EpochTree::<WotsCBlake3W16, TreeLayout<4, 2>>::build(seed, label_a).roots();

        // Identical roots and labels at different participant indices must hash differently.
        let tree_p0 = build_roots_tree::<WotsCBlake3W16>(0, &label_a, roots.roots());
        let tree_p1 = build_roots_tree::<WotsCBlake3W16>(1, &label_a, roots.roots());
        assert_ne!(tree_p0[1], tree_p1[1]);
        assert_ne!(
            extract_single_proof(&tree_p0, 0),
            extract_single_proof(&tree_p1, 0)
        );

        // Identical roots and participant index with different labels must hash differently.
        let tree_lb = build_roots_tree::<WotsCBlake3W16>(0, &label_b, roots.roots());
        assert_ne!(tree_p0[1], tree_lb[1]);

        // Identical child pairs at different node indices, heights, or child order must differ.
        let a = roots.roots()[0].clone();
        let b = roots.roots()[1].clone();
        let repeated = [a.clone(), b.clone(), a.clone(), b.clone()];
        let tree_rep = build_roots_tree::<WotsCBlake3W16>(0, &label_a, &repeated);
        assert_ne!(tree_rep[2], tree_rep[3]);
        assert_ne!(
            hash_root_node::<WotsCBlake3W16>(0, &label_a, 1, 0, a.as_ref(), b.as_ref()),
            hash_root_node::<WotsCBlake3W16>(0, &label_a, 2, 0, a.as_ref(), b.as_ref())
        );
        assert_ne!(
            hash_root_node::<WotsCBlake3W16>(0, &label_a, 1, 0, a.as_ref(), b.as_ref()),
            hash_root_node::<WotsCBlake3W16>(0, &label_a, 1, 0, b.as_ref(), a.as_ref())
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

        // Build either full 4-root trees (N=24/32) or 1-of-4 prefix trees (3 empty roots).
        let mut entries = Vec::with_capacity(4);
        let mut trees = Vec::with_capacity(4);
        for _ in 0..4 {
            let id = ed25519::PrivateKey::random(&mut rng).public_key();
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            let tree = if partial_prefix {
                EpochTree::<V, E>::build_prefix(
                    seed,
                    label,
                    NonZeroUsize::new(2).unwrap(),
                    &Sequential,
                )
            } else {
                EpochTree::<V, E>::build(seed, label)
            };
            entries.push((id, Some(tree.roots())));
            trees.push(tree);
        }

        let participants = Map::try_from(entries).unwrap();
        let schemes: Vec<_> = trees
            .into_iter()
            .map(|tree| Scheme::signer(ns, participants.clone(), tree).unwrap())
            .collect();
        let verifier = Scheme::verifier(ns, participants).unwrap();
        let super_tree = verifier.epoch_super_tree(&Sequential).unwrap();
        let light = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, super_tree.commitment());

        // Sign in subtree 0 (the populated prefix) or subtree 2 (non-zero upper path index).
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
        assert_eq!(
            light.verify_proofs([(subject, &cert, &proof)], &Sequential),
            [true]
        );
        assert!(light.verify_certificate(&mut rng, subject, &light_cert, &Sequential));

        // Flip the final byte of a signer's upper sibling to exercise the full V::N width.
        let mut bad = light_cert;
        let mut mutated = bad.proof.signers[0].roots_path().to_vec();
        let mut raw = mutated[0].as_ref().to_vec();
        raw[V::N - 1] ^= 0x80;
        mutated[0] = PublicKey::decode(Copying(&raw[..])).unwrap();
        bad.proof.signers[0] = SignerProof::new(
            bad.proof.signers[0].identity.clone(),
            bad.proof.signers[0].label,
            mutated,
        );
        assert!(!light.verify_certificate(&mut rng, subject, &bad, &Sequential));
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

        // A shared proof needs at most one sibling per validator outside the quorum.
        let proof_a = super_tree
            .prove(&cert_a)
            .expect("the registered signers must have a proof");
        let light_cert_a = super_tree
            .prove_certificate(cert_a.clone())
            .expect("the first quorum must admit a proof");
        let light_cert_b = super_tree
            .prove_certificate(cert_b)
            .expect("the second quorum must admit a proof");
        assert!(proof_a.validator_proof.len() <= N_VALIDATORS - QUORUM);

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

        // Change one sibling on the path from a subtree to its validator root.
        let mut bad_roots_path = decoded_light.clone();
        let mut mutated_path = bad_roots_path.proof.signers[0].roots_path().to_vec();
        mutated_path[0] = PublicKey::zero();
        bad_roots_path.proof.signers[0] = SignerProof::new(
            bad_roots_path.proof.signers[0].identity.clone(),
            bad_roots_path.proof.signers[0].label,
            mutated_path,
        );
        assert!(!lc.verify_certificate(&mut rng, subject_a, &bad_roots_path, &Sequential));

        // Corrupt the shared path from the validator leaves to the committee root.
        let mut bad_val_proof = decoded_light.clone();
        bad_val_proof.proof.validator_proof[0] = V::Digest::EMPTY;
        assert!(!lc.verify_certificate(&mut rng, subject_a, &bad_val_proof, &Sequential));

        // A valid proof must consume every sibling supplied by the sender.
        let mut trailing_proof = decoded_light.clone();
        trailing_proof.proof.validator_proof.push(V::Digest::EMPTY);
        assert!(!lc.verify_certificate(&mut rng, subject_a, &trailing_proof, &Sequential));

        // Signer proofs must follow the participant order in the certificate bitmap.
        let mut swapped_signers = decoded_light.clone();
        swapped_signers.proof.signers.swap(0, 1);
        assert!(!lc.verify_certificate(&mut rng, subject_a, &swapped_signers, &Sequential));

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
            Map::<ed25519::PublicKey, Option<EpochRoots<WotsCBlake3W16, TreeLayout<1, 8>>>>::default();
        assert!(EpochSuperTree::build(&empty, &Sequential).is_none());

        // Exercise a single leaf and padded committees. With one registered root, the signer path
        // above it is empty.
        for n in [1usize, 3, 5, 7] {
            let TestSetup {
                schemes,
                verifier: full_verifier,
                participants,
                ..
            } = setup::<WotsCBlake3W16, TreeLayout<1, 8>>(n);
            let super_tree = full_verifier.epoch_super_tree(&Sequential).unwrap();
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
            assert!(light_cert.proof.signers[0].roots_path().is_empty());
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
            NonZeroUsize::new(1).unwrap(),
            &Sequential,
        );
        let prefix_roots = prefix_tree.roots();
        assert!(
            EpochTree::<WotsCBlake3W16, TreeLayout<2, 3>>::from_roots(seed, prefix_roots.clone())
                .is_none()
        );
        assert!(
            EpochTree::<WotsCBlake3W16, TreeLayout<2, 3>>::from_roots_prefix(
                seed,
                prefix_roots,
                NonZeroUsize::new(1).unwrap(),
            )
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
    }

    #[test]
    fn optional_roots_commit_empty_leaves_and_reject_unregistered_signers() {
        type Layout = TreeLayout<2, 3>;
        let mut rng = TestRng::new(99);

        // Build four ordered identities and deterministic trees.
        let mut ids: Vec<ed25519::PublicKey> = (0..4)
            .map(|i| ed25519::PrivateKey::from_seed(100 + i).public_key())
            .collect();
        ids.sort();
        let make_tree =
            |i: u8| EpochTree::<WotsCBlake3W16, Layout>::build([i + 1; SEED_LEN], [i + 11; 16]);
        let roots: Vec<EpochRoots<WotsCBlake3W16, Layout>> =
            (0..4u8).map(|i| make_tree(i).roots()).collect();

        // Full registration builds a super-tree committing all four validators.
        let full_map = Map::try_from(
            ids.iter()
                .cloned()
                .zip(roots.iter().cloned().map(Some))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let full_super = EpochSuperTree::build(&full_map, &Sequential).unwrap();

        // Duplicate registered roots are rejected, while multiple None slots are allowed.
        let dup_map = Map::try_from([
            (ids[0].clone(), Some(roots[0].clone())),
            (ids[1].clone(), Some(roots[0].clone())),
            (ids[2].clone(), None),
            (ids[3].clone(), None),
        ])
        .unwrap();
        assert!(Generic::<_, _, _, Vec<u8>>::verifier(b"ns", dup_map.clone()).is_none());
        assert!(EpochSuperTree::build(&dup_map, &Sequential).is_none());

        // Zero registrations still commit to the committee size and empty leaves.
        let zero_map =
            Map::try_from(ids.iter().cloned().map(|id| (id, None)).collect::<Vec<_>>()).unwrap();
        let zero_verifier =
            Generic::<_, WotsCBlake3W16, Layout, Vec<u8>>::verifier(b"ns", zero_map).unwrap();
        let zero_super = zero_verifier.epoch_super_tree(&Sequential).unwrap();
        assert_eq!(zero_super.commitment().participants.get(), 4);
        for i in 0..4u32 {
            assert!(!zero_verifier.has_roots(Participant::new(i)));
        }

        // Partial registration: validators 0, 1, and 3 registered, validator 2 unregistered.
        let partial_map = Map::try_from([
            (ids[0].clone(), Some(roots[0].clone())),
            (ids[1].clone(), Some(roots[1].clone())),
            (ids[2].clone(), None),
            (ids[3].clone(), Some(roots[3].clone())),
        ])
        .unwrap();
        let partial_verifier = Scheme::verifier(b"ns", partial_map.clone()).unwrap();
        assert!(partial_verifier.has_roots(Participant::new(0)));
        assert!(!partial_verifier.has_roots(Participant::new(2)));
        let signer0 = Scheme::signer(b"ns", partial_map.clone(), make_tree(0)).unwrap();
        let signer1 = Scheme::signer(b"ns", partial_map.clone(), make_tree(1)).unwrap();
        let signer3 = Scheme::signer(b"ns", partial_map.clone(), make_tree(3)).unwrap();
        assert!(Scheme::signer(b"ns", partial_map, make_tree(2)).is_none());
        assert!(partial_verifier.slot_signer(make_tree(2)).is_none());
        assert!(partial_verifier.slot_signer(make_tree(0)).is_some());

        let subject = TestSubject::<Sha256Digest>::Nullify { view: 1 };
        let v0 = signer0.sign_after::<Sha256Digest>(subject, 0).unwrap();
        let v1 = signer1.sign_after::<Sha256Digest>(subject, 0).unwrap();
        let v3 = signer3.sign_after::<Sha256Digest>(subject, 0).unwrap();
        let cert = partial_verifier
            .assemble(non_empty![v0.clone(), v1.clone(), v3], &Sequential)
            .unwrap();
        assert!(partial_verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject,
            &cert,
            &Sequential,
        ));
        let super_tree = partial_verifier.epoch_super_tree(&Sequential).unwrap();
        let lc = LightVerifier::new(b"ns", super_tree.commitment());
        let light = super_tree.prove_certificate(cert).unwrap();
        assert!(lc.verify_certificate::<_, Sha256Digest>(&mut rng, subject, &light, &Sequential));

        // A valid signature from validator 2 under the full committee is rejected by the partial
        // verifier, assemble, super-tree prover, and light verifier.
        let full_signer2 = Scheme::signer(b"ns", full_map, make_tree(2)).unwrap();
        let v2 = full_signer2.sign_after::<Sha256Digest>(subject, 0).unwrap();
        assert!(!partial_verifier.verify_attestation::<_, Sha256Digest>(
            &mut rng,
            subject,
            &v2,
            &Sequential,
        ));
        assert!(matches!(
            partial_verifier.assemble(non_empty![v0, v1, v2.clone()], &Sequential),
            Err(AssemblyError::UnknownSigner(p)) if p == v2.signer
        ));
        let forged_cert = Certificate {
            signers: Signers::new(
                4,
                [
                    signer0.me().unwrap().index(),
                    signer1.me().unwrap().index(),
                    v2.signer,
                ],
            )
            .unwrap(),
            signatures: vec![
                signer0
                    .sign_after::<Sha256Digest>(subject, 0)
                    .unwrap()
                    .signature
                    .get()
                    .unwrap()
                    .clone(),
                signer1
                    .sign_after::<Sha256Digest>(subject, 0)
                    .unwrap()
                    .signature
                    .get()
                    .unwrap()
                    .clone(),
                v2.signature.get().unwrap().clone(),
            ],
        };
        assert!(!partial_verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject,
            &forged_cert,
            &Sequential,
        ));
        assert!(super_tree.prove(&forged_cert).is_none());
        let full_proof = full_super.prove_certificate(forged_cert).unwrap();
        assert!(!lc.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject,
            &full_proof,
            &Sequential,
        ));
    }

    #[test]
    fn empty_committee_verifiers_and_empty_certificates_rejected() {
        type V = WotsCBlake3W16;
        type E = TreeLayout<2, 3>;
        type Cert = Certificate<V, E>;

        // An empty committee must not produce a verifier.
        let empty: Map<ed25519::PublicKey, Option<EpochRoots<V, E>>> = Map::try_from([]).unwrap();
        assert!(
            Generic::<ed25519::PublicKey, V, E, TestNs>::verifier(b"empty-committee", empty)
                .is_none()
        );

        // A certificate must have signers and one signature for each.
        let empty_signers = Signers::new(4, []).unwrap();
        assert!(catch_unwind(|| Cert::new(empty_signers.clone(), Vec::new())).is_err());
        let one_signer = Signers::new(4, [Participant::new(0)]).unwrap();
        assert!(catch_unwind(|| Cert::new(one_signer, Vec::new())).is_err());
        assert!(Cert::decode_cfg(empty_signers.encode(), &4).is_err());

        // Assembly must reject an out-of-range slot in a decoded vote.
        let id0 = ed25519::PrivateKey::from_seed(1).public_key();
        let label0 = [1u8; LABEL_LEN];
        let tree = EpochTree::<V, E>::build([7u8; SEED_LEN], label0);
        let participants = Map::try_from([(id0, Some(tree.roots()))]).unwrap();
        let scheme =
            Scheme::<ed25519::PublicKey, V, E>::signer(b"slot-bound", participants, tree).unwrap();
        let valid_att = scheme
            .sign_after(TestSubject::Nullify::<Sha256Digest> { view: 1 }, 0)
            .unwrap();
        let mut bad_vote = valid_att.signature.get().unwrap().clone();
        bad_vote.slot = E::SLOTS as u32;
        let bad_att = Attestation::<Scheme<ed25519::PublicKey, V, E>> {
            signer: valid_att.signer,
            signature: bad_vote.into(),
        };
        assert_eq!(
            scheme
                .assemble(non_empty![bad_att], &Sequential)
                .unwrap_err(),
            AssemblyError::MalformedSignature(valid_att.signer)
        );
    }

    #[allow(dead_code)]
    mod macro_hygiene {
        use crate::{Variant as WotsVariant, consensus::EpochConfig as WotsEpochConfig};
        use bytes::Bytes as WireBytes;
        use commonware_cryptography::{
            Digest as CryptoDigest, PublicKey as CryptoPublicKey,
            certificate::{
                Namespace as CertNamespace, Subject as CertSubject, Verifier as CertVerifier,
            },
        };
        use commonware_utils::N3f1 as TestFaults;
        use std::vec::Vec as StdVec;

        // Shadow prelude names with unit structs so that an unqualified name in the macro fails to
        // compile. The Clone-only namespace also catches a hidden `N: Debug` bound.
        struct Option;
        struct Result;
        struct Some;
        struct None;
        struct Ok;
        struct Err;
        struct Vec;
        struct Iterator;
        struct IntoIterator;
        struct ExactSizeIterator;

        #[derive(Clone)]
        pub struct CloneOnlyNs(StdVec<u8>);

        impl CertNamespace for CloneOnlyNs {
            fn derive(namespace: &[u8]) -> Self {
                Self(namespace.to_vec())
            }
        }

        #[derive(Clone, Copy, Debug)]
        pub struct HygieneSubject<'a, D: CryptoDigest> {
            digest: &'a D,
        }

        impl<'a, D: CryptoDigest> CertSubject for HygieneSubject<'a, D> {
            type Namespace = CloneOnlyNs;

            fn namespace<'b>(&self, derived: &'b Self::Namespace) -> &'b [u8] {
                &derived.0
            }

            fn message(&self) -> WireBytes {
                WireBytes::copy_from_slice(self.digest.as_ref())
            }
        }

        crate::impl_certificate_wots_c!(HygieneSubject<'a, D>, CloneOnlyNs, TestFaults);

        fn assert_verifiers<P: CryptoPublicKey, V: WotsVariant, E: WotsEpochConfig>() {
            fn check<T: CertVerifier>() {}
            check::<Scheme<P, V, E>>();
            check::<LightVerifier<P, V, E>>();
        }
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
            CodecConformance<SignerProof<ed25519::PublicKey, WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<CertificateProof<ed25519::PublicKey, WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<LightCertificate<ed25519::PublicKey, WotsCBlake3W512, Epoch2p4Roots2>> => 64,
        }
    }
}
