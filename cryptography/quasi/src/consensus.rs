//! Deterministic QUASI consensus votes authenticated by Merkle roots registered for one epoch.
//!
//! A full tree divides `E::SLOTS` one-time QOTS keys among `E::NUM_ROOTS` subtrees. Setting
//! `HEIGHT = 0` (`TreeLayout<SLOTS, 0>`) yields a pure slot-major layout with zero per-signer
//! Merkle path bytes: every one-time public key is published directly as a subtree root.
//!
//! ```text
//!   EpochRoots<V, E> = (label, [R_0, R_1, ..., R_{NUM_ROOTS - 1}])
//!
//!   subtree r (0 <= r < NUM_ROOTS):
//!            R_r                       (published once per epoch)
//!           /   \
//!          *     *                     SUBTREE_HEIGHT levels (0 for TreeLayout<SLOTS, 0>)
//!         / \   / \
//!     K(s0) K(s1) ... K(s_{B-1})       B = SLOTS / NUM_ROOTS one-time QOTS keys
//! ```
//!
//! # Deterministic QUASI Soundness
//!
//! For every subject, the committee derives one shared 32-byte statement digest binding the
//! variant parameters, tree layout, committee size, namespace and message. The statement digest
//! is Reed-Solomon encoded over `GF(2^8)` across `min(n, 256)` evaluation coordinates. Participant
//! `i` authenticates only the `V::D` codeword bytes at coordinate `t_i = i mod min(n, 256)` under
//! its one-time QOTS key `K(slot)`.
//!
//! Under `N3f1` (`f = (n - 1) / 3`), any quorum of `n - f` participants includes at least
//! `h = n - 2f` honest signers spanning `c_min(n) = ceil(h / ceil(n / min(n, 256)))` distinct
//! coordinates. Construction of [SlotSigner], [Generic], [EpochSuperTree] and
//! [LightClientVerifier] enforces `V::supports_committee(n)` (`ceil(32 / V::D) <= c_min(n)` for
//! `V::D >= 1`), ensuring that no Byzantine coalition of `<= f` signers can reuse honest shares
//! to forge a quorum certificate for any distinct statement.
//!
//! Individual QOTS shares authenticate only `8 * V::D` bits of the Reed-Solomon codeword and are
//! therefore **non-attributable** on their own (`Generic::is_attributable() == false`);
//! unforgeability holds at the quorum level.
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
//! # Light Clients
//!
//! [EpochSuperTree] arranges registered subtree roots in chunk-major order using full 32-byte
//! `V::Digest` nodes for every leaf and internal node above `R_{i,r}`, preserving 128-bit
//! collision resistance everywhere across validators:
//!
//! ```text
//!   subject -> statement_digest (32 B) -> RS codeword (shared across committee)
//!   codeword[i % min(n, 256)] + label + VoteSignature
//!                        |
//!                        v
//!                     K(slot)
//!                        |  SUBTREE_HEIGHT siblings (0 bytes for HEIGHT = 0)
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
//!                        |  bind QUASI parameters, tree dimensions and participant count
//!                        v
//!                 epoch super-root   (full V::Digest)
//! ```

use crate::{
    QuorumVariant, TreeLayout,
    engine::{MAX_PARAM_BYTES, private::ConsensusEngine as _},
    rs::DIGEST_LEN,
    scheme::{Label, SEED_LEN, Variant},
    simd::chains::MAX_N,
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
    Buf, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt, Write,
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

/// Encodes the QUASI chain parameters and tree dimensions in little-endian order.
pub const fn parameters<V: Variant, E: EpochConfig>() -> [u8; 12] {
    assert!(V::N <= u8::MAX as usize);
    assert!(V::D <= u8::MAX as usize);
    assert!(V::L <= u8::MAX as usize);
    assert!(E::SLOTS <= u32::MAX as usize);
    assert!(E::NUM_ROOTS <= u32::MAX as usize);
    let slots = (E::SLOTS as u32).to_le_bytes();
    let roots = (E::NUM_ROOTS as u32).to_le_bytes();
    [
        V::N as u8,
        V::D as u8,
        V::L as u8,
        0,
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

/// Computes the committee-wide 32-byte statement digest bound to variant parameters,
/// tree dimensions, committee size, namespace and message.
fn statement_digest<V: QuorumVariant, E: EpochConfig>(
    participants: u32,
    namespace: &[u8],
    msg: &[u8],
) -> [u8; DIGEST_LEN] {
    let mut params = [0u8; MAX_PARAM_BYTES];
    let params_len = V::Engine::write_parameters::<E>(&mut params);
    let mut prefix = [0u8; MAX_U64_VARINT_SIZE];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(namespace.len() as u64).write(&mut cursor);
        MAX_U64_VARINT_SIZE - cursor.len()
    };
    let digest = V::ConsensusHasher::hash(&[
        V::Engine::DOMAINS.vote,
        &params[..params_len],
        &participants.to_le_bytes(),
        &prefix[..prefix_len],
        namespace,
        msg,
    ]);
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Limit temporary chain storage per worker while deriving leaves.
const KEYGEN_LEAF_CHUNK: usize = 512;

/// Leaves prepared in one step for cached subtrees when `SUBTREE_HEIGHT > 0`.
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
    /// length in hashes (`0` for pure slot-major layouts).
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

#[inline(always)]
fn check_committee_size<V: QuorumVariant, E: EpochConfig>(participants: usize) -> Option<u32> {
    let n = u32::try_from(participants).ok()?;
    V::supports_committee_for_slots(n, E::SLOTS).then_some(n)
}

#[inline]
fn hash_merkle_node<V: QuorumVariant>(
    label: &Label,
    root_idx: u32,
    height: u8,
    node_idx: u32,
    left: &[u8],
    right: &[u8],
) -> [u8; MAX_N] {
    V::Engine::hash_n(
        &[
            V::Engine::DOMAINS.node,
            label,
            &root_idx.to_le_bytes(),
            &[height],
            &node_idx.to_le_bytes(),
            &left[..V::Engine::NODE_LEN],
            &right[..V::Engine::NODE_LEN],
        ],
        V::Engine::NODE_LEN,
    )
}

#[inline]
fn empty_subtree_root<V: QuorumVariant>(label: &Label, root_idx: u32) -> V::Key {
    let raw = V::Engine::hash_n(
        &[
            V::Engine::DOMAINS.empty_root,
            label,
            &root_idx.to_le_bytes(),
        ],
        V::Engine::NODE_LEN,
    );
    V::Engine::decode_key(&raw[..V::Engine::NODE_LEN])
}

#[inline]
fn compute_merkle_root_from_path<V: QuorumVariant, E: EpochConfig>(
    label: &Label,
    slot: u32,
    leaf: &[u8],
    path: &[V::Key],
) -> Option<(usize, [u8; MAX_N])> {
    let slot_usize = slot as usize;
    if slot_usize >= E::SLOTS || path.len() != E::SUBTREE_HEIGHT {
        return None;
    }
    let per_root = slots_per_root::<E>();
    let root_idx = slot_usize / per_root;
    let mut idx = (slot_usize % per_root) as u32;

    let mut cur = [0u8; MAX_N];
    cur[..V::Engine::NODE_LEN].copy_from_slice(&leaf[..V::Engine::NODE_LEN]);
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
                &cur[..V::Engine::NODE_LEN],
            )
        } else {
            hash_merkle_node::<V>(
                label,
                root_idx as u32,
                (h + 1) as u8,
                idx,
                &cur[..V::Engine::NODE_LEN],
                sib.as_ref(),
            )
        };
    }
    Some((root_idx, cur))
}

#[inline]
fn verify_merkle_path<V: QuorumVariant, E: EpochConfig>(
    roots: &EpochRoots<V, E>,
    slot: u32,
    leaf: &[u8],
    path: &[V::Key],
) -> bool {
    compute_merkle_root_from_path::<V, E>(&roots.label, slot, leaf, path).is_some_and(
        |(root_idx, cur)| cur[..V::Engine::NODE_LEN] == *roots.roots[root_idx].as_ref(),
    )
}

/// Packed subtree of `2 * B - 1` nodes, each `V::Engine::NODE_LEN` bytes. Here `B = SLOTS / NUM_ROOTS`.
#[derive(Clone)]
struct FlatSubtree<V: QuorumVariant, E: EpochConfig> {
    #[cfg(feature = "std")]
    root_idx: usize,
    nodes: Vec<u8>,
    _marker: PhantomData<(V, E)>,
}

impl<V: QuorumVariant, E: EpochConfig> FlatSubtree<V, E> {
    fn from_leaves(label: &Label, root_idx: usize, leaves: Vec<u8>) -> Self {
        let n = V::Engine::NODE_LEN;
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

    fn build(seed: &[u8; SEED_LEN], label: Label, root_idx: usize) -> Self {
        let n = V::Engine::NODE_LEN;
        let per_root = slots_per_root::<E>();
        let base_slot = (root_idx * per_root) as u64;
        let mut leaves = vec![0u8; per_root * n];
        let mut done = 0usize;
        while done < per_root {
            let chunk = (per_root - done).min(KEYGEN_LEAF_CHUNK);
            let pks = V::Engine::public_keys_batch(seed, label, base_slot + done as u64, chunk);
            for (k, pk) in pks.iter().enumerate() {
                let off = (done + k) * n;
                leaves[off..off + n].copy_from_slice(pk.as_ref());
            }
            done += chunk;
        }
        Self::from_leaves(&label, root_idx, leaves)
    }

    fn root(&self) -> V::Key {
        let n = V::Engine::NODE_LEN;
        let start = self.nodes.len() - n;
        V::Engine::decode_key(&self.nodes[start..])
    }

    fn merkle_path(&self, leaf_idx: usize) -> E::Path<V::Key> {
        let n = V::Engine::NODE_LEN;
        let mut idx = leaf_idx;
        let mut level_off = 0usize;
        let mut level_len = slots_per_root::<E>();

        E::build_path(|_| {
            let sib = idx ^ 1;
            let off = (level_off + sib) * n;
            let node = V::Engine::decode_key(&self.nodes[off..off + n]);
            level_off += level_len;
            level_len >>= 1;
            idx >>= 1;
            node
        })
    }
}

/// Computes only the `V::Key` root of subtree `root_idx` using bounded working memory.
fn compute_subtree_root<V: QuorumVariant, E: EpochConfig>(
    seed: &[u8; SEED_LEN],
    label: Label,
    root_idx: usize,
) -> V::Key {
    let n = V::Engine::NODE_LEN;
    let per_root = slots_per_root::<E>();
    let base_slot = (root_idx * per_root) as u64;
    let mut level = vec![0u8; per_root * n];
    let mut done = 0usize;
    while done < per_root {
        let chunk = (per_root - done).min(KEYGEN_LEAF_CHUNK);
        let pks = V::Engine::public_keys_batch(seed, label, base_slot + done as u64, chunk);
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
    V::Engine::decode_key(&level[..n])
}

/// Published per-validator epoch Merkle roots (`label` + `E::NUM_ROOTS` roots).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EpochRoots<V: QuorumVariant, E: EpochConfig> {
    /// Validator's per-epoch randomizer label.
    pub label: Label,
    /// `E::NUM_ROOTS` Merkle subtree roots (direct one-time keys when `HEIGHT == 0`).
    roots: Vec<V::Key>,
    /// Fixes the number of roots through the epoch configuration.
    _epoch: PhantomData<E>,
}

impl<V: QuorumVariant, E: EpochConfig> EpochRoots<V, E> {
    /// Constructs `EpochRoots` after verifying the root count matches `E::NUM_ROOTS`.
    pub fn new(label: Label, roots: Vec<V::Key>) -> Option<Self> {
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
    pub fn roots(&self) -> &[V::Key] {
        &self.roots
    }
}

impl<V: QuorumVariant, E: EpochConfig> Write for EpochRoots<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.label);
        for root in &self.roots {
            root.write(buf);
        }
    }
}

impl<V: QuorumVariant, E: EpochConfig> Read for EpochRoots<V, E> {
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

impl<V: QuorumVariant, E: EpochConfig> FixedSize for EpochRoots<V, E> {
    const SIZE: usize = crate::LABEL_LEN + E::NUM_ROOTS * V::Key::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<V: QuorumVariant, E: EpochConfig> arbitrary::Arbitrary<'_> for EpochRoots<V, E> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let label = u.arbitrary()?;
        let mut roots = Vec::with_capacity(E::NUM_ROOTS);
        for _ in 0..E::NUM_ROOTS {
            roots.push(V::Engine::arbitrary_key(u)?);
        }
        Ok(Self {
            label,
            roots,
            _epoch: PhantomData,
        })
    }
}

/// A validator's identity signature binds its [EpochRoots] to an epoch and QUASI parameters.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct EpochRegistration<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> {
    /// Epoch identifier.
    pub epoch_id: u64,
    /// Validator's published epoch roots.
    pub roots: EpochRoots<V, E>,
    /// Identity signature over the registration payload.
    pub signature: P::Signature,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> EpochRegistration<P, V, E> {
    fn registration_payload(epoch_id: u64, roots: &EpochRoots<V, E>) -> Vec<u8> {
        let mut params = [0u8; MAX_PARAM_BYTES];
        let params_len = V::Engine::write_parameters::<E>(&mut params);
        let domain = V::Engine::DOMAINS.registration;
        let mut payload =
            Vec::with_capacity(domain.len() + params_len + 8 + EpochRoots::<V, E>::SIZE);
        payload.extend_from_slice(domain);
        payload.extend_from_slice(&params[..params_len]);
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

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Write for EpochRegistration<P, V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.epoch_id.write(buf);
        self.roots.write(buf);
        self.signature.write(buf);
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Read for EpochRegistration<P, V, E> {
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

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> FixedSize
    for EpochRegistration<P, V, E>
{
    const SIZE: usize = u64::SIZE + EpochRoots::<V, E>::SIZE + P::Signature::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> arbitrary::Arbitrary<'a>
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

/// One validator's secret seed and public commitments for an epoch.
pub struct EpochTree<V: QuorumVariant, E: EpochConfig> {
    seed: Secret<[u8; SEED_LEN]>,
    label: Label,
    roots: Vec<V::Key>,
    active_roots: usize,
    #[cfg(feature = "std")]
    initial_subtree: FlatSubtree<V, E>,
    _epoch: PhantomData<E>,
}

impl<V: QuorumVariant, E: EpochConfig> EpochTree<V, E> {
    /// Builds all `E::NUM_ROOTS` subtrees sequentially.
    pub fn build(seed: [u8; SEED_LEN], label: Label) -> Self {
        Self::build_parallel(seed, label, &commonware_parallel::Sequential)
    }

    /// Builds all subtrees in parallel using `strategy`.
    pub fn build_parallel(seed: [u8; SEED_LEN], label: Label, strategy: &impl Strategy) -> Self {
        Self::build_prefix(seed, label, E::NUM_ROOTS, strategy)
    }

    /// Builds `active_roots` subtrees and fills unused entries with distinct empty commitments.
    ///
    /// For pure slot-major layouts (`E::SUBTREE_HEIGHT == 0`), keys are generated in SIMD-wide
    /// chunks of up to 512 slots per worker to saturate all hash lanes.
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
                V::Engine::public_keys_batch(&seed, label, start as u64, count)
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
            #[cfg(feature = "std")]
            initial_subtree,
            _epoch: PhantomData,
        }
    }

    /// Restores a full tree from its seed and registered roots.
    pub fn from_roots(seed: [u8; SEED_LEN], roots: EpochRoots<V, E>) -> Option<Self> {
        Self::from_roots_prefix(seed, roots, E::NUM_ROOTS)
    }

    /// Restores a tree with signing limited to the first `active_roots` subtrees.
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

    /// Returns the number of active subtrees backed by real QOTS keys.
    pub const fn active_roots(&self) -> usize {
        self.active_roots
    }

    /// Returns the maximum number of signing slots available in this tree.
    pub const fn max_slots(&self) -> usize {
        self.active_roots * slots_per_root::<E>()
    }
}

/// A QUASI vote signature encodes as `slot || signature || path` without padding.
///
/// For `QuasiBlake3Q1` with pure slot-major `TreeLayout<SLOTS, 0>`, a vote signature is
/// `4 + 32 + 0 = 36` bytes.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct VoteSignature<V: QuorumVariant, E: EpochConfig> {
    /// One-time key slot in `0..E::SLOTS`.
    pub slot: u32,
    /// One-time signature under `K(slot)`.
    pub signature: V::Sig,
    /// Inline Merkle authentication path of length `E::SUBTREE_HEIGHT` (empty for `HEIGHT == 0`).
    pub path: E::Path<V::Key>,
    /// Binds the path to its epoch tree dimensions.
    _epoch: PhantomData<E>,
}

impl<V: QuorumVariant, E: EpochConfig> VoteSignature<V, E> {
    /// Constructs a [VoteSignature] from its fields.
    pub const fn new(slot: u32, signature: V::Sig, path: E::Path<V::Key>) -> Self {
        Self {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        }
    }
}

impl<V: QuorumVariant, E: EpochConfig> Write for VoteSignature<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.slot.write(buf);
        self.signature.write(buf);
        for node in self.path.as_ref() {
            node.write(buf);
        }
    }
}

impl<V: QuorumVariant, E: EpochConfig> Read for VoteSignature<V, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let slot = u32::read(buf)?;
        if (slot as usize) >= E::SLOTS {
            return Err(CodecError::Invalid(
                "quasi::consensus::VoteSignature",
                "slot out of range",
            ));
        }
        let signature = V::Sig::read(buf)?;
        let mut err = None;
        let path = E::build_path(|_| {
            if err.is_some() {
                return V::Engine::zero_key();
            }
            match V::Key::read(buf) {
                Ok(node) => node,
                Err(e) => {
                    err = Some(e);
                    V::Engine::zero_key()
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

impl<V: QuorumVariant, E: EpochConfig> FixedSize for VoteSignature<V, E> {
    const SIZE: usize = u32::SIZE + V::Sig::SIZE + E::SUBTREE_HEIGHT * V::Key::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<V: QuorumVariant, E: EpochConfig> arbitrary::Arbitrary<'_> for VoteSignature<V, E> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let max_slot = (E::SLOTS - 1) as u32;
        let slot = u.int_in_range(0..=max_slot)?;
        let signature = V::Engine::arbitrary_sig(u)?;
        let mut err = None;
        let path = E::build_path(|_| {
            if err.is_some() {
                return V::Engine::zero_key();
            }
            match V::Engine::arbitrary_key(u) {
                Ok(node) => node,
                Err(e) => {
                    err = Some(e);
                    V::Engine::zero_key()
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
pub struct Certificate<V: QuorumVariant, E: EpochConfig> {
    /// Bitmap of participants who signed this certificate.
    pub signers: Signers,
    /// Per-signer vote signatures in ascending participant order matching `signers`.
    pub signatures: Vec<VoteSignature<V, E>>,
}

impl<V: QuorumVariant, E: EpochConfig> Write for Certificate<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.signers.write(buf);
        for sig in &self.signatures {
            sig.write(buf);
        }
    }
}

impl<V: QuorumVariant, E: EpochConfig> EncodeSize for Certificate<V, E> {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.signatures.len() * VoteSignature::<V, E>::SIZE
    }
}

impl<V: QuorumVariant, E: EpochConfig> Read for Certificate<V, E> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        let signers = Signers::read_cfg(buf, max_participants)?;
        let count = signers.count();
        if count == 0 {
            return Err(CodecError::Invalid(
                "quasi::consensus::Certificate",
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
impl<V: QuorumVariant, E: EpochConfig> arbitrary::Arbitrary<'_> for Certificate<V, E> {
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

#[cfg(feature = "std")]
struct SlidingState<V: QuorumVariant, E: EpochConfig> {
    next_slot: u64,
    current: FlatSubtree<V, E>,
    previous: Option<FlatSubtree<V, E>>,
    next_root_idx: usize,
    next_leaves: Vec<u8>,
    next_built: usize,
}

#[cfg(feature = "std")]
impl<V: QuorumVariant, E: EpochConfig> SlidingState<V, E> {
    fn new(initial: FlatSubtree<V, E>, active_roots: usize) -> Self {
        let per_root = slots_per_root::<E>();
        let next_leaves = if E::SUBTREE_HEIGHT > 0 && active_roots > 1 {
            vec![0u8; per_root * V::Engine::NODE_LEN]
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
        roots: &[V::Key],
        active_roots: usize,
        target_root: usize,
        assigned: bool,
    ) -> Option<&FlatSubtree<V, E>> {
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
        let n = V::Engine::NODE_LEN;
        let new_subtree = if target_root == self.next_root_idx && !self.next_leaves.is_empty() {
            if self.next_built < per_root {
                let base_slot = (target_root * per_root) as u64;
                let mut done = self.next_built;
                while done < per_root {
                    let chunk = (per_root - done).min(KEYGEN_LEAF_CHUNK);
                    let pks =
                        V::Engine::public_keys_batch(seed, label, base_slot + done as u64, chunk);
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
        let pks = V::Engine::public_keys_batch(seed, label, start_slot, count);
        let n = V::Engine::NODE_LEN;
        for (k, pk) in pks.iter().enumerate() {
            let off = (self.next_built + k) * n;
            self.next_leaves[off..off + n].copy_from_slice(pk.as_ref());
        }
        self.next_built += count;
        count
    }
}

struct SignerState<V: QuorumVariant, E: EpochConfig> {
    index: Participant,
    seed: Secret<[u8; SEED_LEN]>,
    label: Label,
    roots: Vec<V::Key>,
    active_roots: usize,
    max_slots: u32,
    #[cfg(feature = "std")]
    sliding: Mutex<SlidingState<V, E>>,
    #[cfg(not(feature = "std"))]
    next_slot: AtomicU32,
    _epoch: PhantomData<E>,
}

impl<V: QuorumVariant, E: EpochConfig> Debug for SignerState<V, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignerState")
            .field("index", &self.index)
            .field("active_roots", &self.active_roots)
            .field("max_slots", &self.max_slots)
            .finish()
    }
}

impl<V: QuorumVariant, E: EpochConfig> SignerState<V, E> {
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
    fn sign_payload(
        &self,
        requested: Option<u32>,
        payload: &[u8; DIGEST_LEN],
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
                    .expose(|s| FlatSubtree::<V, E>::build(s, self.label, root_idx));
                if subtree.root() != self.roots[root_idx] {
                    self.next_slot.store(self.max_slots, AtomicOrdering::SeqCst);
                    return None;
                }
                subtree.merkle_path(leaf_idx)
            };
            (slot, path)
        };

        let signature = self
            .seed
            .expose(|s| V::Engine::sign_stateless_payload(s, self.label, u64::from(slot), payload));
        Some(VoteSignature {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        })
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

/// Signs once per protocol-assigned slot, in any order. Share one signer per tree.
/// Recover every slot that the protocol can still request before resuming signing.
#[derive(Debug)]
pub struct SlotSigner<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> {
    participants: u32,
    signer: SignerState<V, E>,
    namespace: N,
    spent: BitMap,
    _identity: PhantomData<P>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> SlotSigner<P, V, E, N> {
    /// Opens a full tree at its registered participant index.
    ///
    /// Returns `None` if the committee size fails `V::supports_committee_for_slots`, `tree` is
    /// partial or its roots are not registered in `participants`.
    pub fn new(
        namespace: &[u8],
        participants: &BiMap<P, EpochRoots<V, E>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        let participants_u32 = check_committee_size::<V, E>(participants.len())?;
        if tree.max_slots() != E::SLOTS {
            return None;
        }
        let identity = participants.get_key(&tree.roots())?.clone();
        let index = participants.position(&identity)?;
        Some(Self {
            participants: participants_u32,
            signer: SignerState::new(Participant::from_usize(index), tree),
            namespace: N::derive(namespace),
            spent: BitMap::zeroes(E::SLOTS as u64),
            _identity: PhantomData,
        })
    }

    /// Index of the registered signing tree.
    pub const fn index(&self) -> Participant {
        self.signer.index
    }

    /// Number of registered participants bound by this signer.
    pub const fn participants(&self) -> u32 {
        self.participants
    }

    /// Returns whether `slot` is within range and already spent.
    pub fn is_spent(&self, slot: u32) -> bool {
        (slot as usize) < E::SLOTS && self.spent.get(u64::from(slot))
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
        self.sign_reserved(slot, subject)
    }

    /// Atomically verifies that neither `slot` nor `exclude` is spent, marks both spent, and
    /// signs at `slot`.
    ///
    /// Used when two disjoint slots (such as `Finalize(v)` and `Nullify(v)`) are mutually
    /// exclusive per view.
    pub fn sign_exclusive(
        &mut self,
        slot: u32,
        exclude: u32,
        subject: impl Subject<Namespace = N>,
    ) -> Option<VoteSignature<V, E>> {
        if (slot as usize) >= E::SLOTS
            || (exclude as usize) >= E::SLOTS
            || self.spent.get(u64::from(slot))
            || self.spent.get(u64::from(exclude))
        {
            return None;
        }
        self.spent.set(u64::from(slot), true);
        self.spent.set(u64::from(exclude), true);
        self.sign_reserved(slot, subject)
    }

    fn sign_reserved(
        &self,
        slot: u32,
        subject: impl Subject<Namespace = N>,
    ) -> Option<VoteSignature<V, E>> {
        let digest = statement_digest::<V, E>(
            self.participants,
            subject.namespace(&self.namespace),
            &subject.message(),
        );
        let payload =
            V::Engine::single_vote_payload(&digest, self.participants, self.signer.index.get());
        self.signer.sign_payload(Some(slot), &payload)
    }
}

/// A QUASI or Salted Sugar-QUASI committee with identity keys `P`, variant `V`, epoch tree `E`
/// and subject namespace `N`.
#[derive(Clone, Debug)]
pub struct Generic<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> {
    participants: Arc<BiMap<P, EpochRoots<V, E>>>,
    signer: Option<Arc<SignerState<V, E>>>,
    namespace: N,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> Generic<P, V, E, N> {
    /// Creates a signer for the participant whose label and full root list match `tree`.
    ///
    /// Returns `None` if the committee size fails `V::supports_committee_for_slots` or `tree` is
    /// not registered in `participants`.
    pub fn signer(
        namespace: &[u8],
        participants: BiMap<P, EpochRoots<V, E>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        check_committee_size::<V, E>(participants.len())?;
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
    ///
    /// Returns `None` if the committee size fails `V::supports_committee_for_slots`.
    pub fn verifier(namespace: &[u8], participants: BiMap<P, EpochRoots<V, E>>) -> Option<Self> {
        check_committee_size::<V, E>(participants.len())?;
        Some(Self {
            participants: Arc::new(participants),
            signer: None,
            namespace: N::derive(namespace),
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

    /// Builds up to `max_leaves` leaves of the next subtree and returns the number built.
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

    /// Returns the signed slot and advances the counter if needed.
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

    /// Spends the next slot to sign `subject`.
    pub fn sign<S>(&self, subject: impl Subject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: commonware_cryptography::certificate::StatefulSigner<Signature = VoteSignature<V, E>>,
    {
        let signer = self.signer.as_ref()?;
        let n = self.participants.len() as u32;
        let digest =
            statement_digest::<V, E>(n, subject.namespace(&self.namespace), &subject.message());
        let payload = V::Engine::single_vote_payload(&digest, n, signer.index.get());
        let vote = signer.sign_payload(None, &payload)?;
        Some(Attestation {
            signer: signer.index,
            signature: vote.into(),
        })
    }

    /// Verifies a single attestation share against its signer's codeword symbols and registered
    /// roots.
    ///
    /// Individual shares are non-attributable; unforgeability holds across a verified quorum.
    pub fn verify_attestation<S>(
        &self,
        subject: impl Subject<Namespace = N>,
        attestation: &Attestation<S>,
    ) -> bool
    where
        S: Attester<Signature = VoteSignature<V, E>>,
    {
        let idx: usize = attestation.signer.into();
        let Some(roots) = self.participants.value(idx) else {
            return false;
        };
        let Some(vote) = attestation.signature.get() else {
            return false;
        };
        if (vote.slot as usize) >= E::SLOTS {
            return false;
        }
        let n = self.participants.len() as u32;
        let digest =
            statement_digest::<V, E>(n, subject.namespace(&self.namespace), &subject.message());
        let payload = V::Engine::single_vote_payload(&digest, n, attestation.signer.get());
        let Some(pk) = V::Engine::recover_key_single(
            roots.label,
            u64::from(vote.slot),
            &payload,
            &vote.signature,
        ) else {
            return false;
        };
        verify_merkle_path(roots, vote.slot, pk.as_ref(), vote.path.as_ref())
    }

    /// Checks attestations in one pooled SIMD batch using a single Reed-Solomon encoding of the
    /// subject digest.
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

        let n = self.participants.len() as u32;
        let digest =
            statement_digest::<V, E>(n, subject.namespace(&self.namespace), &subject.message());
        let prepared = V::Engine::prepare_subject(&digest, n);

        let mut batch_indices = Vec::with_capacity(items.len());
        let mut batch_inputs = Vec::with_capacity(items.len());
        for (i, att) in items.iter().enumerate() {
            let idx: usize = att.signer.into();
            let Some(roots) = self.participants.value(idx) else {
                continue;
            };
            let Some(vote) = att.signature.get() else {
                continue;
            };
            if (vote.slot as usize) >= E::SLOTS {
                continue;
            }
            let payload = V::Engine::vote_payload(&prepared, att.signer.get());
            batch_indices.push(i);
            batch_inputs.push((roots, payload, vote));
        }

        let batch_ok = map_vote_batches::<V, _, _>(&batch_inputs, verify_votes_chunk, strategy);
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
        S: Attester<Signature = VoteSignature<V, E>>,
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

    /// Verifies pending votes and combines them with verified votes to form a certificate.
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

    /// Verifies a quorum of distinct registered signers and their QOTS signatures.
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

    /// Verifies all pooled votes once across certificates and returns one verdict per certificate
    /// in input order.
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
        let mut items = Vec::new();
        let spans: Vec<_> = certificates
            .into_iter()
            .map(|(subject, certificate)| {
                collect_vote_range(&mut items, |items| {
                    self.collect_certificate_votes::<F>(subject, certificate, items)
                })
            })
            .collect();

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
        if certificate.signers.len() != self.participants.len() {
            return false;
        }
        let quorum = self.participants.quorum::<F>() as usize;
        let count = certificate.signers.count();
        if count < quorum || certificate.signatures.len() != count {
            return false;
        }

        let n = self.participants.len() as u32;
        let digest =
            statement_digest::<V, E>(n, subject.namespace(&self.namespace), &subject.message());
        let prepared = V::Engine::prepare_subject(&digest, n);

        out.reserve(count);
        for (signer, vote) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
        {
            let idx: usize = signer.into();
            let Some(roots) = self.participants.value(idx) else {
                return false;
            };
            if (vote.slot as usize) >= E::SLOTS {
                return false;
            }
            let payload = V::Engine::vote_payload(&prepared, signer.get());
            out.push((roots, payload, vote));
        }
        true
    }

    /// Votes share one pooled SIMD batch of QOTS chain evaluations.
    pub const fn is_batchable() -> bool {
        true
    }

    /// Individual QUASI shares are non-attributable; unforgeability holds only at quorum.
    pub const fn is_attributable() -> bool {
        false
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

fn map_vote_batches<V: QuorumVariant, T: Sync, R: Clone + Send>(
    items: &[T],
    process: impl Fn(&[T]) -> Vec<R> + Sync,
    strategy: &impl Strategy,
) -> Vec<R> {
    let work = V::Engine::VERIFY_WORK_PER_VOTE;
    strategy.run_batches(items.len(), NonZeroUsize::MIN, work, |batches| {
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
    [u8; DIGEST_LEN],
    &'a VoteSignature<V, E>,
);

fn verify_votes_chunk<V: QuorumVariant, E: EpochConfig>(
    chunk: &[VoteCheckItem<'_, V, E>],
) -> Vec<bool> {
    let mut rec_inputs = Vec::with_capacity(chunk.len());
    for &(roots, payload, vote) in chunk {
        rec_inputs.push((roots.label, u64::from(vote.slot), payload, &vote.signature));
    }
    let recovered = V::Engine::recover_keys_batch(&rec_inputs);
    chunk
        .iter()
        .zip(recovered)
        .map(|(&(roots, _, vote), pk)| {
            verify_merkle_path(roots, vote.slot, pk.as_ref(), vote.path.as_ref())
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

fn single_tree_max_hashes(leaves: u128, queried: u128) -> u128 {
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

fn max_proof_hashes_u128(max_participants: u128, signers: u128, num_roots: u128) -> u128 {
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

fn max_proof_hashes<E: EpochConfig>(max_participants: usize, signers: usize) -> usize {
    let best = max_proof_hashes_u128(
        max_participants as u128,
        signers as u128,
        E::NUM_ROOTS as u128,
    );
    usize::try_from(best.min(u128::from(u32::MAX))).unwrap_or(usize::MAX)
}

fn max_proof_hashes_for_committee<E: EpochConfig>(participants: u32) -> usize {
    let n = u128::from(participants);
    let r = E::NUM_ROOTS as u128;
    if n == 0 {
        return 0;
    }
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
fn hash_signer_meta<P: IdentityPublicKey, V: QuorumVariant>(
    participant_idx: u32,
    identity: &P,
    label: &Label,
) -> V::ConsensusDigest {
    let id_bytes = identity.encode();
    let mut prefix = [0u8; MAX_U64_VARINT_SIZE];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(id_bytes.len() as u64).write(&mut cursor);
        MAX_U64_VARINT_SIZE - cursor.len()
    };
    V::ConsensusHasher::hash(&[
        V::Engine::DOMAINS.lc_signer_meta,
        &participant_idx.to_le_bytes(),
        &prefix[..prefix_len],
        id_bytes.as_ref(),
        label,
    ])
}

#[inline]
fn hash_chunk_leaf<V: QuorumVariant>(
    chunk_idx: u32,
    participant_idx: u32,
    signer_meta: &V::ConsensusDigest,
    subtree_root: &[u8],
) -> V::ConsensusDigest {
    V::ConsensusHasher::hash(&[
        V::Engine::DOMAINS.lc_chunk_leaf,
        &chunk_idx.to_le_bytes(),
        &participant_idx.to_le_bytes(),
        signer_meta,
        &subtree_root[..V::Engine::NODE_LEN],
    ])
}

#[inline]
fn hash_empty_chunk_leaf<V: QuorumVariant>(chunk_idx: u32, leaf_idx: u32) -> V::ConsensusDigest {
    V::ConsensusHasher::hash(&[
        V::Engine::DOMAINS.lc_empty_chunk_leaf,
        &chunk_idx.to_le_bytes(),
        &leaf_idx.to_le_bytes(),
    ])
}

#[inline]
fn hash_chunk_node<V: QuorumVariant>(
    chunk_idx: u32,
    height: u8,
    node_idx: u32,
    left: &V::ConsensusDigest,
    right: &V::ConsensusDigest,
) -> V::ConsensusDigest {
    V::ConsensusHasher::hash(&[
        V::Engine::DOMAINS.lc_chunk_node,
        &chunk_idx.to_le_bytes(),
        &[height],
        &node_idx.to_le_bytes(),
        left,
        right,
    ])
}

#[inline]
fn hash_super_node<V: QuorumVariant>(
    height: u8,
    node_idx: u32,
    left: &V::ConsensusDigest,
    right: &V::ConsensusDigest,
) -> V::ConsensusDigest {
    V::ConsensusHasher::hash(&[
        V::Engine::DOMAINS.lc_super_node,
        &[height],
        &node_idx.to_le_bytes(),
        left,
        right,
    ])
}

#[inline]
fn hash_super_root<V: QuorumVariant, E: EpochConfig>(
    participants: NonZeroU32,
    chunks_tree_root: &V::ConsensusDigest,
) -> V::ConsensusDigest {
    let mut params = [0u8; MAX_PARAM_BYTES];
    let params_len = V::Engine::write_parameters::<E>(&mut params);
    V::ConsensusHasher::hash(&[
        V::Engine::DOMAINS.lc_super_root,
        &params[..params_len],
        &participants.get().to_le_bytes(),
        chunks_tree_root,
    ])
}

fn build_binary_tree<D: Digest>(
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

fn build_chunk_tree<V: QuorumVariant>(
    chunk_idx: u32,
    padded: usize,
    signer_metas: &[V::ConsensusDigest],
    chunk_roots: &[u8],
) -> Vec<V::ConsensusDigest> {
    let n = signer_metas.len();
    debug_assert_eq!(chunk_roots.len(), n * V::Engine::NODE_LEN);
    let mut leaves = Vec::with_capacity(padded);
    for (i, (meta, root)) in signer_metas
        .iter()
        .zip(chunk_roots.chunks_exact(V::Engine::NODE_LEN))
        .enumerate()
    {
        leaves.push(hash_chunk_leaf::<V>(chunk_idx, i as u32, meta, root));
    }
    for pad_idx in n..padded {
        leaves.push(hash_empty_chunk_leaf::<V>(chunk_idx, pad_idx as u32));
    }
    build_binary_tree(&leaves, |h, node_idx, left, right| {
        hash_chunk_node::<V>(chunk_idx, h, node_idx, left, right)
    })
}

fn prove_multiproof_into<D: Digest>(tree: &[D], indices: &[u32], proof: &mut Vec<D>) {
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
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct EpochCommitment<D: Digest> {
    /// Number of validators before padding the tree.
    pub participants: NonZeroU32,
    /// Commitment to the committee, its size and the QUASI parameters.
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
    /// Per-epoch QUASI domain-separation label.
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
/// [Certificate]. Every node in the upper chunk-major trees uses the variant's full digest.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CertificateProof<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> {
    /// Per-signer identities and labels in ascending participant order matching
    /// `certificate.signers`.
    pub signers: Vec<SignerProof<P>>,
    /// Concatenated participant multiproofs for each active chunk in ascending chunk order,
    /// followed by the upper chunk-tree multiproof.
    pub proof: Vec<V::ConsensusDigest>,
    /// Fixes the epoch layout (`E::NUM_ROOTS`) used to bound decoding.
    _epoch: PhantomData<E>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Write for CertificateProof<P, V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.signers.write(buf);
        self.proof.write(buf);
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> EncodeSize
    for CertificateProof<P, V, E>
{
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.proof.encode_size()
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> CertificateProof<P, V, E> {
    /// Constructs a [CertificateProof] from ordered signer metadata and canonical multiproof
    /// siblings.
    pub const fn new(signers: Vec<SignerProof<P>>, proof: Vec<V::ConsensusDigest>) -> Self {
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
        let signers_len = usize::read_cfg(buf, &RangeCfg::from(1..=max_participants))?;
        if let Some(expected) = expected_signers
            && signers_len != expected
        {
            return Err(CodecError::Invalid(
                "quasi::consensus::LightCertificate",
                "signer proof count mismatch",
            ));
        }
        let signers = commonware_codec::util::read_fixed_vec(buf, signers_len, &())?;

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
        V::ConsensusDigest: arbitrary::Arbitrary<'a>,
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

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Read for CertificateProof<P, V, E> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        Self::read_cfg_inner(buf, *max_participants, None)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> arbitrary::Arbitrary<'a>
    for CertificateProof<P, V, E>
where
    P: arbitrary::Arbitrary<'a>,
    V::ConsensusDigest: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let count = u.int_in_range(1usize..=8usize)?;
        Self::arbitrary_with_signers(u, count)
    }
}

/// Consensus [Certificate] bundled with its upper [CertificateProof] for light-client
/// verification against an [EpochCommitment].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct LightCertificate<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> {
    /// Unmodified consensus certificate.
    pub certificate: Certificate<V, E>,
    /// Upper Merkle proof opening each signer's recovered subtree root to the epoch super-root.
    pub proof: CertificateProof<P, V, E>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Write for LightCertificate<P, V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.certificate.write(buf);
        self.proof.write(buf);
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> EncodeSize
    for LightCertificate<P, V, E>
{
    fn encode_size(&self) -> usize {
        self.certificate.encode_size() + self.proof.encode_size()
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Read for LightCertificate<P, V, E> {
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
impl<'a, P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> arbitrary::Arbitrary<'a>
    for LightCertificate<P, V, E>
where
    P: arbitrary::Arbitrary<'a>,
    V::ConsensusDigest: arbitrary::Arbitrary<'a>,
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
pub struct EpochSuperTree<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> {
    commitment: EpochCommitment<V::ConsensusDigest>,
    identities: Vec<P>,
    labels: Vec<Label>,
    signer_metas: Vec<V::ConsensusDigest>,
    chunk_roots_raw: Vec<u8>,
    chunks_tree: Vec<V::ConsensusDigest>,
    _phantom: PhantomData<E>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> EpochSuperTree<P, V, E> {
    /// Builds a chunk-major commitment to the ordered committee.
    ///
    /// Returns `None` if the committee fails `V::supports_committee_for_slots`, is empty, exceeds
    /// `u32::MAX` or overflows allocation bounds.
    pub fn build(
        participants: &BiMap<P, EpochRoots<V, E>>,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        let n_u32 = check_committee_size::<V, E>(participants.len())?;
        let n = participants.len();
        let count = NonZeroU32::new(n_u32)?;
        let padded = n.checked_next_power_of_two()?;
        padded.checked_mul(2)?;
        E::NUM_ROOTS.checked_mul(2)?;
        let stride = n.checked_mul(V::Engine::NODE_LEN)?;
        let total_raw = E::NUM_ROOTS.checked_mul(stride)?;

        let entries: Vec<(u32, &P, &EpochRoots<V, E>)> = participants
            .keys()
            .iter()
            .zip(participants.values())
            .enumerate()
            .map(|(i, (id, roots))| (i as u32, id, roots))
            .collect();

        let signer_metas = strategy.map_collect_vec(&entries, |&(idx, id, roots)| {
            hash_signer_meta::<P, V>(idx, id, &roots.label)
        });

        let mut chunk_roots_raw = vec![0u8; total_raw];
        for (i, (_, _, roots)) in entries.iter().enumerate() {
            for (r, root) in roots.roots().iter().enumerate() {
                let off = r * stride + i * V::Engine::NODE_LEN;
                chunk_roots_raw[off..off + V::Engine::NODE_LEN].copy_from_slice(root.as_ref());
            }
        }

        let chunk_roots: Vec<V::ConsensusDigest> = if E::NUM_ROOTS == 1 {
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
                    hash_chunk_node::<V>(0, h, node_idx, left, right)
                })[1],
            ]
        } else {
            let chunk_indices: Vec<usize> = (0..E::NUM_ROOTS).collect();
            strategy.map_collect_vec(&chunk_indices, |&r| {
                let start = r * stride;
                let chunk_slice = &chunk_roots_raw[start..start + stride];
                build_chunk_tree::<V>(r as u32, padded, &signer_metas, chunk_slice)[1]
            })
        };

        let chunks_tree = build_binary_tree(&chunk_roots, hash_super_node::<V>);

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
    pub const fn commitment(&self) -> EpochCommitment<V::ConsensusDigest> {
        self.commitment
    }

    /// Constructs a [CertificateProof] for a [Certificate] without verifying signatures or quorum.
    pub fn prove(&self, certificate: &Certificate<V, E>) -> Option<CertificateProof<P, V, E>> {
        if certificate.signers.len() != self.commitment.participants.get() as usize {
            return None;
        }
        let count = certificate.signers.count();
        if count == 0 || certificate.signatures.len() != count {
            return None;
        }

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

        let n = self.signer_metas.len();
        let padded = n.next_power_of_two();
        let stride = n * V::Engine::NODE_LEN;
        let mut proof = Vec::new();
        let mut active_chunks = Vec::with_capacity(by_chunk.len());
        for (chunk_idx, chunk_signers) in by_chunk {
            let start = chunk_idx * stride;
            let chunk_tree = build_chunk_tree::<V>(
                chunk_idx as u32,
                padded,
                &self.signer_metas,
                &self.chunk_roots_raw[start..start + stride],
            );
            prove_multiproof_into(&chunk_tree, &chunk_signers, &mut proof);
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
#[derive(Clone, Debug)]
pub struct LightClientVerifier<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace>
{
    namespace: N,
    commitment: EpochCommitment<V::ConsensusDigest>,
    _phantom: PhantomData<(P, V, E)>,
}

type LightVoteCheckItem<'a, P, V, E> = (
    u32,
    &'a SignerProof<P>,
    [u8; DIGEST_LEN],
    &'a VoteSignature<V, E>,
);

fn recover_chunk_leaves_chunk<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig>(
    chunk: &[LightVoteCheckItem<'_, P, V, E>],
) -> Vec<Option<(u32, u32, V::ConsensusDigest)>> {
    let mut rec_inputs = Vec::with_capacity(chunk.len());
    for &(_, signer_proof, payload, vote) in chunk {
        rec_inputs.push((
            signer_proof.label,
            u64::from(vote.slot),
            payload,
            &vote.signature,
        ));
    }
    let recovered = V::Engine::recover_keys_batch(&rec_inputs);

    chunk
        .iter()
        .zip(recovered)
        .map(|(&(idx, signer_proof, _, vote), pk)| {
            let (root_idx, r_r) = compute_merkle_root_from_path::<V, E>(
                &signer_proof.label,
                vote.slot,
                pk.as_ref(),
                vote.path.as_ref(),
            )?;
            let chunk_idx = root_idx as u32;
            let signer_meta =
                hash_signer_meta::<P, V>(idx, &signer_proof.identity, &signer_proof.label);
            let leaf =
                hash_chunk_leaf::<V>(chunk_idx, idx, &signer_meta, &r_r[..V::Engine::NODE_LEN]);
            Some((chunk_idx, idx, leaf))
        })
        .collect()
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace>
    LightClientVerifier<P, V, E, N>
{
    /// Opens the authenticated commitment for this epoch.
    ///
    /// Returns `None` if `commitment.participants` fails `V::supports_committee_for_slots`.
    pub fn new(namespace: &[u8], commitment: EpochCommitment<V::ConsensusDigest>) -> Option<Self> {
        if !V::supports_committee_for_slots(commitment.participants.get(), E::SLOTS) {
            return None;
        }
        Some(Self {
            namespace: N::derive(namespace),
            commitment,
            _phantom: PhantomData,
        })
    }

    /// Returns the trusted epoch commitment.
    pub const fn commitment(&self) -> EpochCommitment<V::ConsensusDigest> {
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
        commonware_codec::util::max_items_size(n, SignerProof::<P>::SIZE)
            + commonware_codec::util::max_items_size(max_hashes, V::ConsensusDigest::SIZE)
    }

    /// Upper bound on the encoded size of a [LightCertificate] for `participants` validators.
    pub fn max_light_certificate_size(participants: u32) -> usize {
        Generic::<P, V, E, N>::max_certificate_size(participants)
            + Self::max_proof_size(participants)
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
        let mut items = Vec::with_capacity(certificate.signatures.len());
        if !self.collect_light_votes::<F>(subject, certificate, proof, &mut items) {
            return false;
        }
        let recovered = map_vote_batches::<V, _, _>(&items, recover_chunk_leaves_chunk, strategy);
        self.verify_leaves(&recovered, &proof.proof)
    }

    /// Verifies the pooled votes once and checks each certificate against its own proof.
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

        let recovered = map_vote_batches::<V, _, _>(&items, recover_chunk_leaves_chunk, strategy);
        spans
            .into_iter()
            .map(|(span, proof)| {
                span.is_some_and(|range| self.verify_leaves(&recovered[range], proof))
            })
            .collect()
    }

    fn verify_leaves(
        &self,
        leaves: &[Option<(u32, u32, V::ConsensusDigest)>],
        proof: &[V::ConsensusDigest],
    ) -> bool {
        if leaves.is_empty() {
            return false;
        }

        let mut by_chunk: BTreeMap<u32, Vec<(u32, V::ConsensusDigest)>> = BTreeMap::new();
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

        let mut chunk_roots = Vec::with_capacity(by_chunk.len());
        for (chunk_idx, chunk_leaves) in by_chunk {
            let Some(chunk_root) = verify_multiproof_from(
                val_depth,
                chunk_leaves,
                &mut proof_iter,
                |h, node_idx, left, right| {
                    hash_chunk_node::<V>(chunk_idx, h, node_idx, left, right)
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
            hash_super_node::<V>,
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
        let participants = self.commitment.participants.get();
        if certificate.signers.len() != participants as usize {
            return false;
        }
        let quorum = F::quorum(self.commitment.participants) as usize;
        let count = certificate.signers.count();
        if count < quorum || certificate.signatures.len() != count || proof.signers.len() != count {
            return false;
        }

        let digest = statement_digest::<V, E>(
            participants,
            subject.namespace(&self.namespace),
            &subject.message(),
        );
        let prepared = V::Engine::prepare_subject(&digest, participants);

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
            let payload = V::Engine::vote_payload(&prepared, signer.get());
            out.push((signer.get(), signer_proof, payload, vote));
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

/// Generates a Deterministic QUASI [commonware_cryptography::certificate::StatefulSigner]
/// for the protocol's `Subject`, `Namespace` and `Faults`.
#[macro_export]
macro_rules! impl_certificate_quasi {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        /// Protocol-specific consensus Deterministic QUASI signing and verification scheme.
        #[derive(Clone, Debug)]
        pub struct Scheme<
            P: commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > {
            generic: $crate::consensus::Generic<P, V, E, $namespace>,
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > Scheme<P, V, E>
        {
            /// Creates a signing scheme if `participants` satisfies `V::supports_committee` and
            /// `tree` matches a registered participant.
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

            /// Creates a read-only verifier scheme if `participants` satisfies
            /// `V::supports_committee`.
            pub fn verifier(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<
                    P,
                    $crate::consensus::EpochRoots<V, E>,
                >,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::consensus::Generic::verifier(namespace, participants)?,
                })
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
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::UnboundedCodec for Scheme<P, V, E>
        {
            fn certificate_codec_config_unbounded() -> usize {
                $crate::consensus::Generic::<P, V, E, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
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
            P: commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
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
            V: $crate::QuorumVariant,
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
            V: $crate::QuorumVariant,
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
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > {
            generic: $crate::consensus::LightClientVerifier<P, V, E, $namespace>,
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > LightVerifier<P, V, E>
        {
            /// Opens the authenticated commitment for this epoch if its committee size satisfies
            /// `V::supports_committee`.
            pub fn new(
                namespace: &[u8],
                commitment: $crate::consensus::EpochCommitment<V::ConsensusDigest>,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::consensus::LightClientVerifier::new(namespace, commitment)?,
                })
            }

            /// Returns the trusted epoch commitment.
            pub const fn commitment(
                &self,
            ) -> $crate::consensus::EpochCommitment<V::ConsensusDigest> {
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
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::UnboundedCodec for LightVerifier<P, V, E>
        {
            fn certificate_codec_config_unbounded() -> usize {
                u32::MAX as usize
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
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
        QuasiBlake3Q1, QuasiBlake3Q2, QuasiBlake3Q6, QuasiBlake3Q8, QuasiBlake3Q16, QuasiBlake3Q32,
        QuasiSha3Q1, QuasiSha256Q1, rs,
        sugar::{
            Signature as SugarSignature, SugarBlake3S2W1024, SugarBlake3S3W512Unstretched,
            SugarBlake3S3W1024, SugarSha3S3W512Unstretched, SugarSha256S3W512Unstretched,
            Variant as SugarVariant,
        },
    };
    use bytes::Bytes;
    use commonware_codec::{Copying, Decode, DecodeExt, Encode};
    use commonware_cryptography::{
        certificate::{StatefulSigner as _, UnboundedCodec as _, Verifier as _},
        ed25519::{PrivateKey as EdPrivateKey, PublicKey as EdPublicKey},
        sha256::Digest as Sha256Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{N3f1, test_rng};
    use rand_core::Rng as _;

    #[derive(Clone, Debug)]
    pub struct TestNs(Vec<u8>);

    impl Namespace for TestNs {
        fn derive(namespace: &[u8]) -> Self {
            Self(namespace.to_vec())
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub struct TestSubject<'a, D: Digest> {
        tag: &'a [u8],
        digest: D,
    }

    impl<'a, D: Digest> Subject for TestSubject<'a, D> {
        type Namespace = TestNs;

        fn namespace<'b>(&self, derived: &'b Self::Namespace) -> &'b [u8] {
            &derived.0
        }

        fn message(&self) -> Bytes {
            let mut out = Vec::with_capacity(self.tag.len() + D::SIZE);
            out.extend_from_slice(self.tag);
            out.extend_from_slice(self.digest.as_ref());
            Bytes::from(out)
        }
    }

    impl_certificate_quasi!(TestSubject<'a, D>, TestNs, N3f1);

    type SlotMajor64 = TreeLayout<64, 0>;
    type Subtree16x4 = TreeLayout<16, 2>;
    type SlotMajor4096 = TreeLayout<4096, 0>;

    type TestCommittee<V, E> = (BiMap<EdPublicKey, EpochRoots<V, E>>, Vec<EpochTree<V, E>>);

    fn build_committee<V: QuorumVariant, E: EpochConfig>(
        n: usize,
        active_roots: usize,
        seed_base: u64,
        strategy: &impl Strategy,
    ) -> TestCommittee<V, E> {
        let mut rng = commonware_utils::TestRng::new(seed_base);
        let mut keys = Vec::with_capacity(n);
        for _ in 0..n {
            let sk = EdPrivateKey::from_seed(rng.next_u64());
            let pk = sk.public_key();
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; crate::LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            keys.push((pk, seed, label));
        }
        keys.sort_by(|a, b| a.0.cmp(&b.0));

        let trees: Vec<EpochTree<V, E>> = keys
            .iter()
            .map(|(_, seed, label)| {
                EpochTree::<V, E>::build_prefix(*seed, *label, active_roots, strategy)
            })
            .collect();
        let pairs: Vec<(EdPublicKey, EpochRoots<V, E>)> = keys
            .into_iter()
            .zip(trees.iter())
            .map(|((pk, _, _), t)| (pk, t.roots()))
            .collect();
        let participants = BiMap::try_from(pairs).expect("unique identities and roots");
        (participants, trees)
    }

    fn verify_committee_roundtrip<V: QuorumVariant, E: EpochConfig>(
        n: usize,
        active_roots: usize,
        seed_base: u64,
    ) {
        let mut rng = commonware_utils::TestRng::new(seed_base);
        let strategy = Sequential;
        let (participants, trees) = build_committee::<V, E>(n, active_roots, seed_base, &strategy);
        let ns = b"test-quasi-consensus";
        let subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x42; 32]),
        };

        let quorum = N3f1::quorum(NonZeroU32::new(n as u32).unwrap()) as usize;
        let schemes: Vec<Scheme<EdPublicKey, V, E>> = trees
            .into_iter()
            .take(quorum)
            .map(|t| Scheme::signer(ns, participants.clone(), t).expect("sound committee"))
            .collect();
        assert!(!Scheme::<EdPublicKey, V, E>::is_attributable());
        assert!(Scheme::<EdPublicKey, V, E>::is_batchable());

        let atts: Vec<_> = schemes
            .iter()
            .map(|s| s.sign_after(subject, 0).expect("slot available"))
            .collect();

        let verifier =
            Scheme::<EdPublicKey, V, E>::verifier(ns, participants).expect("sound committee");
        for att in &atts {
            assert!(verifier.verify_attestation(&mut rng, subject, att, &Sequential));
        }

        let ver = verifier.verify_attestations(&mut rng, subject, atts.clone(), &strategy);
        assert!(ver.invalid.is_empty());
        assert_eq!(ver.verified.len(), quorum);

        let cert = verifier
            .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
            .expect("quorum assembly");
        assert!(verifier.verify_certificate(&mut rng, subject, &cert, &strategy));

        // Wrong subject fails.
        let bad_subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x43; 32]),
        };
        assert!(!verifier.verify_certificate(&mut rng, bad_subject, &cert, &strategy));

        // Light-client chunk-major super-tree proof roundtrip.
        let super_tree = verifier.epoch_super_tree(&strategy).expect("super tree");
        let light_cert = super_tree
            .prove_certificate(cert.clone())
            .expect("light cert");
        let encoded = light_cert.encode();
        let decoded = LightCertificate::<EdPublicKey, V, E>::decode_cfg(
            encoded.clone(),
            &verifier.certificate_codec_config(),
        )
        .expect("bounded decode");
        assert_eq!(decoded, light_cert);
        let decoded_unbounded = LightCertificate::<EdPublicKey, V, E>::decode_cfg(
            encoded.clone(),
            &Scheme::<EdPublicKey, V, E>::certificate_codec_config_unbounded(),
        )
        .expect("unbounded decode");
        assert_eq!(decoded_unbounded, light_cert);
        assert!(
            encoded.len()
                <= LightClientVerifier::<EdPublicKey, V, E, TestNs>::max_light_certificate_size(
                    n as u32
                )
        );

        let lv = LightVerifier::<EdPublicKey, V, E>::new(ns, super_tree.commitment())
            .expect("sound commitment");
        assert_eq!(lv.commitment(), super_tree.commitment());
        assert_eq!(lv.proof_codec_config(), n);
        assert!(
            light_cert.proof.encode().len()
                <= LightVerifier::<EdPublicKey, V, E>::max_proof_size(n as u32)
        );
        assert!(lv.verify_proof(
            subject,
            &light_cert.certificate,
            &light_cert.proof,
            &strategy
        ));
        assert!(lv.verify_certificate(&mut rng, subject, &light_cert, &strategy));
        assert!(!lv.verify_certificate(&mut rng, bad_subject, &light_cert, &strategy));
        assert_eq!(schemes[0].next_slot(), Some(1));
        schemes[0].recover_slot(1);
        let _ = schemes[0].prepare_next_subtree(1);
    }

    #[test]
    fn committee_soundness_enforced_at_construction() {
        let strategy = Sequential;
        let ns = b"soundness-check";

        // Q1 requires n >= 92 under N3f1; reject n = 91.
        let (p91, t91) = build_committee::<QuasiBlake3Q1, SlotMajor64>(91, 2, 10, &strategy);
        assert!(
            Generic::<EdPublicKey, QuasiBlake3Q1, SlotMajor64, TestNs>::verifier(ns, p91.clone())
                .is_none()
        );
        assert!(
            Generic::<EdPublicKey, QuasiBlake3Q1, SlotMajor64, TestNs>::signer(
                ns,
                p91.clone(),
                t91.into_iter().next().unwrap(),
            )
            .is_none()
        );
        assert!(EpochSuperTree::build(&p91, &strategy).is_none());
        assert!(
            LightClientVerifier::<EdPublicKey, QuasiBlake3Q1, SlotMajor64, TestNs>::new(
                ns,
                EpochCommitment {
                    participants: NonZeroU32::new(91).unwrap(),
                    root: <QuasiBlake3Q1 as Variant>::Digest::EMPTY,
                },
            )
            .is_none()
        );

        // Q2 requires n >= 44 under N3f1; reject n = 43.
        let (p43, _) = build_committee::<QuasiBlake3Q2, SlotMajor64>(43, 2, 11, &strategy);
        assert!(
            Generic::<EdPublicKey, QuasiBlake3Q2, SlotMajor64, TestNs>::verifier(ns, p43).is_none()
        );

        // Q16 requires n >= 2 under N3f1; reject n = 1.
        let (p1, _) = build_committee::<QuasiBlake3Q16, SlotMajor64>(1, 2, 12, &strategy);
        assert!(
            Generic::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::verifier(ns, p1).is_none()
        );

        // Q32 is sound even at n = 1.
        let (p1_q32, _) = build_committee::<QuasiBlake3Q32, SlotMajor64>(1, 2, 13, &strategy);
        assert!(
            Generic::<EdPublicKey, QuasiBlake3Q32, SlotMajor64, TestNs>::verifier(ns, p1_q32)
                .is_some()
        );
    }

    #[test]
    fn slot_major_and_subtree_committees_across_regimes() {
        // n = 4 (Q16), n = 10 (Q8), n = 16 (Q6), n = 46 (Q2), n = 94 (Q1), n = 100 (Q1), n = 260 (Q1 wraparound).
        verify_committee_roundtrip::<QuasiBlake3Q16, SlotMajor64>(4, 4, 100);
        verify_committee_roundtrip::<QuasiBlake3Q16, Subtree16x4>(4, 2, 101);
        verify_committee_roundtrip::<QuasiBlake3Q8, SlotMajor64>(10, 4, 102);
        verify_committee_roundtrip::<QuasiBlake3Q6, SlotMajor64>(16, 4, 103);
        verify_committee_roundtrip::<QuasiBlake3Q2, SlotMajor64>(46, 4, 104);
        verify_committee_roundtrip::<QuasiBlake3Q1, SlotMajor64>(94, 4, 105);
        verify_committee_roundtrip::<QuasiBlake3Q1, Subtree16x4>(100, 2, 106);
        verify_committee_roundtrip::<QuasiBlake3Q1, SlotMajor64>(260, 2, 107);
        verify_committee_roundtrip::<QuasiSha256Q1, SlotMajor64>(94, 2, 108);
        verify_committee_roundtrip::<QuasiSha3Q1, SlotMajor64>(94, 2, 109);
    }

    #[test]
    fn adversarial_single_share_collision_fails_at_quorum() {
        // Demonstrate why individual QUASI shares are non-attributable (1-byte collision in ~256
        // tries for Q1) while a quorum containing f+1 honest shares of M1 + f Byzantine shares
        // strictly rejects M2 != M1.
        let strategy = Sequential;
        let n = 100usize;
        let f = N3f1::max_faults(NonZeroU32::new(n as u32).unwrap()) as usize; // 33
        let quorum = N3f1::quorum(NonZeroU32::new(n as u32).unwrap()) as usize; // 67
        let honest = quorum - f; // 34 = f + 1

        let (participants, trees) =
            build_committee::<QuasiBlake3Q1, SlotMajor64>(n, 2, 200, &strategy);
        let ns = b"adversarial-quasi";
        let verifier =
            Scheme::<EdPublicKey, QuasiBlake3Q1, SlotMajor64>::verifier(ns, participants.clone())
                .unwrap();

        let m1 = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x11; 32]),
        };
        let d1 = statement_digest::<QuasiBlake3Q1, SlotMajor64>(
            n as u32,
            m1.namespace(&TestNs::derive(ns)),
            &m1.message(),
        );
        let mut sym1_p0 = [0u8; 1];
        rs::encode_party(&d1, n as u32, 0, 1, &mut sym1_p0);

        // Grind M2 != M1 that collides on participant 0's single Q1 symbol byte.
        let mut m2 = m1;
        for nonce in 1u64..100_000 {
            let mut raw = [0u8; 32];
            raw[..8].copy_from_slice(&nonce.to_le_bytes());
            let cand = TestSubject {
                tag: b"finalize",
                digest: Sha256Digest::from(raw),
            };
            let d2 = statement_digest::<QuasiBlake3Q1, SlotMajor64>(
                n as u32,
                cand.namespace(&TestNs::derive(ns)),
                &cand.message(),
            );
            let mut sym2_p0 = [0u8; 1];
            rs::encode_party(&d2, n as u32, 0, 1, &mut sym2_p0);
            if sym2_p0 == sym1_p0 && d2 != d1 {
                m2 = cand;
                break;
            }
        }
        assert_ne!(m1.digest, m2.digest);

        let schemes: Vec<_> = trees
            .into_iter()
            .map(|t| {
                Scheme::<EdPublicKey, QuasiBlake3Q1, SlotMajor64>::signer(
                    ns,
                    participants.clone(),
                    t,
                )
                .unwrap()
            })
            .collect();

        // Honest signer 0 signs M1; its individual share ALSO verifies on colliding M2!
        let mut rng = test_rng();
        let honest_att0 = schemes[0].sign_after(m1, 0).unwrap();
        assert!(verifier.verify_attestation(&mut rng, m1, &honest_att0, &Sequential));
        assert!(verifier.verify_attestation(&mut rng, m2, &honest_att0, &Sequential));

        // Assemble a quorum with f+1 honest shares for M1 (participants 0..honest)
        // plus f Byzantine shares forged directly for M2 (participants honest..quorum).
        let mut forged_atts = Vec::with_capacity(quorum);
        forged_atts.push(honest_att0);
        for s in &schemes[1..honest] {
            forged_atts.push(s.sign_after(m1, 0).unwrap());
        }
        for s in &schemes[honest..quorum] {
            forged_atts.push(s.sign_after(m2, 0).unwrap());
        }
        let forged_cert = verifier
            .assemble(
                NonEmpty::try_new(forged_atts.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();

        // Quorum verification MUST reject M2 (and also reject M1 because the f Byzantine shares
        // signed M2).
        assert!(!verifier.verify_certificate(&mut rng, m2, &forged_cert, &strategy));
        assert!(!verifier.verify_certificate(&mut rng, m1, &forged_cert, &strategy));

        // Light client MUST also reject the forged quorum certificate.
        let super_tree = verifier.epoch_super_tree(&strategy).unwrap();
        let lc_proof = super_tree.prove(&forged_cert).unwrap();
        let lc = LightClientVerifier::<EdPublicKey, QuasiBlake3Q1, SlotMajor64, TestNs>::new(
            ns,
            super_tree.commitment(),
        )
        .unwrap();
        assert!(!lc.verify_certificate::<N3f1>(m2, &forged_cert, &lc_proof, &strategy));
    }

    #[test]
    fn slot_signer_exclusive_pair_prevents_finalize_nullify_mix() {
        let strategy = Sequential;
        let (participants, trees) =
            build_committee::<QuasiBlake3Q16, SlotMajor64>(4, 64, 300, &strategy);
        let ns = b"slot-exclusive";
        let mut signer = SlotSigner::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(
            ns,
            &participants,
            trees.into_iter().next().unwrap(),
        )
        .unwrap();

        let subj = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x77; 32]),
        };

        // Sign Finalize at even slot 4, excluding odd slot 5.
        let sig = signer.sign_exclusive(4, 5, subj).expect("pair unused");
        assert_eq!(sig.slot, 4);
        assert!(signer.is_spent(4));
        assert!(signer.is_spent(5));

        // Neither slot 4 nor slot 5 can be signed again.
        assert!(signer.sign_exclusive(5, 4, subj).is_none());
        assert!(signer.sign(5, subj).is_none());
        assert!(signer.sign(4, subj).is_none());

        // Independent pair (6, 7) remains available.
        let sig7 = signer.sign_exclusive(7, 6, subj).expect("pair 6/7 unused");
        assert_eq!(sig7.slot, 7);
        assert!(signer.sign_exclusive(6, 7, subj).is_none());
    }

    #[test]
    fn slot_major_100_validators_67_signers_4096_slots_sizes_and_tampering() {
        let strategy = Sequential;
        let n = 100usize;
        let quorum = 67usize;
        // Build prefix of 4 active roots out of 4096 so the test runs in milliseconds while
        // keeping the exact 4096-root chunk-major tree geometry and wire sizes!
        let (participants, trees) =
            build_committee::<QuasiBlake3Q1, SlotMajor4096>(n, 4, 400, &strategy);
        let ns = b"size-test";
        let subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0xaa; 32]),
        };

        let schemes: Vec<_> = trees
            .into_iter()
            .take(quorum)
            .map(|t| {
                Scheme::<EdPublicKey, QuasiBlake3Q1, SlotMajor4096>::signer(
                    ns,
                    participants.clone(),
                    t,
                )
                .unwrap()
            })
            .collect();
        let atts: Vec<_> = schemes
            .iter()
            .map(|s| s.sign_after(subject, 0).unwrap())
            .collect();
        let verifier =
            Scheme::<EdPublicKey, QuasiBlake3Q1, SlotMajor4096>::verifier(ns, participants.clone())
                .unwrap();
        let cert = verifier
            .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
            .unwrap();

        let super_tree = verifier.epoch_super_tree(&strategy).unwrap();
        let proof = super_tree.prove(&cert).unwrap();
        let light = LightCertificate {
            certificate: cert.clone(),
            proof: proof.clone(),
        };

        // Pure slot-major Q1: VoteSignature = 4 + 32 = 36 B; 67 signers + 21 B Signers bitmap = 2,433 B.
        assert_eq!(VoteSignature::<QuasiBlake3Q1, SlotMajor4096>::SIZE, 36);
        assert_eq!(cert.encode().len(), 2_433);
        // Chunk-major proof for first 67 of 100 signers in chunk 0 of 4096:
        // 67 * 48 B signer metadata + 2 B varints + (5 validator + 12 chunk) * 32 B = 3,762 B.
        assert_eq!(proof.encode().len(), 3_762);
        assert_eq!(light.encode().len(), 6_195);
        let lc = LightClientVerifier::<EdPublicKey, QuasiBlake3Q1, SlotMajor4096, TestNs>::new(
            ns,
            super_tree.commitment(),
        )
        .unwrap();
        assert!(lc.verify_certificate::<N3f1>(
            subject,
            &light.certificate,
            &light.proof,
            &strategy
        ));

        // Tamper with a proof sibling -> reject.
        let mut bad_proof = proof.clone();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(bad_proof.proof[0].as_ref());
        bytes[0] ^= 0x01;
        bad_proof.proof[0] = <QuasiBlake3Q1 as Variant>::Digest::from(bytes);
        assert!(!lc.verify_certificate::<N3f1>(subject, &cert, &bad_proof, &strategy));

        // Trailing sibling -> reject.
        let mut trailing_proof = proof.clone();
        trailing_proof
            .proof
            .push(<QuasiBlake3Q1 as Variant>::Digest::EMPTY);
        assert!(!lc.verify_certificate::<N3f1>(subject, &cert, &trailing_proof, &strategy));

        // Truncated proof -> reject.
        let mut truncated_proof = proof.clone();
        truncated_proof.proof.pop();
        assert!(!lc.verify_certificate::<N3f1>(subject, &cert, &truncated_proof, &strategy));

        // Swapped signer label -> reject.
        let mut swapped_proof = proof;
        swapped_proof.signers[0].label[0] ^= 0xff;
        assert!(!lc.verify_certificate::<N3f1>(subject, &cert, &swapped_proof, &strategy));

        // Registration roundtrip check.
        let sk = EdPrivateKey::from_seed(999);
        let reg = EpochRegistration::<EdPublicKey, QuasiBlake3Q1, SlotMajor4096>::sign(
            &sk,
            b"reg",
            7,
            participants.value(0).unwrap().clone(),
        );
        assert!(reg.verify(&sk.public_key(), b"reg"));
        assert!(!reg.verify(&sk.public_key(), b"wrong-ns"));
    }

    #[test]
    fn sugar_committee_soundness_enforced_at_construction() {
        let strategy = Sequential;
        let ns = b"sugar-soundness-check";

        // S3W1024 requires g = n - 3f >= 3 (n = 3f + 3). Reject n = 4 (g = 1) and n = 5 (g = 2).
        for bad_n in [4usize, 5, 64] {
            let (p, t) = build_committee::<SugarBlake3S3W1024, SlotMajor64>(
                bad_n,
                1,
                500 + bad_n as u64,
                &strategy,
            );
            assert!(
                Generic::<EdPublicKey, SugarBlake3S3W1024, SlotMajor64, TestNs>::verifier(
                    ns,
                    p.clone()
                )
                .is_none()
            );
            assert!(
                Generic::<EdPublicKey, SugarBlake3S3W1024, SlotMajor64, TestNs>::signer(
                    ns,
                    p.clone(),
                    t.into_iter().next().unwrap(),
                )
                .is_none()
            );
            assert!(EpochSuperTree::build(&p, &strategy).is_none());
            assert!(
                LightClientVerifier::<EdPublicKey, SugarBlake3S3W1024, SlotMajor64, TestNs>::new(
                    ns,
                    EpochCommitment {
                        participants: NonZeroU32::new(bad_n as u32).unwrap(),
                        root: <SugarBlake3S3W1024 as SugarVariant>::Digest::EMPTY,
                    },
                )
                .is_none()
            );
        }

        // S3W1024 accepts n = 6 (g = 3).
        let (p6, _) = build_committee::<SugarBlake3S3W1024, SlotMajor64>(6, 1, 510, &strategy);
        assert!(
            Generic::<EdPublicKey, SugarBlake3S3W1024, SlotMajor64, TestNs>::verifier(ns, p6)
                .is_some()
        );

        // S2W1024 requires g >= 2: rejects n = 4 (g = 1), accepts n = 5 (g = 2).
        let (p4, _) = build_committee::<SugarBlake3S2W1024, SlotMajor64>(4, 1, 511, &strategy);
        assert!(
            Generic::<EdPublicKey, SugarBlake3S2W1024, SlotMajor64, TestNs>::verifier(ns, p4)
                .is_none()
        );
        let (p5, _) = build_committee::<SugarBlake3S2W1024, SlotMajor64>(5, 1, 512, &strategy);
        assert!(
            Generic::<EdPublicKey, SugarBlake3S2W1024, SlotMajor64, TestNs>::verifier(ns, p5)
                .is_some()
        );
    }

    #[test]
    fn sugar_slot_major_and_subtree_committees_across_regimes() {
        verify_committee_roundtrip::<SugarBlake3S3W512Unstretched, SlotMajor64>(6, 2, 600);
        verify_committee_roundtrip::<SugarBlake3S3W512Unstretched, Subtree16x4>(6, 2, 601);
        verify_committee_roundtrip::<SugarBlake3S3W1024, SlotMajor64>(6, 2, 602);
        verify_committee_roundtrip::<SugarSha256S3W512Unstretched, SlotMajor64>(6, 2, 603);
        verify_committee_roundtrip::<SugarSha3S3W512Unstretched, SlotMajor64>(6, 2, 604);
        verify_committee_roundtrip::<SugarBlake3S2W1024, SlotMajor64>(5, 2, 605);
    }

    #[test]
    fn sugar_slot_major_96_validators_65_signers_4096_slots_sizes_and_tampering() {
        let strategy = Sequential;
        let n = 96usize;
        let quorum = 65usize;
        let (participants, trees) =
            build_committee::<SugarBlake3S3W1024, SlotMajor4096>(n, 2, 700, &strategy);
        let ns = b"sugar-size-test";
        let subject = TestSubject {
            tag: b"notarize",
            digest: Sha256Digest::from([0xbb; 32]),
        };

        let schemes: Vec<_> = trees
            .into_iter()
            .take(quorum)
            .map(|t| {
                Scheme::<EdPublicKey, SugarBlake3S3W1024, SlotMajor4096>::signer(
                    ns,
                    participants.clone(),
                    t,
                )
                .unwrap()
            })
            .collect();
        let atts: Vec<_> = schemes
            .iter()
            .map(|s| s.sign_after(subject, 0).unwrap())
            .collect();
        let verifier = Scheme::<EdPublicKey, SugarBlake3S3W1024, SlotMajor4096>::verifier(
            ns,
            participants.clone(),
        )
        .unwrap();
        let cert = verifier
            .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
            .unwrap();

        let mut rng = test_rng();
        assert!(verifier.verify_certificate(&mut rng, subject, &cert, &strategy));

        let super_tree = verifier.epoch_super_tree(&strategy).unwrap();
        let proof = super_tree.prove(&cert).unwrap();
        let light = LightCertificate {
            certificate: cert.clone(),
            proof: proof.clone(),
        };

        // Pure slot-major S3W1024: VoteSignature = 4 + 144 = 148 B.
        // 65 signers + 20 B Signers bitmap (96-bit bitmap) = 9,640 B.
        assert_eq!(
            VoteSignature::<SugarBlake3S3W1024, SlotMajor4096>::SIZE,
            148
        );
        assert_eq!(cert.encode().len(), 9_640);
        // Chunk-major proof for first 65 of 96 signers in chunk 0 of 4096:
        // 65 * 48 B signer metadata + 2 B varints + (6 validator + 12 chunk) * 32 B = 3,698 B.
        assert_eq!(proof.encode().len(), 3_698);
        assert_eq!(light.encode().len(), 13_338);

        let lc =
            LightClientVerifier::<EdPublicKey, SugarBlake3S3W1024, SlotMajor4096, TestNs>::new(
                ns,
                super_tree.commitment(),
            )
            .unwrap();
        assert!(lc.verify_certificate::<N3f1>(
            subject,
            &light.certificate,
            &light.proof,
            &strategy
        ));

        // Tamper with the first signer's committed salt -> both full and light verifiers reject.
        let mut bad_cert = cert.clone();
        let mut bad_raw = bad_cert.signatures[0].signature.as_ref().to_vec();
        bad_raw[0] ^= 0x01;
        bad_cert.signatures[0].signature =
            SugarSignature::<SugarBlake3S3W1024>::decode(Copying(bad_raw.as_slice())).unwrap();
        assert!(!verifier.verify_certificate(&mut rng, subject, &bad_cert, &strategy));
        assert!(!lc.verify_certificate::<N3f1>(subject, &bad_cert, &proof, &strategy));

        // Registration roundtrip check.
        let sk = EdPrivateKey::from_seed(998);
        let reg = EpochRegistration::<EdPublicKey, SugarBlake3S3W1024, SlotMajor4096>::sign(
            &sk,
            b"sugar-reg",
            7,
            participants.value(0).unwrap().clone(),
        );
        assert!(reg.verify(&sk.public_key(), b"sugar-reg"));
        assert!(!reg.verify(&sk.public_key(), b"wrong-ns"));
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<EpochRoots<QuasiBlake3Q1, TreeLayout<8, 0>>>,
            CodecConformance<EpochRegistration<EdPublicKey, QuasiBlake3Q1, TreeLayout<8, 0>>>,
            CodecConformance<VoteSignature<QuasiBlake3Q1, TreeLayout<8, 0>>>,
            CodecConformance<VoteSignature<QuasiBlake3Q1, TreeLayout<4, 2>>>,
            CodecConformance<Certificate<QuasiBlake3Q1, TreeLayout<8, 0>>>,
            CodecConformance<EpochCommitment<<QuasiBlake3Q1 as Variant>::Digest>>,
            CodecConformance<SignerProof<EdPublicKey>>,
            CodecConformance<CertificateProof<EdPublicKey, QuasiBlake3Q1, TreeLayout<8, 0>>>,
            CodecConformance<LightCertificate<EdPublicKey, QuasiBlake3Q1, TreeLayout<8, 0>>>,
            CodecConformance<EpochRoots<SugarBlake3S3W1024, TreeLayout<8, 0>>>,
            CodecConformance<EpochRegistration<EdPublicKey, SugarBlake3S3W1024, TreeLayout<8, 0>>>,
            CodecConformance<VoteSignature<SugarBlake3S3W1024, TreeLayout<8, 0>>>,
            CodecConformance<VoteSignature<SugarBlake3S3W1024, TreeLayout<4, 2>>>,
            CodecConformance<Certificate<SugarBlake3S3W1024, TreeLayout<8, 0>>>,
            CodecConformance<CertificateProof<EdPublicKey, SugarBlake3S3W1024, TreeLayout<8, 0>>>,
            CodecConformance<LightCertificate<EdPublicKey, SugarBlake3S3W1024, TreeLayout<8, 0>>>,
        }
    }
}
