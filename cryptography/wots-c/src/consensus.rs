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
//! With `std`, signers ([SlotSigner] and [Generic::signer]) cache the active non-zero-height
//! subtree and prepare leaves for the next one. [SlotSigner] also keeps the last replaced subtree
//! for out-of-order votes. Without `std`, signers rebuild non-zero-height subtrees on demand.
//!
//! # Light Clients
//!
//! Full validators recover a one-time key from the signed subject and [VoteSignature], then check
//! its path against the signer's [EpochRoots]. Light clients keep an authenticated commitment to
//! all of these roots in one of two layouts.
//!
//! In the validator-major layout ([EpochSuperTree], [LightClientVerifier]), each validator's
//! `NUM_ROOTS` subtree roots hash into one root per validator, and a committee tree commits to all
//! validators. Signers can use any slots, so this layout suits counter-order signing.
//!
//! In the aligned layout ([aligned::EpochSuperTree], [aligned::LightClientVerifier]), subtree
//! roots are grouped into one chunk per root index. Every vote in a certificate must fall in the
//! same chunk `r = slot / B`, where `B = SLOTS / NUM_ROOTS`. All signers then share one path of
//! `log2(NUM_ROOTS)` siblings above the chunk.
//!
//! ```text
//!   Validator-major (any slots)                  Aligned (same chunk r)
//!   R_{i,r} --[log2(R) per signer]--> val_i      R_{i,r} + meta_i --> chunk_leaf(r, i)
//!   val_i   --[1 multiproof / n]----> super      chunk_leaf(r, i) --[1 multiproof / n]--> chunk_r
//!                                                chunk_r --[log2(R) shared]-------------> super
//! ```
//!
//! # Collision Resistance
//!
//! In the validator-major layout, each internal node of a validator's roots tree is truncated to
//! `V::N` bytes and addressed by `(participant_idx, label, height, node_idx)`. Honest validators
//! keep `8 * V::N`-bit second-preimage resistance, and 16-byte profiles need half the path bytes of
//! full digests.
//!
//! With `V::N = 16` and `NUM_ROOTS >= 2`, a Byzantine validator can search `2^64` sibling pairs
//! before registering to find a collision in its own roots tree. A light verifier would then accept
//! a vote that full validators reject. Subtrees below the registered roots have the same `2^64`
//! self-collision bound. Honest unforgeability and quorum certificate safety remain at 128 bits.
//!
//! Above the registered roots, collision resistance is 128 bits when `V::N = 32`, when
//! `NUM_ROOTS == 1`, or in the aligned layout. Every aligned node above `R_{i,r}` is a full 32-byte
//! digest.
//!
//! # Epoch Handoff
//!
//! Authenticate the next epoch's commitment in each certified boundary header. The
//! count bounds decoding before a proof arrives. Verification uses the same count
//! to compute quorum and reconstruct the super-root.
//!
//! ```text
//!   commitment = participant count (4 bytes) || root digest (32 bytes)
//!
//!   trusted (epoch e, commitment_e)
//!        |  verify the boundary header under epoch e
//!        v
//!   committed (epoch e+1, commitment_{e+1})
//!        |  repeat for each intervening boundary
//!        v
//!   latest trusted epoch -> verify a certified header in that epoch
//! ```

pub use crate::merkle::EpochCommitment;
#[cfg(feature = "arbitrary")]
use crate::merkle::arbitrary_proof_parts;
use crate::{
    LABEL_LEN, TreeLayout,
    merkle::{
        self, CounterSigner, EpochKeyEngine, EpochTreeCore, SlotSignerCore, SuperTreeDomains,
        build_binary_tree, encode_len_prefix, extract_single_proof, max_items_size_saturating,
        max_validator_proof_hashes, max_validator_proof_hashes_for_committee, prove_multiproof,
        read_proof_parts, slots_per_root, tree_depth, verify_multiproof_from,
    },
    scheme::{
        Label, PreparedKey, PublicKey, SEED_LEN, Signature, Variant,
        recover_public_keys_batch_digests,
    },
};
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, sync::Arc, vec, vec::Vec};
#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Result as ArbitraryResult, Unstructured};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write, types::lazy::Lazy,
    util::read_fixed_vec, varint::MAX_U64_VARINT_SIZE,
};
use commonware_cryptography::{
    Hasher, PublicKey as IdentityPublicKey, Signer as IdentitySigner,
    certificate::{
        AssemblyError, Attestation, Attester, Namespace, Signers, StatefulSigner, Subject,
        Verification,
    },
    secret::WipeOnDrop,
};
use commonware_parallel::{Sequential, Strategy};
#[cfg(all(test, feature = "std"))]
use commonware_utils::ordered::Quorum;
use commonware_utils::{
    Faults, MAX_ALLOCATION_BYTES, Participant, Widen,
    iter::NonEmpty,
    ordered::{Map, Set},
};
use core::{
    array,
    fmt::{self, Debug},
    hash::Hash,
    marker::PhantomData,
    mem::size_of,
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

/// Fills padded and unregistered positions in the validator tree.
const DOMAIN_LC_EMPTY_LEAF: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_EMPTY_LEAF";

/// Combines siblings in the validator-major committee tree.
const DOMAIN_LC_SUPER_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_SUPER_NODE";

/// Commits the WOTS+C parameters and unpadded committee size with the validator tree root.
const DOMAIN_LC_SUPER_ROOT: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_SUPER_ROOT";

/// Binds a participant's index, identity public key and epoch label into a fixed-width digest.
const DOMAIN_LC_SIGNER_META: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_SIGNER_META";

/// Commits one participant's subtree root with its metadata inside a chunk tree.
const DOMAIN_LC_CHUNK_LEAF: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_CHUNK_LEAF";

/// Fills padded and unregistered positions in a chunk's participant tree.
const DOMAIN_LC_EMPTY_CHUNK_LEAF: &[u8] =
    b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_EMPTY_CHUNK_LEAF";

/// Combines siblings within one chunk's participant tree.
const DOMAIN_LC_CHUNK_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_CHUNK_NODE";

/// Combines siblings in the aligned tree over chunk roots.
const DOMAIN_LC_CHUNK_SUPER_NODE: &[u8] =
    b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_CHUNK_SUPER_NODE";

/// Commits the WOTS+C parameters and unpadded committee size with the aligned chunk tree root.
const DOMAIN_LC_CHUNK_SUPER_ROOT: &[u8] =
    b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CONSENSUS_CHUNK_SUPER_ROOT";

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
    let mut prefix_buf = [0u8; MAX_U64_VARINT_SIZE];
    let prefix = encode_len_prefix(namespace.len(), &mut prefix_buf);
    V::Hasher::hash(&[
        DOMAIN_VOTE,
        &params,
        signer.as_ref(),
        prefix,
        namespace,
        msg,
    ])
}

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

    /// Inline array of `SUBTREE_HEIGHT` Merkle sibling nodes.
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

    /// Builds an inline path by invoking `f(level)` for each level in `0..SUBTREE_HEIGHT`,
    /// returning the first error without building the remaining levels.
    fn try_build_path<T, Err>(f: impl FnMut(usize) -> Result<T, Err>) -> Result<Self::Path<T>, Err>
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
        array::from_fn(f)
    }

    fn try_build_path<T, Err>(
        mut f: impl FnMut(usize) -> Result<T, Err>,
    ) -> Result<Self::Path<T>, Err>
    where
        T: Clone + Debug + Eq + Hash + Send + Sync + 'static,
    {
        let mut nodes = Vec::with_capacity(HEIGHT);
        for level in 0..HEIGHT {
            nodes.push(f(level)?);
        }
        Ok(nodes
            .try_into()
            .expect("the collected path length must equal HEIGHT"))
    }
}

/// Domain separators for the aligned super-tree.
const WOTS_ALIGNED_SUPER_DOMAINS: SuperTreeDomains = SuperTreeDomains {
    signer_meta: DOMAIN_LC_SIGNER_META,
    chunk_leaf: DOMAIN_LC_CHUNK_LEAF,
    empty_chunk_leaf: DOMAIN_LC_EMPTY_CHUNK_LEAF,
    chunk_node: DOMAIN_LC_CHUNK_NODE,
    super_node: DOMAIN_LC_CHUNK_SUPER_NODE,
    super_root: DOMAIN_LC_CHUNK_SUPER_ROOT,
};

/// WOTS+C keys and signatures for the shared epoch tree.
struct KeyEngine<V: Variant>(PhantomData<V>);

impl<V: Variant> EpochKeyEngine for KeyEngine<V> {
    type Hasher = V::Hasher;
    type PublicKey = PublicKey<V>;
    type Signature = Signature<V>;
    type Payload = V::Digest;

    const DOMAIN_NODE: &'static [u8] = DOMAIN_NODE;
    const DOMAIN_EMPTY_ROOT: &'static [u8] = DOMAIN_EMPTY_ROOT;

    fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<Self::PublicKey> {
        PreparedKey::<V>::public_keys_batch(seed, label, start_counter, count)
    }

    fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        payload: &Self::Payload,
    ) -> Self::Signature {
        PreparedKey::<V>::sign_stateless_digest(seed, label, counter, payload)
    }

    fn recover_key(
        label: Label,
        counter: u64,
        payload: &Self::Payload,
        signature: &Self::Signature,
    ) -> Option<Self::PublicKey> {
        signature.recover_public_key_digest(label, counter, payload)
    }
}

#[inline]
fn verify_merkle_path<V: Variant, E: EpochConfig>(
    roots: &EpochRoots<V, E>,
    slot: u32,
    leaf: &PublicKey<V>,
    path: &[PublicKey<V>],
) -> bool {
    merkle::verify_path::<KeyEngine<V>, E>(&roots.label, &roots.roots, slot, leaf, path)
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
        let roots = read_fixed_vec(buf, E::NUM_ROOTS, &())?;
        Ok(Self {
            label,
            roots,
            _epoch: PhantomData,
        })
    }
}

impl<V: Variant, E: EpochConfig> FixedSize for EpochRoots<V, E> {
    const SIZE: usize = LABEL_LEN + E::NUM_ROOTS * PublicKey::<V>::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, E: EpochConfig> Arbitrary<'_> for EpochRoots<V, E> {
    fn arbitrary(u: &mut Unstructured<'_>) -> ArbitraryResult<Self> {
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
    ///
    /// A valid signature does not prove possession of the one-time keys. Reject duplicate root sets
    /// before building a committee.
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
impl<'a, P: IdentityPublicKey, V: Variant, E: EpochConfig> Arbitrary<'a>
    for EpochRegistration<P, V, E>
where
    P::Signature: Arbitrary<'a>,
{
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
        Ok(Self {
            epoch_id: u.arbitrary()?,
            roots: u.arbitrary()?,
            signature: u.arbitrary()?,
        })
    }
}

/// One validator's secret seed and public commitments for an epoch.
pub struct EpochTree<V: Variant, E: EpochConfig> {
    core: EpochTreeCore<KeyEngine<V>, E>,
}

impl<V: Variant, E: EpochConfig> EpochTree<V, E> {
    /// Builds all subtrees sequentially.
    pub fn build(mut seed: [u8; SEED_LEN], label: Label) -> Self {
        let seed = WipeOnDrop::new(&mut seed);
        Self {
            core: EpochTreeCore::build_parallel(&seed, label, &Sequential),
        }
    }

    /// Builds all subtrees, scheduling independent root computations through `strategy`.
    pub fn build_parallel(
        mut seed: [u8; SEED_LEN],
        label: Label,
        strategy: &impl Strategy,
    ) -> Self {
        let seed = WipeOnDrop::new(&mut seed);
        Self {
            core: EpochTreeCore::build_parallel(&seed, label, strategy),
        }
    }

    /// Builds `active_roots` subtrees and fills unused entries with distinct empty commitments.
    /// Only the first `active_roots * (E::SLOTS / E::NUM_ROOTS)` slots can sign.
    ///
    /// # Panics
    ///
    /// Panics if `active_roots` exceeds `E::NUM_ROOTS`.
    pub fn build_prefix(
        mut seed: [u8; SEED_LEN],
        label: Label,
        active_roots: NonZeroUsize,
        strategy: &impl Strategy,
    ) -> Self {
        let seed = WipeOnDrop::new(&mut seed);
        Self {
            core: EpochTreeCore::build_prefix(&seed, label, active_roots, strategy),
        }
    }

    /// Restores a full tree from its seed and registered roots.
    ///
    /// Returns `None` if any root is an empty commitment or the first subtree does not match its
    /// registered root. Signers check each later subtree when they use it, and a mismatch disables
    /// the signer.
    pub fn from_roots(mut seed: [u8; SEED_LEN], roots: EpochRoots<V, E>) -> Option<Self> {
        let seed = WipeOnDrop::new(&mut seed);
        Some(Self {
            core: EpochTreeCore::from_roots(&seed, roots.label, roots.roots)?,
        })
    }

    /// Restores a tree with signing limited to the first `active_roots` subtrees.
    ///
    /// Returns `None` if an active root is an empty commitment or the first subtree does not match
    /// its registered root. Later subtrees are checked as in [Self::from_roots].
    ///
    /// # Panics
    ///
    /// Panics if `active_roots` exceeds `E::NUM_ROOTS`.
    pub fn from_roots_prefix(
        mut seed: [u8; SEED_LEN],
        roots: EpochRoots<V, E>,
        active_roots: NonZeroUsize,
    ) -> Option<Self> {
        let seed = WipeOnDrop::new(&mut seed);
        Some(Self {
            core: EpochTreeCore::from_roots_prefix(&seed, roots.label, roots.roots, active_roots)?,
        })
    }

    /// Returns the public [EpochRoots] to register for this tree.
    pub fn roots(&self) -> EpochRoots<V, E> {
        EpochRoots {
            label: self.core.label(),
            roots: self.core.roots().to_vec(),
            _epoch: PhantomData,
        }
    }

    /// Returns the number of active subtrees backed by real WOTS+C keys.
    pub const fn active_roots(&self) -> usize {
        self.core.active_roots()
    }

    /// Returns the maximum number of signing slots available in this tree.
    pub const fn max_slots(&self) -> usize {
        self.core.max_slots()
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
        let path = E::try_build_path(|_| PublicKey::read(buf))?;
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
impl<V: Variant, E: EpochConfig> Arbitrary<'_> for VoteSignature<V, E> {
    fn arbitrary(u: &mut Unstructured<'_>) -> ArbitraryResult<Self> {
        let max_slot = (E::SLOTS - 1) as u32;
        let slot = u.int_in_range(0..=max_slot)?;
        let signature = u.arbitrary()?;
        let path = E::try_build_path(|_| u.arbitrary())?;
        Ok(Self {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        })
    }
}

/// A non-empty signer bitmap followed by one [VoteSignature] per set bit.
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

    /// Returns the per-signer vote signatures in ascending participant order.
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
        let signatures = read_fixed_vec(buf, count, &())?;
        Ok(Self::new(signers, signatures))
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, E: EpochConfig> Arbitrary<'_> for Certificate<V, E> {
    fn arbitrary(u: &mut Unstructured<'_>) -> ArbitraryResult<Self> {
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

/// Signs once per protocol-assigned slot, in any order. Share one signer per tree.
/// Recover every slot that the protocol can still request before resuming signing.
#[derive(Debug)]
pub struct SlotSigner<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> {
    identity: P,
    core: SlotSignerCore<KeyEngine<V>, E>,
    namespace: N,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> SlotSigner<P, V, E, N> {
    /// Opens a full or prefix-built tree at its registered participant index.
    ///
    /// Returns `None` if `participants` contains duplicate registered root sets or if `tree` does
    /// not match a registered participant.
    pub fn new(
        namespace: &[u8],
        participants: &Map<P, Option<EpochRoots<V, E>>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        check_committee_size(participants.len())?;
        let roots = participants.values();
        if !has_unique_roots(roots) {
            return None;
        }
        let index = signer_index(roots, &tree)?;
        let identity = participants.keys().get(usize::from(index))?.clone();
        let core = SlotSignerCore::new(index, tree.core);
        Some(Self {
            identity,
            core,
            namespace: N::derive(namespace),
        })
    }

    /// Index of the registered signing tree.
    pub const fn index(&self) -> Participant {
        self.core.index()
    }

    /// Maximum number of active signing slots.
    pub const fn max_slots(&self) -> u32 {
        self.core.max_slots()
    }

    /// Marks a slot as spent. Returns false for an invalid or already spent slot.
    pub fn mark_spent(&mut self, slot: u32) -> bool {
        self.core.mark_spent(slot)
    }

    /// Signs only with an unused slot. Persist the returned vote before releasing it.
    pub fn sign(
        &mut self,
        slot: u32,
        subject: impl Subject<Namespace = N>,
    ) -> Option<VoteSignature<V, E>> {
        let digest = vote_message_digest::<P, V, E>(
            subject.namespace(&self.namespace),
            &subject.message(),
            &self.identity,
        );
        let (signature, path) = self.core.sign(slot, &digest)?;
        Some(VoteSignature {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        })
    }
}

/// Returns whether all registered root sets are distinct, ignoring unregistered positions.
fn has_unique_roots<V: Variant, E: EpochConfig>(roots: &[Option<EpochRoots<V, E>>]) -> bool {
    let mut seen = BTreeSet::new();
    roots.iter().flatten().all(|r| seen.insert(r))
}

/// Validates that `participants` is non-zero and fits in `u32`.
#[inline(always)]
fn check_committee_size(participants: usize) -> Option<NonZeroU32> {
    NonZeroU32::new(u32::try_from(participants).ok()?)
}

/// Finds the participant index whose entire registered root set matches `tree`.
/// Two validators can share one subtree root, so the whole registration identifies the signer.
fn signer_index<V: Variant, E: EpochConfig>(
    roots: &[Option<EpochRoots<V, E>>],
    tree: &EpochTree<V, E>,
) -> Option<Participant> {
    let label = tree.core.label();
    let tree_roots = tree.core.roots();
    roots
        .iter()
        .position(|r| {
            r.as_ref().is_some_and(|registered| {
                registered.label == label && registered.roots() == tree_roots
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
    signer: Option<Arc<CounterSigner<KeyEngine<V>, E>>>,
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
    /// Participants without registered roots map to `None`. Returns `None` if [Self::verifier]
    /// would, or if `tree` does not match a registered participant.
    pub fn signer(
        namespace: &[u8],
        participants: Map<P, Option<EpochRoots<V, E>>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        let mut scheme = Self::verifier(namespace, participants)?;
        let index = signer_index(scheme.participants.values(), &tree)?;
        scheme.signer = Some(Arc::new(CounterSigner::new(index, tree.core)));
        Some(scheme)
    }

    /// Creates a read-only verifier instance.
    ///
    /// Participants without registered roots map to `None`. Returns `None` if `participants` is
    /// empty or exceeds `u32::MAX`, or if two registered root sets are identical.
    pub fn verifier(
        namespace: &[u8],
        participants: Map<P, Option<EpochRoots<V, E>>>,
    ) -> Option<Self> {
        let committee_size = check_committee_size(participants.len())?;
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

    /// Opens a [SlotSigner] for a full or prefix-built `tree` under this committee's namespace.
    ///
    /// Returns `None` if `tree` does not match a registered participant.
    pub fn slot_signer(&self, tree: EpochTree<V, E>) -> Option<SlotSigner<P, V, E, N>> {
        let index = signer_index(self.participants.values(), &tree)?;
        let identity = self.participants.keys().get(usize::from(index))?.clone();
        let core = SlotSignerCore::new(index, tree.core);
        Some(SlotSigner {
            identity,
            core,
            namespace: self.namespace.clone(),
        })
    }

    /// Returns the ordered set of participant identity keys.
    pub fn participants(&self) -> &Set<P> {
        self.participants.keys()
    }

    /// Returns this instance's participant index if it holds signing material.
    pub fn signer_index(&self) -> Option<Participant> {
        self.signer.as_ref().map(|s| s.index())
    }

    /// Returns the signer's slot counter, including after exhaustion, or `None` for a verifier.
    pub fn next_slot(&self) -> Option<u64> {
        self.signer.as_ref().map(|s| s.next_slot())
    }

    /// Builds up to `max_leaves` leaves of the next subtree and returns the number built. A
    /// background task can call this to reduce work during signing. Returns zero for verifiers,
    /// height-zero subtrees, and builds without `std`.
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
    pub fn sign<S>(&self, subject: impl Subject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: StatefulSigner<Signature = VoteSignature<V, E>>,
    {
        // Include the registered identity even if another validator copied this subtree.
        let signer = self.signer.as_ref()?;
        let index = signer.index();
        let signer_pk = self.participants.keys().get(index.into())?;
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let msg_digest = vote_message_digest::<P, V, E>(ns, &msg, signer_pk);
        let (slot, signature, path) = signer.sign(&msg_digest)?;
        let vote = VoteSignature {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        };
        Some(Attestation {
            signer: index,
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
        verify_merkle_path(roots, vote.slot, &pk, vote.path.as_ref())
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
        // Check the roster size and quorum before pairing votes with signers.
        if certificate.signers.len() != self.participants.len() {
            return false;
        }
        let quorum: usize = Widen::widen(F::quorum(self.committee_size));
        let count = certificate.signatures.len();
        if count < quorum {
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

    /// Builds the validator-major [EpochSuperTree] over the whole committee.
    pub fn epoch_super_tree(&self, strategy: &impl Strategy) -> Option<EpochSuperTree<P, V, E>> {
        EpochSuperTree::build_slice(
            self.participants.keys(),
            self.participants.values(),
            strategy,
        )
    }

    /// Builds the aligned [aligned::EpochSuperTree] over the whole committee.
    pub fn aligned_epoch_super_tree(
        &self,
        strategy: &impl Strategy,
    ) -> Option<aligned::EpochSuperTree<P, V, E>> {
        aligned::EpochSuperTree::build_slice(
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
            pk_opt.is_some_and(|pk| verify_merkle_path(roots, vote.slot, &pk, vote.path.as_ref()))
        })
        .collect()
}

#[inline(always)]
const fn roots_tree_depth<E: EpochConfig>() -> usize {
    E::NUM_ROOTS.trailing_zeros() as usize
}

#[inline]
fn hash_root_node<V: Variant>(
    participant_idx: u32,
    label: &Label,
    height: u8,
    node_idx: u32,
    left: &[u8],
    right: &[u8],
) -> V::Digest {
    V::Hasher::hash(&[
        DOMAIN_LC_ROOT_NODE,
        &participant_idx.to_le_bytes(),
        label,
        &[height],
        &node_idx.to_le_bytes(),
        &left[..V::N],
        &right[..V::N],
    ])
}

#[inline]
fn hash_super_node<H: Hasher>(
    height: u8,
    node_idx: u32,
    left: &H::Digest,
    right: &H::Digest,
) -> H::Digest {
    merkle::hash_super_node::<H>(DOMAIN_LC_SUPER_NODE, height, node_idx, left, right)
}

#[inline]
fn hash_validator_leaf<P: IdentityPublicKey, V: Variant>(
    participant_idx: u32,
    identity: &P,
    label: &Label,
    roots_root: &[u8],
) -> V::Digest {
    let id_bytes = identity.as_ref();
    let mut prefix_buf = [0u8; MAX_U64_VARINT_SIZE];
    let prefix = encode_len_prefix(id_bytes.len(), &mut prefix_buf);
    V::Hasher::hash(&[
        DOMAIN_LC_VALIDATOR_LEAF,
        &participant_idx.to_le_bytes(),
        prefix,
        id_bytes,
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
    merkle::hash_super_root::<V::Hasher>(
        DOMAIN_LC_SUPER_ROOT,
        &params,
        participants,
        validator_tree_root,
    )
}

/// Builds a validator's addressed binary Merkle tree over its registered `roots`.
/// Uses the same packed index layout as [build_binary_tree].
fn build_roots_tree<V: Variant>(
    participant_idx: u32,
    label: &Label,
    roots: &[PublicKey<V>],
) -> Vec<PublicKey<V>> {
    build_binary_tree(roots, |h, idx, left, right| {
        let parent = hash_root_node::<V>(
            participant_idx,
            label,
            h,
            idx,
            left.as_ref(),
            right.as_ref(),
        );
        merkle::decode_key::<KeyEngine<V>>(parent.as_ref())
    })
}

fn eval_roots_proof<V: Variant>(
    participant_idx: u32,
    label: &Label,
    leaf: &PublicKey<V>,
    mut idx: u32,
    path: &[PublicKey<V>],
) -> PublicKey<V> {
    // The low bit selects the sibling side. Each step shifts the index to its parent.
    let mut cur = leaf.clone();
    for (h, sib) in path.iter().enumerate() {
        let is_right = (idx & 1) == 1;
        idx >>= 1;
        let parent = if is_right {
            hash_root_node::<V>(
                participant_idx,
                label,
                (h + 1) as u8,
                idx,
                sib.as_ref(),
                cur.as_ref(),
            )
        } else {
            hash_root_node::<V>(
                participant_idx,
                label,
                (h + 1) as u8,
                idx,
                cur.as_ref(),
                sib.as_ref(),
            )
        };
        cur = merkle::decode_key::<KeyEngine<V>>(parent.as_ref());
    }
    cur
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
        let roots_path = read_fixed_vec(buf, roots_tree_depth::<E>(), &())?;
        Ok(Self {
            identity,
            label,
            roots_path,
            _epoch: PhantomData,
        })
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> FixedSize for SignerProof<P, V, E> {
    const SIZE: usize = P::SIZE + LABEL_LEN + roots_tree_depth::<E>() * PublicKey::<V>::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, V: Variant, E: EpochConfig> Arbitrary<'a> for SignerProof<P, V, E>
where
    P: Arbitrary<'a>,
{
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
        let identity = u.arbitrary()?;
        let label = u.arbitrary()?;
        let roots_path = (0..roots_tree_depth::<E>())
            .map(|_| u.arbitrary())
            .collect::<ArbitraryResult<_>>()?;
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
        let (signers, validator_proof) = read_proof_parts(
            buf,
            max_participants,
            expected_signers,
            "wots_c::consensus::LightCertificate",
            max_validator_proof_hashes,
        )?;
        Ok(Self {
            signers,
            validator_proof,
        })
    }

    /// Generates a proof for `count` signers bounded by the validator-major sibling limit.
    #[cfg(feature = "arbitrary")]
    fn arbitrary_with_signers<'a>(u: &mut Unstructured<'a>, count: usize) -> ArbitraryResult<Self>
    where
        P: Arbitrary<'a>,
        V::Digest: Arbitrary<'a>,
    {
        let (signers, validator_proof) =
            arbitrary_proof_parts(u, count, max_validator_proof_hashes)?;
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
impl<'a, P: IdentityPublicKey, V: Variant, E: EpochConfig> Arbitrary<'a>
    for CertificateProof<P, V, E>
where
    P: Arbitrary<'a>,
    V::Digest: Arbitrary<'a>,
{
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
        let count = u.int_in_range(1usize..=8usize)?;
        Self::arbitrary_with_signers(u, count)
    }
}

/// A consensus [Certificate] and the validator-major [CertificateProof] that verifies it against an
/// [EpochCommitment].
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
impl<'a, P: IdentityPublicKey, V: Variant, E: EpochConfig> Arbitrary<'a>
    for LightCertificate<P, V, E>
where
    P: Arbitrary<'a>,
    V::Digest: Arbitrary<'a>,
{
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
        let certificate = Certificate::<V, E>::arbitrary(u)?;
        let proof = CertificateProof::arbitrary_with_signers(u, certificate.signatures.len())?;
        Ok(Self { certificate, proof })
    }
}

/// One registered validator's identity, label and tree over its roots.
#[derive(Clone, Debug)]
struct ValidatorOpening<P: IdentityPublicKey, V: Variant> {
    identity: P,
    label: Label,
    root_tree: Vec<PublicKey<V>>,
}

/// A full node's validator-major commitment to the committee. Retains the trees needed to produce
/// [CertificateProof]s against the [EpochCommitment].
#[derive(Clone, Debug)]
pub struct EpochSuperTree<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    commitment: EpochCommitment<V::Digest>,
    signers: Vec<Option<ValidatorOpening<P, V>>>,
    validator_tree: Vec<V::Digest>,
    _phantom: PhantomData<(V, E)>,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EpochSuperTree<P, V, E> {
    /// Builds a validator-major commitment to the ordered committee. Unregistered (`None`)
    /// positions hash to empty validator leaves.
    ///
    /// Returns `None` if the committee is empty, its size exceeds `u32::MAX`, two registered root
    /// sets are identical or the padded tree would exceed allocation bounds.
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

    /// Builds a validator-major super-tree from prechecked participants and optional root sets.
    fn build_slice(
        participants: &Set<P>,
        roots: &[Option<EpochRoots<V, E>>],
        strategy: &impl Strategy,
    ) -> Option<Self> {
        // The padded tree needs room for both the leaves and the internal nodes.
        let n = participants.len();
        assert_eq!(roots.len(), n, "roots length must match participant count");
        let count = check_committee_size(n)?;
        let padded = n.checked_next_power_of_two()?;
        if padded
            .checked_mul(2)
            .and_then(|nodes| nodes.checked_mul(size_of::<V::Digest>()))
            .is_none_or(|bytes| bytes > MAX_ALLOCATION_BYTES)
        {
            return None;
        }

        // Commit each registered validator's roots in subtree order and hash unregistered
        // positions to empty validator leaves.
        let entries: Vec<_> = participants
            .iter()
            .zip(roots.iter())
            .enumerate()
            .map(|(i, (id, root))| (i as u32, id, root.as_ref()))
            .collect();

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
        let validator_tree = build_binary_tree(&val_leaves, hash_super_node::<V::Hasher>);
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
    /// Returns `None` for the wrong committee size, an out-of-range slot, or an unregistered
    /// signer.
    pub fn prove(&self, certificate: &Certificate<V, E>) -> Option<CertificateProof<P, V, E>> {
        // Require a bitmap matching this committee's width.
        if certificate.signers.len() != self.commitment.participants.get() as usize {
            return None;
        }
        let count = certificate.signatures.len();

        // Each vote selects one registered subtree of its signer by slot number.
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
        let m = self.validator_tree.len() / 2;
        let depth: usize = Widen::widen(m.trailing_zeros());
        let validator_proof = prove_multiproof(depth, &indices, |h, sib_idx| {
            let sib: usize = Widen::widen(sib_idx);
            self.validator_tree[(m >> h) + sib]
        });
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

/// Verifies validator-major light certificates against a trusted [EpochCommitment] and protocol
/// namespace. Only temporary verification buffers grow with the signer count.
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

/// One light-client vote queued for batched key recovery and leaf computation.
type LightVoteCheckItem<'a, S, V, E> =
    (u32, &'a S, <V as Variant>::Digest, &'a VoteSignature<V, E>);

/// Recovers one-time keys and subtree roots in batch, finishing each valid vote into a leaf.
fn recover_light_leaves_chunk<S, V: Variant, E: EpochConfig, T>(
    chunk: &[LightVoteCheckItem<'_, S, V, E>],
    label_of: impl Fn(&S) -> Label,
    finish: impl Fn(u32, &S, u32, &PublicKey<V>) -> T,
) -> Vec<Option<T>> {
    // Recover one-time keys together and retain the signer order from the bitmap.
    let mut rec_inputs = Vec::with_capacity(chunk.len());
    for &(_, signer_proof, msg_digest, vote) in chunk {
        rec_inputs.push((
            label_of(signer_proof),
            u64::from(vote.slot),
            msg_digest,
            &vote.signature,
        ));
    }
    let recovered = recover_public_keys_batch_digests::<V>(&rec_inputs);

    // Each valid key authenticates a subtree root and then the corresponding leaf.
    chunk
        .iter()
        .zip(recovered)
        .map(|(&(idx, signer_proof, _, vote), pk_opt)| {
            let pk = pk_opt?;
            let label = label_of(signer_proof);
            let (root_idx, r_r) = merkle::root_from_path::<KeyEngine<V>, E>(
                &label,
                vote.slot,
                &pk,
                vote.path.as_ref(),
            )?;
            Some(finish(idx, signer_proof, root_idx as u32, &r_r))
        })
        .collect()
}

/// Validates certificate structure and collects light-client vote inputs into `out`.
#[allow(clippy::too_many_arguments)]
fn collect_light_vote_items<'a, P, V, E, N, F, S>(
    namespace: &N,
    participants: NonZeroU32,
    subject: impl Subject<Namespace = N>,
    certificate: &'a Certificate<V, E>,
    signers: &'a [S],
    identity_of: impl Fn(&S) -> &P,
    require_single_chunk: bool,
    out: &mut Vec<LightVoteCheckItem<'a, S, V, E>>,
) -> bool
where
    P: IdentityPublicKey,
    V: Variant,
    E: EpochConfig,
    N: Namespace,
    F: Faults,
{
    // The bitmap must cover the committee and identify at least a quorum. Each set bit needs one
    // vote and one signer opening.
    if certificate.signers.len() != Widen::widen(participants.get()) {
        return false;
    }
    let quorum: usize = Widen::widen(F::quorum(participants));
    let count = certificate.signatures.len();
    if count < quorum || signers.len() != count {
        return false;
    }

    // Reject out-of-range slots and, in the aligned layout, votes from different chunks.
    let per_root = slots_per_root::<E>();
    let mut common_chunk: Option<usize> = None;
    for vote in &certificate.signatures {
        let slot_usize: usize = Widen::widen(vote.slot);
        if slot_usize >= E::SLOTS {
            return false;
        }
        if require_single_chunk {
            let chunk = slot_usize / per_root;
            match common_chunk {
                Some(c) if c != chunk => return false,
                None => common_chunk = Some(chunk),
                _ => {}
            }
        }
    }

    // Pair each vote with its own identity in ascending participant order.
    let ns = subject.namespace(namespace);
    let msg = subject.message();
    out.reserve(count);
    for ((signer, vote), signer_proof) in certificate
        .signers
        .iter()
        .zip(certificate.signatures.iter())
        .zip(signers.iter())
    {
        let msg_digest = vote_message_digest::<P, V, E>(ns, &msg, identity_of(signer_proof));
        out.push((signer.get(), signer_proof, msg_digest, vote));
    }
    true
}

/// Recovers validator-major committee leaves for one vote batch.
fn recover_validator_leaves_chunk<P: IdentityPublicKey, V: Variant, E: EpochConfig>(
    chunk: &[LightVoteCheckItem<'_, SignerProof<P, V, E>, V, E>],
) -> Vec<Option<(u32, V::Digest)>> {
    recover_light_leaves_chunk(
        chunk,
        |s| s.label,
        |idx, signer_proof, root_idx, r_r| {
            let roots_root = eval_roots_proof::<V>(
                idx,
                &signer_proof.label,
                r_r,
                root_idx,
                signer_proof.roots_path(),
            );
            let leaf = hash_validator_leaf::<P, V>(
                idx,
                &signer_proof.identity,
                &signer_proof.label,
                roots_root.as_ref(),
            );
            (idx, leaf)
        },
    )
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

    /// Unbounded codec config for decoding locally trusted light certificates.
    pub const fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }

    /// Bounded codec config for decoding [CertificateProof]s under this epoch.
    pub const fn proof_codec_config(&self) -> usize {
        self.commitment.participants.get() as usize
    }

    /// Upper bound on the encoded size of a [CertificateProof] for `participants` validators.
    pub fn max_proof_size(participants: u32) -> usize {
        let n: usize = Widen::widen(participants);
        let max_hashes = max_validator_proof_hashes_for_committee(participants);
        max_items_size_saturating(n, SignerProof::<P, V, E>::SIZE)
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

        // Recover validator leaves and check their shared path to the checkpoint.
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
        // Bind each certificate's vote range to its own multiproof.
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

        // Recover keys in one batch so a failed leaf invalidates only its own multiproof.
        let recovered =
            map_vote_batches::<V, _, _>(&items, recover_validator_leaves_chunk, strategy);
        spans
            .into_iter()
            .map(|(span, proof)| {
                span.is_some_and(|range| self.verify_leaves(&recovered[range], proof))
            })
            .collect()
    }

    /// Verifies recovered validator leaves against `proof` and `self.commitment`.
    fn verify_leaves(&self, leaves: &[Option<(u32, V::Digest)>], proof: &[V::Digest]) -> bool {
        // Only a complete set of signer leaves can reconstruct the trusted root.
        let Some(collected) = leaves.iter().copied().collect::<Option<Vec<_>>>() else {
            return false;
        };

        // Reconstruct the committee root, reject trailing siblings, and compare against the
        // checkpoint.
        let depth = tree_depth(self.commitment.participants.get());
        let mut proof_iter = proof.iter();
        let Some(root) = verify_multiproof_from(
            depth,
            collected,
            &mut proof_iter,
            hash_super_node::<V::Hasher>,
        ) else {
            return false;
        };
        if proof_iter.next().is_some() {
            return false;
        }
        hash_super_root::<V, E>(self.commitment.participants, &root) == self.commitment.root
    }

    /// Checks committee width, quorum, and opening count before queuing vote checks in `out`.
    fn collect_light_votes<'a, F: Faults>(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &'a Certificate<V, E>,
        proof: &'a CertificateProof<P, V, E>,
        out: &mut Vec<LightVoteCheckItem<'a, SignerProof<P, V, E>, V, E>>,
    ) -> bool {
        collect_light_vote_items::<P, V, E, N, F, _>(
            &self.namespace,
            self.commitment.participants,
            subject,
            certificate,
            &proof.signers,
            |s| &s.identity,
            false,
            out,
        )
    }
}

/// Commits a validator's participant index, identity key, and label under the WOTS+C domain.
#[inline]
fn hash_signer_meta<P: IdentityPublicKey, V: Variant>(
    participant_idx: u32,
    identity: &P,
    label: &Label,
) -> V::Digest {
    merkle::hash_signer_meta::<P, V::Hasher>(
        DOMAIN_LC_SIGNER_META,
        participant_idx,
        identity,
        label,
    )
}

/// Hashes one occupied participant leaf inside chunk `chunk_idx` under the WOTS+C domain.
#[inline]
fn hash_chunk_leaf<V: Variant>(
    chunk_idx: u32,
    participant_idx: u32,
    signer_meta: &V::Digest,
    subtree_root: &[u8],
) -> V::Digest {
    merkle::hash_chunk_leaf::<V::Hasher>(
        DOMAIN_LC_CHUNK_LEAF,
        chunk_idx,
        participant_idx,
        signer_meta,
        &subtree_root[..V::N],
    )
}

/// Chunk-major aligned light-client proofs, commitments, super-trees and verifiers.
pub mod aligned {
    use super::{
        Certificate, EpochConfig, EpochRoots, Generic, LightVoteCheckItem,
        WOTS_ALIGNED_SUPER_DOMAINS, collect_light_vote_items, collect_vote_range, has_unique_roots,
        hash_chunk_leaf, hash_signer_meta, map_vote_batches, parameters,
        recover_light_leaves_chunk,
    };
    pub use crate::merkle::{
        AlignedEpochCommitment as EpochCommitment, AlignedSignerProof as SignerProof,
    };
    use crate::{
        merkle::{self, AlignedSuperTreeCore, slots_per_root},
        scheme::Variant,
    };
    #[cfg(not(feature = "std"))]
    use alloc::vec::Vec;
    #[cfg(feature = "arbitrary")]
    use arbitrary::{Arbitrary, Result as ArbitraryResult, Unstructured};
    use bytes::BufMut;
    use commonware_codec::{Buf, EncodeSize, Error as CodecError, Read, Write};
    use commonware_cryptography::{
        PublicKey as IdentityPublicKey,
        certificate::{Namespace, Subject},
    };
    use commonware_parallel::Strategy;
    use commonware_utils::{
        Faults, Widen,
        ordered::{Map, Set},
    };
    use core::{fmt, marker::PhantomData};
    #[cfg(feature = "std")]
    use std::vec::Vec;

    /// Identifies the signing validators of an aligned [Certificate] and carries the Merkle proof
    /// for their shared chunk.
    ///
    /// Nodes above registered roots use the variant's full digest regardless of payload digest.
    #[derive(Clone, Debug, Eq, Hash, PartialEq)]
    pub struct CertificateProof<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
        /// Signer identities and labels in ascending participant order.
        pub signers: Vec<SignerProof<P>>,
        /// Participant multiproof for the signers' chunk, followed by the `log2(E::NUM_ROOTS)`
        /// siblings above the chunk.
        pub siblings: Vec<V::Digest>,
        /// Fixes the `E::NUM_ROOTS` that bounds decoding.
        _epoch: PhantomData<E>,
    }

    impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Write for CertificateProof<P, V, E> {
        fn write(&self, buf: &mut impl BufMut) {
            self.signers.write(buf);
            self.siblings.write(buf);
        }
    }

    impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EncodeSize for CertificateProof<P, V, E> {
        fn encode_size(&self) -> usize {
            self.signers.encode_size() + self.siblings.encode_size()
        }
    }

    impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> CertificateProof<P, V, E> {
        /// Constructs a proof from signers in ascending participant order and canonical multiproof
        /// siblings.
        pub const fn new(signers: Vec<SignerProof<P>>, siblings: Vec<V::Digest>) -> Self {
            Self {
                signers,
                siblings,
                _epoch: PhantomData,
            }
        }

        /// Decodes signer records and siblings, enforcing `expected_signers` when provided.
        fn read_cfg_inner(
            buf: &mut impl Buf,
            max_participants: usize,
            expected_signers: Option<usize>,
        ) -> Result<Self, CodecError> {
            let (signers, siblings) = merkle::read_aligned_proof::<P, V::Digest, E>(
                buf,
                max_participants,
                expected_signers,
                "wots_c::consensus::aligned::LightCertificate",
            )?;
            Ok(Self::new(signers, siblings))
        }

        /// Generates an aligned proof for `count` signers bounded by the chunk-major sibling limit.
        #[cfg(feature = "arbitrary")]
        fn arbitrary_with_signers<'a>(
            u: &mut Unstructured<'a>,
            count: usize,
        ) -> ArbitraryResult<Self>
        where
            P: Arbitrary<'a>,
            V::Digest: Arbitrary<'a>,
        {
            let (signers, siblings) = merkle::arbitrary_aligned_proof::<P, V::Digest, E>(u, count)?;
            Ok(Self::new(signers, siblings))
        }
    }

    impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Read for CertificateProof<P, V, E> {
        type Cfg = usize;

        fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
            Self::read_cfg_inner(buf, *max_participants, None)
        }
    }

    #[cfg(feature = "arbitrary")]
    impl<'a, P: IdentityPublicKey, V: Variant, E: EpochConfig> Arbitrary<'a>
        for CertificateProof<P, V, E>
    where
        P: Arbitrary<'a>,
        V::Digest: Arbitrary<'a>,
    {
        fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
            let count = u.int_in_range(1usize..=8usize)?;
            Self::arbitrary_with_signers(u, count)
        }
    }

    /// A consensus [Certificate] and the [CertificateProof] that verifies it against an
    /// [EpochCommitment].
    #[derive(Clone, Debug, Eq, Hash, PartialEq)]
    pub struct LightCertificate<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
        /// Unmodified consensus certificate.
        pub certificate: Certificate<V, E>,
        /// Proof that opens each signer's recovered subtree root.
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
    impl<'a, P: IdentityPublicKey, V: Variant, E: EpochConfig> Arbitrary<'a>
        for LightCertificate<P, V, E>
    where
        P: Arbitrary<'a>,
        V::Digest: Arbitrary<'a>,
    {
        fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
            let certificate = Certificate::<V, E>::arbitrary(u)?;
            let proof = CertificateProof::arbitrary_with_signers(u, certificate.signatures.len())?;
            Ok(Self { certificate, proof })
        }
    }

    /// A full node's aligned commitment to the committee. Produces [CertificateProof]s for
    /// certificates whose votes all fall in one chunk.
    pub struct EpochSuperTree<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
        core: AlignedSuperTreeCore<P, V::Hasher>,
        _phantom: PhantomData<E>,
    }

    impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Clone for EpochSuperTree<P, V, E> {
        fn clone(&self) -> Self {
            Self {
                core: self.core.clone(),
                _phantom: PhantomData,
            }
        }
    }

    impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> fmt::Debug for EpochSuperTree<P, V, E> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("EpochSuperTree")
                .field("commitment", &self.core.commitment())
                .finish_non_exhaustive()
        }
    }

    impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EpochSuperTree<P, V, E> {
        /// Builds an aligned commitment to the ordered committee. Unregistered (`None`) positions
        /// hash to empty chunk leaves.
        ///
        /// Returns `None` if the committee is empty, its size exceeds `u32::MAX`, two registered
        /// root sets are identical, or a tree would exceed allocation bounds.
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

        /// Builds an aligned super-tree from prechecked participants and optional root sets.
        pub(super) fn build_slice(
            participants: &Set<P>,
            roots: &[Option<EpochRoots<V, E>>],
            strategy: &impl Strategy,
        ) -> Option<Self> {
            assert_eq!(
                participants.len(),
                roots.len(),
                "roots length must match participant count"
            );
            let identities: Vec<P> = participants.iter().cloned().collect();
            let registrations: Vec<_> = roots
                .iter()
                .map(|entry| entry.as_ref().map(|r| (r.label, r.roots())))
                .collect();
            let params = const { parameters::<V, E>() };
            let core = AlignedSuperTreeCore::build(
                identities,
                &registrations,
                E::NUM_ROOTS,
                V::N,
                &params,
                WOTS_ALIGNED_SUPER_DOMAINS,
                strategy,
            )?;
            Some(Self {
                core,
                _phantom: PhantomData,
            })
        }

        /// Returns the commitment to authenticate at the epoch boundary.
        pub const fn commitment(&self) -> EpochCommitment<V::Digest> {
            self.core.commitment()
        }

        /// Constructs a [CertificateProof] without verifying signatures or quorum.
        ///
        /// Returns `None` if the certificate has the wrong committee size, an out-of-range slot,
        /// an unregistered signer, or votes spanning more than one chunk.
        pub fn prove(&self, certificate: &Certificate<V, E>) -> Option<CertificateProof<P, V, E>> {
            // Require a bitmap matching this committee's width, then map each slot to its chunk.
            if certificate.signers.len() != Widen::widen(self.core.commitment().participants.get())
            {
                return None;
            }
            let count = certificate.signatures.len();

            let per_root = slots_per_root::<E>();
            let mut signer_chunks = Vec::with_capacity(count);
            for (signer, vote) in certificate
                .signers
                .iter()
                .zip(certificate.signatures.iter())
            {
                let slot_usize: usize = Widen::widen(vote.slot);
                if slot_usize >= E::SLOTS {
                    return None;
                }
                signer_chunks.push((signer.get(), slot_usize / per_root));
            }

            let (signers, siblings) = self.core.prove(&signer_chunks)?;
            Some(CertificateProof::new(signers, siblings))
        }

        /// Pairs `certificate` with its proof as a [LightCertificate].
        ///
        /// Returns `None` under the conditions of [Self::prove].
        pub fn prove_certificate(
            &self,
            certificate: Certificate<V, E>,
        ) -> Option<LightCertificate<P, V, E>> {
            let proof = self.prove(&certificate)?;
            Some(LightCertificate { certificate, proof })
        }
    }

    /// Verifies aligned light certificates against a trusted [EpochCommitment] and protocol
    /// namespace.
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

    /// Recovers chunk-major leaves for one aligned vote batch.
    fn recover_chunk_leaves<P: IdentityPublicKey, V: Variant, E: EpochConfig>(
        chunk: &[LightVoteCheckItem<'_, SignerProof<P>, V, E>],
    ) -> Vec<Option<(u32, u32, V::Digest)>> {
        recover_light_leaves_chunk(
            chunk,
            |s| s.label,
            |idx, signer_proof, chunk_idx, r_r| {
                let signer_meta =
                    hash_signer_meta::<P, V>(idx, &signer_proof.identity, &signer_proof.label);
                let leaf = hash_chunk_leaf::<V>(chunk_idx, idx, &signer_meta, r_r.as_ref());
                (chunk_idx, idx, leaf)
            },
        )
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

        /// Unbounded codec config for decoding locally trusted light certificates.
        pub const fn certificate_codec_config_unbounded() -> usize {
            u32::MAX as usize
        }

        /// Bounded codec config for decoding [CertificateProof]s under this epoch.
        pub const fn proof_codec_config(&self) -> usize {
            self.commitment.participants.get() as usize
        }

        /// Upper bound on the encoded size of a [CertificateProof] for `participants`
        /// validators.
        pub fn max_proof_size(participants: u32) -> usize {
            AlignedSuperTreeCore::<P, V::Hasher>::max_proof_size::<E>(participants)
        }

        /// Upper bound on the encoded size of a [LightCertificate] for `participants`
        /// validators.
        pub fn max_light_certificate_size(participants: u32) -> usize {
            Generic::<P, V, E, N>::max_certificate_size(participants)
                .saturating_add(Self::max_proof_size(participants))
        }

        /// Verifies an unmodified consensus [Certificate] and its [CertificateProof] against
        /// this verifier's [EpochCommitment].
        pub fn verify_certificate<F: Faults>(
            &self,
            subject: impl Subject<Namespace = N>,
            certificate: &Certificate<V, E>,
            proof: &CertificateProof<P, V, E>,
            strategy: &impl Strategy,
        ) -> bool {
            // Reject misaligned votes and shape mismatches before recovering keys.
            let mut items = Vec::with_capacity(certificate.signatures.len());
            if !self.collect_light_votes::<F>(subject, certificate, proof, &mut items) {
                return false;
            }

            // Recover chunk leaves and verify them against the checkpoint.
            let recovered = map_vote_batches::<V, _, _>(&items, recover_chunk_leaves, strategy);
            self.verify_leaves(&recovered, &proof.siblings)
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
            // Bind each certificate's vote range to its own sibling proof.
            let mut items = Vec::new();
            let spans: Vec<_> = certificates
                .into_iter()
                .map(|(subject, certificate, proof)| {
                    let span = collect_vote_range(&mut items, |items| {
                        self.collect_light_votes::<F>(subject, certificate, proof, items)
                    });
                    (span, &proof.siblings)
                })
                .collect();

            // Recover in one batch and verify each certificate independently.
            let recovered = map_vote_batches::<V, _, _>(&items, recover_chunk_leaves, strategy);
            spans
                .into_iter()
                .map(|(span, proof)| {
                    span.is_some_and(|range| self.verify_leaves(&recovered[range], proof))
                })
                .collect()
        }

        /// Verifies recovered chunk leaves against `proof` and `self.commitment`.
        fn verify_leaves(
            &self,
            leaves: &[Option<(u32, u32, V::Digest)>],
            proof: &[V::Digest],
        ) -> bool {
            let params = const { parameters::<V, E>() };
            AlignedSuperTreeCore::<P, V::Hasher>::verify_leaves(
                self.commitment,
                E::NUM_ROOTS,
                &params,
                WOTS_ALIGNED_SUPER_DOMAINS,
                leaves,
                proof,
            )
        }

        /// Checks counts and shared chunk alignment before queuing vote checks in `out`.
        fn collect_light_votes<'a, F: Faults>(
            &self,
            subject: impl Subject<Namespace = N>,
            certificate: &'a Certificate<V, E>,
            proof: &'a CertificateProof<P, V, E>,
            out: &mut Vec<LightVoteCheckItem<'a, SignerProof<P>, V, E>>,
        ) -> bool {
            collect_light_vote_items::<P, V, E, N, F, _>(
                &self.namespace,
                self.commitment.participants,
                subject,
                certificate,
                &proof.signers,
                |s| &s.identity,
                true,
                out,
            )
        }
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
/// `Subject`, `Namespace` and `Faults`, along with a `LightVerifier` for the validator-major
/// layout.
///
/// The `aligned Name` form generates only a light verifier called `Name` for the aligned layout.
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

            /// Creates a read-only verifier scheme.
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

            /// Builds up to `max_leaves` leaves for the next subtree.
            pub fn prepare_next_subtree(&self, max_leaves: usize) -> usize {
                self.generic.prepare_next_subtree(max_leaves)
            }

            /// Builds the validator-major [EpochSuperTree]($crate::consensus::EpochSuperTree) over
            /// the whole committee.
            pub fn epoch_super_tree(
                &self,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> ::core::option::Option<$crate::consensus::EpochSuperTree<P, V, E>> {
                self.generic.epoch_super_tree(strategy)
            }

            /// Builds the aligned super-tree over the whole committee.
            /// See [aligned::EpochSuperTree]($crate::consensus::aligned::EpochSuperTree).
            pub fn aligned_epoch_super_tree(
                &self,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> ::core::option::Option<$crate::consensus::aligned::EpochSuperTree<P, V, E>> {
                self.generic.aligned_epoch_super_tree(strategy)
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

        $crate::impl_certificate_wots_c!(
            @light_verifier
            LightVerifier,
            [consensus],
            $subject,
            $namespace,
            $faults
        );
    };

    (aligned $name:ident, $subject:ty, $namespace:ty, $faults:ty) => {
        $crate::impl_certificate_wots_c!(
            @light_verifier
            $name,
            [consensus::aligned],
            $subject,
            $namespace,
            $faults
        );
    };

    (
        @light_verifier
        $name:ident,
        [$($scope:ident)::+],
        $subject:ty,
        $namespace:ty,
        $faults:ty
    ) => {
        /// Verifies certificates against an authenticated epoch commitment.
        #[derive(Clone, Debug)]
        pub struct $name<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > {
            generic: $crate::$($scope)::+::LightClientVerifier<P, V, E, $namespace>,
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > $name<P, V, E>
        {
            /// Opens the authenticated commitment for this epoch.
            pub fn new(
                namespace: &[u8],
                commitment: $crate::$($scope)::+::EpochCommitment<V::Digest>,
            ) -> Self {
                Self {
                    generic: $crate::$($scope)::+::LightClientVerifier::new(namespace, commitment),
                }
            }

            /// Returns the trusted epoch commitment.
            pub const fn commitment(
                &self,
            ) -> $crate::$($scope)::+::EpochCommitment<V::Digest> {
                self.generic.commitment()
            }

            /// Returns the decoding limit for the certificate proof type.
            pub const fn proof_codec_config(&self) -> usize {
                self.generic.proof_codec_config()
            }

            /// Bounds the encoded size of a certificate proof.
            pub fn max_proof_size(participants: u32) -> usize {
                $crate::$($scope)::+::LightClientVerifier::<P, V, E, $namespace>::max_proof_size(participants)
            }

            /// Verifies an unmodified [Certificate]($crate::consensus::Certificate) paired with a
            /// borrowed proof.
            pub fn verify_proof<D: $crate::consensus::__private::commonware_cryptography::Digest>(
                &self,
                subject: <Self as $crate::consensus::__private::commonware_cryptography::certificate::Verifier>::Subject<'_, D>,
                certificate: &$crate::consensus::Certificate<V, E>,
                proof: &$crate::$($scope)::+::CertificateProof<P, V, E>,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> bool {
                self.generic
                    .verify_certificate::<$faults>(subject, certificate, proof, strategy)
            }

            /// Batch-verifies unmodified [Certificate]($crate::consensus::Certificate)s paired
            /// with borrowed proofs.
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
                        &'a $crate::$($scope)::+::CertificateProof<P, V, E>,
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
            for $name<P, V, E>
        {
            fn certificate_codec_config_unbounded() -> usize {
                $crate::$($scope)::+::LightClientVerifier::<P, V, E, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::Verifier
            for $name<P, V, E>
        {
            type Subject<'a, D: $crate::consensus::__private::commonware_cryptography::Digest> =
                $subject;
            type Faults = $faults;
            type Certificate = $crate::$($scope)::+::LightCertificate<P, V, E>;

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
                $crate::$($scope)::+::LightClientVerifier::<P, V, E, $namespace>::max_light_certificate_size(
                    participants,
                )
            }

            fn certificate_codec_config(&self) -> usize {
                self.generic.certificate_codec_config()
            }
        }
    };
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::{
        LABEL_LEN, WotsCBlake3_192, WotsCBlake3_256, WotsCBlake3W16, WotsCBlake3W256,
        WotsCBlake3W256Balanced, WotsCBlake3W512, WotsCBlake3W1024, WotsCBlake3W2048, WotsCSha3W16,
        WotsCSha256W16, WotsCSha256W256, WotsCSha256W512, chains::MAX_N,
        merkle::AlignedSuperTreeCore,
    };
    use bytes::Bytes;
    use commonware_codec::{Copying, Decode as _, DecodeExt as _, Encode as _, varint::UInt};
    use commonware_cryptography::{
        Digest,
        blake3::Blake3 as Blake3Hasher,
        certificate::{Roster as _, Verifier as _},
        ed25519,
        sha256::Digest as Sha256Digest,
    };
    use commonware_cryptography_slh_dsa::{
        PrivateKey as SlhKey, PublicKey as SlhPublicKey, SlhDsaBlake3_128f,
    };
    use commonware_macros::test_group;
    use commonware_math::algebra::Random as _;
    use commonware_parallel::{Sequential, mocks::explore};
    use commonware_utils::{N3f1, NZU32, NZUsize, TestRng, non_empty};
    use core::slice;
    use rand_core::Rng as _;
    use rstest::rstest;
    use std::panic::catch_unwind;

    fn zero_pk<V: Variant>() -> PublicKey<V> {
        PublicKey::decode(Copying(&[0u8; MAX_N][..V::N]))
            .expect("zero bytes must match variant public key size")
    }

    fn hash_chunk_super_node<H: Hasher>(
        height: u8,
        node_idx: u32,
        left: &H::Digest,
        right: &H::Digest,
    ) -> H::Digest {
        merkle::hash_super_node::<H>(DOMAIN_LC_CHUNK_SUPER_NODE, height, node_idx, left, right)
    }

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
    impl_certificate_wots_c!(aligned AlignedLightVerifier, TestSubject<'a, D>, TestNs, N3f1);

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

    /// Assigned slots sign out of order across a subtree boundary without evicting the active
    /// cache.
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
            if slot == 15 {
                let (cur, prev) = signer.core.cached_root_indices();
                assert_eq!(cur, 1);
                assert_eq!(prev, Some(0));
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

    /// Restoring rejects a mismatched seed and a prefix tree caps usable slots.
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
            NZUsize!(2),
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
            NZUsize!(2),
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

    /// Light-client size bounds equal the saturating sum of certificate and proof bounds without
    /// wrapping on large committees.
    #[test]
    fn light_certificate_size_matches_component_sum_on_large_committee() {
        type Full = Scheme<ed25519::PublicKey, WotsCBlake3W512, TreeLayout<2, 3>>;
        type Light = LightVerifier<ed25519::PublicKey, WotsCBlake3W512, TreeLayout<2, 3>>;
        let participants = 12_000_000;
        let cert = Full::max_certificate_size(participants);
        let proof = Light::max_proof_size(participants);
        assert_eq!(
            Light::max_certificate_size(participants),
            cert.saturating_add(proof)
        );
        assert!(Light::max_certificate_size(participants) > u32::MAX as usize);
    }

    /// Batch verification isolates invalid votes and proofs to their own certificate.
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
        certs[2].1.signatures[0].path[0] = zero_pk();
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

    /// Sharing a label and one root does not let a validator claim another validator's vote.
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

    /// Standalone proofs encode with the variant's node width and full committee digest width.
    #[rstest]
    // 16-byte nodes.
    #[case::n16(PhantomData::<WotsCBlake3W512>, 16usize)]
    // 24-byte nodes.
    #[case::n24(PhantomData::<WotsCBlake3_192>, 24usize)]
    // 32-byte nodes.
    #[case::n32(PhantomData::<WotsCBlake3_256>, 32usize)]
    fn standalone_proofs_use_variant_node_and_digest_widths<V: Variant>(
        #[case] _variant: PhantomData<V>,
        #[case] node_bytes: usize,
    ) {
        type Opening<V> = SignerProof<ed25519::PublicKey, V, TreeLayout<4, 3>>;
        type Proof<V> = CertificateProof<ed25519::PublicKey, V, TreeLayout<4, 3>>;

        // Four registered roots require two variant-width siblings in the opening.
        let identity = ed25519::PrivateKey::random(TestRng::new(9)).public_key();
        let label = [7; LABEL_LEN];
        assert!(
            catch_unwind(|| Opening::<V>::new(identity.clone(), label, vec![zero_pk()])).is_err()
        );
        let opening = Opening::<V>::new(identity, label, vec![zero_pk(), zero_pk()]);
        assert_eq!(
            Opening::<V>::SIZE,
            ed25519::PublicKey::SIZE + LABEL_LEN + 2 * node_bytes
        );

        let proof = Proof::<V> {
            signers: vec![opening],
            validator_proof: vec![V::Digest::EMPTY],
        };
        let bytes = proof.encode();
        assert_eq!(bytes.len(), 1 + Opening::<V>::SIZE + 1 + V::Digest::SIZE);
        assert_eq!(Proof::<V>::decode_cfg(bytes.clone(), &2).unwrap(), proof);
        assert!(Proof::<V>::decode_cfg(bytes.slice(..bytes.len() - 1), &2).is_err());

        // An aligned proof carries fixed-size signer metadata. The decoder bounds its siblings.
        type AlignedOpening = aligned::SignerProof<ed25519::PublicKey>;
        type AlignedProof<V> = aligned::CertificateProof<ed25519::PublicKey, V, TreeLayout<4, 3>>;
        let aligned_opening = AlignedOpening {
            identity: proof.signers[0].identity.clone(),
            label,
        };
        assert_eq!(AlignedOpening::SIZE, ed25519::PublicKey::SIZE + LABEL_LEN);
        let aligned = AlignedProof::<V>::new(vec![aligned_opening], vec![V::Digest::EMPTY]);
        let aligned_bytes = aligned.encode();
        assert_eq!(
            aligned_bytes.len(),
            1 + AlignedOpening::SIZE + 1 + V::Digest::SIZE
        );
        assert_eq!(
            AlignedProof::<V>::decode_cfg(aligned_bytes, &2).unwrap(),
            aligned
        );

        // Decoding must reject more than 3 siblings (1 in the 2-participant chunk tree plus 2 in
        // the 4-chunk upper tree).
        let limit = 3;
        let too_long = AlignedProof::<V>::new(aligned.signers, vec![V::Digest::EMPTY; limit + 1]);
        assert!(AlignedProof::<V>::decode_cfg(too_long.encode(), &2).is_err());
    }

    /// Root paths bind node addresses, and the validator-major and aligned upper domains differ.
    #[test]
    fn roots_tree_and_super_tree_domains_stay_distinct() {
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

        // Validator-major addressing separates index, label, height, position, and order.
        let tree_p0 = build_roots_tree::<WotsCBlake3W16>(0, &label_a, roots.roots());
        let tree_p1 = build_roots_tree::<WotsCBlake3W16>(1, &label_a, roots.roots());
        assert_ne!(tree_p0[1], tree_p1[1]);
        assert_ne!(
            extract_single_proof(&tree_p0, 0),
            extract_single_proof(&tree_p1, 0)
        );
        let tree_lb = build_roots_tree::<WotsCBlake3W16>(0, &label_b, roots.roots());
        assert_ne!(tree_p0[1], tree_lb[1]);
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

        // WOTS+C aligned domains separate signer metadata, chunk leaves, and upper super-nodes.
        let meta_p0 = hash_signer_meta::<_, WotsCBlake3W16>(0, &id_a, &label_a);
        let meta_p1 = hash_signer_meta::<_, WotsCBlake3W16>(1, &id_a, &label_a);
        let meta_id_b = hash_signer_meta::<_, WotsCBlake3W16>(0, &id_b, &label_a);
        let meta_lb = hash_signer_meta::<_, WotsCBlake3W16>(0, &id_a, &label_b);
        assert_ne!(meta_p0, meta_p1);
        assert_ne!(meta_p0, meta_id_b);
        assert_ne!(meta_p0, meta_lb);

        let leaf_c0_p0 =
            hash_chunk_leaf::<WotsCBlake3W16>(0, 0, &meta_p0, roots.roots()[0].as_ref());
        let leaf_c1_p0 =
            hash_chunk_leaf::<WotsCBlake3W16>(1, 0, &meta_p0, roots.roots()[0].as_ref());
        let leaf_c0_p1 =
            hash_chunk_leaf::<WotsCBlake3W16>(0, 1, &meta_p0, roots.roots()[0].as_ref());
        assert_ne!(leaf_c0_p0, leaf_c1_p0);
        assert_ne!(leaf_c0_p0, leaf_c0_p1);
        assert_ne!(
            hash_chunk_super_node::<<WotsCBlake3W16 as Variant>::Hasher>(
                1,
                0,
                &leaf_c0_p0,
                &leaf_c1_p0
            ),
            hash_super_node::<<WotsCBlake3W16 as Variant>::Hasher>(1, 0, &leaf_c0_p0, &leaf_c1_p0)
        );
    }

    /// Both light layouts verify wide nodes and partial prefix trees and reject tampering.
    #[rstest]
    // 24-byte nodes with every root active.
    #[case::n24_full(PhantomData::<WotsCBlake3_192>, false)]
    // 32-byte nodes with every root active.
    #[case::n32_full(PhantomData::<WotsCBlake3_256>, false)]
    // 16-byte nodes with two of four roots active.
    #[case::n16_partial_prefix(PhantomData::<WotsCBlake3W16>, true)]
    fn light_client_verifies_wide_nodes_and_partial_prefix_trees<V: Variant>(
        #[case] _variant: PhantomData<V>,
        #[case] partial_prefix: bool,
    ) {
        type E = TreeLayout<4, 1>;
        let ns = b"ns-wide-partial";
        let mut rng = TestRng::new(137);

        // Build four full or two-of-four prefix trees and open signers over them.
        let mut entries = Vec::with_capacity(4);
        let mut trees = Vec::with_capacity(4);
        for _ in 0..4 {
            let id = ed25519::PrivateKey::random(&mut rng).public_key();
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            let tree = if partial_prefix {
                EpochTree::<V, E>::build_prefix(seed, label, NZUsize!(2), &Sequential)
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

        // Both layouts must commit wide nodes and prefix trees identically under every strategy.
        let super_tree = verifier.epoch_super_tree(&Sequential).unwrap();
        let aligned_tree = verifier.aligned_epoch_super_tree(&Sequential).unwrap();
        assert_ne!(super_tree.commitment().root, aligned_tree.commitment().root);
        assert_eq!(
            explore(|strategy| verifier.epoch_super_tree(strategy).unwrap().commitment()),
            super_tree.commitment()
        );
        assert_eq!(
            explore(|strategy| verifier
                .aligned_epoch_super_tree(strategy)
                .unwrap()
                .commitment()),
            aligned_tree.commitment()
        );
        let light = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, super_tree.commitment());
        let aligned_light =
            AlignedLightVerifier::<ed25519::PublicKey, V, E>::new(ns, aligned_tree.commitment());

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

        // Flipping the final byte of a roots-path node or a committee sibling must fail.
        let mut bad_root_node = light_cert.clone();
        let mut raw_node = bad_root_node.proof.signers[0].roots_path[0]
            .as_ref()
            .to_vec();
        raw_node[V::N - 1] ^= 0x80;
        bad_root_node.proof.signers[0].roots_path[0] =
            PublicKey::decode(Copying(&raw_node[..])).unwrap();
        assert!(!light.verify_certificate(&mut rng, subject, &bad_root_node, &Sequential));

        let mut bad_val_sib = light_cert;
        let mut raw_sib = bad_val_sib.proof.validator_proof[0].as_ref().to_vec();
        raw_sib[V::Digest::SIZE - 1] ^= 0x80;
        bad_val_sib.proof.validator_proof[0] = V::Digest::decode(Copying(&raw_sib[..])).unwrap();
        assert!(!light.verify_certificate(&mut rng, subject, &bad_val_sib, &Sequential));

        // The aligned proof must verify, and flipping the final byte of its first participant
        // sibling or last chunk sibling must fail.
        assert_eq!(aligned_light.commitment(), aligned_tree.commitment());
        assert_eq!(aligned_light.proof_codec_config(), 4);
        let aligned_proof = aligned_tree.prove(&cert).unwrap();
        let aligned_cert = aligned_tree.prove_certificate(cert.clone()).unwrap();
        assert!(aligned_light.verify_proof(subject, &cert, &aligned_proof, &Sequential));
        assert_eq!(
            aligned_light.verify_proofs([(subject, &cert, &aligned_proof)], &Sequential),
            [true]
        );
        assert!(aligned_light.verify_certificate(&mut rng, subject, &aligned_cert, &Sequential));

        for idx in [0usize, aligned_cert.proof.siblings.len() - 1] {
            let mut bad = aligned_cert.clone();
            let mut raw = bad.proof.siblings[idx].as_ref().to_vec();
            raw[V::Digest::SIZE - 1] ^= 0x80;
            bad.proof.siblings[idx] = V::Digest::decode(Copying(&raw[..])).unwrap();
            assert!(!aligned_light.verify_certificate(&mut rng, subject, &bad, &Sequential));
        }

        // A root wrapped in the other layout's commitment type must fail.
        let cross_aligned = AlignedLightVerifier::<ed25519::PublicKey, V, E>::new(
            ns,
            aligned::EpochCommitment {
                participants: super_tree.commitment().participants,
                root: super_tree.commitment().root,
            },
        );
        assert!(!cross_aligned.verify_certificate(&mut rng, subject, &aligned_cert, &Sequential));
        let cross_val = LightVerifier::<ed25519::PublicKey, V, E>::new(
            ns,
            EpochCommitment {
                participants: aligned_tree.commitment().participants,
                root: aligned_tree.commitment().root,
            },
        );
        assert!(!cross_val.verify_proof(subject, &cert, &proof, &Sequential));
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

        assert!(Commitment::decode((0u32, root).encode()).is_err());
    }

    /// A 64-validator checkpoint verifies a quorum across all subtrees and rejects tampered proofs.
    #[rstest]
    // BLAKE3 hasher.
    #[case::blake3(PhantomData::<WotsCBlake3W16>)]
    // SHA-256 hasher.
    #[case::sha256(PhantomData::<WotsCSha256W16>)]
    // SHA3-256 hasher.
    #[case::sha3(PhantomData::<WotsCSha3W16>)]
    fn light_client_verifies_64_validator_certificate_from_epoch_super_root<V: Variant>(
        #[case] _variant: PhantomData<V>,
    ) {
        type E = TreeLayout<4, 4>;
        const N_VALIDATORS: usize = 64;
        const QUORUM: usize = 43;

        // Commit the 64-validator committee under one super-root.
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

        // Leave index 63 unsigned so the same quorum fits both 64- and 63-member bitmaps.
        let smaller = NZU32!(63);
        let eligible = schemes
            .iter()
            .filter(|scheme| scheme.generic.signer_index().unwrap().get() < smaller.get());
        let mut atts_a = Vec::with_capacity(QUORUM);
        let mut atts_b = Vec::with_capacity(QUORUM);
        for (i, scheme) in eligible.take(QUORUM).enumerate() {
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

        // Counter-order signing must place votes in all four subtrees.
        let per_root = slots_per_root::<E>();
        let mut used_subtrees = [false; E::NUM_ROOTS];
        for sig in &cert_a.signatures {
            used_subtrees[(sig.slot as usize) / per_root] = true;
        }
        assert_eq!(used_subtrees, [true; E::NUM_ROOTS]);

        let proof_a = super_tree
            .prove(&cert_a)
            .expect("the registered signers must have a proof");
        let light_cert_a = super_tree
            .prove_certificate(cert_a.clone())
            .expect("the first quorum must admit a proof");
        let light_cert_b = super_tree
            .prove_certificate(cert_b)
            .expect("the second quorum must admit a proof");
        assert!(proof_a.validator_proof.len() <= max_validator_proof_hashes(N_VALIDATORS, QUORUM));

        let decoded = EpochCommitment::<V::Digest>::decode(commitment.encode()).unwrap();
        let lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, decoded);
        assert_eq!(lc.commitment(), commitment);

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

        let wrong_payload = Sha256Digest::from([0x99u8; 32]);
        let wrong_subject = TestSubject::Notarize {
            view: 42,
            payload: &wrong_payload,
        };
        assert!(!lc.verify_certificate(&mut rng, wrong_subject, &decoded_light, &Sequential));

        // The wrong root or committee size must fail.
        let invalid = EpochCommitment {
            root: V::Digest::EMPTY,
            ..commitment
        };
        let bad_lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, invalid);
        assert!(!bad_lc.verify_certificate(&mut rng, subject_a, &decoded_light, &Sequential));

        let mut resized = decoded_light.clone();
        resized.certificate.signers = Signers::new(smaller.get(), cert_a.signers.iter()).unwrap();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &resized, &Sequential));

        let wrong_count = EpochCommitment {
            participants: smaller,
            ..commitment
        };
        let wrong_lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, wrong_count);
        assert!(!wrong_lc.verify_certificate(&mut rng, subject_a, &resized, &Sequential));

        // A corrupted signature or committee sibling must fail.
        let mut bad_sig = decoded_light.clone();
        let mut sig_bytes = bad_sig.certificate.signatures[0]
            .signature
            .as_ref()
            .to_vec();
        sig_bytes[0] ^= 1;
        bad_sig.certificate.signatures[0].signature =
            Signature::decode(Copying(sig_bytes.as_slice())).unwrap();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &bad_sig, &Sequential));

        let mut bad_proof = decoded_light.clone();
        bad_proof.proof.validator_proof[0] = V::Digest::EMPTY;
        assert!(!lc.verify_certificate(&mut rng, subject_a, &bad_proof, &Sequential));

        // The proof must carry exactly the siblings that verification consumes.
        let mut truncated_proof = decoded_light.clone();
        truncated_proof.proof.validator_proof.pop();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &truncated_proof, &Sequential));

        let mut trailing_proof = decoded_light.clone();
        trailing_proof.proof.validator_proof.push(V::Digest::EMPTY);
        assert!(!lc.verify_certificate(&mut rng, subject_a, &trailing_proof, &Sequential));

        // Signer openings must match the bitmap in order and count, and labels must match roots.
        let mut swapped_signers = decoded_light.clone();
        swapped_signers.proof.signers.swap(0, 1);
        assert!(!lc.verify_certificate(&mut rng, subject_a, &swapped_signers, &Sequential));

        let mut bad_label = decoded_light.clone();
        bad_label.proof.signers[0].label[0] ^= 1;
        assert!(!lc.verify_certificate(&mut rng, subject_a, &bad_label, &Sequential));

        let mut short_signers = decoded_light;
        short_signers.proof.signers.pop();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &short_signers, &Sequential));

        // A certificate one vote short of quorum must fail even with a valid proof.
        let short_cert = Certificate::<V, E> {
            signers: Signers::new(participants.get(), cert_a.signers.iter().take(QUORUM - 1))
                .unwrap(),
            signatures: cert_a.signatures[..QUORUM - 1].to_vec(),
        };
        let short_light = super_tree.prove_certificate(short_cert).unwrap();
        assert!(!lc.verify_certificate(&mut rng, subject_a, &short_light, &Sequential));
    }

    /// Both light layouts handle empty, single-validator, and non-power-of-two committees.
    #[test]
    fn light_client_handles_non_power_of_two_and_single_validator_sets() {
        let mut rng = TestRng::new(77);
        let ns = b"test-wots-c-consensus";
        let payload = Sha256Digest::from([0x77u8; 32]);
        let subject = TestSubject::Notarize {
            view: 7,
            payload: &payload,
        };

        // An empty committee has no commitment in either layout.
        type EmptyLayout = TreeLayout<1, 8>;
        let empty =
            Map::<ed25519::PublicKey, Option<EpochRoots<WotsCBlake3W16, EmptyLayout>>>::default();
        assert!(EpochSuperTree::build(&empty, &Sequential).is_none());
        assert!(aligned::EpochSuperTree::build(&empty, &Sequential).is_none());

        // Committees with and without padding must verify in both layouts.
        for n in [1usize, 3, 5, 7] {
            let TestSetup {
                schemes,
                verifier: full_verifier,
                participants,
                ..
            } = setup::<WotsCBlake3W16, TreeLayout<1, 8>>(n);
            let super_tree = full_verifier.epoch_super_tree(&Sequential).unwrap();
            let aligned_tree = full_verifier.aligned_epoch_super_tree(&Sequential).unwrap();
            let quorum: usize = Widen::widen(participants.quorum::<N3f1>());
            let lc = LightVerifier::<ed25519::PublicKey, WotsCBlake3W16, TreeLayout<1, 8>>::new(
                ns,
                super_tree.commitment(),
            );
            let alc =
                AlignedLightVerifier::<ed25519::PublicKey, WotsCBlake3W16, TreeLayout<1, 8>>::new(
                    ns,
                    aligned_tree.commitment(),
                );

            // Assemble a quorum in reverse fixture order. Both layouts must verify sorted votes.
            let atts: Vec<_> = schemes
                .iter()
                .rev()
                .take(quorum)
                .map(|s| s.sign_after(subject, 0).unwrap())
                .collect();
            let cert = full_verifier
                .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
                .unwrap();
            let light_cert = super_tree.prove_certificate(cert.clone()).unwrap();
            let aligned_cert = aligned_tree.prove_certificate(cert).unwrap();
            if n == 1 {
                assert!(light_cert.proof.validator_proof.is_empty());
                assert!(aligned_cert.proof.siblings.is_empty());
            }
            assert!(lc.verify_certificate(&mut rng, subject, &light_cert, &Sequential));
            assert!(alc.verify_certificate(&mut rng, subject, &aligned_cert, &Sequential));

            // With all validators signing, both proofs must still handle padded leaves on decode.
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
            let all_light = super_tree.prove_certificate(all_cert.clone()).unwrap();
            let roundtrip =
                LightCertificate::<ed25519::PublicKey, WotsCBlake3W16, TreeLayout<1, 8>>::decode_cfg(
                    all_light.encode(),
                    &lc.certificate_codec_config(),
                )
                .unwrap();
            assert_eq!(roundtrip, all_light);
            assert!(lc.verify_certificate(&mut rng, subject, &roundtrip, &Sequential));

            let all_aligned = aligned_tree.prove_certificate(all_cert).unwrap();
            let aligned_roundtrip = aligned::LightCertificate::<
                ed25519::PublicKey,
                WotsCBlake3W16,
                TreeLayout<1, 8>,
            >::decode_cfg(
                all_aligned.encode(), &alc.certificate_codec_config()
            )
            .unwrap();
            assert_eq!(aligned_roundtrip, all_aligned);
            assert!(alc.verify_certificate(&mut rng, subject, &aligned_roundtrip, &Sequential));
        }

        // A single validator needs no participant siblings, only the path over four chunks.
        let TestSetup {
            schemes,
            verifier: full_verifier,
            ..
        } = setup::<WotsCBlake3W16, TreeLayout<4, 2>>(1);
        let aligned_tree = full_verifier.aligned_epoch_super_tree(&Sequential).unwrap();
        let alc = AlignedLightVerifier::<ed25519::PublicKey, WotsCBlake3W16, TreeLayout<4, 2>>::new(
            ns,
            aligned_tree.commitment(),
        );
        schemes[0].recover_slot(7);
        let att = schemes[0].sign_after(subject, 0).unwrap();
        let cert = full_verifier
            .assemble(non_empty![att], &Sequential)
            .unwrap();
        let light_cert = aligned_tree.prove_certificate(cert).unwrap();
        assert_eq!(light_cert.proof.siblings.len(), 2);
        let decoded = aligned::LightCertificate::<
            ed25519::PublicKey,
            WotsCBlake3W16,
            TreeLayout<4, 2>,
        >::decode_cfg(light_cert.encode(), &alc.certificate_codec_config())
        .unwrap();
        assert_eq!(decoded, light_cert);
        assert!(alc.verify_certificate(&mut rng, subject, &decoded, &Sequential));

        let mut bad = decoded;
        bad.proof.siblings[1] = <WotsCBlake3W16 as Variant>::Digest::EMPTY;
        assert!(!alc.verify_certificate(&mut rng, subject, &bad, &Sequential));
    }

    /// Aligned proofs and light certificates at the maximum sibling count fit their size bounds.
    #[test]
    fn aligned_proof_and_certificate_fit_size_bounds() {
        type V = WotsCBlake3W512;
        type E = TreeLayout<8, 3>;

        // Construct worst-case aligned proofs across power-of-two and non-power-of-two sizes.
        for n in [1u32, 4, 7, 16, 100] {
            let n_usize: usize = Widen::widen(n);
            let chunk_siblings = if n <= 1 {
                0
            } else {
                Widen::widen(n.next_power_of_two() / 2)
            };
            let max_hashes = chunk_siblings + E::NUM_ROOTS.trailing_zeros() as usize;
            let proof = aligned::CertificateProof::<ed25519::PublicKey, V, E>::new(
                vec![
                    aligned::SignerProof {
                        identity: ed25519::PrivateKey::from_seed(1).public_key(),
                        label: [0u8; LABEL_LEN],
                    };
                    n_usize
                ],
                vec![<V as Variant>::Digest::EMPTY; max_hashes],
            );
            assert!(
                proof.encode_size()
                    <= AlignedLightVerifier::<ed25519::PublicKey, V, E>::max_proof_size(n)
            );
            let cert = Certificate::<V, E> {
                signers: Signers::new(n, (0..n).map(Participant::new)).unwrap(),
                signatures: vec![
                    VoteSignature {
                        slot: 0,
                        signature: Signature::decode(Copying(&[0u8; Signature::<V>::SIZE][..]))
                            .unwrap(),
                        path: [zero_pk(), zero_pk(), zero_pk()],
                        _epoch: PhantomData,
                    };
                    n_usize
                ],
            };
            let light = aligned::LightCertificate {
                certificate: cert,
                proof,
            };
            assert!(
                light.encode_size()
                    <= AlignedLightVerifier::<ed25519::PublicKey, V, E>::max_certificate_size(n)
            );
        }
    }

    /// Small committee size shared across aligned light-client tests.
    const ALIGNED_COMMITTEE: usize = 10;

    /// Byzantine quorum for `ALIGNED_COMMITTEE` under `N3f1`.
    const ALIGNED_QUORUM: usize = 7;

    /// Aligned light clients accept single-chunk certificates and reject multi-chunk ones.
    #[test]
    fn aligned_light_client_accepts_single_chunk_and_rejects_multi_chunk() {
        type V = WotsCBlake3W16;
        type E = TreeLayout<8, 2>;
        const N: usize = ALIGNED_COMMITTEE;
        const QUORUM: usize = ALIGNED_QUORUM;

        let mut rng = TestRng::new(808);
        let ns = b"test-wots-c-consensus";
        let TestSetup {
            schemes,
            verifier: full_verifier,
            participants,
            ..
        } = setup::<V, E>(N);
        let val_tree = full_verifier.epoch_super_tree(&Sequential).unwrap();
        let val_lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, val_tree.commitment());
        let aligned_tree = full_verifier.aligned_epoch_super_tree(&Sequential).unwrap();
        let aligned_lc =
            AlignedLightVerifier::<ed25519::PublicKey, V, E>::new(ns, aligned_tree.commitment());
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

        // Seven signers in chunk 0 must verify under the aligned layout.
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
        let aligned_one = aligned_tree.prove_certificate(cert_one).unwrap();
        assert!(
            aligned_one.proof.siblings.len()
                <= max_validator_proof_hashes(N, QUORUM) + E::NUM_ROOTS.trailing_zeros() as usize
        );
        let one_val_siblings = aligned_one.proof.siblings.len() - 3;
        assert!(aligned_lc.verify_certificate(&mut rng, sub_one, &aligned_one, &Sequential));

        // Replacing the first participant sibling or the first chunk sibling must fail.
        let mut bad_val = aligned_one.clone();
        bad_val.proof.siblings[0] = <V as Variant>::Digest::EMPTY;
        assert!(!aligned_lc.verify_certificate(&mut rng, sub_one, &bad_val, &Sequential));

        let mut bad_chunk = aligned_one.clone();
        bad_chunk.proof.siblings[one_val_siblings] = <V as Variant>::Digest::EMPTY;
        assert!(!aligned_lc.verify_certificate(&mut rng, sub_one, &bad_chunk, &Sequential));

        // Signers split across two chunks must verify only under the validator-major layout.
        let mut atts_two = Vec::with_capacity(QUORUM);
        for (i, scheme) in schemes[..QUORUM].iter().enumerate() {
            let chunk = if i < 3 { 1 } else { 2 };
            scheme.recover_slot(Widen::widen(chunk * per_root - 1));
            atts_two.push(scheme.sign_after(sub_two, 0).unwrap());
        }
        let cert_two = full_verifier
            .assemble(
                NonEmpty::try_new(atts_two.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();
        let val_two = val_tree.prove_certificate(cert_two.clone()).unwrap();
        assert!(val_lc.verify_certificate(&mut rng, sub_two, &val_two, &Sequential));

        // The aligned prover must reject a certificate that spans chunks.
        assert!(aligned_tree.prove(&cert_two).is_none());

        // The aligned verifier must reject a forged proof for the same certificate.
        let fake_multi_proof = aligned::CertificateProof::new(
            cert_two
                .signers
                .iter()
                .map(|s| aligned::SignerProof {
                    identity: participants.get(usize::from(s)).unwrap().clone(),
                    label: participants
                        .value(usize::from(s))
                        .unwrap()
                        .as_ref()
                        .unwrap()
                        .label,
                })
                .collect(),
            Vec::new(),
        );
        assert!(!aligned_lc.verify_proof(sub_two, &cert_two, &fake_multi_proof, &Sequential));

        // Moving one vote to another chunk must invalidate the aligned proof.
        let mut cross_chunk = aligned_one.clone();
        cross_chunk.certificate.signatures[0].slot += per_root as u32;
        assert!(!aligned_lc.verify_certificate(&mut rng, sub_one, &cross_chunk, &Sequential));

        // Batch verification must isolate invalid aligned proofs.
        assert_eq!(
            explore(|strategy| {
                aligned_lc.verify_certificates(
                    &mut rng,
                    &[
                        (sub_one, &aligned_one),
                        (sub_one, &cross_chunk),
                        (sub_one, &bad_chunk),
                    ],
                    strategy,
                )
            }),
            vec![true, false, false]
        );
    }

    /// Aligned proofs stay compact compared to validator-major proofs for 100 validators and
    /// 4096 roots.
    #[test]
    fn aligned_and_validator_proof_sizes() {
        type V = WotsCBlake3W256Balanced;
        type E = TreeLayout<4096, 5>;

        /// Validator count for the proof-size comparison.
        const N: usize = 100;

        /// Byzantine quorum for `N` validators under `N3f1`.
        const QUORUM: usize = 67;

        let mut rng = TestRng::new(10067);
        let ns = b"test-wots-c-consensus";

        // Build one active subtree per validator to keep key generation small.
        let mut entries = Vec::with_capacity(N);
        let mut trees = Vec::with_capacity(N);
        for _ in 0..N {
            let id = ed25519::PrivateKey::random(&mut rng).public_key();
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            let tree = EpochTree::<V, E>::build_prefix(seed, label, NZUsize!(1), &Sequential);
            entries.push((id, Some(tree.roots())));
            trees.push(tree);
        }
        let participants = Map::try_from(entries).unwrap();
        let mut schemes: Vec<_> = trees
            .into_iter()
            .map(|tree| Scheme::signer(ns, participants.clone(), tree).unwrap())
            .collect();
        schemes.sort_by_key(|s| s.generic.signer_index().unwrap().get());
        let full_verifier = Scheme::verifier(ns, participants).unwrap();
        let val_tree = full_verifier.epoch_super_tree(&Sequential).unwrap();
        let val_lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, val_tree.commitment());
        let aligned_tree = full_verifier.aligned_epoch_super_tree(&Sequential).unwrap();
        let aligned_lc =
            AlignedLightVerifier::<ed25519::PublicKey, V, E>::new(ns, aligned_tree.commitment());

        let payload = Sha256Digest::from([0x11u8; 32]);
        let subject = TestSubject::Notarize {
            view: 1,
            payload: &payload,
        };

        // Sign with a contiguous quorum (participants 0 to 66) in chunk 0.
        let atts: Vec<_> = schemes[..QUORUM]
            .iter()
            .map(|s| s.sign_after(subject, 0).unwrap())
            .collect();
        let cert = full_verifier
            .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
            .unwrap();

        // Validator-major proof: 67 * (48 + 12 * 16) + 2 + 5 * 32 = 16,242 bytes.
        let val_light = val_tree.prove_certificate(cert.clone()).unwrap();
        assert_eq!(SignerProof::<ed25519::PublicKey, V, E>::SIZE, 48 + 12 * 16);
        assert_eq!(val_light.proof.validator_proof.len(), 5);
        assert_eq!(val_light.proof.encode_size(), 16_242);
        assert_eq!(
            LightVerifier::<ed25519::PublicKey, V, E>::max_proof_size(100),
            26_058
        );
        assert!(val_lc.verify_certificate(&mut rng, subject, &val_light, &Sequential));

        // Aligned proof: 67 * 48 + 2 + (5 + 12) * 32 = 3,762 bytes.
        let aligned_light = aligned_tree.prove_certificate(cert).unwrap();
        assert_eq!(aligned::SignerProof::<ed25519::PublicKey>::SIZE, 48);
        assert_eq!(aligned_light.proof.siblings.len(), 5 + 12);
        assert_eq!(aligned_light.proof.encode_size(), 3_762);
        assert_eq!(aligned_light.certificate.encode_size(), 23_873);
        assert_eq!(aligned_light.encode_size(), 27_635);
        assert_eq!(
            AlignedLightVerifier::<ed25519::PublicKey, V, E>::max_proof_size(100),
            7_242
        );
        assert_eq!(
            AlignedLightVerifier::<ed25519::PublicKey, V, TreeLayout<32768, 0>>::max_proof_size(
                100
            ),
            7_338
        );

        let decoded = aligned::LightCertificate::<ed25519::PublicKey, V, E>::decode_cfg(
            aligned_light.encode(),
            &aligned_lc.certificate_codec_config(),
        )
        .unwrap();
        assert_eq!(decoded, aligned_light);
        assert!(aligned_lc.verify_certificate(&mut rng, subject, &decoded, &Sequential));

        // A quorum spread across the committee needs more siblings. The bound for 67 signers is
        // 5,554 bytes.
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
        let spread_light = aligned_tree.prove_certificate(spread_cert).unwrap();
        assert!(
            spread_light.proof.siblings.len()
                <= max_validator_proof_hashes(N, QUORUM) + E::NUM_ROOTS.trailing_zeros() as usize
        );
        assert!(spread_light.proof.encode_size() <= 5_554);
        assert!(aligned_lc.verify_certificate(&mut rng, spread_sub, &spread_light, &Sequential));
    }

    /// Height-zero aligned light verification works end to end with empty subtree paths.
    #[test]
    fn aligned_height_zero_end_to_end() {
        type V = WotsCBlake3W256Balanced;
        type E = TreeLayout<64, 0>;
        const N: usize = ALIGNED_COMMITTEE;
        const QUORUM: usize = ALIGNED_QUORUM;

        let mut rng = TestRng::new(6400);
        let ns = b"test-wots-c-consensus";
        let TestSetup {
            schemes,
            verifier: full_verifier,
            ..
        } = setup::<V, E>(N);

        assert_eq!(E::SUBTREE_HEIGHT, 0);
        assert_eq!(VoteSignature::<V, E>::SIZE, 4 + Signature::<V>::SIZE);

        let aligned_tree = full_verifier.aligned_epoch_super_tree(&Sequential).unwrap();
        assert_eq!(
            explore(|strategy| full_verifier
                .aligned_epoch_super_tree(strategy)
                .unwrap()
                .commitment()),
            aligned_tree.commitment()
        );
        let aligned_lc =
            AlignedLightVerifier::<ed25519::PublicKey, V, E>::new(ns, aligned_tree.commitment());
        let val_tree = full_verifier.epoch_super_tree(&Sequential).unwrap();
        let val_lc = LightVerifier::<ed25519::PublicKey, V, E>::new(ns, val_tree.commitment());

        // Seven signers using slot 0 share chunk 0 and must verify under the aligned layout.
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
        let sync_light = aligned_tree.prove_certificate(sync_cert).unwrap();
        assert!(
            sync_light.proof.siblings.len()
                <= max_validator_proof_hashes(N, QUORUM) + E::NUM_ROOTS.trailing_zeros() as usize
        );
        let decoded_sync = aligned::LightCertificate::<ed25519::PublicKey, V, E>::decode_cfg(
            sync_light.encode(),
            &aligned_lc.certificate_codec_config(),
        )
        .unwrap();
        assert_eq!(decoded_sync, sync_light);
        assert!(aligned_lc.verify_certificate(&mut rng, sub_sync, &decoded_sync, &Sequential));

        // Votes at distinct slots span chunks, so only the validator-major layout can prove them.
        let sub_async = TestSubject::Finalize {
            view: 2,
            payload: &payload,
        };
        let mut async_atts = Vec::with_capacity(QUORUM);
        for (i, scheme) in schemes[..QUORUM].iter().enumerate() {
            let slot: u64 = Widen::widen(i * 5 + 3);
            scheme.recover_slot(slot - 1);
            async_atts.push(scheme.sign_after(sub_async, 0).unwrap());
        }
        let async_cert = full_verifier
            .assemble(
                NonEmpty::try_new(async_atts.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();
        assert!(aligned_tree.prove(&async_cert).is_none());
        let async_light = val_tree.prove_certificate(async_cert).unwrap();
        assert!(async_light.proof.validator_proof.len() <= max_validator_proof_hashes(N, QUORUM));
        let decoded_async = LightCertificate::<ed25519::PublicKey, V, E>::decode_cfg(
            async_light.encode(),
            &val_lc.certificate_codec_config(),
        )
        .unwrap();
        assert_eq!(decoded_async, async_light);
        assert!(val_lc.verify_certificate(&mut rng, sub_async, &decoded_async, &Sequential));

        // Replacing a participant sibling or the last chunk sibling must fail.
        let mut bad_val = decoded_sync.clone();
        bad_val.proof.siblings[0] = <V as Variant>::Digest::EMPTY;
        assert!(!aligned_lc.verify_certificate(&mut rng, sub_sync, &bad_val, &Sequential));

        let mut bad_slot = decoded_sync;
        let last = bad_slot.proof.siblings.len() - 1;
        bad_slot.proof.siblings[last] = <V as Variant>::Digest::EMPTY;
        assert!(!aligned_lc.verify_certificate(&mut rng, sub_sync, &bad_slot, &Sequential));
    }

    /// A root mismatch disables signing, and restoring a full tree rejects an empty root.
    #[test]
    fn subtree_mismatch_fails_closed_and_from_roots_rejects_empty_prefix() {
        // Keep the seed and label fixed while varying which roots are active or corrupted.
        let seed = [0x5Au8; SEED_LEN];
        let label: Label = [0xA5u8; 16];

        // Restoring an empty suffix as active must fail, while keeping it inactive succeeds.
        let prefix_tree = EpochTree::<WotsCBlake3W16, TreeLayout<2, 3>>::build_prefix(
            seed,
            label,
            NZUsize!(1),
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
                NZUsize!(1),
            )
            .is_some()
        );

        let full = EpochTree::<WotsCBlake3W16, TreeLayout<2, 3>>::build(seed, label);
        let mut corrupted_roots = full.roots();
        let mut bad_root_bytes = corrupted_roots.roots[1].as_ref().to_vec();
        bad_root_bytes[0] ^= 0xFF;
        corrupted_roots.roots[1] = PublicKey::decode(Copying(bad_root_bytes.as_slice()))
            .expect("changing one byte must preserve the key width");

        let corrupted_tree =
            EpochTree::<WotsCBlake3W16, TreeLayout<2, 3>>::from_roots(seed, corrupted_roots)
                .expect("the first subtree must still match");
        let signer = CounterSigner::new(Participant::new(0), corrupted_tree.core);
        let digest = [0x11u8; 32].into();

        for expected_slot in 0..8u32 {
            let (slot, _, _) = signer
                .sign(&digest)
                .expect("each slot in the first subtree must sign");
            assert_eq!(slot, expected_slot);
        }

        assert!(signer.sign(&digest).is_none());
        assert_eq!(signer.next_slot(), 16);
        assert!(signer.sign(&digest).is_none());
        assert_eq!(signer.next_slot(), 16);

        // With height-zero subtrees, a mismatch at restored slot 1 must disable the signer
        // permanently so the otherwise valid slot 2 is also refused.
        let full_h0 = EpochTree::<WotsCBlake3W16, TreeLayout<4, 0>>::build(seed, label);
        let mut bad_h0_roots = full_h0.roots();
        let mut bad_h0_bytes = bad_h0_roots.roots[1].as_ref().to_vec();
        bad_h0_bytes[0] ^= 0xFF;
        bad_h0_roots.roots[1] = PublicKey::decode(Copying(bad_h0_bytes.as_slice()))
            .expect("changing one byte must preserve the key width");
        let corrupted_h0 =
            EpochTree::<WotsCBlake3W16, TreeLayout<4, 0>>::from_roots(seed, bad_h0_roots)
                .expect("slot 0 must still match");
        let signer_h0 = CounterSigner::new(Participant::new(0), corrupted_h0.core);
        assert!(signer_h0.sign(&digest).is_some());
        assert!(signer_h0.sign(&digest).is_none());
        assert_eq!(signer_h0.next_slot(), 4);
        assert!(signer_h0.sign(&digest).is_none());

        // Direct Merkle path verification must reject a root slice with the wrong length.
        let root0 = full_h0.roots().roots[0].clone();
        assert!(!merkle::verify_path::<
            KeyEngine<WotsCBlake3W16>,
            TreeLayout<4, 0>,
        >(&label, slice::from_ref(&root0), 1, &root0, &[]));
    }

    /// Optional root registrations hash missing validators to empty leaves and reject their votes.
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

        // Build commitments for a full committee.
        let full_map = Map::try_from(
            ids.iter()
                .cloned()
                .zip(roots.iter().cloned().map(Some))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let full_super = EpochSuperTree::build(&full_map, &Sequential).unwrap();
        let full_aligned = aligned::EpochSuperTree::build(&full_map, &Sequential).unwrap();

        // Duplicate registered roots must be rejected. Unregistered positions can repeat.
        let dup_map = Map::try_from([
            (ids[0].clone(), Some(roots[0].clone())),
            (ids[1].clone(), Some(roots[0].clone())),
            (ids[2].clone(), None),
            (ids[3].clone(), None),
        ])
        .unwrap();
        assert!(Generic::<_, _, _, Vec<u8>>::verifier(b"ns", dup_map.clone()).is_none());
        assert!(EpochSuperTree::build(&dup_map, &Sequential).is_none());
        assert!(aligned::EpochSuperTree::build(&dup_map, &Sequential).is_none());

        // A committee without registrations must still commit to its size.
        let zero_map =
            Map::try_from(ids.iter().cloned().map(|id| (id, None)).collect::<Vec<_>>()).unwrap();
        let zero_verifier =
            Generic::<_, WotsCBlake3W16, Layout, Vec<u8>>::verifier(b"ns", zero_map).unwrap();
        let zero_super = zero_verifier.epoch_super_tree(&Sequential).unwrap();
        assert_eq!(zero_super.commitment().participants.get(), 4);
        let zero_aligned = zero_verifier.aligned_epoch_super_tree(&Sequential).unwrap();
        assert_eq!(zero_aligned.commitment().participants.get(), 4);
        for i in 0..4u32 {
            assert!(!zero_verifier.has_roots(Participant::new(i)));
        }

        // Register validators 0, 1 and 3 and leave validator 2 unregistered.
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

        // The three registered validators must form a quorum in both light layouts.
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
        let light = super_tree.prove_certificate(cert.clone()).unwrap();
        assert!(lc.verify_certificate::<_, Sha256Digest>(&mut rng, subject, &light, &Sequential));
        let aligned_tree = partial_verifier
            .aligned_epoch_super_tree(&Sequential)
            .unwrap();
        let aligned_lc = AlignedLightVerifier::new(b"ns", aligned_tree.commitment());
        let aligned_light = aligned_tree.prove_certificate(cert).unwrap();
        assert!(aligned_lc.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject,
            &aligned_light,
            &Sequential,
        ));

        // Validator 2's vote under the full committee must fail full verification, assembly,
        // proving and light verification under the partial committee.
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
        assert!(aligned_tree.prove(&forged_cert).is_none());
        let full_proof = full_super.prove_certificate(forged_cert.clone()).unwrap();
        assert!(!lc.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject,
            &full_proof,
            &Sequential,
        ));
        let full_aligned_proof = full_aligned.prove_certificate(forged_cert).unwrap();
        assert!(!aligned_lc.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject,
            &full_aligned_proof,
            &Sequential,
        ));
    }

    /// Empty committees, malformed certificates, invalid aligned inputs, and out-of-range slots are
    /// rejected.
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

        // The chunk-major tree must reject root counts that are not a power of two and roots of the
        // wrong width.
        type H = Blake3Hasher;
        let id0 = ed25519::PrivateKey::from_seed(1).public_key();
        let label0 = [1u8; LABEL_LEN];
        let params = const { parameters::<V, E>() };
        let three_roots = [[0u8; 16]; 3];
        let two_roots = [[0u8; 16]; 2];
        let short_roots = [[0u8; 8]; 2];
        assert!(
            catch_unwind(|| AlignedSuperTreeCore::<ed25519::PublicKey, H>::build(
                vec![id0.clone()],
                &[Some((label0, &three_roots[..]))],
                3,
                16,
                &params,
                WOTS_ALIGNED_SUPER_DOMAINS,
                &Sequential,
            ))
            .is_err()
        );
        assert!(
            catch_unwind(|| AlignedSuperTreeCore::<ed25519::PublicKey, H>::build(
                vec![id0.clone()],
                &[Some((label0, &two_roots[..0]))],
                0,
                16,
                &params,
                WOTS_ALIGNED_SUPER_DOMAINS,
                &Sequential,
            ))
            .is_err()
        );
        assert!(
            catch_unwind(|| AlignedSuperTreeCore::<ed25519::PublicKey, H>::build(
                vec![id0.clone()],
                &[Some((label0, &short_roots[..]))],
                2,
                16,
                &params,
                WOTS_ALIGNED_SUPER_DOMAINS,
                &Sequential,
            ))
            .is_err()
        );
        assert!(
            AlignedSuperTreeCore::<ed25519::PublicKey, H>::build(
                vec![id0.clone()],
                &[Some((label0, &two_roots[..]))],
                2,
                16,
                &params,
                WOTS_ALIGNED_SUPER_DOMAINS,
                &Sequential,
            )
            .is_some()
        );

        // Assembly must reject an in-memory vote with an out-of-range slot.
        let tree = EpochTree::<V, TreeLayout<2, 0>>::build([7u8; SEED_LEN], label0);
        let participants = Map::try_from([(id0, Some(tree.roots()))]).unwrap();
        let scheme = Scheme::<ed25519::PublicKey, V, TreeLayout<2, 0>>::signer(
            b"slot-bound",
            participants,
            tree,
        )
        .unwrap();
        let valid_att = scheme
            .sign_after(TestSubject::Nullify::<Sha256Digest> { view: 1 }, 0)
            .unwrap();
        let mut bad_vote = valid_att.signature.get().unwrap().clone();
        bad_vote.slot = TreeLayout::<2, 0>::SLOTS as u32;
        let bad_att = Attestation::<Scheme<ed25519::PublicKey, V, TreeLayout<2, 0>>> {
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
            CodecConformance<aligned::EpochCommitment<Sha256Digest>> => 64,
            CodecConformance<aligned::SignerProof<ed25519::PublicKey>> => 64,
            CodecConformance<aligned::CertificateProof<ed25519::PublicKey, WotsCBlake3W512, Epoch2p4Roots2>> => 64,
            CodecConformance<aligned::LightCertificate<ed25519::PublicKey, WotsCBlake3W512, Epoch2p4Roots2>> => 64,
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
mod macro_hygiene {
    use crate::{Variant as WotsVariant, consensus::EpochConfig as Layout};
    use bytes::Bytes as WireBytes;
    use commonware_cryptography::{
        Digest as CryptoDigest, PublicKey as IdentityKey,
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
    crate::impl_certificate_wots_c!(
        aligned AlignedLightVerifier,
        HygieneSubject<'a, D>,
        CloneOnlyNs,
        TestFaults
    );

    fn assert_verifiers<P: IdentityKey, V: WotsVariant, E: Layout>() {
        fn check<T: CertVerifier>() {}
        check::<Scheme<P, V, E>>();
        check::<LightVerifier<P, V, E>>();
        check::<AlignedLightVerifier<P, V, E>>();
    }
}
